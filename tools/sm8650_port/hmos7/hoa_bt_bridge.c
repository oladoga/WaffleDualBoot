/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Halium-side Qualcomm WCN7850 Bluetooth HCI bridge (`hoa_bt_bridge`).
 *
 * Runs inside OnePlus 12 Halium Android 16 namespace (Android Bionic PIE,
 * NEEDED: [libdl.so, libc.so]) and dynamically loads
 * `/vendor/lib64/libbt-hidlclient.so` (`hidl_client_initialize(0, &fd)` /
 * `hidl_client_close(0)`), which talks over Android `/dev/hwbinder` to
 * `android.hardware.bluetooth@1.1-service-qti` (WCN7850 Bluetooth 5.4).
 *
 * Exposes a compact framed H4 protocol (`bt_bridge_proto.h`) on Linux abstract
 * Unix domain socket `@hoa_bt_bridge` restricted via `SO_PEERCRED` to uid 0
 * (root probes) and uid 3021 (HarmonyOS `blue_host`).
 *
 * Locking discipline (deadlock-free by construction):
 *   - `op_mu`: serializes WCN7850 HIDL open/close/TX operations; NEVER acquired
 *     by the H4 reader thread.
 *   - `tx_mu`: serializes writes to the active client socket; never held across
 *     blocking HIDL calls.
 *   - `state_mu`: short-lived metadata/counter lock; never held across I/O.
 *
 * Zero commercial bytes. Original open-source implementation.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#ifndef HOA_BT_BRIDGE_HOST_TEST
#include <dlfcn.h>
#endif

#include "bt_bridge_proto.h"

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

#define HOA_BT_HIDL_MODE_BT     0
#define HOA_BT_BLUE_HOST_UID    3021u
#define HOA_BT_OPEN_ATTEMPTS    12
#define HOA_BT_OPEN_RETRY_MS    300
#define HOA_BT_HIDL_LIB_PATH    "/vendor/lib64/libbt-hidlclient.so"

typedef int  (*HidlInitFn)(int mode, int *fd);
typedef void (*HidlCloseFn)(int mode);

typedef struct {
    pthread_mutex_t op_mu;
    pthread_mutex_t tx_mu;
    pthread_mutex_t state_mu;

    void       *dl_handle;
    HidlInitFn  hidl_init;
    HidlCloseFn hidl_close;

    int         owner_fd;
    int         h4_fd;
    int         wake_pipe[2];
    int         reader_running;
    pthread_t   reader_tid;

    uint32_t    init_count;
    uint32_t    tx_packets;
    uint32_t    rx_packets;
    uint32_t    err_count;
} BridgeState;

static BridgeState g_st = {
    .op_mu = PTHREAD_MUTEX_INITIALIZER,
    .tx_mu = PTHREAD_MUTEX_INITIALIZER,
    .state_mu = PTHREAD_MUTEX_INITIALIZER,
    .dl_handle = NULL,
    .hidl_init = NULL,
    .hidl_close = NULL,
    .owner_fd = -1,
    .h4_fd = -1,
    .wake_pipe = { -1, -1 },
    .reader_running = 0,
};

static volatile sig_atomic_t g_stop = 0;
static int g_srv_wake_rd = -1;
static int g_srv_wake_wr = -1;

static void hoa_bt_wake_server(void)
{
    int wr = g_srv_wake_wr;
    if (wr >= 0) {
        uint8_t b = 1;
        ssize_t r = write(wr, &b, 1);
        (void)r;
    }
}

static void on_sig(int sig)
{
    (void)sig;
    g_stop = 1;
    hoa_bt_wake_server();
}

static uint64_t mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
}

static void sleep_ms(uint32_t ms)
{
    struct timespec ts;
    ts.tv_sec = ms / 1000u;
    ts.tv_nsec = (long)(ms % 1000u) * 1000000l;
    while (nanosleep(&ts, &ts) == -1 && errno == EINTR) {}
}

static int build_sockaddr(const char *name, struct sockaddr_un *sa, socklen_t *out_len)
{
    memset(sa, 0, sizeof(*sa));
    sa->sun_family = AF_UNIX;
    if (name == NULL || name[0] == '\0') {
        return -1;
    }
    if (name[0] == '@') {
        size_t n = strlen(name + 1);
        if (n == 0 || n >= sizeof(sa->sun_path) - 1) {
            return -1;
        }
        sa->sun_path[0] = '\0';
        memcpy(sa->sun_path + 1, name + 1, n);
        *out_len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + n);
        return 0;
    }
    size_t n = strlen(name);
    if (n >= sizeof(sa->sun_path)) {
        return -1;
    }
    memcpy(sa->sun_path, name, n + 1);
    *out_len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + n + 1);
    return 0;
}

static int read_full(int fd, void *buf, size_t n)
{
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0;
    while (got < n) {
        ssize_t r = recv(fd, p + got, n - got, 0);
        if (r == 0) {
            return -1;
        }
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        got += (size_t)r;
    }
    return 0;
}

static int write_full_fd(int fd, const void *buf, size_t n)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    while (sent < n) {
        ssize_t w = send(fd, p + sent, n - sent, MSG_NOSIGNAL);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (w == 0) {
            return -1;
        }
        sent += (size_t)w;
    }
    return 0;
}

static int send_msg_fd(int fd, uint16_t type, const void *payload, uint32_t len)
{
    if (fd < 0 || len > HOA_BT_MAX_MSG_PAYLOAD) {
        return -1;
    }
    HoaBtMsgHdr hdr;
    hdr.magic = HOA_BT_PROTO_MAGIC;
    hdr.version = HOA_BT_PROTO_VERSION;
    hdr.type = type;
    hdr.len = len;
    if (write_full_fd(fd, &hdr, sizeof(hdr)) != 0) {
        return -1;
    }
    if (len > 0 && payload != NULL) {
        if (write_full_fd(fd, payload, len) != 0) {
            return -1;
        }
    }
    return 0;
}

static int send_h4_event_to_owner(uint8_t h4_type, const uint8_t *data, uint32_t len)
{
    if (len > HOA_BT_MAX_HCI_PAYLOAD) {
        return -1;
    }
    HoaBtMsgHdr hdr;
    hdr.magic = HOA_BT_PROTO_MAGIC;
    hdr.version = HOA_BT_PROTO_VERSION;
    hdr.type = HOA_BT_EVT_RX_PACKET;
    hdr.len = 1u + len;

    pthread_mutex_lock(&g_st.tx_mu);
    pthread_mutex_lock(&g_st.state_mu);
    int fd = g_st.owner_fd;
    pthread_mutex_unlock(&g_st.state_mu);
    int rc = -1;
    if (fd >= 0) {
        rc = write_full_fd(fd, &hdr, sizeof(hdr));
        if (rc == 0) {
            rc = write_full_fd(fd, &h4_type, 1u);
        }
        if (rc == 0 && len > 0) {
            rc = write_full_fd(fd, data, len);
        }
    }
    pthread_mutex_unlock(&g_st.tx_mu);

    if (rc == 0) {
        pthread_mutex_lock(&g_st.state_mu);
        g_st.rx_packets++;
        pthread_mutex_unlock(&g_st.state_mu);
    }
    return rc;
}

static int load_hidl_client_locked(void)
{
    if (g_st.hidl_init != NULL && g_st.hidl_close != NULL) {
        return 0;
    }
#ifndef HOA_BT_BRIDGE_HOST_TEST
    if (g_st.dl_handle == NULL) {
        g_st.dl_handle = dlopen(HOA_BT_HIDL_LIB_PATH, RTLD_NOW | RTLD_LOCAL);
        if (g_st.dl_handle == NULL) {
            fprintf(stderr, "hoa_bt_bridge: dlopen(%s) failed: %s\n",
                    HOA_BT_HIDL_LIB_PATH, dlerror() ? dlerror() : "unknown");
            return -1;
        }
    }
    g_st.hidl_init = (HidlInitFn)dlsym(g_st.dl_handle, "hidl_client_initialize");
    g_st.hidl_close = (HidlCloseFn)dlsym(g_st.dl_handle, "hidl_client_close");
    if (g_st.hidl_init == NULL || g_st.hidl_close == NULL) {
        fprintf(stderr, "hoa_bt_bridge: missing hidl_client_initialize/hidl_client_close\n");
        return -1;
    }
    return 0;
#else
    return -1;
#endif
}

typedef struct {
    int h4_fd;
    int wake_rd;
} H4ReaderArgs;

static void on_h4_packet(uint8_t h4_type, const uint8_t *data, uint32_t len, void *ctx)
{
    (void)ctx;
    (void)send_h4_event_to_owner(h4_type, data, len);
}

static void *h4_reader_main(void *arg)
{
    H4ReaderArgs args = *(H4ReaderArgs *)arg;
    free(arg);

    HoaH4Parser *parser = (HoaH4Parser *)calloc(1, sizeof(HoaH4Parser));
    uint8_t *rxbuf = (uint8_t *)malloc(HOA_BT_MAX_MSG_PAYLOAD + 64u);
    if (parser == NULL || rxbuf == NULL) {
        free(parser);
        free(rxbuf);
        return NULL;
    }
    hoa_h4_parser_init(parser);

    struct pollfd pfds[2];
    pfds[0].fd = args.h4_fd;
    pfds[0].events = POLLIN;
    pfds[1].fd = args.wake_rd;
    pfds[1].events = POLLIN;

    while (1) {
        pfds[0].revents = 0;
        pfds[1].revents = 0;
        int pr = poll(pfds, 2, -1);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pfds[1].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) {
            break;
        }
        if (pfds[0].revents & (POLLERR | POLLNVAL)) {
            break;
        }
        if (pfds[0].revents & (POLLIN | POLLHUP)) {
            ssize_t r = read(args.h4_fd, rxbuf, HOA_BT_MAX_MSG_PAYLOAD + 64u);
            if (r <= 0) {
                if (r < 0 && errno == EINTR) continue;
                break;
            }
            hoa_h4_parser_feed(parser, rxbuf, (size_t)r, on_h4_packet, NULL);
        }
    }

    free(rxbuf);
    free(parser);
    return NULL;
}

static void close_session_op_locked(void)
{
    int had_reader = 0;
    pthread_t tid;
    int wake_wr = -1;
    int wake_rd = -1;
    int h4_fd = -1;

    pthread_mutex_lock(&g_st.state_mu);
    had_reader = g_st.reader_running;
    tid = g_st.reader_tid;
    wake_wr = g_st.wake_pipe[1];
    wake_rd = g_st.wake_pipe[0];
    h4_fd = g_st.h4_fd;
    g_st.reader_running = 0;
    g_st.h4_fd = -1;
    g_st.wake_pipe[0] = -1;
    g_st.wake_pipe[1] = -1;
    pthread_mutex_unlock(&g_st.state_mu);

    if (wake_wr >= 0) {
        uint8_t b = 1;
        (void)write(wake_wr, &b, 1);
        close(wake_wr);
    }
    if (had_reader) {
        pthread_join(tid, NULL);
    }
    if (wake_rd >= 0) {
        close(wake_rd);
    }
    if (h4_fd >= 0) {
        close(h4_fd);
        if (g_st.hidl_close != NULL) {
            g_st.hidl_close(HOA_BT_HIDL_MODE_BT);
        }
    }
}

static int open_session_op_locked(int owner_fd, int *out_errno)
{
    *out_errno = 0;
    close_session_op_locked();

    if (load_hidl_client_locked() != 0) {
        *out_errno = ENOENT;
        return HOA_BT_STATUS_INITIAL_ERROR;
    }

    int fd = -1;
    int ok = 0;
    for (int attempt = 0; attempt < HOA_BT_OPEN_ATTEMPTS; ++attempt) {
        fd = -1;
        ok = g_st.hidl_init(HOA_BT_HIDL_MODE_BT, &fd);
        if (ok && fd >= 0) {
            break;
        }
        if (fd >= 0) {
            close(fd);
            fd = -1;
        }
        if (g_stop) break;
        sleep_ms(HOA_BT_OPEN_RETRY_MS);
    }

    if (!ok || fd < 0) {
        *out_errno = EIO;
        pthread_mutex_lock(&g_st.state_mu);
        g_st.err_count++;
        pthread_mutex_unlock(&g_st.state_mu);
        return HOA_BT_STATUS_INITIAL_ERROR;
    }

    int wp[2] = { -1, -1 };
    if (pipe(wp) != 0) {
        *out_errno = errno;
        close(fd);
        g_st.hidl_close(HOA_BT_HIDL_MODE_BT);
        return HOA_BT_STATUS_INITIAL_ERROR;
    }
    (void)fcntl(wp[0], F_SETFD, FD_CLOEXEC);
    (void)fcntl(wp[1], F_SETFD, FD_CLOEXEC);

    H4ReaderArgs *rargs = (H4ReaderArgs *)malloc(sizeof(H4ReaderArgs));
    if (rargs == NULL) {
        *out_errno = ENOMEM;
        close(wp[0]);
        close(wp[1]);
        close(fd);
        g_st.hidl_close(HOA_BT_HIDL_MODE_BT);
        return HOA_BT_STATUS_INITIAL_ERROR;
    }
    rargs->h4_fd = fd;
    rargs->wake_rd = wp[0];

    pthread_mutex_lock(&g_st.state_mu);
    g_st.owner_fd = owner_fd;
    g_st.h4_fd = fd;
    g_st.wake_pipe[0] = wp[0];
    g_st.wake_pipe[1] = wp[1];
    g_st.init_count++;
    pthread_mutex_unlock(&g_st.state_mu);

    pthread_t tid;
    if (pthread_create(&tid, NULL, h4_reader_main, rargs) != 0) {
        *out_errno = errno;
        free(rargs);
        pthread_mutex_lock(&g_st.state_mu);
        g_st.h4_fd = -1;
        g_st.wake_pipe[0] = -1;
        g_st.wake_pipe[1] = -1;
        pthread_mutex_unlock(&g_st.state_mu);
        close(wp[0]);
        close(wp[1]);
        close(fd);
        g_st.hidl_close(HOA_BT_HIDL_MODE_BT);
        return HOA_BT_STATUS_INITIAL_ERROR;
    }

    pthread_mutex_lock(&g_st.state_mu);
    g_st.reader_tid = tid;
    g_st.reader_running = 1;
    pthread_mutex_unlock(&g_st.state_mu);

    return HOA_BT_STATUS_SUCCESS;
}

static int tx_packet_op_locked(int cfd, const uint8_t *payload, uint32_t len)
{
    if (len < 2u || len > HOA_BT_MAX_MSG_PAYLOAD) {
        return -1;
    }
    uint8_t h4_type = payload[0];
    if (h4_type != HOA_BT_H4_CMD && h4_type != HOA_BT_H4_ACL &&
        h4_type != HOA_BT_H4_SCO && h4_type != HOA_BT_H4_ISO) {
        return -1;
    }

    pthread_mutex_lock(&g_st.state_mu);
    int h4_fd = (g_st.owner_fd == cfd) ? g_st.h4_fd : -1;
    pthread_mutex_unlock(&g_st.state_mu);
    if (h4_fd < 0) {
        return -1;
    }

    /* Single write() of [h4_type][body] works atomically for both SOCK_SEQPACKET & SOCK_STREAM */
    size_t sent = 0;
    while (sent < (size_t)len) {
        ssize_t w = write(h4_fd, payload + sent, (size_t)len - sent);
        if (w < 0) {
            if (errno == EINTR) continue;
            pthread_mutex_lock(&g_st.state_mu);
            g_st.err_count++;
            pthread_mutex_unlock(&g_st.state_mu);
            return -1;
        }
        if (w == 0) {
            return -1;
        }
        sent += (size_t)w;
    }

    pthread_mutex_lock(&g_st.state_mu);
    g_st.tx_packets++;
    pthread_mutex_unlock(&g_st.state_mu);
    return 0;
}

static void handle_ping(int cfd)
{
    HoaBtPongPayload pong;
    memset(&pong, 0, sizeof(pong));
    pthread_mutex_lock(&g_st.state_mu);
    pong.hidl_lib_loaded = (g_st.hidl_init != NULL && g_st.hidl_close != NULL) ? 1u : 0u;
    pong.session_open = (g_st.h4_fd >= 0) ? 1u : 0u;
    pong.init_count = g_st.init_count;
    pong.tx_packets = g_st.tx_packets;
    pong.rx_packets = g_st.rx_packets;
    pong.err_count = g_st.err_count;
    int is_owner = (g_st.owner_fd == cfd);
    pthread_mutex_unlock(&g_st.state_mu);

    if (is_owner) {
        pthread_mutex_lock(&g_st.tx_mu);
        (void)send_msg_fd(cfd, HOA_BT_EVT_PONG, &pong, (uint32_t)sizeof(pong));
        pthread_mutex_unlock(&g_st.tx_mu);
    } else {
        (void)send_msg_fd(cfd, HOA_BT_EVT_PONG, &pong, (uint32_t)sizeof(pong));
    }
}

typedef struct {
    int cfd;
} ClientThreadArgs;

static void *client_thread_main(void *arg)
{
    int cfd = ((ClientThreadArgs *)arg)->cfd;
    free(arg);

    uint8_t *buf = (uint8_t *)malloc(HOA_BT_MAX_MSG_PAYLOAD);
    if (buf == NULL) {
        close(cfd);
        return NULL;
    }

    while (!g_stop) {
        HoaBtMsgHdr hdr;
        if (read_full(cfd, &hdr, sizeof(hdr)) != 0) {
            break;
        }
        if (hdr.magic != HOA_BT_PROTO_MAGIC || hdr.version != HOA_BT_PROTO_VERSION ||
            hdr.len > HOA_BT_MAX_MSG_PAYLOAD) {
            break;
        }
        if (hdr.len > 0 && read_full(cfd, buf, hdr.len) != 0) {
            break;
        }

        switch (hdr.type) {
        case HOA_BT_CMD_PING:
            handle_ping(cfd);
            break;

        case HOA_BT_CMD_INIT: {
            HoaBtInitedPayload rep;
            memset(&rep, 0, sizeof(rep));
            pthread_mutex_lock(&g_st.op_mu);
            int os_err = 0;
            rep.bt_status = open_session_op_locked(cfd, &os_err);
            rep.os_errno = os_err;
            pthread_mutex_unlock(&g_st.op_mu);

            pthread_mutex_lock(&g_st.tx_mu);
            (void)send_msg_fd(cfd, HOA_BT_EVT_INITED, &rep, (uint32_t)sizeof(rep));
            pthread_mutex_unlock(&g_st.tx_mu);
            break;
        }

        case HOA_BT_CMD_TX_PACKET:
            pthread_mutex_lock(&g_st.op_mu);
            (void)tx_packet_op_locked(cfd, buf, hdr.len);
            pthread_mutex_unlock(&g_st.op_mu);
            break;

        case HOA_BT_CMD_CLOSE: {
            HoaBtClosedPayload rep = { .rc = 0 };
            pthread_mutex_lock(&g_st.op_mu);
            pthread_mutex_lock(&g_st.state_mu);
            int is_owner = (g_st.owner_fd == cfd);
            if (is_owner) {
                g_st.owner_fd = -1;
            }
            pthread_mutex_unlock(&g_st.state_mu);
            if (is_owner) {
                close_session_op_locked();
            }
            pthread_mutex_unlock(&g_st.op_mu);

            pthread_mutex_lock(&g_st.tx_mu);
            (void)send_msg_fd(cfd, HOA_BT_EVT_CLOSED, &rep, (uint32_t)sizeof(rep));
            pthread_mutex_unlock(&g_st.tx_mu);
            break;
        }

        default:
            break;
        }
    }

    /* Auto-close WCN7850 session if this disconnected client owned it */
    pthread_mutex_lock(&g_st.op_mu);
    pthread_mutex_lock(&g_st.state_mu);
    int was_owner = (g_st.owner_fd == cfd);
    if (was_owner) {
        g_st.owner_fd = -1;
    }
    pthread_mutex_unlock(&g_st.state_mu);
    if (was_owner) {
        close_session_op_locked();
    }
    pthread_mutex_unlock(&g_st.op_mu);

    free(buf);
    close(cfd);
    return NULL;
}

static int check_peer_cred(int cfd)
{
#ifdef SO_PEERCRED
    struct ucred cred;
    socklen_t len = sizeof(cred);
    if (getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cred, &len) != 0) {
        return -1;
    }
    if (cred.uid == 0 || cred.uid == HOA_BT_BLUE_HOST_UID) {
        return 0;
    }
    fprintf(stderr, "hoa_bt_bridge: rejecting unauthorized uid=%u\n", (unsigned)cred.uid);
    return -1;
#else
    (void)cfd;
    return 0;
#endif
}

static int run_server(const char *sock_name)
{
    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa_stop;
    memset(&sa_stop, 0, sizeof(sa_stop));
    sa_stop.sa_handler = on_sig;
    sigaction(SIGINT, &sa_stop, NULL);
    sigaction(SIGTERM, &sa_stop, NULL);

    if (g_srv_wake_rd < 0) {
        int wp[2] = { -1, -1 };
        if (pipe(wp) == 0) {
            for (int i = 0; i < 2; ++i) {
                int fl = fcntl(wp[i], F_GETFL, 0);
                if (fl >= 0) (void)fcntl(wp[i], F_SETFL, fl | O_NONBLOCK);
                (void)fcntl(wp[i], F_SETFD, FD_CLOEXEC);
            }
            g_srv_wake_rd = wp[0];
            g_srv_wake_wr = wp[1];
        }
    }

    /* Pre-load libbt-hidlclient.so so --ping reports readiness immediately */
    pthread_mutex_lock(&g_st.op_mu);
    (void)load_hidl_client_locked();
    pthread_mutex_unlock(&g_st.op_mu);

    struct sockaddr_un sa;
    socklen_t salen = 0;
    if (build_sockaddr(sock_name, &sa, &salen) != 0) {
        fprintf(stderr, "hoa_bt_bridge: bad socket name\n");
        return 2;
    }
    if (sock_name[0] != '@') {
        unlink(sock_name);
    }

    int sfd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (sfd < 0) {
        perror("hoa_bt_bridge: socket");
        return 2;
    }
    if (bind(sfd, (struct sockaddr *)&sa, salen) != 0) {
        perror("hoa_bt_bridge: bind");
        close(sfd);
        return 2;
    }
    if (listen(sfd, 8) != 0) {
        perror("hoa_bt_bridge: listen");
        close(sfd);
        return 2;
    }

    fprintf(stderr, "hoa_bt_bridge: listening on %s\n", sock_name);
    fflush(stderr);

    while (!g_stop) {
        struct pollfd pfds[2];
        nfds_t nfds = 1;
        pfds[0].fd = sfd;
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        if (g_srv_wake_rd >= 0) {
            pfds[1].fd = g_srv_wake_rd;
            pfds[1].events = POLLIN;
            pfds[1].revents = 0;
            nfds = 2;
        }
        /* Event-driven block (-1) eliminates 2 Hz idle standby CPU wakeups. */
        int pr = poll(pfds, nfds, (g_srv_wake_rd >= 0) ? -1 : 500);
        if (pr <= 0) continue;
        if (nfds == 2 && (pfds[1].revents & POLLIN)) {
            uint8_t drain[16];
            while (read(g_srv_wake_rd, drain, sizeof(drain)) > 0) {}
            if (g_stop) break;
        }
        if (!(pfds[0].revents & POLLIN)) continue;
        int cfd = accept(sfd, NULL, NULL);
        if (cfd < 0) continue;
        if (check_peer_cred(cfd) != 0) {
            close(cfd);
            continue;
        }
        ClientThreadArgs *ca = (ClientThreadArgs *)malloc(sizeof(ClientThreadArgs));
        if (ca == NULL) {
            close(cfd);
            continue;
        }
        ca->cfd = cfd;
        pthread_t tid;
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        if (pthread_create(&tid, &attr, client_thread_main, ca) != 0) {
            free(ca);
            close(cfd);
        }
        pthread_attr_destroy(&attr);
    }

    close(sfd);
    pthread_mutex_lock(&g_st.op_mu);
    close_session_op_locked();
    pthread_mutex_unlock(&g_st.op_mu);
    return 0;
}

static int connect_client(const char *sock_name)
{
    struct sockaddr_un sa;
    socklen_t salen = 0;
    if (build_sockaddr(sock_name, &sa, &salen) != 0) {
        return -1;
    }
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct timeval tv = { .tv_sec = 8, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    if (connect(fd, (struct sockaddr *)&sa, salen) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int run_ping_cli(const char *sock_name)
{
    int fd = connect_client(sock_name);
    if (fd < 0) {
        printf("HOA_BT_PING err=connect errno=%d\n", errno);
        return 1;
    }
    if (send_msg_fd(fd, HOA_BT_CMD_PING, NULL, 0) != 0) {
        close(fd);
        printf("HOA_BT_PING err=send\n");
        return 1;
    }
    HoaBtMsgHdr hdr;
    HoaBtPongPayload pong;
    if (read_full(fd, &hdr, sizeof(hdr)) != 0 ||
        hdr.magic != HOA_BT_PROTO_MAGIC || hdr.type != HOA_BT_EVT_PONG ||
        hdr.len != sizeof(pong) || read_full(fd, &pong, sizeof(pong)) != 0) {
        close(fd);
        printf("HOA_BT_PING err=recv\n");
        return 1;
    }
    close(fd);
    printf("HOA_BT_PING ready=%u open=%u inits=%u tx=%u rx=%u errs=%u\n",
           pong.hidl_lib_loaded, pong.session_open, pong.init_count,
           pong.tx_packets, pong.rx_packets, pong.err_count);
    return pong.hidl_lib_loaded ? 0 : 2;
}

/* Wait for an HCI Command Complete (0x0E) event matching `opcode` */
static int wait_hci_cmd_complete(int fd, uint16_t opcode, uint8_t *out_params,
                                 uint32_t max_params, uint32_t *out_len, uint32_t timeout_ms)
{
    uint64_t deadline = mono_ms() + timeout_ms;
    uint8_t *buf = (uint8_t *)malloc(HOA_BT_MAX_MSG_PAYLOAD);
    if (buf == NULL) return -1;

    while (mono_ms() < deadline) {
        uint64_t rem = deadline - mono_ms();
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, (int)(rem > 500 ? 500 : rem));
        if (pr <= 0) continue;

        HoaBtMsgHdr hdr;
        if (read_full(fd, &hdr, sizeof(hdr)) != 0 || hdr.len > HOA_BT_MAX_MSG_PAYLOAD) {
            break;
        }
        if (hdr.len > 0 && read_full(fd, buf, hdr.len) != 0) {
            break;
        }
        if (hdr.type == HOA_BT_EVT_RX_PACKET && hdr.len >= 7u &&
            buf[0] == HOA_BT_H4_EVT && buf[1] == 0x0Eu) {
            /* HCI Command Complete: [0]=H4_EVT [1]=0x0E [2]=plen [3]=num_hci [4..5]=opcode [6..]=ret_params */
            uint16_t op = (uint16_t)buf[4] | ((uint16_t)buf[5] << 8);
            if (op == opcode) {
                uint32_t rlen = hdr.len - 6u;
                if (rlen > max_params) rlen = max_params;
                memcpy(out_params, buf + 6, rlen);
                *out_len = rlen;
                free(buf);
                return 0;
            }
        }
    }
    free(buf);
    return -1;
}

static int send_hci_cmd(int fd, uint16_t opcode, const uint8_t *params, uint8_t plen)
{
    uint8_t pkt[4 + 255];
    pkt[0] = HOA_BT_H4_CMD;
    pkt[1] = (uint8_t)(opcode & 0xFFu);
    pkt[2] = (uint8_t)((opcode >> 8) & 0xFFu);
    pkt[3] = plen;
    if (plen > 0 && params != NULL) {
        memcpy(pkt + 4, params, plen);
    }
    return send_msg_fd(fd, HOA_BT_CMD_TX_PACKET, pkt, (uint32_t)(4u + plen));
}

static int run_self_test(const char *sock_name, int le_scan_sec)
{
    int fd = connect_client(sock_name);
    if (fd < 0) {
        printf("HOA_BT_SELFTEST err=connect errno=%d\n", errno);
        return 1;
    }
    if (send_msg_fd(fd, HOA_BT_CMD_INIT, NULL, 0) != 0) {
        close(fd);
        printf("HOA_BT_SELFTEST err=send_init\n");
        return 1;
    }
    HoaBtMsgHdr hdr;
    HoaBtInitedPayload inited;
    if (read_full(fd, &hdr, sizeof(hdr)) != 0 ||
        hdr.magic != HOA_BT_PROTO_MAGIC || hdr.type != HOA_BT_EVT_INITED ||
        hdr.len != sizeof(inited) || read_full(fd, &inited, sizeof(inited)) != 0) {
        close(fd);
        printf("HOA_BT_SELFTEST err=recv_inited\n");
        return 1;
    }
    if (inited.bt_status != HOA_BT_STATUS_SUCCESS) {
        close(fd);
        printf("HOA_BT_SELFTEST err=init_failed status=%d errno=%d\n",
               inited.bt_status, inited.os_errno);
        return 2;
    }

    uint8_t rsp[64];
    uint32_t rlen = 0;

    /* 1. HCI_Reset (0x0C03) */
    int reset_st = -1;
    if (send_hci_cmd(fd, 0x0C03u, NULL, 0) == 0 &&
        wait_hci_cmd_complete(fd, 0x0C03u, rsp, sizeof(rsp), &rlen, 3000) == 0 && rlen >= 1u) {
        reset_st = rsp[0];
    }

    /* 2. HCI_Read_Local_Version_Information (0x1001) */
    int ver_st = -1;
    uint8_t hci_ver = 0, lmp_ver = 0;
    uint16_t hci_rev = 0, mfr = 0, lmp_sub = 0;
    if (send_hci_cmd(fd, 0x1001u, NULL, 0) == 0 &&
        wait_hci_cmd_complete(fd, 0x1001u, rsp, sizeof(rsp), &rlen, 3000) == 0 && rlen >= 9u) {
        ver_st = rsp[0];
        hci_ver = rsp[1];
        hci_rev = (uint16_t)rsp[2] | ((uint16_t)rsp[3] << 8);
        lmp_ver = rsp[4];
        mfr = (uint16_t)rsp[5] | ((uint16_t)rsp[6] << 8);
        lmp_sub = (uint16_t)rsp[7] | ((uint16_t)rsp[8] << 8);
    }

    /* 3. HCI_Read_BD_ADDR (0x1009) - NEVER print full BD_ADDR */
    int bd_st = -1;
    int bd_nonzero = 0;
    uint8_t bd_tail0 = 0, bd_tail1 = 0;
    if (send_hci_cmd(fd, 0x1009u, NULL, 0) == 0 &&
        wait_hci_cmd_complete(fd, 0x1009u, rsp, sizeof(rsp), &rlen, 3000) == 0 && rlen >= 7u) {
        bd_st = rsp[0];
        for (int i = 1; i <= 6; ++i) {
            if (rsp[i] != 0) bd_nonzero = 1;
        }
        bd_tail0 = rsp[2];
        bd_tail1 = rsp[1];
    }

    /* 4. Optional passive BLE scan (redacted count only, zero raw MACs) */
    uint32_t le_adv_evts = 0;
    int le_param_st = -1, le_en_st = -1, le_dis_st = -1;
    if (le_scan_sec > 0 && reset_st == 0) {
        /* Set Event Mask (0x0C01) to enable LE Meta Event (bit 61) */
        const uint8_t ev_mask[8] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x3F };
        (void)send_hci_cmd(fd, 0x0C01u, ev_mask, 8);
        (void)wait_hci_cmd_complete(fd, 0x0C01u, rsp, sizeof(rsp), &rlen, 1500);
        /* LE Set Event Mask (0x2001) */
        const uint8_t le_mask[8] = { 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
        (void)send_hci_cmd(fd, 0x2001u, le_mask, 8);
        (void)wait_hci_cmd_complete(fd, 0x2001u, rsp, sizeof(rsp), &rlen, 1500);

        /* LE Set Scan Parameters (0x200B): passive, 10ms interval/window */
        const uint8_t scan_p[7] = { 0x00, 0x10, 0x00, 0x10, 0x00, 0x00, 0x00 };
        if (send_hci_cmd(fd, 0x200Bu, scan_p, 7) == 0 &&
            wait_hci_cmd_complete(fd, 0x200Bu, rsp, sizeof(rsp), &rlen, 2000) == 0 && rlen >= 1u) {
            le_param_st = rsp[0];
        }
        /* LE Set Scan Enable (0x200C): enable=1, filter_dup=0 */
        const uint8_t scan_on[2] = { 0x01, 0x00 };
        if (le_param_st == 0 && send_hci_cmd(fd, 0x200Cu, scan_on, 2) == 0 &&
            wait_hci_cmd_complete(fd, 0x200Cu, rsp, sizeof(rsp), &rlen, 2000) == 0 && rlen >= 1u) {
            le_en_st = rsp[0];
        }
        if (le_en_st == 0) {
            uint64_t end_ms = mono_ms() + (uint64_t)le_scan_sec * 1000ull;
            uint8_t *rx = (uint8_t *)malloc(HOA_BT_MAX_MSG_PAYLOAD);
            while (rx != NULL && mono_ms() < end_ms) {
                uint64_t rem = end_ms - mono_ms();
                struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
                if (poll(&pfd, 1, (int)(rem > 250 ? 250 : rem)) <= 0) continue;
                HoaBtMsgHdr mh;
                if (read_full(fd, &mh, sizeof(mh)) != 0 || mh.len > HOA_BT_MAX_MSG_PAYLOAD) break;
                if (mh.len > 0 && read_full(fd, rx, mh.len) != 0) break;
                if (mh.type == HOA_BT_EVT_RX_PACKET && mh.len >= 4u &&
                    rx[0] == HOA_BT_H4_EVT && rx[1] == 0x3Eu &&
                    (rx[3] == 0x02u || rx[3] == 0x0Du)) {
                    le_adv_evts++;
                }
            }
            free(rx);
            const uint8_t scan_off[2] = { 0x00, 0x00 };
            if (send_hci_cmd(fd, 0x200Cu, scan_off, 2) == 0 &&
                wait_hci_cmd_complete(fd, 0x200Cu, rsp, sizeof(rsp), &rlen, 2000) == 0 && rlen >= 1u) {
                le_dis_st = rsp[0];
            }
        }
    }

    (void)send_msg_fd(fd, HOA_BT_CMD_CLOSE, NULL, 0);
    /* Wait briefly for EVT_CLOSED */
    uint64_t cl_end = mono_ms() + 2000ull;
    uint8_t *drain = (uint8_t *)malloc(HOA_BT_MAX_MSG_PAYLOAD);
    int closed_ok = 0;
    while (drain != NULL && mono_ms() < cl_end) {
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        if (poll(&pfd, 1, 200) <= 0) continue;
        HoaBtMsgHdr mh;
        if (read_full(fd, &mh, sizeof(mh)) != 0 || mh.len > HOA_BT_MAX_MSG_PAYLOAD) break;
        if (mh.len > 0 && read_full(fd, drain, mh.len) != 0) break;
        if (mh.type == HOA_BT_EVT_CLOSED) {
            closed_ok = 1;
            break;
        }
    }
    free(drain);
    close(fd);

    printf("HOA_BT_SELFTEST init=%d reset=%d ver_st=%d hci_ver=%u hci_rev=0x%04x "
           "lmp_ver=%u mfr=0x%04x lmp_sub=0x%04x bd_st=%d bd_valid=%d bd_tail=%02X:%02X "
           "le_scan=%ds le_param=%d le_en=%d le_dis=%d le_adv=%u closed=%d\n",
           inited.bt_status, reset_st, ver_st, hci_ver, hci_rev,
           lmp_ver, mfr, lmp_sub, bd_st, bd_nonzero, bd_tail0, bd_tail1,
           le_scan_sec, le_param_st, le_en_st, le_dis_st, le_adv_evts, closed_ok);

    return (reset_st == 0 && ver_st == 0 && bd_st == 0 && bd_nonzero == 1 && closed_ok == 1) ? 0 : 3;
}

#ifdef HOA_BT_BRIDGE_HOST_TEST

/* ----------------- Host-side mock & unit test suite ----------------- */
typedef struct {
    uint8_t types[16];
    uint32_t lens[16];
    uint8_t first_bytes[16];
    int count;
} ParserRec;

static void test_h4_cb(uint8_t h4_type, const uint8_t *data, uint32_t len, void *ctx)
{
    ParserRec *r = (ParserRec *)ctx;
    if (r->count < 16) {
        r->types[r->count] = h4_type;
        r->lens[r->count] = len;
        r->first_bytes[r->count] = len > 0 ? data[0] : 0;
    }
    r->count++;
}

static int test_h4_parser_unit(void)
{
    HoaH4Parser p;
    ParserRec rec;
    hoa_h4_parser_init(&p);
    memset(&rec, 0, sizeof(rec));

    /* Garbage byte (0x99), then EVT (0x04, code=0x0E, plen=4, 4 bytes),
     * then ACL (0x02, handle=0x0001, len=3, 3 bytes),
     * then SCO (0x03, handle=0x0002, len=2, 2 bytes),
     * then ISO (0x05, handle=0x0003, len=2 with upper flag bits 0xC0, 2 bytes) */
    const uint8_t stream[] = {
        0x99,
        0x04, 0x0E, 0x04, 0x01, 0x03, 0x0C, 0x00,
        0x02, 0x01, 0x00, 0x03, 0x00, 0xAA, 0xBB, 0xCC,
        0x03, 0x02, 0x00, 0x02, 0x11, 0x22,
        0x05, 0x03, 0x00, 0x02, 0xC0, 0x33, 0x44,
    };

    /* Feed 1 byte at a time to stress streaming framing */
    for (size_t i = 0; i < sizeof(stream); ++i) {
        hoa_h4_parser_feed(&p, stream + i, 1, test_h4_cb, &rec);
    }
    if (p.resync_drops != 1 || rec.count != 4) return 1;
    if (rec.types[0] != HOA_BT_H4_EVT || rec.lens[0] != 6 || rec.first_bytes[0] != 0x0E) return 2;
    if (rec.types[1] != HOA_BT_H4_ACL || rec.lens[1] != 7 || rec.first_bytes[1] != 0x01) return 3;
    if (rec.types[2] != HOA_BT_H4_SCO || rec.lens[2] != 5 || rec.first_bytes[2] != 0x02) return 4;
    if (rec.types[3] != HOA_BT_H4_ISO || rec.lens[3] != 6 || rec.first_bytes[3] != 0x03) return 5;

    /* Feed all coalesced at once */
    memset(&rec, 0, sizeof(rec));
    hoa_h4_parser_feed(&p, stream + 1, sizeof(stream) - 1, test_h4_cb, &rec);
    if (rec.count != 4) return 6;
    return 0;
}

static int g_mock_peer_fd = -1;
static pthread_t g_mock_ctrl_tid;
static int g_mock_ctrl_running = 0;
static int g_mock_close_calls = 0;

static void *mock_controller_thread(void *arg)
{
    int fd = *(int *)arg;
    free(arg);
    uint8_t buf[512];
    while (1) {
        ssize_t r = read(fd, buf, sizeof(buf));
        if (r <= 0) break;
        if (r >= 4 && buf[0] == HOA_BT_H4_CMD) {
            uint16_t op = (uint16_t)buf[1] | ((uint16_t)buf[2] << 8);
            if (op == 0x0C03u) {
                const uint8_t ev[] = { 0x04, 0x0E, 0x04, 0x01, 0x03, 0x0C, 0x00 };
                (void)write(fd, ev, sizeof(ev));
            } else if (op == 0x1001u) {
                /* Qualcomm manufacturer 0x001D, BT 5.4 (hci_ver=13) */
                const uint8_t ev[] = { 0x04, 0x0E, 0x0C, 0x01, 0x01, 0x10, 0x00,
                                       13, 0x12, 0x34, 13, 0x1D, 0x00, 0x56, 0x78 };
                (void)write(fd, ev, sizeof(ev));
            } else if (op == 0x1009u) {
                const uint8_t ev[] = { 0x04, 0x0E, 0x0A, 0x01, 0x09, 0x10, 0x00,
                                       0x66, 0x55, 0x44, 0x33, 0x22, 0x11 };
                (void)write(fd, ev, sizeof(ev));
            }
        }
    }
    close(fd);
    return NULL;
}

static int mock_hidl_init(int mode, int *out_fd)
{
    if (mode != HOA_BT_HIDL_MODE_BT || out_fd == NULL) return 0;
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return 0;
    int *pfd = (int *)malloc(sizeof(int));
    *pfd = sv[1];
    g_mock_peer_fd = sv[1];
    g_mock_ctrl_running = 1;
    pthread_create(&g_mock_ctrl_tid, NULL, mock_controller_thread, pfd);
    *out_fd = sv[0];
    return 1;
}

static void mock_hidl_close(int mode)
{
    (void)mode;
    g_mock_close_calls++;
    if (g_mock_ctrl_running) {
        g_mock_ctrl_running = 0;
        pthread_join(g_mock_ctrl_tid, NULL);
    }
}

static void *srv_thread(void *arg)
{
    run_server((const char *)arg);
    return NULL;
}

int main(void)
{
    int rc = test_h4_parser_unit();
    if (rc != 0) {
        fprintf(stderr, "FAIL: test_h4_parser_unit rc=%d\n", rc);
        return 1;
    }

    char sock_path[128];
    snprintf(sock_path, sizeof(sock_path), "/tmp/hoa_bt_test_%d.sock", (int)getpid());
    unlink(sock_path);

    g_st.hidl_init = mock_hidl_init;
    g_st.hidl_close = mock_hidl_close;

    pthread_t stid;
    pthread_create(&stid, NULL, srv_thread, sock_path);
    sleep_ms(120);

    /* 1. PING idle */
    if (run_ping_cli(sock_path) != 0) {
        fprintf(stderr, "FAIL: idle ping\n");
        return 2;
    }

    /* 2. Full HCI self-test (INIT -> Reset -> ReadLocalVersion -> ReadBDADDR -> CLOSE) */
    if (run_self_test(sock_path, 0) != 0) {
        fprintf(stderr, "FAIL: self_test\n");
        return 3;
    }
    if (g_mock_close_calls != 1) {
        fprintf(stderr, "FAIL: expected 1 close call, got %d\n", g_mock_close_calls);
        return 4;
    }

    /* 3. Verify PING during an active session does NOT disrupt owner, and EOF auto-closes! */
    int cfd = connect_client(sock_path);
    if (cfd < 0) return 5;
    if (send_msg_fd(cfd, HOA_BT_CMD_INIT, NULL, 0) != 0) return 6;
    HoaBtMsgHdr hdr;
    HoaBtInitedPayload inited;
    if (read_full(cfd, &hdr, sizeof(hdr)) != 0 || hdr.type != HOA_BT_EVT_INITED ||
        read_full(cfd, &inited, sizeof(inited)) != 0 || inited.bt_status != 0) return 7;

    if (run_ping_cli(sock_path) != 0) return 8;
    if (g_mock_close_calls != 1) {
        fprintf(stderr, "FAIL: ping closed active session!\n");
        return 9;
    }

    /* Owner still works after concurrent PING */
    uint8_t rsp[16];
    uint32_t rlen = 0;
    if (send_hci_cmd(cfd, 0x0C03u, NULL, 0) != 0 ||
        wait_hci_cmd_complete(cfd, 0x0C03u, rsp, sizeof(rsp), &rlen, 2000) != 0 || rsp[0] != 0) {
        fprintf(stderr, "FAIL: owner broken after concurrent ping\n");
        return 10;
    }

    /* Abrupt disconnect must auto-close WCN7850 session */
    close(cfd);
    sleep_ms(200);
    if (g_mock_close_calls != 2) {
        fprintf(stderr, "FAIL: disconnect did not auto-close (close_calls=%d)\n", g_mock_close_calls);
        return 11;
    }

    g_stop = 1;
    hoa_bt_wake_server();
    pthread_join(stid, NULL);
    unlink(sock_path);
    printf("HOA_BT_BRIDGE_HOST_TEST_PASS close_calls=%d\n", g_mock_close_calls);
    return 0;
}

#else

int main(int argc, char **argv)
{
    const char *sock_name = HOA_BT_DEFAULT_SOCK;
    int mode_ping = 0;
    int mode_selftest = 0;
    int le_scan_sec = 0;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--sock") == 0 && i + 1 < argc) {
            sock_name = argv[++i];
        } else if (strcmp(argv[i], "--ping") == 0) {
            mode_ping = 1;
        } else if (strcmp(argv[i], "--self-test") == 0) {
            mode_selftest = 1;
        } else if (strcmp(argv[i], "--le-scan") == 0 && i + 1 < argc) {
            le_scan_sec = atoi(argv[++i]);
            if (le_scan_sec < 0) le_scan_sec = 0;
            if (le_scan_sec > 15) le_scan_sec = 15;
        }
    }

    if (mode_ping) {
        return run_ping_cli(sock_name);
    }
    if (mode_selftest) {
        return run_self_test(sock_name, le_scan_sec);
    }
    return run_server(sock_name);
}

#endif
