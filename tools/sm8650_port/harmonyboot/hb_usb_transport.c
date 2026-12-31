/* SPDX-License-Identifier: Apache-2.0 */
#include "hb_usb_transport.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

const char *hb_usb_state_str(hb_usb_state_t us)
{
    switch (us) {
    case HB_USB_STATE_DISABLED: return "disabled";
    case HB_USB_STATE_INIT:     return "initializing";
    case HB_USB_STATE_WAIT_UDC: return "waiting_udc";
    case HB_USB_STATE_READY:    return "ready";
    case HB_USB_STATE_ATTACHED: return "connected";
    case HB_USB_STATE_AUTHED:   return "authenticated";
    case HB_USB_STATE_ERROR:    return "error";
    default:                    return "unknown";
    }
}

#ifdef __linux__
#include <dirent.h>
#include <sys/stat.h>
#include <termios.h>
#endif

static void set_nonblock(int fd)
{
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0)
        (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

static bool write_all_nonblock(int fd, const char *buf, size_t len)
{
    size_t off = 0;
    int retries = 0;
    while (off < len && retries < 20) {
        ssize_t w = write(fd, buf + off, len - off);
        if (w > 0) {
            off += (size_t)w;
            continue;
        }
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
            retries++;
            usleep(1000);
            continue;
        }
        return false;
    }
    return off == len;
}

void hb_usb_init_disabled(hb_usb_transport_t *t)
{
    if (!t)
        return;
    memset(t, 0, sizeof(*t));
    t->backend = HB_USB_BACKEND_DISABLED;
    t->state = HB_USB_STATE_DISABLED;
    t->fd = -1;
}

bool hb_usb_init_fd(hb_usb_transport_t *t, int fd, bool owns_fd,
                    uint64_t now_ms, hb_log_ring_t *log)
{
    if (!t || fd < 0)
        return false;
    memset(t, 0, sizeof(*t));
    t->backend = HB_USB_BACKEND_FD_MOCK;
    t->fd = fd;
    t->owns_fd = owns_fd;
    t->gadget_bound = true; /* Simulated gadget active until release */
    snprintf(t->udc_name, sizeof(t->udc_name), "sim-udc0");
    set_nonblock(fd);
    t->state = HB_USB_STATE_READY;
    hb_log_append(log, now_ms, HB_LOG_INFO, "usb", "fd/pty mock transport ready");
    return true;
}

#ifdef __linux__
static bool write_text_file(const char *path, const char *text)
{
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0)
        return false;
    ssize_t n = write(fd, text, strlen(text));
    close(fd);
    return n >= 0;
}

static bool find_first_udc(char *out, size_t cap)
{
    DIR *dir = opendir("/sys/class/udc");
    if (!dir)
        return false;
    struct dirent *de;
    bool found = false;
    while ((de = readdir(dir)) != NULL) {
        if (de->d_name[0] == '.')
            continue;
        snprintf(out, cap, "%s", de->d_name);
        found = true;
        break;
    }
    closedir(dir);
    return found;
}

static void linux_teardown_gadget(hb_usb_transport_t *t, uint64_t now_ms, hb_log_ring_t *log)
{
    if (!t->gadget_root[0])
        return;
    char p[256];
    /* 1. Unbind UDC first so host sees clean detach and target OS can re-bind a600000.dwc3 */
    snprintf(p, sizeof(p), "%s/UDC", t->gadget_root);
    (void)write_text_file(p, "\n");
    /* 2. Remove configfs links & directories in strict reverse order */
    snprintf(p, sizeof(p), "%s/configs/c.1/acm.gs0", t->gadget_root);
    (void)unlink(p);
    snprintf(p, sizeof(p), "%s/configs/c.1/strings/0x409", t->gadget_root);
    (void)rmdir(p);
    snprintf(p, sizeof(p), "%s/configs/c.1", t->gadget_root);
    (void)rmdir(p);
    snprintf(p, sizeof(p), "%s/functions/acm.gs0", t->gadget_root);
    (void)rmdir(p);
    snprintf(p, sizeof(p), "%s/strings/0x409", t->gadget_root);
    (void)rmdir(p);
    (void)rmdir(t->gadget_root);
    t->gadget_bound = false;
    t->gadget_unbound_on_release = true;
    hb_log_appendf(log, now_ms, HB_LOG_INFO, "usb", "unbound UDC %s and cleaned %s",
                   t->udc_name, t->gadget_root);
}
#endif

bool hb_usb_init_linux_acm(hb_usb_transport_t *t, const char *gadget_root,
                           uint64_t now_ms, hb_log_ring_t *log)
{
    if (!t)
        return false;
    memset(t, 0, sizeof(*t));
    t->backend = HB_USB_BACKEND_LINUX_ACM;
    t->fd = -1;
    snprintf(t->gadget_root, sizeof(t->gadget_root), "%s",
             (gadget_root && gadget_root[0]) ? gadget_root : "/config/usb_gadget/hb");
#ifdef __linux__
    /* Non-blocking async start: if UDC is not probed yet, stay WAIT_UDC and retry in poll(). */
    if (!find_first_udc(t->udc_name, sizeof(t->udc_name))) {
        t->state = HB_USB_STATE_WAIT_UDC;
        hb_log_append(log, now_ms, HB_LOG_INFO, "usb", "no UDC yet; waiting asynchronously");
        return true;
    }
    char p[256], p2[256];
    (void)mkdir(t->gadget_root, 0755);
    snprintf(p, sizeof(p), "%s/idVendor", t->gadget_root);  (void)write_text_file(p, "0x1d6b\n");
    snprintf(p, sizeof(p), "%s/idProduct", t->gadget_root); (void)write_text_file(p, "0x0104\n");
    snprintf(p, sizeof(p), "%s/strings/0x409", t->gadget_root); (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/strings/0x409/manufacturer", t->gadget_root); (void)write_text_file(p, "HarmonyBoot\n");
    snprintf(p, sizeof(p), "%s/strings/0x409/product", t->gadget_root); (void)write_text_file(p, "HarmonyBoot_ACM\n");
    snprintf(p, sizeof(p), "%s/strings/0x409/serialnumber", t->gadget_root); (void)write_text_file(p, "HB0001\n");
    snprintf(p, sizeof(p), "%s/functions/acm.gs0", t->gadget_root); (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/configs/c.1", t->gadget_root); (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/configs/c.1/strings/0x409", t->gadget_root); (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/functions/acm.gs0", t->gadget_root);
    snprintf(p2, sizeof(p2), "%s/configs/c.1/acm.gs0", t->gadget_root);
    (void)symlink(p, p2);
    snprintf(p, sizeof(p), "%s/UDC", t->gadget_root);
    char udc_line[72];
    snprintf(udc_line, sizeof(udc_line), "%s\n", t->udc_name);
    if (!write_text_file(p, udc_line)) {
        t->state = HB_USB_STATE_ERROR;
        hb_log_append(log, now_ms, HB_LOG_WARN, "usb", "failed to bind UDC; non-fatal");
        return false;
    }
    t->gadget_bound = true;
    int fd = open("/dev/ttyGS0", O_RDWR | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
    if (fd >= 0) {
        struct termios tio;
        if (tcgetattr(fd, &tio) == 0) {
            tio.c_iflag = 0; tio.c_oflag = 0; tio.c_lflag = 0;
            tio.c_cflag = CS8 | CREAD | CLOCAL;
            tcsetattr(fd, TCSANOW, &tio);
        }
        t->fd = fd;
        t->owns_fd = true;
        t->state = HB_USB_STATE_READY;
        hb_log_appendf(log, now_ms, HB_LOG_INFO, "usb", "bound acm.gs0 on UDC %s", t->udc_name);
        return true;
    }
    t->state = HB_USB_STATE_WAIT_UDC;
    return true;
#else
    (void)now_ms;
    (void)log;
    t->state = HB_USB_STATE_ERROR;
    return false;
#endif
}

void hb_usb_poll(hb_usb_transport_t *t, hb_proto_ctx_t *proto,
                 uint64_t now_ms, hb_log_ring_t *log)
{
    if (!t || !proto || t->backend == HB_USB_BACKEND_DISABLED || t->state == HB_USB_STATE_ERROR)
        return;

#ifdef __linux__
    if (t->backend == HB_USB_BACKEND_LINUX_ACM && t->state == HB_USB_STATE_WAIT_UDC) {
        if (!t->gadget_bound) {
            (void)hb_usb_init_linux_acm(t, t->gadget_root, now_ms, log);
            return;
        }
        if (t->fd < 0) {
            int fd = open("/dev/ttyGS0", O_RDWR | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
            if (fd >= 0) {
                t->fd = fd;
                t->owns_fd = true;
                t->state = HB_USB_STATE_READY;
                hb_log_append(log, now_ms, HB_LOG_INFO, "usb", "/dev/ttyGS0 opened asynchronously");
            }
            return;
        }
    }
#endif

    if (t->fd < 0)
        return;

    char chunk[256];
    for (int iter = 0; iter < 8; iter++) {
        ssize_t n = read(t->fd, chunk, sizeof(chunk));
        if (n <= 0)
            break;
        for (ssize_t i = 0; i < n; i++) {
            char c = chunk[i];
            if (c == '\r')
                continue;
            if (c == '\n') {
                char resp[HB_PROTO_MAX_RESP];
                if (t->rx_overflow) {
                    snprintf(resp, sizeof(resp),
                             "{\"ok\":false,\"error\":\"ERR_BAD_REQUEST\",\"detail\":\"line too long\"}");
                    t->rx_overflow = false;
                } else {
                    t->rx_buf[t->rx_len] = '\0';
                    (void)hb_proto_handle_line(proto, t->rx_buf, now_ms, resp, sizeof(resp));
                    if (proto->ever_authed)
                        t->state = HB_USB_STATE_AUTHED;
                    else if (proto->handshake_done)
                        t->state = HB_USB_STATE_ATTACHED;
                }
                t->rx_len = 0;
                size_t rlen = strlen(resp);
                if (rlen + 1 < sizeof(resp)) {
                    resp[rlen++] = '\n';
                    (void)write_all_nonblock(t->fd, resp, rlen);
                }
                continue;
            }
            if (t->rx_len + 1 < sizeof(t->rx_buf)) {
                t->rx_buf[t->rx_len++] = c;
            } else {
                t->rx_overflow = true;
            }
        }
    }
    (void)log;
}

void hb_usb_release(hb_usb_transport_t *t, uint64_t now_ms, hb_log_ring_t *log)
{
    if (!t || t->backend == HB_USB_BACKEND_DISABLED)
        return;
    /* Step 1: Close tty/transport fd before unbinding UDC. */
    if (t->fd >= 0) {
        if (t->owns_fd)
            close(t->fd);
        t->fd = -1;
        t->fd_closed_on_release = true;
        hb_log_append(log, now_ms, HB_LOG_INFO, "usb", "closed transport fd");
    }
    /* Step 2: Unbind UDC & remove ConfigFS gadget so Android/HarmonyOS USB takes over cleanly. */
#ifdef __linux__
    if (t->backend == HB_USB_BACKEND_LINUX_ACM && t->gadget_bound) {
        linux_teardown_gadget(t, now_ms, log);
    }
#endif
    if (t->backend == HB_USB_BACKEND_FD_MOCK && t->gadget_bound) {
        t->gadget_bound = false;
        t->gadget_unbound_on_release = true;
        hb_log_append(log, now_ms, HB_LOG_INFO, "usb", "unbound simulated gadget sim-udc0");
    }
    t->state = HB_USB_STATE_DISABLED;
}
