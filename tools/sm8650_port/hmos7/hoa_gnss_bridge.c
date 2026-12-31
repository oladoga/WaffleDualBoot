/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * hoa_gnss_bridge — Halium Android 16 IGnss V3 AIDL <-> HarmonyOS 7 location_host bridge.
 *
 * Runs inside Halium's mount namespace (where /dev/binder maps to android-binder),
 * dynamically loads /system/lib64/libbinder_ndk.so via dlopen/dlsym, connects to
 * Halium's `android.hardware.gnss.IGnss/default`, registers a @VintfStability
 * `android.hardware.gnss.IGnssCallback` binder, and serves HarmonyOS `location_host`
 * over a Linux abstract Unix stream socket (@hoa_gnss_bridge) with SO_PEERCRED
 * UID enforcement (root / location_host UID 1022).
 *
 * Build (ARM64 Android bionic):
 *   aarch64-linux-android34-clang -std=c11 -O2 -fPIE -pie -Wall -Wextra -Werror \
 *       hoa_gnss_bridge.c -ldl -o hoa_gnss_bridge.arm64
 *
 * Host unit tests compile with -DHOA_GNSS_BRIDGE_HOST_TEST and a mock backend.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "gnss_bridge_proto.h"

/* Frozen AOSP V3 AIDL transaction codes (FIRST_CALL_TRANSACTION = 1) */
enum {
    IGNSS_TX_SET_CALLBACK       = 1,
    IGNSS_TX_CLOSE              = 2,
    IGNSS_TX_START              = 14,
    IGNSS_TX_STOP               = 15,
    IGNSS_TX_INJECT_TIME        = 16,
    IGNSS_TX_INJECT_LOCATION    = 17,
    IGNSS_TX_INJECT_BEST_LOC    = 18,
    IGNSS_TX_DELETE_AIDING      = 19,
    IGNSS_TX_SET_POSITION_MODE  = 20,
    IGNSS_TX_START_SV_STATUS    = 23,
    IGNSS_TX_STOP_SV_STATUS     = 24,
    IGNSS_TX_START_NMEA         = 25,
    IGNSS_TX_STOP_NMEA          = 26,
};

enum {
    IGNSS_CB_CAPABILITIES       = 1,
    IGNSS_CB_STATUS             = 2,
    IGNSS_CB_SV_STATUS          = 3,
    IGNSS_CB_LOCATION           = 4,
    IGNSS_CB_NMEA               = 5,
    IGNSS_CB_ACQUIRE_WAKELOCK   = 6,
    IGNSS_CB_RELEASE_WAKELOCK   = 7,
    IGNSS_CB_SET_SYSTEM_INFO    = 8,
    IGNSS_CB_REQUEST_TIME       = 9,
    IGNSS_CB_REQUEST_LOCATION   = 10,
    IGNSS_CB_SIGNAL_TYPE_CAPS   = 11,
};

/* Opaque libbinder_ndk types (zero external Android SDK header dependency) */
typedef struct AIBinder AIBinder;
typedef struct AIBinder_Class AIBinder_Class;
typedef struct AParcel AParcel;
typedef struct AStatus AStatus;
typedef int32_t binder_status_t;
typedef uint32_t transaction_code_t;
typedef uint32_t binder_flags_t;
typedef bool (*AParcel_stringAllocator_t)(void *stringData, int32_t length, char **buffer);
typedef void *(*AIBinder_Class_onCreate_t)(void *args);
typedef void (*AIBinder_Class_onDestroy_t)(void *userData);
typedef binder_status_t (*AIBinder_Class_onTransact_t)(
    AIBinder *binder, transaction_code_t code, const AParcel *in, AParcel *out);

struct BinderNdkApi {
    void *dl;
    AIBinder *(*AServiceManager_checkService)(const char *instance);
    AIBinder *(*AServiceManager_waitForService)(const char *instance);
    void (*ABinderProcess_startThreadPool)(void);
    bool (*ABinderProcess_setThreadPoolMaxThreadCount)(uint32_t numThreads);
    void (*AIBinder_markVintfStability)(AIBinder *binder);
    AIBinder_Class *(*AIBinder_Class_define)(
        const char *interfaceDescriptor,
        AIBinder_Class_onCreate_t onCreate,
        AIBinder_Class_onDestroy_t onDestroy,
        AIBinder_Class_onTransact_t onTransact);
    bool (*AIBinder_associateClass)(AIBinder *binder, const AIBinder_Class *clazz);
    AIBinder *(*AIBinder_new)(const AIBinder_Class *clazz, void *args);
    void (*AIBinder_decStrong)(AIBinder *binder);
    bool (*AIBinder_isAlive)(const AIBinder *binder);
    binder_status_t (*AIBinder_prepareTransaction)(AIBinder *binder, AParcel **in);
    binder_status_t (*AIBinder_transact)(
        AIBinder *binder, transaction_code_t code, AParcel **in, AParcel **out, binder_flags_t flags);
    void (*AParcel_delete)(AParcel *parcel);
    int32_t (*AParcel_getDataPosition)(const AParcel *parcel);
    binder_status_t (*AParcel_setDataPosition)(const AParcel *parcel, int32_t position);
    binder_status_t (*AParcel_writeStrongBinder)(AParcel *parcel, AIBinder *binder);
    binder_status_t (*AParcel_writeInt32)(AParcel *parcel, int32_t val);
    binder_status_t (*AParcel_writeInt64)(AParcel *parcel, int64_t val);
    binder_status_t (*AParcel_writeDouble)(AParcel *parcel, double val);
    binder_status_t (*AParcel_writeBool)(AParcel *parcel, bool val);
    binder_status_t (*AParcel_readInt32)(const AParcel *parcel, int32_t *val);
    binder_status_t (*AParcel_readInt64)(const AParcel *parcel, int64_t *val);
    binder_status_t (*AParcel_readFloat)(const AParcel *parcel, float *val);
    binder_status_t (*AParcel_readDouble)(const AParcel *parcel, double *val);
    binder_status_t (*AParcel_readBool)(const AParcel *parcel, bool *val);
    binder_status_t (*AParcel_readString)(
        const AParcel *parcel, void *stringData, AParcel_stringAllocator_t allocator);
    binder_status_t (*AParcel_readStatusHeader)(const AParcel *parcel, AStatus **status);
    binder_status_t (*AParcel_writeStatusHeader)(AParcel *parcel, const AStatus *status);
    AStatus *(*AStatus_newOk)(void);
    bool (*AStatus_isOk)(const AStatus *status);
    int32_t (*AStatus_getExceptionCode)(const AStatus *status);
    int32_t (*AStatus_getServiceSpecificError)(const AStatus *status);
    binder_status_t (*AStatus_getStatus)(const AStatus *status);
    void (*AStatus_delete)(AStatus *status);
};

struct HoaGnssBridgeState {
    /* Lock hierarchy: tx_mu (outgoing IGnss binder calls, never taken by
     * binder callbacks) -> mu (state snapshot + socket TX, never held across
     * any AIBinder_transact so synchronous IGnssCallback re-entrancy cannot
     * deadlock). */
    pthread_mutex_t tx_mu;
    pthread_mutex_t mu;
    int client_fd;
    uint32_t tx_seq;
    bool ignss_ready;
    bool callback_set;
    bool started;
    uint32_t ohos_caps;
    uint32_t android_caps;
    uint32_t last_status;
    uint32_t cb_count;
    int32_t last_binder_err;
    struct BinderNdkApi b;
    AIBinder_Class *ignss_cls;
    AIBinder_Class *cb_cls;
    AIBinder *ignss;
    AIBinder *cb_binder;
};

static struct HoaGnssBridgeState g_st = {
    .tx_mu = PTHREAD_MUTEX_INITIALIZER,
    .mu = PTHREAD_MUTEX_INITIALIZER,
    .client_fd = -1,
};

static void bridge_log(const char *msg, int val)
{
    int fd = open("/dev/kmsg", O_WRONLY | O_CLOEXEC);
    char buf[192];
    int n = snprintf(buf, sizeof(buf), "<6>hoa_gnss_bridge: %s (%d)\n", msg, val);
    if (n > 0) {
        if (fd >= 0) {
            ssize_t r = write(fd, buf, (size_t)n);
            (void)r;
            close(fd);
        }
        fprintf(stderr, "hoa_gnss_bridge: %s (%d)\n", msg, val);
    }
}

static void bridge_push_event(uint16_t type, const void *payload, uint32_t len)
{
    pthread_mutex_lock(&g_st.mu);
    int cfd = g_st.client_fd;
    uint32_t seq = ++g_st.tx_seq;
    if (cfd >= 0) {
        if (hoa_gnss_send_msg(cfd, type, seq, payload, len) != 0) {
            close(cfd);
            g_st.client_fd = -1;
        }
    }
    pthread_mutex_unlock(&g_st.mu);
}

#ifndef HOA_GNSS_BRIDGE_HOST_TEST

struct StrBuf {
    char *dst;
    size_t cap;
    size_t len;
};

static bool str_alloc_cb(void *data, int32_t length, char **buffer)
{
    struct StrBuf *sb = (struct StrBuf *)data;
    if (length <= 0 || !sb || !sb->dst || sb->cap == 0) {
        *buffer = NULL;
        return false;
    }
    if ((size_t)length > sb->cap) {
        /* Allocate temporary buffer only if oversized, else reject cleanly */
        *buffer = NULL;
        return false;
    }
    *buffer = sb->dst;
    sb->len = (size_t)(length - 1);
    return true;
}

static void *noop_on_create(void *args) { return args; }
static void noop_on_destroy(void *userData) { (void)userData; }

static binder_status_t ignss_dummy_tx(
    AIBinder *b, transaction_code_t c, const AParcel *i, AParcel *o)
{
    (void)b; (void)c; (void)i; (void)o;
    return -ENOSYS;
}

static int load_binder_ndk(struct BinderNdkApi *b)
{
    memset(b, 0, sizeof(*b));
    b->dl = dlopen("/system/lib64/libbinder_ndk.so", RTLD_NOW | RTLD_LOCAL);
    if (!b->dl) b->dl = dlopen("libbinder_ndk.so", RTLD_NOW | RTLD_LOCAL);
    if (!b->dl) return -ENOENT;

#define LOAD_SYM(name)                                      \
    do {                                                    \
        *(void **)(&b->name) = dlsym(b->dl, #name);         \
        if (!b->name) {                                     \
            bridge_log("missing libbinder_ndk sym " #name, -1); \
            return -ENOSYS;                                 \
        }                                                   \
    } while (0)

    LOAD_SYM(AServiceManager_checkService);
    LOAD_SYM(AServiceManager_waitForService);
    LOAD_SYM(ABinderProcess_startThreadPool);
    LOAD_SYM(ABinderProcess_setThreadPoolMaxThreadCount);
    LOAD_SYM(AIBinder_markVintfStability);
    LOAD_SYM(AIBinder_Class_define);
    LOAD_SYM(AIBinder_associateClass);
    LOAD_SYM(AIBinder_new);
    LOAD_SYM(AIBinder_decStrong);
    LOAD_SYM(AIBinder_isAlive);
    LOAD_SYM(AIBinder_prepareTransaction);
    LOAD_SYM(AIBinder_transact);
    LOAD_SYM(AParcel_delete);
    LOAD_SYM(AParcel_getDataPosition);
    LOAD_SYM(AParcel_setDataPosition);
    LOAD_SYM(AParcel_writeStrongBinder);
    LOAD_SYM(AParcel_writeInt32);
    LOAD_SYM(AParcel_writeInt64);
    LOAD_SYM(AParcel_writeDouble);
    LOAD_SYM(AParcel_writeBool);
    LOAD_SYM(AParcel_readInt32);
    LOAD_SYM(AParcel_readInt64);
    LOAD_SYM(AParcel_readFloat);
    LOAD_SYM(AParcel_readDouble);
    LOAD_SYM(AParcel_readBool);
    LOAD_SYM(AParcel_readString);
    LOAD_SYM(AParcel_readStatusHeader);
    LOAD_SYM(AParcel_writeStatusHeader);
    LOAD_SYM(AStatus_newOk);
    LOAD_SYM(AStatus_isOk);
    LOAD_SYM(AStatus_getExceptionCode);
    LOAD_SYM(AStatus_getServiceSpecificError);
    LOAD_SYM(AStatus_getStatus);
    LOAD_SYM(AStatus_delete);
#undef LOAD_SYM
    return 0;
}

static int parse_gnss_location(const struct BinderNdkApi *b, const AParcel *in,
                               struct HoaGnssLocationMsg *out)
{
    memset(out, 0, sizeof(*out));
    int32_t present = 0;
    if (b->AParcel_readInt32(in, &present) != 0 || present == 0) return -EINVAL;
    int32_t start = b->AParcel_getDataPosition(in);
    int32_t psize = 0;
    if (b->AParcel_readInt32(in, &psize) != 0 || psize < 4) return -EINVAL;

    int32_t aflags = 0;
    double lat = 0, lon = 0, alt = 0, spd = 0, brg = 0;
    double hacc = 0, vacc = 0, sacc = 0, bacc = 0;
    int64_t ts_ms = 0;

    if (b->AParcel_readInt32(in, &aflags) != 0) goto done;
    if (b->AParcel_readDouble(in, &lat) != 0) goto done;
    if (b->AParcel_readDouble(in, &lon) != 0) goto done;
    if (b->AParcel_readDouble(in, &alt) != 0) goto done;
    if (b->AParcel_readDouble(in, &spd) != 0) goto done;
    if (b->AParcel_readDouble(in, &brg) != 0) goto done;
    if (b->AParcel_readDouble(in, &hacc) != 0) goto done;
    if (b->AParcel_readDouble(in, &vacc) != 0) goto done;
    if (b->AParcel_readDouble(in, &sacc) != 0) goto done;
    if (b->AParcel_readDouble(in, &bacc) != 0) goto done;
    if (b->AParcel_readInt64(in, &ts_ms) != 0) goto done;

    int32_t er_flags = 0;
    int64_t er_ts_ns = 0;
    double er_unc_ns = 0;
    if (b->AParcel_getDataPosition(in) - start < psize) {
        int32_t er_present = 0;
        if (b->AParcel_readInt32(in, &er_present) == 0 && er_present != 0) {
            int32_t er_start = b->AParcel_getDataPosition(in);
            int32_t er_size = 0;
            if (b->AParcel_readInt32(in, &er_size) == 0 && er_size >= 4) {
                (void)b->AParcel_readInt32(in, &er_flags);
                (void)b->AParcel_readInt64(in, &er_ts_ns);
                (void)b->AParcel_readDouble(in, &er_unc_ns);
                (void)b->AParcel_setDataPosition(in, er_start + er_size);
            }
        }
    }

    out->ohos_validity = hoa_gnss_android_loc_flags_to_ohos((uint32_t)aflags, (uint32_t)er_flags);
    out->latitude = lat;
    out->longitude = lon;
    out->altitude = alt;
    out->speed = (float)spd;
    out->bearing = (float)brg;
    out->horizontal_accuracy = (float)hacc;
    out->vertical_accuracy = (float)vacc;
    out->speed_accuracy = (float)sacc;
    out->bearing_accuracy = (float)bacc;
    out->time_for_fix_ms = ts_ms;
    out->time_since_boot_ns = er_ts_ns;
    out->time_uncertainty_ns = (int64_t)er_unc_ns;

done:
    (void)b->AParcel_setDataPosition(in, start + psize);
    return 0;
}

static binder_status_t gnss_callback_on_transact(
    AIBinder *binder, transaction_code_t code, const AParcel *in, AParcel *out)
{
    (void)binder;
    const struct BinderNdkApi *b = &g_st.b;

    pthread_mutex_lock(&g_st.mu);
    g_st.cb_count++;
    pthread_mutex_unlock(&g_st.mu);

    switch (code) {
    case IGNSS_CB_CAPABILITIES: {
        int32_t acaps = 0;
        if (b->AParcel_readInt32(in, &acaps) == 0) {
            struct HoaGnssCapsMsg msg;
            msg.android_caps = (uint32_t)acaps;
            msg.ohos_caps = hoa_gnss_android_caps_to_ohos((uint32_t)acaps);
            pthread_mutex_lock(&g_st.mu);
            g_st.android_caps = msg.android_caps;
            g_st.ohos_caps = msg.ohos_caps;
            pthread_mutex_unlock(&g_st.mu);
            bridge_log("gnssSetCapabilitiesCb", acaps);
            bridge_push_event(HOA_GNSS_EVT_CAPABILITIES, &msg, sizeof(msg));
        }
        break;
    }
    case IGNSS_CB_STATUS: {
        int32_t st = 0;
        if (b->AParcel_readInt32(in, &st) == 0) {
            struct HoaGnssStatusMsg msg = { .status = (uint32_t)st };
            pthread_mutex_lock(&g_st.mu);
            g_st.last_status = (uint32_t)st;
            pthread_mutex_unlock(&g_st.mu);
            bridge_push_event(HOA_GNSS_EVT_STATUS, &msg, sizeof(msg));
        }
        break;
    }
    case IGNSS_CB_SV_STATUS: {
        int32_t cnt = 0;
        if (b->AParcel_readInt32(in, &cnt) == 0 && cnt >= 0) {
            struct HoaGnssSvStatusMsg msg;
            memset(&msg, 0, sizeof(msg));
            for (int32_t i = 0; i < cnt; ++i) {
                int32_t present = 0;
                if (b->AParcel_readInt32(in, &present) != 0) break;
                if (present == 0) continue;
                int32_t start = b->AParcel_getDataPosition(in);
                int32_t psize = 0;
                if (b->AParcel_readInt32(in, &psize) != 0 || psize < 4) break;
                int32_t svid = 0, ctype = 0, svflag = 0;
                float cn0 = 0, bb_cn0 = 0, elev = 0, azim = 0;
                int64_t freq = 0;
                (void)b->AParcel_readInt32(in, &svid);
                (void)b->AParcel_readInt32(in, &ctype);
                (void)b->AParcel_readFloat(in, &cn0);
                (void)b->AParcel_readFloat(in, &bb_cn0);
                (void)b->AParcel_readFloat(in, &elev);
                (void)b->AParcel_readFloat(in, &azim);
                (void)b->AParcel_readInt64(in, &freq);
                (void)b->AParcel_readInt32(in, &svflag);
                (void)b->AParcel_setDataPosition(in, start + psize);
                if (msg.count < HOA_GNSS_MAX_SVS) {
                    struct HoaGnssSvItem *it = &msg.svs[msg.count++];
                    it->svid = (int16_t)svid;
                    it->constellation = (uint16_t)ctype;
                    it->cn0_dbhz = cn0;
                    it->elevation_deg = elev;
                    it->azimuth_deg = azim;
                    it->carrier_freq_hz = (float)freq;
                    it->additional_info = (uint32_t)(svflag & 0x0Fu);
                }
            }
            bridge_push_event(HOA_GNSS_EVT_SV_STATUS, &msg,
                              (uint32_t)(sizeof(uint32_t) + msg.count * sizeof(struct HoaGnssSvItem)));
        }
        break;
    }
    case IGNSS_CB_LOCATION: {
        struct HoaGnssLocationMsg msg;
        if (parse_gnss_location(b, in, &msg) == 0) {
            bridge_push_event(HOA_GNSS_EVT_LOCATION, &msg, sizeof(msg));
        }
        break;
    }
    case IGNSS_CB_NMEA: {
        int64_t ts = 0;
        struct HoaGnssNmeaMsg msg;
        memset(&msg, 0, sizeof(msg));
        struct StrBuf sb = { .dst = msg.sentence, .cap = sizeof(msg.sentence), .len = 0 };
        if (b->AParcel_readInt64(in, &ts) == 0 &&
            b->AParcel_readString(in, &sb, str_alloc_cb) == 0) {
            msg.timestamp_ms = ts;
            msg.length = (uint32_t)sb.len;
            bridge_push_event(HOA_GNSS_EVT_NMEA, &msg, sizeof(msg));
        }
        break;
    }
    case IGNSS_CB_REQUEST_TIME:
        bridge_push_event(HOA_GNSS_EVT_REQUEST_TIME, NULL, 0);
        break;
    case IGNSS_CB_REQUEST_LOCATION:
        bridge_push_event(HOA_GNSS_EVT_REQUEST_LOC, NULL, 0);
        break;
    default:
        break;
    }

    AStatus *ok = b->AStatus_newOk();
    binder_status_t st = b->AParcel_writeStatusHeader(out, ok);
    b->AStatus_delete(ok);
    return st;
}

static int check_reply_status(const struct BinderNdkApi *b, AParcel *reply)
{
    if (!reply) return -EIO;
    AStatus *st = NULL;
    binder_status_t bs = b->AParcel_readStatusHeader(reply, &st);
    if (bs != 0 || !st) {
        if (st) b->AStatus_delete(st);
        return (bs < 0) ? bs : -EIO;
    }
    int rc = 0;
    if (!b->AStatus_isOk(st)) {
        int32_t ex = b->AStatus_getExceptionCode(st);
        int32_t sse = b->AStatus_getServiceSpecificError(st);
        binder_status_t raw = b->AStatus_getStatus(st);
        rc = (sse != 0) ? -abs(sse) : (ex != 0 ? -abs(ex) : (raw != 0 ? raw : -EIO));
    }
    b->AStatus_delete(st);
    return rc;
}

static void set_binder_err(int32_t err)
{
    pthread_mutex_lock(&g_st.mu);
    g_st.last_binder_err = err;
    pthread_mutex_unlock(&g_st.mu);
}

static int ensure_ignss_locked(void)
{
    struct BinderNdkApi *b = &g_st.b;
    if (!b->dl) return -ENOSYS;
    if (g_st.ignss && b->AIBinder_isAlive(g_st.ignss)) {
        return 0;
    }
    if (g_st.ignss) {
        b->AIBinder_decStrong(g_st.ignss);
        g_st.ignss = NULL;
    }
    pthread_mutex_lock(&g_st.mu);
    g_st.ignss_ready = false;
    g_st.callback_set = false;
    g_st.started = false;
    pthread_mutex_unlock(&g_st.mu);

    AIBinder *svc = b->AServiceManager_checkService("android.hardware.gnss.IGnss/default");
    if (!svc) return -EAGAIN;
    if (!b->AIBinder_associateClass(svc, g_st.ignss_cls)) {
        b->AIBinder_decStrong(svc);
        return -EINVAL;
    }
    g_st.ignss = svc;
    pthread_mutex_lock(&g_st.mu);
    g_st.ignss_ready = true;
    pthread_mutex_unlock(&g_st.mu);
    bridge_log("connected android.hardware.gnss.IGnss/default", 1);
    return 0;
}

static int call_simple_void(uint32_t tx_code)
{
    struct BinderNdkApi *b = &g_st.b;
    AParcel *in = NULL, *out = NULL;
    binder_status_t bs = b->AIBinder_prepareTransaction(g_st.ignss, &in);
    if (bs != 0) return bs;
    bs = b->AIBinder_transact(g_st.ignss, tx_code, &in, &out, 0);
    if (bs != 0) {
        if (out) b->AParcel_delete(out);
        set_binder_err(bs);
        return bs;
    }
    int rc = check_reply_status(b, out);
    b->AParcel_delete(out);
    set_binder_err(rc);
    return rc;
}

static int backend_enable(void)
{
    int rc = ensure_ignss_locked();
    if (rc != 0) return rc;
    struct BinderNdkApi *b = &g_st.b;
    AParcel *in = NULL, *out = NULL;
    binder_status_t bs = b->AIBinder_prepareTransaction(g_st.ignss, &in);
    if (bs != 0) return bs;
    bs = b->AParcel_writeStrongBinder(in, g_st.cb_binder);
    if (bs != 0) { b->AParcel_delete(in); return bs; }
    bs = b->AIBinder_transact(g_st.ignss, IGNSS_TX_SET_CALLBACK, &in, &out, 0);
    if (bs != 0) {
        if (out) b->AParcel_delete(out);
        set_binder_err(bs);
        return bs;
    }
    rc = check_reply_status(b, out);
    b->AParcel_delete(out);
    pthread_mutex_lock(&g_st.mu);
    g_st.last_binder_err = rc;
    if (rc == 0) g_st.callback_set = true;
    pthread_mutex_unlock(&g_st.mu);
    if (rc == 0) {
        bridge_log("IGnss.setCallback ok", 0);
    }
    return rc;
}

static int backend_disable(void)
{
    int rc = ensure_ignss_locked();
    if (rc != 0) return rc;
    pthread_mutex_lock(&g_st.mu);
    bool was_started = g_st.started;
    pthread_mutex_unlock(&g_st.mu);
    if (was_started) {
        (void)call_simple_void(IGNSS_TX_STOP);
        (void)call_simple_void(IGNSS_TX_STOP_SV_STATUS);
        (void)call_simple_void(IGNSS_TX_STOP_NMEA);
        pthread_mutex_lock(&g_st.mu);
        g_st.started = false;
        pthread_mutex_unlock(&g_st.mu);
    }
    rc = call_simple_void(IGNSS_TX_CLOSE);
    pthread_mutex_lock(&g_st.mu);
    g_st.callback_set = false;
    pthread_mutex_unlock(&g_st.mu);
    return rc;
}

static int backend_inject_time(const struct HoaGnssInjectTimeCmd *cmd);

static void auto_inject_system_time_locked(void)
{
    struct timespec rt, bt;
    if (clock_gettime(CLOCK_REALTIME, &rt) != 0) return;
    int64_t time_ms = (int64_t)rt.tv_sec * 1000LL + (int64_t)rt.tv_nsec / 1000000LL;
    /* Only inject when system clock has synced past 2023-11-14 (avoid 1970 epoch) */
    if (time_ms < 1700000000000LL) return;
    int64_t ref_ms = 0;
#ifdef CLOCK_BOOTTIME
    if (clock_gettime(CLOCK_BOOTTIME, &bt) == 0) {
        ref_ms = (int64_t)bt.tv_sec * 1000LL + (int64_t)bt.tv_nsec / 1000000LL;
    } else
#endif
    if (clock_gettime(CLOCK_MONOTONIC, &bt) == 0) {
        ref_ms = (int64_t)bt.tv_sec * 1000LL + (int64_t)bt.tv_nsec / 1000000LL;
    }
    struct HoaGnssInjectTimeCmd tcmd = {
        .time_ms = time_ms,
        .time_ref_ms = ref_ms,
        .uncertainty_ms = 2000,
        .reserved = 0,
    };
    int irc = backend_inject_time(&tcmd);
    bridge_log("IGnss.autoInjectTime", irc);
}

static int backend_start(void)
{
    int rc = ensure_ignss_locked();
    if (rc != 0) return rc;
    pthread_mutex_lock(&g_st.mu);
    bool cb_set = g_st.callback_set;
    pthread_mutex_unlock(&g_st.mu);
    if (!cb_set) {
        rc = backend_enable();
        if (rc != 0) return rc;
    }
    auto_inject_system_time_locked();
    rc = call_simple_void(IGNSS_TX_START);
    if (rc == 0) {
        pthread_mutex_lock(&g_st.mu);
        g_st.started = true;
        pthread_mutex_unlock(&g_st.mu);
        (void)call_simple_void(IGNSS_TX_START_SV_STATUS);
        (void)call_simple_void(IGNSS_TX_START_NMEA);
    }
    return rc;
}

static int backend_stop(void)
{
    int rc = ensure_ignss_locked();
    if (rc != 0) return rc;
    (void)call_simple_void(IGNSS_TX_STOP_NMEA);
    (void)call_simple_void(IGNSS_TX_STOP_SV_STATUS);
    rc = call_simple_void(IGNSS_TX_STOP);
    pthread_mutex_lock(&g_st.mu);
    g_st.started = false;
    pthread_mutex_unlock(&g_st.mu);
    return rc;
}

static int backend_set_mode(const struct HoaGnssModeCmd *cmd)
{
    int rc = ensure_ignss_locked();
    if (rc != 0) return rc;
    struct BinderNdkApi *b = &g_st.b;
    AParcel *in = NULL, *out = NULL;
    binder_status_t bs = b->AIBinder_prepareTransaction(g_st.ignss, &in);
    if (bs != 0) return bs;
    /* PositionModeOptions parcelable (non-null flag + size prefix + 6 fields) */
    (void)b->AParcel_writeInt32(in, 1);
    int32_t start = b->AParcel_getDataPosition(in);
    (void)b->AParcel_writeInt32(in, 0);
    (void)b->AParcel_writeInt32(in, (int32_t)cmd->mode);
    (void)b->AParcel_writeInt32(in, (int32_t)cmd->recurrence);
    (void)b->AParcel_writeInt32(in, (int32_t)cmd->min_interval_ms);
    (void)b->AParcel_writeInt32(in, (int32_t)cmd->pref_accuracy_m);
    (void)b->AParcel_writeInt32(in, (int32_t)cmd->pref_time_ms);
    (void)b->AParcel_writeBool(in, cmd->low_power_mode != 0);
    int32_t end = b->AParcel_getDataPosition(in);
    (void)b->AParcel_setDataPosition(in, start);
    (void)b->AParcel_writeInt32(in, end - start);
    (void)b->AParcel_setDataPosition(in, end);

    bs = b->AIBinder_transact(g_st.ignss, IGNSS_TX_SET_POSITION_MODE, &in, &out, 0);
    if (bs != 0) {
        if (out) b->AParcel_delete(out);
        set_binder_err(bs);
        return bs;
    }
    rc = check_reply_status(b, out);
    b->AParcel_delete(out);
    set_binder_err(rc);
    return rc;
}

static int backend_inject_time(const struct HoaGnssInjectTimeCmd *cmd)
{
    int rc = ensure_ignss_locked();
    if (rc != 0) return rc;
    struct BinderNdkApi *b = &g_st.b;
    AParcel *in = NULL, *out = NULL;
    binder_status_t bs = b->AIBinder_prepareTransaction(g_st.ignss, &in);
    if (bs != 0) return bs;
    (void)b->AParcel_writeInt64(in, cmd->time_ms);
    (void)b->AParcel_writeInt64(in, cmd->time_ref_ms);
    (void)b->AParcel_writeInt32(in, cmd->uncertainty_ms);
    bs = b->AIBinder_transact(g_st.ignss, IGNSS_TX_INJECT_TIME, &in, &out, 0);
    if (bs != 0) {
        if (out) b->AParcel_delete(out);
        set_binder_err(bs);
        return bs;
    }
    rc = check_reply_status(b, out);
    b->AParcel_delete(out);
    set_binder_err(rc);
    return rc;
}

static int backend_inject_location(const struct HoaGnssLocationMsg *loc)
{
    int rc = ensure_ignss_locked();
    if (rc != 0) return rc;
    struct BinderNdkApi *b = &g_st.b;
    AParcel *in = NULL, *out = NULL;
    binder_status_t bs = b->AIBinder_prepareTransaction(g_st.ignss, &in);
    if (bs != 0) return bs;
    /* GnssLocation parcelable */
    (void)b->AParcel_writeInt32(in, 1);
    int32_t start = b->AParcel_getDataPosition(in);
    (void)b->AParcel_writeInt32(in, 0);
    (void)b->AParcel_writeInt32(in, (int32_t)hoa_gnss_ohos_loc_flags_to_android(loc->ohos_validity));
    (void)b->AParcel_writeDouble(in, loc->latitude);
    (void)b->AParcel_writeDouble(in, loc->longitude);
    (void)b->AParcel_writeDouble(in, loc->altitude);
    (void)b->AParcel_writeDouble(in, (double)loc->speed);
    (void)b->AParcel_writeDouble(in, (double)loc->bearing);
    (void)b->AParcel_writeDouble(in, (double)loc->horizontal_accuracy);
    (void)b->AParcel_writeDouble(in, (double)loc->vertical_accuracy);
    (void)b->AParcel_writeDouble(in, (double)loc->speed_accuracy);
    (void)b->AParcel_writeDouble(in, (double)loc->bearing_accuracy);
    (void)b->AParcel_writeInt64(in, loc->time_for_fix_ms);
    /* ElapsedRealtime nested parcelable */
    (void)b->AParcel_writeInt32(in, 1);
    int32_t er_start = b->AParcel_getDataPosition(in);
    (void)b->AParcel_writeInt32(in, 0);
    int32_t er_flags = 0;
    if (loc->ohos_validity & (1u << 10)) er_flags |= 1;
    if (loc->ohos_validity & (1u << 11)) er_flags |= 2;
    (void)b->AParcel_writeInt32(in, er_flags);
    (void)b->AParcel_writeInt64(in, loc->time_since_boot_ns);
    (void)b->AParcel_writeDouble(in, (double)loc->time_uncertainty_ns);
    int32_t er_end = b->AParcel_getDataPosition(in);
    (void)b->AParcel_setDataPosition(in, er_start);
    (void)b->AParcel_writeInt32(in, er_end - er_start);
    (void)b->AParcel_setDataPosition(in, er_end);

    int32_t end = b->AParcel_getDataPosition(in);
    (void)b->AParcel_setDataPosition(in, start);
    (void)b->AParcel_writeInt32(in, end - start);
    (void)b->AParcel_setDataPosition(in, end);

    uint32_t tx = loc->is_best_location ? IGNSS_TX_INJECT_BEST_LOC : IGNSS_TX_INJECT_LOCATION;
    bs = b->AIBinder_transact(g_st.ignss, tx, &in, &out, 0);
    if (bs != 0) {
        if (out) b->AParcel_delete(out);
        set_binder_err(bs);
        return bs;
    }
    rc = check_reply_status(b, out);
    b->AParcel_delete(out);
    set_binder_err(rc);
    return rc;
}

static int backend_delete_aiding(uint32_t flags)
{
    int rc = ensure_ignss_locked();
    if (rc != 0) return rc;
    struct BinderNdkApi *b = &g_st.b;
    AParcel *in = NULL, *out = NULL;
    binder_status_t bs = b->AIBinder_prepareTransaction(g_st.ignss, &in);
    if (bs != 0) return bs;
    (void)b->AParcel_writeInt32(in, (int32_t)(flags & 0xFFFFu));
    bs = b->AIBinder_transact(g_st.ignss, IGNSS_TX_DELETE_AIDING, &in, &out, 0);
    if (bs != 0) {
        if (out) b->AParcel_delete(out);
        set_binder_err(bs);
        return bs;
    }
    rc = check_reply_status(b, out);
    b->AParcel_delete(out);
    set_binder_err(rc);
    return rc;
}

static int backend_init(void)
{
    int rc = load_binder_ndk(&g_st.b);
    if (rc != 0) return rc;
    g_st.b.ABinderProcess_setThreadPoolMaxThreadCount(4);
    g_st.b.ABinderProcess_startThreadPool();
    g_st.ignss_cls = g_st.b.AIBinder_Class_define(
        "android.hardware.gnss.IGnss", noop_on_create, noop_on_destroy, ignss_dummy_tx);
    g_st.cb_cls = g_st.b.AIBinder_Class_define(
        "android.hardware.gnss.IGnssCallback", noop_on_create, noop_on_destroy, gnss_callback_on_transact);
    if (!g_st.ignss_cls || !g_st.cb_cls) return -ENOMEM;
    g_st.cb_binder = g_st.b.AIBinder_new(g_st.cb_cls, NULL);
    if (!g_st.cb_binder) return -ENOMEM;
    g_st.b.AIBinder_markVintfStability(g_st.cb_binder);
    /* Best-effort initial bind (non-fatal if IGnss starts later) */
    pthread_mutex_lock(&g_st.tx_mu);
    (void)ensure_ignss_locked();
    pthread_mutex_unlock(&g_st.tx_mu);
    return 0;
}

#else
/* Host unit-test mock backend hooks provided by test harness */
extern int backend_init(void);
extern int ensure_ignss_locked(void);
extern int backend_enable(void);
extern int backend_disable(void);
extern int backend_start(void);
extern int backend_stop(void);
extern int backend_set_mode(const struct HoaGnssModeCmd *cmd);
extern int backend_inject_time(const struct HoaGnssInjectTimeCmd *cmd);
extern int backend_inject_location(const struct HoaGnssLocationMsg *loc);
extern int backend_delete_aiding(uint32_t flags);
#endif

static void handle_command(int cfd, const struct HoaGnssHdr *hdr, const uint8_t *payload)
{
    struct HoaGnssAckMsg ack = { .cmd_type = hdr->type, .rc = 0 };

    if (hdr->type == HOA_GNSS_CMD_PING) {
        struct HoaGnssPongMsg pong;
        pthread_mutex_lock(&g_st.tx_mu);
        (void)ensure_ignss_locked();
        pthread_mutex_unlock(&g_st.tx_mu);

        pthread_mutex_lock(&g_st.mu);
        pong.ignss_ready = g_st.ignss_ready ? 1u : 0u;
        pong.callback_set = g_st.callback_set ? 1u : 0u;
        pong.started = g_st.started ? 1u : 0u;
        pong.ohos_caps = g_st.ohos_caps;
        pong.android_caps = g_st.android_caps;
        pong.last_status = g_st.last_status;
        pong.cb_count = g_st.cb_count;
        pong.last_binder_err = g_st.last_binder_err;
        (void)hoa_gnss_send_msg(cfd, HOA_GNSS_EVT_PONG, hdr->seq, &pong, sizeof(pong));
        pthread_mutex_unlock(&g_st.mu);
        return;
    }

    pthread_mutex_lock(&g_st.tx_mu);
    switch (hdr->type) {
    case HOA_GNSS_CMD_ENABLE:
        ack.rc = backend_enable();
        break;
    case HOA_GNSS_CMD_DISABLE:
        ack.rc = backend_disable();
        break;
    case HOA_GNSS_CMD_START:
        ack.rc = backend_start();
        break;
    case HOA_GNSS_CMD_STOP:
        ack.rc = backend_stop();
        break;
    case HOA_GNSS_CMD_SET_MODE:
        if (hdr->len == sizeof(struct HoaGnssModeCmd)) {
            struct HoaGnssModeCmd cmd;
            memcpy(&cmd, payload, sizeof(cmd));
            ack.rc = backend_set_mode(&cmd);
        } else {
            ack.rc = -EINVAL;
        }
        break;
    case HOA_GNSS_CMD_INJECT_TIME:
        if (hdr->len == sizeof(struct HoaGnssInjectTimeCmd)) {
            struct HoaGnssInjectTimeCmd cmd;
            memcpy(&cmd, payload, sizeof(cmd));
            ack.rc = backend_inject_time(&cmd);
        } else {
            ack.rc = -EINVAL;
        }
        break;
    case HOA_GNSS_CMD_INJECT_LOCATION:
        if (hdr->len == sizeof(struct HoaGnssLocationMsg)) {
            struct HoaGnssLocationMsg loc;
            memcpy(&loc, payload, sizeof(loc));
            ack.rc = backend_inject_location(&loc);
        } else {
            ack.rc = -EINVAL;
        }
        break;
    case HOA_GNSS_CMD_DELETE_AIDING:
        if (hdr->len == sizeof(struct HoaGnssDeleteAidingCmd)) {
            struct HoaGnssDeleteAidingCmd cmd;
            memcpy(&cmd, payload, sizeof(cmd));
            ack.rc = backend_delete_aiding(cmd.flags);
        } else {
            ack.rc = -EINVAL;
        }
        break;
    default:
        ack.rc = -ENOSYS;
        break;
    }
    pthread_mutex_unlock(&g_st.tx_mu);

    pthread_mutex_lock(&g_st.mu);
    (void)hoa_gnss_send_msg(cfd, HOA_GNSS_EVT_ACK, hdr->seq, &ack, sizeof(ack));
    if (hdr->type == HOA_GNSS_CMD_ENABLE && ack.rc == 0 && g_st.android_caps != 0) {
        struct HoaGnssCapsMsg cm = {
            .ohos_caps = g_st.ohos_caps,
            .android_caps = g_st.android_caps,
        };
        (void)hoa_gnss_send_msg(cfd, HOA_GNSS_EVT_CAPABILITIES, ++g_st.tx_seq, &cm, sizeof(cm));
    }
    pthread_mutex_unlock(&g_st.mu);
}

static int serve_loop(const char *sock_path, bool single_client)
{
    int lfd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (lfd < 0) return -errno;
    struct sockaddr_un addr;
    socklen_t addrlen = 0;
    int frc = hoa_gnss_fill_sockaddr(sock_path, &addr, &addrlen);
    if (frc != 0) {
        close(lfd);
        return frc;
    }
    if (sock_path[0] != '@') {
        unlink(sock_path);
    }
    if (bind(lfd, (struct sockaddr *)&addr, addrlen) != 0) {
        int e = -errno;
        close(lfd);
        return e;
    }
    if (sock_path[0] != '@') {
        (void)chmod(sock_path, 0666);
    }
    if (listen(lfd, 4) != 0) {
        int e = -errno;
        close(lfd);
        return e;
    }
    bridge_log("listening", lfd);

    uint8_t payload[HOA_GNSS_MAX_PAYLOAD];
    for (;;) {
        int cfd = accept(lfd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            break;
        }
#if defined(__linux__) && !defined(HOA_GNSS_BRIDGE_HOST_TEST)
        struct ucred cred;
        socklen_t clen = sizeof(cred);
        if (getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) != 0 ||
            (cred.uid != 0 && cred.uid != HOA_GNSS_LOCATION_HOST_UID)) {
            bridge_log("rejected unauthorized peer uid", (int)cred.uid);
            close(cfd);
            continue;
        }
#endif
        pthread_mutex_lock(&g_st.mu);
        if (g_st.client_fd >= 0) close(g_st.client_fd);
        g_st.client_fd = cfd;
        pthread_mutex_unlock(&g_st.mu);

        struct HoaGnssHdr hdr;
        while (hoa_gnss_recv_msg(cfd, &hdr, payload, sizeof(payload)) == 0) {
            handle_command(cfd, &hdr, payload);
        }

        pthread_mutex_lock(&g_st.mu);
        if (g_st.client_fd == cfd) g_st.client_fd = -1;
        bool need_stop = g_st.started;
        pthread_mutex_unlock(&g_st.mu);
        if (need_stop) {
            pthread_mutex_lock(&g_st.tx_mu);
            (void)backend_stop();
            pthread_mutex_unlock(&g_st.tx_mu);
        }
        close(cfd);
        if (single_client) break;
    }
    close(lfd);
    return 0;
}

#ifndef HOA_GNSS_BRIDGE_HOST_TEST
static int ping_client_mode(const char *sock_path)
{
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        printf("HOA_GNSS_PING err_socket=%d\n", -errno);
        return 1;
    }
    struct sockaddr_un addr;
    socklen_t addrlen = 0;
    int rc = hoa_gnss_fill_sockaddr(sock_path, &addr, &addrlen);
    if (rc != 0 || connect(fd, (struct sockaddr *)&addr, addrlen) != 0) {
        printf("HOA_GNSS_PING err_connect=%d\n", rc != 0 ? rc : -errno);
        close(fd);
        return 2;
    }
    rc = hoa_gnss_send_msg(fd, HOA_GNSS_CMD_PING, 1, NULL, 0);
    struct HoaGnssHdr hdr;
    struct HoaGnssPongMsg pong;
    memset(&pong, 0, sizeof(pong));
    if (rc == 0) {
        rc = hoa_gnss_recv_msg(fd, &hdr, &pong, sizeof(pong));
    }
    close(fd);
    if (rc != 0 || hdr.type != HOA_GNSS_EVT_PONG || hdr.len != sizeof(pong)) {
        printf("HOA_GNSS_PING err_proto=%d\n", rc);
        return 3;
    }
    printf("HOA_GNSS_PING ready=%u cb_set=%u started=%u cb_cnt=%u acaps=0x%x ocaps=0x%x last_st=%u err=%d\n",
           pong.ignss_ready, pong.callback_set, pong.started, pong.cb_count,
           pong.android_caps, pong.ohos_caps, pong.last_status, pong.last_binder_err);
    return pong.ignss_ready ? 0 : 4;
}

static int self_test_mode(void)
{
    int rc = backend_init();
    if (rc != 0) {
        printf("HOA_GNSS_SELFTEST init_rc=%d\n", rc);
        return 1;
    }
    pthread_mutex_lock(&g_st.tx_mu);
    int en_rc = backend_enable();
    pthread_mutex_unlock(&g_st.tx_mu);
    usleep(300000);
    pthread_mutex_lock(&g_st.tx_mu);
    int dis_rc = backend_disable();
    pthread_mutex_unlock(&g_st.tx_mu);
    pthread_mutex_lock(&g_st.mu);
    printf("HOA_GNSS_SELFTEST ready=%d cb_set=%d en_rc=%d dis_rc=%d cb_cnt=%u acaps=0x%x ocaps=0x%x last_st=%u err=%d\n",
           g_st.ignss_ready ? 1 : 0, g_st.callback_set ? 1 : 0, en_rc, dis_rc,
           g_st.cb_count, g_st.android_caps, g_st.ohos_caps, g_st.last_status, g_st.last_binder_err);
    pthread_mutex_unlock(&g_st.mu);
    return (en_rc == 0) ? 0 : 2;
}

static int64_t mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)ts.tv_nsec / 1000000LL;
}

static int live_probe_mode(const char *sock_path, int duration_s)
{
    if (duration_s < 1) duration_s = 1;
    if (duration_s > 20) duration_s = 20;
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        printf("HOA_GNSS_PROBE err_socket=%d\n", -errno);
        return 1;
    }
    struct sockaddr_un addr;
    socklen_t addrlen = 0;
    int rc = hoa_gnss_fill_sockaddr(sock_path, &addr, &addrlen);
    if (rc != 0 || connect(fd, (struct sockaddr *)&addr, addrlen) != 0) {
        printf("HOA_GNSS_PROBE err_connect=%d\n", rc != 0 ? rc : -errno);
        close(fd);
        return 2;
    }

    uint32_t seq = 1;
    struct HoaGnssModeCmd mode = {
        .mode = 0, .recurrence = 0, .min_interval_ms = 1000,
        .pref_accuracy_m = 0, .pref_time_ms = 0, .low_power_mode = 0,
    };
    if (hoa_gnss_send_msg(fd, HOA_GNSS_CMD_ENABLE, seq++, NULL, 0) != 0 ||
        hoa_gnss_send_msg(fd, HOA_GNSS_CMD_SET_MODE, seq++, &mode, sizeof(mode)) != 0 ||
        hoa_gnss_send_msg(fd, HOA_GNSS_CMD_START, seq++, NULL, 0) != 0) {
        printf("HOA_GNSS_PROBE err_send=1\n");
        close(fd);
        return 3;
    }

    int32_t en_rc = -999, mode_rc = -999, start_rc = -999, stop_rc = -999, dis_rc = -999;
    uint32_t acaps = 0, ocaps = 0, status_mask = 0, last_st = 0;
    uint32_t sv_ev = 0, max_svs = 0, max_used = 0, const_mask = 0;
    float max_cn0 = 0.0f;
    uint32_t nmea_cnt = 0, fix_cnt = 0, req_time_cnt = 0;
    char nmea_types[96] = "";
    uint8_t buf[HOA_GNSS_MAX_PAYLOAD];
    int64_t deadline = mono_ms() + (int64_t)duration_s * 1000LL;
    bool stopping = false;

    for (;;) {
        int64_t rem = deadline - mono_ms();
        if (rem <= 0) {
            if (!stopping) {
                stopping = true;
                (void)hoa_gnss_send_msg(fd, HOA_GNSS_CMD_STOP, seq++, NULL, 0);
                (void)hoa_gnss_send_msg(fd, HOA_GNSS_CMD_DISABLE, seq++, NULL, 0);
                deadline = mono_ms() + 1500LL;
                continue;
            }
            break;
        }
        struct pollfd pfd = { .fd = fd, .events = POLLIN };
        int pr = poll(&pfd, 1, (int)(rem > 500 ? 500 : rem));
        if (pr <= 0) continue;
        struct HoaGnssHdr hdr;
        if (hoa_gnss_recv_msg(fd, &hdr, buf, sizeof(buf)) != 0) break;
        if (hdr.type == HOA_GNSS_EVT_ACK && hdr.len == sizeof(struct HoaGnssAckMsg)) {
            struct HoaGnssAckMsg a;
            memcpy(&a, buf, sizeof(a));
            if (a.cmd_type == HOA_GNSS_CMD_ENABLE) en_rc = a.rc;
            else if (a.cmd_type == HOA_GNSS_CMD_SET_MODE) mode_rc = a.rc;
            else if (a.cmd_type == HOA_GNSS_CMD_START) start_rc = a.rc;
            else if (a.cmd_type == HOA_GNSS_CMD_STOP) stop_rc = a.rc;
            else if (a.cmd_type == HOA_GNSS_CMD_DISABLE) { dis_rc = a.rc; break; }
        } else if (hdr.type == HOA_GNSS_EVT_CAPABILITIES && hdr.len == sizeof(struct HoaGnssCapsMsg)) {
            struct HoaGnssCapsMsg c;
            memcpy(&c, buf, sizeof(c));
            acaps = c.android_caps;
            ocaps = c.ohos_caps;
        } else if (hdr.type == HOA_GNSS_EVT_STATUS && hdr.len == sizeof(struct HoaGnssStatusMsg)) {
            struct HoaGnssStatusMsg s;
            memcpy(&s, buf, sizeof(s));
            last_st = s.status;
            if (s.status < 32u) status_mask |= (1u << s.status);
        } else if (hdr.type == HOA_GNSS_EVT_SV_STATUS && hdr.len >= sizeof(uint32_t)) {
            struct HoaGnssSvStatusMsg sv;
            memset(&sv, 0, sizeof(sv));
            memcpy(&sv, buf, hdr.len <= sizeof(sv) ? hdr.len : sizeof(sv));
            sv_ev++;
            if (sv.count > max_svs) max_svs = sv.count;
            uint32_t used = 0;
            for (uint32_t i = 0; i < sv.count && i < HOA_GNSS_MAX_SVS; ++i) {
                if (sv.svs[i].constellation < 32u) const_mask |= (1u << sv.svs[i].constellation);
                if (sv.svs[i].cn0_dbhz > max_cn0) max_cn0 = sv.svs[i].cn0_dbhz;
                if (sv.svs[i].additional_info & 0x04u) used++;
            }
            if (used > max_used) max_used = used;
        } else if (hdr.type == HOA_GNSS_EVT_NMEA && hdr.len == sizeof(struct HoaGnssNmeaMsg)) {
            struct HoaGnssNmeaMsg nm;
            memcpy(&nm, buf, sizeof(nm));
            nmea_cnt++;
            /* Record only NMEA talker/sentence tag (e.g. $GPGGA), never payload coordinates */
            if (nm.sentence[0] == '$') {
                char tag[8];
                size_t k = 0;
                while (k < 6 && nm.sentence[k] && nm.sentence[k] != ',') {
                    tag[k] = nm.sentence[k];
                    k++;
                }
                tag[k] = '\0';
                if (k >= 4 && !strstr(nmea_types, tag) && strlen(nmea_types) + k + 2 < sizeof(nmea_types)) {
                    if (nmea_types[0]) strcat(nmea_types, ",");
                    strcat(nmea_types, tag);
                }
            }
        } else if (hdr.type == HOA_GNSS_EVT_LOCATION && hdr.len == sizeof(struct HoaGnssLocationMsg)) {
            /* Count fixes only; never print coordinates */
            fix_cnt++;
        } else if (hdr.type == HOA_GNSS_EVT_REQUEST_TIME) {
            req_time_cnt++;
        }
    }
    close(fd);
    printf("HOA_GNSS_PROBE dur=%ds en=%d mode=%d start=%d stop=%d dis=%d acaps=0x%x ocaps=0x%x "
           "st_mask=0x%x last_st=%u sv_ev=%u max_svs=%u used_svs=%u const_mask=0x%x max_cn0=%.1f "
           "nmea=%u nmea_tags=%s fixes=%u req_time=%u\n",
           duration_s, en_rc, mode_rc, start_rc, stop_rc, dis_rc, acaps, ocaps,
           status_mask, last_st, sv_ev, max_svs, max_used, const_mask, max_cn0,
           nmea_cnt, nmea_types[0] ? nmea_types : "none", fix_cnt, req_time_cnt);
    return (en_rc == 0 && start_rc == 0) ? 0 : 4;
}

int main(int argc, char **argv)
{
    signal(SIGPIPE, SIG_IGN);
    const char *sock_path = getenv("HOA_GNSS_SOCK");
    if (!sock_path || !sock_path[0]) sock_path = HOA_GNSS_SOCK_DEFAULT;
    bool self_test = false;
    bool ping_mode = false;
    int probe_sec = 0;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--sock") == 0 && i + 1 < argc) {
            sock_path = argv[++i];
        } else if (strcmp(argv[i], "--self-test") == 0) {
            self_test = true;
        } else if (strcmp(argv[i], "--ping") == 0) {
            ping_mode = true;
        } else if (strcmp(argv[i], "--live-probe") == 0 && i + 1 < argc) {
            probe_sec = atoi(argv[++i]);
        }
    }
    if (ping_mode) return ping_client_mode(sock_path);
    if (probe_sec > 0) return live_probe_mode(sock_path, probe_sec);
    if (self_test) return self_test_mode();

    int rc = backend_init();
    if (rc != 0) {
        bridge_log("backend_init failed", rc);
        return 1;
    }
    rc = serve_loop(sock_path, false);
    bridge_log("serve_loop exited", rc);
    return rc == 0 ? 0 : 1;
}
#endif
