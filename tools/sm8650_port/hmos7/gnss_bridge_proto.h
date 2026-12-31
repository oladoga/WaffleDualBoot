/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Compact binary Unix-socket wire protocol between HarmonyOS 7 `location_host`
 * (OpenHarmony GNSS HDI V2.0) and Halium `hoa_gnss_bridge` (AOSP IGnss V3 AIDL).
 */
#ifndef HOA_HMOS7_GNSS_BRIDGE_PROTO_H
#define HOA_HMOS7_GNSS_BRIDGE_PROTO_H

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Linux abstract Unix stream socket ('@' prefix) works across Halium/HarmonyOS
 * mount namespaces while remaining in the shared network namespace; regular
 * filesystem paths (no '@' prefix) are also supported for host unit tests. */
#define HOA_GNSS_SOCK_DEFAULT "@hoa_gnss_bridge"
#define HOA_GNSS_LOCATION_HOST_UID 1022u
#define HOA_GNSS_MAGIC        0x48474E53u /* 'HGNS' */
#define HOA_GNSS_PROTO_VER    1u
#define HOA_GNSS_MAX_PAYLOAD  4096u
#define HOA_GNSS_MAX_SVS      64u
#define HOA_GNSS_MAX_NMEA     256u

enum HoaGnssMsgType {
    /* HarmonyOS location_host -> Halium hoa_gnss_bridge */
    HOA_GNSS_CMD_PING            = 1,
    HOA_GNSS_CMD_ENABLE          = 2,
    HOA_GNSS_CMD_DISABLE         = 3,
    HOA_GNSS_CMD_START           = 4,
    HOA_GNSS_CMD_STOP            = 5,
    HOA_GNSS_CMD_SET_MODE        = 6,
    HOA_GNSS_CMD_INJECT_TIME     = 7,
    HOA_GNSS_CMD_INJECT_LOCATION = 8,
    HOA_GNSS_CMD_DELETE_AIDING   = 9,

    /* Halium hoa_gnss_bridge -> HarmonyOS location_host */
    HOA_GNSS_EVT_PONG            = 101,
    HOA_GNSS_EVT_ACK             = 102,
    HOA_GNSS_EVT_CAPABILITIES    = 103,
    HOA_GNSS_EVT_STATUS          = 104,
    HOA_GNSS_EVT_LOCATION        = 105,
    HOA_GNSS_EVT_SV_STATUS       = 106,
    HOA_GNSS_EVT_NMEA            = 107,
    HOA_GNSS_EVT_REQUEST_TIME    = 108,
    HOA_GNSS_EVT_REQUEST_LOC     = 109,
};

struct HoaGnssHdr {
    uint32_t magic;
    uint16_t version;
    uint16_t type;
    uint32_t len;
    uint32_t seq;
};

struct HoaGnssModeCmd {
    uint32_t mode;             /* 0=STANDALONE, 1=MS_BASED, 2=MS_ASSISTED */
    uint32_t recurrence;       /* 0=PERIODIC, 1=SINGLE */
    uint32_t min_interval_ms;
    uint32_t pref_accuracy_m;
    uint32_t pref_time_ms;
    uint32_t low_power_mode;
};

struct HoaGnssInjectTimeCmd {
    int64_t time_ms;
    int64_t time_ref_ms;
    int32_t uncertainty_ms;
    int32_t reserved;
};

struct HoaGnssDeleteAidingCmd {
    uint32_t flags;
};

struct HoaGnssLocationMsg {
    uint32_t ohos_validity;    /* OHOS GnssLocationValidity bitmask */
    uint32_t is_best_location; /* used for INJECT_LOCATION */
    double latitude;
    double longitude;
    double altitude;
    float speed;
    float bearing;
    float horizontal_accuracy;
    float vertical_accuracy;
    float speed_accuracy;
    float bearing_accuracy;
    int64_t time_for_fix_ms;
    int64_t time_since_boot_ns;
    int64_t time_uncertainty_ns;
};

struct HoaGnssSvItem {
    int16_t svid;
    uint16_t constellation;
    float cn0_dbhz;
    float elevation_deg;
    float azimuth_deg;
    float carrier_freq_hz;
    uint32_t additional_info;  /* OHOS SatelliteAdditionalInfo bitmask */
};

struct HoaGnssSvStatusMsg {
    uint32_t count;
    struct HoaGnssSvItem svs[HOA_GNSS_MAX_SVS];
};

struct HoaGnssNmeaMsg {
    int64_t timestamp_ms;
    uint32_t length;
    char sentence[HOA_GNSS_MAX_NMEA];
};

struct HoaGnssStatusMsg {
    uint32_t status;           /* 0=NONE, 1=SESSION_BEGIN, 2=SESSION_END, 3=ENGINE_ON, 4=ENGINE_OFF */
};

struct HoaGnssCapsMsg {
    uint32_t ohos_caps;        /* OHOS GnssCapabilities bitmask */
    uint32_t android_caps;     /* Raw AOSP IGnssCallback capabilities bitmask */
};

struct HoaGnssAckMsg {
    uint32_t cmd_type;
    int32_t rc;                /* 0 on success, negative errno/binder error otherwise */
};

struct HoaGnssPongMsg {
    uint32_t ignss_ready;
    uint32_t callback_set;
    uint32_t started;
    uint32_t ohos_caps;
    uint32_t android_caps;
    uint32_t last_status;
    uint32_t cb_count;
    int32_t last_binder_err;
};

static inline uint32_t hoa_gnss_android_caps_to_ohos(uint32_t acaps)
{
    uint32_t ocaps = 0;
    if (acaps & (1u << 1)) ocaps |= (1u << 0); /* CAPABILITY_MSB -> GNSS_CAP_SUPPORT_MSB */
    if (acaps & (1u << 2)) ocaps |= (1u << 1); /* CAPABILITY_MSA -> GNSS_CAP_SUPPORT_MSA */
    if (acaps & (1u << 5)) ocaps |= (1u << 2); /* CAPABILITY_GEOFENCING */
    if (acaps & (1u << 6)) ocaps |= (1u << 3); /* CAPABILITY_MEASUREMENTS */
    if (acaps & (1u << 7)) ocaps |= (1u << 4); /* CAPABILITY_NAV_MESSAGES */
    return ocaps;
}

static inline uint32_t hoa_gnss_android_loc_flags_to_ohos(uint32_t aflags, uint32_t er_flags)
{
    uint32_t oflags = 0;
    if (aflags & 0x0001u) oflags |= (1u << 0) | (1u << 1); /* LAT | LONG */
    if (aflags & 0x0002u) oflags |= (1u << 2);             /* ALTITUDE */
    if (aflags & 0x0004u) oflags |= (1u << 3);             /* SPEED */
    if (aflags & 0x0008u) oflags |= (1u << 4);             /* BEARING */
    if (aflags & 0x0010u) oflags |= (1u << 5);             /* HORIZONTAL_ACCURACY */
    if (aflags & 0x0020u) oflags |= (1u << 6);             /* VERTICAL_ACCURACY */
    if (aflags & 0x0040u) oflags |= (1u << 7);             /* SPEED_ACCURACY */
    if (aflags & 0x0080u) oflags |= (1u << 8);             /* BEARING_ACCURACY */
    oflags |= (1u << 9);                                   /* TIME_VALID */
    if (er_flags & 0x0001u) oflags |= (1u << 10);          /* TIME_SINCE_BOOT */
    if (er_flags & 0x0002u) oflags |= (1u << 11);          /* TIME_UNCERTAINTY */
    return oflags;
}

static inline uint32_t hoa_gnss_ohos_loc_flags_to_android(uint32_t oflags)
{
    uint32_t aflags = 0;
    if ((oflags & ((1u << 0) | (1u << 1))) == ((1u << 0) | (1u << 1))) aflags |= 0x0001u;
    if (oflags & (1u << 2)) aflags |= 0x0002u;
    if (oflags & (1u << 3)) aflags |= 0x0004u;
    if (oflags & (1u << 4)) aflags |= 0x0008u;
    if (oflags & (1u << 5)) aflags |= 0x0010u;
    if (oflags & (1u << 6)) aflags |= 0x0020u;
    if (oflags & (1u << 7)) aflags |= 0x0040u;
    if (oflags & (1u << 8)) aflags |= 0x0080u;
    return aflags;
}

static inline int hoa_gnss_fill_sockaddr(const char *path,
                                         struct sockaddr_un *addr,
                                         socklen_t *out_len)
{
    if (!path || !path[0] || !addr || !out_len) return -EINVAL;
    memset(addr, 0, sizeof(*addr));
    addr->sun_family = AF_UNIX;
    if (path[0] == '@') {
        size_t n = strlen(path + 1);
        if (n == 0 || n + 1 >= sizeof(addr->sun_path)) return -ENAMETOOLONG;
        addr->sun_path[0] = '\0';
        memcpy(addr->sun_path + 1, path + 1, n);
        *out_len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + n);
    } else {
        size_t n = strlen(path);
        if (n >= sizeof(addr->sun_path)) return -ENAMETOOLONG;
        memcpy(addr->sun_path, path, n + 1);
        *out_len = (socklen_t)sizeof(*addr);
    }
    return 0;
}

static inline int hoa_gnss_write_all(int fd, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
#ifdef MSG_NOSIGNAL
        ssize_t n = send(fd, p + off, len - off, MSG_NOSIGNAL);
#else
        ssize_t n = send(fd, p + off, len - off, 0);
#endif
        if (n < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (n == 0) return -EPIPE;
        off += (size_t)n;
    }
    return 0;
}

static inline int hoa_gnss_read_all(int fd, void *buf, size_t len)
{
    uint8_t *p = (uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t n = recv(fd, p + off, len - off, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (n == 0) return -ECONNRESET;
        off += (size_t)n;
    }
    return 0;
}

static inline int hoa_gnss_send_msg(int fd, uint16_t type, uint32_t seq,
                                    const void *payload, uint32_t len)
{
    if (len > HOA_GNSS_MAX_PAYLOAD) return -EMSGSIZE;
    struct HoaGnssHdr hdr;
    hdr.magic = HOA_GNSS_MAGIC;
    hdr.version = HOA_GNSS_PROTO_VER;
    hdr.type = type;
    hdr.len = len;
    hdr.seq = seq;
    int rc = hoa_gnss_write_all(fd, &hdr, sizeof(hdr));
    if (rc != 0) return rc;
    if (len > 0 && payload != NULL) {
        rc = hoa_gnss_write_all(fd, payload, len);
    }
    return rc;
}

static inline int hoa_gnss_recv_msg(int fd, struct HoaGnssHdr *hdr,
                                    void *payload, uint32_t cap)
{
    int rc = hoa_gnss_read_all(fd, hdr, sizeof(*hdr));
    if (rc != 0) return rc;
    if (hdr->magic != HOA_GNSS_MAGIC || hdr->version != HOA_GNSS_PROTO_VER) {
        return -EPROTO;
    }
    if (hdr->len > HOA_GNSS_MAX_PAYLOAD || hdr->len > cap) {
        return -EMSGSIZE;
    }
    if (hdr->len > 0) {
        rc = hoa_gnss_read_all(fd, payload, hdr->len);
        if (rc != 0) return rc;
    }
    return 0;
}

#ifdef __cplusplus
}
#endif

#endif /* HOA_HMOS7_GNSS_BRIDGE_PROTO_H */
