/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * hoa_ril_bridge — Qualcomm SM8650 Direct QMI-over-QRTR (AF_QIPCRTR) + Halium
 *                  Radio diagnostic bridge <-> HarmonyOS 7 `riladapter_host`.
 *
 * Runs inside Halium's namespace (after SM8650 MPSS remoteproc3 is running with
 * recovery=enabled), talks directly to MPSS QMI services over Linux kernel QRTR
 * sockets (zero QMUX/QMI_CTL framing required on AF_QIPCRTR: DMS=0x02, NAS=0x03,
 * WMS=0x05, VOICE=0x09, UIM=0x0B, WDS=0x01, WDA=0x1A), and serves HarmonyOS 7
 * `riladapter_host` (`libril_service_1.5.z.so`) over `@hoa_ril_bridge` with
 * SO_PEERCRED UID enforcement (ONLY root UID 0 and riladapter_host UID 3032).
 *
 * Privacy / Safety invariant:
 *   NEVER logs IMEI, IMEISV, MEID, IMSI, ICCID, phone numbers, PIN/PUK, or SMS
 *   text. Telemetry prints ONLY states, counts, RATs, signal dBm, and err codes.
 *
 * Build (ARM64 Android Bionic):
 *   aarch64-linux-android34-clang -std=c11 -O2 -fPIE -pie -Wall -Wextra -Werror \
 *       -I tools/sm8650_port/hmos7 hoa_ril_bridge.c -ldl -o hoa_ril_bridge.arm64
 *
 * Host unit test:
 *   cc -std=c11 -O2 -Wall -Wextra -Werror -DHOA_RIL_BRIDGE_HOST_TEST \
 *       -I tools/sm8650_port/hmos7 hoa_ril_bridge.c -lpthread -o /tmp/test_ril_bridge
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "ril_bridge_proto.h"

/* ---------- Portable Linux AF_QIPCRTR (QRTR) UAPI definitions ---------- */
#ifndef AF_QIPCRTR
#define AF_QIPCRTR 42
#endif
#ifndef SOCK_CLOEXEC
#define SOCK_CLOEXEC 0
#endif
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif
#define HOA_QRTR_NODE_BCAST  0xffffffffu
#define HOA_QRTR_PORT_CTRL   0xfffffffeu

enum {
    HOA_QRTR_TYPE_DATA       = 1,
    HOA_QRTR_TYPE_HELLO      = 2,
    HOA_QRTR_TYPE_BYE        = 3,
    HOA_QRTR_TYPE_NEW_SERVER = 4,
    HOA_QRTR_TYPE_DEL_SERVER = 5,
    HOA_QRTR_TYPE_NEW_LOOKUP = 10,
    HOA_QRTR_TYPE_DEL_LOOKUP = 11,
};

struct hoa_sockaddr_qrtr {
    uint16_t sq_family;
    uint32_t sq_node;
    uint32_t sq_port;
};

struct hoa_qrtr_ctrl_pkt {
    uint32_t cmd;
    union {
        struct {
            uint32_t service;
            uint32_t instance;
            uint32_t node;
            uint32_t port;
        } server;
        struct {
            uint32_t node;
            uint32_t port;
        } client;
    };
} __attribute__((packed));

/* ---------- Qualcomm QMI wire protocol definitions (QRTR: no QMUX) ---------- */
enum {
    QMI_SVC_WDS   = 0x01,
    QMI_SVC_DMS   = 0x02,
    QMI_SVC_NAS   = 0x03,
    QMI_SVC_WMS   = 0x05,
    QMI_SVC_VOICE = 0x09,
    QMI_SVC_UIM   = 0x0B,
    QMI_SVC_WDA   = 0x1A,
};

enum {
    SVC_IDX_WDS   = 0,
    SVC_IDX_DMS   = 1,
    SVC_IDX_NAS   = 2,
    SVC_IDX_WMS   = 3,
    SVC_IDX_VOICE = 4,
    SVC_IDX_UIM   = 5,
    SVC_IDX_WDA   = 6,
    SVC_IDX_COUNT = 7,
};

static const uint32_t kSvcIds[SVC_IDX_COUNT] = {
    QMI_SVC_WDS, QMI_SVC_DMS, QMI_SVC_NAS, QMI_SVC_WMS,
    QMI_SVC_VOICE, QMI_SVC_UIM, QMI_SVC_WDA,
};

enum {
    QMI_TYPE_REQ  = 0x00,
    QMI_TYPE_RESP = 0x02,
    QMI_TYPE_IND  = 0x04,
};

struct qmi_hdr {
    uint8_t  type;
    uint16_t txn_id;
    uint16_t msg_id;
    uint16_t msg_len;
} __attribute__((packed));

/* QMI Message IDs */
enum {
    /* DMS (0x02) */
    QMI_DMS_SET_EVENT_REPORT      = 0x0001,
    QMI_DMS_EVENT_REPORT_IND      = 0x0001,
    QMI_DMS_GET_REV_ID            = 0x0023,
    QMI_DMS_GET_IDS               = 0x0025,
    QMI_DMS_GET_OPERATING_MODE    = 0x002D,
    QMI_DMS_SET_OPERATING_MODE    = 0x002E,
    QMI_DMS_BIND_SUBSCRIPTION     = 0x0054,

    /* NAS (0x03) */
    QMI_NAS_INDICATION_REGISTER   = 0x0003,
    QMI_NAS_PERFORM_NETWORK_SCAN  = 0x0021,
    QMI_NAS_INITIATE_NET_REGISTER = 0x0022,
    QMI_NAS_GET_SERVING_SYSTEM    = 0x0024,
    QMI_NAS_SERVING_SYSTEM_IND    = 0x0024,
    QMI_NAS_GET_HOME_NETWORK      = 0x0025,
    QMI_NAS_SET_SYS_SEL_PREF      = 0x0033,
    QMI_NAS_GET_SYS_SEL_PREF      = 0x0034,
    QMI_NAS_GET_SIGNAL_INFO       = 0x004F,
    QMI_NAS_SIG_INFO_IND          = 0x0051,

    /* WMS (0x05) */
    QMI_WMS_SET_EVENT_REPORT      = 0x0001,
    QMI_WMS_EVENT_REPORT_IND      = 0x0001,
    QMI_WMS_RAW_SEND              = 0x0020,
    QMI_WMS_SEND_ACK              = 0x0031,
    QMI_WMS_SET_ROUTES            = 0x0033,
    QMI_WMS_GET_SMSC_ADDRESS      = 0x0035,
    QMI_WMS_SET_SMSC_ADDRESS      = 0x0036,

    /* VOICE (0x09) */
    QMI_VOICE_INDICATION_REGISTER = 0x0003,
    QMI_VOICE_DIAL_CALL           = 0x0020,
    QMI_VOICE_END_CALL            = 0x0021,
    QMI_VOICE_ANSWER_CALL         = 0x0022,
    QMI_VOICE_BURST_DTMF          = 0x0028,
    QMI_VOICE_START_CONT_DTMF     = 0x0029,
    QMI_VOICE_STOP_CONT_DTMF      = 0x002A,
    QMI_VOICE_ALL_CALL_STATUS_IND = 0x002E,
    QMI_VOICE_GET_ALL_CALL_INFO   = 0x002F,
    QMI_VOICE_MANAGE_CALLS        = 0x0031,
    QMI_VOICE_SET_SUPS_SERVICE    = 0x0033,
    QMI_VOICE_GET_CLIP            = 0x0034,
    QMI_VOICE_GET_CLIR            = 0x0035,
    QMI_VOICE_GET_CALL_WAITING    = 0x0037,
    QMI_VOICE_BIND_SUBSCRIPTION   = 0x0049,

    /* UIM (0x0B) */
    QMI_UIM_READ_TRANSPARENT      = 0x0020,
    QMI_UIM_READ_RECORD           = 0x0021,
    QMI_UIM_WRITE_TRANSPARENT     = 0x0022,
    QMI_UIM_WRITE_RECORD          = 0x0023,
    QMI_UIM_GET_FILE_ATTRIBUTES   = 0x0024,
    QMI_UIM_SET_PIN_PROTECTION    = 0x0025,
    QMI_UIM_VERIFY_PIN            = 0x0026,
    QMI_UIM_UNBLOCK_PIN           = 0x0027,
    QMI_UIM_CHANGE_PIN            = 0x0028,
    QMI_UIM_EVENT_REG             = 0x002E,
    QMI_UIM_GET_CARD_STATUS       = 0x002F,
    QMI_UIM_STATUS_CHANGE_IND     = 0x0032,
    QMI_UIM_SEND_APDU             = 0x003B,
    QMI_UIM_LOGICAL_CHANNEL       = 0x0042,
    QMI_UIM_GET_SLOTS_STATUS      = 0x0047,

    /* WDS (0x01) & WDA (0x1A) */
    QMI_WDS_START_NETWORK_IF      = 0x0020,
    QMI_WDS_STOP_NETWORK_IF       = 0x0021,
    QMI_WDS_GET_PKT_SRVC_STATUS   = 0x0022,
    QMI_WDS_GET_RUNTIME_SETTINGS  = 0x002D,
    QMI_WDS_BIND_MUX_DATA_PORT    = 0x00A2,
    QMI_WDS_BIND_SUBSCRIPTION     = 0x00AF,
    QMI_WDA_SET_DATA_FORMAT       = 0x0020,
};

/* ---------- Portable Linux NETLINK_ROUTE rmnet_data* builder ---------- */
#define HOA_NETLINK_ROUTE               0
#define HOA_RTM_NEWLINK                 16
#define HOA_NLM_F_REQUEST               0x0001u
#define HOA_NLM_F_ACK                   0x0004u
#define HOA_NLM_F_EXCL                  0x0200u
#define HOA_NLM_F_CREATE                0x0400u
#define HOA_NLMSG_ERROR                 2
#define HOA_IFLA_IFNAME                 3
#define HOA_IFLA_LINK                   5
#define HOA_IFLA_LINKINFO               18
#define HOA_IFLA_INFO_KIND              1
#define HOA_IFLA_INFO_DATA              2
#define HOA_NLA_F_NESTED                0x8000u
#define HOA_IFLA_RMNET_MUX_ID           1
#define HOA_IFLA_RMNET_FLAGS            2
#define HOA_RMNET_F_INGRESS_DEAGG       (1u << 0)
#define HOA_RMNET_F_INGRESS_MAP_CMD     (1u << 1)
#define HOA_RMNET_F_INGRESS_CKSUMV5     (1u << 4)
#define HOA_RMNET_F_EGRESS_CKSUMV5      (1u << 5)

struct hoa_nlmsghdr {
    uint32_t nlmsg_len;
    uint16_t nlmsg_type;
    uint16_t nlmsg_flags;
    uint32_t nlmsg_seq;
    uint32_t nlmsg_pid;
};

struct hoa_ifinfomsg {
    uint8_t  ifi_family;
    uint8_t  ifi_pad;
    uint16_t ifi_type;
    int32_t  ifi_index;
    uint32_t ifi_flags;
    uint32_t ifi_change;
};

struct hoa_rtattr {
    uint16_t rta_len;
    uint16_t rta_type;
};

struct hoa_ifla_rmnet_flags {
    uint32_t flags;
    uint32_t mask;
};

static inline size_t nl_align4(size_t n) { return (n + 3u) & ~3u; }

static bool nl_put_attr(uint8_t *buf, size_t cap, size_t *pos,
                        uint16_t type, const void *val, size_t vlen)
{
    size_t alen = sizeof(struct hoa_rtattr) + vlen;
    size_t padded = nl_align4(alen);
    if (*pos + padded > cap) return false;
    struct hoa_rtattr rta = { (uint16_t)alen, type };
    memcpy(buf + *pos, &rta, sizeof(rta));
    if (vlen > 0 && val) memcpy(buf + *pos + sizeof(rta), val, vlen);
    if (padded > alen) memset(buf + *pos + alen, 0, padded - alen);
    *pos += padded;
    return true;
}

/* Build a complete Linux RTM_NEWLINK Netlink message creating rmnet_dataN over parent_ifindex */
static size_t build_rmnet_newlink_msg(uint8_t *buf, size_t cap, uint32_t seq,
                                      int32_t parent_ifindex, const char *ifname,
                                      uint16_t mux_id, uint32_t rmnet_flags)
{
    if (!buf || !ifname || parent_ifindex <= 0 || cap < 256) return 0;
    memset(buf, 0, sizeof(struct hoa_nlmsghdr) + sizeof(struct hoa_ifinfomsg));
    size_t pos = sizeof(struct hoa_nlmsghdr) + sizeof(struct hoa_ifinfomsg);

    if (!nl_put_attr(buf, cap, &pos, HOA_IFLA_IFNAME, ifname, strlen(ifname) + 1u)) return 0;
    uint32_t plink = (uint32_t)parent_ifindex;
    if (!nl_put_attr(buf, cap, &pos, HOA_IFLA_LINK, &plink, sizeof(plink))) return 0;

    /* Nested IFLA_LINKINFO */
    size_t li_off = pos;
    if (pos + sizeof(struct hoa_rtattr) > cap) return 0;
    pos += sizeof(struct hoa_rtattr);
    const char *kind = "rmnet";
    if (!nl_put_attr(buf, cap, &pos, HOA_IFLA_INFO_KIND, kind, strlen(kind) + 1u)) return 0;

    /* Nested IFLA_INFO_DATA */
    size_t id_off = pos;
    if (pos + sizeof(struct hoa_rtattr) > cap) return 0;
    pos += sizeof(struct hoa_rtattr);
    if (!nl_put_attr(buf, cap, &pos, HOA_IFLA_RMNET_MUX_ID, &mux_id, sizeof(mux_id))) return 0;
    struct hoa_ifla_rmnet_flags rf = { rmnet_flags, rmnet_flags };
    if (!nl_put_attr(buf, cap, &pos, HOA_IFLA_RMNET_FLAGS, &rf, sizeof(rf))) return 0;

    struct hoa_rtattr id_hdr = { (uint16_t)(pos - id_off), (uint16_t)(HOA_IFLA_INFO_DATA | HOA_NLA_F_NESTED) };
    memcpy(buf + id_off, &id_hdr, sizeof(id_hdr));
    struct hoa_rtattr li_hdr = { (uint16_t)(pos - li_off), (uint16_t)(HOA_IFLA_LINKINFO | HOA_NLA_F_NESTED) };
    memcpy(buf + li_off, &li_hdr, sizeof(li_hdr));

    struct hoa_nlmsghdr nlh = {
        .nlmsg_len   = (uint32_t)pos,
        .nlmsg_type  = HOA_RTM_NEWLINK,
        .nlmsg_flags = (uint16_t)(HOA_NLM_F_REQUEST | HOA_NLM_F_ACK | HOA_NLM_F_CREATE | HOA_NLM_F_EXCL),
        .nlmsg_seq   = seq,
        .nlmsg_pid   = 0,
    };
    struct hoa_ifinfomsg ifm;
    memset(&ifm, 0, sizeof(ifm));
    ifm.ifi_family = AF_UNSPEC;
    memcpy(buf, &nlh, sizeof(nlh));
    memcpy(buf + sizeof(nlh), &ifm, sizeof(ifm));
    return pos;
}

static bool __attribute__((unused)) ensure_rmnet_data_iface(int slot_idx, int32_t mtu, bool bring_up)
{
#ifdef __linux__
    char ifname[IFNAMSIZ];
    snprintf(ifname, sizeof(ifname), "rmnet_data%d", slot_idx);
    int sfd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (sfd < 0) return false;

    /* 1. Ensure parent rmnet_ipa0 is UP */
    unsigned parent_idx = if_nametoindex("rmnet_ipa0");
    if (parent_idx > 0 && bring_up) {
        struct ifreq pir;
        memset(&pir, 0, sizeof(pir));
        snprintf(pir.ifr_name, sizeof(pir.ifr_name), "rmnet_ipa0");
        if (ioctl(sfd, SIOCGIFFLAGS, &pir) == 0 && !(pir.ifr_flags & IFF_UP)) {
            pir.ifr_flags |= IFF_UP;
            (void)ioctl(sfd, SIOCSIFFLAGS, &pir);
        }
    }

    /* 2. Create rmnet_data<slot> over rmnet_ipa0 via NETLINK_ROUTE if not yet present */
    if (bring_up && if_nametoindex(ifname) == 0 && parent_idx > 0) {
        int nlfd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, HOA_NETLINK_ROUTE);
        if (nlfd >= 0) {
            uint8_t nlbuf[512];
            uint32_t flags = HOA_RMNET_F_INGRESS_DEAGG | HOA_RMNET_F_INGRESS_MAP_CMD |
                             HOA_RMNET_F_INGRESS_CKSUMV5 | HOA_RMNET_F_EGRESS_CKSUMV5;
            size_t nlen = build_rmnet_newlink_msg(nlbuf, sizeof(nlbuf), (uint32_t)(100 + slot_idx),
                                                  (int32_t)parent_idx, ifname,
                                                  (uint16_t)(slot_idx + 1), flags);
            if (nlen > 0) {
                (void)send(nlfd, nlbuf, nlen, 0);
                struct pollfd pfd = { .fd = nlfd, .events = POLLIN };
                if (poll(&pfd, 1, 300) > 0) {
                    uint8_t ack[256];
                    (void)recv(nlfd, ack, sizeof(ack), 0);
                }
            }
            close(nlfd);
        }
    }

    /* 3. Set MTU & UP/DOWN on rmnet_data<slot> */
    bool ok = false;
    if (if_nametoindex(ifname) > 0) {
        struct ifreq ifr;
        memset(&ifr, 0, sizeof(ifr));
        snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname);
        if (bring_up && mtu >= 576 && mtu <= 9000) {
            ifr.ifr_mtu = mtu;
            (void)ioctl(sfd, SIOCSIFMTU, &ifr);
        }
        if (ioctl(sfd, SIOCGIFFLAGS, &ifr) == 0) {
            if (bring_up) ifr.ifr_flags |= IFF_UP;
            else          ifr.ifr_flags &= (short)(~IFF_UP);
            ok = (ioctl(sfd, SIOCSIFFLAGS, &ifr) == 0);
        }
    }
    close(sfd);
    return ok;
#else
    (void)slot_idx; (void)mtu; (void)bring_up;
    return true;
#endif
}

/* ---------- Little-endian & TLV helpers ---------- */
static inline uint16_t rd_le16(const uint8_t *p)
{
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static inline uint32_t rd_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline void wr_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
}

static inline void wr_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

struct QmiBuf {
    uint8_t data[2048];
    size_t  len;
};

static bool qmi_buf_put_tlv(struct QmiBuf *b, uint8_t type, const void *val, uint16_t vlen)
{
    if (!b || b->len + 3u + vlen > sizeof(b->data)) return false;
    b->data[b->len++] = type;
    wr_le16(&b->data[b->len], vlen);
    b->len += 2u;
    if (vlen > 0 && val) {
        memcpy(&b->data[b->len], val, vlen);
        b->len += vlen;
    }
    return true;
}

static bool qmi_buf_put_u8(struct QmiBuf *b, uint8_t type, uint8_t v)
{
    return qmi_buf_put_tlv(b, type, &v, 1);
}

static bool qmi_buf_put_u32(struct QmiBuf *b, uint8_t type, uint32_t v)
{
    uint8_t tmp[4];
    wr_le32(tmp, v);
    return qmi_buf_put_tlv(b, type, tmp, 4);
}

static bool qmi_tlv_find(const uint8_t *tlvs, size_t tlvs_len, uint8_t wanted,
                         const uint8_t **out_val, uint16_t *out_len)
{
    size_t pos = 0;
    while (pos + 3u <= tlvs_len) {
        uint8_t t = tlvs[pos];
        uint16_t l = rd_le16(&tlvs[pos + 1u]);
        pos += 3u;
        if (pos + l > tlvs_len) return false;
        if (t == wanted) {
            if (out_val) *out_val = &tlvs[pos];
            if (out_len) *out_len = l;
            return true;
        }
        pos += l;
    }
    return false;
}

/* Returns 0 on QMI SUCCESS; otherwise positive QMI error code (or -1 if malformed) */
static int qmi_check_result(const uint8_t *tlvs, size_t tlvs_len)
{
    const uint8_t *v = NULL;
    uint16_t l = 0;
    if (!qmi_tlv_find(tlvs, tlvs_len, 0x02, &v, &l) || l < 4) return -1;
    uint16_t res = rd_le16(v);
    uint16_t err = rd_le16(v + 2);
    return (res == 0) ? 0 : (int)err;
}

/* ---------- Hex / BCD / SIM path helpers ---------- */
static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int hex_decode(const char *hex, uint8_t *out, size_t max_out)
{
    if (!hex) return 0;
    size_t n = 0;
    while (*hex) {
        while (*hex == ' ' || *hex == ':') hex++;
        if (!*hex) break;
        int hi = hex_nibble(hex[0]);
        int lo = hex[1] ? hex_nibble(hex[1]) : -1;
        if (hi < 0 || lo < 0 || n >= max_out) return -1;
        out[n++] = (uint8_t)((hi << 4) | lo);
        hex += 2;
    }
    return (int)n;
}

static void hex_encode(const uint8_t *in, size_t len, char *out, size_t out_sz)
{
    static const char kHex[] = "0123456789ABCDEF";
    if (!out || out_sz == 0) return;
    size_t pos = 0;
    for (size_t i = 0; i < len && pos + 2 < out_sz; i++) {
        out[pos++] = kHex[(in[i] >> 4) & 0x0Fu];
        out[pos++] = kHex[in[i] & 0x0Fu];
    }
    out[pos] = '\0';
}

/* Decode 3GPP TS 31.102 EF_IMSI binary bytes into ASCII digits */
static bool decode_ef_imsi(const uint8_t *raw, size_t len, char *out, size_t out_sz)
{
    if (!raw || len < 2 || !out || out_sz < 16) return false;
    size_t nb = raw[0];
    if (nb == 0 || nb + 1u > len) nb = len - 1u;
    size_t pos = 0;
    uint8_t d0 = (uint8_t)((raw[1] >> 4) & 0x0Fu);
    if (d0 <= 9) out[pos++] = (char)('0' + d0);
    for (size_t i = 2; i <= nb && pos + 2 < out_sz; i++) {
        uint8_t lo = (uint8_t)(raw[i] & 0x0Fu);
        uint8_t hi = (uint8_t)((raw[i] >> 4) & 0x0Fu);
        if (lo <= 9) out[pos++] = (char)('0' + lo);
        if (hi <= 9 && pos + 1 < out_sz) out[pos++] = (char)('0' + hi);
    }
    out[pos] = '\0';
    return pos >= 5;
}

/* Decode BCD swapped-nibble ICCID bytes (e.g. 0x98 0x68 -> "8986") */
static void decode_bcd_iccid(const uint8_t *raw, size_t len, char *out, size_t out_sz)
{
    if (!out || out_sz == 0) return;
    size_t pos = 0;
    for (size_t i = 0; i < len && pos + 1 < out_sz; i++) {
        uint8_t lo = (uint8_t)(raw[i] & 0x0Fu);
        uint8_t hi = (uint8_t)((raw[i] >> 4) & 0x0Fu);
        if (lo <= 9) out[pos++] = (char)('0' + lo);
        if (hi <= 9 && pos + 1 < out_sz) out[pos++] = (char)('0' + hi);
    }
    out[pos] = '\0';
}

/* Convert OHOS hex SIM path "3F007FFF" to QMI UIM little-endian 16-bit pair bytes */
static size_t encode_qmi_uim_path(const char *path_hex, uint8_t *out, size_t max_out)
{
    uint8_t tmp[16];
    int n = hex_decode(path_hex ? path_hex : "", tmp, sizeof(tmp));
    if (n <= 0 || (n & 1) != 0) {
        if (max_out < 2) return 0;
        out[0] = 0x00;
        out[1] = 0x3F;
        return 2;
    }
    if ((size_t)n > max_out) n = (int)(max_out & ~1u);
    for (int i = 0; i < n; i += 2) {
        out[i]     = tmp[i + 1];
        out[i + 1] = tmp[i];
    }
    return (size_t)n;
}

/* Synthesize standard 15-byte 3GPP TS 51.011 GET_RESPONSE EF header from QMI file attributes */
static void synth_ef_get_response(uint16_t file_size, uint16_t file_id,
                                  uint8_t file_type, uint16_t rec_size,
                                  uint8_t out15[15])
{
    memset(out15, 0, 15);
    out15[2] = (uint8_t)((file_size >> 8) & 0xffu);
    out15[3] = (uint8_t)(file_size & 0xffu);
    out15[4] = (uint8_t)((file_id >> 8) & 0xffu);
    out15[5] = (uint8_t)(file_id & 0xffu);
    out15[6] = 0x04; /* EF */
    out15[8] = 0x00;
    out15[9] = 0x00;
    out15[10] = 0x00;
    out15[11] = 0x01; /* file status valid */
    out15[12] = 0x02; /* 2 bytes follow */
    /* QMI file_type: 0=transparent, 1=cyclic, 2=linear fixed */
    if (file_type == 2) {
        out15[13] = 0x01; /* linear fixed */
        out15[14] = (uint8_t)(rec_size & 0xffu);
    } else if (file_type == 1) {
        out15[13] = 0x03; /* cyclic */
        out15[14] = (uint8_t)(rec_size & 0xffu);
    } else {
        out15[13] = 0x00; /* transparent */
        out15[14] = 0x00;
    }
}

/* ---------- QMI <-> OHOS enum translators ---------- */
static int32_t qmi_radio_if_to_ohos_rat(uint8_t rif)
{
    switch (rif) {
    case 4:  return 1;  /* GSM */
    case 1:  return 2;  /* CDMA 1xRTT */
    case 5:  return 3;  /* UMTS / WCDMA */
    case 2:  return 7;  /* EVDO */
    case 8:  return 9;  /* LTE */
    case 11: return 6;  /* TD-SCDMA */
    case 12: return 12; /* 5G NR */
    default: return 0;  /* UNKNOWN */
    }
}

static int32_t qmi_reg_state_to_ohos(uint8_t qmi_reg, uint8_t roam_ind)
{
    switch (qmi_reg) {
    case 0: return 0; /* NO_REG_MT_NO_SEARCH */
    case 1: return (roam_ind == 0) ? 5 : 1; /* 5=ROAMING, 1=HOME */
    case 2: return 2; /* SEARCHING */
    case 3: return 3; /* REJECTED */
    default: return 4; /* UNKNOWN */
    }
}

static int32_t qmi_call_state_to_ohos(uint8_t qcs)
{
    switch (qcs) {
    case 1:  return 2; /* ORIG -> DIALING */
    case 2:  return 4; /* INCOMING */
    case 3:  return 0; /* CONVERSATION -> ACTIVE */
    case 4:  return 2; /* CC_IN_PROGRESS -> DIALING */
    case 5:  return 3; /* ALERTING */
    case 6:  return 1; /* HOLD */
    case 7:  return 5; /* WAITING */
    case 8:  return 7; /* DISCONNECTING */
    case 9:  return 6; /* END -> DISCONNECTED */
    case 10: return 4; /* SETUP -> INCOMING */
    default: return 8; /* IDLE */
    }
}

static int32_t qmi_uim_app_state_to_ohos(uint8_t card_state, uint8_t app_state)
{
    if (card_state == 0) return 0; /* NOT_INSERTED */
    if (card_state != 1) return -1;
    switch (app_state) {
    case 7:  return 1; /* READY */
    case 2:  return 2; /* PIN1 required */
    case 3:  return 3; /* PUK1 required */
    case 5:  return 3; /* PUK1 blocked */
    case 1:  return 1; /* DETECTED */
    default: return -1;
    }
}

/* ---------- Bridge / QMI runtime state ---------- */
#define QMI_MAX_PENDING 16

struct QmiPending {
    bool            in_use;
    bool            done;
    int             svc_idx;
    uint16_t        txn_id;
    uint16_t        msg_id;
    uint8_t         resp[2048];
    size_t          resp_len;
    pthread_cond_t  cond;
};

struct QmiEndpoint {
    int      fd;
    uint32_t svc_id;
    uint32_t node;
    uint32_t port;
    bool     ready;
    uint16_t next_txn;
};

struct HoaRilBridge {
    pthread_mutex_t qmi_mu;
    pthread_mutex_t state_mu;
    pthread_mutex_t sock_tx_mu;

    struct QmiEndpoint ep[SVC_IDX_COUNT];
    struct QmiPending  pending[QMI_MAX_PENDING];
    bool               rx_running;
    pthread_t          rx_thread;
    int                rx_wake_rd;
    int                rx_wake_wr;

    /* Abstract transport override for host unit tests */
    bool (*mock_transact)(int svc_idx, uint16_t msg_id,
                          const uint8_t *req_tlvs, size_t req_len,
                          uint8_t *resp_tlvs, size_t *resp_len,
                          void *ctx);
    void *mock_ctx;

    int      client_fd;
    uint8_t  qcril_aidl_found;
    uint8_t  slot_count;
    uint8_t  primary_slot;
    int32_t  radio_state[HRIL_MAX_SLOTS];
    int32_t  muted[HRIL_MAX_SLOTS];
    bool     wda_configured;
    uint32_t wds_handle[HRIL_MAX_SLOTS];
    struct HrilDataCallEntry active_pdp[HRIL_MAX_SLOTS];
    struct HrilCallList      last_calls[HRIL_MAX_SLOTS];
    uint32_t last_sms_qmi_txid[HRIL_MAX_SLOTS];
};

static struct HoaRilBridge g_br = {
    .qmi_mu     = PTHREAD_MUTEX_INITIALIZER,
    .state_mu   = PTHREAD_MUTEX_INITIALIZER,
    .sock_tx_mu = PTHREAD_MUTEX_INITIALIZER,
    .rx_wake_rd = -1,
    .rx_wake_wr = -1,
    .client_fd  = -1,
    .slot_count = 2,
    .primary_slot = 0,
};

static void qmi_rx_wake(void)
{
    int wr = g_br.rx_wake_wr;
    if (wr >= 0) {
        uint8_t b = 1;
        ssize_t r = write(wr, &b, 1);
        (void)r;
    }
}

#ifndef HOA_RIL_BRIDGE_HOST_TEST
static volatile sig_atomic_t g_stop = 0;
static void on_sig(int sig) { (void)sig; g_stop = 1; qmi_rx_wake(); }
#endif

static void __attribute__((unused)) ril_log(const char *msg, int val)
{
#ifndef HOA_RIL_BRIDGE_HOST_TEST
    int fd = open("/dev/kmsg", O_WRONLY | O_CLOEXEC);
    char buf[200];
    int n = snprintf(buf, sizeof(buf), "<6>hoa_ril_bridge: %s (%d)\n", msg, val);
    if (n > 0) {
        if (fd >= 0) { ssize_t r = write(fd, buf, (size_t)n); (void)r; close(fd); }
        fprintf(stderr, "hoa_ril_bridge: %s (%d)\n", msg, val);
    }
#else
    (void)msg; (void)val;
#endif
}

/* ---------- Exact stream socket I/O helpers ---------- */
static bool write_all(int fd, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    while (len > 0) {
        ssize_t n = send(fd, p, len, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        p += (size_t)n;
        len -= (size_t)n;
    }
    return true;
}

static bool read_all(int fd, void *buf, size_t len)
{
    uint8_t *p = (uint8_t *)buf;
    while (len > 0) {
        ssize_t n = recv(fd, p, len, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        p += (size_t)n;
        len -= (size_t)n;
    }
    return true;
}

static bool send_frame(int fd, uint16_t type, uint32_t seq, int32_t slot_id,
                       int32_t err, const void *payload, uint32_t payload_len)
{
    if (fd < 0 || payload_len > HRIL_MAX_PAYLOAD) return false;
    struct HrilMsgHdr hdr;
    hdr.magic = HRIL_MAGIC;
    hdr.version = HRIL_VERSION;
    hdr.type = type;
    hdr.seq = seq;
    hdr.slot_id = slot_id;
    hdr.err = err;
    hdr.payload_len = payload_len;
    pthread_mutex_lock(&g_br.sock_tx_mu);
    bool ok = write_all(fd, &hdr, sizeof(hdr));
    if (ok && payload_len > 0 && payload) ok = write_all(fd, payload, payload_len);
    pthread_mutex_unlock(&g_br.sock_tx_mu);
    return ok;
}

static bool send_resp(int fd, uint16_t orig_cmd, uint32_t seq, int32_t slot_id,
                      int32_t err, const void *body, size_t body_len)
{
    if (sizeof(struct HrilRespHdr) + body_len > HRIL_MAX_PAYLOAD) return false;
    uint8_t tmp[HRIL_MAX_PAYLOAD];
    struct HrilRespHdr rh = { orig_cmd, 0 };
    memcpy(tmp, &rh, sizeof(rh));
    if (body_len > 0 && body) memcpy(tmp + sizeof(rh), body, body_len);
    return send_frame(fd, HRIL_EVT_RESPONSE, seq, slot_id, err, tmp,
                      (uint32_t)(sizeof(rh) + body_len));
}

static void emit_indication(uint16_t ind_type, int32_t slot_id,
                            const void *payload, size_t payload_len)
{
    pthread_mutex_lock(&g_br.state_mu);
    int fd = g_br.client_fd;
    pthread_mutex_unlock(&g_br.state_mu);
    if (fd >= 0) {
        (void)send_frame(fd, ind_type, 0, slot_id, HRIL_ERR_NONE,
                         payload, (uint32_t)payload_len);
    }
}

/* ---------- QMI Indication Parsers (RX thread -> @hoa_ril_bridge) ---------- */
static void parse_qmi_signal_info(const uint8_t *tlvs, size_t len, struct HrilSignalInfo *out)
{
    memset(out, 0, sizeof(*out));
    const uint8_t *v = NULL;
    uint16_t l = 0;
    if (qmi_tlv_find(tlvs, len, 0x11, &v, &l) && l >= 1) {
        out->gsm_rxlev = (int8_t)v[0];
    }
    if (qmi_tlv_find(tlvs, len, 0x13, &v, &l) && l >= 3) {
        out->wcdma_rxlev = (int8_t)v[0];
        out->wcdma_ecio  = (int16_t)rd_le16(v + 1);
        out->wcdma_rscp  = out->wcdma_rxlev;
    }
    if (qmi_tlv_find(tlvs, len, 0x14, &v, &l) && l >= 6) {
        out->lte_rxlev = (int8_t)v[0];
        out->lte_rsrq  = (int8_t)v[1];
        out->lte_rsrp  = (int16_t)rd_le16(v + 2);
        out->lte_snr   = (int16_t)rd_le16(v + 4);
    }
    if (qmi_tlv_find(tlvs, len, 0x17, &v, &l) && l >= 4) {
        out->nr_rsrp = (int16_t)rd_le16(v);
        out->nr_sinr = (int16_t)rd_le16(v + 2);
    }
    if (qmi_tlv_find(tlvs, len, 0x18, &v, &l) && l >= 2) {
        out->nr_rsrq = (int16_t)rd_le16(v);
    }
}

static void parse_qmi_all_call_info(const uint8_t *tlvs, size_t len, struct HrilCallList *out)
{
    memset(out, 0, sizeof(*out));
    const uint8_t *v = NULL;
    uint16_t l = 0;
    if (!qmi_tlv_find(tlvs, len, 0x01, &v, &l) || l < 1) return;
    uint8_t num = v[0];
    size_t pos = 1;
    for (uint8_t i = 0; i < num && out->count < (int32_t)HRIL_MAX_CALLS; i++) {
        if (pos + 8 > l) break;
        uint8_t call_id    = v[pos + 0];
        uint8_t call_state = v[pos + 1];
        uint8_t call_type  = v[pos + 2];
        uint8_t dir        = v[pos + 3];
        uint8_t is_mpty    = v[pos + 5];
        pos += 8;
        if (call_state == 9) continue; /* END: omit from active list */
        struct HrilCallEntry *c = &out->calls[out->count++];
        c->index = call_id;
        c->dir = (dir == 2) ? 1 : 0; /* QMI 1=MO, 2=MT -> OHOS 0=MO, 1=MT */
        c->state = qmi_call_state_to_ohos(call_state);
        c->mode = 0; /* voice */
        c->mpty = is_mpty ? 1 : 0;
        c->voice_domain = (call_type == 0x02 || call_type == 0x03) ? 1 : 0;
        c->call_type = 0;
        c->num_type = 129;
    }
    /* TLV 0x10: Remote Party Number array */
    if (qmi_tlv_find(tlvs, len, 0x10, &v, &l) && l >= 1) {
        uint8_t nnum = v[0];
        pos = 1;
        for (uint8_t i = 0; i < nnum; i++) {
            if (pos + 3 > l) break;
            uint8_t cid  = v[pos + 0];
            uint8_t nlen = v[pos + 2];
            pos += 3;
            if (pos + nlen > l) break;
            for (int32_t j = 0; j < out->count; j++) {
                if (out->calls[j].index == cid) {
                    size_t cp = nlen < sizeof(out->calls[j].number) - 1
                                    ? nlen : sizeof(out->calls[j].number) - 1;
                    memcpy(out->calls[j].number, &v[pos], cp);
                    out->calls[j].number[cp] = '\0';
                    if (cp > 0 && out->calls[j].number[0] == '+')
                        out->calls[j].num_type = 145;
                }
            }
            pos += nlen;
        }
    }
}

static void handle_qmi_indication(int svc_idx, uint16_t msg_id,
                                  const uint8_t *tlvs, size_t tlvs_len)
{
    int32_t slot = g_br.primary_slot;
    if (svc_idx == SVC_IDX_DMS && msg_id == QMI_DMS_EVENT_REPORT_IND) {
        const uint8_t *v = NULL;
        uint16_t l = 0;
        if (qmi_tlv_find(tlvs, tlvs_len, 0x14, &v, &l) && l >= 1) {
            struct HrilIntVal iv = { (v[0] == 0) ? 1 : 0, 0 };
            pthread_mutex_lock(&g_br.state_mu);
            g_br.radio_state[0] = iv.value;
            g_br.radio_state[1] = iv.value;
            pthread_mutex_unlock(&g_br.state_mu);
            emit_indication(HRIL_IND_RADIO_STATE, 0, &iv, sizeof(iv));
        }
    } else if (svc_idx == SVC_IDX_UIM && msg_id == QMI_UIM_STATUS_CHANGE_IND) {
        struct HrilIntVal iv = { 1, 0 };
        emit_indication(HRIL_IND_SIM_STATE, 0, &iv, sizeof(iv));
        emit_indication(HRIL_IND_SIM_STATE, 1, &iv, sizeof(iv));
    } else if (svc_idx == SVC_IDX_NAS && msg_id == QMI_NAS_SERVING_SYSTEM_IND) {
        struct HrilIntVal iv = { 1, 0 };
        emit_indication(HRIL_IND_NETWORK_STATE, slot, &iv, sizeof(iv));
    } else if (svc_idx == SVC_IDX_NAS && msg_id == QMI_NAS_SIG_INFO_IND) {
        struct HrilSignalInfo sig;
        parse_qmi_signal_info(tlvs, tlvs_len, &sig);
        emit_indication(HRIL_IND_SIGNAL, slot, &sig, sizeof(sig));
    } else if (svc_idx == SVC_IDX_VOICE && msg_id == QMI_VOICE_ALL_CALL_STATUS_IND) {
        struct HrilCallList cl;
        parse_qmi_all_call_info(tlvs, tlvs_len, &cl);
        pthread_mutex_lock(&g_br.state_mu);
        g_br.last_calls[slot] = cl;
        pthread_mutex_unlock(&g_br.state_mu);
        emit_indication(HRIL_IND_CALL_STATE, slot, &cl, sizeof(cl));
    } else if (svc_idx == SVC_IDX_WMS && msg_id == QMI_WMS_EVENT_REPORT_IND) {
        const uint8_t *v = NULL;
        uint16_t l = 0;
        /* TLV 0x11: Transfer Route MT Message {ack_ind(1), tx_id(4), fmt(1), len(2), data[]} */
        if (qmi_tlv_find(tlvs, tlvs_len, 0x11, &v, &l) && l >= 8) {
            uint32_t tx_id = rd_le32(v + 1);
            uint8_t  fmt   = v[5];
            uint16_t plen  = rd_le16(v + 6);
            if (fmt == 0x06 && (size_t)8 + plen <= l) {
                struct HrilNewSmsInd sms;
                memset(&sms, 0, sizeof(sms));
                sms.ind_type = 1;
                sms.qmi_tx_id = tx_id;
                sms.pdu_len = plen <= sizeof(sms.pdu) ? plen : (uint32_t)sizeof(sms.pdu);
                memcpy(sms.pdu, v + 8, sms.pdu_len);
                pthread_mutex_lock(&g_br.state_mu);
                g_br.last_sms_qmi_txid[slot] = tx_id;
                pthread_mutex_unlock(&g_br.state_mu);
                emit_indication(HRIL_IND_NEW_SMS, slot, &sms, sizeof(sms));
            }
        }
    }
}

/* ---------- QRTR Socket Discovery & Transaction Engine ---------- */
static void *qmi_rx_loop(void *arg)
{
    (void)arg;
    while (g_br.rx_running) {
        struct pollfd pfds[SVC_IDX_COUNT + 1];
        int map[SVC_IDX_COUNT + 1];
        nfds_t nfds = 0;
        pthread_mutex_lock(&g_br.qmi_mu);
        if (g_br.rx_wake_rd >= 0) {
            pfds[nfds].fd = g_br.rx_wake_rd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            map[nfds] = -1;
            nfds++;
        }
        for (int i = 0; i < SVC_IDX_COUNT; i++) {
            if (g_br.ep[i].ready && g_br.ep[i].fd >= 0) {
                pfds[nfds].fd = g_br.ep[i].fd;
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                map[nfds] = i;
                nfds++;
            }
        }
        pthread_mutex_unlock(&g_br.qmi_mu);
        if (nfds == 0) {
            usleep(100000);
            continue;
        }
        /* Event-driven block (-1 when wake pipe is armed) eliminates 5 Hz idle CPU wakeups. */
        int r = poll(pfds, nfds, (g_br.rx_wake_rd >= 0) ? -1 : 5000);
        if (r <= 0) continue;
        for (nfds_t k = 0; k < nfds; k++) {
            if (!(pfds[k].revents & POLLIN)) continue;
            if (map[k] < 0) {
                uint8_t drain[32];
                while (read(pfds[k].fd, drain, sizeof(drain)) > 0) {}
                continue;
            }
            uint8_t buf[2048];
            struct hoa_sockaddr_qrtr from;
            socklen_t flen = sizeof(from);
            ssize_t n = recvfrom(pfds[k].fd, buf, sizeof(buf), 0,
                                 (struct sockaddr *)&from, &flen);
            if (n < (ssize_t)sizeof(struct qmi_hdr)) continue;
            if (from.sq_port == HOA_QRTR_PORT_CTRL) continue;
            struct qmi_hdr hdr;
            memcpy(&hdr, buf, sizeof(hdr));
            size_t tlv_len = (size_t)n - sizeof(hdr);
            if (hdr.msg_len < tlv_len) tlv_len = hdr.msg_len;
            int svc_idx = map[k];
            if (hdr.type == QMI_TYPE_RESP) {
                pthread_mutex_lock(&g_br.qmi_mu);
                for (int p = 0; p < QMI_MAX_PENDING; p++) {
                    if (g_br.pending[p].in_use && !g_br.pending[p].done &&
                        g_br.pending[p].svc_idx == svc_idx &&
                        g_br.pending[p].txn_id == hdr.txn_id) {
                        size_t cp = tlv_len <= sizeof(g_br.pending[p].resp)
                                        ? tlv_len : sizeof(g_br.pending[p].resp);
                        memcpy(g_br.pending[p].resp, buf + sizeof(hdr), cp);
                        g_br.pending[p].resp_len = cp;
                        g_br.pending[p].done = true;
                        pthread_cond_signal(&g_br.pending[p].cond);
                        break;
                    }
                }
                pthread_mutex_unlock(&g_br.qmi_mu);
            } else if (hdr.type == QMI_TYPE_IND) {
                handle_qmi_indication(svc_idx, hdr.msg_id, buf + sizeof(hdr), tlv_len);
            }
        }
    }
    return NULL;
}

static bool qmi_discover_endpoint(int svc_idx)
{
    int fd = socket(AF_QIPCRTR, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return false;

    /* On Linux 6.1 AF_QIPCRTR, qrtr_create() automatically assigns a local node and
     * ephemeral port; calling bind(0, 0) fails with -EINVAL. Query getsockname() directly. */
    struct hoa_sockaddr_qrtr local;
    memset(&local, 0, sizeof(local));
    socklen_t slen = sizeof(local);
    if (getsockname(fd, (struct sockaddr *)&local, &slen) != 0) {
        close(fd);
        return false;
    }

    struct hoa_sockaddr_qrtr ctrl = {
        .sq_family = AF_QIPCRTR,
        .sq_node   = local.sq_node,
        .sq_port   = HOA_QRTR_PORT_CTRL,
    };
    struct hoa_qrtr_ctrl_pkt pkt;
    memset(&pkt, 0, sizeof(pkt));
    pkt.cmd = HOA_QRTR_TYPE_NEW_LOOKUP;
    pkt.server.service = kSvcIds[svc_idx];
    pkt.server.instance = 0;

    if (sendto(fd, &pkt, sizeof(pkt), 0, (struct sockaddr *)&ctrl, sizeof(ctrl)) < 0) {
        close(fd);
        return false;
    }

    bool found = false;
    uint32_t best_node = 0, best_port = 0, best_inst = 0;
    for (int tries = 0; tries < 16; tries++) {
        struct pollfd pfd = { .fd = fd, .events = POLLIN };
        if (poll(&pfd, 1, 200) <= 0) break;
        struct hoa_qrtr_ctrl_pkt rpkt;
        struct hoa_sockaddr_qrtr from;
        socklen_t flen = sizeof(from);
        ssize_t n = recvfrom(fd, &rpkt, sizeof(rpkt), 0, (struct sockaddr *)&from, &flen);
        if (n < (ssize_t)sizeof(rpkt)) continue;
        if (rpkt.cmd != HOA_QRTR_TYPE_NEW_SERVER) continue;
        if (rpkt.server.service == 0 && rpkt.server.node == 0 && rpkt.server.port == 0)
            break; /* terminator */
        if (rpkt.server.service == kSvcIds[svc_idx] &&
            (!found || rpkt.server.instance >= best_inst)) {
            found = true;
            best_inst = rpkt.server.instance;
            best_node = rpkt.server.node;
            best_port = rpkt.server.port;
        }
    }

    if (!found) {
        close(fd);
        return false;
    }

    g_br.ep[svc_idx].fd = fd;
    g_br.ep[svc_idx].svc_id = kSvcIds[svc_idx];
    g_br.ep[svc_idx].node = best_node;
    g_br.ep[svc_idx].port = best_port;
    g_br.ep[svc_idx].ready = true;
    g_br.ep[svc_idx].next_txn = 1;
    qmi_rx_wake();
    return true;
}

static bool qmi_transact(int svc_idx, uint16_t msg_id,
                         const uint8_t *req_tlvs, size_t req_len,
                         uint8_t *resp_tlvs, size_t *resp_len,
                         int timeout_ms)
{
    if (svc_idx < 0 || svc_idx >= SVC_IDX_COUNT) return false;
    if (g_br.mock_transact) {
        return g_br.mock_transact(svc_idx, msg_id, req_tlvs, req_len,
                                  resp_tlvs, resp_len, g_br.mock_ctx);
    }

    pthread_mutex_lock(&g_br.qmi_mu);
    if (!g_br.ep[svc_idx].ready || g_br.ep[svc_idx].fd < 0) {
        if (!qmi_discover_endpoint(svc_idx)) {
            pthread_mutex_unlock(&g_br.qmi_mu);
            return false;
        }
        if (!g_br.rx_running) {
            g_br.rx_running = true;
            if (pthread_create(&g_br.rx_thread, NULL, qmi_rx_loop, NULL) != 0) {
                g_br.rx_running = false;
            }
        }
    }
    int slot = -1;
    for (int i = 0; i < QMI_MAX_PENDING; i++) {
        if (!g_br.pending[i].in_use) { slot = i; break; }
    }
    if (slot < 0) {
        pthread_mutex_unlock(&g_br.qmi_mu);
        return false;
    }
    uint16_t txn = g_br.ep[svc_idx].next_txn++;
    if (txn == 0) txn = g_br.ep[svc_idx].next_txn++;
    int fd = g_br.ep[svc_idx].fd;
    struct hoa_sockaddr_qrtr dst = {
        .sq_family = AF_QIPCRTR,
        .sq_node   = g_br.ep[svc_idx].node,
        .sq_port   = g_br.ep[svc_idx].port,
    };
    g_br.pending[slot].in_use = true;
    g_br.pending[slot].done = false;
    g_br.pending[slot].svc_idx = svc_idx;
    g_br.pending[slot].txn_id = txn;
    g_br.pending[slot].msg_id = msg_id;
    g_br.pending[slot].resp_len = 0;
    pthread_mutex_unlock(&g_br.qmi_mu);

    uint8_t pkt[2048];
    if (sizeof(struct qmi_hdr) + req_len > sizeof(pkt)) {
        pthread_mutex_lock(&g_br.qmi_mu);
        g_br.pending[slot].in_use = false;
        pthread_mutex_unlock(&g_br.qmi_mu);
        return false;
    }
    struct qmi_hdr hdr = {
        .type = QMI_TYPE_REQ,
        .txn_id = txn,
        .msg_id = msg_id,
        .msg_len = (uint16_t)req_len,
    };
    memcpy(pkt, &hdr, sizeof(hdr));
    if (req_len > 0 && req_tlvs) memcpy(pkt + sizeof(hdr), req_tlvs, req_len);
    ssize_t sn = sendto(fd, pkt, sizeof(hdr) + req_len, 0,
                        (struct sockaddr *)&dst, sizeof(dst));
    if (sn < 0) {
        pthread_mutex_lock(&g_br.qmi_mu);
        g_br.pending[slot].in_use = false;
        pthread_mutex_unlock(&g_br.qmi_mu);
        return false;
    }

    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += timeout_ms / 1000;
    ts.tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
    if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }

    pthread_mutex_lock(&g_br.qmi_mu);
    while (!g_br.pending[slot].done) {
        if (pthread_cond_timedwait(&g_br.pending[slot].cond, &g_br.qmi_mu, &ts) == ETIMEDOUT)
            break;
    }
    bool ok = g_br.pending[slot].done;
    if (ok && resp_tlvs && resp_len) {
        size_t cp = g_br.pending[slot].resp_len <= *resp_len
                        ? g_br.pending[slot].resp_len : *resp_len;
        memcpy(resp_tlvs, g_br.pending[slot].resp, cp);
        *resp_len = cp;
    }
    g_br.pending[slot].in_use = false;
    pthread_mutex_unlock(&g_br.qmi_mu);
    return ok;
}

static uint32_t qmi_service_mask(void)
{
    uint32_t mask = 0;
    for (int i = 0; i < SVC_IDX_COUNT; i++) {
        if (g_br.ep[i].ready) mask |= (1u << i);
    }
    return mask;
}

static void qmi_register_indications(void)
{
    uint8_t resp[256];
    size_t rlen;
    struct QmiBuf req;

    /* DMS operating mode events */
    if (g_br.ep[SVC_IDX_DMS].ready || g_br.mock_transact) {
        req.len = 0;
        qmi_buf_put_u8(&req, 0x11, 1);
        rlen = sizeof(resp);
        (void)qmi_transact(SVC_IDX_DMS, QMI_DMS_SET_EVENT_REPORT, req.data, req.len, resp, &rlen, 1000);
    }
    /* NAS serving system + signal info indications */
    if (g_br.ep[SVC_IDX_NAS].ready || g_br.mock_transact) {
        req.len = 0;
        qmi_buf_put_u8(&req, 0x12, 1); /* serving_system */
        qmi_buf_put_u8(&req, 0x18, 1); /* sig_info */
        rlen = sizeof(resp);
        (void)qmi_transact(SVC_IDX_NAS, QMI_NAS_INDICATION_REGISTER, req.data, req.len, resp, &rlen, 1000);
    }
    /* UIM card & slot status indications */
    if (g_br.ep[SVC_IDX_UIM].ready || g_br.mock_transact) {
        req.len = 0;
        qmi_buf_put_u32(&req, 0x01, 0x00000011u); /* card_status | slot_status */
        rlen = sizeof(resp);
        (void)qmi_transact(SVC_IDX_UIM, QMI_UIM_EVENT_REG, req.data, req.len, resp, &rlen, 1000);
    }
    /* WMS MT SMS event report + routes (3GPP Class 0..3 -> TRANSFER_AND_ACK) */
    if (g_br.ep[SVC_IDX_WMS].ready || g_br.mock_transact) {
        req.len = 0;
        qmi_buf_put_u8(&req, 0x10, 1); /* new_mt_message */
        rlen = sizeof(resp);
        (void)qmi_transact(SVC_IDX_WMS, QMI_WMS_SET_EVENT_REPORT, req.data, req.len, resp, &rlen, 1000);

        /* Set 3GPP GW routes: 5 entries {type=0(POINT_TO_POINT), class=0..3/5(NONE), storage=0xFF(NONE), val=1(TRANSFER_AND_ACK)} */
        static const uint8_t routes_tlv[] = {
            5, 0, /* uint16 count = 5 */
            0, 0, 0xFF, 1, /* Class 0 -> transfer & ack */
            0, 1, 0xFF, 1, /* Class 1 -> transfer & ack */
            0, 2, 0xFF, 1, /* Class 2 -> transfer & ack */
            0, 3, 0xFF, 1, /* Class 3 -> transfer & ack */
            0, 5, 0xFF, 1, /* Class NONE -> transfer & ack */
        };
        req.len = 0;
        qmi_buf_put_tlv(&req, 0x01, routes_tlv, sizeof(routes_tlv));
        qmi_buf_put_u8(&req, 0x10, 1); /* transfer_status_report */
        rlen = sizeof(resp);
        (void)qmi_transact(SVC_IDX_WMS, QMI_WMS_SET_ROUTES, req.data, req.len, resp, &rlen, 1000);
    }
    /* VOICE all call status + DTMF indications */
    if (g_br.ep[SVC_IDX_VOICE].ready || g_br.mock_transact) {
        req.len = 0;
        qmi_buf_put_u8(&req, 0x10, 1); /* dtmf */
        qmi_buf_put_u8(&req, 0x14, 1); /* all_call_status */
        rlen = sizeof(resp);
        (void)qmi_transact(SVC_IDX_VOICE, QMI_VOICE_INDICATION_REGISTER, req.data, req.len, resp, &rlen, 1000);
    }
}

static uint32_t __attribute__((unused)) qmi_init_all(void)
{
    if (g_br.rx_wake_rd < 0) {
        int wp[2] = { -1, -1 };
        if (pipe(wp) == 0) {
            for (int j = 0; j < 2; j++) {
                int fl = fcntl(wp[j], F_GETFL, 0);
                if (fl >= 0) (void)fcntl(wp[j], F_SETFL, fl | O_NONBLOCK);
                (void)fcntl(wp[j], F_SETFD, FD_CLOEXEC);
            }
            g_br.rx_wake_rd = wp[0];
            g_br.rx_wake_wr = wp[1];
        }
    }
    for (int i = 0; i < QMI_MAX_PENDING; i++) {
        pthread_cond_init(&g_br.pending[i].cond, NULL);
    }
    for (int i = 0; i < SVC_IDX_COUNT; i++) {
        g_br.ep[i].fd = -1;
        g_br.ep[i].ready = false;
        (void)qmi_discover_endpoint(i);
    }
    uint32_t mask = qmi_service_mask();
    if (mask != 0 && !g_br.rx_running) {
        g_br.rx_running = true;
        if (pthread_create(&g_br.rx_thread, NULL, qmi_rx_loop, NULL) != 0) {
            g_br.rx_running = false;
        } else {
            qmi_register_indications();
        }
    }
    return mask;
}

/* ---------- QMI Operation Implementations ---------- */
static int32_t op_get_radio_state(int32_t *out_state)
{
    uint8_t resp[256];
    size_t rlen = sizeof(resp);
    if (!qmi_transact(SVC_IDX_DMS, QMI_DMS_GET_OPERATING_MODE, NULL, 0, resp, &rlen, 2000)) {
        *out_state = 0;
        return HRIL_ERR_MODEM_CLOSED;
    }
    if (qmi_check_result(resp, rlen) != 0) { *out_state = 0; return HRIL_ERR_GENERIC; }
    const uint8_t *v = NULL;
    uint16_t l = 0;
    if (qmi_tlv_find(resp, rlen, 0x01, &v, &l) && l >= 1) {
        *out_state = (v[0] == 0) ? 1 : 0; /* 0 = ONLINE -> OHOS 1 = ON */
        return HRIL_ERR_NONE;
    }
    *out_state = 0;
    return HRIL_ERR_INVALID_RESPONSE;
}

static int32_t op_set_radio_state(int32_t fun)
{
    struct QmiBuf req = { .len = 0 };
    uint8_t mode = (fun == 1) ? 0u : 1u; /* 0=ONLINE, 1=LOW_POWER */
    qmi_buf_put_u8(&req, 0x01, mode);
    uint8_t resp[128];
    size_t rlen = sizeof(resp);
    if (!qmi_transact(SVC_IDX_DMS, QMI_DMS_SET_OPERATING_MODE, req.data, req.len, resp, &rlen, 3000))
        return HRIL_ERR_MODEM_CLOSED;
    int rc = qmi_check_result(resp, rlen);
    if (rc == 0) {
        pthread_mutex_lock(&g_br.state_mu);
        g_br.radio_state[0] = (fun == 1) ? 1 : 0;
        g_br.radio_state[1] = (fun == 1) ? 1 : 0;
        pthread_mutex_unlock(&g_br.state_mu);
        return HRIL_ERR_NONE;
    }
    return HRIL_ERR_GENERIC;
}

static void dms_bind_slot(int32_t slot_id)
{
    struct QmiBuf req = { .len = 0 };
    qmi_buf_put_u32(&req, 0x01, (slot_id == 1) ? 1u : 0u);
    uint8_t resp[128];
    size_t rlen = sizeof(resp);
    (void)qmi_transact(SVC_IDX_DMS, QMI_DMS_BIND_SUBSCRIPTION, req.data, req.len, resp, &rlen, 1000);
}

static int32_t op_get_dms_id(int32_t slot_id, uint8_t tlv_id, char *out, size_t out_sz)
{
    out[0] = '\0';
    dms_bind_slot(slot_id);
    uint8_t resp[512];
    size_t rlen = sizeof(resp);
    if (!qmi_transact(SVC_IDX_DMS, QMI_DMS_GET_IDS, NULL, 0, resp, &rlen, 2000))
        return HRIL_ERR_MODEM_CLOSED;
    if (qmi_check_result(resp, rlen) != 0) return HRIL_ERR_GENERIC;
    const uint8_t *v = NULL;
    uint16_t l = 0;
    if (!qmi_tlv_find(resp, rlen, tlv_id, &v, &l) || l == 0)
        return HRIL_ERR_INVALID_RESPONSE;
    size_t cp = l < out_sz - 1 ? l : out_sz - 1;
    memcpy(out, v, cp);
    out[cp] = '\0';
    return HRIL_ERR_NONE;
}

static int32_t op_get_baseband_ver(char *out, size_t out_sz)
{
    out[0] = '\0';
    uint8_t resp[512];
    size_t rlen = sizeof(resp);
    if (!qmi_transact(SVC_IDX_DMS, QMI_DMS_GET_REV_ID, NULL, 0, resp, &rlen, 2000))
        return HRIL_ERR_MODEM_CLOSED;
    if (qmi_check_result(resp, rlen) != 0) return HRIL_ERR_GENERIC;
    const uint8_t *v = NULL;
    uint16_t l = 0;
    if (!qmi_tlv_find(resp, rlen, 0x01, &v, &l) || l == 0)
        return HRIL_ERR_INVALID_RESPONSE;
    size_t cp = l < out_sz - 1 ? l : out_sz - 1;
    memcpy(out, v, cp);
    out[cp] = '\0';
    return HRIL_ERR_NONE;
}

static int32_t op_get_sim_status(int32_t slot_id, struct HrilSimStatus *out)
{
    memset(out, 0, sizeof(*out));
    out->index = slot_id;
    out->sim_state = 0; /* default absent */

    /* 1. Try GET_SLOTS_STATUS for physical ICCID */
    uint8_t sresp[512];
    size_t srlen = sizeof(sresp);
    if (qmi_transact(SVC_IDX_UIM, QMI_UIM_GET_SLOTS_STATUS, NULL, 0, sresp, &srlen, 2000) &&
        qmi_check_result(sresp, srlen) == 0) {
        const uint8_t *sv = NULL;
        uint16_t sl = 0;
        if (qmi_tlv_find(sresp, srlen, 0x10, &sv, &sl) && sl >= 1) {
            uint8_t nslots = sv[0];
            size_t pos = 1;
            for (uint8_t i = 0; i < nslots; i++) {
                if (pos + 4 > sl) break;
                uint8_t pcard = sv[pos + 0];
                uint8_t icc_len = sv[pos + 3];
                pos += 4;
                if (pos + icc_len > sl) break;
                if ((int32_t)i == slot_id) {
                    if (pcard == 2 && icc_len > 0)
                        decode_bcd_iccid(&sv[pos], icc_len, out->iccid, sizeof(out->iccid));
                }
                pos += icc_len;
            }
        }
    }

    /* 2. GET_CARD_STATUS for logical app type, PIN/PUK retries, ready state */
    uint8_t resp[1024];
    size_t rlen = sizeof(resp);
    if (!qmi_transact(SVC_IDX_UIM, QMI_UIM_GET_CARD_STATUS, NULL, 0, resp, &rlen, 2000))
        return HRIL_ERR_MODEM_CLOSED;
    if (qmi_check_result(resp, rlen) != 0) return HRIL_ERR_GENERIC;

    const uint8_t *v = NULL;
    uint16_t l = 0;
    if (!qmi_tlv_find(resp, rlen, 0x10, &v, &l) || l < 9)
        return HRIL_ERR_INVALID_RESPONSE;

    uint8_t num_cards = v[8];
    size_t pos = 9;
    for (uint8_t c = 0; c < num_cards; c++) {
        if (pos + 6 > l) break;
        uint8_t card_state = v[pos + 0];
        uint8_t num_apps   = v[pos + 5];
        pos += 6;
        uint8_t best_app_type = 0;
        uint8_t best_app_state = 0;
        uint8_t pin_ret = 3, puk_ret = 10;
        for (uint8_t a = 0; a < num_apps; a++) {
            if (pos + 7 > l) break;
            uint8_t atype  = v[pos + 0];
            uint8_t astate = v[pos + 1];
            uint8_t aidlen = v[pos + 6];
            pos += 7;
            if (pos + aidlen + 7 > l) { pos = l; break; }
            pos += aidlen;
            uint8_t p1_ret = v[pos + 2];
            uint8_t pk_ret = v[pos + 3];
            pos += 7;
            if (atype == 2 || (atype == 1 && best_app_type != 2)) {
                best_app_type = atype;
                best_app_state = astate;
                pin_ret = p1_ret;
                puk_ret = pk_ret;
            }
        }
        if ((int32_t)c == slot_id) {
            out->sim_type = (best_app_type == 2) ? 2 : ((best_app_type == 1) ? 1 : 0);
            out->sim_state = qmi_uim_app_state_to_ohos(card_state, best_app_state);
            out->pin_retries = pin_ret;
            out->puk_retries = puk_ret;
            return HRIL_ERR_NONE;
        }
    }
    return HRIL_ERR_NONE;
}

static int32_t op_sim_read_transparent(int32_t slot_id, uint16_t file_id,
                                       const char *path_hex, uint16_t offset, uint16_t length,
                                       uint8_t *sw1, uint8_t *sw2,
                                       uint8_t *out_bytes, size_t *out_len)
{
    struct QmiBuf req = { .len = 0 };
    uint8_t sess[2] = { (slot_id == 1) ? 0x02u : 0x00u, 0x00u }; /* GW Primary / Secondary */
    qmi_buf_put_tlv(&req, 0x01, sess, sizeof(sess));

    uint8_t fbuf[20];
    wr_le16(fbuf, file_id);
    size_t plen = encode_qmi_uim_path(path_hex, &fbuf[3], sizeof(fbuf) - 3);
    fbuf[2] = (uint8_t)plen;
    qmi_buf_put_tlv(&req, 0x02, fbuf, (uint16_t)(3 + plen));

    uint8_t rinfo[4];
    wr_le16(rinfo, offset);
    wr_le16(rinfo + 2, length);
    qmi_buf_put_tlv(&req, 0x03, rinfo, 4);

    uint8_t resp[1024];
    size_t rlen = sizeof(resp);
    if (!qmi_transact(SVC_IDX_UIM, QMI_UIM_READ_TRANSPARENT, req.data, req.len, resp, &rlen, 3000))
        return HRIL_ERR_MODEM_CLOSED;

    const uint8_t *v = NULL;
    uint16_t l = 0;
    *sw1 = 0x6F; *sw2 = 0x00;
    if (qmi_tlv_find(resp, rlen, 0x10, &v, &l) && l >= 2) {
        *sw1 = v[0]; *sw2 = v[1];
    }
    if (qmi_check_result(resp, rlen) != 0) {
        if (out_len) *out_len = 0;
        return HRIL_ERR_GENERIC;
    }
    if (qmi_tlv_find(resp, rlen, 0x11, &v, &l) && l >= 2) {
        uint16_t dlen = rd_le16(v);
        if ((size_t)2 + dlen > l) dlen = (uint16_t)(l - 2);
        if (out_bytes && out_len) {
            size_t cp = dlen <= *out_len ? dlen : *out_len;
            memcpy(out_bytes, v + 2, cp);
            *out_len = cp;
        }
        if (*sw1 == 0x6F && *sw2 == 0x00) { *sw1 = 0x90; *sw2 = 0x00; }
        return HRIL_ERR_NONE;
    }
    if (out_len) *out_len = 0;
    return HRIL_ERR_INVALID_RESPONSE;
}

static int32_t op_get_imsi(int32_t slot_id, char *out, size_t out_sz)
{
    uint8_t sw1 = 0, sw2 = 0;
    uint8_t raw[32];
    size_t rlen = sizeof(raw);
    int32_t rc = op_sim_read_transparent(slot_id, 0x6F07, "3F007FFF", 0, 0, &sw1, &sw2, raw, &rlen);
    if (rc != HRIL_ERR_NONE) {
        rlen = sizeof(raw);
        rc = op_sim_read_transparent(slot_id, 0x6F07, "3F007F20", 0, 0, &sw1, &sw2, raw, &rlen);
    }
    if (rc != HRIL_ERR_NONE) return rc;
    return decode_ef_imsi(raw, rlen, out, out_sz) ? HRIL_ERR_NONE : HRIL_ERR_INVALID_RESPONSE;
}

static int32_t op_sim_io(int32_t slot_id, const struct HrilSimIoReq *in, struct HrilSimIoResp *out)
{
    memset(out, 0, sizeof(*out));
    uint8_t sw1 = 0x6F, sw2 = 0x00;
    const char *path = in->path[0] ? in->path : "3F007FFF";

    if (in->command == 176) { /* READ_BINARY */
        uint8_t raw[256];
        size_t rlen = sizeof(raw);
        uint16_t off = (uint16_t)(((in->p1 & 0xff) << 8) | (in->p2 & 0xff));
        int32_t rc = op_sim_read_transparent(slot_id, (uint16_t)in->file_id, path,
                                             off, (uint16_t)in->p3, &sw1, &sw2, raw, &rlen);
        out->sw1 = sw1; out->sw2 = sw2;
        if (rc == HRIL_ERR_NONE) hex_encode(raw, rlen, out->response, sizeof(out->response));
        return rc;
    } else if (in->command == 178) { /* READ_RECORD */
        struct QmiBuf req = { .len = 0 };
        uint8_t sess[2] = { (slot_id == 1) ? 0x02u : 0x00u, 0x00u };
        qmi_buf_put_tlv(&req, 0x01, sess, sizeof(sess));
        uint8_t fbuf[20];
        wr_le16(fbuf, (uint16_t)in->file_id);
        size_t plen = encode_qmi_uim_path(path, &fbuf[3], sizeof(fbuf) - 3);
        fbuf[2] = (uint8_t)plen;
        qmi_buf_put_tlv(&req, 0x02, fbuf, (uint16_t)(3 + plen));
        uint8_t rinfo[4];
        wr_le16(rinfo, (uint16_t)in->p1); /* record number */
        wr_le16(rinfo + 2, (uint16_t)in->p3);
        qmi_buf_put_tlv(&req, 0x03, rinfo, 4);
        uint8_t resp[1024];
        size_t rlen = sizeof(resp);
        if (!qmi_transact(SVC_IDX_UIM, QMI_UIM_READ_RECORD, req.data, req.len, resp, &rlen, 3000))
            return HRIL_ERR_MODEM_CLOSED;
        const uint8_t *v = NULL; uint16_t l = 0;
        if (qmi_tlv_find(resp, rlen, 0x10, &v, &l) && l >= 2) { out->sw1 = v[0]; out->sw2 = v[1]; }
        if (qmi_check_result(resp, rlen) != 0) return HRIL_ERR_GENERIC;
        if (qmi_tlv_find(resp, rlen, 0x11, &v, &l) && l >= 2) {
            uint16_t dlen = rd_le16(v);
            if ((size_t)2 + dlen > l) dlen = (uint16_t)(l - 2);
            hex_encode(v + 2, dlen, out->response, sizeof(out->response));
            if (out->sw1 == 0) { out->sw1 = 0x90; out->sw2 = 0x00; }
            return HRIL_ERR_NONE;
        }
        return HRIL_ERR_INVALID_RESPONSE;
    } else if (in->command == 192) { /* GET_RESPONSE -> GET_FILE_ATTRIBUTES */
        struct QmiBuf req = { .len = 0 };
        uint8_t sess[2] = { (slot_id == 1) ? 0x02u : 0x00u, 0x00u };
        qmi_buf_put_tlv(&req, 0x01, sess, sizeof(sess));
        uint8_t fbuf[20];
        wr_le16(fbuf, (uint16_t)in->file_id);
        size_t plen = encode_qmi_uim_path(path, &fbuf[3], sizeof(fbuf) - 3);
        fbuf[2] = (uint8_t)plen;
        qmi_buf_put_tlv(&req, 0x02, fbuf, (uint16_t)(3 + plen));
        uint8_t resp[512];
        size_t rlen = sizeof(resp);
        if (!qmi_transact(SVC_IDX_UIM, QMI_UIM_GET_FILE_ATTRIBUTES, req.data, req.len, resp, &rlen, 3000))
            return HRIL_ERR_MODEM_CLOSED;
        const uint8_t *v = NULL; uint16_t l = 0;
        if (qmi_tlv_find(resp, rlen, 0x10, &v, &l) && l >= 2) { out->sw1 = v[0]; out->sw2 = v[1]; }
        if (qmi_check_result(resp, rlen) != 0) return HRIL_ERR_GENERIC;
        if (qmi_tlv_find(resp, rlen, 0x11, &v, &l) && l >= 7) {
            uint16_t fsz  = rd_le16(v + 0);
            uint16_t fid  = rd_le16(v + 2);
            uint8_t  ftyp = v[4];
            uint16_t rsz  = rd_le16(v + 5);
            uint8_t hdr15[15];
            synth_ef_get_response(fsz, fid, ftyp, rsz, hdr15);
            hex_encode(hdr15, sizeof(hdr15), out->response, sizeof(out->response));
            if (out->sw1 == 0) { out->sw1 = 0x90; out->sw2 = 0x00; }
            return HRIL_ERR_NONE;
        }
        return HRIL_ERR_INVALID_RESPONSE;
    }
    return HRIL_ERR_NOT_IMPLEMENTED;
}

static int32_t op_verify_pin(int32_t slot_id, const struct HrilPinReq *in, struct HrilLockResp *out)
{
    memset(out, 0, sizeof(*out));
    struct QmiBuf req = { .len = 0 };
    uint8_t sess[2] = { (slot_id == 1) ? 0x02u : 0x00u, 0x00u };
    qmi_buf_put_tlv(&req, 0x01, sess, sizeof(sess));
    uint8_t pbuf[40];
    size_t plen = strnlen(in->pin, sizeof(in->pin) - 1);
    pbuf[0] = (uint8_t)(in->pin_id ? in->pin_id : 1);
    pbuf[1] = (uint8_t)plen;
    memcpy(pbuf + 2, in->pin, plen);
    qmi_buf_put_tlv(&req, 0x02, pbuf, (uint16_t)(2 + plen));

    uint8_t resp[256];
    size_t rlen = sizeof(resp);
    if (!qmi_transact(SVC_IDX_UIM, QMI_UIM_VERIFY_PIN, req.data, req.len, resp, &rlen, 3000))
        return HRIL_ERR_MODEM_CLOSED;
    const uint8_t *v = NULL; uint16_t l = 0;
    if (qmi_tlv_find(resp, rlen, 0x10, &v, &l) && l >= 2) out->remain = v[0];
    int qerr = qmi_check_result(resp, rlen);
    out->result = (qerr == 0) ? 0 : HRIL_ERR_PIN_INCORRECT;
    return (qerr == 0) ? HRIL_ERR_NONE : HRIL_ERR_PIN_INCORRECT;
}

static int32_t op_unblock_puk(int32_t slot_id, const struct HrilPinReq *in, struct HrilLockResp *out)
{
    memset(out, 0, sizeof(*out));
    struct QmiBuf req = { .len = 0 };
    uint8_t sess[2] = { (slot_id == 1) ? 0x02u : 0x00u, 0x00u };
    qmi_buf_put_tlv(&req, 0x01, sess, sizeof(sess));
    uint8_t ubuf[80];
    size_t puk_len = strnlen(in->new_pin, sizeof(in->new_pin) - 1);
    size_t npin_len = strnlen(in->pin, sizeof(in->pin) - 1);
    ubuf[0] = (uint8_t)(in->pin_id ? in->pin_id : 1);
    ubuf[1] = (uint8_t)puk_len;
    memcpy(ubuf + 2, in->new_pin, puk_len);
    ubuf[2 + puk_len] = (uint8_t)npin_len;
    memcpy(ubuf + 3 + puk_len, in->pin, npin_len);
    qmi_buf_put_tlv(&req, 0x02, ubuf, (uint16_t)(3 + puk_len + npin_len));

    uint8_t resp[256];
    size_t rlen = sizeof(resp);
    if (!qmi_transact(SVC_IDX_UIM, QMI_UIM_UNBLOCK_PIN, req.data, req.len, resp, &rlen, 3000))
        return HRIL_ERR_MODEM_CLOSED;
    const uint8_t *v = NULL; uint16_t l = 0;
    if (qmi_tlv_find(resp, rlen, 0x10, &v, &l) && l >= 2) out->remain = v[1];
    int qerr = qmi_check_result(resp, rlen);
    out->result = (qerr == 0) ? 0 : HRIL_ERR_PIN_INCORRECT;
    return (qerr == 0) ? HRIL_ERR_NONE : HRIL_ERR_PIN_INCORRECT;
}

static int32_t op_change_pin(int32_t slot_id, const struct HrilPinReq *in, struct HrilLockResp *out)
{
    memset(out, 0, sizeof(*out));
    struct QmiBuf req = { .len = 0 };
    uint8_t sess[2] = { (slot_id == 1) ? 0x02u : 0x00u, 0x00u };
    qmi_buf_put_tlv(&req, 0x01, sess, sizeof(sess));
    uint8_t cbuf[80];
    size_t old_len = strnlen(in->pin, sizeof(in->pin) - 1);
    size_t new_len = strnlen(in->new_pin, sizeof(in->new_pin) - 1);
    cbuf[0] = (uint8_t)(in->pin_id ? in->pin_id : 1);
    cbuf[1] = (uint8_t)old_len;
    memcpy(cbuf + 2, in->pin, old_len);
    cbuf[2 + old_len] = (uint8_t)new_len;
    memcpy(cbuf + 3 + old_len, in->new_pin, new_len);
    qmi_buf_put_tlv(&req, 0x02, cbuf, (uint16_t)(3 + old_len + new_len));

    uint8_t resp[256];
    size_t rlen = sizeof(resp);
    if (!qmi_transact(SVC_IDX_UIM, QMI_UIM_CHANGE_PIN, req.data, req.len, resp, &rlen, 3000))
        return HRIL_ERR_MODEM_CLOSED;
    const uint8_t *v = NULL; uint16_t l = 0;
    if (qmi_tlv_find(resp, rlen, 0x10, &v, &l) && l >= 2) out->remain = v[0];
    int qerr = qmi_check_result(resp, rlen);
    out->result = (qerr == 0) ? 0 : HRIL_ERR_PIN_INCORRECT;
    return (qerr == 0) ? HRIL_ERR_NONE : HRIL_ERR_PIN_INCORRECT;
}

static int32_t op_set_sim_lock(int32_t slot_id, const struct HrilPinReq *in, struct HrilLockResp *out)
{
    memset(out, 0, sizeof(*out));
    struct QmiBuf req = { .len = 0 };
    uint8_t sess[2] = { (slot_id == 1) ? 0x02u : 0x00u, 0x00u };
    qmi_buf_put_tlv(&req, 0x01, sess, sizeof(sess));
    uint8_t sbuf[44];
    size_t plen = strnlen(in->pin, sizeof(in->pin) - 1);
    sbuf[0] = (uint8_t)(in->pin_id ? in->pin_id : 1);
    sbuf[1] = in->enable ? 1u : 0u;
    sbuf[2] = (uint8_t)plen;
    memcpy(sbuf + 3, in->pin, plen);
    qmi_buf_put_tlv(&req, 0x02, sbuf, (uint16_t)(3 + plen));

    uint8_t resp[256];
    size_t rlen = sizeof(resp);
    if (!qmi_transact(SVC_IDX_UIM, QMI_UIM_SET_PIN_PROTECTION, req.data, req.len, resp, &rlen, 3000))
        return HRIL_ERR_MODEM_CLOSED;
    const uint8_t *v = NULL; uint16_t l = 0;
    if (qmi_tlv_find(resp, rlen, 0x10, &v, &l) && l >= 2) out->remain = v[0];
    int qerr = qmi_check_result(resp, rlen);
    out->result = (qerr == 0) ? 0 : HRIL_ERR_PIN_INCORRECT;
    return (qerr == 0) ? HRIL_ERR_NONE : HRIL_ERR_PIN_INCORRECT;
}

static int32_t op_open_logical_channel(int32_t slot_id, const struct HrilOpenChannelReq *in,
                                       struct HrilOpenChannelResp *out)
{
    memset(out, 0, sizeof(*out));
    struct QmiBuf req = { .len = 0 };
    qmi_buf_put_u8(&req, 0x01, (uint8_t)(slot_id + 1)); /* physical slot 1/2 */
    if (in->aid[0]) {
        uint8_t aid_bin[32];
        int alen = hex_decode(in->aid, aid_bin, sizeof(aid_bin));
        if (alen > 0) {
            uint8_t abuf[34];
            abuf[0] = (uint8_t)alen;
            memcpy(abuf + 1, aid_bin, (size_t)alen);
            qmi_buf_put_tlv(&req, 0x10, abuf, (uint16_t)(1 + alen));
        }
    }
    uint8_t resp[512];
    size_t rlen = sizeof(resp);
    if (!qmi_transact(SVC_IDX_UIM, QMI_UIM_LOGICAL_CHANNEL, req.data, req.len, resp, &rlen, 3000))
        return HRIL_ERR_MODEM_CLOSED;
    const uint8_t *v = NULL; uint16_t l = 0;
    if (qmi_tlv_find(resp, rlen, 0x10, &v, &l) && l >= 1) out->channel_id = v[0];
    if (qmi_tlv_find(resp, rlen, 0x11, &v, &l) && l >= 2) { out->sw1 = v[0]; out->sw2 = v[1]; }
    if (qmi_tlv_find(resp, rlen, 0x12, &v, &l) && l >= 1) {
        uint8_t slen = v[0];
        if ((size_t)1 + slen <= l) hex_encode(v + 1, slen, out->response, sizeof(out->response));
    }
    return (qmi_check_result(resp, rlen) == 0) ? HRIL_ERR_NONE : HRIL_ERR_GENERIC;
}

static int32_t op_close_logical_channel(int32_t slot_id, int32_t ch_id)
{
    struct QmiBuf req = { .len = 0 };
    qmi_buf_put_u8(&req, 0x01, (uint8_t)(slot_id + 1));
    qmi_buf_put_u8(&req, 0x11, (uint8_t)ch_id); /* terminate channel_id */
    uint8_t resp[128];
    size_t rlen = sizeof(resp);
    if (!qmi_transact(SVC_IDX_UIM, QMI_UIM_LOGICAL_CHANNEL, req.data, req.len, resp, &rlen, 2000))
        return HRIL_ERR_MODEM_CLOSED;
    return (qmi_check_result(resp, rlen) == 0) ? HRIL_ERR_NONE : HRIL_ERR_GENERIC;
}

static int32_t op_transmit_apdu(int32_t slot_id, const struct HrilApduReq *in,
                                struct HrilSimIoResp *out)
{
    memset(out, 0, sizeof(*out));
    uint8_t apdu[270];
    size_t pos = 0;
    apdu[pos++] = (uint8_t)in->cla;
    apdu[pos++] = (uint8_t)in->ins;
    apdu[pos++] = (uint8_t)in->p1;
    apdu[pos++] = (uint8_t)in->p2;
    if (in->p3 >= 0) apdu[pos++] = (uint8_t)in->p3;
    if (in->data[0]) {
        int dlen = hex_decode(in->data, apdu + pos, sizeof(apdu) - pos);
        if (dlen < 0) return HRIL_ERR_INVALID_PARAM;
        pos += (size_t)dlen;
    }
    uint8_t abuf[2 + 270];
    wr_le16(abuf, (uint16_t)pos);
    memcpy(abuf + 2, apdu, pos);

    struct QmiBuf req = { .len = 0 };
    qmi_buf_put_u8(&req, 0x01, (uint8_t)(slot_id + 1));
    qmi_buf_put_tlv(&req, 0x02, abuf, (uint16_t)(2 + pos));
    if (in->channel_id > 0) qmi_buf_put_u8(&req, 0x10, (uint8_t)in->channel_id);

    uint8_t resp[1024];
    size_t rlen = sizeof(resp);
    if (!qmi_transact(SVC_IDX_UIM, QMI_UIM_SEND_APDU, req.data, req.len, resp, &rlen, 3000))
        return HRIL_ERR_MODEM_CLOSED;
    if (qmi_check_result(resp, rlen) != 0) return HRIL_ERR_GENERIC;
    const uint8_t *v = NULL; uint16_t l = 0;
    if (qmi_tlv_find(resp, rlen, 0x10, &v, &l) && l >= 2) {
        uint16_t rsz = rd_le16(v);
        if ((size_t)2 + rsz > l) rsz = (uint16_t)(l - 2);
        if (rsz >= 2) {
            out->sw1 = v[2 + rsz - 2];
            out->sw2 = v[2 + rsz - 1];
            if (rsz > 2) hex_encode(v + 2, (size_t)(rsz - 2), out->response, sizeof(out->response));
        }
        return HRIL_ERR_NONE;
    }
    return HRIL_ERR_INVALID_RESPONSE;
}

static int32_t op_get_serving_system(struct HrilRegStatus *cs_out,
                                     struct HrilRegStatus *ps_out,
                                     struct HrilOperatorInfo *op_out,
                                     struct HrilVoiceTech *vt_out)
{
    uint8_t resp[1024];
    size_t rlen = sizeof(resp);
    if (!qmi_transact(SVC_IDX_NAS, QMI_NAS_GET_SERVING_SYSTEM, NULL, 0, resp, &rlen, 2000))
        return HRIL_ERR_MODEM_CLOSED;
    if (qmi_check_result(resp, rlen) != 0) return HRIL_ERR_GENERIC;

    const uint8_t *v = NULL;
    uint16_t l = 0;
    uint8_t reg_state = 0, cs_att = 0, ps_att = 0, rif = 0, roam = 1;
    if (qmi_tlv_find(resp, rlen, 0x01, &v, &l) && l >= 5) {
        reg_state = v[0];
        cs_att = v[1];
        ps_att = v[2];
        uint8_t nrif = v[4];
        if (nrif > 0 && l >= 5 + nrif) rif = v[5 + nrif - 1]; /* highest RAT */
    }
    if (qmi_tlv_find(resp, rlen, 0x10, &v, &l) && l >= 1) roam = v[0];

    int32_t lac_tac = 0, cell_id = 0;
    if (qmi_tlv_find(resp, rlen, 0x1D, &v, &l) && l >= 2) lac_tac = rd_le16(v);
    if (qmi_tlv_find(resp, rlen, 0x24, &v, &l) && l >= 2) lac_tac = rd_le16(v); /* LTE TAC */
    if (qmi_tlv_find(resp, rlen, 0x1E, &v, &l) && l >= 4) cell_id = (int32_t)rd_le32(v);

    int32_t rat = qmi_radio_if_to_ohos_rat(rif);
    int32_t oh_reg = qmi_reg_state_to_ohos(reg_state, roam);

    if (cs_out) {
        memset(cs_out, 0, sizeof(*cs_out));
        cs_out->reg_status = (cs_att == 1 || oh_reg == 1 || oh_reg == 5) ? oh_reg : 0;
        cs_out->lac_or_tac = lac_tac;
        cs_out->cell_id = cell_id;
        cs_out->radio_tech = rat;
    }
    if (ps_out) {
        memset(ps_out, 0, sizeof(*ps_out));
        ps_out->reg_status = (ps_att == 1 || oh_reg == 1 || oh_reg == 5) ? oh_reg : 0;
        ps_out->lac_or_tac = lac_tac;
        ps_out->cell_id = cell_id;
        ps_out->radio_tech = rat;
        ps_out->is_nr_available = (rat == 12) ? 1 : 0;
        ps_out->is_endc_available = (rat == 9 || rat == 12) ? 1 : 0;
    }
    if (op_out) {
        memset(op_out, 0, sizeof(*op_out));
        bool pcs3 = false;
        if (qmi_tlv_find(resp, rlen, 0x2F, &v, &l) && l >= 1) pcs3 = (v[0] != 0);
        if (qmi_tlv_find(resp, rlen, 0x12, &v, &l) && l >= 5) {
            uint16_t mcc = rd_le16(v + 0);
            uint16_t mnc = rd_le16(v + 2);
            uint8_t dlen = v[4];
            if (mcc != 0xFFFF && mnc != 0xFFFF) {
                snprintf(op_out->numeric, sizeof(op_out->numeric),
                         pcs3 ? "%03u%03u" : "%03u%02u", (unsigned)mcc, (unsigned)mnc);
            }
            if (dlen > 0 && (size_t)5 + dlen <= l) {
                size_t cp = dlen < sizeof(op_out->long_name) - 1 ? dlen : sizeof(op_out->long_name) - 1;
                memcpy(op_out->long_name, v + 5, cp);
                op_out->long_name[cp] = '\0';
                snprintf(op_out->short_name, sizeof(op_out->short_name), "%.*s",
                         (int)(sizeof(op_out->short_name) - 1), op_out->long_name);
            }
        }
    }
    if (vt_out) {
        memset(vt_out, 0, sizeof(*vt_out));
        vt_out->srv_status = (oh_reg == 1 || oh_reg == 5) ? 2 : 0;
        vt_out->srv_domain = (cs_att == 1 && ps_att == 1) ? 3 :
                             (cs_att == 1 ? 1 : (ps_att == 1 ? 2 : 0));
        vt_out->roam_status = (roam == 0) ? 1 : 0;
        vt_out->sim_status = 1;
        vt_out->act_type = rat;
        vt_out->sys_mode = (rat == 12) ? 6 : (rat == 9 ? 5 : (rat == 3 ? 3 : (rat == 1 ? 1 : 0)));
        const char *rn = (rat == 12) ? "NR" : (rat == 9 ? "LTE" : (rat == 3 ? "WCDMA" : (rat == 1 ? "GSM" : "UNKNOWN")));
        snprintf(vt_out->sys_mode_name, sizeof(vt_out->sys_mode_name), "%s", rn);
        snprintf(vt_out->act_name, sizeof(vt_out->act_name), "%s", rn);
    }
    return HRIL_ERR_NONE;
}

static int32_t op_get_signal(struct HrilSignalInfo *out)
{
    memset(out, 0, sizeof(*out));
    uint8_t resp[512];
    size_t rlen = sizeof(resp);
    if (!qmi_transact(SVC_IDX_NAS, QMI_NAS_GET_SIGNAL_INFO, NULL, 0, resp, &rlen, 2000))
        return HRIL_ERR_MODEM_CLOSED;
    if (qmi_check_result(resp, rlen) != 0) return HRIL_ERR_GENERIC;
    parse_qmi_signal_info(resp, rlen, out);
    return HRIL_ERR_NONE;
}

static uint16_t ohos_pref_net_to_qmi_mode_pref(int32_t ohos_pref)
{
    /* QMI NAS mode_pref bits: 0x04=GSM, 0x08=UMTS, 0x10=LTE, 0x40=NR5G */
    switch (ohos_pref) {
    case 1:  return 0x0004u; /* GSM only */
    case 2:  return 0x0008u; /* WCDMA only */
    case 3:  return 0x0010u; /* LTE only */
    case 4:  return 0x0018u; /* LTE + WCDMA */
    case 5:  return 0x001Cu; /* LTE + WCDMA + GSM */
    case 6:  return 0x000Cu; /* WCDMA + GSM */
    case 31: return 0x0040u; /* NR only */
    case 32: return 0x0050u; /* NR + LTE */
    case 33: return 0x0058u; /* NR + LTE + WCDMA */
    default: return 0x005Cu; /* Auto: NR5G + LTE + WCDMA + GSM */
    }
}

static int32_t qmi_mode_pref_to_ohos(uint16_t mp)
{
    if ((mp & 0x0040u) && (mp & 0x0010u)) return 12; /* Auto 5G/4G/3G/2G */
    if (mp == 0x0040u) return 31; /* NR only */
    if ((mp & 0x0010u) && (mp & 0x0008u) && (mp & 0x0004u)) return 5;
    if (mp == 0x0010u) return 3;  /* LTE only */
    if (mp == 0x0008u) return 2;  /* WCDMA only */
    if (mp == 0x0004u) return 1;  /* GSM only */
    return 12;
}

static int32_t op_get_pref_net(int32_t *out_pref)
{
    *out_pref = 12;
    uint8_t resp[512];
    size_t rlen = sizeof(resp);
    if (!qmi_transact(SVC_IDX_NAS, QMI_NAS_GET_SYS_SEL_PREF, NULL, 0, resp, &rlen, 2000))
        return HRIL_ERR_MODEM_CLOSED;
    if (qmi_check_result(resp, rlen) != 0) return HRIL_ERR_GENERIC;
    const uint8_t *v = NULL; uint16_t l = 0;
    if (qmi_tlv_find(resp, rlen, 0x11, &v, &l) && l >= 2) {
        *out_pref = qmi_mode_pref_to_ohos(rd_le16(v));
    }
    return HRIL_ERR_NONE;
}

static int32_t op_set_pref_net(int32_t ohos_pref)
{
    uint8_t mp[2];
    wr_le16(mp, ohos_pref_net_to_qmi_mode_pref(ohos_pref));
    struct QmiBuf req = { .len = 0 };
    qmi_buf_put_tlv(&req, 0x11, mp, 2);
    qmi_buf_put_u8(&req, 0x17, 1u); /* permanent change */
    uint8_t resp[128];
    size_t rlen = sizeof(resp);
    if (!qmi_transact(SVC_IDX_NAS, QMI_NAS_SET_SYS_SEL_PREF, req.data, req.len, resp, &rlen, 3000))
        return HRIL_ERR_MODEM_CLOSED;
    return (qmi_check_result(resp, rlen) == 0) ? HRIL_ERR_NONE : HRIL_ERR_GENERIC;
}

static int32_t op_set_net_sel_mode(const struct HrilNetSelMode *in)
{
    struct QmiBuf req = { .len = 0 };
    if (in->select_mode == 1 && strlen(in->oper) >= 5) {
        /* Manual registration: TLV 0x01=2(MANUAL), TLV 0x10={mcc(u16), mnc(u16), rat(u8)} */
        char mcc_s[4] = { in->oper[0], in->oper[1], in->oper[2], '\0' };
        uint16_t mcc = (uint16_t)atoi(mcc_s);
        uint16_t mnc = (uint16_t)atoi(in->oper + 3);
        uint8_t man[5];
        wr_le16(man, mcc);
        wr_le16(man + 2, mnc);
        man[4] = 8u; /* LTE default */
        qmi_buf_put_u8(&req, 0x01, 2u);
        qmi_buf_put_tlv(&req, 0x10, man, sizeof(man));
    } else {
        qmi_buf_put_u8(&req, 0x01, 1u); /* AUTOMATIC */
    }
    uint8_t resp[128];
    size_t rlen = sizeof(resp);
    if (!qmi_transact(SVC_IDX_NAS, QMI_NAS_INITIATE_NET_REGISTER, req.data, req.len, resp, &rlen, 5000))
        return HRIL_ERR_MODEM_CLOSED;
    return (qmi_check_result(resp, rlen) == 0) ? HRIL_ERR_NONE : HRIL_ERR_GENERIC;
}

static int32_t op_network_scan(struct HrilNetScanList *out)
{
    memset(out, 0, sizeof(*out));
    struct QmiBuf req = { .len = 0 };
    qmi_buf_put_u8(&req, 0x10, 0x1Fu); /* GSM|UMTS|LTE|NR5G */
    uint8_t resp[2048];
    size_t rlen = sizeof(resp);
    if (!qmi_transact(SVC_IDX_NAS, QMI_NAS_PERFORM_NETWORK_SCAN, req.data, req.len, resp, &rlen, 15000))
        return HRIL_ERR_MODEM_CLOSED;
    if (qmi_check_result(resp, rlen) != 0) return HRIL_ERR_GENERIC;

    const uint8_t *v = NULL; uint16_t l = 0;
    if (qmi_tlv_find(resp, rlen, 0x10, &v, &l) && l >= 2) {
        uint16_t cnt = rd_le16(v);
        size_t pos = 2;
        for (uint16_t i = 0; i < cnt && out->count < (int32_t)HRIL_MAX_NET_SCAN; i++) {
            if (pos + 6 > l) break;
            uint16_t mcc = rd_le16(v + pos);
            uint16_t mnc = rd_le16(v + pos + 2);
            uint8_t  nst = v[pos + 4];
            uint8_t  dlen = v[pos + 5];
            pos += 6;
            if (pos + dlen > l) break;
            struct HrilNetScanEntry *e = &out->items[out->count++];
            snprintf(e->numeric, sizeof(e->numeric), "%03u%02u", (unsigned)mcc, (unsigned)mnc);
            size_t cp = dlen < sizeof(e->long_name) - 1 ? dlen : sizeof(e->long_name) - 1;
            memcpy(e->long_name, v + pos, cp);
            e->long_name[cp] = '\0';
            snprintf(e->short_name, sizeof(e->short_name), "%.*s",
                     (int)(sizeof(e->short_name) - 1), e->long_name);
            e->status = (nst & 0x02) ? 2 : ((nst & 0x01) ? 1 : ((nst & 0x04) ? 3 : 0));
            e->rat = 9; /* refined by TLV 0x11 if present */
            pos += dlen;
        }
    }
    /* Optional TLV 0x11: Radio Access Technology list {cnt(u16), {mcc(u16), mnc(u16), rat(u8)}[]} */
    if (qmi_tlv_find(resp, rlen, 0x11, &v, &l) && l >= 2) {
        uint16_t rcnt = rd_le16(v);
        size_t pos = 2;
        for (uint16_t i = 0; i < rcnt && (int32_t)i < out->count; i++) {
            if (pos + 5 > l) break;
            out->items[i].rat = qmi_radio_if_to_ohos_rat(v[pos + 4]);
            pos += 5;
        }
    }
    return HRIL_ERR_NONE;
}

static void voice_bind_slot(int32_t slot_id)
{
    struct QmiBuf req = { .len = 0 };
    qmi_buf_put_u8(&req, 0x01, (slot_id == 1) ? 1u : 0u);
    uint8_t resp[128];
    size_t rlen = sizeof(resp);
    (void)qmi_transact(SVC_IDX_VOICE, QMI_VOICE_BIND_SUBSCRIPTION, req.data, req.len, resp, &rlen, 1000);
}

static int32_t op_get_call_list(int32_t slot_id, struct HrilCallList *out)
{
    voice_bind_slot(slot_id);
    memset(out, 0, sizeof(*out));
    uint8_t resp[1024];
    size_t rlen = sizeof(resp);
    if (!qmi_transact(SVC_IDX_VOICE, QMI_VOICE_GET_ALL_CALL_INFO, NULL, 0, resp, &rlen, 2000))
        return HRIL_ERR_MODEM_CLOSED;
    if (qmi_check_result(resp, rlen) != 0) return HRIL_ERR_NONE; /* empty call list */
    parse_qmi_all_call_info(resp, rlen, out);
    return HRIL_ERR_NONE;
}

static int32_t op_dial(int32_t slot_id, const struct HrilDialReq *in)
{
    if (!in->number[0]) return HRIL_ERR_INVALID_PARAM;
    voice_bind_slot(slot_id);
    struct QmiBuf req = { .len = 0 };
    size_t nlen = strnlen(in->number, sizeof(in->number) - 1);
    qmi_buf_put_tlv(&req, 0x01, in->number, (uint16_t)nlen);
    qmi_buf_put_u8(&req, 0x10, in->is_emergency ? 0x09u : 0x00u);
    if (in->clir == 1 || in->clir == 2) qmi_buf_put_u8(&req, 0x11, (uint8_t)in->clir);
    uint8_t resp[256];
    size_t rlen = sizeof(resp);
    if (!qmi_transact(SVC_IDX_VOICE, QMI_VOICE_DIAL_CALL, req.data, req.len, resp, &rlen, 5000))
        return HRIL_ERR_MODEM_CLOSED;
    return (qmi_check_result(resp, rlen) == 0) ? HRIL_ERR_NONE : HRIL_ERR_GENERIC;
}

static int32_t op_voice_call_id_cmd(int32_t slot_id, uint16_t msg_id, int32_t call_id)
{
    voice_bind_slot(slot_id);
    struct QmiBuf req = { .len = 0 };
    qmi_buf_put_u8(&req, 0x01, (uint8_t)(call_id > 0 ? call_id : 1));
    uint8_t resp[128];
    size_t rlen = sizeof(resp);
    if (!qmi_transact(SVC_IDX_VOICE, msg_id, req.data, req.len, resp, &rlen, 3000))
        return HRIL_ERR_MODEM_CLOSED;
    return (qmi_check_result(resp, rlen) == 0) ? HRIL_ERR_NONE : HRIL_ERR_GENERIC;
}

static int32_t op_voice_manage_calls(int32_t slot_id, uint8_t sups_type, uint8_t call_id)
{
    voice_bind_slot(slot_id);
    struct QmiBuf req = { .len = 0 };
    qmi_buf_put_u8(&req, 0x01, sups_type);
    if (call_id > 0) qmi_buf_put_u8(&req, 0x10, call_id);
    uint8_t resp[128];
    size_t rlen = sizeof(resp);
    if (!qmi_transact(SVC_IDX_VOICE, QMI_VOICE_MANAGE_CALLS, req.data, req.len, resp, &rlen, 3000))
        return HRIL_ERR_MODEM_CLOSED;
    return (qmi_check_result(resp, rlen) == 0) ? HRIL_ERR_NONE : HRIL_ERR_GENERIC;
}

static int32_t op_voice_dtmf(int32_t slot_id, uint16_t msg_id, const struct HrilDtmfReq *in)
{
    voice_bind_slot(slot_id);
    struct QmiBuf req = { .len = 0 };
    uint8_t cid = (uint8_t)(in->call_id > 0 ? in->call_id : 1);
    if (msg_id == QMI_VOICE_STOP_CONT_DTMF) {
        qmi_buf_put_u8(&req, 0x01, cid);
    } else if (msg_id == QMI_VOICE_START_CONT_DTMF) {
        uint8_t d[2] = { cid, (uint8_t)(in->key[0] ? in->key[0] : '0') };
        qmi_buf_put_tlv(&req, 0x01, d, 2);
    } else {
        uint8_t d[20];
        size_t kl = strnlen(in->key, 15);
        d[0] = cid;
        d[1] = (uint8_t)kl;
        memcpy(d + 2, in->key, kl);
        qmi_buf_put_tlv(&req, 0x01, d, (uint16_t)(2 + kl));
    }
    uint8_t resp[128];
    size_t rlen = sizeof(resp);
    if (!qmi_transact(SVC_IDX_VOICE, msg_id, req.data, req.len, resp, &rlen, 2000))
        return HRIL_ERR_MODEM_CLOSED;
    return (qmi_check_result(resp, rlen) == 0) ? HRIL_ERR_NONE : HRIL_ERR_GENERIC;
}

static int32_t op_voice_get_sups(int32_t slot_id, uint16_t msg_id, struct HrilIntVal *out)
{
    voice_bind_slot(slot_id);
    memset(out, 0, sizeof(*out));
    uint8_t resp[256];
    size_t rlen = sizeof(resp);
    if (!qmi_transact(SVC_IDX_VOICE, msg_id, NULL, 0, resp, &rlen, 3000))
        return HRIL_ERR_MODEM_CLOSED;
    if (qmi_check_result(resp, rlen) != 0) return HRIL_ERR_GENERIC;
    const uint8_t *v = NULL; uint16_t l = 0;
    if (msg_id == QMI_VOICE_GET_CALL_WAITING) {
        /* TLV 0x10: service_class bitmask (non-zero => active) */
        if (qmi_tlv_find(resp, rlen, 0x10, &v, &l) && l >= 1) {
            out->value = (v[0] != 0) ? 1 : 0;
            out->extra = v[0];
        }
    } else {
        /* CLIP/CLIR TLV 0x10: {active(u8), provision(u8)} */
        if (qmi_tlv_find(resp, rlen, 0x10, &v, &l) && l >= 2) {
            out->value = v[0];
            out->extra = v[1];
        }
    }
    return HRIL_ERR_NONE;
}

static int32_t op_voice_set_call_wait(int32_t slot_id, int32_t enable)
{
    voice_bind_slot(slot_id);
    uint8_t sv[2] = { enable ? 1u : 2u, 15u }; /* ACTIVATE(1)/DEACTIVATE(2), CALL_WAITING(15) */
    struct QmiBuf req = { .len = 0 };
    qmi_buf_put_tlv(&req, 0x01, sv, sizeof(sv));
    uint8_t resp[128];
    size_t rlen = sizeof(resp);
    if (!qmi_transact(SVC_IDX_VOICE, QMI_VOICE_SET_SUPS_SERVICE, req.data, req.len, resp, &rlen, 3000))
        return HRIL_ERR_MODEM_CLOSED;
    return (qmi_check_result(resp, rlen) == 0) ? HRIL_ERR_NONE : HRIL_ERR_GENERIC;
}

static int32_t op_send_gsm_sms(const struct HrilSmsSendReq *in, struct HrilSmsSendResp *out)
{
    memset(out, 0, sizeof(*out));
    uint8_t smsc[32], tpdu[256];
    int slen = in->smsc_pdu[0] ? hex_decode(in->smsc_pdu, smsc, sizeof(smsc)) : 0;
    int tlen = hex_decode(in->pdu, tpdu, sizeof(tpdu));
    if (slen < 0 || tlen <= 0) return HRIL_ERR_INVALID_PARAM;

    uint8_t raw[3 + 32 + 256];
    size_t total_pdu = (slen > 0 ? (size_t)slen : 1u) + (size_t)tlen;
    raw[0] = 0x06; /* QMI_WMS_MESSAGE_FORMAT_GSM_WCDMA_PP */
    wr_le16(raw + 1, (uint16_t)total_pdu);
    size_t pos = 3;
    if (slen > 0) {
        memcpy(raw + pos, smsc, (size_t)slen);
        pos += (size_t)slen;
    } else {
        raw[pos++] = 0x00; /* use SIM default SMSC */
    }
    memcpy(raw + pos, tpdu, (size_t)tlen);
    pos += (size_t)tlen;

    struct QmiBuf req = { .len = 0 };
    qmi_buf_put_tlv(&req, 0x01, raw, (uint16_t)pos);

    uint8_t resp[256];
    size_t rlen = sizeof(resp);
    if (!qmi_transact(SVC_IDX_WMS, QMI_WMS_RAW_SEND, req.data, req.len, resp, &rlen, 10000))
        return HRIL_ERR_MODEM_CLOSED;
    const uint8_t *v = NULL; uint16_t l = 0;
    if (qmi_tlv_find(resp, rlen, 0x01, &v, &l) && l >= 2) out->msg_ref = rd_le16(v);
    if (qmi_tlv_find(resp, rlen, 0x10, &v, &l) && l >= 2) out->err_code = rd_le16(v);
    return (qmi_check_result(resp, rlen) == 0) ? HRIL_ERR_NONE : HRIL_ERR_CMD_SEND_FAIL;
}

static int32_t op_send_sms_ack(int32_t slot_id, const struct HrilSmsAckReq *in)
{
    uint32_t tx_id = in->qmi_tx_id;
    if (tx_id == 0) {
        pthread_mutex_lock(&g_br.state_mu);
        tx_id = g_br.last_sms_qmi_txid[slot_id & 1];
        pthread_mutex_unlock(&g_br.state_mu);
    }
    uint8_t ack[6];
    wr_le32(ack, tx_id);
    ack[4] = 0x02; /* WCDMA / 3GPP */
    ack[5] = in->success ? 1u : 0u;
    struct QmiBuf req = { .len = 0 };
    qmi_buf_put_tlv(&req, 0x01, ack, sizeof(ack));
    uint8_t resp[128];
    size_t rlen = sizeof(resp);
    if (!qmi_transact(SVC_IDX_WMS, QMI_WMS_SEND_ACK, req.data, req.len, resp, &rlen, 2000))
        return HRIL_ERR_MODEM_CLOSED;
    return (qmi_check_result(resp, rlen) == 0) ? HRIL_ERR_NONE : HRIL_ERR_GENERIC;
}

static int32_t op_get_smsc(struct HrilSmscInfo *out)
{
    memset(out, 0, sizeof(*out));
    uint8_t resp[256];
    size_t rlen = sizeof(resp);
    if (!qmi_transact(SVC_IDX_WMS, QMI_WMS_GET_SMSC_ADDRESS, NULL, 0, resp, &rlen, 2000))
        return HRIL_ERR_MODEM_CLOSED;
    if (qmi_check_result(resp, rlen) != 0) return HRIL_ERR_GENERIC;
    const uint8_t *v = NULL; uint16_t l = 0;
    if (qmi_tlv_find(resp, rlen, 0x01, &v, &l) && l >= 4) {
        out->tosca = (v[0] == '1' && v[1] == '4' && v[2] == '5') ? 145 : 129;
        uint8_t alen = v[3];
        if ((size_t)4 + alen <= l) {
            size_t cp = alen < sizeof(out->address) - 1 ? alen : sizeof(out->address) - 1;
            memcpy(out->address, v + 4, cp);
            out->address[cp] = '\0';
        }
        return HRIL_ERR_NONE;
    }
    return HRIL_ERR_INVALID_RESPONSE;
}

static int32_t op_set_smsc(const struct HrilSmscInfo *in)
{
    if (!in->address[0]) return HRIL_ERR_INVALID_PARAM;
    size_t alen = strnlen(in->address, sizeof(in->address) - 1);
    uint8_t sbuf[4 + 64];
    const char *tosca_str = (in->tosca == 145 || in->address[0] == '+') ? "145" : "129";
    memcpy(sbuf, tosca_str, 3);
    sbuf[3] = (uint8_t)alen;
    memcpy(sbuf + 4, in->address, alen);
    struct QmiBuf req = { .len = 0 };
    qmi_buf_put_tlv(&req, 0x01, sbuf, (uint16_t)(4 + alen));
    uint8_t resp[128];
    size_t rlen = sizeof(resp);
    if (!qmi_transact(SVC_IDX_WMS, QMI_WMS_SET_SMSC_ADDRESS, req.data, req.len, resp, &rlen, 2000))
        return HRIL_ERR_MODEM_CLOSED;
    return (qmi_check_result(resp, rlen) == 0) ? HRIL_ERR_NONE : HRIL_ERR_GENERIC;
}

static void fmt_ipv4_be_or_le(uint32_t qmi_ip, char *out, size_t sz)
{
    /* QMI WDS IPv4 address is host-order uint32 (MSB = first octet) */
    snprintf(out, sz, "%u.%u.%u.%u",
             (qmi_ip >> 24) & 0xffu, (qmi_ip >> 16) & 0xffu,
             (qmi_ip >> 8) & 0xffu, qmi_ip & 0xffu);
}

static void wds_configure_qmap_and_bind(int32_t slot_id)
{
    uint8_t resp[256];
    size_t rlen;
    struct QmiBuf req;

    /* 1. Configure Qualcomm IPA Raw-IP + QMAP v5 framing once on WDA */
    if (!g_br.wda_configured && (g_br.ep[SVC_IDX_WDA].ready || g_br.mock_transact)) {
        req.len = 0;
        qmi_buf_put_u32(&req, 0x11, 2u);     /* link_layer_protocol = RAW_IP */
        qmi_buf_put_u32(&req, 0x12, 9u);     /* UL aggregation = QMAP_V5 */
        qmi_buf_put_u32(&req, 0x13, 9u);     /* DL aggregation = QMAP_V5 */
        qmi_buf_put_u32(&req, 0x15, 32u);    /* DL max datagrams */
        qmi_buf_put_u32(&req, 0x16, 32768u); /* DL max aggregation size */
        uint8_t ep[8];
        wr_le32(ep, 5u);     /* EP_TYPE = EMBEDDED (SM8650 IPA rmnet_ipa0) */
        wr_le32(ep + 4, 1u); /* iface_id = 1 */
        qmi_buf_put_tlv(&req, 0x17, ep, sizeof(ep));
        rlen = sizeof(resp);
        if (qmi_transact(SVC_IDX_WDA, QMI_WDA_SET_DATA_FORMAT, req.data, req.len, resp, &rlen, 2000) &&
            qmi_check_result(resp, rlen) == 0) {
            g_br.wda_configured = true;
        }
    }

    /* 2. Bind WDS mux data port (mux_id = slot_id + 1 -> rmnet_data0 / rmnet_data1) */
    req.len = 0;
    uint8_t ep[8];
    wr_le32(ep, 5u);     /* EP_TYPE = EMBEDDED */
    wr_le32(ep + 4, 1u); /* iface_id = 1 */
    qmi_buf_put_tlv(&req, 0x10, ep, sizeof(ep));
    qmi_buf_put_u8(&req, 0x11, (uint8_t)(slot_id + 1)); /* mux_id */
    qmi_buf_put_u32(&req, 0x13, 1u); /* client_type = TETHERED/DEFAULT */
    rlen = sizeof(resp);
    (void)qmi_transact(SVC_IDX_WDS, QMI_WDS_BIND_MUX_DATA_PORT, req.data, req.len, resp, &rlen, 1500);

    /* 3. Bind WDS subscription (Primary=0 / Secondary=1) */
    req.len = 0;
    qmi_buf_put_u32(&req, 0x01, (slot_id == 1) ? 1u : 0u);
    rlen = sizeof(resp);
    (void)qmi_transact(SVC_IDX_WDS, QMI_WDS_BIND_SUBSCRIPTION, req.data, req.len, resp, &rlen, 1500);
}

static int32_t op_activate_pdp(int32_t slot_id, const struct HrilDataActivateReq *in,
                               struct HrilDataCallEntry *out)
{
    memset(out, 0, sizeof(*out));
    int idx = (slot_id == 1) ? 1 : 0;
    out->cid = in->cid > 0 ? in->cid : 1;

    wds_configure_qmap_and_bind(idx);

    struct QmiBuf req = { .len = 0 };
    if (in->apn[0]) qmi_buf_put_tlv(&req, 0x14, in->apn, (uint16_t)strnlen(in->apn, sizeof(in->apn) - 1));
    uint8_t ip_fam = 4u;
    if (strcmp(in->protocol, "IPV6") == 0) ip_fam = 6u;
    qmi_buf_put_u8(&req, 0x19, ip_fam);
    if (in->user[0]) qmi_buf_put_tlv(&req, 0x17, in->user, (uint16_t)strnlen(in->user, sizeof(in->user) - 1));
    if (in->password[0]) qmi_buf_put_tlv(&req, 0x18, in->password, (uint16_t)strnlen(in->password, sizeof(in->password) - 1));

    uint8_t resp[512];
    size_t rlen = sizeof(resp);
    if (!qmi_transact(SVC_IDX_WDS, QMI_WDS_START_NETWORK_IF, req.data, req.len, resp, &rlen, 8000))
        return HRIL_ERR_MODEM_CLOSED;
    if (qmi_check_result(resp, rlen) != 0) return HRIL_ERR_NO_CARRIER;
    const uint8_t *v = NULL; uint16_t l = 0;
    if (!qmi_tlv_find(resp, rlen, 0x01, &v, &l) || l < 4) return HRIL_ERR_INVALID_RESPONSE;
    uint32_t handle = rd_le32(v);

    /* Query runtime IP/GW/DNS/MTU */
    req.len = 0;
    qmi_buf_put_u32(&req, 0x10, 0x00002318u); /* DNS + IPv4 + GW + Subnet + MTU */
    rlen = sizeof(resp);
    out->active = 2;
    out->mtu = 1400;
    snprintf(out->type, sizeof(out->type), "%s", in->protocol[0] ? in->protocol : "IP");
    snprintf(out->net_port, sizeof(out->net_port), "rmnet_data%d", idx);
    if (qmi_transact(SVC_IDX_WDS, QMI_WDS_GET_RUNTIME_SETTINGS, req.data, req.len, resp, &rlen, 2000) &&
        qmi_check_result(resp, rlen) == 0) {
        if (qmi_tlv_find(resp, rlen, 0x1E, &v, &l) && l >= 4)
            fmt_ipv4_be_or_le(rd_le32(v), out->address, sizeof(out->address));
        if (qmi_tlv_find(resp, rlen, 0x20, &v, &l) && l >= 4)
            fmt_ipv4_be_or_le(rd_le32(v), out->gateway, sizeof(out->gateway));
        if (qmi_tlv_find(resp, rlen, 0x15, &v, &l) && l >= 4)
            fmt_ipv4_be_or_le(rd_le32(v), out->dns, sizeof(out->dns));
        if (qmi_tlv_find(resp, rlen, 0x16, &v, &l) && l >= 4)
            fmt_ipv4_be_or_le(rd_le32(v), out->dns_sec, sizeof(out->dns_sec));
        if (qmi_tlv_find(resp, rlen, 0x29, &v, &l) && l >= 4)
            out->mtu = (int32_t)rd_le32(v);
    }

    (void)ensure_rmnet_data_iface(idx, out->mtu, true);

    pthread_mutex_lock(&g_br.state_mu);
    g_br.wds_handle[idx] = handle;
    g_br.active_pdp[idx] = *out;
    pthread_mutex_unlock(&g_br.state_mu);
    return HRIL_ERR_NONE;
}

static int32_t op_deactivate_pdp(int32_t slot_id)
{
    int idx = (slot_id == 1) ? 1 : 0;
    pthread_mutex_lock(&g_br.state_mu);
    uint32_t handle = g_br.wds_handle[idx];
    g_br.wds_handle[idx] = 0;
    memset(&g_br.active_pdp[idx], 0, sizeof(g_br.active_pdp[idx]));
    pthread_mutex_unlock(&g_br.state_mu);
    (void)ensure_rmnet_data_iface(idx, 0, false);
    if (handle == 0) return HRIL_ERR_NONE;

    struct QmiBuf req = { .len = 0 };
    qmi_buf_put_u32(&req, 0x01, handle);
    uint8_t resp[128];
    size_t rlen = sizeof(resp);
    if (!qmi_transact(SVC_IDX_WDS, QMI_WDS_STOP_NETWORK_IF, req.data, req.len, resp, &rlen, 3000))
        return HRIL_ERR_MODEM_CLOSED;
    return (qmi_check_result(resp, rlen) == 0) ? HRIL_ERR_NONE : HRIL_ERR_GENERIC;
}

/* ---------- Command Dispatcher (@hoa_ril_bridge) ---------- */
static void handle_client_cmd(int fd, const struct HrilMsgHdr *hdr, const uint8_t *payload)
{
    int32_t slot = (hdr->slot_id == 1) ? 1 : 0;
    uint32_t seq = hdr->seq;

    switch (hdr->type) {
    case HRIL_CMD_PING:
    case HRIL_CMD_GET_BACKEND_INFO: {
        struct HrilBackendInfo bi;
        memset(&bi, 0, sizeof(bi));
        bi.qmi_svc_mask = qmi_service_mask();
        bi.qmi_ready = (bi.qmi_svc_mask != 0 || g_br.mock_transact) ? 1 : 0;
        bi.qcril_aidl_found = g_br.qcril_aidl_found;
        bi.slot_count = g_br.slot_count;
        bi.primary_slot = g_br.primary_slot;
        pthread_mutex_lock(&g_br.state_mu);
        bi.radio_state[0] = g_br.radio_state[0];
        bi.radio_state[1] = g_br.radio_state[1];
        pthread_mutex_unlock(&g_br.state_mu);
        send_resp(fd, hdr->type, seq, slot, HRIL_ERR_NONE, &bi, sizeof(bi));
        break;
    }
    case HRIL_CMD_GET_RADIO_STATE: {
        int32_t st = 0;
        int32_t rc = op_get_radio_state(&st);
        struct HrilIntVal iv = { st, 0 };
        send_resp(fd, hdr->type, seq, slot, rc, &iv, sizeof(iv));
        break;
    }
    case HRIL_CMD_SET_RADIO_STATE: {
        int32_t fun = 0;
        if (hdr->payload_len >= sizeof(struct HrilIntVal)) {
            struct HrilIntVal iv;
            memcpy(&iv, payload, sizeof(iv));
            fun = iv.value;
        }
        int32_t rc = op_set_radio_state(fun);
        send_resp(fd, hdr->type, seq, slot, rc, NULL, 0);
        break;
    }
    case HRIL_CMD_GET_IMEI: {
        struct HrilStrVal sv;
        int32_t rc = op_get_dms_id(slot, 0x11, sv.text, sizeof(sv.text));
        send_resp(fd, hdr->type, seq, slot, rc, &sv, sizeof(sv));
        break;
    }
    case HRIL_CMD_GET_IMEISV: {
        struct HrilStrVal sv;
        int32_t rc = op_get_dms_id(slot, 0x13, sv.text, sizeof(sv.text));
        send_resp(fd, hdr->type, seq, slot, rc, &sv, sizeof(sv));
        break;
    }
    case HRIL_CMD_GET_MEID: {
        struct HrilStrVal sv;
        int32_t rc = op_get_dms_id(slot, 0x12, sv.text, sizeof(sv.text));
        send_resp(fd, hdr->type, seq, slot, rc, &sv, sizeof(sv));
        break;
    }
    case HRIL_CMD_GET_BASEBAND_VER: {
        struct HrilStrVal sv;
        int32_t rc = op_get_baseband_ver(sv.text, sizeof(sv.text));
        send_resp(fd, hdr->type, seq, slot, rc, &sv, sizeof(sv));
        break;
    }
    case HRIL_CMD_GET_VOICE_TECH: {
        struct HrilVoiceTech vt;
        int32_t rc = op_get_serving_system(NULL, NULL, NULL, &vt);
        send_resp(fd, hdr->type, seq, slot, rc, &vt, sizeof(vt));
        break;
    }
    case HRIL_CMD_GET_PRIMARY_SLOT: {
        struct HrilIntVal iv = { g_br.primary_slot, 0 };
        send_resp(fd, hdr->type, seq, slot, HRIL_ERR_NONE, &iv, sizeof(iv));
        break;
    }
    case HRIL_CMD_SET_PRIMARY_SLOT: {
        g_br.primary_slot = (uint8_t)slot;
        send_resp(fd, hdr->type, seq, slot, HRIL_ERR_NONE, NULL, 0);
        break;
    }
    case HRIL_CMD_SHUTDOWN: {
        int32_t rc = op_set_radio_state(0);
        send_resp(fd, hdr->type, seq, slot, rc, NULL, 0);
        break;
    }
    case HRIL_CMD_GET_SIM_STATUS: {
        struct HrilSimStatus st;
        int32_t rc = op_get_sim_status(slot, &st);
        send_resp(fd, hdr->type, seq, slot, rc, &st, sizeof(st));
        break;
    }
    case HRIL_CMD_GET_IMSI: {
        struct HrilStrVal sv;
        memset(&sv, 0, sizeof(sv));
        int32_t rc = op_get_imsi(slot, sv.text, sizeof(sv.text));
        send_resp(fd, hdr->type, seq, slot, rc, &sv, sizeof(sv));
        break;
    }
    case HRIL_CMD_SIM_IO: {
        if (hdr->payload_len < sizeof(struct HrilSimIoReq)) {
            send_resp(fd, hdr->type, seq, slot, HRIL_ERR_INVALID_PARAM, NULL, 0);
            break;
        }
        struct HrilSimIoReq in;
        struct HrilSimIoResp out;
        memcpy(&in, payload, sizeof(in));
        int32_t rc = op_sim_io(slot, &in, &out);
        send_resp(fd, hdr->type, seq, slot, rc, &out, sizeof(out));
        break;
    }
    case HRIL_CMD_VERIFY_PIN: {
        if (hdr->payload_len < sizeof(struct HrilPinReq)) {
            send_resp(fd, hdr->type, seq, slot, HRIL_ERR_INVALID_PARAM, NULL, 0);
            break;
        }
        struct HrilPinReq in;
        struct HrilLockResp out;
        memcpy(&in, payload, sizeof(in));
        int32_t rc = op_verify_pin(slot, &in, &out);
        send_resp(fd, hdr->type, seq, slot, rc, &out, sizeof(out));
        break;
    }
    case HRIL_CMD_VERIFY_PUK: {
        if (hdr->payload_len < sizeof(struct HrilPinReq)) {
            send_resp(fd, hdr->type, seq, slot, HRIL_ERR_INVALID_PARAM, NULL, 0);
            break;
        }
        struct HrilPinReq in;
        struct HrilLockResp out;
        memcpy(&in, payload, sizeof(in));
        int32_t rc = op_unblock_puk(slot, &in, &out);
        send_resp(fd, hdr->type, seq, slot, rc, &out, sizeof(out));
        break;
    }
    case HRIL_CMD_CHANGE_PIN: {
        if (hdr->payload_len < sizeof(struct HrilPinReq)) {
            send_resp(fd, hdr->type, seq, slot, HRIL_ERR_INVALID_PARAM, NULL, 0);
            break;
        }
        struct HrilPinReq in;
        struct HrilLockResp out;
        memcpy(&in, payload, sizeof(in));
        int32_t rc = op_change_pin(slot, &in, &out);
        send_resp(fd, hdr->type, seq, slot, rc, &out, sizeof(out));
        break;
    }
    case HRIL_CMD_SET_SIM_LOCK: {
        if (hdr->payload_len < sizeof(struct HrilPinReq)) {
            send_resp(fd, hdr->type, seq, slot, HRIL_ERR_INVALID_PARAM, NULL, 0);
            break;
        }
        struct HrilPinReq in;
        struct HrilLockResp out;
        memcpy(&in, payload, sizeof(in));
        int32_t rc = op_set_sim_lock(slot, &in, &out);
        send_resp(fd, hdr->type, seq, slot, rc, &out, sizeof(out));
        break;
    }
    case HRIL_CMD_OPEN_LOGICAL_CH: {
        if (hdr->payload_len < sizeof(struct HrilOpenChannelReq)) {
            send_resp(fd, hdr->type, seq, slot, HRIL_ERR_INVALID_PARAM, NULL, 0);
            break;
        }
        struct HrilOpenChannelReq in;
        struct HrilOpenChannelResp out;
        memcpy(&in, payload, sizeof(in));
        int32_t rc = op_open_logical_channel(slot, &in, &out);
        send_resp(fd, hdr->type, seq, slot, rc, &out, sizeof(out));
        break;
    }
    case HRIL_CMD_CLOSE_LOGICAL_CH: {
        int32_t ch_id = 0;
        if (hdr->payload_len >= sizeof(struct HrilIntVal)) {
            struct HrilIntVal iv;
            memcpy(&iv, payload, sizeof(iv));
            ch_id = iv.value;
        }
        int32_t rc = op_close_logical_channel(slot, ch_id);
        send_resp(fd, hdr->type, seq, slot, rc, NULL, 0);
        break;
    }
    case HRIL_CMD_TRANSMIT_APDU: {
        if (hdr->payload_len < sizeof(struct HrilApduReq)) {
            send_resp(fd, hdr->type, seq, slot, HRIL_ERR_INVALID_PARAM, NULL, 0);
            break;
        }
        struct HrilApduReq in;
        struct HrilSimIoResp out;
        memcpy(&in, payload, sizeof(in));
        int32_t rc = op_transmit_apdu(slot, &in, &out);
        send_resp(fd, hdr->type, seq, slot, rc, &out, sizeof(out));
        break;
    }
    case HRIL_CMD_GET_SIGNAL: {
        struct HrilSignalInfo sig;
        int32_t rc = op_get_signal(&sig);
        send_resp(fd, hdr->type, seq, slot, rc, &sig, sizeof(sig));
        break;
    }
    case HRIL_CMD_GET_CS_REG: {
        struct HrilRegStatus reg;
        int32_t rc = op_get_serving_system(&reg, NULL, NULL, NULL);
        send_resp(fd, hdr->type, seq, slot, rc, &reg, sizeof(reg));
        break;
    }
    case HRIL_CMD_GET_PS_REG: {
        struct HrilRegStatus reg;
        int32_t rc = op_get_serving_system(NULL, &reg, NULL, NULL);
        send_resp(fd, hdr->type, seq, slot, rc, &reg, sizeof(reg));
        break;
    }
    case HRIL_CMD_GET_OPERATOR: {
        struct HrilOperatorInfo op;
        int32_t rc = op_get_serving_system(NULL, NULL, &op, NULL);
        send_resp(fd, hdr->type, seq, slot, rc, &op, sizeof(op));
        break;
    }
    case HRIL_CMD_GET_NET_SEL_MODE: {
        struct HrilNetSelMode nm = { 0, "" };
        send_resp(fd, hdr->type, seq, slot, HRIL_ERR_NONE, &nm, sizeof(nm));
        break;
    }
    case HRIL_CMD_SET_NET_SEL_MODE: {
        struct HrilNetSelMode nm;
        memset(&nm, 0, sizeof(nm));
        if (hdr->payload_len >= sizeof(nm)) memcpy(&nm, payload, sizeof(nm));
        int32_t rc = op_set_net_sel_mode(&nm);
        send_resp(fd, hdr->type, seq, slot, rc, NULL, 0);
        break;
    }
    case HRIL_CMD_NETWORK_SCAN: {
        struct HrilNetScanList nl;
        int32_t rc = op_network_scan(&nl);
        send_resp(fd, hdr->type, seq, slot, rc, &nl, sizeof(nl));
        break;
    }
    case HRIL_CMD_SET_PREF_NET: {
        int32_t pref = 12;
        if (hdr->payload_len >= sizeof(struct HrilIntVal)) {
            struct HrilIntVal iv;
            memcpy(&iv, payload, sizeof(iv));
            pref = iv.value;
        }
        int32_t rc = op_set_pref_net(pref);
        send_resp(fd, hdr->type, seq, slot, rc, NULL, 0);
        break;
    }
    case HRIL_CMD_GET_PREF_NET: {
        int32_t pref = 12;
        int32_t rc = op_get_pref_net(&pref);
        struct HrilIntVal iv = { pref, 0 };
        send_resp(fd, hdr->type, seq, slot, rc, &iv, sizeof(iv));
        break;
    }
    case HRIL_CMD_SET_DATA_PERMITTED:
    case HRIL_CMD_SET_ACTIVE_SIM: {
        send_resp(fd, hdr->type, seq, slot, HRIL_ERR_NONE, NULL, 0);
        break;
    }
    case HRIL_CMD_GET_CALL_LIST: {
        struct HrilCallList cl;
        int32_t rc = op_get_call_list(slot, &cl);
        send_resp(fd, hdr->type, seq, slot, rc, &cl, sizeof(cl));
        break;
    }
    case HRIL_CMD_DIAL: {
        if (hdr->payload_len < sizeof(struct HrilDialReq)) {
            send_resp(fd, hdr->type, seq, slot, HRIL_ERR_INVALID_PARAM, NULL, 0);
            break;
        }
        struct HrilDialReq in;
        memcpy(&in, payload, sizeof(in));
        int32_t rc = op_dial(slot, &in);
        send_resp(fd, hdr->type, seq, slot, rc, NULL, 0);
        break;
    }
    case HRIL_CMD_ANSWER: {
        int32_t rc = op_voice_call_id_cmd(slot, QMI_VOICE_ANSWER_CALL, 1);
        send_resp(fd, hdr->type, seq, slot, rc, NULL, 0);
        break;
    }
    case HRIL_CMD_HANGUP: {
        int32_t cid = 1;
        if (hdr->payload_len >= sizeof(struct HrilIntVal)) {
            struct HrilIntVal iv;
            memcpy(&iv, payload, sizeof(iv));
            cid = iv.value;
        }
        int32_t rc = op_voice_call_id_cmd(slot, QMI_VOICE_END_CALL, cid);
        send_resp(fd, hdr->type, seq, slot, rc, NULL, 0);
        break;
    }
    case HRIL_CMD_REJECT: {
        int32_t rc = op_voice_manage_calls(slot, 1u, 0u); /* RELEASE_HELD_OR_WAITING */
        send_resp(fd, hdr->type, seq, slot, rc, NULL, 0);
        break;
    }
    case HRIL_CMD_HOLD_CALL:
    case HRIL_CMD_UNHOLD_CALL:
    case HRIL_CMD_SWITCH_CALL: {
        int32_t rc = op_voice_manage_calls(slot, 3u, 0u); /* HOLD_ACTIVE_ACCEPT_OTHER */
        send_resp(fd, hdr->type, seq, slot, rc, NULL, 0);
        break;
    }
    case HRIL_CMD_COMBINE_CONF: {
        int32_t rc = op_voice_manage_calls(slot, 5u, 0u); /* MAKE_CONFERENCE */
        send_resp(fd, hdr->type, seq, slot, rc, NULL, 0);
        break;
    }
    case HRIL_CMD_SEND_DTMF:
    case HRIL_CMD_START_DTMF:
    case HRIL_CMD_STOP_DTMF: {
        if (hdr->payload_len < sizeof(struct HrilDtmfReq)) {
            send_resp(fd, hdr->type, seq, slot, HRIL_ERR_INVALID_PARAM, NULL, 0);
            break;
        }
        struct HrilDtmfReq in;
        memcpy(&in, payload, sizeof(in));
        uint16_t mid = (hdr->type == HRIL_CMD_START_DTMF) ? QMI_VOICE_START_CONT_DTMF :
                       (hdr->type == HRIL_CMD_STOP_DTMF)  ? QMI_VOICE_STOP_CONT_DTMF  :
                                                            QMI_VOICE_BURST_DTMF;
        int32_t rc = op_voice_dtmf(slot, mid, &in);
        send_resp(fd, hdr->type, seq, slot, rc, NULL, 0);
        break;
    }
    case HRIL_CMD_GET_MUTE: {
        struct HrilIntVal iv = { g_br.muted[slot], 0 };
        send_resp(fd, hdr->type, seq, slot, HRIL_ERR_NONE, &iv, sizeof(iv));
        break;
    }
    case HRIL_CMD_SET_MUTE: {
        if (hdr->payload_len >= sizeof(struct HrilIntVal)) {
            struct HrilIntVal iv;
            memcpy(&iv, payload, sizeof(iv));
            g_br.muted[slot] = iv.value ? 1 : 0;
        }
        send_resp(fd, hdr->type, seq, slot, HRIL_ERR_NONE, NULL, 0);
        break;
    }
    case HRIL_CMD_GET_CLIP: {
        struct HrilIntVal iv;
        int32_t rc = op_voice_get_sups(slot, QMI_VOICE_GET_CLIP, &iv);
        send_resp(fd, hdr->type, seq, slot, rc, &iv, sizeof(iv));
        break;
    }
    case HRIL_CMD_GET_CLIR: {
        struct HrilIntVal iv;
        int32_t rc = op_voice_get_sups(slot, QMI_VOICE_GET_CLIR, &iv);
        send_resp(fd, hdr->type, seq, slot, rc, &iv, sizeof(iv));
        break;
    }
    case HRIL_CMD_GET_CALL_WAIT: {
        struct HrilIntVal iv;
        int32_t rc = op_voice_get_sups(slot, QMI_VOICE_GET_CALL_WAITING, &iv);
        send_resp(fd, hdr->type, seq, slot, rc, &iv, sizeof(iv));
        break;
    }
    case HRIL_CMD_SET_CALL_WAIT: {
        int32_t en = 0;
        if (hdr->payload_len >= sizeof(struct HrilIntVal)) {
            struct HrilIntVal iv;
            memcpy(&iv, payload, sizeof(iv));
            en = iv.value;
        }
        int32_t rc = op_voice_set_call_wait(slot, en);
        send_resp(fd, hdr->type, seq, slot, rc, NULL, 0);
        break;
    }
    case HRIL_CMD_SEND_GSM_SMS: {
        if (hdr->payload_len < sizeof(struct HrilSmsSendReq)) {
            send_resp(fd, hdr->type, seq, slot, HRIL_ERR_INVALID_PARAM, NULL, 0);
            break;
        }
        struct HrilSmsSendReq in;
        struct HrilSmsSendResp out;
        memcpy(&in, payload, sizeof(in));
        int32_t rc = op_send_gsm_sms(&in, &out);
        send_resp(fd, hdr->type, seq, slot, rc, &out, sizeof(out));
        break;
    }
    case HRIL_CMD_SEND_SMS_ACK: {
        if (hdr->payload_len < sizeof(struct HrilSmsAckReq)) {
            send_resp(fd, hdr->type, seq, slot, HRIL_ERR_INVALID_PARAM, NULL, 0);
            break;
        }
        struct HrilSmsAckReq in;
        memcpy(&in, payload, sizeof(in));
        int32_t rc = op_send_sms_ack(slot, &in);
        send_resp(fd, hdr->type, seq, slot, rc, NULL, 0);
        break;
    }
    case HRIL_CMD_GET_SMSC: {
        struct HrilSmscInfo smsc;
        int32_t rc = op_get_smsc(&smsc);
        send_resp(fd, hdr->type, seq, slot, rc, &smsc, sizeof(smsc));
        break;
    }
    case HRIL_CMD_SET_SMSC: {
        if (hdr->payload_len < sizeof(struct HrilSmscInfo)) {
            send_resp(fd, hdr->type, seq, slot, HRIL_ERR_INVALID_PARAM, NULL, 0);
            break;
        }
        struct HrilSmscInfo smsc;
        memcpy(&smsc, payload, sizeof(smsc));
        int32_t rc = op_set_smsc(&smsc);
        send_resp(fd, hdr->type, seq, slot, rc, NULL, 0);
        break;
    }
    case HRIL_CMD_ACTIVATE_PDP: {
        if (hdr->payload_len < sizeof(struct HrilDataActivateReq)) {
            send_resp(fd, hdr->type, seq, slot, HRIL_ERR_INVALID_PARAM, NULL, 0);
            break;
        }
        struct HrilDataActivateReq in;
        struct HrilDataCallEntry out;
        memcpy(&in, payload, sizeof(in));
        int32_t rc = op_activate_pdp(slot, &in, &out);
        send_resp(fd, hdr->type, seq, slot, rc, &out, sizeof(out));
        break;
    }
    case HRIL_CMD_DEACTIVATE_PDP:
    case HRIL_CMD_CLEAN_ALL_CONN: {
        int32_t rc = op_deactivate_pdp(slot);
        send_resp(fd, hdr->type, seq, slot, rc, NULL, 0);
        break;
    }
    case HRIL_CMD_GET_PDP_LIST: {
        struct HrilDataCallList dl;
        memset(&dl, 0, sizeof(dl));
        pthread_mutex_lock(&g_br.state_mu);
        if (g_br.active_pdp[slot].active) {
            dl.list[0] = g_br.active_pdp[slot];
            dl.count = 1;
        }
        pthread_mutex_unlock(&g_br.state_mu);
        send_resp(fd, hdr->type, seq, slot, HRIL_ERR_NONE, &dl, sizeof(dl));
        break;
    }
    default:
        send_resp(fd, hdr->type, seq, slot, HRIL_ERR_NOT_IMPLEMENTED, NULL, 0);
        break;
    }
}

#ifndef HOA_RIL_BRIDGE_HOST_TEST
/* ---------- Halium Android 16 Radio AIDL Discovery Probe ---------- */
static uint8_t probe_halium_aidl_radio(bool verbose)
{
    void *dl = dlopen("/system/lib64/libbinder_ndk.so", RTLD_NOW | RTLD_LOCAL);
    if (!dl) return 0;
    typedef void *(*check_fn_t)(const char *);
    typedef void (*dec_fn_t)(void *);
    check_fn_t check_svc = (check_fn_t)dlsym(dl, "AServiceManager_checkService");
    dec_fn_t   dec_str   = (dec_fn_t)dlsym(dl, "AIBinder_decStrong");
    if (!check_svc || !dec_str) { dlclose(dl); return 0; }

    static const char *const kInstances[] = {
        "android.hardware.radio.modem.IRadioModem/slot1",
        "android.hardware.radio.sim.IRadioSim/slot1",
        "android.hardware.radio.network.IRadioNetwork/slot1",
        "android.hardware.radio.voice.IRadioVoice/slot1",
        "android.hardware.radio.messaging.IRadioMessaging/slot1",
        "android.hardware.radio.data.IRadioData/slot1",
        "android.hardware.radio.config.IRadioConfig/default",
        "vendor.qti.hardware.radio.ims.IImsRadio/imsradio0",
    };
    uint8_t found = 0;
    for (size_t i = 0; i < sizeof(kInstances) / sizeof(kInstances[0]); i++) {
        void *b = check_svc(kInstances[i]);
        if (b) {
            found++;
            dec_str(b);
        }
        if (verbose) printf("  halium_aidl[%zu] %s = %s\n", i, kInstances[i], b ? "FOUND" : "absent");
    }
    dlclose(dl);
    return found;
}

static int run_probe_qrtr(void)
{
    uint32_t mask = qmi_init_all();
    uint8_t aidl = probe_halium_aidl_radio(true);
    int32_t rstate = -1;
    char bb[128] = {0}, imei[64] = {0};
    struct HrilSimStatus sim0, sim1;
    struct HrilRegStatus cs, ps;
    struct HrilSignalInfo sig;
    struct HrilCallList calls;
    int32_t rc_rs = op_get_radio_state(&rstate);
    int32_t rc_bb = op_get_baseband_ver(bb, sizeof(bb));
    int32_t rc_im = op_get_dms_id(0, 0x11, imei, sizeof(imei));
    int32_t rc_s0 = op_get_sim_status(0, &sim0);
    int32_t rc_s1 = op_get_sim_status(1, &sim1);
    int32_t rc_rg = op_get_serving_system(&cs, &ps, NULL, NULL);
    int32_t rc_sg = op_get_signal(&sig);
    int32_t rc_cl = op_get_call_list(0, &calls);
    /* Redacted summary ONLY — never print IMEI/IMSI/ICCID/phone numbers */
    printf("HOA_RIL_QRTR_PROBE svc_mask=0x%x aidl_found=%u radio_rc=%d radio=%d "
           "bb_rc=%d bb_len=%zu imei_rc=%d imei_len=%zu "
           "sim0=(rc=%d,st=%d,type=%d,icc_len=%zu) sim1=(rc=%d,st=%d,type=%d,icc_len=%zu) "
           "reg_rc=%d cs=%d ps=%d rat=%d sig_rc=%d lte_rsrp=%d nr_rsrp=%d calls_rc=%d calls=%d\n",
           mask, (unsigned)aidl, rc_rs, rstate,
           rc_bb, strlen(bb), rc_im, strlen(imei),
           rc_s0, sim0.sim_state, sim0.sim_type, strlen(sim0.iccid),
           rc_s1, sim1.sim_state, sim1.sim_type, strlen(sim1.iccid),
           rc_rg, cs.reg_status, ps.reg_status, ps.radio_tech,
           rc_sg, sig.lte_rsrp, sig.nr_rsrp, rc_cl, calls.count);
    g_br.rx_running = false;
    return (mask != 0) ? 0 : 2;
}

static bool peer_uid_allowed(int fd)
{
    struct ucred cred;
    socklen_t clen = sizeof(cred);
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) != 0) return false;
    return (cred.uid == HRIL_UID_ROOT || cred.uid == HRIL_UID_RILADAPTER);
}

static int listen_abstract_unix(const char *sock_name)
{
    int lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (lfd < 0) return -1;
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    const char *nm = (sock_name[0] == '@') ? sock_name + 1 : sock_name;
    size_t nlen = strlen(nm);
    if (nlen + 2 > sizeof(sa.sun_path)) { close(lfd); return -1; }
    sa.sun_path[0] = '\0';
    memcpy(sa.sun_path + 1, nm, nlen);
    socklen_t slen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + nlen);
    if (bind(lfd, (struct sockaddr *)&sa, slen) != 0 || listen(lfd, 4) != 0) {
        close(lfd);
        return -1;
    }
    return lfd;
}

int main(int argc, char **argv)
{
    const char *sock_name = HRIL_SOCK_DEFAULT;
    bool probe_only = false;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--sock") == 0 && i + 1 < argc) sock_name = argv[++i];
        else if (strcmp(argv[i], "--probe-qrtr") == 0) probe_only = true;
        else if (strcmp(argv[i], "--inspect-halium") == 0) {
            uint8_t n = probe_halium_aidl_radio(true);
            printf("HOA_RIL_HALIUM_INSPECT aidl_found=%u\n", (unsigned)n);
            return 0;
        }
    }
    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa_stop;
    memset(&sa_stop, 0, sizeof(sa_stop));
    sa_stop.sa_handler = on_sig;
    sigaction(SIGINT, &sa_stop, NULL);
    sigaction(SIGTERM, &sa_stop, NULL);

    if (probe_only) return run_probe_qrtr();

    uint32_t mask = qmi_init_all();
    g_br.qcril_aidl_found = probe_halium_aidl_radio(false);
    ril_log("qmi_init svc_mask", (int)mask);
    ril_log("halium_aidl_found", (int)g_br.qcril_aidl_found);

    int lfd = listen_abstract_unix(sock_name);
    if (lfd < 0) {
        ril_log("listen failed", errno);
        return 1;
    }
    ril_log("listening", lfd);

    while (!g_stop) {
        struct pollfd pfd = { .fd = lfd, .events = POLLIN };
        /* Once QMI endpoints are up, block event-driven (-1) with zero idle wakeups. */
        int pr = poll(&pfd, 1, qmi_service_mask() ? -1 : 5000);
        if (pr <= 0) {
            if (g_stop) break;
            /* Lazy QRTR discovery if MPSS started after bridge */
            if (qmi_service_mask() == 0) {
                uint32_t m2 = qmi_init_all();
                if (m2 != 0) ril_log("qmi_late_init svc_mask", (int)m2);
            }
            continue;
        }
        int cfd = accept(lfd, NULL, NULL);
        if (cfd < 0) continue;
        if (!peer_uid_allowed(cfd)) {
            ril_log("rejected peer uid", -EACCES);
            close(cfd);
            continue;
        }
        pthread_mutex_lock(&g_br.state_mu);
        g_br.client_fd = cfd;
        pthread_mutex_unlock(&g_br.state_mu);
        ril_log("client connected", cfd);

        while (!g_stop) {
            struct HrilMsgHdr hdr;
            if (!read_all(cfd, &hdr, sizeof(hdr))) break;
            if (hdr.magic != HRIL_MAGIC || hdr.version != HRIL_VERSION ||
                hdr.payload_len > HRIL_MAX_PAYLOAD) {
                ril_log("bad frame header", (int)hdr.type);
                break;
            }
            uint8_t body[HRIL_MAX_PAYLOAD];
            if (hdr.payload_len > 0 && !read_all(cfd, body, hdr.payload_len)) break;
            handle_client_cmd(cfd, &hdr, body);
        }

        pthread_mutex_lock(&g_br.state_mu);
        if (g_br.client_fd == cfd) g_br.client_fd = -1;
        pthread_mutex_unlock(&g_br.state_mu);
        close(cfd);
        ril_log("client disconnected", 0);
    }
    g_br.rx_running = false;
    close(lfd);
    return 0;
}
#else
/* ---------- Comprehensive Host Unit Test Suite (-DHOA_RIL_BRIDGE_HOST_TEST) ---------- */
#include <assert.h>

static void put_qmi_ok(struct QmiBuf *b)
{
    uint8_t ok[4] = { 0, 0, 0, 0 };
    assert(qmi_buf_put_tlv(b, 0x02, ok, 4));
}

struct MockState {
    int dial_calls;
    int answer_calls;
    int end_calls;
    int sms_sent;
    int sms_acks;
    int smsc_sets;
    int pdp_starts;
    int pdp_stops;
    int wda_sets;
    int wds_mux_binds;
    int wds_sub_binds;
    int dms_sub_binds;
    int puk_unblocks;
    int pin_changes;
    int sim_lock_sets;
    int logical_ch_opens;
    int logical_ch_closes;
    int apdus_sent;
    int pref_net_sets;
    int net_regs;
    int cw_sets;
    uint16_t mode_pref;
    uint32_t last_mux_id;
    uint32_t last_wds_sub;
    int radio_on;
};

static bool mock_qmi_handler(int svc_idx, uint16_t msg_id,
                             const uint8_t *req_tlvs, size_t req_len,
                             uint8_t *resp_tlvs, size_t *resp_len,
                             void *ctx)
{
    struct MockState *ms = (struct MockState *)ctx;
    struct QmiBuf b = { .len = 0 };
    put_qmi_ok(&b);

    if (svc_idx == SVC_IDX_DMS) {
        if (msg_id == QMI_DMS_BIND_SUBSCRIPTION) {
            ms->dms_sub_binds++;
        } else if (msg_id == QMI_DMS_GET_OPERATING_MODE) {
            qmi_buf_put_u8(&b, 0x01, ms->radio_on ? 0u : 1u);
        } else if (msg_id == QMI_DMS_SET_OPERATING_MODE) {
            const uint8_t *v = NULL; uint16_t l = 0;
            if (qmi_tlv_find(req_tlvs, req_len, 0x01, &v, &l) && l >= 1)
                ms->radio_on = (v[0] == 0) ? 1 : 0;
        } else if (msg_id == QMI_DMS_GET_IDS) {
            const char *imei = "860000000000001";
            const char *sv = "01";
            qmi_buf_put_tlv(&b, 0x11, imei, (uint16_t)strlen(imei));
            qmi_buf_put_tlv(&b, 0x13, sv, (uint16_t)strlen(sv));
        } else if (msg_id == QMI_DMS_GET_REV_ID) {
            const char *rev = "MPSS.DE.5.0-SM8650-TEST";
            qmi_buf_put_tlv(&b, 0x01, rev, (uint16_t)strlen(rev));
        }
    } else if (svc_idx == SVC_IDX_UIM) {
        if (msg_id == QMI_UIM_GET_SLOTS_STATUS) {
            /* 1 slot present, ICCID 89860012345678901234 -> BCD swapped */
            uint8_t s[] = { 1, 2, 1, 1, 10, 0x98, 0x68, 0x00, 0x21, 0x43, 0x65, 0x87, 0x09, 0x21, 0x43 };
            qmi_buf_put_tlv(&b, 0x10, s, sizeof(s));
        } else if (msg_id == QMI_UIM_GET_CARD_STATUS) {
            /* 1 card PRESENT, 1 app USIM READY */
            uint8_t c[] = {
                0,0, 0xFF,0xFF, 0xFF,0xFF, 0xFF,0xFF, 1, /* header + 1 card */
                1, 0, 3, 10, 0, 1,                       /* PRESENT, 1 app */
                2, 7, 0, 0, 0, 0, 0,                     /* USIM, READY, aid_len=0 */
                0, 0, 3, 10, 0, 3, 10                    /* pin/puk retries */
            };
            qmi_buf_put_tlv(&b, 0x10, c, sizeof(c));
        } else if (msg_id == QMI_UIM_READ_TRANSPARENT) {
            uint8_t sw[2] = { 0x90, 0x00 };
            qmi_buf_put_tlv(&b, 0x10, sw, 2);
            /* EF_IMSI 460001234567890 -> [len=8, 0x49, 0x06, 0x00, 0x21, 0x43, 0x65, 0x87, 0x09] */
            uint8_t rr[] = { 9, 0, 8, 0x49, 0x06, 0x00, 0x21, 0x43, 0x65, 0x87, 0x09 };
            qmi_buf_put_tlv(&b, 0x11, rr, sizeof(rr));
        } else if (msg_id == QMI_UIM_GET_FILE_ATTRIBUTES) {
            uint8_t sw[2] = { 0x90, 0x00 };
            qmi_buf_put_tlv(&b, 0x10, sw, 2);
            uint8_t fa[8] = { 0x09, 0x00, 0x07, 0x6F, 0x00, 0x00, 0x00, 0x00 };
            qmi_buf_put_tlv(&b, 0x11, fa, sizeof(fa));
        } else if (msg_id == QMI_UIM_UNBLOCK_PIN) {
            ms->puk_unblocks++;
            uint8_t ret[2] = { 3, 9 };
            qmi_buf_put_tlv(&b, 0x10, ret, 2);
        } else if (msg_id == QMI_UIM_CHANGE_PIN) {
            ms->pin_changes++;
            uint8_t ret[2] = { 3, 10 };
            qmi_buf_put_tlv(&b, 0x10, ret, 2);
        } else if (msg_id == QMI_UIM_SET_PIN_PROTECTION) {
            ms->sim_lock_sets++;
            uint8_t ret[2] = { 3, 10 };
            qmi_buf_put_tlv(&b, 0x10, ret, 2);
        } else if (msg_id == QMI_UIM_LOGICAL_CHANNEL) {
            const uint8_t *v = NULL; uint16_t l = 0;
            if (qmi_tlv_find(req_tlvs, req_len, 0x11, &v, &l)) {
                ms->logical_ch_closes++;
            } else {
                ms->logical_ch_opens++;
                qmi_buf_put_u8(&b, 0x10, 2u);
                uint8_t sw[2] = { 0x90, 0x00 };
                qmi_buf_put_tlv(&b, 0x11, sw, 2);
                uint8_t sr[] = { 2, 0x6F, 0x10 };
                qmi_buf_put_tlv(&b, 0x12, sr, sizeof(sr));
            }
        } else if (msg_id == QMI_UIM_SEND_APDU) {
            ms->apdus_sent++;
            uint8_t ar[] = { 4, 0, 0xCA, 0xFE, 0x90, 0x00 };
            qmi_buf_put_tlv(&b, 0x10, ar, sizeof(ar));
        }
    } else if (svc_idx == SVC_IDX_NAS) {
        if (msg_id == QMI_NAS_GET_SERVING_SYSTEM) {
            uint8_t ss[] = { 1, 1, 1, 2, 1, 12 }; /* REG, CS+PS attached, NR5G(12) */
            qmi_buf_put_tlv(&b, 0x01, ss, sizeof(ss));
            qmi_buf_put_u8(&b, 0x10, 1); /* HOME */
            uint8_t plmn[5 + 12];
            wr_le16(plmn, 460); wr_le16(plmn + 2, 0); plmn[4] = 12;
            memcpy(plmn + 5, "CHINA MOBILE", 12);
            qmi_buf_put_tlv(&b, 0x12, plmn, sizeof(plmn));
            uint8_t tac[2] = { 0x34, 0x12 };
            qmi_buf_put_tlv(&b, 0x24, tac, 2);
            uint8_t cid[4] = { 0x78, 0x56, 0x34, 0x12 };
            qmi_buf_put_tlv(&b, 0x1E, cid, 4);
        } else if (msg_id == QMI_NAS_GET_SIGNAL_INFO) {
            uint8_t lte[6] = { (uint8_t)(int8_t)-65, (uint8_t)(int8_t)-9, 0, 0, 0, 0 };
            wr_le16(lte + 2, (uint16_t)(int16_t)-92);
            wr_le16(lte + 4, (uint16_t)(int16_t)180);
            qmi_buf_put_tlv(&b, 0x14, lte, sizeof(lte));
            uint8_t nr[4];
            wr_le16(nr + 0, (uint16_t)(int16_t)-85);
            wr_le16(nr + 2, (uint16_t)(int16_t)210);
            qmi_buf_put_tlv(&b, 0x17, nr, sizeof(nr));
        } else if (msg_id == QMI_NAS_GET_SYS_SEL_PREF) {
            uint8_t mp[2];
            wr_le16(mp, ms->mode_pref ? ms->mode_pref : 0x005Cu);
            qmi_buf_put_tlv(&b, 0x11, mp, 2);
        } else if (msg_id == QMI_NAS_SET_SYS_SEL_PREF) {
            const uint8_t *v = NULL; uint16_t l = 0;
            if (qmi_tlv_find(req_tlvs, req_len, 0x11, &v, &l) && l >= 2)
                ms->mode_pref = rd_le16(v);
            ms->pref_net_sets++;
        } else if (msg_id == QMI_NAS_INITIATE_NET_REGISTER) {
            ms->net_regs++;
        } else if (msg_id == QMI_NAS_PERFORM_NETWORK_SCAN) {
            uint8_t ni[2 + 6 + 4 + 6 + 6];
            size_t p = 0;
            wr_le16(ni + p, 2); p += 2;
            wr_le16(ni + p, 460); wr_le16(ni + p + 2, 0); ni[p + 4] = 0x02; ni[p + 5] = 4; p += 6;
            memcpy(ni + p, "CMCC", 4); p += 4;
            wr_le16(ni + p, 460); wr_le16(ni + p + 2, 1); ni[p + 4] = 0x01; ni[p + 5] = 6; p += 6;
            memcpy(ni + p, "UNICOM", 6); p += 6;
            qmi_buf_put_tlv(&b, 0x10, ni, (uint16_t)p);
            uint8_t rl[2 + 10];
            wr_le16(rl, 2);
            wr_le16(rl + 2, 460); wr_le16(rl + 4, 0); rl[6] = 12; /* NR5G */
            wr_le16(rl + 7, 460); wr_le16(rl + 9, 1); rl[11] = 8; /* LTE */
            qmi_buf_put_tlv(&b, 0x11, rl, sizeof(rl));
        }
    } else if (svc_idx == SVC_IDX_VOICE) {
        if (msg_id == QMI_VOICE_DIAL_CALL) ms->dial_calls++;
        else if (msg_id == QMI_VOICE_ANSWER_CALL) ms->answer_calls++;
        else if (msg_id == QMI_VOICE_END_CALL) ms->end_calls++;
        else if (msg_id == QMI_VOICE_GET_ALL_CALL_INFO) {
            uint8_t ci[] = { 1,  1, 3, 0, 1, 0, 0, 0, 0 }; /* 1 active MO voice call id=1 */
            qmi_buf_put_tlv(&b, 0x01, ci, sizeof(ci));
            uint8_t rn[] = { 1,  1, 0, 5, '1','0','0','8','6' };
            qmi_buf_put_tlv(&b, 0x10, rn, sizeof(rn));
        } else if (msg_id == QMI_VOICE_GET_CLIP) {
            uint8_t cl[2] = { 1, 1 };
            qmi_buf_put_tlv(&b, 0x10, cl, 2);
        } else if (msg_id == QMI_VOICE_GET_CLIR) {
            uint8_t cl[2] = { 0, 4 };
            qmi_buf_put_tlv(&b, 0x10, cl, 2);
        } else if (msg_id == QMI_VOICE_GET_CALL_WAITING) {
            qmi_buf_put_u8(&b, 0x10, 0x01u);
        } else if (msg_id == QMI_VOICE_SET_SUPS_SERVICE) {
            ms->cw_sets++;
        }
    } else if (svc_idx == SVC_IDX_WMS) {
        if (msg_id == QMI_WMS_RAW_SEND) {
            ms->sms_sent++;
            uint8_t mr[2] = { 42, 0 };
            qmi_buf_put_tlv(&b, 0x01, mr, 2);
        } else if (msg_id == QMI_WMS_SEND_ACK) {
            ms->sms_acks++;
        } else if (msg_id == QMI_WMS_GET_SMSC_ADDRESS) {
            const char *num = "+8613800100500";
            uint8_t smsc[4 + 14];
            smsc[0] = '1'; smsc[1] = '4'; smsc[2] = '5'; smsc[3] = 14;
            memcpy(smsc + 4, num, 14);
            qmi_buf_put_tlv(&b, 0x01, smsc, sizeof(smsc));
        } else if (msg_id == QMI_WMS_SET_SMSC_ADDRESS) {
            ms->smsc_sets++;
        }
    } else if (svc_idx == SVC_IDX_WDA) {
        if (msg_id == QMI_WDA_SET_DATA_FORMAT) {
            ms->wda_sets++;
        }
    } else if (svc_idx == SVC_IDX_WDS) {
        if (msg_id == QMI_WDS_BIND_MUX_DATA_PORT) {
            const uint8_t *v = NULL; uint16_t l = 0;
            if (qmi_tlv_find(req_tlvs, req_len, 0x11, &v, &l) && l >= 1)
                ms->last_mux_id = v[0];
            ms->wds_mux_binds++;
        } else if (msg_id == QMI_WDS_BIND_SUBSCRIPTION) {
            const uint8_t *v = NULL; uint16_t l = 0;
            if (qmi_tlv_find(req_tlvs, req_len, 0x01, &v, &l) && l >= 4)
                ms->last_wds_sub = rd_le32(v);
            ms->wds_sub_binds++;
        } else if (msg_id == QMI_WDS_START_NETWORK_IF) {
            ms->pdp_starts++;
            qmi_buf_put_u32(&b, 0x01, 0xCAFE0001u);
        } else if (msg_id == QMI_WDS_GET_RUNTIME_SETTINGS) {
            qmi_buf_put_u32(&b, 0x1E, 0x0A141E28u); /* 10.20.30.40 */
            qmi_buf_put_u32(&b, 0x20, 0x0A141E01u); /* 10.20.30.1 */
            qmi_buf_put_u32(&b, 0x15, 0x72727272u); /* 114.114.114.114 */
            qmi_buf_put_u32(&b, 0x29, 1420u);
        } else if (msg_id == QMI_WDS_STOP_NETWORK_IF) {
            ms->pdp_stops++;
        }
    }

    assert(b.len <= *resp_len);
    memcpy(resp_tlvs, b.data, b.len);
    *resp_len = b.len;
    return true;
}

static void roundtrip(int sv[2], uint16_t cmd, int32_t slot,
                      const void *req, size_t req_len,
                      struct HrilMsgHdr *out_hdr, struct HrilRespHdr *out_rh,
                      void *out_body, size_t out_max)
{
    static uint32_t seq = 1;
    assert(send_frame(sv[0], cmd, seq++, slot, 0, req, (uint32_t)req_len));
    struct HrilMsgHdr h;
    uint8_t buf[HRIL_MAX_PAYLOAD];
    assert(read_all(sv[1], &h, sizeof(h)));
    if (h.payload_len) assert(read_all(sv[1], buf, h.payload_len));
    handle_client_cmd(sv[1], &h, buf);

    assert(read_all(sv[0], out_hdr, sizeof(*out_hdr)));
    assert(out_hdr->magic == HRIL_MAGIC && out_hdr->type == HRIL_EVT_RESPONSE);
    assert(out_hdr->payload_len >= sizeof(*out_rh));
    uint8_t rbuf[HRIL_MAX_PAYLOAD];
    assert(read_all(sv[0], rbuf, out_hdr->payload_len));
    memcpy(out_rh, rbuf, sizeof(*out_rh));
    assert(out_rh->orig_cmd == cmd);
    size_t bl = out_hdr->payload_len - sizeof(*out_rh);
    if (out_body && bl > 0) {
        assert(bl <= out_max);
        memcpy(out_body, rbuf + sizeof(*out_rh), bl);
    }
}

int main(void)
{
    struct MockState ms = { .radio_on = 0 };
    g_br.mock_transact = mock_qmi_handler;
    g_br.mock_ctx = &ms;

    int sv[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    g_br.client_fd = sv[1];

    struct HrilMsgHdr rh;
    struct HrilRespHdr resp_h;

    /* 1. Modem radio power on + IMEI + baseband */
    struct HrilIntVal set_on = { 1, 0 }, got_rs = { 0, 0 };
    roundtrip(sv, HRIL_CMD_SET_RADIO_STATE, 0, &set_on, sizeof(set_on), &rh, &resp_h, NULL, 0);
    assert(rh.err == HRIL_ERR_NONE && ms.radio_on == 1);
    roundtrip(sv, HRIL_CMD_GET_RADIO_STATE, 0, NULL, 0, &rh, &resp_h, &got_rs, sizeof(got_rs));
    assert(rh.err == HRIL_ERR_NONE && got_rs.value == 1);

    struct HrilStrVal imei, bb, imsi;
    roundtrip(sv, HRIL_CMD_GET_IMEI, 0, NULL, 0, &rh, &resp_h, &imei, sizeof(imei));
    assert(rh.err == HRIL_ERR_NONE && strcmp(imei.text, "860000000000001") == 0);
    roundtrip(sv, HRIL_CMD_GET_BASEBAND_VER, 0, NULL, 0, &rh, &resp_h, &bb, sizeof(bb));
    assert(rh.err == HRIL_ERR_NONE && strstr(bb.text, "SM8650") != NULL);

    /* 2. SIM status + IMSI BCD decode + SIM IO GET_RESPONSE */
    struct HrilSimStatus sim;
    roundtrip(sv, HRIL_CMD_GET_SIM_STATUS, 0, NULL, 0, &rh, &resp_h, &sim, sizeof(sim));
    assert(rh.err == HRIL_ERR_NONE && sim.sim_type == 2 && sim.sim_state == 1);
    assert(strcmp(sim.iccid, "89860012345678901234") == 0);

    roundtrip(sv, HRIL_CMD_GET_IMSI, 0, NULL, 0, &rh, &resp_h, &imsi, sizeof(imsi));
    assert(rh.err == HRIL_ERR_NONE && strcmp(imsi.text, "460001234567890") == 0);

    struct HrilSimIoReq ioreq = { .command = 192, .file_id = 0x6F07, .path = "3F007FFF" };
    struct HrilSimIoResp ioresp;
    roundtrip(sv, HRIL_CMD_SIM_IO, 0, &ioreq, sizeof(ioreq), &rh, &resp_h, &ioresp, sizeof(ioresp));
    assert(rh.err == HRIL_ERR_NONE && ioresp.sw1 == 0x90 && ioresp.sw2 == 0x00 && strlen(ioresp.response) == 30);

    /* 3. Network registration (5G NR) + operator + signal */
    struct HrilRegStatus ps;
    struct HrilOperatorInfo op;
    struct HrilSignalInfo sig;
    roundtrip(sv, HRIL_CMD_GET_PS_REG, 0, NULL, 0, &rh, &resp_h, &ps, sizeof(ps));
    assert(rh.err == HRIL_ERR_NONE && ps.reg_status == 1 && ps.radio_tech == 12 && ps.is_nr_available == 1);
    assert(ps.lac_or_tac == 0x1234 && ps.cell_id == 0x12345678);
    roundtrip(sv, HRIL_CMD_GET_OPERATOR, 0, NULL, 0, &rh, &resp_h, &op, sizeof(op));
    assert(rh.err == HRIL_ERR_NONE && strcmp(op.numeric, "46000") == 0 && strcmp(op.long_name, "CHINA MOBILE") == 0);
    roundtrip(sv, HRIL_CMD_GET_SIGNAL, 0, NULL, 0, &rh, &resp_h, &sig, sizeof(sig));
    assert(rh.err == HRIL_ERR_NONE && sig.lte_rsrp == -92 && sig.nr_rsrp == -85);

    /* 4. Voice call dial, list, answer, hangup + unsolicited MT RINGING IND */
    struct HrilDialReq dreq = { .clir = 0, .is_emergency = 0, .number = "10086" };
    roundtrip(sv, HRIL_CMD_DIAL, 0, &dreq, sizeof(dreq), &rh, &resp_h, NULL, 0);
    assert(rh.err == HRIL_ERR_NONE && ms.dial_calls == 1);
    struct HrilCallList cl;
    roundtrip(sv, HRIL_CMD_GET_CALL_LIST, 0, NULL, 0, &rh, &resp_h, &cl, sizeof(cl));
    assert(rh.err == HRIL_ERR_NONE && cl.count == 1 && cl.calls[0].state == 0 && strcmp(cl.calls[0].number, "10086") == 0);
    roundtrip(sv, HRIL_CMD_ANSWER, 0, NULL, 0, &rh, &resp_h, NULL, 0);
    assert(ms.answer_calls == 1);
    struct HrilIntVal hup = { 1, 0 };
    roundtrip(sv, HRIL_CMD_HANGUP, 0, &hup, sizeof(hup), &rh, &resp_h, NULL, 0);
    assert(ms.end_calls == 1);

    /* Unsolicited MT ringing indication */
    struct QmiBuf ind = { .len = 0 };
    uint8_t ci_mt[] = { 1,  2, 2, 0, 2, 0, 0, 0, 0 }; /* id=2, INCOMING(2), MT(2) */
    uint8_t rn_mt[] = { 1,  2, 0, 11, '1','3','8','0','0','1','3','8','0','0','0' };
    qmi_buf_put_tlv(&ind, 0x01, ci_mt, sizeof(ci_mt));
    qmi_buf_put_tlv(&ind, 0x10, rn_mt, sizeof(rn_mt));
    handle_qmi_indication(SVC_IDX_VOICE, QMI_VOICE_ALL_CALL_STATUS_IND, ind.data, ind.len);
    struct HrilCallList ind_cl;
    assert(read_all(sv[0], &rh, sizeof(rh)) && rh.type == HRIL_IND_CALL_STATE);
    assert(read_all(sv[0], &ind_cl, sizeof(ind_cl)));
    assert(ind_cl.count == 1 && ind_cl.calls[0].index == 2 && ind_cl.calls[0].dir == 1 && ind_cl.calls[0].state == 4);

    /* 5. SMS send, SMSC get, unsolicited MT SMS indication + ACK */
    struct HrilSmsSendReq sreq = { .smsc_pdu = "", .pdu = "01000B813108100000F0000004F4F29C0E" };
    struct HrilSmsSendResp sresp;
    roundtrip(sv, HRIL_CMD_SEND_GSM_SMS, 0, &sreq, sizeof(sreq), &rh, &resp_h, &sresp, sizeof(sresp));
    assert(rh.err == HRIL_ERR_NONE && sresp.msg_ref == 42 && ms.sms_sent == 1);

    struct HrilSmscInfo smsc;
    roundtrip(sv, HRIL_CMD_GET_SMSC, 0, NULL, 0, &rh, &resp_h, &smsc, sizeof(smsc));
    assert(rh.err == HRIL_ERR_NONE && smsc.tosca == 145 && strcmp(smsc.address, "+8613800100500") == 0);

    ind.len = 0;
    uint8_t mt_sms[] = { 0x00, 0x77,0x00,0x00,0x00, 0x06, 0x04,0x00, 0x00,0x04,0x0B,0x91 };
    qmi_buf_put_tlv(&ind, 0x11, mt_sms, sizeof(mt_sms));
    handle_qmi_indication(SVC_IDX_WMS, QMI_WMS_EVENT_REPORT_IND, ind.data, ind.len);
    struct HrilNewSmsInd sms_ind;
    assert(read_all(sv[0], &rh, sizeof(rh)) && rh.type == HRIL_IND_NEW_SMS);
    assert(read_all(sv[0], &sms_ind, sizeof(sms_ind)));
    assert(sms_ind.qmi_tx_id == 0x77 && sms_ind.pdu_len == 4);

    struct HrilSmsAckReq areq = { .success = 1, .qmi_tx_id = sms_ind.qmi_tx_id };
    roundtrip(sv, HRIL_CMD_SEND_SMS_ACK, 0, &areq, sizeof(areq), &rh, &resp_h, NULL, 0);
    assert(rh.err == HRIL_ERR_NONE && ms.sms_acks == 1);

    /* 6. Cellular Data PDP activate + QMAP WDA/WDS mux+sub bind + Netlink rmnet + Dual-SIM slot 1 */
    struct HrilDataActivateReq dact = { .cid = 1, .apn = "cmnet", .protocol = "IP" };
    struct HrilDataCallEntry dce;
    roundtrip(sv, HRIL_CMD_ACTIVATE_PDP, 0, &dact, sizeof(dact), &rh, &resp_h, &dce, sizeof(dce));
    assert(rh.err == HRIL_ERR_NONE && dce.active == 2 && dce.mtu == 1420);
    assert(ms.wda_sets == 1 && ms.wds_mux_binds == 1 && ms.wds_sub_binds == 1);
    assert(ms.last_mux_id == 1 && ms.last_wds_sub == 0);
    assert(strcmp(dce.address, "10.20.30.40") == 0 && strcmp(dce.gateway, "10.20.30.1") == 0);
    assert(strcmp(dce.dns, "114.114.114.114") == 0 && strcmp(dce.net_port, "rmnet_data0") == 0);

    /* Dual-SIM slot 1 PDP -> mux_id=2, sub=1, rmnet_data1 */
    roundtrip(sv, HRIL_CMD_ACTIVATE_PDP, 1, &dact, sizeof(dact), &rh, &resp_h, &dce, sizeof(dce));
    assert(rh.err == HRIL_ERR_NONE && ms.wda_sets == 1 && ms.last_mux_id == 2 && ms.last_wds_sub == 1);
    assert(strcmp(dce.net_port, "rmnet_data1") == 0);
    roundtrip(sv, HRIL_CMD_DEACTIVATE_PDP, 0, NULL, 0, &rh, &resp_h, NULL, 0);
    roundtrip(sv, HRIL_CMD_DEACTIVATE_PDP, 1, NULL, 0, &rh, &resp_h, NULL, 0);
    assert(rh.err == HRIL_ERR_NONE && ms.pdp_stops == 2);

    /* Verify Linux RTM_NEWLINK rmnet_data0 netlink message layout */
    uint8_t nlmsg[512];
    size_t nllen = build_rmnet_newlink_msg(nlmsg, sizeof(nlmsg), 42u, 7, "rmnet_data0", 1u,
                                           HOA_RMNET_F_INGRESS_DEAGG | HOA_RMNET_F_INGRESS_MAP_CMD |
                                           HOA_RMNET_F_INGRESS_CKSUMV5 | HOA_RMNET_F_EGRESS_CKSUMV5);
    assert(nllen >= 80 && nllen <= sizeof(nlmsg));
    struct hoa_nlmsghdr nlh;
    memcpy(&nlh, nlmsg, sizeof(nlh));
    assert(nlh.nlmsg_len == (uint32_t)nllen && nlh.nlmsg_type == HOA_RTM_NEWLINK && nlh.nlmsg_seq == 42u);
    assert(memmem(nlmsg, nllen, "rmnet_data0", 12) != NULL);
    assert(memmem(nlmsg, nllen, "rmnet", 6) != NULL);

    /* 7. SIM PUK unblock, PIN change, SIM lock toggle, Logical Channel + APDU */
    struct HrilPinReq preq = { .pin_id = 1, .enable = 1, .pin = "1234", .new_pin = "88888888" };
    struct HrilLockResp lresp;
    roundtrip(sv, HRIL_CMD_VERIFY_PUK, 0, &preq, sizeof(preq), &rh, &resp_h, &lresp, sizeof(lresp));
    assert(rh.err == HRIL_ERR_NONE && ms.puk_unblocks == 1 && lresp.remain == 9);
    roundtrip(sv, HRIL_CMD_CHANGE_PIN, 0, &preq, sizeof(preq), &rh, &resp_h, &lresp, sizeof(lresp));
    assert(rh.err == HRIL_ERR_NONE && ms.pin_changes == 1 && lresp.remain == 3);
    roundtrip(sv, HRIL_CMD_SET_SIM_LOCK, 0, &preq, sizeof(preq), &rh, &resp_h, &lresp, sizeof(lresp));
    assert(rh.err == HRIL_ERR_NONE && ms.sim_lock_sets == 1);

    struct HrilOpenChannelReq ocreq = { .p2 = 0, .port_index = 0, .aid = "A0000000871002" };
    struct HrilOpenChannelResp ocresp;
    roundtrip(sv, HRIL_CMD_OPEN_LOGICAL_CH, 0, &ocreq, sizeof(ocreq), &rh, &resp_h, &ocresp, sizeof(ocresp));
    assert(rh.err == HRIL_ERR_NONE && ocresp.channel_id == 2 && ocresp.sw1 == 0x90 && ms.logical_ch_opens == 1);
    struct HrilApduReq apdu = { .channel_id = 2, .cla = 0x00, .ins = 0xA4, .p1 = 0x04, .p2 = 0x00, .p3 = 0x00 };
    roundtrip(sv, HRIL_CMD_TRANSMIT_APDU, 0, &apdu, sizeof(apdu), &rh, &resp_h, &ioresp, sizeof(ioresp));
    assert(rh.err == HRIL_ERR_NONE && ioresp.sw1 == 0x90 && strcmp(ioresp.response, "CAFE") == 0 && ms.apdus_sent == 1);
    struct HrilIntVal chclose = { 2, 0 };
    roundtrip(sv, HRIL_CMD_CLOSE_LOGICAL_CH, 0, &chclose, sizeof(chclose), &rh, &resp_h, NULL, 0);
    assert(rh.err == HRIL_ERR_NONE && ms.logical_ch_closes == 1);

    /* 8. Network Scan, Preferred RAT switch (LTE-only -> Auto 5G), Manual PLMN select */
    struct HrilIntVal set_lte = { 3, 0 }, got_pref = { 0, 0 };
    roundtrip(sv, HRIL_CMD_SET_PREF_NET, 0, &set_lte, sizeof(set_lte), &rh, &resp_h, NULL, 0);
    assert(rh.err == HRIL_ERR_NONE && ms.pref_net_sets == 1 && ms.mode_pref == 0x0010u);
    roundtrip(sv, HRIL_CMD_GET_PREF_NET, 0, NULL, 0, &rh, &resp_h, &got_pref, sizeof(got_pref));
    assert(rh.err == HRIL_ERR_NONE && got_pref.value == 3);
    struct HrilNetSelMode nsm = { .select_mode = 1, .oper = "46000" };
    roundtrip(sv, HRIL_CMD_SET_NET_SEL_MODE, 0, &nsm, sizeof(nsm), &rh, &resp_h, NULL, 0);
    assert(rh.err == HRIL_ERR_NONE && ms.net_regs == 1);
    struct HrilNetScanList nsl;
    roundtrip(sv, HRIL_CMD_NETWORK_SCAN, 0, NULL, 0, &rh, &resp_h, &nsl, sizeof(nsl));
    assert(rh.err == HRIL_ERR_NONE && nsl.count == 2);
    assert(strcmp(nsl.items[0].numeric, "46000") == 0 && nsl.items[0].rat == 12 && nsl.items[0].status == 2);
    assert(strcmp(nsl.items[1].numeric, "46001") == 0 && nsl.items[1].rat == 9 && nsl.items[1].status == 1);

    /* 9. Voice Supplementary Services (CLIP, CLIR, Call Waiting) + SMSC write + DMS Dual-SIM bind */
    struct HrilIntVal sup;
    roundtrip(sv, HRIL_CMD_GET_CLIP, 0, NULL, 0, &rh, &resp_h, &sup, sizeof(sup));
    assert(rh.err == HRIL_ERR_NONE && sup.value == 1 && sup.extra == 1);
    roundtrip(sv, HRIL_CMD_GET_CLIR, 0, NULL, 0, &rh, &resp_h, &sup, sizeof(sup));
    assert(rh.err == HRIL_ERR_NONE && sup.value == 0 && sup.extra == 4);
    roundtrip(sv, HRIL_CMD_GET_CALL_WAIT, 0, NULL, 0, &rh, &resp_h, &sup, sizeof(sup));
    assert(rh.err == HRIL_ERR_NONE && sup.value == 1);
    struct HrilIntVal cw_on = { 1, 0 };
    roundtrip(sv, HRIL_CMD_SET_CALL_WAIT, 0, &cw_on, sizeof(cw_on), &rh, &resp_h, NULL, 0);
    assert(rh.err == HRIL_ERR_NONE && ms.cw_sets == 1);
    roundtrip(sv, HRIL_CMD_SET_SMSC, 0, &smsc, sizeof(smsc), &rh, &resp_h, NULL, 0);
    assert(rh.err == HRIL_ERR_NONE && ms.smsc_sets == 1);
    assert(ms.dms_sub_binds >= 1);

    close(sv[0]); close(sv[1]);
    printf("HOA_RIL_BRIDGE_HOST_TESTS_PASS (9/9 suites: modem+sim+pin_puk_apdu+net+scan_rat+voice+sups+sms+data_qmap_rmnet)\n");
    return 0;
}
#endif
