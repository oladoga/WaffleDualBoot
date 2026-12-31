/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Compact binary protocol between HarmonyOS 7 `blue_host`
 * (`libhci_interface_service_1.0.z.so`, uid=3021) and Halium's
 * `hoa_bt_bridge` (`/vendor/lib64/libbt-hidlclient.so` ->
 * `android.hardware.bluetooth@1.1-service-qti` -> WCN7850) over
 * Linux abstract Unix domain socket `@hoa_bt_bridge`.
 */
#ifndef HOA_BT_BRIDGE_PROTO_H
#define HOA_BT_BRIDGE_PROTO_H

#include <stdint.h>
#include <stddef.h>
#include <string.h>

#define HOA_BT_PROTO_MAGIC      0x31544248u /* "HBT1" */
#define HOA_BT_PROTO_VERSION    1u
#define HOA_BT_DEFAULT_SOCK     "@hoa_bt_bridge"

/* Max HCI payload (excluding 1-byte H4 packet type): ACL 4 + 65535 = 65539 */
#define HOA_BT_MAX_HCI_PAYLOAD  65540u
#define HOA_BT_MAX_MSG_PAYLOAD  (1u + HOA_BT_MAX_HCI_PAYLOAD)

/* OHOS BtType / Bluetooth H4 indicator values (verified identical in HMOS7 ABI) */
#define HOA_BT_H4_CMD           0x01u
#define HOA_BT_H4_ACL           0x02u
#define HOA_BT_H4_SCO           0x03u
#define HOA_BT_H4_EVT           0x04u
#define HOA_BT_H4_ISO           0x05u

/* OHOS BtStatus values (verified in HMOS7 libbluetooth_hdi_adapter.z.so) */
#define HOA_BT_STATUS_SUCCESS       0
#define HOA_BT_STATUS_INITIAL_ERROR 1
#define HOA_BT_STATUS_UNKNOWN       2

typedef enum {
    /* Client -> Bridge */
    HOA_BT_CMD_PING       = 0x0001u,
    HOA_BT_CMD_INIT       = 0x0002u,
    HOA_BT_CMD_TX_PACKET  = 0x0003u, /* payload: [uint8_t h4_type][hci bytes...] */
    HOA_BT_CMD_CLOSE      = 0x0004u,

    /* Bridge -> Client */
    HOA_BT_EVT_PONG       = 0x0101u,
    HOA_BT_EVT_INITED     = 0x0102u,
    HOA_BT_EVT_RX_PACKET  = 0x0103u, /* payload: [uint8_t h4_type][hci bytes...] */
    HOA_BT_EVT_CLOSED     = 0x0104u,
} HoaBtMsgType;

typedef struct {
    uint32_t magic;
    uint16_t version;
    uint16_t type;
    uint32_t len;
} HoaBtMsgHdr;

typedef struct {
    uint32_t hidl_lib_loaded;
    uint32_t session_open;
    uint32_t init_count;
    uint32_t tx_packets;
    uint32_t rx_packets;
    uint32_t err_count;
} HoaBtPongPayload;

typedef struct {
    int32_t bt_status; /* HOA_BT_STATUS_* */
    int32_t os_errno;
} HoaBtInitedPayload;

typedef struct {
    int32_t rc;
} HoaBtClosedPayload;

/*
 * Streaming Bluetooth H4 packet framer.
 * Works identically on both SOCK_STREAM and SOCK_SEQPACKET H4 sockets.
 */
typedef struct {
    uint8_t  pkt_type;
    uint32_t hdr_len;
    uint32_t expected_len; /* excluding pkt_type; 0 while reading header */
    uint32_t filled;
    uint32_t resync_drops;
    uint8_t  buf[HOA_BT_MAX_HCI_PAYLOAD];
} HoaH4Parser;

typedef void (*HoaH4PacketCb)(uint8_t h4_type, const uint8_t *data, uint32_t len, void *ctx);

static inline void hoa_h4_parser_reset(HoaH4Parser *p)
{
    p->pkt_type = 0;
    p->hdr_len = 0;
    p->expected_len = 0;
    p->filled = 0;
}

static inline void hoa_h4_parser_init(HoaH4Parser *p)
{
    memset(p, 0, sizeof(*p));
}

static inline uint32_t hoa_h4_header_size(uint8_t h4_type)
{
    switch (h4_type) {
    case HOA_BT_H4_CMD: return 3u; /* opcode(2) + param_len(1) */
    case HOA_BT_H4_ACL: return 4u; /* handle(2) + data_len(2) */
    case HOA_BT_H4_SCO: return 3u; /* handle(2) + data_len(1) */
    case HOA_BT_H4_EVT: return 2u; /* evt_code(1) + param_len(1) */
    case HOA_BT_H4_ISO: return 4u; /* handle(2) + iso_len(14-bit in bytes 2..3) */
    default:            return 0u;
    }
}

static inline uint32_t hoa_h4_body_length(uint8_t h4_type, const uint8_t *hdr)
{
    switch (h4_type) {
    case HOA_BT_H4_CMD:
        return 3u + (uint32_t)hdr[2];
    case HOA_BT_H4_ACL:
        return 4u + ((uint32_t)hdr[2] | ((uint32_t)hdr[3] << 8));
    case HOA_BT_H4_SCO:
        return 3u + (uint32_t)hdr[2];
    case HOA_BT_H4_EVT:
        return 2u + (uint32_t)hdr[1];
    case HOA_BT_H4_ISO:
        /* Core Spec Vol 4 Part E 5.4.5: bits 0..13 are ISO_Data_Load_Length */
        return 4u + ((uint32_t)hdr[2] | (((uint32_t)(hdr[3] & 0x3Fu)) << 8));
    default:
        return 0u;
    }
}

static inline void hoa_h4_parser_feed(HoaH4Parser *p, const uint8_t *src, size_t n,
                                      HoaH4PacketCb cb, void *ctx)
{
    size_t pos = 0;
    while (pos < n) {
        if (p->pkt_type == 0) {
            uint8_t t = src[pos++];
            uint32_t hl = hoa_h4_header_size(t);
            if (hl == 0) {
                p->resync_drops++;
                continue;
            }
            p->pkt_type = t;
            p->hdr_len = hl;
            p->expected_len = 0;
            p->filled = 0;
            continue;
        }

        if (p->expected_len == 0) {
            uint32_t need = p->hdr_len - p->filled;
            size_t avail = n - pos;
            size_t take = avail < (size_t)need ? avail : (size_t)need;
            memcpy(p->buf + p->filled, src + pos, take);
            p->filled += (uint32_t)take;
            pos += take;
            if (p->filled < p->hdr_len) {
                break;
            }
            uint32_t total = hoa_h4_body_length(p->pkt_type, p->buf);
            if (total < p->hdr_len || total > HOA_BT_MAX_HCI_PAYLOAD) {
                p->resync_drops++;
                hoa_h4_parser_reset(p);
                continue;
            }
            p->expected_len = total;
            if (p->filled == p->expected_len) {
                uint8_t t = p->pkt_type;
                uint32_t len = p->expected_len;
                hoa_h4_parser_reset(p);
                if (cb != NULL) {
                    cb(t, p->buf, len, ctx);
                }
            }
            continue;
        }

        {
            uint32_t need = p->expected_len - p->filled;
            size_t avail = n - pos;
            size_t take = avail < (size_t)need ? avail : (size_t)need;
            memcpy(p->buf + p->filled, src + pos, take);
            p->filled += (uint32_t)take;
            pos += take;
            if (p->filled == p->expected_len) {
                uint8_t t = p->pkt_type;
                uint32_t len = p->expected_len;
                hoa_h4_parser_reset(p);
                if (cb != NULL) {
                    cb(t, p->buf, len, ctx);
                }
            }
        }
    }
}

#endif /* HOA_BT_BRIDGE_PROTO_H */
