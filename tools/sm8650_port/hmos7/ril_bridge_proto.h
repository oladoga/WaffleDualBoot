/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * ril_bridge_proto.h — Binary IPC protocol between HarmonyOS 7 `riladapter_host`
 * (`libril_service_1.5.z.so`) and Halium/SM8650 `hoa_ril_bridge` over Linux
 * abstract Unix stream socket `@hoa_ril_bridge`.
 *
 * Privacy / Safety invariant:
 *   NEVER log IMEI, IMEISV, MEID, IMSI, ICCID, phone numbers, PIN/PUK, or SMS
 *   contents to kmsg/stderr/hilog. Diagnostic logs report only numeric states,
 *   error codes, RATs, signal dBm, and byte lengths.
 */
#ifndef HOA_RIL_BRIDGE_PROTO_H
#define HOA_RIL_BRIDGE_PROTO_H

#include <stdint.h>

#define HRIL_MAGIC            0x4C495248u /* "HRIL" LE */
#define HRIL_VERSION          1u
#define HRIL_SOCK_DEFAULT     "@hoa_ril_bridge"
#define HRIL_UID_ROOT         0u
#define HRIL_UID_RILADAPTER   3032u
#define HRIL_MAX_SLOTS        2u
#define HRIL_MAX_CALLS        8u
#define HRIL_MAX_DATA_CALLS   4u
#define HRIL_MAX_NET_SCAN     16u
#define HRIL_MAX_PAYLOAD      4096u

/* Bridge error codes (aligned with OHOS RilErrType) */
enum HrilErr {
    HRIL_ERR_NONE              = 0,
    HRIL_ERR_GENERIC           = 1,
    HRIL_ERR_INVALID_PARAM     = 2,
    HRIL_ERR_MEMORY_FULL       = 3,
    HRIL_ERR_CMD_SEND_FAIL     = 4,
    HRIL_ERR_NO_CARRIER        = 5,
    HRIL_ERR_INVALID_RESPONSE  = 6,
    HRIL_ERR_MODEM_CLOSED      = 10,
    HRIL_ERR_NO_SIM            = 11,
    HRIL_ERR_NEED_PIN          = 12,
    HRIL_ERR_NEED_PUK          = 13,
    HRIL_ERR_PIN_INCORRECT     = 15,
    HRIL_ERR_NOT_IMPLEMENTED   = 302,
};

/* Commands (client -> bridge) & Responses/Indications (bridge -> client) */
enum HrilMsgType {
    /* Control / diagnostics */
    HRIL_CMD_PING               = 0x0001u,
    HRIL_CMD_GET_BACKEND_INFO   = 0x0002u,

    /* Modem */
    HRIL_CMD_GET_RADIO_STATE    = 0x0101u,
    HRIL_CMD_SET_RADIO_STATE    = 0x0102u,
    HRIL_CMD_GET_IMEI           = 0x0103u,
    HRIL_CMD_GET_IMEISV         = 0x0104u,
    HRIL_CMD_GET_MEID           = 0x0105u,
    HRIL_CMD_GET_BASEBAND_VER   = 0x0106u,
    HRIL_CMD_GET_VOICE_TECH     = 0x0107u,
    HRIL_CMD_GET_PRIMARY_SLOT   = 0x0108u,
    HRIL_CMD_SET_PRIMARY_SLOT   = 0x0109u,
    HRIL_CMD_SHUTDOWN           = 0x010Au,

    /* SIM / UICC */
    HRIL_CMD_GET_SIM_STATUS     = 0x0201u,
    HRIL_CMD_GET_IMSI           = 0x0202u,
    HRIL_CMD_SIM_IO             = 0x0203u,
    HRIL_CMD_VERIFY_PIN         = 0x0204u,
    HRIL_CMD_VERIFY_PUK         = 0x0205u,
    HRIL_CMD_CHANGE_PIN         = 0x0206u,
    HRIL_CMD_SET_SIM_LOCK       = 0x0207u,
    HRIL_CMD_GET_SIM_LOCK       = 0x0208u,
    HRIL_CMD_OPEN_LOGICAL_CH    = 0x0209u,
    HRIL_CMD_CLOSE_LOGICAL_CH   = 0x020Au,
    HRIL_CMD_TRANSMIT_APDU      = 0x020Bu,
    HRIL_CMD_SET_ACTIVE_SIM     = 0x020Cu,

    /* Network */
    HRIL_CMD_GET_SIGNAL         = 0x0301u,
    HRIL_CMD_GET_CS_REG         = 0x0302u,
    HRIL_CMD_GET_PS_REG         = 0x0303u,
    HRIL_CMD_GET_OPERATOR       = 0x0304u,
    HRIL_CMD_GET_PREF_NET       = 0x0305u,
    HRIL_CMD_SET_PREF_NET       = 0x0306u,
    HRIL_CMD_GET_NET_SEL_MODE   = 0x0307u,
    HRIL_CMD_SET_NET_SEL_MODE   = 0x0308u,
    HRIL_CMD_NETWORK_SCAN       = 0x0309u,

    /* Voice Calls */
    HRIL_CMD_GET_CALL_LIST      = 0x0401u,
    HRIL_CMD_DIAL               = 0x0402u,
    HRIL_CMD_ANSWER             = 0x0403u,
    HRIL_CMD_HANGUP             = 0x0404u,
    HRIL_CMD_REJECT             = 0x0405u,
    HRIL_CMD_HOLD_CALL          = 0x0406u,
    HRIL_CMD_UNHOLD_CALL        = 0x0407u,
    HRIL_CMD_SWITCH_CALL        = 0x0408u,
    HRIL_CMD_COMBINE_CONF       = 0x0409u,
    HRIL_CMD_SEPARATE_CONF      = 0x040Au,
    HRIL_CMD_CALL_SUPPLEMENT    = 0x040Bu,
    HRIL_CMD_SEND_DTMF          = 0x040Cu,
    HRIL_CMD_START_DTMF         = 0x040Du,
    HRIL_CMD_STOP_DTMF          = 0x040Eu,
    HRIL_CMD_GET_MUTE           = 0x040Fu,
    HRIL_CMD_SET_MUTE           = 0x0410u,
    HRIL_CMD_GET_CLIP           = 0x0411u,
    HRIL_CMD_GET_CLIR           = 0x0412u,
    HRIL_CMD_GET_CALL_WAIT      = 0x0413u,
    HRIL_CMD_SET_CALL_WAIT      = 0x0414u,

    /* SMS */
    HRIL_CMD_SEND_GSM_SMS       = 0x0501u,
    HRIL_CMD_SEND_SMS_ACK       = 0x0502u,
    HRIL_CMD_GET_SMSC           = 0x0503u,
    HRIL_CMD_SET_SMSC           = 0x0504u,

    /* Cellular Data */
    HRIL_CMD_ACTIVATE_PDP       = 0x0601u,
    HRIL_CMD_DEACTIVATE_PDP     = 0x0602u,
    HRIL_CMD_GET_PDP_LIST       = 0x0603u,
    HRIL_CMD_CLEAN_ALL_CONN     = 0x0604u,
    HRIL_CMD_SET_DATA_PERMITTED = 0x0605u,

    /* Bridge -> Client: Response (orig_cmd in status/flags) & Unsolicited Indications */
    HRIL_EVT_RESPONSE           = 0x8000u,
    HRIL_IND_RADIO_STATE        = 0x9001u,
    HRIL_IND_SIM_STATE          = 0x9002u,
    HRIL_IND_NETWORK_STATE      = 0x9003u,
    HRIL_IND_SIGNAL             = 0x9004u,
    HRIL_IND_CALL_STATE         = 0x9005u,
    HRIL_IND_NEW_SMS            = 0x9006u,
    HRIL_IND_DATA_CALL_LIST     = 0x9007u,
};

/* Common framed packet header (24 bytes, packed LE) */
struct HrilMsgHdr {
    uint32_t magic;       /* HRIL_MAGIC */
    uint16_t version;     /* HRIL_VERSION */
    uint16_t type;        /* HrilMsgType */
    uint32_t seq;         /* Caller correlation id (0 for unsolicited IND) */
    int32_t  slot_id;     /* 0 or 1 */
    int32_t  err;         /* HrilErr (for responses; orig_cmd in flags) */
    uint32_t payload_len; /* Bytes immediately following this header */
} __attribute__((packed));

/* Response wrapper header when type == HRIL_EVT_RESPONSE (prepended to payload) */
struct HrilRespHdr {
    uint16_t orig_cmd;
    uint16_t reserved;
} __attribute__((packed));

/* --- Payload structures (all fixed-size, packed LE, NUL-terminated strings) --- */

struct HrilBackendInfo {
    uint8_t  qmi_ready;       /* 1 if QRTR QMI connected to MPSS */
    uint8_t  qcril_aidl_found;/* 1 if Halium qcrilNrd IRadio* detected */
    uint8_t  slot_count;      /* 1 or 2 */
    uint8_t  primary_slot;    /* 0 or 1 */
    uint32_t qmi_svc_mask;    /* bitmask: 0=WDS 1=DMS 2=NAS 3=WMS 4=VOICE 5=UIM 6=WDA */
    int32_t  radio_state[HRIL_MAX_SLOTS]; /* 0=OFF, 1=ON */
} __attribute__((packed));

struct HrilIntVal {
    int32_t value;
    int32_t extra;
} __attribute__((packed));

struct HrilStrVal {
    char text[128];
} __attribute__((packed));

struct HrilSimStatus {
    int32_t index;     /* slot index */
    int32_t sim_type;  /* 0=unknown, 1=SIM, 2=USIM */
    int32_t sim_state; /* -1=unknown, 0=absent, 1=ready, 2=pin, 3=puk, 4=pin2, 5=puk2 */
    int32_t pin_retries;
    int32_t puk_retries;
    char    iccid[32];
} __attribute__((packed));

struct HrilSimIoReq {
    int32_t command;   /* 176=READ_BINARY, 178=READ_RECORD, 192=GET_RESPONSE, 214/220=UPDATE */
    int32_t file_id;
    int32_t p1;
    int32_t p2;
    int32_t p3;
    char    path[32];  /* e.g. "3F007FFF" or "3F00" */
    char    aid[64];
    char    data[512]; /* hex payload for write commands */
} __attribute__((packed));

struct HrilSimIoResp {
    int32_t sw1;
    int32_t sw2;
    char    response[520]; /* hex-encoded response bytes */
} __attribute__((packed));

struct HrilPinReq {
    int32_t pin_id;    /* 1=PIN1, 2=PIN2 */
    int32_t enable;    /* for set_sim_lock */
    char    pin[32];
    char    new_pin[32]; /* or PUK for verify_puk */
} __attribute__((packed));

struct HrilLockResp {
    int32_t result;    /* 0=ok or unlocked/locked status */
    int32_t remain;    /* remaining retries */
} __attribute__((packed));

struct HrilApduReq {
    int32_t channel_id;
    int32_t cla;
    int32_t ins;
    int32_t p1;
    int32_t p2;
    int32_t p3;
    char    data[520]; /* hex */
} __attribute__((packed));

struct HrilOpenChannelReq {
    int32_t p2;
    int32_t port_index;
    char    aid[64];
} __attribute__((packed));

struct HrilOpenChannelResp {
    int32_t channel_id;
    int32_t sw1;
    int32_t sw2;
    char    response[256];
} __attribute__((packed));

struct HrilSignalInfo {
    /* GSM */
    int32_t gsm_rxlev;
    int32_t gsm_ber;
    /* WCDMA */
    int32_t wcdma_rxlev;
    int32_t wcdma_ecio;
    int32_t wcdma_rscp;
    int32_t wcdma_ber;
    /* LTE */
    int32_t lte_rxlev;
    int32_t lte_rsrq;
    int32_t lte_rsrp;
    int32_t lte_snr;
    /* 5G NR */
    int32_t nr_rsrp;
    int32_t nr_rsrq;
    int32_t nr_sinr;
} __attribute__((packed));

struct HrilRegStatus {
    int32_t reg_status;        /* OHOS RilRegStatus: 0..6 */
    int32_t lac_or_tac;
    int32_t cell_id;
    int32_t radio_tech;        /* OHOS RilRadioTech: 0=UNK, 1=GSM, 3=WCDMA, 9=LTE, 12=NR */
    uint8_t is_nr_available;
    uint8_t is_endc_available;
    uint8_t is_dcnr_restricted;
    uint8_t reserved;
} __attribute__((packed));

struct HrilVoiceTech {
    int32_t srv_status;  /* RilSrvStatus */
    int32_t srv_domain;  /* RilSrvDomain */
    int32_t roam_status; /* 0=home, 1=roam */
    int32_t sim_status;  /* RilSimStatus */
    int32_t lock_status; /* 0=unlocked */
    int32_t sys_mode;    /* RilSysMode */
    int32_t act_type;    /* RilRadioTech */
    char    sys_mode_name[32];
    char    act_name[32];
} __attribute__((packed));

struct HrilOperatorInfo {
    char long_name[64];
    char short_name[32];
    char numeric[16]; /* MCC+MNC e.g. "46000" */
} __attribute__((packed));

struct HrilNetScanEntry {
    char    long_name[64];
    char    short_name[32];
    char    numeric[16];
    int32_t status; /* 0=unknown, 1=available, 2=current, 3=forbidden */
    int32_t rat;    /* RilRadioTech */
} __attribute__((packed));

struct HrilNetScanList {
    int32_t count;
    struct HrilNetScanEntry items[HRIL_MAX_NET_SCAN];
} __attribute__((packed));

struct HrilNetSelMode {
    int32_t select_mode; /* 0=auto, 1=manual */
    char    oper[16];
} __attribute__((packed));

struct HrilDialReq {
    int32_t clir;
    uint8_t is_emergency;
    uint8_t reserved[3];
    char    number[64];
} __attribute__((packed));

struct HrilCallEntry {
    int32_t index;        /* call id (1..7) */
    int32_t dir;          /* 0=MO, 1=MT */
    int32_t state;        /* OHOS CallInfo::state 0=ACTIVE,1=HOLD,2=DIALING,3=ALERT,4=INCOMING,5=WAIT,6=DISC */
    int32_t mode;         /* 0=voice */
    int32_t mpty;         /* 0=single, 1=conference */
    int32_t voice_domain; /* 0=CS, 1=IMS */
    int32_t call_type;    /* 0=voice */
    int32_t num_type;     /* 129=national, 145=international */
    char    number[64];
    char    alpha[64];
} __attribute__((packed));

struct HrilCallList {
    int32_t count;
    struct HrilCallEntry calls[HRIL_MAX_CALLS];
} __attribute__((packed));

struct HrilDtmfReq {
    int32_t call_id;
    int32_t on_ms;
    int32_t off_ms;
    char    key[16];
} __attribute__((packed));

struct HrilSmsSendReq {
    char smsc_pdu[64]; /* optional hex SMSC */
    char pdu[520];     /* hex 3GPP TPDU */
} __attribute__((packed));

struct HrilSmsSendResp {
    int32_t msg_ref;
    int32_t err_code;
    char    pdu[128];
} __attribute__((packed));

struct HrilSmsAckReq {
    uint8_t success;
    uint8_t reserved[3];
    int32_t cause;
    uint32_t qmi_tx_id;
} __attribute__((packed));

struct HrilNewSmsInd {
    int32_t  ind_type;  /* 0=query/report, 1=report */
    uint32_t qmi_tx_id; /* QMI WMS transaction id for SEND_ACK */
    uint32_t pdu_len;
    uint8_t  pdu[320];  /* raw binary 3GPP SMS PDU (SMSC + TPDU) */
} __attribute__((packed));

struct HrilSmscInfo {
    int32_t tosca;
    char    address[64];
} __attribute__((packed));

struct HrilDataActivateReq {
    int32_t cid;
    int32_t auth_type;
    char    apn[64];
    char    protocol[16]; /* "IP", "IPV6", "IPV4V6" */
    char    user[64];
    char    password[64];
} __attribute__((packed));

struct HrilDataCallEntry {
    int32_t cid;
    int32_t active; /* 0=inactive, 1=link_down, 2=active */
    int32_t mtu;
    int32_t pdu_session_id;
    int32_t reason;
    char    type[16];
    char    net_port[32];
    char    address[96];
    char    dns[96];
    char    dns_sec[96];
    char    gateway[96];
} __attribute__((packed));

struct HrilDataCallList {
    int32_t count;
    struct HrilDataCallEntry list[HRIL_MAX_DATA_CALLS];
} __attribute__((packed));

#endif /* HOA_RIL_BRIDGE_PROTO_H */
