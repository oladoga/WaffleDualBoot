/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Shared IPC wire protocol between Halium's `hoa_camera_bridge` (running inside
 * Halium's [vendor] linker namespace against Qualcomm SM8650
 * `android.hardware.camera.provider.ICameraProvider/vendor_qti/0`) and
 * HarmonyOS 7's `camera_host` (`libcamera_host_service_1.0.z.so`).
 *
 * Transport: Linux abstract Unix stream socket `@hoa_camera_bridge`
 *   - Peer credentials enforced on accept via SO_PEERCRED (UID 0 or camera_host UID 3028).
 *   - Control messages use fixed little-endian `HoaCamMsgHdr` + payload.
 *   - On `HCAM_CMD_START_STREAM`, `hoa_camera_bridge` allocates a 4-slot memfd
 *     ring buffer and passes its FD to `camera_host` via `SCM_RIGHTS` alongside
 *     `HCAM_EV_STREAM_STARTED`, enabling zero-copy cross-namespace frame handoff.
 *   - Redacted telemetry ONLY: frame statistics contain only numeric dimensions
 *     and luma summary; raw frame pixels are NEVER written to disk or logs.
 */
#ifndef HOA_CAMERA_BRIDGE_PROTO_H
#define HOA_CAMERA_BRIDGE_PROTO_H

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#define HOA_CAM_MAGIC          0x4D414348u /* 'HCAM' little-endian */
#define HOA_CAM_PROTO_VERSION  1u
#define HOA_CAM_SOCK_DEFAULT   "@hoa_camera_bridge"
#define HOA_CAM_UID_ROOT       0u
#define HOA_CAM_UID_HOST       3028u /* HarmonyOS 7 camera_host UID */
#define HOA_CAM_MAX_PAYLOAD    4096u
#define HOA_CAM_MAX_CAMERAS    8u
#define HOA_CAM_RING_SLOTS     4u

enum HoaCamFacing {
    HCAM_FACING_FRONT    = 0,
    HCAM_FACING_BACK     = 1,
    HCAM_FACING_EXTERNAL = 2,
};

enum HoaCamPixelFmt {
    HCAM_FMT_NV21 = 1, /* Y plane (w*h) + interleaved VU plane (w*h/2) */
    HCAM_FMT_JPEG = 2, /* Encoded JPEG blob */
};

enum HoaCamMsgType {
    /* Client -> Bridge commands */
    HCAM_CMD_PING          = 0x0001u,
    HCAM_CMD_LIST_CAMERAS  = 0x0002u,
    HCAM_CMD_OPEN          = 0x0003u,
    HCAM_CMD_START_STREAM  = 0x0004u,
    HCAM_CMD_STOP_STREAM   = 0x0005u,
    HCAM_CMD_CLOSE         = 0x0006u,
    HCAM_CMD_SET_TORCH     = 0x0007u,
    HCAM_CMD_SET_ZOOM      = 0x0008u,
    HCAM_CMD_SET_3A        = 0x0009u,

    /* Bridge -> Client replies / async events */
    HCAM_EV_PONG           = 0x8001u,
    HCAM_EV_ACK            = 0x8002u,
    HCAM_EV_CAMERA_LIST    = 0x8003u,
    HCAM_EV_STREAM_STARTED = 0x8004u, /* Delivered with SCM_RIGHTS memfd FD */
    HCAM_EV_FRAME_READY    = 0x8005u,
    HCAM_EV_ERROR          = 0x8006u,
};

typedef struct __attribute__((packed)) {
    uint32_t magic;
    uint16_t version;
    uint16_t type;
    uint32_t seq;
    uint32_t payload_len;
} HoaCamMsgHdr;

typedef struct __attribute__((packed)) {
    uint32_t hw_ready;
    uint32_t num_cameras;
    int32_t  open_cam_index;
    uint32_t streaming;
    uint64_t frames_delivered;
    int32_t  last_err;
} HoaCamPong;

typedef struct __attribute__((packed)) {
    uint16_t cmd_type;
    uint16_t reserved;
    int32_t  status;
} HoaCamAck;

typedef struct __attribute__((packed)) {
    uint32_t index;         /* 0..N-1 index in list */
    uint32_t facing;        /* HoaCamFacing */
    uint32_t orientation;   /* 0, 90, 180, 270 */
    uint32_t active_w;
    uint32_t active_h;
    uint32_t has_flash;
    uint32_t hal_buf_mgr;   /* 1 if HIDL_DEVICE_3_5 requestStreamBuffers */
    uint32_t focal_x100;    /* Physical lens focal length in mm * 100 (0 if unknown) */
    char     hw_id[32];     /* e.g. "device@1.1/internal/0" */
    char     ohos_id[16];   /* e.g. "lcam001" */
} HoaCamInfo;

typedef struct __attribute__((packed)) {
    uint32_t   count;
    uint32_t   reserved;
    HoaCamInfo cams[HOA_CAM_MAX_CAMERAS];
} HoaCamList;

typedef struct __attribute__((packed)) {
    uint32_t cam_index;
    uint32_t reserved;
} HoaCamOpenReq;

typedef struct __attribute__((packed)) {
    uint32_t width;
    uint32_t height;
    uint32_t format;   /* HoaCamPixelFmt */
    uint32_t fps_hint; /* e.g. 30 */
} HoaCamStartStreamReq;

typedef struct __attribute__((packed)) {
    uint32_t width;
    uint32_t height;
    uint32_t stride;
    uint32_t format;      /* HoaCamPixelFmt */
    uint32_t slot_count;  /* HOA_CAM_RING_SLOTS */
    uint32_t slot_bytes;  /* byte stride between slots in memfd */
    uint64_t total_bytes; /* total memfd mapping size */
} HoaCamStreamStarted;

typedef struct __attribute__((packed)) {
    uint64_t frame_seq;
    uint64_t timestamp_ns;
    uint32_t width;
    uint32_t height;
    uint32_t stride;
    uint32_t format;     /* HoaCamPixelFmt */
    uint32_t slot_index; /* 0..slot_count-1 */
    uint32_t data_bytes; /* valid payload bytes in slot */
    uint32_t mean_y_x100;/* redacted luma mean * 100 */
    uint32_t std_y_x100; /* redacted luma stddev * 100 */
} HoaCamFrameReady;

typedef struct __attribute__((packed)) {
    uint32_t cam_index;
    uint32_t enable;
} HoaCamSetTorchReq;

typedef struct __attribute__((packed)) {
    uint32_t zoom_x100; /* Digital zoom * 100 (100 = 1.00x, 1000 = 10.00x) */
    uint32_t reserved;
} HoaCamSetZoomReq;

enum HoaCam3AFlags {
    HCAM_3A_FLAG_AF_MODE    = 1u << 0,
    HCAM_3A_FLAG_AF_TRIGGER = 1u << 1,
    HCAM_3A_FLAG_AF_REGION  = 1u << 2,
    HCAM_3A_FLAG_AE_REGION  = 1u << 3,
    HCAM_3A_FLAG_AE_COMP    = 1u << 4,
    HCAM_3A_FLAG_FPS_RANGE  = 1u << 5,
    HCAM_3A_FLAG_FLASH_MODE = 1u << 6,
};

enum HoaCamFlashMode {
    HCAM_FLASH_CLOSE       = 0, /* Flash OFF */
    HCAM_FLASH_OPEN        = 1, /* Flash on every still capture */
    HCAM_FLASH_AUTO        = 2, /* Flash on low-light still capture */
    HCAM_FLASH_ALWAYS_OPEN = 3, /* Continuous fill-light / video torch */
};

typedef struct __attribute__((packed)) {
    uint32_t flags;      /* Bitmask of HoaCam3AFlags */
    uint8_t  af_mode;    /* Android CONTROL_AF_MODE (0=OFF,1=AUTO,2=MACRO,3=CONT_VIDEO,4=CONT_PIC) */
    uint8_t  af_trigger; /* Android CONTROL_AF_TRIGGER (0=IDLE,1=START,2=CANCEL) */
    int16_t  ae_comp;    /* Android CONTROL_AE_EXPOSURE_COMPENSATION (clamped [-12, 12]) */
    int32_t  af_x_pm;    /* Normalized [0..1000] active-array X center, or -1 to reset */
    int32_t  af_y_pm;    /* Normalized [0..1000] active-array Y center, or -1 to reset */
    int32_t  ae_x_pm;    /* Normalized [0..1000] active-array X center, or -1 to reset */
    int32_t  ae_y_pm;    /* Normalized [0..1000] active-array Y center, or -1 to reset */
    int32_t  fps_min;    /* Target FPS range min (e.g., 15, 30, 60) */
    int32_t  fps_max;    /* Target FPS range max (e.g., 30, 60) */
    uint8_t  flash_mode; /* HoaCamFlashMode (0=CLOSE,1=OPEN,2=AUTO,3=ALWAYS_OPEN) */
    uint8_t  flash_fire; /* 1 = active capture flash illumination window, 0 = normal */
    uint16_t reserved;
} HoaCamSet3AReq;

typedef struct __attribute__((packed)) {
    int32_t  code;
    uint32_t frame_number;
} HoaCamErrorEv;

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif
#ifndef MSG_CMSG_CLOEXEC
#define MSG_CMSG_CLOEXEC 0
#endif

static inline int hoa_cam_write_all(int fd, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    while (len > 0) {
        ssize_t n = send(fd, p, len, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (n == 0) return -EPIPE;
        p += (size_t)n;
        len -= (size_t)n;
    }
    return 0;
}

static inline int hoa_cam_read_all(int fd, void *buf, size_t len)
{
    uint8_t *p = (uint8_t *)buf;
    while (len > 0) {
        ssize_t n = recv(fd, p, len, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (n == 0) return -ECONNRESET;
        p += (size_t)n;
        len -= (size_t)n;
    }
    return 0;
}

static inline int hoa_cam_send_msg_fd(
    int fd, uint16_t type, uint32_t seq, const void *payload, uint32_t len, int attach_fd)
{
    if (len > HOA_CAM_MAX_PAYLOAD) return -EMSGSIZE;
    HoaCamMsgHdr hdr;
    hdr.magic = HOA_CAM_MAGIC;
    hdr.version = HOA_CAM_PROTO_VERSION;
    hdr.type = type;
    hdr.seq = seq;
    hdr.payload_len = len;

    if (attach_fd < 0) {
        int rc = hoa_cam_write_all(fd, &hdr, sizeof(hdr));
        if (rc != 0) return rc;
        if (len > 0 && payload) {
            rc = hoa_cam_write_all(fd, payload, len);
            if (rc != 0) return rc;
        }
        return 0;
    }

    /* Send header (plus optional payload) with SCM_RIGHTS control message on first byte. */
    struct iovec iov[2];
    iov[0].iov_base = &hdr;
    iov[0].iov_len = sizeof(hdr);
    size_t iovcnt = 1;
    if (len > 0 && payload) {
        iov[1].iov_base = (void *)(uintptr_t)payload;
        iov[1].iov_len = len;
        iovcnt = 2;
    }

    union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } ctrl;
    memset(&ctrl, 0, sizeof(ctrl));

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = iov;
    msg.msg_iovlen = iovcnt;
    msg.msg_control = ctrl.buf;
    msg.msg_controllen = sizeof(ctrl.buf);

    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cmsg), &attach_fd, sizeof(int));

    size_t total = sizeof(hdr) + (size_t)len;
    ssize_t sent = -1;
    do {
        sent = sendmsg(fd, &msg, MSG_NOSIGNAL);
    } while (sent < 0 && errno == EINTR);
    if (sent < 0) return -errno;
    if (sent == 0) return -EPIPE;
    if ((size_t)sent < total) {
        /* Finish remaining bytes if short write occurred. */
        size_t done = (size_t)sent;
        if (done < sizeof(hdr)) {
            int rc = hoa_cam_write_all(fd, ((const uint8_t *)&hdr) + done, sizeof(hdr) - done);
            if (rc != 0) return rc;
            if (len > 0 && payload) return hoa_cam_write_all(fd, payload, len);
        } else if (len > 0 && payload) {
            size_t poff = done - sizeof(hdr);
            return hoa_cam_write_all(fd, ((const uint8_t *)payload) + poff, (size_t)len - poff);
        }
    }
    return 0;
}

static inline int hoa_cam_send_msg(
    int fd, uint16_t type, uint32_t seq, const void *payload, uint32_t len)
{
    return hoa_cam_send_msg_fd(fd, type, seq, payload, len, -1);
}

static inline int hoa_cam_recv_msg_fd(
    int fd, HoaCamMsgHdr *hdr_out, void *payload_buf, uint32_t buf_cap, int *out_fd)
{
    if (out_fd) *out_fd = -1;

    uint8_t hbuf[sizeof(HoaCamMsgHdr)];
    size_t got = 0;
    int got_fd = -1;

    while (got < sizeof(hbuf)) {
        struct iovec iov;
        iov.iov_base = hbuf + got;
        iov.iov_len = sizeof(hbuf) - got;

        union {
            char buf[CMSG_SPACE(sizeof(int) * 4)];
            struct cmsghdr align;
        } ctrl;
        memset(&ctrl, 0, sizeof(ctrl));

        struct msghdr msg;
        memset(&msg, 0, sizeof(msg));
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = ctrl.buf;
        msg.msg_controllen = sizeof(ctrl.buf);

        ssize_t n = recvmsg(fd, &msg, MSG_CMSG_CLOEXEC);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (got_fd >= 0) close(got_fd);
            return -errno;
        }
        if (n == 0) {
            if (got_fd >= 0) close(got_fd);
            return -ECONNRESET;
        }
        for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm != NULL; cm = CMSG_NXTHDR(&msg, cm)) {
            if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
                size_t nfds = (cm->cmsg_len - CMSG_LEN(0)) / sizeof(int);
                for (size_t i = 0; i < nfds; i++) {
                    int rfd = -1;
                    memcpy(&rfd, CMSG_DATA(cm) + i * sizeof(int), sizeof(int));
                    if (got_fd < 0 && out_fd) {
                        got_fd = rfd;
                    } else if (rfd >= 0) {
                        close(rfd);
                    }
                }
            }
        }
        got += (size_t)n;
    }

    memcpy(hdr_out, hbuf, sizeof(*hdr_out));
    if (hdr_out->magic != HOA_CAM_MAGIC || hdr_out->version != HOA_CAM_PROTO_VERSION) {
        if (got_fd >= 0) close(got_fd);
        return -EPROTO;
    }
    if (hdr_out->payload_len > HOA_CAM_MAX_PAYLOAD || hdr_out->payload_len > buf_cap) {
        if (got_fd >= 0) close(got_fd);
        return -EMSGSIZE;
    }
    if (hdr_out->payload_len > 0) {
        int rc = hoa_cam_read_all(fd, payload_buf, hdr_out->payload_len);
        if (rc != 0) {
            if (got_fd >= 0) close(got_fd);
            return rc;
        }
    }
    if (out_fd) *out_fd = got_fd;
    return 0;
}

static inline int hoa_cam_recv_msg(
    int fd, HoaCamMsgHdr *hdr_out, void *payload_buf, uint32_t buf_cap)
{
    return hoa_cam_recv_msg_fd(fd, hdr_out, payload_buf, buf_cap, NULL);
}

#endif /* HOA_CAMERA_BRIDGE_PROTO_H */
