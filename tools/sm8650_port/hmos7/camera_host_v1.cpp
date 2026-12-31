/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Pure Apache-2.0 OpenHarmony Camera V1.0 HDI Service + UHDF Driver
 * (`libcamera_host_service_1.0.z.so`) for HarmonyOS 7.0.0.111 (API 26) on SM8650.
 *
 * Runs inside `camera_host` (uid=3028, u:r:camera_host:s0), publishes HDF service
 * `"camera_service"`, and bridges HarmonyOS 7 `camera_service` (SA 3008) to
 * Halium's `hoa_camera_bridge` (Qualcomm SM8650 `ICameraProvider/vendor_qti/0`)
 * over Linux abstract Unix socket `@hoa_camera_bridge` with zero-copy `SCM_RIGHTS`
 * `memfd` ring buffers delivered straight into HarmonyOS `IBufferProducer`
 * `SurfaceBuffer` DMA-BUFs.
 *
 * Zero Huawei Cross-DSO CFI, zero Kirin CameraDaemon dependency, zero raw pixel dumps.
 */
#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <poll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <hdf_base.h>
#include <hdf_device_desc.h>
#include <hdf_log.h>
#undef LOG_DOMAIN
#define LOG_DOMAIN 0xD002B01
#include <hdf_sbuf_ipc.h>
#include <object_collector.h>

#include "camera_device_ability_items.h"
#include "camera_metadata_info.h"
#include "metadata_utils.h"
#include "ohos_surface_compat.h"
#include "camera_bridge_proto.h"
#include "hoa_jpeg_enc.h"

#include "v1_0/camera_host_stub.h"
#include "v1_0/icamera_device.h"
#include "v1_0/icamera_device_callback.h"
#include "v1_0/icamera_host.h"
#include "v1_0/icamera_host_callback.h"
#include "v1_0/ioffline_stream_operator.h"
#include "v1_0/istream_operator.h"
#include "v1_0/istream_operator_callback.h"
#include "v1_0/types.h"
#include "v1_1/icamera_device.h"
#include "v1_1/icamera_host.h"
#include "v1_1/istream_operator.h"
#include "v1_1/types.h"
#include "v1_2/camera_host_stub.h"
#include "v1_2/icamera_device.h"
#include "v1_2/icamera_host.h"
#include "v1_2/icamera_host_callback.h"
#include "v1_2/istream_operator.h"
#include "v1_2/istream_operator_callback.h"
#include "v1_2/types.h"

#define HDF_LOG_TAG hoa_camera_host

using namespace OHOS;
using namespace OHOS::HDI::Camera::V1_0;
namespace CamV11 = OHOS::HDI::Camera::V1_1;
namespace CamV12 = OHOS::HDI::Camera::V1_2;

namespace {

static int ConnectBridgeSock()
{
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;

    struct sockaddr_un sun;
    std::memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    const char *name = &HOA_CAM_SOCK_DEFAULT[1]; /* skip '@' */
    size_t n = std::strlen(name);
    sun.sun_path[0] = '\0';
    std::memcpy(sun.sun_path + 1, name, n);
    socklen_t slen = static_cast<socklen_t>(offsetof(struct sockaddr_un, sun_path) + 1 + n);

    struct timeval tv;
    tv.tv_sec = 4;
    tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    if (connect(fd, reinterpret_cast<struct sockaddr *>(&sun), slen) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void WaitFenceAndClose(int32_t fence)
{
    if (fence < 0) return;
    struct pollfd pfd;
    pfd.fd = fence;
    pfd.events = POLLIN;
    pfd.revents = 0;
    int rc;
    do {
        rc = poll(&pfd, 1, 500);
    } while (rc < 0 && errno == EINTR);
    close(fence);
}

static inline uint8_t ClampU8(int v)
{
    return static_cast<uint8_t>(v < 0 ? 0 : (v > 255 ? 255 : v));
}

/* Detect Qualcomm SM8650 QTI Gralloc 4 aligned Y-plane scanlines from BufferHandle->reserve[]
 * (`qtigralloc::private_handle_t`: magic=='gmsm', flags, width, height, unaligned_w, unaligned_h).
 * Prevents NV21/NV12 UV-plane offset mismatch (green translucent edge stripe on 1080p!). */
static uint32_t DetectQtiAlignedScanlines(
    const HoaBufferHandle *bh, int32_t bw, int32_t bh_h,
    int32_t stride, uint32_t bsize, bool *fromPrivOut)
{
    if (fromPrivOut) *fromPrivOut = false;
    uint32_t minAh = static_cast<uint32_t>((bh_h + 1) & ~1);
    if (stride <= 0 || bh_h <= 0) return minAh;

    if (bh != nullptr && bh->reserveInts >= 6u && bh->reserveInts <= 256u && bh->reserveFds <= 16u) {
        const int32_t *ints = &bh->reserve[bh->reserveFds];
        for (uint32_t i = 0; i + 6u <= bh->reserveInts; i++) {
            uint32_t m = static_cast<uint32_t>(ints[i]);
            if (m == 0x6d736d67u || m == 0x676d736du) {
                int32_t aw = ints[i + 2];
                int32_t ah = ints[i + 3];
                int32_t uw = ints[i + 4];
                int32_t uh = ints[i + 5];
                if (uw == bw && uh == bh_h && ah >= bh_h && ah <= bh_h + 256 && aw >= bw) {
                    size_t need = static_cast<size_t>(stride) * static_cast<size_t>(ah) +
                                  static_cast<size_t>(stride) * static_cast<size_t>(bh_h / 2);
                    if (bsize == 0 || need <= bsize) {
                        if (fromPrivOut) *fromPrivOut = true;
                        return static_cast<uint32_t>(ah);
                    }
                }
            }
        }
    }

    /* Fallback: if Gralloc allocated >= 32-row aligned NV21/NV12 size for non-32-aligned height (e.g. 1080 -> 1088) */
    if ((bh_h % 32) != 0 && bsize > 0) {
        uint32_t ah32 = static_cast<uint32_t>((bh_h + 31) & ~31);
        size_t need32 = static_cast<size_t>(stride) * static_cast<size_t>(ah32) * 3u / 2u;
        if (bsize >= need32) {
            return ah32;
        }
    }
    return minAh;
}

static inline void ComputeZoomCrop(
    uint32_t src_w, uint32_t src_h, float digitalZoom,
    uint32_t &crop_x, uint32_t &crop_y, uint32_t &crop_w, uint32_t &crop_h)
{
    if (digitalZoom <= 1.01f) {
        crop_x = 0; crop_y = 0; crop_w = src_w; crop_h = src_h;
        return;
    }
    if (digitalZoom > 10.0f) digitalZoom = 10.0f;
    crop_w = static_cast<uint32_t>(static_cast<float>(src_w) / digitalZoom) & ~1u;
    crop_h = static_cast<uint32_t>(static_cast<float>(src_h) / digitalZoom) & ~1u;
    if (crop_w < 64u) crop_w = 64u;
    if (crop_h < 64u) crop_h = 64u;
    if (crop_w > src_w) crop_w = src_w & ~1u;
    if (crop_h > src_h) crop_h = src_h & ~1u;
    crop_x = ((src_w - crop_w) / 2u) & ~1u;
    crop_y = ((src_h - crop_h) / 2u) & ~1u;
}

/* Copy NV21 frame (or Baseline JFIF JPEG when encodeJpeg=true) into HarmonyOS SurfaceBuffer.
 * Uses QTI Gralloc 4 exact aligned scanlines, zero-division LUT scaling + stack row buffering
 * for fast 30fps DMA-BUF writes, and supports smooth digital zoom center-crop, upright
 * 90/180/270-deg sensor rotation, and horizontal selfie mirroring. */
static bool WriteFrameToSurfaceBuffer(
    SurfaceBufferImpl *sb, const uint8_t *src_nv21, uint32_t src_w, uint32_t src_h,
    uint32_t src_bytes, int32_t dst_fmt, bool encodeJpeg, int jpegQuality,
    int jpegOrientation, float digitalZoom,
    int32_t req_w, int32_t req_h, uint32_t *writtenBytesOut, bool *loggedLayoutFlag = nullptr,
    int pixelRotateDeg = 0, bool mirrorHorizontal = false)
{
    if (writtenBytesOut) *writtenBytesOut = 0;
    if (!sb || !src_nv21 || src_w == 0 || src_h == 0) return false;

    void *vaddr = sb->GetVirAddr();
    if (!vaddr) {
        if (sb->Map() != 0) {
            HDF_LOGE("SurfaceBufferImpl::Map failed");
            return false;
        }
        vaddr = sb->GetVirAddr();
    }
    if (!vaddr) return false;

    int32_t bw = sb->GetWidth();
    int32_t bh = sb->GetHeight();
    int32_t stride = sb->GetStride();
    uint32_t bsize = sb->GetSize();
    int32_t fmt = sb->GetFormat();
    if (fmt <= 0) fmt = dst_fmt;
    if (bw <= 0) bw = (req_w > 0) ? req_w : static_cast<int32_t>(src_w);
    if (bh <= 0) bh = (req_h > 0) ? req_h : static_cast<int32_t>(src_h);
    if (stride <= 0) stride = (fmt == HOA_PIXEL_FMT_RGBA_8888) ? (bw * 4) : bw;

    uint32_t dst_w = static_cast<uint32_t>((req_w > 0 && encodeJpeg) ? req_w : bw);
    uint32_t dst_h = static_cast<uint32_t>((req_h > 0 && encodeJpeg) ? req_h : bh);
    if (src_bytes < static_cast<size_t>(src_w) * src_h * 3u / 2u) return false;

    uint32_t crop_x = 0, crop_y = 0, crop_w = src_w, crop_h = src_h;
    ComputeZoomCrop(src_w, src_h, digitalZoom, crop_x, crop_y, crop_w, crop_h);

    uint8_t *dst = static_cast<uint8_t *>(vaddr);
    if (encodeJpeg) {
        size_t cap = bsize > 0 ? static_cast<size_t>(bsize)
                               : static_cast<size_t>(dst_w) * dst_h * 3u / 2u;
        const uint8_t *jpeg_src = src_nv21;
        uint32_t j_sw = src_w, j_sh = src_h;
        uint32_t j_cx = crop_x, j_cy = crop_y, j_cw = crop_w, j_ch = crop_h;
        std::vector<uint8_t> mirBuf;
        if (mirrorHorizontal && crop_w >= 2u && crop_h >= 2u) {
            /* Mirror along the axis that becomes horizontal AFTER EXIF orientation (90/270 -> flipY, 0/180 -> flipX). */
            int jdeg = ((jpegOrientation % 360) + 360) % 360;
            bool flipSensorY = (jdeg == 90 || jdeg == 270);
            uint32_t mw = crop_w & ~1u;
            uint32_t mh = crop_h & ~1u;
            mirBuf.resize(static_cast<size_t>(mw) * mh * 3u / 2u);
            const uint8_t *sy_plane = src_nv21;
            const uint8_t *svu_plane = src_nv21 + static_cast<size_t>(src_w) * src_h;
            uint8_t *dy_plane = mirBuf.data();
            uint8_t *dvu_plane = dy_plane + static_cast<size_t>(mw) * mh;
            for (uint32_t y = 0; y < mh; y++) {
                uint32_t sy = crop_y + (flipSensorY ? (mh - 1u - y) : y);
                const uint8_t *srow = sy_plane + static_cast<size_t>(sy) * src_w + crop_x;
                uint8_t *drow = dy_plane + static_cast<size_t>(y) * mw;
                if (!flipSensorY) {
                    for (uint32_t x = 0; x < mw; x++) drow[x] = srow[mw - 1u - x];
                } else {
                    std::memcpy(drow, srow, mw);
                }
            }
            uint32_t muv_h = mh / 2u;
            uint32_t muv_w = mw / 2u;
            for (uint32_t r = 0; r < muv_h; r++) {
                uint32_t sr = (crop_y / 2u) + (flipSensorY ? (muv_h - 1u - r) : r);
                const uint8_t *srow = svu_plane + static_cast<size_t>(sr) * src_w + crop_x;
                uint8_t *drow = dvu_plane + static_cast<size_t>(r) * mw;
                if (!flipSensorY) {
                    for (uint32_t cx = 0; cx < muv_w; cx++) {
                        uint32_t scx = muv_w - 1u - cx;
                        drow[2u * cx]     = srow[2u * scx];
                        drow[2u * cx + 1] = srow[2u * scx + 1u];
                    }
                } else {
                    std::memcpy(drow, srow, mw);
                }
            }
            jpeg_src = mirBuf.data();
            j_sw = mw; j_sh = mh;
            j_cx = 0;  j_cy = 0; j_cw = mw; j_ch = mh;
        }
        size_t jlen = hoa_encode_nv21_to_jpeg_ex(jpeg_src, j_sw, j_sh,
                                                 j_cx, j_cy, j_cw, j_ch,
                                                 dst_w, dst_h, jpegQuality, jpegOrientation,
                                                 dst, cap);
        if (jlen == 0) {
            HDF_LOGE("hoa_encode_nv21_to_jpeg_ex failed %{public}ux%{public}u cap=%{public}zu",
                     dst_w, dst_h, cap);
            return false;
        }
        if (writtenBytesOut) *writtenBytesOut = static_cast<uint32_t>(jlen);
        sb->FlushCache();
        return true;
    }

    const uint8_t *src_y = src_nv21;
    const uint8_t *src_vu = src_nv21 + static_cast<size_t>(src_w) * src_h;
    bool same_size = (!mirrorHorizontal &&
                      crop_x == 0 && crop_y == 0 && crop_w == src_w && crop_h == src_h &&
                      dst_w == src_w && dst_h == src_h);
    uint32_t written = 0;

    if (fmt == HOA_PIXEL_FMT_RGBA_8888) {
        if (bsize > 0 && static_cast<size_t>(stride) * dst_h > bsize) return false;
        written = static_cast<uint32_t>(static_cast<size_t>(stride) * dst_h);
        for (uint32_t y = 0; y < dst_h; y++) {
            uint32_t sy = crop_y + (same_size ? y : (y * crop_h / dst_h));
            uint8_t *drow = dst + static_cast<size_t>(y) * static_cast<size_t>(stride);
            const uint8_t *yrow = src_y + static_cast<size_t>(sy) * src_w;
            const uint8_t *vurow = src_vu + static_cast<size_t>(sy / 2u) * src_w;
            for (uint32_t x = 0; x < dst_w; x++) {
                uint32_t mx = mirrorHorizontal ? (dst_w - 1u - x) : x;
                uint32_t sx = crop_x + (same_size ? mx : (mx * crop_w / dst_w));
                int Y = static_cast<int>(yrow[sx]);
                int V = static_cast<int>(vurow[(sx & ~1u)]) - 128;
                int U = static_cast<int>(vurow[(sx & ~1u) + 1u]) - 128;
                int C = Y - 16;
                int R = (298 * C + 409 * V + 128) >> 8;
                int G = (298 * C - 100 * U - 208 * V + 128) >> 8;
                int B = (298 * C + 516 * U + 128) >> 8;
                drow[4u * x + 0] = ClampU8(R);
                drow[4u * x + 1] = ClampU8(G);
                drow[4u * x + 2] = ClampU8(B);
                drow[4u * x + 3] = 255u;
            }
        }
    } else {
        /* NV21 (25) or NV12 (24) with QTI Gralloc 4 exact aligned scanlines */
        bool fromPriv = false;
        uint32_t ah = DetectQtiAlignedScanlines(sb->GetBufferHandle(), bw, bh, stride, bsize, &fromPriv);
        size_t y_plane_bytes = static_cast<size_t>(stride) * ah;
        size_t uv_rows = dst_h / 2u;
        size_t ah_uv_rows = ah / 2u;
        if (bsize > 0 && y_plane_bytes + static_cast<size_t>(stride) * uv_rows > bsize) {
            ah = (dst_h + 1u) & ~1u;
            ah_uv_rows = ah / 2u;
            y_plane_bytes = static_cast<size_t>(stride) * ah;
            if (y_plane_bytes + static_cast<size_t>(stride) * uv_rows > bsize) {
                return false;
            }
        }
        if (loggedLayoutFlag && !*loggedLayoutFlag) {
            *loggedLayoutFlag = true;
            HDF_LOGW("WriteFrame layout %{public}ux%{public}u stride=%{public}d bsize=%{public}u fmt=%{public}d scanlines=%{public}u priv=%{public}d",
                     dst_w, dst_h, stride, bsize, fmt, ah, fromPriv ? 1 : 0);
        }
        written = static_cast<uint32_t>(y_plane_bytes + static_cast<size_t>(stride) * uv_rows);
        bool swap_uv = (fmt == HOA_PIXEL_FMT_YCBCR_420_SP);
        int rot = ((pixelRotateDeg % 360) + 360) % 360;
        if (rot != 90 && rot != 180 && rot != 270) rot = 0;
        uint8_t rowBuf[4096];

        if (rot != 0) {
            /* ISP-equivalent in-buffer NV21/NV12 rotation (90/180/270 deg CW) into the
             * DMA-BUF SurfaceBuffer so MediaLibrary keeps a pure DMA PixelMap (passing
             * VpeUtils::CopySurfaceBufferInfo + DoCreateLcdAndThumbnail with upright portrait!). */
            uint32_t crop_uv_x = crop_x / 2u;
            uint32_t crop_uv_y = crop_y / 2u;
            uint32_t crop_uv_w = crop_w / 2u;
            uint32_t crop_uv_h = crop_h / 2u;
            uint32_t src_uv_w = src_w / 2u;
            uint32_t src_uv_h = src_h / 2u;
            uint32_t dst_uv_w = dst_w / 2u;
            uint8_t *dst_uv = dst + y_plane_bytes;

            if (rot == 90 || rot == 270) {
                bool revX = (rot == 90);
                if (mirrorHorizontal) revX = !revX;
                std::vector<uint32_t> syOff(dst_w);
                for (uint32_t dx = 0; dx < dst_w; dx++) {
                    uint32_t idx = revX ? (dst_w - 1u - dx) : dx;
                    uint32_t sy = crop_y + static_cast<uint32_t>(static_cast<uint64_t>(idx) * crop_h / dst_w);
                    if (sy >= src_h) sy = src_h - 1u;
                    syOff[dx] = sy * src_w;
                }
                for (uint32_t dy = 0; dy < dst_h; dy++) {
                    uint32_t idy = (rot == 90) ? dy : (dst_h - 1u - dy);
                    uint32_t sx = crop_x + static_cast<uint32_t>(static_cast<uint64_t>(idy) * crop_w / dst_h);
                    if (sx >= src_w) sx = src_w - 1u;
                    const uint8_t *colBase = src_y + sx;
                    uint8_t *drow = dst + static_cast<size_t>(dy) * static_cast<size_t>(stride);
                    if (dst_w <= sizeof(rowBuf)) {
                        for (uint32_t dx = 0; dx < dst_w; dx++) rowBuf[dx] = colBase[syOff[dx]];
                        std::memcpy(drow, rowBuf, dst_w);
                    } else {
                        for (uint32_t dx = 0; dx < dst_w; dx++) drow[dx] = colBase[syOff[dx]];
                    }
                }
                std::vector<uint32_t> syUvOff(dst_uv_w);
                for (uint32_t cx = 0; cx < dst_uv_w; cx++) {
                    uint32_t idx = revX ? (dst_uv_w - 1u - cx) : cx;
                    uint32_t sy = crop_uv_y + static_cast<uint32_t>(static_cast<uint64_t>(idx) * crop_uv_h / dst_uv_w);
                    if (sy >= src_uv_h) sy = src_uv_h - 1u;
                    syUvOff[cx] = sy * src_w;
                }
                for (uint32_t r = 0; r < uv_rows; r++) {
                    uint32_t ir = (rot == 90) ? r : (static_cast<uint32_t>(uv_rows) - 1u - r);
                    uint32_t sx = crop_uv_x + static_cast<uint32_t>(static_cast<uint64_t>(ir) * crop_uv_w / uv_rows);
                    if (sx >= src_uv_w) sx = src_uv_w - 1u;
                    const uint8_t *colBase = src_vu + static_cast<size_t>(sx) * 2u;
                    uint8_t *drow = dst_uv + static_cast<size_t>(r) * static_cast<size_t>(stride);
                    if (dst_uv_w * 2u <= sizeof(rowBuf)) {
                        if (!swap_uv) {
                            for (uint32_t cx = 0; cx < dst_uv_w; cx++) {
                                const uint8_t *p = colBase + syUvOff[cx];
                                rowBuf[2u * cx]     = p[0];
                                rowBuf[2u * cx + 1] = p[1];
                            }
                        } else {
                            for (uint32_t cx = 0; cx < dst_uv_w; cx++) {
                                const uint8_t *p = colBase + syUvOff[cx];
                                rowBuf[2u * cx]     = p[1];
                                rowBuf[2u * cx + 1] = p[0];
                            }
                        }
                        std::memcpy(drow, rowBuf, dst_uv_w * 2u);
                    } else {
                        for (uint32_t cx = 0; cx < dst_uv_w; cx++) {
                            const uint8_t *p = colBase + syUvOff[cx];
                            drow[2u * cx]     = swap_uv ? p[1] : p[0];
                            drow[2u * cx + 1] = swap_uv ? p[0] : p[1];
                        }
                    }
                }
            } else {
                /* rot == 180 */
                bool revX = !mirrorHorizontal;
                std::vector<uint32_t> sxMap(dst_w);
                for (uint32_t dx = 0; dx < dst_w; dx++) {
                    uint32_t idx = revX ? (dst_w - 1u - dx) : dx;
                    uint32_t sx = crop_x + static_cast<uint32_t>(static_cast<uint64_t>(idx) * crop_w / dst_w);
                    if (sx >= src_w) sx = src_w - 1u;
                    sxMap[dx] = sx;
                }
                for (uint32_t dy = 0; dy < dst_h; dy++) {
                    uint32_t sy = crop_y + static_cast<uint32_t>(static_cast<uint64_t>(dst_h - 1u - dy) * crop_h / dst_h);
                    if (sy >= src_h) sy = src_h - 1u;
                    const uint8_t *srow = src_y + static_cast<size_t>(sy) * src_w;
                    uint8_t *drow = dst + static_cast<size_t>(dy) * static_cast<size_t>(stride);
                    if (dst_w <= sizeof(rowBuf)) {
                        for (uint32_t dx = 0; dx < dst_w; dx++) rowBuf[dx] = srow[sxMap[dx]];
                        std::memcpy(drow, rowBuf, dst_w);
                    } else {
                        for (uint32_t dx = 0; dx < dst_w; dx++) drow[dx] = srow[sxMap[dx]];
                    }
                }
                std::vector<uint32_t> sxUvMap(dst_uv_w);
                for (uint32_t cx = 0; cx < dst_uv_w; cx++) {
                    uint32_t idx = revX ? (dst_uv_w - 1u - cx) : cx;
                    uint32_t sx = crop_uv_x + static_cast<uint32_t>(static_cast<uint64_t>(idx) * crop_uv_w / dst_uv_w);
                    if (sx >= src_uv_w) sx = src_uv_w - 1u;
                    sxUvMap[cx] = sx * 2u;
                }
                for (uint32_t r = 0; r < uv_rows; r++) {
                    uint32_t sr = crop_uv_y + static_cast<uint32_t>(static_cast<uint64_t>(uv_rows - 1u - r) * crop_uv_h / uv_rows);
                    if (sr >= src_uv_h) sr = src_uv_h - 1u;
                    const uint8_t *srow = src_vu + static_cast<size_t>(sr) * src_w;
                    uint8_t *drow = dst_uv + static_cast<size_t>(r) * static_cast<size_t>(stride);
                    if (dst_uv_w * 2u <= sizeof(rowBuf)) {
                        for (uint32_t cx = 0; cx < dst_uv_w; cx++) {
                            uint32_t sx = sxUvMap[cx];
                            rowBuf[2u * cx]     = swap_uv ? srow[sx + 1u] : srow[sx];
                            rowBuf[2u * cx + 1] = swap_uv ? srow[sx]      : srow[sx + 1u];
                        }
                        std::memcpy(drow, rowBuf, dst_uv_w * 2u);
                    } else {
                        for (uint32_t cx = 0; cx < dst_uv_w; cx++) {
                            uint32_t sx = sxUvMap[cx];
                            drow[2u * cx]     = swap_uv ? srow[sx + 1u] : srow[sx];
                            drow[2u * cx + 1] = swap_uv ? srow[sx]      : srow[sx + 1u];
                        }
                    }
                }
            }
        } else if (same_size) {
            for (uint32_t y = 0; y < dst_h; y++) {
                std::memcpy(dst + static_cast<size_t>(y) * static_cast<size_t>(stride),
                            src_y + static_cast<size_t>(y) * src_w, dst_w);
            }
            uint8_t *dst_uv = dst + y_plane_bytes;
            uint32_t cw = dst_w & ~1u;
            for (uint32_t r = 0; r < uv_rows; r++) {
                uint8_t *d = dst_uv + static_cast<size_t>(r) * static_cast<size_t>(stride);
                const uint8_t *s = src_vu + static_cast<size_t>(r) * src_w;
                if (!swap_uv) {
                    std::memcpy(d, s, cw);
                } else if (cw <= sizeof(rowBuf)) {
                    size_t x = 0;
                    for (; x + 8u <= cw; x += 8u) {
                        uint64_t v;
                        std::memcpy(&v, s + x, 8);
                        uint64_t sw = ((v & 0x00FF00FF00FF00FFULL) << 8) |
                                      ((v >> 8) & 0x00FF00FF00FF00FFULL);
                        std::memcpy(rowBuf + x, &sw, 8);
                    }
                    for (; x + 1u < cw; x += 2u) {
                        rowBuf[x] = s[x + 1u];
                        rowBuf[x + 1u] = s[x];
                    }
                    std::memcpy(d, rowBuf, cw);
                } else {
                    for (uint32_t x = 0; x + 1u < cw; x += 2u) {
                        d[x] = s[x + 1u];
                        d[x + 1u] = s[x];
                    }
                }
            }
        } else {
            /* Zero-division LUT scaling + L1 stack row buffer -> burst memcpy into DMA-BUF */
            uint16_t xmap[4096];
            uint16_t uvmap[2048];
            uint32_t maxW = (dst_w <= 4096u) ? dst_w : 4096u;
            for (uint32_t x = 0; x < maxW; x++) {
                uint32_t ix = mirrorHorizontal ? (dst_w - 1u - x) : x;
                uint32_t sx = crop_x + static_cast<uint32_t>(static_cast<uint64_t>(ix) * crop_w / dst_w);
                if (sx >= src_w) sx = src_w - 1u;
                xmap[x] = static_cast<uint16_t>(sx);
            }
            uint32_t crop_uv_x = crop_x / 2u;
            uint32_t crop_uv_y = crop_y / 2u;
            uint32_t crop_uv_w = crop_w / 2u;
            uint32_t crop_uv_h = crop_h / 2u;
            uint32_t src_uv_w = src_w / 2u;
            uint32_t src_uv_h = src_h / 2u;
            uint32_t dst_uv_w = dst_w / 2u;
            uint32_t maxUvW = (dst_uv_w <= 2048u) ? dst_uv_w : 2048u;
            for (uint32_t x = 0; x < maxUvW; x++) {
                uint32_t ix = mirrorHorizontal ? (dst_uv_w - 1u - x) : x;
                uint32_t sx = crop_uv_x + static_cast<uint32_t>(static_cast<uint64_t>(ix) * crop_uv_w / dst_uv_w);
                if (sx >= src_uv_w) sx = src_uv_w - 1u;
                uvmap[x] = static_cast<uint16_t>(sx * 2u);
            }

            for (uint32_t y = 0; y < dst_h; y++) {
                uint32_t sy = crop_y + static_cast<uint32_t>(static_cast<uint64_t>(y) * crop_h / dst_h);
                if (sy >= src_h) sy = src_h - 1u;
                uint8_t *drow = dst + static_cast<size_t>(y) * static_cast<size_t>(stride);
                const uint8_t *srow = src_y + static_cast<size_t>(sy) * src_w;
                if (dst_w <= sizeof(rowBuf)) {
                    for (uint32_t x = 0; x < dst_w; x++) rowBuf[x] = srow[xmap[x]];
                    std::memcpy(drow, rowBuf, dst_w);
                } else {
                    for (uint32_t x = 0; x < dst_w; x++) {
                        uint32_t ix = mirrorHorizontal ? (dst_w - 1u - x) : x;
                        drow[x] = srow[crop_x + static_cast<uint32_t>(static_cast<uint64_t>(ix) * crop_w / dst_w)];
                    }
                }
            }
            uint8_t *dst_uv = dst + y_plane_bytes;
            for (uint32_t r = 0; r < uv_rows; r++) {
                uint32_t sr = crop_uv_y + static_cast<uint32_t>(static_cast<uint64_t>(r) * crop_uv_h / uv_rows);
                if (sr >= src_uv_h) sr = src_uv_h - 1u;
                uint8_t *d = dst_uv + static_cast<size_t>(r) * static_cast<size_t>(stride);
                const uint8_t *s = src_vu + static_cast<size_t>(sr) * src_w;
                if (dst_uv_w * 2u <= sizeof(rowBuf)) {
                    if (!swap_uv) {
                        for (uint32_t x = 0; x < dst_uv_w; x++) {
                            uint32_t sx = uvmap[x];
                            rowBuf[2u * x]     = s[sx];
                            rowBuf[2u * x + 1] = s[sx + 1u];
                        }
                    } else {
                        for (uint32_t x = 0; x < dst_uv_w; x++) {
                            uint32_t sx = uvmap[x];
                            rowBuf[2u * x]     = s[sx + 1u];
                            rowBuf[2u * x + 1] = s[sx];
                        }
                    }
                    std::memcpy(d, rowBuf, dst_uv_w * 2u);
                } else {
                    for (uint32_t x = 0; x < dst_uv_w; x++) {
                        uint32_t ix = mirrorHorizontal ? (dst_uv_w - 1u - x) : x;
                        uint32_t sx = (crop_uv_x + static_cast<uint32_t>(static_cast<uint64_t>(ix) * crop_uv_w / dst_uv_w)) * 2u;
                        if (!swap_uv) {
                            d[2u * x]     = s[sx];
                            d[2u * x + 1] = s[sx + 1u];
                        } else {
                            d[2u * x]     = s[sx + 1u];
                            d[2u * x + 1] = s[sx];
                        }
                    }
                }
            }
        }

        /* Fill any aligned Y/UV padding rows with neutral chroma (0x80) so edge filtering
         * NEVER samples U=0, V=0 bright green! */
        for (uint32_t y = dst_h; y < ah; y++) {
            std::memset(dst + static_cast<size_t>(y) * static_cast<size_t>(stride), 0, dst_w);
        }
        uint8_t *dst_uv = dst + y_plane_bytes;
        for (uint32_t r = uv_rows; r < ah_uv_rows; r++) {
            size_t off = y_plane_bytes + static_cast<size_t>(r) * static_cast<size_t>(stride);
            if (bsize == 0 || off + dst_w <= bsize) {
                std::memset(dst_uv + static_cast<size_t>(r) * static_cast<size_t>(stride), 0x80, dst_w);
            }
        }
    }

    if (writtenBytesOut) *writtenBytesOut = written;
    sb->FlushCache();
    return true;
}

static void BuildCameraAbilityMetadata(const HoaCamInfo &ci, std::vector<uint8_t> &outVec)
{
    auto meta = std::make_shared<OHOS::Camera::CameraMetadata>(160, 131072);
    if (!meta || !meta->isValid()) return;

    uint8_t pos = (ci.facing == HCAM_FACING_FRONT) ? OHOS_CAMERA_POSITION_FRONT :
                  (ci.facing == HCAM_FACING_BACK ? OHOS_CAMERA_POSITION_BACK : OHOS_CAMERA_POSITION_OTHER);
    meta->addEntry(OHOS_ABILITY_CAMERA_POSITION, &pos, 1);

    /* HMOS 7 libcamera_framework.z.so CameraDevice::metaToFwCameraType_ (0xdacb8):
     *   0 (OHOS_CAMERA_TYPE_WIDE_ANGLE) -> CAMERA_TYPE_WIDE_ANGLE (1)
     *   1 (OHOS_CAMERA_TYPE_ULTRA_WIDE) -> CAMERA_TYPE_ULTRA_WIDE (2)
     *   2 (OHOS_CAMERA_TYPE_TELTPHOTO)  -> CAMERA_TYPE_TELEPHOTO (3)
     *   4 (OHOS_CAMERA_TYPE_LOGICAL)    -> -1 (UNSUPPORTED!)
     *   5 (OHOS_CAMERA_TYPE_UNSPECIFIED)-> CAMERA_TYPE_DEFAULT (0)
     * Huawei Camera's CameraDeviceManager.getCameraWithPosition(BACK) strictly requires
     * cameraType == CAMERA_TYPE_DEFAULT (0) on phone devices, so main back (lcam001) and
     * front (lcam002) MUST report OHOS_CAMERA_TYPE_UNSPECIFIED (5). */
    uint8_t ctype = OHOS_CAMERA_TYPE_UNSPECIFIED;
    if (ci.index == 2) ctype = OHOS_CAMERA_TYPE_ULTRA_WIDE;
    else if (ci.index == 3) ctype = OHOS_CAMERA_TYPE_TELTPHOTO;
    else if (ci.index == 4) ctype = OHOS_CAMERA_TYPE_WIDE_ANGLE;
    else if (ci.index >= 5) ctype = OHOS_CAMERA_TYPE_SUPER_TELTPHOTO;
    meta->addEntry(OHOS_ABILITY_CAMERA_TYPE, &ctype, 1);

    uint8_t conn = OHOS_CAMERA_CONNECTION_TYPE_BUILTIN;
    meta->addEntry(OHOS_ABILITY_CAMERA_CONNECTION_TYPE, &conn, 1);

    /* HMOS 7 IsTorchSupported() checks OHOS_ABILITY_FLASH_AVAILABLE (0x5);
     * IsTorchLevelControlSupported() checks OHOS_ABILITY_FLASHLIGHT_ADJUST_SUPPORTED (0x40). */
    uint8_t flashAvail = ci.has_flash ? OHOS_CAMERA_FLASH_TRUE : OHOS_CAMERA_FLASH_FALSE;
    meta->addEntry(OHOS_ABILITY_FLASH_AVAILABLE, &flashAvail, 1);
    meta->addEntry(OHOS_ABILITY_FLASHLIGHT_ADJUST_SUPPORTED, &flashAvail, 1);

    uint8_t prelaunchAvail = 1;
    meta->addEntry(OHOS_ABILITY_PRELAUNCH_AVAILABLE, &prelaunchAvail, 1);

    int32_t ori = static_cast<int32_t>(ci.orientation);
    meta->addEntry(OHOS_SENSOR_ORIENTATION, &ori, 1);

    int32_t activeW = static_cast<int32_t>(ci.active_w > 0 ? ci.active_w : 4096u);
    int32_t activeH = static_cast<int32_t>(ci.active_h > 0 ? ci.active_h : 3072u);
    int32_t activeRect[] = { 0, 0, activeW, activeH };
    meta->addEntry(OHOS_SENSOR_INFO_ACTIVE_ARRAY_SIZE, activeRect, 4);

    int32_t pixelArr[] = { activeW, activeH };
    meta->addEntry(OHOS_SENSOR_INFO_PIXEL_ARRAY_SIZE, pixelArr, 2);

    float physSize[] = { 6.4f, 4.8f };
    meta->addEntry(OHOS_SENSOR_INFO_PHYSICAL_SIZE, physSize, 2);

    /* Equivalent focal lengths (mm) read by CameraDevice::init & Camera.hap CameraDeviceManager */
    int32_t eqFocal = (ci.facing == HCAM_FACING_FRONT) ? 21 :
                      (ci.index == 2 ? 14 : (ci.index >= 3 ? 70 : 23));
    meta->addEntry(OHOS_ABILITY_EQUIVALENT_FOCUS, &eqFocal, 1);
    meta->addEntry(OHOS_ABILITY_LENS_EQUIVALENT_FOCUS, &eqFocal, 1);

    uint8_t modes[] = { 0, 1, 2, 3, 4 }; /* NORMAL, CAPTURE, VIDEO, PORTRAIT, NIGHT */
    meta->addEntry(OHOS_ABILITY_CAMERA_MODES, modes, sizeof(modes));

    int32_t fps[] = { 15, 30, 30, 30, 30, 60 };
    meta->addEntry(OHOS_ABILITY_FPS_RANGES, fps, sizeof(fps) / sizeof(fps[0]));

    if (ci.has_flash) {
        uint8_t flashModes[] = {
            OHOS_CAMERA_FLASH_MODE_CLOSE, OHOS_CAMERA_FLASH_MODE_OPEN,
            OHOS_CAMERA_FLASH_MODE_AUTO, OHOS_CAMERA_FLASH_MODE_ALWAYS_OPEN
        };
        meta->addEntry(OHOS_ABILITY_FLASH_MODES, flashModes, sizeof(flashModes));
    } else {
        uint8_t flashModes[] = { OHOS_CAMERA_FLASH_MODE_CLOSE };
        meta->addEntry(OHOS_ABILITY_FLASH_MODES, flashModes, sizeof(flashModes));
    }

    uint8_t focusModes[] = {
        OHOS_CAMERA_FOCUS_MODE_MANUAL, OHOS_CAMERA_FOCUS_MODE_CONTINUOUS_AUTO,
        OHOS_CAMERA_FOCUS_MODE_AUTO, OHOS_CAMERA_FOCUS_MODE_LOCKED
    };
    meta->addEntry(OHOS_ABILITY_FOCUS_MODES, focusModes, sizeof(focusModes));

    float minFocusDist = (ci.facing == HCAM_FACING_FRONT) ? 0.0f : 10.0f;
    meta->addEntry(OHOS_ABILITY_LENS_INFO_MINIMUM_FOCUS_DISTANCE, &minFocusDist, 1);

    /* HMOS 7 PhotoOutput::IsMirrorSupported() (libcamera_framework.z.so:0x1e6558..0x1e6650)
     * parses OHOS_CONTROL_CAPTURE_MIRROR_SUPPORTED (0x10000018, META_TYPE_BYTE) as stride-2
     * pairs: [sceneMode, mirrorCap] where mirrorCap in {1=MIRROR_CAPTURE, 2=MIRROR_CAPTURE_VIDEO}. */
    uint8_t mirrorCap = (ci.facing == HCAM_FACING_FRONT)
        ? static_cast<uint8_t>(OHOS_CAMERA_MIRROR_CAPTURE_VIDEO)
        : static_cast<uint8_t>(OHOS_CAMERA_MIRROR_NOT_SUPPORT);
    uint8_t mirrorSupported[] = {
        0, mirrorCap,
        1, mirrorCap,
        2, mirrorCap,
        3, mirrorCap,
        4, mirrorCap,
    };
    meta->addEntry(OHOS_CONTROL_CAPTURE_MIRROR_SUPPORTED, mirrorSupported, sizeof(mirrorSupported));

    /* Front selfie LCD fill-light capability (CaptureSession::IsLcdFlashSupported() checks i32[0] == 1). */
    int32_t lcdFlash = (ci.facing == HCAM_FACING_FRONT) ? 1 : 0;
    meta->addEntry(OHOS_ABILITY_LCD_FLASH, &lcdFlash, 1);

    /* Portrait & Beauty baseline ability tags queried by PortraitSession / CaptureSession. */
    uint8_t portraitEffects[] = { OHOS_CAMERA_PORTRAIT_EFFECT_OFF };
    meta->addEntry(OHOS_ABILITY_SCENE_PORTRAIT_EFFECT_TYPES, portraitEffects, sizeof(portraitEffects));
    uint8_t beautyTypes[] = { OHOS_CAMERA_BEAUTY_TYPE_OFF, OHOS_CAMERA_BEAUTY_TYPE_AUTO };
    meta->addEntry(OHOS_ABILITY_SCENE_BEAUTY_TYPES, beautyTypes, sizeof(beautyTypes));
    uint8_t beautyAutoVals[] = { 0 };
    meta->addEntry(OHOS_ABILITY_BEAUTY_AUTO_VALUES, beautyAutoVals, sizeof(beautyAutoVals));

    uint8_t expModes[] = {
        OHOS_CAMERA_EXPOSURE_MODE_MANUAL, OHOS_CAMERA_EXPOSURE_MODE_CONTINUOUS_AUTO,
        OHOS_CAMERA_EXPOSURE_MODE_LOCKED, OHOS_CAMERA_EXPOSURE_MODE_AUTO
    };
    meta->addEntry(OHOS_ABILITY_EXPOSURE_MODES, expModes, sizeof(expModes));

    uint8_t aeModes[] = { 0, 1 };
    meta->addEntry(OHOS_CONTROL_AE_AVAILABLE_MODES, aeModes, sizeof(aeModes));

    uint8_t awbModes[] = { 0, 1 };
    meta->addEntry(OHOS_CONTROL_AWB_AVAILABLE_MODES, awbModes, sizeof(awbModes));

    int32_t aeCompRange[] = { -4, 4 };
    meta->addEntry(OHOS_ABILITY_AE_COMPENSATION_RANGE, aeCompRange, 2);
    meta->addEntry(OHOS_CONTROL_AE_COMPENSATION_RANGE, aeCompRange, 2);

    camera_rational_t aeStep = { 1, 2 };
    meta->addEntry(OHOS_ABILITY_AE_COMPENSATION_STEP, &aeStep, 1);
    meta->addEntry(OHOS_CONTROL_AE_COMPENSATION_STEP, &aeStep, 1);

    float minZoom = (ci.facing == HCAM_FACING_BACK && ci.index == 0) ? 0.49f : 1.0f;
    float maxZoom = (ci.facing == HCAM_FACING_FRONT) ? 4.0f : 10.0f;
    float zoomRange[] = { minZoom, maxZoom };
    meta->addEntry(OHOS_ABILITY_ZOOM_RATIO_RANGE, zoomRange, 2);

    int32_t minZoomX100 = (ci.facing == HCAM_FACING_BACK && ci.index == 0) ? 49 : 100;
    int32_t maxZoomX100 = (ci.facing == HCAM_FACING_FRONT) ? 400 : 1000;
    int32_t zoomCap[] = { minZoomX100, maxZoomX100 };
    meta->addEntry(OHOS_ABILITY_ZOOM_CAP, zoomCap, 2);

    /* HMOS 7 CaptureSession::GetZoomRatioRange() reads tag 0x10050004
     * (OHOS_ABILITY_SCENE_ZOOM_CAP) with stride 3: [mode, minX100, maxX100] (no -1). */
    int32_t sceneZoomCap[] = {
        0, minZoomX100, maxZoomX100,
        1, minZoomX100, maxZoomX100,
        2, minZoomX100, maxZoomX100,
        3, minZoomX100, maxZoomX100,
        4, minZoomX100, maxZoomX100,
    };
    meta->addEntry(OHOS_ABILITY_SCENE_ZOOM_CAP, sceneZoomCap,
                   sizeof(sceneZoomCap) / sizeof(sceneZoomCap[0]));

    uint8_t muteModes[] = { 0 };
    meta->addEntry(OHOS_ABILITY_MUTE_MODES, muteModes, sizeof(muteModes));

    uint8_t stabModes[] = { OHOS_CAMERA_VIDEO_STABILIZATION_OFF };
    meta->addEntry(OHOS_ABILITY_VIDEO_STABILIZATION_MODES, stabModes, sizeof(stabModes));

    uint8_t colorModes[] = { 0 };
    meta->addEntry(OHOS_ABILITY_SUPPORTED_COLOR_MODES, colorModes, sizeof(colorModes));

    /* HMOS 7 CaptureSession::GetSupportedColorSpaces() / CameraAbilityBuilder::GetValidColorSpaces()
     * read tag 0xe (OHOS_ABILITY_AVAILABLE_COLOR_SPACES) and look up each int32 in
     * g_metaColorSpaceMap_ (keys are CM_ColorSpaceType, NOT ColorSpace enum!):
     *   0x00230206 -> DISPLAY_P3 (3),        0x00230201 -> SRGB (4),
     *   0x00210101 -> BT709 (6),
     *   0x00430206 -> DISPLAY_P3_LIMIT (14), 0x00430201 -> SRGB_LIMIT (15),
     *   0x00410101 -> BT709_LIMIT (16).
     * Intentionally omit 10-bit HDR BT2020_HLG (0x00240504 / 0x00440504): the QTI bridge +
     * OMX h.venc pipeline delivers 8-bit SDR NV21 (YUV_420_SP), and advertising BT2020_HLG
     * causes Huawei Camera Video mode to request 10-bit YCRCB_P010/YCBCR_P010 outputs that
     * fail VideoSession::CanAddOutput() -> ValidateOutputProfile().
     * Per mode (terminated by -1, -1):
     *   mode, modeColorSpaces..., -1, streamType0, cs..., -1, streamType1, cs..., -1, streamType2, cs..., -1, -1 */
    std::vector<int32_t> availColorSpaces;
    availColorSpaces.reserve(256);
    const int32_t csList[] = {
        0x00230206, 0x00230201, 0x00210101,
        0x00430206, 0x00430201, 0x00410101,
    };
    for (int32_t modeId = 0; modeId <= 4; modeId++) {
        availColorSpaces.push_back(modeId);
        for (int32_t cs : csList) availColorSpaces.push_back(cs);
        availColorSpaces.push_back(-1);
        for (int32_t st = 0; st <= 2; st++) {
            availColorSpaces.push_back(st);
            for (int32_t cs : csList) availColorSpaces.push_back(cs);
            availColorSpaces.push_back(-1);
        }
        availColorSpaces.push_back(-1); /* total -1, -1 ends mode */
    }
    meta->addEntry(OHOS_ABILITY_AVAILABLE_COLOR_SPACES, availColorSpaces.data(), availColorSpaces.size());

    /* HMOS 7 PhotoOutput::IsQuickThumbnailSupported() checks tag 0x30000003
     * (OHOS_ABILITY_STREAM_QUICK_THUMBNAIL_AVAILABLE, uint8_t == 1). Enabling it lets
     * HStreamCapture attach the EXTENDED_STREAM_INFO_QUICK_THUMBNAIL surface so
     * OnThumbnailAvailable() completes UpdateMediaLibraryPhotoAssetProxy() and saves
     * captured photos into Gallery instead of timing out in CAMERA_QUICK_THUMBNAIL_TIMEOUT. */
    uint8_t quickThumbAvail = OHOS_CAMERA_QUICK_THUMBNAIL_TRUE;
    meta->addEntry(OHOS_ABILITY_STREAM_QUICK_THUMBNAIL_AVAILABLE, &quickThumbAvail, 1);

    /* HMOS 7 CameraManager::GetSupportPhotoFormat() reads tag 0x30000001 (OHOS_STREAM_AVAILABLE_FORMATS):
     * [mode, fmt1, fmt2, ..., -1, ...] */
    int32_t availFormats[] = {
        0, OHOS_CAMERA_FORMAT_JPEG, OHOS_CAMERA_FORMAT_YCRCB_420_SP, OHOS_CAMERA_FORMAT_YCBCR_420_SP, -1,
        1, OHOS_CAMERA_FORMAT_JPEG, OHOS_CAMERA_FORMAT_YCRCB_420_SP, OHOS_CAMERA_FORMAT_YCBCR_420_SP, -1,
        2, OHOS_CAMERA_FORMAT_JPEG, OHOS_CAMERA_FORMAT_YCRCB_420_SP, OHOS_CAMERA_FORMAT_YCBCR_420_SP, -1,
        3, OHOS_CAMERA_FORMAT_JPEG, OHOS_CAMERA_FORMAT_YCRCB_420_SP, OHOS_CAMERA_FORMAT_YCBCR_420_SP, -1,
        4, OHOS_CAMERA_FORMAT_JPEG, OHOS_CAMERA_FORMAT_YCRCB_420_SP, OHOS_CAMERA_FORMAT_YCBCR_420_SP, -1,
    };
    meta->addEntry(OHOS_STREAM_AVAILABLE_FORMATS, availFormats,
                   sizeof(availFormats) / sizeof(availFormats[0]));

    /* HMOS 7 CameraManager::ParseExtendCapability() reads tag 0x30000002:
     * Per mode (terminated by -1, -1, -1):
     *   mode, streamType (0=PREVIEW, 1=VIDEO, 2=STILL_CAPTURE),
     *   [fmt, w, h, fixedFps, minFps, maxFps, -1]*, -1 (total -1,-1 ends stream),
     *   -1 (total -1,-1,-1 ends mode).
     * Cover all ALN-AL00 /sys_prod/etc/camera/CameraProfiles.json & DefaultPhoneCameraProfiles_v2.json
     * preview, video, and photo sizes across both YCRCB_420_SP (1003) and YCBCR_420_SP (1004)
     * and both 30fps and 60fps video frameRateArray entries. */
    std::vector<int32_t> ext;
    ext.reserve(10240);
    auto appendMode = [&](int32_t modeId) {
        ext.push_back(modeId);
        /* StreamType 0 = PREVIEW */
        ext.push_back(0);
        const int32_t prevSizes[][2] = {
            { 3840, 2160 }, { 2512, 1080 }, { 2400, 1080 }, { 2340, 1080 },
            { 2336, 1080 }, { 1920, 1080 }, { 1920, 888 },  { 1440, 1080 },
            { 1280, 960 },  { 1280, 720 },  { 1280, 592 },  { 1088, 1088 },
            { 1080, 1080 }, { 960, 720 },   { 640, 480 },
        };
        const int32_t yuvFmts[] = { OHOS_CAMERA_FORMAT_YCRCB_420_SP, OHOS_CAMERA_FORMAT_YCBCR_420_SP };
        for (int32_t yf : yuvFmts) {
            for (const auto &sz : prevSizes) {
                ext.push_back(yf);
                ext.push_back(sz[0]);
                ext.push_back(sz[1]);
                ext.push_back(0);
                ext.push_back(15);
                ext.push_back(30);
                ext.push_back(-1);
            }
        }
        ext.push_back(-1); /* end PREVIEW stream (-1, -1) */

        /* StreamType 1 = VIDEO */
        ext.push_back(1);
        const int32_t vidSizes[][2] = {
            { 3840, 2160 }, { 2512, 1080 }, { 2416, 1080 }, { 2408, 1080 },
            { 2400, 1080 }, { 2340, 1080 }, { 2336, 1080 }, { 1920, 1080 },
            { 1440, 1080 }, { 1280, 960 },  { 1280, 720 },  { 1088, 1088 },
            { 1080, 1080 }, { 640, 480 },
        };
        const int32_t vidFps[][3] = {
            { 30, 30, 30 },
            { 30, 15, 30 },
            { 60, 60, 60 },
            { 60, 30, 60 },
        };
        for (int32_t yf : yuvFmts) {
            for (const auto &sz : vidSizes) {
                for (const auto &fr : vidFps) {
                    ext.push_back(yf);
                    ext.push_back(sz[0]);
                    ext.push_back(sz[1]);
                    ext.push_back(fr[0]);
                    ext.push_back(fr[1]);
                    ext.push_back(fr[2]);
                    ext.push_back(-1);
                }
            }
        }
        ext.push_back(-1); /* end VIDEO stream (-1, -1) */

        /* StreamType 2 = STILL_CAPTURE */
        ext.push_back(2);
        const int32_t photoSizes[][2] = {
            { 8192, 6144 }, { 8000, 6000 }, { 7296, 5472 },
            { 4576, 2576 }, { 4576, 2072 },
            { 4160, 3120 }, { 4160, 1920 }, { 3120, 3120 },
            { 4096, 3072 }, { 4096, 2304 }, { 4096, 1888 }, { 3072, 3072 },
            { 4000, 3000 }, { 3840, 2160 }, { 2336, 1080 },
            { 1920, 1080 }, { 1440, 1080 }, { 1280, 960 },
            { 1280, 720 },  { 1088, 1088 }, { 1080, 1080 },
            { 960, 720 },   { 640, 480 },
        };
        const int32_t photoFmts[] = {
            OHOS_CAMERA_FORMAT_JPEG, OHOS_CAMERA_FORMAT_YCRCB_420_SP, OHOS_CAMERA_FORMAT_YCBCR_420_SP
        };
        for (int32_t pf : photoFmts) {
            for (const auto &sz : photoSizes) {
                ext.push_back(pf);
                ext.push_back(sz[0]);
                ext.push_back(sz[1]);
                ext.push_back(0);
                ext.push_back(0);
                ext.push_back(0);
                ext.push_back(-1);
            }
        }
        ext.push_back(-1); /* end STILL_CAPTURE stream (-1, -1) */
        ext.push_back(-1); /* end mode (-1, -1, -1) */
    };
    appendMode(0); /* NORMAL */
    appendMode(1); /* CAPTURE */
    appendMode(2); /* VIDEO */
    appendMode(3); /* PORTRAIT */
    appendMode(4); /* NIGHT */
    meta->addEntry(OHOS_ABILITY_STREAM_AVAILABLE_EXTEND_CONFIGURATIONS, ext.data(), ext.size());

    /* Basic stream configurations fallback: triples (OHOS_CAMERA_FORMAT_*, width, height) */
    int32_t basicCfgs[] = {
        OHOS_CAMERA_FORMAT_YCRCB_420_SP, 640,  480,
        OHOS_CAMERA_FORMAT_YCRCB_420_SP, 960,  720,
        OHOS_CAMERA_FORMAT_YCRCB_420_SP, 1080, 1080,
        OHOS_CAMERA_FORMAT_YCRCB_420_SP, 1088, 1088,
        OHOS_CAMERA_FORMAT_YCRCB_420_SP, 1280, 592,
        OHOS_CAMERA_FORMAT_YCRCB_420_SP, 1280, 720,
        OHOS_CAMERA_FORMAT_YCRCB_420_SP, 1280, 960,
        OHOS_CAMERA_FORMAT_YCRCB_420_SP, 1440, 1080,
        OHOS_CAMERA_FORMAT_YCRCB_420_SP, 1920, 1080,
        OHOS_CAMERA_FORMAT_YCRCB_420_SP, 2336, 1080,
        OHOS_CAMERA_FORMAT_YCRCB_420_SP, 3072, 3072,
        OHOS_CAMERA_FORMAT_YCRCB_420_SP, 3120, 3120,
        OHOS_CAMERA_FORMAT_YCRCB_420_SP, 3840, 2160,
        OHOS_CAMERA_FORMAT_YCRCB_420_SP, 4096, 1888,
        OHOS_CAMERA_FORMAT_YCRCB_420_SP, 4096, 2304,
        OHOS_CAMERA_FORMAT_YCRCB_420_SP, 4096, 3072,
        OHOS_CAMERA_FORMAT_YCRCB_420_SP, 4160, 1920,
        OHOS_CAMERA_FORMAT_YCRCB_420_SP, 4160, 3120,
        OHOS_CAMERA_FORMAT_YCBCR_420_SP, 640,  480,
        OHOS_CAMERA_FORMAT_YCBCR_420_SP, 1280, 720,
        OHOS_CAMERA_FORMAT_YCBCR_420_SP, 1440, 1080,
        OHOS_CAMERA_FORMAT_RGBA_8888,    640,  480,
        OHOS_CAMERA_FORMAT_RGBA_8888,    1280, 720,
        OHOS_CAMERA_FORMAT_JPEG,         640,  480,
        OHOS_CAMERA_FORMAT_JPEG,         960,  720,
        OHOS_CAMERA_FORMAT_JPEG,         1080, 1080,
        OHOS_CAMERA_FORMAT_JPEG,         1088, 1088,
        OHOS_CAMERA_FORMAT_JPEG,         1280, 720,
        OHOS_CAMERA_FORMAT_JPEG,         1280, 960,
        OHOS_CAMERA_FORMAT_JPEG,         1440, 1080,
        OHOS_CAMERA_FORMAT_JPEG,         1920, 1080,
        OHOS_CAMERA_FORMAT_JPEG,         2336, 1080,
        OHOS_CAMERA_FORMAT_JPEG,         3072, 3072,
        OHOS_CAMERA_FORMAT_JPEG,         3120, 3120,
        OHOS_CAMERA_FORMAT_JPEG,         3840, 2160,
        OHOS_CAMERA_FORMAT_JPEG,         4000, 3000,
        OHOS_CAMERA_FORMAT_JPEG,         4096, 1888,
        OHOS_CAMERA_FORMAT_JPEG,         4096, 2304,
        OHOS_CAMERA_FORMAT_JPEG,         4096, 3072,
        OHOS_CAMERA_FORMAT_JPEG,         4160, 1920,
        OHOS_CAMERA_FORMAT_JPEG,         4160, 3120,
    };
    meta->addEntry(OHOS_ABILITY_STREAM_AVAILABLE_BASIC_CONFIGURATIONS,
                   basicCfgs, sizeof(basicCfgs) / sizeof(basicCfgs[0]));

    outVec.clear();
    OHOS::Camera::MetadataUtils::ConvertMetadataToVec(meta, outVec);
}

/* ---------- IOfflineStreamOperator minimal stub ---------- */

class HoaOfflineStreamOperator : public IOfflineStreamOperator {
public:
    int32_t CancelCapture(int32_t captureId) override
    {
        (void)captureId;
        return CamRetCode::NO_ERROR;
    }
    int32_t ReleaseStreams(const std::vector<int32_t> &streamIds) override
    {
        (void)streamIds;
        return CamRetCode::NO_ERROR;
    }
    int32_t Release() override { return CamRetCode::NO_ERROR; }
};

/* ---------- IStreamOperator implementation ---------- */

struct HoaLensMap {
    int32_t mainIdx = 0;
    int32_t uwIdx = -1;
    int32_t teleIdx = -1;
    float uwRatio = 0.6f;
    float teleRatio = 3.0f;
};

struct HoaStream {
    StreamInfo info;
    sptr<Surface> surface;
    sptr<Surface> thumbSurface;
    int32_t thumbFmt = HOA_PIXEL_FMT_YCBCR_420_SP;
    int32_t thumbW = 0;
    int32_t thumbH = 0;
    bool loggedLayout = false;
};

struct HoaActiveCapture {
    int32_t captureId = 0;
    std::vector<int32_t> streamIds;
    bool isStreaming = false;
    bool enableShutter = false;
    bool startedSent = false;
    int32_t framesDelivered = 0;
    int32_t jpegQuality = 90;
    int32_t jpegOrientation = 0;
    bool mirror = false;
    int32_t waitFrames = 0;
    bool firedFlash = false;
};

struct HoaZoomCurveStep {
    float zoom = 1.0f;
    uint32_t delayMs = 0u;
};

static uint64_t MonotonicMs()
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000ULL +
           static_cast<uint64_t>(ts.tv_nsec) / 1000000ULL;
}

static bool ExtractZoomFromMetaVec(const std::vector<uint8_t> &vec, float &zoomOut,
                                   std::vector<HoaZoomCurveStep> *curveOut = nullptr)
{
    if (curveOut) curveOut->clear();
    if (vec.empty()) return false;
    std::shared_ptr<OHOS::Camera::CameraMetadata> cmeta;
    OHOS::Camera::MetadataUtils::ConvertVecToMetadata(vec, cmeta);
    if (!cmeta || !cmeta->isValid()) return false;
    camera_metadata_item_t item;
    if (OHOS::Camera::FindCameraMetadataItem(cmeta->get(), OHOS_CONTROL_ZOOM_RATIO, &item) == 0 &&
        item.count > 0) {
        float v = 0.0f;
        if (item.data_type == META_TYPE_FLOAT && item.data.f != nullptr) {
            v = item.data.f[0];
        } else if (item.data_type == META_TYPE_UINT32 && item.data.ui32 != nullptr) {
            v = static_cast<float>(item.data.ui32[0]) / 100.0f;
        } else if (item.data_type == META_TYPE_INT32 && item.data.i32 != nullptr) {
            v = static_cast<float>(item.data.i32[0]) / 100.0f;
        }
        if (v > 0.05f && v <= 100.0f) {
            zoomOut = v;
            return true;
        }
    }
    if (OHOS::Camera::FindCameraMetadataItem(cmeta->get(), OHOS_CONTROL_CAMERA_TARGET_ZOOM_RATIO, &item) == 0 &&
        item.count > 0) {
        float v = 0.0f;
        if (item.data_type == META_TYPE_FLOAT && item.data.f != nullptr) {
            v = item.data.f[0];
        } else if (item.data_type == META_TYPE_UINT32 && item.data.ui32 != nullptr) {
            v = static_cast<float>(item.data.ui32[0]) / 100.0f;
        }
        if (v > 0.05f && v <= 100.0f) {
            zoomOut = v;
            return true;
        }
    }
    /* HMOS 7 HCaptureSession::SetSmoothZoom() (libcamera_service.z.so) populates
     * OHOS_CONTROL_SMOOTH_ZOOM_RATIOS (0x10050006) with interleaved pairs:
     *   [zoom_x100[0], timestamp_ms[0], zoom_x100[1], timestamp_ms[1], ...]
     * Never read item.count - 1 as zoom — odd indices are timestamps in ms! */
    if (OHOS::Camera::FindCameraMetadataItem(cmeta->get(), OHOS_CONTROL_SMOOTH_ZOOM_RATIOS, &item) == 0 &&
        item.count > 0) {
        auto readU32 = [&](uint32_t idx) -> uint32_t {
            if (item.data_type == META_TYPE_UINT32 && item.data.ui32 != nullptr) {
                return item.data.ui32[idx];
            }
            if (item.data_type == META_TYPE_INT32 && item.data.i32 != nullptr && item.data.i32[idx] >= 0) {
                return static_cast<uint32_t>(item.data.i32[idx]);
            }
            if (item.data_type == META_TYPE_FLOAT && item.data.f != nullptr && item.data.f[idx] >= 0.0f) {
                return static_cast<uint32_t>(item.data.f[idx] * 100.0f + 0.5f);
            }
            return 0u;
        };
        if (item.count >= 2u && (item.count % 2u) == 0u) {
            uint32_t pairs = item.count / 2u;
            uint32_t baseTs = readU32(1u);
            float lastValid = 0.0f;
            for (uint32_t i = 0u; i < pairs; i++) {
                float zv = static_cast<float>(readU32(2u * i)) / 100.0f;
                uint32_t ts = readU32(2u * i + 1u);
                uint32_t rel = (ts >= baseTs) ? (ts - baseTs) : 0u;
                if (zv > 0.05f && zv <= 100.0f) {
                    lastValid = zv;
                    if (curveOut) {
                        curveOut->push_back(HoaZoomCurveStep{ zv, rel });
                    }
                }
            }
            if (lastValid > 0.05f) {
                zoomOut = lastValid;
                return true;
            }
        } else {
            float zv = static_cast<float>(readU32(0u)) / 100.0f;
            if (zv > 0.05f && zv <= 100.0f) {
                zoomOut = zv;
                return true;
            }
        }
    }
    return false;
}

static int32_t NormalizeCoordPm(double v)
{
    if (v >= 0.0 && v <= 1.0) {
        int32_t pm = static_cast<int32_t>(v * 1000.0 + 0.5);
        return pm < 0 ? 0 : (pm > 1000 ? 1000 : pm);
    }
    if (v >= -1000.0 && v <= 1000.0) {
        if (v < 0.0) {
            int32_t pm = static_cast<int32_t>((v + 1000.0) * 0.5 + 0.5);
            return pm < 0 ? 0 : (pm > 1000 ? 1000 : pm);
        }
        int32_t pm = static_cast<int32_t>(v + 0.5);
        return pm > 1000 ? 1000 : pm;
    }
    return 500;
}

static bool ExtractPointFromItem(const camera_metadata_item_t &item, int32_t &xPm, int32_t &yPm)
{
    if (item.count < 2u) return false;
    auto readD = [&](uint32_t i) -> double {
        if (item.data_type == META_TYPE_FLOAT && item.data.f != nullptr) return static_cast<double>(item.data.f[i]);
        if (item.data_type == META_TYPE_DOUBLE && item.data.d != nullptr) return item.data.d[i];
        if (item.data_type == META_TYPE_INT32 && item.data.i32 != nullptr) return static_cast<double>(item.data.i32[i]);
        if (item.data_type == META_TYPE_UINT32 && item.data.ui32 != nullptr) return static_cast<double>(item.data.ui32[i]);
        return 0.5;
    };
    if (item.count >= 4u) {
        double x0 = readD(0), y0 = readD(1), x1 = readD(2), y1 = readD(3);
        if (x0 == 0.0 && y0 == 0.0 && x1 == 0.0 && y1 == 0.0) {
            xPm = -1; yPm = -1;
            return true;
        }
        xPm = NormalizeCoordPm(0.5 * (x0 + x1));
        yPm = NormalizeCoordPm(0.5 * (y0 + y1));
        return true;
    }
    double x = readD(0), y = readD(1);
    if (x < 0.0 && y < 0.0) {
        xPm = -1; yPm = -1;
        return true;
    }
    xPm = NormalizeCoordPm(x);
    yPm = NormalizeCoordPm(y);
    return true;
}

static bool Extract3AFromMetaVec(const std::vector<uint8_t> &vec, HoaCamSet3AReq &out, bool &afTappedOut)
{
    std::memset(&out, 0, sizeof(out));
    afTappedOut = false;
    if (vec.empty()) return false;
    std::shared_ptr<OHOS::Camera::CameraMetadata> cmeta;
    OHOS::Camera::MetadataUtils::ConvertVecToMetadata(vec, cmeta);
    if (!cmeta || !cmeta->isValid()) return false;
    camera_metadata_item_t item;

    if (OHOS::Camera::FindCameraMetadataItem(cmeta->get(), OHOS_CONTROL_FOCUS_MODE, &item) == 0 &&
        item.count > 0 && item.data.u8 != nullptr) {
        uint8_t fm = item.data.u8[0];
        uint8_t afm = 4u; /* CONTINUOUS_PICTURE */
        if (fm == OHOS_CAMERA_FOCUS_MODE_MANUAL) afm = 0u;
        else if (fm == OHOS_CAMERA_FOCUS_MODE_CONTINUOUS_AUTO) afm = 4u;
        else if (fm == OHOS_CAMERA_FOCUS_MODE_AUTO || fm == OHOS_CAMERA_FOCUS_MODE_LOCKED) afm = 1u;
        out.flags |= HCAM_3A_FLAG_AF_MODE;
        out.af_mode = afm;
        if (fm == OHOS_CAMERA_FOCUS_MODE_AUTO) {
            out.flags |= HCAM_3A_FLAG_AF_TRIGGER;
            out.af_trigger = 1u; /* START */
            afTappedOut = true;
        }
    }
    if (OHOS::Camera::FindCameraMetadataItem(cmeta->get(), OHOS_CONTROL_AF_MODE, &item) == 0 &&
        item.count > 0 && item.data.u8 != nullptr) {
        out.flags |= HCAM_3A_FLAG_AF_MODE;
        out.af_mode = item.data.u8[0] <= 5u ? item.data.u8[0] : 4u;
    }
    if (OHOS::Camera::FindCameraMetadataItem(cmeta->get(), OHOS_CONTROL_AF_TRIGGER, &item) == 0 &&
        item.count > 0 && item.data.u8 != nullptr) {
        out.flags |= HCAM_3A_FLAG_AF_TRIGGER;
        out.af_trigger = item.data.u8[0] <= 2u ? item.data.u8[0] : 0u;
        if (out.af_trigger == 1u) afTappedOut = true;
    }
    if (OHOS::Camera::FindCameraMetadataItem(cmeta->get(), OHOS_CONTROL_AF_REGIONS, &item) == 0 &&
        ExtractPointFromItem(item, out.af_x_pm, out.af_y_pm)) {
        out.flags |= HCAM_3A_FLAG_AF_REGION;
        if (out.af_x_pm >= 0 && out.af_y_pm >= 0) {
            if (!(out.flags & HCAM_3A_FLAG_AF_MODE)) {
                out.flags |= HCAM_3A_FLAG_AF_MODE;
                out.af_mode = 1u; /* AUTO */
            }
            out.flags |= HCAM_3A_FLAG_AF_TRIGGER;
            out.af_trigger = 1u; /* START */
            afTappedOut = true;
        }
    } else if (OHOS::Camera::FindCameraMetadataItem(cmeta->get(), OHOS_CONTROL_FOCUSED_POINT, &item) == 0 &&
               ExtractPointFromItem(item, out.af_x_pm, out.af_y_pm)) {
        out.flags |= HCAM_3A_FLAG_AF_REGION;
        if (out.af_x_pm >= 0 && out.af_y_pm >= 0) {
            out.flags |= HCAM_3A_FLAG_AF_TRIGGER;
            out.af_trigger = 1u;
            afTappedOut = true;
        }
    }
    if (OHOS::Camera::FindCameraMetadataItem(cmeta->get(), OHOS_CONTROL_AE_REGIONS, &item) == 0 &&
        ExtractPointFromItem(item, out.ae_x_pm, out.ae_y_pm)) {
        out.flags |= HCAM_3A_FLAG_AE_REGION;
    } else if (OHOS::Camera::FindCameraMetadataItem(cmeta->get(), OHOS_CONTROL_METER_POINT, &item) == 0 &&
               ExtractPointFromItem(item, out.ae_x_pm, out.ae_y_pm)) {
        out.flags |= HCAM_3A_FLAG_AE_REGION;
    }
    if (OHOS::Camera::FindCameraMetadataItem(cmeta->get(), OHOS_CONTROL_AE_EXPOSURE_COMPENSATION, &item) == 0 &&
        item.count > 0 && item.data.i32 != nullptr) {
        int32_t c = item.data.i32[0];
        if (c < -12) c = -12;
        if (c > 12) c = 12;
        out.flags |= HCAM_3A_FLAG_AE_COMP;
        out.ae_comp = static_cast<int16_t>(c);
    }
    if ((OHOS::Camera::FindCameraMetadataItem(cmeta->get(), OHOS_CONTROL_FPS_RANGES, &item) == 0 ||
         OHOS::Camera::FindCameraMetadataItem(cmeta->get(), OHOS_CONTROL_AE_TARGET_FPS_RANGE, &item) == 0) &&
        item.count >= 2u && item.data.i32 != nullptr) {
        int32_t mn = item.data.i32[0];
        int32_t mx = item.data.i32[1];
        if (mx >= 15 && mx <= 60 && mn >= 15 && mn <= mx) {
            out.flags |= HCAM_3A_FLAG_FPS_RANGE;
            out.fps_min = mn;
            out.fps_max = mx;
        }
    }
    if ((OHOS::Camera::FindCameraMetadataItem(cmeta->get(), OHOS_CONTROL_FLASH_MODE, &item) == 0 ||
         OHOS::Camera::FindCameraMetadataItem(cmeta->get(), OHOS_CONTROL_FLASHMODE, &item) == 0) &&
        item.count > 0 && item.data.u8 != nullptr) {
        uint8_t flm = item.data.u8[0];
        if (flm <= HCAM_FLASH_ALWAYS_OPEN) {
            out.flags |= HCAM_3A_FLAG_FLASH_MODE;
            out.flash_mode = flm;
            out.flash_fire = 0u;
        }
    }
    return out.flags != 0u;
}

static void ExtractFocusMirrorFlashFromMetaVec(
    const std::vector<uint8_t> &vec,
    bool &hasFocusOut, uint8_t &focusModeOut,
    bool &hasMirrorOut, bool &mirrorOut,
    bool &hasFlashOut, uint8_t &flashModeOut)
{
    hasFocusOut = false;
    hasMirrorOut = false;
    hasFlashOut = false;
    if (vec.empty()) return;
    std::shared_ptr<OHOS::Camera::CameraMetadata> cmeta;
    OHOS::Camera::MetadataUtils::ConvertVecToMetadata(vec, cmeta);
    if (!cmeta || !cmeta->isValid()) return;
    camera_metadata_item_t item;
    if (OHOS::Camera::FindCameraMetadataItem(cmeta->get(), OHOS_CONTROL_FOCUS_MODE, &item) == 0 &&
        item.count > 0 && item.data.u8 != nullptr) {
        hasFocusOut = true;
        focusModeOut = item.data.u8[0];
    }
    if (OHOS::Camera::FindCameraMetadataItem(cmeta->get(), OHOS_CONTROL_CAPTURE_MIRROR, &item) == 0 &&
        item.count > 0 && item.data.u8 != nullptr) {
        hasMirrorOut = true;
        mirrorOut = (item.data.u8[0] == OHOS_CAMERA_MIRROR_ON);
    }
    if ((OHOS::Camera::FindCameraMetadataItem(cmeta->get(), OHOS_CONTROL_FLASH_MODE, &item) == 0 ||
         OHOS::Camera::FindCameraMetadataItem(cmeta->get(), OHOS_CONTROL_FLASHMODE, &item) == 0) &&
        item.count > 0 && item.data.u8 != nullptr && item.data.u8[0] <= HCAM_FLASH_ALWAYS_OPEN) {
        hasFlashOut = true;
        flashModeOut = item.data.u8[0];
    }
}

class HoaStreamOperator : public CamV12::IStreamOperator {
public:
    HoaStreamOperator(uint32_t camIndex,
                      uint32_t sensorOrientation,
                      bool isFront,
                      bool hasFlash,
                      const HoaLensMap &lensMap,
                      const sptr<IStreamOperatorCallback> &cb,
                      const sptr<CamV12::IStreamOperatorCallback> &cbV12 = nullptr)
        : camIndex_(camIndex),
          sensorOrientation_(sensorOrientation),
          isFront_(isFront),
          hasFlash_(hasFlash),
          lensMap_(lensMap),
          cb_(cb),
          cbV12_(cbV12),
          defaultMirror_(isFront),
          activeHwCamIndex_(static_cast<int32_t>(camIndex)),
          desiredHwCamIndex_(static_cast<int32_t>(camIndex)) {}

    ~HoaStreamOperator() override
    {
        StopBridgeStream();
    }

    void ResolveLensAndIspZoom(float z, int32_t curHw, int32_t &targetHwOut,
                               float &digitalOut, uint32_t &zx100Out) const
    {
        if (z < 0.45f) z = 0.45f;
        if (z > 10.0f) z = 10.0f;
        int32_t targetHw = static_cast<int32_t>(camIndex_);
        float digital = (z < 1.0f) ? 1.0f : z;

        if (camIndex_ == 0u) {
            /* Optical lens hysteresis prevents jittery sensor switches around 0.9x and 3.0x:
             *   Main -> UW when z < 0.90f, UW -> Main when z >= 0.96f
             *   Main -> Tele when z >= 3.00f, Tele -> Main when z < 2.85f */
            bool useUw = (lensMap_.uwIdx >= 0) &&
                         ((curHw == lensMap_.uwIdx) ? (z < 0.96f) : (z < 0.90f));
            bool useTele = (!useUw && lensMap_.teleIdx >= 0) &&
                           ((curHw == lensMap_.teleIdx) ? (z >= 2.85f) : (z >= 3.00f));
            if (useUw) {
                targetHw = lensMap_.uwIdx;
                float base = (lensMap_.uwRatio > 0.2f && lensMap_.uwRatio < 0.95f) ? lensMap_.uwRatio : 0.6f;
                digital = z / base;
                if (digital < 1.0f) digital = 1.0f;
            } else if (useTele) {
                targetHw = lensMap_.teleIdx;
                float base = (lensMap_.teleRatio > 1.5f && lensMap_.teleRatio < 8.0f) ? lensMap_.teleRatio : 3.0f;
                digital = z / base;
                if (digital < 1.0f) digital = 1.0f;
            } else {
                targetHw = lensMap_.mainIdx;
                digital = (z < 1.0f) ? 1.0f : z;
            }
        }
        uint32_t zx100 = static_cast<uint32_t>(digital * 100.0f + 0.5f);
        if (zx100 < 100u) zx100 = 100u;
        if (zx100 > 1000u) zx100 = 1000u;
        targetHwOut = targetHw;
        digitalOut = digital;
        zx100Out = zx100;
    }

    float SetZoomRatio(float z)
    {
        if (z < 0.45f) z = 0.45f;
        if (z > 10.0f) z = 10.0f;
        {
            std::lock_guard<std::mutex> zlk(zoomCurveMu_);
            zoomCurve_.clear();
            zoomCurveIdx_ = 0u;
        }
        int32_t curHw = desiredHwCamIndex_.load();
        int32_t targetHw = static_cast<int32_t>(camIndex_);
        float digital = 1.0f;
        uint32_t zx100 = 100u;
        ResolveLensAndIspZoom(z, curHw, targetHw, digital, zx100);

        requestedZoom_.store(z);
        digitalZoom_.store(digital);
        desiredBridgeZoomX100_.store(zx100);
        int32_t prevHw = desiredHwCamIndex_.exchange(targetHw);
        if (prevHw != targetHw) {
            HDF_LOGW("Zoom %{public}.2fx -> optical lens switch hw_cam %{public}d -> %{public}d (isp_zoom=%{public}.2fx)",
                     static_cast<double>(z), prevHw, targetHw, static_cast<double>(digital));
        }
        return z;
    }

    float SetSmoothZoomCurve(const std::vector<HoaZoomCurveStep> &curve, float targetZoom)
    {
        if (targetZoom < 0.45f) targetZoom = 0.45f;
        if (targetZoom > 10.0f) targetZoom = 10.0f;
        int32_t curHw = desiredHwCamIndex_.load();
        int32_t targetHw = static_cast<int32_t>(camIndex_);
        float targetDigital = 1.0f;
        uint32_t targetZx100 = 100u;
        ResolveLensAndIspZoom(targetZoom, curHw, targetHw, targetDigital, targetZx100);

        /* When staying on the same optical lens, play every CubicBezier step frame-by-frame
         * through Qualcomm Spectra ISP for silky-smooth hardware zoom. When switching optical
         * lenses (UW <-> Main <-> Tele), jump directly to the target sensor without mid-curve stalls. */
        if (curve.size() >= 2u && targetHw == curHw) {
            std::lock_guard<std::mutex> zlk(zoomCurveMu_);
            zoomCurve_ = curve;
            zoomCurveStartMs_ = MonotonicMs();
            zoomCurveIdx_ = 0u;
            requestedZoom_.store(targetZoom);
            return targetZoom;
        }
        return SetZoomRatio(targetZoom);
    }

    float GetZoomRatio() const { return requestedZoom_.load(); }

    void Set3AControls(const HoaCamSet3AReq &req)
    {
        if (req.flags == 0u) return;
        std::lock_guard<std::mutex> lk(ctrl3aMu_);
        if (req.flags & HCAM_3A_FLAG_AF_MODE) {
            ctrl3a_.flags |= HCAM_3A_FLAG_AF_MODE;
            ctrl3a_.af_mode = req.af_mode;
        }
        if (req.flags & HCAM_3A_FLAG_AF_TRIGGER) {
            ctrl3a_.flags |= HCAM_3A_FLAG_AF_TRIGGER;
            ctrl3a_.af_trigger = req.af_trigger;
        }
        if (req.flags & HCAM_3A_FLAG_AF_REGION) {
            ctrl3a_.flags |= HCAM_3A_FLAG_AF_REGION;
            ctrl3a_.af_x_pm = req.af_x_pm;
            ctrl3a_.af_y_pm = req.af_y_pm;
        }
        if (req.flags & HCAM_3A_FLAG_AE_REGION) {
            ctrl3a_.flags |= HCAM_3A_FLAG_AE_REGION;
            ctrl3a_.ae_x_pm = req.ae_x_pm;
            ctrl3a_.ae_y_pm = req.ae_y_pm;
        }
        if (req.flags & HCAM_3A_FLAG_AE_COMP) {
            ctrl3a_.flags |= HCAM_3A_FLAG_AE_COMP;
            ctrl3a_.ae_comp = req.ae_comp;
        }
        if (req.flags & HCAM_3A_FLAG_FPS_RANGE) {
            ctrl3a_.flags |= HCAM_3A_FLAG_FPS_RANGE;
            ctrl3a_.fps_min = req.fps_min;
            ctrl3a_.fps_max = req.fps_max;
        }
        if (req.flags & HCAM_3A_FLAG_FLASH_MODE) {
            ctrl3a_.flags |= HCAM_3A_FLAG_FLASH_MODE;
            ctrl3a_.flash_mode = req.flash_mode;
            ctrl3a_.flash_fire = req.flash_fire;
            flashMode_.store(req.flash_mode);
        }
        ctrl3aGen_++;
    }

    void SetDefaultMirror(bool en) { defaultMirror_.store(en); }

    void SetFlashFire(bool fire)
    {
        if (!hasFlash_) return;
        std::lock_guard<std::mutex> lk(ctrl3aMu_);
        ctrl3a_.flags |= HCAM_3A_FLAG_FLASH_MODE;
        ctrl3a_.flash_mode = flashMode_.load();
        ctrl3a_.flash_fire = fire ? 1u : 0u;
        ctrl3aGen_++;
    }

    int32_t IsStreamsSupported(OperationMode mode, const std::vector<uint8_t> &modeSetting,
                               const std::vector<StreamInfo> &infos,
                               StreamSupportType &type) override
    {
        (void)mode;
        (void)modeSetting;
        if (infos.empty()) {
            type = NOT_SUPPORTED;
            return INVALID_ARGUMENT;
        }
        for (const auto &s : infos) {
            if (s.width_ <= 0 || s.height_ <= 0 || s.width_ > 8192 || s.height_ > 6144) {
                type = NOT_SUPPORTED;
                return CamRetCode::NO_ERROR;
            }
        }
        type = DYNAMIC_SUPPORTED;
        return CamRetCode::NO_ERROR;
    }

    int32_t IsStreamsSupported_V1_1(CamV11::OperationMode_V1_1 mode,
                                    const std::vector<uint8_t> &modeSetting,
                                    const std::vector<CamV11::StreamInfo_V1_1> &infos,
                                    StreamSupportType &type) override
    {
        (void)mode;
        (void)modeSetting;
        if (infos.empty()) {
            type = NOT_SUPPORTED;
            return INVALID_ARGUMENT;
        }
        for (const auto &s : infos) {
            if (s.v1_0.width_ <= 0 || s.v1_0.height_ <= 0 || s.v1_0.width_ > 8192 || s.v1_0.height_ > 6144) {
                type = NOT_SUPPORTED;
                return CamRetCode::NO_ERROR;
            }
        }
        type = DYNAMIC_SUPPORTED;
        return CamRetCode::NO_ERROR;
    }

    int32_t CreateStreams(const std::vector<StreamInfo> &streamInfos) override
    {
        std::lock_guard<std::mutex> lk(mu_);
        for (const auto &si : streamInfos) {
            HoaStream hs;
            hs.info = si;
            if (si.bufferQueue_ != nullptr && si.bufferQueue_->producer_ != nullptr) {
                sptr<IBufferProducer> prod = si.bufferQueue_->producer_;
                hs.surface = Surface::CreateSurfaceAsProducer(prod);
                HDF_LOGW("CreateStreams id=%{public}d %{public}dx%{public}d fmt=%{public}d intent=%{public}d enc=%{public}d surf=%{public}d",
                         si.streamId_, si.width_, si.height_, si.format_,
                         static_cast<int>(si.intent_), static_cast<int>(si.encodeType_),
                         hs.surface != nullptr ? 1 : 0);
            } else {
                HDF_LOGW("CreateStreams(deferred) id=%{public}d %{public}dx%{public}d fmt=%{public}d intent=%{public}d",
                         si.streamId_, si.width_, si.height_, si.format_, static_cast<int>(si.intent_));
            }
            streams_[si.streamId_] = std::move(hs);
        }
        return CamRetCode::NO_ERROR;
    }

    int32_t CreateStreams_V1_1(const std::vector<CamV11::StreamInfo_V1_1> &streamInfos) override
    {
        std::vector<StreamInfo> v10;
        v10.reserve(streamInfos.size());
        for (const auto &s : streamInfos) {
            v10.push_back(s.v1_0);
        }
        int32_t rc = CreateStreams(v10);
        if (rc != CamRetCode::NO_ERROR) return rc;

        std::lock_guard<std::mutex> lk(mu_);
        for (const auto &s : streamInfos) {
            auto it = streams_.find(s.v1_0.streamId_);
            if (it == streams_.end()) continue;
            for (const auto &ext : s.extendedStreamInfos) {
                if (ext.type == CamV11::EXTENDED_STREAM_INFO_QUICK_THUMBNAIL &&
                    ext.bufferQueue != nullptr && ext.bufferQueue->producer_ != nullptr) {
                    sptr<IBufferProducer> tprod = ext.bufferQueue->producer_;
                    it->second.thumbSurface = Surface::CreateSurfaceAsProducer(tprod);
                    it->second.thumbFmt = (ext.format > 0) ? ext.format : HOA_PIXEL_FMT_YCBCR_420_SP;
                    it->second.thumbW = ext.width;
                    it->second.thumbH = ext.height;
                    HDF_LOGW("CreateStreams_V1_1 quick_thumb id=%{public}d %{public}dx%{public}d fmt=%{public}d surf=%{public}d",
                             s.v1_0.streamId_, ext.width, ext.height, it->second.thumbFmt,
                             it->second.thumbSurface != nullptr ? 1 : 0);
                }
            }
        }
        return CamRetCode::NO_ERROR;
    }

    int32_t UpdateStreams(const std::vector<CamV11::StreamInfo_V1_1> &streamInfos) override
    {
        return CreateStreams_V1_1(streamInfos);
    }

    int32_t ConfirmCapture(int32_t captureId) override
    {
        (void)captureId;
        return CamRetCode::NO_ERROR;
    }

    int32_t ReleaseStreams(const std::vector<int32_t> &streamIds) override
    {
        bool needStop = false;
        {
            std::lock_guard<std::mutex> lk(mu_);
            for (int32_t sid : streamIds) {
                auto it = streams_.find(sid);
                if (it != streams_.end()) {
                    if (it->second.surface != nullptr) {
                        static_cast<ProducerSurface *>(it->second.surface.GetRefPtr())->Disconnect();
                    }
                    if (it->second.thumbSurface != nullptr) {
                        static_cast<ProducerSurface *>(it->second.thumbSurface.GetRefPtr())->Disconnect();
                    }
                    streams_.erase(it);
                }
                for (auto cit = captures_.begin(); cit != captures_.end(); ) {
                    auto &cs = cit->second.streamIds;
                    cs.erase(std::remove(cs.begin(), cs.end(), sid), cs.end());
                    if (cs.empty()) cit = captures_.erase(cit);
                    else ++cit;
                }
            }
            if (streams_.empty() || captures_.empty()) needStop = true;
        }
        if (needStop) StopBridgeStream();
        return CamRetCode::NO_ERROR;
    }

    int32_t CommitStreams(OperationMode mode, const std::vector<uint8_t> &modeSetting) override
    {
        float z = 1.0f;
        if (ExtractZoomFromMetaVec(modeSetting, z)) SetZoomRatio(z);
        HoaCamSet3AReq m3a;
        bool dummyTap = false;
        if (Extract3AFromMetaVec(modeSetting, m3a, dummyTap)) Set3AControls(m3a);
        bool hasFm = false, hasMir = false, mirVal = false, hasFl = false;
        uint8_t fmVal = 0, flVal = 0;
        ExtractFocusMirrorFlashFromMetaVec(modeSetting, hasFm, fmVal, hasMir, mirVal, hasFl, flVal);
        if (hasMir) SetDefaultMirror(mirVal);
        std::lock_guard<std::mutex> lk(mu_);
        HDF_LOGW("CommitStreams mode=%{public}d streams=%{public}zu",
                 static_cast<int>(mode), streams_.size());
        if (streams_.empty()) return INVALID_ARGUMENT;
        committed_ = true;
        return CamRetCode::NO_ERROR;
    }

    int32_t CommitStreams_V1_1(CamV11::OperationMode_V1_1 mode,
                               const std::vector<uint8_t> &modeSetting) override
    {
        float z = 1.0f;
        if (ExtractZoomFromMetaVec(modeSetting, z)) SetZoomRatio(z);
        HoaCamSet3AReq m3a;
        bool dummyTap = false;
        if (Extract3AFromMetaVec(modeSetting, m3a, dummyTap)) Set3AControls(m3a);
        bool hasFm = false, hasMir = false, mirVal = false, hasFl = false;
        uint8_t fmVal = 0, flVal = 0;
        ExtractFocusMirrorFlashFromMetaVec(modeSetting, hasFm, fmVal, hasMir, mirVal, hasFl, flVal);
        if (hasMir) SetDefaultMirror(mirVal);
        std::lock_guard<std::mutex> lk(mu_);
        HDF_LOGW("CommitStreams_V1_1 mode=%{public}d streams=%{public}zu",
                 static_cast<int>(mode), streams_.size());
        if (streams_.empty()) return INVALID_ARGUMENT;
        committed_ = true;
        return CamRetCode::NO_ERROR;
    }

    int32_t GetStreamAttributes(std::vector<StreamAttribute> &attributes) override
    {
        std::lock_guard<std::mutex> lk(mu_);
        attributes.clear();
        for (const auto &kv : streams_) {
            const auto &si = kv.second.info;
            StreamAttribute attr;
            std::memset(&attr, 0, sizeof(attr));
            attr.streamId_ = si.streamId_;
            attr.width_ = si.width_;
            attr.height_ = si.height_;
            attr.overrideFormat_ = (si.format_ > 0) ? si.format_ : HOA_PIXEL_FMT_YCRCB_420_SP;
            attr.overrideDataspace_ = si.dataspace_;
            attr.producerUsage_ = static_cast<int32_t>(
                HOA_BUF_USAGE_CPU_READ | HOA_BUF_USAGE_CPU_WRITE | HOA_BUF_USAGE_MEM_DMA);
            attr.producerBufferCount_ = 4;
            attr.maxBatchCaptureCount_ = 1;
            attr.maxCaptureCount_ = 1;
            attributes.push_back(attr);
        }
        return CamRetCode::NO_ERROR;
    }

    int32_t AttachBufferQueue(int32_t streamId,
                              const sptr<BufferProducerSequenceable> &bufferProducer) override
    {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = streams_.find(streamId);
        if (it == streams_.end() || bufferProducer == nullptr || bufferProducer->producer_ == nullptr) {
            return INVALID_ARGUMENT;
        }
        sptr<IBufferProducer> prod = bufferProducer->producer_;
        it->second.surface = Surface::CreateSurfaceAsProducer(prod);
        return (it->second.surface != nullptr) ? CamRetCode::NO_ERROR : DEVICE_ERROR;
    }

    int32_t DetachBufferQueue(int32_t streamId) override
    {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = streams_.find(streamId);
        if (it == streams_.end()) return INVALID_ARGUMENT;
        if (it->second.surface != nullptr) {
            static_cast<ProducerSurface *>(it->second.surface.GetRefPtr())->Disconnect();
            it->second.surface = nullptr;
        }
        return CamRetCode::NO_ERROR;
    }

    int32_t Capture(int32_t captureId, const CaptureInfo &info, bool isStreaming) override
    {
        if (info.streamIds_.empty()) return INVALID_ARGUMENT;

        uint32_t reqW = 1280u, reqH = 720u;
        bool hasSurfaceTarget = false;
        bool isPreviewOrVideo = false;
        float capZoom = 0.0f;
        bool hasCapZoom = ExtractZoomFromMetaVec(info.captureSetting_, capZoom);
        if (hasCapZoom) SetZoomRatio(capZoom);

        {
            std::lock_guard<std::mutex> lk(mu_);
            /* Prefer PREVIEW / VIDEO stream dimensions for native 1:1 30fps capture */
            for (int32_t sid : info.streamIds_) {
                auto it = streams_.find(sid);
                if (it == streams_.end()) continue;
                if (it->second.surface != nullptr) hasSurfaceTarget = true;
                if (it->second.info.width_ > 0 && it->second.info.height_ > 0) {
                    bool pv = (it->second.info.intent_ == PREVIEW || it->second.info.intent_ == VIDEO);
                    if (pv || !isPreviewOrVideo) {
                        reqW = static_cast<uint32_t>(it->second.info.width_);
                        reqH = static_cast<uint32_t>(it->second.info.height_);
                        if (pv) isPreviewOrVideo = true;
                    }
                }
            }
            HoaActiveCapture cap;
            cap.captureId = captureId;
            cap.streamIds = info.streamIds_;
            cap.isStreaming = isStreaming;
            cap.enableShutter = info.enableShutterCallback_;
            cap.startedSent = false;
            cap.framesDelivered = 0;
            cap.jpegQuality = 90;
            cap.jpegOrientation = static_cast<int32_t>(sensorOrientation_);
            cap.mirror = defaultMirror_.load();
            cap.waitFrames = 0;
            cap.firedFlash = false;
            uint8_t effFlash = flashMode_.load();
            if (!info.captureSetting_.empty()) {
                std::shared_ptr<OHOS::Camera::CameraMetadata> cmeta;
                OHOS::Camera::MetadataUtils::ConvertVecToMetadata(info.captureSetting_, cmeta);
                if (cmeta && cmeta->isValid()) {
                    camera_metadata_item_t qitem;
                    if (OHOS::Camera::FindCameraMetadataItem(cmeta->get(), OHOS_JPEG_QUALITY, &qitem) == 0 &&
                        qitem.count > 0 && qitem.data.u8 != nullptr) {
                        uint8_t qv = qitem.data.u8[0];
                        if (qv == 0) cap.jpegQuality = 85;
                        else if (qv == 1) cap.jpegQuality = 90;
                        else if (qv == 2) cap.jpegQuality = 95;
                        else if (qv >= 10 && qv <= 100) cap.jpegQuality = static_cast<int32_t>(qv);
                    }
                    camera_metadata_item_t oitem;
                    if (OHOS::Camera::FindCameraMetadataItem(cmeta->get(), OHOS_JPEG_ORIENTATION, &oitem) == 0 &&
                        oitem.count > 0 && oitem.data.i32 != nullptr) {
                        cap.jpegOrientation = oitem.data.i32[0];
                    }
                    camera_metadata_item_t mitem;
                    if (OHOS::Camera::FindCameraMetadataItem(cmeta->get(), OHOS_CONTROL_CAPTURE_MIRROR, &mitem) == 0 &&
                        mitem.count > 0 && mitem.data.u8 != nullptr) {
                        cap.mirror = (mitem.data.u8[0] == OHOS_CAMERA_MIRROR_ON);
                    }
                    camera_metadata_item_t fitem;
                    if ((OHOS::Camera::FindCameraMetadataItem(cmeta->get(), OHOS_CONTROL_FLASH_MODE, &fitem) == 0 ||
                         OHOS::Camera::FindCameraMetadataItem(cmeta->get(), OHOS_CONTROL_FLASHMODE, &fitem) == 0) &&
                        fitem.count > 0 && fitem.data.u8 != nullptr && fitem.data.u8[0] <= HCAM_FLASH_ALWAYS_OPEN) {
                        effFlash = fitem.data.u8[0];
                    }
                }
            }
            if (!isStreaming && hasFlash_) {
                uint32_t luma = lastMeanYX100_.load();
                bool needStrobe = (effFlash == HCAM_FLASH_OPEN) ||
                                  (effFlash == HCAM_FLASH_AUTO && luma > 0u && luma < 6500u);
                if (needStrobe) {
                    cap.waitFrames = 6; /* ~200ms pre-flash + Spectra ISP AE/AWB convergence */
                    cap.firedFlash = true;
                }
            }
            if (!isStreaming || !hasSurfaceTarget) {
                cap.startedSent = true;
            }
            bool triggerStrobe = cap.firedFlash;
            captures_[captureId] = std::move(cap);
            if (triggerStrobe) {
                SetFlashFire(true);
            }
        }

        HDF_LOGW("Capture id=%{public}d cam=%{public}u(hw=%{public}d) streams=%{public}zu streaming=%{public}d surf=%{public}d req=%{public}ux%{public}u",
                 captureId, camIndex_, desiredHwCamIndex_.load(), info.streamIds_.size(),
                 isStreaming ? 1 : 0, hasSurfaceTarget ? 1 : 0, reqW, reqH);
        int rc = EnsureBridgeStream(reqW, reqH, isStreaming && isPreviewOrVideo);
        if (rc != 0) {
            HDF_LOGE("Capture: EnsureBridgeStream failed rc=%{public}d", rc);
            std::lock_guard<std::mutex> lk(mu_);
            captures_.erase(captureId);
            return DEVICE_ERROR;
        }

        /* CRITICAL HMOS 7 ABI:
         * - HStreamOperator::OnCaptureStarted (V1.0) calls NotifyPreviewStreamStart() +
         *   HStreamRepeat::OnFrameStarted() (unlocking PreviewOutput frameStart & ShutterButton!).
         * - HStreamOperator::OnCaptureStarted_V1_2 (V1.2) ONLY handles HStreamCapture (photo)
         *   and completely ignores HStreamRepeat!
         * Therefore:
         *   * Streaming repeat captures with a surface fire V1.0 OnCaptureStarted right after
         *     FrameLoop flushes the first real frame (zero blur-race & guaranteed after Start()).
         *   * Surface-less repeat captures fire V1.0 OnCaptureStarted asynchronously after 15ms.
         *   * Single-shot STILL_CAPTURE fires V1.2 OnCaptureStarted_V1_2 after 2ms. */
        if (!isStreaming || !hasSurfaceTarget) {
            sptr<CamV12::IStreamOperatorCallback> cb12 = cbV12_;
            sptr<IStreamOperatorCallback> cb10 = cb_;
            std::vector<int32_t> sids = info.streamIds_;
            std::thread([cb12, cb10, captureId, sids, isStreaming]() {
                usleep(isStreaming ? 15000 : 2000);
                if (!isStreaming && cb12 != nullptr) {
                    std::vector<CamV12::CaptureStartedInfo> sinfos;
                    sinfos.reserve(sids.size());
                    for (int32_t sid : sids) {
                        CamV12::CaptureStartedInfo csi;
                        csi.streamId_ = sid;
                        csi.exposureTime_ = 33000;
                        sinfos.push_back(csi);
                    }
                    cb12->OnCaptureStarted_V1_2(captureId, sinfos);
                } else if (cb10 != nullptr) {
                    cb10->OnCaptureStarted(captureId, sids);
                }
            }).detach();
        }
        return CamRetCode::NO_ERROR;
    }

    int32_t CancelCapture(int32_t captureId) override
    {
        std::vector<CaptureEndedInfo> ended;
        bool stopHw = false;
        {
            std::lock_guard<std::mutex> lk(mu_);
            auto it = captures_.find(captureId);
            if (it != captures_.end()) {
                for (int32_t sid : it->second.streamIds) {
                    CaptureEndedInfo ei;
                    ei.streamId_ = sid;
                    ei.frameCount_ = it->second.framesDelivered;
                    ended.push_back(ei);
                }
                captures_.erase(it);
            }
            if (captures_.empty()) stopHw = true;
        }
        if (stopHw) StopBridgeStream();
        if (cb_ != nullptr && !ended.empty()) {
            sptr<IStreamOperatorCallback> cb10 = cb_;
            std::thread([cb10, captureId, ended]() {
                cb10->OnCaptureEnded(captureId, ended);
            }).detach();
        }
        return CamRetCode::NO_ERROR;
    }

    int32_t ChangeToOfflineStream(const std::vector<int32_t> &streamIds,
                                  const sptr<IStreamOperatorCallback> &callbackObj,
                                  sptr<IOfflineStreamOperator> &offlineOperator) override
    {
        (void)streamIds;
        (void)callbackObj;
        offlineOperator = new HoaOfflineStreamOperator();
        return CamRetCode::NO_ERROR;
    }

    void CloseOperator()
    {
        StopBridgeStream();
        std::lock_guard<std::mutex> lk(mu_);
        for (auto &kv : streams_) {
            if (kv.second.surface != nullptr) {
                static_cast<ProducerSurface *>(kv.second.surface.GetRefPtr())->Disconnect();
            }
            if (kv.second.thumbSurface != nullptr) {
                static_cast<ProducerSurface *>(kv.second.thumbSurface.GetRefPtr())->Disconnect();
            }
        }
        streams_.clear();
        captures_.clear();
    }

private:
    static void ClampBridgeSize(uint32_t w, uint32_t h, uint32_t &hwW, uint32_t &hwH)
    {
        hwW = w;
        hwH = h;
        if (hwW > 1920u || hwH > 1080u) {
            if (static_cast<uint64_t>(hwW) * 3u == static_cast<uint64_t>(hwH) * 4u) {
                hwW = 1440u;
                hwH = 1080u;
            } else if (hwW == hwH) {
                hwW = 1280u;
                hwH = 960u;
            } else {
                hwW = 1920u;
                hwH = 1080u;
            }
        } else if (hwW == hwH && hwW > 1080u) {
            hwW = 1280u;
            hwH = 960u;
        }
    }

    int OpenAndStartBridgeLocked(uint32_t hwCamIdx, uint32_t hwW, uint32_t hwH)
    {
        int fd = ConnectBridgeSock();
        if (fd < 0) return -ECONNREFUSED;

        /* 1. OPEN camera */
        HoaCamOpenReq oreq = { hwCamIdx, 0 };
        if (hoa_cam_send_msg(fd, HCAM_CMD_OPEN, 1, &oreq, sizeof(oreq)) != 0) {
            close(fd);
            return -EIO;
        }
        HoaCamMsgHdr hdr;
        uint8_t buf[HOA_CAM_MAX_PAYLOAD];
        if (hoa_cam_recv_msg(fd, &hdr, buf, sizeof(buf)) != 0 || hdr.type != HCAM_EV_ACK) {
            close(fd);
            return -EIO;
        }
        HoaCamAck ack;
        std::memcpy(&ack, buf, sizeof(ack));
        if (ack.status != 0) {
            close(fd);
            return ack.status;
        }

        /* 2. START_STREAM -> receive HCAM_EV_STREAM_STARTED + SCM_RIGHTS memfd */
        HoaCamStartStreamReq sreq = { hwW, hwH, HCAM_FMT_NV21, 30u };
        if (hoa_cam_send_msg(fd, HCAM_CMD_START_STREAM, 2, &sreq, sizeof(sreq)) != 0) {
            close(fd);
            return -EIO;
        }
        int rfd = -1;
        if (hoa_cam_recv_msg_fd(fd, &hdr, buf, sizeof(buf), &rfd) != 0 ||
            hdr.type != HCAM_EV_STREAM_STARTED || rfd < 0 ||
            hdr.payload_len != sizeof(HoaCamStreamStarted)) {
            if (rfd >= 0) close(rfd);
            close(fd);
            return -EIO;
        }
        HoaCamStreamStarted st;
        std::memcpy(&st, buf, sizeof(st));
        void *rmap = mmap(nullptr, static_cast<size_t>(st.total_bytes), PROT_READ, MAP_SHARED, rfd, 0);
        if (rmap == MAP_FAILED) {
            close(rfd);
            close(fd);
            return -ENOMEM;
        }

        sockFd_ = fd;
        ringFd_ = rfd;
        ringMap_ = static_cast<const uint8_t *>(rmap);
        ringTotalBytes_ = static_cast<size_t>(st.total_bytes);
        ringSlotBytes_ = st.slot_bytes;
        ringSlotCount_ = st.slot_count;
        activeHwCamIndex_ = static_cast<int32_t>(hwCamIdx);
        bridgeHwW_ = hwW;
        bridgeHwH_ = hwH;
        sentBridgeZoomX100_ = 100u;
        bridgeZoomApplied_ = true;

        /* 3. Immediately apply any active ISP zoom & 3A/FPS controls before FrameLoop starts */
        uint32_t initZ = desiredBridgeZoomX100_.load();
        if (initZ > 100u) {
            HoaCamSetZoomReq zreq = { initZ, 0u };
            if (hoa_cam_send_msg(fd, HCAM_CMD_SET_ZOOM, 3, &zreq, sizeof(zreq)) == 0) {
                sentBridgeZoomX100_ = initZ;
            }
        }
        {
            HoaCamSet3AReq init3a;
            uint32_t gen = 0u;
            {
                std::lock_guard<std::mutex> lk(ctrl3aMu_);
                init3a = ctrl3a_;
                gen = ctrl3aGen_;
            }
            if (init3a.flags != 0u) {
                if (hoa_cam_send_msg(fd, HCAM_CMD_SET_3A, 4, &init3a, sizeof(init3a)) == 0) {
                    sentCtrl3aGen_ = gen;
                }
            } else {
                sentCtrl3aGen_ = gen;
            }
        }
        HDF_LOGW("Bridge stream active ohos_cam=%{public}u hw_cam=%{public}u %{public}ux%{public}u slots=%{public}u init_zoom=%{public}u",
                 camIndex_, hwCamIdx, st.width, st.height, st.slot_count, sentBridgeZoomX100_);
        return 0;
    }

    int EnsureBridgeStream(uint32_t w, uint32_t h, bool preferMatchSize)
    {
        uint32_t hwW = 1280u, hwH = 720u;
        ClampBridgeSize(w, h, hwW, hwH);
        uint32_t wantHw = static_cast<uint32_t>(desiredHwCamIndex_.load());

        std::lock_guard<std::mutex> blk(bridgeMu_);
        if (streamRunning_ && sockFd_ >= 0 && ringMap_ != nullptr) {
            if (!preferMatchSize || (bridgeHwW_ == hwW && bridgeHwH_ == hwH)) {
                return 0;
            }
            /* Reconfigure only when a new primary preview/video resolution is requested */
            HDF_LOGW("Reconfiguring bridge stream %{public}ux%{public}u -> %{public}ux%{public}u",
                     bridgeHwW_, bridgeHwH_, hwW, hwH);
        }
        StopBridgeStreamLocked();

        int rc = OpenAndStartBridgeLocked(wantHw, hwW, hwH);
        if (rc != 0 && wantHw != camIndex_) {
            HDF_LOGW("Lens hw_cam=%{public}u open/start failed rc=%{public}d, falling back to cam=%{public}u",
                     wantHw, rc, camIndex_);
            desiredHwCamIndex_.store(static_cast<int32_t>(camIndex_));
            rc = OpenAndStartBridgeLocked(camIndex_, hwW, hwH);
        }
        if (rc != 0) return rc;

        stopFlag_.store(false);
        streamRunning_ = true;
        rxThread_ = std::thread(&HoaStreamOperator::FrameLoop, this);
        return 0;
    }

    void CloseBridgeFdOnly()
    {
        if (sockFd_ >= 0) {
            hoa_cam_send_msg(sockFd_, HCAM_CMD_STOP_STREAM, 99, nullptr, 0);
            shutdown(sockFd_, SHUT_RDWR);
            close(sockFd_);
            sockFd_ = -1;
        }
        if (ringMap_ != nullptr && ringMap_ != MAP_FAILED) {
            munmap(const_cast<uint8_t *>(ringMap_), ringTotalBytes_);
            ringMap_ = nullptr;
        }
        if (ringFd_ >= 0) {
            close(ringFd_);
            ringFd_ = -1;
        }
        ringTotalBytes_ = 0;
        ringSlotBytes_ = 0;
        ringSlotCount_ = 0;
    }

    bool SwitchBridgeLensInLoop(int32_t newHwCam)
    {
        std::lock_guard<std::mutex> blk(bridgeMu_);
        if (stopFlag_.load() || !streamRunning_) return false;
        uint32_t hwW = bridgeHwW_ > 0 ? bridgeHwW_ : 1440u;
        uint32_t hwH = bridgeHwH_ > 0 ? bridgeHwH_ : 1080u;
        int32_t oldHw = activeHwCamIndex_;
        CloseBridgeFdOnly();
        int rc = OpenAndStartBridgeLocked(static_cast<uint32_t>(newHwCam), hwW, hwH);
        if (rc != 0) {
            HDF_LOGE("SwitchBridgeLensInLoop hw=%{public}d failed rc=%{public}d, reverting to hw=%{public}d",
                     newHwCam, rc, oldHw);
            desiredHwCamIndex_.store(oldHw);
            rc = OpenAndStartBridgeLocked(static_cast<uint32_t>(oldHw), hwW, hwH);
            return (rc == 0);
        }
        return true;
    }

    void StopBridgeStream()
    {
        std::lock_guard<std::mutex> blk(bridgeMu_);
        StopBridgeStreamLocked();
    }

    void StopBridgeStreamLocked()
    {
        stopFlag_.store(true);
        if (sockFd_ >= 0) {
            hoa_cam_send_msg(sockFd_, HCAM_CMD_STOP_STREAM, 99, nullptr, 0);
            shutdown(sockFd_, SHUT_RDWR);
        }
        if (rxThread_.joinable()) {
            rxThread_.join();
        }
        if (sockFd_ >= 0) {
            close(sockFd_);
            sockFd_ = -1;
        }
        if (ringMap_ != nullptr && ringMap_ != MAP_FAILED) {
            munmap(const_cast<uint8_t *>(ringMap_), ringTotalBytes_);
            ringMap_ = nullptr;
        }
        if (ringFd_ >= 0) {
            close(ringFd_);
            ringFd_ = -1;
        }
        ringTotalBytes_ = 0;
        ringSlotBytes_ = 0;
        ringSlotCount_ = 0;
        bridgeHwW_ = 0;
        bridgeHwH_ = 0;
        streamRunning_ = false;
    }

    void FrameLoop()
    {
        uint8_t payload[HOA_CAM_MAX_PAYLOAD];
        uint32_t ctrlSeq = 10u;
        while (!stopFlag_.load()) {
            /* Seamless optical lens switch when zoom crosses UW (0.90/0.96x) or Tele (2.85/3.00x) */
            int32_t wantHw = desiredHwCamIndex_.load();
            if (wantHw != activeHwCamIndex_) {
                if (!SwitchBridgeLensInLoop(wantHw)) break;
            }

            int fd = sockFd_;
            if (fd < 0) break;

            /* Advance any active in-lens smooth zoom Bezier curve before pushing ISP zoom */
            {
                std::lock_guard<std::mutex> zlk(zoomCurveMu_);
                if (!zoomCurve_.empty()) {
                    uint64_t elapsed = MonotonicMs() - zoomCurveStartMs_;
                    while (zoomCurveIdx_ + 1u < zoomCurve_.size() &&
                           zoomCurve_[zoomCurveIdx_ + 1u].delayMs <= elapsed) {
                        zoomCurveIdx_++;
                    }
                    float stepZ = zoomCurve_[zoomCurveIdx_].zoom;
                    int32_t dummyHw = activeHwCamIndex_;
                    float stepDigital = 1.0f;
                    uint32_t stepZx100 = 100u;
                    ResolveLensAndIspZoom(stepZ, activeHwCamIndex_, dummyHw, stepDigital, stepZx100);
                    digitalZoom_.store(stepDigital);
                    desiredBridgeZoomX100_.store(stepZx100);
                    if (zoomCurveIdx_ + 1u >= zoomCurve_.size()) {
                        zoomCurve_.clear();
                        zoomCurveIdx_ = 0u;
                    }
                }
            }

            /* Push live Qualcomm Spectra ISP hardware zoom changes inline (zero stream restart!) */
            uint32_t wantZ = desiredBridgeZoomX100_.load();
            if (wantZ != sentBridgeZoomX100_) {
                HoaCamSetZoomReq zreq = { wantZ, 0u };
                if (hoa_cam_send_msg(fd, HCAM_CMD_SET_ZOOM, ++ctrlSeq, &zreq, sizeof(zreq)) == 0) {
                    sentBridgeZoomX100_ = wantZ;
                }
            }

            /* Push live Qualcomm Spectra ISP 3A (AF/AE/EV) & target FPS range changes inline */
            {
                HoaCamSet3AReq pending3a;
                uint32_t want3aGen = 0u;
                {
                    std::lock_guard<std::mutex> lk(ctrl3aMu_);
                    want3aGen = ctrl3aGen_;
                    if (want3aGen != sentCtrl3aGen_) {
                        pending3a = ctrl3a_;
                        if (ctrl3a_.flags & HCAM_3A_FLAG_AF_TRIGGER) {
                            ctrl3a_.af_trigger = 0u;
                        }
                    }
                }
                if (want3aGen != sentCtrl3aGen_ && pending3a.flags != 0u) {
                    if (hoa_cam_send_msg(fd, HCAM_CMD_SET_3A, ++ctrlSeq, &pending3a, sizeof(pending3a)) == 0) {
                        sentCtrl3aGen_ = want3aGen;
                    }
                }
            }

            struct pollfd pfd;
            pfd.fd = fd;
            pfd.events = POLLIN;
            pfd.revents = 0;
            int prc = poll(&pfd, 1, 100);
            if (prc == 0) continue;
            if (prc < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (pfd.revents & (POLLHUP | POLLERR | POLLNVAL)) break;

            HoaCamMsgHdr hdr;
            if (hoa_cam_recv_msg(fd, &hdr, payload, sizeof(payload)) != 0) break;
            if (hdr.type == HCAM_EV_ACK && hdr.payload_len == sizeof(HoaCamAck)) {
                HoaCamAck ack;
                std::memcpy(&ack, payload, sizeof(ack));
                if (ack.cmd_type == HCAM_CMD_SET_ZOOM) {
                    bridgeZoomApplied_ = (ack.status == 0);
                }
                continue;
            }
            if (hdr.type != HCAM_EV_FRAME_READY || hdr.payload_len != sizeof(HoaCamFrameReady)) {
                continue;
            }
            HoaCamFrameReady fr;
            std::memcpy(&fr, payload, sizeof(fr));
            if (fr.slot_index >= ringSlotCount_ || !ringMap_) continue;
            if (fr.mean_y_x100 > 0u) {
                lastMeanYX100_.store(fr.mean_y_x100);
            }
            const uint8_t *slotPtr = ringMap_ + static_cast<size_t>(fr.slot_index) * ringSlotBytes_;
            /* When Qualcomm ISP already zoomed the sensor natively, avoid double-cropping on CPU. */
            float curDigitalZoom = bridgeZoomApplied_ ? 1.0f : digitalZoom_.load();

            /* Collect snapshot of active targets & push buffers without holding mu_ across IPC */
            struct Target {
                int32_t captureId;
                int32_t streamId;
                int32_t fmt;
                int32_t w;
                int32_t h;
                bool encodeJpeg;
                bool isStreaming;
                bool enableShutter;
                int32_t jpegQuality;
                int32_t jpegOrientation;
                bool mirror;
                std::vector<int32_t> capStreamIds;
                sptr<Surface> surface;
                sptr<Surface> thumbSurface;
                int32_t thumbFmt;
                int32_t thumbW;
                int32_t thumbH;
                bool *loggedLayoutPtr;
            };
            std::vector<Target> streamTargets;
            std::vector<Target> stillTargets;
            std::vector<std::pair<int32_t, std::vector<int32_t>>> startedNotifs;
            std::vector<std::pair<int32_t, std::vector<int32_t>>> shutterNotifs;
            bool endFlashStrobe = false;

            {
                std::lock_guard<std::mutex> lk(mu_);
                std::vector<int32_t> doneSingleIds;
                for (auto &ckv : captures_) {
                    auto &cap = ckv.second;
                    if (!cap.isStreaming && cap.waitFrames > 0) {
                        cap.waitFrames--;
                        continue;
                    }
                    bool deliveredAny = false;
                    for (int32_t sid : cap.streamIds) {
                        auto sit = streams_.find(sid);
                        if (sit != streams_.end() && sit->second.surface != nullptr) {
                            const auto &sinfo = sit->second.info;
                            bool isJpeg = (sinfo.encodeType_ == ENCODE_TYPE_JPEG) ||
                                          (sinfo.format_ == HOA_PIXEL_FMT_BLOB) ||
                                          (sinfo.format_ == OHOS_CAMERA_FORMAT_JPEG);
                            int32_t reqFmt = sinfo.format_ > 0 ? sinfo.format_ : HOA_PIXEL_FMT_YCRCB_420_SP;
                            if (reqFmt == OHOS_CAMERA_FORMAT_JPEG) reqFmt = HOA_PIXEL_FMT_YCRCB_420_SP;
                            Target tgt{
                                cap.captureId,
                                sid,
                                reqFmt,
                                sinfo.width_ > 0 ? sinfo.width_ : static_cast<int32_t>(fr.width),
                                sinfo.height_ > 0 ? sinfo.height_ : static_cast<int32_t>(fr.height),
                                isJpeg,
                                cap.isStreaming,
                                cap.enableShutter,
                                cap.jpegQuality,
                                cap.jpegOrientation,
                                cap.mirror,
                                cap.streamIds,
                                sit->second.surface,
                                sit->second.thumbSurface,
                                sit->second.thumbFmt,
                                sit->second.thumbW,
                                sit->second.thumbH,
                                &sit->second.loggedLayout
                            };
                            if (!cap.isStreaming) {
                                stillTargets.push_back(std::move(tgt));
                            } else {
                                streamTargets.push_back(std::move(tgt));
                            }
                            deliveredAny = true;
                        }
                    }
                    if (deliveredAny) {
                        cap.framesDelivered++;
                        if (cap.isStreaming && !cap.startedSent) {
                            cap.startedSent = true;
                            startedNotifs.emplace_back(cap.captureId, cap.streamIds);
                        }
                        if (cap.isStreaming && cap.enableShutter) {
                            shutterNotifs.emplace_back(cap.captureId, cap.streamIds);
                        }
                        if (!cap.isStreaming) {
                            if (cap.firedFlash) endFlashStrobe = true;
                            doneSingleIds.push_back(cap.captureId);
                        }
                    }
                }
                for (int32_t cid : doneSingleIds) {
                    captures_.erase(cid);
                }
            }
            if (endFlashStrobe) {
                SetFlashFire(false);
            }

            /* 1. Deliver live PREVIEW / VIDEO streaming frames synchronously (fast < 1.5ms) */
            for (const auto &t : streamTargets) {
                auto *ps = static_cast<ProducerSurface *>(t.surface.GetRefPtr());
                sptr<SurfaceBuffer> sbuf;
                int32_t fence = -1;
                BufferRequestConfig rcfg;
                std::memset(&rcfg, 0, sizeof(rcfg));
                rcfg.width = t.w;
                rcfg.height = t.h;
                rcfg.strideAlignment = 8;
                rcfg.format = t.fmt;
                rcfg.usage = HOA_BUF_USAGE_CPU_READ | HOA_BUF_USAGE_CPU_WRITE | HOA_BUF_USAGE_MEM_DMA;
                rcfg.timeout = 0;
                rcfg.colorGamut = GRAPHIC_COLOR_GAMUT_SRGB;
                rcfg.transform = GRAPHIC_ROTATE_NONE;

                GSError grc = ps->RequestBuffer(sbuf, fence, rcfg);
                if (grc != 0 || sbuf == nullptr) {
                    if (fence >= 0) close(fence);
                    continue;
                }
                WaitFenceAndClose(fence);

                auto *impl = static_cast<SurfaceBufferImpl *>(sbuf.GetRefPtr());
                uint32_t writtenBytes = 0;
                if (WriteFrameToSurfaceBuffer(impl, slotPtr, fr.width, fr.height, fr.data_bytes,
                                              t.fmt, false, t.jpegQuality, t.jpegOrientation,
                                              curDigitalZoom, t.w, t.h, &writtenBytes,
                                              t.loggedLayoutPtr)) {
                    sptr<BufferExtraData> extra = impl->GetExtraData();
                    if (extra != nullptr) {
                        auto *ex = static_cast<BufferExtraDataImpl *>(extra.GetRefPtr());
                        ex->ExtraSet("captureId", t.captureId);
                        ex->ExtraSet("streamId", t.streamId);
                        ex->ExtraSet("dataSize", static_cast<int32_t>(writtenBytes));
                        ex->ExtraSet("dataWidth", t.w);
                        ex->ExtraSet("dataHeight", t.h);
                        ex->ExtraSet("timeStamp", static_cast<int64_t>(fr.timestamp_ns));
                    }
                    BufferFlushConfig fcfg;
                    std::memset(&fcfg, 0, sizeof(fcfg));
                    fcfg.damage = Rect{ 0, 0, t.w, t.h };
                    fcfg.timestamp = static_cast<int64_t>(fr.timestamp_ns);
                    fcfg.desiredPresentTimestamp = 0;
                    ps->FlushBuffer(sbuf, -1, fcfg);
                }
            }

            /* Fire V1.0 OnCaptureStarted on first flushed streaming frame (unlocks frameStart!) */
            if (!startedNotifs.empty() && cb_ != nullptr) {
                sptr<IStreamOperatorCallback> cb10 = cb_;
                std::thread([cb10, startedNotifs]() {
                    for (const auto &sn : startedNotifs) {
                        HDF_LOGW("Firing V1.0 OnCaptureStarted capId=%{public}d streams=%{public}zu",
                                 sn.first, sn.second.size());
                        cb10->OnCaptureStarted(sn.first, sn.second);
                    }
                }).detach();
            }

            if (!shutterNotifs.empty() && cb_ != nullptr) {
                sptr<IStreamOperatorCallback> cb10 = cb_;
                uint64_t tsNs = fr.timestamp_ns;
                std::thread([cb10, shutterNotifs, tsNs]() {
                    for (const auto &sn : shutterNotifs) {
                        cb10->OnFrameShutter(sn.first, sn.second, tsNs);
                    }
                }).detach();
            }

            /* 2. Deliver single-shot STILL_CAPTURE on a detached worker thread so preview never stutters */
            if (!stillTargets.empty()) {
                auto snap = std::make_shared<std::vector<uint8_t>>(slotPtr, slotPtr + fr.data_bytes);
                uint32_t fw = fr.width, fh = fr.height, fb = fr.data_bytes;
                uint64_t fts = fr.timestamp_ns;
                sptr<IStreamOperatorCallback> cb10 = cb_;
                std::thread([snap, fw, fh, fb, fts, curDigitalZoom, cb10, stillTargets]() {
                    for (const auto &t : stillTargets) {
                        /* Unique int64_t imageId matching CameraServerPhotoProxy::GetServerPhotoProxyInfo
                         * (which reads "imageId" via BufferExtraData::ExtraGet(string, int64_t&)!). */
                        int64_t imageId = static_cast<int64_t>(fts / 1000000ULL) * 1000LL +
                                          static_cast<int64_t>(t.captureId & 0x3FF);
                        if (imageId <= 0) imageId = static_cast<int64_t>(t.captureId > 0 ? t.captureId : 1);
                        int64_t capTimeMs = static_cast<int64_t>(fts / 1000000ULL);

                        /* When no QuickThumbnail stream is attached (e.g., Rear Night mode=4),
                         * camera_service takes PhotoAssetProxy::DealWithLowQualityPhoto(), which
                         * treats deferredImageFormat==0 as RGBA_8888 (corrupting raw NV21 into
                         * 4-column stripes) and deferredImageFormat==1 as direct JPEG (SaveImage).
                         * Encode upright EXIF-tagged JPEG directly whenever thumbSurface is absent. */
                        bool useJpeg = t.encodeJpeg || (t.thumbSurface == nullptr);
                        int32_t stillRot = (!useJpeg) ? (((t.jpegOrientation % 360) + 360) % 360) : 0;
                        if (stillRot != 90 && stillRot != 180 && stillRot != 270) stillRot = 0;
                        bool swapStillDims = (stillRot == 90 || stillRot == 270);
                        int32_t stillOutW = swapStillDims ? t.h : t.w;
                        int32_t stillOutH = swapStillDims ? t.w : t.h;

                        /* 2a. Deliver QuickThumbnail FIRST on EXTENDED_STREAM_INFO_QUICK_THUMBNAIL
                         * surface so HStreamCapture::OnThumbnailAvailable() creates & updates the
                         * MediaLibrary PhotoAssetProxy before full JPEG completes!
                         * Rotate pixels upright in-buffer (384x512 for portrait, 512x384 for
                         * landscape; both multiples of 64x32 so QTI Gralloc 4 has ZERO padding). */
                        if (t.thumbSurface != nullptr) {
                            int32_t baseW = (t.thumbW > 0) ? ((t.thumbW + 63) & ~63) : 512;
                            int32_t rawBaseH = (t.thumbH > 0) ? t.thumbH
                                : ((t.w > 0 && t.h > 0) ? static_cast<int32_t>((static_cast<int64_t>(baseW) * t.h) / t.w) : 384);
                            if (rawBaseH < 256) rawBaseH = 256;
                            if (rawBaseH > 512) rawBaseH = 512;
                            int32_t baseH = (rawBaseH + 63) & ~63;
                            int32_t tw = swapStillDims ? baseH : baseW;
                            int32_t th = swapStillDims ? baseW : baseH;

                            auto *tps = static_cast<ProducerSurface *>(t.thumbSurface.GetRefPtr());
                            sptr<SurfaceBuffer> tbuf;
                            int32_t tfence = -1;
                            BufferRequestConfig trcfg;
                            std::memset(&trcfg, 0, sizeof(trcfg));
                            trcfg.width = tw;
                            trcfg.height = th;
                            trcfg.strideAlignment = 8;
                            trcfg.format = (t.thumbFmt > 0) ? t.thumbFmt : HOA_PIXEL_FMT_YCBCR_420_SP;
                            trcfg.usage = HOA_BUF_USAGE_CPU_READ | HOA_BUF_USAGE_CPU_WRITE | HOA_BUF_USAGE_MEM_DMA;
                            trcfg.timeout = 1000;
                            trcfg.colorGamut = GRAPHIC_COLOR_GAMUT_SRGB;
                            trcfg.transform = GRAPHIC_ROTATE_NONE;

                            GSError tgrc = tps->RequestBuffer(tbuf, tfence, trcfg);
                            if ((tgrc != 0 || tbuf == nullptr) && trcfg.format != HOA_PIXEL_FMT_YCBCR_420_SP) {
                                if (tfence >= 0) { close(tfence); tfence = -1; }
                                trcfg.format = HOA_PIXEL_FMT_YCBCR_420_SP;
                                tgrc = tps->RequestBuffer(tbuf, tfence, trcfg);
                            }
                            if (tgrc == 0 && tbuf != nullptr) {
                                WaitFenceAndClose(tfence);
                                auto *timpl = static_cast<SurfaceBufferImpl *>(tbuf.GetRefPtr());
                                uint32_t twritten = 0;
                                bool tok = WriteFrameToSurfaceBuffer(
                                    timpl, snap->data(), fw, fh, fb, trcfg.format, false,
                                    t.jpegQuality, 0, curDigitalZoom,
                                    tw, th, &twritten, nullptr, stillRot, t.mirror);
                                if (tok) {
                                    sptr<BufferExtraData> tex = timpl->GetExtraData();
                                    if (tex != nullptr) {
                                        auto *ex = static_cast<BufferExtraDataImpl *>(tex.GetRefPtr());
                                        ex->ExtraSet("captureId", t.captureId);
                                        ex->ExtraSet("streamId", t.streamId);
                                        ex->ExtraSet("imageId", imageId);
                                        ex->ExtraSet("imageCount", static_cast<int32_t>(1));
                                        ex->ExtraSet("dataSize", static_cast<int32_t>(twritten));
                                        ex->ExtraSet("dataWidth", tw);
                                        ex->ExtraSet("dataHeight", th);
                                        ex->ExtraSet("dataStride", timpl->GetStride());
                                        ex->ExtraSet("timeStamp", static_cast<int64_t>(fts));
                                        ex->ExtraSet("captureTime", capTimeMs);
                                        ex->ExtraSet("dataRotation", static_cast<int32_t>(0));
                                        ex->ExtraSet("isDegradedImage", static_cast<int32_t>(0));
                                        ex->ExtraSet("deferredProcessingType", static_cast<int32_t>(0));
                                        ex->ExtraSet("deferredImageFormat", static_cast<int32_t>(0));
                                        ex->ExtraSet("localImageEnhanceFlag", static_cast<int32_t>(0));
                                        ex->ExtraSet("cloudImageEnhanceFlag", static_cast<int32_t>(0));
                                        /* HMOS 7 ThumbnailBufferConsumer::ExecuteOnBufferAvailable() checks
                                         * GetBurstSequenceId() == -1 (cmn w19, #1; b.eq) for single-shot
                                         * photos; any >= 0 value skips thumbnail & stalls ProcessPhotoProxy! */
                                        ex->ExtraSet("burstSequenceId", static_cast<int32_t>(-1));
                                    }
                                    BufferFlushConfig tfcfg;
                                    std::memset(&tfcfg, 0, sizeof(tfcfg));
                                    tfcfg.damage = Rect{ 0, 0, tw, th };
                                    tfcfg.timestamp = static_cast<int64_t>(fts);
                                    tfcfg.desiredPresentTimestamp = 0;
                                    GSError tfrc = tps->FlushBuffer(tbuf, -1, tfcfg);
                                    HDF_LOGW("QuickThumb flushed cap=%{public}d imgId=%{public}lld %{public}dx%{public}d stride=%{public}d fmt=%{public}d rot=%{public}d bytes=%{public}u frc=%{public}d",
                                             t.captureId, static_cast<long long>(imageId), tw, th,
                                             timpl->GetStride(), trcfg.format, stillRot, twritten, tfrc);
                                }
                            } else {
                                HDF_LOGE("QuickThumb RequestBuffer failed cap=%{public}d fmt=%{public}d rc=%{public}d",
                                         t.captureId, trcfg.format, tgrc);
                                if (tfence >= 0) close(tfence);
                            }
                        }

                        /* 2b. Deliver full-resolution still capture (JPEG or upright rotated DMA YUV) */
                        auto *ps = static_cast<ProducerSurface *>(t.surface.GetRefPtr());
                        sptr<SurfaceBuffer> sbuf;
                        int32_t fence = -1;
                        BufferRequestConfig rcfg;
                        std::memset(&rcfg, 0, sizeof(rcfg));
                        rcfg.width = stillOutW;
                        rcfg.height = stillOutH;
                        rcfg.strideAlignment = 8;
                        rcfg.format = t.fmt;
                        rcfg.usage = HOA_BUF_USAGE_CPU_READ | HOA_BUF_USAGE_CPU_WRITE | HOA_BUF_USAGE_MEM_DMA;
                        rcfg.timeout = 1000;
                        rcfg.colorGamut = GRAPHIC_COLOR_GAMUT_SRGB;
                        rcfg.transform = GRAPHIC_ROTATE_NONE;

                        GSError grc = ps->RequestBuffer(sbuf, fence, rcfg);
                        if ((grc != 0 || sbuf == nullptr) && rcfg.format != HOA_PIXEL_FMT_YCRCB_420_SP) {
                            if (fence >= 0) { close(fence); fence = -1; }
                            rcfg.format = HOA_PIXEL_FMT_YCRCB_420_SP;
                            grc = ps->RequestBuffer(sbuf, fence, rcfg);
                        }
                        if (grc != 0 || sbuf == nullptr) {
                            HDF_LOGE("Still RequestBuffer failed cap=%{public}d fmt=%{public}d rc=%{public}d",
                                     t.captureId, t.fmt, grc);
                            if (fence >= 0) close(fence);
                            continue;
                        }
                        WaitFenceAndClose(fence);

                        auto *impl = static_cast<SurfaceBufferImpl *>(sbuf.GetRefPtr());
                        uint32_t writtenBytes = 0;
                        bool ok = WriteFrameToSurfaceBuffer(
                            impl, snap->data(), fw, fh, fb, rcfg.format, useJpeg,
                            t.jpegQuality, t.jpegOrientation, curDigitalZoom,
                            stillOutW, stillOutH, &writtenBytes, nullptr, stillRot, t.mirror);
                        if (ok) {
                            sptr<BufferExtraData> extra = impl->GetExtraData();
                            if (extra != nullptr) {
                                auto *ex = static_cast<BufferExtraDataImpl *>(extra.GetRefPtr());
                                ex->ExtraSet("captureId", t.captureId);
                                ex->ExtraSet("streamId", t.streamId);
                                ex->ExtraSet("imageId", imageId);
                                ex->ExtraSet("imageCount", static_cast<int32_t>(1));
                                ex->ExtraSet("dataSize", static_cast<int32_t>(writtenBytes));
                                ex->ExtraSet("dataWidth", stillOutW);
                                ex->ExtraSet("dataHeight", stillOutH);
                                ex->ExtraSet("dataStride", impl->GetStride());
                                ex->ExtraSet("timeStamp", static_cast<int64_t>(fts));
                                ex->ExtraSet("captureTime", capTimeMs);
                                ex->ExtraSet("dataRotation", static_cast<int32_t>(useJpeg ? t.jpegOrientation : 0));
                                ex->ExtraSet("isDegradedImage", static_cast<int32_t>(0));
                                ex->ExtraSet("deferredProcessingType", static_cast<int32_t>(0));
                                ex->ExtraSet("deferredImageFormat", static_cast<int32_t>(useJpeg ? 1 : 0));
                                ex->ExtraSet("localImageEnhanceFlag", static_cast<int32_t>(0));
                                ex->ExtraSet("cloudImageEnhanceFlag", static_cast<int32_t>(0));
                                /* Single-shot capture MUST set burstSequenceId == -1 so
                                 * PhotoAssetBufferConsumer uses raw captureId (not (id<<16)|seq). */
                                ex->ExtraSet("burstSequenceId", static_cast<int32_t>(-1));
                            }
                            BufferFlushConfig fcfg;
                            std::memset(&fcfg, 0, sizeof(fcfg));
                            fcfg.damage = Rect{ 0, 0, stillOutW, stillOutH };
                            fcfg.timestamp = static_cast<int64_t>(fts);
                            fcfg.desiredPresentTimestamp = 0;
                            GSError frc = ps->FlushBuffer(sbuf, -1, fcfg);
                            HDF_LOGW("Still capture flushed cap=%{public}d imgId=%{public}lld %{public}dx%{public}d jpeg=%{public}d bytes=%{public}u ori=%{public}d rot=%{public}d mir=%{public}d zoom=%{public}.2fx frc=%{public}d",
                                     t.captureId, static_cast<long long>(imageId), stillOutW, stillOutH,
                                     useJpeg ? 1 : 0, writtenBytes,
                                     t.jpegOrientation, stillRot, t.mirror ? 1 : 0,
                                     static_cast<double>(curDigitalZoom), frc);
                        }
                        if (cb10 != nullptr) {
                            if (t.enableShutter) {
                                cb10->OnFrameShutter(t.captureId, t.capStreamIds, fts);
                            }
                            std::vector<CaptureEndedInfo> eis;
                            for (int32_t sid : t.capStreamIds) {
                                eis.push_back(CaptureEndedInfo{ sid, ok ? 1 : 0 });
                            }
                            cb10->OnCaptureEnded(t.captureId, eis);
                        }
                    }
                }).detach();
            }
        }
    }

    uint32_t camIndex_;
    uint32_t sensorOrientation_;
    bool isFront_ = false;
    bool hasFlash_ = false;
    HoaLensMap lensMap_;
    sptr<IStreamOperatorCallback> cb_;
    sptr<CamV12::IStreamOperatorCallback> cbV12_;

    std::mutex mu_;
    std::map<int32_t, HoaStream> streams_;
    std::map<int32_t, HoaActiveCapture> captures_;
    bool committed_ = false;

    std::atomic<bool> defaultMirror_{ false };
    std::atomic<uint8_t> flashMode_{ HCAM_FLASH_CLOSE };
    std::atomic<uint32_t> lastMeanYX100_{ 8000u };
    std::atomic<float> requestedZoom_{ 1.0f };
    std::atomic<float> digitalZoom_{ 1.0f };
    std::atomic<uint32_t> desiredBridgeZoomX100_{ 100u };
    std::atomic<int32_t> activeHwCamIndex_{ 0 };
    std::atomic<int32_t> desiredHwCamIndex_{ 0 };

    std::mutex zoomCurveMu_;
    std::vector<HoaZoomCurveStep> zoomCurve_;
    uint64_t zoomCurveStartMs_ = 0ULL;
    size_t zoomCurveIdx_ = 0u;

    std::mutex ctrl3aMu_;
    HoaCamSet3AReq ctrl3a_{};
    uint32_t ctrl3aGen_ = 0u;
    uint32_t sentCtrl3aGen_ = 0u;

    std::mutex bridgeMu_;
    int sockFd_ = -1;
    int ringFd_ = -1;
    const uint8_t *ringMap_ = nullptr;
    size_t ringTotalBytes_ = 0;
    uint32_t ringSlotBytes_ = 0;
    uint32_t ringSlotCount_ = 0;
    uint32_t bridgeHwW_ = 0;
    uint32_t bridgeHwH_ = 0;
    uint32_t sentBridgeZoomX100_ = 100u;
    bool bridgeZoomApplied_ = true;
    bool streamRunning_ = false;
    std::atomic<bool> stopFlag_{ true };
    std::thread rxThread_;
};

/* ---------- ICameraDevice implementation ---------- */

class HoaCameraDevice : public CamV12::ICameraDevice {
public:
    HoaCameraDevice(uint32_t camIndex, uint32_t sensorOrientation,
                    bool isFront, bool hasFlash,
                    const HoaLensMap &lensMap, const sptr<ICameraDeviceCallback> &cb)
        : camIndex_(camIndex), sensorOrientation_(sensorOrientation),
          isFront_(isFront), hasFlash_(hasFlash),
          lensMap_(lensMap), cb_(cb),
          pendingMirror_(isFront) {}

    ~HoaCameraDevice() override
    {
        Close();
    }

    int32_t GetStreamOperator(const sptr<IStreamOperatorCallback> &callbackObj,
                              sptr<IStreamOperator> &streamOperator) override
    {
        if (callbackObj == nullptr) return INVALID_ARGUMENT;
        std::lock_guard<std::mutex> lk(mu_);
        if (closed_) return CAMERA_CLOSED;
        if (op_ == nullptr) {
            op_ = new HoaStreamOperator(camIndex_, sensorOrientation_, isFront_, hasFlash_,
                                        lensMap_, callbackObj, nullptr);
            op_->SetZoomRatio(pendingZoom_);
            op_->SetDefaultMirror(pendingMirror_);
            if (pending3a_.flags != 0u) op_->Set3AControls(pending3a_);
        }
        streamOperator = op_;
        return CamRetCode::NO_ERROR;
    }

    int32_t GetStreamOperator_V1_1(const sptr<IStreamOperatorCallback> &callbackObj,
                                   sptr<CamV11::IStreamOperator> &streamOperator) override
    {
        if (callbackObj == nullptr) return INVALID_ARGUMENT;
        std::lock_guard<std::mutex> lk(mu_);
        if (closed_) return CAMERA_CLOSED;
        if (op_ == nullptr) {
            op_ = new HoaStreamOperator(camIndex_, sensorOrientation_, isFront_, hasFlash_,
                                        lensMap_, callbackObj, nullptr);
            op_->SetZoomRatio(pendingZoom_);
            op_->SetDefaultMirror(pendingMirror_);
            if (pending3a_.flags != 0u) op_->Set3AControls(pending3a_);
        }
        streamOperator = op_;
        return CamRetCode::NO_ERROR;
    }

    int32_t GetStreamOperator_V1_2(const sptr<CamV12::IStreamOperatorCallback> &callbackObj,
                                   sptr<CamV12::IStreamOperator> &streamOperator) override
    {
        if (callbackObj == nullptr) return INVALID_ARGUMENT;
        std::lock_guard<std::mutex> lk(mu_);
        if (closed_) return CAMERA_CLOSED;
        if (op_ == nullptr) {
            op_ = new HoaStreamOperator(camIndex_, sensorOrientation_, isFront_, hasFlash_,
                                        lensMap_, callbackObj, callbackObj);
            op_->SetZoomRatio(pendingZoom_);
            op_->SetDefaultMirror(pendingMirror_);
            if (pending3a_.flags != 0u) op_->Set3AControls(pending3a_);
        }
        streamOperator = op_;
        return CamRetCode::NO_ERROR;
    }

    int32_t GetDefaultSettings(std::vector<uint8_t> &settings) override
    {
        auto meta = std::make_shared<OHOS::Camera::CameraMetadata>(16, 512);
        if (meta && meta->isValid()) {
            uint8_t ae = 1, awb = 1, af = OHOS_CAMERA_FOCUS_MODE_CONTINUOUS_AUTO;
            uint8_t fl = OHOS_CAMERA_FLASH_MODE_CLOSE;
            uint8_t flState = hasFlash_ ? OHOS_CAMERA_FLASH_STATE_READY : OHOS_CAMERA_FLASH_STATE_UNAVAILABLE;
            float zoom = 1.0f;
            meta->addEntry(OHOS_CONTROL_AE_MODE, &ae, 1);
            meta->addEntry(OHOS_CONTROL_AWB_MODE, &awb, 1);
            meta->addEntry(OHOS_CONTROL_FOCUS_MODE, &af, 1);
            meta->addEntry(OHOS_CONTROL_FLASH_MODE, &fl, 1);
            meta->addEntry(OHOS_CONTROL_FLASH_STATE, &flState, 1);
            meta->addEntry(OHOS_CONTROL_ZOOM_RATIO, &zoom, 1);
            OHOS::Camera::MetadataUtils::ConvertMetadataToVec(meta, settings);
        }
        return CamRetCode::NO_ERROR;
    }

    int32_t GetStatus(const std::vector<uint8_t> &metaIn, std::vector<uint8_t> &metaOut) override
    {
        metaOut = metaIn;
        return CamRetCode::NO_ERROR;
    }

    int32_t Reset() override
    {
        sptr<HoaStreamOperator> oldOp;
        {
            std::lock_guard<std::mutex> lk(mu_);
            oldOp = op_;
            op_ = nullptr;
            pendingZoom_ = 1.0f;
            pendingMirror_ = isFront_;
            std::memset(&pending3a_, 0, sizeof(pending3a_));
        }
        if (oldOp != nullptr) {
            oldOp->CloseOperator();
        }
        return CamRetCode::NO_ERROR;
    }

    int32_t UpdateSettings(const std::vector<uint8_t> &settings) override
    {
        sptr<HoaStreamOperator> curOp;
        sptr<ICameraDeviceCallback> curCb;
        uint8_t curFocusMode = OHOS_CAMERA_FOCUS_MODE_CONTINUOUS_AUTO;
        bool hasFm = false, hasMir = false, mirVal = false, hasFl = false;
        uint8_t fmVal = 0, flVal = 0;
        ExtractFocusMirrorFlashFromMetaVec(settings, hasFm, fmVal, hasMir, mirVal, hasFl, flVal);
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (closed_) return CAMERA_CLOSED;
            lastSettings_ = settings;
            if (hasFm) focusMode_ = fmVal;
            if (hasMir) pendingMirror_ = mirVal;
            curFocusMode = focusMode_;
            curOp = op_;
            curCb = cb_;
        }
        if (hasMir && curOp != nullptr) {
            curOp->SetDefaultMirror(mirVal);
        }

        uint8_t flState = hasFlash_ ? OHOS_CAMERA_FLASH_STATE_READY : OHOS_CAMERA_FLASH_STATE_UNAVAILABLE;
        float z = 1.0f;
        std::vector<HoaZoomCurveStep> curve;
        if (ExtractZoomFromMetaVec(settings, z, &curve)) {
            {
                std::lock_guard<std::mutex> lk(mu_);
                pendingZoom_ = z;
            }
            if (curOp != nullptr) {
                z = curve.size() >= 2u ? curOp->SetSmoothZoomCurve(curve, z)
                                       : curOp->SetZoomRatio(z);
            }
            HDF_LOGW("UpdateSettings cam=%{public}u zoom=%{public}.2fx curve=%{public}zu",
                     camIndex_, static_cast<double>(z), curve.size());
            if (curCb != nullptr) {
                std::thread([curCb, z, curFocusMode, flState]() {
                    auto rmeta = std::make_shared<OHOS::Camera::CameraMetadata>(8, 256);
                    if (rmeta && rmeta->isValid()) {
                        uint32_t zx100 = static_cast<uint32_t>(z * 100.0f + 0.5f);
                        rmeta->addEntry(OHOS_STATUS_CAMERA_CURRENT_ZOOM_RATIO, &zx100, 1);
                        rmeta->addEntry(OHOS_CONTROL_ZOOM_RATIO, &z, 1);
                        rmeta->addEntry(OHOS_CONTROL_FOCUS_MODE, &curFocusMode, 1);
                        rmeta->addEntry(OHOS_CONTROL_FLASH_STATE, &flState, 1);
                        std::vector<uint8_t> rvec;
                        OHOS::Camera::MetadataUtils::ConvertMetadataToVec(rmeta, rvec);
                        if (!rvec.empty()) {
                            struct timespec ts;
                            clock_gettime(CLOCK_MONOTONIC, &ts);
                            uint64_t tns = static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL +
                                           static_cast<uint64_t>(ts.tv_nsec);
                            curCb->OnResult(tns, rvec);
                        }
                    }
                }).detach();
            }
        }

        HoaCamSet3AReq req3a;
        bool afTapped = false;
        if (Extract3AFromMetaVec(settings, req3a, afTapped)) {
            {
                std::lock_guard<std::mutex> lk(mu_);
                pending3a_ = req3a;
            }
            if (curOp != nullptr) {
                curOp->Set3AControls(req3a);
            }
            HDF_LOGW("UpdateSettings 3A cam=%{public}u flags=0x%{public}x af=%{public}u/%{public}u afPt=(%{public}d,%{public}d) aePt=(%{public}d,%{public}d) ev=%{public}d fl=%{public}u fps=[%{public}d,%{public}d]",
                     camIndex_, req3a.flags, req3a.af_mode, req3a.af_trigger,
                     req3a.af_x_pm, req3a.af_y_pm, req3a.ae_x_pm, req3a.ae_y_pm,
                     static_cast<int>(req3a.ae_comp), req3a.flash_mode, req3a.fps_min, req3a.fps_max);
            if ((afTapped || hasFl) && curCb != nullptr) {
                std::thread([curCb, afTapped, curFocusMode, flState]() {
                    usleep(afTapped ? 180000 : 10000);
                    auto rmeta = std::make_shared<OHOS::Camera::CameraMetadata>(8, 256);
                    if (rmeta && rmeta->isValid()) {
                        uint8_t fs = OHOS_CAMERA_FOCUS_STATE_FOCUSED;
                        uint8_t afs = OHOS_CAMERA_AF_STATE_FOCUSED_LOCKED;
                        uint8_t exs = OHOS_CAMERA_EXPOSURE_STATE_CONVERGED;
                        rmeta->addEntry(OHOS_CONTROL_FOCUS_MODE, &curFocusMode, 1);
                        rmeta->addEntry(OHOS_CONTROL_FOCUS_STATE, &fs, 1);
                        rmeta->addEntry(OHOS_CONTROL_AF_STATE, &afs, 1);
                        rmeta->addEntry(OHOS_CONTROL_EXPOSURE_STATE, &exs, 1);
                        rmeta->addEntry(OHOS_CONTROL_FLASH_STATE, &flState, 1);
                        std::vector<uint8_t> rvec;
                        OHOS::Camera::MetadataUtils::ConvertMetadataToVec(rmeta, rvec);
                        if (!rvec.empty()) {
                            struct timespec ts;
                            clock_gettime(CLOCK_MONOTONIC, &ts);
                            uint64_t tns = static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL +
                                           static_cast<uint64_t>(ts.tv_nsec);
                            curCb->OnResult(tns, rvec);
                        }
                    }
                }).detach();
            }
        }
        return CamRetCode::NO_ERROR;
    }

    int32_t SetResultMode(ResultCallbackMode mode) override
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (closed_) return CAMERA_CLOSED;
        resultMode_ = mode;
        return CamRetCode::NO_ERROR;
    }

    int32_t GetEnabledResults(std::vector<int32_t> &results) override
    {
        std::lock_guard<std::mutex> lk(mu_);
        results = enabledResults_;
        return CamRetCode::NO_ERROR;
    }

    int32_t EnableResult(const std::vector<int32_t> &results) override
    {
        std::lock_guard<std::mutex> lk(mu_);
        for (int32_t r : results) {
            if (std::find(enabledResults_.begin(), enabledResults_.end(), r) == enabledResults_.end()) {
                enabledResults_.push_back(r);
            }
        }
        return CamRetCode::NO_ERROR;
    }

    int32_t DisableResult(const std::vector<int32_t> &results) override
    {
        std::lock_guard<std::mutex> lk(mu_);
        for (int32_t r : results) {
            enabledResults_.erase(
                std::remove(enabledResults_.begin(), enabledResults_.end(), r),
                enabledResults_.end());
        }
        return CamRetCode::NO_ERROR;
    }

    int32_t Close() override
    {
        sptr<HoaStreamOperator> oldOp;
        {
            std::lock_guard<std::mutex> lk(mu_);
            closed_ = true;
            oldOp = op_;
            op_ = nullptr;
        }
        if (oldOp != nullptr) {
            oldOp->CloseOperator();
        }
        return CamRetCode::NO_ERROR;
    }

private:
    uint32_t camIndex_;
    uint32_t sensorOrientation_;
    bool isFront_ = false;
    bool hasFlash_ = false;
    HoaLensMap lensMap_;
    sptr<ICameraDeviceCallback> cb_;
    std::mutex mu_;
    bool closed_ = false;
    float pendingZoom_ = 1.0f;
    bool pendingMirror_ = false;
    uint8_t focusMode_ = OHOS_CAMERA_FOCUS_MODE_CONTINUOUS_AUTO;
    HoaCamSet3AReq pending3a_{};
    ResultCallbackMode resultMode_ = PER_FRAME;
    std::vector<int32_t> enabledResults_;
    std::vector<uint8_t> lastSettings_;
    sptr<HoaStreamOperator> op_;
};

/* ---------- ICameraHost implementation ---------- */

class HoaCameraHostImpl : public CamV12::ICameraHost {
public:
    HoaCameraHostImpl()
    {
        InitFallbackList();
    }

    int32_t SetCallback(const sptr<ICameraHostCallback> &callbackObj) override
    {
        bool needAsyncSync = false;
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (callbackObj != nullptr) {
                AddCallbackLocked(hostCbs_, callbackObj);
                if (!bridgeListed_ && !syncStarted_.exchange(true)) {
                    needAsyncSync = true;
                }
            }
        }
        HDF_LOGW("SetCallback(V1_0) registered total=%{public}zu asyncSync=%{public}d",
                 hostCbs_.size(), needAsyncSync ? 1 : 0);
        if (needAsyncSync) StartAsyncCameraSync();
        return CamRetCode::NO_ERROR;
    }

    int32_t SetCallback_V1_2(const sptr<CamV12::ICameraHostCallback> &callbackObj) override
    {
        bool needAsyncSync = false;
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (callbackObj != nullptr) {
                AddCallbackLocked(hostCbsV12_, callbackObj);
                AddCallbackLocked(hostCbs_, sptr<ICameraHostCallback>(callbackObj.GetRefPtr()));
                if (!bridgeListed_ && !syncStarted_.exchange(true)) {
                    needAsyncSync = true;
                }
            }
        }
        HDF_LOGW("SetCallback_V1_2 registered total12=%{public}zu asyncSync=%{public}d",
                 hostCbsV12_.size(), needAsyncSync ? 1 : 0);
        if (callbackObj != nullptr) {
            /* Never re-enter camera_service synchronously inside SetCallback_V1_2;
             * read latest torchOn_ after sleeping so rapid SetFlashlight_V1_2 cannot be clobbered. */
            sptr<HoaCameraHostImpl> self(this);
            std::thread([self, callbackObj]() {
                usleep(20000);
                bool latestTorch = false;
                {
                    std::lock_guard<std::mutex> lk(self->mu_);
                    latestTorch = self->torchOn_;
                }
                callbackObj->OnFlashlightStatus_V1_2(latestTorch ? FLASHLIGHT_ON : FLASHLIGHT_OFF);
            }).detach();
        }
        if (needAsyncSync) StartAsyncCameraSync();
        return CamRetCode::NO_ERROR;
    }

    int32_t GetCameraIds(std::vector<std::string> &cameraIds) override
    {
        RefreshCamerasFromBridge();
        std::lock_guard<std::mutex> lk(mu_);
        cameraIds.clear();
        for (uint32_t i = 0; i < cams_.count; i++) {
            cameraIds.emplace_back(cams_.cams[i].ohos_id);
        }
        HDF_LOGW("GetCameraIds returning %{public}zu cameras synced=%{public}d",
                 cameraIds.size(), bridgeListed_ ? 1 : 0);
        return CamRetCode::NO_ERROR;
    }

    int32_t GetCameraAbility(const std::string &cameraId,
                             std::vector<uint8_t> &cameraAbility) override
    {
        RefreshCamerasFromBridge();
        HoaCamInfo ci;
        if (!FindCamera(cameraId, ci)) {
            HDF_LOGE("GetCameraAbility: unknown cameraId=%{public}s", cameraId.c_str());
            return INVALID_ARGUMENT;
        }
        BuildCameraAbilityMetadata(ci, cameraAbility);
        HDF_LOGI("GetCameraAbility id=%{public}s bytes=%{public}zu flash=%{public}u",
                 cameraId.c_str(), cameraAbility.size(), ci.has_flash);
        return cameraAbility.empty() ? DEVICE_ERROR : CamRetCode::NO_ERROR;
    }

    int32_t OpenCamera(const std::string &cameraId,
                       const sptr<ICameraDeviceCallback> &callbackObj,
                       sptr<ICameraDevice> &device) override
    {
        sptr<CamV12::ICameraDevice> dev12;
        int32_t rc = OpenCamera_V1_2(cameraId, callbackObj, dev12);
        if (rc == CamRetCode::NO_ERROR) device = dev12;
        return rc;
    }

    int32_t OpenCamera_V1_1(const std::string &cameraId,
                            const sptr<ICameraDeviceCallback> &callbackObj,
                            sptr<CamV11::ICameraDevice> &device) override
    {
        sptr<CamV12::ICameraDevice> dev12;
        int32_t rc = OpenCamera_V1_2(cameraId, callbackObj, dev12);
        if (rc == CamRetCode::NO_ERROR) device = dev12;
        return rc;
    }

    int32_t OpenCamera_V1_2(const std::string &cameraId,
                            const sptr<ICameraDeviceCallback> &callbackObj,
                            sptr<CamV12::ICameraDevice> &device) override
    {
        if (callbackObj == nullptr) return INVALID_ARGUMENT;
        RefreshCamerasFromBridge();
        HoaCamInfo ci;
        if (!FindCamera(cameraId, ci)) {
            HDF_LOGE("OpenCamera_V1_2: unknown cameraId=%{public}s", cameraId.c_str());
            return INVALID_ARGUMENT;
        }
        HoaLensMap lmap = ComputeLensMap();
        device = new HoaCameraDevice(ci.index, ci.orientation,
                                     ci.facing == HCAM_FACING_FRONT,
                                     ci.has_flash != 0u,
                                     lmap, callbackObj);
        HDF_LOGW("OpenCamera_V1_2 id=%{public}s -> hw_idx=%{public}u ori=%{public}u front=%{public}d flash=%{public}u uw=%{public}d(%{public}.2f) tele=%{public}d(%{public}.2f)",
                 cameraId.c_str(), ci.index, ci.orientation,
                 ci.facing == HCAM_FACING_FRONT ? 1 : 0, ci.has_flash,
                 lmap.uwIdx, static_cast<double>(lmap.uwRatio),
                 lmap.teleIdx, static_cast<double>(lmap.teleRatio));
        return CamRetCode::NO_ERROR;
    }

    int32_t Prelaunch(const CamV11::PrelaunchConfig &config) override
    {
        (void)config;
        RefreshCamerasFromBridge();
        return CamRetCode::NO_ERROR;
    }

    int32_t PrelaunchWithOpMode(const CamV11::PrelaunchConfig &config, int32_t operationMode) override
    {
        (void)config;
        (void)operationMode;
        RefreshCamerasFromBridge();
        return CamRetCode::NO_ERROR;
    }

    int32_t PreCameraSwitch(const std::string &cameraId) override
    {
        (void)cameraId;
        return CamRetCode::NO_ERROR;
    }

    int32_t NotifyDeviceStateChangeInfo(int32_t notifyType, int32_t deviceState) override
    {
        (void)notifyType;
        (void)deviceState;
        return CamRetCode::NO_ERROR;
    }

    int32_t SetFlashlight(const std::string &cameraId, bool isEnable) override
    {
        RefreshCamerasFromBridge();
        HoaCamInfo ci;
        if (!FindCamera(cameraId, ci)) return INVALID_ARGUMENT;
        return ApplyTorchLevel(ci.index, cameraId, isEnable ? 500u : 0u);
    }

    int32_t SetFlashlight_V1_2(float level) override
    {
        RefreshCamerasFromBridge();
        uint32_t permille = 0u;
        if (level > 0.001f) {
            float cl = (level > 1.0f) ? 1.0f : level;
            permille = static_cast<uint32_t>(cl * 1000.0f + 0.5f);
            if (permille < 50u) permille = 50u;
            if (permille > 1000u) permille = 1000u;
        }
        std::string flashCamId = "lcam001";
        uint32_t flashCamIdx = 0u;
        {
            std::lock_guard<std::mutex> lk(mu_);
            for (uint32_t i = 0; i < cams_.count; i++) {
                if (cams_.cams[i].has_flash) {
                    flashCamIdx = cams_.cams[i].index;
                    flashCamId = cams_.cams[i].ohos_id;
                    break;
                }
            }
        }
        HDF_LOGW("SetFlashlight_V1_2 level=%{public}.2f -> permille=%{public}u cam=%{public}s",
                 static_cast<double>(level), permille, flashCamId.c_str());
        return ApplyTorchLevel(flashCamIdx, flashCamId, permille);
    }

private:
    int32_t ApplyTorchLevel(uint32_t camIdx, const std::string &cameraId, uint32_t permille)
    {
        int fd = ConnectBridgeSock();
        if (fd < 0) {
            HDF_LOGE("ApplyTorchLevel: bridge connect failed");
            return DEVICE_ERROR;
        }
        HoaCamSetTorchReq req = { camIdx, permille };
        int rc = hoa_cam_send_msg(fd, HCAM_CMD_SET_TORCH, 1, &req, sizeof(req));
        int status = -EIO;
        if (rc == 0) {
            HoaCamMsgHdr hdr;
            HoaCamAck ack;
            if (hoa_cam_recv_msg(fd, &hdr, &ack, sizeof(ack)) == 0 && hdr.type == HCAM_EV_ACK) {
                status = ack.status;
            }
        }
        close(fd);
        if (status == 0) {
            bool on = (permille > 0u);
            std::vector<sptr<CamV12::ICameraHostCallback>> cbs12;
            std::vector<sptr<ICameraHostCallback>> cbs10;
            {
                std::lock_guard<std::mutex> lk(mu_);
                torchOn_ = on;
                cbs12 = hostCbsV12_;
                cbs10 = hostCbs_;
            }
            FlashlightStatus fst = on ? FLASHLIGHT_ON : FLASHLIGHT_OFF;
            /* Dispatch asynchronously so camera_service SetTorchLevel returns before callback re-enters. */
            sptr<HoaCameraHostImpl> self(this);
            std::thread([self, cbs12, cbs10, cameraId, fst]() {
                usleep(5000);
                std::vector<const void *> dead;
                for (const auto &cb12 : cbs12) {
                    if (cb12 == nullptr) continue;
                    int32_t cbrc = cb12->OnFlashlightStatus_V1_2(fst);
                    if (cbrc != 0) dead.push_back(cb12.GetRefPtr());
                }
                for (const auto &cb10 : cbs10) {
                    if (cb10 == nullptr) continue;
                    bool isV12 = false;
                    for (const auto &cb12 : cbs12) {
                        if (cb12 != nullptr &&
                            static_cast<const ICameraHostCallback *>(cb12.GetRefPtr()) == cb10.GetRefPtr()) {
                            isV12 = true;
                            break;
                        }
                    }
                    if (!isV12) {
                        int32_t cbrc = cb10->OnFlashlightStatus(cameraId, fst);
                        if (cbrc != 0) dead.push_back(cb10.GetRefPtr());
                    }
                }
                if (!dead.empty()) self->PruneDeadCallbacks(dead);
            }).detach();
            return CamRetCode::NO_ERROR;
        }
        HDF_LOGE("ApplyTorchLevel failed status=%{public}d", status);
        return DEVICE_ERROR;
    }

    template <typename T>
    static void AddCallbackLocked(std::vector<sptr<T>> &vec, const sptr<T> &cb)
    {
        if (cb == nullptr) return;
        for (const auto &existing : vec) {
            if (existing.GetRefPtr() == cb.GetRefPtr()) return;
        }
        if (vec.size() >= 8) vec.erase(vec.begin());
        vec.push_back(cb);
    }

    void PruneDeadCallbacks(const std::vector<const void *> &dead)
    {
        std::lock_guard<std::mutex> lk(mu_);
        hostCbsV12_.erase(
            std::remove_if(hostCbsV12_.begin(), hostCbsV12_.end(),
                [&](const sptr<CamV12::ICameraHostCallback> &c) {
                    return c == nullptr ||
                        std::find(dead.begin(), dead.end(), static_cast<const void *>(c.GetRefPtr())) != dead.end();
                }),
            hostCbsV12_.end());
        hostCbs_.erase(
            std::remove_if(hostCbs_.begin(), hostCbs_.end(),
                [&](const sptr<ICameraHostCallback> &c) {
                    return c == nullptr ||
                        std::find(dead.begin(), dead.end(), static_cast<const void *>(c.GetRefPtr())) != dead.end();
                }),
            hostCbs_.end());
    }

    void StartAsyncCameraSync()
    {
        sptr<HoaCameraHostImpl> self(this);
        std::thread([self]() {
            for (int attempt = 0; attempt < 30; attempt++) {
                self->RefreshCamerasFromBridge();
                std::vector<std::string> extraIds;
                std::vector<sptr<ICameraHostCallback>> cbs;
                bool synced = false;
                {
                    std::lock_guard<std::mutex> lk(self->mu_);
                    synced = self->bridgeListed_;
                    cbs = self->hostCbs_;
                    if (synced && !cbs.empty()) {
                        for (uint32_t i = 2; i < self->cams_.count; i++) {
                            extraIds.emplace_back(self->cams_.cams[i].ohos_id);
                        }
                    }
                }
                if (synced) {
                    for (const auto &cb : cbs) {
                        if (cb == nullptr) continue;
                        for (const auto &cid : extraIds) {
                            cb->OnCameraStatus(cid, AVAILABLE);
                        }
                    }
                    break;
                }
                sleep(2);
            }
        }).detach();
    }
    void InitFallbackList()
    {
        std::memset(&cams_, 0, sizeof(cams_));
        cams_.count = 2;
        cams_.cams[0].index = 0;
        cams_.cams[0].facing = HCAM_FACING_BACK;
        cams_.cams[0].orientation = 90;
        cams_.cams[0].active_w = 4096;
        cams_.cams[0].active_h = 3072;
        cams_.cams[0].has_flash = 1;
        cams_.cams[0].hal_buf_mgr = 1;
        std::snprintf(cams_.cams[0].hw_id, sizeof(cams_.cams[0].hw_id), "device@1.1/internal/0");
        std::snprintf(cams_.cams[0].ohos_id, sizeof(cams_.cams[0].ohos_id), "lcam001");

        cams_.cams[1].index = 1;
        cams_.cams[1].facing = HCAM_FACING_FRONT;
        cams_.cams[1].orientation = 270;
        cams_.cams[1].active_w = 4160;
        cams_.cams[1].active_h = 3120;
        cams_.cams[1].has_flash = 0;
        cams_.cams[1].hal_buf_mgr = 1;
        std::snprintf(cams_.cams[1].hw_id, sizeof(cams_.cams[1].hw_id), "device@1.1/internal/1");
        std::snprintf(cams_.cams[1].ohos_id, sizeof(cams_.cams[1].ohos_id), "lcam002");
    }

    void RefreshCamerasFromBridge()
    {
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (bridgeListed_) return;
        }
        int fd = ConnectBridgeSock();
        if (fd < 0) return;

        HoaCamList list;
        std::memset(&list, 0, sizeof(list));
        bool ok = false;
        if (hoa_cam_send_msg(fd, HCAM_CMD_LIST_CAMERAS, 1, nullptr, 0) == 0) {
            HoaCamMsgHdr hdr;
            if (hoa_cam_recv_msg(fd, &hdr, &list, sizeof(list)) == 0 &&
                hdr.type == HCAM_EV_CAMERA_LIST &&
                hdr.payload_len == sizeof(HoaCamList) &&
                list.count > 0 && list.count <= HOA_CAM_MAX_CAMERAS) {
                ok = true;
            }
        }
        close(fd);
        if (ok) {
            std::lock_guard<std::mutex> lk(mu_);
            cams_ = list;
            bridgeListed_ = true;
            HDF_LOGW("Synced %{public}u hardware cameras from @hoa_camera_bridge", cams_.count);
            for (uint32_t i = 0; i < cams_.count; i++) {
                const auto &c = cams_.cams[i];
                HDF_LOGW("  cam[%{public}u] id=%{public}s facing=%{public}u ori=%{public}u %{public}ux%{public}u flash=%{public}u focal_x100=%{public}u",
                         c.index, c.ohos_id, c.facing, c.orientation,
                         c.active_w, c.active_h, c.has_flash, c.focal_x100);
            }
        }
    }

    HoaLensMap ComputeLensMap()
    {
        HoaLensMap m;
        std::lock_guard<std::mutex> lk(mu_);
        m.mainIdx = 0;
        if (cams_.count < 3) return m;
        uint32_t mainF = cams_.cams[0].focal_x100;
        if (mainF == 0u) return m;

        uint32_t bestUwF = mainF;
        uint32_t bestTeleF = mainF;
        for (uint32_t i = 1; i < cams_.count; i++) {
            const auto &c = cams_.cams[i];
            if (c.facing != HCAM_FACING_BACK || c.focal_x100 == 0u) continue;
            /* Ultra-wide: focal length clearly shorter than main (< 78%) */
            if (c.focal_x100 * 100u < mainF * 78u && c.focal_x100 < bestUwF) {
                bestUwF = c.focal_x100;
                m.uwIdx = static_cast<int32_t>(c.index);
            }
            /* Telephoto: focal length clearly longer than main (> 150%) */
            if (c.focal_x100 * 100u > mainF * 150u && c.focal_x100 > bestTeleF) {
                bestTeleF = c.focal_x100;
                m.teleIdx = static_cast<int32_t>(c.index);
            }
        }
        /* Smartphone sensors have different diagonals (Main 1/1.43", UW & Periscope 1/2.0"),
         * so use exact optical 35mm-equivalent magnification ratios (0.6x UW, 3.0x Tele). */
        if (m.uwIdx >= 0) m.uwRatio = 0.6f;
        if (m.teleIdx >= 0) m.teleRatio = 3.0f;
        return m;
    }

    bool FindCamera(const std::string &cameraId, HoaCamInfo &out)
    {
        std::lock_guard<std::mutex> lk(mu_);
        for (uint32_t i = 0; i < cams_.count; i++) {
            if (cameraId == cams_.cams[i].ohos_id || cameraId == cams_.cams[i].hw_id) {
                out = cams_.cams[i];
                return true;
            }
        }
        /* Accept numeric index alias ("0", "1") cleanly */
        if (cameraId.size() == 1 && cameraId[0] >= '0' && cameraId[0] <= '7') {
            uint32_t idx = static_cast<uint32_t>(cameraId[0] - '0');
            if (idx < cams_.count) {
                out = cams_.cams[idx];
                return true;
            }
        }
        return false;
    }

    std::mutex mu_;
    std::vector<sptr<ICameraHostCallback>> hostCbs_;
    std::vector<sptr<CamV12::ICameraHostCallback>> hostCbsV12_;
    HoaCamList cams_;
    bool bridgeListed_ = false;
    bool torchOn_ = false;
    std::atomic<bool> syncStarted_{ false };
};

/* ---------- UHDF Driver Entry (`libcamera_host_service_1.0.z.so`) ---------- */

struct HdfCameraHostHost {
    struct IDeviceIoService ioService;
    sptr<IRemoteObject> stub;

    HdfCameraHostHost()
    {
        ioService.object.objectId = 0;
        ioService.Open = nullptr;
        ioService.Release = nullptr;
        ioService.Dispatch = nullptr;
    }
};

static int32_t CameraHostDriverDispatch(struct HdfDeviceIoClient *client, int cmdId,
                                        struct HdfSBuf *data, struct HdfSBuf *reply)
{
    auto *host = CONTAINER_OF(client->device->service, struct HdfCameraHostHost, ioService);
    OHOS::MessageParcel *dataParcel = nullptr;
    OHOS::MessageParcel *replyParcel = nullptr;
    OHOS::MessageOption option;

    if (SbufToParcel(data, &dataParcel) != HDF_SUCCESS) {
        HDF_LOGE("%{public}s: invalid data sbuf", __func__);
        return HDF_ERR_INVALID_PARAM;
    }
    if (SbufToParcel(reply, &replyParcel) != HDF_SUCCESS) {
        HDF_LOGE("%{public}s: invalid reply sbuf", __func__);
        return HDF_ERR_INVALID_PARAM;
    }
    return host->stub->SendRequest(cmdId, *dataParcel, *replyParcel, option);
}

static int HdfCameraHostDriverInit(struct HdfDeviceObject *deviceObject)
{
    if (!HdfDeviceSetClass(deviceObject, DEVICE_CLASS_CAMERA)) {
        HDF_LOGE("HdfDeviceSetClass(DEVICE_CLASS_CAMERA) failed");
        return HDF_FAILURE;
    }
    HDF_LOGW("HdfCameraHostDriverInit ok (SM8650 pure Apache-2.0 V1.2, DEVICE_CLASS_CAMERA=0x40)");
    return HDF_SUCCESS;
}

static int HdfCameraHostDriverBind(struct HdfDeviceObject *deviceObject)
{
    HDF_LOGI("HdfCameraHostDriverBind enter");
    auto *host = new (std::nothrow) HdfCameraHostHost();
    if (host == nullptr) return HDF_FAILURE;

    host->ioService.Dispatch = CameraHostDriverDispatch;
    sptr<CamV12::ICameraHost> impl = new (std::nothrow) HoaCameraHostImpl();
    if (impl == nullptr) {
        delete host;
        return HDF_FAILURE;
    }

    host->stub = OHOS::HDI::ObjectCollector::GetInstance().GetOrNewObject(
        impl, CamV12::ICameraHost::GetDescriptor());
    if (host->stub == nullptr) {
        HDF_LOGE("ObjectCollector::GetOrNewObject(V1_2::ICameraHost) returned null");
        delete host;
        return HDF_FAILURE;
    }

    deviceObject->service = &host->ioService;
    HDF_LOGI("HdfCameraHostDriverBind success (V1_2)");
    return HDF_SUCCESS;
}

static void HdfCameraHostDriverRelease(struct HdfDeviceObject *deviceObject)
{
    HDF_LOGI("HdfCameraHostDriverRelease enter");
    if (deviceObject->service == nullptr) return;
    auto *host = CONTAINER_OF(deviceObject->service, struct HdfCameraHostHost, ioService);
    delete host;
    deviceObject->service = nullptr;
}

} // namespace

static struct HdfDriverEntry g_cameraHostDriverEntry = {
    .moduleVersion = 1,
    .moduleName = "camera_hdi_service",
    .Bind = HdfCameraHostDriverBind,
    .Init = HdfCameraHostDriverInit,
    .Release = HdfCameraHostDriverRelease,
};

#ifdef __cplusplus
extern "C" {
#endif
HDF_INIT(g_cameraHostDriverEntry);
#ifdef __cplusplus
}
#endif
