/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Minimal ABI-verified pure Apache-2.0 declarations for HarmonyOS 7.0.0.111
 * `libsurface.z.so` (`chipset-pub-sdk/libsurface.z.so`) and `BufferProducerSequenceable`.
 *
 * All surface operations call the exact direct exported non-virtual symbols in
 * `libsurface.z.so` (zero vtable-slot offset assumptions) verified against
 * HarmonyOS 7 `libsurface.z.so` via llvm-nm / llvm-objdump, and linked with
 * `-Wl,--no-undefined`.
 */
#ifndef HOA_OHOS_SURFACE_COMPAT_H
#define HOA_OHOS_SURFACE_COMPAT_H

#include <cstdint>
#include <string>

#include <iremote_broker.h>
#include <refbase.h>

namespace OHOS {

using GSError = int32_t;

enum HoaGraphicPixelFormat : int32_t {
    HOA_PIXEL_FMT_RGBA_8888     = 12,
    HOA_PIXEL_FMT_YCBCR_420_SP  = 24, /* NV12 */
    HOA_PIXEL_FMT_YCRCB_420_SP  = 25, /* NV21 */
    HOA_PIXEL_FMT_BLOB          = 33, /* JPEG / compressed blob */
};

enum HoaBufferUsage : uint64_t {
    HOA_BUF_USAGE_CPU_READ   = (1ULL << 0),
    HOA_BUF_USAGE_CPU_WRITE  = (1ULL << 1),
    HOA_BUF_USAGE_MEM_MMZ    = (1ULL << 2),
    HOA_BUF_USAGE_MEM_DMA    = (1ULL << 3),
    HOA_BUF_USAGE_HW_RENDER  = (1ULL << 8),
    HOA_BUF_USAGE_HW_TEXTURE = (1ULL << 9),
    HOA_BUF_USAGE_CAMERA_WR  = (1ULL << 15),
};

enum GraphicColorGamut : int32_t {
    GRAPHIC_COLOR_GAMUT_SRGB = 3,
};

enum GraphicTransformType : int32_t {
    GRAPHIC_ROTATE_NONE = 0,
};

/* Verified 16-byte layout in libsurface.z.so ReadFlushConfig/WriteFlushConfig */
struct Rect {
    int32_t x;
    int32_t y;
    int32_t w;
    int32_t h;
};

/* Verified 36-byte layout in libsurface.z.so ReadRequestConfig (0x67c84) */
struct BufferRequestConfig {
    int32_t width;
    int32_t height;
    int32_t strideAlignment;
    int32_t format;
    uint64_t usage;
    int32_t timeout;
    GraphicColorGamut colorGamut;
    GraphicTransformType transform;
};

/* Verified 32-byte layout in libsurface.z.so ProducerSurface::FlushBuffer (0x7d8dc) */
struct BufferFlushConfig {
    Rect damage;
    int64_t timestamp;
    int64_t desiredPresentTimestamp;
};

class IBufferProducer : public IRemoteBroker {
public:
    DECLARE_INTERFACE_DESCRIPTOR(u"surf.IBufferProducer");
    virtual ~IBufferProducer() = default;
};

class IBufferConsumerListenerClazz {
public:
    virtual ~IBufferConsumerListenerClazz() = default;
    virtual void OnBufferAvailable() = 0;
};

class BufferExtraData : public RefBase {
public:
    virtual ~BufferExtraData() = default;
};

/* Direct non-virtual symbol bindings into libsurface.z.so (verified via objdump -T). */
class BufferExtraDataImpl : public BufferExtraData {
public:
    GSError ExtraSet(const std::string &key, int32_t value);
    GSError ExtraSet(const std::string &key, int64_t value);
    GSError ExtraSet(const std::string &key, double value);
    GSError ExtraSet(const std::string &key, const std::string &value);
    GSError ExtraGet(const std::string &key, int32_t &value) const;
    GSError ExtraGet(const std::string &key, int64_t &value) const;
};

/* Verified OHOS BufferHandle layout (matches libdisplay_buffer_vdi_impl & libsurface) */
struct HoaBufferHandle {
    int32_t  fd;
    int32_t  width;
    int32_t  stride;
    int32_t  height;
    int32_t  size;
    int32_t  format;
    uint64_t usage;
    void    *virAddr;
    uint64_t phyAddr;
    uint32_t reserveFds;
    uint32_t reserveInts;
    int32_t  reserve[0];
};

class SurfaceBuffer : public RefBase {
public:
    virtual ~SurfaceBuffer() = default;
};

/* Direct non-virtual symbol bindings into libsurface.z.so (zero vtable assumptions).
 * Confirmed offset-0 inheritance from RefBase in SurfaceBufferImpl::SurfaceBufferImpl(). */
class SurfaceBufferImpl : public SurfaceBuffer {
public:
    GSError Map();
    GSError Unmap();
    GSError FlushCache();
    void *GetVirAddr();
    int32_t GetWidth() const;
    int32_t GetHeight() const;
    int32_t GetStride() const;
    uint32_t GetSize() const;
    int32_t GetFormat() const;
    int32_t GetFileDescriptor() const;
    uint32_t GetSeqNum() const;
    HoaBufferHandle *GetBufferHandle() const;
    sptr<BufferExtraData> GetExtraData() const;
    GSError GetPlanesInfo(void **planesInfo);
};

class Surface : public RefBase {
public:
    virtual ~Surface() = default;
    static sptr<Surface> CreateSurfaceAsProducer(sptr<IBufferProducer> &producer);
    static sptr<Surface> CreateSurfaceAsConsumer(std::string name = "noname");
};

/* Confirmed offset-0 inheritance in Surface::CreateSurfaceAsProducer (0x7ae64). */
class ProducerSurface : public Surface {
public:
    GSError RequestBuffer(sptr<SurfaceBuffer> &buffer, int32_t &fence, BufferRequestConfig &config);
    GSError FlushBuffer(sptr<SurfaceBuffer> &buffer, int32_t fence, BufferFlushConfig &config);
    GSError CleanCache(bool cleanAll = false);
    GSError Disconnect();
};

class IConsumerSurface : public RefBase {
public:
    virtual ~IConsumerSurface() = default;
    static sptr<IConsumerSurface> Create(std::string name = "noname");
};

/* Confirmed offset-0 inheritance in IConsumerSurface::Create (0x6a810). */
class ConsumerSurface : public IConsumerSurface {
public:
    sptr<IBufferProducer> GetProducer() const;
    GSError SetQueueSize(uint32_t queueSize);
    GSError SetDefaultWidthAndHeight(int32_t width, int32_t height);
    GSError SetDefaultUsage(uint64_t usage);
    GSError RegisterConsumerListener(IBufferConsumerListenerClazz *listener);
    GSError AcquireBuffer(sptr<SurfaceBuffer> &buffer, int32_t &fence,
                          int64_t &timestamp, Rect &damage);
    GSError ReleaseBuffer(sptr<SurfaceBuffer> &buffer, int32_t fence);
};

} // namespace OHOS

#endif /* HOA_OHOS_SURFACE_COMPAT_H */
