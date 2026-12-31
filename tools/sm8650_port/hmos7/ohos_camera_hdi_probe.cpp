/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * HarmonyOS 7 Camera HDI V1.0 end-to-end RAM probe client (`hoa_ohos_camera_probe`).
 * DIAG-ONLY RAM artifact (NEVER shipped in `prod` boot images).
 *
 * Links against HarmonyOS 7's `libcamera_proxy_1.0.z.so`, `libmetadata.z.so`,
 * `libbuffer_producer_sequenceable_1.0.z.so`, and `libsurface.z.so` (exact same
 * binder + SurfaceBuffer DMA-BUF path used by commercial `camera_service` SA 3008).
 *
 * Executed in authentic `u:r:camera_service:s0` domain under SELinux Enforcing=1 to verify:
 *   1. `ICameraHost::Get("camera_service", false)` over OHOS `/dev/binder`
 *   2. `SetCallback`, `GetCameraIds` (lists OnePlus 12 physical sensors)
 *   3. `GetCameraAbility` (decodes CameraMetadata via `MetadataUtils::ConvertVecToMetadata`)
 *   4. `OpenCamera` -> `GetStreamOperator` -> `IsStreamsSupported` -> `CreateStreams`
 *      with real `IConsumerSurface::Create()` + `BufferProducerSequenceable` -> `CommitStreams`
 *      -> `GetStreamAttributes` -> `Capture(isStreaming=true)`
 *   5. Acquires N real live `SurfaceBuffer` DMA-BUF frames via `ConsumerSurface::AcquireBuffer`,
 *      computes ONLY redacted numeric luma telemetry (`frames, fps, mean_y, std_y, nz_pct`),
 *      NEVER writes or logs raw pixel images!
 *   6. Clean `CancelCapture` -> `ReleaseStreams` -> `Close`
 */
#include <atomic>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include <poll.h>
#include <unistd.h>

#include <hdf_base.h>
#include <ipc_skeleton.h>

#include "camera_device_ability_items.h"
#include "camera_metadata_info.h"
#include "metadata_utils.h"
#include "ohos_surface_compat.h"

#include "v1_0/icamera_device.h"
#include "v1_0/icamera_device_callback.h"
#include "v1_0/icamera_host.h"
#include "v1_0/icamera_host_callback.h"
#include "v1_0/istream_operator.h"
#include "v1_0/istream_operator_callback.h"
#include "v1_0/types.h"
#include "v1_1/icamera_device.h"
#include "v1_1/istream_operator.h"
#include "v1_1/types.h"
#include "v1_2/icamera_device.h"
#include "v1_2/icamera_host.h"
#include "v1_2/icamera_host_callback.h"
#include "v1_2/istream_operator.h"
#include "v1_2/istream_operator_callback.h"

using namespace OHOS;
using namespace OHOS::HDI::Camera::V1_0;
namespace CamV11 = OHOS::HDI::Camera::V1_1;
namespace CamV12 = OHOS::HDI::Camera::V1_2;

class ProbeHostCb : public CamV12::ICameraHostCallback {
public:
    int32_t OnCameraStatus(const std::string &, CameraStatus) override { return CamRetCode::NO_ERROR; }
    int32_t OnFlashlightStatus(const std::string &, FlashlightStatus) override { return CamRetCode::NO_ERROR; }
    int32_t OnCameraEvent(const std::string &, CameraEvent) override { return CamRetCode::NO_ERROR; }
    int32_t OnFlashlightStatus_V1_2(FlashlightStatus st) override
    {
        lastTorchStatus_.store(static_cast<int>(st));
        return CamRetCode::NO_ERROR;
    }
    std::atomic<int> lastTorchStatus_{ -1 };
};

class ProbeDeviceCb : public ICameraDeviceCallback {
public:
    int32_t OnError(ErrorType type, int32_t errorCode) override
    {
        std::fprintf(stderr, "ProbeDeviceCb::OnError type=%d code=%d\n",
                     static_cast<int>(type), errorCode);
        return CamRetCode::NO_ERROR;
    }
    int32_t OnResult(uint64_t, const std::vector<uint8_t> &) override { return CamRetCode::NO_ERROR; }
};

class ProbeStreamCb : public CamV12::IStreamOperatorCallback {
public:
    int32_t OnCaptureStarted(int32_t, const std::vector<int32_t> &) override
    {
        started_.store(true);
        return CamRetCode::NO_ERROR;
    }
    int32_t OnCaptureStarted_V1_2(int32_t, const std::vector<CamV12::CaptureStartedInfo> &) override
    {
        started_.store(true);
        return CamRetCode::NO_ERROR;
    }
    int32_t OnCaptureEnded(int32_t, const std::vector<CaptureEndedInfo> &) override
    {
        ended_.store(true);
        return CamRetCode::NO_ERROR;
    }
    int32_t OnCaptureError(int32_t, const std::vector<CaptureErrorInfo> &) override
    {
        errors_.fetch_add(1);
        return CamRetCode::NO_ERROR;
    }
    int32_t OnFrameShutter(int32_t, const std::vector<int32_t> &, uint64_t) override
    {
        shutters_.fetch_add(1);
        return CamRetCode::NO_ERROR;
    }

    std::atomic<bool> started_{ false };
    std::atomic<bool> ended_{ false };
    std::atomic<int> errors_{ 0 };
    std::atomic<int> shutters_{ 0 };
};

class ProbeConsumerListener : public IBufferConsumerListenerClazz {
public:
    void OnBufferAvailable() override
    {
        {
            std::lock_guard<std::mutex> lk(mu_);
            avail_++;
        }
        cv_.notify_all();
    }

    bool WaitFrame(int timeoutMs)
    {
        std::unique_lock<std::mutex> lk(mu_);
        return cv_.wait_for(lk, std::chrono::milliseconds(timeoutMs), [this] {
            return avail_ > consumed_;
        });
    }

    void MarkConsumed()
    {
        std::lock_guard<std::mutex> lk(mu_);
        consumed_++;
    }

    std::mutex mu_;
    std::condition_variable cv_;
    int avail_ = 0;
    int consumed_ = 0;
};

int main(int argc, char **argv)
{
    std::string reqCamId = "";
    int targetFrames = 5;
    int width = 1280;
    int height = 720;
    bool jpegStill = false;
    bool thumbStill = false;
    bool zoomTest = false;
    bool torchTest = false;

    if (argc >= 2 && std::strcmp(argv[1], "--torch") == 0) {
        torchTest = true;
    } else {
        if (argc >= 2) reqCamId = argv[1];
        if (argc >= 3) targetFrames = std::atoi(argv[2]);
        if (argc >= 4) width = std::atoi(argv[3]);
        if (argc >= 5) height = std::atoi(argv[4]);
        if (argc >= 6 && std::strcmp(argv[5], "--jpeg") == 0) jpegStill = true;
        if (argc >= 6 && std::strcmp(argv[5], "--thumb") == 0) { jpegStill = true; thumbStill = true; }
        if (argc >= 6 && std::strcmp(argv[5], "--zoom") == 0) zoomTest = true;
    }
    if (targetFrames < 1) targetFrames = 1;
    if (targetFrames > 30) targetFrames = 30;
    if (jpegStill) targetFrames = 1;
    if (zoomTest && targetFrames < 6) targetFrames = 6;

    sptr<ICameraHost> host = ICameraHost::Get("camera_service", false);
    if (host == nullptr) {
        std::printf("OHOS_CAMERA_PROBE_FAIL stage=get_host\n");
        return 1;
    }

    uint32_t maj = 0, min = 0;
    (void)host->GetVersion(maj, min);
    sptr<CamV12::ICameraHost> host12 = CamV12::ICameraHost::CastFrom(host);

    sptr<ProbeHostCb> hcb = new ProbeHostCb();
    int32_t rc = (host12 != nullptr) ? host12->SetCallback_V1_2(hcb) : host->SetCallback(hcb);
    if (rc != CamRetCode::NO_ERROR) {
        std::printf("OHOS_CAMERA_PROBE_FAIL stage=set_callback rc=%d\n", rc);
        return 1;
    }

    if (torchTest) {
        if (host12 == nullptr) {
            std::printf("OHOS_TORCH_PROBE_FAIL stage=cast_v12 ver=%u.%u\n", maj, min);
            return 1;
        }
        int32_t rcOn = host12->SetFlashlight_V1_2(0.5f);
        usleep(250000);
        int stOn = hcb->lastTorchStatus_.load();
        int32_t rcOff = host12->SetFlashlight_V1_2(0.0f);
        usleep(80000);
        int stOff = hcb->lastTorchStatus_.load();
        std::printf("OHOS_TORCH_PROBE_%s ver=%u.%u on_rc=%d st_on=%d off_rc=%d st_off=%d\n",
                    (rcOn == 0 && rcOff == 0) ? "PASS" : "FAIL",
                    maj, min, rcOn, stOn, rcOff, stOff);
        return (rcOn == 0 && rcOff == 0) ? 0 : 1;
    }

    std::vector<std::string> camIds;
    rc = host->GetCameraIds(camIds);
    if (rc != CamRetCode::NO_ERROR || camIds.empty()) {
        std::printf("OHOS_CAMERA_PROBE_FAIL stage=get_ids rc=%d count=%zu\n", rc, camIds.size());
        return 1;
    }

    std::string targetId = reqCamId.empty() ? camIds[0] : reqCamId;
    std::printf("OHOS_CAMERA_IDS count=%zu first=%s target=%s\n",
                camIds.size(), camIds[0].c_str(), targetId.c_str());

    std::vector<uint8_t> abilVec;
    rc = host->GetCameraAbility(targetId, abilVec);
    if (rc != CamRetCode::NO_ERROR || abilVec.empty()) {
        std::printf("OHOS_CAMERA_PROBE_FAIL stage=get_ability rc=%d bytes=%zu\n", rc, abilVec.size());
        return 1;
    }

    std::shared_ptr<OHOS::Camera::CameraMetadata> meta;
    OHOS::Camera::MetadataUtils::ConvertVecToMetadata(abilVec, meta);
    int posVal = -1, oriVal = -1, flashAvail = -1, qthumbAvail = -1, fmtCnt = 0, extCnt = 0, csCnt = 0;
    int m2Prev = 0, m2Vid = 0, m2Photo = 0;
    if (meta && meta->isValid()) {
        camera_metadata_item_t item;
        if (OHOS::Camera::FindCameraMetadataItem(meta->get(), OHOS_ABILITY_CAMERA_POSITION, &item) == 0 && item.count >= 1) {
            posVal = item.data.u8[0];
        }
        if (OHOS::Camera::FindCameraMetadataItem(meta->get(), OHOS_SENSOR_ORIENTATION, &item) == 0 && item.count >= 1) {
            oriVal = item.data.i32[0];
        }
        if (OHOS::Camera::FindCameraMetadataItem(meta->get(), OHOS_ABILITY_FLASH_AVAILABLE, &item) == 0 && item.count >= 1) {
            flashAvail = item.data.u8[0];
        }
        if (OHOS::Camera::FindCameraMetadataItem(meta->get(), OHOS_ABILITY_STREAM_QUICK_THUMBNAIL_AVAILABLE, &item) == 0 && item.count >= 1) {
            qthumbAvail = item.data.u8[0];
        }
        if (OHOS::Camera::FindCameraMetadataItem(meta->get(), OHOS_STREAM_AVAILABLE_FORMATS, &item) == 0) {
            fmtCnt = static_cast<int>(item.count);
        }
        if (OHOS::Camera::FindCameraMetadataItem(meta->get(), OHOS_ABILITY_STREAM_AVAILABLE_EXTEND_CONFIGURATIONS, &item) == 0) {
            extCnt = static_cast<int>(item.count);
            /* Parse mode=2 (VIDEO) stream profile counts directly from wire format */
            uint32_t idx = 0;
            while (idx < item.count) {
                int32_t mode = item.data.i32[idx++];
                while (idx < item.count && item.data.i32[idx] != -1) {
                    int32_t stype = item.data.i32[idx++];
                    while (idx < item.count && item.data.i32[idx] != -1) {
                        if (mode == 2) {
                            if (stype == 0) m2Prev++;
                            else if (stype == 1) m2Vid++;
                            else if (stype == 2) m2Photo++;
                        }
                        while (idx < item.count && item.data.i32[idx] != -1) idx++;
                        if (idx < item.count) idx++; /* detail -1 */
                    }
                    if (idx < item.count) idx++; /* stream -1 */
                }
                if (idx < item.count) idx++; /* mode -1 */
            }
        }
        if (OHOS::Camera::FindCameraMetadataItem(meta->get(), OHOS_ABILITY_AVAILABLE_COLOR_SPACES, &item) == 0) {
            csCnt = static_cast<int>(item.count);
        }
    }
    std::printf("OHOS_CAMERA_ABILITY id=%s ver=%u.%u v12=%d bytes=%zu pos=%d ori=%d flash=%d qthumb=%d fmts=%d ext=%d m2=%d/%d/%d cs=%d\n",
                targetId.c_str(), maj, min, host12 != nullptr ? 1 : 0,
                abilVec.size(), posVal, oriVal, flashAvail, qthumbAvail, fmtCnt, extCnt,
                m2Prev, m2Vid, m2Photo, csCnt);

    sptr<ICameraDeviceCallback> dcb = new ProbeDeviceCb();
    sptr<ICameraDevice> dev;
    sptr<CamV12::ICameraDevice> dev12;
    if (thumbStill && host12 != nullptr) {
        rc = host12->OpenCamera_V1_2(targetId, dcb, dev12);
        dev = dev12;
    } else {
        rc = host->OpenCamera(targetId, dcb, dev);
    }
    if (rc != CamRetCode::NO_ERROR || dev == nullptr) {
        std::printf("OHOS_CAMERA_PROBE_FAIL stage=open rc=%d\n", rc);
        return 1;
    }

    sptr<ProbeStreamCb> scb = new ProbeStreamCb();
    sptr<IStreamOperator> op;
    sptr<CamV11::IStreamOperator> op11;
    sptr<CamV12::IStreamOperator> op12;
    if (thumbStill && dev12 != nullptr) {
        rc = dev12->GetStreamOperator_V1_2(scb, op12);
        op11 = op12;
        op = op12;
    } else {
        rc = dev->GetStreamOperator(scb, op);
    }
    if (rc != CamRetCode::NO_ERROR || op == nullptr) {
        std::printf("OHOS_CAMERA_PROBE_FAIL stage=get_stream_op rc=%d\n", rc);
        dev->Close();
        return 1;
    }

    /* Real HarmonyOS ConsumerSurface + BufferProducerSequenceable */
    sptr<IConsumerSurface> csurf = IConsumerSurface::Create("hoa_cam_probe");
    if (csurf == nullptr) {
        std::printf("OHOS_CAMERA_PROBE_FAIL stage=create_surface\n");
        dev->Close();
        return 1;
    }
    auto *cs = static_cast<ConsumerSurface *>(csurf.GetRefPtr());
    cs->SetQueueSize(4);
    cs->SetDefaultWidthAndHeight(width, height);
    cs->SetDefaultUsage(HOA_BUF_USAGE_CPU_READ | HOA_BUF_USAGE_CPU_WRITE | HOA_BUF_USAGE_MEM_DMA);
    ProbeConsumerListener listener;
    cs->RegisterConsumerListener(&listener);

    sptr<IBufferProducer> prod = cs->GetProducer();
    if (prod == nullptr) {
        std::printf("OHOS_CAMERA_PROBE_FAIL stage=get_producer\n");
        dev->Close();
        return 1;
    }

    /* Optional second ConsumerSurface for EXTENDED_STREAM_INFO_QUICK_THUMBNAIL */
    sptr<IConsumerSurface> tcsurf;
    ConsumerSurface *tcs = nullptr;
    ProbeConsumerListener tlistener;
    sptr<IBufferProducer> tprod;
    if (thumbStill) {
        tcsurf = IConsumerSurface::Create("hoa_cam_thumb_probe");
        if (tcsurf == nullptr) {
            std::printf("OHOS_CAMERA_PROBE_FAIL stage=create_thumb_surface\n");
            dev->Close();
            return 1;
        }
        tcs = static_cast<ConsumerSurface *>(tcsurf.GetRefPtr());
        tcs->SetQueueSize(4);
        tcs->SetDefaultWidthAndHeight(512, 384);
        tcs->SetDefaultUsage(HOA_BUF_USAGE_CPU_READ | HOA_BUF_USAGE_CPU_WRITE | HOA_BUF_USAGE_MEM_DMA);
        tcs->RegisterConsumerListener(&tlistener);
        tprod = tcs->GetProducer();
        if (tprod == nullptr) {
            std::printf("OHOS_CAMERA_PROBE_FAIL stage=get_thumb_producer\n");
            dev->Close();
            return 1;
        }
    }

    StreamInfo si;
    si.streamId_ = 1;
    si.width_ = width;
    si.height_ = height;
    si.format_ = HOA_PIXEL_FMT_YCRCB_420_SP;
    si.dataspace_ = 8;
    si.intent_ = jpegStill ? STILL_CAPTURE : PREVIEW;
    si.tunneledMode_ = true;
    si.bufferQueue_ = new BufferProducerSequenceable(prod);
    si.minFrameDuration_ = 0;
    si.encodeType_ = jpegStill ? ENCODE_TYPE_JPEG : ENCODE_TYPE_NULL;

    std::vector<StreamInfo> sis = { si };
    StreamSupportType stype = NOT_SUPPORTED;
    std::vector<uint8_t> emptySet;
    rc = op->IsStreamsSupported(NORMAL, emptySet, sis, stype);
    if (rc != CamRetCode::NO_ERROR || stype == NOT_SUPPORTED) {
        std::printf("OHOS_CAMERA_PROBE_FAIL stage=is_supported rc=%d stype=%d\n", rc, static_cast<int>(stype));
        dev->Close();
        return 1;
    }

    if (thumbStill && op11 != nullptr) {
        CamV11::StreamInfo_V1_1 si11;
        si11.v1_0 = si;
        CamV11::ExtendedStreamInfo esi;
        esi.type = CamV11::EXTENDED_STREAM_INFO_QUICK_THUMBNAIL;
        esi.width = 0;
        esi.height = 0;
        esi.format = HOA_PIXEL_FMT_YCBCR_420_SP;
        esi.dataspace = 8;
        esi.bufferQueue = new BufferProducerSequenceable(tprod);
        si11.extendedStreamInfos.push_back(esi);
        rc = op11->CreateStreams_V1_1({ si11 });
    } else {
        rc = op->CreateStreams(sis);
    }
    if (rc != CamRetCode::NO_ERROR) {
        std::printf("OHOS_CAMERA_PROBE_FAIL stage=create_streams rc=%d\n", rc);
        dev->Close();
        return 1;
    }

    rc = op->CommitStreams(NORMAL, emptySet);
    if (rc != CamRetCode::NO_ERROR) {
        std::printf("OHOS_CAMERA_PROBE_FAIL stage=commit_streams rc=%d\n", rc);
        op->ReleaseStreams({ 1 });
        dev->Close();
        return 1;
    }

    std::vector<StreamAttribute> attrs;
    op->GetStreamAttributes(attrs);

    CaptureInfo capInfo;
    capInfo.streamIds_ = { 1 };
    capInfo.enableShutterCallback_ = true;
    rc = op->Capture(100, capInfo, !jpegStill);
    if (rc != CamRetCode::NO_ERROR) {
        std::printf("OHOS_CAMERA_PROBE_FAIL stage=capture rc=%d\n", rc);
        op->ReleaseStreams({ 1 });
        dev->Close();
        return 1;
    }

    auto t0 = std::chrono::steady_clock::now();
    int gotFrames = 0;
    double lastMean = 0.0, lastStd = 0.0, lastNz = 0.0;
    int lastBw = 0, lastBh = 0, lastStride = 0, lastFmt = 0;
    uint32_t lastPlanesCnt = 0, lastVRowStride = 0;
    uint64_t lastYOff = 0, lastUOff = 0, lastVOff = 0;
    int32_t lastPlanesRc = -999;
    int32_t jpegDataSize = 0, jpegCapId = -1;
    int64_t jpegImgId = -1;
    bool jpegSoiOk = false, jpegEoiOk = false;
    bool gotThumb = false;
    int32_t thumbW = 0, thumbH = 0, thumbStride = 0, thumbDataSize = 0, thumbCapId = -1;
    int64_t thumbImgId = -1;
    int32_t zoomSetRc = 0;

    if (thumbStill && tcs != nullptr) {
        if (tlistener.WaitFrame(3000)) {
            sptr<SurfaceBuffer> tbuf;
            int32_t tfence = -1;
            int64_t tts = 0;
            Rect tdmg = { 0, 0, 0, 0 };
            GSError tarc = tcs->AcquireBuffer(tbuf, tfence, tts, tdmg);
            tlistener.MarkConsumed();
            if (tarc == 0 && tbuf != nullptr) {
                if (tfence >= 0) {
                    struct pollfd pfd = { tfence, POLLIN, 0 };
                    poll(&pfd, 1, 500);
                    close(tfence);
                }
                auto *timpl = static_cast<SurfaceBufferImpl *>(tbuf.GetRefPtr());
                thumbW = timpl->GetWidth();
                thumbH = timpl->GetHeight();
                thumbStride = timpl->GetStride();
                sptr<BufferExtraData> tex = timpl->GetExtraData();
                if (tex != nullptr) {
                    auto *ex = static_cast<BufferExtraDataImpl *>(tex.GetRefPtr());
                    (void)ex->ExtraGet("dataSize", thumbDataSize);
                    (void)ex->ExtraGet("captureId", thumbCapId);
                    (void)ex->ExtraGet("imageId", thumbImgId);
                }
                gotThumb = (thumbW == 512 && thumbH >= 256 && (thumbH % 32) == 0 &&
                            thumbDataSize > 0 && thumbCapId == 100 && thumbImgId > 0);
                tcs->ReleaseBuffer(tbuf, -1);
            } else if (tfence >= 0) {
                close(tfence);
            }
        }
    }

    while (gotFrames < targetFrames) {
        if (zoomTest && gotFrames == targetFrames / 2) {
            auto zmeta = std::make_shared<OHOS::Camera::CameraMetadata>(4, 128);
            float zval = 2.0f;
            zmeta->addEntry(OHOS_CONTROL_ZOOM_RATIO, &zval, 1);
            std::vector<uint8_t> zvec;
            OHOS::Camera::MetadataUtils::ConvertMetadataToVec(zmeta, zvec);
            zoomSetRc = dev->UpdateSettings(zvec);
        }
        auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count();
        if (elapsed > 6000) break;

        if (!listener.WaitFrame(1000)) {
            continue;
        }
        sptr<SurfaceBuffer> sbuf;
        int32_t fence = -1;
        int64_t ts = 0;
        Rect dmg = { 0, 0, 0, 0 };
        GSError arc = cs->AcquireBuffer(sbuf, fence, ts, dmg);
        listener.MarkConsumed();
        if (arc != 0 || sbuf == nullptr) {
            if (fence >= 0) close(fence);
            continue;
        }
        if (fence >= 0) {
            struct pollfd pfd = { fence, POLLIN, 0 };
            poll(&pfd, 1, 500);
            close(fence);
        }

        auto *impl = static_cast<SurfaceBufferImpl *>(sbuf.GetRefPtr());
        void *va = impl->GetVirAddr();
        if (!va) {
            impl->Map();
            va = impl->GetVirAddr();
        }
        lastBw = impl->GetWidth();
        lastBh = impl->GetHeight();
        lastStride = impl->GetStride();
        lastFmt = impl->GetFormat();

        if (jpegStill && va) {
            sptr<BufferExtraData> extra = impl->GetExtraData();
            if (extra != nullptr) {
                auto *ex = static_cast<BufferExtraDataImpl *>(extra.GetRefPtr());
                (void)ex->ExtraGet("dataSize", jpegDataSize);
                (void)ex->ExtraGet("captureId", jpegCapId);
                (void)ex->ExtraGet("imageId", jpegImgId);
            }
            const uint8_t *jb = static_cast<const uint8_t *>(va);
            uint32_t bsz = impl->GetSize();
            if (jpegDataSize > 64 && static_cast<uint32_t>(jpegDataSize) <= bsz) {
                jpegSoiOk = (jb[0] == 0xFF && jb[1] == 0xD8 && jb[2] == 0xFF && jb[3] == 0xE0);
                jpegEoiOk = (jb[jpegDataSize - 2] == 0xFF && jb[jpegDataSize - 1] == 0xD9);
            }
        } else if (va && lastBw > 0 && lastBh > 0 && lastStride >= lastBw) {
            if (gotFrames == 0) {
                struct NativeBufPlane {
                    uint64_t offset;
                    uint32_t columnStride;
                    uint32_t rowStride;
                };
                struct NativeBufPlanes {
                    uint32_t planeCount;
                    uint32_t pad;
                    NativeBufPlane planes[4];
                };
                void *planesPtr = nullptr;
                lastPlanesRc = impl->GetPlanesInfo(&planesPtr);
                if (lastPlanesRc == 0 && planesPtr != nullptr) {
                    const auto *pl = static_cast<const NativeBufPlanes *>(planesPtr);
                    lastPlanesCnt = pl->planeCount;
                    lastYOff = pl->planes[0].offset;
                    if (pl->planeCount >= 2) lastUOff = pl->planes[1].offset;
                    if (pl->planeCount >= 3) {
                        lastVOff = pl->planes[2].offset;
                        lastVRowStride = pl->planes[2].rowStride;
                    }
                }
            }
            const uint8_t *yp = static_cast<const uint8_t *>(va);
            uint64_t sum = 0, sumSq = 0, nz = 0, cnt = 0;
            for (int y = 0; y < lastBh; y += 2) {
                const uint8_t *row = yp + static_cast<size_t>(y) * static_cast<size_t>(lastStride);
                for (int x = 0; x < lastBw; x += 2) {
                    uint64_t v = row[x];
                    sum += v;
                    sumSq += v * v;
                    if (v > 0) nz++;
                    cnt++;
                }
            }
            if (cnt > 0) {
                double m = static_cast<double>(sum) / static_cast<double>(cnt);
                double var = (static_cast<double>(sumSq) / static_cast<double>(cnt)) - m * m;
                lastMean = m;
                lastStd = std::sqrt(var > 0.0 ? var : 0.0);
                lastNz = static_cast<double>(nz) * 100.0 / static_cast<double>(cnt);
            }
        }
        cs->ReleaseBuffer(sbuf, -1);
        gotFrames++;
    }

    auto dtMs = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0).count();

    if (!jpegStill) op->CancelCapture(100);
    op->ReleaseStreams({ 1 });
    dev->Close();

    if (jpegStill) {
        bool thumbOk = !thumbStill || (gotThumb && thumbImgId == jpegImgId);
        if (gotFrames >= 1 && jpegSoiOk && jpegEoiOk && jpegCapId == 100 && jpegImgId > 0 && thumbOk) {
            std::printf("OHOS_CAMERA_JPEG_PROBE_PASS id=%s %dx%d jpeg_bytes=%d cap_id=%d img_id=%lld thumb=%d(%dx%d,s=%d,b=%d) soi=%d eoi=%d dt_ms=%lld started=%d ended=%d shutters=%d errs=%d\n",
                        targetId.c_str(), width, height, jpegDataSize, jpegCapId,
                        static_cast<long long>(jpegImgId),
                        thumbStill ? (gotThumb ? 1 : 0) : -1, thumbW, thumbH, thumbStride, thumbDataSize,
                        jpegSoiOk ? 1 : 0, jpegEoiOk ? 1 : 0, static_cast<long long>(dtMs),
                        scb->started_.load() ? 1 : 0, scb->ended_.load() ? 1 : 0,
                        scb->shutters_.load(), scb->errors_.load());
            return 0;
        }
        std::printf("OHOS_CAMERA_JPEG_PROBE_FAIL id=%s got=%d jpeg_bytes=%d cap_id=%d img_id=%lld thumb=%d(%dx%d,tid=%lld) soi=%d eoi=%d errs=%d\n",
                    targetId.c_str(), gotFrames, jpegDataSize, jpegCapId,
                    static_cast<long long>(jpegImgId), gotThumb ? 1 : 0, thumbW, thumbH,
                    static_cast<long long>(thumbImgId), jpegSoiOk ? 1 : 0, jpegEoiOk ? 1 : 0,
                    scb->errors_.load());
        return 1;
    }

    double fps = (dtMs > 0) ? (static_cast<double>(gotFrames) * 1000.0 / static_cast<double>(dtMs)) : 0.0;
    if (gotFrames >= targetFrames && lastNz > 50.0 && (!zoomTest || zoomSetRc == 0)) {
        std::printf("OHOS_CAMERA_PROBE_PASS id=%s %dx%d stride=%d fmt=%d frames=%d dt_ms=%lld fps=%.1f mean_y=%.2f std_y=%.2f nz_pct=%.2f zoom_rc=%d planes_rc=%d planes=%u y_off=%llu u_off=%llu v_off=%llu v_rstride=%u started=%d ended=%d shutters=%d errs=%d\n",
                    targetId.c_str(), lastBw, lastBh, lastStride, lastFmt,
                    gotFrames, static_cast<long long>(dtMs), fps,
                    lastMean, lastStd, lastNz, zoomTest ? zoomSetRc : -1,
                    lastPlanesRc, lastPlanesCnt,
                    static_cast<unsigned long long>(lastYOff),
                    static_cast<unsigned long long>(lastUOff),
                    static_cast<unsigned long long>(lastVOff),
                    lastVRowStride,
                    scb->started_.load() ? 1 : 0, scb->ended_.load() ? 1 : 0,
                    scb->shutters_.load(), scb->errors_.load());
        return 0;
    }
    std::printf("OHOS_CAMERA_PROBE_FAIL stage=frames id=%s got=%d want=%d dt_ms=%lld mean_y=%.2f nz_pct=%.2f started=%d errs=%d\n",
                targetId.c_str(), gotFrames, targetFrames, static_cast<long long>(dtMs),
                lastMean, lastNz, scb->started_.load() ? 1 : 0, scb->errors_.load());
    return 1;
}
