/*
 * ADR-001-V7b Portable Open-Source OpenHarmony 6.0 Audio Primary VDI
 * (libaudio_primary_impl.z.so).
 *
 * Implements the standard OpenHarmony 6.0 audio VDI v1.0 C ABI
 * (IAudioManagerVdi / IAudioAdapterVdi / IAudioRenderVdi / IAudioCaptureVdi)
 * loaded dynamically via dlopen("/vendor/lib64/libaudio_primary_impl.z.so")
 * by unmodified commercial /vendor/lib64/libaudio_primary_impl_vendor.z.so
 * inside audio_host (unmodified commercial SELinux domain).
 *
 * Architectural role (portable across macOS ARM64 VM & OnePlus 12 / SM8650):
 *   - Provides a clean, deterministic, hardware-independent PCM audio backend
 *     (null/virtual PCM in macOS VM; replaceable with TinyALSA/AAudio on
 *     Android/SM8650 without changing any HarmonyOS upper layer).
 *   - Satisfies audio_server (SA 3009 AudioPolicyService) HDI_SERVICE_INDEX
 *     readiness so AudioDeviceStatus::OpenPortAndAddDeviceOnServiceConnected()
 *     opens the primary Speaker/Mic ports and calls NotifyVolumeGroup(),
 *     eliminating the 5-second GetVolumeGroupInfos timeout that triggered
 *     SceneBoard THREAD_BLOCK_6S appfreeze.
 *   - Zero modification to commercial binaries, CodeSign, XPM, or SELinux.
 */
#define _GNU_SOURCE
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define VDI_EXPORT __attribute__((visibility("default")))

/* HDF return codes */
#define HDF_SUCCESS             0
#define HDF_FAILURE            (-1)
#define HDF_ERR_INVALID_PARAM  (-3)
#define HDF_ERR_NOT_SUPPORT    (-4)

/* OpenHarmony 6.0 audio/interfaces/sound/v1_0/audio_types_vdi.h exact ABI */
enum AudioPortDirectionVdi {
    PORT_VDI_OUT = 1,
    PORT_VDI_IN = 2,
    PORT_VDI_OUT_IN = 3,
    PORT_VDI_DIR_BUTT,
};

enum AudioPortPinVdi {
    PIN_VDI_NONE = 0,
    PIN_VDI_OUT_SPEAKER = 1 << 0,
    PIN_VDI_OUT_HEADSET = 1 << 1,
    PIN_VDI_OUT_LINEOUT = 1 << 2,
    PIN_VDI_OUT_HDMI = 1 << 3,
    PIN_VDI_OUT_USB = 1 << 4,
    PIN_VDI_OUT_USB_EXT = 1 << 5,
    PIN_VDI_OUT_EARPIECE = (1 << 5) | (1 << 4),
    PIN_VDI_OUT_BLUETOOTH_SCO = 1 << 6,
    PIN_VDI_OUT_DAUDIO_DEFAULT = 1 << 7,
    PIN_VDI_OUT_HEADPHONE = 1 << 8,
    PIN_VDI_OUT_USB_HEADSET = 1 << 9,
    PIN_VDI_OUT_BLUETOOTH_A2DP = 1 << 10,
    PIN_VDI_OUT_DP = 1 << 11,
    PIN_VDI_IN_MIC = (1 << 27) | (1 << 0),
    PIN_VDI_IN_HS_MIC = (1 << 27) | (1 << 1),
    PIN_VDI_IN_BUTT,
};

enum AudioCategoryVdi {
    AUDIO_VDI_IN_MEDIA = 0,
    AUDIO_VDI_IN_COMMUNICATION = 1,
    AUDIO_VDI_IN_RINGTONE = 2,
    AUDIO_VDI_IN_CALL = 3,
    AUDIO_VDI_MMAP_NOIRQ = 4,
    AUDIO_VDI_OFFLOAD = 5,
    AUDIO_VDI_MULTI_CHANNEL = 6,
    AUDIO_VDI_DP = 7,
    AUDIO_VDI_MMAP_VOIP = 8,
    AUDIO_VDI_IN_NAVIGATION = 9,
    AUDIO_VDI_DIRECT = 10,
    AUDIO_VDI_CATEGORY_BUTT,
};

enum AudioFormatVdi {
    AUDIO_VDI_FORMAT_TYPE_PCM_8_BIT  = 1 << 0,
    AUDIO_VDI_FORMAT_TYPE_PCM_16_BIT = 1 << 1,
    AUDIO_VDI_FORMAT_TYPE_PCM_24_BIT = (1 << 1) | (1 << 0),
    AUDIO_VDI_FORMAT_TYPE_PCM_32_BIT = 1 << 2,
    AUDIO_VDI_FORMAT_TYPE_PCM_FLOAT  = (1 << 2) | (1 << 0),
    AUDIO_VDI_FORMAT_TYPE_BUTT,
};

enum AudioChannelMaskVdi {
    AUDIO_VDI_CHANNEL_DEFAULT = 0,
    AUDIO_VDI_CHANNEL_STEREO = 3,
    AUDIO_VDI_CHANNEL_MONO = 4,
    AUDIO_VDI_CHANNEL_HOA_ORDER3_FUMA = 17592186044675ULL, /* forces 64-bit enum ABI */
    AUDIO_VDI_CHANNEL_MASK_BUTT,
};

enum AudioSampleFormatVdi {
    AUDIO_VDI_SAMPLE_FORMAT_S8 = 0,
    AUDIO_VDI_SAMPLE_FORMAT_S16 = 4,
    AUDIO_VDI_SAMPLE_FORMAT_S24 = 8,
    AUDIO_VDI_SAMPLE_FORMAT_S32 = 12,
    AUDIO_VDI_SAMPLE_FORMAT_F32 = 20,
    AUDIO_VDI_SAMPLE_FORMAT_BUTT,
};

enum AudioPortPassthroughModeVdi {
    PORT_VDI_PASSTHROUGH_LPCM = 1,
    PORT_VDI_PASSTHROUGH_RAW = 2,
    PORT_VDI_PASSTHROUGH_HBR2LBR = 4,
    PORT_VDI_PASSTHROUGH_AUTO = 8,
    PORT_VDI_PASSTHROUGH_MODE_BUTT,
};

enum AudioExtParamKeyVdi {
    AUDIO_VDI_EXT_PARAM_KEY_NONE = 0,
    AUDIO_VDI_EXT_PARAM_KEY_VOLUME = 1,
    AUDIO_VDI_EXT_PARAM_KEY_FOCUS = 2,
    AUDIO_VDI_EXT_PARAM_KEY_BUTTON = 3,
    AUDIO_VDI_EXT_PARAM_KEY_EFFECT = 4,
    AUDIO_VDI_EXT_PARAM_KEY_STATUS = 5,
    AUDIO_VDI_EXT_PARAM_KEY_BUTT,
};

enum AudioDrainNotifyTypeVdi {
    AUDIO_VDI_DRAIN_NORMAL_MODE = 0,
    AUDIO_VDI_DRAIN_EARLY_MODE = 1,
    AUDIO_VDI_DRAIN_TYPE_BUTT,
};

enum AudioChannelModeVdi {
    AUDIO_VDI_CHANNEL_NORMAL = 0,
    AUDIO_VDI_CHANNEL_MODE_BUTT = 8,
};

struct AudioPortVdi {
    enum AudioPortDirectionVdi dir;
    uint32_t portId;
    char *portName;
};

struct AudioAdapterDescriptorVdi {
    char *adapterName;
    struct AudioPortVdi *ports;
    uint32_t portsLen;
};

struct AudioDeviceDescriptorVdi {
    uint32_t portId;
    enum AudioPortPinVdi pins;
    char *desc;
};

struct AudioOffloadInfoVdi {
    uint32_t sampleRate;
    uint32_t channelCount;
    uint64_t channelLayout;
    uint32_t bitRate;
    uint32_t bitWidth;
    enum AudioFormatVdi format;
    uint32_t offloadBufferSize;
    uint64_t duration;
};

struct EcSampleAttributesVdi {
    bool ecInterleaved;
    enum AudioFormatVdi ecFormat;
    uint32_t ecSampleRate;
    uint32_t ecChannelCount;
    uint64_t ecChannelLayout;
    uint32_t ecPeriod;
    uint32_t ecFrameSize;
    bool ecIsBigEndian;
    bool ecIsSignedData;
    uint32_t ecStartThreshold;
    uint32_t ecStopThreshold;
    uint32_t ecSilenceThreshold;
};

struct AudioSampleAttributesVdi {
    enum AudioCategoryVdi type;
    bool interleaved;
    enum AudioFormatVdi format;
    uint32_t sampleRate;
    uint32_t channelCount;
    uint64_t channelLayout;
    uint32_t period;
    uint32_t frameSize;
    bool isBigEndian;
    bool isSignedData;
    uint32_t startThreshold;
    uint32_t stopThreshold;
    uint32_t silenceThreshold;
    int32_t streamId;
    int32_t sourceType;
    struct AudioOffloadInfoVdi offloadInfo;
    struct EcSampleAttributesVdi ecSampleAttributes;
} __attribute__((aligned(8)));

struct AudioTimeStampVdi {
    int64_t tvSec;
    int64_t tvNSec;
} __attribute__((aligned(8)));

struct AudioSubPortCapabilityVdi {
    uint32_t portId;
    char *desc;
    enum AudioPortPassthroughModeVdi mask;
};

struct AudioPortCapabilityVdi {
    uint32_t deviceType;
    uint32_t deviceId;
    bool hardwareMode;
    uint32_t formatNum;
    enum AudioFormatVdi *formats;
    uint32_t formatsLen;
    uint32_t sampleRateMasks;
    enum AudioChannelMaskVdi channelMasks;
    uint32_t channelCount;
    struct AudioSubPortCapabilityVdi *subPorts;
    uint32_t subPortsLen;
    enum AudioSampleFormatVdi *supportSampleFormats;
    uint32_t supportSampleFormatsLen;
};

struct AudioDeviceStatusVdi {
    uint32_t pnpStatus;
} __attribute__((aligned(8)));

struct AudioRouteNodeVdi;
struct AudioRouteVdi {
    struct AudioRouteNodeVdi *sources;
    uint32_t sourcesLen;
    struct AudioRouteNodeVdi *sinks;
    uint32_t sinksLen;
};

union SceneDescVdi {
    uint32_t id;
} __attribute__((aligned(8)));

struct AudioSceneDescriptorVdi {
    union SceneDescVdi scene;
    struct AudioDeviceDescriptorVdi desc;
};

struct AudioMmapBufferDescriptorVdi {
    int8_t *memoryAddress;
    uint32_t memoryAddressLen;
    int32_t memoryFd;
    int32_t totalBufferFrames;
    int32_t transferFrameSize;
    int32_t isShareable;
    uint32_t offset;
    char *filePath;
    uint32_t syncInfoSize;
};

struct AudioCaptureFrameInfoVdi {
    int8_t *frame;
    uint32_t frameLen;
    uint64_t replyBytes;
    int8_t *frameEc;
    uint32_t frameEcLen;
    uint64_t replyBytesEc;
};

struct IAudioCallbackVdi;
typedef int32_t (*RenderCallbackVdi)(int32_t type, void *reserved, void *cookie);

struct IAudioRenderVdi {
    int32_t (*GetLatency)(struct IAudioRenderVdi *self, uint32_t *ms);
    int32_t (*RenderFrame)(struct IAudioRenderVdi *self, const int8_t *frame, uint32_t frameLen, uint64_t *replyBytes);
    int32_t (*GetRenderPosition)(struct IAudioRenderVdi *self, uint64_t *frames, struct AudioTimeStampVdi *time);
    int32_t (*SetRenderSpeed)(struct IAudioRenderVdi *self, float speed);
    int32_t (*GetRenderSpeed)(struct IAudioRenderVdi *self, float *speed);
    int32_t (*SetChannelMode)(struct IAudioRenderVdi *self, enum AudioChannelModeVdi mode);
    int32_t (*GetChannelMode)(struct IAudioRenderVdi *self, enum AudioChannelModeVdi *mode);
    int32_t (*RegCallback)(struct IAudioRenderVdi *self, RenderCallbackVdi audioCallback, void *cookie);
    int32_t (*DrainBuffer)(struct IAudioRenderVdi *self, enum AudioDrainNotifyTypeVdi *type);
    int32_t (*IsSupportsDrain)(struct IAudioRenderVdi *self, bool *support);
    int32_t (*CheckSceneCapability)(struct IAudioRenderVdi *self, const struct AudioSceneDescriptorVdi *scene,
        bool *supported);
    int32_t (*SelectScene)(struct IAudioRenderVdi *self, const struct AudioSceneDescriptorVdi *scene);
    int32_t (*SetMute)(struct IAudioRenderVdi *self, bool mute);
    int32_t (*GetMute)(struct IAudioRenderVdi *self, bool *mute);
    int32_t (*SetVolume)(struct IAudioRenderVdi *self, float volume);
    int32_t (*GetVolume)(struct IAudioRenderVdi *self, float *volume);
    int32_t (*GetGainThreshold)(struct IAudioRenderVdi *self, float *min, float *max);
    int32_t (*GetGain)(struct IAudioRenderVdi *self, float *gain);
    int32_t (*SetGain)(struct IAudioRenderVdi *self, float gain);
    int32_t (*GetFrameSize)(struct IAudioRenderVdi *self, uint64_t *size);
    int32_t (*GetFrameCount)(struct IAudioRenderVdi *self, uint64_t *count);
    int32_t (*SetSampleAttributes)(struct IAudioRenderVdi *self, const struct AudioSampleAttributesVdi *attrs);
    int32_t (*GetSampleAttributes)(struct IAudioRenderVdi *self, struct AudioSampleAttributesVdi *attrs);
    int32_t (*GetCurrentChannelId)(struct IAudioRenderVdi *self, uint32_t *channelId);
    int32_t (*SetExtraParams)(struct IAudioRenderVdi *self, const char *keyValueList);
    int32_t (*GetExtraParams)(struct IAudioRenderVdi *self, char *keyValueList, uint32_t keyValueListLen);
    int32_t (*ReqMmapBuffer)(struct IAudioRenderVdi *self, int32_t reqSize, struct AudioMmapBufferDescriptorVdi *desc);
    int32_t (*GetMmapPosition)(struct IAudioRenderVdi *self, uint64_t *frames, struct AudioTimeStampVdi *time);
    int32_t (*AddAudioEffect)(struct IAudioRenderVdi *self, uint64_t effectid);
    int32_t (*RemoveAudioEffect)(struct IAudioRenderVdi *self, uint64_t effectid);
    int32_t (*GetFrameBufferSize)(struct IAudioRenderVdi *self, uint64_t *bufferSize);
    int32_t (*Start)(struct IAudioRenderVdi *self);
    int32_t (*Stop)(struct IAudioRenderVdi *self);
    int32_t (*Pause)(struct IAudioRenderVdi *self);
    int32_t (*Resume)(struct IAudioRenderVdi *self);
    int32_t (*Flush)(struct IAudioRenderVdi *self);
    int32_t (*TurnStandbyMode)(struct IAudioRenderVdi *self);
    int32_t (*AudioDevDump)(struct IAudioRenderVdi *self, int32_t range, int32_t fd);
    int32_t (*IsSupportsPauseAndResume)(struct IAudioRenderVdi *self, bool *supportPause, bool *supportResume);
    int32_t (*SetBufferSize)(struct IAudioRenderVdi *self, uint32_t size);
};

struct IAudioCaptureVdi {
    int32_t (*CaptureFrame)(struct IAudioCaptureVdi *self, int8_t *frame, uint32_t *frameLen, uint64_t *replyBytes);
    int32_t (*CaptureFrameEc)(struct IAudioCaptureVdi *self, struct AudioCaptureFrameInfoVdi *info);
    int32_t (*GetCapturePosition)(struct IAudioCaptureVdi *self, uint64_t *frames, struct AudioTimeStampVdi *time);
    int32_t (*CheckSceneCapability)(struct IAudioCaptureVdi *self, const struct AudioSceneDescriptorVdi *scene,
        bool *supported);
    int32_t (*SelectScene)(struct IAudioCaptureVdi *self, const struct AudioSceneDescriptorVdi *scene);
    int32_t (*SetMute)(struct IAudioCaptureVdi *self, bool mute);
    int32_t (*GetMute)(struct IAudioCaptureVdi *self, bool *mute);
    int32_t (*SetVolume)(struct IAudioCaptureVdi *self, float volume);
    int32_t (*GetVolume)(struct IAudioCaptureVdi *self, float *volume);
    int32_t (*GetGainThreshold)(struct IAudioCaptureVdi *self, float *min, float *max);
    int32_t (*GetGain)(struct IAudioCaptureVdi *self, float *gain);
    int32_t (*SetGain)(struct IAudioCaptureVdi *self, float gain);
    int32_t (*GetFrameSize)(struct IAudioCaptureVdi *self, uint64_t *size);
    int32_t (*GetFrameCount)(struct IAudioCaptureVdi *self, uint64_t *count);
    int32_t (*SetSampleAttributes)(struct IAudioCaptureVdi *self, const struct AudioSampleAttributesVdi *attrs);
    int32_t (*GetSampleAttributes)(struct IAudioCaptureVdi *self, struct AudioSampleAttributesVdi *attrs);
    int32_t (*GetCurrentChannelId)(struct IAudioCaptureVdi *self, uint32_t *channelId);
    int32_t (*SetExtraParams)(struct IAudioCaptureVdi *self, const char *keyValueList);
    int32_t (*GetExtraParams)(struct IAudioCaptureVdi *self, char *keyValueList, uint32_t keyValueListLen);
    int32_t (*ReqMmapBuffer)(struct IAudioCaptureVdi *self, int32_t reqSize, struct AudioMmapBufferDescriptorVdi *desc);
    int32_t (*GetMmapPosition)(struct IAudioCaptureVdi *self, uint64_t *frames, struct AudioTimeStampVdi *time);
    int32_t (*AddAudioEffect)(struct IAudioCaptureVdi *self, uint64_t effectid);
    int32_t (*RemoveAudioEffect)(struct IAudioCaptureVdi *self, uint64_t effectid);
    int32_t (*GetFrameBufferSize)(struct IAudioCaptureVdi *self, uint64_t *bufferSize);
    int32_t (*Start)(struct IAudioCaptureVdi *self);
    int32_t (*Stop)(struct IAudioCaptureVdi *self);
    int32_t (*Pause)(struct IAudioCaptureVdi *self);
    int32_t (*Resume)(struct IAudioCaptureVdi *self);
    int32_t (*Flush)(struct IAudioCaptureVdi *self);
    int32_t (*TurnStandbyMode)(struct IAudioCaptureVdi *self);
    int32_t (*AudioDevDump)(struct IAudioCaptureVdi *self, int32_t range, int32_t fd);
    int32_t (*IsSupportsPauseAndResume)(struct IAudioCaptureVdi *self, bool *supportPause, bool *supportResume);
};

struct IAudioAdapterVdi {
    int32_t (*InitAllPorts)(struct IAudioAdapterVdi *self);
    int32_t (*CreateRender)(struct IAudioAdapterVdi *self, const struct AudioDeviceDescriptorVdi *desc,
        const struct AudioSampleAttributesVdi *attrs, struct IAudioRenderVdi **render);
    int32_t (*DestroyRender)(struct IAudioAdapterVdi *self, struct IAudioRenderVdi *render);
    int32_t (*CreateCapture)(struct IAudioAdapterVdi *self, const struct AudioDeviceDescriptorVdi *desc,
        const struct AudioSampleAttributesVdi *attrs, struct IAudioCaptureVdi **capture);
    int32_t (*DestroyCapture)(struct IAudioAdapterVdi *self, struct IAudioCaptureVdi *capture);
    int32_t (*GetPortCapability)(struct IAudioAdapterVdi *self, const struct AudioPortVdi *port,
        struct AudioPortCapabilityVdi *capability);
    int32_t (*SetPassthroughMode)(struct IAudioAdapterVdi *self, const struct AudioPortVdi *port,
        enum AudioPortPassthroughModeVdi mode);
    int32_t (*GetPassthroughMode)(struct IAudioAdapterVdi *self, const struct AudioPortVdi *port,
        enum AudioPortPassthroughModeVdi *mode);
    int32_t (*GetDeviceStatus)(struct IAudioAdapterVdi *self, struct AudioDeviceStatusVdi *status);
    int32_t (*UpdateAudioRoute)(struct IAudioAdapterVdi *self, const struct AudioRouteVdi *route, int32_t *routeHandle);
    int32_t (*ReleaseAudioRoute)(struct IAudioAdapterVdi *self, int32_t routeHandle);
    int32_t (*SetMicMute)(struct IAudioAdapterVdi *self, bool mute);
    int32_t (*GetMicMute)(struct IAudioAdapterVdi *self, bool *mute);
    int32_t (*SetVoiceVolume)(struct IAudioAdapterVdi *self, float volume);
    int32_t (*SetExtraParams)(struct IAudioAdapterVdi *self, enum AudioExtParamKeyVdi key, const char *condition,
        const char *value);
    int32_t (*GetExtraParams)(struct IAudioAdapterVdi *self, enum AudioExtParamKeyVdi key, const char *condition,
        char *value, uint32_t valueLen);
    int32_t (*RegExtraParamObserver)(struct IAudioAdapterVdi *self,
        struct IAudioCallbackVdi *audioCallback, int8_t cookie);
};

struct IAudioManagerVdi {
    int32_t (*GetAllAdapters)(struct IAudioManagerVdi *self,
        struct AudioAdapterDescriptorVdi *descs, uint32_t *descsLen);
    int32_t (*LoadAdapter)(struct IAudioManagerVdi *self, const struct AudioAdapterDescriptorVdi *desc,
        struct IAudioAdapterVdi **adapter);
    int32_t (*UnloadAdapter)(struct IAudioManagerVdi *self, struct IAudioAdapterVdi *adapter);
    int32_t (*ReleaseAudioManagerObject)(struct IAudioManagerVdi *self);
};

/* Compile-time ABI proof against commercial libaudio_primary_impl_vendor.z.so */
_Static_assert(sizeof(struct AudioPortVdi) == 0x10, "AudioPortVdi size");
_Static_assert(sizeof(struct AudioAdapterDescriptorVdi) == 0x18, "AudioAdapterDescriptorVdi size");
_Static_assert(offsetof(struct AudioPortCapabilityVdi, channelMasks) == 0x20, "channelMasks offset");
_Static_assert(offsetof(struct AudioPortCapabilityVdi, channelCount) == 0x28, "channelCount offset");
_Static_assert(offsetof(struct AudioPortCapabilityVdi, subPorts) == 0x30, "subPorts offset");
_Static_assert(offsetof(struct AudioPortCapabilityVdi, subPortsLen) == 0x38, "subPortsLen offset");
_Static_assert(offsetof(struct AudioPortCapabilityVdi, supportSampleFormats) == 0x40, "supportSampleFormats offset");
_Static_assert(offsetof(struct IAudioManagerVdi, UnloadAdapter) == 0x10, "IAudioManagerVdi::UnloadAdapter");
_Static_assert(offsetof(struct IAudioAdapterVdi, GetExtraParams) == 0x78, "IAudioAdapterVdi::GetExtraParams");
_Static_assert(offsetof(struct IAudioRenderVdi, RenderFrame) == 0x08, "IAudioRenderVdi::RenderFrame");
_Static_assert(offsetof(struct IAudioRenderVdi, SetRenderSpeed) == 0x18, "IAudioRenderVdi::SetRenderSpeed");
_Static_assert(offsetof(struct IAudioRenderVdi, SetVolume) == 0x70, "IAudioRenderVdi::SetVolume");
_Static_assert(offsetof(struct IAudioRenderVdi, AddAudioEffect) == 0xe0, "IAudioRenderVdi::AddAudioEffect");
_Static_assert(offsetof(struct IAudioRenderVdi, GetFrameBufferSize) == 0xf0, "IAudioRenderVdi::GetFrameBufferSize");
_Static_assert(offsetof(struct IAudioRenderVdi, Start) == 0xf8, "IAudioRenderVdi::Start");
_Static_assert(offsetof(struct IAudioRenderVdi, AudioDevDump) == 0x128, "IAudioRenderVdi::AudioDevDump");
_Static_assert(offsetof(struct IAudioRenderVdi, IsSupportsPauseAndResume) == 0x130, "IAudioRenderVdi::IsSupportsPauseAndResume");
_Static_assert(offsetof(struct IAudioRenderVdi, SetBufferSize) == 0x138, "IAudioRenderVdi::SetBufferSize");
_Static_assert(offsetof(struct IAudioCaptureVdi, IsSupportsPauseAndResume) == 0xf8, "IAudioCaptureVdi::IsSupportsPauseAndResume");

static void fill_now_ts(struct AudioTimeStampVdi *ts)
{
    if (!ts) return;
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) == 0) {
        ts->tvSec = (int64_t)now.tv_sec;
        ts->tvNSec = (int64_t)now.tv_nsec;
    } else {
        ts->tvSec = 0;
        ts->tvNSec = 0;
    }
}

static uint32_t bytes_per_sample(enum AudioFormatVdi fmt)
{
    switch (fmt) {
    case AUDIO_VDI_FORMAT_TYPE_PCM_8_BIT:  return 1;
    case AUDIO_VDI_FORMAT_TYPE_PCM_16_BIT: return 2;
    case AUDIO_VDI_FORMAT_TYPE_PCM_24_BIT: return 3;
    case AUDIO_VDI_FORMAT_TYPE_PCM_32_BIT:
    case AUDIO_VDI_FORMAT_TYPE_PCM_FLOAT:  return 4;
    default: return 2;
    }
}

static uint64_t calc_frame_size(const struct AudioSampleAttributesVdi *a)
{
    uint32_t ch = (a && a->channelCount > 0 && a->channelCount <= 16) ? a->channelCount : 2;
    uint32_t bps = a ? bytes_per_sample(a->format) : 2;
    return (uint64_t)ch * (uint64_t)bps;
}

/* ---------------- IAudioRenderVdi implementation ---------------- */

struct HoaRenderVdi {
    struct IAudioRenderVdi vtable;
    struct AudioSampleAttributesVdi attrs;
    bool started;
    bool paused;
    bool mute;
    float volume;
    float gain;
    float speed;
    enum AudioChannelModeVdi channelMode;
    uint32_t bufferSize;
    uint64_t totalFrames;
};

static int32_t rnd_GetLatency(struct IAudioRenderVdi *self, uint32_t *ms)
{
    if (!self || !ms) return HDF_ERR_INVALID_PARAM;
    *ms = 20;
    return HDF_SUCCESS;
}

static int32_t rnd_RenderFrame(struct IAudioRenderVdi *self, const int8_t *frame,
                               uint32_t frameLen, uint64_t *replyBytes)
{
    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;
    if (!r || !frame || !replyBytes) return HDF_ERR_INVALID_PARAM;
    uint64_t fsz = calc_frame_size(&r->attrs);
    r->totalFrames += (fsz > 0) ? (frameLen / fsz) : 0;
    *replyBytes = frameLen;
    return HDF_SUCCESS;
}

static int32_t rnd_GetRenderPosition(struct IAudioRenderVdi *self, uint64_t *frames,
                                     struct AudioTimeStampVdi *time)
{
    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;
    if (!r || !frames || !time) return HDF_ERR_INVALID_PARAM;
    *frames = r->totalFrames;
    fill_now_ts(time);
    return HDF_SUCCESS;
}

static int32_t rnd_SetRenderSpeed(struct IAudioRenderVdi *self, float speed)
{
    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;
    if (!r) return HDF_ERR_INVALID_PARAM;
    r->speed = speed;
    return HDF_SUCCESS;
}

static int32_t rnd_GetRenderSpeed(struct IAudioRenderVdi *self, float *speed)
{
    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;
    if (!r || !speed) return HDF_ERR_INVALID_PARAM;
    *speed = r->speed;
    return HDF_SUCCESS;
}

static int32_t rnd_SetChannelMode(struct IAudioRenderVdi *self, enum AudioChannelModeVdi mode)
{
    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;
    if (!r) return HDF_ERR_INVALID_PARAM;
    r->channelMode = mode;
    return HDF_SUCCESS;
}

static int32_t rnd_GetChannelMode(struct IAudioRenderVdi *self, enum AudioChannelModeVdi *mode)
{
    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;
    if (!r || !mode) return HDF_ERR_INVALID_PARAM;
    *mode = r->channelMode;
    return HDF_SUCCESS;
}

static int32_t rnd_RegCallback(struct IAudioRenderVdi *self, RenderCallbackVdi cb, void *cookie)
{
    (void)self; (void)cb; (void)cookie;
    return HDF_SUCCESS;
}

static int32_t rnd_DrainBuffer(struct IAudioRenderVdi *self, enum AudioDrainNotifyTypeVdi *type)
{
    (void)self; (void)type;
    return HDF_SUCCESS;
}

static int32_t rnd_IsSupportsDrain(struct IAudioRenderVdi *self, bool *support)
{
    if (!self || !support) return HDF_ERR_INVALID_PARAM;
    *support = false;
    return HDF_SUCCESS;
}

static int32_t rnd_CheckSceneCapability(struct IAudioRenderVdi *self,
                                        const struct AudioSceneDescriptorVdi *scene, bool *supported)
{
    (void)scene;
    if (!self || !supported) return HDF_ERR_INVALID_PARAM;
    *supported = true;
    return HDF_SUCCESS;
}

static int32_t rnd_SelectScene(struct IAudioRenderVdi *self,
                               const struct AudioSceneDescriptorVdi *scene)
{
    (void)scene;
    return self ? HDF_SUCCESS : HDF_ERR_INVALID_PARAM;
}

static int32_t rnd_SetMute(struct IAudioRenderVdi *self, bool mute)
{
    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;
    if (!r) return HDF_ERR_INVALID_PARAM;
    r->mute = mute;
    return HDF_SUCCESS;
}

static int32_t rnd_GetMute(struct IAudioRenderVdi *self, bool *mute)
{
    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;
    if (!r || !mute) return HDF_ERR_INVALID_PARAM;
    *mute = r->mute;
    return HDF_SUCCESS;
}

static int32_t rnd_SetVolume(struct IAudioRenderVdi *self, float volume)
{
    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;
    if (!r) return HDF_ERR_INVALID_PARAM;
    r->volume = volume;
    return HDF_SUCCESS;
}

static int32_t rnd_GetVolume(struct IAudioRenderVdi *self, float *volume)
{
    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;
    if (!r || !volume) return HDF_ERR_INVALID_PARAM;
    *volume = r->volume;
    return HDF_SUCCESS;
}

static int32_t rnd_GetGainThreshold(struct IAudioRenderVdi *self, float *min, float *max)
{
    if (!self || !min || !max) return HDF_ERR_INVALID_PARAM;
    *min = 0.0f;
    *max = 15.0f;
    return HDF_SUCCESS;
}

static int32_t rnd_GetGain(struct IAudioRenderVdi *self, float *gain)
{
    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;
    if (!r || !gain) return HDF_ERR_INVALID_PARAM;
    *gain = r->gain;
    return HDF_SUCCESS;
}

static int32_t rnd_SetGain(struct IAudioRenderVdi *self, float gain)
{
    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;
    if (!r) return HDF_ERR_INVALID_PARAM;
    r->gain = gain;
    return HDF_SUCCESS;
}

static int32_t rnd_GetFrameSize(struct IAudioRenderVdi *self, uint64_t *size)
{
    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;
    if (!r || !size) return HDF_ERR_INVALID_PARAM;
    *size = calc_frame_size(&r->attrs);
    return HDF_SUCCESS;
}

static int32_t rnd_GetFrameCount(struct IAudioRenderVdi *self, uint64_t *count)
{
    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;
    if (!r || !count) return HDF_ERR_INVALID_PARAM;
    uint64_t fsz = calc_frame_size(&r->attrs);
    *count = fsz ? (r->bufferSize / fsz) : 960;
    return HDF_SUCCESS;
}

static int32_t rnd_SetSampleAttributes(struct IAudioRenderVdi *self,
                                       const struct AudioSampleAttributesVdi *attrs)
{
    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;
    if (!r || !attrs) return HDF_ERR_INVALID_PARAM;
    r->attrs = *attrs;
    return HDF_SUCCESS;
}

static int32_t rnd_GetSampleAttributes(struct IAudioRenderVdi *self,
                                       struct AudioSampleAttributesVdi *attrs)
{
    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;
    if (!r || !attrs) return HDF_ERR_INVALID_PARAM;
    *attrs = r->attrs;
    return HDF_SUCCESS;
}

static int32_t rnd_GetCurrentChannelId(struct IAudioRenderVdi *self, uint32_t *channelId)
{
    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;
    if (!r || !channelId) return HDF_ERR_INVALID_PARAM;
    *channelId = r->attrs.channelCount ? r->attrs.channelCount : 2;
    return HDF_SUCCESS;
}

static int32_t rnd_SetExtraParams(struct IAudioRenderVdi *self, const char *kv)
{
    (void)kv;
    return self ? HDF_SUCCESS : HDF_ERR_INVALID_PARAM;
}

static int32_t rnd_GetExtraParams(struct IAudioRenderVdi *self, char *kv, uint32_t len)
{
    if (!self || !kv || len == 0) return HDF_ERR_INVALID_PARAM;
    kv[0] = '\0';
    return HDF_SUCCESS;
}

static int32_t rnd_ReqMmapBuffer(struct IAudioRenderVdi *self, int32_t reqSize,
                                 struct AudioMmapBufferDescriptorVdi *desc)
{
    (void)self; (void)reqSize; (void)desc;
    return HDF_ERR_NOT_SUPPORT;
}

static int32_t rnd_GetMmapPosition(struct IAudioRenderVdi *self, uint64_t *frames,
                                   struct AudioTimeStampVdi *time)
{
    return rnd_GetRenderPosition(self, frames, time);
}

static int32_t rnd_AddAudioEffect(struct IAudioRenderVdi *self, uint64_t effectid)
{
    (void)effectid;
    return self ? HDF_SUCCESS : HDF_ERR_INVALID_PARAM;
}

static int32_t rnd_RemoveAudioEffect(struct IAudioRenderVdi *self, uint64_t effectid)
{
    (void)effectid;
    return self ? HDF_SUCCESS : HDF_ERR_INVALID_PARAM;
}

static int32_t rnd_GetFrameBufferSize(struct IAudioRenderVdi *self, uint64_t *bufferSize)
{
    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;
    if (!r || !bufferSize) return HDF_ERR_INVALID_PARAM;
    *bufferSize = r->bufferSize;
    return HDF_SUCCESS;
}

static int32_t rnd_Start(struct IAudioRenderVdi *self)
{
    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;
    if (!r) return HDF_ERR_INVALID_PARAM;
    r->started = true;
    r->paused = false;
    return HDF_SUCCESS;
}

static int32_t rnd_Stop(struct IAudioRenderVdi *self)
{
    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;
    if (!r) return HDF_ERR_INVALID_PARAM;
    r->started = false;
    r->paused = false;
    return HDF_SUCCESS;
}

static int32_t rnd_Pause(struct IAudioRenderVdi *self)
{
    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;
    if (!r) return HDF_ERR_INVALID_PARAM;
    r->paused = true;
    return HDF_SUCCESS;
}

static int32_t rnd_Resume(struct IAudioRenderVdi *self)
{
    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;
    if (!r) return HDF_ERR_INVALID_PARAM;
    r->paused = false;
    return HDF_SUCCESS;
}

static int32_t rnd_Flush(struct IAudioRenderVdi *self)
{
    return self ? HDF_SUCCESS : HDF_ERR_INVALID_PARAM;
}

static int32_t rnd_TurnStandbyMode(struct IAudioRenderVdi *self)
{
    return self ? HDF_SUCCESS : HDF_ERR_INVALID_PARAM;
}

static int32_t rnd_AudioDevDump(struct IAudioRenderVdi *self, int32_t range, int32_t fd)
{
    (void)range; (void)fd;
    return self ? HDF_SUCCESS : HDF_ERR_INVALID_PARAM;
}

static int32_t rnd_IsSupportsPauseAndResume(struct IAudioRenderVdi *self,
                                            bool *supportPause, bool *supportResume)
{
    if (!self || !supportPause || !supportResume) return HDF_ERR_INVALID_PARAM;
    *supportPause = true;
    *supportResume = true;
    return HDF_SUCCESS;
}

static int32_t rnd_SetBufferSize(struct IAudioRenderVdi *self, uint32_t size)
{
    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;
    if (!r) return HDF_ERR_INVALID_PARAM;
    if (size > 0 && size <= 1024 * 1024) r->bufferSize = size;
    return HDF_SUCCESS;
}

/* ---------------- IAudioCaptureVdi implementation ---------------- */

struct HoaCaptureVdi {
    struct IAudioCaptureVdi vtable;
    struct AudioSampleAttributesVdi attrs;
    bool started;
    bool paused;
    bool mute;
    float volume;
    float gain;
    uint32_t bufferSize;
    uint64_t totalFrames;
};

static int32_t cap_CaptureFrame(struct IAudioCaptureVdi *self, int8_t *frame,
                                uint32_t *frameLen, uint64_t *replyBytes)
{
    struct HoaCaptureVdi *c = (struct HoaCaptureVdi *)self;
    if (!c || !frame || !frameLen || !replyBytes) return HDF_ERR_INVALID_PARAM;
    uint32_t n = *frameLen;
    if (n > 0) memset(frame, 0, n);
    uint64_t fsz = calc_frame_size(&c->attrs);
    c->totalFrames += (fsz > 0) ? (n / fsz) : 0;
    *replyBytes = n;
    return HDF_SUCCESS;
}

static int32_t cap_CaptureFrameEc(struct IAudioCaptureVdi *self,
                                  struct AudioCaptureFrameInfoVdi *info)
{
    struct HoaCaptureVdi *c = (struct HoaCaptureVdi *)self;
    if (!c || !info) return HDF_ERR_INVALID_PARAM;
    if (info->frame && info->frameLen > 0) memset(info->frame, 0, info->frameLen);
    if (info->frameEc && info->frameEcLen > 0) memset(info->frameEc, 0, info->frameEcLen);
    info->replyBytes = info->frameLen;
    info->replyBytesEc = info->frameEcLen;
    return HDF_SUCCESS;
}

static int32_t cap_GetCapturePosition(struct IAudioCaptureVdi *self, uint64_t *frames,
                                      struct AudioTimeStampVdi *time)
{
    struct HoaCaptureVdi *c = (struct HoaCaptureVdi *)self;
    if (!c || !frames || !time) return HDF_ERR_INVALID_PARAM;
    *frames = c->totalFrames;
    fill_now_ts(time);
    return HDF_SUCCESS;
}

static int32_t cap_CheckSceneCapability(struct IAudioCaptureVdi *self,
                                        const struct AudioSceneDescriptorVdi *scene, bool *supported)
{
    (void)scene;
    if (!self || !supported) return HDF_ERR_INVALID_PARAM;
    *supported = true;
    return HDF_SUCCESS;
}

static int32_t cap_SelectScene(struct IAudioCaptureVdi *self,
                               const struct AudioSceneDescriptorVdi *scene)
{
    (void)scene;
    return self ? HDF_SUCCESS : HDF_ERR_INVALID_PARAM;
}

static int32_t cap_SetMute(struct IAudioCaptureVdi *self, bool mute)
{
    struct HoaCaptureVdi *c = (struct HoaCaptureVdi *)self;
    if (!c) return HDF_ERR_INVALID_PARAM;
    c->mute = mute;
    return HDF_SUCCESS;
}

static int32_t cap_GetMute(struct IAudioCaptureVdi *self, bool *mute)
{
    struct HoaCaptureVdi *c = (struct HoaCaptureVdi *)self;
    if (!c || !mute) return HDF_ERR_INVALID_PARAM;
    *mute = c->mute;
    return HDF_SUCCESS;
}

static int32_t cap_SetVolume(struct IAudioCaptureVdi *self, float volume)
{
    struct HoaCaptureVdi *c = (struct HoaCaptureVdi *)self;
    if (!c) return HDF_ERR_INVALID_PARAM;
    c->volume = volume;
    return HDF_SUCCESS;
}

static int32_t cap_GetVolume(struct IAudioCaptureVdi *self, float *volume)
{
    struct HoaCaptureVdi *c = (struct HoaCaptureVdi *)self;
    if (!c || !volume) return HDF_ERR_INVALID_PARAM;
    *volume = c->volume;
    return HDF_SUCCESS;
}

static int32_t cap_GetGainThreshold(struct IAudioCaptureVdi *self, float *min, float *max)
{
    if (!self || !min || !max) return HDF_ERR_INVALID_PARAM;
    *min = 0.0f;
    *max = 15.0f;
    return HDF_SUCCESS;
}

static int32_t cap_GetGain(struct IAudioCaptureVdi *self, float *gain)
{
    struct HoaCaptureVdi *c = (struct HoaCaptureVdi *)self;
    if (!c || !gain) return HDF_ERR_INVALID_PARAM;
    *gain = c->gain;
    return HDF_SUCCESS;
}

static int32_t cap_SetGain(struct IAudioCaptureVdi *self, float gain)
{
    struct HoaCaptureVdi *c = (struct HoaCaptureVdi *)self;
    if (!c) return HDF_ERR_INVALID_PARAM;
    c->gain = gain;
    return HDF_SUCCESS;
}

static int32_t cap_GetFrameSize(struct IAudioCaptureVdi *self, uint64_t *size)
{
    struct HoaCaptureVdi *c = (struct HoaCaptureVdi *)self;
    if (!c || !size) return HDF_ERR_INVALID_PARAM;
    *size = calc_frame_size(&c->attrs);
    return HDF_SUCCESS;
}

static int32_t cap_GetFrameCount(struct IAudioCaptureVdi *self, uint64_t *count)
{
    struct HoaCaptureVdi *c = (struct HoaCaptureVdi *)self;
    if (!c || !count) return HDF_ERR_INVALID_PARAM;
    uint64_t fsz = calc_frame_size(&c->attrs);
    *count = fsz ? (c->bufferSize / fsz) : 960;
    return HDF_SUCCESS;
}

static int32_t cap_SetSampleAttributes(struct IAudioCaptureVdi *self,
                                       const struct AudioSampleAttributesVdi *attrs)
{
    struct HoaCaptureVdi *c = (struct HoaCaptureVdi *)self;
    if (!c || !attrs) return HDF_ERR_INVALID_PARAM;
    c->attrs = *attrs;
    return HDF_SUCCESS;
}

static int32_t cap_GetSampleAttributes(struct IAudioCaptureVdi *self,
                                       struct AudioSampleAttributesVdi *attrs)
{
    struct HoaCaptureVdi *c = (struct HoaCaptureVdi *)self;
    if (!c || !attrs) return HDF_ERR_INVALID_PARAM;
    *attrs = c->attrs;
    return HDF_SUCCESS;
}

static int32_t cap_GetCurrentChannelId(struct IAudioCaptureVdi *self, uint32_t *channelId)
{
    struct HoaCaptureVdi *c = (struct HoaCaptureVdi *)self;
    if (!c || !channelId) return HDF_ERR_INVALID_PARAM;
    *channelId = c->attrs.channelCount ? c->attrs.channelCount : 2;
    return HDF_SUCCESS;
}

static int32_t cap_SetExtraParams(struct IAudioCaptureVdi *self, const char *kv)
{
    (void)kv;
    return self ? HDF_SUCCESS : HDF_ERR_INVALID_PARAM;
}

static int32_t cap_GetExtraParams(struct IAudioCaptureVdi *self, char *kv, uint32_t len)
{
    if (!self || !kv || len == 0) return HDF_ERR_INVALID_PARAM;
    kv[0] = '\0';
    return HDF_SUCCESS;
}

static int32_t cap_ReqMmapBuffer(struct IAudioCaptureVdi *self, int32_t reqSize,
                                 struct AudioMmapBufferDescriptorVdi *desc)
{
    (void)self; (void)reqSize; (void)desc;
    return HDF_ERR_NOT_SUPPORT;
}

static int32_t cap_GetMmapPosition(struct IAudioCaptureVdi *self, uint64_t *frames,
                                   struct AudioTimeStampVdi *time)
{
    return cap_GetCapturePosition(self, frames, time);
}

static int32_t cap_AddAudioEffect(struct IAudioCaptureVdi *self, uint64_t effectid)
{
    (void)effectid;
    return self ? HDF_SUCCESS : HDF_ERR_INVALID_PARAM;
}

static int32_t cap_RemoveAudioEffect(struct IAudioCaptureVdi *self, uint64_t effectid)
{
    (void)effectid;
    return self ? HDF_SUCCESS : HDF_ERR_INVALID_PARAM;
}

static int32_t cap_GetFrameBufferSize(struct IAudioCaptureVdi *self, uint64_t *bufferSize)
{
    struct HoaCaptureVdi *c = (struct HoaCaptureVdi *)self;
    if (!c || !bufferSize) return HDF_ERR_INVALID_PARAM;
    *bufferSize = c->bufferSize;
    return HDF_SUCCESS;
}

static int32_t cap_Start(struct IAudioCaptureVdi *self)
{
    struct HoaCaptureVdi *c = (struct HoaCaptureVdi *)self;
    if (!c) return HDF_ERR_INVALID_PARAM;
    c->started = true;
    c->paused = false;
    return HDF_SUCCESS;
}

static int32_t cap_Stop(struct IAudioCaptureVdi *self)
{
    struct HoaCaptureVdi *c = (struct HoaCaptureVdi *)self;
    if (!c) return HDF_ERR_INVALID_PARAM;
    c->started = false;
    c->paused = false;
    return HDF_SUCCESS;
}

static int32_t cap_Pause(struct IAudioCaptureVdi *self)
{
    struct HoaCaptureVdi *c = (struct HoaCaptureVdi *)self;
    if (!c) return HDF_ERR_INVALID_PARAM;
    c->paused = true;
    return HDF_SUCCESS;
}

static int32_t cap_Resume(struct IAudioCaptureVdi *self)
{
    struct HoaCaptureVdi *c = (struct HoaCaptureVdi *)self;
    if (!c) return HDF_ERR_INVALID_PARAM;
    c->paused = false;
    return HDF_SUCCESS;
}

static int32_t cap_Flush(struct IAudioCaptureVdi *self)
{
    return self ? HDF_SUCCESS : HDF_ERR_INVALID_PARAM;
}

static int32_t cap_TurnStandbyMode(struct IAudioCaptureVdi *self)
{
    return self ? HDF_SUCCESS : HDF_ERR_INVALID_PARAM;
}

static int32_t cap_AudioDevDump(struct IAudioCaptureVdi *self, int32_t range, int32_t fd)
{
    (void)range; (void)fd;
    return self ? HDF_SUCCESS : HDF_ERR_INVALID_PARAM;
}

static int32_t cap_IsSupportsPauseAndResume(struct IAudioCaptureVdi *self,
                                            bool *supportPause, bool *supportResume)
{
    if (!self || !supportPause || !supportResume) return HDF_ERR_INVALID_PARAM;
    *supportPause = true;
    *supportResume = true;
    return HDF_SUCCESS;
}

/* ---------------- IAudioAdapterVdi implementation ---------------- */

struct HoaAdapterVdi {
    struct IAudioAdapterVdi vtable;
    bool micMute;
    float voiceVolume;
    enum AudioPortPassthroughModeVdi passthroughMode;
    int32_t nextRouteHandle;
};

static enum AudioFormatVdi g_supported_formats[2] = {
    AUDIO_VDI_FORMAT_TYPE_PCM_16_BIT,
    AUDIO_VDI_FORMAT_TYPE_PCM_32_BIT,
};

static enum AudioSampleFormatVdi g_supported_sample_formats[2] = {
    AUDIO_VDI_SAMPLE_FORMAT_S16,
    AUDIO_VDI_SAMPLE_FORMAT_S32,
};

static struct AudioSubPortCapabilityVdi g_subport_out = {
    .portId = 0,
    .desc = "primary",
    .mask = PORT_VDI_PASSTHROUGH_LPCM,
};

static struct AudioSubPortCapabilityVdi g_subport_in = {
    .portId = 11,
    .desc = "primary",
    .mask = PORT_VDI_PASSTHROUGH_LPCM,
};

static int32_t adp_InitAllPorts(struct IAudioAdapterVdi *self)
{
    return self ? HDF_SUCCESS : HDF_ERR_INVALID_PARAM;
}

static int32_t adp_CreateRender(struct IAudioAdapterVdi *self,
                                const struct AudioDeviceDescriptorVdi *desc,
                                const struct AudioSampleAttributesVdi *attrs,
                                struct IAudioRenderVdi **render)
{
    (void)desc;
    if (!self || !render) return HDF_ERR_INVALID_PARAM;
    struct HoaRenderVdi *r = (struct HoaRenderVdi *)calloc(1, sizeof(*r));
    if (!r) return HDF_FAILURE;

    r->vtable.GetLatency = rnd_GetLatency;
    r->vtable.RenderFrame = rnd_RenderFrame;
    r->vtable.GetRenderPosition = rnd_GetRenderPosition;
    r->vtable.SetRenderSpeed = rnd_SetRenderSpeed;
    r->vtable.GetRenderSpeed = rnd_GetRenderSpeed;
    r->vtable.SetChannelMode = rnd_SetChannelMode;
    r->vtable.GetChannelMode = rnd_GetChannelMode;
    r->vtable.RegCallback = rnd_RegCallback;
    r->vtable.DrainBuffer = rnd_DrainBuffer;
    r->vtable.IsSupportsDrain = rnd_IsSupportsDrain;
    r->vtable.CheckSceneCapability = rnd_CheckSceneCapability;
    r->vtable.SelectScene = rnd_SelectScene;
    r->vtable.SetMute = rnd_SetMute;
    r->vtable.GetMute = rnd_GetMute;
    r->vtable.SetVolume = rnd_SetVolume;
    r->vtable.GetVolume = rnd_GetVolume;
    r->vtable.GetGainThreshold = rnd_GetGainThreshold;
    r->vtable.GetGain = rnd_GetGain;
    r->vtable.SetGain = rnd_SetGain;
    r->vtable.GetFrameSize = rnd_GetFrameSize;
    r->vtable.GetFrameCount = rnd_GetFrameCount;
    r->vtable.SetSampleAttributes = rnd_SetSampleAttributes;
    r->vtable.GetSampleAttributes = rnd_GetSampleAttributes;
    r->vtable.GetCurrentChannelId = rnd_GetCurrentChannelId;
    r->vtable.SetExtraParams = rnd_SetExtraParams;
    r->vtable.GetExtraParams = rnd_GetExtraParams;
    r->vtable.ReqMmapBuffer = rnd_ReqMmapBuffer;
    r->vtable.GetMmapPosition = rnd_GetMmapPosition;
    r->vtable.AddAudioEffect = rnd_AddAudioEffect;
    r->vtable.RemoveAudioEffect = rnd_RemoveAudioEffect;
    r->vtable.GetFrameBufferSize = rnd_GetFrameBufferSize;
    r->vtable.Start = rnd_Start;
    r->vtable.Stop = rnd_Stop;
    r->vtable.Pause = rnd_Pause;
    r->vtable.Resume = rnd_Resume;
    r->vtable.Flush = rnd_Flush;
    r->vtable.TurnStandbyMode = rnd_TurnStandbyMode;
    r->vtable.AudioDevDump = rnd_AudioDevDump;
    r->vtable.IsSupportsPauseAndResume = rnd_IsSupportsPauseAndResume;
    r->vtable.SetBufferSize = rnd_SetBufferSize;

    if (attrs) {
        r->attrs = *attrs;
    } else {
        r->attrs.format = AUDIO_VDI_FORMAT_TYPE_PCM_16_BIT;
        r->attrs.sampleRate = 48000;
        r->attrs.channelCount = 2;
        r->attrs.interleaved = true;
    }
    r->volume = 0.5f;
    r->gain = 1.0f;
    r->speed = 1.0f;
    r->channelMode = AUDIO_VDI_CHANNEL_NORMAL;
    r->bufferSize = 7680;
    *render = &r->vtable;
    return HDF_SUCCESS;
}

static int32_t adp_DestroyRender(struct IAudioAdapterVdi *self, struct IAudioRenderVdi *render)
{
    if (!self || !render) return HDF_ERR_INVALID_PARAM;
    free(render);
    return HDF_SUCCESS;
}

static int32_t adp_CreateCapture(struct IAudioAdapterVdi *self,
                                 const struct AudioDeviceDescriptorVdi *desc,
                                 const struct AudioSampleAttributesVdi *attrs,
                                 struct IAudioCaptureVdi **capture)
{
    (void)desc;
    if (!self || !capture) return HDF_ERR_INVALID_PARAM;
    struct HoaCaptureVdi *c = (struct HoaCaptureVdi *)calloc(1, sizeof(*c));
    if (!c) return HDF_FAILURE;

    c->vtable.CaptureFrame = cap_CaptureFrame;
    c->vtable.CaptureFrameEc = cap_CaptureFrameEc;
    c->vtable.GetCapturePosition = cap_GetCapturePosition;
    c->vtable.CheckSceneCapability = cap_CheckSceneCapability;
    c->vtable.SelectScene = cap_SelectScene;
    c->vtable.SetMute = cap_SetMute;
    c->vtable.GetMute = cap_GetMute;
    c->vtable.SetVolume = cap_SetVolume;
    c->vtable.GetVolume = cap_GetVolume;
    c->vtable.GetGainThreshold = cap_GetGainThreshold;
    c->vtable.GetGain = cap_GetGain;
    c->vtable.SetGain = cap_SetGain;
    c->vtable.GetFrameSize = cap_GetFrameSize;
    c->vtable.GetFrameCount = cap_GetFrameCount;
    c->vtable.SetSampleAttributes = cap_SetSampleAttributes;
    c->vtable.GetSampleAttributes = cap_GetSampleAttributes;
    c->vtable.GetCurrentChannelId = cap_GetCurrentChannelId;
    c->vtable.SetExtraParams = cap_SetExtraParams;
    c->vtable.GetExtraParams = cap_GetExtraParams;
    c->vtable.ReqMmapBuffer = cap_ReqMmapBuffer;
    c->vtable.GetMmapPosition = cap_GetMmapPosition;
    c->vtable.AddAudioEffect = cap_AddAudioEffect;
    c->vtable.RemoveAudioEffect = cap_RemoveAudioEffect;
    c->vtable.GetFrameBufferSize = cap_GetFrameBufferSize;
    c->vtable.Start = cap_Start;
    c->vtable.Stop = cap_Stop;
    c->vtable.Pause = cap_Pause;
    c->vtable.Resume = cap_Resume;
    c->vtable.Flush = cap_Flush;
    c->vtable.TurnStandbyMode = cap_TurnStandbyMode;
    c->vtable.AudioDevDump = cap_AudioDevDump;
    c->vtable.IsSupportsPauseAndResume = cap_IsSupportsPauseAndResume;

    if (attrs) {
        c->attrs = *attrs;
    } else {
        c->attrs.format = AUDIO_VDI_FORMAT_TYPE_PCM_16_BIT;
        c->attrs.sampleRate = 48000;
        c->attrs.channelCount = 2;
        c->attrs.interleaved = true;
    }
    c->volume = 0.5f;
    c->gain = 1.0f;
    c->bufferSize = 7680;
    *capture = &c->vtable;
    return HDF_SUCCESS;
}

static int32_t adp_DestroyCapture(struct IAudioAdapterVdi *self, struct IAudioCaptureVdi *capture)
{
    if (!self || !capture) return HDF_ERR_INVALID_PARAM;
    free(capture);
    return HDF_SUCCESS;
}

static int32_t adp_GetPortCapability(struct IAudioAdapterVdi *self,
                                     const struct AudioPortVdi *port,
                                     struct AudioPortCapabilityVdi *cap)
{
    if (!self || !port || !cap) return HDF_ERR_INVALID_PARAM;
    memset(cap, 0, sizeof(*cap));
    cap->deviceType = (port->dir == PORT_VDI_IN) ? 2 : 1;
    cap->deviceId = port->portId;
    cap->hardwareMode = true;
    cap->formatNum = 2;
    cap->formats = g_supported_formats;
    cap->formatsLen = 2;
    cap->sampleRateMasks = 0x100u | 0x80u | 0x20u; /* 48000 | 44100 | 16000 */
    cap->channelMasks = AUDIO_VDI_CHANNEL_STEREO;
    cap->channelCount = 2;
    cap->subPorts = (port->dir == PORT_VDI_IN) ? &g_subport_in : &g_subport_out;
    cap->subPortsLen = 1;
    cap->supportSampleFormats = g_supported_sample_formats;
    cap->supportSampleFormatsLen = 2;
    return HDF_SUCCESS;
}

static int32_t adp_SetPassthroughMode(struct IAudioAdapterVdi *self,
                                      const struct AudioPortVdi *port,
                                      enum AudioPortPassthroughModeVdi mode)
{
    struct HoaAdapterVdi *a = (struct HoaAdapterVdi *)self;
    (void)port;
    if (!a) return HDF_ERR_INVALID_PARAM;
    a->passthroughMode = mode;
    return HDF_SUCCESS;
}

static int32_t adp_GetPassthroughMode(struct IAudioAdapterVdi *self,
                                      const struct AudioPortVdi *port,
                                      enum AudioPortPassthroughModeVdi *mode)
{
    struct HoaAdapterVdi *a = (struct HoaAdapterVdi *)self;
    (void)port;
    if (!a || !mode) return HDF_ERR_INVALID_PARAM;
    *mode = a->passthroughMode;
    return HDF_SUCCESS;
}

static int32_t adp_GetDeviceStatus(struct IAudioAdapterVdi *self,
                                   struct AudioDeviceStatusVdi *status)
{
    if (!self || !status) return HDF_ERR_INVALID_PARAM;
    status->pnpStatus = 0;
    return HDF_SUCCESS;
}

static int32_t adp_UpdateAudioRoute(struct IAudioAdapterVdi *self,
                                    const struct AudioRouteVdi *route, int32_t *routeHandle)
{
    struct HoaAdapterVdi *a = (struct HoaAdapterVdi *)self;
    (void)route;
    if (!a || !routeHandle) return HDF_ERR_INVALID_PARAM;
    if (a->nextRouteHandle <= 0) a->nextRouteHandle = 1;
    *routeHandle = a->nextRouteHandle++;
    return HDF_SUCCESS;
}

static int32_t adp_ReleaseAudioRoute(struct IAudioAdapterVdi *self, int32_t routeHandle)
{
    (void)routeHandle;
    return self ? HDF_SUCCESS : HDF_ERR_INVALID_PARAM;
}

static int32_t adp_SetMicMute(struct IAudioAdapterVdi *self, bool mute)
{
    struct HoaAdapterVdi *a = (struct HoaAdapterVdi *)self;
    if (!a) return HDF_ERR_INVALID_PARAM;
    a->micMute = mute;
    return HDF_SUCCESS;
}

static int32_t adp_GetMicMute(struct IAudioAdapterVdi *self, bool *mute)
{
    struct HoaAdapterVdi *a = (struct HoaAdapterVdi *)self;
    if (!a || !mute) return HDF_ERR_INVALID_PARAM;
    *mute = a->micMute;
    return HDF_SUCCESS;
}

static int32_t adp_SetVoiceVolume(struct IAudioAdapterVdi *self, float volume)
{
    struct HoaAdapterVdi *a = (struct HoaAdapterVdi *)self;
    if (!a) return HDF_ERR_INVALID_PARAM;
    a->voiceVolume = volume;
    return HDF_SUCCESS;
}

static int32_t adp_SetExtraParams(struct IAudioAdapterVdi *self, enum AudioExtParamKeyVdi key,
                                  const char *condition, const char *value)
{
    (void)key; (void)condition; (void)value;
    return self ? HDF_SUCCESS : HDF_ERR_INVALID_PARAM;
}

static int32_t adp_GetExtraParams(struct IAudioAdapterVdi *self, enum AudioExtParamKeyVdi key,
                                  const char *condition, char *value, uint32_t valueLen)
{
    (void)key; (void)condition;
    if (!self || !value || valueLen == 0) return HDF_ERR_INVALID_PARAM;
    value[0] = '\0';
    return HDF_SUCCESS;
}

static int32_t adp_RegExtraParamObserver(struct IAudioAdapterVdi *self,
                                         struct IAudioCallbackVdi *cb, int8_t cookie)
{
    (void)cb; (void)cookie;
    return self ? HDF_SUCCESS : HDF_ERR_INVALID_PARAM;
}

/* ---------------- IAudioManagerVdi implementation ---------------- */

static struct AudioPortVdi g_primary_ports[2] = {
    { .dir = PORT_VDI_OUT, .portId = 0,  .portName = "primary" },
    { .dir = PORT_VDI_IN,  .portId = 11, .portName = "primary" },
};

static int32_t mgr_GetAllAdapters(struct IAudioManagerVdi *self,
                                  struct AudioAdapterDescriptorVdi *descs, uint32_t *descsLen)
{
    if (!self || !descs || !descsLen || *descsLen == 0) return HDF_ERR_INVALID_PARAM;
    descs[0].adapterName = "primary";
    descs[0].ports = g_primary_ports;
    descs[0].portsLen = 2;
    *descsLen = 1;
    return HDF_SUCCESS;
}

static int32_t mgr_LoadAdapter(struct IAudioManagerVdi *self,
                               const struct AudioAdapterDescriptorVdi *desc,
                               struct IAudioAdapterVdi **adapter)
{
    if (!self || !desc || !desc->adapterName || !adapter) return HDF_ERR_INVALID_PARAM;
    struct HoaAdapterVdi *a = (struct HoaAdapterVdi *)calloc(1, sizeof(*a));
    if (!a) return HDF_FAILURE;

    a->vtable.InitAllPorts = adp_InitAllPorts;
    a->vtable.CreateRender = adp_CreateRender;
    a->vtable.DestroyRender = adp_DestroyRender;
    a->vtable.CreateCapture = adp_CreateCapture;
    a->vtable.DestroyCapture = adp_DestroyCapture;
    a->vtable.GetPortCapability = adp_GetPortCapability;
    a->vtable.SetPassthroughMode = adp_SetPassthroughMode;
    a->vtable.GetPassthroughMode = adp_GetPassthroughMode;
    a->vtable.GetDeviceStatus = adp_GetDeviceStatus;
    a->vtable.UpdateAudioRoute = adp_UpdateAudioRoute;
    a->vtable.ReleaseAudioRoute = adp_ReleaseAudioRoute;
    a->vtable.SetMicMute = adp_SetMicMute;
    a->vtable.GetMicMute = adp_GetMicMute;
    a->vtable.SetVoiceVolume = adp_SetVoiceVolume;
    a->vtable.SetExtraParams = adp_SetExtraParams;
    a->vtable.GetExtraParams = adp_GetExtraParams;
    a->vtable.RegExtraParamObserver = adp_RegExtraParamObserver;

    a->voiceVolume = 0.5f;
    a->passthroughMode = PORT_VDI_PASSTHROUGH_LPCM;
    a->nextRouteHandle = 1;
    *adapter = &a->vtable;
    return HDF_SUCCESS;
}

static int32_t mgr_UnloadAdapter(struct IAudioManagerVdi *self, struct IAudioAdapterVdi *adapter)
{
    if (!self || !adapter) return HDF_ERR_INVALID_PARAM;
    free(adapter);
    return HDF_SUCCESS;
}

static int32_t mgr_ReleaseAudioManagerObject(struct IAudioManagerVdi *self)
{
    return self ? HDF_SUCCESS : HDF_ERR_INVALID_PARAM;
}

static struct IAudioManagerVdi g_audio_manager_vdi = {
    .GetAllAdapters = mgr_GetAllAdapters,
    .LoadAdapter = mgr_LoadAdapter,
    .UnloadAdapter = mgr_UnloadAdapter,
    .ReleaseAudioManagerObject = mgr_ReleaseAudioManagerObject,
};

VDI_EXPORT struct IAudioManagerVdi *AudioManagerCreateIfInstance(void)
{
    return &g_audio_manager_vdi;
}

VDI_EXPORT int32_t AudioManagerDestroyIfInstance(struct IAudioManagerVdi *manager)
{
    (void)manager;
    return HDF_SUCCESS;
}
