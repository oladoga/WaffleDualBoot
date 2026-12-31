// SPDX-License-Identifier: Apache-2.0
/*
 * HarmonyOS 7 (Audio HDI 6.1) -> HarmonyOS 6 (Audio VDI 1.0 / SM8650 audio.primary.pineapple)
 * ABI forwarding adapter (/vendor/lib64/libaudio_primary_impl.z.so).
 *
 * Commercial HarmonyOS 7 libaudio_primary_impl_vendor.z.so expects:
 *   - IAudioRenderVdi (41 slots, 0x000..0x140): inserts SetVolumeWithRamp at 0x078,
 *     shifting GetVolume..SetBufferSize (+8 bytes to 0x080..0x140).
 *   - IAudioAdapterVdi (22 slots, 0x000..0x0a8): appends 5 optional slots (0x088..0x0a8)
 *     for CognitionStream / CallTransfer / PhoneCallScene.
 *   - IAudioCaptureVdi (33 slots, 0x000..0x100): appends RegCallback at 0x100.
 *
 * This thin open-source adapter dlopen()s our proven SM8650 pineapple VDI at
 * /chip_prod/lib64/libaudio_primary_impl.z.so and translates every VDI struct
 * cleanly with zero hardware duplication.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define AUDIO_EXPORT __attribute__((visibility("default")))
#define HDF_SUCCESS           0
#define HDF_FAILURE          (-1)
#define HDF_ERR_INVALID_PARAM (-3)
#define HDF_ERR_NOT_SUPPORT   (-4)

#ifndef AUDIO_VDI_BASE_PATH
#define AUDIO_VDI_BASE_PATH "/chip_prod/lib64/libaudio_primary_impl.z.so"
#endif

/* Opaque VDI data structs passed by pointer */
struct AudioPortVdi;
struct AudioAdapterDescriptorVdi;
struct AudioDeviceDescriptorVdi;
struct AudioSampleAttributesVdi;
struct AudioTimeStampVdi;
struct AudioPortCapabilityVdi;
struct AudioDeviceStatusVdi;
struct AudioRouteVdi;
struct AudioSceneDescriptorVdi;
struct AudioMmapBufferDescriptorVdi;
struct AudioCaptureFrameInfoVdi;
struct IAudioCallbackVdi;

typedef int32_t (*RenderCallbackVdi)(int32_t type, void *reserved, void *cookie);

/* ── Base (HMOS 6 / Audio VDI 1.0) vtable layouts ───────────────────────── */

struct IAudioRenderVdi6 {
    int32_t (*GetLatency)(struct IAudioRenderVdi6 *self, uint32_t *ms);
    int32_t (*RenderFrame)(struct IAudioRenderVdi6 *self, const int8_t *frame, uint32_t frameLen, uint64_t *replyBytes);
    int32_t (*GetRenderPosition)(struct IAudioRenderVdi6 *self, uint64_t *frames, struct AudioTimeStampVdi *time);
    int32_t (*SetRenderSpeed)(struct IAudioRenderVdi6 *self, float speed);
    int32_t (*GetRenderSpeed)(struct IAudioRenderVdi6 *self, float *speed);
    int32_t (*SetChannelMode)(struct IAudioRenderVdi6 *self, int32_t mode);
    int32_t (*GetChannelMode)(struct IAudioRenderVdi6 *self, int32_t *mode);
    int32_t (*RegCallback)(struct IAudioRenderVdi6 *self, RenderCallbackVdi audioCallback, void *cookie);
    int32_t (*DrainBuffer)(struct IAudioRenderVdi6 *self, int32_t *type);
    int32_t (*IsSupportsDrain)(struct IAudioRenderVdi6 *self, bool *support);
    int32_t (*CheckSceneCapability)(struct IAudioRenderVdi6 *self, const struct AudioSceneDescriptorVdi *scene, bool *supported);
    int32_t (*SelectScene)(struct IAudioRenderVdi6 *self, const struct AudioSceneDescriptorVdi *scene);
    int32_t (*SetMute)(struct IAudioRenderVdi6 *self, bool mute);
    int32_t (*GetMute)(struct IAudioRenderVdi6 *self, bool *mute);
    int32_t (*SetVolume)(struct IAudioRenderVdi6 *self, float volume);
    int32_t (*GetVolume)(struct IAudioRenderVdi6 *self, float *volume);
    int32_t (*GetGainThreshold)(struct IAudioRenderVdi6 *self, float *min, float *max);
    int32_t (*GetGain)(struct IAudioRenderVdi6 *self, float *gain);
    int32_t (*SetGain)(struct IAudioRenderVdi6 *self, float gain);
    int32_t (*GetFrameSize)(struct IAudioRenderVdi6 *self, uint64_t *size);
    int32_t (*GetFrameCount)(struct IAudioRenderVdi6 *self, uint64_t *count);
    int32_t (*SetSampleAttributes)(struct IAudioRenderVdi6 *self, const struct AudioSampleAttributesVdi *attrs);
    int32_t (*GetSampleAttributes)(struct IAudioRenderVdi6 *self, struct AudioSampleAttributesVdi *attrs);
    int32_t (*GetCurrentChannelId)(struct IAudioRenderVdi6 *self, uint32_t *channelId);
    int32_t (*SetExtraParams)(struct IAudioRenderVdi6 *self, const char *keyValueList);
    int32_t (*GetExtraParams)(struct IAudioRenderVdi6 *self, char *keyValueList, uint32_t keyValueListLen);
    int32_t (*ReqMmapBuffer)(struct IAudioRenderVdi6 *self, int32_t reqSize, struct AudioMmapBufferDescriptorVdi *desc);
    int32_t (*GetMmapPosition)(struct IAudioRenderVdi6 *self, uint64_t *frames, struct AudioTimeStampVdi *time);
    int32_t (*AddAudioEffect)(struct IAudioRenderVdi6 *self, uint64_t effectid);
    int32_t (*RemoveAudioEffect)(struct IAudioRenderVdi6 *self, uint64_t effectid);
    int32_t (*GetFrameBufferSize)(struct IAudioRenderVdi6 *self, uint64_t *bufferSize);
    int32_t (*Start)(struct IAudioRenderVdi6 *self);
    int32_t (*Stop)(struct IAudioRenderVdi6 *self);
    int32_t (*Pause)(struct IAudioRenderVdi6 *self);
    int32_t (*Resume)(struct IAudioRenderVdi6 *self);
    int32_t (*Flush)(struct IAudioRenderVdi6 *self);
    int32_t (*TurnStandbyMode)(struct IAudioRenderVdi6 *self);
    int32_t (*AudioDevDump)(struct IAudioRenderVdi6 *self, int32_t range, int32_t fd);
    int32_t (*IsSupportsPauseAndResume)(struct IAudioRenderVdi6 *self, bool *supportPause, bool *supportResume);
    int32_t (*SetBufferSize)(struct IAudioRenderVdi6 *self, uint32_t size);
};

struct IAudioCaptureVdi6 {
    int32_t (*CaptureFrame)(struct IAudioCaptureVdi6 *self, int8_t *frame, uint32_t *frameLen, uint64_t *replyBytes);
    int32_t (*CaptureFrameEc)(struct IAudioCaptureVdi6 *self, struct AudioCaptureFrameInfoVdi *info);
    int32_t (*GetCapturePosition)(struct IAudioCaptureVdi6 *self, uint64_t *frames, struct AudioTimeStampVdi *time);
    int32_t (*CheckSceneCapability)(struct IAudioCaptureVdi6 *self, const struct AudioSceneDescriptorVdi *scene, bool *supported);
    int32_t (*SelectScene)(struct IAudioCaptureVdi6 *self, const struct AudioSceneDescriptorVdi *scene);
    int32_t (*SetMute)(struct IAudioCaptureVdi6 *self, bool mute);
    int32_t (*GetMute)(struct IAudioCaptureVdi6 *self, bool *mute);
    int32_t (*SetVolume)(struct IAudioCaptureVdi6 *self, float volume);
    int32_t (*GetVolume)(struct IAudioCaptureVdi6 *self, float *volume);
    int32_t (*GetGainThreshold)(struct IAudioCaptureVdi6 *self, float *min, float *max);
    int32_t (*GetGain)(struct IAudioCaptureVdi6 *self, float *gain);
    int32_t (*SetGain)(struct IAudioCaptureVdi6 *self, float gain);
    int32_t (*GetFrameSize)(struct IAudioCaptureVdi6 *self, uint64_t *size);
    int32_t (*GetFrameCount)(struct IAudioCaptureVdi6 *self, uint64_t *count);
    int32_t (*SetSampleAttributes)(struct IAudioCaptureVdi6 *self, const struct AudioSampleAttributesVdi *attrs);
    int32_t (*GetSampleAttributes)(struct IAudioCaptureVdi6 *self, struct AudioSampleAttributesVdi *attrs);
    int32_t (*GetCurrentChannelId)(struct IAudioCaptureVdi6 *self, uint32_t *channelId);
    int32_t (*SetExtraParams)(struct IAudioCaptureVdi6 *self, const char *keyValueList);
    int32_t (*GetExtraParams)(struct IAudioCaptureVdi6 *self, char *keyValueList, uint32_t keyValueListLen);
    int32_t (*ReqMmapBuffer)(struct IAudioCaptureVdi6 *self, int32_t reqSize, struct AudioMmapBufferDescriptorVdi *desc);
    int32_t (*GetMmapPosition)(struct IAudioCaptureVdi6 *self, uint64_t *frames, struct AudioTimeStampVdi *time);
    int32_t (*AddAudioEffect)(struct IAudioCaptureVdi6 *self, uint64_t effectid);
    int32_t (*RemoveAudioEffect)(struct IAudioCaptureVdi6 *self, uint64_t effectid);
    int32_t (*GetFrameBufferSize)(struct IAudioCaptureVdi6 *self, uint64_t *bufferSize);
    int32_t (*Start)(struct IAudioCaptureVdi6 *self);
    int32_t (*Stop)(struct IAudioCaptureVdi6 *self);
    int32_t (*Pause)(struct IAudioCaptureVdi6 *self);
    int32_t (*Resume)(struct IAudioCaptureVdi6 *self);
    int32_t (*Flush)(struct IAudioCaptureVdi6 *self);
    int32_t (*TurnStandbyMode)(struct IAudioCaptureVdi6 *self);
    int32_t (*AudioDevDump)(struct IAudioCaptureVdi6 *self, int32_t range, int32_t fd);
    int32_t (*IsSupportsPauseAndResume)(struct IAudioCaptureVdi6 *self, bool *supportPause, bool *supportResume);
};

struct IAudioAdapterVdi6 {
    int32_t (*InitAllPorts)(struct IAudioAdapterVdi6 *self);
    int32_t (*CreateRender)(struct IAudioAdapterVdi6 *self, const struct AudioDeviceDescriptorVdi *desc,
        const struct AudioSampleAttributesVdi *attrs, struct IAudioRenderVdi6 **render);
    int32_t (*DestroyRender)(struct IAudioAdapterVdi6 *self, struct IAudioRenderVdi6 *render);
    int32_t (*CreateCapture)(struct IAudioAdapterVdi6 *self, const struct AudioDeviceDescriptorVdi *desc,
        const struct AudioSampleAttributesVdi *attrs, struct IAudioCaptureVdi6 **capture);
    int32_t (*DestroyCapture)(struct IAudioAdapterVdi6 *self, struct IAudioCaptureVdi6 *capture);
    int32_t (*GetPortCapability)(struct IAudioAdapterVdi6 *self, const struct AudioPortVdi *port,
        struct AudioPortCapabilityVdi *capability);
    int32_t (*SetPassthroughMode)(struct IAudioAdapterVdi6 *self, const struct AudioPortVdi *port, int32_t mode);
    int32_t (*GetPassthroughMode)(struct IAudioAdapterVdi6 *self, const struct AudioPortVdi *port, int32_t *mode);
    int32_t (*GetDeviceStatus)(struct IAudioAdapterVdi6 *self, struct AudioDeviceStatusVdi *status);
    int32_t (*UpdateAudioRoute)(struct IAudioAdapterVdi6 *self, const struct AudioRouteVdi *route, int32_t *routeHandle);
    int32_t (*ReleaseAudioRoute)(struct IAudioAdapterVdi6 *self, int32_t routeHandle);
    int32_t (*SetMicMute)(struct IAudioAdapterVdi6 *self, bool mute);
    int32_t (*GetMicMute)(struct IAudioAdapterVdi6 *self, bool *mute);
    int32_t (*SetVoiceVolume)(struct IAudioAdapterVdi6 *self, float volume);
    int32_t (*SetExtraParams)(struct IAudioAdapterVdi6 *self, int32_t key, const char *condition, const char *value);
    int32_t (*GetExtraParams)(struct IAudioAdapterVdi6 *self, int32_t key, const char *condition, char *value, uint32_t valueLen);
    int32_t (*RegExtraParamObserver)(struct IAudioAdapterVdi6 *self, struct IAudioCallbackVdi *audioCallback, int8_t cookie);
};

struct IAudioManagerVdi6 {
    int32_t (*GetAllAdapters)(struct IAudioManagerVdi6 *self, struct AudioAdapterDescriptorVdi *descs, uint32_t *descsLen);
    int32_t (*LoadAdapter)(struct IAudioManagerVdi6 *self, const struct AudioAdapterDescriptorVdi *desc,
        struct IAudioAdapterVdi6 **adapter);
    int32_t (*UnloadAdapter)(struct IAudioManagerVdi6 *self, struct IAudioAdapterVdi6 *adapter);
    int32_t (*ReleaseAudioManagerObject)(struct IAudioManagerVdi6 *self);
};

/* ── HarmonyOS 7 (Audio HDI 6.1) vtable layouts ─────────────────────────── */

struct IAudioRenderVdi7 {
    int32_t (*GetLatency)(struct IAudioRenderVdi7 *self, uint32_t *ms);
    int32_t (*RenderFrame)(struct IAudioRenderVdi7 *self, const int8_t *frame, uint32_t frameLen, uint64_t *replyBytes);
    int32_t (*GetRenderPosition)(struct IAudioRenderVdi7 *self, uint64_t *frames, struct AudioTimeStampVdi *time);
    int32_t (*SetRenderSpeed)(struct IAudioRenderVdi7 *self, float speed);
    int32_t (*GetRenderSpeed)(struct IAudioRenderVdi7 *self, float *speed);
    int32_t (*SetChannelMode)(struct IAudioRenderVdi7 *self, int32_t mode);
    int32_t (*GetChannelMode)(struct IAudioRenderVdi7 *self, int32_t *mode);
    int32_t (*RegCallback)(struct IAudioRenderVdi7 *self, RenderCallbackVdi audioCallback, void *cookie);
    int32_t (*DrainBuffer)(struct IAudioRenderVdi7 *self, int32_t *type);
    int32_t (*IsSupportsDrain)(struct IAudioRenderVdi7 *self, bool *support);
    int32_t (*CheckSceneCapability)(struct IAudioRenderVdi7 *self, const struct AudioSceneDescriptorVdi *scene, bool *supported);
    int32_t (*SelectScene)(struct IAudioRenderVdi7 *self, const struct AudioSceneDescriptorVdi *scene);
    int32_t (*SetMute)(struct IAudioRenderVdi7 *self, bool mute);
    int32_t (*GetMute)(struct IAudioRenderVdi7 *self, bool *mute);
    int32_t (*SetVolume)(struct IAudioRenderVdi7 *self, float volume);
    int32_t (*SetVolumeWithRamp)(struct IAudioRenderVdi7 *self, float volume, uint32_t duration);
    int32_t (*GetVolume)(struct IAudioRenderVdi7 *self, float *volume);
    int32_t (*GetGainThreshold)(struct IAudioRenderVdi7 *self, float *min, float *max);
    int32_t (*GetGain)(struct IAudioRenderVdi7 *self, float *gain);
    int32_t (*SetGain)(struct IAudioRenderVdi7 *self, float gain);
    int32_t (*GetFrameSize)(struct IAudioRenderVdi7 *self, uint64_t *size);
    int32_t (*GetFrameCount)(struct IAudioRenderVdi7 *self, uint64_t *count);
    int32_t (*SetSampleAttributes)(struct IAudioRenderVdi7 *self, const struct AudioSampleAttributesVdi *attrs);
    int32_t (*GetSampleAttributes)(struct IAudioRenderVdi7 *self, struct AudioSampleAttributesVdi *attrs);
    int32_t (*GetCurrentChannelId)(struct IAudioRenderVdi7 *self, uint32_t *channelId);
    int32_t (*SetExtraParams)(struct IAudioRenderVdi7 *self, const char *keyValueList);
    int32_t (*GetExtraParams)(struct IAudioRenderVdi7 *self, char *keyValueList, uint32_t keyValueListLen);
    int32_t (*ReqMmapBuffer)(struct IAudioRenderVdi7 *self, int32_t reqSize, struct AudioMmapBufferDescriptorVdi *desc);
    int32_t (*GetMmapPosition)(struct IAudioRenderVdi7 *self, uint64_t *frames, struct AudioTimeStampVdi *time);
    int32_t (*AddAudioEffect)(struct IAudioRenderVdi7 *self, uint64_t effectid);
    int32_t (*RemoveAudioEffect)(struct IAudioRenderVdi7 *self, uint64_t effectid);
    int32_t (*GetFrameBufferSize)(struct IAudioRenderVdi7 *self, uint64_t *bufferSize);
    int32_t (*Start)(struct IAudioRenderVdi7 *self);
    int32_t (*Stop)(struct IAudioRenderVdi7 *self);
    int32_t (*Pause)(struct IAudioRenderVdi7 *self);
    int32_t (*Resume)(struct IAudioRenderVdi7 *self);
    int32_t (*Flush)(struct IAudioRenderVdi7 *self);
    int32_t (*TurnStandbyMode)(struct IAudioRenderVdi7 *self);
    int32_t (*AudioDevDump)(struct IAudioRenderVdi7 *self, int32_t range, int32_t fd);
    int32_t (*IsSupportsPauseAndResume)(struct IAudioRenderVdi7 *self, bool *supportPause, bool *supportResume);
    int32_t (*SetBufferSize)(struct IAudioRenderVdi7 *self, uint32_t size);
};

struct IAudioCaptureVdi7 {
    int32_t (*CaptureFrame)(struct IAudioCaptureVdi7 *self, int8_t *frame, uint32_t *frameLen, uint64_t *replyBytes);
    int32_t (*CaptureFrameEc)(struct IAudioCaptureVdi7 *self, struct AudioCaptureFrameInfoVdi *info);
    int32_t (*GetCapturePosition)(struct IAudioCaptureVdi7 *self, uint64_t *frames, struct AudioTimeStampVdi *time);
    int32_t (*CheckSceneCapability)(struct IAudioCaptureVdi7 *self, const struct AudioSceneDescriptorVdi *scene, bool *supported);
    int32_t (*SelectScene)(struct IAudioCaptureVdi7 *self, const struct AudioSceneDescriptorVdi *scene);
    int32_t (*SetMute)(struct IAudioCaptureVdi7 *self, bool mute);
    int32_t (*GetMute)(struct IAudioCaptureVdi7 *self, bool *mute);
    int32_t (*SetVolume)(struct IAudioCaptureVdi7 *self, float volume);
    int32_t (*GetVolume)(struct IAudioCaptureVdi7 *self, float *volume);
    int32_t (*GetGainThreshold)(struct IAudioCaptureVdi7 *self, float *min, float *max);
    int32_t (*GetGain)(struct IAudioCaptureVdi7 *self, float *gain);
    int32_t (*SetGain)(struct IAudioCaptureVdi7 *self, float gain);
    int32_t (*GetFrameSize)(struct IAudioCaptureVdi7 *self, uint64_t *size);
    int32_t (*GetFrameCount)(struct IAudioCaptureVdi7 *self, uint64_t *count);
    int32_t (*SetSampleAttributes)(struct IAudioCaptureVdi7 *self, const struct AudioSampleAttributesVdi *attrs);
    int32_t (*GetSampleAttributes)(struct IAudioCaptureVdi7 *self, struct AudioSampleAttributesVdi *attrs);
    int32_t (*GetCurrentChannelId)(struct IAudioCaptureVdi7 *self, uint32_t *channelId);
    int32_t (*SetExtraParams)(struct IAudioCaptureVdi7 *self, const char *keyValueList);
    int32_t (*GetExtraParams)(struct IAudioCaptureVdi7 *self, char *keyValueList, uint32_t keyValueListLen);
    int32_t (*ReqMmapBuffer)(struct IAudioCaptureVdi7 *self, int32_t reqSize, struct AudioMmapBufferDescriptorVdi *desc);
    int32_t (*GetMmapPosition)(struct IAudioCaptureVdi7 *self, uint64_t *frames, struct AudioTimeStampVdi *time);
    int32_t (*AddAudioEffect)(struct IAudioCaptureVdi7 *self, uint64_t effectid);
    int32_t (*RemoveAudioEffect)(struct IAudioCaptureVdi7 *self, uint64_t effectid);
    int32_t (*GetFrameBufferSize)(struct IAudioCaptureVdi7 *self, uint64_t *bufferSize);
    int32_t (*Start)(struct IAudioCaptureVdi7 *self);
    int32_t (*Stop)(struct IAudioCaptureVdi7 *self);
    int32_t (*Pause)(struct IAudioCaptureVdi7 *self);
    int32_t (*Resume)(struct IAudioCaptureVdi7 *self);
    int32_t (*Flush)(struct IAudioCaptureVdi7 *self);
    int32_t (*TurnStandbyMode)(struct IAudioCaptureVdi7 *self);
    int32_t (*AudioDevDump)(struct IAudioCaptureVdi7 *self, int32_t range, int32_t fd);
    int32_t (*IsSupportsPauseAndResume)(struct IAudioCaptureVdi7 *self, bool *supportPause, bool *supportResume);
    int32_t (*RegCallback)(struct IAudioCaptureVdi7 *self, RenderCallbackVdi cb, void *cookie);
};

struct IAudioAdapterVdi7 {
    int32_t (*InitAllPorts)(struct IAudioAdapterVdi7 *self);
    int32_t (*CreateRender)(struct IAudioAdapterVdi7 *self, const struct AudioDeviceDescriptorVdi *desc,
        const struct AudioSampleAttributesVdi *attrs, struct IAudioRenderVdi7 **render);
    int32_t (*DestroyRender)(struct IAudioAdapterVdi7 *self, struct IAudioRenderVdi7 *render);
    int32_t (*CreateCapture)(struct IAudioAdapterVdi7 *self, const struct AudioDeviceDescriptorVdi *desc,
        const struct AudioSampleAttributesVdi *attrs, struct IAudioCaptureVdi7 **capture);
    int32_t (*DestroyCapture)(struct IAudioAdapterVdi7 *self, struct IAudioCaptureVdi7 *capture);
    int32_t (*GetPortCapability)(struct IAudioAdapterVdi7 *self, const struct AudioPortVdi *port,
        struct AudioPortCapabilityVdi *capability);
    int32_t (*SetPassthroughMode)(struct IAudioAdapterVdi7 *self, const struct AudioPortVdi *port, int32_t mode);
    int32_t (*GetPassthroughMode)(struct IAudioAdapterVdi7 *self, const struct AudioPortVdi *port, int32_t *mode);
    int32_t (*GetDeviceStatus)(struct IAudioAdapterVdi7 *self, struct AudioDeviceStatusVdi *status);
    int32_t (*UpdateAudioRoute)(struct IAudioAdapterVdi7 *self, const struct AudioRouteVdi *route, int32_t *routeHandle);
    int32_t (*ReleaseAudioRoute)(struct IAudioAdapterVdi7 *self, int32_t routeHandle);
    int32_t (*SetMicMute)(struct IAudioAdapterVdi7 *self, bool mute);
    int32_t (*GetMicMute)(struct IAudioAdapterVdi7 *self, bool *mute);
    int32_t (*SetVoiceVolume)(struct IAudioAdapterVdi7 *self, float volume);
    int32_t (*SetExtraParams)(struct IAudioAdapterVdi7 *self, int32_t key, const char *condition, const char *value);
    int32_t (*GetExtraParams)(struct IAudioAdapterVdi7 *self, int32_t key, const char *condition, char *value, uint32_t valueLen);
    int32_t (*RegExtraParamObserver)(struct IAudioAdapterVdi7 *self, struct IAudioCallbackVdi *audioCallback, int8_t cookie);
    int32_t (*CreateCognitionStream)(struct IAudioAdapterVdi7 *self, const void *info, uint32_t *streamId);
    int32_t (*DestroyCognitionStream)(struct IAudioAdapterVdi7 *self, uint32_t streamId);
    int32_t (*NotifyCognitionData)(struct IAudioAdapterVdi7 *self, uint32_t streamId, const void *data, uint32_t len);
    int32_t (*CreateCallTransfer)(struct IAudioAdapterVdi7 *self, const void *cfg);
    int32_t (*SetPhoneCallScene)(struct IAudioAdapterVdi7 *self, int32_t scene);
};

struct IAudioManagerVdi7 {
    int32_t (*GetAllAdapters)(struct IAudioManagerVdi7 *self, struct AudioAdapterDescriptorVdi *descs, uint32_t *descsLen);
    int32_t (*LoadAdapter)(struct IAudioManagerVdi7 *self, const struct AudioAdapterDescriptorVdi *desc,
        struct IAudioAdapterVdi7 **adapter);
    int32_t (*UnloadAdapter)(struct IAudioManagerVdi7 *self, struct IAudioAdapterVdi7 *adapter);
    int32_t (*ReleaseAudioManagerObject)(struct IAudioManagerVdi7 *self);
};

/* Compile-time ABI proof against disassembled HarmonyOS 7 libaudio_primary_impl_vendor.z.so */
_Static_assert(offsetof(struct IAudioRenderVdi6, SetVolume) == 0x070, "v6 SetVolume");
_Static_assert(offsetof(struct IAudioRenderVdi6, GetVolume) == 0x078, "v6 GetVolume");
_Static_assert(offsetof(struct IAudioRenderVdi6, Start) == 0x0f8, "v6 Start");
_Static_assert(offsetof(struct IAudioRenderVdi6, SetBufferSize) == 0x138, "v6 SetBufferSize");

_Static_assert(offsetof(struct IAudioRenderVdi7, SetVolume) == 0x070, "v7 SetVolume");
_Static_assert(offsetof(struct IAudioRenderVdi7, SetVolumeWithRamp) == 0x078, "v7 SetVolumeWithRamp");
_Static_assert(offsetof(struct IAudioRenderVdi7, GetVolume) == 0x080, "v7 GetVolume");
_Static_assert(offsetof(struct IAudioRenderVdi7, Start) == 0x100, "v7 Start");
_Static_assert(offsetof(struct IAudioRenderVdi7, AudioDevDump) == 0x130, "v7 AudioDevDump");
_Static_assert(offsetof(struct IAudioRenderVdi7, IsSupportsPauseAndResume) == 0x138, "v7 IsSupportsPauseAndResume");
_Static_assert(offsetof(struct IAudioRenderVdi7, SetBufferSize) == 0x140, "v7 SetBufferSize");

_Static_assert(offsetof(struct IAudioCaptureVdi7, IsSupportsPauseAndResume) == 0x0f8, "v7 cap PauseResume");
_Static_assert(offsetof(struct IAudioCaptureVdi7, RegCallback) == 0x100, "v7 cap RegCallback");

_Static_assert(offsetof(struct IAudioAdapterVdi7, RegExtraParamObserver) == 0x080, "v7 adapter RegExtraParam");
_Static_assert(offsetof(struct IAudioAdapterVdi7, CreateCognitionStream) == 0x088, "v7 adapter Cognition");
_Static_assert(offsetof(struct IAudioAdapterVdi7, SetPhoneCallScene) == 0x0a8, "v7 adapter PhoneCall");

/* ── Wrappers ───────────────────────────────────────────────────────────── */

struct RenderWrap {
    struct IAudioRenderVdi7 v7;
    struct IAudioRenderVdi6 *base;
};

struct CaptureWrap {
    struct IAudioCaptureVdi7 v7;
    struct IAudioCaptureVdi6 *base;
};

struct AdapterWrap {
    struct IAudioAdapterVdi7 v7;
    struct IAudioAdapterVdi6 *base;
};

struct ManagerWrap {
    struct IAudioManagerVdi7 v7;
    struct IAudioManagerVdi6 *base;
    void *dl;
    void (*base_destroy)(void *);
};

/* Render trampolines */
static int32_t rw_GetLatency(struct IAudioRenderVdi7 *s, uint32_t *ms) {
    struct RenderWrap *w = (struct RenderWrap *)s;
    return (w && w->base && w->base->GetLatency) ? w->base->GetLatency(w->base, ms) : HDF_ERR_INVALID_PARAM;
}
static int32_t rw_RenderFrame(struct IAudioRenderVdi7 *s, const int8_t *f, uint32_t l, uint64_t *r) {
    struct RenderWrap *w = (struct RenderWrap *)s;
    return (w && w->base && w->base->RenderFrame) ? w->base->RenderFrame(w->base, f, l, r) : HDF_ERR_INVALID_PARAM;
}
static int32_t rw_GetRenderPosition(struct IAudioRenderVdi7 *s, uint64_t *f, struct AudioTimeStampVdi *t) {
    struct RenderWrap *w = (struct RenderWrap *)s;
    return (w && w->base && w->base->GetRenderPosition) ? w->base->GetRenderPosition(w->base, f, t) : HDF_ERR_INVALID_PARAM;
}
static int32_t rw_SetRenderSpeed(struct IAudioRenderVdi7 *s, float sp) {
    struct RenderWrap *w = (struct RenderWrap *)s;
    return (w && w->base && w->base->SetRenderSpeed) ? w->base->SetRenderSpeed(w->base, sp) : HDF_ERR_INVALID_PARAM;
}
static int32_t rw_GetRenderSpeed(struct IAudioRenderVdi7 *s, float *sp) {
    struct RenderWrap *w = (struct RenderWrap *)s;
    return (w && w->base && w->base->GetRenderSpeed) ? w->base->GetRenderSpeed(w->base, sp) : HDF_ERR_INVALID_PARAM;
}
static int32_t rw_SetChannelMode(struct IAudioRenderVdi7 *s, int32_t m) {
    struct RenderWrap *w = (struct RenderWrap *)s;
    return (w && w->base && w->base->SetChannelMode) ? w->base->SetChannelMode(w->base, m) : HDF_ERR_INVALID_PARAM;
}
static int32_t rw_GetChannelMode(struct IAudioRenderVdi7 *s, int32_t *m) {
    struct RenderWrap *w = (struct RenderWrap *)s;
    return (w && w->base && w->base->GetChannelMode) ? w->base->GetChannelMode(w->base, m) : HDF_ERR_INVALID_PARAM;
}
static int32_t rw_RegCallback(struct IAudioRenderVdi7 *s, RenderCallbackVdi cb, void *c) {
    struct RenderWrap *w = (struct RenderWrap *)s;
    return (w && w->base && w->base->RegCallback) ? w->base->RegCallback(w->base, cb, c) : HDF_ERR_INVALID_PARAM;
}
static int32_t rw_DrainBuffer(struct IAudioRenderVdi7 *s, int32_t *t) {
    struct RenderWrap *w = (struct RenderWrap *)s;
    return (w && w->base && w->base->DrainBuffer) ? w->base->DrainBuffer(w->base, t) : HDF_ERR_INVALID_PARAM;
}
static int32_t rw_IsSupportsDrain(struct IAudioRenderVdi7 *s, bool *sup) {
    struct RenderWrap *w = (struct RenderWrap *)s;
    return (w && w->base && w->base->IsSupportsDrain) ? w->base->IsSupportsDrain(w->base, sup) : HDF_ERR_INVALID_PARAM;
}
static int32_t rw_CheckSceneCapability(struct IAudioRenderVdi7 *s, const struct AudioSceneDescriptorVdi *sc, bool *sup) {
    struct RenderWrap *w = (struct RenderWrap *)s;
    return (w && w->base && w->base->CheckSceneCapability) ? w->base->CheckSceneCapability(w->base, sc, sup) : HDF_ERR_INVALID_PARAM;
}
static int32_t rw_SelectScene(struct IAudioRenderVdi7 *s, const struct AudioSceneDescriptorVdi *sc) {
    struct RenderWrap *w = (struct RenderWrap *)s;
    return (w && w->base && w->base->SelectScene) ? w->base->SelectScene(w->base, sc) : HDF_ERR_INVALID_PARAM;
}
static int32_t rw_SetMute(struct IAudioRenderVdi7 *s, bool m) {
    struct RenderWrap *w = (struct RenderWrap *)s;
    return (w && w->base && w->base->SetMute) ? w->base->SetMute(w->base, m) : HDF_ERR_INVALID_PARAM;
}
static int32_t rw_GetMute(struct IAudioRenderVdi7 *s, bool *m) {
    struct RenderWrap *w = (struct RenderWrap *)s;
    return (w && w->base && w->base->GetMute) ? w->base->GetMute(w->base, m) : HDF_ERR_INVALID_PARAM;
}
static int32_t rw_SetVolume(struct IAudioRenderVdi7 *s, float v) {
    struct RenderWrap *w = (struct RenderWrap *)s;
    return (w && w->base && w->base->SetVolume) ? w->base->SetVolume(w->base, v) : HDF_ERR_INVALID_PARAM;
}
static int32_t rw_SetVolumeWithRamp(struct IAudioRenderVdi7 *s, float v, uint32_t duration) {
    (void)duration;
    struct RenderWrap *w = (struct RenderWrap *)s;
    return (w && w->base && w->base->SetVolume) ? w->base->SetVolume(w->base, v) : HDF_ERR_INVALID_PARAM;
}
static int32_t rw_GetVolume(struct IAudioRenderVdi7 *s, float *v) {
    struct RenderWrap *w = (struct RenderWrap *)s;
    return (w && w->base && w->base->GetVolume) ? w->base->GetVolume(w->base, v) : HDF_ERR_INVALID_PARAM;
}
static int32_t rw_GetGainThreshold(struct IAudioRenderVdi7 *s, float *mn, float *mx) {
    struct RenderWrap *w = (struct RenderWrap *)s;
    return (w && w->base && w->base->GetGainThreshold) ? w->base->GetGainThreshold(w->base, mn, mx) : HDF_ERR_INVALID_PARAM;
}
static int32_t rw_GetGain(struct IAudioRenderVdi7 *s, float *g) {
    struct RenderWrap *w = (struct RenderWrap *)s;
    return (w && w->base && w->base->GetGain) ? w->base->GetGain(w->base, g) : HDF_ERR_INVALID_PARAM;
}
static int32_t rw_SetGain(struct IAudioRenderVdi7 *s, float g) {
    struct RenderWrap *w = (struct RenderWrap *)s;
    return (w && w->base && w->base->SetGain) ? w->base->SetGain(w->base, g) : HDF_ERR_INVALID_PARAM;
}
static int32_t rw_GetFrameSize(struct IAudioRenderVdi7 *s, uint64_t *sz) {
    struct RenderWrap *w = (struct RenderWrap *)s;
    return (w && w->base && w->base->GetFrameSize) ? w->base->GetFrameSize(w->base, sz) : HDF_ERR_INVALID_PARAM;
}
static int32_t rw_GetFrameCount(struct IAudioRenderVdi7 *s, uint64_t *cnt) {
    struct RenderWrap *w = (struct RenderWrap *)s;
    return (w && w->base && w->base->GetFrameCount) ? w->base->GetFrameCount(w->base, cnt) : HDF_ERR_INVALID_PARAM;
}
static int32_t rw_SetSampleAttributes(struct IAudioRenderVdi7 *s, const struct AudioSampleAttributesVdi *a) {
    struct RenderWrap *w = (struct RenderWrap *)s;
    return (w && w->base && w->base->SetSampleAttributes) ? w->base->SetSampleAttributes(w->base, a) : HDF_ERR_INVALID_PARAM;
}
static int32_t rw_GetSampleAttributes(struct IAudioRenderVdi7 *s, struct AudioSampleAttributesVdi *a) {
    struct RenderWrap *w = (struct RenderWrap *)s;
    return (w && w->base && w->base->GetSampleAttributes) ? w->base->GetSampleAttributes(w->base, a) : HDF_ERR_INVALID_PARAM;
}
static int32_t rw_GetCurrentChannelId(struct IAudioRenderVdi7 *s, uint32_t *cid) {
    struct RenderWrap *w = (struct RenderWrap *)s;
    return (w && w->base && w->base->GetCurrentChannelId) ? w->base->GetCurrentChannelId(w->base, cid) : HDF_ERR_INVALID_PARAM;
}
static int32_t rw_SetExtraParams(struct IAudioRenderVdi7 *s, const char *kv) {
    struct RenderWrap *w = (struct RenderWrap *)s;
    return (w && w->base && w->base->SetExtraParams) ? w->base->SetExtraParams(w->base, kv) : HDF_ERR_INVALID_PARAM;
}
static int32_t rw_GetExtraParams(struct IAudioRenderVdi7 *s, char *kv, uint32_t l) {
    struct RenderWrap *w = (struct RenderWrap *)s;
    return (w && w->base && w->base->GetExtraParams) ? w->base->GetExtraParams(w->base, kv, l) : HDF_ERR_INVALID_PARAM;
}
static int32_t rw_ReqMmapBuffer(struct IAudioRenderVdi7 *s, int32_t req, struct AudioMmapBufferDescriptorVdi *d) {
    struct RenderWrap *w = (struct RenderWrap *)s;
    return (w && w->base && w->base->ReqMmapBuffer) ? w->base->ReqMmapBuffer(w->base, req, d) : HDF_ERR_NOT_SUPPORT;
}
static int32_t rw_GetMmapPosition(struct IAudioRenderVdi7 *s, uint64_t *f, struct AudioTimeStampVdi *t) {
    struct RenderWrap *w = (struct RenderWrap *)s;
    return (w && w->base && w->base->GetMmapPosition) ? w->base->GetMmapPosition(w->base, f, t) : HDF_ERR_INVALID_PARAM;
}
static int32_t rw_AddAudioEffect(struct IAudioRenderVdi7 *s, uint64_t id) {
    struct RenderWrap *w = (struct RenderWrap *)s;
    return (w && w->base && w->base->AddAudioEffect) ? w->base->AddAudioEffect(w->base, id) : HDF_SUCCESS;
}
static int32_t rw_RemoveAudioEffect(struct IAudioRenderVdi7 *s, uint64_t id) {
    struct RenderWrap *w = (struct RenderWrap *)s;
    return (w && w->base && w->base->RemoveAudioEffect) ? w->base->RemoveAudioEffect(w->base, id) : HDF_SUCCESS;
}
static int32_t rw_GetFrameBufferSize(struct IAudioRenderVdi7 *s, uint64_t *bsz) {
    struct RenderWrap *w = (struct RenderWrap *)s;
    return (w && w->base && w->base->GetFrameBufferSize) ? w->base->GetFrameBufferSize(w->base, bsz) : HDF_ERR_INVALID_PARAM;
}
static int32_t rw_Start(struct IAudioRenderVdi7 *s) {
    struct RenderWrap *w = (struct RenderWrap *)s;
    return (w && w->base && w->base->Start) ? w->base->Start(w->base) : HDF_ERR_INVALID_PARAM;
}
static int32_t rw_Stop(struct IAudioRenderVdi7 *s) {
    struct RenderWrap *w = (struct RenderWrap *)s;
    return (w && w->base && w->base->Stop) ? w->base->Stop(w->base) : HDF_ERR_INVALID_PARAM;
}
static int32_t rw_Pause(struct IAudioRenderVdi7 *s) {
    struct RenderWrap *w = (struct RenderWrap *)s;
    return (w && w->base && w->base->Pause) ? w->base->Pause(w->base) : HDF_ERR_INVALID_PARAM;
}
static int32_t rw_Resume(struct IAudioRenderVdi7 *s) {
    struct RenderWrap *w = (struct RenderWrap *)s;
    return (w && w->base && w->base->Resume) ? w->base->Resume(w->base) : HDF_ERR_INVALID_PARAM;
}
static int32_t rw_Flush(struct IAudioRenderVdi7 *s) {
    struct RenderWrap *w = (struct RenderWrap *)s;
    return (w && w->base && w->base->Flush) ? w->base->Flush(w->base) : HDF_ERR_INVALID_PARAM;
}
static int32_t rw_TurnStandbyMode(struct IAudioRenderVdi7 *s) {
    struct RenderWrap *w = (struct RenderWrap *)s;
    return (w && w->base && w->base->TurnStandbyMode) ? w->base->TurnStandbyMode(w->base) : HDF_ERR_INVALID_PARAM;
}
static int32_t rw_AudioDevDump(struct IAudioRenderVdi7 *s, int32_t range, int32_t fd) {
    struct RenderWrap *w = (struct RenderWrap *)s;
    return (w && w->base && w->base->AudioDevDump) ? w->base->AudioDevDump(w->base, range, fd) : HDF_SUCCESS;
}
static int32_t rw_IsSupportsPauseAndResume(struct IAudioRenderVdi7 *s, bool *p, bool *r) {
    struct RenderWrap *w = (struct RenderWrap *)s;
    return (w && w->base && w->base->IsSupportsPauseAndResume) ? w->base->IsSupportsPauseAndResume(w->base, p, r) : HDF_ERR_INVALID_PARAM;
}
static int32_t rw_SetBufferSize(struct IAudioRenderVdi7 *s, uint32_t sz) {
    struct RenderWrap *w = (struct RenderWrap *)s;
    return (w && w->base && w->base->SetBufferSize) ? w->base->SetBufferSize(w->base, sz) : HDF_SUCCESS;
}

static struct IAudioRenderVdi7 *wrap_render(struct IAudioRenderVdi6 *base) {
    if (!base) return NULL;
    struct RenderWrap *w = (struct RenderWrap *)calloc(1, sizeof(*w));
    if (!w) return NULL;
    w->base = base;
    w->v7.GetLatency = rw_GetLatency;
    w->v7.RenderFrame = rw_RenderFrame;
    w->v7.GetRenderPosition = rw_GetRenderPosition;
    w->v7.SetRenderSpeed = rw_SetRenderSpeed;
    w->v7.GetRenderSpeed = rw_GetRenderSpeed;
    w->v7.SetChannelMode = rw_SetChannelMode;
    w->v7.GetChannelMode = rw_GetChannelMode;
    w->v7.RegCallback = rw_RegCallback;
    w->v7.DrainBuffer = rw_DrainBuffer;
    w->v7.IsSupportsDrain = rw_IsSupportsDrain;
    w->v7.CheckSceneCapability = rw_CheckSceneCapability;
    w->v7.SelectScene = rw_SelectScene;
    w->v7.SetMute = rw_SetMute;
    w->v7.GetMute = rw_GetMute;
    w->v7.SetVolume = rw_SetVolume;
    w->v7.SetVolumeWithRamp = rw_SetVolumeWithRamp;
    w->v7.GetVolume = rw_GetVolume;
    w->v7.GetGainThreshold = rw_GetGainThreshold;
    w->v7.GetGain = rw_GetGain;
    w->v7.SetGain = rw_SetGain;
    w->v7.GetFrameSize = rw_GetFrameSize;
    w->v7.GetFrameCount = rw_GetFrameCount;
    w->v7.SetSampleAttributes = rw_SetSampleAttributes;
    w->v7.GetSampleAttributes = rw_GetSampleAttributes;
    w->v7.GetCurrentChannelId = rw_GetCurrentChannelId;
    w->v7.SetExtraParams = rw_SetExtraParams;
    w->v7.GetExtraParams = rw_GetExtraParams;
    w->v7.ReqMmapBuffer = rw_ReqMmapBuffer;
    w->v7.GetMmapPosition = rw_GetMmapPosition;
    w->v7.AddAudioEffect = rw_AddAudioEffect;
    w->v7.RemoveAudioEffect = rw_RemoveAudioEffect;
    w->v7.GetFrameBufferSize = rw_GetFrameBufferSize;
    w->v7.Start = rw_Start;
    w->v7.Stop = rw_Stop;
    w->v7.Pause = rw_Pause;
    w->v7.Resume = rw_Resume;
    w->v7.Flush = rw_Flush;
    w->v7.TurnStandbyMode = rw_TurnStandbyMode;
    w->v7.AudioDevDump = rw_AudioDevDump;
    w->v7.IsSupportsPauseAndResume = rw_IsSupportsPauseAndResume;
    w->v7.SetBufferSize = rw_SetBufferSize;
    return &w->v7;
}

/* Capture trampolines */
static int32_t cw_CaptureFrame(struct IAudioCaptureVdi7 *s, int8_t *f, uint32_t *l, uint64_t *r) {
    struct CaptureWrap *w = (struct CaptureWrap *)s;
    return (w && w->base && w->base->CaptureFrame) ? w->base->CaptureFrame(w->base, f, l, r) : HDF_ERR_INVALID_PARAM;
}
static int32_t cw_CaptureFrameEc(struct IAudioCaptureVdi7 *s, struct AudioCaptureFrameInfoVdi *i) {
    struct CaptureWrap *w = (struct CaptureWrap *)s;
    return (w && w->base && w->base->CaptureFrameEc) ? w->base->CaptureFrameEc(w->base, i) : HDF_ERR_INVALID_PARAM;
}
static int32_t cw_GetCapturePosition(struct IAudioCaptureVdi7 *s, uint64_t *f, struct AudioTimeStampVdi *t) {
    struct CaptureWrap *w = (struct CaptureWrap *)s;
    return (w && w->base && w->base->GetCapturePosition) ? w->base->GetCapturePosition(w->base, f, t) : HDF_ERR_INVALID_PARAM;
}
static int32_t cw_CheckSceneCapability(struct IAudioCaptureVdi7 *s, const struct AudioSceneDescriptorVdi *sc, bool *sup) {
    struct CaptureWrap *w = (struct CaptureWrap *)s;
    return (w && w->base && w->base->CheckSceneCapability) ? w->base->CheckSceneCapability(w->base, sc, sup) : HDF_ERR_INVALID_PARAM;
}
static int32_t cw_SelectScene(struct IAudioCaptureVdi7 *s, const struct AudioSceneDescriptorVdi *sc) {
    struct CaptureWrap *w = (struct CaptureWrap *)s;
    return (w && w->base && w->base->SelectScene) ? w->base->SelectScene(w->base, sc) : HDF_ERR_INVALID_PARAM;
}
static int32_t cw_SetMute(struct IAudioCaptureVdi7 *s, bool m) {
    struct CaptureWrap *w = (struct CaptureWrap *)s;
    return (w && w->base && w->base->SetMute) ? w->base->SetMute(w->base, m) : HDF_ERR_INVALID_PARAM;
}
static int32_t cw_GetMute(struct IAudioCaptureVdi7 *s, bool *m) {
    struct CaptureWrap *w = (struct CaptureWrap *)s;
    return (w && w->base && w->base->GetMute) ? w->base->GetMute(w->base, m) : HDF_ERR_INVALID_PARAM;
}
static int32_t cw_SetVolume(struct IAudioCaptureVdi7 *s, float v) {
    struct CaptureWrap *w = (struct CaptureWrap *)s;
    return (w && w->base && w->base->SetVolume) ? w->base->SetVolume(w->base, v) : HDF_ERR_INVALID_PARAM;
}
static int32_t cw_GetVolume(struct IAudioCaptureVdi7 *s, float *v) {
    struct CaptureWrap *w = (struct CaptureWrap *)s;
    return (w && w->base && w->base->GetVolume) ? w->base->GetVolume(w->base, v) : HDF_ERR_INVALID_PARAM;
}
static int32_t cw_GetGainThreshold(struct IAudioCaptureVdi7 *s, float *mn, float *mx) {
    struct CaptureWrap *w = (struct CaptureWrap *)s;
    return (w && w->base && w->base->GetGainThreshold) ? w->base->GetGainThreshold(w->base, mn, mx) : HDF_ERR_INVALID_PARAM;
}
static int32_t cw_GetGain(struct IAudioCaptureVdi7 *s, float *g) {
    struct CaptureWrap *w = (struct CaptureWrap *)s;
    return (w && w->base && w->base->GetGain) ? w->base->GetGain(w->base, g) : HDF_ERR_INVALID_PARAM;
}
static int32_t cw_SetGain(struct IAudioCaptureVdi7 *s, float g) {
    struct CaptureWrap *w = (struct CaptureWrap *)s;
    return (w && w->base && w->base->SetGain) ? w->base->SetGain(w->base, g) : HDF_ERR_INVALID_PARAM;
}
static int32_t cw_GetFrameSize(struct IAudioCaptureVdi7 *s, uint64_t *sz) {
    struct CaptureWrap *w = (struct CaptureWrap *)s;
    return (w && w->base && w->base->GetFrameSize) ? w->base->GetFrameSize(w->base, sz) : HDF_ERR_INVALID_PARAM;
}
static int32_t cw_GetFrameCount(struct IAudioCaptureVdi7 *s, uint64_t *cnt) {
    struct CaptureWrap *w = (struct CaptureWrap *)s;
    return (w && w->base && w->base->GetFrameCount) ? w->base->GetFrameCount(w->base, cnt) : HDF_ERR_INVALID_PARAM;
}
static int32_t cw_SetSampleAttributes(struct IAudioCaptureVdi7 *s, const struct AudioSampleAttributesVdi *a) {
    struct CaptureWrap *w = (struct CaptureWrap *)s;
    return (w && w->base && w->base->SetSampleAttributes) ? w->base->SetSampleAttributes(w->base, a) : HDF_ERR_INVALID_PARAM;
}
static int32_t cw_GetSampleAttributes(struct IAudioCaptureVdi7 *s, struct AudioSampleAttributesVdi *a) {
    struct CaptureWrap *w = (struct CaptureWrap *)s;
    return (w && w->base && w->base->GetSampleAttributes) ? w->base->GetSampleAttributes(w->base, a) : HDF_ERR_INVALID_PARAM;
}
static int32_t cw_GetCurrentChannelId(struct IAudioCaptureVdi7 *s, uint32_t *cid) {
    struct CaptureWrap *w = (struct CaptureWrap *)s;
    return (w && w->base && w->base->GetCurrentChannelId) ? w->base->GetCurrentChannelId(w->base, cid) : HDF_ERR_INVALID_PARAM;
}
static int32_t cw_SetExtraParams(struct IAudioCaptureVdi7 *s, const char *kv) {
    struct CaptureWrap *w = (struct CaptureWrap *)s;
    return (w && w->base && w->base->SetExtraParams) ? w->base->SetExtraParams(w->base, kv) : HDF_ERR_INVALID_PARAM;
}
static int32_t cw_GetExtraParams(struct IAudioCaptureVdi7 *s, char *kv, uint32_t l) {
    struct CaptureWrap *w = (struct CaptureWrap *)s;
    return (w && w->base && w->base->GetExtraParams) ? w->base->GetExtraParams(w->base, kv, l) : HDF_ERR_INVALID_PARAM;
}
static int32_t cw_ReqMmapBuffer(struct IAudioCaptureVdi7 *s, int32_t req, struct AudioMmapBufferDescriptorVdi *d) {
    struct CaptureWrap *w = (struct CaptureWrap *)s;
    return (w && w->base && w->base->ReqMmapBuffer) ? w->base->ReqMmapBuffer(w->base, req, d) : HDF_ERR_NOT_SUPPORT;
}
static int32_t cw_GetMmapPosition(struct IAudioCaptureVdi7 *s, uint64_t *f, struct AudioTimeStampVdi *t) {
    struct CaptureWrap *w = (struct CaptureWrap *)s;
    return (w && w->base && w->base->GetMmapPosition) ? w->base->GetMmapPosition(w->base, f, t) : HDF_ERR_INVALID_PARAM;
}
static int32_t cw_AddAudioEffect(struct IAudioCaptureVdi7 *s, uint64_t id) {
    struct CaptureWrap *w = (struct CaptureWrap *)s;
    return (w && w->base && w->base->AddAudioEffect) ? w->base->AddAudioEffect(w->base, id) : HDF_SUCCESS;
}
static int32_t cw_RemoveAudioEffect(struct IAudioCaptureVdi7 *s, uint64_t id) {
    struct CaptureWrap *w = (struct CaptureWrap *)s;
    return (w && w->base && w->base->RemoveAudioEffect) ? w->base->RemoveAudioEffect(w->base, id) : HDF_SUCCESS;
}
static int32_t cw_GetFrameBufferSize(struct IAudioCaptureVdi7 *s, uint64_t *bsz) {
    struct CaptureWrap *w = (struct CaptureWrap *)s;
    return (w && w->base && w->base->GetFrameBufferSize) ? w->base->GetFrameBufferSize(w->base, bsz) : HDF_ERR_INVALID_PARAM;
}
static int32_t cw_Start(struct IAudioCaptureVdi7 *s) {
    struct CaptureWrap *w = (struct CaptureWrap *)s;
    return (w && w->base && w->base->Start) ? w->base->Start(w->base) : HDF_ERR_INVALID_PARAM;
}
static int32_t cw_Stop(struct IAudioCaptureVdi7 *s) {
    struct CaptureWrap *w = (struct CaptureWrap *)s;
    return (w && w->base && w->base->Stop) ? w->base->Stop(w->base) : HDF_ERR_INVALID_PARAM;
}
static int32_t cw_Pause(struct IAudioCaptureVdi7 *s) {
    struct CaptureWrap *w = (struct CaptureWrap *)s;
    return (w && w->base && w->base->Pause) ? w->base->Pause(w->base) : HDF_ERR_INVALID_PARAM;
}
static int32_t cw_Resume(struct IAudioCaptureVdi7 *s) {
    struct CaptureWrap *w = (struct CaptureWrap *)s;
    return (w && w->base && w->base->Resume) ? w->base->Resume(w->base) : HDF_ERR_INVALID_PARAM;
}
static int32_t cw_Flush(struct IAudioCaptureVdi7 *s) {
    struct CaptureWrap *w = (struct CaptureWrap *)s;
    return (w && w->base && w->base->Flush) ? w->base->Flush(w->base) : HDF_ERR_INVALID_PARAM;
}
static int32_t cw_TurnStandbyMode(struct IAudioCaptureVdi7 *s) {
    struct CaptureWrap *w = (struct CaptureWrap *)s;
    return (w && w->base && w->base->TurnStandbyMode) ? w->base->TurnStandbyMode(w->base) : HDF_ERR_INVALID_PARAM;
}
static int32_t cw_AudioDevDump(struct IAudioCaptureVdi7 *s, int32_t range, int32_t fd) {
    struct CaptureWrap *w = (struct CaptureWrap *)s;
    return (w && w->base && w->base->AudioDevDump) ? w->base->AudioDevDump(w->base, range, fd) : HDF_SUCCESS;
}
static int32_t cw_IsSupportsPauseAndResume(struct IAudioCaptureVdi7 *s, bool *p, bool *r) {
    struct CaptureWrap *w = (struct CaptureWrap *)s;
    return (w && w->base && w->base->IsSupportsPauseAndResume) ? w->base->IsSupportsPauseAndResume(w->base, p, r) : HDF_ERR_INVALID_PARAM;
}
static int32_t cw_RegCallback(struct IAudioCaptureVdi7 *s, RenderCallbackVdi cb, void *cookie) {
    (void)s; (void)cb; (void)cookie;
    return HDF_SUCCESS;
}

static struct IAudioCaptureVdi7 *wrap_capture(struct IAudioCaptureVdi6 *base) {
    if (!base) return NULL;
    struct CaptureWrap *w = (struct CaptureWrap *)calloc(1, sizeof(*w));
    if (!w) return NULL;
    w->base = base;
    w->v7.CaptureFrame = cw_CaptureFrame;
    w->v7.CaptureFrameEc = cw_CaptureFrameEc;
    w->v7.GetCapturePosition = cw_GetCapturePosition;
    w->v7.CheckSceneCapability = cw_CheckSceneCapability;
    w->v7.SelectScene = cw_SelectScene;
    w->v7.SetMute = cw_SetMute;
    w->v7.GetMute = cw_GetMute;
    w->v7.SetVolume = cw_SetVolume;
    w->v7.GetVolume = cw_GetVolume;
    w->v7.GetGainThreshold = cw_GetGainThreshold;
    w->v7.GetGain = cw_GetGain;
    w->v7.SetGain = cw_SetGain;
    w->v7.GetFrameSize = cw_GetFrameSize;
    w->v7.GetFrameCount = cw_GetFrameCount;
    w->v7.SetSampleAttributes = cw_SetSampleAttributes;
    w->v7.GetSampleAttributes = cw_GetSampleAttributes;
    w->v7.GetCurrentChannelId = cw_GetCurrentChannelId;
    w->v7.SetExtraParams = cw_SetExtraParams;
    w->v7.GetExtraParams = cw_GetExtraParams;
    w->v7.ReqMmapBuffer = cw_ReqMmapBuffer;
    w->v7.GetMmapPosition = cw_GetMmapPosition;
    w->v7.AddAudioEffect = cw_AddAudioEffect;
    w->v7.RemoveAudioEffect = cw_RemoveAudioEffect;
    w->v7.GetFrameBufferSize = cw_GetFrameBufferSize;
    w->v7.Start = cw_Start;
    w->v7.Stop = cw_Stop;
    w->v7.Pause = cw_Pause;
    w->v7.Resume = cw_Resume;
    w->v7.Flush = cw_Flush;
    w->v7.TurnStandbyMode = cw_TurnStandbyMode;
    w->v7.AudioDevDump = cw_AudioDevDump;
    w->v7.IsSupportsPauseAndResume = cw_IsSupportsPauseAndResume;
    w->v7.RegCallback = cw_RegCallback;
    return &w->v7;
}

/* Adapter trampolines */
static int32_t aw_InitAllPorts(struct IAudioAdapterVdi7 *s) {
    struct AdapterWrap *w = (struct AdapterWrap *)s;
    return (w && w->base && w->base->InitAllPorts) ? w->base->InitAllPorts(w->base) : HDF_ERR_INVALID_PARAM;
}
static int32_t aw_CreateRender(struct IAudioAdapterVdi7 *s, const struct AudioDeviceDescriptorVdi *d,
                               const struct AudioSampleAttributesVdi *a, struct IAudioRenderVdi7 **out) {
    struct AdapterWrap *w = (struct AdapterWrap *)s;
    if (!w || !w->base || !w->base->CreateRender || !out) return HDF_ERR_INVALID_PARAM;
    struct IAudioRenderVdi6 *r6 = NULL;
    int32_t rc = w->base->CreateRender(w->base, d, a, &r6);
    if (rc != HDF_SUCCESS || !r6) return rc != HDF_SUCCESS ? rc : HDF_FAILURE;
    struct IAudioRenderVdi7 *r7 = wrap_render(r6);
    if (!r7) {
        if (w->base->DestroyRender) (void)w->base->DestroyRender(w->base, r6);
        return HDF_FAILURE;
    }
    *out = r7;
    return HDF_SUCCESS;
}
static int32_t aw_DestroyRender(struct IAudioAdapterVdi7 *s, struct IAudioRenderVdi7 *render) {
    struct AdapterWrap *w = (struct AdapterWrap *)s;
    if (!w || !w->base || !render) return HDF_ERR_INVALID_PARAM;
    struct RenderWrap *rw = (struct RenderWrap *)render;
    int32_t rc = w->base->DestroyRender ? w->base->DestroyRender(w->base, rw->base) : HDF_SUCCESS;
    free(rw);
    return rc;
}
static int32_t aw_CreateCapture(struct IAudioAdapterVdi7 *s, const struct AudioDeviceDescriptorVdi *d,
                                const struct AudioSampleAttributesVdi *a, struct IAudioCaptureVdi7 **out) {
    struct AdapterWrap *w = (struct AdapterWrap *)s;
    if (!w || !w->base || !w->base->CreateCapture || !out) return HDF_ERR_INVALID_PARAM;
    struct IAudioCaptureVdi6 *c6 = NULL;
    int32_t rc = w->base->CreateCapture(w->base, d, a, &c6);
    if (rc != HDF_SUCCESS || !c6) return rc != HDF_SUCCESS ? rc : HDF_FAILURE;
    struct IAudioCaptureVdi7 *c7 = wrap_capture(c6);
    if (!c7) {
        if (w->base->DestroyCapture) (void)w->base->DestroyCapture(w->base, c6);
        return HDF_FAILURE;
    }
    *out = c7;
    return HDF_SUCCESS;
}
static int32_t aw_DestroyCapture(struct IAudioAdapterVdi7 *s, struct IAudioCaptureVdi7 *capture) {
    struct AdapterWrap *w = (struct AdapterWrap *)s;
    if (!w || !w->base || !capture) return HDF_ERR_INVALID_PARAM;
    struct CaptureWrap *cw = (struct CaptureWrap *)capture;
    int32_t rc = w->base->DestroyCapture ? w->base->DestroyCapture(w->base, cw->base) : HDF_SUCCESS;
    free(cw);
    return rc;
}
static int32_t aw_GetPortCapability(struct IAudioAdapterVdi7 *s, const struct AudioPortVdi *p, struct AudioPortCapabilityVdi *c) {
    struct AdapterWrap *w = (struct AdapterWrap *)s;
    return (w && w->base && w->base->GetPortCapability) ? w->base->GetPortCapability(w->base, p, c) : HDF_ERR_INVALID_PARAM;
}
static int32_t aw_SetPassthroughMode(struct IAudioAdapterVdi7 *s, const struct AudioPortVdi *p, int32_t m) {
    struct AdapterWrap *w = (struct AdapterWrap *)s;
    return (w && w->base && w->base->SetPassthroughMode) ? w->base->SetPassthroughMode(w->base, p, m) : HDF_ERR_INVALID_PARAM;
}
static int32_t aw_GetPassthroughMode(struct IAudioAdapterVdi7 *s, const struct AudioPortVdi *p, int32_t *m) {
    struct AdapterWrap *w = (struct AdapterWrap *)s;
    return (w && w->base && w->base->GetPassthroughMode) ? w->base->GetPassthroughMode(w->base, p, m) : HDF_ERR_INVALID_PARAM;
}
static int32_t aw_GetDeviceStatus(struct IAudioAdapterVdi7 *s, struct AudioDeviceStatusVdi *st) {
    struct AdapterWrap *w = (struct AdapterWrap *)s;
    return (w && w->base && w->base->GetDeviceStatus) ? w->base->GetDeviceStatus(w->base, st) : HDF_ERR_INVALID_PARAM;
}
static int32_t aw_UpdateAudioRoute(struct IAudioAdapterVdi7 *s, const struct AudioRouteVdi *r, int32_t *h) {
    struct AdapterWrap *w = (struct AdapterWrap *)s;
    return (w && w->base && w->base->UpdateAudioRoute) ? w->base->UpdateAudioRoute(w->base, r, h) : HDF_ERR_INVALID_PARAM;
}
static int32_t aw_ReleaseAudioRoute(struct IAudioAdapterVdi7 *s, int32_t h) {
    struct AdapterWrap *w = (struct AdapterWrap *)s;
    return (w && w->base && w->base->ReleaseAudioRoute) ? w->base->ReleaseAudioRoute(w->base, h) : HDF_ERR_INVALID_PARAM;
}
static int32_t aw_SetMicMute(struct IAudioAdapterVdi7 *s, bool m) {
    struct AdapterWrap *w = (struct AdapterWrap *)s;
    return (w && w->base && w->base->SetMicMute) ? w->base->SetMicMute(w->base, m) : HDF_ERR_INVALID_PARAM;
}
static int32_t aw_GetMicMute(struct IAudioAdapterVdi7 *s, bool *m) {
    struct AdapterWrap *w = (struct AdapterWrap *)s;
    return (w && w->base && w->base->GetMicMute) ? w->base->GetMicMute(w->base, m) : HDF_ERR_INVALID_PARAM;
}
static int32_t aw_SetVoiceVolume(struct IAudioAdapterVdi7 *s, float v) {
    struct AdapterWrap *w = (struct AdapterWrap *)s;
    return (w && w->base && w->base->SetVoiceVolume) ? w->base->SetVoiceVolume(w->base, v) : HDF_ERR_INVALID_PARAM;
}
static int32_t aw_SetExtraParams(struct IAudioAdapterVdi7 *s, int32_t k, const char *c, const char *v) {
    struct AdapterWrap *w = (struct AdapterWrap *)s;
    return (w && w->base && w->base->SetExtraParams) ? w->base->SetExtraParams(w->base, k, c, v) : HDF_ERR_INVALID_PARAM;
}
static int32_t aw_GetExtraParams(struct IAudioAdapterVdi7 *s, int32_t k, const char *c, char *v, uint32_t l) {
    struct AdapterWrap *w = (struct AdapterWrap *)s;
    return (w && w->base && w->base->GetExtraParams) ? w->base->GetExtraParams(w->base, k, c, v, l) : HDF_ERR_INVALID_PARAM;
}
static int32_t aw_RegExtraParamObserver(struct IAudioAdapterVdi7 *s, struct IAudioCallbackVdi *cb, int8_t ck) {
    struct AdapterWrap *w = (struct AdapterWrap *)s;
    return (w && w->base && w->base->RegExtraParamObserver) ? w->base->RegExtraParamObserver(w->base, cb, ck) : HDF_SUCCESS;
}
static int32_t aw_CreateCognitionStream(struct IAudioAdapterVdi7 *s, const void *i, uint32_t *id) {
    (void)s; (void)i; (void)id; return HDF_ERR_NOT_SUPPORT;
}
static int32_t aw_DestroyCognitionStream(struct IAudioAdapterVdi7 *s, uint32_t id) {
    (void)s; (void)id; return HDF_ERR_NOT_SUPPORT;
}
static int32_t aw_NotifyCognitionData(struct IAudioAdapterVdi7 *s, uint32_t id, const void *d, uint32_t l) {
    (void)s; (void)id; (void)d; (void)l; return HDF_ERR_NOT_SUPPORT;
}
static int32_t aw_CreateCallTransfer(struct IAudioAdapterVdi7 *s, const void *cfg) {
    (void)s; (void)cfg; return HDF_ERR_NOT_SUPPORT;
}
static int32_t aw_SetPhoneCallScene(struct IAudioAdapterVdi7 *s, int32_t sc) {
    struct AdapterWrap *w = (struct AdapterWrap *)s;
    if (!w || !w->base) return HDF_ERR_INVALID_PARAM;
    if (w->base->SetExtraParams) {
        const char *val = (sc == 1 || sc == 2) ? "in_call" : (sc == 3 ? "in_comm" : "normal");
        (void)w->base->SetExtraParams(w->base, 0, "hoa_phone_call_scene", val);
    }
    return HDF_SUCCESS;
}

static struct IAudioAdapterVdi7 *wrap_adapter(struct IAudioAdapterVdi6 *base) {
    if (!base) return NULL;
    struct AdapterWrap *w = (struct AdapterWrap *)calloc(1, sizeof(*w));
    if (!w) return NULL;
    w->base = base;
    w->v7.InitAllPorts = aw_InitAllPorts;
    w->v7.CreateRender = aw_CreateRender;
    w->v7.DestroyRender = aw_DestroyRender;
    w->v7.CreateCapture = aw_CreateCapture;
    w->v7.DestroyCapture = aw_DestroyCapture;
    w->v7.GetPortCapability = aw_GetPortCapability;
    w->v7.SetPassthroughMode = aw_SetPassthroughMode;
    w->v7.GetPassthroughMode = aw_GetPassthroughMode;
    w->v7.GetDeviceStatus = aw_GetDeviceStatus;
    w->v7.UpdateAudioRoute = aw_UpdateAudioRoute;
    w->v7.ReleaseAudioRoute = aw_ReleaseAudioRoute;
    w->v7.SetMicMute = aw_SetMicMute;
    w->v7.GetMicMute = aw_GetMicMute;
    w->v7.SetVoiceVolume = aw_SetVoiceVolume;
    w->v7.SetExtraParams = aw_SetExtraParams;
    w->v7.GetExtraParams = aw_GetExtraParams;
    w->v7.RegExtraParamObserver = aw_RegExtraParamObserver;
    w->v7.CreateCognitionStream = aw_CreateCognitionStream;
    w->v7.DestroyCognitionStream = aw_DestroyCognitionStream;
    w->v7.NotifyCognitionData = aw_NotifyCognitionData;
    w->v7.CreateCallTransfer = aw_CreateCallTransfer;
    w->v7.SetPhoneCallScene = aw_SetPhoneCallScene;
    return &w->v7;
}

/* Manager trampolines */
static int32_t mw_GetAllAdapters(struct IAudioManagerVdi7 *s, struct AudioAdapterDescriptorVdi *d, uint32_t *l) {
    struct ManagerWrap *w = (struct ManagerWrap *)s;
    return (w && w->base && w->base->GetAllAdapters) ? w->base->GetAllAdapters(w->base, d, l) : HDF_ERR_INVALID_PARAM;
}
static int32_t mw_LoadAdapter(struct IAudioManagerVdi7 *s, const struct AudioAdapterDescriptorVdi *d,
                              struct IAudioAdapterVdi7 **out) {
    struct ManagerWrap *w = (struct ManagerWrap *)s;
    if (!w || !w->base || !w->base->LoadAdapter || !out) return HDF_ERR_INVALID_PARAM;
    struct IAudioAdapterVdi6 *a6 = NULL;
    int32_t rc = w->base->LoadAdapter(w->base, d, &a6);
    if (rc != HDF_SUCCESS || !a6) return rc != HDF_SUCCESS ? rc : HDF_FAILURE;
    struct IAudioAdapterVdi7 *a7 = wrap_adapter(a6);
    if (!a7) {
        if (w->base->UnloadAdapter) (void)w->base->UnloadAdapter(w->base, a6);
        return HDF_FAILURE;
    }
    *out = a7;
    return HDF_SUCCESS;
}
static int32_t mw_UnloadAdapter(struct IAudioManagerVdi7 *s, struct IAudioAdapterVdi7 *adapter) {
    struct ManagerWrap *w = (struct ManagerWrap *)s;
    if (!w || !w->base || !adapter) return HDF_ERR_INVALID_PARAM;
    struct AdapterWrap *aw = (struct AdapterWrap *)adapter;
    int32_t rc = w->base->UnloadAdapter ? w->base->UnloadAdapter(w->base, aw->base) : HDF_SUCCESS;
    free(aw);
    return rc;
}
static int32_t mw_ReleaseAudioManagerObject(struct IAudioManagerVdi7 *s) {
    struct ManagerWrap *w = (struct ManagerWrap *)s;
    if (!w || !w->base) return HDF_ERR_INVALID_PARAM;
    return w->base->ReleaseAudioManagerObject ? w->base->ReleaseAudioManagerObject(w->base) : HDF_SUCCESS;
}

static struct ManagerWrap g_mgr;

#ifdef AUDIO_VDI_HOST_TEST
struct IAudioManagerVdi7 *audio7_wrap_manager_for_test(struct IAudioManagerVdi6 *base) {
    memset(&g_mgr, 0, sizeof(g_mgr));
    g_mgr.base = base;
    g_mgr.v7.GetAllAdapters = mw_GetAllAdapters;
    g_mgr.v7.LoadAdapter = mw_LoadAdapter;
    g_mgr.v7.UnloadAdapter = mw_UnloadAdapter;
    g_mgr.v7.ReleaseAudioManagerObject = mw_ReleaseAudioManagerObject;
    return &g_mgr.v7;
}
#else
AUDIO_EXPORT struct IAudioManagerVdi7 *AudioManagerCreateIfInstance(void) {
    if (g_mgr.base) return &g_mgr.v7;
    void *h = dlopen(AUDIO_VDI_BASE_PATH, RTLD_NOW | RTLD_LOCAL);
    if (!h) return NULL;
    typedef struct IAudioManagerVdi6 *(*create_fn)(void);
    typedef void (*destroy_fn)(void *);
    create_fn cfn = (create_fn)dlsym(h, "AudioManagerCreateIfInstance");
    if (!cfn) {
        dlclose(h);
        return NULL;
    }
    struct IAudioManagerVdi6 *b = cfn();
    if (!b) {
        dlclose(h);
        return NULL;
    }
    g_mgr.dl = h;
    g_mgr.base = b;
    g_mgr.base_destroy = (destroy_fn)dlsym(h, "AudioManagerDestroyIfInstance");
    g_mgr.v7.GetAllAdapters = mw_GetAllAdapters;
    g_mgr.v7.LoadAdapter = mw_LoadAdapter;
    g_mgr.v7.UnloadAdapter = mw_UnloadAdapter;
    g_mgr.v7.ReleaseAudioManagerObject = mw_ReleaseAudioManagerObject;
    return &g_mgr.v7;
}

AUDIO_EXPORT void AudioManagerDestroyIfInstance(struct IAudioManagerVdi7 *instance) {
    if (!instance || instance != &g_mgr.v7) return;
    if (g_mgr.base_destroy && g_mgr.base) {
        g_mgr.base_destroy(g_mgr.base);
    }
    if (g_mgr.dl) {
        dlclose(g_mgr.dl);
    }
    memset(&g_mgr, 0, sizeof(g_mgr));
}
#endif
