// SPDX-License-Identifier: Apache-2.0
/*
 * Minimal AOSP Android Audio HAL (hardware/audio.h + hardware/hardware.h)
 * C ABI compatibility header for standalone NDK compilation of the SM8650
 * audio.primary.pineapple.so libhybris bridge (zero external SDK headers).
 */
#ifndef HOA_AUDIO_HAL_COMPAT_H
#define HOA_AUDIO_HAL_COMPAT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

/* OpenHarmony musl libc.so exports __errno_location(), not Android bionic __errno(). */
#ifdef errno
#undef errno
#endif
extern int *__errno_location(void);
#define errno (*__errno_location())

#define AUDIO_HARDWARE_INTERFACE "audio_hw_if"

typedef uint32_t audio_devices_t;
typedef uint32_t audio_format_t;
typedef uint32_t audio_channel_mask_t;
typedef int32_t  audio_io_handle_t;
typedef uint32_t audio_output_flags_t;
typedef uint32_t audio_input_flags_t;
typedef int32_t  audio_source_t;
typedef int32_t  audio_mode_t;
typedef int32_t  audio_stream_type_t;
typedef int32_t  audio_usage_t;
typedef int32_t  audio_encapsulation_mode_t;

#define AUDIO_MODE_NORMAL               0
#define AUDIO_MODE_RINGTONE             1
#define AUDIO_MODE_IN_CALL              2
#define AUDIO_MODE_IN_COMMUNICATION     3

#define AUDIO_DEVICE_OUT_EARPIECE               0x00000001u
#define AUDIO_DEVICE_OUT_SPEAKER                0x00000002u
#define AUDIO_DEVICE_OUT_WIRED_HEADSET          0x00000004u
#define AUDIO_DEVICE_OUT_WIRED_HEADPHONE        0x00000008u
#define AUDIO_DEVICE_OUT_BLUETOOTH_SCO          0x00000010u
#define AUDIO_DEVICE_OUT_BLUETOOTH_SCO_HEADSET  0x00000020u
#define AUDIO_DEVICE_OUT_USB_DEVICE             0x00004000u
#define AUDIO_DEVICE_OUT_USB_HEADSET            0x04000000u

#define AUDIO_DEVICE_IN_BUILTIN_MIC             0x80000004u
#define AUDIO_DEVICE_IN_BLUETOOTH_SCO_HEADSET   0x80000008u
#define AUDIO_DEVICE_IN_WIRED_HEADSET           0x80000010u
#define AUDIO_DEVICE_IN_USB_DEVICE              0x80001000u
#define AUDIO_DEVICE_IN_USB_HEADSET             0x82000000u

#define AUDIO_CHANNEL_OUT_STEREO        0x00000003u
#define AUDIO_CHANNEL_IN_STEREO         0x0000000cu
#define AUDIO_CHANNEL_IN_MONO           0x00000010u

#define AUDIO_FORMAT_PCM_16_BIT         0x00000001u

#define AUDIO_OUTPUT_FLAG_NONE          0x00000000u
#define AUDIO_OUTPUT_FLAG_PRIMARY       0x00000002u
#define AUDIO_OUTPUT_FLAG_DEEP_BUFFER   0x00000008u

#define AUDIO_INPUT_FLAG_NONE           0x00000000u

#define AUDIO_SOURCE_MIC                1
#define AUDIO_SOURCE_CAMCORDER          5
#define AUDIO_SOURCE_VOICE_RECOGNITION  6
#define AUDIO_SOURCE_VOICE_COMMUNICATION 7
#define AUDIO_SOURCE_UNPROCESSED        9

typedef struct {
    uint16_t version;
    uint16_t size;
    uint32_t sample_rate;
    audio_channel_mask_t channel_mask;
    audio_format_t format;
    audio_stream_type_t stream_type;
    uint32_t bit_rate;
    int64_t duration_us;
    bool has_video;
    bool is_streaming;
    uint32_t bit_width;
    uint32_t offload_buffer_size;
    audio_usage_t usage;
    audio_encapsulation_mode_t encapsulation_mode;
    int32_t content_id;
    int32_t sync_id;
} audio_offload_info_t;

struct audio_config {
    uint32_t sample_rate;
    audio_channel_mask_t channel_mask;
    audio_format_t format;
    audio_offload_info_t offload_info;
    uint32_t frame_count;
};

struct hw_module_t;
struct hw_device_t {
    uint32_t tag;
    uint32_t version;
    struct hw_module_t *module;
    uint64_t reserved[12];
    int (*close)(struct hw_device_t *device);
};

struct hw_module_methods_t {
    int (*open)(const struct hw_module_t *module, const char *id, struct hw_device_t **device);
};

struct hw_module_t {
    uint32_t tag;
    uint16_t module_api_version;
    uint16_t hal_api_version;
    const char *id;
    const char *name;
    const char *author;
    struct hw_module_methods_t *methods;
    void *dso;
    uint64_t reserved[32 - 7];
};

struct audio_stream {
    uint32_t (*get_sample_rate)(const struct audio_stream *stream);
    int (*set_sample_rate)(struct audio_stream *stream, uint32_t rate);
    size_t (*get_buffer_size)(const struct audio_stream *stream);
    audio_channel_mask_t (*get_channels)(const struct audio_stream *stream);
    audio_format_t (*get_format)(const struct audio_stream *stream);
    int (*set_format)(struct audio_stream *stream, audio_format_t format);
    int (*standby)(struct audio_stream *stream);
    int (*dump)(const struct audio_stream *stream, int fd);
    audio_devices_t (*get_device)(const struct audio_stream *stream);
    int (*set_device)(struct audio_stream *stream, audio_devices_t device);
    int (*set_parameters)(struct audio_stream *stream, const char *kv_pairs);
    char *(*get_parameters)(const struct audio_stream *stream, const char *keys);
    int (*add_audio_effect)(const struct audio_stream *stream, void *effect);
    int (*remove_audio_effect)(const struct audio_stream *stream, void *effect);
};

struct audio_stream_out {
    struct audio_stream common;
    uint32_t (*get_latency)(const struct audio_stream_out *stream);
    int (*set_volume)(struct audio_stream_out *stream, float left, float right);
    ssize_t (*write)(struct audio_stream_out *stream, const void *buffer, size_t bytes);
    int (*get_render_position)(const struct audio_stream_out *stream, uint32_t *dsp_frames);
    int (*get_next_write_timestamp)(const struct audio_stream_out *stream, int64_t *timestamp);
};

struct audio_stream_in {
    struct audio_stream common;
    int (*set_gain)(struct audio_stream_in *stream, float gain);
    ssize_t (*read)(struct audio_stream_in *stream, void *buffer, size_t bytes);
    uint32_t (*get_input_frames_lost)(struct audio_stream_in *stream);
};

struct audio_hw_device {
    struct hw_device_t common;
    uint32_t (*get_supported_devices)(const struct audio_hw_device *dev);
    int (*init_check)(const struct audio_hw_device *dev);
    int (*set_voice_volume)(struct audio_hw_device *dev, float volume);
    int (*set_master_volume)(struct audio_hw_device *dev, float volume);
    int (*get_master_volume)(const struct audio_hw_device *dev, float *volume);
    int (*set_mode)(struct audio_hw_device *dev, audio_mode_t mode);
    int (*set_mic_mute)(struct audio_hw_device *dev, bool state);
    int (*get_mic_mute)(const struct audio_hw_device *dev, bool *state);
    int (*set_parameters)(struct audio_hw_device *dev, const char *kv_pairs);
    char *(*get_parameters)(const struct audio_hw_device *dev, const char *keys);
    size_t (*get_input_buffer_size)(const struct audio_hw_device *dev, const struct audio_config *config);
    int (*open_output_stream)(struct audio_hw_device *dev, audio_io_handle_t handle,
        audio_devices_t devices, audio_output_flags_t flags, struct audio_config *config,
        struct audio_stream_out **stream_out, const char *address);
    void (*close_output_stream)(struct audio_hw_device *dev, struct audio_stream_out *stream_out);
    int (*open_input_stream)(struct audio_hw_device *dev, audio_io_handle_t handle,
        audio_devices_t devices, struct audio_config *config, struct audio_stream_in **stream_in,
        audio_input_flags_t flags, const char *address, audio_source_t source);
    void (*close_input_stream)(struct audio_hw_device *dev, struct audio_stream_in *stream_in);
};

_Static_assert(sizeof(audio_offload_info_t) == 64, "AOSP audio_offload_info_t size");
_Static_assert(sizeof(struct audio_config) == 88, "AOSP audio_config size");

#endif /* HOA_AUDIO_HAL_COMPAT_H */
