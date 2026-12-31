#define _GNU_SOURCE
#include <dlfcn.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define WIDTH 320u
#define HEIGHT 240u
#define FRAME_BYTES (WIDTH * HEIGHT * 3u / 2u)
#define FRAME_COUNT 12

typedef struct OH_AVCapability OH_AVCapability;
typedef struct OH_AVCodec OH_AVCodec;
typedef struct OH_AVFormat OH_AVFormat;
typedef struct OH_AVBuffer OH_AVBuffer;
typedef struct OH_AVCodecBufferAttr {
    int64_t pts;
    int32_t size;
    int32_t offset;
    uint32_t flags;
} OH_AVCodecBufferAttr;
typedef struct OH_AVCodecCallback {
    void (*onError)(OH_AVCodec *, int32_t, void *);
    void (*onStreamChanged)(OH_AVCodec *, OH_AVFormat *, void *);
    void (*onNeedInputBuffer)(OH_AVCodec *, uint32_t, OH_AVBuffer *, void *);
    void (*onNewOutputBuffer)(OH_AVCodec *, uint32_t, OH_AVBuffer *, void *);
} OH_AVCodecCallback;

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_sent;
static int g_out_frames;
static int g_eos;
static int g_error;
static int g_push_error;
static uint8_t *g_stream;
static size_t g_stream_size;
static size_t g_stream_nonzero;
static FILE *g_output;
static uint8_t *(*g_buf_addr)(OH_AVBuffer *);
static int32_t (*g_buf_get_attr)(OH_AVBuffer *, OH_AVCodecBufferAttr *);
static int32_t (*g_buf_set_attr)(OH_AVBuffer *, OH_AVCodecBufferAttr);
static int32_t (*g_push_in)(OH_AVCodec *, uint32_t);
static int32_t (*g_free_out)(OH_AVCodec *, uint32_t);

static void fill_nv12(uint8_t *dst, uint32_t frame)
{
    for (uint32_t y = 0; y < HEIGHT; y++) {
        for (uint32_t x = 0; x < WIDTH; x++)
            dst[y * WIDTH + x] = (uint8_t)((x + y + frame * 7u) & 0xffu);
    }
    uint8_t *uv = dst + WIDTH * HEIGHT;
    for (uint32_t y = 0; y < HEIGHT / 2u; y++) {
        for (uint32_t x = 0; x < WIDTH; x += 2u) {
            uv[y * WIDTH + x] = (uint8_t)(64u + ((x + frame * 3u) & 0x7fu));
            uv[y * WIDTH + x + 1u] = (uint8_t)(192u - ((y + frame * 5u) & 0x7fu));
        }
    }
}

static void on_error(OH_AVCodec *codec, int32_t error, void *user)
{
    (void)codec; (void)user;
    g_error = error;
    printf("AVCENC_ERR=%d\n", error);
}

static void on_format(OH_AVCodec *codec, OH_AVFormat *format, void *user)
{
    (void)codec; (void)format; (void)user;
    printf("AVCENC_STREAM_CHANGED\n");
}

static void on_input(OH_AVCodec *codec, uint32_t index, OH_AVBuffer *buffer, void *user)
{
    (void)user;
    if (g_sent >= FRAME_COUNT || g_error) return;
    uint8_t *dst = g_buf_addr(buffer);
    if (!dst) {
        g_error = -100;
        return;
    }
    fill_nv12(dst, (uint32_t)g_sent);
    OH_AVCodecBufferAttr attr = {
        .pts = (int64_t)g_sent * 33333LL,
        .size = FRAME_BYTES,
        .offset = 0,
        .flags = g_sent == FRAME_COUNT - 1 ? 1u : 0u,
    };
    int32_t rc = g_buf_set_attr(buffer, attr);
    if (rc != 0) {
        g_push_error = rc;
        return;
    }
    int frame = g_sent++;
    rc = g_push_in(codec, index);
    if (rc != 0) g_push_error = rc;
    printf("AVCENC_INPUT frame=%d index=%u rc=%d\n", frame, index, rc);
}

static void on_output(OH_AVCodec *codec, uint32_t index, OH_AVBuffer *buffer, void *user)
{
    (void)user;
    OH_AVCodecBufferAttr attr = {0};
    int32_t rc = g_buf_get_attr(buffer, &attr);
    if (rc != 0) {
        g_error = rc;
        g_free_out(codec, index);
        return;
    }
    pthread_mutex_lock(&g_lock);
    if (attr.size > 0) {
        const uint8_t *data = g_buf_addr(buffer);
        if (data) {
            uint8_t *next = realloc(g_stream, g_stream_size + (size_t)attr.size);
            if (next) {
                g_stream = next;
                memcpy(g_stream + g_stream_size, data + attr.offset, (size_t)attr.size);
                for (int32_t i = 0; i < attr.size; i++) {
                    if (data[attr.offset + i] != 0) g_stream_nonzero++;
                }
                g_stream_size += (size_t)attr.size;
                g_out_frames++;
                if (g_output) fwrite(data + attr.offset, 1, (size_t)attr.size, g_output);
            } else {
                g_error = -101;
            }
        }
    }
    if (attr.flags & 1u) g_eos = 1;
    pthread_mutex_unlock(&g_lock);
    g_free_out(codec, index);
}

static bool start_code_at(const uint8_t *data, size_t size, size_t pos, size_t *prefix)
{
    if (pos + 4 <= size && data[pos] == 0 && data[pos + 1] == 0 &&
        data[pos + 2] == 0 && data[pos + 3] == 1) {
        *prefix = 4;
        return true;
    }
    if (pos + 3 <= size && data[pos] == 0 && data[pos + 1] == 0 && data[pos + 2] == 1) {
        *prefix = 3;
        return true;
    }
    return false;
}

static int validate_stream(bool hevc)
{
    size_t prefix = 0;
    if (!start_code_at(g_stream, g_stream_size, 0, &prefix)) return 0;
    int sps = 0, pps = 0, idr = 0, vps = 0;
    for (size_t pos = 0; pos < g_stream_size;) {
        if (!start_code_at(g_stream, g_stream_size, pos, &prefix)) {
            pos++;
            continue;
        }
        size_t nal = pos + prefix;
        if (nal < g_stream_size) {
            if (hevc) {
                unsigned type = (g_stream[nal] >> 1) & 0x3fu;
                if (type == 32) vps++;
                if (type == 33) sps++;
                if (type == 34) pps++;
                if (type == 19 || type == 20) idr++;
            } else {
                unsigned type = g_stream[nal] & 0x1fu;
                if (type == 7) sps++;
                if (type == 8) pps++;
                if (type == 5) idr++;
            }
        }
        pos = nal + 1;
    }
    printf("AVCENC_NALS vps=%d sps=%d pps=%d idr=%d\n", vps, sps, pps, idr);
    return sps > 0 && pps > 0 && idr > 0 && (!hevc || vps > 0);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);
    bool hevc = argc > 1 && strcmp(argv[1], "hevc") == 0;
    const char *mime = hevc ? "video/hevc" : "video/avc";
    const char *output = argc > 2 ? argv[2] : (hevc ? "/dev/.hoa_venc_ndk.hevc" : "/dev/.hoa_venc_ndk.h264");
    g_output = fopen(output, "wb");
    if (!g_output) return 1;

    void *base = dlopen("/system/lib64/libnative_media_codecbase.so", RTLD_NOW | RTLD_GLOBAL);
    void *venc = dlopen("/system/lib64/libnative_media_venc.so", RTLD_NOW | RTLD_GLOBAL);
    void *core = dlopen("/system/lib64/libnative_media_core.so", RTLD_NOW | RTLD_GLOBAL);
    if (!base || !venc || !core) {
        fprintf(stderr, "dlopen err base=%p venc=%p core=%p %s\n", base, venc, core, dlerror());
        return 2;
    }

    OH_AVCapability *(*get_cap)(const char *, bool, int) = dlsym(base, "OH_AVCodec_GetCapabilityByCategory");
    const char *(*cap_name)(OH_AVCapability *) = dlsym(base, "OH_AVCapability_GetName");
    bool (*cap_hw)(OH_AVCapability *) = dlsym(base, "OH_AVCapability_IsHardware");
    for (int i = 0; i < 2; i++) {
        const char *query = i == 0 ? "video/avc" : "video/hevc";
        OH_AVCapability *cap = get_cap ? get_cap(query, true, 0) : NULL;
        printf("OHOS_HW_ENC_CAP mime=%s cap=%p name=%s is_hw=%d\n",
               query, (void *)cap, cap && cap_name ? cap_name(cap) : "null",
               cap && cap_hw ? (int)cap_hw(cap) : -1);
    }

    OH_AVCodec *(*create)(const char *) = dlsym(venc, "OH_VideoEncoder_CreateByMime");
    int32_t (*register_cb)(OH_AVCodec *, OH_AVCodecCallback, void *) = dlsym(venc, "OH_VideoEncoder_RegisterCallback");
    int32_t (*configure)(OH_AVCodec *, OH_AVFormat *) = dlsym(venc, "OH_VideoEncoder_Configure");
    int32_t (*prepare)(OH_AVCodec *) = dlsym(venc, "OH_VideoEncoder_Prepare");
    int32_t (*start)(OH_AVCodec *) = dlsym(venc, "OH_VideoEncoder_Start");
    int32_t (*stop)(OH_AVCodec *) = dlsym(venc, "OH_VideoEncoder_Stop");
    int32_t (*destroy)(OH_AVCodec *) = dlsym(venc, "OH_VideoEncoder_Destroy");
    g_push_in = dlsym(venc, "OH_VideoEncoder_PushInputBuffer");
    g_free_out = dlsym(venc, "OH_VideoEncoder_FreeOutputBuffer");
    g_buf_addr = dlsym(core, "OH_AVBuffer_GetAddr");
    g_buf_get_attr = dlsym(core, "OH_AVBuffer_GetBufferAttr");
    g_buf_set_attr = dlsym(core, "OH_AVBuffer_SetBufferAttr");
    OH_AVFormat *(*format_create)(void) = dlsym(core, "OH_AVFormat_Create");
    void (*format_destroy)(OH_AVFormat *) = dlsym(core, "OH_AVFormat_Destroy");
    bool (*format_int)(OH_AVFormat *, const char *, int32_t) = dlsym(core, "OH_AVFormat_SetIntValue");
    bool (*format_long)(OH_AVFormat *, const char *, int64_t) = dlsym(core, "OH_AVFormat_SetLongValue");
    bool (*format_double)(OH_AVFormat *, const char *, double) = dlsym(core, "OH_AVFormat_SetDoubleValue");
    if (!create || !register_cb || !configure || !prepare || !start || !stop || !destroy ||
        !g_push_in || !g_free_out || !g_buf_addr || !g_buf_get_attr || !g_buf_set_attr ||
        !format_create || !format_destroy || !format_int || !format_long || !format_double) return 3;

    OH_AVCodec *encoder = create(mime);
    printf("OHOS_CREATE_HW_ENCODER mime=%s encoder=%p\n", mime, (void *)encoder);
    if (!encoder) return 4;
    OH_AVCodecCallback callbacks = { on_error, on_format, on_input, on_output };
    int32_t reg_rc = register_cb(encoder, callbacks, NULL);
    OH_AVFormat *format = format_create();
    format_int(format, "width", WIDTH);
    format_int(format, "height", HEIGHT);
    format_int(format, "pixel_format", 2);
    format_double(format, "frame_rate", 30.0);
    format_long(format, "bitrate", 1000000);
    format_int(format, "video_encode_bitrate_mode", 0);
    format_int(format, "i_frame_interval", 1000);
    format_int(format, "profile", 1);
    int32_t cfg_rc = configure(encoder, format);
    format_destroy(format);
    int32_t prep_rc = cfg_rc == 0 ? prepare(encoder) : -1;
    int32_t start_rc = prep_rc == 0 ? start(encoder) : -1;
    printf("AVCENC_SETUP reg=%d configure=%d prepare=%d start=%d\n", reg_rc, cfg_rc, prep_rc, start_rc);

    for (int i = 0; i < 1500 && (!g_eos || g_sent < FRAME_COUNT) && !g_error && !g_push_error; i++)
        usleep(10000);
    printf("OHOS_HW_ENCODE mime=%s sent=%d frames=%d eos=%d error=%d push_error=%d bytes=%zu nonzero=%zu\n",
           mime, g_sent, g_out_frames, g_eos, g_error, g_push_error, g_stream_size, g_stream_nonzero);
    int32_t stop_rc = stop(encoder);
    int32_t destroy_rc = destroy(encoder);
    printf("AVCENC_TEARDOWN stop=%d destroy=%d\n", stop_rc, destroy_rc);
    if (g_output) fclose(g_output);

    int nals_ok = validate_stream(hevc);
    if (reg_rc || cfg_rc || prep_rc || start_rc || g_error || g_push_error ||
        g_sent != FRAME_COUNT || g_out_frames < 1 || !g_eos ||
        g_stream_size < 1000 || g_stream_nonzero < 500 || !nals_ok) return 5;
    printf("VENC_AVCODEC_END_TO_END_PASS\n");
    free(g_stream);
    return 0;
}
