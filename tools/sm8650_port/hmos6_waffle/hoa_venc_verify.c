#define _GNU_SOURCE
#include <dlfcn.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <OMX_Component.h>
#include <OMX_Core.h>
#include <OMX_Video.h>
#include <codec_omx_ext.h>

#define WIDTH 320u
#define HEIGHT 240u
#define FRAME_BYTES (WIDTH * HEIGHT * 3u / 2u)
#define FRAME_COUNT 12

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_cond = PTHREAD_COND_INITIALIZER;
static int g_idle_done;
static int g_exec_done;
static int g_loaded_done;
static int g_in_done;
static int g_out_frames;
static int g_eos;
static int g_error;
static int g_sync_flags;
static uint8_t *g_stream;
static size_t g_stream_size;
static size_t g_stream_nonzero;
static FILE *g_output;

static OMX_ERRORTYPE on_event(OMX_HANDLETYPE h, OMX_PTR app, OMX_EVENTTYPE event,
                              OMX_U32 data1, OMX_U32 data2, OMX_PTR event_data)
{
    (void)h; (void)app; (void)event_data;
    pthread_mutex_lock(&g_lock);
    if (event == OMX_EventCmdComplete && data1 == OMX_CommandStateSet) {
        if (data2 == OMX_StateIdle) g_idle_done++;
        else if (data2 == OMX_StateExecuting) g_exec_done++;
        else if (data2 == OMX_StateLoaded) g_loaded_done++;
    } else if (event == OMX_EventError) {
        g_error = (int)data1;
    } else if (event == OMX_EventBufferFlag && (data2 & OMX_BUFFERFLAG_EOS)) {
        g_eos = 1;
    }
    pthread_cond_broadcast(&g_cond);
    pthread_mutex_unlock(&g_lock);
    return OMX_ErrorNone;
}

static OMX_ERRORTYPE on_empty(OMX_HANDLETYPE h, OMX_PTR app, OMX_BUFFERHEADERTYPE *buffer)
{
    (void)h; (void)app; (void)buffer;
    pthread_mutex_lock(&g_lock);
    g_in_done++;
    pthread_cond_broadcast(&g_cond);
    pthread_mutex_unlock(&g_lock);
    return OMX_ErrorNone;
}

static OMX_ERRORTYPE on_fill(OMX_HANDLETYPE h, OMX_PTR app, OMX_BUFFERHEADERTYPE *buffer)
{
    (void)app;
    pthread_mutex_lock(&g_lock);
    if (buffer->nFilledLen > 0) {
        uint8_t *next = realloc(g_stream, g_stream_size + buffer->nFilledLen);
        if (next) {
            g_stream = next;
            memcpy(g_stream + g_stream_size, buffer->pBuffer + buffer->nOffset, buffer->nFilledLen);
            for (uint32_t i = 0; i < buffer->nFilledLen; i++) {
                if (buffer->pBuffer[buffer->nOffset + i] != 0) g_stream_nonzero++;
            }
            g_stream_size += buffer->nFilledLen;
            g_out_frames++;
            if (g_output) fwrite(buffer->pBuffer + buffer->nOffset, 1, buffer->nFilledLen, g_output);
        } else {
            g_error = -1;
        }
    }
    if (buffer->nFlags & OMX_BUFFERFLAG_SYNCFRAME) g_sync_flags++;
    if (buffer->nFlags & OMX_BUFFERFLAG_EOS) g_eos = 1;
    pthread_cond_broadcast(&g_cond);
    pthread_mutex_unlock(&g_lock);
    if (!(buffer->nFlags & OMX_BUFFERFLAG_EOS)) OMX_FillThisBuffer(h, buffer);
    return OMX_ErrorNone;
}

static void fill_nv12(uint8_t *dst, uint32_t size, uint32_t frame)
{
    if (size < FRAME_BYTES) return;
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
    printf("VENC_NALS vps=%d sps=%d pps=%d idr=%d\n", vps, sps, pps, idr);
    return sps > 0 && pps > 0 && idr > 0 && (!hevc || vps > 0);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);
    bool hevc = argc > 1 && strcmp(argv[1], "hevc") == 0;
    const char *component = hevc ? "OMX.qcom.video.encoder.hevc" : "OMX.qcom.video.encoder.avc";
    const char *output = argc > 2 ? argv[2] : (hevc ? "/dev/.hoa_venc_direct.hevc" : "/dev/.hoa_venc_direct.h264");
    const char *library = argc > 3 ? argv[3] : "/vendor/lib64/libOMX_Core.z.so";
    g_output = fopen(output, "wb");
    if (!g_output) {
        fprintf(stderr, "FAIL open output %s\n", output);
        return 1;
    }

    void *lib = dlopen(library, RTLD_NOW);
    if (!lib) {
        fprintf(stderr, "FAIL dlopen: %s\n", dlerror());
        return 2;
    }
    OMX_ERRORTYPE (*fn_init)(void) = dlsym(lib, "OMX_Init");
    OMX_ERRORTYPE (*fn_deinit)(void) = dlsym(lib, "OMX_Deinit");
    OMX_ERRORTYPE (*fn_enum)(OMX_STRING, OMX_U32, OMX_U32) = dlsym(lib, "OMX_ComponentNameEnum");
    OMX_ERRORTYPE (*fn_get)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *) = dlsym(lib, "OMX_GetHandle");
    OMX_ERRORTYPE (*fn_free)(OMX_HANDLETYPE) = dlsym(lib, "OMX_FreeHandle");
    if (!fn_init || !fn_deinit || !fn_enum || !fn_get || !fn_free || fn_init() != OMX_ErrorNone) return 3;

    char name[128];
    for (uint32_t i = 0; fn_enum(name, sizeof(name), i) == OMX_ErrorNone; i++)
        printf("OMX_COMP[%u]=%s\n", i, name);

    OMX_HANDLETYPE comp = NULL;
    OMX_CALLBACKTYPE callbacks = { on_event, on_empty, on_fill };
    OMX_ERRORTYPE err = fn_get(&comp, (OMX_STRING)component, NULL, &callbacks);
    printf("OMX_GET_HANDLE component=%s rc=0x%x\n", component, err);
    if (err != OMX_ErrorNone || !comp) return 4;

    struct UseBufferType use = { .size = sizeof(use), .portIndex = 0,
                                 .bufferType = CODEC_BUFFER_TYPE_AVSHARE_MEM_FD };
    use.version.nVersion = 0x00000101u;
    OMX_SetParameter(comp, (OMX_INDEXTYPE)OMX_IndexParamUseBufferType, &use);

    OMX_PARAM_PORTDEFINITIONTYPE def;
    memset(&def, 0, sizeof(def));
    def.nSize = sizeof(def);
    def.nVersion.nVersion = 0x00000101u;
    def.nPortIndex = 0;
    OMX_GetParameter(comp, OMX_IndexParamPortDefinition, &def);
    def.format.video.nFrameWidth = WIDTH;
    def.format.video.nFrameHeight = HEIGHT;
    def.format.video.nStride = WIDTH;
    def.format.video.nSliceHeight = HEIGHT;
    def.format.video.xFramerate = 30u << 16;
    def.format.video.eColorFormat = OMX_COLOR_FormatYUV420SemiPlanar;
    def.nBufferSize = FRAME_BYTES;
    OMX_SetParameter(comp, OMX_IndexParamPortDefinition, &def);
    OMX_GetParameter(comp, OMX_IndexParamPortDefinition, &def);
    uint32_t in_count = def.nBufferCountActual;
    uint32_t in_size = def.nBufferSize;
    printf("OMX_INPUT count=%u size=%u stride=%d slice=%u\n",
           in_count, in_size, def.format.video.nStride, def.format.video.nSliceHeight);

    memset(&def, 0, sizeof(def));
    def.nSize = sizeof(def);
    def.nVersion.nVersion = 0x00000101u;
    def.nPortIndex = 1;
    OMX_GetParameter(comp, OMX_IndexParamPortDefinition, &def);
    def.format.video.nFrameWidth = WIDTH;
    def.format.video.nFrameHeight = HEIGHT;
    def.format.video.xFramerate = 30u << 16;
    OMX_SetParameter(comp, OMX_IndexParamPortDefinition, &def);
    OMX_GetParameter(comp, OMX_IndexParamPortDefinition, &def);
    uint32_t out_count = def.nBufferCountActual;
    uint32_t out_size = def.nBufferSize;
    printf("OMX_OUTPUT count=%u size=%u coding=%d\n", out_count, out_size, def.format.video.eCompressionFormat);

    OMX_VIDEO_PARAM_BITRATETYPE bitrate;
    memset(&bitrate, 0, sizeof(bitrate));
    bitrate.nSize = sizeof(bitrate);
    bitrate.nVersion.nVersion = 0x00000101u;
    bitrate.nPortIndex = 1;
    bitrate.eControlRate = OMX_Video_ControlRateConstant;
    bitrate.nTargetBitrate = 1000000u;
    err = OMX_SetParameter(comp, OMX_IndexParamVideoBitrate, &bitrate);
    printf("OMX_BITRATE rc=0x%x\n", err);

    if (hevc) {
        struct CodecVideoParamHevc params;
        memset(&params, 0, sizeof(params));
        params.size = sizeof(params);
        params.version.nVersion = 0x00000101u;
        params.portIndex = 1;
        OMX_GetParameter(comp, (OMX_INDEXTYPE)OMX_IndexParamVideoHevc, &params);
        params.profile = CODEC_HEVC_PROFILE_MAIN;
        params.level = CODEC_HEVC_HIGH_TIER_LEVEL51;
        params.keyFrameInterval = 10;
        err = OMX_SetParameter(comp, (OMX_INDEXTYPE)OMX_IndexParamVideoHevc, &params);
    } else {
        OMX_VIDEO_PARAM_AVCTYPE params;
        memset(&params, 0, sizeof(params));
        params.nSize = sizeof(params);
        params.nVersion.nVersion = 0x00000101u;
        params.nPortIndex = 1;
        OMX_GetParameter(comp, OMX_IndexParamVideoAvc, &params);
        params.eProfile = OMX_VIDEO_AVCProfileHigh;
        params.eLevel = OMX_VIDEO_AVCLevel51;
        params.nPFrames = 9;
        params.nBFrames = 0;
        err = OMX_SetParameter(comp, OMX_IndexParamVideoAvc, &params);
    }
    printf("OMX_PROTOCOL rc=0x%x\n", err);

    OMX_SendCommand(comp, OMX_CommandStateSet, OMX_StateIdle, NULL);
    OMX_BUFFERHEADERTYPE *in_headers[32] = {0};
    OMX_BUFFERHEADERTYPE *out_headers[32] = {0};
    if (in_count > 32 || out_count > 32) return 5;
    for (uint32_t i = 0; i < in_count; i++) OMX_AllocateBuffer(comp, &in_headers[i], 0, NULL, in_size);
    for (uint32_t i = 0; i < out_count; i++) OMX_AllocateBuffer(comp, &out_headers[i], 1, NULL, out_size);
    for (int i = 0; i < 200 && !g_idle_done; i++) usleep(10000);
    printf("OMX_STATE_IDLE done=%d error=%d\n", g_idle_done, g_error);
    if (!g_idle_done) return 6;

    OMX_SendCommand(comp, OMX_CommandStateSet, OMX_StateExecuting, NULL);
    for (int i = 0; i < 200 && !g_exec_done && !g_error; i++) usleep(10000);
    printf("OMX_STATE_EXEC done=%d error=%d\n", g_exec_done, g_error);
    if (!g_exec_done) return 7;
    for (uint32_t i = 0; i < out_count; i++) OMX_FillThisBuffer(comp, out_headers[i]);

    for (uint32_t frame = 0; frame < FRAME_COUNT && !g_error; frame++) {
        fill_nv12(in_headers[0]->pBuffer, in_headers[0]->nAllocLen, frame);
        in_headers[0]->nOffset = 0;
        in_headers[0]->nFilledLen = FRAME_BYTES;
        in_headers[0]->nTimeStamp = (OMX_TICKS)frame * 33333LL;
        in_headers[0]->nFlags = frame == FRAME_COUNT - 1 ? OMX_BUFFERFLAG_EOS : 0;
        OMX_EmptyThisBuffer(comp, in_headers[0]);
        for (int i = 0; i < 500 && g_in_done <= (int)frame && !g_error; i++) usleep(10000);
    }
    for (int i = 0; i < 1000 && (!g_eos || g_in_done < FRAME_COUNT) && !g_error; i++) usleep(10000);
    printf("OMX_ENCODE_RESULT codec=%s in_done=%d out_frames=%d eos=%d error=%d bytes=%zu nonzero=%zu sync_flags=%d\n",
           hevc ? "hevc" : "avc", g_in_done, g_out_frames, g_eos, g_error,
           g_stream_size, g_stream_nonzero, g_sync_flags);

    OMX_SendCommand(comp, OMX_CommandStateSet, OMX_StateIdle, NULL);
    usleep(50000);
    OMX_SendCommand(comp, OMX_CommandStateSet, OMX_StateLoaded, NULL);
    for (uint32_t i = 0; i < in_count; i++) OMX_FreeBuffer(comp, 0, in_headers[i]);
    for (uint32_t i = 0; i < out_count; i++) OMX_FreeBuffer(comp, 1, out_headers[i]);
    for (int i = 0; i < 200 && !g_loaded_done; i++) usleep(10000);
    fn_free(comp);
    fn_deinit();
    if (g_output) fclose(g_output);
    dlclose(lib);

    int nals_ok = validate_stream(hevc);
    printf("VENC_VALIDATE nals=%d loaded=%d\n", nals_ok, g_loaded_done);
    if (g_error || g_in_done != FRAME_COUNT || g_out_frames < 1 || !g_eos ||
        g_stream_size < 1000 || g_stream_nonzero < 500 || !nals_ok) return 8;
    printf("VENC_VERIFY_PASS\n");
    free(g_stream);
    return 0;
}
