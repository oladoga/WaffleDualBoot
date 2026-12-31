"""Unit tests for HarmonyBoot v43 (Persistent HarmonyOS 7.0.0.111 Dual-OS) shims & invariants."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
AUDIO7_SRC = ROOT / 'tools/sm8650_port/hmos7/audio_primary_vdi_7.c'
GNSS_BRIDGE_SRC = ROOT / 'tools/sm8650_port/hmos7/hoa_gnss_bridge.c'
BT_BRIDGE_SRC = ROOT / 'tools/sm8650_port/hmos7/hoa_bt_bridge.c'
CAMERA_BRIDGE_SRC = ROOT / 'tools/sm8650_port/hmos7/hoa_camera_bridge.c'
HMOS7_DIR = ROOT / 'tools/sm8650_port/hmos7'
HDF_V43_HCS = HMOS7_DIR / 'hdf_default_v43.hcs'
V43_CIL = ROOT / 'tools/sm8650_port/dualboot/v43_hmos7_sm8650.cil'


class TestHarmonyBootV43(unittest.TestCase):
    def test_audio_primary_vdi_7_abi_shift_and_forwarding_host(self):
        with tempfile.TemporaryDirectory() as td:
            harness = Path(td) / 'test_audio7.c'
            bin_path = Path(td) / 'test_audio7'
            harness.write_text(f'''
#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>

#define AUDIO_VDI_HOST_TEST 1
#include "{AUDIO7_SRC}"

static float g_vol = -1.0f;
static uint32_t g_bufsz = 0;
static int g_started = 0;
static int g_destroyed_render = 0;
static int g_destroyed_capture = 0;
static int g_unloaded_adapter = 0;
static int g_cap_started = 0;

static int32_t m_set_vol(struct IAudioRenderVdi6 *s, float v) {{ (void)s; g_vol = v; return HDF_SUCCESS; }}
static int32_t m_get_vol(struct IAudioRenderVdi6 *s, float *v) {{ (void)s; *v = g_vol; return HDF_SUCCESS; }}
static int32_t m_start(struct IAudioRenderVdi6 *s) {{ (void)s; g_started++; return HDF_SUCCESS; }}
static int32_t m_pause_resume(struct IAudioRenderVdi6 *s, bool *p, bool *r) {{ (void)s; *p = true; *r = true; return HDF_SUCCESS; }}
static int32_t m_set_bufsz(struct IAudioRenderVdi6 *s, uint32_t sz) {{ (void)s; g_bufsz = sz; return HDF_SUCCESS; }}
static int32_t m_cap_start(struct IAudioCaptureVdi6 *s) {{ (void)s; g_cap_started++; return HDF_SUCCESS; }}

static struct IAudioRenderVdi6 g_r6;
static struct IAudioCaptureVdi6 g_c6;
static struct IAudioAdapterVdi6 g_a6;
static struct IAudioManagerVdi6 g_m6;

static int32_t m_create_render(struct IAudioAdapterVdi6 *s, const struct AudioDeviceDescriptorVdi *d,
                               const struct AudioSampleAttributesVdi *a, struct IAudioRenderVdi6 **out) {{
    (void)s; (void)d; (void)a;
    *out = &g_r6;
    return HDF_SUCCESS;
}}
static int32_t m_destroy_render(struct IAudioAdapterVdi6 *s, struct IAudioRenderVdi6 *r) {{
    (void)s;
    assert(r == &g_r6);
    g_destroyed_render++;
    return HDF_SUCCESS;
}}
static int32_t m_create_capture(struct IAudioAdapterVdi6 *s, const struct AudioDeviceDescriptorVdi *d,
                                const struct AudioSampleAttributesVdi *a, struct IAudioCaptureVdi6 **out) {{
    (void)s; (void)d; (void)a;
    *out = &g_c6;
    return HDF_SUCCESS;
}}
static int32_t m_destroy_capture(struct IAudioAdapterVdi6 *s, struct IAudioCaptureVdi6 *c) {{
    (void)s;
    assert(c == &g_c6);
    g_destroyed_capture++;
    return HDF_SUCCESS;
}}
static int32_t m_load_adapter(struct IAudioManagerVdi6 *s, const struct AudioAdapterDescriptorVdi *d,
                              struct IAudioAdapterVdi6 **out) {{
    (void)s; (void)d;
    *out = &g_a6;
    return HDF_SUCCESS;
}}
static int32_t m_unload_adapter(struct IAudioManagerVdi6 *s, struct IAudioAdapterVdi6 *a) {{
    (void)s;
    assert(a == &g_a6);
    g_unloaded_adapter++;
    return HDF_SUCCESS;
}}

int main(void) {{
    g_r6.SetVolume = m_set_vol;
    g_r6.GetVolume = m_get_vol;
    g_r6.Start = m_start;
    g_r6.IsSupportsPauseAndResume = m_pause_resume;
    g_r6.SetBufferSize = m_set_bufsz;
    g_c6.Start = m_cap_start;
    g_a6.CreateRender = m_create_render;
    g_a6.DestroyRender = m_destroy_render;
    g_a6.CreateCapture = m_create_capture;
    g_a6.DestroyCapture = m_destroy_capture;
    g_m6.LoadAdapter = m_load_adapter;
    g_m6.UnloadAdapter = m_unload_adapter;

    struct IAudioManagerVdi7 *m7 = audio7_wrap_manager_for_test(&g_m6);
    struct IAudioAdapterVdi7 *a7 = NULL;
    assert(m7->LoadAdapter(m7, NULL, &a7) == HDF_SUCCESS && a7 != NULL);

    /* HMOS 7 adapter extra slots must safely return NOT_SUPPORT / SUCCESS */
    uint32_t sid = 0;
    assert(a7->CreateCognitionStream(a7, NULL, &sid) == HDF_ERR_NOT_SUPPORT);
    assert(a7->SetPhoneCallScene(a7, 1) == HDF_SUCCESS);

    /* HMOS 7 render SetVolumeWithRamp (0x078) & +8 shifted slots (0x080..0x140) */
    struct IAudioRenderVdi7 *r7 = NULL;
    assert(a7->CreateRender(a7, NULL, NULL, &r7) == HDF_SUCCESS && r7 != NULL);
    assert(r7->SetVolumeWithRamp(r7, 0.75f, 50) == HDF_SUCCESS);
    float v = 0.0f;
    assert(r7->GetVolume(r7, &v) == HDF_SUCCESS && fabsf(v - 0.75f) < 1e-6f);
    assert(r7->Start(r7) == HDF_SUCCESS && g_started == 1);
    bool sp = false, sr = false;
    assert(r7->IsSupportsPauseAndResume(r7, &sp, &sr) == HDF_SUCCESS && sp && sr);
    assert(r7->SetBufferSize(r7, 76800) == HDF_SUCCESS && g_bufsz == 76800);
    assert(a7->DestroyRender(a7, r7) == HDF_SUCCESS && g_destroyed_render == 1);

    /* HMOS 7 capture + RegCallback slot 0x100 */
    struct IAudioCaptureVdi7 *c7 = NULL;
    assert(a7->CreateCapture(a7, NULL, NULL, &c7) == HDF_SUCCESS && c7 != NULL);
    assert(c7->Start(c7) == HDF_SUCCESS && g_cap_started == 1);
    assert(c7->RegCallback(c7, NULL, NULL) == HDF_SUCCESS);
    assert(a7->DestroyCapture(a7, c7) == HDF_SUCCESS && g_destroyed_capture == 1);

    assert(m7->UnloadAdapter(m7, a7) == HDF_SUCCESS && g_unloaded_adapter == 1);
    puts("AUDIO7_VDI_HOST_TEST_OK");
    return 0;
}}
''')
            subprocess.run([
                'cc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
                str(harness), '-o', str(bin_path),
            ], check=True)
            r = subprocess.run([str(bin_path)], capture_output=True, text=True, check=True)
            self.assertIn('AUDIO7_VDI_HOST_TEST_OK', r.stdout)

    def test_hoa_gnss_bridge_protocol_and_mock_lifecycle_host(self):
        with tempfile.TemporaryDirectory() as td:
            sock_path = str(Path(td) / 'gnss.sock')
            harness = Path(td) / 'test_gnss_bridge.c'
            bin_path = Path(td) / 'test_gnss_bridge'
            harness.write_text(f'''
#include <assert.h>
#include <math.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#define HOA_GNSS_BRIDGE_HOST_TEST 1
#include "{GNSS_BRIDGE_SRC}"

static int g_enable_calls = 0;
static int g_disable_calls = 0;
static int g_start_calls = 0;
static int g_stop_calls = 0;
static uint32_t g_last_mode = 99;
static uint32_t g_last_interval = 0;
static int64_t g_inj_time = 0;
static double g_inj_lat = 0.0;
static uint32_t g_inj_best = 99;
static uint32_t g_del_flags = 0;

int backend_init(void) {{
    g_st.ignss_ready = true;
    return 0;
}}
int ensure_ignss_locked(void) {{
    g_st.ignss_ready = true;
    return 0;
}}
int backend_enable(void) {{
    g_enable_calls++;
    /* Simulate Qualcomm IGnss::setCallback synchronously firing IGnssCallback
     * before returning; must NOT deadlock with g_st.mu! */
    struct HoaGnssStatusMsg st = {{ .status = 3 }};
    bridge_push_event(HOA_GNSS_EVT_STATUS, &st, sizeof(st));
    pthread_mutex_lock(&g_st.mu);
    g_st.callback_set = true;
    g_st.android_caps = (1u << 1) | (1u << 2) | (1u << 6);
    g_st.ohos_caps = hoa_gnss_android_caps_to_ohos(g_st.android_caps);
    g_st.cb_count++;
    pthread_mutex_unlock(&g_st.mu);
    return 0;
}}
int backend_disable(void) {{
    g_disable_calls++;
    g_st.started = false;
    g_st.callback_set = false;
    return 0;
}}
int backend_start(void) {{
    g_start_calls++;
    g_st.started = true;
    g_st.last_status = 1;
    return 0;
}}
int backend_stop(void) {{
    g_stop_calls++;
    g_st.started = false;
    g_st.last_status = 2;
    return 0;
}}
int backend_set_mode(const struct HoaGnssModeCmd *cmd) {{
    g_last_mode = cmd->mode;
    g_last_interval = cmd->min_interval_ms;
    return 0;
}}
int backend_inject_time(const struct HoaGnssInjectTimeCmd *cmd) {{
    g_inj_time = cmd->time_ms;
    return 0;
}}
int backend_inject_location(const struct HoaGnssLocationMsg *loc) {{
    g_inj_lat = loc->latitude;
    g_inj_best = loc->is_best_location;
    return 0;
}}
int backend_delete_aiding(uint32_t flags) {{
    g_del_flags = flags;
    return 0;
}}

static void *server_thread(void *arg) {{
    const char *sp = (const char *)arg;
    serve_loop(sp, true);
    return NULL;
}}

int main(void) {{
    /* 1. Pure flag & sockaddr translation checks */
    assert(hoa_gnss_android_caps_to_ohos((1u << 1) | (1u << 2) | (1u << 5) | (1u << 6) | (1u << 7)) == 0x1Fu);
    uint32_t of = hoa_gnss_android_loc_flags_to_ohos(0x00FFu, 0x0003u);
    assert(of == 0x0FFFu);
    assert(hoa_gnss_ohos_loc_flags_to_android(of) == 0x00FFu);
    assert(hoa_gnss_ohos_loc_flags_to_android(1u << 0) == 0u); /* requires both lat & lon */

    struct sockaddr_un au;
    socklen_t alen = 0;
    assert(hoa_gnss_fill_sockaddr("@hoa_gnss_bridge", &au, &alen) == 0);
    assert(au.sun_path[0] == '\\0' && memcmp(au.sun_path + 1, "hoa_gnss_bridge", 15) == 0);
    assert(alen == (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + 15));

    /* 2. Full Unix socket round-trip + async event push + disconnect auto-stop */
    assert(backend_init() == 0);
    const char *sp = "{sock_path}";
    pthread_t tid;
    assert(pthread_create(&tid, NULL, server_thread, (void *)sp) == 0);

    int cfd = -1;
    struct sockaddr_un ca;
    socklen_t clen = 0;
    assert(hoa_gnss_fill_sockaddr(sp, &ca, &clen) == 0);
    for (int i = 0; i < 50; ++i) {{
        cfd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (connect(cfd, (struct sockaddr *)&ca, clen) == 0) break;
        close(cfd);
        cfd = -1;
        usleep(10000);
    }}
    assert(cfd >= 0);

    struct HoaGnssHdr hdr;
    uint8_t buf[HOA_GNSS_MAX_PAYLOAD];

    /* PING -> PONG */
    assert(hoa_gnss_send_msg(cfd, HOA_GNSS_CMD_PING, 1, NULL, 0) == 0);
    assert(hoa_gnss_recv_msg(cfd, &hdr, buf, sizeof(buf)) == 0);
    assert(hdr.type == HOA_GNSS_EVT_PONG && hdr.len == sizeof(struct HoaGnssPongMsg));
    struct HoaGnssPongMsg pong;
    memcpy(&pong, buf, sizeof(pong));
    assert(pong.ignss_ready == 1 && pong.callback_set == 0 && pong.started == 0);

    /* ENABLE -> synchronous STATUS callback + ACK + CAPABILITIES */
    assert(hoa_gnss_send_msg(cfd, HOA_GNSS_CMD_ENABLE, 2, NULL, 0) == 0);
    assert(hoa_gnss_recv_msg(cfd, &hdr, buf, sizeof(buf)) == 0);
    assert(hdr.type == HOA_GNSS_EVT_STATUS && hdr.len == sizeof(struct HoaGnssStatusMsg));
    assert(hoa_gnss_recv_msg(cfd, &hdr, buf, sizeof(buf)) == 0);
    assert(hdr.type == HOA_GNSS_EVT_ACK);
    struct HoaGnssAckMsg ack;
    memcpy(&ack, buf, sizeof(ack));
    assert(ack.cmd_type == HOA_GNSS_CMD_ENABLE && ack.rc == 0);
    assert(hoa_gnss_recv_msg(cfd, &hdr, buf, sizeof(buf)) == 0);
    assert(hdr.type == HOA_GNSS_EVT_CAPABILITIES && hdr.len == sizeof(struct HoaGnssCapsMsg));
    struct HoaGnssCapsMsg cm;
    memcpy(&cm, buf, sizeof(cm));
    assert(cm.ohos_caps == ((1u << 0) | (1u << 1) | (1u << 3)));

    /* SET_MODE */
    struct HoaGnssModeCmd mcmd = {{ .mode = 1, .recurrence = 0, .min_interval_ms = 2000 }};
    assert(hoa_gnss_send_msg(cfd, HOA_GNSS_CMD_SET_MODE, 3, &mcmd, sizeof(mcmd)) == 0);
    assert(hoa_gnss_recv_msg(cfd, &hdr, buf, sizeof(buf)) == 0 && hdr.type == HOA_GNSS_EVT_ACK);
    assert(g_last_mode == 1 && g_last_interval == 2000);

    /* START */
    assert(hoa_gnss_send_msg(cfd, HOA_GNSS_CMD_START, 4, NULL, 0) == 0);
    assert(hoa_gnss_recv_msg(cfd, &hdr, buf, sizeof(buf)) == 0 && hdr.type == HOA_GNSS_EVT_ACK);
    assert(g_start_calls == 1 && g_st.started);

    /* Push synthetic LOCATION + NMEA + SV_STATUS events from callback context */
    struct HoaGnssLocationMsg loc = {{ 0 }};
    loc.ohos_validity = 0x0FFFu;
    loc.latitude = 1.2345;
    loc.longitude = 2.3456;
    loc.horizontal_accuracy = 4.5f;
    loc.time_for_fix_ms = 1700000000000LL;
    bridge_push_event(HOA_GNSS_EVT_LOCATION, &loc, sizeof(loc));
    assert(hoa_gnss_recv_msg(cfd, &hdr, buf, sizeof(buf)) == 0 && hdr.type == HOA_GNSS_EVT_LOCATION);
    struct HoaGnssLocationMsg loc_out;
    memcpy(&loc_out, buf, sizeof(loc_out));
    assert(fabs(loc_out.latitude - 1.2345) < 1e-6 && fabs(loc_out.longitude - 2.3456) < 1e-6);

    struct HoaGnssNmeaMsg nmea = {{ .timestamp_ms = 1700000001000LL, .length = 12, .sentence = "$GPGGA,TEST*" }};
    bridge_push_event(HOA_GNSS_EVT_NMEA, &nmea, sizeof(nmea));
    assert(hoa_gnss_recv_msg(cfd, &hdr, buf, sizeof(buf)) == 0 && hdr.type == HOA_GNSS_EVT_NMEA);

    /* INJECT_TIME + INJECT_LOCATION + DELETE_AIDING */
    struct HoaGnssInjectTimeCmd tcmd = {{ .time_ms = 1700000005000LL, .time_ref_ms = 12345, .uncertainty_ms = 50 }};
    assert(hoa_gnss_send_msg(cfd, HOA_GNSS_CMD_INJECT_TIME, 5, &tcmd, sizeof(tcmd)) == 0);
    assert(hoa_gnss_recv_msg(cfd, &hdr, buf, sizeof(buf)) == 0 && hdr.type == HOA_GNSS_EVT_ACK);
    assert(g_inj_time == 1700000005000LL);

    loc.is_best_location = 1;
    assert(hoa_gnss_send_msg(cfd, HOA_GNSS_CMD_INJECT_LOCATION, 6, &loc, sizeof(loc)) == 0);
    assert(hoa_gnss_recv_msg(cfd, &hdr, buf, sizeof(buf)) == 0 && hdr.type == HOA_GNSS_EVT_ACK);
    assert(fabs(g_inj_lat - 1.2345) < 1e-6 && g_inj_best == 1);

    struct HoaGnssDeleteAidingCmd dcmd = {{ .flags = 0xFFFFu }};
    assert(hoa_gnss_send_msg(cfd, HOA_GNSS_CMD_DELETE_AIDING, 7, &dcmd, sizeof(dcmd)) == 0);
    assert(hoa_gnss_recv_msg(cfd, &hdr, buf, sizeof(buf)) == 0 && hdr.type == HOA_GNSS_EVT_ACK);
    assert(g_del_flags == 0xFFFFu);

    /* Client disconnect while started MUST auto-stop GNSS cleanly */
    close(cfd);
    assert(pthread_join(tid, NULL) == 0);
    assert(g_stop_calls == 1 && !g_st.started);

    puts("HOA_GNSS_BRIDGE_HOST_TEST_OK");
    return 0;
}}
''')
            subprocess.run([
                'cc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
                '-I', str(HMOS7_DIR),
                str(harness), '-lpthread', '-o', str(bin_path),
            ], check=True)
            r = subprocess.run([str(bin_path)], capture_output=True, text=True, check=True)
            self.assertIn('HOA_GNSS_BRIDGE_HOST_TEST_OK', r.stdout)
        # Verify UTC auto-time-injection and redacted OHOS HDI V2.0 probe exist cleanly
        bsrc = GNSS_BRIDGE_SRC.read_text()
        self.assertIn('auto_inject_system_time_locked', bsrc)
        self.assertIn('IGnss.autoInjectTime', bsrc)
        probe_src = (HMOS7_DIR / 'ohos_gnss_hdi_probe.cpp').read_text()
        self.assertIn('IGnssInterface::Get("gnss_interface_service", false)', probe_src)
        self.assertIn('OHOS_GNSS_HDI_PROBE', probe_src)
        self.assertNotIn('location.latitude', probe_src)
        self.assertNotIn('location.longitude', probe_src)

    def test_hoa_bt_bridge_h4_framing_and_lifecycle_host(self):
        with tempfile.TemporaryDirectory() as td:
            bin_path = Path(td) / 'test_bt_bridge'
            subprocess.run([
                'cc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
                '-DHOA_BT_BRIDGE_HOST_TEST', '-pthread',
                '-I', str(HMOS7_DIR),
                str(BT_BRIDGE_SRC), '-o', str(bin_path),
            ], check=True)
            r = subprocess.run([str(bin_path)], capture_output=True, text=True, check=True)
            self.assertIn('HOA_BT_BRIDGE_HOST_TEST_PASS close_calls=2', r.stdout)
            self.assertIn('bd_valid=1 bd_tail=55:66', r.stdout)
            self.assertNotIn('11:22:33:44:55:66', r.stdout)
        # Verify OHOS HCI V1.0 probe redacts BD_ADDR & checks authentic service
        probe_src = (HMOS7_DIR / 'ohos_bt_hdi_probe.cpp').read_text()
        self.assertIn('IHciInterface::Get("hci_interface_service", false)', probe_src)
        self.assertIn('OHOS_BT_HDI_PROBE', probe_src)
        self.assertIn('bd_tail=%02X:%02X', probe_src)

    def test_hoa_camera_bridge_metadata_yuv_and_scm_rights_host(self):
        with tempfile.TemporaryDirectory() as td:
            bin_path = Path(td) / 'test_cam_bridge'
            subprocess.run([
                'cc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
                '-DHOA_CAMERA_BRIDGE_HOST_TEST',
                '-I', str(HMOS7_DIR),
                str(CAMERA_BRIDGE_SRC), '-lpthread', '-lm', '-o', str(bin_path),
            ], check=True)
            r = subprocess.run([str(bin_path)], capture_output=True, text=True, check=True)
            self.assertIn('HOA_CAMERA_BRIDGE_HOST_TEST_PASS (4/4)', r.stdout)
        # Verify OHOS camera probe binds authentic camera_service and never writes raw frames
        probe_src = (HMOS7_DIR / 'ohos_camera_hdi_probe.cpp').read_text()
        self.assertIn('ICameraHost::Get("camera_service", false)', probe_src)
        self.assertIn('OHOS_CAMERA_PROBE_PASS', probe_src)
        self.assertNotIn('fopen(', probe_src)

    def test_hdf_default_v43_hcs_has_location_host(self):
        hcs = HDF_V43_HCS.read_text()
        self.assertIn('hostName = "location_host";', hcs)
        self.assertIn('moduleName = "liblocation_gnss_hdi_driver.z.so";', hcs)
        self.assertIn('serviceName = "gnss_interface_service";', hcs)
        self.assertIn('gid = ["location_host", "uhdf_driver", "gps"];', hcs)
        self.assertIn('hostName = "blue_host";', hcs)
        self.assertIn('moduleName = "libbluetooth_hci_hdi_driver.z.so";', hcs)
        self.assertIn('serviceName = "hci_interface_service";', hcs)
        self.assertIn('gid = ["blue_host", "uhdf_driver", "radio"];', hcs)
        self.assertIn('hostName = "camera_host";', hcs)
        self.assertIn('moduleName = "libcamera_host_service_1.0.z.so";', hcs)
        self.assertIn('serviceName = "camera_service";', hcs)
        self.assertIn('gid = ["camera_host", "uhdf_driver", "dev_camera", "dev_dma_heap", "graphics"];', hcs)

    def test_v43_cil_enforcing_invariants(self):
        cil = V43_CIL.read_text()
        self.assertIn('(allow dlp_hide_service_sa data_file (dir (search)))', cil)
        self.assertIn('(allow secure_access_fence data_file (dir (search getattr)))', cil)
        self.assertIn('(allow secure_access_fence data_service_file (dir (search getattr)))', cil)
        self.assertIn('(allow locationhub sa_powermgr_powermgr_service (samgr_class (get)))', cil)
        self.assertIn('(allow locationhub chip_prod_file (file (read getattr open)))', cil)
        self.assertIn('(allow vibrator_host dev_input_file (dir (read open search getattr)))', cil)
        self.assertIn('(allow vibrator_host dev_input_file (chr_file (ioctl read write open getattr)))', cil)
        self.assertIn('(allow audio_host data_file (dir (search getattr)))', cil)
        self.assertIn('(allow audio_host system_usr_file (dir (search getattr)))', cil)
        self.assertIn('(allowx audio_host_40 dev_snd_file_40 (ioctl chr_file ((range 0x4100 0x41ff) (range 0x4300 0x43ff) (range 0x5500 0x55ff))))', cil)
        self.assertIn('(allowx audio_host_40 dev_file (ioctl chr_file ((range 0x4100 0x41ff) (range 0x5200 0x52ff) (range 0x5500 0x55ff) (range 0x6100 0x61ff))))', cil)
        self.assertIn('(allow location_host_40 hoa_halium_all (unix_stream_socket (connectto read write getattr getopt setopt shutdown)))', cil)
        self.assertIn('(allow hoa_halium_all location_host_40 (unix_stream_socket (read write getattr getopt setopt shutdown)))', cil)
        self.assertIn('(allow location_host_40 vendor_lib_file_40 (file (read getattr map execute open)))', cil)
        self.assertIn('(allow blue_host_40 self (unix_stream_socket (ioctl read write create getattr setattr connect getopt setopt shutdown)))', cil)
        self.assertIn('(allow blue_host_40 bluetooth_service_40 (binder (call transfer)))', cil)
        self.assertIn('(allow blue_host_40 vendor_lib_file_40 (file (read getattr map execute open)))', cil)
        self.assertIn('camera_host_40 camera_service_40', cil)
        self.assertIn('(allow camera_host_40 hoa_halium_all (unix_stream_socket (connectto read write getattr getopt setopt shutdown)))', cil)
        self.assertIn('(allow camera_host_40 hoa_halium_all (fd (use)))', cil)
        self.assertIn('(allow camera_host_40 camera_service_40 (binder (call transfer)))', cil)
        self.assertNotIn('isolated_render_40', cil)
        self.assertNotIn('setenforce', cil)
        self.assertNotIn('load_policy', cil)

    def test_v43_init_script_persistent_hmos7_invariants(self):
        sys.path.insert(0, str(ROOT / 'tools/sm8650_port/harmonyboot'))
        import build_v43 as b43
        for mode in ('prod', 'diag'):
            init_sh = b43.v43_hmos_init_script(mode).decode()
            self.assertIn('[ "$$" = 1 ] && [ "$HOA_V42" = persistent ] || exit 1', init_sh)
            # v43r28: configured deterministic SN (synthetic default `HOASM8650V430001`,
            # locally overridable via `HOA_HMOS_SN`) is passed directly on the real kernel
            # cmdline (`HMOS_HW_ARGS`, survives HMOS 7 init's MountBasicFs procfs remount)
            # and kept as the init fallback; never reads mainboard serial or spawns a
            # racy post-move re-binder / diag log file.
            self.assertEqual(b43.DEFAULT_HMOS_SYNTHETIC_SN, 'HOASM8650V430001')
            self.assertIn(f'oh_sn="{b43.HMOS_FIXED_SN}"', init_sh)
            self.assertNotIn('WAFFLEHMOS601', init_sh)
            self.assertNotIn('oh_sn="$(sed', init_sh)
            self.assertNotIn('rebind_diag.txt', init_sh)
            self.assertNotIn('/system/bin/param set ohos.boot.sn', init_sh)
            self.assertNotIn('/bin/ram_data', init_sh)
            self.assertIn('PARTNAME=hmos_data', init_sh)
            self.assertIn('mount --move /mnt/hmos_data /root/data', init_sh)
            self.assertIn('/bin/hmos7_loop --protect', init_sh)
            self.assertIn('/bin/hmos7_loop --rbind /root/tmp/.hoa_xattr/vnd_ind /root/vendor/lib64/passthrough/indirect', init_sh)
            self.assertIn('/hoa_hal/libaudio_primary_impl_7.z.so', init_sh)
            self.assertIn('/hoa_hal/libaudio_primary_impl.z.so /root/chip_prod/lib64/libaudio_primary_impl.z.so', init_sh)
            self.assertNotIn('v43_aud_cp', init_sh)
            self.assertIn('/hoa_hal/libhuks_ca_hdi_7.z.so', init_sh)
            self.assertIn('/hoa_hal/libuser_auth_interface_service_4.1.z.so', init_sh)
            self.assertIn('/hoa_hal/liblocation_gnss_hdi_driver.z.so', init_sh)
            self.assertIn('/hoa_hal/libgnss_interface_service_2.0.z.so', init_sh)
            self.assertIn('/hoa_hal/hoa_gnss_bridge', init_sh)
            self.assertIn('--sock @hoa_gnss_bridge', init_sh)
            self.assertIn('/hoa_hal/libbluetooth_hci_hdi_driver.z.so', init_sh)
            self.assertIn('/hoa_hal/libhci_interface_service_1.0.z.so', init_sh)
            self.assertIn('/hoa_hal/hoa_bt_bridge', init_sh)
            self.assertIn('/data/nativetest64/vendor/hoa_bt_bridge', init_sh)
            self.assertIn('--sock @hoa_bt_bridge', init_sh)
            self.assertIn('/hoa_hal/libcamera_host_service_1.0.z.so', init_sh)
            self.assertIn('/hoa_hal/hoa_camera_bridge', init_sh)
            self.assertIn('/data/nativetest64/vendor/hoa_camera_bridge', init_sh)
            self.assertIn('--sock @hoa_camera_bridge', init_sh)
            self.assertIn('CameraDaemon.cfg', init_sh)
            # v43r4: dynamic RO Oplus radio props + controlled MPSS bringup invariants
            self.assertIn('my_product,my_region,my_manifest', init_sh)
            self.assertIn('ro.vendor.oplus.radio.sar_regionmark', init_sh)
            self.assertIn('oplus_network_rf_cable_monitor.ko', init_sh)
            self.assertIn('hoa.disable_mpss=1', init_sh)
            self.assertIn('echo enabled > "${mss_rproc}/recovery"', init_sh)
            self.assertNotIn('echo disabled > "${mss_rproc}/recovery"', init_sh)
            self.assertNotIn('disabled > /sys/class/remoteproc', init_sh)
            # Zero hardcoded device region or NV ID in init script
            self.assertNotIn('EUEX', init_sh)
            self.assertNotIn('10100111', init_sh)
            rec_pos = init_sh.index('echo enabled > "${mss_rproc}/recovery"')
            start_pos = init_sh.index('echo start > "${mss_rproc}/state"')
            self.assertLess(rec_pos, start_pos)
            self.assertIn('ALN-AL00-CUST 7.0.0.111(C00)', init_sh)
            self.assertIn('persist.sys.graphic.GpuApitype=1', init_sh)
            self.assertIn('const.hds.immersive_material_level=0', init_sh)
            self.assertIn('const.hds.support_immersive=true', init_sh)
            self.assertIn('rosen.partialrender.enabled=1', init_sh)
            self.assertIn('rosen.uni.partialrender.enabled=1', init_sh)
            self.assertIn('rosen.cachedblurpartialrender.enabled=1', init_sh)
            self.assertIn('persist.sys.graphic.renderParallel=1', init_sh)
            self.assertIn('persist.sys.graphic.subtreeParallelEnable=1', init_sh)
            self.assertIn('persist.sys.graphic.HpsBlurEnable=0', init_sh)
            self.assertNotIn('persist.sys.graphic.hpsEffectEnabled=0', init_sh)
            self.assertIn('persist.rosen.screenroundcornerrcd.enabled=0', init_sh)
            self.assertIn('persist.thermal.log.enable=false', init_sh)
            self.assertIn('const.display.hdr_picture_support=true', init_sh)
            self.assertIn('const.display.support_aihdr_picture=false', init_sh)
            self.assertIn('const.display.aihdr_picture_default_enable=false', init_sh)
            self.assertIn('persist.sys.graphic.hdrimage.enabled=1', init_sh)
            self.assertIn('persist.sys.graphic.hdrvideo.enabled=1', init_sh)
            self.assertIn('persist.rosen.heterogeneous.hdr.enabled=0', init_sh)
            # Keep dynamicBrightnessEnabled (RSBrightnessBlender) & wide colorspace intact so
            # Control Center sliders, cast icon, and WeatherCard material blenders render natively.
            self.assertNotIn('persist.sys.graphic.dynamicBrightnessEnabled=0', init_sh)
            self.assertNotIn('rosen.wide.colorspace.enabled=0', init_sh)
            self.assertIn('persist.multimedia.image.dma.enabled=true', init_sh)
            self.assertIn('persist.multimedia.image.decodeDma.enabled=true', init_sh)
            self.assertIn('persist.multimedia.image.surfacebuffer.enabled=true', init_sh)
            self.assertIn('persist.gralloc.nopadding.enabled=false', init_sh)
            self.assertIn('persist.multimedia.defaultDmaNopadding.enabled=false', init_sh)
            self.assertIn('const.location.nlp_service_name=com.huawei.hmos.location', init_sh)
            self.assertIn('const.location.nlp_ability_name=LocationServiceExtensionAbility', init_sh)
            self.assertIn('const.location.geocode_service_name=com.huawei.hmos.location', init_sh)
            self.assertIn('const.location.geocode_ability_name=GeocodeServiceExtensionAbility', init_sh)
            self.assertIn('/hoa_grs_route_config.json', init_sh)
            self.assertIn('v43_msdp_no_2903_bound=ok', init_sh)
            self.assertNotIn('gnsschiptype=hi1106', init_sh)
            self.assertIn('rosen.ui.first.enabled=0', init_sh)
            self.assertIn('"/system/bin/hdf_devmgr"', init_sh)
            self.assertIn('/hoa_v43_hmos7_sm8650.cil', init_sh)
            self.assertIn('v43 userdata_quota_link target=', init_sh)
            self.assertIn('msm-eva.ko', init_sh)
            self.assertIn('/sys/devices/virtual/cvp/cvp/boot', init_sh)
            self.assertIn('hoa_camera_bridge --sock @hoa_camera_bridge', init_sh)
            self.assertNotIn('enforcing=0', init_sh)
            self.assertNotIn('selinux=0', init_sh)
            cam_host_src = (ROOT / 'tools/sm8650_port/hmos7/camera_host_v1.cpp').read_text()
            self.assertIn('HdfDeviceSetClass(deviceObject, DEVICE_CLASS_CAMERA)', cam_host_src)
            cam_bridge_src = (ROOT / 'tools/sm8650_port/hmos7/hoa_camera_bridge.c').read_text()
            self.assertNotIn('AIBinder_transact(prov, CAM_PROV_TX_SET_CALLBACK', cam_bridge_src)
            # Validate generated init.hmos6_waffle.cfg JSON
            hdr = "cat > /run/hoa_debug/init.hmos6_waffle.cfg <<'EOF_HMOS6_CFG'\n"
            a = init_sh.index(hdr) + len(hdr)
            b = init_sh.index("\nEOF_HMOS6_CFG\n", a)
            cfg = json.loads(init_sh[a:b])
            svcs = {s['name']: s for s in cfg['services']}
            self.assertEqual(svcs['hdf_devmgr']['path'], ['/system/bin/hdf_devmgr'])
            self.assertEqual(svcs['location_host']['path'], ['/vendor/bin/hdf_devhost', '-i', '15', '-n', 'location_host'])
            self.assertEqual(svcs['location_host']['uid'], 'location_host')
            self.assertEqual(svcs['location_host']['secon'], 'u:r:location_host:s0')
            self.assertEqual(svcs['camera_host']['path'], ['/vendor/bin/hdf_devhost', '-i', '16', '-n', 'camera_host'])
            self.assertEqual(svcs['camera_host']['uid'], 'camera_host')
            self.assertEqual(svcs['camera_host']['secon'], 'u:r:camera_host:s0')
            self.assertEqual(svcs['battery_extra_host']['path'], ['/vendor/bin/hdf_devhost', '-i', '17', '-n', 'battery_extra_host'])
            self.assertEqual(svcs['battery_extra_host']['uid'], 'battery_extra_host')
            self.assertEqual(svcs['battery_extra_host']['secon'], 'u:r:battery_extra_host:s0')
            self.assertEqual(svcs['usb_host']['path'], ['/vendor/bin/hdf_devhost', '-i', '18', '-n', 'usb_host'])
            self.assertEqual(svcs['usb_host']['uid'], 'usb_host')
            self.assertEqual(svcs['usb_host']['secon'], 'u:r:usb_host:s0')
            self.assertIn('/hoa_hal/libbattery_interface_service_2.0.z.so', init_sh)
            self.assertIn('/hoa_hal/libbms_hidl_interface.so', init_sh)
            self.assertIn('/hoa_hal/libusb_device_driver.z.so', init_sh)
            self.assertIn('/hoa_hal/libusb_port_driver.z.so', init_sh)
            self.assertIn('/hoa_hal/libusbfn_mtp_interface_service_1.0.z.so', init_sh)
            jobs = {j['name']: j for j in cfg['jobs']}
            pre_cmds = jobs['pre-init']['cmds']
            self.assertIn('setparam rosen.ui.first.enabled 0', pre_cmds)
            self.assertIn('setparam rosen.ui.first.dirty.enabled 0', pre_cmds)
            self.assertIn('setparam rosen.partialrender.enabled 1', pre_cmds)
            self.assertIn('setparam rosen.uni.partialrender.enabled 1', pre_cmds)
            self.assertIn('setparam rosen.cachedblurpartialrender.enabled 1', pre_cmds)
            self.assertIn('setparam persist.rosen.hardwarecomposer.enabled 0', pre_cmds)
            self.assertIn('setparam persist.rosen.doDirectComposition.enabled 0', pre_cmds)
            self.assertIn('setparam vendor.setup_mpxx_dir_mode success', pre_cmds)
            self.assertNotIn('setparam rosen.ui.first.enabled 1', pre_cmds)
            self.assertNotIn('setparam rosen.cachedblurpartialrender.enabled 0', pre_cmds)
            if mode == 'prod':
                code_only = '\n'.join(
                    ln for ln in init_sh.splitlines() if not ln.lstrip().startswith('#')
                )
                self.assertNotIn('hoa_debugd', code_only)
                self.assertNotIn('hoa_boot_events', code_only)
                self.assertIn('/hoa_hal/init.waffle.usb.cfg', code_only)
                self.assertIn('const.usb.port.user_hdc.disable=false', code_only)
                self.assertIn('const.security.developermode.state=true', code_only)
                self.assertIn(f'buildvariant=user developer_mode=1 sn={b43.HMOS_FIXED_SN}', b43.PROD_ARGS['prod_menu'])
                self.assertIn(f'buildvariant=user developer_mode=1 sn={b43.HMOS_FIXED_SN}', b43.DIAG_ARGS['diag_hmos'])
                # Hard guard: prod_menu cmdline MUST remain < 220 B so SM8650 ABL's
                # trailing `rootwait ro init=/init` is never truncated at ARM64
                # COMMAND_LINE_SIZE=2048 into `init=/i` (which trips hb_v42_select).
                self.assertLess(len(b43.PROD_ARGS['prod_menu']), 220)
                self.assertNotIn('developer_mode=1', b43.PROD_ARGS['prod_android'])
                self.assertNotIn('buildvariant=', b43.PROD_ARGS['prod_android'])
                self.assertNotIn('sn=', b43.PROD_ARGS['prod_android'])
                self.assertIn('force_usb_peripheral_role', code_only)
                self.assertNotIn('.ohos_usb_keepdbg.cfg', code_only)
                self.assertNotIn('setparam sys.usb.configfs 0', code_only)
            else:
                self.assertNotIn('/hoa_hal/init.waffle.usb.cfg', init_sh)
                self.assertIn('.ohos_usb_keepdbg.cfg', init_sh)
            self.assertIn('system_developer.cil /root/system/etc/selinux/system.cil', init_sh)

    def test_v43r8_oplus_chg_telemetry_and_bms_plugin_host(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            harness = td_p / 'test_oplus_chg.c'
            bin_p = td_p / 'test_oplus_chg'
            harness.write_text(f'''
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "oplus_chg_telemetry.h"

static void write_f(const char *root, const char *rel, const char *val) {{
    char p[512];
    snprintf(p, sizeof(p), "%s%s", root, rel);
    FILE *f = fopen(p, "w");
    assert(f != NULL);
    fputs(val, f);
    fclose(f);
}}

static void mk_tree(const char *root) {{
    const char *dirs[] = {{
        "/sys", "/sys/class", "/sys/class/power_supply",
        "/sys/class/power_supply/battery", "/sys/class/power_supply/usb",
        "/sys/class/oplus_chg", "/sys/class/oplus_chg/battery",
        "/sys/class/oplus_chg/usb", "/sys/class/oplus_chg/common",
        "/sys/class/oplus_chg/wireless"
    }};
    for (size_t i = 0; i < sizeof(dirs)/sizeof(dirs[0]); ++i) {{
        char p[512];
        snprintf(p, sizeof(p), "%s%s", root, dirs[i]);
        mkdir(p, 0755);
    }}
}}

int main(void) {{
    char root[256] = "{td_p}/sf";
    mkdir(root, 0755);
    mk_tree(root);

    /* Case 1: SuperVOOC 100W + 1000x mAh/uAh charge_now normalization */
    write_f(root, "/sys/class/power_supply/battery/capacity", "96\\n");
    write_f(root, "/sys/class/power_supply/battery/voltage_now", "4372000\\n");
    write_f(root, "/sys/class/power_supply/battery/temp", "285\\n");
    write_f(root, "/sys/class/power_supply/battery/health", "Good\\n");
    write_f(root, "/sys/class/power_supply/battery/status", "Charging\\n");
    write_f(root, "/sys/class/power_supply/battery/present", "1\\n");
    write_f(root, "/sys/class/power_supply/battery/technology", "Li-ion\\n");
    write_f(root, "/sys/class/power_supply/battery/charge_full", "5400000\\n");
    write_f(root, "/sys/class/power_supply/battery/charge_now", "5193\\n");
    write_f(root, "/sys/class/power_supply/battery/current_now", "8200\\n");
    write_f(root, "/sys/class/power_supply/battery/cycle_count", "42\\n");
    write_f(root, "/sys/class/power_supply/usb/online", "1\\n");
    write_f(root, "/sys/class/power_supply/usb/voltage_max", "11000000\\n");
    write_f(root, "/sys/class/power_supply/usb/current_max", "9100000\\n");
    write_f(root, "/sys/class/power_supply/usb/usb_type", "Unknown SDP [DCP] PD\\n");
    write_f(root, "/sys/class/oplus_chg/battery/voocchg_ing", "1\\n");
    write_f(root, "/sys/class/oplus_chg/battery/fast_charge", "1\\n");
    write_f(root, "/sys/class/oplus_chg/common/ui_power", "100\\n");
    write_f(root, "/sys/class/oplus_chg/wireless/wireless_mode", "0\\n");

    HoaBatteryTelemetry t;
    hoa_read_oplus_telemetry(root, &t);
    assert(t.capacity == 96);
    assert(t.totalEnergyUah == 5400000);
    assert(t.remainEnergyUah == 5193000);
    assert(t.pluggedType == HOA_PLUGGED_AC);
    assert(t.chargeType == HOA_CTYPE_WIRED_SUPER_QUICK);
    assert(t.iconType == 4);
    assert(t.displayPowerW == 100);
    assert(t.turboActive == 1);
    assert(t.pluggedMaxCurrentUa >= 9000000);
    assert(t.curAvgMa == 8200);
    assert(t.cycleCount == 42);

    /* Case 2: USB PD 27W quick charge */
    write_f(root, "/sys/class/oplus_chg/battery/voocchg_ing", "0\\n");
    write_f(root, "/sys/class/oplus_chg/battery/fast_charge", "0\\n");
    write_f(root, "/sys/class/oplus_chg/common/ui_power", "20\\n");
    write_f(root, "/sys/class/power_supply/usb/voltage_max", "9000000\\n");
    write_f(root, "/sys/class/power_supply/usb/current_max", "2222000\\n");
    write_f(root, "/sys/class/power_supply/usb/usb_type", "Unknown SDP DCP [PD]\\n");
    hoa_read_oplus_telemetry(root, &t);
    assert(t.chargeType == HOA_CTYPE_WIRED_QUICK);
    assert(t.iconType == 2);
    assert(t.displayPowerW == 20);

    /* Case 3: USB SDP 5W normal charge */
    write_f(root, "/sys/class/oplus_chg/common/ui_power", "0\\n");
    write_f(root, "/sys/class/power_supply/usb/voltage_max", "5000000\\n");
    write_f(root, "/sys/class/power_supply/usb/current_max", "500000\\n");
    write_f(root, "/sys/class/power_supply/usb/usb_type", "Unknown [SDP] DCP\\n");
    hoa_read_oplus_telemetry(root, &t);
    assert(t.pluggedType == HOA_PLUGGED_USB);
    assert(t.chargeType == HOA_CTYPE_WIRED_NORMAL);
    assert(t.iconType == 1);

    /* Case 4: AirVOOC Wireless 50W */
    write_f(root, "/sys/class/power_supply/usb/online", "0\\n");
    write_f(root, "/sys/class/oplus_chg/wireless/wireless_mode", "1\\n");
    write_f(root, "/sys/class/oplus_chg/common/ui_power", "50\\n");
    hoa_read_oplus_telemetry(root, &t);
    assert(t.pluggedType == HOA_PLUGGED_WIRELESS);
    assert(t.chargeType == HOA_CTYPE_WIRELESS_SUPER_QUICK);
    assert(t.iconType == 4);
    assert(t.turboActive == 1);
    assert(t.displayPowerW == 50);

    /* Case 5: Discharging */
    write_f(root, "/sys/class/oplus_chg/wireless/wireless_mode", "0\\n");
    write_f(root, "/sys/class/oplus_chg/common/ui_power", "0\\n");
    write_f(root, "/sys/class/power_supply/battery/status", "Discharging\\n");
    hoa_read_oplus_telemetry(root, &t);
    assert(t.pluggedType == HOA_PLUGGED_NONE);
    assert(t.chargeState == HOA_CHG_STATE_DISABLE);
    assert(t.chargeType == HOA_CTYPE_NONE);
    assert(t.iconType == 0);
    assert(t.displayPowerW == 0);
    puts("OPLUS_CHG_TELEMETRY_HOST_PASS");
    return 0;
}}
''', encoding='utf-8')
            subprocess.run(['cc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
                            '-I', str(HMOS7_DIR), str(harness), '-o', str(bin_p)], check=True)
            out = subprocess.check_output([str(bin_p)], text=True)
            self.assertIn('OPLUS_CHG_TELEMETRY_HOST_PASS', out)

    def test_v43r8_audio_routing_and_display_gamut_invariants(self):
        sys.path.insert(0, str(ROOT / 'tools/sm8650_port/harmonyboot'))
        import build_v43 as b43
        src = b43.generate_audio_base_v43_source()
        # Critical bitmask order: PIN_VDI_OUT_EARPIECE (0x30) must precede USB/USB_EXT single-bit checks
        p_ear = src.index('PIN_VDI_OUT_EARPIECE')
        p_usb = src.index('PIN_VDI_OUT_USB_EXT', p_ear)
        self.assertLess(p_ear, p_usb)
        self.assertIn('_Static_assert(sizeof(struct AudioRouteNodeVdi) == 0x38', src)
        self.assertIn('AUDIO_DEVICE_OUT_EARPIECE', src)
        self.assertIn('AUDIO_DEVICE_OUT_BLUETOOTH_SCO_HEADSET', src)
        self.assertIn('AUDIO_DEVICE_OUT_USB_HEADSET', src)
        self.assertIn('adp_UpdateAudioRoute', src)
        a7 = AUDIO7_SRC.read_text(encoding='utf-8')
        self.assertIn('hoa_phone_call_scene', a7)
        ohos_hdr = (ROOT / 'tools/vm_lab/hal_v5b/ohos_cxx_abi.h').read_text(encoding='utf-8')
        self.assertIn('COLOR_GAMUT_DCI_P3 = 3', ohos_hdr)
        self.assertIn('COLOR_GAMUT_DISPLAY_P3 = 6', ohos_hdr)
        self.assertIn('HDR_FORMAT_HDR10 = 2', ohos_hdr)
        self.assertIn('HDR_FORMAT_HLG = 3', ohos_hdr)

    def test_v43r8_usb_configfs_and_selinux_invariants(self):
        usb_cfg = json.loads((HMOS7_DIR / 'init.waffle.usb.cfg').read_text(encoding='utf-8'))
        jobs = {j['name']: j['cmds'] for j in usb_cfg['jobs']}
        boot_cmds = '\n'.join(jobs['boot'])
        self.assertIn('mount functionfs hdc /dev/usb-ffs/hdc', boot_cmds)
        self.assertIn('mount functionfs mtp /dev/usb-ffs/mtp', boot_cmds)
        self.assertIn('setparam sys.usb.controller a600000.dwc3', boot_cmds)
        self.assertIn('setparam sys.usb.configfs 1', boot_cmds)
        for req_job in (
            'param:sys.usb.config=none && param:sys.usb.configfs=1',
            'param:sys.usb.config=hisuite_mass_storage && param:sys.usb.configfs=1',
            'param:sys.usb.config=hdc && param:sys.usb.configfs=1',
            'param:sys.usb.config=storage && param:sys.usb.configfs=1',
            'param:sys.usb.config=mtp && param:sys.usb.configfs=1',
            'param:sys.usb.mtp.ready=1 && param:sys.usb.config=mtp && param:sys.usb.configfs=1',
            'param:sys.usb.config=ptp && param:sys.usb.configfs=1',
            'param:sys.usb.config=mtp_hdc && param:sys.usb.configfs=1',
            'param:sys.usb.ffs.ready=1 && param:sys.usb.mtp.ready=1 && param:sys.usb.config=mtp_hdc && param:sys.usb.configfs=1',
            'param:sys.usb.config=ptp_hdc && param:sys.usb.configfs=1',
        ):
            self.assertIn(req_job, jobs)
        self.assertIn('reset hdcd', jobs['param:sys.usb.config=hdc && param:sys.usb.configfs=1'])
        usb_dev_src = (HMOS7_DIR / 'usb_device_driver_sm8650.cpp').read_text(encoding='utf-8')
        self.assertIn('hoa_dbg/UDC', usb_dev_src)
        self.assertIn('IsDiagGadgetActive()', usb_dev_src)
        self.assertIn('IsUsbCableAttached()', usb_dev_src)
        self.assertIn('/sys/class/power_supply/usb/online', usb_dev_src)
        self.assertIn('/sys/class/typec/port0/data_role', usb_dev_src)
        mtp_ffs_src = (HMOS7_DIR / 'usbfn_mtp_ffs.cpp').read_text(encoding='utf-8')
        self.assertIn('bcdVersion = htole16(1)', mtp_ffs_src)
        self.assertNotIn('bcdVersion = htole16(0x0100)', mtp_ffs_src)
        cil = V43_CIL.read_text(encoding='utf-8')
        self.assertIn('(allow battery_extra_host_40 sysfs_attr', cil)
        self.assertIn('(allow usb_host_40 functionfs_40', cil)
        self.assertIn('(allow usb_host_40 dev_usb_ffs_40', cil)
        self.assertIn('(allow usb_host_40 config_usb_gadget_40', cil)
        self.assertIn('(allow init_40 config_usb_gadget_40', cil)
        self.assertIn('(allow hdcd_40 dev_usb_ffs_40', cil)
        self.assertIn('(allow hdcd_40 functionfs_40', cil)
        self.assertIn('(allow medialibrary_hap_40 usb_host_40 (binder (call transfer)))', cil)
        self.assertIn('(allow usb_host_40 medialibrary_hap_40 (fd (use)))', cil)
        self.assertNotIn('setenforce', cil)
        self.assertNotIn('load_policy', cil)
        hcs = HDF_V43_HCS.read_text(encoding='utf-8')
        self.assertIn('hostName = "battery_extra_host"', hcs)
        self.assertIn('serviceName = "battery_extra_service"', hcs)
        self.assertIn('hostName = "usb_host"', hcs)
        self.assertIn('serviceName = "usb_device_interface_service"', hcs)
        self.assertIn('serviceName = "usb_port_interface_service"', hcs)
        self.assertIn('serviceName = "usbfn_mtp_interface_service"', hcs)

    def test_v43r9_camera_jpeg_encoder_and_sips_decode_host(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            harness = td_p / 'test_jpeg_enc.c'
            bin_p = td_p / 'test_jpeg_enc'
            jpg_same = td_p / 'bars_640x480.jpg'
            jpg_scaled = td_p / 'bars_1280x720.jpg'
            harness.write_text(f'''
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "hoa_jpeg_enc.h"

/* Build 4-quadrant BT.601 full-range NV21 test pattern:
 *   TL = pure red   (Y=76,  U/Cb=85,  V/Cr=255)
 *   TR = pure green (Y=150, U/Cb=44,  V/Cr=21)
 *   BL = pure blue  (Y=29,  U/Cb=255, V/Cr=107)
 *   BR = bright gray(Y=235, U/Cb=128, V/Cr=128)
 */
static void fill_quadrants_nv21(uint8_t *nv21, uint32_t w, uint32_t h) {{
    uint8_t *yplane = nv21;
    uint8_t *vuplane = nv21 + (size_t)w * h;
    for (uint32_t y = 0; y < h; y++) {{
        for (uint32_t x = 0; x < w; x++) {{
            int q = (y >= h / 2 ? 2 : 0) + (x >= w / 2 ? 1 : 0);
            uint8_t Y = (q == 0) ? 76 : (q == 1) ? 150 : (q == 2) ? 29 : 235;
            yplane[(size_t)y * w + x] = Y;
        }}
    }}
    for (uint32_t y = 0; y < h / 2; y++) {{
        for (uint32_t x = 0; x < w / 2; x++) {{
            int q = (y >= h / 4 ? 2 : 0) + (x >= w / 4 ? 1 : 0);
            uint8_t U = (q == 0) ? 85  : (q == 1) ? 44 : (q == 2) ? 255 : 128;
            uint8_t V = (q == 0) ? 255 : (q == 1) ? 21 : (q == 2) ? 107 : 128;
            vuplane[(size_t)y * w + x * 2 + 0] = V; /* NV21: V first */
            vuplane[(size_t)y * w + x * 2 + 1] = U; /* NV21: U second */
        }}
    }}
}}

static void write_file(const char *path, const uint8_t *data, size_t n) {{
    FILE *f = fopen(path, "wb");
    assert(f != NULL);
    assert(fwrite(data, 1, n, f) == n);
    fclose(f);
}}

int main(void) {{
    uint32_t sw = 640, sh = 480;
    uint8_t *nv21 = (uint8_t *)malloc((size_t)sw * sh * 3 / 2);
    uint8_t *out = (uint8_t *)malloc(1024 * 1024);
    assert(nv21 && out);
    fill_quadrants_nv21(nv21, sw, sh);

    /* 1. Native 640x480 */
    size_t n1 = hoa_encode_nv21_to_jpeg(nv21, sw, sh, 640, 480, 90, out, 1024 * 1024);
    assert(n1 > 1000 && n1 < 1024 * 1024);
    assert(out[0] == 0xFF && out[1] == 0xD8 && out[2] == 0xFF && out[3] == 0xE0);
    assert(memcmp(out + 6, "JFIF\\0", 5) == 0);
    assert(out[n1 - 2] == 0xFF && out[n1 - 1] == 0xD9);
    write_file("{jpg_same}", out, n1);

    /* 2. Scaled 640x480 -> 1280x720 */
    size_t n2 = hoa_encode_nv21_to_jpeg(nv21, sw, sh, 1280, 720, 92, out, 1024 * 1024);
    assert(n2 > 2000 && n2 < 1024 * 1024);
    assert(out[0] == 0xFF && out[1] == 0xD8 && out[n2 - 2] == 0xFF && out[n2 - 1] == 0xD9);
    write_file("{jpg_scaled}", out, n2);

    /* 3. Overflow protection must fail cleanly with 0 */
    assert(hoa_encode_nv21_to_jpeg(nv21, sw, sh, 640, 480, 90, out, 512) == 0);

    free(nv21);
    free(out);
    printf("HOA_JPEG_ENC_PASS n1=%zu n2=%zu\\n", n1, n2);
    return 0;
}}
''', encoding='utf-8')
            subprocess.run(['cc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
                            '-I', str(HMOS7_DIR), str(harness), '-lm', '-o', str(bin_p)], check=True)
            out = subprocess.check_output([str(bin_p)], text=True)
            self.assertIn('HOA_JPEG_ENC_PASS', out)

            # Decode with macOS ImageIO (sips) and verify real dimensions + RGB color fidelity (no U/V swap!)
            for jpg_p, exp_w, exp_h in ((jpg_same, 640, 480), (jpg_scaled, 1280, 720)):
                info = subprocess.check_output(
                    ['/usr/bin/sips', '-g', 'format', '-g', 'pixelWidth', '-g', 'pixelHeight', str(jpg_p)],
                    text=True,
                )
                self.assertIn('format: jpeg', info)
                self.assertIn(f'pixelWidth: {exp_w}', info)
                self.assertIn(f'pixelHeight: {exp_h}', info)
            bmp_p = td_p / 'decoded.bmp'
            subprocess.run(['/usr/bin/sips', '-s', 'format', 'bmp', str(jpg_same), '--out', str(bmp_p)],
                           check=True, capture_output=True)
            bmp = bmp_p.read_bytes()
            pix_off = int.from_bytes(bmp[10:14], 'little')
            bw = int.from_bytes(bmp[18:22], 'little', signed=True)
            bh = int.from_bytes(bmp[22:26], 'little', signed=True)
            bpp = int.from_bytes(bmp[28:30], 'little')
            self.assertEqual((bw, abs(bh)), (640, 480))
            self.assertIn(bpp, (24, 32))
            step = bpp // 8
            row_stride = ((bw * step + 3) // 4) * 4
            def rgb_at(x, y):
                row_idx = (abs(bh) - 1 - y) if bh > 0 else y
                p = pix_off + row_idx * row_stride + x * step
                return (bmp[p + 2], bmp[p + 1], bmp[p + 0])  # BMP is BGR
            tl = rgb_at(160, 120)  # red
            tr = rgb_at(480, 120)  # green
            bl = rgb_at(160, 360)  # blue
            br = rgb_at(480, 360)  # bright gray
            self.assertGreater(tl[0], 210); self.assertLess(tl[1], 40); self.assertLess(tl[2], 40)
            self.assertLess(tr[0], 40); self.assertGreater(tr[1], 210); self.assertLess(tr[2], 40)
            self.assertLess(bl[0], 40); self.assertLess(bl[1], 40); self.assertGreater(bl[2], 210)
            self.assertGreater(min(br), 210)

    def test_v43r9_usb_ffs_layout_and_harmonyboot_page_flip_invariants(self):
        # 1. Verify Linux f_fs.c descriptor struct constraints in usbfn_mtp_ffs.cpp
        mtp_src = (HMOS7_DIR / 'usbfn_mtp_ffs.cpp').read_text(encoding='utf-8')
        self.assertIn('FUNCTIONFS_DESCRIPTORS_MAGIC_V2', mtp_src)
        self.assertIn('FUNCTIONFS_HAS_MS_OS_DESC', mtp_src)
        self.assertIn('d.os_desc.header.bcdVersion = htole16(1);', mtp_src)
        self.assertIn('d.os_desc.header.wIndex = htole16(4);', mtp_src)
        self.assertIn('BuildMtpDescriptorsNoOs', mtp_src)
        # 2. Verify HarmonyBoot VSync page-flip & non-confusing local mode header
        hb_disp = (ROOT / 'tools/sm8650_port/harmonyboot/hb_display.c').read_text(encoding='utf-8')
        self.assertIn('DRM_IOCTL_MODE_PAGE_FLIP', hb_disp)
        self.assertIn('MODE: LOCAL  |  ENFORCING', hb_disp)
        self.assertNotIn('"USB: OFF"', hb_disp)
        # 3. Verify camera_host_v1.cpp JPEG STILL_CAPTURE & BufferExtraData integration
        cam_src = (HMOS7_DIR / 'camera_host_v1.cpp').read_text(encoding='utf-8')
        self.assertIn('hoa_encode_nv21_to_jpeg', cam_src)
        self.assertIn('ENCODE_TYPE_JPEG', cam_src)
        self.assertIn('ex->ExtraSet("dataSize"', cam_src)
        self.assertIn('ex->ExtraSet("captureId"', cam_src)
        self.assertIn('ex->ExtraSet("timeStamp"', cam_src)

    def test_v43r10_ril_bridge_qmi_host_suite(self):
        with tempfile.TemporaryDirectory() as td:
            bin_p = Path(td) / 'test_ril_bridge'
            subprocess.run([
                'cc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
                '-DHOA_RIL_BRIDGE_HOST_TEST',
                '-I', str(HMOS7_DIR),
                str(HMOS7_DIR / 'hoa_ril_bridge.c'),
                '-lpthread', '-o', str(bin_p),
            ], check=True)
            out = subprocess.check_output([str(bin_p)], text=True)
            self.assertIn('HOA_RIL_BRIDGE_HOST_TESTS_PASS (9/9 suites: modem+sim+pin_puk_apdu+net+scan_rat+voice+sups+sms+data_qmap_rmnet)', out)

    def test_v43r10_ril_v15_abi_selinux_hdf_and_voice_audio_invariants(self):
        sys.path.insert(0, str(ROOT / 'tools/sm8650_port/harmonyboot'))
        import build_v43 as b43
        # 1. Voice call audio PAL VSID activation in audio_primary_impl
        audio_src = b43.generate_audio_base_v43_source()
        self.assertIn('call_state=2;vsid=297816064', audio_src)
        self.assertIn('call_state=1;vsid=297816064', audio_src)
        # 2. HDF host + SELinux Enforcing rules
        hcs = HDF_V43_HCS.read_text(encoding='utf-8')
        self.assertIn('hostName = "riladapter_host"', hcs)
        self.assertIn('moduleName = "libril_driver.z.so"', hcs)
        self.assertIn('serviceName = "ril_service"', hcs)
        cil = V43_CIL.read_text(encoding='utf-8')
        self.assertIn('(allow riladapter_host_40 hoa_halium_all (unix_stream_socket', cil)
        self.assertIn('(allow riladapter_host_40 telephony_sa_40 (binder (call transfer)))', cil)
        self.assertIn('(allow telephony_sa_40 riladapter_host_40 (binder (call transfer)))', cil)
        self.assertIn('(allow hoa_halium_all self (qipcrtr_socket', cil)
        self.assertNotIn('setenforce', cil)
        self.assertNotIn('load_policy', cil)
        # 3. V1_5 service implements exact 5 Huawei EmcRescue slots + SimOpenLogicalChannelWithPort
        ril_svc = (HMOS7_DIR / 'ril_hdi_service_v15.cpp').read_text(encoding='utf-8')
        for sym in ('EnableEmcRescue', 'EnableEmcRescueNetworkSearch', 'StartEmcRescueService',
                    'ConfigEmcRescueRsrpReport', 'SendEmcRescueMessage',
                    'SimOpenLogicalChannelWithPort', 'RilImplGetInstance'):
            self.assertIn(sym, ril_svc)
        # 4. Init script wiring & prod/diag isolation
        prod_init = b43.v43_hmos_init_script('prod').decode()
        diag_init = b43.v43_hmos_init_script('diag').decode()
        for sc in (prod_init, diag_init):
            self.assertIn('"name": "riladapter_host"', sc)
            self.assertIn('const.telephony.slotCount=2', sc)
            self.assertIn('/root/vendor/etc/init/init.modem_entry.cfg', sc)
            self.assertIn('/root/vendor/etc/init/riladapter_host.cfg', sc)
            self.assertIn('hoa_ril_bridge --sock @hoa_ril_bridge', sc)
        # 5. Privacy redaction check: probe prints only lengths, never raw IMEI/ICCID strings
        probe_src = (HMOS7_DIR / 'ohos_ril_hdi_probe.cpp').read_text(encoding='utf-8')
        self.assertIn('imei=(%d,len=%zu)', probe_src)
        self.assertIn('icc_len=%zu', probe_src)

    def test_v43r11_nfc_v11_consumerir_v10_and_cellular_qmap_invariants(self):
        sys.path.insert(0, str(ROOT / 'tools/sm8650_port/harmonyboot'))
        import build_v43 as b43
        # 1. Cellular QMAP v5 WDA + WDS mux/sub bind + Netlink rmnet_data* in hoa_ril_bridge.c
        ril_c = (HMOS7_DIR / 'hoa_ril_bridge.c').read_text(encoding='utf-8')
        for tok in (
            'QMI_WDS_BIND_SUBSCRIPTION     = 0x00AF',
            'QMI_DMS_BIND_SUBSCRIPTION     = 0x0054',
            'QMI_WDA_SET_DATA_FORMAT       = 0x0020',
            'QMI_WDS_BIND_MUX_DATA_PORT    = 0x00A2',
            'build_rmnet_newlink_msg',
            'ensure_rmnet_data_iface',
            'rmnet_ipa0',
            'op_unblock_puk',
            'op_change_pin',
            'op_set_sim_lock',
            'op_open_logical_channel',
            'op_transmit_apdu',
            'op_network_scan',
            'op_voice_get_sups',
        ):
            self.assertIn(tok, ril_c)
        # 2. Hardware NFC V1.1 over OnePlus 12 NXP SN220 (/dev/nq-nci)
        nfc_svc = (HMOS7_DIR / 'nfc_hdi_service_v11.cpp').read_text(encoding='utf-8')
        self.assertIn('/dev/nq-nci', nfc_svc)
        self.assertIn('_IOW(0xE9, 0x01, unsigned int)', nfc_svc)
        self.assertIn('NfcInterfaceImplGetInstance', nfc_svc)
        nfc_drv = (HMOS7_DIR / 'nfc_hdi_driver_v11.cpp').read_text(encoding='utf-8')
        self.assertIn('HDF_INIT(g_nfcInterfaceDriverEntry)', nfc_drv)
        # 3. Hardware IR Blaster V1.0 over OnePlus 12 Oplus IR (/dev/oplus_consumer_ir)
        ir_svc = (HMOS7_DIR / 'consumerir_hdi_service_v10.cpp').read_text(encoding='utf-8')
        self.assertIn('/dev/oplus_consumer_ir', ir_svc)
        self.assertIn('0xE501UL', ir_svc)
        self.assertIn('0xE502UL', ir_svc)
        self.assertIn('kMinCarrierHz = 20000', ir_svc)
        self.assertIn('kMaxCarrierHz = 60000', ir_svc)
        self.assertIn('ConsumerIrImplGetInstance', ir_svc)
        # 4. HDF hosts + Enforcing SELinux CIL + init script wiring & Halium NFC/IR masking
        hcs = HDF_V43_HCS.read_text(encoding='utf-8')
        self.assertIn('hostName = "nfc_host"', hcs)
        self.assertIn('moduleName = "libnfc_hdi_driver.z.so"', hcs)
        self.assertIn('serviceName = "nfc_interface_service"', hcs)
        self.assertIn('hostName = "consumerir_host"', hcs)
        self.assertIn('moduleName = "libconsumerir_driver.z.so"', hcs)
        self.assertIn('serviceName = "consumerir_service"', hcs)
        cil = V43_CIL.read_text(encoding='utf-8')
        self.assertIn('(allow nfc_host_40 dev_file_40 (chr_file (ioctl read write open getattr)))', cil)
        self.assertIn('(allow nfc_host_40 nfc_service_40 (binder (call transfer)))', cil)
        self.assertIn('(allow consumerir_host_40 dev_file_40 (chr_file (ioctl read write open getattr)))', cil)
        self.assertIn('(allow multimodalinput_40 consumerir_host_40 (binder (call transfer)))', cil)
        self.assertNotIn('setenforce', cil)
        self.assertNotIn('load_policy', cil)
        for mode in ('prod', 'diag'):
            sc = b43.v43_hmos_init_script(mode).decode()
            self.assertIn('"name": "nfc_host"', sc)
            self.assertIn('"name": "consumerir_host"', sc)
            self.assertIn('chown nfc_host nfc_host /dev/nq-nci', sc)
            self.assertIn('chown consumerir_host consumerir_host /dev/oplus_consumer_ir', sc)
            self.assertIn('vendor.oplus.hardware.nfc*.rc', sc)
            self.assertIn('vendor.oplus.hardware.ir*.rc', sc)
            self.assertIn('/hoa_hal/libnfc_hdi_driver.z.so', sc)
            self.assertIn('/hoa_hal/libnfc_interface_service_1.1.z.so', sc)
            self.assertIn('/hoa_hal/libconsumer_ir_service_1.0.z.so', sc)

    def test_v43r12_a2dp_zero_cfi_and_selinux_invariants(self):
        sys.path.insert(0, str(ROOT / 'tools/sm8650_port/harmonyboot'))
        import build_v43 as b43
        build_sh = (HMOS7_DIR / 'build_a2dp_audio.sh').read_text(encoding='utf-8')
        for req in (
            'libhdi_audio_bluetooth.z.so',
            'libaudio_bluetooth_hdi_adapter_server.z.so',
            'libbluetooth_audio_session.z.so',
            'A2DP_HDI_SERVICE',
            'ohos.hdi.audio_bluetooth_service',
            '__cfi_slowpath',
            'HMOS7_A2DP_AUDIO_ABI_AND_ZERO_CFI_AUDIT_PASS',
        ):
            self.assertIn(req, build_sh)
        probe_cpp = (HMOS7_DIR / 'ohos_a2dp_hdi_probe.cpp').read_text(encoding='utf-8')
        self.assertIn('audio_bluetooth_hdi_service', probe_cpp)
        self.assertIn('ohos.hdi.audio_bluetooth_service', probe_cpp)
        cil = V43_CIL.read_text(encoding='utf-8')
        for rule in (
            '(allow a2dp_host_40 audio_server_40 (binder (call transfer)))',
            '(allow audio_server_40 a2dp_host_40 (binder (call transfer)))',
            '(allow a2dp_host_40 bluetooth_service_40 (binder (call transfer)))',
            '(type harmonyboot_switch_file)',
            '(allow appspawn_40 harmonyboot_switch_file (dir (mounton read getattr open search)))',
            '(allow normal_hap_attr harmonyboot_switch_file (file (create read write getattr setattr unlink rename open)))',
        ):
            self.assertIn(rule, cil)
        self.assertNotIn('setenforce', cil)
        self.assertNotIn('load_policy', cil)
        for mode in ('prod', 'diag'):
            sc = b43.v43_hmos_init_script(mode).decode()
            self.assertIn('/hoa_hal/libhdi_audio_bluetooth.z.so -> /root/vendor/lib64/libhdi_audio_bluetooth.z.so', sc)
            self.assertIn('/hoa_hal/libaudio_bluetooth_hdi_adapter_server.z.so -> /root/vendor/lib64/libaudio_bluetooth_hdi_adapter_server.z.so', sc)
            self.assertIn('u:object_r:harmonyboot_switch_file:s0 /root/data/vendor/harmonyboot', sc)
            self.assertIn('dev.harmonyonandroid.harmonyswitch', sc)

    def test_v43r12_hb_switch_cli_consume_before_boot_and_companion_apps(self):
        import zlib
        sys.path.insert(0, str(ROOT / 'tools/sm8650_port/harmonyboot'))
        import build_v43 as b43
        hb_dir = ROOT / 'tools/sm8650_port/harmonyboot'

        # 1. Host C unit suite + live CLI end-to-end atomic cycle + CRC32 wire parity
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            tbin = td_p / 'hb_switch_test'
            cbin = td_p / 'hb_switch'
            fake_root = td_p / 'hmos_data'
            fake_root.mkdir()
            subprocess.run(['cc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
                            '-DHOST_TEST', str(hb_dir / 'hb_switch.c'), '-o', str(tbin)], check=True)
            tout = subprocess.check_output([str(tbin)], text=True)
            self.assertIn('HB_SWITCH_HOST_TESTS_PASS (10/10 cases)', tout)

            subprocess.run(['cc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
                            str(hb_dir / 'hb_switch.c'), '-o', str(cbin)], check=True)
            # Initial status: idle
            st0 = json.loads(subprocess.check_output(
                [str(cbin), '--status', '--root', str(fake_root), '--json'], text=True))
            self.assertEqual(st0['state'], 'idle')
            self.assertEqual(st0['pending_target'], 'none')
            # Set harmony -> verify exact HBO1 wire bytes & IEEE 802.3 CRC32 parity with Python zlib
            set_res = json.loads(subprocess.check_output(
                [str(cbin), '--set', 'harmony', '--origin', 'android', '--root', str(fake_root), '--json'],
                text=True))
            self.assertTrue(set_res['ok'])
            self.assertEqual(set_res['target'], 'harmony')
            raw = (fake_root / 'vendor/harmonyboot/next_boot').read_text(encoding='utf-8')
            body = 'magic=HBO1\ntarget=harmony\norigin=android\n'
            exp_crc = f'{zlib.crc32(body.encode()) & 0xFFFFFFFF:08x}'
            self.assertEqual(raw, f'{body}crc32={exp_crc}\n')
            self.assertEqual(set_res['crc32'], exp_crc)
            # Consume once -> returns harmony AND deletes file (second consume returns none!)
            c1 = subprocess.check_output([str(cbin), '--consume', '--root', str(fake_root)], text=True).strip()
            c2 = subprocess.check_output([str(cbin), '--consume', '--root', str(fake_root)], text=True).strip()
            self.assertEqual(c1, 'harmony')
            self.assertEqual(c2, 'none')
            self.assertFalse((fake_root / 'vendor/harmonyboot/next_boot').exists())
            # Set android then clear
            subprocess.check_output(
                [str(cbin), '--set', 'android', '--origin', 'harmony', '--root', str(fake_root), '--json'],
                text=True)
            clr = json.loads(subprocess.check_output(
                [str(cbin), '--clear', '--root', str(fake_root), '--json'], text=True))
            self.assertTrue(clr['ok'])
            self.assertFalse((fake_root / 'vendor/harmonyboot/next_boot').exists())

        # 2. Early-boot hb_v42_run consume-before-boot safety invariants
        menu_sh = b43.v43_menu_run_script().decode()
        idx_consume = menu_sh.index('/bin/hb_switch --consume --root /tmp/.hb42/hmos_data')
        idx_umount = menu_sh.index('umount /tmp/.hb42/hmos_data', idx_consume)
        idx_menu = menu_sh.index('/bin/harmonyboot --live', idx_umount)
        self.assertLess(idx_consume, idx_umount)
        self.assertLess(idx_umount, idx_menu)
        self.assertIn('PARTNAME=hmos_data', menu_sh)
        self.assertNotIn('/by-name/misc', menu_sh)
        self.assertNotIn('/by-name/boot_b', menu_sh)
        self.assertNotIn('/by-name/userdata', menu_sh)

        # 3. Companion App projects (Android 16 + HarmonyOS 7 ArkTS) completeness & zero path leaks
        sw_dir = ROOT / 'tools/sm8650_port/harmony_switch'
        req_files = [
            'android/settings.gradle.kts',
            'android/build.gradle.kts',
            'android/app/build.gradle.kts',
            'android/build_apk_sdk.sh',
            'android/app/src/main/AndroidManifest.xml',
            'android/app/src/main/java/dev/harmonyonandroid/harmonyswitch/OneShotToken.java',
            'android/app/src/main/java/dev/harmonyonandroid/harmonyswitch/SwitchController.java',
            'android/app/src/main/java/dev/harmonyonandroid/harmonyswitch/MainActivity.java',
            'android/app/src/main/java/dev/harmonyonandroid/harmonyswitch/HarmonySwitchTileService.java',
            'android/app/src/test/java/dev/harmonyonandroid/harmonyswitch/OneShotTokenTest.java',
            'android/README.md',
            'harmonyos/build-profile.json5',
            'harmonyos/AppScope/app.json5',
            'harmonyos/entry/src/main/module.json5',
            'harmonyos/entry/src/main/ets/common/OneShotToken.ets',
            'harmonyos/entry/src/main/ets/common/SwitchBridge.ets',
            'harmonyos/entry/src/main/ets/entryability/EntryAbility.ets',
            'harmonyos/entry/src/main/ets/pages/Index.ets',
            'harmonyos/README.md',
        ]
        for rel in req_files:
            fp = sw_dir / rel
            self.assertTrue(fp.is_file(), f'missing companion app file: {rel}')
            txt = fp.read_text(encoding='utf-8')
            self.assertNotIn('/Users/', txt)
            self.assertNotIn('/home/', txt)
        self.assertIn('MAGIC = "HBO1"', (sw_dir / 'android/app/src/main/java/dev/harmonyonandroid/harmonyswitch/OneShotToken.java').read_text())
        self.assertIn("const MAGIC = 'HBO1'", (sw_dir / 'harmonyos/entry/src/main/ets/common/OneShotToken.ets').read_text())
        self.assertIn('/data/vendor/harmonyboot', (sw_dir / 'harmonyos/entry/src/main/ets/common/SwitchBridge.ets').read_text())

        # 4. Verify the generated appdata-sandbox.json awk script produces 100% valid JSON
        prod_sh = b43.v43_hmos_init_script('prod').decode()
        pos = prod_sh.index('dev.harmonyonandroid.harmonyswitch')
        awk_start = prod_sh.rindex("awk '", 0, pos) + len("awk '")
        awk_end = prod_sh.index("' ", pos)
        awk_prog = prod_sh[awk_start:awk_end]
        sample_sandbox = (
            '{\n'
            '  "common": [\n'
            '    {\n'
            '      "mount-paths": [\n'
            '        {\n'
            '          "src-path": "/chip_prod/lib64/passthrough",\n'
            '          "sandbox-path": "/chip_prod/lib64/passthrough",\n'
            '          "check-action-status": "true"\n'
            '        }\n'
            '      ]\n'
            '    }\n'
            '  ],\n'
            '  "individual": [\n'
            '    {\n'
            '      "com.ohos.medialibrary.medialibrarydata": [\n'
            '        {"sandbox-switch": "ON", "mount-paths": []}\n'
            '      ]\n'
            '    }\n'
            '  ]\n'
            '}\n'
        )
        awk_out = subprocess.check_output(['awk', awk_prog], input=sample_sandbox, text=True)
        parsed_sb = json.loads(awk_out)
        hs_cfg = parsed_sb['individual'][0]['dev.harmonyonandroid.harmonyswitch'][0]
        self.assertEqual(hs_cfg['sandbox-switch'], 'ON')
        self.assertEqual(hs_cfg['mount-paths'][0]['src-path'], '/data/vendor/harmonyboot')
        self.assertEqual(hs_cfg['mount-paths'][0]['sandbox-path'], '/data/vendor/harmonyboot')

    def test_v43r13_pinauth30_thermal_xml_and_android_apk_invariants(self):
        import shutil
        import xml.etree.ElementTree as ET
        sys.path.insert(0, str(ROOT / 'tools/sm8650_port/harmonyboot'))
        import build_v43 as b43

        # 1. Native HMOS 7 zero-CFI PinAuth V3.0 build script, probe, CIL & init invariants
        pa_sh = (HMOS7_DIR / 'build_pinauth30.sh').read_text(encoding='utf-8')
        for req in (
            'libpin_auth_interface_service_3.0.z.so',
            'libpin_auth_driver.z.so',
            'libpin_auth_stub_3.0.z.so',
            'PinAuthInterfaceImplGetInstance',
            'HMOS7_PINAUTH30_ABI_AND_ZERO_CFI_AUDIT_PASS',
        ):
            self.assertIn(req, pa_sh)
        pa_probe = (HMOS7_DIR / 'ohos_pin_auth_hdi_probe.cpp').read_text(encoding='utf-8')
        self.assertIn('IPinAuthInterface::Get(false)', pa_probe)
        self.assertIn('GetExecutorList', pa_probe)
        cil = V43_CIL.read_text(encoding='utf-8')
        self.assertIn('(allow pin_auth_host_40 pinauth_el1_data', cil)
        self.assertIn('(allow pin_auth_host_40 pinauth_40 (binder (call transfer)))', cil)
        self.assertIn('(allow pin_auth_host_40 useriam_40 (binder (call transfer)))', cil)
        self.assertIn('(allow power_host_40 sys_prod_file_40 (file (read getattr map open)))', cil)
        for mode in ('prod', 'diag'):
            sc = b43.v43_hmos_init_script(mode).decode()
            self.assertIn('/hoa_hal/libpin_auth_driver.z.so -> /root/vendor/lib64/libpin_auth_driver.z.so', sc)
            self.assertIn('/hoa_hal/libpin_auth_interface_service_3.0.z.so -> /root/vendor/lib64/libpin_auth_interface_service_3.0.z.so', sc)
            self.assertNotIn('/root/chip_prod/lib64/libpin_auth_driver.z.so:/root/vendor/lib64/libpin_auth_driver.z.so', sc)
            self.assertIn('/bin/gen_sm8650_thermal_xml.sh', sc)
            self.assertIn('/root/sys_prod/etc/thermal_config/thermal_hdi_config.xml', sc)

        # 2. SM8650 dynamic thermal_hdi_config.xml generator on synthetic OnePlus 12 sysfs
        th_sh = HMOS7_DIR / 'gen_sm8650_thermal_xml.sh'
        subprocess.run(['sh', '-n', str(th_sh)], check=True)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            zones = [
                ('cpu-0-0', '38500'),
                ('cpu-1-0', '41200'),
                ('gpuss-0', '36800'),
                ('battery', '31400'),
                ('pm8550b-ibat-lvl0', '-187'),
                ('pm8550b_tz', '34200'),
                ('pa-therm0', '32900'),
                ('shell_frame', '33100'),
                ('shell_front', '33600'),
                ('shell_back', '32800'),
                ('quiet-therm', '29500'),
                ('skin-msm-therm', '35100'),
                ('epm0', '-273000'),
            ]
            for i, (zt, zv) in enumerate(zones):
                zd = root / f'sys/class/thermal/thermal_zone{i}'
                zd.mkdir(parents=True)
                (zd / 'type').write_text(zt + '\n')
                (zd / 'temp').write_text(zv + '\n')
            bl = root / 'sys/class/backlight/panel0-backlight'
            bl.mkdir(parents=True)
            (bl / 'brightness').write_text('1024\n')

            xml_out = subprocess.check_output(['sh', str(th_sh), str(root)], text=True)
            tree = ET.fromstring(xml_out)
            self.assertEqual(tree.attrib['product'], 'waffle')
            base_items = {e.attrib['tag']: e.attrib['value'] for e in tree.findall('./base/item')}
            self.assertEqual(base_items['sim_tz'], '0')
            nodes = {e.attrib['type']: e.attrib['path'] for e in tree.findall('./polling/group/thermal_node')}
            self.assertEqual(nodes['soc'], '/sys/class/thermal/thermal_zone1/temp')
            self.assertEqual(nodes['system_h'], '/sys/class/thermal/thermal_zone11/temp')
            self.assertEqual(nodes['gpu'], '/sys/class/thermal/thermal_zone2/temp')
            self.assertEqual(nodes['Battery'], '/sys/class/thermal/thermal_zone3/temp')
            self.assertEqual(nodes['charger'], '/sys/class/thermal/thermal_zone5/temp')
            self.assertEqual(nodes['rfboard'], '/sys/class/thermal/thermal_zone6/temp')
            self.assertEqual(nodes['shell_frame'], '/sys/class/thermal/thermal_zone7/temp')
            self.assertEqual(nodes['shell_front'], '/sys/class/thermal/thermal_zone8/temp')
            self.assertEqual(nodes['shell_back'], '/sys/class/thermal/thermal_zone9/temp')
            self.assertEqual(nodes['ambient'], '/sys/class/thermal/thermal_zone10/temp')
            self.assertNotIn('thermal_zone4/temp', xml_out)
            self.assertNotIn('thermal_zone12/temp', xml_out)
            self.assertNotIn('hw_thermal', xml_out)

        # 2b. Early-boot stage=3b guard: when battery/shell_* modules have not probed yet,
        # Battery/charger/shell_*/ambient/system_h must NEVER fall back to hot cpu-* die or BCL zones.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            early_zones = [
                ('aoss-0', '36000'),
                ('cpu-1-0-0', '72000'),
                ('gpuss-0', '39000'),
                ('mdmss-0', '35900'),
                ('pm8550b-ibat-lvl0', '1218'),
                ('pm8550b-bcl-lvl0', '0'),
            ]
            for i, (zt, zv) in enumerate(early_zones):
                zd = root / f'sys/class/thermal/thermal_zone{i}'
                zd.mkdir(parents=True)
                (zd / 'type').write_text(zt + '\n')
                (zd / 'temp').write_text(zv + '\n')
            xml_early = subprocess.check_output(['sh', str(th_sh), str(root)], text=True)
            tree_e = ET.fromstring(xml_early)
            enodes = {e.attrib['type']: e.attrib['path'] for e in tree_e.findall('./polling/group/thermal_node')}
            self.assertEqual(enodes['system_h'], '/sys/class/thermal/thermal_zone0/temp')
            self.assertEqual(enodes['soc'], '/sys/class/thermal/thermal_zone1/temp')
            self.assertEqual(enodes['gpu'], '/sys/class/thermal/thermal_zone2/temp')
            self.assertEqual(enodes['rfboard'], '/sys/class/thermal/thermal_zone3/temp')
            for must_omit in ('Battery', 'battery', 'charger', 'shell_frame', 'shell_front', 'shell_back', 'ambient'):
                self.assertNotIn(must_omit, enodes)
            self.assertNotIn('thermal_zone4/temp', xml_early)
            self.assertNotIn('thermal_zone5/temp', xml_early)

        # 3. Android 16 Java 17 OneShotToken JVM self-test & APK build script syntax
        and_dir = ROOT / 'tools/sm8650_port/harmony_switch/android'
        subprocess.run(['sh', '-n', str(and_dir / 'build_apk_sdk.sh')], check=True)
        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as td:
                subprocess.run([
                    'javac', '-source', '17', '-target', '17', '-Werror', '-Xlint:all',
                    '-d', td,
                    str(and_dir / 'app/src/main/java/dev/harmonyonandroid/harmonyswitch/OneShotToken.java'),
                    str(and_dir / 'app/src/test/java/dev/harmonyonandroid/harmonyswitch/OneShotTokenTest.java'),
                ], check=True)
                jout = subprocess.check_output(
                    ['java', '-cp', td, 'dev.harmonyonandroid.harmonyswitch.OneShotTokenTest'], text=True)
                self.assertIn('JAVA_ONESHOT_TOKEN_SELFTEST_PASS crc32=1227d9bd', jout)

    def test_v43r14_sensor_vdi_light_svc_and_hmos7_display_hgm_invariants(self):
        import xml.etree.ElementTree as ET
        sys.path.insert(0, str(ROOT / 'tools/sm8650_port/harmonyboot'))
        import build_v43 as b43

        # 1. Native HMOS 7 zero-CFI Sensor VDI (192 B vtable, 80 B HdfSensorEventsVdi, 160 B HdfSensorInformationVdi)
        sns_cpp = (HMOS7_DIR / 'sensor_vdi_sm8650.cpp').read_text(encoding='utf-8')
        for req in (
            'static_assert(sizeof(HdfSensorInformationVdi) == 0xa0',
            'static_assert(sizeof(HdfSensorEventsVdi) == 0x50',
            'static_assert(offsetof(HdfSensorEventsVdi, deviceSensorInfo) == 0x08',
            'static_assert(offsetof(HdfSensorEventsVdi, data) == 0x30',
            'OPLUS_SENSOR_TYPE_HIGH_PWM_RGB',
            'OPLUS_SENSOR_TYPE_LIGHT_REAR',
            'HDF_SENSOR_TYPE_PROXIMITY',
            'HDF_SENSOR_TYPE_AMBIENT_LIGHT',
            'HDF_VDI_INIT(OHOS::HDI::Sensor::V1_1::g_hdfSensorVdiImpl)',
        ):
            self.assertIn(req, sns_cpp)
        sns_sh = (HMOS7_DIR / 'build_sensor31.sh').read_text(encoding='utf-8')
        subprocess.run(['sh', '-n', str(HMOS7_DIR / 'build_sensor31.sh')], check=True)
        self.assertIn('HMOS7_SENSOR31_ABI_AND_ZERO_CFI_AUDIT_PASS', sns_sh)
        self.assertIn('"_ZTVN4OHOS3HDI6Sensor4V1_115Sm8650SensorVdiE": 192', sns_sh)
        sns_probe = (HMOS7_DIR / 'ohos_sensor_hdi_probe.cpp').read_text(encoding='utf-8')
        self.assertIn('ISensorInterface::Get(false)', sns_probe)
        self.assertIn('GetAllSensorInfo', sns_probe)

        # 2. Pure Apache-2.0 zero-CFI Light V1.0 Service (232/232/176 B vtables) & diag probe
        lt_cpp = (HMOS7_DIR / 'light_service_v10.cpp').read_text(encoding='utf-8')
        for req in (
            'LightInterfaceImplGetInstance',
            'HDF_LIGHT_ID_BATTERY',
            'HDF_LIGHT_ID_NOTIFICATIONS',
            'HDF_LIGHT_ID_ATTENTION',
            '/sys/class/leds/led:torch_0',
        ):
            self.assertIn(req, lt_cpp)
        lt_sh = (HMOS7_DIR / 'build_light10.sh').read_text(encoding='utf-8')
        subprocess.run(['sh', '-n', str(HMOS7_DIR / 'build_light10.sh')], check=True)
        self.assertIn('HMOS7_LIGHT10_ABI_AND_ZERO_CFI_AUDIT_PASS', lt_sh)
        self.assertIn('"_ZTVN4OHOS3HDI5Light4V1_014LightIfServiceE": 232', lt_sh)
        lt_probe = (HMOS7_DIR / 'ohos_light_hdi_probe.cpp').read_text(encoding='utf-8')
        self.assertIn('ILightInterface::Get(false)', lt_probe)
        self.assertIn('GetLightInfo', lt_probe)

        # 3. Enforcing CIL rules + init script invariants (no stale HMOS 6 chip_prod display/HGM overwrite)
        cil = V43_CIL.read_text(encoding='utf-8')
        self.assertIn('(allow audio_host_40 proc_asound_file_40 (dir (search read getattr open)))', cil)
        self.assertIn('(allow audio_host_40 proc_asound_file_40 (file (read getattr open)))', cil)
        self.assertIn('(allow audio_host_40 dev_socket_file_40 (dir (search read getattr open)))', cil)
        self.assertIn('(allow audio_host_40 halium_hwservice (hwservice_manager (add find list)))', cil)
        audio_src = b43.generate_audio_base_v43_source()
        self.assertIn('snd_card online wait done', audio_src)
        self.assertIn('/dev/msm_audio_ion', audio_src)
        self.assertIn('for (int attempt = 0; attempt < 5 && !adev; ++attempt)', audio_src)
        self.assertIn('hoa_capture_apply_gain_s16', audio_src)
        self.assertIn('dcPrevIn[2]', audio_src)
        self.assertIn('hoa_attrs_raw_channels', audio_src)
        self.assertIn('hoa_attrs_total_channels', audio_src)
        self.assertIn('offsetof(struct AudioSampleAttributesVdi, rawChannelLayout) == 0xa0', audio_src)
        self.assertIn('(allow sensor_host_40 sensors_40 (binder (call transfer)))', cil)
        self.assertIn('(allow light_host_40 sysfs_leds_40 (file (read write getattr open)))', cil)
        self.assertIn('(allow light_host_40 sensors_40 (binder (call transfer)))', cil)
        for mode in ('prod', 'diag'):
            sc = b43.v43_hmos_init_script(mode).decode()
            self.assertIn('/root/vendor/etc/selinux/prebuild_sepolicy.system_developer.cil.sha256', sc)
            self.assertIn('v43_dev_sha_verify', sc)
            self.assertIn('write /sys/class/remoteproc/remoteproc3/state stop', sc)
            self.assertIn('/hoa_hal/libhdi_sensor_impl.z.so -> /root/vendor/lib64/libhdi_sensor_impl.z.so', sc)
            self.assertIn('/hoa_hal/liblight_interface_service_1.0.z.so -> /root/vendor/lib64/liblight_interface_service_1.0.z.so', sc)
            self.assertIn('/bin/gen_sm8650_audio_cfg.sh policy', sc)
            self.assertIn('/bin/gen_sm8650_audio_cfg.sh strategy', sc)
            self.assertIn('/bin/hmos7_loop --rbind /root/tmp/.hoa_xattr/vnd_aud /root/vendor/etc/audio', sc)
            self.assertIn('/bin/gen_sm8650_display_cfg.sh display', sc)
            self.assertIn('/bin/gen_sm8650_display_cfg.sh hgm', sc)
            self.assertIn('/bin/gen_sm8650_camera_cfg.sh profiles', sc)
            self.assertNotIn('/root/chip_prod/etc/window/display_manager_config.xml:/root/sys_prod/etc/window/resources/display_manager_config.xml', sc)
            self.assertNotIn('/root/chip_prod/etc/graphic/hgm_policy_config.xml:/root/sys_prod/etc/graphic/hgm_policy_config.xml', sc)

        # 4. Synthetic test of gen_sm8650_display_cfg.sh preserving HMOS 7 strategies + fixed 120Hz High/Auto
        disp_sh = HMOS7_DIR / 'gen_sm8650_display_cfg.sh'
        subprocess.run(['sh', '-n', str(disp_sh)], check=True)
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            in_disp = tdp / 'in_disp.xml'
            out_disp = tdp / 'out_disp.xml'
            in_disp.write_text(
                '<?xml version="1.0" encoding="utf-8"?>\n'
                '<Configs>\n'
                '  <dpi>520</dpi>\n'
                '  <cutoutArea>494 36 273 72</cutoutArea>\n'
                '  <defaultDisplayCutoutPath>M494 36 L767 36 v 72 h -273 Z</defaultDisplayCutoutPath>\n'
                '</Configs>\n',
                encoding='utf-8',
            )
            subprocess.run(['sh', str(disp_sh), 'display', str(in_disp), str(out_disp)], check=True)
            dtree = ET.parse(out_disp).getroot()
            self.assertEqual(dtree.findtext('dpi'), '560')
            self.assertEqual(dtree.findtext('cutoutArea'), '680 30 80 80')
            self.assertEqual(dtree.findtext('defaultDisplayCutoutPath'), 'M680 30 L760 30 v 80 h -80 Z')

            in_hgm = tdp / 'in_hgm.xml'
            out_hgm = tdp / 'out_hgm.xml'
            in_hgm.write_text(
                '<?xml version="1.0" encoding="utf-8"?>\n'
                '<HgmConfig>\n'
                '  <Param name="default_refreshrate_mode" value="-1"/>\n'
                '  <Strategy name="28" min="60" max="90" dynamicMode="2" oh_flutter_="0"/>\n'
                '  <Setting id="-1" strategy="8">\n'
                '    <Ltpo name="switch" value="1"/>\n'
                '    <Setting name="animation_idle_fps" value="60"/>\n'
                '    <Setting name="ui_animation" value="60"/>\n'
                '    <SpeedThresholds name="3" min="10" max="77" preferred_fps="90"/>\n'
                '  </Setting>\n'
                '  <Setting id="1" strategy="4"/>\n'
                '  <Setting id="2" strategy="8"/>\n'
                '</HgmConfig>\n',
                encoding='utf-8',
            )
            subprocess.run(['sh', str(disp_sh), 'hgm', str(in_hgm), str(out_hgm)], check=True)
            hraw = out_hgm.read_text(encoding='utf-8')
            ET.fromstring(hraw)
            self.assertIn('<Param name="default_refreshrate_mode" value="2"/>', hraw)
            self.assertIn('<Ltpo name="switch" value="0"/>', hraw)
            self.assertNotIn('<Ltpo name="switch" value="1"/>', hraw)
            self.assertIn('<Setting id="2" strategy="12"/>', hraw)
            self.assertIn('<Setting id="-1" strategy="12">', hraw)
            self.assertIn('<Setting id="1" strategy="4"/>', hraw)
            self.assertIn('<Setting name="animation_idle_fps" value="120"/>', hraw)
            self.assertIn('<Setting name="ui_animation" value="120"/>', hraw)
            self.assertIn('preferred_fps="120"/>', hraw)
            self.assertIn('Strategy name="28"', hraw)

        # 5. Synthetic test of gen_sm8650_audio_cfg.sh (XiaoYi independent primary_input_voice_recognition route)
        aud_sh = HMOS7_DIR / 'gen_sm8650_audio_cfg.sh'
        subprocess.run(['sh', '-n', str(aud_sh)], check=True)
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            in_pol = tdp / 'audio_policy_config.xml'
            out_pol = tdp / 'audio_policy_out.xml'
            out_pol2 = tdp / 'audio_policy_out2.xml'
            out_strat = tdp / 'audio_source_strategy.xml'
            in_cc = tdp / 'audio_concurrency_config.xml'
            out_cc = tdp / 'audio_concurrency_out.xml'
            out_cc2 = tdp / 'audio_concurrency_out2.xml'
            in_pol.write_text(
                '<?xml version="1.0" encoding="utf-8"?>\n'
                '<audioPolicyConfiguration>\n'
                '    <adapters>\n'
                '        <adapter name="primary">\n'
                '            <pipes>\n'
                '                <pipe name="primary_input" role="input"/>\n'
                '                <pipe name="fast_input" role="input">\n'
                '                </pipe>\n'
                '            </pipes>\n'
                '            <devices>\n'
                '                <device name="Builtin_Mic_In" type="DEVICE_TYPE_MIC" pin="PIN_IN_MIC" role="input" supportPipes="primary_input,fast_input,primary_input_AI"/>\n'
                '            </devices>\n'
                '        </adapter>\n'
                '    </adapters>\n'
                '</audioPolicyConfiguration>\n',
                encoding='utf-8',
            )
            subprocess.run(['sh', str(aud_sh), 'policy', str(in_pol), str(out_pol)], check=True)
            praw = out_pol.read_text(encoding='utf-8')
            ptree = ET.fromstring(praw)
            ai_pipes = [p for p in ptree.findall('.//pipe') if p.attrib.get('name') == 'primary_input_AI']
            vr_pipes = [p for p in ptree.findall('.//pipe') if p.attrib.get('name') == 'primary_input_voice_recognition']
            self.assertEqual(len(ai_pipes), 1)
            self.assertEqual(len(vr_pipes), 1)
            self.assertIn('moduleName="Built_in_ai"', praw)
            self.assertIn('value="AUDIO_INPUT_FLAG_AI"', praw)
            self.assertIn('moduleName="Built_in_voice_recognition"', praw)
            self.assertIn('value="AUDIO_INPUT_FLAG_VOICE_RECOGNITION"', praw)
            self.assertIn('supportPipes="primary_input,fast_input,primary_input_AI,primary_input_voice_recognition"', praw)
            self.assertIn('CH_LAYOUT_QUAD', praw)
            # Idempotency check
            subprocess.run(['sh', str(aud_sh), 'policy', str(out_pol), str(out_pol2)], check=True)
            self.assertEqual(out_pol2.read_text(encoding='utf-8'), praw)
            # Source strategy check
            subprocess.run(['sh', str(aud_sh), 'strategy', str(out_strat)], check=True)
            sraw = out_strat.read_text(encoding='utf-8')
            stree = ET.fromstring(sraw)
            self.assertEqual(stree.tag, 'audio_source_strategy')
            cfg = stree.find('audio_source_config')
            self.assertIsNotNone(cfg)
            st = cfg.find('sourceType')
            self.assertIsNotNone(st)
            self.assertEqual(st.attrib['source'], 'SOURCE_TYPE_VOICE_RECOGNITION')
            self.assertEqual(st.attrib['hdiSource'], 'SOURCE_TYPE_VOICE_RECOGNITION')
            it = st.find('item')
            self.assertIsNotNone(it)
            self.assertEqual(it.attrib['adapter'], 'primary')
            self.assertEqual(it.attrib['pipe'], 'primary_input_voice_recognition')
            self.assertEqual(it.attrib['audioFlag'], 'AUDIO_INPUT_FLAG_VOICE_RECOGNITION')
            self.assertEqual(it.attrib['priority'], '1')
            # Concurrency check
            in_cc.write_text(
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
                '<audioConcurrencyPolicy version="1.0">\n'
                '    <existingStream name="primary in">\n'
                '        <incomingStream name="primary in AI" action="play both"/>\n'
                '    </existingStream>\n'
                '</audioConcurrencyPolicy>\n',
                encoding='utf-8',
            )
            subprocess.run(['sh', str(aud_sh), 'concurrency', str(in_cc), str(out_cc)], check=True)
            craw = out_cc.read_text(encoding='utf-8')
            ctree = ET.fromstring(craw)
            ex_vr = [x for x in ctree.findall('existingStream') if x.attrib.get('name') == 'primary in voice recognition']
            self.assertEqual(len(ex_vr), 1)
            self.assertIn('<incomingStream name="primary in voice recognition" action="play both"/>', craw)
            self.assertIn('<incomingStream name="primary in voice recognition" action="mix"/>', craw)
            subprocess.run(['sh', str(aud_sh), 'concurrency', str(out_cc), str(out_cc2)], check=True)
            self.assertEqual(out_cc2.read_text(encoding='utf-8'), craw)

    def test_v43r19_camera_v12_torch_colorspace_and_codec_alignment(self):
        # 1. Camera HDI V1.2 service: SetFlashlight_V1_2, async callback list, color spaces, extend configs
        cam_host = (HMOS7_DIR / 'camera_host_v1.cpp').read_text(encoding='utf-8')
        for tok in (
            'class HoaCameraHostImpl : public CamV12::ICameraHost',
            'SetCallback_V1_2',
            'SetFlashlight_V1_2',
            'OpenCamera_V1_2',
            'GetStreamOperator_V1_2',
            'OnFlashlightStatus_V1_2',
            'OHOS_ABILITY_FLASH_AVAILABLE',
            'OHOS_ABILITY_FLASHLIGHT_ADJUST_SUPPORTED',
            'OHOS_ABILITY_AVAILABLE_COLOR_SPACES',
            '0x00230206',
            '0x00230201',
            'OHOS_ABILITY_AE_COMPENSATION_RANGE',
            'OHOS_STREAM_AVAILABLE_FORMATS',
            'OHOS_ABILITY_STREAM_AVAILABLE_EXTEND_CONFIGURATIONS',
            '{ 4160, 3120 }',
            '{ 4096, 1888 }',
            '{ 1088, 1088 }',
            '{ 2336, 1080 }',
            '{ 3840, 2160 }',
            'OHOS_CAMERA_TYPE_UNSPECIFIED',
            's.width_ > 8192 || s.height_ > 6144',
            'hostCbsV12_',
            'PruneDeadCallbacks',
        ):
            self.assertIn(tok, cam_host)
        self.assertNotIn('0, 100, maxZoomX100, -1,', cam_host)
        # 2. Halium camera bridge: PM8550 sysfs torch + multi-threaded client handler + resolution fallback
        cam_bridge = (HMOS7_DIR / 'hoa_camera_bridge.c').read_text(encoding='utf-8')
        for tok in (
            'hw_set_torch_sysfs',
            '/sys/class/leds/led:torch_0/brightness',
            '/sys/class/leds/led:torch_3/brightness',
            '/sys/class/leds/led:switch_0/brightness',
            'client_thread_main',
            'owns_camera',
        ):
            self.assertIn(tok, cam_bridge)
        # 3. Codec HCS: 2px alignment + 4096 maxHeight + valid block counts + canSwapWidthHeight + NV21 + full profiles
        hcs = HDF_V43_HCS.read_text(encoding='utf-8')
        self.assertNotIn('widthAlignment = 16;', hcs)
        self.assertNotIn('heightAlignment = 16;', hcs)
        self.assertNotIn('maxHeight = 2176;', hcs)
        self.assertNotIn('minBlockCount = 0xFFFFFFFF;', hcs)
        self.assertNotIn('maxBlockCount = 0xFFFFFFFF;', hcs)
        self.assertEqual(hcs.count('widthAlignment = 2;'), 4)
        self.assertEqual(hcs.count('heightAlignment = 2;'), 4)
        self.assertEqual(hcs.count('minBlockCount = 1;'), 4)
        self.assertEqual(hcs.count('maxBlockCount = 65536;'), 4)
        self.assertEqual(hcs.count('canSwapWidthHeight = true;'), 4)
        self.assertIn('supportPixelFmts = [24, 25, 20, 12];', hcs)
        self.assertIn('4096, 262144', hcs)
        # 4. QTI Gralloc 4 aligned scanlines + V1.0 OnCaptureStarted + real AOSP focal tag + OMX NV21 encoder
        for tok in (
            'DetectQtiAlignedScanlines',
            'Firing V1.0 OnCaptureStarted',
            'OHOS_CONTROL_CAMERA_TARGET_ZOOM_RATIO',
            'OHOS_CONTROL_SMOOTH_ZOOM_RATIOS',
            'OHOS_STATUS_CAMERA_CURRENT_ZOOM_RATIO',
            'hoa_encode_nv21_to_jpeg_ex',
            'ex->ExtraSet("dataStride"',
            'ex->ExtraSet("imageCount"',
            'ex->ExtraSet("dataRotation"',
            '{ 2512, 1080 }',
        ):
            self.assertIn(tok, cam_host)
        # Ensure 10-bit HDR BT2020_HLG is omitted from SDR NV21 color spaces so Video mode stays on YUV_420_SP
        self.assertNotIn('0x00240504, 0x', cam_host)
        # 5. QuickThumbnail (Photo save), Video SDR CameraProfiles.json, and Smooth Hardware ISP Zoom
        for tok in (
            'OHOS_ABILITY_STREAM_QUICK_THUMBNAIL_AVAILABLE',
            'EXTENDED_STREAM_INFO_QUICK_THUMBNAIL',
            'QuickThumb flushed',
            'ex->ExtraSet("imageId", imageId)',
            'ex->ExtraSet("captureTime", capTimeMs)',
            'ex->ExtraSet("localImageEnhanceFlag"',
            'ex->ExtraSet("cloudImageEnhanceFlag"',
            'ex->ExtraSet("burstSequenceId", static_cast<int32_t>(-1))',
            'OHOS_CAMERA_FORMAT_YCBCR_420_SP',
            '{ 60, 60, 60 }',
            'HCAM_CMD_SET_ZOOM',
            'desiredBridgeZoomX100_',
            'bridgeZoomApplied_',
            'SetSmoothZoomCurve',
            'readU32(2u * i)',
            'int pixelRotateDeg = 0',
            'bool swapStillDims = (stillRot == 90 || stillRot == 270)',
        ):
            self.assertIn(tok, cam_host)
        self.assertNotIn('ex->ExtraSet("burstSequenceId", static_cast<int32_t>(0))', cam_host)
        # Synthetic test of gen_sm8650_camera_cfg.sh (disables HDRVivid + strips 10-bit P010 keeping valid JSON)
        cam_sh = HMOS7_DIR / 'gen_sm8650_camera_cfg.sh'
        subprocess.run(['sh', '-n', str(cam_sh)], check=True)
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            in_cp = tdp / 'in_cam.json'
            out_cp = tdp / 'out_cam.json'
            out_cp2 = tdp / 'out_cam2.json'
            in_cp.write_text(
                '{\n'
                '  "videoProfiles": [\n'
                '    {\n'
                '      "profileWidth": 1920,\n'
                '      "profileHeight": 1080,\n'
                '      "format": [\n'
                '        "YUV_420_SP",\n'
                '        "YCBCR_P010",\n'
                '        "YCRCB_P010"\n'
                '      ]\n'
                '    }\n'
                '  ],\n'
                '  "metadata": {\n'
                '    "isSupportHDRVividFunction": true,\n'
                '    "burstMaxNum": 100\n'
                '  }\n'
                '}\n',
                encoding='utf-8',
            )
            subprocess.run(['sh', str(cam_sh), 'profiles', str(in_cp), str(out_cp)], check=True)
            cp_raw = out_cp.read_text(encoding='utf-8')
            cp_parsed = json.loads(cp_raw)
            self.assertEqual(cp_parsed['videoProfiles'][0]['format'], ['YUV_420_SP'])
            self.assertIs(cp_parsed['metadata']['isSupportHDRVividFunction'], False)
            self.assertEqual(cp_parsed['metadata']['burstMaxNum'], 100)
            subprocess.run(['sh', str(cam_sh), 'profiles', str(out_cp), str(out_cp2)], check=True)
            self.assertEqual(out_cp2.read_text(encoding='utf-8'), cp_raw)
        for tok in (
            'ANDROID_CONTROL_ZOOM_RATIO          = 0x01002Fu',
            'ANDROID_SCALER_CROP_REGION          = 0x0D0000u',
            'android_meta_clone_with_zoom',
            'HCAM_CMD_SET_ZOOM',
            'test_metadata_zoom_patch',
        ):
            self.assertIn(tok, cam_bridge)
        # 6. SM8650 tmpfs /lib symlink equivalence for official hdc shell (u:r:sh:s0)
        cil_src = (ROOT / 'tools/sm8650_port/dualboot/v43_hmos7_sm8650.cil').read_text(encoding='utf-8')
        self.assertIn('(allow sh_40 tmpfs (lnk_file (read getattr)))', cil_src)
        self.assertNotIn('0x00440504,', cam_host)
        for tok in (
            'ANDROID_FLASH_INFO_AVAILABLE        = 0x050000u',
            'ANDROID_LENS_FACING                 = 0x080005u',
            'ANDROID_LENS_INFO_FOCAL_LENGTHS     = 0x090002u',
            'ANDROID_SENSOR_ORIENTATION          = 0x0E000Eu',
            'ANDROID_SENSOR_INFO_ACTIVE_ARRAY    = 0x0F0000u',
            'ANDROID_INFO_SUPPORTED_BUF_MGR_VER  = 0x150002u',
        ):
            self.assertIn(tok, cam_bridge)
        buf7 = (HMOS7_DIR / 'hmos7_buffer_vdi_hybris.c').read_text(encoding='utf-8')
        self.assertIn('detect_qti_aligned_height', buf7)
        self.assertIn('dmabuf_max_fd_size', buf7)
        self.assertIn('HoaImagePlaneV12', buf7)
        self.assertIn('sizeof(HoaImagePlaneV12) == 16', buf7)
        self.assertIn('{ uv_off,      2u, stride, 0u }', buf7)
        omx7 = (HMOS7_DIR / 'hmos7_omx_vidc.c').read_text(encoding='utf-8')
        self.assertIn('detect_qti_aligned_scanlines', omx7)
        self.assertIn('OHOS_PIXEL_FMT_YCRCB_420_SP', omx7)
        self.assertIn('CODEC_HEVC_PROFILE_MAIN10', omx7)
        self.assertIn('find_annexb_csd_len', omx7)
        self.assertIn('OMX_BUFFERFLAG_CODECCONFIG', omx7)
        self.assertIn('encoder split CSD', omx7)
        self.assertIn('aligned_scl = align_up(c->height, 32u)', omx7)
        # 7. v43r20: cross-process YUV420 CM_ColorSpaceInfo metadata fallback (instant thumbnail),
        #    Rear Night JPEG direct-save (no QuickThumb), and Qualcomm Spectra ISP 3A/FPS forwarding
        self.assertIn('kDefaultYuvColorSpace', buf7)
        self.assertIn('handle->format == 35 || handle->format == 36', buf7)
        self.assertIn('bool useJpeg = t.encodeJpeg || (t.thumbSurface == nullptr)', cam_host)
        self.assertIn('Extract3AFromMetaVec', cam_host)
        self.assertIn('HCAM_CMD_SET_3A', cam_host)
        self.assertIn('HCAM_CMD_SET_3A', cam_bridge)
        self.assertIn('android_meta_clone_with_controls', cam_bridge)
        self.assertIn('ANDROID_CONTROL_AF_REGIONS', cam_bridge)
        self.assertIn('ANDROID_CONTROL_AE_TARGET_FPS_RANGE', cam_bridge)

    def test_v43r21_vulkan_graphics_and_standby_power_opt(self):
        # 1. Adreno 750 Vulkan 1.3 ICD: static RO .text ARM64 CFI trampoline table +
        #    safe CLONE_HANDLE AHardwareBuffer wrap + liboniro_buffer_vdi format match
        vk_src = (ROOT / 'tools/sm8650_port/hmos6_waffle/hmos6_vulkan_adreno.c').read_text(encoding='utf-8')
        for tok in (
            'MAX_VK_TRAMPOLINES 1024u',
            'hoa_vk_tramp_table',
            'hint #34',
            'wrap_vk_trampoline',
            'HOA_AHB_METHOD_CLONE 3',
            '/system/lib64/platformsdk/libnative_buffer.so',
            'ohos_bh_pixel_stride',
            'shim_vkGetPhysicalDeviceImageFormatProperties2',
            'shim_vkCreateSamplerYcbcrConversion',
            'MAX_IMPORTED_IMGS 1024',
            'MAX_IMPORTED_MEMS 1024',
        ):
            self.assertIn(tok, vk_src)
        self.assertIn('g_gralloc_release(imported, 0', vk_src)
        self.assertNotIn('g_gralloc_release(imported, 1)', vk_src)

        # 2. RoundCornerDisplay mask disabled cleanly on OnePlus 12 1440x3168 panel
        disp_sh = HMOS7_DIR / 'gen_sm8650_display_cfg.sh'
        with tempfile.TemporaryDirectory() as td:
            in_rcd = Path(td) / 'rcd_in.xml'
            out_rcd = Path(td) / 'rcd_out.xml'
            in_rcd.write_text(
                '<?xml version="1.0"?>\n<RoundCornerDisplay>\n'
                '  <LCD Support="true" RoundCornerSize="110"/>\n'
                '</RoundCornerDisplay>\n',
                encoding='utf-8',
            )
            subprocess.run(['sh', str(disp_sh), 'rcd', str(in_rcd), str(out_rcd)], check=True)
            rcd_txt = out_rcd.read_text(encoding='utf-8')
            self.assertIn('Support="false"', rcd_txt)
            self.assertNotIn('Support="true"', rcd_txt)

        # 3. Thermal HDI tracing path + thermal.para log disable (zero 5s disk error storm)
        therm_sh = (HMOS7_DIR / 'gen_sm8650_thermal_xml.sh').read_text(encoding='utf-8')
        self.assertIn('outpath="/data/vendor/log/thermal/thermal-log"', therm_sh)
        sys.path.insert(0, str(ROOT / 'tools/sm8650_port/harmonyboot'))
        import build_v43 as b43
        init_sh = b43.v43_hmos_init_script('prod').decode()
        self.assertIn('gen_sm8650_display_cfg.sh rcd', init_sh)
        self.assertIn('/root/vendor/etc/param/thermal.para', init_sh)
        self.assertIn('persist.thermal.log.enable=false', init_sh)

        # 4. Event-driven zero-idle-wakeup Halium bridges & 30s battery netlink fallback
        ril_src = (HMOS7_DIR / 'hoa_ril_bridge.c').read_text(encoding='utf-8')
        cam_src = (HMOS7_DIR / 'hoa_camera_bridge.c').read_text(encoding='utf-8')
        bt_src = (HMOS7_DIR / 'hoa_bt_bridge.c').read_text(encoding='utf-8')
        batt_src = (HMOS7_DIR / 'battery_service_v2.cpp').read_text(encoding='utf-8')
        self.assertIn('qmi_rx_wake', ril_src)
        self.assertNotIn('poll(pfds, 1, 200)', ril_src)
        self.assertEqual(cam_src.count('int prc = poll(&pfd, 1, -1);'), 2)
        self.assertNotIn('int prc = poll(&pfd, 1, 500);', cam_src)
        self.assertIn('hoa_bt_wake_server', bt_src)
        self.assertIn('poll(pfds, 2, -1)', bt_src)
        self.assertIn('poll(&pfd, 1, 30000)', batt_src)

    def test_v43r22_true_hdr_pipeline(self):
        # 1. Display Buffer VDI: native QTI Gralloc 4 HDR allocation for 10-bit / FP16 / P010
        buf_src = (HMOS7_DIR / 'hmos7_buffer_vdi_hybris.c').read_text(encoding='utf-8')
        for tok in (
            'HOA_HAL_FMT_RGBA_FP16       0x16',
            'HOA_HAL_FMT_RGBA_1010102    0x2b',
            'HOA_HAL_FMT_YCBCR_P010      0x36',
            'alloc_hdr_buffer_native',
            'hybris_gralloc_allocate',
            'const uint32_t kPtrSlots = 4u;',
            '(handle->format == HOA_PIXEL_FMT_RGBA16_FLOAT) ? 8u : 4u',
        ):
            self.assertIn(tok, buf_src)

        # 2. Adreno 750 Vulkan ICD: 10-bit RGBA_1010102 & P010 HAL format + bpp mapping
        vk_src = (ROOT / 'tools/sm8650_port/hmos6_waffle/hmos6_vulkan_adreno.c').read_text(encoding='utf-8')
        for tok in (
            'case 34: return 0x2b;',
            'case 35: return 0x36;',
            'case 36: return 0x36;',
            'case 11: case 12: case 20: case 34: return 4;',
            'case 21: case 22: case 35: case 36: return 2;',
        ):
            self.assertIn(tok, vk_src)

        # 3. Display Composer VDI: Bionic Composer 3 Display + Layer HDR bridge,
        #    16-bit backlight (0..65535), PerFrame HDR luminance keys, sole-layer 10-bit mirror
        cmp_src = (HMOS7_DIR / 'hmos7_composer_vdi_hybris.c').read_text(encoding='utf-8')
        for tok in (
            '_ZN4OHOS3HDI7DISPLAY21HybrisComposerVdiImpl10GetDisplayEj',
            '_ZN4OHOS3HDI7DISPLAY21HybrisComposerVdiImpl8GetLayerEjj',
            '_ZNK7android4HWC24impl7Display13getColorModesE',
            '_ZN7android4HWC24impl7Display12setColorModeE',
            '_ZNK7android4HWC24impl7Display18getHdrCapabilitiesE',
            '_ZN7android4HWC24impl7Display15setClientTargetE',
            '_ZN7android4HWC24impl5Layer9setBufferE',
            '_ZN7android4HWC24impl5Layer12setDataspaceE',
            '_ZN7android4HWC24impl5Layer13setBrightnessEf',
            '_ZN7android4HWC24impl7Display17setColorTransformE',
            'hoa_sdr_ratio_to_linear',
            'set_display_color_scale_locked',
            'scan_sdr_dimming_locked',
            'HOA_HAL_FMT_RGBA_1010102        0x2b',
            'HOA_HAL_FMT_RGBA_FP16           0x16',
            'HOA_HAL_FMT_YCBCR_P010          0x36',
            'HOA_ANDROID_DS_DISPLAY_P3       0x088a0000',
            'HOA_ANDROID_DS_BT2020_PQ        0x09c60000',
            'HOA_ANDROID_DS_BT2020_HLG       0x0a060000',
            'HOA_ANDROID_DS_V0_SCRGB         0x18810000',
            'write_backlight_16bit_locked',
            'hmos7_level16_to_nits',
            'map_level16_to_aa545_hw',
            'HOA_AA545_SDR_MAX_HW      3332u',
            'dataspace == HOA_ANDROID_DS_V0_SCRGB',
            '/sys/class/backlight/panel0-backlight/brightness',
            '"SDRBrightnessRatio"',
            '"BrightnessNit"',
            '"SDRBrightnessNit"',
            'update_sole_hdr_clone_locked',
            'set_layer_buffer_bionic_locked',
            'set_client_target_bionic_locked',
        ):
            self.assertIn(tok, cmp_src)
        # Ensure unconditional 16-bit backlight scaling (no discontinuous <=255 8-bit jump)
        self.assertNotIn('if (level > 255u)', cmp_src)

        # 4. build_v43.py compiles dedicated hmos7_composer_vdi_hybris.c source
        b43_src = (ROOT / 'tools/sm8650_port/harmonyboot/build_v43.py').read_text(encoding='utf-8')
        self.assertIn('hmos7_composer_vdi_hybris.c', b43_src)
        self.assertIn('const.display.hdr_picture_support=true', b43_src)
        self.assertIn('persist.sys.graphic.hdrimage.enabled=1', b43_src)
        self.assertIn('persist.sys.graphic.hdrvideo.enabled=1', b43_src)
        self.assertIn('persist.rosen.heterogeneous.hdr.enabled=0', b43_src)
        self.assertIn('/root/dev/hoa_shm/hoa_buf_meta_v1', b43_src)
        self.assertIn('/root/data/service/el1/public/videoprocessingservice', b43_src)

        # 5. Round 7 regressions: Vulkan Recent Tasks AHB wrapping, unlock backlight guard,
        #    cross-process QTI4 shm metadata, Adreno OpenCL 3.0 + DMA-BUF 0x2067 + headless EGL
        for tok in (
            'VK_STRUCTURE_TYPE_MEMORY_DEDICATED_ALLOCATE_INFO',
            'VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT',
            'wrap_ohos_nb_as_ahb',
            'HOA_GB_WRAP_HANDLE',
        ):
            self.assertIn(tok, vk_src)
        for tok in (
            'g_wake_bl_guard_frames',
            'read_backlight_actual_locked',
        ):
            self.assertIn(tok, cmp_src)
        for tok in (
            '/dev/hoa_shm/hoa_buf_meta_v1',
            'QTI4',
            'HOA_OPENCL_ACTIVE',
            'HAL_PIXEL_FORMAT_BLOB',
            'init_gralloc_once',
            'ensure_gralloc_loaded',
            'ensure_inner_loaded',
        ):
            self.assertIn(tok, buf_src)
        # Ensure CreateDisplayBufferVdi() never eagerly loads liboniro_buffer_vdi.z.so or
        # libgralloc.z.so (prevents ArkWeb/Browser CompositorGpuTh libq.z.so re-entry SIGSEGV)
        cb_start = buf_src.index('EXPORT void *CreateDisplayBufferVdi(void)')
        cb_end = buf_src.index('EXPORT void DestroyDisplayBufferVdi', cb_start)
        self.assertNotIn('init_backend_once', buf_src[cb_start:cb_end])
        self.assertNotIn('g_create_inner', buf_src[cb_start:cb_end])
        self.assertNotIn('HYBRIS_GRALLOC_PATH', buf_src[cb_start:cb_end])
        hvgr_src = (ROOT / 'tools/sm8650_port/hmos6_waffle/hmos6_libhvgr_adreno.c').read_text(encoding='utf-8')
        for tok in (
            'clCreateBufferWithProperties',
            'clImportMemoryARM',
            '0x2067',
            'kHoaHdrComposeClSrc',
            'kernelHDRComposeVividLinear',
            'kernelDownscaleCalCurve',
            'hoa_safe_pow',
            'init_headless_adreno_egl',
            'hoa_gl_tramp_table',
            'hint #38',
            'hoa_headless_create_egl_image_ohos',
            'hoa_hl_glGetIntegerv',
            'hoa_hl_glProgramBinary',
            'EGL_NATIVE_BUFFER_OHOS',
        ):
            self.assertIn(tok, hvgr_src)
        # Ensure libhvgr_v200.so never links libGLESv2.z.so (avoids duplicate hybris Bionic linker)
        self.assertNotIn("expected_needed=['libGLESv2.z.so'", b43_src)
        cil_src = (ROOT / 'tools/sm8650_port/dualboot/v43_hmos7_sm8650.cil').read_text(encoding='utf-8')
        for tok in (
            'video_processing_service_40',
            '(allow video_processing_service_40 data_file_40 (dir (search getattr)))',
            '(allow video_processing_service_40 data_service_el1_file_40',
            '(allow hoa_sm8650_gpu_domain dev_shm_40',
        ):
            self.assertIn(tok, cil_src)

    def test_v43r23_auto_brightness_and_display_engine_color_controls(self):
        """Regression guard for early-boot ALS catalog (Auto Brightness) and
        zero-CFI DisplayEngine V1.1 HDI + HWC2 color mode / color temp bridge."""
        # 1. Early static SM8650 hardware sensor catalog (prevents powermgr latching isSupport=0)
        sns_src = (HMOS7_DIR / 'sensor_vdi_sm8650.cpp').read_text(encoding='utf-8')
        for tok in (
            'PopulateStaticCatalogLocked',
            'tcs3720 Light Sensor Non-wakeup',
            'tcs3720 Proximity Wakeup',
            'tcs3449 Rear Light Non-wakeup',
            'queued early enable for ohos=',
            'it->second.androidHandle < 0',
        ):
            self.assertIn(tok, sns_src)

        # 2. DisplayEngine V1.1 zero-CFI HDI service + build script
        de_src = (HMOS7_DIR / 'display_engine_wrapper_service_v11.cpp').read_text(encoding='utf-8')
        for tok in (
            'DisplayEngineWrapperImplGetInstance',
            'HoaComposerSetXccMatrix',
            'HoaComposerSetColorModeEnhance',
            'HoaComposerSetEyeProtect',
            'HoaComposerGetDisplayInfo',
            'MODE_BIT_COLOR_ENHANCE',
            'MODE_BIT_EYE_PROTECT',
            'TAG_EYESHIELD_ENABLE',
            'RTLD_NOLOAD',
            'FEATURE_GMP',
            'FEATURE_XCC',
            'FEATURE_PANEL_INFO',
            '310_C08_ALN_6_82__CMD_TFT_1260_x_2720',
            'TAG_DIMMING_WRAPPER',
            'TAG_MULTI_MODE_TLV',
            'NormXccCoeff',
            'ApplyXccPayload',
            'ApplyGmpPayload',
        ):
            self.assertIn(tok, de_src)
        de_sh = (HMOS7_DIR / 'build_displayengine11.sh').read_text(encoding='utf-8')
        self.assertIn('libdisplay_engine_wrapper_service_1.1.z.so', de_sh)
        self.assertIn('GetHardwareEffectExt', de_sh)
        self.assertIn('" 240 "', de_sh)

        # 3. Composer VDI composes SDR dimming * XCC * Vivid color mode without clobbering HDR
        cmp_src = (HMOS7_DIR / 'hmos7_composer_vdi_hybris.c').read_text(encoding='utf-8')
        for tok in (
            'build_composed_color_mat16_locked',
            'apply_display_color_mode_locked',
            'EXPORT int32_t HoaComposerSetXccMatrix',
            'EXPORT int32_t HoaComposerSetColorModeEnhance',
            'EXPORT int32_t HoaComposerGetDisplayInfo',
            'g_color_mode_enhance',
            'g_xcc_active',
        ):
            self.assertIn(tok, cmp_src)

        # 4. HDF config, SELinux CIL, and build_v43.py wiring
        hcs = HDF_V43_HCS.read_text(encoding='utf-8')
        self.assertIn('displayengine_device :: device', hcs)
        self.assertIn('moduleName = "libdisplayengine_driver.z.so";', hcs)
        self.assertIn('serviceName = "display_engine_wrapper_service";', hcs)
        cil = V43_CIL.read_text(encoding='utf-8')
        self.assertIn('(allow composer_host_40 hdf_displayengine_service (hdf_devmgr_class (add)))', cil)
        b43_src = (ROOT / 'tools/sm8650_port/harmonyboot/build_v43.py').read_text(encoding='utf-8')
        self.assertIn('libdisplay_engine_wrapper_service_1.1.z.so', b43_src)
        self.assertIn('HoaComposerSetXccMatrix', b43_src)
        self.assertIn('HoaComposerSetColorModeEnhance', b43_src)

    def test_v43r24_sm8650_perf_sched_perfgenius_and_render_hotpath(self):
        """Regression guard for SM8650 WALT/UAG scheduler & bus_dcvs tuning,
        zero-CFI Perfgenius V1.0 HDI boost bridge, and per-slot GraphicBuffer /
        Vulkan AHB usage hot-path caches."""
        # 1. SM8650 runtime tuner releases stuck sched_boost=1, disables core_ctl CPU
        #    pausing, switches to WALT/UAG (0 us up / 8000 us down), initializes
        #    DDR/LLCC/UBWCP bus_dcvs, configures Adreno 750 + full cgroup tree.
        perf_sh = (HMOS7_DIR / 'tune_sm8650_perf.sh').read_text(encoding='utf-8')
        for tok in (
            'w /proc/sys/walt/sched_boost 0',
            'w "/sys/devices/system/cpu/${c}/core_ctl/enable" 0',
            'w /proc/sys/walt/sched_sbt_pause_cpus 0x00',
            'w "${pdir}/scaling_governor" walt',
            'w "${pdir}/scaling_governor" uag',
            'w "${pdir}/uag/up_rate_limit_us" 0',
            'w "${pdir}/uag/down_rate_limit_us" 8000',
            'input_boost_freq',
            'bwmon-ddr',
            'bwmon-llcc',
            'bwmon-ubwcp',
            '2086 5931 7980 10437 12157 14060 16113',
            'w "$kgsl/default_pwrlevel" 6',
            'w "$kgsl/idle_timer" 120',
            'ctask-background',
            'set_cpuset_locked "$cg_root/cpuset/$g/cpuset.cpus" "0-1"',
            'set_cpuset_locked "$cg_root/cpuset/$g/cpuset.cpus" "0-1,5-6"',
            'set_cpuset_locked "$cg_root/cpuset/$g/cpuset.cpus" "2-4,7"',
            'w "$cg_root/cpuctl/graphic-high/cpu.uclamp.min" 45',
            'w "$cg_root/cpuctl/graphic-high/cpu.uclamp.latency_sensitive" 1',
            'w "$cg_root/cpuctl/$g/cpu.uclamp.max" 75',
            'vendor.qti.hardware.display.composer-service',
            '/bin/hoa_rt_tune',
            'chown 0:1000 "$node"',
        ):
            self.assertIn(tok, perf_sh)

        # 2. Pure Apache-2.0 zero-CFI Perfgenius V1.0 HDI service + GMU min_pwrlevel
        pg_src = (HMOS7_DIR / 'perfgenius_service_v10.cpp').read_text(encoding='utf-8')
        for tok in (
            'PerfgeniusImplGetInstance',
            'PerfCmdHandle',
            'RES_LIT_CPU_MIN',
            'RES_MID_CPU_MIN',
            'RES_BIG_CPU_MIN',
            'RES_GPU_MIN',
            'RES_DDR_MIN',
            'RES_L3C_MIN',
            'RES_IPA_POWER',
            'RES_CG_TOP_APP',
            'RES_CG_GRAPHIC_HI',
            '/sys/class/kgsl/kgsl-3d0/min_pwrlevel',
            '/sys/class/kgsl/kgsl-3d0/devfreq/min_freq',
            '/sys/devices/system/cpu/bus_dcvs/DDR/boost_freq',
            '/dev/cpuctl/top-app/cpu.uclamp.min',
            'MapKirinGpuBoostToAdrenoHz',
            'ReconcileGpuAndBusLocked',
            'FreqToGpuPwrLevel',
            'powerStatus:powerMode',
        ):
            self.assertIn(tok, pg_src)
        pg_sh = (HMOS7_DIR / 'build_perfgenius10.sh').read_text(encoding='utf-8')
        self.assertIn('libperfgenius_service_1.0.z.so', pg_sh)
        self.assertIn('" 280 "', pg_sh)

        # 3. Composer VDI per-slot GraphicBuffer cache (dmabuf st_ino verified),
        #    SetDisplayModeAsync 120 Hz mode cache, persistent NO_FENCE singleton,
        #    and persistent backlight pwrite fd
        cmp_src = (HMOS7_DIR / 'hmos7_composer_vdi_hybris.c').read_text(encoding='utf-8')
        for tok in (
            'HoaGbSlotCache',
            'get_or_create_cached_gb_locked',
            'release_gb_cache_slot_locked',
            'st.st_ino',
            'get_no_fence_locked',
            'g_mode_cache_valid',
            'g_cached_period_ns',
            'g_bl_fd',
            'pwrite(g_bl_fd',
            '__android_log_set_minimum_priority',
            'if (g_color_mode_enhance == norm && g_applied_ct_valid',
            'if (g_eye_protect_enable == norm_en && g_eye_protect_level == norm_lv',
        ):
            self.assertIn(tok, cmp_src)

        # 3b. Buffer VDI client FreeMem DMA-BUF fd-close + free(mh) + allocator lock
        buf_src = (HMOS7_DIR / 'hmos7_buffer_vdi_hybris.c').read_text(encoding='utf-8')
        for tok in (
            'close(mh->fd);',
            'close(mh->reserve[i]);',
            'free(mh);',
            'g_alloc_call_lock',
            'hoa_buf_warm_musl_tls',
        ):
            self.assertIn(tok, buf_src)

        # 4. Vulkan ICD & EGL bridge liblog silencing, learned AHB cache, delta VkPipelineCache
        vk_src = (ROOT / 'tools/sm8650_port/hmos6_waffle/hmos6_vulkan_adreno.c').read_text(encoding='utf-8')
        for tok in (
            'HoaUsageHint',
            's_hints',
            'cached_usage',
            'HOA_PCACHE_MAGIC',
            'HOA_RS_PCACHE_PATH',
            'hoa_validate_vk_pcache_payload',
            'hoa_pcache_sync_worker',
            'last_synced_pcache_len',
            '__android_log_set_minimum_priority',
            'shim_vkCreatePipelineCache',
            'shim_vkGetPipelineCacheData',
            'shim_vkCreateGraphicsPipelines',
            'shim_vkCreateComputePipelines',
            'g_dev_pcache_rwlocks',
        ):
            self.assertIn(tok, vk_src)
        egl_src = (ROOT / 'tools/sm8650_port/hmos6_waffle/hmos6_libhvgr_adreno.c').read_text(encoding='utf-8')
        self.assertIn('hoa_silence_bionic_liblog', egl_src)
        self.assertIn('__android_log_set_minimum_priority', egl_src)

        # 5. Zero-CFI chipset_vsync stub, resource_schedule_service CAP_SYS_NICE, HDF & CIL wiring
        vs_src = (HMOS7_DIR / 'chipset_vsync_stub.c').read_text(encoding='utf-8')
        self.assertIn('InitChipsetVsyncImpl', vs_src)
        self.assertIn('SetVsyncImpl', vs_src)
        hcs = HDF_V43_HCS.read_text(encoding='utf-8')
        self.assertIn('hostName = "perfgenius_host";', hcs)
        self.assertIn('moduleName = "libperfgenius_driver.z.so";', hcs)
        self.assertIn('serviceName = "perfgenius_service";', hcs)
        cil = V43_CIL.read_text(encoding='utf-8')
        self.assertIn('(allow hoa_halium_all sysfs_attr (file (setattr)))', cil)
        self.assertIn('(allow hoa_halium_all cgroup_40 (file (ioctl read write getattr setattr open)))', cil)
        self.assertIn('(allow resource_schedule_service_40 perfgenius_host_40 (binder (call transfer)))', cil)
        self.assertIn('(allow perfgenius_host_40 sysfs_devices_system_cpu_40 (dir (search read getattr open)))', cil)
        self.assertIn('(dontaudit hoa_sm8650_gpu_domain dev_socket_file_40 (dir (search)))', cil)
        self.assertIn('(allow halium_domain render_service_40 (process (getsched setsched)))', cil)
        self.assertIn('(allow halium_domain kernel_40 (process (getsched setsched)))', cil)
        b43_src = (ROOT / 'tools/sm8650_port/harmonyboot/build_v43.py').read_text(encoding='utf-8')
        self.assertIn('libperfgenius_service_1.0.z.so', b43_src)
        self.assertIn('libchipset_vsync.z.so', b43_src)
        self.assertIn('v43_ressched_sys_nice_bound=ok', b43_src)
        self.assertIn('restorecon /data/service/el1/public/shader_cache', b43_src)
        self.assertIn('tune_sm8650_perf.sh', b43_src)
        self.assertIn('"name": "perfgenius_host"', b43_src)

    def test_v43r25_bg_fixes_appgallery_para_front_camera_and_handsfree_reboot_invariants(self):
        sys.path.insert(0, str(ROOT / 'tools/sm8650_port/harmonyboot'))
        import build_v43 as b43

        # 1. TASK-02: Background service fixes + BMS batterycare tags
        bg_sh = HMOS7_DIR / 'gen_sm8650_bg_fixes.sh'
        self.assertTrue(bg_sh.is_file())
        subprocess.run(['sh', '-n', str(bg_sh)], check=True)
        bg_txt = bg_sh.read_text(encoding='utf-8')
        for tok in ('mediacv', 'plugin_bundle', 'xpower_cfg', 'ressched_profile', 'tagsched_xml', 'freezer'):
            self.assertIn(tok, bg_txt)
        bms_txt = (HMOS7_DIR / 'bms_oplus_chg.c').read_text(encoding='utf-8')
        for tok in ('batt_status', 'batt_removed', 'battery_sn', 'ichg_limit', 'battery_online_sop'):
            self.assertIn(tok, bms_txt)

        # 2. TASK-03: AppGallery 14700101 ohos.boot.minisys.mode=normal & regional sys_para helper
        para_sh = HMOS7_DIR / 'gen_sm8650_sys_para.sh'
        self.assertTrue(para_sh.is_file())
        subprocess.run(['sh', '-n', str(para_sh)], check=True)
        self.assertIn('ohos.boot.minisys.mode', para_sh.read_text(encoding='utf-8'))

        # 3. TASK-06: Front camera dual-namespace libhybris guard, selfie mirror/270deg, & flash-capture
        hvgr_txt = (ROOT / 'tools/sm8650_port/hmos6_waffle/hmos6_libhvgr_adreno.c').read_text(encoding='utf-8')
        self.assertIn('RTLD_NOLOAD', hvgr_txt)
        cam_cpp = (HMOS7_DIR / 'camera_host_v1.cpp').read_text(encoding='utf-8')
        for tok in ('OHOS_CONTROL_CAPTURE_MIRROR_SUPPORTED', 'OHOS_CONTROL_CAPTURE_MIRROR',
                    'OHOS_ABILITY_LCD_FLASH', 'mirrorHorizontal'):
            self.assertIn(tok, cam_cpp)
        cam_br = (HMOS7_DIR / 'hoa_camera_bridge.c').read_text(encoding='utf-8')
        self.assertIn('HCAM_3A_FLAG_FLASH_MODE', cam_br)

        # 4. TASK-10: Hands-free reboot-to-HMOS7 helper + SELinux/DAC chain
        reb_sh = HMOS7_DIR / 'hoa_reboot_os.sh'
        self.assertTrue(reb_sh.is_file())
        subprocess.run(['sh', '-n', str(reb_sh)], check=True)
        cil = V43_CIL.read_text(encoding='utf-8')
        self.assertIn('(allow sh_40 data_vendor_40 (dir (search getattr)))', cil)
        self.assertIn('(allow sh_40 vendor_bin_file_40 (file (read getattr map execute execute_no_trans open)))', cil)
        self.assertIn('(dontaudit camera_host sa_aps_manager (samgr_class (get)))', cil)
        for mode in ('prod', 'diag'):
            sc = b43.v43_hmos_init_script(mode).decode()
            self.assertIn('v43_vndbin_reboot_switch_overlay=ok', sc)
            self.assertIn('v43r25_bg_fixes_bound=ok', sc)
            self.assertIn('/bin/gen_sm8650_sys_para.sh hw_defaults', sc)
            self.assertIn('"mkdir /data/vendor 0771 root root"', sc)

    def test_v43r26_passthrough_hybris_gralloc_egl_and_video_usage_invariants(self):
        """Regression guard for Weather 3D/MapRender + System Update (OUC) video RS crash.

        1. /chip_prod/lib64/passthrough (cp_pass) exposes relative symlinks to all 12
           libhybris helper DSOs so musl passthrough namespace resolves transitive
           DT_NEEDED (libhybris-common.z.so, libui.z.so, libhardware.z.so, etc.) cleanly
           for both vulkan.hvgr_v200.so and libhvgr_v200.so, while NEVER duplicating them
           into vnd_ind (/vendor/lib64/passthrough/indirect -> single libq.z.so invariant).
        2. Vulkan ICD loads libhybris-common.z.so & libgralloc.z.so by SONAME first,
           never feeds an unimported raw native_handle_t to vulkan.adreno.so, includes
           liboniro_buffer_vdi's 0xb22ULL video/YUV usage in wrap_ohos_nb_as_ahb(), and
           always enables VK_ANDROID_native_buffer when VK_KHR_swapchain is requested.
        3. libhvgr_v200.so checks & loads by SONAME first in hoa_dlopen_in_vendor_ns()
           and includes 0xb22ULL in headless AHB usage_ladder.
        """
        sys.path.insert(0, str(ROOT / 'tools/sm8650_port/harmonyboot'))
        import build_v43 as b43

        hybris_syms = (
            'libhybris-common.z.so',
            'libhybris-platformcommon.z.so',
            'libgralloc.z.so',
            'libui.z.so',
            'libhardware.z.so',
            'libsync.z.so',
            'libhwc2.z.so',
            'libEGL.z.so',
            'libGLESv2.z.so',
            'libGLESv1_CM.z.so',
            'libeglplatform_ohos.z.so',
            'libhmos6_hybris_env.so',
        )
        for mode in ('prod', 'diag'):
            sc = b43.v43_hmos_init_script(mode).decode()
            self.assertIn('ln -s "../hybris/${hso}" "/root/tmp/.hoa_xattr/cp_pass/${hso}"', sc)
            for hso in hybris_syms:
                self.assertIn(hso, sc)
            # Single-libq invariant: hybris helpers must NOT be placed in passthrough/indirect
            self.assertNotIn('/vnd_ind/libhybris-common.z.so', sc)
            self.assertNotIn('/vnd_ind/libgralloc.z.so', sc)
            self.assertNotIn('/vnd_ind/libEGL.z.so', sc)

        vk_src = (ROOT / 'tools/sm8650_port/hmos6_waffle/hmos6_vulkan_adreno.c').read_text(encoding='utf-8')
        self.assertIn('dlopen("libhybris-common.z.so", RTLD_NOW | RTLD_GLOBAL)', vk_src)
        self.assertIn('dlopen("libgralloc.z.so", RTLD_NOW | RTLD_LOCAL)', vk_src)
        self.assertIn('0xb22ULL', vk_src)
        self.assertIn('import_nh refused: g_gralloc_import is NULL', vk_src)
        # Ensure import_native_handle_from_ohos_bh never returns unimported raw handle
        imp_start = vk_src.index('import_native_handle_from_ohos_bh(')
        imp_end = vk_src.index('static void free_imported_handle(', imp_start)
        imp_body = vk_src[imp_start:imp_end]
        self.assertNotIn('return raw;', imp_body)
        self.assertIn('return NULL;', imp_body)
        # Ensure VK_KHR_swapchain enables VK_ANDROID_native_buffer
        dev_start = vk_src.index('static VkResult shim_vkCreateDevice(')
        dev_end = vk_src.index('VkResult res = g_real_create_device(', dev_start)
        dev_body = vk_src[dev_start:dev_end]
        sc_pos = dev_body.index('strcmp(e, "VK_KHR_swapchain") == 0')
        self.assertIn('VK_ANDROID_native_buffer', dev_body[sc_pos:sc_pos + 500])

        hvgr_src = (ROOT / 'tools/sm8650_port/hmos6_waffle/hmos6_libhvgr_adreno.c').read_text(encoding='utf-8')
        self.assertIn('dlopen("libhybris-common.z.so", RTLD_NOLOAD | RTLD_LAZY)', hvgr_src)
        self.assertIn('p_open(&vns, "libhybris-common.z.so", RTLD_NOLOAD | RTLD_LAZY)', hvgr_src)
        self.assertIn('dlopen(soname, flags)', hvgr_src)
        self.assertIn('0xb22ULL', hvgr_src)

        # Match stock vendor vulkan.hvgr_v200.so DF_1_NODELETE (0x8): prevent dlclose()
        # from unmapping active CFI trampolines / pcache worker / Adreno HAL singleton.
        b42_src = (ROOT / 'tools/sm8650_port/harmonyboot/build_v42.py').read_text(encoding='utf-8')
        self.assertIn('-Wl,-z,nodelete', b42_src)
        self.assertIn("b40.check('NODELETE' in dyn", b42_src)
        b43_src = (ROOT / 'tools/sm8650_port/harmonyboot/build_v43.py').read_text(encoding='utf-8')
        self.assertGreaterEqual(b43_src.count('nodelete=True'), 2)

    def test_v43r27_sm8650_perf_dmabuf_rt_and_cpuset_invariants(self):
        """Regression guard for SM8650 120 Hz smoothness + 9.46 GB DMA-BUF leak fix."""
        sys.path.insert(0, str(ROOT / 'tools/sm8650_port/harmonyboot'))
        import build_v43 as b43

        # 1. Host unit test for static ARM64 RT/affinity tuner (hoa_rt_tune.c)
        rt_src = HMOS7_DIR / 'hoa_rt_tune.c'
        self.assertTrue(rt_src.is_file())
        with tempfile.TemporaryDirectory() as td:
            bin_path = Path(td) / 'test_hoa_rt_tune'
            subprocess.run([
                'cc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
                '-DHOA_RT_TUNE_HOST_TEST', str(rt_src), '-o', str(bin_path),
            ], check=True)
            r = subprocess.run([str(bin_path)], capture_output=True, text=True, check=True)
            self.assertIn('HOA_RT_TUNE_HOST_TEST_PASS', r.stdout)

        # 2. tune_sm8650_perf.sh syntax, Gold+Prime 2-4,7 cpuset lock, cpu.shares, hoa_rt_tune
        perf_sh = HMOS7_DIR / 'tune_sm8650_perf.sh'
        subprocess.run(['sh', '-n', str(perf_sh)], check=True)
        perf_txt = perf_sh.read_text(encoding='utf-8')
        for tok in (
            'set_cpuset_locked "$cg_root/cpuset/$g/cpuset.cpus" "2-4,7"',
            'set_cpuset_locked "$cg_root/cpuset/$g/cpuset.cpus" "0-1,5-6"',
            'chmod 0444 "$f"',
            'cpu.shares',
            '/bin/hoa_rt_tune',
        ):
            self.assertIn(tok, perf_txt)

        # 3. SELinux CIL audit storm suppression & sched promotion rules
        cil = V43_CIL.read_text(encoding='utf-8')
        for rule in (
            '(dontaudit hoa_sm8650_gpu_domain dev_socket_file_40 (dir (search)))',
            '(allow halium_domain render_service_40 (process (getsched setsched)))',
            '(allow halium_domain composer_host_40 (process (getsched setsched)))',
            '(allow halium_domain multimodalinput_40 (process (getsched setsched)))',
            '(allow halium_domain sceneboard_hap_40 (process (getsched setsched)))',
            '(allow halium_domain kernel_40 (process (getsched setsched)))',
        ):
            self.assertIn(rule, cil)

        # 4. DMA-BUF client FreeMem fd close + Bionic liblog silent + pcache/composer guards
        buf_txt = (HMOS7_DIR / 'hmos7_buffer_vdi_hybris.c').read_text(encoding='utf-8')
        self.assertIn('hoa_buf_warm_musl_tls', buf_txt)
        self.assertIn('g_alloc_call_lock', buf_txt)
        self.assertIn('close(mh->fd)', buf_txt)

        vk_txt = (ROOT / 'tools/sm8650_port/hmos6_waffle/hmos6_vulkan_adreno.c').read_text(encoding='utf-8')
        self.assertIn('__android_log_set_minimum_priority', vk_txt)
        self.assertIn('last_synced_pcache_len', vk_txt)

        hvgr_txt = (ROOT / 'tools/sm8650_port/hmos6_waffle/hmos6_libhvgr_adreno.c').read_text(encoding='utf-8')
        self.assertIn('__android_log_set_minimum_priority', hvgr_txt)

        cmp_txt = (HMOS7_DIR / 'hmos7_composer_vdi_hybris.c').read_text(encoding='utf-8')
        self.assertIn('__android_log_set_minimum_priority', cmp_txt)

        # 5. build_v43.py bundles hoa_rt_tune & schedules post-SceneBoard reinforcement pass
        for mode in ('prod', 'diag'):
            sc = b43.v43_hmos_init_script(mode).decode()
            self.assertIn('/bin/tune_sm8650_perf.sh cgroups', sc)


if __name__ == '__main__':
    unittest.main()
