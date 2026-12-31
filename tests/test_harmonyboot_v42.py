"""Unit tests for HarmonyBoot v42 persistent selector and GPT splitter safety invariants."""
import os
import struct
import subprocess
import tempfile
import unittest
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
V42_SEL_SRC = ROOT / 'tools/sm8650_port/harmonyboot/hb_v42_select.c'
GPT_SRC = ROOT / 'tools/sm8650_port/dualboot/hb_gpt_split.c'
ARCHIVE_SRC = ROOT / 'tools/sm8650_port/dualboot/hmos_data_archive.c'
BUF_VDI_SRC = ROOT / 'tools/sm8650_port/hmos6_waffle/hmos6_buffer_vdi_hybris.c'

NORMAL_CFG = (
    'androidboot.mode = "normal"\n'
    'androidboot.slot_suffix = "_b"\n'
    'androidboot.vbmeta.device_state = "unlocked"\n'
    'androidboot.verifiedbootstate = "orange"\n'
)


def _crc32(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


def _make_synthetic_sda_gpt(path: Path) -> None:
    """Create a 472.2 GiB sparse synthetic disk matching audited OnePlus 12 sda geometry."""
    sector = 4096
    total_lbas = 123786240
    with open(path, 'wb') as f:
        f.truncate(total_lbas * sector)
        entries = bytearray(32 * 128)
        # Entry 13 (index 12): super 99052..4293355
        e13 = bytearray(128)
        e13[0:16] = bytes.fromhex('e12da189415eb34c8b4cb1441eb5da38')
        e13[16:32] = b'\x13' * 16
        struct.pack_into('<QQQ', e13, 32, 99052, 4293355, 0)
        name13 = 'super'.encode('utf-16le')
        e13[56:56 + len(name13)] = name13
        entries[12 * 128:13 * 128] = e13

        # Entry 14 (index 13): userdata 4293356..123786234
        e14 = bytearray(128)
        e14[0:16] = bytes.fromhex('e6e7811b0df59b41a7392aeef8da3335')
        e14[16:32] = b'\x14' * 16
        struct.pack_into('<QQQ', e14, 32, 4293356, 123786234, 0)
        name14 = 'userdata'.encode('utf-16le')
        e14[56:56 + len(name14)] = name14
        entries[13 * 128:14 * 128] = e14

        pe_crc = _crc32(entries)
        dguid = b'\x55' * 16

        def mk_hdr(cur_lba: int, bak_lba: int, pe_lba: int) -> bytes:
            h = bytearray(sector)
            struct.pack_into(
                '<8sIIIIQQQQ16sQIII', h, 0,
                b'EFI PART', 0x00010000, 92, 0, 0,
                cur_lba, bak_lba, 6, 123786234, dguid,
                pe_lba, 32, 128, pe_crc,
            )
            struct.pack_into('<I', h, 16, _crc32(h[:92]))
            return bytes(h)

        f.seek(1 * sector)
        f.write(mk_hdr(1, 123786239, 2))
        f.seek(2 * sector)
        f.write(entries)
        f.seek(123786235 * sector)
        f.write(entries)
        f.seek(123786239 * sector)
        f.write(mk_hdr(123786239, 1, 123786235))


class TestHarmonyBootV42(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.td = tempfile.TemporaryDirectory()
        cls.sel_bin = Path(cls.td.name) / 'hb_v42_select_host'
        cls.gpt_bin = Path(cls.td.name) / 'hb_gpt_split_host'
        cls.arch_bin = Path(cls.td.name) / 'hmos_data_archive_host'
        subprocess.run([
            'cc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
            '-DHOST_TEST', str(V42_SEL_SRC), '-o', str(cls.sel_bin),
        ], check=True)
        subprocess.run([
            'cc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
            str(GPT_SRC), '-o', str(cls.gpt_bin),
        ], check=True)
        subprocess.run([
            'cc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
            str(ARCHIVE_SRC), '-o', str(cls.arch_bin),
        ], check=True)

    @classmethod
    def tearDownClass(cls):
        cls.td.cleanup()

    def _run_sel(self, cmdline: str, cfg: str = NORMAL_CFG) -> str:
        r = subprocess.run([str(self.sel_bin), cmdline, cfg], capture_output=True, text=True, check=True)
        return r.stdout.strip()

    def test_v42_selector_normal_and_oneshot(self):
        self.assertEqual(self._run_sel('rdinit=/sbin/hb_v42_select panic=5'), 'default')
        self.assertEqual(self._run_sel('rdinit=/sbin/hb_v42_select hoa.next=hb-v42'), 'hb-v42')
        self.assertEqual(
            self._run_sel('rdinit=/sbin/hb_v42_select hoa.next=hb-v42',
                          NORMAL_CFG.replace('"normal"', '"reboot"')),
            'hb-v42',
        )
        self.assertEqual(self._run_sel('rdinit=/sbin/hb_v42_select hoa.next=hb-v42 hoa.oneshot=harmony'),
                         'hb-v42:harmony')
        self.assertEqual(self._run_sel('rdinit=/sbin/hb_v42_select hoa.next=hb-v42 hoa.oneshot=android'),
                         'hb-v42:android')

    def test_v42_selector_bypasses_recovery_charger_slot_a_and_permissive(self):
        cmd = 'rdinit=/sbin/hb_v42_select hoa.next=hb-v42'
        for bad_mode in ('charger', 'recovery', 'ffbm-00'):
            self.assertEqual(self._run_sel(cmd, NORMAL_CFG.replace('"normal"', f'"{bad_mode}"')), 'bootconfig')
        self.assertEqual(self._run_sel(cmd, NORMAL_CFG.replace('"_b"', '"_a"')), 'bootconfig')
        self.assertEqual(self._run_sel(cmd, NORMAL_CFG.replace('"unlocked"', '"locked"')), 'bootconfig')
        self.assertEqual(self._run_sel(cmd + ' enforcing=0'), 'conflict')
        self.assertEqual(self._run_sel(cmd + ' selinux=0'), 'conflict')
        self.assertEqual(self._run_sel('rdinit=/sbin/hb_v42_select hoa.oneshot=harmony'), 'orphan-oneshot')

    def test_gpt_split_synthetic_and_negative_guards(self):
        disk = Path(self.td.name) / 'synth_sda.img'
        _make_synthetic_sda_gpt(disk)
        r_pre = subprocess.run([str(self.gpt_bin), '--verify-pre', str(disk)], capture_output=True, text=True)
        self.assertEqual(r_pre.returncode, 0, r_pre.stderr)
        self.assertIn('HB_GPT_PRE_OK', r_pre.stdout)

        r_apply = subprocess.run([str(self.gpt_bin), '--apply', str(disk)], capture_output=True, text=True)
        self.assertEqual(r_apply.returncode, 0, r_apply.stderr)
        self.assertIn('80.000 GiB', r_apply.stdout)

        # Second apply must be refused; verify-post must pass
        r_dup = subprocess.run([str(self.gpt_bin), '--apply', str(disk)], capture_output=True, text=True)
        self.assertNotEqual(r_dup.returncode, 0)
        r_post = subprocess.run([str(self.gpt_bin), '--verify-post', str(disk)], capture_output=True, text=True)
        self.assertEqual(r_post.returncode, 0, r_post.stderr)

        # Corrupted CRC must be rejected
        with open(disk, 'r+b') as f:
            f.seek(4096 + 16)
            f.write(b'\x00\x00\x00\x00')
        r_bad = subprocess.run([str(self.gpt_bin), '--verify-post', str(disk)], capture_output=True, text=True)
        self.assertNotEqual(r_bad.returncode, 0)

    def test_v42_run_and_hoa_init_handoff_env_contract(self):
        import sys
        sys.path.insert(0, str(ROOT / 'tools/sm8650_port/harmonyboot'))
        import build_v42 as b42
        run_sh = b42.v42_menu_run_script().decode()
        self.assertIn('export HOA_V42=persistent', run_sh)
        for mode in ('prod', 'diag', 'field_diag'):
            init_sh = b42.v42_hmos_init_script(mode).decode()
            self.assertIn('[ "$$" = 1 ] && [ "$HOA_V42" = persistent ] || exit 1', init_sh)
            self.assertNotIn('$HOA_V40', init_sh)
            self.assertIn('HOA_V40=ram-only /bin/ram_xattr', init_sh)
            for ln in init_sh.splitlines():
                if '/bin/ram_xattr' in ln:
                    self.assertIn('HOA_V40=ram-only /bin/ram_xattr', ln)
            self.assertNotIn('/bin/ram_data', init_sh)
            self.assertIn('PARTNAME=hmos_data', init_sh)
            self.assertIn('/bin/hmos_data_meta', init_sh)
            self.assertIn('/run/hoa_debug/disarm', init_sh)
            self.assertIn('/hoa_v42r1_sm8650.cil', init_sh)
            self.assertNotIn('/hoa_v41r3_sm8650.cil', init_sh)
            # Legacy v41 CPU-burning diagnostic loops must be stripped from all v42 modes
            self.assertNotIn('start_v41r1_desktop_probe', init_sh)
            self.assertNotIn('watch_v41r1_sd', init_sh)
            self.assertNotIn('hilog -t init,core,app', init_sh)
            if mode == 'prod':
                code_only = '\n'.join(
                    ln for ln in init_sh.splitlines() if not ln.lstrip().startswith('#')
                )
                self.assertNotIn('hoa_debugd', code_only)
                self.assertNotIn('hoa_boot_events', code_only)
                self.assertNotIn('setup_usb_debug_gadget\n', code_only)

    def test_v42r1_cil_and_gpu_sandbox_patch(self):
        import json
        import sys
        sys.path.insert(0, str(ROOT / 'tools/sm8650_port/harmonyboot'))
        import build_v42 as b42
        cil = (ROOT / 'tools/sm8650_port/dualboot/v42r1_sm8650.cil').read_text()
        self.assertIn('(allow init_40 file_migrate_bin_file (file (read map getattr open execute)))', cil)
        self.assertIn('isolated_gpu_40', cil)
        self.assertIn('(allow nwebspawn_40 chip_prod_file_40 (dir (read getattr open search mounton)))', cil)
        self.assertIn('(allow huks_service_40 data_service_el1_public_huksService_file (file (append rename)))', cil)
        self.assertIn('(allow antifraudservice_40 data_file_40 (dir (search getattr)))', cil)
        # Strict security invariants: never grant isolated_render GPU or any domain setenforce/load_policy
        self.assertNotIn('isolated_render_40', cil)
        self.assertNotIn('setenforce', cil)
        self.assertNotIn('load_policy', cil)

        # Extract the exact awk program from v42 hoa_init and test it on a synthetic appdata-sandbox.json
        init_sh = b42.v42_hmos_init_script('prod').decode()
        m_start = init_sh.index("if [ -f /root/system/etc/sandbox/appdata-sandbox.json ]; then\n    awk '")
        awk_start = init_sh.index("awk '", m_start) + 5
        awk_end = init_sh.index("' /root/system/etc/sandbox/appdata-sandbox.json", awk_start)
        awk_prog = init_sh[awk_start:awk_end]
        fixture = json.dumps({
            'common': [{'app-base': [{'mount-paths': [{
                'src-path': '/chip_prod/lib64/passthrough',
                'sandbox-path': '/chip_prod/lib64/passthrough',
                'sandbox-flags': ['bind', 'rec'],
                'check-action-status': 'false',
            }]}]}],
            'individual': [{
                '__internal__.com.ohos.render': [{'mount-paths': [{
                    'src-path': '/vendor/lib64',
                    'sandbox-path': '/vendor/lib64',
                    'sandbox-flags': ['bind', 'rec'],
                    'check-action-status': 'false',
                }]}],
                '__internal__.com.ohos.gpu': [{'mount-paths': [{
                    'src-path': '/vendor/lib64',
                    'sandbox-path': '/vendor/lib64',
                    'sandbox-flags': ['bind', 'rec'],
                    'check-action-status': 'false',
                }]}],
            }],
        }, indent=2)
        res = subprocess.run(['awk', awk_prog], input=fixture, capture_output=True, text=True, check=True)
        parsed = json.loads(res.stdout)
        common_paths = [e['sandbox-path'] for e in parsed['common'][0]['app-base'][0]['mount-paths']]
        render_paths = [e['sandbox-path'] for e in parsed['individual'][0]['__internal__.com.ohos.render'][0]['mount-paths']]
        gpu_paths = [e['sandbox-path'] for e in parsed['individual'][0]['__internal__.com.ohos.gpu'][0]['mount-paths']]
        for req in ('/chip_prod/lib64', '/android', '/apex'):
            self.assertIn(req, common_paths)
            self.assertIn(req, gpu_paths)
            self.assertNotIn(req, render_paths)

    def test_v42r2_init_hwc_off_quota_mount_and_hal_bindings(self):
        import json
        import sys
        sys.path.insert(0, str(ROOT / 'tools/sm8650_port/harmonyboot'))
        import build_v42 as b42
        for mode in ('prod', 'diag', 'field_diag'):
            init_sh = b42.v42_hmos_init_script(mode).decode()
            self.assertIn('usrquota,grpquota,prjquota,compress_layout=fixed-input', init_sh)
            self.assertIn('echo "/dev/block/$devn"', init_sh)
            self.assertIn('/proc/1/root/dev/block/by-name/userdata', init_sh)
            self.assertIn('v42r2 userdata_quota_link target=', init_sh)
            self.assertIn('u:object_r:dev_block_file:s0', init_sh)
            self.assertNotIn('df -k /proc/1/root/data', init_sh)
            self.assertNotIn('hmos_data_archive', init_sh)
            buf_bind = 'bind_ro_if_present /hoa_hal/libdisplay_buffer_vdi_impl.z.so /root/chip_prod/lib64/libdisplay_buffer_vdi_impl.z.so'
            hvgr_bind = 'bind_ro_if_present /hoa_hal/libhvgr_v200.so /root/chip_prod/lib64/hybris/libhvgr_v200.so'
            bspec_loop = 'for bspec in \\'
            self.assertIn(buf_bind, init_sh)
            self.assertIn(hvgr_bind, init_sh)
            self.assertLess(init_sh.index(buf_bind), init_sh.index(bspec_loop))
            self.assertLess(init_sh.index(hvgr_bind), init_sh.index(bspec_loop))
            # Validate generated init.hmos6_waffle.cfg JSON and HWC/DirectComposition off params
            hdr = "cat > /run/hoa_debug/init.hmos6_waffle.cfg <<'EOF_HMOS6_CFG'\n"
            a = init_sh.index(hdr) + len(hdr)
            b = init_sh.index("\nEOF_HMOS6_CFG\n", a)
            cfg = json.loads(init_sh[a:b])
            jobs = {j['name']: j['cmds'] for j in cfg['jobs']}
            for stage in ('pre-init', 'post-fs-data'):
                self.assertIn('setparam persist.rosen.hardwarecomposer.enabled 0', jobs[stage])
                self.assertIn('setparam persist.rosen.doDirectComposition.enabled 0', jobs[stage])

    def test_hmos6_buffer_vdi_metadata_and_register_host(self):
        harness = Path(self.td.name) / 'test_buf_vdi.c'
        bin_path = Path(self.td.name) / 'test_buf_vdi'
        harness.write_text(f'''
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void *_Znwm(size_t n) {{ return malloc(n ? n : 1); }}
void _ZdlPv(void *p) {{ free(p); }}

#include "{BUF_VDI_SRC}"

static int g_inner_freed = 0;
static void mock_d1(void *p) {{ (void)p; }}
static void mock_d0(void *p) {{ (void)p; }}
static int32_t mock_alloc(const void *p, const AllocInfo *i, BufferHandle **h) {{ (void)p; (void)i; (void)h; return 0; }}
static void mock_free(const void *p, const BufferHandle *h) {{ (void)p; (void)h; g_inner_freed++; }}
static void *mock_mmap(const void *p, const BufferHandle *h) {{ (void)p; (void)h; return NULL; }}
static int32_t mock_ok(const void *p, const BufferHandle *h) {{ (void)p; (void)h; return 0; }}
static int32_t mock_sup(const void *p, const ohos_vec_t *a, ohos_bitvec_t *b) {{ (void)p; (void)a; (void)b; return 0; }}
static int32_t mock_ns1(void *p, const BufferHandle *h) {{ (void)p; (void)h; return DISPLAY_NOT_SUPPORT; }}
static int32_t mock_ns2(void *p, const BufferHandle *h, uint32_t k, const ohos_vec_t *v) {{ (void)p; (void)h; (void)k; (void)v; return DISPLAY_NOT_SUPPORT; }}
static int32_t mock_ns3(void *p, const BufferHandle *h, uint32_t k, ohos_vec_t *v) {{ (void)p; (void)h; (void)k; (void)v; return DISPLAY_NOT_SUPPORT; }}
static int32_t mock_ns4(void *p, const BufferHandle *h, ohos_vec_t *ks) {{ (void)p; (void)h; (void)ks; return DISPLAY_NOT_SUPPORT; }}
static int32_t mock_ns5(void *p, const BufferHandle *h, uint32_t k) {{ (void)p; (void)h; (void)k; return DISPLAY_NOT_SUPPORT; }}

static const void *const g_mock_vtbl[14] = {{
    (const void *)mock_d1, (const void *)mock_d0, (const void *)mock_alloc,
    (const void *)mock_free, (const void *)mock_mmap, (const void *)mock_ok,
    (const void *)mock_ok, (const void *)mock_ok, (const void *)mock_sup,
    (const void *)mock_ns1, (const void *)mock_ns2, (const void *)mock_ns3,
    (const void *)mock_ns4, (const void *)mock_ns5,
}};

int main(void) {{
    CxxVdiBase inner = {{ g_mock_vtbl }};
    BufferVdiProxy *p = (BufferVdiProxy *)calloc(1, sizeof(BufferVdiProxy));
    assert(p != NULL);
    p->vptr = g_hmos6_buffer_vtable;
    p->inner = &inner;

    BufferHandle bh1 = {{ .fd = 10, .width = 1440, .stride = 5760, .height = 3168, .size = 18247680, .format = PIXEL_FMT_RGBA_8888 }};
    BufferHandle bh_bad = {{ .fd = -1 }};
    assert(proxy_register_buffer(p, &bh1) == DISPLAY_SUCCESS);
    assert(proxy_register_buffer(p, &bh_bad) == DISPLAY_NULL_PTR);
    assert(proxy_register_buffer(p, NULL) == DISPLAY_NULL_PTR);

    uint8_t payload[8] = {{1, 2, 3, 4, 5, 6, 7, 8}};
    ohos_vec_t vin = {{ payload, payload + sizeof(payload), payload + sizeof(payload) }};
    assert(proxy_set_metadata(p, &bh1, 7u, &vin) == DISPLAY_SUCCESS);

    ohos_vec_t vout = {{ NULL, NULL, NULL }};
    assert(proxy_get_metadata(p, &bh1, 7u, &vout) == DISPLAY_SUCCESS);
    assert((size_t)((uint8_t *)vout.end - (uint8_t *)vout.begin) == sizeof(payload));
    assert(memcmp(vout.begin, payload, sizeof(payload)) == 0);
    _ZdlPv(vout.begin);
    vout.begin = vout.end = vout.cap = NULL;

    assert(proxy_get_metadata(p, &bh1, 99u, &vout) == DISPLAY_NOT_SUPPORT);

    ohos_vec_t keys = {{ NULL, NULL, NULL }};
    assert(proxy_list_metadata_keys(p, &bh1, &keys) == DISPLAY_SUCCESS);
    assert((size_t)((uint8_t *)keys.end - (uint8_t *)keys.begin) == sizeof(uint32_t));
    assert(*(uint32_t *)keys.begin == 7u);
    _ZdlPv(keys.begin);

    assert(proxy_erase_metadata_key(p, &bh1, 7u) == DISPLAY_SUCCESS);
    assert(proxy_get_metadata(p, &bh1, 7u, &vout) == DISPLAY_NOT_SUPPORT);

    /* LRU eviction past META_MAX_SLOTS (512) */
    for (uint32_t k = 0; k < 600u; k++) {{
        ohos_vec_t kv = {{ &k, (uint8_t *)&k + sizeof(k), (uint8_t *)&k + sizeof(k) }};
        assert(proxy_set_metadata(p, &bh1, k, &kv) == DISPLAY_SUCCESS);
    }}
    assert(proxy_get_metadata(p, &bh1, 0u, &vout) == DISPLAY_NOT_SUPPORT);
    assert(proxy_get_metadata(p, &bh1, 599u, &vout) == DISPLAY_SUCCESS);
    assert(*(uint32_t *)vout.begin == 599u);
    _ZdlPv(vout.begin);
    vout.begin = vout.end = vout.cap = NULL;

    /* FreeMem clears handle metadata before delegating */
    proxy_free_mem(p, &bh1);
    assert(g_inner_freed == 1);
    assert(proxy_get_metadata(p, &bh1, 599u, &vout) == DISPLAY_NOT_SUPPORT);

    /* GetImageLayout for NV12 and RGBA */
    BufferHandle nv12 = {{ .fd = 11, .width = 1920, .stride = 1920, .height = 1080, .format = PIXEL_FMT_YCBCR_420_SP }};
    ImageLayout lay = {{ 0 }};
    assert(proxy_get_image_layout(p, &nv12, &lay) == DISPLAY_SUCCESS);
    assert(lay.pixelFormat == PIXEL_FMT_YCBCR_420_SP);
    assert((size_t)((uint8_t *)lay.planes.end - (uint8_t *)lay.planes.begin) == 2 * sizeof(ImagePlane));
    _ZdlPv(lay.planes.begin);

    proxy_d0(p);
    puts("BUF_VDI_HOST_TEST_OK");
    return 0;
}}
''')
        subprocess.run([
            'cc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
            str(harness), '-o', str(bin_path),
        ], check=True)
        r = subprocess.run([str(bin_path)], capture_output=True, text=True, check=True)
        self.assertIn('BUF_VDI_HOST_TEST_OK', r.stdout)

    def test_hmos_data_archive_pack_unpack_verify_and_corruption(self):
        import ctypes
        libc = ctypes.CDLL(None)
        setxattr_fn = libc.setxattr
        setxattr_fn.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p,
                                ctypes.c_size_t, ctypes.c_uint32, ctypes.c_int]
        setxattr_fn.restype = ctypes.c_int
        XATTR_NOFOLLOW = 0x0001

        def set_xa(p: Path, name: bytes, val: bytes) -> None:
            rc = setxattr_fn(str(p).encode(), name, val, len(val), 0, XATTR_NOFOLLOW)
            self.assertEqual(rc, 0, f'setxattr({p}, {name}) failed')

        with tempfile.TemporaryDirectory() as work:
            w = Path(work)
            src = w / 'src'
            dst = w / 'dst'
            arch = w / 'data.hmda'
            src.mkdir()
            dst.mkdir()

            (src / 'empty.bin').write_bytes(b'')
            (src / 'hello.txt').write_text('harmony-persist-80g\n')
            os.chmod(src / 'hello.txt', 0o640)
            (src / 'big.bin').write_bytes(bytes((i * 31) & 0xFF for i in range(300_000)))
            os.link(src / 'hello.txt', src / 'hello_hardlink.txt')
            os.symlink('hello.txt', src / 'sym_rel')
            os.symlink('/nonexistent/target', src / 'sym_dangling')
            os.mkfifo(src / 'pipe0', 0o600)

            ro_dir = src / 'ro_sub'
            ro_dir.mkdir(mode=0o755)
            (ro_dir / 'inside.dat').write_bytes(b'secret-rkc-bytes')
            os.chmod(ro_dir / 'inside.dat', 0o600)

            set_xa(src, b'user.selinux_sim', b'u:object_r:data_file:s0\x00')
            set_xa(ro_dir, b'user.selinux_sim', b'u:object_r:data_service_el1_public_huksService_file:s0\x00')
            set_xa(src / 'hello.txt', b'user.meta', b'v42r2')
            set_xa(src / 'sym_rel', b'user.sym_meta', b'lnk')
            os.chmod(ro_dir, 0o555)

            try:
                r_pack = subprocess.run([str(self.arch_bin), 'pack', str(src), str(arch)],
                                        capture_output=True, text=True)
                self.assertEqual(r_pack.returncode, 0, r_pack.stderr)
                self.assertIn('HMOS_ARCHIVE_PACK_OK', r_pack.stdout)
                self.assertIn('hardlinks=1', r_pack.stdout)
                self.assertIn('links=2', r_pack.stdout)

                r_unp = subprocess.run([str(self.arch_bin), 'unpack', str(arch), str(dst)],
                                       capture_output=True, text=True)
                self.assertEqual(r_unp.returncode, 0, r_unp.stderr)
                self.assertIn('HMOS_ARCHIVE_UNPACK_OK', r_unp.stdout)

                r_ver = subprocess.run([str(self.arch_bin), 'verify', str(dst), str(arch)],
                                       capture_output=True, text=True)
                self.assertEqual(r_ver.returncode, 0, r_ver.stderr)
                self.assertIn('HMOS_ARCHIVE_VERIFY_OK', r_ver.stdout)
                self.assertEqual(
                    r_pack.stdout.split(' ', 1)[1],
                    r_ver.stdout.split(' ', 1)[1],
                )
                # Confirm hardlink shares inode and restrictive dir mode survived
                self.assertEqual(os.lstat(dst / 'hello.txt').st_ino,
                                 os.lstat(dst / 'hello_hardlink.txt').st_ino)
                self.assertEqual(os.lstat(dst / 'ro_sub').st_mode & 0o777, 0o555)

                # Negative 1: extra file must fail verify
                (dst / 'extra.tmp').write_text('unexpected')
                r_extra = subprocess.run([str(self.arch_bin), 'verify', str(dst), str(arch)],
                                         capture_output=True, text=True)
                self.assertNotEqual(r_extra.returncode, 0)
                (dst / 'extra.tmp').unlink()

                # Negative 2: xattr corruption must fail verify
                set_xa(dst / 'hello.txt', b'user.meta', b'WRONG')
                r_xa = subprocess.run([str(self.arch_bin), 'verify', str(dst), str(arch)],
                                      capture_output=True, text=True)
                self.assertNotEqual(r_xa.returncode, 0)
                set_xa(dst / 'hello.txt', b'user.meta', b'v42r2')

                # Negative 3: content 1-byte flip must fail verify
                orig_big = (dst / 'big.bin').read_bytes()
                (dst / 'big.bin').write_bytes(bytes([orig_big[0] ^ 0xFF]) + orig_big[1:])
                r_flip = subprocess.run([str(self.arch_bin), 'verify', str(dst), str(arch)],
                                        capture_output=True, text=True)
                self.assertNotEqual(r_flip.returncode, 0)
                (dst / 'big.bin').write_bytes(orig_big)

                # Negative 4: corrupted archive byte must fail verify
                ab = bytearray(arch.read_bytes())
                ab[-1] ^= 0x01
                bad_arch = w / 'bad.hmda'
                bad_arch.write_bytes(bytes(ab))
                r_bad = subprocess.run([str(self.arch_bin), 'verify', str(dst), str(bad_arch)],
                                       capture_output=True, text=True)
                self.assertNotEqual(r_bad.returncode, 0)

                # PEM-in-JSON cert parser check (matches trusted_root_ca.json format)
                import base64
                fake_der = bytes((i * 17) & 0xFF for i in range(96))
                b64 = base64.b64encode(fake_der).decode()
                cert_json = w / 'certs.json'
                cert_json.write_text(
                    '{"CA1":"-----BEGIN CERTIFICATE-----\\n'
                    + b64[:40] + '\\n' + b64[40:]
                    + '\\n-----END CERTIFICATE-----\\n"}\n'
                )
                r_cert = subprocess.run([str(self.arch_bin), 'load-verity-certs', str(cert_json)],
                                        capture_output=True, text=True)
                self.assertEqual(r_cert.returncode, 0, r_cert.stderr)
                self.assertIn('HMOS_VERITY_CERTS_LOADED', r_cert.stdout)
                self.assertIn('count=1', r_cert.stdout)

                # trust-cert-path JSON parser check
                import json
                path_json = w / 'trusted_cert_path.json'
                path_json.write_text(json.dumps({
                    'trust-cert-path': [
                        {'mode': 'Release', 'type': 'Authed', 'subject': 'CN=AppRel', 'issuer': 'CN=CA', 'max-certs-path': 3},
                        {'mode': 'Release', 'type': 'Platform', 'subject': 'ALL', 'issuer': 'CN=CA', 'max-certs-path': 3},
                        {'mode': 'Release', 'type': 'Block', 'subject': 'CN=Bad', 'issuer': 'CN=CA', 'max-certs-path': 3},
                        {'mode': 'Dev', 'type': 'Developer', 'subject': 'CN=Dev', 'issuer': 'CN=CA', 'max-certs-path': 3},
                    ],
                }))
                r_cp = subprocess.run([str(self.arch_bin), 'load-cert-paths', str(path_json)],
                                      capture_output=True, text=True)
                self.assertEqual(r_cp.returncode, 0, r_cp.stderr)
                self.assertIn('HMOS_CERT_PATHS_LOADED count=2', r_cp.stdout)
            finally:
                os.chmod(ro_dir, 0o755)
                if (dst / 'ro_sub').exists():
                    os.chmod(dst / 'ro_sub', 0o755)

    def test_flashable_avb_boot_pack_verify_and_tamper_rejection(self):
        import sys
        sys.path.insert(0, str(ROOT / 'tools/sm8650_port/harmonyboot'))
        import build_v42 as b42

        with tempfile.TemporaryDirectory() as work:
            w = Path(work)
            key_pem = w / 'test_avb_rsa4096.pem'
            raw_boot = bytearray(4096 * 4)
            raw_boot[0:8] = b'ANDROID!'
            raw_boot[4096:4096 + 32] = b'SYNTHETIC_KERNEL_PAYLOAD_BYTES!!'
            part_sz = 4096 * 16

            # Include one synthetic AvbPropertyDescriptor (tag=0)
            pk = b'com.android.build.boot.os_version'
            pv = b'14'
            pbody = struct.pack('>QQ', len(pk), len(pv)) + pk + b'\0' + pv + b'\0'
            pbody += bytes(-len(pbody) % 8)
            prop_desc = struct.pack('>QQ', 0, len(pbody)) + pbody

            flash = b42.pack_flashable_avb_boot(
                bytes(raw_boot), key_pem, partition_size=part_sz, prop_descs=prop_desc
            )
            info = b42.verify_avb_boot(flash, bytes(raw_boot), partition_size=part_sz)
            self.assertEqual(info['partition_size'], part_sz)
            self.assertEqual(info['original_image_size'], len(raw_boot))
            self.assertEqual(info['vbmeta_offset'], len(raw_boot))
            self.assertEqual(info['algorithm'], 'SHA256_RSA4096')
            self.assertEqual(info['prop_descriptors'], 1)
            self.assertEqual(key_pem.stat().st_mode & 0o777, 0o600)

            # Negative 1: 1-byte flip in kernel payload must fail
            bad_kern = bytearray(flash)
            bad_kern[4096] ^= 0x01
            with self.assertRaises(ValueError):
                b42.verify_avb_boot(bytes(bad_kern), bytes(bad_kern[:len(raw_boot)]), partition_size=part_sz)

            # Negative 2: 1-byte flip in RSA-4096 signature must fail
            bad_sig = bytearray(flash)
            bad_sig[len(raw_boot) + 256 + 32] ^= 0x80
            with self.assertRaises(ValueError):
                b42.verify_avb_boot(bytes(bad_sig), bytes(raw_boot), partition_size=part_sz)

            # Negative 3: 1-byte flip in AVBf footer must fail
            bad_ftr = bytearray(flash)
            bad_ftr[-64] ^= 0x01
            with self.assertRaises(ValueError):
                b42.verify_avb_boot(bytes(bad_ftr), bytes(raw_boot), partition_size=part_sz)

            # Negative 4: stale non-zero byte in zero gap before AVBf must fail
            bad_gap = bytearray(flash)
            bad_gap[part_sz - 128] = 0x55
            with self.assertRaises(ValueError):
                b42.verify_avb_boot(bytes(bad_gap), bytes(raw_boot), partition_size=part_sz)


if __name__ == '__main__':
    unittest.main()
