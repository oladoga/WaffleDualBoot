"""Offline, pinned v38 -> two v4 headers over the exact same selector Image.

No device I/O. Requires the reviewed private blank seed. A newly formatted
seed has a fresh UUID and is deliberately rejected until separately reviewed.
  python3 -B tools/sm8650_port/dualboot/build_v40.py --verify
  python3 -B tools/sm8650_port/dualboot/build_v40.py --build-r1
  python3 -B tools/sm8650_port/dualboot/build_v40.py --verify-r1
  python3 -B tools/sm8650_port/dualboot/build_v40.py --build-r2
  python3 -B tools/sm8650_port/dualboot/build_v40.py --verify-r2
  python3 -B tools/sm8650_port/dualboot/build_v40.py --build-r3
  python3 -B tools/sm8650_port/dualboot/build_v40.py --verify-r3
  python3 -B tools/sm8650_port/dualboot/build_v40.py --build-r4
  python3 -B tools/sm8650_port/dualboot/build_v40.py --verify-r4
  python3 -B tools/sm8650_port/dualboot/build_v40.py --build-r5
  python3 -B tools/sm8650_port/dualboot/build_v40.py --verify-r5
  python3 -B tools/sm8650_port/dualboot/build_v40.py --build-r6
  python3 -B tools/sm8650_port/dualboot/build_v40.py --verify-r6
  python3 -B tools/sm8650_port/dualboot/build_v40.py --build-r7
  python3 -B tools/sm8650_port/dualboot/build_v40.py --verify-r7
  python3 -B tools/sm8650_port/dualboot/build_v40.py --build-r8
  python3 -B tools/sm8650_port/dualboot/build_v40.py --verify-r8
  python3 -B tools/sm8650_port/dualboot/build_v40.py --build-r9
  python3 -B tools/sm8650_port/dualboot/build_v40.py --verify-r9
  python3 -B tools/sm8650_port/dualboot/build_v40.py --build-r10
  python3 -B tools/sm8650_port/dualboot/build_v40.py --verify-r10
  python3 -B tools/sm8650_port/dualboot/build_v40.py --build-r11
  python3 -B tools/sm8650_port/dualboot/build_v40.py --verify-r11
  python3 -B tools/sm8650_port/dualboot/build_v40.py --build-r12
  python3 -B tools/sm8650_port/dualboot/build_v40.py --verify-r12
  python3 -B tools/sm8650_port/dualboot/build_v40.py --build-r13
  python3 -B tools/sm8650_port/dualboot/build_v40.py --verify-r13
  python3 -B tools/sm8650_port/dualboot/build_v40.py --build-r14
  python3 -B tools/sm8650_port/dualboot/build_v40.py --verify-r14
  python3 -B tools/sm8650_port/dualboot/build_v40.py --build-r15
  python3 -B tools/sm8650_port/dualboot/build_v40.py --verify-r15
  python3 -B tools/sm8650_port/dualboot/build_v40.py --build-r16
  python3 -B tools/sm8650_port/dualboot/build_v40.py --verify-r16
  python3 -B tools/sm8650_port/dualboot/build_v40.py --build-r17
  python3 -B tools/sm8650_port/dualboot/build_v40.py --verify-r17
  python3 -B tools/sm8650_port/dualboot/build_v40.py --build-r18
  python3 -B tools/sm8650_port/dualboot/build_v40.py --verify-r18
  python3 -B tools/sm8650_port/dualboot/build_v40.py --build-r19
  python3 -B tools/sm8650_port/dualboot/build_v40.py --verify-r19
  python3 -B tools/sm8650_port/dualboot/build_v40.py --build-r20
  python3 -B tools/sm8650_port/dualboot/build_v40.py --verify-r20
  python3 -B tools/sm8650_port/dualboot/build_v40.py --build-r21
  python3 -B tools/sm8650_port/dualboot/build_v40.py --verify-r21
  python3 -B tools/sm8650_port/dualboot/build_v40.py --build-r22
  python3 -B tools/sm8650_port/dualboot/build_v40.py --verify-r22
  python3 -B tools/sm8650_port/dualboot/build_v40.py --build-r23
  python3 -B tools/sm8650_port/dualboot/build_v40.py --verify-r23
  python3 -B tools/sm8650_port/dualboot/build_v40.py --build-r24
  python3 -B tools/sm8650_port/dualboot/build_v40.py --verify-r24
  python3 -B tools/sm8650_port/dualboot/build_v40.py --build-r25
  python3 -B tools/sm8650_port/dualboot/build_v40.py --verify-r25
  python3 -B tools/sm8650_port/dualboot/build_v40.py --build-r26
  python3 -B tools/sm8650_port/dualboot/build_v40.py --verify-r26
"""
from pathlib import Path
import hashlib
import json
import os
import struct
import subprocess
import sys

SRC = Path(__file__).resolve().parent
ROOT = SRC.parents[2]
DIR = ROOT / 'artifacts/adr002-v40-selector'
FIRMWARE_ROOT = Path(os.environ.get('HOA_FIRMWARE_DIR', Path.home()/'harmony-firmware'))
STORE = FIRMWARE_ROOT/'hoa-adr002-sm8650-hmos6'
PRIVATE = STORE/'selector-v40'
SEED = PRIVATE/'data-ram-v40.f2fs'
DONOR = STORE/'kernel/boot_hoa_hmos6_v38.img'
SHELL = SRC.parent/'hmos6_waffle/init-waffle-hmos6.sh'
NDK = Path(os.environ.get('ANDROID_NDK_HOME', Path.home()/'dev/env/android-sdk/ndk/29.0.14206865'))/'toolchains/llvm/prebuilt/darwin-x86_64/bin'
V38 = 'bbdc9d687e7c3a773cc7ddcd62a002da0e0f2cc7b6d97b0a9a253e019c789052'
BASE_SCRIPT = '45dc4d201d7021fbf28f29af5bb0d489f5c2adb5aee25f8f2245732688c4901f'
SIZE = 3*1024**3
SLOT = 2325320
CMD = 'rdinit=/sbin/hoa_select panic=5 log_buf_len=4M qcom_dload_mode.download_mode=0'
ARGS = {'android':CMD, 'hmos':CMD+' hoa.next=hmos-ram hoa.bringup_timer=240 ohos.boot.hardware=waffle default_boot_device=soc/1d84000.ufshc'}
NAMES = {k:'boot_hoa_v40_'+k+'.img' for k in ARGS}
R1_DIR = DIR/'r1'
R1_PRIVATE = STORE/'selector-v40r1'
R1_NAMES = {k:'boot_hoa_v40r1_'+k+'.img' for k in ARGS}
R2_DIR = DIR/'r2'
R2_PRIVATE = STORE/'selector-v40r2'
R2_NAMES = {k:'boot_hoa_v40r2_'+k+'.img' for k in ARGS}
R3_DIR = DIR/'r3'
R3_PRIVATE = STORE/'selector-v40r3'
R3_NAMES = {k:'boot_hoa_v40r3_'+k+'.img' for k in ARGS}
R4_DIR = DIR/'r4'
R4_PRIVATE = STORE/'selector-v40r4'
R4_NAMES = {k:'boot_hoa_v40r4_'+k+'.img' for k in ARGS}
R5_DIR = DIR/'r5'
R5_PRIVATE = STORE/'selector-v40r5'
R5_NAMES = {k:'boot_hoa_v40r5_'+k+'.img' for k in ARGS}
R6_DIR = DIR/'r6'
R6_PRIVATE = STORE/'selector-v40r6'
R6_NAMES = {k:'boot_hoa_v40r6_'+k+'.img' for k in ARGS}
R7_DIR = DIR/'r7'
R7_PRIVATE = STORE/'selector-v40r7'
R7_NAMES = {k:'boot_hoa_v40r7_'+k+'.img' for k in ARGS}
R8_DIR = DIR/'r8'
R8_PRIVATE = STORE/'selector-v40r8'
R8_NAMES = {k:'boot_hoa_v40r8_'+k+'.img' for k in ARGS}
R9_DIR = DIR/'r9'
R9_PRIVATE = STORE/'selector-v40r9'
R9_NAMES = {k:'boot_hoa_v40r9_'+k+'.img' for k in ARGS}
R10_DIR = DIR/'r10'
R10_PRIVATE = STORE/'selector-v40r10'
R10_NAMES = {k:'boot_hoa_v40r10_'+k+'.img' for k in ARGS}
R11_DIR = DIR/'r11'
R11_PRIVATE = STORE/'selector-v40r11'
R11_NAMES = {k:'boot_hoa_v40r11_'+k+'.img' for k in ARGS}
R12_DIR = DIR/'r12'
R12_PRIVATE = STORE/'selector-v40r12'
R12_NAMES = {k:'boot_hoa_v40r12_'+k+'.img' for k in ARGS}
R13_DIR = DIR/'r13'
R13_PRIVATE = STORE/'selector-v40r13'
R13_NAMES = {k:'boot_hoa_v40r13_'+k+'.img' for k in ARGS}
R14_DIR = DIR/'r14'
R14_PRIVATE = STORE/'selector-v40r14'
R14_NAMES = {k:'boot_hoa_v40r14_'+k+'.img' for k in ARGS}
R15_DIR = DIR/'r15'
R15_PRIVATE = STORE/'selector-v40r15'
R15_NAMES = {k:'boot_hoa_v40r15_'+k+'.img' for k in ARGS}
R16_DIR = DIR/'r16'
R16_PRIVATE = STORE/'selector-v40r16'
R16_NAMES = {k:'boot_hoa_v40r16_'+k+'.img' for k in ARGS}
R17_DIR = DIR/'r17'
R17_PRIVATE = STORE/'selector-v40r17'
R17_NAMES = {k:'boot_hoa_v40r17_'+k+'.img' for k in ARGS}
R18_DIR = DIR/'r18'
R18_PRIVATE = STORE/'selector-v40r18'
R18_NAMES = {k:'boot_hoa_v40r18_'+k+'.img' for k in ARGS}
R19_DIR = DIR/'r19'
R19_PRIVATE = STORE/'selector-v40r19'
R19_NAMES = {k:'boot_hoa_v40r19_'+k+'.img' for k in ARGS}
R20_DIR = DIR/'r20'
R20_PRIVATE = STORE/'selector-v40r20'
R20_NAMES = {k:'boot_hoa_v40r20_'+k+'.img' for k in ARGS}
R21_DIR = DIR/'r21'
R21_PRIVATE = STORE/'selector-v40r21'
R21_NAMES = {k:'boot_hoa_v40r21_'+k+'.img' for k in ARGS}
R22_DIR = DIR/'r22'
R22_PRIVATE = STORE/'selector-v40r22'
R22_NAMES = {k:'boot_hoa_v40r22_'+k+'.img' for k in ARGS}
R23_DIR = DIR/'r23'
R23_PRIVATE = STORE/'selector-v40r23'
R23_NAMES = {k:'boot_hoa_v40r23_'+k+'.img' for k in ARGS}
R24_DIR = DIR/'r24'
R24_PRIVATE = STORE/'selector-v40r24'
R24_NAMES = {k:'boot_hoa_v40r24_'+k+'.img' for k in ARGS}
R25_DIR = DIR/'r25'
R25_PRIVATE = STORE/'selector-v40r25'
R25_NAMES = {k:'boot_hoa_v40r25_'+k+'.img' for k in ARGS}
R26_DIR = DIR/'r26'
R26_PRIVATE = STORE/'selector-v40r26'
R26_NAMES = {k:'boot_hoa_v40r26_'+k+'.img' for k in ARGS}
XATTR_SIZE = 32*1024**2
XATTR_SEED = R23_PRIVATE/'xattr-ram-v40r23.ext4'
XATTR_SEED_SHA = 'fe50c9477d9416624a6d7cf0d259fd1cf5f92a460ab5bc106c09b348e67de95e'
OBSERVER_KO = R2_PRIVATE/'hoa_boot_events.ko'
OBSERVER_SHA = 'd534bd10965730e91b6f7a973d04dfe2434fc3e1afd7e5f37e78b4e583930e1a'
OBSERVER_R4_KO = R4_PRIVATE/'hoa_boot_events_r4.ko'
OBSERVER_R4_SHA = '06abc8710a9b8f1e183fbc217164edfab2149b6543580d54c2b308e7778a9d43'
OBSERVER_R5_KO = R5_PRIVATE/'hoa_boot_events_r5.ko'
OBSERVER_R5_SHA = '6abac5b04330640c56e422436138f705bdb1465d483fd317b3ab12a0af36fa2c'
OBSERVER_R7_KO = R7_PRIVATE/'hoa_boot_events_r7.ko'
OBSERVER_R7_SHA = 'afc7d1fd66577317a639caf296d2b270e25c6acb76ad45c8894381d8b16bb0be'
OBSERVER_R8_KO = R8_PRIVATE/'hoa_boot_events_r8.ko'
OBSERVER_R8_SHA = 'a5edd245c58c4efd902dd27baa71c778ab8fbdd646b225c282df6260855f08a3'
OBSERVER_R9_KO = R9_PRIVATE/'hoa_boot_events_r9.ko'
OBSERVER_R9_SHA = '84ae951ac0f26a0bd24cca0b3211efc0f731ba2421dcc275e45bf1c366c31425'
OBSERVER_R10_KO = R10_PRIVATE/'hoa_boot_events_r10.ko'
OBSERVER_R10_SHA = 'd130f7ba2934e18ed56b5a342217bae4b13f4fce81b1b43951b0cd3064167b62'
OBSERVER_R11_KO = R11_PRIVATE/'hoa_boot_events_r11.ko'
OBSERVER_R11_SHA = 'ea2d8e13aaf4a7599db8c56a0e584df0f0acd1d3745751d40b91d7b913328c00'
OBSERVER_R12_KO = R12_PRIVATE/'hoa_boot_events_r12.ko'
OBSERVER_R12_SHA = '9e559e534224e79b365d67d863d202fa8c2a380791f158d0bf3648e7391849f2'
OBSERVER_R13_KO = R13_PRIVATE/'hoa_boot_events_r13.ko'
OBSERVER_R13_SHA = 'c1e22cf71c6d693d287d0e4d2255595ed9fd0689e250602c5aeaaed0f553e00a'
OBSERVER_R14_KO = R14_PRIVATE/'hoa_boot_events_r14.ko'
OBSERVER_R14_SHA = '3932e70efa89dfec3af4c8eec8201fa34036830e6b917c0f06b9b3dcbb955177'
OBSERVER_R15_KO = R15_PRIVATE/'hoa_boot_events_r15.ko'
OBSERVER_R15_SHA = '95eff58070e8f80b9dc84164132da400f7235c23be30a503cb031cedfede32bd'
OBSERVER_R16_KO = R16_PRIVATE/'hoa_boot_events_r16.ko'
OBSERVER_R16_SHA = '7a6e68b130e556c7369ed6a8a3de79dfb0fb84b83c26bf3a130d612b2319c08c'
OBSERVER_R17_KO = R17_PRIVATE/'hoa_boot_events_r17.ko'
OBSERVER_R17_SHA = 'd36bdeb5916c4f1930dac74774560affe11d57b8778b9623318689c4f801768d'
OBSERVER_R18_KO = R18_PRIVATE/'hoa_boot_events_r18.ko'
OBSERVER_R18_SHA = 'db5872b13327452de1939e2e3e98ca3f67fa8afcf05f04d66387376d4fabc6af'
OBSERVER_R20_KO = R20_PRIVATE/'hoa_boot_events_r20.ko'
OBSERVER_R20_SHA = '47c0909ca118aab7803a7c6f349acfb7cb1109cafab84da6d7438a807b4205d1'
OBSERVER_R21_KO = R21_PRIVATE/'hoa_boot_events_r21.ko'
OBSERVER_R21_SHA = 'e8dbb064217a909d49f368c515e06898704d7c7073cc6fd4b36196b6f5b6470b'
R7_CIL = SRC/'v40r7_sm8650.cil'
R8_CIL = SRC/'v40r8_sm8650.cil'
R9_CIL = SRC/'v40r9_sm8650.cil'
R10_CIL = SRC/'v40r10_sm8650.cil'
R11_CIL = SRC/'v40r11_sm8650.cil'
R12_CIL = SRC/'v40r12_sm8650.cil'
R13_CIL = SRC/'v40r13_sm8650.cil'
R14_CIL = SRC/'v40r14_sm8650.cil'
R15_CIL = SRC/'v40r15_sm8650.cil'
R16_CIL = SRC/'v40r16_sm8650.cil'
R17_CIL = SRC/'v40r17_sm8650.cil'
R18_CIL = SRC/'v40r18_sm8650.cil'
R20_CIL = SRC/'v40r20_sm8650.cil'
R21_CIL = SRC/'v40r21_sm8650.cil'


def norm_rev(rev):
    if rev is False or rev == 'v40':
        return 'v40'
    if rev is True or rev == 'r1':
        return 'r1'
    if rev in ('r2', 'r3', 'r4', 'r5', 'r6', 'r7', 'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15', 'r16', 'r17', 'r18', 'r19', 'r20', 'r21', 'r22', 'r23', 'r24', 'r25', 'r26'):
        return rev
    raise ValueError(f'unknown revision {rev!r}')


def layout(rev):
    r = norm_rev(rev)
    if r == 'r26':
        return R26_DIR, R26_PRIVATE, R26_NAMES
    if r == 'r25':
        return R25_DIR, R25_PRIVATE, R25_NAMES
    if r == 'r24':
        return R24_DIR, R24_PRIVATE, R24_NAMES
    if r == 'r23':
        return R23_DIR, R23_PRIVATE, R23_NAMES
    if r == 'r22':
        return R22_DIR, R22_PRIVATE, R22_NAMES
    if r == 'r21':
        return R21_DIR, R21_PRIVATE, R21_NAMES
    if r == 'r20':
        return R20_DIR, R20_PRIVATE, R20_NAMES
    if r == 'r19':
        return R19_DIR, R19_PRIVATE, R19_NAMES
    if r == 'r18':
        return R18_DIR, R18_PRIVATE, R18_NAMES
    if r == 'r17':
        return R17_DIR, R17_PRIVATE, R17_NAMES
    if r == 'r16':
        return R16_DIR, R16_PRIVATE, R16_NAMES
    if r == 'r15':
        return R15_DIR, R15_PRIVATE, R15_NAMES
    if r == 'r14':
        return R14_DIR, R14_PRIVATE, R14_NAMES
    if r == 'r13':
        return R13_DIR, R13_PRIVATE, R13_NAMES
    if r == 'r12':
        return R12_DIR, R12_PRIVATE, R12_NAMES
    if r == 'r11':
        return R11_DIR, R11_PRIVATE, R11_NAMES
    if r == 'r10':
        return R10_DIR, R10_PRIVATE, R10_NAMES
    if r == 'r9':
        return R9_DIR, R9_PRIVATE, R9_NAMES
    if r == 'r8':
        return R8_DIR, R8_PRIVATE, R8_NAMES
    if r == 'r7':
        return R7_DIR, R7_PRIVATE, R7_NAMES
    if r == 'r6':
        return R6_DIR, R6_PRIVATE, R6_NAMES
    if r == 'r5':
        return R5_DIR, R5_PRIVATE, R5_NAMES
    if r == 'r4':
        return R4_DIR, R4_PRIVATE, R4_NAMES
    if r == 'r3':
        return R3_DIR, R3_PRIVATE, R3_NAMES
    if r == 'r2':
        return R2_DIR, R2_PRIVATE, R2_NAMES
    return (R1_DIR, R1_PRIVATE, R1_NAMES) if r == 'r1' else (DIR, PRIVATE, NAMES)


def check(ok, message):
    if not ok:
        raise ValueError(message)


def digest(b):
    return hashlib.sha256(b).hexdigest()


def parse_cpio(raw):
    entries=[]
    pos=0
    seen=set()
    while pos+110<=len(raw):
        check(raw[pos:pos+6]==b'070701','newc header')
        fields=[int(raw[i:i+8],16) for i in range(pos+6,pos+110,8)]
        end_name=pos+110+fields[11]
        check(fields[11]>1 and end_name<=len(raw) and raw[end_name-1]==0,'newc name')
        name=raw[pos+110:end_name-1].decode()
        check(name not in seen and not name.startswith('/') and '..' not in name.split('/')
              and '\0' not in name,'unsafe or duplicate member')
        seen.add(name)
        start_data=(end_name+3)&~3
        end_data=start_data+fields[6]
        end=(end_data+3)&~3
        check(end<=len(raw),'newc truncated')
        entries.append(dict(start=pos,end=end,name=name,data=raw[start_data:end_data]))
        pos=end
        if name=='TRAILER!!!':
            check(not fields[6] and not any(raw[pos:]),'newc trailer')
            return entries
    raise ValueError('missing trailer')


def save(path, data):
    with os.fdopen(os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600),'wb') as f:
        f.write(data)
    check(path.read_bytes()==data,'readback')


def make_seed():
    # The format tool only ever sees a newly created, fixed-name private host file.
    PRIVATE.mkdir(mode=0o700,exist_ok=True)
    check(not PRIVATE.is_symlink() and PRIVATE.stat().st_mode & 0o077==0,'unsafe destination')
    with SEED.open('xb') as f:
        os.fchmod(f.fileno(),0o600)
        f.truncate(SIZE)
    check(SEED.is_file() and not SEED.is_symlink(),'regular file')
    subprocess.run(['make_f2fs','-t','0','-l','data','-T','1782000000','-r','-O',
                    'extra_attr,inode_checksum,sb_checksum,verity,compression',str(SEED)],check=True)


def sparse():
    check(SEED.is_file() and not SEED.is_symlink() and SEED.stat().st_size==SIZE,'wrong blank volume size')
    pages=[]
    h=hashlib.sha256()
    zero=bytes(4096)
    with SEED.open('rb') as f:
        pos=0
        while chunk:=f.read(1024*1024):
            h.update(chunk)
            for i in range(0,len(chunk),4096):
                block=chunk[i:i+4096]
                if block!=zero:
                    pages.append(struct.pack('<I',pos)+block)
                    check(len(pages)<=128,'not a blank seed')
                pos+=1
    check(h.hexdigest()=='251c7e8a86619e9e4320efe2a4f4df85bc3deb3d09114c8e9085f24c99ef7420','unreviewed seed')
    check(len(pages)==14 and all(block[1028:1032]==bytes.fromhex('1020f5f2') for block in pages[:2]),'bad superblock')
    return struct.pack('<III',0x34304f48,SIZE//4096,len(pages))+b''.join(pages)


def sparse_xattr():
    check(XATTR_SEED.is_file() and not XATTR_SEED.is_symlink() and XATTR_SEED.stat().st_size==XATTR_SIZE,'wrong xattr volume size')
    pages=[]
    h=hashlib.sha256()
    zero=bytes(4096)
    with XATTR_SEED.open('rb') as f:
        pos=0
        while chunk:=f.read(1024*1024):
            h.update(chunk)
            for i in range(0,len(chunk),4096):
                block=chunk[i:i+4096]
                if block!=zero:
                    pages.append(struct.pack('<I',pos)+block)
                    check(len(pages)<=64,'not a blank xattr seed')
                pos+=1
    check(h.hexdigest()==XATTR_SEED_SHA,'unreviewed xattr seed')
    check(len(pages)==11 and pages[0][4+1024+56:4+1024+58]==b'\x53\xef','bad ext4 superblock')
    return struct.pack('<III',0x34304f48,XATTR_SIZE//4096,len(pages))+b''.join(pages)


def lab_script(base, r2=False, r3=False, r4=False, r5=False, r6=False, r7=False, r8=False, r9=False, r10=False, r11=False, r12=False, r13=False, r14=False, r15=False, r16=False, r17=False, r18=False, r19=False, r20=False, r21=False, r22=False, r23=False, r24=False, r25=False, r26=False):
    check(digest(base)==BASE_SCRIPT,'boot script changed')
    has_obs = r2 or r3 or r4 or r5 or r6 or r7 or r8 or r9 or r10 or r11 or r12 or r13 or r14 or r15 or r16 or r17 or r18 or r19 or r20 or r21 or r22 or r23 or r24 or r25 or r26
    has_tmpfs_dev = r3 or r4 or r5 or r6 or r7 or r8 or r9 or r10 or r11 or r12 or r13 or r14 or r15 or r16 or r17 or r18 or r19 or r20 or r21 or r22 or r23 or r24 or r25 or r26
    has_stop_debugd = r4 or r5 or r6 or r7 or r8 or r9 or r10 or r11 or r12 or r13 or r14 or r15 or r16 or r17 or r18 or r19 or r20 or r21 or r22 or r23 or r24 or r25 or r26
    has_r5_binder = r5 or r6 or r7 or r8 or r9 or r10 or r11 or r12 or r13 or r14 or r15 or r16 or r17 or r18 or r19 or r20 or r21 or r22 or r23 or r24 or r25 or r26
    has_r6_gate = r6 or r7 or r8 or r9 or r10 or r11 or r12 or r13 or r14 or r15 or r16 or r17 or r18 or r19 or r20 or r21 or r22 or r23 or r24 or r25 or r26
    has_r7_bridge = r7 or r8 or r9 or r10 or r11 or r12 or r13 or r14 or r15 or r16 or r17 or r18 or r19 or r20 or r21 or r22 or r23 or r24 or r25 or r26
    has_xattr_stage = r23 or r24 or r25 or r26
    has_r24_xattr = r24 or r25 or r26
    # Apply reviewed ranges to the pinned v38 script only. The original remains untouched.
    lines=base.decode().splitlines(True)
    def cut(first,last,text=''):
        lines[first-1:last]=[text]+['']*(last-first)
    cut(3,21,'# v40 one-boot HarmonyOS lab. The only data volume is a disposable memfd.\n'
             '[ "$$" = 1 ] && [ "$HOA_V40" = ram-only ] || exit 1\n')
    cut(26,28)
    cut(70,75,'HOA_MODE=ohos\nHOA_TIMER=240\nHOA_WD_TARGET=android\n')
    cut(79,79,'[ "$HOA_SLOT" = _b ] || exit 1\n')
    cut(83,86,'''/bin/hoa_watchdog --timer 240 --target android --run-dir "$HOA_RUN_DIR" &
v40_wd=$!
for wait_tick in 1 2 3 4 5; do
    grep -q '^state=armed .*target=android ' "$HOA_RUN_DIR/watchdog.status" 2>/dev/null && break
    sleep 1
done
kill -0 "$v40_wd" && grep -q '^state=armed .*target=android ' "$HOA_RUN_DIR/watchdog.status" || exit 1
pmsg "v40 selected=hmos-ram watchdog=armed timer=240"
''')
    cut(256,256,'    echo "Local USB diagnostics" > "$G/configs/c.1/strings/0x409/configuration"\n')
    if has_obs:
        cut(262,267,'''    if mkdir -p "$G/functions/acm.gs1" 2>/dev/null; then
        ln -sf "$G/functions/acm.gs1" "$G/configs/c.1/acm.gs1"
    fi
''')
        cut(273,282,'    ip link set lo up 2>/dev/null || true\n    pmsg "stage=1b acm_dual"\n')
    else:
        cut(262,267)
        cut(273,282,'    ip link set lo up 2>/dev/null || true\n    pmsg "stage=1b acm_only"\n')
    if has_stop_debugd:
        cut(292,297,'''            while [ ! -f "${HOA_RUN_DIR}/stop_debugd" ]; do
                /bin/hoa_debugd --port 0 --tty /dev/ttyGS0 --run-dir "$HOA_RUN_DIR" >/dev/null 2>&1 &
                echo "$!" > "${HOA_RUN_DIR}/debugd.pid"
                wait "$!"
                rc=$?
                echo "hoa_debugd exited rc=${rc} up=$(cut -d' ' -f1 /proc/uptime 2>/dev/null || echo 0)" >> "${HOA_RUN_DIR}/debugd_supervisor.log" 2>/dev/null || true
                [ -f "${HOA_RUN_DIR}/stop_debugd" ] && break
                sleep 1
            done
''')
    else:
        cut(293,293,'                /bin/hoa_debugd --port 0 --tty /dev/ttyGS0 --run-dir "$HOA_RUN_DIR" >/dev/null 2>&1\n')
    if r21 or r22 or r23 or r24 or r25 or r26:
        cut(316,319,'''[ "$(cat /sys/kernel/config/usb_gadget/hoa_dbg/functions/acm.gs1/port_num 2>/dev/null)" = "1" ] || rescue_loop "r21_port_mismatch"
[ -f /hoa_boot_events_r21.ko ] && insmod /hoa_boot_events_r21.ko 2>/dev/null || rescue_loop "r21_observer_failed"
pmsg "r5 observer=ready"
''')
    elif r20:
        cut(316,319,'''[ "$(cat /sys/kernel/config/usb_gadget/hoa_dbg/functions/acm.gs1/port_num 2>/dev/null)" = "1" ] || rescue_loop "r20_port_mismatch"
[ -f /hoa_boot_events_r20.ko ] && insmod /hoa_boot_events_r20.ko 2>/dev/null || rescue_loop "r20_observer_failed"
pmsg "r5 observer=ready"
''')
    elif r18 or r19:
        cut(316,319,'''[ "$(cat /sys/kernel/config/usb_gadget/hoa_dbg/functions/acm.gs1/port_num 2>/dev/null)" = "1" ] || rescue_loop "r18_port_mismatch"
[ -f /hoa_boot_events_r18.ko ] && insmod /hoa_boot_events_r18.ko 2>/dev/null || rescue_loop "r18_observer_failed"
pmsg "r5 observer=ready"
''')
    elif r17:
        cut(316,319,'''[ "$(cat /sys/kernel/config/usb_gadget/hoa_dbg/functions/acm.gs1/port_num 2>/dev/null)" = "1" ] || rescue_loop "r17_port_mismatch"
[ -f /hoa_boot_events_r17.ko ] && insmod /hoa_boot_events_r17.ko 2>/dev/null || rescue_loop "r17_observer_failed"
pmsg "r5 observer=ready"
''')
    elif r16:
        cut(316,319,'''[ "$(cat /sys/kernel/config/usb_gadget/hoa_dbg/functions/acm.gs1/port_num 2>/dev/null)" = "1" ] || rescue_loop "r16_port_mismatch"
[ -f /hoa_boot_events_r16.ko ] && insmod /hoa_boot_events_r16.ko 2>/dev/null || rescue_loop "r16_observer_failed"
pmsg "r5 observer=ready"
''')
    elif r15:
        cut(316,319,'''[ "$(cat /sys/kernel/config/usb_gadget/hoa_dbg/functions/acm.gs1/port_num 2>/dev/null)" = "1" ] || rescue_loop "r15_port_mismatch"
[ -f /hoa_boot_events_r15.ko ] && insmod /hoa_boot_events_r15.ko 2>/dev/null || rescue_loop "r15_observer_failed"
pmsg "r5 observer=ready"
''')
    elif r14:
        cut(316,319,'''[ "$(cat /sys/kernel/config/usb_gadget/hoa_dbg/functions/acm.gs1/port_num 2>/dev/null)" = "1" ] || rescue_loop "r14_port_mismatch"
[ -f /hoa_boot_events_r14.ko ] && insmod /hoa_boot_events_r14.ko 2>/dev/null || rescue_loop "r14_observer_failed"
pmsg "r5 observer=ready"
''')
    elif r13:
        cut(316,319,'''[ "$(cat /sys/kernel/config/usb_gadget/hoa_dbg/functions/acm.gs1/port_num 2>/dev/null)" = "1" ] || rescue_loop "r13_port_mismatch"
[ -f /hoa_boot_events_r13.ko ] && insmod /hoa_boot_events_r13.ko 2>/dev/null || rescue_loop "r13_observer_failed"
pmsg "r5 observer=ready"
''')
    elif r12:
        cut(316,319,'''[ "$(cat /sys/kernel/config/usb_gadget/hoa_dbg/functions/acm.gs1/port_num 2>/dev/null)" = "1" ] || rescue_loop "r12_port_mismatch"
[ -f /hoa_boot_events_r12.ko ] && insmod /hoa_boot_events_r12.ko 2>/dev/null || rescue_loop "r12_observer_failed"
pmsg "r5 observer=ready"
''')
    elif r11:
        cut(316,319,'''[ "$(cat /sys/kernel/config/usb_gadget/hoa_dbg/functions/acm.gs1/port_num 2>/dev/null)" = "1" ] || rescue_loop "r11_port_mismatch"
[ -f /hoa_boot_events_r11.ko ] && insmod /hoa_boot_events_r11.ko 2>/dev/null || rescue_loop "r11_observer_failed"
pmsg "r5 observer=ready"
''')
    elif r10:
        cut(316,319,'''[ "$(cat /sys/kernel/config/usb_gadget/hoa_dbg/functions/acm.gs1/port_num 2>/dev/null)" = "1" ] || rescue_loop "r10_port_mismatch"
[ -f /hoa_boot_events_r10.ko ] && insmod /hoa_boot_events_r10.ko 2>/dev/null || rescue_loop "r10_observer_failed"
pmsg "r5 observer=ready"
''')
    elif r9:
        cut(316,319,'''[ "$(cat /sys/kernel/config/usb_gadget/hoa_dbg/functions/acm.gs1/port_num 2>/dev/null)" = "1" ] || rescue_loop "r9_port_mismatch"
[ -f /hoa_boot_events_r9.ko ] && insmod /hoa_boot_events_r9.ko 2>/dev/null || rescue_loop "r9_observer_failed"
pmsg "r5 observer=ready"
''')
    elif r8:
        cut(316,319,'''[ "$(cat /sys/kernel/config/usb_gadget/hoa_dbg/functions/acm.gs1/port_num 2>/dev/null)" = "1" ] || rescue_loop "r8_port_mismatch"
[ -f /hoa_boot_events_r8.ko ] && insmod /hoa_boot_events_r8.ko 2>/dev/null || rescue_loop "r8_observer_failed"
pmsg "r5 observer=ready"
''')
    elif r7:
        cut(316,319,'''[ "$(cat /sys/kernel/config/usb_gadget/hoa_dbg/functions/acm.gs1/port_num 2>/dev/null)" = "1" ] || rescue_loop "r7_port_mismatch"
[ -f /hoa_boot_events_r7.ko ] && insmod /hoa_boot_events_r7.ko 2>/dev/null || rescue_loop "r7_observer_failed"
pmsg "r5 observer=ready"
''')
    elif has_r5_binder:
        cut(316,319,'''[ "$(cat /sys/kernel/config/usb_gadget/hoa_dbg/functions/acm.gs1/port_num 2>/dev/null)" = "1" ] || rescue_loop "r5_port_mismatch"
[ -f /hoa_boot_events_r5.ko ] && insmod /hoa_boot_events_r5.ko 2>/dev/null || rescue_loop "r5_observer_failed"
pmsg "r5 observer=ready"
''')
        if r25:
            check('/bin/ram_xattr --patch-egl ' in script
                  and '/bin/ram_xattr --patch-libq ' in script
                  and '/root/tmp/.hoa_xattr/libEGL.z.so' in script
                  and '/root/tmp/.hoa_xattr/libq.z.so' in script
                  and 'r25_ready' in script,
                  'missing r25 AT_SECURE libEGL/libq hooks')
        if r26:
            check('/bin/ram_xattr --patch-egl ' in script
                  and '/bin/ram_xattr --patch-libq ' not in script
                  and '/root/tmp/.hoa_xattr/libEGL.z.so' in script
                  and 'watch_v40r26_sd' in script
                  and 'hl_r26_${w_tick}.txt' in script
                  and 'r26_ready' in script,
                  'missing r26 AT_SECURE libEGL-only / watcher hooks')
    elif r4:
        cut(316,319,'''[ "$(cat /sys/kernel/config/usb_gadget/hoa_dbg/functions/acm.gs1/port_num 2>/dev/null)" = "1" ] || rescue_loop "r4_port_mismatch"
[ -f /hoa_boot_events_r4.ko ] && insmod /hoa_boot_events_r4.ko 2>/dev/null || rescue_loop "r4_observer_failed"
pmsg "r4 observer=ready"
''')
    elif has_obs:
        cut(316,319,'''[ "$(cat /sys/kernel/config/usb_gadget/hoa_dbg/functions/acm.gs1/port_num 2>/dev/null)" = "1" ] || rescue_loop "r2_port_mismatch"
[ -f /hoa_boot_events.ko ] && insmod /hoa_boot_events.ko 2>/dev/null || rescue_loop "r2_observer_failed"
pmsg "r2 observer=ready"
''')
    else:
        cut(316,319)
    allow='hmos6_system,ohos_system,hmos6_vendor,ohos_vendor,hmos6_sys_prod,sys_prod,hmos6_chip_prod,chip_prod,hmos6_cust,cust,halium_system,halium_apex,vendor,odm,vendor_dlkm,system_dlkm,my_product'
    cut(329,329,'    /bin/hoa_dynparts "$super_dev" --slot "$slot" --only '+allow+' || rescue_loop "dynparts_failed"\n')
    cut(356,356)
    cut(406,407,'# Never resolve a physical data partition.\n')
    if has_xattr_stage:
        if has_r24_xattr:
            cut(412,464,'''/bin/ram_data || rescue_loop "v40_memfd_mount_failed"
grep -q '^/dev/hoa40-loop[0-9]* /root/data f2fs rw,' /proc/mounts || rescue_loop "v40_memfd_check_failed"
pmsg "v40 data=memfd f2fs fresh"
xa_out="$(/bin/ram_xattr 2>&1)" || { pmsg "v40r21 hdag xerr_$(printf '%s' "$xa_out" | tr -cs 'A-Za-z0-9_.-' '_' | cut -c1-44)"; rescue_loop "v40r24_xattr_mount_failed"; }
grep -q '^/dev/hoa40-xattr[0-9]* /root/tmp/\\.hoa_xattr ext4 rw,' /proc/mounts || rescue_loop "v40r24_xattr_check_failed"
/bin/stage_con --setcon u:object_r:system_etc_file:s0 /root/tmp/.hoa_xattr || rescue_loop "r24_xattr_root_con"
pmsg "v40r24 xattr=memfd ext4 fresh"
bind_xattr_ro() {
    mount -o bind "$1" "$2" 2>/dev/null && mount -o bind,remount,ro,nodev "$2" 2>/dev/null
}
# Keep the v38 optional application set.
''')
        else:
            cut(412,464,'''/bin/ram_data || rescue_loop "v40_memfd_mount_failed"
grep -q '^/dev/hoa40-loop[0-9]* /root/data f2fs rw,' /proc/mounts || rescue_loop "v40_memfd_check_failed"
pmsg "v40 data=memfd f2fs fresh"
/bin/ram_xattr || rescue_loop "v40r23_xattr_mount_failed"
grep -q '^/dev/hoa40-xattr[0-9]* /root/tmp/\\.hoa_xattr ext4 rw,' /proc/mounts || rescue_loop "v40r23_xattr_check_failed"
/bin/stage_con --setcon u:object_r:system_etc_file:s0 /root/tmp/.hoa_xattr || rescue_loop "r23_xattr_root_con"
pmsg "v40r23 xattr=memfd ext4 fresh"
bind_xattr_ro() {
    mount -o bind "$1" "$2" 2>/dev/null && mount -o bind,remount,ro,nodev "$2" 2>/dev/null
}
# Keep the v38 optional application set.
''')
        cut(465,465,'mkdir -p /root/tmp/.hoa_xattr/.hoa_empty_app && /bin/stage_con --setcon u:object_r:system_file:s0 /root/tmp/.hoa_xattr/.hoa_empty_app || rescue_loop "r23_empty_app_con"\n')
        cut(482,482,'        bind_xattr_ro /root/tmp/.hoa_xattr/.hoa_empty_app "$opt_app" && trim_cnt=$((trim_cnt + 1)) || true\n')
        cut(490,494,'''mkdir -p /root/data/vendor/halium-nv /root/data/log/dict /root/data/log/hilog 2>/dev/null || true
mount -t tmpfs -o nosuid,nodev,mode=0755,size=48M tmpfs /root/data/vendor/halium-nv 2>/dev/null || true
chmod 0775 /root/data/log/dict /root/data/log/hilog 2>/dev/null || true
chown 1036:1007 /root/data/log/dict /root/data/log/hilog 2>/dev/null || true
''')
    else:
        cut(412,464,'''/bin/ram_data || rescue_loop "v40_memfd_mount_failed"
grep -q '^/dev/hoa40-loop[0-9]* /root/data f2fs rw,' /proc/mounts || rescue_loop "v40_memfd_check_failed"
pmsg "v40 data=memfd f2fs fresh"
# Keep the v38 optional application set.
''')
    if has_r7_bridge:
        if has_xattr_stage:
            cut(500,508,'''HOA_STAGE_IDX=0
bind_ro_if_present() {
    src="$1"; dst="$2"
    if [ -f "$src" ] && [ -e "$dst" ]; then
        real_src="$src"
        case "$src" in
            /hoa_hal/*|/run/hoa_debug/*|/root/chip_prod/*)
                HOA_STAGE_IDX=$((HOA_STAGE_IDX + 1))
                staged="/root/tmp/.hoa_xattr/f_${HOA_STAGE_IDX}"
                cp -f "$src" "$staged" 2>/dev/null || return 1
                chmod 0644 "$staged" 2>/dev/null || true
                if ! /bin/stage_con --copycon "$dst" "$staged" 2>/dev/null; then
                    case "$dst" in
                        *.so) fb_con="u:object_r:vendor_lib_file:s0" ;;
                        /root/system/etc/*) fb_con="u:object_r:system_etc_file:s0" ;;
                        *) fb_con="u:object_r:vendor_etc_file:s0" ;;
                    esac
                    /bin/stage_con --setcon "$fb_con" "$staged" 2>/dev/null || rescue_loop "r23_stage_con_failed"
                fi
                real_src="$staged"
                ;;
        esac
        mount -o bind "$real_src" "$dst" 2>/dev/null && mount -o bind,remount,ro,nodev "$dst" 2>/dev/null && return 0
    fi
    return 1
}
''' + ('''if [ -f /root/chip_prod/lib64/hybris/libEGL.z.so ]; then
    /bin/ram_xattr --patch-egl /root/chip_prod/lib64/hybris/libEGL.z.so /root/tmp/.hoa_xattr/libEGL.z.so || rescue_loop "r26_libegl_patch"
    /bin/stage_con --setcon u:object_r:vendor_lib_file:s0 /root/tmp/.hoa_xattr/libEGL.z.so || rescue_loop "r26_libegl_con"
    bind_xattr_ro /root/tmp/.hoa_xattr/libEGL.z.so /root/chip_prod/lib64/hybris/libEGL.z.so || rescue_loop "r26_libegl_bind"
    pmsg "v40r26 patched libEGL AT_SECURE fallback -> /chip_prod/lib64/hybris (libq untouched)"
fi
''' if r26 else ('''if [ -f /root/chip_prod/lib64/hybris/libEGL.z.so ]; then
    /bin/ram_xattr --patch-egl /root/chip_prod/lib64/hybris/libEGL.z.so /root/tmp/.hoa_xattr/libEGL.z.so || rescue_loop "r25_libegl_patch"
    /bin/stage_con --setcon u:object_r:vendor_lib_file:s0 /root/tmp/.hoa_xattr/libEGL.z.so || rescue_loop "r25_libegl_con"
    bind_xattr_ro /root/tmp/.hoa_xattr/libEGL.z.so /root/chip_prod/lib64/hybris/libEGL.z.so || rescue_loop "r25_libegl_bind"
    pmsg "v40r25 patched libEGL AT_SECURE fallback -> /chip_prod/lib64/hybris"
fi
if [ -f /root/chip_prod/lib64/hybris/linker/libq.z.so ]; then
    if /bin/ram_xattr --patch-libq /root/chip_prod/lib64/hybris/linker/libq.z.so /root/tmp/.hoa_xattr/libq.z.so 2>/dev/null; then
        /bin/stage_con --setcon u:object_r:vendor_lib_file:s0 /root/tmp/.hoa_xattr/libq.z.so || rescue_loop "r25_libq_con"
        bind_xattr_ro /root/tmp/.hoa_xattr/libq.z.so /root/chip_prod/lib64/hybris/linker/libq.z.so || rescue_loop "r25_libq_bind"
        pmsg "v40r25 patched libq AT_SECURE fallback -> +/android/vendor/lib64/egl"
    fi
fi
''' if r25 else '')))
        else:
            cut(500,508,'''mkdir -p /root/tmp/.hoa_stage 2>/dev/null || true
HOA_STAGE_IDX=0
bind_ro_if_present() {
    src="$1"; dst="$2"
    if [ -f "$src" ] && [ -e "$dst" ]; then
        real_src="$src"
        case "$src" in
            /hoa_hal/*|/run/hoa_debug/*)
                HOA_STAGE_IDX=$((HOA_STAGE_IDX + 1))
                staged="/root/tmp/.hoa_stage/f_${HOA_STAGE_IDX}"
                cp -f "$src" "$staged" 2>/dev/null || return 1
                chmod 0644 "$staged" 2>/dev/null || true
                if ! /bin/stage_con --copycon "$dst" "$staged" 2>/dev/null; then
                    case "$dst" in
                        *.so) fb_con="u:object_r:vendor_lib_file:s0" ;;
                        /root/system/etc/*) fb_con="u:object_r:system_etc_file:s0" ;;
                        *) fb_con="u:object_r:vendor_etc_file:s0" ;;
                    esac
                    /bin/stage_con --setcon "$fb_con" "$staged" 2>/dev/null || rescue_loop "r7_stage_con_failed"
                fi
                real_src="$staged"
                ;;
        esac
        mount -o bind "$real_src" "$dst" 2>/dev/null && mount -o bind,remount,ro,nodev "$dst" 2>/dev/null && return 0
    fi
    return 1
}
''')
        # Add native SELinux secon to all 15 HDF host services in init.hmos6_waffle.cfg
        # (and in r19+, include hdf_devmgr directly in chip_prod cfg so init starts it cleanly
        # without needing kernel_40 -> vendor_etc_file_40 access to Kirin-specific vendor cfgs).
        hdf_devmgr_entry = '''            "name": "hdf_devmgr",
            "path": ["/vendor/bin/hdf_devmgr"],
            "uid": "hdf_devmgr",
            "gid": ["hdf_devmgr", "readproc", "uhdf_driver", "data_reserve"],
            "start-mode": "boot",
            "secon": "u:r:hdf_devmgr:s0",
            "bootevents": [
                "bootevent.hdf_devmgr.ready"
            ],
            "sandbox": 0
        },
        {
''' if (r19 or r20 or r21 or r22 or r23 or r24 or r25 or r26) else ''
        cut(634,747,hdf_devmgr_entry + '''            "name": "composer_host",
            "path": ["/vendor/bin/hdf_devhost", "-i", "0", "-n", "composer_host", "-p", "-8", "-s", "1"],
            "uid": "composer_host",
            "gid": ["composer_host", "graphics", "dev_dma_heap"],
            "caps": ["SYS_NICE"],
            "secon": "u:r:composer_host:s0",
            "sandbox": 0
        },
        {
            "name": "allocator_host",
            "path": ["/vendor/bin/hdf_devhost", "-i", "1", "-n", "allocator_host"],
            "uid": "allocator_host",
            "gid": ["allocator_host", "graphics", "dev_dma_heap"],
            "secon": "u:r:allocator_host:s0",
            "sandbox": 0
        },
        {
            "name": "audio_host",
            "path": ["/vendor/bin/hdf_devhost", "-i", "2", "-n", "audio_host"],
            "uid": "audio_host",
            "gid": ["audio_host", "uhdf_driver", "audio"],
            "caps": ["SYS_NICE"],
            "secon": "u:r:audio_host:s0",
            "sandbox": 0
        },
        {
            "name": "wifi_host",
            "path": ["/vendor/bin/hdf_devhost", "-i", "3", "-n", "wifi_host"],
            "uid": "wifi_host",
            "gid": ["wifi_host", "wifi_group", "netsys_socket", "uhdf_driver"],
            "caps": ["DAC_OVERRIDE", "DAC_READ_SEARCH", "NET_ADMIN", "NET_RAW"],
            "secon": "u:r:wifi_host:s0",
            "sandbox": 0
        },
        {
            "name": "user_auth_host",
            "path": ["/vendor/bin/hdf_devhost", "-i", "4", "-n", "user_auth_host"],
            "uid": "user_auth_host",
            "gid": ["user_auth_host", "uhdf_driver"],
            "secon": "u:r:user_auth_host:s0",
            "sandbox": 0
        },
        {
            "name": "pin_auth_host",
            "path": ["/vendor/bin/hdf_devhost", "-i", "5", "-n", "pin_auth_host"],
            "uid": "pin_auth_host",
            "gid": ["pin_auth_host", "uhdf_driver", "deviceprivate"],
            "secon": "u:r:pin_auth_host:s0",
            "sandbox": 0
        },
        {
            "name": "power_host",
            "path": ["/vendor/bin/hdf_devhost", "-i", "6", "-n", "power_host"],
            "uid": "power_host",
            "gid": ["power_host", "system", "log", "uhdf_driver"],
            "caps": ["BLOCK_SUSPEND"],
            "secon": "u:r:power_host:s0",
            "sandbox": 0
        },
        {
            "name": "vibrator_host",
            "path": ["/vendor/bin/hdf_devhost", "-i", "7", "-n", "vibrator_host"],
            "uid": "vibrator_host",
            "gid": ["vibrator_host", "uhdf_driver"],
            "secon": "u:r:vibrator_host:s0",
            "sandbox": 0
        },
        {
            "name": "light_host",
            "path": ["/vendor/bin/hdf_devhost", "-i", "8", "-n", "light_host"],
            "uid": "light_host",
            "gid": ["light_host", "uhdf_driver"],
            "secon": "u:r:light_host:s0",
            "sandbox": 0
        },
        {
            "name": "wpa_host",
            "ondemand": true,
            "path": ["/vendor/bin/hdf_devhost", "-i", "9", "-n", "wpa_host"],
            "uid": "wifi",
            "gid": ["wifi", "wifi_group", "wifi_host", "netsys_socket", "uhdf_driver"],
            "caps": ["DAC_OVERRIDE", "DAC_READ_SEARCH", "NET_ADMIN", "NET_RAW"],
            "permission": ["ohos.permission.ACCESS_CERT_MANAGER"],
            "secon": "u:r:wifi_host:s0",
            "sandbox": 0
        },
        {
            "name": "hostapd_host",
            "ondemand": true,
            "path": ["/vendor/bin/hdf_devhost", "-i", "10", "-n", "hostapd_host"],
            "uid": "wifi",
            "gid": ["wifi", "wifi_group", "wifi_host", "netsys_socket", "uhdf_driver"],
            "caps": ["DAC_OVERRIDE", "DAC_READ_SEARCH", "NET_ADMIN", "NET_RAW"],
            "secon": "u:r:wifi_host:s0",
            "sandbox": 0
        },
        {
            "name": "codec_host",
            "path": ["/vendor/bin/hdf_devhost", "-i", "11", "-n", "codec_host"],
            "uid": "codec_host",
            "gid": ["codec_host", "uhdf_driver", "graphics", "dev_dma_heap"],
            "secon": "u:r:codec_host:s0",
            "sandbox": 0
        },
        {
            "name": "sensor_host",
            "path": ["/vendor/bin/hdf_devhost", "-i", "12", "-n", "sensor_host"],
            "uid": "sensor_host",
            "gid": ["sensor_host", "uhdf_driver"],
            "secon": "u:r:sensor_host:s0",
            "sandbox": 0
        },
        {
            "name": "blue_host",
            "path": ["/vendor/bin/hdf_devhost", "-i", "13", "-n", "blue_host"],
            "uid": "blue_host",
            "gid": ["blue_host", "uhdf_driver", "radio"],
            "caps": ["NET_ADMIN", "SYS_NICE", "BLOCK_SUSPEND"],
            "secon": "u:r:blue_host:s0",
            "sandbox": 0
        },
        {
            "name": "a2dp_host",
            "path": ["/vendor/bin/hdf_devhost", "-i", "14", "-n", "a2dp_host"],
            "uid": "a2dp_host",
            "gid": ["a2dp_host", "uhdf_driver", "audio", "bluetooth"],
            "secon": "u:r:a2dp_host:s0",
            "sandbox": 0
        },
''')
    cut(908,915)
    if has_r24_xattr:
        cut(920,927,'''printf '# v40 data is ephemeral and pre-mounted\\n' > /root/tmp/.hoa_xattr/.hmos6-fstab || rescue_loop "mask_create"
chmod 0644 /root/tmp/.hoa_xattr/.hmos6-fstab
[ -f /root/vendor/etc/fstab.kirin9000s ] || rescue_loop "no_vendor_fstab"
/bin/stage_con --copycon /root/vendor/etc/fstab.kirin9000s /root/tmp/.hoa_xattr/.hmos6-fstab || /bin/stage_con --setcon u:object_r:vendor_etc_file:s0 /root/tmp/.hoa_xattr/.hmos6-fstab || rescue_loop "fstab_con"
for fst in /root/vendor/etc/fstab.kirin9000s /root/vendor/etc/fstab.waffle; do
    [ -f "$fst" ] || continue
    bind_xattr_ro /root/tmp/.hoa_xattr/.hmos6-fstab "$fst" || rescue_loop "fstab_mask"
    grep -q '^# v40 data is ephemeral' "$fst" || rescue_loop "fstab_verify"
done
printf '{"jobs":[],"services":[]}\\n' > /root/tmp/.hoa_xattr/.hmos6-empty.cfg
chmod 0644 /root/tmp/.hoa_xattr/.hmos6-empty.cfg
/bin/stage_con --setcon u:object_r:vendor_etc_file:s0 /root/tmp/.hoa_xattr/.hmos6-empty.cfg || rescue_loop "empty_cfg_con"
for ktp in /root/vendor/etc/init/aptouch_daemon.cfg /root/vendor/etc/init/touchscreen.cfg; do
    [ -f "$ktp" ] && bind_xattr_ro /root/tmp/.hoa_xattr/.hmos6-empty.cfg "$ktp" 2>/dev/null || true
done
''')
        cut(1012,1019,'''    printf '{"jobs":[{"name":"init","cmds":["setparam sys.usb.configfs 0","setparam persist.hdc.mode.usb disable","setparam persist.hdc.mode.tcp disable"]}]}\\n' > /root/tmp/.hoa_xattr/.ohos_usb_keepdbg.cfg
    chmod 0644 /root/tmp/.hoa_xattr/.ohos_usb_keepdbg.cfg
    /bin/stage_con --setcon u:object_r:vendor_etc_file:s0 /root/tmp/.hoa_xattr/.ohos_usb_keepdbg.cfg || rescue_loop "usb_cfg_con"
    for ousb in \\
        /root/vendor/etc/init/init.usb.configfs.cfg \\
        /root/vendor/etc/init/init.hw_usb.cfg \\
        /root/vendor/etc/init.kirin9000s.usb.cfg \\
        /root/vendor/etc/init.product.phone.usb.cfg; do
        [ -f "$ousb" ] && bind_xattr_ro /root/tmp/.hoa_xattr/.ohos_usb_keepdbg.cfg "$ousb" 2>/dev/null || true
    done
''')
    else:
        cut(920,923,'''printf '# v40 data is ephemeral and pre-mounted\\n' > /root/mnt/.hmos6-fstab || rescue_loop "mask_create"
[ -f /root/vendor/etc/fstab.kirin9000s ] || rescue_loop "no_vendor_fstab"
for fst in /root/vendor/etc/fstab.kirin9000s /root/vendor/etc/fstab.waffle; do
    [ -f "$fst" ] || continue
    mount -o bind,ro /root/mnt/.hmos6-fstab "$fst" || rescue_loop "fstab_mask"
    grep -q '^# v40 data is ephemeral' "$fst" || rescue_loop "fstab_verify"
done
''')
        cut(1012,1012,'''    printf '{"jobs":[{"name":"init","cmds":["setparam sys.usb.configfs 0","setparam persist.hdc.mode.usb disable","setparam persist.hdc.mode.tcp disable"]}]}\\n' > /root/mnt/.ohos_usb_keepdbg.cfg
''')
    if has_r5_binder:
        cut(1020,1061,'    # v40r5: omit stale pre-switch_root devtmpfs chmod loop (prevents u:r:kernel device AVC flood).\n')
    else:
        cut(1022,1033)
    if has_tmpfs_dev:
        cut(1132,1135,'''for vf in /proc /sys; do
    mkdir -p "/root${vf}" 2>/dev/null || true
    mount --bind "$vf" "/root${vf}" 2>/dev/null || true
done
mkdir -p /root/dev 2>/dev/null || true
mount -t tmpfs -o nosuid,mode=0755 tmpfs /root/dev || rescue_loop "dev_tmpfs_failed"
for item in /dev/*; do
    [ -e "$item" ] || [ -L "$item" ] || continue
    base="${item#/dev/}"
    [ "$base" = "pts" ] && continue
    cp -a "$item" "/root/dev/$base" 2>/dev/null || true
done
mkdir -p /root/dev/pts /root/dev/shm /root/dev/socket 2>/dev/null || true
mount -t devpts -o mode=0620 devpts /root/dev/pts 2>/dev/null || true
grep -q '^tmpfs /root/dev tmpfs ' /proc/mounts || rescue_loop "dev_tmpfs_verify"
[ -c /root/dev/null ] && [ -c /root/dev/kmsg ] && [ -c /root/dev/kgsl-3d0 ] || rescue_loop "dev_tmpfs_nodes"
pmsg "v40r3 dev=tmpfs nodes=ready"
''')
        if has_r7_bridge:
            cil_path = '/hoa_v40r21_sm8650.cil' if (r21 or r22 or r23 or r24 or r25 or r26) else ('/hoa_v40r20_sm8650.cil' if r20 else ('/hoa_v40r18_sm8650.cil' if (r18 or r19) else ('/hoa_v40r17_sm8650.cil' if r17 else ('/hoa_v40r16_sm8650.cil' if r16 else ('/hoa_v40r15_sm8650.cil' if r15 else ('/hoa_v40r14_sm8650.cil' if r14 else ('/hoa_v40r13_sm8650.cil' if r13 else ('/hoa_v40r12_sm8650.cil' if r12 else ('/hoa_v40r11_sm8650.cil' if r11 else ('/hoa_v40r10_sm8650.cil' if r10 else ('/hoa_v40r9_sm8650.cil' if r9 else ('/hoa_v40r8_sm8650.cil' if r8 else '/hoa_v40r7_sm8650.cil'))))))))))))
            tag_msg = 'v40r21 stage_con=ok cil=r21_ready' if (r21 or r22 or r23 or r24 or r25 or r26) else ('v40r20 stage_con=ok cil=r20_ready' if r20 else ('v40r18 stage_con=ok cil=r18_ready' if (r18 or r19) else ('v40r17 stage_con=ok cil=r17_ready' if r17 else ('v40r16 stage_con=ok cil=r16_ready' if r16 else ('v40r15 stage_con=ok cil=r15_ready' if r15 else ('v40r14 stage_con=ok cil=r14_ready' if r14 else ('v40r13 stage_con=ok cil=r13_ready' if r13 else ('v40r12 stage_con=ok cil=r12_ready' if r12 else ('v40r11 stage_con=ok cil=r11_ready' if r11 else ('v40r10 stage_con=ok cil=r10_ready' if r10 else ('v40r9 stage_con=ok cil=r9_ready' if r9 else ('v40r8 stage_con=ok cil=r8_ready' if r8 else 'v40r7 stage_con=ok cil=r7_ready'))))))))))))
            extra_r8 = ('chmod 1777 /root/dev/shm 2>/dev/null || true\n'
                        '[ -d /root/dev/dma_heap ] && /bin/stage_con --setcon u:object_r:dev_dma_heap_file:s0 /root/dev/dma_heap 2>/dev/null || true\n'
                        'for dh in /root/dev/dma_heap/*; do [ -c "$dh" ] && /bin/stage_con --setcon u:object_r:dev_dma_heap_file:s0 "$dh" 2>/dev/null || true; done\n'
                        '[ -d /root/dev/dri ] && /bin/stage_con --setcon u:object_r:dev_dri_file:s0 /root/dev/dri 2>/dev/null || true\n'
                        'for dr in /root/dev/dri/*; do [ -c "$dr" ] && /bin/stage_con --setcon u:object_r:dev_dri_file:s0 "$dr" 2>/dev/null || true; done\n'
                        '[ -d /root/data/log/hilog ] && /bin/stage_con --setcon u:object_r:data_hilogd_file:s0 /root/data/log/hilog 2>/dev/null || true\n'
                        '[ -d /root/data/log/dict ] && /bin/stage_con --setcon u:object_r:data_hilogd_file:s0 /root/data/log/dict 2>/dev/null || true\n') if (r18 or r19 or r20 or r21 or r22 or r23 or r24 or r25 or r26) else (
                       ('[ -d /root/data/log/hilog ] && /bin/stage_con --setcon u:object_r:data_hilogd_file:s0 /root/data/log/hilog 2>/dev/null || true\n'
                        '[ -d /root/data/log/dict ] && /bin/stage_con --setcon u:object_r:data_hilogd_file:s0 /root/data/log/dict 2>/dev/null || true\n') if (r10 or r11 or r12 or r13 or r14 or r15 or r16 or r17) else (
                       ('[ -d /root/data/log/hilog ] && /bin/stage_con --setcon u:object_r:data_log:s0 /root/data/log/hilog 2>/dev/null || true\n'
                        '[ -d /root/data/log/dict ] && /bin/stage_con --setcon u:object_r:data_log:s0 /root/data/log/dict 2>/dev/null || true\n') if (r8 or r9) else ''))
            r11_r12_tag = 'r21' if (r21 or r22 or r23 or r24 or r25 or r26) else ('r20' if r20 else ('r18' if (r18 or r19) else ('r17' if r17 else ('r16' if r16 else ('r15' if r15 else ('r14' if r14 else ('r13' if r13 else ('r12' if r12 else 'r11'))))))))
            extra_r19_dac = '\\nbootevent.hdf_devmgr.ready=hdf_devmgr:hdf_devmgr:0775\\nbootevent.composer_host.ready=composer_host:composer_host:0775' if (r19 or r20 or r21 or r22 or r23 or r24 or r25 or r26) else ''
            sdir = '/root/tmp/.hoa_xattr' if has_xattr_stage else '/root/mnt'
            bcmd = 'bind_xattr_ro' if has_xattr_stage else 'mount -o bind,ro'
            r15_sys_pctx = (
                f"if [ -f /root/system/etc/selinux/targeted/contexts/parameter_contexts ]; then\n"
                f"    cp /root/system/etc/selinux/targeted/contexts/parameter_contexts {sdir}/.sys_parameter_contexts_{r11_r12_tag} || rescue_loop \"{r11_r12_tag}_spctx_copy\"\n"
                f"    printf '\\nandroid.composer. u:object_r:bootevent_param:s0\\nandroid.composer.ready u:object_r:bootevent_param:s0\\n' >> {sdir}/.sys_parameter_contexts_{r11_r12_tag} || rescue_loop \"{r11_r12_tag}_spctx_append\"\n"
                f"    chmod 0644 {sdir}/.sys_parameter_contexts_{r11_r12_tag}\n"
                f"    /bin/stage_con --copycon /root/system/etc/selinux/targeted/contexts/parameter_contexts {sdir}/.sys_parameter_contexts_{r11_r12_tag} || rescue_loop \"{r11_r12_tag}_spctx_con\"\n"
                f"    {bcmd} {sdir}/.sys_parameter_contexts_{r11_r12_tag} /root/system/etc/selinux/targeted/contexts/parameter_contexts || rescue_loop \"{r11_r12_tag}_spctx_bind\"\n"
                f"fi\n"
                f"if [ -f /root/system/etc/param/ohos.para.dac ]; then\n"
                f"    cp /root/system/etc/param/ohos.para.dac {sdir}/.ohos_para_dac_{r11_r12_tag} || rescue_loop \"{r11_r12_tag}_dac_copy\"\n"
                f"    printf '\\nandroid.composer.=root:root:0775\\nandroid.composer.ready=root:root:0775{extra_r19_dac}\\n' >> {sdir}/.ohos_para_dac_{r11_r12_tag} || rescue_loop \"{r11_r12_tag}_dac_append\"\n"
                f"    chmod 0644 {sdir}/.ohos_para_dac_{r11_r12_tag}\n"
                f"    /bin/stage_con --copycon /root/system/etc/param/ohos.para.dac {sdir}/.ohos_para_dac_{r11_r12_tag} || rescue_loop \"{r11_r12_tag}_dac_con\"\n"
                f"    {bcmd} {sdir}/.ohos_para_dac_{r11_r12_tag} /root/system/etc/param/ohos.para.dac || rescue_loop \"{r11_r12_tag}_dac_bind\"\n"
                f"fi\n"
                f"grep -q 'android.composer.ready u:object_r:bootevent_param:s0' /root/system/etc/selinux/targeted/contexts/parameter_contexts || rescue_loop \"{r11_r12_tag}_spctx_verify\"\n"
                f"grep -q 'android.composer.ready=root:root:0775' /root/system/etc/param/ohos.para.dac || rescue_loop \"{r11_r12_tag}_dac_verify\"\n"
            ) if (r16 or r17 or r18 or r19 or r20 or r21 or r22 or r23 or r24 or r25 or r26) else ((
                "if [ -f /root/system/etc/selinux/targeted/contexts/parameter_contexts ]; then\n"
                "    cp /root/system/etc/selinux/targeted/contexts/parameter_contexts /root/mnt/.sys_parameter_contexts_r15 || rescue_loop \"r15_spctx_copy\"\n"
                "    printf '\\nandroid.composer.ready u:object_r:bootevent_param:s0\\n' >> /root/mnt/.sys_parameter_contexts_r15 || rescue_loop \"r15_spctx_append\"\n"
                "    chmod 0644 /root/mnt/.sys_parameter_contexts_r15\n"
                "    /bin/stage_con --copycon /root/system/etc/selinux/targeted/contexts/parameter_contexts /root/mnt/.sys_parameter_contexts_r15 || rescue_loop \"r15_spctx_con\"\n"
                "    mount -o bind,ro /root/mnt/.sys_parameter_contexts_r15 /root/system/etc/selinux/targeted/contexts/parameter_contexts || rescue_loop \"r15_spctx_bind\"\n"
                "fi\n"
                "if [ -f /root/system/etc/param/ohos.para.dac ]; then\n"
                "    cp /root/system/etc/param/ohos.para.dac /root/mnt/.ohos_para_dac_r15 || rescue_loop \"r15_dac_copy\"\n"
                "    printf '\\nandroid.composer.ready=root:root:0777\\n' >> /root/mnt/.ohos_para_dac_r15 || rescue_loop \"r15_dac_append\"\n"
                "    chmod 0644 /root/mnt/.ohos_para_dac_r15\n"
                "    /bin/stage_con --copycon /root/system/etc/param/ohos.para.dac /root/mnt/.ohos_para_dac_r15 || rescue_loop \"r15_dac_con\"\n"
                "    mount -o bind,ro /root/mnt/.ohos_para_dac_r15 /root/system/etc/param/ohos.para.dac || rescue_loop \"r15_dac_bind\"\n"
                "fi\n"
                "grep -q 'android.composer.ready u:object_r:bootevent_param:s0' /root/system/etc/selinux/targeted/contexts/parameter_contexts || rescue_loop \"r15_spctx_verify\"\n"
                "grep -q 'android.composer.ready=root:root:0777' /root/system/etc/param/ohos.para.dac || rescue_loop \"r15_dac_verify\"\n"
            ) if r15 else '')
            r12_pctx = (
                f"{r15_sys_pctx}"
            ) if (r16 or r17 or r18 or r19 or r20 or r21 or r22 or r23 or r24 or r25 or r26) else ((
                "if [ -f /root/vendor/etc/selinux/targeted/contexts/parameter_contexts ]; then\n"
                f"    cp /root/vendor/etc/selinux/targeted/contexts/parameter_contexts /root/mnt/.parameter_contexts_{r11_r12_tag} || rescue_loop \"{r11_r12_tag}_pctx_copy\"\n"
                f"    printf '\\nandroid.composer.ready u:object_r:bootevent_param:s0\\n' >> /root/mnt/.parameter_contexts_{r11_r12_tag} || rescue_loop \"{r11_r12_tag}_pctx_append\"\n"
                f"    chmod 0644 /root/mnt/.parameter_contexts_{r11_r12_tag}\n"
                f"    /bin/stage_con --copycon /root/vendor/etc/selinux/targeted/contexts/parameter_contexts /root/mnt/.parameter_contexts_{r11_r12_tag} || rescue_loop \"{r11_r12_tag}_pctx_con\"\n"
                f"    mount -o bind,ro /root/mnt/.parameter_contexts_{r11_r12_tag} /root/vendor/etc/selinux/targeted/contexts/parameter_contexts || rescue_loop \"{r11_r12_tag}_pctx_bind\"\n"
                "fi\n"
                f"{r15_sys_pctx}"
            ) if (r12 or r13 or r14 or r15) else '')
            halium_ctx_r10 = (
                f"printf '/ u:object_r:halium_file:s0\\n/.* u:object_r:halium_file:s0\\n' > {sdir}/.halium_plat_fc\n"
                f"printf '* u:object_r:default_prop:s0\\n' > {sdir}/.halium_plat_pc\n"
                f"printf '* u:object_r:halium_service:s0\\n' > {sdir}/.halium_plat_sc\n"
                f"printf '* u:object_r:halium_hwservice:s0\\n' > {sdir}/.halium_plat_hwsc\n"
                f"printf '/__hoa_dummy_fc__ u:object_r:halium_file:s0\\n' > {sdir}/.halium_dummy_fc\n"
                f"printf 'hoa.v40{r11_r12_tag}.v u:object_r:default_prop:s0\\n' > {sdir}/.halium_dummy_vpc\n"
                f"printf 'hoa.v40{r11_r12_tag}.o u:object_r:default_prop:s0\\n' > {sdir}/.halium_dummy_opc\n"
                f"printf 'hoa.v40{r11_r12_tag}.s u:object_r:default_prop:s0\\n' > {sdir}/.halium_dummy_spc\n"
                f"printf 'hoa.v40{r11_r12_tag}.p u:object_r:default_prop:s0\\n' > {sdir}/.halium_dummy_ppc\n"
                f"printf 'hoa.v40{r11_r12_tag}.dummy.svc u:object_r:halium_service:s0\\n' > {sdir}/.halium_dummy_sc\n"
                f"printf 'hoa.v40{r11_r12_tag}.dummy::IHoaDummy u:object_r:halium_hwservice:s0\\n' > {sdir}/.halium_dummy_hwsc\n"
                f"chmod 0644 {sdir}/.halium_plat_fc {sdir}/.halium_plat_pc {sdir}/.halium_plat_sc {sdir}/.halium_plat_hwsc {sdir}/.halium_dummy_fc {sdir}/.halium_dummy_vpc {sdir}/.halium_dummy_opc {sdir}/.halium_dummy_spc {sdir}/.halium_dummy_ppc {sdir}/.halium_dummy_sc {sdir}/.halium_dummy_hwsc\n"
                f"for hf in {sdir}/.halium_plat_fc {sdir}/.halium_plat_pc {sdir}/.halium_plat_sc {sdir}/.halium_plat_hwsc {sdir}/.halium_dummy_fc {sdir}/.halium_dummy_vpc {sdir}/.halium_dummy_opc {sdir}/.halium_dummy_spc {sdir}/.halium_dummy_ppc {sdir}/.halium_dummy_sc {sdir}/.halium_dummy_hwsc; do\n"
                f"    /bin/stage_con --setcon u:object_r:system_etc_file:s0 \"$hf\" || rescue_loop \"{r11_r12_tag}_hctx_con\"\n"
                f"done\n"
                f"[ -f /root/android/system/etc/selinux/plat_file_contexts ] && {bcmd} {sdir}/.halium_plat_fc /root/android/system/etc/selinux/plat_file_contexts || rescue_loop \"{r11_r12_tag}_plat_fc\"\n"
                f"[ -f /root/android/system/etc/selinux/plat_property_contexts ] && {bcmd} {sdir}/.halium_plat_pc /root/android/system/etc/selinux/plat_property_contexts || rescue_loop \"{r11_r12_tag}_plat_pc\"\n"
                f"[ -f /root/android/system/etc/selinux/plat_service_contexts ] && {bcmd} {sdir}/.halium_plat_sc /root/android/system/etc/selinux/plat_service_contexts || rescue_loop \"{r11_r12_tag}_plat_sc\"\n"
                f"[ -f /root/android/system/etc/selinux/plat_hwservice_contexts ] && {bcmd} {sdir}/.halium_plat_hwsc /root/android/system/etc/selinux/plat_hwservice_contexts || rescue_loop \"{r11_r12_tag}_plat_hwsc\"\n"
                f"[ -f /root/android/vendor/etc/selinux/vndservice_contexts ] && {bcmd} {sdir}/.halium_plat_sc /root/android/vendor/etc/selinux/vndservice_contexts || true\n"
                f"for efc in /root/android/vendor/etc/selinux/vendor_file_contexts /root/android/odm/etc/selinux/odm_file_contexts /root/android/system_ext/etc/selinux/system_ext_file_contexts /root/android/product/etc/selinux/product_file_contexts; do\n"
                f"    [ -f \"$efc\" ] && {bcmd} {sdir}/.halium_dummy_fc \"$efc\" || true\n"
                f"done\n"
                f"[ -f /root/android/vendor/etc/selinux/vendor_property_contexts ] && {bcmd} {sdir}/.halium_dummy_vpc /root/android/vendor/etc/selinux/vendor_property_contexts || true\n"
                f"[ -f /root/android/odm/etc/selinux/odm_property_contexts ] && {bcmd} {sdir}/.halium_dummy_opc /root/android/odm/etc/selinux/odm_property_contexts || true\n"
                f"[ -f /root/android/system_ext/etc/selinux/system_ext_property_contexts ] && {bcmd} {sdir}/.halium_dummy_spc /root/android/system_ext/etc/selinux/system_ext_property_contexts || true\n"
                f"[ -f /root/android/product/etc/selinux/product_property_contexts ] && {bcmd} {sdir}/.halium_dummy_ppc /root/android/product/etc/selinux/product_property_contexts || true\n"
                f"for esc in /root/android/vendor/etc/selinux/vendor_service_contexts /root/android/odm/etc/selinux/odm_service_contexts /root/android/system_ext/etc/selinux/system_ext_service_contexts /root/android/product/etc/selinux/product_service_contexts; do\n"
                f"    [ -f \"$esc\" ] && {bcmd} {sdir}/.halium_dummy_sc \"$esc\" || true\n"
                f"done\n"
                f"for ehw in /root/android/vendor/etc/selinux/vendor_hwservice_contexts /root/android/odm/etc/selinux/odm_hwservice_contexts /root/android/system_ext/etc/selinux/system_ext_hwservice_contexts /root/android/product/etc/selinux/product_hwservice_contexts; do\n"
                f"    [ -f \"$ehw\" ] && {bcmd} {sdir}/.halium_dummy_hwsc \"$ehw\" || true\n"
                f"done\n"
                f"{r12_pctx}"
                f"grep -q 'u:object_r:default_prop:s0' /root/android/system/etc/selinux/plat_property_contexts || rescue_loop \"{r11_r12_tag}_hctx_verify\"\n"
                f"pmsg \"v40{r11_r12_tag} halium_ctx=ok\"\n"
            ) if (r11 or r12 or r13 or r14 or r15 or r16 or r17 or r18 or r19 or r20 or r21 or r22 or r23 or r24 or r25 or r26) else ((
                "printf '/ u:object_r:halium_file:s0\\n/.* u:object_r:halium_file:s0\\n' > /root/mnt/.halium_plat_fc\n"
                "printf '* u:object_r:halium_prop:s0\\n' > /root/mnt/.halium_plat_pc\n"
                "printf '* u:object_r:halium_service:s0\\n' > /root/mnt/.halium_plat_sc\n"
                "printf '* u:object_r:halium_hwservice:s0\\n' > /root/mnt/.halium_plat_hwsc\n"
                "printf '# v40r10 ram-only halium context overlay\\n' > /root/mnt/.halium_empty_ctx\n"
                "chmod 0644 /root/mnt/.halium_plat_fc /root/mnt/.halium_plat_pc /root/mnt/.halium_plat_sc /root/mnt/.halium_plat_hwsc /root/mnt/.halium_empty_ctx\n"
                "for hf in /root/mnt/.halium_plat_fc /root/mnt/.halium_plat_pc /root/mnt/.halium_plat_sc /root/mnt/.halium_plat_hwsc /root/mnt/.halium_empty_ctx; do\n"
                "    /bin/stage_con --setcon u:object_r:system_etc_file:s0 \"$hf\" || rescue_loop \"r10_hctx_con\"\n"
                "done\n"
                "[ -f /root/android/system/etc/selinux/plat_file_contexts ] && mount -o bind,ro /root/mnt/.halium_plat_fc /root/android/system/etc/selinux/plat_file_contexts || rescue_loop \"r10_plat_fc\"\n"
                "[ -f /root/android/system/etc/selinux/plat_property_contexts ] && mount -o bind,ro /root/mnt/.halium_plat_pc /root/android/system/etc/selinux/plat_property_contexts || rescue_loop \"r10_plat_pc\"\n"
                "[ -f /root/android/system/etc/selinux/plat_service_contexts ] && mount -o bind,ro /root/mnt/.halium_plat_sc /root/android/system/etc/selinux/plat_service_contexts || rescue_loop \"r10_plat_sc\"\n"
                "[ -f /root/android/system/etc/selinux/plat_hwservice_contexts ] && mount -o bind,ro /root/mnt/.halium_plat_hwsc /root/android/system/etc/selinux/plat_hwservice_contexts || rescue_loop \"r10_plat_hwsc\"\n"
                "[ -f /root/android/vendor/etc/selinux/vndservice_contexts ] && mount -o bind,ro /root/mnt/.halium_plat_sc /root/android/vendor/etc/selinux/vndservice_contexts || true\n"
                "for ectx in /root/android/vendor/etc/selinux/vendor_file_contexts /root/android/vendor/etc/selinux/vendor_property_contexts /root/android/vendor/etc/selinux/vendor_service_contexts /root/android/vendor/etc/selinux/vendor_hwservice_contexts /root/android/odm/etc/selinux/odm_file_contexts /root/android/odm/etc/selinux/odm_property_contexts /root/android/odm/etc/selinux/odm_service_contexts /root/android/odm/etc/selinux/odm_hwservice_contexts /root/android/system_ext/etc/selinux/system_ext_file_contexts /root/android/system_ext/etc/selinux/system_ext_property_contexts /root/android/system_ext/etc/selinux/system_ext_service_contexts /root/android/system_ext/etc/selinux/system_ext_hwservice_contexts /root/android/product/etc/selinux/product_file_contexts /root/android/product/etc/selinux/product_property_contexts /root/android/product/etc/selinux/product_service_contexts /root/android/product/etc/selinux/product_hwservice_contexts; do\n"
                "    [ -f \"$ectx\" ] && mount -o bind,ro /root/mnt/.halium_empty_ctx \"$ectx\" || true\n"
                "done\n"
                "grep -q 'u:object_r:halium_service:s0' /root/android/system/etc/selinux/plat_service_contexts || rescue_loop \"r10_hctx_verify\"\n"
                "pmsg \"v40r10 halium_ctx=ok\"\n"
            ) if r10 else '')
            mismatch_lbl = 'v40r26_sm8650_enforcing_at_secure_egl_only' if r26 else ('v40r25_sm8650_enforcing_at_secure_hybris' if r25 else ('v40r24_sm8650_enforcing_ext4_xattr_loopdev' if r24 else ('v40r23_sm8650_enforcing_ext4_xattr' if r23 else ('v40r22_sm8650_enforcing_sd_watch' if r22 else ('v40r21_sm8650_enforcing_storage_huks_rkc' if r21 else ('v40r20_sm8650_enforcing_hdf_hilog' if r20 else ('v40r19_sm8650_enforcing_hdf_devmgr_cfg' if r19 else ('v40r18_sm8650_enforcing_hdf_shm_execmem' if r18 else ('v40r17_sm8650_enforcing_param_kernel_sock' if r17 else ('v40r16_sm8650_enforcing_param_diag' if r16 else ('v40r15_sm8650_enforcing_sys_pctx' if r15 else ('v40r14_sm8650_enforcing_full_classes' if r14 else ('v40r13_sm8650_enforcing_vendor_exec' if r13 else ('v40r12_sm8650_enforcing_security40' if r12 else ('v40r11_sm8650_enforcing_halium_dp' if r11 else ('v40r10_sm8650_enforcing_halium_ctx' if r10 else ('v40r9_sm8650_enforcing_halium' if r9 else ('v40r8_sm8650_enforcing_desktop' if r8 else 'v40r7_sm8650_enforcing_bridge'))))))))))))))))))
            cut(1147,1153,f'''mount -t binder binder /root/dev/binderfs -o noexec,nosuid || rescue_loop "binderfs_mount_failed"
for bnode in binder hwbinder vndbinder; do
    [ -c "/root/dev/binderfs/${{bnode}}" ] || rescue_loop "binderfs_node_${{bnode}}"
    rm -f "/root/dev/${{bnode}}" 2>/dev/null || true
    : > "/root/dev/${{bnode}}"
    mount --bind "/root/dev/binderfs/${{bnode}}" "/root/dev/${{bnode}}" || rescue_loop "binder_bind_${{bnode}}"
done
[ -c /root/dev/binder ] && [ ! -L /root/dev/binder ] || rescue_loop "binder_bind_verify"
chmod 0666 /root/dev/dri/* /root/dev/kgsl-3d0 /root/dev/smcinvoke /root/dev/qseecom /root/dev/dma_heap/* \
    /root/dev/input/event* /root/dev/uinput /root/dev/tcm_hbp0 /root/dev/tp_misc /root/dev/tp_misc1 \
    /root/dev/code_sign /root/dev/xpm /root/dev/auth_ctrl \
    /root/dev/binderfs/* /root/dev/binder /root/dev/hwbinder /root/dev/vndbinder 2>/dev/null || true
/bin/stage_con --setcon u:object_r:gpu_device:s0 /root/dev/kgsl-3d0 || rescue_loop "r7_kgsl_con"
[ -c /root/dev/ashmem ] && /bin/stage_con --setcon u:object_r:dev_ashmem_file:s0 /root/dev/ashmem 2>/dev/null || true
[ -c /root/dev/video32 ] && /bin/stage_con --setcon u:object_r:dev_video_file:s0 /root/dev/video32 2>/dev/null || true
[ -c /root/dev/video33 ] && /bin/stage_con --setcon u:object_r:dev_video_file:s0 /root/dev/video33 2>/dev/null || true
{extra_r8}[ -f /root/vendor/etc/selinux/vendor_common.cil ] || rescue_loop "r5_vendor_cil_missing"
[ -f /root/vendor/etc/selinux/prebuild_sepolicy.system.cil.sha256 ] || rescue_loop "r5_prebuild_sha_missing"
[ -f {cil_path} ] || rescue_loop "r7_cil_missing"
cp /root/vendor/etc/selinux/vendor_common.cil {sdir}/.vendor_common_binder.cil || rescue_loop "r5_cil_copy"
cat {cil_path} >> {sdir}/.vendor_common_binder.cil || rescue_loop "r5_cil_append"
chmod 0644 {sdir}/.vendor_common_binder.cil
/bin/stage_con --copycon /root/vendor/etc/selinux/vendor_common.cil {sdir}/.vendor_common_binder.cil || rescue_loop "r7_cil_con"
{bcmd} {sdir}/.vendor_common_binder.cil /root/vendor/etc/selinux/vendor_common.cil || rescue_loop "r5_cil_bind"
printf '{mismatch_lbl}\\n' > {sdir}/.prebuild_sepolicy_mismatch
chmod 0644 {sdir}/.prebuild_sepolicy_mismatch
/bin/stage_con --copycon /root/vendor/etc/selinux/prebuild_sepolicy.system.cil.sha256 {sdir}/.prebuild_sepolicy_mismatch || rescue_loop "r7_sha_con"
{bcmd} {sdir}/.prebuild_sepolicy_mismatch /root/vendor/etc/selinux/prebuild_sepolicy.system.cil.sha256 || rescue_loop "r5_sha_bind"
if [ -f /root/vendor/etc/selinux/targeted/contexts/file_contexts ]; then
    cp /root/vendor/etc/selinux/targeted/contexts/file_contexts {sdir}/.file_contexts_r7 || rescue_loop "r7_fc_copy"
    printf '\\n/dev/kgsl-3d0 u:object_r:gpu_device:s0\\n/dev/android-binder u:object_r:dev_binder_file:s0\\n/dev/android-hwbinder u:object_r:dev_hwbinder_file:s0\\n/dev/android-vndbinder u:object_r:dev_vndbinder_file:s0\\n' >> {sdir}/.file_contexts_r7 || rescue_loop "r7_fc_append"
    chmod 0644 {sdir}/.file_contexts_r7
    /bin/stage_con --copycon /root/vendor/etc/selinux/targeted/contexts/file_contexts {sdir}/.file_contexts_r7 || rescue_loop "r7_fc_con"
    {bcmd} {sdir}/.file_contexts_r7 /root/vendor/etc/selinux/targeted/contexts/file_contexts || rescue_loop "r7_fc_bind"
fi
{halium_ctx_r10}grep -q '(genfscon binder "/binder" (u object_r dev_binder_file ((s0) (s0))))' /root/vendor/etc/selinux/vendor_common.cil || rescue_loop "r5_cil_verify"
grep -q '(type hoa_androidd)' /root/vendor/etc/selinux/vendor_common.cil || rescue_loop "r7_cil_verify"
[ "$(cat /root/system/etc/selinux/system.cil.sha256 2>/dev/null)" != "$(cat /root/vendor/etc/selinux/prebuild_sepolicy.system.cil.sha256 2>/dev/null)" ] || rescue_loop "r5_sha_verify"
pmsg "{tag_msg}"
pmsg "v40r5 binder=genfscon_bind_ready"
''')
        elif has_r5_binder:
            cut(1147,1153,'''mount -t binder binder /root/dev/binderfs -o noexec,nosuid || rescue_loop "binderfs_mount_failed"
for bnode in binder hwbinder vndbinder; do
    [ -c "/root/dev/binderfs/${bnode}" ] || rescue_loop "binderfs_node_${bnode}"
    rm -f "/root/dev/${bnode}" 2>/dev/null || true
    : > "/root/dev/${bnode}"
    mount --bind "/root/dev/binderfs/${bnode}" "/root/dev/${bnode}" || rescue_loop "binder_bind_${bnode}"
done
[ -c /root/dev/binder ] && [ ! -L /root/dev/binder ] || rescue_loop "binder_bind_verify"
chmod 0666 /root/dev/dri/* /root/dev/kgsl-3d0 /root/dev/smcinvoke /root/dev/qseecom /root/dev/dma_heap/* \
    /root/dev/input/event* /root/dev/uinput /root/dev/tcm_hbp0 /root/dev/tp_misc /root/dev/tp_misc1 \
    /root/dev/code_sign /root/dev/xpm /root/dev/auth_ctrl \
    /root/dev/binderfs/* /root/dev/binder /root/dev/hwbinder /root/dev/vndbinder 2>/dev/null || true
[ -f /root/vendor/etc/selinux/vendor_common.cil ] || rescue_loop "r5_vendor_cil_missing"
[ -f /root/vendor/etc/selinux/prebuild_sepolicy.system.cil.sha256 ] || rescue_loop "r5_prebuild_sha_missing"
cp /root/vendor/etc/selinux/vendor_common.cil /root/mnt/.vendor_common_binder.cil || rescue_loop "r5_cil_copy"
printf '\\n(genfscon binder "/" (u object_r tmpfs ((s0) (s0))))\\n(genfscon binder "/binder" (u object_r dev_binder_file ((s0) (s0))))\\n(genfscon binder "/hwbinder" (u object_r dev_hwbinder_file ((s0) (s0))))\\n(genfscon binder "/vndbinder" (u object_r dev_vndbinder_file ((s0) (s0))))\\n' >> /root/mnt/.vendor_common_binder.cil || rescue_loop "r5_cil_append"
chmod 0644 /root/mnt/.vendor_common_binder.cil
mount -o bind,ro /root/mnt/.vendor_common_binder.cil /root/vendor/etc/selinux/vendor_common.cil || rescue_loop "r5_cil_bind"
printf 'v40r5_binder_genfscon_recompile\\n' > /root/mnt/.prebuild_sepolicy_mismatch
chmod 0644 /root/mnt/.prebuild_sepolicy_mismatch
mount -o bind,ro /root/mnt/.prebuild_sepolicy_mismatch /root/vendor/etc/selinux/prebuild_sepolicy.system.cil.sha256 || rescue_loop "r5_sha_bind"
grep -q '(genfscon binder "/binder" (u object_r dev_binder_file ((s0) (s0))))' /root/vendor/etc/selinux/vendor_common.cil || rescue_loop "r5_cil_verify"
[ "$(cat /root/system/etc/selinux/system.cil.sha256 2>/dev/null)" != "$(cat /root/vendor/etc/selinux/prebuild_sepolicy.system.cil.sha256 2>/dev/null)" ] || rescue_loop "r5_sha_verify"
pmsg "v40r5 binder=genfscon_bind_ready"
''')
        cut(1157,1157,'[ -e /root/proc/sysrq-trigger ] && mount --bind /root/dev/null /root/proc/sysrq-trigger 2>/dev/null || true\n')
        if has_xattr_stage:
            cut(1163,1164,'''    echo "ohos.boot.sn=${oh_sn} $(cat /proc/cmdline)" > /root/tmp/.hoa_xattr/.ohos-cmdline
    chmod 0644 /root/tmp/.hoa_xattr/.ohos-cmdline
    /bin/stage_con --setcon u:object_r:proc_cmdline_file:s0 /root/tmp/.hoa_xattr/.ohos-cmdline || rescue_loop "r23_cmdline_con"
    bind_xattr_ro /root/tmp/.hoa_xattr/.ohos-cmdline /root/proc/cmdline || rescue_loop "r23_cmdline_bind"
''')
        else:
            cut(1163,1164,'''    echo "ohos.boot.sn=${oh_sn} $(cat /proc/cmdline)" > /root/mnt/.ohos-cmdline
    mount -o bind,ro /root/mnt/.ohos-cmdline /root/proc/cmdline 2>/dev/null || true
''')
    if has_r6_gate:
        ready_name = "r26_ready" if r26 else ("r25_ready" if r25 else ("r24_ready" if r24 else ("r23_ready" if r23 else ("r22_ready" if r22 else ("r21_ready" if r21 else ("r20_ready" if r20 else ("r19_ready" if r19 else ("r18_ready" if r18 else ("r17_ready" if r17 else ("r16_ready" if r16 else ("r15_ready" if r15 else ("r14_ready" if r14 else ("r13_ready" if r13 else ("r12_ready" if r12 else ("r11_ready" if r11 else ("r10_ready" if r10 else ("r9_ready" if r9 else ("r8_ready" if r8 else ("r7_ready" if r7 else "r6_ready")))))))))))))))))))
        xattr_fin = 'xf_out="$(/bin/ram_xattr --finalize 2>&1)" || { pmsg "v40r21 hdag xferr_$(printf \'%s\' "$xf_out" | tr -cs \'A-Za-z0-9_.-\' \'_\' | cut -c1-44)"; rescue_loop "r24_xattr_finalize"; }\n' if has_r24_xattr else ('/bin/ram_xattr --finalize || rescue_loop "r23_xattr_finalize"\n' if r23 else '')
        cut(1167,1167,f'''{xattr_fin}[ -x /root/system/bin/init ] || rescue_loop "hmos6_init_missing"
: > "${{HOA_RUN_DIR}}/{ready_name}"
pmsg "r5 window=begin"
sleep 4
: > "${{HOA_RUN_DIR}}/stop_debugd"
dpid="$(cat "${{HOA_RUN_DIR}}/debugd.pid" 2>/dev/null || true)"
[ -n "$dpid" ] && kill "$dpid" 2>/dev/null || true
pmsg "r5 debugd=stopped"
''')
        cut(1177,1184,'''    # v40r6: NEVER launch androidd until SELinux policy is loaded and enforcing=1
    # (prevents KernelSU execve hook NULL dereference at 0x248 while secilc compiles).
    ai_w=0
    while [ "$ai_w" -lt 80 ]; do
        [ -f /proc/1/root/system/bin/init ] && [ -d /proc/1/root/dev/__properties__ ] && [ "$(cat /sys/fs/selinux/enforce 2>/dev/null)" = "1" ] && [ -d /proc/1/root/dev/__parameters__ ] && break
        sleep 0.25 2>/dev/null || sleep 1
        ai_w=$((ai_w + 1))
    done
    [ "$(cat /sys/fs/selinux/enforce 2>/dev/null)" = "1" ] || { pmsg "stage=5e skip androidd: selinux not loaded"; return 0; }
    sleep 1
''')
        if r11 or r12 or r13 or r14 or r15 or r16 or r17 or r18 or r19 or r20 or r21 or r22 or r23 or r24 or r25 or r26:
            ptag = 'v40r21' if (r21 or r22 or r23 or r24 or r25 or r26) else ('v40r20' if r20 else ('v40r18' if (r18 or r19) else ('v40r17' if r17 else ('v40r16' if r16 else ('v40r15' if r15 else ('v40r14' if r14 else ('v40r13' if r13 else ('v40r12' if r12 else 'v40r11'))))))))
            probe_delays = '12 18 20 20 20 15' if (r22 or r23 or r24 or r25 or r26) else ('12 7 15 20 20 20' if r21 else ('12 18 20 20 20 15' if r20 else '20 20 20 20 15'))
            extra_r16_diag = (
                '\n        if [ "${p_d22:-0}" -lt 2 ] && { [ "$p_acr" = "0" ] || [ "$p_chr" = "0" ] || [ "$p_rsr" = "0" ] || [ "$p_bc" = "0" ] || [ "$p_sb" = "0" ]; }; then'
                '\n            p_d22=$(( ${p_d22:-0} + 1 ))'
                '\n            p_hm="$(chroot /proc/1/root /system/bin/param get bootevent.hdf_devmgr.ready 2>&1 | head -n 1 | tr -cs \'A-Za-z0-9_.-\' \'_\' | cut -c1-44)"'
                '\n            p_sr="$(chroot /proc/1/root /system/bin/param get bootevent.samgr.ready 2>&1 | head -n 1 | tr -cs \'A-Za-z0-9_.-\' \'_\' | cut -c1-44)"'
                '\n            p_ar="$(chroot /proc/1/root /system/bin/param get android.composer.ready 2>&1 | head -n 1 | tr -cs \'A-Za-z0-9_.-\' \'_\' | cut -c1-44)"'
                '\n            pmsg "v40r21 opctx hdm_${p_hm:-empty}"'
                '\n            pmsg "v40r21 opctx samgr_${p_sr:-empty}"'
                '\n            pmsg "v40r21 opctx acr_${p_ar:-empty}"'
                '\n            p_hcb="$(stat -c \'%a_%s\' /proc/1/root/chip_prod/etc/hdfconfig/hdf_default.hcb 2>/dev/null || echo MISSING)"'
                '\n            pmsg "v40r21 hdag hcb_${p_hcb}"'
                '\n        fi'
            ) if r22 else ((
                '\n        if [ "${p_d21:-0}" -lt 3 ] && { [ "$p_acr" = "0" ] || [ "$p_chr" = "0" ] || [ "$p_rsr" = "0" ] || [ "$p_bc" = "0" ] || [ "$p_sb" = "0" ]; }; then'
                '\n            p_d21=$(( ${p_d21:-0} + 1 ))'
                '\n            p_hm="$(chroot /proc/1/root /system/bin/param get bootevent.hdf_devmgr.ready 2>&1 | head -n 1 | tr -cs \'A-Za-z0-9_.-\' \'_\' | cut -c1-44)"'
                '\n            p_sr="$(chroot /proc/1/root /system/bin/param get bootevent.samgr.ready 2>&1 | head -n 1 | tr -cs \'A-Za-z0-9_.-\' \'_\' | cut -c1-44)"'
                '\n            p_ar="$(chroot /proc/1/root /system/bin/param get android.composer.ready 2>&1 | head -n 1 | tr -cs \'A-Za-z0-9_.-\' \'_\' | cut -c1-44)"'
                '\n            pmsg "v40r21 opctx hdm_${p_hm:-empty}"'
                '\n            pmsg "v40r21 opctx samgr_${p_sr:-empty}"'
                '\n            pmsg "v40r21 opctx acr_${p_ar:-empty}"'
                '\n            if [ -r /run/hoa_debug/androidd.log ]; then'
                '\n                p_ac=0'
                '\n                grep -E \'param|Set |fail|errNum|success|IComposer|Forbid|SELINUX|watchdog\' /run/hoa_debug/androidd.log 2>/dev/null | tail -n 6 | while IFS= read -r aline; do'
                '\n                    [ "$p_ac" -ge 6 ] && break'
                '\n                    sa="$(printf \'%s\' "$aline" | sed \'s/.*Set parameter android\\.composer\\.ready /set_acr_/\' | tr -cs \'A-Za-z0-9_.-\' \'_\' | cut -c1-54)"'
                '\n                    [ -n "$sa" ] || continue'
                '\n                    pmsg "v40r21 adout ${sa}"'
                '\n                    p_ac=$((p_ac + 1))'
                '\n                done'
                '\n            fi'
                '\n            p_hcb="$(stat -c \'%a_%s\' /proc/1/root/chip_prod/etc/hdfconfig/hdf_default.hcb 2>/dev/null || echo MISSING)"'
                '\n            pmsg "v40r21 hdag hcb_${p_hcb}"'
                '\n            for cn in hdf_devmgr composer_host allocator_host render_service foundation storage_daemon huks_service appspawn sceneboard; do'
                '\n                found_cn=0'
                '\n                for cpf in /proc/[0-9]*/cmdline; do'
                '\n                    cpdir="${cpf%/cmdline}"'
                '\n                    ccl="$(tr \'\\0\' \' \' < "$cpf" 2>/dev/null)"'
                '\n                    case "$ccl" in'
                '\n                        *"$cn"*) found_cn=1; ccon="$(tr \'\\0\' \'\\n\' < "$cpdir/attr/current" 2>/dev/null | head -n 1 | cut -d: -f3 | cut -c1-18)"; cst="$(sed -n \'s/^State:[[:space:]]*\\([A-Za-z]\\).*/\\1/p\' "$cpdir/status" 2>/dev/null | head -n 1)"; cwc="$(cat "$cpdir/wchan" 2>/dev/null | tr -cd \'A-Za-z0-9_.-\' | cut -c1-18)"; pmsg "v40r21 hdag p_${cn}_${cst:-0}_${cwc:-0}_${ccon:-none}"; break ;;'
                '\n                    esac'
                '\n                done'
                '\n                [ "$found_cn" = "1" ] || pmsg "v40r21 hdag p_${cn}_MISSING"'
                '\n            done'
                '\n            if [ -r /proc/1/root/data/service/el1/public/huks_service/maindata/lab_huks_trace.log ]; then'
                '\n                tail -n 3 /proc/1/root/data/service/el1/public/huks_service/maindata/lab_huks_trace.log 2>/dev/null | while IFS= read -r hkline; do'
                '\n                    shk="$(printf \'%s\' "$hkline" | tr -cs \'A-Za-z0-9_.-\' \'_\' | cut -c1-54)"'
                '\n                    [ -n "$shk" ] && pmsg "v40r21 hdag hk_${shk}"'
                '\n                done'
                '\n            fi'
                '\n            p_ccn=0'
                '\n            for ccf in /proc/1/root/data/log/faultlog/temp/cppcrash-*; do'
                '\n                [ -r "$ccf" ] || continue'
                '\n                [ "$p_ccn" -ge 2 ] && break'
                '\n                p_ccn=$((p_ccn + 1))'
                '\n                ccb="$(basename "$ccf" | tr -cs \'A-Za-z0-9_.-\' \'_\' | cut -c1-48)"'
                '\n                pmsg "v40r21 hdag cc_f_${ccb}"'
                '\n                grep -E \'^(Process name:|Reason:|LastFatalMessage:|#0[0-4] )\' "$ccf" 2>/dev/null | head -n 8 | while IFS= read -r ccline; do'
                '\n                    scc="$(printf \'%s\' "$ccline" | tr -cs \'A-Za-z0-9_.-\' \'_\' | cut -c1-54)"'
                '\n                    [ -n "$scc" ] && pmsg "v40r21 hdag cc_${scc}"'
                '\n                done'
                '\n            done'
                '\n            chroot /proc/1/root /system/bin/hilog -x > /run/hoa_debug/hl_r21.txt 2>&1; p_hlrc=$?'
                '\n            p_hlln="$(wc -l < /run/hoa_debug/hl_r21.txt 2>/dev/null | tr -cd \'0-9\')"'
                '\n            pmsg "v40r21 hdag hlrc_${p_hlrc}_ln_${p_hlln:-0}"'
                '\n            p_hlc=0'
                '\n            grep -iE \'StorageDaemon|Huks|KeyManager|SceneBoard|WindowManager|AbilityManager|AppSpawn|AccountMgr|devmgr|composer_host|allocator_host|render_service|RSRenderService|foundation|selinux|denied|fatal|crash|LoadVdi|Hybris\' /run/hoa_debug/hl_r21.txt 2>/dev/null | tail -n 24 | while IFS= read -r hline; do'
                '\n                [ "$p_hlc" -ge 24 ] && break'
                '\n                shl="$(printf \'%s\' "$hline" | sed \'s/^.*[[:space:]][IWEFD][[:space:]]*[^\\/]*\\///\' | tr -cs \'A-Za-z0-9_.-\' \'_\' | cut -c1-56)"'
                '\n                [ -n "$shl" ] || continue'
                '\n                pmsg "v40r21 hdag hl_${shl}"'
                '\n                p_hlc=$((p_hlc + 1))'
                '\n            done'
                '\n        fi'
            ) if r21 else ((
                '\n        if [ "${p_d20:-0}" -lt 2 ] && { [ "$p_acr" = "0" ] || [ "$p_chr" = "0" ] || [ "$p_rsr" = "0" ] || [ "$p_bc" = "0" ]; }; then'
                '\n            p_d20=$(( ${p_d20:-0} + 1 ))'
                '\n            p_hm="$(chroot /proc/1/root /system/bin/param get bootevent.hdf_devmgr.ready 2>&1 | head -n 1 | tr -cs \'A-Za-z0-9_.-\' \'_\' | cut -c1-44)"'
                '\n            p_sr="$(chroot /proc/1/root /system/bin/param get bootevent.samgr.ready 2>&1 | head -n 1 | tr -cs \'A-Za-z0-9_.-\' \'_\' | cut -c1-44)"'
                '\n            p_ar="$(chroot /proc/1/root /system/bin/param get android.composer.ready 2>&1 | head -n 1 | tr -cs \'A-Za-z0-9_.-\' \'_\' | cut -c1-44)"'
                '\n            pmsg "v40r20 opctx hdm_${p_hm:-empty}"'
                '\n            pmsg "v40r20 opctx samgr_${p_sr:-empty}"'
                '\n            pmsg "v40r20 opctx acr_${p_ar:-empty}"'
                '\n            if [ -r /run/hoa_debug/androidd.log ]; then'
                '\n                p_ac=0'
                '\n                grep -E \'param|Set |fail|errNum|success|IComposer|Forbid|SELINUX|watchdog\' /run/hoa_debug/androidd.log 2>/dev/null | tail -n 6 | while IFS= read -r aline; do'
                '\n                    [ "$p_ac" -ge 6 ] && break'
                '\n                    sa="$(printf \'%s\' "$aline" | sed \'s/.*Set parameter android\\.composer\\.ready /set_acr_/\' | tr -cs \'A-Za-z0-9_.-\' \'_\' | cut -c1-54)"'
                '\n                    [ -n "$sa" ] || continue'
                '\n                    pmsg "v40r20 adout ${sa}"'
                '\n                    p_ac=$((p_ac + 1))'
                '\n                done'
                '\n            fi'
                '\n            p_hcb="$(stat -c \'%a_%s\' /proc/1/root/chip_prod/etc/hdfconfig/hdf_default.hcb 2>/dev/null || echo MISSING)"'
                '\n            pmsg "v40r20 hdag hcb_${p_hcb}"'
                '\n            for cn in hdf_devmgr composer_host allocator_host render_service foundation storage_daemon; do'
                '\n                found_cn=0'
                '\n                for cpf in /proc/[0-9]*/cmdline; do'
                '\n                    cpdir="${cpf%/cmdline}"'
                '\n                    ccl="$(tr \'\\0\' \' \' < "$cpf" 2>/dev/null)"'
                '\n                    case "$ccl" in'
                '\n                        *"$cn"*) found_cn=1; ccon="$(tr \'\\0\' \'\\n\' < "$cpdir/attr/current" 2>/dev/null | head -n 1 | cut -d: -f3 | cut -c1-18)"; cst="$(sed -n \'s/^State:[[:space:]]*\\([A-Za-z]\\).*/\\1/p\' "$cpdir/status" 2>/dev/null | head -n 1)"; cwc="$(cat "$cpdir/wchan" 2>/dev/null | tr -cd \'A-Za-z0-9_.-\' | cut -c1-18)"; pmsg "v40r20 hdag p_${cn}_${cst:-0}_${cwc:-0}_${ccon:-none}"; break ;;'
                '\n                    esac'
                '\n                done'
                '\n                [ "$found_cn" = "1" ] || pmsg "v40r20 hdag p_${cn}_MISSING"'
                '\n            done'
                '\n            chroot /proc/1/root /system/bin/hilog -x > /run/hoa_debug/hl_r20.txt 2>&1; p_hlrc=$?'
                '\n            p_hlln="$(wc -l < /run/hoa_debug/hl_r20.txt 2>/dev/null | tr -cd \'0-9\')"'
                '\n            pmsg "v40r20 hdag hlrc_${p_hlrc}_ln_${p_hlln:-0}"'
                '\n            p_hlc=0'
                '\n            grep -E \'devmgr|attribute_manager|HcsBlob|hdf_default|hdf_devhost|composer_host|allocator_host|AttachDevice|storage_daemon|selinux|denied|Hybris|LoadVdi|RSRenderService|SceneBoard|AddService|GetService\' /run/hoa_debug/hl_r20.txt 2>/dev/null | tail -n 24 | while IFS= read -r hline; do'
                '\n                [ "$p_hlc" -ge 24 ] && break'
                '\n                shl="$(printf \'%s\' "$hline" | sed \'s/^.*[[:space:]][IWEFD][[:space:]]*[^\\/]*\\///\' | tr -cs \'A-Za-z0-9_.-\' \'_\' | cut -c1-56)"'
                '\n                [ -n "$shl" ] || continue'
                '\n                pmsg "v40r20 hdag hl_${shl}"'
                '\n                p_hlc=$((p_hlc + 1))'
                '\n            done'
                '\n            if [ "${p_hlln:-0}" -gt 0 ] && ! grep -qE \'devmgr|attribute_manager|HcsBlob|hdf_default|hdf_devhost|composer_host|allocator_host|AttachDevice|storage_daemon\' /run/hoa_debug/hl_r20.txt 2>/dev/null; then'
                '\n                head -n 3 /run/hoa_debug/hl_r20.txt 2>/dev/null | while IFS= read -r rline; do'
                '\n                    srl="$(printf \'%s\' "$rline" | tr -cs \'A-Za-z0-9_.-\' \'_\' | cut -c1-54)"'
                '\n                    [ -n "$srl" ] && pmsg "v40r20 hdag hlr_${srl}"'
                '\n                done'
                '\n            fi'
                '\n        fi'
            ) if r20 else ((
                '\n        if [ "${p_d18:-0}" -lt 2 ] && { [ "$p_acr" = "0" ] || [ "$p_chr" = "0" ] || [ "$p_rsr" = "0" ] || [ "$p_bc" = "0" ]; }; then'
                '\n            p_d18=$(( ${p_d18:-0} + 1 ))'
                '\n            p_hm="$(chroot /proc/1/root /system/bin/param get bootevent.hdf_devmgr.ready 2>&1 | head -n 1 | tr -cs \'A-Za-z0-9_.-\' \'_\' | cut -c1-44)"'
                '\n            p_sr="$(chroot /proc/1/root /system/bin/param get bootevent.samgr.ready 2>&1 | head -n 1 | tr -cs \'A-Za-z0-9_.-\' \'_\' | cut -c1-44)"'
                '\n            p_ar="$(chroot /proc/1/root /system/bin/param get android.composer.ready 2>&1 | head -n 1 | tr -cs \'A-Za-z0-9_.-\' \'_\' | cut -c1-44)"'
                '\n            pmsg "v40r18 opctx hdm_${p_hm:-empty}"'
                '\n            pmsg "v40r18 opctx samgr_${p_sr:-empty}"'
                '\n            pmsg "v40r18 opctx acr_${p_ar:-empty}"'
                '\n            if [ -r /run/hoa_debug/androidd.log ]; then'
                '\n                p_ac=0'
                '\n                grep -E \'param|Set |fail|errNum|success|IComposer|Forbid|SELINUX|watchdog\' /run/hoa_debug/androidd.log 2>/dev/null | tail -n 6 | while IFS= read -r aline; do'
                '\n                    [ "$p_ac" -ge 6 ] && break'
                '\n                    sa="$(printf \'%s\' "$aline" | sed \'s/.*Set parameter android\\.composer\\.ready /set_acr_/\' | tr -cs \'A-Za-z0-9_.-\' \'_\' | cut -c1-54)"'
                '\n                    [ -n "$sa" ] || continue'
                '\n                    pmsg "v40r18 adout ${sa}"'
                '\n                    p_ac=$((p_ac + 1))'
                '\n                done'
                '\n            fi'
                '\n            for cn in hdf_devmgr composer_host allocator_host render_service foundation; do'
                '\n                found_cn=0'
                '\n                for cpf in /proc/[0-9]*/cmdline; do'
                '\n                    cpdir="${cpf%/cmdline}"'
                '\n                    ccl="$(tr \'\\0\' \' \' < "$cpf" 2>/dev/null)"'
                '\n                    case "$ccl" in'
                '\n                        *"$cn"*) found_cn=1; ccon="$(tr \'\\0\' \'\\n\' < "$cpdir/attr/current" 2>/dev/null | head -n 1 | cut -d: -f3 | cut -c1-18)"; cst="$(sed -n \'s/^State:[[:space:]]*\\([A-Za-z]\\).*/\\1/p\' "$cpdir/status" 2>/dev/null | head -n 1)"; cwc="$(cat "$cpdir/wchan" 2>/dev/null | tr -cd \'A-Za-z0-9_.-\' | cut -c1-20)"; pmsg "v40r18 hdag p_${cn}_${cst:-0}_${cwc:-0}_${ccon:-none}"; break ;;'
                '\n                    esac'
                '\n                done'
                '\n                [ "$found_cn" = "1" ] || pmsg "v40r18 hdag p_${cn}_MISSING"'
                '\n            done'
                '\n            p_hlc=0'
                '\n            chroot /proc/1/root /system/bin/hilog -x 2>/dev/null | grep -E \'HOA_HMOS6|Hybris|composer_host|allocator_host|hdf_devmgr|LoadVdi|WaitParameter|hwc2_compat|gralloc|RSRenderService|dlopen|EACCES|denied|AttachDevice\' | tail -n 16 | while IFS= read -r hline; do'
                '\n                [ "$p_hlc" -ge 16 ] && break'
                '\n                shl="$(printf \'%s\' "$hline" | sed \'s/^[^A-Za-z]*[0-9:. ]*//; s/^[0-9 ]*[IWEFD] [^:]*: //\' | tr -cs \'A-Za-z0-9_.-\' \'_\' | cut -c1-54)"'
                '\n                [ -n "$shl" ] || continue'
                '\n                pmsg "v40r18 hdag hl_${shl}"'
                '\n                p_hlc=$((p_hlc + 1))'
                '\n            done'
                '\n        fi'
            ) if (r18 or r19) else ((
                '\n        if [ "${p_d17:-0}" -lt 2 ] && { [ "$p_acr" = "0" ] || [ "$p_rsr" = "0" ] || [ "$p_bc" = "0" ]; }; then'
                '\n            p_d17=$(( ${p_d17:-0} + 1 ))'
                '\n            p_sr="$(chroot /proc/1/root /system/bin/param get bootevent.samgr.ready 2>&1 | head -n 1 | tr -cs \'A-Za-z0-9_.-\' \'_\' | cut -c1-44)"'
                '\n            p_ar="$(chroot /proc/1/root /system/bin/param get android.composer.ready 2>&1 | head -n 1 | tr -cs \'A-Za-z0-9_.-\' \'_\' | cut -c1-44)"'
                '\n            pmsg "v40r17 opctx samgr_${p_sr:-empty}"'
                '\n            pmsg "v40r17 opctx acr_${p_ar:-empty}"'
                '\n            if [ -r /run/hoa_debug/androidd.log ]; then'
                '\n                p_ac=0'
                '\n                grep -E \'param|Set |fail|errNum|success|IComposer|Forbid|SELINUX|watchdog\' /run/hoa_debug/androidd.log 2>/dev/null | tail -n 10 | while IFS= read -r aline; do'
                '\n                    [ "$p_ac" -ge 10 ] && break'
                '\n                    sa="$(printf \'%s\' "$aline" | sed \'s/.*Set parameter android\\.composer\\.ready /set_acr_/\' | tr -cs \'A-Za-z0-9_.-\' \'_\' | cut -c1-54)"'
                '\n                    [ -n "$sa" ] || continue'
                '\n                    pmsg "v40r17 adout ${sa}"'
                '\n                    p_ac=$((p_ac + 1))'
                '\n                done'
                '\n            else'
                '\n                pmsg "v40r17 adout no_androidd_log"'
                '\n            fi'
                '\n            for cn in androidd composer_host allocator_host render_service foundation; do'
                '\n                for cpf in /proc/[0-9]*/cmdline; do'
                '\n                    cpdir="${cpf%/cmdline}"'
                '\n                    ccl="$(tr \'\\0\' \' \' < "$cpf" 2>/dev/null)"'
                '\n                    case "$ccl" in'
                '\n                        *"$cn"*) ccon="$(tr \'\\0\' \'\\n\' < "$cpdir/attr/current" 2>/dev/null | head -n 1 | cut -d: -f3 | cut -c1-24)"; pmsg "v40r17 opctx ctx_${cn}_${ccon:-none}"; break ;;'
                '\n                    esac'
                '\n                done'
                '\n            done'
                '\n        fi'
            ) if r17 else ((
                '\n        if [ "${p_d16:-0}" -lt 2 ] && { [ "$p_acr" = "0" ] || [ "$p_rsr" = "0" ]; }; then'
                '\n            p_d16=$(( ${p_d16:-0} + 1 ))'
                '\n            p_sr="$(chroot /proc/1/root /system/bin/param get bootevent.samgr.ready 2>&1 | head -n 1 | tr -cs \'A-Za-z0-9_.-\' \'_\' | cut -c1-40)"'
                '\n            p_ar="$(chroot /proc/1/root /system/bin/param get android.composer.ready 2>&1 | head -n 1 | tr -cs \'A-Za-z0-9_.-\' \'_\' | cut -c1-40)"'
                '\n            pmsg "v40r16 opctx samgr_${p_sr:-empty}"'
                '\n            pmsg "v40r16 opctx acr_${p_ar:-empty}"'
                '\n            p_lc=0'
                '\n            chroot /proc/1/root /system/bin/param ls android.composer.ready 2>&1 | while IFS= read -r lline; do'
                '\n                [ "$p_lc" -ge 5 ] && break'
                '\n                sl="$(printf \'%s\' "$lline" | tr -cs \'A-Za-z0-9_.-\' \'_\' | cut -c1-44)"'
                '\n                [ -n "$sl" ] || continue'
                '\n                pmsg "v40r16 opctx ls_${sl}"'
                '\n                p_lc=$((p_lc + 1))'
                '\n            done'
                '\n            if [ -r /run/hoa_debug/androidd.log ]; then'
                '\n                p_ac=0'
                '\n                grep -E \'param|Set |fail|errNum|success|IComposer|Forbid|SELINUX|watchdog\' /run/hoa_debug/androidd.log 2>/dev/null | tail -n 10 | while IFS= read -r aline; do'
                '\n                    [ "$p_ac" -ge 10 ] && break'
                '\n                    sa="$(printf \'%s\' "$aline" | tr -cs \'A-Za-z0-9_.-\' \'_\' | cut -c1-46)"'
                '\n                    [ -n "$sa" ] || continue'
                '\n                    pmsg "v40r16 adout ${sa}"'
                '\n                    p_ac=$((p_ac + 1))'
                '\n                done'
                '\n            else'
                '\n                pmsg "v40r16 adout no_androidd_log"'
                '\n            fi'
                '\n            for cn in androidd composer_host allocator_host render_service foundation; do'
                '\n                for cpf in /proc/[0-9]*/cmdline; do'
                '\n                    cpdir="${cpf%/cmdline}"'
                '\n                    ccl="$(tr \'\\0\' \' \' < "$cpf" 2>/dev/null)"'
                '\n                    case "$ccl" in'
                '\n                        *"$cn"*) ccon="$(cat "$cpdir/attr/current" 2>/dev/null | tr -cd \'A-Za-z0-9_.:-\' | cut -d: -f3 | cut -c1-24)"; pmsg "v40r16 opctx ctx_${cn}_${ccon:-none}"; break ;;'
                '\n                    esac'
                '\n                done'
                '\n            done'
                '\n        fi'
            ) if r16 else '')))))
            extra_r15_oparam = (
                '\n        p_acr=0; [ "$(chroot /proc/1/root /system/bin/param get android.composer.ready 2>/dev/null | tr -d \' \\r\\n\')" = "1" ] && p_acr=1'
                '\n        p_chr=0; [ "$(chroot /proc/1/root /system/bin/param get bootevent.composer_host.ready 2>/dev/null | tr -d \' \\r\\n\')" = "true" ] && p_chr=1'
                '\n        p_wfr=0; [ "$(chroot /proc/1/root /system/bin/param get bootevent.wms.fullscreen.ready 2>/dev/null | tr -d \' \\r\\n\')" = "true" ] && p_wfr=1'
                f'\n        pmsg "{ptag} oparam A${{p_acr}}_C${{p_chr}}_R${{p_rsr}}_W${{p_wfr}}_L${{p_lr}}_B${{p_bc}}"'
                f'{extra_r16_diag}'
            ) if (r15 or r16 or r17 or r18 or r19 or r20 or r21 or r22 or r23 or r24 or r25 or r26) else ''
            extra_r14_probe = (
                '\n        p_hp="$(/bin/prop_peek /proc/1/root/dev/__properties__/u:object_r:default_prop:s0 2>/dev/null || echo ERR)"'
                f'\n        pmsg "{ptag} hprop ${{p_hp}}"'
                f'{extra_r15_oparam}'
                '\n        if [ "$p_qti" = "0" ]; then'
                '\n            p_hc=0'
                '\n            for sf in /proc/[0-9]*/status; do'
                '\n                nsl="$(grep \'^NSpid:\' "$sf" 2>/dev/null)"'
                '\n                set -- $nsl'
                '\n                if [ "$#" -ge 3 ] && [ "$p_hc" -lt 24 ]; then'
                '\n                    pdir="${sf%/status}"'
                '\n                    ncm="$(cat "$pdir/comm" 2>/dev/null | tr -cd \'A-Za-z0-9_.-\')"'
                '\n                    nst="$(sed -n \'s/^State:[[:space:]]*\\([A-Za-z]\\).*/\\1/p\' "$sf" 2>/dev/null | head -n 1)"'
                '\n                    nwc="$(cat "$pdir/wchan" 2>/dev/null | tr -cd \'A-Za-z0-9_.-\')"'
                '\n                    [ -n "$ncm" ] || ncm="unk"'
                '\n                    [ -n "$nst" ] || nst="0"'
                '\n                    [ -n "$nwc" ] || nwc="0"'
                f'\n                    pmsg "{ptag} hproc ${{ncm}}_${{nst}}_${{nwc}}"'
                '\n                    p_hc=$((p_hc + 1))'
                '\n                fi'
                '\n            done'
                '\n        fi'
            ) if (r14 or r15 or r16 or r17 or r18 or r19 or r20 or r21 or r22 or r23 or r24 or r25 or r26) else ''
            watch_r22 = '''
watch_v40r26_sd() {
    while [ "$(cat /sys/fs/selinux/enforce 2>/dev/null)" != "1" ]; do
        sleep 1
    done
    sleep 2
    for xspec in \\
        "sfc:/proc/1/root/system/etc/selinux/targeted/contexts/file_contexts" \\
        "spc:/proc/1/root/system/etc/selinux/targeted/contexts/parameter_contexts" \\
        "ssb:/proc/1/root/system/etc/sandbox/system-sandbox.json" \\
        "huk:/proc/1/root/vendor/lib64/passthrough/libhuks_ca_hdi.z.so" \\
        "egl:/proc/1/root/chip_prod/lib64/hybris/libEGL.z.so" \\
        "hl:/proc/1/root/data/log/hilog"; do
        xk="${xspec%%:*}"
        xp="${xspec#*:}"
        xv="$(/bin/ram_xattr --getcon "$xp" 2>/dev/null | tr -cd 'A-Za-z0-9_.:-' | cut -d: -f3 | cut -c1-36)"
        pmsg "v40r21 hdag xc_${xk}_${xv:-err}"
    done
    sleep 4
    w_seen=""
    for w_tick in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36; do
        for ccf in /proc/1/root/data/log/faultlog/temp/cppcrash-*; do
            [ -r "$ccf" ] || continue
            ccb="$(basename "$ccf" | tr -cs 'A-Za-z0-9_.-' '_' | cut -c1-44)"
            case "$w_seen" in *"|$ccb|"*) continue ;; esac
            w_seen="${w_seen}|${ccb}|"
            pmsg "v40r21 hdag cc_f_${ccb}"
            grep -E '^(Process name:|Reason:|LastFatalMessage:|#0[0-5] )' "$ccf" 2>/dev/null | head -n 10 | while IFS= read -r ccline; do
                scc="$(printf '%s' "$ccline" | tr -cs 'A-Za-z0-9_.-' '_' | cut -c1-52)"
                [ -n "$scc" ] && pmsg "v40r21 hdag cc_${scc}"
            done
        done
        if [ "$w_tick" = "1" ] || [ "$w_tick" = "3" ] || [ "$w_tick" = "8" ] || [ "$w_tick" = "16" ] || [ "$w_tick" = "26" ]; then
            chroot /proc/1/root /system/bin/hilog -x > "/run/hoa_debug/hl_r26_${w_tick}.txt" 2>&1; w_hlrc=$?
            w_hlln="$(wc -l < "/run/hoa_debug/hl_r26_${w_tick}.txt" 2>/dev/null | tr -cd '0-9')"
            pmsg "v40r21 hdag sd${w_tick}_rc_${w_hlrc}_ln_${w_hlln:-0}"
            w_hc=0
            grep -iE 'HOA_HMOS6|Egl|EGL|hybris|libq|sensor_host|RenderService|render_service|composer_host|allocator_host|SceneBoard|WindowManager|AbilityManager|AppSpawn|StorageDaemon|Huks|dlopen' "/run/hoa_debug/hl_r26_${w_tick}.txt" 2>/dev/null | tail -n 24 | while IFS= read -r hline; do
                [ "$w_hc" -ge 24 ] && break
                shl="$(printf '%s' "$hline" | sed 's/^.*[[:space:]][IWEFD][[:space:]]*[^\\/]*\\///' | tr -cs 'A-Za-z0-9_.-' '_' | cut -c1-52)"
                [ -n "$shl" ] || continue
                pmsg "v40r21 hdag sd${w_tick}_${shl}"
                w_hc=$((w_hc + 1))
            done
        fi
        sleep 2
    done
}
watch_v40r26_sd &
''' if r26 else ('''
watch_v40r24_sd() {
    while [ "$(cat /sys/fs/selinux/enforce 2>/dev/null)" != "1" ]; do
        sleep 1
    done
    sleep 2
    for xspec in \\
        "sfc:/proc/1/root/system/etc/selinux/targeted/contexts/file_contexts" \\
        "vfc:/proc/1/root/vendor/etc/selinux/targeted/contexts/file_contexts" \\
        "spc:/proc/1/root/system/etc/selinux/targeted/contexts/parameter_contexts" \\
        "ssb:/proc/1/root/system/etc/sandbox/system-sandbox.json" \\
        "huk:/proc/1/root/vendor/lib64/passthrough/libhuks_ca_hdi.z.so" \\
        "fst:/proc/1/root/vendor/etc/fstab.kirin9000s" \\
        "hl:/proc/1/root/data/log/hilog"; do
        xk="${xspec%%:*}"
        xp="${xspec#*:}"
        xv="$(/bin/ram_xattr --getcon "$xp" 2>/dev/null | tr -cd 'A-Za-z0-9_.:-' | cut -d: -f3 | cut -c1-36)"
        pmsg "v40r21 hdag xc_${xk}_${xv:-err}"
    done
    sleep 6
    w_seen=""
    for w_tick in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36; do
        for ccf in /proc/1/root/data/log/faultlog/temp/cppcrash-*; do
            [ -r "$ccf" ] || continue
            ccb="$(basename "$ccf" | tr -cs 'A-Za-z0-9_.-' '_' | cut -c1-44)"
            case "$w_seen" in *"|$ccb|"*) continue ;; esac
            w_seen="${w_seen}|${ccb}|"
            pmsg "v40r21 hdag cc_f_${ccb}"
            grep -E '^(Process name:|Reason:|LastFatalMessage:|#0[0-5] )' "$ccf" 2>/dev/null | head -n 10 | while IFS= read -r ccline; do
                scc="$(printf '%s' "$ccline" | tr -cs 'A-Za-z0-9_.-' '_' | cut -c1-52)"
                [ -n "$scc" ] && pmsg "v40r21 hdag cc_${scc}"
            done
        done
        if [ "$w_tick" = "1" ] || [ "$w_tick" = "4" ] || [ "$w_tick" = "10" ] || [ "$w_tick" = "18" ] || [ "$w_tick" = "28" ]; then
            if [ -r /proc/1/root/data/service/el1/public/huks_service/maindata/lab_huks_trace.log ]; then
                tail -n 3 /proc/1/root/data/service/el1/public/huks_service/maindata/lab_huks_trace.log 2>/dev/null | while IFS= read -r hkline; do
                    shk="$(printf '%s' "$hkline" | tr -cs 'A-Za-z0-9_.-' '_' | cut -c1-52)"
                    [ -n "$shk" ] && pmsg "v40r21 hdag hk${w_tick}_${shk}"
                done
            else
                p_hkls="$(ls /proc/1/root/data/service/el1/public/huks_service/maindata 2>&1 | tr -cs 'A-Za-z0-9_.-' '_' | cut -c1-44)"
                pmsg "v40r21 hdag hk${w_tick}_none_${p_hkls:-empty}"
            fi
            chroot /proc/1/root /system/bin/hilog -x > "/run/hoa_debug/hl_r24_${w_tick}.txt" 2>&1; w_hlrc=$?
            w_hlln="$(wc -l < "/run/hoa_debug/hl_r24_${w_tick}.txt" 2>/dev/null | tr -cd '0-9')"
            pmsg "v40r21 hdag sd${w_tick}_rc_${w_hlrc}_ln_${w_hlln:-0}"
            w_hc=0
            grep -iE 'StorageDaemon|StorageManager|Huks|SceneBoard|WindowManager|AbilityManager|AppSpawn|installs|RenderService|BootAnimation|AccountMgr|storage_daemon' "/run/hoa_debug/hl_r24_${w_tick}.txt" 2>/dev/null | tail -n 22 | while IFS= read -r hline; do
                [ "$w_hc" -ge 22 ] && break
                shl="$(printf '%s' "$hline" | sed 's/^.*[[:space:]][IWEFD][[:space:]]*[^\\/]*\\///' | tr -cs 'A-Za-z0-9_.-' '_' | cut -c1-52)"
                [ -n "$shl" ] || continue
                pmsg "v40r21 hdag sd${w_tick}_${shl}"
                w_hc=$((w_hc + 1))
            done
        fi
        sleep 2
    done
}
watch_v40r24_sd &
''' if (r24 or r25) else ('''
watch_v40r23_sd() {
    while [ "$(cat /sys/fs/selinux/enforce 2>/dev/null)" != "1" ]; do
        sleep 1
    done
    sleep 2
    for xspec in \
        "sfc:/proc/1/root/system/etc/selinux/targeted/contexts/file_contexts" \
        "vfc:/proc/1/root/vendor/etc/selinux/targeted/contexts/file_contexts" \
        "spc:/proc/1/root/system/etc/selinux/targeted/contexts/parameter_contexts" \
        "ssb:/proc/1/root/system/etc/sandbox/system-sandbox.json" \
        "huk:/proc/1/root/vendor/lib64/passthrough/libhuks_ca_hdi.z.so" \
        "hl:/proc/1/root/data/log/hilog"; do
        xk="${xspec%%:*}"
        xp="${xspec#*:}"
        xv="$(/bin/ram_xattr --getcon "$xp" 2>/dev/null | tr -cd 'A-Za-z0-9_.:-' | cut -d: -f3 | cut -c1-36)"
        pmsg "v40r21 hdag xc_${xk}_${xv:-err}"
    done
    sleep 6
    w_seen=""
    for w_tick in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36; do
        for ccf in /proc/1/root/data/log/faultlog/temp/cppcrash-*; do
            [ -r "$ccf" ] || continue
            ccb="$(basename "$ccf" | tr -cs 'A-Za-z0-9_.-' '_' | cut -c1-44)"
            case "$w_seen" in *"|$ccb|"*) continue ;; esac
            w_seen="${w_seen}|${ccb}|"
            pmsg "v40r21 hdag cc_f_${ccb}"
            grep -E '^(Process name:|Reason:|LastFatalMessage:|#0[0-5] )' "$ccf" 2>/dev/null | head -n 10 | while IFS= read -r ccline; do
                scc="$(printf '%s' "$ccline" | tr -cs 'A-Za-z0-9_.-' '_' | cut -c1-52)"
                [ -n "$scc" ] && pmsg "v40r21 hdag cc_${scc}"
            done
        done
        if [ "$w_tick" = "1" ] || [ "$w_tick" = "4" ] || [ "$w_tick" = "10" ] || [ "$w_tick" = "18" ] || [ "$w_tick" = "28" ]; then
            if [ -r /proc/1/root/data/service/el1/public/huks_service/maindata/lab_huks_trace.log ]; then
                tail -n 3 /proc/1/root/data/service/el1/public/huks_service/maindata/lab_huks_trace.log 2>/dev/null | while IFS= read -r hkline; do
                    shk="$(printf '%s' "$hkline" | tr -cs 'A-Za-z0-9_.-' '_' | cut -c1-52)"
                    [ -n "$shk" ] && pmsg "v40r21 hdag hk${w_tick}_${shk}"
                done
            else
                p_hkls="$(ls /proc/1/root/data/service/el1/public/huks_service/maindata 2>&1 | tr -cs 'A-Za-z0-9_.-' '_' | cut -c1-44)"
                pmsg "v40r21 hdag hk${w_tick}_none_${p_hkls:-empty}"
            fi
            chroot /proc/1/root /system/bin/hilog -x > "/run/hoa_debug/hl_r23_${w_tick}.txt" 2>&1; w_hlrc=$?
            w_hlln="$(wc -l < "/run/hoa_debug/hl_r23_${w_tick}.txt" 2>/dev/null | tr -cd '0-9')"
            pmsg "v40r21 hdag sd${w_tick}_rc_${w_hlrc}_ln_${w_hlln:-0}"
            w_hc=0
            grep -iE 'StorageDaemon|StorageManager|Huks|SceneBoard|WindowManager|AbilityManager|AppSpawn|installs|RenderService|BootAnimation|AccountMgr|storage_daemon' "/run/hoa_debug/hl_r23_${w_tick}.txt" 2>/dev/null | tail -n 22 | while IFS= read -r hline; do
                [ "$w_hc" -ge 22 ] && break
                shl="$(printf '%s' "$hline" | sed 's/^.*[[:space:]][IWEFD][[:space:]]*[^\\/]*\\///' | tr -cs 'A-Za-z0-9_.-' '_' | cut -c1-52)"
                [ -n "$shl" ] || continue
                pmsg "v40r21 hdag sd${w_tick}_${shl}"
                w_hc=$((w_hc + 1))
            done
        fi
        sleep 2
    done
}
watch_v40r23_sd &
''' if r23 else ('''
watch_v40r22_sd() {
    while [ "$(cat /sys/fs/selinux/enforce 2>/dev/null)" != "1" ]; do
        sleep 1
    done
    sleep 8
    w_seen=""
    for w_tick in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18; do
        for ccf in /proc/1/root/data/log/faultlog/temp/cppcrash-*; do
            [ -r "$ccf" ] || continue
            ccb="$(basename "$ccf" | tr -cs 'A-Za-z0-9_.-' '_' | cut -c1-44)"
            case "$w_seen" in *"|$ccb|"*) continue ;; esac
            w_seen="${w_seen}|${ccb}|"
            pmsg "v40r21 hdag cc_f_${ccb}"
            grep -E '^(Process name:|Reason:|LastFatalMessage:|#0[0-5] )' "$ccf" 2>/dev/null | head -n 10 | while IFS= read -r ccline; do
                scc="$(printf '%s' "$ccline" | tr -cs 'A-Za-z0-9_.-' '_' | cut -c1-52)"
                [ -n "$scc" ] && pmsg "v40r21 hdag cc_${scc}"
            done
        done
        if [ "$w_tick" = "1" ] || [ "$w_tick" = "5" ] || [ "$w_tick" = "7" ]; then
            if [ -r /proc/1/root/data/service/el1/public/huks_service/maindata/lab_huks_trace.log ]; then
                tail -n 3 /proc/1/root/data/service/el1/public/huks_service/maindata/lab_huks_trace.log 2>/dev/null | while IFS= read -r hkline; do
                    shk="$(printf '%s' "$hkline" | tr -cs 'A-Za-z0-9_.-' '_' | cut -c1-52)"
                    [ -n "$shk" ] && pmsg "v40r21 hdag hk${w_tick}_${shk}"
                done
            else
                p_hkls="$(ls /proc/1/root/data/service/el1/public/huks_service/maindata 2>&1 | tr -cs 'A-Za-z0-9_.-' '_' | cut -c1-44)"
                pmsg "v40r21 hdag hk${w_tick}_none_${p_hkls:-empty}"
            fi
            chroot /proc/1/root /system/bin/hilog -x > "/run/hoa_debug/hl_r22_${w_tick}.txt" 2>&1; w_hlrc=$?
            w_hlln="$(wc -l < "/run/hoa_debug/hl_r22_${w_tick}.txt" 2>/dev/null | tr -cd '0-9')"
            pmsg "v40r21 hdag sd${w_tick}_rc_${w_hlrc}_ln_${w_hlln:-0}"
            w_hc=0
            grep -iE 'StorageDaemon|StorageManager|Huks|KeyManager|fscrypt|UserAuth|PinAuth|Teec|hks_|lab_huks|AccountMgr|storage_daemon' "/run/hoa_debug/hl_r22_${w_tick}.txt" 2>/dev/null | tail -n 22 | while IFS= read -r hline; do
                [ "$w_hc" -ge 22 ] && break
                shl="$(printf '%s' "$hline" | sed 's/^.*[[:space:]][IWEFD][[:space:]]*[^\\/]*\\///' | tr -cs 'A-Za-z0-9_.-' '_' | cut -c1-52)"
                [ -n "$shl" ] || continue
                pmsg "v40r21 hdag sd${w_tick}_${shl}"
                w_hc=$((w_hc + 1))
            done
        fi
        sleep 1
    done
}
watch_v40r22_sd &
''' if r22 else '')))
            cut(1186,1186,'    cd /proc/1/root || { pmsg "stage=5e err_cd"; return 1; }\n')
            cut(1189,1189,f'''start_waffle_hmos6_androidd &
start_{ptag}_desktop_probe() {{
    while [ "$(cat /sys/fs/selinux/enforce 2>/dev/null)" != "1" ]; do
        sleep 1
    done
    for p_delay in {probe_delays}; do
        sleep "$p_delay"
        p_enf="$(cat /sys/fs/selinux/enforce 2>/dev/null || echo 0)"
        p_sam=0; p_ad=0; p_hw=0; p_qti=0; p_cb=0; p_al=0; p_rs=0; p_fn=0; p_as=0; p_sb=0
        p_sm=0; p_vn=0; p_ue=0; p_hi=0; p_qal=0; p_tp=0; p_cn=0; p_sd=0
        p_adpid=""; p_ic=0; p_iz=0; p_hs=0
        for pf in /proc/[0-9]*/cmdline; do
            pdir="${{pf%/cmdline}}"
            pid="${{pdir#/proc/}}"
            cl="$(tr '\\0' ' ' < "$pf" 2>/dev/null)"
            case "$cl" in
                *samgr*) p_sam=1 ;;
                *androidd*) p_ad=1; [ -z "$p_adpid" ] && p_adpid="$pid" ;;
                *hwservicemanager*) p_hw=1 ;;
                *display.composer*|*composer3*) p_qti=1 ;;
                *composer_host*) p_cb=1 ;;
                *allocator_host*) p_al=1 ;;
                *render_service*) p_rs=1 ;;
                *foundation*) p_fn=1 ;;
                *appspawn*) p_as=1 ;;
                *com.ohos.sceneboard*|*SceneBoard*) p_sb=1 ;;
            esac
            case "$cl" in
                */system/bin/servicemanager*) p_sm=1 ;;
                *vndservicemanager*) p_vn=1 ;;
                *ueventd*) p_ue=1 ;;
                *second_stage*) p_hi=1 ;;
                *display.allocator*) p_qal=1 ;;
                *touchDaemon*) p_tp=1 ;;
                *cnss-daemon*) p_cn=1 ;;
                *storage_daemon*) p_sd=1 ;;
            esac
            if [ "$pid" != "1" ] && [ -r "$pdir/comm" ]; then
                cm="$(cat "$pdir/comm" 2>/dev/null)"
                if [ "$cm" = "init" ]; then
                    p_ic=$((p_ic + 1))
                    grep -q '^State:[[:space:]]*Z' "$pdir/status" 2>/dev/null && p_iz=1
                fi
            fi
        done
        if [ -n "$p_adpid" ]; then
            for sf in /proc/[0-9]*/status; do
                if grep -q "^PPid:[[:space:]]*${{p_adpid}}$" "$sf" 2>/dev/null; then
                    st="$(sed -n 's/^State:[[:space:]]*\\([A-Za-z]\\).*/\\1/p' "$sf" 2>/dev/null | head -n 1)"
                    [ -n "$st" ] && p_hs="$st"
                fi
            done
        fi
        p_pi=0; [ -f /proc/1/root/dev/__properties__/property_info ] && p_pi=1
        p_dp=0; [ -f /proc/1/root/dev/__properties__/u:object_r:default_prop:s0 ] && p_dp=1
        p_ab=0; [ -c /proc/1/root/dev/binderfs/android-binder ] && p_ab=1
        p_rsr=0; [ "$(chroot /proc/1/root /system/bin/param get bootevent.renderservice.ready 2>/dev/null | tr -d ' \\r\\n')" = "true" ] && p_rsr=1
        p_bc=0; [ "$(chroot /proc/1/root /system/bin/param get bootevent.boot.completed 2>/dev/null | tr -d ' \\r\\n')" = "true" ] && p_bc=1
        p_lr=0; [ "$(chroot /proc/1/root /system/bin/param get bootevent.launcher.ready 2>/dev/null | tr -d ' \\r\\n')" = "true" ] && p_lr=1
        pmsg "{ptag} probe e${{p_enf}}_s${{p_sam}}_a${{p_ad}}_h${{p_hw}}_q${{p_qti}}_c${{p_cb}}_l${{p_al}}_r${{p_rs}}_f${{p_fn}}_p${{p_as}}_b${{p_sb}}_R${{p_rsr}}_B${{p_bc}}_L${{p_lr}}"
        pmsg "{ptag} halium S${{p_sm}}_h${{p_hw}}_v${{p_vn}}_u${{p_ue}}_i${{p_hi}}_q${{p_qti}}_Q${{p_qal}}_t${{p_tp}}_w${{p_cn}}_D${{p_sd}}"
        pmsg "{ptag} hstat P${{p_pi}}_D${{p_dp}}_A${{p_ab}}_I${{p_ic}}_Z${{p_iz}}_H${{p_hs}}"{extra_r14_probe}
    done
}}
start_{ptag}_desktop_probe &{watch_r22}
''')
        elif r10:
            cut(1186,1186,'    cd /proc/1/root || { pmsg "stage=5e err_cd"; return 1; }\n')
            cut(1189,1189,'''start_waffle_hmos6_androidd &
start_v40r10_desktop_probe() {
    while [ "$(cat /sys/fs/selinux/enforce 2>/dev/null)" != "1" ]; do
        sleep 1
    done
    for p_delay in 20 20 20 20 15; do
        sleep "$p_delay"
        p_enf="$(cat /sys/fs/selinux/enforce 2>/dev/null || echo 0)"
        p_sam=0; p_ad=0; p_hw=0; p_qti=0; p_cb=0; p_al=0; p_rs=0; p_fn=0; p_as=0; p_sb=0
        p_sm=0; p_vn=0; p_ue=0; p_hi=0; p_qal=0; p_tp=0; p_cn=0; p_sd=0
        for pf in /proc/[0-9]*/cmdline; do
            cl="$(tr '\\0' ' ' < "$pf" 2>/dev/null)"
            case "$cl" in
                *samgr*) p_sam=1 ;;
                *androidd*) p_ad=1 ;;
                *hwservicemanager*) p_hw=1 ;;
                *display.composer*|*composer3*) p_qti=1 ;;
                *composer_host*) p_cb=1 ;;
                *allocator_host*) p_al=1 ;;
                *render_service*) p_rs=1 ;;
                *foundation*) p_fn=1 ;;
                *appspawn*) p_as=1 ;;
                *com.ohos.sceneboard*|*SceneBoard*) p_sb=1 ;;
            esac
            case "$cl" in
                */system/bin/servicemanager*) p_sm=1 ;;
                *vndservicemanager*) p_vn=1 ;;
                *ueventd*) p_ue=1 ;;
                *second_stage*) p_hi=1 ;;
                *display.allocator*) p_qal=1 ;;
                *touchDaemon*) p_tp=1 ;;
                *cnss-daemon*) p_cn=1 ;;
                *storage_daemon*) p_sd=1 ;;
            esac
        done
        p_rsr=0; [ "$(chroot /proc/1/root /system/bin/param get bootevent.renderservice.ready 2>/dev/null | tr -d ' \\r\\n')" = "true" ] && p_rsr=1
        p_bc=0; [ "$(chroot /proc/1/root /system/bin/param get bootevent.boot.completed 2>/dev/null | tr -d ' \\r\\n')" = "true" ] && p_bc=1
        p_lr=0; [ "$(chroot /proc/1/root /system/bin/param get bootevent.launcher.ready 2>/dev/null | tr -d ' \\r\\n')" = "true" ] && p_lr=1
        pmsg "v40r10 probe e${p_enf}_s${p_sam}_a${p_ad}_h${p_hw}_q${p_qti}_c${p_cb}_l${p_al}_r${p_rs}_f${p_fn}_p${p_as}_b${p_sb}_R${p_rsr}_B${p_bc}_L${p_lr}"
        pmsg "v40r10 halium S${p_sm}_h${p_hw}_v${p_vn}_u${p_ue}_i${p_hi}_q${p_qti}_Q${p_qal}_t${p_tp}_w${p_cn}_D${p_sd}"
    done
}
start_v40r10_desktop_probe &
''')
        elif r9:
            cut(1186,1186,'    cd /proc/1/root || { pmsg "stage=5e err_cd"; return 1; }\n')
            cut(1189,1189,'''start_waffle_hmos6_androidd &
start_v40r9_desktop_probe() {
    while [ "$(cat /sys/fs/selinux/enforce 2>/dev/null)" != "1" ]; do
        sleep 1
    done
    for p_delay in 20 20 20 20 15; do
        sleep "$p_delay"
        p_enf="$(cat /sys/fs/selinux/enforce 2>/dev/null || echo 0)"
        p_sam=0; p_ad=0; p_hw=0; p_qti=0; p_cb=0; p_al=0; p_rs=0; p_fn=0; p_as=0; p_sb=0
        for pf in /proc/[0-9]*/cmdline; do
            cl="$(tr '\\0' ' ' < "$pf" 2>/dev/null)"
            case "$cl" in
                *samgr*) p_sam=1 ;;
                *androidd*) p_ad=1 ;;
                *hwservicemanager*) p_hw=1 ;;
                *display.composer*|*composer3*) p_qti=1 ;;
                *composer_host*) p_cb=1 ;;
                *allocator_host*) p_al=1 ;;
                *render_service*) p_rs=1 ;;
                *foundation*) p_fn=1 ;;
                *appspawn*) p_as=1 ;;
                *com.ohos.sceneboard*|*SceneBoard*) p_sb=1 ;;
            esac
        done
        p_rsr=0; [ "$(chroot /proc/1/root /system/bin/param get bootevent.renderservice.ready 2>/dev/null | tr -d ' \\r\\n')" = "true" ] && p_rsr=1
        p_bc=0; [ "$(chroot /proc/1/root /system/bin/param get bootevent.boot.completed 2>/dev/null | tr -d ' \\r\\n')" = "true" ] && p_bc=1
        p_lr=0; [ "$(chroot /proc/1/root /system/bin/param get bootevent.launcher.ready 2>/dev/null | tr -d ' \\r\\n')" = "true" ] && p_lr=1
        pmsg "v40r9 probe e${p_enf}_s${p_sam}_a${p_ad}_h${p_hw}_q${p_qti}_c${p_cb}_l${p_al}_r${p_rs}_f${p_fn}_p${p_as}_b${p_sb}_R${p_rsr}_B${p_bc}_L${p_lr}"
    done
}
start_v40r9_desktop_probe &
''')
        elif r8:
            cut(1186,1186,'    cd /proc/1/root || { pmsg "stage=5e err_cd"; return 1; }\n')
            cut(1189,1189,'''start_waffle_hmos6_androidd &
start_v40r8_desktop_probe() {
    while [ "$(cat /sys/fs/selinux/enforce 2>/dev/null)" != "1" ]; do
        sleep 1
    done
    for p_delay in 20 20 20 20 15; do
        sleep "$p_delay"
        p_enf="$(cat /sys/fs/selinux/enforce 2>/dev/null || echo 0)"
        p_sam=0; p_ad=0; p_qti=0; p_cb=0; p_al=0; p_rs=0; p_fn=0; p_as=0; p_sb=0
        for pf in /proc/[0-9]*/cmdline; do
            cl="$(tr '\\0' ' ' < "$pf" 2>/dev/null)"
            case "$cl" in
                *samgr*) p_sam=1 ;;
                *androidd*) p_ad=1 ;;
                *composer3*) p_qti=1 ;;
                *composer_host*) p_cb=1 ;;
                *allocator_host*) p_al=1 ;;
                *render_service*) p_rs=1 ;;
                *foundation.json*) p_fn=1 ;;
                *appspawn*) p_as=1 ;;
                *com.ohos.sceneboard*|*SceneBoard*) p_sb=1 ;;
            esac
        done
        p_rsr=0; [ "$(chroot /proc/1/root /system/bin/param get bootevent.renderservice.ready 2>/dev/null | tr -d ' \\r\\n')" = "true" ] && p_rsr=1
        p_bc=0; [ "$(chroot /proc/1/root /system/bin/param get bootevent.boot.completed 2>/dev/null | tr -d ' \\r\\n')" = "true" ] && p_bc=1
        p_lr=0; [ "$(chroot /proc/1/root /system/bin/param get bootevent.launcher.ready 2>/dev/null | tr -d ' \\r\\n')" = "true" ] && p_lr=1
        pmsg "v40r8 probe e${p_enf}_s${p_sam}_a${p_ad}_q${p_qti}_c${p_cb}_l${p_al}_r${p_rs}_f${p_fn}_p${p_as}_b${p_sb}_R${p_rsr}_B${p_bc}_L${p_lr}"
    done
}
start_v40r8_desktop_probe &
''')
        cut(1196,1196,'''    while true; do
        [ "$(cat /sys/fs/selinux/enforce 2>/dev/null)" = "1" ] || { sleep 2; continue; }
''')
    elif r5:
        cut(1167,1167,'''[ -x /root/system/bin/init ] || rescue_loop "hmos6_init_missing"
pmsg "r5 window=begin"
sleep 4
: > "${HOA_RUN_DIR}/stop_debugd"
dpid="$(cat "${HOA_RUN_DIR}/debugd.pid" 2>/dev/null || true)"
[ -n "$dpid" ] && kill "$dpid" 2>/dev/null || true
pmsg "r5 debugd=stopped"
''')
        if r25:
            check('/bin/ram_xattr --patch-egl ' in script
                  and '/bin/ram_xattr --patch-libq ' in script
                  and '/root/tmp/.hoa_xattr/libEGL.z.so' in script
                  and '/root/tmp/.hoa_xattr/libq.z.so' in script
                  and 'r25_ready' in script,
                  'missing r25 AT_SECURE libEGL/libq hooks')
        if r26:
            check('/bin/ram_xattr --patch-egl ' in script
                  and '/bin/ram_xattr --patch-libq ' not in script
                  and '/root/tmp/.hoa_xattr/libEGL.z.so' in script
                  and 'watch_v40r26_sd' in script
                  and 'hl_r26_${w_tick}.txt' in script
                  and 'r26_ready' in script,
                  'missing r26 AT_SECURE libEGL-only / watcher hooks')
    elif r4:
        cut(1167,1167,'''[ -x /root/system/bin/init ] || rescue_loop "hmos6_init_missing"
pmsg "r4 window=begin"
sleep 4
: > "${HOA_RUN_DIR}/stop_debugd"
dpid="$(cat "${HOA_RUN_DIR}/debugd.pid" 2>/dev/null || true)"
[ -n "$dpid" ] && kill "$dpid" 2>/dev/null || true
pmsg "r4 debugd=stopped"
''')
    elif has_obs:
        cut(1167,1167,'''[ -x /root/system/bin/init ] || rescue_loop "hmos6_init_missing"
pmsg "r2 window=begin"
sleep 3
''')
    cut(1267,1267)
    cut(1274,1274)
    cut(1349,1351)
    cut(1359,1360)
    cut(1362,1392)
    cut(1411,1411)
    cut(1471,1483)
    script=''.join(lines).replace('boot_completed=true walt_tuned=1','v40_ram_only=1')
    script=script.replace('ext4:ro,nosuid,nodev','ext4:ro,noload,nosuid,nodev')
    script=script.replace('mount -t ext4  -o "ro${opts:+,$opts}"','mount -t ext4  -o "ro,noload${opts:+,$opts}"')
    for term in ['mkfs','allow_data_format','--rw ', 'P_DAT=', 'hmos6_data,','ohos_data_b','setenforce','> /proc/sys/',
                 'killall ','/data/log/warninglog','set bootevent.boot.completed','usb0','--bind ::','tcp enable']:
        check(term not in script,'forbidden '+term)
    check(script.count('/bin/ram_data ||')==1 and 'mount -t f2fs' not in script,'unexpected data path')
    if has_r5_binder:
        ko_name = 'hoa_boot_events_r21.ko' if (r21 or r22 or r23 or r24 or r25 or r26) else ('hoa_boot_events_r20.ko' if r20 else ('hoa_boot_events_r18.ko' if (r18 or r19) else ('hoa_boot_events_r17.ko' if r17 else ('hoa_boot_events_r16.ko' if r16 else ('hoa_boot_events_r15.ko' if r15 else ('hoa_boot_events_r14.ko' if r14 else ('hoa_boot_events_r13.ko' if r13 else ('hoa_boot_events_r12.ko' if r12 else ('hoa_boot_events_r11.ko' if r11 else ('hoa_boot_events_r10.ko' if r10 else ('hoa_boot_events_r9.ko' if r9 else ('hoa_boot_events_r8.ko' if r8 else ('hoa_boot_events_r7.ko' if r7 else 'hoa_boot_events_r5.ko')))))))))))))
        check('acm.gs1' in script and f'insmod /{ko_name}' in script
              and 'r5 observer=ready' in script and 'r5 window=begin' in script
              and 'stop_debugd' in script
              and 'v40r5 binder=genfscon_bind_ready' in script
              and '(genfscon binder "/binder" (u object_r dev_binder_file ((s0) (s0))))' in script
              and 'mount --bind "/root/dev/binderfs/${bnode}" "/root/dev/${bnode}"' in script
              and 'ln -sf /dev/binderfs/binder' not in script
              and 'prebuild_sepolicy.system.cil.sha256' in script,
              'missing r5 binder genfscon/observer hooks')
        if has_r6_gate:
            ready_name = 'r26_ready' if r26 else ('r25_ready' if r25 else ('r24_ready' if r24 else ('r23_ready' if r23 else ('r22_ready' if r22 else ('r21_ready' if r21 else ('r20_ready' if r20 else ('r19_ready' if r19 else ('r18_ready' if r18 else ('r17_ready' if r17 else ('r16_ready' if r16 else ('r15_ready' if r15 else ('r14_ready' if r14 else ('r13_ready' if r13 else ('r12_ready' if r12 else ('r11_ready' if r11 else ('r10_ready' if r10 else ('r9_ready' if r9 else ('r8_ready' if r8 else ('r7_ready' if r7 else 'r6_ready')))))))))))))))))))
            check('cat /sys/fs/selinux/enforce' in script
                  and '/proc/1/root/dev/__parameters__' in script
                  and 'skip androidd: selinux not loaded' in script
                  and ready_name in script,
                  'missing r6+ androidd selinux gate')
        if has_r7_bridge:
            cil_tag = '/hoa_v40r21_sm8650.cil' if (r21 or r22 or r23 or r24 or r25 or r26) else ('/hoa_v40r20_sm8650.cil' if r20 else ('/hoa_v40r18_sm8650.cil' if (r18 or r19) else ('/hoa_v40r17_sm8650.cil' if r17 else ('/hoa_v40r16_sm8650.cil' if r16 else ('/hoa_v40r15_sm8650.cil' if r15 else ('/hoa_v40r14_sm8650.cil' if r14 else ('/hoa_v40r13_sm8650.cil' if r13 else ('/hoa_v40r12_sm8650.cil' if r12 else ('/hoa_v40r11_sm8650.cil' if r11 else ('/hoa_v40r10_sm8650.cil' if r10 else ('/hoa_v40r9_sm8650.cil' if r9 else ('/hoa_v40r8_sm8650.cil' if r8 else '/hoa_v40r7_sm8650.cil'))))))))))))
            check('/bin/stage_con --copycon' in script
                  and '/bin/stage_con --setcon u:object_r:gpu_device:s0 /root/dev/kgsl-3d0' in script
                  and cil_tag in script
                  and '"secon": "u:r:composer_host:s0"' in script
                  and '"secon": "u:r:allocator_host:s0"' in script,
                  'missing r7+ stage_con/secon/cil hooks')
        if r8:
            check('start_v40r8_desktop_probe' in script
                  and 'v40r8 stage_con=ok cil=r8_ready' in script
                  and 'u:object_r:data_log:s0 /root/data/log/hilog' in script,
                  'missing r8 desktop probe/data_log hooks')
        if r9:
            check('start_v40r9_desktop_probe' in script
                  and 'v40r9 stage_con=ok cil=r9_ready' in script
                  and 'display.composer' in script
                  and 'hwservicemanager' in script,
                  'missing r9 desktop probe hooks')
        if r10:
            check('start_v40r10_desktop_probe' in script
                  and 'v40r10 stage_con=ok cil=r10_ready' in script
                  and 'v40r10 halium_ctx=ok' in script
                  and 'u:object_r:halium_service:s0' in script
                  and 'u:object_r:data_hilogd_file:s0 /root/data/log/hilog' in script,
                  'missing r10 halium context overlay / probe hooks')
        if r11:
            check('start_v40r11_desktop_probe' in script
                  and 'v40r11 stage_con=ok cil=r11_ready' in script
                  and 'v40r11 halium_ctx=ok' in script
                  and 'v40r11 hstat ' in script
                  and 'u:object_r:default_prop:s0' in script
                  and 'u:object_r:data_hilogd_file:s0 /root/data/log/hilog' in script,
                  'missing r11 default_prop context overlay / probe hooks')
        if r12:
            check('start_v40r12_desktop_probe' in script
                  and 'v40r12 stage_con=ok cil=r12_ready' in script
                  and 'v40r12 halium_ctx=ok' in script
                  and 'v40r12 hstat ' in script
                  and 'android.composer.ready u:object_r:bootevent_param:s0' in script
                  and 'u:object_r:default_prop:s0' in script
                  and 'u:object_r:data_hilogd_file:s0 /root/data/log/hilog' in script,
                  'missing r12 security_40 / parameter_contexts / probe hooks')
        if r13:
            check('start_v40r13_desktop_probe' in script
                  and 'v40r13 stage_con=ok cil=r13_ready' in script
                  and 'v40r13 halium_ctx=ok' in script
                  and 'v40r13 hstat ' in script
                  and 'android.composer.ready u:object_r:bootevent_param:s0' in script
                  and 'u:object_r:default_prop:s0' in script
                  and 'u:object_r:data_hilogd_file:s0 /root/data/log/hilog' in script,
                  'missing r13 vendor_exec / noise-filtered hinit / probe hooks')
        if r14:
            check('start_v40r14_desktop_probe' in script
                  and 'v40r14 stage_con=ok cil=r14_ready' in script
                  and 'v40r14 halium_ctx=ok' in script
                  and 'v40r14 hstat ' in script
                  and 'v40r14 hprop ' in script
                  and 'v40r14 hproc ' in script
                  and '/bin/prop_peek ' in script
                  and 'android.composer.ready u:object_r:bootevent_param:s0' in script
                  and 'u:object_r:default_prop:s0' in script
                  and 'u:object_r:data_hilogd_file:s0 /root/data/log/hilog' in script,
                  'missing r14 full SELinux classes / prop_peek / hproc hooks')
        if r15:
            check('start_v40r15_desktop_probe' in script
                  and 'v40r15 stage_con=ok cil=r15_ready' in script
                  and 'v40r15 halium_ctx=ok' in script
                  and 'v40r15 hstat ' in script
                  and 'v40r15 hprop ' in script
                  and 'v40r15 oparam ' in script
                  and 'v40r15 hproc ' in script
                  and '/bin/prop_peek ' in script
                  and '/root/system/etc/selinux/targeted/contexts/parameter_contexts' in script
                  and 'android.composer.ready=root:root:0777' in script
                  and 'android.composer.ready u:object_r:bootevent_param:s0' in script
                  and 'u:object_r:default_prop:s0' in script
                  and 'u:object_r:data_hilogd_file:s0 /root/data/log/hilog' in script,
                  'missing r15 system parameter_contexts / para.dac / oparam hooks')
        if r16:
            check('start_v40r16_desktop_probe' in script
                  and 'v40r16 stage_con=ok cil=r16_ready' in script
                  and 'v40r16 halium_ctx=ok' in script
                  and 'v40r16 hstat ' in script
                  and 'v40r16 hprop ' in script
                  and 'v40r16 oparam ' in script
                  and 'v40r16 adout ' in script
                  and 'v40r16 opctx ' in script
                  and 'v40r16 hproc ' in script
                  and '/bin/prop_peek ' in script
                  and '/root/system/etc/selinux/targeted/contexts/parameter_contexts' in script
                  and 'android.composer.=root:root:0775' in script
                  and 'android.composer.ready=root:root:0775' in script
                  and 'android.composer. u:object_r:bootevent_param:s0' in script
                  and 'android.composer.ready u:object_r:bootevent_param:s0' in script
                  and 'u:object_r:default_prop:s0' in script
                  and 'u:object_r:data_hilogd_file:s0 /root/data/log/hilog' in script,
                  'missing r16 parameter_contexts / para.dac / adout / opctx hooks')
        if r17:
            check('start_v40r17_desktop_probe' in script
                  and 'v40r17 stage_con=ok cil=r17_ready' in script
                  and 'v40r17 halium_ctx=ok' in script
                  and 'v40r17 hstat ' in script
                  and 'v40r17 hprop ' in script
                  and 'v40r17 oparam ' in script
                  and 'v40r17 adout ' in script
                  and 'v40r17 opctx ' in script
                  and 'v40r17 hproc ' in script
                  and '/bin/prop_peek ' in script
                  and '/root/system/etc/selinux/targeted/contexts/parameter_contexts' in script
                  and 'android.composer.=root:root:0775' in script
                  and 'android.composer.ready=root:root:0775' in script
                  and 'android.composer. u:object_r:bootevent_param:s0' in script
                  and 'android.composer.ready u:object_r:bootevent_param:s0' in script
                  and 'u:object_r:default_prop:s0' in script
                  and 'u:object_r:data_hilogd_file:s0 /root/data/log/hilog' in script,
                  'missing r17 paramservice / para.dac / adout / opctx hooks')
        if r18 or r19:
            check('start_v40r18_desktop_probe' in script
                  and 'v40r18 stage_con=ok cil=r18_ready' in script
                  and 'v40r18 halium_ctx=ok' in script
                  and 'v40r18 hstat ' in script
                  and 'v40r18 hprop ' in script
                  and 'v40r18 oparam ' in script
                  and 'v40r18 adout ' in script
                  and 'v40r18 opctx ' in script
                  and 'v40r18 hdag ' in script
                  and 'chmod 1777 /root/dev/shm' in script
                  and '/bin/prop_peek ' in script
                  and '/root/system/etc/selinux/targeted/contexts/parameter_contexts' in script
                  and 'android.composer.=root:root:0775' in script
                  and 'android.composer.ready=root:root:0775' in script
                  and 'android.composer. u:object_r:bootevent_param:s0' in script
                  and 'android.composer.ready u:object_r:bootevent_param:s0' in script
                  and 'u:object_r:default_prop:s0' in script
                  and 'u:object_r:data_hilogd_file:s0 /root/data/log/hilog' in script,
                  'missing r18 hdf_devmgr / shm / hdag hooks')
        if r19:
            check('"name": "hdf_devmgr"' in script
                  and '"secon": "u:r:hdf_devmgr:s0"' in script
                  and 'bootevent.hdf_devmgr.ready=hdf_devmgr:hdf_devmgr:0775' in script
                  and 'bootevent.composer_host.ready=composer_host:composer_host:0775' in script,
                  'missing r19 hdf_devmgr cfg / dac hooks')
        if r20:
            check('start_v40r20_desktop_probe' in script
                  and 'v40r20 stage_con=ok cil=r20_ready' in script
                  and 'v40r20 halium_ctx=ok' in script
                  and 'v40r20 hdag ' in script
                  and '/run/hoa_debug/hl_r20.txt' in script
                  and '"name": "hdf_devmgr"' in script
                  and '"secon": "u:r:hdf_devmgr:s0"' in script
                  and 'bootevent.hdf_devmgr.ready=hdf_devmgr:hdf_devmgr:0775' in script
                  and 'bootevent.composer_host.ready=composer_host:composer_host:0775' in script
                  and 'chmod 1777 /root/dev/shm' in script,
                  'missing r20 hdf / hilog / hdag hooks')
        if r21:
            check('start_v40r21_desktop_probe' in script
                  and 'v40r21 stage_con=ok cil=r21_ready' in script
                  and 'v40r21 halium_ctx=ok' in script
                  and 'v40r21 hdag ' in script
                  and '/run/hoa_debug/hl_r21.txt' in script
                  and 'grep -iE' in script
                  and 'faultlog/temp/cppcrash-*' in script
                  and 'lab_huks_trace.log' in script
                  and '"name": "hdf_devmgr"' in script
                  and '"secon": "u:r:hdf_devmgr:s0"' in script
                  and 'bootevent.hdf_devmgr.ready=hdf_devmgr:hdf_devmgr:0775' in script
                  and 'bootevent.composer_host.ready=composer_host:composer_host:0775' in script
                  and 'chmod 1777 /root/dev/shm' in script,
                  'missing r21 storage_huks / case-insensitive hilog / cppcrash hooks')
        if r22:
            check('watch_v40r22_sd' in script
                  and 'r22_ready' in script
                  and 'faultlog/temp/cppcrash-*' in script
                  and 'hl_r22_${w_tick}.txt' in script
                  and 'lab_huks_trace.log' in script
                  and 'grep -iE' in script,
                  'missing r22 early storage_daemon watcher hooks')
        if r23:
            check('/bin/ram_xattr ||' in script
                  and '/bin/ram_xattr --finalize ||' in script
                  and '/root/tmp/.hoa_xattr/.file_contexts_r7' in script
                  and '/root/tmp/.hoa_xattr/.ohos-cmdline' in script
                  and 'u:object_r:proc_cmdline_file:s0' in script
                  and '/root/mnt/.file_contexts_r7' not in script
                  and 'tmpfs /root/data/log/hilog' not in script
                  and 'tmpfs /root/data/log/dict' not in script
                  and 'watch_v40r23_sd' in script
                  and 'hl_r23_${w_tick}.txt' in script
                  and 'r23_ready' in script,
                  'missing r23 ext4 xattr staging / watcher hooks')
        if r24:
            check('/bin/ram_xattr 2>&1' in script
                  and '/bin/ram_xattr --finalize 2>&1' in script
                  and '/root/tmp/.hoa_xattr/.file_contexts_r7' in script
                  and '/root/tmp/.hoa_xattr/.hmos6-fstab' in script
                  and '/root/tmp/.hoa_xattr/.ohos-cmdline' in script
                  and 'u:object_r:proc_cmdline_file:s0' in script
                  and '/root/mnt/.file_contexts_r7' not in script
                  and '/root/mnt/.hmos6-fstab' not in script
                  and 'tmpfs /root/data/log/hilog' not in script
                  and 'tmpfs /root/data/log/dict' not in script
                  and 'watch_v40r24_sd' in script
                  and 'hl_r24_${w_tick}.txt' in script
                  and 'r24_ready' in script,
                  'missing r24 ext4 xattr staging / fstab / watcher hooks')
        if r25:
            check('/bin/ram_xattr --patch-egl ' in script
                  and '/bin/ram_xattr --patch-libq ' in script
                  and '/root/tmp/.hoa_xattr/libEGL.z.so' in script
                  and '/root/tmp/.hoa_xattr/libq.z.so' in script
                  and 'r25_ready' in script,
                  'missing r25 AT_SECURE libEGL/libq hooks')
        if r26:
            check('/bin/ram_xattr --patch-egl ' in script
                  and '/bin/ram_xattr --patch-libq ' not in script
                  and '/root/tmp/.hoa_xattr/libEGL.z.so' in script
                  and 'watch_v40r26_sd' in script
                  and 'hl_r26_${w_tick}.txt' in script
                  and 'r26_ready' in script,
                  'missing r26 AT_SECURE libEGL-only / watcher hooks')
    elif r4:
        check('acm.gs1' in script and 'insmod /hoa_boot_events_r4.ko' in script
              and 'r4 observer=ready' in script and 'r4 window=begin' in script
              and 'stop_debugd' in script,
              'missing r4 observer hooks')
    elif has_obs:
        check('acm.gs1' in script and 'insmod /hoa_boot_events.ko' in script
              and 'r2 observer=ready' in script and 'r2 window=begin' in script,
              'missing r2 observer hooks')
    if has_tmpfs_dev:
        check('mount -t tmpfs -o nosuid,mode=0755 tmpfs /root/dev' in script
              and 'v40r3 dev=tmpfs nodes=ready' in script
              and (('/root/tmp/.hoa_xattr/.ohos-cmdline' if has_xattr_stage else '/root/mnt/.ohos-cmdline') in script)
              and '/dev/.ohos-cmdline' not in script
              and 'for vf in /proc /sys /dev;' not in script,
              'missing r3 tmpfs /dev fixes')
    subprocess.run(['sh','-n'],input=script.encode(),check=True)
    return script.encode()


def member(name,payload,ino,mode):
    label=name.encode()+b'\0'
    fields=(ino,0o100000|mode,0,0,1,0,len(payload),0,0,0,0,len(label),0)
    b=b'070701'+b''.join(('%08x'%x).encode() for x in fields)+label
    return b+bytes(-len(b)%4)+payload+bytes(-len(payload)%4)


def archive(image):
    start=image.index(b'\x28\xb5\x2f\xfd',4096)
    end=start+SLOT
    n,=struct.unpack_from('<Q',image,end)
    check(0<n<=SLOT and not any(image[start+n:end]),'slot')
    raw=subprocess.run(['zstd','-dc'],input=image[start:start+n],capture_output=True,check=True).stdout
    entries=parse_cpio(raw)
    return start,end,raw,entries


def read_source():
    raw=DONOR.read_bytes()
    check(digest(raw)==V38,'unrecognized v38')
    return raw


def arm_program(name, directory=DIR):
    elf=(directory/name).read_bytes()
    check(elf[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<HH',elf,16)==(2,183),'not aarch64 executable')
    phoff,=struct.unpack_from('<Q',elf,32)
    size,num=struct.unpack_from('<HH',elf,54)
    check(all(struct.unpack_from('<I',elf,phoff+i*size)[0] not in (2,3) for i in range(num)),'dynamic loader')
    return elf


def observer_module(path=OBSERVER_KO, expected_sha=OBSERVER_SHA):
    check(path.is_file() and not path.is_symlink(),'missing observer module')
    ko=path.read_bytes()
    check(digest(ko)==expected_sha,'unreviewed observer module')
    check(ko[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<HH',ko,16)==(1,183),'not aarch64 module')
    check(all(w not in ko for w in (b'/Users/',b'/home/',b'/tmp/')),'private path in module')
    return ko


def make_initramfs(image, directory=DIR, rev='v40'):
    r=norm_rev(rev)
    start,end,raw,entries=archive(image)
    edits={'sbin/hoa_init':lab_script(SHELL.read_bytes(),r2=(r=='r2'),r3=(r=='r3'),r4=(r=='r4'),r5=(r=='r5'),r6=(r=='r6'),r7=(r=='r7'),r8=(r=='r8'),r9=(r=='r9'),r10=(r=='r10'),r11=(r=='r11'),r12=(r=='r12'),r13=(r=='r13'),r14=(r=='r14'),r15=(r=='r15'),r16=(r=='r16'),r17=(r=='r17'),r18=(r=='r18'),r19=(r=='r19'),r20=(r=='r20'),r21=(r=='r21'),r22=(r=='r22'),r23=(r=='r23'),r24=(r=='r24'),r25=(r=='r25'),r26=(r=='r26')),
           'sbin/hoa_select':arm_program('hoa_select',directory),
           'bin/ram_data':arm_program('ram_data',directory),'hoa_blank.pages':sparse()}
    if r in ('r2','r3'):
        edits['hoa_boot_events.ko']=observer_module(OBSERVER_KO,OBSERVER_SHA)
    elif r=='r4':
        edits['hoa_boot_events_r4.ko']=observer_module(OBSERVER_R4_KO,OBSERVER_R4_SHA)
    elif r in ('r5','r6'):
        edits['hoa_boot_events_r5.ko']=observer_module(OBSERVER_R5_KO,OBSERVER_R5_SHA)
    elif r=='r7':
        edits['hoa_boot_events_r7.ko']=observer_module(OBSERVER_R7_KO,OBSERVER_R7_SHA)
        edits['bin/stage_con']=arm_program('stage_con',directory)
        edits['hoa_v40r7_sm8650.cil']=R7_CIL.read_bytes()
    elif r=='r8':
        edits['hoa_boot_events_r8.ko']=observer_module(OBSERVER_R8_KO,OBSERVER_R8_SHA)
        edits['bin/stage_con']=arm_program('stage_con',directory)
        edits['hoa_v40r8_sm8650.cil']=R8_CIL.read_bytes()
    elif r=='r9':
        edits['hoa_boot_events_r9.ko']=observer_module(OBSERVER_R9_KO,OBSERVER_R9_SHA)
        edits['bin/stage_con']=arm_program('stage_con',directory)
        edits['hoa_v40r9_sm8650.cil']=R9_CIL.read_bytes()
    elif r=='r10':
        edits['hoa_boot_events_r10.ko']=observer_module(OBSERVER_R10_KO,OBSERVER_R10_SHA)
        edits['bin/stage_con']=arm_program('stage_con',directory)
        edits['hoa_v40r10_sm8650.cil']=R10_CIL.read_bytes()
    elif r=='r11':
        edits['hoa_boot_events_r11.ko']=observer_module(OBSERVER_R11_KO,OBSERVER_R11_SHA)
        edits['bin/stage_con']=arm_program('stage_con',directory)
        edits['hoa_v40r11_sm8650.cil']=R11_CIL.read_bytes()
    elif r=='r12':
        edits['hoa_boot_events_r12.ko']=observer_module(OBSERVER_R12_KO,OBSERVER_R12_SHA)
        edits['bin/stage_con']=arm_program('stage_con',directory)
        edits['hoa_v40r12_sm8650.cil']=R12_CIL.read_bytes()
    elif r=='r13':
        edits['hoa_boot_events_r13.ko']=observer_module(OBSERVER_R13_KO,OBSERVER_R13_SHA)
        edits['bin/stage_con']=arm_program('stage_con',directory)
        edits['hoa_v40r13_sm8650.cil']=R13_CIL.read_bytes()
    elif r=='r14':
        edits['hoa_boot_events_r14.ko']=observer_module(OBSERVER_R14_KO,OBSERVER_R14_SHA)
        edits['bin/stage_con']=arm_program('stage_con',directory)
        edits['bin/prop_peek']=arm_program('prop_peek',directory)
        edits['hoa_v40r14_sm8650.cil']=R14_CIL.read_bytes()
    elif r=='r15':
        edits['hoa_boot_events_r15.ko']=observer_module(OBSERVER_R15_KO,OBSERVER_R15_SHA)
        edits['bin/stage_con']=arm_program('stage_con',directory)
        edits['bin/prop_peek']=arm_program('prop_peek',directory)
        edits['hoa_v40r15_sm8650.cil']=R15_CIL.read_bytes()
    elif r=='r16':
        edits['hoa_boot_events_r16.ko']=observer_module(OBSERVER_R16_KO,OBSERVER_R16_SHA)
        edits['bin/stage_con']=arm_program('stage_con',directory)
        edits['bin/prop_peek']=arm_program('prop_peek',directory)
        edits['hoa_v40r16_sm8650.cil']=R16_CIL.read_bytes()
    elif r=='r17':
        edits['hoa_boot_events_r17.ko']=observer_module(OBSERVER_R17_KO,OBSERVER_R17_SHA)
        edits['bin/stage_con']=arm_program('stage_con',directory)
        edits['bin/prop_peek']=arm_program('prop_peek',directory)
        edits['hoa_v40r17_sm8650.cil']=R17_CIL.read_bytes()
    elif r in ('r18','r19'):
        edits['hoa_boot_events_r18.ko']=observer_module(OBSERVER_R18_KO,OBSERVER_R18_SHA)
        edits['bin/stage_con']=arm_program('stage_con',directory)
        edits['bin/prop_peek']=arm_program('prop_peek',directory)
        edits['hoa_v40r18_sm8650.cil']=R18_CIL.read_bytes()
    elif r=='r20':
        edits['hoa_boot_events_r20.ko']=observer_module(OBSERVER_R20_KO,OBSERVER_R20_SHA)
        edits['bin/stage_con']=arm_program('stage_con',directory)
        edits['bin/prop_peek']=arm_program('prop_peek',directory)
        edits['hoa_v40r20_sm8650.cil']=R20_CIL.read_bytes()
    elif r in ('r21','r22'):
        edits['hoa_boot_events_r21.ko']=observer_module(OBSERVER_R21_KO,OBSERVER_R21_SHA)
        edits['bin/stage_con']=arm_program('stage_con',directory)
        edits['bin/prop_peek']=arm_program('prop_peek',directory)
        edits['hoa_v40r21_sm8650.cil']=R21_CIL.read_bytes()
    elif r in ('r23','r24','r25','r26'):
        edits['hoa_boot_events_r21.ko']=observer_module(OBSERVER_R21_KO,OBSERVER_R21_SHA)
        edits['bin/stage_con']=arm_program('stage_con',directory)
        edits['bin/prop_peek']=arm_program('prop_peek',directory)
        edits['bin/ram_xattr']=arm_program('ram_xattr',directory)
        edits['hoa_xattr.pages']=sparse_xattr()
        edits['hoa_v40r21_sm8650.cil']=R21_CIL.read_bytes()
    keep=[e for e in entries[:-1] if e['name'] not in ('init','sbin/hoa_init','sbin/hoa_init_hmos6')]
    out=b''.join(raw[e['start']:e['end']] for e in keep)
    for i,(name,b) in enumerate(edits.items()):
        mode=0o400 if name.endswith(('.pages','.ko','.cil')) else 0o755
        out+=member(name,b,0x402000+i,mode)
    out+=raw[entries[-1]['start']:entries[-1]['end']]
    out+=bytes(-len(out)%512)
    items=parse_cpio(out)
    expected_count=133 if r in ('r23','r24','r25','r26') else (131 if r in ('r14','r15','r16','r17','r18','r19','r20','r21','r22') else (130 if r in ('r7','r8','r9','r10','r11','r12','r13') else (128 if r in ('r2','r3','r4','r5','r6') else 127)))
    check(len(items)==expected_count and dict((e['name'],e['data']) for e in items)==
          {**{e['name']:e['data'] for e in keep},**edits,'TRAILER!!!':b''},'cpio validation')
    return start,end,out,edits


def compile_helpers(directory, rev):
    r=norm_rev(rev)
    targets=('hoa_select','ram_data','stage_con','prop_peek','ram_xattr') if r in ('r23','r24','r25','r26') else (('hoa_select','ram_data','stage_con','prop_peek') if r in ('r14','r15','r16','r17','r18','r19','r20','r21','r22') else (('hoa_select','ram_data','stage_con') if r in ('r7','r8','r9','r10','r11','r12','r13') else ('hoa_select','ram_data')))
    for name in targets:
        inputs=[str(SRC/(name+'.c'))]
        if name=='ram_data':
            inputs.append(str(SRC/'ram_metadata.c') if r in ('r1','r2','r3','r4','r5','r6','r7','r8','r9','r10','r11','r12','r13','r14','r15','r16','r17','r18','r19','r20','r21','r22','r23','r24','r25','r26') else '-DHOA_REPRODUCE_V40')
        subprocess.run([str(NDK/'aarch64-linux-android30-clang'),'-static','-Os','-Wall','-Wextra','-Werror',
                        '-Wl,-z,now,-z,relro,--gc-sections','-s',*inputs,'-o',str(directory/name)],check=True)


def build(rev=False):
    r=norm_rev(rev)
    directory,private,names=layout(r)
    private.mkdir(mode=0o700,exist_ok=True)
    directory.mkdir(mode=0o700,exist_ok=True,parents=True)
    check(not private.is_symlink() and private.stat().st_mode&0o077==0,'unsafe destination')
    outputs=[private/name for name in names.values()]
    outputs.extend(directory/name for name in ('hoa_select','ram_data','v40-init.sh','build_report.json'))
    check(all(not p.exists() and not p.is_symlink() for p in outputs),'refusing to overwrite existing run')
    compile_helpers(directory,r)
    image=read_source()
    start,end,payload,edits=make_initramfs(image,directory,r)
    z=subprocess.run(['zstd','-19','--no-check','--zstd=wlog=23','-c'],input=payload,capture_output=True,check=True).stdout
    check(0<len(z)<=SLOT,'compression')
    body=image[1580:start]+z.ljust(SLOT,b'\0')+struct.pack('<Q',len(z))+image[end+8:]
    for k,cmd in ARGS.items():
        check(len(cmd)<200 and 'enforcing=' not in cmd and 'selinux=' not in cmd,'cmdline')
        save(private/names[k],image[:44]+cmd.encode().ljust(1536,b'\0')+body)
    save(directory/'v40-init.sh',edits['sbin/hoa_init'])


def verify(rev=False):
    r=norm_rev(rev)
    directory,private,names=layout(r)
    image=read_source()
    start,end,payload,edits=make_initramfs(image,directory,r)
    report={'source':V38,'scope':'OFFLINE_ONLY','images':{},'entries':{k:digest(v) for k,v in edits.items()}}
    check((directory/'v40-init.sh').read_bytes()==edits['sbin/hoa_init'],'boot script mismatch')
    if r=='r1':
        original=json.loads((DIR/'build_report.json').read_text())['entries']
        check(original.keys()==report['entries'].keys() and
              [k for k in original if original[k]!=report['entries'][k]]==['bin/ram_data'],
              'unexpected r1 changes')
        check(b'hoa_ram_data metadata=verified' in edits['bin/ram_data'],'missing metadata check')
        report['changed_members_vs_v40']=['bin/ram_data']
    elif r=='r2':
        prev=json.loads((R1_DIR/'build_report.json').read_text())['entries']
        changed=sorted(k for k in set(prev)|set(report['entries']) if prev.get(k)!=report['entries'].get(k))
        check(changed==['hoa_boot_events.ko','sbin/hoa_init'],'unexpected r2 changes')
        check(report['entries']['hoa_boot_events.ko']==OBSERVER_SHA,'observer sha mismatch')
        report['changed_members_vs_v40r1']=changed
    elif r=='r3':
        prev=json.loads((R2_DIR/'build_report.json').read_text())['entries']
        changed=sorted(k for k in set(prev)|set(report['entries']) if prev.get(k)!=report['entries'].get(k))
        check(changed==['sbin/hoa_init'],'unexpected r3 changes')
        check(report['entries']['hoa_boot_events.ko']==OBSERVER_SHA,'observer sha mismatch')
        report['changed_members_vs_v40r2']=changed
    elif r=='r4':
        prev=json.loads((R3_DIR/'build_report.json').read_text())['entries']
        changed=sorted(k for k in set(prev)|set(report['entries']) if prev.get(k)!=report['entries'].get(k))
        check(changed==['hoa_boot_events.ko','hoa_boot_events_r4.ko','sbin/hoa_init'],'unexpected r4 changes')
        check(report['entries']['hoa_boot_events_r4.ko']==OBSERVER_R4_SHA,'observer r4 sha mismatch')
        report['changed_members_vs_v40r3']=changed
    elif r=='r5':
        prev=json.loads((R4_DIR/'build_report.json').read_text())['entries']
        changed=sorted(k for k in set(prev)|set(report['entries']) if prev.get(k)!=report['entries'].get(k))
        check(changed==['hoa_boot_events_r4.ko','hoa_boot_events_r5.ko','sbin/hoa_init'],'unexpected r5 changes')
        check(report['entries']['hoa_boot_events_r5.ko']==OBSERVER_R5_SHA,'observer r5 sha mismatch')
        report['changed_members_vs_v40r4']=changed
    elif r=='r6':
        prev=json.loads((R5_DIR/'build_report.json').read_text())['entries']
        changed=sorted(k for k in set(prev)|set(report['entries']) if prev.get(k)!=report['entries'].get(k))
        check(changed==['sbin/hoa_init'],'unexpected r6 changes')
        check(report['entries']['hoa_boot_events_r5.ko']==OBSERVER_R5_SHA,'observer r5 sha mismatch')
        report['changed_members_vs_v40r5']=changed
    elif r=='r7':
        prev=json.loads((R6_DIR/'build_report.json').read_text())['entries']
        changed=sorted(k for k in set(prev)|set(report['entries']) if prev.get(k)!=report['entries'].get(k))
        check(changed==['bin/stage_con','hoa_boot_events_r5.ko','hoa_boot_events_r7.ko','hoa_v40r7_sm8650.cil','sbin/hoa_init'],
              'unexpected r7 changes')
        check(report['entries']['hoa_boot_events_r7.ko']==OBSERVER_R7_SHA,'observer r7 sha mismatch')
        check(report['entries']['hoa_v40r7_sm8650.cil']==digest(R7_CIL.read_bytes()),'r7 cil sha mismatch')
        report['changed_members_vs_v40r6']=changed
    elif r=='r8':
        prev=json.loads((R7_DIR/'build_report.json').read_text())['entries']
        changed=sorted(k for k in set(prev)|set(report['entries']) if prev.get(k)!=report['entries'].get(k))
        check(changed==['hoa_boot_events_r7.ko','hoa_boot_events_r8.ko','hoa_v40r7_sm8650.cil','hoa_v40r8_sm8650.cil','sbin/hoa_init'],
              'unexpected r8 changes')
        check(report['entries']['hoa_boot_events_r8.ko']==OBSERVER_R8_SHA,'observer r8 sha mismatch')
        check(report['entries']['hoa_v40r8_sm8650.cil']==digest(R8_CIL.read_bytes()),'r8 cil sha mismatch')
        report['changed_members_vs_v40r7']=changed
    elif r=='r9':
        prev=json.loads((R8_DIR/'build_report.json').read_text())['entries']
        changed=sorted(k for k in set(prev)|set(report['entries']) if prev.get(k)!=report['entries'].get(k))
        check(changed==['hoa_boot_events_r8.ko','hoa_boot_events_r9.ko','hoa_v40r8_sm8650.cil','hoa_v40r9_sm8650.cil','sbin/hoa_init'],
              'unexpected r9 changes')
        check(report['entries']['hoa_boot_events_r9.ko']==OBSERVER_R9_SHA,'observer r9 sha mismatch')
        check(report['entries']['hoa_v40r9_sm8650.cil']==digest(R9_CIL.read_bytes()),'r9 cil sha mismatch')
        report['changed_members_vs_v40r8']=changed
    elif r=='r10':
        prev=json.loads((R9_DIR/'build_report.json').read_text())['entries']
        changed=sorted(k for k in set(prev)|set(report['entries']) if prev.get(k)!=report['entries'].get(k))
        check(changed==['hoa_boot_events_r10.ko','hoa_boot_events_r9.ko','hoa_v40r10_sm8650.cil','hoa_v40r9_sm8650.cil','sbin/hoa_init'],
              'unexpected r10 changes')
        check(report['entries']['hoa_boot_events_r10.ko']==OBSERVER_R10_SHA,'observer r10 sha mismatch')
        check(report['entries']['hoa_v40r10_sm8650.cil']==digest(R10_CIL.read_bytes()),'r10 cil sha mismatch')
        report['changed_members_vs_v40r9']=changed
    elif r=='r11':
        prev=json.loads((R10_DIR/'build_report.json').read_text())['entries']
        changed=sorted(k for k in set(prev)|set(report['entries']) if prev.get(k)!=report['entries'].get(k))
        check(changed==['hoa_boot_events_r10.ko','hoa_boot_events_r11.ko','hoa_v40r10_sm8650.cil','hoa_v40r11_sm8650.cil','sbin/hoa_init'],
              'unexpected r11 changes')
        check(report['entries']['hoa_boot_events_r11.ko']==OBSERVER_R11_SHA,'observer r11 sha mismatch')
        check(report['entries']['hoa_v40r11_sm8650.cil']==digest(R11_CIL.read_bytes()),'r11 cil sha mismatch')
        report['changed_members_vs_v40r10']=changed
    elif r=='r12':
        prev=json.loads((R11_DIR/'build_report.json').read_text())['entries']
        changed=sorted(k for k in set(prev)|set(report['entries']) if prev.get(k)!=report['entries'].get(k))
        check(changed==['hoa_boot_events_r11.ko','hoa_boot_events_r12.ko','hoa_v40r11_sm8650.cil','hoa_v40r12_sm8650.cil','sbin/hoa_init'],
              'unexpected r12 changes')
        check(report['entries']['hoa_boot_events_r12.ko']==OBSERVER_R12_SHA,'observer r12 sha mismatch')
        check(report['entries']['hoa_v40r12_sm8650.cil']==digest(R12_CIL.read_bytes()),'r12 cil sha mismatch')
        report['changed_members_vs_v40r11']=changed
    elif r=='r13':
        prev=json.loads((R12_DIR/'build_report.json').read_text())['entries']
        changed=sorted(k for k in set(prev)|set(report['entries']) if prev.get(k)!=report['entries'].get(k))
        check(changed==['hoa_boot_events_r12.ko','hoa_boot_events_r13.ko','hoa_v40r12_sm8650.cil','hoa_v40r13_sm8650.cil','sbin/hoa_init'],
              'unexpected r13 changes')
        check(report['entries']['hoa_boot_events_r13.ko']==OBSERVER_R13_SHA,'observer r13 sha mismatch')
        check(report['entries']['hoa_v40r13_sm8650.cil']==digest(R13_CIL.read_bytes()),'r13 cil sha mismatch')
        report['changed_members_vs_v40r12']=changed
    elif r=='r14':
        prev=json.loads((R13_DIR/'build_report.json').read_text())['entries']
        changed=sorted(k for k in set(prev)|set(report['entries']) if prev.get(k)!=report['entries'].get(k))
        check(changed==['bin/prop_peek','hoa_boot_events_r13.ko','hoa_boot_events_r14.ko','hoa_v40r13_sm8650.cil','hoa_v40r14_sm8650.cil','sbin/hoa_init'],
              'unexpected r14 changes')
        check(report['entries']['hoa_boot_events_r14.ko']==OBSERVER_R14_SHA,'observer r14 sha mismatch')
        check(report['entries']['hoa_v40r14_sm8650.cil']==digest(R14_CIL.read_bytes()),'r14 cil sha mismatch')
        report['changed_members_vs_v40r13']=changed
    elif r=='r15':
        prev=json.loads((R14_DIR/'build_report.json').read_text())['entries']
        changed=sorted(k for k in set(prev)|set(report['entries']) if prev.get(k)!=report['entries'].get(k))
        check(changed==['hoa_boot_events_r14.ko','hoa_boot_events_r15.ko','hoa_v40r14_sm8650.cil','hoa_v40r15_sm8650.cil','sbin/hoa_init'],
              'unexpected r15 changes')
        check(report['entries']['hoa_boot_events_r15.ko']==OBSERVER_R15_SHA,'observer r15 sha mismatch')
        check(report['entries']['hoa_v40r15_sm8650.cil']==digest(R15_CIL.read_bytes()),'r15 cil sha mismatch')
        report['changed_members_vs_v40r14']=changed
    elif r=='r16':
        prev=json.loads((R15_DIR/'build_report.json').read_text())['entries']
        changed=sorted(k for k in set(prev)|set(report['entries']) if prev.get(k)!=report['entries'].get(k))
        check(changed==['hoa_boot_events_r15.ko','hoa_boot_events_r16.ko','hoa_v40r15_sm8650.cil','hoa_v40r16_sm8650.cil','sbin/hoa_init'],
              'unexpected r16 changes')
        check(report['entries']['hoa_boot_events_r16.ko']==OBSERVER_R16_SHA,'observer r16 sha mismatch')
        check(report['entries']['hoa_v40r16_sm8650.cil']==digest(R16_CIL.read_bytes()),'r16 cil sha mismatch')
        report['changed_members_vs_v40r15']=changed
    elif r=='r17':
        prev=json.loads((R16_DIR/'build_report.json').read_text())['entries']
        changed=sorted(k for k in set(prev)|set(report['entries']) if prev.get(k)!=report['entries'].get(k))
        check(changed==['hoa_boot_events_r16.ko','hoa_boot_events_r17.ko','hoa_v40r16_sm8650.cil','hoa_v40r17_sm8650.cil','sbin/hoa_init'],
              'unexpected r17 changes')
        check(report['entries']['hoa_boot_events_r17.ko']==OBSERVER_R17_SHA,'observer r17 sha mismatch')
        check(report['entries']['hoa_v40r17_sm8650.cil']==digest(R17_CIL.read_bytes()),'r17 cil sha mismatch')
        report['changed_members_vs_v40r16']=changed
    elif r=='r18':
        prev=json.loads((R17_DIR/'build_report.json').read_text())['entries']
        changed=sorted(k for k in set(prev)|set(report['entries']) if prev.get(k)!=report['entries'].get(k))
        check(changed==['hoa_boot_events_r17.ko','hoa_boot_events_r18.ko','hoa_v40r17_sm8650.cil','hoa_v40r18_sm8650.cil','sbin/hoa_init'],
              'unexpected r18 changes')
        check(report['entries']['hoa_boot_events_r18.ko']==OBSERVER_R18_SHA,'observer r18 sha mismatch')
        check(report['entries']['hoa_v40r18_sm8650.cil']==digest(R18_CIL.read_bytes()),'r18 cil sha mismatch')
        report['changed_members_vs_v40r17']=changed
    elif r=='r19':
        prev=json.loads((R18_DIR/'build_report.json').read_text())['entries']
        changed=sorted(k for k in set(prev)|set(report['entries']) if prev.get(k)!=report['entries'].get(k))
        check(changed==['sbin/hoa_init'],'unexpected r19 changes')
        check(report['entries']['hoa_boot_events_r18.ko']==OBSERVER_R18_SHA,'observer r18 sha mismatch')
        check(report['entries']['hoa_v40r18_sm8650.cil']==digest(R18_CIL.read_bytes()),'r18 cil sha mismatch')
        report['changed_members_vs_v40r18']=changed
    elif r=='r20':
        prev=json.loads((R19_DIR/'build_report.json').read_text())['entries']
        changed=sorted(k for k in set(prev)|set(report['entries']) if prev.get(k)!=report['entries'].get(k))
        check(changed==['hoa_boot_events_r18.ko','hoa_boot_events_r20.ko','hoa_v40r18_sm8650.cil','hoa_v40r20_sm8650.cil','sbin/hoa_init'],
              'unexpected r20 changes')
        check(report['entries']['hoa_boot_events_r20.ko']==OBSERVER_R20_SHA,'observer r20 sha mismatch')
        check(report['entries']['hoa_v40r20_sm8650.cil']==digest(R20_CIL.read_bytes()),'r20 cil sha mismatch')
        report['changed_members_vs_v40r19']=changed
    elif r=='r21':
        prev=json.loads((R20_DIR/'build_report.json').read_text())['entries']
        changed=sorted(k for k in set(prev)|set(report['entries']) if prev.get(k)!=report['entries'].get(k))
        check(changed==['hoa_boot_events_r20.ko','hoa_boot_events_r21.ko','hoa_v40r20_sm8650.cil','hoa_v40r21_sm8650.cil','sbin/hoa_init'],
              'unexpected r21 changes')
        check(report['entries']['hoa_boot_events_r21.ko']==OBSERVER_R21_SHA,'observer r21 sha mismatch')
        check(report['entries']['hoa_v40r21_sm8650.cil']==digest(R21_CIL.read_bytes()),'r21 cil sha mismatch')
        report['changed_members_vs_v40r20']=changed
    elif r=='r22':
        prev=json.loads((R21_DIR/'build_report.json').read_text())['entries']
        changed=sorted(k for k in set(prev)|set(report['entries']) if prev.get(k)!=report['entries'].get(k))
        check(changed==['sbin/hoa_init'],'unexpected r22 changes')
        check(report['entries']['hoa_boot_events_r21.ko']==OBSERVER_R21_SHA,'observer r21 sha mismatch')
        check(report['entries']['hoa_v40r21_sm8650.cil']==digest(R21_CIL.read_bytes()),'r21 cil sha mismatch')
        report['changed_members_vs_v40r21']=changed
    elif r=='r23':
        prev=json.loads((R22_DIR/'build_report.json').read_text())['entries']
        changed=sorted(k for k in set(prev)|set(report['entries']) if prev.get(k)!=report['entries'].get(k))
        check(changed==['bin/ram_xattr','hoa_xattr.pages','sbin/hoa_init'],'unexpected r23 changes')
        check(report['entries']['hoa_boot_events_r21.ko']==OBSERVER_R21_SHA,'observer r21 sha mismatch')
        check(report['entries']['hoa_v40r21_sm8650.cil']==digest(R21_CIL.read_bytes()),'r21 cil sha mismatch')
        check(b'hoa_ram_xattr finalized=ro_detached' in edits['bin/ram_xattr'],'missing ram_xattr finalize marker')
        report['changed_members_vs_v40r22']=changed
    elif r=='r24':
        prev=json.loads((R23_DIR/'build_report.json').read_text())['entries']
        changed=sorted(k for k in set(prev)|set(report['entries']) if prev.get(k)!=report['entries'].get(k))
        check(changed==['bin/ram_xattr','sbin/hoa_init'],'unexpected r24 changes')
        check(report['entries']['hoa_boot_events_r21.ko']==OBSERVER_R21_SHA,'observer r21 sha mismatch')
        check(report['entries']['hoa_v40r21_sm8650.cil']==digest(R21_CIL.read_bytes()),'r21 cil sha mismatch')
        check(b'/sys/block/loop%d/dev' in edits['bin/ram_xattr'],'missing dynamic loop major:minor reader')
        report['changed_members_vs_v40r23']=changed
    elif r=='r25':
        prev=json.loads((R24_DIR/'build_report.json').read_text())['entries']
        changed=sorted(k for k in set(prev)|set(report['entries']) if prev.get(k)!=report['entries'].get(k))
        check(changed==['bin/ram_xattr','sbin/hoa_init'],'unexpected r25 changes')
        check(report['entries']['hoa_boot_events_r21.ko']==OBSERVER_R21_SHA,'observer r21 sha mismatch')
        check(report['entries']['hoa_v40r21_sm8650.cil']==digest(R21_CIL.read_bytes()),'r21 cil sha mismatch')
        check(b'--patch-egl' in edits['bin/ram_xattr'] and b'/chip_prod/lib64/hybris' in edits['bin/ram_xattr'],
              'missing AT_SECURE libEGL patcher')
        report['changed_members_vs_v40r24']=changed
    elif r=='r26':
        prev=json.loads((R25_DIR/'build_report.json').read_text())['entries']
        changed=sorted(k for k in set(prev)|set(report['entries']) if prev.get(k)!=report['entries'].get(k))
        check(changed==['bin/ram_xattr','sbin/hoa_init'],'unexpected r26 changes')
        check(report['entries']['hoa_boot_events_r21.ko']==OBSERVER_R21_SHA,'observer r21 sha mismatch')
        check(report['entries']['hoa_v40r21_sm8650.cil']==digest(R21_CIL.read_bytes()),'r21 cil sha mismatch')
        check(b'--patch-egl' in edits['bin/ram_xattr'] and b'/chip_prod/lib64/hybris' in edits['bin/ram_xattr'],
              'missing AT_SECURE libEGL patcher')
        report['changed_members_vs_v40r25']=changed
    previous=None
    for k,cmd in ARGS.items():
        path=private/names[k]
        check(not path.is_symlink() and path.is_file() and path.stat().st_mode&0o777==0o600,'not private')
        b=path.read_bytes()
        check(b[:44]==image[:44] and b[44:1580]==cmd.encode().ljust(1536,b'\0') and
              b[1580:start]==image[1580:start] and b[end+8:]==image[end+8:],'outside approved layout')
        check(archive(b)[2]==payload,'unexpected initramfs')
        check(previous is None or previous[1580:]==b[1580:],'kernel mismatch')
        previous=b
        for command in (['inspect-bootimg'],['safe-boot','--dry-run']):
            proc=subprocess.run([sys.executable,'-B',str(ROOT/'tools/sm8650_port/debug/remote_ctrl.py'),
                              *command,str(path)],capture_output=True,check=True)
            parsed=json.loads(proc.stdout)
            if len(command)>1:
                check(parsed['dry_run'],'expected dry run')
                parsed=parsed['boot_image']
            check(parsed['kernel_only'] and parsed['panic_s']==5 and parsed['sha256']==digest(b) and
                  parsed['cmdline']==cmd and not parsed['has_stale_avb_footer'] and
                  'enforcing=' not in cmd and 'selinux=' not in cmd,'header')
        report['images'][k]={'name':path.name,'sha256':digest(b),'command':cmd,'inspection_exit':0,'dry_run_exit':0}
    report['kernel_sha256']=digest(previous[4096:4096+39881216])
    report['zstd_size']=struct.unpack_from('<Q',previous,end)[0]
    return report


if __name__=='__main__':
    if sys.argv[1:]==['--new-seed']:
        make_seed()
    else:
        allowed=('--build','--verify','--build-r1','--verify-r1','--build-r2','--verify-r2',
                 '--build-r3','--verify-r3','--build-r4','--verify-r4','--build-r5','--verify-r5',
                 '--build-r6','--verify-r6','--build-r7','--verify-r7','--build-r8','--verify-r8',
                 '--build-r9','--verify-r9','--build-r10','--verify-r10','--build-r11','--verify-r11',
                 '--build-r12','--verify-r12','--build-r13','--verify-r13','--build-r14','--verify-r14',
                 '--build-r15','--verify-r15','--build-r16','--verify-r16',
                 '--build-r17','--verify-r17','--build-r18','--verify-r18',
                 '--build-r19','--verify-r19','--build-r20','--verify-r20',
                 '--build-r21','--verify-r21','--build-r22','--verify-r22','--build-r23','--verify-r23',
                 '--build-r24','--verify-r24','--build-r25','--verify-r25','--build-r26','--verify-r26')
        check(len(sys.argv)==2 and sys.argv[1] in allowed,
              'specify --build[-r1..-r26], --new-seed or --verify[-r1..-r26]')
        arg=sys.argv[1]
        rev=('r26' if arg.endswith('-r26') else
             'r25' if arg.endswith('-r25') else
             'r24' if arg.endswith('-r24') else
             'r23' if arg.endswith('-r23') else
             'r22' if arg.endswith('-r22') else
             'r21' if arg.endswith('-r21') else
             'r20' if arg.endswith('-r20') else
             'r19' if arg.endswith('-r19') else
             'r18' if arg.endswith('-r18') else
             'r17' if arg.endswith('-r17') else
             'r16' if arg.endswith('-r16') else
             'r15' if arg.endswith('-r15') else
             'r14' if arg.endswith('-r14') else
             'r13' if arg.endswith('-r13') else
             'r12' if arg.endswith('-r12') else
             'r11' if arg.endswith('-r11') else
             'r10' if arg.endswith('-r10') else
             'r9' if arg.endswith('-r9') else
             'r8' if arg.endswith('-r8') else
             'r7' if arg.endswith('-r7') else
             'r6' if arg.endswith('-r6') else
             'r5' if arg.endswith('-r5') else
             'r4' if arg.endswith('-r4') else
             'r3' if arg.endswith('-r3') else
             'r2' if arg.endswith('-r2') else
             'r1' if arg.endswith('-r1') else 'v40')
        writing=arg.startswith('--build')
        record=layout(rev)[0]/'build_report.json'
        if writing:
            build(rev)
        report=verify(rev)
        if writing:
            save(record,(json.dumps(report,indent=2)+'\n').encode())
        else:
            check(json.loads(record.read_text())==report,'report mismatch')
        print(json.dumps(report,indent=2))
