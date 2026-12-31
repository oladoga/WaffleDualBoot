"""Collect fixed kernel-emitted HOA2 bitmask frames from isolated USB ACM1.

Output-only kernel channel: never sends commands or writes to the descriptor.
Only integer frame sequence, monotonic uptime (us), PID 1 stage enum, and
allowlisted marker bits from observer/markers.h are recorded.
"""
import json
import os
import re
import select
import time

STAGES = {
    0: 'none',
    1: 'hoa_init',
    2: 'init',
    3: 'other',
}

# Exact 1:1 mapping of bits 0..47 in observer/markers.h.
MARKERS = (
    'metadata_verified',        # 0
    'data_memfd_fresh',         # 1
    'observer_ready',           # 2
    'switch_root_exec',         # 3
    'init_policy_enter',        # 4
    'enforcing_0_to_1',         # 5
    'selinux_policy_cap',       # 6
    'audit_selinux_res1',       # 7
    'init_load_policy_ok',      # 8
    'init_load_policy_failed',  # 9
    'selinux_load_failed',      # 10
    'selinuxfs_init_failed',    # 11
    'avc_denied',               # 12
    'avc_scontext_init',        # 13
    'avc_scontext_kernel',      # 14
    'avc_tcontext_unlabeled',   # 15
    'avc_comm_debugd_tools',    # 16
    'avc_ttygs_or_kmsg',        # 17
    'avc_tclass_fs_or_dir',     # 18
    'avc_comm_init_or_pid1',    # 19
    'avc_tclass_process',       # 20
    'avc_dev_loop_or_tmpfs',    # 21
    'avc_tclass_capability',    # 22
    'avc_tclass_file',          # 23
    'avc_permissive_0',         # 24
    'avc_permissive_1',         # 25
    'attempted_kill_init',      # 26
    'kernel_panic',             # 27
    'oops_or_bug',              # 28
    'cfi_failure',              # 29
    'restarting_system',        # 30
    'oom_kill',                 # 31
    'rescue_hold',              # 32
    'enforcing_1_to_0',         # 33
    'init_fatal_or_error',      # 34
    'init_reboot_or_panic',     # 35
    'init_start_service',       # 36
    'init_early_or_pre_stage',  # 37
    'init_exec_failed',         # 38
    'selinux_not_in_policy',    # 39
    'selinux_inode_init_fail',  # 40
    'f2fs_corrupt_or_io_err',   # 41
    'audit_lost_or_backlog',    # 42
    'window_begin',             # 43
    'watchdog_armed',           # 44
    'hmos_selected',            # 45
    'postboot_done',            # 46
    'selinux_policydb_invalid', # 47
)

# Exact 1:1 mapping of bits 0..47 in observer/markers_r4.h.
MARKERS_R4 = (
    'metadata_verified',            # 0
    'data_memfd_fresh',             # 1
    'dev_tmpfs_ready',              # 2
    'observer_ready',               # 3
    'window_begin',                 # 4
    'switch_root_exec',             # 5
    'init_policy_enter',            # 6
    'enforcing_0_to_1',             # 7
    'selinux_policy_cap',           # 8
    'init_load_policy_ok',          # 9
    'init_load_policy_failed',      # 10
    'init_parse_cfg_finish',        # 11
    'trigger_early_or_pre_init',    # 12
    'trigger_fs_or_boot',           # 13
    'init_boot_finish',             # 14
    'service_start_any',            # 15
    'service_start_samgr',          # 16
    'service_start_uevent_param',   # 17
    'service_start_storage',        # 18
    'service_start_core_ui',        # 19
    'startup_failed',               # 20
    'service_reap_any',             # 21
    'critical_service_crashed',     # 22
    'critical_samgr_reap',          # 23
    'exec_reboot',                  # 24
    'restarting_system',            # 25
    'attempted_kill_init',          # 26
    'kernel_panic',                 # 27
    'oops_or_bug',                  # 28
    'cfi_failure',                  # 29
    'rescue_hold',                  # 30
    'avc_denied',                   # 31
    'avc_permissive_0',             # 32
    'avc_scontext_kernel',          # 33
    'avc_scontext_init',            # 34
    'avc_scontext_samgr',           # 35
    'avc_scontext_core_svc',        # 36
    'avc_tcontext_unlabeled',       # 37
    'avc_tcontext_tmpfs',           # 38
    'avc_tcontext_device',          # 39
    'avc_binder',                   # 40
    'avc_tclass_chr_file',          # 41
    'avc_tclass_fs_or_dir',         # 42
    'avc_tclass_file',              # 43
    'avc_comm_hoa_helpers',         # 44
    'avc_vendor_or_prod',           # 45
    'audit_lost_or_backlog',        # 46
    'postboot_done',                # 47
)

# Exact 1:1 mapping of bits 0..59 in observer/markers_r5.h.
MARKERS_R5 = MARKERS_R4 + (
    'binder_genfs_ready',           # 48
    'secilc_compile_enter',         # 49
    'precompiled_policy_loaded',    # 50
    'secilc_or_policy_err',         # 51
    'kauditd_suppressed',           # 52
    'boot_completed_send',          # 53
    'service_start_foundation',     # 54
    'service_start_appspawn',       # 55
    'service_start_render_service', # 56
    'service_reap_samgr_info',      # 57
    'service_reap_core_ui',         # 58
    'service_start_hilogd',         # 59
)

PROTOCOLS = {
    'HOA2': (re.compile(rb'HOA2 ([0-9]{1,6}) ([0-9]{1,16}) ([0-3]) ([0-9a-f]{12}) END'), MARKERS, 12),
    'HOA4': (re.compile(rb'HOA4 ([0-9]{1,6}) ([0-9]{1,16}) ([0-3]) ([0-9a-f]{12}) END'), MARKERS_R4, 12),
    'HOA5': (re.compile(rb'HOA5 ([0-9]{1,6}) ([0-9]{1,16}) ([0-3]) ([0-9a-f]{16}) END'), MARKERS_R5, 16),
}
FRAME = PROTOCOLS['HOA2'][0]
AVC7_FRAME = re.compile(
    rb'AVC7 ([0-9]{1,16}) ([A-Za-z0-9_.-]{1,40}) ([A-Za-z0-9_.-]{1,40}) '
    rb'([A-Za-z0-9_.-]{1,32}) ([A-Za-z0-9_,.-]{1,40}) ([A-Za-z0-9_.-]{1,32}) '
    rb'([A-Za-z0-9_.-]{1,24}) END'
)
SVC7_FRAME = re.compile(
    rb'SVC7 ([0-9]{1,16}) ([a-z0-9_]{1,16}) ([A-Za-z0-9_.-]{1,56}) END'
)


def parse_avc7(line):
    m = AVC7_FRAME.fullmatch(line.strip())
    if not m:
        return None
    return {
        'type': 'avc7',
        'uptime_us': int(m[1]),
        'scontext': m[2].decode(),
        'tcontext': m[3].decode(),
        'tclass': m[4].decode(),
        'perm': m[5].decode(),
        'comm': m[6].decode(),
        'ioctlcmd': m[7].decode(),
    }


def parse_svc7(line):
    m = SVC7_FRAME.fullmatch(line.strip())
    if not m:
        return None
    return {
        'type': 'svc7',
        'uptime_us': int(m[1]),
        'kind': m[2].decode(),
        'token': m[3].decode(),
    }


def decode_bits(mask, protocol='HOA2'):
    table = PROTOCOLS[protocol][1]
    return [name for i, name in enumerate(table) if mask & (1 << i)]


def parse_frame(line, protocol='HOA2'):
    pattern, _, width = PROTOCOLS[protocol]
    m = pattern.fullmatch(line.strip())
    if not m:
        return None
    seq = int(m[1])
    uptime_us = int(m[2])
    stage_id = int(m[3])
    mask = int(m[4], 16)
    return {
        'seq': seq,
        'uptime_us': uptime_us,
        'stage': STAGES[stage_id],
        'stage_id': stage_id,
        'mask_hex': f'{mask:0{width}x}',
        'mask': mask,
    }


def probe_observer(fd, wait_s=0.35, protocol='HOA2'):
    """Passively listen on an open raw fd; return buffered bytes if frame seen."""
    buf = b''
    deadline = time.monotonic() + wait_s
    while time.monotonic() < deadline:
        rem = max(0.01, deadline - time.monotonic())
        if not select.select([fd], [], [], min(0.05, rem))[0]:
            continue
        try:
            chunk = os.read(fd, 4096)
        except BlockingIOError:
            continue
        except OSError:
            return False, buf
        if not chunk:
            return False, buf
        buf += chunk
        if len(buf) > 16384:
            buf = buf[-4096:]
        for line in buf.split(b'\n'):
            if parse_frame(line.rstrip(b'\r'), protocol=protocol):
                return True, buf
    return False, buf


def collect(fd, dest, initial=b'', duration_s=36.0, stop_event=None, protocol='HOA2', capture_events=False):
    """Read observer frames until stop/disconnect/timeout; persist transitions immediately."""
    width = PROTOCOLS[protocol][2]
    output = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    summary = {
        'protocol': protocol,
        'status': 'timeout',
        'frames': 0,
        'recorded': 0,
        'first_seq': None,
        'last_seq': None,
        'first_uptime_us': None,
        'last_uptime_us': None,
        'stages': [],
        'final_mask': '0' * width,
        'markers_first_us': {},
    }
    if capture_events:
        summary['avc_events'] = []
        summary['svc_events'] = []
    with os.fdopen(output, 'w') as out:
        def write_row(row):
            out.write(json.dumps(row, separators=(',', ':')) + '\n')
            out.flush()
            os.fsync(out.fileno())

        seen_mask = 0
        last_stage = None
        last_heartbeat_s = 0.0
        tail = b''
        deadline = time.monotonic() + duration_s

        def process(chunk):
            nonlocal tail, seen_mask, last_stage, last_heartbeat_s
            *lines, tail = (tail + chunk).split(b'\n')
            if len(tail) > 256:
                tail = tail[-256:]
            for raw in lines:
                stripped = raw.rstrip(b'\r')
                if capture_events:
                    ev = parse_avc7(stripped)
                    if ev:
                        summary['avc_events'].append(ev)
                        write_row(ev)
                        continue
                    sv = parse_svc7(stripped)
                    if sv:
                        summary['svc_events'].append(sv)
                        write_row(sv)
                        continue
                parsed = parse_frame(stripped, protocol=protocol)
                if not parsed:
                    continue
                summary['frames'] += 1
                seq = parsed['seq']
                us = parsed['uptime_us']
                stage = parsed['stage']
                mask = parsed['mask']
                if summary['first_seq'] is None:
                    summary['first_seq'] = seq
                    summary['first_uptime_us'] = us
                summary['last_seq'] = seq
                summary['last_uptime_us'] = us
                summary['final_mask'] = f'{(seen_mask | mask):0{width}x}'
                added_bits = mask & ~seen_mask
                added_names = decode_bits(added_bits, protocol=protocol)
                for name in added_names:
                    summary['markers_first_us'][name] = us
                stage_changed = stage != last_stage
                if stage_changed:
                    summary['stages'].append({'stage': stage, 'uptime_us': us, 'seq': seq})
                seen_mask |= mask
                last_stage = stage
                now_s = time.monotonic()
                if summary['frames'] == 1 or added_bits or stage_changed or (now_s - last_heartbeat_s) >= 1.0:
                    row = {
                        'seq': seq,
                        'uptime_us': us,
                        'stage': stage,
                        'mask': parsed['mask_hex'],
                    }
                    if added_names:
                        row['added'] = added_names
                    write_row(row)
                    summary['recorded'] += 1
                    last_heartbeat_s = now_s

        if initial:
            process(initial)

        status = 'timeout'
        while time.monotonic() < deadline:
            if stop_event is not None and stop_event.is_set():
                status = 'stopped'
                break
            try:
                if not select.select([fd], [], [], 0.15)[0]:
                    continue
                data = os.read(fd, 4096)
            except BlockingIOError:
                continue
            except OSError:
                status = 'read_error'
                break
            if not data:
                status = 'disconnect'
                break
            process(data)
        summary['status'] = status
        summary['markers'] = decode_bits(seen_mask, protocol=protocol)
        write_row({'status': status, 'frames': summary['frames'],
                   'final_mask': summary['final_mask'],
                   'last_uptime_us': summary['last_uptime_us']})
        return summary
