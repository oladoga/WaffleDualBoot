"""Collect the first occurrence of fixed boot markers over an existing USB session.

The caller owns device identification, authorization, a raw ACM fd and rollback.
No device discovery, reboot, mount, network or policy operation is performed here.
Only an allowlisted event ID and kernel sequence/time leave the guest. A missing
end frame means incomplete evidence, even if the last captured event is positive.
"""
import json
import os
import re
import select
import time

# Keep the command within the debug daemon's one-line limit. No event text,
# process argument or filename is echoed. Numeric field 3 is uptime in us.
EVENTS = (
    ('hmos_selected', 'hoa_select_v40 os=hmos reason=hmos-ram'),
    ('watchdog', 'v40 selected=hmos-ram watchdog=armed'),
    ('metadata', 'hoa_ram_data metadata=verified'),
    ('data_ready', 'v40 data=memfd f2fs fresh'),
    ('rescue', 'RESCUE_HOLD reason='),
    ('handoff_attempt', 'stage=6 switch_root'),
    ('init_policy_enter', 'pid=1].*LoadSelinuxPolicy'),
    ('enforcing', 'type=1404 .*enforcing=1 old_enforcing=0'),
    ('init_policy_ok', 'pid=1].*load_policy success'),
    ('init_policy_error', 'pid=1].*load_policy failed'),
    ('avc', 'avc: *denied'),
    ('avc_init', 'avc: *denied.*scontext=u:r:init:'),
    ('init_died', 'Attempted to kill init'),
    ('panic', 'Kernel panic - not syncing'),
    ('oops', 'Internal error: Oops'),
    ('restarting', 'Restarting system'),
    ('data_error', 'hoa_ram_data line=[0-9]+ errno='),
    ('avc_kernel', 'avc: *denied.*scontext=u:r:kernel:'),
)
AWK = ('function e(i){if(!seen[i]++){print "EV",$2,$3,i;fflush()}}'
       '/^[0-9]+,[0-9]+,[0-9]+,/{' +
       ''.join(f'if(/{pattern}/)e({i});' for i, (_,pattern) in enumerate(EVENTS)) + '}')
REQUEST = f"EXEC timeout 10 cat /dev/kmsg | awk -F'[,;]' '{AWK}'\n".encode()
EVENT = re.compile(rb'EV ([0-9]{1,16}) ([0-9]{1,16}) ([0-9]{1,2})')
END = re.compile(rb'===HOA_END cmd=EXEC rc=(-?[0-9]{1,4})===')


def collect(fd, dest):
    """Use after a successful PING, before multi-command snapshots, on a raw fd."""
    if len(REQUEST) >= 1023 or REQUEST.count(b'\n') != 1:
        raise ValueError('invalid frame length')
    output = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(output,'w') as out:
        def record(entry):
            out.write(json.dumps(entry, separators=(',',':')) + '\n')
            out.flush()
            os.fsync(out.fileno())

        seen = set()
        started = False
        tail = b''
        deadline = time.monotonic() + 12
        status = 'timeout'
        if os.write(fd, REQUEST) != len(REQUEST):
            raise OSError('short serial write')
        while time.monotonic() < deadline:
            try:
                if not select.select([fd], [], [], 0.2)[0]:
                    continue
                data = os.read(fd,4096)
            except BlockingIOError:
                continue
            except OSError:
                status = 'read_error'
                break
            if not data:
                status = 'disconnect'
                break
            *lines, tail = (tail+data).split(b'\n')
            if len(tail)>256:
                status = 'oversize'
                break
            for line in lines:
                line = line.rstrip(b'\r')
                if not started:
                    started = line==b'===HOA_BEGIN cmd=EXEC==='
                    continue
                end = END.fullmatch(line)
                if end:
                    status = 'framed' if int(end[1])==0 else 'command_error'
                    record({'status':status})
                    return status
                match = EVENT.fullmatch(line)
                if match:
                    seq,us,i = map(int,match.groups())
                    if i<len(EVENTS) and i not in seen:
                        seen.add(i)
                        record({'event':EVENTS[i][0],'sequence':seq,'uptime_us':us})
        record({'status':status})
        return status
