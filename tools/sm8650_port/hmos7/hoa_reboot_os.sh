#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# hoa_reboot_os.sh — HarmonyOS 7 (`SELinux Enforcing=1`) hands-free dual-OS
# one-shot reboot helper for HarmonyBoot v43 (`HBO1` protocol).
#
# Byte-for-byte compatible with `tools/sm8650_port/harmonyboot/hb_oneshot.h`
# and `hb_switch.c`:
#   - Writes/reads/clears/consumes `<hmos_data>/vendor/harmonyboot/next_boot`
#     (`/data/vendor/harmonyboot/next_boot` when running inside HarmonyOS 7).
#   - Uses ONLY stock Huawei-CodeSigned `/system/bin/*` POSIX utilities +
#     32-bit-safe pure-POSIX-sh IEEE 802.3 CRC32 (compatible with 32-bit signed
#     `mksh` as well as 64-bit `dash`/`ash`/`bash`/`zsh`), so it requires ZERO
#     unsigned ELF `PROT_EXEC` mappings under `CONFIG_SECURITY_CODE_SIGN=y` +
#     `CONFIG_SECURITY_XPM=y`.
#   - NEVER touches `misc`, `boot_b`, GPT, or Android `userdata`.
#   - When `--reboot` is requested inside HarmonyOS 7, triggers `init` via
#     `ohos.startup.powerctrl=reboot` (`ExecReboot("reboot")` ->
#     `librebootmodule.z.so` -> `DoJobNow("reboot")`), which executes
#     `init.hmos6_waffle.cfg`'s `"reboot"` job
#     (`write /sys/class/remoteproc/remoteproc3/state stop` + `sleep 1`) to
#     shut down Qualcomm SM8650 MPSS gracefully with ZERO `900E` crashdump.

set -u

HB_ONESHOT_MAGIC="HBO1"
HB_ONESHOT_REL_DIR="vendor/harmonyboot"
HB_ONESHOT_REL_FILE="vendor/harmonyboot/next_boot"
HB_ONESHOT_MAX_BYTES=256
HB_ONESHOT_ORIGIN_MAX=24

usage() {
    cat >&2 <<'EOF'
Usage:
  hoa_reboot_os.sh --status [--root <dir>] [--json]
  hoa_reboot_os.sh --set <harmony|android|menu> [--origin <tag>] [--root <dir>] [--reboot] [--json]
  hoa_reboot_os.sh --clear [--root <dir>] [--json]
  hoa_reboot_os.sh --consume [--root <dir>]

Shorthand:
  hoa_reboot_os.sh <harmony|android|menu> [--origin <tag>] [--root <dir>] [--reboot] [--json]
  hoa_reboot_os.sh <status|clear|consume> [--root <dir>] [--json]
EOF
}

detect_os() {
    if [ -n "${HOA_DETECT_OS_OVERRIDE:-}" ]; then
        printf '%s\n' "$HOA_DETECT_OS_OVERRIDE"
        return 0
    fi
    if [ -e /system/bin/samgr ] || [ -e /system/bin/sa_main ] || [ -e /system/lib/ld-musl-aarch64.so.1 ] || [ -e /data/hmos7_ro ]; then
        printf 'harmony\n'
    elif [ -e /system/build.prop ] || [ -e /vendor/build.prop ]; then
        printf 'android\n'
    elif [ -e /sbin/hb_v42_run ]; then
        printf 'initramfs\n'
    else
        printf 'unknown\n'
    fi
}

hb_target_valid() {
    case "${1:-}" in
        harmony|android|menu) return 0 ;;
        *) return 1 ;;
    esac
}

hb_origin_valid() {
    orig="${1:-}"
    [ -n "$orig" ] || return 1
    orig_len="${#orig}"
    [ "$orig_len" -ge 1 ] && [ "$orig_len" -le "$HB_ONESHOT_ORIGIN_MAX" ] || return 1
    case "$orig" in
        *[!a-z0-9_-]*) return 1 ;;
    esac
    return 0
}

# Pure POSIX-sh IEEE 802.3 CRC32 over stdin bytes.
# Strictly uses constants <= 2147483647 so both 32-bit signed `mksh` arithmetic
# and 64-bit signed `dash`/`bash`/`zsh` arithmetic produce identical results.
hb_crc32_stdin() {
    poly=$(( (237 << 24) | 12092192 )) # 0xEDB88320 in 32-bit/64-bit two's complement
    crc=-1                             # 0xFFFFFFFF in low 32 bits
    for dec_byte in $(od -An -tu1); do
        crc=$(( crc ^ dec_byte ))
        bit_i=0
        while [ "$bit_i" -lt 8 ]; do
            lsb=$(( crc & 1 ))
            shr=$(( (crc >> 1) & 2147483647 ))
            if [ "$lsb" -ne 0 ]; then
                crc=$(( shr ^ poly ))
            else
                crc="$shr"
            fi
            bit_i=$(( bit_i + 1 ))
        done
    done
    inv=$(( ~crc ))
    hi=$(( (inv >> 16) & 65535 ))
    lo=$(( inv & 65535 ))
    printf '%04x%04x\n' "$hi" "$lo"
}

hb_crc32_body() {
    # Fast-path via stock Huawei-signed `/system/bin/crc32` (toybox) if verified
    # against standard IEEE 802.3 check value CRC32("123456789") == cbf43926.
    if [ "${HOA_FORCE_PURE_SH_CRC32:-0}" != "1" ]; then
        for cbin in /system/bin/crc32 crc32; do
            if command -v "$cbin" >/dev/null 2>&1; then
                probe="$(printf '123456789' | "$cbin" 2>/dev/null | sed 's/[^0-9a-fA-F]//g')"
                if [ "$probe" = "cbf43926" ]; then
                    printf '%s' "$1" | "$cbin" | sed 's/[^0-9a-fA-F]//g'
                    return 0
                fi
            fi
        done
    fi
    printf '%s' "$1" | hb_crc32_stdin
}

fsync_path() {
    p="${1:-}"
    [ -n "$p" ] && [ -e "$p" ] || return 0
    if [ -x /system/bin/fsync ]; then
        /system/bin/fsync "$p" 2>/dev/null || true
    elif command -v fsync >/dev/null 2>&1; then
        fsync "$p" 2>/dev/null || true
    else
        sync 2>/dev/null || true
    fi
}

mkdir_nosym() {
    d="$1"
    m="$2"
    if [ -L "$d" ]; then
        return 1
    fi
    if [ -e "$d" ]; then
        [ -d "$d" ] || return 1
        return 0
    fi
    mkdir -m "$m" "$d" 2>/dev/null || [ -d "$d" ] || return 1
    [ ! -L "$d" ] && [ -d "$d" ]
}

# Read & strictly validate `<root>/vendor/harmonyboot/next_boot`.
# Sets REC_TARGET, REC_ORIGIN, REC_CRC32 on success.
# Returns:
#   0 -> valid token read
#   1 -> file absent (idle)
#   2 -> corrupt / oversized / symlink / non-regular file
read_oneshot_file() {
    rdir="$1"
    REC_TARGET="none"
    REC_ORIGIN=""
    REC_CRC32="00000000"

    vdir="${rdir}/vendor"
    hbdir="${rdir}/${HB_ONESHOT_REL_DIR}"
    fpath="${rdir}/${HB_ONESHOT_REL_FILE}"

    if [ -L "$vdir" ] || [ -L "$hbdir" ]; then
        return 2
    fi
    if [ -L "$fpath" ]; then
        return 2
    fi
    if [ ! -e "$fpath" ]; then
        return 1
    fi
    if [ ! -f "$fpath" ]; then
        return 2
    fi

    sz="$(wc -c < "$fpath" 2>/dev/null | sed 's/[^0-9]//g')"
    if [ -z "$sz" ] || [ "$sz" -le 0 ] || [ "$sz" -gt "$HB_ONESHOT_MAX_BYTES" ]; then
        return 2
    fi

    # Inspect raw bytes via POSIX `od -An -tu1` so embedded NULs and extra/missing
    # trailing LFs cannot be hidden by shell command substitution.
    dec_bytes="$(od -An -tu1 < "$fpath" 2>/dev/null)" || return 2
    cnt=0
    nl_cnt=0
    prev_b=-1
    last_b=-1
    for b in $dec_bytes; do
        if [ "$b" -eq 0 ]; then
            return 2
        fi
        if [ "$b" -eq 10 ]; then
            nl_cnt=$(( nl_cnt + 1 ))
        fi
        prev_b="$last_b"
        last_b="$b"
        cnt=$(( cnt + 1 ))
    done

    if [ "$cnt" -ne "$sz" ] || [ "$nl_cnt" -ne 4 ] || [ "$last_b" -ne 10 ] || [ "$prev_b" -eq 10 ]; then
        return 2
    fi

    # Safe to read via `cat` now: we proved zero NUL bytes, exact 4 LFs, and
    # strictly 1 trailing LF (prev_b != 10 && last_b == 10).
    content="$(cat "$fpath" 2>/dev/null)" || return 2
    old_ifs="$IFS"
    IFS='
'
    set -- $content
    IFS="$old_ifs"

    if [ "$#" -ne 4 ]; then
        return 2
    fi
    l1="$1"
    l2="$2"
    l3="$3"
    l4="$4"

    [ "$l1" = "magic=${HB_ONESHOT_MAGIC}" ] || return 2
    case "$l2" in
        target=*) tgt="${l2#target=}" ;;
        *) return 2 ;;
    esac
    hb_target_valid "$tgt" || return 2

    case "$l3" in
        origin=*) orig="${l3#origin=}" ;;
        *) return 2 ;;
    esac
    hb_origin_valid "$orig" || return 2

    case "$l4" in
        crc32=*) hex="${l4#crc32=}" ;;
        *) return 2 ;;
    esac
    if [ "${#hex}" -ne 8 ]; then
        return 2
    fi
    case "$hex" in
        *[!0-9a-f]*) return 2 ;;
    esac

    nl='
'
    body="${l1}${nl}${l2}${nl}${l3}${nl}"
    expected_sz=$(( ${#body} + 15 ))
    [ "$expected_sz" -eq "$sz" ] || return 2

    calc_crc="$(hb_crc32_body "$body")"
    [ "$hex" = "$calc_crc" ] || return 2

    REC_TARGET="$tgt"
    REC_ORIGIN="$orig"
    REC_CRC32="$hex"
    return 0
}

write_oneshot_file() {
    rdir="$1"
    tgt="$2"
    orig="$3"

    hb_target_valid "$tgt" || return 2
    hb_origin_valid "$orig" || return 2

    nl='
'
    body="magic=${HB_ONESHOT_MAGIC}${nl}target=${tgt}${nl}origin=${orig}${nl}"
    crc="$(hb_crc32_body "$body")"
    payload="${body}crc32=${crc}${nl}"
    if [ "${#payload}" -le 0 ] || [ "${#payload}" -gt "$HB_ONESHOT_MAX_BYTES" ]; then
        return 2
    fi

    vdir="${rdir}/vendor"
    hbdir="${rdir}/${HB_ONESHOT_REL_DIR}"
    fpath="${rdir}/${HB_ONESHOT_REL_FILE}"
    tpath="${hbdir}/.next_boot.tmp.$$"

    mkdir_nosym "$vdir" 0771 || return 4
    mkdir_nosym "$hbdir" 0770 || return 5

    if [ -L "$tpath" ] || [ -d "$tpath" ]; then
        return 6
    fi
    rm -f "$tpath" 2>/dev/null || true

    old_umask="$(umask)"
    umask 007
    if ! printf '%s' "$payload" > "$tpath" 2>/dev/null; then
        umask "$old_umask"
        rm -f "$tpath" 2>/dev/null || true
        return 7
    fi
    umask "$old_umask"
    chmod 0660 "$tpath" 2>/dev/null || true
    fsync_path "$tpath"

    if [ -d "$fpath" ] && [ ! -L "$fpath" ]; then
        rm -f "$tpath" 2>/dev/null || true
        return 10
    fi
    if ! mv -f "$tpath" "$fpath" 2>/dev/null; then
        rm -f "$tpath" 2>/dev/null || true
        return 11
    fi
    fsync_path "$hbdir"
    return 0
}

clear_oneshot_file() {
    rdir="$1"
    hbdir="${rdir}/${HB_ONESHOT_REL_DIR}"
    fpath="${rdir}/${HB_ONESHOT_REL_FILE}"
    if [ -L "$rdir/vendor" ] || [ -L "$hbdir" ]; then
        return 1
    fi
    if [ ! -e "$fpath" ] && [ ! -L "$fpath" ]; then
        return 0
    fi
    if [ -d "$fpath" ] && [ ! -L "$fpath" ]; then
        return 1
    fi
    rm -f "$fpath" 2>/dev/null || return 1
    fsync_path "$hbdir"
    return 0
}

consume_oneshot_file() {
    rdir="$1"
    hbdir="${rdir}/${HB_ONESHOT_REL_DIR}"
    fpath="${rdir}/${HB_ONESHOT_REL_FILE}"
    read_oneshot_file "$rdir"
    rrc=$?
    got_tgt="$REC_TARGET"
    # Strictly single-use consume: unconditionally unlink non-directory token
    # (even if corrupt, oversized, or symlink) so a bad file can NEVER bootloop.
    if [ ! -L "$rdir/vendor" ] && [ ! -L "$hbdir" ]; then
        if [ -L "$fpath" ] || [ -f "$fpath" ]; then
            if rm -f "$fpath" 2>/dev/null; then
                fsync_path "$hbdir"
            fi
        fi
    fi
    if [ "$rrc" -eq 0 ]; then
        printf '%s\n' "$got_tgt"
    else
        printf 'none\n'
    fi
    return 0
}

acquire_root() {
    explicit="$1"
    cur="$2"
    if [ -n "$explicit" ]; then
        [ -d "$explicit" ] && [ ! -L "$explicit" ] || return 1
        RESOLVED_ROOT="$explicit"
        return 0
    fi
    if [ "$cur" = "harmony" ] && [ -d /data/vendor ] && [ ! -L /data/vendor ]; then
        RESOLVED_ROOT="/data"
        return 0
    fi
    RESOLVED_ROOT=""
    return 1
}

trigger_clean_reboot() {
    cur="$1"
    explicit_root="$2"

    # Allow unit tests to intercept reboot deterministically without touching host OS.
    if [ -n "${HOA_REBOOT_CMD:-}" ]; then
        sh -c "$HOA_REBOOT_CMD"
        return $?
    fi

    # Safety guard: refuse to reboot the host OS when operating on a synthetic `--root` dir.
    if [ -n "$explicit_root" ] && [ "$explicit_root" != "/data" ] && [ "${HOA_ALLOW_CUSTOM_ROOT_REBOOT:-0}" != "1" ]; then
        echo "hoa_reboot_os: refusing live reboot with custom --root '$explicit_root'" >&2
        return 3
    fi

    sync 2>/dev/null || true

    if [ "$cur" = "harmony" ]; then
        # Preferred HarmonyOS 7 path under SELinux Enforcing=1:
        # `param set ohos.startup.powerctrl reboot` connects to `/dev/unix/socket/paramservice`,
        # passes `servicectrl_reboot_param` check for `u:r:sh:s0`, and invokes `init`
        # `ExecReboot("reboot")` -> `librebootmodule.z.so` -> `DoJobNow("reboot")`
        # (`write /sys/class/remoteproc/remoteproc3/state stop` + `sleep 1` + `umount /data`)
        # while returning exit code 0 immediately (unlike `begetctl`, which blocks in `pause()`).
        if [ -x /system/bin/param ]; then
            if /system/bin/param set ohos.startup.powerctrl reboot >/dev/null 2>&1; then
                return 0
            fi
        fi
        if [ -x /system/bin/reboot ]; then
            ( /system/bin/reboot >/dev/null 2>&1 & )
            return 0
        fi
    fi

    for rbin in /system/bin/reboot /sbin/reboot /bin/hb_reboot; do
        if [ -x "$rbin" ]; then
            case "$rbin" in
                *hb_reboot) "$rbin" normal && return 0 ;;
                *) "$rbin" && return 0 ;;
            esac
        fi
    done
    return 1
}

MODE=""
TARGET_ARG=""
ORIGIN_ARG=""
ORIGIN_SET=0
ROOT_ARG=""
DO_REBOOT=0
JSON_OUT=0

while [ "$#" -gt 0 ]; do
    case "$1" in
        --status|status)
            MODE="status"
            shift
            ;;
        --clear|clear)
            MODE="clear"
            shift
            ;;
        --consume|consume)
            MODE="consume"
            shift
            ;;
        --set|set)
            if [ "$#" -lt 2 ]; then
                usage
                exit 2
            fi
            MODE="set"
            TARGET_ARG="$2"
            shift 2
            ;;
        harmony|android|menu)
            if [ -n "$MODE" ]; then
                usage
                exit 2
            fi
            MODE="set"
            TARGET_ARG="$1"
            shift
            ;;
        --root)
            if [ "$#" -lt 2 ] || [ -z "$2" ]; then
                usage
                exit 2
            fi
            ROOT_ARG="$2"
            shift 2
            ;;
        --origin)
            if [ "$#" -lt 2 ]; then
                usage
                exit 2
            fi
            ORIGIN_ARG="$2"
            ORIGIN_SET=1
            shift 2
            ;;
        --reboot)
            DO_REBOOT=1
            shift
            ;;
        --no-reboot)
            DO_REBOOT=0
            shift
            ;;
        --json)
            JSON_OUT=1
            shift
            ;;
        -h|--help|help)
            usage
            exit 0
            ;;
        *)
            usage
            exit 2
            ;;
    esac
done

if [ -z "$MODE" ]; then
    usage
    exit 2
fi

CUR_OS="$(detect_os)"
if [ "$ORIGIN_SET" -eq 0 ]; then
    case "$CUR_OS" in
        harmony|android) ORIGIN_ARG="$CUR_OS" ;;
        *) ORIGIN_ARG="cli" ;;
    esac
fi

if [ "$MODE" = "consume" ]; then
    if ! acquire_root "$ROOT_ARG" "$CUR_OS"; then
        printf 'none\n'
        exit 0
    fi
    consume_oneshot_file "$RESOLVED_ROOT"
    exit 0
fi

if [ "$MODE" = "status" ]; then
    if acquire_root "$ROOT_ARG" "$CUR_OS"; then
        arc=0
        read_oneshot_file "$RESOLVED_ROOT"
        rrc=$?
    else
        arc=1
        rrc=2
        REC_TARGET="none"
        REC_ORIGIN=""
        REC_CRC32="00000000"
    fi

    if [ "$arc" -ne 0 ]; then
        state="unavailable"
        pending="none"
        orig=""
        crc="00000000"
    elif [ "$rrc" -eq 0 ]; then
        state="pending"
        pending="$REC_TARGET"
        orig="$REC_ORIGIN"
        crc="$REC_CRC32"
    elif [ "$rrc" -eq 1 ]; then
        state="idle"
        pending="none"
        orig=""
        crc="00000000"
    else
        state="corrupt"
        pending="none"
        orig=""
        crc="00000000"
    fi

    if [ "$JSON_OUT" -eq 1 ]; then
        hd_bool="false"
        [ "$arc" -eq 0 ] && hd_bool="true"
        printf '{"os":"%s","hmos_data":%s,"state":"%s","pending_target":"%s","origin":"%s","crc32":"%s"}\n' \
            "$CUR_OS" "$hd_bool" "$state" "$pending" "$orig" "$crc"
    else
        hd_str="unavailable"
        [ "$arc" -eq 0 ] && hd_str="ok"
        orig_disp="$orig"
        [ -n "$orig_disp" ] || orig_disp="none"
        printf 'os=%s hmos_data=%s state=%s pending=%s origin=%s\n' \
            "$CUR_OS" "$hd_str" "$state" "$pending" "$orig_disp"
    fi
    [ "$arc" -eq 0 ] && exit 0 || exit 1
fi

if [ "$MODE" = "clear" ]; then
    if ! acquire_root "$ROOT_ARG" "$CUR_OS"; then
        echo "hoa_reboot_os: cannot access hmos_data" >&2
        exit 1
    fi
    if ! clear_oneshot_file "$RESOLVED_ROOT"; then
        echo "hoa_reboot_os: clear failed" >&2
        exit 1
    fi
    if [ "$JSON_OUT" -eq 1 ]; then
        printf '{"ok":true,"action":"clear"}\n'
    else
        printf 'hoa_reboot_os: cleared\n'
    fi
    exit 0
fi

if [ "$MODE" = "set" ]; then
    if ! hb_target_valid "$TARGET_ARG"; then
        echo "hoa_reboot_os: invalid target '$TARGET_ARG' (expected harmony|android|menu)" >&2
        exit 2
    fi
    if ! hb_origin_valid "$ORIGIN_ARG"; then
        echo "hoa_reboot_os: invalid origin '$ORIGIN_ARG'" >&2
        exit 2
    fi
    if ! acquire_root "$ROOT_ARG" "$CUR_OS"; then
        echo "hoa_reboot_os: cannot access hmos_data" >&2
        exit 1
    fi
    write_oneshot_file "$RESOLVED_ROOT" "$TARGET_ARG" "$ORIGIN_ARG"
    wrc=$?
    if [ "$wrc" -eq 0 ]; then
        read_oneshot_file "$RESOLVED_ROOT"
        rrc=$?
    else
        rrc=2
    fi
    if [ "$wrc" -ne 0 ] || [ "$rrc" -ne 0 ] || [ "$REC_TARGET" != "$TARGET_ARG" ]; then
        echo "hoa_reboot_os: atomic write/verify failed (wrc=${wrc} rrc=${rrc})" >&2
        exit 1
    fi

    rb_bool="false"
    [ "$DO_REBOOT" -eq 1 ] && rb_bool="true"
    if [ "$JSON_OUT" -eq 1 ]; then
        printf '{"ok":true,"action":"set","target":"%s","origin":"%s","crc32":"%s","reboot":%s}\n' \
            "$REC_TARGET" "$ORIGIN_ARG" "$REC_CRC32" "$rb_bool"
    else
        printf 'hoa_reboot_os: armed target=%s origin=%s crc32=%s\n' \
            "$REC_TARGET" "$ORIGIN_ARG" "$REC_CRC32"
    fi

    if [ "$DO_REBOOT" -eq 1 ]; then
        if ! trigger_clean_reboot "$CUR_OS" "$ROOT_ARG"; then
            echo "hoa_reboot_os: reboot trigger failed; token remains armed for next reboot" >&2
            exit 3
        fi
    fi
    exit 0
fi

usage
exit 2
