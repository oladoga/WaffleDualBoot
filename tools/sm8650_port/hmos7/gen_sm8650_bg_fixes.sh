#!/bin/sh
# Copyright (c) 2026 HarmonyOnAndroid Project
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# gen_sm8650_bg_fixes.sh — HarmonyOS 7 (SM8650 / OnePlus 12) userspace
# background-service fix generator (TASK-02, pinned GKI 6.1.157 kernel):
#
#   mediacv <out_json>
#       Generate valid etc/multimedia/media_analysis_service_runing_config.json
#       matching TaskParser::ParseCCMFile() schema (product + non-empty task_groups).
#
#   plugin_bundle <in_json> <out_json>
#       Strip "xpowerservice" from /system/etc/hiview/bundle/plugin_bundle_ext.json
#       while preserving valid JSON (stops /dev/dubai ENOENT CPU/error loop).
#
#   xpower_cfg <in_cfg> <out_cfg>
#       Disable XPower plugin (plugins:0, drop XPower[]:0 static) in
#       /system/etc/hiview/xpowerservice_plugin_config while keeping pipelines.
#
#   ressched_profile <in_json> <out_json>
#       Strip SA 1910 (libsuspend_manager_service.z.so) from
#       /system/profile/resource_schedule_service.json (eliminates
#       SUSPEND_MANAGER/SUSPEND_MSG errors when kernel lacks netlink proto 30).
#
#   tagsched_xml <in_xml_or_empty> <out_xml>
#       Emit /chip_prod/etc/ressched/res_sched_config.xml setting
#       TAG_SCHED/qosFeature/qosSwitch=0 so TagSched skips Kirin-only
#       /dev/qos_sched_ctrl (magic 0x71) while keeping cpuset/cpuctl intact.
#
#   freezer [DEV_ROOT]
#       Ensure cgroup v1 freezer is mounted at <DEV_ROOT>/frz with
#       {Frozen,Thawed,DeepFrozen,DeepFrozenTemporary} owned by 1096:1096.
#
#   oobe_settings [ROOT_PREFIX]
#       Idempotently seed basic_statement_agreed='1' into SettingsData's
#       USER_SETTINGSDATA_SECURE_100 table via /system/bin/sqlite3 if the DB
#       and table already exist (silences SceneBoard 30s & GameServicePerf).

set -eu

usage() {
    echo "Usage:" >&2
    echo "  $0 mediacv <out_json>" >&2
    echo "  $0 plugin_bundle <in_json> <out_json>" >&2
    echo "  $0 xpower_cfg <in_cfg> <out_cfg>" >&2
    echo "  $0 ressched_profile <in_json> <out_json>" >&2
    echo "  $0 tagsched_xml <in_xml_or_empty> <out_xml>" >&2
    echo "  $0 freezer [DEV_ROOT]" >&2
    echo "  $0 oobe_settings [ROOT_PREFIX]" >&2
    exit 2
}

write_atomic() {
    src_tmp="$1"
    dst="$2"
    dst_dir="$(dirname "$dst")"
    [ -d "$dst_dir" ] || mkdir -p "$dst_dir"
    chmod 0644 "$src_tmp"
    mv -f "$src_tmp" "$dst"
}

gen_mediacv() {
    [ "$#" -eq 1 ] || usage
    out="$1"
    tmp="${out}.tmp.$$"
    trap 'rm -f "$tmp"' EXIT INT TERM
    cat > "$tmp" <<'EOF'
{
    "product": "phone",
    "task_groups": [
        {
            "name": "PHONE_FALLBACK_AC_BACKGROUND_TASK",
            "condition": {
                "device_type": "phone",
                "charge_status": 1,
                "screen_off_status": 1,
                "thermal_level": [1, 3],
                "battery_capacity": 50,
                "is_force_sleeping": 0,
                "parameters": ["isAnalysisServiceSwitchOn"]
            },
            "tasks": []
        },
        {
            "name": "START_FOREGROUND_INVOKE_TOOL",
            "condition": {
                "parameters": ["isVisionEnable"]
            },
            "tasks": []
        },
        {
            "name": "STOP_FOREGROUND_INVOKE_TOOL",
            "condition": {},
            "tasks": []
        },
        {
            "name": "START_FOREGROUND_SELECTION",
            "condition": {
                "power_save_mode": 0,
                "battery_capacity": 10,
                "thermal_level": 3,
                "parameters": ["isAnalysisServiceSwitchOn", "isVisionEnable"]
            },
            "tasks": []
        },
        {
            "name": "STOP_FOREGROUND_SELECTION",
            "condition": {},
            "tasks": []
        },
        {
            "name": "PARSE_GEOGRAPHIC_INFORMATION",
            "condition": {
                "parameters": ["isAnalysisServiceSwitchOn", "isPhotoNetworkConnectSwitchOn"]
            },
            "tasks": [
                {
                    "name": "Location",
                    "tasks": []
                }
            ]
        },
        {
            "name": "BATCH_PARSE_GEOGRAPHIC_INFORMATION",
            "condition": {
                "parameters": ["isAnalysisServiceSwitchOn", "isPhotoNetworkConnectSwitchOn"]
            },
            "tasks": [
                {
                    "name": "Location",
                    "tasks": []
                }
            ]
        }
    ]
}
EOF
    write_atomic "$tmp" "$out"
    trap - EXIT INT TERM
}

gen_plugin_bundle() {
    [ "$#" -eq 2 ] || usage
    inp="$1"
    out="$2"
    [ -f "$inp" ] || { echo "missing input: $inp" >&2; exit 1; }
    tmp="${out}.tmp.$$"
    trap 'rm -f "$tmp"' EXIT INT TERM
    # Strip any JSON array line containing "xpowerservice" and remove a trailing
    # comma from the immediately preceding line if the next non-empty line is "]".
    awk '
        {
            sub(/\r$/, "")
            if ($0 ~ /"xpowerservice"/) {
                next
            }
            n++
            lines[n] = $0
        }
        END {
            for (i = 1; i <= n; i++) {
                line = lines[i]
                if (i < n && lines[i + 1] ~ /^[[:space:]]*\]/) {
                    sub(/,[[:space:]]*$/, "", line)
                }
                print line
            }
        }
    ' "$inp" > "$tmp"
    [ -s "$tmp" ] || { echo "empty plugin_bundle output" >&2; exit 1; }
    if grep -q '"xpowerservice"' "$tmp"; then
        echo "failed to strip xpowerservice" >&2
        exit 1
    fi
    write_atomic "$tmp" "$out"
    trap - EXIT INT TERM
}

gen_xpower_cfg() {
    [ "$#" -eq 2 ] || usage
    inp="$1"
    out="$2"
    [ -f "$inp" ] || { echo "missing input: $inp" >&2; exit 1; }
    tmp="${out}.tmp.$$"
    trap 'rm -f "$tmp"' EXIT INT TERM
    awk '
        {
            sub(/\r$/, "")
            if ($0 ~ /^plugins:[[:space:]]*[0-9]+/) {
                print "plugins:0"
                next
            }
            if ($0 ~ /^XPower\[/) {
                next
            }
            print $0
        }
    ' "$inp" > "$tmp"
    [ -s "$tmp" ] || { echo "empty xpower_cfg output" >&2; exit 1; }
    if grep -q '^XPower\[' "$tmp"; then
        echo "failed to disable XPower plugin" >&2
        exit 1
    fi
    write_atomic "$tmp" "$out"
    trap - EXIT INT TERM
}

gen_ressched_profile() {
    [ "$#" -eq 2 ] || usage
    inp="$1"
    out="$2"
    [ -f "$inp" ] || { echo "missing input: $inp" >&2; exit 1; }
    tmp="${out}.tmp.$$"
    trap 'rm -f "$tmp"' EXIT INT TERM
    # Drop SA 1910 (libsuspend_manager_service.z.so) object from systemability[]
    # while keeping valid JSON array commas.
    awk '
        BEGIN { in_sa = 0; obj = ""; out_n = 0 }
        {
            sub(/\r$/, "")
        }
        !in_sa && /^[[:space:]]*"systemability"[[:space:]]*:[[:space:]]*\[/ {
            out_n++; out_lines[out_n] = $0
            in_sa = 1
            next
        }
        in_sa {
            if ($0 ~ /^[[:space:]]*\{[[:space:]]*$/) {
                obj = $0 "\n"
                next
            }
            if (obj != "") {
                obj = obj $0 "\n"
                if ($0 ~ /^[[:space:]]*\},?[[:space:]]*$/) {
                    if (obj !~ /"name"[[:space:]]*:[[:space:]]*1910([^0-9]|$)/ &&
                        obj !~ /libsuspend_manager_service\.z\.so/) {
                        sa_n++; sa_objs[sa_n] = obj
                    }
                    obj = ""
                }
                next
            }
            if ($0 ~ /^[[:space:]]*\][[:space:]]*,?[[:space:]]*$/) {
                for (i = 1; i <= sa_n; i++) {
                    blk = sa_objs[i]
                    if (i < sa_n) {
                        if (blk !~ /\},[[:space:]]*\n$/) {
                            sub(/\}[[:space:]]*\n$/, "},\n", blk)
                        }
                    } else {
                        sub(/\}[[:space:]]*,[[:space:]]*\n$/, "}\n", blk)
                    }
                    out_n++; out_lines[out_n] = blk
                }
                in_sa = 0
                out_n++; out_lines[out_n] = $0
                next
            }
            out_n++; out_lines[out_n] = $0
            next
        }
        {
            out_n++; out_lines[out_n] = $0
        }
        END {
            for (i = 1; i <= out_n; i++) {
                if (substr(out_lines[i], length(out_lines[i]), 1) == "\n") {
                    printf "%s", out_lines[i]
                } else {
                    print out_lines[i]
                }
            }
        }
    ' "$inp" > "$tmp"
    [ -s "$tmp" ] || { echo "empty ressched_profile output" >&2; exit 1; }
    if grep -q 'libsuspend_manager_service\.z\.so' "$tmp"; then
        echo "failed to strip SA 1910" >&2
        exit 1
    fi
    write_atomic "$tmp" "$out"
    trap - EXIT INT TERM
}

gen_tagsched_xml() {
    [ "$#" -eq 2 ] || usage
    inp="$1"
    out="$2"
    tmp="${out}.tmp.$$"
    trap 'rm -f "$tmp"' EXIT INT TERM
    if [ -n "$inp" ] && [ -f "$inp" ] && grep -q '</ressched>' "$inp"; then
        awk '
            /<\/ressched>/ {
                print "  <plugin name=\"TAG_SCHED\">"
                print "    <config name=\"qosFeature\">"
                print "      <item key=\"qosSwitch\">"
                print "        <enable>0</enable>"
                print "      </item>"
                print "    </config>"
                print "  </plugin>"
            }
            { sub(/\r$/, ""); print }
        ' "$inp" > "$tmp"
    else
        cat > "$tmp" <<'EOF'
<?xml version="1.0" encoding="utf-8"?>
<ressched>
  <plugin name="TAG_SCHED">
    <config name="qosFeature">
      <item key="qosSwitch">
        <enable>0</enable>
      </item>
    </config>
  </plugin>
</ressched>
EOF
    fi
    write_atomic "$tmp" "$out"
    trap - EXIT INT TERM
}

setup_freezer() {
    dev_root="${1:-/dev}"
    frz="${dev_root}/frz"
    mkdir -p "$frz" 2>/dev/null || true
    if [ ! -f "${frz}/cgroup.procs" ]; then
        mount -t cgroup -o freezer none "$frz" 2>/dev/null || return 1
    fi
    chown 1096:1096 "$frz" "${frz}/cgroup.procs" 2>/dev/null || true
    chmod 0755 "$frz" 2>/dev/null || true
    chmod 0664 "${frz}/cgroup.procs" 2>/dev/null || true
    for sub in Frozen Thawed DeepFrozen DeepFrozenTemporary; do
        mkdir -p "${frz}/${sub}" 2>/dev/null || true
        chown 1096:1096 "${frz}/${sub}" "${frz}/${sub}/cgroup.procs" "${frz}/${sub}/freezer.state" 2>/dev/null || true
        chmod 0755 "${frz}/${sub}" 2>/dev/null || true
        chmod 0664 "${frz}/${sub}/cgroup.procs" "${frz}/${sub}/freezer.state" 2>/dev/null || true
    done
    if [ -w "${frz}/Frozen/freezer.state" ]; then
        echo FROZEN > "${frz}/Frozen/freezer.state" 2>/dev/null || true
    fi
    if [ -w "${frz}/DeepFrozen/freezer.state" ]; then
        echo FROZEN > "${frz}/DeepFrozen/freezer.state" 2>/dev/null || true
    fi
    if [ -w "${frz}/Thawed/freezer.state" ]; then
        echo THAWED > "${frz}/Thawed/freezer.state" 2>/dev/null || true
    fi
    return 0
}

seed_oobe_settings() {
    root_prefix="${1:-}"
    # Normalize trailing slash; empty prefix means running inside HMOS root.
    case "$root_prefix" in
        /) root_prefix="" ;;
        */) root_prefix="${root_prefix%/}" ;;
    esac

    db_rel="/data/app/el2/100/database/com.ohos.settingsdata/entry/rdb/settingsdata.db"
    db_host="${root_prefix}${db_rel}"
    [ -f "$db_host" ] || return 0

    sql_cmd="PRAGMA busy_timeout = 3000; INSERT OR IGNORE INTO USER_SETTINGSDATA_SECURE_100 (KEYWORD, VALUE) VALUES ('basic_statement_agreed', '1'); PRAGMA wal_checkpoint(PASSIVE);"

    run_sql() {
        query="$1"
        if [ -n "$root_prefix" ] && [ -x "${root_prefix}/system/bin/sqlite3" ]; then
            if command -v chroot >/dev/null 2>&1; then
                chroot "$root_prefix" /system/bin/sqlite3 "$db_rel" "$query" 2>/dev/null
                return $?
            fi
        fi
        if [ -x /system/bin/sqlite3 ]; then
            /system/bin/sqlite3 "$db_host" "$query" 2>/dev/null
            return $?
        fi
        if command -v sqlite3 >/dev/null 2>&1; then
            sqlite3 "$db_host" "$query" 2>/dev/null
            return $?
        fi
        return 127
    }

    has_tbl="$(run_sql "SELECT name FROM sqlite_master WHERE type='table' AND name='USER_SETTINGSDATA_SECURE_100';" || true)"
    if [ "$has_tbl" = "USER_SETTINGSDATA_SECURE_100" ]; then
        run_sql "$sql_cmd" >/dev/null || return 1
    fi
    return 0
}

[ "$#" -ge 1 ] || usage
mode="$1"
shift

case "$mode" in
    mediacv)
        gen_mediacv "$@"
        ;;
    plugin_bundle)
        gen_plugin_bundle "$@"
        ;;
    xpower_cfg)
        gen_xpower_cfg "$@"
        ;;
    ressched_profile)
        gen_ressched_profile "$@"
        ;;
    tagsched_xml)
        gen_tagsched_xml "$@"
        ;;
    freezer)
        setup_freezer "$@"
        ;;
    oobe_settings)
        seed_oobe_settings "$@"
        ;;
    *)
        usage
        ;;
esac
