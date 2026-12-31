// SPDX-License-Identifier: GPL-2.0-only
// Bounded 215-second, output-only early+steady-state boot observation for v41r12 on isolated ACM1.
//
// Watchdog definition & honest failure coverage (kernel-space software watchdog, NOT hardware WDT):
//   - Stage 1 (250s, system_wq delayed_work): sw_wdt_work -> kernel_restart(NULL)
//   - Stage 2 (260s, independent softirq timer_list): emerg_wdt_timer -> emergency_restart()
//   Covers:
//     * Userspace stopAllServices/SIGKILL killing userspace hoa_watchdog
//     * Userspace hangs / deadlocks
//     * Blocked kernel_restart() (e.g. wedged reboot_notifier / device_shutdown) or starved system_wq
//   Does NOT cover:
//     * Hard-IRQ-disabled deadlock or CPU core lockup (requires SoC/PMIC hardware WDT)
//
// Lifecycle after 215s ACM1 observation completes:
//   - observe_v41r12() calls release_port() (closes ttyGS1 & unregisters notifiers) while
//     intentionally leaving sw_wdt_work (250s) and emerg_wdt_timer (260s) armed until reboot.
//   - Stage 2 (emerg_wdt_timer) is independently armed in hoa_events_v41r12_init() before Stage 1.
//   - Module unload (hoa_events_v41r12_exit) prevents any mod_timer() re-arming race via:
//     atomic_set(&wdt_stopping, 1) -> smp_mb() -> cancel_delayed_work_sync(&poll_work)
//     -> cancel_delayed_work_sync(&sw_wdt_work) -> del_timer_sync(&emerg_wdt_timer)
//     -> release_port().
//
// v41r12 pure-forensic blind-spot fixes vs v41r11 (zero behavioral changes to OS):
//   1. Separate early (t<30s) vs late (t>=30s, cap 120) reboot_count so bootfail_StartTimer at
//      t~10.5s NEVER exhausts the post-30s reboot/DoRebootPanic capture budget.
//   2. Dedicated `lateinit` stream (cap 120) capturing EVERY pid=1 [Init]/[PARAM]/[bootfail]
//      kmsg record at t>=120s (stripped of noisy timestamp/pid=1/[Init][INFO] prefix so all
//      54 chars show the actual source file, function, parameter, and reason).
//   3. Pack newest 3 post-30s kmsg_ring entries (RR_*) together with RH_* and first 3 unread
//      RK_* lines inside the FIRST 512B USB bulk packet of hoa_restart_cb().
#include <linux/atomic.h>
#include <linux/cred.h>
#include <linux/delay.h>
#include <linux/jiffies.h>
#include <linux/module.h>
#include <linux/kmsg_dump.h>
#include <linux/ktime.h>
#include <linux/notifier.h>
#include <linux/panic_notifier.h>
#include <linux/pid.h>
#include <linux/reboot.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/string.h>
#include <linux/suspend.h>
#include <linux/timer.h>
#include <linux/tty.h>
#include <linux/uidgid.h>
#include <linux/workqueue.h>
#include "markers_r5.h"

#define MAX_AVC_UNIQUE         160
#define MAX_SVC_EVENTS         1200
#define RING_SLOTS             16
#define RING_LEN               54
#define KERNEL_SW_WDT_MS       250000U
#define KERNEL_SW_WDT_EMERG_MS 260000U
#define LATE_REBOOT_START_US   30000000ULL
#define LATE_INIT_START_US     120000000ULL

static struct tty_struct *out;
static struct kmsg_dump_iter iter;
static char record[1536];
static char kmsg_ring[RING_SLOTS][RING_LEN];
static u64 kmsg_ring_us[RING_SLOTS];
static unsigned int kmsg_ring_pos;
static u64 seen, sent, start_us, next_us;
static unsigned int serial;
static u64 avc_hashes[MAX_AVC_UNIQUE];
static unsigned int avc_count;
static u64 svc_hashes[MAX_SVC_EVENTS];
static unsigned int svc_count;
static unsigned int adlog_count, hinit_count, hsvc_count, hdisp_count, operm_count;
static unsigned int touch_count, postboot_count, reboot_early_count, reboot_late_count;
static unsigned int v41hinit_count, reapa_count, bstat_count, lateinit_count;
static int notifiers_armed;
static int sw_wdt_announced;
static atomic_t wdt_stopping = ATOMIC_INIT(0);

static void observe_v41r12(struct work_struct *work);
static void sw_wdt_fire(struct work_struct *work);
static void emerg_wdt_fire(struct timer_list *t);

static DECLARE_DELAYED_WORK(poll_work, observe_v41r12);
static DECLARE_DELAYED_WORK(sw_wdt_work, sw_wdt_fire);
static struct timer_list emerg_wdt_timer;

static void write_acm(const char *buf, int n)
{
    struct tty_struct *tty = READ_ONCE(out);

    if (!tty || n <= 0)
        return;
    tty_lock(tty);
    if (tty->ops && tty->ops->write)
        tty->ops->write(tty, (const unsigned char *)buf, n);
    tty_unlock(tty);
}

static void write_acm_raw(const char *buf, int n)
{
    struct tty_struct *tty = READ_ONCE(out);

    if (!tty || n <= 0 || !tty->ops || !tty->ops->write)
        return;
    tty->ops->write(tty, (const unsigned char *)buf, n);
}

static u64 fnv1a_str(u64 h, const char *s)
{
    while (*s) {
        h ^= (unsigned char)*s++;
        h *= 1099511628211ULL;
    }
    h ^= 0xffULL;
    h *= 1099511628211ULL;
    return h;
}

static int is_safe_id(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-';
}

static void copy_token(const char *src, char *dst, size_t max_len, int allow_space)
{
    size_t i = 0;

    if (!src) {
        dst[0] = '-';
        dst[1] = 0;
        return;
    }
    while (*src && i + 1 < max_len) {
        char c = *src++;
        if (allow_space && c == ' ') {
            if (i > 0 && dst[i - 1] != ',')
                dst[i++] = ',';
            continue;
        }
        if (is_safe_id(c))
            dst[i++] = c;
        else
            break;
    }
    while (i > 0 && dst[i - 1] == ',')
        i--;
    if (!i) {
        dst[0] = '-';
        dst[1] = 0;
    } else {
        dst[i] = 0;
    }
}

static void copy_slug(const char *src, char *dst, size_t max_len)
{
    size_t i = 0;

    if (!src) {
        dst[0] = '-';
        dst[1] = 0;
        return;
    }
    while (*src == ' ' || *src == '\t')
        src++;
    while (*src && *src != '\n' && *src != '\r' && i + 1 < max_len) {
        char c = *src++;
        if (is_safe_id(c)) {
            dst[i++] = c;
        } else {
            if (i > 0 && dst[i - 1] != '_')
                dst[i++] = '_';
        }
    }
    while (i > 0 && dst[i - 1] == '_')
        i--;
    if (!i) {
        dst[0] = '-';
        dst[1] = 0;
    } else {
        dst[i] = 0;
    }
}

/* Strip leading kmsg timestamp / [pid=1][Init][INFO] noise so all 54 chars show actual payload */
static void copy_init_slug(const char *rec, char *dst, size_t max_len)
{
    const char *p = rec;
    const char *q;

    if (!rec) {
        copy_slug(NULL, dst, max_len);
        return;
    }
    q = strstr(rec, "pid=1]");
    if (q) {
        p = q + 6;
    } else {
        q = strstr(rec, "[Init]");
        if (q)
            p = q + 6;
        else if ((q = strstr(rec, "[PARAM]")) != NULL)
            p = q + 7;
        else if ((q = strstr(rec, "[bootfail]")) != NULL)
            p = q + 10;
        else if ((q = strstr(rec, "sysrq:")) != NULL)
            p = q;
    }
    /* Skip immediate [Init]/[PARAM]/[INFO]/[WARNING]/[ERROR] tag brackets if followed by payload */
    while (*p == ' ' || *p == '\t')
        p++;
    if (!strncmp(p, "[Init]", 6)) p += 6;
    else if (!strncmp(p, "[PARAM]", 7)) p += 7;
    else if (!strncmp(p, "[BEGET]", 7)) p += 7;
    if (!strncmp(p, "[INFO]", 6)) p += 6;
    else if (!strncmp(p, "[ERROR]", 7)) p += 7;
    else if (!strncmp(p, "[WARNING]", 9)) p += 9;
    if (*p == '[') {
        /* Keep source file:line inside [file.c:123] -> strip only the leading '[' */
        p++;
    }
    copy_slug(p, dst, max_len);
}

static void record_ring(const char *rec, u64 now)
{
    unsigned int idx;

    /* Only record post-30s high-signal lines so early bootfail_StartTimer never pollutes ring */
    if (now < LATE_REBOOT_START_US)
        return;
    if (strstr(rec, "v41r1 ") || strstr(rec, "v41r11 ") || strstr(rec, "v41r12 ") ||
        strstr(rec, "avc:") || strstr(rec, "nearlink_service"))
        return;
    if (strstr(rec, "pid=1]") || strstr(rec, "[Init]") || strstr(rec, "[PARAM]") ||
        strstr(rec, "sysrq") || strstr(rec, "hoa:") ||
        strstr(rec, "Reboot") || strstr(rec, "reboot") || strstr(rec, "Panic") ||
        strstr(rec, "panic") || strstr(rec, "bootfail") || strstr(rec, "BootFail") ||
        strstr(rec, "Bootdetector") || strstr(rec, "BootDetector") ||
        strstr(rec, "HandleLogsSave") || strstr(rec, "powerctrl") ||
        strstr(rec, "StopAllServices") || strstr(rec, "stopAllServices") ||
        strstr(rec, "ServiceReap") || strstr(rec, "critical") ||
        strstr(rec, "FREEZE") || strstr(rec, "faultlog")) {
        idx = kmsg_ring_pos % RING_SLOTS;
        copy_init_slug(rec, kmsg_ring[idx], RING_LEN);
        kmsg_ring_us[idx] = now;
        kmsg_ring_pos++;
    }
}

static void extract_selinux_type(const char *rec, const char *key, char *dst, size_t max_len)
{
    const char *p = strstr(rec, key);
    const char *c1, *c2;

    if (!p) {
        dst[0] = '-';
        dst[1] = 0;
        return;
    }
    p += strlen(key);
    c1 = strchr(p, ':');
    if (!c1) {
        copy_token(p, dst, max_len, 0);
        return;
    }
    c2 = strchr(c1 + 1, ':');
    if (!c2) {
        copy_token(c1 + 1, dst, max_len, 0);
        return;
    }
    copy_token(c2 + 1, dst, max_len, 0);
}

static void maybe_emit_avc(const char *rec, u64 now)
{
    const char *p_open, *p_comm, *p_tcls, *p_ioc;
    char perm[32], comm[24], sctx[36], tctx[36], tcls[24], ioc[16];
    char line[224];
    u64 h;
    unsigned int i;
    int n;

    if (avc_count >= MAX_AVC_UNIQUE)
        return;
    if (!strstr(rec, "avc:") || !strstr(rec, "denied"))
        return;
    p_open = strchr(rec, '{');
    if (!p_open)
        return;
    p_open++;
    while (*p_open == ' ')
        p_open++;
    copy_token(p_open, perm, sizeof(perm), 1);

    p_comm = strstr(rec, "comm=\"");
    copy_token(p_comm ? p_comm + 6 : NULL, comm, sizeof(comm), 0);

    extract_selinux_type(rec, "scontext=", sctx, sizeof(sctx));
    extract_selinux_type(rec, "tcontext=", tctx, sizeof(tctx));

    p_tcls = strstr(rec, "tclass=");
    copy_token(p_tcls ? p_tcls + 7 : NULL, tcls, sizeof(tcls), 0);

    p_ioc = strstr(rec, "ioctlcmd=");
    copy_token(p_ioc ? p_ioc + 9 : NULL, ioc, sizeof(ioc), 0);

    h = 14695981039346656037ULL;
    h = fnv1a_str(h, sctx);
    h = fnv1a_str(h, tctx);
    h = fnv1a_str(h, tcls);
    h = fnv1a_str(h, perm);
    h = fnv1a_str(h, ioc);
    for (i = 0; i < avc_count; i++) {
        if (avc_hashes[i] == h)
            return;
    }
    avc_hashes[avc_count++] = h;
    n = scnprintf(line, sizeof(line), "\nAVC7 %llu %s %s %s %s %s %s END\n",
                  now, sctx, tctx, tcls, perm, comm, ioc);
    write_acm(line, n);
}

static void emit_svc(u64 now, const char *kind, const char *tok, int max_dups)
{
    char line[192];
    u64 h;
    unsigned int i, seen_cnt = 0;
    int n;

    if (svc_count >= MAX_SVC_EVENTS)
        return;
    h = 14695981039346656037ULL;
    h = fnv1a_str(h, kind);
    h = fnv1a_str(h, tok);
    if (max_dups > 0) {
        for (i = 0; i < svc_count; i++) {
            if (svc_hashes[i] == h) {
                seen_cnt++;
                if ((int)seen_cnt >= max_dups)
                    return;
            }
        }
    }
    svc_hashes[svc_count++] = h;
    n = scnprintf(line, sizeof(line), "\nSVC7 %llu %s %s END\n", now, kind, tok);
    write_acm(line, n);
}

static void maybe_emit_svc(const char *rec, u64 now)
{
    const char *p;
    char tok[64];

    if (svc_count >= MAX_SVC_EVENTS)
        return;

    p = strstr(rec, "v41r12 crit11 ");
    if (!p) p = strstr(rec, "v41r11 crit11 ");
    if (p) {
        copy_slug(p + 14, tok, 55);
        emit_svc(now, "crit11", tok, 0);
        return;
    }

    p = strstr(rec, "v41r12 cmeta ");
    if (!p) p = strstr(rec, "v41r11 cmeta ");
    if (p) {
        copy_slug(p + 13, tok, 55);
        emit_svc(now, "cmeta", tok, 0);
        return;
    }

    p = strstr(rec, "v41r12 bstat ");
    if (!p) p = strstr(rec, "v41r11 bstat ");
    if (p) {
        if (bstat_count < 48) {
            copy_slug(p + 13, tok, 55);
            emit_svc(now, "bstat", tok, 0);
            bstat_count++;
        }
        return;
    }

    p = strstr(rec, "v41r12 hinit ");
    if (!p) p = strstr(rec, "v41r11 hinit ");
    if (p) {
        if (strstr(p + 13, "hoa-init") || strstr(p + 13, "v41r12") ||
            strstr(p + 13, "v41r11") || strstr(p + 13, "v41r1"))
            return;
        if (v41hinit_count < 96) {
            copy_slug(p + 13, tok, 55);
            emit_svc(now, "hinitlog", tok, 2);
            v41hinit_count++;
        }
        return;
    }

    p = strstr(rec, "v41r1 probe ");
    if (p) {
        copy_token(p + 12, tok, 56, 0);
        emit_svc(now, "probe", tok, 0);
        return;
    }

    p = strstr(rec, "v41r1 halium ");
    if (p) {
        copy_token(p + 13, tok, 56, 0);
        emit_svc(now, "halium", tok, 0);
        return;
    }

    p = strstr(rec, "v41r1 hstat ");
    if (p) {
        copy_token(p + 12, tok, 56, 0);
        emit_svc(now, "hstat", tok, 0);
        return;
    }

    p = strstr(rec, "v41r1 hprop ");
    if (p) {
        copy_token(p + 12, tok, 56, 0);
        emit_svc(now, "hprop", tok, 0);
        return;
    }

    p = strstr(rec, "v41r1 oparam ");
    if (p) {
        copy_token(p + 13, tok, 56, 0);
        emit_svc(now, "oparam", tok, 0);
        return;
    }

    p = strstr(rec, "v41r1 hw ");
    if (p) {
        copy_slug(p + 9, tok, 55);
        emit_svc(now, "hw", tok, 0);
        return;
    }

    p = strstr(rec, "v41r1 adout ");
    if (p) {
        copy_slug(p + 12, tok, 55);
        emit_svc(now, "adout", tok, 2);
        return;
    }

    p = strstr(rec, "v41r1 opctx ");
    if (p) {
        copy_slug(p + 12, tok, 55);
        emit_svc(now, "opctx", tok, 2);
        return;
    }

    p = strstr(rec, "v41r1 hdag ");
    if (p) {
        copy_slug(p + 11, tok, 55);
        emit_svc(now, "hdag", tok, 2);
        return;
    }

    p = strstr(rec, "v41r1 hproc ");
    if (p) {
        copy_token(p + 12, tok, 56, 0);
        emit_svc(now, "hproc", tok, 2);
        return;
    }

    if (strstr(rec, "v41r1 ")) {
        if (strstr(rec, "stage_con=ok")) emit_svc(now, "init", "stage_con_ok", 1);
        else if (strstr(rec, "cil=v41r1_ready")) emit_svc(now, "init", "cil_v41r1_ready", 1);
        else if (strstr(rec, "halium_ctx=ok")) emit_svc(now, "init", "halium_ctx_ok", 1);
        else if (strstr(rec, "postboot_exec_con")) {
            copy_slug(strstr(rec, "postboot_exec_con"), tok, 55);
            emit_svc(now, "postboot", tok, 2);
        }
        return;
    }

    p = strstr(rec, "critical service crashed ");
    if (p) {
        copy_slug(p + 25, tok, 55);
        emit_svc(now, "crit", tok, 0);
        return;
    }

    /*
     * v41r12 blind-spot fix #1:
     * Dedicated lateinit stream capturing EVERY pid=1 [Init]/[PARAM]/[bootfail] kmsg line
     * for t >= 120s (excluding nearlink_service & avc noise) so the exact 134.17..135.37s
     * DoRebootPanic caller/reason CANNOT be missed or starved by early bootfail_StartTimer!
     */
    if (now >= LATE_INIT_START_US && lateinit_count < 120 &&
        !strstr(rec, "avc:") && !strstr(rec, "nearlink_service") &&
        (strstr(rec, "pid=1]") || strstr(rec, "[Init]") ||
         strstr(rec, "[PARAM]") || strstr(rec, "[bootfail]"))) {
        copy_init_slug(rec, tok, 55);
        emit_svc(now, "lateinit", tok, 2);
        lateinit_count++;
    }

    /*
     * v41r12 blind-spot fix #2:
     * Separate post-30s reboot quota (reboot_late_count < 120) completely isolated from
     * pre-30s bootfail_StartTimer / oplus_charger_reboot noise!
     */
    if (strstr(rec, "ExecReboot") || strstr(rec, "DoReboot") ||
        strstr(rec, "RebootSystem") || strstr(rec, "Restarting system") ||
        strstr(rec, "Power down") || strstr(rec, "Machine restart") ||
        strstr(rec, "PM: suspend") || strstr(rec, "reboot:") ||
        strstr(rec, "sysrq") || strstr(rec, "converting userspace") ||
        strstr(rec, "hoa_watchdog") || strstr(rec, "powerctrl") ||
        strstr(rec, "highdog") || strstr(rec, "PowerOff") ||
        strstr(rec, "power_off") || strstr(rec, "Shutdown") ||
        strstr(rec, "sys.shutdown") || strstr(rec, "LowBattery") ||
        strstr(rec, "low_battery") || strstr(rec, "StopAllServices") ||
        strstr(rec, "stopAllServices") || strstr(rec, "start sync") ||
        strstr(rec, "SYS_FREEZE") || strstr(rec, "APP_FREEZE") ||
        strstr(rec, "Bootdetector") || strstr(rec, "BootDetector") ||
        strstr(rec, "HandleLogsSave") || strstr(rec, "init.sceneboard.finish") ||
        strstr(rec, "umount /vendor") || strstr(rec, "umount /data") ||
        (now >= LATE_REBOOT_START_US &&
         (strstr(rec, "boot_detector") || strstr(rec, "bootfail") || strstr(rec, "BootFail")))) {
        if (now >= LATE_REBOOT_START_US) {
            if (reboot_late_count < 120) {
                copy_init_slug(rec, tok, 55);
                emit_svc(now, "reboot", tok, 2);
                reboot_late_count++;
            }
        } else if (reboot_early_count < 12 && !strstr(rec, "StartTimer") &&
                   !strstr(rec, "oplus_charger") && !strstr(rec, "oplus_is_silence")) {
            copy_init_slug(rec, tok, 55);
            emit_svc(now, "reboot", tok, 2);
            reboot_early_count++;
        }
    }

    /* Unfiltered stage=4e / stage=5f postboot hardware bring-up capture */
    if (postboot_count < 32 &&
        (strstr(rec, "stage=4e ") || strstr(rec, "stage=5f ") || strstr(rec, "hoa_touch_bridge"))) {
        const char *q = strstr(rec, "stage=");
        if (!q) q = strstr(rec, "hoa_touch_bridge");
        copy_slug(q, tok, 55);
        emit_svc(now, "postboot", tok, 2);
        postboot_count++;
        return;
    }

    /* Unfiltered Halium touchDaemon / OplusTouch / HBP diagnostics */
    if (touch_count < 32 &&
        (strstr(rec, "touchDaemon") || strstr(rec, "touch-aidl") ||
         strstr(rec, "tcm_hbp") || strstr(rec, "hbp_core") ||
         strstr(rec, "waffle-touchscreen") || strstr(rec, "touchpanel"))) {
        copy_slug(rec, tok, 55);
        emit_svc(now, "touch", tok, 2);
        touch_count++;
    }

    p = strstr(rec, "ServiceStart");
    if (p) {
        if (strstr(p, "composer_host")) emit_svc(now, "start", "composer_host", 2);
        else if (strstr(p, "allocator_host")) emit_svc(now, "start", "allocator_host", 2);
        else if (strstr(p, "render_service")) emit_svc(now, "start", "render_service", 2);
        else if (strstr(p, "foundation")) emit_svc(now, "start", "foundation", 2);
        else if (strstr(p, "appspawn")) emit_svc(now, "start", "appspawn", 2);
        else if (strstr(p, "samgr")) emit_svc(now, "start", "samgr", 2);
        else if (strstr(p, "storage_daemon")) emit_svc(now, "start", "storage_daemon", 2);
        else if (strstr(p, "storage_manager")) emit_svc(now, "start", "storage_manager", 4);
        else if (strstr(p, "accesstoken_service")) emit_svc(now, "start", "accesstoken_service", 4);
        else if (strstr(p, "accountmgr")) emit_svc(now, "start", "accountmgr", 4);
        else if (strstr(p, "param_watcher")) emit_svc(now, "start", "param_watcher", 4);
        else if (strstr(p, "privacy_service")) emit_svc(now, "start", "privacy_service", 4);
        else if (strstr(p, "hdf_devmgr")) emit_svc(now, "start", "hdf_devmgr", 2);
        else if (strstr(p, "bootanimation")) emit_svc(now, "start", "bootanimation", 2);
        else if (strstr(p, "huks_service")) emit_svc(now, "start", "huks_service", 2);
        else if (strstr(p, "audio_host")) emit_svc(now, "start", "audio_host", 2);
        else if (strstr(p, "codec_host")) emit_svc(now, "start", "codec_host", 2);
        else if (strstr(p, "sensor_host")) emit_svc(now, "start", "sensor_host", 2);
        else if (strstr(p, "blue_host")) emit_svc(now, "start", "blue_host", 2);
        else if (strstr(p, "power_host")) emit_svc(now, "start", "power_host", 3);
        else if (strstr(p, "wifi_host")) emit_svc(now, "start", "wifi_host", 2);
        else if (strstr(p, "bootdetector")) emit_svc(now, "start", "bootdetector", 4);
        return;
    }

    /* Unfiltered ServiceReap: capture full exit/signal details for ANY service */
    p = strstr(rec, "ServiceReap");
    if (p) {
        if (reapa_count < 64) {
            copy_slug(p, tok, 55);
            emit_svc(now, "reapa", tok, 0);
            reapa_count++;
        }
        if (strstr(p, "render_service")) emit_svc(now, "reap", "render_service", 4);
        else if (strstr(p, "composer_host")) emit_svc(now, "reap", "composer_host", 4);
        else if (strstr(p, "allocator_host")) emit_svc(now, "reap", "allocator_host", 4);
        else if (strstr(p, "foundation")) emit_svc(now, "reap", "foundation", 4);
        else if (strstr(p, "appspawn")) emit_svc(now, "reap", "appspawn", 4);
        else if (strstr(p, "samgr")) emit_svc(now, "reap", "samgr", 4);
        else if (strstr(p, "storage_daemon")) emit_svc(now, "reap", "storage_daemon", 4);
        else if (strstr(p, "storage_manager")) emit_svc(now, "reap", "storage_manager", 6);
        else if (strstr(p, "accesstoken_service")) emit_svc(now, "reap", "accesstoken_service", 6);
        else if (strstr(p, "accountmgr")) emit_svc(now, "reap", "accountmgr", 6);
        else if (strstr(p, "param_watcher")) emit_svc(now, "reap", "param_watcher", 6);
        else if (strstr(p, "privacy_service")) emit_svc(now, "reap", "privacy_service", 6);
        else if (strstr(p, "hdf_devmgr")) emit_svc(now, "reap", "hdf_devmgr", 4);
        else if (strstr(p, "bootanimation")) emit_svc(now, "reap", "bootanimation", 4);
        else if (strstr(p, "huks_service")) emit_svc(now, "reap", "huks_service", 4);
        else if (strstr(p, "audio_host")) emit_svc(now, "reap", "audio_host", 4);
        else if (strstr(p, "codec_host")) emit_svc(now, "reap", "codec_host", 4);
        else if (strstr(p, "sensor_host")) emit_svc(now, "reap", "sensor_host", 4);
        else if (strstr(p, "blue_host")) emit_svc(now, "reap", "blue_host", 4);
        else if (strstr(p, "power_host")) emit_svc(now, "reap", "power_host", 4);
        else if (strstr(p, "wifi_host")) emit_svc(now, "reap", "wifi_host", 4);
        else if (strstr(p, "bootdetector")) emit_svc(now, "reap", "bootdetector", 4);
        return;
    }

    if (strstr(rec, "stage=5e")) {
        if (strstr(rec, "skip")) emit_svc(now, "androidd", "skip_selinux", 1);
        else if (strstr(rec, "err_cd")) emit_svc(now, "androidd", "err_cd_root", 1);
        else if (strstr(rec, "launching")) emit_svc(now, "androidd", "launching", 1);
        return;
    }

    p = strstr(rec, "androidd: ");
    if (p) {
        if (adlog_count < 32) {
            copy_slug(p + 10, tok, 52);
            emit_svc(now, "adlog", tok, 1);
            adlog_count++;
        }
        if (strstr(p, "startup")) emit_svc(now, "androidd", "startup", 1);
        else if (strstr(p, "Halium NS launched")) emit_svc(now, "androidd", "ns_launched", 1);
        else if (strstr(p, "Halium NS exited")) emit_svc(now, "androidd", "ns_exited", 2);
        else if (strstr(p, "child exited")) emit_svc(now, "androidd", "child_exited", 2);
        else if (strstr(p, "IComposer registered")) emit_svc(now, "androidd", "composer_reg", 2);
        else if (strstr(p, "timed out")) emit_svc(now, "androidd", "timeout", 2);
        else if (strstr(p, "Halium init")) emit_svc(now, "androidd", "halium_init", 1);
        else if (strstr(p, "selinux overlay")) emit_svc(now, "androidd", "se_ovl", 2);
        else if (strstr(p, "composer")) emit_svc(now, "androidd", "composer_evt", 4);
        else if (strstr(p, "ready")) emit_svc(now, "androidd", "ready", 2);
        else if (strstr(p, "failed") || strstr(p, "error")) emit_svc(now, "androidd", "err", 4);
        return;
    }

    if (operm_count < 24 &&
        (strstr(rec, "android.composer.ready") ||
         strstr(rec, "Forbid to set") ||
         strstr(rec, "deny access") ||
         strstr(rec, "[SELINUX]"))) {
        const char *q = strstr(rec, "[SELINUX]");
        if (!q) q = strstr(rec, "Forbid to set");
        if (!q) q = strstr(rec, "deny access");
        if (!q) q = strstr(rec, "android.composer.ready");
        copy_slug(q, tok, 52);
        emit_svc(now, "operm", tok, 1);
        operm_count++;
        return;
    }

    p = strstr(rec, "init: ");
    if (p && !strstr(rec, "[Init]") && hinit_count < 48) {
        if (strstr(p, "Unable to read config") ||
            strstr(p, "Couldn't load property") ||
            strstr(p, "Setting property") ||
            strstr(p, "Setting product property") ||
            strstr(p, "Overriding previous") ||
            strstr(p, "Could not expand") ||
            strstr(p, "Failed to umount"))
            return;
        if (strstr(p, "Starting service") || strstr(p, "Service ") ||
            strstr(p, "Could not start") || strstr(p, "Cannot find") ||
            strstr(p, "second stage") || strstr(p, "Forked subcontext") ||
            strstr(p, "Fatal") || strstr(p, "FATAL") ||
            strstr(p, "Failed") || strstr(p, "failed") ||
            strstr(p, "Error") || strstr(p, "error")) {
            copy_slug(p + 6, tok, 52);
            emit_svc(now, "hinit", tok, 1);
            hinit_count++;
            return;
        }
    }

    if (hdisp_count < 16 && !strstr(rec, "[Init]") &&
        (strstr(rec, "display.composer") || strstr(rec, "display.allocator") ||
         strstr(rec, "IComposer") || strstr(rec, "IAllocator"))) {
        copy_slug(rec, tok, 52);
        emit_svc(now, "hdisp", tok, 1);
        hdisp_count++;
        return;
    }

    if (hsvc_count < 16) {
        const char *q = strstr(rec, "servicemanager:");
        if (!q) q = strstr(rec, "hwservicemanager:");
        if (!q) q = strstr(rec, "selinux:");
        if (q && (strstr(q, "fail") || strstr(q, "Fail") || strstr(q, "err") ||
                  strstr(q, "Err") || strstr(q, "denied") || strstr(q, "Denied") ||
                  strstr(q, "fatal") || strstr(q, "Fatal"))) {
            copy_slug(q, tok, 52);
            emit_svc(now, "hsvc", tok, 1);
            hsvc_count++;
            return;
        }
    }
}

static int hoa_reboot_cb(struct notifier_block *nb, unsigned long action, void *data)
{
    u64 now = ktime_get_mono_fast_ns() / 1000;
    char comm[20], pcomm[20], cmd[36], line[192], krec[512], slug[55];
    struct task_struct *parent;
    pid_t pid = current ? current->pid : -1;
    pid_t ppid = -1;
    unsigned int uid = from_kuid(&init_user_ns, current_uid());
    int n, i;
    size_t len;

    copy_slug(current ? current->comm : "-", comm, sizeof(comm));
    rcu_read_lock();
    parent = current ? rcu_dereference(current->real_parent) : NULL;
    if (parent) {
        ppid = parent->pid;
        copy_slug(parent->comm, pcomm, sizeof(pcomm));
    } else {
        copy_slug("-", pcomm, sizeof(pcomm));
    }
    rcu_read_unlock();
    copy_slug(data ? (const char *)data : "-", cmd, sizeof(cmd));

    n = scnprintf(line, sizeof(line), "\nSVC7 %llu reboot NB_a%lu_p%d_u%u_%s END\n",
                  now, action, pid, uid, comm);
    write_acm(line, n);
    n = scnprintf(line, sizeof(line), "\nSVC7 %llu reboot NB_pp%d_%s_c_%s END\n",
                  now, ppid, pcomm, cmd);
    write_acm(line, n);

    for (i = 0; i < 16; i++) {
        if (!kmsg_dump_get_line(&iter, false, krec, sizeof(krec) - 1, &len))
            break;
        if (!len || len >= sizeof(krec))
            continue;
        krec[len] = 0;
        copy_init_slug(krec, slug, sizeof(slug));
        n = scnprintf(line, sizeof(line), "\nSVC7 %llu reboot KM_%s END\n", now, slug);
        write_acm(line, n);
    }
    msleep(450);
    return NOTIFY_DONE;
}

static int hoa_restart_cb(struct notifier_block *nb, unsigned long action, void *data)
{
    u64 now = ktime_get_mono_fast_ns() / 1000;
    char comm[20], cmd[36], burst[512], krec[512], slug[48];
    pid_t pid = current ? current->pid : -1;
    unsigned int start_i, count_i, k, idx;
    int pos = 0, i;
    size_t len;

    copy_slug(current ? current->comm : "-", comm, sizeof(comm));
    copy_slug(data ? (const char *)data : "-", cmd, sizeof(cmd));
    pos += scnprintf(burst + pos, sizeof(burst) - pos,
                     "\nSVC7 %llu reboot RH_a%lu_p%d_%s_c_%s END\n",
                     now, action, pid, comm, cmd);

    /*
     * v41r12 blind-spot fix #3:
     * Pack newest 3 post-30s PID 1 ring entries (RR_*) into the SAME FIRST 512B USB bulk
     * packet BEFORE unread RK_* lines, so even if USB drops after Packet 1, the pre-sync
     * DoRebootPanic/powerctrl/StopAllServices caller lines arrive at Host intact!
     */
    count_i = kmsg_ring_pos < 3 ? kmsg_ring_pos : 3;
    start_i = kmsg_ring_pos - count_i;
    for (k = 0; k < count_i && pos + 82 < (int)sizeof(burst); k++) {
        idx = (start_i + k) % RING_SLOTS;
        if (!kmsg_ring[idx][0])
            continue;
        copy_slug(kmsg_ring[idx], slug, 44);
        pos += scnprintf(burst + pos, sizeof(burst) - pos,
                         "\nSVC7 %llu reboot RR_%s END\n",
                         kmsg_ring_us[idx], slug);
    }

    /* Pack first 3 unread kmsg lines into remaining bytes of Packet 1 */
    for (i = 0; i < 3 && pos + 82 < (int)sizeof(burst); i++) {
        if (!kmsg_dump_get_line(&iter, false, krec, sizeof(krec) - 1, &len))
            break;
        if (!len || len >= sizeof(krec))
            continue;
        krec[len] = 0;
        copy_init_slug(krec, slug, 44);
        pos += scnprintf(burst + pos, sizeof(burst) - pos,
                         "\nSVC7 %llu reboot RK_%s END\n", now, slug);
    }
    write_acm_raw(burst, pos);

    /* Best-effort Packet 2: older 4 ring entries if host polls before SoC reset */
    pos = 0;
    if (kmsg_ring_pos > 3) {
        unsigned int older_end = kmsg_ring_pos - 3;
        unsigned int older_cnt = older_end < 4 ? older_end : 4;
        unsigned int older_start = older_end - older_cnt;
        for (k = 0; k < older_cnt && pos + 82 < (int)sizeof(burst); k++) {
            idx = (older_start + k) % RING_SLOTS;
            if (!kmsg_ring[idx][0])
                continue;
            copy_slug(kmsg_ring[idx], slug, 44);
            pos += scnprintf(burst + pos, sizeof(burst) - pos,
                             "\nSVC7 %llu reboot R2_%s END\n",
                             kmsg_ring_us[idx], slug);
        }
        if (pos > 0)
            write_acm_raw(burst, pos);
    }

    mdelay(250);
    return NOTIFY_DONE;
}

static int hoa_pm_cb(struct notifier_block *nb, unsigned long event, void *data)
{
    u64 now = ktime_get_mono_fast_ns() / 1000;
    char comm[20], line[160];
    pid_t pid = current ? current->pid : -1;
    int n;

    copy_slug(current ? current->comm : "-", comm, sizeof(comm));
    n = scnprintf(line, sizeof(line), "\nSVC7 %llu reboot PM_e%lu_p%d_%s END\n",
                  now, event, pid, comm);
    write_acm(line, n);
    return NOTIFY_DONE;
}

static int hoa_panic_cb(struct notifier_block *nb, unsigned long event, void *data)
{
    u64 now = ktime_get_mono_fast_ns() / 1000;
    char comm[20], line[160];
    pid_t pid = current ? current->pid : -1;
    int n;

    copy_slug(current ? current->comm : "-", comm, sizeof(comm));
    n = scnprintf(line, sizeof(line), "\nSVC7 %llu reboot PANIC_p%d_%s END\n",
                  now, pid, comm);
    write_acm_raw(line, n);
    mdelay(200);
    return NOTIFY_DONE;
}

static struct notifier_block hoa_reboot_nb = {
    .notifier_call = hoa_reboot_cb,
    .priority = INT_MAX,
};

static struct notifier_block hoa_restart_nb = {
    .notifier_call = hoa_restart_cb,
    .priority = 255,
};

static struct notifier_block hoa_pm_nb = {
    .notifier_call = hoa_pm_cb,
    .priority = INT_MAX,
};

static struct notifier_block hoa_panic_nb = {
    .notifier_call = hoa_panic_cb,
    .priority = INT_MAX,
};

static void disarm_notifiers(void)
{
    if (!notifiers_armed)
        return;
    notifiers_armed = 0;
    atomic_notifier_chain_unregister(&panic_notifier_list, &hoa_panic_nb);
    unregister_pm_notifier(&hoa_pm_nb);
    unregister_restart_handler(&hoa_restart_nb);
    unregister_reboot_notifier(&hoa_reboot_nb);
}

static void release_port(void)
{
    struct tty_struct *tty;

    disarm_notifiers();
    tty = xchg(&out, NULL);
    if (!tty)
        return;
    tty_lock(tty);
    tty->ops->close(tty, NULL);
    tty_unlock(tty);
    tty_kclose(tty);
}

static void emerg_wdt_fire(struct timer_list *t)
{
    u64 now = ktime_get_mono_fast_ns() / 1000;

    (void)t;
    if (atomic_read(&wdt_stopping))
        return;
    pr_emerg("hoa_boot_events_v41r12: sw-wdt stage2 timer expired at %llus -> emergency_restart\n",
             now / 1000000ULL);
    emergency_restart();
}

static void sw_wdt_fire(struct work_struct *work)
{
    u64 now = ktime_get_mono_fast_ns() / 1000;
    char line[128];
    int n;

    (void)work;
    if (atomic_read(&wdt_stopping))
        return;
    pr_emerg("hoa_boot_events_v41r12: sw-wdt stage1 expired at %llus -> kernel_restart (stage2 @+10s)\n",
             now / 1000000ULL);
    n = scnprintf(line, sizeof(line), "\nSVC7 %llu reboot SWWDT_250S_KERNEL_RESTART END\n", now);
    write_acm(line, n);
    msleep(100);
    if (atomic_read(&wdt_stopping))
        return;
    disarm_notifiers();
    if (atomic_read(&wdt_stopping))
        return;
    mod_timer(&emerg_wdt_timer, jiffies + msecs_to_jiffies(10000));
    kernel_restart(NULL);
    emergency_restart();
}

static unsigned int init_stage(void)
{
    char name[TASK_COMM_LEN] = {0};
    struct task_struct *task;

    rcu_read_lock();
    task = find_task_by_vpid(1);
    if (task)
        get_task_comm(name, task);
    rcu_read_unlock();
    if (!name[0])
        return 0;
    if (!strcmp(name, "hoa_init"))
        return 1;
    if (!strcmp(name, "init"))
        return 2;
    return 3;
}

static void observe_v41r12(struct work_struct *work)
{
    struct tty_struct *tty = READ_ONCE(out);
    int i, n, written;
    size_t len;
    char frame[104];
    u64 now, age;
    unsigned int stage;

    if (!tty)
        return;
    now = ktime_get_mono_fast_ns() / 1000;
    if (!sw_wdt_announced) {
        sw_wdt_announced = 1;
        emit_svc(now, "init", "swwdt_armed_250s_e260s", 1);
    }
    for (i = 0; i < 256; i++) {
        if (!kmsg_dump_get_line(&iter, false, record, sizeof(record) - 1, &len))
            break;
        if (!len || len >= sizeof(record))
            continue;
        record[len] = 0;
        seen |= hoa_classify_r5(record);
        record_ring(record, now);
        maybe_emit_avc(record, now);
        maybe_emit_svc(record, now);
    }
    now = ktime_get_mono_fast_ns() / 1000;
    age = now - start_us;
    if (seen != sent || now >= next_us) {
        stage = init_stage();
        n = scnprintf(frame, sizeof(frame), "\nHOA5 %u %llu %u %016llx END\n",
                      serial++, now, stage, seen);
        tty_lock(tty);
        written = tty->ops->write(tty, (const unsigned char *)frame, n);
        tty_unlock(tty);
        if (written == n)
            sent = seen;
        next_us = now + (age < 15000000 ? 40000 : 250000);
    }
    if (age >= 215000000 || serial >= 4800) {
        /* Intentionally leave sw_wdt_work (250s) and emerg_wdt_timer (260s) armed! */
        release_port();
        return;
    }
    schedule_delayed_work(&poll_work, age < 15000000 ? 1 : msecs_to_jiffies(25));
}

static int __init hoa_events_v41r12_init(void)
{
    dev_t dev;
    int ret = tty_dev_name_to_number("ttyGS1", &dev);

    if (ret)
        return ret;
    out = tty_kopen_exclusive(dev);
    if (IS_ERR(out))
        return PTR_ERR(out);
    if (strcmp(tty_name(out), "ttyGS1") || !out->ops || !out->ops->open ||
        !out->ops->close || !out->ops->write) {
        ret = -ENODEV;
    } else {
        ret = out->ops->open(out, NULL);
    }
    tty_unlock(out);
    if (ret) {
        tty_kclose(out);
        out = NULL;
        return ret;
    }
    kmsg_dump_rewind(&iter);
    register_reboot_notifier(&hoa_reboot_nb);
    register_restart_handler(&hoa_restart_nb);
    register_pm_notifier(&hoa_pm_nb);
    atomic_notifier_chain_register(&panic_notifier_list, &hoa_panic_nb);
    notifiers_armed = 1;
    atomic_set(&wdt_stopping, 0);
    start_us = ktime_get_mono_fast_ns() / 1000;
    /* Independently arm Stage 2 (260s softirq timer) BEFORE Stage 1 workqueue */
    timer_setup(&emerg_wdt_timer, emerg_wdt_fire, 0);
    mod_timer(&emerg_wdt_timer, jiffies + msecs_to_jiffies(KERNEL_SW_WDT_EMERG_MS));
    schedule_delayed_work(&sw_wdt_work, msecs_to_jiffies(KERNEL_SW_WDT_MS));
    schedule_delayed_work(&poll_work, 1);
    return 0;
}

static void __exit hoa_events_v41r12_exit(void)
{
    /* Strict race-free teardown: stop workqueues before synchronously deleting Stage 2 timer */
    atomic_set(&wdt_stopping, 1);
    smp_mb();
    cancel_delayed_work_sync(&poll_work);
    cancel_delayed_work_sync(&sw_wdt_work);
    del_timer_sync(&emerg_wdt_timer);
    release_port();
}

module_init(hoa_events_v41r12_init);
module_exit(hoa_events_v41r12_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Temporary OnePlus 12 215s Enforcing observer with 250s/260s kernel-space software watchdog and post-30s/120s PID1 lateinit blind-spot capture (v41r12)");
