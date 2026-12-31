// SPDX-License-Identifier: GPL-2.0-only
// Only fixed event bits are transmitted. Conditions match whole printk records.
// Targets commercial HarmonyOS 6 init stages, secilc binder genfscon compile,
// critical services, and post-enforcing AVCs (v40r5, 60 bits).
#pragma once

static unsigned long long hoa_classify_r5(const char *s)
{
    unsigned long long bits = 0;
#define MARK(n, cond) do { if (cond) bits |= 1ULL << (n); } while (0)
#define HAS(x) (strstr(s, (x)) != NULL)
    /* 0..7: pre-chroot & policy handoff */
    MARK(0, HAS("hoa_ram_data metadata=verified"));
    MARK(1, HAS("v40 data=memfd f2fs fresh"));
    MARK(2, HAS("v40r3 dev=tmpfs nodes=ready"));
    MARK(3, HAS("r5 observer=ready"));
    MARK(4, HAS("r5 window=begin"));
    MARK(5, HAS("stage=6 switch_root+exec"));
    MARK(6, HAS("pid=1]") && HAS("LoadSelinuxPolicy"));
    MARK(7, HAS("type=1404 ") && HAS("enforcing=1 old_enforcing=0"));

    /* 8..14: SELinux policy load & commercial init stages */
    MARK(8, HAS("SELinux:  policy capability "));
    MARK(9, HAS("pid=1]") && HAS("load_policy success"));
    MARK(10, HAS("pid=1]") && HAS("load_policy failed"));
    MARK(11, HAS("boot stage: parse config file finish"));
    MARK(12, HAS("DoTrigger :pre-init") || HAS("DoTrigger :early-init"));
    MARK(13, HAS("DoTrigger :fs") || HAS("DoTrigger :post-fs") || HAS("DoTrigger :boot"));
    MARK(14, HAS("boot stage: init finish"));

    /* 15..25: commercial service launch, critical service crash & reboot triggers */
    MARK(15, HAS("ServiceStart starting:"));
    MARK(16, HAS("ServiceStart starting:samgr"));
    MARK(17, HAS("ServiceStart starting:ueventd") || HAS("ServiceStart starting:param_watcher"));
    MARK(18, HAS("ServiceStart starting:storage_daemon") || HAS("ServiceStart starting:storage_manager"));
    MARK(19, HAS("ServiceStart starting:foundation") || HAS("ServiceStart starting:appspawn") ||
             HAS("ServiceStart starting:render_service"));
    MARK(20, HAS("[startup_failed]"));
    MARK(21, HAS("ServiceReap info "));
    MARK(22, HAS("ServiceReap error critical service crashed"));
    MARK(23, HAS("ServiceReap error critical service crashed samgr") ||
             HAS("ServiceReap info samgr "));
    MARK(24, HAS("ExecReboot "));
    MARK(25, HAS("Restarting system"));

    /* 26..30: fatal kernel & rescue */
    MARK(26, HAS("Attempted to kill init!"));
    MARK(27, HAS("Kernel panic - not syncing"));
    MARK(28, HAS("Internal error: Oops") || HAS("kernel BUG at ") ||
             HAS("Unable to handle kernel paging request"));
    MARK(29, HAS("CFI failure at"));
    MARK(30, HAS("RESCUE_HOLD reason="));

    /* 31..45: enforcing SELinux AVC breakdown */
    if ((HAS("avc:") && HAS("denied")) || (HAS("type=1400 ") && HAS("denied"))) {
        MARK(31, 1);
        MARK(32, HAS("permissive=0"));
        MARK(33, HAS("scontext=u:r:kernel:"));
        MARK(34, HAS("scontext=u:r:init:"));
        MARK(35, HAS("scontext=u:r:samgr:"));
        MARK(36, HAS("scontext=u:r:storage_daemon:") || HAS("scontext=u:r:ueventd:") ||
                 HAS("scontext=u:r:param_watcher:") || HAS("scontext=u:r:foundation:") ||
                 HAS("scontext=u:r:render_service:") || HAS("scontext=u:r:appspawn:"));
        MARK(37, HAS("tcontext=u:object_r:unlabeled:"));
        MARK(38, HAS("tcontext=u:object_r:tmpfs:"));
        MARK(39, HAS("tcontext=u:object_r:device:"));
        MARK(40, HAS("binder"));
        MARK(41, HAS("tclass=chr_file"));
        MARK(42, HAS("tclass=filesystem") || HAS("tclass=dir"));
        MARK(43, HAS("tclass=file"));
        MARK(44, HAS("comm=\"androidd\"") || HAS("comm=\"hoa_touch_bridg\"") ||
                 HAS("comm=\"sh\"") || HAS("comm=\"hoa_debugd\""));
        MARK(45, HAS("chip_prod") || HAS("sys_prod") || HAS("vendor") || HAS("android"));
    }

    /* 46..47: audit backlog & postboot */
    MARK(46, HAS("audit_lost=") || HAS("audit: backlog limit exceeded"));
    MARK(47, HAS("stage=5f hmos6_postboot done"));

    /* 48..59: v40r5 binder genfscon compile, kauditd ratelimit & fine service progress */
    MARK(48, HAS("v40r5 binder=genfscon_bind_ready"));
    MARK(49, HAS("No precompiled policy found, compile it"));
    MARK(50, HAS("Found precompiled policy, load "));
    MARK(51, HAS("Security load policy failed") || HAS("Execv subprocess failed") ||
             HAS("Child terminated") || HAS("Get vendor version policy failed") ||
             HAS("Open policy file failed") ||
             (HAS("Child exit with status ") && !HAS("Child exit with status 0")));
    MARK(52, HAS("kauditd_printk_skb") && HAS("suppressed"));
    MARK(53, HAS("begin to send boot.completed") || HAS("bootevent.boot.completed"));
    MARK(54, HAS("ServiceStart starting:foundation"));
    MARK(55, HAS("ServiceStart starting:appspawn"));
    MARK(56, HAS("ServiceStart starting:render_service"));
    MARK(57, HAS("ServiceReap info samgr "));
    MARK(58, HAS("ServiceReap info foundation ") || HAS("ServiceReap info appspawn ") ||
             HAS("ServiceReap info render_service ") || HAS("ServiceReap info storage_daemon "));
    MARK(59, HAS("ServiceStart starting:hilogd"));
#undef HAS
#undef MARK
    return bits;
}
