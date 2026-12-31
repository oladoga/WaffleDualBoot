// SPDX-License-Identifier: GPL-2.0-only
// Only event bits are transmitted. Conditions match whole printk records.
#pragma once

static unsigned long long hoa_classify(const char *s)
{
    unsigned long long bits = 0;
#define MARK(n, cond) do { if (cond) bits |= 1ULL << (n); } while (0)
#define HAS(x) (strstr(s, (x)) != NULL)
    MARK(0, HAS("hoa_ram_data metadata=verified"));
    MARK(1, HAS("v40 data=memfd f2fs fresh"));
    MARK(2, HAS("r2 observer=ready"));
    MARK(3, HAS("stage=6 switch_root+exec"));
    MARK(4, HAS("pid=1]") && HAS("LoadSelinuxPolicy"));
    MARK(5, HAS("type=1404 ") && HAS("enforcing=1 old_enforcing=0"));
    MARK(6, HAS("SELinux:  policy capability "));
    MARK(7, HAS("type=1403 ") && HAS("lsm=selinux") && HAS("res=1"));
    MARK(8, HAS("pid=1]") && HAS("load_policy success"));
    MARK(9, HAS("pid=1]") && HAS("load_policy failed"));
    MARK(10, HAS("SELinux: failed to load policy"));
    MARK(11, HAS("SELinux: failed to initialize selinuxfs"));
    if ((HAS("avc:") && HAS("denied")) || (HAS("type=1400 ") && HAS("denied"))) {
        MARK(12, 1);
        MARK(13, HAS("scontext=u:r:init:"));
        MARK(14, HAS("scontext=u:r:kernel:"));
        MARK(15, HAS("tcontext=u:object_r:unlabeled:"));
        MARK(16, HAS("comm=\"hoa_debugd\"") || HAS("comm=\"cat\"") || HAS("comm=\"awk\""));
        MARK(17, HAS("ttyGS") || HAS("kmsg"));
        MARK(18, HAS("tclass=filesystem") || HAS("tclass=dir"));
        MARK(19, HAS("comm=\"init\"") || HAS(" pid=1 "));
        MARK(20, HAS("tclass=process"));
        MARK(21, HAS("dev=\"loop") || HAS("dev=\"tmpfs\""));
        MARK(22, HAS("tclass=capability"));
        MARK(23, HAS("tclass=file"));
        MARK(24, HAS("permissive=0"));
        MARK(25, HAS("permissive=1"));
    }
    MARK(26, HAS("Attempted to kill init!"));
    MARK(27, HAS("Kernel panic - not syncing"));
    MARK(28, HAS("Internal error: Oops") || HAS("kernel BUG at ") ||
             HAS("Unable to handle kernel paging request"));
    MARK(29, HAS("CFI failure at"));
    MARK(30, HAS("Restarting system"));
    MARK(31, HAS("Out of memory: Killed process"));
    MARK(32, HAS("RESCUE_HOLD reason="));
    MARK(33, HAS("type=1404 ") && HAS("enforcing=0 old_enforcing=1"));
    MARK(34, HAS("pid=1]") && (HAS("[FATAL]") || HAS("[ERROR]")));
    MARK(35, HAS("pid=1]") && (HAS("reboot") || HAS("Reboot") || HAS("panic")));
    MARK(36, HAS("pid=1]") && (HAS("Start service") || HAS("Starting service")));
    MARK(37, HAS("pid=1]") && (HAS("boot stage: early-init") || HAS("boot stage: pre-init")));
    MARK(38, HAS("pid=1]") && (HAS("Failed to exec") || HAS("Cannot exec")));
    MARK(39, HAS("SELinux:") && HAS("not defined in policy"));
    MARK(40, HAS("SELinux:") && HAS("failed to initialize") && HAS("inode"));
    MARK(41, HAS("F2FS-fs") && (HAS("corrupt") || HAS("I/O error")));
    MARK(42, HAS("audit_lost=") || HAS("audit: backlog limit exceeded"));
    MARK(43, HAS("r2 window=begin"));
    MARK(44, HAS("v40 selected=hmos-ram watchdog=armed"));
    MARK(45, HAS("hoa_select_v40 os=hmos reason=hmos-ram"));
    MARK(46, HAS("stage=5f hmos6_postboot done"));
    MARK(47, HAS("SELinux:") && HAS("policydb") && HAS("invalid"));
#undef HAS
#undef MARK
    return bits;
}
