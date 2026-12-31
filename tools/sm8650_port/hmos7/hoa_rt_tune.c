/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * hoa_rt_tune.c — Static ARM64 SM8650 (OnePlus 12 / pineapple 2+3+2+1)
 * display compositor, touch input, SceneBoard, and DRM commit thread tuner.
 *
 * Eliminates the 3-process display compositor priority-inversion cascade
 * (`CompThread_0` nice=0 -> `composer_host` Binder PI demoted from RT 98 to
 * nice=0 -> QTI Composer3 Binder PI demoted from RT 97 to nice=0, starving
 * 12-62 ms behind nice=-20 background services), promotes touch dispatch
 * (`mmi_service`, `Libinput*`, `hoa_touch_bridge`) to RT on clean Gold+Prime
 * CPUs (2-4,7), protects `com.ohos.sceneboard` UI/VSync threads from 88:1 CFS
 * starvation by nice=-20 background daemons, and pins DRM `crtc_commit:*` /
 * `crtc_event:*` kthreads off Silver 0-1 onto Gold+Prime 2-4,7.
 *
 * Invoked by `/bin/tune_sm8650_perf.sh` under `hoa_androidd` (strict SELinux
 * Enforcing with explicit `getsched setsched` rules in `v43_hmos7_sm8650.cil`).
 */

#define _GNU_SOURCE
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>

/* SM8650 2+3+2+1 clean UI/render cores: Gold 2-4 (3.15 GHz) + Prime X4 7 (3.30 GHz). */
#define SM8650_GOLD_PRIME_MASK ((1ULL << 2) | (1ULL << 3) | (1ULL << 4) | (1ULL << 7))

enum HoaThreadAction {
    ACT_NONE = 0,
    ACT_FIFO_1,
    ACT_FIFO_1_AFF,
    ACT_FIFO_2,
    ACT_FIFO_2_AFF,
    ACT_NICE_M10_AFF,
    ACT_NICE_M20,
    ACT_AFF_ONLY,
};

enum HoaProcKind {
    PROC_NONE = 0,
    PROC_RENDER_SERVICE,
    PROC_COMPOSER_HOST,
    PROC_QTI_COMPOSER,
    PROC_MULTIMODALINPUT,
    PROC_TOUCH_BRIDGE,
    PROC_SCENEBOARD,
    PROC_CRTC_KTHREAD,
};

static bool starts_with(const char *s, const char *prefix)
{
    return strncmp(s, prefix, strlen(prefix)) == 0;
}

static enum HoaProcKind classify_process(const char *comm, const char *cmdline)
{
    if (strcmp(comm, "render_service") == 0) {
        return PROC_RENDER_SERVICE;
    }
    if (strcmp(comm, "composer_host") == 0) {
        return PROC_COMPOSER_HOST;
    }
    if (strstr(cmdline, "vendor.qti.hardware.display.composer-service") != NULL ||
        strcmp(comm, "vendor.qti.hard") == 0) {
        return PROC_QTI_COMPOSER;
    }
    if (strcmp(comm, "multimodalinput") == 0) {
        return PROC_MULTIMODALINPUT;
    }
    if (strcmp(comm, "hoa_touch_bridg") == 0 ||
        strcmp(comm, "hoa_touch_bridge") == 0 ||
        strstr(cmdline, "hoa_touch_bridge") != NULL) {
        return PROC_TOUCH_BRIDGE;
    }
    if (strcmp(comm, "ohos.sceneboard") == 0 &&
        strcmp(cmdline, "com.ohos.sceneboard") == 0) {
        return PROC_SCENEBOARD;
    }
    if (starts_with(comm, "crtc_commit:") || starts_with(comm, "crtc_event:")) {
        return PROC_CRTC_KTHREAD;
    }
    return PROC_NONE;
}

static enum HoaThreadAction classify_thread(enum HoaProcKind kind, const char *tcomm)
{
    switch (kind) {
        case PROC_RENDER_SERVICE:
            if (starts_with(tcomm, "CompThread_") || starts_with(tcomm, "PresentFence_")) {
                return ACT_FIFO_1;
            }
            return ACT_NONE;

        case PROC_COMPOSER_HOST:
            if (strcmp(tcomm, "composer_host") == 0 ||
                starts_with(tcomm, "OS_IPC_") ||
                starts_with(tcomm, "binder:")) {
                return ACT_FIFO_1;
            }
            return ACT_NONE;

        case PROC_QTI_COMPOSER:
            if (starts_with(tcomm, "binder:")) {
                return ACT_FIFO_2;
            }
            return ACT_NONE;

        case PROC_MULTIMODALINPUT:
            if (strcmp(tcomm, "mmi_service") == 0 ||
                starts_with(tcomm, "Libinput") ||
                strcmp(tcomm, "OS_mmi_EventHdr") == 0) {
                return ACT_FIFO_1_AFF;
            }
            if (strcmp(tcomm, "multimodalinput") == 0 || starts_with(tcomm, "OS_IPC_")) {
                return ACT_NICE_M10_AFF;
            }
            return ACT_NONE;

        case PROC_TOUCH_BRIDGE:
            return ACT_FIFO_2_AFF;

        case PROC_SCENEBOARD:
            if (strcmp(tcomm, "ohos.sceneboard") == 0 ||
                strcmp(tcomm, "WorkerThread_Sy") == 0 ||
                strcmp(tcomm, "OS_VSyncThread") == 0 ||
                strcmp(tcomm, "OS_mmi_EventHdr") == 0 ||
                strcmp(tcomm, "OS_EVENT_POLL") == 0) {
                return ACT_NICE_M20;
            }
            return ACT_NONE;

        case PROC_CRTC_KTHREAD:
            return ACT_AFF_ONLY;

        case PROC_NONE:
        default:
            return ACT_NONE;
    }
}

#ifndef HOA_RT_TUNE_HOST_TEST

static bool is_numeric_name(const char *s)
{
    if (!s || !*s) {
        return false;
    }
    for (const char *p = s; *p; ++p) {
        if (!isdigit((unsigned char)*p)) {
            return false;
        }
    }
    return true;
}

static bool read_line_file(const char *path, char *buf, size_t cap)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return false;
    }
    ssize_t n = read(fd, buf, cap - 1u);
    close(fd);
    if (n <= 0) {
        buf[0] = '\0';
        return false;
    }
    buf[n] = '\0';
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) {
        buf[--n] = '\0';
    }
    return true;
}

static void read_cmdline_argv0(const char *path, char *buf, size_t cap)
{
    buf[0] = '\0';
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return;
    }
    ssize_t n = read(fd, buf, cap - 1u);
    close(fd);
    if (n <= 0) {
        buf[0] = '\0';
        return;
    }
    buf[n] = '\0';
    /* cmdline is NUL-delimited; keep argv[0] intact for exact comparisons. */
}

static int set_fifo(pid_t tid, int prio)
{
    struct sched_param sp;
    memset(&sp, 0, sizeof(sp));
    sp.sched_priority = prio;
    return sched_setscheduler(tid, SCHED_FIFO, &sp);
}

static int set_affinity_gold_prime(pid_t tid)
{
    uint64_t mask = SM8650_GOLD_PRIME_MASK;
    return (int)syscall(SYS_sched_setaffinity, (long)tid, (long)sizeof(mask), &mask);
}

static int apply_action(pid_t tid, enum HoaThreadAction act)
{
    int rc = 0;
    switch (act) {
        case ACT_FIFO_1:
            rc = set_fifo(tid, 1);
            break;
        case ACT_FIFO_1_AFF:
            if (set_fifo(tid, 1) != 0) {
                rc = -1;
            }
            if (set_affinity_gold_prime(tid) != 0) {
                rc = -1;
            }
            break;
        case ACT_FIFO_2:
            rc = set_fifo(tid, 2);
            break;
        case ACT_FIFO_2_AFF:
            if (set_fifo(tid, 2) != 0) {
                rc = -1;
            }
            if (set_affinity_gold_prime(tid) != 0) {
                rc = -1;
            }
            break;
        case ACT_NICE_M10_AFF:
            if (setpriority(PRIO_PROCESS, (id_t)tid, -10) != 0) {
                rc = -1;
            }
            if (set_affinity_gold_prime(tid) != 0) {
                rc = -1;
            }
            break;
        case ACT_NICE_M20:
            rc = setpriority(PRIO_PROCESS, (id_t)tid, -20);
            break;
        case ACT_AFF_ONLY:
            rc = set_affinity_gold_prime(tid);
            break;
        case ACT_NONE:
        default:
            break;
    }
    return rc;
}

int main(void)
{
    DIR *proc_dir = opendir("/proc");
    if (!proc_dir) {
        return 0;
    }

    int c_rs = 0, c_cmp = 0, c_qti = 0, c_mmi = 0, c_touch = 0, c_sb = 0, c_crtc = 0, c_errs = 0;
    struct dirent *de;
    while ((de = readdir(proc_dir)) != NULL) {
        if (!is_numeric_name(de->d_name)) {
            continue;
        }
        pid_t pid = (pid_t)strtol(de->d_name, NULL, 10);
        if (pid <= 1) {
            continue;
        }

        char comm_path[64];
        char cmd_path[64];
        char comm[64];
        char cmdline[256];
        snprintf(comm_path, sizeof(comm_path), "/proc/%d/comm", (int)pid);
        if (!read_line_file(comm_path, comm, sizeof(comm))) {
            continue;
        }
        snprintf(cmd_path, sizeof(cmd_path), "/proc/%d/cmdline", (int)pid);
        read_cmdline_argv0(cmd_path, cmdline, sizeof(cmdline));

        enum HoaProcKind kind = classify_process(comm, cmdline);
        if (kind == PROC_NONE) {
            continue;
        }

        if (kind == PROC_CRTC_KTHREAD) {
            if (apply_action(pid, ACT_AFF_ONLY) == 0) {
                c_crtc++;
            } else {
                c_errs++;
            }
            continue;
        }

        char task_dir_path[64];
        snprintf(task_dir_path, sizeof(task_dir_path), "/proc/%d/task", (int)pid);
        DIR *tdir = opendir(task_dir_path);
        if (!tdir) {
            continue;
        }
        struct dirent *tde;
        while ((tde = readdir(tdir)) != NULL) {
            if (!is_numeric_name(tde->d_name)) {
                continue;
            }
            pid_t tid = (pid_t)strtol(tde->d_name, NULL, 10);
            char tcomm_path[96];
            char tcomm[64];
            snprintf(tcomm_path, sizeof(tcomm_path), "/proc/%d/task/%d/comm", (int)pid, (int)tid);
            if (!read_line_file(tcomm_path, tcomm, sizeof(tcomm))) {
                continue;
            }
            enum HoaThreadAction act = classify_thread(kind, tcomm);
            if (act == ACT_NONE) {
                continue;
            }
            if (apply_action(tid, act) == 0) {
                switch (kind) {
                    case PROC_RENDER_SERVICE: c_rs++; break;
                    case PROC_COMPOSER_HOST:  c_cmp++; break;
                    case PROC_QTI_COMPOSER:   c_qti++; break;
                    case PROC_MULTIMODALINPUT: c_mmi++; break;
                    case PROC_TOUCH_BRIDGE:   c_touch++; break;
                    case PROC_SCENEBOARD:     c_sb++; break;
                    default: break;
                }
            } else {
                c_errs++;
            }
        }
        closedir(tdir);
    }
    closedir(proc_dir);

    char msg[192];
    int mlen = snprintf(
        msg, sizeof(msg),
        "v43_sm8650_rt rs_comp=%d cmp=%d qti=%d mmi=%d touch=%d sb=%d crtc=%d errs=%d\n",
        c_rs, c_cmp, c_qti, c_mmi, c_touch, c_sb, c_crtc, c_errs);
    if (mlen > 0) {
        (void)write(STDOUT_FILENO, msg, (size_t)mlen);
        int kfd = open("/dev/kmsg", O_WRONLY | O_CLOEXEC);
        if (kfd >= 0) {
            (void)write(kfd, msg, (size_t)mlen);
            close(kfd);
        }
    }
    return 0;
}

#else /* HOA_RT_TUNE_HOST_TEST */

#include <assert.h>

int main(void)
{
    assert(SM8650_GOLD_PRIME_MASK == 0x9cULL);

    assert(classify_process("render_service", "/system/bin/render_service") == PROC_RENDER_SERVICE);
    assert(classify_thread(PROC_RENDER_SERVICE, "CompThread_0") == ACT_FIFO_1);
    assert(classify_thread(PROC_RENDER_SERVICE, "PresentFence_0") == ACT_FIFO_1);
    assert(classify_thread(PROC_RENDER_SERVICE, "RSUniRenderThre") == ACT_NONE);

    assert(classify_process("composer_host", "/vendor/bin/hdf_devhost") == PROC_COMPOSER_HOST);
    assert(classify_thread(PROC_COMPOSER_HOST, "composer_host") == ACT_FIFO_1);
    assert(classify_thread(PROC_COMPOSER_HOST, "OS_IPC_1_22708") == ACT_FIFO_1);
    assert(classify_thread(PROC_COMPOSER_HOST, "binder:22196_2") == ACT_FIFO_1);

    assert(classify_process("vendor.qti.hard", "/vendor/bin/hw/vendor.qti.hardware.display.composer-service") == PROC_QTI_COMPOSER);
    assert(classify_thread(PROC_QTI_COMPOSER, "binder:722_1") == ACT_FIFO_2);
    assert(classify_thread(PROC_QTI_COMPOSER, "SDM_EventThread") == ACT_NONE);

    assert(classify_process("multimodalinput", "/system/bin/sa_main") == PROC_MULTIMODALINPUT);
    assert(classify_thread(PROC_MULTIMODALINPUT, "mmi_service") == ACT_FIFO_1_AFF);
    assert(classify_thread(PROC_MULTIMODALINPUT, "LibinputThread") == ACT_FIFO_1_AFF);
    assert(classify_thread(PROC_MULTIMODALINPUT, "OS_IPC_0_21830") == ACT_NICE_M10_AFF);

    assert(classify_process("hoa_touch_bridg", "/bin/hoa_touch_bridge") == PROC_TOUCH_BRIDGE);
    assert(classify_thread(PROC_TOUCH_BRIDGE, "hoa_touch_bridg") == ACT_FIFO_2_AFF);

    assert(classify_process("ohos.sceneboard", "com.ohos.sceneboard") == PROC_SCENEBOARD);
    assert(classify_process("ohos.sceneboard", "com.ohos.sceneboard:AodSettingsAbility") == PROC_NONE);
    assert(classify_thread(PROC_SCENEBOARD, "ohos.sceneboard") == ACT_NICE_M20);
    assert(classify_thread(PROC_SCENEBOARD, "WorkerThread_Sy") == ACT_NICE_M20);
    assert(classify_thread(PROC_SCENEBOARD, "OS_VSyncThread") == ACT_NICE_M20);
    assert(classify_thread(PROC_SCENEBOARD, "OS_GC_Thread") == ACT_NONE);

    assert(classify_process("crtc_commit:215", "") == PROC_CRTC_KTHREAD);
    assert(classify_process("crtc_event:215", "") == PROC_CRTC_KTHREAD);
    assert(classify_thread(PROC_CRTC_KTHREAD, "crtc_commit:215") == ACT_AFF_ONLY);

    puts("HOA_RT_TUNE_HOST_TEST_PASS");
    return 0;
}

#endif
