/* SPDX-License-Identifier: Apache-2.0 */
/* HarmonySwitch (`hb_switch`) — portable static ARM64 dual-OS one-shot switcher.
 *
 * Works across ALL three environments with ZERO external dependencies:
 *   1. Early PID-1 initramfs (`hb_v42_run`):
 *        hb_switch --consume --root /tmp/.hb42/hmos_data
 *   2. Android 16 (via su / HarmonySwitch Android app / adb shell):
 *        hb_switch --status [--json]
 *        hb_switch --set <harmony|android|menu> [--origin <tag>] [--reboot]
 *        hb_switch --clear
 *   3. HarmonyOS 7 (via HarmonySwitch ArkTS app / hdc shell):
 *        hb_switch --status [--json]
 *        hb_switch --set <android|harmony|menu> [--origin <tag>] [--reboot]
 *        hb_switch --clear
 *
 * Hard safety boundaries:
 *   - NEVER writes to `misc`, `boot_b`, GPT, or Android `userdata`.
 *   - Exclusively reads/writes `<hmos_data>/vendor/harmonyboot/next_boot`.
 *   - Rejects symlinks, oversized files, and invalid CRC32 tokens.
 *   - `--consume` always unlinks + fsyncs `next_boot` before returning.
 */
#define _GNU_SOURCE
#include "hb_oneshot.h"

#include <dirent.h>
#include <limits.h>
#include <sys/wait.h>

#ifdef __linux__
#include <sys/mount.h>
#include <sys/reboot.h>
#endif

#ifndef HOST_TEST

static const char *detect_os(void)
{
    struct stat st;
    if (stat("/system/bin/samgr", &st) == 0 || stat("/data/hmos7_ro", &st) == 0) {
        return "harmony";
    }
    if (stat("/system/build.prop", &st) == 0 || stat("/vendor/build.prop", &st) == 0) {
        return "android";
    }
    if (stat("/sbin/hb_v42_run", &st) == 0) {
        return "initramfs";
    }
    return "unknown";
}

#ifdef __linux__
static bool find_hmos_data_block(char *dev_out, size_t cap)
{
    static const char *const kDirect[] = {
        "/dev/block/by-name/hmos_data",
        "/dev/block/bootdevice/by-name/hmos_data",
        "/dev/block/platform/soc/1d84000.ufshc/by-name/hmos_data",
    };
    struct stat st;
    for (size_t i = 0; i < sizeof(kDirect) / sizeof(kDirect[0]); ++i) {
        if (stat(kDirect[i], &st) == 0 && S_ISBLK(st.st_mode)) {
            snprintf(dev_out, cap, "%s", kDirect[i]);
            return true;
        }
    }

    DIR *bd = opendir("/sys/block");
    if (!bd) return false;
    struct dirent *de;
    bool found = false;
    while (!found && (de = readdir(bd)) != NULL) {
        if (strncmp(de->d_name, "sd", 2) != 0) continue;
        char sdir[256];
        snprintf(sdir, sizeof(sdir), "/sys/block/%s", de->d_name);
        DIR *pd = opendir(sdir);
        if (!pd) continue;
        struct dirent *pe;
        while (!found && (pe = readdir(pd)) != NULL) {
            if (strncmp(pe->d_name, de->d_name, strlen(de->d_name)) != 0 ||
                strcmp(pe->d_name, de->d_name) == 0) {
                continue;
            }
            char uep[320];
            snprintf(uep, sizeof(uep), "%s/%s/uevent", sdir, pe->d_name);
            FILE *fp = fopen(uep, "r");
            if (!fp) continue;
            char line[160];
            bool match = false;
            char devname[64] = {0};
            while (fgets(line, sizeof(line), fp)) {
                size_t l = strlen(line);
                while (l > 0 && (line[l - 1] == '\n' || line[l - 1] == '\r')) line[--l] = '\0';
                if (strcmp(line, "PARTNAME=hmos_data") == 0) match = true;
                else if (strncmp(line, "DEVNAME=", 8) == 0) snprintf(devname, sizeof(devname), "%s", line + 8);
            }
            fclose(fp);
            if (match && devname[0]) {
                char cand[128];
                snprintf(cand, sizeof(cand), "/dev/block/%s", devname);
                if (stat(cand, &st) == 0 && S_ISBLK(st.st_mode)) {
                    snprintf(dev_out, cap, "%s", cand);
                    found = true;
                } else {
                    snprintf(cand, sizeof(cand), "/dev/%s", devname);
                    if (stat(cand, &st) == 0 && S_ISBLK(st.st_mode)) {
                        snprintf(dev_out, cap, "%s", cand);
                        found = true;
                    }
                }
            }
        }
        closedir(pd);
    }
    closedir(bd);
    return found;
}
#endif /* __linux__ */

typedef struct {
    char root[256];
    bool mounted_here;
} hmos_root_ctx_t;

static int acquire_hmos_root(const char *explicit_root, bool need_write, hmos_root_ctx_t *ctx)
{
    memset(ctx, 0, sizeof(*ctx));
    if (explicit_root && explicit_root[0]) {
        snprintf(ctx->root, sizeof(ctx->root), "%s", explicit_root);
        return 0;
    }

    /* Inside HarmonyOS 7, hmos_data IS mounted at /data. */
    struct stat st;
    if (strcmp(detect_os(), "harmony") == 0 && stat("/data/vendor", &st) == 0 && S_ISDIR(st.st_mode)) {
        snprintf(ctx->root, sizeof(ctx->root), "/data");
        return 0;
    }

#ifdef __linux__
    /* On Android 16 (or initramfs without --root), briefly mount PARTNAME=hmos_data on private tmp dir. */
    char blk[128] = {0};
    if (!find_hmos_data_block(blk, sizeof(blk))) {
        return -ENOENT;
    }
    snprintf(ctx->root, sizeof(ctx->root), "/dev/.hb_switch_mnt_%ld", (long)getpid());
    if (mkdir(ctx->root, 0700) != 0 && errno != EEXIST) {
        return -errno;
    }
    unsigned long flags = MS_NOSUID | MS_NODEV | (need_write ? 0ul : MS_RDONLY);
    if (mount(blk, ctx->root, "f2fs", flags, NULL) != 0) {
        int err = errno;
        (void)rmdir(ctx->root);
        ctx->root[0] = '\0';
        return -err;
    }
    ctx->mounted_here = true;
    return 0;
#else
    (void)need_write;
    return -ENOSYS;
#endif
}

static void release_hmos_root(hmos_root_ctx_t *ctx)
{
#ifdef __linux__
    if (ctx && ctx->mounted_here && ctx->root[0]) {
        sync();
        if (umount(ctx->root) != 0) {
            (void)umount2(ctx->root, MNT_DETACH);
        }
        (void)rmdir(ctx->root);
        ctx->mounted_here = false;
    }
#else
    (void)ctx;
#endif
}

static int trigger_clean_reboot(void)
{
    sync();
#ifdef __linux__
    static const char *const kRebootBins[] = {
        "/system/bin/reboot",
        "/sbin/reboot",
        "/bin/hb_reboot",
    };
    for (size_t i = 0; i < sizeof(kRebootBins) / sizeof(kRebootBins[0]); ++i) {
        struct stat st;
        if (stat(kRebootBins[i], &st) == 0 && (st.st_mode & 0111)) {
            pid_t pid = fork();
            if (pid == 0) {
                char *const argv_normal[] = { (char *)kRebootBins[i], NULL };
                char *const argv_hb[] = { (char *)kRebootBins[i], (char *)"normal", NULL };
                if (strstr(kRebootBins[i], "hb_reboot")) {
                    execv(kRebootBins[i], argv_hb);
                } else {
                    execv(kRebootBins[i], argv_normal);
                }
                _exit(127);
            }
            if (pid > 0) {
                int st_rc = 0;
                (void)waitpid(pid, &st_rc, 0);
                if (WIFEXITED(st_rc) && WEXITSTATUS(st_rc) == 0) {
                    return 0;
                }
            }
        }
    }
    if (reboot(RB_AUTOBOOT) == 0) {
        return 0;
    }
    return -errno;
#else
    return -ENOSYS;
#endif
}

static void usage(void)
{
    fprintf(stderr,
            "Usage:\n"
            "  hb_switch --status [--root <dir>] [--json]\n"
            "  hb_switch --set <harmony|android|menu> [--origin <tag>] [--root <dir>] [--reboot]\n"
            "  hb_switch --consume [--root <dir>]\n"
            "  hb_switch --clear [--root <dir>]\n");
}

int main(int argc, char **argv)
{
    enum { MODE_NONE = 0, MODE_STATUS, MODE_SET, MODE_CONSUME, MODE_CLEAR } mode = MODE_NONE;
    const char *root_arg = NULL;
    const char *target_arg = NULL;
    const char *origin_arg = NULL;
    bool do_reboot = false;
    bool json_out = false;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--status") == 0) {
            mode = MODE_STATUS;
        } else if (strcmp(argv[i], "--set") == 0 && i + 1 < argc) {
            mode = MODE_SET;
            target_arg = argv[++i];
        } else if (strcmp(argv[i], "--consume") == 0) {
            mode = MODE_CONSUME;
        } else if (strcmp(argv[i], "--clear") == 0) {
            mode = MODE_CLEAR;
        } else if (strcmp(argv[i], "--root") == 0 && i + 1 < argc) {
            root_arg = argv[++i];
        } else if (strcmp(argv[i], "--origin") == 0 && i + 1 < argc) {
            origin_arg = argv[++i];
        } else if (strcmp(argv[i], "--reboot") == 0) {
            do_reboot = true;
        } else if (strcmp(argv[i], "--json") == 0) {
            json_out = true;
        } else {
            usage();
            return 2;
        }
    }

    if (mode == MODE_NONE) {
        usage();
        return 2;
    }

    const char *cur_os = detect_os();
    if (!origin_arg) {
        origin_arg = (strcmp(cur_os, "android") == 0 || strcmp(cur_os, "harmony") == 0) ? cur_os : "cli";
    }

    if (mode == MODE_CONSUME) {
        hmos_root_ctx_t ctx;
        if (acquire_hmos_root(root_arg, true, &ctx) != 0) {
            puts("none");
            return 0;
        }
        hb_oneshot_record_t rec;
        int got = hb_oneshot_consume_file(ctx.root, &rec);
        release_hmos_root(&ctx);
        puts(got == 1 ? hb_target_to_str(rec.target) : "none");
        return 0;
    }

    if (mode == MODE_STATUS) {
        hmos_root_ctx_t ctx;
        int arc = acquire_hmos_root(root_arg, false, &ctx);
        hb_oneshot_record_t rec;
        memset(&rec, 0, sizeof(rec));
        int rrc = (arc == 0) ? hb_oneshot_read_file(ctx.root, &rec) : -1;
        release_hmos_root(&ctx);
        const char *pending = (rrc == 1) ? hb_target_to_str(rec.target) : "none";
        const char *orig = (rrc == 1) ? rec.origin : "";
        const char *state = (arc != 0) ? "unavailable" : (rrc == 1 ? "pending" : (rrc == 0 ? "idle" : "corrupt"));
        if (json_out) {
            printf("{\"os\":\"%s\",\"hmos_data\":%s,\"state\":\"%s\",\"pending_target\":\"%s\",\"origin\":\"%s\",\"crc32\":\"%08x\"}\n",
                   cur_os, arc == 0 ? "true" : "false", state, pending, orig, rrc == 1 ? rec.crc32 : 0u);
        } else {
            printf("os=%s hmos_data=%s state=%s pending=%s origin=%s\n",
                   cur_os, arc == 0 ? "ok" : "unavailable", state, pending, orig[0] ? orig : "none");
        }
        return (arc == 0) ? 0 : 1;
    }

    if (mode == MODE_CLEAR) {
        hmos_root_ctx_t ctx;
        int arc = acquire_hmos_root(root_arg, true, &ctx);
        if (arc != 0) {
            fprintf(stderr, "hb_switch: cannot access hmos_data (rc=%d)\n", arc);
            return 1;
        }
        int crc = hb_oneshot_clear_file(ctx.root);
        release_hmos_root(&ctx);
        if (crc != 0) {
            fprintf(stderr, "hb_switch: clear failed (rc=%d)\n", crc);
            return 1;
        }
        puts(json_out ? "{\"ok\":true,\"action\":\"clear\"}" : "hb_switch: cleared");
        return 0;
    }

    if (mode == MODE_SET) {
        hb_oneshot_target_t t = hb_target_from_str(target_arg);
        if (t == HB_TARGET_NONE) {
            fprintf(stderr, "hb_switch: invalid target '%s' (expected harmony|android|menu)\n",
                    target_arg ? target_arg : "");
            return 2;
        }
        if (!hb_origin_valid(origin_arg)) {
            fprintf(stderr, "hb_switch: invalid origin '%s'\n", origin_arg);
            return 2;
        }
        hmos_root_ctx_t ctx;
        int arc = acquire_hmos_root(root_arg, true, &ctx);
        if (arc != 0) {
            fprintf(stderr, "hb_switch: cannot mount/open hmos_data (rc=%d)\n", arc);
            return 1;
        }
        int wrc = hb_oneshot_write_file(ctx.root, t, origin_arg);
        hb_oneshot_record_t check_rec;
        int rrc = (wrc == 0) ? hb_oneshot_read_file(ctx.root, &check_rec) : -1;
        release_hmos_root(&ctx);
        if (wrc != 0 || rrc != 1 || check_rec.target != t) {
            fprintf(stderr, "hb_switch: atomic write/verify failed (wrc=%d rrc=%d)\n", wrc, rrc);
            return 1;
        }
        if (json_out) {
            printf("{\"ok\":true,\"action\":\"set\",\"target\":\"%s\",\"origin\":\"%s\",\"crc32\":\"%08x\",\"reboot\":%s}\n",
                   hb_target_to_str(t), origin_arg, check_rec.crc32, do_reboot ? "true" : "false");
        } else {
            printf("hb_switch: armed target=%s origin=%s crc32=%08x\n",
                   hb_target_to_str(t), origin_arg, check_rec.crc32);
        }
        fflush(stdout);
        if (do_reboot) {
            int rb_rc = trigger_clean_reboot();
            if (rb_rc != 0) {
                fprintf(stderr, "hb_switch: reboot failed (rc=%d); token remains armed for next reboot\n", rb_rc);
                return 3;
            }
        }
        return 0;
    }

    return 2;
}

#else /* HOST_TEST */

#include <assert.h>

static void run_host_tests(void)
{
    char tmpl[] = "/tmp/hb_switch_test_XXXXXX";
    char *root = mkdtemp(tmpl);
    assert(root != NULL);

    /* 1. Deterministic CRC32 vector parity check (standard IEEE 802.3 "123456789" == 0xCBF43926) */
    assert(hb_oneshot_crc32((const uint8_t *)"123456789", 9) == 0xCBF43926u);

    /* 2. Format & parse golden vectors */
    char buf[HB_ONESHOT_MAX_BYTES + 1];
    int n = hb_oneshot_format(HB_TARGET_HARMONY, "android", buf, sizeof(buf));
    assert(n > 0 && n < (int)HB_ONESHOT_MAX_BYTES);
    hb_oneshot_record_t rec;
    assert(hb_oneshot_parse(buf, (size_t)n, &rec) == 0);
    assert(rec.target == HB_TARGET_HARMONY);
    assert(strcmp(rec.origin, "android") == 0);

    /* 3. Flip 1 bit -> CRC mismatch rejected */
    char bad[HB_ONESHOT_MAX_BYTES + 1];
    memcpy(bad, buf, (size_t)n + 1);
    bad[0] = 'M';
    assert(hb_oneshot_parse(bad, (size_t)n, &rec) == -6);

    /* 4. Reject unknown target / invalid origin / oversized / embedded NUL */
    assert(hb_oneshot_format(HB_TARGET_NONE, "android", buf, sizeof(buf)) < 0);
    assert(hb_oneshot_format(HB_TARGET_ANDROID, "bad/origin", buf, sizeof(buf)) < 0);
    assert(hb_oneshot_format(HB_TARGET_ANDROID, "UPPER", buf, sizeof(buf)) < 0);
    assert(hb_oneshot_parse("magic=HBO1\0target=harmony\n", 26, &rec) == -2);

    /* 5. Absent file read & consume return 0 cleanly */
    assert(hb_oneshot_read_file(root, &rec) == 0);
    assert(hb_oneshot_consume_file(root, &rec) == 0);

    /* 6. Atomic write -> read -> consume-once -> second consume returns 0 (zero bootloop!) */
    assert(hb_oneshot_write_file(root, HB_TARGET_HARMONY, "qs_tile") == 0);
    assert(hb_oneshot_read_file(root, &rec) == 1);
    assert(rec.target == HB_TARGET_HARMONY && strcmp(rec.origin, "qs_tile") == 0);
    assert(hb_oneshot_consume_file(root, &rec) == 1);
    assert(rec.target == HB_TARGET_HARMONY && strcmp(rec.origin, "qs_tile") == 0);
    assert(hb_oneshot_read_file(root, &rec) == 0);
    assert(hb_oneshot_consume_file(root, &rec) == 0);

    /* 7. Write android & menu targets + clear */
    assert(hb_oneshot_write_file(root, HB_TARGET_ANDROID, "harmony") == 0);
    assert(hb_oneshot_read_file(root, &rec) == 1 && rec.target == HB_TARGET_ANDROID);
    assert(hb_oneshot_clear_file(root) == 0);
    assert(hb_oneshot_read_file(root, &rec) == 0);
    assert(hb_oneshot_clear_file(root) == 0); /* idempotent */

    /* 8. Corrupt file on disk is rejected by read AND atomically deleted by consume */
    char fpath[512];
    snprintf(fpath, sizeof(fpath), "%s/" HB_ONESHOT_REL_FILE, root);
    FILE *fp = fopen(fpath, "wb");
    assert(fp != NULL);
    fputs("magic=HBO1\ntarget=harmony\norigin=cli\ncrc32=deadbeef\n", fp);
    fclose(fp);
    assert(hb_oneshot_read_file(root, &rec) < 0);
    assert(hb_oneshot_consume_file(root, &rec) == 0);
    struct stat st;
    assert(lstat(fpath, &st) != 0 && errno == ENOENT);

    /* 9. Symlink at next_boot is rejected by read AND unlinked by consume */
    assert(symlink("/etc/passwd", fpath) == 0);
    assert(hb_oneshot_read_file(root, &rec) < 0);
    assert(hb_oneshot_consume_file(root, &rec) == 0);
    assert(lstat(fpath, &st) != 0 && errno == ENOENT);

    /* 10. Oversized file (>256B) is rejected by read AND unlinked by consume */
    fp = fopen(fpath, "wb");
    assert(fp != NULL);
    for (int i = 0; i < 400; ++i) fputc('A', fp);
    fclose(fp);
    assert(hb_oneshot_read_file(root, &rec) < 0);
    assert(hb_oneshot_consume_file(root, &rec) == 0);
    assert(lstat(fpath, &st) != 0 && errno == ENOENT);

    /* Cleanup temp directory */
    char d1[512], d2[512];
    snprintf(d1, sizeof(d1), "%s/" HB_ONESHOT_REL_DIR, root);
    snprintf(d2, sizeof(d2), "%s/vendor", root);
    rmdir(d1);
    rmdir(d2);
    rmdir(root);

    printf("HB_SWITCH_HOST_TESTS_PASS (10/10 cases)\n");
}

int main(void)
{
    run_host_tests();
    return 0;
}

#endif /* HOST_TEST */
