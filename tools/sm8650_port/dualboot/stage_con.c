// SPDX-License-Identifier: Apache-2.0
// Minimal static ARM64 pre-switch_root helper for v40r7:
// Sets or copies security.selinux xattrs onto RAM-only tmpfs staged overlays
// and SM8650 device nodes under /root/ before security_load_policy.
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/xattr.h>
#include <unistd.h>

static int valid_context(const char *s, size_t n)
{
    static const char prefix[] = "u:object_r:";
    const size_t plen = sizeof(prefix) - 1;
    if (n < plen + 4 || n > 128)
        return 0;
    if (memcmp(s, prefix, plen) != 0)
        return 0;
    if (memcmp(s + n - 3, ":s0", 3) != 0)
        return 0;
    for (size_t i = plen; i < n - 3; i++) {
        char c = s[i];
        int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') || c == '_';
        if (!ok)
            return 0;
    }
    return 1;
}

static int valid_path(const char *p)
{
    return p && strncmp(p, "/root/", 6) == 0 && !strstr(p, "..");
}

static int apply_and_verify(const char *target, const char *ctx, size_t len)
{
    char actual[256];
    if (lsetxattr(target, "security.selinux", ctx, len, 0) != 0) {
        dprintf(2, "stage_con lsetxattr failed errno=%d\n", errno);
        return 1;
    }
    ssize_t got = lgetxattr(target, "security.selinux", actual, sizeof(actual));
    if (got != (ssize_t)len || memcmp(actual, ctx, len) != 0) {
        dprintf(2, "stage_con readback mismatch got=%zd want=%zu\n", got, len);
        return 1;
    }
    return 0;
}

int main(int argc, char **argv)
{
    if (getuid() != 0 || argc != 4)
        return 2;
    if (!strcmp(argv[1], "--setcon")) {
        const char *ctx = argv[2];
        const char *dst = argv[3];
        size_t len = strlen(ctx);
        if (!valid_context(ctx, len) || !valid_path(dst))
            return 2;
        return apply_and_verify(dst, ctx, len);
    }
    if (!strcmp(argv[1], "--copycon")) {
        const char *ref = argv[2];
        const char *dst = argv[3];
        char buf[256];
        if (!valid_path(ref) || !valid_path(dst))
            return 2;
        ssize_t n = lgetxattr(ref, "security.selinux", buf, sizeof(buf));
        if (n <= 0)
            return 3;
        while (n > 0 && buf[n - 1] == '\0')
            n--;
        if (!valid_context(buf, (size_t)n))
            return 4;
        return apply_and_verify(dst, buf, (size_t)n);
    }
    return 2;
}
