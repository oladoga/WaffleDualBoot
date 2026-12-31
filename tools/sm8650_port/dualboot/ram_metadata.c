// SPDX-License-Identifier: Apache-2.0
// Run before switching root. /root/data hides a new tmpfs directory, so the
// authoritative metadata must come from /sys_ro/data on the system EROFS.
#include "ram_metadata.h"
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef HOA_TEST_METADATA
#include <linux/magic.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <sys/sysmacros.h>
#include <sys/xattr.h>
#endif

static int valid_owner(const struct stat *st)
{
    return S_ISDIR(st->st_mode) && (st->st_mode & 07777) == 0771 &&
           st->st_uid == 1000 && st->st_gid == 1000;
}

static int copy_and_verify(int src, int dst, dev_t expected_loop)
{
    const char *attr = "security.selinux";
    char label[256], actual[sizeof(label)];
    struct statfs from, to;
    struct stat s, d;
    if (fstatfs(src, &from) || fstatfs(dst, &to) ||
        fstat(src, &s) || fstat(dst, &d)) return -1;

    if (from.f_type != EROFS_SUPER_MAGIC_V1 || !(from.f_flags & ST_RDONLY) ||
        !valid_owner(&s) || to.f_type != F2FS_SUPER_MAGIC ||
        (to.f_flags & (ST_RDONLY | ST_NOSUID | ST_NODEV)) != (ST_NOSUID | ST_NODEV) ||
        !S_ISDIR(d.st_mode) || d.st_ino != 3 || d.st_dev != expected_loop ||
        major(expected_loop) != 7 || s.st_dev == d.st_dev) {
        errno = EINVAL;
        return -1;
    }
    ssize_t len = fgetxattr(src, attr, label, sizeof(label));
    if (len < 0) return -1;
    // The reviewed donor stores 23 bytes without a trailing NUL. Never
    // substitute a literal label or derive a label from the tmpfs mountpoint.
    if (len != 23 || memchr(label, 0, (size_t)len)) {
        errno = EINVAL;
        return -1;
    }
    if (fchown(dst, s.st_uid, s.st_gid) || fchmod(dst, s.st_mode & 07777) ||
        fsetxattr(dst, attr, label, (size_t)len, 0) || fstat(dst, &d)) return -1;
    ssize_t n = fgetxattr(dst, attr, actual, sizeof(actual));
    if (n < 0) return -1;
    if (!valid_owner(&d) || d.st_dev != expected_loop || d.st_ino != 3 ||
        n != len || memcmp(label, actual, (size_t)len)) {
        errno = EIO;
        return -1;
    }
    return 0;
}

int restore_ram_metadata(dev_t expected_loop)
{
    const int flags = O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC;
    int src = open("/sys_ro/data", flags);
    if (src < 0) return -1;
    int dst = open("/root/data", flags);
    int rc = dst < 0 ? -1 : copy_and_verify(src, dst, expected_loop);
    int saved = errno;
    if (dst >= 0) close(dst);
    close(src);
    errno = saved;
    return rc;
}
