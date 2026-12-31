// SPDX-License-Identifier: Apache-2.0
/*
 * hmos_data_meta.c — Non-destructive root metadata guard for persistent UFS
 * HarmonyOS /data (sda15 / PARTNAME=hmos_data, native 4 KiB F2FS).
 *
 * Mirrors ram_metadata.c's safety contract for real UFS block devices:
 *   - Authoritative uid/gid/mode/security.selinux come ONLY from RO EROFS
 *     /sys_ro/data (1000:1000, 0771, 23-byte u:object_r:data_file:s0).
 *   - Verifies /root/data is mounted RW (nosuid, nodev) on real F2FS
 *     (F2FS_SUPER_MAGIC), root inode == 3, and major(st_dev) != 7 (rejects
 *     RAM loop devices).
 *   - Preserves existing valid metadata across reboots; initializes missing
 *     metadata on first boot after fresh format and reads back to verify.
 *   - Strictly zero formatting or destructive operations.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/magic.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <sys/sysmacros.h>
#include <sys/xattr.h>
#include <unistd.h>

#ifndef EROFS_SUPER_MAGIC_V1
#define EROFS_SUPER_MAGIC_V1 0xE0F5E1E2
#endif
#ifndef F2FS_SUPER_MAGIC
#define F2FS_SUPER_MAGIC 0xF2F52010
#endif

static int valid_owner(const struct stat *st)
{
    return S_ISDIR(st->st_mode) && (st->st_mode & 07777) == 0771 &&
           st->st_uid == 1000 && st->st_gid == 1000;
}

int main(void)
{
    const char *attr = "security.selinux";
    const int flags = O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC;
    int src = open("/sys_ro/data", flags);
    if (src < 0) {
        fprintf(stderr, "hmos_data_meta: open(/sys_ro/data): %s\n", strerror(errno));
        return 1;
    }
    int dst = open("/root/data", flags);
    if (dst < 0) {
        fprintf(stderr, "hmos_data_meta: open(/root/data): %s\n", strerror(errno));
        close(src);
        return 2;
    }

    struct statfs from, to;
    struct stat s, d;
    if (fstatfs(src, &from) || fstatfs(dst, &to) || fstat(src, &s) || fstat(dst, &d)) {
        fprintf(stderr, "hmos_data_meta: stat/statfs failed: %s\n", strerror(errno));
        close(dst);
        close(src);
        return 3;
    }

    if ((unsigned long)from.f_type != (unsigned long)EROFS_SUPER_MAGIC_V1 ||
        !(from.f_flags & ST_RDONLY) || !valid_owner(&s)) {
        fprintf(stderr, "hmos_data_meta: invalid /sys_ro/data source\n");
        close(dst);
        close(src);
        return 4;
    }
    if ((unsigned long)to.f_type != (unsigned long)F2FS_SUPER_MAGIC ||
        (to.f_flags & (ST_RDONLY | ST_NOSUID | ST_NODEV)) != (ST_NOSUID | ST_NODEV) ||
        !S_ISDIR(d.st_mode) || d.st_ino != 3 || major(d.st_dev) == 7 ||
        s.st_dev == d.st_dev) {
        fprintf(stderr, "hmos_data_meta: invalid /root/data target type=0x%lx flags=0x%lx dev=%u:%u ino=%lu\n",
                (unsigned long)to.f_type, (unsigned long)to.f_flags,
                major(d.st_dev), minor(d.st_dev), (unsigned long)d.st_ino);
        close(dst);
        close(src);
        return 5;
    }

    char label[256], actual[256];
    ssize_t len = fgetxattr(src, attr, label, sizeof(label));
    if (len != 23 || memchr(label, 0, (size_t)len)) {
        fprintf(stderr, "hmos_data_meta: unexpected /sys_ro/data selinux xattr len=%zd\n", len);
        close(dst);
        close(src);
        return 6;
    }

    ssize_t cur = fgetxattr(dst, attr, actual, sizeof(actual));
    if (valid_owner(&d) && cur == len && memcmp(label, actual, (size_t)len) == 0) {
        printf("HMOS_DATA_META_OK status=preserved dev=%u:%u\n",
               major(d.st_dev), minor(d.st_dev));
        close(dst);
        close(src);
        return 0;
    }

    if (fchown(dst, s.st_uid, s.st_gid) || fchmod(dst, s.st_mode & 07777) ||
        fsetxattr(dst, attr, label, (size_t)len, 0) || fstat(dst, &d)) {
        fprintf(stderr, "hmos_data_meta: apply metadata failed: %s\n", strerror(errno));
        close(dst);
        close(src);
        return 7;
    }
    ssize_t n = fgetxattr(dst, attr, actual, sizeof(actual));
    if (!valid_owner(&d) || d.st_ino != 3 || major(d.st_dev) == 7 ||
        n != len || memcmp(label, actual, (size_t)len) != 0) {
        fprintf(stderr, "hmos_data_meta: readback verification failed\n");
        close(dst);
        close(src);
        return 8;
    }

    printf("HMOS_DATA_META_OK status=initialized dev=%u:%u\n",
           major(d.st_dev), minor(d.st_dev));
    close(dst);
    close(src);
    return 0;
}
