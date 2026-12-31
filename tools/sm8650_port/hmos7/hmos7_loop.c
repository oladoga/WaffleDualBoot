// SPDX-License-Identifier: Apache-2.0
/* Minimal static ARM64 helper for HarmonyOS 7 boot:
 *   1. hmos7_loop <loop_idx 10..15> <ro_file_path>  -- attach RO loop device
 *   2. hmos7_loop --rbind <src> <dst>               -- recursive bind-mount (MS_BIND | MS_REC)
 *   3. hmos7_loop --protect <path>                  -- set FS_IMMUTABLE_FL on RO image/dir
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <linux/loop.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

static int set_immutable(const char *path) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        perror("open protect");
        return 1;
    }
    int flags = 0;
    if (ioctl(fd, FS_IOC_GETFLAGS, &flags) != 0) {
        perror("FS_IOC_GETFLAGS");
        close(fd);
        return 1;
    }
    if ((flags & FS_IMMUTABLE_FL) == 0) {
        flags |= FS_IMMUTABLE_FL;
        if (ioctl(fd, FS_IOC_SETFLAGS, &flags) != 0) {
            perror("FS_IOC_SETFLAGS");
            close(fd);
            return 1;
        }
    }
    close(fd);
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 4 && strcmp(argv[1], "--rbind") == 0) {
        if (mount(argv[2], argv[3], NULL, MS_BIND | MS_REC, NULL) != 0) {
            perror("mount --rbind");
            return 1;
        }
        return 0;
    }
    if (argc == 3 && strcmp(argv[1], "--protect") == 0) {
        return set_immutable(argv[2]);
    }
    if (argc != 3) {
        fprintf(stderr, "usage: hmos7_loop <idx> <file> | --rbind <src> <dst> | --protect <path>\n");
        return 2;
    }
    int idx = atoi(argv[1]);
    if (idx < 0 || idx > 63) {
        fprintf(stderr, "bad loop idx: %d\n", idx);
        return 2;
    }
    char lpath[64];
    snprintf(lpath, sizeof(lpath), "/dev/loop%d", idx);
    struct stat st;
    if (stat(lpath, &st) != 0) {
        if (mknod(lpath, S_IFBLK | 0600, makedev(7, (unsigned)idx)) != 0 && errno != EEXIST) {
            perror("mknod");
            return 1;
        }
    }
    int ffd = open(argv[2], O_RDONLY | O_CLOEXEC);
    if (ffd < 0) {
        perror("open backing file");
        return 1;
    }
    int lfd = open(lpath, O_RDWR | O_CLOEXEC);
    if (lfd < 0) {
        lfd = open(lpath, O_RDONLY | O_CLOEXEC);
    }
    if (lfd < 0) {
        perror("open loop");
        close(ffd);
        return 1;
    }
    (void)ioctl(lfd, LOOP_CLR_FD, 0);
    if (ioctl(lfd, LOOP_SET_FD, ffd) != 0) {
        perror("LOOP_SET_FD");
        close(lfd);
        close(ffd);
        return 1;
    }
    struct loop_info64 info;
    memset(&info, 0, sizeof(info));
    info.lo_flags = LO_FLAGS_READ_ONLY;
    snprintf((char *)info.lo_file_name, sizeof(info.lo_file_name), "%s", argv[2]);
    if (ioctl(lfd, LOOP_SET_STATUS64, &info) != 0) {
        perror("LOOP_SET_STATUS64");
        (void)ioctl(lfd, LOOP_CLR_FD, 0);
        close(lfd);
        close(ffd);
        return 1;
    }
    close(lfd);
    close(ffd);
    printf("%s\n", lpath);
    return 0;
}
