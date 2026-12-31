// SPDX-License-Identifier: Apache-2.0
// No user-supplied mount paths. Expands a blank sparse 32 MiB ext4 seed into
// an anonymous RAM-only memfd loop mounted at /root/tmp/.hoa_xattr so staged
// bind-mount overlays live on SECURITY_FS_USE_XATTR (ext4) rather than tmpfs
// (SECURITY_FS_USE_TRANS), preserving exact pre-policy security.selinux xattrs
// across HarmonyOS init's security_load_policy().
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/loop.h>
#include <linux/magic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/sysmacros.h>
#include <sys/xattr.h>
#include <unistd.h>

#define BLOCK 4096U
#define SIZE (32ULL * 1024 * 1024)
#define MOUNTPOINT "/root/tmp/.hoa_xattr"
#define CHECK(x) do { if (!(x)) { dprintf(2, "hoa_ram_xattr line=%d errno=%d\n", __LINE__, errno); return 1; } } while (0)

static int read_loop_dev(int idx, unsigned *ma, unsigned *mi)
{
    char sysp[64], buf[32];
    snprintf(sysp, sizeof(sysp), "/sys/block/loop%d/dev", idx);
    int fd = open(sysp, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0)
        return -1;
    buf[n] = '\0';
    if (sscanf(buf, "%u:%u", ma, mi) != 2)
        return -1;
    return (*ma == 7 && *mi < 1048576U) ? 0 : -1;
}

static int verified_node(const char *path, mode_t type, unsigned ma, unsigned mi)
{
    if (mknod(path, type | 0600, makedev(ma, mi)) != 0)
        return -1;
    int fd = open(path, O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    struct stat st;
    if (fd < 0 || fstat(fd, &st) || (st.st_mode & S_IFMT) != type || st.st_rdev != makedev(ma, mi)) {
        if (fd >= 0)
            close(fd);
        return -1;
    }
    return fd;
}

static int do_getcon(const char *path)
{
    if (getuid() != 0 || !path || path[0] != '/' || strstr(path, ".."))
        return 2;
    char buf[256];
    ssize_t n = lgetxattr(path, "security.selinux", buf, sizeof(buf) - 1);
    if (n <= 0) {
        dprintf(1, "ERR_%d\n", errno);
        return 1;
    }
    while (n > 0 && buf[n - 1] == '\0')
        n--;
    buf[n] = '\0';
    dprintf(1, "%s\n", buf);
    return 0;
}

static int patch_ro_str(const char *src, const char *dst,
                        const char *old_s, const char *new_s)
{
    CHECK(getppid() == 1 && getuid() == 0 && getenv("HOA_V40") && !strcmp(getenv("HOA_V40"), "ram-only"));
    size_t old_n = strlen(old_s) + 1;
    size_t new_n = strlen(new_s) + 1;
    CHECK(new_n <= old_n);
    int fd = open(src, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    CHECK(fd >= 0);
    struct stat st;
    CHECK(fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size >= 64 && st.st_size <= 4 * 1024 * 1024);
    size_t sz = (size_t)st.st_size;
    unsigned char *buf = malloc(sz);
    CHECK(buf != NULL);
    size_t got = 0;
    while (got < sz) {
        ssize_t r = read(fd, buf + got, sz - got);
        CHECK(r > 0);
        got += (size_t)r;
    }
    close(fd);
    CHECK(buf[0] == 0x7f && buf[1] == 'E' && buf[2] == 'L' && buf[3] == 'F');
    size_t hits = 0, pos = 0;
    for (size_t i = 0; i + old_n <= sz; i++) {
        if (memcmp(buf + i, old_s, old_n) == 0) {
            hits++;
            pos = i;
        }
    }
    CHECK(hits == 1);
    memcpy(buf + pos, new_s, new_n);
    if (old_n > new_n)
        memset(buf + pos + new_n, 0, old_n - new_n);
    int out = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0644);
    CHECK(out >= 0);
    size_t put = 0;
    while (put < sz) {
        ssize_t w = write(out, buf + put, sz - put);
        CHECK(w > 0);
        put += (size_t)w;
    }
    CHECK(fstat(out, &st) == 0 && (size_t)st.st_size == sz);
    CHECK(fchmod(out, 0755) == 0);
    close(out);
    free(buf);
    return 0;
}

static int do_finalize(void)
{
    CHECK(getppid() == 1 && getuid() == 0 && getenv("HOA_V40") && !strcmp(getenv("HOA_V40"), "ram-only"));
    struct statfs fs;
    CHECK(statfs(MOUNTPOINT, &fs) == 0 && fs.f_type == EXT4_SUPER_MAGIC);
    sync();
    CHECK(mount(NULL, MOUNTPOINT, NULL, MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOATIME, NULL) == 0);
    CHECK(umount2(MOUNTPOINT, MNT_DETACH) == 0);
    (void)rmdir(MOUNTPOINT);
    dprintf(2, "hoa_ram_xattr finalized=ro_detached\n");
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 4 && !strcmp(argv[1], "--patch-egl"))
        return patch_ro_str(argv[2], argv[3],
                            "/system/lib64/libhybris",
                            "/chip_prod/lib64/hybris");
    if (argc == 4 && !strcmp(argv[1], "--patch-libq"))
        return patch_ro_str(argv[2], argv[3],
                            "/android/vendor/lib64:/android/vendor/lib64/hw:/android/system/lib64:/android/odm/lib64:/apex/com.android.vndk.v34/lib64:/apex/com.android.i18n/lib64",
                            "/android/vendor/lib64/egl:/android/vendor/lib64/hw:/android/vendor/lib64:/apex/com.android.vndk.v34/lib64:/apex/com.android.i18n/lib64");
    if (argc == 3 && !strcmp(argv[1], "--getcon"))
        return do_getcon(argv[2]);
    if (argc == 2 && !strcmp(argv[1], "--finalize"))
        return do_finalize();
    CHECK(argc == 1);
    CHECK(getppid() == 1 && getuid() == 0 && getenv("HOA_V40") && !strcmp(getenv("HOA_V40"), "ram-only"));

    int seed = open("/hoa_xattr.pages", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    CHECK(seed >= 0);
    uint32_t head[3];
    struct stat st;
    CHECK(fstat(seed, &st) == 0 && S_ISREG(st.st_mode));
    CHECK(read(seed, head, sizeof(head)) == (ssize_t)sizeof(head));
    CHECK(head[0] == 0x34304f48U && head[1] == SIZE / BLOCK && head[2] >= 2 && head[2] <= 64);
    CHECK((uint64_t)st.st_size == sizeof(head) + (uint64_t)head[2] * (BLOCK + 4));

    int mem = memfd_create("hoa-v40-xattr", MFD_CLOEXEC);
    struct statfs fs;
    CHECK(mem >= 0 && fstatfs(mem, &fs) == 0 && fs.f_type == TMPFS_MAGIC);
    CHECK(ftruncate(mem, SIZE) == 0);
    uint32_t prev = 0;
    for (uint32_t i = 0; i < head[2]; i++) {
        uint32_t index;
        uint8_t block[BLOCK];
        CHECK(read(seed, &index, sizeof(index)) == (ssize_t)sizeof(index));
        CHECK(index < SIZE / BLOCK && (i == 0 ? index == 0 : index > prev));
        CHECK(read(seed, block, sizeof(block)) == (ssize_t)sizeof(block));
        if (i == 0) {
            uint16_t magic = (uint16_t)block[1024 + 56] | ((uint16_t)block[1024 + 57] << 8);
            CHECK(magic == 0xef53U);
        }
        CHECK(pwrite(mem, block, sizeof(block), (off_t)index * BLOCK) == (ssize_t)sizeof(block));
        prev = index;
    }
    close(seed);

    int ctl = verified_node("/dev/.hoa40-xctl", S_IFCHR, 10, 237);
    CHECK(ctl >= 0);
    int idx = ioctl(ctl, LOOP_CTL_GET_FREE);
    CHECK(idx >= 0 && idx < 4096);
    close(ctl);
    unlink("/dev/.hoa40-xctl");

    unsigned ma = 0, mi = 0;
    CHECK(read_loop_dev(idx, &ma, &mi) == 0);
    char path[64];
    snprintf(path, sizeof(path), "/dev/hoa40-xattr%d", idx);
    int loop = verified_node(path, S_IFBLK, ma, mi);
    CHECK(loop >= 0);

    struct loop_config config = {0};
    config.fd = (uint32_t)mem;
    config.block_size = 512;
    config.info.lo_flags = LO_FLAGS_AUTOCLEAR;
    CHECK(ioctl(loop, LOOP_CONFIGURE, &config) == 0);
    struct loop_info64 info = {0};
    CHECK(ioctl(loop, LOOP_GET_STATUS64, &info) == 0 && fstat(mem, &st) == 0 &&
          info.lo_inode == st.st_ino && info.lo_number == (unsigned)idx &&
          (info.lo_flags & LO_FLAGS_AUTOCLEAR));

    if (mkdir(MOUNTPOINT, 0755) != 0 && errno != EEXIST) {
        dprintf(2, "hoa_ram_xattr mkdir errno=%d\n", errno);
        return 1;
    }
    const unsigned long flags = MS_NOSUID | MS_NODEV | MS_NOATIME;
    CHECK(mount(path, MOUNTPOINT, "ext4", flags, NULL) == 0);
    CHECK(stat(MOUNTPOINT, &st) == 0 && st.st_dev == makedev(ma, mi));
    CHECK(statfs(MOUNTPOINT, &fs) == 0 && fs.f_type == EXT4_SUPER_MAGIC &&
          (uint64_t)fs.f_bavail * (uint64_t)fs.f_bsize > 16ULL * 1024 * 1024);
    (void)chmod(MOUNTPOINT, 0755);
    (void)rmdir(MOUNTPOINT "/lost+found");
    close(mem);
    close(loop);
    dprintf(2, "hoa_ram_xattr loop=%d dev=%u:%u backing=memfd bytes=%llu\n", idx, ma, mi, SIZE);
    return 0;
}
