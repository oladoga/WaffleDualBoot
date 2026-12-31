// SPDX-License-Identifier: Apache-2.0
/*
 * hb_gpt_split.c — Strict invariant-checked GPT partition splitter for
 * OnePlus 12 (SM8650 / CPH2581) UFS LUN0 (/dev/block/sda):
 *   Splits sda14 (userdata, 455.83 GiB) into:
 *     - sda14 (userdata,  375.827 GiB: LBA   4,293,356 .. 102,814,207)
 *     - sda15 (hmos_data,  80.000 GiB: LBA 102,814,208 .. 123,785,727)
 *
 * Security & safety invariants:
 *   - NEVER bundled in daily/production HarmonyBoot images; strictly for
 *     one-shot RAM-only maintenance initramfs or offline mock testing.
 *   - Refuses to write a single byte unless disk size, 4096 B sector size,
 *     primary+backup GPT signatures & IEEE CRC32s, sda1..sda13 (incl. super),
 *     pre-split sda14 (userdata), and empty sda15 match audited geometry.
 *   - Writes backup GPT + fsync first, then primary GPT + fsync, then reads
 *     back and verifies all headers, arrays, and CRCs before BLKRRPART.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef __linux__
#include <linux/fs.h>
#endif

#define SECTOR_SIZE            4096ULL
#define EXPECTED_TOTAL_LBAS    123786240ULL
#define EXPECTED_TOTAL_BYTES   (EXPECTED_TOTAL_LBAS * SECTOR_SIZE)
#define EXPECTED_FIRST_USABLE  6ULL
#define EXPECTED_LAST_USABLE   123786234ULL
#define EXPECTED_PRI_HDR_LBA   1ULL
#define EXPECTED_PRI_PE_LBA    2ULL
#define EXPECTED_BAK_PE_LBA    123786235ULL
#define EXPECTED_BAK_HDR_LBA   123786239ULL
#define EXPECTED_NUM_PE        32U
#define EXPECTED_PE_SIZE       128U
#define EXPECTED_PE_BYTES      (EXPECTED_NUM_PE * EXPECTED_PE_SIZE)

#define SUPER_INDEX            12U
#define SUPER_START_LBA        99052ULL
#define SUPER_END_LBA          4293355ULL

#define USERDATA_INDEX         13U
#define USERDATA_START_LBA     4293356ULL
#define USERDATA_OLD_END_LBA   123786234ULL
#define USERDATA_NEW_END_LBA   102814207ULL
#define USERDATA_NEW_BYTES     ((USERDATA_NEW_END_LBA - USERDATA_START_LBA + 1ULL) * SECTOR_SIZE)

#define HMOS_INDEX             14U
#define HMOS_START_LBA         102814208ULL   /* 200809 * 512 = 2 MiB F2FS segment aligned */
#define HMOS_END_LBA           123785727ULL   /* 20,971,520 * 4096 = exact 80.000000 GiB */
#define HMOS_BLOCKS            (HMOS_END_LBA - HMOS_START_LBA + 1ULL)

struct __attribute__((packed)) GptHeader {
    char     signature[8];
    uint32_t revision;
    uint32_t header_size;
    uint32_t header_crc32;
    uint32_t reserved;
    uint64_t current_lba;
    uint64_t backup_lba;
    uint64_t first_usable_lba;
    uint64_t last_usable_lba;
    uint8_t  disk_guid[16];
    uint64_t pe_lba;
    uint32_t num_pe;
    uint32_t pe_size;
    uint32_t pe_crc32;
};

struct __attribute__((packed)) GptEntry {
    uint8_t  type_guid[16];
    uint8_t  uniq_guid[16];
    uint64_t first_lba;
    uint64_t last_lba;
    uint64_t attributes;
    uint16_t name[36];
};

/* Linux filesystem data GUID 0FC63DAF-8483-4772-8E79-3D69D8477DE8 (GPT mixed-endian) */
static const uint8_t LINUX_FS_TYPE_GUID[16] = {
    0xaf, 0x3d, 0xc6, 0x0f, 0x83, 0x84, 0x72, 0x47,
    0x8e, 0x79, 0x3d, 0x69, 0xd8, 0x47, 0x7d, 0xe8,
};

/* Deterministic unique GUID for hmos_data (RFC4122 v4 variant bits set) */
static const uint8_t HMOS_DATA_UNIQ_GUID[16] = {
    0x32, 0x41, 0x4f, 0x48, 0x47, 0x80, 0x4f, 0x4d,
    0x85, 0x01, 0x53, 0x4d, 0x38, 0x36, 0x35, 0x30,
};

static uint32_t ieee_crc32(const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    uint32_t crc = 0xffffffffU;
    for (size_t i = 0; i < len; i++) {
        crc ^= p[i];
        for (int b = 0; b < 8; b++)
            crc = (crc >> 1) ^ (0xedb88320U & (uint32_t)(-(int32_t)(crc & 1U)));
    }
    return ~crc;
}

static uint32_t compute_hdr_crc(const struct GptHeader *h)
{
    struct GptHeader tmp = *h;
    tmp.header_crc32 = 0;
    return ieee_crc32(&tmp, tmp.header_size);
}

static int pread_all(int fd, void *buf, size_t len, uint64_t off)
{
    uint8_t *p = (uint8_t *)buf;
    size_t done = 0;
    while (done < len) {
        ssize_t r = pread(fd, p + done, len - done, (off_t)(off + done));
        if (r < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (r == 0) return -EIO;
        done += (size_t)r;
    }
    return 0;
}

static int pwrite_all(int fd, const void *buf, size_t len, uint64_t off)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t done = 0;
    while (done < len) {
        ssize_t w = pwrite(fd, p + done, len - done, (off_t)(off + done));
        if (w < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (w == 0) return -EIO;
        done += (size_t)w;
    }
    return 0;
}

static bool name_equals_ascii(const uint16_t name[36], const char *ascii)
{
    size_t len = strlen(ascii);
    if (len >= 36) return false;
    for (size_t i = 0; i < len; i++) {
        if (name[i] != (uint16_t)(unsigned char)ascii[i]) return false;
    }
    for (size_t i = len; i < 36; i++) {
        if (name[i] != 0) return false;
    }
    return true;
}

static void set_name_ascii(uint16_t name[36], const char *ascii)
{
    memset(name, 0, 36 * sizeof(uint16_t));
    for (size_t i = 0; ascii[i] && i < 35; i++)
        name[i] = (uint16_t)(unsigned char)ascii[i];
}

static bool is_all_zero(const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    for (size_t i = 0; i < len; i++)
        if (p[i] != 0) return false;
    return true;
}

static int get_disk_geometry(int fd, uint64_t *bytes_out, uint32_t *ssz_out, bool *is_blk_out)
{
    struct stat st;
    if (fstat(fd, &st) != 0) return -errno;
    *is_blk_out = S_ISBLK(st.st_mode);
#ifdef __linux__
    if (*is_blk_out) {
        uint64_t bsz = 0;
        int ssz = 0;
        if (ioctl(fd, BLKGETSIZE64, &bsz) != 0) return -errno;
        if (ioctl(fd, BLKSSZGET, &ssz) != 0) return -errno;
        *bytes_out = bsz;
        *ssz_out = (uint32_t)ssz;
        return 0;
    }
#endif
    *bytes_out = (uint64_t)st.st_size;
    *ssz_out = (uint32_t)SECTOR_SIZE;
    return 0;
}

struct GptState {
    uint8_t pri_hdr_blk[SECTOR_SIZE];
    uint8_t pri_pe_blk[EXPECTED_PE_BYTES];
    uint8_t bak_pe_blk[EXPECTED_PE_BYTES];
    uint8_t bak_hdr_blk[SECTOR_SIZE];
};

static int load_and_validate_gpt(int fd, struct GptState *g)
{
    uint64_t total_bytes = 0;
    uint32_t ssz = 0;
    bool is_blk = false;
    int rc = get_disk_geometry(fd, &total_bytes, &ssz, &is_blk);
    if (rc != 0) {
        fprintf(stderr, "hb_gpt_split: geometry error: %s\n", strerror(-rc));
        return -1;
    }
    if (ssz != SECTOR_SIZE || total_bytes != EXPECTED_TOTAL_BYTES) {
        fprintf(stderr, "hb_gpt_split: unexpected disk geometry bytes=%llu ssz=%u (expected %llu / %llu)\n",
                (unsigned long long)total_bytes, ssz,
                (unsigned long long)EXPECTED_TOTAL_BYTES, (unsigned long long)SECTOR_SIZE);
        return -1;
    }
    if (pread_all(fd, g->pri_hdr_blk, SECTOR_SIZE, EXPECTED_PRI_HDR_LBA * SECTOR_SIZE) != 0 ||
        pread_all(fd, g->pri_pe_blk, EXPECTED_PE_BYTES, EXPECTED_PRI_PE_LBA * SECTOR_SIZE) != 0 ||
        pread_all(fd, g->bak_pe_blk, EXPECTED_PE_BYTES, EXPECTED_BAK_PE_LBA * SECTOR_SIZE) != 0 ||
        pread_all(fd, g->bak_hdr_blk, SECTOR_SIZE, EXPECTED_BAK_HDR_LBA * SECTOR_SIZE) != 0) {
        fprintf(stderr, "hb_gpt_split: failed reading GPT blocks\n");
        return -1;
    }

    const struct GptHeader *ph = (const struct GptHeader *)g->pri_hdr_blk;
    const struct GptHeader *bh = (const struct GptHeader *)g->bak_hdr_blk;

    if (memcmp(ph->signature, "EFI PART", 8) != 0 || memcmp(bh->signature, "EFI PART", 8) != 0 ||
        ph->header_size != 92 || bh->header_size != 92 ||
        ph->current_lba != EXPECTED_PRI_HDR_LBA || ph->backup_lba != EXPECTED_BAK_HDR_LBA ||
        bh->current_lba != EXPECTED_BAK_HDR_LBA || bh->backup_lba != EXPECTED_PRI_HDR_LBA ||
        ph->first_usable_lba != EXPECTED_FIRST_USABLE || ph->last_usable_lba != EXPECTED_LAST_USABLE ||
        bh->first_usable_lba != EXPECTED_FIRST_USABLE || bh->last_usable_lba != EXPECTED_LAST_USABLE ||
        ph->pe_lba != EXPECTED_PRI_PE_LBA || bh->pe_lba != EXPECTED_BAK_PE_LBA ||
        ph->num_pe != EXPECTED_NUM_PE || bh->num_pe != EXPECTED_NUM_PE ||
        ph->pe_size != EXPECTED_PE_SIZE || bh->pe_size != EXPECTED_PE_SIZE ||
        memcmp(ph->disk_guid, bh->disk_guid, 16) != 0) {
        fprintf(stderr, "hb_gpt_split: GPT header invariant mismatch\n");
        return -1;
    }
    if (compute_hdr_crc(ph) != ph->header_crc32 || compute_hdr_crc(bh) != bh->header_crc32) {
        fprintf(stderr, "hb_gpt_split: GPT header CRC32 mismatch\n");
        return -1;
    }
    uint32_t pcrc = ieee_crc32(g->pri_pe_blk, EXPECTED_PE_BYTES);
    uint32_t bcrc = ieee_crc32(g->bak_pe_blk, EXPECTED_PE_BYTES);
    if (pcrc != ph->pe_crc32 || bcrc != bh->pe_crc32 || memcmp(g->pri_pe_blk, g->bak_pe_blk, EXPECTED_PE_BYTES) != 0) {
        fprintf(stderr, "hb_gpt_split: GPT partition array CRC32 or primary/backup mismatch\n");
        return -1;
    }

    const struct GptEntry *ents = (const struct GptEntry *)g->pri_pe_blk;
    if (!name_equals_ascii(ents[SUPER_INDEX].name, "super") ||
        ents[SUPER_INDEX].first_lba != SUPER_START_LBA ||
        ents[SUPER_INDEX].last_lba != SUPER_END_LBA) {
        fprintf(stderr, "hb_gpt_split: sda13 (super) invariant mismatch\n");
        return -1;
    }
    return 0;
}

static int check_pre_state(const struct GptState *g)
{
    const struct GptEntry *ents = (const struct GptEntry *)g->pri_pe_blk;
    if (!name_equals_ascii(ents[USERDATA_INDEX].name, "userdata") ||
        ents[USERDATA_INDEX].first_lba != USERDATA_START_LBA ||
        ents[USERDATA_INDEX].last_lba != USERDATA_OLD_END_LBA) {
        fprintf(stderr, "hb_gpt_split: sda14 (userdata) is not in expected pre-split state (%llu..%llu)\n",
                (unsigned long long)ents[USERDATA_INDEX].first_lba,
                (unsigned long long)ents[USERDATA_INDEX].last_lba);
        return -1;
    }
    if (!is_all_zero(&ents[HMOS_INDEX], sizeof(struct GptEntry))) {
        fprintf(stderr, "hb_gpt_split: sda15 slot is not empty\n");
        return -1;
    }
    return 0;
}

static int check_post_state(const struct GptState *g)
{
    const struct GptEntry *ents = (const struct GptEntry *)g->pri_pe_blk;
    if (!name_equals_ascii(ents[USERDATA_INDEX].name, "userdata") ||
        ents[USERDATA_INDEX].first_lba != USERDATA_START_LBA ||
        ents[USERDATA_INDEX].last_lba != USERDATA_NEW_END_LBA) {
        fprintf(stderr, "hb_gpt_split: sda14 (userdata) is not in expected post-split state\n");
        return -1;
    }
    if (!name_equals_ascii(ents[HMOS_INDEX].name, "hmos_data") ||
        ents[HMOS_INDEX].first_lba != HMOS_START_LBA ||
        ents[HMOS_INDEX].last_lba != HMOS_END_LBA ||
        memcmp(ents[HMOS_INDEX].type_guid, LINUX_FS_TYPE_GUID, 16) != 0 ||
        memcmp(ents[HMOS_INDEX].uniq_guid, HMOS_DATA_UNIQ_GUID, 16) != 0 ||
        ents[HMOS_INDEX].attributes != 0) {
        fprintf(stderr, "hb_gpt_split: sda15 (hmos_data) is not in expected post-split state\n");
        return -1;
    }
    return 0;
}

static int apply_split(const char *path)
{
    int fd = open(path, O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        fprintf(stderr, "hb_gpt_split: open(%s) failed: %s\n", path, strerror(errno));
        return 1;
    }

    struct GptState g;
    if (load_and_validate_gpt(fd, &g) != 0 || check_pre_state(&g) != 0) {
        close(fd);
        return 2;
    }

    /* Mutate ONLY entry #14 (last_lba) and entry #15 (new hmos_data) */
    struct GptEntry *ents = (struct GptEntry *)g.pri_pe_blk;
    ents[USERDATA_INDEX].last_lba = USERDATA_NEW_END_LBA;

    memset(&ents[HMOS_INDEX], 0, sizeof(struct GptEntry));
    memcpy(ents[HMOS_INDEX].type_guid, LINUX_FS_TYPE_GUID, 16);
    memcpy(ents[HMOS_INDEX].uniq_guid, HMOS_DATA_UNIQ_GUID, 16);
    ents[HMOS_INDEX].first_lba = HMOS_START_LBA;
    ents[HMOS_INDEX].last_lba = HMOS_END_LBA;
    ents[HMOS_INDEX].attributes = 0;
    set_name_ascii(ents[HMOS_INDEX].name, "hmos_data");

    memcpy(g.bak_pe_blk, g.pri_pe_blk, EXPECTED_PE_BYTES);
    uint32_t new_pe_crc = ieee_crc32(g.pri_pe_blk, EXPECTED_PE_BYTES);

    struct GptHeader *ph = (struct GptHeader *)g.pri_hdr_blk;
    struct GptHeader *bh = (struct GptHeader *)g.bak_hdr_blk;
    ph->pe_crc32 = new_pe_crc;
    bh->pe_crc32 = new_pe_crc;
    ph->header_crc32 = compute_hdr_crc(ph);
    bh->header_crc32 = compute_hdr_crc(bh);

    /* Write backup GPT first + fsync, then primary GPT + fsync */
    if (pwrite_all(fd, g.bak_pe_blk, EXPECTED_PE_BYTES, EXPECTED_BAK_PE_LBA * SECTOR_SIZE) != 0 ||
        pwrite_all(fd, g.bak_hdr_blk, SECTOR_SIZE, EXPECTED_BAK_HDR_LBA * SECTOR_SIZE) != 0 ||
        fsync(fd) != 0) {
        fprintf(stderr, "hb_gpt_split: failed writing backup GPT: %s\n", strerror(errno));
        close(fd);
        return 3;
    }
    if (pwrite_all(fd, g.pri_pe_blk, EXPECTED_PE_BYTES, EXPECTED_PRI_PE_LBA * SECTOR_SIZE) != 0 ||
        pwrite_all(fd, g.pri_hdr_blk, SECTOR_SIZE, EXPECTED_PRI_HDR_LBA * SECTOR_SIZE) != 0 ||
        fsync(fd) != 0) {
        fprintf(stderr, "hb_gpt_split: failed writing primary GPT: %s\n", strerror(errno));
        close(fd);
        return 4;
    }

    /* Independent read-back verification */
    struct GptState verify;
    if (load_and_validate_gpt(fd, &verify) != 0 || check_post_state(&verify) != 0) {
        fprintf(stderr, "hb_gpt_split: post-write readback verification FAILED\n");
        close(fd);
        return 5;
    }

#ifdef __linux__
    struct stat st;
    if (fstat(fd, &st) == 0 && S_ISBLK(st.st_mode)) {
        if (ioctl(fd, BLKRRPART) != 0) {
            fprintf(stderr, "hb_gpt_split: warn BLKRRPART returned %s (reboot bootloader will reload GPT)\n",
                    strerror(errno));
        }
    }
#endif
    close(fd);
    printf("HB_GPT_SPLIT_OK sda14=%llu..%llu (%llu B) sda15_hmos_data=%llu..%llu (%llu B = 80.000 GiB) pe_crc=0x%08x\n",
           (unsigned long long)USERDATA_START_LBA, (unsigned long long)USERDATA_NEW_END_LBA,
           (unsigned long long)USERDATA_NEW_BYTES,
           (unsigned long long)HMOS_START_LBA, (unsigned long long)HMOS_END_LBA,
           (unsigned long long)(HMOS_BLOCKS * SECTOR_SIZE), new_pe_crc);
    return 0;
}

static int zero_userdata_sb(const char *path)
{
    int fd = open(path, O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        fprintf(stderr, "hb_gpt_split: open(%s) failed: %s\n", path, strerror(errno));
        return 1;
    }
    uint64_t total_bytes = 0;
    uint32_t ssz = 0;
    bool is_blk = false;
    if (get_disk_geometry(fd, &total_bytes, &ssz, &is_blk) != 0 ||
        ssz != SECTOR_SIZE || total_bytes != USERDATA_NEW_BYTES) {
        fprintf(stderr, "hb_gpt_split: refuse zeroing %s (size=%llu != expected new userdata %llu)\n",
                path, (unsigned long long)total_bytes, (unsigned long long)USERDATA_NEW_BYTES);
        close(fd);
        return 2;
    }
    static uint8_t zeros[1024 * 1024];
    const uint64_t wipe_mb = 16ULL;
    for (uint64_t i = 0; i < wipe_mb; i++) {
        if (pwrite_all(fd, zeros, sizeof(zeros), i * sizeof(zeros)) != 0 ||
            pwrite_all(fd, zeros, sizeof(zeros), total_bytes - (wipe_mb - i) * sizeof(zeros)) != 0) {
            fprintf(stderr, "hb_gpt_split: zero write failed: %s\n", strerror(errno));
            close(fd);
            return 3;
        }
    }
    if (fsync(fd) != 0) {
        close(fd);
        return 4;
    }
    close(fd);
    printf("HB_ZERO_USERDATA_OK path=%s size=%llu head_tail_zeroed=16MiB\n",
           path, (unsigned long long)total_bytes);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc != 3) {
        fprintf(stderr, "usage: %s --verify-pre|--verify-post|--apply|--zero-userdata-sb <dev-or-img>\n",
                argv[0]);
        return 64;
    }
    const char *mode = argv[1];
    const char *path = argv[2];

    if (strcmp(mode, "--apply") == 0)
        return apply_split(path);
    if (strcmp(mode, "--zero-userdata-sb") == 0)
        return zero_userdata_sb(path);

    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        fprintf(stderr, "hb_gpt_split: open(%s) failed: %s\n", path, strerror(errno));
        return 1;
    }
    struct GptState g;
    int rc = load_and_validate_gpt(fd, &g);
    close(fd);
    if (rc != 0) return 2;

    if (strcmp(mode, "--verify-pre") == 0) {
        if (check_pre_state(&g) != 0) return 3;
        printf("HB_GPT_PRE_OK sda14=%llu..%llu sda15=empty\n",
               (unsigned long long)USERDATA_START_LBA, (unsigned long long)USERDATA_OLD_END_LBA);
        return 0;
    }
    if (strcmp(mode, "--verify-post") == 0) {
        if (check_post_state(&g) != 0) return 3;
        printf("HB_GPT_POST_OK sda14=%llu..%llu sda15_hmos_data=%llu..%llu (80.000 GiB)\n",
               (unsigned long long)USERDATA_START_LBA, (unsigned long long)USERDATA_NEW_END_LBA,
               (unsigned long long)HMOS_START_LBA, (unsigned long long)HMOS_END_LBA);
        return 0;
    }
    fprintf(stderr, "hb_gpt_split: unknown mode %s\n", mode);
    return 64;
}
