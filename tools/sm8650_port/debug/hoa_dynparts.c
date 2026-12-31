// SPDX-License-Identifier: Apache-2.0
/*
 * hoa_dynparts.c — Zero-dependency static ARM64 Android dynamic partition
 * (`super` liblp metadata) read-only Device-Mapper loader for OnePlus 12
 * (SM8650 / waffle) unattended Day-1 & Day-2 bring-up.
 *
 * Why this exists:
 *   Step P2-0 read-only recon on the physical OnePlus 12 (CPH2581 / Android 16)
 *   proved that `dwc3-msm.ko` and the 24-module USB/PON dependency closure live
 *   in `vendor_dlkm_<slot>` inside `super`, NOT in `vendor_boot`. This tool
 *   parses Android `liblp` v10.0/v10.2 metadata directly from `super` (strictly
 *   O_RDONLY) and creates read-only (`DM_READONLY_FLAG`) `dm-linear` mappings
 *   under `/dev/mapper/<name>` via `/dev/mapper/control` with zero external
 *   dependencies (no `dmsetup`, no `libdm`, no `parse-android-dynparts`).
 *
 * Usage:
 *   hoa_dynparts <super_path> [--slot _a|_b] [--only name1,name2] [--list] [--dry-run]
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/dm-ioctl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#define LP_METADATA_GEOMETRY_MAGIC   0x616c4467U
#define LP_METADATA_GEOMETRY_SIZE    4096U
#define LP_PARTITION_RESERVED_BYTES  4096U
#define LP_METADATA_HEADER_MAGIC     0x414C5030U
#define LP_TARGET_TYPE_LINEAR        0U
#define LP_TARGET_TYPE_ZERO          1U

struct __attribute__((packed)) LpMetadataGeometry {
    uint32_t magic;
    uint32_t struct_size;
    uint8_t  checksum[32];
    uint32_t metadata_max_size;
    uint32_t metadata_slot_count;
    uint32_t logical_block_size;
};

struct __attribute__((packed)) LpMetadataTableDescriptor {
    uint32_t offset;
    uint32_t num_entries;
    uint32_t entry_size;
};

struct __attribute__((packed)) LpMetadataHeader {
    uint32_t magic;
    uint16_t major_version;
    uint16_t minor_version;
    uint32_t header_size;
    uint8_t  header_checksum[32];
    uint32_t tables_size;
    uint8_t  tables_checksum[32];
    struct LpMetadataTableDescriptor partitions;
    struct LpMetadataTableDescriptor extents;
    struct LpMetadataTableDescriptor groups;
    struct LpMetadataTableDescriptor block_devices;
};

struct __attribute__((packed)) LpMetadataPartition {
    char     name[36];
    uint32_t attributes;
    uint32_t first_extent_index;
    uint32_t num_extents;
    uint32_t group_index;
};

struct __attribute__((packed)) LpMetadataExtent {
    uint64_t num_sectors;
    uint32_t target_type;
    uint64_t target_data;
    uint32_t target_source;
};

static int pread_all(int fd, void *buf, size_t len, off_t off)
{
    uint8_t *p = (uint8_t *)buf;
    size_t done = 0;
    while (done < len) {
        ssize_t r = pread(fd, p + done, len - done, off + (off_t)done);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (r == 0)
            return -EIO;
        done += (size_t)r;
    }
    return 0;
}

static int name_in_filter(const char *name, const char *filter_csv)
{
    if (!filter_csv || !*filter_csv)
        return 1;
    size_t nlen = strlen(name);
    const char *p = filter_csv;
    while (*p) {
        const char *comma = strchr(p, ',');
        size_t flen = comma ? (size_t)(comma - p) : strlen(p);
        if (flen > 0) {
            /* Match exact name OR prefix match (e.g. "vendor_dlkm" matches "vendor_dlkm_b") */
            if (nlen == flen && strncmp(name, p, flen) == 0)
                return 1;
            if (nlen == flen + 2 && strncmp(name, p, flen) == 0 &&
                name[flen] == '_' && (name[flen + 1] == 'a' || name[flen + 1] == 'b'))
                return 1;
        }
        if (!comma) break;
        p = comma + 1;
    }
    return 0;
}

static int ensure_dm_control(void)
{
    struct stat st;
    (void)mkdir("/dev/mapper", 0755);
    if (stat("/dev/mapper/control", &st) == 0)
        return 0;

    int fd = open("/sys/class/misc/device-mapper/dev", O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -errno;
    char buf[32];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0)
        return -EIO;
    buf[n] = '\0';
    unsigned int maj = 0, min = 0;
    if (sscanf(buf, "%u:%u", &maj, &min) != 2)
        return -EINVAL;
    if (mknod("/dev/mapper/control", S_IFCHR | 0600, makedev(maj, min)) != 0 && errno != EEXIST)
        return -errno;
    return 0;
}

static uint32_t dm_major_from_dev(uint64_t dm_dev)
{
    return (uint32_t)(((dm_dev >> 8) & 0xfffU) | ((uint32_t)(dm_dev >> 32) & ~0xfffU));
}

static uint32_t dm_minor_from_dev(uint64_t dm_dev)
{
    return (uint32_t)((dm_dev & 0xffU) | ((uint32_t)(dm_dev >> 12) & ~0xffU));
}

static int create_dm_device(
    int dm_fd,
    const char *part_name,
    const char *super_dev_str,
    const uint8_t *ext_tbl,
    uint32_t ext_entry_sz,
    uint32_t ext_total,
    uint32_t first_ext,
    uint32_t num_ext,
    int read_write)
{
    if (num_ext == 0 || first_ext + num_ext > ext_total)
        return -EINVAL;

    char node[256];
    snprintf(node, sizeof(node), "/dev/mapper/%.127s", part_name);
    if (access(node, F_OK) == 0)
        return 0;

    uint32_t dm_flags = read_write ? 0U : DM_READONLY_FLAG;

    size_t buf_sz = 16384;
    uint8_t *buf = (uint8_t *)calloc(1, buf_sz);
    if (!buf)
        return -ENOMEM;

    struct dm_ioctl *io = (struct dm_ioctl *)buf;
    io->version[0] = DM_VERSION_MAJOR;
    io->version[1] = 0;
    io->version[2] = 0;
    io->data_size = (uint32_t)buf_sz;
    io->data_start = sizeof(struct dm_ioctl);
    io->flags = dm_flags;
    snprintf(io->name, sizeof(io->name), "%.127s", part_name);

    if (ioctl(dm_fd, DM_DEV_CREATE, io) != 0 && errno != EBUSY) {
        int err = -errno;
        free(buf);
        return err;
    }

    /* Build DM_TABLE_LOAD (strictly RO unless explicitly opted-in via --rw for ohos_data) */
    memset(buf, 0, buf_sz);
    io->version[0] = DM_VERSION_MAJOR;
    io->data_size = (uint32_t)buf_sz;
    io->data_start = sizeof(struct dm_ioctl);
    io->target_count = num_ext;
    io->flags = dm_flags;
    snprintf(io->name, sizeof(io->name), "%.127s", part_name);

    size_t pos = sizeof(struct dm_ioctl);
    uint64_t cur_sec = 0;
    for (uint32_t i = 0; i < num_ext; i++) {
        const struct LpMetadataExtent *ex =
            (const struct LpMetadataExtent *)(ext_tbl + (size_t)(first_ext + i) * ext_entry_sz);
        char params[128];
        const char *ttype = "zero";
        if (ex->target_type == LP_TARGET_TYPE_LINEAR) {
            ttype = "linear";
            snprintf(params, sizeof(params), "%s %llu",
                     super_dev_str, (unsigned long long)ex->target_data);
        } else {
            params[0] = '\0';
        }
        size_t plen = strlen(params) + 1;
        size_t ent_sz = (sizeof(struct dm_target_spec) + plen + 7U) & ~7U;
        if (pos + ent_sz > buf_sz) {
            free(buf);
            return -ENOSPC;
        }
        struct dm_target_spec *ts = (struct dm_target_spec *)(buf + pos);
        ts->sector_start = cur_sec;
        ts->length = ex->num_sectors;
        ts->status = 0;
        ts->next = (i + 1 < num_ext) ? (uint32_t)ent_sz : 0;
        snprintf(ts->target_type, sizeof(ts->target_type), "%s", ttype);
        memcpy(buf + pos + sizeof(struct dm_target_spec), params, plen);
        cur_sec += ex->num_sectors;
        pos += ent_sz;
    }

    if (ioctl(dm_fd, DM_TABLE_LOAD, io) != 0) {
        int err = -errno;
        free(buf);
        return err;
    }

    /* Resume (activate) the mapping */
    memset(buf, 0, sizeof(struct dm_ioctl));
    io->version[0] = DM_VERSION_MAJOR;
    io->data_size = (uint32_t)buf_sz;
    io->data_start = sizeof(struct dm_ioctl);
    io->flags = dm_flags;
    snprintf(io->name, sizeof(io->name), "%.127s", part_name);
    if (ioctl(dm_fd, DM_DEV_SUSPEND, io) != 0) {
        int err = -errno;
        free(buf);
        return err;
    }

    (void)unlink(node);
    dev_t dev = makedev(dm_major_from_dev(io->dev), dm_minor_from_dev(io->dev));
    if (mknod(node, S_IFBLK | 0600, dev) != 0) {
        int err = -errno;
        free(buf);
        return err;
    }

    free(buf);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "Usage: hoa_dynparts <super_path> [--slot _a|_b] [--only csv] [--list] [--dry-run]\n");
        return 2;
    }
    const char *super_path = argv[1];
    const char *slot_str = "_a";
    const char *only_csv = NULL;
    const char *rw_csv = NULL;
    int list_only = 0;
    int dry_run = 0;

    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--slot") == 0 && i + 1 < argc) {
            slot_str = argv[++i];
        } else if (strcmp(argv[i], "--only") == 0 && i + 1 < argc) {
            only_csv = argv[++i];
        } else if (strcmp(argv[i], "--rw") == 0 && i + 1 < argc) {
            rw_csv = argv[++i];
        } else if (strcmp(argv[i], "--list") == 0) {
            list_only = 1;
        } else if (strcmp(argv[i], "--dry-run") == 0) {
            dry_run = 1;
        }
    }

    uint32_t slot_idx = (strcmp(slot_str, "_b") == 0 || strcmp(slot_str, "1") == 0) ? 1U : 0U;

    int sfd = open(super_path, O_RDONLY | O_CLOEXEC);
    if (sfd < 0) {
        fprintf(stderr, "[hoa_dynparts] open %s failed: %s\n", super_path, strerror(errno));
        return 1;
    }

    struct stat sst;
    if (fstat(sfd, &sst) != 0) {
        close(sfd);
        return 1;
    }
    char super_dev_str[64];
    if (S_ISBLK(sst.st_mode))
        snprintf(super_dev_str, sizeof(super_dev_str), "%u:%u", major(sst.st_rdev), minor(sst.st_rdev));
    else
        snprintf(super_dev_str, sizeof(super_dev_str), "0:0");

    /* Read primary geometry at 0x1000, fallback to backup at 0x2000 */
    struct LpMetadataGeometry geo;
    if (pread_all(sfd, &geo, sizeof(geo), LP_PARTITION_RESERVED_BYTES) != 0 ||
        geo.magic != LP_METADATA_GEOMETRY_MAGIC) {
        if (pread_all(sfd, &geo, sizeof(geo), LP_PARTITION_RESERVED_BYTES + LP_METADATA_GEOMETRY_SIZE) != 0 ||
            geo.magic != LP_METADATA_GEOMETRY_MAGIC) {
            fprintf(stderr, "[hoa_dynparts] invalid LP geometry magic\n");
            close(sfd);
            return 1;
        }
    }
    if (geo.metadata_slot_count == 0 || geo.metadata_max_size < sizeof(struct LpMetadataHeader) ||
        geo.metadata_max_size > (16U << 20)) {
        fprintf(stderr, "[hoa_dynparts] invalid LP geometry parameters\n");
        close(sfd);
        return 1;
    }
    if (slot_idx >= geo.metadata_slot_count)
        slot_idx = 0;

    off_t meta_base = (off_t)LP_PARTITION_RESERVED_BYTES + 2 * (off_t)LP_METADATA_GEOMETRY_SIZE;
    off_t slot_off = meta_base + (off_t)slot_idx * (off_t)geo.metadata_max_size;
    struct LpMetadataHeader hdr;
    if (pread_all(sfd, &hdr, sizeof(hdr), slot_off) != 0 || hdr.magic != LP_METADATA_HEADER_MAGIC) {
        /* Try backup slot copy */
        slot_off = meta_base + (off_t)(geo.metadata_slot_count + slot_idx) * (off_t)geo.metadata_max_size;
        if (pread_all(sfd, &hdr, sizeof(hdr), slot_off) != 0 || hdr.magic != LP_METADATA_HEADER_MAGIC) {
            fprintf(stderr, "[hoa_dynparts] invalid LP metadata header magic for slot=%u\n", slot_idx);
            close(sfd);
            return 1;
        }
    }
    if (hdr.header_size < sizeof(struct LpMetadataHeader) || hdr.tables_size == 0 ||
        hdr.tables_size > geo.metadata_max_size) {
        fprintf(stderr, "[hoa_dynparts] invalid LP header_size=%u tables_size=%u\n",
                hdr.header_size, hdr.tables_size);
        close(sfd);
        return 1;
    }

    uint8_t *tables = (uint8_t *)malloc(hdr.tables_size);
    if (!tables) {
        close(sfd);
        return 1;
    }
    if (pread_all(sfd, tables, hdr.tables_size, slot_off + (off_t)hdr.header_size) != 0) {
        fprintf(stderr, "[hoa_dynparts] failed reading LP tables\n");
        free(tables);
        close(sfd);
        return 1;
    }

    if (hdr.partitions.entry_size < sizeof(struct LpMetadataPartition) ||
        hdr.extents.entry_size < sizeof(struct LpMetadataExtent) ||
        (uint64_t)hdr.partitions.offset + (uint64_t)hdr.partitions.num_entries * hdr.partitions.entry_size > hdr.tables_size ||
        (uint64_t)hdr.extents.offset + (uint64_t)hdr.extents.num_entries * hdr.extents.entry_size > hdr.tables_size) {
        fprintf(stderr, "[hoa_dynparts] LP table bounds invalid\n");
        free(tables);
        close(sfd);
        return 1;
    }

    int dm_fd = -1;
    if (!list_only && !dry_run) {
        if (ensure_dm_control() != 0) {
            fprintf(stderr, "[hoa_dynparts] /dev/mapper/control unavailable\n");
            free(tables);
            close(sfd);
            return 1;
        }
        dm_fd = open("/dev/mapper/control", O_RDWR | O_CLOEXEC);
        if (dm_fd < 0) {
            fprintf(stderr, "[hoa_dynparts] open /dev/mapper/control failed: %s\n", strerror(errno));
            free(tables);
            close(sfd);
            return 1;
        }
    }

    const uint8_t *ptbl = tables + hdr.partitions.offset;
    const uint8_t *etbl = tables + hdr.extents.offset;
    int mapped = 0;
    int failed = 0;

    for (uint32_t i = 0; i < hdr.partitions.num_entries; i++) {
        const struct LpMetadataPartition *p =
            (const struct LpMetadataPartition *)(ptbl + (size_t)i * hdr.partitions.entry_size);
        char pname[37];
        size_t n = strnlen(p->name, 36);
        memcpy(pname, p->name, n);
        pname[n] = '\0';
        if (!pname[0] || p->num_extents == 0)
            continue;
        if (!name_in_filter(pname, only_csv))
            continue;

        uint64_t total_sectors = 0;
        for (uint32_t e = 0; e < p->num_extents && p->first_extent_index + e < hdr.extents.num_entries; e++) {
            const struct LpMetadataExtent *ex =
                (const struct LpMetadataExtent *)(etbl + (size_t)(p->first_extent_index + e) * hdr.extents.entry_size);
            total_sectors += ex->num_sectors;
        }

        int is_data_part = (strncmp(pname, "ohos_data", 9) == 0 || strncmp(pname, "hmos6_data", 10) == 0);
        int want_rw = (rw_csv && *rw_csv && is_data_part && name_in_filter(pname, rw_csv)) ? 1 : 0;

        if (list_only || dry_run) {
            printf("PART name=%s extents=%u sectors=%llu bytes=%llu mode=%s%s\n",
                   pname, p->num_extents,
                   (unsigned long long)total_sectors,
                   (unsigned long long)(total_sectors * 512ULL),
                   want_rw ? "RW" : "RO",
                   dry_run ? " dry_run=1" : "");
            mapped++;
            continue;
        }

        int rc = create_dm_device(dm_fd, pname, super_dev_str, etbl,
                                  hdr.extents.entry_size, hdr.extents.num_entries,
                                  p->first_extent_index, p->num_extents, want_rw);
        if (rc == 0) {
            printf("MAPPED /dev/mapper/%s sectors=%llu mode=%s\n",
                   pname, (unsigned long long)total_sectors, want_rw ? "RW" : "RO");
            mapped++;
        } else {
            fprintf(stderr, "[hoa_dynparts] map %s failed: %d\n", pname, rc);
            failed++;
        }
    }

    if (dm_fd >= 0) close(dm_fd);
    free(tables);
    close(sfd);
    fprintf(stderr, "[hoa_dynparts] slot=%s mapped=%d failed=%d\n", slot_str, mapped, failed);
    return (mapped > 0 && failed == 0) ? 0 : 1;
}
