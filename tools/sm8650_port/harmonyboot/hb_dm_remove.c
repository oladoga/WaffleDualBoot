/* SPDX-License-Identifier: Apache-2.0 */
/* Minimal static ARM64 Device-Mapper teardown helper for HarmonyBoot Step 4.
 * Synchronously removes temporary read-only dm-linear mappings (e.g. odm_b,
 * vendor_dlkm_b) before handing off to Android first_stage_init so `super`
 * partition mapping never sees EBUSY/EEXIST.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/dm-ioctl.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

static int remove_one(int dm_fd, const char *name)
{
    if (!name || !name[0] || strlen(name) >= DM_NAME_LEN || strchr(name, '/'))
        return -EINVAL;
    struct dm_ioctl io;
    memset(&io, 0, sizeof(io));
    io.version[0] = DM_VERSION_MAJOR;
    io.data_size = sizeof(io);
    io.data_start = sizeof(io);
    snprintf(io.name, sizeof(io.name), "%s", name);

    int rc = 0;
    if (ioctl(dm_fd, DM_DEV_REMOVE, &io) != 0) {
        if (errno != ENXIO)
            rc = -errno;
    }
    char node[256];
    snprintf(node, sizeof(node), "/dev/mapper/%s", name);
    (void)unlink(node);
    return rc;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "Usage: hb_dm_remove <dm_name> [dm_name...]\n");
        return 2;
    }
    int dm_fd = open("/dev/mapper/control", O_RDWR | O_CLOEXEC);
    if (dm_fd < 0) {
        if (errno == ENOENT)
            return 0;
        fprintf(stderr, "hb_dm_remove: open control failed: %d\n", errno);
        return 1;
    }
    int failed = 0;
    for (int i = 1; i < argc; i++) {
        int rc = remove_one(dm_fd, argv[i]);
        if (rc != 0) {
            fprintf(stderr, "hb_dm_remove: %s rc=%d\n", argv[i], rc);
            failed++;
        }
    }
    close(dm_fd);
    return failed ? 1 : 0;
}
