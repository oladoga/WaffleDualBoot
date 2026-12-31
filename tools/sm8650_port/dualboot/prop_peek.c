// SPDX-License-Identifier: Apache-2.0
// Read-only inspector for Android bionic prop_area (/dev/__properties__/u:object_r:default_prop:s0).
// Emits a single sanitized diagnostic token for fixed Halium boot-gating properties.
// Zero writes, zero paths/serials emitted.
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define MAX_PROP_AREA (2 * 1024 * 1024)
#define PROP_VALUE_MAX 92

struct prop_spec {
    char tag;
    const char *name;
};

static const struct prop_spec SPECS[] = {
    {'M', "vendor.all.modules.ready"},
    {'H', "hwservicemanager.ready"},
    {'A', "apexd.status"},
    {'V', "init.svc.vold"},
    {'X', "init.svc.apexd"},
    {'P', "init.svc.vendor.modprobe"},
    {'C', "init.svc.vendor.qti.hardware.display.composer"},
    {'B', "sys.boot_completed"},
};

static void sanitize_short(const unsigned char *src, char out[6])
{
    size_t i = 0, j = 0;

    while (i < PROP_VALUE_MAX && src[i] != 0 && j < 4) {
        unsigned char c = src[i++];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9')) {
            out[j++] = (char)c;
        }
    }
    if (j == 0) {
        out[0] = '-';
        out[1] = 0;
    } else {
        out[j] = 0;
    }
}

static void find_prop(const unsigned char *buf, size_t len, const char *name, char out[6])
{
    size_t nlen = strlen(name);
    size_t pos;

    out[0] = '-';
    out[1] = 0;
    if (len < PROP_VALUE_MAX + nlen + 2)
        return;
    for (pos = PROP_VALUE_MAX + 1; pos + nlen < len; pos++) {
        if (buf[pos - 1] == 0 && buf[pos + nlen] == 0 &&
            memcmp(buf + pos, name, nlen) == 0) {
            sanitize_short(buf + pos - PROP_VALUE_MAX, out);
            return;
        }
    }
}

int main(int argc, char **argv)
{
    int fd;
    struct stat st;
    unsigned char *buf;
    size_t total = 0;
    size_t i;

    if (argc != 2) {
        puts("ERR_ARGS");
        return 1;
    }
    fd = open(argv[1], O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        puts("NO_FILE");
        return 0;
    }
    if (fstat(fd, &st) != 0 || st.st_size <= 0 || st.st_size > MAX_PROP_AREA) {
        close(fd);
        puts("BAD_SIZE");
        return 0;
    }
    buf = malloc((size_t)st.st_size);
    if (!buf) {
        close(fd);
        puts("OOM");
        return 1;
    }
    while (total < (size_t)st.st_size) {
        ssize_t n = read(fd, buf + total, (size_t)st.st_size - total);
        if (n <= 0)
            break;
        total += (size_t)n;
    }
    close(fd);

    for (i = 0; i < sizeof(SPECS) / sizeof(SPECS[0]); i++) {
        char val[6];
        find_prop(buf, total, SPECS[i].name, val);
        if (i > 0)
            putchar('_');
        printf("%c%s", SPECS[i].tag, val);
    }
    putchar('\n');
    free(buf);
    return 0;
}
