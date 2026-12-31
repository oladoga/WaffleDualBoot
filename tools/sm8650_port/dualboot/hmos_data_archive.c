/* Lossless xattr/fs-verity/uid/gid/mode/hardlink/symlink/mtime archive tool for
 * HarmonyOS NEXT persistent /data (sda15) offline maintenance migrations.
 *
 * Strictly one-shot maintenance helper: NEVER bundled into daily v42 boot images.
 * Supports:
 *   hmos_data_archive load-verity-certs <pem_or_json_file> [...]
 *   hmos_data_archive load-cert-paths   <trusted_cert_path.json>
 *   hmos_data_archive pack   <src_dir> <archive_file>
 *   hmos_data_archive unpack <archive_file> <dst_dir>
 *   hmos_data_archive verify <dir> <archive_file>
 *
 * Zero external dependencies. Compiles cleanly as static ARM64 C11 (-Wall -Wextra -Werror)
 * and natively on macOS/Linux hosts for unit testing.
 */
#define _GNU_SOURCE
#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#else
#define _POSIX_C_SOURCE 200809L
#endif

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

#define MAGIC_HDR "HMDA0002"
#define MAGIC_END "HMDAEND!"
#define MAGIC_LEN 8
#define IO_CHUNK  262144u
#define VERITY_DESC_SIZE 256u
#define VERITY_MAX_SIG   32768u

#if defined(__linux__)
#include <linux/fs.h>
#ifndef FS_VERITY_FL
#define FS_VERITY_FL 0x00100000u
#endif
#ifndef FS_IOC_GETFLAGS
#define FS_IOC_GETFLAGS _IOR('f', 1, long)
#endif
#define HOA_FS_VERITY_METADATA_TYPE_DESCRIPTOR 2u
#define HOA_FS_VERITY_METADATA_TYPE_SIGNATURE  3u

typedef struct {
    uint32_t version;
    uint32_t hash_algorithm;
    uint32_t block_size;
    uint32_t salt_size;
    uint64_t salt_ptr;
    uint32_t sig_size;
    uint32_t _reserved1;
    uint64_t sig_ptr;
    uint64_t _reserved2[5];
    uint32_t _reserved3;
    uint32_t pgtypeinfo_size;
    uint64_t pgtypeinfo_off;
    uint64_t tree_offset;
    uint64_t root_hash_ptr;
    uint64_t data_size;
    uint32_t flags;
    uint32_t cs_version;
} HoaVerityEnableArg;

typedef struct {
    uint8_t version;
    uint8_t hash_algorithm;
    uint8_t log_blocksize;
    uint8_t salt_size;
    uint32_t _reserved_0x04;
    uint64_t data_size;
    uint8_t root_hash[64];
    uint8_t salt[32];
    uint8_t _reserved[144];
} HoaVerityDescriptor;

typedef struct {
    uint64_t metadata_type;
    uint64_t offset;
    uint64_t length;
    uint64_t buf_ptr;
    uint64_t _reserved;
} HoaVerityReadMetaArg;

_Static_assert(sizeof(HoaVerityEnableArg) == 128, "fsverity_enable_arg ABI");
_Static_assert(sizeof(HoaVerityDescriptor) == VERITY_DESC_SIZE, "fsverity_descriptor ABI");
_Static_assert(sizeof(HoaVerityReadMetaArg) == 40, "fsverity_read_metadata_arg ABI");

#define HOA_FS_IOC_ENABLE_VERITY        _IOW('f', 133, HoaVerityEnableArg)
#define HOA_FS_IOC_ENABLE_CODE_SIGN     _IOW('f', 200, HoaVerityEnableArg)
#define HOA_FS_IOC_READ_VERITY_METADATA _IOWR('f', 135, HoaVerityReadMetaArg)

typedef struct {
    uint32_t signing_len;
    uint32_t issuer_len;
    uint64_t signing_ptr;
    uint64_t issuer_ptr;
    uint32_t path_len;
    uint32_t path_type;
    uint64_t app_id_ptr;
    uint32_t app_id_len;
    uint32_t reserved[5];
} HoaCertPathReq;

_Static_assert(sizeof(HoaCertPathReq) == 64, "code_sign cert_path_info ABI");
#define HOA_CODE_SIGN_ADD_CERT_PATH     _IOW('k', 1, HoaCertPathReq)
#endif

enum {
    REC_DIR      = 1,
    REC_REG      = 2,
    REC_LNK      = 3,
    REC_HARDLINK = 4,
    REC_FIFO     = 5,
    REC_SOCK     = 6,
};

typedef struct {
    uint64_t entries;
    uint64_t dirs;
    uint64_t files;
    uint64_t links;
    uint64_t hardlinks;
    uint64_t special;
    uint64_t xattrs;
    uint64_t verity;
    uint64_t bytes;
    uint64_t fnv64;
} Summary;

/* ---- FNV-1a 64-bit streaming checksum ---- */

static inline uint64_t fnv_init(void) { return 14695981039346656037ULL; }

static uint64_t fnv_update(uint64_t h, const void *buf, size_t n)
{
    const uint8_t *p = (const uint8_t *)buf;
    for (size_t i = 0; i < n; i++) {
        h ^= (uint64_t)p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

/* ---- Cross-platform lstat mtime & xattr wrappers ---- */

static void stat_get_mtime(const struct stat *st, int64_t *sec, int64_t *nsec)
{
#if defined(__APPLE__)
    *sec = (int64_t)st->st_mtimespec.tv_sec;
    *nsec = (int64_t)st->st_mtimespec.tv_nsec;
#else
    *sec = (int64_t)st->st_mtim.tv_sec;
    *nsec = (int64_t)st->st_mtim.tv_nsec;
#endif
}

static ssize_t x_llistxattr(const char *path, char *buf, size_t size)
{
#if defined(__APPLE__)
    return listxattr(path, buf, size, XATTR_NOFOLLOW);
#else
    return llistxattr(path, buf, size);
#endif
}

static ssize_t x_lgetxattr(const char *path, const char *name, void *val, size_t size)
{
#if defined(__APPLE__)
    return getxattr(path, name, val, size, 0, XATTR_NOFOLLOW);
#else
    return lgetxattr(path, name, val, size);
#endif
}

static int x_lsetxattr(const char *path, const char *name, const void *val, size_t size)
{
#if defined(__APPLE__)
    return setxattr(path, name, val, size, 0, XATTR_NOFOLLOW);
#else
    return lsetxattr(path, name, val, size, 0);
#endif
}

/* ---- Exact little-endian encoding & I/O helpers ---- */

static void put_u32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static void put_u64(uint8_t *p, uint64_t v)
{
    put_u32(p, (uint32_t)(v & 0xffffffffu));
    put_u32(p + 4, (uint32_t)(v >> 32));
}

static uint32_t get_u32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t get_u64(const uint8_t *p)
{
    return (uint64_t)get_u32(p) | ((uint64_t)get_u32(p + 4) << 32);
}

static int write_all(int fd, const void *buf, size_t n)
{
    const uint8_t *p = (const uint8_t *)buf;
    while (n > 0) {
        ssize_t w = write(fd, p, n);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        p += (size_t)w;
        n -= (size_t)w;
    }
    return 0;
}

static int read_all(int fd, void *buf, size_t n)
{
    uint8_t *p = (uint8_t *)buf;
    while (n > 0) {
        ssize_t r = read(fd, p, n);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (r == 0)
            return -1;
        p += (size_t)r;
        n -= (size_t)r;
    }
    return 0;
}

/* ---- PEM X.509 certificate loader for Linux .fs-verity keyring ---- */

static int b64_val(unsigned char c)
{
    if (c >= 'A' && c <= 'Z') return (int)(c - 'A');
    if (c >= 'a' && c <= 'z') return (int)(c - 'a' + 26);
    if (c >= '0' && c <= '9') return (int)(c - '0' + 52);
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static int pem_b64_decode(const char *src, size_t src_len, uint8_t **out_buf, size_t *out_len)
{
    uint8_t *dst = (uint8_t *)malloc((src_len * 3u) / 4u + 4u);
    if (!dst)
        return -1;
    uint32_t acc = 0;
    int bits = 0;
    size_t dlen = 0;
    for (size_t i = 0; i < src_len; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '\\' && i + 1 < src_len && (src[i + 1] == 'n' || src[i + 1] == 'r')) {
            i++;
            continue;
        }
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '=')
            continue;
        int v = b64_val(c);
        if (v < 0) {
            free(dst);
            return -1;
        }
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            dst[dlen++] = (uint8_t)((acc >> bits) & 0xffu);
        }
    }
    *out_buf = dst;
    *out_len = dlen;
    return 0;
}

static int find_fsverity_keyring(int32_t *ring_out)
{
#if defined(__linux__)
    FILE *fp = fopen("/proc/keys", "r");
    if (!fp) {
        fprintf(stderr, "cannot open /proc/keys: %s\n", strerror(errno));
        return -1;
    }
    char line[512];
    int found = 0;
    while (fgets(line, sizeof(line), fp)) {
        if (strstr(line, "keyring") && strstr(line, ".fs-verity:")) {
            unsigned int serial = 0;
            if (sscanf(line, "%x", &serial) == 1 && serial != 0) {
                *ring_out = (int32_t)serial;
                found = 1;
                break;
            }
        }
    }
    fclose(fp);
    if (!found) {
        fprintf(stderr, ".fs-verity keyring not found in /proc/keys\n");
        return -1;
    }
    return 0;
#else
    (void)ring_out;
    return 0;
#endif
}

static int cmd_load_verity_certs(int argc, char **argv)
{
    int32_t ring_id = 0;
    if (find_fsverity_keyring(&ring_id) != 0)
        return 1;

    const char *beg_tag = "-----BEGIN CERTIFICATE-----";
    const char *end_tag = "-----END CERTIFICATE-----";
    size_t beg_len = strlen(beg_tag);
    int total_loaded = 0;

    for (int ai = 2; ai < argc; ai++) {
        struct stat st;
        if (stat(argv[ai], &st) != 0 || st.st_size <= 0 || st.st_size > 4 * 1024 * 1024) {
            fprintf(stderr, "cannot read cert file %s\n", argv[ai]);
            return 1;
        }
        int fd = open(argv[ai], O_RDONLY);
        if (fd < 0) {
            fprintf(stderr, "open(%s) failed: %s\n", argv[ai], strerror(errno));
            return 1;
        }
        char *buf = (char *)malloc((size_t)st.st_size + 1);
        if (!buf || read_all(fd, buf, (size_t)st.st_size) != 0) {
            free(buf);
            close(fd);
            return 1;
        }
        close(fd);
        buf[st.st_size] = '\0';

        const char *p = buf;
        while ((p = strstr(p, beg_tag)) != NULL) {
            p += beg_len;
            const char *e = strstr(p, end_tag);
            if (!e) {
                free(buf);
                fprintf(stderr, "unterminated PEM cert in %s\n", argv[ai]);
                return 1;
            }
            uint8_t *der = NULL;
            size_t der_len = 0;
            if (pem_b64_decode(p, (size_t)(e - p), &der, &der_len) != 0 || der_len < 64) {
                free(der);
                free(buf);
                fprintf(stderr, "invalid base64 PEM cert in %s\n", argv[ai]);
                return 1;
            }
#if defined(__linux__) && defined(__NR_add_key)
            long key_id = syscall(__NR_add_key, "asymmetric", "", der, der_len, (long)ring_id);
            if (key_id < 0) {
                fprintf(stderr, "add_key(asymmetric, %zuB -> 0x%x) failed: %s\n",
                        der_len, (unsigned)ring_id, strerror(errno));
                free(der);
                free(buf);
                return 1;
            }
#endif
            free(der);
            total_loaded++;
            p = e + strlen(end_tag);
        }
        free(buf);
    }
    if (total_loaded == 0) {
        fprintf(stderr, "no PEM certificates found\n");
        return 1;
    }
    printf("HMOS_VERITY_CERTS_LOADED ring=0x%x count=%d\n", (unsigned)ring_id, total_loaded);
    return 0;
}

static int json_extract_str(const char *obj, const char *obj_end, const char *key,
                            char *out, size_t out_sz)
{
    char pat[64];
    int pn = snprintf(pat, sizeof(pat), "\"%s\"", key);
    if (pn <= 0 || (size_t)pn >= sizeof(pat))
        return -1;
    const char *p = strstr(obj, pat);
    if (!p || p >= obj_end)
        return -1;
    p += pn;
    while (p < obj_end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n' || *p == ':'))
        p++;
    if (p >= obj_end || *p != '"')
        return -1;
    p++;
    size_t n = 0;
    while (p < obj_end && *p != '"') {
        if (*p == '\\' && p + 1 < obj_end)
            p++;
        if (n + 1 >= out_sz)
            return -1;
        out[n++] = *p++;
    }
    if (p >= obj_end || *p != '"')
        return -1;
    out[n] = '\0';
    return 0;
}

static int json_extract_u32(const char *obj, const char *obj_end, const char *key, uint32_t *out)
{
    char pat[64];
    int pn = snprintf(pat, sizeof(pat), "\"%s\"", key);
    if (pn <= 0 || (size_t)pn >= sizeof(pat))
        return -1;
    const char *p = strstr(obj, pat);
    if (!p || p >= obj_end)
        return -1;
    p += pn;
    while (p < obj_end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n' || *p == ':'))
        p++;
    if (p >= obj_end || *p < '0' || *p > '9')
        return -1;
    unsigned long v = strtoul(p, NULL, 10);
    *out = (uint32_t)v;
    return 0;
}

static int cmd_load_cert_paths(const char *json_path)
{
    struct stat st;
    if (stat(json_path, &st) != 0 || st.st_size <= 0 || st.st_size > 2 * 1024 * 1024) {
        fprintf(stderr, "cannot read cert path json %s\n", json_path);
        return 1;
    }
    int fd = open(json_path, O_RDONLY);
    if (fd < 0) {
        fprintf(stderr, "open(%s) failed: %s\n", json_path, strerror(errno));
        return 1;
    }
    char *buf = (char *)malloc((size_t)st.st_size + 1);
    if (!buf || read_all(fd, buf, (size_t)st.st_size) != 0) {
        free(buf);
        close(fd);
        return 1;
    }
    close(fd);
    buf[st.st_size] = '\0';

    const char *sec = strstr(buf, "\"trust-cert-path\"");
    if (!sec) {
        free(buf);
        fprintf(stderr, "trust-cert-path section missing in %s\n", json_path);
        return 1;
    }
    const char *arr = strchr(sec, '[');
    const char *arr_end = arr ? strchr(arr, ']') : NULL;
    if (!arr || !arr_end) {
        free(buf);
        fprintf(stderr, "malformed trust-cert-path array in %s\n", json_path);
        return 1;
    }

#if defined(__linux__)
    int cs_fd = open("/dev/code_sign", O_WRONLY);
    if (cs_fd < 0) {
        fprintf(stderr, "open(/dev/code_sign) failed: %s\n", strerror(errno));
        free(buf);
        return 1;
    }
#endif

    int loaded = 0;
    const char *p = arr + 1;
    while (p < arr_end) {
        const char *ob = strchr(p, '{');
        if (!ob || ob >= arr_end)
            break;
        const char *oe = strchr(ob, '}');
        if (!oe || oe >= arr_end) {
            fprintf(stderr, "unterminated cert_path object\n");
#if defined(__linux__)
            close(cs_fd);
#endif
            free(buf);
            return 1;
        }
        char mode[32], type[32], subj[512], iss[512];
        uint32_t max_path = 3;
        if (json_extract_str(ob, oe, "mode", mode, sizeof(mode)) == 0 &&
            json_extract_str(ob, oe, "type", type, sizeof(type)) == 0 &&
            json_extract_str(ob, oe, "subject", subj, sizeof(subj)) == 0 &&
            json_extract_str(ob, oe, "issuer", iss, sizeof(iss)) == 0) {
            (void)json_extract_u32(ob, oe, "max-certs-path", &max_path);
            uint32_t ptype = 0;
            if (strcmp(type, "Platform") == 0) ptype = 0x101u;
            else if (strcmp(type, "Authed") == 0) ptype = 0x102u;
            else if (strcmp(type, "Developer") == 0) ptype = 0x103u;
            else if (strcmp(type, "Block") == 0) ptype = 0x104u;
            else if (strcmp(type, "Debug") == 0) ptype = 0x105u;
            else if (strcmp(type, "Restricted") == 0) ptype = 0x102u;
            if (ptype != 0 && strcmp(mode, "Release") == 0 && ptype != 0x104u) {
#if defined(__linux__)
                static const char empty_app_id[1] = "";
                HoaCertPathReq req;
                memset(&req, 0, sizeof(req));
                req.signing_len = (uint32_t)strlen(subj);
                req.issuer_len = (uint32_t)strlen(iss);
                req.signing_ptr = (uint64_t)(uintptr_t)subj;
                req.issuer_ptr = (uint64_t)(uintptr_t)iss;
                req.path_len = max_path;
                req.path_type = ptype;
                req.app_id_ptr = (uint64_t)(uintptr_t)empty_app_id;
                req.app_id_len = 0;
                if (ioctl(cs_fd, HOA_CODE_SIGN_ADD_CERT_PATH, &req) != 0) {
                    fprintf(stderr, "ioctl(/dev/code_sign, ADD_CERT_PATH type=0x%x) failed: %s\n",
                            ptype, strerror(errno));
                    close(cs_fd);
                    free(buf);
                    return 1;
                }
#endif
                loaded++;
            }
        }
        p = oe + 1;
    }

#if defined(__linux__)
    close(cs_fd);
#endif
    free(buf);
    if (loaded == 0) {
        fprintf(stderr, "no Release cert paths loaded from %s\n", json_path);
        return 1;
    }
    printf("HMOS_CERT_PATHS_LOADED count=%d\n", loaded);
    return 0;
}

/* ---- Linux fs-verity metadata helpers ---- */

typedef struct {
    uint8_t *desc;
    uint32_t desc_len;
    uint8_t *sig;
    uint32_t sig_len;
} VerityMeta;

static void verity_meta_free(VerityMeta *vm)
{
    if (!vm)
        return;
    free(vm->desc);
    free(vm->sig);
    memset(vm, 0, sizeof(*vm));
}

static int read_verity_meta(int fd, const char *path, VerityMeta *out)
{
    memset(out, 0, sizeof(*out));
#if defined(__linux__)
    long flags = 0;
    if (ioctl(fd, FS_IOC_GETFLAGS, &flags) != 0)
        return 0; /* fs does not support flags */
    if (((unsigned long)flags & FS_VERITY_FL) == 0)
        return 0;

    uint8_t *dbuf = (uint8_t *)malloc(VERITY_DESC_SIZE);
    if (!dbuf)
        return -1;
    HoaVerityReadMetaArg rma;
    memset(&rma, 0, sizeof(rma));
    rma.metadata_type = HOA_FS_VERITY_METADATA_TYPE_DESCRIPTOR;
    rma.offset = 0;
    rma.length = VERITY_DESC_SIZE;
    rma.buf_ptr = (uint64_t)(uintptr_t)dbuf;
    int dr = ioctl(fd, HOA_FS_IOC_READ_VERITY_METADATA, &rma);
    if (dr != (int)VERITY_DESC_SIZE) {
        fprintf(stderr, "FS_IOC_READ_VERITY_METADATA(DESC, %s) failed: rc=%d errno=%d (%s)\n",
                path, dr, errno, strerror(errno));
        free(dbuf);
        return -1;
    }
    out->desc = dbuf;
    out->desc_len = VERITY_DESC_SIZE;

    uint8_t *sbuf = (uint8_t *)malloc(VERITY_MAX_SIG);
    if (!sbuf) {
        verity_meta_free(out);
        return -1;
    }
    memset(&rma, 0, sizeof(rma));
    rma.metadata_type = HOA_FS_VERITY_METADATA_TYPE_SIGNATURE;
    rma.offset = 0;
    rma.length = VERITY_MAX_SIG;
    rma.buf_ptr = (uint64_t)(uintptr_t)sbuf;
    int sr = ioctl(fd, HOA_FS_IOC_READ_VERITY_METADATA, &rma);
    if (sr < 0) {
        free(sbuf);
        if (errno == ENODATA) {
            out->sig = NULL;
            out->sig_len = 0;
            return 0;
        }
        fprintf(stderr, "FS_IOC_READ_VERITY_METADATA(SIG, %s) failed: %s\n", path, strerror(errno));
        verity_meta_free(out);
        return -1;
    }
    if (sr == 0) {
        free(sbuf);
        return 0;
    }
    out->sig = sbuf;
    out->sig_len = (uint32_t)sr;
    return 0;
#else
    (void)fd;
    (void)path;
    return 0;
#endif
}

static int apply_verity_meta(const char *full, const VerityMeta *vm)
{
    if (!vm || vm->desc_len == 0)
        return 0;
#if defined(__linux__)
    if (vm->desc_len != VERITY_DESC_SIZE) {
        fprintf(stderr, "invalid verity descriptor size %u for %s\n", vm->desc_len, full);
        return -1;
    }
    HoaVerityDescriptor desc;
    memcpy(&desc, vm->desc, sizeof(desc));
    if (desc.version != 1 || desc.log_blocksize < 10 || desc.log_blocksize > 16 || desc.salt_size > 32) {
        fprintf(stderr, "unsupported verity descriptor params on %s\n", full);
        return -1;
    }
    int fd = open(full, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) {
        fprintf(stderr, "open for enable_verity(%s) failed: %s\n", full, strerror(errno));
        return -1;
    }
    HoaVerityEnableArg arg;
    memset(&arg, 0, sizeof(arg));
    arg.version = desc.version;
    arg.hash_algorithm = desc.hash_algorithm;
    arg.block_size = 1u << desc.log_blocksize;
    arg.salt_size = desc.salt_size;
    arg.salt_ptr = desc.salt_size ? (uint64_t)(uintptr_t)desc.salt : 0;
    arg.sig_size = vm->sig_len;
    arg.sig_ptr = vm->sig_len ? (uint64_t)(uintptr_t)vm->sig : 0;
    uint8_t cs_ver = desc._reserved[143];
    unsigned long req = HOA_FS_IOC_ENABLE_VERITY;
    if (cs_ver != 0) {
        arg.data_size = desc.data_size;
        arg.cs_version = (uint32_t)cs_ver;
        req = HOA_FS_IOC_ENABLE_CODE_SIGN;
    }
    int rc = ioctl(fd, req, &arg);
    int saved_err = errno;
    close(fd);
    if (rc != 0) {
        fprintf(stderr, "FS_IOC_ENABLE_%s(%s, cs=%u sig=%uB) failed: %s\n",
                cs_ver ? "CODE_SIGN" : "VERITY", full, (unsigned)cs_ver,
                vm->sig_len, strerror(saved_err));
        return -1;
    }
    return 0;
#else
    (void)full;
    return 0;
#endif
}

/* ---- Dynamic string/xattr/hardlink/dir-fixup containers ---- */

typedef struct {
    char *name;
    uint8_t *val;
    uint32_t name_len;
    uint32_t val_len;
} XattrEntry;

typedef struct {
    XattrEntry *items;
    uint32_t count;
} XattrList;

static void xattr_list_free(XattrList *xl)
{
    if (!xl)
        return;
    for (uint32_t i = 0; i < xl->count; i++) {
        free(xl->items[i].name);
        free(xl->items[i].val);
    }
    free(xl->items);
    xl->items = NULL;
    xl->count = 0;
}

static int cmp_xattr_entry(const void *a, const void *b)
{
    const XattrEntry *xa = (const XattrEntry *)a;
    const XattrEntry *xb = (const XattrEntry *)b;
    return strcmp(xa->name, xb->name);
}

static int cmp_cstr_ptr(const void *a, const void *b)
{
    const char *sa = *(const char *const *)a;
    const char *sb = *(const char *const *)b;
    return strcmp(sa, sb);
}

static int read_xattrs(const char *path, XattrList *out)
{
    memset(out, 0, sizeof(*out));
    ssize_t list_len = x_llistxattr(path, NULL, 0);
    if (list_len < 0) {
        if (errno == ENOTSUP || errno == EOPNOTSUPP || errno == ENODATA)
            return 0;
        fprintf(stderr, "llistxattr(%s) failed: %s\n", path, strerror(errno));
        return -1;
    }
    if (list_len == 0)
        return 0;

    char *names = (char *)malloc((size_t)list_len + 1);
    if (!names)
        return -1;
    ssize_t got = x_llistxattr(path, names, (size_t)list_len);
    if (got < 0) {
        fprintf(stderr, "llistxattr(%s) read failed: %s\n", path, strerror(errno));
        free(names);
        return -1;
    }
    names[got] = '\0';

    uint32_t cap = 8;
    out->items = (XattrEntry *)calloc(cap, sizeof(XattrEntry));
    if (!out->items) {
        free(names);
        return -1;
    }

    ssize_t off = 0;
    while (off < got) {
        const char *nm = names + off;
        size_t nlen = strlen(nm);
        off += (ssize_t)nlen + 1;
        if (nlen == 0)
            continue;
#if defined(__APPLE__)
        if (strcmp(nm, "com.apple.provenance") == 0)
            continue;
#endif
        ssize_t vlen = x_lgetxattr(path, nm, NULL, 0);
        if (vlen < 0) {
            if (errno == ENODATA || errno == ENOTSUP)
                continue;
            fprintf(stderr, "lgetxattr(%s, %s) failed: %s\n", path, nm, strerror(errno));
            free(names);
            xattr_list_free(out);
            return -1;
        }
        uint8_t *vbuf = NULL;
        if (vlen > 0) {
            vbuf = (uint8_t *)malloc((size_t)vlen);
            if (!vbuf) {
                free(names);
                xattr_list_free(out);
                return -1;
            }
            ssize_t vr = x_lgetxattr(path, nm, vbuf, (size_t)vlen);
            if (vr != vlen) {
                fprintf(stderr, "lgetxattr(%s, %s) short read\n", path, nm);
                free(vbuf);
                free(names);
                xattr_list_free(out);
                return -1;
            }
        }
        if (out->count == cap) {
            cap *= 2;
            XattrEntry *ni = (XattrEntry *)realloc(out->items, cap * sizeof(XattrEntry));
            if (!ni) {
                free(vbuf);
                free(names);
                xattr_list_free(out);
                return -1;
            }
            out->items = ni;
        }
        char *ncopy = (char *)malloc(nlen + 1);
        if (!ncopy) {
            free(vbuf);
            free(names);
            xattr_list_free(out);
            return -1;
        }
        memcpy(ncopy, nm, nlen + 1);
        out->items[out->count].name = ncopy;
        out->items[out->count].name_len = (uint32_t)nlen;
        out->items[out->count].val = vbuf;
        out->items[out->count].val_len = (uint32_t)vlen;
        out->count++;
    }
    free(names);
    if (out->count > 1)
        qsort(out->items, out->count, sizeof(XattrEntry), cmp_xattr_entry);
    return 0;
}

/* ---- Hardlink inode table ---- */

typedef struct HardlinkNode {
    dev_t dev;
    ino_t ino;
    char *rel_path;
    struct HardlinkNode *next;
} HardlinkNode;

#define HL_BUCKETS 4096u

typedef struct {
    HardlinkNode *buckets[HL_BUCKETS];
} HardlinkTable;

static uint32_t hl_hash(dev_t dev, ino_t ino)
{
    uint64_t x = ((uint64_t)dev * 11400714819323198485ULL) ^ (uint64_t)ino;
    x ^= x >> 33;
    return (uint32_t)(x & (HL_BUCKETS - 1u));
}

static const char *hl_find_or_add(HardlinkTable *t, dev_t dev, ino_t ino, const char *rel)
{
    uint32_t b = hl_hash(dev, ino);
    for (HardlinkNode *n = t->buckets[b]; n; n = n->next) {
        if (n->dev == dev && n->ino == ino)
            return n->rel_path;
    }
    HardlinkNode *n = (HardlinkNode *)calloc(1, sizeof(*n));
    if (!n)
        return NULL;
    n->dev = dev;
    n->ino = ino;
    n->rel_path = strdup(rel);
    if (!n->rel_path) {
        free(n);
        return NULL;
    }
    n->next = t->buckets[b];
    t->buckets[b] = n;
    return NULL;
}

static void hl_free(HardlinkTable *t)
{
    for (uint32_t i = 0; i < HL_BUCKETS; i++) {
        HardlinkNode *n = t->buckets[i];
        while (n) {
            HardlinkNode *nx = n->next;
            free(n->rel_path);
            free(n);
            n = nx;
        }
        t->buckets[i] = NULL;
    }
}

/* ---- Path validation & joining ---- */

static int join_path(char *out, size_t out_sz, const char *base, const char *rel)
{
    int n;
    if (strcmp(rel, ".") == 0)
        n = snprintf(out, out_sz, "%s", base);
    else
        n = snprintf(out, out_sz, "%s/%s", base, rel);
    return (n > 0 && (size_t)n < out_sz) ? 0 : -1;
}

static bool valid_rel_path(const char *rel)
{
    if (!rel || !rel[0])
        return false;
    if (strcmp(rel, ".") == 0)
        return true;
    if (rel[0] == '/')
        return false;
    const char *p = rel;
    while (*p) {
        const char *slash = strchr(p, '/');
        size_t len = slash ? (size_t)(slash - p) : strlen(p);
        if (len == 0)
            return false;
        if ((len == 1 && p[0] == '.') || (len == 2 && p[0] == '.' && p[1] == '.'))
            return false;
        if (!slash)
            break;
        p = slash + 1;
    }
    return true;
}

/* ---- PACK implementation ---- */

typedef struct {
    int out_fd;
    const char *src_root;
    dev_t root_dev;
    HardlinkTable hl;
    Summary sum;
    uint8_t *io_buf;
} PackCtx;

static int emit_record_hdr(PackCtx *ctx, uint8_t type, uint32_t mode,
                           uint32_t uid, uint32_t gid,
                           int64_t mtime_sec, int64_t mtime_nsec,
                           const char *rel, const char *target,
                           const XattrList *xl, const VerityMeta *vm, uint64_t data_len)
{
    uint32_t path_len = (uint32_t)strlen(rel);
    uint32_t target_len = target ? (uint32_t)strlen(target) : 0u;
    uint32_t v_desc_len = vm ? vm->desc_len : 0u;
    uint32_t v_sig_len = vm ? vm->sig_len : 0u;

    uint8_t hdr[64];
    memset(hdr, 0, sizeof(hdr));
    hdr[0] = type;
    put_u32(hdr + 4, mode);
    put_u32(hdr + 8, uid);
    put_u32(hdr + 12, gid);
    put_u64(hdr + 16, (uint64_t)mtime_sec);
    put_u64(hdr + 24, (uint64_t)mtime_nsec);
    put_u32(hdr + 32, path_len);
    put_u32(hdr + 36, target_len);
    put_u32(hdr + 40, xl ? xl->count : 0u);
    put_u32(hdr + 44, v_desc_len);
    put_u64(hdr + 48, data_len);
    put_u32(hdr + 56, v_sig_len);
    put_u32(hdr + 60, 0u);

    if (write_all(ctx->out_fd, hdr, sizeof(hdr)) != 0 ||
        write_all(ctx->out_fd, rel, path_len) != 0)
        return -1;
    if (target_len > 0 && write_all(ctx->out_fd, target, target_len) != 0)
        return -1;

    ctx->sum.fnv64 = fnv_update(ctx->sum.fnv64, hdr, sizeof(hdr));
    ctx->sum.fnv64 = fnv_update(ctx->sum.fnv64, rel, path_len);
    if (target_len > 0)
        ctx->sum.fnv64 = fnv_update(ctx->sum.fnv64, target, target_len);

    if (xl) {
        for (uint32_t i = 0; i < xl->count; i++) {
            uint8_t xh[8];
            put_u32(xh, xl->items[i].name_len);
            put_u32(xh + 4, xl->items[i].val_len);
            if (write_all(ctx->out_fd, xh, sizeof(xh)) != 0 ||
                write_all(ctx->out_fd, xl->items[i].name, xl->items[i].name_len) != 0)
                return -1;
            if (xl->items[i].val_len > 0 &&
                write_all(ctx->out_fd, xl->items[i].val, xl->items[i].val_len) != 0)
                return -1;
            ctx->sum.fnv64 = fnv_update(ctx->sum.fnv64, xh, sizeof(xh));
            ctx->sum.fnv64 = fnv_update(ctx->sum.fnv64, xl->items[i].name, xl->items[i].name_len);
            if (xl->items[i].val_len > 0)
                ctx->sum.fnv64 = fnv_update(ctx->sum.fnv64, xl->items[i].val, xl->items[i].val_len);
            ctx->sum.xattrs++;
        }
    }
    if (v_desc_len > 0) {
        if (write_all(ctx->out_fd, vm->desc, v_desc_len) != 0)
            return -1;
        ctx->sum.fnv64 = fnv_update(ctx->sum.fnv64, vm->desc, v_desc_len);
        ctx->sum.verity++;
    }
    if (v_sig_len > 0) {
        if (write_all(ctx->out_fd, vm->sig, v_sig_len) != 0)
            return -1;
        ctx->sum.fnv64 = fnv_update(ctx->sum.fnv64, vm->sig, v_sig_len);
    }
    return 0;
}

static int pack_walk(PackCtx *ctx, const char *rel)
{
    char full[PATH_MAX];
    if (join_path(full, sizeof(full), ctx->src_root, rel) != 0) {
        fprintf(stderr, "path too long: %s\n", rel);
        return -1;
    }

    struct stat st;
    if (lstat(full, &st) != 0) {
        fprintf(stderr, "lstat(%s) failed: %s\n", full, strerror(errno));
        return -1;
    }
    if (st.st_dev != ctx->root_dev)
        return 0; /* never cross mountpoints */

    int64_t msec = 0, mnsec = 0;
    stat_get_mtime(&st, &msec, &mnsec);
    uint32_t mode = (uint32_t)(st.st_mode & 07777u);
    uint32_t uid = (uint32_t)st.st_uid;
    uint32_t gid = (uint32_t)st.st_gid;

    XattrList xl;
    if (read_xattrs(full, &xl) != 0)
        return -1;

    int rc = 0;
    if (S_ISDIR(st.st_mode)) {
        rc = emit_record_hdr(ctx, REC_DIR, mode, uid, gid, msec, mnsec, rel, NULL, &xl, NULL, 0);
        xattr_list_free(&xl);
        if (rc != 0)
            return -1;
        ctx->sum.entries++;
        ctx->sum.dirs++;

        DIR *d = opendir(full);
        if (!d) {
            fprintf(stderr, "opendir(%s) failed: %s\n", full, strerror(errno));
            return -1;
        }
        size_t cap = 32, cnt = 0;
        char **names = (char **)malloc(cap * sizeof(char *));
        if (!names) {
            closedir(d);
            return -1;
        }
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
                continue;
            if (cnt == cap) {
                cap *= 2;
                char **nn = (char **)realloc(names, cap * sizeof(char *));
                if (!nn) {
                    rc = -1;
                    break;
                }
                names = nn;
            }
            names[cnt] = strdup(de->d_name);
            if (!names[cnt]) {
                rc = -1;
                break;
            }
            cnt++;
        }
        closedir(d);
        if (rc == 0 && cnt > 1)
            qsort(names, cnt, sizeof(char *), cmp_cstr_ptr);
        for (size_t i = 0; i < cnt && rc == 0; i++) {
            char child[PATH_MAX];
            int n = (strcmp(rel, ".") == 0)
                        ? snprintf(child, sizeof(child), "%s", names[i])
                        : snprintf(child, sizeof(child), "%s/%s", rel, names[i]);
            if (n <= 0 || (size_t)n >= sizeof(child))
                rc = -1;
            else
                rc = pack_walk(ctx, child);
        }
        for (size_t i = 0; i < cnt; i++)
            free(names[i]);
        free(names);
        return rc;
    } else if (S_ISREG(st.st_mode)) {
        const char *hl_target = NULL;
        if (st.st_nlink > 1)
            hl_target = hl_find_or_add(&ctx->hl, st.st_dev, st.st_ino, rel);
        if (hl_target) {
            xattr_list_free(&xl);
            rc = emit_record_hdr(ctx, REC_HARDLINK, mode, uid, gid, msec, mnsec, rel, hl_target, NULL, NULL, 0);
            if (rc != 0)
                return -1;
            ctx->sum.entries++;
            ctx->sum.hardlinks++;
            return 0;
        }
        int fd = open(full, O_RDONLY | O_NOFOLLOW);
        if (fd < 0) {
            fprintf(stderr, "open(%s) failed: %s\n", full, strerror(errno));
            xattr_list_free(&xl);
            return -1;
        }
        VerityMeta vm;
        if (read_verity_meta(fd, full, &vm) != 0) {
            close(fd);
            xattr_list_free(&xl);
            return -1;
        }
        uint64_t flen = (uint64_t)st.st_size;
        rc = emit_record_hdr(ctx, REC_REG, mode, uid, gid, msec, mnsec, rel, NULL, &xl, &vm, flen);
        verity_meta_free(&vm);
        xattr_list_free(&xl);
        if (rc != 0) {
            close(fd);
            return -1;
        }
        uint64_t rem = flen;
        while (rem > 0) {
            size_t want = rem > IO_CHUNK ? IO_CHUNK : (size_t)rem;
            ssize_t r = read(fd, ctx->io_buf, want);
            if (r < 0) {
                if (errno == EINTR)
                    continue;
                fprintf(stderr, "read(%s) failed: %s\n", full, strerror(errno));
                close(fd);
                return -1;
            }
            if (r == 0) {
                fprintf(stderr, "short read on %s\n", full);
                close(fd);
                return -1;
            }
            if (write_all(ctx->out_fd, ctx->io_buf, (size_t)r) != 0) {
                close(fd);
                return -1;
            }
            ctx->sum.fnv64 = fnv_update(ctx->sum.fnv64, ctx->io_buf, (size_t)r);
            rem -= (uint64_t)r;
        }
        close(fd);
        ctx->sum.entries++;
        ctx->sum.files++;
        ctx->sum.bytes += flen;
        return 0;
    } else if (S_ISLNK(st.st_mode)) {
        char linkbuf[PATH_MAX];
        ssize_t ll = readlink(full, linkbuf, sizeof(linkbuf) - 1);
        if (ll < 0) {
            fprintf(stderr, "readlink(%s) failed: %s\n", full, strerror(errno));
            xattr_list_free(&xl);
            return -1;
        }
        linkbuf[ll] = '\0';
        rc = emit_record_hdr(ctx, REC_LNK, mode, uid, gid, msec, mnsec, rel, linkbuf, &xl, NULL, 0);
        xattr_list_free(&xl);
        if (rc != 0)
            return -1;
        ctx->sum.entries++;
        ctx->sum.links++;
        return 0;
    } else if (S_ISFIFO(st.st_mode) || S_ISSOCK(st.st_mode)) {
        uint8_t rtype = S_ISFIFO(st.st_mode) ? REC_FIFO : REC_SOCK;
        rc = emit_record_hdr(ctx, rtype, mode, uid, gid, msec, mnsec, rel, NULL, &xl, NULL, 0);
        xattr_list_free(&xl);
        if (rc != 0)
            return -1;
        ctx->sum.entries++;
        ctx->sum.special++;
        return 0;
    } else {
        fprintf(stderr, "unsupported file type mode=0%o at %s\n", (unsigned)st.st_mode, full);
        xattr_list_free(&xl);
        return -1;
    }
}

static int cmd_pack(const char *src_dir, const char *arch_path)
{
    struct stat rst;
    if (lstat(src_dir, &rst) != 0 || !S_ISDIR(rst.st_mode)) {
        fprintf(stderr, "source is not a directory: %s\n", src_dir);
        return 1;
    }

    int fd = open(arch_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        fprintf(stderr, "cannot create archive %s: %s\n", arch_path, strerror(errno));
        return 1;
    }

    PackCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.out_fd = fd;
    ctx.src_root = src_dir;
    ctx.root_dev = rst.st_dev;
    ctx.sum.fnv64 = fnv_init();
    ctx.io_buf = (uint8_t *)malloc(IO_CHUNK);
    if (!ctx.io_buf) {
        close(fd);
        return 1;
    }

    int rc = 0;
    if (write_all(fd, MAGIC_HDR, MAGIC_LEN) != 0)
        rc = -1;
    if (rc == 0)
        rc = pack_walk(&ctx, ".");
    if (rc == 0) {
        uint8_t zero = 0u;
        uint8_t foot[MAGIC_LEN + 40];
        memcpy(foot, MAGIC_END, MAGIC_LEN);
        put_u64(foot + 8, ctx.sum.entries);
        put_u64(foot + 16, ctx.sum.bytes);
        put_u64(foot + 24, ctx.sum.xattrs);
        put_u64(foot + 32, ctx.sum.verity);
        put_u64(foot + 40, ctx.sum.fnv64);
        if (write_all(fd, &zero, 1) != 0 || write_all(fd, foot, sizeof(foot)) != 0)
            rc = -1;
    }
    if (rc == 0 && fsync(fd) != 0)
        rc = -1;
    close(fd);
    free(ctx.io_buf);
    hl_free(&ctx.hl);

    if (rc != 0) {
        unlink(arch_path);
        return 1;
    }
    printf("HMOS_ARCHIVE_PACK_OK entries=%" PRIu64 " dirs=%" PRIu64 " files=%" PRIu64
           " links=%" PRIu64 " hardlinks=%" PRIu64 " special=%" PRIu64
           " xattrs=%" PRIu64 " verity=%" PRIu64 " bytes=%" PRIu64 " fnv64=%016" PRIx64 "\n",
           ctx.sum.entries, ctx.sum.dirs, ctx.sum.files, ctx.sum.links,
           ctx.sum.hardlinks, ctx.sum.special, ctx.sum.xattrs, ctx.sum.verity,
           ctx.sum.bytes, ctx.sum.fnv64);
    return 0;
}

/* ---- Deferred directory metadata restoration stack ---- */

typedef struct {
    char *path;
    uint32_t uid;
    uint32_t gid;
    uint32_t mode;
    int64_t mtime_sec;
    int64_t mtime_nsec;
    XattrList xl;
} DirFixup;

typedef struct {
    DirFixup *items;
    size_t count;
    size_t cap;
} DirFixupStack;

static int push_dir_fixup(DirFixupStack *st, const char *path, uint32_t uid, uint32_t gid,
                          uint32_t mode, int64_t sec, int64_t nsec, XattrList *xl)
{
    if (st->count == st->cap) {
        size_t ncap = st->cap ? st->cap * 2 : 128;
        DirFixup *ni = (DirFixup *)realloc(st->items, ncap * sizeof(DirFixup));
        if (!ni)
            return -1;
        st->items = ni;
        st->cap = ncap;
    }
    DirFixup *d = &st->items[st->count];
    d->path = strdup(path);
    if (!d->path)
        return -1;
    d->uid = uid;
    d->gid = gid;
    d->mode = mode;
    d->mtime_sec = sec;
    d->mtime_nsec = nsec;
    d->xl = *xl;
    memset(xl, 0, sizeof(*xl));
    st->count++;
    return 0;
}

static int apply_times(const char *path, bool is_symlink, int64_t msec, int64_t mnsec)
{
    struct timespec ts[2];
    ts[0].tv_sec = (time_t)msec;
    ts[0].tv_nsec = (long)mnsec;
    ts[1].tv_sec = (time_t)msec;
    ts[1].tv_nsec = (long)mnsec;
    if (utimensat(AT_FDCWD, path, ts, AT_SYMLINK_NOFOLLOW) != 0) {
        if (!is_symlink) {
            fprintf(stderr, "utimensat(%s) failed: %s\n", path, strerror(errno));
            return -1;
        }
    }
    return 0;
}

static int apply_meta(const char *path, bool is_symlink, uint32_t uid, uint32_t gid,
                      uint32_t mode, int64_t msec, int64_t mnsec, const XattrList *xl)
{
    if (geteuid() == 0) {
        if (lchown(path, (uid_t)uid, (gid_t)gid) != 0) {
            fprintf(stderr, "lchown(%s, %u:%u) failed: %s\n", path, uid, gid, strerror(errno));
            return -1;
        }
    }
    if (xl) {
        for (uint32_t i = 0; i < xl->count; i++) {
            const void *vptr = xl->items[i].val ? (const void *)xl->items[i].val : (const void *)"";
            if (x_lsetxattr(path, xl->items[i].name, vptr, xl->items[i].val_len) != 0) {
                fprintf(stderr, "lsetxattr(%s, %s) failed: %s\n",
                        path, xl->items[i].name, strerror(errno));
                return -1;
            }
        }
    }
    if (!is_symlink) {
        if (chmod(path, (mode_t)mode) != 0) {
            fprintf(stderr, "chmod(%s, 0%o) failed: %s\n", path, mode, strerror(errno));
            return -1;
        }
    }
    return apply_times(path, is_symlink, msec, mnsec);
}

static void free_dir_fixups(DirFixupStack *st)
{
    for (size_t i = 0; i < st->count; i++) {
        free(st->items[i].path);
        xattr_list_free(&st->items[i].xl);
    }
    free(st->items);
    st->items = NULL;
    st->count = 0;
    st->cap = 0;
}

/* ---- Archive record reader shared by unpack & verify ---- */

typedef struct {
    uint8_t type;
    uint32_t mode;
    uint32_t uid;
    uint32_t gid;
    int64_t mtime_sec;
    int64_t mtime_nsec;
    char *rel;
    char *target;
    XattrList xl;
    VerityMeta vm;
    uint64_t data_len;
} Record;

static void record_free(Record *r)
{
    free(r->rel);
    free(r->target);
    xattr_list_free(&r->xl);
    verity_meta_free(&r->vm);
    memset(r, 0, sizeof(*r));
}

/* Returns 1 if record read, 0 if clean EOF sentinel reached, -1 on error. */
static int read_next_record(int fd, Record *r, Summary *sum)
{
    memset(r, 0, sizeof(*r));
    uint8_t first = 0;
    if (read_all(fd, &first, 1) != 0)
        return -1;
    if (first == 0u) {
        uint8_t foot[MAGIC_LEN + 40];
        if (read_all(fd, foot, sizeof(foot)) != 0)
            return -1;
        if (memcmp(foot, MAGIC_END, MAGIC_LEN) != 0) {
            fprintf(stderr, "corrupt archive end magic\n");
            return -1;
        }
        uint64_t f_entries = get_u64(foot + 8);
        uint64_t f_bytes = get_u64(foot + 16);
        uint64_t f_xattrs = get_u64(foot + 24);
        uint64_t f_verity = get_u64(foot + 32);
        uint64_t f_fnv64 = get_u64(foot + 40);
        if (f_entries != sum->entries || f_bytes != sum->bytes ||
            f_xattrs != sum->xattrs || f_verity != sum->verity ||
            f_fnv64 != sum->fnv64) {
            fprintf(stderr, "archive footer mismatch: got (e=%" PRIu64 " b=%" PRIu64
                    " x=%" PRIu64 " v=%" PRIu64 " h=%016" PRIx64 ") expected (e=%" PRIu64
                    " b=%" PRIu64 " x=%" PRIu64 " v=%" PRIu64 " h=%016" PRIx64 ")\n",
                    sum->entries, sum->bytes, sum->xattrs, sum->verity, sum->fnv64,
                    f_entries, f_bytes, f_xattrs, f_verity, f_fnv64);
            return -1;
        }
        return 0;
    }

    uint8_t hdr[64];
    hdr[0] = first;
    if (read_all(fd, hdr + 1, sizeof(hdr) - 1) != 0)
        return -1;

    r->type = hdr[0];
    r->mode = get_u32(hdr + 4);
    r->uid = get_u32(hdr + 8);
    r->gid = get_u32(hdr + 12);
    r->mtime_sec = (int64_t)get_u64(hdr + 16);
    r->mtime_nsec = (int64_t)get_u64(hdr + 24);
    uint32_t path_len = get_u32(hdr + 32);
    uint32_t target_len = get_u32(hdr + 36);
    uint32_t xcnt = get_u32(hdr + 40);
    uint32_t v_desc_len = get_u32(hdr + 44);
    r->data_len = get_u64(hdr + 48);
    uint32_t v_sig_len = get_u32(hdr + 56);

    if (path_len == 0 || path_len >= PATH_MAX || target_len >= PATH_MAX || xcnt > 1024u ||
        (v_desc_len != 0 && v_desc_len != VERITY_DESC_SIZE) || v_sig_len > VERITY_MAX_SIG) {
        fprintf(stderr, "invalid record sizes\n");
        return -1;
    }
    r->rel = (char *)malloc(path_len + 1);
    if (!r->rel || read_all(fd, r->rel, path_len) != 0) {
        record_free(r);
        return -1;
    }
    r->rel[path_len] = '\0';
    if (!valid_rel_path(r->rel)) {
        fprintf(stderr, "unsafe relative path in archive: %s\n", r->rel);
        record_free(r);
        return -1;
    }
    if (target_len > 0) {
        r->target = (char *)malloc(target_len + 1);
        if (!r->target || read_all(fd, r->target, target_len) != 0) {
            record_free(r);
            return -1;
        }
        r->target[target_len] = '\0';
    }

    sum->fnv64 = fnv_update(sum->fnv64, hdr, sizeof(hdr));
    sum->fnv64 = fnv_update(sum->fnv64, r->rel, path_len);
    if (target_len > 0)
        sum->fnv64 = fnv_update(sum->fnv64, r->target, target_len);

    if (xcnt > 0) {
        r->xl.items = (XattrEntry *)calloc(xcnt, sizeof(XattrEntry));
        if (!r->xl.items) {
            record_free(r);
            return -1;
        }
        for (uint32_t i = 0; i < xcnt; i++) {
            uint8_t xh[8];
            if (read_all(fd, xh, sizeof(xh)) != 0) {
                record_free(r);
                return -1;
            }
            uint32_t nlen = get_u32(xh);
            uint32_t vlen = get_u32(xh + 4);
            if (nlen == 0 || nlen > 4096u || vlen > 65536u) {
                record_free(r);
                return -1;
            }
            char *nm = (char *)malloc(nlen + 1);
            uint8_t *val = vlen ? (uint8_t *)malloc(vlen) : NULL;
            if (!nm || (vlen && !val)) {
                free(nm);
                free(val);
                record_free(r);
                return -1;
            }
            if (read_all(fd, nm, nlen) != 0 || (vlen && read_all(fd, val, vlen) != 0)) {
                free(nm);
                free(val);
                record_free(r);
                return -1;
            }
            nm[nlen] = '\0';
            r->xl.items[i].name = nm;
            r->xl.items[i].name_len = nlen;
            r->xl.items[i].val = val;
            r->xl.items[i].val_len = vlen;
            r->xl.count = i + 1;

            sum->fnv64 = fnv_update(sum->fnv64, xh, sizeof(xh));
            sum->fnv64 = fnv_update(sum->fnv64, nm, nlen);
            if (vlen > 0)
                sum->fnv64 = fnv_update(sum->fnv64, val, vlen);
            sum->xattrs++;
        }
    }
    if (v_desc_len > 0) {
        r->vm.desc = (uint8_t *)malloc(v_desc_len);
        if (!r->vm.desc || read_all(fd, r->vm.desc, v_desc_len) != 0) {
            record_free(r);
            return -1;
        }
        r->vm.desc_len = v_desc_len;
        sum->fnv64 = fnv_update(sum->fnv64, r->vm.desc, v_desc_len);
        sum->verity++;
    }
    if (v_sig_len > 0) {
        r->vm.sig = (uint8_t *)malloc(v_sig_len);
        if (!r->vm.sig || read_all(fd, r->vm.sig, v_sig_len) != 0) {
            record_free(r);
            return -1;
        }
        r->vm.sig_len = v_sig_len;
        sum->fnv64 = fnv_update(sum->fnv64, r->vm.sig, v_sig_len);
    }
    return 1;
}

/* ---- UNPACK implementation ---- */

static int cmd_unpack(const char *arch_path, const char *dst_dir)
{
    struct stat dst_st;
    if (lstat(dst_dir, &dst_st) != 0 || !S_ISDIR(dst_st.st_mode)) {
        fprintf(stderr, "destination is not an existing directory: %s\n", dst_dir);
        return 1;
    }

    int fd = open(arch_path, O_RDONLY);
    if (fd < 0) {
        fprintf(stderr, "cannot open archive %s: %s\n", arch_path, strerror(errno));
        return 1;
    }
    char magic[MAGIC_LEN];
    if (read_all(fd, magic, MAGIC_LEN) != 0 || memcmp(magic, MAGIC_HDR, MAGIC_LEN) != 0) {
        fprintf(stderr, "invalid archive header in %s\n", arch_path);
        close(fd);
        return 1;
    }

    uint8_t *io_buf = (uint8_t *)malloc(IO_CHUNK);
    if (!io_buf) {
        close(fd);
        return 1;
    }

    Summary sum;
    memset(&sum, 0, sizeof(sum));
    sum.fnv64 = fnv_init();
    DirFixupStack fixups;
    memset(&fixups, 0, sizeof(fixups));

    int rc = 0;
    for (;;) {
        Record r;
        int rr = read_next_record(fd, &r, &sum);
        if (rr < 0) {
            rc = -1;
            break;
        }
        if (rr == 0)
            break;

        char full[PATH_MAX];
        if (join_path(full, sizeof(full), dst_dir, r.rel) != 0) {
            record_free(&r);
            rc = -1;
            break;
        }

        if (r.type == REC_DIR) {
            if (strcmp(r.rel, ".") != 0) {
                if (mkdir(full, 0700) != 0 && errno != EEXIST) {
                    fprintf(stderr, "mkdir(%s) failed: %s\n", full, strerror(errno));
                    record_free(&r);
                    rc = -1;
                    break;
                }
            }
            if (push_dir_fixup(&fixups, full, r.uid, r.gid, r.mode,
                               r.mtime_sec, r.mtime_nsec, &r.xl) != 0) {
                record_free(&r);
                rc = -1;
                break;
            }
            sum.entries++;
            sum.dirs++;
        } else if (r.type == REC_REG) {
            int ofd = open(full, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
            if (ofd < 0) {
                fprintf(stderr, "create(%s) failed: %s\n", full, strerror(errno));
                record_free(&r);
                rc = -1;
                break;
            }
            uint64_t rem = r.data_len;
            while (rem > 0) {
                size_t want = rem > IO_CHUNK ? IO_CHUNK : (size_t)rem;
                if (read_all(fd, io_buf, want) != 0 || write_all(ofd, io_buf, want) != 0) {
                    fprintf(stderr, "data write(%s) failed\n", full);
                    close(ofd);
                    record_free(&r);
                    rc = -1;
                    break;
                }
                sum.fnv64 = fnv_update(sum.fnv64, io_buf, want);
                rem -= want;
            }
            if (rc != 0)
                break;
            close(ofd);
            if (apply_meta(full, false, r.uid, r.gid, r.mode,
                           r.mtime_sec, r.mtime_nsec, &r.xl) != 0 ||
                apply_verity_meta(full, &r.vm) != 0 ||
                (r.vm.desc_len > 0 && apply_times(full, false, r.mtime_sec, r.mtime_nsec) != 0)) {
                record_free(&r);
                rc = -1;
                break;
            }
            sum.entries++;
            sum.files++;
            sum.bytes += r.data_len;
        } else if (r.type == REC_LNK) {
            if (!r.target || symlink(r.target, full) != 0) {
                fprintf(stderr, "symlink(%s -> %s) failed: %s\n",
                        full, r.target ? r.target : "", strerror(errno));
                record_free(&r);
                rc = -1;
                break;
            }
            if (apply_meta(full, true, r.uid, r.gid, r.mode,
                           r.mtime_sec, r.mtime_nsec, &r.xl) != 0) {
                record_free(&r);
                rc = -1;
                break;
            }
            sum.entries++;
            sum.links++;
        } else if (r.type == REC_HARDLINK) {
            char target_full[PATH_MAX];
            if (!r.target || !valid_rel_path(r.target) ||
                join_path(target_full, sizeof(target_full), dst_dir, r.target) != 0) {
                fprintf(stderr, "bad hardlink target for %s\n", r.rel);
                record_free(&r);
                rc = -1;
                break;
            }
            if (link(target_full, full) != 0) {
                fprintf(stderr, "link(%s -> %s) failed: %s\n", target_full, full, strerror(errno));
                record_free(&r);
                rc = -1;
                break;
            }
            sum.entries++;
            sum.hardlinks++;
        } else if (r.type == REC_FIFO) {
            if (mkfifo(full, 0600) != 0) {
                fprintf(stderr, "mkfifo(%s) failed: %s\n", full, strerror(errno));
                record_free(&r);
                rc = -1;
                break;
            }
            if (apply_meta(full, false, r.uid, r.gid, r.mode,
                           r.mtime_sec, r.mtime_nsec, &r.xl) != 0) {
                record_free(&r);
                rc = -1;
                break;
            }
            sum.entries++;
            sum.special++;
        } else if (r.type == REC_SOCK) {
            if (mknod(full, S_IFSOCK | 0600, 0) != 0) {
                fprintf(stderr, "mknod sock(%s) failed: %s\n", full, strerror(errno));
                record_free(&r);
                rc = -1;
                break;
            }
            if (apply_meta(full, false, r.uid, r.gid, r.mode,
                           r.mtime_sec, r.mtime_nsec, &r.xl) != 0) {
                record_free(&r);
                rc = -1;
                break;
            }
            sum.entries++;
            sum.special++;
        } else {
            fprintf(stderr, "unknown record type %u\n", (unsigned)r.type);
            record_free(&r);
            rc = -1;
            break;
        }
        record_free(&r);
    }

    for (size_t i = fixups.count; i > 0 && rc == 0; i--) {
        DirFixup *d = &fixups.items[i - 1];
        if (apply_meta(d->path, false, d->uid, d->gid, d->mode,
                       d->mtime_sec, d->mtime_nsec, &d->xl) != 0)
            rc = -1;
    }

    free_dir_fixups(&fixups);
    free(io_buf);
    close(fd);
    if (rc != 0)
        return 1;
    sync();
    printf("HMOS_ARCHIVE_UNPACK_OK entries=%" PRIu64 " dirs=%" PRIu64 " files=%" PRIu64
           " links=%" PRIu64 " hardlinks=%" PRIu64 " special=%" PRIu64
           " xattrs=%" PRIu64 " verity=%" PRIu64 " bytes=%" PRIu64 " fnv64=%016" PRIx64 "\n",
           sum.entries, sum.dirs, sum.files, sum.links,
           sum.hardlinks, sum.special, sum.xattrs, sum.verity, sum.bytes, sum.fnv64);
    return 0;
}

/* ---- VERIFY implementation ---- */

static int count_tree_entries(const char *root, dev_t root_dev, uint64_t *count)
{
    struct stat st;
    if (lstat(root, &st) != 0)
        return -1;
    if (st.st_dev != root_dev)
        return 0;
    (*count)++;
    if (!S_ISDIR(st.st_mode))
        return 0;
    DIR *d = opendir(root);
    if (!d)
        return -1;
    struct dirent *de;
    int rc = 0;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        char child[PATH_MAX];
        int n = snprintf(child, sizeof(child), "%s/%s", root, de->d_name);
        if (n <= 0 || (size_t)n >= sizeof(child)) {
            rc = -1;
            break;
        }
        if (count_tree_entries(child, root_dev, count) != 0) {
            rc = -1;
            break;
        }
    }
    closedir(d);
    return rc;
}

static int verify_xattrs_exact(const char *full, const XattrList *expected)
{
    XattrList actual;
    if (read_xattrs(full, &actual) != 0)
        return -1;
    if (actual.count != expected->count) {
        fprintf(stderr, "xattr count mismatch on %s: actual=%u expected=%u\n",
                full, actual.count, expected->count);
        xattr_list_free(&actual);
        return -1;
    }
    for (uint32_t i = 0; i < expected->count; i++) {
        if (actual.items[i].name_len != expected->items[i].name_len ||
            memcmp(actual.items[i].name, expected->items[i].name, expected->items[i].name_len) != 0 ||
            actual.items[i].val_len != expected->items[i].val_len ||
            (expected->items[i].val_len > 0 &&
             memcmp(actual.items[i].val, expected->items[i].val, expected->items[i].val_len) != 0)) {
            fprintf(stderr, "xattr mismatch on %s key=%s\n", full, expected->items[i].name);
            xattr_list_free(&actual);
            return -1;
        }
    }
    xattr_list_free(&actual);
    return 0;
}

static int verify_verity_exact(int fd, const char *full, const VerityMeta *expected)
{
    VerityMeta actual;
    if (read_verity_meta(fd, full, &actual) != 0)
        return -1;
    int bad = (actual.desc_len != expected->desc_len ||
               actual.sig_len != expected->sig_len ||
               (expected->desc_len > 0 && memcmp(actual.desc, expected->desc, expected->desc_len) != 0) ||
               (expected->sig_len > 0 && memcmp(actual.sig, expected->sig, expected->sig_len) != 0));
    verity_meta_free(&actual);
    if (bad) {
        fprintf(stderr, "fs-verity metadata mismatch on %s\n", full);
        return -1;
    }
    return 0;
}

static int cmd_verify(const char *dir, const char *arch_path)
{
    struct stat rst;
    if (lstat(dir, &rst) != 0 || !S_ISDIR(rst.st_mode)) {
        fprintf(stderr, "target is not a directory: %s\n", dir);
        return 1;
    }
    int fd = open(arch_path, O_RDONLY);
    if (fd < 0) {
        fprintf(stderr, "cannot open archive %s: %s\n", arch_path, strerror(errno));
        return 1;
    }
    char magic[MAGIC_LEN];
    if (read_all(fd, magic, MAGIC_LEN) != 0 || memcmp(magic, MAGIC_HDR, MAGIC_LEN) != 0) {
        fprintf(stderr, "invalid archive header\n");
        close(fd);
        return 1;
    }

    uint8_t *buf_a = (uint8_t *)malloc(IO_CHUNK);
    uint8_t *buf_b = (uint8_t *)malloc(IO_CHUNK);
    if (!buf_a || !buf_b) {
        free(buf_a);
        free(buf_b);
        close(fd);
        return 1;
    }

    Summary sum;
    memset(&sum, 0, sizeof(sum));
    sum.fnv64 = fnv_init();

    int rc = 0;
    for (;;) {
        Record r;
        int rr = read_next_record(fd, &r, &sum);
        if (rr < 0) {
            rc = -1;
            break;
        }
        if (rr == 0)
            break;

        char full[PATH_MAX];
        if (join_path(full, sizeof(full), dir, r.rel) != 0) {
            record_free(&r);
            rc = -1;
            break;
        }
        struct stat st;
        if (lstat(full, &st) != 0) {
            fprintf(stderr, "verify missing %s: %s\n", full, strerror(errno));
            record_free(&r);
            rc = -1;
            break;
        }
        if (geteuid() == 0 && ((uint32_t)st.st_uid != r.uid || (uint32_t)st.st_gid != r.gid)) {
            fprintf(stderr, "uid/gid mismatch on %s: actual=%u:%u expected=%u:%u\n",
                    full, (unsigned)st.st_uid, (unsigned)st.st_gid, r.uid, r.gid);
            record_free(&r);
            rc = -1;
            break;
        }

        if (r.type == REC_DIR) {
            if (!S_ISDIR(st.st_mode) || ((uint32_t)(st.st_mode & 07777u) != r.mode) ||
                verify_xattrs_exact(full, &r.xl) != 0) {
                fprintf(stderr, "dir verify mismatch on %s\n", full);
                record_free(&r);
                rc = -1;
                break;
            }
            sum.entries++;
            sum.dirs++;
        } else if (r.type == REC_REG) {
            if (!S_ISREG(st.st_mode) || ((uint32_t)(st.st_mode & 07777u) != r.mode) ||
                (uint64_t)st.st_size != r.data_len || verify_xattrs_exact(full, &r.xl) != 0) {
                fprintf(stderr, "file meta verify mismatch on %s\n", full);
                record_free(&r);
                rc = -1;
                break;
            }
            int ffd = open(full, O_RDONLY | O_NOFOLLOW);
            if (ffd < 0) {
                fprintf(stderr, "verify open(%s) failed\n", full);
                record_free(&r);
                rc = -1;
                break;
            }
            if (verify_verity_exact(ffd, full, &r.vm) != 0) {
                close(ffd);
                record_free(&r);
                rc = -1;
                break;
            }
            uint64_t rem = r.data_len;
            while (rem > 0) {
                size_t want = rem > IO_CHUNK ? IO_CHUNK : (size_t)rem;
                if (read_all(fd, buf_a, want) != 0 || read_all(ffd, buf_b, want) != 0 ||
                    memcmp(buf_a, buf_b, want) != 0) {
                    fprintf(stderr, "file content mismatch on %s\n", full);
                    close(ffd);
                    record_free(&r);
                    rc = -1;
                    break;
                }
                sum.fnv64 = fnv_update(sum.fnv64, buf_a, want);
                rem -= want;
            }
            if (rc != 0)
                break;
            close(ffd);
            sum.entries++;
            sum.files++;
            sum.bytes += r.data_len;
        } else if (r.type == REC_LNK) {
            char linkbuf[PATH_MAX];
            ssize_t ll = S_ISLNK(st.st_mode) ? readlink(full, linkbuf, sizeof(linkbuf) - 1) : -1;
            if (ll < 0) {
                fprintf(stderr, "symlink verify mismatch on %s\n", full);
                record_free(&r);
                rc = -1;
                break;
            }
            linkbuf[ll] = '\0';
            if (!r.target || strcmp(linkbuf, r.target) != 0 || verify_xattrs_exact(full, &r.xl) != 0) {
                fprintf(stderr, "symlink target/xattr mismatch on %s\n", full);
                record_free(&r);
                rc = -1;
                break;
            }
            sum.entries++;
            sum.links++;
        } else if (r.type == REC_HARDLINK) {
            char target_full[PATH_MAX];
            struct stat tst;
            if (!S_ISREG(st.st_mode) || !r.target ||
                join_path(target_full, sizeof(target_full), dir, r.target) != 0 ||
                lstat(target_full, &tst) != 0 ||
                tst.st_dev != st.st_dev || tst.st_ino != st.st_ino) {
                fprintf(stderr, "hardlink inode mismatch on %s -> %s\n",
                        full, r.target ? r.target : "");
                record_free(&r);
                rc = -1;
                break;
            }
            sum.entries++;
            sum.hardlinks++;
        } else if (r.type == REC_FIFO || r.type == REC_SOCK) {
            bool ok_type = (r.type == REC_FIFO) ? S_ISFIFO(st.st_mode) : S_ISSOCK(st.st_mode);
            if (!ok_type || ((uint32_t)(st.st_mode & 07777u) != r.mode) ||
                verify_xattrs_exact(full, &r.xl) != 0) {
                fprintf(stderr, "special file verify mismatch on %s\n", full);
                record_free(&r);
                rc = -1;
                break;
            }
            sum.entries++;
            sum.special++;
        } else {
            record_free(&r);
            rc = -1;
            break;
        }
        record_free(&r);
    }

    if (rc == 0) {
        uint64_t disk_entries = 0;
        if (count_tree_entries(dir, rst.st_dev, &disk_entries) != 0 || disk_entries != sum.entries) {
            fprintf(stderr, "entry count mismatch: on_disk=%" PRIu64 " archive=%" PRIu64 "\n",
                    disk_entries, sum.entries);
            rc = -1;
        }
    }

    free(buf_a);
    free(buf_b);
    close(fd);
    if (rc != 0)
        return 1;
    printf("HMOS_ARCHIVE_VERIFY_OK entries=%" PRIu64 " dirs=%" PRIu64 " files=%" PRIu64
           " links=%" PRIu64 " hardlinks=%" PRIu64 " special=%" PRIu64
           " xattrs=%" PRIu64 " verity=%" PRIu64 " bytes=%" PRIu64 " fnv64=%016" PRIx64 "\n",
           sum.entries, sum.dirs, sum.files, sum.links,
           sum.hardlinks, sum.special, sum.xattrs, sum.verity, sum.bytes, sum.fnv64);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "load-verity-certs") == 0)
        return cmd_load_verity_certs(argc, argv);
    if (argc == 3 && strcmp(argv[1], "load-cert-paths") == 0)
        return cmd_load_cert_paths(argv[2]);
    if (argc != 4) {
        fprintf(stderr, "usage: hmos_data_archive pack|unpack|verify <arg1> <arg2>\n"
                        "       hmos_data_archive load-verity-certs <pem_or_json> [...]\n"
                        "       hmos_data_archive load-cert-paths <trusted_cert_path.json>\n");
        return 2;
    }
    if (strcmp(argv[1], "pack") == 0)
        return cmd_pack(argv[2], argv[3]);
    if (strcmp(argv[1], "unpack") == 0)
        return cmd_unpack(argv[2], argv[3]);
    if (strcmp(argv[1], "verify") == 0)
        return cmd_verify(argv[2], argv[3]);
    fprintf(stderr, "unknown command: %s\n", argv[1]);
    return 2;
}
