/*
 * Public-mechanism ABI fixture for T12.
 *
 * This file is authored for HarmonyOnAndroid from public OpenHarmony 6.0
 * source constants and public Linux Binder UAPI layouts. It contains no
 * commercial HarmonyOS file, extracted image, or closed-source code.
 *
 * Sources (pinned by research/UPSTREAM.md):
 *   openharmony/communication_ipc aa4cde3ae6
 *     ipc/native/src/core/framework/include/sys_binder.h
 *     ipc/native/c/adapter/access_token/src/access_token_adapter.c
 *   openharmony/third_party_musl 50b8006bc2
 *     arch/aarch64/reloc.h (interpreter/dynamic-linker conventions only)
 *
 * The executable is BUILD_ONLY on the Mac.  Its purpose is to give the T13
 * read-only ELF analyser a real AArch64 ELF64 object with PT_INTERP,
 * multiple DT_NEEDED entries, dynamic relocations and a TLS segment.
 */

#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stddef.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include <math.h>

#define OHOS_BINDER_CURRENT_PROTOCOL_VERSION 8

/* Public Binder identity extension layouts used by OpenHarmony userspace. */
struct ohos_binder_feature_set {
    uint64_t feature_set;
};

struct ohos_access_token {
    uint64_t sender_tokenid;
    uint64_t first_tokenid;
    uint64_t reserved[2];
};

struct ohos_binder_sender_info {
    struct ohos_access_token tokens;
    uint64_t sender_pid_nr;
};

#define OHOS_BINDER_FEATURE_SET \
    _IOWR('b', 30, struct ohos_binder_feature_set)
#define OHOS_BINDER_GET_ACCESS_TOKEN \
    _IOWR('b', 31, struct ohos_access_token)
#define OHOS_BINDER_GET_SENDER_INFO \
    _IOWR('b', 32, struct ohos_binder_sender_info)

#define OHOS_ACCESS_TOKENID_GET_TOKENID \
    _IOR('A', 1, unsigned long long)
#define OHOS_ACCESS_TOKENID_GET_FTOKENID \
    _IOR('A', 3, unsigned long long)

/* Minimal copies of public Linux Binder UAPI layout, 64-bit form. */
struct ohos_binder_write_read {
    uint64_t write_size;
    uint64_t write_consumed;
    uint64_t write_buffer;
    uint64_t read_size;
    uint64_t read_consumed;
    uint64_t read_buffer;
};

struct ohos_binder_transaction_data {
    union {
        uint32_t handle;
        uint64_t ptr;
    } target;
    uint64_t cookie;
    uint32_t code;
    uint32_t flags;
    int32_t sender_pid;
    uint32_t sender_euid;
    uint64_t data_size;
    uint64_t offsets_size;
    union {
        struct {
            uint64_t buffer;
            uint64_t offsets;
        } ptr;
        uint8_t buf[8];
    } data;
};

struct ohos_binder_transaction_data_secctx {
    struct ohos_binder_transaction_data transaction_data;
    uint64_t secctx;
};

#if defined(__aarch64__)
_Static_assert(sizeof(struct ohos_binder_feature_set) == 8, "feature_set");
_Static_assert(sizeof(struct ohos_access_token) == 32, "access_token");
_Static_assert(sizeof(struct ohos_binder_sender_info) == 40, "sender_info");
_Static_assert(sizeof(struct ohos_binder_write_read) == 48, "write_read");
_Static_assert(sizeof(struct ohos_binder_transaction_data) == 64, "transaction");
_Static_assert(sizeof(struct ohos_binder_transaction_data_secctx) == 72,
               "transaction_secctx");
_Static_assert(offsetof(struct ohos_binder_sender_info, sender_pid_nr) == 32,
               "sender_pid_nr");
_Static_assert(offsetof(struct ohos_binder_transaction_data, data) == 48,
               "transaction_data_union");
#endif

static __thread volatile uint64_t g_thread_token = 0x484f415f544c53ULL;

__attribute__((noinline)) static void *fixture_thread(void *arg)
{
    g_thread_token = OHOS_ACCESS_TOKENID_GET_FTOKENID;
    return (void *)(uintptr_t)(g_thread_token ^ (uintptr_t)arg);
}

int main(void)
{
    pthread_t thread;
    int thread_ret = pthread_create(&thread, NULL, fixture_thread, (void *)1);
    void *thread_value = NULL;
    if (thread_ret == 0) {
        (void)pthread_join(thread, &thread_value);
    }

    /* Force a real libc/libm dynamic dependency and a PLT relocation. */
    volatile double input = 0.5;
    double wave = sin(input);
    uint64_t self = (uint64_t)getpid();

    printf("OHOS_PUBLIC_FIXTURE protocol=%d self=%llu thread=%llu wave=%.6f\n",
           OHOS_BINDER_CURRENT_PROTOCOL_VERSION,
           (unsigned long long)self,
           (unsigned long long)(uintptr_t)thread_value,
           wave);
    printf("OHOS_ABI token_ioctl=%u ftoken_ioctl=%u feature_ioctl=%u "
           "get_token_ioctl=%u sender_ioctl=%u\n",
           (unsigned)OHOS_ACCESS_TOKENID_GET_TOKENID,
           (unsigned)OHOS_ACCESS_TOKENID_GET_FTOKENID,
           (unsigned)OHOS_BINDER_FEATURE_SET,
           (unsigned)OHOS_BINDER_GET_ACCESS_TOKEN,
           (unsigned)OHOS_BINDER_GET_SENDER_INFO);
    return 0;
}
