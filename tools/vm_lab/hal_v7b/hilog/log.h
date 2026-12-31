/* Minimal OpenHarmony HiLog bridge for LAB_ONLY open-source HUKS HDI 1.1.
 * Resolves HiLogPrint weakly so libhuks_ca_hdi.z.so needs ONLY libc.so
 * while still emitting real HUKS_LAB logs when loaded inside huks_service.
 */
#ifndef HILOG_LOG_H
#define HILOG_LOG_H

#include <dlfcn.h>
#include <stdarg.h>

typedef enum {
    LOG_TYPE_MIN = 0,
    LOG_APP = 0,
    LOG_INIT = 1,
    LOG_CORE = 3,
    LOG_KMSG = 4,
    LOG_TYPE_MAX
} LogType;

typedef enum {
    LOG_LEVEL_MIN = 0,
    LOG_DEBUG = 3,
    LOG_INFO = 4,
    LOG_WARN = 5,
    LOG_ERROR = 6,
    LOG_FATAL = 7,
    LOG_LEVEL_MAX
} LogLevel;

typedef int (*HoaHiLogPrintFn)(LogType type, LogLevel level, unsigned int domain,
                               const char *tag, const char *fmt, ...);

static inline HoaHiLogPrintFn HoaResolveHiLogPrint(void)
{
    static int resolved = 0;
    static HoaHiLogPrintFn fn = 0;
    if (!resolved) {
        fn = (HoaHiLogPrintFn)dlsym(RTLD_DEFAULT, "HiLogPrint");
        resolved = 1;
    }
    return fn;
}

#define HOA_HILOG_CALL(type, level, fmt, ...) \
    do { \
        HoaHiLogPrintFn _hoa_fn = HoaResolveHiLogPrint(); \
        if (_hoa_fn) { \
            (void)_hoa_fn((type), (level), LOG_DOMAIN, "HUKS_LAB", (fmt), ##__VA_ARGS__); \
        } \
    } while (0)

#define HILOG_DEBUG(type, fmt, ...) HOA_HILOG_CALL((type), LOG_DEBUG, fmt, ##__VA_ARGS__)
#define HILOG_INFO(type, fmt, ...)  HOA_HILOG_CALL((type), LOG_INFO,  fmt, ##__VA_ARGS__)
#define HILOG_WARN(type, fmt, ...)  HOA_HILOG_CALL((type), LOG_WARN,  fmt, ##__VA_ARGS__)
#define HILOG_ERROR(type, fmt, ...) HOA_HILOG_CALL((type), LOG_ERROR, fmt, ##__VA_ARGS__)
#define HILOG_FATAL(type, fmt, ...) HOA_HILOG_CALL((type), LOG_FATAL, fmt, ##__VA_ARGS__)

#endif /* HILOG_LOG_H */
