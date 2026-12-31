/*
 * Copyright (c) 2026 HarmonyOnAndroid contributors.
 * SPDX-License-Identifier: Apache-2.0
 *
 * ADR-002 Step P3-11 (v37) — Commercial HarmonyOS 6 (ALN-AL00) SM8650 /
 * OnePlus 12 (waffle) Qualcomm WCN7850 Bluetooth Vendor Library
 * (/vendor/lib64/libbt_vendor.z.so).
 *
 * Loaded by Commercial /vendor/lib64/libhci_interface_service_1.0.z.so inside
 * UHDF blue_host (uid 3021) via dlopen("libbt_vendor.z.so") ->
 * dlsym("BLUETOOTH_VENDOR_LIB_INTERFACE") (BtVendorInterfaceT).
 *
 * Bridges Commercial OHOS HCI HDI (H4Protocol single-FD framing) to OnePlus 12's
 * Qualcomm WCN7850 Bluetooth 5.4 controller via Halium's running
 * android.hardware.bluetooth@1.1-service-qti and /android/vendor/lib64/libbt-hidlclient.so
 * (loaded through /chip_prod/lib64/hybris/libhybris-common.z.so):
 *   - Pre-warms ARM64 OHOS musl TLS slot at TPIDR_EL0+0x28 on every entry
 *     into Android Bionic to prevent -fstack-protector canary SIGABRT.
 *   - Retries hidl_client_initialize(MODE_BT=0, &fd) with backoff during cold
 *     boot or rapid BT off/on toggles.
 *   - Delivers BT_OP_INIT completion callback (initCb) asynchronously after
 *     200 ms on a cancellable worker thread so bluetooth_service's HciInitHal()
 *     arms its 5 s init watchdog before OnInited cancels it.
 *   - Must be linked with -Wl,-z,nodelete so Bionic hwbinder worker threads
 *     remain mapped across repeated Bluetooth off/on cycles.
 *
 * Zero commercial bytes. Original open-source implementation.
 */

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <mutex>
#include <thread>
#include <unistd.h>

#include <hilog/log.h>

#include "ohos_bt_vendor_lib.h"

#undef LOG_DOMAIN
#undef LOG_TAG
#define LOG_DOMAIN 0xD000105
#define LOG_TAG "hmos6_bt_vendor_qcom"

#define BT_LOGI(fmt, ...) HILOG_INFO(LOG_CORE, fmt, ##__VA_ARGS__)
#define BT_LOGW(fmt, ...) HILOG_WARN(LOG_CORE, fmt, ##__VA_ARGS__)
#define BT_LOGE(fmt, ...) HILOG_ERROR(LOG_CORE, fmt, ##__VA_ARGS__)

#define HOA_HYBRIS_DIR "/chip_prod/lib64/hybris"
#define HOA_HYBRIS_COMMON HOA_HYBRIS_DIR "/libhybris-common.z.so"

namespace {

constexpr int HIDL_MODE_BT = 0;
constexpr uint32_t LPM_IDLE_TIMEOUT_MS = 3000;
constexpr int OPEN_MAX_ATTEMPTS = 12;
constexpr int OPEN_RETRY_MS = 500;
constexpr auto INIT_REPORT_DELAY = std::chrono::milliseconds(200);

using AndroidDlopenFn = void *(*)(const char *, int);
using AndroidDlsymFn  = void *(*)(void *, const char *);
using HidlInitFn      = int (*)(int mode, int *fd);
using HidlCloseFn     = void (*)(int mode);

struct HidlBtApi {
    void *hybrisLib = nullptr;
    void *hidlClientLib = nullptr;
    AndroidDlopenFn android_dlopen = nullptr;
    AndroidDlsymFn android_dlsym = nullptr;
    HidlInitFn hidl_init = nullptr;
    HidlCloseFn hidl_close = nullptr;
};

std::mutex g_lock;
HidlBtApi g_api;
const BtVendorCallbacksT *g_callbacks = nullptr;
int g_hciFd = -1;
bool g_hidlOpen = false;

std::mutex g_initLock;
std::condition_variable g_initCv;
bool g_initCancel = false;
std::thread g_initThread;

/* Warm ARM64 OHOS musl TLS slot at TPIDR_EL0+0x28 before entering Bionic */
void hoa_warm_musl_tls_slot(void)
{
    void *volatile p = calloc(1, 32);
    if (p != nullptr) {
        free(p);
    }
}

void EnsureHybrisEnv()
{
    setenv("HYBRIS_LINKER_DIR", HOA_HYBRIS_DIR "/linker", 0);
    setenv("HYBRIS_LD_LIBRARY_PATH",
           "/android/vendor/lib64:/android/vendor/lib64/hw:"
           "/android/system/lib64:/android/odm/lib64:"
           "/apex/com.android.vndk.v34/lib64:/apex/com.android.i18n/lib64:"
           "/apex/com.android.runtime/lib64/bionic",
           0);
}

__attribute__((constructor))
void Hmos6BtVendorCtor(void)
{
    EnsureHybrisEnv();
}

bool LoadHidlClientLocked()
{
    if (g_api.hidl_init != nullptr && g_api.hidl_close != nullptr) {
        return true;
    }
    EnsureHybrisEnv();
    hoa_warm_musl_tls_slot();

    if (g_api.hybrisLib == nullptr) {
        g_api.hybrisLib = dlopen(HOA_HYBRIS_COMMON, RTLD_NOW | RTLD_GLOBAL);
        if (g_api.hybrisLib == nullptr) {
            BT_LOGE("dlopen %{public}s failed: %{public}s",
                    HOA_HYBRIS_COMMON, dlerror() ? dlerror() : "unknown");
            return false;
        }
    }
    g_api.android_dlopen = reinterpret_cast<AndroidDlopenFn>(dlsym(g_api.hybrisLib, "android_dlopen"));
    g_api.android_dlsym  = reinterpret_cast<AndroidDlsymFn>(dlsym(g_api.hybrisLib, "android_dlsym"));
    if (g_api.android_dlopen == nullptr || g_api.android_dlsym == nullptr) {
        BT_LOGE("missing android_dlopen/android_dlsym");
        return false;
    }

    if (g_api.hidlClientLib == nullptr) {
        g_api.hidlClientLib = g_api.android_dlopen("libbt-hidlclient.so", RTLD_NOW);
        if (g_api.hidlClientLib == nullptr) {
            BT_LOGE("android_dlopen(libbt-hidlclient.so) failed");
            return false;
        }
    }
    g_api.hidl_init  = reinterpret_cast<HidlInitFn>(g_api.android_dlsym(g_api.hidlClientLib, "hidl_client_initialize"));
    g_api.hidl_close = reinterpret_cast<HidlCloseFn>(g_api.android_dlsym(g_api.hidlClientLib, "hidl_client_close"));
    if (g_api.hidl_init == nullptr || g_api.hidl_close == nullptr) {
        BT_LOGE("missing hidl_client_initialize/hidl_client_close");
        return false;
    }
    return true;
}

void StopInitReport()
{
    {
        std::lock_guard<std::mutex> lk(g_initLock);
        g_initCancel = true;
    }
    g_initCv.notify_all();
    if (g_initThread.joinable()) {
        if (g_initThread.get_id() == std::this_thread::get_id()) {
            g_initThread.detach();
        } else {
            g_initThread.join();
        }
    }
}

void StartInitReport()
{
    StopInitReport();
    bool ok = false;
    {
        std::lock_guard<std::mutex> lk(g_lock);
        ok = (g_hciFd >= 0 && g_hidlOpen);
    }
    {
        std::lock_guard<std::mutex> lk(g_initLock);
        g_initCancel = false;
    }
    g_initThread = std::thread([ok]() {
        std::unique_lock<std::mutex> lk(g_initLock);
        if (g_initCv.wait_for(lk, INIT_REPORT_DELAY, [] { return g_initCancel; })) {
            return;
        }
        lk.unlock();

        const BtVendorCallbacksT *cb = nullptr;
        {
            std::lock_guard<std::mutex> glk(g_lock);
            cb = g_callbacks;
        }
        if (cb != nullptr && cb->initCb != nullptr) {
            BT_LOGI("reporting WCN7850 BT HCI init complete (ok=%{public}d)", ok ? 1 : 0);
            cb->initCb(ok ? BTC_OP_RESULT_SUCCESS : BTC_OP_RESULT_FAIL);
        }
    });
}

void CloseChannelUnlocked()
{
    StopInitReport();
    hoa_warm_musl_tls_slot();

    int fdToClose = -1;
    bool needHidlClose = false;
    HidlCloseFn closeFn = nullptr;
    {
        std::lock_guard<std::mutex> lk(g_lock);
        fdToClose = g_hciFd;
        g_hciFd = -1;
        needHidlClose = g_hidlOpen;
        g_hidlOpen = false;
        closeFn = g_api.hidl_close;
    }
    if (fdToClose >= 0) {
        close(fdToClose);
    }
    if (needHidlClose && closeFn != nullptr) {
        BT_LOGI("closing Qualcomm WCN7850 Bluetooth HIDL session");
        closeFn(HIDL_MODE_BT);
    }
}

int OpenChannel(int *channels)
{
    if (channels == nullptr) {
        return -1;
    }
    CloseChannelUnlocked();
    hoa_warm_musl_tls_slot();

    HidlInitFn initFn = nullptr;
    {
        std::lock_guard<std::mutex> lk(g_lock);
        if (!LoadHidlClientLocked()) {
            return -1;
        }
        initFn = g_api.hidl_init;
    }

    int fd = -1;
    int ok = 0;
    for (int attempt = 0; attempt < OPEN_MAX_ATTEMPTS; attempt++) {
        fd = -1;
        ok = initFn(HIDL_MODE_BT, &fd);
        if (ok && fd >= 0) {
            break;
        }
        BT_LOGW("hidl_client_initialize(MODE_BT) retry %{public}d/%{public}d (ok=%{public}d fd=%{public}d)",
                attempt + 1, OPEN_MAX_ATTEMPTS, ok, fd);
        if (fd >= 0) {
            close(fd);
            fd = -1;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(OPEN_RETRY_MS));
    }

    if (!ok || fd < 0) {
        BT_LOGE("hidl_client_initialize(MODE_BT) failed after %{public}d attempts", OPEN_MAX_ATTEMPTS);
        return -1;
    }

    {
        std::lock_guard<std::mutex> lk(g_lock);
        g_hciFd = fd;
        g_hidlOpen = true;
    }
    for (int i = 0; i < HCI_MAX_CHANNEL; i++) {
        channels[i] = fd;
    }
    BT_LOGI("WCN7850 Bluetooth HIDL H4 channel open fd=%{public}d", fd);
    return 1; /* single H4 stream FD */
}

int BtVendorInit(const BtVendorCallbacksT *pCb, unsigned char *localBdaddr)
{
    (void)localBdaddr;
    if (pCb == nullptr) {
        BT_LOGE("BtVendorInit: null callbacks");
        return -1;
    }
    hoa_warm_musl_tls_slot();
    std::lock_guard<std::mutex> lk(g_lock);
    g_callbacks = pCb;
    BT_LOGI("BtVendorInit: SM8650 WCN7850 vendor library initialized");
    return 0;
}

int BtVendorOp(BtOpcodeT opcode, void *param)
{
    switch (opcode) {
        case BT_OP_POWER_ON:
            BT_LOGI("BT_OP_POWER_ON (deferred to WCN7850 HIDL initialize)");
            return 0;
        case BT_OP_POWER_OFF:
            BT_LOGI("BT_OP_POWER_OFF");
            CloseChannelUnlocked();
            return 0;
        case BT_OP_HCI_CHANNEL_OPEN:
            return OpenChannel(static_cast<int *>(param));
        case BT_OP_HCI_CHANNEL_CLOSE:
            CloseChannelUnlocked();
            return 0;
        case BT_OP_INIT:
            StartInitReport();
            return 0;
        case BT_OP_GET_LPM_TIMER:
            if (param != nullptr) {
                *static_cast<uint32_t *>(param) = LPM_IDLE_TIMEOUT_MS;
            }
            return 0;
        case BT_OP_LPM_ENABLE:
        case BT_OP_LPM_DISABLE:
        case BT_OP_WAKEUP_LOCK:
        case BT_OP_WAKEUP_UNLOCK:
        case BT_OP_EVENT_CALLBACK:
            return 0;
        default:
            BT_LOGW("BtVendorOp: unhandled opcode %{public}d", static_cast<int>(opcode));
            return 0;
    }
}

void BtVendorClose(void)
{
    CloseChannelUnlocked();
    std::lock_guard<std::mutex> lk(g_lock);
    g_callbacks = nullptr;
    BT_LOGI("BtVendorClose complete");
}

} // namespace

extern "C" const BtVendorInterfaceT BLUETOOTH_VENDOR_LIB_INTERFACE = {
    .size  = sizeof(BtVendorInterfaceT),
    .init  = BtVendorInit,
    .op    = BtVendorOp,
    .close = BtVendorClose,
};
