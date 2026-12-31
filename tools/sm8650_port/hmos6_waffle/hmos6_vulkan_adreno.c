/* ADR-002 Step P3-9 (v35) — Commercial HarmonyOS 6 (ALN-AL00) Adreno 750
 * Hardware Vulkan 1.3 ICD Bridge
 * (/hoa_hal/vulkan.adreno_ohos.so -> RO bind onto /vendor/lib64/passthrough/vulkan.hvgr_v200.so).
 *
 * Commercial /system/lib64/libvulkan.so reads /vendor/etc/vulkan/icd.d/vulkan_driver_v200.json,
 * dlopens /vendor/lib64/passthrough/vulkan.hvgr_v200.so, and negotiates the Khronos ICD ABI:
 *   - vk_icdNegotiateLoaderICDInterfaceVersion
 *   - vk_icdGetInstanceProcAddr
 *   - vkGetInstanceProcAddr
 *   - vkGetDeviceProcAddr
 *
 * This clean open-source ICD bridge:
 *   1. Ensures SM8650 Adreno 750 + Halium 16 libhybris environment defaults exist even inside
 *      sandboxed appspawn processes, and warms the ARM64 OHOS musl TLS slot at TPIDR_EL0+0x28
 *      before invoking Android Bionic code (prevents -fstack-protector canary SIGABRT).
 *   2. Loads OnePlus 12's native /android/vendor/lib64/hw/vulkan.adreno.so via libhybris-common
 *      and opens its Android hwvulkan_module_t ("HMI" -> "vk0" -> hwvulkan_device_t).
 *   3. Dispatches all 400+ Vulkan 1.0/1.1/1.2/1.3 graphics, compute, and ray-tracing entrypoints
 *      directly to Adreno 750 with zero steady-state call overhead.
 *   4. Translates HarmonyOS VK_OHOS_native_buffer <-> Android VK_ANDROID_native_buffer so
 *      Commercial libvulkan_swapchain.so (VK_OHOS_surface + VK_KHR_swapchain) presents natively
 *      through QTI Gralloc 4 BufferHandle -> native_handle_t, and bridges
 *      VK_OHOS_external_memory <-> VK_ANDROID_external_memory_android_hardware_buffer via
 *      libnativewindow.so AHardwareBuffer_createFromHandle.
 *
 * Zero commercial bytes. Original open-source glue.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* OHOS musl libc exports __errno_location() (Bionic headers map errno -> __errno()). */
extern int *__errno_location(void);
#define HOA_ERRNO (*__errno_location())
#define HOA_EINTR 4

#define EXPORT __attribute__((visibility("default")))

#define HYBRIS_DIR "/chip_prod/lib64/hybris"
#define HYBRIS_COMMON_PATH HYBRIS_DIR "/libhybris-common.z.so"
#define HYBRIS_GRALLOC_PATH HYBRIS_DIR "/libgralloc.z.so"
#define ADRENO_VULKAN_HAL "/android/vendor/lib64/hw/vulkan.adreno.so"
#define ANDROID_NATIVEWINDOW "/android/system/lib64/libnativewindow.so"
#define ANDROID_LIBUI "/android/system/lib64/libui.so"
#define ANDROID_LIBUTILS "/android/system/lib64/libutils.so"
#define ANDROID_LIBCXX "/android/system/lib64/libc++.so"
#define HOA_BIONIC_GRAPHIC_BUFFER_SIZE 0xd30u
#define HOA_GB_WRAP_HANDLE 0

/* ---- Minimal Khronos Vulkan 1.3 + OHOS + Android ABI types ---- */

typedef int32_t  VkResult;
typedef uint32_t VkBool32;
typedef uint32_t VkFlags;
typedef uint64_t VkDeviceSize;
typedef int32_t  VkStructureType;
typedef int32_t  VkFormat;
typedef uint32_t VkImageUsageFlags;
typedef uint32_t VkImageCreateFlags;
typedef uint32_t VkFormatFeatureFlags;
typedef uint32_t VkExternalMemoryHandleTypeFlags;

typedef struct VkInstance_T       *VkInstance;
typedef struct VkPhysicalDevice_T *VkPhysicalDevice;
typedef struct VkDevice_T         *VkDevice;
typedef struct VkQueue_T          *VkQueue;
typedef struct VkImage_T          *VkImage;
typedef struct VkDeviceMemory_T   *VkDeviceMemory;
typedef struct VkSemaphore_T      *VkSemaphore;
typedef struct VkFence_T          *VkFence;
typedef struct VkPipelineCache_T  *VkPipelineCache;
typedef struct VkPipeline_T       *VkPipeline;
typedef void (*PFN_vkVoidFunction)(void);

#define VK_SUCCESS                      0
#define VK_INCOMPLETE                   5
#define VK_ERROR_OUT_OF_HOST_MEMORY    (-1)
#define VK_ERROR_INITIALIZATION_FAILED (-3)
#define VK_ERROR_EXTENSION_NOT_PRESENT (-7)
#define VK_ERROR_FEATURE_NOT_PRESENT   (-8)
#define VK_ERROR_INVALID_EXTERNAL_HANDLE (-1000072003)

#define VK_MAX_EXTENSION_NAME_SIZE 256

/* Standard Vulkan sTypes */
#define VK_STRUCTURE_TYPE_PIPELINE_CACHE_CREATE_INFO                 16
#define VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_IMAGE_FORMAT_INFO 1000071000
#define VK_STRUCTURE_TYPE_EXTERNAL_IMAGE_FORMAT_PROPERTIES           1000071003
#define VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO          1000072001

/* VK_OHOS_native_buffer sTypes (verified in Commercial vulkan.hvgr_v200.so & vulkan_core.h) */
#define VK_STRUCTURE_TYPE_NATIVE_BUFFER_OHOS                           1000453001
#define VK_STRUCTURE_TYPE_SWAPCHAIN_IMAGE_CREATE_INFO_OHOS             1000453002
#define VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PRESENTATION_PROPERTIES_OHOS 1000453003

/* VK_ANDROID_native_buffer sTypes */
#define VK_STRUCTURE_TYPE_NATIVE_BUFFER_ANDROID                           1000010000
#define VK_STRUCTURE_TYPE_SWAPCHAIN_IMAGE_CREATE_INFO_ANDROID             1000010001
#define VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PRESENTATION_PROPERTIES_ANDROID 1000010002

/* VK_OHOS_external_memory sTypes */
#define VK_STRUCTURE_TYPE_NATIVE_BUFFER_USAGE_OHOS              1000452000
#define VK_STRUCTURE_TYPE_NATIVE_BUFFER_PROPERTIES_OHOS         1000452001
#define VK_STRUCTURE_TYPE_NATIVE_BUFFER_FORMAT_PROPERTIES_OHOS  1000452002
#define VK_STRUCTURE_TYPE_IMPORT_NATIVE_BUFFER_INFO_OHOS        1000452003
#define VK_STRUCTURE_TYPE_MEMORY_GET_NATIVE_BUFFER_INFO_OHOS    1000452004
#define VK_STRUCTURE_TYPE_EXTERNAL_FORMAT_OHOS                  1000452005

/* VK_ANDROID_external_memory_android_hardware_buffer sTypes */
#define VK_STRUCTURE_TYPE_ANDROID_HARDWARE_BUFFER_USAGE_ANDROID              1000129000
#define VK_STRUCTURE_TYPE_ANDROID_HARDWARE_BUFFER_PROPERTIES_ANDROID         1000129001
#define VK_STRUCTURE_TYPE_ANDROID_HARDWARE_BUFFER_FORMAT_PROPERTIES_ANDROID  1000129002
#define VK_STRUCTURE_TYPE_IMPORT_ANDROID_HARDWARE_BUFFER_INFO_ANDROID        1000129003
#define VK_STRUCTURE_TYPE_MEMORY_GET_ANDROID_HARDWARE_BUFFER_INFO_ANDROID    1000129004
#define VK_STRUCTURE_TYPE_EXTERNAL_FORMAT_ANDROID                            1000129005

#define VK_EXTERNAL_MEMORY_HANDLE_TYPE_ANDROID_HARDWARE_BUFFER_BIT_ANDROID 0x00000400u
#define VK_EXTERNAL_MEMORY_HANDLE_TYPE_OHOS_NATIVE_BUFFER_BIT_OHOS         0x00002000u
#define VK_EXTERNAL_MEMORY_HANDLE_TYPE_OH_NATIVE_BUFFER_BIT_OHOS           0x00008000u

typedef struct VkBaseInStructure {
    VkStructureType                 sType;
    const struct VkBaseInStructure *pNext;
} VkBaseInStructure;

typedef struct VkBaseOutStructure {
    VkStructureType            sType;
    struct VkBaseOutStructure *pNext;
} VkBaseOutStructure;

typedef struct VkExtensionProperties {
    char     extensionName[VK_MAX_EXTENSION_NAME_SIZE];
    uint32_t specVersion;
} VkExtensionProperties;

typedef struct VkInstanceCreateInfo {
    VkStructureType       sType;
    const void           *pNext;
    VkFlags               flags;
    const void           *pApplicationInfo;
    uint32_t              enabledLayerCount;
    const char *const    *ppEnabledLayerNames;
    uint32_t              enabledExtensionCount;
    const char *const    *ppEnabledExtensionNames;
} VkInstanceCreateInfo;

typedef struct VkDeviceCreateInfo {
    VkStructureType       sType;
    const void           *pNext;
    VkFlags               flags;
    uint32_t              queueCreateInfoCount;
    const void           *pQueueCreateInfos;
    uint32_t              enabledLayerCount;
    const char *const    *ppEnabledLayerNames;
    uint32_t              enabledExtensionCount;
    const char *const    *ppEnabledExtensionNames;
    const void           *pEnabledFeatures;
} VkDeviceCreateInfo;

typedef struct VkExtent3D {
    uint32_t width;
    uint32_t height;
    uint32_t depth;
} VkExtent3D;

typedef struct VkImageCreateInfo {
    VkStructureType    sType;
    const void        *pNext;
    VkImageCreateFlags flags;
    int32_t            imageType;
    VkFormat           format;
    VkExtent3D         extent;
    uint32_t           mipLevels;
    uint32_t           arrayLayers;
    int32_t            samples;
    int32_t            tiling;
    VkImageUsageFlags  usage;
    int32_t            sharingMode;
    uint32_t           queueFamilyIndexCount;
    const uint32_t    *pQueueFamilyIndices;
    int32_t            initialLayout;
} VkImageCreateInfo;

typedef struct VkExternalMemoryImageCreateInfo {
    VkStructureType                 sType;
    const void                     *pNext;
    VkExternalMemoryHandleTypeFlags handleTypes;
} VkExternalMemoryImageCreateInfo;

typedef struct VkMemoryAllocateInfo {
    VkStructureType sType;
    const void     *pNext;
    VkDeviceSize    allocationSize;
    uint32_t        memoryTypeIndex;
} VkMemoryAllocateInfo;

/* OHOS BufferHandle & OH_NativeBuffer */
typedef struct OHBufferHandle {
    int32_t  fd;
    int32_t  width;
    int32_t  stride;
    int32_t  height;
    int32_t  size;
    int32_t  format;
    uint64_t usage;
    void    *virAddr;
    uint64_t phyAddr;
    uint32_t reserveFds;
    uint32_t reserveInts;
    int32_t  reserve[0];
} OHBufferHandle;

typedef struct OH_NativeBuffer OH_NativeBuffer;

typedef struct OH_NativeBuffer_Config {
    int32_t  width;
    int32_t  height;
    int32_t  format;
    int32_t  usage;
    int32_t  stride;
} OH_NativeBuffer_Config;

typedef struct native_handle_t {
    int version;
    int numFds;
    int numInts;
    int data[];
} native_handle_t;

typedef struct AHardwareBuffer AHardwareBuffer;

typedef struct AHardwareBuffer_Desc {
    uint32_t width;
    uint32_t height;
    uint32_t layers;
    uint32_t format;
    uint64_t usage;
    uint32_t stride;
    uint32_t rfu0;
    uint64_t rfu1;
} AHardwareBuffer_Desc;

/* VK_OHOS_native_buffer & VK_ANDROID_native_buffer structs */
typedef struct VkNativeBufferOHOS {
    VkStructureType  sType;
    const void      *pNext;
    OHBufferHandle  *handle;
} VkNativeBufferOHOS;

typedef struct VkNativeBufferUsage2ANDROID {
    uint64_t consumer;
    uint64_t producer;
} VkNativeBufferUsage2ANDROID;

typedef struct VkNativeBufferANDROID {
    VkStructureType             sType;
    const void                 *pNext;
    const native_handle_t      *handle;
    int                         stride;
    int                         format;
    int                         usage;
    VkNativeBufferUsage2ANDROID usage2;
} VkNativeBufferANDROID;

typedef struct VkSwapchainImageCreateInfoCommon {
    VkStructureType sType;
    const void     *pNext;
    uint32_t        usage;
} VkSwapchainImageCreateInfoCommon;

typedef struct VkNativeBufferPropertiesCommon {
    VkStructureType sType;
    void           *pNext;
    VkDeviceSize    allocationSize;
    uint32_t        memoryTypeBits;
} VkNativeBufferPropertiesCommon;

typedef struct VkImportNativeBufferInfoOHOS {
    VkStructureType        sType;
    const void            *pNext;
    const OH_NativeBuffer *buffer;
} VkImportNativeBufferInfoOHOS;

typedef struct VkImportAndroidHardwareBufferInfoANDROID {
    VkStructureType          sType;
    const void              *pNext;
    struct AHardwareBuffer  *buffer;
} VkImportAndroidHardwareBufferInfoANDROID;

typedef struct VkExternalFormatCommon {
    VkStructureType sType;
    void           *pNext;
    uint64_t        externalFormat;
} VkExternalFormatCommon;

typedef struct VkPhysicalDeviceImageFormatInfo2 {
    VkStructureType    sType;
    const void        *pNext;
    VkFormat           format;
    int32_t            type;
    int32_t            tiling;
    VkImageUsageFlags  usage;
    VkImageCreateFlags flags;
} VkPhysicalDeviceImageFormatInfo2;

typedef struct VkPhysicalDeviceExternalImageFormatInfo {
    VkStructureType                 sType;
    const void                     *pNext;
    VkExternalMemoryHandleTypeFlags handleType;
} VkPhysicalDeviceExternalImageFormatInfo;

typedef struct VkExternalMemoryProperties {
    VkFlags                         externalMemoryFeatures;
    VkExternalMemoryHandleTypeFlags exportFromImportedHandleTypes;
    VkExternalMemoryHandleTypeFlags compatibleHandleTypes;
} VkExternalMemoryProperties;

typedef struct VkExternalImageFormatProperties {
    VkStructureType            sType;
    void                      *pNext;
    VkExternalMemoryProperties externalMemoryProperties;
} VkExternalImageFormatProperties;

typedef struct VkNativeBufferUsageCommon {
    VkStructureType sType;
    void           *pNext;
    uint64_t        usage;
} VkNativeBufferUsageCommon;

typedef struct VkSamplerYcbcrConversion_T *VkSamplerYcbcrConversion;

typedef struct VkSamplerYcbcrConversionCreateInfo {
    VkStructureType sType;
    const void     *pNext;
    VkFormat        format;
    int32_t         ycbcrModel;
    int32_t         ycbcrRange;
    int32_t         components[4];
    int32_t         xChromaOffset;
    int32_t         yChromaOffset;
    int32_t         chromaFilter;
    VkBool32        forceExplicitReconstruction;
} VkSamplerYcbcrConversionCreateInfo;

typedef struct VkPipelineCacheCreateInfo {
    VkStructureType sType;
    const void     *pNext;
    VkFlags         flags;
    size_t          initialDataSize;
    const void     *pInitialData;
} VkPipelineCacheCreateInfo;

typedef struct VkPipelineCacheHeaderVersionOne {
    uint32_t headerSize;
    uint32_t headerVersion;
    uint32_t vendorID;
    uint32_t deviceID;
    uint8_t  pipelineCacheUUID[16];
} VkPipelineCacheHeaderVersionOne;

typedef struct VkPhysicalDevicePropertiesPrefix {
    uint32_t apiVersion;
    uint32_t driverVersion;
    uint32_t vendorID;
    uint32_t deviceID;
    int32_t  deviceType;
    char     deviceName[256];
    uint8_t  pipelineCacheUUID[16];
    uint8_t  _pad[1536];
} VkPhysicalDevicePropertiesPrefix;

/* Android hardware/hardware.h + hardware/hwvulkan.h exact ARM64 ABI */
typedef struct hw_module_t hw_module_t;
typedef struct hw_device_t hw_device_t;

typedef struct hw_module_methods_t {
    int (*open)(const hw_module_t *module, const char *id, hw_device_t **device);
} hw_module_methods_t;

struct hw_module_t {
    uint32_t             tag;
    uint16_t             module_api_version;
    uint16_t             hal_api_version;
    const char          *id;
    const char          *name;
    const char          *author;
    hw_module_methods_t *methods;
    void                *dso;
    uint64_t             reserved[32 - 7];
};

struct hw_device_t {
    uint32_t     tag;
    uint32_t     version;
    hw_module_t *module;
    uint64_t     reserved[12];
    int        (*close)(hw_device_t *device);
};

typedef VkResult (*PFN_vkEnumerateInstanceExtensionProperties)(
    const char *pLayerName, uint32_t *pPropertyCount, VkExtensionProperties *pProperties);
typedef VkResult (*PFN_vkCreateInstance)(
    const VkInstanceCreateInfo *pCreateInfo, const void *pAllocator, VkInstance *pInstance);
typedef PFN_vkVoidFunction (*PFN_vkGetInstanceProcAddr)(VkInstance instance, const char *pName);
typedef PFN_vkVoidFunction (*PFN_vkGetDeviceProcAddr)(VkDevice device, const char *pName);
typedef VkResult (*PFN_vkEnumerateDeviceExtensionProperties)(
    VkPhysicalDevice physicalDevice, const char *pLayerName,
    uint32_t *pPropertyCount, VkExtensionProperties *pProperties);
typedef VkResult (*PFN_vkCreateDevice)(
    VkPhysicalDevice physicalDevice, const VkDeviceCreateInfo *pCreateInfo,
    const void *pAllocator, VkDevice *pDevice);
typedef void (*PFN_vkDestroyDevice)(VkDevice device, const void *pAllocator);
typedef VkResult (*PFN_vkCreateImage)(
    VkDevice device, const VkImageCreateInfo *pCreateInfo,
    const void *pAllocator, VkImage *pImage);
typedef void (*PFN_vkDestroyImage)(VkDevice device, VkImage image, const void *pAllocator);
typedef VkResult (*PFN_vkAllocateMemory)(
    VkDevice device, const VkMemoryAllocateInfo *pAllocateInfo,
    const void *pAllocator, VkDeviceMemory *pMemory);
typedef void (*PFN_vkFreeMemory)(VkDevice device, VkDeviceMemory memory, const void *pAllocator);
typedef void (*PFN_vkGetPhysicalDeviceProperties)(VkPhysicalDevice physicalDevice, void *pProperties);
typedef void (*PFN_vkGetPhysicalDeviceProperties2)(VkPhysicalDevice physicalDevice, void *pProperties);
typedef VkResult (*PFN_vkCreatePipelineCache)(
    VkDevice device, const VkPipelineCacheCreateInfo *pCreateInfo,
    const void *pAllocator, VkPipelineCache *pPipelineCache);
typedef void (*PFN_vkDestroyPipelineCache)(
    VkDevice device, VkPipelineCache pipelineCache, const void *pAllocator);
typedef VkResult (*PFN_vkGetPipelineCacheData)(
    VkDevice device, VkPipelineCache pipelineCache, size_t *pDataSize, void *pData);
typedef VkResult (*PFN_vkMergePipelineCaches)(
    VkDevice device, VkPipelineCache dstCache, uint32_t srcCacheCount,
    const VkPipelineCache *pSrcCaches);
typedef VkResult (*PFN_vkCreateGraphicsPipelines)(
    VkDevice device, VkPipelineCache pipelineCache, uint32_t createInfoCount,
    const void *pCreateInfos, const void *pAllocator, VkPipeline *pPipelines);
typedef VkResult (*PFN_vkCreateComputePipelines)(
    VkDevice device, VkPipelineCache pipelineCache, uint32_t createInfoCount,
    const void *pCreateInfos, const void *pAllocator, VkPipeline *pPipelines);
typedef VkResult (*PFN_vkGetPhysicalDeviceImageFormatProperties2)(
    VkPhysicalDevice physicalDevice,
    const VkPhysicalDeviceImageFormatInfo2 *pImageFormatInfo,
    void *pImageFormatProperties);
typedef VkResult (*PFN_vkCreateSamplerYcbcrConversion)(
    VkDevice device, const VkSamplerYcbcrConversionCreateInfo *pCreateInfo,
    const void *pAllocator, VkSamplerYcbcrConversion *pYcbcrConversion);
typedef VkResult (*PFN_vkGetSwapchainGrallocUsage2ANDROID)(
    VkDevice device, VkFormat format, VkImageUsageFlags imageUsage,
    uint32_t swapchainImageUsage, uint64_t *grallocConsumerUsage, uint64_t *grallocProducerUsage);
typedef VkResult (*PFN_vkGetSwapchainGrallocUsageANDROID)(
    VkDevice device, VkFormat format, VkImageUsageFlags imageUsage, int *grallocUsage);
typedef VkResult (*PFN_vkAcquireImageANDROID)(
    VkDevice device, VkImage image, int nativeFenceFd, VkSemaphore semaphore, VkFence fence);
typedef VkResult (*PFN_vkQueueSignalReleaseImageANDROID)(
    VkQueue queue, uint32_t waitSemaphoreCount, const VkSemaphore *pWaitSemaphores,
    VkImage image, int *pNativeFenceFd);
typedef VkResult (*PFN_vkGetAndroidHardwareBufferPropertiesANDROID)(
    VkDevice device, const AHardwareBuffer *buffer, void *pProperties);
typedef VkResult (*PFN_vkGetMemoryAndroidHardwareBufferANDROID)(
    VkDevice device, const void *pInfo, AHardwareBuffer **pBuffer);

typedef struct hwvulkan_device_t {
    hw_device_t                                common;
    PFN_vkEnumerateInstanceExtensionProperties EnumerateInstanceExtensionProperties;
    PFN_vkCreateInstance                       CreateInstance;
    PFN_vkGetInstanceProcAddr                  GetInstanceProcAddr;
} hwvulkan_device_t;

/* ---- Logging & TLS canary safety ---- */

typedef int (*hilog_print_fn)(int type, int level, unsigned int domain,
                              const char *tag, const char *fmt, ...);

static hilog_print_fn resolve_hilog_print(void)
{
    static hilog_print_fn s_hilog = NULL;
    static int s_probed = 0;
    if (!s_probed) {
        s_probed = 1;
        s_hilog = (hilog_print_fn)dlsym(RTLD_DEFAULT, "HiLogPrint");
        if (!s_hilog) {
            void *hl = dlopen("libhilog.so", RTLD_LAZY | RTLD_LOCAL);
            if (hl)
                s_hilog = (hilog_print_fn)dlsym(hl, "HiLogPrint");
        }
    }
    return s_hilog;
}

static void vk_log_warn(const char *fmt, ...)
{
    hilog_print_fn fn = resolve_hilog_print();
    if (!fn)
        return;
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    fn(3 /*LOG_CORE*/, 5 /*LOG_WARN*/, 0xD001400u, "HOA_HMOS6_VK", "%{public}s", buf);
}

static void vk_log(const char *fmt, ...)
{
    hilog_print_fn fn = resolve_hilog_print();
    if (!fn)
        return;
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    fn(3 /*LOG_CORE*/, 4 /*LOG_INFO*/, 0xD001400u, "HOA_HMOS6_VK", "%{public}s", buf);
}

/* Warm ARM64 OHOS musl TLS slot at TPIDR_EL0+0x28 before entering Android Bionic */
static void hoa_warm_musl_tls_slot(void)
{
    void *volatile p = calloc(1, 32);
    if (p)
        free(p);
}

static void hmos6_ensure_hybris_env(void)
{
    setenv("HYBRIS_LINKER_DIR", HYBRIS_DIR "/linker", 0);
    setenv("HYBRIS_EGLPLATFORM_DIR", HYBRIS_DIR, 0);
    setenv("HYBRIS_EGLPLATFORM", "ohos", 0);
    setenv("HYBRIS_GRALLOC_VERSION", "4", 0);
    setenv("HYBRIS_LD_LIBRARY_PATH",
           "/android/vendor/lib64:/android/vendor/lib64/egl:/android/vendor/lib64/hw:"
           "/android/system/lib64:/android/odm/lib64:"
           "/apex/com.android.vndk.v34/lib64:/apex/com.android.i18n/lib64:"
           "/apex/com.android.runtime/lib64/bionic",
           0);
}

__attribute__((constructor))
static void hmos6_vk_ctor(void)
{
    hmos6_ensure_hybris_env();
}

/* ---- Global Adreno 750 HAL & libhybris function table ---- */

static pthread_once_t g_vk_once = PTHREAD_ONCE_INIT;
static void *g_hybris_common = NULL;
static void *g_hybris_gralloc = NULL;
static void *(*g_android_dlopen)(const char *, int) = NULL;
static void *(*g_android_dlsym)(void *, const char *) = NULL;
static void  (*g_gralloc_init)(int) = NULL;
static int   (*g_gralloc_import)(const native_handle_t *, const native_handle_t **) = NULL;
static int   (*g_gralloc_release)(const native_handle_t *, int) = NULL;
static int   (*g_ahb_create_from_handle)(const AHardwareBuffer_Desc *, const native_handle_t *,
                                         int32_t, AHardwareBuffer **) = NULL;
static void  (*g_ahb_release)(AHardwareBuffer *) = NULL;
static void *(*g_bionic_new)(size_t) = NULL;
static void  (*g_gb_ctor)(void *, const native_handle_t *, int32_t,
                          uint32_t, uint32_t, int32_t, uint32_t,
                          uint64_t, uint32_t) = NULL;
static AHardwareBuffer *(*g_gb_to_ahb)(void *) = NULL;
static void  (*g_ref_inc)(const void *, const void *) = NULL;
static const OHBufferHandle *(*g_oh_nb_get_bh)(const OH_NativeBuffer *) = NULL;
static void  (*g_oh_nb_get_cfg)(OH_NativeBuffer *, OH_NativeBuffer_Config *) = NULL;

static void              *g_adreno_hal = NULL;
static hwvulkan_device_t *g_vkdev = NULL;

/* Cached per-device real Adreno pointers (up to 16 live VkDevices) */
#define MAX_VK_DEVICES 16
typedef struct HoaVkDevEntry {
    VkDevice                                     dev;
    PFN_vkGetDeviceProcAddr                      get_dpa;
    PFN_vkDestroyDevice                          destroy_device;
    PFN_vkCreateImage                            create_image;
    PFN_vkDestroyImage                           destroy_image;
    PFN_vkAllocateMemory                         alloc_memory;
    PFN_vkFreeMemory                             free_memory;
    PFN_vkGetSwapchainGrallocUsage2ANDROID       get_usage2;
    PFN_vkGetSwapchainGrallocUsageANDROID        get_usage1;
    PFN_vkAcquireImageANDROID                    acquire_img;
    PFN_vkQueueSignalReleaseImageANDROID         release_img;
    PFN_vkGetAndroidHardwareBufferPropertiesANDROID get_ahb_props;
    PFN_vkGetMemoryAndroidHardwareBufferANDROID  get_mem_ahb;
    PFN_vkCreateSamplerYcbcrConversion           create_ycbcr;
    PFN_vkCreateSamplerYcbcrConversion           create_ycbcr_khr;
    PFN_vkCreatePipelineCache                    create_pcache;
    PFN_vkDestroyPipelineCache                   destroy_pcache;
    PFN_vkGetPipelineCacheData                   get_pcache_data;
    PFN_vkMergePipelineCaches                    merge_pcaches;
    PFN_vkCreateGraphicsPipelines                create_gfx_pipelines;
    PFN_vkCreateComputePipelines                 create_comp_pipelines;
    VkPipelineCache                              master_pcache;
    uint32_t                                     vendor_id;
    uint32_t                                     device_id;
    uint8_t                                      pcache_uuid[16];
    size_t                                       last_synced_pcache_len;
    bool                                         has_pd_id;
    bool                                         closing;
    uint32_t                                     sync_refs;
} HoaVkDevEntry;

static pthread_mutex_t  g_dev_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t   g_dev_sync_cv = PTHREAD_COND_INITIALIZER;
static HoaVkDevEntry    g_devs[MAX_VK_DEVICES];
static pthread_rwlock_t g_dev_pcache_rwlocks[MAX_VK_DEVICES];

/* Imported native handles tied to VkImage so they stay alive until vkDestroyImage */
#define MAX_IMPORTED_IMGS 1024
typedef struct HoaImgHandle {
    VkImage                image;
    const native_handle_t *imported_nh;
    native_handle_t       *raw_nh;
    AHardwareBuffer       *ahb;
} HoaImgHandle;
static HoaImgHandle g_img_handles[MAX_IMPORTED_IMGS];

/* Imported AHardwareBuffers tied to VkDeviceMemory */
#define MAX_IMPORTED_MEMS 1024
typedef struct HoaMemAhb {
    VkDeviceMemory         mem;
    AHardwareBuffer       *ahb;
    const native_handle_t *imported_nh;
    native_handle_t       *raw_nh;
} HoaMemAhb;
static HoaMemAhb g_mem_ahbs[MAX_IMPORTED_MEMS];

/* Track latest VkInstance -> real PFN_vkEnumerateDeviceExtensionProperties / vkCreateDevice */
static PFN_vkEnumerateDeviceExtensionProperties    g_real_enum_dev_ext = NULL;
static PFN_vkCreateDevice                          g_real_create_device = NULL;
static PFN_vkGetPhysicalDeviceProperties           g_real_get_pd_props = NULL;
static PFN_vkGetPhysicalDeviceProperties2          g_real_get_pd_props2 = NULL;
static PFN_vkGetPhysicalDeviceProperties2          g_real_get_pd_props2_khr = NULL;
static PFN_vkGetPhysicalDeviceImageFormatProperties2 g_real_get_pd_img_fmt2 = NULL;
static PFN_vkGetPhysicalDeviceImageFormatProperties2 g_real_get_pd_img_fmt2_khr = NULL;
static PFN_vkGetDeviceProcAddr                     g_real_get_dev_proc_addr = NULL;

/* ---- ARM64 Static CFI-Safe Tail-Call Trampoline Table ----
 * Commercial HMOS 7 libddgr.z.so is built with Clang Cross-DSO CFI (-fsanitize=cfi-icall).
 * Indirect calls into musl-loaded non-CFI DSOs (this ICD) are marked UNCHECKED in musl's
 * cfi_shadow and pass fast-path; direct pointers into libhybris-mmap'd Android Bionic
 * /android/vendor/lib64/hw/vulkan.adreno.so hit INVALID in cfi_shadow -> SIGTRAP.
 * Each 16-byte slot lives in read-only .text of this DSO (zero W+X, ARMv8.5-A BTI c safe)
 * and tail-branches via x16 (AAPCS64 IP0) preserving all arguments, LR, and stack frame. */
#if defined(__aarch64__)
#define MAX_VK_TRAMPOLINES 1024u

__attribute__((visibility("hidden"), aligned(4096)))
void *g_vk_tramp_targets[MAX_VK_TRAMPOLINES];

extern const uint8_t hoa_vk_tramp_table[] __attribute__((visibility("hidden")));

__asm__(
    ".section .text.hoa_vk_tramp, \"ax\", @progbits\n"
    ".balign 16\n"
    ".globl hoa_vk_tramp_table\n"
    ".hidden hoa_vk_tramp_table\n"
    ".type hoa_vk_tramp_table, %function\n"
    "hoa_vk_tramp_table:\n"
    ".set hoa_vk_i, 0\n"
    ".rept 1024\n"
    "    hint #34\n"
    "    adrp x16, g_vk_tramp_targets + (hoa_vk_i * 8)\n"
    "    ldr  x16, [x16, :lo12:(g_vk_tramp_targets + (hoa_vk_i * 8))]\n"
    "    br   x16\n"
    ".set hoa_vk_i, hoa_vk_i + 1\n"
    ".endr\n"
    ".size hoa_vk_tramp_table, . - hoa_vk_tramp_table\n"
    ".previous\n"
);

static pthread_mutex_t g_tramp_lock = PTHREAD_MUTEX_INITIALIZER;
static uint32_t        g_tramp_count = 0;

static PFN_vkVoidFunction wrap_vk_trampoline(PFN_vkVoidFunction real_fn)
{
    if (!real_fn)
        return NULL;
    void *target = (void *)(uintptr_t)real_fn;
    uint32_t n = __atomic_load_n(&g_tramp_count, __ATOMIC_ACQUIRE);
    for (uint32_t i = 0; i < n; i++) {
        if (__atomic_load_n(&g_vk_tramp_targets[i], __ATOMIC_RELAXED) == target)
            return (PFN_vkVoidFunction)(uintptr_t)(hoa_vk_tramp_table + (size_t)i * 16u);
    }
    pthread_mutex_lock(&g_tramp_lock);
    n = g_tramp_count;
    for (uint32_t i = 0; i < n; i++) {
        if (g_vk_tramp_targets[i] == target) {
            pthread_mutex_unlock(&g_tramp_lock);
            return (PFN_vkVoidFunction)(uintptr_t)(hoa_vk_tramp_table + (size_t)i * 16u);
        }
    }
    if (n >= MAX_VK_TRAMPOLINES) {
        pthread_mutex_unlock(&g_tramp_lock);
        vk_log("trampoline table exhausted (%u)", n);
        return real_fn;
    }
    __atomic_store_n(&g_vk_tramp_targets[n], target, __ATOMIC_RELEASE);
    __atomic_store_n(&g_tramp_count, n + 1u, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&g_tramp_lock);
    return (PFN_vkVoidFunction)(uintptr_t)(hoa_vk_tramp_table + (size_t)n * 16u);
}
#else
static PFN_vkVoidFunction wrap_vk_trampoline(PFN_vkVoidFunction real_fn)
{
    return real_fn;
}
#endif

static void init_adreno_vulkan_once(void)
{
    for (int i = 0; i < MAX_VK_DEVICES; i++)
        pthread_rwlock_init(&g_dev_pcache_rwlocks[i], NULL);
    hmos6_ensure_hybris_env();
    hoa_warm_musl_tls_slot();

    /* Load via SONAME first so musl resolves libhybris-common.z.so & libgralloc.z.so
     * (and transitive DT_NEEDED libs: libui.z.so, libhardware.z.so, etc.) inside the
     * passthrough namespace (/chip_prod/lib64/passthrough -> ../hybris), sharing ONE
     * single libq.z.so Bionic linker instance with libhvgr_v200.so. */
    g_hybris_common = dlopen("libhybris-common.z.so", RTLD_NOW | RTLD_GLOBAL);
    if (!g_hybris_common)
        g_hybris_common = dlopen(HYBRIS_COMMON_PATH, RTLD_NOW | RTLD_GLOBAL);
    if (!g_hybris_common) {
        vk_log_warn("dlopen(libhybris-common.z.so) failed: %s", dlerror() ?: "unknown");
        return;
    }
    *(void **)&g_android_dlopen = dlsym(g_hybris_common, "android_dlopen");
    *(void **)&g_android_dlsym  = dlsym(g_hybris_common, "android_dlsym");
    if (!g_android_dlopen || !g_android_dlsym) {
        vk_log_warn("missing android_dlopen/android_dlsym in libhybris-common");
        return;
    }

    g_hybris_gralloc = dlopen("libgralloc.z.so", RTLD_NOW | RTLD_LOCAL);
    if (!g_hybris_gralloc)
        g_hybris_gralloc = dlopen(HYBRIS_GRALLOC_PATH, RTLD_NOW | RTLD_LOCAL);
    if (g_hybris_gralloc) {
        *(void **)&g_gralloc_init    = dlsym(g_hybris_gralloc, "hybris_gralloc_initialize");
        *(void **)&g_gralloc_import  = dlsym(g_hybris_gralloc, "hybris_gralloc_import_buffer");
        *(void **)&g_gralloc_release = dlsym(g_hybris_gralloc, "hybris_gralloc_release");
        if (g_gralloc_init)
            g_gralloc_init(0);
    }
    if (!g_gralloc_import) {
        vk_log_warn("libgralloc.z.so unavailable (import=%d): %s",
                    g_gralloc_import != NULL, dlerror() ?: "unknown");
    }

    /* Optional OH_NativeBuffer helpers for VK_OHOS_external_memory */
    *(void **)&g_oh_nb_get_bh  = dlsym(RTLD_DEFAULT, "OH_NativeBuffer_GetBufferHandle");
    *(void **)&g_oh_nb_get_cfg = dlsym(RTLD_DEFAULT, "OH_NativeBuffer_GetConfig");
    if (!g_oh_nb_get_bh || !g_oh_nb_get_cfg) {
        static const char *const nb_paths[] = {
            "/system/lib64/platformsdk/libnative_buffer.so",
            "libnative_buffer.so",
            "/system/lib64/ndk/libnative_buffer.so",
            NULL,
        };
        for (int i = 0; nb_paths[i] && (!g_oh_nb_get_bh || !g_oh_nb_get_cfg); i++) {
            void *nb_lib = dlopen(nb_paths[i], RTLD_LAZY | RTLD_LOCAL);
            if (!nb_lib)
                continue;
            if (!g_oh_nb_get_bh)
                *(void **)&g_oh_nb_get_bh = dlsym(nb_lib, "OH_NativeBuffer_GetBufferHandle");
            if (!g_oh_nb_get_cfg)
                *(void **)&g_oh_nb_get_cfg = dlsym(nb_lib, "OH_NativeBuffer_GetConfig");
        }
    }

    /* Silence Android Bionic liblog (/dev/socket/logdw does not exist under HMOS 7,
     * so every Adreno driver log call otherwise hits socket+connect+SELinux AVC+kauditd
     * 1,000+ times/sec inside RSUniRenderThread::Flush, costing 2.5-4.0 ms/frame). */
    void *liblog = g_android_dlopen("/android/system/lib64/liblog.so", RTLD_LAZY);
    if (liblog) {
        int32_t (*set_min_prio)(int32_t) = (int32_t (*)(int32_t))g_android_dlsym(
            liblog, "__android_log_set_minimum_priority");
        if (set_min_prio)
            (void)set_min_prio(8 /* ANDROID_LOG_SILENT */);
    }

    /* Load Android libnativewindow + libui/libutils/libc++ for AHB wrapping */
    void *anw = g_android_dlopen(ANDROID_NATIVEWINDOW, RTLD_LAZY);
    if (anw) {
        *(void **)&g_ahb_create_from_handle = g_android_dlsym(anw, "AHardwareBuffer_createFromHandle");
        *(void **)&g_ahb_release            = g_android_dlsym(anw, "AHardwareBuffer_release");
    }
    void *libui = g_android_dlopen(ANDROID_LIBUI, RTLD_LAZY);
    if (libui) {
        *(void **)&g_gb_ctor   = g_android_dlsym(
            libui, "_ZN7android13GraphicBufferC1EPK13native_handleNS0_16HandleWrapMethodEjjijmj");
        *(void **)&g_gb_to_ahb = g_android_dlsym(
            libui, "_ZN7android13GraphicBuffer17toAHardwareBufferEv");
    }
    void *libutils = g_android_dlopen(ANDROID_LIBUTILS, RTLD_LAZY);
    if (libutils) {
        *(void **)&g_ref_inc = g_android_dlsym(libutils, "_ZNK7android7RefBase9incStrongEPKv");
    }
    void *libcxx = g_android_dlopen(ANDROID_LIBCXX, RTLD_LAZY);
    if (libcxx) {
        *(void **)&g_bionic_new = g_android_dlsym(libcxx, "_Znwm");
    }

    g_adreno_hal = g_android_dlopen(ADRENO_VULKAN_HAL, RTLD_NOW);
    if (!g_adreno_hal) {
        vk_log("android_dlopen(%s) failed", ADRENO_VULKAN_HAL);
        return;
    }

    hw_module_t *hmi = (hw_module_t *)g_android_dlsym(g_adreno_hal, "HMI");
    if (!hmi || !hmi->methods || !hmi->methods->open) {
        vk_log("vulkan.adreno.so HMI missing");
        return;
    }

    hw_device_t *raw_dev = NULL;
    int rc = hmi->methods->open(hmi, "vk0", &raw_dev);
    if (rc != 0 || !raw_dev) {
        vk_log("vulkan.adreno.so HMI->open(vk0) failed rc=%d", rc);
        return;
    }
    g_vkdev = (hwvulkan_device_t *)raw_dev;
    vk_log("Adreno 750 Vulkan 1.3 HAL opened cleanly (name=%s gipa=%d gralloc=%d)",
           hmi->name ?: "adreno", g_vkdev->GetInstanceProcAddr != NULL,
           g_gralloc_import != NULL);
}

static bool ensure_vk_ready(void)
{
    pthread_once(&g_vk_once, init_adreno_vulkan_once);
    return g_vkdev != NULL && g_vkdev->GetInstanceProcAddr != NULL;
}

static HoaVkDevEntry *find_dev_locked(VkDevice dev)
{
    for (int i = 0; i < MAX_VK_DEVICES; i++) {
        if (g_devs[i].dev == dev)
            return &g_devs[i];
    }
    return NULL;
}

/* ---- OHOS BufferHandle <-> QTI Gralloc 4 native_handle_t conversion ---- */

/* Exact match to hmos7_buffer_vdi_hybris.c + liboniro_buffer_vdi.z.so AllocMem format table */
static uint32_t ohos_fmt_to_android_hal_fmt(int32_t ohos_fmt)
{
    switch (ohos_fmt) {
    case 3:  return 4;      /* PIXEL_FMT_RGB_565      -> HAL_PIXEL_FORMAT_RGB_565 */
    case 11: return 2;      /* PIXEL_FMT_RGBX_8888    -> HAL_PIXEL_FORMAT_RGBX_8888 */
    case 12: return 1;      /* PIXEL_FMT_RGBA_8888    -> HAL_PIXEL_FORMAT_RGBA_8888 */
    case 13: return 3;      /* PIXEL_FMT_RGB_888      -> HAL_PIXEL_FORMAT_RGB_888 */
    case 20: return 5;      /* PIXEL_FMT_BGRA_8888    -> HAL_PIXEL_FORMAT_BGRA_8888 */
    case 21: return 0x14;   /* PIXEL_FMT_YCBCR_422_SP -> HAL_PIXEL_FORMAT_YCbCr_422_I */
    case 22: return 0x10;   /* PIXEL_FMT_YCRCB_422_SP -> HAL_PIXEL_FORMAT_YCbCr_422_SP */
    case 23: return 0x11;   /* PIXEL_FMT_YCBCR_420_P  -> HAL_PIXEL_FORMAT_YCrCb_420_SP */
    case 24: return 0x23;   /* PIXEL_FMT_YCBCR_420_SP -> HAL_PIXEL_FORMAT_YCbCr_420_888 */
    case 25: return 0x11;   /* PIXEL_FMT_YCRCB_420_SP -> HAL_PIXEL_FORMAT_YCrCb_420_SP */
    case 34: return 0x2b;   /* PIXEL_FMT_RGBA_1010102 -> HAL_PIXEL_FORMAT_RGBA_1010102 */
    case 35: return 0x36;   /* PIXEL_FMT_YCBCR_P010   -> HAL_PIXEL_FORMAT_YCBCR_P010 */
    case 36: return 0x36;   /* PIXEL_FMT_YCRCB_P010   -> HAL_PIXEL_FORMAT_YCBCR_P010 */
    case 38: return 0x21;   /* PIXEL_FMT_BLOB         -> HAL_PIXEL_FORMAT_BLOB */
    case 39: return 0x16;   /* PIXEL_FMT_RGBA16_FLOAT -> HAL_PIXEL_FORMAT_RGBA_FP16 */
    default: return 0x22;   /* HAL_PIXEL_FORMAT_IMPLEMENTATION_DEFINED */
    }
}

static bool is_yuv_hal_fmt(uint32_t hal_fmt)
{
    return hal_fmt == 0x10 || hal_fmt == 0x11 || hal_fmt == 0x14 ||
           hal_fmt == 0x23 || hal_fmt == 0x36;
}

/* Exact OHOS DisplayComposerType.idl HBM_USE_* bits */
#define HOA_HBM_USE_CPU_READ    (1ULL << 0)
#define HOA_HBM_USE_CPU_WRITE   (1ULL << 1)
#define HOA_HBM_USE_MEM_DMA     (1ULL << 3)
#define HOA_HBM_USE_HW_RENDER   (1ULL << 8)
#define HOA_HBM_USE_HW_TEXTURE  (1ULL << 9)
#define HOA_HBM_USE_HW_COMPOSER (1ULL << 10)

static uint64_t ohos_usage_to_android_usage(uint64_t ohos_usage, uint32_t hal_fmt)
{
    uint64_t u = 0x100u; /* GPU_TEXTURE */
    if (ohos_usage & HOA_HBM_USE_CPU_READ)    u |= 0x3ull;   /* SW_READ */
    if (ohos_usage & HOA_HBM_USE_CPU_WRITE)   u |= 0x30ull;  /* SW_WRITE */
    if ((ohos_usage & HOA_HBM_USE_HW_RENDER) && !is_yuv_hal_fmt(hal_fmt))
        u |= 0x200ull; /* GPU_RENDER_TARGET */
    if (ohos_usage & HOA_HBM_USE_HW_TEXTURE)  u |= 0x100ull; /* GPU_TEXTURE */
    if (ohos_usage & HOA_HBM_USE_HW_COMPOSER) u |= 0x800ull; /* COMPOSER */
    return u;
}

static uint64_t android_usage_to_ohos_usage(uint64_t consumer, uint64_t producer)
{
    uint64_t merged = consumer | producer;
    uint64_t ohos = HOA_HBM_USE_MEM_DMA | HOA_HBM_USE_HW_RENDER | HOA_HBM_USE_HW_TEXTURE;
    if (merged & 0x3ull)   ohos |= HOA_HBM_USE_CPU_READ;
    if (merged & 0x30ull)  ohos |= HOA_HBM_USE_CPU_WRITE;
    if (merged & 0x800ull) ohos |= HOA_HBM_USE_HW_COMPOSER;
    return ohos;
}

static uint32_t ohos_fmt_bpp(int32_t ohos_fmt)
{
    switch (ohos_fmt) {
    case 3:  return 2; /* RGB_565 */
    case 13: return 3; /* RGB_888 */
    case 11: case 12: case 20: case 34: return 4; /* RGBX/RGBA/BGRA/RGBA_1010102 */
    case 39: return 8; /* RGBA16_FLOAT */
    case 21: case 22: case 35: case 36: return 2; /* YUV 422 / P010 */
    case 23: case 24: case 25: case 38: return 1; /* YUV 420 / BLOB */
    default: return 4;
    }
}

/* Convert OHOS BufferHandle stride (bytes) -> Android/QTI Gralloc pixel stride. */
static uint32_t ohos_bh_pixel_stride(const OHBufferHandle *bh)
{
    if (!bh)
        return 1u;
    if (bh->reserveInts >= 6u && bh->reserveInts <= 256u && bh->reserveFds <= 16u) {
        const int32_t *ints = &bh->reserve[bh->reserveFds];
        for (uint32_t i = 0; i + 6u <= bh->reserveInts; i++) {
            uint32_t m = (uint32_t)ints[i];
            if (m == 0x6d736d67u || m == 0x676d736du) {
                int32_t aw = ints[i + 2];
                int32_t uw = ints[i + 4];
                int32_t uh = ints[i + 5];
                if (uw == bh->width && uh == bh->height && aw >= bh->width)
                    return (uint32_t)aw;
            }
        }
    }
    uint32_t w = (bh->width > 0) ? (uint32_t)bh->width : 1u;
    uint32_t bpp = ohos_fmt_bpp(bh->format);
    if (bh->stride > 0) {
        uint32_t s = (uint32_t)bh->stride;
        if (bpp > 1u && s >= w * bpp && (s % bpp) == 0u)
            return s / bpp;
        if (s >= w)
            return s;
    }
    return w;
}

static native_handle_t *build_raw_native_handle_from_ohos_bh(const OHBufferHandle *bh)
{
    if (!bh || bh->fd < 0)
        return NULL;

    const int kPtrSlots = 4;
    int numFds = 1 + (int)bh->reserveFds;
    int numInts = ((int)bh->reserveInts > kPtrSlots) ? ((int)bh->reserveInts - kPtrSlots) : 0;
    if (numFds <= 0 || numFds > 32 || numInts < 0 || numInts > 256)
        return NULL;

    size_t bytes = sizeof(native_handle_t) + (size_t)(numFds + numInts) * sizeof(int);
    native_handle_t *raw = (native_handle_t *)calloc(1, bytes);
    if (!raw)
        return NULL;
    raw->version = (int)sizeof(native_handle_t);
    raw->numFds  = numFds;
    raw->numInts = numInts;
    raw->data[0] = bh->fd;
    for (int i = 0; i < (int)bh->reserveFds; i++)
        raw->data[1 + i] = bh->reserve[i];
    for (int i = 0; i < numInts; i++)
        raw->data[numFds + i] = bh->reserve[bh->reserveFds + i];
    return raw;
}

static uint32_t g_gralloc_imp_fail_logs = 0;

/* Reconstruct raw QTI Gralloc 4 native_handle_t from OHBufferHandle (matches ohos_window.cpp).
 * Excludes trailing kPtrSlots=4 bookkeeping ints appended by hybris_buffer_vdi_impl.
 * NEVER return an unimported raw handle to vulkan.adreno.so: an unimported QTI Gralloc 4
 * private_handle_t retains allocator_host's stale base_metadata VA and causes SIGSEGV
 * (SEGV_MAPERR / SEGV_ACCERR) when Adreno dereferences metadata in render_service or apps. */
static const native_handle_t *import_native_handle_from_ohos_bh(
    const OHBufferHandle *bh, native_handle_t **out_raw)
{
    *out_raw = NULL;
    if (!g_gralloc_import) {
        if (g_gralloc_imp_fail_logs < 8) {
            g_gralloc_imp_fail_logs++;
            vk_log_warn("import_nh refused: g_gralloc_import is NULL");
        }
        return NULL;
    }
    native_handle_t *raw = build_raw_native_handle_from_ohos_bh(bh);
    if (!raw)
        return NULL;

    const native_handle_t *imported = NULL;
    int rc = g_gralloc_import(raw, &imported);
    if (rc == 0 && imported) {
        *out_raw = raw;
        return imported;
    }
    if (g_gralloc_imp_fail_logs < 8) {
        g_gralloc_imp_fail_logs++;
        vk_log_warn("import_nh hybris_gralloc_import_buffer failed rc=%d fd=%d %dx%d fmt=%d",
                    rc, bh ? bh->fd : -1, bh ? bh->width : -1, bh ? bh->height : -1,
                    bh ? bh->format : -1);
    }
    free(raw);
    return NULL;
}

static void free_imported_handle(const native_handle_t *imported, native_handle_t *raw)
{
    if (imported && imported != raw && g_gralloc_release)
        g_gralloc_release(imported, 0 /* was_allocated=0 -> mapper free_buffer */);
    if (raw)
        free(raw);
}

/* Android libnativewindow.so AHardwareBuffer_CreateFromHandleMethod exact ABI:
 * 2 = REGISTER_HANDLE (takes ownership & frees), 3 = CLONE_HANDLE (safe dup+import). */
#define HOA_AHB_METHOD_CLONE 3

static uint32_t g_ahb_fail_logs = 0;
static uint32_t g_ahb_wrap_logs = 0;

static AHardwareBuffer *wrap_ohos_nb_as_ahb(
    const OH_NativeBuffer *nb, const native_handle_t **out_imp, native_handle_t **out_raw)
{
    *out_imp = NULL;
    *out_raw = NULL;
    if (!nb || !g_oh_nb_get_bh || (!g_ahb_create_from_handle && !g_gb_ctor)) {
        if (g_ahb_fail_logs < 12) {
            g_ahb_fail_logs++;
            vk_log("wrap_ahb precond fail nb=%d get_bh=%d create=%d",
                   nb != NULL, g_oh_nb_get_bh != NULL, g_ahb_create_from_handle != NULL);
        }
        return NULL;
    }

    const OHBufferHandle *bh = g_oh_nb_get_bh(nb);
    if (!bh)
        return NULL;

    native_handle_t *raw = build_raw_native_handle_from_ohos_bh(bh);
    if (!raw) {
        if (g_ahb_fail_logs < 12) {
            g_ahb_fail_logs++;
            vk_log_warn("wrap_ahb bad_bh fd=%d rfds=%u rints=%u %dx%d fmt=%d",
                        bh->fd, bh->reserveFds, bh->reserveInts, bh->width, bh->height, bh->format);
        }
        return NULL;
    }

    AHardwareBuffer_Desc desc;
    memset(&desc, 0, sizeof(desc));
    desc.width  = (uint32_t)(bh->width > 0 ? bh->width : 1);
    desc.height = (uint32_t)(bh->height > 0 ? bh->height : 1);
    desc.layers = 1;
    desc.format = ohos_fmt_to_android_hal_fmt(bh->format);
    desc.stride = ohos_bh_pixel_stride(bh);
    if (g_oh_nb_get_cfg) {
        OH_NativeBuffer_Config cfg;
        memset(&cfg, 0, sizeof(cfg));
        g_oh_nb_get_cfg((OH_NativeBuffer *)nb, &cfg);
        if (cfg.width > 0)  desc.width  = (uint32_t)cfg.width;
        if (cfg.height > 0) desc.height = (uint32_t)cfg.height;
        if (cfg.format > 0) desc.format = ohos_fmt_to_android_hal_fmt(cfg.format);
    }
    desc.usage = ohos_usage_to_android_usage(bh->usage, desc.format);

    AHardwareBuffer *ahb = NULL;
    uint32_t orig_fmt = desc.format;
    uint64_t orig_usage = desc.usage;
    int rc = -1;

    /* Stage 1: Try AHardwareBuffer_createFromHandle(CLONE) across liboniro_buffer_vdi.z.so's
     * exact Gralloc 4 allocation usage set, trying any previously learned winning Android usage
     * for (ohos_fmt, bh->usage) first to avoid repeated IMapper4 Binder IPC misses during UI
     * animations and Recent Tasks transitions. */
    if (g_ahb_create_from_handle) {
        typedef struct {
            int32_t ohos_fmt;
            uint64_t ohos_usage;
            uint64_t win_usage;
            bool valid;
        } HoaUsageHint;
        static pthread_mutex_t s_hint_mu = PTHREAD_MUTEX_INITIALIZER;
        static HoaUsageHint s_hints[16];
        static uint32_t s_hint_next = 0u;

        uint64_t cached_usage = 0ULL;
        bool has_cached = false;
        pthread_mutex_lock(&s_hint_mu);
        for (size_t k = 0; k < 16u; k++) {
            if (s_hints[k].valid &&
                s_hints[k].ohos_fmt == bh->format &&
                s_hints[k].ohos_usage == bh->usage) {
                cached_usage = s_hints[k].win_usage;
                has_cached = true;
                break;
            }
        }
        pthread_mutex_unlock(&s_hint_mu);

        if (has_cached) {
            desc.format = orig_fmt;
            desc.usage  = cached_usage;
            rc = g_ahb_create_from_handle(&desc, raw, HOA_AHB_METHOD_CLONE, &ahb);
        }

        if (rc != 0 || !ahb) {
            const uint64_t usage_ladder[] = {
                orig_usage,
                0xb22ULL,   /* SW_READ_RARELY | SW_WRITE_RARELY | GPU_TEXTURE | GPU_RENDER_TARGET | COMPOSER (liboniro_buffer_vdi video/YUV420) */
                0x322ULL,   /* SW_READ_RARELY | SW_WRITE_RARELY | GPU_TEXTURE | GPU_RENDER_TARGET */
                0x22ULL,    /* SW_READ_RARELY | SW_WRITE_RARELY (CPU-only PixelMap / Recent Tasks capture) */
                0x302ULL,   /* SW_READ_RARELY | GPU_TEXTURE | GPU_RENDER_TARGET */
                0xb02ULL,   /* SW_READ_RARELY | GPU_TEXTURE | GPU_RENDER_TARGET | COMPOSER */
                0xb33ULL,   /* SW_READ_OFTEN | SW_WRITE_OFTEN | GPU_TEXTURE | GPU_RENDER_TARGET | COMPOSER */
                0x333ULL,   /* SW_READ_OFTEN | SW_WRITE_OFTEN | GPU_TEXTURE | GPU_RENDER_TARGET */
                0x10b22ULL, /* VIDEO_ENCODER | 0xb22 */
                0x20b22ULL, /* CAMERA_WRITE | 0xb22 */
                0x40b22ULL, /* CAMERA_READ | 0xb22 */
                0x100ULL,   /* GPU_TEXTURE */
                0x133ULL,   /* SW_READ_OFTEN | SW_WRITE_OFTEN | GPU_TEXTURE */
                0x33ULL,    /* SW_READ_OFTEN | SW_WRITE_OFTEN */
            };
            for (size_t i = 0; i < sizeof(usage_ladder) / sizeof(usage_ladder[0]); i++) {
                if (has_cached && usage_ladder[i] == cached_usage)
                    continue;
                bool dup_u = false;
                for (size_t j = 0; j < i; j++) {
                    if (usage_ladder[j] == usage_ladder[i]) {
                        dup_u = true;
                        break;
                    }
                }
                if (dup_u)
                    continue;
                desc.format = orig_fmt;
                desc.usage  = usage_ladder[i];
                rc = g_ahb_create_from_handle(&desc, raw, HOA_AHB_METHOD_CLONE, &ahb);
                if (rc == 0 && ahb) {
                    pthread_mutex_lock(&s_hint_mu);
                    bool updated = false;
                    for (size_t k = 0; k < 16u; k++) {
                        if (s_hints[k].valid &&
                            s_hints[k].ohos_fmt == bh->format &&
                            s_hints[k].ohos_usage == bh->usage) {
                            s_hints[k].win_usage = usage_ladder[i];
                            updated = true;
                            break;
                        }
                    }
                    if (!updated) {
                        uint32_t idx = (s_hint_next++) & 15u;
                        s_hints[idx].ohos_fmt = bh->format;
                        s_hints[idx].ohos_usage = bh->usage;
                        s_hints[idx].win_usage = usage_ladder[i];
                        s_hints[idx].valid = true;
                    }
                    pthread_mutex_unlock(&s_hint_mu);
                    break;
                }
            }
        }
        if ((rc != 0 || !ahb) && orig_fmt != 0x22) {
            desc.format = 0x22;
            desc.usage = 0x100ULL;
            rc = g_ahb_create_from_handle(&desc, raw, HOA_AHB_METHOD_CLONE, &ahb);
        }
    }
    free(raw);
    if (rc == 0 && ahb)
        return ahb;

    /* Stage 2: Guaranteed fallback via hybris_gralloc_import_buffer (bypasses QTI
     * IMapper4::validateBufferSize usage mismatch) + Bionic GraphicBuffer(WRAP_HANDLE,
     * mOwner=ownNone) so caller retains clean ownership and releases via free_imported_handle. */
    if (g_bionic_new && g_gb_ctor && g_gb_to_ahb && g_ref_inc) {
        native_handle_t *imp_raw = NULL;
        const native_handle_t *imp = import_native_handle_from_ohos_bh(bh, &imp_raw);
        if (imp) {
            void *gb = g_bionic_new(HOA_BIONIC_GRAPHIC_BUFFER_SIZE);
            if (gb) {
                memset(gb, 0, HOA_BIONIC_GRAPHIC_BUFFER_SIZE);
                g_gb_ctor(gb, imp, HOA_GB_WRAP_HANDLE,
                          desc.width, desc.height, (int32_t)orig_fmt, 1u,
                          orig_usage, desc.stride);
                g_ref_inc(gb, &ahb);
                ahb = g_gb_to_ahb(gb);
                if (ahb) {
                    *out_imp = imp;
                    *out_raw = imp_raw;
                    if (g_ahb_wrap_logs < 8) {
                        g_ahb_wrap_logs++;
                        vk_log("wrap_ahb WRAP_HANDLE ok %ux%u st=%u ofmt=%d hfmt=0x%x u=0x%llx",
                               desc.width, desc.height, desc.stride, bh->format,
                               orig_fmt, (unsigned long long)orig_usage);
                    }
                    return ahb;
                }
            }
            free_imported_handle(imp, imp_raw);
        }
    }

    if (g_ahb_fail_logs < 12) {
        g_ahb_fail_logs++;
        vk_log_warn("wrap_ahb createFromHandle rc=%d w=%u h=%u st=%u bh_st=%d ofmt=%d hfmt=0x%x u=0x%llx",
                    rc, desc.width, desc.height, desc.stride, bh->stride, bh->format,
                    orig_fmt, (unsigned long long)orig_usage);
    }
    return NULL;
}

/* ---- Shim implementations ---- */

static VkResult shim_vkEnumerateInstanceExtensionProperties(
    const char *pLayerName, uint32_t *pPropertyCount, VkExtensionProperties *pProperties)
{
    hoa_warm_musl_tls_slot();
    if (!ensure_vk_ready())
        return VK_ERROR_INITIALIZATION_FAILED;
    if (g_vkdev->EnumerateInstanceExtensionProperties)
        return g_vkdev->EnumerateInstanceExtensionProperties(pLayerName, pPropertyCount, pProperties);
    PFN_vkEnumerateInstanceExtensionProperties fn =
        (PFN_vkEnumerateInstanceExtensionProperties)g_vkdev->GetInstanceProcAddr(
            NULL, "vkEnumerateInstanceExtensionProperties");
    return fn ? fn(pLayerName, pPropertyCount, pProperties) : VK_ERROR_INITIALIZATION_FAILED;
}

static VkResult shim_vkCreateInstance(
    const VkInstanceCreateInfo *pCreateInfo, const void *pAllocator, VkInstance *pInstance)
{
    hoa_warm_musl_tls_slot();
    if (!ensure_vk_ready())
        return VK_ERROR_INITIALIZATION_FAILED;

    /* Strip OHOS-only instance extensions handled by Commercial libvulkan_swapchain.so */
    VkInstanceCreateInfo ci = *pCreateInfo;
    const char *filtered[64];
    uint32_t n = 0;
    if (ci.enabledExtensionCount > 0 && ci.ppEnabledExtensionNames) {
        for (uint32_t i = 0; i < ci.enabledExtensionCount && n < 64; i++) {
            const char *e = ci.ppEnabledExtensionNames[i];
            if (!e) continue;
            if (strcmp(e, "VK_OHOS_surface") == 0 ||
                strcmp(e, "VK_KHR_surface") == 0 ||
                strcmp(e, "VK_EXT_swapchain_colorspace") == 0 ||
                strcmp(e, "VK_KHR_get_surface_capabilities2") == 0)
                continue;
            filtered[n++] = e;
        }
        ci.enabledExtensionCount = n;
        ci.ppEnabledExtensionNames = filtered;
    }

    VkResult res = g_vkdev->CreateInstance(&ci, pAllocator, pInstance);
    if (res == VK_SUCCESS && pInstance && *pInstance) {
        g_real_enum_dev_ext = (PFN_vkEnumerateDeviceExtensionProperties)
            g_vkdev->GetInstanceProcAddr(*pInstance, "vkEnumerateDeviceExtensionProperties");
        g_real_create_device = (PFN_vkCreateDevice)
            g_vkdev->GetInstanceProcAddr(*pInstance, "vkCreateDevice");
        g_real_get_pd_props = (PFN_vkGetPhysicalDeviceProperties)
            g_vkdev->GetInstanceProcAddr(*pInstance, "vkGetPhysicalDeviceProperties");
        g_real_get_pd_props2 = (PFN_vkGetPhysicalDeviceProperties2)
            g_vkdev->GetInstanceProcAddr(*pInstance, "vkGetPhysicalDeviceProperties2");
        g_real_get_pd_props2_khr = (PFN_vkGetPhysicalDeviceProperties2)
            g_vkdev->GetInstanceProcAddr(*pInstance, "vkGetPhysicalDeviceProperties2KHR");
        g_real_get_pd_img_fmt2 = (PFN_vkGetPhysicalDeviceImageFormatProperties2)
            g_vkdev->GetInstanceProcAddr(*pInstance, "vkGetPhysicalDeviceImageFormatProperties2");
        g_real_get_pd_img_fmt2_khr = (PFN_vkGetPhysicalDeviceImageFormatProperties2)
            g_vkdev->GetInstanceProcAddr(*pInstance, "vkGetPhysicalDeviceImageFormatProperties2KHR");
        g_real_get_dev_proc_addr = (PFN_vkGetDeviceProcAddr)
            g_vkdev->GetInstanceProcAddr(*pInstance, "vkGetDeviceProcAddr");
    }
    return res;
}

static VkResult shim_vkEnumerateDeviceExtensionProperties(
    VkPhysicalDevice physicalDevice, const char *pLayerName,
    uint32_t *pPropertyCount, VkExtensionProperties *pProperties)
{
    hoa_warm_musl_tls_slot();
    if (!g_real_enum_dev_ext || !pPropertyCount)
        return VK_ERROR_INITIALIZATION_FAILED;
    if (pLayerName != NULL)
        return g_real_enum_dev_ext(physicalDevice, pLayerName, pPropertyCount, pProperties);

    uint32_t baseCount = 0;
    VkResult res = g_real_enum_dev_ext(physicalDevice, NULL, &baseCount, NULL);
    if (res != VK_SUCCESS)
        return res;

    VkExtensionProperties *tmp = (VkExtensionProperties *)calloc(baseCount + 2, sizeof(*tmp));
    if (!tmp)
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    res = g_real_enum_dev_ext(physicalDevice, NULL, &baseCount, tmp);
    if (res != VK_SUCCESS && res != VK_INCOMPLETE) {
        free(tmp);
        return res;
    }

    bool has_android_nb = false, has_android_ahb = false;
    bool has_ohos_nb = false, has_ohos_ext = false;
    for (uint32_t i = 0; i < baseCount; i++) {
        if (strcmp(tmp[i].extensionName, "VK_ANDROID_native_buffer") == 0)
            has_android_nb = true;
        else if (strcmp(tmp[i].extensionName, "VK_ANDROID_external_memory_android_hardware_buffer") == 0)
            has_android_ahb = true;
        else if (strcmp(tmp[i].extensionName, "VK_OHOS_native_buffer") == 0)
            has_ohos_nb = true;
        else if (strcmp(tmp[i].extensionName, "VK_OHOS_external_memory") == 0)
            has_ohos_ext = true;
    }

    uint32_t total = baseCount;
    if (has_android_nb && !has_ohos_nb) {
        snprintf(tmp[total].extensionName, VK_MAX_EXTENSION_NAME_SIZE, "%s", "VK_OHOS_native_buffer");
        tmp[total].specVersion = 1;
        total++;
    }
    if (has_android_ahb && !has_ohos_ext) {
        snprintf(tmp[total].extensionName, VK_MAX_EXTENSION_NAME_SIZE, "%s", "VK_OHOS_external_memory");
        tmp[total].specVersion = 1;
        total++;
    }

    if (!pProperties) {
        *pPropertyCount = total;
        free(tmp);
        return VK_SUCCESS;
    }

    uint32_t toCopy = (*pPropertyCount < total) ? *pPropertyCount : total;
    memcpy(pProperties, tmp, toCopy * sizeof(*tmp));
    *pPropertyCount = toCopy;
    free(tmp);
    return (toCopy < total) ? VK_INCOMPLETE : VK_SUCCESS;
}

static void shim_vkGetPhysicalDeviceProperties2_common(
    PFN_vkGetPhysicalDeviceProperties2 real_fn, VkPhysicalDevice pd, void *pProps)
{
    hoa_warm_musl_tls_slot();
    if (!real_fn)
        return;

    /* Rewrite VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PRESENTATION_PROPERTIES_OHOS <-> ANDROID in place */
    VkBaseOutStructure *pres_nodes[4];
    int n_pres = 0;
    for (VkBaseOutStructure *s = (VkBaseOutStructure *)pProps; s; s = s->pNext) {
        if (s->sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PRESENTATION_PROPERTIES_OHOS && n_pres < 4) {
            s->sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PRESENTATION_PROPERTIES_ANDROID;
            pres_nodes[n_pres++] = s;
        }
    }
    real_fn(pd, pProps);
    for (int i = 0; i < n_pres; i++)
        pres_nodes[i]->sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PRESENTATION_PROPERTIES_OHOS;
}

static void shim_vkGetPhysicalDeviceProperties2(VkPhysicalDevice pd, void *pProps)
{
    shim_vkGetPhysicalDeviceProperties2_common(g_real_get_pd_props2, pd, pProps);
}

static void shim_vkGetPhysicalDeviceProperties2KHR(VkPhysicalDevice pd, void *pProps)
{
    shim_vkGetPhysicalDeviceProperties2_common(
        g_real_get_pd_props2_khr ?: g_real_get_pd_props2, pd, pProps);
}

static VkResult shim_vkGetPhysicalDeviceImageFormatProperties2_common(
    PFN_vkGetPhysicalDeviceImageFormatProperties2 real_fn,
    VkPhysicalDevice pd,
    const VkPhysicalDeviceImageFormatInfo2 *pImageFormatInfo,
    void *pImageFormatProperties)
{
    hoa_warm_musl_tls_slot();
    if (!real_fn || !pImageFormatInfo || !pImageFormatProperties)
        return VK_ERROR_INITIALIZATION_FAILED;

    VkExternalMemoryHandleTypeFlags orig_ohos_bit = 0;
    for (const VkBaseInStructure *s = (const VkBaseInStructure *)pImageFormatInfo->pNext; s; s = s->pNext) {
        if (s->sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_IMAGE_FORMAT_INFO) {
            const VkPhysicalDeviceExternalImageFormatInfo *ext =
                (const VkPhysicalDeviceExternalImageFormatInfo *)s;
            if (ext->handleType & (VK_EXTERNAL_MEMORY_HANDLE_TYPE_OH_NATIVE_BUFFER_BIT_OHOS |
                                   VK_EXTERNAL_MEMORY_HANDLE_TYPE_OHOS_NATIVE_BUFFER_BIT_OHOS)) {
                orig_ohos_bit = ext->handleType;
            }
            break;
        }
    }

    VkPhysicalDeviceImageFormatInfo2 info_copy;
    VkPhysicalDeviceExternalImageFormatInfo ext_copy;
    const VkPhysicalDeviceImageFormatInfo2 *call_info = pImageFormatInfo;
    if (orig_ohos_bit) {
        info_copy = *pImageFormatInfo;
        const void *chain = NULL;
        const void **tail = &chain;
        for (const VkBaseInStructure *s = (const VkBaseInStructure *)pImageFormatInfo->pNext; s; s = s->pNext) {
            if (s->sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_IMAGE_FORMAT_INFO) {
                ext_copy = *(const VkPhysicalDeviceExternalImageFormatInfo *)s;
                ext_copy.handleType = VK_EXTERNAL_MEMORY_HANDLE_TYPE_ANDROID_HARDWARE_BUFFER_BIT_ANDROID;
                *tail = &ext_copy;
                tail = &ext_copy.pNext;
                break;
            }
        }
        info_copy.pNext = chain;
        call_info = &info_copy;
    }

    VkNativeBufferUsageCommon *usage_node = NULL;
    for (VkBaseOutStructure *s = (VkBaseOutStructure *)pImageFormatProperties; s; s = s->pNext) {
        if (s->sType == VK_STRUCTURE_TYPE_NATIVE_BUFFER_USAGE_OHOS) {
            s->sType = VK_STRUCTURE_TYPE_ANDROID_HARDWARE_BUFFER_USAGE_ANDROID;
            usage_node = (VkNativeBufferUsageCommon *)s;
            break;
        }
    }

    VkResult res = real_fn(pd, call_info, pImageFormatProperties);

    if (usage_node) {
        usage_node->sType = VK_STRUCTURE_TYPE_NATIVE_BUFFER_USAGE_OHOS;
        if (res == VK_SUCCESS)
            usage_node->usage = android_usage_to_ohos_usage(usage_node->usage, usage_node->usage);
    }
    if (res == VK_SUCCESS && orig_ohos_bit) {
        for (VkBaseOutStructure *s = (VkBaseOutStructure *)pImageFormatProperties; s; s = s->pNext) {
            if (s->sType == VK_STRUCTURE_TYPE_EXTERNAL_IMAGE_FORMAT_PROPERTIES) {
                VkExternalImageFormatProperties *ep = (VkExternalImageFormatProperties *)s;
                if (ep->externalMemoryProperties.exportFromImportedHandleTypes &
                    VK_EXTERNAL_MEMORY_HANDLE_TYPE_ANDROID_HARDWARE_BUFFER_BIT_ANDROID)
                    ep->externalMemoryProperties.exportFromImportedHandleTypes |= orig_ohos_bit;
                if (ep->externalMemoryProperties.compatibleHandleTypes &
                    VK_EXTERNAL_MEMORY_HANDLE_TYPE_ANDROID_HARDWARE_BUFFER_BIT_ANDROID)
                    ep->externalMemoryProperties.compatibleHandleTypes |= orig_ohos_bit;
            }
        }
    }
    return res;
}

static VkResult shim_vkGetPhysicalDeviceImageFormatProperties2(
    VkPhysicalDevice pd,
    const VkPhysicalDeviceImageFormatInfo2 *pImageFormatInfo,
    void *pImageFormatProperties)
{
    return shim_vkGetPhysicalDeviceImageFormatProperties2_common(
        g_real_get_pd_img_fmt2, pd, pImageFormatInfo, pImageFormatProperties);
}

static VkResult shim_vkGetPhysicalDeviceImageFormatProperties2KHR(
    VkPhysicalDevice pd,
    const VkPhysicalDeviceImageFormatInfo2 *pImageFormatInfo,
    void *pImageFormatProperties)
{
    return shim_vkGetPhysicalDeviceImageFormatProperties2_common(
        g_real_get_pd_img_fmt2_khr ?: g_real_get_pd_img_fmt2,
        pd, pImageFormatInfo, pImageFormatProperties);
}

/* ---- Unified Cross-Thread / Cross-VkDevice + Persistent Disk VkPipelineCache ----
 *
 * HMOS 7 RenderService creates TWO VkDevices (`UNI_RENDER` for RSUniRenderThread and
 * `SUB_RENDER` for RSSubThread0..3) and separate DDGR GrContexts per thread, causing
 * 73+ ms synchronous QGLC SPIR-V -> Adreno ISA shader compilations on first window open
 * plus 81 ms duplicate re-compilations on RSSubThread1..3.
 *
 * Per Vulkan 1.3 spec §10.7.1:
 *   - vkCreateGraphicsPipelines / vkCreateComputePipelines / vkGetPipelineCacheData
 *     synchronize access to `pipelineCache` internally inside the ICD.
 *   - vkMergePipelineCaches requires external host synchronization on `dstCache`,
 *     enforced here via per-slot `g_dev_pcache_rwlocks[slot]` (shared rdlock on hot
 *     pipeline creation, exclusive wrlock only on infrequent background cache merges).
 */
#define HOA_PCACHE_MAGIC        0x50414f48u /* 'HOAP' */
#define HOA_PCACHE_DISK_VER     1u
#define HOA_PCACHE_MAX_BYTES    (64u * 1024u * 1024u)
#define HOA_RS_PCACHE_PATH      "/data/service/el1/public/shader_cache/local/render_service/hoa_adreno_vk_pcache_v1.bin"

typedef struct HoaPcacheDiskHdr {
    uint32_t magic;
    uint32_t version;
    uint64_t payload_len;
    uint64_t fnv1a64;
} HoaPcacheDiskHdr;

static pthread_mutex_t g_proc_pcache_mu = PTHREAD_MUTEX_INITIALIZER;
static uint8_t        *g_proc_pcache_blob = NULL;
static size_t          g_proc_pcache_len = 0;
static uint64_t        g_proc_pcache_disk_hash = 0;
static size_t          g_proc_pcache_disk_len = 0;
static bool            g_proc_pcache_loaded = false;
static char            g_proc_pcache_path[256];

static uint64_t g_pcache_dirty_seq = 0;
static uint32_t g_pcache_worker_running = 0;
static uint64_t g_pcache_gfx_calls = 0;

static uint64_t hoa_fnv1a64(const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint64_t)p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static bool hoa_validate_vk_pcache_payload(
    const void *buf, size_t len,
    bool has_pd_id, uint32_t vendor_id, uint32_t device_id, const uint8_t uuid[16])
{
    if (!buf || len < sizeof(VkPipelineCacheHeaderVersionOne) || len > HOA_PCACHE_MAX_BYTES)
        return false;
    VkPipelineCacheHeaderVersionOne hdr;
    memcpy(&hdr, buf, sizeof(hdr));
    if (hdr.headerSize != sizeof(VkPipelineCacheHeaderVersionOne) || hdr.headerVersion != 1u)
        return false;
    if (has_pd_id) {
        if (hdr.vendorID != vendor_id || hdr.deviceID != device_id ||
            memcmp(hdr.pipelineCacheUUID, uuid, 16) != 0)
            return false;
    }
    return true;
}

static void hoa_resolve_pcache_path_locked(void)
{
    if (g_proc_pcache_path[0] != '\0')
        return;
    uid_t uid = getuid();
    if (uid == 1003u) {
        snprintf(g_proc_pcache_path, sizeof(g_proc_pcache_path), "%s", HOA_RS_PCACHE_PATH);
        return;
    }
    if (uid >= 10000u) {
        if (access("/data/storage/el1/base/cache", W_OK) == 0) {
            snprintf(g_proc_pcache_path, sizeof(g_proc_pcache_path),
                     "%s", "/data/storage/el1/base/cache/hoa_adreno_vk_pcache_v1.bin");
            return;
        }
        if (access("/data/storage/el1/base", W_OK) == 0) {
            snprintf(g_proc_pcache_path, sizeof(g_proc_pcache_path),
                     "%s", "/data/storage/el1/base/hoa_adreno_vk_pcache_v1.bin");
            return;
        }
        if (access("/data/storage/el2/base", W_OK) == 0) {
            snprintf(g_proc_pcache_path, sizeof(g_proc_pcache_path),
                     "%s", "/data/storage/el2/base/hoa_adreno_vk_pcache_v1.bin");
            return;
        }
    } else if (access("/data/service/el1/public/videoprocessingservice", W_OK) == 0) {
        snprintf(g_proc_pcache_path, sizeof(g_proc_pcache_path),
                 "%s", "/data/service/el1/public/videoprocessingservice/hoa_adreno_vk_pcache_v1.bin");
    }
}

static bool hoa_read_pcache_file(
    const char *path, bool has_pd_id, uint32_t vendor_id, uint32_t device_id,
    const uint8_t uuid[16], uint8_t **out_buf, size_t *out_len, uint64_t *out_hash)
{
    *out_buf = NULL;
    *out_len = 0;
    *out_hash = 0;
    if (!path || !path[0])
        return false;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return false;
    HoaPcacheDiskHdr dh;
    ssize_t hr = read(fd, &dh, sizeof(dh));
    if (hr != (ssize_t)sizeof(dh) || dh.magic != HOA_PCACHE_MAGIC ||
        dh.version != HOA_PCACHE_DISK_VER ||
        dh.payload_len < sizeof(VkPipelineCacheHeaderVersionOne) ||
        dh.payload_len > HOA_PCACHE_MAX_BYTES) {
        close(fd);
        return false;
    }
    size_t plen = (size_t)dh.payload_len;
    uint8_t *buf = (uint8_t *)malloc(plen);
    if (!buf) {
        close(fd);
        return false;
    }
    size_t got = 0;
    while (got < plen) {
        ssize_t r = read(fd, buf + got, plen - got);
        if (r < 0) {
            if (HOA_ERRNO == HOA_EINTR)
                continue;
            break;
        }
        if (r == 0)
            break;
        got += (size_t)r;
    }
    close(fd);
    if (got != plen) {
        free(buf);
        return false;
    }
    uint64_t h = hoa_fnv1a64(buf, plen);
    if (h != dh.fnv1a64 ||
        !hoa_validate_vk_pcache_payload(buf, plen, has_pd_id, vendor_id, device_id, uuid)) {
        free(buf);
        return false;
    }
    *out_buf = buf;
    *out_len = plen;
    *out_hash = h;
    return true;
}

static void hoa_ensure_proc_pcache_loaded(
    bool has_pd_id, uint32_t vendor_id, uint32_t device_id, const uint8_t uuid[16])
{
    pthread_mutex_lock(&g_proc_pcache_mu);
    if (g_proc_pcache_loaded) {
        pthread_mutex_unlock(&g_proc_pcache_mu);
        return;
    }
    g_proc_pcache_loaded = true;
    hoa_resolve_pcache_path_locked();

    uint8_t *buf = NULL;
    size_t len = 0;
    uint64_t hash = 0;
    bool from_own = false;
    if (g_proc_pcache_path[0] != '\0' &&
        hoa_read_pcache_file(g_proc_pcache_path, has_pd_id, vendor_id, device_id, uuid,
                             &buf, &len, &hash)) {
        from_own = true;
    } else if (getuid() >= 10000u) {
        /* Fallback read-only seed from render_service cache if accessible in namespace */
        (void)hoa_read_pcache_file(HOA_RS_PCACHE_PATH, has_pd_id, vendor_id, device_id, uuid,
                                   &buf, &len, &hash);
    }

    if (buf && len > 0) {
        g_proc_pcache_blob = buf;
        g_proc_pcache_len = len;
        if (from_own) {
            g_proc_pcache_disk_len = len;
            g_proc_pcache_disk_hash = hash;
        }
        vk_log_warn("Adreno VkPipelineCache preloaded %zu bytes (uid=%u own=%d)",
                    len, (unsigned)getuid(), from_own ? 1 : 0);
    }
    pthread_mutex_unlock(&g_proc_pcache_mu);
}

static void hoa_write_pcache_atomic(const char *path, const uint8_t *buf, size_t len, uint64_t hash)
{
    if (!path || !path[0] || !buf || len < sizeof(VkPipelineCacheHeaderVersionOne))
        return;
    char tmp_path[300];
    int n = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%d", path, (int)getpid());
    if (n <= 0 || (size_t)n >= sizeof(tmp_path))
        return;
    int fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0)
        return;
    HoaPcacheDiskHdr dh;
    dh.magic = HOA_PCACHE_MAGIC;
    dh.version = HOA_PCACHE_DISK_VER;
    dh.payload_len = (uint64_t)len;
    dh.fnv1a64 = hash;

    bool ok = true;
    const uint8_t *hp = (const uint8_t *)&dh;
    size_t hw = 0;
    while (hw < sizeof(dh)) {
        ssize_t w = write(fd, hp + hw, sizeof(dh) - hw);
        if (w < 0) {
            if (HOA_ERRNO == HOA_EINTR)
                continue;
            ok = false;
            break;
        }
        hw += (size_t)w;
    }
    size_t pw = 0;
    while (ok && pw < len) {
        ssize_t w = write(fd, buf + pw, len - pw);
        if (w < 0) {
            if (HOA_ERRNO == HOA_EINTR)
                continue;
            ok = false;
            break;
        }
        pw += (size_t)w;
    }
    close(fd);
    if (!ok) {
        unlink(tmp_path);
        return;
    }
    if (rename(tmp_path, path) != 0) {
        unlink(tmp_path);
        return;
    }
    vk_log_warn("Adreno VkPipelineCache persisted %zu bytes (uid=%u gfx_calls=%llu)",
                len, (unsigned)getuid(),
                (unsigned long long)__atomic_load_n(&g_pcache_gfx_calls, __ATOMIC_RELAXED));
}

typedef struct HoaDevSnap {
    int                        slot;
    VkDevice                   dev;
    VkPipelineCache            master;
    PFN_vkCreatePipelineCache  create_pc;
    PFN_vkDestroyPipelineCache destroy_pc;
    PFN_vkGetPipelineCacheData get_data;
    PFN_vkMergePipelineCaches  merge_pc;
    uint32_t                   vendor_id;
    uint32_t                   device_id;
    uint8_t                    uuid[16];
    size_t                     prev_synced_len;
    size_t                     cur_size;
    bool                       has_pd_id;
    uint8_t                   *blob;
    size_t                     blob_len;
} HoaDevSnap;

static void *hoa_pcache_sync_worker(void *arg)
{
    (void)arg;
    hoa_warm_musl_tls_slot();

    uint32_t quiet_rounds = 0;
    for (;;) {
        uint64_t seq0 = __atomic_load_n(&g_pcache_dirty_seq, __ATOMIC_ACQUIRE);
        /* Fast 300 ms quiet window for in-RAM UNI_RENDER <-> SUB_RENDER VkDevice sync;
         * wait 4 quiet rounds (1.2 s) before touching F2FS disk persistence. */
        usleep(300 * 1000);
        uint64_t seq1 = __atomic_load_n(&g_pcache_dirty_seq, __ATOMIC_ACQUIRE);
        if (seq1 != seq0) {
            quiet_rounds = 0;
            continue;
        }
        quiet_rounds++;

        HoaDevSnap snaps[MAX_VK_DEVICES];
        int n_snaps = 0;

        pthread_mutex_lock(&g_dev_lock);
        for (int i = 0; i < MAX_VK_DEVICES; i++) {
            HoaVkDevEntry *e = &g_devs[i];
            if (e->dev && !e->closing && e->master_pcache &&
                e->get_pcache_data && e->create_pcache && e->destroy_pcache && e->merge_pcaches) {
                e->sync_refs++;
                HoaDevSnap *s = &snaps[n_snaps++];
                memset(s, 0, sizeof(*s));
                s->slot       = i;
                s->dev        = e->dev;
                s->master     = e->master_pcache;
                s->create_pc  = e->create_pcache;
                s->destroy_pc = e->destroy_pcache;
                s->get_data   = e->get_pcache_data;
                s->merge_pc   = e->merge_pcaches;
                s->vendor_id  = e->vendor_id;
                s->device_id  = e->device_id;
                memcpy(s->uuid, e->pcache_uuid, 16);
                s->prev_synced_len = e->last_synced_pcache_len;
                s->has_pd_id  = e->has_pd_id;
            }
        }
        pthread_mutex_unlock(&g_dev_lock);

        /* Fast delta check: query current VkPipelineCache sizes (~1 us, no allocation)
         * and skip 7+ MB copy/merge/wrlock completely when all pipelines were cache hits. */
        bool any_grew = false;
        for (int i = 0; i < n_snaps; i++) {
            HoaDevSnap *s = &snaps[i];
            size_t sz = 0;
            pthread_rwlock_rdlock(&g_dev_pcache_rwlocks[s->slot]);
            VkResult r = s->get_data(s->dev, s->master, &sz, NULL);
            pthread_rwlock_unlock(&g_dev_pcache_rwlocks[s->slot]);
            if (r == VK_SUCCESS && sz >= sizeof(VkPipelineCacheHeaderVersionOne) &&
                sz <= HOA_PCACHE_MAX_BYTES) {
                s->cur_size = sz;
                if (sz > s->prev_synced_len)
                    any_grew = true;
            }
        }

        /* Step 1: Extract binary snapshot from each live VkDevice only when cache grew */
        for (int i = 0; any_grew && i < n_snaps; i++) {
            HoaDevSnap *s = &snaps[i];
            size_t sz = s->cur_size;
            if (sz < sizeof(VkPipelineCacheHeaderVersionOne) || sz > HOA_PCACHE_MAX_BYTES)
                continue;
            pthread_rwlock_rdlock(&g_dev_pcache_rwlocks[s->slot]);
            VkResult r = s->get_data(s->dev, s->master, &sz, NULL);
            if (r == VK_SUCCESS && sz >= sizeof(VkPipelineCacheHeaderVersionOne) &&
                sz <= HOA_PCACHE_MAX_BYTES) {
                uint8_t *b = (uint8_t *)malloc(sz);
                if (b) {
                    if (s->get_data(s->dev, s->master, &sz, b) == VK_SUCCESS &&
                        hoa_validate_vk_pcache_payload(b, sz, s->has_pd_id,
                                                       s->vendor_id, s->device_id, s->uuid)) {
                        s->blob = b;
                        s->blob_len = sz;
                    } else {
                        free(b);
                    }
                }
            }
            pthread_rwlock_unlock(&g_dev_pcache_rwlocks[s->slot]);
        }

        /* Step 2: Cross-pollinate UNI_RENDER <-> SUB_RENDER VkDevices in the same process */
        if (any_grew && n_snaps > 1) {
            for (int dst_i = 0; dst_i < n_snaps; dst_i++) {
                HoaDevSnap *dst = &snaps[dst_i];
                for (int src_i = 0; src_i < n_snaps; src_i++) {
                    if (src_i == dst_i || !snaps[src_i].blob)
                        continue;
                    HoaDevSnap *src = &snaps[src_i];
                    if (dst->has_pd_id && src->has_pd_id &&
                        (dst->vendor_id != src->vendor_id || dst->device_id != src->device_id ||
                         memcmp(dst->uuid, src->uuid, 16) != 0))
                        continue;
                    VkPipelineCacheCreateInfo ci;
                    memset(&ci, 0, sizeof(ci));
                    ci.sType = VK_STRUCTURE_TYPE_PIPELINE_CACHE_CREATE_INFO;
                    ci.initialDataSize = src->blob_len;
                    ci.pInitialData = src->blob;
                    VkPipelineCache tmp_pc = NULL;
                    if (dst->create_pc(dst->dev, &ci, NULL, &tmp_pc) == VK_SUCCESS && tmp_pc) {
                        pthread_rwlock_wrlock(&g_dev_pcache_rwlocks[dst->slot]);
                        (void)dst->merge_pc(dst->dev, dst->master, 1u, &tmp_pc);
                        pthread_rwlock_unlock(&g_dev_pcache_rwlocks[dst->slot]);
                        dst->destroy_pc(dst->dev, tmp_pc, NULL);
                    }
                }
            }
            /* Refresh primary snapshot (snaps[0]) so it holds the complete merged superset */
            HoaDevSnap *s0 = &snaps[0];
            size_t sz = 0;
            pthread_rwlock_rdlock(&g_dev_pcache_rwlocks[s0->slot]);
            if (s0->get_data(s0->dev, s0->master, &sz, NULL) == VK_SUCCESS &&
                sz >= sizeof(VkPipelineCacheHeaderVersionOne) && sz <= HOA_PCACHE_MAX_BYTES) {
                uint8_t *b = (uint8_t *)malloc(sz);
                if (b) {
                    if (s0->get_data(s0->dev, s0->master, &sz, b) == VK_SUCCESS &&
                        hoa_validate_vk_pcache_payload(b, sz, s0->has_pd_id,
                                                       s0->vendor_id, s0->device_id, s0->uuid)) {
                        free(s0->blob);
                        s0->blob = b;
                        s0->blob_len = sz;
                    } else {
                        free(b);
                    }
                }
            }
            pthread_rwlock_unlock(&g_dev_pcache_rwlocks[s0->slot]);
        }

        /* Find largest valid superset snapshot */
        int best_i = -1;
        for (int i = 0; i < n_snaps; i++) {
            if (snaps[i].blob &&
                (best_i < 0 || snaps[i].blob_len > snaps[best_i].blob_len)) {
                best_i = i;
            }
        }

        if (best_i >= 0) {
            uint8_t *best_buf = snaps[best_i].blob;
            size_t best_len = snaps[best_i].blob_len;
            snaps[best_i].blob = NULL; /* ownership transferred to g_proc_pcache_blob */
            uint64_t best_hash = hoa_fnv1a64(best_buf, best_len);

            char save_path[256];
            save_path[0] = '\0';
            bool should_write = false;

            pthread_mutex_lock(&g_proc_pcache_mu);
            hoa_resolve_pcache_path_locked();
            free(g_proc_pcache_blob);
            g_proc_pcache_blob = best_buf;
            g_proc_pcache_len = best_len;
            if (quiet_rounds >= 4u &&
                g_proc_pcache_path[0] != '\0' &&
                (best_len > g_proc_pcache_disk_len ||
                 (best_len != g_proc_pcache_disk_len && best_hash != g_proc_pcache_disk_hash))) {
                snprintf(save_path, sizeof(save_path), "%s", g_proc_pcache_path);
                g_proc_pcache_disk_len = best_len;
                g_proc_pcache_disk_hash = best_hash;
                should_write = true;
            }
            pthread_mutex_unlock(&g_proc_pcache_mu);

            if (should_write) {
                uint8_t *disk_copy = (uint8_t *)malloc(best_len);
                if (disk_copy) {
                    pthread_mutex_lock(&g_proc_pcache_mu);
                    if (g_proc_pcache_blob && g_proc_pcache_len == best_len)
                        memcpy(disk_copy, g_proc_pcache_blob, best_len);
                    else {
                        free(disk_copy);
                        disk_copy = NULL;
                    }
                    pthread_mutex_unlock(&g_proc_pcache_mu);
                    if (disk_copy) {
                        hoa_write_pcache_atomic(save_path, disk_copy, best_len, best_hash);
                        free(disk_copy);
                    }
                }
            }
        }

        for (int i = 0; i < n_snaps; i++)
            free(snaps[i].blob);

        /* Release sync_refs & record synced sizes so cache-hit bursts skip redundant merges */
        pthread_mutex_lock(&g_dev_lock);
        bool broadcast = false;
        for (int i = 0; i < n_snaps; i++) {
            HoaVkDevEntry *e = &g_devs[snaps[i].slot];
            if (any_grew && best_i >= 0 && snaps[i].cur_size > e->last_synced_pcache_len)
                e->last_synced_pcache_len = snaps[i].cur_size;
            else if (any_grew && best_i >= 0 && snaps[best_i].blob_len > e->last_synced_pcache_len)
                e->last_synced_pcache_len = snaps[best_i].blob_len;
            if (e->sync_refs > 0) {
                e->sync_refs--;
                if (e->sync_refs == 0 && e->closing)
                    broadcast = true;
            }
        }
        if (broadcast)
            pthread_cond_broadcast(&g_dev_sync_cv);
        pthread_mutex_unlock(&g_dev_lock);

        if (quiet_rounds < 4u) {
            /* Keep worker alive until 1.2 s quiet window completes for disk persistence */
            continue;
        }
        __atomic_store_n(&g_pcache_worker_running, 0u, __ATOMIC_RELEASE);
        if (__atomic_load_n(&g_pcache_dirty_seq, __ATOMIC_ACQUIRE) != seq1) {
            if (__atomic_exchange_n(&g_pcache_worker_running, 1u, __ATOMIC_ACQ_REL) == 0u) {
                quiet_rounds = 0;
                continue;
            }
        }
        break;
    }
    return NULL;
}

static void hoa_mark_pcache_dirty(void)
{
    __atomic_add_fetch(&g_pcache_dirty_seq, 1u, __ATOMIC_ACQ_REL);
    if (__atomic_exchange_n(&g_pcache_worker_running, 1u, __ATOMIC_ACQ_REL) == 0u) {
        pthread_t th;
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        if (pthread_create(&th, &attr, hoa_pcache_sync_worker, NULL) != 0) {
            __atomic_store_n(&g_pcache_worker_running, 0u, __ATOMIC_RELEASE);
        }
        pthread_attr_destroy(&attr);
    }
}

static VkResult shim_vkCreateDevice(
    VkPhysicalDevice pd, const VkDeviceCreateInfo *pCreateInfo,
    const void *pAllocator, VkDevice *pDevice)
{
    hoa_warm_musl_tls_slot();
    if (!g_real_create_device || !pCreateInfo)
        return VK_ERROR_INITIALIZATION_FAILED;

    VkDeviceCreateInfo ci = *pCreateInfo;
    const char *exts[128];
    uint32_t n = 0;
    bool has_android_nb = false, has_android_ahb = false;

    for (uint32_t i = 0; i < ci.enabledExtensionCount && n < 126; i++) {
        const char *e = ci.ppEnabledExtensionNames[i];
        if (!e) continue;
        if (strcmp(e, "VK_OHOS_native_buffer") == 0) {
            if (!has_android_nb) {
                exts[n++] = "VK_ANDROID_native_buffer";
                has_android_nb = true;
            }
            continue;
        }
        if (strcmp(e, "VK_OHOS_external_memory") == 0) {
            if (!has_android_ahb) {
                exts[n++] = "VK_ANDROID_external_memory_android_hardware_buffer";
                has_android_ahb = true;
            }
            continue;
        }
        if (strcmp(e, "VK_KHR_swapchain") == 0) {
            /* Commercial libvulkan_swapchain.so implements VK_KHR_swapchain atop
             * VK_OHOS_native_buffer -> VK_ANDROID_native_buffer. Guarantee Adreno
             * enables VK_ANDROID_native_buffer so vkAcquireImageANDROID &
             * vkQueueSignalReleaseImageANDROID are always available. */
            if (!has_android_nb) {
                exts[n++] = "VK_ANDROID_native_buffer";
                has_android_nb = true;
            }
            continue;
        }
        if (strcmp(e, "VK_EXT_hdr_metadata") == 0)
            continue; /* Implemented by Commercial libvulkan_swapchain.so layer */
        if (strcmp(e, "VK_ANDROID_native_buffer") == 0) has_android_nb = true;
        if (strcmp(e, "VK_ANDROID_external_memory_android_hardware_buffer") == 0) has_android_ahb = true;
        exts[n++] = e;
    }
    ci.enabledExtensionCount = n;
    ci.ppEnabledExtensionNames = exts;

    VkResult res = g_real_create_device(pd, &ci, pAllocator, pDevice);
    if (res == VK_SUCCESS && pDevice && *pDevice && g_real_get_dev_proc_addr) {
        VkDevice dev = *pDevice;
        PFN_vkGetDeviceProcAddr gdpa = g_real_get_dev_proc_addr;

        uint32_t vendor_id = 0, device_id = 0;
        uint8_t uuid[16];
        memset(uuid, 0, sizeof(uuid));
        bool has_pd_id = false;
        if (g_real_get_pd_props && pd) {
            VkPhysicalDevicePropertiesPrefix pdp;
            memset(&pdp, 0, sizeof(pdp));
            g_real_get_pd_props(pd, &pdp);
            if (pdp.vendorID != 0) {
                vendor_id = pdp.vendorID;
                device_id = pdp.deviceID;
                memcpy(uuid, pdp.pipelineCacheUUID, 16);
                has_pd_id = true;
            }
        }

        hoa_ensure_proc_pcache_loaded(has_pd_id, vendor_id, device_id, uuid);

        PFN_vkCreatePipelineCache fn_create_pc =
            (PFN_vkCreatePipelineCache)gdpa(dev, "vkCreatePipelineCache");
        VkPipelineCache master_pc = NULL;
        if (fn_create_pc) {
            VkPipelineCacheCreateInfo pcci;
            memset(&pcci, 0, sizeof(pcci));
            pcci.sType = VK_STRUCTURE_TYPE_PIPELINE_CACHE_CREATE_INFO;
            pthread_mutex_lock(&g_proc_pcache_mu);
            if (g_proc_pcache_blob &&
                hoa_validate_vk_pcache_payload(g_proc_pcache_blob, g_proc_pcache_len,
                                               has_pd_id, vendor_id, device_id, uuid)) {
                pcci.initialDataSize = g_proc_pcache_len;
                pcci.pInitialData = g_proc_pcache_blob;
            }
            VkResult pcr = fn_create_pc(dev, &pcci, NULL, &master_pc);
            pthread_mutex_unlock(&g_proc_pcache_mu);
            if (pcr != VK_SUCCESS || !master_pc) {
                pcci.initialDataSize = 0;
                pcci.pInitialData = NULL;
                (void)fn_create_pc(dev, &pcci, NULL, &master_pc);
            }
        }

        pthread_mutex_lock(&g_dev_lock);
        HoaVkDevEntry *e = find_dev_locked(dev);
        if (!e) {
            for (int i = 0; i < MAX_VK_DEVICES; i++) {
                if (g_devs[i].dev == NULL && !g_devs[i].closing && g_devs[i].sync_refs == 0) {
                    e = &g_devs[i];
                    break;
                }
            }
        }
        if (e) {
            memset(e, 0, sizeof(*e));
            e->dev                   = dev;
            e->get_dpa               = gdpa;
            e->destroy_device        = (PFN_vkDestroyDevice)gdpa(dev, "vkDestroyDevice");
            e->create_image          = (PFN_vkCreateImage)gdpa(dev, "vkCreateImage");
            e->destroy_image         = (PFN_vkDestroyImage)gdpa(dev, "vkDestroyImage");
            e->alloc_memory          = (PFN_vkAllocateMemory)gdpa(dev, "vkAllocateMemory");
            e->free_memory           = (PFN_vkFreeMemory)gdpa(dev, "vkFreeMemory");
            e->get_usage2            = (PFN_vkGetSwapchainGrallocUsage2ANDROID)gdpa(dev, "vkGetSwapchainGrallocUsage2ANDROID");
            e->get_usage1            = (PFN_vkGetSwapchainGrallocUsageANDROID)gdpa(dev, "vkGetSwapchainGrallocUsageANDROID");
            e->acquire_img           = (PFN_vkAcquireImageANDROID)gdpa(dev, "vkAcquireImageANDROID");
            e->release_img           = (PFN_vkQueueSignalReleaseImageANDROID)gdpa(dev, "vkQueueSignalReleaseImageANDROID");
            e->get_ahb_props         = (PFN_vkGetAndroidHardwareBufferPropertiesANDROID)gdpa(dev, "vkGetAndroidHardwareBufferPropertiesANDROID");
            e->get_mem_ahb           = (PFN_vkGetMemoryAndroidHardwareBufferANDROID)gdpa(dev, "vkGetMemoryAndroidHardwareBufferANDROID");
            e->create_ycbcr          = (PFN_vkCreateSamplerYcbcrConversion)gdpa(dev, "vkCreateSamplerYcbcrConversion");
            e->create_ycbcr_khr      = (PFN_vkCreateSamplerYcbcrConversion)gdpa(dev, "vkCreateSamplerYcbcrConversionKHR");
            e->create_pcache         = fn_create_pc;
            e->destroy_pcache        = (PFN_vkDestroyPipelineCache)gdpa(dev, "vkDestroyPipelineCache");
            e->get_pcache_data       = (PFN_vkGetPipelineCacheData)gdpa(dev, "vkGetPipelineCacheData");
            e->merge_pcaches         = (PFN_vkMergePipelineCaches)gdpa(dev, "vkMergePipelineCaches");
            e->create_gfx_pipelines  = (PFN_vkCreateGraphicsPipelines)gdpa(dev, "vkCreateGraphicsPipelines");
            e->create_comp_pipelines = (PFN_vkCreateComputePipelines)gdpa(dev, "vkCreateComputePipelines");
            e->master_pcache         = master_pc;
            e->vendor_id             = vendor_id;
            e->device_id             = device_id;
            memcpy(e->pcache_uuid, uuid, 16);
            e->has_pd_id             = has_pd_id;
        } else if (master_pc) {
            PFN_vkDestroyPipelineCache fn_destroy_pc =
                (PFN_vkDestroyPipelineCache)gdpa(dev, "vkDestroyPipelineCache");
            if (fn_destroy_pc)
                fn_destroy_pc(dev, master_pc, NULL);
        }
        pthread_mutex_unlock(&g_dev_lock);
    }
    return res;
}

static void shim_vkDestroyDevice(VkDevice dev, const void *pAllocator)
{
    hoa_warm_musl_tls_slot();
    PFN_vkDestroyDevice real_fn = NULL;
    PFN_vkDestroyPipelineCache destroy_pc = NULL;
    VkPipelineCache master_pc = NULL;
    int slot = -1;

    pthread_mutex_lock(&g_dev_lock);
    HoaVkDevEntry *e = find_dev_locked(dev);
    if (e) {
        slot = (int)(e - g_devs);
        e->closing = true;
        while (e->sync_refs > 0)
            pthread_cond_wait(&g_dev_sync_cv, &g_dev_lock);
        real_fn = e->destroy_device;
        destroy_pc = e->destroy_pcache;
        master_pc = e->master_pcache;
        memset(e, 0, sizeof(*e));
    }
    pthread_mutex_unlock(&g_dev_lock);

    if (master_pc && destroy_pc) {
        if (slot >= 0)
            pthread_rwlock_wrlock(&g_dev_pcache_rwlocks[slot]);
        destroy_pc(dev, master_pc, NULL);
        if (slot >= 0)
            pthread_rwlock_unlock(&g_dev_pcache_rwlocks[slot]);
    }
    if (real_fn)
        real_fn(dev, pAllocator);
}

static VkResult shim_vkCreatePipelineCache(
    VkDevice dev, const VkPipelineCacheCreateInfo *pCreateInfo,
    const void *pAllocator, VkPipelineCache *pPipelineCache)
{
    hoa_warm_musl_tls_slot();
    int slot = -1;
    PFN_vkCreatePipelineCache real_fn = NULL;
    PFN_vkMergePipelineCaches merge_fn = NULL;
    VkPipelineCache master_pc = NULL;
    bool has_pd_id = false;
    uint32_t vendor_id = 0, device_id = 0;
    uint8_t uuid[16];

    pthread_mutex_lock(&g_dev_lock);
    HoaVkDevEntry *e = find_dev_locked(dev);
    if (e && !e->closing) {
        slot = (int)(e - g_devs);
        real_fn = e->create_pcache;
        merge_fn = e->merge_pcaches;
        master_pc = e->master_pcache;
        has_pd_id = e->has_pd_id;
        vendor_id = e->vendor_id;
        device_id = e->device_id;
        memcpy(uuid, e->pcache_uuid, 16);
    }
    pthread_mutex_unlock(&g_dev_lock);

    if (!real_fn || !pCreateInfo || !pPipelineCache)
        return VK_ERROR_INITIALIZATION_FAILED;

    /* Sanitize any mismatched/corrupt caller blob so Adreno never sees bad headers */
    VkPipelineCacheCreateInfo ci = *pCreateInfo;
    bool has_valid_init = false;
    if (ci.initialDataSize > 0 && ci.pInitialData) {
        if (hoa_validate_vk_pcache_payload(ci.pInitialData, ci.initialDataSize,
                                           has_pd_id, vendor_id, device_id, uuid)) {
            has_valid_init = true;
        } else {
            ci.initialDataSize = 0;
            ci.pInitialData = NULL;
        }
    }

    VkResult res = real_fn(dev, &ci, pAllocator, pPipelineCache);
    if (res == VK_SUCCESS && has_valid_init && *pPipelineCache &&
        master_pc && merge_fn && slot >= 0) {
        pthread_rwlock_wrlock(&g_dev_pcache_rwlocks[slot]);
        (void)merge_fn(dev, master_pc, 1u, pPipelineCache);
        pthread_rwlock_unlock(&g_dev_pcache_rwlocks[slot]);
        hoa_mark_pcache_dirty();
    }
    return res;
}

static void shim_vkDestroyPipelineCache(
    VkDevice dev, VkPipelineCache pipelineCache, const void *pAllocator)
{
    hoa_warm_musl_tls_slot();
    PFN_vkDestroyPipelineCache real_fn = NULL;
    VkPipelineCache master_pc = NULL;

    pthread_mutex_lock(&g_dev_lock);
    HoaVkDevEntry *e = find_dev_locked(dev);
    if (e) {
        real_fn = e->destroy_pcache;
        master_pc = e->master_pcache;
    }
    pthread_mutex_unlock(&g_dev_lock);

    if (!real_fn || !pipelineCache || pipelineCache == master_pc)
        return;
    real_fn(dev, pipelineCache, pAllocator);
}

static VkResult shim_vkGetPipelineCacheData(
    VkDevice dev, VkPipelineCache pipelineCache, size_t *pDataSize, void *pData)
{
    hoa_warm_musl_tls_slot();
    int slot = -1;
    PFN_vkGetPipelineCacheData real_fn = NULL;
    VkPipelineCache master_pc = NULL;

    pthread_mutex_lock(&g_dev_lock);
    HoaVkDevEntry *e = find_dev_locked(dev);
    if (e && !e->closing) {
        slot = (int)(e - g_devs);
        real_fn = e->get_pcache_data;
        master_pc = e->master_pcache;
    }
    pthread_mutex_unlock(&g_dev_lock);

    if (!real_fn)
        return VK_ERROR_INITIALIZATION_FAILED;
    if (master_pc && slot >= 0) {
        pthread_rwlock_rdlock(&g_dev_pcache_rwlocks[slot]);
        VkResult r = real_fn(dev, master_pc, pDataSize, pData);
        pthread_rwlock_unlock(&g_dev_pcache_rwlocks[slot]);
        return r;
    }
    return real_fn(dev, pipelineCache, pDataSize, pData);
}

static VkResult shim_vkMergePipelineCaches(
    VkDevice dev, VkPipelineCache dstCache, uint32_t srcCacheCount,
    const VkPipelineCache *pSrcCaches)
{
    hoa_warm_musl_tls_slot();
    int slot = -1;
    PFN_vkMergePipelineCaches real_fn = NULL;
    VkPipelineCache master_pc = NULL;

    pthread_mutex_lock(&g_dev_lock);
    HoaVkDevEntry *e = find_dev_locked(dev);
    if (e && !e->closing) {
        slot = (int)(e - g_devs);
        real_fn = e->merge_pcaches;
        master_pc = e->master_pcache;
    }
    pthread_mutex_unlock(&g_dev_lock);

    if (!real_fn)
        return VK_ERROR_INITIALIZATION_FAILED;
    VkResult res = VK_SUCCESS;
    if (dstCache != master_pc)
        res = real_fn(dev, dstCache, srcCacheCount, pSrcCaches);
    if (master_pc && slot >= 0 && srcCacheCount > 0 && pSrcCaches) {
        pthread_rwlock_wrlock(&g_dev_pcache_rwlocks[slot]);
        VkResult mr = real_fn(dev, master_pc, srcCacheCount, pSrcCaches);
        pthread_rwlock_unlock(&g_dev_pcache_rwlocks[slot]);
        if (dstCache == master_pc)
            res = mr;
        hoa_mark_pcache_dirty();
    }
    return res;
}

static VkResult shim_vkCreateGraphicsPipelines(
    VkDevice dev, VkPipelineCache pipelineCache, uint32_t createInfoCount,
    const void *pCreateInfos, const void *pAllocator, VkPipeline *pPipelines)
{
    hoa_warm_musl_tls_slot();
    int slot = -1;
    PFN_vkCreateGraphicsPipelines real_fn = NULL;
    VkPipelineCache master_pc = NULL;

    pthread_mutex_lock(&g_dev_lock);
    HoaVkDevEntry *e = find_dev_locked(dev);
    if (e && !e->closing) {
        slot = (int)(e - g_devs);
        real_fn = e->create_gfx_pipelines;
        master_pc = e->master_pcache;
    }
    pthread_mutex_unlock(&g_dev_lock);

    if (!real_fn)
        return VK_ERROR_INITIALIZATION_FAILED;
    if (!master_pc || slot < 0)
        return real_fn(dev, pipelineCache, createInfoCount, pCreateInfos, pAllocator, pPipelines);

    pthread_rwlock_rdlock(&g_dev_pcache_rwlocks[slot]);
    VkResult res = real_fn(dev, master_pc, createInfoCount, pCreateInfos, pAllocator, pPipelines);
    pthread_rwlock_unlock(&g_dev_pcache_rwlocks[slot]);
    if (res == VK_SUCCESS && createInfoCount > 0) {
        __atomic_add_fetch(&g_pcache_gfx_calls, (uint64_t)createInfoCount, __ATOMIC_RELAXED);
        hoa_mark_pcache_dirty();
    }
    return res;
}

static VkResult shim_vkCreateComputePipelines(
    VkDevice dev, VkPipelineCache pipelineCache, uint32_t createInfoCount,
    const void *pCreateInfos, const void *pAllocator, VkPipeline *pPipelines)
{
    hoa_warm_musl_tls_slot();
    int slot = -1;
    PFN_vkCreateComputePipelines real_fn = NULL;
    VkPipelineCache master_pc = NULL;

    pthread_mutex_lock(&g_dev_lock);
    HoaVkDevEntry *e = find_dev_locked(dev);
    if (e && !e->closing) {
        slot = (int)(e - g_devs);
        real_fn = e->create_comp_pipelines;
        master_pc = e->master_pcache;
    }
    pthread_mutex_unlock(&g_dev_lock);

    if (!real_fn)
        return VK_ERROR_INITIALIZATION_FAILED;
    if (!master_pc || slot < 0)
        return real_fn(dev, pipelineCache, createInfoCount, pCreateInfos, pAllocator, pPipelines);

    pthread_rwlock_rdlock(&g_dev_pcache_rwlocks[slot]);
    VkResult res = real_fn(dev, master_pc, createInfoCount, pCreateInfos, pAllocator, pPipelines);
    pthread_rwlock_unlock(&g_dev_pcache_rwlocks[slot]);
    if (res == VK_SUCCESS && createInfoCount > 0)
        hoa_mark_pcache_dirty();
    return res;
}

static VkResult shim_vkGetSwapchainGrallocUsageOHOS(
    VkDevice dev, VkFormat format, VkImageUsageFlags imageUsage, uint64_t *grallocUsage)
{
    hoa_warm_musl_tls_slot();
    if (!grallocUsage)
        return VK_ERROR_INITIALIZATION_FAILED;
    pthread_mutex_lock(&g_dev_lock);
    HoaVkDevEntry *e = find_dev_locked(dev);
    PFN_vkGetSwapchainGrallocUsage2ANDROID u2 = e ? e->get_usage2 : NULL;
    PFN_vkGetSwapchainGrallocUsageANDROID  u1 = e ? e->get_usage1 : NULL;
    pthread_mutex_unlock(&g_dev_lock);

    if (u2) {
        uint64_t c = 0, p = 0;
        VkResult r = u2(dev, format, imageUsage, 0, &c, &p);
        if (r == VK_SUCCESS) {
            *grallocUsage |= android_usage_to_ohos_usage(c, p);
            return VK_SUCCESS;
        }
    }
    if (u1) {
        int u = 0;
        VkResult r = u1(dev, format, imageUsage, &u);
        if (r == VK_SUCCESS) {
            *grallocUsage |= android_usage_to_ohos_usage((uint64_t)(uint32_t)u, (uint64_t)(uint32_t)u);
            return VK_SUCCESS;
        }
    }
    *grallocUsage |= (HOA_HBM_USE_MEM_DMA | HOA_HBM_USE_HW_RENDER |
                      HOA_HBM_USE_HW_TEXTURE | HOA_HBM_USE_HW_COMPOSER);
    return VK_SUCCESS;
}

static VkResult shim_vkAcquireImageOHOS(
    VkDevice dev, VkImage image, int32_t nativeFenceFd, VkSemaphore semaphore, VkFence fence)
{
    hoa_warm_musl_tls_slot();
    pthread_mutex_lock(&g_dev_lock);
    HoaVkDevEntry *e = find_dev_locked(dev);
    PFN_vkAcquireImageANDROID fn = e ? e->acquire_img : NULL;
    pthread_mutex_unlock(&g_dev_lock);
    if (!fn)
        return VK_ERROR_EXTENSION_NOT_PRESENT;
    return fn(dev, image, nativeFenceFd, semaphore, fence);
}

static VkResult shim_vkQueueSignalReleaseImageOHOS(
    VkQueue queue, uint32_t waitSemaphoreCount, const VkSemaphore *pWaitSemaphores,
    VkImage image, int32_t *pNativeFenceFd)
{
    hoa_warm_musl_tls_slot();
    PFN_vkQueueSignalReleaseImageANDROID fn = NULL;
    pthread_mutex_lock(&g_dev_lock);
    for (int i = 0; i < MAX_VK_DEVICES; i++) {
        if (g_devs[i].release_img) {
            fn = g_devs[i].release_img;
            break;
        }
    }
    pthread_mutex_unlock(&g_dev_lock);
    if (!fn)
        return VK_ERROR_EXTENSION_NOT_PRESENT;
    int fd = -1;
    VkResult r = fn(queue, waitSemaphoreCount, pWaitSemaphores, image, &fd);
    if (pNativeFenceFd)
        *pNativeFenceFd = fd;
    return r;
}

static VkResult shim_vkCreateImage(
    VkDevice dev, const VkImageCreateInfo *pCreateInfo,
    const void *pAllocator, VkImage *pImage)
{
    hoa_warm_musl_tls_slot();
    pthread_mutex_lock(&g_dev_lock);
    HoaVkDevEntry *e = find_dev_locked(dev);
    PFN_vkCreateImage real_fn = e ? e->create_image : NULL;
    pthread_mutex_unlock(&g_dev_lock);
    if (!real_fn || !pCreateInfo)
        return VK_ERROR_INITIALIZATION_FAILED;

    /* Fast path: check if pNext contains any OHOS struct */
    bool needs_translate = false;
    for (const VkBaseInStructure *s = (const VkBaseInStructure *)pCreateInfo->pNext; s; s = s->pNext) {
        if (s->sType == VK_STRUCTURE_TYPE_NATIVE_BUFFER_OHOS ||
            s->sType == VK_STRUCTURE_TYPE_SWAPCHAIN_IMAGE_CREATE_INFO_OHOS ||
            s->sType == VK_STRUCTURE_TYPE_EXTERNAL_FORMAT_OHOS ||
            s->sType == VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO) {
            needs_translate = true;
            break;
        }
    }
    if (!needs_translate)
        return real_fn(dev, pCreateInfo, pAllocator, pImage);

    VkImageCreateInfo ci = *pCreateInfo;
    VkNativeBufferANDROID nb_android;
    VkSwapchainImageCreateInfoCommon sc_android;
    VkExternalMemoryImageCreateInfo em_android;
    VkExternalFormatCommon ef_android;
    /* Standard Vulkan pNext structs that may precede OHOS structs in Skia/HMOS 7 chains */
    struct { VkStructureType sType; const void *pNext; uint32_t count; const VkFormat *fmts; } fmt_list;
    struct { VkStructureType sType; const void *pNext; VkImageUsageFlags stencilUsage; } stencil_usage;
    struct { VkStructureType sType; const void *pNext; void *swapchain; } img_swapchain;
    struct { VkStructureType sType; const void *pNext; uint32_t count; const uint64_t *mods; } drm_mods;
    bool has_fmt_list = false, has_stencil_usage = false, has_img_swapchain = false, has_drm_mods = false;
    bool has_ext_ohos_mem = false;
    const native_handle_t *imported_nh = NULL;
    native_handle_t *raw_nh = NULL;

    /* Build translated pNext chain while preserving non-OHOS standard Vulkan nodes */
    const void *chain_head = NULL;
    const void **tail_next = &chain_head;

    for (const VkBaseInStructure *s = (const VkBaseInStructure *)pCreateInfo->pNext; s; s = s->pNext) {
        if (s->sType == VK_STRUCTURE_TYPE_NATIVE_BUFFER_OHOS) {
            const VkNativeBufferOHOS *oh = (const VkNativeBufferOHOS *)s;
            imported_nh = import_native_handle_from_ohos_bh(oh->handle, &raw_nh);
            if (!imported_nh)
                return VK_ERROR_INITIALIZATION_FAILED;
            memset(&nb_android, 0, sizeof(nb_android));
            nb_android.sType  = VK_STRUCTURE_TYPE_NATIVE_BUFFER_ANDROID;
            nb_android.pNext  = NULL;
            uint32_t hal_fmt = ohos_fmt_to_android_hal_fmt(oh->handle->format);
            nb_android.handle = imported_nh;
            nb_android.stride = (int)ohos_bh_pixel_stride(oh->handle);
            nb_android.format = (int)hal_fmt;
            uint64_t u = ohos_usage_to_android_usage(oh->handle->usage, hal_fmt);
            nb_android.usage           = (int)(uint32_t)u;
            nb_android.usage2.consumer = u;
            nb_android.usage2.producer = u;
            *tail_next = &nb_android;
            tail_next = &nb_android.pNext;
        } else if (s->sType == VK_STRUCTURE_TYPE_SWAPCHAIN_IMAGE_CREATE_INFO_OHOS) {
            const VkSwapchainImageCreateInfoCommon *oh = (const VkSwapchainImageCreateInfoCommon *)s;
            sc_android.sType = VK_STRUCTURE_TYPE_SWAPCHAIN_IMAGE_CREATE_INFO_ANDROID;
            sc_android.pNext = NULL;
            sc_android.usage = oh->usage;
            *tail_next = &sc_android;
            tail_next = &sc_android.pNext;
        } else if (s->sType == VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO) {
            const VkExternalMemoryImageCreateInfo *em = (const VkExternalMemoryImageCreateInfo *)s;
            em_android = *em;
            em_android.pNext = NULL;
            if (em_android.handleTypes & (VK_EXTERNAL_MEMORY_HANDLE_TYPE_OH_NATIVE_BUFFER_BIT_OHOS |
                                          VK_EXTERNAL_MEMORY_HANDLE_TYPE_OHOS_NATIVE_BUFFER_BIT_OHOS)) {
                em_android.handleTypes &= ~(VK_EXTERNAL_MEMORY_HANDLE_TYPE_OH_NATIVE_BUFFER_BIT_OHOS |
                                            VK_EXTERNAL_MEMORY_HANDLE_TYPE_OHOS_NATIVE_BUFFER_BIT_OHOS);
                em_android.handleTypes |= VK_EXTERNAL_MEMORY_HANDLE_TYPE_ANDROID_HARDWARE_BUFFER_BIT_ANDROID;
                has_ext_ohos_mem = true;
            }
            *tail_next = &em_android;
            tail_next = &em_android.pNext;
        } else if (s->sType == VK_STRUCTURE_TYPE_EXTERNAL_FORMAT_OHOS) {
            const VkExternalFormatCommon *ef = (const VkExternalFormatCommon *)s;
            ef_android.sType          = VK_STRUCTURE_TYPE_EXTERNAL_FORMAT_ANDROID;
            ef_android.pNext          = NULL;
            ef_android.externalFormat = ef->externalFormat;
            *tail_next = &ef_android;
            tail_next = (const void **)&ef_android.pNext;
        } else if (s->sType == 1000147000 /* VK_STRUCTURE_TYPE_IMAGE_FORMAT_LIST_CREATE_INFO */ && !has_fmt_list) {
            memcpy(&fmt_list, s, sizeof(fmt_list));
            fmt_list.pNext = NULL;
            has_fmt_list = true;
            *tail_next = &fmt_list;
            tail_next = &fmt_list.pNext;
        } else if (s->sType == 1000246000 /* VK_STRUCTURE_TYPE_IMAGE_STENCIL_USAGE_CREATE_INFO */ && !has_stencil_usage) {
            memcpy(&stencil_usage, s, sizeof(stencil_usage));
            stencil_usage.pNext = NULL;
            has_stencil_usage = true;
            *tail_next = &stencil_usage;
            tail_next = &stencil_usage.pNext;
        } else if (s->sType == 1000060008 /* VK_STRUCTURE_TYPE_IMAGE_SWAPCHAIN_CREATE_INFO_KHR */ && !has_img_swapchain) {
            memcpy(&img_swapchain, s, sizeof(img_swapchain));
            img_swapchain.pNext = NULL;
            has_img_swapchain = true;
            *tail_next = &img_swapchain;
            tail_next = &img_swapchain.pNext;
        } else if (s->sType == 1000158003 /* VK_STRUCTURE_TYPE_IMAGE_DRM_FORMAT_MODIFIER_LIST_CREATE_INFO_EXT */ && !has_drm_mods) {
            memcpy(&drm_mods, s, sizeof(drm_mods));
            drm_mods.pNext = NULL;
            has_drm_mods = true;
            *tail_next = &drm_mods;
            tail_next = &drm_mods.pNext;
        } else {
            /* If no more OHOS structs follow, splice the untouched tail directly. */
            bool more_ohos = false;
            for (const VkBaseInStructure *t = s->pNext; t; t = t->pNext) {
                if (t->sType == VK_STRUCTURE_TYPE_NATIVE_BUFFER_OHOS ||
                    t->sType == VK_STRUCTURE_TYPE_SWAPCHAIN_IMAGE_CREATE_INFO_OHOS ||
                    t->sType == VK_STRUCTURE_TYPE_EXTERNAL_FORMAT_OHOS ||
                    t->sType == VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO) {
                    more_ohos = true;
                    break;
                }
            }
            if (!more_ohos) {
                *tail_next = s;
                break;
            }
        }
    }
    ci.pNext = chain_head;

    /* Commercial HMOS 7 NativeBufferUtils::MakeBackendTextureFromNativeBuffer calls
     * vkCreateImage with usage=0x7 (TRANSFER_SRC|TRANSFER_DST|SAMPLED) and then
     * DmaMem::GetSurfaceFromSurfaceBuffer ORs VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT (0x10)
     * into Skia's VkImageInfo after vkCreateImage returns. Adreno 750 strictly enforces
     * VkImageCreateInfo.usage, so add COLOR_ATTACHMENT_BIT for non-YUV external color
     * images (with automatic retry at original usage if unsupported). */
    VkImageUsageFlags orig_ci_usage = ci.usage;
    bool added_color_att = false;
    if (has_ext_ohos_mem && ci.format != 0 && (ci.usage & 0x10u) == 0u) {
        ci.usage |= 0x10u; /* VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT */
        added_color_att = true;
    }

    VkResult res = real_fn(dev, &ci, pAllocator, pImage);
    if (res != VK_SUCCESS && added_color_att) {
        ci.usage = orig_ci_usage;
        res = real_fn(dev, &ci, pAllocator, pImage);
    }
    if (res == VK_SUCCESS && imported_nh && pImage && *pImage) {
        pthread_mutex_lock(&g_dev_lock);
        for (int i = 0; i < MAX_IMPORTED_IMGS; i++) {
            if (g_img_handles[i].image == NULL) {
                g_img_handles[i].image       = *pImage;
                g_img_handles[i].imported_nh = imported_nh;
                g_img_handles[i].raw_nh      = raw_nh;
                break;
            }
        }
        pthread_mutex_unlock(&g_dev_lock);
    } else if (imported_nh) {
        free_imported_handle(imported_nh, raw_nh);
    }
    return res;
}

static void shim_vkDestroyImage(VkDevice dev, VkImage image, const void *pAllocator)
{
    hoa_warm_musl_tls_slot();
    PFN_vkDestroyImage real_fn = NULL;
    const native_handle_t *imp = NULL;
    native_handle_t *raw = NULL;

    pthread_mutex_lock(&g_dev_lock);
    HoaVkDevEntry *e = find_dev_locked(dev);
    if (e) real_fn = e->destroy_image;
    for (int i = 0; i < MAX_IMPORTED_IMGS; i++) {
        if (g_img_handles[i].image == image && image != NULL) {
            imp = g_img_handles[i].imported_nh;
            raw = g_img_handles[i].raw_nh;
            memset(&g_img_handles[i], 0, sizeof(g_img_handles[i]));
            break;
        }
    }
    pthread_mutex_unlock(&g_dev_lock);

    if (real_fn)
        real_fn(dev, image, pAllocator);
    if (imp || raw)
        free_imported_handle(imp, raw);
}

static VkResult shim_vkGetNativeBufferPropertiesOHOS(
    VkDevice dev, const OH_NativeBuffer *buffer, void *pProperties)
{
    hoa_warm_musl_tls_slot();
    if (!buffer || !pProperties)
        return VK_ERROR_INVALID_EXTERNAL_HANDLE;
    pthread_mutex_lock(&g_dev_lock);
    HoaVkDevEntry *e = find_dev_locked(dev);
    PFN_vkGetAndroidHardwareBufferPropertiesANDROID fn = e ? e->get_ahb_props : NULL;
    pthread_mutex_unlock(&g_dev_lock);
    if (!fn)
        return VK_ERROR_EXTENSION_NOT_PRESENT;

    const native_handle_t *imp = NULL;
    native_handle_t *raw = NULL;
    AHardwareBuffer *ahb = wrap_ohos_nb_as_ahb(buffer, &imp, &raw);
    if (!ahb)
        return VK_ERROR_INVALID_EXTERNAL_HANDLE;

    /* Rewrite OHOS sTypes -> ANDROID in place, then restore after Adreno fills them */
    VkBaseOutStructure *patched[4];
    VkStructureType saved[4];
    int n = 0;
    for (VkBaseOutStructure *s = (VkBaseOutStructure *)pProperties; s && n < 4; s = s->pNext) {
        if (s->sType == VK_STRUCTURE_TYPE_NATIVE_BUFFER_PROPERTIES_OHOS) {
            patched[n] = s; saved[n++] = s->sType;
            s->sType = VK_STRUCTURE_TYPE_ANDROID_HARDWARE_BUFFER_PROPERTIES_ANDROID;
        } else if (s->sType == VK_STRUCTURE_TYPE_NATIVE_BUFFER_FORMAT_PROPERTIES_OHOS) {
            patched[n] = s; saved[n++] = s->sType;
            s->sType = VK_STRUCTURE_TYPE_ANDROID_HARDWARE_BUFFER_FORMAT_PROPERTIES_ANDROID;
        }
    }
    VkResult res = fn(dev, ahb, pProperties);
    for (int i = 0; i < n; i++)
        patched[i]->sType = saved[i];
    if (res != VK_SUCCESS && g_ahb_fail_logs < 12) {
        g_ahb_fail_logs++;
        const OHBufferHandle *bh = g_oh_nb_get_bh ? g_oh_nb_get_bh(buffer) : NULL;
        vk_log_warn("vkGetAHBProps res=%d %dx%d ofmt=%d st=%d u=0x%llx",
                    res, bh ? bh->width : -1, bh ? bh->height : -1,
                    bh ? bh->format : -1, bh ? bh->stride : -1,
                    (unsigned long long)(bh ? bh->usage : 0));
    }

    if (g_ahb_release)
        g_ahb_release(ahb);
    free_imported_handle(imp, raw);
    return res;
}

static VkResult shim_vkAllocateMemory(
    VkDevice dev, const VkMemoryAllocateInfo *pAllocateInfo,
    const void *pAllocator, VkDeviceMemory *pMemory)
{
    hoa_warm_musl_tls_slot();
    pthread_mutex_lock(&g_dev_lock);
    HoaVkDevEntry *e = find_dev_locked(dev);
    PFN_vkAllocateMemory real_fn = e ? e->alloc_memory : NULL;
    pthread_mutex_unlock(&g_dev_lock);
    if (!real_fn || !pAllocateInfo)
        return VK_ERROR_INITIALIZATION_FAILED;

    const VkImportNativeBufferInfoOHOS *oh_imp = NULL;
    for (const VkBaseInStructure *s = (const VkBaseInStructure *)pAllocateInfo->pNext; s; s = s->pNext) {
        if (s->sType == VK_STRUCTURE_TYPE_IMPORT_NATIVE_BUFFER_INFO_OHOS) {
            oh_imp = (const VkImportNativeBufferInfoOHOS *)s;
            break;
        }
    }
    if (!oh_imp)
        return real_fn(dev, pAllocateInfo, pAllocator, pMemory);

    const native_handle_t *imp = NULL;
    native_handle_t *raw = NULL;
    AHardwareBuffer *ahb = wrap_ohos_nb_as_ahb(oh_imp->buffer, &imp, &raw);
    if (!ahb)
        return VK_ERROR_INVALID_EXTERNAL_HANDLE;

    VkMemoryAllocateInfo ai = *pAllocateInfo;
    VkImportAndroidHardwareBufferInfoANDROID ahb_imp;
    struct { VkStructureType sType; const void *pNext; VkImage image; void *buffer; } ded_alloc;
    struct { VkStructureType sType; const void *pNext; uint32_t flags; uint32_t deviceMask; } alloc_flags;
    bool has_ded = false, has_flags = false;
    const void *mem_chain = NULL;
    const void **mem_tail = &mem_chain;

    for (const VkBaseInStructure *s = (const VkBaseInStructure *)pAllocateInfo->pNext; s; s = s->pNext) {
        if (s->sType == VK_STRUCTURE_TYPE_IMPORT_NATIVE_BUFFER_INFO_OHOS) {
            ahb_imp.sType  = VK_STRUCTURE_TYPE_IMPORT_ANDROID_HARDWARE_BUFFER_INFO_ANDROID;
            ahb_imp.pNext  = NULL;
            ahb_imp.buffer = ahb;
            *mem_tail = &ahb_imp;
            mem_tail = &ahb_imp.pNext;
        } else if (s->sType == 1000127001 /* VK_STRUCTURE_TYPE_MEMORY_DEDICATED_ALLOCATE_INFO */ && !has_ded) {
            memcpy(&ded_alloc, s, sizeof(ded_alloc));
            ded_alloc.pNext = NULL;
            has_ded = true;
            *mem_tail = &ded_alloc;
            mem_tail = &ded_alloc.pNext;
        } else if (s->sType == 1000060011 /* VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_FLAGS_INFO */ && !has_flags) {
            memcpy(&alloc_flags, s, sizeof(alloc_flags));
            alloc_flags.pNext = NULL;
            has_flags = true;
            *mem_tail = &alloc_flags;
            mem_tail = &alloc_flags.pNext;
        } else {
            bool more_imp = false;
            for (const VkBaseInStructure *t = s->pNext; t; t = t->pNext) {
                if (t->sType == VK_STRUCTURE_TYPE_IMPORT_NATIVE_BUFFER_INFO_OHOS) {
                    more_imp = true;
                    break;
                }
            }
            if (!more_imp) {
                *mem_tail = s;
                break;
            }
        }
    }
    ai.pNext = mem_chain;

    VkResult res = real_fn(dev, &ai, pAllocator, pMemory);
    if (res == VK_SUCCESS && pMemory && *pMemory) {
        pthread_mutex_lock(&g_dev_lock);
        for (int i = 0; i < MAX_IMPORTED_MEMS; i++) {
            if (g_mem_ahbs[i].mem == NULL) {
                g_mem_ahbs[i].mem         = *pMemory;
                g_mem_ahbs[i].ahb         = ahb;
                g_mem_ahbs[i].imported_nh = imp;
                g_mem_ahbs[i].raw_nh      = raw;
                break;
            }
        }
        pthread_mutex_unlock(&g_dev_lock);
    } else {
        if (g_ahb_release) g_ahb_release(ahb);
        free_imported_handle(imp, raw);
    }
    return res;
}

static void shim_vkFreeMemory(VkDevice dev, VkDeviceMemory mem, const void *pAllocator)
{
    hoa_warm_musl_tls_slot();
    PFN_vkFreeMemory real_fn = NULL;
    AHardwareBuffer *ahb = NULL;
    const native_handle_t *imp = NULL;
    native_handle_t *raw = NULL;

    pthread_mutex_lock(&g_dev_lock);
    HoaVkDevEntry *e = find_dev_locked(dev);
    if (e) real_fn = e->free_memory;
    for (int i = 0; i < MAX_IMPORTED_MEMS; i++) {
        if (g_mem_ahbs[i].mem == mem && mem != NULL) {
            ahb = g_mem_ahbs[i].ahb;
            imp = g_mem_ahbs[i].imported_nh;
            raw = g_mem_ahbs[i].raw_nh;
            memset(&g_mem_ahbs[i], 0, sizeof(g_mem_ahbs[i]));
            break;
        }
    }
    pthread_mutex_unlock(&g_dev_lock);

    if (real_fn)
        real_fn(dev, mem, pAllocator);
    if (ahb && g_ahb_release)
        g_ahb_release(ahb);
    if (imp || raw)
        free_imported_handle(imp, raw);
}

static VkResult shim_vkGetMemoryNativeBufferOHOS(
    VkDevice dev, const void *pInfo, OH_NativeBuffer **pBuffer)
{
    (void)dev; (void)pInfo; (void)pBuffer;
    return VK_ERROR_EXTENSION_NOT_PRESENT;
}

static VkResult shim_vkCreateSamplerYcbcrConversion_common(
    VkDevice dev, bool is_khr,
    const VkSamplerYcbcrConversionCreateInfo *pCreateInfo,
    const void *pAllocator,
    VkSamplerYcbcrConversion *pYcbcrConversion)
{
    hoa_warm_musl_tls_slot();
    pthread_mutex_lock(&g_dev_lock);
    HoaVkDevEntry *e = find_dev_locked(dev);
    PFN_vkCreateSamplerYcbcrConversion real_fn = NULL;
    if (e)
        real_fn = is_khr ? (e->create_ycbcr_khr ?: e->create_ycbcr) : (e->create_ycbcr ?: e->create_ycbcr_khr);
    pthread_mutex_unlock(&g_dev_lock);
    if (!real_fn || !pCreateInfo)
        return VK_ERROR_INITIALIZATION_FAILED;

    bool has_ohos_ef = false;
    for (const VkBaseInStructure *s = (const VkBaseInStructure *)pCreateInfo->pNext; s; s = s->pNext) {
        if (s->sType == VK_STRUCTURE_TYPE_EXTERNAL_FORMAT_OHOS) {
            has_ohos_ef = true;
            break;
        }
    }
    if (!has_ohos_ef)
        return real_fn(dev, pCreateInfo, pAllocator, pYcbcrConversion);

    VkSamplerYcbcrConversionCreateInfo ci = *pCreateInfo;
    VkExternalFormatCommon ef_android;
    const void *chain = NULL;
    const void **tail = &chain;
    for (const VkBaseInStructure *s = (const VkBaseInStructure *)pCreateInfo->pNext; s; s = s->pNext) {
        if (s->sType == VK_STRUCTURE_TYPE_EXTERNAL_FORMAT_OHOS) {
            const VkExternalFormatCommon *ef = (const VkExternalFormatCommon *)s;
            ef_android.sType          = VK_STRUCTURE_TYPE_EXTERNAL_FORMAT_ANDROID;
            ef_android.pNext          = (void *)(uintptr_t)ef->pNext;
            ef_android.externalFormat = ef->externalFormat;
            *tail = &ef_android;
            break;
        }
    }
    ci.pNext = chain;
    return real_fn(dev, &ci, pAllocator, pYcbcrConversion);
}

static VkResult shim_vkCreateSamplerYcbcrConversion(
    VkDevice dev, const VkSamplerYcbcrConversionCreateInfo *pCreateInfo,
    const void *pAllocator, VkSamplerYcbcrConversion *pYcbcrConversion)
{
    return shim_vkCreateSamplerYcbcrConversion_common(dev, false, pCreateInfo, pAllocator, pYcbcrConversion);
}

static VkResult shim_vkCreateSamplerYcbcrConversionKHR(
    VkDevice dev, const VkSamplerYcbcrConversionCreateInfo *pCreateInfo,
    const void *pAllocator, VkSamplerYcbcrConversion *pYcbcrConversion)
{
    return shim_vkCreateSamplerYcbcrConversion_common(dev, true, pCreateInfo, pAllocator, pYcbcrConversion);
}

/* ---- Standard Khronos Vulkan ICD Entrypoints (exact 4 exports) ---- */

EXPORT VkResult vk_icdNegotiateLoaderICDInterfaceVersion(uint32_t *pSupportedVersion)
{
    if (!pSupportedVersion)
        return VK_ERROR_INITIALIZATION_FAILED;
    if (*pSupportedVersion > 5u)
        *pSupportedVersion = 5u;
    return VK_SUCCESS;
}

EXPORT PFN_vkVoidFunction vkGetDeviceProcAddr(VkDevice device, const char *pName)
{
    hoa_warm_musl_tls_slot();
    if (!pName || !ensure_vk_ready())
        return NULL;

    if (strcmp(pName, "vkGetDeviceProcAddr") == 0)              return (PFN_vkVoidFunction)vkGetDeviceProcAddr;
    if (strcmp(pName, "vkDestroyDevice") == 0)                  return (PFN_vkVoidFunction)shim_vkDestroyDevice;
    if (strcmp(pName, "vkCreatePipelineCache") == 0)            return (PFN_vkVoidFunction)shim_vkCreatePipelineCache;
    if (strcmp(pName, "vkDestroyPipelineCache") == 0)           return (PFN_vkVoidFunction)shim_vkDestroyPipelineCache;
    if (strcmp(pName, "vkGetPipelineCacheData") == 0)           return (PFN_vkVoidFunction)shim_vkGetPipelineCacheData;
    if (strcmp(pName, "vkMergePipelineCaches") == 0)            return (PFN_vkVoidFunction)shim_vkMergePipelineCaches;
    if (strcmp(pName, "vkCreateGraphicsPipelines") == 0)        return (PFN_vkVoidFunction)shim_vkCreateGraphicsPipelines;
    if (strcmp(pName, "vkCreateComputePipelines") == 0)         return (PFN_vkVoidFunction)shim_vkCreateComputePipelines;
    if (strcmp(pName, "vkCreateImage") == 0)                    return (PFN_vkVoidFunction)shim_vkCreateImage;
    if (strcmp(pName, "vkDestroyImage") == 0)                   return (PFN_vkVoidFunction)shim_vkDestroyImage;
    if (strcmp(pName, "vkAllocateMemory") == 0)                 return (PFN_vkVoidFunction)shim_vkAllocateMemory;
    if (strcmp(pName, "vkFreeMemory") == 0)                     return (PFN_vkVoidFunction)shim_vkFreeMemory;
    if (strcmp(pName, "vkCreateSamplerYcbcrConversion") == 0)   return (PFN_vkVoidFunction)shim_vkCreateSamplerYcbcrConversion;
    if (strcmp(pName, "vkCreateSamplerYcbcrConversionKHR") == 0) return (PFN_vkVoidFunction)shim_vkCreateSamplerYcbcrConversionKHR;
    if (strcmp(pName, "vkGetSwapchainGrallocUsageOHOS") == 0)   return (PFN_vkVoidFunction)shim_vkGetSwapchainGrallocUsageOHOS;
    if (strcmp(pName, "vkAcquireImageOHOS") == 0)               return (PFN_vkVoidFunction)shim_vkAcquireImageOHOS;
    if (strcmp(pName, "vkQueueSignalReleaseImageOHOS") == 0)    return (PFN_vkVoidFunction)shim_vkQueueSignalReleaseImageOHOS;
    if (strcmp(pName, "vkGetNativeBufferPropertiesOHOS") == 0)  return (PFN_vkVoidFunction)shim_vkGetNativeBufferPropertiesOHOS;
    if (strcmp(pName, "vkGetMemoryNativeBufferOHOS") == 0)      return (PFN_vkVoidFunction)shim_vkGetMemoryNativeBufferOHOS;

    PFN_vkGetDeviceProcAddr gdpa = g_real_get_dev_proc_addr;
    if (!gdpa) {
        pthread_mutex_lock(&g_dev_lock);
        HoaVkDevEntry *e = find_dev_locked(device);
        if (e) gdpa = e->get_dpa;
        pthread_mutex_unlock(&g_dev_lock);
    }
    return gdpa ? wrap_vk_trampoline(gdpa(device, pName)) : NULL;
}

EXPORT PFN_vkVoidFunction vk_icdGetInstanceProcAddr(VkInstance instance, const char *pName)
{
    hoa_warm_musl_tls_slot();
    if (!pName || !ensure_vk_ready())
        return NULL;

    if (strcmp(pName, "vk_icdGetInstanceProcAddr") == 0)        return (PFN_vkVoidFunction)vk_icdGetInstanceProcAddr;
    if (strcmp(pName, "vkGetInstanceProcAddr") == 0)            return (PFN_vkVoidFunction)vk_icdGetInstanceProcAddr;
    if (strcmp(pName, "vkEnumerateInstanceExtensionProperties") == 0)
        return (PFN_vkVoidFunction)shim_vkEnumerateInstanceExtensionProperties;
    if (strcmp(pName, "vkCreateInstance") == 0)                 return (PFN_vkVoidFunction)shim_vkCreateInstance;

    if (instance != NULL) {
        if (strcmp(pName, "vkEnumerateDeviceExtensionProperties") == 0)
            return (PFN_vkVoidFunction)shim_vkEnumerateDeviceExtensionProperties;
        if (strcmp(pName, "vkCreateDevice") == 0)
            return (PFN_vkVoidFunction)shim_vkCreateDevice;
        if (strcmp(pName, "vkGetDeviceProcAddr") == 0)
            return (PFN_vkVoidFunction)vkGetDeviceProcAddr;
        if (strcmp(pName, "vkGetPhysicalDeviceProperties2") == 0)
            return (PFN_vkVoidFunction)shim_vkGetPhysicalDeviceProperties2;
        if (strcmp(pName, "vkGetPhysicalDeviceProperties2KHR") == 0)
            return (PFN_vkVoidFunction)shim_vkGetPhysicalDeviceProperties2KHR;
        if (strcmp(pName, "vkGetPhysicalDeviceImageFormatProperties2") == 0)
            return (PFN_vkVoidFunction)shim_vkGetPhysicalDeviceImageFormatProperties2;
        if (strcmp(pName, "vkGetPhysicalDeviceImageFormatProperties2KHR") == 0)
            return (PFN_vkVoidFunction)shim_vkGetPhysicalDeviceImageFormatProperties2KHR;
        if (strcmp(pName, "vkDestroyDevice") == 0)
            return (PFN_vkVoidFunction)shim_vkDestroyDevice;
        if (strcmp(pName, "vkCreatePipelineCache") == 0)
            return (PFN_vkVoidFunction)shim_vkCreatePipelineCache;
        if (strcmp(pName, "vkDestroyPipelineCache") == 0)
            return (PFN_vkVoidFunction)shim_vkDestroyPipelineCache;
        if (strcmp(pName, "vkGetPipelineCacheData") == 0)
            return (PFN_vkVoidFunction)shim_vkGetPipelineCacheData;
        if (strcmp(pName, "vkMergePipelineCaches") == 0)
            return (PFN_vkVoidFunction)shim_vkMergePipelineCaches;
        if (strcmp(pName, "vkCreateGraphicsPipelines") == 0)
            return (PFN_vkVoidFunction)shim_vkCreateGraphicsPipelines;
        if (strcmp(pName, "vkCreateComputePipelines") == 0)
            return (PFN_vkVoidFunction)shim_vkCreateComputePipelines;
        if (strcmp(pName, "vkCreateImage") == 0)
            return (PFN_vkVoidFunction)shim_vkCreateImage;
        if (strcmp(pName, "vkDestroyImage") == 0)
            return (PFN_vkVoidFunction)shim_vkDestroyImage;
        if (strcmp(pName, "vkAllocateMemory") == 0)
            return (PFN_vkVoidFunction)shim_vkAllocateMemory;
        if (strcmp(pName, "vkFreeMemory") == 0)
            return (PFN_vkVoidFunction)shim_vkFreeMemory;
        if (strcmp(pName, "vkCreateSamplerYcbcrConversion") == 0)
            return (PFN_vkVoidFunction)shim_vkCreateSamplerYcbcrConversion;
        if (strcmp(pName, "vkCreateSamplerYcbcrConversionKHR") == 0)
            return (PFN_vkVoidFunction)shim_vkCreateSamplerYcbcrConversionKHR;
        if (strcmp(pName, "vkGetSwapchainGrallocUsageOHOS") == 0)
            return (PFN_vkVoidFunction)shim_vkGetSwapchainGrallocUsageOHOS;
        if (strcmp(pName, "vkAcquireImageOHOS") == 0)
            return (PFN_vkVoidFunction)shim_vkAcquireImageOHOS;
        if (strcmp(pName, "vkQueueSignalReleaseImageOHOS") == 0)
            return (PFN_vkVoidFunction)shim_vkQueueSignalReleaseImageOHOS;
        if (strcmp(pName, "vkGetNativeBufferPropertiesOHOS") == 0)
            return (PFN_vkVoidFunction)shim_vkGetNativeBufferPropertiesOHOS;
        if (strcmp(pName, "vkGetMemoryNativeBufferOHOS") == 0)
            return (PFN_vkVoidFunction)shim_vkGetMemoryNativeBufferOHOS;
    }

    return wrap_vk_trampoline(g_vkdev->GetInstanceProcAddr(instance, pName));
}

EXPORT PFN_vkVoidFunction vkGetInstanceProcAddr(VkInstance instance, const char *pName)
{
    return vk_icdGetInstanceProcAddr(instance, pName);
}
