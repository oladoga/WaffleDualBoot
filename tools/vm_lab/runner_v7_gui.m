/* ADR-001-V7 Interactive macOS AppKit VZVirtualMachineView Display & Input Viewer
 * (6.6.101-erofs-v7 CodeSign + XPM + F2FS /data + 4 GiB RAM + live VirtIO-GPU 720x1280
 *  + virtual HID pointer & keyboard, Route G, LAB_ONLY_NOT_DEVICE_EVIDENCE).
 */
#import <Cocoa/Cocoa.h>
#import <Virtualization/Virtualization.h>
#include <CommonCrypto/CommonDigest.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdlib.h>

static const off_t KERNEL_BYTES = 46078464;
static const off_t CONFIG_BYTES = 273298;
static NSString *const kernelHash =
    @"6b226d178e0b9cff10fb513061079d737856f6b449d5196795709ab97156d324";
static NSString *const configHash =
    @"03280440d5f512ddec87877cf14c1147b62a2e420a2657627d7670da2dee79aa";

static const NSInteger SCANOUT_W = 720;
static const NSInteger SCANOUT_H = 1280;
static const NSInteger MAX_MEMORY_MB = 8192;
static const int MAX_DEADLINE_S = 240;

static void die_gui(const char *stage) {
    fprintf(stderr, "ADR001V7GUI_FAIL: %s\n", stage);
    exit(1);
}

static BOOL check_sha(NSString *path, off_t expect_size, NSString *want) {
    if (!path.length || !path.isAbsolutePath) return NO;
    const char *p = path.fileSystemRepresentation;
    struct stat st;
    if (!p || lstat(p, &st) || !S_ISREG(st.st_mode) || st.st_uid != getuid()) return NO;
    if (expect_size >= 0 && st.st_size != expect_size) return NO;
    int fd = open(p, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return NO;
    const size_t bufsz = 4U * 1024U * 1024U;
    unsigned char *buf = (unsigned char *)malloc(bufsz);
    if (!buf) { close(fd); return NO; }
    CC_SHA256_CTX ctx;
    CC_SHA256_Init(&ctx);
    ssize_t n;
    while ((n = read(fd, buf, bufsz)) > 0) {
        CC_SHA256_Update(&ctx, buf, (CC_LONG)n);
    }
    free(buf);
    close(fd);
    unsigned char dig[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256_Final(dig, &ctx);
    NSMutableString *hex = [NSMutableString stringWithCapacity:64];
    for (unsigned i = 0; i < sizeof(dig); i++) [hex appendFormat:@"%02x", dig[i]];
    return [hex isEqualToString:want];
}

static const char *hex32(unsigned char raw[32], char out[65]) {
    static const char *d = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        out[2 * i] = d[raw[i] >> 4];
        out[2 * i + 1] = d[raw[i] & 15];
    }
    out[64] = 0;
    return out;
}

@interface GuiV7AppDelegate : NSObject <NSApplicationDelegate, NSWindowDelegate, VZVirtualMachineDelegate>
@property (strong) NSWindow *window;
@property (strong) VZVirtualMachine *vm;
@property (strong) VZVirtualMachineView *vmView;
@property (strong) VZVirtualMachineConfiguration *vmConfig;
@end

@implementation GuiV7AppDelegate
- (void)applicationDidFinishLaunching:(NSNotification *)note {
    (void)note;
    NSRect rect = NSMakeRect(140, 80, 414, 736);
    self.window = [[NSWindow alloc]
        initWithContentRect:rect
                  styleMask:(NSWindowStyleMaskTitled | NSWindowStyleMaskClosable |
                             NSWindowStyleMaskMiniaturizable | NSWindowStyleMaskResizable)
                    backing:NSBackingStoreBuffered
                      defer:NO];
    self.window.title = @"HarmonyOS 6 Lab VM V7 (CodeSign+XPM+F2FS / 4 GiB / enforcing=1)";
    self.window.contentAspectRatio = NSMakeSize(SCANOUT_W, SCANOUT_H);
    self.window.delegate = self;

    self.vm = [[VZVirtualMachine alloc] initWithConfiguration:self.vmConfig
                                                        queue:dispatch_get_main_queue()];
    self.vm.delegate = self;

    self.vmView = [[VZVirtualMachineView alloc] initWithFrame:self.window.contentView.bounds];
    self.vmView.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
    self.vmView.capturesSystemKeys = NO;
    self.vmView.virtualMachine = self.vm;
    [self.window.contentView addSubview:self.vmView];
    [self.window makeKeyAndOrderFront:nil];
    [NSApp activateIgnoringOtherApps:YES];

    [self.vm startWithCompletionHandler:^(NSError *err) {
        if (err) {
            fprintf(stderr, "VM start failed: %s\n", err.localizedDescription.UTF8String);
            [NSApp terminate:nil];
        } else {
            fprintf(stderr, "HarmonyOS 6 V7 Lab VM started (CodeSign+XPM+F2FS, 4 GiB, 720x1280)\n");
        }
    }];
}

- (void)windowWillClose:(NSNotification *)note {
    (void)note;
    if (self.vm && self.vm.canStop) {
        [self.vm stopWithCompletionHandler:^(NSError *err) {
            (void)err;
            [NSApp terminate:nil];
        }];
    } else {
        [NSApp terminate:nil];
    }
}

- (void)guestDidStopVirtualMachine:(VZVirtualMachine *)vm {
    (void)vm;
    [NSApp terminate:nil];
}

- (void)virtualMachine:(VZVirtualMachine *)vm didStopWithError:(NSError *)err {
    (void)vm; (void)err;
    [NSApp terminate:nil];
}
@end

int main(int argc, char *argv[]) {
    @autoreleasepool {
        (void)MAX_DEADLINE_S;
        if (argc != 10 && argc != 11) die_gui("usage");
        NSString *kpath = [NSString stringWithUTF8String:argv[1]];
        NSString *cpath = [NSString stringWithUTF8String:argv[2]];
        NSString *ipath = [NSString stringWithUTF8String:argv[3]];
        NSArray<NSString *> *dpaths = @[
            [NSString stringWithUTF8String:argv[4]],
            [NSString stringWithUTF8String:argv[5]],
            [NSString stringWithUTF8String:argv[6]],
            [NSString stringWithUTF8String:argv[7]],
            [NSString stringWithUTF8String:argv[8]],
        ];
        NSArray<NSString *> *serials = @[@"hoa-system", @"hoa-vendor", @"hoa-sysprod", @"hoa-cust", @"hoa-hal"];
        NSString *mstr = [NSString stringWithUTF8String:argv[9]];
        NSInteger memory_mb = mstr.integerValue;
        if (memory_mb < 512 || memory_mb > MAX_MEMORY_MB) die_gui("memory");

        if (!check_sha(kpath, KERNEL_BYTES, kernelHash)) die_gui("kernel_sha");
        if (!check_sha(cpath, CONFIG_BYTES, configHash)) die_gui("config_sha");

        unsigned char raw[32];
        char seedhex[65];
        arc4random_buf(raw, sizeof(raw));
        hex32(raw, seedhex);
        memset(raw, 0, sizeof(raw));
        NSString *cmd = [@"console=hvc0 rdinit=/init panic=0 loglevel=7 enforcing=1 buildvariant=user developer_mode=0 hoa.seed="
                         stringByAppendingString:[NSString stringWithUTF8String:seedhex]];
        memset(seedhex, 0, sizeof(seedhex));

        VZLinuxBootLoader *boot = [[VZLinuxBootLoader alloc] initWithKernelURL:[NSURL fileURLWithPath:kpath]];
        boot.initialRamdiskURL = [NSURL fileURLWithPath:ipath];
        boot.commandLine = cmd;

        NSMutableArray<VZStorageDeviceConfiguration *> *sdevs = [NSMutableArray arrayWithCapacity:5];
        NSMutableArray<VZDiskImageStorageDeviceAttachment *> *atts = [NSMutableArray arrayWithCapacity:5];
        for (int i = 0; i < 5; i++) {
            NSError *err = nil;
            VZDiskImageStorageDeviceAttachment *att =
                [[VZDiskImageStorageDeviceAttachment alloc]
                    initWithURL:[NSURL fileURLWithPath:dpaths[i]]
                       readOnly:YES
                    cachingMode:VZDiskImageCachingModeAutomatic
            synchronizationMode:VZDiskImageSynchronizationModeNone
                          error:&err];
            if (!att || !att.isReadOnly) die_gui("attach_readonly");
            VZVirtioBlockDeviceConfiguration *blk =
                [[VZVirtioBlockDeviceConfiguration alloc] initWithAttachment:att];
            blk.blockDeviceIdentifier = serials[i];
            [atts addObject:att];
            [sdevs addObject:blk];
        }

        VZVirtioGraphicsDeviceConfiguration *gfx = [[VZVirtioGraphicsDeviceConfiguration alloc] init];
        VZVirtioGraphicsScanoutConfiguration *scanout =
            [[VZVirtioGraphicsScanoutConfiguration alloc]
                initWithWidthInPixels:SCANOUT_W heightInPixels:SCANOUT_H];
        gfx.scanouts = @[scanout];

        VZUSBScreenCoordinatePointingDeviceConfiguration *ptr =
            [[VZUSBScreenCoordinatePointingDeviceConfiguration alloc] init];
        VZUSBKeyboardConfiguration *kbd = [[VZUSBKeyboardConfiguration alloc] init];

        NSFileHandle *conOut = [NSFileHandle fileHandleWithStandardError];
        if (argc == 11) {
            NSString *logPath = [NSString stringWithUTF8String:argv[10]];
            int lfd = open(logPath.fileSystemRepresentation, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
            if (lfd >= 0) conOut = [[NSFileHandle alloc] initWithFileDescriptor:lfd closeOnDealloc:YES];
        }
        VZVirtioConsoleDeviceSerialPortConfiguration *p0 =
            [[VZVirtioConsoleDeviceSerialPortConfiguration alloc] init];
        p0.attachment = [[VZFileHandleSerialPortAttachment alloc]
            initWithFileHandleForReading:nil fileHandleForWriting:conOut];
        VZVirtioConsoleDeviceSerialPortConfiguration *p1 =
            [[VZVirtioConsoleDeviceSerialPortConfiguration alloc] init];
        p1.attachment = [[VZFileHandleSerialPortAttachment alloc]
            initWithFileHandleForReading:nil fileHandleForWriting:[NSFileHandle fileHandleWithNullDevice]];

        VZVirtualMachineConfiguration *c = [VZVirtualMachineConfiguration new];
        c.bootLoader = boot;
        c.CPUCount = 6;
        c.memorySize = (unsigned long long)memory_mb * 1024ULL * 1024ULL;
        c.serialPorts = @[p0, p1];
        c.entropyDevices = @[[[VZVirtioEntropyDeviceConfiguration alloc] init]];
        c.storageDevices = sdevs;
        c.graphicsDevices = @[gfx];
        c.pointingDevices = @[ptr];
        c.keyboards = @[kbd];

        BOOL all_ro = (atts.count == 5);
        for (VZDiskImageStorageDeviceAttachment *a in atts) {
            if (!a.isReadOnly) all_ro = NO;
        }
        if (c.storageDevices.count != 5 || !all_ro || c.graphicsDevices.count != 1 ||
            c.pointingDevices.count != 1 || c.keyboards.count != 1 ||
            c.networkDevices.count != 0 || c.directorySharingDevices.count != 0 ||
            c.usbControllers.count != 0 || c.socketDevices.count != 0)
            die_gui("isolation_check");

        NSError *verr = nil;
        if (![c validateWithError:&verr]) die_gui("validate");

        [NSApplication sharedApplication];
        [NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];
        GuiV7AppDelegate *del = [GuiV7AppDelegate new];
        del.vmConfig = c;
        [NSApp setDelegate:del];
        [NSApp run];
    }
    return 0;
}
