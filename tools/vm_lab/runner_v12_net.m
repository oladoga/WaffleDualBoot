/* ADR-001-V12 Persistent-F2FS + Real-App NAT-Networked ARM64 VZ Interactive HID Runner (User-Approved ADR-001-V8a)
 * (6.6.101-erofs-v7 CodeSign + XPM + F2FS /data + 11264 MiB RAM + VirtIO-GPU 720x1280
 *  + real virtual USB HID keyboard & screen-coordinate pointer via VZVirtualMachineView,
 *  Route G, LAB_ONLY_NOT_DEVICE_EVIDENCE).
 *
 * Isolation invariants (identical to runner_v7b.m):
 *  - Five read-only virtio-blk disks (hoa-system, hoa-vendor, hoa-sysprod, hoa-cust, hoa-hal)
 *    via VZDiskImageStorageDeviceAttachment readOnly:YES; pre+post SHA-256 verified unchanged
 *  - One VirtIO-GPU graphics device (720x1280 scanout, automaticallyReconfiguresDisplay = NO)
 *  - One virtual HID screen-coordinate pointing device + one virtual HID keyboard
 *    (0 host USB passthrough; usbControllers.count == 0)
 *  - 2 serial ports (hvc0 control + hvc1 payload), 1 entropy device, 4 CPUs,
 *    bounded memory 512..12288 MiB, bounded deadline 10..240 s
 *  - 1 NAT network (VZNATNetworkDeviceAttachment), 0 directory shares, 0 sockets, 0 USB controllers/audio/balloon
 *  - Pinned V7a kernel/config SHA-256; enforcing=1 buildvariant=user developer_mode=0;
 *    random host seed never logged; O_EXCL 0600 logs.
 *
 * Modes:
 *  - Automated HID verification mode (13 args, arg[12] = HID script spec):
 *      Spec format: semicolon-separated actions, each:
 *        <delay_sec>:click:<gx>,<gy>
 *        <delay_sec>:swipe:<gx1>,<gy1>,<gx2>,<gy2>
 *        <delay_sec>:key:<macos_keycode>,<ascii_char>
 *      Forwards real AppKit NSEvents through NSWindow -> VZVirtualMachineView ->
 *      Apple Virtualization.framework virtual USB HID -> guest /dev/input/event{1,2} ->
 *      OpenHarmony multimodalinput (SA 3101) -> commercial SceneBoard & native apps.
 *      Stops cleanly at deadline and emits full JSON audit + pre/post disk SHA-256.
 *  - User interactive GUI mode (12 args, arg[11] = "--gui"):
 *      Opens live macOS window for manual mouse/keyboard interaction until window closes.
 */
#import <Cocoa/Cocoa.h>
#import <Virtualization/Virtualization.h>
#include <CommonCrypto/CommonDigest.h>
#include <time.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <limits.h>
#include <math.h>
#include <stdlib.h>

static const off_t KERNEL_BYTES = 46078464;
static const off_t CONFIG_BYTES = 273299;
static NSString *const kernelHash =
    @"605a19fa8afd677e6e5f656914126509f7fdfa232ea411b0bb4099b4b0d49481";
static NSString *const configHash =
    @"876e8a684a2991b4b5831c2559517b12b65e83a50905136e2f6a40bde441d76f";

static const NSInteger SCANOUT_W = 720;
static const NSInteger SCANOUT_H = 1280;
static const NSInteger MAX_MEMORY_MB = 12288;
static const int MIN_DEADLINE_S = 10;
static const int MAX_DEADLINE_S = 360;

static long ms_now(void) {
    struct timespec ts = {0, 0};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

static void die(const char *stage) {
    fprintf(stderr, "ADR001V8A_NET_FAIL: %s\n", stage);
    exit(1);
}

static BOOL digest_file_mode(NSString *path, off_t expect_size, BOOL strict_0600,
                             off_t *out_size, NSString **out_sha) {
    if (!path.length || !path.isAbsolutePath || [path hasPrefix:@"http"]) return NO;
    NSString *resolved = [path stringByResolvingSymlinksInPath];
    if (![resolved isEqualToString:path]) return NO;
    const char *p = path.fileSystemRepresentation;
    struct stat st, after;
    if (!p || lstat(p, &st) || !S_ISREG(st.st_mode) || st.st_uid != getuid() ||
        st.st_nlink != 1) return NO;
    if (strict_0600) {
        if ((st.st_mode & 07777) != 0600) return NO;
    } else {
        if ((st.st_mode & 0022) != 0 || (st.st_mode & 07000) != 0) return NO;
    }
    if (expect_size >= 0 && st.st_size != expect_size) return NO;
    int fd = open(p, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return NO;
    BOOL ok = !fstat(fd, &after) && st.st_dev == after.st_dev &&
              st.st_ino == after.st_ino && after.st_size == st.st_size;
    const size_t bufsz = 4U * 1024U * 1024U;
    unsigned char *buf = (unsigned char *)malloc(bufsz);
    if (!buf) { close(fd); return NO; }
    CC_SHA256_CTX ctx;
    CC_SHA256_Init(&ctx);
    unsigned char bytes[CC_SHA256_DIGEST_LENGTH];
    off_t left = st.st_size;
    while (ok && left > 0) {
        size_t want = (left < (off_t)bufsz) ? (size_t)left : bufsz;
        ssize_t n = read(fd, buf, want);
        if (n <= 0 || n > left) { ok = NO; break; }
        CC_SHA256_Update(&ctx, buf, (CC_LONG)n);
        left -= n;
    }
    CC_SHA256_Final(bytes, &ctx);
    if (ok && read(fd, buf, 1) != 0) ok = NO;
    free(buf);
    if (close(fd)) ok = NO;
    if (!lstat(p, &after) && (after.st_dev != st.st_dev || after.st_ino != st.st_ino))
        ok = NO;
    if (!ok) return NO;
    NSMutableString *hex = [NSMutableString stringWithCapacity:64];
    for (unsigned i = 0; i < sizeof(bytes); i++) [hex appendFormat:@"%02x", bytes[i]];
    if (out_sha) *out_sha = hex;
    if (out_size) *out_size = st.st_size;
    return YES;
}

static BOOL check_inout(NSString *path, off_t size, NSString *want) {
    NSString *sha = nil;
    off_t sz = 0;
    if (!digest_file_mode(path, size, YES, &sz, &sha) || sz != size) return NO;
    return [sha isEqualToString:want];
}

static BOOL open_log(NSString *dir, NSString *name, NSFileHandle **out, struct stat *st) {
    NSString *p = [dir stringByAppendingPathComponent:name];
    int fd = open(p.fileSystemRepresentation, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 3) return NO;
    if (fstat(fd, st) || !S_ISREG(st->st_mode) || st->st_uid != getuid() ||
        st->st_nlink != 1 || (st->st_mode & 07777) != 0600 || st->st_size != 0)
        return NO;
    *out = [[NSFileHandle alloc] initWithFileDescriptor:fd closeOnDealloc:YES];
    return *out != nil;
}

static VZVirtioConsoleDeviceSerialPortConfiguration *make_port(NSFileHandle *out) {
    VZVirtioConsoleDeviceSerialPortConfiguration *p =
        [[VZVirtioConsoleDeviceSerialPortConfiguration alloc] init];
    p.attachment = [[VZFileHandleSerialPortAttachment alloc]
        initWithFileHandleForReading:nil fileHandleForWriting:out];
    return p;
}

static const char *hex_of(unsigned char raw[32], char out[65]) {
    static const char *d = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        out[2 * i] = d[raw[i] >> 4];
        out[2 * i + 1] = d[raw[i] & 15];
    }
    out[64] = 0;
    return out;
}

@interface HidAction : NSObject
@property (assign) double delaySec;
@property (copy) NSString *kind; /* "click", "swipe", "key" */
@property (assign) double gx1, gy1, gx2, gy2;
@property (assign) unsigned short keyCode;
@property (copy) NSString *chars;
@end
@implementation HidAction
@end

@interface V7bHidDelegate : NSObject <NSApplicationDelegate, NSWindowDelegate, VZVirtualMachineDelegate>
@property (strong) NSWindow *window;
@property (strong) VZVirtualMachine *vm;
@property (strong) VZVirtualMachineView *vmView;
@property (strong) VZVirtualMachineConfiguration *vmConfig;
@property (copy) NSString *sid;
@property (copy) NSString *kpath;
@property (copy) NSString *cpath;
@property (copy) NSString *ipath;
@property (copy) NSString *initrdSha;
@property (assign) off_t initrdBytes;
@property (strong) NSArray<NSString *> *dpaths;
@property (strong) NSArray<NSString *> *slots;
@property (strong) NSArray<NSString *> *beforeShas;
@property (strong) NSArray<NSNumber *> *diskBytes;
@property (assign) long memoryMb;
@property (assign) int deadlineS;
@property (assign) BOOL guiMode;
@property (assign) BOOL persistDataEnabled;
@property (strong) NSArray<HidAction *> *actions;
@property (strong) NSMutableArray<NSDictionary *> *sentLog;
@property (assign) long startMs;
@property (assign) BOOL started;
@property (assign) BOOL timedOut;
@property (assign) BOOL stopClean;
@property (assign) BOOL stopping;
@property (assign) BOOL finished;
@end

@implementation V7bHidDelegate

- (NSPoint)winPointForGuestX:(double)gx y:(double)gy {
    NSRect b = self.vmView.bounds;
    double vx = (gx / (double)SCANOUT_W) * b.size.width;
    double vy = b.size.height - (gy / (double)SCANOUT_H) * b.size.height;
    return [self.vmView convertPoint:NSMakePoint(vx, vy) toView:nil];
}

- (void)sendMouseEnteredAtGuestX:(double)gx y:(double)gy {
    if (self.stopping || self.finished || !self.window || !self.vmView) return;
    NSPoint pt = [self winPointForGuestX:gx y:gy];
    NSEvent *en = [NSEvent enterExitEventWithType:NSEventTypeMouseEntered
                                         location:pt
                                    modifierFlags:0
                                        timestamp:[[NSProcessInfo processInfo] systemUptime]
                                     windowNumber:self.window.windowNumber
                                          context:nil
                                      eventNumber:0
                                   trackingNumber:1
                                         userData:NULL];
    [self.vmView mouseEntered:en];
}

- (void)dispatchClickAtGuestX:(double)gx y:(double)gy {
    if (self.stopping || self.finished || !self.window || !self.vmView) return;
    [self.window makeKeyAndOrderFront:nil];
    [self.window makeFirstResponder:self.vmView];
    [self sendMouseEnteredAtGuestX:gx y:gy];
    NSPoint pt = [self winPointForGuestX:gx y:gy];
    NSTimeInterval ts = [[NSProcessInfo processInfo] systemUptime];
    NSInteger wnum = self.window.windowNumber;

    NSEvent *mv = [NSEvent mouseEventWithType:NSEventTypeMouseMoved
                                     location:pt
                                modifierFlags:0
                                    timestamp:ts
                                 windowNumber:wnum
                                      context:nil
                                  eventNumber:1
                                   clickCount:0
                                     pressure:0.0];
    [self.vmView mouseMoved:mv];

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(50 * NSEC_PER_MSEC)),
                   dispatch_get_main_queue(), ^{
        if (self.stopping || self.finished) return;
        NSTimeInterval ts2 = [[NSProcessInfo processInfo] systemUptime];
        NSEvent *dn = [NSEvent mouseEventWithType:NSEventTypeLeftMouseDown
                                         location:pt
                                    modifierFlags:0
                                        timestamp:ts2
                                     windowNumber:wnum
                                          context:nil
                                      eventNumber:2
                                       clickCount:1
                                         pressure:1.0];
        [self.vmView mouseDown:dn];

        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(100 * NSEC_PER_MSEC)),
                       dispatch_get_main_queue(), ^{
            if (self.stopping || self.finished) return;
            NSTimeInterval ts3 = [[NSProcessInfo processInfo] systemUptime];
            NSEvent *up = [NSEvent mouseEventWithType:NSEventTypeLeftMouseUp
                                             location:pt
                                        modifierFlags:0
                                            timestamp:ts3
                                         windowNumber:wnum
                                              context:nil
                                          eventNumber:3
                                           clickCount:1
                                             pressure:0.0];
            [self.vmView mouseUp:up];
            [self.sentLog addObject:@{
                @"t_ms": @(ms_now() - self.startMs),
                @"kind": @"pointer_click",
                @"gx": @(gx),
                @"gy": @(gy),
            }];
        });
    });
}

- (void)dispatchSwipeFromX:(double)gx1 y:(double)gy1 toX:(double)gx2 y:(double)gy2 {
    if (self.stopping || self.finished || !self.window || !self.vmView) return;
    [self.window makeKeyAndOrderFront:nil];
    [self.window makeFirstResponder:self.vmView];
    [self sendMouseEnteredAtGuestX:gx1 y:gy1];
    NSPoint p1 = [self winPointForGuestX:gx1 y:gy1];
    NSInteger wnum = self.window.windowNumber;
    NSTimeInterval ts0 = [[NSProcessInfo processInfo] systemUptime];

    [self.vmView mouseMoved:[NSEvent mouseEventWithType:NSEventTypeMouseMoved
                                               location:p1 modifierFlags:0 timestamp:ts0
                                           windowNumber:wnum context:nil eventNumber:10
                                             clickCount:0 pressure:0.0]];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(40 * NSEC_PER_MSEC)),
                   dispatch_get_main_queue(), ^{
        if (self.stopping || self.finished) return;
        [self.vmView mouseDown:[NSEvent mouseEventWithType:NSEventTypeLeftMouseDown
                                                  location:p1 modifierFlags:0
                                                 timestamp:[[NSProcessInfo processInfo] systemUptime]
                                              windowNumber:wnum context:nil eventNumber:11
                                                clickCount:1 pressure:1.0]];
        const int steps = 8;
        for (int s = 1; s <= steps; s++) {
            double frac = (double)s / (double)steps;
            double ix = gx1 + (gx2 - gx1) * frac;
            double iy = gy1 + (gy2 - gy1) * frac;
            NSPoint ip = [self winPointForGuestX:ix y:iy];
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(s * 30 * NSEC_PER_MSEC)),
                           dispatch_get_main_queue(), ^{
                if (self.stopping || self.finished) return;
                [self.vmView mouseDragged:[NSEvent mouseEventWithType:NSEventTypeLeftMouseDragged
                                                             location:ip modifierFlags:0
                                                            timestamp:[[NSProcessInfo processInfo] systemUptime]
                                                         windowNumber:wnum context:nil eventNumber:11 + s
                                                           clickCount:1 pressure:1.0]];
            });
        }
        NSPoint p2 = [self winPointForGuestX:gx2 y:gy2];
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)((steps + 1) * 30 * NSEC_PER_MSEC)),
                       dispatch_get_main_queue(), ^{
            if (self.stopping || self.finished) return;
            [self.vmView mouseUp:[NSEvent mouseEventWithType:NSEventTypeLeftMouseUp
                                                    location:p2 modifierFlags:0
                                                   timestamp:[[NSProcessInfo processInfo] systemUptime]
                                                windowNumber:wnum context:nil eventNumber:25
                                                  clickCount:1 pressure:0.0]];
            [self.sentLog addObject:@{
                @"t_ms": @(ms_now() - self.startMs),
                @"kind": @"pointer_swipe",
                @"gx1": @(gx1), @"gy1": @(gy1), @"gx2": @(gx2), @"gy2": @(gy2),
            }];
        });
    });
}

- (void)dispatchKeyCode:(unsigned short)kc chars:(NSString *)ch {
    if (self.stopping || self.finished || !self.window || !self.vmView) return;
    [self.window makeKeyAndOrderFront:nil];
    [self.window makeFirstResponder:self.vmView];
    NSPoint center = [self winPointForGuestX:360.0 y:640.0];
    NSInteger wnum = self.window.windowNumber;
    NSTimeInterval ts = [[NSProcessInfo processInfo] systemUptime];
    NSEvent *kd = [NSEvent keyEventWithType:NSEventTypeKeyDown
                                   location:center
                              modifierFlags:0
                                  timestamp:ts
                               windowNumber:wnum
                                    context:nil
                                 characters:ch
                charactersIgnoringModifiers:ch
                                  isARepeat:NO
                                    keyCode:kc];
    [self.vmView keyDown:kd];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(80 * NSEC_PER_MSEC)),
                   dispatch_get_main_queue(), ^{
        if (self.stopping || self.finished) return;
        NSTimeInterval ts2 = [[NSProcessInfo processInfo] systemUptime];
        NSEvent *ku = [NSEvent keyEventWithType:NSEventTypeKeyUp
                                       location:center
                                  modifierFlags:0
                                      timestamp:ts2
                                   windowNumber:wnum
                                        context:nil
                                     characters:ch
                    charactersIgnoringModifiers:ch
                                      isARepeat:NO
                                        keyCode:kc];
        [self.vmView keyUp:ku];
        [self.sentLog addObject:@{
            @"t_ms": @(ms_now() - self.startMs),
            @"kind": @"keyboard_key",
            @"keyCode": @(kc),
            @"chars": ch,
        }];
    });
}

- (void)dispatchHomeShortcut {
    if (self.stopping || self.finished || !self.window || !self.vmView) return;
    [self.window makeKeyAndOrderFront:nil];
    [self.window makeFirstResponder:self.vmView];
    NSPoint center = [self winPointForGuestX:360.0 y:640.0];
    NSInteger wnum = self.window.windowNumber;
    NSTimeInterval ts = [[NSProcessInfo processInfo] systemUptime];
    /* HarmonyOS system_keys_config.json: Meta_L (2076) + D (2020) = Show Home Desktop */
    NSEvent *cmdDn = [NSEvent keyEventWithType:NSEventTypeFlagsChanged
                                      location:center
                                 modifierFlags:NSEventModifierFlagCommand
                                     timestamp:ts
                                  windowNumber:wnum
                                       context:nil
                                    characters:@""
                   charactersIgnoringModifiers:@""
                                     isARepeat:NO
                                       keyCode:55];
    [self.vmView flagsChanged:cmdDn];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(40 * NSEC_PER_MSEC)),
                   dispatch_get_main_queue(), ^{
        if (self.stopping || self.finished) return;
        NSEvent *kd = [NSEvent keyEventWithType:NSEventTypeKeyDown
                                       location:center
                                  modifierFlags:NSEventModifierFlagCommand
                                      timestamp:[[NSProcessInfo processInfo] systemUptime]
                                   windowNumber:wnum
                                        context:nil
                                     characters:@"d"
                    charactersIgnoringModifiers:@"d"
                                      isARepeat:NO
                                        keyCode:2];
        [self.vmView keyDown:kd];
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(70 * NSEC_PER_MSEC)),
                       dispatch_get_main_queue(), ^{
            if (self.stopping || self.finished) return;
            NSEvent *ku = [NSEvent keyEventWithType:NSEventTypeKeyUp
                                           location:center
                                      modifierFlags:NSEventModifierFlagCommand
                                          timestamp:[[NSProcessInfo processInfo] systemUptime]
                                       windowNumber:wnum
                                            context:nil
                                         characters:@"d"
                        charactersIgnoringModifiers:@"d"
                                          isARepeat:NO
                                            keyCode:2];
            [self.vmView keyUp:ku];
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(40 * NSEC_PER_MSEC)),
                           dispatch_get_main_queue(), ^{
                if (self.stopping || self.finished) return;
                NSEvent *cmdUp = [NSEvent keyEventWithType:NSEventTypeFlagsChanged
                                                  location:center
                                             modifierFlags:0
                                                 timestamp:[[NSProcessInfo processInfo] systemUptime]
                                              windowNumber:wnum
                                                   context:nil
                                                characters:@""
                               charactersIgnoringModifiers:@""
                                                 isARepeat:NO
                                                   keyCode:55];
                [self.vmView flagsChanged:cmdUp];
                [self.sentLog addObject:@{
                    @"t_ms": @(ms_now() - self.startMs),
                    @"kind": @"home_meta_d",
                }];
            });
        });
    });
}

- (void)finalizeAndExit {
    if (self.finished) return;
    self.finished = YES;
    long elapsed = ms_now() - self.startMs;

    if (!self.guiMode) {
        if (!check_inout(self.kpath, KERNEL_BYTES, kernelHash) ||
            !check_inout(self.cpath, CONFIG_BYTES, configHash) ||
            !check_inout(self.ipath, self.initrdBytes, self.initrdSha)) {
            die("post_check");
        }
        NSMutableArray<NSString *> *afterShas = [NSMutableArray arrayWithCapacity:5];
        BOOL all_unchanged = YES;
        for (int i = 0; i < 5; i++) {
            NSString *sha = nil;
            off_t sz = 0;
            BOOL strict = (i == 4);
            if (!digest_file_mode(self.dpaths[i], self.diskBytes[i].longLongValue, strict, &sz, &sha) ||
                sz != self.diskBytes[i].longLongValue) {
                die("post_disk");
            }
            [afterShas addObject:sha];
            if (![sha isEqualToString:self.beforeShas[i]]) all_unchanged = NO;
        }

        NSMutableDictionary *disks = [NSMutableDictionary dictionaryWithCapacity:5];
        for (int i = 0; i < 5; i++) {
            disks[self.slots[i]] = @{
                @"bytes": self.diskBytes[i],
                @"readonly": @YES,
                @"before_sha256": self.beforeShas[i],
                @"after_sha256": afterShas[i],
                @"unchanged": @([self.beforeShas[i] isEqualToString:afterShas[i]]),
            };
        }

        NSView *fbSub = self.vmView.subviews.firstObject;
        NSInteger fbW = fbSub ? (NSInteger)llround(fbSub.frame.size.width) : 0;
        NSInteger fbH = fbSub ? (NSInteger)llround(fbSub.frame.size.height) : 0;

        NSDictionary *res = @{
            @"session": self.sid,
            @"evidence_scope": @"LAB_ONLY_NOT_DEVICE_EVIDENCE",
            @"runner_mode": @"interactive_hid_vzview",
            @"started": @(self.started),
            @"elapsed_ms": @(elapsed),
            @"deadline_s": @(self.deadlineS),
            @"deadline_ms": @((long)self.deadlineS * 1000L),
            @"timed_out": @(self.timedOut),
            @"stop_clean": @(self.stopClean),
            @"cpu": @4,
            @"memory_mb": @(self.memoryMb),
            @"kernel_sha256": kernelHash,
            @"config_sha256": configHash,
            @"initrd_sha256": self.initrdSha,
            @"initrd_bytes": @(self.initrdBytes),
            @"storage_devices": @(self.persistDataEnabled ? 6 : 5),
            @"graphics_devices": @1,
            @"graphics_scanout": @"720x1280",
            @"scanout_width": @(SCANOUT_W),
            @"scanout_height": @(SCANOUT_H),
            @"fb_view_width": @(fbW),
            @"fb_view_height": @(fbH),
            @"pointing_devices": @1,
            @"keyboards": @1,
            @"usb_controllers": @0,
            @"network_devices": @1,
            @"network_mode": @"VZNATNetworkDeviceAttachment",
            @"persist_data_enabled": @(self.persistDataEnabled),
            @"all_ro_disks_readonly": @YES,
            @"all_disks_readonly": @(!self.persistDataEnabled),
            @"all_disks_unchanged": @(all_unchanged),
            @"hid_events_sent_count": @(self.sentLog.count),
            @"hid_events_sent": self.sentLog,
            @"disks": disks,
        };
        NSError *jerr = nil;
        NSData *jd = [NSJSONSerialization dataWithJSONObject:res options:0 error:&jerr];
        if (!jd) die("json");
        fwrite(jd.bytes, 1, jd.length, stdout);
        fputc('\n', stdout);
        fflush(stdout);
    }
    [NSApp terminate:nil];
}

- (void)stopVmCleanly:(BOOL)timedOutFlag {
    if (self.stopping) return;
    self.stopping = YES;
    self.timedOut = timedOutFlag;
    if (self.vm && self.vm.canStop) {
        [self.vm stopWithCompletionHandler:^(NSError *err) {
            self.stopClean = (err == nil);
            [self finalizeAndExit];
        }];
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            if (!self.finished) {
                self.stopClean = NO;
                [self finalizeAndExit];
            }
        });
    } else {
        self.stopClean = YES;
        [self finalizeAndExit];
    }
}

- (void)applicationDidFinishLaunching:(NSNotification *)note {
    (void)note;
    self.sentLog = [NSMutableArray array];
    NSRect rect = NSMakeRect(120, 100, 360, 640);
    self.window = [[NSWindow alloc]
        initWithContentRect:rect
                  styleMask:(NSWindowStyleMaskTitled | NSWindowStyleMaskClosable |
                             NSWindowStyleMaskMiniaturizable)
                    backing:NSBackingStoreBuffered
                      defer:NO];
    self.window.title = self.guiMode
        ? @"HarmonyOS 6 Lab VM V7b (CodeSign+XPM+F2FS+HUKS LAB_ONLY / 11 GiB)"
        : @"HarmonyOS 6 V8a NAT + AppGallery Verification (LAB_ONLY)";
    self.window.contentAspectRatio = NSMakeSize(SCANOUT_W, SCANOUT_H);
    self.window.acceptsMouseMovedEvents = YES;
    self.window.delegate = self;

    self.vm = [[VZVirtualMachine alloc] initWithConfiguration:self.vmConfig
                                                        queue:dispatch_get_main_queue()];
    self.vm.delegate = self;

    self.vmView = [[VZVirtualMachineView alloc] initWithFrame:NSMakeRect(0, 0, 360, 640)];
    self.vmView.capturesSystemKeys = NO;
    if (@available(macOS 14.0, *)) {
        self.vmView.automaticallyReconfiguresDisplay = NO;
    }
    self.window.contentView = self.vmView;
    self.vmView.virtualMachine = self.vm;
    [self.window makeKeyAndOrderFront:nil];
    [self.window makeFirstResponder:self.vmView];
    if (self.guiMode) {
        [NSApp activateIgnoringOtherApps:YES];
    }

    self.startMs = ms_now();
    [self.vm startWithCompletionHandler:^(NSError *err) {
        if (err) {
            self.started = NO;
            self.stopClean = NO;
            [self finalizeAndExit];
            return;
        }
        self.started = YES;
        if (!self.guiMode) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5 * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{
                [self sendMouseEnteredAtGuestX:360.0 y:640.0];
            });
            for (HidAction *act in self.actions) {
                int64_t ns = (int64_t)(act.delaySec * (double)NSEC_PER_SEC);
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, ns),
                               dispatch_get_main_queue(), ^{
                    if ([act.kind isEqualToString:@"click"]) {
                        [self dispatchClickAtGuestX:act.gx1 y:act.gy1];
                    } else if ([act.kind isEqualToString:@"swipe"]) {
                        [self dispatchSwipeFromX:act.gx1 y:act.gy1 toX:act.gx2 y:act.gy2];
                    } else if ([act.kind isEqualToString:@"key"]) {
                        [self dispatchKeyCode:act.keyCode chars:act.chars];
                    } else if ([act.kind isEqualToString:@"home"]) {
                        [self dispatchHomeShortcut];
                    }
                });
            }
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)self.deadlineS * NSEC_PER_SEC),
                           dispatch_get_main_queue(), ^{
                [self stopVmCleanly:YES];
            });
        }
    }];
}

- (void)windowWillClose:(NSNotification *)note {
    (void)note;
    [self stopVmCleanly:NO];
}

- (void)guestDidStopVirtualMachine:(VZVirtualMachine *)vm {
    (void)vm;
    self.stopClean = YES;
    [self finalizeAndExit];
}

- (void)virtualMachine:(VZVirtualMachine *)vm didStopWithError:(NSError *)err {
    (void)vm; (void)err;
    self.stopClean = NO;
    [self finalizeAndExit];
}
@end

static NSArray<HidAction *> *parse_hid_script(NSString *spec) {
    NSMutableArray<HidAction *> *out = [NSMutableArray array];
    if (!spec.length || [spec isEqualToString:@"none"]) return out;
    for (NSString *rawItem in [spec componentsSeparatedByString:@";"]) {
        NSString *item = [rawItem stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        if (!item.length) continue;
        NSArray<NSString *> *parts = [item componentsSeparatedByString:@":"];
        if (parts.count != 3) die("hid_script_syntax");
        HidAction *a = [HidAction new];
        a.delaySec = parts[0].doubleValue;
        a.kind = parts[1];
        NSArray<NSString *> *vals = [parts[2] componentsSeparatedByString:@","];
        if ([a.kind isEqualToString:@"click"]) {
            if (vals.count != 2) die("hid_click_args");
            a.gx1 = vals[0].doubleValue;
            a.gy1 = vals[1].doubleValue;
        } else if ([a.kind isEqualToString:@"swipe"]) {
            if (vals.count != 4) die("hid_swipe_args");
            a.gx1 = vals[0].doubleValue;
            a.gy1 = vals[1].doubleValue;
            a.gx2 = vals[2].doubleValue;
            a.gy2 = vals[3].doubleValue;
        } else if ([a.kind isEqualToString:@"key"]) {
            if (vals.count != 2) die("hid_key_args");
            a.keyCode = (unsigned short)vals[0].intValue;
            a.chars = vals[1];
        } else if ([a.kind isEqualToString:@"home"]) {
            /* Meta+D Show Home Desktop shortcut */
        } else {
            die("hid_kind");
        }
        [out addObject:a];
    }
    return out;
}

int main(int argc, char *argv[]) {
    @autoreleasepool {
        /* Optional leading flags:
         *   --persist-data <abs_0600_f2fs_path>
         *   --gui
         */
        NSString *persistDataPath = nil;
        BOOL guiMode = NO;
        int argi = 1;
        while (argi < argc) {
            if (strcmp(argv[argi], "--persist-data") == 0) {
                if (argi + 1 >= argc) die("usage_persist");
                persistDataPath = [NSString stringWithUTF8String:argv[argi + 1]];
                argi += 2;
            } else if (strcmp(argv[argi], "--gui") == 0) {
                guiMode = YES;
                argi += 1;
            } else {
                break;
            }
        }
        int rem = argc - argi;
        if (!guiMode && rem != 13) die("usage");
        if (guiMode && rem != 9 && rem != 10) die("usage_gui");

        NSString *kpath = [NSString stringWithUTF8String:argv[argi++]];
        NSString *cpath = [NSString stringWithUTF8String:argv[argi++]];
        NSString *ipath = [NSString stringWithUTF8String:argv[argi++]];
        NSArray<NSString *> *dpaths = @[
            [NSString stringWithUTF8String:argv[argi + 0]],
            [NSString stringWithUTF8String:argv[argi + 1]],
            [NSString stringWithUTF8String:argv[argi + 2]],
            [NSString stringWithUTF8String:argv[argi + 3]],
            [NSString stringWithUTF8String:argv[argi + 4]],
        ];
        argi += 5;
        NSArray<NSString *> *slots = @[@"system", @"vendor", @"sys_prod", @"cust", @"hal"];
        NSArray<NSString *> *serials = @[@"hoa-system", @"hoa-vendor", @"hoa-sysprod", @"hoa-cust", @"hoa-hal"];

        NSString *odir = nil;
        NSString *sid = @"gui";
        long memory_mb = 0;
        int deadline_s = 205;
        NSArray<HidAction *> *actions = @[];
        NSFileHandle *ctl = nil, *pay = nil;

        if (!guiMode) {
            odir = [NSString stringWithUTF8String:argv[argi++]];
            sid = [NSString stringWithUTF8String:argv[argi++]];
            memory_mb = strtol(argv[argi++], NULL, 10);
            deadline_s = (int)strtol(argv[argi++], NULL, 10);
            actions = parse_hid_script([NSString stringWithUTF8String:argv[argi++]]);
            if (memory_mb < 512 || memory_mb > MAX_MEMORY_MB) die("memory");
            if (deadline_s < MIN_DEADLINE_S || deadline_s > MAX_DEADLINE_S) die("deadline");
            if (!sid.length || sid.length > 32) die("session");
            struct stat dst;
            if (!odir.isAbsolutePath || lstat(odir.fileSystemRepresentation, &dst) ||
                !S_ISDIR(dst.st_mode) || dst.st_uid != getuid() || (dst.st_mode & 0077) != 0)
                die("out_dir");
            struct stat cst, pst;
            if (!open_log(odir, [NSString stringWithFormat:@"control-%@.log", sid], &ctl, &cst) ||
                !open_log(odir, [NSString stringWithFormat:@"payload-%@.log", sid], &pay, &pst))
                die("logs");
        } else {
            memory_mb = strtol(argv[argi++], NULL, 10);
            if (memory_mb < 512 || memory_mb > MAX_MEMORY_MB) die("memory");
            ctl = [NSFileHandle fileHandleWithStandardError];
            if (argi < argc) {
                NSString *lp = [NSString stringWithUTF8String:argv[argi]];
                int lfd = open(lp.fileSystemRepresentation, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
                if (lfd >= 0) ctl = [[NSFileHandle alloc] initWithFileDescriptor:lfd closeOnDealloc:YES];
            }
            pay = [NSFileHandle fileHandleWithNullDevice];
        }

        if (!check_inout(kpath, KERNEL_BYTES, kernelHash)) die("kernel");
        if (!check_inout(cpath, CONFIG_BYTES, configHash)) die("config");
        NSString *initrdSha = nil;
        off_t initrdBytes = 0;
        if (!digest_file_mode(ipath, -1, YES, &initrdBytes, &initrdSha) || initrdBytes < 64)
            die("initrd");

        NSMutableArray<NSString *> *beforeShas = [NSMutableArray arrayWithCapacity:5];
        NSMutableArray<NSNumber *> *diskBytes = [NSMutableArray arrayWithCapacity:5];
        for (int i = 0; i < 5; i++) {
            NSString *sha = nil;
            off_t sz = 0;
            BOOL strict = (i == 4);
            if (!digest_file_mode(dpaths[i], -1, strict, &sz, &sha) || sz < 4096)
                die("disk_before");
            [beforeShas addObject:sha];
            [diskBytes addObject:@(sz)];
        }

        unsigned char raw[32];
        char seedhex[65];
        arc4random_buf(raw, sizeof(raw));
        hex_of(raw, seedhex);
        memset(raw, 0, sizeof(raw));
        NSString *cmd = [@"console=hvc0 rdinit=/init panic=0 loglevel=7 enforcing=1 buildvariant=user developer_mode=0 sn=HOALABV8A0000001 hoa.seed="
                         stringByAppendingString:[NSString stringWithUTF8String:seedhex]];
        memset(seedhex, 0, sizeof(seedhex));

        VZLinuxBootLoader *boot = [[VZLinuxBootLoader alloc] initWithKernelURL:[NSURL fileURLWithPath:kpath]];
        boot.initialRamdiskURL = [NSURL fileURLWithPath:ipath];
        boot.commandLine = cmd;

        NSMutableArray<VZStorageDeviceConfiguration *> *sdevs = [NSMutableArray arrayWithCapacity:6];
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
            if (!att || !att.isReadOnly) die("attach_readonly");
            VZVirtioBlockDeviceConfiguration *blk =
                [[VZVirtioBlockDeviceConfiguration alloc] initWithAttachment:att];
            blk.blockDeviceIdentifier = serials[i];
            [atts addObject:att];
            [sdevs addObject:blk];
        }
        if (persistDataPath) {
            if (!persistDataPath.length || !persistDataPath.isAbsolutePath) die("persist_path");
            NSString *resolved = [persistDataPath stringByResolvingSymlinksInPath];
            if (![resolved isEqualToString:persistDataPath]) die("persist_symlink");
            struct stat pst;
            if (lstat(persistDataPath.fileSystemRepresentation, &pst) || !S_ISREG(pst.st_mode) ||
                pst.st_uid != getuid() || pst.st_nlink != 1 || (pst.st_mode & 07777) != 0600 ||
                pst.st_size < (off_t)(100LL * 1024 * 1024) ||
                pst.st_size > (off_t)(16LL * 1024 * 1024 * 1024))
                die("persist_stat");
            NSError *perr = nil;
            VZDiskImageStorageDeviceAttachment *patt =
                [[VZDiskImageStorageDeviceAttachment alloc]
                    initWithURL:[NSURL fileURLWithPath:persistDataPath]
                       readOnly:NO
                    cachingMode:VZDiskImageCachingModeAutomatic
            synchronizationMode:VZDiskImageSynchronizationModeFull
                          error:&perr];
            if (!patt || patt.isReadOnly) die("persist_attach");
            VZVirtioBlockDeviceConfiguration *pblk =
                [[VZVirtioBlockDeviceConfiguration alloc] initWithAttachment:patt];
            pblk.blockDeviceIdentifier = @"hoa-data";
            [sdevs addObject:pblk];
        }

        VZVirtioGraphicsDeviceConfiguration *gfx = [[VZVirtioGraphicsDeviceConfiguration alloc] init];
        VZVirtioGraphicsScanoutConfiguration *scanout =
            [[VZVirtioGraphicsScanoutConfiguration alloc]
                initWithWidthInPixels:SCANOUT_W heightInPixels:SCANOUT_H];
        gfx.scanouts = @[scanout];

        VZUSBScreenCoordinatePointingDeviceConfiguration *ptr =
            [[VZUSBScreenCoordinatePointingDeviceConfiguration alloc] init];
        VZUSBKeyboardConfiguration *kbd = [[VZUSBKeyboardConfiguration alloc] init];

        VZVirtualMachineConfiguration *c = [VZVirtualMachineConfiguration new];
        c.bootLoader = boot;
        c.CPUCount = 4;
        c.memorySize = (unsigned long long)memory_mb * 1024ULL * 1024ULL;
        c.serialPorts = @[make_port(ctl), make_port(pay)];
        c.entropyDevices = @[[[VZVirtioEntropyDeviceConfiguration alloc] init]];
        c.storageDevices = sdevs;
        c.graphicsDevices = @[gfx];
        c.pointingDevices = @[ptr];
        c.keyboards = @[kbd];
        VZVirtioNetworkDeviceConfiguration *net = [[VZVirtioNetworkDeviceConfiguration alloc] init];
        net.attachment = [[VZNATNetworkDeviceAttachment alloc] init];
        c.networkDevices = @[net];

        BOOL all_ro = (atts.count == 5);
        for (VZDiskImageStorageDeviceAttachment *a in atts) {
            if (!a.isReadOnly) all_ro = NO;
        }
        NSUInteger expectStorage = persistDataPath ? 6 : 5;
        if (c.storageDevices.count != expectStorage || !all_ro || c.graphicsDevices.count != 1 ||
            c.pointingDevices.count != 1 || c.keyboards.count != 1 ||
            c.networkDevices.count != 1 || c.directorySharingDevices.count != 0 ||
            c.usbControllers.count != 0 || c.socketDevices.count != 0)
            die("isolation");

        NSError *verr = nil;
        if (![c validateWithError:&verr]) die("validate");

        [NSApplication sharedApplication];
        [NSApp setActivationPolicy:guiMode ? NSApplicationActivationPolicyRegular
                                           : NSApplicationActivationPolicyAccessory];
        V7bHidDelegate *del = [V7bHidDelegate new];
        del.vmConfig = c;
        del.sid = sid;
        del.kpath = kpath;
        del.cpath = cpath;
        del.ipath = ipath;
        del.initrdSha = initrdSha;
        del.initrdBytes = initrdBytes;
        del.dpaths = dpaths;
        del.slots = slots;
        del.beforeShas = beforeShas;
        del.diskBytes = diskBytes;
        del.memoryMb = memory_mb;
        del.deadlineS = deadline_s;
        del.guiMode = guiMode;
        del.persistDataEnabled = (persistDataPath != nil);
        del.actions = actions;
        [NSApp setDelegate:del];
        [NSApp run];
    }
    return 0;
}
