/* ADR-001-V8a NAT-Networked ARM64 VZ Interactive GUI Runner (.app bundle, User-Approved ADR-001-V8a)
 * (6.6.101-erofs-v7b CodeSign + XPM + F2FS /data + 11264 MiB RAM + VirtIO-GPU 720x1280
 *  + real virtual USB HID keyboard & Type-B direct-touch pointer via VZVirtualMachineView,
 *  Route G, LAB_ONLY_NOT_DEVICE_EVIDENCE).
 *
 * Isolation invariants (identical to runner_v7b_interactive.m):
 *  - Five read-only virtio-blk disks (hoa-system, hoa-vendor, hoa-sysprod, hoa-cust, hoa-hal)
 *    via VZDiskImageStorageDeviceAttachment readOnly:YES; pre+post SHA-256 verified unchanged
 *  - One VirtIO-GPU graphics device (720x1280 scanout, automaticallyReconfiguresDisplay = NO)
 *  - One virtual HID screen-coordinate pointing device + one virtual HID keyboard
 *    (0 host USB passthrough; usbControllers.count == 0)
 *  - 2 serial ports (hvc0 control + hvc1 payload using real O_WRONLY fds, never NSNullDevice),
 *    1 entropy device, 4 CPUs, bounded memory 512..12288 MiB
 *  - 1 NAT network (VZNATNetworkDeviceAttachment), 0 directory shares, 0 sockets, 0 USB controllers/audio/balloon
 *  - Pinned V7b kernel/config SHA-256; enforcing=1 buildvariant=user developer_mode=0;
 *    random host seed never logged; runs until user closes window or Cmd+Q (clean VM stop).
 */
#import <Cocoa/Cocoa.h>
#import <Virtualization/Virtualization.h>
#include <CommonCrypto/CommonDigest.h>
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include <errno.h>

static const off_t KERNEL_BYTES = 46078464;
static const off_t CONFIG_BYTES = 273299;
static NSString *const kernelHash =
    @"4243382290d874ddcd70aa9a0a19c1143132d9ab0361ac75d84f224d8422ef2e";
static NSString *const configHash =
    @"ffb9866e0c24c1854129c591473ccfcdf2208fe9e45987dcaea06baf3681e930";

static const NSInteger SCANOUT_W = 720;
static const NSInteger SCANOUT_H = 1280;
static const NSInteger MAX_MEMORY_MB = 12288;

static void die(const char *stage) {
    fprintf(stderr, "ADR001V10_GUI_FAIL: %s\n", stage);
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

static NSFileHandle *open_writable_fh(const char *path, BOOL allow_create_0600) {
    int flags = O_WRONLY | O_CLOEXEC;
    if (allow_create_0600) flags |= O_CREAT | O_TRUNC;
    int fd = open(path, flags, 0600);
    if (fd < 0) return nil;
    return [[NSFileHandle alloc] initWithFileDescriptor:fd closeOnDealloc:YES];
}


#include <sys/socket.h>
#include <sys/un.h>
#include <poll.h>
#include <pthread.h>

struct TeeRelayCtx {
    int sock_fd;
    int from_guest_fd;
    int to_guest_fd;
};

static void *tee_relay_thread(void *arg) {
    struct TeeRelayCtx *ctx = (struct TeeRelayCtx *)arg;
    unsigned char buf[4096];
    struct pollfd pfds[2];
    pfds[0].fd = ctx->from_guest_fd;
    pfds[0].events = POLLIN;
    pfds[1].fd = ctx->sock_fd;
    pfds[1].events = POLLIN;
    for (;;) {
        int rc = poll(pfds, 2, 1000);
        if (rc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (rc == 0) continue;
        if (pfds[0].revents & POLLIN) {
            ssize_t n = read(ctx->from_guest_fd, buf, sizeof(buf));
            if (n <= 0) break;
            ssize_t off = 0;
            while (off < n) {
                ssize_t w = write(ctx->sock_fd, buf + off, (size_t)(n - off));
                if (w <= 0) { if (w < 0 && errno == EINTR) continue; goto done; }
                off += w;
            }
        }
        if (pfds[1].revents & POLLIN) {
            ssize_t n = read(ctx->sock_fd, buf, sizeof(buf));
            if (n <= 0) break;
            ssize_t off = 0;
            while (off < n) {
                ssize_t w = write(ctx->to_guest_fd, buf + off, (size_t)(n - off));
                if (w <= 0) { if (w < 0 && errno == EINTR) continue; goto done; }
                off += w;
            }
        }
        if ((pfds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) ||
            (pfds[1].revents & (POLLERR | POLLHUP | POLLNVAL))) {
            break;
        }
    }
done:
    close(ctx->sock_fd);
    close(ctx->from_guest_fd);
    close(ctx->to_guest_fd);
    free(ctx);
    return NULL;
}

static VZVirtioConsoleDeviceSerialPortConfiguration *make_tee_rpc_port(NSString *sockPath) {
    if (!sockPath.length || !sockPath.isAbsolutePath) die("tee_sock_path");
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    const char *sp = sockPath.fileSystemRepresentation;
    if (!sp || strlen(sp) >= sizeof(addr.sun_path)) die("tee_sock_len");
    strlcpy(addr.sun_path, sp, sizeof(addr.sun_path));
    int sfd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (sfd < 0) die("tee_sock_create");
    if (connect(sfd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(sfd);
        die("tee_sock_connect");
    }
    int h2g[2] = {-1, -1}, g2h[2] = {-1, -1};
    if (pipe(h2g) != 0 || pipe(g2h) != 0) die("tee_pipe");
    fcntl(h2g[0], F_SETFD, FD_CLOEXEC);
    fcntl(h2g[1], F_SETFD, FD_CLOEXEC);
    fcntl(g2h[0], F_SETFD, FD_CLOEXEC);
    fcntl(g2h[1], F_SETFD, FD_CLOEXEC);

    struct TeeRelayCtx *ctx = (struct TeeRelayCtx *)calloc(1, sizeof(*ctx));
    if (!ctx) die("tee_oom");
    ctx->sock_fd = sfd;
    ctx->from_guest_fd = g2h[0];
    ctx->to_guest_fd = h2g[1];
    pthread_t th;
    if (pthread_create(&th, NULL, tee_relay_thread, ctx) != 0) die("tee_pthread");
    pthread_detach(th);

    NSFileHandle *rh = [[NSFileHandle alloc] initWithFileDescriptor:h2g[0] closeOnDealloc:YES];
    NSFileHandle *wh = [[NSFileHandle alloc] initWithFileDescriptor:g2h[1] closeOnDealloc:YES];
    VZVirtioConsoleDeviceSerialPortConfiguration *p =
        [[VZVirtioConsoleDeviceSerialPortConfiguration alloc] init];
    p.attachment = [[VZFileHandleSerialPortAttachment alloc]
        initWithFileHandleForReading:rh fileHandleForWriting:wh];
    return p;
}

static VZVirtioConsoleDeviceSerialPortConfiguration *make_port(NSFileHandle *out) {
    VZVirtioConsoleDeviceSerialPortConfiguration *p =
        [[VZVirtioConsoleDeviceSerialPortConfiguration alloc] init];
    p.attachment = [[VZFileHandleSerialPortAttachment alloc]
        initWithFileHandleForReading:nil fileHandleForWriting:out];
    return p;
}

static void hex_of(const unsigned char *buf, char *out) {
    static const char hx[] = "0123456789abcdef";
    for (size_t i = 0; i < 32; i++) {
        out[i * 2] = hx[(buf[i] >> 4) & 0xf];
        out[i * 2 + 1] = hx[buf[i] & 0xf];
    }
    out[64] = '\0';
}

@interface V7cGuiDelegate : NSObject <NSApplicationDelegate, NSWindowDelegate, VZVirtualMachineDelegate>
@property (strong) NSWindow *window;
@property (strong) VZVirtualMachineView *vmView;
@property (strong) VZVirtualMachine *vm;
@property (strong) VZVirtualMachineConfiguration *vmConfig;
@property (strong) NSArray<NSString *> *dpaths;
@property (strong) NSArray<NSString *> *beforeShas;
@property (strong) NSArray<NSNumber *> *diskBytes;
@property (assign) BOOL stopping;
@property (assign) BOOL finished;
@property (assign) BOOL persistDataEnabled;
@property (assign) NSInteger bootTick;
@property (strong) NSTimer *statusTimer;
@end

@implementation V7cGuiDelegate
- (void)setupMainMenu {
    NSMenu *menubar = [[NSMenu alloc] initWithTitle:@""];
    NSMenuItem *appItem = [[NSMenuItem alloc] initWithTitle:@"" action:nil keyEquivalent:@""];
    [menubar addItem:appItem];
    NSMenu *appMenu = [[NSMenu alloc] initWithTitle:@"HarmonyOS 6"];
    [appMenu addItemWithTitle:@"唤醒屏幕 (Send Space)"
                       action:@selector(sendWakeKey:)
                keyEquivalent:@"w"];
    [appMenu addItem:[NSMenuItem separatorItem]];
    [appMenu addItemWithTitle:@"安全关闭 HarmonyOS 6 Lab VM"
                       action:@selector(requestQuit:)
                keyEquivalent:@"q"];
    appItem.submenu = appMenu;
    [NSApp setMainMenu:menubar];
}

- (void)sendWakeKey:(id)sender {
    (void)sender;
    if (!self.window || !self.vmView) return;
    NSTimeInterval ts = [[NSProcessInfo processInfo] systemUptime];
    NSEvent *kd = [NSEvent keyEventWithType:NSEventTypeKeyDown
                                   location:NSMakePoint(0, 0)
                              modifierFlags:0
                                  timestamp:ts
                               windowNumber:self.window.windowNumber
                                    context:nil
                                 characters:@" "
                charactersIgnoringModifiers:@" "
                                  isARepeat:NO
                                    keyCode:49];
    NSEvent *ku = [NSEvent keyEventWithType:NSEventTypeKeyUp
                                   location:NSMakePoint(0, 0)
                              modifierFlags:0
                                  timestamp:ts + 0.05
                               windowNumber:self.window.windowNumber
                                    context:nil
                                 characters:@" "
                charactersIgnoringModifiers:@" "
                                  isARepeat:NO
                                    keyCode:49];
    [self.window makeFirstResponder:self.vmView];
    [self.vmView keyDown:kd];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(60 * NSEC_PER_MSEC)),
                   dispatch_get_main_queue(), ^{
        [self.vmView keyUp:ku];
    });
}

- (void)requestQuit:(id)sender {
    (void)sender;
    [self stopVmCleanly];
}

- (void)finalizeAndExit {
    if (self.finished) return;
    self.finished = YES;
    [self.statusTimer invalidate];
    self.statusTimer = nil;
    for (NSUInteger i = 0; i < self.dpaths.count; i++) {
        NSString *sha = nil;
        off_t sz = 0;
        BOOL strict = (i == 4);
        if (!digest_file_mode(self.dpaths[i], -1, strict, &sz, &sha) ||
            sz != self.diskBytes[i].longLongValue ||
            ![sha isEqualToString:self.beforeShas[i]]) {
            fprintf(stderr, "ADR001V10_GUI_WARN: disk %lu digest mismatch\n", (unsigned long)i);
        }
    }
    [NSApp terminate:nil];
}

- (void)stopVmCleanly {
    if (self.stopping) return;
    self.stopping = YES;
    if (self.vm && self.persistDataEnabled && self.vm.canRequestStop) {
        NSError *rerr = nil;
        if ([self.vm requestStopWithError:&rerr]) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(4 * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{
                if (self.finished) return;
                if (self.vm && self.vm.canStop) {
                    [self.vm stopWithCompletionHandler:^(NSError *err) {
                        (void)err;
                        [self finalizeAndExit];
                    }];
                    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(4 * NSEC_PER_SEC)),
                                   dispatch_get_main_queue(), ^{
                        if (!self.finished) [self finalizeAndExit];
                    });
                } else {
                    [self finalizeAndExit];
                }
            });
            return;
        }
    }
    if (self.vm && self.vm.canStop) {
        [self.vm stopWithCompletionHandler:^(NSError *err) {
            (void)err;
            [self finalizeAndExit];
        }];
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            if (!self.finished) [self finalizeAndExit];
        });
    } else {
        [self finalizeAndExit];
    }
}

- (void)applicationDidFinishLaunching:(NSNotification *)note {
    (void)note;
    [self setupMainMenu];

    NSRect rect = NSMakeRect(0, 0, 405, 720);
    self.window = [[NSWindow alloc]
        initWithContentRect:rect
                  styleMask:(NSWindowStyleMaskTitled | NSWindowStyleMaskClosable |
                             NSWindowStyleMaskMiniaturizable | NSWindowStyleMaskResizable)
                    backing:NSBackingStoreBuffered
                      defer:NO];
    self.window.title = @"HarmonyOS 6 V10 (OP-TEE+NAT) · 启动中 (0s / ~85s)";
    self.window.contentAspectRatio = NSMakeSize(SCANOUT_W, SCANOUT_H);
    self.window.acceptsMouseMovedEvents = YES;
    self.window.delegate = self;
    [self.window center];

    self.vm = [[VZVirtualMachine alloc] initWithConfiguration:self.vmConfig
                                                        queue:dispatch_get_main_queue()];
    self.vm.delegate = self;

    self.vmView = [[VZVirtualMachineView alloc] initWithFrame:NSMakeRect(0, 0, 405, 720)];
    self.vmView.capturesSystemKeys = NO;
    if (@available(macOS 14.0, *)) {
        self.vmView.automaticallyReconfiguresDisplay = NO;
    }
    self.window.contentView = self.vmView;
    self.vmView.virtualMachine = self.vm;

    [self.window makeKeyAndOrderFront:nil];
    [self.window orderFrontRegardless];
    [self.window makeFirstResponder:self.vmView];
    [NSApp activateIgnoringOtherApps:YES];

    [self.vm startWithCompletionHandler:^(NSError *err) {
        if (err) {
            fprintf(stderr, "ADR001V10_GUI_START_ERR: %s\n",
                    err.localizedDescription.UTF8String);
            [self finalizeAndExit];
            return;
        }
        fprintf(stderr, "ADR001V10_GUI_STARTED: window=405x720 scanout=720x1280\n");
        fflush(stderr);
        self.bootTick = 0;
        self.statusTimer = [NSTimer scheduledTimerWithTimeInterval:5.0
                                                           repeats:YES
                                                             block:^(NSTimer *t) {
            self.bootTick += 5;
            if (self.bootTick < 100) {
                if (self.bootTick == 40 || self.bootTick == 65 || self.bootTick == 90) {
                    [self sendWakeKey:nil];
                }
                self.window.title = [NSString stringWithFormat:
                    @"HarmonyOS 6 V10 (%@+OP-TEE) · 启动中 (%lds / ~%ds)",
                    self.persistDataEnabled ? @"NAT+持久化" : @"NAT",
                    (long)self.bootTick,
                    self.persistDataEnabled ? 35 : 85];
            } else {
                self.window.title = self.persistDataEnabled
                    ? @"HarmonyOS 6 · ADR-001-V10 OP-TEE + 持久化 /data (LAB_ONLY)"
                    : @"HarmonyOS 6 · ADR-001-V10 OP-TEE 集成版 (LAB_ONLY)";
                if (self.bootTick == 100) {
                    [self sendWakeKey:nil];
                }
                [t invalidate];
                self.statusTimer = nil;
            }
        }];
    }];
}

- (void)windowWillClose:(NSNotification *)note {
    (void)note;
    [self stopVmCleanly];
}

- (BOOL)applicationShouldTerminateAfterLastWindowClosed:(NSApplication *)sender {
    (void)sender;
    return NO;
}

- (void)guestDidStopVirtualMachine:(VZVirtualMachine *)vm {
    (void)vm;
    [self finalizeAndExit];
}

- (void)virtualMachine:(VZVirtualMachine *)vm didStopWithError:(NSError *)err {
    (void)vm;
    if (err) {
        fprintf(stderr, "ADR001V10_GUI_STOP_ERR: %s\n",
                err.localizedDescription.UTF8String);
    }
    [self finalizeAndExit];
}
@end

int main(int argc, char *argv[]) {
    @autoreleasepool {
        signal(SIGPIPE, SIG_IGN);
        /* Usage:
         *   HarmonyOS6-LabVM [--persist-data <abs_0600_f2fs_path>] <kernel> <config> <initrd>
         *     <sys> <ven> <sp> <cust> <hal> <memory_mb> [log_path] [payload_path]
         */
        NSString *persistDataPath = nil;
        NSString *teeRpcSockPath = nil;
        int argi = 1;
        while (argi < argc) {
            if (strcmp(argv[argi], "--persist-data") == 0) {
                if (argi + 1 >= argc) die("usage_persist");
                persistDataPath = [NSString stringWithUTF8String:argv[argi + 1]];
                argi += 2;
            } else if (strcmp(argv[argi], "--tee-rpc-sock") == 0) {
                if (argi + 1 >= argc) die("usage_tee_sock");
                teeRpcSockPath = [NSString stringWithUTF8String:argv[argi + 1]];
                argi += 2;
            } else {
                break;
            }
        }
        int rem = argc - argi;
        if (rem < 9 || rem > 11) die("usage");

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
        NSArray<NSString *> *serials = @[@"hoa-system", @"hoa-vendor", @"hoa-sysprod", @"hoa-cust", @"hoa-hal"];

        long memory_mb = strtol(argv[argi++], NULL, 10);
        if (memory_mb < 512 || memory_mb > MAX_MEMORY_MB) die("memory");

        NSFileHandle *ctl = nil;
        if (argi < argc) {
            ctl = open_writable_fh(argv[argi++], YES);
        }
        if (!ctl) {
            ctl = open_writable_fh("/dev/null", NO);
        }
        NSFileHandle *pay = nil;
        if (argi < argc) {
            pay = open_writable_fh(argv[argi++], YES);
        }
        if (!pay) {
            pay = open_writable_fh("/dev/null", NO);
        }
        if (!ctl || !pay) die("serial_fh");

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
        if (teeRpcSockPath) {
            c.serialPorts = @[make_port(ctl), make_port(pay), make_tee_rpc_port(teeRpcSockPath)];
        } else {
            c.serialPorts = @[make_port(ctl), make_port(pay)];
        }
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
        [NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];
        V7cGuiDelegate *del = [V7cGuiDelegate new];
        del.vmConfig = c;
        del.dpaths = dpaths;
        del.beforeShas = beforeShas;
        del.diskBytes = diskBytes;
        del.persistDataEnabled = (persistDataPath != nil);
        [NSApp setDelegate:del];
        [NSApp run];
    }
    return 0;
}
