/* ADR-001-V5 isolated ARM64 VZ runner: native multi-disk read-only EROFS + VirtIO-GPU (Route G).
 * Isolation guarantees:
 *  - Four read-only virtio-blk disks (system, vendor, sys_prod, cust) via
 *    VZDiskImageStorageDeviceAttachment readOnly:YES with deterministic
 *    blockDeviceIdentifier (hoa-system, hoa-vendor, hoa-sysprod, hoa-cust)
 *  - One VirtIO-GPU graphics device (VZVirtioGraphicsDeviceConfiguration,
 *    720x1280 portrait scanout) authorized for Route G display bring-up
 *  - 2 serial ports (hvc0 control + hvc1 payload), 1 entropy device, 4 CPUs,
 *    bounded memory 512..2048 MiB, bounded deadline 10..120 s
 *  - 0 network, 0 directory shares, 0 sockets, 0 USB/audio/balloon
 *  - V4 native-EROFS kernel/config SHA-256 pinned; enforcing=1 hardcoded;
 *    random host seed never logged; O_EXCL 0600 logs
 *  - Pre- and post-run SHA-256 verified unchanged on ALL 4 read-only disks
 */
#import <Foundation/Foundation.h>
#import <Virtualization/Virtualization.h>
#include <CommonCrypto/CommonDigest.h>
#include <time.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <limits.h>
#include <stdlib.h>

static const off_t KERNEL_BYTES = 45947392;
static const off_t CONFIG_BYTES = 273076;
static NSString *const kernelHash =
    @"516c78579c00ef89374c8bbee4ea9019e8479c799ef29ed60efa55a87cc911ea";
static NSString *const configHash =
    @"73b4f00b24f58c11e936885cf47120b04f6511aa1de6d73d1d4934e19dd2c1ff";

static const NSInteger SCANOUT_W = 720;
static const NSInteger SCANOUT_H = 1280;
static const int DEFAULT_DEADLINE_S = 85;
static const int MIN_DEADLINE_S = 10;
static const int MAX_DEADLINE_S = 120;
static const double STOP_S = 5.0;
static BOOL g_done = NO;
static BOOL g_guest_stop = NO;

static long ms_now(void) {
    struct timespec ts = {0, 0};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}
static void die(const char *stage) {
    fprintf(stderr, "ADR001V5_FAIL: %s\n", stage);
    exit(1);
}

@interface Del : NSObject <VZVirtualMachineDelegate>
@end
@implementation Del
- (void)guestDidStopVirtualMachine:(VZVirtualMachine *)vm {
    g_guest_stop = YES;
    g_done = YES;
}
- (void)virtualMachine:(VZVirtualMachine *)vm didStopWithError:(NSError *)err {
    g_done = YES;
}
@end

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

static BOOL open_log(NSString *dir, NSString *name, NSFileHandle **out,
                     struct stat *st) {
    NSString *p = [dir stringByAppendingPathComponent:name];
    int fd = open(p.fileSystemRepresentation, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 3) return NO;
    if (fstat(fd, st) || !S_ISREG(st->st_mode) || st->st_uid != getuid() ||
        st->st_nlink != 1 || (st->st_mode & 07777) != 0600 || st->st_size != 0)
        return NO;
    *out = [[NSFileHandle alloc] initWithFileDescriptor:fd closeOnDealloc:YES];
    return *out != nil;
}

static VZVirtioConsoleDeviceSerialPortConfiguration *port(NSFileHandle *out) {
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

static void emit_result(NSString *sid, BOOL started, long elapsed, int deadline_s,
                        BOOL tout, BOOL sclean, long memory_mb,
                        NSString *initrd_sha, off_t initrd_bytes,
                        NSArray<NSString *> *slots,
                        NSArray<NSString *> *before_shas,
                        NSArray<NSString *> *after_shas,
                        const off_t disk_bytes[4]) {
    BOOL all_unchanged = YES;
    NSMutableString *djson = [NSMutableString stringWithString:@"{"];
    for (int i = 0; i < 4; i++) {
        BOOL unch = [before_shas[i] isEqualToString:after_shas[i]];
        if (!unch) all_unchanged = NO;
        [djson appendFormat:@"%s\"%s\":{\"bytes\":%lld,\"before_sha256\":\"%s\","
                            "\"after_sha256\":\"%s\",\"unchanged\":%s}",
                            (i ? "," : ""), slots[i].UTF8String, disk_bytes[i],
                            before_shas[i].UTF8String, after_shas[i].UTF8String,
                            unch ? "true" : "false"];
    }
    [djson appendString:@"}"];
    printf("{\"task\":\"ADR001V5\",\"session\":\"%s\",\"started\":%s,"
           "\"elapsed_ms\":%ld,\"deadline_ms\":%d,\"timed_out\":%s,"
           "\"stop_clean\":%s,\"guest_stop\":%s,\"cpu\":4,\"memory_mb\":%ld,"
           "\"storage_devices\":4,\"graphics_devices\":1,"
           "\"scanout_width\":%ld,\"scanout_height\":%ld,"
           "\"all_disks_readonly\":true,\"all_disks_unchanged\":%s,"
           "\"kernel_sha256\":\"%s\",\"config_sha256\":\"%s\","
           "\"initrd_sha256\":\"%s\",\"initrd_bytes\":%lld,"
           "\"disks\":%s}\n",
           sid.UTF8String, started ? "true" : "false", elapsed,
           deadline_s * 1000, tout ? "true" : "false",
           sclean ? "true" : "false", g_guest_stop ? "true" : "false",
           memory_mb, (long)SCANOUT_W, (long)SCANOUT_H,
           all_unchanged ? "true" : "false",
           kernelHash.UTF8String, configHash.UTF8String,
           initrd_sha.UTF8String, initrd_bytes, djson.UTF8String);
    fflush(stdout);
}

int main(int argc, char *argv[]) {
    @autoreleasepool {
    if (argc != 11 && argc != 12) die("usage");
    NSString *sid = [NSString stringWithUTF8String:argv[1]];
    if (sid.length != 16 || [sid isEqualToString:@"0000000000000000"] ||
        [sid rangeOfCharacterFromSet:
             [NSCharacterSet characterSetWithCharactersInString:
                 @"0123456789abcdef"].invertedSet].location != NSNotFound)
        die("session");
    NSString *kpath = [NSString stringWithUTF8String:argv[2]];
    NSString *cpath = [NSString stringWithUTF8String:argv[3]];
    NSString *ipath = [NSString stringWithUTF8String:argv[4]];
    NSArray<NSString *> *dpaths = @[
        [NSString stringWithUTF8String:argv[5]],
        [NSString stringWithUTF8String:argv[6]],
        [NSString stringWithUTF8String:argv[7]],
        [NSString stringWithUTF8String:argv[8]],
    ];
    NSArray<NSString *> *slots = @[@"system", @"vendor", @"sys_prod", @"cust"];
    NSArray<NSString *> *serials = @[@"hoa-system", @"hoa-vendor", @"hoa-sysprod", @"hoa-cust"];
    NSString *odir = [NSString stringWithUTF8String:argv[9]];
    NSString *mstr = [NSString stringWithUTF8String:argv[10]];
    NSInteger memory_mb = mstr.integerValue;
    if (memory_mb < 512 || memory_mb > 2048 ||
        ![mstr isEqualToString:[NSString stringWithFormat:@"%ld", (long)memory_mb]])
        die("memory");
    int deadline_s = DEFAULT_DEADLINE_S;
    if (argc == 12) {
        NSString *dstr = [NSString stringWithUTF8String:argv[11]];
        NSInteger ds = dstr.integerValue;
        if (ds < MIN_DEADLINE_S || ds > MAX_DEADLINE_S ||
            ![dstr isEqualToString:[NSString stringWithFormat:@"%ld", (long)ds]])
            die("deadline");
        deadline_s = (int)ds;
    }

    struct stat od;
    if (lstat(odir.fileSystemRepresentation, &od) || !S_ISDIR(od.st_mode) ||
        od.st_uid != getuid() || (od.st_mode & 07777) != 0700)
        die("outdir");
    if (!check_inout(kpath, KERNEL_BYTES, kernelHash)) die("kernel");
    if (!check_inout(cpath, CONFIG_BYTES, configHash)) die("config");

    NSString *initrd_sha = nil;
    off_t initrd_bytes = 0;
    if (!digest_file_mode(ipath, -1, YES, &initrd_bytes, &initrd_sha) ||
        initrd_bytes <= 0 || initrd_bytes > (2 << 20)) die("initrd");

    NSMutableArray<NSString *> *before_shas = [NSMutableArray arrayWithCapacity:4];
    off_t disk_bytes[4] = {0, 0, 0, 0};
    for (int i = 0; i < 4; i++) {
        NSString *sha = nil;
        if (!digest_file_mode(dpaths[i], -1, NO, &disk_bytes[i], &sha) ||
            disk_bytes[i] <= 0)
            die("disk_before");
        [before_shas addObject:sha];
    }

    NSString *cn = [NSString stringWithFormat:@"control-%@.log", sid];
    NSString *pn = [NSString stringWithFormat:@"payload-%@.log", sid];
    NSFileHandle *ch = nil, *ph = nil;
    struct stat cs, ps;
    if (!open_log(odir, cn, &ch, &cs) || !open_log(odir, pn, &ph, &ps))
        die("openlog");
    if (cs.st_dev == ps.st_dev && cs.st_ino == ps.st_ino) die("sinkalias");

    unsigned char raw[32];
    char seedhex[65];
    arc4random_buf(raw, sizeof(raw));
    hex_of(raw, seedhex);
    NSString *cmd = [@"console=hvc0 rdinit=/init panic=0 loglevel=7 enforcing=1 hoa.seed="
                     stringByAppendingString:[NSString stringWithUTF8String:seedhex]];

    NSURL *kurl = [NSURL fileURLWithPath:kpath];
    NSURL *iurl = [NSURL fileURLWithPath:ipath];
    VZLinuxBootLoader *boot = [[VZLinuxBootLoader alloc] initWithKernelURL:kurl];
    boot.initialRamdiskURL = iurl;
    boot.commandLine = cmd;

    NSMutableArray<VZStorageDeviceConfiguration *> *sdevs = [NSMutableArray arrayWithCapacity:4];
    NSMutableArray<VZDiskImageStorageDeviceAttachment *> *atts = [NSMutableArray arrayWithCapacity:4];
    for (int i = 0; i < 4; i++) {
        NSURL *durl = [NSURL fileURLWithPath:dpaths[i]];
        NSError *att_err = nil;
        VZDiskImageStorageDeviceAttachment *att =
            [[VZDiskImageStorageDeviceAttachment alloc]
                initWithURL:durl readOnly:YES
                cachingMode:VZDiskImageCachingModeAutomatic
                synchronizationMode:VZDiskImageSynchronizationModeNone
                error:&att_err];
        if (!att || !att.isReadOnly) die("attach_readonly");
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

    VZVirtualMachineConfiguration *c = [VZVirtualMachineConfiguration new];
    c.bootLoader = boot;
    c.CPUCount = 4;
    c.memorySize = (unsigned long long)memory_mb * 1024ULL * 1024ULL;
    c.serialPorts = @[port(ch), port(ph)];
    c.entropyDevices = @[[[VZVirtioEntropyDeviceConfiguration alloc] init]];
    c.storageDevices = sdevs;
    c.graphicsDevices = @[gfx];
    BOOL all_ro = (atts.count == 4);
    for (VZDiskImageStorageDeviceAttachment *a in atts) {
        if (!a.isReadOnly) all_ro = NO;
    }
    if (c.storageDevices.count != 4 || !all_ro || c.graphicsDevices.count != 1 ||
        c.serialPorts.count != 2 || c.entropyDevices.count != 1 ||
        c.networkDevices.count != 0 || c.directorySharingDevices.count != 0 ||
        c.socketDevices.count != 0 || c.memoryBalloonDevices.count != 0 ||
        c.keyboards.count != 0 || c.pointingDevices.count != 0 ||
        c.audioDevices.count != 0 || c.consoleDevices.count != 0 ||
        c.usbControllers.count != 0) die("device_list");
    NSError *verr = nil;
    if (![c validateWithError:&verr]) die("validate");

    VZVirtualMachine *vm = [[VZVirtualMachine alloc] initWithConfiguration:c
                               queue:dispatch_get_main_queue()];
    Del *del = [[Del alloc] init];
    vm.delegate = del;
    long t0 = ms_now();
    __block BOOL start_ok = NO;
    __block BOOL start_done = NO;
    [vm startWithCompletionHandler:^(NSError *e) {
        start_ok = (e == nil);
        start_done = YES;
        if (!start_ok) g_done = YES;
    }];
    NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:deadline_s];
    while (!g_done && [[NSDate date] compare:deadline] == NSOrderedAscending)
        [[NSRunLoop currentRunLoop] runUntilDate:
            [NSDate dateWithTimeIntervalSinceNow:0.05]];
    if (!start_done || !start_ok) {
        [ch closeFile]; [ph closeFile];
        emit_result(sid, NO, ms_now() - t0, deadline_s, NO, NO, memory_mb,
                    initrd_sha, initrd_bytes, slots, before_shas, before_shas, disk_bytes);
        return 1;
    }
    BOOL timed_out = !g_done;
    __block BOOL stop_clean = g_guest_stop;
    if (!stop_clean) {
        __block BOOL stop_done = NO;
        [vm stopWithCompletionHandler:^(NSError *e) {
            if (e == nil) stop_clean = YES;
            stop_done = YES;
        }];
        NSDate *sd = [NSDate dateWithTimeIntervalSinceNow:STOP_S];
        while (!stop_done && [[NSDate date] compare:sd] == NSOrderedAscending)
            [[NSRunLoop currentRunLoop] runUntilDate:
                [NSDate dateWithTimeIntervalSinceNow:0.05]];
    }
    long elapsed = ms_now() - t0;
    [ch synchronizeFile]; [ph synchronizeFile];
    [ch closeFile]; [ph closeFile];

    NSMutableArray<NSString *> *after_shas = [NSMutableArray arrayWithCapacity:4];
    BOOL all_match = YES;
    for (int i = 0; i < 4; i++) {
        NSString *sha = nil;
        off_t after_bytes = 0;
        if (!digest_file_mode(dpaths[i], disk_bytes[i], NO, &after_bytes, &sha))
            die("disk_after");
        if (![sha isEqualToString:before_shas[i]]) all_match = NO;
        [after_shas addObject:sha];
    }
    emit_result(sid, YES, elapsed, deadline_s, timed_out, stop_clean, memory_mb,
                initrd_sha, initrd_bytes, slots, before_shas, after_shas, disk_bytes);
    return (stop_clean && all_match) ? 0 : 2;
    }
}
