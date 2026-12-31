/* ADR-001-V3 isolated ARM64 VZ runner with bounded configurable deadline (10..120 s).
 * Identical isolation guarantees to frozen tools/vm_lab/runner.m:
 *  - One read-only virtio-blk disk (VZDiskImageStorageDeviceAttachment readOnly:YES)
 *  - 2 serial ports, 1 entropy device, 2 CPUs, bounded memory 512..2048 MiB
 *  - 0 network, 0 directory shares, 0 sockets, 0 USB/GPU/audio/balloon
 *  - R70 kernel/config SHA-256 pinned; enforcing=1 hardcoded; random seed never logged
 *  - Pre- and post-run disk SHA-256 verified unchanged; O_EXCL 0600 logs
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

static const off_t KERNEL_BYTES = 46330368;
static const off_t CONFIG_BYTES = 272268;
static NSString *const kernelHash =
    @"bfc2a12fa16d4e1e326707d7ddf6aa348fc72f685a350f91527642e8d1780925";
static NSString *const configHash =
    @"f2ba197c109104b526c1debb3a137c9d9301779204a4b9a7bf1ee15b1f01dc11";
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
    fprintf(stderr, "ADR001V3_FAIL: %s\n", stage);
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

static BOOL digest_file(NSString *path, off_t expect_size, off_t *out_size,
                        NSString **out_sha) {
    if (!path.length || [path hasPrefix:@"http"]) return NO;
    const char *p = path.fileSystemRepresentation;
    struct stat st, after;
    if (!p || lstat(p, &st) || !S_ISREG(st.st_mode) || st.st_uid != getuid() ||
        st.st_nlink != 1 || (st.st_mode & 07777) != 0600) return NO;
    if (expect_size >= 0 && st.st_size != expect_size) return NO;
    int fd = open(p, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return NO;
    BOOL ok = !fstat(fd, &after) && st.st_dev == after.st_dev &&
              st.st_ino == after.st_ino && after.st_size == st.st_size;
    CC_SHA256_CTX ctx;
    CC_SHA256_Init(&ctx);
    unsigned char buf[16384], bytes[CC_SHA256_DIGEST_LENGTH];
    off_t left = st.st_size;
    while (ok && left > 0) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n <= 0 || n > left) { ok = NO; break; }
        CC_SHA256_Update(&ctx, buf, (CC_LONG)n);
        left -= n;
    }
    CC_SHA256_Final(bytes, &ctx);
    if (ok && read(fd, buf, 1) != 0) ok = NO;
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
    if (!path.isAbsolutePath) return NO;
    NSString *resolved = [path stringByResolvingSymlinksInPath];
    if (![resolved isEqualToString:path]) return NO;
    NSString *sha = nil;
    off_t sz = 0;
    if (!digest_file(path, size, &sz, &sha) || sz != size) return NO;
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
                        NSString *disk_before, NSString *disk_after,
                        off_t disk_bytes) {
    BOOL unchanged = [disk_before isEqualToString:disk_after];
    printf("{\"task\":\"ADR001V3\",\"session\":\"%s\",\"started\":%s,"
           "\"elapsed_ms\":%ld,\"deadline_ms\":%d,\"timed_out\":%s,"
           "\"stop_clean\":%s,\"guest_stop\":%s,\"cpu\":2,\"memory_mb\":%ld,"
           "\"storage_devices\":1,\"disk_readonly\":true,"
           "\"kernel_sha256\":\"%s\",\"config_sha256\":\"%s\","
           "\"initrd_sha256\":\"%s\",\"initrd_bytes\":%lld,"
           "\"disk_sha256_before\":\"%s\",\"disk_sha256_after\":\"%s\","
           "\"disk_bytes\":%lld,\"disk_unchanged\":%s}\n",
           sid.UTF8String, started ? "true" : "false", elapsed,
           deadline_s * 1000, tout ? "true" : "false",
           sclean ? "true" : "false", g_guest_stop ? "true" : "false",
           memory_mb, kernelHash.UTF8String, configHash.UTF8String,
           initrd_sha.UTF8String, initrd_bytes, disk_before.UTF8String,
           disk_after.UTF8String, disk_bytes, unchanged ? "true" : "false");
    fflush(stdout);
}

int main(int argc, char *argv[]) {
    @autoreleasepool {
    if (argc != 8 && argc != 9) die("usage");
    NSString *sid = [NSString stringWithUTF8String:argv[1]];
    if (sid.length != 16 || [sid isEqualToString:@"0000000000000000"] ||
        [sid rangeOfCharacterFromSet:
             [NSCharacterSet characterSetWithCharactersInString:
                 @"0123456789abcdef"].invertedSet].location != NSNotFound)
        die("session");
    NSString *kpath = [NSString stringWithUTF8String:argv[2]];
    NSString *cpath = [NSString stringWithUTF8String:argv[3]];
    NSString *ipath = [NSString stringWithUTF8String:argv[4]];
    NSString *dpath = [NSString stringWithUTF8String:argv[5]];
    NSString *odir = [NSString stringWithUTF8String:argv[6]];
    NSString *mstr = [NSString stringWithUTF8String:argv[7]];
    NSInteger memory_mb = mstr.integerValue;
    if (memory_mb < 512 || memory_mb > 2048 ||
        ![mstr isEqualToString:[NSString stringWithFormat:@"%ld", (long)memory_mb]])
        die("memory");
    int deadline_s = DEFAULT_DEADLINE_S;
    if (argc == 9) {
        NSString *dstr = [NSString stringWithUTF8String:argv[8]];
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
    NSString *initrd_sha = nil, *disk_before = nil, *disk_after = nil;
    off_t initrd_bytes = 0, disk_bytes = 0;
    if (!digest_file(ipath, -1, &initrd_bytes, &initrd_sha) ||
        initrd_bytes <= 0 || initrd_bytes > (2 << 20)) die("initrd");
    if (!digest_file(dpath, -1, &disk_bytes, &disk_before) || disk_bytes <= 0)
        die("disk");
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
    NSURL *durl = [NSURL fileURLWithPath:dpath];
    VZLinuxBootLoader *boot = [[VZLinuxBootLoader alloc] initWithKernelURL:kurl];
    boot.initialRamdiskURL = iurl;
    boot.commandLine = cmd;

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

    VZVirtualMachineConfiguration *c = [VZVirtualMachineConfiguration new];
    c.bootLoader = boot;
    c.CPUCount = 2;
    c.memorySize = (unsigned long long)memory_mb * 1024ULL * 1024ULL;
    c.serialPorts = @[port(ch), port(ph)];
    c.entropyDevices = @[[[VZVirtioEntropyDeviceConfiguration alloc] init]];
    c.storageDevices = @[blk];
    if (c.storageDevices.count != 1 || c.serialPorts.count != 2 ||
        c.entropyDevices.count != 1 || c.networkDevices.count != 0 ||
        c.directorySharingDevices.count != 0 || c.socketDevices.count != 0 ||
        c.memoryBalloonDevices.count != 0 || c.graphicsDevices.count != 0 ||
        c.keyboards.count != 0 || c.pointingDevices.count != 0 ||
        c.audioDevices.count != 0 || c.consoleDevices.count != 0 ||
        c.usbControllers.count != 0 || !att.isReadOnly) die("device_list");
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
                    initrd_sha, initrd_bytes, disk_before, disk_before, disk_bytes);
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
    off_t after_bytes = 0;
    if (!digest_file(dpath, disk_bytes, &after_bytes, &disk_after))
        die("disk_after");
    emit_result(sid, YES, elapsed, deadline_s, timed_out, stop_clean, memory_mb,
                initrd_sha, initrd_bytes, disk_before, disk_after, disk_bytes);
    return (stop_clean && [disk_before isEqualToString:disk_after]) ? 0 : 2;
    }
}
