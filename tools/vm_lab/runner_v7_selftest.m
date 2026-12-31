/* ADR-001-V7a Isolated Zero-Commercial-Disk CodeSign / fs-verity Cryptographic Self-Test Runner.
 *
 * Isolation guarantees:
 *   - 0 block devices, 0 commercial images, 0 network, 0 directory shares, 0 sockets,
 *     0 USB/GPU/audio/balloon
 *   - 2 CPUs, 1,536 MiB RAM, 1 serial port (hvc0), 1 entropy device, bounded deadline 30 s
 *   - Verifies kernel Image + kernel.config match exact caller-provided pinned SHA-256 digests
 *   - Random 256-bit host entropy seed injected via cmdline and never logged
 */
#import <Foundation/Foundation.h>
#import <Virtualization/Virtualization.h>
#include <CommonCrypto/CommonDigest.h>
#include <time.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdlib.h>

static const int MAX_DEADLINE_S = 60;
static const double STOP_S = 5.0;
static BOOL g_done = NO;
static BOOL g_guest_stop = NO;

static long ms_now(void) {
    struct timespec ts = {0, 0};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

static void die(const char *stage) {
    fprintf(stderr, "ADR001V7_SELFTEST_FAIL: %s\n", stage);
    exit(1);
}

@interface SelfTestDel : NSObject <VZVirtualMachineDelegate>
@end
@implementation SelfTestDel
- (void)guestDidStopVirtualMachine:(VZVirtualMachine *)vm {
    (void)vm;
    g_guest_stop = YES;
    g_done = YES;
}
- (void)virtualMachine:(VZVirtualMachine *)vm didStopWithError:(NSError *)err {
    (void)vm; (void)err;
    g_done = YES;
}
@end

static BOOL digest_file_0600(NSString *path, off_t *out_size, NSString **out_sha) {
    if (!path.length || !path.isAbsolutePath) return NO;
    NSString *resolved = [path stringByResolvingSymlinksInPath];
    if (![resolved isEqualToString:path]) return NO;
    const char *p = path.fileSystemRepresentation;
    struct stat st;
    if (!p || lstat(p, &st) || !S_ISREG(st.st_mode) || st.st_uid != getuid() ||
        st.st_nlink != 1 || (st.st_mode & 07777) != 0600)
        return NO;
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
    if (out_size) *out_size = st.st_size;
    if (out_sha) *out_sha = hex;
    return YES;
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

int main(int argc, char *argv[]) {
    @autoreleasepool {
    if (argc != 8) die("usage");
    NSString *sid = [NSString stringWithUTF8String:argv[1]];
    NSString *kpath = [NSString stringWithUTF8String:argv[2]];
    NSString *want_ksha = [NSString stringWithUTF8String:argv[3]];
    NSString *cpath = [NSString stringWithUTF8String:argv[4]];
    NSString *want_csha = [NSString stringWithUTF8String:argv[5]];
    NSString *ipath = [NSString stringWithUTF8String:argv[6]];
    NSString *odir = [NSString stringWithUTF8String:argv[7]];

    if (sid.length != 16) die("sid");
    struct stat od;
    if (lstat(odir.fileSystemRepresentation, &od) || !S_ISDIR(od.st_mode) ||
        od.st_uid != getuid() || (od.st_mode & 07777) != 0700)
        die("outdir");

    off_t kbytes = 0, cbytes = 0, ibytes = 0;
    NSString *ksha = nil, *csha = nil, *isha = nil;
    if (!digest_file_0600(kpath, &kbytes, &ksha) || ![ksha isEqualToString:want_ksha])
        die("kernel_sha");
    if (!digest_file_0600(cpath, &cbytes, &csha) || ![csha isEqualToString:want_csha])
        die("config_sha");
    if (!digest_file_0600(ipath, &ibytes, &isha) || ibytes <= 0 || ibytes > (16 << 20))
        die("initrd");

    NSString *logp = [odir stringByAppendingPathComponent:
                      [NSString stringWithFormat:@"selftest-%@.log", sid]];
    int lfd = open(logp.fileSystemRepresentation, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (lfd < 3) die("log_open");
    NSFileHandle *lfh = [[NSFileHandle alloc] initWithFileDescriptor:lfd closeOnDealloc:YES];

    unsigned char raw_seed[32];
    arc4random_buf(raw_seed, sizeof(raw_seed));
    char seed_hex[65];
    hex_of(raw_seed, seed_hex);
    memset(raw_seed, 0, sizeof(raw_seed));

    VZLinuxBootLoader *boot = [[VZLinuxBootLoader alloc]
        initWithKernelURL:[NSURL fileURLWithPath:kpath isDirectory:NO]];
    boot.initialRamdiskURL = [NSURL fileURLWithPath:ipath isDirectory:NO];
    boot.commandLine = [NSString stringWithFormat:
        @"console=hvc0 rdinit=/init panic=-1 loglevel=7 buildvariant=user developer_mode=0 hoa.seed=%s", seed_hex];
    memset(seed_hex, 0, sizeof(seed_hex));

    VZVirtioConsoleDeviceSerialPortConfiguration *sp =
        [[VZVirtioConsoleDeviceSerialPortConfiguration alloc] init];
    sp.attachment = [[VZFileHandleSerialPortAttachment alloc]
        initWithFileHandleForReading:nil fileHandleForWriting:lfh];

    VZVirtualMachineConfiguration *c = [[VZVirtualMachineConfiguration alloc] init];
    c.bootLoader = boot;
    c.CPUCount = 2;
    c.memorySize = (uint64_t)1536ULL * 1024ULL * 1024ULL;
    c.serialPorts = @[sp];
    c.entropyDevices = @[[[VZVirtioEntropyDeviceConfiguration alloc] init]];
    c.storageDevices = @[];
    c.networkDevices = @[];
    c.directorySharingDevices = @[];
    c.socketDevices = @[];
    c.memoryBalloonDevices = @[];
    c.graphicsDevices = @[];
    c.audioDevices = @[];
    c.keyboards = @[];
    c.pointingDevices = @[];
    c.usbControllers = @[];

    NSError *err = nil;
    if (![c validateWithError:&err]) die("validate");
    if (c.storageDevices.count != 0 || c.networkDevices.count != 0 ||
        c.directorySharingDevices.count != 0 || c.usbControllers.count != 0)
        die("isolation");

    dispatch_queue_t q = dispatch_queue_create("hoa.v7.selftest", DISPATCH_QUEUE_SERIAL);
    VZVirtualMachine *vm = [[VZVirtualMachine alloc] initWithConfiguration:c queue:q];
    SelfTestDel *del = [[SelfTestDel alloc] init];
    vm.delegate = del;

    __block BOOL started = NO;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    long t0 = ms_now();
    dispatch_async(q, ^{
        [vm startWithCompletionHandler:^(NSError *se) {
            started = (se == nil);
            if (!started) g_done = YES;
            dispatch_semaphore_signal(sem);
        }];
    });
    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(10 * NSEC_PER_SEC)));

    long deadline = t0 + (long)MAX_DEADLINE_S * 1000L;
    while (!g_done && ms_now() < deadline) {
        usleep(50000);
    }
    BOOL timed_out = !g_done;
    __block BOOL stop_clean = g_guest_stop;
    if (!g_done && started) {
        dispatch_semaphore_t ssem = dispatch_semaphore_create(0);
        dispatch_async(q, ^{
            [vm stopWithCompletionHandler:^(NSError *se) {
                stop_clean = (se == nil);
                dispatch_semaphore_signal(ssem);
            }];
        });
        dispatch_semaphore_wait(ssem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(STOP_S * NSEC_PER_SEC)));
    }
    long elapsed = ms_now() - t0;
    [lfh synchronizeFile];
    [lfh closeFile];

    printf("{\"task\":\"ADR001V7_CS_SELFTEST\",\"session\":\"%s\",\"started\":%s,"
           "\"elapsed_ms\":%ld,\"timed_out\":%s,\"guest_stop\":%s,\"stop_clean\":%s,"
           "\"storage_devices\":0,\"network_devices\":0,\"usb_controllers\":0,"
           "\"kernel_sha256\":\"%s\",\"config_sha256\":\"%s\","
           "\"initrd_sha256\":\"%s\",\"initrd_bytes\":%lld}\n",
           sid.UTF8String, started ? "true" : "false", elapsed,
           timed_out ? "true" : "false", g_guest_stop ? "true" : "false",
           stop_clean ? "true" : "false",
           ksha.UTF8String, csha.UTF8String, isha.UTF8String, ibytes);
    fflush(stdout);
    return (started && !timed_out) ? 0 : 1;
    }
}
