// SPDX-License-Identifier: Apache-2.0
// No user-supplied paths. Expand a *blank* sparse F2FS seed into an anonymous
// memfd. A successful mount holds the loop, which detaches on last close.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/loop.h>
#include <linux/magic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/sysmacros.h>
#include <unistd.h>
#include "ram_metadata.h"
#define BLOCK 4096U
#define SIZE (3ULL*1024*1024*1024)
#define CHECK(x) do { if (!(x)) { dprintf(2,"hoa_ram_data line=%d errno=%d\n",__LINE__,errno); return 1; } } while (0)

static int verified_node(const char *path, mode_t type, unsigned ma, unsigned mi)
{
    if (mknod(path, type | 0600, makedev(ma, mi)) != 0) return -1;
    int fd = open(path,O_RDWR|O_CLOEXEC|O_NOFOLLOW);
    struct stat st;
    if (fd < 0 || fstat(fd,&st) || (st.st_mode & S_IFMT)!=type || st.st_rdev!=makedev(ma,mi)) {
        if (fd>=0) close(fd);
        return -1;
    }
    return fd;
}

int main(void)
{
    CHECK(getppid()==1 && getuid()==0 && getenv("HOA_V40") && !strcmp(getenv("HOA_V40"),"ram-only"));
    int seed = open("/hoa_blank.pages",O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    CHECK(seed>=0);
    uint32_t head[3];
    struct stat st;
    CHECK(fstat(seed,&st)==0 && S_ISREG(st.st_mode));
    CHECK(read(seed,head,sizeof(head))==sizeof(head));
    CHECK(head[0]==0x34304f48 && head[1]==SIZE/BLOCK && head[2]>=2 && head[2]<=128);
    CHECK((uint64_t)st.st_size==sizeof(head)+(uint64_t)head[2]*(BLOCK+4));
    int mem=memfd_create("hoa-v40-disposable",MFD_CLOEXEC);
    struct statfs fs;
    CHECK(mem>=0 && fstatfs(mem,&fs)==0 && fs.f_type==TMPFS_MAGIC);
    CHECK(ftruncate(mem,SIZE)==0);
    uint32_t prev=0;
    for (uint32_t i=0;i<head[2];i++) {
        uint32_t index, block[BLOCK/4];
        CHECK(read(seed,&index,sizeof(index))==sizeof(index));
        CHECK(index<SIZE/BLOCK && (i==0 ? index==0 : index>prev));
        CHECK(read(seed,block,sizeof(block))==sizeof(block));
        if (i<2) CHECK(index==i && block[256]==0xf2f52010);
        CHECK(pwrite(mem,block,sizeof(block),(off_t)index*BLOCK)==sizeof(block));
        prev=index;
    }
    close(seed);
    int ctl=verified_node("/dev/.hoa40-ctl",S_IFCHR,10,237);
    CHECK(ctl>=0);
    int idx=ioctl(ctl,LOOP_CTL_GET_FREE);
    CHECK(idx>=0 && idx<4096);
    close(ctl);
    unlink("/dev/.hoa40-ctl");
    char path[64];
    snprintf(path,sizeof(path),"/dev/hoa40-loop%d",idx);
    int loop=verified_node(path,S_IFBLK,7,(unsigned)idx);
    CHECK(loop>=0);
    struct loop_config config={0};
    config.fd=mem;
    config.block_size=512;
    config.info.lo_flags=LO_FLAGS_AUTOCLEAR;
    CHECK(ioctl(loop,LOOP_CONFIGURE,&config)==0);
    struct loop_info64 info={0};
    CHECK(ioctl(loop,LOOP_GET_STATUS64,&info)==0 && fstat(mem,&st)==0 &&
          info.lo_inode==st.st_ino && info.lo_number==(unsigned)idx && (info.lo_flags & LO_FLAGS_AUTOCLEAR));
    const unsigned long flags=MS_NOSUID|MS_NODEV|MS_NOATIME;
    CHECK(mount(path,"/root/data","f2fs",flags,"nodiscard")==0);
    CHECK(stat("/root/data",&st)==0 && st.st_dev==makedev(7,(unsigned)idx));
    CHECK(statfs("/root/data",&fs)==0 && fs.f_type==F2FS_SUPER_MAGIC && fs.f_bavail*fs.f_bsize>2ULL*1024*1024*1024);
#ifndef HOA_REPRODUCE_V40
    // Keep the configured loop and the anonymous backing file open until readback.
    CHECK(restore_ram_metadata(makedev(7,(unsigned)idx))==0);
    dprintf(2,"hoa_ram_data metadata=verified source=system target=memfd\n");
#endif
    close(mem);
    close(loop);
    dprintf(2,"hoa_ram_data loop=%d backing=memfd bytes=%llu\n",idx,SIZE);
    return 0;
}
