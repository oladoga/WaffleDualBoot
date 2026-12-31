/* ADR-001-V5a VirtIO-GPU DRM/KMS + fbdev + dma_heap + commercial hilog probe
 * Extends v4_probe.h cleanly (zero duplication) by adding:
 *  - Early pre-policy DRM/KMS (/dev/dri/card0), fbdev (/dev/fb0), and
 *    dma-heap (/dev/dma_heap/system) hardware readiness probes (called in v5_init.c)
 *  - Post-boot statx verification of /dev/dri/card0, /dev/fb0, /dev/graphics/fb0,
 *    /dev/dma_heap/system after commercial ueventd labeling
 *  - Out-of-repo payload-channel (hvc1) commercial hilog diagnostics dump for
 *    render_service / bootanimation / WMS / Display / Composer / HDF / SceneBoard
 */
#ifndef ADR001_V5_PROBE_H
#define ADR001_V5_PROBE_H

#include <drm/drm.h>
#include <drm/drm_mode.h>
#include <linux/dma-heap.h>
#include <linux/fb.h>

#ifndef PROT_WRITE
#define PROT_WRITE 2
#endif
#ifndef MAP_SHARED
#define MAP_SHARED 1
#endif

static void v5_probe_virtio_gpu_early(void)
{
    /* Wait briefly for PCI virtio-gpu to register /dev/dri/card0 & /dev/fb0 */
    long start = now_ms();
    long dfd = -1;
    while (now_ms() - start < 5000) {
        dfd = S4(openat, -100, "/dev/dri/card0", O_RDWR | O_CLOEXEC, 0);
        if (dfd >= 0) break;
        delay_ms(25);
    }

    char dname[32] = "none";
    int ver_ok = 0, res_ok = 0, conn_ok = 0, dumb_ok = 0, fb_ok = 0, crtc_ok = 0, prime_ok = 0;
    u32 n_crtcs = 0, n_conns = 0, mode_w = 0, mode_h = 0, conn_status = 0;

    if (dfd >= 0) {
        struct drm_version ver;
        memset(&ver, 0, sizeof(ver));
        ver.name_len = sizeof(dname) - 1;
        ver.name = dname;
        if (syscall6(__NR_ioctl, dfd, (long)DRM_IOCTL_VERSION, (long)&ver, 0, 0, 0) == 0) {
            dname[sizeof(dname) - 1] = 0;
            ver_ok = 1;
        }

        u32 fb_ids[8] = {0}, crtc_ids[8] = {0}, conn_ids[8] = {0}, enc_ids[8] = {0};
        struct drm_mode_card_res res;
        memset(&res, 0, sizeof(res));
        res.fb_id_ptr = (u64)fb_ids; res.count_fbs = 8;
        res.crtc_id_ptr = (u64)crtc_ids; res.count_crtcs = 8;
        res.connector_id_ptr = (u64)conn_ids; res.count_connectors = 8;
        res.encoder_id_ptr = (u64)enc_ids; res.count_encoders = 8;
        if (syscall6(__NR_ioctl, dfd, (long)DRM_IOCTL_MODE_GETRESOURCES, (long)&res, 0, 0, 0) == 0) {
            res_ok = 1;
            n_crtcs = res.count_crtcs;
            n_conns = res.count_connectors;
        }

        struct drm_mode_modeinfo modes[64];
        memset(modes, 0, sizeof(modes));
        u32 props[32] = {0}, encoders[8] = {0};
        u64 prop_vals[32] = {0};
        struct drm_mode_modeinfo chosen;
        memset(&chosen, 0, sizeof(chosen));
        if (res_ok && n_conns > 0 && n_crtcs > 0) {
            /* Standard Linux DRM KMS 2-call pattern: first call with count_modes=0
             * triggers kernel fill_modes(); second call copies up to 64 modes. */
            struct drm_mode_get_connector gc0;
            memset(&gc0, 0, sizeof(gc0));
            gc0.connector_id = conn_ids[0];
            (void)syscall6(__NR_ioctl, dfd, (long)DRM_IOCTL_MODE_GETCONNECTOR, (long)&gc0, 0, 0, 0);

            struct drm_mode_get_connector gc;
            memset(&gc, 0, sizeof(gc));
            gc.connector_id = conn_ids[0];
            gc.modes_ptr = (u64)modes; gc.count_modes = (gc0.count_modes > 0 && gc0.count_modes <= 64) ? gc0.count_modes : 64;
            gc.props_ptr = (u64)props; gc.prop_values_ptr = (u64)prop_vals;
            gc.count_props = (gc0.count_props > 0 && gc0.count_props <= 32) ? gc0.count_props : 32;
            gc.encoders_ptr = (u64)encoders; gc.count_encoders = (gc0.count_encoders > 0 && gc0.count_encoders <= 8) ? gc0.count_encoders : 8;
            if (syscall6(__NR_ioctl, dfd, (long)DRM_IOCTL_MODE_GETCONNECTOR, (long)&gc, 0, 0, 0) == 0) {
                conn_status = gc.connection;
                if (gc.count_modes > 0) {
                    u32 cnt = gc.count_modes < 64 ? gc.count_modes : 64;
                    chosen = modes[0];
                    for (u32 i = 0; i < cnt; i++) {
                        if (modes[i].hdisplay == 720 && modes[i].vdisplay == 1280) {
                            chosen = modes[i];
                            break;
                        }
                        if (modes[i].type & DRM_MODE_TYPE_PREFERRED) chosen = modes[i];
                    }
                    mode_w = chosen.hdisplay;
                    mode_h = chosen.vdisplay;
                    conn_ok = 1;
                }
            }
        }

        if (conn_ok && mode_w > 0 && mode_h > 0) {
            struct drm_mode_create_dumb cd;
            memset(&cd, 0, sizeof(cd));
            cd.width = mode_w;
            cd.height = mode_h;
            cd.bpp = 32;
            if (syscall6(__NR_ioctl, dfd, (long)DRM_IOCTL_MODE_CREATE_DUMB, (long)&cd, 0, 0, 0) == 0) {
                dumb_ok = 1;
                /* Test PRIME handle -> dmabuf fd export */
                struct drm_prime_handle ph;
                memset(&ph, 0, sizeof(ph));
                ph.handle = cd.handle;
                ph.flags = O_CLOEXEC | O_RDWR;
                if (syscall6(__NR_ioctl, dfd, (long)DRM_IOCTL_PRIME_HANDLE_TO_FD, (long)&ph, 0, 0, 0) == 0 && ph.fd >= 0) {
                    prime_ok = 1;
                    close_fd(ph.fd);
                }

                struct drm_mode_map_dumb md;
                memset(&md, 0, sizeof(md));
                md.handle = cd.handle;
                if (syscall6(__NR_ioctl, dfd, (long)DRM_IOCTL_MODE_MAP_DUMB, (long)&md, 0, 0, 0) == 0) {
                    long map = syscall6(__NR_mmap, 0, (long)cd.size, PROT_READ | PROT_WRITE, MAP_SHARED, dfd, (long)md.offset);
                    if (!(map < 0 && map > -4096)) {
                        /* Paint subtle non-zero test gradient so scanout is live & valid */
                        u32 *px = (u32 *)map;
                        u32 cnt = (u32)(cd.size / 4);
                        for (u32 i = 0; i < cnt; i += 64) px[i] = 0xFF0A4DA2U;
                        (void)syscall6(__NR_munmap, map, (long)cd.size, 0, 0, 0, 0);
                    }
                }

                struct drm_mode_fb_cmd fbc;
                memset(&fbc, 0, sizeof(fbc));
                fbc.width = mode_w;
                fbc.height = mode_h;
                fbc.pitch = cd.pitch;
                fbc.bpp = 32;
                fbc.depth = 24;
                fbc.handle = cd.handle;
                if (syscall6(__NR_ioctl, dfd, (long)DRM_IOCTL_MODE_ADDFB, (long)&fbc, 0, 0, 0) == 0) {
                    fb_ok = 1;
                    struct drm_mode_crtc crtc;
                    memset(&crtc, 0, sizeof(crtc));
                    crtc.crtc_id = crtc_ids[0];
                    crtc.fb_id = fbc.fb_id;
                    crtc.set_connectors_ptr = (u64)&conn_ids[0];
                    crtc.count_connectors = 1;
                    crtc.mode = chosen;
                    crtc.mode_valid = 1;
                    if (syscall6(__NR_ioctl, dfd, (long)DRM_IOCTL_MODE_SETCRTC, (long)&crtc, 0, 0, 0) == 0)
                        crtc_ok = 1;
                    (void)syscall6(__NR_ioctl, dfd, (long)DRM_IOCTL_MODE_RMFB, (long)&fbc.fb_id, 0, 0, 0);
                }

                struct drm_mode_destroy_dumb dd;
                memset(&dd, 0, sizeof(dd));
                dd.handle = cd.handle;
                (void)syscall6(__NR_ioctl, dfd, (long)DRM_IOCTL_MODE_DESTROY_DUMB, (long)&dd, 0, 0, 0);
            }
        }
        (void)syscall6(__NR_ioctl, dfd, (long)DRM_IOCTL_DROP_MASTER, 0, 0, 0, 0);
        close_fd((int)dfd);
    }

    Line dl = {{0}, 0};
    ls(&dl, "ADR001V5_INIT_DRM open_ok="); li(&dl, dfd >= 0 ? 1 : 0);
    ls(&dl, " driver="); ls(&dl, dname);
    ls(&dl, " ver_ok="); li(&dl, ver_ok);
    ls(&dl, " res_ok="); li(&dl, res_ok);
    ls(&dl, " crtcs="); lu(&dl, n_crtcs);
    ls(&dl, " conns="); lu(&dl, n_conns);
    ls(&dl, " conn_status="); lu(&dl, conn_status);
    ls(&dl, " mode="); lu(&dl, mode_w); lc(&dl, 'x'); lu(&dl, mode_h);
    ls(&dl, " dumb_ok="); li(&dl, dumb_ok);
    ls(&dl, " prime_ok="); li(&dl, prime_ok);
    ls(&dl, " fb_ok="); li(&dl, fb_ok);
    ls(&dl, " crtc_ok="); li(&dl, crtc_ok);
    send_line(&dl);

    /* Probe /dev/fb0 fbdev emulation */
    long ffd = S4(openat, -100, "/dev/fb0", O_RDWR | O_CLOEXEC, 0);
    struct fb_var_screeninfo vinfo;
    memset(&vinfo, 0, sizeof(vinfo));
    int fbv_ok = 0;
    if (ffd >= 0) {
        if (syscall6(__NR_ioctl, ffd, (long)FBIOGET_VSCREENINFO, (long)&vinfo, 0, 0, 0) == 0)
            fbv_ok = 1;
        close_fd((int)ffd);
    }
    Line fl = {{0}, 0};
    ls(&fl, "ADR001V5_INIT_FBDEV open_ok="); li(&fl, ffd >= 0 ? 1 : 0);
    ls(&fl, " vinfo_ok="); li(&fl, fbv_ok);
    ls(&fl, " xres="); lu(&fl, vinfo.xres);
    ls(&fl, " yres="); lu(&fl, vinfo.yres);
    ls(&fl, " bpp="); lu(&fl, vinfo.bits_per_pixel);
    send_line(&fl);

    /* Probe /dev/dma_heap/system zero-copy dmabuf allocation */
    long hfd = S4(openat, -100, "/dev/dma_heap/system", O_RDWR | O_CLOEXEC, 0);
    int alloc_ok = 0, mmap_rw_ok = 0;
    if (hfd >= 0) {
        struct dma_heap_allocation_data hd;
        memset(&hd, 0, sizeof(hd));
        hd.len = 1024 * 1024;
        hd.fd_flags = O_RDWR | O_CLOEXEC;
        if (syscall6(__NR_ioctl, hfd, (long)DMA_HEAP_IOCTL_ALLOC, (long)&hd, 0, 0, 0) == 0 && (int)hd.fd >= 0) {
            alloc_ok = 1;
            long dm = syscall6(__NR_mmap, 0, (long)hd.len, PROT_READ | PROT_WRITE, MAP_SHARED, (long)hd.fd, 0);
            if (!(dm < 0 && dm > -4096)) {
                volatile u32 *p = (volatile u32 *)dm;
                p[0] = 0x5A5A1234U;
                if (p[0] == 0x5A5A1234U) mmap_rw_ok = 1;
                (void)syscall6(__NR_munmap, dm, (long)hd.len, 0, 0, 0, 0);
            }
            close_fd((int)hd.fd);
        }
        close_fd((int)hfd);
    }
    Line hl = {{0}, 0};
    ls(&hl, "ADR001V5_INIT_DMAHEAP open_ok="); li(&hl, hfd >= 0 ? 1 : 0);
    ls(&hl, " alloc_ok="); li(&hl, alloc_ok);
    ls(&hl, " mmap_rw_ok="); li(&hl, mmap_rw_ok);
    send_line(&hl);
}

static void v5_emit_sysgfx(void)
{
    char dst[32] = "none", dmode[32] = "none", fbsz[32] = "none", dhdev[32] = "none";
    int n;
    n = cat_file("/sys/class/drm/card0-Virtual-1/status", dst, sizeof(dst) - 1);
    if (n > 0) v4_trim(dst, n);
    n = cat_file("/sys/class/drm/card0-Virtual-1/modes", dmode, sizeof(dmode) - 1);
    if (n > 0) {
        dmode[n] = 0;
        for (int i = 0; i < n; i++) if (dmode[i] == '\n' || dmode[i] == '\r') { dmode[i] = 0; break; }
    }
    n = cat_file("/sys/class/graphics/fb0/virtual_size", fbsz, sizeof(fbsz) - 1);
    if (n > 0) v4_trim(fbsz, n);
    n = cat_file("/sys/class/dma_heap/system/dev", dhdev, sizeof(dhdev) - 1);
    if (n > 0) v4_trim(dhdev, n);

    Line l = {{0}, 0};
    ls(&l, "ADR001V5_PROBE_SYSGFX drm_status="); ls(&l, dst);
    ls(&l, " drm_mode="); ls(&l, dmode);
    ls(&l, " fb_vsize="); ls(&l, fbsz);
    ls(&l, " dma_heap_dev="); ls(&l, dhdev);
    send_line(&l);
}

static void v5_dump_graphics_hilog_to_hvc1(void)
{
    /* Stream commercial hilog graphics/WMS/HDF buffer to secondary serial port
     * hvc1 (payload-<sid>.log, strictly out-of-repo 0600, never enters Git). */
    long pfd = S4(openat, -100, "/dev/hvc1", O_WRONLY | O_NOCTTY | O_CLOEXEC, 0);
    if (pfd < 0) {
        (void)mknod_char("/dev/hvc1", 0600, 229, 1);
        pfd = S4(openat, -100, "/dev/hvc1", O_WRONLY | O_NOCTTY | O_CLOEXEC, 0);
    }
    int ok = 0;
    long total_bytes = 0;
    if (pfd >= 0) {
        int sv[2];
        if (syscall6(__NR_socketpair, 1, 1, 0, (long)sv, 0, 0) == 0) {
            long pid = v4_fork();
            if (pid == 0) {
                close_fd(sv[0]);
                close_fd((int)pfd);
                (void)syscall6(__NR_dup3, sv[1], 1, 0, 0, 0, 0);
                (void)syscall6(__NR_dup3, sv[1], 2, 0, 0, 0, 0);
                if (sv[1] > 2) close_fd(sv[1]);
                /* Drop to shell:log (2000:1007) so /dev/unix/socket/hilogControl (0660 1036:1007) accepts connect */
                (void)syscall6(__NR_setresgid, 1007, 1007, 1007, 0, 0, 0);
                (void)syscall6(__NR_setresuid, 2000, 2000, 2000, 0, 0, 0);
                char *argv[] = {
                    "/system/bin/hilog", "-x",
                    "-e", "render|Rosen|WMS|Display|Composer|Alloc|BootAnim|Scene|HDI",
                    0
                };
                char *envp[] = {"PATH=/system/bin:/bin", "HOME=/", "TERM=linux", 0};
                syscall6(__NR_execve, (long)"/system/bin/hilog", (long)argv, (long)envp, 0, 0, 0);
                finish(127);
            }
            close_fd(sv[1]);
            u8 buf[4096];
            long start = now_ms();
            while (total_bytes < 512 * 1024 && now_ms() - start < 4000) {
                long pr = v4_ppoll(sv[0], 1, 300);
                if (pr <= 0) break;
                long r = S(read, sv[0], buf, sizeof(buf));
                if (r <= 0) break;
                (void)wr((int)pfd, buf, (usize)r);
                total_bytes += r;
            }
            close_fd(sv[0]);
            int st = 0;
            long wrc = 0;
            for (int i = 0; i < 30; i++) {
                wrc = syscall6(__NR_wait4, pid, (long)&st, 1, 0, 0, 0);
                if (wrc == pid) break;
                delay_ms(10);
            }
            if (wrc != pid) {
                (void)syscall6(__NR_kill, pid, 9, 0, 0, 0, 0);
                (void)syscall6(__NR_wait4, pid, (long)&st, 0, 0, 0, 0);
            }
            ok = (total_bytes > 200) ? 1 : 0;
        }
        close_fd((int)pfd);
    }
    Line hl = {{0}, 0};
    ls(&hl, "ADR001V5_PROBE_HILOG_GFX ok="); li(&hl, ok);
    ls(&hl, " bytes="); li(&hl, total_bytes);
    send_line(&hl);
}

#endif
