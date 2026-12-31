/*
 * hoa_touch_bridge.c - Synaptics S3910 ("touchpanel") -> clean uinput
 * 10-finger touchscreen + double-tap wakeup bridge for OnePlus 12
 * (SM8650 / waffle) on Eclipse Oniro / OpenHarmony 7.0.
 *
 * The stock OPLUS Synaptics S3910 driver exposes auxiliary key/gesture
 * bits alongside MT Type-B touch axes that cause OpenHarmony's libinput /
 * multimodalinput to reject or misclassify the raw node. This bridge:
 *   1. Forwards strictly EV_SYN, BTN_TOUCH, and standard MT Type-B axes
 *      onto a clean virtual INPUT_PROP_DIRECT touchscreen
 *      ("waffle-touchscreen").
 *   2. Translates OPLUS HBP off-screen double-tap gesture events
 *      (EV_KEY KEY_F4 = 62 from oplus_hbp_core) into EV_KEY KEY_WAKEUP
 *      (143 -> OHOS KEYCODE_WAKEUP / WAKEUP_DEVICE_TP_TOUCH) on a
 *      dedicated virtual key device ("waffle-wakeup-keys"), keeping the
 *      touchscreen device classification pure and never locking an
 *      already-awake screen.
 */
#include <errno.h>
#include <fcntl.h>
#include <linux/input.h>
#include <linux/uinput.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#ifndef KEY_F4
#define KEY_F4 62
#endif
#ifndef KEY_WAKEUP
#define KEY_WAKEUP 143
#endif
#ifndef KEY_POWER
#define KEY_POWER 116
#endif

static int find_touchpanel(char *path_out, size_t sz)
{
    for (int i = 0; i < 32; i++) {
        char p[64];
        snprintf(p, sizeof(p), "/dev/input/event%d", i);
        int fd = open(p, O_RDONLY);
        if (fd < 0) {
            continue;
        }
        char name[128] = {0};
        if (ioctl(fd, EVIOCGNAME(sizeof(name)), name) >= 0 &&
            strcmp(name, "touchpanel") == 0) {
            close(fd);
            snprintf(path_out, sz, "%s", p);
            return 0;
        }
        close(fd);
    }
    return -1;
}

static void set_abs(int ufd, int code, int minv, int maxv, int res)
{
    ioctl(ufd, UI_SET_ABSBIT, code);
    struct uinput_abs_setup abs = {0};
    abs.code = code;
    abs.absinfo.minimum = minv;
    abs.absinfo.maximum = maxv;
    abs.absinfo.resolution = res;
    ioctl(ufd, UI_ABS_SETUP, &abs);
}

static int create_wakeup_uinput(void)
{
    int wfd = open("/dev/uinput", O_WRONLY | O_NONBLOCK);
    if (wfd < 0) {
        perror("open /dev/uinput (wakeup)");
        return -1;
    }
    ioctl(wfd, UI_SET_EVBIT, EV_SYN);
    ioctl(wfd, UI_SET_EVBIT, EV_KEY);
    ioctl(wfd, UI_SET_KEYBIT, KEY_WAKEUP);
    ioctl(wfd, UI_SET_KEYBIT, KEY_POWER);

    struct uinput_setup ws = {0};
    snprintf(ws.name, sizeof(ws.name), "waffle-wakeup-keys");
    ws.id.bustype = BUS_VIRTUAL;
    ws.id.vendor  = 0x2a70;
    ws.id.product = 0x3911;
    ws.id.version = 1;
    if (ioctl(wfd, UI_DEV_SETUP, &ws) < 0 || ioctl(wfd, UI_DEV_CREATE) < 0) {
        perror("uinput create (wakeup)");
        close(wfd);
        return -1;
    }
    return wfd;
}

static int panel_is_blanked(void)
{
    int fd = open("/sys/class/backlight/panel0-backlight/brightness", O_RDONLY);
    if (fd < 0) {
        return 1;
    }
    char buf[16] = {0};
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) {
        return 1;
    }
    return atoi(buf) == 0;
}

static void emit_key_event(int fd, int code, int val)
{
    struct input_event e[2];
    memset(e, 0, sizeof(e));
    e[0].type = EV_KEY;
    e[0].code = (unsigned short)code;
    e[0].value = val;
    e[1].type = EV_SYN;
    e[1].code = SYN_REPORT;
    e[1].value = 0;
    (void)write(fd, e, sizeof(e));
}

int main(void)
{
    /* Wait patiently until OPLUS touchDaemon materializes "touchpanel" —
     * even across long pre-exec debug hold windows or delayed Halium init. */
    char src_path[64] = {0};
    for (;;) {
        if (find_touchpanel(src_path, sizeof(src_path)) == 0) {
            break;
        }
        sleep(1);
    }

    int sfd = open(src_path, O_RDONLY);
    if (sfd < 0) {
        perror("open src");
        return 1;
    }

    struct input_absinfo ax = {0}, ay = {0}, aslot = {0};
    ioctl(sfd, EVIOCGABS(ABS_MT_POSITION_X), &ax);
    ioctl(sfd, EVIOCGABS(ABS_MT_POSITION_Y), &ay);
    ioctl(sfd, EVIOCGABS(ABS_MT_SLOT), &aslot);
    int max_x = ax.maximum > 0 ? ax.maximum : 23040;
    int max_y = ay.maximum > 0 ? ay.maximum : 50688;
    int max_slot = aslot.maximum > 0 ? aslot.maximum : 9;

    int ufd = open("/dev/uinput", O_WRONLY | O_NONBLOCK);
    if (ufd < 0) {
        perror("open /dev/uinput");
        close(sfd);
        return 1;
    }

    ioctl(ufd, UI_SET_EVBIT, EV_SYN);
    ioctl(ufd, UI_SET_EVBIT, EV_KEY);
    ioctl(ufd, UI_SET_EVBIT, EV_ABS);
    ioctl(ufd, UI_SET_KEYBIT, BTN_TOUCH);
    ioctl(ufd, UI_SET_PROPBIT, INPUT_PROP_DIRECT);

    /* OnePlus 12 6.82" 1440x3168 (~71.4mm x 157.1mm): resolution in units/mm */
    int res_x = max_x / 71;
    int res_y = max_y / 157;
    set_abs(ufd, ABS_X, 0, max_x, res_x);
    set_abs(ufd, ABS_Y, 0, max_y, res_y);
    set_abs(ufd, ABS_MT_SLOT, 0, max_slot, 0);
    set_abs(ufd, ABS_MT_TRACKING_ID, 0, 65535, 0);
    set_abs(ufd, ABS_MT_POSITION_X, 0, max_x, res_x);
    set_abs(ufd, ABS_MT_POSITION_Y, 0, max_y, res_y);
    set_abs(ufd, ABS_MT_TOUCH_MAJOR, 0, 255, 0);
    set_abs(ufd, ABS_MT_TOUCH_MINOR, 0, 255, 0);

    struct uinput_setup us = {0};
    snprintf(us.name, sizeof(us.name), "waffle-touchscreen");
    us.id.bustype = BUS_VIRTUAL;
    us.id.vendor  = 0x2a70;
    us.id.product = 0x3910;
    us.id.version = 1;
    if (ioctl(ufd, UI_DEV_SETUP, &us) < 0 || ioctl(ufd, UI_DEV_CREATE) < 0) {
        perror("uinput create");
        close(ufd);
        close(sfd);
        return 1;
    }

    int wfd = create_wakeup_uinput();

    fprintf(stderr, "hoa_touch_bridge: %s (%dx%d slots=%d) -> waffle-touchscreen%s READY\n",
            src_path, max_x, max_y, max_slot + 1,
            wfd >= 0 ? " + waffle-wakeup-keys" : "");
    fflush(stderr);

    struct input_event ev;
    int dt2w_active_key = KEY_WAKEUP;
    while (read(sfd, &ev, sizeof(ev)) == (ssize_t)sizeof(ev)) {
        if (ev.type == EV_KEY && ev.code == KEY_F4) {
            if (wfd >= 0 && ev.value == 1) {
                /* Commercial HarmonyOS 6 powermgr ignores KEY_WAKEUP (143) and
                 * wakes only on KEY_POWER (116). Emit KEY_POWER strictly when
                 * the panel backlight is 0 so double-tap never sleeps an awake
                 * screen, while preserving KEY_WAKEUP fallback otherwise. */
                dt2w_active_key = panel_is_blanked() ? KEY_POWER : KEY_WAKEUP;
                emit_key_event(wfd, dt2w_active_key, 1);
            } else if (wfd >= 0 && ev.value == 0) {
                emit_key_event(wfd, dt2w_active_key, 0);
            }
            continue;
        }
        int forward = 0;
        if (ev.type == EV_SYN) {
            forward = 1;
        } else if (ev.type == EV_KEY && ev.code == BTN_TOUCH) {
            forward = 1;
        } else if (ev.type == EV_ABS) {
            switch (ev.code) {
            case ABS_X:
            case ABS_Y:
            case ABS_MT_SLOT:
            case ABS_MT_TRACKING_ID:
            case ABS_MT_POSITION_X:
            case ABS_MT_POSITION_Y:
            case ABS_MT_TOUCH_MAJOR:
            case ABS_MT_TOUCH_MINOR:
                forward = 1;
                break;
            default:
                forward = 0;
            }
        }
        if (forward) {
            (void)write(ufd, &ev, sizeof(ev));
        }
    }
    if (wfd >= 0) {
        ioctl(wfd, UI_DEV_DESTROY);
        close(wfd);
    }
    ioctl(ufd, UI_DEV_DESTROY);
    close(ufd);
    close(sfd);
    return 0;
}
