// SPDX-License-Identifier: GPL-2.0-only
// Bounded, output-only early boot observation. No security callbacks, probes,
// raw messages, device commands, persistent storage or network transports.
#include <linux/module.h>
#include <linux/kmsg_dump.h>
#include <linux/ktime.h>
#include <linux/pid.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/string.h>
#include <linux/tty.h>
#include <linux/workqueue.h>
#include "markers.h"

static struct tty_struct *out;
static struct kmsg_dump_iter iter;
static char record[1536];
static u64 seen, sent, start_us, next_us;
static unsigned int serial;
static void observe(struct work_struct *work);
static DECLARE_DELAYED_WORK(poll_work, observe);

// A single worker owns the channel. It never runs in the panic, printk or
// audit paths. End the lifetime before the 240 second lab timer expires.
static void release_port(void)
{
    struct tty_struct *tty = out;

    if (!tty)
        return;
    out = NULL;
    tty_lock(tty);
    tty->ops->close(tty, NULL);
    tty_unlock(tty);
    tty_kclose(tty);
}

static unsigned int init_stage(void)
{
    char name[TASK_COMM_LEN] = {0};
    struct task_struct *task;

    rcu_read_lock();
    task = find_task_by_vpid(1);
    if (task)
        get_task_comm(name, task);
    rcu_read_unlock();
    if (!name[0])
        return 0;
    if (!strcmp(name, "hoa_init"))
        return 1;
    if (!strcmp(name, "init"))
        return 2;
    return 3;
}

static void observe(struct work_struct *work)
{
    int i, n, written;
    size_t len;
    char frame[96];
    u64 now, age;
    unsigned int stage;

    for (i = 0; i < 256; i++) {
        if (!kmsg_dump_get_line(&iter, false, record, sizeof(record)-1, &len))
            break;
        if (!len || len >= sizeof(record))
            continue;
        record[len] = 0;
        seen |= hoa_classify(record);
    }
    now = ktime_get_mono_fast_ns() / 1000;
    age = now - start_us;
    if (seen != sent || now >= next_us) {
        stage = init_stage();
        n = scnprintf(frame, sizeof(frame), "\nHOA2 %u %llu %u %012llx END\n",
                      serial++, now, stage, seen);
        tty_lock(out);
        written = out->ops->write(out, (const unsigned char *)frame, n);
        tty_unlock(out);
        if (written == n)
            sent = seen;
        next_us = now + (age < 11000000 ? 40000 : 250000);
    }
    if (age >= 32000000 || serial >= 700) {
        release_port();
        return;
    }
    schedule_delayed_work(&poll_work, age < 11000000 ? 1 : msecs_to_jiffies(25));
}

static int __init hoa_events_init(void)
{
    dev_t dev;
    int ret = tty_dev_name_to_number("ttyGS1", &dev);

    if (ret)
        return ret;
    out = tty_kopen_exclusive(dev);
    if (IS_ERR(out))
        return PTR_ERR(out);
    if (strcmp(tty_name(out), "ttyGS1") || !out->ops || !out->ops->open ||
        !out->ops->close || !out->ops->write) {
        ret = -ENODEV;
    } else {
        // The reviewed 6.1.157 g_serial driver supports an in-kernel open.
        ret = out->ops->open(out, NULL);
    }
    tty_unlock(out);
    if (ret) {
        tty_kclose(out);
        out = NULL;
        return ret;
    }
    kmsg_dump_rewind(&iter);
    start_us = ktime_get_mono_fast_ns() / 1000;
    schedule_delayed_work(&poll_work, 1);
    return 0;
}

static void __exit hoa_events_exit(void)
{
    cancel_delayed_work_sync(&poll_work);
    release_port();
}

module_init(hoa_events_init);
module_exit(hoa_events_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Temporary OnePlus 12 fixed event logger for isolated USB ACM1");
