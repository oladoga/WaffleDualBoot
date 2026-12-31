#!/usr/bin/env python3
"""Zero-KMI-drift Commercial HarmonyOS 6 (CodeSign + XPM + fs-verity V12 fix)
kernel patcher for OnePlus 12 (SM8650 / waffle, Linux 6.1.157 GKI + kCFI).

Design invariants:
  1. ZERO protected GKI headers are mutated (SHA-256 verified before & after):
       - include/linux/mm_types.h
       - include/linux/page-flags.h
       - include/linux/lsm_hook_defs.h
       - include/linux/fs.h
       - include/linux/sched.h
       - drivers/android/binder_internal.h
       - include/linux/dma-buf.h
       - include/linux/cgroup.h
  2. Replaces upstream struct mm_struct (xpm_region, pcs_info) and enum pageflags
     (PG_xpm_readonly, PG_xpm_writetainted) additions with a 64-sharded spinlock
     external side-table (`security/xpm/core/xpm_kmi_store.{c,h}`), cleared on
     `__mmdrop()` and `free_pages_prepare()`.
  3. Replaces upstream `LSM_HOOK(mmap_region)` with a direct callback pointer in
     `security/security.c:security_mmap_region()` so `struct security_hook_heads`
     remains bit-exact.
  4. Ports the full OpenHarmony `code_sign` + `xpm` + `fs/verity` stack INCLUDING
     the ADR-001-V12 persistent F2FS cold-reload fix in
     `fs/verity/open.c:validate_fsverity_descriptor()`, while omitting unnecessary
     `EXPORT_SYMBOL*` on built-in-only hooks to keep `vmlinux.symvers` clean.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sys
from pathlib import Path

PROTECTED_HEADERS = (
    "include/linux/mm_types.h",
    "include/linux/page-flags.h",
    "include/linux/lsm_hook_defs.h",
    "include/linux/fs.h",
    "include/linux/sched.h",
    "drivers/android/binder_internal.h",
    "include/linux/dma-buf.h",
    "include/linux/cgroup.h",
    "include/linux/oid_registry.h",
)

LITE_VENDOR_HOOKS_H = r"""/* SPDX-License-Identifier: GPL-2.0 */
/* KMI-safe OpenHarmony Lite Vendor Hooks (built-in only, 0 ksymtab exports). */
#ifndef LITE_VENDOR_HOOK_H
#define LITE_VENDOR_HOOK_H

#include <asm/bug.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/rcupdate.h>
#include <linux/tracepoint.h>
#include <linux/module.h>

struct __lvh_func {
	void *func;
	void *data;
	bool has_data;
};

struct lite_vendor_hook {
	struct mutex mutex;
	struct __lvh_func *funcs;
};
#endif /* LITE_VENDOR_HOOK_H */

#ifdef CREATE_LITE_VENDOR_HOOK

#define DEFINE_HCK_LITE_HOOK(name, proto, args) \
	struct lite_vendor_hook __lvh_##name __used = { \
		.mutex = __MUTEX_INITIALIZER(__lvh_##name.mutex), \
		.funcs = NULL }; \
	void lvh_probe_##name(proto) { return; } \
	void lvh_probe_data_##name(void *lvh_data, proto) { return; }

#undef DECLARE_HCK_LITE_HOOK
#define DECLARE_HCK_LITE_HOOK(name, proto, args) \
	DEFINE_HCK_LITE_HOOK(name, PARAMS(proto), PARAMS(args))

#else /* !CREATE_LITE_VENDOR_HOOK */

#define REGISTER_HCK_LITE_HOOK(name, probe) \
	extern typeof(lvh_probe_##name) (probe); \
	do { \
		if (register_lvh_##name(probe)) \
			WARN_ONCE(1, "LVH register failed!\n"); \
	} while (0)

#define REGISTER_HCK_LITE_DATA_HOOK(name, probe, data) \
	extern typeof(lvh_probe_data_##name) (probe); \
	do { \
		if (register_lvh_data_##name(probe, data)) \
			WARN_ONCE(1, "LVH register failed!\n"); \
	} while (0)

#define CALL_HCK_LITE_HOOK(name, args...) \
	call_lvh_##name(args)

#define __DECLARE_HCK_LITE_HOOK(name, proto, args) \
	extern struct lite_vendor_hook __lvh_##name; \
	extern void lvh_probe_##name(proto); \
	extern void lvh_probe_data_##name(void *lvh_data, proto); \
	static inline void call_lvh_##name(proto) \
	{ \
		struct __lvh_func *funcs = READ_ONCE((&__lvh_##name)->funcs); \
		if (funcs && funcs->func) { \
			if (funcs->has_data) \
				((void(*)(void *, proto))funcs->func)(funcs->data, args); \
			else \
				((void(*)(proto))funcs->func)(args); \
		} \
	} \
	static inline int __register_lvh_##name(void *probe, void *data, bool has_data) \
	{ \
		int err = 0; \
		struct __lvh_func *funcs; \
		mutex_lock(&__lvh_##name.mutex); \
		funcs = (&__lvh_##name)->funcs; \
		if (funcs) { \
			if (funcs->func != probe || funcs->data != data) \
				err = -EBUSY; \
			goto out; \
		} \
		funcs = kmalloc(sizeof(*funcs), GFP_KERNEL); \
		if (!funcs) { \
			err = -ENOMEM; \
			goto out; \
		} \
		funcs->func = probe; \
		funcs->data = data; \
		funcs->has_data = has_data; \
		WRITE_ONCE((&__lvh_##name)->funcs, funcs); \
	out: \
		mutex_unlock(&__lvh_##name.mutex); \
		return err; \
	} \
	static inline int register_lvh_##name(void (*probe)(proto)) \
	{ \
		return __register_lvh_##name((void *)probe, NULL, false); \
	} \
	static inline int register_lvh_data_##name(void (*probe)(void *lvh_data, proto), void *data) \
	{ \
		return __register_lvh_##name((void *)probe, data, true); \
	}

#undef DECLARE_HCK_LITE_HOOK
#define DECLARE_HCK_LITE_HOOK(name, proto, args) \
	__DECLARE_HCK_LITE_HOOK(name, PARAMS(proto), PARAMS(args))

#endif /* CREATE_LITE_VENDOR_HOOK */
"""

XPM_TYPES_H = r"""/* SPDX-License-Identifier: GPL-2.0-or-later */
/* KMI-safe XPM & CodeSign shared types + non-struct VMA flag macros. */
#ifndef _XPM_TYPES_H
#define _XPM_TYPES_H

#include <linux/types.h>
#include <linux/bits.h>

struct xpm_region {
	unsigned long addr_start;
	unsigned long addr_end;
};

struct cs_info {
	uint32_t id_type;
	uint32_t ownerid;
};

/* Pure macros (zero mm.h / mm_types.h modification -> zero KMI drift). */
#ifndef VM_XPM
#ifdef CONFIG_SECURITY_XPM
#define VM_XPM BIT(37)
#else
#define VM_XPM 0
#endif
#endif

#ifndef VM_UNMAPPED_AREA_XPM
#define VM_UNMAPPED_AREA_XPM 0x10000000UL
#endif

#ifndef MAP_XPM
#define MAP_XPM 0x40
#endif

#endif /* _XPM_TYPES_H */
"""

XPM_KMI_STORE_H = r"""/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Zero-KMI-drift side-table replacing struct mm_struct & page-flags.h fields
 * for HarmonyOS XPM + CodeSign on SM8650 Linux 6.1.157 GKI. */
#ifndef _LINUX_XPM_KMI_STORE_H
#define _LINUX_XPM_KMI_STORE_H

#include <linux/types.h>
#include <linux/xpm_types.h>

struct mm_struct;
struct page;
struct vm_area_struct;

#ifdef CONFIG_SECURITY_XPM
struct xpm_region xpm_kmi_get_region(const struct mm_struct *mm);
int xpm_kmi_set_region(const struct mm_struct *mm, unsigned long start, unsigned long end);
struct cs_info xpm_kmi_get_pcs(const struct mm_struct *mm);
int xpm_kmi_set_pcs(const struct mm_struct *mm, const struct cs_info *pcs);
void xpm_kmi_clear_mm(const struct mm_struct *mm);

bool xpm_kmi_page_readonly(const struct page *page);
void xpm_kmi_set_page_readonly(const struct page *page);
bool xpm_kmi_page_writetainted(const struct page *page);
void xpm_kmi_set_page_writetainted(const struct page *page);
void xpm_kmi_clear_page(const struct page *page);

typedef int (*xpm_mmap_region_fn_t)(struct vm_area_struct *vma);
void xpm_kmi_register_mmap_region_fn(xpm_mmap_region_fn_t fn);
int xpm_kmi_call_mmap_region_fn(struct vm_area_struct *vma);

#define PageXPMReadonly(page)        xpm_kmi_page_readonly(page)
#define SetPageXPMReadonly(page)     xpm_kmi_set_page_readonly(page)
#define PageXPMWritetainted(page)    xpm_kmi_page_writetainted(page)
#define SetPageXPMWritetainted(page) xpm_kmi_set_page_writetainted(page)
#else
static inline struct xpm_region xpm_kmi_get_region(const struct mm_struct *mm)
{
	struct xpm_region r = { 0, 0 };
	return r;
}
static inline int xpm_kmi_set_region(const struct mm_struct *mm, unsigned long s, unsigned long e) { return 0; }
static inline struct cs_info xpm_kmi_get_pcs(const struct mm_struct *mm)
{
	struct cs_info c = { 0, 0 };
	return c;
}
static inline int xpm_kmi_set_pcs(const struct mm_struct *mm, const struct cs_info *pcs) { return 0; }
static inline void xpm_kmi_clear_mm(const struct mm_struct *mm) {}
static inline void xpm_kmi_clear_page(const struct page *page) {}
static inline int xpm_kmi_call_mmap_region_fn(struct vm_area_struct *vma) { return 0; }
#endif

#endif /* _LINUX_XPM_KMI_STORE_H */
"""

XPM_KMI_STORE_C = r"""// SPDX-License-Identifier: GPL-2.0-or-later
/* 64-sharded spinlock side-tables keeping struct mm_struct, struct page,
 * and struct security_hook_heads 100% unchanged for GKI KMI preservation. */
#include <linux/hash.h>
#include <linux/hashtable.h>
#include <linux/init.h>
#include <linux/mm.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/xpm_kmi_store.h>

#define XPM_SHARDS 64
#define XPM_BUCKETS_PER_SHARD 16

struct xpm_mm_entry {
	struct hlist_node node;
	const struct mm_struct *mm;
	struct xpm_region region;
	struct cs_info pcs;
};

struct xpm_mm_shard {
	spinlock_t lock;
	struct hlist_head buckets[XPM_BUCKETS_PER_SHARD];
};

struct xpm_page_entry {
	struct hlist_node node;
	unsigned long pfn;
	u8 flags;
};

struct xpm_page_shard {
	spinlock_t lock;
	struct hlist_head buckets[XPM_BUCKETS_PER_SHARD];
};

#define XPM_PF_RO BIT(0)
#define XPM_PF_WT BIT(1)

static struct xpm_mm_shard g_mm_shards[XPM_SHARDS];
static struct xpm_page_shard g_pg_shards[XPM_SHARDS];
static xpm_mmap_region_fn_t g_mmap_region_fn;
static bool g_store_ready;

static inline unsigned int mm_shard_idx(const struct mm_struct *mm)
{
	return hash_ptr(mm, 6);
}

static inline unsigned int mm_bucket_idx(const struct mm_struct *mm)
{
	return (hash_ptr(mm, 10) >> 6) & (XPM_BUCKETS_PER_SHARD - 1);
}

static inline unsigned int pfn_shard_idx(unsigned long pfn)
{
	return hash_long(pfn, 6);
}

static inline unsigned int pfn_bucket_idx(unsigned long pfn)
{
	return (hash_long(pfn, 10) >> 6) & (XPM_BUCKETS_PER_SHARD - 1);
}

static void xpm_kmi_ensure_init(void)
{
	int i, j;

	if (likely(READ_ONCE(g_store_ready)))
		return;
	for (i = 0; i < XPM_SHARDS; i++) {
		spin_lock_init(&g_mm_shards[i].lock);
		spin_lock_init(&g_pg_shards[i].lock);
		for (j = 0; j < XPM_BUCKETS_PER_SHARD; j++) {
			INIT_HLIST_HEAD(&g_mm_shards[i].buckets[j]);
			INIT_HLIST_HEAD(&g_pg_shards[i].buckets[j]);
		}
	}
	WRITE_ONCE(g_store_ready, true);
}

static int __init xpm_kmi_store_init(void)
{
	xpm_kmi_ensure_init();
	pr_info("xpm_kmi_store: KMI-safe XPM mm/page side-table initialized (shards=%d)\n",
		XPM_SHARDS);
	return 0;
}
early_initcall(xpm_kmi_store_init);

static struct xpm_mm_entry *find_mm_locked(struct xpm_mm_shard *sh,
					   const struct mm_struct *mm,
					   unsigned int bkt)
{
	struct xpm_mm_entry *e;

	hlist_for_each_entry(e, &sh->buckets[bkt], node) {
		if (e->mm == mm)
			return e;
	}
	return NULL;
}

struct xpm_region xpm_kmi_get_region(const struct mm_struct *mm)
{
	struct xpm_region r = { 0, 0 };
	struct xpm_mm_shard *sh;
	struct xpm_mm_entry *e;
	unsigned long flags;

	if (!mm || !READ_ONCE(g_store_ready))
		return r;
	sh = &g_mm_shards[mm_shard_idx(mm)];
	spin_lock_irqsave(&sh->lock, flags);
	e = find_mm_locked(sh, mm, mm_bucket_idx(mm));
	if (e)
		r = e->region;
	spin_unlock_irqrestore(&sh->lock, flags);
	return r;
}

int xpm_kmi_set_region(const struct mm_struct *mm, unsigned long start, unsigned long end)
{
	struct xpm_mm_shard *sh;
	struct xpm_mm_entry *e, *fresh = NULL;
	unsigned int bkt;
	unsigned long flags;

	if (!mm)
		return -EINVAL;
	xpm_kmi_ensure_init();
	sh = &g_mm_shards[mm_shard_idx(mm)];
	bkt = mm_bucket_idx(mm);

	fresh = kzalloc(sizeof(*fresh), GFP_KERNEL);
	spin_lock_irqsave(&sh->lock, flags);
	e = find_mm_locked(sh, mm, bkt);
	if (!e) {
		if (!fresh) {
			spin_unlock_irqrestore(&sh->lock, flags);
			return -ENOMEM;
		}
		e = fresh;
		fresh = NULL;
		e->mm = mm;
		hlist_add_head(&e->node, &sh->buckets[bkt]);
	}
	e->region.addr_start = start;
	e->region.addr_end = end;
	spin_unlock_irqrestore(&sh->lock, flags);
	kfree(fresh);
	return 0;
}

struct cs_info xpm_kmi_get_pcs(const struct mm_struct *mm)
{
	struct cs_info c = { 0, 0 };
	struct xpm_mm_shard *sh;
	struct xpm_mm_entry *e;
	unsigned long flags;

	if (!mm || !READ_ONCE(g_store_ready))
		return c;
	sh = &g_mm_shards[mm_shard_idx(mm)];
	spin_lock_irqsave(&sh->lock, flags);
	e = find_mm_locked(sh, mm, mm_bucket_idx(mm));
	if (e)
		c = e->pcs;
	spin_unlock_irqrestore(&sh->lock, flags);
	return c;
}

int xpm_kmi_set_pcs(const struct mm_struct *mm, const struct cs_info *pcs)
{
	struct xpm_mm_shard *sh;
	struct xpm_mm_entry *e, *fresh = NULL;
	unsigned int bkt;
	unsigned long flags;

	if (!mm || !pcs)
		return -EINVAL;
	xpm_kmi_ensure_init();
	sh = &g_mm_shards[mm_shard_idx(mm)];
	bkt = mm_bucket_idx(mm);

	fresh = kzalloc(sizeof(*fresh), GFP_ATOMIC);
	spin_lock_irqsave(&sh->lock, flags);
	e = find_mm_locked(sh, mm, bkt);
	if (!e) {
		if (!fresh) {
			spin_unlock_irqrestore(&sh->lock, flags);
			return -ENOMEM;
		}
		e = fresh;
		fresh = NULL;
		e->mm = mm;
		hlist_add_head(&e->node, &sh->buckets[bkt]);
	}
	e->pcs = *pcs;
	spin_unlock_irqrestore(&sh->lock, flags);
	kfree(fresh);
	return 0;
}

void xpm_kmi_clear_mm(const struct mm_struct *mm)
{
	struct xpm_mm_shard *sh;
	struct xpm_mm_entry *e;
	unsigned long flags;

	if (!mm || !READ_ONCE(g_store_ready))
		return;
	sh = &g_mm_shards[mm_shard_idx(mm)];
	spin_lock_irqsave(&sh->lock, flags);
	e = find_mm_locked(sh, mm, mm_bucket_idx(mm));
	if (e)
		hlist_del(&e->node);
	spin_unlock_irqrestore(&sh->lock, flags);
	kfree(e);
}

static u8 page_get_flags(const struct page *page)
{
	unsigned long pfn;
	struct xpm_page_shard *sh;
	struct xpm_page_entry *e;
	unsigned long flags;
	u8 val = 0;

	if (!page || !READ_ONCE(g_store_ready))
		return 0;
	pfn = page_to_pfn(compound_head((struct page *)page));
	sh = &g_pg_shards[pfn_shard_idx(pfn)];
	if (hlist_empty(&sh->buckets[pfn_bucket_idx(pfn)]))
		return 0;
	spin_lock_irqsave(&sh->lock, flags);
	hlist_for_each_entry(e, &sh->buckets[pfn_bucket_idx(pfn)], node) {
		if (e->pfn == pfn) {
			val = e->flags;
			break;
		}
	}
	spin_unlock_irqrestore(&sh->lock, flags);
	return val;
}

static void page_set_flag(const struct page *page, u8 bit)
{
	unsigned long pfn;
	struct xpm_page_shard *sh;
	struct xpm_page_entry *e, *found = NULL, *fresh = NULL;
	unsigned int bkt;
	unsigned long flags;

	if (!page || !READ_ONCE(g_store_ready))
		return;
	pfn = page_to_pfn(compound_head((struct page *)page));
	sh = &g_pg_shards[pfn_shard_idx(pfn)];
	bkt = pfn_bucket_idx(pfn);
	fresh = kzalloc(sizeof(*fresh), GFP_ATOMIC);
	spin_lock_irqsave(&sh->lock, flags);
	hlist_for_each_entry(e, &sh->buckets[bkt], node) {
		if (e->pfn == pfn) {
			found = e;
			break;
		}
	}
	if (!found && fresh) {
		found = fresh;
		fresh = NULL;
		found->pfn = pfn;
		hlist_add_head(&found->node, &sh->buckets[bkt]);
	}
	if (found)
		found->flags |= bit;
	spin_unlock_irqrestore(&sh->lock, flags);
	kfree(fresh);
}

bool xpm_kmi_page_readonly(const struct page *page)
{
	return (page_get_flags(page) & XPM_PF_RO) != 0;
}

void xpm_kmi_set_page_readonly(const struct page *page)
{
	page_set_flag(page, XPM_PF_RO);
}

bool xpm_kmi_page_writetainted(const struct page *page)
{
	return (page_get_flags(page) & XPM_PF_WT) != 0;
}

void xpm_kmi_set_page_writetainted(const struct page *page)
{
	page_set_flag(page, XPM_PF_WT);
}

void xpm_kmi_clear_page(const struct page *page)
{
	unsigned long pfn;
	struct xpm_page_shard *sh;
	struct xpm_page_entry *e, *found = NULL;
	unsigned int bkt;
	unsigned long flags;

	if (!page || !READ_ONCE(g_store_ready))
		return;
	pfn = page_to_pfn(page);
	sh = &g_pg_shards[pfn_shard_idx(pfn)];
	bkt = pfn_bucket_idx(pfn);
	if (hlist_empty(&sh->buckets[bkt]))
		return;
	spin_lock_irqsave(&sh->lock, flags);
	hlist_for_each_entry(e, &sh->buckets[bkt], node) {
		if (e->pfn == pfn) {
			found = e;
			hlist_del(&e->node);
			break;
		}
	}
	spin_unlock_irqrestore(&sh->lock, flags);
	kfree(found);
}

void xpm_kmi_register_mmap_region_fn(xpm_mmap_region_fn_t fn)
{
	WRITE_ONCE(g_mmap_region_fn, fn);
}

int xpm_kmi_call_mmap_region_fn(struct vm_area_struct *vma)
{
	xpm_mmap_region_fn_t fn = READ_ONCE(g_mmap_region_fn);

	if (fn)
		return fn(vma);
	return 0;
}
"""

CODE_SIGN_H = r"""/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef LINUX_INCLUDE_CODE_SIGN_H
#define LINUX_INCLUDE_CODE_SIGN_H

#include <linux/hck/lite_hck_code_sign.h>

struct code_sign_descriptor {
	__u8 version;
	__u8 hash_algorithm;
	__u8 log_blocksize;
	__u8 salt_size;
	__le32 sig_size;
	__le64 data_size;
	__u8 root_hash[64];
	__u8 salt[32];
	__u32 flags;
	__u32 pgtypeinfo_size;
	__u64 tree_offset;
	__u64 pgtypeinfo_off;
	__u8 __reserved2[119];
	__u8 cs_version;
	__u8 signature[];
};

enum {
	RELEASE_CODE_START = 0x0,
	RELEASE_PLATFORM_CODE,
	RELEASE_AUTHED_CODE,
	RELEASE_DEVELOPER_CODE,
	RELEASE_BLOCK_CODE,
	RELEASE_CODE_END,

	DEBUG_CODE_START = 0x100,
	DEBUG_PLATFORM_CODE,
	DEBUG_AUTHED_CODE,
	DEBUG_DEVELOPER_CODE,
	DEBUG_BLOCK_CODE,
	DEBUG_DEBUG_CODE,
	DEBUG_CODE_END,

	MAY_LOCAL_CODE = 0x201,
};

#define FLAG_INSIDE_TREE	(1 << 0)
#define IS_INSIDE_TREE(desc)	((desc)->flags & FLAG_INSIDE_TREE)

#define CONST_CAST_CODE_SIGN_DESC(desc) ((const struct code_sign_descriptor *)(desc))
#define CAST_CODE_SIGN_DESC(desc) ((struct code_sign_descriptor *)(desc))

static inline u64 get_tree_offset_compact(const void *desc)
{
	return CONST_CAST_CODE_SIGN_DESC(desc)->tree_offset;
}

static inline bool is_inside_tree_compact(const void *_desc)
{
	const struct code_sign_descriptor *desc = CONST_CAST_CODE_SIGN_DESC(_desc);

	return desc->cs_version && IS_INSIDE_TREE(desc);
}

static inline int code_sign_check_descriptor_hook(const struct inode *inode, const void *desc)
{
	int ret = 0;

	CALL_HCK_LITE_HOOK(code_sign_check_descriptor_lhck, inode, desc, &ret);
	return ret;
}

static inline int code_sign_before_measurement_hook(void *desc)
{
	int ret = 0;

	CALL_HCK_LITE_HOOK(code_sign_before_measurement_lhck, desc, &ret);
	return ret;
}

static inline void code_sign_after_measurement_hook(void *desc, int version)
{
	CALL_HCK_LITE_HOOK(code_sign_after_measurement_lhck, desc, version);
}

#endif /* LINUX_INCLUDE_CODE_SIGN_H */
"""

LITE_HCK_CODE_SIGN_H = r"""/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef LITE_HCK_CODE_SIGN_H
#define LITE_HCK_CODE_SIGN_H

#include <linux/xpm_types.h>
#include <linux/hck/lite_vendor_hooks.h>

struct inode;
struct fsverity_info;

#ifndef CONFIG_HCK
#define CALL_HCK_LITE_HOOK(name, args...)
#define REGISTER_HCK_LITE_HOOK(name, probe)
#define REGISTER_HCK_LITE_DATA_HOOK(name, probe, data)
#else
DECLARE_HCK_LITE_HOOK(code_sign_verify_certchain_lhck,
	TP_PROTO(const void *raw_pkcs7, size_t pkcs7_len, struct fsverity_info *vi, int *ret),
	TP_ARGS(raw_pkcs7, pkcs7_len, vi, ret));

DECLARE_HCK_LITE_HOOK(code_sign_check_descriptor_lhck,
	TP_PROTO(const struct inode *inode, const void *desc, int *ret),
	TP_ARGS(inode, desc, ret));

DECLARE_HCK_LITE_HOOK(code_sign_before_measurement_lhck,
	TP_PROTO(void *desc, int *ret),
	TP_ARGS(desc, ret));

DECLARE_HCK_LITE_HOOK(code_sign_after_measurement_lhck,
	TP_PROTO(void *desc, int version),
	TP_ARGS(desc, version));
#endif /* CONFIG_HCK */

#endif /* LITE_HCK_CODE_SIGN_H */
"""

LITE_HCK_XPM_H = r"""/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef _LITE_HCK_XPM_H
#define _LITE_HCK_XPM_H

#include <linux/mm.h>
#include <linux/fs.h>
#include <linux/hck/lite_vendor_hooks.h>

#ifndef CONFIG_HCK
#ifndef CALL_HCK_LITE_HOOK
#define CALL_HCK_LITE_HOOK(name, args...)
#define REGISTER_HCK_LITE_HOOK(name, probe)
#define REGISTER_HCK_LITE_DATA_HOOK(name, probe, data)
#endif
#else
DECLARE_HCK_LITE_HOOK(xpm_delete_cache_node_lhck,
	TP_PROTO(struct inode *file_node),
	TP_ARGS(file_node));

DECLARE_HCK_LITE_HOOK(xpm_region_outer_lhck,
	TP_PROTO(unsigned long addr_start, unsigned long addr_end,
		unsigned long flags, bool *ret),
	TP_ARGS(addr_start, addr_end, flags, ret));

DECLARE_HCK_LITE_HOOK(xpm_get_unmapped_area_lhck,
	TP_PROTO(unsigned long addr, unsigned long len, unsigned long map_flags,
		unsigned long unmapped_flags, unsigned long *ret),
	TP_ARGS(addr, len, map_flags, unmapped_flags, ret));

DECLARE_HCK_LITE_HOOK(xpm_integrity_equal_lhck,
	TP_PROTO(struct page *page, struct page *kpage, bool *ret),
	TP_ARGS(page, kpage, ret));

DECLARE_HCK_LITE_HOOK(xpm_integrity_check_lhck,
	TP_PROTO(struct vm_area_struct *vma, unsigned int vflags,
		unsigned long addr, struct page *page, vm_fault_t *ret),
	TP_ARGS(vma, vflags, addr, page, ret));

DECLARE_HCK_LITE_HOOK(xpm_integrity_validate_lhck,
	TP_PROTO(struct vm_area_struct *vma, unsigned int vflags,
		unsigned long addr, struct page *page, vm_fault_t *ret),
	TP_ARGS(vma, vflags, addr, page, ret));

DECLARE_HCK_LITE_HOOK(xpm_integrity_update_lhck,
	TP_PROTO(struct vm_area_struct *vma, unsigned int vflags,
		struct page *page),
	TP_ARGS(vma, vflags, page));
#endif /* CONFIG_HCK */

#endif /* _LITE_HCK_XPM_H */
"""

XPM_H = r"""/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef _XPM_H
#define _XPM_H

#include <linux/mm.h>
#include <linux/types.h>
#include <linux/printk.h>
#include <linux/xpm_types.h>
#include <linux/xpm_kmi_store.h>
#include <linux/hck/lite_hck_xpm.h>

static inline void xpm_delete_cache_node_hook(struct inode *file_node)
{
	CALL_HCK_LITE_HOOK(xpm_delete_cache_node_lhck, file_node);
}

static inline bool xpm_region_outer_hook(unsigned long addr_start,
	unsigned long addr_end, unsigned long flags)
{
	bool ret = true;
	CALL_HCK_LITE_HOOK(xpm_region_outer_lhck, addr_start, addr_end, flags, &ret);
	return ret;
}

static inline unsigned long xpm_get_unmapped_area_hook(unsigned long addr,
	unsigned long len, unsigned long map_flags, unsigned long unmapped_flags)
{
	unsigned long ret = 0;
	CALL_HCK_LITE_HOOK(xpm_get_unmapped_area_lhck, addr, len, map_flags, unmapped_flags, &ret);
	return ret;
}

static inline vm_fault_t xpm_integrity_check_hook(struct vm_area_struct *vma,
	unsigned int vflags, unsigned long addr, struct page *page)
{
	vm_fault_t ret = 0;
	CALL_HCK_LITE_HOOK(xpm_integrity_check_lhck, vma, vflags, addr, page, &ret);
	return ret;
}

static inline vm_fault_t xpm_integrity_validate_hook(struct vm_area_struct *vma,
	unsigned int vflags, unsigned long addr, struct page *page)
{
	vm_fault_t ret = 0;
	CALL_HCK_LITE_HOOK(xpm_integrity_validate_lhck, vma, vflags, addr, page, &ret);
	return ret;
}

static inline void xpm_integrity_update_hook(struct vm_area_struct *vma,
	unsigned int vflags, struct page *page)
{
	CALL_HCK_LITE_HOOK(xpm_integrity_update_lhck, vma, vflags, page);
}

static inline bool xpm_integrity_check_one_page_merge(struct page *page, struct page *kpage)
{
	bool ret = true;
	CALL_HCK_LITE_HOOK(xpm_integrity_equal_lhck, page, kpage, &ret);
	return ret;
}

#endif /* _XPM_H */
"""

HCK_KCONFIG = r"""menu "OpenHarmony Common Kernel Support"

config HCK
	bool "OpenHarmony Common Kernel"
	default n

config HCK_VENDOR_HOOKS
	bool "OpenHarmony Lite Vendor Hooks"
	depends on HCK
	default n

endmenu
"""

HCK_MAKEFILE = "obj-$(CONFIG_HCK_VENDOR_HOOKS) += vendor_hooks.o\n"

HCK_VENDOR_HOOKS_C = r"""// SPDX-License-Identifier: GPL-2.0-only
#define CREATE_LITE_VENDOR_HOOK
#include <linux/hck/lite_hck_xpm.h>
#include <linux/hck/lite_hck_code_sign.h>
"""


def _sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _replace_once(path: Path, old: str, new: str, marker: str) -> str:
    txt = path.read_text(encoding="utf-8")
    if marker in txt:
        return "already_applied"
    if old not in txt:
        raise RuntimeError(f"Anchor not found in {path}: {old[:100]!r}")
    path.write_text(txt.replace(old, new, 1), encoding="utf-8")
    return "applied"


def _write_if_changed(path: Path, content: str) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and path.read_text(encoding="utf-8") == content:
        return "already_applied"
    path.write_text(content, encoding="utf-8")
    return "written"


def stage_headers_and_hck(kdir: Path) -> dict[str, str]:
    res = {}
    files = {
        "include/linux/hck/lite_vendor_hooks.h": LITE_VENDOR_HOOKS_H,
        "include/linux/hck/lite_hck_code_sign.h": LITE_HCK_CODE_SIGN_H,
        "include/linux/hck/lite_hck_xpm.h": LITE_HCK_XPM_H,
        "include/linux/xpm_types.h": XPM_TYPES_H,
        "include/linux/xpm_kmi_store.h": XPM_KMI_STORE_H,
        "include/linux/code_sign.h": CODE_SIGN_H,
        "include/linux/xpm.h": XPM_H,
        "drivers/hck/Kconfig": HCK_KCONFIG,
        "drivers/hck/Makefile": HCK_MAKEFILE,
        "drivers/hck/vendor_hooks.c": HCK_VENDOR_HOOKS_C,
    }
    for rel, body in files.items():
        res[rel] = _write_if_changed(kdir / rel, body)

    check_sh = kdir / "scripts/ohos-check-dir.sh"
    res["scripts/ohos-check-dir.sh"] = _write_if_changed(check_sh, "#!/bin/sh\n[ -d \"$1\" ]\n")
    os.chmod(check_sh, 0o755)

    res["drivers/Kconfig"] = _replace_once(
        kdir / "drivers/Kconfig",
        "endmenu\n",
        'source "drivers/hck/Kconfig"\n\nendmenu\n',
        'source "drivers/hck/Kconfig"',
    )
    res["drivers/Makefile"] = _replace_once(
        kdir / "drivers/Makefile",
        "obj-y\t\t\t\t+= base/ block/ misc/ mfd/ nfc/\n",
        "obj-y\t\t\t\t+= base/ block/ misc/ mfd/ nfc/\nobj-$(CONFIG_HCK)\t\t+= hck/\n",
        "obj-$(CONFIG_HCK)",
    )
    return res


def patch_fsverity_and_f2fs(kdir: Path) -> dict[str, str]:
    res = {}

    # 1. include/uapi/linux/fsverity.h (additive only, 0 existing struct changes)
    uapi_h = kdir / "include/uapi/linux/fsverity.h"
    res["uapi_fsverity"] = _replace_once(
        uapi_h,
        "#endif /* _UAPI_LINUX_FSVERITY_H */",
        """struct code_sign_enable_arg {
	__u32 version;
	__u32 hash_algorithm;
	__u32 block_size;
	__u32 salt_size;
	__u64 salt_ptr;
	__u32 sig_size;
	__u32 __reserved1;
	__u64 sig_ptr;
	__u64 __reserved2[5];
	__u32 __reserved3;
	__u32 pgtypeinfo_size;
	__u64 pgtypeinfo_off;
	__u64 tree_offset;
	__u64 root_hash_ptr;
	__u64 data_size;
	__u32 flags;
	__u32 cs_version;
};

#define FS_IOC_ENABLE_CODE_SIGN _IOW('f', 200, struct code_sign_enable_arg)

#endif /* _UAPI_LINUX_FSVERITY_H */""",
        "FS_IOC_ENABLE_CODE_SIGN",
    )

    # 2. include/linux/fsverity.h (additive prototypes only)
    fsver_h = kdir / "include/linux/fsverity.h"
    res["linux_fsverity"] = _replace_once(
        fsver_h,
        "#endif\t/* _LINUX_FSVERITY_H */",
        """#ifdef CONFIG_SECURITY_CODE_SIGN
int fsverity_ioctl_enable_code_sign(struct file *filp, const void __user *uarg);
int fsverity_get_cert_type(const struct inode *inode);
#else
static inline int fsverity_ioctl_enable_code_sign(struct file *filp, const void __user *uarg)
{
	return -EOPNOTSUPP;
}
static inline int fsverity_get_cert_type(const struct inode *inode)
{
	return 0;
}
#endif

#endif\t/* _LINUX_FSVERITY_H */""",
        "fsverity_ioctl_enable_code_sign",
    )

    # 3. fs/verity/fsverity_private.h (internal only)
    priv = kdir / "fs/verity/fsverity_private.h"
    res["priv_prfmt"] = _replace_once(
        priv,
        '#define pr_fmt(fmt) "fs-verity: " fmt\n',
        '#undef pr_fmt\n#define pr_fmt(fmt) "fs-verity: " fmt\n',
        "#undef pr_fmt",
    )
    res["priv_inc"] = _replace_once(
        priv,
        "#include <linux/fsverity.h>\n",
        "#include <linux/fsverity.h>\n#include <linux/code_sign.h>\n#include <linux/xpm_types.h>\n",
        "#include <linux/code_sign.h>",
    )
    res["priv_vi"] = _replace_once(
        priv,
        "\tspinlock_t hash_page_init_lock;\n};\n",
        "\tspinlock_t hash_page_init_lock;\n#ifdef CONFIG_SECURITY_CODE_SIGN\n"
        "\tstruct cs_info fcs_info;\n\tu64 verified_data_size;\n\tint cert_type;\n#endif\n};\n",
        "verified_data_size",
    )
    res["priv_algs"] = _replace_once(
        priv,
        "extern struct fsverity_hash_alg fsverity_hash_algs[];\n",
        "extern struct fsverity_hash_alg fsverity_hash_algs[];\nextern const int g_fsverity_hash_algs_num;\n",
        "g_fsverity_hash_algs_num",
    )
    res["priv_init_params"] = _replace_once(
        priv,
        "int fsverity_init_merkle_tree_params(struct merkle_tree_params *params,\n"
        "\t\t\t\t     const struct inode *inode,\n"
        "\t\t\t\t     unsigned int hash_algorithm,\n"
        "\t\t\t\t     unsigned int log_blocksize,\n"
        "\t\t\t\t     const u8 *salt, size_t salt_size);\n",
        "int fsverity_init_merkle_tree_params(struct merkle_tree_params *params,\n"
        "\t\t\t\t     const struct inode *inode,\n"
        "\t\t\t\t     unsigned int hash_algorithm,\n"
        "\t\t\t\t     unsigned int log_blocksize,\n"
        "\t\t\t\t     const u8 *salt, size_t salt_size,\n"
        "\t\t\t\t     u64 data_size);\n"
        "int fsverity_enable_with_descriptor(struct file *filp, void *_desc, size_t desc_size);\n"
        "u64 fsverity_get_verified_data_size(const struct inode *inode);\n",
        "fsverity_enable_with_descriptor",
    )
    res["priv_verify_sig"] = _replace_once(
        priv,
        "int fsverity_verify_signature(const struct fsverity_info *vi,\n",
        "int fsverity_verify_signature(struct fsverity_info *vi,\n",
        "int fsverity_verify_signature(struct fsverity_info *vi,",
    )
    # Also update fallback stub in fsverity_private.h if present
    txt_priv = priv.read_text(encoding="utf-8")
    if "static inline int fsverity_verify_signature(const struct fsverity_info *vi," in txt_priv:
        priv.write_text(
            txt_priv.replace(
                "static inline int fsverity_verify_signature(const struct fsverity_info *vi,",
                "static inline int fsverity_verify_signature(struct fsverity_info *vi,",
                1,
            ),
            encoding="utf-8",
        )

    # 4. fs/verity/hash_algs.c
    res["hash_algs"] = _replace_once(
        kdir / "fs/verity/hash_algs.c",
        "static DEFINE_MUTEX(fsverity_hash_alg_init_mutex);\n",
        "const int g_fsverity_hash_algs_num = ARRAY_SIZE(fsverity_hash_algs);\n\n"
        "static DEFINE_MUTEX(fsverity_hash_alg_init_mutex);\n",
        "g_fsverity_hash_algs_num",
    )

    # 5. fs/verity/open.c (data_size arg + CodeSign hooks + ADR-001-V12 cold-reload fix!)
    vo = kdir / "fs/verity/open.c"
    res["open_params_sig"] = _replace_once(
        vo,
        "int fsverity_init_merkle_tree_params(struct merkle_tree_params *params,\n"
        "\t\t\t\t     const struct inode *inode,\n"
        "\t\t\t\t     unsigned int hash_algorithm,\n"
        "\t\t\t\t     unsigned int log_blocksize,\n"
        "\t\t\t\t     const u8 *salt, size_t salt_size)\n",
        "int fsverity_init_merkle_tree_params(struct merkle_tree_params *params,\n"
        "\t\t\t\t     const struct inode *inode,\n"
        "\t\t\t\t     unsigned int hash_algorithm,\n"
        "\t\t\t\t     unsigned int log_blocksize,\n"
        "\t\t\t\t     const u8 *salt, size_t salt_size,\n"
        "\t\t\t\t     u64 data_size)\n",
        "u64 data_size)",
    )
    res["open_params_blocks"] = _replace_once(
        vo,
        "\tblocks = ((u64)inode->i_size + params->block_size - 1) >> log_blocksize;\n",
        "\tblocks = (data_size + params->block_size - 1) >> log_blocksize;\n",
        "blocks = (data_size + params->block_size - 1)",
    )
    res["open_digest"] = _replace_once(
        vo,
        "\t__le32 sig_size = desc->sig_size;\n"
        "\tint err;\n\n"
        "\tdesc->sig_size = 0;\n"
        "\terr = fsverity_hash_buffer(hash_alg, desc, sizeof(*desc), file_digest);\n"
        "\tdesc->sig_size = sig_size;\n",
        "\t__le32 sig_size = desc->sig_size;\n"
        "\tint err, cs_version;\n\n"
        "\tcs_version = code_sign_before_measurement_hook(desc);\n"
        "\tdesc->sig_size = 0;\n"
        "\terr = fsverity_hash_buffer(hash_alg, desc, sizeof(*desc), file_digest);\n"
        "\tdesc->sig_size = sig_size;\n"
        "\tcode_sign_after_measurement_hook(desc, cs_version);\n",
        "code_sign_before_measurement_hook",
    )
    res["open_create_info"] = _replace_once(
        vo,
        "\tvi = kmem_cache_zalloc(fsverity_info_cachep, GFP_KERNEL);\n"
        "\tif (!vi)\n"
        "\t\treturn ERR_PTR(-ENOMEM);\n"
        "\tvi->inode = inode;\n\n"
        "\terr = fsverity_init_merkle_tree_params(&vi->tree_params, inode,\n"
        "\t\t\t\t\t       desc->hash_algorithm,\n"
        "\t\t\t\t\t       desc->log_blocksize,\n"
        "\t\t\t\t\t       desc->salt, desc->salt_size);\n",
        "\terr = code_sign_check_descriptor_hook(inode, desc);\n"
        "\tif (err < 0) {\n"
        '\t\tfsverity_err(inode, "Invalid code sign descriptor.");\n'
        "\t\treturn ERR_PTR(err);\n"
        "\t}\n"
        "\tvi = kmem_cache_zalloc(fsverity_info_cachep, GFP_KERNEL);\n"
        "\tif (!vi)\n"
        "\t\treturn ERR_PTR(-ENOMEM);\n"
        "\tvi->inode = inode;\n\n"
        "\terr = fsverity_init_merkle_tree_params(&vi->tree_params, inode,\n"
        "\t\t\t\t\t       desc->hash_algorithm,\n"
        "\t\t\t\t\t       desc->log_blocksize,\n"
        "\t\t\t\t\t       desc->salt, desc->salt_size,\n"
        "\t\t\t\t\t       le64_to_cpu(desc->data_size));\n",
        "le64_to_cpu(desc->data_size));",
    )
    res["open_verified_size"] = _replace_once(
        vo,
        "\terr = fsverity_verify_signature(vi, desc->signature,\n",
        "#ifdef CONFIG_SECURITY_CODE_SIGN\n"
        "\tvi->verified_data_size = le64_to_cpu(desc->data_size);\n"
        "#endif\n"
        "\terr = fsverity_verify_signature(vi, desc->signature,\n",
        "vi->verified_data_size",
    )
    # ADR-001-V12 surgical fix in validate_fsverity_descriptor()!
    res["open_v12_validate"] = _replace_once(
        vo,
        "\tif (desc->version != 1) {\n"
        '\t\tfsverity_err(inode, "Unrecognized descriptor version: %u",\n'
        "\t\t\t     desc->version);\n"
        "\t\treturn false;\n"
        "\t}\n\n"
        "\tif (memchr_inv(desc->__reserved, 0, sizeof(desc->__reserved))) {\n"
        '\t\tfsverity_err(inode, "Reserved bits set in descriptor");\n'
        "\t\treturn false;\n"
        "\t}\n",
        "\tif (desc->version != 1) {\n"
        '\t\tfsverity_err(inode, "Unrecognized descriptor version: %u",\n'
        "\t\t\t     desc->version);\n"
        "\t\treturn false;\n"
        "\t}\n\n"
        "#ifdef CONFIG_SECURITY_CODE_SIGN\n"
        "\t{\n"
        "\t\tconst struct code_sign_descriptor *cs_desc =\n"
        "\t\t\tCONST_CAST_CODE_SIGN_DESC(desc);\n\n"
        "\t\tif (cs_desc->cs_version != 0) {\n"
        "\t\t\tint cs_err;\n\n"
        "\t\t\tif (memchr_inv(cs_desc->__reserved2, 0,\n"
        "\t\t\t\t       sizeof(cs_desc->__reserved2))) {\n"
        '\t\t\t\tfsverity_err(inode,\n'
        '\t\t\t\t\t     "Reserved bits set in code sign descriptor");\n'
        "\t\t\t\treturn false;\n"
        "\t\t\t}\n"
        "\t\t\tif (desc->salt_size > sizeof(desc->salt)) {\n"
        '\t\t\t\tfsverity_err(inode, "Invalid salt_size: %u", desc->salt_size);\n'
        "\t\t\t\treturn false;\n"
        "\t\t\t}\n"
        "\t\t\tcs_err = code_sign_check_descriptor_hook(inode, desc);\n"
        "\t\t\tif (cs_err != 1) {\n"
        '\t\t\t\tfsverity_err(inode, "Invalid code sign descriptor on reload: %d", cs_err);\n'
        "\t\t\t\treturn false;\n"
        "\t\t\t}\n"
        "\t\t\tif (le32_to_cpu(desc->sig_size) > desc_size - sizeof(*desc)) {\n"
        '\t\t\t\tfsverity_err(inode, "Signature overflows verity descriptor");\n'
        "\t\t\t\treturn false;\n"
        "\t\t\t}\n"
        "\t\t\treturn true;\n"
        "\t\t}\n"
        "\t}\n"
        "#endif\n\n"
        "\tif (memchr_inv(desc->__reserved, 0, sizeof(desc->__reserved))) {\n"
        '\t\tfsverity_err(inode, "Reserved bits set in descriptor");\n'
        "\t\treturn false;\n"
        "\t}\n",
        "Reserved bits set in code sign descriptor",
    )

    # 6. fs/verity/signature.c (keep __fsverity_verify_signature KMI-exact!)
    vs = kdir / "fs/verity/signature.c"
    res["sig_inc"] = _replace_once(
        vs,
        "#include <linux/verification.h>\n",
        "#include <linux/verification.h>\n#include <linux/hck/lite_hck_code_sign.h>\n",
        "lite_hck_code_sign.h",
    )
    res["sig_helpers"] = _replace_once(
        vs,
        "int fsverity_verify_signature(const struct fsverity_info *vi,\n"
        "\t\t\t      const u8 *signature, size_t sig_size)\n"
        "{\n"
        "\tunsigned int digest_algorithm =\n"
        "\t\tvi->tree_params.hash_alg - fsverity_hash_algs;\n\n"
        "\treturn __fsverity_verify_signature(vi->inode, signature, sig_size,\n"
        "\t\t\t\t\t   vi->file_digest, digest_algorithm);\n"
        "}\n",
        "#ifdef CONFIG_SECURITY_CODE_SIGN\n"
        "static void fsverity_set_cert_type(struct fsverity_info *vi, int cert_type)\n"
        "{\n"
        "\tvi->cert_type = cert_type;\n"
        "}\n"
        "int fsverity_get_cert_type(const struct inode *inode)\n"
        "{\n"
        "\tconst struct fsverity_info *vi = fsverity_get_info(inode);\n"
        "\treturn vi ? vi->cert_type : 0;\n"
        "}\n"
        "#else\n"
        "static inline void fsverity_set_cert_type(struct fsverity_info *vi, int cert_type) {}\n"
        "#endif\n\n"
        "static inline int fsverity_verify_certchain(struct fsverity_info *vi,\n"
        "\t\t\t\t\t    const void *raw_pkcs7, size_t pkcs7_len)\n"
        "{\n"
        "\tint ret = 0;\n"
        "\tCALL_HCK_LITE_HOOK(code_sign_verify_certchain_lhck, raw_pkcs7, pkcs7_len, vi, &ret);\n"
        "\tif (ret > 0) {\n"
        "\t\tfsverity_set_cert_type(vi, ret);\n"
        "\t\tret = 0;\n"
        "\t}\n"
        "\treturn ret;\n"
        "}\n\n"
        "int fsverity_verify_signature(struct fsverity_info *vi,\n"
        "\t\t\t      const u8 *signature, size_t sig_size)\n"
        "{\n"
        "\tunsigned int digest_algorithm =\n"
        "\t\tvi->tree_params.hash_alg - fsverity_hash_algs;\n\n"
        "\tif (sig_size > 0 && fsverity_keyring->keys.nr_leaves_on_tree != 0) {\n"
        "\t\tint err = fsverity_verify_certchain(vi, signature, sig_size);\n"
        "\t\tif (err) {\n"
        '\t\t\tfsverity_err(vi->inode, "verify cert chain failed, err = %d", err);\n'
        "\t\t\treturn err;\n"
        "\t\t}\n"
        "\t}\n\n"
        "\treturn __fsverity_verify_signature(vi->inode, signature, sig_size,\n"
        "\t\t\t\t\t   vi->file_digest, digest_algorithm);\n"
        "}\n",
        "fsverity_verify_certchain",
    )

    # 7. fs/verity/enable.c (split enable_verity -> fsverity_enable_with_descriptor + CodeSign ioctl)
    ve = kdir / "fs/verity/enable.c"
    res["en_decls"] = _replace_once(
        ve,
        "static int enable_verity(struct file *filp,\n",
        "#ifdef CONFIG_SECURITY_CODE_SIGN\n"
        "static int code_sign_init_descriptor(struct inode *inode,\n"
        "\tconst struct fsverity_enable_arg *_arg, struct fsverity_descriptor *_desc);\n"
        "static int code_sign_copy_merkle_tree(struct file *filp, const void *_desc,\n"
        "\tconst struct merkle_tree_params *params);\n"
        "#else\n"
        "static inline int code_sign_init_descriptor(struct inode *inode,\n"
        "\tconst struct fsverity_enable_arg *_arg, struct fsverity_descriptor *_desc) { return 0; }\n"
        "static inline int code_sign_copy_merkle_tree(struct file *filp, const void *_desc,\n"
        "\tconst struct merkle_tree_params *params) { return 0; }\n"
        "#endif\n\n"
        "static int enable_verity(struct file *filp,\n",
        "code_sign_init_descriptor",
    )
    res["en_split"] = _replace_once(
        ve,
        "\tdesc->data_size = cpu_to_le64(inode->i_size);\n\n"
        "\t/* Prepare the Merkle tree parameters */\n"
        "\terr = fsverity_init_merkle_tree_params(&params, inode,\n"
        "\t\t\t\t\t       arg->hash_algorithm,\n"
        "\t\t\t\t\t       desc->log_blocksize,\n"
        "\t\t\t\t\t       desc->salt, desc->salt_size);\n"
        "\tif (err)\n"
        "\t\tgoto out;\n\n"
        "\t/*\n"
        "\t * Start enabling verity on this file, serialized by the inode lock.\n"
        "\t * Fail if verity is already enabled or is already being enabled.\n"
        "\t */\n"
        "\tinode_lock(inode);\n"
        "\tif (IS_VERITY(inode))\n"
        "\t\terr = -EEXIST;\n"
        "\telse\n"
        "\t\terr = vops->begin_enable_verity(filp);\n"
        "\tinode_unlock(inode);\n"
        "\tif (err)\n"
        "\t\tgoto out;\n\n"
        "\t/*\n"
        "\t * Build the Merkle tree.  Don't hold the inode lock during this, since\n"
        "\t * on huge files this may take a very long time and we don't want to\n"
        "\t * force unrelated syscalls like chown() to block forever.  We don't\n"
        "\t * need the inode lock here because deny_write_access() already prevents\n"
        "\t * the file from being written to or truncated, and we still serialize\n"
        "\t * ->begin_enable_verity() and ->end_enable_verity() using the inode\n"
        "\t * lock and only allow one process to be here at a time on a given file.\n"
        "\t */\n"
        "\tBUILD_BUG_ON(sizeof(desc->root_hash) < FS_VERITY_MAX_DIGEST_SIZE);\n"
        "\terr = build_merkle_tree(filp, &params, desc->root_hash);\n"
        "\tif (err) {\n"
        '\t\tfsverity_err(inode, "Error %d building Merkle tree", err);\n'
        "\t\tgoto rollback;\n"
        "\t}\n\n"
        "\t/*\n"
        "\t * Create the fsverity_info.  Don't bother trying to save work by\n"
        "\t * reusing the merkle_tree_params from above.  Instead, just create the\n"
        "\t * fsverity_info from the fsverity_descriptor as if it were just loaded\n"
        "\t * from disk.  This is simpler, and it serves as an extra check that the\n"
        "\t * metadata we're writing is valid before actually enabling verity.\n"
        "\t */\n"
        "\tvi = fsverity_create_info(inode, desc);\n"
        "\tif (IS_ERR(vi)) {\n"
        "\t\terr = PTR_ERR(vi);\n"
        "\t\tgoto rollback;\n"
        "\t}\n\n"
        "\t/*\n"
        "\t * Tell the filesystem to finish enabling verity on the file.\n"
        "\t * Serialized with ->begin_enable_verity() by the inode lock.\n"
        "\t */\n"
        "\tinode_lock(inode);\n"
        "\terr = vops->end_enable_verity(filp, desc, desc_size, params.tree_size);\n"
        "\tinode_unlock(inode);\n"
        "\tif (err) {\n"
        '\t\tfsverity_err(inode, "%ps() failed with err %d",\n'
        "\t\t\t     vops->end_enable_verity, err);\n"
        "\t\tfsverity_free_info(vi);\n"
        "\t} else if (WARN_ON(!IS_VERITY(inode))) {\n"
        "\t\terr = -EINVAL;\n"
        "\t\tfsverity_free_info(vi);\n"
        "\t} else {\n"
        "\t\t/* Successfully enabled verity */\n\n"
        "\t\t/*\n"
        "\t\t * Readers can start using ->i_verity_info immediately, so it\n"
        "\t\t * can't be rolled back once set.  So don't set it until just\n"
        "\t\t * after the filesystem has successfully enabled verity.\n"
        "\t\t */\n"
        "\t\tfsverity_set_info(inode, vi);\n"
        "\t}\n"
        "out:\n"
        "\tkfree(params.hashstate);\n"
        "\tkfree(desc);\n"
        "\treturn err;\n\n"
        "rollback:\n"
        "\tinode_lock(inode);\n"
        "\t(void)vops->end_enable_verity(filp, NULL, 0, params.tree_size);\n"
        "\tinode_unlock(inode);\n"
        "\tgoto out;\n"
        "}\n",
        "\tdesc->data_size = cpu_to_le64(inode->i_size);\n"
        "\terr = code_sign_init_descriptor(inode, arg, desc);\n"
        "\tif (err) {\n"
        '\t\tfsverity_err(inode, "Init code sign descriptor err: %d", err);\n'
        "\t\tgoto out;\n"
        "\t}\n"
        "\terr = fsverity_enable_with_descriptor(filp, (void *)desc, desc_size);\n"
        "out:\n"
        "\tkfree(desc);\n"
        "\treturn err;\n"
        "}\n\n"
        "int fsverity_enable_with_descriptor(struct file *filp, void *_desc, size_t desc_size)\n"
        "{\n"
        "\tstruct inode *inode = file_inode(filp);\n"
        "\tconst struct fsverity_operations *vops = inode->i_sb->s_vop;\n"
        "\tstruct merkle_tree_params params = { };\n"
        "\tstruct fsverity_descriptor *desc = (struct fsverity_descriptor *)_desc;\n"
        "\tstruct fsverity_info *vi;\n"
        "\tint err;\n\n"
        "\tif (!vops)\n"
        "\t\treturn -ENOTTY;\n\n"
        "\terr = fsverity_init_merkle_tree_params(&params, inode,\n"
        "\t\t\t\t\t       desc->hash_algorithm,\n"
        "\t\t\t\t\t       desc->log_blocksize,\n"
        "\t\t\t\t\t       desc->salt, desc->salt_size,\n"
        "\t\t\t\t\t       le64_to_cpu(desc->data_size));\n"
        "\tif (err)\n"
        "\t\tgoto out;\n\n"
        "\tinode_lock(inode);\n"
        "\tif (IS_VERITY(inode))\n"
        "\t\terr = -EEXIST;\n"
        "\telse\n"
        "\t\terr = vops->begin_enable_verity(filp);\n"
        "\tinode_unlock(inode);\n"
        "\tif (err)\n"
        "\t\tgoto out;\n\n"
        "\terr = code_sign_copy_merkle_tree(filp, _desc, &params);\n"
        "\tif (err < 0) {\n"
        '\t\tfsverity_err(inode, "Error %d copying Merkle tree", err);\n'
        "\t\tgoto rollback;\n"
        "\t} else if (err == 1) {\n"
        "\t\tgoto skip_build;\n"
        "\t}\n\n"
        "\terr = build_merkle_tree(filp, &params, desc->root_hash);\n"
        "\tif (err) {\n"
        '\t\tfsverity_err(inode, "Error %d building Merkle tree", err);\n'
        "\t\tgoto rollback;\n"
        "\t}\n\n"
        "skip_build:\n"
        "\tvi = fsverity_create_info(inode, desc);\n"
        "\tif (IS_ERR(vi)) {\n"
        "\t\terr = PTR_ERR(vi);\n"
        "\t\tgoto rollback;\n"
        "\t}\n\n"
        "\tinode_lock(inode);\n"
        "\terr = vops->end_enable_verity(filp, desc, desc_size, params.tree_size);\n"
        "\tinode_unlock(inode);\n"
        "\tif (err) {\n"
        '\t\tfsverity_err(inode, "%ps() failed with err %d", vops->end_enable_verity, err);\n'
        "\t\tfsverity_free_info(vi);\n"
        "\t} else if (WARN_ON(!IS_VERITY(inode))) {\n"
        "\t\terr = -EINVAL;\n"
        "\t\tfsverity_free_info(vi);\n"
        "\t} else {\n"
        "\t\tfsverity_set_info(inode, vi);\n"
        "\t}\n"
        "out:\n"
        "\tkfree(params.hashstate);\n"
        "\treturn err;\n\n"
        "rollback:\n"
        "\tinode_lock(inode);\n"
        "\t(void)vops->end_enable_verity(filp, NULL, 0, params.tree_size);\n"
        "\tinode_unlock(inode);\n"
        "\tgoto out;\n"
        "}\n",
        "int fsverity_enable_with_descriptor(",
    )
    # Clean unused locals inside enable_verity() after splitting
    ve_txt = ve.read_text(encoding="utf-8")
    for unused_line in (
        "\tconst struct fsverity_operations *vops = inode->i_sb->s_vop;\n",
        "\tstruct merkle_tree_params params = { };\n",
        "\tstruct fsverity_info *vi;\n",
    ):
        # Remove only the first occurrence (inside enable_verity, before fsverity_enable_with_descriptor)
        split_pos = ve_txt.find("int fsverity_enable_with_descriptor(")
        head, tail = ve_txt[:split_pos], ve_txt[split_pos:]
        head = head.replace(unused_line, "", 1)
        ve_txt = head + tail
    ve.write_text(ve_txt, encoding="utf-8")

    # Append check_file_and_enable_verity + code_sign_copy_merkle_tree + code_sign_init_descriptor + fsverity_ioctl_enable_code_sign
    res["en_ioctl"] = _replace_once(
        ve,
        "\terr = file_permission(filp, MAY_WRITE);\n",
        "\treturn check_file_and_enable_verity(filp, &arg);\n}\n"
        "static int check_file_and_enable_verity(struct file *filp,\n"
        "\t\t\t\t\tconst struct fsverity_enable_arg *arg_ptr)\n"
        "{\n"
        "\tstruct inode *inode = file_inode(filp);\n"
        "\tstruct fsverity_enable_arg arg = *arg_ptr;\n"
        "\tint err;\n"
        "\terr = file_permission(filp, MAY_WRITE);\n",
        "check_file_and_enable_verity(",
    )
    # Add forward declaration & move EXPORT_SYMBOL_GPL(fsverity_ioctl_enable) cleanly; append CodeSign funcs
    ve_txt = ve.read_text(encoding="utf-8")
    if "static int check_file_and_enable_verity(" in ve_txt and "/* forward decl */" not in ve_txt:
        ve_txt = ve_txt.replace(
            "int fsverity_ioctl_enable(struct file *filp, const void __user *uarg)\n",
            "/* forward decl */\n"
            "static int check_file_and_enable_verity(struct file *filp,\n"
            "\t\t\t\t\tconst struct fsverity_enable_arg *arg_ptr);\n\n"
            "int fsverity_ioctl_enable(struct file *filp, const void __user *uarg)\n",
            1,
        )
        # Fix the unused `int err;` in fsverity_ioctl_enable after splitting
        ve_txt = ve_txt.replace(
            "\tstruct inode *inode = file_inode(filp);\n\tstruct fsverity_enable_arg arg;\n\tint err;\n",
            "\tstruct fsverity_enable_arg arg;\n",
            1,
        )
        # Ensure check_file_and_enable_verity calls enable_verity(filp, arg_ptr) so code_sign_enable_arg extra fields survive!
        ve_txt = ve_txt.replace(
            "\terr = enable_verity(filp, &arg);\n",
            "\terr = enable_verity(filp, arg_ptr);\n",
            1,
        )
        # Fix unused `arg` in check_file_and_enable_verity
        ve_txt = ve_txt.replace(
            "\tstruct fsverity_enable_arg arg = *arg_ptr;\n",
            "",
            1,
        )
        ve_txt += r"""
#ifdef CONFIG_SECURITY_CODE_SIGN
static int code_sign_copy_merkle_tree(struct file *filp,
				      const void *_desc,
				      const struct merkle_tree_params *params)
{
	struct inode *inode = file_inode(filp);
	void *buf = NULL;
	int err = -ENOMEM;
	u64 offset;
	u64 tree_offset;

	if (!is_inside_tree_compact(_desc))
		return 0;

	tree_offset = get_tree_offset_compact(_desc);
	if (inode->i_size < tree_offset + params->tree_size) {
		fsverity_err(inode, "File is too small to contain Merkle tree.");
		return -EFAULT;
	}

	buf = kzalloc(params->block_size, GFP_KERNEL);
	if (!buf)
		goto out;

	for (offset = tree_offset; offset < tree_offset + params->tree_size;
	     offset += params->block_size) {
		ssize_t bytes_read;
		loff_t pos = offset;

		bytes_read = __kernel_read(filp, buf, params->block_size, &pos);
		if (bytes_read < 0) {
			err = bytes_read;
			goto out;
		}
		if (bytes_read != params->block_size) {
			err = -EINVAL;
			goto out;
		}
		err = write_merkle_tree_block(inode, buf,
					      (offset - tree_offset) / params->block_size,
					      params);
		if (err)
			goto out;
	}
	err = 1;
out:
	kfree(buf);
	return err;
}

static int code_sign_init_descriptor(struct inode *inode,
				     const struct fsverity_enable_arg *_arg,
				     struct fsverity_descriptor *_desc)
{
	struct code_sign_descriptor *desc = CAST_CODE_SIGN_DESC(_desc);
	const struct code_sign_enable_arg *arg = (const struct code_sign_enable_arg *)_arg;
	int algo_index;

	if (!arg->cs_version)
		return 0;

	desc->flags = cpu_to_le32(arg->flags);
	desc->data_size = cpu_to_le64(arg->data_size);
	desc->tree_offset = cpu_to_le64(arg->tree_offset);
	desc->cs_version = arg->cs_version;
	desc->pgtypeinfo_size = cpu_to_le32(arg->pgtypeinfo_size);
	desc->pgtypeinfo_off = cpu_to_le64(arg->pgtypeinfo_off);

	if (!IS_INSIDE_TREE(desc))
		return 0;

	algo_index = desc->hash_algorithm;
	if (algo_index >= g_fsverity_hash_algs_num ||
	    !fsverity_hash_algs[algo_index].name) {
		fsverity_err(inode, "Unknown hash algorithm: %u", algo_index);
		return -EINVAL;
	}
	if (copy_from_user(desc->root_hash, u64_to_user_ptr(arg->root_hash_ptr),
			   fsverity_hash_algs[algo_index].digest_size))
		return -EFAULT;
	return 0;
}

int fsverity_ioctl_enable_code_sign(struct file *filp, const void __user *uarg)
{
	struct inode *inode = file_inode(filp);
	struct code_sign_enable_arg arg;

	if (copy_from_user(&arg, uarg, sizeof(arg)))
		return -EFAULT;
	if (arg.version != 1)
		return -EINVAL;
	if (arg.__reserved1 || memchr_inv(arg.__reserved2, 0, sizeof(arg.__reserved2)) || arg.__reserved3)
		return -EINVAL;
	if (arg.data_size > inode->i_size)
		return -EINVAL;
	if (!is_power_of_2(arg.block_size))
		return -EINVAL;
	if (arg.tree_offset % arg.block_size != 0)
		return -EINVAL;
	if (arg.salt_size > sizeof_field(struct code_sign_descriptor, salt))
		return -EMSGSIZE;
	if (arg.sig_size > FS_VERITY_MAX_SIGNATURE_SIZE)
		return -EMSGSIZE;
	if (arg.pgtypeinfo_off > arg.data_size - arg.pgtypeinfo_size / 8)
		return -EINVAL;

	return check_file_and_enable_verity(filp, (const struct fsverity_enable_arg *)&arg);
}
#endif /* CONFIG_SECURITY_CODE_SIGN */
"""
        # Move EXPORT_SYMBOL_GPL(fsverity_ioctl_enable); right after fsverity_ioctl_enable()
        ve_txt = ve_txt.replace("EXPORT_SYMBOL_GPL(fsverity_ioctl_enable);\n", "")
        ve_txt = ve_txt.replace(
            "\treturn check_file_and_enable_verity(filp, &arg);\n}\n",
            "\treturn check_file_and_enable_verity(filp, &arg);\n}\nEXPORT_SYMBOL_GPL(fsverity_ioctl_enable);\n\n",
            1,
        )
        ve.write_text(ve_txt, encoding="utf-8")

    # 8. fs/verity/verify.c
    vv = kdir / "fs/verity/verify.c"
    res["verify_range"] = _replace_once(
        vv,
        "\t\treturn data_is_zeroed(inode, data_page, params->block_size,\n"
        "\t\t\t\t      dblock_offset_in_page);\n"
        "\t}\n",
        "\t\treturn data_is_zeroed(inode, data_page, params->block_size,\n"
        "\t\t\t\t      dblock_offset_in_page);\n"
        "\t}\n\n"
        "#ifdef CONFIG_SECURITY_CODE_SIGN\n"
        "\tif (data_pos >= vi->verified_data_size)\n"
        "\t\treturn true;\n"
        "#endif\n",
        "vi->verified_data_size",
    )
    vv_txt = vv.read_text(encoding="utf-8")
    if "fsverity_get_verified_data_size(" not in vv_txt:
        vv_txt += """
u64 fsverity_get_verified_data_size(const struct inode *inode)
{
#ifdef CONFIG_SECURITY_CODE_SIGN
	const struct fsverity_info *vi = fsverity_get_info(inode);

	return vi ? vi->verified_data_size : 0;
#else
	return inode ? inode->i_size : 0;
#endif
}
"""
        vv.write_text(vv_txt, encoding="utf-8")
        res["verify_getter"] = "applied"
    else:
        res["verify_getter"] = "already_applied"

    # 9. fs/f2fs/file.c: wire FS_IOC_ENABLE_CODE_SIGN
    f2fs_f = kdir / "fs/f2fs/file.c"
    res["f2fs_fn"] = _replace_once(
        f2fs_f,
        "static int f2fs_ioc_enable_verity(struct file *filp, unsigned long arg)\n",
        "static int f2fs_ioc_enable_code_sign(struct file *filp, unsigned long arg)\n"
        "{\n"
        "\tif (!f2fs_sb_has_verity(F2FS_I_SB(file_inode(filp))))\n"
        "\t\treturn -EOPNOTSUPP;\n"
        "\treturn fsverity_ioctl_enable_code_sign(filp, (const void __user *)arg);\n"
        "}\n\n"
        "static int f2fs_ioc_enable_verity(struct file *filp, unsigned long arg)\n",
        "f2fs_ioc_enable_code_sign",
    )
    res["f2fs_case"] = _replace_once(
        f2fs_f,
        "\tcase FS_IOC_ENABLE_VERITY:\n\t\treturn f2fs_ioc_enable_verity(filp, arg);\n",
        "\tcase FS_IOC_ENABLE_VERITY:\n\t\treturn f2fs_ioc_enable_verity(filp, arg);\n"
        "\tcase FS_IOC_ENABLE_CODE_SIGN:\n\t\treturn f2fs_ioc_enable_code_sign(filp, arg);\n",
        "case FS_IOC_ENABLE_CODE_SIGN:\n\t\treturn f2fs_ioc_enable_code_sign",
    )
    res["f2fs_compat"] = _replace_once(
        f2fs_f,
        "\tcase FS_IOC_ENABLE_VERITY:\n\tcase FS_IOC_MEASURE_VERITY:\n",
        "\tcase FS_IOC_ENABLE_VERITY:\n\tcase FS_IOC_ENABLE_CODE_SIGN:\n\tcase FS_IOC_MEASURE_VERITY:\n",
        "\tcase FS_IOC_ENABLE_CODE_SIGN:\n\tcase FS_IOC_MEASURE_VERITY:",
    )
    # 10. fs/f2fs/super.c: unlock F2FS transparent compression on <32 GiB dual-boot
    # partitions explicitly formatted with F2FS_FEATURE_COMPRESSION (OPLUS gates
    # OPLUS_FEAT_COMPR on >32 GiB is_data_partition() by default). Zero KMI impact.
    f2fs_s = kdir / "fs/f2fs/super.c"
    if f2fs_s.exists() and "OPLUS_FEAT_COMPR" in f2fs_s.read_text(encoding="utf-8"):
        res["f2fs_small_compr"] = _replace_once(
            f2fs_s,
            "\tif (is_data_partition(sbi)) {\n"
            "\t\tsbi->oplus_feats = OPLUS_FEAT_COMPR;\n"
            "\t\tsbi->oplus_feats |= OPLUS_FEAT_DEDUP;\n"
            "\t}\n",
            "\tif (is_data_partition(sbi)) {\n"
            "\t\tsbi->oplus_feats = OPLUS_FEAT_COMPR;\n"
            "\t\tsbi->oplus_feats |= OPLUS_FEAT_DEDUP;\n"
            "\t} else if (F2FS_HAS_FEATURE(sbi, F2FS_FEATURE_COMPRESSION)) {\n"
            "\t\tsbi->oplus_feats = OPLUS_FEAT_COMPR;\n"
            "\t}\n",
            "else if (F2FS_HAS_FEATURE(sbi, F2FS_FEATURE_COMPRESSION))",
        )
    # 11. fs/f2fs/{f2fs.h,file.c,verity.c}: auto-release LZ4/ZSTD reserved
    # compression blocks when fs-verity/CodeSign seals an immutable file.
    # Zero KMI impact (internal fs/f2fs helper, no EXPORT_SYMBOL).
    f2fs_h = kdir / "fs/f2fs/f2fs.h"
    f2fs_v = kdir / "fs/f2fs/verity.c"
    if f2fs_h.exists() and f2fs_v.exists():
        res["f2fs_rel_decl"] = _replace_once(
            f2fs_h,
            "long f2fs_ioctl(struct file *filp, unsigned int cmd, unsigned long arg);\n",
            "long f2fs_ioctl(struct file *filp, unsigned int cmd, unsigned long arg);\n"
            "#ifdef CONFIG_F2FS_FS_COMPRESSION\n"
            "void f2fs_release_verity_compress_blocks(struct inode *inode);\n"
            "#endif\n",
            "f2fs_release_verity_compress_blocks",
        )
        res["f2fs_rel_impl"] = _replace_once(
            f2fs_f,
            "static int f2fs_release_compress_blocks(struct file *filp, unsigned long arg)\n",
            "void f2fs_release_verity_compress_blocks(struct inode *inode)\n"
            "{\n"
            "\tstruct f2fs_sb_info *sbi = F2FS_I_SB(inode);\n"
            "\tpgoff_t page_idx = 0, last_idx;\n"
            "\tint ret = 0;\n\n"
            "\tif (!f2fs_sb_has_compression(sbi) || !f2fs_compressed_file(inode))\n"
            "\t\treturn;\n"
            "\tif (f2fs_readonly(sbi->sb) || is_inode_flag_set(inode, FI_COMPRESS_RELEASED))\n"
            "\t\treturn;\n"
            "\tif (!atomic_read(&F2FS_I(inode)->i_compr_blocks))\n"
            "\t\treturn;\n\n"
            "\tset_inode_flag(inode, FI_COMPRESS_RELEASED);\n"
            "\tf2fs_mark_inode_dirty_sync(inode, true);\n\n"
            "\tf2fs_down_write(&F2FS_I(inode)->i_gc_rwsem[WRITE]);\n"
            "\tfilemap_invalidate_lock(inode->i_mapping);\n\n"
            "\tlast_idx = DIV_ROUND_UP(i_size_read(inode), PAGE_SIZE);\n"
            "\twhile (page_idx < last_idx) {\n"
            "\t\tstruct dnode_of_data dn;\n"
            "\t\tpgoff_t end_offset, count;\n\n"
            "\t\tset_new_dnode(&dn, inode, NULL, NULL, 0);\n"
            "\t\tret = f2fs_get_dnode_of_data(&dn, page_idx, LOOKUP_NODE);\n"
            "\t\tif (ret) {\n"
            "\t\t\tif (ret == -ENOENT) {\n"
            "\t\t\t\tpage_idx = f2fs_get_next_page_offset(&dn, page_idx);\n"
            "\t\t\t\tret = 0;\n"
            "\t\t\t\tcontinue;\n"
            "\t\t\t}\n"
            "\t\t\tbreak;\n"
            "\t\t}\n"
            "\t\tend_offset = ADDRS_PER_PAGE(dn.node_page, inode);\n"
            "\t\tcount = min(end_offset - dn.ofs_in_node, last_idx - page_idx);\n"
            "\t\tcount = round_up(count, F2FS_I(inode)->i_cluster_size);\n"
            "\t\tret = release_compress_blocks(&dn, count);\n"
            "\t\tf2fs_put_dnode(&dn);\n"
            "\t\tif (ret < 0)\n"
            "\t\t\tbreak;\n"
            "\t\tpage_idx += count;\n"
            "\t}\n\n"
            "\tfilemap_invalidate_unlock(inode->i_mapping);\n"
            "\tf2fs_up_write(&F2FS_I(inode)->i_gc_rwsem[WRITE]);\n"
            "}\n\n"
            "static int f2fs_release_compress_blocks(struct file *filp, unsigned long arg)\n",
            "void f2fs_release_verity_compress_blocks(",
        )
        res["f2fs_rel_call"] = _replace_once(
            f2fs_v,
            "\tclear_inode_flag(inode, FI_VERITY_IN_PROGRESS);\n\treturn 0;\n",
            "\tclear_inode_flag(inode, FI_VERITY_IN_PROGRESS);\n"
            "#ifdef CONFIG_F2FS_FS_COMPRESSION\n"
            "\tf2fs_release_verity_compress_blocks(inode);\n"
            "#endif\n"
            "\treturn 0;\n",
            "f2fs_release_verity_compress_blocks(inode);",
        )
    # 12. drivers/tty/sysrq.c: convert userspace 'c' crash writes on /proc/sysrq-trigger
    # into a clean emergency reboot ('b') so Commercial HarmonyOS 6 init/hiview can
    # never force a kernel panic -> Qualcomm 900E or leave the device wedged after
    # kill(-1, SIGTERM). Zero KMI impact (internal static proc_ops write handler).
    sysrq_c = kdir / "drivers/tty/sysrq.c"
    if sysrq_c.exists():
        res["sysrq_block_c"] = _replace_once(
            sysrq_c,
            "\t\tif (get_user(c, buf))\n\t\t\treturn -EFAULT;\n\t\t__handle_sysrq(c, false);\n",
            "\t\tif (get_user(c, buf))\n\t\t\treturn -EFAULT;\n"
            "\t\tif (c == 'c') {\n"
            '\t\t\tpr_warn("hoa: converting userspace sysrq-c crash from pid %d (%s) to clean reboot\\n",\n'
            "\t\t\t\tcurrent->pid, current->comm);\n"
            "\t\t\tc = 'b';\n"
            "\t\t}\n"
            "\t\t__handle_sysrq(c, false);\n",
            "converting userspace sysrq-c crash",
        )
    return res


def stage_code_sign_and_xpm(kdir: Path, common_modules: Path) -> dict[str, str]:
    res = {}

    # Copy code_sign and xpm cleanly
    for sub, dst_rel in (("code_sign", "fs/code_sign"), ("xpm", "security/xpm")):
        src = common_modules / sub
        dst = kdir / dst_rel
        if dst.exists():
            shutil.rmtree(dst)
        shutil.copytree(src, dst)
        res[f"copy_{sub}"] = "copied"

    # Write xpm_kmi_store.c into security/xpm/core/
    res["xpm_kmi_store.c"] = _write_if_changed(kdir / "security/xpm/core/xpm_kmi_store.c", XPM_KMI_STORE_C)

    # Fix missing #include <linux/fs.h> in code_sign_misc.c
    res["code_sign_misc_inc"] = _replace_once(
        kdir / "fs/code_sign/code_sign_misc.c",
        "#include <linux/module.h>\n",
        "#include <linux/module.h>\n#include <linux/fs.h>\n",
        "#include <linux/fs.h>",
    )

    # Fix Clang -Werror,-Wformat-extra-args in verify_cert_chain.c
    res["vcc_fmt"] = _replace_once(
        kdir / "fs/code_sign/verify_cert_chain.c",
        '\t\t\tcode_sign_log_warn("sig %u: X.509->id and PKCS#7 sinfo->sig->auth_ids[0] don\'t match",\n'
        "\t\t\t\tsinfo->index, cert->id, sinfo->sig->auth_ids[0]);\n",
        '\t\t\tcode_sign_log_warn("sig %u: X.509->id and PKCS#7 sinfo->sig->auth_ids[0] don\'t match",\n'
        "\t\t\t\tsinfo->index);\n",
        "sinfo->index);\n\t\t\tcert = cert->next;",
    )

    # Fix 6.1 avc_audit 8-arg signature & __user cast in code_sign_ioctl.c
    csi = kdir / "fs/code_sign/code_sign_ioctl.c"
    res["csi_avc"] = _replace_once(
        csi,
        "\trc2 = avc_audit(&selinux_state, sid, sid, tclass, requested, &avd, rc,\n"
        "\t\tNULL, AVC_STRICT);\n",
        "\trc2 = avc_audit(&selinux_state, sid, sid, tclass, requested, &avd, rc,\n"
        "\t\tNULL);\n",
        "rc,\n\t\tNULL);\n#else",
    )
    res["csi_user"] = _replace_once(
        csi,
        "\tif (copy_from_user(&info, args, sizeof(struct cert_chain_info))) {\n",
        "\tif (copy_from_user(&info, (const void __user *)args, sizeof(struct cert_chain_info))) {\n",
        "(const void __user *)args",
    )

    # Fix 6.1 pagemap/get_fs/kernel_read/format/uninit-err in code_sign_elf.c
    cse = kdir / "fs/code_sign/code_sign_elf.c"
    cse_txt = cse.read_text(encoding="utf-8")
    cse_txt = cse_txt.replace("KERNEL_VERSION(6, 6, 0)", "KERNEL_VERSION(6, 0, 0)")
    cse_txt = cse_txt.replace("vfs_read(", "kernel_read(")
    cse_txt = cse_txt.replace(
        '"read sign head from file failed: return value %lu, expect %u bytes"',
        '"read sign head from file failed: return value %zd, expect %zu bytes"',
    )
    cse_txt = cse_txt.replace(
        "\tssize_t cnt = kernel_read(fp, sign_data_ptr, sign_block.sign_head.sign_data_size, &sign_data_start);\n"
        "\tif (cnt != sign_block.sign_head.sign_data_size) {\n"
        '\t\tcode_sign_log_error("read sign data from file failed: read value %lu, expect %u bytes",\n'
        "\t\t\t\t\t\t\t cnt, sign_block.sign_head.sign_data_size);\n"
        "\t\tgoto out;\n"
        "\t}\n"
        "\tint err = get_block_headers(&sign_block, sign_data_ptr);\n",
        "\tint err = -EFAULT;\n"
        "\tssize_t cnt = kernel_read(fp, sign_data_ptr, sign_block.sign_head.sign_data_size, &sign_data_start);\n"
        "\tif (cnt != sign_block.sign_head.sign_data_size) {\n"
        '\t\tcode_sign_log_error("read sign data from file failed: read value %zd, expect %u bytes",\n'
        "\t\t\t\t\t\t\t cnt, sign_block.sign_head.sign_data_size);\n"
        "\t\tgoto out;\n"
        "\t}\n"
        "\terr = get_block_headers(&sign_block, sign_data_ptr);\n",
        1,
    )
    cse.write_text(cse_txt, encoding="utf-8")
    res["cse_61"] = "applied"

    # Fix full_name_hash(const void *salt, ...) pointer cast in code_sign_ext.c
    res["cs_ext_salt"] = _replace_once(
        kdir / "fs/code_sign/code_sign_ext.c",
        "\t\tcs_info->ownerid = full_name_hash(cs_salt, id_str, id_len);\n",
        "\t\tcs_info->ownerid = full_name_hash((const void *)(uintptr_t)cs_salt, id_str, id_len);\n",
        "(const void *)(uintptr_t)cs_salt",
    )

    # Wire private PKCS#7 ownerId (1.3.6.1.4.1.2011.2.376.1.4.1) DER matching
    # purely inside private crypto/asymmetric_keys/pkcs7_parser.{h,c} so
    # include/linux/oid_registry.h stays 100% untouched (0 KMI drift on look_up_OID
    # and public_key_verify_signature!).
    res["pkcs7_h_ownerid"] = _replace_once(
        kdir / "crypto/asymmetric_keys/pkcs7_parser.h",
        "\ttime64_t\tsigning_time;\n",
        "\ttime64_t\tsigning_time;\n"
        "#ifdef CONFIG_SECURITY_CODE_SIGN\n"
        "\tconst char\t*ownerid;\n"
        "\tunsigned\townerid_len;\n"
        "#endif\n",
        "ownerid_len",
    )
    p7c = kdir / "crypto/asymmetric_keys/pkcs7_parser.c"
    res["pkcs7_c_ctx"] = _replace_once(
        p7c,
        "\tenum OID\tlast_oid;\t\t/* Last OID encountered */\n",
        "\tenum OID\tlast_oid;\t\t/* Last OID encountered */\n"
        "#ifdef CONFIG_SECURITY_CODE_SIGN\n"
        "\tbool\t\tlast_oid_is_ownerid;\n"
        "#endif\n",
        "last_oid_is_ownerid",
    )
    res["pkcs7_c_oid"] = _replace_once(
        p7c,
        "\tctx->last_oid = look_up_OID(value, vlen);\n",
        "#ifdef CONFIG_SECURITY_CODE_SIGN\n"
        "\t{\n"
        "\t\tstatic const u8 k_ownerid_der[13] = {\n"
        "\t\t\t0x2b, 0x06, 0x01, 0x04, 0x01, 0x8f, 0x5b,\n"
        "\t\t\t0x02, 0x82, 0x78, 0x01, 0x04, 0x01,\n"
        "\t\t};\n"
        "\t\tif (vlen == sizeof(k_ownerid_der) &&\n"
        "\t\t    memcmp(value, k_ownerid_der, sizeof(k_ownerid_der)) == 0) {\n"
        "\t\t\tctx->last_oid = OID__NR;\n"
        "\t\t\tctx->last_oid_is_ownerid = true;\n"
        "\t\t\treturn 0;\n"
        "\t\t}\n"
        "\t\tctx->last_oid_is_ownerid = false;\n"
        "\t}\n"
        "#endif\n"
        "\tctx->last_oid = look_up_OID(value, vlen);\n",
        "k_ownerid_der",
    )
    res["pkcs7_c_ownerid"] = _replace_once(
        p7c,
        '\tpr_devel("AuthAttr: %02x %zu [%*ph]\\n", tag, vlen, (unsigned)vlen, value);\n\n'
        "\tswitch (ctx->last_oid) {\n",
        '\tpr_devel("AuthAttr: %02x %zu [%*ph]\\n", tag, vlen, (unsigned)vlen, value);\n\n'
        "#ifdef CONFIG_SECURITY_CODE_SIGN\n"
        "\tif (ctx->last_oid_is_ownerid) {\n"
        "\t\tif (sinfo->ownerid)\n"
        "\t\t\tgoto repeated;\n"
        "\t\tsinfo->ownerid = value;\n"
        "\t\tsinfo->ownerid_len = vlen;\n"
        "\t\treturn 0;\n"
        "\t}\n"
        "#endif\n"
        "\tswitch (ctx->last_oid) {\n",
        "if (ctx->last_oid_is_ownerid)",
    )

    # Wire MAP_XPM -> VM_XPM in static inline calc_vm_flag_bits() (0 KMI impact)
    res["mman_h_inc"] = _replace_once(
        kdir / "include/linux/mman.h",
        "#include <linux/mm.h>\n",
        "#include <linux/mm.h>\n#include <linux/xpm_types.h>\n",
        "xpm_types.h",
    )
    res["mman_h_xpm"] = _replace_once(
        kdir / "include/linux/mman.h",
        "\t       _calc_vm_trans(flags, MAP_SYNC,\t     VM_SYNC      ) |\n",
        "\t       _calc_vm_trans(flags, MAP_SYNC,\t     VM_SYNC      ) |\n"
        "\t       _calc_vm_trans(flags, MAP_XPM,\t     VM_XPM       ) |\n",
        "MAP_XPM",
    )

    # Update security/xpm/Makefile to build xpm_kmi_store.o and allow 4KB validator frame under ThinLTO
    xpm_mk = kdir / "security/xpm/Makefile"
    res["xpm_makefile"] = _replace_once(
        xpm_mk,
        "\tcore/xpm_common.o \\\n",
        "\tcore/xpm_kmi_store.o \\\n\tcore/xpm_common.o \\\n",
        "core/xpm_kmi_store.o",
    )
    xpm_mk_txt = xpm_mk.read_text(encoding="utf-8")
    if "CFLAGS_validator/exec_signature_info.o" not in xpm_mk_txt:
        xpm_mk_txt += "\nCFLAGS_validator/exec_signature_info.o += -Wframe-larger-than=8192\n"
        xpm_mk.write_text(xpm_mk_txt, encoding="utf-8")

    # Adapt 4 XPM .c files to use xpm_kmi_store.h (ZERO mm_struct / page-flags.h / lsm_hook_defs.h drift!)
    # 1) xpm_misc_device.c
    xmd = kdir / "security/xpm/core/xpm_misc_device.c"
    res["xmd_inc"] = _replace_once(
        xmd,
        '#include "xpm_misc_device.h"\n',
        '#include <linux/xpm_kmi_store.h>\n#include "xpm_misc_device.h"\n',
        "xpm_kmi_store.h",
    )
    res["xmd_region"] = _replace_once(
        xmd,
        "\tif ((mm->xpm_region.addr_start != 0) ||\n"
        "\t\t(mm->xpm_region.addr_end != 0)) {\n"
        '\t\txpm_log_info("xpm region has been set");\n'
        "\t\treturn 0;\n"
        "\t}\n",
        "\t{\n\t\tstruct xpm_region _xr = xpm_kmi_get_region(mm);\n"
        "\t\tif (_xr.addr_start != 0 || _xr.addr_end != 0) {\n"
        '\t\t\txpm_log_info("xpm region has been set");\n'
        "\t\t\treturn 0;\n"
        "\t\t}\n\t}\n",
        "xpm_kmi_get_region(mm)",
    )
    res["xmd_region_set"] = _replace_once(
        xmd,
        "\tmm->xpm_region.addr_start = addr;\n"
        "\tmm->xpm_region.addr_end = addr + config->region_length;\n",
        "\t(void)xpm_kmi_set_region(mm, addr, addr + config->region_length);\n",
        "xpm_kmi_set_region",
    )
    res["xmd_pcs_check"] = _replace_once(
        xmd,
        "\tif ((mm->pcs_info.id_type == PROCESS_OWNERID_APP) ||\n"
        "\t\tmm->pcs_info.id_type == PROCESS_OWNERID_DEBUG) {\n",
        "\t{\n\t\tstruct cs_info _xpcs = xpm_kmi_get_pcs(mm);\n"
        "\t\tif (_xpcs.id_type == PROCESS_OWNERID_APP ||\n"
        "\t\t    _xpcs.id_type == PROCESS_OWNERID_DEBUG) {\n",
        "xpm_kmi_get_pcs(mm)",
    )
    # Close the extra brace around the pcs_check block
    res["xmd_pcs_check_close"] = _replace_once(
        xmd,
        '\t\txpm_log_info("process ownerid has been set");\n'
        "\t\treturn 0;\n"
        "\t}\n"
        "#endif\n",
        '\t\t\txpm_log_info("process ownerid has been set");\n'
        "\t\t\treturn 0;\n"
        "\t\t}\n\t}\n"
        "#endif\n",
        '\t\t\txpm_log_info("process ownerid has been set");',
    )
    res["xmd_pcs_set"] = _replace_once(
        xmd,
        "\tcode_sign_set_ownerid(&mm->pcs_info, config->id_type,\n"
        "\t\tconfig->ownerid, strlen(config->ownerid));\n",
        "\t{\n\t\tstruct cs_info _npcs = xpm_kmi_get_pcs(mm);\n"
        "\t\tcode_sign_set_ownerid(&_npcs, config->id_type,\n"
        "\t\t\tconfig->ownerid, strlen(config->ownerid));\n"
        "\t\t(void)xpm_kmi_set_pcs(mm, &_npcs);\n\t}\n",
        "xpm_kmi_set_pcs(mm, &_npcs)",
    )

    # 2) xpm_security_hooks.c
    xsh = kdir / "security/xpm/core/xpm_security_hooks.c"
    res["xsh_inc"] = _replace_once(
        xsh,
        '#include "xpm_security_hooks.h"\n',
        '#include <linux/xpm_kmi_store.h>\n#include "xpm_security_hooks.h"\n',
        "xpm_kmi_store.h",
    )
    res["xsh_inode_cast"] = _replace_once(
        xsh,
        "\t\tstruct fsverity_info *vi = fsverity_get_info(info->inode);\n",
        "\t\tstruct fsverity_info *vi = fsverity_get_info((const struct inode *)info->inode);\n",
        "fsverity_get_info((const struct inode *)info->inode)",
    )
    res["xsh_pcs"] = _replace_once(
        xsh,
        "\tif (mm->pcs_info.id_type == PROCESS_OWNERID_UNINIT) {\n",
        "\t{\n\tstruct cs_info _cur_pcs = xpm_kmi_get_pcs(mm);\n"
        "\tif (_cur_pcs.id_type == PROCESS_OWNERID_UNINIT) {\n",
        "_cur_pcs = xpm_kmi_get_pcs(mm)",
    )
    res["xsh_pcs_tail"] = _replace_once(
        xsh,
        "\t\tmm->pcs_info.id_type = fcs_info.id_type;\n"
        "\t\tmm->pcs_info.ownerid = fcs_info.ownerid;\n"
        "\t}\n"
        "\tpcs_info->id_type = mm->pcs_info.id_type;\n"
        "\tpcs_info->ownerid = mm->pcs_info.ownerid;\n",
        "\t\t_cur_pcs.id_type = fcs_info.id_type;\n"
        "\t\t_cur_pcs.ownerid = fcs_info.ownerid;\n"
        "\t\t(void)xpm_kmi_set_pcs(mm, &_cur_pcs);\n"
        "\t}\n"
        "\tpcs_info->id_type = _cur_pcs.id_type;\n"
        "\tpcs_info->ownerid = _cur_pcs.ownerid;\n\t}\n",
        "xpm_kmi_set_pcs(mm, &_cur_pcs)",
    )
    res["xsh_lsm"] = _replace_once(
        xsh,
        "static struct security_hook_list xpm_hooks[] __ro_after_init = {\n"
        "\tLSM_HOOK_INIT(mmap_region, xpm_mmap_check),\n"
        "\tLSM_HOOK_INIT(file_mprotect, xpm_mprotect_check),\n"
        "};\n\n"
        "void xpm_register_security_hooks(void)\n"
        "{\n"
        "\tinit_ownerid_policy();\n"
        '\tsecurity_add_hooks(xpm_hooks, ARRAY_SIZE(xpm_hooks), "xpm");\n'
        "}\n",
        "static struct security_hook_list xpm_hooks[] __ro_after_init = {\n"
        "\tLSM_HOOK_INIT(file_mprotect, xpm_mprotect_check),\n"
        "};\n\n"
        "void __init xpm_register_security_hooks(void)\n"
        "{\n"
        "\tinit_ownerid_policy();\n"
        "\txpm_kmi_register_mmap_region_fn(xpm_mmap_check);\n"
        '\tsecurity_add_hooks(xpm_hooks, ARRAY_SIZE(xpm_hooks), "xpm");\n'
        "}\n",
        "xpm_kmi_register_mmap_region_fn",
    )

    # 3) xpm_report.c
    xrp = kdir / "security/xpm/core/xpm_report.c"
    res["xrp_fmt"] = _replace_once(
        xrp,
        '\txpm_log_error("%d: %s", event->event_id, event->content);\n',
        '\txpm_log_error("%lu: %s", event->event_id, event->content);\n',
        '"%lu: %s", event->event_id',
    )
    res["xrp_pcs"] = _replace_once(
        xrp,
        "\t\tinfo->pcs_info.id_type = mm->pcs_info.id_type;\n"
        "\t\tinfo->pcs_info.ownerid = mm->pcs_info.ownerid;\n",
        "\t\tinfo->pcs_info = xpm_kmi_get_pcs(mm);\n",
        "xpm_kmi_get_pcs(mm)",
    )

    # 4) xpm_hck_hooks.c
    xhk = kdir / "security/xpm/core/xpm_hck_hooks.c"
    res["xhk_inc"] = _replace_once(
        xhk,
        '#include "xpm_hck_hooks.h"\n',
        '#include <linux/xpm_kmi_store.h>\n#include "xpm_hck_hooks.h"\n',
        "xpm_kmi_store.h",
    )
    res["xhk_outer"] = _replace_once(
        xhk,
        "\t*ret = ((addr_start >= mm->xpm_region.addr_end) ||\n"
        "\t\t(addr_end <= mm->xpm_region.addr_start));\n",
        "\t{\n\t\tstruct xpm_region _xr = xpm_kmi_get_region(mm);\n"
        "\t\t*ret = ((addr_start >= _xr.addr_end) ||\n"
        "\t\t\t(addr_end <= _xr.addr_start));\n\t}\n",
        "addr_start >= _xr.addr_end",
    )
    res["xhk_unmap"] = _replace_once(
        xhk,
        "\tif ((mm->xpm_region.addr_start == 0) && (mm->xpm_region.addr_end == 0))\n"
        "\t\treturn;\n\n"
        "\tif ((map_flags & MAP_FIXED) && !(addr >= mm->xpm_region.addr_end ||\n"
        "\t\taddr + len <= mm->xpm_region.addr_start)) {\n",
        "\tstruct xpm_region _xr = xpm_kmi_get_region(mm);\n\n"
        "\tif ((_xr.addr_start == 0) && (_xr.addr_end == 0))\n"
        "\t\treturn;\n\n"
        "\tif ((map_flags & MAP_FIXED) && !(addr >= _xr.addr_end ||\n"
        "\t\taddr + len <= _xr.addr_start)) {\n",
        "if ((_xr.addr_start == 0) && (_xr.addr_end == 0))",
    )
    res["xhk_limits"] = _replace_once(
        xhk,
        "\t\tinfo.low_limit = mm->xpm_region.addr_start;\n"
        "\t\tinfo.high_limit = mm->xpm_region.addr_end;\n",
        "\t\tinfo.low_limit = _xr.addr_start;\n"
        "\t\tinfo.high_limit = _xr.addr_end;\n",
        "info.low_limit = _xr.addr_start;",
    )

    # Wire fs/Kconfig, fs/Makefile, security/Kconfig, security/Makefile, classmap.h
    res["fs_kconfig"] = _replace_once(
        kdir / "fs/Kconfig",
        'source "fs/verity/Kconfig"\n',
        'source "fs/code_sign/Kconfig"\n\nsource "fs/verity/Kconfig"\n',
        'source "fs/code_sign/Kconfig"',
    )
    res["fs_makefile"] = _replace_once(
        kdir / "fs/Makefile",
        "obj-$(CONFIG_FS_VERITY)\t\t+= verity/\n",
        "obj-$(CONFIG_SECURITY_CODE_SIGN)\t+= code_sign/\nobj-$(CONFIG_FS_VERITY)\t\t+= verity/\n",
        "obj-$(CONFIG_SECURITY_CODE_SIGN)",
    )
    res["sec_kconfig"] = _replace_once(
        kdir / "security/Kconfig",
        'source "security/landlock/Kconfig"\n',
        'source "security/xpm/Kconfig"\nsource "security/landlock/Kconfig"\n',
        'source "security/xpm/Kconfig"',
    )
    res["sec_makefile"] = _replace_once(
        kdir / "security/Makefile",
        "obj-$(CONFIG_SECURITY_LANDLOCK)\t\t+= landlock/\n",
        "obj-$(CONFIG_SECURITY_XPM)\t\t+= xpm/\nobj-$(CONFIG_SECURITY_LANDLOCK)\t\t+= landlock/\n",
        "obj-$(CONFIG_SECURITY_XPM)",
    )
    res["selinux_classmap"] = _replace_once(
        kdir / "security/selinux/include/classmap.h",
        '\t{ "user_namespace",\n\t  { "create", NULL } },\n\t{ NULL }\n',
        '\t{ "user_namespace",\n\t  { "create", NULL } },\n'
        '\t{ "code_sign",\n\t  { "add_cert_chain", "remove_cert_chain", NULL } },\n'
        '\t{ "xpm",\n\t  { "exec_no_sign", "exec_anon_mem", NULL } },\n'
        '\t{ NULL }\n',
        '"code_sign"',
    )

    # Wire direct security_mmap_region(), __mmdrop() cleanup, free_pages_prepare() cleanup, destroy_inode() cache drop
    res["sec_h"] = _replace_once(
        kdir / "include/linux/security.h",
        "#endif /* ! __LINUX_SECURITY_H */\n",
        "#if IS_ENABLED(CONFIG_SECURITY) && IS_ENABLED(CONFIG_SECURITY_XPM)\n"
        "extern int security_mmap_region(struct vm_area_struct *vma);\n"
        "#else\n"
        "static inline int security_mmap_region(struct vm_area_struct *vma) { return 0; }\n"
        "#endif\n\n"
        "#endif /* ! __LINUX_SECURITY_H */\n",
        "security_mmap_region(struct vm_area_struct *vma)",
    )
    sec_c = kdir / "security/security.c"
    res["sec_c_inc"] = _replace_once(
        sec_c,
        "#include <linux/lsm_hooks.h>\n",
        "#include <linux/lsm_hooks.h>\n#include <linux/xpm_kmi_store.h>\n",
        "xpm_kmi_store.h",
    )
    sec_c_txt = sec_c.read_text(encoding="utf-8")
    if "security_mmap_region(" not in sec_c_txt:
        sec_c_txt += """
#ifdef CONFIG_SECURITY_XPM
int security_mmap_region(struct vm_area_struct *vma)
{
	return xpm_kmi_call_mmap_region_fn(vma);
}
#endif
"""
        sec_c.write_text(sec_c_txt, encoding="utf-8")
        res["sec_c"] = "applied"
    else:
        res["sec_c"] = "already_applied"

    res["fork_c_inc"] = _replace_once(
        kdir / "kernel/fork.c",
        "#include <linux/security.h>\n",
        "#include <linux/security.h>\n#include <linux/xpm_kmi_store.h>\n",
        "xpm_kmi_store.h",
    )
    res["fork_c_drop"] = _replace_once(
        kdir / "kernel/fork.c",
        "\tfree_mm(mm);\n",
        "\txpm_kmi_clear_mm(mm);\n\tfree_mm(mm);\n",
        "xpm_kmi_clear_mm(mm);",
    )

    res["page_alloc_inc"] = _replace_once(
        kdir / "mm/page_alloc.c",
        "#include <linux/mm.h>\n",
        "#include <linux/mm.h>\n#include <linux/xpm_kmi_store.h>\n",
        "xpm_kmi_store.h",
    )
    res["page_alloc_clear"] = _replace_once(
        kdir / "mm/page_alloc.c",
        "\ttrace_mm_page_free(page, order);\n",
        "\ttrace_mm_page_free(page, order);\n\txpm_kmi_clear_page(page);\n",
        "xpm_kmi_clear_page(page);",
    )

    res["inode_c_inc"] = _replace_once(
        kdir / "fs/inode.c",
        "#include <linux/fs.h>\n",
        "#include <linux/fs.h>\n#include <linux/xpm.h>\n",
        "#include <linux/xpm.h>",
    )
    res["inode_c_drop"] = _replace_once(
        kdir / "fs/inode.c",
        "\tsecurity_inode_free(inode);\n",
        "\tsecurity_inode_free(inode);\n\txpm_delete_cache_node_hook(inode);\n",
        "xpm_delete_cache_node_hook(inode);",
    )

    # Enable Kconfigs in canonical savedefconfig order in gki_defconfig
    defcfg = kdir / "arch/arm64/configs/gki_defconfig"
    # Clean up any trailing non-canonical entries from earlier runs
    cfg_txt = defcfg.read_text(encoding="utf-8")
    for old_tail in (
        "\nCONFIG_HCK=y\nCONFIG_HCK_VENDOR_HOOKS=y\nCONFIG_SECURITY_CODE_SIGN=y\n"
        "CONFIG_SECURITY_XPM=y\nCONFIG_DSMM_DEVELOPER_ENABLE=y\n# CONFIG_SECURITY_XPM_DEBUG is not set\n",
    ):
        cfg_txt = cfg_txt.replace(old_tail, "\n")
    defcfg.write_text(cfg_txt, encoding="utf-8")
    res["gki_defconfig_hck"] = _replace_once(
        defcfg,
        "CONFIG_LIBNVDIMM=y\n",
        "CONFIG_LIBNVDIMM=y\nCONFIG_HCK=y\nCONFIG_HCK_VENDOR_HOOKS=y\n",
        "CONFIG_HCK=y",
    )
    res["gki_defconfig_cs"] = _replace_once(
        defcfg,
        "CONFIG_FS_ENCRYPTION_INLINE_CRYPT=y\n",
        "CONFIG_FS_ENCRYPTION_INLINE_CRYPT=y\nCONFIG_SECURITY_CODE_SIGN=y\n",
        "CONFIG_SECURITY_CODE_SIGN=y",
    )
    res["gki_defconfig_dsmm"] = _replace_once(
        defcfg,
        "CONFIG_SECURITY_SELINUX=y\n",
        "CONFIG_SECURITY_SELINUX=y\nCONFIG_DSMM_DEVELOPER_ENABLE=y\n",
        "CONFIG_DSMM_DEVELOPER_ENABLE=y",
    )

    return res


def patch_timerfd_poweroff_alarm(kdir: Path) -> dict[str, str]:
    """Map HarmonyOS 6 CLOCK_POWEROFF_ALARM (clockid 12) in fs/timerfd.c.

    Commercial HarmonyOS 6 time_service (libtime_system_ability.z.so) creates
    7 timerfds in TimerHandler::Create(), the 7th using Huawei/QCOM custom
    clockid 12 (CLOCK_POWEROFF_ALARM). On vanilla GKI 6.1.157, clockid 12
    returns -EINVAL, causing TimerHandler::Create() to abort and return NULL,
    which breaks TimeServiceClient::CreateTimer/StartTimerV9 and therefore
    FormTimerMgr::AddFormTimer (making every desktop widget fail with
    FormComponent error 16501000) as well as alarms/timers system-wide.

    Mapping clockid 12 inside SYSCALL_DEFINE2(timerfd_create) alters zero
    exported symbols and zero kernel struct layouts (0 KMI / kCFI drift).
    """
    timerfd_c = kdir / "fs/timerfd.c"
    target = (
        "\tif ((flags & ~TFD_CREATE_FLAGS) ||\n"
        "\t    (clockid != CLOCK_MONOTONIC &&\n"
        "\t     clockid != CLOCK_REALTIME &&\n"
        "\t     clockid != CLOCK_REALTIME_ALARM &&\n"
        "\t     clockid != CLOCK_BOOTTIME &&\n"
        "\t     clockid != CLOCK_BOOTTIME_ALARM))\n"
        "\t\treturn -EINVAL;\n"
    )
    replacement = (
        "\t/* HarmonyOS 6 time_service creates CLOCK_POWEROFF_ALARM (12) in\n"
        "\t * TimerHandler::Create(); map to realtime alarm with zero KMI drift. */\n"
        "\tif (clockid == 12)\n"
        "\t\tclockid = capable(CAP_WAKE_ALARM) ? CLOCK_REALTIME_ALARM : CLOCK_REALTIME;\n\n"
        + target
    )
    return {
        "timerfd_poweroff_alarm": _replace_once(
            timerfd_c,
            target,
            replacement,
            "if (clockid == 12)",
        )
    }


def patch_binder_oneway_sender_pid(kdir: Path) -> dict[str, str]:
    """Propagate sender TGID on TF_ONE_WAY Binder transactions in root pid_ns.

    Commercial HarmonyOS 6 RenderService sends both CommitTransaction and
    RegisterApplicationAgent with MessageOption::TF_ASYNC (TF_ONE_WAY) and
    validates / indexes the caller via IPCObjectStub::GetCallingPid().
    Stock Linux/Android binder_thread_read() zeroes trd->sender_pid (and
    binder_thread_sender_pid_set) whenever t->from == NULL (all TF_ONE_WAY
    transactions), even though binder_transaction() already recorded
    t->from_pid = proc->pid. That breaks:
      1. RSTransactionData::IsCallingPidValid(callingPid=0, nodeMap) -> drops
         all FormRenderService widget and non-system-app draw commands (desktop
         widgets flash cached snapshot on unlock then vanish into blank space).
      2. RSMainThread::RegisterApplicationAgent(pid=0, agent) -> every app
         overwrites slot 0 instead of registering its real PID, so RenderService
         never delivers RSAnimation finish callbacks ("SendCommand no
         application agent registered as pid ...", "Animation finish callback
         is not executed in estimated time"), stalling SceneBoard HiSearch /
         keyboard / gesture state machines.

    Restricting propagation to BR_TRANSACTION + TF_ONE_WAY + init_pid_ns keeps
    child-pid_ns Halium Android semantics 100% unchanged and alters zero
    headers, struct layouts, or exported symbols (0 KMI / kCFI drift).
    """
    binder_c = kdir / "drivers/android/binder.c"
    target = (
        "\t\t\ttrace_android_vh_sync_txn_recvd(thread->task, t_from->task);\n"
        "\t\t} else {\n"
        "\t\t\ttrd->sender_pid = 0;\n"
        "#ifdef CONFIG_BINDER_SENDER_INFO\n"
        "\t\t\tbinder_thread_sender_pid_set(thread, 0);\n"
        "#endif /* CONFIG_BINDER_SENDER_INFO */\n"
        "\t\t}\n"
    )
    replacement = (
        "\t\t\ttrace_android_vh_sync_txn_recvd(thread->task, t_from->task);\n"
        "\t\t} else if (cmd == BR_TRANSACTION && (t->flags & TF_ONE_WAY) &&\n"
        "\t\t\t   t->from_pid > 0 &&\n"
        "\t\t\t   task_active_pid_ns(current) == &init_pid_ns) {\n"
        "\t\t\t/* HarmonyOS IPC relies on real sender_pid for async\n"
        "\t\t\t * (TF_ONE_WAY) calls (e.g. RenderService CommitTransaction\n"
        "\t\t\t * & RegisterApplicationAgent). Preserve sender_pid=0 for\n"
        "\t\t\t * child pid_ns (Halium Android). */\n"
        "\t\t\ttrd->sender_pid = t->from_pid;\n"
        "#ifdef CONFIG_BINDER_SENDER_INFO\n"
        "\t\t\tbinder_thread_sender_pid_set(thread, t->from_pid);\n"
        "#endif /* CONFIG_BINDER_SENDER_INFO */\n"
        "\t\t} else {\n"
        "\t\t\ttrd->sender_pid = 0;\n"
        "#ifdef CONFIG_BINDER_SENDER_INFO\n"
        "\t\t\tbinder_thread_sender_pid_set(thread, 0);\n"
        "#endif /* CONFIG_BINDER_SENDER_INFO */\n"
        "\t\t}\n"
    )
    return {
        "binder_oneway_sender_pid": _replace_once(
            binder_c,
            target,
            replacement,
            "trd->sender_pid = t->from_pid;",
        )
    }


def patch_cgroup_memcg_zswapd_aliases(kdir: Path) -> dict[str, str]:
    """Alias OPLUS hybridswap memory.swapd_* cftypes to Huawei memory.zswapd_*.

    Commercial HarmonyOS 6 memmgrservice (SA 1909) writes/reads
    `/dev/memcg/memory.zswapd_single_memcg_param` inside
    `MemcgMgr::SetRootMemcgPara()` -> `ReclaimStrategyManager::Init()`.
    OnePlus 12's `oplus_bsp_hybridswap_zram.ko` provides the exact same
    kernel interface (`memcg score / ub_mem2zram_ratio / ub_zram2ufs_ratio /
    refault_threshold`), but registers its legacy memory cgroup files as
    `memory.swapd_*` (without the leading 'z').

    Without `memory.zswapd_single_memcg_param`, `MemMgrService::OnStart()`
    aborts before `Publish(this)`, leaving SA 1909 permanently unpublished.
    Every `MemMgrClient::GetMemMgrService()` call across `inputmethod_service`,
    `SceneBoard`, `deviceauth_service`, and `device_manager` then stalls in
    `SystemAbilityManager::GetSystemAbility(1909)` for ~1.22 s per call
    (causing 3.6+ s `THREAD_BLOCK_3S` freezes whenever the soft keyboard or
    HiSearch opens/closes).

    Cloning `swapd_*` legacy memory cftypes to `zswapd_*` inside
    `kernel/cgroup/cgroup.c:cgroup_add_legacy_cftypes()` keeps all headers
    and exported symbols untouched (0 KMI / kCFI drift) while preserving
    stock OPLUS `memory.swapd_*` nodes intact.
    """
    cgroup_c = kdir / "kernel/cgroup/cgroup.c"
    target = (
        "int cgroup_add_legacy_cftypes(struct cgroup_subsys *ss, struct cftype *cfts)\n"
        "{\n"
        "\tstruct cftype *cft;\n"
        "\n"
        "\tfor (cft = cfts; cft && cft->name[0] != '\\0'; cft++)\n"
        "\t\tcft->flags |= __CFTYPE_NOT_ON_DFL;\n"
        "\treturn cgroup_add_cftypes(ss, cfts);\n"
        "}\n"
    )
    replacement = (
        "int cgroup_add_legacy_cftypes(struct cgroup_subsys *ss, struct cftype *cfts)\n"
        "{\n"
        "\tstruct cftype *cft;\n"
        "\tint ret;\n"
        "\n"
        "\tfor (cft = cfts; cft && cft->name[0] != '\\0'; cft++)\n"
        "\t\tcft->flags |= __CFTYPE_NOT_ON_DFL;\n"
        "\tret = cgroup_add_cftypes(ss, cfts);\n"
        "\t/* Expose HarmonyOS memory.zswapd_* aliases for OPLUS hybridswap\n"
        "\t * memory.swapd_* cftypes so Commercial memmgrservice (SA 1909)\n"
        "\t * initializes and publishes cleanly with zero KMI drift. */\n"
        "\tif (!ret && ss && ss->name && !strcmp(ss->name, \"memory\") && cfts) {\n"
        "\t\tsize_t n = 0;\n"
        "\n"
        "\t\tfor (cft = cfts; cft->name[0] != '\\0'; cft++) {\n"
        "\t\t\tif (!strncmp(cft->name, \"swapd_\", 6))\n"
        "\t\t\t\tn++;\n"
        "\t\t}\n"
        "\t\tif (n) {\n"
        "\t\t\tstruct cftype *aliases = kcalloc(n + 1, sizeof(*aliases), GFP_KERNEL);\n"
        "\n"
        "\t\t\tif (aliases) {\n"
        "\t\t\t\tsize_t i = 0;\n"
        "\n"
        "\t\t\t\tfor (cft = cfts; cft->name[0] != '\\0'; cft++) {\n"
        "\t\t\t\t\tif (strncmp(cft->name, \"swapd_\", 6))\n"
        "\t\t\t\t\t\tcontinue;\n"
        "\t\t\t\t\taliases[i] = *cft;\n"
        "\t\t\t\t\taliases[i].ss = NULL;\n"
        "\t\t\t\t\taliases[i].kf_ops = NULL;\n"
        "\t\t\t\t\taliases[i].file_offset = 0;\n"
        "\t\t\t\t\taliases[i].flags &= ~__CFTYPE_ADDED;\n"
        "\t\t\t\t\tmemset(&aliases[i].node, 0, sizeof(aliases[i].node));\n"
        "\t\t\t\t\taliases[i].name[0] = 'z';\n"
        "\t\t\t\t\tstrscpy(aliases[i].name + 1, cft->name,\n"
        "\t\t\t\t\t\tsizeof(aliases[i].name) - 1);\n"
        "\t\t\t\t\ti++;\n"
        "\t\t\t\t}\n"
        "\t\t\t\tif (cgroup_add_cftypes(ss, aliases))\n"
        "\t\t\t\t\tkfree(aliases);\n"
        "\t\t\t}\n"
        "\t\t}\n"
        "\t}\n"
        "\treturn ret;\n"
        "}\n"
    )
    return {
        "cgroup_memcg_zswapd_aliases": _replace_once(
            cgroup_c,
            target,
            replacement,
            'strncmp(cft->name, "swapd_", 6)',
        )
    }


HOA_QOS_UCLAMP_C = r'''// SPDX-License-Identifier: GPL-2.0
/*
 * Zero-KMI-drift HarmonyOS 6 QoS / RTG / AuthCtrl -> Qualcomm WALT uclamp bridge.
 *
 * Exposes:
 *   - /proc/<pid>/task/<tid>/sched_qos_ctrl  (i.e. /proc/thread-self/sched_qos_ctrl)
 *   - /proc/<pid>/sched_rtg_ctrl             (i.e. /proc/self/sched_rtg_ctrl)
 *   - /dev/auth_ctrl                         (miscdevice 0666)
 *   - /proc/hoa_qos_stats                    (read-only telemetry)
 *
 * Uses external fixed-size hash/slot tables and stock GKI 6.1 sched_setattr_nocheck()
 * with CONFIG_UCLAMP_TASK=y — ZERO modifications to struct task_struct or any
 * protected GKI header, ZERO EXPORT_SYMBOL additions (0 KMI / kCFI drift).
 */
#include <linux/atomic.h>
#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/ioctl.h>
#include <linux/miscdevice.h>
#include <linux/pid.h>
#include <linux/proc_fs.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/seq_file.h>
#include <linux/spinlock.h>
#include <linux/uaccess.h>
#include <uapi/linux/sched/types.h>

#define HOA_QOS_IPC_MAGIC      0xCC
#define HOA_AUTH_IPC_MAGIC     0xCD
#define HOA_RTG_IPC_MAGIC      0xAB

#define HOA_NR_QOS             7
#define HOA_QOS_POLICY_MAX     6
#define HOA_QOS_SLOTS          1024
#define HOA_AUTH_SLOTS         256
#define HOA_RTG_MAX_GROUPS     16
#define HOA_RTG_MAX_TIDS       16

enum hoa_qos_op {
	HOA_QOS_APPLY = 1,
	HOA_QOS_LEAVE = 2,
	HOA_QOS_GET   = 3,
};

enum hoa_qos_cmd {
	HOA_QOS_CMD_CTRL        = 1,
	HOA_QOS_CMD_POLICY      = 2,
	HOA_QOS_CMD_THREAD_CTRL = 3,
};

enum hoa_auth_op {
	HOA_AUTH_ENABLE = 1,
	HOA_AUTH_DELETE = 2,
	HOA_AUTH_GET    = 3,
	HOA_AUTH_SWITCH = 4,
};

enum hoa_rtg_cmd {
	HOA_RTG_SET_ENABLE          = 1,
	HOA_RTG_SET_RTG             = 2,
	HOA_RTG_SET_CONFIG          = 3,
	HOA_RTG_SET_RTG_ATTR        = 4,
	HOA_RTG_BEGIN_FRAME_FREQ    = 5,
	HOA_RTG_END_FRAME_FREQ      = 6,
	HOA_RTG_END_SCENE           = 7,
	HOA_RTG_SET_MIN_UTIL        = 8,
	HOA_RTG_SET_MARGIN          = 9,
	HOA_RTG_LIST_RTG            = 10,
	HOA_RTG_LIST_RTG_THREAD     = 11,
	HOA_RTG_SEARCH_RTG          = 12,
	HOA_RTG_GET_ENABLE          = 13,
	HOA_RTG_SET_CHECKPOINT      = 14,
	HOA_RTG_SET_CHECKPOINT_RATE = 15,
	HOA_RTG_SET_MAX_UTIL        = 16,
};

struct hoa_qos_ctrl_data {
	int pid;
	unsigned int type;
	unsigned int level;
	int qos;
	int static_qos;
	int dynamic_qos;
	int tag_sched_enable;
};

struct hoa_qos_policy_entry {
	int nice;
	int latency_nice;
	int uclamp_min;
	int uclamp_max;
	int rt_sched_priority;
	int policy;
};

struct hoa_qos_policy_datas {
	int policy_type;
	unsigned int policy_flag;
	struct hoa_qos_policy_entry policys[HOA_NR_QOS];
};

struct hoa_auth_ctrl_data {
	unsigned int id;
	unsigned int type;
	unsigned int rtg_flag;
	unsigned int qos_flag;
	unsigned int status;
};

struct hoa_rtg_enable_data {
	int enable;
	int len;
	u64 data_ptr;
};

struct hoa_rtg_grp_data {
	int rtg_cmd;
	int grp_id;
	int prio_type;
	int rt_cnt;
	int tid_num;
	int tids[5];
};

struct hoa_rtg_state_data {
	int grp_id;
	int state_param;
	int extra;
};

struct hoa_qos_slot {
	pid_t pid;
	s8 level;
	u16 uclamp_min;
	u16 uclamp_max;
	s8 nice;
};

struct hoa_auth_slot {
	u32 key;
	u32 rtg_flag;
	u32 qos_flag;
	u32 status;
};

struct hoa_rtg_group {
	bool active;
	int grp_id;
	int prio_type;
	int min_util;
	int max_util;
	int tid_cnt;
	pid_t tids[HOA_RTG_MAX_TIDS];
};

static DEFINE_SPINLOCK(hoa_qos_lock);
static struct hoa_qos_slot hoa_qos_table[HOA_QOS_SLOTS];
static struct hoa_auth_slot hoa_auth_table[HOA_AUTH_SLOTS];
static struct hoa_qos_policy_datas hoa_policies[HOA_QOS_POLICY_MAX];
static bool hoa_policies_inited;

static DEFINE_SPINLOCK(hoa_rtg_lock);
static int hoa_rtg_enabled = 1;
static struct hoa_rtg_group hoa_rtg_groups[HOA_RTG_MAX_GROUPS];

static atomic64_t hoa_stat_qos_apply;
static atomic64_t hoa_stat_qos_leave;
static atomic64_t hoa_stat_qos_get;
static atomic64_t hoa_stat_qos_policy;
static atomic64_t hoa_stat_auth_ops;
static atomic64_t hoa_stat_rtg_ops;
static atomic64_t hoa_stat_rtg_frame_boost;
static atomic64_t hoa_stat_uclamp_applied;

/* SM8650 WALT baseline uclamp/nice targets per OHOS QoS level 0..6 */
static const struct {
	int nice;
	int umin;
	int umax;
} hoa_walt_defaults[HOA_NR_QOS] = {
	{  10,   0,  256 }, /* 0: QOS_BACKGROUND -> cap on Silver efficiency cores */
	{   5,   0,  400 }, /* 1: QOS_UTILITY */
	{   0,   0, 1024 }, /* 2: QOS_DEFAULT */
	{  -6, 256, 1024 }, /* 3: QOS_USER_INITIATED -> promote to Gold cores */
	{ -10, 448, 1024 }, /* 4: QOS_DEADLINE_REQUEST -> high Gold boost */
	{ -12, 576, 1024 }, /* 5: QOS_USER_INTERACTIVE -> UI/Render/Audio Prime/Gold boost */
	{ -16, 704, 1024 }, /* 6: QOS_MAX -> critical Render/Audio path */
};

static void hoa_init_default_policies_locked(void)
{
	int pt, lv;

	if (hoa_policies_inited)
		return;
	for (pt = 0; pt < HOA_QOS_POLICY_MAX; pt++) {
		hoa_policies[pt].policy_type = pt;
		hoa_policies[pt].policy_flag = 0x0f;
		for (lv = 0; lv < HOA_NR_QOS; lv++) {
			hoa_policies[pt].policys[lv].nice = hoa_walt_defaults[lv].nice;
			hoa_policies[pt].policys[lv].uclamp_min = hoa_walt_defaults[lv].umin;
			hoa_policies[pt].policys[lv].uclamp_max = hoa_walt_defaults[lv].umax;
		}
	}
	hoa_policies_inited = true;
}

static struct task_struct *hoa_find_get_task(int pid)
{
	struct task_struct *t;

	rcu_read_lock();
	t = (pid > 0) ? find_task_by_vpid(pid) : current;
	if (t)
		get_task_struct(t);
	rcu_read_unlock();
	return t;
}

static void hoa_apply_walt_uclamp(struct task_struct *t, int nice_val, int umin, int umax)
{
	struct sched_attr attr;
	int ret;

	if (!t || (t->flags & PF_KTHREAD))
		return;
	if (t->policy == SCHED_DEADLINE)
		return;

	umin = clamp_val(umin, 0, 1024);
	umax = clamp_val(umax, umin, 1024);
	nice_val = clamp_val(nice_val, -20, 19);

	memset(&attr, 0, sizeof(attr));
	attr.size = sizeof(attr);
	attr.sched_policy = t->policy;
	attr.sched_flags = SCHED_FLAG_UTIL_CLAMP_MIN | SCHED_FLAG_UTIL_CLAMP_MAX;
	attr.sched_util_min = (u32)umin;
	attr.sched_util_max = (u32)umax;
	if (t->policy == SCHED_FIFO || t->policy == SCHED_RR) {
		attr.sched_priority = t->rt_priority;
	} else {
		attr.sched_nice = nice_val;
	}

	ret = sched_setattr_nocheck(t, &attr);
	if (!ret)
		atomic64_inc(&hoa_stat_uclamp_applied);
}

static int hoa_lookup_policy_type_locked(struct task_struct *t)
{
	u32 uid = from_kuid_munged(&init_user_ns, task_uid(t));
	u32 pid = (u32)task_tgid_vnr(t);
	unsigned int idx;
	int i;

	for (i = 0; i < 2; i++) {
		u32 k = (i == 0) ? pid : uid;

		idx = k & (HOA_AUTH_SLOTS - 1);
		if (hoa_auth_table[idx].key == k && hoa_auth_table[idx].status >= 2 &&
		    hoa_auth_table[idx].status <= 4)
			return (int)hoa_auth_table[idx].status;
	}
	if (uid < 10000)
		return 2; /* QOS_POLICY_SYSTEM_SERVER */
	return 3; /* QOS_POLICY_FRONT */
}

static long hoa_qos_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	unsigned int type = _IOC_TYPE(cmd);
	unsigned int nr = _IOC_NR(cmd);
	unsigned int sz = _IOC_SIZE(cmd);

	if (type != HOA_QOS_IPC_MAGIC)
		return -ENOTTY;

	if (nr == HOA_QOS_CMD_POLICY) {
		struct hoa_qos_policy_datas pd;
		unsigned long flags;
		size_t cpy = min_t(size_t, sz ? sz : sizeof(pd), sizeof(pd));

		memset(&pd, 0, sizeof(pd));
		if (copy_from_user(&pd, (void __user *)arg, cpy))
			return -EFAULT;
		spin_lock_irqsave(&hoa_qos_lock, flags);
		hoa_init_default_policies_locked();
		if (pd.policy_type > 0 && pd.policy_type < HOA_QOS_POLICY_MAX)
			hoa_policies[pd.policy_type] = pd;
		spin_unlock_irqrestore(&hoa_qos_lock, flags);
		atomic64_inc(&hoa_stat_qos_policy);
		return 0;
	}

	if (nr == HOA_QOS_CMD_THREAD_CTRL)
		return 0;

	if (nr != HOA_QOS_CMD_CTRL)
		return -EINVAL;

	{
		struct hoa_qos_ctrl_data d;
		struct task_struct *t;
		pid_t tnr;
		unsigned int slot;
		unsigned long flags;
		size_t cpy = min_t(size_t, sz ? sz : 16, sizeof(d));

		memset(&d, 0, sizeof(d));
		if (cpy < 16 || copy_from_user(&d, (void __user *)arg, cpy))
			return -EFAULT;

		t = hoa_find_get_task(d.pid);
		if (!t)
			return -ESRCH;
		tnr = pid_nr(task_pid(t));
		slot = ((unsigned int)tnr) & (HOA_QOS_SLOTS - 1);

		if (d.type == HOA_QOS_APPLY) {
			int lv = (d.level < HOA_NR_QOS) ? (int)d.level : (HOA_NR_QOS - 1);
			int pt, nice_v, umin, umax;
			struct hoa_qos_policy_entry pe;

			spin_lock_irqsave(&hoa_qos_lock, flags);
			hoa_init_default_policies_locked();
			pt = hoa_lookup_policy_type_locked(t);
			pe = hoa_policies[pt].policys[lv];
			/* Combine Huawei policy with SM8650 WALT uclamp boost floors */
			nice_v = pe.nice ? pe.nice : hoa_walt_defaults[lv].nice;
			umin = max(pe.uclamp_min, hoa_walt_defaults[lv].umin);
			umax = (pe.uclamp_max > 0 && pe.uclamp_max <= 1024)
				? pe.uclamp_max : hoa_walt_defaults[lv].umax;
			if (pt == 4 /* BACK */ && umax > 400) {
				umin = 0;
				umax = 384;
			}
			if (umax < umin)
				umax = umin;
			hoa_qos_table[slot].pid = tnr;
			hoa_qos_table[slot].level = (s8)lv;
			hoa_qos_table[slot].uclamp_min = (u16)umin;
			hoa_qos_table[slot].uclamp_max = (u16)umax;
			hoa_qos_table[slot].nice = (s8)nice_v;
			spin_unlock_irqrestore(&hoa_qos_lock, flags);

			hoa_apply_walt_uclamp(t, nice_v, umin, umax);
			put_task_struct(t);
			atomic64_inc(&hoa_stat_qos_apply);
			return 0;
		} else if (d.type == HOA_QOS_LEAVE) {
			spin_lock_irqsave(&hoa_qos_lock, flags);
			if (hoa_qos_table[slot].pid == tnr) {
				hoa_qos_table[slot].pid = 0;
				hoa_qos_table[slot].level = -1;
			}
			spin_unlock_irqrestore(&hoa_qos_lock, flags);

			hoa_apply_walt_uclamp(t, 0, 0, 1024);
			put_task_struct(t);
			atomic64_inc(&hoa_stat_qos_leave);
			return 0;
		} else if (d.type == HOA_QOS_GET) {
			int cur_lv = -1;

			spin_lock_irqsave(&hoa_qos_lock, flags);
			if (hoa_qos_table[slot].pid == tnr)
				cur_lv = hoa_qos_table[slot].level;
			spin_unlock_irqrestore(&hoa_qos_lock, flags);

			put_task_struct(t);
			d.qos = cur_lv;
			d.static_qos = cur_lv;
			d.dynamic_qos = -1;
			atomic64_inc(&hoa_stat_qos_get);
			if (copy_to_user((void __user *)arg, &d, cpy))
				return -EFAULT;
			return 0;
		}
		put_task_struct(t);
		return -EINVAL;
	}
}

static long hoa_auth_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct hoa_auth_ctrl_data d;
	unsigned int idx;
	unsigned long flags;

	if (_IOC_TYPE(cmd) != HOA_AUTH_IPC_MAGIC)
		return -ENOTTY;
	if (copy_from_user(&d, (void __user *)arg, sizeof(d)))
		return -EFAULT;

	idx = d.id & (HOA_AUTH_SLOTS - 1);
	spin_lock_irqsave(&hoa_qos_lock, flags);
	if (d.type == HOA_AUTH_ENABLE || d.type == HOA_AUTH_SWITCH) {
		hoa_auth_table[idx].key = d.id;
		hoa_auth_table[idx].rtg_flag = d.rtg_flag;
		hoa_auth_table[idx].qos_flag = d.qos_flag;
		hoa_auth_table[idx].status = d.status;
	} else if (d.type == HOA_AUTH_DELETE) {
		if (hoa_auth_table[idx].key == d.id) {
			hoa_auth_table[idx].key = 0;
			hoa_auth_table[idx].status = 1;
		}
	} else if (d.type == HOA_AUTH_GET) {
		if (hoa_auth_table[idx].key == d.id) {
			d.rtg_flag = hoa_auth_table[idx].rtg_flag;
			d.qos_flag = hoa_auth_table[idx].qos_flag;
			d.status = hoa_auth_table[idx].status;
		} else {
			d.rtg_flag = 0x1fff;
			d.qos_flag = 0x0003;
			d.status = 3;
		}
	}
	spin_unlock_irqrestore(&hoa_qos_lock, flags);
	atomic64_inc(&hoa_stat_auth_ops);
	if (d.type == HOA_AUTH_GET && copy_to_user((void __user *)arg, &d, sizeof(d)))
		return -EFAULT;
	return 0;
}

static void hoa_rtg_boost_group_tids(const pid_t *tids, int cnt, int umin, int umax)
{
	int i;

	for (i = 0; i < cnt; i++) {
		struct task_struct *t;
		int nice_v = (umin >= 400) ? -10 : 0;

		if (tids[i] <= 0)
			continue;
		t = hoa_find_get_task(tids[i]);
		if (!t)
			continue;
		if (umin == 0 && umax == 1024) {
			unsigned long flags;
			unsigned int slot = ((unsigned int)pid_nr(task_pid(t))) & (HOA_QOS_SLOTS - 1);

			spin_lock_irqsave(&hoa_qos_lock, flags);
			if (hoa_qos_table[slot].pid == pid_nr(task_pid(t)) &&
			    hoa_qos_table[slot].level >= 0) {
				umin = hoa_qos_table[slot].uclamp_min;
				umax = hoa_qos_table[slot].uclamp_max;
				nice_v = hoa_qos_table[slot].nice;
			}
			spin_unlock_irqrestore(&hoa_qos_lock, flags);
		}
		hoa_apply_walt_uclamp(t, nice_v, umin, umax);
		put_task_struct(t);
	}
}

static long hoa_rtg_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	unsigned int nr = _IOC_NR(cmd);
	unsigned long flags;
	int i, j;

	if (_IOC_TYPE(cmd) != HOA_RTG_IPC_MAGIC)
		return -ENOTTY;

	atomic64_inc(&hoa_stat_rtg_ops);

	switch (nr) {
	case HOA_RTG_SET_ENABLE: {
		struct hoa_rtg_enable_data ed;

		if (copy_from_user(&ed, (void __user *)arg, sizeof(ed)))
			return -EFAULT;
		spin_lock_irqsave(&hoa_rtg_lock, flags);
		hoa_rtg_enabled = ed.enable ? 1 : 0;
		spin_unlock_irqrestore(&hoa_rtg_lock, flags);
		return 0;
	}
	case HOA_RTG_GET_ENABLE: {
		struct hoa_rtg_enable_data ed;

		memset(&ed, 0, sizeof(ed));
		spin_lock_irqsave(&hoa_rtg_lock, flags);
		ed.enable = hoa_rtg_enabled;
		spin_unlock_irqrestore(&hoa_rtg_lock, flags);
		if (copy_to_user((void __user *)arg, &ed, sizeof(ed)))
			return -EFAULT;
		return hoa_rtg_enabled;
	}
	case HOA_RTG_SET_RTG: {
		struct hoa_rtg_grp_data gd;
		int ret = 0;

		memset(&gd, 0, sizeof(gd));
		if (copy_from_user(&gd, (void __user *)arg, sizeof(gd)))
			return -EFAULT;

		spin_lock_irqsave(&hoa_rtg_lock, flags);
		if (gd.rtg_cmd == 0 /* CREATE */) {
			ret = -ENOSPC;
			for (i = 0; i < HOA_RTG_MAX_GROUPS; i++) {
				if (!hoa_rtg_groups[i].active) {
					memset(&hoa_rtg_groups[i], 0, sizeof(hoa_rtg_groups[i]));
					hoa_rtg_groups[i].active = true;
					hoa_rtg_groups[i].grp_id = i + 2;
					hoa_rtg_groups[i].prio_type = gd.prio_type;
					hoa_rtg_groups[i].max_util = 1024;
					ret = hoa_rtg_groups[i].grp_id;
					break;
				}
			}
		} else if (gd.rtg_cmd == 1 || gd.rtg_cmd == 5 /* ADD / ADD_BLUE */) {
			int idx = gd.grp_id - 2;
			int n = clamp_val(gd.tid_num, 0, 5);

			if (idx < 0 || idx >= HOA_RTG_MAX_GROUPS)
				idx = 0;
			if (!hoa_rtg_groups[idx].active) {
				memset(&hoa_rtg_groups[idx], 0, sizeof(hoa_rtg_groups[idx]));
				hoa_rtg_groups[idx].active = true;
				hoa_rtg_groups[idx].grp_id = idx + 2;
				hoa_rtg_groups[idx].max_util = 1024;
			}
			for (j = 0; j < n; j++) {
				pid_t tid = gd.tids[j];
				bool exists = false;

				if (tid <= 0)
					continue;
				for (i = 0; i < hoa_rtg_groups[idx].tid_cnt; i++) {
					if (hoa_rtg_groups[idx].tids[i] == tid) {
						exists = true;
						break;
					}
				}
				if (!exists && hoa_rtg_groups[idx].tid_cnt < HOA_RTG_MAX_TIDS)
					hoa_rtg_groups[idx].tids[hoa_rtg_groups[idx].tid_cnt++] = tid;
			}
		} else if (gd.rtg_cmd == 2 || gd.rtg_cmd == 6 /* REMOVE */) {
			int n = clamp_val(gd.tid_num, 0, 5);

			for (i = 0; i < HOA_RTG_MAX_GROUPS; i++) {
				if (!hoa_rtg_groups[i].active)
					continue;
				for (j = 0; j < n; j++) {
					int k;

					for (k = 0; k < hoa_rtg_groups[i].tid_cnt; k++) {
						if (hoa_rtg_groups[i].tids[k] == gd.tids[j]) {
							hoa_rtg_groups[i].tids[k] =
								hoa_rtg_groups[i].tids[--hoa_rtg_groups[i].tid_cnt];
							break;
						}
					}
				}
			}
		} else if (gd.rtg_cmd == 3 || gd.rtg_cmd == 4 /* CLEAR / DESTROY */) {
			int idx = gd.grp_id - 2;

			if (idx >= 0 && idx < HOA_RTG_MAX_GROUPS) {
				hoa_rtg_groups[idx].tid_cnt = 0;
				if (gd.rtg_cmd == 4)
					hoa_rtg_groups[idx].active = false;
			}
		}
		spin_unlock_irqrestore(&hoa_rtg_lock, flags);
		return ret;
	}
	case HOA_RTG_BEGIN_FRAME_FREQ:
	case HOA_RTG_SET_MIN_UTIL:
	case HOA_RTG_END_FRAME_FREQ:
	case HOA_RTG_END_SCENE:
	case HOA_RTG_SET_MAX_UTIL: {
		struct hoa_rtg_state_data sd;
		pid_t snap[HOA_RTG_MAX_TIDS];
		int snap_cnt = 0;
		int umin = 0, umax = 1024;
		int idx;

		memset(&sd, 0, sizeof(sd));
		if (copy_from_user(&sd, (void __user *)arg,
				   min_t(size_t, _IOC_SIZE(cmd) ? _IOC_SIZE(cmd) : sizeof(sd), sizeof(sd))))
			return -EFAULT;

		spin_lock_irqsave(&hoa_rtg_lock, flags);
		idx = (sd.grp_id >= 2 && sd.grp_id < 2 + HOA_RTG_MAX_GROUPS) ? (sd.grp_id - 2) : -1;
		if (idx < 0) {
			pid_t me = task_pid_vnr(current);

			for (i = 0; i < HOA_RTG_MAX_GROUPS && idx < 0; i++) {
				if (!hoa_rtg_groups[i].active)
					continue;
				for (j = 0; j < hoa_rtg_groups[i].tid_cnt; j++) {
					if (hoa_rtg_groups[i].tids[j] == me) {
						idx = i;
						break;
					}
				}
			}
		}
		if (idx >= 0 && hoa_rtg_groups[idx].active) {
			if (nr == HOA_RTG_BEGIN_FRAME_FREQ) {
				hoa_rtg_groups[idx].min_util = 512;
				umin = 512;
				umax = hoa_rtg_groups[idx].max_util ? hoa_rtg_groups[idx].max_util : 1024;
			} else if (nr == HOA_RTG_SET_MIN_UTIL) {
				umin = clamp_val(sd.state_param, 0, 896);
				hoa_rtg_groups[idx].min_util = umin;
				umax = hoa_rtg_groups[idx].max_util ? hoa_rtg_groups[idx].max_util : 1024;
			} else if (nr == HOA_RTG_SET_MAX_UTIL) {
				umax = clamp_val(sd.state_param, 128, 1024);
				hoa_rtg_groups[idx].max_util = umax;
				umin = min(hoa_rtg_groups[idx].min_util, umax);
			} else {
				hoa_rtg_groups[idx].min_util = 0;
				umin = 0;
				umax = 1024;
			}
			snap_cnt = hoa_rtg_groups[idx].tid_cnt;
			memcpy(snap, hoa_rtg_groups[idx].tids, snap_cnt * sizeof(pid_t));
		}
		spin_unlock_irqrestore(&hoa_rtg_lock, flags);

		if (snap_cnt > 0) {
			hoa_rtg_boost_group_tids(snap, snap_cnt, umin, umax);
			if (nr == HOA_RTG_BEGIN_FRAME_FREQ || nr == HOA_RTG_SET_MIN_UTIL)
				atomic64_inc(&hoa_stat_rtg_frame_boost);
		}
		return 0;
	}
	case HOA_RTG_SEARCH_RTG: {
		struct hoa_rtg_state_data sd;
		int found = 0;

		memset(&sd, 0, sizeof(sd));
		if (copy_from_user(&sd, (void __user *)arg,
				   min_t(size_t, _IOC_SIZE(cmd) ? _IOC_SIZE(cmd) : sizeof(sd), sizeof(sd))))
			return -EFAULT;
		spin_lock_irqsave(&hoa_rtg_lock, flags);
		for (i = 0; i < HOA_RTG_MAX_GROUPS && !found; i++) {
			if (!hoa_rtg_groups[i].active)
				continue;
			for (j = 0; j < hoa_rtg_groups[i].tid_cnt; j++) {
				if (hoa_rtg_groups[i].tids[j] == sd.state_param) {
					found = hoa_rtg_groups[i].grp_id;
					break;
				}
			}
		}
		spin_unlock_irqrestore(&hoa_rtg_lock, flags);
		return found;
	}
	case HOA_RTG_SET_CONFIG:
	case HOA_RTG_SET_RTG_ATTR:
	case HOA_RTG_SET_MARGIN:
	case HOA_RTG_LIST_RTG:
	case HOA_RTG_LIST_RTG_THREAD:
	case HOA_RTG_SET_CHECKPOINT:
	case HOA_RTG_SET_CHECKPOINT_RATE:
		return 0;
	default:
		return 0;
	}
}

const struct file_operations hoa_proc_qos_ctrl_ops = {
	.unlocked_ioctl = hoa_qos_ioctl,
	.compat_ioctl   = hoa_qos_ioctl,
	.llseek         = noop_llseek,
};

const struct file_operations hoa_proc_rtg_ctrl_ops = {
	.unlocked_ioctl = hoa_rtg_ioctl,
	.compat_ioctl   = hoa_rtg_ioctl,
	.llseek         = noop_llseek,
};

static const struct file_operations hoa_auth_ctrl_fops = {
	.owner          = THIS_MODULE,
	.unlocked_ioctl = hoa_auth_ioctl,
	.compat_ioctl   = hoa_auth_ioctl,
	.llseek         = noop_llseek,
};

static struct miscdevice hoa_auth_ctrl_misc = {
	.minor = MISC_DYNAMIC_MINOR,
	.name  = "auth_ctrl",
	.fops  = &hoa_auth_ctrl_fops,
	.mode  = 0666,
};

static int hoa_qos_stats_show(struct seq_file *m, void *v)
{
	unsigned long flags;
	int active_qos = 0, active_rtg = 0, i;

	spin_lock_irqsave(&hoa_qos_lock, flags);
	for (i = 0; i < HOA_QOS_SLOTS; i++) {
		if (hoa_qos_table[i].pid > 0 && hoa_qos_table[i].level >= 0)
			active_qos++;
	}
	spin_unlock_irqrestore(&hoa_qos_lock, flags);

	spin_lock_irqsave(&hoa_rtg_lock, flags);
	for (i = 0; i < HOA_RTG_MAX_GROUPS; i++) {
		if (hoa_rtg_groups[i].active)
			active_rtg++;
	}
	spin_unlock_irqrestore(&hoa_rtg_lock, flags);

	seq_printf(m,
		   "qos_apply=%lld\n"
		   "qos_leave=%lld\n"
		   "qos_get=%lld\n"
		   "qos_policy=%lld\n"
		   "auth_ops=%lld\n"
		   "rtg_ops=%lld\n"
		   "rtg_frame_boost=%lld\n"
		   "uclamp_applied=%lld\n"
		   "active_qos_slots=%d\n"
		   "active_rtg_groups=%d\n",
		   atomic64_read(&hoa_stat_qos_apply),
		   atomic64_read(&hoa_stat_qos_leave),
		   atomic64_read(&hoa_stat_qos_get),
		   atomic64_read(&hoa_stat_qos_policy),
		   atomic64_read(&hoa_stat_auth_ops),
		   atomic64_read(&hoa_stat_rtg_ops),
		   atomic64_read(&hoa_stat_rtg_frame_boost),
		   atomic64_read(&hoa_stat_uclamp_applied),
		   active_qos,
		   active_rtg);
	return 0;
}

static int __init hoa_qos_uclamp_init(void)
{
	unsigned long flags;
	int ret;

	spin_lock_irqsave(&hoa_qos_lock, flags);
	hoa_init_default_policies_locked();
	spin_unlock_irqrestore(&hoa_qos_lock, flags);

	ret = misc_register(&hoa_auth_ctrl_misc);
	if (ret)
		pr_warn("hoa_qos_uclamp: misc_register(auth_ctrl) failed: %d\n", ret);
	proc_create_single("hoa_qos_stats", 0444, NULL, hoa_qos_stats_show);
	pr_info("hoa_qos_uclamp: HarmonyOS 6 QoS/RTG/AuthCtrl -> WALT uclamp bridge ready\n");
	return 0;
}
device_initcall(hoa_qos_uclamp_init);
'''


def patch_sched_qos_rtg_uclamp(kdir: Path) -> dict[str, str]:
    """Install zero-KMI-drift HarmonyOS 6 QoS/RTG/AuthCtrl -> WALT uclamp bridge.

    Commercial HarmonyOS 6 ffrt, qos_manager (libqos.z.so), resource_schedule_service,
    AudioQosManager, SceneBoard, and RenderService open:
      - /proc/thread-self/sched_qos_ctrl  (ioctl magic 0xCC: QOS_APPLY/LEAVE/GET/POLICY)
      - /proc/self/sched_rtg_ctrl         (ioctl magic 0xAB: RTG frame/util boost)
      - /dev/auth_ctrl                    (ioctl magic 0xCD: UID/PID QoS auth)

    On stock SM8650 GKI 6.1.157 these nodes do not exist (errno = ENOENT), so
    all HarmonyOS QoS & frame-aware RTG scheduling hints are silently dropped.
    This patch writes standalone `kernel/sched/hoa_qos_uclamp.c` (0 EXPORT_SYMBOL,
    0 header/struct edits -> 0 KMI / kCFI drift) and wires its file_operations
    into `fs/proc/base.c`, translating HarmonyOS QoS/RTG hints directly into
    native Qualcomm WALT `uclamp_min`/`uclamp_max` + `nice` via
    `sched_setattr_nocheck()`.
    """
    res: dict[str, str] = {}
    qos_c = kdir / "kernel/sched/hoa_qos_uclamp.c"
    if qos_c.exists() and qos_c.read_text(encoding="utf-8") == HOA_QOS_UCLAMP_C:
        res["hoa_qos_uclamp_c"] = "already_applied"
    else:
        qos_c.write_text(HOA_QOS_UCLAMP_C, encoding="utf-8")
        res["hoa_qos_uclamp_c"] = "applied"

    res["sched_makefile"] = _replace_once(
        kdir / "kernel/sched/Makefile",
        "obj-y += build_utility.o\n",
        "obj-y += build_utility.o\nobj-y += hoa_qos_uclamp.o\n",
        "hoa_qos_uclamp.o",
    )

    base_c = kdir / "fs/proc/base.c"
    res["proc_base_extern"] = _replace_once(
        base_c,
        "static const struct file_operations proc_task_operations;\n",
        "extern const struct file_operations hoa_proc_qos_ctrl_ops;\n"
        "extern const struct file_operations hoa_proc_rtg_ctrl_ops;\n"
        "static const struct file_operations proc_task_operations;\n",
        "hoa_proc_qos_ctrl_ops",
    )
    res["proc_base_tgid"] = _replace_once(
        base_c,
        "#ifdef CONFIG_DMA_SHARED_BUFFER\n"
        '\tONE("dmabuf_rss", 0444, proc_dmabuf_rss_show),\n'
        '\tREG("dmabuf_rss_hwm", 0644, proc_dmabuf_rss_hwm_operations),\n'
        '\tONE("dmabuf_pss", 0444, proc_dmabuf_pss_show),\n'
        "#endif\n"
        "};\n",
        "#ifdef CONFIG_DMA_SHARED_BUFFER\n"
        '\tONE("dmabuf_rss", 0444, proc_dmabuf_rss_show),\n'
        '\tREG("dmabuf_rss_hwm", 0644, proc_dmabuf_rss_hwm_operations),\n'
        '\tONE("dmabuf_pss", 0444, proc_dmabuf_pss_show),\n'
        "#endif\n"
        '\tREG("sched_qos_ctrl", 0666, hoa_proc_qos_ctrl_ops),\n'
        '\tREG("sched_rtg_ctrl", 0666, hoa_proc_rtg_ctrl_ops),\n'
        "};\n",
        'REG("sched_qos_ctrl", 0666, hoa_proc_qos_ctrl_ops),\n\tREG("sched_rtg_ctrl", 0666, hoa_proc_rtg_ctrl_ops),\n};\n\nstatic int proc_tgid_base_readdir',
    )
    res["proc_base_tid"] = _replace_once(
        base_c,
        "#ifdef CONFIG_CPU_FREQ_TIMES\n"
        '\tONE("time_in_state", 0444, proc_time_in_state_show),\n'
        "#endif\n"
        "};\n",
        "#ifdef CONFIG_CPU_FREQ_TIMES\n"
        '\tONE("time_in_state", 0444, proc_time_in_state_show),\n'
        "#endif\n"
        '\tREG("sched_qos_ctrl", 0666, hoa_proc_qos_ctrl_ops),\n'
        '\tREG("sched_rtg_ctrl", 0666, hoa_proc_rtg_ctrl_ops),\n'
        "};\n",
        'REG("sched_qos_ctrl", 0666, hoa_proc_qos_ctrl_ops),\n\tREG("sched_rtg_ctrl", 0666, hoa_proc_rtg_ctrl_ops),\n};\n\nstatic int proc_tid_base_readdir',
    )
    return res


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Zero-KMI-drift SM8650 6.1.157 CodeSign+XPM+fs-verity patcher")
    ap.add_argument("--kernel-dir", required=True, help="Path to 6.1.157 common/ kernel tree")
    ap.add_argument("--common-modules", required=True, help="Path to OpenHarmony kernel/linux/common_modules")
    args = ap.parse_args(argv)

    kdir = Path(args.kernel_dir).resolve()
    cmods = Path(args.common_modules).resolve()

    before_sha = {h: _sha256(kdir / h) for h in PROTECTED_HEADERS}

    report = {
        "kernel_dir": str(kdir),
        "headers_and_hck": stage_headers_and_hck(kdir),
        "fsverity_and_f2fs": patch_fsverity_and_f2fs(kdir),
        "timerfd_poweroff_alarm": patch_timerfd_poweroff_alarm(kdir),
        "binder_oneway_sender_pid": patch_binder_oneway_sender_pid(kdir),
        "cgroup_memcg_zswapd_aliases": patch_cgroup_memcg_zswapd_aliases(kdir),
        "sched_qos_rtg_uclamp": patch_sched_qos_rtg_uclamp(kdir),
        "code_sign_and_xpm": stage_code_sign_and_xpm(kdir, cmods),
    }

    after_sha = {h: _sha256(kdir / h) for h in PROTECTED_HEADERS}
    mutated = [h for h in PROTECTED_HEADERS if before_sha[h] != after_sha[h]]
    if mutated:
        raise RuntimeError(f"KMI VIOLATION: protected headers mutated: {mutated}")

    report["protected_headers_verified_unchanged"] = len(PROTECTED_HEADERS)
    report["protected_headers_mutated"] = mutated
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
