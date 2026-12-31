/* SPDX-License-Identifier: GPL-2.0 */
/*
 * binder_token_store.h — KMI-safe out-of-struct storage for OpenHarmony
 * binder access-token and sender-info metadata on SM8650 GKI 6.1.
 *
 * Why this exists:
 *   Oniro's generic GKI 6.1 ohos-adaptation.patch inserts `struct access_token`
 *   and `__u64 sender_pid_nr` directly into `struct binder_thread` and
 *   `u64 sender_tokenid / first_tokenid` directly into `struct binder_transaction`
 *   (drivers/android/binder_internal.h).
 *
 *   On OnePlus 12 (SM8650 / pineapple, GKI 6.1.141), `android/abi_gki_aarch64_qcom`
 *   imports `__traceiter_binder_transaction_received` (whose genksyms CRC expands
 *   `struct binder_transaction`) and `android/abi_gki_aarch64_oplus` imports 30
 *   `android_vh_binder_*` vendor hooks whose callbacks dereference `struct
 *   binder_thread *` and `struct binder_transaction *` at stock field offsets.
 *   Mutating either struct breaks MODVERSIONS CRCs AND shifts `binder_thread->task`
 *   (+40 bytes) and `binder_transaction->android_vendor_data1` (+16 bytes),
 *   breaking stock QCOM/OPLUS vendor modules.
 *
 *   This side-table keeps all OHOS binder metadata in external sharded
 *   RCU/spinlock hash tables keyed by object pointer, leaving `binder_internal.h`
 *   and all GKI KMI structs 100% byte-identical to stock OnePlus 12 6.1.141.
 *
 * Consumers: vmlinux-builtin drivers/android/binder.c only (zero EXPORT_SYMBOLs).
 */

#ifndef _DRIVERS_ANDROID_BINDER_TOKEN_STORE_H
#define _DRIVERS_ANDROID_BINDER_TOKEN_STORE_H

#include <linux/types.h>

struct binder_transaction;
struct binder_thread;

#if defined(CONFIG_ACCESS_TOKENID) || defined(CONFIG_BINDER_SENDER_INFO)
int __init binder_token_store_init(void);

void binder_txn_token_set(const struct binder_transaction *t,
			  u64 sender_tokenid, u64 first_tokenid);
void binder_txn_token_get(const struct binder_transaction *t,
			  u64 *sender_tokenid, u64 *first_tokenid);
void binder_txn_token_free(const struct binder_transaction *t);

void binder_thread_tokens_set(const struct binder_thread *thread,
			      u64 sender_tokenid, u64 first_tokenid);
void binder_thread_tokens_get(const struct binder_thread *thread,
			      u64 *sender_tokenid, u64 *first_tokenid);
void binder_thread_sender_pid_set(const struct binder_thread *thread,
				  u64 sender_pid_nr);
void binder_thread_sender_info_get(const struct binder_thread *thread,
				   u64 *sender_tokenid,
				   u64 *first_tokenid,
				   u64 *sender_pid_nr);
void binder_thread_meta_free(const struct binder_thread *thread);
#else
static inline int binder_token_store_init(void)
{
	return 0;
}

static inline void binder_txn_token_set(const struct binder_transaction *t,
					u64 sender_tokenid, u64 first_tokenid)
{
}

static inline void binder_txn_token_get(const struct binder_transaction *t,
					u64 *sender_tokenid, u64 *first_tokenid)
{
	if (sender_tokenid)
		*sender_tokenid = 0;
	if (first_tokenid)
		*first_tokenid = 0;
}

static inline void binder_txn_token_free(const struct binder_transaction *t)
{
}

static inline void binder_thread_tokens_set(const struct binder_thread *thread,
					    u64 sender_tokenid,
					    u64 first_tokenid)
{
}

static inline void binder_thread_tokens_get(const struct binder_thread *thread,
					    u64 *sender_tokenid,
					    u64 *first_tokenid)
{
	if (sender_tokenid)
		*sender_tokenid = 0;
	if (first_tokenid)
		*first_tokenid = 0;
}

static inline void binder_thread_sender_pid_set(const struct binder_thread *thread,
						u64 sender_pid_nr)
{
}

static inline void binder_thread_sender_info_get(const struct binder_thread *thread,
						 u64 *sender_tokenid,
						 u64 *first_tokenid,
						 u64 *sender_pid_nr)
{
	if (sender_tokenid)
		*sender_tokenid = 0;
	if (first_tokenid)
		*first_tokenid = 0;
	if (sender_pid_nr)
		*sender_pid_nr = 0;
}

static inline void binder_thread_meta_free(const struct binder_thread *thread)
{
}
#endif

#endif /* _DRIVERS_ANDROID_BINDER_TOKEN_STORE_H */
