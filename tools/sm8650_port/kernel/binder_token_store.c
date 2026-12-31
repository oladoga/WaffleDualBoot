// SPDX-License-Identifier: GPL-2.0
/*
 * binder_token_store.c — KMI-safe out-of-struct binder token & sender store.
 *
 * Mirrors Eclipse Oniro's access_token_store.c pattern for task_struct,
 * extended to both `struct binder_transaction` and `struct binder_thread` so
 * that `drivers/android/binder_internal.h` stays 100% unmodified on SM8650
 * GKI 6.1 (OnePlus 12 / pineapple).
 *
 * Concurrency and memory-lifecycle invariants:
 *   1. Bucket-to-lock affinity: bucket index `bkt = hash_ptr(key,
 *      BINDER_META_HASH_BITS)` and shard index `bkt & (BINDER_META_LOCK_SHARDS - 1)`
 *      guarantee that every operation on a given hlist bucket serializes on the
 *      exact same irqsave spinlock, avoiding single-lock SMP contention on 8-core
 *      SM8650 while remaining lockdep-clean.
 *   2. Transaction table (`txn_buckets`): entries are write-once at transaction
 *      creation (`binder_transaction()`), read lock-free under `rcu_read_lock()`
 *      during delivery (`binder_thread_read()`), and unlinked synchronously via
 *      `hlist_del_rcu()` BEFORE `kfree(t)` / `kfree(t_outdated)` at ALL three
 *      transaction free sites, then reclaimed via `call_rcu()` into a dedicated
 *      `kmem_cache`. Because unlink precedes `kfree(t)`, slab address reuse can
 *      never alias a live entry.
 *   3. Thread table (`thread_buckets`): entries are updated across consecutive
 *      transactions delivered to the same `binder_thread`. All reads and writes
 *      acquire the bucket's shard spinlock for an atomic multi-field snapshot of
 *      `(sender_tokenid, first_tokenid, sender_pid_nr)`, and `binder_thread_meta_free()`
 *      unlinks and frees the entry synchronously BEFORE `kfree(thread)` in
 *      `binder_free_thread()`.
 *   4. Sparse zero-overhead fast path: standard Android HAL transactions inside
 *      `androidd` (where both tokens are 0) allocate zero transaction entries.
 *      Existing thread entries updated to 0 are overwritten in place so stale
 *      metadata from a prior transaction is never returned.
 *   5. Built-in only: zero EXPORT_SYMBOL* declarations, zero Module.symvers delta.
 */

#define pr_fmt(fmt) "binder_token_store: " fmt

#include <linux/hash.h>
#include <linux/init.h>
#include <linux/list.h>
#include <linux/printk.h>
#include <linux/rculist.h>
#include <linux/rcupdate.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/types.h>

#include "binder_token_store.h"

#define BINDER_META_HASH_BITS	10
#define BINDER_META_BUCKETS	(1U << BINDER_META_HASH_BITS)
#define BINDER_META_LOCK_BITS	6
#define BINDER_META_LOCK_SHARDS	(1U << BINDER_META_LOCK_BITS)

struct binder_txn_meta {
	struct hlist_node node;
	const struct binder_transaction *key;	/* key only — no ref held */
	u64 sender_tokenid;
	u64 first_tokenid;
	struct rcu_head rcu;
};

struct binder_thread_meta {
	struct hlist_node node;
	const struct binder_thread *key;	/* key only — no ref held */
	u64 sender_tokenid;
	u64 first_tokenid;
	u64 sender_pid_nr;
};

static struct hlist_head txn_buckets[BINDER_META_BUCKETS];
static spinlock_t txn_locks[BINDER_META_LOCK_SHARDS];
static struct kmem_cache *binder_txn_meta_cache;

static struct hlist_head thread_buckets[BINDER_META_BUCKETS];
static spinlock_t thread_locks[BINDER_META_LOCK_SHARDS];
static struct kmem_cache *binder_thread_meta_cache;

static bool store_initialized;

static inline u32 binder_meta_bucket(const void *ptr)
{
	return hash_ptr(ptr, BINDER_META_HASH_BITS);
}

static inline u32 binder_meta_shard(u32 bkt)
{
	return bkt & (BINDER_META_LOCK_SHARDS - 1U);
}

static void binder_txn_meta_free_rcu(struct rcu_head *rcu)
{
	struct binder_txn_meta *e =
		container_of(rcu, struct binder_txn_meta, rcu);

	kmem_cache_free(binder_txn_meta_cache, e);
}

static struct binder_txn_meta *
binder_txn_lookup_locked(u32 bkt, const struct binder_transaction *t)
{
	struct binder_txn_meta *e;

	hlist_for_each_entry(e, &txn_buckets[bkt], node) {
		if (e->key == t)
			return e;
	}
	return NULL;
}

static struct binder_thread_meta *
binder_thread_lookup_locked(u32 bkt, const struct binder_thread *thread)
{
	struct binder_thread_meta *e;

	hlist_for_each_entry(e, &thread_buckets[bkt], node) {
		if (e->key == thread)
			return e;
	}
	return NULL;
}

int __init binder_token_store_init(void)
{
	unsigned int i;

	if (store_initialized)
		return 0;

	for (i = 0; i < BINDER_META_BUCKETS; i++) {
		INIT_HLIST_HEAD(&txn_buckets[i]);
		INIT_HLIST_HEAD(&thread_buckets[i]);
	}

	for (i = 0; i < BINDER_META_LOCK_SHARDS; i++) {
		spin_lock_init(&txn_locks[i]);
		spin_lock_init(&thread_locks[i]);
	}

	binder_txn_meta_cache = kmem_cache_create("binder_txn_meta",
						  sizeof(struct binder_txn_meta),
						  0, SLAB_HWCACHE_ALIGN, NULL);
	if (!binder_txn_meta_cache)
		return -ENOMEM;

	binder_thread_meta_cache = kmem_cache_create("binder_thread_meta",
						     sizeof(struct binder_thread_meta),
						     0, SLAB_HWCACHE_ALIGN, NULL);
	if (!binder_thread_meta_cache) {
		kmem_cache_destroy(binder_txn_meta_cache);
		binder_txn_meta_cache = NULL;
		return -ENOMEM;
	}

	store_initialized = true;
	pr_info("KMI-safe binder token side-table initialized (buckets=%u, shards=%u)\n",
		BINDER_META_BUCKETS, BINDER_META_LOCK_SHARDS);
	return 0;
}

void binder_txn_token_set(const struct binder_transaction *t,
			  u64 sender_tokenid, u64 first_tokenid)
{
	struct binder_txn_meta *e;
	unsigned long flags;
	u32 bkt, shard;

	if (unlikely(!t || !store_initialized))
		return;

	bkt = binder_meta_bucket(t);
	shard = binder_meta_shard(bkt);

	/*
	 * Fast path: if both tokens are 0 and no entry exists for this fresh
	 * transaction, avoid allocating on stock Android HAL IPC traffic.
	 */
	if (sender_tokenid == 0 && first_tokenid == 0) {
		rcu_read_lock();
		hlist_for_each_entry_rcu(e, &txn_buckets[bkt], node) {
			if (e->key == t) {
				rcu_read_unlock();
				goto slow_path;
			}
		}
		rcu_read_unlock();
		return;
	}

slow_path:
	spin_lock_irqsave(&txn_locks[shard], flags);
	e = binder_txn_lookup_locked(bkt, t);
	if (!e) {
		if (sender_tokenid == 0 && first_tokenid == 0) {
			spin_unlock_irqrestore(&txn_locks[shard], flags);
			return;
		}
		e = kmem_cache_zalloc(binder_txn_meta_cache, GFP_ATOMIC);
		if (!e) {
			spin_unlock_irqrestore(&txn_locks[shard], flags);
			pr_warn_ratelimited("txn meta alloc failed\n");
			return;
		}
		e->key = t;
		e->sender_tokenid = sender_tokenid;
		e->first_tokenid = first_tokenid;
		hlist_add_head_rcu(&e->node, &txn_buckets[bkt]);
	} else {
		WRITE_ONCE(e->sender_tokenid, sender_tokenid);
		WRITE_ONCE(e->first_tokenid, first_tokenid);
	}
	spin_unlock_irqrestore(&txn_locks[shard], flags);
}

void binder_txn_token_get(const struct binder_transaction *t,
			  u64 *sender_tokenid, u64 *first_tokenid)
{
	struct binder_txn_meta *e;
	u64 s_tok = 0;
	u64 f_tok = 0;
	u32 bkt;

	if (likely(t && store_initialized)) {
		bkt = binder_meta_bucket(t);
		rcu_read_lock();
		hlist_for_each_entry_rcu(e, &txn_buckets[bkt], node) {
			if (e->key == t) {
				s_tok = READ_ONCE(e->sender_tokenid);
				f_tok = READ_ONCE(e->first_tokenid);
				break;
			}
		}
		rcu_read_unlock();
	}

	if (sender_tokenid)
		*sender_tokenid = s_tok;
	if (first_tokenid)
		*first_tokenid = f_tok;
}

void binder_txn_token_free(const struct binder_transaction *t)
{
	struct binder_txn_meta *e;
	unsigned long flags;
	u32 bkt, shard;

	if (unlikely(!t || !store_initialized))
		return;

	bkt = binder_meta_bucket(t);
	shard = binder_meta_shard(bkt);

	spin_lock_irqsave(&txn_locks[shard], flags);
	e = binder_txn_lookup_locked(bkt, t);
	if (e)
		hlist_del_rcu(&e->node);
	spin_unlock_irqrestore(&txn_locks[shard], flags);

	if (e)
		call_rcu(&e->rcu, binder_txn_meta_free_rcu);
}

static void binder_thread_meta_update(const struct binder_thread *thread,
				      const u64 *sender_tokenid,
				      const u64 *first_tokenid,
				      const u64 *sender_pid_nr)
{
	struct binder_thread_meta *e;
	unsigned long flags;
	bool nonzero;
	u32 bkt, shard;

	if (unlikely(!thread || !store_initialized))
		return;

	nonzero = (sender_tokenid && *sender_tokenid != 0) ||
		  (first_tokenid && *first_tokenid != 0) ||
		  (sender_pid_nr && *sender_pid_nr != 0);

	bkt = binder_meta_bucket(thread);
	shard = binder_meta_shard(bkt);

	spin_lock_irqsave(&thread_locks[shard], flags);
	e = binder_thread_lookup_locked(bkt, thread);
	if (!e) {
		if (!nonzero) {
			spin_unlock_irqrestore(&thread_locks[shard], flags);
			return;
		}
		e = kmem_cache_zalloc(binder_thread_meta_cache, GFP_ATOMIC);
		if (!e) {
			spin_unlock_irqrestore(&thread_locks[shard], flags);
			pr_warn_ratelimited("thread meta alloc failed\n");
			return;
		}
		e->key = thread;
		if (sender_tokenid)
			e->sender_tokenid = *sender_tokenid;
		if (first_tokenid)
			e->first_tokenid = *first_tokenid;
		if (sender_pid_nr)
			e->sender_pid_nr = *sender_pid_nr;
		hlist_add_head(&e->node, &thread_buckets[bkt]);
	} else {
		if (sender_tokenid)
			e->sender_tokenid = *sender_tokenid;
		if (first_tokenid)
			e->first_tokenid = *first_tokenid;
		if (sender_pid_nr)
			e->sender_pid_nr = *sender_pid_nr;
	}
	spin_unlock_irqrestore(&thread_locks[shard], flags);
}

void binder_thread_tokens_set(const struct binder_thread *thread,
			      u64 sender_tokenid, u64 first_tokenid)
{
	binder_thread_meta_update(thread, &sender_tokenid, &first_tokenid, NULL);
}

void binder_thread_sender_pid_set(const struct binder_thread *thread,
				  u64 sender_pid_nr)
{
	binder_thread_meta_update(thread, NULL, NULL, &sender_pid_nr);
}

void binder_thread_tokens_get(const struct binder_thread *thread,
			      u64 *sender_tokenid, u64 *first_tokenid)
{
	binder_thread_sender_info_get(thread, sender_tokenid, first_tokenid, NULL);
}

void binder_thread_sender_info_get(const struct binder_thread *thread,
				   u64 *sender_tokenid,
				   u64 *first_tokenid,
				   u64 *sender_pid_nr)
{
	struct binder_thread_meta *e;
	unsigned long flags;
	u64 s_tok = 0;
	u64 f_tok = 0;
	u64 pid_nr = 0;
	u32 bkt, shard;

	if (likely(thread && store_initialized)) {
		bkt = binder_meta_bucket(thread);
		shard = binder_meta_shard(bkt);

		spin_lock_irqsave(&thread_locks[shard], flags);
		e = binder_thread_lookup_locked(bkt, thread);
		if (e) {
			s_tok = e->sender_tokenid;
			f_tok = e->first_tokenid;
			pid_nr = e->sender_pid_nr;
		}
		spin_unlock_irqrestore(&thread_locks[shard], flags);
	}

	if (sender_tokenid)
		*sender_tokenid = s_tok;
	if (first_tokenid)
		*first_tokenid = f_tok;
	if (sender_pid_nr)
		*sender_pid_nr = pid_nr;
}

void binder_thread_meta_free(const struct binder_thread *thread)
{
	struct binder_thread_meta *e;
	unsigned long flags;
	u32 bkt, shard;

	if (unlikely(!thread || !store_initialized))
		return;

	bkt = binder_meta_bucket(thread);
	shard = binder_meta_shard(bkt);

	spin_lock_irqsave(&thread_locks[shard], flags);
	e = binder_thread_lookup_locked(bkt, thread);
	if (e)
		hlist_del(&e->node);
	spin_unlock_irqrestore(&thread_locks[shard], flags);

	if (e)
		kmem_cache_free(binder_thread_meta_cache, e);
}
