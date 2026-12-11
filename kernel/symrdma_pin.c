// SPDX-License-Identifier: GPL-2.0

/*
 * Per-MR page-level PIN reference hash table (paper §4.2).
 *
 * Each pinned MR page lives once in mr->pin_ht with a reference count and one
 * held struct page *.  Overlapping or concurrent PIN spans share the existing
 * GUP reference in O(1) time instead of appending duplicate span nodes to a
 * linear list, and UNPIN drops the backing page and runs the transition check
 * only when the page's refcnt reaches zero.
 */

#include "symrdma.h"

#define SYMRDMA_PIN_STACK_MAX 16

static struct kmem_cache *symrdma_pin_cache;

int symrdma_pin_init(void)
{
	symrdma_pin_cache = KMEM_CACHE(symrdma_pin_entry, 0);
	if (!symrdma_pin_cache)
		return -ENOMEM;
	return 0;
}

void symrdma_pin_exit(void)
{
	kmem_cache_destroy(symrdma_pin_cache);
	symrdma_pin_cache = NULL;
}

static struct symrdma_pin_entry *pin_ht_find_locked(struct symrdma_mr *mr,
						    unsigned long idx)
{
	struct symrdma_pin_entry *e;

	hash_for_each_possible(mr->pin_ht, e, hnode, idx) {
		if (e->idx == idx)
			return e;
	}
	return NULL;
}

static int pin_span_idx(const struct symrdma_mr *mr, u64 va, u64 len,
			unsigned long *idx0, unsigned long *nr)
{
	u64 start, end;

	if (len == 0 || va < mr->va_start)
		return -EINVAL;
	end = va + len;
	if (end < va || end > mr->va_end)
		end = mr->va_end;
	if (end <= va)
		return -EINVAL;

	start = round_down(va, PAGE_SIZE);
	if (start < mr->va_start)
		start = mr->va_start;
	*idx0 = (start - mr->va_start) / PAGE_SIZE;
	*nr   = (end - start + PAGE_SIZE - 1) / PAGE_SIZE;
	if (*nr == 0 || *idx0 >= mr->npages)
		return -EINVAL;
	if (*idx0 + *nr > mr->npages)
		*nr = mr->npages - *idx0;
	return 0;
}

/*
 * The page moved (or went away) while it was pinned: the real translation is
 * no longer what the version claims, so walk it out.  The demote verb refuses
 * while dma_ref is non-zero, which is exactly the flush-before-unmap barrier.
 */
static void pin_complete_transition(struct symrdma_mr *mr, unsigned long i)
{
	struct symrdma_dev *dev = mr->dev;
	struct symrdma_page snap;

	symrdma_page_snapshot(mr, i, &snap);
	if (snap.rmap != SYMRDMA_MAP_REAL)
		return;
	if (symrdma_page_demote_locked(mr, i, SYMRDMA_MAP_SENTINEL,
				       SYMRDMA_MAP_BLACKHOLE, SYMRDMA_TRANS_PIN))
		return;
	atomic64_inc(&dev->stats.pin_transitions);
}

static int pin_align_page(struct symrdma_mr *mr, unsigned long i,
			  phys_addr_t pa, u32 gen)
{
	struct symrdma_page snap;
	struct symrdma_obs obs = { .gen = gen, .pa = pa };
	bool was_real;
	int ret;

	symrdma_page_snapshot(mr, i, &snap);
	was_real = snap.rmap == SYMRDMA_MAP_REAL;
	if (was_real && snap.wmap == SYMRDMA_MAP_REAL && snap.pa == pa)
		return 0;

	ret = symrdma_page_promote_locked(mr, i, &obs, SYMRDMA_TRANS_PIN);
	if (ret)
		return ret;
	if (!was_real)
		atomic64_inc(&mr->dev->stats.repair_ok);
	return 0;
}

int symrdma_pin_range(struct symrdma_dev *dev, struct symrdma_mr *mr,
		      u64 va, u64 len)
{
	struct symrdma_mm_state *st;
	struct page *stack_pages[SYMRDMA_PIN_STACK_MAX];
	struct symrdma_obs stack_obs[SYMRDMA_PIN_STACK_MAX];
	struct symrdma_pin_entry *stack_ents[SYMRDMA_PIN_STACK_MAX];
	struct page **pages = stack_pages;
	struct symrdma_obs *obs = stack_obs;
	struct symrdma_pin_entry **ents = stack_ents;
	unsigned long idx0, nr, i, new_pages = 0, added = 0;
	u64 cur_va;
	int ret;

	ret = pin_span_idx(mr, va, len, &idx0, &nr);
	if (ret)
		return ret;

	st = symrdma_mm_state_get(mr);
	if (!st)
		return -ENOENT;

	if (nr > SYMRDMA_PIN_BUDGET_PAGES) {
		atomic64_inc(&dev->stats.pin_enospc);
		ret = -ENOSPC;
		goto out_put;
	}

	/* Ensure per-page state tables exist before taking st->lock. */
	ret = symrdma_group_prealloc(mr, idx0, idx0 + nr - 1);
	if (ret)
		goto out_put;

	if (nr > SYMRDMA_PIN_STACK_MAX) {
		pages = kvcalloc(nr, sizeof(*pages), GFP_KERNEL);
		obs = kvcalloc(nr, sizeof(*obs), GFP_KERNEL);
		ents = kvcalloc(nr, sizeof(*ents), GFP_KERNEL);
		if (!pages || !obs || !ents) {
			ret = -ENOMEM;
			goto out_free_arrays;
		}
	} else {
		memset(ents, 0, nr * sizeof(*ents));
	}

	for (i = 0; i < nr; i++) {
		ents[i] = kmem_cache_alloc(symrdma_pin_cache, GFP_KERNEL);
		if (!ents[i]) {
			ret = -ENOMEM;
			goto out_free_ents;
		}
	}

	cur_va = mr->va_start + idx0 * PAGE_SIZE;
	ret = symrdma_gup_for_pin(cur_va, nr, pages);
	if (ret) {
		atomic64_inc(&dev->stats.gup_pin_fail);
		goto out_free_ents;
	}

	/* The observation follows the GUP: breaking COW demotes the page. */
	for (i = 0; i < nr; i++)
		obs[i].gen = symrdma_page_gen(mr, idx0 + i);

	spin_lock(&st->lock);

	if (mr->mm_state != st || mr->unmapping) {
		spin_unlock(&st->lock);
		ret = -ENOENT;
		goto out_put_pages;
	}

	for (i = 0; i < nr; i++) {
		struct symrdma_pin_entry *e = pin_ht_find_locked(mr, idx0 + i);

		if (!e) {
			new_pages++;
		} else if (e->refcnt >= U16_MAX) {
			spin_unlock(&st->lock);
			ret = -EOVERFLOW;
			goto out_put_pages;
		}
	}

	if (mr->pinned_pages + new_pages > SYMRDMA_PIN_BUDGET_PAGES) {
		spin_unlock(&st->lock);
		atomic64_inc(&dev->stats.pin_enospc);
		ret = -ENOSPC;
		goto out_put_pages;
	}

	for (i = 0; i < nr; i++) {
		unsigned long idx = idx0 + i;
		struct symrdma_pin_entry *e;

		ret = pin_align_page(mr, idx,
				     symrdma_va_to_pa(pages[i], cur_va),
				     obs[i].gen);
		if (!ret)
			ret = symrdma_page_pin_inc_locked(mr, idx);
		if (ret) {
			unsigned long k;

			for (k = 0; k < i; k++) {
				unsigned long ridx = idx0 + k;
				struct symrdma_pin_entry *re;

				symrdma_page_pin_dec_locked(mr, ridx);
				re = pin_ht_find_locked(mr, ridx);
				if (re) {
					mr->pin_refs--;
					if (--re->refcnt == 0) {
						hash_del(&re->hnode);
						mr->pinned_pages--;
						pages[k] = re->page;
						ents[k] = re;
					}
				}
			}
			spin_unlock(&st->lock);
			atomic64_inc(&dev->stats.repair_fail);
			goto out_put_pages;
		}

		e = pin_ht_find_locked(mr, idx);
		if (e) {
			e->refcnt++;
		} else {
			e = ents[i];
			ents[i] = NULL;
			e->idx = idx;
			e->page = pages[i];
			pages[i] = NULL;
			e->refcnt = 1;
			hash_add(mr->pin_ht, &e->hnode, idx);
			mr->pinned_pages++;
			added++;
		}
		mr->pin_refs++;
		cur_va += PAGE_SIZE;
	}

	spin_unlock(&st->lock);

	/* Release duplicate GUP refs and unused slab entries outside st->lock. */
	for (i = 0; i < nr; i++) {
		if (pages[i])
			put_page(pages[i]);
		if (ents[i])
			kmem_cache_free(symrdma_pin_cache, ents[i]);
	}
	if (nr > SYMRDMA_PIN_STACK_MAX) {
		kvfree(pages);
		kvfree(obs);
		kvfree(ents);
	}

	if (added)
		atomic64_add(added, &dev->stats.pin_pages);
	atomic64_inc(&dev->stats.pin_ok);
	symrdma_mm_state_put(st);
	return 0;

out_put_pages:
	for (i = 0; i < nr; i++)
		if (pages[i])
			put_page(pages[i]);
out_free_ents:
	for (i = 0; i < nr; i++)
		if (ents[i])
			kmem_cache_free(symrdma_pin_cache, ents[i]);
out_free_arrays:
	if (nr > SYMRDMA_PIN_STACK_MAX) {
		kvfree(pages);
		kvfree(obs);
		kvfree(ents);
	}
out_put:
	symrdma_mm_state_put(st);
	return ret;
}

int symrdma_unpin_range(struct symrdma_dev *dev, struct symrdma_mr *mr,
			u64 va, u64 len)
{
	struct symrdma_pin_entry *e;
	struct hlist_node *tmp;
	struct symrdma_mm_state *st;
	unsigned long idx0 = 0, nr = 0, i;
	bool all = (len == 0);
	long freed = 0;
	HLIST_HEAD(dead);
	int bkt;
	int ret;

	if (!all) {
		ret = pin_span_idx(mr, va, len, &idx0, &nr);
		if (ret)
			return ret;
	}

	st = symrdma_mm_state_get(mr);
	if (!st)
		return -ENOENT;

	spin_lock(&st->lock);

	if (mr->mm_state != st || mr->unmapping) {
		spin_unlock(&st->lock);
		symrdma_mm_state_put(st);
		return -ENOENT;
	}

	if (all) {
		if (hash_empty(mr->pin_ht)) {
			spin_unlock(&st->lock);
			symrdma_mm_state_put(st);
			return -ENOENT;
		}
		hash_for_each_safe(mr->pin_ht, bkt, tmp, e, hnode) {
			hash_del(&e->hnode);
			hlist_add_head(&e->hnode, &dead);
			symrdma_page_pin_clear_locked(mr, e->idx);
			freed++;
		}
		mr->pinned_pages = 0;
		mr->pin_refs = 0;
	} else {
		/* All-or-nothing check: every page in the span must be pinned. */
		for (i = 0; i < nr; i++) {
			if (!pin_ht_find_locked(mr, idx0 + i)) {
				spin_unlock(&st->lock);
				symrdma_mm_state_put(st);
				return -ENOENT;
			}
		}
		for (i = 0; i < nr; i++) {
			unsigned long idx = idx0 + i;

			e = pin_ht_find_locked(mr, idx);
			symrdma_page_pin_dec_locked(mr, idx);
			if (mr->pin_refs)
				mr->pin_refs--;
			if (--e->refcnt == 0) {
				hash_del(&e->hnode);
				hlist_add_head(&e->hnode, &dead);
				if (mr->pinned_pages)
					mr->pinned_pages--;
				freed++;
			}
		}
	}

	spin_unlock(&st->lock);

	if (!hlist_empty(&dead)) {
		if (mr->mm == current->mm)
			mmap_read_lock(mr->mm);

		hlist_for_each_entry_safe(e, tmp, &dead, hnode) {
			unsigned long idx = e->idx;
			struct symrdma_obs pobs;
			enum symrdma_backing pbk = SBK_ERROR;
			u8 preason = SPB_R_NONE;
			int pr;

			if (symrdma_page_dma_ref(mr, idx) == 0) {
				pr = symrdma_backing_probe(mr, idx, SPB_HINT,
							   &pobs, &pbk,
							   &preason);
				if (pr != -EAGAIN && (pr || pbk != SBK_REAL)) {
					spin_lock(&st->lock);
					if (mr->mm_state == st && !mr->unmapping)
						pin_complete_transition(mr, idx);
					spin_unlock(&st->lock);
				}
			}

			put_page(e->page);
			hlist_del(&e->hnode);
			kmem_cache_free(symrdma_pin_cache, e);
		}

		if (mr->mm == current->mm)
			mmap_read_unlock(mr->mm);
	}

	symrdma_mm_state_put(st);

	if (freed > 0)
		atomic64_sub(freed, &dev->stats.pin_pages);
	return 0;
}

void symrdma_pin_release_all(struct symrdma_mr *mr)
{
	struct symrdma_pin_entry *e;
	struct hlist_node *tmp;
	struct symrdma_mm_state *st = mr->mm_state;
	long freed = 0;
	HLIST_HEAD(dead);
	int bkt;

	if (st)
		spin_lock(&st->lock);
	hash_for_each_safe(mr->pin_ht, bkt, tmp, e, hnode) {
		hash_del(&e->hnode);
		hlist_add_head(&e->hnode, &dead);
		symrdma_page_pin_clear_locked(mr, e->idx);
		freed++;
	}
	mr->pinned_pages = 0;
	mr->pin_refs = 0;
	if (st)
		spin_unlock(&st->lock);

	hlist_for_each_entry_safe(e, tmp, &dead, hnode) {
		put_page(e->page);
		hlist_del(&e->hnode);
		kmem_cache_free(symrdma_pin_cache, e);
	}

	if (freed > 0)
		atomic64_sub(freed, &mr->dev->stats.pin_pages);
}
