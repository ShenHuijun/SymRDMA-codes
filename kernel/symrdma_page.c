/* SPDX-License-Identifier: GPL-2.0 */

/*
 * The single state authority for SymRDMA page state (the single-authority rule).
 *
 * Page state lives in the sparse two-level directory mr->groups[g].pages (with
 * uniform 2 MiB groups represented compactly by mr->groups[g] until first
 * split), and the version table is its DMA-visible mirror.  Every transition
 * goes through one of the verbs below; nothing else writes rmap/wmap/pa/gen/
 * cause_seq, and nothing else writes a version slot.
 *
 * The verbs own what a call site must not be able to get wrong:
 *   - ordering, which is opposite for the two directions
 *       demote : version first, then unmap/map, then one sync per domain
 *       promote: map, sync, then bump the version
 *   - IOMMU permissions, which follow from the target alone
 *   - the dma_ref barrier (the flush-before-unmap barrier): a demote of a page with in-flight DMA is
 *     refused, never forced
 *   - the version mirror: a transition is never published without it
 *   - gen validation for promote: a stale observation changes nothing
 *
 * gen parity: the read IOVA points at a real page exactly when gen is odd.
 * A transition flips the parity, and a parity flip is the only thing that
 * bumps gen (+1).  Registration publishes a shape without bumping (it is not
 * a transition: nothing was ever visible before it).
 */

#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include "symrdma.h"
#include <asm/pgtable.h>
#include <linux/scatterlist.h>
#include <linux/ktime.h>

#define SYMRDMA_REPAIR_SYNC_TARGET_US 100

/* ------------------------------------------------------------------ */
/* sparse two-level group directory helpers                            */
/* ------------------------------------------------------------------ */

static void group_populate_pages_locked(const struct symrdma_mr *mr,
					unsigned long grp,
					struct symrdma_page *pages)
{
	const struct symrdma_group_entry *ge = &mr->groups[grp];
	unsigned long base, n, k;

	if (ge->state == GRP_NONE)
		return;

	symrdma_grp_span(mr, grp, &base, &n);
	for (k = 0; k < n; k++) {
		unsigned long off = symrdma_page_grp_off(mr, base + k);
		struct symrdma_page *pe = &pages[off];

		pe->gen = ge->gen;
		pe->cause = SYMRDMA_TRANS_SETUP;
		pe->cause_seq = 0;
		pe->probe_gen = 0;
		pe->dma_ref = 0;
		if (ge->state == GRP_RESIDENT) {
			pe->rmap = SYMRDMA_MAP_REAL;
			pe->wmap = SYMRDMA_MAP_REAL;
			pe->pa = ge->base_pa + k * PAGE_SIZE;
		} else {
			pe->rmap = SYMRDMA_MAP_SENTINEL;
			pe->wmap = SYMRDMA_MAP_BLACKHOLE;
			pe->pa = 0;
		}
	}
}

/*
 * Materialize the 512-entry per-page table for group grp under st->lock.
 * Sleepable callers should preallocate with symrdma_group_prealloc() first so
 * this atomic fallback is only needed on notifier-driven partial splits.
 * Once published with smp_store_release, ge->pages remains valid until
 * symrdma_mr_release() so lock-free readers never observe a freed pointer.
 */
static struct symrdma_page *group_ensure_pages_locked(struct symrdma_mr *mr,
						      unsigned long grp)
{
	struct symrdma_group_entry *ge = &mr->groups[grp];
	struct symrdma_page *pages = ge->pages;

	if (likely(pages))
		return pages;

	pages = kcalloc(SYMRDMA_GROUP_PAGES, sizeof(*pages), GFP_ATOMIC);
	if (!pages)
		return NULL;

	group_populate_pages_locked(mr, grp, pages);
	smp_store_release(&ge->pages, pages);
	return pages;
}

static inline struct symrdma_page *page_slot_locked(struct symrdma_mr *mr,
						    unsigned long idx)
{
	unsigned long grp = symrdma_page_grp(mr, idx);
	struct symrdma_page *pages = group_ensure_pages_locked(mr, grp);

	if (unlikely(!pages))
		return NULL;
	return &pages[symrdma_page_grp_off(mr, idx)];
}

int symrdma_group_prealloc(struct symrdma_mr *mr, unsigned long start_idx,
			   unsigned long end_idx)
{
	unsigned long g, g0, g1;

	if (!mr->groups || start_idx >= mr->npages)
		return -EINVAL;
	if (end_idx >= mr->npages)
		end_idx = mr->npages - 1;
	if (start_idx > end_idx)
		return 0;

	g0 = symrdma_page_grp(mr, start_idx);
	g1 = symrdma_page_grp(mr, end_idx);
	for (g = g0; g <= g1; g++) {
		struct symrdma_mm_state *st;
		struct symrdma_page *pages;

		if (smp_load_acquire(&mr->groups[g].pages))
			continue;

		pages = kvcalloc(SYMRDMA_GROUP_PAGES, sizeof(*pages),
				 GFP_KERNEL);
		if (!pages)
			return -ENOMEM;

		st = symrdma_mm_state_get(mr);
		if (!st) {
			kvfree(pages);
			return -ENOENT;
		}
		spin_lock(&st->lock);
		if (mr->mm_state != st || mr->unmapping) {
			spin_unlock(&st->lock);
			symrdma_mm_state_put(st);
			kvfree(pages);
			return -ENOENT;
		}
		if (!mr->groups[g].pages) {
			group_populate_pages_locked(mr, g, pages);
			smp_store_release(&mr->groups[g].pages, pages);
			pages = NULL;
		}
		spin_unlock(&st->lock);
		symrdma_mm_state_put(st);
		kvfree(pages);
	}
	return 0;
}

void symrdma_page_snapshot(const struct symrdma_mr *mr, unsigned long idx,
			   struct symrdma_page *out)
{
	unsigned long grp, off;
	const struct symrdma_group_entry *ge;
	const struct symrdma_page *pages;

	memset(out, 0, sizeof(*out));
	if (!mr->groups || idx >= mr->npages)
		return;

	grp = symrdma_page_grp(mr, idx);
	off = symrdma_page_grp_off(mr, idx);
	ge = &mr->groups[grp];
	pages = smp_load_acquire(&ge->pages);
	if (pages) {
		*out = pages[off];
		return;
	}

	out->gen = READ_ONCE(ge->gen);
	out->cause = SYMRDMA_TRANS_SETUP;
	switch (READ_ONCE(ge->state)) {
	case GRP_RESIDENT:
		out->rmap = SYMRDMA_MAP_REAL;
		out->wmap = SYMRDMA_MAP_REAL;
		out->pa = READ_ONCE(ge->base_pa) + off * PAGE_SIZE;
		break;
	case GRP_ABSENT:
		out->rmap = SYMRDMA_MAP_SENTINEL;
		out->wmap = SYMRDMA_MAP_BLACKHOLE;
		break;
	default:
		break;
	}
}

u32 symrdma_page_gen(const struct symrdma_mr *mr, unsigned long idx)
{
	unsigned long grp, off;
	const struct symrdma_group_entry *ge;
	const struct symrdma_page *pages;

	if (!mr->groups || idx >= mr->npages)
		return 0;
	grp = symrdma_page_grp(mr, idx);
	off = symrdma_page_grp_off(mr, idx);
	ge = &mr->groups[grp];
	pages = smp_load_acquire(&ge->pages);
	if (pages)
		return READ_ONCE(pages[off].gen);
	return READ_ONCE(ge->gen);
}

u16 symrdma_page_dma_ref(const struct symrdma_mr *mr, unsigned long idx)
{
	unsigned long grp, off;
	const struct symrdma_page *pages;

	if (!mr->groups || idx >= mr->npages)
		return 0;
	grp = symrdma_page_grp(mr, idx);
	off = symrdma_page_grp_off(mr, idx);
	pages = smp_load_acquire(&mr->groups[grp].pages);
	if (!pages)
		return 0;
	return READ_ONCE(pages[off].dma_ref);
}

int symrdma_page_pin_inc_locked(struct symrdma_mr *mr, unsigned long idx)
{
	struct symrdma_page *pe;

	if (idx >= mr->npages)
		return -EINVAL;
	pe = page_slot_locked(mr, idx);
	if (!pe)
		return -ENOMEM;
	if (pe->dma_ref == U16_MAX)
		return -EOVERFLOW;
	pe->dma_ref++;
	return 0;
}

void symrdma_page_pin_dec_locked(struct symrdma_mr *mr, unsigned long idx)
{
	unsigned long grp, off;
	struct symrdma_page *pages;

	if (!mr->groups || idx >= mr->npages)
		return;
	grp = symrdma_page_grp(mr, idx);
	off = symrdma_page_grp_off(mr, idx);
	pages = mr->groups[grp].pages;
	if (pages && pages[off].dma_ref > 0)
		pages[off].dma_ref--;
}

void symrdma_page_pin_clear_locked(struct symrdma_mr *mr, unsigned long idx)
{
	unsigned long grp, off;
	struct symrdma_page *pages;

	if (!mr->groups || idx >= mr->npages)
		return;
	grp = symrdma_page_grp(mr, idx);
	off = symrdma_page_grp_off(mr, idx);
	pages = mr->groups[grp].pages;
	if (pages)
		pages[off].dma_ref = 0;
}

void symrdma_page_set_probe_gen_locked(struct symrdma_mr *mr,
				       unsigned long idx, u32 probe_gen)
{
	unsigned long grp, off;
	struct symrdma_page *pages;

	if (!mr->groups || idx >= mr->npages)
		return;
	grp = symrdma_page_grp(mr, idx);
	off = symrdma_page_grp_off(mr, idx);
	pages = mr->groups[grp].pages;
	if (pages)
		pages[off].probe_gen = probe_gen;
}

/* ------------------------------------------------------------------ */
/* gather accounting                                                   */
/* ------------------------------------------------------------------ */

static void sync_track(struct symrdma_dev *dev, struct iommu_iotlb_gather *g)
{
	u64 t0, us, prev;

	if (!g->pgsize)
		return;
	t0 = ktime_get_ns();
	iommu_iotlb_sync(dev->iommu_domain, g);
	us = div_u64(ktime_get_ns() - t0, 1000);
	atomic64_set(&dev->stats.repair_sync_us_last, us);
	prev = atomic64_read(&dev->stats.repair_sync_us_max);
	while (us > prev) {
		u64 old = atomic64_cmpxchg(&dev->stats.repair_sync_us_max,
					   prev, us);

		if (old == prev)
			break;
		prev = old;
	}
}

/* ------------------------------------------------------------------ */
/* slot primitives                                                     */
/* ------------------------------------------------------------------ */

/*
 * Point one IOVA slot at the target.  A map failure never leaves the slot
 * empty: it is parked on the fail-closed page of its own domain, so a stale
 * translation can only ever leak sentinel magic or swallow a write.
 */
static int slot_set_locked(struct symrdma_dev *dev, u64 iova, bool write,
			   u8 target, phys_addr_t pa,
			   struct iommu_iotlb_gather *g)
{
	phys_addr_t want;
	u8 prot;

	switch (target) {
	case SYMRDMA_MAP_REAL:
		want = pa;
		prot = IOMMU_READ | IOMMU_WRITE;
		break;
	case SYMRDMA_MAP_SENTINEL:
		want = dev->sentinel_pa;
		prot = IOMMU_READ;
		break;
	case SYMRDMA_MAP_BLACKHOLE:
		want = dev->blackhole_pa;
		prot = IOMMU_WRITE;
		break;
	default:
		iommu_unmap_fast(dev->iommu_domain, iova, PAGE_SIZE, g);
		return 0;
	}

	iommu_unmap_fast(dev->iommu_domain, iova, PAGE_SIZE, g);
	if (!iommu_map_atomic(dev->iommu_domain, iova, want, PAGE_SIZE, prot))
		return 0;

	pr_err_ratelimited("iommu map failed iova=0x%llx target=%u, parked fail-closed\n",
			   iova, target);
	if (write)
		iommu_map_atomic(dev->iommu_domain, iova, dev->blackhole_pa,
				 PAGE_SIZE, IOMMU_WRITE);
	else
		iommu_map_atomic(dev->iommu_domain, iova, dev->sentinel_pa,
				 PAGE_SIZE, IOMMU_READ);
	return -EIO;
}

/*
 * Flip the gen parity (the only thing that bumps gen) and mirror it into the
 * version table in the same critical section.  A missing slot is reported,
 * never papered over: the caller decides whether that is fail-closed.
 */
static u32 gen_flip_locked(struct symrdma_mr *mr, unsigned long idx,
			   bool target_odd, int *err)
{
	struct symrdma_page *pe = page_slot_locked(mr, idx);
	u32 gen;

	if (unlikely(!pe)) {
		*err = -ENOMEM;
		return 0;
	}
	gen = pe->gen;
	if ((bool)(gen & 1) == target_odd)
		return gen;

	WRITE_ONCE(pe->gen, ++gen);
	if (symrdma_version_write(mr, idx, gen))
		*err = -EIO;
	return gen;
}

/* Publish the shape of a transitioned page and record it for forensics. */
static void page_note_locked(struct symrdma_mr *mr, unsigned long idx,
			     u8 rmap, u8 wmap, phys_addr_t pa, u8 cause)
{
	struct symrdma_page *pe = page_slot_locked(mr, idx);

	if (unlikely(!pe))
		return;
	pe->rmap = rmap;
	pe->wmap = wmap;
	/*
	 * The recorded PA only moves when a promote names one: a write-only
	 * demote keeps a real read target and knows nothing about its PA, so
	 * it must not clear what the promote recorded (the restore direction
	 * and the REMAP real branch both read it back).
	 */
	if (rmap == SYMRDMA_MAP_REAL && pa)
		pe->pa = pa;
	else if (rmap == SYMRDMA_MAP_REAL && wmap == SYMRDMA_MAP_REAL)
		WARN_ON_ONCE(1);	/* a fully real publish must name its PA */
	pe->cause = cause;
	pe->cause_seq = ++mr->trans_seq;
	symrdma_trans_record(mr, idx, cause);
}

/*
 * Park one page on the fail-closed targets.  Used when a mapping step failed:
 * the state must describe what the IOMMU now holds, never what was intended.
 */
static void page_park_locked(struct symrdma_mr *mr, unsigned long idx,
			     u8 cause, int *err)
{
	struct symrdma_dev *dev = mr->dev;
	struct iommu_iotlb_gather gr, gw;

	iommu_iotlb_gather_init(&gr);
	iommu_iotlb_gather_init(&gw);
	slot_set_locked(dev, mr->read_iova + idx * PAGE_SIZE, false,
			SYMRDMA_MAP_SENTINEL, 0, &gr);
	slot_set_locked(dev, mr->write_iova + idx * PAGE_SIZE, true,
			SYMRDMA_MAP_BLACKHOLE, 0, &gw);
	sync_track(dev, &gr);
	sync_track(dev, &gw);
	gen_flip_locked(mr, idx, false, err);
	page_note_locked(mr, idx, SYMRDMA_MAP_SENTINEL,
			 SYMRDMA_MAP_BLACKHOLE, 0, cause);
}

/* Registration publish: no gen bump, no cause, no trans_seq (not a transition). */
static void page_setup_locked(struct symrdma_mr *mr, unsigned long idx,
			      u8 rmap, u8 wmap, phys_addr_t pa)
{
	struct symrdma_page *pe = page_slot_locked(mr, idx);
	u32 gen = (rmap == SYMRDMA_MAP_REAL) ? SYMRDMA_VERSION_INIT_RESIDENT
					     : SYMRDMA_VERSION_INIT_ABSENT;

	if (unlikely(!pe))
		return;
	WRITE_ONCE(pe->gen, gen);
	pe->rmap = rmap;
	pe->wmap = wmap;
	pe->pa = (rmap == SYMRDMA_MAP_REAL) ? pa : 0;
	pe->probe_gen = 0;
	pe->cause = SYMRDMA_TRANS_SETUP;
	pe->cause_seq = 0;
	if (symrdma_version_write(mr, idx, gen))
		pr_err_ratelimited("version slot missing at registration mr=%d idx=%lu\n",
				   mr->mr_id, idx);
}

/* ------------------------------------------------------------------ */
/* single-page verbs                                                   */
/* ------------------------------------------------------------------ */

int symrdma_page_demote_locked(struct symrdma_mr *mr, unsigned long idx,
			       u8 rmap, u8 wmap, u8 cause)
{
	struct symrdma_mm_state *st = mr->mm_state;
	struct symrdma_dev *dev = mr->dev;
	struct iommu_iotlb_gather gr, gw;
	struct symrdma_page *pe;
	int err = 0;

	if (!st)
		return -ENOENT;
	lockdep_assert_held(&st->lock);
	if (!mr->dev->iommu_domain || idx >= mr->npages)
		return -EINVAL;

	err = symrdma_group_ensure_split_locked(mr, idx);
	if (err)
		return err;

	pe = page_slot_locked(mr, idx);
	if (!pe)
		return -ENOMEM;
	if (pe->rmap == rmap && pe->wmap == wmap)
		return 0;
	if (pe->dma_ref)
		return -EBUSY;

	/*
	 * The version says "gone" before the mapping is rerouted.  The target
	 * parity follows the read target: a write-only demote leaves the read
	 * IOVA pointing at a real page, so it must leave an odd gen alone.
	 */
	gen_flip_locked(mr, idx, rmap == SYMRDMA_MAP_REAL, &err);

	iommu_iotlb_gather_init(&gr);
	iommu_iotlb_gather_init(&gw);
	if (pe->rmap != rmap &&
	    slot_set_locked(dev, mr->read_iova + idx * PAGE_SIZE, false, rmap,
			    0, &gr))
		err = -EIO;
	if (pe->wmap != wmap &&
	    slot_set_locked(dev, mr->write_iova + idx * PAGE_SIZE, true, wmap,
			    0, &gw))
		err = -EIO;
	sync_track(dev, &gr);
	sync_track(dev, &gw);

	if (err) {
		page_park_locked(mr, idx, cause, &err);
		symrdma_state_assert(mr, idx);
		return err;
	}
	page_note_locked(mr, idx, rmap, wmap, 0, cause);
	symrdma_state_assert(mr, idx);
	return 0;
}

int symrdma_page_promote_locked(struct symrdma_mr *mr, unsigned long idx,
				struct symrdma_obs *obs, u8 cause)
{
	struct symrdma_mm_state *st = mr->mm_state;
	struct symrdma_dev *dev = mr->dev;
	struct iommu_iotlb_gather gr, gw;
	struct symrdma_page *pe;
	phys_addr_t pa;
	int err = 0, mret = 0;

	if (!st)
		return -ENOENT;
	lockdep_assert_held(&st->lock);
	if (!mr->dev->iommu_domain || !obs || idx >= mr->npages)
		return -EINVAL;

	err = symrdma_group_ensure_split_locked(mr, idx);
	if (err)
		return err;

	pe = page_slot_locked(mr, idx);
	if (!pe)
		return -ENOMEM;
	if (obs->gen != pe->gen)
		return -EAGAIN;
	if (symrdma_version_slot_ok(mr, idx))
		return -EIO;

	/*
	 * A real page that the observation sees at a different PA was moved
	 * under us without a demote.  Repointing it in place would publish a
	 * mapping change with an unchanged version, so walk the page out
	 * through a demote first and take the observation's PA as the new
	 * epoch: two transitions, +2, parity back to odd.
	 */
	if (pe->rmap == SYMRDMA_MAP_REAL && pe->pa != obs->pa) {
		int ret = symrdma_page_demote_locked(mr, idx,
						     SYMRDMA_MAP_SENTINEL,
						     SYMRDMA_MAP_BLACKHOLE,
						     cause);

		if (ret)
			return ret;
		obs->gen = pe->gen;
	}

	pa = obs->pa;
	iommu_iotlb_gather_init(&gr);
	iommu_iotlb_gather_init(&gw);
	mret = slot_set_locked(dev, mr->read_iova + idx * PAGE_SIZE, false,
			       SYMRDMA_MAP_REAL, pa, &gr);
	if (slot_set_locked(dev, mr->write_iova + idx * PAGE_SIZE, true,
			    SYMRDMA_MAP_REAL, pa, &gw))
		mret = -EIO;
	sync_track(dev, &gr);
	sync_track(dev, &gw);
	if (mret) {
		page_park_locked(mr, idx, cause, &err);
		symrdma_state_assert(mr, idx);
		return -EIO;
	}
	/* the promote-order rule: never let the version say "real" before DMA can land. */
	sync_track(dev, &gr);
	sync_track(dev, &gw);

	gen_flip_locked(mr, idx, true, &err);
	page_note_locked(mr, idx, SYMRDMA_MAP_REAL, SYMRDMA_MAP_REAL, pa,
			 cause);
	symrdma_state_assert(mr, idx);
	return err;
}

/* ------------------------------------------------------------------ */
/* batch verbs                                                         */
/* ------------------------------------------------------------------ */

int symrdma_pages_demote_locked(struct symrdma_mr *mr,
				const unsigned long *idx, unsigned long n,
				u8 rmap, u8 wmap, u8 cause,
				unsigned long *done, unsigned long *deferred)
{
	struct symrdma_mm_state *st = mr->mm_state;
	struct symrdma_dev *dev = mr->dev;
	DECLARE_BITMAP(badmask, SYMRDMA_BATCH_MAX);
	struct iommu_iotlb_gather gr, gw;
	unsigned long k, ndone = 0, ndef = 0;
	int err = 0;

	if (done)
		*done = 0;
	if (deferred)
		*deferred = 0;
	if (!st)
		return -ENOENT;
	lockdep_assert_held(&st->lock);
	if (!mr->dev->iommu_domain || !n)
		return -EINVAL;
	if (WARN_ON_ONCE(n > SYMRDMA_BATCH_MAX))
		n = SYMRDMA_BATCH_MAX;

	err = symrdma_group_ensure_split_range_locked(mr, idx[0], idx[n - 1]);
	if (err)
		return err;

	bitmap_zero(badmask, SYMRDMA_BATCH_MAX);
	iommu_iotlb_gather_init(&gr);
	iommu_iotlb_gather_init(&gw);

	/* demote: versions first, then the mappings, then one sync per domain */
	for (k = 0; k < n; k++) {
		struct symrdma_page *pe = page_slot_locked(mr, idx[k]);
		bool bad = false;

		if (!pe) {
			err = -ENOMEM;
			continue;
		}
		if (pe->rmap == rmap && pe->wmap == wmap)
			continue;
		if (pe->dma_ref) {
			ndef++;
			continue;
		}
		gen_flip_locked(mr, idx[k], rmap == SYMRDMA_MAP_REAL, &err);
		if (pe->rmap != rmap &&
		    slot_set_locked(dev, mr->read_iova + idx[k] * PAGE_SIZE,
				    false, rmap, 0, &gr))
			bad = true;
		if (pe->wmap != wmap &&
		    slot_set_locked(dev, mr->write_iova + idx[k] * PAGE_SIZE,
				    true, wmap, 0, &gw))
			bad = true;
		if (bad)
			__set_bit(k, badmask);
	}
	sync_track(dev, &gr);
	sync_track(dev, &gw);

	for (k = 0; k < n; k++) {
		struct symrdma_page *pe = page_slot_locked(mr, idx[k]);

		if (!pe)
			continue;
		if (pe->rmap == rmap && pe->wmap == wmap)
			continue;
		if (pe->dma_ref)
			continue;
		if (test_bit(k, badmask)) {
			/* only this page parks, and its state follows */
			page_park_locked(mr, idx[k], cause, &err);
		} else {
			page_note_locked(mr, idx[k], rmap, wmap, 0, cause);
		}
		symrdma_state_assert(mr, idx[k]);
		ndone++;
	}

	if (done)
		*done = ndone;
	if (deferred)
		*deferred = ndef;
	if (ndef && !ndone)
		return -EBUSY;
	return err;
}

/*
 * Promote a contiguous range.  obs[i] belongs to first+i; a page whose gen
 * moved on is skipped untouched (-EAGAIN for that page, never a silent
 * normalisation).  sg != NULL selects the sg-run hardware path (the chunked-repair rule); the
 * caller picks it from the repair_sg kill-switch, the verb owns both.
 */
int symrdma_pages_promote_locked(struct symrdma_mr *mr, unsigned long first,
				 unsigned long n, struct symrdma_obs *obs,
				 u8 cause, struct scatterlist *sg,
				 unsigned long *mapped)
{
	struct symrdma_mm_state *st = mr->mm_state;
	struct symrdma_dev *dev = mr->dev;
	DECLARE_BITMAP(okmask, SYMRDMA_BATCH_MAX);
	struct iommu_iotlb_gather gr, gw;
	unsigned long k, nmapped = 0;
	unsigned int nents = 0;
	bool sg_read = false, sg_write = false;
	size_t expect;
	int err = 0;

	if (mapped)
		*mapped = 0;
	if (!st)
		return -ENOENT;
	lockdep_assert_held(&st->lock);
	if (!mr->dev->iommu_domain || !n || !obs || first + n > mr->npages)
		return -EINVAL;
	if (WARN_ON_ONCE(n > SYMRDMA_BATCH_MAX))
		n = SYMRDMA_BATCH_MAX;

	err = symrdma_group_ensure_split_range_locked(mr, first, first + n - 1);
	if (err)
		return err;

	bitmap_zero(okmask, SYMRDMA_BATCH_MAX);
	for (k = 0; k < n; k++) {
		struct symrdma_page *pe = page_slot_locked(mr, first + k);

		if (!pe)
			return -ENOMEM;
		if (obs[k].gen != pe->gen)
			continue;
		if (symrdma_version_slot_ok(mr, first + k))
			continue;
		/*
		 * A real page seen at another PA: walk it out and adopt the
		 * observation as the new epoch (+2, parity preserved).
		 */
		if (pe->rmap == SYMRDMA_MAP_REAL && pe->pa != obs[k].pa) {
			if (symrdma_page_demote_locked(mr, first + k,
						       SYMRDMA_MAP_SENTINEL,
						       SYMRDMA_MAP_BLACKHOLE,
						       cause))
				continue;
			obs[k].gen = pe->gen;
		}
		__set_bit(k, okmask);
	}
	if (bitmap_empty(okmask, n))
		return -EAGAIN;

	expect = n * PAGE_SIZE;
	iommu_iotlb_gather_init(&gr);
	iommu_iotlb_gather_init(&gw);

	if (sg && bitmap_full(okmask, n)) {
		unsigned long i = 0;
		unsigned int nent = 0;

		/* sg-run path: one unmap + one map_sg per domain */
		while (i < n) {
			unsigned long run = 1;
			struct page *p;

			while (i + run < n && run < SYMRDMA_GROUP_PAGES &&
			       obs[i + run].pa == obs[i].pa + run * PAGE_SIZE)
				run++;
			if (!pfn_valid(PHYS_PFN(obs[i].pa)))
				break;
			p = pfn_to_page(PHYS_PFN(obs[i].pa));
			sg_set_page(&sg[nent], p, run * PAGE_SIZE, 0);
			sg[nent].page_link &= ~(SG_CHAIN | SG_END);
			nent++;
			i += run;
		}
		if (i == n) {
			sg_mark_end(&sg[nent - 1]);
			nents = nent;
			iommu_unmap_fast(dev->iommu_domain,
					 mr->read_iova + first * PAGE_SIZE,
					 expect, &gr);
			if (iommu_map_sg_atomic(dev->iommu_domain,
						mr->read_iova +
							first * PAGE_SIZE,
						sg, nents,
						IOMMU_READ | IOMMU_WRITE) ==
			    expect)
				sg_read = true;
			else
				iommu_unmap_fast(dev->iommu_domain,
						 mr->read_iova +
							first * PAGE_SIZE,
						 expect, &gr);
		}
	}

	if (!sg_read) {
		/* per-page interleaved path */
		for (k = 0; k < n; k++) {
			if (!test_bit(k, okmask))
				continue;
			if (slot_set_locked(dev,
					    mr->read_iova +
						(first + k) * PAGE_SIZE,
					    false, SYMRDMA_MAP_REAL,
					    obs[k].pa, &gr))
				__clear_bit(k, okmask);
		}
	}

	if (sg && bitmap_full(okmask, n) && nents) {
		iommu_unmap_fast(dev->iommu_domain,
				 mr->write_iova + first * PAGE_SIZE, expect, &gw);
		if (iommu_map_sg_atomic(dev->iommu_domain,
					mr->write_iova + first * PAGE_SIZE,
					sg, nents,
					IOMMU_READ | IOMMU_WRITE) == expect)
			sg_write = true;
		else
			iommu_unmap_fast(dev->iommu_domain,
					 mr->write_iova + first * PAGE_SIZE,
					 expect, &gw);
	}
	if (!sg_write) {
		for (k = 0; k < n; k++) {
			if (!test_bit(k, okmask))
				continue;
			if (slot_set_locked(dev,
					    mr->write_iova +
						(first + k) * PAGE_SIZE,
					    true, SYMRDMA_MAP_REAL,
					    obs[k].pa, &gw))
				__clear_bit(k, okmask);
		}
	}

	/* the sync happens before the version is allowed to say "real" */
	sync_track(dev, &gr);
	sync_track(dev, &gw);

	for (k = 0; k < n; k++) {
		struct symrdma_page *pe = page_slot_locked(mr, first + k);

		if (!pe)
			continue;
		if (test_bit(k, okmask)) {
			gen_flip_locked(mr, first + k, true, &err);
			page_note_locked(mr, first + k, SYMRDMA_MAP_REAL,
					 SYMRDMA_MAP_REAL, obs[k].pa, cause);
			nmapped++;
		} else if (obs[k].gen == pe->gen &&
			   (pe->rmap == SYMRDMA_MAP_REAL ||
			    pe->wmap == SYMRDMA_MAP_REAL)) {
			/* a real page that could not be remapped: park it */
			gen_flip_locked(mr, first + k, false, &err);
			page_note_locked(mr, first + k, SYMRDMA_MAP_SENTINEL,
					 SYMRDMA_MAP_BLACKHOLE, 0, cause);
		} else {
			continue;
		}
		symrdma_state_assert(mr, first + k);
	}

	if (mapped)
		*mapped = nmapped;
	if (!nmapped)
		return -EAGAIN;
	return err;
}

/* ------------------------------------------------------------------ */
/* group verbs (IOMMU 2MB groups; groups[] is only written here)        */
/* ------------------------------------------------------------------ */

/*
 * Demote a whole 2 MiB GRP_RESIDENT group directly to GRP_ABSENT without
 * allocating a 512-entry per-page table.  Used when an invalidation covers
 * the full 2 MiB group (or as a fail-closed fallback if splitting fails OOM).
 */
int symrdma_group_demote_2m_locked(struct symrdma_mr *mr, unsigned long grp,
				   u8 cause, unsigned long *done,
				   unsigned long *deferred)
{
	struct symrdma_mm_state *st = mr->mm_state;
	struct symrdma_dev *dev = mr->dev;
	struct symrdma_group_entry *ge;
	struct iommu_iotlb_gather gr, gw;
	unsigned long base, k;
	u64 riova, wiova;
	int err = 0;

	if (done)
		*done = 0;
	if (deferred)
		*deferred = 0;
	if (!st)
		return -ENOENT;
	lockdep_assert_held(&st->lock);
	if (!dev->iommu_domain || !dev->huge_ok || !mr->groups ||
	    grp >= mr->ngroups)
		return -EINVAL;

	ge = &mr->groups[grp];
	if (ge->state != GRP_RESIDENT)
		return 0;
	if (!symrdma_group_2m_aligned(mr, grp, &base))
		return -EINVAL;

	if (ge->pages) {
		for (k = 0; k < SYMRDMA_GROUP_PAGES; k++) {
			if (ge->pages[k].dma_ref) {
				if (deferred)
					*deferred = 1;
				return -EBUSY;
			}
		}
		for (k = 0; k < SYMRDMA_GROUP_PAGES; k++)
			gen_flip_locked(mr, base + k, false, &err);
	} else {
		u32 gen = ge->gen;

		if (gen & 1) {
			gen++;
			WRITE_ONCE(ge->gen, gen);
			symrdma_version_write_group(mr, base,
						    SYMRDMA_GROUP_PAGES, gen);
		}
	}

	riova = mr->read_iova + (u64)base * PAGE_SIZE;
	wiova = mr->write_iova + (u64)base * PAGE_SIZE;

	iommu_iotlb_gather_init(&gr);
	iommu_unmap_fast(dev->iommu_domain, riova, SYMRDMA_GROUP_SIZE, &gr);
	if (iommu_map_atomic(dev->iommu_domain, riova, dev->sentinel_region_pa,
			     SYMRDMA_GROUP_SIZE, IOMMU_READ))
		err = -EIO;
	sync_track(dev, &gr);

	iommu_iotlb_gather_init(&gw);
	iommu_unmap_fast(dev->iommu_domain, wiova, SYMRDMA_GROUP_SIZE, &gw);
	if (iommu_map_atomic(dev->iommu_domain, wiova, dev->blackhole_region_pa,
			     SYMRDMA_GROUP_SIZE, IOMMU_WRITE))
		err = -EIO;
	sync_track(dev, &gw);

	if (ge->pages) {
		for (k = 0; k < SYMRDMA_GROUP_PAGES; k++)
			page_note_locked(mr, base + k, SYMRDMA_MAP_SENTINEL,
					 SYMRDMA_MAP_BLACKHOLE, 0, cause);
	} else {
		mr->trans_seq++;
	}

	ge->base_pa = 0;
	ge->state = GRP_ABSENT;
	if (done)
		*done = SYMRDMA_GROUP_PAGES;
	return err;
}

/*
 * Split one 2MB group into 512 per-page mappings without changing what the
 * pages mean: a resident group keeps pointing at the same real pages, an
 * absent group keeps pointing at the fail-closed pages.  This is a mapping
 * granularity change, not a transition, so no version moves.
 */
static int group_rebuild_per_page_locked(struct symrdma_mr *mr,
					 unsigned long grp, bool resident)
{
	struct symrdma_dev *dev = mr->dev;
	struct iommu_iotlb_gather gr, gw;
	DECLARE_BITMAP(bad, SYMRDMA_GROUP_PAGES);
	struct symrdma_page *pages;
	unsigned long base, n, k;
	bool inject = symrdma_test_demote_should_fail(grp);
	int err = 0;

	if (!mr->groups || grp >= mr->ngroups)
		return -EINVAL;

	pages = group_ensure_pages_locked(mr, grp);
	if (!pages)
		return -ENOMEM;

	symrdma_grp_span(mr, grp, &base, &n);
	bitmap_zero(bad, SYMRDMA_GROUP_PAGES);

	iommu_iotlb_gather_init(&gr);
	iommu_unmap_fast(dev->iommu_domain, mr->read_iova + base * PAGE_SIZE,
			 n * PAGE_SIZE, &gr);
	for (k = 0; k < n; k++) {
		unsigned long off = symrdma_page_grp_off(mr, base + k);
		struct symrdma_page *pe = &pages[off];
		phys_addr_t pa = resident ? pe->pa : 0;
		u8 target = resident ? SYMRDMA_MAP_REAL : SYMRDMA_MAP_SENTINEL;

		if (inject && k == 0) {
			atomic64_inc(&dev->stats.demote_fail);
			slot_set_locked(dev,
					mr->read_iova + (base + k) * PAGE_SIZE,
					false, SYMRDMA_MAP_SENTINEL, 0, &gr);
			__set_bit(k, bad);
			err = -EIO;
			continue;
		}
		if (slot_set_locked(dev, mr->read_iova + (base + k) * PAGE_SIZE,
				    false, target, pa, &gr)) {
			atomic64_inc(&dev->stats.demote_fail);
			__set_bit(k, bad);
			err = -EIO;
		}
	}
	sync_track(dev, &gr);

	iommu_iotlb_gather_init(&gw);
	iommu_unmap_fast(dev->iommu_domain, mr->write_iova + base * PAGE_SIZE,
			 n * PAGE_SIZE, &gw);
	for (k = 0; k < n; k++) {
		unsigned long off = symrdma_page_grp_off(mr, base + k);
		phys_addr_t pa = resident ? pages[off].pa : 0;
		u8 target = (resident && !test_bit(k, bad))
			  ? SYMRDMA_MAP_REAL : SYMRDMA_MAP_BLACKHOLE;

		if (slot_set_locked(dev, mr->write_iova + (base + k) * PAGE_SIZE,
				    true, target, pa, &gw)) {
			atomic64_inc(&dev->stats.demote_fail);
			__set_bit(k, bad);
			err = -EIO;
		}
	}
	sync_track(dev, &gw);

	/*
	 * A shape change is not a transition: on the success path no version
	 * moves and no field changes.  Only a page whose map failed changes
	 * meaning, and it is already parked on the fail-closed pages, so the
	 * version flip cannot expose a wrong translation.
	 */
	for_each_set_bit(k, bad, n) {
		gen_flip_locked(mr, base + k, false, &err);
		page_note_locked(mr, base + k, SYMRDMA_MAP_SENTINEL,
				 SYMRDMA_MAP_BLACKHOLE, 0, SYMRDMA_TRANS_PARK);
	}

	mr->groups[grp].state = GRP_NONE;
	mr->groups[grp].base_pa = 0;
	atomic64_inc(&dev->stats.group_demotes);
	return err;
}

int symrdma_group_materialize_locked(struct symrdma_mr *mr, unsigned long grp)
{
	struct symrdma_mm_state *st = mr->mm_state;
	bool resident;

	if (!st)
		return -ENOENT;
	lockdep_assert_held(&st->lock);
	if (!mr->groups || grp >= mr->ngroups)
		return -EINVAL;
	if (mr->groups[grp].state == GRP_NONE)
		return 0;

	resident = mr->groups[grp].state == GRP_RESIDENT;
	return group_rebuild_per_page_locked(mr, grp, resident);
}

int symrdma_group_collapse_2m_locked(struct symrdma_mr *mr, unsigned long grp,
				     phys_addr_t base_pa)
{
	struct symrdma_dev *dev = mr->dev;
	struct symrdma_mm_state *st = mr->mm_state;
	struct symrdma_group_entry *ge;
	struct iommu_iotlb_gather g;
	unsigned long base, k;
	u64 riova, wiova;
	int err = 0;

	if (!st)
		return -ENOENT;
	lockdep_assert_held(&st->lock);
	if (!mr->groups || grp >= mr->ngroups || !base_pa)
		return -EINVAL;
	if (!symrdma_group_2m_aligned(mr, grp, &base))
		return -EINVAL;
	if (!IS_ALIGNED(base_pa, SYMRDMA_GROUP_SIZE))
		return -EINVAL;

	ge = &mr->groups[grp];
	if (ge->state == GRP_RESIDENT && ge->base_pa == base_pa) {
		atomic64_inc(&dev->stats.group_repromote);
		return 0;
	}

	/* a 2MB mapping cannot overlap a per-page one: drop the shape first */
	ge->state = GRP_NONE;
	ge->base_pa = 0;

	riova = mr->read_iova + (u64)base * PAGE_SIZE;
	wiova = mr->write_iova + (u64)base * PAGE_SIZE;

	iommu_iotlb_gather_init(&g);
	iommu_unmap_fast(dev->iommu_domain, riova, SYMRDMA_GROUP_SIZE, &g);
	if (iommu_map_atomic(dev->iommu_domain, riova, base_pa,
			     SYMRDMA_GROUP_SIZE, IOMMU_READ | IOMMU_WRITE)) {
		sync_track(dev, &g);
		return -EIO;
	}
	sync_track(dev, &g);

	iommu_iotlb_gather_init(&g);
	iommu_unmap_fast(dev->iommu_domain, wiova, SYMRDMA_GROUP_SIZE, &g);
	if (iommu_map_atomic(dev->iommu_domain, wiova, base_pa,
			     SYMRDMA_GROUP_SIZE, IOMMU_READ | IOMMU_WRITE)) {
		sync_track(dev, &g);
		iommu_unmap_fast(dev->iommu_domain, riova,
				 SYMRDMA_GROUP_SIZE, &g);
		sync_track(dev, &g);
		return -EIO;
	}
	sync_track(dev, &g);

	/* DMA can land now; only here may the versions say "real" */
	if (ge->pages) {
		for (k = 0; k < SYMRDMA_GROUP_PAGES; k++) {
			gen_flip_locked(mr, base + k, true, &err);
			page_note_locked(mr, base + k, SYMRDMA_MAP_REAL,
					 SYMRDMA_MAP_REAL,
					 base_pa + k * PAGE_SIZE,
					 SYMRDMA_TRANS_REPAIR);
			symrdma_state_assert(mr, base + k);
		}
	} else {
		u32 gen = ge->gen;

		if (!(gen & 1)) {
			gen++;
			WRITE_ONCE(ge->gen, gen);
			symrdma_version_write_group(mr, base,
						    SYMRDMA_GROUP_PAGES, gen);
		}
		mr->trans_seq++;
	}

	ge->base_pa = base_pa;
	ge->state = GRP_RESIDENT;
	atomic64_inc(&dev->stats.group_repromote);
	return err;
}

/*
 * The group overlay is a cache of the per-page state: when ge->pages has been
 * materialized, every reader checks it against the 512 entries it claims to
 * describe.  When ge->pages is NULL, the uniform group entry is itself the
 * sole authority.
 */
int symrdma_group_verify_locked(struct symrdma_mr *mr, unsigned long grp)
{
	struct symrdma_dev *dev = mr->dev;
	struct symrdma_group_entry *ge;
	unsigned long base, n, k;
	u8 state;

	if (!mr->groups || grp >= mr->ngroups)
		return 0;

	ge = &mr->groups[grp];
	state = ge->state;
	if (state == GRP_NONE)
		return 0;

	if (!ge->pages) {
		if (state == GRP_RESIDENT) {
			if (!ge->base_pa || !(ge->gen & 1))
				goto inconsistent_uniform;
		} else {
			if (ge->gen & 1)
				goto inconsistent_uniform;
		}
		return 0;
	}

	symrdma_grp_span(mr, grp, &base, &n);
	for (k = 0; k < n; k++) {
		unsigned long off = symrdma_page_grp_off(mr, base + k);
		struct symrdma_page *pe = &ge->pages[off];

		if (state == GRP_RESIDENT) {
			if (pe->rmap != SYMRDMA_MAP_REAL ||
			    pe->pa != ge->base_pa + k * PAGE_SIZE ||
			    !(pe->gen & 1))
				goto inconsistent;
		} else {
			if (pe->rmap != SYMRDMA_MAP_SENTINEL ||
			    pe->wmap != SYMRDMA_MAP_BLACKHOLE || (pe->gen & 1))
				goto inconsistent;
		}
	}
	return 0;

inconsistent_uniform:
	base = grp << SYMRDMA_GROUP_SHIFT;
	k = 0;
inconsistent:
	atomic64_inc(&dev->stats.group_inconsistent);
	WARN_ON_ONCE(1);
	pr_err_ratelimited("group overlay inconsistent: mr=%d grp=%lu state=%u idx=%lu\n",
			   mr->mr_id, grp, state, base + k);
	return -EIO;
}

int symrdma_group_ensure_split_locked(struct symrdma_mr *mr,
				      unsigned long page_idx)
{
	unsigned long grp;

	if (!mr->groups || page_idx >= mr->npages)
		return -EINVAL;
	grp = symrdma_page_grp(mr, page_idx);
	if (grp >= mr->ngroups)
		return -EINVAL;
	if (mr->groups[grp].state == GRP_NONE)
		return 0;
	if (symrdma_group_verify_locked(mr, grp))
		WARN_ON_ONCE(1);
	return symrdma_group_materialize_locked(mr, grp);
}

int symrdma_group_ensure_split_range_locked(struct symrdma_mr *mr,
					    unsigned long start_idx,
					    unsigned long end_idx)
{
	unsigned long grp, last;

	if (!mr->groups || start_idx >= mr->npages)
		return -EINVAL;
	if (end_idx >= mr->npages)
		end_idx = mr->npages - 1;
	if (start_idx > end_idx)
		return 0;
	last = min(symrdma_page_grp(mr, end_idx), mr->ngroups - 1);
	for (grp = symrdma_page_grp(mr, start_idx); grp <= last; grp++) {
		int ret;

		if (mr->groups[grp].state == GRP_NONE)
			continue;
		if (symrdma_group_verify_locked(mr, grp))
			WARN_ON_ONCE(1);
		ret = symrdma_group_materialize_locked(mr, grp);
		if (ret)
			return ret;
	}
	return 0;
}

/* ------------------------------------------------------------------ */
/* backing observation                                                 */
/* ------------------------------------------------------------------ */

phys_addr_t symrdma_va_to_pa(struct page *page, unsigned long va)
{
	phys_addr_t pa = page_to_phys(page);

	if (PageCompound(page))
		pa += va & (page_size(page) - 1);
	return pa;
}

enum symrdma_group_probe {
	GRP_PROBE_ABSENT = 0,
	GRP_PROBE_HUGE,
	GRP_PROBE_TABLE,
};

static int group_probe(struct mm_struct *mm, unsigned long va,
		       struct page **page_out)
{
	pgd_t *pgd = pgd_offset(mm, va);
	p4d_t *p4d;
	pud_t *pud;
	pmd_t *pmd;

	*page_out = NULL;
	if (pgd_none(*pgd))
		return GRP_PROBE_ABSENT;
	if (unlikely(pgd_bad(*pgd)))
		return GRP_PROBE_TABLE;
	p4d = p4d_offset(pgd, va);
	if (p4d_none(*p4d))
		return GRP_PROBE_ABSENT;
	if (unlikely(p4d_bad(*p4d)))
		return GRP_PROBE_TABLE;
	pud = pud_offset(p4d, va);
	if (pud_none(*pud))
		return GRP_PROBE_ABSENT;
	if (unlikely(pud_trans_huge(*pud))) {
		struct page *page;

		if (!pud_write(*pud))
			return GRP_PROBE_TABLE;
		page = pud_page(*pud);
		get_page(page);
		*page_out = page;
		return GRP_PROBE_HUGE;
	}
	pmd = pmd_offset(pud, va);
	if (pmd_none(*pmd))
		return GRP_PROBE_ABSENT;
	if (unlikely(pmd_trans_huge(*pmd))) {
		struct page *page;

		if (!pmd_write(*pmd))
			return GRP_PROBE_TABLE;
		page = pmd_page(*pmd);
		get_page(page);
		*page_out = page;
		return GRP_PROBE_HUGE;
	}
	return GRP_PROBE_TABLE;
}

/*
 * Read the CPU page tables for one MR page without touching them.  A page
 * whose gen moved during the walk yields -EAGAIN and no observation: that is
 * the whole point of the gen token.
 */
int symrdma_backing_probe(struct symrdma_mr *mr, unsigned long idx,
			  enum symrdma_probe_intent intent,
			  struct symrdma_obs *obs, enum symrdma_backing *bk,
			  u8 *reason)
{
	struct symrdma_page snap;
	struct mm_struct *mm = mr->mm;
	unsigned long va;
	phys_addr_t pa = 0;
	pgd_t *pgd;
	p4d_t *p4d;
	pud_t *pud;
	pmd_t *pmd;
	pte_t *ptep;
	u32 gen0, gen1;
	u8 why = SPB_R_NONE;
	int verdict;

	if (!mr->groups || idx >= mr->npages || !mm)
		return -EINVAL;

	symrdma_page_snapshot(mr, idx, &snap);
	va = mr->va_start + idx * PAGE_SIZE;
	gen0 = snap.gen;

	pgd = pgd_offset(mm, va);
	if (pgd_none(*pgd)) {
		verdict = SBK_ABSENT;
		why = SPB_R_NO_PTE;
		goto out;
	}
	if (unlikely(pgd_bad(*pgd))) {
		verdict = SBK_ERROR;
		why = SPB_R_BAD_TABLE;
		goto out;
	}
	p4d = p4d_offset(pgd, va);
	if (p4d_none(*p4d)) {
		verdict = SBK_ABSENT;
		why = SPB_R_NO_PTE;
		goto out;
	}
	if (unlikely(p4d_bad(*p4d))) {
		verdict = SBK_ERROR;
		why = SPB_R_BAD_TABLE;
		goto out;
	}
	pud = pud_offset(p4d, va);
	if (pud_none(*pud)) {
		verdict = SBK_ABSENT;
		why = SPB_R_NO_PTE;
		goto out;
	}
	if (unlikely(pud_trans_huge(*pud))) {
		if (!pud_write(*pud)) {
			verdict = intent == SPB_DMA_RW ? SBK_REALIGN
						       : SBK_UNMAPPABLE;
			why = SPB_R_READONLY;
			goto out;
		}
		pa = symrdma_va_to_pa(pud_page(*pud), va);
		verdict = SBK_REAL;
		goto out;
	}
	pmd = pmd_offset(pud, va);
	if (pmd_none(*pmd)) {
		verdict = SBK_ABSENT;
		why = SPB_R_NO_PTE;
		goto out;
	}
	if (unlikely(pmd_trans_huge(*pmd))) {
		if (!pmd_write(*pmd)) {
			verdict = intent == SPB_DMA_RW ? SBK_REALIGN
						       : SBK_UNMAPPABLE;
			why = SPB_R_READONLY;
			goto out;
		}
		pa = symrdma_va_to_pa(pmd_page(*pmd), va);
		verdict = SBK_REAL;
		goto out;
	}
	if (!pmd_present(*pmd)) {
		verdict = SBK_UNMAPPABLE;
		why = SPB_R_PROTNONE;
		goto out;
	}
	ptep = pte_offset_map(pmd, va);
	if (!ptep) {
		verdict = SBK_ERROR;
		why = SPB_R_BAD_TABLE;
		goto out;
	}
	if (pte_none(*ptep)) {
		verdict = SBK_ABSENT;
		why = SPB_R_NO_PTE;
	} else if (!pte_present(*ptep) && !pte_protnone(*ptep)) {
		/* a swap or migration entry: nothing is resident here */
		verdict = SBK_ABSENT;
		why = SPB_R_SWAPPED;
	} else if (pte_protnone(*ptep)) {
		verdict = SBK_UNMAPPABLE;
		why = SPB_R_PROTNONE;
	} else if (!pte_present(*ptep)) {
		verdict = SBK_UNMAPPABLE;
		why = SPB_R_PROTNONE;
	} else if (is_zero_pfn(pte_pfn(*ptep))) {
		verdict = SBK_UNMAPPABLE;
		why = SPB_R_ZERO;
	} else if (!pte_write(*ptep)) {
		verdict = intent == SPB_DMA_RW ? SBK_REALIGN
					       : SBK_UNMAPPABLE;
		why = SPB_R_READONLY;
	} else if (!pfn_valid(pte_pfn(*ptep))) {
		verdict = SBK_SPECIAL;
		why = SPB_R_SPECIAL_PFN;
	} else {
		pa = symrdma_va_to_pa(pte_page(*ptep), va);
		verdict = SBK_REAL;
	}
	pte_unmap(ptep);

out:
	gen1 = symrdma_page_gen(mr, idx);
	if (gen1 != gen0)
		return -EAGAIN;

	if (verdict == SBK_REAL && pa != snap.pa && gen0 != 0) {
		/* a page is here, but it is not the one we recorded */
		verdict = SBK_REALIGN;
	}

	if (obs) {
		obs->gen = gen0;
		obs->pa = pa;
	}
	if (reason)
		*reason = why;

	switch (verdict) {
	case SBK_ABSENT:
		atomic64_inc(&mr->dev->stats.probe_absent);
		break;
	case SBK_REALIGN:
		atomic64_inc(&mr->dev->stats.probe_stale);
		break;
	case SBK_UNMAPPABLE:
		atomic64_inc(&mr->dev->stats.probe_unmappable);
		break;
	case SBK_SPECIAL:
		atomic64_inc(&mr->dev->stats.probe_special);
		break;
	default:
		break;
	}
	if (bk)
		*bk = verdict;
	return 0;
}

/* ------------------------------------------------------------------ */
/* GUP                                                                 */
/* ------------------------------------------------------------------ */

/*
 * Pin semantics: either every page is there (COW broken for write targets)
 * or the whole span is refused.  No unflagged second pass: a read-only page
 * is a verdict, not something to paper over with the zero page.
 */
int symrdma_gup_for_pin(unsigned long va, unsigned long nr,
			struct page **pages)
{
	unsigned long i;
	int r;

	r = get_user_pages_fast(va, nr, FOLL_WRITE, pages);
	if (r == nr)
		return 0;
	if (r > 0)
		for (i = 0; i < r; i++)
			put_page(pages[i]);

	r = get_user_pages_unlocked(va, nr, pages, FOLL_WRITE);
	if (r == nr)
		return 0;
	if (r > 0)
		for (i = 0; i < r; i++)
			put_page(pages[i]);

	return r < 0 ? r : -EFAULT;
}

/* Repair semantics: a short run is a prefix, and it is counted. */
unsigned long symrdma_gup_for_repair(unsigned long va, unsigned long nr,
				     struct page **pages)
{
	unsigned long done, i;
	int r;

	r = get_user_pages_fast(va, nr, FOLL_WRITE, pages);
	done = (r > 0) ? (unsigned long)r : 0;
	for (i = done; i < nr; i++) {
		r = get_user_pages_unlocked(va + i * PAGE_SIZE, 1, &pages[i],
					    FOLL_WRITE);
		if (r < 1)
			break;
		done = i + 1;
	}
	return done;
}

/* ------------------------------------------------------------------ */
/* registration                                                        */
/* ------------------------------------------------------------------ */

/* Sleepable mapping for the registration path (no lock, may allocate). */
static int map_region(struct symrdma_dev *dev, u64 iova, phys_addr_t pa,
		      size_t size, int prot)
{
	int ret;

	if (!dev->iommu_domain)
		return -ENODEV;
	ret = iommu_map(dev->iommu_domain, iova, pa, size, prot);
	if (ret)
		pr_err("iommu_map(0x%llx -> 0x%llx, %zu) failed: %d\n",
		       iova, (u64)pa, size, ret);
	return ret;
}

static int register_group_locked(struct symrdma_mr *mr, unsigned long grp,
				 unsigned long base, phys_addr_t pa,
				 bool resident)
{
	struct symrdma_group_entry *ge = &mr->groups[grp];
	u32 gen = resident ? SYMRDMA_VERSION_INIT_RESIDENT
			   : SYMRDMA_VERSION_INIT_ABSENT;

	ge->base_pa = resident ? pa : 0;
	WRITE_ONCE(ge->gen, gen);
	WRITE_ONCE(ge->state, resident ? GRP_RESIDENT : GRP_ABSENT);
	if (mr->version_pages)
		symrdma_version_write_group(mr, base, SYMRDMA_GROUP_PAGES, gen);
	atomic64_inc(resident ? &mr->dev->stats.huge_resident
			      : &mr->dev->stats.huge_absent);
	return 1;
}

/*
 * Try to take a whole 2MB group in one mapping at registration without
 * allocating a 512-entry per-page array.  Returns >0 when the group was
 * handled (512 pages published), 0 when the caller should fall back to
 * per-page work, <0 on a hard IOMMU failure.
 */
static int map_mr_group(struct symrdma_dev *dev, struct symrdma_mr *mr,
			struct mm_struct *mm, unsigned long grp,
			unsigned long base)
{
	struct page *page = NULL;
	phys_addr_t pa = 0;
	bool resident;
	int probe, ret;

	probe = group_probe(mm, mr->va_start + base * PAGE_SIZE, &page);
	resident = (probe == GRP_PROBE_HUGE);
	if (resident) {
		pa = symrdma_va_to_pa(page, mr->va_start + base * PAGE_SIZE);
		if (!IS_ALIGNED(pa, SYMRDMA_GROUP_SIZE))
			resident = false;
	}
	if (probe != GRP_PROBE_ABSENT && !resident) {
		if (page)
			put_page(page);
		return 0;
	}
	if (page) {
		put_page(page);
		page = NULL;
	}

	if (mr->groups[grp].pages || mr->groups[grp].state != GRP_NONE)
		return 0;

	if (resident) {
		if (map_region(dev, mr->read_iova + base * PAGE_SIZE, pa,
			       SYMRDMA_GROUP_SIZE, IOMMU_READ | IOMMU_WRITE))
			return -EIO;
		if (map_region(dev, mr->write_iova + base * PAGE_SIZE, pa,
			       SYMRDMA_GROUP_SIZE, IOMMU_READ | IOMMU_WRITE)) {
			iommu_unmap(dev->iommu_domain,
				    mr->read_iova + base * PAGE_SIZE,
				    SYMRDMA_GROUP_SIZE);
			return -EIO;
		}
	} else {
		if (map_region(dev, mr->read_iova + base * PAGE_SIZE,
			       dev->sentinel_region_pa, SYMRDMA_GROUP_SIZE,
			       IOMMU_READ))
			return -EIO;
		if (map_region(dev, mr->write_iova + base * PAGE_SIZE,
			       dev->blackhole_region_pa, SYMRDMA_GROUP_SIZE,
			       IOMMU_WRITE)) {
			iommu_unmap(dev->iommu_domain,
				    mr->read_iova + base * PAGE_SIZE,
				    SYMRDMA_GROUP_SIZE);
			return -EIO;
		}
	}

	spin_lock(&mr->mm_state->lock);
	ret = register_group_locked(mr, grp, base, pa, resident);
	spin_unlock(&mr->mm_state->lock);
	return ret;
}

int symrdma_mr_map_pages(struct symrdma_dev *dev, struct symrdma_mr *mr,
			 struct mm_struct *mm)
{
	struct symrdma_mm_state *st = mr->mm_state;
	unsigned long grp;
	int ret;

	if (!st)
		return -ENOENT;

	for (grp = 0; grp < mr->ngroups; grp++) {
		unsigned long base, n, k;
		struct symrdma_page *pages;

		symrdma_grp_span(mr, grp, &base, &n);
		if (!n)
			continue;

		if (dev->huge_ok && symrdma_group_2m_aligned(mr, grp, NULL)) {
			ret = map_mr_group(dev, mr, mm, grp, base);
			if (ret < 0)
				return ret;
			if (ret > 0) {
				cond_resched();
				continue;
			}
		}

		/* Per-page group: preallocate its 512-entry table sleepably. */
		if (!mr->groups[grp].pages) {
			pages = kvcalloc(SYMRDMA_GROUP_PAGES, sizeof(*pages),
					 GFP_KERNEL);
			if (!pages)
				return -ENOMEM;
			spin_lock(&st->lock);
			if (!mr->groups[grp].pages) {
				smp_store_release(&mr->groups[grp].pages, pages);
				pages = NULL;
			}
			spin_unlock(&st->lock);
			kvfree(pages);
		}

		for (k = 0; k < n; k++) {
			unsigned long idx = base + k;
			struct symrdma_obs obs;
			enum symrdma_backing bk;
			u8 reason;
			u8 rmap, wmap;
			int try;

			/*
			 * Registration never faults a page in: it maps what is there.
			 * A probe that raced a transition is retried a bounded number
			 * of times and then published fail-closed.
			 */
			for (try = 0; ; try++) {
				ret = symrdma_backing_probe(mr, idx, SPB_HINT,
							    &obs, &bk, &reason);
				if (ret != -EAGAIN || try >= 2)
					break;
			}
			if (ret == -EAGAIN)
				bk = SBK_ABSENT;
			else if (ret)
				return ret;

			if (bk == SBK_REAL || bk == SBK_REALIGN) {
				rmap = SYMRDMA_MAP_REAL;
				wmap = SYMRDMA_MAP_REAL;
			} else {
				obs.pa = 0;
				rmap = SYMRDMA_MAP_SENTINEL;
				wmap = SYMRDMA_MAP_BLACKHOLE;
			}

			if (map_region(dev, mr->read_iova + idx * PAGE_SIZE,
				       rmap == SYMRDMA_MAP_REAL
						? obs.pa
						: dev->sentinel_pa,
				       PAGE_SIZE,
				       rmap == SYMRDMA_MAP_REAL
						? (IOMMU_READ | IOMMU_WRITE)
						: IOMMU_READ))
				return -EIO;
			if (map_region(dev, mr->write_iova + idx * PAGE_SIZE,
				       wmap == SYMRDMA_MAP_REAL
						? obs.pa
						: dev->blackhole_pa,
				       PAGE_SIZE,
				       wmap == SYMRDMA_MAP_REAL
						? (IOMMU_READ | IOMMU_WRITE)
						: IOMMU_WRITE)) {
				iommu_unmap(dev->iommu_domain,
					    mr->read_iova + idx * PAGE_SIZE,
					    PAGE_SIZE);
				return -EIO;
			}

			spin_lock(&st->lock);
			page_setup_locked(mr, idx, rmap, wmap, obs.pa);
			spin_unlock(&st->lock);
		}
		cond_resched();
	}

	pr_debug("registration mapping done: %lu pages (%lu groups)\n",
		 mr->npages, mr->ngroups);
	return 0;
}

/*
 * Forced state change: the shape only a test needs.
 *
 * This is the body of the test face's forcing verb, and it is the only door
 * into the authority that is not a production path.  It resolves the MR by id
 * and checks that the caller owns its mm, so a test module's ioctl cannot
 * reach another process's pages.  Each target is one authority verb; asking
 * for REAL on a page that was never published falls back to a repair (the
 * page is not there to promote), exactly as the retired remap ioctl did.
 */
int symrdma_page_force_state(struct symrdma_dev *dev, int mr_id,
			     unsigned long page_idx, int target)
{
	struct symrdma_mr *mr;
	struct symrdma_mm_state *st;
	struct symrdma_page snap;
	int ret = 0;

	mr = symrdma_find_mr(dev, mr_id);
	if (!mr)
		return -ENOENT;

	if (page_idx >= mr->npages) {
		ret = -EINVAL;
		goto out_put_mr;
	}
	if (mr->mm != current->mm) {
		ret = -EPERM;
		goto out_put_mr;
	}
	if (target < SYMRDMA_TGT_REAL || target > SYMRDMA_TGT_BLACKHOLE) {
		ret = -EINVAL;
		goto out_put_mr;
	}

	st = symrdma_mm_state_get(mr);
	if (!st) {
		ret = -ENOENT;
		goto out_put_mr;
	}

	symrdma_page_snapshot(mr, page_idx, &snap);
	if (target == SYMRDMA_TGT_REAL && snap.pa == 0) {
		ret = symrdma_repair_page(dev, mr, page_idx);
		goto out_put_st;
	}

	ret = symrdma_group_prealloc(mr, page_idx, page_idx);
	if (ret)
		goto out_put_st;

	spin_lock(&st->lock);
	if (mr->mm_state != st || mr->unmapping) {
		spin_unlock(&st->lock);
		ret = -ENOENT;
		goto out_put_st;
	}

	symrdma_page_snapshot(mr, page_idx, &snap);
	switch (target) {
	case SYMRDMA_TGT_SENTINEL:
		/* one domain only: the write target stays */
		ret = symrdma_page_demote_locked(mr, page_idx,
						 SYMRDMA_MAP_SENTINEL,
						 snap.wmap,
						 SYMRDMA_TRANS_FORCED);
		break;
	case SYMRDMA_TGT_BLACKHOLE:
		ret = symrdma_page_demote_locked(mr, page_idx,
						 snap.rmap,
						 SYMRDMA_MAP_BLACKHOLE,
						 SYMRDMA_TRANS_FORCED);
		break;
	default: {
		struct symrdma_obs obs = {
			.gen = snap.gen,
			.pa  = snap.pa,
		};

		ret = symrdma_page_promote_locked(mr, page_idx, &obs,
						  SYMRDMA_TRANS_FORCED);
		break;
	}
	}

	spin_unlock(&st->lock);

out_put_st:
	symrdma_mm_state_put(st);
out_put_mr:
	kref_put(&mr->ref, symrdma_mr_release);
	return ret;
}
