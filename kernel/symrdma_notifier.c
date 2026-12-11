/* SPDX-License-Identifier: GPL-2.0 */

#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include "symrdma.h"

#define SYMRDMA_NOTIF_CONV_MAX 64
#include <linux/sched/mm.h>

static void symrdma_notif_record(struct symrdma_dev *dev,
				 const struct mmu_notifier_range *range)
{
	struct symrdma_notif_event *ev;
	unsigned long flags;

	spin_lock_irqsave(&dev->notif_lock, flags);
	ev = &dev->notif_ring[dev->notif_head];
	dev->notif_head =
		(dev->notif_head + 1) & (SYMRDMA_NOTIF_RING_SIZE - 1);
	memset(ev, 0, sizeof(*ev));
	ev->jiffies = jiffies;
	ev->start = range->start;
	ev->end = range->end;
	ev->npages = (u32)((range->end - range->start) >> PAGE_SHIFT);
	ev->pid = current->pid;
	ev->tgid = current->tgid;
	memcpy(ev->comm, current->comm, sizeof(ev->comm) - 1);
	ev->nr_stack = stack_trace_save(ev->stack, SYMRDMA_NOTIF_STACK_DEPTH,
					1);
	spin_unlock_irqrestore(&dev->notif_lock, flags);
	atomic64_inc(&dev->stats.notif_events);
}

/*
 * The restore direction (the restore rule): a page that is merely back where we left it
 * is realigned in place; a page that moved, or a page nobody has faulted in
 * yet, is left to REPAIR.  Undoing an invalidation the GUP has not yet
 * finished would publish a translation nothing verified.
 */
static void symrdma_realign_page(struct symrdma_mm_state *st,
				 struct symrdma_mr *mr, unsigned long i)
{
	struct symrdma_obs obs;
	struct symrdma_page snap;
	enum symrdma_backing bk = SBK_ERROR;
	u8 reason = SPB_R_NONE;
	int ret;

	ret = symrdma_backing_probe(mr, i, SPB_HINT, &obs, &bk, &reason);
	if (ret)
		return;

	if (bk == SBK_REAL)
		symrdma_group_prealloc(mr, i, i);

	spin_lock(&st->lock);
	if (mr->mm_state != st || mr->unmapping)
		goto out;
	symrdma_page_set_probe_gen_locked(mr, i, obs.gen + 1);
	if (bk == SBK_ABSENT)
		atomic64_inc(&st->dev->stats.resident_absent);
	symrdma_page_snapshot(mr, i, &snap);
	if (bk != SBK_REAL || snap.gen != obs.gen)
		goto out;
	if (snap.rmap == SYMRDMA_MAP_SENTINEL &&
	    !symrdma_page_promote_locked(mr, i, &obs, SYMRDMA_TRANS_REALIGN))
		atomic64_inc(&st->dev->stats.resident_restored);
out:
	spin_unlock(&st->lock);
}

static void symrdma_hint_work_fn(struct work_struct *w)
{
	struct symrdma_mm_state *st =
		container_of(w, struct symrdma_mm_state, hint_work);
	struct symrdma_pending_range local[SYMRDMA_PENDING_NR];
	struct symrdma_mr *mr;
	int n, i;
	unsigned long flags;

	spin_lock_irqsave(&st->lock, flags);
	n = st->pending_head;
	if (n > 0)
		memcpy(local, st->pending, n * sizeof(*local));
	st->pending_head = 0;
	st->work_queued = false;
	spin_unlock_irqrestore(&st->lock, flags);

	if (n <= 0)
		return;
	if (!mmget_not_zero(st->mm))
		return;

	mmap_read_lock(st->mm);

	for (i = 0; i < n; i++) {
		unsigned long probed = 0;
		bool again = true;

		while (again && probed < 4096) {
			struct symrdma_mr *found = NULL;
			unsigned long found_idx = 0;

			again = false;
			spin_lock_irqsave(&st->lock, flags);
			list_for_each_entry(mr, &st->mr_list, mm_node) {
				u64 s, e;
				unsigned long idx0, idx1, j;
				bool hit = false;

				if (local[i].start >= mr->va_end ||
				    local[i].end <= mr->va_start ||
				    !mr->groups)
					continue;
				s = local[i].start;
				if (s < mr->va_start)
					s = mr->va_start;
				e = local[i].end;
				if (e > mr->va_end)
					e = mr->va_end;
				idx0 = (s - mr->va_start) / PAGE_SIZE;
				idx1 = (e - mr->va_start - 1) / PAGE_SIZE;

				for (j = idx0; j <= idx1 && j < mr->npages; ) {
					unsigned long grp = symrdma_page_grp(mr, j);
					struct symrdma_page *pages = mr->groups[grp].pages;
					unsigned long off;

					if (!pages) {
						unsigned long gbase, gn;

						symrdma_grp_span(mr, grp, &gbase, &gn);
						j = gbase + gn;
						continue;
					}
					off = symrdma_page_grp_off(mr, j);
					if (pages[off].rmap != SYMRDMA_MAP_SENTINEL) {
						j++;
						continue;
					}
					/*
					 * One hint per gen: an observation
					 * recorded at the current gen is not
					 * worth repeating (the hint rule).
					 */
					if (pages[off].probe_gen &&
					    pages[off].probe_gen ==
					    pages[off].gen + 1) {
						j++;
						continue;
					}
					if (!kref_get_unless_zero(&mr->ref))
						break;
					found = mr;
					found_idx = j;
					hit = true;
					break;
				}
				if (hit)
					break;
			}
			spin_unlock_irqrestore(&st->lock, flags);

			if (found) {
				symrdma_realign_page(st, found, found_idx);
				kref_put(&found->ref, symrdma_mr_release);
				probed++;
				again = true;
			}
		}
	}
	mmap_read_unlock(st->mm);

	mmput_async(st->mm);
}

static int symrdma_mm_invalidate(struct mmu_notifier *mn,
				 const struct mmu_notifier_range *range)
{
	struct symrdma_mm_state *st = container_of(mn, struct symrdma_mm_state, mn);
	struct symrdma_mr *mr;
	unsigned long idx_start, idx_end;
	long swapped = 0;

	atomic64_inc(&st->dev->stats.notifier_calls);
	symrdma_notif_record(st->dev, range);

	if (range->event == MMU_NOTIFY_PROTECTION_VMA)
		return 0;

	spin_lock(&st->lock);
	st->notif_depth++;

	list_for_each_entry(mr, &st->mr_list, mm_node) {
		if (range->start >= mr->va_end || range->end <= mr->va_start ||
		    !mr->groups)
			continue;

		idx_start = (max((u64)range->start, mr->va_start) - mr->va_start)
			    / PAGE_SIZE;
		idx_end   = (min((u64)range->end, mr->va_end) - mr->va_start - 1)
			    / PAGE_SIZE;

		idx_start = max(idx_start, mr->unmapped_pages);
		if (idx_start > idx_end || idx_end >= mr->npages)
			continue;

		{
			unsigned long conv[SYMRDMA_NOTIF_CONV_MAX];
			unsigned long nconv, i2;
			unsigned long next = idx_start;

			/*
			 * Pick the candidates here (the notifier knows which part
			 * of the MR the range covers); the demote verb owns the
			 * barrier, the ordering and the accounting of what it
			 * refused.  Uniform absent groups skip in O(1), and full
			 * resident groups demote directly at 2 MiB granularity.
			 */
			while (next <= idx_end) {
				unsigned long done = 0, deferred = 0;
				unsigned long g = symrdma_page_grp(mr, next);
				unsigned long gbase, gn;
				struct symrdma_group_entry *ge = &mr->groups[g];

				symrdma_grp_span(mr, g, &gbase, &gn);
				if (ge->state == GRP_ABSENT ||
				    (ge->state == GRP_NONE && !ge->pages)) {
					next = gbase + gn;
					continue;
				}
				if (ge->state == GRP_RESIDENT &&
				    next == gbase &&
				    gbase + gn - 1 <= idx_end) {
					int drc = symrdma_group_demote_2m_locked(
							mr, g,
							SYMRDMA_TRANS_NOTIFIER,
							&done, &deferred);
					if (drc == 0) {
						swapped += done;
						next = gbase + gn;
						continue;
					}
				}

				nconv = 0;
				for (i2 = next; i2 <= idx_end; ) {
					unsigned long cg = symrdma_page_grp(mr, i2);
					struct symrdma_group_entry *cge = &mr->groups[cg];
					unsigned long cb, cn;

					symrdma_grp_span(mr, cg, &cb, &cn);
					if (cge->state == GRP_ABSENT ||
					    (cge->state == GRP_NONE && !cge->pages)) {
						i2 = cb + cn;
						continue;
					}
					if (cge->state == GRP_RESIDENT &&
					    nconv > 0 &&
					    i2 == cb &&
					    cb + cn - 1 <= idx_end)
						break;
					if (cge->state == GRP_RESIDENT ||
					    (cge->pages &&
					     cge->pages[symrdma_page_grp_off(mr, i2)].rmap ==
					     SYMRDMA_MAP_REAL)) {
						conv[nconv++] = i2;
						i2++;
						if (nconv == SYMRDMA_NOTIF_CONV_MAX)
							break;
					} else {
						i2++;
					}
				}
				next = i2;
				if (!nconv)
					break;

				if (symrdma_pages_demote_locked(
					    mr, conv, nconv,
					    SYMRDMA_MAP_SENTINEL,
					    SYMRDMA_MAP_BLACKHOLE,
					    SYMRDMA_TRANS_NOTIFIER,
					    &done, &deferred) == -ENOMEM) {
					/*
					 * Atomic split OOM: fail-closed by
					 * demoting the covering 2 MiB group(s)
					 * without allocating per-page storage.
					 */
					unsigned long fg = symrdma_page_grp(mr, conv[0]);
					unsigned long lg = symrdma_page_grp(mr, conv[nconv - 1]);
					unsigned long kg;

					for (kg = fg; kg <= lg; kg++) {
						unsigned long gdone = 0, gdef = 0;

						if (mr->groups[kg].state == GRP_RESIDENT &&
						    !symrdma_group_demote_2m_locked(
							mr, kg,
							SYMRDMA_TRANS_NOTIFIER,
							&gdone, &gdef))
							done += gdone;
					}
				}
				swapped += done;
				atomic64_add(deferred,
					     &st->dev->stats.pin_deferred);
			}
		}
	}

	if (st->pending_head >= SYMRDMA_PENDING_NR) {
		atomic64_inc(&st->dev->stats.pending_overflow);
	} else {
		st->pending[st->pending_head].start = range->start;
		st->pending[st->pending_head].end = range->end;
		st->pending_head++;
	}

	spin_unlock(&st->lock);

	atomic64_add(swapped, &st->dev->stats.pages_swapped_out);
	return 0;
}

static void symrdma_mm_invalidate_end(struct mmu_notifier *mn,
				      const struct mmu_notifier_range *range)
{
	struct symrdma_mm_state *st = container_of(mn, struct symrdma_mm_state, mn);
	unsigned long flags;

	if (range->event == MMU_NOTIFY_PROTECTION_VMA)
		return;

	spin_lock_irqsave(&st->lock, flags);
	st->notif_depth--;
	if (!st->detached && st->notif_depth <= 0 && st->pending_head > 0 &&
	    !st->work_queued) {
		st->work_queued = true;
		schedule_work(&st->hint_work);
	}
	spin_unlock_irqrestore(&st->lock, flags);
}

static void symrdma_mm_release(struct mmu_notifier *mn, struct mm_struct *mm)
{
	struct symrdma_mm_state *st = container_of(mn, struct symrdma_mm_state, mn);
	struct symrdma_dev *dev = st->dev;
	struct symrdma_mr *mr, *tmp;
	LIST_HEAD(dead);
	unsigned long cleaned = 0;
	unsigned long moved = 0;

	spin_lock(&dev->mm_state_lock);
	spin_lock(&dev->mr_lock);
	spin_lock(&st->lock);
	if (st->detached) {
		spin_unlock(&st->lock);
		spin_unlock(&dev->mr_lock);
		spin_unlock(&dev->mm_state_lock);
		return;
	}
	list_del_init(&st->node);
	st->detached = true;

	pr_debug("process exit (mm=%p), auto-cleaning %d MRs\n",
		mm, st->mr_count);

	list_for_each_entry_safe(mr, tmp, &st->mr_list, mm_node) {
		list_del_init(&mr->mm_node);
		list_add_tail(&mr->mm_node, &dead);
		mr->mm_state = NULL;
		st->mr_count--;
		moved++;

		idr_remove(&dev->mr_idr, mr->mr_id);
	}
	spin_unlock(&st->lock);
	spin_unlock(&dev->mr_lock);
	spin_unlock(&dev->mm_state_lock);

	list_for_each_entry_safe(mr, tmp, &dead, mm_node) {
		bool owner;

		list_del(&mr->mm_node);
		owner = symrdma_mr_teardown_begin(dev, mr);
		if (owner) {
			/* Invalidate DMA translations before releasing backing
			 * pages. Existing bound keys keep the IOVA reservation
			 * via the region reference, including inherited uverbs FDs.
			 */
			symrdma_unmap_mr_pages(dev, mr, 0, mr->npages);
			symrdma_pin_release_all(mr);
			kref_put(&mr->ref, symrdma_mr_release);
			cleaned++;
		}

		kref_put(&st->ref, symrdma_mm_state_release);
	}

	atomic64_inc(&dev->stats.process_exits);
	atomic64_add(cleaned, &dev->stats.released_mrs);

	cancel_work_sync(&st->hint_work);
	mmu_notifier_put(mn);

	WARN_ON(moved == 0);
}

static struct mmu_notifier *symrdma_mn_alloc(struct mm_struct *mm)
{
	struct symrdma_dev *dev = symrdma_active_dev();
	struct symrdma_mm_state *st;

	if (!dev)
		return ERR_PTR(-ENODEV);

	st = kzalloc(sizeof(*st), GFP_KERNEL);
	if (!st)
		return ERR_PTR(-ENOMEM);
	if (!try_module_get(THIS_MODULE)) {
		kfree(st);
		return ERR_PTR(-ENODEV);
	}

	st->mm = mm;
	st->dev = dev;
	spin_lock_init(&st->lock);
	INIT_LIST_HEAD(&st->mr_list);
	INIT_LIST_HEAD(&st->node);
	INIT_WORK(&st->hint_work, symrdma_hint_work_fn);

	/* Keep mm valid for state lookups that outlive notifier removal. */
	mmgrab(mm);
	kref_init(&st->ref);
	return &st->mn;
}

static void symrdma_mn_free(struct mmu_notifier *mn)
{
	struct symrdma_mm_state *st = container_of(mn, struct symrdma_mm_state, mn);

	kref_put(&st->ref, symrdma_mm_state_release);
	module_put(THIS_MODULE);
}

static const struct mmu_notifier_ops symrdma_mn_ops = {
	.invalidate_range_start = symrdma_mm_invalidate,
	.invalidate_range_end   = symrdma_mm_invalidate_end,
	.release                = symrdma_mm_release,
	.alloc_notifier         = symrdma_mn_alloc,
	.free_notifier          = symrdma_mn_free,
};

static struct symrdma_mm_state *
symrdma_find_mm_state(struct symrdma_dev *dev, struct mm_struct *mm)
{
	struct symrdma_mm_state *st;

	list_for_each_entry(st, &dev->mm_states, node) {
		if (st->mm == mm)
			return st;
	}
	return NULL;
}

void symrdma_mm_state_release(struct kref *ref)
{
	struct symrdma_mm_state *st =
		container_of(ref, struct symrdma_mm_state, ref);

	mmdrop(st->mm);
	kfree(st);
}

struct symrdma_mm_state *symrdma_mm_state_get(struct symrdma_mr *mr)
{
	struct symrdma_dev *dev = mr->dev;
	struct symrdma_mm_state *st;

	spin_lock(&dev->mm_state_lock);
	st = mr->mm_state;
	if (mr->unmapping || (st && !kref_get_unless_zero(&st->ref)))
		st = NULL;
	spin_unlock(&dev->mm_state_lock);

	return st;
}

void symrdma_mm_state_put(struct symrdma_mm_state *st)
{
	kref_put(&st->ref, symrdma_mm_state_release);
}

int symrdma_mn_attach(struct symrdma_mr *mr)
{
	struct symrdma_dev *dev = mr->dev;
	struct mm_struct *mm = mr->mm;
	struct symrdma_mm_state *st;
	struct mmu_notifier *mn;
	int ret = 0;

	if (!mm)
		return -EINVAL;

	mutex_lock(&dev->attach_lock);
	spin_lock(&dev->mm_state_lock);
	st = symrdma_find_mm_state(dev, mm);
	spin_unlock(&dev->mm_state_lock);
	if (!st) {
		mn = mmu_notifier_get(&symrdma_mn_ops, mm);
		if (IS_ERR(mn)) {
			ret = PTR_ERR(mn);
			goto out;
		}
		st = container_of(mn, struct symrdma_mm_state, mn);
	}

	spin_lock(&dev->mm_state_lock);
	spin_lock(&st->lock);
	if (!st->mr_count)
		list_add_tail(&st->node, &dev->mm_states);
	list_add_tail(&mr->mm_node, &st->mr_list);
	st->mr_count++;
	kref_get(&st->ref);
	mr->mm_state = st;
	spin_unlock(&st->lock);
	spin_unlock(&dev->mm_state_lock);
out:
	mutex_unlock(&dev->attach_lock);
	return ret;
}

void symrdma_mn_detach(struct symrdma_mr *mr)
{
	struct symrdma_dev *dev = mr->dev;
	struct symrdma_mm_state *st;
	struct mm_struct *mm = mr->mm;
	unsigned long grp;
	bool last;

	/* Serialize against unpin, which holds mmap_read_lock while it
	 * processes detached pin nodes and drops their backing references.
	 */
	mutex_lock(&dev->attach_lock);
	mmap_write_lock(mm);
	spin_lock(&dev->mm_state_lock);
	st = mr->mm_state;
	if (!st) {
		spin_unlock(&dev->mm_state_lock);
		mmap_write_unlock(mm);
		goto out;
	}

	spin_lock(&st->lock);
	mr->unmapping = true;
	spin_unlock(&st->lock);
	spin_unlock(&dev->mm_state_lock);

	/*
	 * Stop repairs and new pins, but keep remaining mappings visible to
	 * invalidation until each batch of groups has been flushed.  Iterating
	 * on group boundaries keeps every unmap aligned to 2 MiB groups even
	 * when mr->grp_lead != 0, and batching 64 groups per IOTLB sync keeps
	 * 128 GiB MR deregistration fast.
	 */
	for (grp = 0; grp < mr->ngroups; ) {
		unsigned long batch_end = min(grp + 64UL, mr->ngroups);
		unsigned long start, n, end, last_start, last_n;

		symrdma_grp_span(mr, grp, &start, &n);
		symrdma_grp_span(mr, batch_end - 1, &last_start, &last_n);
		end = last_start + last_n;
		if (end > start) {
			spin_lock(&st->lock);
			symrdma_unmap_mr_pages(dev, mr, start, end);
			mr->unmapped_pages = end;
			spin_unlock(&st->lock);
			cond_resched();
		}
		grp = batch_end;
	}

	spin_lock(&dev->mm_state_lock);
	spin_lock(&st->lock);
	list_del_init(&mr->mm_node);
	mr->mm_state = NULL;
	last = --st->mr_count == 0;
	if (last) {
		list_del_init(&st->node);
		st->detached = true;
	}
	spin_unlock(&st->lock);
	spin_unlock(&dev->mm_state_lock);
	mmap_write_unlock(mm);

	symrdma_pin_release_all(mr);
	if (last) {
		cancel_work_sync(&st->hint_work);
		mmu_notifier_put(&st->mn);
	}
	kref_put(&st->ref, symrdma_mm_state_release);
out:
	mutex_unlock(&dev->attach_lock);
}
