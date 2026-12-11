/* SPDX-License-Identifier: GPL-2.0 */

/*
 * Version table = the DMA-visible mirror of page generations.
 *
 * This file owns the storage only: optional user-bound DMA pages and slot
 * access.  Before SET_VERSION_PAGE binds user memory, reads fall back to the
 * sparse group directory (avoiding a throwaway 128 MiB vmalloc on 128 GiB MRs).
 * Writing a version is reserved for the state authority in symrdma_page.c;
 * nothing here decides when a value changes.
 */

#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include "symrdma.h"
#include <linux/highmem.h>

#define SYMRDMA_VER_GUP_BATCH 512UL

static u32 *symrdma_version_slot(struct symrdma_mr *mr, unsigned long idx)
{
	unsigned long pg = idx / SYMRDMA_VERS_PER_PAGE;
	unsigned long off = (idx % SYMRDMA_VERS_PER_PAGE) * sizeof(u32);
	void *kaddr;

	if (!mr->version_pages)
		return NULL;
	if (pg >= mr->version_vt_pages || idx >= mr->version_npages)
		return NULL;
	kaddr = kmap_atomic(mr->version_pages[pg]);
	return (u32 *)((char *)kaddr + off);
}

u32 symrdma_version_read(struct symrdma_mr *mr, unsigned long page_idx)
{
	u32 *slot;
	u32 val;

	BUILD_BUG_ON(PAGE_SIZE / sizeof(u32) != SYMRDMA_VERS_PER_PAGE);

	if (!mr->version_pages)
		return symrdma_page_gen(mr, page_idx);
	slot = symrdma_version_slot(mr, page_idx);
	if (!slot)
		return 0;
	val = READ_ONCE(*slot);
	kunmap_atomic(slot - (page_idx % SYMRDMA_VERS_PER_PAGE));
	return val;
}

/* A publisher must know beforehand whether the mirror can be written. */
int symrdma_version_slot_ok(struct symrdma_mr *mr, unsigned long page_idx)
{
	if (page_idx >= mr->npages)
		return -EIO;
	if (!mr->version_pages)
		return 0;
	if ((page_idx / SYMRDMA_VERS_PER_PAGE) >= mr->version_vt_pages ||
	    page_idx >= mr->version_npages)
		return -EIO;
	return 0;
}

int symrdma_version_write(struct symrdma_mr *mr, unsigned long page_idx, u32 val)
{
	u32 *slot;

	if (page_idx >= mr->npages)
		return -EIO;
	if (!mr->version_pages)
		return 0;
	slot = symrdma_version_slot(mr, page_idx);
	if (!slot)
		return -EIO;
	WRITE_ONCE(*slot, val);
	kunmap_atomic(slot - (page_idx % SYMRDMA_VERS_PER_PAGE));
	return 0;
}

void symrdma_version_write_group(struct symrdma_mr *mr, unsigned long base_idx,
				 unsigned long count, u32 val)
{
	unsigned long idx = base_idx;
	unsigned long end = min(base_idx + count, mr->version_npages);

	if (!mr->version_pages)
		return;

	while (idx < end) {
		unsigned long pg = idx / SYMRDMA_VERS_PER_PAGE;
		unsigned long off = idx % SYMRDMA_VERS_PER_PAGE;
		unsigned long chunk = min(end - idx,
					  SYMRDMA_VERS_PER_PAGE - off);
		u32 *kaddr;
		unsigned long k;

		if (pg >= mr->version_vt_pages)
			break;
		kaddr = kmap_atomic(mr->version_pages[pg]);
		for (k = 0; k < chunk; k++)
			WRITE_ONCE(kaddr[off + k], val);
		kunmap_atomic(kaddr);
		idx += chunk;
	}
}

int symrdma_version_alloc(struct symrdma_mr *mr)
{
	/*
	 * No upfront kernel shadow allocation: before SET_VERSION_PAGE binds
	 * user memory, symrdma_version_read() reads directly from the sparse
	 * group directory.
	 */
	return 0;
}

void symrdma_version_free(struct symrdma_mr *mr)
{
	if (mr->version_pages) {
		unsigned long i;

		for (i = 0; i < mr->version_vt_pages; i++)
			put_page(mr->version_pages[i]);
		kvfree(mr->version_pages);
		mr->version_pages = NULL;
		mr->version_npages = 0;
		mr->version_vt_pages = 0;
	}
}

/*
 * Rebind the DMA-visible version table onto user pages.  The current values
 * move across (a rebind is not a transition, and it must never reset a
 * generation: a reader comparing before/after would lose the change), and
 * every probe_gen is cleared so the hint layer re-observes.
 */
int symrdma_version_bind_user_page(struct symrdma_dev *dev,
				   struct symrdma_mr *mr,
				   unsigned long version_va,
				   unsigned long version_len)
{
	struct mm_struct *mm = current->mm;
	struct symrdma_mm_state *st;
	struct page **pages;
	unsigned long vt_pages, i, nvalid = 0, g;
	int ret = 0;

	if (mr->version_pages)
		return -EINVAL;
	if (version_va == 0 || !mm)
		return -EINVAL;

	vt_pages = version_len ?
		version_len :
		DIV_ROUND_UP(mr->npages, SYMRDMA_VERS_PER_PAGE);

	pages = kvcalloc(vt_pages, sizeof(*pages), GFP_KERNEL);
	if (!pages)
		return -ENOMEM;

	for (i = 0; i < vt_pages; ) {
		unsigned long chunk = min(vt_pages - i, SYMRDMA_VER_GUP_BATCH);
		unsigned long k;

		ret = symrdma_gup_for_pin(version_va + i * PAGE_SIZE, chunk,
					  &pages[i]);
		if (ret)
			goto err_put;
		nvalid = i + chunk;
		for (k = 0; k < chunk; k++) {
			void *kaddr = kmap_atomic(pages[i + k]);

			memset(kaddr, 0, PAGE_SIZE);
			kunmap_atomic(kaddr);
		}
		i += chunk;
		cond_resched();
	}

	st = symrdma_mm_state_get(mr);
	if (!st) {
		ret = -ENOENT;
		goto err_put;
	}
	spin_lock(&st->lock);

	if (mr->mm_state != st || mr->unmapping) {
		spin_unlock(&st->lock);
		symrdma_mm_state_put(st);
		ret = -ENOENT;
		goto err_put;
	}
	mr->version_pages = pages;
	mr->version_vt_pages = vt_pages;
	mr->version_npages = mr->npages;

	/*
	 * Copy current generations across.  Pages were zeroed above, so
	 * uniform absent groups with gen == 0 need zero work under st->lock
	 * (keeping 128 GiB MR bind hold times sub-millisecond).
	 */
	for (g = 0; g < mr->ngroups; g++) {
		struct symrdma_group_entry *ge = &mr->groups[g];
		unsigned long base, n;

		symrdma_grp_span(mr, g, &base, &n);
		if (!n)
			continue;
		if (!ge->pages) {
			if (ge->gen != 0)
				symrdma_version_write_group(mr, base, n, ge->gen);
		} else {
			unsigned long k = 0;

			while (k < n) {
				unsigned long idx = base + k;
				unsigned long pg = idx / SYMRDMA_VERS_PER_PAGE;
				unsigned long voff = idx % SYMRDMA_VERS_PER_PAGE;
				unsigned long run = min(n - k,
							SYMRDMA_VERS_PER_PAGE - voff);
				u32 *kaddr;
				unsigned long j;

				if (pg >= vt_pages)
					break;
				kaddr = kmap_atomic(pages[pg]);
				for (j = 0; j < run; j++) {
					unsigned long goff =
						symrdma_page_grp_off(mr, idx + j);

					kaddr[voff + j] = ge->pages[goff].gen;
					ge->pages[goff].probe_gen = 0;
				}
				kunmap_atomic(kaddr);
				k += run;
			}
		}
	}
	spin_unlock(&st->lock);
	symrdma_mm_state_put(st);

	pr_debug("MR VA=0x%llx bound version table to user page VA=0x%lx (%lu page versions, %lu table pages)\n",
		 mr->va_start, version_va, mr->npages, vt_pages);
	return 0;

err_put:
	while (nvalid-- > 0)
		put_page(pages[nvalid]);
	kvfree(pages);
	return ret;
}
