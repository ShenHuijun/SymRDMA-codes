/* SPDX-License-Identifier: GPL-2.0 */

#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include "symrdma.h"

static bool iova_overlap(u64 first, u64 len, u64 other, u64 other_len)
{
	return first < other + other_len && other < first + len;
}

static void symrdma_free_groups(struct symrdma_mr *mr)
{
	unsigned long g;

	if (!mr->groups)
		return;
	for (g = 0; g < mr->ngroups; g++)
		kvfree(mr->groups[g].pages);
	kvfree(mr->groups);
	mr->groups = NULL;
}

static int symrdma_reserve_iova(struct symrdma_mr *mr)
{
	struct symrdma_dev *dev = mr->dev;
	struct symrdma_mr *other;
	const u64 len = mr->va_end - mr->va_start;
	dma_addr_t read, read_alloc, write, write_alloc;
	int ret = 0;

	if (dev->domain_mode == SYMRDMA_DOMAIN_NIC) {
		ret = dev->reserve_dma_iova(dev, mr->va_start, len,
					    &read, &read_alloc);
		if (ret)
			return ret;
		ret = dev->reserve_dma_iova(dev, mr->va_start, len,
					    &write, &write_alloc);
		if (ret) {
			dev->release_dma_iova(dev, read_alloc);
			return ret;
		}
		mr->read_iova = read;
		mr->write_iova = write;
		mr->read_iova_alloc = read_alloc;
		mr->write_iova_alloc = write_alloc;
	} else {
		mr->read_iova = mr->va_start;
		mr->write_iova = mr->va_start + SYMRDMA_MR_WRITE_OFFSET;
	}

	spin_lock(&dev->mr_lock);
	list_for_each_entry(other, &dev->iova_regions, iova_node) {
		u64 other_len = other->va_end - other->va_start;

		/*
		 * Binding by VA and length must resolve to at most one region
		 * within an address space. Managed IOVAs allow the same VA in
		 * a different mm (independent DMA windows) and disjoint
		 * sub-page MRs sharing a boundary page in the same mm.
		 */
		if ((!other->torn_down && mr->mm == other->mm &&
		     iova_overlap(mr->user_va, mr->user_len,
				  other->user_va, other->user_len)) ||
		    iova_overlap(mr->read_iova, len, other->read_iova, other_len) ||
		    iova_overlap(mr->read_iova, len, other->write_iova, other_len) ||
		    iova_overlap(mr->write_iova, len, other->read_iova, other_len) ||
		    iova_overlap(mr->write_iova, len, other->write_iova, other_len)) {
			ret = -EBUSY;
			goto out;
		}
	}
	list_add_tail(&mr->iova_node, &dev->iova_regions);
out:
	spin_unlock(&dev->mr_lock);
	if (ret && dev->release_dma_iova) {
		dev->release_dma_iova(dev, mr->write_iova_alloc);
		dev->release_dma_iova(dev, mr->read_iova_alloc);
	}
	return ret;
}

static void symrdma_release_iova(struct symrdma_mr *mr)
{
	struct symrdma_dev *dev = mr->dev;

	spin_lock(&dev->mr_lock);
	list_del(&mr->iova_node);
	spin_unlock(&dev->mr_lock);
	if (dev->release_dma_iova) {
		dev->release_dma_iova(dev, mr->write_iova_alloc);
		dev->release_dma_iova(dev, mr->read_iova_alloc);
	}
}

int symrdma_reg_mr(struct symrdma_dev *dev, struct mm_struct *mm,
		   u64 user_va, u64 len, struct symrdma_mr **out_mr)
{
	struct symrdma_mr *mr;
	u64 va_base, map_len;
	unsigned long npages, grp_lead, ngroups;
	int ret;

	if (!dev->iommu_domain)
		return -ENODEV;

	if (!mm)
		return -EINVAL;

	if (!len || len > SYMRDMA_MAX_MR_SIZE)
		return -EINVAL;

	if (user_va > U64_MAX - len)
		return -EINVAL;

	va_base = round_down(user_va, PAGE_SIZE);
	npages = DIV_ROUND_UP_ULL((user_va - va_base) + len, PAGE_SIZE);
	if (!npages || npages > (U64_MAX >> PAGE_SHIFT))
		return -EINVAL;
	map_len = (u64)npages * PAGE_SIZE;

	if (va_base > U64_MAX - map_len)
		return -EINVAL;
	if (dev->domain_mode == SYMRDMA_DOMAIN_VERIFY &&
	    (map_len > SYMRDMA_MR_WRITE_OFFSET ||
	     va_base + map_len > U64_MAX - SYMRDMA_MR_WRITE_OFFSET))
		return -EINVAL;

	grp_lead = (va_base >> PAGE_SHIFT) & (SYMRDMA_GROUP_PAGES - 1);
	ngroups = DIV_ROUND_UP(npages + grp_lead, SYMRDMA_GROUP_PAGES);

	mr = kzalloc(sizeof(*mr), GFP_KERNEL);
	if (!mr)
		return -ENOMEM;

	kref_init(&mr->ref);

	mr->groups = kvcalloc(ngroups, sizeof(struct symrdma_group_entry),
			      GFP_KERNEL);
	if (!mr->groups) {
		ret = -ENOMEM;
		goto err_free_mr;
	}

	mr->dev      = dev;
	mr->user_va  = user_va;
	mr->va_start = va_base;
	mr->va_end   = va_base + map_len;
	mr->user_len = len;
	mr->npages   = npages;
	mr->grp_lead = grp_lead;
	mr->ngroups  = ngroups;
	mr->mm       = mm;
	mr->mr_id    = -1;

	hash_init(mr->pin_ht);

	ret = symrdma_reserve_iova(mr);
	if (ret)
		goto err_free_groups;

	ret = symrdma_version_alloc(mr);
	if (ret)
		goto err_release_iova;

	ret = symrdma_mn_attach(mr);
	if (ret)
		goto err_free_version;

	mmap_write_lock(mm);
	ret = symrdma_mr_map_pages(dev, mr, mm);
	mmap_write_unlock(mm);
	if (ret)
		goto err_detach;

	spin_lock(&dev->mr_lock);
	list_add_tail(&mr->list, &dev->mr_list);
	dev->mr_count++;
	spin_unlock(&dev->mr_lock);

	*out_mr = mr;

	pr_debug("MR registered user_va=0x%llx va_start=0x%llx len=%llu npages=%lu ngroups=%lu\n",
		 user_va, va_base, (unsigned long long)len, npages, ngroups);
	pr_debug("  Read  IOVA: 0x%llx -> 0x%llx\n",
		 mr->read_iova, mr->read_iova + map_len);
	pr_debug("  Write IOVA: 0x%llx -> 0x%llx\n",
		 mr->write_iova, mr->write_iova + map_len);

	return 0;

err_detach:
	symrdma_mn_detach(mr);
err_free_version:
	symrdma_version_free(mr);
err_release_iova:
	symrdma_release_iova(mr);
err_free_groups:
	symrdma_free_groups(mr);
err_free_mr:
	kfree(mr);
	return ret;
}

void symrdma_mr_release(struct kref *ref)
{
	struct symrdma_mr *mr = container_of(ref, struct symrdma_mr, ref);

	symrdma_version_free(mr);
	symrdma_free_groups(mr);
	symrdma_release_iova(mr);
	kfree(mr);
}

bool symrdma_mr_teardown_begin(struct symrdma_dev *dev, struct symrdma_mr *mr)
{
	bool owner = false;

	spin_lock(&dev->mr_lock);
	if (!mr->torn_down) {
		mr->torn_down = true;
		list_del(&mr->list);
		dev->mr_count--;
		owner = true;
	}
	spin_unlock(&dev->mr_lock);
	return owner;
}

void symrdma_dereg_mr(struct symrdma_dev *dev, struct symrdma_mr *mr)
{
	if (!mr)
		return;

	if (!symrdma_mr_teardown_begin(dev, mr))
		return;

	symrdma_mn_detach(mr);

	kref_put(&mr->ref, symrdma_mr_release);

	pr_debug("MR unregistered\n");
}
