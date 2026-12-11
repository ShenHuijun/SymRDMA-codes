/* SPDX-License-Identifier: GPL-2.0 */

/*
 * IOMMU domain plumbing, partitioned 48-bit high-aperture IOVA allocator,
 * and the repair policy.
 *
 * The page state itself does not live here: this file only chooses what to
 * transition and hands the choice to symrdma_page.c (the single-authority rule).
 * It keeps the domain lifecycle, the high-aperture IOVA allocator, the
 * forensics ring, the repair budget and the read-side helper.
 */

#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include "symrdma.h"
#include <asm/pgtable.h>
#include <linux/scatterlist.h>
#include <linux/bitmap.h>
#include <linux/ktime.h>

#define SYMRDMA_REPAIR_SYNC_TARGET_US 100
#define SYMRDMA_APERTURE_SLOTS        32
#define SYMRDMA_LOW_APERTURE_MIN      ((u64)SZ_1G * 512)
#define SYMRDMA_LOW_TIER_BYTES        ((u64)SZ_1G * 1024)

static bool iova_high_only;
module_param(iova_high_only, bool, 0444);
MODULE_PARM_DESC(iova_high_only,
		 "Skip low-tier 41-bit IOVA preference and pick the largest 48-bit aperture (default: false)");

struct symrdma_iova_span {
	u64 start;
	u64 end;
};

static struct iommu_domain *symrdma_get_device_domain(struct device *dev);
static bool symrdma_assert_busy;

static struct iommu_domain *symrdma_get_device_domain(struct device *dev)
{
	struct iommu_domain *domain;
	struct iommu_group *group;

	group = iommu_group_get(dev);
	if (!group) {
		pr_err("Device %s not in any IOMMU group\n",
		       dev_name(dev));
		return ERR_PTR(-ENODEV);
	}

	domain = iommu_get_domain_for_dev(dev);

	iommu_group_put(group);

	if (!domain) {
		pr_err("Device %s has no IOMMU domain\n", dev_name(dev));
		pr_err("ensure intel_iommu=on or iommu=on is set\n");
		return ERR_PTR(-ENODEV);
	}

	return domain;
}

int symrdma_iommu_init(struct symrdma_dev *dev, int mode)
{
	struct iommu_domain *domain;

	dev->domain_mode = mode;

	if (mode == SYMRDMA_DOMAIN_VERIFY) {
		domain = iommu_domain_alloc(&pci_bus_type);
		if (!domain) {
			pr_err("iommu_domain_alloc failed\n");
			pr_err("ensure IOMMU is enabled (intel_iommu=on)\n");
			return -ENODEV;
		}
		dev->iommu_domain = domain;
		dev->dev = NULL;

		pr_info("VERIFY mode — own IOMMU domain %p\n", domain);
	} else {
		if (!dev->dev) {
			pr_err("NIC mode requires dev->dev set first\n");
			return -ENODEV;
		}
		domain = symrdma_get_device_domain(dev->dev);
		if (IS_ERR(domain))
			return PTR_ERR(domain);

		dev->iommu_domain = domain;
		pr_info("NIC mode — using existing domain %p\n", domain);
	}

	dev->iommu_pgsize = domain->pgsize_bitmap
		? (1UL << __ffs(domain->pgsize_bitmap))
		: PAGE_SIZE;

	pr_info("IOMMU domain=%p pgsize=%lu\n",
		domain, dev->iommu_pgsize);

	return 0;
}

void symrdma_iommu_cleanup(struct symrdma_dev *dev)
{
	if (dev->domain_mode == SYMRDMA_DOMAIN_VERIFY && dev->iommu_domain) {
		iommu_domain_free(dev->iommu_domain);
		pr_info("VERIFY domain released\n");
	}
	dev->iommu_domain = NULL;
}

extern bool mlx5_ib_bound_mkey_only;
extern u64 mlx5_core_symrdma_dma_limit(struct pci_dev *pdev);

static int reject_peer_device(struct device *device, void *owner)
{
	return device == owner ? 0 : -EBUSY;
}

static void span_subtract(struct symrdma_iova_span *spans, int *count,
			  u64 rs, u64 re)
{
	int i = 0;

	if (re < rs)
		return;
	while (i < *count) {
		u64 s = spans[i].start;
		u64 e = spans[i].end;

		if (re < s || rs > e) {
			i++;
			continue;
		}
		if (rs <= s && re >= e) {
			spans[i] = spans[--(*count)];
			continue;
		}
		if (rs <= s) {
			spans[i].start = re + 1;
			i++;
			continue;
		}
		if (re >= e) {
			spans[i].end = rs - 1;
			i++;
			continue;
		}
		/* Split into [s, rs - 1] and [re + 1, e]. */
		spans[i].end = rs - 1;
		if (*count < SYMRDMA_APERTURE_SLOTS) {
			spans[*count].start = re + 1;
			spans[*count].end = e;
			(*count)++;
		}
		i++;
	}
}

/* Reject any reservation that intersects the proposed high IOVA window. */
static int symrdma_check_aperture(struct symrdma_dev *dev, u64 start, u64 end)
{
	struct pci_bus *bus = dev->pdev->bus;
	struct pci_host_bridge *bridge;
	struct resource_entry *window;
	struct iommu_resv_region *region;
	const struct iommu_ops *ops = dev->dev->bus->iommu_ops;
	LIST_HEAD(reserved);
	int ret = 0;

	while (bus->parent)
		bus = bus->parent;
	if (!bus->bridge)
		return -EOPNOTSUPP;
	bridge = to_pci_host_bridge(bus->bridge);
	if (!list_empty(&bridge->dma_ranges))
		return -EOPNOTSUPP;
	resource_list_for_each_entry(window, &bridge->windows) {
		if (resource_type(window->res) == IORESOURCE_MEM &&
		    window->res->start - window->offset <= end &&
		    window->res->end - window->offset >= start)
			return -EBUSY;
	}

	if (!ops || !ops->get_resv_regions || !ops->put_resv_regions)
		return -EOPNOTSUPP;
	ops->get_resv_regions(dev->dev, &reserved);
	list_for_each_entry(region, &reserved, list) {
		if (region->length && region->start <= end &&
		    (region->start >= start ||
		     region->length > start - region->start)) {
			ret = -EBUSY;
			break;
		}
	}
	ops->put_resv_regions(dev->dev, &reserved);
	return ret;
}

/*
 * Carve PCI host-bridge MMIO windows and IOMMU reserved regions out of
 * [min_start, max_end].  Unless iova_high_only is set, prefer the lowest
 * conflict-free span that is at least SYMRDMA_LOW_APERTURE_MIN (512 GiB)
 * so ordinary MRs stay in the 41-bit [1 TiB, 2 TiB) low tier while large
 * MRs (e.g. 128 GiB) still fit cleanly within the same span.
 */
static int symrdma_choose_aperture(struct symrdma_dev *dev,
				   u64 min_start, u64 max_end,
				   u64 *out_start, u64 *out_end)
{
	struct pci_bus *bus = dev->pdev->bus;
	struct pci_host_bridge *bridge;
	struct resource_entry *window;
	struct iommu_resv_region *region;
	const struct iommu_ops *ops = dev->dev->bus->iommu_ops;
	struct symrdma_iova_span spans[SYMRDMA_APERTURE_SLOTS];
	int count = 1, i;
	u64 best_s = 0, best_e = 0, best_len = 0;
	u64 low_s = 0, low_e = 0, low_len = 0;
	LIST_HEAD(reserved);

	while (bus->parent)
		bus = bus->parent;
	if (!bus->bridge)
		return -EOPNOTSUPP;
	bridge = to_pci_host_bridge(bus->bridge);
	if (!list_empty(&bridge->dma_ranges))
		return -EOPNOTSUPP;
	if (!ops || !ops->get_resv_regions || !ops->put_resv_regions)
		return -EOPNOTSUPP;

	spans[0].start = min_start;
	spans[0].end = max_end;

	resource_list_for_each_entry(window, &bridge->windows) {
		if (resource_type(window->res) == IORESOURCE_MEM) {
			u64 ws = window->res->start - window->offset;
			u64 we = window->res->end - window->offset;

			span_subtract(spans, &count, ws, we);
		}
	}

	ops->get_resv_regions(dev->dev, &reserved);
	list_for_each_entry(region, &reserved, list) {
		if (region->length) {
			u64 rs = region->start;
			u64 re = (region->length - 1 > U64_MAX - rs)
				 ? U64_MAX : (rs + region->length - 1);

			span_subtract(spans, &count, rs, re);
		}
	}
	ops->put_resv_regions(dev->dev, &reserved);

	for (i = 0; i < count; i++) {
		u64 s = ALIGN(spans[i].start, PAGE_SIZE);
		u64 e = spans[i].end;
		u64 len;

		if (e < s || e - s < PAGE_SIZE - 1)
			continue;
		e = round_down(e + 1, PAGE_SIZE) - 1;
		if (e < s)
			continue;
		if (e - s >= (u64)SZ_1G * 2) {
			u64 gs = ALIGN(s, SZ_1G);

			if (gs <= e)
				s = gs;
		}
		len = e - s;
		if (len > best_len) {
			best_len = len;
			best_s = s;
			best_e = e;
		}
		if (!iova_high_only && len >= SYMRDMA_LOW_APERTURE_MIN &&
		    (!low_len || s < low_s)) {
			low_len = len;
			low_s = s;
			low_e = e;
		}
	}
	if (!best_len)
		return -ENOSPC;

	if (!iova_high_only && low_len) {
		*out_start = low_s;
		*out_end = low_e;
		return 0;
	}
	*out_start = best_s;
	*out_end = best_e;
	return 0;
}

/*
 * Reserve a DMA IOVA range in the high aperture that is congruent with
 * va_start modulo the largest applicable superpage size P in {1 GiB, 2 MiB,
 * 4 KiB}.  Congruence gives two properties simultaneously:
 *   1. Every 2 MiB-aligned VA group inside the MR is also 2 MiB-aligned in
 *      both Read and Write IOMMU page tables (enabling 2 MiB VT-d superpages).
 *   2. mlx5_ib_reg_bound_mr() can encode the entire MR with P-sized MTT
 *      entries (e.g. ~128 1 GiB MTT entries for a 128 GiB MR), eliminating
 *      per-4 KiB MTT memory and mailbox overhead without requiring literal
 *      VA == IOVA identity mapping.
 */
static int symrdma_reserve_aperture_iova(struct symrdma_dev *dev,
					 u64 va_start, size_t size,
					 dma_addr_t *base,
					 dma_addr_t *alloc_base)
{
	struct iommu_domain *domain = dev->iommu_domain;
	struct device *device = dev->dev;
	static const u64 align_tiers[] = { SZ_1G, SZ_2M, PAGE_SIZE };
	int i;

	if (iommu_get_domain_for_dev(device) != domain ||
	    !dev->mlx5_dma_limit(dev->pdev) || pci_num_vf(dev->pdev))
		return -ENODEV;
	if (iommu_group_for_each_dev(dev->iova_group, device, reject_peer_device))
		return -EBUSY;

	for (i = 0; i < ARRAY_SIZE(align_tiers); i++) {
		u64 p = align_tiers[i];
		u64 sub, aligned_span, raw_size;
		struct iova *iova;
		dma_addr_t raw, win;

		if (p > PAGE_SIZE && size < p)
			continue;
		sub = va_start & (p - 1);
		aligned_span = round_up(sub + (u64)size, p);
		raw_size = aligned_span + (p > PAGE_SIZE ? p : 0);
		iova = NULL;
		if (!iova_high_only && size < SZ_1G &&
		    dev->sym_iova_low_last < dev->sym_iova_last)
			iova = alloc_iova(&dev->sym_iovad,
					  raw_size >> PAGE_SHIFT,
					  dev->sym_iova_low_last,
					  p == PAGE_SIZE);
		if (!iova)
			iova = alloc_iova(&dev->sym_iovad,
					  raw_size >> PAGE_SHIFT,
					  dev->sym_iova_last, false);
		if (!iova)
			continue;
		raw = (dma_addr_t)iova->pfn_lo << PAGE_SHIFT;
		win = ALIGN(raw, p);
		*base = win + sub;
		*alloc_base = raw;
		return 0;
	}
	return -ENOSPC;
}

static void symrdma_release_aperture_iova(struct symrdma_dev *dev, dma_addr_t base)
{
	if (!base)
		return;
	free_iova(&dev->sym_iovad, base >> PAGE_SHIFT);
}

/*
 * Partitioned high-aperture IOVA design note (vs. literal VA == IOVA Identity
 * MTT in paper §4.1):
 *
 * Literal VA == IOVA programming across a shared VT-d domain has three
 * practical limitations on multi-tenant Linux hosts:
 *   1. Two processes sharing one PCIe function can have identical virtual
 *      addresses (e.g. ASLR/mmap/heap), which would collide in one IOMMU
 *      domain if IOVA == VA.
 *   2. SymRDMA needs disjoint Read and Write IOVA windows for every MR so
 *      an absent page can map to sentinel (read-only) and blackhole
 *      (write-only) independently in IOMMU page tables.
 *   3. Low IOVA space below dma_limit (1 TiB) is owned by the Linux DMA API
 *      for NIC queues, bounce buffers, and ordinary pinned native MRs.
 *
 * Instead, we claim the largest conflict-free sub-window of the hardware's
 * 48-bit IOMMU aperture above dma_limit (up to ~55-255 TiB depending on PCIe
 * 64-bit MMIO placement) and allocate each MR's Read/Write windows with
 * congruent 1 GiB / 2 MiB alignment.  Combined with superpage bound MTTs in
 * mlx5_ib (1 GiB entries for >= 1 GiB MRs), a 128 GiB MR uses only ~128 MTT
 * entries and matches literal Identity MTT on the data path while preserving
 * full multi-process isolation and native MR interoperability.
 */
int symrdma_iommu_manage_iova(struct symrdma_dev *dev)
{
	struct iommu_domain *domain = dev->iommu_domain;
	u64 dma_limit, min_start, max_end, start, end;
	int ret = -EOPNOTSUPP;

	if (dev->domain_mode != SYMRDMA_DOMAIN_NIC ||
	    domain->type != IOMMU_DOMAIN_DMA || !domain->geometry.force_aperture ||
	    dev->iommu_pgsize != PAGE_SIZE || pci_num_vf(dev->pdev))
		return -EOPNOTSUPP;

	dev->iova_group = iommu_group_get(dev->dev);
	if (!dev->iova_group)
		return -ENODEV;

	dev->mlx5_dma_limit = symbol_get(mlx5_core_symrdma_dma_limit);
	dev->mlx5_bound_only = symbol_get(mlx5_ib_bound_mkey_only);
	if (!dev->mlx5_dma_limit || !dev->mlx5_bound_only || !*dev->mlx5_bound_only)
		goto fail;
	dma_limit = dev->mlx5_dma_limit(dev->pdev);
	if (!dma_limit)
		goto fail;

	min_start = max(dma_limit + 1, (u64)domain->geometry.aperture_start);
	min_start = ALIGN(min_start, PAGE_SIZE);
	max_end = min((u64)domain->geometry.aperture_end,
		      (u64)U64_MAX - PAGE_SIZE);
	if (max_end < min_start || max_end - min_start < PAGE_SIZE - 1)
		goto fail;

	ret = iommu_group_for_each_dev(dev->iova_group, dev->dev, reject_peer_device);
	if (ret)
		goto fail;
	ret = symrdma_choose_aperture(dev, min_start, max_end, &start, &end);
	if (ret)
		goto fail;
	ret = symrdma_check_aperture(dev, start, end);
	if (ret)
		goto fail;

	init_iova_domain(&dev->sym_iovad, PAGE_SIZE, start >> PAGE_SHIFT);
	dev->sym_iova_last = ((end + 1) >> PAGE_SHIFT) - 1;
	if (!iova_high_only && end - start >= SYMRDMA_LOW_TIER_BYTES - 1)
		dev->sym_iova_low_last =
			((start + SYMRDMA_LOW_TIER_BYTES) >> PAGE_SHIFT) - 1;
	else
		dev->sym_iova_low_last = dev->sym_iova_last;
	dev->managed_iova = true;
	dev->reserve_dma_iova = symrdma_reserve_aperture_iova;
	dev->release_dma_iova = symrdma_release_aperture_iova;
	pr_info("partitioned DMA IOVA window %llx-%llx (%llu GiB, low_tier_end=%llx) for %s\n",
		start, end, (end - start + 1) >> 30,
		((u64)(dev->sym_iova_low_last + 1) << PAGE_SHIFT) - 1,
		pci_name(dev->pdev));
	return 0;

fail:
	symrdma_iommu_unmanage_iova(dev);
	return ret;
}

void symrdma_iommu_unmanage_iova(struct symrdma_dev *dev)
{
	if (dev->managed_iova)
		put_iova_domain(&dev->sym_iovad);
	if (dev->iova_group)
		iommu_group_put(dev->iova_group);
	if (dev->mlx5_bound_only)
		symbol_put(mlx5_ib_bound_mkey_only);
	if (dev->mlx5_dma_limit)
		symbol_put(mlx5_core_symrdma_dma_limit);
}

static DEFINE_STATIC_KEY_FALSE(symrdma_state_assert_key);

bool symrdma_state_assert_on(void)
{
	return static_key_enabled(&symrdma_state_assert_key);
}

void symrdma_state_assert_set(bool on)
{
	if (on)
		static_branch_enable(&symrdma_state_assert_key);
	else
		static_branch_disable(&symrdma_state_assert_key);
}

/*
 * Debug-only consistency check: the model against the translations
 * the IOMMU actually holds.  A divergence is parked through the authority
 * (never by writing page state here), which is why the recursion guard exists.
 */
void symrdma_state_assert(struct symrdma_mr *mr, unsigned long idx)
{
	struct symrdma_dev *dev = mr->dev;
	u64 riova = mr->read_iova + idx * PAGE_SIZE;
	u64 wiova = mr->write_iova + idx * PAGE_SIZE;
	phys_addr_t rpa, wpa, exp_r = 0, exp_w = 0;
	struct symrdma_page snap;
	bool bad = false, grouped = false;
	u32 gen;

	if (!static_branch_unlikely(&symrdma_state_assert_key))
		return;
	if (!dev->iommu_domain || !mr->groups || idx >= mr->npages)
		return;
	if (symrdma_assert_busy)
		return;

	symrdma_page_snapshot(mr, idx, &snap);
	rpa = iommu_iova_to_phys(dev->iommu_domain, riova);
	wpa = iommu_iova_to_phys(dev->iommu_domain, wiova);

	{
		unsigned long g = symrdma_page_grp(mr, idx);
		u8 gstate = mr->groups[g].state;

		if (gstate != GRP_NONE) {
			if (symrdma_group_verify_locked(mr, g))
				return;
			grouped = true;
			if (gstate == GRP_RESIDENT) {
				exp_r = mr->groups[g].base_pa +
					symrdma_page_grp_off(mr, idx) * PAGE_SIZE;
				exp_w = exp_r;
			} else {
				exp_r = dev->sentinel_region_pa;
				exp_w = dev->blackhole_region_pa;
			}
		}
	}

	if (!grouped) {
		switch (snap.rmap) {
		case SYMRDMA_MAP_REAL:
			exp_r = snap.pa;
			break;
		case SYMRDMA_MAP_SENTINEL:
			exp_r = dev->sentinel_pa;
			break;
		default:
			bad = true;
			break;
		}
		switch (snap.wmap) {
		case SYMRDMA_MAP_REAL:
			exp_w = snap.pa;
			break;
		case SYMRDMA_MAP_BLACKHOLE:
			exp_w = dev->blackhole_pa;
			break;
		default:
			bad = true;
			break;
		}
	}

	gen = symrdma_version_read(mr, idx);
	if (rpa != exp_r || wpa != exp_w)
		bad = true;
	if (((snap.rmap == SYMRDMA_MAP_REAL) != 0) != ((gen & 1) != 0))
		bad = true;
	if (!bad)
		return;

	atomic64_inc(&dev->stats.state_divergence);
	pr_err_ratelimited("state_assert mismatch: mr=%d idx=%lu model r=%d w=%d gen=%u actual rpa=0x%llx wpa=0x%llx\n",
			   mr->mr_id, idx, (int)snap.rmap, (int)snap.wmap, gen,
			   (u64)rpa, (u64)wpa);

	symrdma_assert_busy = true;
	if (symrdma_page_demote_locked(mr, idx, SYMRDMA_MAP_SENTINEL,
				       SYMRDMA_MAP_BLACKHOLE,
				       SYMRDMA_TRANS_PARK))
		pr_err_ratelimited("state_assert park failed: mr=%d idx=%lu\n",
				   mr->mr_id, idx);
	symrdma_assert_busy = false;
}

void symrdma_trans_record(struct symrdma_mr *mr, unsigned long idx, u8 cause)
{
	struct symrdma_dev *dev = mr->dev;
	struct symrdma_trans_event *ev;
	struct symrdma_page snap;
	unsigned long flags;

	if (!dev || !mr->groups || idx >= mr->npages)
		return;
	symrdma_page_snapshot(mr, idx, &snap);
	spin_lock_irqsave(&dev->trans_lock, flags);
	ev = &dev->trans_ring[dev->trans_head];
	dev->trans_head = (dev->trans_head + 1) &
			  (SYMRDMA_TRANS_RING_SIZE - 1);
	ev->jiffies = jiffies;
	ev->mr_id = mr->mr_id;
	ev->page_idx = (u32)idx;
	ev->cause_seq = snap.cause_seq;
	ev->gen = snap.gen;
	ev->cause = cause;
	ev->rmap = snap.rmap;
	ev->wmap = snap.wmap;
	spin_unlock_irqrestore(&dev->trans_lock, flags);
}

/* Teardown: drop the mapping a group claims, or the two per-page slots. */
static void unmap_page_slots_fast(struct symrdma_dev *dev,
				  struct symrdma_mr *mr, unsigned long i,
				  struct iommu_iotlb_gather *gr,
				  struct iommu_iotlb_gather *gw)
{
	struct symrdma_page snap;

	symrdma_page_snapshot(mr, i, &snap);
	if (snap.rmap != SYMRDMA_MAP_UNMAPPED)
		iommu_unmap_fast(dev->iommu_domain,
				 mr->read_iova + i * PAGE_SIZE, PAGE_SIZE, gr);
	if (snap.wmap != SYMRDMA_MAP_UNMAPPED)
		iommu_unmap_fast(dev->iommu_domain,
				 mr->write_iova + i * PAGE_SIZE, PAGE_SIZE, gw);
}

void symrdma_unmap_mr_pages(struct symrdma_dev *dev, struct symrdma_mr *mr,
			    unsigned long start, unsigned long end)
{
	struct iommu_iotlb_gather gr, gw;
	unsigned long i = start;

	if (!dev->iommu_domain)
		return;

	iommu_iotlb_gather_init(&gr);
	iommu_iotlb_gather_init(&gw);
	while (i < end) {
		unsigned long grp = symrdma_page_grp(mr, i);
		unsigned long gbase, gn;

		symrdma_grp_span(mr, grp, &gbase, &gn);
		if (mr->groups &&
		    i == gbase && gbase + gn <= end &&
		    mr->groups[grp].state != GRP_NONE) {
			size_t sz = (size_t)gn * PAGE_SIZE;

			iommu_unmap_fast(dev->iommu_domain,
					 mr->read_iova + (u64)gbase * PAGE_SIZE,
					 sz, &gr);
			iommu_unmap_fast(dev->iommu_domain,
					 mr->write_iova + (u64)gbase * PAGE_SIZE,
					 sz, &gw);
			i += gn;
			continue;
		}
		if (mr->groups &&
		    mr->groups[grp].state == GRP_NONE &&
		    !mr->groups[grp].pages) {
			i = min(end, gbase + gn);
			continue;
		}
		unmap_page_slots_fast(dev, mr, i, &gr, &gw);
		i++;
	}
	if (gr.pgsize)
		iommu_iotlb_sync(dev->iommu_domain, &gr);
	if (gw.pgsize)
		iommu_iotlb_sync(dev->iommu_domain, &gw);
}

int symrdma_iommu_read_iova(struct symrdma_dev *dev, struct symrdma_mr *mr,
			    u64 iova, size_t offset, u32 *out)
{
	phys_addr_t pa;
	void *vaddr;
	struct page *page;
	struct symrdma_mm_state *st;
	unsigned long pg;
	bool promoted = false;

	if (!dev->iommu_domain)
		return -ENODEV;

	if (offset > PAGE_SIZE - sizeof(u32))
		return -EINVAL;

	st = symrdma_mm_state_get(mr);
	if (st) {
		u64 r_end = mr->read_iova + (u64)mr->npages * PAGE_SIZE;
		u64 w_end = mr->write_iova + (u64)mr->npages * PAGE_SIZE;

		spin_lock(&st->lock);
		if (mr->mm_state == st && !mr->unmapping && mr->groups) {
			if (iova >= mr->read_iova && iova < r_end)
				pg = (iova - mr->read_iova) >> PAGE_SHIFT;
			else if (iova >= mr->write_iova && iova < w_end)
				pg = (iova - mr->write_iova) >> PAGE_SHIFT;
			else
				pg = mr->npages;
			if (pg < mr->npages) {
				unsigned long g = symrdma_page_grp(mr, pg);

				/*
				 * The group overlay is only a cache: 5.11's
				 * iova_to_phys reports the 2MB base, so the
				 * base+offset arithmetic is only trusted when
				 * the group entry verifies.
				 */
				if (mr->groups[g].state != GRP_NONE &&
				    !symrdma_group_verify_locked(mr, g) &&
				    mr->groups[g].state == GRP_RESIDENT) {
					pa = mr->groups[g].base_pa +
					     symrdma_page_grp_off(mr, pg) * PAGE_SIZE;
					promoted = true;
				}
			}
		}
		spin_unlock(&st->lock);
		symrdma_mm_state_put(st);
	}
	if (!promoted) {
		pa = iommu_iova_to_phys(dev->iommu_domain, iova);
		if (!pa) {
			pr_debug("READ_IOVA 0x%llx -> no mapping\n", iova);
			return -EFAULT;
		}
	}

	if (pfn_valid(PHYS_PFN(pa))) {
		page = pfn_to_page(PHYS_PFN(pa));
		vaddr = kmap_atomic(page);
		*out = *(u32 *)(vaddr + offset);
		kunmap_atomic(vaddr);
	} else {
		vaddr = phys_to_virt(pa);
		*out = *(u32 *)(vaddr + offset);
	}

	return 0;
}

int symrdma_repair_page(struct symrdma_dev *dev, struct symrdma_mr *mr,
			unsigned long page_idx)
{
	unsigned long va;
	struct symrdma_mm_state *st;
	struct page *page = NULL;
	struct symrdma_obs obs;
	int ret;

	if (page_idx >= mr->npages)
		return -EINVAL;
	if (!mr->mm) {
		pr_err("repair page[%lu] failed: mr->mm is NULL\n", page_idx);
		return -EINVAL;
	}

	ret = symrdma_group_prealloc(mr, page_idx, page_idx);
	if (ret)
		return ret;

	va = mr->va_start + page_idx * PAGE_SIZE;
	pr_debug("repair page[%lu] VA=0x%lx\n", page_idx, va);

	ret = symrdma_gup_for_pin(va, 1, &page);
	if (ret) {
		atomic64_inc(&dev->stats.repair_fail);
		atomic64_inc(&dev->stats.gup_pin_fail);
		pr_debug("repair page[%lu] failed: gup=%d\n", page_idx, ret);
		return -EAGAIN;
	}
	obs.pa = symrdma_va_to_pa(page, va);
	/*
	 * The gen is read after the GUP, not before: a FOLL_WRITE GUP can break
	 * COW, and that invalidation demotes the page.  Taking the gen first
	 * would make every such repair observe a dead generation and refuse,
	 * which is a livelock, not a race detection.
	 */
	obs.gen = symrdma_page_gen(mr, page_idx);

	st = symrdma_mm_state_get(mr);
	if (!st) {
		put_page(page);
		pr_debug("repair page[%lu] rejected: MR already torn down\n",
			 page_idx);
		return -ENOENT;
	}
	spin_lock(&st->lock);
	if (mr->mm_state != st || mr->unmapping) {
		spin_unlock(&st->lock);
		symrdma_mm_state_put(st);
		put_page(page);
		pr_debug("repair page[%lu] rejected: concurrent teardown\n",
			 page_idx);
		return -ENOENT;
	}

	ret = symrdma_page_promote_locked(mr, page_idx, &obs,
					  SYMRDMA_TRANS_REPAIR);
	spin_unlock(&st->lock);
	symrdma_mm_state_put(st);
	put_page(page);

	if (ret) {
		atomic64_inc(&dev->stats.repair_fail);
		pr_debug("repair page[%lu] not promoted: %d\n", page_idx, ret);
		return ret == -EBUSY ? -EBUSY : -EAGAIN;
	}

	atomic64_inc(&dev->stats.repair_ok);
	pr_debug("repair page[%lu]: VA 0x%lx -> PA 0x%llx\n",
		 page_idx, va, (u64)obs.pa);
	return 0;
}

int symrdma_repair_range(struct symrdma_dev *dev, struct symrdma_mr *mr,
			 unsigned long page_idx, unsigned long npages,
			 struct symrdma_repair_outcome *out)
{
	unsigned long va, i, n, done, remapped, mapped;
	struct symrdma_mm_state *st;
	struct page **pages;
	struct symrdma_obs *obs;
	struct scatterlist *sg;
	u64 budget_start;
	int ret = 0;

	memset(out, 0, sizeof(*out));
	out->cause = SYMRDMA_TRANS_REPAIR;
	if (page_idx >= mr->npages || npages == 0)
		return -EINVAL;
	n = min3(npages, (unsigned long)SYMRDMA_REPAIR_RANGE_MAX,
		 mr->npages - page_idx);

	va = mr->va_start + page_idx * PAGE_SIZE;

	pages = kvcalloc(n, sizeof(*pages), GFP_KERNEL);
	obs = kvcalloc(n, sizeof(*obs), GFP_KERNEL);
	if (!pages || !obs) {
		kvfree(pages);
		kvfree(obs);
		return -ENOMEM;
	}

	done = symrdma_gup_for_repair(va, n, pages);
	if (done == 0) {
		atomic64_inc(&dev->stats.repair_fail);
		atomic64_inc(&dev->stats.gup_repair_short);
		pr_debug("range repair failed [%lu,+%lu): gup=0\n",
			 page_idx, n);
		kvfree(pages);
		kvfree(obs);
		return -EAGAIN;
	}
	if (done < n)
		atomic64_inc(&dev->stats.gup_repair_short);
	for (i = 0; i < done; i++) {
		obs[i].pa = symrdma_va_to_pa(pages[i], va + i * PAGE_SIZE);
		/* after the GUP: breaking COW demotes the page (see repair_page) */
		obs[i].gen = symrdma_page_gen(mr, page_idx + i);
	}

	st = symrdma_mm_state_get(mr);
	if (!st) {
		ret = -ENOENT;
		goto out_pages;
	}
	sg = kvcalloc(SYMRDMA_REPAIR_SEG, sizeof(*sg), GFP_KERNEL);
	if (!sg) {
		symrdma_mm_state_put(st);
		ret = -ENOMEM;
		goto out_pages;
	}
	sg_init_table(sg, SYMRDMA_REPAIR_SEG);

	remapped = 0;
	budget_start = ktime_get_ns();
	for (i = 0; i < done && !ret; ) {
		unsigned long c;
		bool promote = false;

		if (dev->huge_ok &&
		    symrdma_page_grp_off(mr, page_idx + i) == 0 &&
		    i + SYMRDMA_GROUP_PAGES <= done &&
		    symrdma_group_2m_aligned(mr, symrdma_page_grp(mr, page_idx + i),
					     NULL))
			promote = true;

		if (promote) {
			unsigned long g = symrdma_page_grp(mr, page_idx + i);
			unsigned long k;

			/* only a contiguous, aligned run may take a 2MB mapping */
			for (k = 1; k < SYMRDMA_GROUP_PAGES; k++)
				if (obs[i + k].pa !=
				    obs[i].pa + k * PAGE_SIZE)
					promote = false;
			if (promote &&
			    !IS_ALIGNED(obs[i].pa, SYMRDMA_GROUP_SIZE))
				promote = false;
			if (!promote)
				goto per_page;

			spin_lock(&st->lock);
			if (mr->mm_state != st || mr->unmapping) {
				spin_unlock(&st->lock);
				ret = -ENOENT;
				break;
			}
			ret = symrdma_group_collapse_2m_locked(mr, g,
							       obs[i].pa);
			spin_unlock(&st->lock);
			if (!ret) {
				remapped += SYMRDMA_GROUP_PAGES;
				i += SYMRDMA_GROUP_PAGES;
				cond_resched();
				continue;
			}
			/* the group refused: fall back to per-page chunks */
			ret = 0;
		}
per_page:
		c = min(done - i, (unsigned long)SYMRDMA_BATCH_MAX);
		if (dev->repair_sg)
			c = min(c, dev->repair_chunk);
		if (!promote)
			c = min(c, (unsigned long)SYMRDMA_BATCH_MAX);

		ret = symrdma_group_prealloc(mr, page_idx + i,
					     page_idx + i + c - 1);
		if (ret)
			break;

		spin_lock(&st->lock);
		if (mr->mm_state != st || mr->unmapping) {
			spin_unlock(&st->lock);
			ret = -ENOENT;
			break;
		}
		ret = symrdma_pages_promote_locked(mr, page_idx + i, c,
						   &obs[i],
						   SYMRDMA_TRANS_REPAIR,
						   dev->repair_sg ? sg : NULL,
						   &mapped);
		spin_unlock(&st->lock);
		if (ret && ret != -EAGAIN)
			break;
		if (ret == -EAGAIN)
			ret = 0;
		remapped += mapped;
		i += c;

		cond_resched();

		if (!promote && dev->repair_sg) {
			u64 sync_us = atomic64_read(
					&dev->stats.repair_sync_us_last);

			if (sync_us >
			    2 * SYMRDMA_REPAIR_SYNC_TARGET_US)
				dev->repair_chunk = max(
					dev->repair_chunk / 2,
					(unsigned long)
					SYMRDMA_REPAIR_CHUNK_MIN);
			else if (sync_us &&
				 sync_us < SYMRDMA_REPAIR_SYNC_TARGET_US / 2)
				dev->repair_chunk = min(
					dev->repair_chunk * 2,
					(unsigned long)SYMRDMA_REPAIR_SEG);
		}

		if (dev->repair_budget_us > 0 && i < done &&
		    ktime_get_ns() - budget_start >
		    (u64)dev->repair_budget_us * 1000) {
			atomic64_inc(&dev->stats.repair_budget_stop);
			break;
		}
	}
	kvfree(sg);
	symrdma_mm_state_put(st);

out_pages:
	for (i = 0; i < done; i++)
		put_page(pages[i]);
	kvfree(pages);
	kvfree(obs);

	if (ret)
		return ret;

	atomic64_add(remapped, &dev->stats.repair_ok);
	out->repaired = remapped;
	out->gen_before_lo = symrdma_page_gen(mr, page_idx);
	if (done)
		out->gen_after_hi = symrdma_page_gen(mr, page_idx + done - 1);
	/* the caller compares `repaired` against its own chunk; here the invariant
	 * is "the range this call was able to consider is fully re-mapped" */
	if (remapped < n)
		atomic64_inc(&dev->stats.repair_partial);
	pr_debug("range repair [%lu,+%lu) -> %lu pages (GUP %lu, requested %lu)%s\n",
		 page_idx, n, remapped, done, npages,
		 remapped < done ? " [budget stop]" : "");
	return 0;
}
