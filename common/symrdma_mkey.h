/* SPDX-License-Identifier: GPL-2.0 */
#ifndef SYMRDMA_MKEY_H
#define SYMRDMA_MKEY_H

/* Explicit opt-in on top of the existing SymRDMA access bit. */
#define SYMRDMA_ACCESS_BOUND_MKEY (1 << 23)

#ifdef __KERNEL__
#include <linux/types.h>

struct device;

/* One reference per successfully bound hardware key. The consumer must
 * keep its symbol_get() module reference until after put() returns.
 */
struct symrdma_mkey_binding {
	u64 dma_base;
	void *region;
	void (*put)(void *region);
};

int symrdma_mkey_acquire_v1(struct device *device, u64 start, u64 len,
			   bool write, struct symrdma_mkey_binding *binding);
#endif
#endif
