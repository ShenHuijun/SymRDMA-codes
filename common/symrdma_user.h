/* SPDX-License-Identifier: GPL-2.0 */
#ifndef SYMRDMA_USER_H
#define SYMRDMA_USER_H

#include <errno.h>
#include "symrdma_abi.h"

/* The managed driver rejects an empty request before allocating a region.
 * Standalone verification and legacy drivers report an unsupported ioctl. */
static inline unsigned long symrdma_registration_command(int fd)
{
	struct symrdma_ioc_reg_mr invalid = {0};

	if (ioctl(fd, SYMRDMA_IOC_REG_BOUND_MR, &invalid) < 0 && errno == EINVAL)
		return SYMRDMA_IOC_REG_BOUND_MR;
	return SYMRDMA_IOC_REG_MR;
}
#endif
