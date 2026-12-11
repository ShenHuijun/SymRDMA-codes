/* SPDX-License-Identifier: GPL-2.0 */
#ifndef NPR_ORDER_H
#define NPR_ORDER_H
#include <infiniband/verbs.h>
#ifndef NPRDMA_INTERNAL
#define NPRDMA_INTERNAL __attribute__((visibility("hidden")))
#endif
#ifndef SYMRDMA_ORDERING
#define SYMRDMA_ORDERING 0
#endif
#if SYMRDMA_ORDERING != 0 && SYMRDMA_ORDERING != 1
#error "SYMRDMA_ORDERING must be 0 or 1"
#endif
#define NPR_ORDER_BEFORE (1u << 28)
#define NPR_ORDER_AFTER (1u << 29)
#define NPR_ORDER_HINT_MASK (NPR_ORDER_BEFORE | NPR_ORDER_AFTER)
struct npr_order_entry;
struct npr_ctx_entry;
struct npr_cq_entry;
#if SYMRDMA_ORDERING
NPRDMA_INTERNAL int npr_native_fallback_guard(struct ibv_qp *, const struct ibv_send_wr *);
NPRDMA_INTERNAL int npr_order_post_send(struct npr_ctx_entry *, struct ibv_qp *,
					struct ibv_send_wr *, struct ibv_send_wr **);
#endif
NPRDMA_INTERNAL struct npr_gate_item *npr_gate_reserve(struct npr_cq_entry *);
#endif
