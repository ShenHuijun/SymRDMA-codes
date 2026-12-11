/* SPDX-License-Identifier: GPL-2.0 */
#ifndef NPR_DATAPATH_ORDER_HOOKS_H
#define NPR_DATAPATH_ORDER_HOOKS_H

#include <infiniband/verbs.h>
#include <stdint.h>

/*
 * Unified datapath ordering hook mount points.
 *
 * The primary datapath (read_ring.inc, write.inc, version.inc, atomic.inc,
 * repair_core.inc) serves BOTH unordered (SYMRDMA_ORDERING=0) and ordered
 * (SYMRDMA_ORDERING=1) modes.
 *
 * - When SYMRDMA_ORDERING == 0, every hook compiles to a zero-instruction no-op.
 * - When SYMRDMA_ORDERING == 1, datapath/order.inc implements lightweight
 *   per-QP interval conflict detection (bounding box for multi-SGE; exact
 *   per-SGE interval comparison noted as a future option), deferred FIFO on
 *   conflict/fence/barrier, and per-QP FIFO completion visibility.
 */
struct npr_ctx_entry;
struct npr_cq_entry;
struct npr_poll_output;

#define NPR_DP_ORD_NATIVE_TAG  (UINT64_C(1) << 62)
#define NPR_DP_ORD_NATIVE_MASK (UINT64_C(0xf) << 60)
#define NPR_DP_ORD_NATIVE_SEQ  ((UINT64_C(1) << 60) - 1)

#if SYMRDMA_ORDERING
static int npr_dp_order_complete_to(struct npr_cq_entry *cq,
                                    struct npr_poll_output *out,
                                    const struct ibv_wc *wc);
static void npr_dp_order_partial(struct ibv_qp *qp, uint64_t seq);
static int npr_dp_order_native_wc(struct npr_ctx_entry *ce,
                                  struct npr_cq_entry *cq,
                                  const struct ibv_wc *wc,
                                  struct npr_poll_output *out);
static int npr_dp_order_cq_resume(struct npr_ctx_entry *ce,
                                  struct npr_cq_entry *cq,
                                  struct npr_poll_output *out);
static void npr_dp_order_qp_forget(struct ibv_qp *qp);
static void npr_dp_order_qp_note_sig_all(struct npr_ctx_entry *ce,
                                         struct ibv_qp *qp, int sig_all);
#endif

static inline int npr_dp_order_submit_begin(struct npr_ctx_entry *ce,
                                            struct ibv_qp *qp,
                                            const struct ibv_send_wr *wr,
                                            uint64_t *order_token)
{
 (void)ce; (void)qp; (void)wr;
 if (order_token) *order_token = 0;
 return 0;
}

static inline void npr_dp_order_repair_begin(struct ibv_qp *qp,
                                             uint64_t remote_addr,
                                             uint32_t total_len,
                                             int is_read)
{
 (void)qp; (void)remote_addr; (void)total_len; (void)is_read;
}

static inline void npr_dp_order_repair_end(struct ibv_qp *qp,
                                           uint64_t remote_addr,
                                           uint32_t total_len,
                                           int is_read,
                                           int rc)
{
 (void)qp; (void)remote_addr; (void)total_len; (void)is_read; (void)rc;
}

static inline void npr_dp_order_complete(struct npr_cq_entry *cq,
                                         const struct ibv_wc *wc)
{
 (void)cq; (void)wc;
}

#endif /* NPR_DATAPATH_ORDER_HOOKS_H */
