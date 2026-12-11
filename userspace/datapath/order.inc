/* SPDX-License-Identifier: GPL-2.0 */
#if SYMRDMA_ORDERING
/*
 * Lightweight per-QP ordering layer directly over the unified datapath.
 *
 * Fast path (no conflict and empty deferred FIFO on this QP):
 *   1-pointer MRU QP lookup + L1d-hot active interval ring scan -> dispatch
 *   directly into datapath (read_ring / write / version / atomic) with zero
 *   malloc, zero npr_op copy, and zero npr_identity allocation.
 *
 * Cold path (data hazard, IBV_SEND_FENCE, NPR_ORDER_BEFORE/AFTER, strict mode,
 * or mixed native follower such as SEND_WITH_INV):
 *   Deep-copies only the blocked WR into a per-QP deferred FIFO (unlimited
 *   depth while the active slot ring stays compact) and drains unblocked
 *   followers synchronously on completion/repair.
 *
 * Multi-SGE conflict detection note:
 *   Currently computes a conservative bounding box [min_addr, max_end) over
 *   all SGEs for O(1) zero-allocation conflict checking. An exact per-SGE
 *   interval comparison can replace the bounding box later if high-concurrency
 *   ordered multi-SGE workloads require it.
 */

#define NPR_DP_ORD_SIGN_SIGNALED  (1u << 0)
#define NPR_DP_ORD_WR_LOCAL       (1u << 1)
#define NPR_DP_ORD_WR_REMOTE      (1u << 2)
#define NPR_DP_ORD_AFTER          (1u << 3)
#define NPR_DP_ORD_NATIVE         (1u << 4)
#define NPR_DP_ORD_IN_FLIGHT      (1u << 5)
#define NPR_DP_ORD_DONE           (1u << 6)
#define NPR_DP_ORD_ERR            (1u << 7)
#define NPR_DP_ORD_PARTIAL        (1u << 8)
#define NPR_DP_ORD_WAS_DEFERRED   (1u << 9)
#define NPR_DP_ORD_HAS_LOCAL      (1u << 10)
#define NPR_DP_ORD_HAS_REMOTE     (1u << 11)

struct npr_dp_ord_slot {
 uint64_t seq;
 uint64_t user_wr_id;
 uint64_t local_lo, local_hi;
 uint64_t remote_lo, remote_hi;
 uint32_t remote_rkey;
 uint32_t flags;
 struct ibv_wc wc;
};

struct npr_dp_deferred_wr {
 struct npr_dp_deferred_wr *next;
 struct ibv_send_wr wr;
 struct ibv_sge *sge;
 unsigned char *inline_buf;
 uint64_t user_wr_id;
 uint64_t local_lo, local_hi;
 uint64_t remote_lo, remote_hi;
 uint32_t remote_rkey;
 uint32_t flags;
 uint8_t before;
 uint8_t canceled;
 uint8_t is_native;
 enum ibv_wc_opcode wc_opcode;
};

struct npr_dp_order_qp {
 struct npr_dp_order_qp *next;
 struct npr_ctx_entry *ce;
 struct ibv_qp *qp;
 struct ibv_cq *cq;
 uint32_t qp_num;
 unsigned cap, mask, sig_all;
 unsigned active_count, after_count, deferred_count;
 unsigned draining, errored, parked_done;
 uint64_t next_seq, head_seq;
 struct npr_dp_ord_slot *slots;
 struct npr_dp_deferred_wr *def_head, *def_tail;
};

static struct npr_dp_order_qp *dp_ord_qps, *dp_ord_memo;
static unsigned dp_ord_pending_resume;

static struct npr_dp_order_qp *dp_ord_find(struct ibv_qp *qp)
{
 if (dp_ord_memo && dp_ord_memo->qp == qp)
  return dp_ord_memo;
 for (struct npr_dp_order_qp *q = dp_ord_qps; q; q = q->next)
  if (q->qp == qp) { dp_ord_memo = q; return q; }
 return NULL;
}

static struct npr_dp_order_qp *dp_ord_find_num(struct ibv_cq *cq, uint32_t qp_num)
{
 if (dp_ord_memo && dp_ord_memo->cq == cq && dp_ord_memo->qp_num == qp_num)
  return dp_ord_memo;
 for (struct npr_dp_order_qp *q = dp_ord_qps; q; q = q->next)
  if (q->cq == cq && q->qp_num == qp_num) { dp_ord_memo = q; return q; }
 return NULL;
}

static struct npr_dp_order_qp *dp_ord_get(struct npr_ctx_entry *ce, struct ibv_qp *qp)
{
 struct npr_dp_order_qp *q = dp_ord_find(qp);
 if (q)
  return q;
 unsigned cap = 64;
 q = calloc(1, sizeof(*q));
 if (!q) return NULL;
 q->slots = calloc(cap, sizeof(*q->slots));
 if (!q->slots) { free(q); return NULL; }
 q->ce = ce;
 q->qp = qp;
 q->cq = qp->send_cq;
 q->qp_num = qp->qp_num;
 q->cap = cap;
 q->mask = cap - 1;
 q->sig_all = npr_qp_sig_all(ce, qp) ? 1u : 0u;
 q->next_seq = 1;
 q->head_seq = 1;
 q->next = dp_ord_qps;
 dp_ord_qps = q;
 dp_ord_memo = q;
 return q;
}

static void npr_dp_order_qp_note_sig_all(struct npr_ctx_entry *ce,
                                         struct ibv_qp *qp, int sig_all)
{
 (void)ce;
 struct npr_dp_order_qp *q = dp_ord_find(qp);
 if (q && sig_all >= 0)
  q->sig_all = !!sig_all;
}

static int dp_ord_grow(struct npr_dp_order_qp *q)
{
 if (q->cap > UINT_MAX / 2)
  return ENOMEM;
 unsigned new_cap = q->cap * 2;
 struct npr_dp_ord_slot *ns = calloc(new_cap, sizeof(*ns));
 if (!ns)
  return ENOMEM;
 unsigned new_mask = new_cap - 1;
 for (uint64_t seq = q->head_seq; seq < q->next_seq; seq++)
  ns[seq & new_mask] = q->slots[seq & q->mask];
 free(q->slots);
 q->slots = ns;
 q->cap = new_cap;
 q->mask = new_mask;
 return 0;
}

static void dp_ord_deferred_free(struct npr_dp_deferred_wr *d)
{
 if (!d) return;
 free(d->sge);
 free(d->inline_buf);
 free(d);
}

static void npr_dp_order_qp_forget(struct ibv_qp *qp)
{
 struct npr_dp_order_qp **pp = &dp_ord_qps;
 while (*pp) {
  struct npr_dp_order_qp *q = *pp;
  if (q->qp != qp) { pp = &q->next; continue; }
  *pp = q->next;
  if (dp_ord_memo == q) dp_ord_memo = NULL;
  if (q->parked_done || q->errored) {
   if (dp_ord_pending_resume) dp_ord_pending_resume--;
  }
  while (q->def_head) {
   struct npr_dp_deferred_wr *d = q->def_head;
   q->def_head = d->next;
   dp_ord_deferred_free(d);
  }
  free(q->slots);
  free(q);
  return;
 }
}

static enum ibv_wc_opcode dp_ord_wc_opcode(enum ibv_wr_opcode op)
{
 switch (op) {
 case IBV_WR_RDMA_READ: return IBV_WC_RDMA_READ;
 case IBV_WR_RDMA_WRITE:
 case IBV_WR_RDMA_WRITE_WITH_IMM: return IBV_WC_RDMA_WRITE;
 case IBV_WR_ATOMIC_CMP_AND_SWP: return IBV_WC_COMP_SWAP;
 case IBV_WR_ATOMIC_FETCH_AND_ADD: return IBV_WC_FETCH_ADD;
 default: return IBV_WC_SEND;
 }
}

static inline int dp_ord_ranges_overlap(uint64_t a_lo, uint64_t a_hi,
                                        uint64_t b_lo, uint64_t b_hi)
{
 return a_lo < b_hi && b_lo < a_hi;
}

static int dp_ord_extract_meta(const struct ibv_send_wr *wr, int is_native,
                               int sig_all, uint64_t *local_lo, uint64_t *local_hi,
                               uint64_t *remote_lo, uint64_t *remote_hi,
                               uint32_t *remote_rkey, uint32_t *flags_out,
                               uint8_t *before_out, uint32_t *total_len_out)
{
 uint32_t flags = 0;
 uint64_t l_lo = UINT64_MAX, l_hi = 0;
 uint64_t r_lo = 0, r_hi = 0;
 uint32_t rkey = 0;
 uint32_t total_len = 0;

 if ((wr->send_flags & IBV_SEND_SIGNALED) || sig_all)
  flags |= NPR_DP_ORD_SIGN_SIGNALED;
 if (wr->send_flags & NPR_ORDER_AFTER)
  flags |= NPR_DP_ORD_AFTER;

 enum npr_order_strict_mode strict = npr_progress_order_strict_setting();
 if (strict == NPR_ORDER_STRICT_FROM_ENV)
  strict = npr_order_parse_strict_mode(getenv("SYMRDMA_STRICT_ORDERING"));
 if (strict == NPR_ORDER_STRICT_INVALID)
  return -EINVAL;

 uint8_t before = !!((wr->send_flags & IBV_SEND_FENCE) ||
                     (wr->send_flags & NPR_ORDER_BEFORE) ||
                     strict == NPR_ORDER_STRICT_ON);

 if (wr->num_sge < 0)
  return -EINVAL;
 if (wr->num_sge > 0) {
  if (!wr->sg_list)
   return -EINVAL;
  /* Compute bounding box [min_addr, max_end) over all SGEs.
   * Exact per-SGE interval comparison can replace this if needed later. */
  for (int i = 0; i < wr->num_sge; i++) {
   uint64_t a = wr->sg_list[i].addr;
   uint32_t l = wr->sg_list[i].length;
   if (l && a > UINT64_MAX - l)
    return -EINVAL;
   if (__builtin_add_overflow(total_len, l, &total_len))
    return -EINVAL;
   if (l) {
    if (a < l_lo) l_lo = a;
    if (a + l > l_hi) l_hi = a + l;
   }
  }
  if (l_lo < l_hi)
   flags |= NPR_DP_ORD_HAS_LOCAL;
 }

 if (is_native) {
  flags |= NPR_DP_ORD_NATIVE | NPR_DP_ORD_AFTER;
  before = 1;
 } else {
  switch (wr->opcode) {
  case IBV_WR_RDMA_READ:
   flags |= NPR_DP_ORD_WR_LOCAL;
   rkey = wr->wr.rdma.rkey;
   if (total_len) {
    if (wr->wr.rdma.remote_addr > UINT64_MAX - total_len)
     return -EINVAL;
    r_lo = wr->wr.rdma.remote_addr;
    r_hi = r_lo + total_len;
    flags |= NPR_DP_ORD_HAS_REMOTE;
   }
   break;
  case IBV_WR_RDMA_WRITE:
   flags |= NPR_DP_ORD_WR_REMOTE;
   rkey = wr->wr.rdma.rkey;
   if (total_len) {
    if (wr->wr.rdma.remote_addr > UINT64_MAX - total_len)
     return -EINVAL;
    r_lo = wr->wr.rdma.remote_addr;
    r_hi = r_lo + total_len;
    flags |= NPR_DP_ORD_HAS_REMOTE;
   }
   break;
  case IBV_WR_ATOMIC_CMP_AND_SWP:
  case IBV_WR_ATOMIC_FETCH_AND_ADD:
   flags |= NPR_DP_ORD_WR_LOCAL | NPR_DP_ORD_WR_REMOTE;
   rkey = wr->wr.atomic.rkey;
   if (wr->wr.atomic.remote_addr > UINT64_MAX - 8u)
    return -EINVAL;
   r_lo = wr->wr.atomic.remote_addr;
   r_hi = r_lo + 8u;
   flags |= NPR_DP_ORD_HAS_REMOTE;
   break;
  default:
   flags |= NPR_DP_ORD_NATIVE | NPR_DP_ORD_AFTER;
   before = 1;
   break;
  }
 }

 *local_lo = (flags & NPR_DP_ORD_HAS_LOCAL) ? l_lo : 0;
 *local_hi = (flags & NPR_DP_ORD_HAS_LOCAL) ? l_hi : 0;
 *remote_lo = r_lo;
 *remote_hi = r_hi;
 *remote_rkey = rkey;
 *flags_out = flags;
 *before_out = before;
 if (total_len_out) *total_len_out = total_len;
 return 0;
}

static int dp_ord_conflicts(const struct npr_dp_order_qp *q,
                            uint64_t local_lo, uint64_t local_hi,
                            uint64_t remote_lo, uint64_t remote_hi,
                            uint32_t remote_rkey, uint32_t flags, uint8_t before)
{
 if (!q->active_count)
  return 0;
 if (before || q->after_count || (flags & NPR_DP_ORD_NATIVE))
  return 1;
 for (uint64_t seq = q->head_seq; seq < q->next_seq; seq++) {
  const struct npr_dp_ord_slot *s = &q->slots[seq & q->mask];
  if (!(s->flags & NPR_DP_ORD_IN_FLIGHT))
   continue;
  if (s->flags & NPR_DP_ORD_NATIVE)
   return 1;
  if ((flags & NPR_DP_ORD_HAS_LOCAL) && (s->flags & NPR_DP_ORD_HAS_LOCAL) &&
      ((flags & NPR_DP_ORD_WR_LOCAL) || (s->flags & NPR_DP_ORD_WR_LOCAL)) &&
      dp_ord_ranges_overlap(s->local_lo, s->local_hi, local_lo, local_hi))
   return 1;
  if ((flags & NPR_DP_ORD_HAS_REMOTE) && (s->flags & NPR_DP_ORD_HAS_REMOTE) &&
      s->remote_rkey == remote_rkey &&
      ((flags & NPR_DP_ORD_WR_REMOTE) || (s->flags & NPR_DP_ORD_WR_REMOTE)) &&
      dp_ord_ranges_overlap(s->remote_lo, s->remote_hi, remote_lo, remote_hi))
   return 1;
 }
 return 0;
}

static int dp_ord_dispatch_onesided(struct npr_ctx_entry *ce, struct ibv_qp *qp,
                                    struct ibv_send_wr *wr, struct ibv_send_wr **bad_wr,
                                    uint32_t total_len)
{
 switch (wr->opcode) {
 case IBV_WR_ATOMIC_CMP_AND_SWP:
 case IBV_WR_ATOMIC_FETCH_AND_ADD:
  return npr_none_atomic_post(ce, qp, wr);
 case IBV_WR_RDMA_READ:
 case IBV_WR_RDMA_WRITE: {
  int rc = 0;
  if (total_len >= SYMRDMA_VERSION_MIN && !(wr->send_flags & IBV_SEND_INLINE)) {
   rc = npr_none_version_submit_owner(ce, qp, wr, bad_wr);
   if (rc) return rc;
   rc = npr_dp_chunk_submit(ce, qp, wr, bad_wr, total_len);
   if (rc) return rc;
  }
  if (wr->opcode == IBV_WR_RDMA_WRITE)
   rc = npr_none_write_submit_owner(ce, qp, wr, bad_wr);
  else
   rc = npr_none_read_submit_owner(ce, qp, wr, bad_wr);
  if (rc) return rc;
  return npr_dp_interop_submit(ce, qp, wr, bad_wr, total_len);
 }
 default:
  return 0;
 }
}

static int dp_ord_post_native(struct npr_ctx_entry *ce, struct ibv_qp *qp,
                              const struct ibv_send_wr *wr, uint64_t seq,
                              struct ibv_send_wr **bad_wr)
{
 if (!ce->real_post_send) {
  if (bad_wr) *bad_wr = (struct ibv_send_wr *)wr;
  return -ENOSYS;
 }
 struct ibv_send_wr one = *wr, *bad = NULL;
 one.next = NULL;
 one.wr_id = NPR_DP_ORD_NATIVE_TAG | seq;
 one.send_flags = (wr->send_flags & ~NPR_ORDER_HINT_MASK) | IBV_SEND_SIGNALED;
 int rc = ce->real_post_send(qp, &one, &bad);
 if (rc) {
  if (bad_wr) *bad_wr = (struct ibv_send_wr *)wr;
  return -rc;
 }
 return 1;
}

static void dp_ord_mark_pending(struct npr_dp_order_qp *q)
{
 if (!q->parked_done) {
  q->parked_done = 1;
  dp_ord_pending_resume++;
 }
}

static void dp_ord_clear_pending(struct npr_dp_order_qp *q)
{
 if (q->parked_done && !q->errored) {
  q->parked_done = 0;
  if (dp_ord_pending_resume) dp_ord_pending_resume--;
 }
}

static int dp_ord_drain_head(struct npr_dp_order_qp *q, struct npr_cq_entry *cq,
                             struct npr_poll_output *out)
{
 while (q->head_seq < q->next_seq) {
  struct npr_dp_ord_slot *h = &q->slots[q->head_seq & q->mask];
  if (!(h->flags & NPR_DP_ORD_DONE))
   break;
  int hidden_partial = (h->flags & NPR_DP_ORD_PARTIAL) &&
                       !(h->flags & NPR_DP_ORD_WAS_DEFERRED);
  int visible = !hidden_partial &&
                ((h->flags & NPR_DP_ORD_SIGN_SIGNALED) ||
                 (h->flags & NPR_DP_ORD_ERR) ||
                 h->wc.status != IBV_WC_SUCCESS);
  if (visible) {
   if (npr_none_publish_raw(cq, out, &h->wc)) {
    dp_ord_mark_pending(q);
    return -ENOMEM;
   }
  }
  h->flags = 0;
  q->head_seq++;
 }
 if (q->head_seq == q->next_seq && !q->def_head)
  dp_ord_clear_pending(q);
 return 0;
}

static void dp_ord_drain_deferred(struct npr_dp_order_qp *q,
                                  struct npr_cq_entry *cq,
                                  struct npr_poll_output *out)
{
 if (q->draining)
  return;
 q->draining = 1;
 while (q->def_head) {
  struct npr_dp_deferred_wr *d = q->def_head;
  if (q->errored || d->canceled) {
   if (q->active_count || q->head_seq < q->next_seq)
    break;
   struct ibv_wc fwc = {
    .wr_id = d->user_wr_id,
    .qp_num = q->qp_num,
    .status = IBV_WC_WR_FLUSH_ERR,
    .opcode = d->wc_opcode,
   };
   if (npr_none_publish_raw(cq, out, &fwc)) {
    dp_ord_mark_pending(q);
    break;
   }
   q->def_head = d->next;
   if (!q->def_head) q->def_tail = NULL;
   q->deferred_count--;
   dp_ord_deferred_free(d);
   continue;
  }
  if (dp_ord_conflicts(q, d->local_lo, d->local_hi,
                       d->remote_lo, d->remote_hi,
                       d->remote_rkey, d->flags, d->before))
   break;
  if (q->next_seq - q->head_seq >= q->cap) {
   if (dp_ord_grow(q)) {
    dp_ord_mark_pending(q);
    break;
   }
  }
  q->def_head = d->next;
  if (!q->def_head) q->def_tail = NULL;
  q->deferred_count--;

  uint64_t seq = q->next_seq++;
  struct npr_dp_ord_slot *s = &q->slots[seq & q->mask];
  *s = (struct npr_dp_ord_slot){
   .seq = seq,
   .user_wr_id = d->user_wr_id,
   .local_lo = d->local_lo, .local_hi = d->local_hi,
   .remote_lo = d->remote_lo, .remote_hi = d->remote_hi,
   .remote_rkey = d->remote_rkey,
   .flags = d->flags | NPR_DP_ORD_IN_FLIGHT | NPR_DP_ORD_WAS_DEFERRED,
  };
  q->active_count++;
  if (s->flags & NPR_DP_ORD_AFTER) q->after_count++;

  int rc;
  if (d->is_native) {
   rc = dp_ord_post_native(q->ce, q->qp, &d->wr, seq, NULL);
  } else if (d->wr.opcode == IBV_WR_SEND ||
             d->wr.opcode == IBV_WR_SEND_WITH_IMM ||
             d->wr.opcode == IBV_WR_RDMA_WRITE_WITH_IMM) {
   d->wr.wr_id = seq;
   rc = npr_dp_send_or_wwi_submit(q->ce, q->qp, &d->wr, NULL);
   if (rc == 0)
    rc = dp_ord_post_native(q->ce, q->qp, &d->wr, seq, NULL);
  } else {
   uint32_t tlen = (uint32_t)(d->remote_hi - d->remote_lo);
   if (d->wr.opcode == IBV_WR_RDMA_READ || d->wr.opcode == IBV_WR_RDMA_WRITE) {
    tlen = 0;
    for (int i = 0; i < d->wr.num_sge; i++) tlen += d->wr.sg_list[i].length;
   }
   d->wr.wr_id = seq;
   rc = dp_ord_dispatch_onesided(q->ce, q->qp, &d->wr, NULL, tlen);
  }
  enum ibv_wc_opcode wcop = d->wc_opcode;
  dp_ord_deferred_free(d);

  if (rc <= 0) {
   if (s->flags & NPR_DP_ORD_PARTIAL) {
    /* V1/DATA already accepted on HCA; wait for their retirement before
     * reporting error and flushing subsequent deferred WRs. */
    q->errored = 1;
    break;
   }
   /* Clean deferred rejection: complete immediately as error and flush suffix. */
   if (s->flags & NPR_DP_ORD_IN_FLIGHT) {
    s->flags &= ~NPR_DP_ORD_IN_FLIGHT;
    q->active_count--;
    if (s->flags & NPR_DP_ORD_AFTER) q->after_count--;
   }
   s->flags |= NPR_DP_ORD_DONE | NPR_DP_ORD_ERR;
   s->wc = (struct ibv_wc){
    .wr_id = s->user_wr_id,
    .qp_num = q->qp_num,
    .status = IBV_WC_GENERAL_ERR,
    .opcode = wcop,
   };
   q->errored = 1;
   (void)dp_ord_drain_head(q, cq, out);
  }
 }
 q->draining = 0;
}

static void npr_dp_order_partial(struct ibv_qp *qp, uint64_t seq)
{
 struct npr_dp_order_qp *q = dp_ord_find(qp);
 if (!q || seq < q->head_seq || seq >= q->next_seq)
  return;
 struct npr_dp_ord_slot *s = &q->slots[seq & q->mask];
 if (s->seq == seq && (s->flags & NPR_DP_ORD_IN_FLIGHT))
  s->flags |= NPR_DP_ORD_PARTIAL;
}

static int npr_dp_order_complete_to(struct npr_cq_entry *cq,
                                    struct npr_poll_output *out,
                                    const struct ibv_wc *wc)
{
 struct npr_dp_order_qp *q = dp_ord_find_num(cq->cq, wc->qp_num);
 if (!q || wc->wr_id < q->head_seq || wc->wr_id >= q->next_seq)
  return npr_none_publish_raw(cq, out, wc);
 struct npr_dp_ord_slot *s = &q->slots[wc->wr_id & q->mask];
 if (s->seq != wc->wr_id || !(s->flags & NPR_DP_ORD_IN_FLIGHT))
  return npr_none_publish_raw(cq, out, wc);

 s->flags &= ~NPR_DP_ORD_IN_FLIGHT;
 q->active_count--;
 if (s->flags & NPR_DP_ORD_AFTER) q->after_count--;

 s->flags |= NPR_DP_ORD_DONE;
 s->wc = *wc;
 s->wc.wr_id = s->user_wr_id;

 int hidden_partial = (s->flags & NPR_DP_ORD_PARTIAL) &&
                      !(s->flags & NPR_DP_ORD_WAS_DEFERRED);
 if (!hidden_partial && wc->status != IBV_WC_SUCCESS) {
  s->flags |= NPR_DP_ORD_ERR;
  q->errored = 1;
 }

 (void)dp_ord_drain_head(q, cq, out);
 dp_ord_drain_deferred(q, cq, out);
 return 0;
}

static int npr_dp_order_native_wc(struct npr_ctx_entry *ce,
                                  struct npr_cq_entry *cq,
                                  const struct ibv_wc *wc,
                                  struct npr_poll_output *out)
{
 (void)ce;
 if ((wc->wr_id & NPR_DP_ORD_NATIVE_MASK) != NPR_DP_ORD_NATIVE_TAG)
  return 0;
 struct ibv_wc logical = *wc;
 logical.wr_id = wc->wr_id & NPR_DP_ORD_NATIVE_SEQ;
 (void)npr_dp_order_complete_to(cq, out, &logical);
 return 1;
}

static int npr_dp_order_cq_resume(struct npr_ctx_entry *ce,
                                  struct npr_cq_entry *cq,
                                  struct npr_poll_output *out)
{
 (void)ce;
 if (!dp_ord_pending_resume)
  return 0;
 for (struct npr_dp_order_qp *q = dp_ord_qps; q; q = q->next) {
  if (q->cq != cq->cq)
   continue;
  if (q->head_seq < q->next_seq)
   (void)dp_ord_drain_head(q, cq, out);
  if (q->def_head)
   dp_ord_drain_deferred(q, cq, out);
  if (out && out->delivered >= out->capacity)
   break;
 }
 return 0;
}

void npr_dp_order_cancel_qp(struct ibv_qp *qp, int only_pending)
{
 struct npr_dp_order_qp *q = dp_ord_find(qp);
 if (!q)
  return;
 for (struct npr_dp_deferred_wr *d = q->def_head; d; d = d->next)
  d->canceled = 1;
 if (q->def_head)
  dp_ord_mark_pending(q);
 if (!only_pending) {
  q->errored = 1;
  dp_ord_mark_pending(q);
 }
}

static struct npr_dp_deferred_wr *dp_ord_defer_clone(
 const struct ibv_send_wr *wr, uint64_t local_lo, uint64_t local_hi,
 uint64_t remote_lo, uint64_t remote_hi, uint32_t remote_rkey,
 uint32_t flags, uint8_t before, uint8_t is_native, uint32_t total_len)
{
 struct npr_dp_deferred_wr *d = calloc(1, sizeof(*d));
 if (!d) return NULL;
 d->wr = *wr;
 d->wr.next = NULL;
 d->user_wr_id = wr->wr_id;
 d->local_lo = local_lo;
 d->local_hi = local_hi;
 d->remote_lo = remote_lo;
 d->remote_hi = remote_hi;
 d->remote_rkey = remote_rkey;
 d->flags = flags;
 d->before = before;
 d->is_native = is_native;
 d->wc_opcode = dp_ord_wc_opcode(wr->opcode);
 if (wr->num_sge > 0) {
  d->sge = malloc((size_t)wr->num_sge * sizeof(*d->sge));
  if (!d->sge) { dp_ord_deferred_free(d); return NULL; }
  memcpy(d->sge, wr->sg_list, (size_t)wr->num_sge * sizeof(*d->sge));
  d->wr.sg_list = d->sge;
  if ((wr->send_flags & IBV_SEND_INLINE) && total_len) {
   d->inline_buf = malloc(total_len);
   if (!d->inline_buf) { dp_ord_deferred_free(d); return NULL; }
   size_t off = 0;
   for (int i = 0; i < wr->num_sge; i++) {
    uint32_t sl = wr->sg_list[i].length;
    if (!sl) continue;
    memcpy(d->inline_buf + off, (const void *)(uintptr_t)wr->sg_list[i].addr, sl);
    d->sge[i].addr = (uintptr_t)(d->inline_buf + off);
    off += sl;
   }
  }
 } else {
  d->wr.sg_list = NULL;
 }
 return d;
}

static int dp_ord_is_onesided(enum ibv_wr_opcode op)
{
 return op == IBV_WR_RDMA_READ ||
        op == IBV_WR_RDMA_WRITE ||
        op == IBV_WR_ATOMIC_CMP_AND_SWP ||
        op == IBV_WR_ATOMIC_FETCH_AND_ADD;
}

int npr_dp_order_post_send(struct npr_ctx_entry *ce, struct ibv_qp *qp,
                           struct ibv_send_wr *first, struct ibv_send_wr **bad_wr)
{
 if (!ce || ce->closing) {
  if (bad_wr) *bad_wr = first;
  return EBUSY;
 }
 struct npr_dp_order_qp *q = dp_ord_get(ce, qp);
 if (!q) {
  if (bad_wr) *bad_wr = first;
  return ENOMEM;
 }

 for (struct ibv_send_wr *wr = first; wr; wr = wr->next) {
  int onesided = dp_ord_is_onesided(wr->opcode);
  int is_send_or_wwi = (wr->opcode == IBV_WR_SEND ||
                        wr->opcode == IBV_WR_SEND_WITH_IMM ||
                        wr->opcode == IBV_WR_RDMA_WRITE_WITH_IMM);
  int is_native = (!onesided && !is_send_or_wwi) || wr->num_sge > (int)NPR_OP_MAX_SGE;
  if (is_native) {
   int g = npr_native_fallback_guard(qp, wr);
   if (g) { if (bad_wr) *bad_wr = wr; return g; }
  }

  uint64_t l_lo, l_hi, r_lo, r_hi;
  uint32_t rkey, flags, total_len = 0;
  uint8_t before;
  int mrc = dp_ord_extract_meta(wr, is_native, (int)q->sig_all,
                                &l_lo, &l_hi, &r_lo, &r_hi,
                                &rkey, &flags, &before, &total_len);
  if (mrc) {
   if (bad_wr) *bad_wr = wr;
   return -mrc;
  }
  if (is_send_or_wwi) {
   flags |= NPR_DP_ORD_AFTER;
   before = 1;
  }

  if (q->def_head || q->errored ||
      dp_ord_conflicts(q, l_lo, l_hi, r_lo, r_hi, rkey, flags, before)) {
   struct npr_dp_deferred_wr *d = dp_ord_defer_clone(
    wr, l_lo, l_hi, r_lo, r_hi, rkey, flags, before, (uint8_t)is_native, total_len);
   if (!d) {
    if (bad_wr) *bad_wr = wr;
    return ENOMEM;
   }
   if (q->def_tail) q->def_tail->next = d;
   else q->def_head = d;
   q->def_tail = d;
   q->deferred_count++;
   if (q->errored)
    dp_ord_mark_pending(q);
   continue;
  }

  if (q->next_seq - q->head_seq >= q->cap) {
   int grc = dp_ord_grow(q);
   if (grc) {
    if (bad_wr) *bad_wr = wr;
    return grc;
   }
  }

  uint64_t seq = q->next_seq++;
  struct npr_dp_ord_slot *s = &q->slots[seq & q->mask];
  *s = (struct npr_dp_ord_slot){
   .seq = seq,
   .user_wr_id = wr->wr_id,
   .local_lo = l_lo, .local_hi = l_hi,
   .remote_lo = r_lo, .remote_hi = r_hi,
   .remote_rkey = rkey,
   .flags = flags | NPR_DP_ORD_IN_FLIGHT,
  };
  q->active_count++;
  if (s->flags & NPR_DP_ORD_AFTER) q->after_count++;

  int rc;
  if (is_native) {
   rc = dp_ord_post_native(ce, qp, wr, seq, bad_wr);
  } else if (is_send_or_wwi) {
   uint64_t saved_id = wr->wr_id;
   struct ibv_send_wr *saved_next = wr->next;
   wr->wr_id = seq;
   wr->next = NULL;
   rc = npr_dp_send_or_wwi_submit(ce, qp, wr, bad_wr);
   wr->wr_id = saved_id;
   wr->next = saved_next;
   if (rc == 0) {
    int g = npr_native_fallback_guard(qp, wr);
    if (g) {
     rc = -g;
    } else {
     s->flags |= NPR_DP_ORD_NATIVE | NPR_DP_ORD_AFTER;
     rc = dp_ord_post_native(ce, qp, wr, seq, bad_wr);
    }
   }
  } else {
   uint64_t saved_id = wr->wr_id;
   struct ibv_send_wr *saved_next = wr->next;
   wr->wr_id = seq;
   wr->next = NULL;
   rc = dp_ord_dispatch_onesided(ce, qp, wr, bad_wr, total_len);
   wr->wr_id = saved_id;
   wr->next = saved_next;
   if (rc == 0) {
    int g = npr_native_fallback_guard(qp, wr);
    if (g) {
     rc = -g;
    } else {
     s->flags |= NPR_DP_ORD_NATIVE | NPR_DP_ORD_AFTER;
     q->after_count++;
     rc = dp_ord_post_native(ce, qp, wr, seq, bad_wr);
    }
   }
  }

  if (rc <= 0) {
   if (s->flags & NPR_DP_ORD_PARTIAL) {
    /* V1/DATA already accepted on HCA; keep slot active (hidden from user)
     * until native retirement so conflicting successors stay serialized. */
    if (bad_wr) *bad_wr = wr;
    return rc < 0 ? -rc : EINVAL;
   }
   /* Clean synchronous rejection: roll back slot cleanly. */
   if (s->flags & NPR_DP_ORD_IN_FLIGHT) {
    if (s->flags & NPR_DP_ORD_AFTER) q->after_count--;
    s->flags = 0;
    q->active_count--;
   }
   if (q->next_seq == seq + 1)
    q->next_seq = seq;
   if (bad_wr) *bad_wr = wr;
   return rc < 0 ? -rc : EINVAL;
  }
 }
 return 0;
}

int npr_order_post_send(struct npr_ctx_entry *ce, struct ibv_qp *qp,
                        struct ibv_send_wr *first, struct ibv_send_wr **bad_wr)
{
 return npr_dp_order_post_send(ce, qp, first, bad_wr);
}
#endif
