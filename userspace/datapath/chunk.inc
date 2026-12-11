/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Transparent chunking layer for oversized one-sided READ / WRITE WRs whose
 * total length exceeds NPR_DATA_LEN_MAX (4 MiB) or whose page span exceeds
 * NPR_NV_ARRAY_ENTRIES (1025 pages).
 *
 * Logical wr_id tag (never sent on wire; intercepted in npr_none_publish_to):
 *   NPR_DP_CHUNK_TAG : 0x43484e4b_00000000 ("CHNK")
 *
 * Each oversized WR is sliced into pipelined 2 MiB sub-WRs (<= 513 pages per
 * chunk regardless of alignment or SGE count <= 30), bounded to a small
 * in-flight window so small application SQs never overflow while keeping full
 * link utilization. Standard <= 4 MiB WRs never enter this file.
 */

#define NPR_DP_CHUNK_MASK        UINT64_C(0xffffffff00000000)
#define NPR_DP_CHUNK_TAG         UINT64_C(0x43484e4b00000000)
#define NPR_DP_CHUNK_MAX_BYTES   (2u * 1024u * 1024u)
#define NPR_DP_CHUNK_WINDOW_MAX  4u

struct npr_dp_chunk_op {
 struct npr_dp_chunk_op *next;
 uint32_t id;
 struct npr_ctx_entry *ce;
 struct ibv_qp *qp;
 struct npr_cq_entry *cq;
 uint64_t user_wr_id;
 uint64_t remote_addr;
 uint32_t rkey;
 uint32_t total_len;
 uint32_t offset;
 enum ibv_wr_opcode opcode;
 enum ibv_wc_opcode wc_opcode;
 uint8_t signaled;
 uint8_t remote_foreign;
 uint8_t failed;
 uint8_t in_pump;
 enum ibv_wc_status err_status;
 unsigned in_flight;
 unsigned max_in_flight;
 uint32_t num_sge;
 struct npr_sge sges[NPR_OP_MAX_SGE];
};

static struct npr_dp_chunk_op *dp_chunk_ops;
static uint32_t dp_chunk_next_id = 1;

static struct npr_dp_chunk_op *dp_chunk_find(uint32_t id)
{
 for (struct npr_dp_chunk_op *op = dp_chunk_ops; op; op = op->next)
  if (op->id == id)
   return op;
 return NULL;
}

static void dp_chunk_unlink_free(struct npr_dp_chunk_op *target)
{
 struct npr_dp_chunk_op **pp = &dp_chunk_ops;
 while (*pp) {
  if (*pp == target) {
   *pp = target->next;
   free(target);
   return;
  }
  pp = &(*pp)->next;
 }
}

static int dp_chunk_build_sges(const struct npr_dp_chunk_op *op,
                               uint32_t start_off, uint32_t chunk_len,
                               struct ibv_sge *out, int *out_n)
{
 uint32_t skip = start_off;
 uint32_t left = chunk_len;
 int n = 0;
 for (uint32_t i = 0; i < op->num_sge && left; i++) {
  uint32_t slen = op->sges[i].length;
  if (!slen) continue;
  if (skip >= slen) {
   skip -= slen;
   continue;
  }
  uint32_t avail = slen - skip;
  uint32_t take = left < avail ? left : avail;
  if (n >= (int)NPR_OP_MAX_SGE)
   return -EINVAL;
  out[n].addr = op->sges[i].addr + skip;
  out[n].length = take;
  out[n].lkey = op->sges[i].lkey;
  n++;
  skip = 0;
  left -= take;
 }
 if (left || !n)
  return -EINVAL;
 *out_n = n;
 return 0;
}

static void dp_chunk_finish_if_done(struct npr_dp_chunk_op *op,
                                    struct npr_cq_entry *cq,
                                    struct npr_poll_output *out)
{
 if (op->in_flight || (!op->failed && op->offset < op->total_len))
  return;
 struct ibv_wc lwc = {
  .wr_id = op->user_wr_id,
  .qp_num = op->qp->qp_num,
  .opcode = op->wc_opcode,
  .status = op->failed ? op->err_status : IBV_WC_SUCCESS,
  .byte_len = (!op->failed && op->opcode == IBV_WR_RDMA_READ) ? op->total_len : 0,
 };
 int vis = SYMRDMA_ORDERING || op->signaled || op->failed;
 dp_chunk_unlink_free(op);
 if (vis)
  (void)npr_none_publish_to(cq, out, &lwc);
}

static int dp_chunk_pump(struct npr_dp_chunk_op *op, struct ibv_send_wr **bad_wr)
{
 if (op->in_pump)
  return 0;
 op->in_pump = 1;
 int first_err = 0;
 while (!op->failed && op->offset < op->total_len &&
        op->in_flight < op->max_in_flight) {
  uint32_t rem = op->total_len - op->offset;
  uint32_t clen = rem > NPR_DP_CHUNK_MAX_BYTES ? NPR_DP_CHUNK_MAX_BYTES : rem;
  struct ibv_sge sub_sge[NPR_OP_MAX_SGE];
  int sub_n = 0;
  int brc = dp_chunk_build_sges(op, op->offset, clen, sub_sge, &sub_n);
  if (brc) {
   op->failed = 1;
   op->err_status = IBV_WC_GENERAL_ERR;
   if (!first_err) first_err = brc;
   break;
  }
  struct ibv_send_wr sub = {0};
  sub.wr_id = NPR_DP_CHUNK_TAG | (uint64_t)op->id;
  sub.opcode = op->opcode;
  sub.num_sge = sub_n;
  sub.sg_list = sub_sge;
  sub.send_flags = IBV_SEND_SIGNALED;
  sub.wr.rdma.remote_addr = op->remote_addr + op->offset;
  sub.wr.rdma.rkey = op->rkey;

  /* Advance counters before dispatch because absent-page repair may complete
   * synchronously and invoke npr_dp_chunk_complete inside submit. */
  op->offset += clen;
  op->in_flight++;

  int rc;
  if (op->remote_foreign) {
   rc = npr_dp_interop_submit(op->ce, op->qp, &sub, bad_wr, clen);
  } else if (clen >= SYMRDMA_VERSION_MIN) {
   rc = npr_none_version_submit_owner(op->ce, op->qp, &sub, bad_wr);
  } else if (op->opcode == IBV_WR_RDMA_WRITE) {
   rc = npr_none_write_submit_owner(op->ce, op->qp, &sub, bad_wr);
  } else {
   rc = npr_none_read_submit_owner(op->ce, op->qp, &sub, bad_wr);
  }
  if (rc <= 0) {
   op->offset -= clen;
   op->in_flight--;
   op->failed = 1;
   op->err_status = IBV_WC_GENERAL_ERR;
   if (!first_err) first_err = rc < 0 ? rc : -EINVAL;
   break;
  }
 }
 op->in_pump = 0;
 return first_err;
}

static int npr_dp_chunk_complete(struct npr_cq_entry *cq,
                                 struct npr_poll_output *out,
                                 const struct ibv_wc *wc)
{
 if ((wc->wr_id & NPR_DP_CHUNK_MASK) != NPR_DP_CHUNK_TAG)
  return 0;
 uint32_t id = (uint32_t)(wc->wr_id & 0xffffffffu);
 struct npr_dp_chunk_op *op = dp_chunk_find(id);
 if (!op)
  return 1;
 if (op->in_flight)
  op->in_flight--;
 if (wc->status != IBV_WC_SUCCESS && !op->failed) {
  op->failed = 1;
  op->err_status = wc->status;
 }
 if (!op->in_pump) {
  (void)dp_chunk_pump(op, NULL);
  dp_chunk_finish_if_done(op, cq, out);
 }
 return 1;
}

static int npr_dp_chunk_cq_busy(struct ibv_cq *cq)
{
 for (struct npr_dp_chunk_op *op = dp_chunk_ops; op; op = op->next)
  if (op->cq && op->cq->cq == cq)
   return 1;
 return 0;
}

static void npr_dp_chunk_discard_qp(struct ibv_qp *qp)
{
 struct npr_dp_chunk_op **pp = &dp_chunk_ops;
 while (*pp) {
  struct npr_dp_chunk_op *op = *pp;
  if (qp && op->qp != qp) {
   pp = &op->next;
   continue;
  }
  *pp = op->next;
  free(op);
 }
}

int npr_dp_chunk_submit(struct npr_ctx_entry *ce, struct ibv_qp *qp,
                               struct ibv_send_wr *wr, struct ibv_send_wr **bad_wr,
                               uint32_t total_len)
{
 if (!ce || !qp || !wr || qp->qp_type != IBV_QPT_RC ||
     (wr->opcode != IBV_WR_RDMA_READ && wr->opcode != IBV_WR_RDMA_WRITE) ||
     wr->num_sge <= 0 || wr->num_sge > (int)NPR_OP_MAX_SGE || !wr->sg_list ||
     (wr->send_flags & IBV_SEND_INLINE) || !total_len)
  return 0;

 /* Only engage chunking when the WR actually exceeds single-op version limits. */
 unsigned remote_np = (unsigned)((wr->wr.rdma.remote_addr % SYMRDMA_PAGE_SIZE +
                                  (uint64_t)total_len + SYMRDMA_PAGE_SIZE - 1) /
                                 SYMRDMA_PAGE_SIZE);
 unsigned local_np = 0;
 int any_managed = 0;
 for (int i = 0; i < wr->num_sge; i++) {
  uint32_t slen = wr->sg_list[i].length;
  if (!slen) continue;
  if (npr_mr_by_lkey(wr->sg_list[i].lkey)) {
   any_managed = 1;
   local_np += (unsigned)(((wr->sg_list[i].addr % SYMRDMA_PAGE_SIZE) +
                           (uint64_t)slen + SYMRDMA_PAGE_SIZE - 1) /
                          SYMRDMA_PAGE_SIZE);
  }
 }
 if (total_len <= NPR_DATA_LEN_MAX && remote_np <= NPR_NV_ARRAY_ENTRIES &&
     local_np <= NPR_NV_ARRAY_ENTRIES)
  return 0;

 int cls = dp_remote_classify(wr->wr.rdma.rkey, NULL);
 if (cls < 0)
  return cls;
 /* All-native oversized READ/WRITE goes straight to HCA as one native WR. */
 if (cls == 1 && !any_managed)
  return 0;

 struct npr_cq_entry *cq = npr_cq_get(ce, qp->send_cq);
 if (!cq)
  return -ENOMEM;

 if (wr->send_flags & IBV_SEND_SIGNALED) {
  int arc = npr_none_anchor_tails(qp);
  if (arc) return -arc;
 }

 struct npr_dp_chunk_op *op = calloc(1, sizeof(*op));
 if (!op)
  return -ENOMEM;
 uint32_t id = dp_chunk_next_id++;
 if (!id) id = dp_chunk_next_id++;

 unsigned app_depth = 0;
 for (struct npr_sq_depth *d = ce->depths; d; d = d->next)
  if (d->qp == qp) { app_depth = d->app_depth; break; }
 unsigned win = app_depth >= 8 ? NPR_DP_CHUNK_WINDOW_MAX
                               : (app_depth >= 4 ? 2u : 1u);

 op->id = id;
 op->ce = ce;
 op->qp = qp;
 op->cq = cq;
 op->user_wr_id = wr->wr_id;
 op->remote_addr = wr->wr.rdma.remote_addr;
 op->rkey = wr->wr.rdma.rkey;
 op->total_len = total_len;
 op->opcode = wr->opcode;
 op->wc_opcode = wr->opcode == IBV_WR_RDMA_READ ? IBV_WC_RDMA_READ : IBV_WC_RDMA_WRITE;
 op->signaled = (uint8_t)(!!(wr->send_flags & IBV_SEND_SIGNALED) || npr_qp_sig_all(ce, qp));
 op->remote_foreign = (uint8_t)(cls == 1);
 op->max_in_flight = win;
 op->num_sge = (uint32_t)wr->num_sge;
 for (int i = 0; i < wr->num_sge; i++) {
  op->sges[i].addr = wr->sg_list[i].addr;
  op->sges[i].length = wr->sg_list[i].length;
  op->sges[i].lkey = wr->sg_list[i].lkey;
 }

 op->next = dp_chunk_ops;
 dp_chunk_ops = op;

 int prc = dp_chunk_pump(op, bad_wr);
 if (prc && !op->in_flight && op->offset == 0) {
  dp_chunk_unlink_free(op);
  return prc;
 }
 dp_chunk_finish_if_done(op, cq, cq->callback_output);
 return 1;
}
