/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Independent WRITE_WITH_IMM and direct RDV source submission layer on top
 * of the unified datapath.
 *
 * Wire / logical tags (all disjoint from read_ring, write, version, order.inc):
 *   NPR_DP_WWI_DATA_TAG   : logical wr_id passed into datapath WRITE (0x57574944...)
 *   NPR_DP_WWI_NOTIFY_TAG : wire wr_id for 0-byte WWI notify or foreign WWI data
 *                           (bit 60 = 1, bits 63..61 = 0 -> 0x1000_0000_0000_0000)
 */

#define NPR_DP_WWI_DATA_MASK   UINT64_C(0xffffffff00000000)
#define NPR_DP_WWI_DATA_TAG    UINT64_C(0x5757494400000000)
#define NPR_DP_WWI_NOTIFY_MASK (UINT64_C(0xf) << 60)
#define NPR_DP_WWI_NOTIFY_TAG  (UINT64_C(1) << 60)
#define NPR_DP_WWI_NOTIFY_ID   UINT64_C(0xffffffff)

struct npr_dp_wwi_slot {
 struct npr_dp_wwi_slot *next;
 uint32_t id;
 struct npr_ctx_entry *ce;
 struct ibv_qp *qp;
 struct npr_cq_entry *cq;
 uint64_t user_wr_id;
 uint64_t remote_addr;
 uint32_t rkey;
 uint32_t write_rkey;
 uint32_t total_len;
 __be32 imm_data;
 uint8_t signaled;
 uint8_t solicited;
 uint8_t is_rdv;
 uint8_t fast_rdv;
 uint8_t data_done;
 uint8_t discard;
 uint8_t stage; /* 1 = data write in flight, 2 = notify SEND or 0B imm in flight */
 enum ibv_wc_status data_status;
 struct npr_rdv_owner *rdv_owner;
 struct npr_rdv_fast_wwi_ticket ticket;
};

struct npr_dp_rdv_src {
 struct npr_dp_rdv_src *next;
 struct npr_ctx_entry *ce;
 struct ibv_qp *qp;
 struct npr_cq_entry *cq;
 struct npr_op op;
 unsigned char *inline_buf;
 uint64_t user_wr_id;
 unsigned refcnt;
 uint8_t signaled;
 uint8_t done;
 enum ibv_wc_opcode wc_opcode;
};

static struct npr_dp_wwi_slot *dp_wwi_slots;
static uint32_t dp_wwi_next_id = 1;
static struct npr_dp_rdv_src *dp_rdv_srcs;

static struct npr_dp_wwi_slot *dp_wwi_find(uint32_t id)
{
 for (struct npr_dp_wwi_slot *s = dp_wwi_slots; s; s = s->next)
  if (s->id == id)
   return s;
 return NULL;
}

static void dp_wwi_free(struct npr_dp_wwi_slot *target)
{
 struct npr_dp_wwi_slot **pp = &dp_wwi_slots;
 while (*pp) {
  if (*pp == target) {
   *pp = target->next;
   free(target);
   return;
  }
  pp = &(*pp)->next;
 }
}

static struct npr_dp_rdv_src *dp_rdv_src_find(const void *handle)
{
 for (struct npr_dp_rdv_src *s = dp_rdv_srcs; s; s = s->next)
  if ((const void *)s == handle)
   return s;
 return NULL;
}

static void dp_rdv_src_put(struct npr_dp_rdv_src *src)
{
 assert(src && src->refcnt);
 if (--src->refcnt)
  return;
 struct npr_dp_rdv_src **pp = &dp_rdv_srcs;
 while (*pp) {
  if (*pp == src) {
   *pp = src->next;
   break;
  }
  pp = &(*pp)->next;
 }
 free(src->inline_buf);
 free(src);
}

static void npr_dp_rdv_source_get(struct npr_order_entry *handle)
{
 struct npr_dp_rdv_src *src = dp_rdv_src_find(handle);
 if (src)
  src->refcnt++;
}

static void npr_dp_rdv_source_done(struct npr_order_entry *handle,
                                   const struct ibv_wc *wc, int discard)
{
 struct npr_dp_rdv_src *src = dp_rdv_src_find(handle);
 if (!src)
  return;
 if (!src->done) {
  src->done = 1;
  if (!discard && (SYMRDMA_ORDERING || src->signaled ||
                   (wc && wc->status != IBV_WC_SUCCESS))) {
   struct ibv_wc lwc = wc ? *wc : (struct ibv_wc){.status = IBV_WC_GENERAL_ERR};
   lwc.wr_id = src->user_wr_id;
   lwc.qp_num = src->qp ? src->qp->qp_num : lwc.qp_num;
   lwc.opcode = src->wc_opcode;
   (void)npr_none_publish_to(src->cq, src->cq ? src->cq->callback_output : NULL, &lwc);
  }
 }
 dp_rdv_src_put(src);
}

static void npr_dp_wwi_discard_qp(struct ibv_qp *qp)
{
 struct npr_dp_wwi_slot **pp = &dp_wwi_slots;
 while (*pp) {
  struct npr_dp_wwi_slot *s = *pp;
  if (qp && s->qp != qp) {
   pp = &s->next;
   continue;
  }
  if (s->fast_rdv) {
   if (s->stage == 2) {
    /* Native SEND identity is still live; its cancellation callback
     * dp_wwi_fast_notify_done will release epoch refs and free s. */
    s->discard = 1;
    pp = &s->next;
    continue;
   }
   npr_rdv_fast_wwi_cancel_stage1(s->ticket.epoch, s->ticket.sequence,
                                  IBV_WC_WR_FLUSH_ERR, 1);
  }
  *pp = s->next;
  free(s);
 }
}

static void npr_dp_rdv_cancel_qp(struct ibv_qp *qp)
{
 for (struct npr_dp_rdv_src *s = dp_rdv_srcs; s; s = s->next) {
  if (qp && s->qp != qp)
   continue;
  if (!s->done && s->op.rdv_owner)
   npr_rdv_source_cancel(s->op.rdv_owner, IBV_WC_WR_FLUSH_ERR, 0);
 }
}

static int npr_dp_wwi_cq_busy(struct ibv_cq *cq)
{
 for (struct npr_dp_wwi_slot *s = dp_wwi_slots; s; s = s->next)
  if (s->cq && s->cq->cq == cq)
   return 1;
 for (struct npr_dp_rdv_src *s = dp_rdv_srcs; s; s = s->next)
  if (s->cq && s->cq->cq == cq)
   return 1;
 return 0;
}

static int dp_wwi_dispatch_write(struct npr_ctx_entry *ce, struct ibv_qp *qp,
                                 struct ibv_send_wr *wr, struct ibv_send_wr **bad_wr,
                                 uint32_t total_len)
{
 if (total_len >= SYMRDMA_VERSION_MIN && !(wr->send_flags & IBV_SEND_INLINE)) {
  int rc = npr_none_version_submit_owner(ce, qp, wr, bad_wr);
  if (rc) return rc;
  rc = npr_dp_chunk_submit(ce, qp, wr, bad_wr, total_len);
  if (rc) return rc;
 }
 return npr_none_write_submit_owner(ce, qp, wr, bad_wr);
}

static int dp_wwi_resolve_write_rkey(uint32_t rkey, uint32_t *write_rkey_out)
{
 struct sir_export exp;
 if (sir_remote_lookup_cached(rkey, &exp)) {
  unsigned depth = npr_progress_wait_begin();
  int rc = sir_remote_lookup(rkey, &exp), saved = errno;
  npr_progress_wait_end(depth);
  errno = saved;
  if (rc) return EACCES;
 }
 if (!exp.data_rkey || (exp.app_rkey && !(exp.app_access & IBV_ACCESS_REMOTE_WRITE)))
  return EOPNOTSUPP;
 *write_rkey_out = npr_public_write_rkey(&exp, rkey);
 return 0;
}

static void dp_wwi_fast_notify_done(void *opaque, const struct ibv_wc *wc,
                                    const void *bytes)
{
 struct npr_dp_wwi_slot *s = opaque;
 (void)bytes;
 int disc = s->discard || npr_rdv_epoch_closing_discard(s->ticket.epoch);
 npr_rdv_fast_wwi_notify_done(s->ticket.epoch, wc->status, disc);
 struct ibv_wc lwc = *wc;
 lwc.wr_id = s->user_wr_id;
 lwc.qp_num = s->qp->qp_num;
 lwc.opcode = IBV_WC_RDMA_WRITE;
 int vis = !disc && (SYMRDMA_ORDERING || s->signaled || lwc.status != IBV_WC_SUCCESS);
 struct npr_cq_entry *cq = s->cq;
 dp_wwi_free(s);
 if (vis)
  (void)npr_none_publish_to(cq, cq->callback_output, &lwc);
}

static void dp_wwi_fast_flush_notify(struct npr_rdv_epoch *e,
                                     struct npr_poll_output *out)
{
 for (;;) {
  struct npr_dp_wwi_slot *s = NULL;
  for (struct npr_dp_wwi_slot *p = dp_wwi_slots; p; p = p->next) {
   if (p->fast_rdv && p->ticket.epoch == e && p->stage == 1 &&
       p->data_done && npr_rdv_fast_wwi_seq_ready(e, p->ticket.sequence)) {
    s = p;
    break;
   }
  }
  if (!s)
   return;
  if (s->data_status != IBV_WC_SUCCESS) {
   int disc = s->discard || npr_rdv_epoch_closing_discard(e);
   npr_rdv_fast_wwi_cancel_stage1(e, s->ticket.sequence, s->data_status, disc);
   struct ibv_wc lwc = {
    .wr_id = s->user_wr_id, .qp_num = s->qp->qp_num,
    .opcode = IBV_WC_RDMA_WRITE, .status = s->data_status,
   };
   struct npr_cq_entry *cq = s->cq;
   dp_wwi_free(s);
   if (!disc)
    (void)npr_none_publish_to(cq, out ? out : cq->callback_output, &lwc);
   continue;
  }
  struct npr_notify_message m = {
   .source = { s->ticket.source_cookie, s->ticket.source_gen, s->ticket.source_epoch },
   .target = { s->ticket.target_cookie, s->ticket.target_gen, s->ticket.target_epoch },
   .message_id = s->ticket.message_id,
   .sequence = s->ticket.sequence,
   .length = s->total_len,
   .remote_address = s->remote_addr,
   .remote_rkey = s->rkey,
   .session_id = s->ticket.session_id,
   .source_nonce = s->ticket.source_nonce,
   .target_nonce = s->ticket.target_nonce,
   .imm_be = s->imm_data,
   .kind = NPR_NOTIFY_WWI,
   .solicited = s->solicited,
  };
  unsigned char bytes[NPR_NOTIFY_BYTES];
  int rc = npr_notify_encode(bytes, sizeof(bytes), &m);
  if (!rc) {
   s->stage = 2;
   rc = npr_rdv_fast_wwi_notify_post(e, s->ticket.sequence, bytes,
                                     s->solicited, s, dp_wwi_fast_notify_done);
  }
  if (rc) {
   s->stage = 1;
   int disc = s->discard || npr_rdv_epoch_closing_discard(e);
   npr_rdv_fast_wwi_cancel_stage1(e, s->ticket.sequence, IBV_WC_GENERAL_ERR, disc);
   struct ibv_wc lwc = {
    .wr_id = s->user_wr_id, .qp_num = s->qp->qp_num,
    .opcode = IBV_WC_RDMA_WRITE, .status = IBV_WC_GENERAL_ERR,
   };
   struct npr_cq_entry *cq = s->cq;
   dp_wwi_free(s);
   if (!disc)
    (void)npr_none_publish_to(cq, out ? out : cq->callback_output, &lwc);
  }
 }
}

static int npr_dp_wwi_data_complete(struct npr_cq_entry *cq,
                                    struct npr_poll_output *out,
                                    const struct ibv_wc *wc)
{
 if ((wc->wr_id & NPR_DP_WWI_DATA_MASK) != NPR_DP_WWI_DATA_TAG)
  return 0;
 uint32_t id = (uint32_t)(wc->wr_id & 0xffffffffu);
 struct npr_dp_wwi_slot *s = dp_wwi_find(id);
 if (!s)
  return 1;
 if (s->fast_rdv) {
  struct npr_rdv_epoch *e = s->ticket.epoch;
  s->data_done = 1;
  s->data_status = wc->status;
  dp_wwi_fast_flush_notify(e, out);
  return 1;
 }
 if (s->is_rdv) {
  struct npr_rdv_owner *owner = s->rdv_owner;
  dp_wwi_free(s);
  npr_rdv_source_data_done(owner, wc);
  return 1;
 }
 if (wc->status != IBV_WC_SUCCESS) {
  struct ibv_wc lwc = *wc;
  lwc.wr_id = s->user_wr_id;
  lwc.qp_num = s->qp->qp_num;
  lwc.opcode = IBV_WC_RDMA_WRITE;
  dp_wwi_free(s);
  (void)npr_none_publish_to(cq, out, &lwc);
  return 1;
 }
 /* Stage 2: payload is verified at peer; post 0-byte RDMA_WRITE_WITH_IMM
  * carrying the immediate value and solicited flag. */
 struct ibv_send_wr nwr = {
  .wr_id = NPR_DP_WWI_NOTIFY_TAG | (uint64_t)s->id,
  .opcode = IBV_WR_RDMA_WRITE_WITH_IMM,
  .imm_data = s->imm_data,
  .send_flags = IBV_SEND_SIGNALED | (s->solicited ? IBV_SEND_SOLICITED : 0),
  .wr.rdma = { .remote_addr = s->remote_addr, .rkey = s->write_rkey },
 };
 struct ibv_send_wr *bad = NULL;
 s->stage = 2;
 int rc = s->ce->real_post_send ? s->ce->real_post_send(s->qp, &nwr, &bad) : ENOSYS;
 if (rc) {
  struct ibv_wc lwc = {
   .wr_id = s->user_wr_id, .qp_num = s->qp->qp_num,
   .opcode = IBV_WC_RDMA_WRITE, .status = IBV_WC_GENERAL_ERR,
  };
  dp_wwi_free(s);
  (void)npr_none_publish_to(cq, out, &lwc);
 }
 return 1;
}

static int npr_dp_wwi_notify_wc(struct npr_ctx_entry *ce, struct npr_cq_entry *cq,
                                const struct ibv_wc *wc, struct npr_poll_output *out)
{
 (void)ce;
 if ((wc->wr_id & NPR_DP_WWI_NOTIFY_MASK) != NPR_DP_WWI_NOTIFY_TAG)
  return 0;
 uint32_t id = (uint32_t)(wc->wr_id & NPR_DP_WWI_NOTIFY_ID);
 struct npr_dp_wwi_slot *s = dp_wwi_find(id);
 if (!s)
  return 1;
 if (s->is_rdv) {
  struct npr_rdv_owner *owner = s->rdv_owner;
  dp_wwi_free(s);
  npr_rdv_source_data_done(owner, wc);
  return 1;
 }
 struct ibv_wc lwc = *wc;
 lwc.wr_id = s->user_wr_id;
 lwc.qp_num = s->qp->qp_num;
 lwc.opcode = IBV_WC_RDMA_WRITE;
 int vis = SYMRDMA_ORDERING || s->signaled || lwc.status != IBV_WC_SUCCESS;
 dp_wwi_free(s);
 if (vis)
  (void)npr_none_publish_to(cq, out, &lwc);
 return 1;
}

/* Direct fast-path RDV WRITE_WITH_IMM: dispatches verified RDMA_WRITE
 * synchronously and chains the 120-byte NPR_NOTIFY_WWI SEND immediately on
 * completion without SIR actor/mailbox roundtrips. Returns >0 if accepted,
 * 0 to fall back to the full RDV path, or negative errno. */
static int npr_dp_wwi_fast_submit(struct npr_ctx_entry *ce, struct ibv_qp *qp,
                                  struct ibv_send_wr *wr, struct ibv_send_wr **bad_wr,
                                  uint32_t total_len)
{
 if (!ce || !qp || !wr || qp->qp_type != IBV_QPT_RC ||
     wr->opcode != IBV_WR_RDMA_WRITE_WITH_IMM ||
     wr->num_sge < 0 || wr->num_sge > (int)NPR_OP_MAX_SGE ||
     (wr->num_sge > 0 && !wr->sg_list))
  return 0;
 int inlined = !!(wr->send_flags & IBV_SEND_INLINE);
 if (inlined && total_len >= SYMRDMA_VERSION_MIN)
  return 0;
 uint32_t write_rkey = wr->wr.rdma.rkey;
 if (dp_wwi_resolve_write_rkey(wr->wr.rdma.rkey, &write_rkey))
  return 0; /* Bad or foreign rkey -> full RDV path handles REM_ACCESS_ERR. */
 if (total_len > 0 && !inlined && !npr_dp_local_sges_valid(wr))
  return 0; /* Bad lkey or unmanaged SGE -> full RDV path handles LOC_PROT_ERR. */
 struct npr_rdv_fast_wwi_ticket ticket;
 int brc = npr_rdv_fast_wwi_begin(ce, qp, &ticket);
 if (brc == 0) {
  npr_qp_connection_progress();
  brc = npr_rdv_fast_wwi_begin(ce, qp, &ticket);
  if (brc == 0 && npr_rdv_fast_wwi_awaiting_caps(ce, qp)) {
   for (int w = 0; w < 400 && brc == 0; w++) {
    unsigned depth = npr_progress_wait_begin();
    usleep(50);
    npr_progress_wait_end(depth);
    npr_qp_connection_progress();
    brc = npr_rdv_fast_wwi_begin(ce, qp, &ticket);
    if (!npr_rdv_fast_wwi_awaiting_caps(ce, qp))
     break;
   }
  }
 }
 if (brc <= 0)
  return brc;

 struct npr_cq_entry *cq = npr_cq_get(ce, qp->send_cq);
 if (!cq) {
  npr_rdv_fast_wwi_rollback(ticket.epoch, ticket.sequence);
  return -ENOMEM;
 }
 struct npr_dp_wwi_slot *s = calloc(1, sizeof(*s));
 if (!s) {
  npr_rdv_fast_wwi_rollback(ticket.epoch, ticket.sequence);
  return -ENOMEM;
 }
 uint32_t id = dp_wwi_next_id++;
 if (!id) id = dp_wwi_next_id++;
 *s = (struct npr_dp_wwi_slot){
  .next = dp_wwi_slots, .id = id, .ce = ce, .qp = qp, .cq = cq,
  .user_wr_id = wr->wr_id, .remote_addr = wr->wr.rdma.remote_addr,
  .rkey = wr->wr.rdma.rkey, .write_rkey = write_rkey, .total_len = total_len,
  .imm_data = wr->imm_data,
  .signaled = (uint8_t)(!!(wr->send_flags & IBV_SEND_SIGNALED) || npr_qp_sig_all(ce, qp)),
  .solicited = (uint8_t)!!(wr->send_flags & IBV_SEND_SOLICITED),
  .fast_rdv = 1, .stage = 1, .ticket = ticket,
 };
 dp_wwi_slots = s;
 cq->none_generic_poll = 1;
 cq->none_version_general = 1;

 if (total_len == 0) {
  s->data_done = 1;
  s->data_status = IBV_WC_SUCCESS;
  dp_wwi_fast_flush_notify(ticket.epoch, NULL);
  return 1;
 }

 struct ibv_send_wr data_wr = *wr;
 data_wr.next = NULL;
 data_wr.opcode = IBV_WR_RDMA_WRITE;
 data_wr.wr_id = NPR_DP_WWI_DATA_TAG | (uint64_t)id;
 data_wr.send_flags = (wr->send_flags & ~(IBV_SEND_SOLICITED | NPR_ORDER_HINT_MASK)) |
                      IBV_SEND_SIGNALED;

 int rc = dp_wwi_dispatch_write(ce, qp, &data_wr, bad_wr, total_len);
 if (rc > 0)
  return 1; /* Do not touch s: synchronous Tier-1 repair may have already advanced/freed it. */
 npr_rdv_fast_wwi_rollback(ticket.epoch, ticket.sequence);
 dp_wwi_free(s);
 if (rc < 0 && bad_wr) *bad_wr = wr;
 return rc;
}

/* Standalone RDMA_WRITE_WITH_IMM (when RDV is disabled or QP is not RDV-required). */
int npr_dp_wwi_submit(struct npr_ctx_entry *ce, struct ibv_qp *qp,
                      struct ibv_send_wr *wr, struct ibv_send_wr **bad_wr)
{
 if (!ce || !qp || !wr || qp->qp_type != IBV_QPT_RC ||
     wr->opcode != IBV_WR_RDMA_WRITE_WITH_IMM ||
     wr->num_sge < 0 || wr->num_sge > (int)NPR_OP_MAX_SGE ||
     (wr->num_sge > 0 && !wr->sg_list))
  return 0;
 uint32_t total_len = 0;
 for (int i = 0; i < wr->num_sge; i++)
  if (__builtin_add_overflow(total_len, wr->sg_list[i].length, &total_len))
   return -EINVAL;
 if (!total_len)
  return 0; /* 0-byte WWI transfers no data; falls through to native_fallback. */

 uint32_t write_rkey = wr->wr.rdma.rkey;
 int krc = dp_wwi_resolve_write_rkey(wr->wr.rdma.rkey, &write_rkey);
 if (krc == EOPNOTSUPP)
  return -EINVAL;
 if (krc)
  return 0; /* Foreign remote MR -> native_fallback_guard decides. */

 struct npr_cq_entry *cq = npr_cq_get(ce, qp->send_cq);
 if (!cq)
  return -ENOMEM;

 struct npr_dp_wwi_slot *s = calloc(1, sizeof(*s));
 if (!s)
  return -ENOMEM;
 uint32_t id = dp_wwi_next_id++;
 if (!id) id = dp_wwi_next_id++;
 *s = (struct npr_dp_wwi_slot){
  .next = dp_wwi_slots, .id = id, .ce = ce, .qp = qp, .cq = cq,
  .user_wr_id = wr->wr_id, .remote_addr = wr->wr.rdma.remote_addr,
  .rkey = wr->wr.rdma.rkey, .write_rkey = write_rkey, .total_len = total_len,
  .imm_data = wr->imm_data,
  .signaled = (uint8_t)(!!(wr->send_flags & IBV_SEND_SIGNALED) || npr_qp_sig_all(ce, qp)),
  .solicited = (uint8_t)!!(wr->send_flags & IBV_SEND_SOLICITED),
  .stage = 1,
 };
 dp_wwi_slots = s;
 cq->none_generic_poll = 1;
 cq->none_version_general = 1;

 struct ibv_send_wr data_wr = *wr;
 data_wr.next = NULL;
 data_wr.opcode = IBV_WR_RDMA_WRITE;
 data_wr.wr_id = NPR_DP_WWI_DATA_TAG | (uint64_t)id;
 data_wr.send_flags = (wr->send_flags & ~(IBV_SEND_SOLICITED | NPR_ORDER_HINT_MASK)) |
                      IBV_SEND_SIGNALED;

 int rc = dp_wwi_dispatch_write(ce, qp, &data_wr, bad_wr, total_len);
 if (rc <= 0) {
  dp_wwi_free(s);
  if (rc < 0 && bad_wr) *bad_wr = wr;
  return rc;
 }
 return 1;
}

/* RDV-driven WWI payload write: routes directly through datapath/ WRITE. */
static int npr_dp_rdv_write_data(struct npr_ctx_entry *ce, struct ibv_qp *qp,
                                 struct npr_op *op)
{
 if (!ce || !qp || !op || !op->rdv_owner || op->num_sge > NPR_OP_MAX_SGE)
  return -1;
 struct npr_cq_entry *cq = npr_cq_get(ce, qp->send_cq);
 if (!cq)
  return -1;
 struct npr_dp_wwi_slot *s = calloc(1, sizeof(*s));
 if (!s)
  return -1;
 uint32_t id = dp_wwi_next_id++;
 if (!id) id = dp_wwi_next_id++;
 *s = (struct npr_dp_wwi_slot){
  .next = dp_wwi_slots, .id = id, .ce = ce, .qp = qp, .cq = cq,
  .user_wr_id = op->wr_id, .remote_addr = op->remote_addr,
  .rkey = op->rkey, .is_rdv = 1, .stage = 1, .rdv_owner = op->rdv_owner,
 };
 dp_wwi_slots = s;
 cq->none_generic_poll = 1;
 cq->none_version_general = 1;
 npr_rdv_source_data_hold(op->rdv_owner);

 struct ibv_sge sges[NPR_OP_MAX_SGE];
 uint32_t total_len = 0;
 for (unsigned i = 0; i < op->num_sge; i++) {
  sges[i].addr = op->sge[i].addr;
  sges[i].length = op->sge[i].length;
  sges[i].lkey = op->sge[i].lkey;
  total_len += op->sge[i].length;
 }
 struct ibv_send_wr wr = {
  .wr_id = NPR_DP_WWI_DATA_TAG | (uint64_t)id,
  .sg_list = op->num_sge ? sges : NULL,
  .num_sge = (int)op->num_sge,
  .opcode = IBV_WR_RDMA_WRITE,
  .send_flags = ((op->flags | (op->inline_ ? IBV_SEND_INLINE : 0)) &
                 ~(IBV_SEND_SOLICITED | NPR_ORDER_HINT_MASK)) | IBV_SEND_SIGNALED,
  .wr.rdma = { .remote_addr = op->remote_addr, .rkey = op->rkey },
 };
 int rc = total_len ? dp_wwi_dispatch_write(ce, qp, &wr, NULL, total_len) : 0;
 if (rc > 0)
  return 1;
 if (rc == 0) {
  /* Foreign remote MR or 0-byte RDV WWI: post native WRITE with notify tag. */
  if (!ce->real_post_send) {
   dp_wwi_free(s);
   return -1;
  }
  s->stage = 2;
  wr.wr_id = NPR_DP_WWI_NOTIFY_TAG | (uint64_t)id;
  struct ibv_send_wr *bad = NULL;
  if (!ce->real_post_send(qp, &wr, &bad))
   return 1;
 }
 dp_wwi_free(s);
 return -1;
}

/* Direct submission for SEND / SEND_WITH_IMM / RDMA_WRITE_WITH_IMM. */
int npr_dp_send_or_wwi_submit(struct npr_ctx_entry *ce, struct ibv_qp *qp,
                              struct ibv_send_wr *wr, struct ibv_send_wr **bad_wr)
{
 if (!ce || ce->closing)
  return -EBUSY;
 struct npr_op op;
 if (npr_op_from_wr(qp, wr, &op) != 0 || op.num_sge > NPR_OP_MAX_SGE)
  return 0;
 if (!npr_op_is_send(&op) && op.kind != NPR_OP_WRITE_IMM)
  return 0;

 if (op.kind == NPR_OP_WRITE_IMM) {
  int frc = npr_dp_wwi_fast_submit(ce, qp, wr, bad_wr, op.len);
  if (frc != 0)
   return frc;
 }

 {
  struct npr_dp_rdv_src *src = calloc(1, sizeof(*src));
  if (!src) return -ENOMEM;
  src->ce = ce;
  src->qp = qp;
  src->op = op;
  src->user_wr_id = wr->wr_id;
  src->refcnt = 1;
  src->signaled = (uint8_t)(op.signaled || npr_qp_sig_all(ce, qp));
  src->wc_opcode = op.kind == NPR_OP_WRITE_IMM ? IBV_WC_RDMA_WRITE : IBV_WC_SEND;
  src->op.signaled = src->signaled;
  if (src->signaled) src->op.flags |= IBV_SEND_SIGNALED;
  src->op.flags &= ~NPR_ORDER_HINT_MASK;
  if (op.inline_ && op.len) {
   src->inline_buf = malloc((size_t)op.len);
   if (!src->inline_buf) { free(src); return -ENOMEM; }
   size_t off = 0;
   for (unsigned i = 0; i < op.num_sge; i++) {
    if (!op.sge[i].length) continue;
    memcpy(src->inline_buf + off, (const void *)(uintptr_t)op.sge[i].addr, op.sge[i].length);
    src->op.sge[i].addr = (uintptr_t)(src->inline_buf + off);
    off += op.sge[i].length;
   }
  }
  int rrc = npr_rdv_source_prepare(ce, qp, &src->op,
                                   (struct npr_order_entry *)src,
                                   &src->op.rdv_owner);
  if (rrc < 0) {
   free(src->inline_buf);
   free(src);
   return rrc;
  }
  if (rrc > 0) {
   int vrc = npr_rdv_source_preaccept_validate(src->op.rdv_owner);
   if (vrc) {
    npr_rdv_source_abort(src->op.rdv_owner);
    free(src->inline_buf);
    free(src);
    return -vrc;
   }
   src->cq = npr_cq_get(ce, qp->send_cq);
   if (!src->cq) {
    npr_rdv_source_abort(src->op.rdv_owner);
    free(src->inline_buf);
    free(src);
    return -ENOMEM;
   }
   src->next = dp_rdv_srcs;
   dp_rdv_srcs = src;
   src->cq->none_generic_poll = 1;
   src->cq->none_version_general = 1;
   npr_rdv_source_accept(src->op.rdv_owner);
   (void)npr_rdv_source_dispatch(src->op.rdv_owner);
   dp_rdv_src_put(src); /* Release submitter's initial ref; rdv_owner holds its own. */
   return 1;
  }
  free(src->inline_buf);
  free(src);
 }

 if (npr_op_is_send(&op)) {
  int src = npr_sr_send_submit(ce, qp, &op);
  return src ? -src : 1;
 }
 return npr_dp_wwi_submit(ce, qp, wr, bad_wr);
}
