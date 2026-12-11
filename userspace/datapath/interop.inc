/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Managed <-> native pinned MR interoperation layer and static-pinned native
 * atomic bypass.
 *
 * Wire wr_id tag (disjoint from read_ring, order, write, wwi, version):
 *   NPR_DP_INTEROP_TAG : bit 58 = 1, bits 63..59 = 0
 *
 * Handled combinations:
 *   1. Remote = native pinned (foreign), Local = native pinned (ATOMIC):
 *      Direct native HCA atomic bypass with pooled slots (no remote CPU RPC).
 *   2. Remote = native pinned (foreign), Local = managed (ATOMIC):
 *      Pin the single local sink page across a native HCA atomic so the
 *      non-idempotent remote atomic executes exactly once.
 *   3. Remote = native pinned (foreign), Local = managed (READ / WRITE):
 *      Snapshot local managed versions; if absent, locally pin before native
 *      RDMA; if resident, post native RDMA and verify local versions on CQE,
 *      re-issuing native RDMA after local pin on local eviction (no peer RPC).
 */

#define NPR_DP_INTEROP_MASK (UINT64_C(0x3f) << 58)
#define NPR_DP_INTEROP_TAG  (UINT64_C(1) << 58)
#define NPR_DP_INTEROP_ID   UINT64_C(0xffffffff)

struct npr_dp_interop_slot {
 struct npr_dp_interop_slot *next;
 uint32_t id;
 struct npr_ctx_entry *ce;
 struct ibv_qp *qp;
 struct npr_cq_entry *cq;
 uint64_t user_wr_id;
 uint64_t remote_addr;
 uint64_t compare_add;
 uint64_t swap;
 uint32_t rkey;
 uint32_t total_len;
 enum ibv_wr_opcode opcode;
 enum ibv_wc_opcode wc_opcode;
 uint8_t signaled;
 uint8_t is_read;
 uint8_t is_atomic;
 uint8_t inlined;
 uint8_t pinned;
 uint8_t retried;
 uint32_t num_sge;
 struct npr_sge sges[NPR_OP_MAX_SGE];
 uint16_t sge_np[NPR_OP_MAX_SGE];
 uint16_t total_local_np;
 const struct mr_entry *mrs[NPR_OP_MAX_SGE];
 struct npr_prehold pins[NPR_OP_MAX_SGE];
 uint32_t pin_n;
 uint32_t *local_v1;
 uint32_t local_v1_cap;
};

static struct npr_dp_interop_slot *dp_interop_live;
static struct npr_dp_interop_slot *dp_interop_free;
static uint32_t dp_interop_next_id = 1;

/* 1-entry TLS negative cache for authoritatively foreign remote rkeys,
 * invalidated automatically whenever peer export serial advances. */
static __thread struct {
 uint64_t serial;
 uint32_t rkey;
} dp_foreign_rkey_cache;

/* Classify remote rkey:
 *   0  : SymRDMA managed MR (*exp_out filled when non-NULL)
 *   1  : Authoritatively foreign (native pinned MR)
 *  <0  : Negative errno (transport/session error) */
static int dp_remote_classify(uint32_t rkey, struct sir_export *exp_out)
{
 struct sir_export exp;
 if (!sir_remote_lookup_cached(rkey, &exp)) {
  if (exp_out) *exp_out = exp;
  return 0;
 }
 uint64_t serial = sir_remote_cache_serial();
 if (serial && dp_foreign_rkey_cache.serial == serial &&
     dp_foreign_rkey_cache.rkey == rkey)
  return 1;
 unsigned depth = npr_progress_wait_begin();
 int rc = sir_remote_lookup_authoritative(rkey, &exp);
 int saved = errno;
 npr_progress_wait_end(depth);
 errno = saved;
 if (!rc) {
  if (exp_out) *exp_out = exp;
  return 0;
 }
 if (saved == ENOENT || saved == ENODEV) {
  if (serial) {
   dp_foreign_rkey_cache.serial = serial;
   dp_foreign_rkey_cache.rkey = rkey;
  }
  return 1;
 }
 return -(saved ? saved : EIO);
}

static struct npr_dp_interop_slot *dp_interop_alloc(void)
{
 struct npr_dp_interop_slot *s = dp_interop_free;
 if (s) {
  dp_interop_free = s->next;
  uint32_t *v1 = s->local_v1;
  uint32_t v1_cap = s->local_v1_cap;
  memset(s, 0, sizeof(*s));
  s->local_v1 = v1;
  s->local_v1_cap = v1_cap;
 } else {
  s = calloc(1, sizeof(*s));
  if (!s) return NULL;
 }
 uint32_t id = dp_interop_next_id++;
 if (!id) id = dp_interop_next_id++;
 s->id = id;
 return s;
}

static void dp_interop_recycle(struct npr_dp_interop_slot *s)
{
 if (!s) return;
 s->next = dp_interop_free;
 dp_interop_free = s;
}

static void dp_interop_release_pins(struct npr_dp_interop_slot *s)
{
 if (!s->pinned)
  return;
 for (uint32_t j = s->pin_n; j > 0; j--) {
  unsigned long trans = 0;
  int released = 0;
  (void)npr_local_unpin_observed(s->pins[j - 1].mr, s->pins[j - 1].va,
                                 s->pins[j - 1].len, &trans, &released);
  if (released)
   s->pins[j - 1].pinned = 0;
  (void)npr_prehold_release(&s->pins[j - 1]);
 }
 s->pin_n = 0;
 npr_dp_mr_unbind(s->mrs, s->num_sge);
 memset(s->mrs, 0, sizeof(s->mrs));
 s->pinned = 0;
}

static int dp_interop_pin_local(struct npr_dp_interop_slot *s)
{
 if (s->pinned)
  return 0;
 int brc = npr_dp_mr_bind(s->qp->pd, s->sges, s->num_sge, s->is_read || s->is_atomic, s->mrs);
 if (brc)
  return -brc;
 s->pin_n = 0;
 for (uint32_t j = 0; j < s->num_sge; j++) {
  if (!s->sges[j].length || !s->mrs[j])
   continue;
  if (dp_pin_covers(s->pins, s->pin_n, s->mrs[j], s->sges[j].addr, s->sges[j].length))
   continue;
  if (npr_prehold_pin(&s->pins[s->pin_n], s->mrs[j], s->sges[j].addr, s->sges[j].length)) {
   for (uint32_t k = s->pin_n; k > 0; k--) {
    unsigned long trans = 0;
    int released = 0;
    (void)npr_local_unpin_observed(s->pins[k - 1].mr, s->pins[k - 1].va,
                                   s->pins[k - 1].len, &trans, &released);
    if (released) s->pins[k - 1].pinned = 0;
    (void)npr_prehold_release(&s->pins[k - 1]);
   }
   s->pin_n = 0;
   npr_dp_mr_unbind(s->mrs, s->num_sge);
   memset(s->mrs, 0, sizeof(s->mrs));
   return -EIO;
  }
  s->pin_n++;
 }
 s->pinned = 1;
 return 0;
}

static int dp_interop_post_wire(struct npr_dp_interop_slot *s, struct ibv_send_wr **bad_wr)
{
 struct ibv_sge sg[NPR_OP_MAX_SGE];
 for (uint32_t i = 0; i < s->num_sge; i++) {
  sg[i].addr = s->sges[i].addr;
  sg[i].length = s->sges[i].length;
  sg[i].lkey = s->sges[i].lkey;
 }
 struct ibv_send_wr nwr = {0};
 nwr.wr_id = NPR_DP_INTEROP_TAG | (uint64_t)s->id;
 nwr.opcode = s->opcode;
 nwr.num_sge = (int)s->num_sge;
 nwr.sg_list = s->num_sge ? sg : NULL;
 nwr.send_flags = IBV_SEND_SIGNALED | (s->inlined ? IBV_SEND_INLINE : 0);
 if (s->is_atomic) {
  nwr.wr.atomic.remote_addr = s->remote_addr;
  nwr.wr.atomic.rkey = s->rkey;
  nwr.wr.atomic.compare_add = s->compare_add;
  nwr.wr.atomic.swap = s->swap;
 } else {
  nwr.wr.rdma.remote_addr = s->remote_addr;
  nwr.wr.rdma.rkey = s->rkey;
 }
 struct ibv_send_wr *bad = NULL;
 int rc = s->ce->real_post_send ? s->ce->real_post_send(s->qp, &nwr, &bad) : ENOSYS;
 if (rc) {
  if (bad_wr && !*bad_wr) *bad_wr = bad;
  return -rc;
 }
 return 0;
}

static int dp_interop_local_changed(const struct npr_dp_interop_slot *s)
{
 if (!s->total_local_np)
  return 0;
 uint32_t now[NPR_DETECT_PAGES_MAX];
 unsigned voff = 0;
 for (uint32_t i = 0; i < s->num_sge; i++) {
  unsigned np = s->sge_np[i];
  if (!np) continue;
  struct ibv_sge sg = {
   .addr = s->sges[i].addr, .length = s->sges[i].length, .lkey = s->sges[i].lkey
  };
  int rc = npr_none_version_snapshot(&sg, now, np);
  if (rc != NPR_NONE_READ_RESIDENT)
   return 1;
  for (unsigned k = 0; k < np; k++)
   if (repair_policy_version_changed(s->local_v1[voff + k], now[k]))
    return 1;
  voff += np;
 }
 return 0;
}

static int npr_dp_interop_wc(struct npr_ctx_entry *ce, struct npr_cq_entry *cq,
                             const struct ibv_wc *wc, struct npr_poll_output *out)
{
 (void)ce;
 if ((wc->wr_id & NPR_DP_INTEROP_MASK) != NPR_DP_INTEROP_TAG)
  return 0;
 uint32_t id = (uint32_t)(wc->wr_id & NPR_DP_INTEROP_ID);
 struct npr_dp_interop_slot **pp = &dp_interop_live;
 struct npr_dp_interop_slot *s = NULL;
 while (*pp) {
  if ((*pp)->id == id) {
   s = *pp;
   break;
  }
  pp = &(*pp)->next;
 }
 if (!s)
  return 1;

 if (!s->is_atomic && !s->pinned && wc->status == IBV_WC_SUCCESS &&
     s->total_local_np && dp_interop_local_changed(s)) {
  if (!s->retried) {
   s->retried = 1;
   int prc = dp_interop_pin_local(s);
   if (!prc) {
    int wrc = dp_interop_post_wire(s, NULL);
    if (!wrc)
     return 1;
    dp_interop_release_pins(s);
   }
  }
  *pp = s->next;
  struct ibv_wc ewc = {
   .wr_id = s->user_wr_id, .qp_num = s->qp->qp_num,
   .opcode = s->wc_opcode, .status = IBV_WC_GENERAL_ERR,
  };
  dp_interop_recycle(s);
  (void)npr_none_publish_to(cq, out, &ewc);
  return 1;
 }

 *pp = s->next;
 dp_interop_release_pins(s);
 struct ibv_wc lwc = *wc;
 lwc.wr_id = s->user_wr_id;
 lwc.qp_num = s->qp->qp_num;
 lwc.opcode = s->wc_opcode;
 int vis = SYMRDMA_ORDERING || s->signaled || lwc.status != IBV_WC_SUCCESS;
 dp_interop_recycle(s);
 if (vis)
  (void)npr_none_publish_to(cq, out, &lwc);
 return 1;
}

static int npr_dp_interop_cq_busy(struct ibv_cq *cq)
{
 for (struct npr_dp_interop_slot *s = dp_interop_live; s; s = s->next)
  if (s->cq && s->cq->cq == cq)
   return 1;
 return 0;
}

static void npr_dp_interop_discard_qp(struct ibv_qp *qp)
{
 struct npr_dp_interop_slot **pp = &dp_interop_live;
 while (*pp) {
  struct npr_dp_interop_slot *s = *pp;
  if (qp && s->qp != qp) {
   pp = &s->next;
   continue;
  }
  *pp = s->next;
  dp_interop_release_pins(s);
  dp_interop_recycle(s);
 }
 if (!qp) {
  while (dp_interop_free) {
   struct npr_dp_interop_slot *s = dp_interop_free;
   dp_interop_free = s->next;
   free(s->local_v1);
   free(s);
  }
 }
}

/* Submit an interop WR targeting a foreign (native pinned) remote MR:
 *   - ATOMIC: local native -> direct HCA atomic bypass; local managed -> pin + HCA atomic.
 *   - READ/WRITE: local managed -> local version check + native RDMA (+ local-pin retry).
 * Returns >0 if taken, 0 if not applicable (e.g. remote is managed or all-native READ/WRITE),
 * <0 on error (-errno). */
int npr_dp_interop_submit(struct npr_ctx_entry *ce, struct ibv_qp *qp,
                          struct ibv_send_wr *wr, struct ibv_send_wr **bad_wr,
                          uint32_t total_len)
{
 if (!ce || !qp || !wr || qp->qp_type != IBV_QPT_RC ||
     wr->num_sge <= 0 || wr->num_sge > (int)NPR_OP_MAX_SGE || !wr->sg_list)
  return 0;

 int is_atomic = (wr->opcode == IBV_WR_ATOMIC_CMP_AND_SWP ||
                  wr->opcode == IBV_WR_ATOMIC_FETCH_AND_ADD);
 int is_read = (wr->opcode == IBV_WR_RDMA_READ);
 int is_write = (wr->opcode == IBV_WR_RDMA_WRITE);
 if (!is_atomic && !is_read && !is_write)
  return 0;

 uint32_t rkey = is_atomic ? wr->wr.atomic.rkey : wr->wr.rdma.rkey;
 int cls = dp_remote_classify(rkey, NULL);
 if (cls <= 0)
  return cls;

 int inlined = !!(wr->send_flags & IBV_SEND_INLINE);
 int any_managed = 0;
 unsigned total_local_np = 0;
 uint16_t sge_np[NPR_OP_MAX_SGE];
 memset(sge_np, 0, sizeof(sge_np));

 if (!inlined) {
  for (int i = 0; i < wr->num_sge; i++) {
   uint32_t slen = wr->sg_list[i].length;
   if (!slen) continue;
   const struct mr_entry *m = npr_mr_by_lkey(wr->sg_list[i].lkey);
   if (!m) continue;
   any_managed = 1;
   unsigned np = (unsigned)(((wr->sg_list[i].addr % SYMRDMA_PAGE_SIZE) +
                             slen + SYMRDMA_PAGE_SIZE - 1) / SYMRDMA_PAGE_SIZE);
   if (np > NPR_DETECT_PAGES_MAX || total_local_np > NPR_DETECT_PAGES_MAX - np)
    return 0;
   sge_np[i] = (uint16_t)np;
   total_local_np += np;
  }
 }

 /* All-native READ/WRITE needs no interop wrapper; let native fallback handle it. */
 if (!is_atomic && !any_managed)
  return 0;

 if (!is_atomic && total_len > NPR_DATA_LEN_MAX)
  return 0;

 struct npr_cq_entry *cq = npr_cq_get(ce, qp->send_cq);
 if (!cq)
  return -ENOMEM;

 if (wr->send_flags & IBV_SEND_SIGNALED) {
  int arc = npr_none_anchor_tails(qp);
  if (arc) return -arc;
 }

 struct npr_dp_interop_slot *s = dp_interop_alloc();
 if (!s)
  return -ENOMEM;

 if (total_local_np > s->local_v1_cap) {
  uint32_t *nv = realloc(s->local_v1, (size_t)total_local_np * sizeof(uint32_t));
  if (!nv) { dp_interop_recycle(s); return -ENOMEM; }
  s->local_v1 = nv;
  s->local_v1_cap = total_local_np;
 }

 s->ce = ce;
 s->qp = qp;
 s->cq = cq;
 s->user_wr_id = wr->wr_id;
 s->opcode = wr->opcode;
 s->wc_opcode = is_atomic
  ? (wr->opcode == IBV_WR_ATOMIC_CMP_AND_SWP ? IBV_WC_COMP_SWAP : IBV_WC_FETCH_ADD)
  : (is_read ? IBV_WC_RDMA_READ : IBV_WC_RDMA_WRITE);
 s->rkey = rkey;
 s->remote_addr = is_atomic ? wr->wr.atomic.remote_addr : wr->wr.rdma.remote_addr;
 if (is_atomic) {
  s->compare_add = wr->wr.atomic.compare_add;
  s->swap = wr->wr.atomic.swap;
 }
 s->total_len = is_atomic ? 8u : total_len;
 s->signaled = (uint8_t)(!!(wr->send_flags & IBV_SEND_SIGNALED) || npr_qp_sig_all(ce, qp));
 s->is_read = (uint8_t)is_read;
 s->is_atomic = (uint8_t)is_atomic;
 s->inlined = (uint8_t)inlined;
 s->num_sge = (uint32_t)wr->num_sge;
 s->total_local_np = (uint16_t)total_local_np;
 for (int i = 0; i < wr->num_sge; i++) {
  s->sges[i].addr = wr->sg_list[i].addr;
  s->sges[i].length = wr->sg_list[i].length;
  s->sges[i].lkey = wr->sg_list[i].lkey;
  s->sge_np[i] = sge_np[i];
 }

 int need_pin = 0;
 if (is_atomic) {
  need_pin = any_managed;
 } else if (total_local_np) {
  unsigned voff = 0;
  for (uint32_t i = 0; i < s->num_sge; i++) {
   if (!s->sge_np[i]) continue;
   struct ibv_sge sg = {
    .addr = s->sges[i].addr, .length = s->sges[i].length, .lkey = s->sges[i].lkey
   };
   int rc = npr_none_version_snapshot(&sg, s->local_v1 + voff, s->sge_np[i]);
   if (rc == NPR_NONE_READ_ABSENT) {
    need_pin = 1;
    break;
   }
   if (rc < 0 || rc == NPR_NONE_READ_FALLBACK) {
    dp_interop_recycle(s);
    return rc < 0 ? rc : -EINVAL;
   }
   voff += s->sge_np[i];
  }
 }

 if (need_pin) {
  int prc = dp_interop_pin_local(s);
  if (prc) {
   dp_interop_recycle(s);
   return prc;
  }
 }

 cq->none_version_general = 1;
 if (__builtin_expect(!ce->non_atomic_posted, 0))
  ce->non_atomic_posted = 1;

 int wrc = dp_interop_post_wire(s, bad_wr);
 if (wrc) {
  dp_interop_release_pins(s);
  dp_interop_recycle(s);
  return wrc;
 }

 s->next = dp_interop_live;
 dp_interop_live = s;
 return 1;
}
