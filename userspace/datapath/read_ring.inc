/* SPDX-License-Identifier: GPL-2.0 */
/* Compact per-QP small READ ring over the unified stateless datapath. */
#include <limits.h>
#define NPR_NONE_RING_TAG (UINT64_C(1) << 63)
#define NPR_NONE_RING_COVER (UINT64_C(1) << 62)
#define NPR_NONE_RING_SEQUENCE (NPR_NONE_RING_COVER - 1)
#define NPR_NONE_RING_DONE (1u << 31)
#define NPR_NONE_RING_MULTISGE (1u << 30)

/* Out-of-line side table allocated lazily only for multi-SGE small READs so
 * the hot single-SGE slot remains strictly 40 bytes. */
struct npr_none_read_ext {
 uint32_t num_sge;
 struct npr_sge sge[NPR_OP_MAX_SGE];
#if SYMRDMA_STRONG_VERIFY
 uint32_t sink_v1[NPR_NONE_READ_MULTI_V_MAX];
 uint8_t sink_v1_n;
#endif
};

#if SYMRDMA_STRONG_VERIFY
struct npr_none_read_sink_v1 {
 uint32_t v[NPR_NONE_READ_SINGLE_V_MAX];
 uint8_t n;
};
#endif

struct npr_none_read_ring {
 struct npr_none_read_ring *next;
 struct npr_ctx_entry *ce;
 struct ibv_qp *qp;
 struct ibv_cq *cq;
 uint32_t qp_num;
 uint32_t bind_key;
 unsigned capacity, mask, sig_all, disabled;
 uint64_t producer, retired, signaled, cover;
 struct npr_none_read_slot *slots;
 struct npr_none_read_ext **ext; /* lazy out-of-line side table for multi-SGE */
#if SYMRDMA_STRONG_VERIFY
 struct npr_none_read_sink_v1 *sink_v1; /* parallel single-SGE local v1 table */
#endif
 struct ibv_wc pending_wc;
 unsigned pending;
};
static struct npr_none_read_ring *none_read_rings, *none_read_memo;
/* Usually zero: only allocation/publication failure leaves a native WC here. */
static unsigned none_read_pending;

static void npr_none_ring_pending_done(struct npr_none_read_ring *q)
{
 assert(q->pending && none_read_pending);
 q->pending=0;
 none_read_pending--;
}

static struct npr_none_read_ring *npr_none_ring_find(struct ibv_qp *qp)
{
 if (none_read_memo && none_read_memo->qp == qp)
  return none_read_memo;
 for (struct npr_none_read_ring *q=none_read_rings; q; q=q->next)
  if (q->qp == qp) {
   none_read_memo=q;
   return q;
  }
 return NULL;
}

int npr_none_ring_qp_create(struct npr_ctx_entry *ce, struct ibv_qp *qp,
                            unsigned depth, int sig_all)
{
 struct npr_none_read_ring *q=npr_none_ring_find(qp);
 if (q && (!depth || depth <= q->capacity)) {
  if (sig_all >= 0)
   q->sig_all=!!sig_all;
  return 0;
 }
 unsigned capacity=64;
 if (!depth)
  depth=q ? q->capacity : NPRDMA_INFLIGHT_MAX;
 while (capacity < depth) {
  if (capacity > UINT_MAX/2)
   return ENOMEM;
  capacity*=2;
 }
 struct npr_none_read_slot *slots=calloc(capacity,sizeof(*slots));
 if (!slots)
  return ENOMEM;
#if SYMRDMA_STRONG_VERIFY
 struct npr_none_read_sink_v1 *sink_v1=calloc(capacity,sizeof(*sink_v1));
 if (!sink_v1) {
  free(slots);
  return ENOMEM;
 }
#endif
 struct npr_none_read_ext **ext=NULL;
 if (q && q->ext) {
  ext=calloc(capacity,sizeof(*ext));
  if (!ext) {
#if SYMRDMA_STRONG_VERIFY
   free(sink_v1);
#endif
   free(slots);
   return ENOMEM;
  }
 }
 if (!q) {
  q=calloc(1,sizeof(*q));
  if (!q) {
#if SYMRDMA_STRONG_VERIFY
   free(sink_v1);
#endif
   free(slots);
   return ENOMEM;
  }
  q->ce=ce;q->qp=qp;q->cq=qp->send_cq;q->qp_num=qp->qp_num;
  q->producer=q->retired=1;
  q->next=none_read_rings;none_read_rings=q;
 } else {
  for (uint64_t s=q->retired; s<q->producer; s++) {
   slots[s & (capacity-1)]=q->slots[s & q->mask];
#if SYMRDMA_STRONG_VERIFY
   sink_v1[s & (capacity-1)]=q->sink_v1[s & q->mask];
#endif
   if (ext)
    ext[s & (capacity-1)]=q->ext[s & q->mask];
  }
  free(q->slots);
#if SYMRDMA_STRONG_VERIFY
  free(q->sink_v1);
#endif
  if (ext) {
   free(q->ext);
   q->ext=ext;
  }
 }
 q->slots=slots;
#if SYMRDMA_STRONG_VERIFY
 q->sink_v1=sink_v1;
#endif
 q->capacity=capacity;q->mask=capacity-1;
 if (sig_all >= 0)
  q->sig_all=!!sig_all;
 none_read_memo=q;
 return 0;
}

static struct npr_none_read_ring *npr_none_ring_get(struct npr_ctx_entry *ce,
                                                   struct ibv_qp *qp)
{
 struct npr_none_read_ring *q=npr_none_ring_find(qp);
 if (q)
  return q;
 unsigned depth=0;
 for (struct npr_sq_depth *d=ce->depths; d; d=d->next)
  if (d->qp == qp) {
   depth=d->app_depth;
   break;
  }
 int rc=npr_none_ring_qp_create(ce,qp,depth,npr_qp_sig_all(ce,qp));
 if (rc) {
  errno=rc;
  return NULL;
 }
 return npr_none_ring_find(qp);
}

unsigned npr_none_ring_qp_pending(struct ibv_qp *qp)
{
 struct npr_none_read_ring *q=npr_none_ring_find(qp);
 return q ? (unsigned)(q->producer-q->retired) : 0;
}

static int npr_none_ring_cq_busy(struct ibv_cq *cq)
{
 for (struct npr_none_read_ring *q=none_read_rings; q; q=q->next)
  if (q->cq == cq && (q->producer != q->retired || q->pending))
   return 1;
 return 0;
}

void npr_none_ring_qp_forget(struct ibv_qp *qp)
{
 struct npr_none_read_ring **p=&none_read_rings,*q;
 while ((q=*p)) {
  if (q->qp != qp) {
   p=&q->next;
   continue;
  }
  *p=q->next;
  if (none_read_memo == q)
   none_read_memo=NULL;
  if (q->pending)
   npr_none_ring_pending_done(q);
  if (q->ext) {
   for (uint64_t s=q->retired; s<q->producer; s++)
    free(q->ext[s & q->mask]);
   free(q->ext);
  }
#if SYMRDMA_STRONG_VERIFY
  free(q->sink_v1);
#endif
  free(q->slots);
  free(q);
  return;
 }
}

/* A zero-SGE native READ proves a suffix without an application READ anchor. */
static int npr_none_ring_cover(struct npr_none_read_ring *q,int force)
{
 uint64_t tail=q->producer-1;
 if (q->retired == q->producer || q->signaled >= tail || q->cover >= tail)
  return 0;
 /* Let an application anchor already in flight make progress before adding
  * an idle-tail marker. A mixed generic post needs its own earlier proof. */
 if (!force && q->signaled >= q->retired)
  return 0;
 const struct npr_none_read_slot *slot=&q->slots[tail & q->mask];
 struct ibv_send_wr wr={
  .wr_id=NPR_NONE_RING_TAG|NPR_NONE_RING_COVER|tail,
  .opcode=IBV_WR_RDMA_READ,.send_flags=IBV_SEND_SIGNALED,
  .wr.rdma={.remote_addr=slot->remote_addr,.rkey=slot->rkey}
 };
 struct ibv_send_wr *bad=NULL;
 int rc=q->ce->real_post_send(q->qp,&wr,&bad);
 if (rc)
  return -rc;
 q->cover=tail;
 return 1;
}

int npr_none_ring_anchor(struct ibv_qp *qp)
{
 struct npr_none_read_ring *q=npr_none_ring_find(qp);
 if (!q || q->disabled)
  return 0;
 int rc=npr_none_ring_cover(q,1);
 return rc < 0 ? -rc : 0;
}

static __attribute__((noinline)) int npr_none_read_tier1_inline_multi(
 const struct npr_none_read_slot *slot, const struct npr_none_read_ext *ext)
{
 uint8_t tmp[SIR_INLINE_MAX];
 if (sir_cross_repair_inline(slot->rkey, slot->remote_addr, slot->len, tmp))
  return -1;
 uint32_t off=0;
 for (uint32_t j=0; j<ext->num_sge; j++) {
  uint32_t slen=ext->sge[j].length;
  if (!slen)
   continue;
  memcpy((void *)(uintptr_t)ext->sge[j].addr, tmp+off, slen);
  const struct mr_entry *lm=npr_mr_by_lkey(ext->sge[j].lkey);
  if (lm && npr_local_restore_cpu_write(lm, ext->sge[j].addr, slen))
   return -1;
  off+=slen;
 }
 return 0;
}
static __attribute__((noinline)) int npr_none_read_tier1_inline(
 struct npr_none_read_ring *q, struct npr_cq_entry *cq,
 const struct ibv_wc *native, const struct npr_none_read_slot *slot,
 const struct npr_none_read_ext *ext)
{
 int imax=sir_inline_max();
 if (imax <= 0 || !slot->len || slot->len > (uint32_t)imax ||
     !npr_page_fits(slot->remote_addr, slot->len) || !sir_cross_repair_ready())
  return 0;
#if SYMRDMA_TEST_INJECT
 if (npr_fault_repair_fail() || npr_fault_repair_gate_state())
  return 0;
#endif
 if (native) {
  if (!cq->callback_output)
   return 0;
  if ((slot->flags & IBV_SEND_SIGNALED) &&
      cq->callback_output->delivered >= cq->callback_output->capacity)
   return 0;
 }
 if (!ext) {
  if (sir_cross_repair_inline(slot->rkey, slot->remote_addr, slot->len,
                              (void *)(uintptr_t)slot->local_addr))
   return 0;
  const struct mr_entry *lm=npr_mr_by_lkey(slot->lkey);
  if (lm && npr_local_restore_cpu_write(lm, slot->local_addr, slot->len))
   return 0;
 } else if (npr_none_read_tier1_inline_multi(slot, ext)) {
  return 0;
 }
 if (SYMRDMA_ORDERING || (slot->flags & IBV_SEND_SIGNALED)) {
  struct ibv_wc wc=native ? *native :
      (struct ibv_wc){.status=IBV_WC_SUCCESS,.qp_num=q->qp_num,.byte_len=slot->len};
  wc.wr_id=slot->wr_id;
  wc.opcode=IBV_WC_RDMA_READ;
  if (npr_none_publish_wc(cq, &wc))
   return -ENOMEM;
 }
 return 1;
}

static __attribute__((noinline)) int npr_none_read_dp_repair(
 struct npr_none_read_ring *q, struct npr_cq_entry *cq,
 const struct ibv_wc *native, const struct npr_none_read_slot *slot,
 const struct npr_none_read_ext *ext)
{
 struct npr_sge one={.addr=slot->local_addr,.length=slot->len,.lkey=slot->lkey};
 const struct npr_sge *sges=ext ? ext->sge : &one;
 uint32_t num_sge=ext ? ext->num_sge : 1u;
 int rc=npr_dp_repair_sync(q->ce, q->qp, cq, slot->wr_id,
                           !!(slot->flags & IBV_SEND_SIGNALED), 1, 0,
                           slot->rkey, slot->remote_addr,
                           slot->len, sges, num_sge);
 if (rc == NPR_DP_DEFERRED)
  return 1;
 if (SYMRDMA_ORDERING || rc || (slot->flags & IBV_SEND_SIGNALED)) {
  struct ibv_wc wc=native ? *native :
      (struct ibv_wc){.qp_num=q->qp_num};
  wc.wr_id=slot->wr_id;
  wc.opcode=IBV_WC_RDMA_READ;
  wc.status=rc ? IBV_WC_GENERAL_ERR : IBV_WC_SUCCESS;
  wc.byte_len=rc ? 0 : slot->len;
  if (npr_none_publish_wc(cq, &wc)) {
   if (npr_dp_defer_wc(q->ce, q->qp, cq, &wc))
    return -ENOMEM;
  }
 }
 return 1;
}

static __attribute__((noinline)) int npr_none_ring_complete_ext(
 struct npr_none_read_ring *q, struct npr_cq_entry *cq,
 const struct ibv_wc *native, uint64_t sequence)
{
 while (q->retired <= sequence && q->retired < q->producer) {
  unsigned idx=(unsigned)(q->retired & q->mask);
  struct npr_none_read_slot *slot=&q->slots[idx];
  if (!(slot->flags & NPR_NONE_RING_DONE)) {
   struct npr_none_read_ext *ext=(slot->flags & NPR_NONE_RING_MULTISGE) ? q->ext[idx] : NULL;
   int magic_hit=0;
#if SYMRDMA_STRONG_VERIFY
   int sink_changed=0;
#endif
   if (!ext) {
    magic_hit=sentinel_is_hit((const void *)(uintptr_t)slot->local_addr,
                              slot->len,slot->remote_addr);
#if SYMRDMA_STRONG_VERIFY
    struct npr_sge sg={.addr=slot->local_addr,.length=slot->len,.lkey=slot->lkey};
    const struct npr_none_read_sink_v1 *sv=&q->sink_v1[idx];
    sink_changed=npr_none_read_sink_changed(&sg,1,sv->v,sv->n);
#endif
   } else {
    uint64_t logical=0;
    for (unsigned j=0; j<ext->num_sge; j++) {
     if (ext->sge[j].length &&
         sentinel_is_hit((const void *)(uintptr_t)ext->sge[j].addr,
                         ext->sge[j].length,slot->remote_addr+logical)) {
      magic_hit=1;
      break;
     }
     logical+=ext->sge[j].length;
    }
#if SYMRDMA_STRONG_VERIFY
    sink_changed=npr_none_read_sink_changed(ext->sge,ext->num_sge,ext->sink_v1,ext->sink_v1_n);
#endif
   }
#if SYMRDMA_STRONG_VERIFY
   int cold=magic_hit || sink_changed;
#else
   int cold=magic_hit;
#endif
   if (__builtin_expect(cold, 0)) {
    int t1=npr_none_read_tier1_inline(q,cq,native,slot,ext);
    if (t1 < 0)
     return t1;
    if (!t1) {
     t1=npr_none_read_dp_repair(q,cq,native,slot,ext);
     if (t1 < 0)
      return t1;
    }
    if (ext) {
     free(ext);
     q->ext[idx]=NULL;
    }
    q->retired++;
    continue;
   }
   if (SYMRDMA_ORDERING || (slot->flags & IBV_SEND_SIGNALED)) {
    struct ibv_wc wc=*native;
    wc.wr_id=slot->wr_id;
    wc.opcode=IBV_WC_RDMA_READ;
    if (npr_none_publish_wc(cq,&wc))
     return -ENOMEM;
   }
   if (ext) {
    free(ext);
    q->ext[idx]=NULL;
   }
  } else if (q->ext && q->ext[idx]) {
   free(q->ext[idx]);
   q->ext[idx]=NULL;
  }
  q->retired++;
 }
 npr_none_ring_pending_done(q);
 return 0;
}

static int npr_none_ring_complete(struct npr_none_read_ring *q,
                                   struct npr_cq_entry *cq)
{
 const struct ibv_wc *native=&q->pending_wc;
 uint64_t sequence=native->wr_id & NPR_NONE_RING_SEQUENCE;
 int cover=!!(native->wr_id & NPR_NONE_RING_COVER);
 if (__builtin_expect(native->status != IBV_WC_SUCCESS, 0)) {
  q->disabled=1;
  if (cover) {
   npr_none_ring_pending_done(q);
   return -EIO;
  }
  if (sequence >= q->retired && sequence < q->producer) {
   struct npr_none_read_slot *slot=&q->slots[sequence & q->mask];
   struct ibv_wc wc=*native;
   wc.wr_id=slot->wr_id;wc.opcode=IBV_WC_RDMA_READ;
   if (npr_none_publish_wc(cq,&wc))
    return -ENOMEM;
   slot->flags|=NPR_NONE_RING_DONE;
   while (q->retired < q->producer &&
          (q->slots[q->retired & q->mask].flags & NPR_NONE_RING_DONE)) {
    if (q->ext) {
     free(q->ext[q->retired & q->mask]);
     q->ext[q->retired & q->mask]=NULL;
    }
    q->retired++;
   }
  }
  npr_none_ring_pending_done(q);
  return 0;
 }
 if (__builtin_expect(q->ext != NULL, 0))
  return npr_none_ring_complete_ext(q, cq, native, sequence);
 while (q->retired <= sequence && q->retired < q->producer) {
  unsigned idx=(unsigned)(q->retired & q->mask);
  struct npr_none_read_slot *slot=&q->slots[idx];
  if (__builtin_expect(!(slot->flags & NPR_NONE_RING_DONE), 1)) {
   int magic_hit=sentinel_is_hit((const void *)(uintptr_t)slot->local_addr,
                                 slot->len,slot->remote_addr);
#if SYMRDMA_STRONG_VERIFY
   struct npr_sge sg={.addr=slot->local_addr,.length=slot->len,.lkey=slot->lkey};
   const struct npr_none_read_sink_v1 *sv=&q->sink_v1[idx];
   int sink_changed=npr_none_read_sink_changed(&sg,1,sv->v,sv->n);
   int cold=magic_hit || sink_changed;
#else
   int cold=magic_hit;
#endif
   if (__builtin_expect(cold, 0)) {
    int t1=npr_none_read_tier1_inline(q,cq,native,slot,NULL);
    if (t1 < 0)
     return t1;
    if (!t1) {
     t1=npr_none_read_dp_repair(q,cq,native,slot,NULL);
     if (t1 < 0)
      return t1;
    }
    q->retired++;
    continue;
   }
   if (SYMRDMA_ORDERING || (slot->flags & IBV_SEND_SIGNALED)) {
    struct ibv_wc wc=*native;
    wc.wr_id=slot->wr_id;
    wc.opcode=IBV_WC_RDMA_READ;
    if (npr_none_publish_wc(cq,&wc))
     return -ENOMEM;
   }
  }
  q->retired++;
 }
 npr_none_ring_pending_done(q);
 return 0;
}

static int npr_none_ring_resume(struct npr_ctx_entry *ce,struct npr_cq_entry *cq)
{
 if (!none_read_pending)
  return 0;
 struct npr_none_read_ring *memo=none_read_memo;
 if (memo && memo->pending && memo->ce == ce && memo->cq == cq->cq) {
  int rc=npr_none_ring_complete(memo,cq);
  if (rc)
   return rc;
  if (!none_read_pending)
   return 0;
 }
 for (struct npr_none_read_ring *q=none_read_rings; q; q=q->next) {
  if (q == memo || !q->pending || q->ce != ce || q->cq != cq->cq)
   continue;
  int rc=npr_none_ring_complete(q,cq);
  if (rc)
   return rc;
 }
 return 0;
}

int npr_none_ring_wc(struct npr_ctx_entry *ce, struct npr_cq_entry *cq,
                     const struct ibv_wc *native)
{
 if (!(native->wr_id & NPR_NONE_RING_TAG))
  return 0;
 struct npr_none_read_ring *q=none_read_memo;
 if (!q || q->qp_num != native->qp_num || q->cq != cq->cq || q->ce != ce) {
  for (q=none_read_rings; q; q=q->next)
   if (q->qp_num == native->qp_num && q->cq == cq->cq && q->ce == ce)
    break;
 }
 if (!q)
  return 0;
 none_read_memo=q;
 if (q->pending) {
  int rc=npr_none_ring_complete(q,cq);
  if (rc)
   return rc;
 }
 q->pending_wc=*native;q->pending=1;none_read_pending++;
 int rc=npr_none_ring_complete(q,cq);
 return rc ? rc : 1;
}

static int npr_none_ring_flush(struct npr_ctx_entry *ce, struct npr_cq_entry *cq,
                                int foreground,struct ibv_qp *covered_app_qp)
{
 int posted=0;
 for (struct npr_none_read_ring *q=none_read_rings; q; q=q->next) {
  if (q->ce != ce || q->cq != cq->cq)
   continue;
  /* A version-only QP has an initialized small-READ ring but no entries.
   * Do not enter its cover machinery on every empty native poll. */
  if (!q->pending && q->producer == q->retired)
   continue;
  if (q->pending) {
   int rc=npr_none_ring_complete(q,cq);
   if (rc) {
    errno=-rc;
    return -1;
   }
  }
  /* Return the application's anchor first. Its next posts normally supply
   * the suffix's proof; do not add a marker while draining this same poll. */
  if(foreground && q->qp==covered_app_qp)
   continue;
  int rc=npr_none_ring_cover(q,0);
  if (rc < 0) {
   errno=-rc;
   return -1;
  }
  posted+=rc;
 }
 return posted;
}

static __attribute__((noinline)) struct npr_none_read_ext *npr_none_read_ext_build(const struct ibv_send_wr *wr
#if SYMRDMA_STRONG_VERIFY
                                                         , const uint32_t *v1, unsigned v1_n
#endif
                                                         )
{
 struct npr_none_read_ext *ext=calloc(1,sizeof(*ext));
 if (!ext)
  return NULL;
 ext->num_sge=(uint32_t)wr->num_sge;
 for (int i=0; i<wr->num_sge; i++) {
  ext->sge[i].addr=wr->sg_list[i].addr;
  ext->sge[i].length=wr->sg_list[i].length;
  ext->sge[i].lkey=wr->sg_list[i].lkey;
 }
#if SYMRDMA_STRONG_VERIFY
 if (v1 && v1_n) {
  memcpy(ext->sink_v1,v1,v1_n*sizeof(uint32_t));
  ext->sink_v1_n=(uint8_t)v1_n;
 }
#endif
 return ext;
}

static __attribute__((noinline)) int nr_submit_disabled(
 struct npr_ctx_entry *ce, struct npr_none_read_ring *q, struct ibv_qp *qp,
 struct ibv_send_wr *wr, struct ibv_send_wr **bad_wr)
{
 if (q->producer - q->retired == q->capacity) {
  int rc = npr_none_ring_qp_create(ce, qp, q->capacity * 2, -1);
  if (rc)
   return -rc;
 }
 uint64_t sequence = q->producer;
 unsigned idx = (unsigned)(sequence & q->mask);
 struct npr_none_read_slot *slot = &q->slots[idx];
 slot->wr_id = wr->wr_id;
 slot->local_addr = 0;
 slot->remote_addr = wr->wr.rdma.remote_addr;
 slot->len = 0;
 slot->lkey = 0;
 slot->rkey = wr->wr.rdma.rkey;
 slot->flags = (wr->send_flags & ~NPR_ORDER_HINT_MASK) |
               (q->sig_all ? IBV_SEND_SIGNALED : 0);
 uint64_t original_id = wr->wr_id;
 unsigned original_flags = wr->send_flags;
 struct ibv_send_wr *next = wr->next, *native_bad = NULL;
 wr->wr_id = NPR_NONE_RING_TAG | sequence;
 wr->next = NULL;
 if (original_flags & NPR_ORDER_HINT_MASK)
  wr->send_flags = original_flags & ~NPR_ORDER_HINT_MASK;
 int rc = ce->real_post_send(qp, wr, &native_bad);
 int saved = errno;
 wr->wr_id = original_id;
 wr->next = next;
 if (original_flags & NPR_ORDER_HINT_MASK)
  wr->send_flags = original_flags;
 if (rc) {
  if (bad_wr)
   *bad_wr = wr;
  errno = saved;
  return -rc;
 }
 q->producer = sequence + 1;
 errno = saved;
 return 1;
}

static int npr_none_ring_submit(struct npr_ctx_entry *ce, struct ibv_qp *qp,
                                struct ibv_send_wr *wr,
                                struct ibv_send_wr **bad_wr,uint32_t total_len)
{
 struct npr_none_read_ring *q=npr_none_ring_find(qp);
 if (__builtin_expect(q && q->disabled, 0))
  return nr_submit_disabled(ce, q, qp, wr, bad_wr);
 {
  int orc = npr_dp_order_submit_begin(ce, qp, wr, NULL);
  if (__builtin_expect(orc != 0, 0))
   return orc;
 }
 uint32_t rkey=wr->wr.rdma.rkey;
#if SYMRDMA_STRONG_VERIFY
 uint32_t v1_buf[NPR_NONE_READ_MULTI_V_MAX];
 unsigned v1_n=0;
 unsigned v1_cap=wr->num_sge == 1 ? NPR_NONE_READ_SINGLE_V_MAX : NPR_NONE_READ_MULTI_V_MAX;
 int precheck=npr_none_read_precheck_v(wr,v1_buf,&v1_n,v1_cap);
#else
 int precheck=npr_none_read_precheck(wr);
#endif
 if (__builtin_expect(precheck != NPR_NONE_READ_RESIDENT, 0)) {
  if (precheck != NPR_NONE_READ_NATIVE) {
   if (precheck == NPR_NONE_READ_FALLBACK)
    return 0;
   if (precheck < 0)
    return precheck;
  }
 }
 if (__builtin_expect(!q, 0)) {
  q=npr_none_ring_get(ce,qp);
  if (!q)
   return -(errno ? errno : ENOMEM);
 }
 if (__builtin_expect(q->bind_key != rkey, 0)) {
  int cls = dp_remote_classify(rkey, NULL);
  if (cls < 0)
   return cls;
  if (cls == 1)
   return 0; /* Foreign remote MR -> interop.inc or native fallback */
  q->bind_key = rkey;
 }
 if (wr->send_flags & IBV_SEND_SIGNALED) {
  int rc=precheck==NPR_NONE_READ_ABSENT ? npr_none_anchor_tails(qp) : npr_none_write_anchor(qp);
  if(rc)return -rc;
 }
 if (__builtin_expect(q->producer==1, 0)) {
  for(struct npr_cq_entry *gate=ce->cqs;gate;gate=gate->next)
   if(gate->cq==qp->send_cq){gate->none_version_general=1;break;}
 }
 if (__builtin_expect(precheck == NPR_NONE_READ_ABSENT, 0)) {
  struct npr_none_read_ext *ext=NULL;
  if (wr->num_sge > 1) {
   ext=npr_none_read_ext_build(wr
#if SYMRDMA_STRONG_VERIFY
                               ,NULL,0
#endif
                               );
   if (!ext)
    return -ENOMEM;
  }
  struct npr_none_read_slot slot={
   .wr_id=wr->wr_id,.local_addr=wr->sg_list[0].addr,
   .remote_addr=wr->wr.rdma.remote_addr,.len=total_len,
   .lkey=wr->sg_list[0].lkey,.rkey=rkey,
   .flags=wr->send_flags | (q->sig_all ? IBV_SEND_SIGNALED : 0)
  };
  struct npr_cq_entry *cq=npr_cq_get(ce,qp->send_cq);
  if (!cq) {
   free(ext);
   return -ENOMEM;
  }
  if (q->producer == q->retired) {
   int t1=npr_none_read_tier1_inline(q,cq,NULL,&slot,ext);
   if (t1 < 0) {
    free(ext);
    return t1;
   }
   if (t1) {
    free(ext);
    npr_stat_inc(NPR_STAT_TAKEN_READ);
    return 1;
   }
  }
  struct npr_sge one_sge = {
   .addr = slot.local_addr, .length = slot.len, .lkey = slot.lkey,
  };
  int rc = npr_dp_repair_and_publish(
   q->ce, q->qp, cq, NULL, slot.wr_id, q->qp_num,
   !!(slot.flags & IBV_SEND_SIGNALED), 1, 0,
   slot.rkey, slot.remote_addr, slot.len,
   ext ? ext->sge : &one_sge, ext ? ext->num_sge : 1u);
  free(ext);
  if (rc)
   return rc;
  npr_stat_inc(NPR_STAT_TAKEN_READ);
  return 1;
 }
 if (__builtin_expect(q->producer-q->retired == q->capacity, 0)) {
  int rc=npr_none_ring_qp_create(ce,qp,q->capacity*2,-1);
  if (rc)
   return -rc;
 }
 struct npr_none_read_ext *ext=NULL;
 if (__builtin_expect(wr->num_sge > 1, 0)) {
  if (!q->ext) {
   q->ext=calloc(q->capacity,sizeof(*q->ext));
   if (!q->ext)
    return -ENOMEM;
  }
  ext=npr_none_read_ext_build(wr
#if SYMRDMA_STRONG_VERIFY
                              ,v1_buf,v1_n
#endif
                              );
  if (!ext)
   return -ENOMEM;
 }
 uint64_t sequence=q->producer;
 unsigned idx=(unsigned)(sequence & q->mask);
 struct npr_none_read_slot *slot=&q->slots[idx];
 slot->wr_id=wr->wr_id;slot->local_addr=wr->sg_list[0].addr;
 slot->remote_addr=wr->wr.rdma.remote_addr;slot->len=total_len;
 slot->lkey=wr->sg_list[0].lkey;slot->rkey=rkey;
 slot->flags=wr->send_flags | (q->sig_all ? IBV_SEND_SIGNALED : 0) |
             (ext ? NPR_NONE_RING_MULTISGE : 0);
 if (__builtin_expect(ext != NULL, 0))
  q->ext[idx]=ext;
#if SYMRDMA_STRONG_VERIFY
 else {
  memcpy(q->sink_v1[idx].v,v1_buf,v1_n*sizeof(uint32_t));
  q->sink_v1[idx].n=(uint8_t)v1_n;
 }
#endif
 uint64_t original_id=wr->wr_id;
 unsigned original_flags=wr->send_flags;
 struct ibv_send_wr *next=wr->next,*native_bad=NULL;
 wr->wr_id=NPR_NONE_RING_TAG|sequence;
 wr->next=NULL;
 if (__builtin_expect(original_flags & NPR_ORDER_HINT_MASK, 0))
  wr->send_flags=original_flags & ~NPR_ORDER_HINT_MASK;
 int rc=ce->real_post_send(qp,wr,&native_bad);
 int saved=errno;
 wr->wr_id=original_id;wr->next=next;
 if (__builtin_expect(original_flags & NPR_ORDER_HINT_MASK, 0))
  wr->send_flags=original_flags;
 if (__builtin_expect(rc != 0, 0)) {
  if (ext) {
   free(ext);
   q->ext[idx]=NULL;
  }
  if (bad_wr)
   *bad_wr=wr;
  errno=saved;
  return -rc;
 }
 q->producer=sequence+1;
 if(ce->atomic_post_qp==qp)ce->atomic_tail_dirty=1;
 if (slot->flags & IBV_SEND_SIGNALED)
  q->signaled=sequence;
 errno=saved;
 npr_stat_inc(NPR_STAT_TAKEN_READ);
 return 1;
}

static int npr_none_read_flush(struct npr_ctx_entry *ce,struct npr_cq_entry *cq,
                                int foreground,struct ibv_qp *covered_app_qp)
{
 return npr_none_ring_flush(ce,cq,foreground,covered_app_qp);
}

int npr_none_read_submit_owner(struct npr_ctx_entry *ce, struct ibv_qp *qp,
                               struct ibv_send_wr *wr, struct ibv_send_wr **bad_wr)
{
 if (qp->qp_type != IBV_QPT_RC || wr->opcode != IBV_WR_RDMA_READ ||
     wr->num_sge <= 0 || wr->num_sge > (int)NPR_OP_MAX_SGE || !wr->sg_list ||
     (wr->send_flags & IBV_SEND_INLINE))
  return 0;
 uint32_t total_len = wr->sg_list[0].length;
 if (__builtin_expect(wr->num_sge > 1, 0)) {
  for (int i = 1; i < wr->num_sge; i++)
   if (__builtin_add_overflow(total_len, wr->sg_list[i].length, &total_len))
    return 0;
 }
 if (!total_len || total_len >= SYMRDMA_VERSION_MIN)
  return 0;
 return npr_none_ring_submit(ce, qp, wr, bad_wr, total_len);
}

int npr_none_read_submit(struct npr_ctx_entry *ce, struct ibv_qp *qp,
                         struct ibv_send_wr *wr, struct ibv_send_wr **bad_wr)
{
 if (!ce->real_post_send ||
     (SYMRDMA_ORDERING && npr_progress_order_strict_setting()!=NPR_ORDER_STRICT_OFF))
  return 0;
 return npr_none_read_submit_owner(ce,qp,wr,bad_wr);
}
