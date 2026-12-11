/* SPDX-License-Identifier: GPL-2.0 */
/* Outstanding tickets are indexed for constant-time removal. Replies append
 * only their own ticket to its application's CQ. */
struct npr_atomic_ticket {
 struct sir_app_atomic reply;
 struct npr_atomic_ticket *next, **prev, *ready_next;
 struct npr_cq_entry *cq;
 struct ibv_qp *qp;
 uint64_t cpu, id;
 uint32_t lkey;
 int signaled;
 int cas;
};

static void na_recycle(struct npr_cq_entry *cq,struct npr_atomic_ticket *s)
{
 s->next=cq->atomic_free;
 cq->atomic_free=s;
}

static void na_ready(struct sir_app_atomic *reply)
{
 struct npr_atomic_ticket *s=(struct npr_atomic_ticket *)reply;
 struct npr_cq_entry *cq=s->cq;
 if(!cq){free(s);return;} /* The QP or CQ was destroyed before the reply. */
 if(cq->atomic_ready_tail)cq->atomic_ready_tail->ready_next=s;
 else cq->atomic_ready=s;
 cq->atomic_ready_tail=s;
}

static void na_unlink(struct npr_atomic_ticket *s)
{
 *s->prev=s->next;
 if(s->next)s->next->prev=s->prev;
}

static __attribute__((noinline)) int na_post_event_cq(
 struct npr_ctx_entry *ce, struct ibv_qp *qp, struct ibv_send_wr *wr)
{
 struct npr_cq_entry *cq = npr_cq_get(ce, qp->send_cq);
 if (!cq) return -ENOMEM;
 int signaled = (wr->send_flags & IBV_SEND_SIGNALED) || npr_qp_sig_all(ce, qp);
 if (signaled) {
  int rc = npr_none_anchor_tails(qp);
  if (rc) return -rc;
 }
 int cas = wr->opcode == IBV_WR_ATOMIC_CMP_AND_SWP;
 uint64_t old = 0;
 int rc = npr_wait_atomic(wr->wr.atomic.rkey, wr->wr.atomic.remote_addr,
                          cas ? SIR_F_ATOMIC_CAS : SIR_F_ATOMIC_FAA,
                          cas ? wr->wr.atomic.compare_add : 0,
                          cas ? wr->wr.atomic.swap : wr->wr.atomic.compare_add,
                          &old);
 int err = 0;
 if (!rc) {
  uint64_t cpu = wr->sg_list[0].addr;
  memcpy((void *)(uintptr_t)cpu, &old, sizeof(old));
  const struct mr_entry *lm = npr_mr_by_lkey(wr->sg_list[0].lkey);
  if (lm && __builtin_expect(npr_local_restore_cpu_write(lm, cpu, sizeof(old)) != 0, 0))
   err = -EIO;
 } else {
  err = -(errno ? errno : EIO);
 }
 if (SYMRDMA_ORDERING || err || signaled) {
  enum ibv_wc_status st = IBV_WC_SUCCESS;
  if (err == -EACCES || err == -EFAULT || err == -ENOENT)
   st = IBV_WC_REM_ACCESS_ERR;
  else if (err)
   st = IBV_WC_GENERAL_ERR;
  struct ibv_wc wc = {
   .wr_id = wr->wr_id, .qp_num = qp->qp_num,
   .status = st, .byte_len = 8,
   .opcode = cas ? IBV_WC_COMP_SWAP : IBV_WC_FETCH_ADD,
  };
  if (npr_none_publish_wc(cq, &wc))
   return -ENOMEM;
 }
 return 1;
}

int npr_none_atomic_post(struct npr_ctx_entry *ce,struct ibv_qp *qp,struct ibv_send_wr *wr)
{
 if (__builtin_expect(qp->qp_type != IBV_QPT_RC || wr->num_sge != 1 || !wr->sg_list ||
                      wr->sg_list->length != 8 || !wr->sg_list->addr ||
                      (wr->send_flags & IBV_SEND_INLINE), 0))
  return -EINVAL;
 {
  int orc = npr_dp_order_submit_begin(ce, qp, wr, NULL);
  if (__builtin_expect(orc != 0, 0))
   return orc;
 }
 {
  uint32_t rkey = wr->wr.atomic.rkey;
  if (__builtin_expect(ce->atomic_managed_rkey != rkey, 0)) {
   int cls = dp_remote_classify(rkey, NULL);
   if (cls < 0)
    return cls;
   if (cls == 1)
    return npr_dp_interop_submit(ce, qp, wr, NULL, 8u);
   ce->atomic_managed_rkey = rkey;
  }
 }
 if (__builtin_expect(qp->send_cq->channel != NULL, 0))
  return na_post_event_cq(ce, qp, wr);
 if (ce->atomic_post_qp != qp) {
  struct npr_cq_entry *cq = npr_cq_get(ce, qp->send_cq);
  if (!cq) return -ENOMEM;
  ce->atomic_post_cq = cq;
  ce->atomic_sig_all = npr_qp_sig_all(ce, qp);
  ce->atomic_tail_dirty = 1; /* The QP may already have an uncovered tail. */
  ce->atomic_post_qp = qp;
 }
 struct npr_cq_entry *cq = ce->atomic_post_cq;
 int signaled = (wr->send_flags & IBV_SEND_SIGNALED) || ce->atomic_sig_all;
 if(signaled && ce->atomic_tail_dirty){
  int rc=npr_none_anchor_tails(qp);
  if(rc)return -rc;
  ce->atomic_tail_dirty=0;
 }
 struct npr_atomic_ticket *s=cq->atomic_free;
 if(s)cq->atomic_free=s->next;
 else if(!(s=malloc(sizeof(*s))))return -ENOMEM;
 int cas=wr->opcode==IBV_WR_ATOMIC_CMP_AND_SWP;
 s->reply.complete=na_ready;
 s->reply.done=0;
 s->ready_next=NULL;
 s->qp=qp;
 s->cq=cq;
 s->cpu=wr->sg_list[0].addr;
 s->id=wr->wr_id;
 s->lkey=wr->sg_list[0].lkey;
 s->signaled=signaled;
 s->cas=cas;
 s->next=cq->atomic_head;
 s->prev=&cq->atomic_head;
 if(s->next)s->next->prev=&s->next;
 cq->atomic_head=s;
 int rc=sir_app_atomic_submit(&s->reply,wr->wr.atomic.rkey,wr->wr.atomic.remote_addr,
                              cas,wr->wr.atomic.compare_add,cas ? wr->wr.atomic.swap : 0);
 if(rc){
  na_unlink(s);
  na_recycle(cq,s);
  return rc;
 }
 return 1;
}

static void na_progress(struct npr_cq_entry *cq,struct npr_poll_output *out)
{
 if(!cq->atomic_ready)sir_app_atomic_progress();
 while(cq->atomic_ready && out->delivered<out->capacity){
  struct npr_atomic_ticket *s=cq->atomic_ready;
  cq->atomic_ready=s->ready_next;
  if(!cq->atomic_ready)cq->atomic_ready_tail=NULL;
  na_unlink(s);
  int rc=s->reply.status;
  if(__builtin_expect(!rc,1)){
   if(__builtin_expect(npr_local_atomic_store_restore(s->lkey,s->cpu,s->reply.old)!=0,0))
    rc=-EIO;
  }
  if(SYMRDMA_ORDERING || rc || s->signaled){
   enum ibv_wc_status st=IBV_WC_SUCCESS;
   if(rc==-EACCES || rc==-EFAULT || rc==-ENOENT){
    if(rc==-ENOENT && s->qp && s->qp->context){
     for(struct npr_ctx_entry *dce=npr_ctx_list;dce;dce=dce->next)
      if(dce->ctx==s->qp->context){dce->atomic_managed_rkey=0;break;}
    }
    st=IBV_WC_REM_ACCESS_ERR;
   }
   else if(rc)st=IBV_WC_GENERAL_ERR;
   struct ibv_wc awc={.wr_id=s->id,.qp_num=s->qp->qp_num,
    .status=st,.byte_len=8,.opcode=s->cas?IBV_WC_COMP_SWAP:IBV_WC_FETCH_ADD};
#if SYMRDMA_ORDERING
   (void)npr_none_publish_to(cq,out,&awc);
#else
   out->wc[out->delivered++]=awc;
#endif
  }
  na_recycle(cq,s);
 }
}

static void na_discard(struct npr_cq_entry *cq,struct ibv_qp *qp)
{
 struct npr_atomic_ticket **link=&cq->atomic_ready;
 cq->atomic_ready_tail=NULL;
 while(*link){
  struct npr_atomic_ticket *s=*link;
  if(!qp || s->qp==qp)*link=s->ready_next;
  else {cq->atomic_ready_tail=s;link=&s->ready_next;}
 }
 for(struct npr_atomic_ticket *s=cq->atomic_head,*next;s;s=next){
  next=s->next;
  if(qp && s->qp!=qp)continue;
  na_unlink(s);
  if(s->reply.done)na_recycle(cq,s);
  else {
   s->cq=NULL;
   s->qp=NULL;
   s->cpu=0;
  }
 }
 if(!qp)while(cq->atomic_free){
  struct npr_atomic_ticket *s=cq->atomic_free;
  cq->atomic_free=s->next;free(s);
 }
}
