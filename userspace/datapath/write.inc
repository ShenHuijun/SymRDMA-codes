/* SPDX-License-Identifier: GPL-2.0 */
/* Compact per-QP small WRITE datapath (< SYMRDMA_VERSION_MIN): uses an
 * internal source snapshot and auxiliary readback without generic identity
 * allocation. */
#define NPR_NW_TAG   (UINT64_C(1)<<61)
#define NPR_NW_PROOF (UINT64_C(1)<<60)
#define NPR_NW_SEQ   (NPR_NW_PROOF-1)
/* Local IBV_SEND_INLINE staging stride; decoupled from remote SIR_INLINE_MAX (4096)
 * because hardware inline limits are <= 1 KiB and 64 KiB stays L2/brk-resident. */
#define NPR_NW_INLINE_SLOT 1024u

struct npr_none_write_proof_pool {
 struct npr_none_write_proof_pool *next;
 struct ibv_mr *mr;
 char *base, *inline_bytes;
 size_t bytes, head, tail;
 unsigned live_batches, wrapped;
};
struct npr_none_write_batch {
 uint64_t id, first, last, base, end, coverage;
 uint32_t rkey, proof_rkey, read_len, proof_off, proof_alloc;
 char *proof;
 struct ibv_mr *proof_mr;
 struct npr_none_write_proof_pool *pool;
#if SYMRDMA_STRONG_VERIFY
 char *shadow;
 uint32_t shadow_cap;
#endif
 unsigned used:1, posted:1, proof_done:1, app_done:1, failed:1, single_page_aligned:1;
 int issue_error;
 unsigned finish_index;
 struct ibv_wc error;
};
struct npr_none_write_qp {
 struct npr_none_write_qp *next;
 struct npr_ctx_entry *ce;
 struct ibv_qp *qp;
 struct ibv_cq *cq;
 uint32_t number;
 unsigned cap,mask,sig_all,disabled,retry_native;
 struct ibv_wc retry_wc;
 uint64_t producer,retired,batch_producer,batch_retired;
 struct npr_none_write_slot *slots;
 struct npr_none_write_ext **exts;
 struct npr_none_write_batch *batches,*open;
 struct ibv_mr *proof_mr;
 char *proof;
 struct npr_none_write_proof_pool *proof_pools;
 uint32_t bind_key;
 struct sir_export binding;
};
static struct npr_none_write_qp *nw_qps,*nw_memo;
static unsigned nw_live;
static struct npr_none_write_qp *nw_find(struct ibv_qp *qp)
{
 if(nw_memo && nw_memo->qp==qp)return nw_memo;
 for(struct npr_none_write_qp *q=nw_qps;q;q=q->next)
  if(q->qp==qp){nw_memo=q;return q;}
 return NULL;
}
int npr_none_write_qp_create(struct npr_ctx_entry *ce,struct ibv_qp *qp,
                             unsigned depth,int sig_all)
{
 struct npr_none_write_qp *q=nw_find(qp);
 if(q){if(sig_all>=0)q->sig_all=!!sig_all;return 0;}
 unsigned cap=64;
 if(!depth)depth=NPRDMA_INFLIGHT_MAX;
 while(cap<depth){if(cap>UINT_MAX/2)return ENOMEM;cap*=2;}
 q=calloc(1,sizeof(*q));
 if(!q)return ENOMEM;
 q->slots=calloc(cap,sizeof(*q->slots));
 q->batches=calloc(cap,sizeof(*q->batches));
 if(!q->slots||!q->batches){free(q->slots);free(q->batches);free(q);return ENOMEM;}
 q->ce=ce;q->qp=qp;q->cq=qp->send_cq;q->number=qp->qp_num;
 q->cap=cap;q->mask=cap-1;q->sig_all=sig_all>0;
 q->producer=q->retired=q->batch_producer=q->batch_retired=1;
 q->next=nw_qps;nw_qps=q;nw_memo=q;
 return 0;
}
/* A proof pool is never relocated while any accepted READ may DMA into it.
 * Growing the CPU rings or exhausting contiguous ring space adds a new pool;
 * old batches retain their own pool/MR until provider-certified QP stop. */
static struct npr_none_write_proof_pool *nw_proof_pool_create(
 struct npr_none_write_qp *q,unsigned count,size_t min_bytes,int *error)
{
 *error=ENOMEM;
 size_t bytes=(size_t)count*SYMRDMA_VERSION_MIN;
 if(bytes/SYMRDMA_VERSION_MIN!=count)return NULL;
 const size_t floor_bytes=(size_t)NPRDMA_BATCH_SPAN*2u;
 if(bytes<floor_bytes)bytes=floor_bytes;
 if(bytes<min_bytes)bytes=min_bytes;
 struct npr_none_write_proof_pool *pool=calloc(1,sizeof(*pool));
 if(!pool)return NULL;
 pool->bytes=bytes;
 pool->base=mmap(NULL,pool->bytes,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 if(pool->base==MAP_FAILED){*error=errno;free(pool);return NULL;}
 memset(pool->base,0,pool->bytes);
 struct ibv_mr *(*regfn)(struct ibv_pd *,void *,size_t,uint64_t,unsigned)=g_real_reg_mr_iova2;
 if(!regfn)regfn=dlvsym(RTLD_NEXT,"ibv_reg_mr_iova2","IBVERBS_1.8");
 if(!regfn){*error=ENOSYS;goto fail;}
 pool->mr=regfn(q->qp->pd,pool->base,pool->bytes,(uintptr_t)pool->base,IBV_ACCESS_LOCAL_WRITE);
 if(!pool->mr){*error=errno?errno:ENOMEM;goto fail;}
 return pool;
fail:
 munmap(pool->base,pool->bytes);free(pool);return NULL;
}
static void nw_proof_pool_install(struct npr_none_write_qp *q,
 struct npr_none_write_proof_pool *pool)
{
 pool->next=q->proof_pools;q->proof_pools=pool;
 q->proof=pool->base;q->proof_mr=pool->mr;
}
int npr_none_write_prepare(struct npr_ctx_entry *ce,struct ibv_qp *qp)
{
 struct npr_none_write_qp *q=nw_find(qp);(void)ce;
 if(!q||q->proof_mr)return 0;
 int error;
 struct npr_none_write_proof_pool *pool=nw_proof_pool_create(q,q->cap,0,&error);
 if(!pool)return error;
 nw_proof_pool_install(q,pool);return 0;
}
static __attribute__((noinline)) int nw_ring_alloc_grow(
 struct npr_none_write_qp *q,size_t need,
 struct npr_none_write_proof_pool **pool_out,size_t *off_out,
 size_t *saved_head,size_t *saved_tail,unsigned *saved_wrapped)
{
 size_t cur=q->proof_pools?q->proof_pools->bytes:0;
 size_t want=cur&&cur<=SIZE_MAX/2?cur*2:cur;
 if(want<need*2)want=need*2;
 int error;
 struct npr_none_write_proof_pool *pool=nw_proof_pool_create(q,q->cap,want,&error);
 if(!pool)return error;
 nw_proof_pool_install(q,pool);
 *saved_head=0;*saved_tail=0;*saved_wrapped=0;
 pool->head=need;pool->tail=0;pool->wrapped=0;pool->live_batches=1;
 *pool_out=pool;*off_out=0;
 return 0;
}
static inline int nw_ring_alloc(struct npr_none_write_qp *q,uint32_t read_len,
                                struct npr_none_write_proof_pool **pool_out,
                                size_t *off_out,size_t *alloc_out,
                                size_t *saved_head,size_t *saved_tail,
                                unsigned *saved_wrapped)
{
 size_t need=((size_t)read_len+63u)&~(size_t)63u;
 if(!need)need=64u;
 *alloc_out=need;
 struct npr_none_write_proof_pool *pool=q->proof_pools;
 if(__builtin_expect(pool!=NULL,1)){
  *saved_head=pool->head;*saved_tail=pool->tail;*saved_wrapped=pool->wrapped;
  if(!pool->live_batches){
   if(need<=pool->bytes){
    pool->tail=0;pool->head=need;pool->wrapped=0;pool->live_batches=1;
    *pool_out=pool;*off_out=0;return 0;
   }
  }else if(!pool->wrapped){
   if(pool->bytes-pool->head>=need){
    *off_out=pool->head;pool->head+=need;pool->live_batches++;
    *pool_out=pool;return 0;
   }
   if(pool->tail>=need){
    *off_out=0;pool->head=need;pool->wrapped=1;pool->live_batches++;
    *pool_out=pool;return 0;
   }
  }else if(pool->tail-pool->head>=need){
   *off_out=pool->head;pool->head+=need;pool->live_batches++;
   *pool_out=pool;return 0;
  }
 }
 return nw_ring_alloc_grow(q,need,pool_out,off_out,saved_head,saved_tail,saved_wrapped);
}
static inline void nw_ring_abort(struct npr_none_write_proof_pool *pool,
                                 size_t saved_head,size_t saved_tail,
                                 unsigned saved_wrapped)
{
 assert(pool && pool->live_batches);
 pool->live_batches--;
 pool->head=saved_head;
 pool->tail=saved_tail;
 pool->wrapped=saved_wrapped;
}
static void nw_ring_release(struct npr_none_write_qp *q,
                            struct npr_none_write_batch *b)
{
 struct npr_none_write_proof_pool *pool=b->pool;
 if(!pool)return;
 b->pool=NULL;
 assert(pool->live_batches);
 pool->live_batches--;
 if(!pool->live_batches){
  pool->head=0;pool->tail=0;pool->wrapped=0;return;
 }
 if(b->proof_off==pool->tail){
  size_t old_tail=pool->tail;
  for(uint64_t n=q->batch_retired;n<q->batch_producer;n++){
   const struct npr_none_write_batch *o=&q->batches[n&q->mask];
   if(o->used && o->pool==pool){
    if(o->proof_off<old_tail)pool->wrapped=0;
    pool->tail=o->proof_off;return;
   }
  }
 }
}
/* No native poll, sleep or application-WR admission cap. CPU ring growth is
 * transactional; each old proof DMA target remains backed by its original MR. */
static __attribute__((noinline)) int nw_grow(struct npr_none_write_qp *q)
{
 if(q->cap>UINT_MAX/2)return ENOMEM;
 unsigned cap=q->cap*2,mask=cap-1;
 struct npr_none_write_slot *slots=calloc(cap,sizeof(*slots));
 struct npr_none_write_batch *batches=calloc(cap,sizeof(*batches));
 struct npr_none_write_ext **exts=q->exts?calloc(cap,sizeof(*exts)):NULL;
 if(!slots||!batches||(q->exts&&!exts)){free(slots);free(batches);free(exts);return ENOMEM;}
 int error;
 struct npr_none_write_proof_pool *pool=nw_proof_pool_create(q,cap,0,&error);
 if(!pool){free(slots);free(batches);free(exts);return error;}
 for(uint64_t n=q->retired;n<q->producer;n++){
  slots[n&mask]=q->slots[n&q->mask];
  if(exts)exts[n&mask]=q->exts[n&q->mask];
 }
 for(uint64_t n=q->batch_retired;n<q->batch_producer;n++){
  batches[n&mask]=q->batches[n&q->mask];
#if SYMRDMA_STRONG_VERIFY
  q->batches[n&q->mask].shadow=NULL;
#endif
 }
#if SYMRDMA_STRONG_VERIFY
 for(unsigned i=0;i<q->cap;i++)free(q->batches[i].shadow);
#endif
 uint64_t open_id=q->open?q->open->id:0;
 free(q->slots);free(q->batches);free(q->exts);
 q->slots=slots;q->batches=batches;q->exts=exts;q->cap=cap;q->mask=mask;
 q->open=open_id?&batches[open_id&mask]:NULL;
 nw_proof_pool_install(q,pool);return 0;
}
unsigned npr_none_write_qp_pending(struct ibv_qp *qp)
{
 struct npr_none_write_qp *q=nw_find(qp);
 return q?(unsigned)(q->producer-q->retired):0;
}
static int npr_none_write_cq_busy(struct ibv_cq *cq)
{
 if(!nw_live)return 0;
 for(struct npr_none_write_qp *q=nw_qps;q;q=q->next)
  if(q->cq==cq&&q->producer!=q->retired)return 1;
 return 0;
}
void npr_none_write_qp_forget(struct ibv_qp *qp,int provider_live)
{
 struct npr_none_write_qp **p=&nw_qps,*q;
 while((q=*p)){
  if(q->qp!=qp){p=&q->next;continue;}
  *p=q->next;if(nw_memo==q)nw_memo=NULL;
  nw_live-=(unsigned)(q->producer-q->retired);
  int (*dereg)(struct ibv_mr *)=NULL;
  if(provider_live)dereg=dlvsym(RTLD_NEXT,"ibv_dereg_mr","IBVERBS_1.1");
  while(q->proof_pools){
   struct npr_none_write_proof_pool *pool=q->proof_pools;
   q->proof_pools=pool->next;
   if(dereg&&pool->mr)dereg(pool->mr);
   free(pool->inline_bytes);munmap(pool->base,pool->bytes);free(pool);
  }
  if(q->exts){
   for(unsigned i=0;i<q->cap;i++)free(q->exts[i]);
   free(q->exts);
  }
#if SYMRDMA_STRONG_VERIFY
  for(unsigned i=0;i<q->cap;i++)free(q->batches[i].shadow);
#endif
  free(q->slots);free(q->batches);free(q);return;
 }
}
static int nw_binding(struct npr_none_write_qp *q,uint32_t key)
{
 if(q->bind_key==key&&q->binding.data_rkey)return 0;
 struct sir_export exp;
 if(sir_remote_lookup_cached(key,&exp)){
  unsigned depth=npr_progress_wait_begin();
  int rc=sir_remote_lookup(key,&exp),saved=errno;
  npr_progress_wait_end(depth);errno=saved;
  if(rc)return EACCES;
 }
 if(!exp.data_rkey || (exp.app_rkey && !(exp.app_access & IBV_ACCESS_REMOTE_WRITE)))return EOPNOTSUPP;
 q->binding=exp;q->bind_key=key;return 0;
}
static inline void nw_build_proof_wr(uint64_t batch_id,uint64_t remote_addr,
                                     uint32_t read_len,uint32_t proof_rkey,
                                     char *proof_buf,uint32_t proof_lkey,
                                     struct ibv_sge *sg,struct ibv_send_wr *wr)
{
 sg->addr=(uintptr_t)proof_buf;
 sg->length=read_len;
 sg->lkey=proof_lkey;
 wr->wr_id=NPR_NW_TAG|NPR_NW_PROOF|batch_id;
 wr->next=NULL;
 wr->sg_list=sg;
 wr->num_sge=1;
 wr->opcode=IBV_WR_RDMA_READ;
 wr->send_flags=IBV_SEND_SIGNALED;
 wr->wr.rdma.remote_addr=remote_addr;
 wr->wr.rdma.rkey=proof_rkey;
}

static int nw_closed(struct npr_none_write_qp *q,struct npr_none_write_batch *b,int rc)
{
 q->open=NULL;
 if(rc){b->issue_error=rc;b->failed=1;
  b->error=(struct ibv_wc){.status=IBV_WC_GENERAL_ERR,.qp_num=q->number,.opcode=IBV_WC_RDMA_WRITE};
 }else b->posted=1;
 npr_stat_inc(NPR_STAT_BATCH_CLOSE);
 npr_stat_inc(q->slots[b->last&q->mask].flags&IBV_SEND_SIGNALED?NPR_STAT_BATCH_COVER_APP:NPR_STAT_BATCH_COVER_AUX);
 return rc;
}
static int nw_close(struct npr_none_write_qp *q)
{
 struct npr_none_write_batch *b=q->open;
 if(!b)return 0;
 uint32_t read_len=(uint32_t)(b->end-b->base);
 struct npr_none_write_proof_pool *pool=NULL;
 size_t off=0,alloc_len=0,saved_head=0,saved_tail=0;
 unsigned saved_wrapped=0;
 int rc=nw_ring_alloc(q,read_len,&pool,&off,&alloc_len,&saved_head,&saved_tail,&saved_wrapped);
 if(rc)return nw_closed(q,b,rc);
 struct ibv_sge sg;
 struct ibv_send_wr wr,*bad=NULL;
 nw_build_proof_wr(b->id,b->base,read_len,b->proof_rkey,
                   pool->base+off,pool->mr->lkey,&sg,&wr);
 rc=q->ce->real_post_send(q->qp,&wr,&bad);
 if(rc){
  nw_ring_abort(pool,saved_head,saved_tail,saved_wrapped);
 }else{
  b->pool=pool;b->proof=pool->base+off;b->proof_mr=pool->mr;
  b->proof_off=(uint32_t)off;b->proof_alloc=(uint32_t)alloc_len;b->read_len=read_len;
 }
 return nw_closed(q,b,rc);
}
static struct npr_none_write_batch *nw_batch_for(struct npr_none_write_qp *q,uint64_t sequence)
{
 for(uint64_t n=q->batch_retired;n<q->batch_producer;n++){
  struct npr_none_write_batch *b=&q->batches[n&q->mask];
  if(b->used&&sequence>=b->first&&sequence<=b->last)return b;
 }
 return NULL;
}
static void nw_retire_batch(struct npr_none_write_qp *q,struct npr_none_write_batch *b)
{
 for(uint64_t n=b->first;n<=b->last;n++){
  unsigned idx=(unsigned)(n&q->mask);
  q->slots[idx].flags|=NPR_NW_DONE;
  if(__builtin_expect(q->exts && q->exts[idx]!=NULL,0)){
   free(q->exts[idx]);
   q->exts[idx]=NULL;
  }
 }
 b->used=0;
 while(q->retired<q->producer&&(q->slots[q->retired&q->mask].flags&NPR_NW_DONE)){
  q->retired++;assert(nw_live);nw_live--;
 }
 while(q->batch_retired<q->batch_producer&&!q->batches[q->batch_retired&q->mask].used)
  q->batch_retired++;
 nw_ring_release(q,b);
}
static __attribute__((noinline)) struct npr_none_write_ext *nw_ext_build(const struct ibv_send_wr *wr)
{
 struct npr_none_write_ext *ext=calloc(1,sizeof(*ext));
 if(!ext)return NULL;
 ext->num_sge=(uint32_t)wr->num_sge;
 for(int i=0;i<wr->num_sge;i++){
  ext->sge[i].addr=wr->sg_list[i].addr;
  ext->sge[i].length=wr->sg_list[i].length;
  ext->sge[i].lkey=wr->sg_list[i].lkey;
 }
 return ext;
}
#if SYMRDMA_STRONG_VERIFY
static __attribute__((noinline)) int nw_shadow_reserve(struct npr_none_write_batch *b,uint32_t need)
{
 if(b->shadow && b->shadow_cap>=need)return 0;
 uint32_t cap=b->shadow_cap?b->shadow_cap:SYMRDMA_PAGE_SIZE;
 while(cap<need){
  if(cap>=NPRDMA_BATCH_SPAN){cap=NPRDMA_BATCH_SPAN;break;}
  cap*=2;
 }
 if(cap<need)return ENOMEM;
 char *buf=realloc(b->shadow,cap);
 if(!buf)return ENOMEM;
 b->shadow=buf;b->shadow_cap=cap;
 return 0;
}
static __attribute__((noinline)) void nw_shadow_write(
 struct npr_none_write_batch *b,uint64_t old_base,uint64_t old_end,
 uint64_t new_base,const struct ibv_send_wr *wr)
{
 if(old_end>old_base && new_base<old_base){
  size_t shift=(size_t)(old_base-new_base);
  memmove(b->shadow+shift,b->shadow,(size_t)(old_end-old_base));
 }
 char *dst=b->shadow+(wr->wr.rdma.remote_addr-new_base);
 for(int i=0;i<wr->num_sge;i++){
  if(!wr->sg_list[i].length)continue;
  memcpy(dst,(const void *)(uintptr_t)wr->sg_list[i].addr,wr->sg_list[i].length);
  dst+=wr->sg_list[i].length;
 }
}
#endif
static __attribute__((noinline)) int nw_tier1_inline_multi(
 uint32_t rkey,uint64_t remote_addr,uint32_t len,
 const struct npr_none_write_ext *ext)
{
 uint8_t tmp[SIR_INLINE_MAX];
 uint32_t off=0;
 for(uint32_t j=0;j<ext->num_sge;j++){
  uint32_t slen=ext->sge[j].length;
  if(!slen)continue;
  memcpy(tmp+off,(const void *)(uintptr_t)ext->sge[j].addr,slen);
  off+=slen;
 }
 return sir_remote_repair(rkey,remote_addr,SIR_F_WRITE,len,tmp);
}
static __attribute__((noinline)) int nw_finish_tier1_inline(
 struct npr_none_write_qp *q,struct npr_cq_entry *cq,
 struct npr_none_write_batch *b)
{
 int imax=sir_inline_max();
 if(!cq->callback_output||imax<=0||!sir_direct_repair_ready())
  return 0;
#if SYMRDMA_TEST_INJECT
 if(npr_fault_repair_fail()||npr_fault_repair_gate_state())
  return 0;
#endif
 unsigned need_wc=0;
 for(uint64_t n=b->first+b->finish_index;n<=b->last;n++){
  unsigned idx=(unsigned)(n&q->mask);
  const struct npr_none_write_slot *s=&q->slots[idx];
  if(!s->len||s->len>(uint32_t)imax||!npr_page_fits(s->remote_addr,s->len))
   return 0;
  if((s->flags&NPR_NW_MULTI_SGE)&&(!q->exts||!q->exts[idx]))
   return 0;
  if(s->flags&IBV_SEND_SIGNALED)
   need_wc++;
 }
 if(cq->callback_output->delivered+need_wc>cq->callback_output->capacity)
  return 0;
 for(uint64_t n=b->first+b->finish_index;n<=b->last;n++){
  unsigned idx=(unsigned)(n&q->mask);
  const struct npr_none_write_slot *s=&q->slots[idx];
  int rc=!(s->flags&NPR_NW_MULTI_SGE)
   ? sir_remote_repair(s->rkey,s->remote_addr,SIR_F_WRITE,s->len,(void *)(uintptr_t)s->local_addr)
   : nw_tier1_inline_multi(s->rkey,s->remote_addr,s->len,q->exts[idx]);
  if(SYMRDMA_ORDERING||rc||(s->flags&IBV_SEND_SIGNALED)){
   struct ibv_wc wc={
    .wr_id=s->wr_id,.qp_num=q->number,
    .opcode=IBV_WC_RDMA_WRITE,
    .status=rc?IBV_WC_GENERAL_ERR:IBV_WC_SUCCESS,
   };
   if(npr_none_publish_wc(cq,&wc))
    return -ENOMEM;
  }
  b->finish_index++;
 }
 nw_retire_batch(q,b);
 return 1;
}
static __attribute__((noinline)) int nw_finish_dp_repair(
 struct npr_none_write_qp *q,struct npr_cq_entry *cq,
 struct npr_none_write_batch *b)
{
 for(uint64_t n=b->first+b->finish_index;n<=b->last;n++){
  unsigned idx=(unsigned)(n&q->mask);
  const struct npr_none_write_slot *s=&q->slots[idx];
  struct npr_sge one={.addr=s->local_addr,.length=s->len,.lkey=s->lkey};
  const struct npr_sge *sges=&one;
  uint32_t num_sge=1u;
  if(s->flags&NPR_NW_MULTI_SGE){
   if(!q->exts||!q->exts[idx]) return -EINVAL;
   sges=q->exts[idx]->sge;
   num_sge=q->exts[idx]->num_sge;
  }
  int rc=npr_dp_repair_sync(q->ce,q->qp,cq,s->wr_id,!!(s->flags&IBV_SEND_SIGNALED),
                            0,!!(s->flags&IBV_SEND_INLINE),
                            s->rkey,s->remote_addr,s->len,sges,num_sge);
  if(rc!=NPR_DP_DEFERRED && (SYMRDMA_ORDERING||rc||(s->flags&IBV_SEND_SIGNALED))){
   struct ibv_wc wc={
    .wr_id=s->wr_id,.qp_num=q->number,
    .opcode=IBV_WC_RDMA_WRITE,
    .status=rc?IBV_WC_GENERAL_ERR:IBV_WC_SUCCESS,
   };
   if(npr_none_publish_wc(cq,&wc)){
    if(npr_dp_defer_wc(q->ce,q->qp,cq,&wc))
     return -ENOMEM;
   }
  }
  b->finish_index++;
 }
 nw_retire_batch(q,b);
 return 1;
}
static __attribute__((noinline)) int nw_finish_fault(
 struct npr_none_write_qp *q,struct npr_cq_entry *cq,
 struct npr_none_write_batch *b)
{
 int t1 = nw_finish_tier1_inline(q, cq, b);
 if (t1 < 0) { errno = -t1; return -1; }
 if (t1) return 0;
 int dp = nw_finish_dp_repair(q, cq, b);
 if (dp < 0) { errno = -dp; return -1; }
 return 0;
}
static int nw_finish(struct npr_none_write_qp *q,struct npr_cq_entry *cq,
                      struct npr_none_write_batch *b)
{
 if(!b->used || !b->app_done || (!b->proof_done&&!b->issue_error))return 0;
 if(b->issue_error && !(q->slots[b->last&q->mask].flags&IBV_SEND_SIGNALED))return 0;
 int fault=0;
 if(!b->failed){
#if SYMRDMA_STRONG_VERIFY
  for (uint64_t n=b->first; n<=b->last && !fault; n++) {
   const struct npr_none_write_slot *s=&q->slots[n&q->mask];
   uint64_t rel=s->remote_addr-b->base;
   const char *rb=b->proof+rel;
   fault=sentinel_is_hit(rb,s->len,s->remote_addr) ||
         memcmp(rb,b->shadow+rel,s->len)!=0;
  }
#else
  if (b->single_page_aligned) {
   uint64_t page=b->base & ~(uint64_t)(SYMRDMA_PAGE_SIZE-1);
   uint64_t bits=b->coverage;
   while(bits){
    unsigned bit=__builtin_ctzll(bits);bits&=bits-1;
    uint64_t addr=page+(uint64_t)bit*64u;
    if(sentinel_is_hit(b->proof+(addr-b->base),64,addr)){fault=1;break;}
   }
  } else {
   /* Cross-page or unaligned merged span may contain untouched gaps. Only
    * inspect each application WR's exact [remote_addr, len) sub-range. */
   for (uint64_t n=b->first; n<=b->last && !fault; n++) {
    const struct npr_none_write_slot *s=&q->slots[n&q->mask];
    fault=sentinel_is_hit(b->proof+(s->remote_addr-b->base),s->len,s->remote_addr);
   }
  }
#endif
 }
 if(__builtin_expect(fault,0))
  return nw_finish_fault(q,cq,b);
 for(uint64_t n=b->first+b->finish_index;n<=b->last;n++){
  struct npr_none_write_slot *s=&q->slots[n&q->mask];
  if(!(s->flags&NPR_NW_ERROR) && (SYMRDMA_ORDERING||(s->flags&IBV_SEND_SIGNALED)||b->failed)){
   struct ibv_wc wc=b->failed?b->error:(struct ibv_wc){.status=IBV_WC_SUCCESS,.qp_num=q->number};
   wc.wr_id=s->wr_id;wc.opcode=IBV_WC_RDMA_WRITE;
   if(npr_none_publish_wc(cq,&wc))return -1;
  }
  b->finish_index++;
 }
 nw_retire_batch(q,b);return 0;
}
int npr_none_write_resume(struct npr_ctx_entry *ce,struct npr_cq_entry *cq)
{
 if(!nw_live)return 0;
 for(struct npr_none_write_qp *q=nw_qps;q;q=q->next){
  if(q->ce!=ce||q->cq!=cq->cq)continue;
  if(q->retry_native){
   struct ibv_wc retry=q->retry_wc;q->retry_native=0;
   int rc=npr_none_write_wc(ce,cq,&retry);
   if(rc<0)return rc;
  }
  for(uint64_t n=q->batch_retired;n<q->batch_producer;n++){
   struct npr_none_write_batch *b=&q->batches[n&q->mask];
   if(b->used&&b->issue_error&&!(q->slots[b->last&q->mask].flags&IBV_SEND_SIGNALED))return -EIO;
   if(nw_finish(q,cq,b))return -(errno?errno:ENOMEM);
  }
 }
 return 0;
}
int npr_none_write_wc(struct npr_ctx_entry *ce,struct npr_cq_entry *cq,const struct ibv_wc *wc)
{
 if(!(wc->wr_id&NPR_NW_TAG) || (wc->wr_id&(UINT64_C(1)<<63)))return 0;
 struct npr_none_write_qp *q=nw_memo;
 if(!q||q->ce!=ce||q->cq!=cq->cq||q->number!=wc->qp_num)
  for(q=nw_qps;q;q=q->next)if(q->ce==ce&&q->cq==cq->cq&&q->number==wc->qp_num)break;
 if(!q)return 0;
 nw_memo=q;uint64_t seq=wc->wr_id&NPR_NW_SEQ;
 struct npr_none_write_batch *b;
 if(wc->wr_id&NPR_NW_PROOF){
  b=&q->batches[seq&q->mask];if(!b->used||b->id!=seq)return 1;
  b->proof_done=1;
  if(wc->status!=IBV_WC_SUCCESS){b->failed=1;b->error=*wc;}
 }else{
  if(seq<q->retired||seq>=q->producer)return 1;
  b=nw_batch_for(q,seq);if(!b)return 1;
  struct npr_none_write_slot *s=&q->slots[seq&q->mask];
  if(s->flags&IBV_SEND_SIGNALED)b->app_done=1;
  if(wc->status!=IBV_WC_SUCCESS){
   struct ibv_wc error=*wc;error.wr_id=s->wr_id;error.opcode=IBV_WC_RDMA_WRITE;
   if(npr_none_publish_wc(cq,&error)){
    q->retry_wc=*wc;q->retry_native=1;errno=ENOMEM;return -ENOMEM;
   }
   q->disabled=1;
   s->flags|=NPR_NW_ERROR;
   if(!b->failed){b->failed=1;b->error=*wc;}
  }
 }
 if(nw_finish(q,cq,b))return -(errno?errno:ENOMEM);
 return 1;
}
static int npr_none_write_flush(struct npr_ctx_entry *ce,struct npr_cq_entry *cq,
                          int foreground,struct ibv_qp *covered_app_qp)
{
 if(!nw_live)return 0;
 int posted=0;
 for(struct npr_none_write_qp *q=nw_qps;q;q=q->next){
  if(q->ce!=ce||q->cq!=cq->cq||!q->open)continue;
  if(foreground&&(q->qp==covered_app_qp||(cq->callback_output&&cq->callback_output->delivered)))continue;
  /* A pending application batch will return credit before its suffix needs
   * a standalone proof. This keeps Q100 at one proof per 100 writes. */
  if(q->open->id>q->batch_retired)continue;
  if(nw_close(q)){errno=EIO;return -1;}posted++;
 }
 return posted;
}
int npr_none_write_anchor(struct ibv_qp *qp)
{
 if(!nw_live)return 0;
 struct npr_none_write_qp *q=nw_find(qp);
 return q && !q->disabled ? nw_close(q) : 0;
}
static __attribute__((noinline)) int nw_submit_disabled(
 struct npr_ctx_entry *ce, struct npr_none_write_qp *q, struct ibv_qp *qp,
 struct ibv_send_wr *wr, struct ibv_send_wr **bad_wr)
{
 if (q->producer - q->retired >= q->cap) {
  int rc = nw_grow(q);
  if (rc) return -rc;
 }
 struct npr_none_write_batch *b = &q->batches[q->batch_producer & q->mask];
 if (b->used) {
  int rc = nw_grow(q);
  if (rc) return -rc;
  b = &q->batches[q->batch_producer & q->mask];
 }
 uint64_t seq = q->producer;
 unsigned sidx = (unsigned)(seq & q->mask);
 struct npr_none_write_slot *s = &q->slots[sidx];
 *s = (struct npr_none_write_slot){
  .wr_id = wr->wr_id, .remote_addr = wr->wr.rdma.remote_addr,
  .rkey = wr->wr.rdma.rkey,
  .flags = (wr->send_flags & ~NPR_ORDER_HINT_MASK) | IBV_SEND_SIGNALED,
 };
 uint64_t id = wr->wr_id;
 unsigned original_flags = wr->send_flags;
 struct ibv_send_wr *next = wr->next, *bad = NULL;
 wr->wr_id = NPR_NW_TAG | seq;
 wr->next = NULL;
 wr->send_flags &= ~NPR_ORDER_HINT_MASK;
 int rc = ce->real_post_send(qp, wr, &bad);
 int saved = errno;
 wr->wr_id = id;
 wr->next = next;
 wr->send_flags = original_flags;
 errno = saved;
 if (rc) {
  if (bad_wr) *bad_wr = wr;
  return -rc;
 }
#if SYMRDMA_STRONG_VERIFY
 char *sh = b->shadow;
 uint32_t sh_cap = b->shadow_cap;
#endif
 *b = (struct npr_none_write_batch){
  .id = q->batch_producer, .first = seq, .last = seq,
  .rkey = s->rkey, .used = 1, .posted = 1, .proof_done = 1, .app_done = 0,
 };
#if SYMRDMA_STRONG_VERIFY
 b->shadow = sh;
 b->shadow_cap = sh_cap;
#endif
 q->batch_producer++;
 q->producer++;
 nw_live++;
 return 1;
}

int npr_none_write_submit_owner(struct npr_ctx_entry *ce,struct ibv_qp *qp,
                                struct ibv_send_wr *wr,struct ibv_send_wr **bad_wr)
{
 int inlined=!!(wr->send_flags&IBV_SEND_INLINE);
 if(__builtin_expect(wr->opcode!=IBV_WR_RDMA_WRITE||qp->qp_type!=IBV_QPT_RC||
    wr->num_sge<=0||wr->num_sge>NPR_OP_MAX_SGE||!wr->sg_list||
    (inlined&&sir_inline_max()<=0),0))return 0;
 unsigned length=wr->sg_list[0].length;
 if(__builtin_expect(wr->num_sge>1,0)){
  for(int i=1;i<wr->num_sge;i++)
   if(__builtin_add_overflow(length,wr->sg_list[i].length,&length))return 0;
 }
 uint64_t remote_addr=wr->wr.rdma.remote_addr;
 unsigned offset=(unsigned)(remote_addr & (SYMRDMA_PAGE_SIZE-1));
 if(__builtin_expect(inlined,0)){
  if(length>NPR_NW_INLINE_SLOT)return -EINVAL;
  if(length>(unsigned)sir_inline_max())return 0;
 }
 if(__builtin_expect(!length || length>=SYMRDMA_VERSION_MIN,0))return 0;
 struct npr_none_write_qp *q=nw_find(qp);
 if(__builtin_expect(!q,0))return 0;
 if(__builtin_expect(q->disabled,0))
  return nw_submit_disabled(ce,q,qp,wr,bad_wr);
 int pre=inlined?NPR_NONE_READ_RESIDENT:npr_none_read_precheck(wr);
 if(__builtin_expect(pre==NPR_NONE_READ_FALLBACK,0))return 0;
 if(__builtin_expect(pre<0,0))return pre;
 int rc=nw_binding(q,wr->wr.rdma.rkey);
 if(__builtin_expect(rc,0))return rc==EOPNOTSUPP?-EINVAL:0;
 {
  int orc=npr_dp_order_submit_begin(ce,qp,wr,NULL);
  if(__builtin_expect(orc!=0,0))return orc;
 }
 if(__builtin_expect(remote_addr<q->binding.addr ||
    remote_addr-q->binding.addr>q->binding.len ||
    length>q->binding.len-(remote_addr-q->binding.addr),0))return 0;
 if(__builtin_expect(!q->proof_mr,0)){rc=npr_none_write_prepare(ce,qp);if(rc)return -rc;}
 if(wr->send_flags & IBV_SEND_SIGNALED){
  rc=pre==NPR_NONE_READ_ABSENT ? npr_none_anchor_tails(qp) : npr_none_ring_anchor(qp);
  if(rc)return -rc;
 }
 unsigned flags=(wr->send_flags&~NPR_ORDER_HINT_MASK)|(q->sig_all?IBV_SEND_SIGNALED:0);
 if(__builtin_expect(q->producer==1,0)){
  for(struct npr_cq_entry *gate=ce->cqs;gate;gate=gate->next)
   if(gate->cq==q->cq){gate->none_version_general=1;break;}
 }
 int multi_sge=!inlined && wr->num_sge>1;
 if(__builtin_expect(pre==NPR_NONE_READ_ABSENT,0)){
  struct npr_none_write_slot slot={wr->wr_id,wr->sg_list[0].addr,remote_addr,
                                  length,wr->sg_list[0].lkey,wr->wr.rdma.rkey,
                                  flags|(multi_sge?NPR_NW_MULTI_SGE:0)};
  struct npr_none_write_ext ext_local;
  const struct npr_none_write_ext *ext_ptr=NULL;
  if(multi_sge){
   ext_local.num_sge=(uint32_t)wr->num_sge;
   for(int i=0;i<wr->num_sge;i++){
    ext_local.sge[i].addr=wr->sg_list[i].addr;
    ext_local.sge[i].length=wr->sg_list[i].length;
    ext_local.sge[i].lkey=wr->sg_list[i].lkey;
   }
   ext_ptr=&ext_local;
  }
  struct npr_cq_entry *cq=npr_cq_get(ce,q->cq);if(!cq)return -ENOMEM;
  if(q->producer==q->retired&&sir_inline_max()>0&&
     length<=(uint32_t)sir_inline_max()&&npr_page_fits(remote_addr,length)&&
     sir_direct_repair_ready()
#if SYMRDMA_TEST_INJECT
     &&!npr_fault_repair_fail()&&!npr_fault_repair_gate_state()
#endif
  ){
   int t1rc=!multi_sge
    ? sir_remote_repair(wr->wr.rdma.rkey,remote_addr,SIR_F_WRITE,length,(void *)(uintptr_t)wr->sg_list[0].addr)
    : nw_tier1_inline_multi(wr->wr.rdma.rkey,remote_addr,length,ext_ptr);
   if(!t1rc){
    if(SYMRDMA_ORDERING || (flags&IBV_SEND_SIGNALED)){
     struct ibv_wc wc={
      .wr_id=wr->wr_id,.qp_num=q->number,
      .opcode=IBV_WC_RDMA_WRITE,.status=IBV_WC_SUCCESS,
     };
     if(npr_none_publish_wc(cq,&wc))return -ENOMEM;
    }
    npr_stat_inc(NPR_STAT_TAKEN_WRITE);return 1;
   }
  }
  struct npr_sge one_sge = {
   .addr = slot.local_addr, .length = slot.len, .lkey = slot.lkey,
  };
  rc = npr_dp_repair_and_publish(
   ce, qp, cq, NULL, slot.wr_id, q->number,
   !!(slot.flags & IBV_SEND_SIGNALED), 0, !!(slot.flags & IBV_SEND_INLINE),
   slot.rkey, slot.remote_addr, slot.len,
   ext_ptr ? ext_ptr->sge : &one_sge, ext_ptr ? ext_ptr->num_sge : 1u);
  if(rc)return -(rc>0?rc:-rc);
  npr_stat_inc(NPR_STAT_TAKEN_WRITE);return 1;
 }
 if(__builtin_expect(q->producer-q->retired>=q->cap,0)){rc=nw_grow(q);if(rc)return -rc;}

 uint64_t remote_end=remote_addr+length;
 uint64_t page=remote_addr & ~(uint64_t)(SYMRDMA_PAGE_SIZE-1);
 int spa=(length<=SYMRDMA_PAGE_SIZE-offset) && (((offset|length)&63u)==0);
 uint64_t coverage=0;
 if(spa){
  unsigned first_cl=offset>>6, last_cl=(offset+length-1u)>>6;
  coverage=(UINT64_MAX >> (63u-(last_cl-first_cl))) << first_cl;
 }

 /* Check whether this WR can merge into the currently open batch (same rkey
  * and merged hull <= NPRDMA_BATCH_SPAN). Otherwise close the open batch. */
 if(q->open){
  struct npr_none_write_batch *ob=q->open;
  uint64_t cand_base=remote_addr<ob->base?remote_addr:ob->base;
  uint64_t cand_end=remote_end>ob->end?remote_end:ob->end;
  if(ob->rkey!=wr->wr.rdma.rkey || cand_end-cand_base>NPRDMA_BATCH_SPAN){
   rc=nw_close(q);if(rc)return -rc;
  }
 }
 struct npr_none_write_batch *b=q->open;
 if(!b){
  b=&q->batches[q->batch_producer&q->mask];
  if(__builtin_expect(b->used,0)){
   rc=nw_grow(q);if(rc)return -rc;
   b=&q->batches[q->batch_producer&q->mask];
  }
 }
 uint64_t old_base=q->open?b->base:remote_addr;
#if SYMRDMA_STRONG_VERIFY
 uint64_t old_end=q->open?b->end:remote_addr;
#endif
 uint64_t new_base=q->open?(remote_addr<b->base?remote_addr:b->base):remote_addr;
 uint64_t new_end=q->open?(remote_end>b->end?remote_end:b->end):remote_end;
 uint32_t new_span=(uint32_t)(new_end-new_base);

#if SYMRDMA_STRONG_VERIFY
 rc=nw_shadow_reserve(b,new_span);
 if(rc)return -rc;
#endif
 struct npr_none_write_ext *ext=NULL;
 if(__builtin_expect(multi_sge,0)){
  if(!q->exts){
   q->exts=calloc(q->cap,sizeof(*q->exts));
   if(!q->exts)return -ENOMEM;
  }
  ext=nw_ext_build(wr);
  if(!ext)return -ENOMEM;
 }

 uint64_t seq=q->producer;
 unsigned sidx=(unsigned)(seq&q->mask);
 struct npr_none_write_slot *s=&q->slots[sidx];
 *s=(struct npr_none_write_slot){wr->wr_id,wr->sg_list[0].addr,remote_addr,
                                length,wr->sg_list[0].lkey,wr->wr.rdma.rkey,
                                flags|(multi_sge?NPR_NW_MULTI_SGE:0)};
 if(__builtin_expect(inlined,0)){
  struct npr_none_write_proof_pool *ipool=q->proof_pools;
  if(!ipool->inline_bytes){
   size_t ibytes=(size_t)q->cap*NPR_NW_INLINE_SLOT;
   ipool->inline_bytes=malloc(ibytes);
   if(!ipool->inline_bytes){free(ext);return -ENOMEM;}
   memset(ipool->inline_bytes,0,ibytes);
  }
  char *dst=ipool->inline_bytes+(size_t)sidx*NPR_NW_INLINE_SLOT;
  s->local_addr=(uintptr_t)dst;
  for(int i=0;i<wr->num_sge;i++){
   if(!wr->sg_list[i].length)continue;
   memcpy(dst,(const void *)(uintptr_t)wr->sg_list[i].addr,wr->sg_list[i].length);
   dst+=wr->sg_list[i].length;
  }
 }

 struct ibv_sge proof_sge;
 struct ibv_send_wr proof_wr,*bad=NULL,*next=wr->next;
 int anchor=!!(flags&IBV_SEND_SIGNALED);
 struct npr_none_write_proof_pool *ppool=NULL;
 size_t poff=0,palloc=0,saved_head=0,saved_tail=0;
 unsigned saved_wrapped=0;
 uint64_t batch_id=q->open?b->id:q->batch_producer;
 uint32_t proof_rkey=q->open?b->proof_rkey:q->binding.data_rkey;
 if(anchor){
  rc=nw_ring_alloc(q,new_span,&ppool,&poff,&palloc,&saved_head,&saved_tail,&saved_wrapped);
  if(rc){free(ext);return -rc;}
  nw_build_proof_wr(batch_id,new_base,new_span,proof_rkey,
                    ppool->base+poff,ppool->mr->lkey,&proof_sge,&proof_wr);
 }
 uint64_t id=wr->wr_id;unsigned original_flags=wr->send_flags;
 wr->wr_id=NPR_NW_TAG|seq;wr->next=anchor?&proof_wr:NULL;
 wr->send_flags&=~NPR_ORDER_HINT_MASK;
 wr->wr.rdma.rkey=npr_public_write_rkey(&q->binding,s->rkey);
 rc=ce->real_post_send(qp,wr,&bad);
 int saved=errno;
 wr->wr.rdma.rkey=s->rkey;wr->wr_id=id;wr->next=next;wr->send_flags=original_flags;
 errno=saved;
 if(__builtin_expect(rc&&(!anchor||bad!=&proof_wr),0)){
  if(anchor)nw_ring_abort(ppool,saved_head,saved_tail,saved_wrapped);
  free(ext);
  if(bad_wr)*bad_wr=wr;
  return -rc;
 }
 if(__builtin_expect(ext!=NULL,0))
  q->exts[sidx]=ext;
 if(!q->open){
  /* Initialize only live fields; b->error (48 B) is read only when b->failed
   * is set, and proof fields are overwritten below on the anchor fast path. */
  b->id=batch_id;b->first=seq;b->base=new_base;b->end=new_end;
  b->coverage=coverage;b->rkey=s->rkey;b->proof_rkey=proof_rkey;
  b->used=1;b->posted=0;b->proof_done=0;b->failed=0;
  b->single_page_aligned=(unsigned)spa;
  b->issue_error=0;b->finish_index=0;
  if(!anchor || rc){
   b->pool=NULL;b->proof=NULL;b->proof_mr=NULL;
   b->read_len=0;b->proof_off=0;b->proof_alloc=0;
  }
  q->batch_producer++;q->open=b;
  npr_stat_inc(NPR_STAT_BATCH_OPEN);
 }else{
  b->base=new_base;b->end=new_end;
  if(b->single_page_aligned && spa &&
     (old_base & ~(uint64_t)(SYMRDMA_PAGE_SIZE-1))==page){
   b->coverage|=coverage;
  }else{
   b->single_page_aligned=0;b->coverage=0;
  }
 }
#if SYMRDMA_STRONG_VERIFY
 nw_shadow_write(b,old_base,old_end,new_base,wr);
#endif
 b->last=seq;
 b->app_done=!(flags&IBV_SEND_SIGNALED);
 q->producer++;nw_live++;
 if(ce->atomic_post_qp==qp)ce->atomic_tail_dirty=1;
 if(anchor){
  if(rc){
   nw_ring_abort(ppool,saved_head,saved_tail,saved_wrapped);
  }else{
   b->pool=ppool;b->proof=ppool->base+poff;b->proof_mr=ppool->mr;
   b->proof_off=(uint32_t)poff;b->proof_alloc=(uint32_t)palloc;b->read_len=new_span;
  }
  /* WRITE is already accepted: a rejected internal proof is completed as
   * an error after its native anchor, never as a rejected application WR. */
  (void)nw_closed(q,b,rc);npr_stat_inc(NPR_STAT_TAKEN_WRITE);
 }else npr_stat_inc(NPR_STAT_BATCH_OPS);
 npr_stat_add(NPR_STAT_BATCH_BYTES,length);
 return 1;
}
