/* SPDX-License-Identifier: GPL-2.0 */
/* Version-checked READ/WRITE datapath (>= SYMRDMA_VERSION_MIN): independent
 * per-QP operation slots. Registered blocks stay stable during DMA and grow
 * on demand, never throttling native posting while older ops are pending. */
#include "verbs/qp_conn.h"
#define NPR_NV_PROOF 3u
#define NPR_NV_TAG (UINT64_C(1) << 59)
#define NPR_NV_PHASE_SHIFT 57
#define NPR_NV_SEQUENCE ((UINT64_C(1) << NPR_NV_PHASE_SHIFT) - 1)
#define NPR_NV_INDEX_BITS 16
#define NPR_NV_INDEX_MASK ((UINT64_C(1) << NPR_NV_INDEX_BITS) - 1)
#define NPR_NV_V1 0u
#define NPR_NV_DATA 1u
#define NPR_NV_V2 2u
#define NPR_NV_ALL_PHASES ((1u<<NPR_NV_V1)|(1u<<NPR_NV_DATA)|(1u<<NPR_NV_V2))
#define NPR_NV_ARRAY_ENTRIES NPR_DETECT_PAGES_MAX
#define NPR_NV_WORDS (2u * NPR_NV_ARRAY_ENTRIES)
#define NPR_NV_REQUEST_READ 2u /* private x86/GCC is_read bit */
enum nv_cached_verdict { NV_VERDICT_NONE, NV_VERDICT_WC, NV_VERDICT_REPAIR };
struct npr_none_version_pool;
struct npr_none_version_slot {
 struct npr_none_write_slot op;
 struct npr_none_version_pool *pool;
 /* A slot is free, in a WRITE proof prefix, or awaiting output/repair retry.
  * Prefix/retry walkers save next before verification can return the slot. */
 union { struct npr_none_version_slot *free_next,*retry_next,*proof_next; };
 uint16_t index,np,local_np;
 /* On a synchronous post error, phases never queued are also marked done. */
 uint8_t completed;
 union {
  struct {
   unsigned active:1,is_read:1,proof_linked:1,proof_signaled:1;
   unsigned error_rank:3,cached_verdict:2,post_failed:1;
  };
  unsigned request_flags;
 };
};
_Static_assert(sizeof(unsigned)==4, "version request flags use a 32-bit word");
_Static_assert(NPR_NV_ARRAY_ENTRIES<=UINT16_MAX, "version page count fits slot");
_Static_assert(NPR_NV_INDEX_MASK==UINT16_MAX, "slot index covers full pool");
_Static_assert(sizeof(struct npr_none_version_slot)==72, "compact version slot");
_Static_assert(offsetof(struct npr_none_version_slot,request_flags)==64, "compact flags offset");
_Static_assert(sizeof(struct npr_none_version_slot)%_Alignof(struct ibv_wc)==0,
               "cold WC column remains naturally aligned");
/* A WR already owns a unique slot. Its index selects the block in each
 * class, including when other sizes remain in flight on the same QP. */
static const unsigned nv_snapshot_width[] = {2, 4, 16, 64, 256, NPR_NV_ARRAY_ENTRIES};
#define NV_SNAPSHOT_CLASSES (sizeof(nv_snapshot_width) / sizeof(nv_snapshot_width[0]))
/* Out-of-line side table allocated lazily only for multi-SGE Tier 3 WRs so
 * the hot single-SGE slot remains strictly 72 bytes. */
struct npr_none_version_ext {
 uint32_t num_sge;
 struct npr_sge sge[NPR_OP_MAX_SGE];
 uint16_t sge_np[NPR_OP_MAX_SGE];
 uint16_t total_local_np;
 uint32_t local_v1[];
};
struct npr_none_version_pool {
 struct npr_none_version_pool *next;
 struct npr_none_version_qp *owner;
 uint64_t id;
 unsigned count;
 struct npr_none_version_slot *slots;
 struct npr_none_version_ext **exts; /* lazy multi-SGE side table */
 /* Full native errors are cold: no normal post or successful CQE touches them. */
 struct ibv_wc *errors;
 uint32_t *versions,*local;
 uint32_t *snapshot[NV_SNAPSHOT_CLASSES];
 struct ibv_mr *mr;
 /* One application owner. post_send consumes these descriptors synchronously;
  * only their registered DMA destinations must survive until completion. */
 struct ibv_send_wr first_wr, last_wr;
 struct ibv_sge first_sge, last_sge;
};
/* One MR contains both disjoint layouts. A single-page operation uses
 * two adjacent words; multi-page operations retain their full arrays. */
static size_t nv_version_pool_bytes(unsigned count)
{return (size_t)count*(NPR_NV_WORDS+2u)*sizeof(uint32_t);}
static inline uint32_t *nv_version_address(struct npr_none_version_pool *p,
                                          unsigned index,unsigned np,unsigned phase)
{
 if(np==1)return p->versions+(size_t)index*2u+(phase==NPR_NV_V2);
 return p->versions+(size_t)p->count*2u+(size_t)index*NPR_NV_WORDS+
        (phase==NPR_NV_V2?NPR_NV_ARRAY_ENTRIES:0);
}
struct npr_none_version_qp {
 struct npr_none_version_qp *next;
 struct npr_ctx_entry *ce;
 struct ibv_qp *qp;
 struct ibv_cq *cq;
 uint32_t number;
 unsigned block_slots,sig_all,allocated;
 struct npr_none_version_pool *pools;
 struct npr_none_version_slot *free_slots,*retry_slots,*proof_head,*proof_tail;
 unsigned proof_anchors;
 uint32_t bind_key;
 struct sir_export binding;
};
static struct npr_none_version_qp *nv_qps,*nv_memo;
static struct npr_none_version_pool **nv_pool_map;
static size_t nv_pool_map_cap;
static uint64_t nv_next_pool_id=1;
static unsigned nv_pending;
static struct npr_none_version_qp *nv_find(struct ibv_qp *qp)
{
 if(nv_memo&&nv_memo->qp==qp)return nv_memo;
 for(struct npr_none_version_qp *q=nv_qps;q;q=q->next)
  if(q->qp==qp){nv_memo=q;return q;}
 return NULL;
}
/* The pool/index are stable; this is the unchanged wire identity, not a
 * generation. No cached token or decode-time equality check is necessary. */
static inline uint64_t nv_slot_token(const struct npr_none_version_slot *s)
{return (s->pool->id<<NPR_NV_INDEX_BITS)|s->index;}
static unsigned nv_block_size(struct ibv_qp *qp,unsigned fallback)
{
 unsigned native=npr_qp_native_depth(qp);
 if(!native)native=fallback?fallback*3:192;
 if(native<64)native=64;
 if(native>NPR_NV_INDEX_MASK+1)native=NPR_NV_INDEX_MASK+1;
 return native;
}
int npr_none_version_qp_create(struct npr_ctx_entry *ce,struct ibv_qp *qp,unsigned depth,int sig_all)
{
 struct npr_none_version_qp *q=nv_find(qp);
 if(q){
  if(sig_all>=0)q->sig_all=!!sig_all;
  if(depth)q->block_slots=nv_block_size(qp,depth);
  return 0;
 }
 q=calloc(1,sizeof(*q));if(!q)return ENOMEM;
 q->ce=ce;q->qp=qp;q->cq=qp->send_cq;q->number=qp->qp_num;
 q->block_slots=nv_block_size(qp,depth);q->sig_all=sig_all>0;
 struct npr_cq_entry *gate=npr_cq_get(ce,q->cq);
 if(gate){
  /* A prior QP may exist despite a failed metadata bind. Creation is cold. */
  for(struct npr_none_version_qp *prior=nv_qps;prior;prior=prior->next)
   if(prior->ce==ce&&prior->cq==q->cq){gate->none_version_general=1;break;}
  /* Small-only QPs can survive a prior version-QP allocation failure.
   * Also classify a same-QP small admission made before metadata existed. */
  for(struct npr_none_read_ring *prior=none_read_rings;prior;prior=prior->next)
   if(prior->ce==ce&&prior->cq==q->cq&&(prior->qp!=qp||prior->producer!=1))
    {gate->none_version_general=1;break;}
  for(struct npr_none_write_qp *prior=nw_qps;prior;prior=prior->next)
   if(prior->ce==ce&&prior->cq==q->cq&&(prior->qp!=qp||prior->producer!=1))
    {gate->none_version_general=1;break;}
  if(!gate->none_version_general)gate->none_version_single=q;
 }
 q->next=nv_qps;nv_qps=q;nv_memo=q;return 0;
}
static unsigned nv_snapshot_class(unsigned pages)
{
 unsigned i = 0;
 while (i + 1 < NV_SNAPSHOT_CLASSES && pages > nv_snapshot_width[i])
  i++;
 return i;
}

static int nv_snapshot_reserve(struct npr_none_version_pool *p, size_t length)
{
 if (length <= SYMRDMA_PAGE_SIZE)
  return 0;
 size_t pages = 1 + (length - 1) / SYMRDMA_PAGE_SIZE;
 unsigned last = nv_snapshot_class(pages > NPR_NV_ARRAY_ENTRIES ? NPR_NV_ARRAY_ENTRIES : (unsigned)pages);
 for (unsigned i = 0; i <= last; i++) {
  if (p->snapshot[i])
   continue;
  size_t bytes = (size_t)p->count * nv_snapshot_width[i] * sizeof(uint32_t);
  uint32_t *area = calloc(1, bytes);
  if (!area)
   return ENOMEM;
  for (size_t off = 0; off < bytes; off += SYMRDMA_PAGE_SIZE)
   ((volatile unsigned char *)area)[off] = 0;
  ((volatile unsigned char *)area)[bytes-1] = 0;
  p->snapshot[i] = area;
 }
 return 0;
}

int npr_none_version_reserve_mr(struct ibv_pd *pd, size_t length)
{
 for (struct npr_none_version_qp *q = nv_qps; q; q = q->next) {
  if (q->qp->pd != pd)
   continue;
  for (struct npr_none_version_pool *p = q->pools; p; p = p->next) {
   int rc = nv_snapshot_reserve(p, length);
   if (rc)
    return rc;
  }
 }
 return 0;
}

static void nv_snapshot_free(struct npr_none_version_pool *p)
{
 for (unsigned i = 0; i < NV_SNAPSHOT_CLASSES; i++)
  free(p->snapshot[i]);
}

static int nv_pool_grow(struct npr_none_version_qp *q)
{
 const unsigned count=q->block_slots;
 const size_t bytes=nv_version_pool_bytes(count);
 struct npr_none_version_pool *p=calloc(1,sizeof(*p));
 if(!p)return ENOMEM;
 p->count=count;p->owner=q;
 p->slots=calloc(count,sizeof(*p->slots)+sizeof(*p->errors));
 if(p->slots)p->errors=(struct ibv_wc *)(p->slots+count);
 p->local=calloc(count,sizeof(*p->local));
 if(!p->slots||!p->local)goto fail;
 if(nv_snapshot_reserve(p,npr_max_snapshot_length(q->qp->pd))){errno=ENOMEM;goto fail;}
 p->versions=mmap(NULL,bytes,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 if(p->versions==MAP_FAILED){p->versions=NULL;goto fail;}
 memset(p->versions,0,bytes);
 /* Single-page READ snapshots are dense: count words, not count maximum
  * arrays. WRITE needs no saved local versions. Multi-page size classes are
  * prepared for the MRs on this PD independently of this dense column. */
 for(size_t off=0;off<(size_t)count*sizeof(*p->local);off+=SYMRDMA_PAGE_SIZE)
  ((volatile unsigned char*)p->local)[off]=0;
 ((volatile unsigned char*)p->local)[(size_t)count*sizeof(*p->local)-1]=0;
 uint64_t id=nv_next_pool_id;
 if(id>(NPR_NV_SEQUENCE>>NPR_NV_INDEX_BITS)){errno=EOVERFLOW;goto fail;}
 if(id>=nv_pool_map_cap){
  size_t cap=nv_pool_map_cap?nv_pool_map_cap:16;
  while(cap<=id){if(cap>SIZE_MAX/2){errno=ENOMEM;goto fail;}cap*=2;}
  if(cap>SIZE_MAX/sizeof(*nv_pool_map)){errno=ENOMEM;goto fail;}
  void *map=realloc(nv_pool_map,cap*sizeof(*nv_pool_map));if(!map)goto fail;
  nv_pool_map=map;
  memset(nv_pool_map+nv_pool_map_cap,0,(cap-nv_pool_map_cap)*sizeof(*nv_pool_map));
  nv_pool_map_cap=cap;
 }
 struct ibv_mr *(*regfn)(struct ibv_pd *,void *,size_t,uint64_t,unsigned)=g_real_reg_mr_iova2;
 if(!regfn)regfn=dlvsym(RTLD_NEXT,"ibv_reg_mr_iova2","IBVERBS_1.8");
 if(!regfn){errno=ENOSYS;goto fail;}
 p->mr=regfn(q->qp->pd,p->versions,bytes,(uintptr_t)p->versions,IBV_ACCESS_LOCAL_WRITE);
 if(!p->mr)goto fail;
 p->id=id;nv_next_pool_id++;nv_pool_map[id]=p;
 p->first_sge.lkey=p->last_sge.lkey=p->mr->lkey;
 p->first_wr.opcode=p->last_wr.opcode=IBV_WR_RDMA_READ;
 p->first_wr.num_sge=p->last_wr.num_sge=1;
 p->first_wr.sg_list=&p->first_sge;
 p->last_wr.sg_list=&p->last_sge;
 p->first_wr.send_flags=p->last_wr.send_flags=IBV_SEND_SIGNALED;
 for(unsigned i=0;i<count;i++){
  struct npr_none_version_slot *s=&p->slots[i];
  s->pool=p;s->index=i;
  s->free_next=q->free_slots;q->free_slots=s;
 }
 p->next=q->pools;q->pools=p;q->allocated+=count;return 0;
fail:;
 int error=errno?errno:ENOMEM;
 if(p->versions)munmap(p->versions,bytes);
 nv_snapshot_free(p);free(p->local);free(p->slots);free(p);return error;
}
int npr_none_version_prepare(struct npr_ctx_entry *ce,struct ibv_qp *qp)
{
 (void)ce;struct npr_none_version_qp *q=nv_find(qp);
 return q&&!q->pools?nv_pool_grow(q):0;
}
/* Lifecycle queries are cold. Scan every stable block here rather than
 * maintaining two duplicate in-flight counters on each post and retire. */
static unsigned nv_active_count(const struct npr_none_version_qp *q)
{
 unsigned active=0;
 for(const struct npr_none_version_pool *p=q->pools;p;p=p->next)
  for(unsigned i=0;i<p->count;i++)active+=p->slots[i].active;
 return active;
}
unsigned npr_none_version_qp_pending(struct ibv_qp *qp)
{struct npr_none_version_qp *q=nv_find(qp);return q?nv_active_count(q):0;}
int npr_none_version_cq_busy(struct ibv_cq *cq)
{
 for(struct npr_none_version_qp *q=nv_qps;q;q=q->next)if(q->cq==cq&&nv_active_count(q))return 1;
 return 0;
}
void npr_none_version_qp_forget(struct ibv_qp *qp,int provider_live)
{
 struct npr_none_version_qp **link=&nv_qps,*q;
 while((q=*link)){
  if(q->qp!=qp){link=&q->next;continue;}
  *link=q->next;if(nv_memo==q)nv_memo=NULL;
  /* Forget can follow provider/context stop. Compare existing metadata only. */
  for(struct npr_cq_entry *gate=q->ce?q->ce->cqs:NULL;gate;gate=gate->next)
   if(gate->cq==q->cq){
    gate->none_version_general=1;
    if(gate->none_version_single==q)gate->none_version_single=NULL;
   }
  for(struct npr_none_version_slot *s=q->retry_slots;s;s=s->retry_next){assert(nv_pending);nv_pending--;}
  while(q->pools){
   struct npr_none_version_pool *p=q->pools;q->pools=p->next;
   nv_pool_map[p->id]=NULL;
   if(provider_live&&p->mr){
    int(*dereg)(struct ibv_mr*)=dlvsym(RTLD_NEXT,"ibv_dereg_mr","IBVERBS_1.1");
    if(dereg)dereg(p->mr);
   }
   munmap(p->versions,nv_version_pool_bytes(p->count));
   if(p->exts){
    for(unsigned i=0;i<p->count;i++)free(p->exts[i]);
    free(p->exts);
   }
   nv_snapshot_free(p);free(p->local);free(p->slots);free(p);
  }
  free(q);
  if(!nv_qps){free(nv_pool_map);nv_pool_map=NULL;nv_pool_map_cap=0;}
  return;
 }
}
/* Saved CPU snapshots are separate from the registered remote-version DMA
 * area. Neither column moves while a slot may still be verified. */
static inline uint32_t *nv_local_address(struct npr_none_version_pool *p,
                                          unsigned index,unsigned pages)
{
 if (pages == 1)
  return p->local + index;
 unsigned i = nv_snapshot_class(pages);
 return p->snapshot[i] ? p->snapshot[i] + (size_t)index * nv_snapshot_width[i] : NULL;
}
static int nv_local_snapshot(struct npr_none_version_slot *s,
                              const struct ibv_sge *sg,unsigned pages)
{
 uint32_t *out = nv_local_address(s->pool, s->index, pages);
 if (!out) {
  /* A foreign or invalid SGE may exceed all registered MRs on this PD. */
  int rc = npr_none_version_snapshot(sg, NULL, pages);
  if (rc == NPR_NONE_READ_NATIVE)
   return NPR_NONE_READ_NATIVE;
  return rc == NPR_NONE_READ_RESIDENT ? NPR_NONE_READ_FALLBACK : rc;
 }
 return npr_none_version_snapshot(sg, out, pages);
}
static int nv_binding(struct npr_none_version_qp *q,uint32_t key)
{
 if(q->bind_key==key&&q->binding.v_rkey)return 0;
 struct sir_export exp;
 if(sir_remote_lookup_cached(key,&exp)){
  unsigned depth=npr_progress_wait_begin();
  int rc=sir_remote_lookup(key,&exp),saved=errno;
  npr_progress_wait_end(depth);errno=saved;if(rc)return EACCES;
 }
 if(!exp.v_rkey)return EOPNOTSUPP;
 q->bind_key=key;q->binding=exp;return 0;
}
static void nv_return_slot(struct npr_none_version_qp *q,struct npr_none_version_slot *s)
{
 if(__builtin_expect(s->pool->exts!=NULL&&s->pool->exts[s->index]!=NULL,0)){
  free(s->pool->exts[s->index]);
  s->pool->exts[s->index]=NULL;
 }
 s->active=0;s->free_next=q->free_slots;q->free_slots=s;
}
static void nv_retire(struct npr_none_version_qp *q,struct npr_none_version_slot *s)
{
 assert(s->active);
 nv_return_slot(q,s);
}
static int nv_unposted_transfer(struct npr_none_version_qp *q,struct npr_cq_entry *cq,
                     const struct npr_none_write_slot *op,const struct npr_none_version_ext *ext,
                     int is_read,struct npr_poll_output *out)
{
 struct npr_sge one_sge = {
  .addr = op->local_addr, .length = op->len, .lkey = op->lkey,
 };
 return npr_dp_repair_and_publish(
  q->ce, q->qp, cq, out, op->wr_id, q->number,
  !!(op->flags & IBV_SEND_SIGNALED), is_read, !!(op->flags & IBV_SEND_INLINE),
  op->rkey, op->remote_addr, op->len,
  ext ? ext->sge : &one_sge, ext ? ext->num_sge : 1u);
}
/* A completed native transfer owns its entire registered version row until
 * the repair owner has copied out its slices. Reuse that row for a frozen
 * verdict. No allocation or extra per-WR state is needed on a cache hit,
 * and an enqueue retry does not inspect application pages a second time. */
#define NV_MASK_WORDS ((NPR_NV_ARRAY_ENTRIES + 31u) / 32u)
struct nv_missing_pages {
 uint32_t remote[NV_MASK_WORDS];
 uint32_t local[NV_MASK_WORDS];
};
_Static_assert(sizeof(struct nv_missing_pages) <= NPR_NV_WORDS * sizeof(uint32_t),
               "frozen page masks fit the retired DMA row");
static struct nv_missing_pages *nv_missing_storage(const struct npr_none_version_slot *s)
{
 struct npr_none_version_pool *p = s->pool;
 return (void *)(p->versions + (size_t)p->count * 2u + (size_t)s->index * NPR_NV_WORDS);
}

static void nv_freeze_missing(const struct npr_none_version_slot *s, const uint32_t *local)
{
 struct nv_missing_pages missing = {0};
 const uint32_t *v1 = nv_version_address(s->pool, s->index, s->np, NPR_NV_V1);
 const uint32_t *v2 = nv_version_address(s->pool, s->index, s->np, NPR_NV_V2);
 for (unsigned i = 0; i < s->np; i++)
  if (repair_policy_version_changed(v1[i], v2[i]))
   missing.remote[i / 32] |= UINT32_C(1) << (i % 32);
 if (local) {
  const uint32_t *before = nv_local_address(s->pool, s->index, s->local_np);
  for (unsigned i = 0; i < s->local_np; i++)
   if (repair_policy_version_changed(before[i], local[i]))
    missing.local[i / 32] |= UINT32_C(1) << (i % 32);
 }
 memcpy(nv_missing_storage(s), &missing, sizeof(missing));
}

/* Walk the union in WR byte order. The local SGE and the remote VA may
 * have different offsets within a page. Coalesce only adjacent bad bytes. */
static unsigned nv_repair_slices(const struct npr_none_write_slot *op,
 const struct nv_missing_pages *missing, struct npr_none_write_slot *dst)
{
 unsigned count = 0;
 uint32_t offset = 0;
 int previous_bad = 0;
 while (offset < op->len) {
  uint32_t local = (op->local_addr % SYMRDMA_PAGE_SIZE) + offset;
  uint32_t remote = (op->remote_addr % SYMRDMA_PAGE_SIZE) + offset;
  unsigned lp = local / SYMRDMA_PAGE_SIZE, rp = remote / SYMRDMA_PAGE_SIZE;
  uint32_t n = SYMRDMA_PAGE_SIZE - local % SYMRDMA_PAGE_SIZE;
  uint32_t step = SYMRDMA_PAGE_SIZE - remote % SYMRDMA_PAGE_SIZE;
  if (n > step) n = step;
  if (n > op->len - offset) n = op->len - offset;
  int bad = ((missing->remote[rp / 32] >> (rp % 32)) |
             (missing->local[lp / 32] >> (lp % 32))) & 1u;
  if (bad) {
   if (!previous_bad) {
    if (dst) {
     dst[count] = *op;
     dst[count].remote_addr += offset;
     dst[count].local_addr += offset;
     dst[count].len = 0;
    }
    count++;
   }
   if (dst) dst[count-1].len += n;
  }
  previous_bad = bad;
  offset += n;
 }
 return count;
}

static int nv_repair_missing(struct npr_none_version_qp *q, struct npr_cq_entry *cq,
 struct npr_none_version_slot *s, struct npr_poll_output *out)
{
 int rc = 0;
 if (__builtin_expect((s->op.flags & NPR_NW_MULTI_SGE) != 0, 0)) {
  const struct npr_none_version_ext *ext = s->pool->exts ? s->pool->exts[s->index] : NULL;
  if (!ext) return -EINVAL;
  rc = npr_dp_repair_sync(q->ce, q->qp, cq, s->op.wr_id,
                          !!(s->op.flags & IBV_SEND_SIGNALED), s->is_read, 0,
                          s->op.rkey, s->op.remote_addr, s->op.len,
                          ext->sge, ext->num_sge);
 } else {
  const struct nv_missing_pages *missing = nv_missing_storage(s);
  unsigned n = nv_repair_slices(&s->op, missing, NULL);
  assert(n);
  struct npr_none_write_slot stack_slices[16];
  struct npr_none_write_slot *slices = stack_slices;
  if (n > 16) {
   slices = malloc((size_t)n * sizeof(*slices));
   if (!slices) return -ENOMEM;
  }
  nv_repair_slices(&s->op, missing, slices);
  for (unsigned i = 0; i < n && !rc; i++) {
   struct npr_sge sg = {
    .addr = slices[i].local_addr, .length = slices[i].len, .lkey = slices[i].lkey,
   };
   rc = npr_dp_repair_sync(q->ce, q->qp, cq, s->op.wr_id,
                           !!(s->op.flags & IBV_SEND_SIGNALED), s->is_read, 0,
                           slices[i].rkey, slices[i].remote_addr, slices[i].len,
                           &sg, 1);
  }
  if (slices != stack_slices)
   free(slices);
 }
 if (rc == NPR_DP_DEFERRED)
  return 0;
 if (rc == -ENOMEM)
  return -ENOMEM;
 if (SYMRDMA_ORDERING || rc || (s->op.flags & IBV_SEND_SIGNALED)) {
  struct ibv_wc wc = {
   .wr_id = s->op.wr_id, .qp_num = q->number,
   .opcode = s->is_read ? IBV_WC_RDMA_READ : IBV_WC_RDMA_WRITE,
   .status = rc ? IBV_WC_GENERAL_ERR : IBV_WC_SUCCESS,
   .byte_len = (s->is_read && !rc) ? s->op.len : 0,
  };
  if (npr_none_publish_to(cq, out, &wc)) {
   s->pool->errors[s->index] = wc;
   s->cached_verdict = NV_VERDICT_WC;
   return -ENOMEM;
  }
 }
 return 0;
}

static __attribute__((noinline)) int nv_local_compare_multi_sge(
 const struct npr_none_version_slot *s, int *fault)
{
 const struct npr_none_version_ext *ext = s->pool->exts ? s->pool->exts[s->index] : NULL;
 if (!ext) return -EINVAL;
 uint32_t now[NPR_NV_ARRAY_ENTRIES];
 unsigned voff = 0;
 int any_absent = 0;
 for (uint32_t i = 0; i < ext->num_sge; i++) {
  if (!ext->sge[i].length || !ext->sge_np[i]) continue;
  struct ibv_sge sg = {.addr = ext->sge[i].addr, .length = ext->sge[i].length,
                       .lkey = ext->sge[i].lkey};
  unsigned np = ext->sge_np[i];
  int rc = npr_none_version_snapshot(&sg, now + voff, np);
  if (rc != NPR_NONE_READ_RESIDENT && rc != NPR_NONE_READ_ABSENT) return rc;
  if (rc == NPR_NONE_READ_ABSENT) any_absent = 1;
  for (unsigned k = 0; !*fault && k < np; k++)
   if (repair_policy_version_changed(ext->local_v1[voff + k], now[voff + k]))
    *fault = 1;
  voff += np;
 }
 return any_absent ? NPR_NONE_READ_ABSENT : NPR_NONE_READ_RESIDENT;
}

static inline int nv_compare_read(const struct npr_none_version_slot *s,
 const struct ibv_sge *sg, uint32_t *now, int *fault)
{
 int rc = npr_none_version_snapshot(sg, now, s->local_np);
 if (rc != NPR_NONE_READ_RESIDENT && rc != NPR_NONE_READ_ABSENT) return rc;
 const uint32_t *before = nv_local_address(s->pool, s->index, s->local_np);
 for (unsigned i = 0; !*fault && i < s->local_np; i++)
  if (repair_policy_version_changed(before[i], now[i])) *fault = 1;
 if (*fault) nv_freeze_missing(s, now);
 return rc;
}
static __attribute__((noinline)) int nv_compare_read_multi(const struct npr_none_version_slot *s,
 const struct ibv_sge *sg, int *fault)
{
 uint32_t now[NPR_NV_ARRAY_ENTRIES];
 return nv_compare_read(s, sg, now, fault);
}
static inline int nv_local_compare(const struct npr_none_version_slot *s, int *fault)
{
 if (__builtin_expect((s->op.flags & NPR_NW_MULTI_SGE) != 0, 0))
  return nv_local_compare_multi_sge(s, fault);
 struct ibv_sge sg = {s->op.local_addr, s->op.len, s->op.lkey};
 uint32_t now;
 return s->local_np == 1 ? nv_compare_read(s, &sg, &now, fault) :
                           nv_compare_read_multi(s, &sg, fault);
}
/* The normal unsignaled path never constructs a WC or touches its cold
 * column. A failed publication freezes the complete logical result there. */
static __attribute__((noinline)) int nv_publish_ready(struct npr_none_version_qp *q,
 struct npr_cq_entry *cq,struct npr_none_version_slot *s,enum ibv_wc_status status,
 struct npr_poll_output *out)
{
 struct ibv_wc wc=s->error_rank?s->pool->errors[s->index]:(struct ibv_wc){.status=status};
 wc.wr_id=s->op.wr_id;wc.qp_num=q->number;
 wc.opcode=s->is_read?IBV_WC_RDMA_READ:IBV_WC_RDMA_WRITE;
 if(!npr_none_publish_to(cq,out,&wc))return 0;
 s->pool->errors[s->index]=wc;s->cached_verdict=NV_VERDICT_WC;
 /* WRITE's native tail already proves its covered prefix. Only a retained
  * cold slot needs the mask to suppress subsequent phase duplicates. */
 s->completed=NPR_NV_ALL_PHASES;
 return -ENOMEM;
}
/* Callers supply the completion evidence: all READ/native-three phases,
 * or WRITE's detached native-covered prefix. This routine never waits for a
 * predecessor and is not called for incomplete READ V1/DATA completions. */
static __attribute__((noinline)) int nv_finish_ready(struct npr_none_version_qp *q,
 struct npr_cq_entry *cq,struct npr_none_version_slot *s,struct npr_poll_output *out)
{
 if(s->post_failed){
#if SYMRDMA_ORDERING
  struct ibv_wc wc={.wr_id=s->op.wr_id,.qp_num=q->number,
                    .opcode=s->is_read?IBV_WC_RDMA_READ:IBV_WC_RDMA_WRITE,
                    .status=IBV_WC_GENERAL_ERR};
  (void)npr_none_publish_to(cq,out,&wc);
#endif
  nv_retire(q,s);return 0;
 }
 int fault=0;enum ibv_wc_status status=IBV_WC_SUCCESS;
 if(!s->error_rank){
  const uint32_t *v1=nv_version_address(s->pool,s->index,s->np,NPR_NV_V1);
  const uint32_t *v2=nv_version_address(s->pool,s->index,s->np,NPR_NV_V2);
  for(unsigned i=0;i<s->np;i++)if(repair_policy_version_changed(v1[i],v2[i])){fault=1;break;}
  if(s->local_np){
   int rc=nv_local_compare(s,&fault);
   if(rc<0||rc==NPR_NONE_READ_FALLBACK)status=IBV_WC_GENERAL_ERR;
  } else if (fault && !(s->op.flags & NPR_NW_MULTI_SGE)) nv_freeze_missing(s, NULL);
 }
 if(fault&&status==IBV_WC_SUCCESS){
  /* Freeze before enqueue, which can yield in non-integrated repair builds.
   * Failure retries the chosen repair, not a later memory/version snapshot. */
  s->cached_verdict=NV_VERDICT_REPAIR;s->completed=NPR_NV_ALL_PHASES;
  int rc=nv_repair_missing(q,cq,s,out);if(rc)return rc<0?rc:-rc;
 }else if(SYMRDMA_ORDERING||(s->op.flags&IBV_SEND_SIGNALED)||s->error_rank||status!=IBV_WC_SUCCESS){
  int rc=nv_publish_ready(q,cq,s,status,out);if(rc)return rc;
 }
 nv_retire(q,s);return 0;
}
/* Pending work has already been verified. It owns its original slot only
 * until the frozen result is published or its metadata copied into repair. */
static int nv_finish_retry(struct npr_none_version_qp *q,struct npr_cq_entry *cq,
 struct npr_none_version_slot *s,struct npr_poll_output *out)
{
 if(s->cached_verdict==NV_VERDICT_WC){
  if(npr_none_publish_to(cq,out,&s->pool->errors[s->index]))return -ENOMEM;
 }else{
  assert(s->cached_verdict==NV_VERDICT_REPAIR);
  int rc=nv_repair_missing(q,cq,s,out);if(rc)return rc<0?rc:-rc;
 }
 nv_retire(q,s);return 0;
}
static void nv_keep_pending(struct npr_none_version_qp *q,struct npr_none_version_slot *s)
{
 /* Only initial ready completion failure enters here: a native phase is
  * consumed once and a WRITE prefix is detached once. Resume retains its
  * existing entry on failure and never calls this insertion routine. */
 s->retry_next=q->retry_slots;q->retry_slots=s;nv_pending++;
}
static int nv_write_prefix(struct npr_none_version_qp *q,struct npr_cq_entry *cq,
                           struct npr_none_version_slot *tail,struct npr_poll_output *out)
{
 if(!tail->proof_linked)return 0;
 /* Detach before verification: a cold repair may yield to other completions.
  * This is native completion evidence, never an address/order posting gate. */
 struct npr_none_version_slot *head=q->proof_head,*after=tail->proof_next;
 q->proof_head=after;if(!after)q->proof_tail=NULL;
 tail->proof_next=NULL;
 int error=0;
 for(struct npr_none_version_slot *s=head;s;){
  struct npr_none_version_slot *next=s->proof_next;
  s->proof_next=NULL;s->proof_linked=0;
  if(s->proof_signaled){assert(q->proof_anchors);q->proof_anchors--;s->proof_signaled=0;}
  int rc=nv_finish_ready(q,cq,s,out);
  if(rc){nv_keep_pending(q,s);if(!error)error=rc;}
  s=next;
 }
 return error;
}
static int nv_resume_one(struct npr_none_version_qp *q,struct npr_cq_entry *cq,struct npr_poll_output *out)
{
 while(q->retry_slots){
  struct npr_none_version_slot *s=q->retry_slots;
  q->retry_slots=s->retry_next;s->retry_next=NULL;
  assert(nv_pending);nv_pending--;
  int rc=nv_finish_retry(q,cq,s,out);
  if(rc){nv_keep_pending(q,s);return rc;}
 }
 return 0;
}
int npr_none_version_resume(struct npr_ctx_entry *ce,struct npr_cq_entry *cq)
{
 if(!nv_pending)return 0;
 for(struct npr_none_version_qp *q=nv_qps;q;q=q->next){
  if(q->ce!=ce||q->cq!=cq->cq)continue;
  int rc=nv_resume_one(q,cq,cq->callback_output);if(rc)return rc;
 }
 return 0;
}
int npr_none_version_wc(struct npr_ctx_entry *ce,struct npr_cq_entry *cq,
                        const struct ibv_wc *wc,struct npr_poll_output *out)
{
 if(!(wc->wr_id&NPR_NV_TAG)||(wc->wr_id&(UINT64_C(15)<<60)))return 0;
 uint64_t token=wc->wr_id&NPR_NV_SEQUENCE,id=token>>NPR_NV_INDEX_BITS;
 unsigned index=token&NPR_NV_INDEX_MASK,phase=(wc->wr_id>>NPR_NV_PHASE_SHIFT)&3u;
 if(id>=nv_pool_map_cap||!nv_pool_map[id])return 1;
 struct npr_none_version_pool *p=nv_pool_map[id];
 struct npr_none_version_qp *q=p->owner;
 if(q->ce!=ce||q->cq!=cq->cq||q->number!=wc->qp_num||index>=p->count)return 1;
 struct npr_none_version_slot *s=&p->slots[index];unsigned bit=1u<<phase;
 if(!s->active)return 1;
 if(phase==NPR_NV_PROOF){
  if(!s->proof_linked||!s->proof_signaled)return 1;
 }else{
  if(s->completed&bit)return 1;
  s->completed|=bit;
 }
 if(wc->status!=IBV_WC_SUCCESS){
  unsigned rank=phase==NPR_NV_DATA?(wc->status==IBV_WC_WR_FLUSH_ERR?2u:5u):
   (phase==NPR_NV_V1&&wc->status==IBV_WC_REM_ACCESS_ERR?4u:wc->status==IBV_WC_WR_FLUSH_ERR?1u:3u);
  if(rank>s->error_rank){s->error_rank=rank;s->pool->errors[s->index]=*wc;}
 }
 if(!s->is_read&&s->proof_linked){
  if(phase==NPR_NV_V2||phase==NPR_NV_PROOF){
   int rc=nv_write_prefix(q,cq,s,out);return rc?rc:1;
  }
  return 1;
 }
 /* Its own signaled V2 is the last native WC for this WRITE. Earlier
  * error WCs, including errors on unsignaled WQEs, were recorded above. */
 if(!s->is_read&&!s->proof_linked&&s->proof_signaled){
  if(phase!=NPR_NV_V2)return 1;
  s->proof_signaled=0;assert(q->proof_anchors);q->proof_anchors--;
 }else
 if(s->completed!=NPR_NV_ALL_PHASES)return 1;
 int rc=nv_finish_ready(q,cq,s,out);if(rc){nv_keep_pending(q,s);return rc;}return 1;
}
/* Allocate the proof WR frame only for a tail without an existing anchor. */
static __attribute__((noinline)) int nv_post_tail_proof(struct npr_none_version_qp *q)
{
 struct npr_none_version_slot *tail=q->proof_tail;
 struct ibv_send_wr wr={.wr_id=NPR_NV_TAG|((uint64_t)NPR_NV_PROOF<<NPR_NV_PHASE_SHIFT)|nv_slot_token(tail),
  .opcode=IBV_WR_RDMA_READ,.send_flags=IBV_SEND_SIGNALED,
  .wr.rdma={SYMRDMA_VERSION_IOVA,q->binding.v_rkey}},*bad=NULL;
 int rc=q->ce->real_post_send(q->qp,&wr,&bad);
 if(rc){errno=rc;return -1;}
 tail->proof_signaled=1;q->proof_anchors++;return 1;
}
static inline int nv_flush_one(struct npr_none_version_qp *q)
{
 if(q->proof_tail&&!q->proof_anchors&&!q->ce->closing)return nv_post_tail_proof(q);
 return 0;
}
static int npr_none_version_flush(struct npr_ctx_entry *ce,struct npr_cq_entry *cq)
{
 int posted=0;
 for(struct npr_none_version_qp *q=nv_qps;q;q=q->next){
  if(q->ce!=ce||q->cq!=cq->cq)continue;
  int rc=nv_flush_one(q);if(rc<0)return rc;posted+=rc;
 }
 return posted;
}
static void nv_fill_version_pair(const struct npr_none_version_qp *q,
                                 const struct npr_none_version_slot *s, uint64_t token)
{
 struct npr_none_version_pool *p=s->pool;
 uint64_t rem_page=s->op.remote_addr & ~(uint64_t)(SYMRDMA_PAGE_SIZE-1);
 uint64_t base_page=q->binding.addr & ~(uint64_t)(SYMRDMA_PAGE_SIZE-1);
 uint64_t page=(rem_page-base_page)/SYMRDMA_PAGE_SIZE;
 p->first_sge.addr=(uintptr_t)nv_version_address(p,s->index,s->np,NPR_NV_V1);
 p->last_sge.addr=(uintptr_t)nv_version_address(p,s->index,s->np,NPR_NV_V2);
 p->first_sge.length=p->last_sge.length=s->np*sizeof(uint32_t);
 p->first_wr.wr_id=NPR_NV_TAG|((uint64_t)NPR_NV_V1<<NPR_NV_PHASE_SHIFT)|token;
 p->last_wr.wr_id=NPR_NV_TAG|((uint64_t)NPR_NV_V2<<NPR_NV_PHASE_SHIFT)|token;
 p->first_wr.wr.rdma.remote_addr=p->last_wr.wr.rdma.remote_addr=
  SYMRDMA_VERSION_IOVA+page*sizeof(uint32_t);
 p->first_wr.wr.rdma.rkey=p->last_wr.wr.rdma.rkey=q->binding.v_rkey;
}
static __attribute__((noinline)) int nv_multi_sge_prepare(
 const struct ibv_send_wr *wr, struct npr_none_version_ext **ext_out)
{
 unsigned sge_np[NPR_OP_MAX_SGE];
 unsigned total_np = 0;
 int any_native = 0;
 for (int i = 0; i < wr->num_sge; i++) {
  uint32_t slen = wr->sg_list[i].length;
  if (!slen) { sge_np[i] = 0; continue; }
  unsigned np = (unsigned)(((wr->sg_list[i].addr % SYMRDMA_PAGE_SIZE) +
                            slen + SYMRDMA_PAGE_SIZE - 1) / SYMRDMA_PAGE_SIZE);
  if (np > NPR_NV_ARRAY_ENTRIES || total_np > NPR_NV_ARRAY_ENTRIES - np)
   return NPR_NONE_READ_FALLBACK;
  sge_np[i] = np;
  total_np += np;
 }
 if (!total_np) return NPR_NONE_READ_FALLBACK;
 size_t extra = (size_t)total_np * sizeof(uint32_t);
 struct npr_none_version_ext *ext = calloc(1, sizeof(*ext) + extra);
 if (!ext) return -ENOMEM;
 ext->num_sge = (uint32_t)wr->num_sge;
 unsigned voff = 0;
 int any_absent = 0;
 int any_managed = 0;
 for (int i = 0; i < wr->num_sge; i++) {
  ext->sge[i].addr = wr->sg_list[i].addr;
  ext->sge[i].length = wr->sg_list[i].length;
  ext->sge[i].lkey = wr->sg_list[i].lkey;
  ext->sge_np[i] = 0;
  if (!sge_np[i]) continue;
  int rc = npr_none_version_snapshot(&wr->sg_list[i],
                                     &ext->local_v1[voff], sge_np[i]);
  if (rc == NPR_NONE_READ_NATIVE) {
   any_native = 1;
   continue;
  }
  if (rc == NPR_NONE_READ_FALLBACK || rc < 0) {
   free(ext);
   return rc;
  }
  any_managed = 1;
  ext->sge_np[i] = (uint16_t)sge_np[i];
  if (rc == NPR_NONE_READ_ABSENT) any_absent = 1;
  voff += sge_np[i];
 }
 ext->total_local_np = (uint16_t)voff;
 *ext_out = ext;
 if (any_absent) return NPR_NONE_READ_ABSENT;
 return any_managed ? NPR_NONE_READ_RESIDENT
                    : (any_native ? NPR_NONE_READ_NATIVE : NPR_NONE_READ_FALLBACK);
}
int npr_none_version_submit_owner(struct npr_ctx_entry *ce,struct ibv_qp *qp,struct ibv_send_wr *wr,struct ibv_send_wr **bad_wr)
{
 if((wr->opcode!=IBV_WR_RDMA_READ&&wr->opcode!=IBV_WR_RDMA_WRITE)||qp->qp_type!=IBV_QPT_RC||
    wr->num_sge<=0||wr->num_sge>(int)NPR_OP_MAX_SGE||!wr->sg_list||
    (wr->send_flags&IBV_SEND_INLINE))return 0;
 uint32_t total_len=wr->sg_list[0].length;
 if(__builtin_expect(wr->num_sge>1,0)){
  for(int i=1;i<wr->num_sge;i++)
   if(__builtin_add_overflow(total_len,wr->sg_list[i].length,&total_len))return 0;
 }
 if(total_len<SYMRDMA_VERSION_MIN||total_len>NPR_DATA_LEN_MAX)return 0;
 unsigned remote_np=(unsigned)((wr->wr.rdma.remote_addr%SYMRDMA_PAGE_SIZE+total_len+SYMRDMA_PAGE_SIZE-1)/SYMRDMA_PAGE_SIZE);
 if(remote_np>NPR_NV_ARRAY_ENTRIES)return 0;
 struct npr_none_version_qp *q=nv_find(qp);if(!q)return 0;
 if(!q->free_slots){int rc=nv_pool_grow(q);if(rc)return -rc;}
 struct npr_none_version_slot *s=q->free_slots;q->free_slots=s->free_next;
 int read=wr->opcode==IBV_WR_RDMA_READ;
 unsigned local_np=0;
 struct npr_none_version_ext *ext=NULL;
 int pre;
 if(__builtin_expect(wr->num_sge==1,1)){
  local_np=(wr->sg_list[0].addr%SYMRDMA_PAGE_SIZE+total_len+SYMRDMA_PAGE_SIZE-1)/SYMRDMA_PAGE_SIZE;
  pre=nv_local_snapshot(s,&wr->sg_list[0],local_np);
  if(pre==NPR_NONE_READ_NATIVE)local_np=0;
 }else{
  pre=nv_multi_sge_prepare(wr,&ext);
  if(ext)local_np=ext->total_local_np;
 }
 if(pre==NPR_NONE_READ_FALLBACK){free(ext);nv_return_slot(q,s);return 0;}
 if(pre<0){free(ext);nv_return_slot(q,s);return pre;}
 int rc=nv_binding(q,wr->wr.rdma.rkey);
 if(rc){free(ext);nv_return_slot(q,s);return rc==EOPNOTSUPP?-EINVAL:0;}
 if(!read && q->binding.app_rkey &&
    !(q->binding.app_access & IBV_ACCESS_REMOTE_WRITE)){
  free(ext);nv_return_slot(q,s);return -EINVAL;
 }
 if(wr->send_flags&IBV_SEND_SIGNALED){
  int arc=npr_none_anchor_tails(qp);
  if(arc){free(ext);nv_return_slot(q,s);return -arc;}
 }
 unsigned app_flags=(wr->send_flags&~NPR_ORDER_HINT_MASK)|(q->sig_all?IBV_SEND_SIGNALED:0)|
                    (ext?NPR_NW_MULTI_SGE:0);
 if(pre==NPR_NONE_READ_ABSENT){
  struct npr_none_write_slot op={wr->wr_id,wr->sg_list[0].addr,wr->wr.rdma.remote_addr,
   total_len,wr->sg_list[0].lkey,wr->wr.rdma.rkey,app_flags};
  struct npr_cq_entry *cq=npr_cq_get(ce,q->cq);
  int trc=cq?nv_unposted_transfer(q,cq,&op,ext,read,cq->callback_output):-ENOMEM;
  free(ext);nv_return_slot(q,s);
  if(trc)return trc<0?trc:-trc;
  npr_stat_inc(read?NPR_STAT_TAKEN_SEQLOCK_READ:NPR_STAT_TAKEN_SEQLOCK_WRITE);return 1;
 }
 {
  int orc=npr_dp_order_submit_begin(ce,qp,wr,NULL);
  if(__builtin_expect(orc!=0,0)){free(ext);nv_return_slot(q,s);return orc;}
 }
 if(__builtin_expect(ext!=NULL,0)){
  if(!s->pool->exts){
   s->pool->exts=calloc(s->pool->count,sizeof(*s->pool->exts));
   if(!s->pool->exts){free(ext);nv_return_slot(q,s);return -ENOMEM;}
  }
  s->pool->exts[s->index]=ext;
 }
 /* Write the durable metadata directly: no temporary op aggregate or copy
  * through the caller's stack on a healthy version operation. */
 s->op.wr_id=wr->wr_id;
 s->op.local_addr=wr->sg_list[0].addr;
 s->op.remote_addr=wr->wr.rdma.remote_addr;
 s->op.len=total_len;
 s->op.lkey=wr->sg_list[0].lkey;
 s->op.rkey=wr->wr.rdma.rkey;
 s->op.flags=app_flags;
 s->np=(uint16_t)remote_np;
 s->local_np=(uint16_t)local_np;
 s->completed=0;
 /* is_read is bit 1 in this private x86/GCC flags word; all other
  * request flags, including unused high bits from an earlier use, reset. */
 s->request_flags=read?NPR_NV_REQUEST_READ:0u;
 struct ibv_send_wr *first=&s->pool->first_wr,*last=&s->pool->last_wr;
 uint64_t token=nv_slot_token(s);
 nv_fill_version_pair(q,s,token);
 uint64_t user_id=wr->wr_id;unsigned flags=wr->send_flags;
 struct ibv_send_wr *next=wr->next,*bad=NULL;
 wr->wr_id=NPR_NV_TAG|((uint64_t)NPR_NV_DATA<<NPR_NV_PHASE_SHIFT)|token;
 wr->send_flags=(flags&~NPR_ORDER_HINT_MASK)|IBV_SEND_SIGNALED;
 first->send_flags=read?IBV_SEND_SIGNALED:0;
 if(!read)wr->send_flags&=~IBV_SEND_SIGNALED;
 last->send_flags=(read||(app_flags&IBV_SEND_SIGNALED))?IBV_SEND_SIGNALED:0;
 first->next=wr;wr->next=last;
 if(!read)wr->wr.rdma.rkey=npr_public_write_rkey(&q->binding,s->op.rkey);
 rc=ce->real_post_send(qp,first,&bad);int saved=errno;
 if(!read)wr->wr.rdma.rkey=s->op.rkey;
 first->next=NULL;
 wr->wr_id=user_id;wr->send_flags=flags;wr->next=next;errno=saved;
 if(rc&&bad==first){nv_return_slot(q,s);if(bad_wr)*bad_wr=wr;return -rc;}
 s->active=1;
 if(!read){
  /* A successful signaled V2 can prove its own WRITE directly when
   * no earlier linked prefix needs its completion. Partially accepted
   * chains stay linked so that later native evidence retires them. */
  if(rc||q->proof_tail||!(last->send_flags&IBV_SEND_SIGNALED))
  {
   s->proof_next=NULL;s->proof_linked=1;
   if(q->proof_tail)q->proof_tail->proof_next=s;else q->proof_head=s;
   q->proof_tail=s;
  }
  if(!rc&&(last->send_flags&IBV_SEND_SIGNALED)){s->proof_signaled=1;q->proof_anchors++;}
 }
 if(rc){
  /* Only native retirement owns this slot after a synchronous rejection:
   * a V2 rejection leaves the already-accepted DATA WQE in flight on the SQ,
   * so the slot remains live until native completion retires it. */
#if SYMRDMA_ORDERING
  npr_dp_order_partial(q->qp,s->op.wr_id);
#endif
  s->post_failed=1;
  s->completed=1u<<NPR_NV_V2;
  if(bad==wr)s->completed|=1u<<NPR_NV_DATA;
  if(bad_wr)*bad_wr=wr;
  return -rc;
 }
 npr_stat_inc(read?NPR_STAT_TAKEN_SEQLOCK_READ:NPR_STAT_TAKEN_SEQLOCK_WRITE);return 1;
}
