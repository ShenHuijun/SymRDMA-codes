/* SPDX-License-Identifier: GPL-2.0 */

#define _GNU_SOURCE
#include "engine/progress.h"
#include "rdv/sendrecv.h"
#include "engine/identity.h"
#include "rdv/rendezvous.h"
#include "verbs/mr_authority.h"
#include "verbs/qp_conn.h"
#include "verbs/verbs_internal.h"
#include <limits.h>
#include <time.h>
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>
#include <stdarg.h>
#include <pthread.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdint.h>
#include <errno.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <infiniband/verbs.h>
#include "control/sir.h"
#include "control/transport.h"
#include "control/endpoint_registry.h"
#include "core/inject.h"
#include "engine/internal.h"
#include "symrdma_user.h"
#include "vtpages.h"
#include <assert.h>

static int ibv_dealloc_pd_impl(struct ibv_pd *pd);
int ibv_dealloc_pd(struct ibv_pd *pd)
{
 int rc;
 npr_progress_lock();struct npr_mra_stop_guard guard;
 rc=npr_mra_stop_begin(pd?pd->context:NULL,pd,&guard);
 if(rc){npr_progress_unlock();errno=rc;return rc;}
 npr_progress_quiesce();rc=ibv_dealloc_pd_impl(pd);int saved=errno;
 npr_mra_stop_end(&guard,!rc);npr_progress_unlock();errno=saved;return rc;
}
static int ibv_dealloc_pd_impl(struct ibv_pd *pd)
{
	static int (*real_fn)(struct ibv_pd *);

	if (!real_fn)
		real_fn = dlvsym(RTLD_NEXT, "ibv_dealloc_pd", "IBVERBS_1.1");
	if (!real_fn)
		return ENOSYS;
 npr_mr_retire_progress();
 if(npr_mra_pd_busy(pd)||npr_mr_retired_busy(pd,1)){errno=EBUSY;return EBUSY;}
 npr_dp_staging_forget_pd(pd);
 {int busy=npr_rdv_native_pd_release(pd);if(busy){errno=busy;return busy;}}
 {int busy=npr_sr_pd_release(pd);if(busy){errno=busy;return busy;}}
    for (;;) {
        struct ibv_mr *orphan = npr_mr_next_orphan_for_pd(pd);
        if (!orphan) break;
        if (ibv_dereg_mr(orphan)) {
            errno = EBUSY;
            return EBUSY;
        }
    }

 npr_mr_retire_progress();
 if(npr_mr_retired_busy(pd,1)){errno=EBUSY;return EBUSY;}
 /* A failed application teardown must not shut down the shared service. */
 if(npr_mra_pd_registered(pd)||npr_qp_connection_pd_live(pd))return real_fn(pd);
 int taken=sir_take_pd(pd);
 if(taken<0){errno=-taken;return -taken;}
 if(taken)return 0;
 if(sir_transport_pd_busy(pd)){errno=EBUSY;return EBUSY;}
 int rc=real_fn(pd),saved=errno;
 if(!rc)sir_pd_closed(pd);
 errno=saved;return rc;
}

/* Posting borrows cover preparations whose PIN syscall yields the API gate.
 * The borrow ends only after acceptance/rollback has reconciled the identity. */
int npr_posting_enter(struct npr_ctx_entry *ce)
{
 if(!ce||!ce->ctx||ce->closing||ce->posting_blocked)return EBUSY;
 if(ce->posting_refs==UINT_MAX)return EOVERFLOW;
 ce->posting_refs++;return 0;
}
void npr_posting_leave(struct npr_ctx_entry *ce)
{
 if(ce&&ce->posting_refs)ce->posting_refs--;
 /* Every public posting wrapper wakes after releasing the API gate. A wake
  * here only queues the pump while the posting caller still owns that gate. */
}
int npr_posting_wait(struct npr_ctx_entry *ce)
{
 struct timespec begin,now;
 if(!ce)return 0;
 if(clock_gettime(CLOCK_MONOTONIC,&begin))return EBUSY;
 while(ce->posting_refs){
  unsigned depth=npr_progress_wait_begin();
  usleep(1000);npr_progress_wait_end(depth);
  if(clock_gettime(CLOCK_MONOTONIC,&now)||
     now.tv_sec-begin.tv_sec>=10)return EBUSY;
 }
 return 0;
}

static void symrdma_forget_context(struct ibv_context *);
int ibv_close_device(struct ibv_context *context)
{
 static int (*real_fn)(struct ibv_context *);
 struct npr_ctx_entry *ce;
 int rc,saved;
 if(!real_fn) real_fn=dlvsym(RTLD_NEXT,"ibv_close_device","IBVERBS_1.1");
 if(!real_fn) return ENOSYS;
 npr_progress_lock();
 npr_mr_retire_progress();
 if(npr_mr_retired_busy(context,0)){npr_progress_unlock();errno=EBUSY;return EBUSY;}
 for(ce=npr_ctx_list;ce;ce=ce->next) if(ce->ctx==context) break;
 if(ce&&(ce->posting_blocked||ce->closing)){npr_progress_unlock();errno=EBUSY;return EBUSY;}
 if(ce) ce->closing=1;
 if(npr_posting_wait(ce)){if(ce)ce->closing=0;npr_progress_unlock();return EBUSY;}
 struct npr_mra_stop_guard guard;
 rc=npr_mra_stop_begin(context,NULL,&guard);
 if(rc){if(ce)ce->closing=0;npr_progress_unlock();errno=rc;return rc;}
 npr_progress_quiesce();sir_fini_context(context);
 if(sir_transport_ctx_busy(context)) {
  if(ce) ce->closing=0;
  npr_mra_stop_end(&guard,0);npr_progress_unlock();errno=EBUSY;return EBUSY;
 }
 rc=real_fn(context);saved=errno;
 if(!rc)sir_context_closed(context);
 npr_mra_stop_end(&guard,!rc);
 if(ce && !rc) {
  npr_qp_connection_context_stopped(context);
  npr_progress_context_closed(ce);
  npr_identity_context_stopped(ce);
  while(ce->cqs) npr_cq_destroy(ce,ce->cqs->cq);
  symrdma_forget_context(context);
  ce->ctx=NULL;
 } else if(ce) ce->closing=0;
 npr_progress_unlock();errno=saved;return rc;
}

struct ibv_pd *ibv_alloc_pd(struct ibv_context *context)
{
	static struct ibv_pd *(*real_fn)(struct ibv_context *);
	struct ibv_pd *pd;

	if (!real_fn)
		real_fn = dlvsym(RTLD_NEXT, "ibv_alloc_pd", "IBVERBS_1.1");
	if (!real_fn)
		return NULL;
	pd = real_fn(context);
	if (pd) {
		sir_init(context, pd, NULL, -1);
		if (debug_on())
			fprintf(stderr, "[nprdma] ibv_alloc_pd → SIR initialized (in-band bootstrap)\n");
	}
	return pd;
}


#include "datapath/wr_decode.h"

static pthread_mutex_t ctx_hooks_mu = PTHREAD_MUTEX_INITIALIZER;
struct symrdma_ctx_entry {
 int (*real_post_recv)(struct ibv_qp *,struct ibv_recv_wr *,struct ibv_recv_wr **);
	struct ibv_context *ctx;
	int (*real_post_send)(struct ibv_qp *qp, struct ibv_send_wr *wr,
			      struct ibv_send_wr **bad_wr);
	int (*real_poll_cq)(struct ibv_cq *, int, struct ibv_wc *);
	int (*real_req_notify_cq)(struct ibv_cq *, int);
	struct symrdma_ctx_entry *next;
};
static struct symrdma_ctx_entry *ctx_list;

/* The API owner is exclusive in owner-poll. The entries cache object
 * bindings while QP execution state remains in the QP lifecycle. */
static struct {
 struct ibv_qp *post_qp;
 struct npr_ctx_entry *post_ctx;
 struct ibv_cq *poll_cq;
 struct npr_ctx_entry *poll_ctx;
 struct npr_cq_entry *poll_entry;
} owner_entry;

static struct npr_ctx_entry *owner_post_context(struct ibv_qp *qp)
{
 if (owner_entry.post_qp == qp)
  return owner_entry.post_ctx;

 struct npr_ctx_entry *ce = npr_ctx_get(qp->context);
 if (ce) {
  owner_entry.post_qp = qp;
  owner_entry.post_ctx = ce;
 }
 return ce;
}


void npr_owner_cache_forget_qp(struct ibv_qp *qp)
{
	if (owner_entry.post_qp == qp) {
		owner_entry.post_qp = NULL;
		owner_entry.post_ctx = NULL;
	}
}

static void symrdma_forget_context(struct ibv_context *ctx)
{
 struct symrdma_ctx_entry **p,*old;
 if (owner_entry.post_ctx && owner_entry.post_ctx->ctx == ctx) {
  owner_entry.post_qp = NULL;
  owner_entry.post_ctx = NULL;
 }
 if (owner_entry.poll_ctx && owner_entry.poll_ctx->ctx == ctx) {
  owner_entry.poll_cq = NULL;
  owner_entry.poll_ctx = NULL;
  owner_entry.poll_entry = NULL;
 }
 pthread_mutex_lock(&ctx_hooks_mu);
 for(p=&ctx_list;(old=*p);p=&old->next) if(old->ctx==ctx) {*p=old->next;free(old);break;}
 pthread_mutex_unlock(&ctx_hooks_mu);
 npr_mr_forget_context(ctx);
}


static int symrdma_poll_cq(struct ibv_cq *cq, int num_entries, struct ibv_wc *wc);
static int symrdma_poll_cq_impl(struct ibv_cq *cq, int num_entries,
                                struct ibv_wc *wc);
/* Selected once at hook installation. Like owner posting, this callback
 * belongs to the one application owner; SIR has immutable native callbacks. */
static int symrdma_poll_cq_owner(struct ibv_cq *cq,int num_entries,struct ibv_wc *wc)
{
 int saved_crit;
 if(__builtin_expect(!npr_progress_dp_fast_enter(&saved_crit),0))
  return symrdma_poll_cq(cq,num_entries,wc);
 struct npr_ctx_entry *ce;
 struct npr_cq_entry *entry;
 if(owner_entry.poll_cq==cq){
  ce=owner_entry.poll_ctx;entry=owner_entry.poll_entry;
 }else{
  for(ce=npr_ctx_list;ce&&ce->ctx!=cq->context;ce=ce->next){}
  if(!ce||!ce->real_poll_cq){npr_progress_dp_fast_leave(saved_crit);return 0;}
  entry=npr_cq_get(ce,cq);
  if(!entry){npr_progress_dp_fast_leave(saved_crit);errno=ENOMEM;return -1;}
  owner_entry.poll_cq=cq;owner_entry.poll_ctx=ce;owner_entry.poll_entry=entry;
 }
 int rc=npr_poll_verified_cq(ce,entry,num_entries,wc),saved=errno;
 /* Fault jobs and the existing 256-poll connection/cleanup cadence remain
  * owner-driven. No worker, native CQ re-poll or new wake is introduced. */
 npr_progress_poll_owner();
 npr_progress_dp_fast_leave(saved_crit);
 errno=saved;return rc;
}
static int symrdma_poll_cq(struct ibv_cq *cq, int num_entries, struct ibv_wc *wc)
{
 npr_progress_lock();
 npr_progress_no_yield_enter();
 int rc = symrdma_poll_cq_impl(cq,num_entries,wc);
 npr_progress_no_yield_leave();
 int saved = errno;
 npr_progress_poll_owner();
 int wake = rc > 0 && !npr_progress_cq_caller_driven(cq);
 npr_progress_unlock();
 if (wake)
  npr_progress_wake();
 errno = saved;
 return rc;
}
static int symrdma_poll_cq_hooked(struct ibv_context *ctx)
{
 if(ctx->ops.poll_cq==symrdma_poll_cq)return 1;
 if(ctx->ops.poll_cq==symrdma_poll_cq_owner)return 1;
 return 0;
}
static int symrdma_poll_cq_impl(struct ibv_cq *cq, int num_entries,
                                struct ibv_wc *wc)
{
 struct npr_ctx_entry *ce;
 struct npr_cq_entry *cqe;
 int cached = npr_progress_order_single_owner();
 if (cached && owner_entry.poll_cq == cq)
  return npr_poll_verified_cq(owner_entry.poll_ctx, owner_entry.poll_entry,
                              num_entries, wc);

	for (ce = npr_ctx_list; ce; ce = ce->next)
		if (ce->ctx == cq->context)
			break;
	if (!ce || !ce->real_poll_cq)
		return 0;

 cqe = npr_cq_get(ce, cq);
 if (!cqe) {
  errno = ENOMEM;
  return -1;
 }
 if (cached) {
  owner_entry.poll_cq = cq;
  owner_entry.poll_ctx = ce;
  owner_entry.poll_entry = cqe;
 }
 return npr_poll_verified_cq(ce, cqe, num_entries, wc);
}

/* Native fallback is only for requests outside the supported IR. An adopted
 * local buffer or a known SymRDMA remote target needs a judgement shape and
 * cannot be silently emitted with public keys. Other opcode unions are opaque. */
#if !SYMRDMA_ORDERING
static
#endif
int npr_native_fallback_guard(struct ibv_qp *qp,const struct ibv_send_wr *wr)
{
 struct npr_op probe={0};int i,rc;
 for(i=0;wr->sg_list&&i<wr->num_sge;i++){
  if(!(wr->send_flags&IBV_SEND_INLINE)&&wr->sg_list[i].length&&
     npr_mr_admission_closing(qp->pd,wr->sg_list[i].lkey))return EACCES;
  if(!(wr->send_flags&IBV_SEND_INLINE)&&npr_mr_by_lkey(wr->sg_list[i].lkey))return EOPNOTSUPP;
 }
 switch(wr->opcode){
 case IBV_WR_RDMA_READ:probe.kind=NPR_OP_READ;probe.rkey=wr->wr.rdma.rkey;break;
 case IBV_WR_RDMA_WRITE:case IBV_WR_RDMA_WRITE_WITH_IMM:
  probe.kind=NPR_OP_WRITE;probe.rkey=wr->wr.rdma.rkey;break;
 case IBV_WR_ATOMIC_CMP_AND_SWP:case IBV_WR_ATOMIC_FETCH_AND_ADD:
  probe.kind=NPR_OP_ATOMIC;probe.rkey=wr->wr.atomic.rkey;break;
 default:return 0;
 }
 rc=npr_resolve_remote(&probe);if(rc)return rc;
 return probe.remote_state==NPR_REMOTE_FOREIGN?0:EOPNOTSUPP;
}

static int symrdma_post_send_impl(struct ibv_qp *, struct ibv_send_wr *,
                                  struct ibv_send_wr **, struct npr_ctx_entry *);
#if !SYMRDMA_ORDERING
static inline int npr_none_dispatch(struct npr_ctx_entry *ce, struct ibv_qp *qp,
                                    struct ibv_send_wr *wr, struct ibv_send_wr **bad_wr,
                                    int owner_read);
static __attribute__((noinline)) int npr_none_interop_fallback(
 struct npr_ctx_entry *ce, struct ibv_qp *qp,
 struct ibv_send_wr *wr, struct ibv_send_wr **bad_wr);
#endif
static int symrdma_post_send(struct ibv_qp *qp, struct ibv_send_wr *wr, struct ibv_send_wr **bad_wr)
{
 struct npr_ctx_entry *ce, *entry = NULL;
 int rc;

 npr_progress_lock();
 if (npr_progress_order_single_owner())
  ce = entry = owner_post_context(qp);
 else
  ce = npr_ctx_get(qp->context);

 rc = npr_posting_enter(ce);
 if (rc) {
  if (bad_wr)
   *bad_wr = wr;
 } else {
  int direct = 0;
  /* The singleton path never enters the generic descriptor frame. */
#if !SYMRDMA_ORDERING
  if (ce && wr && !wr->next) {
   npr_progress_no_yield_enter();
   direct = npr_none_dispatch(ce, qp, wr, bad_wr, 0);
   if (__builtin_expect(direct == 0 && (wr->opcode == IBV_WR_RDMA_READ ||
                                        wr->opcode == IBV_WR_RDMA_WRITE), 0))
    direct = npr_none_interop_fallback(ce, qp, wr, bad_wr);
   npr_progress_no_yield_leave();
  }
#endif
  if (direct < 0) {
   if (bad_wr)
    *bad_wr = wr;
   rc = -direct;
  } else if (direct > 0) {
   rc = 0;
  } else {
   rc = symrdma_post_send_impl(qp, wr, bad_wr, entry);
  }
  npr_posting_leave(ce);
 }
 /* Clean public event CQs are driven by the native fd/getter. Deferred
  * descriptors and autonomous identities keep the original background path. */
 int wake=rc||!ce||ce->closing||ce->posting_blocked||!npr_progress_cq_caller_driven(qp->send_cq);
 npr_progress_unlock();if(wake)npr_progress_wake();return rc;
}
#if !SYMRDMA_ORDERING
static __attribute__((noinline)) int npr_none_dispatch_large(
 struct npr_ctx_entry *ce, struct ibv_qp *qp,
 struct ibv_send_wr *wr, struct ibv_send_wr **bad_wr, uint32_t total_len)
{
 int rc = npr_none_version_submit_owner(ce, qp, wr, bad_wr);
 if (rc) return rc;
 return npr_dp_chunk_submit(ce, qp, wr, bad_wr, total_len);
}

static __attribute__((noinline)) int npr_none_interop_fallback(
 struct npr_ctx_entry *ce, struct ibv_qp *qp,
 struct ibv_send_wr *wr, struct ibv_send_wr **bad_wr)
{
 uint32_t total_len = 0;
 if (wr->num_sge >= 1 && wr->sg_list != NULL) {
  if (wr->num_sge > (int)NPR_OP_MAX_SGE) return 0;
  for (int i = 0; i < wr->num_sge; i++)
   if (__builtin_add_overflow(total_len, wr->sg_list[i].length, &total_len))
    return 0;
 }
 return npr_dp_interop_submit(ce, qp, wr, bad_wr, total_len);
}

/* Positive means posted, zero delegates to the generic path, negative is
 * a post error. A chain stops at the first rejected WR. Keep the common
 * < SYMRDMA_VERSION_MIN path tail-callable so small READ/WRITE avoids
 * callee-saved register spills on every ibv_post_send(). */
static inline __attribute__((always_inline)) int
npr_none_dispatch(struct npr_ctx_entry *ce, struct ibv_qp *qp,
                  struct ibv_send_wr *wr, struct ibv_send_wr **bad_wr,
                  int owner_read)
{
 switch (wr->opcode) {
 case IBV_WR_ATOMIC_CMP_AND_SWP:
 case IBV_WR_ATOMIC_FETCH_AND_ADD:
  return npr_none_atomic_post(ce, qp, wr);
 case IBV_WR_RDMA_READ:
 case IBV_WR_RDMA_WRITE: {
  if (__builtin_expect(!ce->non_atomic_posted, 0))
   ce->non_atomic_posted = 1;
  if (__builtin_expect(wr->num_sge >= 1 && wr->sg_list != NULL, 1)) {
   uint32_t total_len = wr->sg_list[0].length;
   if (__builtin_expect(wr->num_sge > 1, 0)) {
    if (wr->num_sge > (int)NPR_OP_MAX_SGE) return 0;
    for (int i = 1; i < wr->num_sge; i++)
     if (__builtin_add_overflow(total_len, wr->sg_list[i].length, &total_len))
      return 0;
   }
   if (__builtin_expect(total_len >= SYMRDMA_VERSION_MIN, 0)) {
    int rc = npr_none_dispatch_large(ce, qp, wr, bad_wr, total_len);
    if (rc) return rc;
   }
  }
  if (wr->opcode == IBV_WR_RDMA_WRITE)
   return npr_none_write_submit_owner(ce, qp, wr, bad_wr);
  return owner_read ? npr_none_read_submit_owner(ce, qp, wr, bad_wr)
                    : npr_none_read_submit(ce, qp, wr, bad_wr);
 }
 default:
  return 0;
 }
}
#endif

static int symrdma_post_send_owner_read(struct ibv_qp *qp, struct ibv_send_wr *wr,
                                       struct ibv_send_wr **bad_wr)
{
 int saved_crit;
 if (__builtin_expect(!npr_progress_dp_fast_enter(&saved_crit), 0))
  return symrdma_post_send(qp, wr, bad_wr);
 struct npr_ctx_entry *ce = owner_post_context(qp);
#if !SYMRDMA_ORDERING
 if (wr && !wr->next && ce) {
  int rc = npr_none_dispatch(ce, qp, wr, bad_wr, 1);
  if (__builtin_expect(rc > 0, 1)) { npr_progress_dp_fast_leave(saved_crit); return 0; }
  if (__builtin_expect(rc == 0 && (wr->opcode == IBV_WR_RDMA_READ ||
                                   wr->opcode == IBV_WR_RDMA_WRITE), 0)) {
   rc = npr_none_interop_fallback(ce, qp, wr, bad_wr);
   if (rc > 0) { npr_progress_dp_fast_leave(saved_crit); return 0; }
  }
  if (rc < 0) {
   if (bad_wr) *bad_wr = wr;
   npr_progress_dp_fast_leave(saved_crit);
   return -rc;
  }
 }
#endif
 int ret = symrdma_post_send_impl(qp, wr, bad_wr, ce);
 npr_progress_dp_fast_leave(saved_crit);
 return ret;
}

static int symrdma_post_send_hooked(struct ibv_context *ctx)
{
 return ctx->ops.post_send == symrdma_post_send
  || ctx->ops.post_send == symrdma_post_send_owner_read
  ;
}

static int symrdma_post_send_impl(struct ibv_qp *qp, struct ibv_send_wr *wr,
                                  struct ibv_send_wr **bad_wr, struct npr_ctx_entry *entry)
{
 struct npr_ctx_entry *nce = entry;
 int (*real)(struct ibv_qp *, struct ibv_send_wr *, struct ibv_send_wr **) =
  nce ? nce->real_post_send : NULL;

 if (!real) {
  for (struct symrdma_ctx_entry *dce = ctx_list; dce; dce = dce->next)
   if (dce->ctx == qp->context) {
    real = dce->real_post_send;
    break;
   }
  if (!real)
   return ENOSYS;
 }
 if (!nce)
  nce = npr_ctx_get(qp->context);
 if (!nce) {
  if (bad_wr)
   *bad_wr = wr;
  return ENOMEM;
 }
#if SYMRDMA_ORDERING
 if(qp->qp_type==IBV_QPT_RC) {
  if (__builtin_expect(!nce->non_atomic_posted, 0))
   nce->non_atomic_posted = 1;
  return npr_dp_order_post_send(nce,qp,wr,bad_wr);
 }
#endif

#if !SYMRDMA_ORDERING
 int direct_chain = nce && wr && wr->next;
#endif
 for (struct ibv_send_wr *w = wr; w; w = w->next) {
  int ret;
#if !SYMRDMA_ORDERING
  int is_onesided = (w->opcode == IBV_WR_RDMA_READ ||
                     w->opcode == IBV_WR_RDMA_WRITE ||
                     w->opcode == IBV_WR_ATOMIC_CMP_AND_SWP ||
                     w->opcode == IBV_WR_ATOMIC_FETCH_AND_ADD);
  if (direct_chain && is_onesided) {
   npr_progress_no_yield_enter();
   ret = npr_none_dispatch(nce, qp, w, bad_wr, 0);
   if (__builtin_expect(ret == 0 && (w->opcode == IBV_WR_RDMA_READ ||
                                     w->opcode == IBV_WR_RDMA_WRITE), 0))
    ret = npr_none_interop_fallback(nce, qp, w, bad_wr);
   npr_progress_no_yield_leave();
   if (ret > 0)
    continue;
   if (ret < 0) {
    if (bad_wr)
     *bad_wr = w;
    return -ret;
   }
  }
  if (w->send_flags & IBV_SEND_SIGNALED) {
   int rc = npr_none_anchor_tails(qp);
   if (rc) {
    if (bad_wr)
     *bad_wr = w;
    return rc;
   }
  }
  if (__builtin_expect(!nce->non_atomic_posted, 0))
   nce->non_atomic_posted = 1;
  if (!is_onesided && (w->opcode == IBV_WR_SEND ||
                       w->opcode == IBV_WR_SEND_WITH_IMM ||
                       w->opcode == IBV_WR_RDMA_WRITE_WITH_IMM)) {
   /* Two-sided SEND/SEND_WITH_IMM -> rdv/ (direct) or sendrecv.c;
    * RDMA_WRITE_WITH_IMM -> rdv/ (direct) or datapath/wwi.inc. */
   ret = npr_dp_send_or_wwi_submit(nce, qp, w, bad_wr);
   if (ret > 0)
    continue;
   if (ret < 0) {
    if (bad_wr)
     *bad_wr = w;
    return -ret;
   }
  }
#endif
  struct ibv_send_wr one = *w, *bad = NULL;
  one.next = NULL;
  one.send_flags &= ~NPR_ORDER_HINT_MASK;
  {
   ret=npr_native_fallback_guard(qp,w);if(ret){if(bad_wr)*bad_wr=w;return ret;}

   struct npr_identity_spec spec={.kind=NPR_ID_PASS,.lane=NPR_LANE_SQ,
    .user_wr_id=w->wr_id,.visible=!!(w->send_flags&IBV_SEND_SIGNALED)||npr_qp_sig_all(nce,qp)};
   switch(w->opcode){
    case IBV_WR_RDMA_READ:spec.opcode=IBV_WC_RDMA_READ;break;
    case IBV_WR_RDMA_WRITE:case IBV_WR_RDMA_WRITE_WITH_IMM:spec.opcode=IBV_WC_RDMA_WRITE;break;
    case IBV_WR_ATOMIC_CMP_AND_SWP:spec.opcode=IBV_WC_COMP_SWAP;break;
    case IBV_WR_ATOMIC_FETCH_AND_ADD:spec.opcode=IBV_WC_FETCH_ADD;break;
    default:spec.opcode=IBV_WC_SEND;break;
   }
   struct npr_identity *id=npr_identity_prepare(nce,qp,qp->send_cq,&spec);
   if(!id){*bad_wr=w;return errno?errno:ENOMEM;}
   one.wr_id=id->token;one.send_flags|=IBV_SEND_SIGNALED;
   ret=real(qp,&one,&bad);
   if(ret)npr_identity_abort(id);else npr_identity_accept(id);
  }
		if (ret) {
			*bad_wr = w;
			return ret;
		}
	}
	return 0;
}

static int symrdma_post_recv(struct ibv_qp *qp,struct ibv_recv_wr *wr,struct ibv_recv_wr **bad_wr)
{
 struct symrdma_ctx_entry *saved;struct npr_ctx_entry *ce=NULL;
 struct ibv_recv_wr *w;int rc=ENOSYS,borrowed=0;
 int (*real)(struct ibv_qp *,struct ibv_recv_wr *,struct ibv_recv_wr **)=NULL;
 npr_progress_lock();
 ce=npr_ctx_get(qp->context);if(!ce){if(bad_wr)*bad_wr=wr;rc=ENOMEM;goto out;}
 if (__builtin_expect(!ce->non_atomic_posted, 0)) ce->non_atomic_posted = 1;
 rc=npr_posting_enter(ce);if(rc){if(bad_wr)*bad_wr=wr;goto out;}borrowed=1;
 if(npr_rdv_post_recv(ce,qp,wr,bad_wr,&rc))goto out;
 for(saved=ctx_list;saved;saved=saved->next)if(saved->ctx==qp->context){real=saved->real_post_recv;break;}
 if(!real){if(bad_wr)*bad_wr=wr;rc=ENOSYS;goto out;}
 for(w=wr;w;w=w->next){
  struct ibv_recv_wr one=*w,*bad=NULL;struct ibv_sge *sg=NULL;
  struct npr_sr_owner *hold=NULL;struct npr_identity *id;
  struct npr_identity_spec spec={.kind=NPR_ID_RECV,.lane=NPR_LANE_RQ,.visible=1,.user_wr_id=w->wr_id,.opcode=IBV_WC_RECV};
  if(w->num_sge<0||w->num_sge>1024||(w->num_sge&&!w->sg_list)){rc=EINVAL;goto fail;}
  if(w->num_sge){sg=malloc(sizeof(*sg)*(unsigned)w->num_sge);if(!sg){rc=ENOMEM;goto fail;}memcpy(sg,w->sg_list,sizeof(*sg)*(unsigned)w->num_sge);}
  id=npr_identity_prepare(ce,qp,qp->recv_cq,&spec);
  if(!id){rc=errno?errno:ENOMEM;free(sg);goto fail;}
  rc=0;
  if(qp->qp_type!=IBV_QPT_RC||qp->srq){
   int i;for(i=0;i<w->num_sge;i++)if(npr_mr_by_lkey(sg[i].lkey)||(sg[i].length&&npr_mr_admission_closing(qp->pd,sg[i].lkey))){rc=EOPNOTSUPP;break;}
  }else rc=npr_sr_prepare(qp,sg,(unsigned)w->num_sge,1,&hold);
  if(rc){npr_identity_abort(id);free(sg);goto fail;}
  id->spec.resource=hold;id->spec.release=npr_sr_release;
  one.next=NULL;one.sg_list=sg;one.wr_id=id->token;
  rc=real(qp,&one,&bad);free(sg);
  if(rc){npr_identity_abort(id);goto fail;}
  npr_identity_accept(id);
#if SYMRDMA_TEST_INJECT
  npr_rdv_native_recv_posted(ce,qp);
#endif
  continue;
fail:if(bad_wr)*bad_wr=w;goto out;
 }
 rc=0;
out:if(borrowed)npr_posting_leave(ce);npr_progress_unlock();npr_progress_wake();return rc;
}

static __thread int in_create_cq;

static const struct npr_rdv_actor_ops npr_rdv_real_actor_ops={
 .register_qp=sir_app_rdv_register,.capability=sir_app_rdv_capability,.native_arrival=crdv_native_arrival,
 .offer_snapshot=crdv_offer_snapshot,.offer_reply=crdv_offer_reply,
 .close=crdv_registration_close,.free=sir_app_rdv_registration_free,
 .update_attrs=crdv_registration_update_attrs,.stats=crdv_stats_snapshot,
 .final_stats=crdv_registration_final_stats,.wake_actor=sir_app_rdv_wake
};
static void __attribute__((constructor)) npr_rdv_runtime_init(void)
{npr_rdv_service_config(&npr_rdv_real_actor_ops,1);}

void npr_application_pump(void)
{
 npr_qp_connection_progress();
 npr_sr_progress();
 npr_mr_retire_progress();
 npr_identity_progress(NULL);
 struct npr_ctx_entry *ce;
 for(ce=npr_ctx_list;ce;ce=ce->next) {
  struct npr_cq_entry *cq;
  /* Detached cleanup owns no provider pointer and remains retryable after
   * close. Native CQ polling/dispatch below requires a live open context. */
  npr_identity_progress(ce);
  if(!ce->ctx || ce->closing) continue;
  for(cq=ce->cqs;cq;cq=cq->next) if(!sir_is_internal_cq(cq->cq)) {
   if(!npr_progress_cq_caller_driven(cq->cq) || npr_rdv_has_active())
    (void)npr_drain_cq(ce,cq);
   /* A synchronous PIN/carrier result can exist without a native CQ event.
    * Caller-driven native polling must never skip software publication. */
   if(cq->none_public_events)
   npr_progress_ready(cq->cq);
  }
 }
}
static int symrdma_req_notify_cq(struct ibv_cq *cq,int solicited)
{
 int rc;
 npr_progress_lock();rc=npr_progress_notify(cq,solicited);npr_progress_unlock();return rc;
}

/* SIR can start or reconnect while the application installs its hooks.
 * Snapshot the immutable native callbacks without entering the API gate. */
NPRDMA_INTERNAL void npr_transport_native_ops(struct ibv_context *ctx,
					      struct ctrans_ops *ops)
{
	struct symrdma_ctx_entry *e;

	pthread_mutex_lock(&ctx_hooks_mu);
	for (e = ctx_list; e; e = e->next)
		if (e->ctx == ctx)
			break;
	ops->post_send = symrdma_post_send_hooked(ctx) ?
		(e ? e->real_post_send : NULL) : ctx->ops.post_send;
	ops->post_recv = ctx->ops.post_recv == symrdma_post_recv ?
		(e ? e->real_post_recv : NULL) : ctx->ops.post_recv;
	ops->poll_cq = symrdma_poll_cq_hooked(ctx) ?
		(e ? e->real_poll_cq : NULL) : ctx->ops.poll_cq;
	ops->req_notify_cq = ctx->ops.req_notify_cq == symrdma_req_notify_cq ?
		(e ? e->real_req_notify_cq : NULL) : ctx->ops.req_notify_cq;
	pthread_mutex_unlock(&ctx_hooks_mu);
}

int symrdma_ensure_ctx_hooks(struct ibv_context *ctx)
{
	struct symrdma_ctx_entry *e = NULL;
	struct npr_ctx_entry *ne = NULL;
	int found = 0;

	for (ne = npr_ctx_list; ne; ne = ne->next)
		if (ne->ctx == ctx)
			break;
	pthread_mutex_lock(&ctx_hooks_mu);
	for (e = ctx_list; e; e = e->next)
		if (e->ctx == ctx) {
			found = 1;
			break;
		}
	if (!found && !symrdma_post_send_hooked(ctx)) {
		e = calloc(1, sizeof(*e));
		if (!e) {
			pthread_mutex_unlock(&ctx_hooks_mu);
			return ENOMEM;
		}
		if (e) {
			e->ctx = ctx;
			e->real_post_send = ctx->ops.post_send;
			e->next = ctx_list;
			ctx_list = e;
			if (ne && !ne->real_post_send)
				ne->real_post_send = e->real_post_send;
   if (npr_progress_order_single_owner() &&
       (!SYMRDMA_ORDERING || npr_progress_order_strict_setting() == NPR_ORDER_STRICT_OFF))
    ctx->ops.post_send = symrdma_post_send_owner_read;
   else
    ctx->ops.post_send = symrdma_post_send;
			if (debug_on())
				fprintf(stderr,
					"[nprdma] replacing context->ops.post_send (paper §4.1 inline function interception)\n");
		}
	} else if (found && e && ne && !ne->real_post_send) {
		ne->real_post_send = e->real_post_send;
	}
 if(e && !e->real_post_recv && ctx->ops.post_recv!=symrdma_post_recv){
  e->real_post_recv=ctx->ops.post_recv;ctx->ops.post_recv=symrdma_post_recv;
 }
 if(ne && e && !ne->real_post_recv)ne->real_post_recv=e->real_post_recv;

	if (ne && !ne->real_req_notify_cq && ctx->ops.req_notify_cq != symrdma_req_notify_cq) {
		ne->real_req_notify_cq = ctx->ops.req_notify_cq;
		if (e)
			e->real_req_notify_cq = ne->real_req_notify_cq;
		ctx->ops.req_notify_cq = symrdma_req_notify_cq;
	}
	if (ne && !ne->real_poll_cq && !symrdma_poll_cq_hooked(ctx)) {
		ne->real_poll_cq = ctx->ops.poll_cq;
		if (e)
			e->real_poll_cq = ne->real_poll_cq;
  ctx->ops.poll_cq=npr_progress_order_single_owner()?
   symrdma_poll_cq_owner:symrdma_poll_cq;
		if (debug_on())
			fprintf(stderr,
				"[nprdma] replacing context->ops.poll_cq (M2 CQ interception)\n");
	}
 pthread_mutex_unlock(&ctx_hooks_mu);
 return (!ne || !e) ? ENOMEM : 0;
}

static struct ibv_cq *ibv_create_cq_impl(struct ibv_context *context,int cqe,void *cq_context,struct ibv_comp_channel *channel,int comp_vector);
struct ibv_cq *ibv_create_cq(struct ibv_context *context,int cqe,void *cq_context,struct ibv_comp_channel *channel,int comp_vector)
{
 npr_progress_lock();
 struct ibv_cq *cq=ibv_create_cq_impl(context,cqe,cq_context,channel,comp_vector);
 npr_progress_unlock();
 return cq;
}
static struct ibv_cq *ibv_create_cq_impl(struct ibv_context *context, int cqe,
			     void *cq_context, struct ibv_comp_channel *channel,
			     int comp_vector)
{
	static struct ibv_cq *(*real_fn)(struct ibv_context *, int, void *,
					 struct ibv_comp_channel *, int);
	struct ibv_cq *cq;
	struct ibv_comp_channel *provider_channel;
	int cqe_x3;

	if (!real_fn)
		real_fn = dlvsym(RTLD_NEXT, "ibv_create_cq", "IBVERBS_1.1");
	if (!real_fn)
		return NULL;

	if (in_create_cq)
		return real_fn(context, cqe, cq_context, channel, comp_vector);

	if(cqe < 0 || cqe > INT_MAX/3) {errno=EINVAL;return NULL;}
	errno=0;
	provider_channel=npr_progress_cq_provider_channel(context,channel);
	if(!provider_channel && errno) return NULL;
	cqe_x3 = cqe * 3;
	if (cqe_x3 < 4) cqe_x3 = 4;
	in_create_cq = 1;
	cq = real_fn(context, cqe_x3, cq_context, provider_channel, comp_vector);
	in_create_cq = 0;
	if(!cq) {int saved=errno;npr_progress_cq_prepare_cancel(context,channel,provider_channel);errno=saved;return NULL;}
	if (cq) {
		struct npr_ctx_entry *ne = npr_ctx_get(context);

		if(!ne) {
   int (*destroy)(struct ibv_cq *)=dlvsym(RTLD_NEXT,"ibv_destroy_cq","IBVERBS_1.1");
   if(destroy) {destroy(cq);} npr_progress_cq_prepare_cancel(context,channel,provider_channel);errno=ENOMEM;return NULL;
  }
  if(!npr_cq_get(ne,cq)) {
   int (*destroy)(struct ibv_cq *)=dlvsym(RTLD_NEXT,"ibv_destroy_cq","IBVERBS_1.1");
   if(destroy) {destroy(cq);}
   npr_progress_cq_prepare_cancel(context,channel,provider_channel);errno=ENOMEM;return NULL;
  }
  npr_cq_note_depth(ne, cq, cqe);
  { struct npr_cq_entry *gate=npr_cq_get(ne,cq);
   if(!gate || gate->cap < (unsigned)cqe*3+NPR_GATE_SLACK ||
      !gate->ready_overflow || gate->ready_cap < (unsigned)(cq->cqe>0?cq->cqe:1)) {
    int (*destroy)(struct ibv_cq *)=dlvsym(RTLD_NEXT,"ibv_destroy_cq","IBVERBS_1.1");
    if(destroy) {destroy(cq);}
    npr_cq_destroy(ne,cq);npr_progress_cq_prepare_cancel(context,channel,provider_channel);errno=ENOMEM;return NULL;
   }
  }
  symrdma_ensure_ctx_hooks(context);
  if(npr_progress_cq_attach(cq,channel,ne) || npr_progress_start(npr_application_pump)) {
   int (*destroy)(struct ibv_cq *)=dlvsym(RTLD_NEXT,"ibv_destroy_cq","IBVERBS_1.1");
   cq->channel=provider_channel;
   if(destroy) {destroy(cq);}
   npr_progress_cq_detach(cq);if(ne)npr_cq_destroy(ne,cq);npr_progress_cq_prepare_cancel(context,channel,provider_channel);errno=ENOMEM;return NULL;
  }
		if (debug_on())
			fprintf(stderr,
				"[nprdma] ibv_create_cq → cqe %d→%d (3×, paper §4.1)\n",
				cqe, cqe_x3);
	}
	return cq;
}

static int ibv_destroy_cq_impl(struct ibv_cq *cq);
int ibv_destroy_cq(struct ibv_cq *cq)
{
 npr_progress_lock();
 npr_progress_quiesce();
 int rc=ibv_destroy_cq_impl(cq);
 npr_progress_unlock();
 return rc;
}
static int ibv_destroy_cq_impl(struct ibv_cq *cq)
{
	static int (*real_fn)(struct ibv_cq *);
	struct npr_ctx_entry *ne = NULL;
	int ret;

	if (!real_fn)
		real_fn = dlvsym(RTLD_NEXT, "ibv_destroy_cq", "IBVERBS_1.1");
	if (!real_fn)
		return -1;
	for (ne = npr_ctx_list; ne; ne = ne->next)
		if (ne->ctx == cq->context)
			break;
 /* A provider rejects a CQ still attached to a QP before waiting for event
  * acknowledgements. Preserve that order for the public event proxy too. */
 if(npr_qp_connection_cq_live(cq))return EBUSY;
	if(ne&&npr_identity_cq_busy(ne,cq))return EBUSY;
	if(npr_progress_cq_can_destroy(cq)) return EBUSY;
 struct ibv_comp_channel *public_channel=cq->channel;
 cq->channel=npr_progress_cq_native_channel(cq);
 ret = real_fn(cq);
 if(ret) {cq->channel=public_channel;npr_progress_cq_destroy_abort(cq);}
 else {
  if (owner_entry.poll_cq == cq) {
   owner_entry.poll_cq = NULL;
   owner_entry.poll_ctx = NULL;
   owner_entry.poll_entry = NULL;
  }
  npr_progress_cq_detach(cq);
 }
	if (ne && !ret)
		npr_cq_destroy(ne, cq);
	if (debug_on())
		fprintf(stderr, "[nprdma] ibv_destroy_cq → %d\n", ret);
	return ret;
}

static struct ibv_cq_ex *symrdma_create_cq_ex(struct ibv_context *context,
					      struct ibv_cq_init_attr_ex *cq_attr)
{
	(void)context;
	(void)cq_attr;
	errno = EOPNOTSUPP;
	return NULL;
}

struct ibv_context *ibv_open_device(struct ibv_device *device)
{
	static struct ibv_context *(*real_fn)(struct ibv_device *);
	struct verbs_context *vctx;
	struct ibv_context *ctx;
	if (!real_fn)
		real_fn = dlvsym(RTLD_NEXT, "ibv_open_device", "IBVERBS_1.1");
	if (!real_fn)
		return NULL;

	ctx = real_fn(device);
	if (!ctx)
		return NULL;

	vctx = (struct verbs_context *)
		((char *)ctx - offsetof(struct verbs_context, context));
	if (vctx->create_cq_ex) {
		vctx->create_cq_ex = symrdma_create_cq_ex;
		if (debug_on())
			fprintf(stderr,
				"[nprdma] replacing verbs_context->create_cq_ex (audit D3)\n");
	}

	if (vctx->create_qp_ex) {
		g_real_create_qp_ex = vctx->create_qp_ex;
		vctx->create_qp_ex = symrdma_create_qp_ex_all;
		if (debug_on())
			fprintf(stderr,
				"[nprdma] replacing verbs_context->create_qp_ex (legacy posting)\n");
	}
	return ctx;
}
