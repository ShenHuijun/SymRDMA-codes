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

static __thread int in_create_qp;

static struct ibv_qp *ibv_create_qp_impl(struct ibv_pd *pd,struct ibv_qp_init_attr *init_attr);
struct ibv_qp *ibv_create_qp(struct ibv_pd *pd,struct ibv_qp_init_attr *init_attr)
{
 if(in_create_qp)return ibv_create_qp_impl(pd,init_attr);
 npr_progress_lock();
 struct ibv_qp *qp=ibv_create_qp_impl(pd,init_attr);
 npr_progress_unlock();
 return qp;
}
static struct ibv_qp *ibv_create_qp_impl(struct ibv_pd *pd,
                                     struct ibv_qp_init_attr *init_attr)
{
 static struct ibv_qp *(*real_fn)(struct ibv_pd *,struct ibv_qp_init_attr *);
 struct npr_qp_connection *connection;
 struct npr_ctx_entry *ce;
 struct ibv_qp_init_attr a;
 struct ibv_qp *qp;
 if(!real_fn)real_fn=dlvsym(RTLD_NEXT,"ibv_create_qp","IBVERBS_1.1");
 if(!real_fn){errno=ENOSYS;return NULL;}
 if(in_create_qp||!init_attr||init_attr->qp_type!=IBV_QPT_RC)
  return real_fn(pd,init_attr);
 if(init_attr->cap.max_send_wr>UINT32_MAX/3||init_attr->cap.max_recv_wr>(UINT32_MAX-2)/3){errno=EINVAL;return NULL;}
 ce=npr_ctx_get(pd->context);if(!ce){errno=ENOMEM;return NULL;}
 if(ce->closing){errno=EBUSY;return NULL;}
 int limits_rc=npr_qp_limits_load(&ce->qp_limits,pd->context,ibv_query_device);
 if(limits_rc){errno=limits_rc;return NULL;}
 pthread_mutex_lock(&lock);int rc=symrdma_ensure_ctx_hooks(pd->context);pthread_mutex_unlock(&lock);
 if(rc){errno=rc;return NULL;}
 int has_exports = 0;
 rc = npr_prepare_pd_views(pd, &has_exports);
 if (rc) { errno = rc; return NULL; }
 connection=npr_qp_connection_prepare(ce,pd,init_attr->cap.max_send_wr,init_attr->sq_sig_all);
 if(!connection)return NULL;
 npr_qp_connection_set_srq(connection, init_attr->srq != NULL);
 a=*init_attr;a.cap.max_send_wr*=3;a.cap.max_recv_wr*=3;
 if(!a.srq){
  if(a.cap.max_send_wr<2)a.cap.max_send_wr=2;
  a.cap.max_recv_wr+=2;
 }
 /* Hidden notification and in-band bootstrap WQEs need at least one SGE.
  * Keep the caller-visible caps unchanged. */
 if(a.cap.max_send_wr&&!a.cap.max_send_sge)a.cap.max_send_sge=1;
 if(a.cap.max_recv_wr&&!a.cap.max_recv_sge)a.cap.max_recv_sge=1;
 in_create_qp=1;qp=real_fn(pd,&a);in_create_qp=0;
 struct ibv_qp_cap actual=a.cap;
 if(!qp){int saved=errno;npr_qp_connection_abort(connection);errno=saved;return NULL;}
 init_attr->cap.max_send_wr=npr_qp_logical_send_depth(actual.max_send_wr);
 npr_qp_connection_caps(connection,&init_attr->cap,&actual);
 npr_qp_connection_commit(connection,qp);
 if (has_exports) sir_export_notify(1);
 npr_none_ring_qp_create(ce,qp,init_attr->cap.max_send_wr,init_attr->sq_sig_all);
 npr_none_write_qp_create(ce,qp,init_attr->cap.max_send_wr,init_attr->sq_sig_all);
 npr_none_write_prepare(ce,qp);
 npr_none_version_qp_create(ce,qp,init_attr->cap.max_send_wr,init_attr->sq_sig_all);
 npr_none_version_prepare(ce,qp);
 return qp;
}

static void npr_qp_boot_cleanup(struct npr_qp_connection *c);
static void npr_boot_cancel_watch(struct npr_qp_connection *c, int join_if_empty);
static int ibv_destroy_qp_impl(struct ibv_qp *qp);
int ibv_destroy_qp(struct ibv_qp *qp)
{
 struct npr_ctx_entry *ce;int rc;
 npr_progress_lock();
 for(ce=npr_ctx_list;ce;ce=ce->next)if(ce->ctx==qp->context)break;
 if(ce&&(ce->posting_blocked||ce->closing)){npr_progress_unlock();return EBUSY;}
 if(ce)ce->posting_blocked++;
 rc=npr_posting_wait(ce);
 /* A concurrent context close may have won the gate while preparation was
  * finishing. Otherwise retain a lifecycle borrow across teardown yields. */
 if(!rc&&ce&&ce->closing)rc=EBUSY;
 if(!rc){
  if(ce)ce->posting_refs++;
  /* First settle the accepted prefix of any existing posting transaction.
   * The posting guard rejects new API calls; accepted engine/actor work
   * continues independently while the finite source frontier drains. */
  (void)npr_rdv_control_drain_qp(qp);
  npr_progress_quiesce();rc=ibv_destroy_qp_impl(qp);
  if(ce)npr_posting_leave(ce);
 }
 if(ce)ce->posting_blocked--;
 npr_progress_unlock();npr_progress_wake();return rc;
}
static int ibv_destroy_qp_impl(struct ibv_qp *qp)
{
	static int (*real_fn)(struct ibv_qp *);
	struct npr_ctx_entry *ne = NULL;
	uint32_t qp_num;
	int ret;

	if (!real_fn)
		real_fn = dlvsym(RTLD_NEXT, "ibv_destroy_qp", "IBVERBS_1.1");
	if (!real_fn)
		return -1;
	qp_num = qp->qp_num;
    struct npr_qp_connection *connection=npr_qp_connection_find(qp);
    int check=npr_qp_connection_modify_check(connection);if(check)return check;
    npr_boot_cancel_watch(connection, 1);
    npr_qp_connection_destroying(connection);
	for (ne = npr_ctx_list; ne; ne = ne->next)
		if (ne->ctx == qp->context)
			break;
    struct npr_qp_state *old_state=ne?npr_qp_state_find(ne,qp):NULL;
    uint64_t old_generation=npr_identity_qp_known_generation(qp);
/* No logical cancellation before native success: a rejected destroy must
     * leave the live QP and its software owners intact. */
	ret = real_fn(qp);
    int saved_errno=errno;
    if (!ret) {
     npr_owner_cache_forget_qp(qp);
     npr_qp_boot_cleanup(connection);
     npr_qp_connection_stopped(connection);
    } else npr_qp_connection_destroy_failed(connection);
    errno=saved_errno;
	if (ne) {
  if (!ret) {
   npr_qp_native_discard(ne,qp,qp_num,old_generation,old_state,1);
  }
 }
	if (debug_on())
		fprintf(stderr, "[nprdma] ibv_destroy_qp → %d\n", ret);
	return ret;
}

#define NPR_BOOT_MAGIC      0x53594d52444d4131ULL
#define NPR_BOOT_VERSION    1u
#define NPR_BOOT_F_REUSE    1u
#define NPR_BOOT_TIMEOUT_MS 2000

struct npr_boot_msg {
 uint64_t magic;
 uint16_t version;
 uint8_t  phase;
 uint8_t  flags;
 uint32_t ctrl_qpn;
 uint32_t atomic_app_qpn;
 uint32_t atomic_svc_qpn;
 uint64_t sid_share;
 uint8_t  gid[16];
 uint8_t  gid_valid;
 uint8_t  pad1[3];
 uint32_t rq_psn;
 uint8_t  pad[8];
};
_Static_assert(sizeof(struct npr_boot_msg) == 64, "npr_boot_msg must be 64 bytes");

struct npr_boot_buf {
 struct npr_boot_msg tx1;
 struct npr_boot_msg tx2;
 struct npr_boot_msg rx1;
 struct npr_boot_msg rx2;
};

static int64_t npr_boot_now_ms(void)
{
 struct timespec ts;
 clock_gettime(CLOCK_MONOTONIC, &ts);
 return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void npr_qp_boot_cleanup(struct npr_qp_connection *c)
{
 struct ibv_mr *mr = NULL;
 void *buf = NULL;
 if (!c) return;
 npr_qp_connection_boot_clear(c, &mr, &buf);
 if (mr) (void)npr_provider_dereg_mr(mr);
 free(buf);
}

static int npr_qp_boot_post_recvs(struct npr_ctx_entry *ce,
                                  struct npr_qp_connection *c,
                                  struct ibv_qp *qp)
{
 struct npr_boot_buf *buf;
 struct ibv_mr *mr;
 struct ibv_sge sge[2];
 struct ibv_recv_wr wr[2], *bad = NULL;
 int rc;

 if (!ce || !ce->real_post_recv || !c || !qp || !qp->pd)
  return EINVAL;
 npr_qp_boot_cleanup(c);
 buf = calloc(1, sizeof(*buf));
 if (!buf)
  return ENOMEM;
 mr = npr_provider_reg_mr_iova2(qp->pd, buf, sizeof(*buf),
                                (uintptr_t)buf, IBV_ACCESS_LOCAL_WRITE);
 if (!mr) {
  rc = errno ? errno : ENOMEM;
  free(buf);
  return rc;
 }
 memset(sge, 0, sizeof(sge));
 memset(wr, 0, sizeof(wr));
 sge[0].addr = (uintptr_t)&buf->rx1;
 sge[0].length = sizeof(buf->rx1);
 sge[0].lkey = mr->lkey;
 wr[0].wr_id = NPR_BOOT_WRID_RECV1;
 wr[0].sg_list = &sge[0];
 wr[0].num_sge = 1;
 wr[0].next = &wr[1];

 sge[1].addr = (uintptr_t)&buf->rx2;
 sge[1].length = sizeof(buf->rx2);
 sge[1].lkey = mr->lkey;
 wr[1].wr_id = NPR_BOOT_WRID_RECV2;
 wr[1].sg_list = &sge[1];
 wr[1].num_sge = 1;
 wr[1].next = NULL;

 rc = ce->real_post_recv(qp, &wr[0], &bad);
 if (rc) {
  int err = rc > 0 ? rc : (errno ? errno : EIO);
  (void)npr_provider_dereg_mr(mr);
  free(buf);
  return err;
 }
 npr_qp_connection_boot_set(c, mr, buf, 1);
 return 0;
}

struct npr_boot_poll_state {
 int send1_done, send2_done, recv1_done, recv2_done;
 enum ibv_wc_status send1_st, send2_st, recv1_st, recv2_st;
 uint32_t recv1_len, recv2_len;
};

static int npr_boot_stash_wc(struct npr_cq_entry *cqe, const struct ibv_wc *wc)
{
 if (!cqe) return 0;
 if (cqe->none_native_count < 16) {
  cqe->none_native_wc[cqe->none_native_count++] = *wc;
  return 0;
 }
 if (cqe->none_native_pos > 0) {
  unsigned n = cqe->none_native_count - cqe->none_native_pos;
  memmove(cqe->none_native_wc, cqe->none_native_wc + cqe->none_native_pos,
          n * sizeof(*wc));
  cqe->none_native_pos = 0;
  cqe->none_native_count = n;
  if (cqe->none_native_count < 16) {
   cqe->none_native_wc[cqe->none_native_count++] = *wc;
   return 0;
  }
 }
 return npr_gate_push_wc_lane(cqe, wc, !!(wc->opcode & IBV_WC_RECV));
}

enum npr_boot_watch_state {
 NPR_BOOT_LISTENING = 0,
 NPR_BOOT_PASSIVE_RUNNING = 1,
 NPR_BOOT_DONE = 2,
 NPR_BOOT_FAILED = 3,
};

struct npr_boot_watch {
 struct npr_boot_watch *next;
 struct npr_ctx_entry *ce;
 struct npr_qp_connection *c;
 struct ibv_qp *qp;
 struct npr_cq_entry *send_cqe;
 struct npr_cq_entry *recv_cqe;
 struct ibv_mr *boot_mr;
 struct npr_boot_buf *boot_buf;
 int (*real_modify_qp)(struct ibv_qp *, struct ibv_qp_attr *, int);
 uint8_t port_num;
 uint8_t is_global;
 uint8_t dgid[16];
 uint16_t dlid;
 int sgid_index;
 uint32_t local_rq_psn;
 uint8_t max_rd_atomic;
 int state;
 int err;
 int recv1_arrived;
 enum ibv_wc_status recv1_st;
 uint32_t recv1_len;
 int64_t deadline_ms;
};

static pthread_once_t g_boot_sync_once = PTHREAD_ONCE_INIT;
static pthread_mutex_t g_boot_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_boot_cv;
static struct npr_boot_watch *g_boot_watches;
static pthread_t g_boot_thread;
static int g_boot_thread_live;
static int g_boot_thread_joinable;

static void npr_boot_sync_init_fn(void)
{
 pthread_condattr_t attr;
 pthread_condattr_init(&attr);
 pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);
 pthread_cond_init(&g_boot_cv, &attr);
 pthread_condattr_destroy(&attr);
}

static void npr_boot_sync_init(void)
{
 pthread_once(&g_boot_sync_once, npr_boot_sync_init_fn);
}

static int npr_boot_deliver_other_qp(const struct ibv_wc *wc)
{
 int delivered = 0;
 npr_boot_sync_init();
 pthread_mutex_lock(&g_boot_mu);
 for (struct npr_boot_watch *w = g_boot_watches; w; w = w->next) {
  if (w->qp && w->qp->qp_num == wc->qp_num && w->state == NPR_BOOT_LISTENING) {
   if (wc->wr_id == NPR_BOOT_WRID_RECV1 && !w->recv1_arrived) {
    w->recv1_arrived = 1;
    w->recv1_st = wc->status;
    w->recv1_len = wc->byte_len;
    pthread_cond_broadcast(&g_boot_cv);
   }
   delivered = 1;
   break;
  }
 }
 pthread_mutex_unlock(&g_boot_mu);
 return delivered;
}

static int npr_boot_poll_cq(struct npr_ctx_entry *ce, struct ibv_cq *cq,
                            struct npr_cq_entry *cqe, struct ibv_qp *qp,
                            struct npr_boot_poll_state *st)
{
 struct ibv_wc wc;
 int n;

 for (;;) {
  n = ce->real_poll_cq(cq, 1, &wc);
  if (n < 0)
   return EIO;
  if (n == 0)
   return 0;
  if (wc.qp_num == qp->qp_num &&
      (wc.wr_id & NPR_BOOT_WRID_MASK) == NPR_BOOT_WRID_MAGIC) {
   switch (wc.wr_id) {
   case NPR_BOOT_WRID_SEND1:
    st->send1_done = 1; st->send1_st = wc.status; break;
   case NPR_BOOT_WRID_SEND2:
    st->send2_done = 1; st->send2_st = wc.status; break;
   case NPR_BOOT_WRID_RECV1:
    st->recv1_done = 1; st->recv1_st = wc.status; st->recv1_len = wc.byte_len; break;
   case NPR_BOOT_WRID_RECV2:
    st->recv2_done = 1; st->recv2_st = wc.status; st->recv2_len = wc.byte_len; break;
   default:
    break;
   }
  } else if ((wc.wr_id & NPR_BOOT_WRID_MASK) == NPR_BOOT_WRID_MAGIC &&
             npr_boot_deliver_other_qp(&wc)) {
   /* Delivered to another listening QP sharing this CQ. */
  } else {
   (void)npr_boot_stash_wc(cqe, &wc);
  }
 }
}

static int npr_boot_wait_phase(struct npr_ctx_entry *ce, struct ibv_qp *qp,
                               struct npr_cq_entry *send_cqe,
                               struct npr_cq_entry *recv_cqe,
                               struct npr_boot_poll_state *st,
                               int phase, int64_t deadline_ms,
                               int hold_progress_lock)
{
 int spin = 0;

 for (;;) {
  int rc = npr_boot_poll_cq(ce, qp->send_cq, send_cqe, qp, st);
  if (rc) return rc;
  if (qp->recv_cq != qp->send_cq) {
   rc = npr_boot_poll_cq(ce, qp->recv_cq, recv_cqe, qp, st);
   if (rc) return rc;
  }
  if (phase == 1) {
   if (st->send1_done && st->send1_st != IBV_WC_SUCCESS)
    return EPROTO;
   if (st->recv1_done && st->recv1_st != IBV_WC_SUCCESS)
    return EPROTO;
   if (st->send1_done && st->recv1_done)
    return 0;
  } else {
   if (st->send2_done && st->send2_st != IBV_WC_SUCCESS)
    return EPROTO;
   if (st->recv2_done && st->recv2_st != IBV_WC_SUCCESS)
    return EPROTO;
   if (st->send2_done && st->recv2_done)
    return 0;
  }
  if (npr_boot_now_ms() >= deadline_ms)
   return ETIMEDOUT;
  if (spin < 200) {
   spin++;
  } else {
   struct timespec ts = { .tv_sec = 0, .tv_nsec = 100000 };
   if (hold_progress_lock) {
    unsigned depth = npr_progress_wait_begin();
    nanosleep(&ts, NULL);
    npr_progress_wait_end(depth);
   } else {
    nanosleep(&ts, NULL);
   }
  }
 }
}

static int npr_boot_post_send(struct npr_ctx_entry *ce, struct ibv_qp *qp,
                              struct ibv_mr *mr, struct npr_boot_msg *msg,
                              uint64_t wr_id)
{
 struct ibv_sge sge = {
  .addr = (uintptr_t)msg,
  .length = sizeof(*msg),
  .lkey = mr->lkey,
 };
 struct ibv_send_wr wr, *bad = NULL;
 int rc;

 memset(&wr, 0, sizeof(wr));
 wr.wr_id = wr_id;
 wr.sg_list = &sge;
 wr.num_sge = 1;
 wr.opcode = IBV_WR_SEND;
 wr.send_flags = IBV_SEND_SIGNALED;
 rc = ce->real_post_send(qp, &wr, &bad);
 return rc ? (rc > 0 ? rc : (errno ? errno : EIO)) : 0;
}

static void npr_qp_boot_fail_to_err(struct npr_ctx_entry *ce,
                                    struct npr_qp_connection *c,
                                    struct ibv_qp *qp,
                                    struct npr_cq_entry *send_cqe,
                                    struct npr_cq_entry *recv_cqe,
                                    struct npr_boot_poll_state *st,
                                    int send1_posted, int send2_posted,
                                    int (*real_modify_qp)(struct ibv_qp *,
                                                          struct ibv_qp_attr *, int),
                                    int update_conn)
{
 struct ibv_qp_attr err_attr;
 int64_t drain_until;

 memset(&err_attr, 0, sizeof(err_attr));
 err_attr.qp_state = IBV_QPS_ERR;
 if (real_modify_qp && !real_modify_qp(qp, &err_attr, IBV_QP_STATE) && update_conn)
  npr_qp_connection_modified(c, &err_attr, IBV_QP_STATE);
 if (!st)
  return;
 drain_until = npr_boot_now_ms() + 20;
 while (npr_boot_now_ms() < drain_until) {
  (void)npr_boot_poll_cq(ce, qp->send_cq, send_cqe, qp, st);
  if (qp->recv_cq != qp->send_cq)
   (void)npr_boot_poll_cq(ce, qp->recv_cq, recv_cqe, qp, st);
  if (st->recv1_done && st->recv2_done &&
      (!send1_posted || st->send1_done) &&
      (!send2_posted || st->send2_done))
   break;
  struct timespec ts = { .tv_sec = 0, .tv_nsec = 100000 };
  nanosleep(&ts, NULL);
 }
}

static int npr_qp_boot_run_passive(struct npr_boot_watch *w)
{
 struct npr_boot_buf *buf = w->boot_buf;
 struct npr_boot_poll_state st;
 struct sir_inband_endpoint local_ep, peer_ep;
 struct ibv_qp_attr rts_attr;
 int role, is_primary = 0, rc = 0;
 int send1_posted = 0, send2_posted = 0;
 int64_t deadline_ms;
 uint32_t auto_sq_psn = 0;

 memset(&st, 0, sizeof(st));
 st.recv1_done = 1;
 st.recv1_st = w->recv1_st;
 st.recv1_len = w->recv1_len;

 if (st.recv1_st != IBV_WC_SUCCESS ||
     st.recv1_len != sizeof(struct npr_boot_msg) ||
     buf->rx1.magic != NPR_BOOT_MAGIC ||
     buf->rx1.version != NPR_BOOT_VERSION ||
     buf->rx1.phase != 1) {
  rc = EPROTO;
  goto fail;
 }

 /* Passive RDMA targets (e.g. ib_write_bw/ib_read_bw servers) only move
  * their RC QP to RTR. Promote RTR->RTS using the peer's exact rq_psn so we
  * can complete the in-band exchange without PSN mismatch. */
 memset(&rts_attr, 0, sizeof(rts_attr));
 rts_attr.qp_state = IBV_QPS_RTS;
 rts_attr.sq_psn = buf->rx1.rq_psn;
 rts_attr.timeout = 14;
 rts_attr.retry_cnt = 7;
 rts_attr.rnr_retry = 7;
 rts_attr.max_rd_atomic = w->max_rd_atomic;
 rc = w->real_modify_qp(w->qp, &rts_attr,
     IBV_QP_STATE | IBV_QP_SQ_PSN | IBV_QP_TIMEOUT |
     IBV_QP_RETRY_CNT | IBV_QP_RNR_RETRY | IBV_QP_MAX_QP_RD_ATOMIC);
 if (rc) {
  rc = rc > 0 ? rc : (errno ? errno : EIO);
  goto fail;
 }
 auto_sq_psn = buf->rx1.rq_psn;

 memset(&local_ep, 0, sizeof(local_ep));
 role = sir_inband_prepare(w->qp->context, w->qp->pd, w->port_num, w->sgid_index, &local_ep);
 if (role < 0) {
  rc = -role;
  goto fail;
 }
 is_primary = (role == SIR_INBAND_PRIMARY);

 if (is_primary) {
  if ((buf->rx1.flags & NPR_BOOT_F_REUSE) || !buf->rx1.ctrl_qpn) {
   rc = EPROTO;
   goto fail;
  }
  memset(&peer_ep, 0, sizeof(peer_ep));
  peer_ep.sid_share = buf->rx1.sid_share;
  peer_ep.ctrl_qpn = buf->rx1.ctrl_qpn;
  peer_ep.atomic_app_qpn = buf->rx1.atomic_app_qpn;
  peer_ep.atomic_svc_qpn = buf->rx1.atomic_svc_qpn;
  memcpy(peer_ep.gid, buf->rx1.gid, sizeof(peer_ep.gid));
  peer_ep.gid_valid = buf->rx1.gid_valid;
  rc = sir_inband_connect(&peer_ep, w->is_global, w->dgid, w->dlid);
  if (rc < 0) {
   rc = -rc;
   goto fail;
  }
 }

 deadline_ms = npr_boot_now_ms() + NPR_BOOT_TIMEOUT_MS;

 memset(&buf->tx1, 0, sizeof(buf->tx1));
 buf->tx1.magic = NPR_BOOT_MAGIC;
 buf->tx1.version = NPR_BOOT_VERSION;
 buf->tx1.phase = 1;
 buf->tx1.flags = is_primary ? 0 : NPR_BOOT_F_REUSE;
 buf->tx1.rq_psn = w->local_rq_psn;
 if (is_primary) {
  buf->tx1.ctrl_qpn = local_ep.ctrl_qpn;
  buf->tx1.atomic_app_qpn = local_ep.atomic_app_qpn;
  buf->tx1.atomic_svc_qpn = local_ep.atomic_svc_qpn;
  buf->tx1.sid_share = local_ep.sid_share;
  memcpy(buf->tx1.gid, local_ep.gid, sizeof(buf->tx1.gid));
  buf->tx1.gid_valid = local_ep.gid_valid;
 }
 rc = npr_boot_post_send(w->ce, w->qp, w->boot_mr, &buf->tx1, NPR_BOOT_WRID_SEND1);
 if (rc) goto fail;
 send1_posted = 1;
 rc = npr_boot_wait_phase(w->ce, w->qp, w->send_cqe, w->recv_cqe, &st, 1, deadline_ms, 0);
 if (rc) goto fail;

 memset(&buf->tx2, 0, sizeof(buf->tx2));
 buf->tx2.magic = NPR_BOOT_MAGIC;
 buf->tx2.version = NPR_BOOT_VERSION;
 buf->tx2.phase = 2;
 buf->tx2.flags = is_primary ? 0 : NPR_BOOT_F_REUSE;
 rc = npr_boot_post_send(w->ce, w->qp, w->boot_mr, &buf->tx2, NPR_BOOT_WRID_SEND2);
 if (rc) goto fail;
 send2_posted = 1;
 rc = npr_boot_wait_phase(w->ce, w->qp, w->send_cqe, w->recv_cqe, &st, 2, deadline_ms, 0);
 if (rc) goto fail;

 if (st.recv2_len != sizeof(struct npr_boot_msg) ||
     buf->rx2.magic != NPR_BOOT_MAGIC ||
     buf->rx2.version != NPR_BOOT_VERSION ||
     buf->rx2.phase != 2) {
  rc = EPROTO;
  goto fail;
 }

 if (is_primary) {
  rc = sir_inband_start_session();
  if (rc < 0) {
   rc = -rc;
   goto fail;
  }
 }
 rc = sir_control_ready();
 if (!rc && !is_primary && !sir_inband_peer_matches(w->is_global, w->dgid, w->dlid))
  rc = EPROTO;
 if (rc)
  goto fail;

 npr_progress_lock();
 npr_qp_boot_cleanup(w->c);
 npr_qp_connection_boot_mark_done(w->c);
 npr_qp_connection_boot_set_auto_rts(w->c, auto_sq_psn);
 if (npr_qp_connection_find(w->qp) == w->c)
  rc = npr_qp_data_resources(w->ce, w->qp);
 npr_progress_unlock();
 if (rc) {
  npr_qp_boot_fail_to_err(w->ce, w->c, w->qp, NULL, NULL, NULL, 0, 0, w->real_modify_qp, 0);
  return rc;
 }
 if (debug_on())
  fprintf(stderr, "[nprdma] in-band passive RTR bootstrap READY qp=%u (primary=%d)\n",
          w->qp->qp_num, is_primary);
 return 0;

fail:
 npr_qp_boot_fail_to_err(w->ce, w->c, w->qp, w->send_cqe, w->recv_cqe, &st,
                         send1_posted, send2_posted, w->real_modify_qp, 0);
 if (is_primary)
  sir_inband_abort();
 npr_progress_lock();
 npr_qp_boot_cleanup(w->c);
 npr_progress_unlock();
 if (debug_on())
  fprintf(stderr, "[nprdma] in-band passive RTR bootstrap FAILED qp=%u rc=%d\n",
          w->qp->qp_num, rc);
 return rc;
}

static void *npr_boot_watcher_main(void *arg)
{
 (void)arg;
 npr_boot_sync_init();
 pthread_mutex_lock(&g_boot_mu);
 for (;;) {
  struct npr_boot_watch *picked = NULL;
  int has_listening = 0;
  int64_t now = npr_boot_now_ms();

  for (struct npr_boot_watch *w = g_boot_watches; w; w = w->next) {
   if (w->state != NPR_BOOT_LISTENING)
    continue;
   has_listening = 1;
   if (!w->recv1_arrived && (!w->recv_cqe || w->recv_cqe->boot_busy == 0)) {
    struct ibv_wc wc;
    int n = w->ce->real_poll_cq(w->qp->recv_cq, 1, &wc);
    if (n == 1) {
     if ((wc.wr_id & NPR_BOOT_WRID_MASK) == NPR_BOOT_WRID_MAGIC) {
      for (struct npr_boot_watch *t = g_boot_watches; t; t = t->next) {
       if (t->qp && t->qp->qp_num == wc.qp_num && t->state == NPR_BOOT_LISTENING) {
        if (wc.wr_id == NPR_BOOT_WRID_RECV1 && !t->recv1_arrived) {
         t->recv1_arrived = 1;
         t->recv1_st = wc.status;
         t->recv1_len = wc.byte_len;
        }
        break;
       }
      }
     } else {
      (void)npr_boot_stash_wc(w->recv_cqe, &wc);
     }
    }
   }
   if (w->recv1_arrived) {
    int is_reuse = (w->recv1_st == IBV_WC_SUCCESS &&
                    w->recv1_len == sizeof(struct npr_boot_msg) &&
                    w->boot_buf->rx1.magic == NPR_BOOT_MAGIC &&
                    (w->boot_buf->rx1.flags & NPR_BOOT_F_REUSE));
    if (!is_reuse || sir_is_connected()) {
     picked = w;
     break;
    }
   } else if (now >= w->deadline_ms) {
    w->state = NPR_BOOT_FAILED;
    w->err = ETIMEDOUT;
    pthread_cond_broadcast(&g_boot_cv);
   }
  }

  if (picked) {
   int rc;
   picked->state = NPR_BOOT_PASSIVE_RUNNING;
   if (picked->send_cqe) picked->send_cqe->boot_busy++;
   if (picked->recv_cqe && picked->recv_cqe != picked->send_cqe) picked->recv_cqe->boot_busy++;
   pthread_mutex_unlock(&g_boot_mu);

   rc = npr_qp_boot_run_passive(picked);

   pthread_mutex_lock(&g_boot_mu);
   if (picked->send_cqe) picked->send_cqe->boot_busy--;
   if (picked->recv_cqe && picked->recv_cqe != picked->send_cqe) picked->recv_cqe->boot_busy--;
   picked->state = (rc == 0) ? NPR_BOOT_DONE : NPR_BOOT_FAILED;
   picked->err = rc;
   pthread_cond_broadcast(&g_boot_cv);
   continue;
  }

  if (!has_listening) {
   g_boot_thread_live = 0;
   pthread_cond_broadcast(&g_boot_cv);
   pthread_mutex_unlock(&g_boot_mu);
   return NULL;
  }

  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  ts.tv_nsec += 100000; /* 100 us */
  if (ts.tv_nsec >= 1000000000L) {
   ts.tv_sec += 1;
   ts.tv_nsec -= 1000000000L;
  }
  pthread_cond_timedwait(&g_boot_cv, &g_boot_mu, &ts);
 }
}

static int npr_boot_watch_register(
 struct npr_ctx_entry *ce, struct npr_qp_connection *c, struct ibv_qp *qp,
 int (*real_modify_qp)(struct ibv_qp *, struct ibv_qp_attr *, int))
{
 struct ibv_mr *boot_mr = NULL;
 void *boot_raw = NULL;
 int recv_posted = 0, boot_done = 0;
 uint8_t port_num = 1, is_global = 0, dgid[16];
 uint16_t dlid = 0;
 int sgid_index = 0;
 struct npr_boot_watch *w;

 if (!ce || !c || !qp || !ce->real_poll_cq || !ce->real_post_send)
  return 0;
 npr_qp_connection_boot_get(c, &boot_mr, &boot_raw, &recv_posted, &boot_done);
 if (!recv_posted || !boot_mr || !boot_raw)
  return 0;
 memset(dgid, 0, sizeof(dgid));
 if (npr_qp_connection_route_info(c, &port_num, &is_global, &sgid_index, dgid, &dlid))
  return 0;

 w = calloc(1, sizeof(*w));
 if (!w) return ENOMEM;
 w->ce = ce;
 w->c = c;
 w->qp = qp;
 w->send_cqe = npr_cq_get(ce, qp->send_cq);
 w->recv_cqe = (qp->recv_cq == qp->send_cq) ? w->send_cqe : npr_cq_get(ce, qp->recv_cq);
 w->boot_mr = boot_mr;
 w->boot_buf = (struct npr_boot_buf *)boot_raw;
 w->real_modify_qp = real_modify_qp;
 w->port_num = port_num;
 w->is_global = is_global;
 memcpy(w->dgid, dgid, sizeof(dgid));
 w->dlid = dlid;
 w->sgid_index = sgid_index;
 w->local_rq_psn = npr_qp_connection_rq_psn(c);
 w->max_rd_atomic = (uint8_t)(ce->qp_limits.initiator_reads ?
                              ce->qp_limits.initiator_reads : 16);
 w->state = NPR_BOOT_LISTENING;
 w->deadline_ms = npr_boot_now_ms() + NPR_BOOT_TIMEOUT_MS;

 npr_boot_sync_init();
 pthread_mutex_lock(&g_boot_mu);
 while (!g_boot_thread_live && g_boot_thread_joinable) {
  pthread_t tid = g_boot_thread;
  g_boot_thread_joinable = 0;
  pthread_mutex_unlock(&g_boot_mu);
  unsigned depth = npr_progress_wait_begin();
  pthread_join(tid, NULL);
  npr_progress_wait_end(depth);
  pthread_mutex_lock(&g_boot_mu);
 }
 w->next = g_boot_watches;
 g_boot_watches = w;
 if (!g_boot_thread_live) {
  if (pthread_create(&g_boot_thread, NULL, npr_boot_watcher_main, NULL) == 0) {
   g_boot_thread_live = 1;
   g_boot_thread_joinable = 1;
  } else {
   g_boot_watches = w->next;
   pthread_mutex_unlock(&g_boot_mu);
   free(w);
   return EAGAIN;
  }
 } else {
  pthread_cond_broadcast(&g_boot_cv);
 }
 pthread_mutex_unlock(&g_boot_mu);
 return 0;
}

static void npr_boot_cancel_watch(struct npr_qp_connection *c, int join_if_empty)
{
 struct npr_boot_watch **pp, *w = NULL;
 if (!c) return;
 npr_boot_sync_init();
 pthread_mutex_lock(&g_boot_mu);
 for (;;) {
  w = NULL;
  for (pp = &g_boot_watches; *pp; pp = &(*pp)->next) {
   if ((*pp)->c == c) {
    w = *pp;
    break;
   }
  }
  if (!w) {
   pthread_mutex_unlock(&g_boot_mu);
   return;
  }
  if (w->state == NPR_BOOT_PASSIVE_RUNNING) {
   unsigned depth = npr_progress_wait_begin();
   pthread_cond_wait(&g_boot_cv, &g_boot_mu);
   pthread_mutex_unlock(&g_boot_mu);
   npr_progress_wait_end(depth);
   pthread_mutex_lock(&g_boot_mu);
   continue;
  }
  *pp = w->next;
  break;
 }
 pthread_cond_broadcast(&g_boot_cv);
 if (join_if_empty && !g_boot_watches && g_boot_thread_joinable) {
  pthread_t tid = g_boot_thread;
  g_boot_thread_joinable = 0;
  pthread_mutex_unlock(&g_boot_mu);
  unsigned depth = npr_progress_wait_begin();
  pthread_join(tid, NULL);
  npr_progress_wait_end(depth);
  free(w);
  return;
 }
 pthread_mutex_unlock(&g_boot_mu);
 free(w);
}

static int npr_boot_claim_for_rts(struct npr_qp_connection *c,
                                  struct npr_boot_poll_state *pre_st,
                                  int *already_done, int *boot_err)
{
 struct npr_boot_watch **pp, *w = NULL;
 memset(pre_st, 0, sizeof(*pre_st));
 *already_done = 0;
 *boot_err = 0;
 if (!c) return 0;
 npr_boot_sync_init();
 pthread_mutex_lock(&g_boot_mu);
 for (;;) {
  w = NULL;
  for (pp = &g_boot_watches; *pp; pp = &(*pp)->next) {
   if ((*pp)->c == c) {
    w = *pp;
    break;
   }
  }
  if (!w) {
   pthread_mutex_unlock(&g_boot_mu);
   return 0;
  }
  if (w->state == NPR_BOOT_PASSIVE_RUNNING) {
   unsigned depth = npr_progress_wait_begin();
   pthread_cond_wait(&g_boot_cv, &g_boot_mu);
   pthread_mutex_unlock(&g_boot_mu);
   npr_progress_wait_end(depth);
   pthread_mutex_lock(&g_boot_mu);
   continue;
  }
  *pp = w->next;
  break;
 }
 pthread_cond_broadcast(&g_boot_cv);
 pthread_mutex_unlock(&g_boot_mu);

 if (w->state == NPR_BOOT_DONE) {
  *already_done = 1;
  *boot_err = 0;
 } else if (w->state == NPR_BOOT_FAILED) {
  *already_done = 1;
  *boot_err = w->err ? w->err : ETIMEDOUT;
 } else if (w->recv1_arrived) {
  pre_st->recv1_done = 1;
  pre_st->recv1_st = w->recv1_st;
  pre_st->recv1_len = w->recv1_len;
 }
 free(w);
 return 0;
}

static int npr_qp_inband_bootstrap_after_rts(
 struct ibv_qp *qp, struct npr_qp_connection *c,
 int (*real_modify_qp)(struct ibv_qp *, struct ibv_qp_attr *, int),
 const struct npr_boot_poll_state *pre_st)
{
 struct npr_ctx_entry *ce;
 struct npr_cq_entry *send_cqe, *recv_cqe;
 struct ibv_mr *boot_mr = NULL;
 void *boot_raw = NULL;
 struct npr_boot_buf *buf;
 int recv_posted = 0, boot_done = 0;
 uint8_t port_num = 1, is_global = 0, dgid[16];
 uint16_t dlid = 0;
 int sgid_index = 0;
 int role, is_primary = 0, rc = 0;
 int send1_posted = 0, send2_posted = 0;
 struct sir_inband_endpoint local_ep, peer_ep;
 struct npr_boot_poll_state st;
 uint64_t generation, revision;
 int64_t deadline_ms;
 unsigned depth;

 if (!qp || !c || qp->qp_type != IBV_QPT_RC)
  return 0;
 for (ce = npr_ctx_list; ce && ce->ctx != qp->context; ce = ce->next) {}
 if (!ce)
  return EINVAL;
 memset(dgid, 0, sizeof(dgid));
 if (npr_qp_connection_route_info(c, &port_num, &is_global, &sgid_index, dgid, &dlid))
  return EINVAL;

 npr_qp_connection_boot_get(c, &boot_mr, &boot_raw, &recv_posted, &boot_done);
 if (!recv_posted) {
  rc = npr_posting_enter(ce);
  if (rc) return rc;
  generation = npr_identity_qp_known_generation(qp);
  revision = npr_qp_connection_revision(c);
  if (!sir_is_connected()) {
   depth = npr_progress_wait_begin();
   rc = sir_control_ready();
   npr_progress_wait_end(depth);
  }
  if (!rc && (ce->closing || ce->posting_blocked))
   rc = EBUSY;
  if (!rc && (npr_qp_connection_find(qp) != c ||
              npr_identity_qp_known_generation(qp) != generation ||
              npr_qp_connection_revision(c) != revision))
   rc = ESTALE;
  /* Verify the peer route matches the established in-band control session. */
  if (!rc && !sir_inband_peer_matches(is_global, dgid, dlid))
   rc = EPROTO;
  if (!rc)
   rc = npr_qp_data_resources(ce, qp);
  if (rc)
   npr_qp_boot_fail_to_err(ce, c, qp, NULL, NULL, NULL, 0, 0, real_modify_qp, 1);
  npr_posting_leave(ce);
  return rc;
 }

 if (!boot_mr || !boot_raw || !ce->real_post_send || !ce->real_poll_cq) {
  npr_qp_boot_fail_to_err(ce, c, qp, NULL, NULL, NULL, 0, 0, real_modify_qp, 1);
  npr_qp_boot_cleanup(c);
  return EINVAL;
 }
 buf = (struct npr_boot_buf *)boot_raw;
 rc = npr_posting_enter(ce);
 if (rc)
  return rc;
 generation = npr_identity_qp_known_generation(qp);
 revision = npr_qp_connection_revision(c);
 send_cqe = npr_cq_get(ce, qp->send_cq);
 recv_cqe = (qp->recv_cq == qp->send_cq) ? send_cqe : npr_cq_get(ce, qp->recv_cq);
 if (send_cqe) send_cqe->boot_busy++;
 if (recv_cqe && recv_cqe != send_cqe) recv_cqe->boot_busy++;

 if (pre_st)
  st = *pre_st;
 else
  memset(&st, 0, sizeof(st));
 memset(&local_ep, 0, sizeof(local_ep));
 role = sir_inband_prepare(qp->context, qp->pd, port_num, sgid_index, &local_ep);
 if (role < 0) {
  rc = -role;
  goto fail;
 }
 is_primary = (role == SIR_INBAND_PRIMARY);

 deadline_ms = npr_boot_now_ms() + NPR_BOOT_TIMEOUT_MS;

 /* Phase 1: exchange control QP info & random session-ID share. */
 memset(&buf->tx1, 0, sizeof(buf->tx1));
 buf->tx1.magic = NPR_BOOT_MAGIC;
 buf->tx1.version = NPR_BOOT_VERSION;
 buf->tx1.phase = 1;
 buf->tx1.flags = is_primary ? 0 : NPR_BOOT_F_REUSE;
 buf->tx1.rq_psn = npr_qp_connection_rq_psn(c);
 if (is_primary) {
  buf->tx1.ctrl_qpn = local_ep.ctrl_qpn;
  buf->tx1.atomic_app_qpn = local_ep.atomic_app_qpn;
  buf->tx1.atomic_svc_qpn = local_ep.atomic_svc_qpn;
  buf->tx1.sid_share = local_ep.sid_share;
  memcpy(buf->tx1.gid, local_ep.gid, sizeof(buf->tx1.gid));
  buf->tx1.gid_valid = local_ep.gid_valid;
 }
 rc = npr_boot_post_send(ce, qp, boot_mr, &buf->tx1, NPR_BOOT_WRID_SEND1);
 if (rc) goto fail;
 send1_posted = 1;
 rc = npr_boot_wait_phase(ce, qp, send_cqe, recv_cqe, &st, 1, deadline_ms, 1);
 if (rc) goto fail;

 if (st.recv1_len != sizeof(struct npr_boot_msg) ||
     buf->rx1.magic != NPR_BOOT_MAGIC ||
     buf->rx1.version != NPR_BOOT_VERSION ||
     buf->rx1.phase != 1) {
  rc = EPROTO;
  goto fail;
 }
 if (is_primary) {
  if ((buf->rx1.flags & NPR_BOOT_F_REUSE) || !buf->rx1.ctrl_qpn) {
   rc = EPROTO;
   goto fail;
  }
  memset(&peer_ep, 0, sizeof(peer_ep));
  peer_ep.sid_share = buf->rx1.sid_share;
  peer_ep.ctrl_qpn = buf->rx1.ctrl_qpn;
  peer_ep.atomic_app_qpn = buf->rx1.atomic_app_qpn;
  peer_ep.atomic_svc_qpn = buf->rx1.atomic_svc_qpn;
  memcpy(peer_ep.gid, buf->rx1.gid, sizeof(peer_ep.gid));
  peer_ep.gid_valid = buf->rx1.gid_valid;
  rc = sir_inband_connect(&peer_ep, is_global, dgid, dlid);
  if (rc < 0) {
   rc = -rc;
   goto fail;
  }
 }

 /* Phase 2: confirm control QPs are in RTS on both sides. */
 memset(&buf->tx2, 0, sizeof(buf->tx2));
 buf->tx2.magic = NPR_BOOT_MAGIC;
 buf->tx2.version = NPR_BOOT_VERSION;
 buf->tx2.phase = 2;
 buf->tx2.flags = is_primary ? 0 : NPR_BOOT_F_REUSE;
 rc = npr_boot_post_send(ce, qp, boot_mr, &buf->tx2, NPR_BOOT_WRID_SEND2);
 if (rc) goto fail;
 send2_posted = 1;
 rc = npr_boot_wait_phase(ce, qp, send_cqe, recv_cqe, &st, 2, deadline_ms, 1);
 if (rc) goto fail;

 if (st.recv2_len != sizeof(struct npr_boot_msg) ||
     buf->rx2.magic != NPR_BOOT_MAGIC ||
     buf->rx2.version != NPR_BOOT_VERSION ||
     buf->rx2.phase != 2) {
  rc = EPROTO;
  goto fail;
 }

 /* All 4 internal boot WRs are complete; release boot MR and unfreeze CQs. */
 npr_qp_boot_cleanup(c);
 npr_qp_connection_boot_mark_done(c);
 if (send_cqe) send_cqe->boot_busy--;
 if (recv_cqe && recv_cqe != send_cqe) recv_cqe->boot_busy--;

 if (is_primary) {
  rc = sir_inband_start_session();
  if (rc < 0) {
   rc = -rc;
   sir_inband_abort();
   npr_qp_boot_fail_to_err(ce, c, qp, NULL, NULL, NULL, 0, 0, real_modify_qp, 1);
   npr_posting_leave(ce);
   return rc;
  }
 }
 depth = npr_progress_wait_begin();
 rc = sir_control_ready();
 npr_progress_wait_end(depth);
 if (!rc && (ce->closing || ce->posting_blocked))
  rc = EBUSY;
 if (!rc && (npr_qp_connection_find(qp) != c ||
             npr_identity_qp_known_generation(qp) != generation ||
             npr_qp_connection_revision(c) != revision))
  rc = ESTALE;
 if (!rc && !is_primary && !sir_inband_peer_matches(is_global, dgid, dlid))
  rc = EPROTO;
 if (!rc)
  rc = npr_qp_data_resources(ce, qp);
 if (rc) {
  npr_qp_boot_fail_to_err(ce, c, qp, NULL, NULL, NULL, 0, 0, real_modify_qp, 1);
  npr_posting_leave(ce);
  return rc;
 }
 if (debug_on())
  fprintf(stderr, "[nprdma] in-band bootstrap READY qp=%u (primary=%d)\n",
          qp->qp_num, is_primary);
 npr_posting_leave(ce);
 return 0;

fail:
 npr_qp_boot_fail_to_err(ce, c, qp, send_cqe, recv_cqe, &st,
                         send1_posted, send2_posted, real_modify_qp, 1);
 if (send_cqe) send_cqe->boot_busy--;
 if (recv_cqe && recv_cqe != send_cqe) recv_cqe->boot_busy--;
 npr_qp_boot_cleanup(c);
 if (is_primary)
  sir_inband_abort();
 if (debug_on())
  fprintf(stderr, "[nprdma] in-band bootstrap FAILED qp=%u rc=%d (non-SymRDMA peer or timeout)\n",
          qp->qp_num, rc);
 npr_posting_leave(ce);
 return rc;
}

static int ibv_modify_qp_impl(struct ibv_qp *qp,struct ibv_qp_attr *attr,int attr_mask);
int ibv_modify_qp(struct ibv_qp *qp,struct ibv_qp_attr *attr,int attr_mask)
{
 struct npr_ctx_entry *ce=NULL;int result=0,reset=attr&&(attr_mask&IBV_QP_STATE)&&attr->qp_state==IBV_QPS_RESET;
 npr_progress_lock();
 if(reset){
  for(ce=npr_ctx_list;ce;ce=ce->next)if(ce->ctx==qp->context)break;
  if(ce&&(ce->posting_blocked||ce->closing)){npr_progress_unlock();return EBUSY;}
  if(ce)ce->posting_blocked++;
  result=npr_posting_wait(ce);
  if(!result&&ce&&ce->closing)result=EBUSY;
  if(!result){if(ce)ce->posting_refs++;npr_progress_quiesce();result=ibv_modify_qp_impl(qp,attr,attr_mask);if(ce)npr_posting_leave(ce);}
  if(ce)ce->posting_blocked--;
 }else {result=ibv_modify_qp_impl(qp,attr,attr_mask);}
 npr_progress_unlock();npr_progress_wake();return result;
}
static int ibv_modify_qp_impl(struct ibv_qp *qp, struct ibv_qp_attr *attr, int attr_mask)
{
	static int (*real_fn)(struct ibv_qp *, struct ibv_qp_attr *, int);
	struct npr_ctx_entry *ne;
	int rc;

	if (!real_fn)
		real_fn = dlvsym(RTLD_NEXT, "ibv_modify_qp", "IBVERBS_1.1");
	if (!real_fn) {
		errno = ENOSYS;
		return -1;
	}
    struct npr_qp_connection *connection=npr_qp_connection_find(qp);
    rc=npr_qp_connection_modify_check(connection);if(rc)return rc;
    struct ibv_qp_attr provider_attr;
    int provider_mask=attr_mask;
    const struct ibv_qp_attr *app_attr=attr;
    if (attr && qp->qp_type == IBV_QPT_RC) {
        for (ne = npr_ctx_list; ne; ne = ne->next) {
            if (ne->ctx == qp->context) {
                /* Verification reads use a private MR key. The application
                 * key retains its own access bits and cannot use this right. */
                provider_attr = *attr;
                if (attr_mask & IBV_QP_ACCESS_FLAGS)
                    provider_attr.qp_access_flags |= IBV_ACCESS_REMOTE_READ;
                if(connection){
                    rc=npr_qp_limits_provider_attrs(&ne->qp_limits,attr,attr_mask,
                                                    &provider_attr,&provider_mask);
                    if(rc)return rc;
                    if(attr_mask&IBV_QP_ACCESS_FLAGS)
                        provider_attr.qp_access_flags|=IBV_ACCESS_REMOTE_READ;
                }
                attr = &provider_attr;
                break;
            }
        }
    }
    struct npr_ctx_entry *owner=NULL;
    struct npr_qp_state *old_state=NULL,*fresh=NULL;
    uint64_t generation=0;
    uint32_t number=qp->qp_num;
    int reset=app_attr&&(attr_mask&IBV_QP_STATE)&&app_attr->qp_state==IBV_QPS_RESET;
    int to_err=app_attr&&(attr_mask&IBV_QP_STATE)&&app_attr->qp_state==IBV_QPS_ERR;
    int to_rts=connection&&qp->qp_type==IBV_QPT_RC&&app_attr&&(attr_mask&IBV_QP_STATE)&&app_attr->qp_state==IBV_QPS_RTS;
    struct npr_boot_poll_state pre_boot_st;
    int have_pre_boot_st = 0;
    memset(&pre_boot_st, 0, sizeof(pre_boot_st));
    if(reset||to_err){
     npr_boot_cancel_watch(connection, 0);
     if(connection && npr_qp_connection_find(qp) != connection) return ESTALE;
    }
    if(to_rts){
     int already_done = 0, boot_err = 0;
     npr_boot_claim_for_rts(connection, &pre_boot_st, &already_done, &boot_err);
     if(npr_qp_connection_find(qp) != connection) return ESTALE;
     if(already_done){
      if(boot_err){errno=boot_err;return boot_err;}
      uint32_t auto_sq_psn = 0;
      if(npr_qp_connection_boot_auto_rts(connection, &auto_sq_psn)){
       if((attr_mask & IBV_QP_SQ_PSN) && app_attr->sq_psn != auto_sq_psn){
        errno = EINVAL;
        return EINVAL;
       }
       npr_qp_connection_modified(connection, app_attr, attr_mask);
       struct npr_ctx_entry *boot_ce=NULL;
       for(boot_ce=npr_ctx_list;boot_ce&&boot_ce->ctx!=qp->context;boot_ce=boot_ce->next){}
       if(boot_ce){
        rc = npr_qp_data_resources(boot_ce, qp);
        if(rc){errno=rc;return rc;}
       }
       return 0;
      }
     }
     have_pre_boot_st = pre_boot_st.recv1_done;
    }
    if(reset){
     for(owner=npr_ctx_list;owner;owner=owner->next)if(owner->ctx==qp->context)break;
     if(owner&&qp->qp_type==IBV_QPT_RC){
      old_state=npr_qp_state_find(owner,qp);generation=npr_identity_qp_known_generation(qp);
      fresh=npr_qp_state_reserve(0,old_state?old_state->sq_sig_all:0);
      if(!fresh)return ENOMEM;
     }
    }
    rc=npr_qp_connection_modify_prepare(connection,app_attr,attr_mask);if(rc){npr_qp_state_abort(fresh);return rc;}
	rc = real_fn(qp, attr, provider_mask);
	if (rc){npr_qp_connection_modify_abort(connection);npr_qp_state_abort(fresh);return rc;}
    int saved=errno;
    npr_qp_connection_modified(connection,app_attr,attr_mask);
    if(reset)
     npr_qp_boot_cleanup(connection);
    if(fresh){
     /* Install the new epoch before any physical release can yield. Cleanup
      * below retains the exact old state, never searches by recycled QPN. */
     npr_qp_state_commit(owner,fresh,qp);
     npr_qp_native_discard(owner,qp,number,generation,old_state,0);
    }
    if(connection && qp->qp_type==IBV_QPT_RC && app_attr && (attr_mask&IBV_QP_STATE)){
     struct npr_ctx_entry *boot_ce=NULL;
     for(boot_ce=npr_ctx_list;boot_ce&&boot_ce->ctx!=qp->context;boot_ce=boot_ce->next){}
     if(app_attr->qp_state==IBV_QPS_INIT && !npr_qp_connection_has_srq(connection) && !sir_is_connected()){
      rc=npr_qp_boot_post_recvs(boot_ce,connection,qp);
      if(rc){errno=rc;return rc;}
     }else if(app_attr->qp_state==IBV_QPS_RTR && !npr_qp_connection_has_srq(connection)){
      int recv_posted = 0, boot_done = 0;
      npr_qp_connection_boot_get(connection, NULL, NULL, &recv_posted, &boot_done);
      if(recv_posted){
       rc = npr_boot_watch_register(boot_ce, connection, qp, real_fn);
       if(rc){errno=rc;return rc;}
      }else if(sir_is_connected()){
       uint8_t port_num = 1, is_global = 0, dgid[16];
       uint16_t dlid = 0;
       int sgid_index = 0;
       memset(dgid, 0, sizeof(dgid));
       /* Verify the peer route matches the established in-band control session. */
       if(!npr_qp_connection_route_info(connection, &port_num, &is_global, &sgid_index, dgid, &dlid) &&
          !sir_inband_peer_matches(is_global, dgid, dlid)){
        npr_qp_boot_fail_to_err(boot_ce, connection, qp, NULL, NULL, NULL, 0, 0, real_fn, 1);
        errno = EPROTO;
        return EPROTO;
       }
      }
     }else if(app_attr->qp_state==IBV_QPS_RTS){
      rc=npr_qp_inband_bootstrap_after_rts(qp,connection,real_fn,
                                           have_pre_boot_st?&pre_boot_st:NULL);
      if(rc){errno=rc;return rc;}
     }
    }
    errno=saved;
	return 0;
}

struct ibv_qp *(*g_real_create_qp_ex)(
	struct ibv_context *context, struct ibv_qp_init_attr_ex *qp_init_attr_ex);

static struct ibv_qp *symrdma_create_qp_ex_impl(struct ibv_context *,struct ibv_qp_init_attr_ex *);
struct ibv_qp *symrdma_create_qp_ex_all(struct ibv_context *context,struct ibv_qp_init_attr_ex *attr)
{
 if(in_create_qp)return symrdma_create_qp_ex_impl(context,attr);
 npr_progress_lock();struct ibv_qp *qp=symrdma_create_qp_ex_impl(context,attr);npr_progress_unlock();return qp;
}
static struct ibv_qp *symrdma_create_qp_ex_impl(
 struct ibv_context *context,struct ibv_qp_init_attr_ex *attr)
{
 struct npr_ctx_entry *ce;
 struct npr_qp_connection *connection;
 struct ibv_qp *qp;
 if(!g_real_create_qp_ex){errno=ENOSYS;return NULL;}
 if(in_create_qp||!attr)
  return g_real_create_qp_ex(context,attr);
 /* An extended send table would bypass the managed legacy posting path. */
 if(attr->comp_mask&IBV_QP_INIT_ATTR_SEND_OPS_FLAGS){errno=EOPNOTSUPP;return NULL;}
 if(attr->qp_type!=IBV_QPT_RC)return g_real_create_qp_ex(context,attr);
 if(attr->cap.max_send_wr>UINT32_MAX/3||attr->cap.max_recv_wr>(UINT32_MAX-2)/3){errno=EINVAL;return NULL;}
 ce=npr_ctx_get(context);if(!ce){errno=ENOMEM;return NULL;}
 if(ce->closing){errno=EBUSY;return NULL;}
 int limits_rc=npr_qp_limits_load(&ce->qp_limits,context,ibv_query_device);
 if(limits_rc){errno=limits_rc;return NULL;}
 pthread_mutex_lock(&lock);int rc=symrdma_ensure_ctx_hooks(context);pthread_mutex_unlock(&lock);
 if(rc){errno=rc;return NULL;}
 int has_exports = 0;
 rc = npr_prepare_pd_views((attr->comp_mask & IBV_QP_INIT_ATTR_PD) ? attr->pd : NULL, &has_exports);
 if (rc) { errno = rc; return NULL; }
 connection=npr_qp_connection_prepare(ce,(attr->comp_mask&IBV_QP_INIT_ATTR_PD)?attr->pd:NULL,attr->cap.max_send_wr,attr->sq_sig_all);
 if(!connection)return NULL;
 npr_qp_connection_set_srq(connection, attr->srq != NULL);
 struct ibv_qp_init_attr_ex provider_attr=*attr;
 provider_attr.cap.max_send_wr*=3;provider_attr.cap.max_recv_wr*=3;
 if(!provider_attr.srq){
  if(provider_attr.cap.max_send_wr<2)provider_attr.cap.max_send_wr=2;
  provider_attr.cap.max_recv_wr+=2;
 }
 if(provider_attr.cap.max_send_wr&&!provider_attr.cap.max_send_sge)provider_attr.cap.max_send_sge=1;
 if(provider_attr.cap.max_recv_wr&&!provider_attr.cap.max_recv_sge)provider_attr.cap.max_recv_sge=1;
 in_create_qp=1;qp=g_real_create_qp_ex(context,&provider_attr);in_create_qp=0;
 if(!qp){int saved=errno;npr_qp_connection_abort(connection);errno=saved;return NULL;}
 attr->cap.max_send_wr=npr_qp_logical_send_depth(provider_attr.cap.max_send_wr);
 npr_qp_connection_caps(connection,&attr->cap,&provider_attr.cap);
 npr_qp_connection_commit(connection,qp);
 if (has_exports) sir_export_notify(1);
 npr_none_ring_qp_create(ce,qp,attr->cap.max_send_wr,attr->sq_sig_all);
 npr_none_write_qp_create(ce,qp,attr->cap.max_send_wr,attr->sq_sig_all);
 npr_none_write_prepare(ce,qp);
 npr_none_version_qp_create(ce,qp,attr->cap.max_send_wr,attr->sq_sig_all);
 npr_none_version_prepare(ce,qp);
 return qp;
}
