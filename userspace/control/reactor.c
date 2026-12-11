/* SPDX-License-Identifier: GPL-2.0 */

#define _GNU_SOURCE
#include "rdv/bridge.h"
#include <errno.h>
#include <stddef.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <assert.h>
#include "core/efd.h"
#include "control/reactor.h"
#include "control/app_qp.h"
#include "core/trace.h"

static void ctrl_timer_arm(struct ctrl_reactor *r);
static void ctrl_process_timer(struct ctrl_reactor *r);
static int ctrl_retry(struct ctrl_reactor *r);
static int ctrl_app_rdv_tx(struct ctrl_reactor *r);
static inline void ctrl_hot_relax(void);

static int ctrl_app_enabled(const struct ctrl_reactor *r)
{
 return __atomic_load_n(&r->app.enabled, __ATOMIC_ACQUIRE);
}

static void ctrl_protocol_lock(struct ctrl_reactor *r)
{
	if (r->cfg.app_post && !ctrl_app_enabled(r))
		pthread_mutex_lock(&r->protocol_mu);
}

static void ctrl_protocol_unlock(struct ctrl_reactor *r)
{
	if (r->cfg.app_post && !ctrl_app_enabled(r))
		pthread_mutex_unlock(&r->protocol_mu);
}

static void ctrl_wake_admission(struct ctrl_reactor *r)
{
	if (r->admission_waiters)
		pthread_cond_broadcast(&r->admission_cv);
}

/* Only the actor's own reactor resources cross this adapter. In particular
 * application PD/lkeys and NPR object pointers are never consulted here. */
static int ctrl_rdv_prepare(void *opaque,const struct rdv_bridge_config *cfg,
                            struct rdv_bridge_owner **out)
{struct ctrl_reactor *r=opaque;return rdv_bridge_prepare(&r->pv,&r->exec,cfg,out);}
static int ctrl_rdv_read_prepare(void *opaque,struct rdv_bridge_owner *owner,
                                const struct rdv_bridge_remote *spans,unsigned n)
{struct ctrl_reactor *r=opaque;return rdv_bridge_read_prepare(owner,&r->rev,spans,n);}
CRT_INTERNAL int ctrl_app_rdv_attach(struct ctrl_reactor *r)
{
 static const struct crdv_resource_ops ops={ctrl_rdv_prepare,ctrl_rdv_read_prepare};
 if(!r||!r->cfg.app_rdv_registry)return 0;
 return crdv_actor_new(r->cfg.app_rdv_registry,r,&ops,r,&r->app_rdv);
}
CRT_INTERNAL int ctrl_app_rdv_detach(struct ctrl_reactor *r)
{
 if(!r||!r->app_rdv)return 0;
 int rc=crdv_actor_free(r->app_rdv);if(!rc)r->app_rdv=NULL;return rc;
}
static void ctrl_app_rdv_progress(struct ctrl_reactor *r)
{
 if(!r||!r->app_rdv)return;
 if(!r->fatal&&csess_ready(r->sess)){
  int up=crdv_session_up(r->app_rdv,csess_session_id(r->sess));
  if(up&&up!=EBUSY){csess_fail(r,CSESS_FAIL_ADMISSION);return;}
 }
 crdv_progress(r->app_rdv,(uint64_t)crt_now_us());
 if(!r->fatal&&csess_ready(r->sess)&&ctrl_app_rdv_tx(r))csess_fail(r,CSESS_FAIL_ADMISSION);
}
CRT_INTERNAL void ctrl_app_rdv_down(struct ctrl_reactor *r,int dma_stopped)
{
 if(!r||!r->app_rdv)return;
 crdv_session_down(r->app_rdv,dma_stopped);ctrl_app_rdv_progress(r);
}

static void ctrl_wake_sig(struct ctrl_reactor *r)
{
	pthread_mutex_lock(&r->sig_mu);
	pthread_cond_broadcast(&r->sig_cv);
	pthread_mutex_unlock(&r->sig_mu);
}

#if SYMRDMA_DEBUG
static int ctrl_canary_check(const uint8_t *buf, uint32_t idx)
{
	if (buf[0] == 0xA5 && buf[CONTROL_SLOT_CAPACITY - 1] == 0xA5)
		return 0;
	crt_log("canary readback violation idx=%u b0=%02x blast=%02x -- suspected in-flight ghost "
		 "WQE write -- session invalidated", idx, buf[0],
		 buf[CONTROL_SLOT_CAPACITY - 1]);
	return -1;
}
#endif

static int ctrl_rx_repost_now(struct ctrl_reactor *r, uint32_t idx)
{
	int rc;

	if (ctrans_rx_release(&r->rx, idx))
		return -EPROTO;
#if SYMRDMA_DEBUG
	if (r->cfg.poison_debug) {

		memset(r->rx.buf[idx], 0xA5, CONTROL_SLOT_CAPACITY);
		if (ctrl_canary_check(r->rx.buf[idx], idx))
			return -EPROTO;
	}
#endif
	if (ctrans_rx_give(&r->rx, idx))
		return -EPROTO;
	rc = ctrans_post_recv(&r->pv, r->rx.buf[idx], CONTROL_SLOT_CAPACITY,
			      ctrans_wrid_make(CTRANS_WRID_RX_BASE, idx));
	if (rc)
		return rc;
 if(r->data_rx_sid[idx]){
  uint64_t sid=r->data_rx_sid[idx];r->data_rx_sid[idx]=0;
  if(sid==r->data_credit_sid&&sid==csess_session_id(r->sess)&&
     ctrans_data_reposted(&r->data_credit))return -EPROTO;
 }
	return 0;
}

#if SYMRDMA_TEST_INJECT
static int ctrl_rx_hold(struct ctrl_reactor *r, uint32_t idx)
{
	int64_t due = crt_now_us() + (int64_t)r->cfg.test_rnr_hold_us;

	if (r->rx_hold_n >= CTRANS_RX_SLOTS)
		return -EPROTO;
	r->rx_hold_idx[r->rx_hold_n++] = (uint8_t)idx;
	if (!r->rx_hold_due_us || due < r->rx_hold_due_us)
		r->rx_hold_due_us = due;
	return 0;
}

static int ctrl_rx_repost(struct ctrl_reactor *r, uint32_t idx)
{
	if (r->cfg.test_rnr_hold_us)
		return ctrl_rx_hold(r, idx);
	return ctrl_rx_repost_now(r, idx);
}

static void ctrl_rx_hold_drain(struct ctrl_reactor *r)
{
	uint32_t i;

	if (!r->rx_hold_n || !r->rx_hold_due_us ||
	    crt_now_us() < r->rx_hold_due_us)
		return;
	for (i = 0; i < r->rx_hold_n; i++)
		(void)ctrl_rx_repost_now(r, r->rx_hold_idx[i]);
	r->rx_hold_n = 0;
	r->rx_hold_due_us = 0;
}
#else
static int ctrl_rx_repost(struct ctrl_reactor *r, uint32_t idx)
{
	return ctrl_rx_repost_now(r, idx);
}
#define ctrl_rx_hold_drain(r) ((void)(r))
#endif

CRT_INTERNAL int ctrl_tx_control(struct ctrl_reactor *r, uint16_t kind,
			   const uint8_t *payload, uint32_t plen,
			   uint64_t generation, uint64_t trace_request_id)
{
	uint32_t slot;
	struct cproto_header h;
	uint8_t *buf;
	int rc;

	rc = ctrans_tx_reserve(&r->tx, CTRANS_TX_CONTROL, &slot);
	if (rc)
		return rc;
	buf = ctrans_tx_payload(&r->tx, slot);
	if (!buf)
		return -EPROTO;
	memset(&h, 0, sizeof(h));
	h.magic = CONTROL_PROTO_MAGIC;
	h.version = CONTROL_PROTO_VERSION;
	h.header_len = CONTROL_HEADER_LEN;
	h.kind = kind;
	h.payload_len = plen;
	h.session_id = csess_session_id(r->sess);
	h.request_id = 0;
	h.credit_total = cown_credit(r->own);
	h.generation = generation;
	rc = cproto_header_encode(buf, CONTROL_SLOT_CAPACITY, &h);
	if (rc < 0)
		return rc;
	memcpy(buf + CONTROL_HEADER_LEN, payload, plen);
	rc = ctrans_tx_post(&r->tx, slot);
	if (rc)
		return rc;
	rc = ctrans_post_send(&r->pv, buf, CONTROL_HEADER_LEN + plen,
			      ctrans_wrid_make(CTRANS_WRID_TX_BASE, slot));
	if (rc) {
		crt_log("control SEND post failed rc=%d -- session invalidated", rc);
		return rc;
	}
	if (ctrace_on() && trace_request_id)

		ctrans_tx_tag_set(&r->tx, slot, CTRACE_PHASE_TX_POST,
				  csess_session_id(r->sess), trace_request_id, 0,
				  crt_now_ns());
	return 0;
}

#define CTRL_RPC_CREDIT_BATCH 16u
#define CTRL_RPC_CREDIT_DELAY_NS INT64_C(25000)

CRT_INTERNAL void ctrl_credit_retired(struct ctrl_reactor *r)
{
	if (!r->credit_pending++)
		r->credit_due_ns = crt_now_ns() + CTRL_RPC_CREDIT_DELAY_NS;
}

CRT_INTERNAL int ctrl_credit_flush(struct ctrl_reactor *r, int64_t now_ns)
{
	uint8_t payload[8];
	int rc;

	if (!r->credit_pending ||
	    (r->credit_pending < CTRL_RPC_CREDIT_BATCH && now_ns < r->credit_due_ns))
		return 0;

	rc = cproto_credit_encode(payload, sizeof(payload));
	if (rc < 0)
		return rc;
	rc = ctrl_tx_control(r, CPROTO_CONTROL_EVENT, payload, (uint32_t)rc, 0, 0);
	if (rc == -EBUSY)
		return 0;
	if (!rc)
		r->credit_pending = 0;
	return rc;
}

/* DATA is a physical-frame cumulative credit domain, independent of RPC.
 * CTRL credit reports are coalesced and may progress when DATA is exhausted. */
static int ctrl_app_rdv_tx(struct ctrl_reactor *r)
{
 if(r->data_credit_sid!=csess_session_id(r->sess))return 0;
 if(r->data_credit.rx_retired!=r->data_credit.credit_sent){
  uint8_t payload[12];uint64_t total=r->data_credit.rx_retired;
  if(cproto_rdv_credit_encode(payload,sizeof(payload),total)!=12)return -EPROTO;
  int rc=ctrl_tx_control(r,CPROTO_CONTROL_EVENT,payload,sizeof(payload),0,0);
  if(rc==-EBUSY||rc==-EAGAIN)return 0;
  if(rc)return rc;
  r->data_credit.credit_sent=total;
 }
 for(unsigned n=0;n<CTRANS_DATA_SLOTS&&ctrans_data_can_send(&r->data_credit);n++){
  uint32_t slot;int rc=ctrans_tx_reserve(&r->tx,CTRANS_TX_DATA,&slot);
  if(rc==-EBUSY)return 0;
  if(rc)return rc;
  struct crdv_frame frame;rc=crdv_frame_take(r->app_rdv,&frame);
  if(rc){(void)ctrans_tx_abort(&r->tx,slot);return rc==EAGAIN||rc==-EAGAIN?0:-abs(rc);}
  struct cproto_header h;
  if(frame.length>CONTROL_SLOT_CAPACITY||cproto_header_decode(frame.bytes,(uint32_t)frame.length,&h)||
     h.kind!=CPROTO_CONTROL_EVENT||h.session_id!=r->data_credit_sid){
   (void)ctrans_tx_abort(&r->tx,slot);(void)crdv_tx_result(r->app_rdv,frame.ticket,EPROTO);return -EPROTO;
  }
  /* RPC retirement piggyback is a transport field. Refresh it at the real
   * post boundary; the actor may have queued this full frame earlier. */
  h.credit_total=cown_credit(r->own);
  if(cproto_header_encode(frame.bytes,sizeof(frame.bytes),&h)<0){
   (void)ctrans_tx_abort(&r->tx,slot);(void)crdv_tx_result(r->app_rdv,frame.ticket,EPROTO);return -EPROTO;
  }
  memcpy(ctrans_tx_payload(&r->tx,slot),frame.bytes,frame.length);
  rc=ctrans_tx_post(&r->tx,slot);
  if(!rc)rc=ctrans_post_send(&r->pv,r->tx.buf[slot],(uint32_t)frame.length,ctrans_wrid_make(CTRANS_WRID_TX_BASE,slot));
  if(rc){
   if(r->tx.state[slot]==CTRANS_TX_RESERVED)(void)ctrans_tx_abort(&r->tx,slot);
   else if(r->tx.state[slot]==CTRANS_TX_POSTED)(void)ctrans_tx_release(&r->tx,slot);
   (void)crdv_tx_result(r->app_rdv,frame.ticket,abs(rc));return rc;
  }
  /* Only this actual native acceptance consumes one peer receive credit. */
  if(ctrans_data_sent(&r->data_credit))return -EPROTO;
  rc=crdv_tx_result(r->app_rdv,frame.ticket,0);if(rc)return -abs(rc);
 }
 return 0;
}

#define CTRL_REQUEST_BATCH 16

struct ctrl_request_batch {
	struct ctrans_send send[CTRL_REQUEST_BATCH];
#if SYMRDMA_TRACE
	uint64_t request_id[CTRL_REQUEST_BATCH];
	int64_t trace_start[CTRL_REQUEST_BATCH];
#endif
	unsigned count;
};

static int ctrl_flush_requests(struct ctrl_reactor *r,
			       const struct ctrl_request_batch *batch)
{
	unsigned accepted = 0;
	int rc;

	if (!batch->count)
		return 0;
	rc = ctrans_post_send_batch(&r->pv, batch->send, batch->count, &accepted);
	for (unsigned i = accepted; i < batch->count; i++) {
		uint32_t slot;

		ctrans_wrid_kind(batch->send[i].wrid, &slot);
		(void)ctrans_tx_release(&r->tx, slot);
	}
#if SYMRDMA_TRACE
	uint64_t session = csess_session_id(r->sess);
	for (unsigned i = 0; i < accepted; i++) {
		uint32_t slot;

		ctrans_wrid_kind(batch->send[i].wrid, &slot);
		if (ctrace_on())
			ctrans_tx_tag_set(&r->tx, slot, CTRACE_PHASE_TX_POST,
					  session, batch->request_id[i], 0, crt_now_ns());
		ctrace_done(CTRACE_PHASE_TX_POST, session, batch->request_id[i], 0, 0,
			    batch->trace_start[i]);
	}
#endif
	/* An accepted prefix may already be executing. Never replay it. */
	return rc;
}

static int ctrl_encode_request_header(uint8_t *buf, uint64_t session, uint64_t request_id,
                                      uint64_t credit, int oneway, int plen)
{
 struct cproto_header h;
 int rc;
 memset(&h, 0, sizeof(h));
	h.magic = CONTROL_PROTO_MAGIC;
	h.version = CONTROL_PROTO_VERSION;
	h.header_len = CONTROL_HEADER_LEN;
	h.kind = CPROTO_RPC_REQUEST;
	h.flags = oneway ? CPROTO_FLAG_ONEWAY_WRITE : 0;
	h.payload_len = (uint32_t)plen;
	h.session_id = session;
	h.request_id = request_id;
	h.credit_total = credit;
	h.generation = 0;
	rc = cproto_header_encode(buf, CONTROL_SLOT_CAPACITY, &h);
	if (rc < 0)
		return rc;
 return CONTROL_HEADER_LEN + plen;
}

static int ctrl_encode_request(uint8_t *buf, unsigned op, const struct crpc_desc *d,
                               const struct crpc_caller *caller, uint64_t session,
                               uint64_t request_id, uint64_t credit, int oneway, const void *inline_payload)
{
 uint8_t *pl;
 int plen;
	pl = buf + CONTROL_HEADER_LEN;
	switch (op) {
 case CRPC_OP_KEY_LOOKUP:
  plen=cproto_key_lookup_req_encode(pl,CONTROL_PAYLOAD_MAX,d->rkey);break;
	case CRPC_OP_REPAIR_INLINE: {
		struct cproto_repair_inline ri;

		memset(&ri, 0, sizeof(ri));
		ri.rkey = d->rkey;
		ri.dir = d->dir;
		ri.va = d->va;
		ri.off = d->off;
		ri.len = d->len;
		plen = cproto_repair_inline_req_encode(pl, CONTROL_PAYLOAD_MAX,
						       &ri,
						       inline_payload ? inline_payload : d->len ? d->inline_data :
								NULL);
		break;
	}
	case CRPC_OP_REPAIR_REVERSE: {
		struct cproto_repair_reverse rr;

		memset(&rr, 0, sizeof(rr));
		rr.rkey = d->rkey;
		rr.dir = d->dir;
		rr.va = d->va;
		rr.npages = d->npages;
		rr.xaddr = d->xaddr;
		rr.xrkey = d->xrkey;
		rr.xoff = d->off;
		rr.xlen = d->len;
		plen = cproto_repair_reverse_req_encode(pl, CONTROL_PAYLOAD_MAX,
							&rr);
		break;
	}
	case CRPC_OP_REPAIR_BATCH:
		plen = cproto_repair_batch_req_encode(pl, CONTROL_PAYLOAD_MAX,
						      d->rkey, d->span,
						      d->nspan);
		break;
	case CRPC_OP_ATOMIC: {
		struct cproto_atomic at;


		if (caller && caller->atomic) {
			const struct crpc_short_caller *a = (const struct crpc_short_caller *)caller;

			plen = cproto_atomic_req_encode(pl, CONTROL_PAYLOAD_MAX, &a->command);
		} else {
			at = (struct cproto_atomic) {
				.rkey = d->rkey, .op = d->dir, .va = d->va,
				.operand_a = d->operand_a, .operand_b = d->operand_b,
			};
			plen = cproto_atomic_req_encode(pl, CONTROL_PAYLOAD_MAX, &at);
		}
		break;
	}
	default:
		return -EINVAL;
	}
	if (plen < 0)
		return plen;
	return ctrl_encode_request_header(buf, session, request_id, credit, oneway, plen);
}

static int ctrl_tx_request(struct ctrl_reactor *r, uint32_t slot_idx,
			   uint32_t crpc_idx, uint64_t request_id, int oneway,
			   struct ctrl_request_batch *batch, int64_t trace_start)
{
	const struct crpc_req *req = &r->rreq.req[crpc_idx];
	const struct crpc_desc *d = crpc_attach_desc(&r->rreq, crpc_idx);
	uint8_t *buf;
	int len, rc;

	buf = ctrans_tx_payload(&r->tx, slot_idx);
	if (!buf)
		return -EPROTO;
 len = ctrl_encode_request(buf, req->op, d, req->caller, csess_session_id(r->sess),
                           request_id, cown_credit(r->own), oneway, NULL);
 if (len < 0)
  return len;
	rc = ctrans_tx_post(&r->tx, slot_idx);
	if (rc)
		return rc;
	if (batch) {
		unsigned i = batch->count++;

		batch->send[i] = (struct ctrans_send) {
			.buffer = buf, .length = (uint32_t)len,
			.wrid = ctrans_wrid_make(CTRANS_WRID_TX_BASE, slot_idx),
		};
#if SYMRDMA_TRACE
		batch->request_id[i] = request_id;
		batch->trace_start[i] = trace_start;
#else
		(void)trace_start;
#endif
		return 0;
	}
	rc = ctrans_post_send(&r->pv, buf, (uint32_t)len,
			      ctrans_wrid_make(CTRANS_WRID_TX_BASE, slot_idx));
	if (!rc && ctrace_on())

		ctrans_tx_tag_set(&r->tx, slot_idx, CTRACE_PHASE_TX_POST,
				  csess_session_id(r->sess), request_id, 0,
				  crt_now_ns());
	if (crt_log_level() >= 2)
		crt_log("TX request id=%llu slot=%u len=%d rc=%d",
			 (unsigned long long)request_id, slot_idx,
			 (int)len, rc);
	return rc;
}

#include "control/app_channel.inc"
#include "control/cross_atomic.inc"

CRT_INTERNAL int ctrl_tx_response(struct ctrl_reactor *r, uint32_t slot_idx,
				   uint64_t request_id,
				   const struct cown_resp *resp)
{
	struct cproto_header h;
	uint8_t *buf;
	uint8_t *pl;
	int plen, rc;

	if (!resp)
		return -EINVAL;
	buf = ctrans_tx_payload(&r->tx, slot_idx);
	if (!buf)
		return -EPROTO;
	pl = buf + CONTROL_HEADER_LEN;
	switch (resp->op) {
 case CPROTO_OP_KEY_LOOKUP:
  plen=cproto_key_lookup_resp_encode(pl,CONTROL_PAYLOAD_MAX,resp->lookup_key,resp->status,&resp->lookup);break;
	case CPROTO_OP_REPAIR_INLINE:
		plen = cproto_repair_inline_resp_encode(pl, CONTROL_PAYLOAD_MAX,
							resp->status,
							resp->data_len,
							resp->data_len ?
								resp->data :
								NULL);
		break;
	case CPROTO_OP_REPAIR_REVERSE:
		plen = cproto_repair_resp_encode(pl, CONTROL_PAYLOAD_MAX,
						 resp->status, resp->mlen);
		break;
	case CPROTO_OP_REPAIR_BATCH:
		plen = cproto_repair_batch_resp_encode(pl, CONTROL_PAYLOAD_MAX,
						       resp->status,
						       resp->span_status,
						       resp->nspan);
		break;
	case CPROTO_OP_ATOMIC:
		plen = cproto_atomic_resp_encode(pl, CONTROL_PAYLOAD_MAX,
						 resp->status,
						 resp->old_val);
		break;
	default:
		return -EINVAL;
	}
	if (plen < 0)
		return plen;
	memset(&h, 0, sizeof(h));
	h.magic = CONTROL_PROTO_MAGIC;
	h.version = CONTROL_PROTO_VERSION;
	h.header_len = CONTROL_HEADER_LEN;
	h.kind = CPROTO_RPC_RESPONSE;
	h.payload_len = (uint32_t)plen;
	h.session_id = csess_session_id(r->sess);
	h.request_id = request_id;

	h.credit_total = cown_credit(r->own);
	h.generation = 0;
	rc = cproto_header_encode(buf, CONTROL_SLOT_CAPACITY, &h);
	if (rc < 0)
		return rc;
	rc = ctrans_tx_post(&r->tx, slot_idx);
	if (rc)
		return rc;
	rc = ctrans_post_send(&r->pv, buf, (uint32_t)(CONTROL_HEADER_LEN + plen),
			      ctrans_wrid_make(CTRANS_WRID_TX_BASE, slot_idx));
	if (!rc && ctrace_on())
		ctrans_tx_tag_set(&r->tx, slot_idx, CTRACE_PHASE_RESP_POST,
				  csess_session_id(r->sess), request_id, 0,
				  crt_now_ns());
	if (crt_log_level() >= 2)
		crt_log("TX response id=%llu slot=%u len=%d rc=%d",
			 (unsigned long long)request_id, slot_idx,
			 (int)(CONTROL_HEADER_LEN + plen), rc);
	return rc;
}

CRT_INTERNAL int ctrl_tx_atomic_batch(struct ctrl_reactor *r,
				      const struct ctrl_atomic_reply *replies,
				      unsigned count)
{
	struct ctrans_send entries[CTRL_CQ_BATCH];
	uint64_t session_id = csess_session_id(r->sess);
	unsigned marked = 0, accepted = 0;
	int rc = 0;
	int64_t start;

	if (!count || count > CTRL_CQ_BATCH)
		return -EINVAL;
	while (marked < count) {
		const struct ctrl_atomic_reply *reply = &replies[marked];
		uint8_t *buffer = ctrans_tx_payload(&r->tx, reply->slot);

		if (!buffer) {
			rc = -EPROTO;
			break;
		}
		int len = cproto_atomic_resp_encode(buffer + CONTROL_HEADER_LEN,
						   CONTROL_PAYLOAD_MAX, reply->status,
						   reply->old_value);
		if (len < 0) {
			rc = len;
			break;
		}
		const struct cproto_header header = {
			.magic = CONTROL_PROTO_MAGIC,
			.version = CONTROL_PROTO_VERSION,
			.header_len = CONTROL_HEADER_LEN,
			.kind = CPROTO_RPC_RESPONSE,
			.payload_len = (uint32_t)len,
			.session_id = session_id,
			.request_id = reply->request_id,
			.credit_total = reply->credit_total,
		};
		rc = cproto_header_encode(buffer, CONTROL_SLOT_CAPACITY, &header);
		if (rc < 0)
			break;
		rc = ctrans_tx_post(&r->tx, reply->slot);
		if (rc)
			break;
		entries[marked++] = (struct ctrans_send){
			.buffer = buffer,
			.length = CONTROL_HEADER_LEN + (uint32_t)len,
			.wrid = ctrans_wrid_make(CTRANS_WRID_TX_BASE, reply->slot),
		};
	}

	start = ctrace_ts();
	if (!rc)
		rc = ctrans_post_send_batch(&r->pv, entries, count, &accepted);
	for (unsigned i = accepted; i < marked; i++)
		(void)ctrans_tx_release(&r->tx, replies[i].slot);
	for (unsigned i = marked; i < count; i++)
		(void)ctrans_tx_abort(&r->tx, replies[i].slot);
	if (start)
		for (unsigned i = 0; i < accepted; i++) {
			const struct ctrl_atomic_reply *reply = &replies[i];

			ctrans_tx_tag_set(&r->tx, reply->slot, CTRACE_PHASE_RESP_POST,
					 session_id, reply->request_id, reply->request_id,
					 start);
			ctrace_done(CTRACE_PHASE_RESP_POST, session_id, reply->request_id,
				    reply->request_id, 0, start);
		}
	ctrace_stat_inc(CTRACE_STAT_SERVED, accepted);
	return rc;
}

#if SYMRDMA_TRACE
static void ctrl_req_trace_admit(struct ctrl_reactor *r, uint32_t ci,
				 uint64_t request_id, int64_t t_admit,
				 uint16_t status)
{
	int64_t t_sub = 0, t_reg = 0, t_op = 0;
	uint64_t sess;

	if (!ctrace_on())
		return;
	crpc_attach_trace_get(&r->rreq, ci, &t_sub, &t_reg, &t_op);
	sess = csess_session_id(r->sess);
	if (t_sub)
		ctrace_at(CTRACE_PHASE_SUBMIT, sess, request_id, 0, status,
			  t_sub, (uint64_t)((t_reg ? t_reg : t_admit) - t_sub));
	if (t_reg && ctrace_sub_on()) {
		int64_t t_push = 0, t_efd = 0, t_entry = 0;

		crpc_attach_trace_sub_get(&r->rreq, ci, &t_push, &t_efd,
					  &t_entry);
		if (t_push && t_push > t_sub)
			ctrace_at(CTRACE_PHASE_SUB_RING, sess, request_id, 0,
				  status, t_sub,
				  (uint64_t)(t_push - t_sub));
		if (t_efd && t_push && t_efd >= t_push)
			ctrace_at(CTRACE_PHASE_SUB_EFD, sess, request_id, 0,
				  status, t_push,
				  (uint64_t)(t_efd - t_push));
		if (t_entry && t_efd && t_entry >= t_efd)
			ctrace_at(CTRACE_PHASE_SUB_WAKE, sess, request_id, 0,
				  status, t_efd,
				  (uint64_t)(t_entry - t_efd));
		if (t_entry && t_reg >= t_entry)
			ctrace_at(CTRACE_PHASE_SUB_REG, sess, request_id, 0,
				  status, t_entry,
				  (uint64_t)(t_reg - t_entry));
	}
	if (t_reg)
		ctrace_at(CTRACE_PHASE_CREDIT_WAIT, sess, request_id, 0,
			  status, t_reg, (uint64_t)(t_admit - t_reg));
	ctrace_op_detect(t_op, t_sub, status);
}
#endif

static int ctrl_cancel_queued(struct ctrl_reactor *r, uint32_t ci,
                              uint32_t slot, int error)
{
	if (slot != CRPC_NO_SLOT && ctrans_tx_abort(&r->tx, slot))
		return -EPROTO;
	struct crpc_caller *caller = crpc_attach_take_caller(&r->rreq, ci);

	crpc_release_slot(&r->rreq, ci);
	crpc_caller_complete(caller, error, NULL);
	return 0;
}

static int ctrl_req_advance_batch(struct ctrl_reactor *r, uint32_t ci,
				  struct ctrl_request_batch *batch)
{
	struct crpc_req *cr = &r->rreq.req[ci];
	uint64_t request_id = 0;
	uint32_t slot;
	int rc;

	if (cr->state != CRPC_LOCAL_QUEUED)
		return 0;

	slot = crpc_attach_slot(&r->rreq, ci);
	const int complete_on_post = cr->op == CRPC_OP_REPAIR_INLINE &&
		crpc_inline_write_completes_on_post(crpc_attach_desc(&r->rreq, ci));
	const int oneway = complete_on_post && r->oneway_write;
	/* No wire request ID or credit has been consumed in LOCAL_QUEUED. */
	if (complete_on_post && cr->deadline_us &&
	    (uint64_t)crt_now_us() >= cr->deadline_us)
		return ctrl_cancel_queued(r, ci, slot, -ETIMEDOUT);
	if (slot == CRPC_NO_SLOT) {
		rc = ctrans_tx_reserve(&r->tx, CTRANS_TX_REQUEST, &slot);
		if (rc == -EBUSY)
			return 0;
		if (rc)
			return rc;
		crpc_attach_set_slot(&r->rreq, ci, slot);
	}
	rc = crpc_admit(&r->rreq, ci, &request_id);
	if (rc == -ECANCELED)
		return ctrl_cancel_queued(r, ci, slot, rc);
	if (rc) {
		if (rc == -EBUSY)
			return 0;
		return rc;
	}

	ctrace_stat_max(CTRACE_STAT_PEAK_INFLIGHT, crpc_inflight(&r->rreq));

	if (cr->op != CRPC_OP_ATOMIC && !cr->deadline_us)
		cr->deadline_us = (uint64_t)crt_now_us() +
			crt_rpc_deadline_us(&r->cfg);
	{
		int64_t t_tx = ctrace_ts();

		CTRACE_ONLY(ctrl_req_trace_admit(r, ci, request_id, t_tx, 0));
		rc = ctrl_tx_request(r, slot, ci, request_id, oneway, batch, t_tx);
		if (!rc && !batch)
			ctrace_done(CTRACE_PHASE_TX_POST,
				    csess_session_id(r->sess), request_id, 0,
				    0, t_tx);
	}
	if (rc) {
		crt_log("request SEND post failed rc=%d -- session invalidated", rc);
		if (complete_on_post)
			crpc_caller_complete(crpc_attach_take_caller(&r->rreq, ci), rc, NULL);
		return rc;
	}

	crpc_attach_set_slot(&r->rreq, ci, CRPC_NO_SLOT);
	if (complete_on_post) {
		struct crpc_caller *caller = crpc_attach_take_caller(&r->rreq, ci);

		if (oneway) {
			crpc_oneway_sent(&r->rreq, ci);
		} else {
			/* The peer did not advertise one-way WRITE support. */
			cr->deadline_us = (uint64_t)crt_now_us() +
				crt_rpc_deadline_us(&r->cfg);
		}
		crpc_caller_complete(caller, 0, NULL);
	}
	return 0;
}

CRT_INTERNAL int ctrl_req_advance(struct ctrl_reactor *r, uint32_t ci)
{
	return ctrl_req_advance_batch(r, ci, NULL);
}

/* Lifecycle changes are level-triggered. A full application RPC submit ring
 * cannot drop a publication. Both flags are consumed only by the reactor. */
enum {
	EXPORT_DIRTY = 1u,
	EXPORT_REQUEST_PEER = 2u,
};

void ctrl_notify_exports(struct ctrl_reactor *r, int request_peer)
{
	unsigned bits = EXPORT_DIRTY | (request_peer ? EXPORT_REQUEST_PEER : 0);
	uint64_t one = 1;
	ssize_t rc;

	if (__atomic_fetch_or(&r->export_work, bits, __ATOMIC_ACQ_REL))
		return;
	do {
		rc = write(r->sub_efd, &one, sizeof(one));
	} while (rc < 0 && errno == EINTR);
}


#define CTRL_SUB_CLOSED UINT32_MAX

static void ctrl_submission_release(void *context, uint32_t slot)
{
	struct ctrl_reactor *r = context;
	uint32_t idx = slot - 1;
	uint64_t bit = UINT64_C(1) << (idx % 64);

	__atomic_fetch_and(&r->sub_used[idx / 64], ~bit, __ATOMIC_RELEASE);
}

CRT_INTERNAL int ctrl_submission_busy(const struct ctrl_reactor *r)
{
	for (unsigned i = 0; i < CTRL_SUB_WORDS; i++)
		if (__atomic_load_n(&r->sub_used[i], __ATOMIC_ACQUIRE))
			return 1;
	return 0;
}

static uint32_t ctrl_submission_reserve(struct ctrl_reactor *r)
{
	for (unsigned word = 0; word < CTRL_SUB_WORDS; word++) {
		uint64_t used = __atomic_load_n(&r->sub_used[word], __ATOMIC_RELAXED);

		while (used != UINT64_MAX) {
			unsigned bit = (unsigned)__builtin_ctzll(~used);
			unsigned idx = word * 64 + bit;

			if (idx >= CTRL_SUB_SLOTS)
				break;
			uint64_t next = used | (UINT64_C(1) << bit);

			if (__atomic_compare_exchange_n(&r->sub_used[word], &used, next,
							1, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
				return idx + 1;
		}
	}
	return 0;
}

/* Producers prepare private slots before publishing. The consumer detaches
 * a stack in one CAS and reverses it to recover publication order. A stalled
 * producer occupies its own slot without blocking published submissions. */
static void ctrl_submission_reverse(struct ctrl_reactor *r, uint32_t head)
{
	while (head) {
		uint32_t next = r->sub[head - 1].next;

		r->sub[head - 1].next = r->sub_local;
		r->sub_local = head;
		head = next;
	}
}

static uint32_t ctrl_submission_detach(struct ctrl_reactor *r, int drain)
{
	uint64_t head = __atomic_load_n(&r->sub_published, __ATOMIC_ACQUIRE);

	for (;;) {
		uint32_t slot = (uint32_t)head;

		if (slot == CTRL_SUB_CLOSED || (!slot && !drain))
			return 0;

		uint64_t generation = head >> 32;
		uint32_t next = drain && (r->fatal || r->quit) ? CTRL_SUB_CLOSED : 0;
		uint64_t replacement = ((generation + !!drain) << 32) | next;

		if (__atomic_compare_exchange_n(&r->sub_published, &head, replacement,
						1, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
			return slot;
	}
}

static int ctrl_submission_peek(struct ctrl_reactor *r, struct ctrl_submit_ent *ent,
				uint32_t *head)
{
	if (!r->sub_local)
		ctrl_submission_reverse(r, ctrl_submission_detach(r, 0));
	*head = r->sub_local;
	if (!*head)
		return 0;
	*ent = r->sub[*head - 1];
	return 1;
}

static void ctrl_submission_pop(struct ctrl_reactor *r, uint32_t head)
{
	r->sub_local = r->sub[head - 1].next;
}

static inline int ctrl_sub_pending(const struct ctrl_reactor *r)
{
	uint32_t head = (uint32_t)__atomic_load_n(&r->sub_published, __ATOMIC_ACQUIRE);

	return r->sub_local || (head && head != CTRL_SUB_CLOSED);
}

static void ctrl_process_submissions_batch(struct ctrl_reactor *r,
					   struct ctrl_request_batch *batch)
{
	if (r->fatal || !csess_ready(r->sess))
		return;
	for (;;) {
		struct ctrl_submit_ent ent;
		uint32_t ci = 0, head;
		int rc;

		if (!ctrl_submission_peek(r, &ent, &head))
			return;
		if (batch && (batch->count == CTRL_REQUEST_BATCH ||
		    (batch->count && ent.op != CRPC_OP_ATOMIC)))
			return;
		if (ent.op == CRPC_OP_PING) {
			unsigned work = __atomic_exchange_n(&r->export_work, 0, __ATOMIC_ACQ_REL);
			if (work)
				csess_mark_export_dirty(r, work & EXPORT_REQUEST_PEER);
			if (csess_export_tx_busy(r->sess)) {
				if (csess_kick(r)) {
					csess_fail(r, CSESS_FAIL_SNAPSHOT_POST);
					return;
				}
				if (csess_export_tx_busy(r->sess))
					return;
			}
			if (r->ping_caller)
				return;
		}
		if (ent.op != CRPC_OP_PUBLISH_SNAPSHOT && ent.op != CRPC_OP_PING) {
			/* In application-post mode this queue carries management only. */
			assert(!r->cfg.app_post);
			rc = crpc_submit(&r->rreq, &ci);
			if (rc == -EBUSY)
				return;
			if (rc) {
				csess_fail(r, CSESS_FAIL_CRPC_SUBMIT);
				return;
			}
			crpc_attach(&r->rreq, ci, &r->sub_payload[head - 1], ent.caller);
			if (crpc_attach_desc(&r->rreq, ci))
				r->rreq.payload_slot[ci] = head;
		}
		ctrl_submission_pop(r, head);
		if (r->rreq.payload_slot[ci] != head)
			ctrl_submission_release(r, head);

		switch (ent.op) {
		case CRPC_OP_PUBLISH_SNAPSHOT:
			crt_log("local export change -> merged generation republish");
			csess_mark_export_dirty(r, 0);
			if (csess_kick(r))
				csess_fail(r, CSESS_FAIL_SNAPSHOT_POST);
			continue;
		case CRPC_OP_PING:
			if (!r->ping_caller) {
#if SYMRDMA_TRACE
				int64_t t_sub = 0, t_tx;
				uint64_t sess = csess_session_id(r->sess);
#endif

				r->ping_nonce = ++r->ping_seq;
				r->ping_deadline_us = crt_now_us() +
						      (int64_t)
						      CTRL_RPC_DEADLINE_US;
				r->ping_caller = ent.caller;
#if SYMRDMA_TRACE
				if (ctrace_on() && ent.caller) {
					ent.caller->trace_session_id = sess;
					ent.caller->trace_request_id =
						r->ping_nonce;
					t_sub = ent.caller->trace_submit_ns;
				}
				t_tx = ctrace_ts();
				if (t_sub)
					ctrace_at(CTRACE_PHASE_SUBMIT, sess,
						  r->ping_nonce, 0, 0, t_sub,
						  (uint64_t)(t_tx - t_sub));
#endif
				{
					uint8_t pl[12];
					int prc;

					cproto_ping_encode(pl, sizeof(pl),
							   r->ping_nonce);
					prc = ctrl_tx_control(r,
							    CPROTO_CONTROL_EVENT,
							    pl, 12, 0,
							    r->ping_nonce);
					ctrace_done(CTRACE_PHASE_TX_POST, sess,
						    r->ping_nonce, 0,
						    prc ? (uint16_t)-prc : 0,
						    t_tx);
					if (prc) {
						r->ping_caller = NULL;
						crpc_caller_complete(
							ent.caller, -EIO, NULL);
					}
				}
			} else {
				crpc_caller_complete(ent.caller, -EBUSY, NULL);
			}
			continue;
		default:
			break;
		}

#if SYMRDMA_TRACE
		if (ctrace_on()) {
			crpc_attach_trace(&r->rreq, ci,
					  ent.caller ? ent.caller->trace_submit_ns
						     : 0,
					  crt_now_ns(),
					  ent.caller ? ent.caller->trace_op_ns : 0);
			int64_t efd = ent.caller ?
				__atomic_load_n(&ent.caller->trace_efd_ns, __ATOMIC_ACQUIRE) : 0;
			crpc_attach_trace_sub(&r->rreq, ci, ent.t_push_ns, efd, r->loop_entry_ns);
		}
#endif
		r->rreq.req[ci].has_reverse =
			ent.op == CRPC_OP_REPAIR_REVERSE || ent.op == CRPC_OP_REPAIR_BATCH;
		ctrace_stat_inc(CTRACE_STAT_REQUESTED, 1);
		if (ctrl_req_advance_batch(r, ci, ent.op == CRPC_OP_ATOMIC ? batch : NULL)) {

			csess_fail(r, CSESS_FAIL_REQUEST_POST);
			return;
		}
	}
}

static int ctrl_retry_queued(struct ctrl_reactor *r,
			     struct ctrl_request_batch *batch)
{
	for (unsigned word = 0; word < CONTROL_RPC_SLOT_WORDS; word++) {
		uint64_t queued = r->rreq.queued[word];

		while (queued) {
			unsigned slot = word * 64u + (unsigned)__builtin_ctzll(queued);

			int atomic = r->rreq.req[slot].op == CRPC_OP_ATOMIC;

			if (batch && (batch->count == CTRL_REQUEST_BATCH ||
			    (batch->count && !atomic)))
				return 0;
			if (ctrl_req_advance_batch(r, slot, atomic ? batch : NULL))
				return -1;
			queued &= queued - 1;
		}
	}
	return 0;
}

static int ctrl_rx_response(struct ctrl_reactor *r,
			    const struct cproto_header *h,
			    const uint8_t *payload, uint32_t plen)
{
	struct crpc_caller *caller = NULL;
	struct crpc_reply rep;
	uint32_t op = 0, i;
	int32_t status = 0;
	uint64_t atomic_old;
	int64_t t_wake = ctrace_ts();
	int64_t caller_t_sig = 0;
	const uint8_t *inline_reply = NULL;
	uint32_t inline_len = 0;
	uint8_t span_status[CONTROL_REPAIR_BATCH_MAX] = {0};
	int rc;

	if (cproto_op_get(payload, plen, &op))
		return -EPROTO;
	if (op != CPROTO_OP_ATOMIC && op != CPROTO_OP_REPAIR_INLINE)
		memset(&rep, 0, sizeof(rep));
	switch (op) {
 case CPROTO_OP_KEY_LOOKUP:{
  struct cproto_export_entry entry;uint32_t key;
  if(cproto_key_lookup_resp_decode(payload,plen,&key,&status,&entry))return -EPROTO;
  rep.old_val=key;
  if(!status){rep.mlen=sizeof(entry);memcpy(rep.data,&entry,sizeof(entry));}
  break;
 }
	case CPROTO_OP_REPAIR_INLINE: {
		const uint8_t *data = NULL;
		uint32_t dlen = 0;

		if (cproto_repair_inline_resp_decode(payload, plen, &status,
						     &dlen, &data))
			return -EPROTO;
		if (dlen > sizeof(rep.data)) return -EPROTO;
		inline_reply=data;
		inline_len=dlen;
		break;
	}
	case CPROTO_OP_REPAIR_REVERSE:
		if (cproto_repair_resp_decode(payload, plen, &status,
					      &rep.mlen))
			return -EPROTO;
		break;
	case CPROTO_OP_REPAIR_BATCH: {
		uint32_t st[CONTROL_REPAIR_BATCH_MAX];
		uint32_t nspan = 0, k;

		if (cproto_repair_batch_resp_decode(payload, plen, &status, st,
						    CONTROL_REPAIR_BATCH_MAX,
						    &nspan))
			return -EPROTO;
		rep.mlen = nspan;
		rep.nspan_status = nspan;
		for (k = 0; k < nspan && k < sizeof(rep.data); k++)
			span_status[k] = (uint8_t)(st[k] & 0xffu);
		break;
	}
	case CPROTO_OP_ATOMIC:
		if (cproto_atomic_resp_decode(payload, plen, &status,
					      &atomic_old))
			return -EPROTO;
		break;
	default:
		crt_log("response unknown op=%u -- protocol violation", op);
		return -EPROTO;
	}
	rep.status = status;

	/* Resolve the slot once, before validating the reply against its opcode. */
	i = crpc_find_response(&r->rreq, h->request_id);
	if (i < CONTROL_RPC_TABLE_CAP) {
		const struct crpc_req *pending = &r->rreq.req[i];

		if ((op == CPROTO_OP_ATOMIC) != (pending->op == CRPC_OP_ATOMIC) ||
		    (op == CPROTO_OP_KEY_LOOKUP) != (pending->op == CRPC_OP_KEY_LOOKUP) ||
		    (op == CPROTO_OP_REPAIR_INLINE) != (pending->op == CRPC_OP_REPAIR_INLINE) ||
		    (op == CPROTO_OP_REPAIR_BATCH) != (pending->op == CRPC_OP_REPAIR_BATCH) ||
		    (op == CPROTO_OP_KEY_LOOKUP && rep.old_val != pending->lookup_rkey))
			return -EPROTO;
	}
	rc = crpc_response_apply(&r->rreq, h->session_id, h->request_id, i, status);
	if (rc)
		return rc == -EPROTO ? rc : 0;
	struct crpc_req *cr = &r->rreq.req[i];

	caller = crpc_attach_take_caller(&r->rreq, i);
	switch (cr->state) {
	case CRPC_REPLIED:
		break;
	case CRPC_LATE_REPLIED:
		ctrace_stat_inc(CTRACE_STAT_RESP_LATE, 1);
		caller = NULL;
		break;
	default:
		caller = NULL;
		break;
	}
	{
		int64_t t_sig = ctrace_sub_on() ? ctrace_ts() : 0;

		if (t_sig && t_wake)
			ctrace_at(CTRACE_PHASE_WAKE_MATCH, h->session_id,
				  h->request_id, 0, 0, t_wake,
				  (uint64_t)(t_sig - t_wake));
		caller_t_sig = t_sig;
	}
	if (op == CPROTO_OP_ATOMIC)
		crpc_caller_complete_atomic(caller, status, atomic_old);
	else if (caller && caller->repair_reply) {
		if (op == CPROTO_OP_REPAIR_BATCH) {
			/* Short replies zero-fill the remainder, as on the full reply path. */
			const struct crpc_short_caller *short_call=(const void *)caller;
			crpc_complete_repair(caller,-status,span_status,short_call->reply.len);
		} else if(op == CPROTO_OP_REPAIR_REVERSE) {
			crpc_complete_repair(caller,-status,NULL,0);
		} else {
			crpc_complete_repair(caller,-status,inline_reply,inline_len);
		}
	} else if (caller) {
		if (op==CPROTO_OP_REPAIR_BATCH) memcpy(rep.data,span_status,rep.nspan_status);
		if (op == CPROTO_OP_REPAIR_INLINE) {
			memset(&rep, 0, sizeof(rep));
			rep.status=status;rep.mlen=inline_len;
			if (inline_len) memcpy(rep.data,inline_reply,inline_len);
		}
		crpc_caller_complete(caller, 0, &rep);
	}

	{

		int64_t t_now = ctrace_ts();
#if SYMRDMA_TRACE
		uint16_t st = (uint16_t)(status ? (uint32_t)status & 0xffffu : 0);
#endif

		if (t_now && caller_t_sig && t_now > caller_t_sig)
			ctrace_at(CTRACE_PHASE_WAKE_SIGNAL, h->session_id,
				  h->request_id, 0, st, caller_t_sig,
				  (uint64_t)(t_now - caller_t_sig));
		if (t_now && t_wake && t_now > t_wake)
			ctrace_at(CTRACE_PHASE_CALLER_WAKE, h->session_id,
				  h->request_id, 0, st, t_wake,
				  (uint64_t)(t_now - t_wake));
	}
	if (crpc_caller_done(&r->rreq, i))
		return -EPROTO;
	if (ctrl_app_enabled(r)) ctrl_app_return(&r->app, i);
	return 0;
}

static uint64_t ctrl_req_earliest_deadline(const struct ctrl_reactor *r)
{
	uint64_t best = 0;
	uint32_t i;

	for (i = 0; i < r->rreq.slot_limit; i++) {
		const struct crpc_req *cr = &r->rreq.req[i];

		if (cr->taken && cr->deadline_us &&
		    (!best || cr->deadline_us < best))
			best = cr->deadline_us;
	}
	return best;
}

static void ctrl_req_deadlines(struct ctrl_reactor *r)
{
	uint32_t idx[CONTROL_RPC_TABLE_CAP];
	uint64_t now = (uint64_t)crt_now_us();
	int n, i;

	n = crpc_deadline_scan(&r->rreq, now, idx,
			       (uint32_t)(sizeof(idx) / sizeof(idx[0])));
	for (i = 0; i < n; i++) {
		struct crpc_caller *caller;

		int rc = crpc_req_timeout(&r->rreq, idx[i]);
		if (rc) {
			/* The requester closes after too many tombstones. The independent
			 * application allocator must stop consuming wire IDs as well. */
			if (ctrl_app_enabled(r) && r->rreq.fail_closed) {
				r->app_post_error = rc;
				return;
			}
			continue;
		}
		if (r->rreq.req[idx[i]].state == CRPC_TIMED_OUT_TOMBSTONE) {
			caller = crpc_attach_take_caller(&r->rreq, idx[i]);
			crpc_caller_complete(caller, -ETIMEDOUT, NULL);
		} else if (r->rreq.req[idx[i]].state == CRPC_CANCELLING) {
			crpc_attach_set_terminal(&r->rreq, idx[i],
						 -ETIMEDOUT);
			csess_fail(r, CSESS_FAIL_REVERSE_TIMEOUT);
			return;
		}
	}
}

static int ctrl_rev_post_span(struct ctrl_reactor *r,
			      const struct cown_rev *rv)
{
	uint64_t token = 0;
	int is_read, rc;

	struct ctrans_epoch_info epoch_info;
 rc=ctrans_epoch_snapshot(r->pv.epoch,&epoch_info);if(rc)return rc;
 rc = ctrans_rev_arm(&r->rev,epoch_info.generation,CTRANS_REV_COWN,rv->job_id,rv->dir,&token);
	if (rc == -EBUSY)
		return 1;
	if (rc)
		return rc;
	rc = cexec_job_bind_reverse(&r->exec, rv->job_id, token);
	if (rc) { (void)ctrans_rev_abort(&r->rev,token); return rc; }
	is_read = (rv->dir == CONTROL_DIR_WRITE);
	rc = ctrans_post_reverse(&r->pv,&r->rev, token, is_read, rv->raddr, rv->lkey,
				 rv->xaddr, rv->xrkey, rv->xlen);
	if (rc) {
		crt_log("reverse WR post failed rc=%d -- session invalidated", rc);
		return rc;
	}
	cown_rev_posted(r, rv, token);
	return 0;
}

static int ctrl_rev_post_job(struct ctrl_reactor *r, uint64_t job_id)
{
	uint32_t rounds;

	for (rounds = 0; rounds < COWN_REQ_CAP * CONTROL_REPAIR_BATCH_MAX;
	     rounds++) {
		struct cown_rev rv;
		int rc;

		if (cown_rev_next(r, job_id, &rv))
			return 0;
		rc = ctrl_rev_post_span(r, &rv);
		if (rc)
			return rc < 0 ? rc : 0;
	}
	crt_log("reverse post loop overrun job=%llu -- violation",
		 (unsigned long long)job_id);
	return -EPROTO;
}

static int ctrl_finish_ready_job(struct ctrl_reactor *r, uint64_t job_id)
{
	enum cexec_job_kind domain;
	int rc;

	if (cexec_job_kind(&r->exec, job_id, &domain))
		return CSESS_FAIL_OWNER_COMPLETION;
	if (domain == CEXEC_JOB_RDV_MEMORY)
		return rdv_bridge_on_exec(&r->exec, job_id) ? CSESS_FAIL_OWNER_COMPLETION : 0;
	rc = cown_on_exec_done(r, job_id);
	if (rc < 0)
		return CSESS_FAIL_OWNER_COMPLETION;
	if (rc > 0)
		ctrace_stat_inc(CTRACE_STAT_SERVED, 1);
	else if (ctrl_rev_post_job(r, job_id))
		return CSESS_FAIL_REVERSE_POST;
	(void)cexec_schedule(&r->exec);
	return 0;
}

static void ctrl_run_ready_jobs(struct ctrl_reactor *r)
{
	uint64_t jobs[CTRL_CQ_BATCH];
	unsigned budget = r->exec.ready_count;

	if (budget > CTRL_CQ_BATCH)
		budget = CTRL_CQ_BATCH;
	while (budget && !r->fatal) {
		int n = cexec_run_ready(&r->exec, jobs, budget);
		if (n == 0 || n == -ENOENT)
			return;
		if (n < 0) {
			csess_fail(r, CSESS_FAIL_OWNER_COMPLETION);
			return;
		}
		for (int i = 0; i < n; ++i) {
			int failure = ctrl_finish_ready_job(r, jobs[i]);
			if (failure) {
				csess_fail(r, failure);
				return;
			}
		}
		budget -= (unsigned)n;
	}
}

static int ctrl_retry_reverse(struct ctrl_reactor *r)
{
	uint32_t rounds;

	for (rounds = 0; rounds < COWN_REQ_CAP * CONTROL_REPAIR_BATCH_MAX;
	     rounds++) {
		struct cown_rev rv;
		int rc;

		if (cown_rev_next_any(r, &rv))
			return 0;
		rc = ctrl_rev_post_span(r, &rv);
		if (rc)
			return rc < 0 ? rc : 0;
	}
	crt_log("reverse retry loop overrun -- violation");
	return -EPROTO;
}

CRT_INTERNAL int ctrl_reverse_wc(struct ctrl_reactor *r,const struct ibv_wc *wc)
{
 struct ctrans_rev_ticket ticket;struct ctrans_epoch_info info;
 int rc=ctrans_rev_lookup(&r->rev,wc->wr_id,&ticket);
 if(rc==-ESTALE)return 0;
 if(rc)return rc;
 if(ctrans_epoch_snapshot(r->pv.epoch,&info)||ticket.epoch_generation!=info.generation)return 0;
 rc=ctrans_rev_release(&r->rev,wc->wr_id,&ticket);
 if(rc==-ESTALE)return 0;
 if(rc)return rc;
 if(ticket.domain==CTRANS_REV_RDV)rc=rdv_bridge_on_read_wc(&r->exec,&ticket,wc->status);
 else rc=cown_rev_wc(r,ticket.token,ticket.owner_token,wc->status==IBV_WC_SUCCESS);
 if(rc<0)return rc;
 if(rc>0)ctrace_stat_inc(CTRACE_STAT_SERVED,1);
 return wc->status==IBV_WC_SUCCESS?0:-EIO;
}
CRT_INTERNAL int ctrl_reverse_stopped(struct ctrl_reactor *r)
{
 if(!r->rev.in_flight)return 0;
 struct ctrans_rev_ticket ticket;int rc;
 while(!(rc=ctrans_epoch_reverse_stopped(r->pv.epoch,&r->rev,&ticket))){
  if(ticket.posted&&!ticket.accounted&&r->pv.sq_outstanding)r->pv.sq_outstanding--;
  if(ticket.domain==CTRANS_REV_RDV&&ticket.posted){int done=rdv_bridge_on_read_stopped(&r->exec,&ticket);if(done&&done!=-ESTALE)return done;}
  /* Legacy cown stop/abort owns its export/endpoint/PIN retirement; do not
   * manufacture a cown response on a destroyed transport. */
 }
 return rc==-ENOENT?0:rc;
}

#define CTRL_CQ_BATCH 32

static int ctrl_rx_frame(struct ctrl_reactor *r, const uint8_t *buf,
			 uint32_t len);

struct ctrl_recv_batch {
	uint32_t indices[CTRANS_RECV_BATCH_MAX];
	unsigned count;
};

static int ctrl_handle_wc(struct ctrl_reactor *r, const struct ibv_wc *wc,
			  struct ctrl_recv_batch *batch)
{
	uint32_t idx;
	uint64_t base = ctrans_wrid_kind(wc->wr_id, &idx);
	int rc;
 if(base==CTRANS_WRID_REV_BASE)return ctrl_reverse_wc(r,wc);
 if (base == CTRANS_WRID_TX_BASE && ctrl_app_enabled(r) && idx >= CTRL_APP_TX_BASE) {
  unsigned tx = idx - CTRL_APP_TX_BASE;
  if (tx >= CONTROL_WINDOW_MAX || !r->app.tx_live[tx]) return -EPROTO;
  r->app.tx_live[tx] = 0;
  ctrl_app_return(&r->app, CONTROL_RPC_TABLE_CAP + tx);
  return wc->status == IBV_WC_SUCCESS && wc->opcode == IBV_WC_SEND ? 0 : -EIO;
 }

	if (crt_log_level() >= 2)
		crt_log("WC op=%d status=%d wrid=%llx idx=%u bytes=%u",
			 (int)wc->opcode, (int)wc->status,
			 (unsigned long long)wc->wr_id, idx, wc->byte_len);
	if (wc->status != IBV_WC_SUCCESS) {
		switch (base) {
		case CTRANS_WRID_TX_BASE:
			(void)ctrans_tx_release(&r->tx, idx);
			break;
		case CTRANS_WRID_RX_BASE: {
			uint8_t *b = ctrans_rx_take(&r->rx, idx,
						    wc->byte_len);

			if (b)
				(void)ctrans_rx_release(&r->rx, idx);
			break;
		}
		case CTRANS_WRID_REV_BASE:
			rc = ctrl_reverse_wc(r, wc);
			if (rc)
				return rc;
			break;
		default:
			break;
		}
		crt_log("WC error status=%d opcode=%d -- session invalidated",
			 (int)wc->status, (int)wc->opcode);
		return -EIO;
	}
	switch (wc->opcode) {
	case IBV_WC_RECV: {
		uint8_t *b;
		int rc;

		if (base != CTRANS_WRID_RX_BASE) {
			crt_log("RECV WC token not a slot -- violation");
			return -EPROTO;
		}
		b = ctrans_rx_take(&r->rx, idx, wc->byte_len);
		if (!b)
			return -EPROTO;
		rc = ctrl_rx_frame(r, b, wc->byte_len);
  if(!rc){struct cproto_header h;uint32_t op;
   int header_ok = !cproto_header_decode(b, wc->byte_len, &h);
   if (batch && header_ok && h.kind == CPROTO_RPC_REQUEST &&
       !cproto_op_get(b + CONTROL_HEADER_LEN, h.payload_len, &op) &&
       op == CPROTO_OP_ATOMIC) {
    rc = ctrans_rx_release(&r->rx, idx);
    if (!rc)
     batch->indices[batch->count++] = idx;
    return rc;
   }
   if(header_ok&&h.kind==CPROTO_CONTROL_EVENT&&
      !cproto_op_get(b+CONTROL_HEADER_LEN,h.payload_len,&op)&&((op>=CPROTO_OP_RDV_OFFER&&op<=CPROTO_OP_RDV_CAPS)||op==CPROTO_OP_RDV_CAPS_ACK||op==CPROTO_OP_RDV_WWI_READY||op==CPROTO_OP_RDV_WWI_RESULT||op==CPROTO_OP_RDV_DRAIN_REQUEST||op==CPROTO_OP_RDV_DRAIN_ACK)){
    if(h.session_id!=r->data_credit_sid||ctrans_data_received(&r->data_credit))rc=-EPROTO;
    else r->data_rx_sid[idx]=h.session_id;
   }
  }
		if (ctrl_rx_repost(r, idx)) {
			crt_log("RX repost failed -- session invalidated");
			return -EIO;
		}
		return rc;
	}
	case IBV_WC_SEND: {
#if SYMRDMA_TRACE
		struct ctrans_tx_tag tag;

		if (ctrace_on() && ctrans_tx_tag_get(&r->tx, idx, &tag) == 0) {
			int64_t now = crt_now_ns();

			if (tag.phase == CTRACE_PHASE_RESP_POST && tag.post_ns)
				ctrace_at(CTRACE_PHASE_RESP_WC, tag.session_id,
					  tag.request_id, tag.job_id,
					  (uint16_t)(wc->status ==
						     IBV_WC_SUCCESS ? 0 : EIO),
					  now, (uint64_t)(now - tag.post_ns));
			else if (tag.phase == CTRACE_PHASE_TX_POST)
				ctrace_at(CTRACE_PHASE_TX_WC, tag.session_id,
					  tag.request_id, tag.job_id,
					  (uint16_t)(wc->status ==
						     IBV_WC_SUCCESS ? 0 : EIO),
					  now, 0);
		}
#endif
		if (base != CTRANS_WRID_TX_BASE ||
		    ctrans_tx_release(&r->tx, idx)) {
			crt_log("SEND WC release violation -- violation");
			return -EPROTO;
		}
		return 0;
	}
	case IBV_WC_RDMA_READ:
	case IBV_WC_RDMA_WRITE:
		return ctrl_reverse_wc(r, wc);
	default:

		crt_log("unknown WC opcode=%d -- protocol violation", (int)wc->opcode);
		return -EPROTO;
	}
}

/* Only legacy peers need the shared requester mutex around WC accounting. */
static int ctrl_poll_with_app_post(struct ctrl_reactor *r, struct ibv_wc *wc)
{
	ctrl_protocol_unlock(r);
	int n = ctrans_poll_native(&r->pv, wc, CTRL_CQ_BATCH);
	ctrl_protocol_lock(r);
	int rc = ctrans_poll_account(&r->pv, wc, n);
	return r->app_post_error ? -EIO : rc;
}

static int ctrl_poll_cq_batch(struct ctrl_reactor *r)
{
	struct ibv_wc wc[CTRL_CQ_BATCH];
	struct ctrl_recv_batch batch = { .count = 0 };
	struct ctrl_recv_batch *owner_batch =
#if SYMRDMA_TEST_INJECT
		!r->cfg.test_rnr_hold_us &&
#endif
#if SYMRDMA_DEBUG
		!r->cfg.poison_debug &&
#endif
		1 ? &batch : NULL;
	int n = r->cfg.app_post && !r->fatal &&
		csess_ready(r->sess) && !csess_teardown_active(r->sess) ?
		ctrl_poll_with_app_post(r, wc) : ctrans_poll(&r->pv, wc, CTRL_CQ_BATCH);

	if (ctrl_app_enabled(r)) ctrl_app_import(r);
	if (n < 0)
		return -EIO;
	for (int i = 0; i < n; i++) {
		int rc = ctrl_handle_wc(r, &wc[i], owner_batch);
		if (rc) {
			crt_log("CQ handler failed rc=%d wrid=%llx op=%d status=%d",
				rc, (unsigned long long)wc[i].wr_id, wc[i].opcode, wc[i].status);
			return rc;
		}
	}
	if (batch.count &&
	    ctrans_post_recv_batch(&r->pv, &r->rx, batch.indices, batch.count)) {
		crt_log("atomic RX repost batch failed");
		return -EIO;
	}
	if (!r->fatal && !csess_teardown_active(r->sess) && cown_atomic_progress(r))
		return -EIO;
	if (n && r->cfg.app_post && !ctrl_app_enabled(r))
		ctrl_wake_admission(r);
	return n;
}

CRT_INTERNAL void ctrl_flush_deferred_pong(struct ctrl_reactor *r)
{
	uint8_t pl[12];

	if (!r || !r->deferred_pong_pending || csess_snap_pub_pending(r->sess))
		return;
	if (!cproto_ping_encode(pl, sizeof(pl), r->deferred_pong_nonce))
		return;
	if (!ctrl_tx_control(r, CPROTO_CONTROL_EVENT, pl, 12, 1, 0))
		r->deferred_pong_pending = 0;
}

static int ctrl_rx_ping(struct ctrl_reactor *r, const uint8_t *payload,
			uint32_t plen)
{
	uint64_t nonce = 0;
	uint8_t pl[12];

	if (cproto_ping_decode(payload, plen, &nonce))
		return -EPROTO;
	if (csess_snap_pub_pending(r->sess)) {
		r->deferred_pong_nonce = nonce;
		r->deferred_pong_pending = 1;
		return 0;
	}
	if (cproto_ping_encode(pl, sizeof(pl), nonce)) {
		if (ctrl_tx_control(r, CPROTO_CONTROL_EVENT, pl, 12, 1, 0) == -EBUSY) {
			r->deferred_pong_nonce = nonce;
			r->deferred_pong_pending = 1;
		}
	}
	return 0;
}

static int ctrl_rx_control(struct ctrl_reactor *r,
			   const struct cproto_header *h,
			   const uint8_t *payload, uint32_t plen)
{
	uint32_t op = 0;

	if (cproto_op_get(payload, plen, &op))
		return -EPROTO;
	switch (op) {
	case CPROTO_OP_PING: {
		uint64_t nonce = 0;

		if (cproto_ping_decode(payload, plen, &nonce))
			return -EPROTO;
		if (h->generation) {
			if (nonce == r->ping_nonce && r->ping_caller) {
				struct crpc_caller *c = r->ping_caller;
				int64_t t_rx = ctrace_ts();

				r->ping_caller = NULL;
				if (t_rx)
					ctrace_at(CTRACE_PHASE_RX_FRAME,
						  csess_session_id(r->sess), nonce, 0,
						  0, t_rx, 0);
				crpc_caller_complete(c, 0, NULL);
				ctrace_done(CTRACE_PHASE_CALLER_WAKE,
					    csess_session_id(r->sess), nonce, 0, 0,
					    t_rx);
			}
			return 0;
		}
		return ctrl_rx_ping(r, payload, plen);
	}
	case CPROTO_OP_QP_BIND_INIT:
	case CPROTO_OP_QP_BIND_ACK:
	case CPROTO_OP_QP_UNBIND:
		return cbind_rx(r,h,payload,plen);
	case CPROTO_OP_RDV_OFFER:
 case CPROTO_OP_RDV_WAIT:
 case CPROTO_OP_RDV_ACK:
 case CPROTO_OP_RDV_CANCEL:
 case CPROTO_OP_RDV_CANCEL_ACK:
 case CPROTO_OP_RDV_RETIRED:
 case CPROTO_OP_RDV_CAPS:
 case CPROTO_OP_RDV_WWI_READY:
 case CPROTO_OP_RDV_DRAIN_REQUEST:
 case CPROTO_OP_RDV_DRAIN_ACK:
 case CPROTO_OP_RDV_WWI_RESULT:
 case CPROTO_OP_RDV_CAPS_ACK:
  if(!r->data_credit.local_initial||r->data_credit_sid!=h->session_id||
     r->data_credit.rx_seen==UINT64_MAX||
     r->data_credit.rx_seen-r->data_credit.rx_retired>=r->data_credit.local_initial)return -EPROTO;
  if(!r->app_rdv)return -EPROTO;
  /* This payload is a slice of the original native receive slot. Preserve
   * request_id/attempt and every outer field; generation is not transportgen. */
  {enum crdv_rx_outcome outcome;
   return crdv_receive(r->app_rdv,payload-CONTROL_HEADER_LEN,
                      CONTROL_HEADER_LEN+plen,(uint64_t)crt_now_us(),&outcome);
  }
 case CPROTO_OP_RDV_CREDIT:{
  uint64_t total;
  if(h->request_id||h->session_id!=r->data_credit_sid||cproto_rdv_credit_decode(payload,plen,&total))return -EPROTO;
  return ctrans_data_credit_recv(&r->data_credit,total);
 }
 case CPROTO_OP_CREDIT:
		return cproto_credit_decode(payload, plen);
	case CPROTO_OP_EXPORT_EXCHANGE:
	case CPROTO_OP_EXPORT_SNAPSHOT:
		return csess_rx_snapshot(r, h, payload, plen);
	default:
		crt_log("unknown CONTROL op=%u -- protocol violation", op);
		return -EPROTO;
	}
}

static int ctrl_rx_frame(struct ctrl_reactor *r, const uint8_t *buf,
			 uint32_t len)
{
	struct cproto_header h;
	int64_t t_rx = ctrace_ts();

	ctrace_stat_inc(CTRACE_STAT_WIRE_RX, 1);
	if (cproto_header_decode(buf, len, &h)) {
		crt_log("frame header decode failed byte_len=%u -- session invalidated", len);
		return -EPROTO;
	}
	if (h.kind == CPROTO_CONTROL_EVENT) {
		uint32_t op = 0;

        if (cproto_control_op_get(buf + CONTROL_HEADER_LEN, h.payload_len, &op))
            return -EPROTO;
        if (op == CPROTO_OP_HELLO) {

			if (csess_state(r->sess) != CSESS_HANDSHAKE &&
			    csess_rx_hello_gate(r))
				return -EPROTO;
			if (csess_state(r->sess) != CSESS_HANDSHAKE) {
				crt_log("HELLO arrived outside HANDSHAKE state "
					 "(sess=%u) -- protocol violation",
					 csess_state(r->sess));
				return -EPROTO;
			}
			return csess_rx_hello(r, &h,
					     buf + CONTROL_HEADER_LEN,
					     h.payload_len);
		}
	}
	if (t_rx && (h.kind == CPROTO_RPC_REQUEST ||
		     h.kind == CPROTO_RPC_RESPONSE))
		ctrace_at(CTRACE_PHASE_RX_FRAME, h.session_id, h.request_id, 0,
			  0, t_rx, 0);

	csess_rx_gate(r);
	if (!csess_session_id(r->sess) ||
	    h.session_id != csess_session_id(r->sess)) {
		crt_log("session mismatch (%llu!=%llu) -- invalidated",
			 (unsigned long long)h.session_id,
			 (unsigned long long)csess_session_id(r->sess));
		return -EPROTO;
	}
	if (csess_state(r->sess) != CSESS_READY &&
	    csess_state(r->sess) != CSESS_SNAPSHOT) {

		crt_log("non-HELLO frame in sess=%u (kind=%u) -- invalidated",
			 csess_state(r->sess), h.kind);
		return -EPROTO;
	}
	if (h.kind != CPROTO_CONTROL_EVENT && !csess_ready(r->sess)) {
		crt_log("RPC frame while session not READY -- protocol violation");
		return -EPROTO;
	}
	/* Two local SQ producers cannot order their credit snapshots. In the
  * negotiated mode only service-generated frames carry cumulative credit. */
 if (ctrl_app_enabled(r) && h.kind == CPROTO_RPC_REQUEST && h.credit_total)
  return -EPROTO;
 if (csess_ready(r->sess) && !(ctrl_app_enabled(r) && h.kind == CPROTO_RPC_REQUEST) &&
     crpc_credit_recv(&r->rreq, h.credit_total)) {
		crt_log("credit_total=%llu violation -- session invalidated",
			 (unsigned long long)h.credit_total);
		return -EPROTO;
	}
 if (ctrl_app_enabled(r) && h.kind != CPROTO_RPC_REQUEST)
  __atomic_store_n(&r->app.peer_credit, r->rreq.peer_credit_total, __ATOMIC_RELEASE);
	switch (h.kind) {
	case CPROTO_RPC_REQUEST:
		return cown_rx_request(r, &h, buf + CONTROL_HEADER_LEN,
				       h.payload_len);
	case CPROTO_RPC_RESPONSE:
		return ctrl_rx_response(r, &h, buf + CONTROL_HEADER_LEN,
					h.payload_len);
	case CPROTO_CONTROL_EVENT:
		return ctrl_rx_control(r, &h, buf + CONTROL_HEADER_LEN,
				       h.payload_len);
	default:
		crt_log("unknown kind=%u -- protocol violation", h.kind);
		return -EPROTO;
	}
}

static int64_t ctrl_next_deadline_us(const struct ctrl_reactor *r, int64_t cleanup)
{
	int64_t best = 0;
	int64_t cand;

	cand = (int64_t)ctrl_req_earliest_deadline(r);
	if (cand && (!best || cand < best))
		best = cand;
	cand = csess_next_deadline_us(r->sess, cleanup);
	if (cand && (!best || cand < best))
		best = cand;
	if (r->ping_caller && r->ping_deadline_us) {
		cand = r->ping_deadline_us;
		if (!best || cand < best)
			best = cand;
	}
#if SYMRDMA_TEST_INJECT
	if (r->rx_hold_n && r->rx_hold_due_us) {
		cand = r->rx_hold_due_us;
		if (!best || cand < best)
			best = cand;
	}
#endif
 if(r->app_rdv){uint64_t rd=crdv_next_deadline(r->app_rdv);
  if(rd!=UINT64_MAX&&rd<=(uint64_t)INT64_MAX){cand=(int64_t)rd;
   if(cand&&(!best||cand<best))best=cand;
  }
 }
	return best;
}

static void ctrl_timer_arm(struct ctrl_reactor *r)
{
	int64_t cleanup = ctrans_epoch_cleanup_deadline_us(&r->pv);
	if (cleanup && !r->fatal) {
		(void)ctrans_provider_cleanup(&r->pv);
		cleanup = ctrans_epoch_cleanup_deadline_us(&r->pv);
	}
	int64_t dl = ctrl_next_deadline_us(r, cleanup);
	struct itimerspec its;

	if (dl == r->timer_armed_us)
		return;
	memset(&its, 0, sizeof(its));
	if (dl) {
		int64_t rel = dl - crt_now_us();

		if (rel < 1000)
			rel = 1000;
		its.it_value.tv_sec = (time_t)(rel / 1000000);
		its.it_value.tv_nsec = (long)((rel % 1000000) * 1000);
	}
	timerfd_settime(r->timer_fd, 0, &its, NULL);
	r->timer_armed_us = dl;
}

static void ctrl_process_timer(struct ctrl_reactor *r)
{
	uint64_t now = (uint64_t)crt_now_us();

	ctrl_rx_hold_drain(r);

	ctrl_req_deadlines(r);
	if (r->ping_caller && now >= (uint64_t)r->ping_deadline_us) {
		struct crpc_caller *c = r->ping_caller;

		r->ping_caller = NULL;
		crpc_caller_complete(c, -ETIMEDOUT, NULL);
	}
	csess_on_timer(r);
}

static int ctrl_retry(struct ctrl_reactor *r)
{
	if (r->fatal || csess_teardown_active(r->sess))
		return 0;
	if (cown_retry(r)) {
		crt_log("retry: owner admission failed");
		return -1;
	}
	if (r->deferred_pong_pending)
		ctrl_flush_deferred_pong(r);
	if (r->credit_pending && ctrl_credit_flush(r, crt_now_ns()))
		return -1;
	if (ctrl_retry_reverse(r)) {
		crt_log("retry: reverse retry failed");
		return -1;
	}

	if (cexec_schedule(&r->exec)) {
		crt_log("retry: executor schedule failed (fail_closed=%d)",
			 r->exec.fail_closed);
		return -1;
	}
	return r->fatal ? -1 : 0;
}

CRT_INTERNAL void ctrl_mark_fatal(struct ctrl_reactor *r)
{
	r->fatal = 1;
}

CRT_INTERNAL int ctrl_is_fatal(const struct ctrl_reactor *r)
{
	return r->fatal;
}

CRT_INTERNAL void ctrl_mark_qp_broken(struct ctrl_reactor *r)
{
	r->pv.broken = 1;
}

CRT_INTERNAL void ctrl_signal_session(struct ctrl_reactor *r)
{
	ctrl_wake_sig(r);
}

CRT_INTERNAL void ctrl_session_ready_hook(struct ctrl_reactor *r)
{
 if (r->app.negotiated && !ctrl_app_enabled(r)) ctrl_app_open(r);
	ctrl_app_rdv_progress(r);
	ctrl_wake_sig(r);
	ctrl_process_submissions_batch(r, NULL);
}

CRT_INTERNAL void ctrl_session_note_failed(struct ctrl_reactor *r)
{
 ctrl_app_close(r);
	if (!ctrl_app_enabled(r)) ctrl_wake_admission(r);
	ctrace_stat_inc(CTRACE_STAT_SESSIONS_FAILED, 1);
}

CRT_INTERNAL void ctrl_snapshot_note_applied(struct ctrl_reactor *r)
{
	(void)r;
	ctrace_stat_inc(CTRACE_STAT_SNAPSHOT_APPLIED, 1);
}

CRT_INTERNAL void ctrl_requester_reset(struct ctrl_reactor *r,
					uint64_t session_id, uint32_t window)
{
 if (ctrl_app_enabled(r)) {
  ctrl_app_close(r);
  pthread_mutex_lock(&r->protocol_mu);
  __atomic_store_n(&r->app.enabled, 0, __ATOMIC_RELEASE);
 }
 ctrl_wake_admission(r);
 r->tx.app_reserve = 0;
 r->app.negotiated = 0;
 r->app_post_error = 0;
	for (uint32_t i = 0; i < r->rreq.slot_limit; i++)
		if (r->rreq.payload_slot[i])
			ctrl_submission_release(r, r->rreq.payload_slot[i]);
	crpc_requester_init(&r->rreq, session_id, window);
	r->rreq.payload_release = ctrl_submission_release;
	r->rreq.payload_context = r;
	r->oneway_write = 0;
	r->credit_pending = 0;
	r->deferred_pong_pending = 0;
	r->deferred_pong_nonce = 0;
	ctrace_stat_set(CTRACE_STAT_PEAK_INFLIGHT, 0);
}

CRT_INTERNAL void ctrl_fail_pending_submits(struct ctrl_reactor *r)
{
	struct ctrl_submit_ent ent;
	uint32_t head;

	/* Invalidate in-progress publishers from the retiring session while
	 * allowing the next session to use the same slab. */
	uint32_t detached = ctrl_submission_detach(r, 1);

	while ((head = r->sub_local) != 0) {
		ent = r->sub[head - 1];
		ctrl_submission_pop(r, head);
		ctrl_submission_release(r, head);
		crpc_caller_complete(ent.caller, -ECONNRESET, NULL);
	}
	ctrl_submission_reverse(r, detached);
	while ((head = r->sub_local) != 0) {
		ent = r->sub[head - 1];
		ctrl_submission_pop(r, head);
		ctrl_submission_release(r, head);
		crpc_caller_complete(ent.caller, -ECONNRESET, NULL);
	}
}

CRT_INTERNAL void ctrl_fail_requests(struct ctrl_reactor *r)
{
	uint32_t i;
	/* Caller completion releases reverse endpoint leases. Fatal alone is
	 * not evidence that the native responder has stopped DMA. */
	if(r->pv.qp||ctrans_epoch_jobs_busy(&r->pv))return;

	(void)crpc_session_fail(&r->rreq);
	for (i = 0; i < r->rreq.slot_limit; i++) {
		struct crpc_req *cr = &r->rreq.req[i];
		struct crpc_caller *c;

		if (!cr->taken)
			continue;
		c = crpc_attach_take_caller(&r->rreq, i);
		if (c) {
			struct crpc_reply rep;
			int32_t terr = crpc_attach_terminal(&r->rreq, i) ?
					crpc_attach_terminal(&r->rreq, i) :
					-ECONNRESET;

			memset(&rep, 0, sizeof(rep));
			rep.status = (uint32_t)-terr;
			crpc_caller_complete(c, terr, &rep);
		}
		(void)crpc_caller_done(&r->rreq, i);
	}
	if (r->ping_caller) {
		struct crpc_caller *pc = r->ping_caller;

		r->ping_caller = NULL;
		crpc_caller_complete(pc, -ECONNRESET, NULL);
	}
	ctrl_requester_reset(r, 0, CONTROL_WINDOW_MAX);
}

static inline void ctrl_hot_relax(void)
{
#if defined(__x86_64__) || defined(__i386__)
	__builtin_ia32_pause();
#else
	__asm__ __volatile__("" ::: "memory");
#endif
}

CRT_INTERNAL void *ctrl_reactor_loop(void *arg)
{
	struct ctrl_reactor *r = arg;
	struct pollfd pfd[7];
	int nfds;

	ctrl_protocol_lock(r);

	if (csess_kick(r))
		csess_fail(r, CSESS_FAIL_BOOTSTRAP);
	crt_log("reactor loop entered (sub=%d quit=%d timer=%d)",
		 r->sub_efd, r->quit_efd,
		 r->timer_fd);

	while (1) {
		int n, i, direct;
		struct timespec zero = { 0, 0 };

		if(r->quit)r->fatal=1;
		if(r->fatal&&!r->fatal_cleanup) {
			cexec_stop(&r->exec);r->fatal_cleanup=1;
			csess_fail(r,CSESS_FAIL_SHUTDOWN);
		}
		if (!r->fatal) {
			rdv_bridge_progress_all(&r->exec);
			if (r->exec.ready_count) ctrl_run_ready_jobs(r);
		}
		ctrl_app_rdv_progress(r);
		if(r->fatal){(void)ctrans_provider_cleanup(&r->pv);(void)csess_teardown_step(r);}
		if(r->quit&&!ctrans_provider_busy(&r->pv)&&!cown_busy(r)&&
		   !cexec_pending(&r->exec)&&!rdv_bridge_busy(&r->exec)&&!r->rreq.inflight) {
			ctrl_fail_pending_submits(r);ctrl_fail_requests(r);break;
		}
		direct = !r->fatal && r->pv.cq && !csess_teardown_active(r->sess);
		ctrl_timer_arm(r);
		{
			int k = 0;
			if(r->app_rdv&&r->cfg.app_rdv_wake_fd>=0){
			 pfd[k].fd=r->cfg.app_rdv_wake_fd;pfd[k].events=POLLIN;k++;
			}
			pfd[k].fd = r->sub_efd;
			pfd[k].events = POLLIN;
			k++;
			pfd[k].fd = r->quit_efd;
			pfd[k].events = POLLIN;
			k++;
			pfd[k].fd = r->timer_fd;
			pfd[k].events = POLLIN;
			k++;

			/* One owner for native CQ, local job execution and the submission queue.
			 * Return to ppoll regularly for quit, connection and timer events. */
			if (direct) {
				unsigned cross_hot = 0;
				for (unsigned pass = 0; pass < 8192; pass++) {
					int cross_n = 0;
					if (r->cross.session) {
						if (atomic_load(&r->cross.error)) {
							csess_fail(r, CSESS_FAIL_CQ_ERROR);
							break;
						}
						cross_n = cross_poll_service(r);
						if (cross_n < 0) {
							csess_fail(r, CSESS_FAIL_CQ_ERROR);
							break;
						}
						if (cross_n > 0)
							cross_hot = 512;
						else if (cross_hot)
							cross_hot--;
					}
					if (r->fatal || r->quit || csess_teardown_active(r->sess))
						break;
					if (r->app_rdv && r->cfg.app_rdv_wake_flag &&
					    __atomic_load_n(r->cfg.app_rdv_wake_flag, __ATOMIC_ACQUIRE))
						break;
					/* While the cross channel is actively serving requests, skip
					 * main control CQ polling and pause on most passes, checking
					 * main control every 32 passes so teardown/control stays responsive. */
					if (cross_hot && (pass & 31u) != 0 &&
					    !ctrl_sub_pending(r) && !r->exec.ready_count)
						continue;
					struct ctrl_request_batch batch;
					batch.count = 0;
					if (!r->cfg.app_post && csess_ready(r->sess) &&
					    ctrl_retry_queued(r, &batch)) {
						csess_fail(r, CSESS_FAIL_REQUEST_POST);
						break;
					}
					if (ctrl_sub_pending(r)) {
						CTRACE_ONLY(r->loop_entry_ns = ctrace_ts());
						ctrl_process_submissions_batch(r, &batch);
					}
					if (r->fatal || r->quit || csess_teardown_active(r->sess))
						break;
					if (ctrl_flush_requests(r, &batch)) {
						csess_fail(r, CSESS_FAIL_REQUEST_POST);
						break;
					}
					int main_n = ctrl_poll_cq_batch(r);
					if (main_n < 0) {
						csess_fail(r, CSESS_FAIL_CQ_ERROR);
						break;
					}
					if (r->fatal || r->quit || csess_teardown_active(r->sess))
						break;
					if (r->exec.ready_count) ctrl_run_ready_jobs(r);
					if (!cross_hot && !main_n)
						ctrl_hot_relax();
				}
			}
			ctrl_protocol_unlock(r);
			nfds = k;
			n = direct ? ppoll(pfd, (nfds_t)k, &zero, NULL) :
				     poll(pfd, (nfds_t)k, -1);
			ctrl_protocol_lock(r);
			if (direct && n == 0)
				ctrl_hot_relax();
			CTRACE_ONLY(r->loop_entry_ns = ctrace_ts());
		}
		if (n < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		for (i = 0; i < nfds; i++) {
			if (pfd[i].fd < 0 || !pfd[i].revents)
				continue;
			if(r->app_rdv&&pfd[i].fd==r->cfg.app_rdv_wake_fd){
				if (r->cfg.app_rdv_wake_flag)
					__atomic_store_n(r->cfg.app_rdv_wake_flag, 0, __ATOMIC_RELEASE);
				crt_efd_drain(pfd[i].fd);ctrl_app_rdv_progress(r);continue;
			}
			if (pfd[i].fd == r->quit_efd) {
				crt_efd_drain(r->quit_efd);
				ctrace_stat_inc(CTRACE_STAT_WAKE_QUIT, 1);
				ctrace_stat_inc(CTRACE_STAT_EFD_WRITE, 1);
				r->quit = 1;r->fatal=1;
				continue;
			}
			if (pfd[i].fd == r->sub_efd) {
				crt_efd_drain(r->sub_efd);
				unsigned work = __atomic_exchange_n(&r->export_work, 0, __ATOMIC_ACQ_REL);
				if (work)
					csess_mark_export_dirty(r, work & EXPORT_REQUEST_PEER);
				ctrace_stat_inc(CTRACE_STAT_WAKE_SUB, 1);
				if (r->fatal) ctrl_fail_pending_submits(r);
				continue;
			}
			if (pfd[i].fd == r->timer_fd) {
				crt_efd_drain(r->timer_fd);

				r->timer_armed_us = 0;
				ctrace_stat_inc(CTRACE_STAT_WAKE_TIMER, 1);
				if(r->fatal)csess_on_timer(r);else ctrl_process_timer(r);
				continue;
			}
		}
		if (!direct && crt_log_level() >= 2)
			crt_log("loop wake n=%d (sess=%u armed=%lld)",
				 n, csess_state(r->sess),
				 (long long)r->timer_armed_us);

		cpeer_reclaim(r->peer);
		if (csess_teardown_step(r))
			break;
		if (r->fatal || csess_teardown_active(r->sess))
			continue;
		if (csess_kick(r))
			csess_fail(r, CSESS_FAIL_BOOTSTRAP);
		if (ctrl_retry(r))
			csess_fail(r, CSESS_FAIL_ADMISSION);
		if(cbind_progress(r))csess_fail(r,CSESS_FAIL_ADMISSION);
		ctrl_app_rdv_progress(r);
	}

	ctrl_app_close(r);
	cexec_stop(&r->exec);
	csess_shutdown(r);

	if (ctrl_is_fatal(r) && !r->pv.qp &&
	    !ctrans_epoch_jobs_busy(&r->pv)) {
		ctrl_fail_pending_submits(r);
		ctrl_fail_requests(r);
	}
	if (r->cfg.app_post && !ctrl_app_enabled(r)) {
		r->quit = 1;
		ctrl_wake_admission(r);
		while (r->admission_waiters)
			pthread_cond_wait(&r->admission_cv, &r->protocol_mu);
	}
	ctrl_protocol_unlock(r);
	return NULL;
}


static void ctrl_submission_copy(struct crpc_desc *dst, const struct crpc_desc *src,
				 uint64_t deadline_us)
{
	memcpy(dst, src, offsetof(struct crpc_desc, span));
	if (src->op == CRPC_OP_REPAIR_BATCH && src->nspan <= CONTROL_REPAIR_BATCH_MAX)
		memcpy(dst->span, src->span, src->nspan * sizeof(src->span[0]));
	dst->inline_len = src->inline_len;
	if (src->op == CRPC_OP_REPAIR_INLINE && src->dir == CONTROL_DIR_WRITE &&
	    src->len <= sizeof(src->inline_data))
		memcpy(dst->inline_data, src->inline_data, src->len);
	dst->deadline_us = deadline_us;
}

/* -EBUSY is returned only before admission. Once numbered, a failed native
 * post terminates this request and invalidates the session; never replay it. */
static int ctrl_app_post_request(struct ctrl_reactor *r, const struct crpc_desc *desc,
				 struct crpc_caller *caller, uint64_t deadline)
{
	struct crpc_requester *t = &r->rreq;
	uint32_t tx, idx;
	int rc;

	if (r->app_post_error)
		return -EIO;
	if (!crpc_credit_may_admit(t->admitted_total, t->peer_credit_total, t->window))
		return -EBUSY;
	rc = ctrans_tx_reserve(&r->tx, CTRANS_TX_REQUEST, &tx);
	if (rc)
		return rc;
	rc = crpc_submit(t, &idx);
	if (rc) {
		ctrans_tx_abort(&r->tx, tx);
		return rc;
	}
	/* Encoding finishes before the application descriptor leaves scope. */
	crpc_attach(t, idx, desc, caller);
	t->req[idx].has_reverse = desc && (desc->op == CRPC_OP_REPAIR_REVERSE ||
					    desc->op == CRPC_OP_REPAIR_BATCH);
	t->req[idx].deadline_us = deadline;
	crpc_attach_set_slot(t, idx, tx);
#if SYMRDMA_TRACE
	if (ctrace_on() && caller)
		crpc_attach_trace(t, idx, caller->trace_submit_ns, ctrace_ts(), caller->trace_op_ns);
#endif
	ctrace_stat_inc(CTRACE_STAT_REQUESTED, 1);
	rc = ctrl_req_advance(r, idx);
	t->payload[idx] = NULL;
	if (rc) {
		/* Admission already consumed the wire ID. A retry could duplicate
		 * a mutating operation. Leave native resources to session teardown. */
		r->app_post_error = rc;
		/* Reverse endpoints stay pinned until native stop rules out DMA. */
		if (!t->req[idx].has_reverse)
			crpc_caller_complete(crpc_attach_take_caller(t, idx), rc, NULL);
		ctrl_wake_admission(r);
	} else if (!caller || !caller->err) {
		ctrace_stat_inc(CTRACE_STAT_APP_POST, 1);
	}
	return 0;
}

int ctrl_cross_repair_ready(const struct ctrl_reactor *r)
{
	return r && !r->quit &&
	       atomic_load(&r->cross.session) && !atomic_load(&r->cross.error);
}

int ctrl_direct_repair_ready(const struct ctrl_reactor *r)
{
	return r && r->cfg.app_post && ctrl_app_enabled(r);
}

int ctrl_direct_repair(struct ctrl_reactor *r, const struct crpc_desc *d,
                       struct crpc_caller *caller, uint64_t deadline, const void *payload)
{
	return ctrl_channel_submit(r, d, caller, deadline, payload);
}

static int ctrl_app_submit(struct ctrl_reactor *r, const struct crpc_desc *desc,
			   struct crpc_caller *caller, uint64_t deadline)
{
	int rc;
	uint64_t generation = __atomic_load_n(&r->sub_published, __ATOMIC_ACQUIRE) >> 32;
 if (ctrl_app_enabled(r))
  return ctrl_channel_submit(r, desc, caller, deadline, NULL);
 pthread_mutex_lock(&r->protocol_mu);
 if (ctrl_app_enabled(r)) {
  pthread_mutex_unlock(&r->protocol_mu);
  return ctrl_channel_submit(r, desc, caller, deadline, NULL);
 }
 uint64_t epoch = r->rreq.session_id;
	for (;;) {
		if (ctrl_app_enabled(r) || r->fatal || r->quit || !csess_ready(r->sess) ||
		    csess_teardown_active(r->sess) || epoch != r->rreq.session_id ||
		    generation != (__atomic_load_n(&r->sub_published, __ATOMIC_ACQUIRE) >> 32)) {
			rc = -ENOTCONN;
			break;
		}
		if (deadline && (uint64_t)crt_now_us() >= deadline) {
			rc = -ETIMEDOUT;
			break;
		}
		rc = ctrl_app_post_request(r, desc, caller, deadline);
		if (rc != -EBUSY)
			break;
		r->admission_waiters++;
		if (deadline) {
			struct timespec until = {
				.tv_sec = deadline / 1000000, .tv_nsec = (deadline % 1000000) * 1000,
			};
			rc = pthread_cond_timedwait(&r->admission_cv, &r->protocol_mu, &until);
		} else {
			rc = pthread_cond_wait(&r->admission_cv, &r->protocol_mu);
		}
		r->admission_waiters--;
		if (r->quit && !r->admission_waiters)
			pthread_cond_broadcast(&r->admission_cv);
		if (rc) {
			rc = -rc;
			break;
		}
	}
	pthread_mutex_unlock(&r->protocol_mu);
	return rc;
}

int ctrl_submit(struct ctrl_reactor *r, const struct crpc_desc *desc,
		struct crpc_caller *caller)
{
	return ctrl_submit_deadline(r, desc, caller, desc ? desc->deadline_us : 0);
}

int ctrl_submit_deadline(struct ctrl_reactor *r, const struct crpc_desc *desc,
			 struct crpc_caller *caller, uint64_t deadline_us)
{
	int atomic = caller && caller->atomic;
	unsigned op = atomic ? CRPC_OP_ATOMIC : desc ? desc->op : 0;
	uint64_t head, generation;
	uint32_t slot;
	struct ctrl_submit_ent *entry;

	if (!r || !op || op > CRPC_OP_KEY_LOOKUP)
		return -EINVAL;
	if (op == CRPC_OP_ATOMIC)
		deadline_us = 0;
	if (caller)
		CTRACE_ONLY(caller->trace_submit_ns = ctrace_ts());
	if (r->cfg.app_post && op != CRPC_OP_PING && op != CRPC_OP_PUBLISH_SNAPSHOT) {
		if (op != CRPC_OP_ATOMIC && !deadline_us)
			deadline_us = (uint64_t)crt_now_us() + crt_rpc_deadline_us(&r->cfg);
		return ctrl_app_submit(r, desc, caller, deadline_us);
	}

	head = __atomic_load_n(&r->sub_published, __ATOMIC_ACQUIRE);
	generation = head & (UINT64_MAX << 32);
	if ((uint32_t)head == CTRL_SUB_CLOSED || r->fatal || r->quit)
		return -ENOTCONN;
	slot = ctrl_submission_reserve(r);
	if (!slot)
		return -EBUSY;
	if (!atomic && op != CRPC_OP_PING && op != CRPC_OP_PUBLISH_SNAPSHOT)
		ctrl_submission_copy(&r->sub_payload[slot - 1], desc, deadline_us);
	entry = &r->sub[slot - 1];
	entry->op = op;
	entry->caller = caller;
	CTRACE_ONLY(entry->t_push_ns = ctrace_ts());

	do {
		if ((head & (UINT64_MAX << 32)) != generation ||
		    (uint32_t)head == CTRL_SUB_CLOSED || r->fatal || r->quit) {
			ctrl_submission_release(r, slot);
			return -ENOTCONN;
		}
		entry->next = (uint32_t)head;
	} while (!__atomic_compare_exchange_n(&r->sub_published, &head, generation | slot,
					      1, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE));

	return 0;
}

CRT_INTERNAL struct cpeer *ctrl_peer_registry(struct ctrl_reactor *r)
{
	return r ? r->peer : NULL;
}

int ctrl_session_ready(const struct ctrl_reactor *r)
{
	return r && !r->fatal && csess_ready(r->sess);
}

int ctrl_session_wait(struct ctrl_reactor *r, uint32_t timeout_ms)
{
	struct timespec ts;
	int64_t dl;
	int rc = 0;

	if (!r)
		return -EINVAL;
	dl = crt_now_us() + (int64_t)timeout_ms * 1000;
	pthread_mutex_lock(&r->sig_mu);
	while (!r->quit && !r->fatal && !csess_ready(r->sess)) {
		ts.tv_sec = (time_t)(dl / 1000000);
		ts.tv_nsec = (long)((dl % 1000000) * 1000);
		if (pthread_cond_timedwait(&r->sig_cv, &r->sig_mu, &ts) ==
		    ETIMEDOUT) {
			rc = -ETIMEDOUT;
			goto out;
		}
	}
	rc = (r->quit || r->fatal) ? -ECONNRESET : 0;
out:
	pthread_mutex_unlock(&r->sig_mu);
	return rc;
}
