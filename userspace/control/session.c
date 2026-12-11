/* SPDX-License-Identifier: GPL-2.0 */

#include "rdv/bridge.h"
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "control/reactor.h"
#include "core/efd.h"
#include "control/app_qp.h"
#include "control/session.h"
#include "control/endpoint_registry.h"
#include "control/peer_registry.h"

struct csess_entry {
	uint32_t app_rkey;
	uint32_t app_access;
	uint32_t data_rkey;
	uint32_t write_rkey;
	uint32_t v_rkey;
	uint64_t addr;
	uint64_t len;
};

struct csess_snap_rx {
	uint64_t generation;
	uint32_t chunk_count;
	uint32_t chunks_got;
	uint32_t request_peer;
	uint8_t  seen[CONTROL_SNAPSHOT_CHUNKS_MAX];
	uint32_t n_entries;
	struct csess_entry entries[CPROTO_SNAP_ENTRIES_MAX];
	int      active;
};

struct csess {
	struct ctrl_reactor *r;

	uint8_t  state;
	uint64_t session_id;
	uint32_t peer_app_caps;
	uint32_t window;
	uint32_t window_in;
	uint32_t rev_window;
	uint64_t gen_local;
	int      snap_pub_pending;
	int      need_export_reply;
	int      rts_done;
	int64_t  rts_retry_ms;
	int64_t  hs_deadline_us;
	int64_t  teardown_deadline_us;
	int64_t teardown_retry_us;
	int      hs_sent;
	int      hs_peer;
	int      snap_sent;
	int      snap_dirty;
	unsigned want_peer, tx_request_peer;
	uint32_t tx_count, tx_chunks, tx_next;
	struct csess_snap_rx snap;

	struct creg_owner_view tx_view[CPROTO_SNAP_ENTRIES_MAX];
};

CRT_INTERNAL struct csess *csess_new(struct ctrl_reactor *r)
{
	struct csess *s = calloc(1, sizeof(*s));

	if (!s)
		return NULL;
	s->r = r;
	s->state = CSESS_DOWN;
	s->window_in = CONTROL_WINDOW_MAX;
	return s;
}

CRT_INTERNAL void csess_free(struct csess *s)
{
	free(s);
}

CRT_INTERNAL uint8_t csess_state(const struct csess *s)
{
	return s ? s->state : CSESS_DOWN;
}

CRT_INTERNAL int csess_ready(const struct csess *s)
{
	return s && s->state == CSESS_READY;
}

CRT_INTERNAL int csess_teardown_active(const struct csess *s)
{
	return s && s->state == CSESS_TEARDOWN;
}

CRT_INTERNAL int csess_export_tx_busy(const struct csess *s)
{
	return s && (s->snap_dirty || s->tx_chunks != 0);
}

CRT_INTERNAL int csess_snap_pub_pending(const struct csess *s)
{
	return s && s->snap_pub_pending != 0;
}

CRT_INTERNAL uint64_t csess_session_id(const struct csess *s)
{
	return s ? s->session_id : 0;
}

CRT_INTERNAL uint32_t csess_window_in(const struct csess *s)
{
	return s ? s->window_in : CONTROL_WINDOW_MAX;
}

CRT_INTERNAL uint32_t csess_cap_rev_window(uint32_t rw, uint8_t cap)
{
	if (cap && rw > (uint32_t)cap)
		return (uint32_t)cap;
	return rw;
}

static int csess_local_gid(struct ctrl_reactor *r, union ibv_gid *g)
{
	if (!r->cfg.ctx || !r->pv.ops.query_gid)
		return -ENODEV;
	if (r->pv.ops.query_gid(r->cfg.ctx, r->pv.port_num, r->cfg.sgid_index,
				g))
		return -EIO;
	return 0;
}

static void csess_epoch_wake(void *arg)
{
 struct ctrl_reactor *r=arg;
 if(r->sub_efd>=0)crt_efd_write(r->sub_efd,1);
}

static int csess_provider_start(struct ctrl_reactor *r)
{
	int rc;

	if (r->pv.qp)
		return 0;
	if(ctrans_provider_busy(&r->pv))return -EBUSY;
	if (!r->cfg.ctx || !r->cfg.pd)
		return 0;
	rc = ctrans_provider_create(&r->pv, r->cfg.ctx, r->cfg.pd,
				    r->tx.buf, sizeof(r->tx.buf),
				    r->rx.buf, sizeof(r->rx.buf),
				    CTRANS_TX_SLOTS, CTRANS_RX_SLOTS,
				    CTRANS_REV_SLOTS);
	if (rc) {
		crt_log("provider create failed rc=%d", rc);
		return rc;
	}

	if ((rc = ctrl_cross_create(r))) return rc;
	ctrans_epoch_set_wake(&r->pv,csess_epoch_wake,r);
	if (ctrans_qp_init(&r->pv)) {
		crt_log("QP INIT failed errno=%d", errno);
		return -EIO;
	}
	{
		uint32_t i;

		for (i = 0; i < CTRANS_RX_SLOTS; i++) {
			if (ctrans_rx_give(&r->rx, i)) {
				crt_log("RX initial give violation idx=%u", i);
				return -EPROTO;
			}
			if (ctrans_post_recv(&r->pv, r->rx.buf[i],
					     CONTROL_SLOT_CAPACITY,
					     ctrans_wrid_make(
						     CTRANS_WRID_RX_BASE, i))) {
				crt_log("RX initial post failed idx=%u errno=%d",
					 i, errno);
				return -EIO;
			}
		}
	}
	if (ctrans_cq_notify(&r->pv)) {
		crt_log("initial rearm failed");
		return -EIO;
	}
	crt_log("provider ready qp=0x%x cq=%u ch_fd=%d (dev rd_atom=%u/%u)",
		 r->pv.qp->qp_num, r->pv.cq_depth, r->pv.ch_fd,
		 r->pv.dev_max_init_rd_atom, r->pv.dev_max_rd_atom);
	return 0;
}

static int csess_rts_step(struct ctrl_reactor *r)
{
	struct csess *s = r->sess;
	union ibv_gid dgid, local;
	uint32_t rd_atom;

	if (s->rts_done)
		return 0;
	if (csess_local_gid(r, &local))
		return -EIO;
	if (r->rdv.peer_gid_valid)
		dgid = *(union ibv_gid *)r->rdv.peer_gid;
	else
		dgid = local;
	rd_atom = s->rev_window ? s->rev_window : 1;
	rd_atom = rd_atom > r->pv.dev_max_rd_atom ? r->pv.dev_max_rd_atom :
						    rd_atom;
	if (ctrans_qp_rtr(&r->pv, r->rdv.peer_qp, &dgid, r->cfg.sgid_index,
			  rd_atom)) {
		crt_log("RTR failed errno=%d (dest=0x%x gid_valid=%c)",
			 errno, r->rdv.peer_qp,
			 r->rdv.peer_gid_valid ? 'Y' : 'N');
		return -EIO;
	}
	{
		uint32_t ri = s->rev_window ? s->rev_window : 1;

		ri = ri > r->pv.dev_max_init_rd_atom ?
			     r->pv.dev_max_init_rd_atom : ri;
		if (!ri)
			return -EIO;
		if (ctrans_qp_rts(&r->pv, 0, ri)) {
			crt_log("RTS failed errno=%d", errno);
			return -EIO;
		}
	}
	int rc = ctrl_cross_connect(r, &dgid);
	if (rc) return rc;
	s->rts_done = 1;
	crt_log("RTS done (dest=0x%x rw=%u)", r->rdv.peer_qp, rd_atom);
	return 0;
}

static void csess_enter_snapshot(struct csess *s)
{
	if (s->state != CSESS_HANDSHAKE)
		return;
	s->state = CSESS_SNAPSHOT;
	s->hs_deadline_us = crt_now_us() + CSESS_CONNECT_TIMEOUT_MS * 1000;
}

static int csess_enter_handshake(struct ctrl_reactor *r)
{
	struct csess *s = r->sess;

	if (!s->session_id) {
		uint64_t sid = r->rdv.own_sid_share ^ r->rdv.peer_sid_share;

		if (!sid) {
			unsigned long long rnd = 0;

			if (syscall(SYS_getrandom, &rnd, sizeof(rnd), 0) !=
				    (ssize_t)sizeof(rnd) || !rnd)
				return -EIO;
			sid = (uint64_t)rnd;
		}
		s->session_id = sid;
	}
	ctrl_requester_reset(r, s->session_id,
			     s->window ? s->window : CONTROL_WINDOW_MAX);
	cown_ledger_reset(r);
	s->hs_deadline_us = crt_now_us() + CSESS_CONNECT_TIMEOUT_MS * 1000;
	s->hs_sent = 0;
	s->hs_peer = 0;
	s->snap_sent = 0;
	s->state = CSESS_HANDSHAKE;
	return 0;
}

CRT_INTERNAL int csess_inband_prepare(struct ctrl_reactor *r)
{
	struct csess *s;
	union ibv_gid lg;
	unsigned long long share = 0;
	int rc;

	if (!r || !r->sess)
		return -EINVAL;
	s = r->sess;
	rc = csess_provider_start(r);
	if (rc)
		return rc;
	if (!r->pv.qp)
		return -ENODEV;
	rc = csess_local_gid(r, &lg);
	if (rc)
		return rc;
	if (syscall(SYS_getrandom, &share, sizeof(share), 0) !=
		    (ssize_t)sizeof(share) || !share)
		return -EIO;
	r->rdv.own_sid_share = (uint64_t)share;
	crdv_set_own(&r->rdv, r->pv.qp->qp_num, lg.raw, 1, 0);
	s->hs_deadline_us = 0;
	s->state = CSESS_BOOTSTRAP;
	return 0;
}

CRT_INTERNAL int csess_inband_connect(struct ctrl_reactor *r)
{
	struct csess *s;
	uint64_t sid;
	int rc;

	if (!r || !r->sess || !r->rdv.peer_qp || !r->rdv.peer_got)
		return -EINVAL;
	s = r->sess;
	sid = r->rdv.own_sid_share ^ r->rdv.peer_sid_share;
	s->session_id = sid ? sid : 1;
	s->state = CSESS_QP_CONNECT;
	s->rts_retry_ms = 0;
	rc = csess_rts_step(r);
	if (rc)
		return rc;
	r->rdv.own_up = 1;
	if (r->pv.qp)
		crdv_set_own(&r->rdv, r->pv.qp->qp_num, r->rdv.own_gid,
			     r->rdv.own_gid_valid, 1);
	return 0;
}

CRT_INTERNAL void csess_inband_start(struct ctrl_reactor *r)
{
	if (!r)
		return;
	r->rdv.peer_up = 1;
}

static int csess_hello_send(struct ctrl_reactor *r)
{
	struct csess *s = r->sess;
	struct cproto_caps caps;
	uint8_t pl[32];
	int rc;

	memset(&caps, 0, sizeof(caps));
	caps.protocol_version = CONTROL_PROTO_VERSION;
	caps.frame_capacity = CONTROL_SLOT_CAPACITY;
	caps.request_credit = s->window_in;
	caps.worker_capacity = CONTROL_EXEC_PENDING_MAX;
	caps.reverse_read_credit =
		r->pv.dev_max_rd_atom < CONTROL_REVERSE_WINDOW_MAX ?
			(r->pv.dev_max_rd_atom ? r->pv.dev_max_rd_atom : 1) :
			CONTROL_REVERSE_WINDOW_MAX;
	caps.reverse_write_credit = caps.reverse_read_credit;
	caps.session_flags=CPROTO_CAP_QP_BIND;
 if(r->app_rdv){caps.session_flags|=CPROTO_CAP_RDV_DATA;caps.data_frame_credit=CTRANS_DATA_SLOTS;}

#if SYMRDMA_TEST_INJECT
	if (r->cfg.test_rd_atom_cap &&
	    caps.reverse_read_credit > r->cfg.test_rd_atom_cap) {
		caps.reverse_read_credit = r->cfg.test_rd_atom_cap;
		caps.reverse_write_credit = r->cfg.test_rd_atom_cap;
	}
#endif
	if (!s->session_id || cproto_hello_encode(pl, sizeof(pl), &caps) != 32)
		return -EPROTO;
	/* Older peers ignore HELLO generation and advertise zero themselves. */
	rc = ctrl_tx_control(r, CPROTO_CONTROL_EVENT, pl, 32,
			     CPROTO_HELLO_ONEWAY_WRITE |
			     (r->cfg.app_post ? CPROTO_HELLO_APP_CHANNEL : 0), 0);
	if (rc)
		return rc;
	s->hs_sent = 1;
	return 0;
}

static int csess_apply_peer_caps(struct ctrl_reactor *r,
				 const struct cproto_caps *c)
{
	struct csess *s = r->sess;
	uint32_t w, rw;

	w = crpc_window_request(CONTROL_WINDOW_MAX,
				(uint32_t)CONTROL_RPC_TABLE_CAP,
				c->request_credit,
				CTRANS_TX_SLOTS - CTRANS_TX_CTRL_SLOTS - CTRANS_DATA_SLOTS,
				CTRANS_RX_SLOTS, c->worker_capacity < CONTROL_EXEC_PENDING_MAX ?
				c->worker_capacity : CONTROL_EXEC_PENDING_MAX,
				CTRANS_TX_SLOTS - CTRANS_TX_CTRL_SLOTS - CTRANS_DATA_SLOTS);
	rw = ctrans_window_reverse(CONTROL_REVERSE_WINDOW_MAX,
				   c->reverse_read_credit,
				   c->reverse_write_credit,
				   r->pv.dev_max_init_rd_atom ?
					   r->pv.dev_max_init_rd_atom : 1,
				   r->pv.dev_max_rd_atom ?
					   r->pv.dev_max_rd_atom : 1,
				   CTRANS_REV_SLOTS);

#if SYMRDMA_TEST_INJECT
	rw = csess_cap_rev_window(rw, r->cfg.test_rd_atom_cap);
#endif
	if (!w || !rw) {
		crt_log("negotiated window zero (w=%u rw=%u) — session must not go READY",
			 w, rw);
		return -EPROTO;
	}
#if SYMRDMA_TEST_INJECT
	if (r->cfg.test_rd_atom_cap)
		crt_log("test injection: rd_atomic clamp active rw=%u (cap=%u)",
			 rw, r->cfg.test_rd_atom_cap);
#endif
	s->window = w;
	s->rev_window = rw;
	if (ctrans_tx_set_window(&r->tx, w, w))
		return -EPROTO;

	if (ctrans_rev_set_window(&r->rev, rw)) {
		crt_log("reverse window publish failed rw=%u — session must not go READY", rw);
		return -EPROTO;
	}
	if(ctrans_data_init(&r->data_credit,
  r->app_rdv&&(c->session_flags&CPROTO_CAP_RDV_DATA)?CTRANS_DATA_SLOTS:0,
  r->app_rdv&&(c->session_flags&CPROTO_CAP_RDV_DATA)?c->data_frame_credit:0))return -EPROTO;
 r->data_credit_sid=s->session_id;memset(r->data_rx_sid,0,sizeof(r->data_rx_sid));
 if(r->cfg.app_rdv_capability_publish)r->cfg.app_rdv_capability_publish(
  r->cfg.app_rdv_service_opaque,c->session_flags&CPROTO_CAP_RDV_DATA?0:EOPNOTSUPP);
	ctrl_requester_reset(r, s->session_id, w);
	cown_ledger_reset(r);
	crt_log("HELLO agreed: w=%u rw=%u peer_credit=%u", w, rw,
		 c->request_credit);
	return 0;
}

CRT_INTERNAL void csess_rx_gate(struct ctrl_reactor *r)
{
	struct csess *s = r->sess;

	if (s && s->state == CSESS_HANDSHAKE && s->hs_sent && s->hs_peer)
		csess_enter_snapshot(s);
}

CRT_INTERNAL int csess_rx_hello_gate(struct ctrl_reactor *r)
{
	struct csess *s = r->sess;

	if (!s || s->state != CSESS_QP_CONNECT)
		return -1;
	if (csess_kick(r))
		return -1;
	/* A native HELLO proves peer RTS even before local peer_up settles. */
	if (s->state == CSESS_QP_CONNECT && r->rdv.own_up && csess_enter_handshake(r))
		return -1;
	if (s->state != CSESS_HANDSHAKE) {
		crt_log("HELLO early but local side still sess=%u (own_up=%d) — cannot advance",
			 s->state, r->rdv.own_up);
		return -1;
	}
	crt_log("HELLO early: peer-up evidence advances QP_CONNECT→HANDSHAKE");
	return 0;
}

CRT_INTERNAL int csess_rx_hello(struct ctrl_reactor *r,
				 const struct cproto_header *h,
				 const uint8_t *payload, uint32_t plen)
{
	struct csess *s = r->sess;
	struct cproto_caps caps;

	if (cproto_hello_decode(payload, plen, &caps)) {
		crt_log("HELLO capability rejected (version/limit mismatch) — explicit failure");
		return -EPROTO;
	}
	if (!h->session_id)
		return -EPROTO;
	if (!s->session_id)
		s->session_id = h->session_id;
	else if (h->session_id != s->session_id)
		return -EPROTO;
	s->peer_app_caps=caps.session_flags;
	if (csess_apply_peer_caps(r, &caps))
		return -EPROTO;
	r->app.negotiated = r->cfg.app_post &&
		(h->generation & CPROTO_HELLO_APP_CHANNEL);
	r->oneway_write = !!(h->generation & CPROTO_HELLO_ONEWAY_WRITE);
	s->hs_peer = 1;
	if (!s->hs_sent)
		return csess_hello_send(r);
	return 0;
}

CRT_INTERNAL void csess_mark_export_dirty(struct ctrl_reactor *r, int request_peer)
{
	struct csess *s = r->sess;

	if (!s)
		return;
	s->snap_dirty = 1;
	s->want_peer |= !!request_peer;
}

CRT_INTERNAL int csess_send_snapshot(struct ctrl_reactor *r)
{
	struct csess *s = r->sess;
	struct cproto_export_entry ents[CPROTO_SNAP_ENTRIES_CHUNK];
	uint32_t n, i, chunk_count, ci;
	uint64_t gen;
	int truncated = 0;

	if (!s || (s->state != CSESS_SNAPSHOT && s->state != CSESS_READY))
		return 0;
	/* Freeze one generation until every chunk is queued. More registrations
	 * during a partial send schedule a separate generation. */
	if (!s->tx_chunks) {
		n = creg_owner_snapshot(s->tx_view, CPROTO_SNAP_ENTRIES_MAX, &truncated);
		if (truncated)
			return -ENOSPC;
		s->tx_count = n;
		s->tx_chunks = n ? (n + CPROTO_SNAP_ENTRIES_CHUNK - 1) / CPROTO_SNAP_ENTRIES_CHUNK : 1;
		s->tx_next = 0;
		s->tx_request_peer = s->want_peer;
		s->want_peer = 0;
		s->snap_dirty = 0;
		s->gen_local++;
	}
	n = s->tx_count;
	gen = s->gen_local;
	chunk_count = s->tx_chunks;
	for (ci = s->tx_next; ci < chunk_count; ci++) {
		struct cproto_snap_chunk ch;
		uint8_t pl[CONTROL_PAYLOAD_MAX];
		uint32_t first = ci * CPROTO_SNAP_ENTRIES_CHUNK;
		uint32_t cnt = n - first;

		if (cnt > CPROTO_SNAP_ENTRIES_CHUNK)
			cnt = CPROTO_SNAP_ENTRIES_CHUNK;
		for (i = 0; i < cnt; i++) {
			const struct creg_owner_view *v = &s->tx_view[first + i];

			memset(&ents[i], 0, sizeof(ents[i]));
			ents[i].app_rkey = v->app_rkey;
			ents[i].app_access = v->app_access;
			ents[i].data_rkey = v->data_rkey;
			ents[i].write_rkey = v->write_rkey;
			ents[i].v_rkey = v->v_rkey;
			ents[i].addr = v->addr;
			ents[i].len = v->len;
		}
		memset(&ch, 0, sizeof(ch));
		ch.generation = gen;
		ch.chunk_index = ci;
		ch.chunk_count = chunk_count;
		ch.entry_count = cnt;
		ch.request_peer = s->tx_request_peer;
		{
			int plen = cproto_snapshot_encode(pl, sizeof(pl), &ch,
							  cnt ? ents : NULL);
			int rc;

			if (plen < 0)
				return -EIO;
			rc = ctrl_tx_control(r, CPROTO_CONTROL_EVENT,
					     (uint8_t *)pl, (uint32_t)plen, gen,
					     0);
			if (rc == -EBUSY)
				return -EAGAIN;
			if (rc)
				return -EIO;
		}
		s->tx_next = ci + 1;
	}
	s->tx_chunks = 0;
	crt_log("generation=%llu published (entries=%u chunks=%u)",
		 (unsigned long long)gen, n, chunk_count);
	return 0;
}

static void csess_maybe_ready(struct ctrl_reactor *r)
{
	struct csess *s = r->sess;

	if (s->state != CSESS_SNAPSHOT || !s->snap_sent ||
	    !cpeer_ready(r->peer))
		return;
	if (!r->cross.connected) {
		csess_fail(r, CSESS_FAIL_BOOTSTRAP);
		return;
	}
	if(ctrans_epoch_ready(&r->pv,s->session_id)) {
		csess_fail(r,CSESS_FAIL_ADMISSION);
		return;
	}
	atomic_store(&r->cross.session, s->session_id);
	s->state = CSESS_READY;
	s->hs_deadline_us = 0;
	struct ctrans_epoch *epoch=NULL;struct ctrans_epoch_info info={0};
	if(!ctrans_epoch_acquire(&r->pv,&epoch)){ctrans_epoch_snapshot(epoch,&info);ctrans_epoch_release(epoch);}
	cbind_session_ready(r,s->session_id,info.generation,s->peer_app_caps);
	crt_log("session READY (session=%llu generation=%llu)",
		 (unsigned long long)s->session_id,
		 (unsigned long long)cpeer_gen(r->peer));
	ctrl_session_ready_hook(r);
}

static int csess_publish_snapshot(struct ctrl_reactor *r)
{
	struct csess *s = r->sess;
	struct csess_snap_rx *snap = &s->snap;
	struct cpeer_ent ents[CPROTO_SNAP_ENTRIES_MAX];
	uint32_t n_entries = snap->n_entries, i;
	int rc;

	for (i = 0; i < n_entries; i++) {
		ents[i].app_rkey = snap->entries[i].app_rkey;
		ents[i].app_access = snap->entries[i].app_access;
		ents[i].data_rkey = snap->entries[i].data_rkey;
		ents[i].write_rkey = snap->entries[i].write_rkey;
		ents[i].v_rkey = snap->entries[i].v_rkey;
		ents[i].addr = snap->entries[i].addr;
		ents[i].len = snap->entries[i].len;
	}
	rc = cpeer_publish(r->peer, snap->generation, ents, n_entries);
	if (rc == -EBUSY) {
		s->snap_pub_pending = 1;
		return -EAGAIN;
	}
	if (rc == -EPROTO) {
		crt_log("peer generation=%llu non-monotonic (published=%llu) — protocol violation",
			 (unsigned long long)snap->generation,
			 (unsigned long long)cpeer_gen(r->peer));
		return -EPROTO;
	}
	if (rc)
		return rc;
	s->snap_pub_pending = 0;
	ctrl_snapshot_note_applied(r);
	ctrl_flush_deferred_pong(r);
	/* Reply with an ordinary snapshot. Receiving that reply cannot start a loop. */
	if (s->need_export_reply) {
		s->need_export_reply = 0;
		csess_mark_export_dirty(r, 0);
	}

	memset(snap, 0, sizeof(*snap));
	crt_log("peer generation=%llu published (entries=%u)",
		 (unsigned long long)cpeer_gen(r->peer), n_entries);
	csess_maybe_ready(r);
	return 0;
}

CRT_INTERNAL int csess_rx_snapshot(struct ctrl_reactor *r,
				    const struct cproto_header *h,
				    const uint8_t *payload, uint32_t plen)
{
	struct csess *s = r->sess;
	struct csess_snap_rx *snap = &s->snap;
	struct cproto_snap_chunk ch;
	struct csess_entry ents[CPROTO_SNAP_ENTRIES_CHUNK];
	uint32_t n = 0, i;
	int rc;

	if (!h->generation) {
		crt_log("snapshot frame generation=0 — protocol violation");
		return -EPROTO;
	}
	{
		struct cproto_export_entry wire[CPROTO_SNAP_ENTRIES_CHUNK];

		rc = cproto_snapshot_decode(payload, plen, &ch, wire,
					    CPROTO_SNAP_ENTRIES_CHUNK, &n);
		if (rc)
			return rc;
		for (i = 0; i < n; i++) {
			ents[i].app_rkey = wire[i].app_rkey;
			ents[i].app_access = wire[i].app_access;
			ents[i].data_rkey = wire[i].data_rkey;
			ents[i].write_rkey = wire[i].write_rkey;
			ents[i].v_rkey = wire[i].v_rkey;
			ents[i].addr = wire[i].addr;
			ents[i].len = wire[i].len;
		}
	}

	if (ch.generation != h->generation || !ch.chunk_count ||
	    ch.chunk_count > CONTROL_SNAPSHOT_CHUNKS_MAX ||
	    ch.chunk_index >= ch.chunk_count)
		return -EPROTO;
	if (snap->active && ch.generation < snap->generation)
		return -EPROTO;
	if (snap->active && ch.generation != snap->generation) {
		/* A newer complete table can replace a blocked publication.
		 * Its first chunk alone must never become visible. */
		s->snap_pub_pending = 0;
		snap->active = 0;
	}
	if (!snap->active) {
		memset(snap, 0, sizeof(*snap));
		snap->active = 1;
		snap->generation = ch.generation;
		snap->chunk_count = ch.chunk_count;
		snap->request_peer = ch.request_peer;
	}
	if (snap->request_peer != ch.request_peer || snap->chunk_count != ch.chunk_count)
		return -EPROTO;
	if (snap->seen[ch.chunk_index])
		return 0;
	if (snap->n_entries + n > CPROTO_SNAP_ENTRIES_MAX)
		return -EPROTO;
	snap->seen[ch.chunk_index] = 1;
	for (i = 0; i < n; i++)
		snap->entries[snap->n_entries++] = ents[i];
	if (snap->chunks_got < snap->chunk_count)
		snap->chunks_got++;
	if (snap->chunks_got < snap->chunk_count)
		return 0;
	s->need_export_reply |= snap->request_peer;
	rc = csess_publish_snapshot(r);
	if (rc == -EAGAIN)
		return 0;
	return rc;
}

CRT_INTERNAL int csess_progress(struct ctrl_reactor *r)
{
	struct csess *s = r->sess;

	if (!s || ctrl_is_fatal(r) || cown_reset_pending(r))
		return 0;

	if (s->snap_pub_pending) {
		int rc = csess_publish_snapshot(r);

		/* Pinned peer-cache readers do not block local export updates. */
		if (rc && rc != -EAGAIN)
			return -EIO;
	}
	switch (s->state) {
	case CSESS_DOWN:
		if (csess_provider_start(r))
			return -EIO;
		if (!r->cfg.ctx)
			return 0;
		if (r->pv.qp) {
			union ibv_gid lg;

			if (!csess_local_gid(r, &lg))
				crdv_set_own(&r->rdv, r->pv.qp->qp_num,
					     lg.raw, 1, 0);
		}
		s->hs_deadline_us = 0;
		s->state = CSESS_BOOTSTRAP;
		break;
	case CSESS_BOOTSTRAP:
		if (r->rdv.peer_qp && r->rdv.peer_got) {
			s->state = CSESS_QP_CONNECT;
			s->rts_retry_ms = 0;
		}
		break;
	case CSESS_QP_CONNECT:
		if (!r->rdv.own_up) {
			int rc = csess_rts_step(r);
			if (rc) return rc;
			union ibv_gid lg;

			r->rdv.own_up = 1;
			if (r->pv.qp && !csess_local_gid(r, &lg))
				crdv_set_own(&r->rdv, r->pv.qp->qp_num, lg.raw,
					     1, 1);
			crt_log("own RTS done — up published");
		}
		if (r->rdv.own_up && r->rdv.peer_up)
			return csess_enter_handshake(r);
		break;
	case CSESS_HANDSHAKE:
		if (!s->hs_sent && csess_hello_send(r))
			return -EIO;
		if (s->hs_sent && s->hs_peer)
			csess_enter_snapshot(s);
		break;
	case CSESS_SNAPSHOT:
		if (!s->snap_sent) {
			int rc = csess_send_snapshot(r);

			if (rc == -EAGAIN)
				return 0;
			if (rc)
				return -EIO;
			s->snap_sent = 1;
			csess_maybe_ready(r);
		}
		break;
	case CSESS_READY:
		if (s->snap_dirty || s->tx_chunks) {
			int rc = csess_send_snapshot(r);

			if (rc == -EAGAIN)
				return 0;
			if (rc)
				return -EIO;
		}
		break;
	default:
		break;
	}
	return 0;
}

CRT_INTERNAL int csess_kick(struct ctrl_reactor *r)
{
	struct csess *s = r->sess;
	uint32_t i;

	if (!s)
		return 0;
	for (i = 0; i < 8; i++) {
		uint8_t before = s->state;

		if (csess_progress(r))
			return -1;
		if (s->state == before)
			break;
	}
	return 0;
}

CRT_INTERNAL int64_t csess_next_deadline_us(const struct csess *s, int64_t cleanup)
{
	int64_t best = 0, cand;

	if (!s)
		return 0;
	best = cleanup;
	if (s->state != CSESS_READY && s->state != CSESS_DOWN &&
	    s->state != CSESS_TEARDOWN && s->hs_deadline_us)
		best = s->hs_deadline_us;
	if (s->snap_pub_pending || (s->state == CSESS_READY && (s->tx_chunks || s->snap_dirty)) ||
	    (s->state == CSESS_SNAPSHOT && !s->snap_sent)) {

		cand = crt_now_us() + 1000;
		if (!best || cand < best)
			best = cand;
	}
	if (s->state == CSESS_TEARDOWN && s->teardown_deadline_us) {
		cand = s->teardown_retry_us ? s->teardown_retry_us : crt_now_us() + 5 * 1000;
		if (!best || cand < best)
			best = cand;
	}
	return best;
}

CRT_INTERNAL void csess_on_timer(struct ctrl_reactor *r)
{
	struct csess *s = r->sess;
	uint64_t now = (uint64_t)crt_now_us();

	if (!s)
		return;
	if (s->state != CSESS_READY && s->state != CSESS_DOWN &&
	    s->hs_deadline_us && now >= (uint64_t)s->hs_deadline_us) {
		crt_log("bootstrap/handshake deadline hit (%u ms) — session fails",
			 CSESS_CONNECT_TIMEOUT_MS);
		csess_fail(r, CSESS_FAIL_BOOTSTRAP_DEADLINE);
		return;
	}
}

CRT_INTERNAL void csess_fail(struct ctrl_reactor *r,
			      enum csess_fail_reason reason)
{
	struct csess *s = r->sess;

	if (!s || s->state == CSESS_TEARDOWN)
		return;
	if (s->state == CSESS_READY && !r->quit) {
		fprintf(stderr, "[symrdma] established control session %llu lost (reason=%u)\n",
			(unsigned long long)s->session_id, (unsigned)reason);
		abort();
	}
	ctrl_session_note_failed(r);
	crt_log("session failed: reason=%u (sess=%u)",
		 (unsigned)reason, s->state);
	crt_log("failure state: cexec fc=%d v=%ld | tx v=%ld | rx v=%ld | "
		 "rev v=%ld | rreq v=%ld",
		 r->exec.fail_closed, r->exec.violations, r->tx.violations,
		 r->rx.violations, r->rev.violations, r->rreq.violations);
	s->state = CSESS_TEARDOWN;
	s->teardown_deadline_us = crt_now_us() + 1000 * 1000;
	s->teardown_retry_us=0;
	s->snap.active = 0;
	s->snap_sent = 0;
	s->hs_deadline_us = 0;

	ctrans_epoch_close(&r->pv);
	if(r->cfg.app_rdv_capability_publish)r->cfg.app_rdv_capability_publish(r->cfg.app_rdv_service_opaque,EAGAIN);
	cbind_session_down(r,0);
	ctrl_app_rdv_down(r,0);
	if (r->pv.qp && !ctrans_epoch_jobs_busy(&r->pv) && ctrans_qp_err(&r->pv)) {
		crt_log("QP→ERR failed — no DMA termination evidence");
		ctrl_mark_qp_broken(r);
		/* Keep the owner alive to retry an actual native stop. */
	}
}

static int csess_teardown_finalize(struct ctrl_reactor *r)
{
	struct csess *s = r->sess;
	int bad = 0;

 if(ctrl_is_fatal(r)){int rc=rdv_bridge_executor_stopped(&r->exec);if(rc)return rc;}
 int cross_rc = ctrl_cross_close(r); if (cross_rc) return cross_rc;
 int stop_rc=ctrans_provider_force_stop(&r->pv);if(stop_rc)return stop_rc;
 stop_rc=ctrl_reverse_stopped(r);if(stop_rc)return stop_rc;
 ctrl_app_rdv_down(r,1);
 if(ctrl_is_fatal(r)){stop_rc=cown_stopped_reap(r);if(stop_rc)return stop_rc;}
 else {stop_rc=cown_session_abort(r);if(stop_rc)return stop_rc;if(cown_busy(r))return -EBUSY;}
 int release_rc=ctrans_provider_destroy(&r->pv);
	if(release_rc) {
		/* A failed provider release retains its exact handles and epoch.
		 * Return to the reactor; jobs/callbacks must never be waited here. */
		return release_rc;
	}
	cbind_session_down(r,1);

	ctrans_tx_reset(&r->tx);
	ctrans_rx_reset(&r->rx);
	if(ctrans_rev_reset(&r->rev))return -EBUSY;

	if (cown_session_abort(r)) {
		crt_log("old-session owner recycle violation — terminal");
		bad = 1;
	}

	s->snap.active = 0;
	s->session_id = 0;
	s->rts_done = 0;
	s->hs_sent = 0;
	s->hs_peer = 0;
	s->snap_sent = 0;
	s->snap_dirty = 0;
	s->hs_deadline_us = 0;
	s->teardown_deadline_us = 0;
	s->teardown_retry_us=0;
	s->tx_chunks = s->want_peer = 0;
	s->gen_local = 0;
	s->need_export_reply = 0;
	s->snap_pub_pending = 0;
	s->window = 0;
	s->window_in = CONTROL_WINDOW_MAX;
	s->rev_window = 0;
	r->rdv.own_up = 0;
	r->rdv.peer_qp = 0;
	r->rdv.peer_up = 0;
	r->rdv.peer_got = 0;
	r->rdv.peer_gid_valid = 0;
	r->rdv.peer_sid_share = 0;
	r->rdv.own_sid_share = 0;
	cpeer_reset(r->peer);
	ctrl_fail_pending_submits(r);
	ctrl_fail_requests(r);

	s->state = CSESS_DOWN;
	if (bad)
		ctrl_mark_fatal(r);
	ctrl_signal_session(r);
	return bad ? -EPROTO : 0;
}

CRT_INTERNAL int csess_teardown_step(struct ctrl_reactor *r)
{
	struct csess *s = r->sess;
	struct ibv_wc wc[CTRL_CQ_BATCH];
	long drained = 0;
	int rc;

	if (!s)
		return -1;
	if (s->state != CSESS_TEARDOWN)
		return 0;
	if (s->teardown_retry_us && crt_now_us() < s->teardown_retry_us)
		return 0;
	if(ctrl_is_fatal(r)&&!__atomic_load_n(&r->exec.run,__ATOMIC_ACQUIRE)){
  rc=rdv_bridge_executor_stopped(&r->exec);if(rc)return rc;
 }
	if (ctrans_epoch_jobs_busy(&r->pv)) {
		s->teardown_deadline_us = crt_now_us() + 1000 * 1000;
		s->teardown_retry_us = crt_now_us() + 5000;
		return 0;
	}
	if (r->pv.qp && !r->pv.err_done && ctrans_qp_err(&r->pv)) {
		if (ctrans_provider_force_stop(&r->pv)) {
			s->teardown_retry_us = crt_now_us() + 5000;
			return 0;
		}
	}
	if (r->pv.qp) {
		rc = ctrans_drain(&r->pv, wc, CTRL_CQ_BATCH, 0, &drained);
		if (rc) {
			if (rc == -ETIMEDOUT &&
			    crt_now_us() < s->teardown_deadline_us) {
				s->teardown_retry_us = crt_now_us() + 5000;
				return 0;
			}
			/* A broken CQ cannot deliver all flush WCs. Native QP
			 * destroy is alternative evidence; never erase counters
			 * to fake a drain. */
			if (ctrans_provider_force_stop(&r->pv)) {
				s->teardown_retry_us =
				    crt_now_us() + 5 * 1000;
				return 0;
			}
		}
		crt_log("teardown stop: drained=%ld rq=%u sq=%u rc=0", drained,
			r->pv.rq_outstanding, r->pv.sq_outstanding);
	}
	int release_rc = csess_teardown_finalize(r);
	if (release_rc) {
		/* Retained cleanup is retried by the owner on a bounded timer;
		 * a nonzero step result would terminate that owner loop. */
		s->teardown_retry_us = crt_now_us() + 5 * 1000;
		return 0;
	}
	return 0;
}

CRT_INTERNAL int csess_release(struct ctrl_reactor *r)
{
 if (r) { int rc = ctrl_cross_close(r); if (rc) return rc; }
	if (!r)
		return 0;
	if(r->cfg.app_rdv_capability_publish)r->cfg.app_rdv_capability_publish(r->cfg.app_rdv_service_opaque,EAGAIN);
	ctrl_app_rdv_down(r,0);
	ctrans_epoch_close(&r->pv);
 int rdv_rc=rdv_bridge_executor_stopped(&r->exec);if(rdv_rc)return rdv_rc;
	if (ctrans_epoch_jobs_busy(&r->pv))
		return -EBUSY;
	if (r->pv.qp && (r->pv.rq_outstanding || r->pv.sq_outstanding)) {
		struct ibv_wc wc[CTRL_CQ_BATCH];
		long drained = 0;
		int rc = ctrans_qp_err(&r->pv);
		if (rc) {
			rc = ctrans_provider_force_stop(&r->pv);
			if (rc)
				return rc;
		}
		rc = r->pv.qp
			 ? ctrans_drain(&r->pv, wc, CTRL_CQ_BATCH, 0, &drained)
			 : 0;
		if (rc) {
			rc = ctrans_provider_force_stop(&r->pv);
			if (rc)
				return rc;
		}
	}
	/* Keep the epoch registered until old owner resources really reconcile.
	 */
	int rc = rdv_bridge_executor_stopped(&r->exec);
	if (rc) return rc;
	rc = ctrans_provider_force_stop(&r->pv);
	if (rc)
		return rc;
	rc = ctrl_reverse_stopped(r);
	if(rc)return rc;
	ctrl_app_rdv_down(r,1);
	rc = cown_stopped_reap(r);
	if (rc)
		return rc;
	rc = ctrans_provider_destroy(&r->pv);
	if (rc)
		return rc;
	return 0;
}
CRT_INTERNAL void csess_shutdown(struct ctrl_reactor *r)
{
	struct csess *s = r->sess;
	struct ibv_wc wc[CTRL_CQ_BATCH];
	long drained = 0;

	csess_fail(r, CSESS_FAIL_SHUTDOWN);
	ctrans_epoch_close(&r->pv);
	if (ctrans_epoch_jobs_busy(&r->pv))
		return;
	if ((s->state == CSESS_TEARDOWN || ctrl_is_fatal(r)) && r->pv.qp) {
		int rc =
		    ctrans_drain(&r->pv, wc, CTRL_CQ_BATCH, 1000, &drained);

		if (rc) {
			crt_log(
			    "shutdown drain not drained rq=%u sq=%u rc=%d — "
			    "terminal fatal",
			    r->pv.rq_outstanding, r->pv.sq_outstanding, rc);
			if (ctrans_provider_force_stop(&r->pv))
				return;
		}
	}
	if (s->state == CSESS_TEARDOWN || ctrl_is_fatal(r))
		(void)csess_teardown_finalize(r);
}
