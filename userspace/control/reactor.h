/* SPDX-License-Identifier: GPL-2.0 */

#ifndef CONTROL_REACTOR_H
#define CONTROL_REACTOR_H

#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <infiniband/verbs.h>

#include "core/log.h"
#include "control/runtime.h"
#include "control/protocol.h"
#include "control/rpc.h"
#include "control/transport.h"
#include "control/executor.h"
#include "control/owner.h"
#include "control/endpoint_registry.h"
#include "control/session.h"
#include "control/peer_registry.h"
#include "rdv/app_rdv.h"

#define CTRL_SUB_SLOTS           (2u * CONTROL_RPC_TABLE_CAP)
#define CTRL_SUB_WORDS           ((CTRL_SUB_SLOTS + 63u) / 64u)
#define CTRL_RPC_DEADLINE_US     (5ull * 1000 * 1000)
#define CTRL_CQ_BATCH            32

struct ctrl_submit_ent {
	uint32_t next;
	uint8_t op;
	struct crpc_caller *caller;
#if SYMRDMA_TRACE
	int64_t t_push_ns;
#endif
};

/* A publication transfers reply metadata, never a SEND to execute. The
 * reverse ring returns independent request and DMA-buffer ownership. */
#define CTRL_APP_RING 512u
#define CTRL_APP_TX_BASE (CTRANS_TX_SLOTS - CONTROL_WINDOW_MAX)
struct ctrl_app_record {
 uint64_t id, deadline;
 struct crpc_caller *caller;
 uint32_t key;
 uint16_t slot, tx;
 uint8_t op, reverse;
};
struct ctrl_app_channel {
 int negotiated, enabled;
 uint64_t session, issued, peer_credit;
 uint32_t window, nr_slots, nr_tx;
 uint16_t slots[CONTROL_RPC_TABLE_CAP], tx[CONTROL_WINDOW_MAX];
 unsigned published, imported, returned, reclaimed;
 struct ctrl_app_record records[CTRL_APP_RING];
 uint16_t returns[CTRL_APP_RING];
 uint8_t tx_live[CONTROL_WINDOW_MAX];
};
_Static_assert(CTRL_APP_RING >= CONTROL_WINDOW_MAX + CONTROL_RPC_TABLE_CAP,
               "all outstanding slots must fit in the return ring");

#include "control/sir.h"
#define CTRL_ATOMIC_FRAME 128u
#define CTRL_CROSS_INLINE_FRAME 4224u
#define CTRL_CROSS_INLINE_TAIL (CTRL_CROSS_INLINE_FRAME - CTRL_ATOMIC_FRAME)
#define CTRL_CROSS_RX_SLOTS (2u * CONTROL_WINDOW_MAX)
#define CTRL_CROSS_RX_REPOST_BATCH 32u
#define CTRL_CROSS_SIG_INTERVAL 16u
#define CTRL_ATOMIC_SVC_TX_SLOTS (2u * CONTROL_WINDOW_MAX)
#define CTRL_CROSS_SVC_INLINE_SLOTS 8u

/* Compact cross-atomic wire frames (<= 32B req, 16B resp) coexist with
 * standard CONTROL_PROTO_MAGIC (0x53595243) repair frames on the cross QP. */
#define CTRL_CROSS_ATOM_REQ_FAA     0x53594146u /* "SYAF" */
#define CTRL_CROSS_ATOM_REQ_CAS     0x53594143u /* "SYAC" */
#define CTRL_CROSS_ATOM_RESP_PREFIX 0x53594100u /* "SYA\0" | (status & 0xff) */
#define CTRL_CROSS_ATOM_FAA_LEN     24u
#define CTRL_CROSS_ATOM_CAS_LEN     32u
struct ctrl_cross_atom_req {
	uint32_t tag;
	uint32_t req_id;
	uint64_t va;
	uint64_t op_a;
	uint64_t op_b;
};
struct ctrl_cross_atom_resp {
	uint32_t tag_st;
	uint32_t req_id;
	uint64_t old_val;
};
_Static_assert(sizeof(struct ctrl_cross_atom_req) == CTRL_CROSS_ATOM_CAS_LEN,
	       "compact cross-atomic request must be 32 bytes");
_Static_assert(sizeof(struct ctrl_cross_atom_resp) == 16u,
	       "compact cross-atomic response must be 16 bytes");
struct ctrl_cross_inline_waiter {
	void *dst;
	uint32_t len;
	int32_t status;
	uint8_t op;
	_Atomic int done;
};
struct ctrl_cross_rev_pin {
	uint64_t lease;
	uint64_t va;
	uint64_t len;
	int mr_id;
};
struct ctrl_cross_svc_tx_buf {
	uint8_t atomic[CTRL_ATOMIC_SVC_TX_SLOTS][CTRL_ATOMIC_FRAME];
	uint8_t inl[CTRL_CROSS_SVC_INLINE_SLOTS][CTRL_CROSS_INLINE_FRAME];
};
struct ctrl_cross_app_rx_buf {
	uint8_t head[CTRL_CROSS_RX_SLOTS][CTRL_ATOMIC_FRAME];
	uint8_t tail[CTRL_CROSS_RX_SLOTS][CTRL_CROSS_INLINE_TAIL];
};
struct ctrl_atomic_endpoint {
	struct ctrans_provider pv;
	uint8_t tx[CONTROL_WINDOW_MAX][CTRL_ATOMIC_FRAME];
	uint8_t rx[CTRL_CROSS_RX_SLOTS][CTRL_ATOMIC_FRAME];
};
struct ctrl_cross_atomic {
	_Atomic int app_lock;
	struct ctrl_atomic_endpoint app, service;
	struct ctrl_cross_app_rx_buf app_rx;
	struct ctrl_cross_svc_tx_buf svc_tx;
	uint8_t svc_tx_busy[CTRL_ATOMIC_SVC_TX_SLOTS + CTRL_CROSS_SVC_INLINE_SLOTS];
	struct ctrl_cross_rev_pin svc_rev_pin[CTRL_ATOMIC_SVC_TX_SLOTS];
	uint64_t svc_tx_seq;
	uint64_t svc_inl_seq;
	uint16_t app_rx_repost[CTRL_CROSS_RX_SLOTS];
	uint16_t svc_rx_repost[CTRL_CROSS_RX_SLOTS];
	unsigned app_rx_repost_n;
	unsigned svc_rx_repost_n;
	uint64_t app_sq_posted, app_sq_completed;
	uint64_t app_sig_seq[CONTROL_WINDOW_MAX];
	uint32_t app_sq_unsignaled;
	uint64_t svc_sq_posted, svc_sq_completed;
	uint64_t svc_sig_seq[CTRL_ATOMIC_SVC_TX_SLOTS + CTRL_CROSS_SVC_INLINE_SLOTS];
	uint32_t svc_sq_unsignaled;
	struct sir_app_atomic *pending[CONTROL_WINDOW_MAX];
	struct ctrl_cross_inline_waiter *pending_inline[CONTROL_WINDOW_MAX];
	uint8_t tx_busy[CONTROL_WINDOW_MAX];
	uint64_t issued, received;
	_Atomic uint64_t session;
	_Atomic int error;
	int connected;
};
struct ctrl_reactor;
CRT_INTERNAL int ctrl_cross_create(struct ctrl_reactor *);
CRT_INTERNAL int ctrl_cross_connect(struct ctrl_reactor *, const union ibv_gid *);
CRT_INTERNAL void ctrl_cross_finish_closed(struct ctrl_reactor *);
CRT_INTERNAL int ctrl_cross_close(struct ctrl_reactor *);
CRT_INTERNAL int ctrl_cross_submit(struct ctrl_reactor *, struct sir_app_atomic *, const struct cproto_atomic *);
CRT_INTERNAL int ctrl_cross_repair_ready(const struct ctrl_reactor *);
CRT_INTERNAL int ctrl_cross_repair_inline(struct ctrl_reactor *, uint32_t rkey,
					  uint64_t va, uint32_t len, void *dst,
					  uint64_t deadline_us);
CRT_INTERNAL int ctrl_cross_repair_reverse(struct ctrl_reactor *,
					   const struct cproto_repair_reverse *rr,
					   uint64_t deadline_us);
CRT_INTERNAL int ctrl_cross_repair_batch1(struct ctrl_reactor *, uint32_t rkey,
					  const struct cproto_repair_span *sp,
					  uint8_t *span_status,
					  uint64_t deadline_us);
CRT_INTERNAL void ctrl_cross_progress(struct ctrl_reactor *);

struct ctrl_reactor {
	struct ctrans_runtime_guard *lifetime_guard;
	int fatal_cleanup;
	struct crt_cfg cfg;

	struct ctrans_provider pv;
	struct ctrans_tx_pool tx;
	struct ctrans_rx_pool rx;
	struct ctrans_rev_pool rev;

	struct crpc_requester rreq;
	struct ctrl_app_channel app;
	struct ctrl_cross_atomic cross;
	/* Session transition and compatibility with peers lacking APP_CHANNEL. */
	pthread_mutex_t protocol_mu;
	pthread_cond_t admission_cv;
	unsigned admission_waiters;
	_Atomic int app_post_error;
	int oneway_write;
	uint32_t credit_pending;
	int64_t credit_due_ns;
	struct cexec exec;
	struct cown *own;

	/* Slot zero is the empty link. Only the reactor owns sub_local. */
	uint64_t sub_published;
	uint64_t sub_used[CTRL_SUB_WORDS];
	uint32_t sub_local;
	struct ctrl_submit_ent sub[CTRL_SUB_SLOTS];
	struct crpc_desc sub_payload[CTRL_SUB_SLOTS];
	unsigned export_work; /* coalesced lifecycle notifications, independent of RPC credit */
	int      sub_efd;
#if SYMRDMA_TEST_INJECT
	uint8_t  rx_hold_idx[CTRANS_RX_SLOTS];
	uint32_t rx_hold_n;
	int64_t  rx_hold_due_us;
#endif

#if SYMRDMA_TRACE
	int64_t  loop_entry_ns;
#endif

	pthread_t thread;
	int running;
	_Atomic int quit;
	int fatal;
	int quit_efd;
	int timer_fd;
	int64_t timer_armed_us;

	struct csess *sess;

	struct crdv rdv;
	struct crdv_actor *app_rdv;
	struct ctrans_data_credit data_credit;
	uint64_t data_credit_sid;
	uint64_t data_rx_sid[CTRANS_RX_SLOTS];

	struct cpeer *peer;

	pthread_mutex_t sig_mu;
	pthread_cond_t  sig_cv;

	struct crpc_caller *ping_caller;
	uint64_t ping_nonce;
	uint64_t ping_seq;
	int64_t  ping_deadline_us;
	uint64_t deferred_pong_nonce;
	int      deferred_pong_pending;

};

CRT_INTERNAL int ctrl_tx_control(struct ctrl_reactor *r, uint16_t kind,
				  const uint8_t *payload, uint32_t plen,
				  uint64_t generation,
				  uint64_t trace_request_id);
CRT_INTERNAL void ctrl_mark_fatal(struct ctrl_reactor *r);
CRT_INTERNAL int  ctrl_is_fatal(const struct ctrl_reactor *r);
CRT_INTERNAL void ctrl_mark_qp_broken(struct ctrl_reactor *r);

CRT_INTERNAL void ctrl_signal_session(struct ctrl_reactor *r);
CRT_INTERNAL void ctrl_session_ready_hook(struct ctrl_reactor *r);
CRT_INTERNAL void ctrl_session_note_failed(struct ctrl_reactor *r);
CRT_INTERNAL void ctrl_notify_exports(struct ctrl_reactor *r, int request_peer);
CRT_INTERNAL void ctrl_snapshot_note_applied(struct ctrl_reactor *r);
CRT_INTERNAL void ctrl_flush_deferred_pong(struct ctrl_reactor *r);
CRT_INTERNAL void ctrl_requester_reset(struct ctrl_reactor *r,
					uint64_t session_id, uint32_t window);

struct ctrl_atomic_reply {
	uint64_t request_id;
	uint64_t credit_total;
	uint64_t old_value;
	uint32_t slot;
	int32_t status;
};

CRT_INTERNAL int ctrl_tx_atomic_batch(struct ctrl_reactor *r,
				      const struct ctrl_atomic_reply *replies,
				      unsigned count);
CRT_INTERNAL int ctrl_tx_response(struct ctrl_reactor *r, uint32_t slot_idx,
				   uint64_t request_id,
				   const struct cown_resp *resp);

CRT_INTERNAL void ctrl_fail_pending_submits(struct ctrl_reactor *r);
CRT_INTERNAL int ctrl_submission_busy(const struct ctrl_reactor *r);
CRT_INTERNAL void ctrl_fail_requests(struct ctrl_reactor *r);

CRT_INTERNAL void ctrl_credit_retired(struct ctrl_reactor *r);
CRT_INTERNAL int ctrl_credit_flush(struct ctrl_reactor *r, int64_t now_ns);
CRT_INTERNAL int ctrl_req_advance(struct ctrl_reactor *r, uint32_t slot);
CRT_INTERNAL int ctrl_submit(struct ctrl_reactor *r,
			      const struct crpc_desc *desc,
			      struct crpc_caller *caller);

CRT_INTERNAL int ctrl_direct_repair_ready(const struct ctrl_reactor *);
CRT_INTERNAL int ctrl_direct_repair(struct ctrl_reactor *, const struct crpc_desc *,
                                    struct crpc_caller *, uint64_t, const void *);
CRT_INTERNAL int ctrl_submit_deadline(struct ctrl_reactor *r,
				       const struct crpc_desc *desc,
				       struct crpc_caller *caller, uint64_t deadline_us);

CRT_INTERNAL struct cpeer *ctrl_peer_registry(struct ctrl_reactor *r);

CRT_INTERNAL int ctrl_session_wait(struct ctrl_reactor *r, uint32_t timeout_ms);

CRT_INTERNAL int ctrl_session_ready(const struct ctrl_reactor *r);


CRT_INTERNAL void *ctrl_reactor_loop(void *arg);

CRT_INTERNAL int ctrl_app_rdv_attach(struct ctrl_reactor *);
CRT_INTERNAL int ctrl_app_rdv_detach(struct ctrl_reactor *);
CRT_INTERNAL void ctrl_app_rdv_down(struct ctrl_reactor *,int dma_stopped);

CRT_INTERNAL int ctrl_reverse_stopped(struct ctrl_reactor *);
CRT_INTERNAL int ctrl_reverse_wc(struct ctrl_reactor *,const struct ibv_wc *);
#endif
