/* SPDX-License-Identifier: GPL-2.0 */

#ifndef CONTROL_SESSION_H
#define CONTROL_SESSION_H

#include <stdint.h>
#include <string.h>

#include "core/log.h"
#include "control/protocol.h"
#include "control/transport.h"

enum crdv_kind {
	CRDV_INBAND = 1,
};

#define CRDV_GID_LEN 16

struct crdv {
	uint8_t  kind;
	int      sgid_index;

	unsigned peer_qp;
	int      peer_up;
	int      peer_got;
	uint8_t  peer_gid[CRDV_GID_LEN];
	int      peer_gid_valid;
	uint64_t peer_sid_share;

	unsigned own_app_qp, own_service_qp;
	unsigned peer_app_qp, peer_service_qp;
	unsigned own_qp;
	uint8_t  own_gid[CRDV_GID_LEN];
	int      own_gid_valid;
	uint64_t own_sid_share;
	int      own_up;
};

static inline void crdv_init(struct crdv *rd, uint8_t kind, int sgid_index)
{
	memset(rd, 0, sizeof(*rd));
	rd->kind = kind;
	rd->sgid_index = sgid_index;
}

static inline void crdv_set_own(struct crdv *rd, unsigned qp_num,
				const uint8_t *gid, int gid_valid, int rts_done)
{
	rd->own_qp = qp_num;
	if (gid && gid_valid)
		memcpy(rd->own_gid, gid, CRDV_GID_LEN);
	rd->own_gid_valid = gid_valid && gid ? 1 : 0;
	rd->own_up = rts_done;
}

static inline void crdv_set_peer(struct crdv *rd, unsigned qp_num,
				 unsigned app_qp, unsigned svc_qp,
				 const uint8_t *gid, int gid_valid,
				 uint64_t sid_share)
{
	rd->peer_qp = qp_num;
	rd->peer_app_qp = app_qp;
	rd->peer_service_qp = svc_qp;
	if (gid && gid_valid)
		memcpy(rd->peer_gid, gid, CRDV_GID_LEN);
	rd->peer_gid_valid = gid_valid && gid ? 1 : 0;
	rd->peer_sid_share = sid_share;
	rd->peer_got = 1;
}

struct ctrl_reactor;

#define CSESS_CONNECT_TIMEOUT_MS 3500u

enum csess_state {
	CSESS_DOWN = 0,
	CSESS_BOOTSTRAP,
	CSESS_QP_CONNECT,
	CSESS_HANDSHAKE,
	CSESS_SNAPSHOT,
	CSESS_READY,
	CSESS_TEARDOWN,
};

enum csess_fail_reason {
	CSESS_FAIL_CQ_ERROR = 1,
	CSESS_FAIL_BOOTSTRAP_DEADLINE,
	CSESS_FAIL_BOOTSTRAP,
	CSESS_FAIL_CRPC_SUBMIT = 5,
	CSESS_FAIL_SNAPSHOT_POST,
	CSESS_FAIL_REQUEST_POST,
	CSESS_FAIL_REVERSE_TIMEOUT,
	CSESS_FAIL_OWNER_COMPLETION,
	CSESS_FAIL_REVERSE_POST,
	CSESS_FAIL_CQ_REARM,
	CSESS_FAIL_ADMISSION,
	CSESS_FAIL_SHUTDOWN,
};

struct csess;

CRT_INTERNAL struct csess *csess_new(struct ctrl_reactor *r);
CRT_INTERNAL void csess_free(struct csess *s);

CRT_INTERNAL uint8_t csess_state(const struct csess *s);
CRT_INTERNAL int csess_ready(const struct csess *s);
CRT_INTERNAL int csess_teardown_active(const struct csess *s);
CRT_INTERNAL uint64_t csess_session_id(const struct csess *s);
CRT_INTERNAL uint32_t csess_window_in(const struct csess *s);

CRT_INTERNAL uint32_t csess_cap_rev_window(uint32_t rw, uint8_t cap);

CRT_INTERNAL int csess_inband_prepare(struct ctrl_reactor *r);
CRT_INTERNAL int csess_inband_connect(struct ctrl_reactor *r);
CRT_INTERNAL void csess_inband_start(struct ctrl_reactor *r);

CRT_INTERNAL int csess_progress(struct ctrl_reactor *r);

CRT_INTERNAL int csess_kick(struct ctrl_reactor *r);
CRT_INTERNAL void csess_on_timer(struct ctrl_reactor *r);
CRT_INTERNAL int64_t csess_next_deadline_us(const struct csess *s, int64_t cleanup);


CRT_INTERNAL int csess_rx_hello(struct ctrl_reactor *r,
				 const struct cproto_header *h,
				 const uint8_t *payload, uint32_t plen);
CRT_INTERNAL int csess_rx_snapshot(struct ctrl_reactor *r,
				    const struct cproto_header *h,
				    const uint8_t *payload, uint32_t plen);
CRT_INTERNAL void csess_rx_gate(struct ctrl_reactor *r);

CRT_INTERNAL int csess_rx_hello_gate(struct ctrl_reactor *r);
CRT_INTERNAL int csess_send_snapshot(struct ctrl_reactor *r);
CRT_INTERNAL void csess_mark_export_dirty(struct ctrl_reactor *r, int request_peer);
CRT_INTERNAL int csess_export_tx_busy(const struct csess *s);
CRT_INTERNAL int csess_snap_pub_pending(const struct csess *s);

CRT_INTERNAL void csess_fail(struct ctrl_reactor *r,
			      enum csess_fail_reason reason);

CRT_INTERNAL int csess_teardown_step(struct ctrl_reactor *r);
CRT_INTERNAL void csess_shutdown(struct ctrl_reactor *r);

CRT_INTERNAL int csess_release(struct ctrl_reactor *r);

#endif
