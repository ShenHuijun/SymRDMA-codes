/* SPDX-License-Identifier: GPL-2.0 */

#include <assert.h>
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "core/err.h"
#include "core/futex.h"
#include "control/rpc.h"
#include "core/trace.h"

static uint32_t min32(uint32_t a, uint32_t b)
{
	return a < b ? a : b;
}

CRT_INTERNAL uint32_t crpc_window_request(uint32_t wmax, uint32_t contexts,
					   uint32_t peer_credit,
					   uint32_t tx_slots, uint32_t rx_slots,
					   uint32_t exec_pending,
					   uint32_t resp_resv)
{
	uint32_t w = wmax;

	w = min32(w, contexts);
	w = min32(w, peer_credit);
	w = min32(w, tx_slots >= 4 ? tx_slots - 4 : 0);
	w = min32(w, rx_slots >= 4 ? (rx_slots - 4) / 2 : 0);
	w = min32(w, exec_pending);
	w = min32(w, resp_resv);
	return w;
}

CRT_INTERNAL int crpc_credit_may_admit(uint64_t admitted_total,
					uint64_t credit_total, uint32_t w)
{
	return admitted_total - credit_total < (uint64_t)w;
}

struct crpc_full_caller {
	struct crpc_caller common;
	struct crpc_reply reply;
};

#define CRPC_ATOMIC_CACHE_WORDS ((2 * CONTROL_WINDOW_MAX + 63u) / 64u)
static struct crpc_short_caller atomic_cache[CRPC_ATOMIC_CACHE_WORDS * 64u];
static uint64_t atomic_cache_used[CRPC_ATOMIC_CACHE_WORDS];

CRT_INTERNAL struct crpc_caller *crpc_caller_new(void)
{
	struct crpc_full_caller *c = calloc(1, sizeof(*c));

	return c ? &c->common : NULL;
}

CRT_INTERNAL const struct crpc_reply *crpc_caller_reply(const struct crpc_caller *c)
{
	assert(c && !c->atomic && !c->repair_reply);
	return &((const struct crpc_full_caller *)c)->reply;
}

static struct crpc_short_caller *crpc_short_caller_new(void)
{
	struct crpc_short_caller *c = NULL;
	uint32_t slot = UINT32_MAX;

	for (unsigned word = 0; word < CRPC_ATOMIC_CACHE_WORDS && !c; word++) {
		uint64_t used = __atomic_load_n(&atomic_cache_used[word], __ATOMIC_RELAXED);

		while (used != UINT64_MAX) {
			unsigned bit = (unsigned)__builtin_ctzll(~used);
			uint64_t next = used | (UINT64_C(1) << bit);

			if (__atomic_compare_exchange_n(&atomic_cache_used[word], &used, next, 1,
			                                __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
				slot = word * 64u + bit;
				c = &atomic_cache[slot];
				break;
			}
		}
	}
	/* The cache affects allocation frequency, not admission capacity. */
	if (!c) {
		c = aligned_alloc(_Alignof(struct crpc_short_caller), sizeof(*c));
		if (!c)
			return NULL;
	}
	c->common = (struct crpc_caller) {.refs = 2};
	c->old_val = 0;
	c->status = 0;
	c->cache_slot = slot;
	return c;
}

CRT_INTERNAL struct crpc_caller *crpc_atomic_caller_new(const struct cproto_atomic *command)
{
	struct crpc_short_caller *c = crpc_short_caller_new();
	if (!c) return NULL;
	c->common.atomic = 1;
	c->command = *command;
	return &c->common;
}


CRT_INTERNAL struct crpc_caller *crpc_repair_caller_new(void *dst, uint32_t len)
{
	struct crpc_short_caller *c = crpc_short_caller_new();
	if (!c) return NULL;
	c->common.repair_reply = 1;
	c->reply.dst = dst;
	c->reply.len = len;
	return &c->common;
}

CRT_INTERNAL void crpc_caller_free(struct crpc_caller *c)
{
	if (c && (c->atomic || c->repair_reply)) {
		uint32_t slot = ((struct crpc_short_caller *)c)->cache_slot;

		if (slot != UINT32_MAX) {
			__atomic_fetch_and(&atomic_cache_used[slot / 64u],
			                   ~(UINT64_C(1) << (slot % 64u)), __ATOMIC_RELEASE);
			return;
		}
	}
	free(c);
}

static void crpc_caller_publish(struct crpc_caller *c)
{
	uint32_t old;
#if SYMRDMA_TRACE
	if (ctrace_on())
		c->trace_wake_ns = crt_now_ns();
#endif
	ctrace_stat_inc(CTRACE_STAT_WAKE_CALLER, 1);
	old = __atomic_exchange_n(&c->done, CRPC_PUBLISHED, __ATOMIC_ACQ_REL);
	if (c->atomic || c->repair_reply) {
		/* Waiting and publication use the same word. FUTEX_WAIT's
		 * expected-value check covers publication before kernel entry. */
		if (old == CRPC_WAITING)
			(void)crt_futex_wake(&c->done, 0);
	} else if (old == CRPC_PENDING) {
		int n = __atomic_load_n(&c->waiters, __ATOMIC_ACQUIRE) > 1 ? 0 : 1;

		(void)crt_futex_wake(&c->done, n);
	}
	crpc_caller_put(c);
}

CRT_INTERNAL void crpc_complete_repair(struct crpc_caller *c, int error, const void *data, uint32_t len)
{
	struct crpc_short_caller *slot = (struct crpc_short_caller *)c;
	int32_t expected = CRPC_SUBMIT_OPEN;
	/* After abandonment the destination may have been reused. If we claim
	 * it first, the posting thread waits for publication before returning. */
	if (__atomic_compare_exchange_n(&c->submit_state, &expected, CRPC_SUBMIT_POSTING, 0,
	                               __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
		if (!error && (len != slot->reply.len || (len && !data))) error = -EPROTO;
		if (!error && len && slot->reply.dst) memcpy(slot->reply.dst, data, len);
	}
	c->err = error;
	crpc_caller_publish(c);
}

CRT_INTERNAL void crpc_caller_complete(struct crpc_caller *c, int32_t err,
                                       const struct crpc_reply *rep)
{
	if (!c)
		return;
	if (c->repair_reply) {
		crpc_complete_repair(c, err ? err : rep ? -rep->status : -EPROTO,
		                   rep ? rep->data : NULL, rep ? rep->mlen : 0);
		return;
	}
	c->err = err;
	if (rep && !c->atomic && __atomic_load_n(&c->submit_state, __ATOMIC_ACQUIRE) != CRPC_SUBMIT_ABANDONED)
		((struct crpc_full_caller *)c)->reply = *rep;
	crpc_caller_publish(c);
}

CRT_INTERNAL void crpc_caller_complete_atomic(struct crpc_caller *c, int32_t status,
                                              uint64_t old)
{
	if (!c)
		return;
	if (c->atomic) {
		struct crpc_short_caller *a = (struct crpc_short_caller *)c;

		a->status = status;
		a->old_val = old;
		crpc_caller_publish(c);
	} else {
		struct crpc_reply reply = {.status = status, .old_val = old};

		crpc_caller_complete(c, 0, &reply);
	}
}

CRT_INTERNAL void crpc_caller_put(struct crpc_caller *c)
{
	int free_c = 0;

	if (!c)
		return;
	if (__atomic_fetch_sub(&c->refs, 1, __ATOMIC_ACQ_REL) <= 1)
		free_c = 1;
	if (free_c)
		crpc_caller_free(c);
}

CRT_INTERNAL void crpc_caller_wait_enter(struct crpc_caller *c)
{
	__atomic_fetch_add(&c->waiters, 1, __ATOMIC_ACQ_REL);
}

CRT_INTERNAL void crpc_caller_wait_exit(struct crpc_caller *c)
{
	__atomic_fetch_sub(&c->waiters, 1, __ATOMIC_ACQ_REL);
}

CRT_INTERNAL int crpc_caller_done_p(const struct crpc_caller *c)
{
	return !c || __atomic_load_n(&c->done, __ATOMIC_ACQUIRE) == CRPC_PUBLISHED;
}

CRT_INTERNAL int crpc_caller_wait(struct crpc_caller *c, int64_t deadline_ns)
{
	if (!c)
		return -EINVAL;
	if (c->atomic || c->repair_reply) {
		uint32_t state = CRPC_PENDING;

		if (!__atomic_compare_exchange_n(&c->done, &state, CRPC_WAITING, 0,
		                                 __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE) &&
		    state == CRPC_PUBLISHED)
			return 0;
		return crt_futex_wait(&c->done, CRPC_WAITING, deadline_ns);
	}
	if (crpc_caller_done_p(c))
		return 0;
	return crt_futex_wait(&c->done, CRPC_PENDING, deadline_ns);
}

CRT_INTERNAL void crpc_attach(struct crpc_requester *t, uint32_t idx,
			       const struct crpc_desc *d,
			       struct crpc_caller *caller)
{
	struct crpc_req *r;

	if (!t || idx >= CONTROL_RPC_TABLE_CAP)
		return;

	r = &t->req[idx];
	r->caller = caller;
	if (caller && caller->atomic) {
		r->op = CRPC_OP_ATOMIC;
		r->deadline_us = 0;
	} else {
		assert(d);
		r->op = d->op;
		if (d->op == CRPC_OP_KEY_LOOKUP)
			r->lookup_rkey = d->rkey;
		t->payload[idx] = d;
		r->deadline_us = d->op == CRPC_OP_ATOMIC ? 0 : d->deadline_us;
	}
	r->tx_slot = CRPC_NO_SLOT;
	r->terminal_err = 0;
}

CRT_INTERNAL const struct crpc_desc *crpc_attach_desc(
				const struct crpc_requester *t, uint32_t idx)
{
	if (!t || idx >= CONTROL_RPC_TABLE_CAP)
		return NULL;
	return t->payload[idx];
}

CRT_INTERNAL struct crpc_caller *crpc_attach_take_caller(
				struct crpc_requester *t, uint32_t idx)
{
	struct crpc_caller *c;

	if (!t || idx >= CONTROL_RPC_TABLE_CAP)
		return NULL;
	c = t->req[idx].caller;
	t->req[idx].caller = NULL;
	return c;
}

CRT_INTERNAL uint32_t crpc_attach_slot(const struct crpc_requester *t,
					uint32_t idx)
{
	if (!t || idx >= CONTROL_RPC_TABLE_CAP)
		return CRPC_NO_SLOT;
	return t->req[idx].tx_slot;
}

CRT_INTERNAL void crpc_attach_set_slot(struct crpc_requester *t,
					uint32_t idx, uint32_t slot)
{
	if (!t || idx >= CONTROL_RPC_TABLE_CAP)
		return;
	t->req[idx].tx_slot = slot;
}

CRT_INTERNAL int32_t crpc_attach_terminal(const struct crpc_requester *t,
					   uint32_t idx)
{
	if (!t || idx >= CONTROL_RPC_TABLE_CAP)
		return 0;
	return t->req[idx].terminal_err;
}

CRT_INTERNAL void crpc_attach_set_terminal(struct crpc_requester *t,
					    uint32_t idx, int32_t err)
{
	if (!t || idx >= CONTROL_RPC_TABLE_CAP)
		return;
	t->req[idx].terminal_err = err;
}

#if SYMRDMA_TRACE
CRT_INTERNAL void crpc_attach_trace(struct crpc_requester *t, uint32_t idx,
				    int64_t submit_ns, int64_t reg_ns,
				    int64_t op_ns)
{
	if (!t || idx >= CONTROL_RPC_TABLE_CAP)
		return;
	t->req[idx].trace_submit_ns = submit_ns;
	t->req[idx].trace_reg_ns = reg_ns;
	t->req[idx].trace_op_ns = op_ns;
}

CRT_INTERNAL void crpc_attach_trace_get(const struct crpc_requester *t,
					uint32_t idx, int64_t *submit_ns,
					int64_t *reg_ns, int64_t *op_ns)
{
	if (submit_ns)
		*submit_ns = 0;
	if (reg_ns)
		*reg_ns = 0;
	if (op_ns)
		*op_ns = 0;
	if (!t || idx >= CONTROL_RPC_TABLE_CAP)
		return;
	if (submit_ns)
		*submit_ns = t->req[idx].trace_submit_ns;
	if (reg_ns)
		*reg_ns = t->req[idx].trace_reg_ns;
	if (op_ns)
		*op_ns = t->req[idx].trace_op_ns;
}
CRT_INTERNAL void crpc_attach_trace_sub(struct crpc_requester *t,
					uint32_t idx, int64_t push_ns,
					int64_t efd_ns, int64_t entry_ns)
{
	if (!t || idx >= CONTROL_RPC_TABLE_CAP)
		return;
	t->req[idx].trace_push_ns = push_ns;
	t->req[idx].trace_efd_ns = efd_ns;
	t->req[idx].trace_entry_ns = entry_ns;
}

CRT_INTERNAL void crpc_attach_trace_sub_get(const struct crpc_requester *t,
					    uint32_t idx, int64_t *push_ns,
					    int64_t *efd_ns,
					    int64_t *entry_ns)
{
	if (!t || idx >= CONTROL_RPC_TABLE_CAP)
		return;
	if (push_ns)
		*push_ns = t->req[idx].trace_push_ns;
	if (efd_ns)
		*efd_ns = t->req[idx].trace_efd_ns;
	if (entry_ns)
		*entry_ns = t->req[idx].trace_entry_ns;
}
#endif

CRT_INTERNAL void crpc_requester_init(struct crpc_requester *t,
				       uint64_t session_id, uint32_t window)
{
	memset(t, 0, sizeof(*t));
	t->session_id = session_id;
	t->window = window;
}

static int crpc_free_slot(const struct crpc_requester *t)
{
	for (unsigned word = 0; word < CONTROL_RPC_SLOT_WORDS; word++) {
		uint64_t free = ~t->taken[word];

		if (free) {
			unsigned slot = word * 64u + (unsigned)__builtin_ctzll(free);

			return slot < CONTROL_RPC_TABLE_CAP ? (int)slot : -1;
		}
	}
	return -1;
}

CRT_INTERNAL void crpc_release_slot(struct crpc_requester *t, uint32_t idx)
{
	uint64_t bit = UINT64_C(1) << (idx % 64u);

	assert(t->req[idx].taken && !t->req[idx].caller);
	if (t->payload_slot[idx]) {
		t->payload_release(t->payload_context, t->payload_slot[idx]);
		t->payload_slot[idx] = 0;
	}
	t->payload[idx] = NULL;
	t->req[idx].taken = 0;
	t->taken[idx / 64u] &= ~bit;
	t->queued[idx / 64u] &= ~bit;
	while (t->slot_limit && !t->req[t->slot_limit - 1].taken)
		t->slot_limit--;
}

CRT_INTERNAL void crpc_oneway_sent(struct crpc_requester *t, uint32_t idx)
{
	struct crpc_req *r = &t->req[idx];

	assert(r->taken && r->state == CRPC_IN_FLIGHT && !r->caller);
	assert(t->inflight);
	/* Only local reply state is retired. The peer still owns wire credit. */
	t->inflight--;
	crpc_release_slot(t, idx);
}

CRT_INTERNAL int crpc_submit(struct crpc_requester *t, uint32_t *idx)
{
	int slot;

	if (!t || !idx)
		return -EINVAL;
	if (t->fail_closed)
		return -EPROTO;
	slot = crpc_free_slot(t);
	if (slot < 0)
		return -EBUSY;
	memset(&t->req[slot], 0, sizeof(t->req[slot]));
	uint64_t bit = UINT64_C(1) << (slot % 64u);
	t->taken[slot / 64u] |= bit;
	t->queued[slot / 64u] |= bit;
	t->req[slot].state = CRPC_LOCAL_QUEUED;
	t->req[slot].taken = 1;
	if (t->slot_limit <= (uint32_t)slot)
		t->slot_limit = (uint32_t)slot + 1;
	*idx = (uint32_t)slot;
	return 0;
}

CRT_INTERNAL int crpc_admit(struct crpc_requester *t, uint32_t idx,
			     uint64_t *request_id)
{
	struct crpc_req *r;

	if (!t || !request_id || idx >= CONTROL_RPC_TABLE_CAP)
		return -EINVAL;
	r = &t->req[idx];
	if (!r->taken)
		return -EPROTO;
	if (t->fail_closed)
		return -EPROTO;
	if (r->state != CRPC_LOCAL_QUEUED)
		return crt_violation(&t->fail_closed, &t->violations);
	if (t->tombstones >= CONTROL_RPC_TOMBSTONE_MAX)
		return crt_violation(&t->fail_closed, &t->violations);
	if (!crpc_credit_may_admit(t->admitted_total, t->peer_credit_total,
				   t->window))
		return -EBUSY;
	if (r->caller && r->op == CRPC_OP_REPAIR_INLINE &&
	    crpc_inline_write_completes_on_post(t->payload[idx])) {
		int32_t expected = CRPC_SUBMIT_OPEN;

		/* There is credit and a reserved TX slot. From here the reactor
		 * owns the native post result, or it drops an abandoned write. */
		if (!__atomic_compare_exchange_n(&r->caller->submit_state, &expected,
						  CRPC_SUBMIT_POSTING, 0,
						  __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
			return -ECANCELED;
	}

	t->admitted_total++;
	t->next_request_id = t->admitted_total;
	t->queued[idx / 64u] &= ~(UINT64_C(1) << (idx % 64u));
	r->state = CRPC_IN_FLIGHT;
	r->request_id = t->next_request_id;
	*request_id = r->request_id;
	t->response_slot[r->request_id % CONTROL_RPC_TABLE_CAP] = idx;
	++t->inflight;
#if SYMRDMA_TRACE
	if (r->caller) {
		r->caller->trace_session_id = t->session_id;
		r->caller->trace_request_id = r->request_id;
	}
	if (t->inflight > t->peak_inflight)
		t->peak_inflight = t->inflight;
#endif
	return 0;
}

CRT_INTERNAL int crpc_credit_recv(struct crpc_requester *t,
				   uint64_t credit_total)
{
	if (!t)
		return -EINVAL;
	if (t->fail_closed)
		return -EPROTO;
	if (credit_total < t->peer_credit_total)
		return crt_violation(&t->fail_closed, &t->violations);

	if (credit_total > t->admitted_total)
		return crt_violation(&t->fail_closed, &t->violations);
	t->peer_credit_total = credit_total;
	return 0;
}

/* A delayed reply can outlive a modulo collision. Always verify the ID. */
CRT_INTERNAL uint32_t crpc_find_response(const struct crpc_requester *t, uint64_t id)
{
 uint32_t slot = t->response_slot[id % CONTROL_RPC_TABLE_CAP];
 if (t->req[slot].taken && t->req[slot].request_id == id)
  return slot;
 for (slot = 0; slot < t->slot_limit; slot++)
  if (t->req[slot].taken && t->req[slot].request_id == id)
   return slot;
 return CONTROL_RPC_TABLE_CAP;
}

CRT_INTERNAL int crpc_response_apply(struct crpc_requester *t,
                                      uint64_t session_id, uint64_t request_id,
                                      uint32_t i, int32_t status)
{
	if (!t)
		return -EINVAL;
	if (t->fail_closed)
		return -EPROTO;

	if (session_id != t->session_id)
		return -EPROTO;
	if (request_id == 0 || request_id > t->next_request_id)
		return crt_violation(&t->fail_closed, &t->violations);

 if (i < CONTROL_RPC_TABLE_CAP && t->req[i].taken &&
     t->req[i].request_id == request_id) {
  struct crpc_req *r = &t->req[i];
		if (r->replied_flag)
			return crt_violation(&t->fail_closed,
					      &t->violations);
		switch (r->state) {
		case CRPC_IN_FLIGHT:
			r->state = CRPC_REPLIED;
			break;
		case CRPC_TIMED_OUT_TOMBSTONE:

			if (t->tombstones == 0)
				return crt_violation(&t->fail_closed,
						      &t->violations);
			t->tombstones--;
			r->state = CRPC_LATE_REPLIED;
			break;
		case CRPC_CANCELLING:
		case CRPC_SESSION_DEAD:
			return 0;
		default:

			return crt_violation(&t->fail_closed,
					      &t->violations);
		}
		r->replied_flag = 1;
		r->status = status;
		return 0;
	}
	return crt_violation(&t->fail_closed, &t->violations);
}

CRT_INTERNAL int crpc_response_match(struct crpc_requester *t, uint64_t session_id,
                                     uint64_t request_id, int32_t status)
{
	uint32_t idx = t ? crpc_find_response(t, request_id) : CONTROL_RPC_TABLE_CAP;

	return crpc_response_apply(t, session_id, request_id, idx, status);
}

CRT_INTERNAL int crpc_req_timeout(struct crpc_requester *t, uint32_t idx)
{
	struct crpc_req *r;

	if (!t || idx >= CONTROL_RPC_TABLE_CAP)
		return -EINVAL;
	r = &t->req[idx];
	if (t->fail_closed)
		return -EPROTO;
	if (!r->taken || r->state != CRPC_IN_FLIGHT)
		return crt_violation(&t->fail_closed, &t->violations);

	if (r->has_reverse) {
		r->state = CRPC_CANCELLING;
		return 0;
	}
	r->state = CRPC_TIMED_OUT_TOMBSTONE;
	r->status = -ETIMEDOUT;
	t->tombstones++;
	if (t->tombstones >= CONTROL_RPC_TOMBSTONE_MAX)
		return crt_violation(&t->fail_closed, &t->violations);
	return 0;
}

CRT_INTERNAL int crpc_caller_done(struct crpc_requester *t, uint32_t idx)
{
	struct crpc_req *r;

	if (!t || idx >= CONTROL_RPC_TABLE_CAP)
		return -EINVAL;
	r = &t->req[idx];
	if (!r->taken)
		return crt_violation(&t->fail_closed, &t->violations);
	if (r->caller)

		return crt_violation(&t->fail_closed, &t->violations);
	switch (r->state) {
	case CRPC_REPLIED:
	case CRPC_LATE_REPLIED:
	case CRPC_SESSION_DEAD:
		break;
	default:

		return crt_violation(&t->fail_closed, &t->violations);
	}
	if (t->inflight)
		t->inflight--;
	crpc_release_slot(t, idx);
	return 0;
}

CRT_INTERNAL int crpc_session_fail(struct crpc_requester *t)
{
	uint32_t i, moved = 0;

	if (!t)
		return -EINVAL;
	for (i = 0; i < t->slot_limit; i++) {
		struct crpc_req *r = &t->req[i];

		if (!r->taken)
			continue;
		switch (r->state) {
		case CRPC_LOCAL_QUEUED:
		case CRPC_IN_FLIGHT:
		case CRPC_TIMED_OUT_TOMBSTONE:
		case CRPC_CANCELLING:
			if (r->state == CRPC_TIMED_OUT_TOMBSTONE) {
				if (t->tombstones == 0)
					return crt_violation(&t->fail_closed,
							      &t->violations);
				t->tombstones--;
			}
			t->queued[i / 64u] &= ~(UINT64_C(1) << (i % 64u));
			r->state = CRPC_SESSION_DEAD;
			if (r->status == 0)
				r->status = -ECONNRESET;
			moved++;
			break;
		case CRPC_REPLIED:
		case CRPC_LATE_REPLIED:
		case CRPC_SESSION_DEAD:
		default:
			break;
		}
	}
	return (int)moved;
}

#if SYMRDMA_TRACE
CRT_INTERNAL uint32_t crpc_peak_inflight(const struct crpc_requester *t)
{
	return t ? t->peak_inflight : 0;
}
#endif

CRT_INTERNAL uint32_t crpc_inflight(const struct crpc_requester *t)
{
	return t ? t->inflight : 0;
}

CRT_INTERNAL int crpc_deadline_scan(const struct crpc_requester *t,
				     uint64_t now_us, uint32_t *out_idx,
				     uint32_t out_max)
{
	uint32_t i, n = 0;

	if (!t || (!out_idx && out_max > 0))
		return -EINVAL;
	for (i = 0; i < t->slot_limit && n < out_max; i++) {
		const struct crpc_req *r = &t->req[i];

		if (r->taken && r->state == CRPC_IN_FLIGHT &&
		    r->deadline_us != 0 && now_us >= r->deadline_us)
			out_idx[n++] = i;
	}
	return (int)n;
}

CRT_INTERNAL void crpc_owner_init(struct crpc_owner *o, uint64_t session_id,
				   uint32_t window)
{
	memset(o, 0, sizeof(*o));
	o->session_id = session_id;
	o->window = window;
}

CRT_INTERNAL int crpc_owner_admit(struct crpc_owner *o)
{
	if (!o)
		return -EINVAL;
	if (o->fail_closed) {
		crt_log("rown violation site=admit (already fail_closed) admin=%llu rel=%llu",
			 (unsigned long long)o->admitted_total,
			 (unsigned long long)o->released_total);
		return -EPROTO;
	}
	o->admitted_total++;
	return 0;
}

CRT_INTERNAL int crpc_owner_release(struct crpc_owner *o)
{
	if (!o)
		return -EINVAL;
	if (o->fail_closed)
		return -EPROTO;

	if (o->released_total >= o->admitted_total) {
		crt_log("rown violation site=release admin=%llu rel=%llu",
			 (unsigned long long)o->admitted_total,
			 (unsigned long long)o->released_total);
		return crt_violation(&o->fail_closed, &o->violations);
	}
	o->released_total++;
	return 0;
}

CRT_INTERNAL uint64_t crpc_owner_credit(const struct crpc_owner *o)
{
	return o ? o->released_total : 0;
}

CRT_INTERNAL int crpc_owner_check_request_id(struct crpc_owner *o,
					      uint64_t request_id)
{
	if (!o)
		return -EINVAL;
	if (o->fail_closed)
		return -EPROTO;
	if (request_id == 0 || request_id <= o->last_request_id) {
		crt_log("rown violation site=request_id id=%llu last=%llu",
			 (unsigned long long)request_id,
			 (unsigned long long)o->last_request_id);
		return crt_violation(&o->fail_closed, &o->violations);
	}
	if (request_id > o->released_total + (uint64_t)o->window) {
		crt_log("rown violation site=window id=%llu rel=%llu w=%u",
			 (unsigned long long)request_id,
			 (unsigned long long)o->released_total, o->window);
		return crt_violation(&o->fail_closed, &o->violations);
	}
	o->last_request_id = request_id;
	return 0;
}
