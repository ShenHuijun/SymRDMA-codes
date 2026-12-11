/* SPDX-License-Identifier: GPL-2.0 */
/* SymRDMA userspace datapath runtime: ctx/cq/qp registry, CQ poll scheduler,
 * gate/ready queues, QP/context lifecycle teardown, and RDV gate bridge. */

#define _GNU_SOURCE
#include <assert.h>
#include <dlfcn.h>
#include <endian.h>
#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>
#include <infiniband/verbs.h>
#include "engine/internal.h"
#include "datapath/order_hooks.h"
#include "core/inject.h"
#include "control/endpoint_registry.h"
#include "engine/progress.h"
#include "engine/identity.h"
#include "rdv/sendrecv.h"
#include "rdv/rendezvous.h"
#include "verbs/native_notify.h"
#include "verbs/qp_conn.h"

/* State remains borrowed while a control RPC runs. Other independent QPs and
 * CQ consumers may progress under the API gate during this bounded wait. */
static int npr_wait_repair(uint32_t key, uint64_t va, int dir, uint32_t len, void *data)
{
	unsigned depth = npr_progress_wait_begin();
	int rc = npr_fault_repair_gate_wait(key, (unsigned long)(va / SYMRDMA_PAGE_SIZE));
	if (!rc)
		rc = sir_remote_repair(key, va, dir, len, data);
	int err = errno;
	npr_progress_wait_end(depth);
	errno = err;
	return rc;
}

static int npr_wait_repair_batch(uint32_t key, const struct sir_repair_span *sp,
				 uint32_t n, uint8_t *status)
{
	unsigned depth = npr_progress_wait_begin();
	int rc = sir_remote_repair_batch(key, sp, n, status);
	int err = errno;
	npr_progress_wait_end(depth);
	errno = err;
	return rc;
}

static int npr_wait_atomic(uint32_t key, uint64_t va, int kind,
			   uint64_t cmp, uint64_t arg, uint64_t *old)
{
	unsigned depth = npr_progress_wait_begin();
	int rc = sir_remote_atomic(key, va, kind, cmp, arg, old);
	int err = errno;
	npr_progress_wait_end(depth);
	errno = err;
	return rc;
}

static pthread_mutex_t list_mu = PTHREAD_MUTEX_INITIALIZER;

struct npr_ctx_entry *npr_ctx_list;

enum npr_stat {
#define NPR_ES_ENUM(k, n, d) NPR_STAT_##k,
	NPRDMA_ENGINE_STAT_LIST(NPR_ES_ENUM)
#undef NPR_ES_ENUM
	NPR_STAT_MAX,
};

#if SYMRDMA_STATS == 2
static unsigned long npr_stats[NPR_STAT_MAX];

static void npr_stat_inc(enum npr_stat s);
static void npr_stat_add(enum npr_stat s, unsigned long v);
#define npr_stat_value(s) npr_stats[(s)]
#elif SYMRDMA_STATS == 1
_Static_assert(NPR_STAT_MAX <= 64, "npr_stat_seen bitmap holds at most 64 stats");
static uint64_t npr_stat_seen;

static inline void npr_stat_inc(enum npr_stat s)
{
	uint64_t bit = 1ULL << (unsigned)s;

	if (__builtin_expect(!(npr_stat_seen & bit), 0))
		npr_stat_seen |= bit;
}
static inline void npr_stat_add(enum npr_stat s, unsigned long v)
{
	if (v)
		npr_stat_inc(s);
}
#define npr_stat_value(s) ((unsigned long)((npr_stat_seen >> (unsigned)(s)) & 1ULL))
#else
#define npr_stat_inc(s) ((void)0)
#define npr_stat_add(s, v) ((void)0)
#define npr_stat_value(s) 0UL
#endif

struct npr_none_ready {
	struct npr_none_ready *next;
	struct ibv_wc wc;
	uint8_t notification_seen;
	uint8_t software_solicited;
};

static int npr_dp_wwi_data_complete(struct npr_cq_entry *, struct npr_poll_output *,
				    const struct ibv_wc *);
static void npr_rdv_native_ctx_stopped(struct npr_ctx_entry *);
static int npr_dp_chunk_complete(struct npr_cq_entry *, struct npr_poll_output *,
				 const struct ibv_wc *);

static int npr_none_publish_raw(struct npr_cq_entry *cq, struct npr_poll_output *out,
				const struct ibv_wc *wc)
{
	if (out && out->delivered < out->capacity) {
		out->wc[out->delivered++] = *wc;
		npr_dp_order_complete(cq, wc);
		return 0;
	}
	struct npr_none_ready *r = malloc(sizeof(*r));
	if (!r) {
		errno = ENOMEM;
		return -1;
	}
	r->next = NULL;
	r->wc = *wc;
	r->notification_seen = 0;
	r->software_solicited = 0;
	if (cq->none_ready_last)
		cq->none_ready_last->next = r;
	else
		cq->none_ready_first = r;
	cq->none_ready_last = r;
	npr_dp_order_complete(cq, wc);
	if (__builtin_expect(cq->none_public_events, 0))
		npr_progress_ready(cq->cq);
	return 0;
}

static int npr_none_publish_to(struct npr_cq_entry *cq, struct npr_poll_output *out,
			       const struct ibv_wc *wc)
{
	if (__builtin_expect((wc->wr_id & UINT64_C(0xffffffff00000000)) ==
			     UINT64_C(0x43484e4b00000000), 0))
		if (npr_dp_chunk_complete(cq, out, wc))
			return 0;
	if (__builtin_expect((wc->wr_id & UINT64_C(0xffffffff00000000)) ==
			     UINT64_C(0x5757494400000000), 0))
		if (npr_dp_wwi_data_complete(cq, out, wc))
			return 0;
#if SYMRDMA_ORDERING
	return npr_dp_order_complete_to(cq, out, wc);
#else
	return npr_none_publish_raw(cq, out, wc);
#endif
}

static int npr_none_publish_wc(struct npr_cq_entry *cq, const struct ibv_wc *wc)
{
	return npr_none_publish_to(cq, cq->callback_output, wc);
}

/* Cells never move while an owner holds a pointer. Logical FIFO links are
 * independent of storage so completed invisible work retires cleanly. */
static void npr_gate_init(struct npr_cq_entry *ce)
{
	unsigned i;
	if (ce->gate_initialized)
		return;
	ce->first = ce->last = NULL;
	ce->free_primary = ce->cap ? ce->ring : NULL;
	ce->free_ready = ce->ready_cap ? ce->ready_overflow : NULL;
	for (i = 0; i < ce->cap; i++) {
		ce->ring[i].cq_owner = ce;
		ce->ring[i].free_next = i + 1 < ce->cap ? &ce->ring[i + 1] : NULL;
	}
	for (i = 0; i < ce->ready_cap; i++) {
		ce->ready_overflow[i].cq_owner = ce;
		ce->ready_overflow[i].spill = 1;
		ce->ready_overflow[i].free_next =
			i + 1 < ce->ready_cap ? &ce->ready_overflow[i + 1] : NULL;
	}
	ce->gate_initialized = 1;
}

static void npr_gate_free_cell(struct npr_gate_item *g)
{
	struct npr_cq_entry *ce = g->cq_owner;
	if (!g->allocated || g->linked || g->owner_refs)
		return;
	g->allocated = 0;
#if SYMRDMA_ORDERING
	if (g->heap) {
		ce->n--;
		free(g);
		return;
	}
#endif
	if (g->spill) {
		g->free_next = ce->free_ready;
		ce->free_ready = g;
		ce->ready_n--;
	} else {
		g->free_next = ce->free_primary;
		ce->free_primary = g;
		ce->n--;
	}
}

static void npr_gate_unlink(struct npr_gate_item *g)
{
	struct npr_cq_entry *ce = g->cq_owner;
	if (!g->linked)
		return;
	if (g->prev)
		g->prev->next = g->next;
	else
		ce->first = g->next;
	if (g->next)
		g->next->prev = g->prev;
	else
		ce->last = g->prev;
	g->linked = 0;
	g->consumed = 1;
	ce->head = ce->first && !ce->first->spill
#if SYMRDMA_ORDERING
		&& !ce->first->heap
#endif
		? (unsigned)(ce->first - ce->ring) : 0;
	npr_gate_free_cell(g);
}

void npr_gate_get(struct npr_gate_item *g)
{
	if (g && g->allocated)
		g->owner_refs++;
}

void npr_gate_put(struct npr_gate_item *g)
{
	if (!g)
		return;
	if (!g->allocated || !g->owner_refs) {
		npr_log_emit("[nprdma] gate owner reference underflow\n");
		return;
	}
	g->owner_refs--;
	if (!g->owner_refs && g->linked && g->ready && !g->visible)
		npr_gate_unlink(g);
	else
		npr_gate_free_cell(g);
}

void npr_gate_set_lane(struct npr_gate_item *g, unsigned lane)
{
	if (g)
		g->lane = lane;
}

static void npr_gate_retire_hidden(struct npr_cq_entry *ce)
{
	struct npr_gate_item *g, *next;
	npr_gate_init(ce);
	for (g = ce->first; g; g = next) {
		next = g->next;
		if (g->ready && !g->visible)
			npr_gate_unlink(g);
	}
}

static int npr_gate_full(const struct npr_cq_entry *ce)
{
	return ce->n >= ce->cap;
}

static int npr_gate_raw_full(const struct npr_cq_entry *ce)
{
	return npr_gate_full(ce) && ce->ready_n >= ce->ready_cap;
}

static int npr_gate_blocked(struct npr_cq_entry *ce,
			    struct npr_gate_item *g, int notification)
{
#if !SYMRDMA_ORDERING
	(void)ce;
	(void)g;
	(void)notification;
	return 0;
#else
	for (struct npr_gate_item *p = ce->first; p && p != g; p = p->next)
		if ((!notification || !p->ready) && p->wc.qp_num == g->wc.qp_num &&
		    p->lane == g->lane &&
		    (!p->generation || !g->generation || p->generation == g->generation) &&
		    (!p->connection_epoch || !g->connection_epoch ||
		     p->connection_epoch == g->connection_epoch))
			return 1;
	return 0;
#endif
}

static struct npr_gate_item *npr_gate_take(struct npr_cq_entry *ce, int spill)
{
	struct npr_gate_item *g, **free_list;
	npr_gate_init(ce);
	free_list = spill ? &ce->free_ready : &ce->free_primary;
	g = *free_list;
#if SYMRDMA_ORDERING
	if (!g && !spill) {
		g = calloc(1, sizeof(*g));
		if (!g)
			return NULL;
		g->heap = 1;
	} else
#endif
	{
		if (!g)
			return NULL;
		*free_list = g->free_next;
		memset(g, 0, sizeof(*g));
	}
	g->cq_owner = ce;
	g->spill = spill;
	g->allocated = g->linked = 1;
	g->prev = ce->last;
	g->sequence = ce->gate_sequence++;
	if (ce->last)
		ce->last->next = g;
	else
		ce->first = g;
	ce->last = g;
	if (spill)
		ce->ready_n++;
	else
		ce->n++;
	return g;
}

struct npr_gate_item *npr_gate_reserve_raw(struct npr_cq_entry *ce)
{
	if (!ce)
		return NULL;
	npr_gate_init(ce);
	if (npr_gate_full(ce))
		npr_gate_retire_hidden(ce);
	if (npr_gate_raw_full(ce))
		return NULL;
	return npr_gate_take(ce, npr_gate_full(ce));
}

int npr_gate_push_wc_lane(struct npr_cq_entry *ce, const struct ibv_wc *wc, unsigned lane)
{
	struct npr_gate_item *g = npr_gate_reserve_raw(ce);
	if (!g)
		return -1;
	g->wc = *wc;
	g->lane = lane;
	g->ready = g->visible = 1;
	return 0;
}

struct npr_gate_item *npr_gate_reserve(struct npr_cq_entry *ce)
{
	if (!ce)
		return NULL;
	npr_gate_init(ce);
	if (npr_gate_full(ce))
		npr_gate_retire_hidden(ce);
	if (!SYMRDMA_ORDERING && npr_gate_full(ce))
		return NULL;
	return npr_gate_take(ce, 0);
}

int npr_gate_next_notification(struct npr_cq_entry *ce, struct ibv_wc *wc, unsigned *solicited)
{
	struct npr_none_ready *r;
	for (r = ce->none_ready_first; r; r = r->next) {
		if (r->notification_seen)
			continue;
		r->notification_seen = 1;
		*wc = r->wc;
		if (solicited)
			*solicited = r->software_solicited;
		return 1;
	}
	struct npr_gate_item *g, *next;
	npr_gate_init(ce);
	for (g = ce->first; g; g = next) {
		next = g->next;
		if (g->ready && !g->visible) {
			npr_gate_unlink(g);
			continue;
		}
		if (!g->ready || !g->visible || g->notification_seen || npr_gate_blocked(ce, g, 1))
			continue;
		g->notification_seen = 1;
		*wc = g->wc;
		if (solicited)
			*solicited = g->software_solicited;
		return 1;
	}
	return 0;
}

int npr_gate_pop(struct npr_cq_entry *ce, struct ibv_wc *wc)
{
	if (ce->none_ready_first) {
		struct npr_none_ready *r = ce->none_ready_first;
		ce->none_ready_first = r->next;
		if (!r->next)
			ce->none_ready_last = NULL;
		*wc = r->wc;
		free(r);
		return 1;
	}
	struct npr_gate_item *g, *next;
	npr_gate_init(ce);
	for (g = ce->first; g; g = next) {
		next = g->next;
		if (g->ready && !g->visible) {
			npr_gate_unlink(g);
			continue;
		}
		if (!g->ready || npr_gate_blocked(ce, g, 0))
			continue;
		*wc = g->wc;
		npr_gate_unlink(g);
		return 1;
	}
	return 0;
}

struct npr_cq_entry *npr_cq_get(struct npr_ctx_entry *ce, struct ibv_cq *cq)
{
	struct npr_cq_entry *e;

	for (e = ce->cqs; e; e = e->next)
		if (e->cq == cq)
			return e;
	pthread_mutex_lock(&list_mu);
	for (e = ce->cqs; e; e = e->next) {
		if (e->cq == cq) {
			pthread_mutex_unlock(&list_mu);
			return e;
		}
	}
	e = calloc(1, sizeof(*e));
	if (e) {
		e->cq = cq;
		e->cap = NPR_GATE_DEFAULT;
		e->ring = calloc(e->cap, sizeof(*e->ring));
		e->ready_cap = cq->cqe > 0 ? (unsigned)cq->cqe : NPR_GATE_DEFAULT;
		e->ready_overflow = calloc(e->ready_cap, sizeof(*e->ready_overflow));
		if (!e->ring || !e->ready_overflow) {
			free(e->ring);
			free(e->ready_overflow);
			free(e);
			e = NULL;
		} else {
			e->next = ce->cqs;
			ce->cqs = e;
		}
	}
	pthread_mutex_unlock(&list_mu);
	return e;
}

void npr_cq_note_depth(struct npr_ctx_entry *ce, struct ibv_cq *cq, int app_cqe)
{
	struct npr_cq_entry *e = npr_cq_get(ce, cq);
	unsigned want;
	struct npr_gate_item *ring;

	if (!e || app_cqe <= 0)
		return;
	want = (unsigned)app_cqe * 3 + NPR_GATE_SLACK;
	if (want <= e->cap || e->n || e->ready_n)
		return;
	ring = calloc(want, sizeof(*ring));
	if (!ring)
		return;
	pthread_mutex_lock(&list_mu);
	free(e->ring);
	e->ring = ring;
	e->cap = want;
	e->head = 0;
	e->n = 0;
	e->gate_initialized = 0;
	pthread_mutex_unlock(&list_mu);
}

int npr_qp_sig_all(struct npr_ctx_entry *ce, struct ibv_qp *qp)
{
	struct npr_qp_state *q;
	struct npr_sq_depth *d;

	for (q = ce->qps; q; q = q->next)
		if (q->qp == qp)
			return q->sq_sig_all;
	for (d = ce->depths; d; d = d->next)
		if (d->qp == qp)
			return d->sq_sig_all;
	return 0;
}

void npr_qp_note_sig_all(struct npr_ctx_entry *ce, struct ibv_qp *qp, int all)
{
	npr_none_ring_qp_create(ce, qp, 0, all);
	npr_none_write_qp_create(ce, qp, 0, all);
	npr_none_version_qp_create(ce, qp, 0, all);
#if SYMRDMA_ORDERING
	npr_dp_order_qp_note_sig_all(ce, qp, all);
#endif
	struct npr_qp_state *q;
	struct npr_sq_depth *d;

	for (d = ce->depths; d; d = d->next)
		if (d->qp == qp) {
			d->sq_sig_all = !!all;
			break;
		}
	for (q = ce->qps; q; q = q->next)
		if (q->qp == qp)
			q->sq_sig_all = !!all;
}

static struct npr_qp_state *npr_qp_get(struct npr_ctx_entry *ce, struct ibv_qp *qp)
{
	struct npr_qp_state *q;

	for (q = ce->qps; q; q = q->next)
		if (q->qp == qp)
			return q;
	pthread_mutex_lock(&list_mu);
	for (q = ce->qps; q; q = q->next) {
		if (q->qp == qp) {
			pthread_mutex_unlock(&list_mu);
			return q;
		}
	}
	for (struct npr_qp_state **pp = &ce->dead_qps; *pp; pp = &(*pp)->next) {
		if ((*pp)->lifecycle_refs)
			continue;
		q = *pp;
		*pp = q->next;
		memset(q, 0, sizeof(*q));
		q->qp = qp;
		q->qp_num = qp->qp_num;
		q->send_cq = qp->send_cq;
		q->sq_sig_all = npr_qp_sig_all(ce, qp);
		npr_stat_inc(NPR_STAT_QP_REBORN);
		q->next = ce->qps;
		ce->qps = q;
		pthread_mutex_unlock(&list_mu);
		return q;
	}
	q = calloc(1, sizeof(*q));
	if (q) {
		q->sq_sig_all = npr_qp_sig_all(ce, qp);
		q->qp = qp;
		q->qp_num = qp->qp_num;
		q->send_cq = qp->send_cq;
		q->next = ce->qps;
		ce->qps = q;
	}
	pthread_mutex_unlock(&list_mu);
	return q;
}

struct npr_qp_state *npr_qp_state_find(struct npr_ctx_entry *ce, struct ibv_qp *qp)
{
	for (struct npr_qp_state *q = ce->qps; q; q = q->next)
		if (q->qp == qp)
			return q;
	return NULL;
}

struct npr_qp_state *npr_qp_state_reserve(unsigned depth, int sig_all)
{
	(void)depth;
	struct npr_qp_state *q = calloc(1, sizeof(*q));
	if (!q)
		return NULL;
	q->sq_sig_all = !!sig_all;
	return q;
}

void npr_qp_state_abort(struct npr_qp_state *q)
{
	free(q);
}

void npr_qp_state_commit(struct npr_ctx_entry *ce, struct npr_qp_state *q, struct ibv_qp *qp)
{
	q->qp = qp;
	q->qp_num = qp->qp_num;
	q->send_cq = qp->send_cq;
	pthread_mutex_lock(&list_mu);
	q->next = ce->qps;
	ce->qps = q;
	pthread_mutex_unlock(&list_mu);
}

void npr_qp_note_depth(struct npr_ctx_entry *ce, struct ibv_qp *qp, unsigned app_depth)
{
	npr_none_ring_qp_create(ce, qp, app_depth, -1);
	npr_none_write_qp_create(ce, qp, app_depth, -1);
	npr_none_version_qp_create(ce, qp, app_depth, -1);
	struct npr_sq_depth *d;

	for (d = ce->depths; d; d = d->next)
		if (d->qp == qp) {
			d->app_depth = app_depth;
			return;
		}
	pthread_mutex_lock(&list_mu);
	d = calloc(1, sizeof(*d));
	if (d) {
		d->qp = qp;
		d->app_depth = app_depth;
		d->next = ce->depths;
		ce->depths = d;
	}
	pthread_mutex_unlock(&list_mu);
}

struct npr_ctx_entry *npr_ctx_get(struct ibv_context *ctx)
{
	struct npr_ctx_entry *e;

	for (e = npr_ctx_list; e; e = e->next)
		if (e->ctx == ctx)
			return e;
	pthread_mutex_lock(&list_mu);
	for (e = npr_ctx_list; e; e = e->next) {
		if (e->ctx == ctx) {
			pthread_mutex_unlock(&list_mu);
			return e;
		}
	}
	e = calloc(1, sizeof(*e));
	if (e) {
		e->ctx = ctx;
		e->next = npr_ctx_list;
		npr_ctx_list = e;
	}
	pthread_mutex_unlock(&list_mu);
	return e;
}

/* Reserve MR ref before PIN can yield; cleanup observes the in-progress bit. */
static int npr_prehold_pin(struct npr_prehold *ph, const struct mr_entry *m,
			   uint64_t va, uint64_t len)
{
	memset(ph, 0, sizeof(*ph));
	if (npr_sr_mr_get(m))
		return -1;
	ph->mr = m;
	ph->va = va;
	ph->len = len;
	ph->mr_ref = 1;
	ph->pinning = 1;
	int rc = npr_local_pin(m, va, len);
	int saved = errno;
	ph->pinned = !rc;
	ph->pinning = 0;
	if (rc) {
		npr_sr_mr_put(m);
		memset(ph, 0, sizeof(*ph));
	}
	errno = saved;
	return rc;
}

static int npr_prehold_release(struct npr_prehold *ph)
{
	if (ph->pinning)
		return -1;
	if (ph->pinned && npr_sr_unpin(ph->mr, ph->va, ph->len))
		return -1;
	ph->pinned = 0;
	if (ph->mr_ref)
		npr_sr_mr_put(ph->mr);
	memset(ph, 0, sizeof(*ph));
	return 0;
}

#include "datapath/repair_core.inc"
#include "datapath/interop.inc"
#include "datapath/read_ring.inc"
#include "datapath/write.inc"
#include "datapath/version.inc"
#include "datapath/chunk.inc"
#include "datapath/atomic.inc"
#include "datapath/wr_decode.h"
#include "datapath/wwi.inc"
#include "datapath/order.inc"

static void npr_identity_finish_job(void *opaque)
{
	struct npr_identity *id = opaque;
	int canceled = id->state == NPR_ID_CANCELED, rc = 0;
	if (!canceled && id->spec.kind != NPR_ID_INTERNAL && !id->item) {
		struct npr_cq_entry *cqe = npr_cq_get(id->ce, id->cq);
		id->item = cqe ? npr_gate_reserve_raw(cqe) : NULL;
		if (!id->item) {
			npr_identity_cleanup_retry(id);
			return;
		}
		npr_gate_get(id->item);
		npr_gate_set_lane(id->item, id->spec.lane);
		id->item->generation = id->generation;
		id->item->wc = id->wc;
	}
	if (id->spec.resource && id->spec.release)
		rc = id->spec.release(id->spec.resource);
	if (rc > 0) {
		id->state = canceled ? NPR_ID_CANCELED : NPR_ID_CLEANUP;
		npr_identity_cleanup_retry(id);
		return;
	}
	id->spec.resource = NULL;
	if (rc < 0)
		id->wc.status = IBV_WC_GENERAL_ERR;
	if (!canceled && id->item) {
		id->item->wc = id->wc;
		id->item->visible = id->spec.visible || id->wc.status != IBV_WC_SUCCESS;
		id->item->ready = 1;
		npr_gate_put(id->item);
		id->item = NULL;
	}
	npr_progress_owner_end(id->progress_ticket);
	npr_identity_retire(id);
}

void npr_identity_progress(struct npr_ctx_entry *ce)
{
	struct npr_identity *id = npr_identity_pending(ce);
	if (!id)
		return;
	npr_identity_cleanup_claim(id);
	if (npr_progress_submit_for(id->cq, npr_identity_finish_job, id))
		npr_identity_cleanup_retry(id);
}

static void npr_identity_raw_complete(struct npr_identity *id, struct npr_cq_entry *cqe,
				      const struct ibv_wc *wc)
{
	id->wc = *wc;
	id->wc.wr_id = id->spec.user_wr_id;
	if (wc->status != IBV_WC_SUCCESS)
		id->wc.opcode = id->spec.opcode;
	if (!id->progress_ticket)
		id->progress_ticket = npr_progress_owner_begin(id->cq);
	id->item = npr_gate_reserve_raw(cqe);
	if (!id->item) {
		id->state = NPR_ID_CLEANUP;
		npr_identity_cleanup_retry(id);
		return;
	}
	npr_gate_get(id->item);
	npr_gate_set_lane(id->item, id->spec.lane);
	id->item->generation = id->generation;
	id->item->wc = id->wc;
	id->state = NPR_ID_CLEANUP;
	npr_identity_cleanup_claim(id);
	if (!id->spec.resource) {
		npr_identity_finish_job(id);
		return;
	}
	if (npr_progress_submit_for(id->cq, npr_identity_finish_job, id))
		npr_identity_cleanup_retry(id);
}

static void npr_engine_identity_complete(struct npr_ctx_entry *ce, struct npr_cq_entry *cqe,
					 struct npr_identity *id, const struct ibv_wc *native)
{
	(void)ce;
	enum npr_identity_kind kind = id->spec.kind;
	struct ibv_wc wc = *native;
	wc.wr_id = id->spec.user_wr_id;
	if (wc.status != IBV_WC_SUCCESS)
		wc.opcode = id->spec.opcode;
	if (kind == NPR_ID_INTERNAL) {
		id->wc = wc;
		id->state = NPR_ID_CLEANUP;
		npr_identity_cleanup_retry(id);
		return;
	}
	if (kind == NPR_ID_PASS || kind == NPR_ID_SEND || kind == NPR_ID_RECV) {
		npr_identity_raw_complete(id, cqe, &wc);
		return;
	}
	npr_identity_retire(id);
}

static int npr_read_cover_flush(struct npr_ctx_entry *ce, struct npr_cq_entry *cq,
				int foreground, struct ibv_qp *covered_app_qp)
{
	npr_dp_deferred_progress(ce, cq);
	if (ce->closing)
		return 0;
	int posted = npr_none_read_flush(ce, cq, foreground, covered_app_qp);
	if (posted < 0)
		return -1;
	int write_posted = npr_none_write_flush(ce, cq, foreground, covered_app_qp);
	if (write_posted < 0)
		return -1;
	posted += write_posted;
	int version_posted = npr_none_version_flush(ce, cq);
	if (version_posted < 0)
		return -1;
	posted += version_posted;
	return posted;
}

static inline int npr_cq_public_events(const struct npr_cq_entry *cq)
{
	return cq->none_public_events;
}

static int npr_native_batch_next(struct npr_ctx_entry *ce, struct npr_cq_entry *cq,
				 const struct ibv_wc **wc)
{
	if (cq->none_native_pos == cq->none_native_count) {
		int n = ce->real_poll_cq(cq->cq, 16, cq->none_native_wc);
		if (n <= 0)
			return n;
		cq->none_native_count = (unsigned)n;
		cq->none_native_pos = 0;
	}
	*wc = &cq->none_native_wc[cq->none_native_pos++];
	return 1;
}

static int npr_native_cq_next(struct npr_ctx_entry *ce, struct npr_cq_entry *cq,
			      int allow_batch, struct ibv_wc *wc)
{
	if (cq->none_native_pos < cq->none_native_count ||
	    (allow_batch && !cq->none_public_events && !cq->none_generic_poll)) {
		const struct ibv_wc *native;
		int n = npr_native_batch_next(ce, cq, &native);
		if (n > 0)
			*wc = *native;
		return n;
	}
	return ce->real_poll_cq(cq->cq, 1, wc);
}

static void npr_native_cq_discard_qp(struct npr_cq_entry *cq, uint32_t number)
{
	unsigned keep = 0;
	for (unsigned i = cq->none_native_pos; i < cq->none_native_count; i++)
		if (cq->none_native_wc[i].qp_num != number)
			cq->none_native_wc[keep++] = cq->none_native_wc[i];
	cq->none_native_pos = 0;
	cq->none_native_count = keep;
}

enum { NPR_VERSION_DRAIN_GENERAL = 2 };

static int npr_drain_version_cq(struct npr_ctx_entry *ce, struct npr_cq_entry *cq,
				struct npr_none_version_qp *q, struct npr_poll_output *out)
{
	int rc;
	if (q->retry_slots) {
		rc = nv_resume_one(q, cq, out);
		if (rc) {
			errno = -rc;
			return -1;
		}
		if (cq->none_version_general)
			return NPR_VERSION_DRAIN_GENERAL;
	}
	while (out->delivered < out->capacity) {
		const struct ibv_wc *wc;
		int n = npr_native_batch_next(ce, cq, &wc);
		if (n < 0)
			return -1;
		if (!n) {
			if (cq->none_version_general)
				return ce->closing ? 0 : NPR_VERSION_DRAIN_GENERAL;
			n = nv_flush_one(q);
			if (n < 0)
				return -1;
			if (n)
				continue;
			return 0;
		}
		rc = npr_none_version_wc(ce, cq, wc, out);
		if (rc < 0) {
			errno = -rc;
			return -1;
		}
		if (!rc) {
			assert(cq->none_native_pos);
			cq->none_native_pos--;
			cq->none_version_general = 1;
			return NPR_VERSION_DRAIN_GENERAL;
		}
		if (cq->none_version_general)
			return NPR_VERSION_DRAIN_GENERAL;
	}
	return 0;
}

static int npr_drain_cq_observed(struct npr_ctx_entry *ce, struct npr_cq_entry *cqe,
				 int *observed, int foreground)
{
	static unsigned long invalid_count;
	struct ibv_qp *covered_app_qp = NULL;
	struct ibv_wc wc;
	if (cqe->boot_busy)
		return 0;
	if (!foreground || !cqe->callback_output)
		npr_identity_progress(ce);
	int resumed = npr_none_ring_resume(ce, cqe);
	if (resumed < 0) {
		errno = -resumed;
		return -1;
	}
	resumed = npr_none_write_resume(ce, cqe);
	if (resumed < 0) {
		errno = -resumed;
		return -1;
	}
	resumed = npr_none_version_resume(ce, cqe);
	if (resumed < 0) {
		errno = -resumed;
		return -1;
	}
	for (;;) {
		struct npr_identity *id;
		int n;
		if (cqe->callback_output &&
		    cqe->callback_output->delivered >= cqe->callback_output->capacity)
			return 0;
		if (npr_gate_raw_full(cqe))
			return 0;
		n = npr_native_cq_next(ce, cqe, foreground, &wc);
		if (n < 0)
			return -1;
		if (!n) {
			int posted = npr_read_cover_flush(ce, cqe, foreground, covered_app_qp);
			if (posted < 0)
				return -1;
			if (posted)
				continue;
			if (npr_cq_public_events(cqe))
				npr_progress_cq_drained(cqe->cq);
			return 0;
		}
		if (observed)
			*observed = 1;
		if ((wc.wr_id & NPR_BOOT_WRID_MASK) == NPR_BOOT_WRID_MAGIC) {
			if (npr_cq_public_events(cqe))
				npr_progress_cq_observed(cqe->cq);
			continue;
		}
		int version_done = npr_none_version_wc(ce, cqe, &wc, cqe->callback_output);
		if (version_done) {
			if (version_done < 0) {
				errno = -version_done;
				return -1;
			}
			if (npr_cq_public_events(cqe))
				npr_progress_cq_observed(cqe->cq);
			continue;
		}
		int write_done = npr_none_write_wc(ce, cqe, &wc);
		if (write_done) {
			if (write_done < 0) {
				errno = -write_done;
				return -1;
			}
			if (wc.status == IBV_WC_SUCCESS && (wc.wr_id & NPR_NW_PROOF))
				covered_app_qp = nw_memo->qp;
			if (npr_cq_public_events(cqe))
				npr_progress_cq_observed(cqe->cq);
			continue;
		}
		int ring = npr_none_ring_wc(ce, cqe, &wc);
		if (ring) {
			if (ring < 0) {
				errno = -ring;
				return -1;
			}
			if (wc.status == IBV_WC_SUCCESS && !(wc.wr_id & NPR_NONE_RING_COVER))
				covered_app_qp = none_read_memo->qp;
			if (npr_cq_public_events(cqe))
				npr_progress_cq_observed(cqe->cq);
			continue;
		}
		if (npr_dp_wwi_notify_wc(ce, cqe, &wc, cqe->callback_output)) {
			if (npr_cq_public_events(cqe))
				npr_progress_cq_observed(cqe->cq);
			continue;
		}
		if (npr_dp_interop_wc(ce, cqe, &wc, cqe->callback_output)) {
			if (npr_cq_public_events(cqe))
				npr_progress_cq_observed(cqe->cq);
			continue;
		}
#if SYMRDMA_ORDERING
		if (npr_dp_order_native_wc(ce, cqe, &wc, cqe->callback_output)) {
			if (npr_cq_public_events(cqe))
				npr_progress_cq_observed(cqe->cq);
			continue;
		}
#endif
		cqe->none_generic_poll = 1;
		cqe->none_version_general = 1;
		id = npr_identity_resolve(ce, cqe->cq, &wc);
		if (!id) {
			invalid_count++;
			if (debug_on() && invalid_count <= 32)
				fprintf(stderr,
					"[nprdma] rejected native WC identity token=%llu qp=%u status=%u count=%lu\n",
					(unsigned long long)wc.wr_id, wc.qp_num, wc.status,
					invalid_count);
			if (npr_cq_public_events(cqe))
				npr_progress_cq_observed(cqe->cq);
			continue;
		}
		id->progress_ticket = npr_progress_owner_begin(cqe->cq);
		npr_engine_identity_complete(ce, cqe, id, &wc);
		if (npr_cq_public_events(cqe))
			npr_progress_cq_observed(cqe->cq);
	}
}

int npr_drain_cq(struct npr_ctx_entry *ce, struct npr_cq_entry *cqe)
{
	int observed = 0;
	npr_progress_no_yield_enter();
	int rc = npr_drain_cq_observed(ce, cqe, &observed, 0);
	npr_progress_no_yield_leave();
	return rc;
}

static void npr_poll_drain_ready(struct npr_cq_entry *cq, struct npr_poll_output *out)
{
	while (out->delivered < out->capacity && (cq->first || cq->none_ready_first) &&
	       npr_gate_pop(cq, &out->wc[out->delivered]))
		out->delivered++;
}

int npr_poll_verified_cq(struct npr_ctx_entry *ce, struct npr_cq_entry *cq,
			 int num_entries, struct ibv_wc *wc)
{
	if (num_entries <= 0)
		return 0;
	struct npr_poll_output out = {.wc = wc, .capacity = (unsigned)num_entries};
#if SYMRDMA_ORDERING
	if (__builtin_expect(dp_ord_pending_resume != 0, 0))
		npr_dp_order_cq_resume(ce, cq, &out);
	if (out.delivered >= out.capacity)
		return (int)out.delivered;
#endif
	if (cq->atomic_head && !ce->non_atomic_posted && !cq->first &&
	    !cq->none_ready_first && !cq->none_public_events &&
	    !cq->none_generic_poll && !cq->boot_busy) {
		na_progress(cq, &out);
		return (int)out.delivered;
	}
	struct npr_none_version_qp *q = cq->none_version_single;
	int pure = q && !cq->none_version_general && !cq->none_public_events &&
		   !cq->none_generic_poll && !cq->first && !cq->none_ready_first &&
		   !cq->atomic_head;
	int rc = 0, observed = 0;
	if (pure) {
		rc = npr_drain_version_cq(ce, cq, q, &out);
		if (rc != NPR_VERSION_DRAIN_GENERAL) {
			if (out.delivered)
				return (int)out.delivered;
			if (rc < 0)
				return -1;
			if (!npr_identity_ready_pending())
				return 0;
		}
	}
	struct npr_poll_output *saved = cq->callback_output;
	cq->callback_output = &out;
	if (!pure)
		npr_poll_drain_ready(cq, &out);
	if (cq->atomic_head)
		na_progress(cq, &out);
	if ((!pure || rc == NPR_VERSION_DRAIN_GENERAL) && out.delivered < out.capacity) {
		rc = npr_drain_cq_observed(ce, cq, &observed, 1);
		npr_poll_drain_ready(cq, &out);
	}
	if (!out.delivered && rc >= 0) {
		if (dp_wwi_slots) {
			struct npr_cq_entry *others[4];
			unsigned n_other = 0;
			for (struct npr_dp_wwi_slot *s = dp_wwi_slots; s && n_other < 4; s = s->next) {
				if (s->ce != ce || !s->cq || s->cq == cq)
					continue;
				unsigned dup = 0;
				for (unsigned i = 0; i < n_other; i++)
					if (others[i] == s->cq) { dup = 1; break; }
				if (!dup)
					others[n_other++] = s->cq;
			}
			for (unsigned i = 0; i < n_other; i++) {
				int o_obs = 0;
				(void)npr_drain_cq_observed(ce, others[i], &o_obs, 0);
			}
		}
		if (dp_rdv_srcs || npr_rdv_has_active())
			npr_rdv_progress();
		if (cq->none_public_events)
			npr_progress_ready(cq->cq);
		if (cq->none_generic_poll || npr_identity_pending(ce))
			npr_identity_progress(ce);
		npr_poll_drain_ready(cq, &out);
	}
	cq->callback_output = saved;
	return out.delivered ? (int)out.delivered : (rc < 0 ? -1 : 0);
}

void npr_qp_native_discard(struct npr_ctx_entry *ce, struct ibv_qp *qp,
			   uint32_t number, uint64_t generation,
			   struct npr_qp_state *q, int forget)
{
	struct npr_identity *id, *pending = NULL;
	struct npr_cq_entry *cq;
	if (ce->atomic_post_qp == qp)
		ce->atomic_post_qp = NULL;
	for (cq = ce->cqs; cq; cq = cq->next) {
		npr_native_cq_discard_qp(cq, number);
		na_discard(cq, qp);
	}
	npr_none_ring_qp_forget(qp);
	npr_none_write_qp_forget(qp, 1);
	npr_none_version_qp_forget(qp, 1);
	npr_dp_chunk_discard_qp(qp);
	npr_dp_interop_discard_qp(qp);
	npr_dp_wwi_discard_qp(qp);
	npr_dp_rdv_cancel_qp(qp);
#if SYMRDMA_ORDERING
	npr_dp_order_qp_forget(qp);
#endif
	if (q) {
		q->lifecycle_refs++;
		struct npr_qp_state **pp;
		for (pp = &ce->qps; *pp && *pp != q; pp = &(*pp)->next) {}
		if (*pp) {
			*pp = q->next;
			q->next = ce->dead_qps;
			ce->dead_qps = q;
		}
		q->qp = NULL;
		q->closing = 1;
		q->dead = 1;
	}
	while ((id = npr_identity_for_qp_generation(qp, generation))) {
		if (id->item) {
			npr_gate_put(id->item);
			id->item = NULL;
		}
		id->qp = NULL;
		id->state = NPR_ID_CANCELED;
		npr_identity_cleanup_claim(id);
		id->stop_next = pending;
		pending = id;
	}
	for (cq = ce->cqs; cq; cq = cq->next) {
		struct npr_gate_item *g = cq->first, *next;
		while (g) {
			next = g->next;
			if (g->generation == generation && g->wc.qp_num == number) {
				g->visible = 0;
				g->ready = 1;
				npr_gate_unlink(g);
			}
			g = next;
		}
	}
	if (forget)
		npr_identity_detach_qp_generation(qp, generation);
	while (pending) {
		id = pending;
		pending = id->stop_next;
		id->stop_next = NULL;
		npr_identity_finish_job(id);
	}
	if (q)
		q->lifecycle_refs--;
	npr_progress_wake();
}

void npr_identity_context_stopped(struct npr_ctx_entry *ce)
{
	for (struct npr_cq_entry *cq = ce->cqs; cq; cq = cq->next) {
		cq->none_native_pos = cq->none_native_count = 0;
		na_discard(cq, NULL);
	}
	for (struct npr_sq_depth *d = ce->depths; d; d = d->next) {
		npr_none_ring_qp_forget(d->qp);
		npr_none_write_qp_forget(d->qp, 0);
		npr_none_version_qp_forget(d->qp, 0);
		npr_dp_chunk_discard_qp(d->qp);
		npr_dp_interop_discard_qp(d->qp);
		npr_dp_wwi_discard_qp(d->qp);
		npr_dp_rdv_cancel_qp(d->qp);
#if SYMRDMA_ORDERING
		npr_dp_order_qp_forget(d->qp);
#endif
	}
	struct npr_identity *id;
	while ((id = npr_identity_for_context(ce))) {
		npr_identity_forget_qp(id->qp);
		if (id->item) {
			npr_gate_put(id->item);
			id->item = NULL;
		}
		if (id->spec.internal_context_stopped)
			id->spec.internal_context_stopped(id->spec.owner);
		id->state = NPR_ID_CANCELED;
		id->ce = NULL;
		id->cq = NULL;
		id->qp = NULL;
		npr_identity_cleanup_claim(id);
		npr_identity_finish_job(id);
	}
	npr_rdv_native_ctx_stopped(ce);
	npr_identity_forget_context(ce->ctx);
}

static void npr_poison_mem(void *p, size_t n)
{
	if (p)
		memset(p, 0xA5, n);
}

void npr_qp_destroy_begin(struct npr_ctx_entry *ce, struct ibv_qp *qp)
{
#if SYMRDMA_ORDERING
	npr_dp_order_cancel_qp(qp, 1);
#endif
	for (struct npr_qp_state *q = ce->qps; q; q = q->next) {
		if (q->qp != qp)
			continue;
		q->closing = 1;
		q->qp = NULL;
		return;
	}
}

void npr_qp_destroy_abort(struct npr_ctx_entry *ce, struct ibv_qp *qp)
{
	for (struct npr_qp_state *q = ce->qps; q; q = q->next)
		if (q->qp_num == qp->qp_num && q->closing) {
			q->qp = qp;
			q->closing = 0;
			return;
		}
}

int npr_identity_cq_busy(struct npr_ctx_entry *ce, struct ibv_cq *cq)
{
	if (npr_identity_has_cq(cq))
		return 1;
	if (npr_none_ring_cq_busy(cq))
		return 1;
	if (npr_none_write_cq_busy(cq))
		return 1;
	if (npr_none_version_cq_busy(cq))
		return 1;
	if (npr_dp_chunk_cq_busy(cq))
		return 1;
	if (npr_dp_interop_cq_busy(cq))
		return 1;
	if (npr_dp_wwi_cq_busy(cq))
		return 1;
	for (struct npr_cq_entry *c = ce->cqs; c; c = c->next) {
		if (c->cq != cq)
			continue;
		if (c->atomic_head)
			return 1;
		for (unsigned i = 0; i < c->cap; i++)
			if (c->ring[i].owner_refs)
				return 1;
		for (unsigned i = 0; i < c->ready_cap; i++)
			if (c->ready_overflow[i].owner_refs)
				return 1;
	}
	return 0;
}

void npr_cq_destroy(struct npr_ctx_entry *ce, struct ibv_cq *cq)
{
	struct npr_cq_entry **pp;
	struct npr_cq_entry *cqe = NULL;

	for (pp = &ce->cqs; *pp; pp = &(*pp)->next)
		if ((*pp)->cq == cq) {
			cqe = *pp;
			*pp = cqe->next;
			break;
		}
	if (!cqe)
		return;
	cqe->none_native_pos = cqe->none_native_count = 0;
	if (ce->atomic_post_cq == cqe) {
		ce->atomic_post_qp = NULL;
		ce->atomic_post_cq = NULL;
	}
	na_discard(cqe, NULL);
#if SYMRDMA_ORDERING
	while (cqe->first)
		npr_gate_unlink(cqe->first);
#endif
	npr_poison_mem(cqe->ring, cqe->cap * sizeof(*cqe->ring));
	free(cqe->ring);
	free(cqe->ready_overflow);
	while (cqe->none_ready_first) {
		struct npr_none_ready *r = cqe->none_ready_first;
		cqe->none_ready_first = r->next;
		free(r);
	}
	free(cqe);
}

#if SYMRDMA_STATS == 2
static void npr_stat_inc(enum npr_stat s)
{
	if ((unsigned)s < NPR_STAT_MAX)
		npr_stats[s]++;
}

void npr_engine_stat_inc(unsigned idx)
{
	if (idx < NPR_STAT_MAX)
		npr_stat_inc((enum npr_stat)idx);
}

static void npr_stat_add(enum npr_stat s, unsigned long v)
{
	if ((unsigned)s < NPR_STAT_MAX)
		npr_stats[s] += v;
}
#elif SYMRDMA_STATS == 1
void npr_engine_stat_inc(unsigned idx)
{
	if (idx < NPR_STAT_MAX)
		npr_stat_inc((enum npr_stat)idx);
}
#endif

static const char *const npr_stat_names[NPR_STAT_MAX] = {
#define NPR_ES_NAME(k, n, d) [NPR_STAT_##k] = n,
	NPRDMA_ENGINE_STAT_LIST(NPR_ES_NAME)
#undef NPR_ES_NAME
};

static const char *const npr_stat_descs[NPR_STAT_MAX] = {
#define NPR_ES_DESC(k, n, d) [NPR_STAT_##k] = d,
	NPRDMA_ENGINE_STAT_LIST(NPR_ES_DESC)
#undef NPR_ES_DESC
};

const char *nprdma_engine_stat_name(enum nprdma_engine_stat s)
{
	if ((unsigned)s >= (unsigned)NPR_STAT_MAX)
		return "?";
	return npr_stat_names[s] ? npr_stat_names[s] : "?";
}

const char *nprdma_engine_stat_desc(enum nprdma_engine_stat s)
{
	if ((unsigned)s >= (unsigned)NPR_STAT_MAX)
		return "";
	return npr_stat_descs[s] ? npr_stat_descs[s] : "";
}

int nprdma_engine_stats_get(struct nprdma_engine_stats *out)
{
	if (!out) {
		errno = EINVAL;
		return -EINVAL;
	}
	for (unsigned i = 0; i < NPR_STAT_MAX; i++)
		out->v[i] = npr_stat_value(i);
	return (int)NPR_STAT_MAX;
}

int nprdma_engine_stats_dump(int fd)
{
	char line[256];
	int total = 0;

	if (fd < 0) {
		errno = EBADF;
		return -EBADF;
	}
	for (unsigned i = 0; i < NPR_STAT_MAX; i++) {
		int k = snprintf(line, sizeof(line), "%s %lu\t# %s\n",
				 npr_stat_names[i] ? npr_stat_names[i] : "?",
				 npr_stat_value(i),
				 npr_stat_descs[i] ? npr_stat_descs[i] : "");
		if (k < 0 || (size_t)k >= sizeof(line))
			continue;
		size_t off = 0, len = (size_t)k;
		while (off < len) {
			ssize_t n = write(fd, line + off, len - off);
			if (n < 0) {
				if (errno == EINTR)
					continue;
				return -errno;
			}
			off += (size_t)n;
		}
		total += k;
	}
	return total;
}

static int npr_rdv_cell_reserve(struct npr_ctx_entry *ce, struct ibv_cq *cq,
				uint32_t number, uint64_t generation, uint64_t epoch,
				uint64_t wr_id, void **out)
{
	if (!ce || !cq || !out)
		return EINVAL;
	*out = NULL;
	struct npr_cq_entry *store = npr_cq_get(ce, cq);
	if (!store)
		return ENOMEM;
	struct npr_gate_item *cell = npr_gate_reserve(store);
	if (!cell)
		return EAGAIN;
	npr_gate_get(cell);
	npr_gate_set_lane(cell, NPR_LANE_RQ);
	cell->generation = generation;
	cell->connection_epoch = epoch;
	cell->wc.qp_num = number;
	cell->wc.wr_id = wr_id;
	*out = cell;
	return 0;
}

static void npr_rdv_cell_discard(void *opaque)
{
	struct npr_gate_item *cell = opaque;
	if (!cell)
		return;
	cell->ready = 1;
	cell->visible = 0;
	npr_gate_unlink(cell);
}

static void npr_rdv_cell_complete(void *opaque, const struct ibv_wc *wc,
				  unsigned solicited, int discard)
{
	struct npr_gate_item *cell = opaque;
	if (!cell)
		return;
	if (discard || cell->consumed)
		npr_rdv_cell_discard(cell);
	else {
		cell->wc = *wc;
		cell->software_solicited = !!solicited;
		cell->visible = 1;
		cell->ready = 1;
		npr_progress_ready(cell->cq_owner->cq);
	}
	npr_gate_put(cell);
}

static void npr_rdv_cells_discard_epoch(struct npr_ctx_entry *ce, struct ibv_cq *cq,
					uint32_t number, uint64_t generation, uint64_t epoch)
{
	if (!ce || !cq || !epoch)
		return;
	for (struct npr_cq_entry *store = ce->cqs; store; store = store->next) {
		if (store->cq != cq)
			continue;
		struct npr_gate_item *cell = store->first, *next;
		while (cell) {
			next = cell->next;
			if (cell->wc.qp_num == number && cell->generation == generation &&
			    cell->connection_epoch == epoch)
				npr_rdv_cell_discard(cell);
			cell = next;
		}
		break;
	}
}

struct npr_rdv_write_job {
	struct npr_ctx_entry *ce;
	struct ibv_qp *qp;
	struct npr_op *op;
};

static void npr_rdv_write_job(void *opaque)
{
	struct npr_rdv_write_job *job = opaque;
	struct npr_rdv_owner *owner = job->op->rdv_owner;
	int rc = -1;
	if (npr_rdv_source_data_begin(owner))
		rc = npr_dp_rdv_write_data(job->ce, job->qp, job->op);
	npr_rdv_source_data_submit_done(owner, rc);
	free(job);
}

static int npr_rdv_write_data(struct npr_ctx_entry *ce, struct ibv_qp *qp, struct npr_op *op)
{
	struct npr_rdv_write_job *job = malloc(sizeof(*job));
	if (!job)
		return -1;
	*job = (struct npr_rdv_write_job){ce, qp, op};
	if (npr_progress_submit_for(qp->send_cq, npr_rdv_write_job, job)) {
		free(job);
		return -1;
	}
	return 1;
}

static int npr_rdv_app_error(struct npr_ctx_entry *ce, struct ibv_qp *qp)
{
	if (!ce || !ce->ctx || ce->closing)
		return EBUSY;
	struct ibv_qp_attr attr = {.qp_state = IBV_QPS_ERR};
	return ibv_modify_qp(qp, &attr, IBV_QP_STATE);
}

#include "rdv/native.inc"

static int npr_rdv_fast_recv_publish(struct npr_ctx_entry *ce, struct ibv_cq *cq,
				     uint32_t qp_num, uint64_t generation,
				     uint64_t epoch, const struct ibv_wc *wc,
				     unsigned solicited)
{
	struct npr_cq_entry *cqe = npr_cq_get(ce, cq);
	if (!cqe)
		return ENOMEM;
	if (!npr_cq_public_events(cqe))
		return npr_none_publish_to(cqe, cqe->callback_output, wc) ? ENOMEM : 0;
	void *cell = NULL;
	int rc = npr_rdv_cell_reserve(ce, cq, qp_num, generation, epoch, wc->wr_id, &cell);
	if (rc)
		return rc;
	npr_rdv_cell_complete(cell, wc, solicited, 0);
	return 0;
}

const struct npr_rdv_cq_ops npr_rdv_gate_ops = {
	.reserve = npr_rdv_cell_reserve,
	.complete = npr_rdv_cell_complete,
	.discard = npr_rdv_cell_discard,
	.discard_epoch = npr_rdv_cells_discard_epoch,
	.source_get = npr_dp_rdv_source_get,
	.source_done = npr_dp_rdv_source_done,
	.source_data = npr_rdv_write_data,
	.qp_error = npr_rdv_app_error,
	.notify_recv = npr_rdv_native_recv,
	.notify_send = npr_rdv_native_send,
	.fast_recv_publish = npr_rdv_fast_recv_publish,
	.refresh_binding = npr_qp_connection_refresh_binding,
};
