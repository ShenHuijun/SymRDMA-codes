/* SPDX-License-Identifier: GPL-2.0 */
/* Internal, pre-registered native notification slab pool: never application
 * SGEs or adopted MRs. Included by runtime/runtime.c so native identities
 * share its stop/cleanup lifecycle. */
#include "verbs/native_notify.h"

#define NPR_RDV_NOTIFY_STRIDE     128u
#define NPR_RDV_NOTIFY_SLOTS      256u
#define NPR_RDV_NOTIFY_SLAB_BYTES (NPR_RDV_NOTIFY_STRIDE * NPR_RDV_NOTIFY_SLOTS)

struct npr_rdv_notify_slab;
struct npr_rdv_native_slot {
	struct npr_rdv_notify_slab *slab;
	void *opaque;
	npr_rdv_notify_fn done;
	uint16_t index;
	uint8_t accepted;
};
struct npr_rdv_notify_slab {
	struct npr_rdv_notify_slab *next;
	struct npr_ctx_entry *ce;
	struct ibv_pd *pd;
	struct ibv_mr *mr;
	unsigned char *base;
	uint32_t lkey;
	uint16_t free_head;
	uint16_t in_use;
	uint8_t dead;
	uint16_t free_next[NPR_RDV_NOTIFY_SLOTS];
	struct npr_rdv_native_slot slots[NPR_RDV_NOTIFY_SLOTS];
};

static struct npr_rdv_notify_slab *rdv_notify_slabs;

static int rdv_notify_slab_destroy(struct npr_rdv_notify_slab *slab)
{
	if (slab->mr) {
		int (*dereg)(struct ibv_mr *) =
			dlvsym(RTLD_NEXT, "ibv_dereg_mr", "IBVERBS_1.1");
		if (!dereg || dereg(slab->mr))
			return EBUSY;
		slab->mr = NULL;
	}
	struct npr_rdv_notify_slab **pp = &rdv_notify_slabs;
	while (*pp && *pp != slab)
		pp = &(*pp)->next;
	if (*pp)
		*pp = slab->next;
	munmap(slab->base, NPR_RDV_NOTIFY_SLAB_BYTES);
	free(slab);
	return 0;
}

static struct npr_rdv_native_slot *rdv_notify_slot_alloc(struct npr_ctx_entry *ce,
							 struct ibv_pd *pd,
							 int *err_out)
{
	for (struct npr_rdv_notify_slab *s = rdv_notify_slabs; s; s = s->next) {
		if (!s->dead && s->ce == ce && s->pd == pd &&
		    s->free_head != UINT16_MAX) {
			uint16_t idx = s->free_head;
			s->free_head = s->free_next[idx];
			s->in_use++;
			struct npr_rdv_native_slot *slot = &s->slots[idx];
			slot->opaque = NULL;
			slot->done = NULL;
			slot->accepted = 0;
			return slot;
		}
	}
	struct ibv_mr *(*reg)(struct ibv_pd *, void *, size_t, uint64_t, unsigned) =
		g_real_reg_mr_iova2;
	if (!reg)
		reg = dlvsym(RTLD_NEXT, "ibv_reg_mr_iova2", "IBVERBS_1.8");
	if (!reg) {
		*err_out = EOPNOTSUPP;
		return NULL;
	}
	struct npr_rdv_notify_slab *s = calloc(1, sizeof(*s));
	if (!s) {
		*err_out = ENOMEM;
		return NULL;
	}
	s->base = mmap(NULL, NPR_RDV_NOTIFY_SLAB_BYTES, PROT_READ | PROT_WRITE,
		       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (s->base == MAP_FAILED) {
		*err_out = errno ? errno : ENOMEM;
		free(s);
		return NULL;
	}
	s->mr = reg(pd, s->base, NPR_RDV_NOTIFY_SLAB_BYTES,
		    (uint64_t)(uintptr_t)s->base, IBV_ACCESS_LOCAL_WRITE);
	if (!s->mr) {
		*err_out = errno ? errno : ENOMEM;
		munmap(s->base, NPR_RDV_NOTIFY_SLAB_BYTES);
		free(s);
		return NULL;
	}
	s->ce = ce;
	s->pd = pd;
	s->lkey = s->mr->lkey;
	for (uint16_t i = 0; i < NPR_RDV_NOTIFY_SLOTS; i++) {
		s->free_next[i] = (i + 1u < NPR_RDV_NOTIFY_SLOTS) ? (uint16_t)(i + 1u) : UINT16_MAX;
		s->slots[i].slab = s;
		s->slots[i].index = i;
	}
	s->free_head = 1;
	s->in_use = 1;
	s->next = rdv_notify_slabs;
	rdv_notify_slabs = s;
	return &s->slots[0];
}

static void rdv_notify_slot_free(struct npr_rdv_native_slot *slot)
{
	struct npr_rdv_notify_slab *s = slot->slab;
	uint16_t idx = slot->index;
	slot->opaque = NULL;
	slot->done = NULL;
	slot->accepted = 0;
	s->free_next[idx] = s->free_head;
	s->free_head = idx;
	s->in_use--;
	if (s->dead && !s->in_use)
		(void)rdv_notify_slab_destroy(s);
}

int npr_rdv_native_pd_release(struct ibv_pd *pd)
{
	if (!pd)
		return 0;
	for (struct npr_rdv_notify_slab *s = rdv_notify_slabs; s; s = s->next)
		if (s->pd == pd && s->in_use)
			return EBUSY;
	struct npr_rdv_notify_slab *s = rdv_notify_slabs;
	while (s) {
		struct npr_rdv_notify_slab *next = s->next;
		if (s->pd == pd) {
			int rc = rdv_notify_slab_destroy(s);
			if (rc)
				return rc;
		}
		s = next;
	}
	return 0;
}

static void npr_rdv_native_ctx_stopped(struct npr_ctx_entry *ce)
{
	struct npr_rdv_notify_slab *s = rdv_notify_slabs;
	while (s) {
		struct npr_rdv_notify_slab *next = s->next;
		if (!ce || s->ce == ce) {
			s->mr = NULL;
			s->dead = 1;
			if (!s->in_use)
				(void)rdv_notify_slab_destroy(s);
		}
		s = next;
	}
}

static int npr_rdv_native_release(void *opaque)
{
	(void)opaque;
	/* Slab MR stays registered across slot lifetimes; deregistered on PD release. */
	return 0;
}

static void npr_rdv_native_context_stopped(void *opaque)
{
	struct npr_rdv_native_slot *slot = opaque;
	slot->slab->mr = NULL;
	slot->slab->dead = 1;
}

static void npr_rdv_native_done(void *opaque, const struct ibv_wc *wc)
{
	struct npr_rdv_native_slot *slot = opaque;
	unsigned char *buf = slot->slab->base + (size_t)slot->index * NPR_RDV_NOTIFY_STRIDE;
	npr_rdv_notify_fn done = slot->done;
	void *arg = slot->opaque;
	unsigned accepted = slot->accepted;
	if (accepted && done)
		done(arg, wc, buf);
	rdv_notify_slot_free(slot);
}

static int npr_rdv_native_post(struct npr_ctx_entry *ce, struct ibv_qp *qp,
			       const void *bytes, unsigned solicited,
			       void *opaque, npr_rdv_notify_fn done)
{
	int send = bytes != NULL, rc = 0;
	if (!ce || !qp || !done || ce->closing ||
	    (send ? !ce->real_post_send : !ce->real_post_recv))
		return EINVAL;
	struct npr_rdv_native_slot *slot = rdv_notify_slot_alloc(ce, qp->pd, &rc);
	if (!slot)
		return rc ? rc : ENOMEM;
	unsigned char *buf = slot->slab->base + (size_t)slot->index * NPR_RDV_NOTIFY_STRIDE;
	if (bytes)
		memcpy(buf, bytes, NPR_NOTIFY_BYTES);
	struct npr_identity_spec spec = {
		.kind = NPR_ID_INTERNAL,
		.lane = send ? NPR_LANE_SQ : NPR_LANE_RQ,
		.opcode = send ? IBV_WC_SEND : IBV_WC_RECV,
		.owner = slot,
		.resource = slot,
		.release = npr_rdv_native_release,
		.internal_done = npr_rdv_native_done,
		.internal_context_stopped = npr_rdv_native_context_stopped,
	};
	struct npr_identity *id = npr_identity_prepare(ce, qp, send ? qp->send_cq : qp->recv_cq, &spec);
	if (!id) {
		rdv_notify_slot_free(slot);
		return errno ? errno : ENOMEM;
	}
	struct ibv_sge sg = {
		.addr = (uint64_t)(uintptr_t)buf,
		.length = NPR_NOTIFY_BYTES,
		.lkey = slot->slab->lkey,
	};
	if (send) {
		struct ibv_send_wr wr = {
			.wr_id = id->token,
			.opcode = IBV_WR_SEND,
			.num_sge = 1,
			.sg_list = &sg,
			.send_flags = IBV_SEND_SIGNALED | (solicited ? IBV_SEND_SOLICITED : 0),
		}, *bad = NULL;
		rc = ce->real_post_send(qp, &wr, &bad);
	} else {
		struct ibv_recv_wr wr = {
			.wr_id = id->token,
			.num_sge = 1,
			.sg_list = &sg,
		}, *bad = NULL;
		rc = ce->real_post_recv(qp, &wr, &bad);
	}
	if (rc) {
		npr_identity_abort(id);
		return rc;
	}
	slot->opaque = opaque;
	slot->done = done;
	slot->accepted = 1;
	npr_identity_accept(id);
	struct npr_cq_entry *ncq = npr_cq_get(ce, send ? qp->send_cq : qp->recv_cq);
	if (ncq) {
		ncq->none_generic_poll = 1;
		ncq->none_version_general = 1;
	}
	if (debug_on())
		fprintf(stderr, "[nprdma] native WWI %s qp=%u token=%llu\n",
			send ? "SEND" : "RECV", qp->qp_num,
			(unsigned long long)id->token);
	return 0;
}

static int npr_rdv_native_recv(struct npr_ctx_entry *ce, struct ibv_qp *qp,
			       void *opaque, npr_rdv_notify_fn done)
{
	return npr_rdv_native_post(ce, qp, NULL, 0, opaque, done);
}

static int npr_rdv_native_send(struct npr_ctx_entry *ce, struct ibv_qp *qp,
			       const void *bytes, unsigned solicited,
			       void *opaque, npr_rdv_notify_fn done)
{
	return npr_rdv_native_post(ce, qp, bytes, solicited, opaque, done);
}
