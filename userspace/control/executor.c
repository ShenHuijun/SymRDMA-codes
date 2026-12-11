/* SPDX-License-Identifier: GPL-2.0 */

#include <infiniband/verbs.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "core/err.h"
#include "control/executor.h"
#include "core/trace.h"
#include "symrdma_abi.h"

#define CEXEC_CAP CONTROL_EXEC_PENDING_MAX

#define CEXEC_TEST_DELAY_MAX_US 2000000u
#define CEXEC_TEST_JITTER_MAX_US 200000u
#define CEXEC_TEST_DELAY_JOBS_MAX 64u

CRT_INTERNAL void cexec_init(struct cexec *ex)
{
	if (ex->inited) {
		pthread_mutex_lock(&ex->mu);
		memset(ex->job, 0, sizeof(ex->job));
		memset(ex->cmd, 0, sizeof(ex->cmd));
		memset(ex->res, 0, sizeof(ex->res));
		ex->next_job_id = 0;
		ex->slot_limit = 0;
		ex->used = 0;
		ex->fail_closed = 0;
		ex->violations = 0;
		ex->ready_head = ex->ready_count = 0;
#if SYMRDMA_TRACE
		ex->jobs_done = 0;
		ex->jobs_cancelled = 0;
#endif
		pthread_mutex_unlock(&ex->mu);
		return;
	}
	memset(ex, 0, sizeof(*ex));

	pthread_mutex_init(&ex->mu, NULL);

	ex->ready_head = ex->ready_count = 0;
	ex->inited = 1;
}

static struct cexec_job *cexec_find_locked(struct cexec *ex, uint64_t job_id)
{
	uint32_t i;

	for (i = 0; i < ex->slot_limit; i++)
		if (ex->job[i].taken && ex->job[i].job_id == job_id)
			return &ex->job[i];
	return NULL;
}

CRT_INTERNAL int cexec_job_admit(struct cexec *ex,
				  enum cexec_job_kind kind, uint32_t dir,
				  uint32_t rkey, uint64_t range_start,
				  uint64_t range_len, uint64_t *job_id)
{
	uint32_t i;
	int rc = -EBUSY;

	if (!ex || !job_id)
		return -EINVAL;
	if (kind > CEXEC_JOB_RDV_MEMORY || (kind!=CEXEC_JOB_RDV_MEMORY && rkey == 0) || range_len < 1)
		return -EINVAL;
	pthread_mutex_lock(&ex->mu);
	if (ex->fail_closed) {
		rc = -EPROTO;
		goto out;
	}
	for (i = 0; i < CEXEC_CAP; i++) {
		struct cexec_job *j = &ex->job[i];

		if (j->taken)
			continue;
		memset(j, 0, sizeof(*j));
		if (kind == CEXEC_JOB_ATOMIC)
			memset(&ex->cmd[i].head, 0, sizeof(ex->cmd[i].head));
		else {
			memset(&ex->cmd[i], 0, sizeof(ex->cmd[i]));
			memset(&ex->res[i], 0, sizeof(ex->res[i]));
		}
		ex->next_job_id++;
		j->job_id = ex->next_job_id;
		j->state = CEXEC_ADMITTED;
		j->taken = 1;
		j->kind = (uint8_t)kind;
		j->dir = (uint8_t)dir;
#if SYMRDMA_ORDERING
		j->rkey = rkey;
		j->range_start = range_start;
		j->range_len = range_len;
#else
		(void)range_start;
#endif
		CTRACE_ONLY(j->trace_admit_ns = ctrace_ts());
		ex->used++;
		if (ex->slot_limit <= i)
			ex->slot_limit = i + 1;
		*job_id = j->job_id;
		rc = 0;
		break;
	}
out:
	pthread_mutex_unlock(&ex->mu);
	return rc;
}

static int cexec_ready_push(struct cexec *ex, uint32_t idx)
{
 struct cexec_job *j = &ex->job[idx];
 if (ex->ready_count >= CEXEC_CAP || j->queued)
  return crt_violation(&ex->fail_closed, &ex->violations);
 j->queued = 1;
#if SYMRDMA_TRACE
 if (j->trace_admit_ns) {
  int64_t now = crt_now_ns();
  ctrace_at(CTRACE_PHASE_DEP_WAIT, ex->cmd[idx].head.session_id,
            ex->cmd[idx].head.request_id, j->job_id, 0, j->trace_admit_ns,
            (uint64_t)(now - j->trace_admit_ns));
  j->trace_admit_ns = 0;
  j->trace_queued_ns = now;
 }
#endif
 ex->ready[(ex->ready_head + ex->ready_count) % CEXEC_CAP] =
  (struct cexec_ready_ent){.idx=idx, .job_id=j->job_id};
 ex->ready_count++;
 return 0;
}

static int cexec_set_cmd(struct cexec *ex, uint64_t job_id,
                         const struct cexec_cmd_header *head,
                         const struct cexec_cmd *full)
{
	struct cexec_job *j;
	uint32_t idx;
	int rc = 0;

	if (!ex || !head)
		return -EINVAL;
	pthread_mutex_lock(&ex->mu);
	j = cexec_find_locked(ex, job_id);
	if (!j || j->state != CEXEC_ADMITTED || j->kind != head->kind) {
		crt_log("cexec violation site=set_cmd job=%llu state=%u",
			 (unsigned long long)job_id, j ? j->state : 0xffu);
		rc = crt_violation(&ex->fail_closed, &ex->violations);
		goto out;
	}
	idx = (uint32_t)(j - ex->job);
	if (full)
		ex->cmd[idx] = *full;
	else
		ex->cmd[idx].head = *head;
#if !SYMRDMA_ORDERING
 rc = cexec_ready_push(ex, idx);
#endif
out:
	pthread_mutex_unlock(&ex->mu);
	return rc;
}

CRT_INTERNAL int cexec_job_set_atomic(struct cexec *ex, uint64_t job_id,
                                      const struct cexec_cmd_header *cmd)
{
	if (!cmd || cmd->kind != CEXEC_JOB_ATOMIC || cmd->op != CPROTO_OP_ATOMIC)
		return -EINVAL;
	return cexec_set_cmd(ex, job_id, cmd, NULL);
}

CRT_INTERNAL int cexec_job_set_cmd(struct cexec *ex, uint64_t job_id,
                                   const struct cexec_cmd *cmd)
{
	if (!cmd)
		return -EINVAL;
	return cexec_set_cmd(ex, job_id, &cmd->head, cmd);
}

CRT_INTERNAL int cexec_job_cancel(struct cexec *ex, uint64_t job_id)
{
	struct cexec_job *j;
	int rc = 0;

	if (!ex)
		return -EINVAL;
	pthread_mutex_lock(&ex->mu);
	j = cexec_find_locked(ex, job_id);
	if (!j) {
		crt_log("cexec violation site=cancel job=%llu (no such job)",
			 (unsigned long long)job_id);
		rc = crt_violation(&ex->fail_closed, &ex->violations);
		goto out;
	}
	j->cancelled = 1;
out:
	pthread_mutex_unlock(&ex->mu);
	return rc;
}

CRT_INTERNAL int cexec_stopped_cancel(struct cexec *ex, uint64_t job_id)
{
	if (!ex)
		return -EINVAL;
	int rc = 0;
	pthread_mutex_lock(&ex->mu);
	struct cexec_job *j = cexec_find_locked(ex, job_id);
	if (__atomic_load_n(&ex->run, __ATOMIC_ACQUIRE))
		rc = -EBUSY;
	else if (!j)
		rc = -ENOENT;
	else if (j->state == CEXEC_ADMITTED) {
		unsigned i = (unsigned)(j - ex->job);
		memset(&ex->res[i], 0, sizeof(ex->res[i]));
		ex->res[i].status = ECANCELED;
		j->cancelled = 1;
		j->queued = 0;
		j->state = CEXEC_DONE;
		j->status = ECANCELED;
		CTRACE_ONLY(__atomic_fetch_add(&ex->jobs_cancelled, 1, __ATOMIC_RELAXED));
	} else if (j->state != CEXEC_DONE)
		rc = -EBUSY;
	pthread_mutex_unlock(&ex->mu);
	return rc;
}
CRT_INTERNAL int cexec_job_claim(struct cexec *ex, uint64_t job_id)
{
	struct cexec_job *j;
	int rc = 0;

	if (!ex)
		return -EINVAL;
	pthread_mutex_lock(&ex->mu);
	j = cexec_find_locked(ex, job_id);
	if (!j || j->state != CEXEC_ADMITTED) {
		crt_log("cexec violation site=claim job=%llu state=%u",
			 (unsigned long long)job_id, j ? j->state : 0xffu);
		rc = crt_violation(&ex->fail_closed, &ex->violations);
		goto out;
	}
	j->state = CEXEC_EXECUTING;
	j->queued = 0;
out:
	pthread_mutex_unlock(&ex->mu);
	return rc;
}

CRT_INTERNAL int cexec_job_finish(struct cexec *ex, uint64_t job_id,
				   int32_t status, uint32_t mlen)
{
	struct cexec_job *j;
	int rc = 0;

	if (!ex)
		return -EINVAL;
	pthread_mutex_lock(&ex->mu);
	j = cexec_find_locked(ex, job_id);
	if (!j || j->state != CEXEC_EXECUTING) {
		crt_log("cexec violation site=finish job=%llu state=%u",
			 (unsigned long long)job_id, j ? j->state : 0xffu);
		rc = crt_violation(&ex->fail_closed, &ex->violations);
		goto out;
	}
	j->state = CEXEC_DONE;
	j->status = status;
	j->mlen = mlen;
	CTRACE_ONLY(__atomic_fetch_add(&ex->jobs_done, 1, __ATOMIC_RELAXED));
out:
	pthread_mutex_unlock(&ex->mu);
	return rc;
}

CRT_INTERNAL int cexec_job_release(struct cexec *ex, uint64_t job_id)
{
	struct cexec_job *j;
	int rc = 0;

	if (!ex)
		return -EINVAL;
	pthread_mutex_lock(&ex->mu);
	j = cexec_find_locked(ex, job_id);
	if (!j || j->state != CEXEC_DONE) {
		crt_log("cexec violation site=release job=%llu state=%u",
			 (unsigned long long)job_id, j ? j->state : 0xffu);
		rc = crt_violation(&ex->fail_closed, &ex->violations);
		goto out;
	}
	memset(j, 0, sizeof(*j));
	ex->used--;
	while (ex->slot_limit && !ex->job[ex->slot_limit - 1].taken)
		ex->slot_limit--;
out:
	pthread_mutex_unlock(&ex->mu);
	return rc;
}

CRT_INTERNAL int cexec_job_bind_reverse(struct cexec *ex, uint64_t job_id,
					 uint64_t token)
{
	struct cexec_job *j;
	int rc = 0;

	if (!ex)
		return -EINVAL;
	if (token == 0)
		return -EINVAL;
	pthread_mutex_lock(&ex->mu);
	j = cexec_find_locked(ex, job_id);
	if (!j) {
		rc = -EINVAL;
		goto out;
	}
	j->reverse_binds++;
	j->last_reverse_token = token;
out:
	pthread_mutex_unlock(&ex->mu);
	return rc;
}

#if SYMRDMA_ORDERING
CRT_INTERNAL int cexec_job_overlap(const struct cexec_job *a,
				    const struct cexec_job *b)
{
	uint64_t a_end, b_end;

	if (!a || !b)
		return 0;
	if (a->kind==CEXEC_JOB_RDV_MEMORY||b->kind==CEXEC_JOB_RDV_MEMORY||a->rkey != b->rkey)
		return 0;
	if (a->range_len == 0 || b->range_len == 0)
		return 0;
	a_end = a->range_start + a->range_len;
	b_end = b->range_start + b->range_len;
	return a->range_start < b_end && b->range_start < a_end;
}

static int cexec_scope_hit(const struct cexec_job *j, enum cexec_dep_scope scope)
{
	if (!j->taken || j->cancelled)
		return 0;
	if (scope == CEXEC_DEP_HELD)
		return 1;
	return j->state == CEXEC_ADMITTED || j->state == CEXEC_EXECUTING;
}

static int cexec_conflicts_locked(const struct cexec *ex, uint32_t rkey,
				  uint64_t range_start, uint64_t range_len,
				  enum cexec_dep_scope scope, int skip,
				  uint64_t before_id)
{
	uint32_t i, n = 0;
	struct cexec_job cand;

	memset(&cand, 0, sizeof(cand));
	cand.rkey = rkey;
	cand.range_start = range_start;
	cand.range_len = range_len;
	for (i = 0; i < ex->slot_limit; i++) {
		const struct cexec_job *j = &ex->job[i];

		if ((int)i == skip)
			continue;

		if (before_id && j->job_id >= before_id)
			continue;
		if (!cexec_scope_hit(j, scope))
			continue;
		if (cexec_job_overlap(&cand, j))
			n++;
	}
	return (int)n;
}

CRT_INTERNAL int cexec_dependency_conflicts(struct cexec *ex, uint32_t rkey,
					     uint64_t range_start,
					     uint64_t range_len,
					     enum cexec_dep_scope scope)
{
	int n;

	if (!ex)
		return -EINVAL;
	pthread_mutex_lock(&ex->mu);
	n = cexec_conflicts_locked(ex, rkey, range_start, range_len, scope,
				   -1, 0);
	pthread_mutex_unlock(&ex->mu);
	return n;
}

#endif

CRT_INTERNAL uint32_t cexec_pending(struct cexec *ex)
{
	uint32_t n;

	if (!ex)
		return 0;
	pthread_mutex_lock(&ex->mu);
	n = ex->used;
	pthread_mutex_unlock(&ex->mu);
	return n;
}

#if SYMRDMA_ORDERING
static void cexec_schedule_locked(struct cexec *ex)
{
	uint32_t pick[CEXEC_CAP];
	uint32_t npick = 0, i, k;

	for (i = 0; i < ex->slot_limit; i++) {
		struct cexec_job *j = &ex->job[i];

		if (!j->taken || j->state != CEXEC_ADMITTED || j->queued)
			continue;
		for (k = npick; k > 0 &&
		     ex->job[pick[k - 1]].job_id > j->job_id; k--)
			pick[k] = pick[k - 1];
		pick[k] = i;
		npick++;
	}
	for (i = 0; i < npick; i++) {
		uint32_t idx = pick[i];
		struct cexec_job *j = &ex->job[idx];

		if (j->kind!=CEXEC_JOB_RDV_MEMORY && cexec_conflicts_locked(ex, j->rkey, j->range_start,
					   j->range_len, CEXEC_DEP_HELD,
					   (int)idx, j->job_id))
			continue;
		if (cexec_ready_push(ex, idx))
			return;
	}
}
#endif

CRT_INTERNAL int cexec_schedule(struct cexec *ex)
{
	if (!ex)
		return -EINVAL;
	pthread_mutex_lock(&ex->mu);
#if SYMRDMA_ORDERING
	cexec_schedule_locked(ex);
#endif
 int rc = ex->fail_closed ? -EPROTO : 0;
	pthread_mutex_unlock(&ex->mu);
	return rc;
}

CRT_INTERNAL int cexec_result(struct cexec *ex, uint64_t job_id,
			       struct cexec_result *out)
{
	struct cexec_job *j;
	int rc = 0;

	if (!ex || !out)
		return -EINVAL;
	pthread_mutex_lock(&ex->mu);
	j = cexec_find_locked(ex, job_id);
	if (!j) {
		rc = -ENOENT;
		goto out;
	}
	if (j->state != CEXEC_DONE) {
		rc = -EAGAIN;
		goto out;
	}
	const struct cexec_result *res = &ex->res[(uint32_t)(j - ex->job)];
	if (j->kind == CEXEC_JOB_ATOMIC)
		*out = (struct cexec_result) {.status = res->status, .old_val = res->old_val};
	else
		*out = *res;
out:
	pthread_mutex_unlock(&ex->mu);
	return rc;
}

CRT_INTERNAL int cexec_result_atomic(struct cexec *ex, uint64_t job_id,
                                     int32_t *status, uint64_t *old)
{
	int rc = -ENOENT;

	pthread_mutex_lock(&ex->mu);
	const struct cexec_job *j = cexec_find_locked(ex, job_id);
	if (j && j->kind == CEXEC_JOB_ATOMIC) {
		if (j->state == CEXEC_DONE) {
			const struct cexec_result *res = &ex->res[j - ex->job];

			*status = res->status;
			*old = res->old_val;
			rc = 0;
		} else {
			rc = -EAGAIN;
		}
	}
	pthread_mutex_unlock(&ex->mu);
	return rc;
}

static int cexec_export_pages_ok(const struct creg_owner_view *v,
				 uint64_t page_idx, uint64_t npages)
{
	uint64_t base_page = v->addr & ~(uint64_t)(CONTROL_PAGE_SIZE - 1);
	uint64_t pages = ((v->addr - base_page) + v->len + CONTROL_PAGE_SIZE - 1) /
			 CONTROL_PAGE_SIZE;

	if (!npages || page_idx >= pages || npages > pages - page_idx)
		return -EINVAL;
	return 0;
}

static int cexec_export_span_ok(const struct creg_owner_view *v,
				uint64_t page_idx, uint64_t npages,
				uint64_t xoff, uint64_t xlen)
{
	uint64_t base_page = v->addr & ~(uint64_t)(CONTROL_PAGE_SIZE - 1);
	uint64_t start, rel;

	if (cexec_export_pages_ok(v, page_idx, npages))
		return -EINVAL;
	if (page_idx > (UINT64_MAX - xoff - base_page) / CONTROL_PAGE_SIZE)
		return -EINVAL;
	start = base_page + page_idx * CONTROL_PAGE_SIZE + xoff;
	if (start < v->addr)
		return -EINVAL;
	rel = start - v->addr;
	if (rel > v->len || xlen > v->len - rel)
		return -EINVAL;
	return 0;
}

/* The owner's side of the repair window: PIN the export range and hold
 * it across the reverse write. PIN is the promote - the verb completes the
 * mapping and takes the dma_ref barrier in one action, so there is no "promote
 * here, write later" gap in which the page can be demoted again. The hold is
 * released by the owner when the request reaches a terminal state (cown_respond
 * / cown_recycle), never here: the reverse write has not landed yet.
 *
 * The old shape was a REPAIR_RANGE chunk loop that promoted and then wrote with
 * nothing held; a demote landing between the two dropped the write silently
 * No chunking here either: one span, one PIN, or fail-closed. */
static int cexec_kernel_pin(int sym_fd, const struct creg_owner_view *v,
			    uint64_t page_idx, uint64_t npages, uint32_t *status,
			    const struct cexec_cmd *cmd, uint64_t job_id)
{
	struct symrdma_ioc_pin pin;
#if SYMRDMA_TRACE
	int64_t t_io;
#else
	(void)cmd;
	(void)job_id;
#endif
	int irc, ierr;

	if (cexec_export_pages_ok(v, page_idx, npages)) {
		*status = EINVAL;
		return -1;
	}
	if (sym_fd < 0 || v->mr_id < 0) {
		if (crt_log_level() > 0)
			crt_log("kernel pin precondition failed sym_fd=%d mr_id=%d",
				 sym_fd, v->mr_id);
		*status = ENOENT;
		return -1;
	}
	memset(&pin, 0, sizeof(pin));
	pin.mr_id = v->mr_id;
	pin.va = (v->addr & ~(uint64_t)(CONTROL_PAGE_SIZE - 1)) +
		 page_idx * CONTROL_PAGE_SIZE;
	pin.len = npages * CONTROL_PAGE_SIZE;
#if SYMRDMA_TRACE
	t_io = ctrace_ts();
#endif
	irc = ioctl(sym_fd, SYMRDMA_IOC_PIN_PAGES, &pin);
	ierr = irc ? errno : 0;
	/* The phase names the kernel verb it wraps: PIN is the kernel-side repair
	 * verb now, so the phase is KERNEL_PIN. */
	ctrace_at(CTRACE_PHASE_KERNEL_PIN, cmd ? cmd->head.session_id : 0,
		  cmd ? cmd->head.request_id : 0, job_id, (uint16_t)ierr, t_io,
		  t_io ? (uint64_t)(crt_now_ns() - t_io) : 0);
	ctrace_stat_inc(CTRACE_STAT_IOCTL_PIN, 1);
	if (irc) {
		if (crt_log_level() > 0)
			crt_log("kernel PIN failed mr=%d page=%llu npages=%llu "
				"errno=%d", v->mr_id,
				(unsigned long long)page_idx,
				(unsigned long long)npages, ierr);
		*status = (uint32_t)ierr;
		return -1;
	}
	return 0;
}

/* Release one span's hold. Only the holder calls this: the executor releases a
 * span it pinned and then refused, the owner releases the spans whose reverse
 * write has been completed (or abandoned). UNPIN releases - it does not evict. */
static int cexec_kernel_unpin(int sym_fd, const struct creg_owner_view *v,
			      uint64_t page_idx, uint64_t npages)
{
	struct symrdma_ioc_pin pin;

	if (sym_fd < 0 || v->mr_id < 0)
		return -1;
	memset(&pin, 0, sizeof(pin));
	pin.mr_id = v->mr_id;
	pin.va = (v->addr & ~(uint64_t)(CONTROL_PAGE_SIZE - 1)) +
		 page_idx * CONTROL_PAGE_SIZE;
	pin.len = npages * CONTROL_PAGE_SIZE;
	return ioctl(sym_fd, SYMRDMA_IOC_UNPIN_PAGES, &pin) ? -1 : 0;
}

static int cexec_version_gate(const struct creg_owner_view *v,
			      uint64_t page_idx, uint64_t xoff, uint64_t xlen,
			      uint32_t *status)
{
	const volatile uint32_t *vt;
	uint64_t n, k;

	if (!v->v_rkey || !v->v_addr)
		return 0;
	vt = (const volatile uint32_t *)(uintptr_t)v->v_addr;
	n = (xoff + xlen + CONTROL_PAGE_SIZE - 1) / CONTROL_PAGE_SIZE;
	for (k = 0; k < n; k++) {
		if (!(vt[page_idx + k] & 1u)) {
			*status = EAGAIN;
			return -1;
		}
	}
	return 0;
}

#if SYMRDMA_TEST_INJECT
static void cexec_test_delay(struct cexec *ex, uint64_t request_id)
{
	uint64_t us = ex->test_delay_us;
	struct timespec ts;

	if (ex->test_jitter_us)
		us += (request_id % 4u) * (uint64_t)ex->test_jitter_us;
	if (!us)
		return;
	if (ex->test_delay_jobs &&
	    (uint32_t)__sync_fetch_and_add(&ex->delay_jobs_applied, 1) >=
		    ex->test_delay_jobs)
		return;
	ts.tv_sec = (time_t)(us / 1000000u);
	ts.tv_nsec = (long)((us % 1000000u) * 1000u);
	while (clock_nanosleep(CLOCK_MONOTONIC, 0, &ts, &ts) == EINTR)
		;
}
#else
#define cexec_test_delay(ex, req_id) ((void)(ex), (void)(req_id))
#endif

/* Keep the first owner's lease until a real repair has run after every CPU
 * mutation in the group. A write-only demotion need not change the read
 * version, so the version mirror cannot prove this repair redundant. */
CRT_INTERNAL int cexec_restore_dma_page(int fd, int mr_id, uint64_t page,
                                         uint64_t session_id, uint64_t request_id,
                                         uint64_t job_id)
{
	struct symrdma_ioc_repair rp = { .mr_id = mr_id, .page_idx = page };
#if SYMRDMA_TRACE
	int64_t start = ctrace_ts();
#else
	(void)session_id;
	(void)request_id;
	(void)job_id;
#endif
	int rc = ioctl(fd, SYMRDMA_IOC_REPAIR, &rp);
	int error = rc ? errno : 0;

	ctrace_at(CTRACE_PHASE_KERNEL_PIN, session_id, request_id, job_id,
		  (uint16_t)error, start, start ? (uint64_t)(crt_now_ns() - start) : 0);
	ctrace_stat_inc(CTRACE_STAT_IOCTL_PIN, 1);
	return error;
}

static int cexec_va_to_span(const struct creg_owner_view *v, uint64_t va,
			    uint32_t len, uint64_t *page_idx,
			    uint32_t *npages, uint32_t *off)
{
	uint64_t base_page, rel, p0, np;
	uint32_t o;

	if (!v || !v->len || !len || va < v->addr)
		return -EINVAL;
	rel = va - v->addr;
	if (rel >= v->len || (uint64_t)len > v->len - rel)
		return -EINVAL;
	base_page = v->addr & ~(uint64_t)(CONTROL_PAGE_SIZE - 1);
	p0 = (va - base_page) / CONTROL_PAGE_SIZE;
	o = (uint32_t)(va & (CONTROL_PAGE_SIZE - 1));
	np = ((uint64_t)o + (uint64_t)len + CONTROL_PAGE_SIZE - 1) / CONTROL_PAGE_SIZE;
	if (!np || np > CONTROL_RANGE_MAX)
		return -EINVAL;
	if (cexec_export_span_ok(v, p0, np, o, len))
		return -EINVAL;
	*page_idx = p0;
	*npages = (uint32_t)np;
	*off = o;
	return 0;
}

/* A cached public export can outlive its permissions on the initiator. */
static int cexec_public_access(const struct creg_owner_view *v, uint32_t key, uint32_t dir)
{
 if (!v->app_rkey || key != v->app_rkey)
  return 1;
 return (v->app_access & (dir == CONTROL_DIR_READ ? IBV_ACCESS_REMOTE_READ :
                                                   IBV_ACCESS_REMOTE_WRITE)) != 0;
}

CRT_INTERNAL int32_t cexec_atomic_run(struct cexec *ex,
				     const struct cproto_atomic *command,
				     uint64_t request_id, uint64_t *old)
{
	volatile uint64_t *address;

	*old = 0;
	cexec_test_delay(ex, request_id);
	/* Target MR/address validity is the caller's responsibility; only
	 * guard null / misaligned 64-bit accesses before executing on CPU. */
	if (!command->va || (command->va & 7))
		return EFAULT;
	address = (volatile uint64_t *)(uintptr_t)command->va;
	if (command->op == CONTROL_ATOMIC_CAS)
		*old = __sync_val_compare_and_swap(address, command->operand_a,
						  command->operand_b);
	else
		*old = __sync_fetch_and_add(address, command->operand_a);
	return 0;
}

CRT_INTERNAL int32_t cexec_inline_direct(struct cexec *ex, int sym_fd,
					 uint32_t rkey, uint32_t dir,
					 uint64_t va, uint32_t len,
					 const uint8_t *write_data,
					 uint64_t request_id,
					 uint8_t *read_dst,
					 uint64_t *warm_lease,
					 struct creg_owner_view *warm_view,
					 uint64_t *warm_page_idx)
{
	struct creg_owner_view v;
	uint64_t lease = 0, page_idx = 0;
	uint32_t npages = 0, off = 0;
	int rc;

	if (warm_lease) *warm_lease = 0;
	if (warm_page_idx) *warm_page_idx = 0;
	cexec_test_delay(ex, request_id);
	rc = creg_owner_acquire(rkey, &v, &lease);
	if (rc) {
		if (crt_log_level() > 0)
			crt_log("owner acquire failed rkey=0x%x op=%u rc=%d",
				 rkey, (unsigned)CPROTO_OP_REPAIR_INLINE, rc);
		/* Unmanaged/stale rkeys return ENOENT (foreign pinned MRs are
		 * classified at the initiator before invoking peer repair). */
		return (rc == -ESHUTDOWN) ? (int32_t)ESHUTDOWN :
		       (rc == -EBUSY) ? (int32_t)EBUSY :
					(int32_t)ENOENT;
	}
	if (!cexec_public_access(&v, rkey, dir)) {
		creg_lease_put(lease);
		return EACCES;
	}
	if (cexec_va_to_span(&v, va, len, &page_idx, &npages, &off) || npages != 1) {
		creg_lease_put(lease);
		return EINVAL;
	}
	if (sym_fd < 0 || v.mr_id < 0) {
		creg_lease_put(lease);
		return ENOENT;
	}
	void *page = (void *)(uintptr_t)va;
	if (dir == CONTROL_DIR_WRITE) {
		if (len && write_data)
			memcpy(page, write_data, len);
	} else {
		if (len && read_dst)
			memcpy(read_dst, page, len);
	}
	if (warm_lease && warm_view && warm_page_idx) {
		*warm_lease = lease;
		*warm_view = v;
		*warm_page_idx = page_idx;
	} else {
		creg_lease_put(lease);
	}
	return 0;
}

CRT_INTERNAL int32_t cexec_reverse_pin_direct(struct cexec *ex, int sym_fd,
					      uint32_t rkey, uint32_t dir,
					      uint64_t exact_va, uint32_t xlen,
					      uint64_t request_id,
					      uint64_t *lease_out,
					      struct creg_owner_view *view_out,
					      uint64_t *page_idx_out,
					      uint32_t *npages_out)
{
	struct creg_owner_view v;
	uint64_t lease = 0, page_idx = 0;
	uint32_t npages = 0, off = 0, sst = 0;
	int rc;

	*lease_out = 0;
	*page_idx_out = 0;
	*npages_out = 0;
	cexec_test_delay(ex, request_id);
	rc = creg_owner_acquire(rkey, &v, &lease);
	if (rc) {
		if (crt_log_level() > 0)
			crt_log("owner acquire failed rkey=0x%x op=%u rc=%d",
				 rkey, (unsigned)CPROTO_OP_REPAIR_REVERSE, rc);
		return (rc == -ESHUTDOWN) ? (int32_t)ESHUTDOWN :
		       (rc == -EBUSY) ? (int32_t)EBUSY :
					(int32_t)ENOENT;
	}
	if (!cexec_public_access(&v, rkey, dir)) {
		creg_lease_put(lease);
		return EACCES;
	}
	if (cexec_va_to_span(&v, exact_va, xlen, &page_idx, &npages, &off)) {
		creg_lease_put(lease);
		return EINVAL;
	}
	if (cexec_kernel_pin(sym_fd, &v, page_idx, npages, &sst, NULL, 0)) {
		creg_lease_put(lease);
		return (int32_t)sst;
	}
	if (!v.lkey) {
		(void)cexec_kernel_unpin(sym_fd, &v, page_idx, npages);
		creg_lease_put(lease);
		return EINVAL;
	}
	if (cexec_version_gate(&v, page_idx, off, xlen, &sst)) {
		(void)cexec_kernel_unpin(sym_fd, &v, page_idx, npages);
		creg_lease_put(lease);
		return (int32_t)sst;
	}
	*lease_out = lease;
	*view_out = v;
	*page_idx_out = page_idx;
	*npages_out = npages;
	return 0;
}

CRT_INTERNAL int cexec_reverse_unpin_direct(int sym_fd, int mr_id,
					    uint64_t va, uint64_t len)
{
	struct symrdma_ioc_pin pin;

	if (sym_fd < 0 || mr_id < 0)
		return -1;
	memset(&pin, 0, sizeof(pin));
	pin.mr_id = mr_id;
	pin.va = va;
	pin.len = len;
	return ioctl(sym_fd, SYMRDMA_IOC_UNPIN_PAGES, &pin) ? -1 : 0;
}

static void cexec_exec(struct cexec *ex, uint64_t job_id,
		       const struct cexec_cmd *cmd, struct cexec_result *res)
{
	struct creg_owner_view v;
	uint64_t lease = 0;
	int rc;

	if (cmd->head.kind == CEXEC_JOB_ATOMIC) {
		const struct cproto_atomic command = {
			.rkey = cmd->head.rkey, .op = cmd->head.dir, .va = cmd->head.va,
			.operand_a = cmd->head.operand_a, .operand_b = cmd->head.operand_b,
		};

		res->mlen = 0;
		res->status = cexec_atomic_run(ex, &command, cmd->head.request_id, &res->old_val);
		return;
	}
	memset(res, 0, sizeof(*res));
 if(cmd->head.kind==CEXEC_JOB_RDV_MEMORY){
  int memory_rc=cexec_memory_ioctl(&cmd->memory,cmd->memory_operation);
  res->status=memory_rc;res->memory_succeeded=!memory_rc;return;
 }
	cexec_test_delay(ex, cmd->head.request_id);
	rc = creg_owner_acquire(cmd->head.rkey, &v, &lease);
	if (rc) {
		if (crt_log_level() > 0)
			crt_log("owner acquire failed rkey=0x%x op=%u rc=%d",
				 cmd->head.rkey, cmd->head.op, rc);
		/* Unmanaged/stale rkeys return ENOENT (foreign pinned MRs are
		 * classified at the initiator before invoking peer repair). */
		res->status = (rc == -ESHUTDOWN) ? (int32_t)ESHUTDOWN :
			      (rc == -EBUSY) ? (int32_t)EBUSY :
					       (int32_t)ENOENT;
		return;
	}

	if (cmd->head.op == CPROTO_OP_REPAIR_INLINE) {
		uint64_t page_idx = 0;
		uint32_t npages = 0, off = 0;
		void *page;

		if (!cexec_public_access(&v, cmd->head.rkey, cmd->head.dir)) {
			res->status = EACCES;
			goto out_lease;
		}
		if (cexec_va_to_span(&v, cmd->head.va, cmd->len,
				     &page_idx, &npages, &off) ||
		    npages != 1) {
			res->status = EINVAL;
			goto out_lease;
		}
		if (cmd->head.sym_fd < 0 || v.mr_id < 0) {
			res->status = ENOENT;
			goto out_lease;
		}
		page = (void *)(uintptr_t)cmd->head.va;
		int writing = cmd->head.dir == CONTROL_DIR_WRITE;
		if (writing)
			memcpy(page, cmd->inline_data, cmd->len);
#if SYMRDMA_ORDERING
		/* Ordered mode restores the DMA page before reporting success. */
		res->status = cexec_restore_dma_page(cmd->head.sym_fd, v.mr_id,
						     page_idx, cmd->head.session_id,
						     cmd->head.request_id, job_id);
		if (res->status)
			goto out_lease;
#endif
		if (!writing) {
			memcpy(res->resp_data, page, cmd->len);
			res->resp_len = cmd->len;
		}
		res->page_idx = page_idx;
		res->mlen = 1;
#if SYMRDMA_ORDERING
		goto out_lease;
#else
		/* Transfer the lease through the existing result to warm the
		 * DMA mapping after the owner has posted its reply. */
		res->lease = lease;
		res->view = v;
		return;
#endif
	}

	{
		uint32_t i, nrev = 0;

		for (i = 0; i < cmd->nspan; i++) {
			if (!cexec_public_access(&v, cmd->head.rkey, cmd->span[i].dir)) {
				res->status = EACCES;
				goto out_lease;
			}
		}
		res->nspan = cmd->nspan;
		for (i = 0; i < cmd->nspan; i++) {
			const struct cproto_repair_span *sp = &cmd->span[i];
			uint64_t page_idx = 0;
			uint32_t npages = 0, off = 0, sst = 0;

			uint64_t exact_va = (sp->va & ~(uint64_t)(CONTROL_PAGE_SIZE - 1)) + sp->xoff;

			if (cexec_va_to_span(&v, exact_va, sp->xlen,
					     &page_idx, &npages, &off)) {
				res->span_status[i] = EINVAL;
				continue;
			}
			if (cexec_kernel_pin(cmd->head.sym_fd, &v, page_idx,
					     npages, &sst, cmd, job_id)) {
				res->span_status[i] = (int32_t)sst;
				continue;
			}
			if (!v.lkey) {
				(void)cexec_kernel_unpin(cmd->head.sym_fd, &v,
							 page_idx, npages);
				res->span_status[i] = EINVAL;
				continue;
			}
			if (cexec_version_gate(&v, page_idx, off,
					       sp->xlen, &sst)) {
				(void)cexec_kernel_unpin(cmd->head.sym_fd, &v,
							 page_idx, npages);
				res->span_status[i] = (int32_t)sst;
				continue;
			}
			res->span_status[i] = 0;
			res->span_page_idx[i] = page_idx;
			res->span_npages[i] = npages;
			res->span_pinned[i] = 1;
			nrev++;
		}
		res->mlen = cmd->nspan;
		res->status = 0;
		if (nrev) {
			res->view = v;
			res->lease = lease;
			res->rev_needed = nrev;
			return;
		}
		/* Not one span needs a reverse write although the initiator asked for
		 * them: responding "ok" here is how a request that did report missing
		 * pages got a silent success. Fail closed and let the
		 * initiator re-probe. */
		res->status = EAGAIN;
		goto out_lease;
	}

out_lease:
	if (lease)
		creg_lease_put(lease);
	res->lease = 0;
}

/* The service thread consumes its own dependency-ready FIFO. Return the
 * finished job directly to the owner before executing another command. */
CRT_INTERNAL int cexec_run_next(struct cexec *ex, uint64_t *job_id)
{
	struct cexec_ready_ent ent;
	struct cexec_job *job;
	const struct cexec_cmd *cmd;
	struct cexec_result *res;
#if SYMRDMA_TRACE
	int64_t start;
#endif

	if (!ex || !job_id)
		return -EINVAL;
	if (!ex->run || !ex->ready_count)
		return -ENOENT;
	ent = ex->ready[ex->ready_head];
	ex->ready_head = (ex->ready_head + 1) % CEXEC_CAP;
	ex->ready_count--;
	job = &ex->job[ent.idx];
	if (!job->taken || job->job_id != ent.job_id)
		return crt_violation(&ex->fail_closed, &ex->violations);
	cmd = &ex->cmd[ent.idx];
	res = &ex->res[ent.idx];
#if SYMRDMA_TRACE
	start = ctrace_ts();
	if (job->trace_queued_ns) {
		ctrace_at(CTRACE_PHASE_EXEC_QUEUE, cmd->head.session_id, cmd->head.request_id,
			  ent.job_id, 0, job->trace_queued_ns, start - job->trace_queued_ns);
		job->trace_queued_ns = 0;
	}
#endif
	if (cexec_job_claim(ex, ent.job_id))
		return -EPROTO;
	if (job->cancelled) {
		memset(res, 0, sizeof(*res));
		res->status = ECANCELED;
		CTRACE_ONLY(ex->jobs_cancelled++);
	} else {
		cexec_exec(ex, ent.job_id, cmd, res);
	}
	ctrace_done(CTRACE_PHASE_EXEC_RUN, cmd->head.session_id, cmd->head.request_id,
		    ent.job_id, res->status > 0 ? res->status : 0, start);
	if (cexec_job_finish(ex, ent.job_id, res->status, res->mlen))
		return -EPROTO;
	*job_id = ent.job_id;
	return 0;
}

/* Take a FIFO prefix of ready CPU atomics. A different operation at
 * the head is returned alone so its transport work can run first. */
CRT_INTERNAL int cexec_run_ready(struct cexec *ex, uint64_t *jobs, unsigned limit)
{
	unsigned count = 1;

	if (!limit || !ex->ready_count)
		return 0;
	if (ex->cmd[ex->ready[ex->ready_head].idx].head.op == CPROTO_OP_ATOMIC) {
		while (count < limit && count < ex->ready_count) {
			unsigned slot = (ex->ready_head + count) % CEXEC_CAP;
			if (ex->cmd[ex->ready[slot].idx].head.op != CPROTO_OP_ATOMIC)
				break;
			count++;
		}
	}
	for (unsigned i = 0; i < count; ++i) {
		int rc = cexec_run_next(ex, &jobs[i]);
		if (rc)
			return rc;
	}
	return (int)count;
}

#if SYMRDMA_TEST_INJECT
static uint32_t cexec_env_us(const char *name, uint32_t cap)
{
	const char *e = getenv(name);
	long v;

	if (!e || !*e)
		return 0;
	v = atol(e);
	if (v <= 0)
		return 0;
	return (uint32_t)(v > (long)cap ? (long)cap : v);
}
#endif

CRT_INTERNAL int cexec_start(struct cexec *ex)
{
	if (!ex)
		return -EINVAL;
	if (ex->run)
		return -EBUSY;
#if SYMRDMA_TEST_INJECT
	ex->test_delay_us = cexec_env_us("SYMRDMA_CTRL_TEST_DELAY_US",
					 CEXEC_TEST_DELAY_MAX_US);
	ex->test_jitter_us = cexec_env_us("SYMRDMA_CTRL_TEST_DELAY_JITTER_US",
					  CEXEC_TEST_JITTER_MAX_US);
	ex->test_delay_jobs = cexec_env_us("SYMRDMA_CTRL_TEST_DELAY_JOBS",
					   CEXEC_TEST_DELAY_JOBS_MAX);
#endif
	__atomic_store_n(&ex->run, 1, __ATOMIC_RELEASE);
#if SYMRDMA_TEST_INJECT
	if (ex->test_delay_us || ex->test_jitter_us)
		crt_log("test injection: delay_us=%u jitter_us=%u jobs=%u "
			 "(test-only, always 0 in production)", ex->test_delay_us,
			 ex->test_jitter_us, ex->test_delay_jobs);
#endif
	return 0;
}

CRT_INTERNAL void cexec_stop(struct cexec *ex)
{
	uint32_t i;

	if (!ex)
		return;
	__atomic_store_n(&ex->run, 0, __ATOMIC_RELEASE);
	pthread_mutex_lock(&ex->mu);
	ex->ready_head = ex->ready_count = 0;
	for (i = 0; i < ex->slot_limit; i++)
		ex->job[i].queued = 0;
	pthread_mutex_unlock(&ex->mu);

#if SYMRDMA_TRACE
	crt_log("executor shutdown: jobs_done=%ld jobs_cancelled=%ld",
		__atomic_load_n(&ex->jobs_done, __ATOMIC_RELAXED),
		__atomic_load_n(&ex->jobs_cancelled, __ATOMIC_RELAXED));
#endif
}

CRT_INTERNAL void cexec_fini(struct cexec *ex)
{
	if (!ex || !ex->inited)
		return;
	pthread_mutex_destroy(&ex->mu);
	ex->inited = 0;
}

CRT_INTERNAL int cexec_job_kind(struct cexec *ex,uint64_t id,enum cexec_job_kind *out)
{
 if(!ex||!out)return -EINVAL;
 pthread_mutex_lock(&ex->mu);struct cexec_job *j=cexec_find_locked(ex,id);
 if(j)*out=(enum cexec_job_kind)j->kind;
 pthread_mutex_unlock(&ex->mu);return j?0:-ENOENT;
}
CRT_INTERNAL int cexec_memory_ioctl(const struct sir_rdv_span *s,unsigned op)
{
 if(!s||!sir_rdv_backend_valid(&s->backend)||s->backend.kind!=SIR_RDV_SYM_PIN||!s->length||
  (op!=CEXEC_MEMORY_PIN&&op!=CEXEC_MEMORY_UNPIN))return EINVAL;
 struct symrdma_ioc_pin p={.mr_id=s->backend.mr_id,.va=s->cpu_address,.len=s->length};
 int rc=ioctl(s->backend.dupfd,op==CEXEC_MEMORY_PIN?SYMRDMA_IOC_PIN_PAGES:SYMRDMA_IOC_UNPIN_PAGES,&p);
 return rc?(errno?errno:EIO):0;
}
