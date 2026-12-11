/* SPDX-License-Identifier: GPL-2.0 */

#ifndef NPRDMA_INTERNAL_H
#define NPRDMA_INTERNAL_H

#if defined(__GNUC__)
#define NPRDMA_INTERNAL __attribute__((visibility("hidden")))
#else
#define NPRDMA_INTERNAL
#endif

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <stdarg.h>
#include <pthread.h>
#include <infiniband/verbs.h>
#include "symrdma_abi.h"
#include "symrdma_mkey.h"
#include "sentinel.h"
#include "detect.h"
#include "repair_policy.h"

/* Owner compact paths share this version-validation threshold across both
 * unordered (SYMRDMA_ORDERING=0) and ordered (SYMRDMA_ORDERING=1) builds.
 * Generic fallback paths retain SYMRDMA_SENTINEL_THRESHOLD (4096 bytes). */
#ifndef SYMRDMA_VERSION_MIN
#define SYMRDMA_VERSION_MIN 8192
#endif
#if SYMRDMA_VERSION_MIN != 4096 && SYMRDMA_VERSION_MIN != 8192
#error "SYMRDMA_VERSION_MIN must be 4096 or 8192"
#endif

#include "control/sir.h"
#include "verbs/libnprdma.h"
#include "engine/op.h"
#include "engine/order.h"
#include "verbs/qp_limits.h"

extern int sir_is_internal_qp(const struct ibv_qp *qp);
extern int sir_is_internal_cq(const struct ibv_cq *cq);

extern NPRDMA_INTERNAL int sym_fd;

extern NPRDMA_INTERNAL struct ibv_mr *(*g_real_reg_mr_iova2)(struct ibv_pd *, void *, size_t,
					     uint64_t, unsigned int);

#ifndef SYMRDMA_STATS
#define SYMRDMA_STATS 0
#endif
#ifndef SYMRDMA_TRACE
#define SYMRDMA_TRACE 0
#endif
#ifndef SYMRDMA_DEBUG
#define SYMRDMA_DEBUG 0
#endif
#ifndef SYMRDMA_TEST_INJECT
#define SYMRDMA_TEST_INJECT 0
#endif
#ifndef SYMRDMA_STRONG_VERIFY
#define SYMRDMA_STRONG_VERIFY 0
#endif

#if SYMRDMA_DEBUG
NPRDMA_INTERNAL int debug_on(void);
#else
#define debug_on() 0
#endif
static inline void npr_log_emit_buf(const char *buf, size_t n)
{
	size_t off = 0;

	while (off < n) {
		ssize_t r = write(2, buf + off, n - off);

		if (r < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		off += (size_t)r;
	}
}

static inline void npr_log_emit(const char *fmt, ...)
	__attribute__((format(printf, 1, 2)));

static inline void npr_log_emit(const char *fmt, ...)
{
	char buf[512];
	va_list ap;
	int n;

	va_start(ap, fmt);
	n = vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	if (n < 0)
		return;
	if ((size_t)n >= sizeof(buf)) {
		static const char mark[] = " …TRUNC";
		size_t keep = sizeof(buf) - sizeof(mark);

		memcpy(buf + keep, mark, sizeof(mark) - 1);
		n = (int)(keep + sizeof(mark) - 1);
	}
	npr_log_emit_buf(buf, (size_t)n);
}

/* The version table is read through the MR handle, not through a key: a local
 * sink page is identified by its lkey and a remote range by its rkey, and
 * taking the handle first makes the caller say which surface it means
 * (The delivery invariant has a local sink face as well as a remote one.)
 */
struct mr_entry;

NPRDMA_INTERNAL const struct mr_entry *npr_mr_by_lkey(uint32_t lkey);
NPRDMA_INTERNAL int npr_dp_mr_bind(struct ibv_pd *pd, const struct npr_sge *sges,
				   unsigned num_sge, int is_read,
				   const struct mr_entry **out_mrs);
NPRDMA_INTERNAL void npr_dp_mr_unbind(const struct mr_entry *const *mrs,
				      unsigned num_sge);
NPRDMA_INTERNAL int npr_dp_mr_carrier_rkey(const struct mr_entry *m, int write,
					   uint32_t *out);
NPRDMA_INTERNAL int npr_dp_native_local_rkey(struct ibv_pd *pd,
					     const struct npr_sge *sge,
					     int is_read, uint32_t *rkey_out);
static inline const struct mr_entry *npr_mr_for_op(const struct npr_op *op,unsigned i)
{return op->inline_||i>=op->num_sge?NULL:op->local_mr[i]?op->local_mr[i]:op->local_bound?NULL:npr_mr_by_lkey(op->sge[i].lkey);}
NPRDMA_INTERNAL int npr_data_lkey_owned(const struct npr_op *,unsigned,int,uint32_t *);
NPRDMA_INTERNAL int npr_data_rkey_owned(const struct npr_op *,unsigned,int,uint32_t *);

NPRDMA_INTERNAL int npr_resolve_remote(struct npr_op *);
NPRDMA_INTERNAL int npr_resolve_remote_after_miss(struct npr_op *);
/* The write path's key has one source. An application write lands on
 * the write view, so its key is the MR's write-view key, resolved in process:
 * (1) the published export (SIR peer registry) first - the cross-host owner's
 * key; (2) else the MR object's own write_key, set once at registration (the
 * WREG auxiliary MR's rkey for a read+write MR, the application MR's own rkey
 * for a write-only MR) - an own/loopback write needs neither a published
 * export nor a session. No key from either path is fail-closed: the read key
 * is never a write key. Returns 0 with *out = the write key, -1 otherwise
 * (the caller must reject the op). */
/* npr_write_key() outcomes: RESOLVED = *out is the write-view key to post with;
 * NONE = the target is ours and has no write view (fail-closed: the read key is
 * never a write key); FOREIGN = the rkey is not ours to resolve (a bare app
 * posting keys it got out of band), so the application's choice stands. */
#define NPR_WRITE_KEY_RESOLVED 0
#define NPR_WRITE_KEY_NONE     (-1)
#define NPR_WRITE_KEY_FOREIGN  1

NPRDMA_INTERNAL int npr_data_lkey(uint32_t app_lkey, int write, uint32_t *out);
NPRDMA_INTERNAL int npr_data_rkey(uint32_t app_lkey, int write, uint32_t *out);
NPRDMA_INTERNAL int npr_write_key(const struct npr_op *op, uint32_t *out);
/* A mixed-permission public rkey addresses the read window. Only its
 * authorized logical WRITE is translated to the peer's write window. */
static inline uint32_t npr_public_write_rkey(const struct sir_export *exp,uint32_t key)
{
 const unsigned mixed=IBV_ACCESS_REMOTE_READ | IBV_ACCESS_REMOTE_WRITE;
 if(exp->app_rkey && exp->app_rkey==key && (exp->app_access & mixed)==mixed)
  return exp->write_rkey;
 return key;
}
struct npr_prehold {
 unsigned pinned,pinning,mr_ref;
	const struct mr_entry *mr;
	uint64_t va;
	uint64_t len;
};

/* A holder reserves capacity and original MR identity before PIN can yield.
 * Callback success means the PIN is recorded in a stable cleanup owner. */
struct npr_preholder {
	int (*pin)(void *ctx, const struct mr_entry *m, uint64_t va, uint64_t len);
	void *ctx;
};

/* The one pre-check primitive, shared by both posting faces, and a
 * routing judge - not only a delivery invariant. Judges every local face of the
 * op by the version-table parity (npr_version_read_mr): the local buffer (a
 * read's sink / a write's source, via sge[0].lkey) and, when the rkey resolves
 * to an in-process owner, the target range. A face found absent is pinned
 * (npr_local_pin: promote + hold) and the hold is registered with the op's
 * holder; *absent is set because that op must then not be emitted optimistically
 * - it goes to the bilateral carrier (repair facet).
 *
 * Outcomes: 0 with *absent == 0 - every face judged and real; 0 with *absent > 0
 * - a face was absent and is now held (carry the op through the carrier, or fail
 * it closed when there is no carrier channel); -1 - a face could not be judged,
 * or its PIN/holder failed (fail-closed: the op is never posted as if checked).
 * "Not judged" is distinguishable from "judged clean": a face that belongs to no
 * adopted MR is not judged at all (no version table exists for it), while a face
 * whose version table exists but cannot be read is -1, never 0.
 * sg_validated requires the same SGE shape and inline mode as at routing. */
NPRDMA_INTERNAL int npr_precheck(const struct npr_op *op,
				 const struct npr_preholder *h, int *absent, int sg_validated);
enum npr_none_read_check {
	NPR_NONE_READ_RESIDENT,
	NPR_NONE_READ_ABSENT,
	NPR_NONE_READ_FALLBACK,
	NPR_NONE_READ_NATIVE,
};
#define NPR_NONE_READ_SINGLE_V_MAX (1u + SYMRDMA_VERSION_MIN / SYMRDMA_PAGE_SIZE)
#define NPR_NONE_READ_MULTI_V_MAX  (NPR_OP_MAX_SGE * 2u)
/* Owner-poll small READ/WRITE local precheck (single or multi-SGE). Samples
 * the application's adopted buffer without taking an MR lease. */
NPRDMA_INTERNAL int npr_none_read_precheck(const struct ibv_send_wr *wr);
NPRDMA_INTERNAL int npr_dp_local_sges_valid(const struct ibv_send_wr *wr);
#if SYMRDMA_STRONG_VERIFY
NPRDMA_INTERNAL int npr_none_read_precheck_v(const struct ibv_send_wr *wr,
                                             uint32_t *v_out, unsigned *v_count,
                                             unsigned v_cap);
NPRDMA_INTERNAL int npr_none_read_sink_changed(const struct npr_sge *sges,
                                               unsigned num_sge,
                                               const uint32_t *v1,
                                               unsigned v1_count);
#endif
NPRDMA_INTERNAL size_t npr_max_snapshot_length(const struct ibv_pd *);
NPRDMA_INTERNAL int npr_none_version_reserve_mr(struct ibv_pd *,size_t);
NPRDMA_INTERNAL int npr_none_version_snapshot(const struct ibv_sge *,uint32_t *,unsigned);
NPRDMA_INTERNAL int npr_version_read_mr(const struct mr_entry *e, uint64_t va,
					uint32_t *out, unsigned long np);
/* Increment one takeover/passthrough stat counter from the interposer side. */
#if SYMRDMA_STATS
NPRDMA_INTERNAL void npr_engine_stat_inc(unsigned idx);
#endif

/* Restore the NIC view after a CPU-only write into a managed local buffer. */
NPRDMA_INTERNAL int npr_local_restore_cpu_write(const struct mr_entry *, uint64_t addr,
                                               uint64_t len);
NPRDMA_INTERNAL int npr_local_atomic_store_restore(uint32_t lkey, uint64_t addr,
                                                   uint64_t old);
/* Temporary local pin/unpin for bilateral repair and SEND/RECV: PIN promotes
 * and holds the page across DMA; UNPIN releases the hold only and reports
 * any observed page transitions without evicting or touching the mapping. */
NPRDMA_INTERNAL int npr_local_pin(const struct mr_entry *e, uint64_t va,
				  uint64_t len);
NPRDMA_INTERNAL int npr_local_unpin_observed(const struct mr_entry *,uint64_t,uint64_t,unsigned long *,int *);
NPRDMA_INTERNAL int npr_local_unpin(const struct mr_entry *e, uint64_t va,
				    uint64_t len, unsigned long *transitions);

#define NPRDMA_INFLIGHT_MAX 128

#define NPR_DETECT_INLINE_PAGES 8
#define NPR_DATA_LEN_MAX       (4ULL * 1024 * 1024)
#define NPR_DETECT_PAGES_MAX    1025

struct npr_detect_domain {
	unsigned np;
	uint8_t miss_inline[NPR_DETECT_INLINE_PAGES];
	uint8_t *miss;
	uint8_t *heap;
};

struct npr_gate_item {
 struct npr_cq_entry *cq_owner;
 struct npr_gate_item *next, *prev, *free_next;
 unsigned owner_refs, lane;
 uint64_t generation,connection_epoch;
 uint64_t sequence;
 unsigned allocated : 1;
 unsigned linked : 1;
 unsigned spill : 1;
#if SYMRDMA_ORDERING
 unsigned heap : 1;
#endif
	struct ibv_wc wc;
	unsigned ready : 1;
	unsigned visible : 1;
	unsigned consumed : 1;
	unsigned notification_seen : 1;
 /* Eligibility of a software receive, independent of public WC flags. */
 unsigned software_solicited : 1;
 /* Native errors may pass an unfinished invisible READ, never acknowledge it. */
};

struct npr_poll_output {
 struct ibv_wc *wc;
 unsigned capacity, delivered;
};
struct npr_cq_entry {
 struct npr_atomic_ticket *atomic_head, *atomic_ready, *atomic_ready_tail, *atomic_free;
	struct ibv_cq *cq;
	int drift;

	struct npr_gate_item *ring;
	unsigned cap, head, n;
 unsigned gate_initialized;
 /* Immutable event membership; generic admission is a conservative CQ-life
  * fallback. Pure direct CQs never enter generic per-poll maintenance. */
 unsigned none_public_events, none_generic_poll;
 /* Sticky classification; stable only for this CQ lifetime. No WR refs. */
 unsigned none_version_general;
 struct npr_none_version_qp *none_version_single;
 /* Dynamic scope of mixed/event/repair callbacks on this CQ. */
 struct npr_poll_output *callback_output;
 struct npr_none_ready *none_ready_first, *none_ready_last;
 uint64_t gate_sequence;
 struct npr_gate_item *first, *last, *free_primary, *free_ready;
	/* Ready-only spill cells never alias reserved logical completion cells. */
 struct npr_gate_item *ready_overflow;
 unsigned ready_cap, ready_head, ready_n;
	unsigned long overflow;
	struct npr_cq_entry *next;
 /* Provider-consumed native CQEs, not logical/application completions.
  * Kept at the tail so existing hot CQ fields retain their offsets. */
 struct ibv_wc none_native_wc[16];
 unsigned none_native_pos, none_native_count;
 unsigned boot_busy;
};

#define NPR_BOOT_WRID_MAGIC  0x53594d424f4f5400ULL
#define NPR_BOOT_WRID_MASK   0xffffffffffffff00ULL
#define NPR_BOOT_WRID_RECV1  (NPR_BOOT_WRID_MAGIC | 1ULL)
#define NPR_BOOT_WRID_RECV2  (NPR_BOOT_WRID_MAGIC | 2ULL)
#define NPR_BOOT_WRID_SEND1  (NPR_BOOT_WRID_MAGIC | 3ULL)
#define NPR_BOOT_WRID_SEND2  (NPR_BOOT_WRID_MAGIC | 4ULL)

#define NPR_GATE_SLACK 64
#define NPR_GATE_DEFAULT 1024

#define NPRDMA_BATCH_SPAN  (256u * 1024u)
#define NPR_PRECHECK_CHUNK_PAGES 16

struct npr_qp_state {
	struct ibv_qp *qp;
	uint32_t qp_num;
	unsigned lifecycle_refs; /* stable old-state borrow across cleanup yields */
	struct ibv_cq *send_cq;
	unsigned sq_sig_all : 1;
	unsigned closing : 1;
	unsigned dead : 1;
	struct npr_qp_state *next;
};

struct npr_ctx_entry {
	struct ibv_context *ctx;
 struct npr_qp_limits qp_limits;
 struct ibv_qp *atomic_post_qp;
 struct npr_cq_entry *atomic_post_cq;
 unsigned atomic_sig_all, atomic_tail_dirty;
 uint32_t atomic_managed_rkey;
 unsigned non_atomic_posted;
 unsigned posting_refs, posting_blocked;
	unsigned closing : 1;
	int (*real_post_send)(struct ibv_qp *qp, struct ibv_send_wr *wr,
			      struct ibv_send_wr **bad_wr);
	int (*real_post_recv)(struct ibv_qp *, struct ibv_recv_wr *, struct ibv_recv_wr **);
	int (*real_req_notify_cq)(struct ibv_cq *, int);
	int (*real_poll_cq)(struct ibv_cq *cq, int num_entries,
			    struct ibv_wc *wc);
	struct npr_cq_entry *cqs;
	struct npr_qp_state *qps;
	struct npr_sq_depth *depths;
	struct npr_qp_state *dead_qps;
	struct npr_ctx_entry *next;
};

struct npr_sq_depth {
	struct ibv_qp *qp;
	unsigned app_depth;
	unsigned sq_sig_all : 1;
	struct npr_sq_depth *next;
};

extern NPRDMA_INTERNAL struct npr_ctx_entry *npr_ctx_list;

NPRDMA_INTERNAL struct npr_ctx_entry *npr_ctx_get(struct ibv_context *ctx);
NPRDMA_INTERNAL int npr_posting_enter(struct npr_ctx_entry *);
NPRDMA_INTERNAL void npr_posting_leave(struct npr_ctx_entry *);
NPRDMA_INTERNAL int npr_posting_wait(struct npr_ctx_entry *);
NPRDMA_INTERNAL struct npr_cq_entry *npr_cq_get(struct npr_ctx_entry *ce, struct ibv_cq *cq);

/* Sequence comparisons are only between bounded sets of live CQ positions. */
static inline int npr_gate_before(uint64_t a, uint64_t b)
{
 return (int64_t)(a - b) < 0;
}
NPRDMA_INTERNAL struct npr_gate_item *npr_gate_reserve_raw(struct npr_cq_entry *);
void npr_gate_get(struct npr_gate_item *);
void npr_gate_put(struct npr_gate_item *);
void npr_gate_set_lane(struct npr_gate_item *, unsigned);
int npr_gate_push_wc_lane(struct npr_cq_entry *, const struct ibv_wc *, unsigned);
int npr_gate_next_notification(struct npr_cq_entry *, struct ibv_wc *, unsigned *);
NPRDMA_INTERNAL int npr_gate_pop(struct npr_cq_entry *cqe, struct ibv_wc *wc);

NPRDMA_INTERNAL int npr_none_atomic_post(struct npr_ctx_entry *,struct ibv_qp *,struct ibv_send_wr *);
NPRDMA_INTERNAL int npr_poll_verified_cq(struct npr_ctx_entry *, struct npr_cq_entry *, int, struct ibv_wc *);

NPRDMA_INTERNAL int npr_drain_cq(struct npr_ctx_entry *ce,
				 struct npr_cq_entry *cqe);

NPRDMA_INTERNAL void npr_cq_note_depth(struct npr_ctx_entry *ce,
				       struct ibv_cq *cq, int app_cqe);

NPRDMA_INTERNAL void npr_qp_native_discard(struct npr_ctx_entry *, struct ibv_qp *, uint32_t, uint64_t, struct npr_qp_state *, int);
NPRDMA_INTERNAL struct npr_qp_state *npr_qp_state_find(struct npr_ctx_entry *,struct ibv_qp *);
NPRDMA_INTERNAL struct npr_qp_state *npr_qp_state_reserve(unsigned, int);
NPRDMA_INTERNAL void npr_qp_state_abort(struct npr_qp_state *);
NPRDMA_INTERNAL void npr_qp_state_commit(struct npr_ctx_entry *, struct npr_qp_state *, struct ibv_qp *);
NPRDMA_INTERNAL void npr_qp_note_depth(struct npr_ctx_entry *ce,
				       struct ibv_qp *qp,
				       unsigned app_depth);

NPRDMA_INTERNAL void npr_qp_note_sig_all(struct npr_ctx_entry *, struct ibv_qp *, int);
NPRDMA_INTERNAL int npr_qp_sig_all(struct npr_ctx_entry *, struct ibv_qp *);

NPRDMA_INTERNAL void npr_qp_destroy_abort(struct npr_ctx_entry *, struct ibv_qp *);
NPRDMA_INTERNAL void npr_qp_destroy_begin(struct npr_ctx_entry *ce,
					  struct ibv_qp *qp);

NPRDMA_INTERNAL void npr_cq_destroy(struct npr_ctx_entry *ce,
				    struct ibv_cq *cq);

struct npr_none_write_slot {
 uint64_t wr_id, local_addr, remote_addr;
 uint32_t len, lkey, rkey, flags;
};
_Static_assert(sizeof(struct npr_none_write_slot)==40,"compact WRITE slot");
#define NPR_NW_DONE      (1u<<31)
#define NPR_NW_ERROR     (1u<<30)
#define NPR_NW_MULTI_SGE (1u<<29)
struct npr_none_write_ext {
 uint32_t num_sge;
 struct npr_sge sge[NPR_OP_MAX_SGE];
};
/* >= SYMRDMA_VERSION_MIN version verification, shared by READ and WRITE. */
NPRDMA_INTERNAL int npr_none_version_qp_create(struct npr_ctx_entry *,struct ibv_qp *,unsigned,int);
NPRDMA_INTERNAL int npr_none_version_prepare(struct npr_ctx_entry *,struct ibv_qp *);
NPRDMA_INTERNAL void npr_none_version_qp_forget(struct ibv_qp *,int);
NPRDMA_INTERNAL unsigned npr_none_version_qp_pending(struct ibv_qp *);
NPRDMA_INTERNAL int npr_none_version_cq_busy(struct ibv_cq *);
NPRDMA_INTERNAL int npr_none_version_submit_owner(struct npr_ctx_entry *,struct ibv_qp *,struct ibv_send_wr *,struct ibv_send_wr **);
 NPRDMA_INTERNAL int npr_none_version_wc(struct npr_ctx_entry *,struct npr_cq_entry *,const struct ibv_wc *,struct npr_poll_output *);
NPRDMA_INTERNAL int npr_none_version_resume(struct npr_ctx_entry *,struct npr_cq_entry *);
NPRDMA_INTERNAL int npr_none_write_qp_create(struct npr_ctx_entry *,struct ibv_qp *,unsigned,int);
NPRDMA_INTERNAL int npr_none_write_prepare(struct npr_ctx_entry *,struct ibv_qp *);
NPRDMA_INTERNAL void npr_none_write_qp_forget(struct ibv_qp *,int);
NPRDMA_INTERNAL int npr_none_write_submit_owner(struct npr_ctx_entry *,struct ibv_qp *,struct ibv_send_wr *,struct ibv_send_wr **);
NPRDMA_INTERNAL int npr_none_write_anchor(struct ibv_qp *);
NPRDMA_INTERNAL int npr_none_write_wc(struct npr_ctx_entry *,struct npr_cq_entry *,const struct ibv_wc *);
NPRDMA_INTERNAL int npr_none_write_resume(struct npr_ctx_entry *,struct npr_cq_entry *);
NPRDMA_INTERNAL unsigned npr_none_write_qp_pending(struct ibv_qp *);
NPRDMA_INTERNAL int npr_none_ring_qp_create(struct npr_ctx_entry *,struct ibv_qp *,unsigned,int);
NPRDMA_INTERNAL void npr_none_ring_qp_forget(struct ibv_qp *);
NPRDMA_INTERNAL int npr_none_ring_wc(struct npr_ctx_entry *,struct npr_cq_entry *,const struct ibv_wc *);
NPRDMA_INTERNAL int npr_none_ring_anchor(struct ibv_qp *);
static inline int npr_none_anchor_tails(struct ibv_qp *qp)
{
 int rc=npr_none_ring_anchor(qp);
 return rc ? rc : npr_none_write_anchor(qp);
}
NPRDMA_INTERNAL unsigned npr_none_ring_qp_pending(struct ibv_qp *);
NPRDMA_INTERNAL int npr_none_read_submit_owner(struct npr_ctx_entry *, struct ibv_qp *,
                                              struct ibv_send_wr *, struct ibv_send_wr **);
NPRDMA_INTERNAL int npr_none_read_submit(struct npr_ctx_entry *, struct ibv_qp *,
 struct ibv_send_wr *, struct ibv_send_wr **);
NPRDMA_INTERNAL int npr_dp_wwi_submit(struct npr_ctx_entry *, struct ibv_qp *,
                                      struct ibv_send_wr *, struct ibv_send_wr **);
NPRDMA_INTERNAL int npr_dp_send_or_wwi_submit(struct npr_ctx_entry *, struct ibv_qp *,
                                              struct ibv_send_wr *, struct ibv_send_wr **);
NPRDMA_INTERNAL int npr_dp_interop_submit(struct npr_ctx_entry *, struct ibv_qp *,
                                          struct ibv_send_wr *, struct ibv_send_wr **,
                                          uint32_t);
NPRDMA_INTERNAL int npr_dp_chunk_submit(struct npr_ctx_entry *, struct ibv_qp *,
                                        struct ibv_send_wr *, struct ibv_send_wr **,
                                        uint32_t);
NPRDMA_INTERNAL void npr_dp_staging_forget_pd(struct ibv_pd *);
NPRDMA_INTERNAL int npr_rdv_native_pd_release(struct ibv_pd *);
#if SYMRDMA_ORDERING
NPRDMA_INTERNAL int npr_dp_order_post_send(struct npr_ctx_entry *, struct ibv_qp *,
                                           struct ibv_send_wr *, struct ibv_send_wr **);
NPRDMA_INTERNAL void npr_dp_order_cancel_qp(struct ibv_qp *, int);
#endif

#endif
