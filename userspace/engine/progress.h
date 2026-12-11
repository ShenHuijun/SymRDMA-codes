/* SPDX-License-Identifier: GPL-2.0 */
#ifndef NPR_PROGRESS_H
#define NPR_PROGRESS_H
#include <infiniband/verbs.h>

enum npr_order_strict_mode {
 NPR_ORDER_STRICT_INVALID = -2,
 NPR_ORDER_STRICT_FROM_ENV = -1,
 NPR_ORDER_STRICT_OFF = 0,
 NPR_ORDER_STRICT_ON = 1,
};

static inline enum npr_order_strict_mode npr_order_parse_strict_mode(const char *value)
{
 if (!value)
  return NPR_ORDER_STRICT_OFF;
 if ((value[0] == '0' || value[0] == '1') && !value[1])
  return value[0] == '1' ? NPR_ORDER_STRICT_ON : NPR_ORDER_STRICT_OFF;
 return NPR_ORDER_STRICT_INVALID;
}

#include "engine/order.h"
#pragma GCC visibility push(hidden)
/* Biased single-owner API gate with automatic promotion to mutex-serialized
 * multithreaded mode via private expedited membarrier. Single-threaded callers
 * take the zero-RMW fast path; the first cross-thread verb or background
 * progress worker promotes the process once and permanently. */
struct npr_progress_tls {
 unsigned long tid;
 unsigned fast_depth;
 unsigned wait_fast_depth;
 unsigned no_yield_depth;
};
extern __thread struct npr_progress_tls npr_ptls
 __attribute__((tls_model("initial-exec")));
extern unsigned long npr_owner_tid;
extern int npr_mt_promoted;
/* 0 = outside, 1 = yieldable lifecycle critical section,
 * 2 = non-yieldable datapath critical section (post_send / poll_cq). */
extern int npr_owner_in_critical;

void npr_progress_init(void);
void npr_progress_lock_slow(void);
void npr_progress_unlock_slow(void);
unsigned npr_progress_wait_begin(void);
void npr_progress_wait_end(unsigned depth);
void npr_progress_enable_bg(void);

static inline int npr_progress_order_single_owner(void)
{
 return __atomic_load_n(&npr_mt_promoted, __ATOMIC_RELAXED) == 0;
}

static inline int npr_progress_dp_fast_enter(int *saved_crit)
{
 if (__builtin_expect(__atomic_load_n(&npr_mt_promoted, __ATOMIC_RELAXED) != 0, 0))
  return 0;
 if (__builtin_expect(npr_ptls.tid != npr_owner_tid, 0))
  return 0;
 int prev = npr_owner_in_critical;
 *saved_crit = prev;
 __atomic_store_n(&npr_owner_in_critical, 2, __ATOMIC_RELAXED);
 if (__builtin_expect(prev == 0, 1)) {
  __atomic_signal_fence(__ATOMIC_SEQ_CST);
  if (__builtin_expect(__atomic_load_n(&npr_mt_promoted, __ATOMIC_RELAXED) == 0, 1))
   return 1;
  __atomic_store_n(&npr_owner_in_critical, 0, __ATOMIC_RELEASE);
  return 0;
 }
 return 1;
}

static inline void npr_progress_dp_fast_leave(int saved_crit)
{
 __atomic_signal_fence(__ATOMIC_RELEASE);
 __atomic_store_n(&npr_owner_in_critical, saved_crit, __ATOMIC_RELAXED);
}

static inline int npr_progress_fast_enter(void)
{
 if (__builtin_expect(__atomic_load_n(&npr_mt_promoted, __ATOMIC_RELAXED) != 0, 0))
  return 0;
 if (__builtin_expect(npr_ptls.tid != npr_owner_tid, 0))
  return 0;
 if (__builtin_expect(npr_ptls.fast_depth > 0, 0)) {
  npr_ptls.fast_depth++;
  return 1;
 }
 __atomic_store_n(&npr_owner_in_critical, 1, __ATOMIC_RELAXED);
 __atomic_signal_fence(__ATOMIC_SEQ_CST);
 if (__builtin_expect(__atomic_load_n(&npr_mt_promoted, __ATOMIC_RELAXED) == 0, 1)) {
  npr_ptls.fast_depth = 1;
  return 1;
 }
 __atomic_store_n(&npr_owner_in_critical, 0, __ATOMIC_RELEASE);
 return 0;
}

static inline void npr_progress_fast_leave(void)
{
 if (__builtin_expect(--npr_ptls.fast_depth == 0, 1)) {
  __atomic_signal_fence(__ATOMIC_RELEASE);
  __atomic_store_n(&npr_owner_in_critical, 0, __ATOMIC_RELAXED);
 }
}

static inline void npr_progress_lock(void)
{
 if (__builtin_expect(npr_progress_fast_enter(), 1))
  return;
 npr_progress_lock_slow();
}

static inline void npr_progress_unlock(void)
{
 if (__builtin_expect(npr_ptls.fast_depth > 0, 1)) {
  npr_progress_fast_leave();
  return;
 }
 npr_progress_unlock_slow();
}

static inline void npr_progress_no_yield_enter(void)
{
 npr_ptls.no_yield_depth++;
}

static inline void npr_progress_no_yield_leave(void)
{
 if (npr_ptls.no_yield_depth)
  npr_ptls.no_yield_depth--;
}
/* Strict ordering mode captured at progress initialization. */
enum npr_order_strict_mode npr_progress_order_strict_setting(void);
void npr_progress_poll_owner(void);
void npr_progress_quiesce(void);
int npr_progress_submit(void (*)(void *), void *);
int npr_progress_submit_for(struct ibv_cq *, void (*)(void *), void *);
void npr_progress_cq_drained(struct ibv_cq *);
void npr_progress_cq_observed(struct ibv_cq *);
uint64_t npr_progress_owner_begin(struct ibv_cq *);
void npr_progress_owner_end(uint64_t);
int npr_progress_start(void (*)(void));
void npr_progress_wake(void);
int npr_progress_cq_autonomous_begin(struct ibv_cq *);
void npr_progress_cq_autonomous_end(struct ibv_cq *);
int npr_progress_cq_caller_driven(struct ibv_cq *);
/* API-gate held; earliest absolute CLOCK_MONOTONIC deadline for this pump. */
void npr_progress_deadline(uint64_t);
struct ibv_comp_channel *
npr_progress_cq_provider_channel(struct ibv_context *,
				 struct ibv_comp_channel *);
struct ibv_comp_channel *npr_progress_cq_native_channel(struct ibv_cq *);
void npr_progress_cq_prepare_cancel(struct ibv_context *,
				    struct ibv_comp_channel *,
				    struct ibv_comp_channel *);
struct ibv_comp_channel *
npr_progress_provider_channel(struct ibv_comp_channel *);
int npr_progress_cq_attach(struct ibv_cq *, struct ibv_comp_channel *, void *);
int npr_progress_cq_can_destroy(struct ibv_cq *);
void npr_progress_cq_detach(struct ibv_cq *);
void npr_progress_cq_destroy_abort(struct ibv_cq *);
void npr_progress_context_closed(void *);
int npr_progress_notify(struct ibv_cq *, int);
void npr_progress_ready(struct ibv_cq *);
#pragma GCC visibility pop
#endif
