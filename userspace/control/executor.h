/* SPDX-License-Identifier: GPL-2.0 */

#ifndef CONTROL_EXECUTOR_H
#define CONTROL_EXECUTOR_H

#include <pthread.h>
#include <stdint.h>

#include "core/log.h"
#include "core/ring.h"
#include "control/protocol.h"
#include "control/endpoint_registry.h"
#include "rdv/memory.h"
struct rdv_bridge_owner;
struct rdv_bridge_epoch;

#define CONTROL_EXEC_PENDING_MAX   128u
#ifndef SYMRDMA_ORDERING
#define SYMRDMA_ORDERING 0
#endif
/* crt_ring keeps one slot empty. Round up to the next power of two so
 * either ring can hold every admitted job even when no worker runs. */

enum cexec_job_kind {
	CEXEC_JOB_INLINE = 0,
	CEXEC_JOB_REVERSE,
	CEXEC_JOB_BATCH,
	CEXEC_JOB_ATOMIC,
 CEXEC_JOB_RDV_MEMORY,
};

enum cexec_job_state {
	CEXEC_ADMITTED = 0,
	CEXEC_EXECUTING,
	CEXEC_DONE,
};

enum cexec_dep_scope {
	CEXEC_DEP_ACTIVE = 0,
	CEXEC_DEP_HELD,
};

struct cexec_job {
	uint8_t  state;
	uint8_t  taken;
	uint8_t  kind;
	uint8_t  dir;
	uint8_t  queued;
	uint8_t  cancelled;
	uint64_t job_id;
#if SYMRDMA_ORDERING
	uint32_t rkey;
	uint64_t range_start;
	uint64_t range_len;
#endif
	uint32_t reverse_binds;

	uint64_t last_reverse_token;
	int32_t  status;

	uint32_t mlen;

#if SYMRDMA_TRACE
	int64_t  trace_admit_ns;
	int64_t  trace_queued_ns;
#endif
};

struct cexec_ready_ent {
	uint32_t idx;
	uint32_t pad;
	uint64_t job_id;
};


enum cexec_memory_operation { CEXEC_MEMORY_PIN=1,CEXEC_MEMORY_UNPIN };
/* Every field consumed by an atomic job fits in this header. */
struct cexec_cmd_header {
	uint8_t  kind;
	uint8_t  op;
	uint32_t dir;
	uint32_t rkey;
	uint64_t va;
	uint64_t operand_a;
	uint64_t operand_b;
	uint64_t request_id;
	uint64_t session_id;
	int      sym_fd;
};

struct cexec_cmd {
	struct cexec_cmd_header head;
 struct sir_rdv_span memory;
 unsigned memory_operation;
	uint64_t npages;
	uint32_t off;
	uint32_t len;
	uint64_t xaddr;
	uint32_t xrkey;
	uint32_t nspan;
	struct cproto_repair_span span[CONTROL_REPAIR_BATCH_MAX];
	uint8_t  inline_data[CONTROL_PAYLOAD_MAX];
};

struct cexec_result {
 unsigned memory_succeeded;
	int32_t  status;
	uint32_t mlen;
	uint64_t old_val;
	uint64_t page_idx;
	uint32_t nspan;
	int32_t  span_status[CONTROL_REPAIR_BATCH_MAX];
	uint64_t span_page_idx[CONTROL_REPAIR_BATCH_MAX];
	uint32_t span_npages[CONTROL_REPAIR_BATCH_MAX];
	/* set when this span's export range is held by a PIN: the owner releases it
	 * when the request reaches a terminal state (the reverse write has landed,
	 * or the request was abandoned) - never earlier, never twice. */
	uint8_t  span_pinned[CONTROL_REPAIR_BATCH_MAX];
	uint32_t rev_needed;
	uint64_t lease;
	struct creg_owner_view view;
	uint32_t resp_len;
	uint8_t  resp_data[CONTROL_PAYLOAD_MAX];
};

struct cexec {
 struct rdv_bridge_owner *rdv_owners;
 struct rdv_bridge_epoch *rdv_epochs;
	int      inited;
	struct cexec_job job[CONTROL_EXEC_PENDING_MAX];
	uint64_t next_job_id;
	uint32_t slot_limit; /* one past the highest live job, protected by mu */
	uint32_t used;
	int      fail_closed;
	long     violations;

	pthread_mutex_t mu;
	struct cexec_cmd cmd[CONTROL_EXEC_PENDING_MAX];
	struct cexec_result res[CONTROL_EXEC_PENDING_MAX];

	/* Only the service thread schedules and consumes eligible jobs. */
	struct cexec_ready_ent ready[CONTROL_EXEC_PENDING_MAX];
	uint32_t ready_head, ready_count;
	int      run;
#if SYMRDMA_TRACE
	long     jobs_done;
	long     jobs_cancelled;
#endif

#if SYMRDMA_TEST_INJECT
	uint32_t test_delay_us;
	uint32_t test_jitter_us;
	uint32_t test_delay_jobs;
	long     delay_jobs_applied;
#endif
};

CRT_INTERNAL void cexec_init(struct cexec *ex);
CRT_INTERNAL int cexec_start(struct cexec *ex);
CRT_INTERNAL void cexec_stop(struct cexec *ex);

CRT_INTERNAL void cexec_fini(struct cexec *ex);

CRT_INTERNAL int cexec_job_admit(struct cexec *ex,
				  enum cexec_job_kind kind, uint32_t dir,
				  uint32_t rkey, uint64_t range_start,
				  uint64_t range_len, uint64_t *job_id);

CRT_INTERNAL int cexec_job_set_atomic(struct cexec *ex, uint64_t job_id,
                                      const struct cexec_cmd_header *cmd);
CRT_INTERNAL int cexec_job_set_cmd(struct cexec *ex, uint64_t job_id,
				    const struct cexec_cmd *cmd);
CRT_INTERNAL int cexec_schedule(struct cexec *ex);

CRT_INTERNAL int cexec_job_cancel(struct cexec *ex, uint64_t job_id);
/* After shutdown, release an admitted command which never executed. */
CRT_INTERNAL int cexec_stopped_cancel(struct cexec *ex,uint64_t job_id);
CRT_INTERNAL int cexec_job_claim(struct cexec *ex, uint64_t job_id);
CRT_INTERNAL int cexec_job_finish(struct cexec *ex, uint64_t job_id,
				   int32_t status, uint32_t mlen);

CRT_INTERNAL int cexec_job_release(struct cexec *ex, uint64_t job_id);
CRT_INTERNAL int cexec_job_bind_reverse(struct cexec *ex,
					 uint64_t job_id, uint64_t token);
CRT_INTERNAL int32_t cexec_atomic_run(struct cexec *ex,
				     const struct cproto_atomic *command,
				     uint64_t request_id, uint64_t *old);
CRT_INTERNAL int32_t cexec_inline_direct(struct cexec *ex, int sym_fd,
					 uint32_t rkey, uint32_t dir,
					 uint64_t va, uint32_t len,
					 const uint8_t *write_data,
					 uint64_t request_id,
					 uint8_t *read_dst,
					 uint64_t *warm_lease,
					 struct creg_owner_view *warm_view,
					 uint64_t *warm_page_idx);
CRT_INTERNAL int32_t cexec_reverse_pin_direct(struct cexec *ex, int sym_fd,
					      uint32_t rkey, uint32_t dir,
					      uint64_t exact_va, uint32_t xlen,
					      uint64_t request_id,
					      uint64_t *lease_out,
					      struct creg_owner_view *view_out,
					      uint64_t *page_idx_out,
					      uint32_t *npages_out);
CRT_INTERNAL int cexec_reverse_unpin_direct(int sym_fd, int mr_id,
					    uint64_t va, uint64_t len);
CRT_INTERNAL int cexec_restore_dma_page(int fd, int mr_id, uint64_t page,
                                         uint64_t session_id, uint64_t request_id,
                                         uint64_t job_id);
CRT_INTERNAL int cexec_run_next(struct cexec *ex, uint64_t *job_id);
CRT_INTERNAL int cexec_run_ready(struct cexec *ex, uint64_t *jobs, unsigned limit);
CRT_INTERNAL int cexec_result_atomic(struct cexec *, uint64_t job_id, int32_t *status, uint64_t *old);
CRT_INTERNAL int cexec_result(struct cexec *ex, uint64_t job_id,
			       struct cexec_result *out);
CRT_INTERNAL uint32_t cexec_pending(struct cexec *ex);

CRT_INTERNAL int cexec_job_kind(struct cexec *,uint64_t,enum cexec_job_kind *);
/* Raw memory primitive shared with joined-owner UNPIN only. */
CRT_INTERNAL int cexec_memory_ioctl(const struct sir_rdv_span *,unsigned operation);
#if SYMRDMA_ORDERING
CRT_INTERNAL int cexec_job_overlap(const struct cexec_job *a,
				    const struct cexec_job *b);

CRT_INTERNAL int cexec_dependency_conflicts(struct cexec *ex, uint32_t rkey,
					     uint64_t range_start,
					     uint64_t range_len,
					     enum cexec_dep_scope scope);
#endif

#endif
