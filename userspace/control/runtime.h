/* SPDX-License-Identifier: GPL-2.0 */

#ifndef CONTROL_RUNTIME_H
#define CONTROL_RUNTIME_H

#include <infiniband/verbs.h>

#include <stdint.h>

#include "core/log.h"

struct ctrl_reactor;
struct crdv_registry;

struct crt_cfg {
	/* Borrowed while the SIR service runtime ref is held. NULL means no actor. */
	struct crdv_registry *app_rdv_registry;
	int app_rdv_wake_fd;
	unsigned *app_rdv_wake_flag;
	void (*app_rdv_capability_publish)(void *,int);
	void *app_rdv_service_opaque;
	struct ibv_context *ctx;
	struct ibv_pd *pd;
	int      sym_fd;

	uint8_t  rdv_kind;
	int      sgid_index;
	int      inline_max;
#if SYMRDMA_DEBUG
	int      poison_debug;
#endif
	int      app_post;
#if SYMRDMA_TEST_INJECT
	uint32_t test_deadline_us;
	uint8_t  test_rd_atom_cap;
	uint32_t test_rnr_hold_us;
#endif
};

#if SYMRDMA_TEST_INJECT
#define crt_rpc_deadline_us(cfg) \
	((cfg)->test_deadline_us ? (uint64_t)(cfg)->test_deadline_us : CTRL_RPC_DEADLINE_US)
#else
#define crt_rpc_deadline_us(cfg) ((void)(cfg), (uint64_t)CTRL_RPC_DEADLINE_US)
#endif

CRT_INTERNAL struct ctrl_reactor *crt_reactor_new(const struct crt_cfg *cfg);

CRT_INTERNAL int crt_reactor_start(struct ctrl_reactor *r);

CRT_INTERNAL int crt_reactor_stop(struct ctrl_reactor *r);
CRT_INTERNAL void *crt_reactor_main(void *arg);

CRT_INTERNAL int crt_reactor_free(struct ctrl_reactor *r);

CRT_INTERNAL void crt_reactor_bind_sym_fd(struct ctrl_reactor *r, int fd);

#if SYMRDMA_TRACE
CRT_INTERNAL void crt_trace_dump_at_exit(void);
#else
#define crt_trace_dump_at_exit() ((void)0)
#endif

#endif
