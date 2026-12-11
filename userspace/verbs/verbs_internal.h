/* SPDX-License-Identifier: GPL-2.0 */

#ifndef SYMRDMA_VERBS_INTERNAL_H
#define SYMRDMA_VERBS_INTERNAL_H

#include <infiniband/verbs.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>

struct npr_ctx_entry;
struct npr_op;

#pragma GCC visibility push(hidden)

extern pthread_mutex_t npr_verbs_lock;
#define lock npr_verbs_lock

/* mr_table.c */
struct ibv_mr *npr_provider_reg_mr_iova2(struct ibv_pd *pd, void *addr,
					 size_t length, uint64_t iova,
					 unsigned int access);
int npr_provider_dereg_mr(struct ibv_mr *mr);
int npr_prepare_pd_views(struct ibv_pd *pd, int *has_exports);
void npr_mr_retire_progress(void);
int npr_mr_retired_busy(void *identity, int pd);
int npr_mr_admission_closing(const struct ibv_pd *pd, uint32_t lkey);
struct ibv_mr *npr_mr_next_orphan_for_pd(struct ibv_pd *pd);
void npr_mr_forget_context(struct ibv_context *ctx);
int npr_qp_data_resources(struct npr_ctx_entry *ce, struct ibv_qp *qp);

/* hooks.c */
void npr_application_pump(void);
int symrdma_ensure_ctx_hooks(struct ibv_context *ctx);
void npr_owner_cache_forget_qp(struct ibv_qp *qp);

/* qp_bootstrap.c */
extern struct ibv_qp *(*g_real_create_qp_ex)(
	struct ibv_context *context, struct ibv_qp_init_attr_ex *qp_init_attr_ex);
struct ibv_qp *symrdma_create_qp_ex_all(struct ibv_context *context,
					struct ibv_qp_init_attr_ex *attr);

#pragma GCC visibility pop

#endif
