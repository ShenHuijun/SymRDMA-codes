/* SPDX-License-Identifier: GPL-2.0 */
#ifndef NPR_QP_CONNECTION_H
#define NPR_QP_CONNECTION_H
#include <infiniband/verbs.h>
#include "control/qp_binding.h"
struct npr_ctx_entry;
struct npr_qp_connection;
struct npr_rdv_qp;
#pragma GCC visibility push(hidden)
/* All calls run under the NPR progress gate. Prepare owns all fallible create
 * storage; commit consumes it after native success without allocation. */
struct npr_qp_connection *npr_qp_connection_prepare(struct npr_ctx_entry *,struct ibv_pd *,unsigned,int);
void npr_qp_connection_abort(struct npr_qp_connection *);
void npr_qp_connection_caps(struct npr_qp_connection *,const struct ibv_qp_cap *,const struct ibv_qp_cap *);
int npr_qp_connection_modify_prepare(struct npr_qp_connection *,const struct ibv_qp_attr *,int);
void npr_qp_connection_modify_abort(struct npr_qp_connection *);
void npr_qp_connection_progress(void);
void npr_qp_connection_refresh_binding(struct ibv_qp *);
void npr_qp_connection_commit(struct npr_qp_connection *,struct ibv_qp *);
struct npr_qp_connection *npr_qp_connection_find(struct ibv_qp *);
unsigned npr_qp_native_depth(struct ibv_qp *);
unsigned npr_qp_logical_depth(struct ibv_qp *);
int npr_qp_connection_cq_live(const struct ibv_cq *);
int npr_qp_connection_pd_live(const struct ibv_pd *) __attribute__((visibility("hidden")));
int npr_qp_connection_modify_check(struct npr_qp_connection *);
uint64_t npr_qp_connection_revision(const struct npr_qp_connection *);
void npr_qp_connection_modified(struct npr_qp_connection *,const struct ibv_qp_attr *,int);
void npr_qp_connection_destroying(struct npr_qp_connection *);
void npr_qp_connection_destroy_failed(struct npr_qp_connection *);
void npr_qp_connection_stopped(struct npr_qp_connection *);
void npr_qp_connection_context_stopped(struct ibv_context *);
int npr_qp_connection_snapshot(struct npr_qp_connection *,struct sir_app_qp_snapshot *);
void npr_qp_connection_set_srq(struct npr_qp_connection *,int);
int npr_qp_connection_has_srq(const struct npr_qp_connection *);
void npr_qp_connection_boot_set(struct npr_qp_connection *,struct ibv_mr *,void *,int);
void npr_qp_connection_boot_get(const struct npr_qp_connection *,struct ibv_mr **,void **,int *,int *);
void npr_qp_connection_boot_mark_done(struct npr_qp_connection *);
void npr_qp_connection_boot_clear(struct npr_qp_connection *,struct ibv_mr **,void **);
uint32_t npr_qp_connection_rq_psn(const struct npr_qp_connection *);
void npr_qp_connection_boot_set_auto_rts(struct npr_qp_connection *,uint32_t);
int npr_qp_connection_boot_auto_rts(const struct npr_qp_connection *,uint32_t *);
int npr_qp_connection_route_info(const struct npr_qp_connection *,uint8_t *,uint8_t *,int *,uint8_t[16],uint16_t *);
#pragma GCC visibility pop
#endif
