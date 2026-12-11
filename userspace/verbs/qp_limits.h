/* SPDX-License-Identifier: GPL-2.0 */
#ifndef NPR_QP_LIMITS_H
#define NPR_QP_LIMITS_H
#include <infiniband/verbs.h>
#include <errno.h>
#include <stdint.h>
#include <string.h>

/* Immutable HCA limits, queried once for each application context. These are
 * independent of an application's choice to post READ or WRITE operations. */
struct npr_qp_limits {
 unsigned queried;
 int error;
 unsigned initiator_reads, responder_reads;
};
static inline int npr_qp_limits_load(struct npr_qp_limits *limits,
 struct ibv_context *context,
 int (*query)(struct ibv_context *,struct ibv_device_attr *))
{
 if(limits->queried)return limits->error;
 struct ibv_device_attr attr;
 memset(&attr,0,sizeof(attr));
 errno=0;
 int rc=query(context,&attr);
 limits->queried=1;
 if(rc)limits->error=rc>0?rc:(errno?errno:EIO);
 else if(attr.max_qp_init_rd_atom<=0 || attr.max_qp_rd_atom<=0)
  limits->error=EOPNOTSUPP;
 else if(attr.max_qp_init_rd_atom>UINT8_MAX || attr.max_qp_rd_atom>UINT8_MAX)
  limits->error=EOVERFLOW; /* ibv_qp_attr exposes each limit as uint8_t. */
 else {
  /* Requester: outgoing READs. Responder: incoming READs. */
  limits->initiator_reads=(unsigned)attr.max_qp_init_rd_atom;
  limits->responder_reads=(unsigned)attr.max_qp_rd_atom;
 }
 return limits->error;
}
static inline int npr_qp_limits_provider_attrs(const struct npr_qp_limits *limits,
 const struct ibv_qp_attr *application,int application_mask,
 struct ibv_qp_attr *provider,int *provider_mask)
{
 *provider=*application;
 *provider_mask=application_mask;
 /* RTR establishes responder resources; RTS establishes requester resources.
  * Add the respective field even if the application omits its optional bit. */
 if(application_mask&IBV_QP_STATE){
  if(application->qp_state==IBV_QPS_RTR)*provider_mask|=IBV_QP_MAX_DEST_RD_ATOMIC;
  if(application->qp_state==IBV_QPS_RTS)*provider_mask|=IBV_QP_MAX_QP_RD_ATOMIC;
 }
 if(!(*provider_mask&(IBV_QP_MAX_QP_RD_ATOMIC|IBV_QP_MAX_DEST_RD_ATOMIC)))
  return 0;
 if(!limits->queried)return EINVAL;
 if(limits->error)return limits->error;
 if(*provider_mask&IBV_QP_MAX_QP_RD_ATOMIC)
  provider->max_rd_atomic=(uint8_t)limits->initiator_reads;
 if(*provider_mask&IBV_QP_MAX_DEST_RD_ATOMIC)
  provider->max_dest_rd_atomic=(uint8_t)limits->responder_reads;
 return 0;
}
static inline unsigned npr_qp_logical_send_depth(unsigned provider_send_wr)
{
 /* A version-checked application request consumes V1, DATA and V2 WQEs.
  * This reports a hardware-derived capacity; it is not a posting gate. */
 return provider_send_wr/3u;
}
#endif
