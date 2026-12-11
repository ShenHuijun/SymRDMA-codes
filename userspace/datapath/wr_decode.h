/* SPDX-License-Identifier: GPL-2.0 */
#ifndef NPR_WR_DECODE_H
#define NPR_WR_DECODE_H
#include <infiniband/verbs.h>
#include "engine/op.h"

static inline int npr_op_from_wr(struct ibv_qp *qp, const struct ibv_send_wr *w,
			  struct npr_op *op)
{
	uint64_t total = 0;
	int i;

	memset(op, 0, sizeof(*op));
	switch (w->opcode) {
 case IBV_WR_SEND:
 case IBV_WR_SEND_WITH_IMM:
  if(qp->qp_type!=IBV_QPT_RC)return -1; /* Native-only non-RC stays on its original posting path. */
  op->kind=w->opcode==IBV_WR_SEND?NPR_OP_SEND:NPR_OP_SEND_IMM;op->imm=w->imm_data;break;
	case IBV_WR_RDMA_READ:
		op->kind = NPR_OP_READ;
		op->remote_addr = w->wr.rdma.remote_addr;
		op->rkey = w->wr.rdma.rkey;
		break;
	case IBV_WR_RDMA_WRITE:
	case IBV_WR_RDMA_WRITE_WITH_IMM:
		op->kind = (w->opcode == IBV_WR_RDMA_WRITE) ?
			   NPR_OP_WRITE : NPR_OP_WRITE_IMM;
		op->remote_addr = w->wr.rdma.remote_addr;
		op->rkey = w->wr.rdma.rkey;
		op->imm = w->imm_data;
		break;
	case IBV_WR_ATOMIC_CMP_AND_SWP:
	case IBV_WR_ATOMIC_FETCH_AND_ADD:
		op->kind = NPR_OP_ATOMIC;
		op->remote_addr = w->wr.atomic.remote_addr;
		op->rkey = w->wr.atomic.rkey;
		op->atom_cas = (w->opcode == IBV_WR_ATOMIC_CMP_AND_SWP);
		op->atom_compare_add = w->wr.atomic.compare_add;
		op->atom_swap = w->wr.atomic.swap;
		break;
	default:
		return -1;
	}

	if(w->num_sge<0 || (w->num_sge&&!w->sg_list))return -1;
 op->num_sge = w->sg_list ? w->num_sge : 0;
	for (i = 0; w->sg_list && i < w->num_sge; i++)
		total += w->sg_list[i].length;
	op->len = total;
	op->signaled = !!(w->send_flags & IBV_SEND_SIGNALED);
	op->inline_  = !!(w->send_flags & IBV_SEND_INLINE);
	op->flags    = w->send_flags &
		       ~(uint32_t)(IBV_SEND_SIGNALED | IBV_SEND_INLINE);
	op->wr_id    = w->wr_id;
	for (i = 0; w->sg_list && i < w->num_sge && i < NPR_OP_MAX_SGE; i++) {
		op->sge[i].addr = w->sg_list[i].addr;
		op->sge[i].length = w->sg_list[i].length;
		op->sge[i].lkey = w->sg_list[i].lkey;
	}

	return 0;
}

#endif
