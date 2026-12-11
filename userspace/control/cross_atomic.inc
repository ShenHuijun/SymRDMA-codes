/* SPDX-License-Identifier: GPL-2.0 */
/* The application owns the outbound RC endpoint. The reactor owns the inbound
 * endpoint. Each posted inbound receive reserves its own reply DMA buffer. */
static inline void cross_app_lock(struct ctrl_cross_atomic *c)
{
	while (atomic_exchange_explicit(&c->app_lock, 1, memory_order_acquire))
		ctrl_hot_relax();
}

static inline void cross_app_unlock(struct ctrl_cross_atomic *c)
{
	atomic_store_explicit(&c->app_lock, 0, memory_order_release);
}

_Static_assert(CTRL_ATOMIC_FRAME >= CONTROL_HEADER_LEN + 20u,
	       "fixed-size cross replies must fit in compact head buffer");
_Static_assert(CTRL_ATOMIC_FRAME - (CONTROL_HEADER_LEN + 16u) + CTRL_CROSS_INLINE_TAIL >= SIR_INLINE_MAX,
	       "2-SGE cross app RX must hold full inline READ payload");
_Static_assert(CTRL_CROSS_RX_SLOTS <= CTRANS_RX_SLOTS,
	       "cross RX slots must fit transport accounting limit");
_Static_assert(CTRL_CQ_BATCH <= CTRANS_SEND_BATCH_MAX,
	       "cross atomic reply batch must fit transport send batch");
_Static_assert(CTRL_CROSS_RX_REPOST_BATCH <= CTRANS_RECV_BATCH_MAX,
	       "cross RX repost batch must fit transport recv batch");

static int cross_recv_batch(struct ctrl_cross_atomic *c, int service,
			    const uint16_t *slots, unsigned count)
{
	struct ctrl_atomic_endpoint *ep = service ? &c->service : &c->app;
	uint32_t lkey = ep->pv.rx_lkey;
	unsigned off = 0;

	while (off < count) {
		unsigned chunk = count - off;
		if (chunk > CTRANS_RECV_BATCH_MAX)
			chunk = CTRANS_RECV_BATCH_MAX;
		struct ibv_recv_wr wr[CTRANS_RECV_BATCH_MAX];
		struct ibv_sge sge1[CTRANS_RECV_BATCH_MAX];
		struct ibv_sge sge2[CTRANS_RECV_BATCH_MAX][2];
		for (unsigned i = 0; i < chunk; i++) {
			unsigned slot = slots[off + i];
			uint64_t wrid = ctrans_wrid_make(CTRANS_WRID_RX_BASE, slot);
			if (service) {
				sge1[i] = (struct ibv_sge){
					.addr = (uintptr_t)c->service.rx[slot],
					.length = CTRL_ATOMIC_FRAME,
					.lkey = lkey,
				};
				wr[i] = (struct ibv_recv_wr){
					.wr_id = wrid,
					.next = i + 1 < chunk ? &wr[i + 1] : NULL,
					.sg_list = &sge1[i],
					.num_sge = 1,
				};
			} else {
				sge2[i][0] = (struct ibv_sge){
					.addr = (uintptr_t)c->app_rx.head[slot],
					.length = CTRL_ATOMIC_FRAME,
					.lkey = lkey,
				};
				sge2[i][1] = (struct ibv_sge){
					.addr = (uintptr_t)c->app_rx.tail[slot],
					.length = CTRL_CROSS_INLINE_TAIL,
					.lkey = lkey,
				};
				wr[i] = (struct ibv_recv_wr){
					.wr_id = wrid,
					.next = i + 1 < chunk ? &wr[i + 1] : NULL,
					.sg_list = sge2[i],
					.num_sge = 2,
				};
			}
		}
		unsigned accepted = 0;
		int rc = ctrans_post_recv_list(&ep->pv, wr, chunk, &accepted);
		if (rc)
			return rc;
		off += chunk;
	}
	return 0;
}

static inline void cross_rx_queue_repost(struct ctrl_cross_atomic *c,
					 int service, unsigned slot)
{
	if (service) {
		if (c->svc_rx_repost_n < CTRL_CROSS_RX_SLOTS)
			c->svc_rx_repost[c->svc_rx_repost_n++] = (uint16_t)slot;
	} else {
		if (c->app_rx_repost_n < CTRL_CROSS_RX_SLOTS)
			c->app_rx_repost[c->app_rx_repost_n++] = (uint16_t)slot;
	}
}

static int cross_rx_flush_repost(struct ctrl_cross_atomic *c, int service,
				 unsigned min_batch)
{
	unsigned *np = service ? &c->svc_rx_repost_n : &c->app_rx_repost_n;
	uint16_t *slots = service ? c->svc_rx_repost : c->app_rx_repost;
	unsigned n = *np;
	if (n < min_batch)
		return 0;
	int rc = cross_recv_batch(c, service, slots, n);
	if (!rc)
		*np = 0;
	return rc;
}

int ctrl_cross_create(struct ctrl_reactor *r)
{
	struct ctrl_atomic_endpoint *ends[] = { &r->cross.app, &r->cross.service };
	uint16_t init_slots[CTRL_CROSS_RX_SLOTS];
	for (unsigned slot = 0; slot < CTRL_CROSS_RX_SLOTS; slot++)
		init_slots[slot] = (uint16_t)slot;
	for (unsigned i = 0; i < 2; i++) {
		struct ctrl_atomic_endpoint *ep = ends[i];
		void *tx_buf = i ? (void *)&r->cross.svc_tx : (void *)ep->tx;
		size_t tx_len = i ? sizeof(r->cross.svc_tx) : sizeof(ep->tx);
		void *rx_buf = i ? (void *)ep->rx : (void *)&r->cross.app_rx;
		size_t rx_len = i ? sizeof(ep->rx) : sizeof(r->cross.app_rx);
		uint32_t tx_slots = i ? (2u * CTRL_ATOMIC_SVC_TX_SLOTS) : (2u * CONTROL_WINDOW_MAX);
		int rc = ctrans_provider_create_sge(&ep->pv, r->cfg.ctx, r->cfg.pd,
				tx_buf, tx_len, rx_buf, rx_len,
				tx_slots, CTRL_CROSS_RX_SLOTS, 0, i ? 1u : 2u);
		if (rc) return rc;
		/* Keep IBV_SEND_INLINE enabled across the full window for compact frames. */
		ep->pv.inline_depth_limit = 0;
		if ((rc = ctrans_qp_init(&ep->pv))) return rc;
		if ((rc = cross_recv_batch(&r->cross, (int)i, init_slots, CTRL_CROSS_RX_SLOTS)))
			return rc;
	}
	r->rdv.own_app_qp = ends[0]->pv.qp->qp_num;
	r->rdv.own_service_qp = ends[1]->pv.qp->qp_num;
	return 0;
}

int ctrl_cross_connect(struct ctrl_reactor *r, const union ibv_gid *gid)
{
	if (!r->rdv.peer_app_qp || !r->rdv.peer_service_qp) {
		crt_log("atomic cross handshake missing peer QPN (app=%u service=%u)",
			r->rdv.peer_app_qp, r->rdv.peer_service_qp);
		return -EPROTO;
	}
	struct ctrl_atomic_endpoint *ends[] = { &r->cross.app, &r->cross.service };
	unsigned remote[] = { r->rdv.peer_service_qp, r->rdv.peer_app_qp };
	for (unsigned i = 0; i < 2; i++) {
		uint32_t rd_dest = ends[i]->pv.dev_max_rd_atom ? CONTROL_REVERSE_WINDOW_MAX : 1u;
		if (ends[i]->pv.dev_max_rd_atom && rd_dest > ends[i]->pv.dev_max_rd_atom)
			rd_dest = ends[i]->pv.dev_max_rd_atom;
		uint32_t rd_init = ends[i]->pv.dev_max_init_rd_atom ? CONTROL_REVERSE_WINDOW_MAX : 1u;
		if (ends[i]->pv.dev_max_init_rd_atom && rd_init > ends[i]->pv.dev_max_init_rd_atom)
			rd_init = ends[i]->pv.dev_max_init_rd_atom;
		int rc = ctrans_qp_rtr(&ends[i]->pv, remote[i], gid, r->cfg.sgid_index, rd_dest);
		if (rc) return rc;
		if ((rc = ctrans_qp_rts(&ends[i]->pv, 0, rd_init))) return rc;
	}
	r->cross.connected = 1;
	return 0;
}

static int cross_svc_tx_alloc(struct ctrl_cross_atomic *c, unsigned *slot_out)
{
	for (unsigned k = 0; k < CTRL_ATOMIC_SVC_TX_SLOTS; k++) {
		unsigned slot = (unsigned)((c->svc_tx_seq + k) % CTRL_ATOMIC_SVC_TX_SLOTS);
		if (!c->svc_tx_busy[slot]) {
			c->svc_tx_seq += k + 1;
			*slot_out = slot;
			return 0;
		}
	}
	return -EBUSY;
}

static int cross_svc_unpin_slot(struct ctrl_reactor *r, unsigned slot)
{
	struct ctrl_cross_rev_pin *pin = &r->cross.svc_rev_pin[slot];
	int fd = __atomic_load_n(&r->cfg.sym_fd, __ATOMIC_ACQUIRE);
	int rc = cexec_reverse_unpin_direct(fd, pin->mr_id, pin->va, pin->len);
	if (pin->lease) {
		(void)creg_lease_put(pin->lease);
		pin->lease = 0;
	}
	pin->mr_id = -1;
	pin->va = pin->len = 0;
	return rc ? -EPROTO : 0;
}

static int cross_reply_reverse(struct ctrl_reactor *r, struct cproto_header *h,
			       unsigned rx_slot, int is_batch,
			       uint32_t rkey, uint32_t dir, uint64_t exact_va,
			       uint64_t xaddr, uint32_t xrkey, uint32_t xlen)
{
	struct ctrl_cross_atomic *c = &r->cross;
	struct ctrl_atomic_endpoint *ep = &c->service;
	int rc = 0;
	cross_rx_queue_repost(c, 1, rx_slot);
	c->received = h->request_id;
	unsigned tx_slot = 0;
	if (cross_svc_tx_alloc(c, &tx_slot)) return -EBUSY;

	uint64_t lease = 0, page_idx = 0;
	uint32_t npages = 0;
	struct creg_owner_view view;
	int fd = __atomic_load_n(&r->cfg.sym_fd, __ATOMIC_ACQUIRE);
	int32_t status = cexec_reverse_pin_direct(&r->exec, fd, rkey, dir,
						  exact_va, xlen, h->request_id,
						  &lease, &view, &page_idx, &npages);
	uint8_t *tx_buf = c->svc_tx.atomic[tx_slot];
	int plen;
	if (is_batch) {
		uint32_t sst = (uint32_t)status;
		plen = cproto_repair_batch_resp_encode(tx_buf + CONTROL_HEADER_LEN,
				CTRL_ATOMIC_FRAME - CONTROL_HEADER_LEN, status, &sst, 1);
	} else {
		plen = cproto_repair_resp_encode(tx_buf + CONTROL_HEADER_LEN,
				CTRL_ATOMIC_FRAME - CONTROL_HEADER_LEN, status, status ? 0 : 1);
	}
	if (plen < 0) {
		if (!status) {
			(void)cexec_reverse_unpin_direct(fd, view.mr_id,
					view.addr + page_idx * CONTROL_PAGE_SIZE,
					(uint64_t)npages * CONTROL_PAGE_SIZE);
			(void)creg_lease_put(lease);
		}
		return plen;
	}
	h->kind = CPROTO_RPC_RESPONSE;
	h->payload_len = (uint32_t)plen;
	rc = cproto_header_encode(tx_buf, CTRL_ATOMIC_FRAME, h);
	if (rc < 0) {
		if (!status) {
			(void)cexec_reverse_unpin_direct(fd, view.mr_id,
					view.addr + page_idx * CONTROL_PAGE_SIZE,
					(uint64_t)npages * CONTROL_PAGE_SIZE);
			(void)creg_lease_put(lease);
		}
		return rc;
	}
	if (status) {
		c->svc_tx_busy[tx_slot] = 1;
		rc = ctrans_post_ready_send(&ep->pv, tx_buf, CONTROL_HEADER_LEN + (uint32_t)plen,
				ctrans_wrid_make(CTRANS_WRID_TX_BASE, tx_slot));
		if (rc) {
			c->svc_tx_busy[tx_slot] = 0;
		} else {
			c->svc_sq_posted++;
			c->svc_sq_unsignaled = 0;
			c->svc_sig_seq[tx_slot] = c->svc_sq_posted;
		}
		return rc;
	}
	c->svc_rev_pin[tx_slot] = (struct ctrl_cross_rev_pin){
		.lease = lease,
		.va = view.addr + page_idx * CONTROL_PAGE_SIZE,
		.len = (uint64_t)npages * CONTROL_PAGE_SIZE,
		.mr_id = view.mr_id,
	};
	c->svc_tx_busy[tx_slot] = 2;
	int dma_accepted = 0;
	rc = ctrans_post_chained_reverse(&ep->pv, dir == CONTROL_DIR_WRITE,
					 exact_va, view.lkey, xaddr, xrkey, xlen,
					 tx_buf, CONTROL_HEADER_LEN + (uint32_t)plen,
					 ctrans_wrid_make(CTRANS_WRID_TX_BASE, tx_slot),
					 &dma_accepted);
	if (rc && !dma_accepted) {
		(void)cross_svc_unpin_slot(r, tx_slot);
		c->svc_tx_busy[tx_slot] = 0;
	} else if (!rc) {
		c->svc_sq_posted += 2;
		c->svc_sq_unsignaled = 0;
		c->svc_sig_seq[tx_slot] = c->svc_sq_posted;
	}
	return rc;
}

static int cross_svc_flush_atomic_batch(struct ctrl_cross_atomic *c,
					struct ctrans_send_ex *batch,
					const uint16_t *slots,
					unsigned *count_p)
{
	unsigned count = *count_p;
	if (!count)
		return 0;
	*count_p = 0;
	if (__builtin_expect(count == 1, 1)) {
		unsigned tx_slot = slots[0];
		int signaled = 0, inlined = 0;
		int rc = ctrans_post_ready_send_ex(&c->service.pv, batch[0].buffer,
				batch[0].length, batch[0].wrid,
				batch[0].allow_unsignaled, &signaled, &inlined);
		(void)inlined;
		if (rc) {
			c->svc_tx_busy[tx_slot] = 0;
			return rc;
		}
		c->svc_sq_posted++;
		if (signaled) {
			c->svc_sq_unsignaled = 0;
			c->svc_sig_seq[tx_slot] = c->svc_sq_posted;
		} else {
			c->svc_sq_unsignaled++;
			c->svc_tx_busy[tx_slot] = 0;
		}
		return 0;
	}
	unsigned accepted = 0;
	int rc = ctrans_post_ready_send_batch(&c->service.pv, batch, count, &accepted);
	for (unsigned k = 0; k < accepted; k++) {
		unsigned tx_slot = slots[k];
		c->svc_sq_posted++;
		if (batch[k].signaled) {
			c->svc_sq_unsignaled = 0;
			c->svc_sig_seq[tx_slot] = c->svc_sq_posted;
		} else {
			c->svc_sq_unsignaled++;
			c->svc_tx_busy[tx_slot] = 0;
		}
	}
	for (unsigned k = accepted; k < count; k++)
		c->svc_tx_busy[slots[k]] = 0;
	return rc;
}

static int cross_reply_non_atomic(struct ctrl_reactor *r, struct cproto_header *h,
				  unsigned rx_slot, uint32_t op, const uint8_t *pl)
{
	struct ctrl_cross_atomic *c = &r->cross;
	struct ctrl_atomic_endpoint *ep = &c->service;

	if (op == CPROTO_OP_REPAIR_REVERSE) {
		struct cproto_repair_reverse rr;
		if (cproto_repair_reverse_req_decode(pl, h->payload_len, &rr))
			return -EPROTO;
		uint64_t exact_va = (rr.va & ~(uint64_t)(CONTROL_PAGE_SIZE - 1)) + rr.xoff;
		return cross_reply_reverse(r, h, rx_slot, 0, rr.rkey, rr.dir,
					   exact_va, rr.xaddr, rr.xrkey, rr.xlen);
	}
	if (op == CPROTO_OP_REPAIR_BATCH) {
		uint32_t rkey = 0, nspan = 0;
		struct cproto_repair_span sp;
		if (cproto_repair_batch_req_decode(pl, h->payload_len, &rkey, &sp, 1, &nspan) ||
		    nspan != 1)
			return -EPROTO;
		uint64_t exact_va = (sp.va & ~(uint64_t)(CONTROL_PAGE_SIZE - 1)) + sp.xoff;
		return cross_reply_reverse(r, h, rx_slot, 1, rkey, sp.dir,
					   exact_va, sp.xaddr, sp.xrkey, sp.xlen);
	}
	if (op == CPROTO_OP_REPAIR_INLINE) {
		struct cproto_repair_inline ri;
		const uint8_t *data = NULL;
		uint64_t warm_lease = 0, warm_page_idx = 0;
		struct creg_owner_view warm_view;
		int rc = cproto_repair_inline_req_decode(pl, h->payload_len, &ri, &data);
		if (rc || ri.dir != CONTROL_DIR_READ || ri.len > SIR_INLINE_MAX)
			return -EPROTO;
		cross_rx_queue_repost(c, 1, rx_slot);
		c->received = h->request_id;
		unsigned inl_idx = (unsigned)(c->svc_inl_seq % CTRL_CROSS_SVC_INLINE_SLOTS);
		unsigned busy_idx = CTRL_ATOMIC_SVC_TX_SLOTS + inl_idx;
		if (c->svc_tx_busy[busy_idx]) return -EBUSY;
		uint8_t *tx_buf = c->svc_tx.inl[inl_idx];
		int fd = __atomic_load_n(&r->cfg.sym_fd, __ATOMIC_ACQUIRE);
		int32_t status = cexec_inline_direct(&r->exec, fd, ri.rkey, ri.dir,
						     ri.va, ri.len, NULL,
						     h->request_id,
						     tx_buf + CONTROL_HEADER_LEN + 16,
						     &warm_lease, &warm_view,
						     &warm_page_idx);
		uint32_t dlen = status ? 0 : ri.len;
		int len = cproto_repair_inline_resp_head(tx_buf + CONTROL_HEADER_LEN,
				CTRL_CROSS_INLINE_FRAME - CONTROL_HEADER_LEN, status, dlen);
		if (len < 0) {
			if (warm_lease) creg_lease_put(warm_lease);
			return len;
		}
		h->kind = CPROTO_RPC_RESPONSE;
		h->payload_len = (uint32_t)len;
		rc = cproto_header_encode(tx_buf, CTRL_CROSS_INLINE_FRAME, h);
		if (rc < 0) {
			if (warm_lease) creg_lease_put(warm_lease);
			return rc;
		}
		c->svc_tx_busy[busy_idx] = 1;
		c->svc_inl_seq++;
		rc = ctrans_post_ready_send(&ep->pv, tx_buf, CONTROL_HEADER_LEN + (uint32_t)len,
				ctrans_wrid_make(CTRANS_WRID_TX_BASE, busy_idx));
		if (rc) {
			c->svc_tx_busy[busy_idx] = 0;
			c->svc_inl_seq--;
		} else {
			c->svc_sq_posted++;
			c->svc_sq_unsignaled = 0;
			c->svc_sig_seq[busy_idx] = c->svc_sq_posted;
		}
		if (warm_lease) {
			if (!rc && !status && !csess_teardown_active(r->sess))
				(void)cexec_restore_dma_page(fd, warm_view.mr_id,
							     warm_page_idx,
							     h->session_id,
							     h->request_id, 0);
			creg_lease_put(warm_lease);
		}
		return rc;
	}
	return -EPROTO;
}

static void cross_complete(struct sir_app_atomic *request, int status, uint64_t old)
{
 request->status=status;
 request->old=old;
 request->done=1;
 request->complete(request);
}

static inline int cross_wc_account_one(struct ctrans_provider *pv,
				       const struct ibv_wc *wc,
				       uint64_t *kind_out, unsigned *slot_out)
{
	uint32_t idx;
	uint64_t kind = ctrans_wrid_kind(wc->wr_id, &idx);
	*kind_out = kind;
	*slot_out = idx;
	if (__builtin_expect(wc->status != IBV_WC_SUCCESS, 0))
		ctrace_stat_inc(CTRACE_STAT_WC_ERR, 1);
	if (kind == CTRANS_WRID_RX_BASE) {
		if (__builtin_expect(idx >= CTRANS_RX_SLOTS || !pv->rq_outstanding, 0)) {
			pv->broken = 1;
			return -EIO;
		}
		pv->rq_outstanding--;
		return 0;
	}
	if (kind == CTRANS_WRID_TX_BASE) {
		if (__builtin_expect(idx >= CTRANS_TX_SLOTS || !pv->sq_outstanding, 0)) {
			pv->broken = 1;
			return -EIO;
		}
		pv->sq_outstanding--;
		return 0;
	}
	pv->broken = 1;
	return -EIO;
}

static int cross_poll_service(struct ctrl_reactor *r)
{
	struct ctrl_cross_atomic *c = &r->cross;
	struct ctrl_atomic_endpoint *ep = &c->service;
	struct ibv_wc wc[CTRL_CQ_BATCH];
	int n = ep->pv.ops.poll_cq ? ep->pv.ops.poll_cq(ep->pv.cq, CTRL_CQ_BATCH, wc) : -1;
	if (__builtin_expect(!n, 1))
		return 0;
	if (__builtin_expect(n < 0, 0)) {
		ep->pv.broken = 1;
		return -EIO;
	}
	ctrace_stat_inc(CTRACE_STAT_WC_TOTAL, (uint64_t)n);
	struct ctrans_send_ex atomic_tx[CTRL_CQ_BATCH];
	uint16_t atomic_slots[CTRL_CQ_BATCH];
	unsigned atomic_tx_n = 0;
	unsigned pending_unsig = c->svc_sq_unsignaled;
	uint32_t svc_sq_cap = ep->pv.max_send_wr ? ep->pv.max_send_wr : CTRL_ATOMIC_SVC_TX_SLOTS;

	for (int i = 0; i < n; i++) {
		unsigned slot;
		uint64_t kind;
		if (__builtin_expect(cross_wc_account_one(&ep->pv, &wc[i], &kind, &slot) < 0, 0))
			return -EIO;
		if (__builtin_expect(wc[i].status != IBV_WC_SUCCESS, 0)) {
			crt_log("atomic cross WC service=1 status=%u vendor=%u", wc[i].status, wc[i].vendor_err);
			return -EIO;
		}
		if (kind == CTRANS_WRID_TX_BASE) {
			if (slot >= CTRL_ATOMIC_SVC_TX_SLOTS + CTRL_CROSS_SVC_INLINE_SLOTS) return -EIO;
			if (c->svc_sig_seq[slot] > c->svc_sq_completed)
				c->svc_sq_completed = c->svc_sig_seq[slot];
			if (slot < CTRL_ATOMIC_SVC_TX_SLOTS && c->svc_tx_busy[slot] == 2) {
				int urc = cross_svc_unpin_slot(r, slot);
				c->svc_tx_busy[slot] = 0;
				if (urc) return urc;
			} else {
				c->svc_tx_busy[slot] = 0;
			}
			continue;
		}
		if (__builtin_expect(kind != CTRANS_WRID_RX_BASE || slot >= CTRL_CROSS_RX_SLOTS ||
				     wc[i].byte_len < 4u, 0)) {
			crt_log("atomic cross RX invalid service=1 slot=%u len=%u", slot, wc[i].byte_len);
			return -EIO;
		}
		const uint8_t *rx_frame = ep->rx[slot];
		uint32_t tag = 0;
		memcpy(&tag, rx_frame, sizeof(tag));

		/* Compact cross-atomic fast path: 24B FAA / 32B CAS -> 16B response. */
		if (__builtin_expect(tag == CTRL_CROSS_ATOM_REQ_FAA ||
				     tag == CTRL_CROSS_ATOM_REQ_CAS, 1)) {
			int is_cas = (tag == CTRL_CROSS_ATOM_REQ_CAS);
			uint32_t expect_len = is_cas ? CTRL_CROSS_ATOM_CAS_LEN : CTRL_CROSS_ATOM_FAA_LEN;
			if (__builtin_expect(wc[i].byte_len != expect_len, 0))
				return -EPROTO;
			struct ctrl_cross_atom_req req;
			memcpy(&req, rx_frame, expect_len);
			if (__builtin_expect(req.req_id != (uint32_t)(c->received + 1u), 0))
				return -EPROTO;
			cross_rx_queue_repost(c, 1, slot);
			c->received++;
			unsigned tx_slot = 0;
			if (__builtin_expect(cross_svc_tx_alloc(c, &tx_slot) != 0, 0)) {
				if (atomic_tx_n) {
					int frc = cross_svc_flush_atomic_batch(
						c, atomic_tx, atomic_slots, &atomic_tx_n);
					if (frc) return frc;
					pending_unsig = c->svc_sq_unsignaled;
				}
				if (cross_svc_tx_alloc(c, &tx_slot))
					return -EBUSY;
			}
			uint64_t old = 0;
			int32_t status = 0;
#if SYMRDMA_TEST_INJECT
			struct cproto_atomic command = {
				.rkey = 1,
				.op = is_cas ? CONTROL_ATOMIC_CAS : CONTROL_ATOMIC_FAA,
				.va = req.va,
				.operand_a = req.op_a,
				.operand_b = is_cas ? req.op_b : 0,
			};
			status = cexec_atomic_run(&r->exec, &command, c->received, &old);
#else
			if (__builtin_expect(!req.va || (req.va & 7u), 0)) {
				status = EFAULT;
			} else {
				volatile uint64_t *addr = (volatile uint64_t *)(uintptr_t)req.va;
				old = is_cas ? __sync_val_compare_and_swap(addr, req.op_a, req.op_b)
					     : __sync_fetch_and_add(addr, req.op_a);
			}
#endif
			struct ctrl_cross_atom_resp resp = {
				.tag_st = CTRL_CROSS_ATOM_RESP_PREFIX | ((uint32_t)status & 0xffu),
				.req_id = req.req_id,
				.old_val = status ? 0 : old,
			};
			uint8_t *tx_buf = c->svc_tx.atomic[tx_slot];
			memcpy(tx_buf, &resp, sizeof(resp));
			c->svc_tx_busy[tx_slot] = 1;
			uint64_t in_flight = (c->svc_sq_posted - c->svc_sq_completed) + atomic_tx_n + 1u;
			int want_sig = (pending_unsig + 1u >= CTRL_CROSS_SIG_INTERVAL) ||
				       (in_flight >= svc_sq_cap / 2u);
			if (want_sig)
				pending_unsig = 0;
			else
				pending_unsig++;
			atomic_slots[atomic_tx_n] = (uint16_t)tx_slot;
			atomic_tx[atomic_tx_n++] = (struct ctrans_send_ex){
				.buffer = tx_buf,
				.length = (uint32_t)sizeof(resp),
				.wrid = ctrans_wrid_make(CTRANS_WRID_TX_BASE, tx_slot),
				.allow_unsignaled = want_sig ? 0u : 1u,
			};
			continue;
		}

		/* Standard control header path: inline/reverse repair and legacy atomic. */
		struct cproto_header h;
		if (cproto_header_decode(rx_frame, wc[i].byte_len, &h) ||
		    h.session_id != c->session || h.flags)
			return -EPROTO;
		const uint8_t *pl = rx_frame + CONTROL_HEADER_LEN;
		uint32_t op = 0;
		if (h.kind != CPROTO_RPC_REQUEST || h.request_id != c->received + 1 ||
		    cproto_op_get(pl, h.payload_len, &op))
			return -EPROTO;
		if (op == CPROTO_OP_ATOMIC) {
			struct cproto_atomic command;
			uint64_t old;
			if (cproto_atomic_req_decode(pl, h.payload_len, &command))
				return -EPROTO;
			cross_rx_queue_repost(c, 1, slot);
			c->received = h.request_id;
			unsigned tx_slot = 0;
			if (cross_svc_tx_alloc(c, &tx_slot)) {
				if (atomic_tx_n) {
					int frc = cross_svc_flush_atomic_batch(
						c, atomic_tx, atomic_slots, &atomic_tx_n);
					if (frc) return frc;
					pending_unsig = c->svc_sq_unsignaled;
				}
				if (cross_svc_tx_alloc(c, &tx_slot))
					return -EBUSY;
			}
			int status = cexec_atomic_run(&r->exec, &command, h.request_id, &old);
			uint8_t *tx_buf = c->svc_tx.atomic[tx_slot];
			int len = cproto_atomic_resp_encode(tx_buf + CONTROL_HEADER_LEN,
					CTRL_ATOMIC_FRAME - CONTROL_HEADER_LEN, status, old);
			if (len < 0) return len;
			h.kind = CPROTO_RPC_RESPONSE;
			h.payload_len = (uint32_t)len;
			int hrc = cproto_header_encode(tx_buf, CTRL_ATOMIC_FRAME, &h);
			if (hrc < 0) return hrc;
			c->svc_tx_busy[tx_slot] = 1;
			uint64_t in_flight = (c->svc_sq_posted - c->svc_sq_completed) + atomic_tx_n + 1u;
			int want_sig = (pending_unsig + 1u >= CTRL_CROSS_SIG_INTERVAL) ||
				       (in_flight >= svc_sq_cap / 2u);
			if (want_sig)
				pending_unsig = 0;
			else
				pending_unsig++;
			atomic_slots[atomic_tx_n] = (uint16_t)tx_slot;
			atomic_tx[atomic_tx_n++] = (struct ctrans_send_ex){
				.buffer = tx_buf,
				.length = CONTROL_HEADER_LEN + (uint32_t)len,
				.wrid = ctrans_wrid_make(CTRANS_WRID_TX_BASE, tx_slot),
				.allow_unsignaled = want_sig ? 0u : 1u,
			};
		} else {
			if (atomic_tx_n) {
				int frc = cross_svc_flush_atomic_batch(
					c, atomic_tx, atomic_slots, &atomic_tx_n);
				if (frc) return frc;
			}
			int rc = cross_reply_non_atomic(r, &h, slot, op, pl);
			if (rc) return rc;
			pending_unsig = c->svc_sq_unsignaled;
		}
	}
	if (atomic_tx_n) {
		int frc = cross_svc_flush_atomic_batch(c, atomic_tx, atomic_slots, &atomic_tx_n);
		if (frc) return frc;
	}
	int rrc = cross_rx_flush_repost(c, 1, CTRL_CROSS_RX_REPOST_BATCH);
	if (rrc) return rrc;
	return n;
}

static int cross_poll_app(struct ctrl_reactor *r)
{
	struct ctrl_cross_atomic *c = &r->cross;
	struct ctrl_atomic_endpoint *ep = &c->app;
	struct ibv_wc wc[CTRL_CQ_BATCH];
	int n = ep->pv.ops.poll_cq ? ep->pv.ops.poll_cq(ep->pv.cq, CTRL_CQ_BATCH, wc) : -1;
	if (__builtin_expect(!n, 1))
		return 0;
	if (__builtin_expect(n < 0, 0)) {
		ep->pv.broken = 1;
		return -EIO;
	}
	ctrace_stat_inc(CTRACE_STAT_WC_TOTAL, (uint64_t)n);

	for (int i = 0; i < n; i++) {
		unsigned slot;
		uint64_t kind;
		if (__builtin_expect(cross_wc_account_one(&ep->pv, &wc[i], &kind, &slot) < 0, 0))
			return -EIO;
		if (__builtin_expect(wc[i].status != IBV_WC_SUCCESS, 0)) {
			crt_log("atomic cross WC service=0 status=%u vendor=%u", wc[i].status, wc[i].vendor_err);
			return -EIO;
		}
		if (kind == CTRANS_WRID_TX_BASE) {
			if (slot >= CONTROL_WINDOW_MAX) return -EIO;
			if (c->app_sig_seq[slot] > c->app_sq_completed)
				c->app_sq_completed = c->app_sig_seq[slot];
			c->tx_busy[slot] = 0;
			continue;
		}
		if (__builtin_expect(kind != CTRANS_WRID_RX_BASE || slot >= CTRL_CROSS_RX_SLOTS ||
				     wc[i].byte_len < 4u, 0)) {
			crt_log("atomic cross RX invalid service=0 slot=%u len=%u", slot, wc[i].byte_len);
			return -EIO;
		}
		const uint8_t *rx_frame = c->app_rx.head[slot];
		uint32_t tag = 0;
		memcpy(&tag, rx_frame, sizeof(tag));

		/* Compact 16B cross-atomic response fast path. */
		if (__builtin_expect((tag & 0xffffff00u) == CTRL_CROSS_ATOM_RESP_PREFIX, 1)) {
			if (__builtin_expect(wc[i].byte_len != sizeof(struct ctrl_cross_atom_resp), 0))
				return -EPROTO;
			struct ctrl_cross_atom_resp resp;
			memcpy(&resp, rx_frame, sizeof(resp));
			uint32_t age = (uint32_t)c->issued - resp.req_id;
			unsigned request = (resp.req_id - 1u) % CONTROL_WINDOW_MAX;
			struct sir_app_atomic *caller = c->pending[request];
			if (__builtin_expect(!caller || age >= CONTROL_WINDOW_MAX, 0))
				return -EPROTO;
			int32_t status = (int32_t)(resp.tag_st & 0xffu);
			c->pending[request] = NULL;
			cross_complete(caller, -status, resp.old_val);
			cross_rx_queue_repost(c, 0, slot);
			continue;
		}

		/* Standard control header path: inline/reverse repair and legacy atomic. */
		struct cproto_header h;
		if (cproto_header_decode(rx_frame, wc[i].byte_len, &h) ||
		    h.session_id != c->session || h.flags)
			return -EPROTO;
		unsigned request = (h.request_id - 1) % CONTROL_WINDOW_MAX;
		if (h.kind != CPROTO_RPC_RESPONSE || h.request_id > c->issued ||
		    c->issued - h.request_id >= CONTROL_WINDOW_MAX)
			return -EPROTO;
		struct ctrl_cross_inline_waiter *w = c->pending_inline[request];
		if (w) {
			int32_t status = 0;
			if (w->op == CPROTO_OP_REPAIR_INLINE) {
				uint32_t dlen = 0;
				if (cproto_repair_inline_resp_decode(
					    rx_frame + CONTROL_HEADER_LEN,
					    h.payload_len, &status, &dlen, NULL) ||
				    (!status && (dlen != w->len || dlen > SIR_INLINE_MAX)))
					return -EPROTO;
				if (!status && dlen && w->dst) {
					uint32_t head_cap = CTRL_ATOMIC_FRAME - (CONTROL_HEADER_LEN + 16u);
					uint32_t first = dlen < head_cap ? dlen : head_cap;
					memcpy(w->dst, rx_frame + CONTROL_HEADER_LEN + 16u, first);
					if (dlen > first)
						memcpy((uint8_t *)w->dst + first,
						       c->app_rx.tail[slot], dlen - first);
				}
			} else if (w->op == CPROTO_OP_REPAIR_REVERSE) {
				uint32_t mlen = 0;
				if (cproto_repair_resp_decode(
					    rx_frame + CONTROL_HEADER_LEN,
					    h.payload_len, &status, &mlen))
					return -EPROTO;
			} else if (w->op == CPROTO_OP_REPAIR_BATCH) {
				uint32_t sst = 0, nsp = 0;
				if (cproto_repair_batch_resp_decode(
					    rx_frame + CONTROL_HEADER_LEN,
					    h.payload_len, &status, &sst, 1, &nsp) ||
				    nsp != 1)
					return -EPROTO;
				if (w->dst)
					*(uint8_t *)w->dst = (uint8_t)(sst & 0xffu);
			} else {
				return -EPROTO;
			}
			w->status = status ? -status : 0;
			c->pending_inline[request] = NULL;
			atomic_store_explicit(&w->done, 1, memory_order_release);
			cross_rx_queue_repost(c, 0, slot);
		} else {
			struct sir_app_atomic *caller = c->pending[request];
			int32_t status;
			uint64_t old;
			if (!caller ||
			    cproto_atomic_resp_decode(rx_frame + CONTROL_HEADER_LEN,
						      h.payload_len, &status, &old))
				return -EPROTO;
			c->pending[request] = NULL;
			cross_complete(caller, -status, old);
			cross_rx_queue_repost(c, 0, slot);
		}
	}
	int rrc = cross_rx_flush_repost(c, 0, CTRL_CROSS_RX_REPOST_BATCH);
	if (rrc) return rrc;
	return n;
}

/* The application thread(s) share cross.app under app_lock. */
void ctrl_cross_progress(struct ctrl_reactor *r)
{
	struct ctrl_cross_atomic *c = &r->cross;
	if (!atomic_load(&c->session)) return;
	cross_app_lock(c);
	if (!r->quit && !atomic_load(&c->error) && cross_poll_app(r) < 0)
		atomic_store(&c->error, -EIO);
	cross_app_unlock(c);
}

int ctrl_cross_submit(struct ctrl_reactor *r, struct sir_app_atomic *caller,
                      const struct cproto_atomic *command)
{
	if (__builtin_expect(!command || command->rkey == 0 ||
			     (command->op != CONTROL_ATOMIC_CAS &&
			      command->op != CONTROL_ATOMIC_FAA) ||
			     (command->va & 7u) != 0, 0))
		return -EINVAL;
	struct ctrl_cross_atomic *c = &r->cross;
	uint32_t sq_cap = c->app.pv.max_send_wr ? c->app.pv.max_send_wr : CONTROL_WINDOW_MAX;
	int rc = 0;
	cross_app_lock(c);
	unsigned slot = c->issued % CONTROL_WINDOW_MAX;
	while (c->pending[slot] || c->pending_inline[slot] || c->tx_busy[slot] ||
	       (c->app_sq_posted - c->app_sq_completed >= sq_cap)) {
		if (r->quit || atomic_load(&c->error)) break;
		rc = cross_poll_app(r);
		if (rc < 0) { atomic_store(&c->error, rc); break; }
	}
	if (r->quit || atomic_load(&c->error)) {
		rc = -ENOTCONN;
	} else {
		uint64_t id = c->issued + 1;
		int is_cas = (command->op == CONTROL_ATOMIC_CAS);
		uint32_t frame_len = is_cas ? CTRL_CROSS_ATOM_CAS_LEN : CTRL_CROSS_ATOM_FAA_LEN;
		struct ctrl_cross_atom_req req = {
			.tag = is_cas ? CTRL_CROSS_ATOM_REQ_CAS : CTRL_CROSS_ATOM_REQ_FAA,
			.req_id = (uint32_t)id,
			.va = command->va,
			.op_a = command->operand_a,
			.op_b = is_cas ? command->operand_b : 0,
		};
		uint8_t *buf = c->app.tx[slot];
		memcpy(buf, &req, frame_len);
		int allow_unsig = (c->app_sq_unsignaled + 1u < CTRL_CROSS_SIG_INTERVAL) &&
				  (c->app_sq_posted - c->app_sq_completed + CTRL_CROSS_SIG_INTERVAL < sq_cap);
		int signaled = 0, inlined = 0;
		c->pending[slot] = caller;
		rc = ctrans_post_ready_send_ex(&c->app.pv, buf, frame_len,
				ctrans_wrid_make(CTRANS_WRID_TX_BASE, slot),
				allow_unsig, &signaled, &inlined);
		(void)inlined;
		if (rc) {
			/* A rejected single SEND never reached the peer. No ID consumed. */
			c->pending[slot] = NULL;
			cross_complete(caller, rc == -ENOENT || rc == -EACCES ? -EIO : rc, 0);
			rc = 0;
		} else {
			c->issued = id;
			c->app_sq_posted++;
			if (signaled) {
				c->tx_busy[slot] = 1;
				c->app_sig_seq[slot] = c->app_sq_posted;
				c->app_sq_unsignaled = 0;
			} else {
				c->tx_busy[slot] = 0;
				c->app_sq_unsignaled++;
			}
		}
	}
	cross_app_unlock(c);
	return rc;
}

static int cross_submit_sync(struct ctrl_reactor *r,
			     struct ctrl_cross_inline_waiter *waiter,
			     const uint8_t *payload, int plen,
			     uint64_t deadline_us, int is_reverse)
{
	struct ctrl_cross_atomic *c = &r->cross;
	uint32_t sq_cap = c->app.pv.max_send_wr ? c->app.pv.max_send_wr : CONTROL_WINDOW_MAX;
	unsigned slot = 0;
	int rc = 0;

	if (plen < 0 || CONTROL_HEADER_LEN + (uint32_t)plen > CTRL_ATOMIC_FRAME)
		return plen < 0 ? plen : -ENOSPC;
	cross_app_lock(c);
	slot = (unsigned)(c->issued % CONTROL_WINDOW_MAX);
	while (c->pending[slot] || c->pending_inline[slot] || c->tx_busy[slot] ||
	       (c->app_sq_posted - c->app_sq_completed >= sq_cap)) {
		if (r->quit || atomic_load(&c->error)) break;
		if (deadline_us && (uint64_t)crt_now_us() >= deadline_us) {
			cross_app_unlock(c);
			return -ETIMEDOUT;
		}
		rc = cross_poll_app(r);
		if (rc < 0) { atomic_store(&c->error, rc); break; }
	}
	if (r->quit || atomic_load(&c->error) || !atomic_load(&c->session)) {
		cross_app_unlock(c);
		return -ENOTCONN;
	}
	uint64_t id = c->issued + 1;
	uint8_t *buf = c->app.tx[slot];
	memcpy(buf + CONTROL_HEADER_LEN, payload, (size_t)plen);
	rc = ctrl_encode_request_header(buf, c->session, id, 0, 0, plen);
	if (rc < 0) {
		cross_app_unlock(c);
		return rc;
	}
	c->pending_inline[slot] = waiter;
	rc = ctrans_post_ready_send(&c->app.pv, buf, (uint32_t)rc,
				    ctrans_wrid_make(CTRANS_WRID_TX_BASE, slot));
	if (rc) {
		c->pending_inline[slot] = NULL;
		cross_app_unlock(c);
		return rc;
	}
	c->issued = id;
	c->tx_busy[slot] = 1;
	c->app_sq_posted++;
	c->app_sig_seq[slot] = c->app_sq_posted;
	c->app_sq_unsignaled = 0;
	cross_app_unlock(c);

	int timed_out = 0;
	while (!atomic_load_explicit(&waiter->done, memory_order_acquire)) {
		if (!is_reverse) {
			if (r->quit || atomic_load(&c->error)) {
				cross_app_lock(c);
				if (atomic_load_explicit(&waiter->done, memory_order_acquire)) {
					cross_app_unlock(c);
					break;
				}
				if (c->pending_inline[slot] == waiter)
					c->pending_inline[slot] = NULL;
				cross_app_unlock(c);
				return -ENOTCONN;
			}
			if (deadline_us && (uint64_t)crt_now_us() >= deadline_us) {
				cross_app_lock(c);
				if (atomic_load_explicit(&waiter->done, memory_order_acquire)) {
					cross_app_unlock(c);
					break;
				}
				atomic_store(&c->error, -ETIMEDOUT);
				if (c->pending_inline[slot] == waiter)
					c->pending_inline[slot] = NULL;
				cross_app_unlock(c);
				return -ETIMEDOUT;
			}
		} else if (!timed_out && deadline_us && (uint64_t)crt_now_us() >= deadline_us) {
			/* Reverse DMA retains the local registration until the peer
			 * replies or ctrl_cross_close() stops the QP in hardware. */
			timed_out = 1;
			atomic_store(&c->error, -ETIMEDOUT);
		}
		cross_app_lock(c);
		if (!atomic_load_explicit(&waiter->done, memory_order_acquire) &&
		    !r->quit && !atomic_load(&c->error)) {
			int prc = cross_poll_app(r);
			if (prc < 0) atomic_store(&c->error, prc);
		}
		cross_app_unlock(c);
		if (!atomic_load_explicit(&waiter->done, memory_order_acquire))
			ctrl_hot_relax();
	}
	return waiter->status;
}

int ctrl_cross_repair_inline(struct ctrl_reactor *r, uint32_t rkey,
			     uint64_t va, uint32_t len, void *dst,
			     uint64_t deadline_us)
{
	struct ctrl_cross_inline_waiter waiter = {
		.dst = dst, .len = len, .status = 0,
		.op = CPROTO_OP_REPAIR_INLINE, .done = 0,
	};
	uint8_t pl[CTRL_ATOMIC_FRAME - CONTROL_HEADER_LEN];
	const struct cproto_repair_inline ri = {
		.rkey = rkey, .dir = CONTROL_DIR_READ, .va = va, .off = 0, .len = len,
	};
	int plen = cproto_repair_inline_req_encode(pl, sizeof(pl), &ri, NULL);
	return cross_submit_sync(r, &waiter, pl, plen, deadline_us, 0);
}

int ctrl_cross_repair_reverse(struct ctrl_reactor *r,
			      const struct cproto_repair_reverse *rr,
			      uint64_t deadline_us)
{
	struct ctrl_cross_inline_waiter waiter = {
		.dst = NULL, .len = 0, .status = 0,
		.op = CPROTO_OP_REPAIR_REVERSE, .done = 0,
	};
	uint8_t pl[CTRL_ATOMIC_FRAME - CONTROL_HEADER_LEN];
	int plen = cproto_repair_reverse_req_encode(pl, sizeof(pl), rr);
	return cross_submit_sync(r, &waiter, pl, plen, deadline_us, 1);
}

int ctrl_cross_repair_batch1(struct ctrl_reactor *r, uint32_t rkey,
			     const struct cproto_repair_span *sp,
			     uint8_t *span_status,
			     uint64_t deadline_us)
{
	struct ctrl_cross_inline_waiter waiter = {
		.dst = span_status, .len = 1, .status = 0,
		.op = CPROTO_OP_REPAIR_BATCH, .done = 0,
	};
	uint8_t pl[CTRL_ATOMIC_FRAME - CONTROL_HEADER_LEN];
	int plen = cproto_repair_batch_req_encode(pl, sizeof(pl), rkey, sp, 1);
	return cross_submit_sync(r, &waiter, pl, plen, deadline_us, 1);
}

int ctrl_cross_close(struct ctrl_reactor *r)
{
	struct ctrl_cross_atomic *c = &r->cross;
	struct ctrl_atomic_endpoint *ends[] = { &c->service, &c->app };
	for (unsigned i = 0; i < 2; i++) {
		struct ctrans_provider *pv = &ends[i]->pv;
		if (!ctrans_provider_busy(pv)) continue;
		int rc = ctrans_provider_force_stop(pv);
		if (rc) return rc;
		if ((rc = ctrans_provider_destroy(pv))) return rc;
	}
	/* Hardware DMA on both cross QPs is stopped; release any pinned spans
	 * and unblock any synchronous reverse waiters. */
	for (unsigned slot = 0; slot < CTRL_ATOMIC_SVC_TX_SLOTS; slot++) {
		if (c->svc_tx_busy[slot] == 2)
			(void)cross_svc_unpin_slot(r, slot);
	}
	cross_app_lock(c);
	for (unsigned i = 0; i < CONTROL_WINDOW_MAX; i++) {
		struct ctrl_cross_inline_waiter *w = c->pending_inline[i];
		if (w) {
			c->pending_inline[i] = NULL;
			w->status = -ECONNRESET;
			atomic_store_explicit(&w->done, 1, memory_order_release);
		}
	}
	cross_app_unlock(c);
	/* The stopping application reconciles pending records after join. */
	memset(c->tx_busy, 0, sizeof(c->tx_busy));
	memset(c->svc_tx_busy, 0, sizeof(c->svc_tx_busy));
	memset(c->app_sig_seq, 0, sizeof(c->app_sig_seq));
	memset(c->svc_sig_seq, 0, sizeof(c->svc_sig_seq));
	c->svc_tx_seq = 0;
	c->svc_inl_seq = 0;
	c->app_rx_repost_n = c->svc_rx_repost_n = 0;
	c->app_sq_posted = c->app_sq_completed = 0;
	c->app_sq_unsignaled = 0;
	c->svc_sq_posted = c->svc_sq_completed = 0;
	c->svc_sq_unsignaled = 0;
	c->issued = c->received = 0;
	c->error = c->connected = 0;
	c->session = 0;
	r->rdv.own_app_qp = r->rdv.own_service_qp = 0;
	return 0;
}

void ctrl_cross_finish_closed(struct ctrl_reactor *r)
{
 cross_app_lock(&r->cross);
 for(unsigned i=0;i<CONTROL_WINDOW_MAX;i++){
  struct sir_app_atomic *c=r->cross.pending[i];
  if(c){
   r->cross.pending[i]=NULL;
   cross_complete(c,-ECONNRESET,0);
  }
  struct ctrl_cross_inline_waiter *w=r->cross.pending_inline[i];
  if(w){
   r->cross.pending_inline[i]=NULL;
   w->status=-ECONNRESET;
   atomic_store_explicit(&w->done,1,memory_order_release);
  }
 }
 cross_app_unlock(&r->cross);
}
