/* SPDX-License-Identifier: GPL-2.0 */
/* Single application submitter and single CQ consumer. Free stacks belong
 * to the sender. The service owns the reply table and TX completion bitmap. */
static void ctrl_app_return(struct ctrl_app_channel *a, unsigned token)
{
 unsigned head = __atomic_load_n(&a->returned, __ATOMIC_RELAXED);
 /* Each token is held once and the ring fits all TX and request slots. */
 a->returns[head % CTRL_APP_RING] = token;
 __atomic_store_n(&a->returned, head + 1, __ATOMIC_RELEASE);
}

static void ctrl_app_reclaim(struct ctrl_app_channel *a)
{
 unsigned end = __atomic_load_n(&a->returned, __ATOMIC_ACQUIRE);
 while (a->reclaimed != end) {
  unsigned token = a->returns[a->reclaimed++ % CTRL_APP_RING];
  if (token < CONTROL_RPC_TABLE_CAP)
   a->slots[a->nr_slots++] = token;
  else
   a->tx[a->nr_tx++] = token - CONTROL_RPC_TABLE_CAP;
 }
}

static void ctrl_app_import(struct ctrl_reactor *r)
{
 struct ctrl_app_channel *a = &r->app;
 struct crpc_requester *t = &r->rreq;
 unsigned end = __atomic_load_n(&a->published, __ATOMIC_ACQUIRE);
 while (a->imported != end) {
  const struct ctrl_app_record *p = &a->records[a->imported++ % CTRL_APP_RING];
  unsigned i = p->slot;
  assert(!a->tx_live[p->tx] && p->id == t->admitted_total + 1);
  a->tx_live[p->tx] = 1;
  t->next_request_id = t->admitted_total = p->id;
  if (i == CONTROL_RPC_TABLE_CAP) continue; /* one-way inline WRITE */
  assert(!t->req[i].taken);
  t->req[i] = (struct crpc_req){
   .state = CRPC_IN_FLIGHT, .taken = 1, .op = p->op,
   .caller = p->caller, .request_id = p->id, .deadline_us = p->deadline,
   .has_reverse = p->reverse, .lookup_rkey = p->key, .tx_slot = CRPC_NO_SLOT,
  };
  t->taken[i / 64] |= UINT64_C(1) << (i % 64);
  if (i >= t->slot_limit) t->slot_limit = i + 1;
  t->response_slot[p->id % CONTROL_RPC_TABLE_CAP] = i;
  ++t->inflight;
#if SYMRDMA_TRACE
  if (t->inflight > t->peak_inflight) {
   t->peak_inflight = t->inflight;
   ctrace_stat_max(CTRACE_STAT_PEAK_INFLIGHT, t->peak_inflight);
  }
#endif
 }
}

/* Called by the reactor with the legacy session mutex held. The negotiated
 * session never shares requester or allocator state under that mutex. */
static void ctrl_app_open(struct ctrl_reactor *r)
{
 struct ctrl_app_channel *a = &r->app;
 a->session = r->rreq.session_id;
 a->window = r->rreq.window;
 a->issued = a->peer_credit = 0;
 a->published = a->imported = a->returned = a->reclaimed = 0;
 a->nr_slots = CONTROL_RPC_TABLE_CAP;
 a->nr_tx = a->window;
 for (unsigned i = 0; i < a->nr_slots; ++i) a->slots[i] = a->nr_slots - 1 - i;
 for (unsigned i = 0; i < a->nr_tx; ++i) a->tx[i] = a->nr_tx - 1 - i;
 memset(a->tx_live, 0, sizeof(a->tx_live));
 r->tx.app_reserve = CONTROL_WINDOW_MAX;
 __atomic_store_n(&a->enabled, 1, __ATOMIC_RELEASE);
 ctrl_wake_admission(r);
 pthread_mutex_unlock(&r->protocol_mu);
}

static void ctrl_app_close(struct ctrl_reactor *r)
{
 if (!ctrl_app_enabled(r)) return;
 /* Also cover an unexpected reactor exit or reset outside csess_fail(). */
 if (!r->quit) {
  fputs("[symrdma] unexpected close of active control channel\n", stderr);
  abort();
 }
 ctrl_app_import(r);
}

static int ctrl_channel_submit(struct ctrl_reactor *r, const struct crpc_desc *d,
                               struct crpc_caller *caller, uint64_t deadline,
                               const void *inline_payload)
{
 struct ctrl_app_channel *a = &r->app;
 unsigned op = caller && caller->atomic ? CRPC_OP_ATOMIC : d->op;
 int early = op == CRPC_OP_REPAIR_INLINE && crpc_inline_write_completes_on_post(d);

 int oneway = early && r->oneway_write;
 for (;;) {
  if (r->app_post_error) return -ENOTCONN;
  if (deadline && (uint64_t)crt_now_us() >= deadline) return -ETIMEDOUT;
  if (!a->nr_tx || (!oneway && !a->nr_slots))
   ctrl_app_reclaim(a);
  if (a->nr_tx && (oneway || a->nr_slots) &&
      crpc_credit_may_admit(a->issued, __atomic_load_n(&a->peer_credit, __ATOMIC_ACQUIRE), a->window))
   break;
  if (r->quit) return -ENOTCONN;
  sched_yield();
 }
 unsigned tx = a->tx[a->nr_tx-1], slot = oneway ? CONTROL_RPC_TABLE_CAP : a->slots[a->nr_slots-1];
 uint8_t *buf = r->tx.buf[CTRL_APP_TX_BASE + tx];
 uint64_t id = a->issued + 1;
 int len = ctrl_encode_request(buf, op, d, caller, a->session, id, 0, oneway, inline_payload);
 if (len < 0) return len;
 if (early && caller) {
  int32_t open = CRPC_SUBMIT_OPEN;
  if (!__atomic_compare_exchange_n(&caller->submit_state, &open, CRPC_SUBMIT_POSTING, 0,
                                   __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
   return -ECANCELED;
  }
 }
 --a->nr_tx;
 if (!oneway) --a->nr_slots;
 a->issued = id;
#if SYMRDMA_TRACE
 if (caller) {
  caller->trace_request_id = id;
  caller->trace_session_id = a->session;
 }
#endif
 unsigned head = __atomic_load_n(&a->published, __ATOMIC_RELAXED);
 a->records[head % CTRL_APP_RING] = (struct ctrl_app_record){
  .id = id, .deadline = deadline, .caller = early ? NULL : caller,
  .key = op == CRPC_OP_KEY_LOOKUP ? d->rkey : 0, .slot = slot, .tx = tx, .op = op,
  .reverse = op == CRPC_OP_REPAIR_REVERSE || op == CRPC_OP_REPAIR_BATCH,
 };
 /* A hardware completion can race the provider's return. Publish before
  * ringing the doorbell. Only the SEND WC returns this registered buffer. */
 __atomic_store_n(&a->published, head + 1, __ATOMIC_RELEASE);
 int64_t start = ctrace_ts();
 uint64_t wrid = ctrans_wrid_make(CTRANS_WRID_TX_BASE, CTRL_APP_TX_BASE + tx);
 int rc = ctrans_post_ready_send(&r->pv, buf, len, wrid);
 ctrace_stat_inc(CTRACE_STAT_REQUESTED, 1);
 if (rc) r->app_post_error = rc;
 else ctrace_stat_inc(CTRACE_STAT_APP_POST, 1);
 if (start) ctrace_done(CTRACE_PHASE_TX_POST, a->session, id, 0, rc ? -rc : 0, start);
 if (early && caller) crpc_caller_complete(caller, rc, NULL);
 /* A caller-less inline WRITE reports its provider result on this stack. */
 if (caller || !early) rc = 0;
 return rc;
}
