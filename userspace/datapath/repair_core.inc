/* SPDX-License-Identifier: GPL-2.0 */
/* Stateless user-thread repair core for the unified datapath (Tier-1 inline
 * and Tier-2/Tier-3 reverse DMA). Runs directly on stack state with zero
 * per-op heap allocation or generic identity tracking. */

static inline int npr_page_fits(uint64_t addr, uint32_t len)
{
 return len && len <= SYMRDMA_PAGE_SIZE - (addr % SYMRDMA_PAGE_SIZE);
}

#define NPR_DP_DEFERRED 1

struct npr_dp_deferred_unpin {
 struct npr_dp_deferred_unpin *next;
 struct npr_ctx_entry *ce;
 struct npr_qp_state *qs;
 struct npr_cq_entry *cq;
 const struct mr_entry *mrs[NPR_OP_MAX_SGE];
 struct npr_prehold pins[NPR_OP_MAX_SGE];
 uint32_t num_sge, pin_n;
 struct ibv_wc wc;
 int publish;
};

static struct npr_dp_deferred_unpin *dp_deferred_head;
static unsigned dp_deferred_n;

/* Lazily-allocated per-PD pinned staging buffer used only when a native local
 * MR lacking REMOTE_READ/REMOTE_WRITE hits a remote managed page fault >4 KiB. */
struct dp_staging_buf {
 struct dp_staging_buf *next;
 struct ibv_pd *pd;
 unsigned char *buf;
 size_t cap;
 struct ibv_mr *mr;
};
static struct dp_staging_buf *dp_staging_list;

static struct dp_staging_buf *dp_staging_get(struct ibv_pd *pd, size_t need)
{
 if (!pd || !need)
  return NULL;
 size_t alloc_len = (need + SYMRDMA_PAGE_SIZE - 1) & ~(size_t)(SYMRDMA_PAGE_SIZE - 1);
 if (alloc_len < 64u * 1024u)
  alloc_len = 64u * 1024u;
 struct dp_staging_buf *st = NULL;
 for (st = dp_staging_list; st; st = st->next)
  if (st->pd == pd)
   break;
 if (st && st->cap >= alloc_len && st->mr)
  return st;

 struct ibv_mr *(*regfn)(struct ibv_pd *, void *, size_t, uint64_t, unsigned) =
  g_real_reg_mr_iova2;
 if (!regfn)
  regfn = dlvsym(RTLD_NEXT, "ibv_reg_mr_iova2", "IBVERBS_1.8");
 if (!regfn)
  return NULL;

 unsigned char *nbuf = mmap(NULL, alloc_len, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
 if (nbuf == MAP_FAILED)
  return NULL;
 struct ibv_mr *nmr = regfn(pd, nbuf, alloc_len, (uintptr_t)nbuf,
                            IBV_ACCESS_LOCAL_WRITE | IBV_ACCESS_REMOTE_READ |
                            IBV_ACCESS_REMOTE_WRITE);
 if (!nmr) {
  munmap(nbuf, alloc_len);
  return NULL;
 }
 if (!st) {
  st = calloc(1, sizeof(*st));
  if (!st) {
   int (*dereg)(struct ibv_mr *) = dlvsym(RTLD_NEXT, "ibv_dereg_mr", "IBVERBS_1.1");
   if (dereg) dereg(nmr);
   munmap(nbuf, alloc_len);
   return NULL;
  }
  st->pd = pd;
  st->next = dp_staging_list;
  dp_staging_list = st;
 } else if (st->mr) {
  int (*dereg)(struct ibv_mr *) = dlvsym(RTLD_NEXT, "ibv_dereg_mr", "IBVERBS_1.1");
  if (dereg) dereg(st->mr);
  munmap(st->buf, st->cap);
 }
 st->buf = nbuf;
 st->cap = alloc_len;
 st->mr = nmr;
 return st;
}

void npr_dp_staging_forget_pd(struct ibv_pd *pd)
{
 struct dp_staging_buf **pp = &dp_staging_list;
 int (*dereg)(struct ibv_mr *) = NULL;
 while (*pp) {
  struct dp_staging_buf *st = *pp;
  if (pd && st->pd != pd) {
   pp = &st->next;
   continue;
  }
  *pp = st->next;
  if (st->mr) {
   if (!dereg) dereg = dlvsym(RTLD_NEXT, "ibv_dereg_mr", "IBVERBS_1.1");
   if (dereg) dereg(st->mr);
  }
  if (st->buf)
   munmap(st->buf, st->cap);
  free(st);
 }
}

static inline unsigned npr_dp_deferred_count(void)
{
 return dp_deferred_n;
}

static int npr_dp_defer_wc(struct npr_ctx_entry *ce, struct ibv_qp *qp,
                           struct npr_cq_entry *cq, const struct ibv_wc *wc)
{
 struct npr_qp_state *qs = npr_qp_get(ce, qp);
 if (!qs || !cq || !wc)
  return -ENOMEM;
 struct npr_dp_deferred_unpin *d = calloc(1, sizeof(*d));
 if (!d)
  return -ENOMEM;
 qs->lifecycle_refs++;
 d->ce = ce;
 d->qs = qs;
 d->cq = cq;
 d->wc = *wc;
 d->publish = 1;
 d->next = dp_deferred_head;
 dp_deferred_head = d;
 dp_deferred_n++;
 return 0;
}

static void npr_dp_deferred_progress(struct npr_ctx_entry *ce, struct npr_cq_entry *cq)
{
 if (!dp_deferred_head)
  return;
 struct npr_dp_deferred_unpin **pp = &dp_deferred_head;
 while (*pp) {
  struct npr_dp_deferred_unpin *d = *pp;
  if ((ce && d->ce != ce) || (cq && d->cq != cq)) {
   pp = &d->next;
   continue;
  }
  int pending = 0;
  for (uint32_t j = 0; j < d->pin_n; j++) {
   if (d->pins[j].pinned || d->pins[j].mr_ref) {
    if (npr_prehold_release(&d->pins[j]))
     pending = 1;
   }
  }
  if (pending) {
   pp = &d->next;
   continue;
  }
  if (d->publish && npr_none_publish_wc(d->cq, &d->wc)) {
   pp = &d->next;
   continue;
  }
  if (d->num_sge)
   npr_dp_mr_unbind(d->mrs, d->num_sge);
  assert(d->qs->lifecycle_refs);
  d->qs->lifecycle_refs--;
  *pp = d->next;
  assert(dp_deferred_n);
  dp_deferred_n--;
  free(d);
 }
}

static int dp_pin_covers(const struct npr_prehold *pins, unsigned pin_n,
                         const struct mr_entry *m, uint64_t va, uint64_t len)
{
 for (unsigned i = 0; i < pin_n; i++)
  if (pins[i].pinned && pins[i].mr == m && pins[i].va <= va &&
      va + len <= pins[i].va + pins[i].len)
   return 1;
 return 0;
}

static __attribute__((noinline)) int npr_dp_repair_inline_multi(
 int is_read, uint32_t rkey, uint64_t remote_addr, uint32_t total_len,
 const struct npr_sge *sges, uint32_t num_sge)
{
 uint8_t tmp[SIR_INLINE_MAX];
 if (!is_read) {
  uint32_t off = 0;
  for (uint32_t j = 0; j < num_sge; j++) {
   uint32_t slen = sges[j].length;
   if (!slen) continue;
   if (slen > total_len - off) return -EINVAL;
   memcpy(tmp + off, (const void *)(uintptr_t)sges[j].addr, slen);
   off += slen;
  }
  if (off != total_len) return -EINVAL;
 }
 int rc = -EIO;
 for (unsigned attempt = 0; attempt < REPAIR_POLICY_MAX_ATTEMPTS; attempt++) {
  if (!npr_wait_repair(rkey, remote_addr, is_read ? SIR_F_READ : SIR_F_WRITE,
                       total_len, tmp)) {
   rc = 0;
   break;
  }
  int err = errno ? errno : EIO;
  rc = -err;
  if (err != EAGAIN)
   break;
 }
 if (rc)
  return rc;
 if (is_read) {
  uint32_t off = 0;
  for (uint32_t j = 0; j < num_sge; j++) {
   uint32_t slen = sges[j].length;
   if (!slen) continue;
   memcpy((void *)(uintptr_t)sges[j].addr, tmp + off, slen);
   const struct mr_entry *lm = npr_mr_by_lkey(sges[j].lkey);
   if (lm && npr_local_restore_cpu_write(lm, sges[j].addr, slen))
    return -EIO;
   off += slen;
  }
 }
 return 0;
}

static int npr_dp_repair_inline(int is_read, uint32_t rkey, uint64_t remote_addr,
                                uint32_t total_len, const struct npr_sge *sges,
                                uint32_t num_sge)
{
 if (num_sge > 1)
  return npr_dp_repair_inline_multi(is_read, rkey, remote_addr, total_len,
                                    sges, num_sge);
 void *buf = (void *)(uintptr_t)sges[0].addr;
 int rc = -EIO;
 for (unsigned attempt = 0; attempt < REPAIR_POLICY_MAX_ATTEMPTS; attempt++) {
  if (!npr_wait_repair(rkey, remote_addr, is_read ? SIR_F_READ : SIR_F_WRITE,
                       total_len, buf)) {
   rc = 0;
   break;
  }
  int err = errno ? errno : EIO;
  rc = -err;
  if (err != EAGAIN)
   break;
 }
 if (rc)
  return rc;
 if (is_read) {
  const struct mr_entry *lm = npr_mr_by_lkey(sges[0].lkey);
  if (lm && npr_local_restore_cpu_write(lm, sges[0].addr, total_len))
   return -EIO;
 }
 return 0;
}

static __attribute__((noinline)) int npr_dp_repair_inline_cross(
 uint32_t rkey, uint64_t remote_addr, uint32_t total_len,
 const struct npr_sge *sges, uint32_t num_sge)
{
 uint8_t tmp[SIR_INLINE_MAX];
 if (total_len > sizeof(tmp))
  return -EINVAL;
 uint32_t off = 0;
 for (uint32_t j = 0; j < num_sge; j++) {
  uint32_t slen = sges[j].length;
  if (!slen) continue;
  if (slen > total_len - off) return -EINVAL;
  memcpy(tmp + off, (const void *)(uintptr_t)sges[j].addr, slen);
  off += slen;
 }
 if (off != total_len) return -EINVAL;
 uint32_t done = 0;
 while (done < total_len) {
  uint64_t cur = remote_addr + done;
  uint32_t rem_in_page = (uint32_t)(SYMRDMA_PAGE_SIZE - (cur & (SYMRDMA_PAGE_SIZE - 1)));
  uint32_t chunk = total_len - done;
  if (chunk > rem_in_page) chunk = rem_in_page;
  struct npr_sge part = { .addr = (uintptr_t)(tmp + done), .length = chunk };
  int rc = npr_dp_repair_inline(0, rkey, cur, chunk, &part, 1);
  if (rc) return rc;
  done += chunk;
 }
 return 0;
}

static int npr_dp_repair_reverse(struct npr_ctx_entry *ce, struct npr_qp_state *qs,
                                 struct ibv_qp *qp, struct npr_cq_entry *cq,
                                 uint64_t wr_id, int signaled, int is_read,
                                 uint32_t rkey, uint64_t remote_addr,
                                 uint32_t total_len,
                                 const struct npr_sge *sges, uint32_t num_sge)
{
 const struct mr_entry *mrs[NPR_OP_MAX_SGE];
 int brc = npr_dp_mr_bind(qp->pd, sges, num_sge, is_read, mrs);
 if (brc)
  return -brc;

 int rc = -EIO;
 for (unsigned attempt = 0; attempt < REPAIR_POLICY_MAX_ATTEMPTS; attempt++) {
  struct npr_prehold pins[NPR_OP_MAX_SGE];
  unsigned pin_n = 0;
  int need_retry = 0;
  int unreleased = 0;
  rc = 0;

  for (uint32_t j = 0; j < num_sge; j++) {
   if (!sges[j].length || !mrs[j]) continue;
   if (dp_pin_covers(pins, pin_n, mrs[j], sges[j].addr, sges[j].length))
    continue;
   if (npr_prehold_pin(&pins[pin_n], mrs[j], sges[j].addr, sges[j].length)) {
    npr_stat_inc(is_read ? NPR_STAT_LOCAL_SINK_PIN_FAIL
                         : NPR_STAT_CARRIER_SOURCE_PIN_FAIL);
    rc = -EIO;
    goto unpin;
   }
   pin_n++;
  }

  {
   struct sir_repair_span parts[SIR_REPAIR_BATCH_MAX];
   uint64_t leases[SIR_REPAIR_BATCH_MAX] = {0};
   uint8_t status[SIR_REPAIR_BATCH_MAX];
   struct {
    void *dst;
    const void *src;
    uint32_t len;
   } stage_rx[SIR_REPAIR_BATCH_MAX];
   unsigned stage_rx_n = 0;
   size_t stage_used = 0;
   struct dp_staging_buf *stage_buf = NULL;
   unsigned count = 0;
   uint64_t rem = remote_addr;
   uint32_t left = total_len;

   for (uint32_t j = 0; j < num_sge && left; j++) {
    uint32_t slen = sges[j].length;
    if (!slen) continue;
    if (slen > left) {
     rc = -EINVAL;
     goto flush_leases;
    }
    uint32_t xrkey = 0;
    uint64_t xaddr = sges[j].addr;
    leases[count] = 0;
    if (mrs[j]) {
     if (npr_dp_mr_carrier_rkey(mrs[j], is_read, &xrkey)) {
      rc = -EACCES;
      goto flush_leases;
     }
    } else {
     struct creg_initiator_view view;
     if (!creg_initiator_acquire(sges[j].addr, slen, &view, &leases[count])) {
      xrkey = view.rkey;
     } else {
      int nrc = npr_dp_native_local_rkey(qp->pd, &sges[j], is_read, &xrkey);
      if (nrc < 0) {
       rc = -EINVAL;
       goto flush_leases;
      }
      if (nrc == 1) {
       /* Native local MR lacks remote access: bounce through per-PD staging MR. */
       if (!stage_buf) {
        stage_buf = dp_staging_get(qp->pd, total_len);
        if (!stage_buf || stage_buf->cap < total_len) {
         rc = -ENOMEM;
         goto flush_leases;
        }
       }
       unsigned char *slot_ptr = stage_buf->buf + stage_used;
       stage_used += slen;
       if (!is_read)
        memcpy(slot_ptr, (const void *)(uintptr_t)sges[j].addr, slen);
       else {
        stage_rx[stage_rx_n].dst = (void *)(uintptr_t)sges[j].addr;
        stage_rx[stage_rx_n].src = slot_ptr;
        stage_rx[stage_rx_n].len = slen;
        stage_rx_n++;
       }
       xaddr = (uintptr_t)slot_ptr;
       xrkey = stage_buf->mr->rkey;
      }
     }
    }
    uint32_t xoff = (uint32_t)(rem & (SYMRDMA_PAGE_SIZE - 1));
    uint32_t npages = (uint32_t)(((uint64_t)xoff + slen + SYMRDMA_PAGE_SIZE - 1) /
                                 SYMRDMA_PAGE_SIZE);
    parts[count++] = (struct sir_repair_span){
     .va = rem & ~(uint64_t)(SYMRDMA_PAGE_SIZE - 1),
     .npages = npages,
     .dir = is_read ? SIR_F_READ : SIR_F_WRITE,
     .xaddr = xaddr,
     .xrkey = xrkey,
     .xoff = xoff,
     .xlen = slen,
    };
    rem += slen;
    left -= slen;
    if (count == SIR_REPAIR_BATCH_MAX) {
     int brc2 = npr_wait_repair_batch(rkey, parts, count, status);
     int saved = errno;
     for (unsigned k = 0; k < count; k++)
      if (leases[k]) creg_lease_put(leases[k]);
     count = 0;
     if (brc2) {
      rc = -(saved ? saved : EIO);
      goto unpin;
     }
     for (unsigned k = 0; k < stage_rx_n; k++)
      memcpy(stage_rx[k].dst, stage_rx[k].src, stage_rx[k].len);
     stage_rx_n = 0;
     stage_used = 0;
    }
   }
   if (left) {
    rc = -EINVAL;
    goto flush_leases;
   }
   if (count) {
    int brc2 = npr_wait_repair_batch(rkey, parts, count, status);
    int saved = errno;
    for (unsigned k = 0; k < count; k++)
     if (leases[k]) creg_lease_put(leases[k]);
    count = 0;
    if (brc2) {
     rc = -(saved ? saved : EIO);
    } else {
     for (unsigned k = 0; k < stage_rx_n; k++)
      memcpy(stage_rx[k].dst, stage_rx[k].src, stage_rx[k].len);
    }
    stage_rx_n = 0;
   }
  flush_leases:
   for (unsigned k = 0; k < count; k++)
    if (leases[k]) creg_lease_put(leases[k]);
  }

 unpin:
  for (unsigned j = pin_n; j > 0; j--) {
   unsigned long transitions = 0;
   int released = 0;
   int urc = npr_local_unpin_observed(pins[j - 1].mr, pins[j - 1].va,
                                      pins[j - 1].len, &transitions, &released);
   if (released) {
    pins[j - 1].pinned = 0;
    (void)npr_prehold_release(&pins[j - 1]);
   } else {
    unreleased = 1;
   }
   if (urc) {
    rc = -EIO;
    npr_stat_inc(NPR_STAT_LOCAL_SINK_PIN_FAIL);
   }
   if (transitions) {
    need_retry = 1;
    npr_stat_add(NPR_STAT_LOCAL_SINK_TRANSITION, transitions);
   }
  }
  if (unreleased) {
   struct npr_dp_deferred_unpin *d = calloc(1, sizeof(*d));
   if (d && cq) {
    d->ce = ce;
    d->qs = qs;
    d->cq = cq;
    d->num_sge = num_sge;
    d->pin_n = pin_n;
    memcpy(d->mrs, mrs, num_sge * sizeof(mrs[0]));
    memcpy(d->pins, pins, pin_n * sizeof(pins[0]));
    d->wc = (struct ibv_wc){
     .wr_id = wr_id, .qp_num = qp->qp_num,
     .opcode = is_read ? IBV_WC_RDMA_READ : IBV_WC_RDMA_WRITE,
     .status = IBV_WC_GENERAL_ERR,
    };
    d->publish = 1;
    (void)signaled;
    d->next = dp_deferred_head;
    dp_deferred_head = d;
    dp_deferred_n++;
    /* Ownership of qs->lifecycle_refs, mrs, pins, and error WC transferred. */
    return NPR_DP_DEFERRED;
   }
   free(d);
   break;
  }
  if (rc == 0 && !need_retry)
   break;
  if (rc == -EAGAIN || need_retry)
   continue;
  break;
 }

 npr_dp_mr_unbind(mrs, num_sge);
 return rc;
}

static __attribute__((noinline)) int npr_dp_repair_sync(
 struct npr_ctx_entry *ce, struct ibv_qp *qp, struct npr_cq_entry *cq,
 uint64_t wr_id, int signaled, int is_read, int inlined,
 uint32_t rkey, uint64_t remote_addr, uint32_t total_len,
 const struct npr_sge *sges, uint32_t num_sge)
{
 if (!ce || !qp || !rkey || !remote_addr || !total_len || !sges ||
     !num_sge || num_sge > NPR_OP_MAX_SGE)
  return -EINVAL;
#if SYMRDMA_TEST_INJECT
 if (npr_fault_repair_fail())
  return -EIO;
#endif
 struct npr_qp_state *qs = npr_qp_get(ce, qp);
 if (!qs)
  return -ENOMEM;
 qs->lifecycle_refs++;
 npr_dp_order_repair_begin(qp, remote_addr, total_len, is_read);

 int imax = sir_inline_max();
 int rc;
 if (imax > 0 && total_len <= (uint32_t)imax && total_len <= SIR_INLINE_MAX &&
     npr_page_fits(remote_addr, total_len)) {
  rc = npr_dp_repair_inline(is_read, rkey, remote_addr, total_len, sges, num_sge);
 } else if (inlined) {
  if (!is_read && imax > 0 && total_len <= (uint32_t)imax && total_len <= SIR_INLINE_MAX)
   rc = npr_dp_repair_inline_cross(rkey, remote_addr, total_len, sges, num_sge);
  else
   rc = -EINVAL;
 } else {
  rc = npr_dp_repair_reverse(ce, qs, qp, cq, wr_id, signaled, is_read,
                             rkey, remote_addr, total_len, sges, num_sge);
  if (rc == NPR_DP_DEFERRED) {
   npr_dp_order_repair_end(qp, remote_addr, total_len, is_read, rc);
   npr_stat_inc(NPR_STAT_AUX_UNAVAILABLE);
   return NPR_DP_DEFERRED;
  }
 }
 npr_dp_order_repair_end(qp, remote_addr, total_len, is_read, rc);
 /* If peer returns ENOENT (e.g. concurrent MR deregistration / unmanaged rkey),
  * fail closed and surface an error completion to the upper layer. */
 if (rc)
  npr_stat_inc(NPR_STAT_AUX_UNAVAILABLE);

 assert(qs->lifecycle_refs);
 qs->lifecycle_refs--;
 return rc;
}

static int npr_dp_repair_and_publish(
 struct npr_ctx_entry *ce, struct ibv_qp *qp, struct npr_cq_entry *cq,
 struct npr_poll_output *out, uint64_t wr_id, uint32_t qp_num, int signaled,
 int is_read, int inlined, uint32_t rkey, uint64_t remote_addr,
 uint32_t total_len, const struct npr_sge *sges, uint32_t num_sge)
{
 int rc = npr_dp_repair_sync(ce, qp, cq, wr_id, signaled, is_read, inlined,
                             rkey, remote_addr, total_len, sges, num_sge);
 if (rc == NPR_DP_DEFERRED)
  return 0;
 if (SYMRDMA_ORDERING || rc || signaled) {
  struct ibv_wc wc = {
   .wr_id = wr_id,
   .qp_num = qp_num,
   .opcode = is_read ? IBV_WC_RDMA_READ : IBV_WC_RDMA_WRITE,
   .status = rc ? IBV_WC_GENERAL_ERR : IBV_WC_SUCCESS,
   .byte_len = (is_read && !rc) ? total_len : 0,
  };
  if (npr_none_publish_to(cq, out, &wc)) {
   if (npr_dp_defer_wc(ce, qp, cq, &wc))
    return -ENOMEM;
  }
 }
 return 0;
}
