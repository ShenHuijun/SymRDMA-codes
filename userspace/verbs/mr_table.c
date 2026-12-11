/* SPDX-License-Identifier: GPL-2.0 */

#define _GNU_SOURCE
#include "engine/progress.h"
#include "rdv/sendrecv.h"
#include "engine/identity.h"
#include "rdv/rendezvous.h"
#include "verbs/mr_authority.h"
#include "verbs/qp_conn.h"
#include "verbs/verbs_internal.h"
#include <limits.h>
#include <time.h>
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdarg.h>
#include <pthread.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdint.h>
#include <errno.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <infiniband/verbs.h>
#include "control/sir.h"
#include "control/transport.h"
#include "control/endpoint_registry.h"
#include "core/inject.h"
#include "engine/internal.h"
#include "symrdma_user.h"
#include "vtpages.h"
#include <assert.h>

#undef ibv_reg_mr
#undef ibv_reg_mr_iova
#ifndef IBV_ACCESS_ON_DEMAND
#define IBV_ACCESS_ON_DEMAND (1 << 6)
#endif

int sym_fd = -1;
pthread_mutex_t npr_verbs_lock = PTHREAD_MUTEX_INITIALIZER;
static int n_registered = 0;
static __thread unsigned in_mr_provider;
struct ibv_mr *(*g_real_reg_mr_iova2)(struct ibv_pd *, void *, size_t,
                                             uint64_t, unsigned int)=npr_provider_reg_mr_iova2;

struct mr_entry {
 struct ibv_context *context_identity;
 struct ibv_pd *pd_identity;
 void *facade_identity;
 uint32_t app_lkey,app_rkey,provider_rkey;
 unsigned retired,closing,export_revoked,retire_registry_failed;
 struct creg_mr_retirement retirement;
	struct ibv_mr *ibv_mr;
	int mr_id;
	uintptr_t va_start;
	uintptr_t va_page_base;
	size_t len;
	unsigned long npages;
	void *version_buf;
	size_t version_len;
	int version_mr_id;
	struct ibv_mr *version_ibv_mr;

	int ioctl_shared;

	/* Private read aperture view created only when the facade lives in WREG. */
	uint32_t write_key;
	struct ibv_mr *read_ibv_mr;
 /* Lazy per-direction owner capabilities, never published as exports. */
 struct ibv_mr *owner_read_ibv_mr,*owner_write_ibv_mr;
 struct ibv_mr *carrier_read_ibv_mr,*carrier_write_ibv_mr;
	unsigned int app_access;
	int registry_published;
	int orphaned;
	unsigned order_refs;
 unsigned sr_refs;
 unsigned control_exported;

	struct mr_entry *next;
};
static struct mr_entry *mr_list = NULL;
/* Retirement is cold: no live WR/MR lookup touches this pending hint. */
static bool mr_retire_pending;

static struct mr_entry *g_memo_lkey;

enum { MR_LKEY_CACHE_SLOTS = 1024 };
/* The MR list is authoritative. Callers hold the API gate or MR mutex.
 * Keep the single-key shortcut for workloads that reuse one registration. */
static struct mr_entry *mr_lkey_slots[MR_LKEY_CACHE_SLOTS];
static uint64_t mr_lkey_present[MR_LKEY_CACHE_SLOTS / 64];

static unsigned mr_lkey_slot(uint32_t lkey)
{
	/* mlx5 puts the MKey index above its low eight variant bits. The full
	 * lkey comparison keeps this placement hint safe for any provider. */
	return (lkey >> 8) & (MR_LKEY_CACHE_SLOTS - 1);
}

static void mr_lkey_cache_invalidate(uint32_t lkey)
{
	unsigned slot = mr_lkey_slot(lkey);

	if (g_memo_lkey && g_memo_lkey->app_lkey == lkey)
		g_memo_lkey = NULL;
	mr_lkey_present[slot / 64] &= ~(UINT64_C(1) << (slot % 64));
	mr_lkey_slots[slot] = NULL;
}

static struct mr_entry *mr_find_by_lkey(uint32_t lkey)
{
	struct mr_entry *e;
	unsigned slot;
	uint64_t bit;

	if (g_memo_lkey && !g_memo_lkey->retired && !g_memo_lkey->closing && g_memo_lkey->ibv_mr &&
	    g_memo_lkey->ibv_mr->lkey == lkey)
		return g_memo_lkey;

	slot = mr_lkey_slot(lkey);
	bit = UINT64_C(1) << (slot % 64);
	if (mr_lkey_present[slot / 64] & bit) {
		e = mr_lkey_slots[slot];
		if (!e->retired && !e->closing && e->ibv_mr && e->ibv_mr->lkey == lkey) {
			g_memo_lkey = e;
			return e;
		}
	}

	for (e = mr_list; e; e = e->next)
		if (!e->retired && !e->closing && e->ibv_mr && e->ibv_mr->lkey == lkey)
			break;
	if (e) {
		mr_lkey_slots[slot] = e;
		mr_lkey_present[slot / 64] |= bit;
	}
	g_memo_lkey = e;
	return e;
}

static int npr_mr_owner_prepare(struct mr_entry *m,int sink)
{
 struct ibv_mr **view=sink?&m->owner_write_ibv_mr:&m->owner_read_ibv_mr;
 if(*view)return 0;
 unsigned access=IBV_ACCESS_LOCAL_WRITE|NPRDMA_MR_SYMRDMA|SYMRDMA_ACCESS_BOUND_MKEY|
  (sink?(IBV_ACCESS_REMOTE_WRITE|SYMRDMA_ACCESS_WREG):IBV_ACCESS_REMOTE_READ);
 *view=g_real_reg_mr_iova2(m->pd_identity,(void*)m->va_start,m->len,m->va_start,access);
 return *view?0:(errno?errno:ENOMEM);
}

/* Reverse transfers arrive on the shared SIR QP. Its PD may differ from
 * the application's PD (RDMA-CM applications commonly allocate both). Native
 * local views stay in the application PD; reverse rkeys need service-PD views. */
static int npr_mr_carrier_prepare(struct mr_entry *m,int sink)
{
 struct ibv_mr **view=sink?&m->carrier_write_ibv_mr:&m->carrier_read_ibv_mr;
 if(*view)return 0;
 struct ibv_pd *pd=NULL;
 int rc=sir_carrier_pd(m->context_identity,&pd);
 if(rc){errno=rc;return rc;}
 unsigned access=IBV_ACCESS_LOCAL_WRITE|NPRDMA_MR_SYMRDMA|SYMRDMA_ACCESS_BOUND_MKEY|
  (sink?(IBV_ACCESS_REMOTE_WRITE|SYMRDMA_ACCESS_WREG):IBV_ACCESS_REMOTE_READ);
 *view=g_real_reg_mr_iova2(pd,(void*)m->va_start,m->len,m->va_start,access);
 return *view?0:(errno?errno:ENOMEM);
}

size_t npr_max_snapshot_length(const struct ibv_pd *pd)
{
 size_t length = 0;
 pthread_mutex_lock(&lock);
 for (struct mr_entry *m = mr_list; m; m = m->next)
  if (m->pd_identity == pd && !m->closing && !m->retired && m->len > length)
   length = m->len;
 pthread_mutex_unlock(&lock);
 return length;
}

static int npr_prepare_data_views(struct mr_entry *m)
{
 int rc = npr_mr_owner_prepare(m, 0);
 if (rc || !(m->app_access & IBV_ACCESS_LOCAL_WRITE))
  return rc;
 rc = npr_mr_owner_prepare(m, 1);
 return rc ? rc : npr_mr_carrier_prepare(m, 1);
}

/* Registration and QP creation are serialized by the progress gate. Only
 * adopted MRs exported on this PD need reverse-transfer keys. */
int npr_prepare_pd_views(struct ibv_pd *pd, int *has_exports)
{
 int rc = 0;
 pthread_mutex_lock(&lock);
 for (struct mr_entry *m = mr_list; m && !rc; m = m->next)
  if (m->pd_identity == pd && m->control_exported && !m->closing && !m->retired) {
   *has_exports = 1;
   rc = npr_prepare_data_views(m);
  }
 pthread_mutex_unlock(&lock);
 return rc;
}

/* The original authority capture protects this registration during the
 * gate-local snapshot and immediate CLOEXEC duplication in the core owner. */
NPRDMA_INTERNAL int npr_rdv_backend_snapshot(const struct npr_mra_view *v,struct npr_rdv_backend_source *out)
{
 if(!v||!out||v->kind!=NPR_MRA_CPU_ADOPTED||!v->generation||!v->length)return EINVAL;
 int rc=ESTALE;pthread_mutex_lock(&lock);
 for(struct mr_entry *m=mr_list;m;m=m->next)if(m==v->adopted){
  if(!m->orphaned&&m->facade_identity==v->handle&&m->context_identity==v->context&&m->pd_identity==v->pd&&
   m->app_lkey==v->lkey&&m->mr_id>=0&&sym_fd>=0&&v->cpu_address>=m->va_start&&
   v->cpu_address-m->va_start<=m->len&&v->length<=m->len-(v->cpu_address-m->va_start)){
   *out=(struct npr_rdv_backend_source){sym_fd,m->mr_id,v->generation};rc=0;
  }
  break;
 }
 pthread_mutex_unlock(&lock);return rc;
}

/* A partial teardown still has a real facade, but cannot authorize a new
 * operation. Call under the API gate or MR mutex; retained owners use their
 * already-bound entry instead of this admission lookup. */
int npr_mr_admission_closing(const struct ibv_pd *pd,uint32_t lkey)
{
 for(struct mr_entry *e=mr_list;e;e=e->next)
  if(!e->retired&&e->closing&&e->ibv_mr&&
     e->ibv_mr->pd==pd&&e->ibv_mr->lkey==lkey)return 1;
 return 0;
}

NPRDMA_INTERNAL int npr_dp_mr_bind(struct ibv_pd *pd, const struct npr_sge *sges,
				   unsigned num_sge, int is_read,
				   const struct mr_entry **out_mrs)
{
	unsigned i;
	int rc = 0;

	if (!pd || !sges || !num_sge || num_sge > NPR_OP_MAX_SGE || !out_mrs)
		return EACCES;
	memset(out_mrs, 0, num_sge * sizeof(out_mrs[0]));
	pthread_mutex_lock(&lock);
	for (i = 0; i < num_sge; i++) {
		const struct npr_sge *sge = &sges[i];
		if (!sge->length)
			continue;
		struct mr_entry *m = mr_find_by_lkey(sge->lkey);
		if (!m) {
			if (npr_mra_native_rkey(pd->context, pd, sge->lkey,
						sge->addr, sge->length, is_read,
						NULL) >= 0) {
				out_mrs[i] = NULL;
				continue;
			}
			rc = EACCES;
			goto fail;
		}
		if (!m->ibv_mr || m->ibv_mr->pd != pd || sge->addr < m->va_start) {
			rc = EACCES;
			goto fail;
		}
		uint64_t off = sge->addr - m->va_start;
		if (off > m->len || sge->length > m->len - off || m->order_refs == UINT32_MAX) {
			rc = EACCES;
			goto fail;
		}
		if (is_read && !(m->app_access & IBV_ACCESS_LOCAL_WRITE)) {
			rc = EACCES;
			goto fail;
		}
		m->order_refs++;
		out_mrs[i] = m;
	}
	pthread_mutex_unlock(&lock);
	return 0;
fail:
	while (i--) {
		if (out_mrs[i]) {
			struct mr_entry *m = (struct mr_entry *)out_mrs[i];
			assert(m->order_refs);
			m->order_refs--;
			out_mrs[i] = NULL;
		}
	}
	pthread_mutex_unlock(&lock);
	return rc;
}

NPRDMA_INTERNAL void npr_dp_mr_unbind(const struct mr_entry *const *mrs,
				      unsigned num_sge)
{
	if (!mrs || !num_sge)
		return;
	pthread_mutex_lock(&lock);
	for (unsigned i = 0; i < num_sge; i++) {
		if (mrs[i]) {
			struct mr_entry *m = (struct mr_entry *)mrs[i];
			assert(m->order_refs);
			m->order_refs--;
		}
	}
	pthread_mutex_unlock(&lock);
}

NPRDMA_INTERNAL int npr_dp_mr_carrier_rkey(const struct mr_entry *m, int write,
					   uint32_t *out)
{
	int rc = -1;
	if (!m || !out)
		return -1;
	pthread_mutex_lock(&lock);
	if (!npr_mr_carrier_prepare((struct mr_entry *)m, write)) {
		struct ibv_mr *v = write ? m->carrier_write_ibv_mr : m->carrier_read_ibv_mr;
		if (v && (!write || (m->app_access & IBV_ACCESS_LOCAL_WRITE))) {
			*out = v->rkey;
			rc = 0;
		}
	}
	pthread_mutex_unlock(&lock);
	return rc;
}

NPRDMA_INTERNAL int npr_dp_native_local_rkey(struct ibv_pd *pd,
					     const struct npr_sge *sge,
					     int is_read, uint32_t *rkey_out)
{
	if (!pd || !sge)
		return -EACCES;
	return npr_mra_native_rkey(pd->context, pd, sge->lkey, sge->addr,
				   sge->length, is_read, rkey_out);
}


NPRDMA_INTERNAL const struct mr_entry *npr_mr_by_lkey(uint32_t lkey)
{
	return mr_find_by_lkey(lkey);
}

NPRDMA_INTERNAL int npr_dp_local_sges_valid(const struct ibv_send_wr *wr)
{
	if (!wr || wr->num_sge < 0 || (wr->num_sge > 0 && !wr->sg_list))
		return 0;
	for (int i = 0; i < wr->num_sge; i++) {
		const struct ibv_sge *sg = &wr->sg_list[i];
		if (!sg->length)
			continue;
		const struct mr_entry *m = mr_find_by_lkey(sg->lkey);
		if (m) {
			if (sg->addr < m->va_start ||
			    sg->addr - m->va_start >= m->len ||
			    sg->length > m->len - (sg->addr - m->va_start))
				return 0;
		} else if (!npr_mra_is_native_lkey(sg->lkey, sg->addr, sg->length)) {
			return 0;
		}
	}
	return 1;
}

/*
 * Census over the MR that backs a range (mode 0: decide only).
 *
 * The kernel keeps no cursor, so this walks the range in chunks and folds the
 * rows: the newest transition it saw, and how many pages do not serve real
 * bytes. Both are evidence a gate can compare across a window without reading
 * any repair verb's report - the verb says what a caller tried, the census says
 * what the page was.
 */

/* The MR that backs [start, start+len), under the library lock. NULL when the
 * range is not inside a kernel MR this process owns, or the device is not
 * open - the honest answer, not a silent zero. */
static struct mr_entry *census_mr_of(uintptr_t start, size_t len)
{
	struct mr_entry *e;

	if (sym_fd < 0)
		return NULL;
	for (e = mr_list; e; e = e->next) {
		if (e->retired || e->closing || e->mr_id < 0)   /* new callers cannot borrow retired storage */
			continue;
		if (start >= e->va_start && start + len <= e->va_start + e->len)
			return e;
	}
	return NULL;
}

/* One chunk of the census walk: the decide-only ioctl plus the read of its
 * rows. This is the single ioctl path both census faces share - the fold
 * (nprdma_census_scan) and the per-page hand-over (nprdma_census_pages) - so
 * they cannot grow different ideas of what the kernel said. Caller holds the
 * library lock. */
static int census_chunk(const struct mr_entry *e, unsigned long page_idx,
			unsigned long n, struct symrdma_census_page *rows,
			uint64_t *cookie)
{
	struct symrdma_ioc_census req;
	ssize_t got;

	memset(&req, 0, sizeof(req));
	req.abi = SYMRDMA_ABI_VERSION;
	req.mr_id = e->mr_id;
	req.page_idx = page_idx;
	req.npages = n;
	req.mode = 0;
	if (ioctl(sym_fd, SYMRDMA_IOC_CENSUS, &req))
		return -1;
	got = read(sym_fd, rows, n * sizeof(rows[0]));
	if (got != (ssize_t)(n * sizeof(rows[0]))) {
		errno = EPROTO;
		return -1;
	}
	if (cookie)
		*cookie = req.cookie;
	return 0;
}

int nprdma_census_scan(const void *addr, size_t len, struct nprdma_census *out)
{
	struct symrdma_census_page rows[SYMRDMA_CENSUS_MAX];
	uintptr_t start = (uintptr_t)addr;
	struct mr_entry *e;
	uint64_t cookie = 0, max_seq = 0;
	uint32_t pages = 0, not_ok = 0;
	unsigned long first, total, off;

	if (!out || !len) {
		errno = EINVAL;
		return -1;
	}
	pthread_mutex_lock(&lock);
	e = census_mr_of(start, len);
	if (!e) {
		pthread_mutex_unlock(&lock);
		errno = ENOENT;
		return -1;
	}

	first = (start - e->va_page_base) / SYMRDMA_PAGE_SIZE;
	total = (len + SYMRDMA_PAGE_SIZE - 1) / SYMRDMA_PAGE_SIZE;
	if (first + total > e->npages)
		total = e->npages - first;
	for (off = 0; off < total; off += SYMRDMA_CENSUS_MAX) {
		unsigned long n = total - off;
		unsigned long i;

		if (n > SYMRDMA_CENSUS_MAX)
			n = SYMRDMA_CENSUS_MAX;
		if (census_chunk(e, first + off, n, rows, &cookie)) {
			pthread_mutex_unlock(&lock);
			return -1;
		}
		for (i = 0; i < n; i++) {
			if (rows[i].cause_seq > max_seq)
				max_seq = rows[i].cause_seq;
			if (rows[i].verdict != SYMRDMA_CV_OK)
				not_ok++;
		}
		pages += (uint32_t)n;
	}
	pthread_mutex_unlock(&lock);

	out->cookie = cookie;
	out->max_cause_seq = max_seq;
	out->pages = pages;
	out->not_ok = not_ok;
	return 0;
}

/*
 * The per-page face of the same census walk. nprdma_census_scan folds the
 * rows into one `not_ok` count, and that fold is the wrong shape for a gate
 * that must tell apart "the page is absent (a fault this system repairs)"
 * from "the page cannot be mapped at all" (UNMAPPABLE / SPECIAL / ERROR):
 * the fold counts both the same way, so a range full of unusable pages reads
 * exactly like a range waiting for its repair - fail-open for the very
 * judgement the census exists to settle. This face hands the verdicts over
 * unmerged, one row per page in the caller's buffer. A gate that reads a
 * verdict it does not recognise as "absent" makes that mistake on its own
 * account; the rows say what the page was, never less.
 *
 * `rows` must hold one slot per page of the range (`max` bounds it); a range
 * larger than the buffer fails with ENOSPC rather than coming back silently
 * truncated. Returns the number of rows filled, or -1 with errno (EINVAL for
 * bad arguments, ENOENT when the range is not inside an owned kernel MR, and
 * the ioctl/read failures as they are).
 */
long nprdma_census_pages(const void *addr, size_t len,
			 struct symrdma_census_page *rows, unsigned long max)
{
	uintptr_t start = (uintptr_t)addr;
	struct mr_entry *e;
	unsigned long first, total, off, filled = 0;

	if (!rows || !max || !len) {
		errno = EINVAL;
		return -1;
	}
	pthread_mutex_lock(&lock);
	e = census_mr_of(start, len);
	if (!e) {
		pthread_mutex_unlock(&lock);
		errno = ENOENT;
		return -1;
	}
	first = (start - e->va_page_base) / SYMRDMA_PAGE_SIZE;
	total = (len + SYMRDMA_PAGE_SIZE - 1) / SYMRDMA_PAGE_SIZE;
	if (first + total > e->npages)
		total = e->npages - first;
	if (total > max) {
		pthread_mutex_unlock(&lock);
		errno = ENOSPC;
		return -1;
	}
	for (off = 0; off < total; off += SYMRDMA_CENSUS_MAX) {
		unsigned long n = total - off;

		if (n > SYMRDMA_CENSUS_MAX)
			n = SYMRDMA_CENSUS_MAX;
		if (census_chunk(e, first + off, n, rows + filled, NULL)) {
			pthread_mutex_unlock(&lock);
			return -1;
		}
		filled += n;
	}
	pthread_mutex_unlock(&lock);
	return (long)filled;
}

/* Local native two-sided buffers retain MR identity until unpin succeeds. */
int npr_sr_pin_sge(struct ibv_pd *pd,const struct ibv_sge *sg,int recv,const struct mr_entry **out,uint64_t *lease)
{
 struct mr_entry *m;
 if(!sg||!out||!lease){errno=EINVAL;return -1;}*out=NULL;*lease=0;
 if(!sg->length)return 0;
 pthread_mutex_lock(&lock);m=mr_find_by_lkey(sg->lkey);
 if(!m){int closing=npr_mr_admission_closing(pd,sg->lkey);pthread_mutex_unlock(&lock);
  if(closing){errno=EACCES;return -1;}return 0;}
 if(!m->ibv_mr||m->pd_identity!=pd||(recv&&!(m->app_access&IBV_ACCESS_LOCAL_WRITE))||
    sg->addr<m->va_start||sg->addr-m->va_start>m->len||sg->length>m->len-(sg->addr-m->va_start)||m->sr_refs==UINT32_MAX){
  pthread_mutex_unlock(&lock);errno=EACCES;return -1;
 }
 if(npr_mr_owner_prepare(m,recv)){pthread_mutex_unlock(&lock);return -1;}
 /* PIN may yield the API gate; retain identity before dropping the MR lock. */
 m->sr_refs++;pthread_mutex_unlock(&lock);
 /* Local PIN is retained by the MR ref, never by a remote export lease. */
 if(npr_local_pin(m,sg->addr,sg->length))goto fail;
 *out=m;return 1;
fail:{int saved=errno;npr_sr_mr_put(m);errno=saved;return -1;}
}
int npr_sr_mr_get(const struct mr_entry *entry)
{
 struct mr_entry *m=(struct mr_entry *)entry;int rc=EBUSY;
 pthread_mutex_lock(&lock);if(m&&m->sr_refs!=UINT32_MAX){m->sr_refs++;rc=0;}pthread_mutex_unlock(&lock);return rc;
}
void npr_sr_mr_put(const struct mr_entry *entry)
{struct mr_entry *m=(struct mr_entry *)entry;pthread_mutex_lock(&lock);if(m&&m->sr_refs)m->sr_refs--;pthread_mutex_unlock(&lock);}
int npr_sr_unpin(const struct mr_entry *m,uint64_t addr,uint64_t len)
{
 if(npr_fault_unpin_fail()){errno=EAGAIN;return -1;}
 struct symrdma_ioc_pin p={0};int rc,saved;unsigned depth;
 if(!m||!len||sym_fd<0)return -1;
 p.mr_id=m->mr_id;p.va=addr;p.len=len;
 depth=npr_progress_wait_begin();rc=ioctl(sym_fd,SYMRDMA_IOC_UNPIN_PAGES,&p);saved=errno;
 npr_progress_wait_end(depth);errno=saved;return rc?-1:0;
}

NPRDMA_INTERNAL int npr_data_lkey(uint32_t app_lkey, int write, uint32_t *out)
{
 struct mr_entry *e;
 struct ibv_mr *view;
 int rc = -1;
 pthread_mutex_lock(&lock);
 e = mr_find_by_lkey(app_lkey);
 if (e && (!write || (e->app_access & IBV_ACCESS_LOCAL_WRITE))) {
  if(npr_mr_owner_prepare(e,write)){pthread_mutex_unlock(&lock);return -1;}
  view = write ? e->owner_write_ibv_mr : e->owner_read_ibv_mr;
  if (view) { *out = view->lkey; rc = 0; }
 }
 pthread_mutex_unlock(&lock);
 return rc;
}

NPRDMA_INTERNAL int npr_data_rkey(uint32_t app_lkey, int write, uint32_t *out)
{
 struct mr_entry *e;
 struct ibv_mr *view;
 int rc = -1;
 pthread_mutex_lock(&lock);
 e = mr_find_by_lkey(app_lkey);
 if (e && (!write || (e->app_access & IBV_ACCESS_LOCAL_WRITE))) {
  if(npr_mr_carrier_prepare(e,write)){pthread_mutex_unlock(&lock);return -1;}
  view = write ? e->carrier_write_ibv_mr : e->carrier_read_ibv_mr;
  if (view) { *out = view->rkey; rc = 0; }
 }
 pthread_mutex_unlock(&lock);
 return rc;
}

static int npr_data_key_owned(const struct npr_op *op,unsigned i,int write,int remote,uint32_t *out)
{
 if(!op||i>=op->num_sge)return -1;
 const struct mr_entry *m=op->local_mr[i];
 if(!m&&op->local_bound)return -1;
 if(!m)return remote?npr_data_rkey(op->sge[i].lkey,write,out):npr_data_lkey(op->sge[i].lkey,write,out);
 if(remote?npr_mr_carrier_prepare((struct mr_entry*)m,write):npr_mr_owner_prepare((struct mr_entry*)m,write))return -1;
 struct ibv_mr *v=remote?(write?m->carrier_write_ibv_mr:m->carrier_read_ibv_mr):(write?m->owner_write_ibv_mr:m->owner_read_ibv_mr);
 if(!v||(write&&!(m->app_access&IBV_ACCESS_LOCAL_WRITE)))return -1;
 *out=remote?v->rkey:v->lkey;return 0;
}
NPRDMA_INTERNAL int npr_data_lkey_owned(const struct npr_op *op,unsigned i,int write,uint32_t *out)
{return npr_data_key_owned(op,i,write,0,out);}
NPRDMA_INTERNAL int npr_data_rkey_owned(const struct npr_op *op,unsigned i,int write,uint32_t *out)
{return npr_data_key_owned(op,i,write,1,out);}

/* A missing asynchronous snapshot is not proof of FOREIGN. The caller
 * retains the descriptor and local MR borrows while the RPC may yield. */
NPRDMA_INTERNAL int npr_resolve_remote_after_miss(struct npr_op *op)
{
 struct sir_export exp;
 unsigned depth;
 int rc,saved;
 if(!op) return EINVAL;
 if(!npr_op_has_remote(op)||op->remote_state!=NPR_REMOTE_UNRESOLVED) return 0;
 depth=npr_progress_wait_begin();
 rc=sir_remote_lookup_authoritative(op->rkey,&exp);saved=errno;
 npr_progress_wait_end(depth);errno=saved;
 if(!rc) {op->exp=exp;op->remote_state=NPR_REMOTE_FOUND;return 0;}
 if(saved==ENOENT||saved==ENODEV) {
  memset(&op->exp,0,sizeof(op->exp));op->remote_state=NPR_REMOTE_FOREIGN;return 0;
 }
 return saved?saved:EIO;
}

NPRDMA_INTERNAL int npr_resolve_remote(struct npr_op *op)
{
 if(!op) return EINVAL;
 if(!npr_op_has_remote(op)||op->remote_state!=NPR_REMOTE_UNRESOLVED) return 0;
 if(!sir_remote_lookup_cached(op->rkey,&op->exp)) {
  op->remote_state=NPR_REMOTE_FOUND;return 0;
 }
 return npr_resolve_remote_after_miss(op);
}

NPRDMA_INTERNAL int npr_write_key(const struct npr_op *op,uint32_t *out)
{
 struct sir_export exp;
 if(!op||!out) return NPR_WRITE_KEY_NONE;
 if(op->remote_state==NPR_REMOTE_FOREIGN) return NPR_WRITE_KEY_FOREIGN;
 if(op->remote_state==NPR_REMOTE_FOUND) exp=op->exp;
 else if(sir_remote_lookup_cached(op->rkey,&exp)) return NPR_WRITE_KEY_NONE;
 if(!exp.write_rkey||(exp.app_rkey&&!(exp.app_access&IBV_ACCESS_REMOTE_WRITE)))
  return NPR_WRITE_KEY_NONE;
 *out=exp.write_rkey;return NPR_WRITE_KEY_RESOLVED;
}

NPRDMA_INTERNAL int npr_version_read_mr(const struct mr_entry *e, uint64_t va,
					uint32_t *out, unsigned long np)
{
	unsigned long i, page, npages;

	if (!e || !e->version_buf || !e->len)
		return -1;
	if (va < e->va_start)
		return -1;
	/* the window is judged in whole pages *inside* the MR: caller passes the
	 * page span the op touches, so "page + np <= npages" is the exact
	 * condition. Comparing va - va_start + np*PAGE against len over-counts
	 * by (va % PAGE) and rejected every unaligned tail range. */
	npages = e->npages;
	page = (unsigned long)((va - e->va_page_base) / SYMRDMA_PAGE_SIZE);
	if (!npages || page >= npages || np > npages - page)
		return -1;
	for (i = 0; i < np; i++)
		out[i] = ((const uint32_t *)e->version_buf)[page + i];
	return 0;
}

int npr_none_version_snapshot(const struct ibv_sge *sg,uint32_t *out,unsigned pages)
{
 const struct mr_entry *m=mr_find_by_lkey(sg->lkey);
 if(!m)return npr_mra_is_native_lkey(sg->lkey,sg->addr,sg->length)?
  NPR_NONE_READ_NATIVE:NPR_NONE_READ_FALLBACK;
 if(sg->addr<m->va_start)return NPR_NONE_READ_FALLBACK;
 uint64_t off=sg->addr-m->va_start;
 if(off>=m->len || sg->length>m->len-off)return NPR_NONE_READ_FALLBACK;
 if(out){
  if(npr_version_read_mr(m,sg->addr,out,pages))return -EIO;
  for(unsigned i=0;i<pages;i++)
   if(!(out[i]&1u))return NPR_NONE_READ_ABSENT;
 }else{
  /* Status-only callers still protect the version-table read with the same
   * whole-MR page bounds. No application bytes or version copy is retained. */
  if(!m->version_buf||!m->len)return -EIO;
  unsigned long npages=m->npages,page=(unsigned long)((sg->addr-m->va_page_base)/SYMRDMA_PAGE_SIZE);
  if(!npages||page>=npages||pages>npages-page)return -EIO;
  const uint32_t *versions=m->version_buf;
  for(unsigned i=0;i<pages;i++)
   if(!(versions[page+i]&1u))return NPR_NONE_READ_ABSENT;
 }
 return NPR_NONE_READ_RESIDENT;
}

static __attribute__((noinline)) int npr_none_read_precheck_multi(const struct ibv_send_wr *wr)
{
	int any_absent = 0;
	int any_managed = 0;

	for (int j = 0; j < wr->num_sge; j++) {
		const struct ibv_sge *sg = &wr->sg_list[j];
		const struct mr_entry *m;
		uint64_t offset;
		unsigned long pages, npages, page;
		const uint32_t *versions;

		if (!sg->length)
			continue;
		m = mr_find_by_lkey(sg->lkey);
		/* These bounds protect our version-table read. Native DMA uses the
		 * original key and leaves PD and access enforcement to the HCA. */
		if (!m) {
			if (npr_mra_is_native_lkey(sg->lkey, sg->addr, sg->length))
				continue;
			return NPR_NONE_READ_FALLBACK;
		}
		any_managed = 1;
		if (sg->addr < m->va_start)
			return NPR_NONE_READ_FALLBACK;
		offset = sg->addr - m->va_start;
		if (offset >= m->len || sg->length > m->len - offset)
			return NPR_NONE_READ_FALLBACK;

		pages = ((sg->addr & (SYMRDMA_PAGE_SIZE - 1)) + sg->length +
			 SYMRDMA_PAGE_SIZE - 1) / SYMRDMA_PAGE_SIZE;
		if (pages > NPR_NONE_READ_SINGLE_V_MAX)
			return NPR_NONE_READ_FALLBACK;
		if (!m->version_buf || !m->len)
			return -EIO;
		npages = m->npages;
		page = (unsigned long)((sg->addr - m->va_page_base) / SYMRDMA_PAGE_SIZE);
		if (!npages || page >= npages || pages > npages - page)
			return -EIO;
		versions = (const uint32_t *)m->version_buf;
		for (unsigned long i = 0; i < pages; i++) {
			if (!(versions[page + i] & 1u)) {
				any_absent = 1;
				break;
			}
		}
	}
	return any_absent ? NPR_NONE_READ_ABSENT
			  : (any_managed ? NPR_NONE_READ_RESIDENT : NPR_NONE_READ_NATIVE);
}

int npr_none_read_precheck(const struct ibv_send_wr *wr)
{
	const struct ibv_sge *sg;
	const struct mr_entry *m;
	uint64_t offset;
	unsigned long pages, npages, page;
	const uint32_t *versions;

	if (__builtin_expect(!wr || wr->num_sge <= 0 || !wr->sg_list, 0))
		return NPR_NONE_READ_FALLBACK;
	if (__builtin_expect(wr->num_sge != 1, 0))
		return npr_none_read_precheck_multi(wr);

	sg = &wr->sg_list[0];
	if (__builtin_expect(!sg->length, 0))
		return NPR_NONE_READ_RESIDENT;
	m = mr_find_by_lkey(sg->lkey);
	/* These bounds protect our version-table read. Native DMA uses the
	 * original key and leaves PD and access enforcement to the HCA. */
	if (__builtin_expect(!m, 0))
		return npr_mra_is_native_lkey(sg->lkey, sg->addr, sg->length)
			? NPR_NONE_READ_NATIVE : NPR_NONE_READ_FALLBACK;
	if (__builtin_expect(sg->addr < m->va_start, 0))
		return NPR_NONE_READ_FALLBACK;
	offset = sg->addr - m->va_start;
	if (__builtin_expect(offset >= m->len || sg->length > m->len - offset, 0))
		return NPR_NONE_READ_FALLBACK;

	/* A sub-threshold unaligned SGE can touch one extra page. The version
	 * table is sampled while the application owner holds its API gate. */
	pages = ((sg->addr & (SYMRDMA_PAGE_SIZE - 1)) + sg->length +
		 SYMRDMA_PAGE_SIZE - 1) / SYMRDMA_PAGE_SIZE;
	if (__builtin_expect(pages > NPR_NONE_READ_SINGLE_V_MAX, 0))
		return NPR_NONE_READ_FALLBACK;
	if (__builtin_expect(!m->version_buf || !m->len, 0))
		return -EIO;
	npages = m->npages;
	page = (unsigned long)((sg->addr - m->va_page_base) / SYMRDMA_PAGE_SIZE);
	if (__builtin_expect(!npages || page >= npages || pages > npages - page, 0))
		return -EIO;
	versions = (const uint32_t *)m->version_buf;
	for (unsigned long i = 0; i < pages; i++)
		if (__builtin_expect(!(versions[page + i] & 1u), 0))
			return NPR_NONE_READ_ABSENT;
	return NPR_NONE_READ_RESIDENT;
}

#if SYMRDMA_STRONG_VERIFY
int npr_none_read_precheck_v(const struct ibv_send_wr *wr,
                             uint32_t *v_out, unsigned *v_count,
                             unsigned v_cap)
{
	uint32_t version[NPR_NONE_READ_SINGLE_V_MAX];
	int any_absent = 0;
	int any_managed = 0;
	unsigned total_v = 0;

	if (!wr || wr->num_sge <= 0 || !wr->sg_list)
		return NPR_NONE_READ_FALLBACK;
	for (int j = 0; j < wr->num_sge; j++) {
		const struct ibv_sge *sg = &wr->sg_list[j];
		const struct mr_entry *m;
		uint64_t offset;
		unsigned long pages;

		if (!sg->length)
			continue;
		m = mr_find_by_lkey(sg->lkey);
		if (!m) {
			if (npr_mra_is_native_lkey(sg->lkey, sg->addr, sg->length))
				continue;
			return NPR_NONE_READ_FALLBACK;
		}
		any_managed = 1;
		if (sg->addr < m->va_start)
			return NPR_NONE_READ_FALLBACK;
		offset = sg->addr - m->va_start;
		if (offset >= m->len || sg->length > m->len - offset)
			return NPR_NONE_READ_FALLBACK;

		pages = (sg->addr % SYMRDMA_PAGE_SIZE + sg->length +
			 SYMRDMA_PAGE_SIZE - 1) / SYMRDMA_PAGE_SIZE;
		if (pages > NPR_NONE_READ_SINGLE_V_MAX)
			return NPR_NONE_READ_FALLBACK;
		if (npr_version_read_mr(m, sg->addr, version, pages))
			return -EIO;
		for (unsigned long i = 0; i < pages; i++)
			if (!(version[i] & 1u))
				any_absent = 1;
		if (v_out) {
			if (pages > v_cap - total_v)
				return NPR_NONE_READ_FALLBACK;
			memcpy(v_out + total_v, version, pages * sizeof(uint32_t));
			total_v += (unsigned)pages;
		}
	}
	if (any_absent)
		return NPR_NONE_READ_ABSENT;
	if (v_count)
		*v_count = total_v;
	return any_managed ? NPR_NONE_READ_RESIDENT : NPR_NONE_READ_NATIVE;
}

int npr_none_read_sink_changed(const struct npr_sge *sges, unsigned num_sge,
                               const uint32_t *v1, unsigned v1_count)
{
	uint32_t v2[NPR_NONE_READ_SINGLE_V_MAX];
	unsigned idx = 0;

	if (!sges || !num_sge || !v1)
		return 1;
	for (unsigned j = 0; j < num_sge; j++) {
		const struct npr_sge *sg = &sges[j];
		const struct mr_entry *m;
		uint64_t offset;
		unsigned long pages;

		if (!sg->length)
			continue;
		m = mr_find_by_lkey(sg->lkey);
		if (!m) {
			if (npr_mra_is_native_lkey(sg->lkey, sg->addr, sg->length))
				continue;
			return 1;
		}
		if (sg->addr < m->va_start)
			return 1;
		offset = sg->addr - m->va_start;
		if (offset >= m->len || sg->length > m->len - offset)
			return 1;
		pages = (sg->addr % SYMRDMA_PAGE_SIZE + sg->length +
			 SYMRDMA_PAGE_SIZE - 1) / SYMRDMA_PAGE_SIZE;
		if (pages > NPR_NONE_READ_SINGLE_V_MAX || pages > v1_count - idx)
			return 1;
		if (npr_version_read_mr(m, sg->addr, v2, pages))
			return 1;
		for (unsigned long i = 0; i < pages; i++)
			if (!(v1[idx + i] & 1u) || !(v2[i] & 1u) || v2[i] != v1[idx + i])
				return 1;
		idx += (unsigned)pages;
	}
	return idx != v1_count;
}
#endif

/* The kernel's STATS face, for the one observation a user-space verb cannot
 * report itself (a counter is the evidence, not a guess). The transparent
 * library reads the kernel ABI directly. */
static int npr_kernel_stat(unsigned idx, unsigned long long *out)
{
	struct symrdma_ioc_stats st;

	if (sym_fd < 0 || !out || idx >= SYMRDMA_STATS_MAX)
		return -1;
	memset(&st, 0, sizeof(st));
	if (ioctl(sym_fd, SYMRDMA_IOC_STATS, &st))
		return -1;
	if (st.magic != SYMRDMA_STATS_MAGIC || st.count <= idx ||
	    st.count > SYMRDMA_STATS_MAX) {
		errno = EPROTO;
		return -1;
	}
	*out = st.v[idx];
	return 0;
}

NPRDMA_INTERNAL int npr_local_restore_cpu_write(const struct mr_entry *m,
                                               uint64_t addr, uint64_t len)
{
 if (!m || !len)
  return 0;
 if (addr < m->va_start || addr - m->va_start >= m->len ||
     len > m->len - (addr - m->va_start) || !m->version_buf || sym_fd < 0) {
  errno = EINVAL;
  return -1;
 }
 uint64_t first = (addr - m->va_page_base) / SYMRDMA_PAGE_SIZE;
 uint64_t last = (addr + len - 1 - m->va_page_base) / SYMRDMA_PAGE_SIZE;
 const uint32_t *versions = m->version_buf;
 for (uint64_t page = first; page <= last; page++) {
  if (__atomic_load_n(&versions[page], __ATOMIC_ACQUIRE) & 1u)
   continue;
  struct symrdma_ioc_repair repair = {.mr_id = m->mr_id, .page_idx = page};
  unsigned depth = npr_progress_wait_begin();
  int rc = ioctl(sym_fd, SYMRDMA_IOC_REPAIR, &repair), saved = errno;
  npr_progress_wait_end(depth);
  errno = saved;
  if (rc)
   return -1;
 }
 return 0;
}

NPRDMA_INTERNAL int npr_local_atomic_store_restore(uint32_t lkey,
                                                   uint64_t addr,
                                                   uint64_t old)
{
 memcpy((void *)(uintptr_t)addr, &old, sizeof(old));
 const struct mr_entry *m = mr_find_by_lkey(lkey);
 if (!m)
  return 0;
 if (__builtin_expect(addr < m->va_start || addr - m->va_start >= m->len ||
                      sizeof(old) > m->len - (addr - m->va_start) ||
                      !m->version_buf || sym_fd < 0, 0)) {
  errno = EINVAL;
  return -1;
 }
 uint64_t page = (addr - m->va_page_base) / SYMRDMA_PAGE_SIZE;
 const uint32_t *versions = m->version_buf;
 if (__builtin_expect((__atomic_load_n(&versions[page], __ATOMIC_ACQUIRE) & 1u) != 0 &&
                      (addr & (SYMRDMA_PAGE_SIZE - 1)) <= SYMRDMA_PAGE_SIZE - sizeof(old), 1))
  return 0;
 return npr_local_restore_cpu_write(m, addr, sizeof(old));
}

/* Repair-window PIN. Same ioctl the flush-before-unmap barrier uses:
 * no new ABI. PIN promotes the range and holds it, which is the only thing that
 * makes "the carrier's write completed" mean "the bytes landed" - the sentinel
 * page is a real mapping, so a write into it completes and is discarded. */
NPRDMA_INTERNAL int npr_local_pin(const struct mr_entry *e, uint64_t va,
				  uint64_t len)
{
	struct symrdma_ioc_pin p;

	if (!e || !len || sym_fd < 0)
		return -1;
	if (va < e->va_start || va - e->va_start + len > e->len)
		return -1;
	memset(&p, 0, sizeof(p));
	p.mr_id = e->mr_id;
	p.va = va;
	p.len = len;
	unsigned depth=npr_progress_wait_begin();
 int rc=ioctl(sym_fd,SYMRDMA_IOC_PIN_PAGES,&p), saved=errno;
 npr_progress_wait_end(depth);errno=saved;return rc?-1:0;
}

/* UNPIN releases the hold. It does not evict, page out, or move the mapping the
 * repair just established - a release that demoted would make every
 * repair end by re-sentinelizing what it just fixed. What is worth reading here
 * is the verb's transition counter: a page that changed under the pin (COW,
 * remap) means the landing spot is no longer the page the app reads, so the
 * bytes this window carried are not verified. */
NPRDMA_INTERNAL int npr_local_unpin_observed(const struct mr_entry *e, uint64_t va,
				    uint64_t len, unsigned long *transitions,int *released)
{
	struct symrdma_ioc_pin p;
	unsigned long long before = 0, after = 0;
	int observed, observation_errno;
 if(released)*released=0;

	if (transitions)
		*transitions = 0;
	if (!e || !len || sym_fd < 0)
		return -1;
	if (va < e->va_start || va - e->va_start + len > e->len)
		return -1;
	observed = npr_kernel_stat(SYMSTAT_PIN_TRANSITIONS, &before) == 0;
	observation_errno = errno;
	memset(&p, 0, sizeof(p));
	p.mr_id = e->mr_id;
	p.va = va;
	p.len = len;
	unsigned depth=npr_progress_wait_begin();
 int rc=ioctl(sym_fd,SYMRDMA_IOC_UNPIN_PAGES,&p), saved=errno;
 npr_progress_wait_end(depth);errno=saved;
 if(rc) { return -1; }
 if(released)*released=1;
	if (!observed) {
		errno = observation_errno;
		return -1;
	}
	if (npr_kernel_stat(SYMSTAT_PIN_TRANSITIONS, &after))
		return -1;
	if (after < before) {
		errno = EIO;
		return -1;
	}
	if (transitions)
		*transitions = (unsigned long)(after - before);
	return 0;
}

NPRDMA_INTERNAL int npr_local_unpin(const struct mr_entry *e,uint64_t va,uint64_t len,unsigned long *tr)
{return npr_local_unpin_observed(e,va,len,tr,NULL);}

#if SYMRDMA_DEBUG
int debug_on(void)
{
	/* Read once: the flag is set by the harness before exec, and the engine asks
	 * per op (delivery check, emit path). A getenv in there is a linear environ
	 * scan on the data path; a cached int is a predictable branch. */
	static int cached = -1;

	if (cached < 0)
		cached = getenv("SYMRDMA_DEBUG_LOG") != NULL;
	return cached;
}
#endif

#define NPRDMA_INTERCEPT_ALL  0
#define NPRDMA_INTERCEPT_FLAG 1
static int g_intercept = NPRDMA_INTERCEPT_FLAG;
static int g_intercept_inited;
static int g_intercept_invalid;

static int intercept_policy(void)
{
	const char *m;

	if (g_intercept_inited)
		return g_intercept;
	g_intercept_inited = 1;
	m = getenv("NPRDMA_INTERCEPT");
	if (!m || !*m) {
		g_intercept = NPRDMA_INTERCEPT_FLAG;
	} else if (strcmp(m, "all") == 0) {
		g_intercept = NPRDMA_INTERCEPT_ALL;
		if (debug_on())
			fprintf(stderr,
				"[nprdma] adopt domain=all (whole-process MRs adopted by SymRDMA)\n");
	} else if (strcmp(m, "flag") == 0) {
		g_intercept = NPRDMA_INTERCEPT_FLAG;
	} else {
		g_intercept = NPRDMA_INTERCEPT_FLAG;
		g_intercept_invalid = 1;
	}
	return g_intercept;
}

static int intercept_invalid(void)
{
	intercept_policy();
	return g_intercept_invalid;
}

static void intercept_reject_value(void)
{
	static int warned;
	const char *m;
	const unsigned char *mu;
	size_t n = 0;

	if (warned)
		return;
	warned = 1;
	m = getenv("NPRDMA_INTERCEPT");
	mu = (const unsigned char *)m;
	if (m && *m)
		n = strlen(m);
	fprintf(stderr,
		"[nprdma] invalid NPRDMA_INTERCEPT value (len=%zu hex=%02x %02x %02x %02x %02x %02x %02x %02x)"
		" — only flag|all accepted (unset/empty = flag): registration fails explicitly (EOPNOTSUPP),"
		" no fallback to default adopt domain\n",
		n,
		n > 0 ? mu[0] : 0, n > 1 ? mu[1] : 0,
		n > 2 ? mu[2] : 0, n > 3 ? mu[3] : 0,
		n > 4 ? mu[4] : 0, n > 5 ? mu[5] : 0,
		n > 6 ? mu[6] : 0, n > 7 ? mu[7] : 0);
}

static int symrdma_open_locked(void)
{
	if (sym_fd >= 0)
		return 0;
	sym_fd = open("/dev/symrdma", O_RDWR | O_CLOEXEC);
	return sym_fd >= 0 ? 0 : -1;
}

static int g_sym_unavailable_warned;

static unsigned int vanilla_access(unsigned int access)
{
	return access & ~(NPRDMA_MR_SYMRDMA | SYMRDMA_ACCESS_WREG |
			  SYMRDMA_ACCESS_BOUND_MKEY);
}

static int npr_managed_iova(void)
{
	return symrdma_open_locked() == 0 &&
	       symrdma_registration_command(sym_fd) == SYMRDMA_IOC_REG_BOUND_MR;
}

static void *npr_alloc_version_buf(size_t version_bytes)
{
	const size_t align = 2u * 1024u * 1024u;

	if (version_bytes < align)
		return mmap(NULL, version_bytes, PROT_READ | PROT_WRITE,
			    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

	/*
	 * Align large version buffers (>= 2 MiB, i.e. data MRs >= 2 GiB) so
	 * ((uintptr_t)vbuf & (2 MiB - 1)) == SYMRDMA_VERSION_IOVA.  This lets
	 * the kernel's 2 MiB-congruent DMA window match the bound MKey iova,
	 * enabling 2 MiB superpage MTTs in mlx5_ib for huge MRs.
	 */
	size_t raw_len = version_bytes + align;
	void *raw = mmap(NULL, raw_len, PROT_READ | PROT_WRITE,
			 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (raw == MAP_FAILED)
		return MAP_FAILED;
	uintptr_t r = (uintptr_t)raw;
	uintptr_t want = ((r + (align - 1)) & ~(uintptr_t)(align - 1)) +
			 SYMRDMA_VERSION_IOVA;
	if (want < r)
		want += align;
	if (want + version_bytes > r + raw_len) {
		munmap(raw, raw_len);
		return mmap(NULL, version_bytes, PROT_READ | PROT_WRITE,
			    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	}
	if (want > r)
		munmap(raw, want - r);
	uintptr_t tail = want + version_bytes;
	if (tail < r + raw_len)
		munmap((void *)tail, (r + raw_len) - tail);
	return (void *)want;
}

static int symrdma_reg_mr(struct mr_entry *e, struct ibv_pd *pd)
{
	struct symrdma_ioc_reg_mr region = {
		.va_start = e->va_start,
		.len = e->len,
	};
	struct symrdma_ioc_reg_mr vregion;
	struct symrdma_ioc_set_version_page bind;
	unsigned long pages, version_pages;
	size_t version_bytes;
	int remote_rw = !!(e->app_access & (IBV_ACCESS_REMOTE_READ | IBV_ACCESS_REMOTE_WRITE));
	void *vbuf;
	struct mr_entry *peer;

	pthread_mutex_lock(&lock);
	for (peer = mr_list; peer; peer = peer->next) {
		if (peer->va_start != e->va_start || peer->len != e->len ||
		    peer->mr_id < 0 || peer->pd_identity != pd ||
		    peer->retired || peer->closing || peer->orphaned)
			continue;
		if (!peer->version_buf) {
			pthread_mutex_unlock(&lock);
			errno = EBUSY;
			return -1;
		}
		e->mr_id = peer->mr_id;
		e->ioctl_shared = 1;
		e->version_buf = peer->version_buf;
		e->version_len = peer->version_len;
		e->version_mr_id = peer->version_mr_id;
		n_registered++;
		pthread_mutex_unlock(&lock);
		if (remote_rw && e->version_mr_id < 0) {
			vregion = (struct symrdma_ioc_reg_mr) {
				.va_start = (uintptr_t)e->version_buf,
				.len = e->version_len,
			};
			if (ioctl(sym_fd, SYMRDMA_IOC_REG_BOUND_MR, &vregion))
				return -1;
			pthread_mutex_lock(&lock);
			for (struct mr_entry *x = mr_list; x; x = x->next)
				if (x->mr_id == e->mr_id && x->version_mr_id < 0)
					x->version_mr_id = vregion.mr_id;
			e->version_mr_id = vregion.mr_id;
			pthread_mutex_unlock(&lock);
		}
		return 0;
	}
	pthread_mutex_unlock(&lock);

	if (ioctl(sym_fd, SYMRDMA_IOC_REG_BOUND_MR, &region))
		return -1;
	e->mr_id = region.mr_id;
	n_registered++;

	pages = e->npages;
	version_pages = symrdma_vt_pages(pages);
	version_bytes = version_pages * SYMRDMA_PAGE_SIZE;
	vbuf = npr_alloc_version_buf(version_bytes);
	if (vbuf == MAP_FAILED)
		return -1;
	e->version_buf = vbuf;
	e->version_len = version_bytes;
	/* SET_VERSION_PAGE pins base pages and rejects compound pages. */
	if (madvise(vbuf, version_bytes, MADV_NOHUGEPAGE) || mlock(vbuf, version_bytes))
		return -1;
	memset(vbuf, 0, version_bytes);
	if (remote_rw) {
		vregion = (struct symrdma_ioc_reg_mr) {
			.va_start = (uintptr_t)vbuf,
			.len = version_bytes,
		};
		if (ioctl(sym_fd, SYMRDMA_IOC_REG_BOUND_MR, &vregion))
			return -1;
		e->version_mr_id = vregion.mr_id;
	}
	bind = (struct symrdma_ioc_set_version_page) {
		.mr_id = e->mr_id,
		.version_va = (uintptr_t)vbuf,
		.version_len = version_pages,
	};
	return ioctl(sym_fd, SYMRDMA_IOC_SET_VERSION_PAGE, &bind);
}

static int npr_mr_create_data_views(struct mr_entry *e, struct ibv_pd *pd,
				    int access)
{
 int local_write = !!(access & IBV_ACCESS_LOCAL_WRITE);
 int remote_rw = !!(access & (IBV_ACCESS_REMOTE_READ | IBV_ACCESS_REMOTE_WRITE));
 e->write_key = (access & IBV_ACCESS_REMOTE_WRITE) ? e->provider_rkey : 0;
 if (remote_rw && e->version_buf) {
  e->version_ibv_mr = g_real_reg_mr_iova2(pd, e->version_buf, e->version_len,
      SYMRDMA_VERSION_IOVA, IBV_ACCESS_REMOTE_READ |
      NPRDMA_MR_SYMRDMA | SYMRDMA_ACCESS_BOUND_MKEY);
  if (!e->version_ibv_mr) return -1;
 }
 if (local_write && remote_rw) {
  e->read_ibv_mr = g_real_reg_mr_iova2(pd, (void *)e->va_start, e->len,
      e->va_start, IBV_ACCESS_REMOTE_READ |
      NPRDMA_MR_SYMRDMA | SYMRDMA_ACCESS_BOUND_MKEY);
  if (!e->read_ibv_mr) return -1;
 }
 return 0;
}

static int npr_auto_export(struct mr_entry *e, struct ibv_pd *pd,
                            struct ibv_context *ctx, int access)
{
 struct sir_export exp = {0};
 if (!(access & (IBV_ACCESS_REMOTE_READ | IBV_ACCESS_REMOTE_WRITE | IBV_ACCESS_REMOTE_ATOMIC)))
  return 0;
 sir_init(ctx, pd, NULL, sym_fd);
 exp.app_rkey = e->app_rkey;
 exp.app_access = access & (IBV_ACCESS_REMOTE_READ | IBV_ACCESS_REMOTE_WRITE | IBV_ACCESS_REMOTE_ATOMIC);
 exp.data_rkey = e->read_ibv_mr ? e->read_ibv_mr->rkey : e->provider_rkey;
 exp.write_rkey = e->write_key;
 exp.addr = e->va_start; exp.len = e->len; exp.mr_id = e->mr_id;

 exp.v_rkey = e->version_ibv_mr ? e->version_ibv_mr->rkey : 0;
 exp.v_addr = (uint64_t)(uintptr_t)e->version_buf;
 /* The owner executes reverse DMA on the service QP, whose PD need not
  * equal this application's PD. Local DMA needs the matching service lkey. */
 if(npr_mr_carrier_prepare(e,0))return -1;
 if (npr_qp_connection_pd_live(pd)) {
  int rc = npr_prepare_data_views(e);
  if (rc) { errno = rc; return -1; }
 }
 exp.lkey = e->carrier_read_ibv_mr->lkey;
 if(sir_export_add(&exp))return -1;
 e->control_exported=1;return 0;
}

static __thread int in_reg_mr;

enum npr_reject_kind {
	NPR_REJECT_ODP,
	NPR_REJECT_DMABUF,
	NPR_REJECT_REREG,
};
static int g_reject_dmabuf;
static int g_reject_rereg;
static int g_reject_odp;

static void npr_intercept_reject(int *warned, enum npr_reject_kind kind)
{
	if (*warned)
		return;
	*warned = 1;
	switch (kind) {
	case NPR_REJECT_ODP:
		fprintf(stderr,
			"[nprdma] adopt domain all does not support ODP MR (IBV_ACCESS_ON_DEMAND) — rejected (EOPNOTSUPP)\n");
		break;
	case NPR_REJECT_DMABUF:
		fprintf(stderr,
			"[nprdma] adopt domain all does not support dmabuf MR (ibv_reg_dmabuf_mr) — rejected (EOPNOTSUPP)\n");
		break;
	case NPR_REJECT_REREG:
		fprintf(stderr,
			"[nprdma] adopt domain all does not support MR rereg (ibv_rereg_mr) — rejected (EOPNOTSUPP)\n");
		break;
	}
}

/* Every raw provider registration, including private views and window pools,
 * preserves provider flags but excludes recursive external-MR adoption. */
struct ibv_mr *npr_provider_reg_mr_iova2(struct ibv_pd *pd,void *addr,size_t length,uint64_t iova,unsigned access)
{
 static struct ibv_mr *(*raw)(struct ibv_pd *,void *,size_t,uint64_t,unsigned);
 if(!raw)raw=dlvsym(RTLD_NEXT,"ibv_reg_mr_iova2","IBVERBS_1.8");
 if(!raw){errno=ENOSYS;return NULL;}
 in_mr_provider++;struct ibv_mr *mr=raw(pd,addr,length,iova,access);int saved=errno;in_mr_provider--;errno=saved;return mr;
}
static struct ibv_mr *npr_reg_mr_common_impl(struct ibv_pd *,void *,size_t,uint64_t,unsigned,int);
static struct ibv_mr *npr_reg_mr_common(struct ibv_pd *pd,void *addr,size_t length,uint64_t iova,unsigned access,int via_iova)
{
 if(in_mr_provider||in_reg_mr)return npr_provider_reg_mr_iova2(pd,addr,length,iova,access);
 npr_progress_lock();
 struct npr_mra_spec spec={.context=pd?pd->context:NULL,.pd=pd,.cpu_base=(uintptr_t)addr,.iova_base=iova,.length=length,.access=vanilla_access(access),.kind=NPR_MRA_CPU_NATIVE,.iova_unverified=!!(access&IBV_ACCESS_ZERO_BASED)};
 struct npr_mra_registration *authority=npr_mra_reserve(&spec);
 if(!authority){npr_progress_unlock();return NULL;}
 struct ibv_mr *mr=npr_reg_mr_common_impl(pd,addr,length,iova,access,via_iova);
 int saved=errno;
 if(mr&&(access&IBV_ACCESS_ON_DEMAND)){
  /* ODP remains the existing native-only non-target surface. It cannot
   * supply CPU authority for a later internal bridge. */
  npr_mra_abort(authority);
 }else if(mr){
  struct mr_entry *adopted=NULL;
  pthread_mutex_lock(&lock);
  for(struct mr_entry *e=mr_list;e;e=e->next)if(e->ibv_mr==mr){adopted=e;break;}
  pthread_mutex_unlock(&lock);
  if(adopted)npr_mra_reservation_adopted(authority,adopted);
  npr_mra_commit(authority,mr,mr->lkey,mr->rkey);
 }else npr_mra_abort(authority);
 npr_progress_unlock();errno=saved;return mr;
}
static struct ibv_mr *npr_reg_mr_common_impl(struct ibv_pd *pd, void *addr,
					size_t length, uint64_t iova,
					unsigned int access, int via_iova)
{
	static struct ibv_mr *(*real_fn)(struct ibv_pd *, void *, size_t,
					 uint64_t, unsigned int);
	struct ibv_mr *mr;
	struct mr_entry *e;
	int rc, saved;
	unsigned int eff;

	if (!real_fn) {
		real_fn = dlvsym(RTLD_NEXT, "ibv_reg_mr_iova2", "IBVERBS_1.8");
		g_real_reg_mr_iova2 = npr_provider_reg_mr_iova2;
	}
	if (!real_fn)
		return NULL;

	if (in_reg_mr)
		return npr_provider_reg_mr_iova2(pd,addr,length,iova,access);

	if (intercept_invalid()) {
		intercept_reject_value();
		errno = EOPNOTSUPP;
		return NULL;
	}

	if (intercept_policy() == NPRDMA_INTERCEPT_FLAG &&
	    !(access & NPRDMA_MR_SYMRDMA)) {
		if (debug_on())
			fprintf(stderr,
				"[nprdma] adopt domain flag pass-through MR %p:%zu (no NPRDMA_MR_SYMRDMA bit)\n",
				addr, length);
		return npr_provider_reg_mr_iova2(pd,addr,length,iova,vanilla_access(access));
	}

	if (!npr_managed_iova()) {
		if (!g_sym_unavailable_warned) {
			g_sym_unavailable_warned = 1;
			fprintf(stderr, "[nprdma] SymRDMA MR requires managed IOVA; verify the loaded driver configuration\n");
		}
		errno = EOPNOTSUPP;
		return NULL;
	}

	unsigned int unsupported = IBV_ACCESS_ON_DEMAND | IBV_ACCESS_ZERO_BASED | IBV_ACCESS_MW_BIND;
	int local_write = !!(access & IBV_ACCESS_LOCAL_WRITE);
	int split_read = local_write && (access & IBV_ACCESS_REMOTE_READ);
	if ((access & (IBV_ACCESS_REMOTE_WRITE | IBV_ACCESS_REMOTE_ATOMIC)) && !local_write) {
		errno = EINVAL;
		return NULL;
	}
	if ((access & unsupported) || !length ||
	    iova != (uintptr_t)addr) {
		if (access & IBV_ACCESS_ON_DEMAND &&
		    intercept_policy() == NPRDMA_INTERCEPT_ALL)
			npr_intercept_reject(&g_reject_odp, NPR_REJECT_ODP);
		errno = EOPNOTSUPP;
		return NULL;
	}
	rc = npr_progress_start(npr_application_pump);
	if (rc) {
		errno = rc;
		return NULL;
	}

	e = calloc(1, sizeof(*e));
	if (!e)
		return NULL;
	e->pd_identity = pd;
	e->context_identity = pd->context;
	e->app_access = access;
	e->va_start = (uintptr_t)addr;
	e->va_page_base = e->va_start & ~(uintptr_t)(SYMRDMA_PAGE_SIZE - 1);
	e->len = length;
	e->npages = (unsigned long)(((e->va_start - e->va_page_base) + length +
				     SYMRDMA_PAGE_SIZE - 1) /
				    SYMRDMA_PAGE_SIZE);
	e->mr_id = -1;
	e->version_mr_id = -1;

	if (symrdma_reg_mr(e, pd))
		goto fail_unpublished;

	eff = (vanilla_access(access) & ~IBV_ACCESS_REMOTE_ATOMIC) | NPRDMA_MR_SYMRDMA | SYMRDMA_ACCESS_BOUND_MKEY;
	if (split_read)
		eff &= ~IBV_ACCESS_REMOTE_READ;
	if (access & (IBV_ACCESS_LOCAL_WRITE | IBV_ACCESS_REMOTE_WRITE))
		eff |= SYMRDMA_ACCESS_WREG;
	in_reg_mr = 1;
	mr = npr_provider_reg_mr_iova2(pd, addr, length, iova, eff);
	in_reg_mr = 0;
	if (!mr)
		goto fail_unpublished;
	e->ibv_mr = mr;
	e->facade_identity = mr;
	e->app_lkey = mr->lkey;
	e->app_rkey = e->provider_rkey = mr->rkey;

	pthread_mutex_lock(&lock);
	e->next = mr_list;
	mr_list = e;
	mr_lkey_cache_invalidate(e->app_lkey);
	pthread_mutex_unlock(&lock);
	if (debug_on())
		fprintf(stderr, "[nprdma] reg_mr(%p, %zu, via_iova=%d) → SymRDMA mr_id=%d (now %d)\n",
			addr, length, via_iova, e->mr_id, n_registered);

	if (npr_fault_arm_requested() && npr_fault_arm(e->mr_id, (uintptr_t)addr, length))
		fprintf(stderr, "[nprdma] fault-arm requested but not applied (mr=%d)\n", e->mr_id);

	if (npr_mr_create_data_views(e, pd, access))
		goto fail_facade;
	if (split_read) {
		/* The user lkey remains local-write capable in the write aperture.
		 * Reuse the single read view as the public rkey in the read aperture. */
		mr->rkey = e->app_rkey = e->read_ibv_mr->rkey;
	}
	rc = creg_local_mr_publish((uintptr_t)addr, length, e->app_rkey);
	e->registry_published = !rc;
	if (rc) {
		fprintf(stderr, "[nprdma] local MR registry publish failed (va=%p len=%zu)\n",
			addr, length);
		errno = -rc;
		goto fail_facade;
	}
 rc = npr_none_version_reserve_mr(pd, length);
 if (rc) { errno = rc; goto fail_facade; }
	if (npr_auto_export(e, pd, pd->context, access))
		goto fail_facade;
	return mr;

fail_facade:
	saved = errno ? errno : ENOMEM;
	/* PD teardown can retry a rollback that has no application handle. */
	e->orphaned = 1;
	ibv_dereg_mr(mr);
	errno = saved;
	return NULL;

fail_unpublished:
	saved = errno ? errno : EIO;
	if (e->mr_id >= 0) {
		pthread_mutex_lock(&lock);
		mr_retire_pending = true;
		e->retired = 1;
		e->next = mr_list;
		mr_list = e;
		pthread_mutex_unlock(&lock);
		npr_mr_retire_progress();
	} else {
		free(e);
	}
	errno = saved;
	return NULL;
}

struct ibv_mr *ibv_reg_mr_iova2(struct ibv_pd *pd, void *addr, size_t length,
				uint64_t iova, unsigned int access)
{
	return npr_reg_mr_common(pd, addr, length, iova, access, 1);
}

struct ibv_mr *ibv_reg_mr_iova(struct ibv_pd *pd,void *addr,size_t length,uint64_t iova,int access)
{return npr_reg_mr_common(pd,addr,length,iova,(unsigned)access,1);}

struct ibv_mr *ibv_reg_mr(struct ibv_pd *pd, void *addr, size_t length,
			  int access)
{
	return npr_reg_mr_common(pd, addr, length, (uint64_t)(uintptr_t)addr,
				 (unsigned int)access, 0);
}

struct ibv_mr *ibv_reg_dmabuf_mr(struct ibv_pd *pd, uint64_t offset,
				 size_t length, uint64_t iova, int fd,
				 int access)
{
	static struct ibv_mr *(*real_fn)(struct ibv_pd *, uint64_t, size_t,
					 uint64_t, int, int);

	if (!real_fn)
		real_fn = dlvsym(RTLD_NEXT, "ibv_reg_dmabuf_mr",
				 "IBVERBS_1.12");
	if (!real_fn) {
		errno = ENOSYS;
		return NULL;
	}
	if (intercept_invalid()) {
		intercept_reject_value();
		errno = EOPNOTSUPP;
		return NULL;
	}
	if (intercept_policy() == NPRDMA_INTERCEPT_ALL) {
		npr_intercept_reject(&g_reject_dmabuf, NPR_REJECT_DMABUF);
		errno = EOPNOTSUPP;
		return NULL;
	}
	return real_fn(pd, offset, length, iova, fd, access);
}

static int ibv_rereg_mr_impl(struct ibv_mr *,int,struct ibv_pd *,void *,size_t,int);
int ibv_rereg_mr(struct ibv_mr *mr,int flags,struct ibv_pd *pd,void *addr,size_t length,int access)
{
 if(in_mr_provider)return ibv_rereg_mr_impl(mr,flags,pd,addr,length,access);
 npr_progress_lock();int rc=ibv_rereg_mr_impl(mr,flags,pd,addr,length,access);int saved=errno;npr_progress_unlock();errno=saved;return rc;
}
static int ibv_rereg_mr_impl(struct ibv_mr *mr,int flags,struct ibv_pd *pd,void *addr,size_t length,int access)
{
 static int (*raw)(struct ibv_mr *,int,struct ibv_pd *,void *,size_t,int);
 if(!raw)raw=dlvsym(RTLD_NEXT,"ibv_rereg_mr","IBVERBS_1.1");
 if(!raw){errno=ENOSYS;return IBV_REREG_MR_ERR_INPUT;}
 if(in_mr_provider)return raw(mr,flags,pd,addr,length,access);
 if(intercept_invalid()){intercept_reject_value();errno=EOPNOTSUPP;return IBV_REREG_MR_ERR_INPUT;}
 struct npr_mra_spec proposed;
 int known=npr_mra_describe(mr,&proposed);
 if(intercept_policy()==NPRDMA_INTERCEPT_ALL||(!known&&proposed.kind==NPR_MRA_CPU_ADOPTED)){
  npr_intercept_reject(&g_reject_rereg,NPR_REJECT_REREG);errno=EOPNOTSUPP;return IBV_REREG_MR_ERR_INPUT;
 }
 if(known&&known!=ENOENT){errno=known;return IBV_REREG_MR_ERR_INPUT;}
 struct npr_mra_mutation t;
 if(!known){
  if(flags&IBV_REREG_MR_CHANGE_PD){if(!pd){errno=EINVAL;return IBV_REREG_MR_ERR_INPUT;}proposed.pd=pd;proposed.context=pd->context;}
  if(flags&IBV_REREG_MR_CHANGE_ACCESS)proposed.access=(unsigned)access;
  if(flags&IBV_REREG_MR_CHANGE_TRANSLATION){
   /* mlx5 rereg passes the new CPU address as hca_va. Do not infer an old
    * explicit IOVA from mr->addr or guess ZERO_BASED hardware semantics. */
   proposed.cpu_base=(uintptr_t)addr;proposed.length=length;proposed.iova_base=(uintptr_t)addr;
   proposed.iova_unverified=!!(proposed.access&IBV_ACCESS_ZERO_BASED);
  }else if(proposed.access&IBV_ACCESS_ZERO_BASED)proposed.iova_unverified=1;
  if(npr_mra_rereg_begin(mr,&proposed,&t))return IBV_REREG_MR_ERR_INPUT;
 }
 in_mr_provider++;int rc=raw(mr,flags,pd,addr,length,access),saved=errno;in_mr_provider--;
 if(!known)npr_mra_rereg_finish(&t,rc,(rc==0||rc==IBV_REREG_MR_ERR_DO_FORK_OLD)?mr->lkey:0,(rc==0||rc==IBV_REREG_MR_ERR_DO_FORK_OLD)?mr->rkey:0);
 errno=saved;return rc;
}

static int npr_release_owned_views(struct mr_entry *e)
{
 int (*dereg)(struct ibv_mr *) = dlvsym(RTLD_NEXT, "ibv_dereg_mr", "IBVERBS_1.1");
 struct ibv_mr **views[] = { &e->carrier_read_ibv_mr, &e->carrier_write_ibv_mr, &e->owner_read_ibv_mr, &e->owner_write_ibv_mr, &e->read_ibv_mr, &e->version_ibv_mr };
 unsigned i;
 pthread_mutex_lock(&lock);
 if (!e->ioctl_shared) {
  struct mr_entry *x;
  for (x = mr_list; x; x = x->next) {
   if (x != e && x->ioctl_shared && x->mr_id == e->mr_id) {
    x->ioctl_shared = 0;
    e->ioctl_shared = 1;
    break;
   }
  }
 }
 pthread_mutex_unlock(&lock);
 if (!dereg) return ENOSYS;
 for (i = 0; i < sizeof(views) / sizeof(views[0]); i++) {
  if (*views[i]) {
   int rc = dereg(*views[i]);
   if (rc) return rc;
   *views[i] = NULL;
  }
 }
 return 0;
}

static int npr_mr_is_closing(const struct ibv_mr *mr)
{
 for(struct mr_entry *e=mr_list;e;e=e->next)if(!e->retired&&e->ibv_mr==mr)return e->closing;
 return 0;
}
static int npr_mr_revoke_exports(struct mr_entry *e)
{
 if(!e->control_exported)return 0;
 if(!e->closing){
  int rc=creg_mr_close(e->app_rkey,e->va_start,e->len,&e->retirement);
  if(rc)return -rc;
  pthread_mutex_lock(&lock);e->closing=1;mr_lkey_cache_invalidate(e->app_lkey);
  pthread_mutex_unlock(&lock);
 }
 unsigned depth=npr_progress_wait_begin();
 int rc=-creg_mr_drain(&e->retirement,CONTROL_DRAIN_TIMEOUT_MS);
 npr_progress_wait_end(depth);
 if(!rc){
  struct ibv_mr **views[]={&e->read_ibv_mr,&e->version_ibv_mr};
  for(unsigned i=0;i<sizeof(views)/sizeof(views[0]);i++)if(*views[i]){
   rc=npr_provider_dereg_mr(*views[i]);
   if(rc)break;
   *views[i]=NULL;e->export_revoked=1;
  }
 }
 if(rc&&!e->export_revoked){
  if(!creg_mr_reopen(&e->retirement)){
   pthread_mutex_lock(&lock);
   e->closing=0;
   mr_lkey_cache_invalidate(e->app_lkey);
   pthread_mutex_unlock(&lock);
   memset(&e->retirement,0,sizeof(e->retirement));
  }
 }
 return rc;
}

static int ibv_dereg_mr_impl(struct ibv_mr *mr);
int npr_provider_dereg_mr(struct ibv_mr *mr)
{
 static int (*raw)(struct ibv_mr *);
 if(!raw)raw=dlvsym(RTLD_NEXT,"ibv_dereg_mr","IBVERBS_1.1");
 if(!raw){errno=ENOSYS;return -1;}
 in_mr_provider++;int rc=raw(mr),saved=errno;in_mr_provider--;errno=saved;return rc;
}
int ibv_dereg_mr(struct ibv_mr *mr)
{
 if(in_mr_provider)return npr_provider_dereg_mr(mr);
 npr_progress_lock();
 struct npr_mra_capture guard={0};struct npr_mra_spec spec={0};
 int borrowed=npr_mra_borrow_handle(mr,&guard,&spec);
 if(borrowed&&borrowed!=ENOENT&&borrowed!=EBUSY){npr_progress_unlock();errno=borrowed;return borrowed;}
 if(!borrowed)(void)npr_rdv_control_drain_pd(spec.context,spec.pd);
 struct npr_mra_mutation t;
 int tracked=!borrowed?npr_mra_dereg_begin_borrowed(mr,&guard,&t):npr_mra_dereg_begin(mr,&t);
 if(tracked&&tracked!=ENOENT){npr_mra_release(&guard);npr_progress_unlock();errno=tracked;return tracked;}
 int rc=ibv_dereg_mr_impl(mr),saved=errno;
 if(!tracked)npr_mra_dereg_finish_closing(&t,rc,rc&&npr_mr_is_closing(mr));
 npr_mra_release(&guard);
 npr_progress_unlock();npr_progress_wake();errno=saved;return rc;
}
/* Retired entries stay in the stable storage list, but never in live lookup.
 * Reclamation is nonblocking: each physical failure leaves the exact owner for
 * the next pump. The public facade is already gone and must never be retried. */
void npr_mr_retire_progress(void)
{
 struct mr_entry **pp=&mr_list,*e;
 if(!mr_retire_pending)return;
 /* A provider callback may yield and publish another retired registration. */
 mr_retire_pending=false;
 while((e=*pp)){
  if(!e->retired||e->retire_registry_failed||e->order_refs||e->sr_refs||npr_mra_adopted_busy(e)){pp=&e->next;continue;}
  if((e->retirement.local_id||e->retirement.export_id)&&
     creg_mr_reclaim(&e->retirement)){pp=&e->next;continue;}
  if(npr_release_owned_views(e)){pp=&e->next;continue;}
  if(!e->ioctl_shared){
   if(e->mr_id>=0){
    if(sym_fd<0||ioctl(sym_fd,SYMRDMA_IOC_DEREG_MR,e->mr_id)){pp=&e->next;continue;}
    e->mr_id=-1;
   }
   if(e->version_mr_id>=0){
    if(sym_fd<0||ioctl(sym_fd,SYMRDMA_IOC_DEREG_MR,e->version_mr_id)){pp=&e->next;continue;}
    e->version_mr_id=-1;
   }
   if(e->version_buf){
    if(munmap(e->version_buf,e->version_len)){pp=&e->next;continue;}
    e->version_buf=NULL;
   }
  }
  pthread_mutex_lock(&lock);
  *pp=e->next;if(g_memo_lkey==e)g_memo_lkey=NULL;n_registered--;free(e);
  pthread_mutex_unlock(&lock);
 }
 bool pending = false;
 /* Retry physical failures even with no CQ, app poll or other work left. */
 for(e=mr_list;e&&!pending;e=e->next)
  pending = e->retired;
 mr_retire_pending |= pending;
 if(mr_retire_pending){
  struct timespec now;clock_gettime(CLOCK_MONOTONIC,&now);
  npr_progress_deadline((uint64_t)now.tv_sec*1000000000ull+now.tv_nsec+10000000ull);
 }
}
int npr_mr_retired_busy(void *identity,int pd)
{
 for(struct mr_entry *e=mr_list;e;e=e->next)
  if((e->retired||e->closing)&&(pd?(void*)e->pd_identity:(void*)e->context_identity)==identity)return 1;
 return 0;
}
struct ibv_mr *npr_mr_next_orphan_for_pd(struct ibv_pd *pd)
{
 struct ibv_mr *orphan = NULL;
 pthread_mutex_lock(&lock);
 for (struct mr_entry *e = mr_list; e; e = e->next) {
  if (!e->retired && e->orphaned && e->pd_identity == pd) {
   orphan = e->ibv_mr;
   break;
  }
 }
 pthread_mutex_unlock(&lock);
 return orphan;
}
void npr_mr_forget_context(struct ibv_context *ctx)
{
 /* Invalid close-with-live-MRs must not make old key identities visible to a
  * reused provider context. Metadata is quarantined, not provider-deregistered
  * through the already closed device. Normal valid close finds no entries. */
 pthread_mutex_lock(&lock);
 { struct mr_entry **m=&mr_list,*e;
  while((e=*m)) {
   if(e->context_identity==ctx) {*m=e->next;e->next=NULL;}
   else m=&e->next;
  }
 }
 g_memo_lkey=NULL;
 memset(mr_lkey_present,0,sizeof(mr_lkey_present));
 memset(mr_lkey_slots,0,sizeof(mr_lkey_slots));
 pthread_mutex_unlock(&lock);
}
static int ibv_dereg_mr_impl(struct ibv_mr *mr)
{
 struct mr_entry *e=NULL;
 pthread_mutex_lock(&lock);
 for(e=mr_list;e;e=e->next)if(!e->retired&&e->ibv_mr==mr)break;
 pthread_mutex_unlock(&lock);
 int rc=e?npr_progress_start(npr_application_pump):0;
 if(rc){errno=rc;return rc;}
 rc=e?npr_mr_revoke_exports(e):0;
 if(rc){if(rc>0)errno=rc;return rc;}
 /* Once an export key was revoked, a later provider failure remains CLOSING.
  * The still-valid facade is retried last; no freed handle is ever retried. */
 if(e)mr->rkey=e->provider_rkey;
 rc=npr_provider_dereg_mr(mr);int saved=errno;
 if(rc && e)mr->rkey=e->app_rkey;
 if(!rc&&e){
  pthread_mutex_lock(&lock);mr_retire_pending=true;e->ibv_mr=NULL;e->retired=1;
  mr_lkey_cache_invalidate(e->app_lkey);
  pthread_mutex_unlock(&lock);
  if(!e->closing&&e->registry_published)e->retire_registry_failed=!!creg_mr_close(e->app_rkey,e->va_start,e->len,&e->retirement);
  npr_mr_retire_progress();
 }
 errno=saved;return rc;
}

/* The pre-check's local SGE judge. The peer owns remote-target judgement;
 * numeric keys and virtual addresses cannot identify its memory here. The
 * version-table parity of every page of the face's window (read judge, not
 * residency, not a hint). A face found absent is pinned (promote + hold) and the
 * hold goes to the op's holder; *absent is set so the caller routes the op away
 * from the optimistic emit. The window's size is not a silent cap: the table is
 * scanned in bounded chunks across the whole window, and a face whose table
 * exists but cannot be read is -1 (never "judged clean").
 *
 * A face that belongs to no adopted MR (no mr_entry, or an entry without a
 * version table) is not judged at all: the sentinel mechanism does not apply to
 * it, so there is nothing to claim - that is the only skip, and it is stated as
 * "not ours". */
static void npr_precheck_fail_trace(const char *stage,const char *face,
 const struct mr_entry *m,uint64_t va,uint64_t len,unsigned long page)
{
 static unsigned logs;
 int saved=errno;
 if(debug_on()&&logs++<32) fprintf(stderr,
  "[nprdma] precheck failure stage=%s face=%s va=0x%llx len=%llu page=%lu mr_start=0x%llx mr_len=%llu errno=%d (bounded32)\n",
  stage,face,(unsigned long long)va,(unsigned long long)len,page,
  (unsigned long long)(m?m->va_start:0),(unsigned long long)(m?m->len:0),saved);
 errno=saved;
}
static int npr_precheck_face(const struct mr_entry *m, uint64_t va, uint64_t len,
			     const char *face, const struct npr_preholder *h,
			     int *absent)
{
	uint32_t v[NPR_PRECHECK_CHUNK_PAGES];
	unsigned long np_all, i;

	if (!m || !m->version_buf)
		return 0;
	np_all = (va % SYMRDMA_PAGE_SIZE + len + SYMRDMA_PAGE_SIZE - 1) /
		 SYMRDMA_PAGE_SIZE;
	if (!np_all)
		return 0;
	for (i = 0; i < np_all; i += NPR_PRECHECK_CHUNK_PAGES) {
		unsigned long np = np_all - i;
		unsigned long k;

		if (np > NPR_PRECHECK_CHUNK_PAGES)
			np = NPR_PRECHECK_CHUNK_PAGES;
		if (npr_version_read_mr(m, va + i * SYMRDMA_PAGE_SIZE, v, np)) {
   npr_precheck_fail_trace("version-read",face,m,va,len,i);return -1;
  }
		for (k = 0; k < np; k++) {
			if (v[k] & 1u)
				continue;
			if (debug_on())
				fprintf(stderr,
					"[nprdma] precheck %s m=%p va=0x%llx len=%llu page=%lu absent - pin\n",
					face, (void *)m, (unsigned long long)va,
					(unsigned long long)len, i + k);
            if (h->pin(h->ctx,m,va,len)) {
                npr_precheck_fail_trace("holder-pin",face,m,va,len,i+k);
#if SYMRDMA_STATS
                npr_engine_stat_inc(NPRDMA_ES_PRE_PIN_FAIL);
#endif
                return -1;
            }
#if SYMRDMA_STATS
            npr_engine_stat_inc(NPRDMA_ES_PRE_PIN_TAKEN);
#endif
			*absent = 1;
			return 0;
		}
	}
	return 0;
}

NPRDMA_INTERNAL int npr_precheck(const struct npr_op *op,
				 const struct npr_preholder *h, int *absent, int sg_validated)
{
	const struct mr_entry *m;
	uint64_t va;

	if (!absent || !h || !op || !op->len)
		return -1;
	*absent = 0;
	/* The local buffer the NIC touches through an lkey - a read's
	 * sink, a write's source. Both are where an evicted page is still
	 * sentinel-mapped while the CPU has already faulted it back in, so a
	 * write's payload can quietly be the sentinel magic and a read's sink
	 * can silently drop the incoming DMA unless this face is judged. */
 if(npr_op_is_read(op)||(npr_op_is_write(op)&&!op->inline_)) {
  if(!sg_validated && !npr_sg_valid(op))return -1;
  for(unsigned i=0;i<op->num_sge;i++) {
   if(!op->sge[i].length)continue;
   m=npr_mr_for_op(op,i);va=op->sge[i].addr;
   if(npr_precheck_face(m,va,op->sge[i].length,
       npr_op_is_read(op)?"sink":"src",h,absent))return -1;
  }
 }
 /* Remote keys belong to the peer's namespace. Only the owner/SIR path
  * may judge that target; numeric equality never identifies our own MR. */
	return 0;
}

/* Unified datapath allocates per-QP proof and version pools on demand;
 * no preallocation is required at QP RTR/RTS. */
int npr_qp_data_resources(struct npr_ctx_entry *ce,struct ibv_qp *qp)
{
 (void)ce;
 (void)qp;
 return 0;
}
