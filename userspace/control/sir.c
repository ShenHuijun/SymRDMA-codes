/* SPDX-License-Identifier: GPL-2.0 */

#define _GNU_SOURCE
#include <errno.h>
#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/eventfd.h>
#include "rdv/app_rdv.h"
#include <infiniband/verbs.h>

#include "control/sir.h"
#include "core/log.h"
#include "core/futex.h"
#include "control/reactor.h"
#include "control/runtime.h"
#include "control/app_qp.h"
#include "core/trace.h"

#define SIR_TEST_DEADLINE_MIN_US   10000
#define SIR_TEST_DEADLINE_MAX_US 5000000
#define SIR_TEST_RNR_HOLD_MAX_US 1000000

static pthread_mutex_t g_sir_mu = PTHREAD_MUTEX_INITIALIZER;
static struct ctrl_reactor *g_r;
static struct crt_cfg g_cfg;
static int g_cfg_valid;

static int g_cfg_knob_bad;
static int g_inband_pending;
static int g_peer_addr_valid;
static uint8_t g_peer_is_global;
static uint8_t g_peer_gid[16];
static uint16_t g_peer_lid;
static int g_carrier_pd_used;

/* RDV_METADATA_SERVICE_BEGIN: pure metadata, independent of g_sir_mu and NPR. */
struct sir_rdv_wake_link {
 int fd;
 int capability;
 struct crdv_registry *registry;
 unsigned refs;
 unsigned wake_pending;
 int detached;
};
static pthread_mutex_t g_rdv_meta_mu=PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_rdv_wake_mu=PTHREAD_MUTEX_INITIALIZER;
static struct crdv_registry *g_rdv_registry;
static unsigned g_rdv_users;
static struct sir_rdv_wake_link *g_rdv_active;
static struct sir_rdv_wake_link *g_rdv_runtime_link;
/* A captured link owns its FD until both runtime and callbacks have left.
 * In particular detach cannot close/reuse it underneath an unlocked write. */
static void sir_rdv_link_put(struct sir_rdv_wake_link *l)
{
 int dispose;
 pthread_mutex_lock(&g_rdv_wake_mu);
 dispose=!--l->refs;
 pthread_mutex_unlock(&g_rdv_wake_mu);
 if(dispose){close(l->fd);free(l);}
}
static void sir_rdv_wake(void *unused)
{
 struct sir_rdv_wake_link *l;uint64_t one=1;ssize_t n;
 (void)unused;
 pthread_mutex_lock(&g_rdv_wake_mu);
 l=g_rdv_active;if(l)++l->refs;
 pthread_mutex_unlock(&g_rdv_wake_mu);
 if(!l)return;
 __atomic_store_n(&l->wake_pending,1,__ATOMIC_RELEASE);
 do{n=write(l->fd,&one,sizeof(one));}while(n<0&&errno==EINTR);
 /* EAGAIN means an unread wake is already pending. Never block a producer. */
 sir_rdv_link_put(l);
}
void sir_app_rdv_wake(void *unused)
{sir_rdv_wake(unused);}
int sir_app_rdv_capability(void)
{
 pthread_mutex_lock(&g_rdv_wake_mu);
 int status=g_rdv_active?g_rdv_active->capability:EAGAIN;
 pthread_mutex_unlock(&g_rdv_wake_mu);return status;
}
static void sir_rdv_capability_publish(void *opaque,int status)
{
 struct sir_rdv_wake_link *l=opaque;struct crdv_registry *notify=NULL;
 if(status&&status!=EAGAIN&&status!=EOPNOTSUPP)return;
 pthread_mutex_lock(&g_rdv_wake_mu);
 if(l&&l==g_rdv_active&&l->capability!=status){l->capability=status;notify=l->registry;}
 pthread_mutex_unlock(&g_rdv_wake_mu);
 /* The calling runtime retains its link+registry until joined. No registry
  * lock, wake lock or NPR gate crosses consumer callbacks. */
 if(notify)crdv_registry_notify_apps(notify);
}
static int sir_rdv_registry_get(struct crdv_registry **out)
{
 int rc=0;
 pthread_mutex_lock(&g_rdv_meta_mu);
 if(!g_rdv_registry){
  struct crdv_registry_config cfg={.wake_actor=sir_rdv_wake};
  rc=crdv_registry_new(&cfg,&g_rdv_registry);
 }
 if(!rc){++g_rdv_users;*out=g_rdv_registry;}
 pthread_mutex_unlock(&g_rdv_meta_mu);
 return rc;
}
static void sir_rdv_registry_put(void)
{
 pthread_mutex_lock(&g_rdv_meta_mu);
 if(g_rdv_users)--g_rdv_users;
 if(!g_rdv_users&&g_rdv_registry&&!crdv_registry_free(g_rdv_registry))
  g_rdv_registry=NULL;
 pthread_mutex_unlock(&g_rdv_meta_mu);
}
int sir_app_rdv_register(const struct crdv_registration_config *cfg,
                         struct crdv_registration **out)
{
 struct crdv_registry *reg;int rc;
 if(!cfg||!out)return EINVAL;
 rc=sir_rdv_registry_get(&reg);if(rc)return rc;
 /* No service lock crosses registry calls/callbacks. */
 rc=crdv_register(reg,cfg,out);
 sir_rdv_registry_put();return rc;
}
int sir_app_rdv_registration_free(struct crdv_registration *registration)
{
 struct crdv_registry *reg;int rc;
 if(!registration)return 0;
 /* The live registration itself prevents registry_free; take an additional
  * service ref before retiring that last producer. */
 rc=sir_rdv_registry_get(&reg);if(rc)return rc;
 (void)reg;rc=crdv_registration_free(registration);
 sir_rdv_registry_put();return rc;
}
static int sir_rdv_runtime_acquire(struct crt_cfg *cfg)
{
 struct sir_rdv_wake_link *l;struct crdv_registry *reg;int rc;
 l=calloc(1,sizeof(*l));if(!l)return ENOMEM;
 l->fd=eventfd(0,EFD_CLOEXEC|EFD_NONBLOCK);
 if(l->fd<0){rc=errno;free(l);return rc;}
 l->refs=1;l->capability=EAGAIN;
 rc=sir_rdv_registry_get(&reg);
 if(rc){close(l->fd);free(l);return rc;}
 pthread_mutex_lock(&g_rdv_wake_mu);
 l->registry=reg;g_rdv_active=l;g_rdv_runtime_link=l;
 pthread_mutex_unlock(&g_rdv_wake_mu);
 cfg->app_rdv_registry=reg;cfg->app_rdv_wake_fd=l->fd;
 cfg->app_rdv_wake_flag=&l->wake_pending;
 cfg->app_rdv_capability_publish=sir_rdv_capability_publish;cfg->app_rdv_service_opaque=l;
 return 0;
}
static void sir_rdv_runtime_detach(void)
{
 pthread_mutex_lock(&g_rdv_wake_mu);
 if(g_rdv_active==g_rdv_runtime_link)g_rdv_active=NULL;
 if(g_rdv_runtime_link)g_rdv_runtime_link->detached=1;
 pthread_mutex_unlock(&g_rdv_wake_mu);
}
static void sir_rdv_runtime_release(struct crt_cfg *cfg)
{
 struct sir_rdv_wake_link *l=g_rdv_runtime_link;
 if(!l)return;
 sir_rdv_runtime_detach();g_rdv_runtime_link=NULL;
 cfg->app_rdv_registry=NULL;cfg->app_rdv_wake_fd=-1;
 cfg->app_rdv_wake_flag=NULL;
 cfg->app_rdv_capability_publish=NULL;cfg->app_rdv_service_opaque=NULL;
 sir_rdv_link_put(l);sir_rdv_registry_put();
}
static void sir_rdv_producers_close(void)
{
 struct crdv_registry *reg;
 pthread_mutex_lock(&g_rdv_meta_mu);
 reg=g_rdv_registry;if(reg)++g_rdv_users;
 pthread_mutex_unlock(&g_rdv_meta_mu);
 if(reg){crdv_registry_close_producers(reg);sir_rdv_registry_put();}
}
/* RDV_METADATA_SERVICE_END */

static int sir_env_int(const char *name, int dflt)
{
	const char *e = getenv(name);

	return e && e[0] ? atoi(e) : dflt;
}

static void sir_cfg_capture(struct ibv_context *ctx, struct ibv_pd *pd,
			    const char *key, int sym_fd)
{
	(void)key;
	memset(&g_cfg, 0, sizeof(g_cfg));
	g_cfg.ctx = ctx;
	g_cfg.pd = pd;
	g_cfg.sym_fd = sym_fd;
	g_cfg.rdv_kind = CRDV_INBAND;
	g_cfg.sgid_index = 0;
	g_cfg.app_post = 1;
	{
		int v = sir_env_int("SYMRDMA_SIR_INLINE_MAX", SIR_INLINE_MAX);

		if (v < 0)
			v = 0;
		if (v > (int)SIR_INLINE_LIMIT)
			v = (int)SIR_INLINE_LIMIT;
		g_cfg.inline_max = v;
	}
#if SYMRDMA_DEBUG
	{
		const char *p = getenv("SYMRDMA_CTRL_RESOURCE_DEBUG");

		g_cfg.poison_debug = p && p[0] && p[0] != '0';
	}
#endif

#if SYMRDMA_TEST_INJECT
	{
		const char *p = getenv("SYMRDMA_CTRL_TEST_DEADLINE_US");
		int v = (p && p[0]) ? atoi(p) : 0;

		if (v) {
			int c = v;

			if (c < SIR_TEST_DEADLINE_MIN_US)
				c = SIR_TEST_DEADLINE_MIN_US;
			if (c > SIR_TEST_DEADLINE_MAX_US)
				c = SIR_TEST_DEADLINE_MAX_US;
			g_cfg.test_deadline_us = (uint32_t)c;
			crt_log("test injection: deadline_us=%u clamp=%d "
				 "(test/diagnostic only, production default 5s)",
				 g_cfg.test_deadline_us, c != v);
		}
	}

	{
		const char *p = getenv("SYMRDMA_CTRL_TEST_RD_ATOM_CAP");
		int v = (p && p[0]) ? atoi(p) : 0;

		if (v) {
			if (v < 1 || v > (int)CONTROL_REVERSE_WINDOW_MAX) {
				crt_log("invalid test injection: rd_atom_cap=%d out of range "
					 "[1,%u] -- fail-closed (refusing to start)",
					 v, CONTROL_REVERSE_WINDOW_MAX);
				g_cfg_knob_bad = 1;
			} else {
				g_cfg.test_rd_atom_cap = (uint8_t)v;
				crt_log("test injection: rd_atom_cap=%d "
					 "(test/diagnostic only, production default 0)",
					 g_cfg.test_rd_atom_cap);
			}
		}
	}

	{
		const char *p = getenv("SYMRDMA_CTRL_TEST_RNR_HOLD_US");
		int v = (p && p[0]) ? atoi(p) : 0;

		if (v) {
			int c = v;

			if (c < 0)
				c = 0;
			if (c > SIR_TEST_RNR_HOLD_MAX_US)
				c = SIR_TEST_RNR_HOLD_MAX_US;
			g_cfg.test_rnr_hold_us = (uint32_t)c;
			crt_log("test injection: rnr_hold_us=%u clamp=%d "
				 "(test/diagnostic only, production default 0)",
				 g_cfg.test_rnr_hold_us, c != v);
		}
	}
#endif
	g_cfg_valid = 1;
}

/* The application may release a PD after its own children are gone while
 * the shared control service still needs the native PD. Transfer that native
 * handle to one internal owner; the context guard survives failed cleanup. */
static struct ibv_pd *g_service_owned_pd;
static struct ibv_context *g_service_owned_ctx;
static struct ctrans_runtime_guard *g_service_pd_guard;
int sir_take_pd(struct ibv_pd *pd)
{
 int rc=0;
 pthread_mutex_lock(&g_sir_mu);
 struct ibv_context *ctx=g_r?g_r->cfg.ctx:g_cfg.ctx;
 struct ibv_pd *svc_pd=g_r?g_r->cfg.pd:(g_carrier_pd_used?g_cfg.pd:NULL);
 if(svc_pd&&svc_pd==pd&&ctx){
  if(g_service_owned_pd){rc=g_service_owned_pd==pd?1:-EBUSY;}
  else {
   rc=ctrans_runtime_guard_acquire(ctx,pd,&g_service_pd_guard);
   if(!rc){g_service_owned_pd=pd;g_service_owned_ctx=ctx;rc=1;}
  }
 }
 pthread_mutex_unlock(&g_sir_mu);return rc;
}
static int sir_owned_pd_release_locked(void)
{
 if(!g_service_owned_pd)return 0;
 if(g_r)return EBUSY;
 int (*release)(struct ibv_pd *)=dlvsym(RTLD_NEXT,"ibv_dealloc_pd","IBVERBS_1.1");
 if(!release)return ENOSYS;
 struct ibv_pd *pd=g_service_owned_pd;
 int rc=release(pd);if(rc)return rc>0?rc:(errno?errno:EIO);
 if(g_cfg.pd==pd)g_cfg.pd=NULL;
 g_service_owned_pd=NULL;g_service_owned_ctx=NULL;
 ctrans_runtime_guard_release(g_service_pd_guard);g_service_pd_guard=NULL;
 return 0;
}
void sir_pd_closed(const struct ibv_pd *pd)
{
 pthread_mutex_lock(&g_sir_mu);
 if(g_cfg.pd==pd){
  g_cfg.pd=g_r?g_r->cfg.pd:NULL;
  if(g_r)g_cfg.ctx=g_r->cfg.ctx;
 }
 pthread_mutex_unlock(&g_sir_mu);
}
void sir_context_closed(const struct ibv_context *ctx)
{
 pthread_mutex_lock(&g_sir_mu);
 if(g_cfg.ctx==ctx){g_cfg.ctx=g_r?g_r->cfg.ctx:NULL;g_cfg.pd=g_r?g_r->cfg.pd:NULL;}
 pthread_mutex_unlock(&g_sir_mu);
}

static void sir_inband_cleanup_locked(void)
{
	if (g_r) {
		if (crt_reactor_stop(g_r) == 0 && crt_reactor_free(g_r) == 0) {
			g_r = NULL;
			sir_rdv_runtime_release(&g_cfg);
		}
	}
	g_inband_pending = 0;
	g_peer_addr_valid = 0;
}

int sir_inband_prepare(struct ibv_context *ctx, struct ibv_pd *pd,
		       uint8_t port_num, int sgid_index,
		       struct sir_inband_endpoint *local_out)
{
	int rc;

	(void)port_num;
	if (!ctx || !pd || !local_out)
		return -EINVAL;
	memset(local_out, 0, sizeof(*local_out));
	pthread_mutex_lock(&g_sir_mu);
	if (g_cfg_knob_bad) {
		pthread_mutex_unlock(&g_sir_mu);
		return -EINVAL;
	}
	if (g_r) {
		pthread_mutex_unlock(&g_sir_mu);
		return SIR_INBAND_REUSE;
	}
	if (!g_cfg_valid)
		sir_cfg_capture(ctx, pd, NULL, -1);
	else {
		if (!g_cfg.ctx)
			g_cfg.ctx = ctx;
		if (!g_cfg.pd && g_cfg.ctx == ctx)
			g_cfg.pd = pd;
	}
	if (g_service_owned_pd && g_service_owned_pd != g_cfg.pd) {
		int pd_rc = sir_owned_pd_release_locked();
		if (pd_rc) {
			pthread_mutex_unlock(&g_sir_mu);
			return -pd_rc;
		}
	}
	g_cfg.rdv_kind = CRDV_INBAND;
	g_cfg.sgid_index = sgid_index;
	rc = sir_rdv_runtime_acquire(&g_cfg);
	if (rc) {
		pthread_mutex_unlock(&g_sir_mu);
		return -rc;
	}
	g_r = crt_reactor_new(&g_cfg);
	if (!g_r) {
		sir_rdv_runtime_release(&g_cfg);
		pthread_mutex_unlock(&g_sir_mu);
		return -ENOMEM;
	}
	rc = cbind_actor_attach(g_r);
	if (rc) {
		sir_inband_cleanup_locked();
		pthread_mutex_unlock(&g_sir_mu);
		return rc < 0 ? rc : -rc;
	}
	rc = csess_inband_prepare(g_r);
	if (rc) {
		sir_inband_cleanup_locked();
		pthread_mutex_unlock(&g_sir_mu);
		return rc < 0 ? rc : -rc;
	}
	local_out->sid_share = g_r->rdv.own_sid_share;
	local_out->ctrl_qpn = g_r->rdv.own_qp;
	local_out->atomic_app_qpn = g_r->rdv.own_app_qp;
	local_out->atomic_svc_qpn = g_r->rdv.own_service_qp;
	memcpy(local_out->gid, g_r->rdv.own_gid, sizeof(local_out->gid));
	local_out->gid_valid = (uint8_t)g_r->rdv.own_gid_valid;
	g_inband_pending = 1;
	pthread_mutex_unlock(&g_sir_mu);
	return SIR_INBAND_PRIMARY;
}

int sir_inband_connect(const struct sir_inband_endpoint *peer,
		       uint8_t peer_is_global, const uint8_t peer_gid[16],
		       uint16_t peer_lid)
{
	int rc;

	if (!peer || !peer->ctrl_qpn)
		return -EINVAL;
	pthread_mutex_lock(&g_sir_mu);
	if (!g_r || !g_inband_pending) {
		pthread_mutex_unlock(&g_sir_mu);
		return -EINVAL;
	}
	crdv_set_peer(&g_r->rdv, peer->ctrl_qpn, peer->atomic_app_qpn,
		      peer->atomic_svc_qpn, peer->gid, peer->gid_valid,
		      peer->sid_share);
	rc = csess_inband_connect(g_r);
	if (!rc) {
		g_peer_is_global = peer_is_global ? 1 : 0;
		if (peer_gid)
			memcpy(g_peer_gid, peer_gid, sizeof(g_peer_gid));
		else
			memset(g_peer_gid, 0, sizeof(g_peer_gid));
		g_peer_lid = peer_lid;
		g_peer_addr_valid = 1;
	}
	pthread_mutex_unlock(&g_sir_mu);
	return rc;
}

int sir_inband_start_session(void)
{
	int rc;

	pthread_mutex_lock(&g_sir_mu);
	if (!g_r || !g_inband_pending) {
		pthread_mutex_unlock(&g_sir_mu);
		return -EINVAL;
	}
	csess_inband_start(g_r);
	rc = crt_reactor_start(g_r);
	if (rc) {
		crt_log("reactor start failed rc=%d", rc);
		sir_inband_cleanup_locked();
		pthread_mutex_unlock(&g_sir_mu);
		return rc < 0 ? rc : -rc;
	}
	g_inband_pending = 0;
	pthread_mutex_unlock(&g_sir_mu);
	return 0;
}

void sir_inband_abort(void)
{
	pthread_mutex_lock(&g_sir_mu);
	if (g_inband_pending)
		sir_inband_cleanup_locked();
	pthread_mutex_unlock(&g_sir_mu);
}

int sir_inband_peer_matches(uint8_t is_global, const uint8_t gid[16],
			    uint16_t lid)
{
	int ok = 0;

	pthread_mutex_lock(&g_sir_mu);
	if (g_peer_addr_valid && g_peer_is_global == (is_global ? 1 : 0)) {
		if (g_peer_is_global)
			ok = gid && memcmp(g_peer_gid, gid, sizeof(g_peer_gid)) == 0;
		else
			ok = (g_peer_lid == lid);
	}
	pthread_mutex_unlock(&g_sir_mu);
	return ok;
}

int sir_init(struct ibv_context *ctx, struct ibv_pd *pd,
	     const char *key, int sym_fd)
{
	pthread_mutex_lock(&g_sir_mu);
	if (!g_cfg_valid)
		sir_cfg_capture(ctx, pd, key, sym_fd);
	else {
		if (ctx && !g_cfg.ctx)
			g_cfg.ctx = ctx;
		if (pd && !g_cfg.pd && g_cfg.ctx == ctx)
			g_cfg.pd = pd;
		if (sym_fd >= 0) {
			g_cfg.sym_fd = sym_fd;

			if (g_r)
				crt_reactor_bind_sym_fd(g_r, sym_fd);
		}
	}
	pthread_mutex_unlock(&g_sir_mu);
	return 0;
}

void sir_export_notify(int request_peer)
{
	pthread_mutex_lock(&g_sir_mu);
	if (g_r)
		ctrl_notify_exports(g_r, request_peer);
	pthread_mutex_unlock(&g_sir_mu);
}

int sir_export_add(const struct sir_export *e)
{
	struct creg_owner_export m;
	int mk = 0, rc;

	if (!e || (e->data_rkey == 0 && e->write_rkey == 0)) {
		errno = EINVAL;
		return -1;
	}
	pthread_mutex_lock(&g_sir_mu);
	if (g_cfg_knob_bad) {
		pthread_mutex_unlock(&g_sir_mu);
		errno = EINVAL;
		return -1;
	}
	pthread_mutex_unlock(&g_sir_mu);
	memset(&m, 0, sizeof(m));
	m.app_rkey = e->app_rkey;
	m.app_access = e->app_access;
	m.data_rkey   = e->data_rkey;
	m.write_rkey  = e->write_rkey;
	m.v_rkey      = e->v_rkey;
	m.addr        = e->addr;
	m.len         = e->len;
	m.v_addr      = e->v_addr;
	m.mr_id       = e->mr_id;
	m.lkey        = e->lkey;
	rc = creg_owner_export_publish(&m, &mk);
	if (rc) {
		errno = -rc;
		crt_log("export failed rkey=0x%x wkey=0x%x -> %d (fail-closed)",
			 e->data_rkey, e->write_rkey, rc);
		return -1;
	}
	sir_export_notify(0);
	/* 1.2-b: when the control session is already READY, wait until the peer
	 * has applied the updated export snapshot before ibv_reg_mr() returns so
	 * remote data-path lookups never miss on a managed SymRDMA MR. */
	if (g_r && ctrl_session_ready(g_r)) {
		if (sir_ping(CONTROL_DRAIN_TIMEOUT_MS) && ctrl_session_ready(g_r)) {
			if (e->data_rkey)
				(void)creg_owner_export_close(e->data_rkey, CONTROL_DRAIN_TIMEOUT_MS);
			else
				(void)creg_owner_export_unpublish_wkey(e->write_rkey, CONTROL_DRAIN_TIMEOUT_MS);
			sir_export_notify(0);
			errno = ETIMEDOUT;
			return -1;
		}
	}
	switch (mk) {
	case 1:
		crt_log("export merged wkey=0x%x (folded into same-range data export)",
			 e->write_rkey);
		break;
	case 2:
		crt_log("export reverse-merged rkey=0x%x (folded into same-range write export)",
			 e->data_rkey);
		break;
	default:
		crt_log("export rkey=0x%x wkey=0x%x addr=%p len=%llu mr_id=%d",
			 e->data_rkey, e->write_rkey,
			 (void *)(uintptr_t)e->addr,
			 (unsigned long long)e->len, e->mr_id);
	}
	return 0;
}

void sir_export_del(uint32_t data_rkey)
{
	int rc;

	rc = creg_owner_export_close(data_rkey, CONTROL_DRAIN_TIMEOUT_MS);
	sir_export_notify(0);

	if (rc)
		crt_log("export revoked rkey=0x%x -> %d", data_rkey, rc);
}

uint64_t sir_remote_cache_serial(void)
{
	if (!g_r || !ctrl_session_ready(g_r))
		return 0;
	return cpeer_cache_serial(ctrl_peer_registry(g_r));
}

int sir_remote_lookup_cached_stamped(uint32_t rkey, struct sir_export *out, uint64_t *stamp)
{
	static __thread struct {
		uint64_t serial;
		uint32_t rkey;
		struct sir_export exp;
	} cache;
	const struct cpeer *peer;
	struct cpeer_ent entry;
	uint64_t serial;

	/* The application API gate protects runtime lifetime. This helper
	 * only consults published metadata, including when the key is cached. */
	if (!g_r || !ctrl_session_ready(g_r)) {
		errno = ENOTCONN;
		goto miss;
	}
	peer = ctrl_peer_registry(g_r);
	if (cache.rkey == rkey && cache.serial &&
	    cpeer_cache_serial(peer) == cache.serial)
		goto hit;

	if (cpeer_lookup_stamped(peer, rkey, &entry, &serial)) {
		errno = ENXIO;
		goto miss;
	}
	cache.exp.app_rkey = entry.app_rkey;
	cache.exp.app_access = entry.app_access;
	cache.exp.data_rkey = entry.data_rkey;
	cache.exp.write_rkey = entry.write_rkey;
	cache.exp.addr = entry.addr;
	cache.exp.len = entry.len;
	cache.exp.v_rkey = entry.v_rkey;
	cache.exp.v_addr = 0;
	cache.exp.mr_id = -1;
	cache.exp.lkey = 0;
	cache.serial = serial;
	cache.rkey = rkey;
hit:
	if (stamp)
		*stamp = cache.serial;
	if (out)
		memcpy(out, &cache.exp, sizeof(*out));
	return 0;
miss:
	if (stamp)
		*stamp = 0;
	if (out)
		memset(out, 0, sizeof(*out));
	return -1;
}

int sir_remote_lookup_cached(uint32_t key, struct sir_export *out)
{
	return sir_remote_lookup_cached_stamped(key, out, NULL);
}

int sir_remote_lookup(uint32_t key,struct sir_export *out)
{
 if(out)memset(out,0,sizeof(*out));

 return sir_remote_lookup_cached(key,out);
}

/* Connection setup barrier; caller must not retain the NPR lifecycle gate. */
int sir_control_ready(void)
{
 struct ctrl_reactor *r;
 int rc;
 pthread_mutex_lock(&g_sir_mu);
 r = g_r;
 pthread_mutex_unlock(&g_sir_mu);
 if (!r)
  return ENOTCONN;
 if (ctrl_session_ready(r))
  return 0;
 rc = ctrl_session_wait(r, CSESS_CONNECT_TIMEOUT_MS);
 return rc == -ETIMEDOUT ? ETIMEDOUT : rc ? ENOTCONN : 0;
}
int sir_ensure_start(void)
{
	pthread_mutex_lock(&g_sir_mu);
	{
		int bad = g_cfg_knob_bad;
		pthread_mutex_unlock(&g_sir_mu);
		return bad ? -1 : 0;
	}
}

#define SIR_CALLER_SPIN_MAX    200000
#define SIR_CALLER_SPIN_NS     30000LL

static inline void sir_cpu_relax(void)
{
#if defined(__x86_64__) || defined(__i386__)
	__builtin_ia32_pause();
#else
	__asm__ __volatile__("" ::: "memory");
#endif
}

static struct crpc_caller *sir_begin_call(const struct crpc_desc *d, int64_t *deadline)
{
	struct crpc_caller *c;
	int rc;


	*deadline = 0;
	if (d->op != CRPC_OP_ATOMIC)
		*deadline = d->deadline_us ? (int64_t)d->deadline_us :
		   crt_now_us() + (int64_t)crt_rpc_deadline_us(&g_cfg);
	c = crpc_caller_new();
	if (!c) {
		errno = ENOMEM;
		return NULL;
	}

	c->refs = 2;

#if SYMRDMA_TRACE
	if (d->op == CRPC_OP_REPAIR_INLINE || d->op == CRPC_OP_REPAIR_REVERSE ||
	    d->op == CRPC_OP_REPAIR_BATCH)
		c->trace_op_ns = ctrace_op_take();
	else
		c->trace_op_ns = 0;
#endif
	rc = ctrl_submit_deadline(g_r, d, c, (uint64_t)*deadline);
	if (rc) {
		c->refs = 1;
		crpc_caller_put(c);
		errno = rc < 0 ? -rc : EBUSY;
		return NULL;
	}
	return c;
}

static int sir_call(const struct crpc_desc *d, struct crpc_reply *out)
{
	int64_t deadline;
#if SYMRDMA_TRACE
	int64_t pv_t_run = 0, pv_t_ver;
#endif
	const int complete_on_post = crpc_inline_write_completes_on_post(d);
	int wait_for_service, wait_error = 0, ret = -1;
	struct crpc_caller *c = sir_begin_call(d, &deadline);
	if (!c)
		return -1;
	/* Reverse DMA owns the repair lease until the service settles it. */
	wait_for_service = d->op == CRPC_OP_REPAIR_REVERSE ||
		d->op == CRPC_OP_REPAIR_BATCH;

	crpc_caller_wait_enter(c);
	{

		int64_t spin_until = crt_futex_now_ns() + SIR_CALLER_SPIN_NS;
		long spins = 0;

		while (!crpc_caller_done_p(c) &&
		       spins < (long)SIR_CALLER_SPIN_MAX &&
		       crt_futex_now_ns() < spin_until) {
			spins++;
			sir_cpu_relax();
		}
		if (ctrace_on())
			ctrace_stat_inc(CTRACE_STAT_CALLER_SPIN, (uint64_t)spins);
	}
	for (;;) {
		int wrc;

		if (crpc_caller_done_p(c))
			break;
		if (wait_for_service && deadline <= crt_now_us()) {
			wrc = crpc_caller_wait(c, 0);
		} else {
			int64_t dl_ns = (int64_t)deadline * 1000LL;

			wrc = crpc_caller_wait(c, dl_ns);
		}
		if (!wrc || wrc == -EINTR || wait_for_service)
			continue;
		if (crpc_caller_done_p(c))
			break;
		if (complete_on_post) {
			int32_t expected = CRPC_SUBMIT_OPEN;

			if (!__atomic_compare_exchange_n(&c->submit_state, &expected,
							  CRPC_SUBMIT_ABANDONED, 0,
							  __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE) &&
			    expected == CRPC_SUBMIT_POSTING) {
				wait_for_service = 1;
				continue;
			}
		} else {
			__atomic_store_n(&c->submit_state, CRPC_SUBMIT_ABANDONED,
					 __ATOMIC_RELEASE);
		}
		wait_error = wrc;
		break;
	}
	crpc_caller_wait_exit(c);
	if (wait_error) {
		crpc_caller_put(c);
		errno = -wait_error;
		return -1;
	}
#if SYMRDMA_TRACE
	if (ctrace_sub_on()) {
		int64_t t_run = ctrace_ts();

		if (t_run && c->trace_wake_ns && t_run > c->trace_wake_ns)
			ctrace_at(CTRACE_PHASE_PV_WAKE_RUN,
				  c->trace_session_id, c->trace_request_id, 0,
				  (uint16_t)(c->err ? (uint16_t)(-c->err) :
					     (uint16_t)(crpc_caller_reply(c)->status &
							0xffffu)),
				  c->trace_wake_ns,
				  (uint64_t)(t_run - c->trace_wake_ns));
		pv_t_run = t_run;
	}
#endif
	if (c->err) {
		errno = -c->err;
	} else if (crpc_caller_reply(c)->status) {
		errno = (int)crpc_caller_reply(c)->status;
		if (out)
			out->status = crpc_caller_reply(c)->status;
	} else {
		ret = 0;
		if (out)
			*out = *crpc_caller_reply(c);
	}
#if SYMRDMA_TRACE
	pv_t_ver = ctrace_sub_on() ? ctrace_ts() : 0;

	if (c->trace_wake_ns) {
		uint16_t st = c->err ? (uint16_t)(-c->err) :
			      (uint16_t)(crpc_caller_reply(c)->status & 0xffffu);
		int64_t t_end = ctrace_ts();

		if (pv_t_run && pv_t_ver && pv_t_ver > pv_t_run)
			ctrace_at(CTRACE_PHASE_PV_VERIFY,
				  c->trace_session_id, c->trace_request_id, 0,
				  st, pv_t_run,
				  (uint64_t)(pv_t_ver - pv_t_run));
		if (pv_t_ver && t_end && t_end > pv_t_ver)
			ctrace_at(CTRACE_PHASE_PV_RETURN,
				  c->trace_session_id, c->trace_request_id, 0,
				  st, pv_t_ver, (uint64_t)(t_end - pv_t_ver));
		ctrace_at(CTRACE_PHASE_POST_VERIFY, c->trace_session_id,
			  c->trace_request_id, 0, st, c->trace_wake_ns,
			  t_end ? (uint64_t)(t_end - c->trace_wake_ns) : 0);

		if (ctrace_on() &&
		    (d->op == CRPC_OP_REPAIR_INLINE ||
		     d->op == CRPC_OP_REPAIR_REVERSE ||
		     d->op == CRPC_OP_REPAIR_BATCH))
			ctrace_op_host(c->trace_session_id, c->trace_request_id,
					crt_now_ns());
	}
#endif
	crpc_caller_put(c);
	return ret;
}

int sir_remote_lookup_authoritative(uint32_t key,struct sir_export *out)
{
 struct crpc_desc d={0};struct crpc_reply reply;struct cproto_export_entry entry;
 if(out)memset(out,0,sizeof(*out));
 if(!key){errno=EINVAL;return -1;}
 d.op=CRPC_OP_KEY_LOOKUP;d.rkey=key;
 if(sir_call(&d,&reply)){if(errno==ENODEV)errno=ENOTCONN;return -1;}
 if(reply.old_val!=key||reply.mlen!=sizeof(entry)){errno=EPROTO;return -1;}
 memcpy(&entry,reply.data,sizeof(entry));
 if(out){
  out->app_rkey=entry.app_rkey;out->app_access=entry.app_access;
  out->data_rkey=entry.data_rkey;out->write_rkey=entry.write_rkey;out->v_rkey=entry.v_rkey;
  out->addr=entry.addr;out->len=entry.len;out->v_addr=0;out->mr_id=-1;
 }
 return 0;
}

static int sir_repair_direct(const struct crpc_desc *d, void *data, uint32_t reply_len)
{
	int64_t deadline = crt_now_us() + (int64_t)crt_rpc_deadline_us(&g_cfg);
	struct crpc_caller *c = NULL;
	int is_inline_write = d->op == CRPC_OP_REPAIR_INLINE && d->dir == CONTROL_DIR_WRITE;
	if (!crpc_inline_write_completes_on_post(d)) {
		c = crpc_repair_caller_new(is_inline_write ? NULL : data,
					   is_inline_write ? 0 : reply_len);
		if (!c) { errno = ENOMEM; return -1; }
#if SYMRDMA_TRACE
		c->trace_op_ns = ctrace_op_take();
#endif
	}
	int rc = ctrl_direct_repair(g_r, d, c, deadline, is_inline_write ? data : NULL);
	if (rc) {
		crpc_caller_free(c);
		errno = -rc;
		return -1;
	}
	if (!c) return 0;
	int64_t spin_end = crt_futex_now_ns() + SIR_CALLER_SPIN_NS;
	while (!crpc_caller_done_p(c) && crt_futex_now_ns() < spin_end)
		sir_cpu_relax();
	/* Reverse and batched DMA retain the local registration until the service
	 * proves completion or transport stop, even after the admission deadline. */
	int64_t until = d->op==CRPC_OP_REPAIR_INLINE ? deadline * 1000LL : 0;
	while (!crpc_caller_done_p(c)) {
		rc = crpc_caller_wait(c, until);
		if (!rc || rc == -EAGAIN || rc == -EINTR || !until) continue;
		int32_t open = CRPC_SUBMIT_OPEN;
		if (__atomic_compare_exchange_n(&c->submit_state, &open, CRPC_SUBMIT_ABANDONED,
		                                0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
			crpc_caller_put(c);
			errno = -rc;
			return -1;
		}
		/* The receiver owns the destination until it publishes done. */
		until = 0;
	}
	rc = c->err;
	crpc_caller_put(c);
	if (rc) errno = -rc;
	return rc ? -1 : 0;
}

int sir_remote_repair(uint32_t data_rkey, uint64_t va, int dir,
		      uint32_t len, void *data)
{
	struct crpc_desc d;
	struct crpc_reply rep;
	int rc;

	if (!va || (dir != SIR_F_READ && dir != SIR_F_WRITE) ||
	    len == 0 || len > SIR_INLINE_MAX ||
	    (va & (SIR_PAGE_SIZE - 1)) + len > SIR_PAGE_SIZE ||
	    (dir == SIR_F_WRITE && len && !data)) {
		errno = EINVAL;
		return -1;
	}

	if (dir == SIR_F_READ) {
		if (ctrl_cross_repair_ready(g_r)) {
			uint64_t dl = (uint64_t)crt_now_us() + crt_rpc_deadline_us(&g_cfg);
			rc = ctrl_cross_repair_inline(g_r, data_rkey, va, len, data, dl);
			if (rc) {
				errno = rc < 0 ? -rc : rc;
				return -1;
			}
			return 0;
		}
	}

	int direct = ctrl_direct_repair_ready(g_r);
	if (!direct) memset(&d, 0, sizeof(d));
	d.op = CRPC_OP_REPAIR_INLINE;
	d.rkey = data_rkey;
	d.dir = dir == SIR_F_WRITE ? CONTROL_DIR_WRITE : CONTROL_DIR_READ;
	d.va = va;
	d.off = 0;
	d.len = len;
	if (direct) return sir_repair_direct(&d, data, len);
	if (dir == SIR_F_WRITE)
		memcpy(d.inline_data, data, len);
	rc = sir_call(&d, dir == SIR_F_READ ? &rep : NULL);
	if (rc == 0 && dir == SIR_F_READ) {
		if (rep.mlen != len) {
			errno = EPROTO;
			return -1;
		}
		if (data)
			memcpy(data, rep.data, len);
	}
	return rc;
}

int sir_remote_repair_x(uint32_t data_rkey, uint64_t va, int dir,
			uint64_t xaddr, uint32_t xrkey, uint32_t xlen)
{
	struct crpc_desc d;
	int rc;
	uint32_t xoff;
	uint64_t npages;

	if (!va || !xaddr || !xrkey || !xlen ||
	    (dir != SIR_F_READ && dir != SIR_F_WRITE)) {
		errno = EINVAL;
		return -1;
	}
	xoff = (uint32_t)(va & (SIR_PAGE_SIZE - 1));
	npages = ((uint64_t)xoff + xlen + SIR_PAGE_SIZE - 1) / SIR_PAGE_SIZE;
	if (npages == 0 || npages > SIR_RANGE_MAX) {
		errno = EINVAL;
		return -1;
	}

	if (ctrl_cross_repair_ready(g_r)) {
		const struct cproto_repair_reverse rr = {
			.rkey = data_rkey,
			.dir = dir == SIR_F_WRITE ? CONTROL_DIR_WRITE : CONTROL_DIR_READ,
			.va = va, .npages = npages, .xaddr = xaddr,
			.xrkey = xrkey, .xoff = xoff, .xlen = xlen, .rsv = 0,
		};
		uint64_t dl = (uint64_t)crt_now_us() + crt_rpc_deadline_us(&g_cfg);
		rc = ctrl_cross_repair_reverse(g_r, &rr, dl);
		if (rc) {
			errno = rc < 0 ? -rc : rc;
			return -1;
		}
		return 0;
	}

	int direct = ctrl_direct_repair_ready(g_r);
	if (!direct) memset(&d, 0, sizeof(d));
	d.op = CRPC_OP_REPAIR_REVERSE;
	d.rkey = data_rkey;
	d.dir = dir == SIR_F_WRITE ? CONTROL_DIR_WRITE : CONTROL_DIR_READ;
	d.va = va;
	d.npages = npages;
	d.off = xoff;
	d.len = xlen;
	d.xaddr = xaddr;
	d.xrkey = xrkey;
	if (direct) return sir_repair_direct(&d, NULL, 0);
	rc = sir_call(&d, NULL);
	return rc;
}

int sir_remote_repair_batch(uint32_t data_rkey,
			    const struct sir_repair_span *spans,
			    uint32_t nspan, uint8_t *span_status)
{
	struct crpc_desc d;
	struct crpc_reply rep;
	int rc;
	uint32_t i;

	if (!spans || nspan == 0 || nspan > SIR_REPAIR_BATCH_MAX) {
		errno = EINVAL;
		return -1;
	}
	for (i = 0; i < nspan; i++) {
		if (spans[i].rsv || !spans[i].va ||
		    (spans[i].dir != SIR_F_READ && spans[i].dir != SIR_F_WRITE) ||
		    spans[i].npages == 0 ||
		    spans[i].npages > SIR_RANGE_MAX ||
		    spans[i].xoff >= SIR_PAGE_SIZE ||
		    spans[i].xlen == 0 ||
		    (uint64_t)spans[i].xoff + spans[i].xlen >
			    (uint64_t)spans[i].npages * SIR_PAGE_SIZE) {
			errno = EINVAL;
			return -1;
		}
	}

	if (nspan == 1 && ctrl_cross_repair_ready(g_r)) {
		const struct cproto_repair_span sp = {
			.va = spans[0].va, .npages = spans[0].npages,
			.dir = spans[0].dir == SIR_F_WRITE ?
					CONTROL_DIR_WRITE : CONTROL_DIR_READ,
			.xaddr = spans[0].xaddr, .xrkey = spans[0].xrkey,
			.xoff = spans[0].xoff, .xlen = spans[0].xlen, .rsv = 0,
		};
		uint64_t dl = (uint64_t)crt_now_us() + crt_rpc_deadline_us(&g_cfg);
		rc = ctrl_cross_repair_batch1(g_r, data_rkey, &sp, span_status, dl);
		if (rc) {
			errno = rc < 0 ? -rc : rc;
			return -1;
		}
		return 0;
	}

	int direct = ctrl_direct_repair_ready(g_r);
	if (!direct) memset(&d, 0, sizeof(d));
	d.op = CRPC_OP_REPAIR_BATCH;
	d.rkey = data_rkey;
	d.nspan = nspan;
	for (i = 0; i < nspan; i++) {
		d.span[i].va = spans[i].va;
		d.span[i].npages = spans[i].npages;
		d.span[i].dir = spans[i].dir == SIR_F_WRITE ?
					CONTROL_DIR_WRITE : CONTROL_DIR_READ;
		d.span[i].xaddr = spans[i].xaddr;
		d.span[i].xrkey = spans[i].xrkey;
		d.span[i].xoff = spans[i].xoff;
		d.span[i].xlen = spans[i].xlen;
		d.span[i].rsv = 0;
	}
	if (direct) return sir_repair_direct(&d, span_status, nspan);
	rc = sir_call(&d, &rep);
	if (rc == 0 && span_status && rep.nspan_status) {
		uint32_t n = rep.nspan_status < nspan ? rep.nspan_status :
							 nspan;

		memcpy(span_status, rep.data, n);
		if (n < nspan)
			memset(span_status + n, 0, nspan - n);
	}
	return rc;
}

static int sir_atomic_desc(struct crpc_desc *d, uint32_t key, uint64_t va,
                           int op, uint64_t compare, uint64_t arg)
{
	if (op != SIR_F_ATOMIC_CAS && op != SIR_F_ATOMIC_FAA) {
		errno = EINVAL;
		return -1;
	}
	*d = (struct crpc_desc) {
		.op = CRPC_OP_ATOMIC, .rkey = key, .va = va,
		.dir = op == SIR_F_ATOMIC_CAS ? CONTROL_ATOMIC_CAS : CONTROL_ATOMIC_FAA,
		.operand_a = op == SIR_F_ATOMIC_CAS ? compare : arg,
		.operand_b = op == SIR_F_ATOMIC_CAS ? arg : 0,
	};
	return 0;
}

int sir_app_atomic_submit(struct sir_app_atomic *request, uint32_t key, uint64_t va,
                          int cas, uint64_t compare_add, uint64_t swap)
{
 if (!g_r || !g_r->cross.session) return -ENOTCONN;
 const struct cproto_atomic command = {
  .rkey=key, .va=va, .op=cas ? CONTROL_ATOMIC_CAS : CONTROL_ATOMIC_FAA,
  .operand_a=compare_add, .operand_b=cas ? swap : 0
 };
 return ctrl_cross_submit(g_r, request, &command);
}

void sir_app_atomic_progress(void) { if (g_r) ctrl_cross_progress(g_r); }

int sir_cross_repair_ready(void)
{
	return ctrl_cross_repair_ready(g_r);
}

int sir_direct_repair_ready(void)
{
	return ctrl_direct_repair_ready(g_r);
}

int sir_cross_repair_inline(uint32_t data_rkey, uint64_t va, uint32_t len, void *data)
{
	if (!va || !len || len > SIR_INLINE_MAX ||
	    (va & (SIR_PAGE_SIZE - 1)) + len > SIR_PAGE_SIZE) {
		errno = EINVAL;
		return -1;
	}
	if (!ctrl_cross_repair_ready(g_r)) {
		errno = ENOTCONN;
		return -1;
	}
	uint64_t dl = (uint64_t)crt_now_us() + crt_rpc_deadline_us(&g_cfg);
	int rc = ctrl_cross_repair_inline(g_r, data_rkey, va, len, data, dl);
	if (rc) {
		errno = rc < 0 ? -rc : rc;
		return -1;
	}
	return 0;
}

int sir_remote_atomic(uint32_t key, uint64_t va, int op, uint64_t compare,
		      uint64_t arg, uint64_t *old)
{
	struct crpc_desc d;
	struct crpc_reply reply;
	if (sir_atomic_desc(&d, key, va, op, compare, arg))
		return -1;
	reply.status = 0;
	if (sir_call(&d, &reply)) {
		/* Reserve remote-access errors for explicit owner replies. */
		if (!reply.status && (errno == ENOENT || errno == EACCES))
			errno = EIO;
		return -1;
	}
	if (old)
		*old = reply.old_val;
	return 0;
}

int sir_ping(uint32_t timeout_ms)
{
	struct crpc_desc d;
	int64_t dl;

	memset(&d, 0, sizeof(d));
	d.op = CRPC_OP_PING;
	if (!timeout_ms)
		timeout_ms = 1000;
	dl = crt_now_us() + (int64_t)timeout_ms * 1000;
	d.deadline_us = (uint64_t)dl;
	return sir_call(&d, NULL);
}

int sir_inline_max(void)
{
	return g_cfg_valid && g_cfg.inline_max >= 0 ? g_cfg.inline_max :
						      SIR_INLINE_MAX;
}

static void sir_fini_locked(void)
{
	sir_rdv_runtime_detach();
	sir_rdv_producers_close();
	if (g_r && crt_reactor_stop(g_r) == 0) {

		crt_trace_dump_at_exit();
		if(crt_reactor_free(g_r)==0){
			g_r=NULL;sir_rdv_runtime_release(&g_cfg);
		}
	}
	g_inband_pending = 0;
	g_peer_addr_valid = 0;
	g_carrier_pd_used = 0;
 (void)sir_owned_pd_release_locked();
}
void sir_fini(void)
{pthread_mutex_lock(&g_sir_mu);sir_fini_locked();pthread_mutex_unlock(&g_sir_mu);}
void sir_fini_context(const struct ibv_context *ctx)
{
 pthread_mutex_lock(&g_sir_mu);
 if((g_r&&g_r->cfg.ctx==ctx)||(g_service_owned_ctx==ctx&&ctx))sir_fini_locked();
 else if(g_cfg.ctx==ctx&&ctx){g_carrier_pd_used=0;g_peer_addr_valid=0;}
 pthread_mutex_unlock(&g_sir_mu);
}

int sir_carrier_pd(struct ibv_context *ctx, struct ibv_pd **out)
{
 int rc=ENOTCONN;
 if(!ctx||!out)return EINVAL;
 *out=NULL;
 pthread_mutex_lock(&g_sir_mu);
 if(g_r&&g_r->cfg.ctx==ctx&&g_r->cfg.pd){*out=g_r->cfg.pd;rc=0;}
 else if(!g_r&&g_cfg.ctx==ctx&&g_cfg.pd){*out=g_cfg.pd;g_carrier_pd_used=1;rc=0;}
 pthread_mutex_unlock(&g_sir_mu);
 return rc;
}

int sir_is_connected(void)
{
	return ctrl_session_ready(g_r);
}

uint32_t sir_peak_inflight(void)
{

	return ctrace_peak_inflight();
}

long sir_service_count(void)
{
	return (long)ctrace_stat_get(CTRACE_STAT_SERVED);
}

int sir_is_internal_qp(const struct ibv_qp *qp)
{
	return ctrans_is_internal_qp(qp);
}

int sir_is_internal_cq(const struct ibv_cq *cq)
{
	return ctrans_is_internal_cq(cq);
}

int sir_app_qp_peer_configured(void)
{
	return 1;
}
