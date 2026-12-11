/* SPDX-License-Identifier: GPL-2.0 */
#define _GNU_SOURCE
#include "engine/progress.h"
#include "engine/internal.h"
#include <dlfcn.h>
#include <fcntl.h>
#include <linux/membarrier.h>
#include <poll.h>
#include <stdlib.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include <limits.h>
#include <assert.h>
#include <sched.h>
#include <stdatomic.h>

#define JOB_LIMIT 1024
struct progress_job {
	struct progress_job *next, *active_next;
	void (*cb)(void *);
	void *arg;
	struct ibv_cq *cq;
	uint64_t ticket;
};
struct event_channel;
struct event_epoch {
	struct event_epoch *next;
	uint64_t frontier, generation;
	unsigned remaining;
	int frozen, delivered;
};
struct event_cq {
	struct event_cq *next;
	struct ibv_cq *cq;
	struct npr_ctx_entry *ce;
	struct event_channel *channel;
	void *context;
	unsigned queued, unacked;
	int public_events, native_armed, native_public;
 unsigned autonomous;
	int armed, solicited, raw_pending, frontier_set, pending_visible,
	    closing, orphan;
	uint64_t frontier, generation;
	int software_notified;
	struct event_epoch *epochs, **epochs_tail;
};
struct event_node {
	struct event_node *next;
	struct event_cq *cq;
};
struct event_channel {
	struct event_channel *next;
	struct ibv_comp_channel public;
	struct ibv_comp_channel *provider;
	struct event_node *head, **tail;
	unsigned getters, cqs;
	int orphan, hidden;
 int software_fd;
};
__thread struct npr_progress_tls npr_ptls
 __attribute__((tls_model("initial-exec")));
unsigned long npr_owner_tid = (unsigned long)-1;
int npr_mt_promoted;
int npr_owner_in_critical;

static pthread_once_t once = PTHREAD_ONCE_INIT;
static pthread_mutex_t api_mu = PTHREAD_MUTEX_INITIALIZER,
			       queue_mu = PTHREAD_MUTEX_INITIALIZER,
			       event_mu = PTHREAD_MUTEX_INITIALIZER,
			       bg_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t event_cv = PTHREAD_COND_INITIALIZER;
static unsigned long api_owner;
static unsigned api_depth;
static int wake_fd = -1;
static int bg_started;
#if SYMRDMA_ORDERING
static atomic_int strict_setting = NPR_ORDER_STRICT_FROM_ENV;
#endif
static struct progress_job *jobs, **jobs_tail = &jobs, *active;
static unsigned job_count;
static uint64_t next_ticket;
static struct {
	struct ibv_cq *cq;
	uint64_t ticket;
} owners[4096];
static unsigned owner_overflow;
static int started;
static void (*pump_fn)(void);
static uint64_t pump_deadline;
static unsigned owner_polls;
static void run_job(struct progress_job *);

enum npr_order_strict_mode npr_progress_order_strict_setting(void)
{
#if SYMRDMA_ORDERING
 return atomic_load_explicit(&strict_setting, memory_order_relaxed);
#else
 return NPR_ORDER_STRICT_OFF;
#endif
}

void npr_progress_deadline(uint64_t ns)
{
 if (!ns)
  return;
 uint64_t cur = __atomic_load_n(&pump_deadline, __ATOMIC_RELAXED);
 while (!cur || ns < cur) {
  if (__atomic_compare_exchange_n(&pump_deadline, &cur, ns, 1,
                                  __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {
   npr_progress_wake();
   break;
  }
 }
}
static struct event_channel *channels;
static struct event_cq *cqs;
/* event_mu publishes membership. A zero count certifies that no public
 * notification state exists; hidden provider channels never create epochs. */
static atomic_uint public_cq_count;
static atomic_uint autonomous_cq_count;
static void event_cq_free(struct event_cq *c)
{
 if(c->public_events)atomic_fetch_sub_explicit(&public_cq_count,1,memory_order_release);
 free(c);
}
static struct ibv_comp_channel *(*real_channel_create)(struct ibv_context *);
static int (*real_channel_destroy)(struct ibv_comp_channel *);
static int (*real_event_get)(struct ibv_comp_channel *, struct ibv_cq **,
			     void **);
static void (*real_event_ack)(struct ibv_cq *, unsigned);

static void initialize(void)
{
#if SYMRDMA_ORDERING
	atomic_store_explicit(&strict_setting,
	    npr_order_parse_strict_mode(getenv("SYMRDMA_STRICT_ORDERING")),
	    memory_order_relaxed);
#endif
	npr_owner_tid = (unsigned long)syscall(SYS_gettid);
	npr_ptls.tid = npr_owner_tid;
	if (syscall(__NR_membarrier, MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED,
		    0, 0) == 0)
		__atomic_store_n(&npr_mt_promoted, 0, __ATOMIC_RELEASE);
	else
		__atomic_store_n(&npr_mt_promoted, 2, __ATOMIC_RELEASE);
	real_channel_create = dlvsym(RTLD_NEXT, "ibv_create_comp_channel", "IBVERBS_1.1");
	if (!real_channel_create)
		real_channel_create = dlsym(RTLD_NEXT, "ibv_create_comp_channel");
	real_channel_destroy = dlvsym(RTLD_NEXT, "ibv_destroy_comp_channel", "IBVERBS_1.1");
	if (!real_channel_destroy)
		real_channel_destroy = dlsym(RTLD_NEXT, "ibv_destroy_comp_channel");
	real_event_get = dlvsym(RTLD_NEXT, "ibv_get_cq_event", "IBVERBS_1.1");
	real_event_ack = dlvsym(RTLD_NEXT, "ibv_ack_cq_events", "IBVERBS_1.1");
}
void npr_progress_init(void)
{
 pthread_once(&once, initialize);
}

static void npr_progress_promote_locked(void)
{
 if (__atomic_load_n(&npr_mt_promoted, __ATOMIC_ACQUIRE) != 0)
  return;
 __atomic_store_n(&npr_mt_promoted, 1, __ATOMIC_SEQ_CST);
 (void)syscall(__NR_membarrier, MEMBARRIER_CMD_PRIVATE_EXPEDITED, 0, 0);
 while (__atomic_load_n(&npr_owner_in_critical, __ATOMIC_ACQUIRE) != 0)
  sched_yield();
 __atomic_store_n(&npr_mt_promoted, 2, __ATOMIC_RELEASE);
}

void npr_progress_lock_slow(void)
{
 npr_progress_init();
 unsigned long tid = npr_ptls.tid;
 if (!tid) {
  tid = (unsigned long)syscall(SYS_gettid);
  npr_ptls.tid = tid;
 }
 if (tid == npr_owner_tid &&
     __atomic_load_n(&npr_mt_promoted, __ATOMIC_RELAXED) == 0) {
  if (npr_progress_fast_enter())
   return;
 }
 if (__atomic_load_n(&api_owner, __ATOMIC_RELAXED) == tid) {
  api_depth++;
  return;
 }
 pthread_mutex_lock(&api_mu);
 if (__atomic_load_n(&npr_mt_promoted, __ATOMIC_ACQUIRE) == 0)
  npr_progress_promote_locked();
 __atomic_store_n(&api_owner, tid, __ATOMIC_RELAXED);
 api_depth = 1;
}

void npr_progress_unlock_slow(void)
{
 unsigned long tid = npr_ptls.tid;
 assert(tid && __atomic_load_n(&api_owner, __ATOMIC_RELAXED) == tid && api_depth > 0);
 if (--api_depth == 0) {
  __atomic_store_n(&api_owner, 0, __ATOMIC_RELAXED);
  pthread_mutex_unlock(&api_mu);
 }
}

unsigned npr_progress_wait_begin(void)
{
 if (npr_ptls.no_yield_depth > 0 || npr_owner_in_critical == 2)
  return 0;
 if (npr_ptls.fast_depth > 0) {
  npr_ptls.wait_fast_depth = npr_ptls.fast_depth;
  npr_ptls.fast_depth = 0;
  __atomic_signal_fence(__ATOMIC_RELEASE);
  __atomic_store_n(&npr_owner_in_critical, 0, __ATOMIC_RELEASE);
  return 0;
 }
 unsigned long tid = npr_ptls.tid;
 if (tid && __atomic_load_n(&api_owner, __ATOMIC_RELAXED) == tid && api_depth > 0) {
  unsigned saved = api_depth;
  api_depth = 0;
  __atomic_store_n(&api_owner, 0, __ATOMIC_RELAXED);
  pthread_mutex_unlock(&api_mu);
  return saved;
 }
 return 0;
}

void npr_progress_wait_end(unsigned depth)
{
 if (depth > 0) {
  unsigned long tid = npr_ptls.tid;
  if (!tid) {
   tid = (unsigned long)syscall(SYS_gettid);
   npr_ptls.tid = tid;
  }
  pthread_mutex_lock(&api_mu);
  __atomic_store_n(&api_owner, tid, __ATOMIC_RELAXED);
  api_depth = depth;
  return;
 }
 if (npr_ptls.wait_fast_depth > 0) {
  unsigned saved = npr_ptls.wait_fast_depth;
  npr_ptls.wait_fast_depth = 0;
  for (unsigned i = 0; i < saved; i++)
   npr_progress_lock();
 }
}

void npr_progress_wake(void)
{
 int fd = __atomic_load_n(&wake_fd, __ATOMIC_ACQUIRE);
 if (__builtin_expect(fd < 0, 1))
  return;
 uint64_t one = 1;
 ssize_t rc;
 do {
  rc = write(fd, &one, sizeof(one));
 } while (rc < 0 && errno == EINTR);
}

static void *bg_worker_main(void *arg)
{
 (void)arg;
 npr_progress_lock();
 npr_progress_unlock();
 for (;;) {
  int fd = __atomic_load_n(&wake_fd, __ATOMIC_ACQUIRE);
  if (fd < 0)
   break;
  struct pollfd pfd = { .fd = fd, .events = POLLIN };
  int timeout_ms = -1;
  uint64_t dl = __atomic_load_n(&pump_deadline, __ATOMIC_ACQUIRE);
  if (dl) {
   struct timespec ts;
   clock_gettime(CLOCK_MONOTONIC, &ts);
   uint64_t now = (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
   if (dl <= now) {
    timeout_ms = 0;
   } else {
    uint64_t diff_ms = (dl - now + 999999ull) / 1000000ull;
    timeout_ms = diff_ms > 1000 ? 1000 : (int)diff_ms;
   }
  }
  int rc = poll(&pfd, 1, timeout_ms);
  if (rc < 0 && errno == EINTR)
   continue;
  if (rc > 0 && (pfd.revents & POLLIN)) {
   uint64_t val;
   while (read(fd, &val, sizeof(val)) > 0) {}
  }
  npr_progress_lock();
  __atomic_store_n(&pump_deadline, 0, __ATOMIC_RELEASE);
  void (*fn)(void) = __atomic_load_n(&pump_fn, __ATOMIC_ACQUIRE);
  if (fn)
   fn();
  npr_progress_quiesce();
  npr_progress_unlock();
 }
 return NULL;
}

void npr_progress_enable_bg(void)
{
 if (__builtin_expect(__atomic_load_n(&bg_started, __ATOMIC_ACQUIRE) != 0, 1))
  return;
 pthread_mutex_lock(&bg_mu);
 if (!bg_started) {
  int fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
  if (fd >= 0) {
   __atomic_store_n(&wake_fd, fd, __ATOMIC_RELEASE);
   pthread_t th;
   if (pthread_create(&th, NULL, bg_worker_main, NULL) == 0) {
    pthread_detach(th);
    __atomic_store_n(&bg_started, 1, __ATOMIC_RELEASE);
   } else {
    __atomic_store_n(&wake_fd, -1, __ATOMIC_RELEASE);
    close(fd);
   }
  }
 }
 pthread_mutex_unlock(&bg_mu);
}

static struct progress_job *pop_job(void)
{
 if (__builtin_expect(__atomic_load_n(&jobs, __ATOMIC_ACQUIRE) == NULL, 1))
  return NULL;
 pthread_mutex_lock(&queue_mu);
 struct progress_job *j = jobs;
 if (j) {
  jobs = j->next;
  if (!jobs)
   jobs_tail = &jobs;
 }
 pthread_mutex_unlock(&queue_mu);
 return j;
}

void npr_progress_poll_owner(void)
{
 if (!(++owner_polls & 255)) {
  void (*fn)(void) = __atomic_load_n(&pump_fn, __ATOMIC_ACQUIRE);
  if (fn) {
   __atomic_store_n(&pump_deadline, 0, __ATOMIC_RELEASE);
   fn();
  }
 }
 struct progress_job *j = pop_job();
 if (j)
  run_job(j);
}
void npr_progress_quiesce(void)
{
 struct progress_job *j;
 while ((j = pop_job()) != NULL)
  run_job(j);
}
int npr_progress_submit_for(struct ibv_cq *cq, void (*cb)(void *), void *arg)
{
	struct progress_job *j;
	if (!cb)
		return -EINVAL;
	j = calloc(1, sizeof(*j));
	if (!j)
		return -ENOMEM;
	pthread_mutex_lock(&queue_mu);
	if (job_count == JOB_LIMIT) {
		pthread_mutex_unlock(&queue_mu);
		free(j);
		return -ENOMEM;
	}
	j->cb = cb;
	j->arg = arg;
	j->cq = cq;
	j->ticket = ++next_ticket;
	j->active_next = active;
	active = j;
	*jobs_tail = j;
	jobs_tail = &j->next;
	job_count++;
	pthread_mutex_unlock(&queue_mu);
	npr_progress_wake();
	return 0;
}
int npr_progress_submit(void (*cb)(void *), void *arg)
{
	return npr_progress_submit_for(NULL, cb, arg);
}
static void discard_epochs(struct event_cq *c)
{
	struct event_epoch *e;
	while ((e = c->epochs)) {
		c->epochs = e->next;
		free(e);
	}
	c->epochs_tail = &c->epochs;
}
static struct event_cq *find_cq(struct ibv_cq *cq)
{
	struct event_cq *c;
	for (c = cqs; c; c = c->next)
		if (c->cq == cq)
			return c;
	return NULL;
}
static __attribute__((noinline)) struct event_channel *
find_channel(struct ibv_comp_channel *p)
{
	struct event_channel *c;
	for (c = channels; c; c = c->next)
		if (&c->public == p)
			return c;
	return NULL;
}
uint64_t npr_progress_owner_begin(struct ibv_cq *cq)
{
	unsigned i;
	uint64_t t;
	pthread_mutex_lock(&queue_mu);
	for (i = 0; i < 4096; i++)
		if (!owners[i].ticket)
			break;
	if (i == 4096) {
		owner_overflow++;
		t = UINT64_MAX;
	} else {
		t = ++next_ticket;
		owners[i].cq = cq;
		owners[i].ticket = t;
	}
	pthread_mutex_unlock(&queue_mu);
	return t;
}
void npr_progress_owner_end(uint64_t t)
{
	unsigned i;
	struct ibv_cq *cq = NULL;
	if (!t)
		return;
	pthread_mutex_lock(&queue_mu);
	if (t == UINT64_MAX) {
		if (owner_overflow) owner_overflow--;
	} else
		for (i = 0; i < 4096; i++)
			if (owners[i].ticket == t) {
				cq = owners[i].cq;
				owners[i].ticket = 0;
				owners[i].cq = NULL;
				break;
			}
 pthread_mutex_unlock(&queue_mu);
 if(cq)npr_progress_ready(cq);
 npr_progress_wake();
}

static int frontier_done(struct event_cq *c, uint64_t frontier)
{
	struct progress_job *j;
	unsigned i;
	int done = 1;
	pthread_mutex_lock(&queue_mu);
	if (owner_overflow)
		done = 0;
	for (j = active; j; j = j->active_next)
		if (j->cq == c->cq && j->ticket <= frontier) {
			done = 0;
			break;
		}
	for (i = 0; i < 4096; i++)
		if (owners[i].cq == c->cq && owners[i].ticket &&
		    owners[i].ticket <= frontier) {
			done = 0;
			break;
		}
	pthread_mutex_unlock(&queue_mu);
	return done;
}
static int publish_event(struct event_cq *c, struct event_epoch *epoch)
{
	struct event_node *n, **slot;
	struct event_epoch *e;
	uint64_t one = 1;
	ssize_t rc;
	if (!c->channel || !c->public_events || (!epoch && !c->armed))
		return 0;
	n = calloc(1, sizeof(*n));
	if (!n)
		return 0;
	n->cq = c;
	slot = c->channel->tail;
	*slot = n;
	c->channel->tail = &n->next;
	c->queued++;
	do {
		rc = write(c->channel->software_fd, &one, sizeof(one));
	} while (rc < 0 && errno == EINTR);
	if (rc != (ssize_t)sizeof(one)) {
		*slot = NULL;
		c->channel->tail = slot;
		c->queued--;
		free(n);
		return 0;
	}
	if (!epoch || epoch->generation == c->generation) {
		c->armed = 0;
		c->pending_visible = 0;
		c->software_notified = 1;
		for (e = c->epochs; e; e = e->next)
			if (e->generation == c->generation)
				e->delivered = 1;
	}
	return 1;
}

void npr_progress_cq_observed(struct ibv_cq *cq)
{
 if(!atomic_load_explicit(&public_cq_count,memory_order_acquire))return;
	struct event_cq *c;
	struct event_epoch *e;
	uint64_t frontier;
	pthread_mutex_lock(&event_mu);
	c = find_cq(cq);
	if (c) {
		pthread_mutex_lock(&queue_mu);
		frontier = next_ticket;
		pthread_mutex_unlock(&queue_mu);
		for (e = c->epochs; e; e = e->next)
			if (!e->frozen && e->remaining && !--e->remaining) {
				e->frontier = frontier;
				e->frozen = 1;
			}
	}
	pthread_mutex_unlock(&event_mu);
}

void npr_progress_cq_drained(struct ibv_cq *cq)
{
 if(!atomic_load_explicit(&public_cq_count,memory_order_acquire))return;
	struct event_cq *c;
	struct event_epoch *e;
	uint64_t frontier;
	pthread_mutex_lock(&event_mu);
	c = find_cq(cq);
	if (c) {
		pthread_mutex_lock(&queue_mu);
		frontier = next_ticket;
		pthread_mutex_unlock(&queue_mu);
		for (e = c->epochs; e; e = e->next)
			if (!e->frozen) {
				e->frontier = frontier;
				e->frozen = 1;
			}
	}
	pthread_mutex_unlock(&event_mu);
}

void npr_progress_ready(struct ibv_cq *cq)
{
 if(!atomic_load_explicit(&public_cq_count,memory_order_acquire))return;
	struct event_cq *c;
	struct npr_cq_entry *q;
	struct ibv_wc wc;
 unsigned solicited;
	pthread_mutex_lock(&event_mu);
	c = find_cq(cq);
	/* Poll-only and internal event-channel CQs have no public event sink.
	 * Provider arming, event draining and acknowledgements are handled by
	 * the pump; walking software notification candidates cannot publish. */
	if (!c || !c->public_events) {
		pthread_mutex_unlock(&event_mu);
		return;
	}
	q = c->ce ? npr_cq_get(c->ce, cq) : NULL;
	while (q && npr_gate_next_notification(q, &wc, &solicited))
		if (c->armed && (!c->solicited || solicited || wc.status != IBV_WC_SUCCESS))
			c->pending_visible = 1;
	if (c->armed && c->pending_visible)
		publish_event(c, NULL);
	while (c->epochs && c->epochs->frozen &&
	       frontier_done(c, c->epochs->frontier)) {
		struct event_epoch *e = c->epochs;
		if (!e->delivered && !publish_event(c, e))
			break;
		c->epochs = e->next;
		if (!c->epochs)
			c->epochs_tail = &c->epochs;
		free(e);
	}
	pthread_mutex_unlock(&event_mu);
}
static int collect_native_events_for(struct event_channel *only)
{
 int error=0;
	struct event_channel *ch;
	pthread_mutex_lock(&event_mu);
	for (ch = channels; ch; ch = ch->next)
        if(only?ch==only:ch->hidden)
		for (; !ch->orphan;) {
			struct pollfd p = {.fd = ch->provider->fd,
					   .events = POLLIN};
			struct ibv_cq *cq;
			void *ctx;
			struct event_cq *c;
			struct event_epoch *e;
			if (poll(&p, 1, 0) <= 0 || !(p.revents & POLLIN))
				break;
			e = calloc(1, sizeof(*e));
			if (!e){error=ENOMEM;break;}
			if (real_event_get(ch->provider, &cq, &ctx)) {
                if(errno!=EAGAIN&&errno!=EWOULDBLOCK)error=errno?errno:EIO;
				free(e);
				break;
			}
			if (!cq) {
				npr_log_emit("[nprdma] provider returned a CQ "
					     "event without a modern CQ handle "
					     "(ABI failure)\n");
				free(e);
				break;
			}
			real_event_ack(cq, 1);
			c = find_cq(cq);
			if (c)
				c->native_armed = 0;
			if (c && !c->orphan && c->public_events && c->native_public) {
				e->remaining =
				    cq->cqe > 0 ? (unsigned)cq->cqe : 1;
				e->generation = c->generation;
				e->delivered = c->software_notified;
				*c->epochs_tail = e;
				c->epochs_tail = &e->next;
			} else
				free(e);
		}
	pthread_mutex_unlock(&event_mu);
 return error;
}
int npr_progress_cq_autonomous_begin(struct ibv_cq *cq)
{
 int held=0,wake=0;pthread_mutex_lock(&event_mu);struct event_cq *c=find_cq(cq);
 if(c){wake=!c->autonomous;c->autonomous++;atomic_fetch_add_explicit(&autonomous_cq_count,1,memory_order_release);held=1;}pthread_mutex_unlock(&event_mu);
 if(wake)npr_progress_wake();
 return held;
}
void npr_progress_cq_autonomous_end(struct ibv_cq *cq)
{
 pthread_mutex_lock(&event_mu);struct event_cq *c=find_cq(cq);
 if(c&&c->autonomous){c->autonomous--;atomic_fetch_sub_explicit(&autonomous_cq_count,1,memory_order_release);}
 pthread_mutex_unlock(&event_mu);
}
int npr_progress_cq_caller_driven(struct ibv_cq *cq)
{
 if (__builtin_expect(atomic_load_explicit(&autonomous_cq_count, memory_order_acquire) == 0, 1))
  return 1;
 int caller = 1;
 pthread_mutex_lock(&event_mu);
 struct event_cq *c = find_cq(cq);
 if (c && c->autonomous)
  caller = 0;
 pthread_mutex_unlock(&event_mu);
 return caller;
}
static int progress_channel(struct event_channel *ch,int rearm)
{
 int error=collect_native_events_for(ch);struct event_cq *c;
 for(c=cqs;c;c=c->next)if(c->channel==ch&&c->ce&&!c->orphan){
  struct npr_cq_entry *q=npr_cq_get(c->ce,c->cq);if(!q){error=ENOMEM;continue;}
  if(npr_drain_cq(c->ce,q)<0){error=errno?errno:EIO;continue;}
  npr_progress_quiesce();
  void (*fn)(void)=__atomic_load_n(&pump_fn,__ATOMIC_ACQUIRE);
  if(fn)fn();
  npr_progress_quiesce();
  npr_progress_ready(c->cq);
  if(rearm&&c->armed&&!c->native_armed&&c->ce->real_req_notify_cq){
   int rc=c->ce->real_req_notify_cq(c->cq,0);
   if(!rc){
    c->native_armed=1;c->native_public=0;
    /* Arm/recheck closes the empty-CQ -> sleep arrival race. The
     * progress-only event must not create a solicited public epoch. */
    if(npr_drain_cq(c->ce,q)<0)error=errno?errno:EIO;
    npr_progress_quiesce();
    npr_progress_ready(c->cq);
   }else error=rc>0?rc:(errno?errno:EIO);
  }
 }
 return error;
}
/* API gate held. Callback publication and active-list retirement use the
 * same sequence whether this runs on a worker or the polling owner. */
static void run_job(struct progress_job *j)
{
 struct progress_job **p;
 j->cb(j->arg);
 pthread_mutex_lock(&queue_mu);
 for (p = &active; *p != j; p = &(*p)->active_next)
  ;
 *p = j->active_next;
 job_count--;
 pthread_mutex_unlock(&queue_mu);
 if (j->cq)
  npr_progress_ready(j->cq);
 free(j);
}

int npr_progress_start(void (*pump)(void))
{
	pthread_once(&once, initialize);
	pthread_mutex_lock(&queue_mu);
	if (!started) {
		__atomic_store_n(&pump_fn, pump, __ATOMIC_RELEASE);
		started = 1;
	}
	pthread_mutex_unlock(&queue_mu);
	return 0;
}
struct ibv_comp_channel *
npr_progress_provider_channel(struct ibv_comp_channel *p)
{
	struct event_channel *c;
	struct ibv_comp_channel *r = p;
	pthread_mutex_lock(&event_mu);
	c = find_channel(p);
	if (c)
		r = c->provider;
	pthread_mutex_unlock(&event_mu);
	return r;
}
static void hidden_channel_release(struct event_channel *ch)
{
	struct event_channel **p;
	if (!ch || !ch->hidden || ch->cqs)
		return;
	if (real_channel_destroy(ch->provider))
		return;
	for (p = &channels; *p; p = &(*p)->next)
		if (*p == ch) {
			*p = ch->next;
			break;
		}
	free(ch);
}
struct ibv_comp_channel *
npr_progress_cq_provider_channel(struct ibv_context *ctx,
				 struct ibv_comp_channel *public)
{
	(void)ctx;
	pthread_once(&once, initialize);
	errno = 0;
	return !public ? NULL : npr_progress_provider_channel(public);
}
struct ibv_comp_channel *npr_progress_cq_native_channel(struct ibv_cq *cq)
{
	struct event_cq *c;
	struct ibv_comp_channel *result;
	pthread_mutex_lock(&event_mu);
	c = find_cq(cq);
	result = c && c->channel ? c->channel->provider : cq->channel;
	pthread_mutex_unlock(&event_mu);
	return result;
}
void npr_progress_cq_prepare_cancel(struct ibv_context *ctx,
				    struct ibv_comp_channel *public,
				    struct ibv_comp_channel *provider)
{
	struct event_channel *ch;
	(void)ctx;
	if (public || !provider)
		return;
	pthread_mutex_lock(&event_mu);
	for (ch = channels; ch; ch = ch->next)
		if (ch->provider == provider)
			break;
	hidden_channel_release(ch);
	pthread_mutex_unlock(&event_mu);
}
int npr_progress_cq_attach(struct ibv_cq *cq, struct ibv_comp_channel *channel,
			   void *context)
{
 /* Resolve before event_mu/registry mutation. Failure must never silently
  * turn an application event CQ into a polling-only CQ. */
 struct npr_cq_entry *gate=context?npr_cq_get(context,cq):NULL;
 if(context&&!gate)return ENOMEM;
	struct event_cq *c = calloc(1, sizeof(*c));
	if (!c)
		return ENOMEM;
	c->cq = cq;
	c->ce = context;
	c->context = cq->cq_context;
	c->epochs_tail = &c->epochs;
	pthread_mutex_lock(&event_mu);
	c->channel = find_channel(channel);
	if (!channel) {
		struct event_channel *ch;
		for (ch = channels; ch; ch = ch->next)
			if (ch->hidden && ch->provider == cq->channel) {
				c->channel = ch;
				break;
			}
	}
	c->public_events = channel && c->channel && !c->channel->hidden;
 /* The engine CQ already exists when the public CQ is attached. Membership
  * cannot change for this live application CQ; another CQ's later event
  * registration must not put this CQ back on the event fast-return path. */
 if(gate){gate->none_public_events=c->public_events;if(c->public_events)gate->none_version_general=1;}
	if (c->channel) {
		c->channel->cqs++;
		c->channel->public.refcnt++;
		cq->channel = channel;
	}
	int pub = c->public_events;
	if (pub)
		atomic_fetch_add_explicit(&public_cq_count, 1, memory_order_release);
	c->next = cqs;
	cqs = c;
	pthread_mutex_unlock(&event_mu);
	if (pub)
		npr_progress_enable_bg();
	npr_progress_wake();
	return 0;
}
int npr_progress_cq_can_destroy(struct ibv_cq *cq)
{
	struct event_cq *c;
	/* The caller holds the engine gate and has quiesced this CQ's
	 * work. Drain native event reports before destroying a provider
	 * CQ, whose destroy waits for the corresponding provider
	 * acknowledgements. */
    pthread_mutex_lock(&event_mu);c=find_cq(cq);struct event_channel *ch=c?c->channel:NULL;pthread_mutex_unlock(&event_mu);
    if(ch)progress_channel(ch,0);
	if (pump_fn)
		pump_fn();
	npr_progress_quiesce();
	pthread_mutex_lock(&event_mu);
	c = find_cq(cq);
	if (!c) {
		pthread_mutex_unlock(&event_mu);
		return 0;
	}
	if (c->closing) {
		pthread_mutex_unlock(&event_mu);
		return EBUSY;
	}
	c->closing = 1;
	/* Match uverbs: only events already read by the application need ack.
  * Unread nodes remain intact if native destruction fails, and are purged
  * on successful detach, like the kernel's CQ completion-event list. */
 while (c && c->unacked) {
  pthread_mutex_unlock(&event_mu);
  unsigned depth = npr_progress_wait_begin();
  pthread_mutex_lock(&event_mu);
  c = find_cq(cq);
  if (c && c->unacked)
   pthread_cond_wait(&event_cv, &event_mu);
  pthread_mutex_unlock(&event_mu);
  npr_progress_wait_end(depth);
  pthread_mutex_lock(&event_mu);
  c = find_cq(cq);
 }
	pthread_mutex_unlock(&event_mu);
	return 0;
}

void npr_progress_cq_destroy_abort(struct ibv_cq *cq)
{
	struct event_cq *c;
	pthread_mutex_lock(&event_mu);
	c = find_cq(cq);
	if (c)
		c->closing = 0;
	pthread_mutex_unlock(&event_mu);
}

/* event_mu held. Software eventfd tokens are interchangeable semaphore
 * units; remove one per discarded node, preserving every other CQ's unit. */
static void discard_queued_events(struct event_cq *c)
{
 struct event_channel *ch=c->channel;
 if(!ch)return;
 struct event_node **p=&ch->head,*n;
 while((n=*p)){
  if(n->cq!=c){p=&n->next;continue;}
  uint64_t value;ssize_t rc;
  do{rc=read(ch->software_fd,&value,sizeof(value));}while(rc<0&&errno==EINTR);
  if(rc!=(ssize_t)sizeof(value))npr_log_emit("[nprdma] CQ event token drift on detach\n");
  *p=n->next;c->queued--;free(n);
 }
 ch->tail=p;
}
void npr_progress_cq_detach(struct ibv_cq *cq)
{
	struct event_cq **p, *c;
	pthread_mutex_lock(&event_mu);
	for (p = &cqs; (c = *p); p = &c->next)
		if (c->cq == cq) {
			*p = c->next;
   discard_queued_events(c);
			if (c->channel) {
				c->channel->cqs--;
				c->channel->public.refcnt--;
				hidden_channel_release(c->channel);
			}
			discard_epochs(c);
			event_cq_free(c);
			break;
		}
	pthread_mutex_unlock(&event_mu);
}
void npr_progress_context_closed(void *opaque)
{
	struct event_cq **p, *c;
	struct event_channel *ch;
	struct npr_ctx_entry *ce = opaque;
	pthread_mutex_lock(&event_mu);
	for (ch = channels; ch; ch = ch->next)
		if (ch->public.context == ce->ctx)
			ch->orphan = 1;
	for (p = &cqs; (c = *p);) {
		if (c->ce != ce) {
			p = &c->next;
			continue;
		}
		discard_epochs(c);
		c->ce = NULL;
		c->closing = c->orphan = 1;
		c->armed = c->raw_pending = c->frontier_set = 0;
		if (c->queued || c->unacked) {
			p = &c->next;
			continue;
		}
		*p = c->next;
		if (c->channel) {
			c->channel->cqs--;
			c->channel->public.refcnt--;
			hidden_channel_release(c->channel);
		}
		event_cq_free(c);
	}
	pthread_cond_broadcast(&event_cv);
	pthread_mutex_unlock(&event_mu);
	npr_progress_wake();
}

int npr_progress_notify(struct ibv_cq *cq, int solicited)
{
	struct event_cq *c;
	int rc = 0;
	npr_progress_lock();
 /* Capture a previous public notification under its original generation.
  * Hidden-only background collection deliberately cannot consume this fd. */
 pthread_mutex_lock(&event_mu);c=find_cq(cq);
 struct event_channel *ch=c?c->channel:NULL;
 pthread_mutex_unlock(&event_mu);
 int error=ch?collect_native_events_for(ch):0;
 if(error){npr_progress_unlock();return error;}
	npr_progress_ready(cq);
	pthread_mutex_lock(&event_mu);
	c = find_cq(cq);
	if (!c || c->closing) {
		pthread_mutex_unlock(&event_mu);
		npr_progress_unlock();
		return c ? EBUSY : EINVAL;
	}
	if (c->ce && c->ce->real_req_notify_cq)
		rc = c->ce->real_req_notify_cq(
		    cq, c->channel && c->channel->hidden ? 0 : solicited);

	if (!rc) {
		c->native_armed = 1;c->native_public=1;
		c->generation++;
		c->software_notified = 0;
		c->armed = 1;
		c->solicited = !!solicited;
		c->pending_visible = 0;
	}
	pthread_mutex_unlock(&event_mu);

 /* The public provider fd wakes the application's event waiter directly.
  * Only autonomous/repair work needs to wake the background pump as well. */
 int caller=npr_progress_cq_caller_driven(cq);
 npr_progress_unlock();
 if(!caller)npr_progress_wake();
 return rc;
}
struct ibv_comp_channel *ibv_create_comp_channel(struct ibv_context *ctx)
{
	struct event_channel *c;
	struct ibv_comp_channel *prov;
	struct epoll_event ev;
	int epfd = -1, swfd = -1, saved;

	pthread_once(&once, initialize);
	if (!ctx) {
		errno = EINVAL;
		return NULL;
	}
	if (!real_channel_create) {
		errno = ENOSYS;
		return NULL;
	}
	prov = real_channel_create(ctx);
	if (!prov)
		return NULL;
	c = calloc(1, sizeof(*c));
	if (!c) {
		saved = ENOMEM;
		goto fail_prov;
	}
	epfd = epoll_create1(EPOLL_CLOEXEC);
	if (epfd < 0) {
		saved = errno;
		goto fail_c;
	}
	swfd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK | EFD_SEMAPHORE);
	if (swfd < 0) {
		saved = errno;
		goto fail_ep;
	}
	ev.events = EPOLLIN;
	ev.data.u32 = 1;
	if (epoll_ctl(epfd, EPOLL_CTL_ADD, prov->fd, &ev) < 0) {
		saved = errno;
		goto fail_sw;
	}
	ev.events = EPOLLIN;
	ev.data.u32 = 2;
	if (epoll_ctl(epfd, EPOLL_CTL_ADD, swfd, &ev) < 0) {
		saved = errno;
		goto fail_sw;
	}
	c->public.context = ctx;
	c->public.fd = epfd;
	c->public.refcnt = 0;
	c->provider = prov;
	c->software_fd = swfd;
	c->tail = &c->head;
	pthread_mutex_lock(&event_mu);
	c->next = channels;
	channels = c;
	pthread_mutex_unlock(&event_mu);
	return &c->public;
fail_sw:
	close(swfd);
fail_ep:
	close(epfd);
fail_c:
	free(c);
fail_prov:
	if (real_channel_destroy)
		real_channel_destroy(prov);
	errno = saved;
	return NULL;
}
int ibv_destroy_comp_channel(struct ibv_comp_channel *p)
{
	struct event_channel *c, **q;
	int rc;
	pthread_once(&once, initialize);
	pthread_mutex_lock(&event_mu);
	c = find_channel(p);
	if (!c) {
		pthread_mutex_unlock(&event_mu);
		if (real_channel_destroy)
			return real_channel_destroy(p);
		errno = ENOSYS;
		return -1;
	}
	if (c->cqs || c->head || c->getters) {
		pthread_mutex_unlock(&event_mu);
		return EBUSY;
	}
	rc = real_channel_destroy(c->provider);
	if (rc) {
		pthread_mutex_unlock(&event_mu);
		return rc;
	}
	for (q = &channels; *q; q = &(*q)->next) {
		if (*q == c) {
			*q = c->next;
			break;
		}
	}
	close(c->public.fd);close(c->software_fd);
	free(c);
	pthread_mutex_unlock(&event_mu);
	return 0;
}
static void getter_cancelled(void *opaque)
{
	struct event_channel *c = opaque;
	pthread_mutex_lock(&event_mu);
	if (c->getters)
		c->getters--;
	pthread_cond_broadcast(&event_cv);
	pthread_mutex_unlock(&event_mu);
}
int ibv_get_cq_event(struct ibv_comp_channel *p, struct ibv_cq **cq,void **context)
{
 struct event_channel *c;struct event_node *node=NULL;volatile int result=-1,saved=0;
 pthread_once(&once,initialize);pthread_mutex_lock(&event_mu);c=find_channel(p);
 if(!c){pthread_mutex_unlock(&event_mu);return real_event_get?real_event_get(p,cq,context):-1;}
 c->getters++;pthread_mutex_unlock(&event_mu);
 pthread_cleanup_push(getter_cancelled,c);
 for(;;){
  struct epoll_event ev[2];int nonblock=fcntl(p->fd,F_GETFL)&O_NONBLOCK;
  int n=epoll_wait(p->fd,ev,2,nonblock?0:-1);
  if(n<0){saved=errno;break;}if(!n){saved=EAGAIN;break;}
  int fd_error=0;for(int i=0;i<n;i++)if(ev[i].events&(EPOLLERR|EPOLLHUP))fd_error=EIO;
  int oldstate;pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,&oldstate);
  npr_progress_lock();int progress_error=progress_channel(c,1);
  pthread_mutex_lock(&event_mu);
  if(c->head){
   uint64_t value;
   if(read(c->software_fd,&value,sizeof(value))==(ssize_t)sizeof(value)){
    node=c->head;c->head=node->next;if(!c->head)c->tail=&c->head;
    node->cq->queued--;node->cq->unacked++;*cq=node->cq->cq;*context=node->cq->context;
    pthread_cond_broadcast(&event_cv);free(node);result=0;
   }
  }
  pthread_mutex_unlock(&event_mu);npr_progress_unlock();
  pthread_setcancelstate(oldstate,NULL);
  if(!result)break;
  if(progress_error||fd_error){saved=progress_error?progress_error:fd_error;break;}
 }
 pthread_cleanup_pop(0);
 pthread_mutex_lock(&event_mu);c->getters--;pthread_cond_broadcast(&event_cv);pthread_mutex_unlock(&event_mu);
 if(result)errno=saved;
 return result;
}
void ibv_ack_cq_events(struct ibv_cq *cq, unsigned n)
{
	struct event_cq *c;
	pthread_once(&once, initialize);
	pthread_mutex_lock(&event_mu);
	c = find_cq(cq);
	if (c) {
		if (n <= c->unacked)
			c->unacked -= n;
		pthread_cond_broadcast(&event_cv);
		if (c->orphan && !c->queued && !c->unacked) {
			struct event_cq **p;
			for (p = &cqs; *p; p = &(*p)->next)
				if (*p == c) {
					*p = c->next;
					break;
				}
			if (c->channel) {
				c->channel->cqs--;
				c->channel->public.refcnt--;
				hidden_channel_release(c->channel);
			}
			discard_epochs(c);
			event_cq_free(c);
		}
		pthread_mutex_unlock(&event_mu);
		return;
	}
	pthread_mutex_unlock(&event_mu);
	if (real_event_ack)
		real_event_ack(cq, n);
}
