CC       ?= gcc
CFLAGS   ?= -O2 -g -Wall -Wextra -fPIC

HAVE_IBVERBS := $(shell pkg-config --exists libibverbs 2>/dev/null && echo 1 || echo 0)
ifeq ($(HAVE_IBVERBS),1)
    IBV_CFLAGS  = $(shell pkg-config --cflags libibverbs)
    IBV_LDFLAGS = $(shell pkg-config --libs libibverbs)
else
    IBV_CFLAGS  = -I/usr/local/include
    IBV_LDFLAGS = -L/usr/local/lib -libverbs
endif

all: libnprdma.so

#
# Two build kinds, one tree.
#
#   BUILD_KIND=prod  (default)  minimal takeover bitmap stats; zero trace/debug/inject
#   BUILD_KIND=test             full stats, control trace, debug logs, and test injection
#
# Five orthogonal knobs can override the BUILD_KIND preset independently:
#   SYMRDMA_STATS=0|1|2         0=off, 1=64-bit takeover bitmap (prod), 2=exact counters (test)
#   SYMRDMA_TRACE=0|1           control-plane ring trace & stage timestamps
#   SYMRDMA_DEBUG=0|1           debug logs (SYMRDMA_DEBUG_LOG/SYMRDMA_SIR_DEBUG) & buffer poisoning
#   SYMRDMA_TEST_INJECT=0|1     fault & control-plane test injection hooks
#   SYMRDMA_STRONG_VERIFY=0|1   enhanced checks (compact READ v1/v2 sink + WRITE memcmp/shadow)
#
BUILD_KIND ?= prod
SYMRDMA_STRONG_VERIFY ?= 0
ifeq ($(BUILD_KIND),test)
SYMRDMA_STATS ?= 2
SYMRDMA_TRACE ?= 1
SYMRDMA_DEBUG ?= 1
SYMRDMA_TEST_INJECT ?= 1
else ifeq ($(BUILD_KIND),prod)
SYMRDMA_STATS ?= 1
SYMRDMA_TRACE ?= 0
SYMRDMA_DEBUG ?= 0
SYMRDMA_TEST_INJECT ?= 0
else
$(error BUILD_KIND must be prod or test)
endif

ifeq ($(filter $(SYMRDMA_STATS),0 1 2),)
$(error SYMRDMA_STATS must be 0, 1, or 2)
endif
ifeq ($(filter $(SYMRDMA_TRACE),0 1),)
$(error SYMRDMA_TRACE must be 0 or 1)
endif
ifeq ($(filter $(SYMRDMA_DEBUG),0 1),)
$(error SYMRDMA_DEBUG must be 0 or 1)
endif
ifeq ($(filter $(SYMRDMA_TEST_INJECT),0 1),)
$(error SYMRDMA_TEST_INJECT must be 0 or 1)
endif
ifeq ($(filter $(SYMRDMA_STRONG_VERIFY),0 1),)
$(error SYMRDMA_STRONG_VERIFY must be 0 or 1)
endif

SYMRDMA_ORDERING ?= 0
ifneq ($(SYMRDMA_ORDERING),0)
ifneq ($(SYMRDMA_ORDERING),1)
$(error SYMRDMA_ORDERING must be 0 or 1)
endif
endif
override CPPFLAGS += -DSYMRDMA_ORDERING=$(SYMRDMA_ORDERING)
SYMRDMA_VERSION_MIN ?= 8192
override CPPFLAGS += -DSYMRDMA_VERSION_MIN=$(SYMRDMA_VERSION_MIN)
override CPPFLAGS += -DSYMRDMA_STATS=$(SYMRDMA_STATS) -DSYMRDMA_TRACE=$(SYMRDMA_TRACE) \
                     -DSYMRDMA_DEBUG=$(SYMRDMA_DEBUG) -DSYMRDMA_TEST_INJECT=$(SYMRDMA_TEST_INJECT) \
                     -DSYMRDMA_STRONG_VERIFY=$(SYMRDMA_STRONG_VERIFY)

CORE_SRCS = core/log.c
ifeq ($(SYMRDMA_TEST_INJECT),1)
CORE_SRCS += core/inject.c
endif
ifeq ($(SYMRDMA_TRACE),1)
CORE_SRCS += core/trace.c
endif

CONTROL_SRCS = \
	control/sir.c \
	control/runtime.c \
	control/session.c \
	control/reactor.c \
	control/transport.c \
	control/protocol.c \
	control/rpc.c \
	control/executor.c \
	control/owner.c \
	control/qp_binding.c \
	control/endpoint_registry.c \
	control/peer_registry.c

RDV_SRCS = \
	rdv/rendezvous.c \
	rdv/rq.c \
	rdv/sendrecv.c \
	rdv/mailbox.c \
	rdv/app_rdv.c \
	rdv/bridge.c \
	rdv/protocol.c

RUNTIME_SRCS = \
	runtime/runtime.c

ENGINE_SRCS = \
	engine/progress.c \
	engine/identity.c

VERBS_SRCS = \
	verbs/hooks.c \
	verbs/mr_table.c \
	verbs/qp_bootstrap.c \
	verbs/mr_authority.c \
	verbs/qp_conn.c \
	verbs/native_notify.c

ALL_SRCS := $(CORE_SRCS) $(CONTROL_SRCS) $(RDV_SRCS) $(RUNTIME_SRCS) $(ENGINE_SRCS) $(VERBS_SRCS)
ALL_OBJS := $(ALL_SRCS:.c=.o)

# Changing the policy or build kind must invalidate objects in this tree.
.repair-order-mode: FORCE
	@printf '%s\n' '$(BUILD_KIND):$(SYMRDMA_ORDERING):$(SYMRDMA_VERSION_MIN):$(SYMRDMA_STATS):$(SYMRDMA_TRACE):$(SYMRDMA_DEBUG):$(SYMRDMA_TEST_INJECT):$(SYMRDMA_STRONG_VERIFY)' | cmp -s - $@ || \
		printf '%s\n' '$(BUILD_KIND):$(SYMRDMA_ORDERING):$(SYMRDMA_VERSION_MIN):$(SYMRDMA_STATS):$(SYMRDMA_TRACE):$(SYMRDMA_DEBUG):$(SYMRDMA_TEST_INJECT):$(SYMRDMA_STRONG_VERIFY)' > $@

$(ALL_OBJS): .repair-order-mode

libnprdma.so: $(ALL_OBJS)
	$(CC) $(CFLAGS) -shared -Wl,-z,defs -o $@ $(ALL_OBJS) $(IBV_LDFLAGS) -ldl -lpthread

%.o: %.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(IBV_CFLAGS) -I. -I../common -MMD -MP -c -o $@ $<

-include $(ALL_OBJS:.o=.d)

clean:
	rm -f $(ALL_OBJS) $(ALL_OBJS:.o=.d) core/inject.o core/inject.d core/trace.o core/trace.d libnprdma.so .repair-order-mode

.PHONY: all clean FORCE
