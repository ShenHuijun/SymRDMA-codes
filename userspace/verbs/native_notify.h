/* SPDX-License-Identifier: GPL-2.0 */
#ifndef NPR_NATIVE_NOTIFY_H
#define NPR_NATIVE_NOTIFY_H
#include <infiniband/verbs.h>
#include <stddef.h>
#include <stdint.h>

/* Internal SEND envelope. Never place it in the application's receive SGEs.
 * Explicit byte encoding, independent of host ABI, padding and endianness. */
#define NPR_NOTIFY_BYTES 120u
enum npr_notify_kind { NPR_NOTIFY_SEND=1, NPR_NOTIFY_SEND_IMM, NPR_NOTIFY_WWI };
struct npr_notify_endpoint { uint64_t cookie,generation,epoch; };
struct npr_notify_message {
 struct npr_notify_endpoint source,target;
 uint64_t message_id,sequence,length,remote_address;
 uint64_t session_id,source_nonce,target_nonce;
 uint32_t remote_rkey,imm_be;
 unsigned kind,solicited;
};

#pragma GCC visibility push(hidden)
int npr_notify_encode(void *,size_t,const struct npr_notify_message *);
int npr_notify_decode(const void *,size_t,struct npr_notify_message *);
/* Caller validates the peer binding before exposing any completion. Matching
 * only a wr_id or QPN is insufficient after RESET/reconnect. */
int npr_notify_authorize(const struct npr_notify_message *,
 const struct npr_notify_endpoint *source,const struct npr_notify_endpoint *target);
#pragma GCC visibility pop
#endif
