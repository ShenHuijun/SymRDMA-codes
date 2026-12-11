/* SPDX-License-Identifier: GPL-2.0 */
#include "verbs/native_notify.h"
#include <errno.h>
#include <string.h>

static void put64(unsigned char *p,uint64_t v)
{for(unsigned i=0;i<8;i++)p[i]=(unsigned char)(v>>(56-8*i));}
static uint64_t get64(const unsigned char *p)
{uint64_t v=0;for(unsigned i=0;i<8;i++)v=(v<<8)|p[i];return v;}
static void put32(unsigned char *p,uint32_t v)
{for(unsigned i=0;i<4;i++)p[i]=(unsigned char)(v>>(24-8*i));}
static uint32_t get32(const unsigned char *p)
{return (uint32_t)p[0]<<24|(uint32_t)p[1]<<16|(uint32_t)p[2]<<8|p[3];}
static int endpoint_valid(const struct npr_notify_endpoint *e)
{return e&&e->cookie&&e->generation&&e->epoch;}
static int endpoint_equal(const struct npr_notify_endpoint *a,const struct npr_notify_endpoint *b)
{return a->cookie==b->cookie&&a->generation==b->generation&&a->epoch==b->epoch;}
static int valid(const struct npr_notify_message *m)
{
 return m&&endpoint_valid(&m->source)&&endpoint_valid(&m->target)&&m->message_id&&m->sequence&&
  m->length<=UINT32_MAX&&m->kind>=NPR_NOTIFY_SEND&&m->kind<=NPR_NOTIFY_WWI&&m->solicited<=1&&
  (m->kind!=NPR_NOTIFY_SEND||!m->imm_be)&&
  (m->kind==NPR_NOTIFY_WWI||(!m->remote_address&&!m->remote_rkey));
}
int npr_notify_encode(void *buffer,size_t capacity,const struct npr_notify_message *m)
{
 if(!buffer||capacity<NPR_NOTIFY_BYTES||!valid(m))return EINVAL;
 unsigned char p[NPR_NOTIFY_BYTES]={0};
 memcpy(p,"NPNF",4);p[4]=2;p[5]=(unsigned char)m->kind;p[6]=(unsigned char)m->solicited;
 put64(p+8,m->source.cookie);put64(p+16,m->source.generation);put64(p+24,m->source.epoch);
 put64(p+32,m->target.cookie);put64(p+40,m->target.generation);put64(p+48,m->target.epoch);
 put64(p+56,m->message_id);put64(p+64,m->sequence);put64(p+72,m->length);
 put64(p+80,m->remote_address);put32(p+88,m->remote_rkey);
 /* Verbs immediate is already in network byte order. */
 memcpy(p+92,&m->imm_be,4);
 put64(p+96,m->session_id);put64(p+104,m->source_nonce);put64(p+112,m->target_nonce);
 memcpy(buffer,p,sizeof(p));return 0;
}
int npr_notify_decode(const void *buffer,size_t length,struct npr_notify_message *out)
{
 if(!buffer||!out)return EINVAL;
 if(length!=NPR_NOTIFY_BYTES)return EPROTO;
 const unsigned char *p=buffer;
 if(memcmp(p,"NPNF",4)||p[4]!=2||p[7])return EPROTO;
 struct npr_notify_message m={
  .source={get64(p+8),get64(p+16),get64(p+24)},
  .target={get64(p+32),get64(p+40),get64(p+48)},
  .message_id=get64(p+56),.sequence=get64(p+64),.length=get64(p+72),
  .remote_address=get64(p+80),.remote_rkey=get32(p+88),.kind=p[5],.solicited=p[6],
  .session_id=get64(p+96),.source_nonce=get64(p+104),.target_nonce=get64(p+112)};
 memcpy(&m.imm_be,p+92,4);
 if(!valid(&m))return EPROTO;
 *out=m;return 0;
}
int npr_notify_authorize(const struct npr_notify_message *m,
 const struct npr_notify_endpoint *source,const struct npr_notify_endpoint *target)
{
 if(!valid(m)||!endpoint_valid(source)||!endpoint_valid(target))return EINVAL;
 return endpoint_equal(&m->source,source)&&endpoint_equal(&m->target,target)?0:ESTALE;
}
