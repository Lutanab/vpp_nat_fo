/* SPDX-License-Identifier: Apache-2.0 */

#ifndef included_nat_fo_h
#define included_nat_fo_h

#include <vlib/vlib.h>
#include <vnet/ip/ip4_packet.h>
#include <vnet/vnet.h>
#include <vppinfra/lock.h>

/*
 * Initial design constants:
 * - TTL
 * - CRITICAL_TIME
 * - CRITICAL_BUCKET_SIZE
 */
#define NAT_FO_TTL 120.0
#define NAT_FO_CRITICAL_TIME 10.0
#define NAT_FO_CRITICAL_BUCKET_SIZE 64

#define NAT_FO_IN2OUT_BUCKETS 2048
#define NAT_FO_OUT2IN_BUCKETS 2048
#define NAT_FO_DEFAULT_PORT_START 10000
#define NAT_FO_DEFAULT_PORT_END 60000

typedef struct
{
  u8 proto;
  ip4_address_t internal_ip;
  u16 internal_port;
  ip4_address_t remote_ip;
  u16 remote_port;
} nat_fo_in2out_key_t;

typedef struct
{
  u8 proto;
  ip4_address_t public_ip;
  u16 public_port;
  ip4_address_t remote_ip;
  u16 remote_port;
} nat_fo_out2in_key_t;

typedef struct
{
  u8 proto;
  ip4_address_t internal_ip;
  u16 internal_port;
  ip4_address_t public_ip;
  u16 public_port;
  ip4_address_t remote_ip;
  u16 remote_port;
  f64 exp_time;
} nat_fo_session_t;

typedef struct
{
  nat_fo_in2out_key_t key;
  nat_fo_session_t *session;
} nat_fo_in2out_entry_t;

typedef struct
{
  nat_fo_out2in_key_t key;
  nat_fo_session_t *session;
} nat_fo_out2in_entry_t;

typedef struct
{
  clib_spinlock_t lock;
  nat_fo_in2out_entry_t *entries;
} nat_fo_in2out_bucket_t;

typedef struct
{
  clib_spinlock_t lock;
  nat_fo_out2in_entry_t *entries;
} nat_fo_out2in_bucket_t;

typedef struct
{
  nat_fo_in2out_bucket_t *buckets;
  u32 nbuckets;
} nat_fo_in2out_table_t;

typedef struct
{
  nat_fo_out2in_bucket_t *buckets;
  u32 nbuckets;
} nat_fo_out2in_table_t;

typedef struct
{
  u32 total_entries;
  u32 live_sessions;
} nat_fo_stats_t;

typedef struct
{
  vlib_main_t *vlib_main;
  vnet_main_t *vnet_main;

  nat_fo_in2out_table_t in2out_table;
  nat_fo_out2in_table_t out2in_table;

  clib_spinlock_t port_lock;
  ip4_address_t public_addr;
  u8 public_addr_set;
  u16 public_port_start;
  u16 public_port_end;
  u16 next_port;

  u8 *inside_if_enabled;
  u8 *outside_if_enabled;
  u8 *outside_output_if_enabled;
} nat_fo_main_t;

extern nat_fo_main_t nat_fo_main;

int nat_fo_get_or_create_outbound (f64 now, u8 proto, ip4_address_t internal_ip,
				   u16 internal_port, ip4_address_t remote_ip,
				   u16 remote_port, nat_fo_session_t **result);
int nat_fo_lookup_inbound (f64 now, u8 proto, ip4_address_t public_ip,
			   u16 public_port, ip4_address_t remote_ip,
			   u16 remote_port, nat_fo_session_t **result);

void nat_fo_session_delete (nat_fo_session_t *session);

clib_error_t *nat_fo_set_public_addr (ip4_address_t addr);
clib_error_t *nat_fo_set_port_range (u16 start, u16 end);
clib_error_t *nat_fo_set_inside_interface (u32 sw_if_index, u8 enable);
clib_error_t *nat_fo_set_outside_interface (u32 sw_if_index, u8 enable);
clib_error_t *nat_fo_clear_sessions (void);
void nat_fo_get_stats (nat_fo_stats_t *stats);

#endif
