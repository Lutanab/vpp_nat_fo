/* SPDX-License-Identifier: Apache-2.0 */

#ifndef included_nat_fo_h
#define included_nat_fo_h

#include <vlib/vlib.h>
#include <vnet/ip/ip4_packet.h>
#include <vnet/vnet.h>
#include <vppinfra/bihash_24_8.h>
#include <vppinfra/lock.h>
#include <vppinfra/tw_timer_16t_1w_2048sl.h>

/*
 * Константы времени жизни и обновления NAT-сессий.
 */
#define NAT_FO_TTL 120.0
#define NAT_FO_CRITICAL_TIME 10.0

/*
 * Параметры емкости и выделения памяти для таблиц bihash.
 */
#define NAT_FO_IN2OUT_BUCKETS 2048
#define NAT_FO_OUT2IN_BUCKETS 2048
#define NAT_FO_BIHASH_MEMORY (32 << 20)

/*
 * Параметры периодичности фоновой очистки истекших таймеров.
 */
#define NAT_FO_TIMER_POLL_INTERVAL 1.0

#define NAT_FO_INVALID_TIMER_HANDLE (~0u)
#define NAT_FO_INVALID_SHM_INDEX (~0u)
#define NAT_FO_SHM_MAGIC 0x4e464f53
#define NAT_FO_SHM_VERSION 3
#define NAT_FO_SHM_PATH "/nat_fo_sessions"
#define NAT_FO_SHM_MAX_SESSIONS 65536
#define NAT_FO_SESSION_LOCK_BUCKETS 1024

typedef enum
{
  NAT_FO_HA_ROLE_STANDBY = 0,
  NAT_FO_HA_ROLE_ACTIVE = 1,
} nat_fo_ha_role_t;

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
  u8 in_use;
  u8 timer_id;
  u16 reserved0;
  u8 proto;
  u8 reserved1[3];
  ip4_address_t internal_ip;
  u16 internal_port;
  ip4_address_t public_ip;
  u16 public_port;
  ip4_address_t remote_ip;
  u16 remote_port;
  u32 generation;
  u32 timer_handle;
  u32 shm_index;
  ip_csum_t l3_csum_delta_i2o;
  ip_csum_t l3_csum_delta_o2i;
  ip_csum_t l4_csum_delta_i2o;
  ip_csum_t l4_csum_delta_o2i;
  f64 exp_time;
} nat_fo_session_t;

typedef struct
{
  u8 in_use;
  u8 proto;
  u16 reserved0;
  ip4_address_t internal_ip;
  u16 internal_port;
  u16 reserved1;
  ip4_address_t public_ip;
  u16 public_port;
  u16 reserved2;
  ip4_address_t remote_ip;
  u16 remote_port;
  u16 reserved3;
  u32 generation;
  u64 expire_at_ns;
} nat_fo_shm_session_t;

typedef struct
{
  u32 magic;
  u32 version;
  u32 max_sessions;
  u32 next_session_generation;
  u32 recovered_sessions;
  u32 expired_sessions;
  u32 owner_pid;
  u64 owner_epoch;
  u64 owner_heartbeat_ns;
} nat_fo_shm_header_t;

typedef struct
{
  u32 total_entries;
  u32 live_sessions;
} nat_fo_stats_t;

typedef struct
{
  nat_fo_ha_role_t role;
  u32 local_pid;
  u32 owner_pid;
  u64 local_owner_epoch;
  u64 owner_epoch;
  u64 owner_heartbeat_ns;
  u8 owner_alive;
  u32 shm_sessions;
  nat_fo_stats_t local_stats;
} nat_fo_ha_status_t;

typedef struct
{
  ip4_address_t internal_ip;
  ip4_address_t public_ip;
} nat_fo_addr_mapping_t;

typedef struct
{
  vlib_main_t *vlib_main;
  vnet_main_t *vnet_main;

  clib_bihash_24_8_t in2out;
  clib_bihash_24_8_t out2in;
  nat_fo_session_t *sessions;
  u8 *session_in_use;
  u32 *session_generations;
  TWT (tw_timer_wheel) timer_wheel;
  clib_spinlock_t *session_locks;

  clib_spinlock_t create_lock;
  clib_spinlock_t pool_alloc_lock;
  clib_spinlock_t timer_lock;
  nat_fo_ha_role_t ha_role;
  ip4_address_t public_addr;
  u8 public_addr_set;
  nat_fo_addr_mapping_t *addr_mappings;
  u32 next_session_generation;
  u64 local_owner_epoch;
  u32 timer_process_node_index;
  nat_fo_shm_header_t *shm_header;
  nat_fo_shm_session_t *shm_sessions;
  int shm_fd;

  u8 *inside_if_enabled;
  u8 *outside_if_enabled;
  u8 *outside_output_if_enabled;
} nat_fo_main_t;

extern nat_fo_main_t nat_fo_main;

int nat_fo_get_or_create_outbound (f64 now, u8 proto, ip4_address_t internal_ip,
				   u16 internal_port, ip4_address_t remote_ip,
				   u16 remote_port, ip4_address_t *public_ip,
				   u16 *public_port,
				   ip_csum_t *l3_csum_delta,
				   ip_csum_t *l4_csum_delta);
int nat_fo_lookup_inbound (f64 now, u8 proto, ip4_address_t public_ip,
			   u16 public_port, ip4_address_t remote_ip,
			   u16 remote_port, ip4_address_t *internal_ip,
			   u16 *internal_port, ip_csum_t *l3_csum_delta,
			   ip_csum_t *l4_csum_delta);
int nat_fo_alloc_outbound_translation (const nat_fo_in2out_key_t *key,
				       ip4_address_t *public_ip,
				       u16 *public_port);
clib_error_t *nat_fo_set_addr_mapping (ip4_address_t internal_ip,
				       ip4_address_t public_ip, u8 enable);
clib_error_t *nat_fo_session_subsystem_init (vlib_main_t *vm);
uword nat_fo_timer_process (vlib_main_t *vm, vlib_node_runtime_t *rt,
			    vlib_frame_t *f);

clib_error_t *nat_fo_set_public_addr (ip4_address_t addr);
clib_error_t *nat_fo_set_inside_interface (u32 sw_if_index, u8 enable);
clib_error_t *nat_fo_set_outside_interface (u32 sw_if_index, u8 enable);
clib_error_t *nat_fo_clear_sessions (void);
clib_error_t *nat_fo_shm_recreate (void);
void nat_fo_get_stats (nat_fo_stats_t *stats);
clib_error_t *nat_fo_ha_standby (void);
clib_error_t *nat_fo_ha_takeover (vlib_main_t *vm);
void nat_fo_ha_get_status (nat_fo_ha_status_t *status);
const char *nat_fo_ha_role_name (nat_fo_ha_role_t role);

#endif
