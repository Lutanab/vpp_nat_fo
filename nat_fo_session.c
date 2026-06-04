/* SPDX-License-Identifier: Apache-2.0 */

#include <errno.h>
#include <fcntl.h>
#include <nat_fo/nat_fo.h>
#include <signal.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define NAT_FO_TIMER_ID_BITS LOG2_TW_TIMERS_PER_OBJECT
#define NAT_FO_TIMER_ID_MASK ((1u << NAT_FO_TIMER_ID_BITS) - 1u)
#define NAT_FO_TIMER_POOL_MASK ((1u << (32 - NAT_FO_TIMER_ID_BITS)) - 1u)
#define NAT_FO_NSEC_PER_SEC 1000000000ULL

static clib_error_t *nat_fo_shm_init (void);
static clib_error_t *nat_fo_recover_sessions_from_shm (vlib_main_t *vm);
static void nat_fo_clear_sessions_locked (int clear_shm);

/*
 * Преобразует ключ in2out в формат, пригодный для lookup в bihash.
 */
static_always_inline void
nat_fo_build_in2out_kv (const nat_fo_in2out_key_t *key,
			clib_bihash_kv_24_8_t *kv)
{
  kv->key[0] = ((u64) key->internal_ip.as_u32 << 32) | key->remote_ip.as_u32;
  kv->key[1] = ((u64) key->internal_port << 48) |
	       ((u64) key->remote_port << 32) | ((u64) key->proto << 24);
  kv->key[2] = 0;
  kv->value = 0;
}

/*
 * Преобразует ключ out2in в формат, пригодный для lookup в bihash.
 */
static_always_inline void
nat_fo_build_out2in_kv (const nat_fo_out2in_key_t *key,
			clib_bihash_kv_24_8_t *kv)
{
  kv->key[0] = ((u64) key->public_ip.as_u32 << 32) | key->remote_ip.as_u32;
  kv->key[1] = ((u64) key->public_port << 48) |
	       ((u64) key->remote_port << 32) | ((u64) key->proto << 24);
  kv->key[2] = 0;
  kv->value = 0;
}

/*
 * Собирает ключ in2out из полей существующей сессии.
 */
static_always_inline void
nat_fo_fill_in2out_key_from_session (const nat_fo_session_t *session,
				     nat_fo_in2out_key_t *key)
{
  key->proto = session->proto;
  key->internal_ip = session->internal_ip;
  key->internal_port = session->internal_port;
  key->remote_ip = session->remote_ip;
  key->remote_port = session->remote_port;
}

/*
 * Собирает ключ out2in из полей существующей сессии.
 */
static_always_inline void
nat_fo_fill_out2in_key_from_session (const nat_fo_session_t *session,
				     nat_fo_out2in_key_t *key)
{
  key->proto = session->proto;
  key->public_ip = session->public_ip;
  key->public_port = session->public_port;
  key->remote_ip = session->remote_ip;
  key->remote_port = session->remote_port;
}

/*
 * Предварительно вычисляет checksum-дельты для обоих направлений NAT.
 */
static_always_inline void
nat_fo_session_calc_csum_deltas (nat_fo_session_t *session)
{
  ip_csum_t delta;
  u16 internal_port_net = clib_host_to_net_u16 (session->internal_port);
  u16 public_port_net = clib_host_to_net_u16 (session->public_port);

  delta = 0;
  delta = ip_csum_add_even (delta, session->public_ip.as_u32);
  delta = ip_csum_sub_even (delta, session->internal_ip.as_u32);
  session->l3_csum_delta_i2o = delta;

  delta = 0;
  delta = ip_csum_add_even (delta, session->internal_ip.as_u32);
  delta = ip_csum_sub_even (delta, session->public_ip.as_u32);
  session->l3_csum_delta_o2i = delta;

  delta = 0;
  delta = ip_csum_add_even (delta, public_port_net);
  delta = ip_csum_sub_even (delta, internal_port_net);
  session->l4_csum_delta_i2o = delta;

  delta = 0;
  delta = ip_csum_add_even (delta, internal_port_net);
  delta = ip_csum_sub_even (delta, public_port_net);
  session->l4_csum_delta_o2i = delta;
}

/*
 * Кодирует индекс и generation сессии в 64-битное значение hash-таблицы.
 */
static_always_inline u64
nat_fo_encode_session_value (u32 session_index, u32 generation)
{
  return ((u64) generation << 32) | session_index;
}

/*
 * Декодирует 64-битное значение hash-таблицы обратно в индекс и generation.
 */
static_always_inline void
nat_fo_decode_session_value (u64 value, u32 *session_index, u32 *generation)
{
  *session_index = (u32) value;
  *generation = (u32) (value >> 32);
}

/*
 * Возвращает текущее monotonic-время в наносекундах.
 */
static u64
nat_fo_monotonic_time_ns (void)
{
  struct timespec ts;

  if (clock_gettime (CLOCK_MONOTONIC, &ts) != 0)
    return 0;

  return ((u64) ts.tv_sec * NAT_FO_NSEC_PER_SEC) + (u64) ts.tv_nsec;
}

const char *
nat_fo_ha_role_name (nat_fo_ha_role_t role)
{
  switch (role)
    {
    case NAT_FO_HA_ROLE_ACTIVE:
      return "active";
    case NAT_FO_HA_ROLE_STANDBY:
      return "standby";
    default:
      return "unknown";
    }
}

static_always_inline u32
nat_fo_local_pid (void)
{
  return (u32) getpid ();
}

static_always_inline int
nat_fo_ha_local_owns_shm (void)
{
  nat_fo_main_t *nm = &nat_fo_main;

  return nm->ha_role == NAT_FO_HA_ROLE_ACTIVE && nm->shm_header &&
	 nm->shm_header->owner_pid == nat_fo_local_pid () &&
	 nm->shm_header->owner_epoch == nm->local_owner_epoch;
}

static_always_inline int
nat_fo_ha_ensure_active (void)
{
  nat_fo_main_t *nm = &nat_fo_main;

  if (nat_fo_ha_local_owns_shm ())
    return 1;

  if (nm->ha_role == NAT_FO_HA_ROLE_ACTIVE)
    {
      nm->ha_role = NAT_FO_HA_ROLE_STANDBY;
      nm->local_owner_epoch = 0;
    }

  return 0;
}

static_always_inline void
nat_fo_ha_refresh_heartbeat (void)
{
  nat_fo_main_t *nm = &nat_fo_main;

  if (nat_fo_ha_local_owns_shm ())
    nm->shm_header->owner_heartbeat_ns = nat_fo_monotonic_time_ns ();
}

static int
nat_fo_ha_owner_alive (u32 pid)
{
  if (pid == 0)
    return 0;
  if (pid == nat_fo_local_pid ())
    return 1;

  return kill ((pid_t) pid, 0) == 0 || errno == EPERM;
}

static_always_inline int
nat_fo_shm_lock (void)
{
  nat_fo_main_t *nm = &nat_fo_main;

  if (nm->shm_fd < 0)
    return -1;
  return flock (nm->shm_fd, LOCK_EX);
}

static_always_inline void
nat_fo_shm_unlock (void)
{
  nat_fo_main_t *nm = &nat_fo_main;

  if (nm->shm_fd >= 0)
    (void) flock (nm->shm_fd, LOCK_UN);
}

/*
 * Преобразует интервал в секундах в интервал таймера в тиках с защитой от нуля.
 */
static_always_inline u64
nat_fo_timer_interval_ticks (f64 interval_seconds)
{
  u64 ticks = (u64) clib_max (interval_seconds, 1.0);
  return ticks == 0 ? 1 : ticks;
}

static_always_inline u32
nat_fo_session_lock_bucket (u32 session_index)
{
  return session_index % NAT_FO_SESSION_LOCK_BUCKETS;
}

static_always_inline void
nat_fo_session_lock (u32 session_index)
{
  nat_fo_main_t *nm = &nat_fo_main;
  clib_spinlock_lock (&nm->session_locks[nat_fo_session_lock_bucket (session_index)]);
}

static_always_inline void
nat_fo_session_unlock (u32 session_index)
{
  nat_fo_main_t *nm = &nat_fo_main;
  clib_spinlock_unlock (&nm->session_locks[nat_fo_session_lock_bucket (session_index)]);
}

static void
nat_fo_lock_all_sessions (void)
{
  nat_fo_main_t *nm = &nat_fo_main;
  u32 i;

  for (i = 0; i < NAT_FO_SESSION_LOCK_BUCKETS; i++)
    clib_spinlock_lock (&nm->session_locks[i]);
}

static void
nat_fo_unlock_all_sessions (void)
{
  nat_fo_main_t *nm = &nat_fo_main;
  u32 i = NAT_FO_SESSION_LOCK_BUCKETS;

  while (i > 0)
    clib_spinlock_unlock (&nm->session_locks[--i]);
}

/*
 * Проверяет, что сохраненный handle все еще указывает на живой timer-wheel
 * элемент. tw_timer_stop() assert-ится на уже освобожденном handle, поэтому
 * все внешние остановки идут через этот guard.
 */
static_always_inline int
nat_fo_timer_handle_matches_session (nat_fo_main_t *nm, u32 timer_handle,
				     u32 session_index, u8 timer_id)
{
  TWT (tw_timer) *timer;
  u32 expected_user_handle;

  expected_user_handle =
    ((u32) timer_id << (32 - NAT_FO_TIMER_ID_BITS)) | session_index;

  if (timer_handle == NAT_FO_INVALID_TIMER_HANDLE ||
      timer_handle >= vec_len (nm->timer_wheel.timers) ||
      TW (tw_timer_handle_is_free) (&nm->timer_wheel, timer_handle))
    return 0;

  timer = pool_elt_at_index (nm->timer_wheel.timers, timer_handle);
  return timer->user_handle == expected_user_handle;
}

static_always_inline int
nat_fo_session_timer_is_active (nat_fo_main_t *nm, nat_fo_session_t *session,
				u32 session_index, u32 timer_handle)
{
  if (session->timer_id >= NAT_FO_TIMER_ID_MASK + 1)
    return 0;
  return timer_handle != NAT_FO_INVALID_TIMER_HANDLE &&
	 nat_fo_timer_handle_matches_session (nm, timer_handle, session_index,
					      session->timer_id);
}

/*
 * Останавливает timer сессии, если он все еще активен, и всегда инвалидирует
 * handle в сессии. Если handle уже stale/free, stop намеренно пропускается:
 * для clear/delete это уже желаемое состояние.
 */
static_always_inline void
nat_fo_session_stop_timer_locked (nat_fo_session_t *session)
{
  nat_fo_main_t *nm = &nat_fo_main;
  u32 timer_handle = session->timer_handle;
  u32 session_index = session - nm->sessions;

  session->timer_handle = NAT_FO_INVALID_TIMER_HANDLE;
  clib_spinlock_lock (&nm->timer_lock);
  if (nat_fo_session_timer_is_active (nm, session, session_index,
				      timer_handle))
    TW (tw_timer_stop) (&nm->timer_wheel, timer_handle);
  clib_spinlock_unlock (&nm->timer_lock);
}

/*
 * Синхронизирует timer-wheel запись с runtime-сессией. В нормальном случае
 * обновляет существующий timer, но если handle оказался stale/free, создает
 * новый timer для живой сессии.
 */
static_always_inline void
nat_fo_session_refresh_timer_locked (nat_fo_session_t *session, u64 interval)
{
  nat_fo_main_t *nm = &nat_fo_main;
  u32 timer_handle = session->timer_handle;
  u32 session_index = session - nm->sessions;

  clib_spinlock_lock (&nm->timer_lock);
  if (nat_fo_session_timer_is_active (nm, session, session_index,
				      timer_handle))
    {
      TW (tw_timer_update) (&nm->timer_wheel, timer_handle, interval);
      clib_spinlock_unlock (&nm->timer_lock);
      return;
    }

  session->timer_handle =
    TW (tw_timer_start) (&nm->timer_wheel, session_index, session->timer_id,
			 interval);
  clib_spinlock_unlock (&nm->timer_lock);
}

/*
 * Возвращает размер shm-региона, в котором лежат заголовок и сессионные слоты.
 */
static_always_inline uword
nat_fo_shm_size (void)
{
  return sizeof (nat_fo_shm_header_t) +
	 (NAT_FO_SHM_MAX_SESSIONS * sizeof (nat_fo_shm_session_t));
}

/*
 * Обнуляет durable-запись сессии в shm.
 */
static_always_inline void
nat_fo_shm_clear_session (nat_fo_shm_session_t *shm_session)
{
  clib_memset (shm_session, 0, sizeof (*shm_session));
}

/*
 * Проверяет, что durable-запись сессии занята.
 */
static_always_inline int
nat_fo_shm_session_is_active (const nat_fo_shm_session_t *shm_session)
{
  return shm_session->in_use != 0;
}

/*
 * Проверяет, истекла ли durable-запись сессии.
 */
static_always_inline int
nat_fo_shm_session_is_expired (const nat_fo_shm_session_t *shm_session,
				      u64 now_ns)
{
  return shm_session->expire_at_ns <= now_ns;
}

/*
 * Возвращает слот durable-сессии по индексу или NULL, если индекс невалиден.
 */
static_always_inline nat_fo_shm_session_t *
nat_fo_get_shm_session (u32 shm_index)
{
  nat_fo_main_t *nm = &nat_fo_main;

  if (!nm->shm_sessions || shm_index >= NAT_FO_SHM_MAX_SESSIONS)
    return 0;

  return &nm->shm_sessions[shm_index];
}

static_always_inline void
nat_fo_decode_session_ref (u64 value, u32 *session_index, u32 *generation)
{
  nat_fo_decode_session_value (value, session_index, generation);
}

/*
 * Проверяет ссылку из hash-таблицы после взятия stripe lock конкретной сессии.
 */
static nat_fo_session_t *
nat_fo_get_session_by_ref_locked (u32 session_index, u32 generation)
{
  nat_fo_main_t *nm = &nat_fo_main;
  nat_fo_session_t *session;

  if (session_index >= vec_len (nm->sessions))
    return 0;
  if (session_index >= vec_len (nm->session_in_use) ||
      !nm->session_in_use[session_index])
    return 0;
  if (session_index >= vec_len (nm->session_generations) ||
      nm->session_generations[session_index] != generation)
    return 0;

  session = pool_elt_at_index (nm->sessions, session_index);
  if (session->generation != generation)
    return 0;
  return session;
}

static nat_fo_session_t *
nat_fo_get_session_by_index_locked (u32 session_index)
{
  nat_fo_main_t *nm = &nat_fo_main;
  nat_fo_session_t *session;

  if (session_index >= vec_len (nm->sessions))
    return 0;
  if (session_index >= vec_len (nm->session_in_use) ||
      !nm->session_in_use[session_index])
    return 0;

  session = pool_elt_at_index (nm->sessions, session_index);
  return session;
}

static_always_inline int
nat_fo_pool_get_session (nat_fo_session_t **session, u32 *session_index)
{
  nat_fo_main_t *nm = &nat_fo_main;

  clib_spinlock_lock (&nm->pool_alloc_lock);
  pool_get_zero (nm->sessions, *session);
  *session_index = *session - nm->sessions;
  clib_spinlock_unlock (&nm->pool_alloc_lock);
  return 0;
}

static_always_inline void
nat_fo_pool_put_session (u32 session_index)
{
  nat_fo_main_t *nm = &nat_fo_main;

  clib_spinlock_lock (&nm->pool_alloc_lock);
  if (session_index < vec_len (nm->sessions) &&
      !pool_is_free_index (nm->sessions, session_index))
    pool_put_index (nm->sessions, session_index);
  clib_spinlock_unlock (&nm->pool_alloc_lock);
}

static_always_inline void
nat_fo_pool_foreach_index_copy (u32 **session_indices)
{
  nat_fo_main_t *nm = &nat_fo_main;
  u32 session_index;

  clib_spinlock_lock (&nm->pool_alloc_lock);
  pool_foreach_index (session_index, nm->sessions)
    vec_add1 (*session_indices, session_index);
  clib_spinlock_unlock (&nm->pool_alloc_lock);
}

/*
 * Выделяет свободный durable-слот для новой сессии.
 */
static u32
nat_fo_shm_alloc_session_slot_locked (void)
{
  nat_fo_main_t *nm = &nat_fo_main;
  u32 i;

  if (!nm->shm_sessions)
    return NAT_FO_INVALID_SHM_INDEX;

  for (i = 0; i < NAT_FO_SHM_MAX_SESSIONS; i++)
    if (!nat_fo_shm_session_is_active (&nm->shm_sessions[i]))
      return i;

  return NAT_FO_INVALID_SHM_INDEX;
}

/*
 * Заполняет shm-слот новой сессией и делает его видимым для recovery.
 */
static void
nat_fo_shm_write_session_locked (u32 shm_index, u8 proto,
				 ip4_address_t internal_ip,
				 u16 internal_port,
				 ip4_address_t public_ip,
				 u16 public_port,
				 ip4_address_t remote_ip,
				 u16 remote_port,
				 u32 generation, u64 expire_at_ns)
{
  nat_fo_shm_session_t *shm_session = nat_fo_get_shm_session (shm_index);

  if (!shm_session)
    return;

  nat_fo_shm_clear_session (shm_session);
  shm_session->proto = proto;
  shm_session->internal_ip = internal_ip;
  shm_session->internal_port = internal_port;
  shm_session->public_ip = public_ip;
  shm_session->public_port = public_port;
  shm_session->remote_ip = remote_ip;
  shm_session->remote_port = remote_port;
  shm_session->generation = generation;
  shm_session->expire_at_ns = expire_at_ns;
  CLIB_MEMORY_STORE_BARRIER ();
  shm_session->in_use = 1;
}

/*
 * Удаляет durable-сессию из shm.
 */
static void
nat_fo_shm_delete_session_locked (u32 shm_index)
{
  nat_fo_shm_session_t *shm_session = nat_fo_get_shm_session (shm_index);

  if (!shm_session)
    return;

  nat_fo_shm_clear_session (shm_session);
}

/*
 * Обновляет durable TTL в shm и синхронизирует runtime-сессию.
 */
static_always_inline void
nat_fo_refresh_session_locked (nat_fo_session_t *session, f64 now)
{
  nat_fo_shm_session_t *shm_session;
  u64 expire_at_ns;

  if (!nat_fo_ha_ensure_active ())
    return;

  if ((session->exp_time - now) >= NAT_FO_CRITICAL_TIME)
    return;

  expire_at_ns = nat_fo_monotonic_time_ns () +
		 ((u64) NAT_FO_TTL * NAT_FO_NSEC_PER_SEC);
  session->exp_time = now + NAT_FO_TTL;
  shm_session = nat_fo_get_shm_session (session->shm_index);
  if (shm_session && nat_fo_shm_session_is_active (shm_session))
    shm_session->expire_at_ns = expire_at_ns;
  nat_fo_ha_refresh_heartbeat ();

  nat_fo_session_refresh_timer_locked (session,
				       nat_fo_timer_interval_ticks (NAT_FO_TTL));
}

/*
 * Добавляет runtime-сессию из durable shm-слота в pool, hash-таблицы и timer wheel.
 */
static int
nat_fo_install_runtime_session_from_shm_locked (u32 shm_index, f64 now,
					 nat_fo_session_t **session_result)
{
  nat_fo_main_t *nm = &nat_fo_main;
  nat_fo_shm_session_t *shm_session = nat_fo_get_shm_session (shm_index);
  nat_fo_session_t *session;
  nat_fo_in2out_key_t in2out_key;
  nat_fo_out2in_key_t out2in_key;
  clib_bihash_kv_24_8_t in2out_kv;
  clib_bihash_kv_24_8_t out2in_kv;
  u32 session_index;
  u64 encoded_value;
  u64 now_ns;
  f64 remaining_seconds;
  int rv_in;
  int rv_out;

  if (!shm_session || !nat_fo_shm_session_is_active (shm_session))
    return -1;

  now_ns = nat_fo_monotonic_time_ns ();
  if (nat_fo_shm_session_is_expired (shm_session, now_ns))
    return -1;

  remaining_seconds =
    (f64) (shm_session->expire_at_ns - now_ns) / (f64) NAT_FO_NSEC_PER_SEC;

  nat_fo_pool_get_session (&session, &session_index);
  nat_fo_session_lock (session_index);

  session->proto = shm_session->proto;
  session->internal_ip = shm_session->internal_ip;
  session->internal_port = shm_session->internal_port;
  session->public_ip = shm_session->public_ip;
  session->public_port = shm_session->public_port;
  session->remote_ip = shm_session->remote_ip;
  session->remote_port = shm_session->remote_port;
  session->generation = shm_session->generation;
  session->shm_index = shm_index;
  session->timer_id = (u8) (session->generation & NAT_FO_TIMER_ID_MASK);
  nat_fo_session_calc_csum_deltas (session);
  session->exp_time = now + remaining_seconds;
  clib_spinlock_lock (&nm->timer_lock);
  session->timer_handle = TW (tw_timer_start) (
    &nm->timer_wheel, session_index, session->timer_id,
    nat_fo_timer_interval_ticks (remaining_seconds));
  clib_spinlock_unlock (&nm->timer_lock);

  nat_fo_fill_in2out_key_from_session (session, &in2out_key);
  nat_fo_fill_out2in_key_from_session (session, &out2in_key);
  nat_fo_build_in2out_kv (&in2out_key, &in2out_kv);
  nat_fo_build_out2in_kv (&out2in_key, &out2in_kv);
  encoded_value = nat_fo_encode_session_value (session_index, session->generation);
  in2out_kv.value = encoded_value;
  out2in_kv.value = encoded_value;
  nm->session_generations[session_index] = session->generation;
  CLIB_MEMORY_STORE_BARRIER ();
  nm->session_in_use[session_index] = 1;
  session->in_use = 1;

  rv_in = clib_bihash_add_del_24_8 (&nm->in2out, &in2out_kv, 1);
  rv_out = clib_bihash_add_del_24_8 (&nm->out2in, &out2in_kv, 1);
  if (rv_in || rv_out)
    {
      if (!rv_in)
	(void) clib_bihash_add_del_24_8 (&nm->in2out, &in2out_kv, 0);
      if (!rv_out)
	(void) clib_bihash_add_del_24_8 (&nm->out2in, &out2in_kv, 0);
      nat_fo_session_stop_timer_locked (session);
      session->in_use = 0;
      session->generation = 0;
      nm->session_in_use[session_index] = 0;
      nm->session_generations[session_index] = 0;
      nat_fo_pool_put_session (session_index);
      nat_fo_session_unlock (session_index);
      return -1;
    }

  if (session_result)
    *session_result = session;
  nat_fo_session_unlock (session_index);
  return 0;
}

/*
 * Удаляет сессию по индексу из обеих таблиц, shm и освобождает ее в pool.
 */
static void
nat_fo_session_delete_by_index_locked (u32 session_index, int stop_timer,
				       int clear_shm)
{
  nat_fo_main_t *nm = &nat_fo_main;
  nat_fo_session_t *session;
  nat_fo_in2out_key_t in2out_key;
  nat_fo_out2in_key_t out2in_key;
  clib_bihash_kv_24_8_t in2out_kv;
  clib_bihash_kv_24_8_t out2in_kv;

  session = nat_fo_get_session_by_index_locked (session_index);
  if (!session)
    return;
  nat_fo_fill_in2out_key_from_session (session, &in2out_key);
  nat_fo_fill_out2in_key_from_session (session, &out2in_key);
  nat_fo_build_in2out_kv (&in2out_key, &in2out_kv);
  nat_fo_build_out2in_kv (&out2in_key, &out2in_kv);

  (void) clib_bihash_add_del_24_8 (&nm->in2out, &in2out_kv, 0);
  (void) clib_bihash_add_del_24_8 (&nm->out2in, &out2in_kv, 0);

  if (stop_timer)
    nat_fo_session_stop_timer_locked (session);
  else
    session->timer_handle = NAT_FO_INVALID_TIMER_HANDLE;

  if (clear_shm)
    nat_fo_shm_delete_session_locked (session->shm_index);
  session->in_use = 0;
  session->generation = 0;
  nm->session_in_use[session_index] = 0;
  nm->session_generations[session_index] = 0;
  nat_fo_pool_put_session (session_index);
}

/*
 * Удаляет все сессии по списку индексов.
 */
static void
nat_fo_delete_sessions_vector_locked (u32 *session_indices, int stop_timers,
				      int clear_shm)
{
  u32 i;

  for (i = 0; i < vec_len (session_indices); i++)
    nat_fo_session_delete_by_index_locked (session_indices[i], stop_timers,
					   clear_shm);
}

/*
 * Очищает runtime-сессии и durable shm под create_lock и всеми session locks.
 */
static void
nat_fo_clear_sessions_locked (int clear_shm)
{
  nat_fo_main_t *nm = &nat_fo_main;
  u32 *session_indices = 0;

  nat_fo_pool_foreach_index_copy (&session_indices);
  nat_fo_delete_sessions_vector_locked (session_indices, 1, clear_shm);
  if (nm->session_in_use)
    clib_memset (nm->session_in_use, 0, vec_len (nm->session_in_use));
  if (nm->session_generations)
    clib_memset (nm->session_generations, 0,
		 vec_len (nm->session_generations) *
		   sizeof (nm->session_generations[0]));
  if (clear_shm && nm->shm_sessions)
    clib_memset (nm->shm_sessions, 0,
		 NAT_FO_SHM_MAX_SESSIONS * sizeof (nm->shm_sessions[0]));
  if (clear_shm && nm->shm_header)
    {
      nm->shm_header->recovered_sessions = 0;
      nm->shm_header->expired_sessions = 0;
    }
  vec_free (session_indices);
}

/*
 * Пытается найти и вернуть живую outbound-сессию по ключу in2out.
 */
static int
nat_fo_lookup_outbound_locked (f64 now, const nat_fo_in2out_key_t *key,
			       ip4_address_t *public_ip, u16 *public_port,
			       ip_csum_t *l3_csum_delta,
			       ip_csum_t *l4_csum_delta)
{
  nat_fo_main_t *nm = &nat_fo_main;
  clib_bihash_kv_24_8_t search_kv;
  clib_bihash_kv_24_8_t value_kv;
  nat_fo_session_t *session;
  u32 session_index;
  u32 generation;

  nat_fo_build_in2out_kv (key, &search_kv);
  if (clib_bihash_search_24_8 (&nm->in2out, &search_kv, &value_kv))
    return -1;

  nat_fo_decode_session_ref (value_kv.value, &session_index, &generation);
  nat_fo_session_lock (session_index);
  session = nat_fo_get_session_by_ref_locked (session_index, generation);
  if (!session)
    {
      nat_fo_session_unlock (session_index);
      return -1;
    }

  if (session->exp_time <= now)
    {
      nat_fo_session_delete_by_index_locked (session_index, 1, 1);
      nat_fo_session_unlock (session_index);
      return -1;
    }
  if (!nat_fo_ha_ensure_active ())
    {
      nat_fo_session_unlock (session_index);
      return -1;
    }

  nat_fo_refresh_session_locked (session, now);
  *public_ip = session->public_ip;
  *public_port = session->public_port;
  *l3_csum_delta = session->l3_csum_delta_i2o;
  *l4_csum_delta = session->l4_csum_delta_i2o;
  nat_fo_session_unlock (session_index);
  return 0;
}

/*
 * Проверяет, свободен ли кандидат out2in, и удаляет протухший stale при необходимости.
 */
static int
nat_fo_out2in_candidate_busy_locked (f64 now, const nat_fo_out2in_key_t *key)
{
  nat_fo_main_t *nm = &nat_fo_main;
  clib_bihash_kv_24_8_t search_kv;
  clib_bihash_kv_24_8_t value_kv;
  nat_fo_session_t *session;
  u32 session_index;
  u32 generation;

  nat_fo_build_out2in_kv (key, &search_kv);
  if (clib_bihash_search_24_8 (&nm->out2in, &search_kv, &value_kv))
    return 0;

  nat_fo_decode_session_ref (value_kv.value, &session_index, &generation);
  nat_fo_session_lock (session_index);
  session = nat_fo_get_session_by_ref_locked (session_index, generation);
  if (!session)
    {
      nat_fo_session_unlock (session_index);
      return 0;
    }

  if (session->exp_time <= now)
    {
      nat_fo_session_delete_by_index_locked (session_index, 1, 1);
      nat_fo_session_unlock (session_index);
      return 0;
    }

  nat_fo_session_unlock (session_index);
  return 1;
}

/*
 * Инициализирует persistent shm-регион для durable-сессий.
 */
static clib_error_t *
nat_fo_shm_init (void)
{
  nat_fo_main_t *nm = &nat_fo_main;
  nat_fo_shm_header_t *header;
  void *addr;
  uword size = nat_fo_shm_size ();
  int fd;

  fd = shm_open (NAT_FO_SHM_PATH, O_CREAT | O_RDWR, 0600);
  if (fd < 0)
    return clib_error_return_unix (0, "shm_open(%s)", NAT_FO_SHM_PATH);

  if (ftruncate (fd, size) < 0)
    {
      close (fd);
      return clib_error_return_unix (0, "ftruncate(%s)", NAT_FO_SHM_PATH);
    }

  addr = mmap (0, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  if (addr == MAP_FAILED)
    {
      close (fd);
      return clib_error_return_unix (0, "mmap(%s)", NAT_FO_SHM_PATH);
    }

  nm->shm_fd = fd;
  nm->shm_header = (nat_fo_shm_header_t *) addr;
  nm->shm_sessions = (nat_fo_shm_session_t *) (nm->shm_header + 1);

  header = nm->shm_header;
  if (header->magic != NAT_FO_SHM_MAGIC ||
      header->version != NAT_FO_SHM_VERSION ||
      header->max_sessions != NAT_FO_SHM_MAX_SESSIONS)
    {
      clib_memset (addr, 0, size);
      header->magic = NAT_FO_SHM_MAGIC;
      header->version = NAT_FO_SHM_VERSION;
      header->max_sessions = NAT_FO_SHM_MAX_SESSIONS;
      header->next_session_generation = nm->next_session_generation;
      header->recovered_sessions = 0;
      header->expired_sessions = 0;
      header->owner_pid = 0;
      header->owner_epoch = 0;
      header->owner_heartbeat_ns = 0;
    }
  else
    {
      nm->next_session_generation = header->next_session_generation;
      if (nm->next_session_generation == 0)
	nm->next_session_generation = 1;
      header->next_session_generation = nm->next_session_generation;
    }

  return 0;
}

/*
 * Поднимает runtime-индексы из durable shm, пропуская уже протухшие записи.
 */
static clib_error_t *
nat_fo_recover_sessions_from_shm (vlib_main_t *vm)
{
  nat_fo_main_t *nm = &nat_fo_main;
  u64 now_ns;
  f64 now;
  u32 recovered = 0;
  u32 expired = 0;
  u32 i;

  if (!nm->shm_header || !nm->shm_sessions)
    return 0;

  now = vlib_time_now (vm);
  now_ns = nat_fo_monotonic_time_ns ();

  for (i = 0; i < NAT_FO_SHM_MAX_SESSIONS; i++)
    {
      nat_fo_shm_session_t *shm_session = &nm->shm_sessions[i];

      if (!nat_fo_shm_session_is_active (shm_session))
	continue;

      if (nat_fo_shm_session_is_expired (shm_session, now_ns))
	{
	  nat_fo_shm_clear_session (shm_session);
	  expired++;
	  continue;
	}

      if (nat_fo_install_runtime_session_from_shm_locked (i, now, 0))
	{
	  nat_fo_shm_clear_session (shm_session);
	  expired++;
	  continue;
	}

      recovered++;
    }
  nm->shm_header->recovered_sessions = recovered;
  nm->shm_header->expired_sessions = expired;
  return 0;
}

/*
 * Возвращает существующую outbound-сессию или создает новую.
 */
int
nat_fo_get_or_create_outbound (f64 now, u8 proto, ip4_address_t internal_ip,
			       u16 internal_port, ip4_address_t remote_ip,
			       u16 remote_port, ip4_address_t *public_ip,
			       u16 *public_port, ip_csum_t *l3_csum_delta,
			       ip_csum_t *l4_csum_delta)
{
  nat_fo_main_t *nm = &nat_fo_main;
  nat_fo_in2out_key_t in2out_key = {
    .proto = proto,
    .internal_ip = internal_ip,
    .internal_port = internal_port,
    .remote_ip = remote_ip,
    .remote_port = remote_port,
  };
  nat_fo_out2in_key_t out2in_key;
  nat_fo_session_t *session;
  ip4_address_t selected_public_ip;
  u32 generation;
  u32 shm_index;
  u16 selected_public_port;
  u64 expire_at_ns;

  if (!nat_fo_ha_ensure_active ())
    return -1;

  if (!nat_fo_lookup_outbound_locked (now, &in2out_key, public_ip, public_port,
				      l3_csum_delta, l4_csum_delta))
    return 0;

  clib_spinlock_lock (&nm->create_lock);

  if (!nat_fo_lookup_outbound_locked (now, &in2out_key, public_ip, public_port,
				      l3_csum_delta, l4_csum_delta))
    {
      clib_spinlock_unlock (&nm->create_lock);
      return 0;
    }

  if (nat_fo_alloc_outbound_translation (&in2out_key, &selected_public_ip,
					 &selected_public_port))
    {
      clib_spinlock_unlock (&nm->create_lock);
      return -1;
    }

  out2in_key.proto = proto;
  out2in_key.public_ip = selected_public_ip;
  out2in_key.public_port = selected_public_port;
  out2in_key.remote_ip = remote_ip;
  out2in_key.remote_port = remote_port;

  if (nat_fo_out2in_candidate_busy_locked (now, &out2in_key))
    {
      clib_spinlock_unlock (&nm->create_lock);
      return -1;
    }

  if (!nat_fo_ha_ensure_active () || nat_fo_shm_lock () < 0)
    {
      clib_spinlock_unlock (&nm->create_lock);
      return -1;
    }

  shm_index = nat_fo_shm_alloc_session_slot_locked ();
  if (shm_index == NAT_FO_INVALID_SHM_INDEX)
    {
      nat_fo_shm_unlock ();
      clib_spinlock_unlock (&nm->create_lock);
      return -1;
    }

  generation = ++nm->next_session_generation;
  if (generation == 0)
    generation = ++nm->next_session_generation;
  if (nm->shm_header)
    nm->shm_header->next_session_generation = nm->next_session_generation;

  expire_at_ns = nat_fo_monotonic_time_ns () +
		 ((u64) NAT_FO_TTL * NAT_FO_NSEC_PER_SEC);
  nat_fo_shm_write_session_locked (shm_index, proto, internal_ip,
				   internal_port, selected_public_ip,
				   selected_public_port, remote_ip,
				   remote_port, generation, expire_at_ns);
  nat_fo_ha_refresh_heartbeat ();
  nat_fo_shm_unlock ();

  if (nat_fo_install_runtime_session_from_shm_locked (shm_index, now,
					      &session))
    {
      nat_fo_shm_delete_session_locked (shm_index);
      clib_spinlock_unlock (&nm->create_lock);
      return -1;
    }

  *public_ip = session->public_ip;
  *public_port = session->public_port;
  *l3_csum_delta = session->l3_csum_delta_i2o;
  *l4_csum_delta = session->l4_csum_delta_i2o;
  clib_spinlock_unlock (&nm->create_lock);
  return 0;
}

/*
 * Ищет inbound-сессию по публичной стороне.
 */
int
nat_fo_lookup_inbound (f64 now, u8 proto, ip4_address_t public_ip,
	       u16 public_port, ip4_address_t remote_ip,
	       u16 remote_port, ip4_address_t *internal_ip,
	       u16 *internal_port, ip_csum_t *l3_csum_delta,
	       ip_csum_t *l4_csum_delta)
{
  nat_fo_main_t *nm = &nat_fo_main;
  nat_fo_out2in_key_t out2in_key = {
    .proto = proto,
    .public_ip = public_ip,
    .public_port = public_port,
    .remote_ip = remote_ip,
    .remote_port = remote_port,
  };
  clib_bihash_kv_24_8_t search_kv;
  clib_bihash_kv_24_8_t value_kv;
  nat_fo_session_t *session;
  u32 session_index;
  u32 generation;

  if (!nat_fo_ha_ensure_active ())
    return -1;

  nat_fo_build_out2in_kv (&out2in_key, &search_kv);
  if (clib_bihash_search_24_8 (&nm->out2in, &search_kv, &value_kv))
    return -1;

  nat_fo_decode_session_ref (value_kv.value, &session_index, &generation);
  nat_fo_session_lock (session_index);
  session = nat_fo_get_session_by_ref_locked (session_index, generation);
  if (!session)
    {
      nat_fo_session_unlock (session_index);
      return -1;
    }

  if (session->exp_time <= now)
    {
      nat_fo_session_delete_by_index_locked (session_index, 1, 1);
      nat_fo_session_unlock (session_index);
      return -1;
    }
  if (!nat_fo_ha_ensure_active ())
    {
      nat_fo_session_unlock (session_index);
      return -1;
    }

  nat_fo_refresh_session_locked (session, now);
  *internal_ip = session->internal_ip;
  *internal_port = session->internal_port;
  *l3_csum_delta = session->l3_csum_delta_o2i;
  *l4_csum_delta = session->l4_csum_delta_o2i;
  nat_fo_session_unlock (session_index);
  return 0;
}

/*
 * Очищает все активные NAT-сессии.
 */
clib_error_t *
nat_fo_clear_sessions (void)
{
  nat_fo_main_t *nm = &nat_fo_main;

  if (!nat_fo_ha_ensure_active ())
    return clib_error_return (0, "nat_fo ha role is standby");

  clib_spinlock_lock (&nm->create_lock);
  nat_fo_lock_all_sessions ();
  nat_fo_clear_sessions_locked (1);
  if (nm->shm_header)
    {
      nm->shm_header->next_session_generation = nm->next_session_generation;
      nat_fo_ha_refresh_heartbeat ();
    }
  nat_fo_unlock_all_sessions ();
  clib_spinlock_unlock (&nm->create_lock);

  return 0;
}

/*
 * Полностью пересоздает durable shm-сегмент для тестирования recovery.
 */
clib_error_t *
nat_fo_shm_recreate (void)
{
  nat_fo_main_t *nm = &nat_fo_main;
  clib_error_t *err;
  int rv;

  clib_spinlock_lock (&nm->create_lock);
  nat_fo_lock_all_sessions ();
  nat_fo_clear_sessions_locked (1);
  if (nm->shm_header)
    munmap (nm->shm_header, nat_fo_shm_size ());
  if (nm->shm_fd >= 0)
    close (nm->shm_fd);
  nm->shm_header = 0;
  nm->shm_sessions = 0;
  nm->shm_fd = -1;

  rv = shm_unlink (NAT_FO_SHM_PATH);
  if (rv < 0 && errno != ENOENT)
    {
      nat_fo_unlock_all_sessions ();
      clib_spinlock_unlock (&nm->create_lock);
      return clib_error_return_unix (0, "shm_unlink(%s)", NAT_FO_SHM_PATH);
    }

  err = nat_fo_shm_init ();
  nm->ha_role = NAT_FO_HA_ROLE_STANDBY;
  nm->local_owner_epoch = 0;
  nat_fo_unlock_all_sessions ();
  clib_spinlock_unlock (&nm->create_lock);
  return err;
}

/*
 * Возвращает агрегированную статистику по текущим сессиям.
 */
void
nat_fo_get_stats (nat_fo_stats_t *stats)
{
  nat_fo_main_t *nm = &nat_fo_main;
  nat_fo_session_t *session;
  f64 now = vlib_time_now (nm->vlib_main);

  clib_memset (stats, 0, sizeof (*stats));
  clib_spinlock_lock (&nm->create_lock);
  nat_fo_lock_all_sessions ();
  pool_foreach (session, nm->sessions)
    {
      stats->total_entries++;
      if (session->exp_time > now)
	stats->live_sessions++;
    }
  nat_fo_unlock_all_sessions ();
  clib_spinlock_unlock (&nm->create_lock);
}

static u32
nat_fo_count_shm_sessions (void)
{
  nat_fo_main_t *nm = &nat_fo_main;
  u32 count = 0;
  u32 i;

  if (!nm->shm_sessions)
    return 0;

  for (i = 0; i < NAT_FO_SHM_MAX_SESSIONS; i++)
    if (nat_fo_shm_session_is_active (&nm->shm_sessions[i]))
      count++;

  return count;
}

clib_error_t *
nat_fo_ha_standby (void)
{
  nat_fo_main_t *nm = &nat_fo_main;
  int owns;

  clib_spinlock_lock (&nm->create_lock);
  owns = nat_fo_ha_local_owns_shm ();

  nat_fo_lock_all_sessions ();
  nat_fo_clear_sessions_locked (0);
  nat_fo_unlock_all_sessions ();

  if (owns && nat_fo_shm_lock () == 0)
    {
      nm->shm_header->owner_pid = 0;
      nm->shm_header->owner_epoch++;
      nm->shm_header->owner_heartbeat_ns = nat_fo_monotonic_time_ns ();
      nat_fo_shm_unlock ();
    }

  nm->ha_role = NAT_FO_HA_ROLE_STANDBY;
  nm->local_owner_epoch = 0;
  clib_spinlock_unlock (&nm->create_lock);
  return 0;
}

clib_error_t *
nat_fo_ha_takeover (vlib_main_t *vm)
{
  nat_fo_main_t *nm = &nat_fo_main;
  clib_error_t *err = 0;
  u64 owner_epoch;

  if (!nm->shm_header || !nm->shm_sessions)
    return clib_error_return (0, "nat_fo shm is not initialized");

  clib_spinlock_lock (&nm->create_lock);
  nat_fo_lock_all_sessions ();
  nat_fo_clear_sessions_locked (0);
  nat_fo_unlock_all_sessions ();

  if (nat_fo_shm_lock () < 0)
    {
      clib_spinlock_unlock (&nm->create_lock);
      return clib_error_return_unix (0, "flock(%s)", NAT_FO_SHM_PATH);
    }

  owner_epoch = nm->shm_header->owner_epoch + 1;
  if (owner_epoch == 0)
    owner_epoch = 1;
  nm->shm_header->owner_pid = nat_fo_local_pid ();
  nm->shm_header->owner_epoch = owner_epoch;
  nm->shm_header->owner_heartbeat_ns = nat_fo_monotonic_time_ns ();
  nm->local_owner_epoch = owner_epoch;
  nm->ha_role = NAT_FO_HA_ROLE_ACTIVE;
  nm->next_session_generation = nm->shm_header->next_session_generation;
  if (nm->next_session_generation == 0)
    nm->next_session_generation = 1;
  nat_fo_shm_unlock ();

  err = nat_fo_recover_sessions_from_shm (vm);
  if (err)
    {
      if (nat_fo_shm_lock () == 0)
	{
	  if (nm->shm_header->owner_pid == nat_fo_local_pid () &&
	      nm->shm_header->owner_epoch == nm->local_owner_epoch)
	    {
	      nm->shm_header->owner_pid = 0;
	      nm->shm_header->owner_epoch++;
	      nm->shm_header->owner_heartbeat_ns = nat_fo_monotonic_time_ns ();
	    }
	  nat_fo_shm_unlock ();
	}
      nm->ha_role = NAT_FO_HA_ROLE_STANDBY;
      nm->local_owner_epoch = 0;
    }

  clib_spinlock_unlock (&nm->create_lock);
  return err;
}

void
nat_fo_ha_get_status (nat_fo_ha_status_t *status)
{
  nat_fo_main_t *nm = &nat_fo_main;

  clib_memset (status, 0, sizeof (*status));
  status->role = nm->ha_role;
  status->local_pid = nat_fo_local_pid ();
  status->local_owner_epoch = nm->local_owner_epoch;
  if (nm->shm_header)
    {
      status->owner_pid = nm->shm_header->owner_pid;
      status->owner_epoch = nm->shm_header->owner_epoch;
      status->owner_heartbeat_ns = nm->shm_header->owner_heartbeat_ns;
      status->owner_alive = nat_fo_ha_owner_alive (status->owner_pid);
      status->shm_sessions = nat_fo_count_shm_sessions ();
    }
  nat_fo_get_stats (&status->local_stats);
}

/*
 * Обрабатывает один истекший timer-wheel event.
 */
static void
nat_fo_process_expired_timer_locked (u32 event, f64 now)
{
  nat_fo_session_t *session;
  u32 session_index = event & NAT_FO_TIMER_POOL_MASK;
  u8 timer_id = (u8) (event >> (32 - NAT_FO_TIMER_ID_BITS));

  session = nat_fo_get_session_by_index_locked (session_index);
  if (!session)
    return;
  if (session->timer_id != timer_id)
    return;
  if (session->exp_time > now)
    return;

  session->timer_handle = NAT_FO_INVALID_TIMER_HANDLE;
  nat_fo_session_delete_by_index_locked (session_index, 0, 1);
}

/*
 * Фоновый процесс истечения TTL, который чистит сессии по timer wheel.
 */
uword
nat_fo_timer_process (vlib_main_t *vm, vlib_node_runtime_t *rt,
		      vlib_frame_t *f)
{
  nat_fo_main_t *nm = &nat_fo_main;
  u32 *expired = 0;

  CLIB_UNUSED (vlib_node_runtime_t * _) = rt;
  CLIB_UNUSED (vlib_frame_t * __) = f;

  while (1)
    {
      f64 now;
      u32 *event;

      vlib_process_wait_for_event_or_clock (vm, NAT_FO_TIMER_POLL_INTERVAL);
      (void) vlib_process_get_events (vm, 0);

      if (!nat_fo_ha_ensure_active ())
	continue;

      nat_fo_ha_refresh_heartbeat ();
      now = vlib_time_now (vm);
      clib_spinlock_lock (&nm->timer_lock);
      expired =
	TW (tw_timer_expire_timers_vec) (&nm->timer_wheel, now, expired);
      clib_spinlock_unlock (&nm->timer_lock);
      if (expired)
	{
	  vec_foreach (event, expired)
	    {
	      u32 session_index = *event & NAT_FO_TIMER_POOL_MASK;
	      nat_fo_session_lock (session_index);
	      nat_fo_process_expired_timer_locked (*event, now);
	      nat_fo_session_unlock (session_index);
	    }
	  vec_set_len (expired, 0);
	}
    }

  return 0;
}

/*
 * Инициализирует runtime-индексы. Durable shm поднимается только на takeover.
 */
clib_error_t *
nat_fo_session_subsystem_init (vlib_main_t *vm)
{
  nat_fo_main_t *nm = &nat_fo_main;
  clib_error_t *err;

  err = nat_fo_shm_init ();
  if (err)
    return err;

  clib_bihash_init_24_8 (&nm->in2out, "nat_fo-in2out", NAT_FO_IN2OUT_BUCKETS,
			 NAT_FO_BIHASH_MEMORY);
  clib_bihash_init_24_8 (&nm->out2in, "nat_fo-out2in", NAT_FO_OUT2IN_BUCKETS,
			 NAT_FO_BIHASH_MEMORY);

  pool_alloc (nm->sessions, NAT_FO_SHM_MAX_SESSIONS);
  vec_validate_init_empty (nm->session_in_use, NAT_FO_SHM_MAX_SESSIONS - 1, 0);
  vec_validate_init_empty (nm->session_generations,
			   NAT_FO_SHM_MAX_SESSIONS - 1, 0);

  TW (tw_timer_wheel_init) (&nm->timer_wheel, 0, 1.0, ~0);
  nm->timer_wheel.last_run_time = vlib_time_now (vm);

  nm->timer_process_node_index =
    vlib_process_create (vm, "nat-fo-timer-process", nat_fo_timer_process, 16);
  if (nm->timer_process_node_index == ~0)
    return clib_error_return (0, "failed to create timer process");

  return 0;
}
