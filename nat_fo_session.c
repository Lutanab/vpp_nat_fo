/* SPDX-License-Identifier: Apache-2.0 */

#include <errno.h>
#include <fcntl.h>
#include <nat_fo/nat_fo.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define NAT_FO_TIMER_ID_BITS LOG2_TW_TIMERS_PER_OBJECT
#define NAT_FO_TIMER_ID_MASK ((1u << NAT_FO_TIMER_ID_BITS) - 1u)
#define NAT_FO_TIMER_POOL_MASK ((1u << (32 - NAT_FO_TIMER_ID_BITS)) - 1u)
#define NAT_FO_NSEC_PER_SEC 1000000000ULL

static clib_error_t *nat_fo_shm_init (void);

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

/*
 * Преобразует интервал в секундах в интервал таймера в тиках с защитой от нуля.
 */
static_always_inline u64
nat_fo_timer_interval_ticks (f64 interval_seconds)
{
  u64 ticks = (u64) clib_max (interval_seconds, 1.0);
  return ticks == 0 ? 1 : ticks;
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
  if (nat_fo_session_timer_is_active (nm, session, session_index,
				      timer_handle))
    TW (tw_timer_stop) (&nm->timer_wheel, timer_handle);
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

  if (nat_fo_session_timer_is_active (nm, session, session_index,
				      timer_handle))
    {
      TW (tw_timer_update) (&nm->timer_wheel, timer_handle, interval);
      return;
    }

  session->timer_handle =
    TW (tw_timer_start) (&nm->timer_wheel, session_index, session->timer_id,
			 interval);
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

/*
 * Выделяет следующий публичный порт из настроенного диапазона.
 */
static int
nat_fo_reserve_public_port (u16 *port)
{
  nat_fo_main_t *nm = &nat_fo_main;
  u16 candidate;

  if (nm->public_port_start == 0 || nm->public_port_end == 0 ||
      nm->public_port_start > nm->public_port_end)
    return -1;

  clib_spinlock_lock (&nm->port_lock);

  candidate = nm->next_port;
  if (candidate < nm->public_port_start || candidate > nm->public_port_end)
    candidate = nm->public_port_start;

  *port = candidate;
  candidate++;
  if (candidate > nm->public_port_end)
    candidate = nm->public_port_start;
  nm->next_port = candidate;
  if (nm->shm_header)
    nm->shm_header->next_port = candidate;

  clib_spinlock_unlock (&nm->port_lock);
  return 0;
}

/*
 * Достает валидную сессию из pool по значению, хранящемуся в bihash.
 */
static nat_fo_session_t *
nat_fo_get_session_by_value_locked (u64 value, u32 *session_index)
{
  nat_fo_main_t *nm = &nat_fo_main;
  nat_fo_session_t *session;
  u32 index;
  u32 generation;

  nat_fo_decode_session_value (value, &index, &generation);
  if (index >= vec_len (nm->sessions))
    return 0;
  if (pool_is_free_index (nm->sessions, index))
    return 0;

  session = pool_elt_at_index (nm->sessions, index);
  if (session->generation != generation)
    return 0;

  if (session_index)
    *session_index = index;
  return session;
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

  if ((session->exp_time - now) >= NAT_FO_CRITICAL_TIME)
    return;

  expire_at_ns = nat_fo_monotonic_time_ns () +
		 ((u64) NAT_FO_TTL * NAT_FO_NSEC_PER_SEC);
  session->exp_time = now + NAT_FO_TTL;
  shm_session = nat_fo_get_shm_session (session->shm_index);
  if (shm_session && nat_fo_shm_session_is_active (shm_session))
    shm_session->expire_at_ns = expire_at_ns;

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

  pool_get_zero (nm->sessions, session);
  session_index = session - nm->sessions;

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
  session->timer_handle = TW (tw_timer_start) (
    &nm->timer_wheel, session_index, session->timer_id,
    nat_fo_timer_interval_ticks (remaining_seconds));

  nat_fo_fill_in2out_key_from_session (session, &in2out_key);
  nat_fo_fill_out2in_key_from_session (session, &out2in_key);
  nat_fo_build_in2out_kv (&in2out_key, &in2out_kv);
  nat_fo_build_out2in_kv (&out2in_key, &out2in_kv);
  encoded_value = nat_fo_encode_session_value (session_index, session->generation);
  in2out_kv.value = encoded_value;
  out2in_kv.value = encoded_value;

  rv_in = clib_bihash_add_del_24_8 (&nm->in2out, &in2out_kv, 1);
  rv_out = clib_bihash_add_del_24_8 (&nm->out2in, &out2in_kv, 1);
  if (rv_in || rv_out)
    {
      if (!rv_in)
	(void) clib_bihash_add_del_24_8 (&nm->in2out, &in2out_kv, 0);
      if (!rv_out)
	(void) clib_bihash_add_del_24_8 (&nm->out2in, &out2in_kv, 0);
      nat_fo_session_stop_timer_locked (session);
      pool_put_index (nm->sessions, session_index);
      return -1;
    }

  if (session_result)
    *session_result = session;
  return 0;
}

/*
 * Удаляет сессию по индексу из обеих таблиц, shm и освобождает ее в pool.
 */
static void
nat_fo_session_delete_by_index_locked (u32 session_index, int stop_timer)
{
  nat_fo_main_t *nm = &nat_fo_main;
  nat_fo_session_t *session;
  nat_fo_in2out_key_t in2out_key;
  nat_fo_out2in_key_t out2in_key;
  clib_bihash_kv_24_8_t in2out_kv;
  clib_bihash_kv_24_8_t out2in_kv;

  if (session_index >= vec_len (nm->sessions))
    return;
  if (pool_is_free_index (nm->sessions, session_index))
    return;

  session = pool_elt_at_index (nm->sessions, session_index);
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

  nat_fo_shm_delete_session_locked (session->shm_index);
  pool_put_index (nm->sessions, session_index);
}

/*
 * Удаляет все сессии по списку индексов.
 */
static void
nat_fo_delete_sessions_vector_locked (u32 *session_indices, int stop_timers)
{
  u32 i;

  for (i = 0; i < vec_len (session_indices); i++)
    nat_fo_session_delete_by_index_locked (session_indices[i], stop_timers);
}

/*
 * Очищает runtime-сессии и durable shm под уже взятым session_lock.
 */
static void
nat_fo_clear_sessions_locked (void)
{
  nat_fo_main_t *nm = &nat_fo_main;
  u32 *session_indices = 0;
  u32 session_index;

  pool_foreach_index (session_index, nm->sessions)
    vec_add1 (session_indices, session_index);
  nat_fo_delete_sessions_vector_locked (session_indices, 1);
  if (nm->shm_sessions)
    clib_memset (nm->shm_sessions, 0,
		 NAT_FO_SHM_MAX_SESSIONS * sizeof (nm->shm_sessions[0]));
  if (nm->shm_header)
    {
      nm->shm_header->recovered_sessions = 0;
      nm->shm_header->expired_sessions = 0;
      nm->shm_header->next_port = nm->public_port_start;
    }
  nm->next_port = nm->public_port_start;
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

  nat_fo_build_in2out_kv (key, &search_kv);
  if (clib_bihash_search_24_8 (&nm->in2out, &search_kv, &value_kv))
    return -1;

  session = nat_fo_get_session_by_value_locked (value_kv.value, &session_index);
  if (!session)
    {
      (void) clib_bihash_add_del_24_8 (&nm->in2out, &search_kv, 0);
      return -1;
    }

  if (session->exp_time <= now)
    {
      nat_fo_session_delete_by_index_locked (session_index, 1);
      return -1;
    }

  nat_fo_refresh_session_locked (session, now);
  *public_ip = session->public_ip;
  *public_port = session->public_port;
  *l3_csum_delta = session->l3_csum_delta_i2o;
  *l4_csum_delta = session->l4_csum_delta_i2o;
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

  nat_fo_build_out2in_kv (key, &search_kv);
  if (clib_bihash_search_24_8 (&nm->out2in, &search_kv, &value_kv))
    return 0;

  session = nat_fo_get_session_by_value_locked (value_kv.value, &session_index);
  if (!session)
    {
      (void) clib_bihash_add_del_24_8 (&nm->out2in, &search_kv, 0);
      return 0;
    }

  if (session->exp_time <= now)
    {
      nat_fo_session_delete_by_index_locked (session_index, 1);
      return 0;
    }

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
      header->next_port = nm->next_port;
      header->recovered_sessions = 0;
      header->expired_sessions = 0;
    }
  else
    {
      nm->next_session_generation = header->next_session_generation;
      if (nm->next_session_generation == 0)
	nm->next_session_generation = 1;
      if (header->next_port >= nm->public_port_start &&
	  header->next_port <= nm->public_port_end)
	nm->next_port = header->next_port;
      else
	nm->next_port = nm->public_port_start;
      header->next_port = nm->next_port;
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

  clib_spinlock_lock (&nm->session_lock);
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
  clib_spinlock_unlock (&nm->session_lock);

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
  u32 attempts;
  u32 max_attempts;

  if (!nm->public_addr_set)
    return -1;

  clib_spinlock_lock (&nm->session_lock);

  if (!nat_fo_lookup_outbound_locked (now, &in2out_key, public_ip, public_port,
				      l3_csum_delta, l4_csum_delta))
    {
      clib_spinlock_unlock (&nm->session_lock);
      return 0;
    }

  max_attempts = (u32) nm->public_port_end - nm->public_port_start + 1;
  for (attempts = 0; attempts < max_attempts; attempts++)
    {
      nat_fo_out2in_key_t out2in_key;
      nat_fo_session_t *session;
      u32 generation;
      u32 shm_index;
      u16 selected_public_port;
      u64 expire_at_ns;

      if (nat_fo_reserve_public_port (&selected_public_port))
	continue;

      out2in_key.proto = proto;
      out2in_key.public_ip = nm->public_addr;
      out2in_key.public_port = selected_public_port;
      out2in_key.remote_ip = remote_ip;
      out2in_key.remote_port = remote_port;

      if (nat_fo_out2in_candidate_busy_locked (now, &out2in_key))
	continue;

      shm_index = nat_fo_shm_alloc_session_slot_locked ();
      if (shm_index == NAT_FO_INVALID_SHM_INDEX)
	break;

      generation = ++nm->next_session_generation;
      if (generation == 0)
	generation = ++nm->next_session_generation;
      if (nm->shm_header)
	nm->shm_header->next_session_generation = nm->next_session_generation;

      expire_at_ns = nat_fo_monotonic_time_ns () +
		     ((u64) NAT_FO_TTL * NAT_FO_NSEC_PER_SEC);
      nat_fo_shm_write_session_locked (shm_index, proto, internal_ip,
				       internal_port, nm->public_addr,
				       selected_public_port, remote_ip,
				       remote_port, generation, expire_at_ns);

      if (nat_fo_install_runtime_session_from_shm_locked (shm_index, now,
						  &session))
	{
	  nat_fo_shm_delete_session_locked (shm_index);
	  continue;
	}

      *public_ip = session->public_ip;
      *public_port = session->public_port;
      *l3_csum_delta = session->l3_csum_delta_i2o;
      *l4_csum_delta = session->l4_csum_delta_i2o;
      clib_spinlock_unlock (&nm->session_lock);
      return 0;
    }

  clib_spinlock_unlock (&nm->session_lock);
  return -1;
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

  clib_spinlock_lock (&nm->session_lock);

  nat_fo_build_out2in_kv (&out2in_key, &search_kv);
  if (clib_bihash_search_24_8 (&nm->out2in, &search_kv, &value_kv))
    {
      clib_spinlock_unlock (&nm->session_lock);
      return -1;
    }

  session = nat_fo_get_session_by_value_locked (value_kv.value, &session_index);
  if (!session)
    {
      (void) clib_bihash_add_del_24_8 (&nm->out2in, &search_kv, 0);
      clib_spinlock_unlock (&nm->session_lock);
      return -1;
    }

  if (session->exp_time <= now)
    {
      nat_fo_session_delete_by_index_locked (session_index, 1);
      clib_spinlock_unlock (&nm->session_lock);
      return -1;
    }

  nat_fo_refresh_session_locked (session, now);
  *internal_ip = session->internal_ip;
  *internal_port = session->internal_port;
  *l3_csum_delta = session->l3_csum_delta_o2i;
  *l4_csum_delta = session->l4_csum_delta_o2i;
  clib_spinlock_unlock (&nm->session_lock);
  return 0;
}

/*
 * Очищает все активные NAT-сессии.
 */
clib_error_t *
nat_fo_clear_sessions (void)
{
  nat_fo_main_t *nm = &nat_fo_main;

  clib_spinlock_lock (&nm->session_lock);
  nat_fo_clear_sessions_locked ();
  clib_spinlock_unlock (&nm->session_lock);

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

  clib_spinlock_lock (&nm->session_lock);
  nat_fo_clear_sessions_locked ();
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
      clib_spinlock_unlock (&nm->session_lock);
      return clib_error_return_unix (0, "shm_unlink(%s)", NAT_FO_SHM_PATH);
    }

  err = nat_fo_shm_init ();
  clib_spinlock_unlock (&nm->session_lock);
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
  clib_spinlock_lock (&nm->session_lock);
  pool_foreach (session, nm->sessions)
    {
      stats->total_entries++;
      if (session->exp_time > now)
	stats->live_sessions++;
    }
  clib_spinlock_unlock (&nm->session_lock);
}

/*
 * Обрабатывает один истекший timer-wheel event.
 */
static void
nat_fo_process_expired_timer_locked (u32 event, f64 now)
{
  nat_fo_main_t *nm = &nat_fo_main;
  nat_fo_session_t *session;
  u32 session_index = event & NAT_FO_TIMER_POOL_MASK;
  u8 timer_id = (u8) (event >> (32 - NAT_FO_TIMER_ID_BITS));

  if (session_index >= vec_len (nm->sessions))
    return;
  if (pool_is_free_index (nm->sessions, session_index))
    return;

  session = pool_elt_at_index (nm->sessions, session_index);
  if (session->timer_id != timer_id)
    return;
  if (session->exp_time > now)
    return;

  session->timer_handle = NAT_FO_INVALID_TIMER_HANDLE;
  nat_fo_session_delete_by_index_locked (session_index, 0);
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

      now = vlib_time_now (vm);
      clib_spinlock_lock (&nm->session_lock);
      expired =
	TW (tw_timer_expire_timers_vec) (&nm->timer_wheel, now, expired);
      if (expired)
	{
	  vec_foreach (event, expired)
	    nat_fo_process_expired_timer_locked (*event, now);
	  vec_set_len (expired, 0);
	}
      clib_spinlock_unlock (&nm->session_lock);
    }

  return 0;
}

/*
 * Инициализирует runtime-индексы и восстанавливает их из durable shm.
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

  TW (tw_timer_wheel_init) (&nm->timer_wheel, 0, 1.0, ~0);
  nm->timer_wheel.last_run_time = vlib_time_now (vm);

  err = nat_fo_recover_sessions_from_shm (vm);
  if (err)
    return err;

  nm->timer_process_node_index =
    vlib_process_create (vm, "nat-fo-timer-process", nat_fo_timer_process, 16);
  if (nm->timer_process_node_index == ~0)
    return clib_error_return (0, "failed to create timer process");

  return 0;
}
