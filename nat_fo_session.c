/* SPDX-License-Identifier: Apache-2.0 */

#include <nat_fo/nat_fo.h>

#define NAT_FO_TIMER_ID_BITS LOG2_TW_TIMERS_PER_OBJECT
#define NAT_FO_TIMER_ID_MASK ((1u << NAT_FO_TIMER_ID_BITS) - 1u)
#define NAT_FO_TIMER_POOL_MASK ((1u << (32 - NAT_FO_TIMER_ID_BITS)) - 1u)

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
 * Возвращает интервал таймера в тиках с гарантией, что он не нулевой.
 */
static_always_inline u64
nat_fo_timer_interval_ticks (void)
{
  u64 ticks = (u64) NAT_FO_TTL;
  return ticks == 0 ? 1 : ticks;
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
 * Сдвигает срок жизни сессии и обновляет ее таймер.
 */
static_always_inline void
nat_fo_refresh_session_locked (nat_fo_session_t *session, f64 now)
{
  if ((session->exp_time - now) >= NAT_FO_CRITICAL_TIME)
    return;

  session->exp_time = now + NAT_FO_TTL;
  if (session->timer_handle != NAT_FO_INVALID_TIMER_HANDLE)
    TW (tw_timer_update) (&nat_fo_main.timer_wheel, session->timer_handle,
			  nat_fo_timer_interval_ticks ());
}

/*
 * Удаляет сессию по индексу из обеих таблиц и освобождает ее в pool.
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

  if (stop_timer && session->timer_handle != NAT_FO_INVALID_TIMER_HANDLE)
    TW (tw_timer_stop) (&nm->timer_wheel, session->timer_handle);

  session->timer_handle = NAT_FO_INVALID_TIMER_HANDLE;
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
 * Пытается найти и вернуть живую outbound-сессию по ключу in2out.
 */
static int
nat_fo_lookup_outbound_locked (f64 now, const nat_fo_in2out_key_t *key,
			       ip4_address_t *public_ip, u16 *public_port)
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
 * Возвращает существующую outbound-сессию или создает новую.
 */
int
nat_fo_get_or_create_outbound (f64 now, u8 proto, ip4_address_t internal_ip,
			       u16 internal_port, ip4_address_t remote_ip,
			       u16 remote_port, ip4_address_t *public_ip,
			       u16 *public_port)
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

  if (!nat_fo_lookup_outbound_locked (now, &in2out_key, public_ip, public_port))
    {
      clib_spinlock_unlock (&nm->session_lock);
      return 0;
    }

  max_attempts = (u32) nm->public_port_end - nm->public_port_start + 1;
  for (attempts = 0; attempts < max_attempts; attempts++)
    {
      nat_fo_out2in_key_t out2in_key;
      nat_fo_session_t *session;
      clib_bihash_kv_24_8_t in2out_kv;
      clib_bihash_kv_24_8_t out2in_kv;
      u32 session_index;
      u64 encoded_value;
      int rv_in;
      int rv_out;
      u16 selected_public_port;

      if (nat_fo_reserve_public_port (&selected_public_port))
	continue;

      out2in_key.proto = proto;
      out2in_key.public_ip = nm->public_addr;
      out2in_key.public_port = selected_public_port;
      out2in_key.remote_ip = remote_ip;
      out2in_key.remote_port = remote_port;

      if (nat_fo_out2in_candidate_busy_locked (now, &out2in_key))
	continue;

      pool_get_zero (nm->sessions, session);
      session_index = session - nm->sessions;

      nm->next_session_generation++;
      if (nm->next_session_generation == 0)
	nm->next_session_generation++;

      session->proto = proto;
      session->internal_ip = internal_ip;
      session->internal_port = internal_port;
      session->public_ip = nm->public_addr;
      session->public_port = selected_public_port;
      session->remote_ip = remote_ip;
      session->remote_port = remote_port;
      session->generation = nm->next_session_generation;
      session->timer_id = (u8) (session->generation & NAT_FO_TIMER_ID_MASK);
      session->exp_time = now + NAT_FO_TTL;
      session->timer_handle = TW (tw_timer_start) (
	&nm->timer_wheel, session_index, session->timer_id,
	nat_fo_timer_interval_ticks ());

      nat_fo_build_in2out_kv (&in2out_key, &in2out_kv);
      nat_fo_build_out2in_kv (&out2in_key, &out2in_kv);
      encoded_value =
	nat_fo_encode_session_value (session_index, session->generation);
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
	  if (session->timer_handle != NAT_FO_INVALID_TIMER_HANDLE)
	    TW (tw_timer_stop) (&nm->timer_wheel, session->timer_handle);
	  pool_put_index (nm->sessions, session_index);
	  continue;
	}

      *public_ip = session->public_ip;
      *public_port = session->public_port;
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
		       u16 *internal_port)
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
  u32 *session_indices = 0;
  u32 session_index;

  clib_spinlock_lock (&nm->session_lock);
  pool_foreach_index (session_index, nm->sessions)
    vec_add1 (session_indices, session_index);
  nat_fo_delete_sessions_vector_locked (session_indices, 1);
  clib_spinlock_unlock (&nm->session_lock);

  vec_free (session_indices);
  return 0;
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
 * Инициализирует таблицы сессий и фоновый процесс очистки timer wheel.
 */
clib_error_t *
nat_fo_session_subsystem_init (vlib_main_t *vm)
{
  nat_fo_main_t *nm = &nat_fo_main;

  clib_bihash_init_24_8 (&nm->in2out, "nat_fo-in2out", NAT_FO_IN2OUT_BUCKETS,
			 NAT_FO_BIHASH_MEMORY);
  clib_bihash_init_24_8 (&nm->out2in, "nat_fo-out2in", NAT_FO_OUT2IN_BUCKETS,
			 NAT_FO_BIHASH_MEMORY);

  TW (tw_timer_wheel_init) (&nm->timer_wheel, 0, 1.0, ~0);
  nm->timer_wheel.last_run_time = vlib_time_now (vm);
  nm->timer_process_node_index =
    vlib_process_create (vm, "nat-fo-timer-process", nat_fo_timer_process, 16);
  if (nm->timer_process_node_index == ~0)
    return clib_error_return (0, "failed to create timer process");

  return 0;
}
