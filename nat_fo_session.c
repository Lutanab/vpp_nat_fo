/* SPDX-License-Identifier: Apache-2.0 */

#include <vppinfra/xxhash.h>

#include <nat_fo/nat_fo.h>

/*
 * Вычисляет хеш ключа для таблицы in2out.
 */
static_always_inline u32
nat_fo_hash_in2out_key (const nat_fo_in2out_key_t *key)
{
  u64 v0 = ((u64) key->internal_ip.as_u32 << 32) | key->remote_ip.as_u32;
  u64 v1 = ((u64) key->proto << 48) | ((u64) key->internal_port << 24) |
	   key->remote_port;
  return (u32) clib_xxhash (v0 ^ clib_xxhash (v1));
}

/*
 * Вычисляет хеш ключа для таблицы out2in.
 */
static_always_inline u32
nat_fo_hash_out2in_key (const nat_fo_out2in_key_t *key)
{
  u64 v0 = ((u64) key->public_ip.as_u32 << 32) | key->remote_ip.as_u32;
  u64 v1 = ((u64) key->proto << 48) | ((u64) key->public_port << 24) |
	   key->remote_port;
  return (u32) clib_xxhash (v0 ^ clib_xxhash (v1));
}

/*
 * Сравнивает два ключа in2out на полное совпадение.
 */
static_always_inline int
nat_fo_in2out_key_equal (const nat_fo_in2out_key_t *a,
			 const nat_fo_in2out_key_t *b)
{
  return a->proto == b->proto && a->internal_ip.as_u32 == b->internal_ip.as_u32
	 && a->internal_port == b->internal_port
	 && a->remote_ip.as_u32 == b->remote_ip.as_u32
	 && a->remote_port == b->remote_port;
}

/*
 * Сравнивает два ключа out2in на полное совпадение.
 */
static_always_inline int
nat_fo_out2in_key_equal (const nat_fo_out2in_key_t *a,
			 const nat_fo_out2in_key_t *b)
{
  return a->proto == b->proto && a->public_ip.as_u32 == b->public_ip.as_u32 &&
	 a->public_port == b->public_port &&
	 a->remote_ip.as_u32 == b->remote_ip.as_u32 &&
	 a->remote_port == b->remote_port;
}

/*
 * Вычисляет индекс бакета для ключа in2out.
 */
static_always_inline u32
nat_fo_in2out_bucket_index (const nat_fo_in2out_key_t *key)
{
  nat_fo_main_t *nm = &nat_fo_main;
  return nat_fo_hash_in2out_key (key) % nm->in2out_table.nbuckets;
}

/*
 * Вычисляет индекс бакета для ключа out2in.
 */
static_always_inline u32
nat_fo_out2in_bucket_index (const nat_fo_out2in_key_t *key)
{
  nat_fo_main_t *nm = &nat_fo_main;
  return nat_fo_hash_out2in_key (key) % nm->out2in_table.nbuckets;
}

/*
 * Захватывает пару бакетов in2out/out2in для атомарных операций с сессией.
 */
static_always_inline void
nat_fo_lock_bucket_pair (u32 in_bucket_idx, u32 out_bucket_idx)
{
  nat_fo_main_t *nm = &nat_fo_main;
  clib_spinlock_lock (&nm->in2out_table.buckets[in_bucket_idx].lock);
  clib_spinlock_lock (&nm->out2in_table.buckets[out_bucket_idx].lock);
}

/*
 * Освобождает ранее захваченную пару бакетов in2out/out2in.
 */
static_always_inline void
nat_fo_unlock_bucket_pair (u32 in_bucket_idx, u32 out_bucket_idx)
{
  nat_fo_main_t *nm = &nat_fo_main;
  clib_spinlock_unlock (&nm->out2in_table.buckets[out_bucket_idx].lock);
  clib_spinlock_unlock (&nm->in2out_table.buckets[in_bucket_idx].lock);
}

/*
 * Ищет живую сессию in2out в бакете и при необходимости продлевает ее TTL.
 */
static nat_fo_session_t *
nat_fo_find_live_in2out_locked (nat_fo_in2out_bucket_t *bucket,
				const nat_fo_in2out_key_t *key, f64 now)
{
  nat_fo_in2out_entry_t *entry;
  vec_foreach (entry, bucket->entries)
    {
      nat_fo_session_t *session;
      if (!nat_fo_in2out_key_equal (&entry->key, key))
	continue;

      session = entry->session;
      if (session->exp_time <= now)
	continue;

      if ((session->exp_time - now) < NAT_FO_CRITICAL_TIME)
	session->exp_time = now + NAT_FO_TTL;

      return session;
    }
  return 0;
}

/*
 * Ищет живую сессию out2in в бакете и при необходимости продлевает ее TTL.
 */
static nat_fo_session_t *
nat_fo_find_live_out2in_locked (nat_fo_out2in_bucket_t *bucket,
				const nat_fo_out2in_key_t *key, f64 now)
{
  nat_fo_out2in_entry_t *entry;
  vec_foreach (entry, bucket->entries)
    {
      nat_fo_session_t *session;
      if (!nat_fo_out2in_key_equal (&entry->key, key))
	continue;

      session = entry->session;
      if (session->exp_time <= now)
	continue;

      if ((session->exp_time - now) < NAT_FO_CRITICAL_TIME)
	session->exp_time = now + NAT_FO_TTL;

      return session;
    }
  return 0;
}

/*
 * Удаляет конкретную запись из бакета in2out.
 */
static int
nat_fo_remove_in2out_entry_locked (nat_fo_in2out_bucket_t *bucket,
				   const nat_fo_in2out_key_t *key,
				   nat_fo_session_t *session)
{
  u32 i;
  for (i = vec_len (bucket->entries); i > 0; i--)
    {
      u32 idx = i - 1;
      nat_fo_in2out_entry_t *entry = vec_elt_at_index (bucket->entries, idx);
      if (entry->session != session)
	continue;
      if (!nat_fo_in2out_key_equal (&entry->key, key))
	continue;
      vec_del1 (bucket->entries, idx);
      return 1;
    }
  return 0;
}

/*
 * Удаляет конкретную запись из бакета out2in.
 */
static int
nat_fo_remove_out2in_entry_locked (nat_fo_out2in_bucket_t *bucket,
				   const nat_fo_out2in_key_t *key,
				   nat_fo_session_t *session)
{
  u32 i;
  for (i = vec_len (bucket->entries); i > 0; i--)
    {
      u32 idx = i - 1;
      nat_fo_out2in_entry_t *entry = vec_elt_at_index (bucket->entries, idx);
      if (entry->session != session)
	continue;
      if (!nat_fo_out2in_key_equal (&entry->key, key))
	continue;
      vec_del1 (bucket->entries, idx);
      return 1;
    }
  return 0;
}

/*
 * Строит ключ in2out из полей существующей сессии.
 */
static_always_inline void
nat_fo_fill_in2out_key_from_session (nat_fo_session_t *session,
				     nat_fo_in2out_key_t *key)
{
  key->proto = session->proto;
  key->internal_ip = session->internal_ip;
  key->internal_port = session->internal_port;
  key->remote_ip = session->remote_ip;
  key->remote_port = session->remote_port;
}

/*
 * Строит ключ out2in из полей существующей сессии.
 */
static_always_inline void
nat_fo_fill_out2in_key_from_session (nat_fo_session_t *session,
				     nat_fo_out2in_key_t *key)
{
  key->proto = session->proto;
  key->public_ip = session->public_ip;
  key->public_port = session->public_port;
  key->remote_ip = session->remote_ip;
  key->remote_port = session->remote_port;
}

/*
 * Добавляет сессию в вектор только если ее там еще нет.
 */
static_always_inline void
nat_fo_append_unique_session (nat_fo_session_t ***sessions,
			      nat_fo_session_t *candidate)
{
  nat_fo_session_t **current = *sessions;
  u32 i;

  for (i = 0; i < vec_len (current); i++)
    if (current[i] == candidate)
      return;

  vec_add1 (current, candidate);
  *sessions = current;
}

/*
 * Собирает и удаляет истекшие записи из бакета in2out.
 */
static void
nat_fo_collect_expired_in2out_locked (nat_fo_in2out_bucket_t *bucket, f64 now,
				      nat_fo_session_t ***sessions_to_delete)
{
  u32 i;
  for (i = vec_len (bucket->entries); i > 0; i--)
    {
      u32 idx = i - 1;
      nat_fo_in2out_entry_t *entry = vec_elt_at_index (bucket->entries, idx);
      if (entry->session->exp_time > now)
	continue;

      nat_fo_append_unique_session (sessions_to_delete, entry->session);
      vec_del1 (bucket->entries, idx);
    }
}

/*
 * Собирает и удаляет истекшие записи из бакета out2in.
 */
static void
nat_fo_collect_expired_out2in_locked (nat_fo_out2in_bucket_t *bucket, f64 now,
				      nat_fo_session_t ***sessions_to_delete)
{
  u32 i;
  for (i = vec_len (bucket->entries); i > 0; i--)
    {
      u32 idx = i - 1;
      nat_fo_out2in_entry_t *entry = vec_elt_at_index (bucket->entries, idx);
      if (entry->session->exp_time > now)
	continue;

      nat_fo_append_unique_session (sessions_to_delete, entry->session);
      vec_del1 (bucket->entries, idx);
    }
}

/*
 * Резервирует следующий публичный порт из настроенного диапазона.
 */
static int
nat_fo_reserve_public_port (u16 *port)
{
  nat_fo_main_t *nm = &nat_fo_main;
  u16 candidate;

  if (nm->public_port_start > nm->public_port_end)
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
 * Удаляет сессию из обеих таблиц и освобождает ее память.
 */
void
nat_fo_session_delete (nat_fo_session_t *session)
{
  nat_fo_main_t *nm = &nat_fo_main;
  nat_fo_in2out_key_t in2out_key;
  nat_fo_out2in_key_t out2in_key;
  nat_fo_in2out_bucket_t *in_bucket;
  nat_fo_out2in_bucket_t *out_bucket;
  u32 in_bucket_idx;
  u32 out_bucket_idx;
  int removed_in;
  int removed_out;

  if (!session)
    return;

  nat_fo_fill_in2out_key_from_session (session, &in2out_key);
  nat_fo_fill_out2in_key_from_session (session, &out2in_key);

  in_bucket_idx = nat_fo_in2out_bucket_index (&in2out_key);
  out_bucket_idx = nat_fo_out2in_bucket_index (&out2in_key);
  in_bucket = vec_elt_at_index (nm->in2out_table.buckets, in_bucket_idx);
  out_bucket = vec_elt_at_index (nm->out2in_table.buckets, out_bucket_idx);

  nat_fo_lock_bucket_pair (in_bucket_idx, out_bucket_idx);
  removed_in = nat_fo_remove_in2out_entry_locked (in_bucket, &in2out_key,
						  session);
  removed_out = nat_fo_remove_out2in_entry_locked (out_bucket, &out2in_key,
						  session);
  nat_fo_unlock_bucket_pair (in_bucket_idx, out_bucket_idx);

  if (removed_in || removed_out)
    clib_mem_free (session);
}

/*
 * Возвращает существующую outbound-сессию или создает новую.
 */
int
nat_fo_get_or_create_outbound (f64 now, u8 proto, ip4_address_t internal_ip,
			       u16 internal_port, ip4_address_t remote_ip,
			       u16 remote_port, nat_fo_session_t **result)
{
  nat_fo_main_t *nm = &nat_fo_main;
  nat_fo_in2out_key_t in2out_key = {
    .proto = proto,
    .internal_ip = internal_ip,
    .internal_port = internal_port,
    .remote_ip = remote_ip,
    .remote_port = remote_port,
  };
  u32 in_bucket_idx = nat_fo_in2out_bucket_index (&in2out_key);
  nat_fo_in2out_bucket_t *in_bucket =
    vec_elt_at_index (nm->in2out_table.buckets, in_bucket_idx);
  nat_fo_session_t *session = 0;
  u32 attempts;
  u32 max_attempts;

  *result = 0;
  if (!nm->public_addr_set)
    return -1;

  clib_spinlock_lock (&in_bucket->lock);
  session = nat_fo_find_live_in2out_locked (in_bucket, &in2out_key, now);
  clib_spinlock_unlock (&in_bucket->lock);
  if (session)
    {
      *result = session;
      return 0;
    }

  max_attempts = (u32) nm->public_port_end - nm->public_port_start + 1;
  for (attempts = 0; attempts < max_attempts; attempts++)
    {
      nat_fo_out2in_key_t out2in_key;
      nat_fo_out2in_bucket_t *out_bucket;
      nat_fo_in2out_entry_t *new_in_entry;
      nat_fo_out2in_entry_t *new_out_entry;
      nat_fo_session_t **expired_sessions = 0;
      u32 out_bucket_idx;
      u16 public_port;

      if (nat_fo_reserve_public_port (&public_port))
	return -1;

      out2in_key.proto = proto;
      out2in_key.public_ip = nm->public_addr;
      out2in_key.public_port = public_port;
      out2in_key.remote_ip = remote_ip;
      out2in_key.remote_port = remote_port;
      out_bucket_idx = nat_fo_out2in_bucket_index (&out2in_key);
      out_bucket =
	vec_elt_at_index (nm->out2in_table.buckets, out_bucket_idx);

      nat_fo_lock_bucket_pair (in_bucket_idx, out_bucket_idx);
      session = nat_fo_find_live_in2out_locked (in_bucket, &in2out_key, now);
      if (session)
	{
	  nat_fo_unlock_bucket_pair (in_bucket_idx, out_bucket_idx);
	  *result = session;
	  return 0;
	}

      if (nat_fo_find_live_out2in_locked (out_bucket, &out2in_key, now))
	{
	  nat_fo_unlock_bucket_pair (in_bucket_idx, out_bucket_idx);
	  continue;
	}

      if (vec_len (in_bucket->entries) > NAT_FO_CRITICAL_BUCKET_SIZE)
	nat_fo_collect_expired_in2out_locked (in_bucket, now, &expired_sessions);
      if (vec_len (out_bucket->entries) > NAT_FO_CRITICAL_BUCKET_SIZE)
	nat_fo_collect_expired_out2in_locked (out_bucket, now, &expired_sessions);

      session = clib_mem_alloc (sizeof (*session));
      if (!session)
	{
	  nat_fo_unlock_bucket_pair (in_bucket_idx, out_bucket_idx);
	  vec_free (expired_sessions);
	  return -1;
	}

      clib_memset (session, 0, sizeof (*session));
      session->proto = proto;
      session->internal_ip = internal_ip;
      session->internal_port = internal_port;
      session->public_ip = nm->public_addr;
      session->public_port = public_port;
      session->remote_ip = remote_ip;
      session->remote_port = remote_port;
      session->exp_time = now + NAT_FO_TTL;

      vec_add2 (in_bucket->entries, new_in_entry, 1);
      new_in_entry->key = in2out_key;
      new_in_entry->session = session;

      vec_add2 (out_bucket->entries, new_out_entry, 1);
      new_out_entry->key = out2in_key;
      new_out_entry->session = session;

      nat_fo_unlock_bucket_pair (in_bucket_idx, out_bucket_idx);

      for (u32 i = 0; i < vec_len (expired_sessions); i++)
	nat_fo_session_delete (expired_sessions[i]);
      vec_free (expired_sessions);

      *result = session;
      return 0;
    }

  return -1;
}

/*
 * Ищет inbound-сессию по публичной стороне.
 */
int
nat_fo_lookup_inbound (f64 now, u8 proto, ip4_address_t public_ip,
		       u16 public_port, ip4_address_t remote_ip,
		       u16 remote_port, nat_fo_session_t **result)
{
  nat_fo_main_t *nm = &nat_fo_main;
  nat_fo_out2in_key_t out2in_key = {
    .proto = proto,
    .public_ip = public_ip,
    .public_port = public_port,
    .remote_ip = remote_ip,
    .remote_port = remote_port,
  };
  u32 out_bucket_idx = nat_fo_out2in_bucket_index (&out2in_key);
  nat_fo_out2in_bucket_t *out_bucket =
    vec_elt_at_index (nm->out2in_table.buckets, out_bucket_idx);
  nat_fo_session_t *session = 0;

  *result = 0;

  clib_spinlock_lock (&out_bucket->lock);
  session = nat_fo_find_live_out2in_locked (out_bucket, &out2in_key, now);
  clib_spinlock_unlock (&out_bucket->lock);
  if (!session)
    return -1;

  *result = session;
  return 0;
}

/*
 * Очищает все сессии NAT из таблиц.
 */
clib_error_t *
nat_fo_clear_sessions (void)
{
  nat_fo_main_t *nm = &nat_fo_main;
  nat_fo_session_t **sessions = 0;
  u32 b;

  for (b = 0; b < nm->in2out_table.nbuckets; b++)
    {
      nat_fo_in2out_bucket_t *bucket =
	vec_elt_at_index (nm->in2out_table.buckets, b);
      nat_fo_in2out_entry_t *entry;

      clib_spinlock_lock (&bucket->lock);
      vec_foreach (entry, bucket->entries)
	nat_fo_append_unique_session (&sessions, entry->session);
      clib_spinlock_unlock (&bucket->lock);
    }

  for (b = 0; b < vec_len (sessions); b++)
    nat_fo_session_delete (sessions[b]);

  vec_free (sessions);
  return 0;
}

/*
 * Считает агрегированную статистику по текущим и всем сессиям.
 */
void
nat_fo_get_stats (nat_fo_stats_t *stats)
{
  nat_fo_main_t *nm = &nat_fo_main;
  f64 now = vlib_time_now (nm->vlib_main);
  u32 b;

  clib_memset (stats, 0, sizeof (*stats));
  for (b = 0; b < nm->in2out_table.nbuckets; b++)
    {
      nat_fo_in2out_bucket_t *bucket =
	vec_elt_at_index (nm->in2out_table.buckets, b);
      nat_fo_in2out_entry_t *entry;

      clib_spinlock_lock (&bucket->lock);
      vec_foreach (entry, bucket->entries)
	{
	  stats->total_entries++;
	  if (entry->session->exp_time > now)
	    stats->live_sessions++;
	}
      clib_spinlock_unlock (&bucket->lock);
    }
}
