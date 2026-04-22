/* SPDX-License-Identifier: Apache-2.0 */

#include <vnet/plugin/plugin.h>
#include <vnet/feature/feature.h>
#include <vnet/vnet.h>
#include <vpp/app/version.h>
#include <vppinfra/xxhash.h>

#include <natmvp/natmvp.h>

natmvp_main_t natmvp_main;

static_always_inline u32
natmvp_hash_in2out_key (const natmvp_in2out_key_t *key)
{
  u64 v0 = ((u64) key->internal_ip.as_u32 << 32) | key->remote_ip.as_u32;
  u64 v1 = ((u64) key->proto << 48) | ((u64) key->internal_port << 24) |
	   key->remote_port;
  return (u32) clib_xxhash (v0 ^ clib_xxhash (v1));
}

static_always_inline u32
natmvp_hash_out2in_key (const natmvp_out2in_key_t *key)
{
  u64 v0 = ((u64) key->public_ip.as_u32 << 32) | key->remote_ip.as_u32;
  u64 v1 = ((u64) key->proto << 48) | ((u64) key->public_port << 24) |
	   key->remote_port;
  return (u32) clib_xxhash (v0 ^ clib_xxhash (v1));
}

static_always_inline int
natmvp_in2out_key_equal (const natmvp_in2out_key_t *a,
			 const natmvp_in2out_key_t *b)
{
  return a->proto == b->proto && a->internal_ip.as_u32 == b->internal_ip.as_u32
	 && a->internal_port == b->internal_port
	 && a->remote_ip.as_u32 == b->remote_ip.as_u32
	 && a->remote_port == b->remote_port;
}

static_always_inline int
natmvp_out2in_key_equal (const natmvp_out2in_key_t *a,
			 const natmvp_out2in_key_t *b)
{
  return a->proto == b->proto && a->public_ip.as_u32 == b->public_ip.as_u32 &&
	 a->public_port == b->public_port &&
	 a->remote_ip.as_u32 == b->remote_ip.as_u32 &&
	 a->remote_port == b->remote_port;
}

static_always_inline u32
natmvp_in2out_bucket_index (const natmvp_in2out_key_t *key)
{
  natmvp_main_t *nm = &natmvp_main;
  return natmvp_hash_in2out_key (key) % nm->in2out_table.nbuckets;
}

static_always_inline u32
natmvp_out2in_bucket_index (const natmvp_out2in_key_t *key)
{
  natmvp_main_t *nm = &natmvp_main;
  return natmvp_hash_out2in_key (key) % nm->out2in_table.nbuckets;
}

static_always_inline void
natmvp_lock_bucket_pair (u32 in_bucket_idx, u32 out_bucket_idx)
{
  natmvp_main_t *nm = &natmvp_main;
  clib_spinlock_lock (&nm->in2out_table.buckets[in_bucket_idx].lock);
  clib_spinlock_lock (&nm->out2in_table.buckets[out_bucket_idx].lock);
}

static_always_inline void
natmvp_unlock_bucket_pair (u32 in_bucket_idx, u32 out_bucket_idx)
{
  natmvp_main_t *nm = &natmvp_main;
  clib_spinlock_unlock (&nm->out2in_table.buckets[out_bucket_idx].lock);
  clib_spinlock_unlock (&nm->in2out_table.buckets[in_bucket_idx].lock);
}

static natmvp_session_t *
natmvp_find_live_in2out_locked (natmvp_in2out_bucket_t *bucket,
				const natmvp_in2out_key_t *key, f64 now)
{
  natmvp_in2out_entry_t *entry;
  vec_foreach (entry, bucket->entries)
    {
      natmvp_session_t *session;
      if (!natmvp_in2out_key_equal (&entry->key, key))
	continue;

      session = entry->session;
      if (session->exp_time <= now)
	continue;

      if ((session->exp_time - now) < NATMVP_CRITICAL_TIME)
	session->exp_time = now + NATMVP_TTL;

      return session;
    }
  return 0;
}

static natmvp_session_t *
natmvp_find_live_out2in_locked (natmvp_out2in_bucket_t *bucket,
				const natmvp_out2in_key_t *key, f64 now)
{
  natmvp_out2in_entry_t *entry;
  vec_foreach (entry, bucket->entries)
    {
      natmvp_session_t *session;
      if (!natmvp_out2in_key_equal (&entry->key, key))
	continue;

      session = entry->session;
      if (session->exp_time <= now)
	continue;

      if ((session->exp_time - now) < NATMVP_CRITICAL_TIME)
	session->exp_time = now + NATMVP_TTL;

      return session;
    }
  return 0;
}

static int
natmvp_remove_in2out_entry_locked (natmvp_in2out_bucket_t *bucket,
				   const natmvp_in2out_key_t *key,
				   natmvp_session_t *session)
{
  u32 i;
  for (i = vec_len (bucket->entries); i > 0; i--)
    {
      u32 idx = i - 1;
      natmvp_in2out_entry_t *entry = vec_elt_at_index (bucket->entries, idx);
      if (entry->session != session)
	continue;
      if (!natmvp_in2out_key_equal (&entry->key, key))
	continue;
      vec_del1 (bucket->entries, idx);
      return 1;
    }
  return 0;
}

static int
natmvp_remove_out2in_entry_locked (natmvp_out2in_bucket_t *bucket,
				   const natmvp_out2in_key_t *key,
				   natmvp_session_t *session)
{
  u32 i;
  for (i = vec_len (bucket->entries); i > 0; i--)
    {
      u32 idx = i - 1;
      natmvp_out2in_entry_t *entry = vec_elt_at_index (bucket->entries, idx);
      if (entry->session != session)
	continue;
      if (!natmvp_out2in_key_equal (&entry->key, key))
	continue;
      vec_del1 (bucket->entries, idx);
      return 1;
    }
  return 0;
}

static_always_inline void
natmvp_fill_in2out_key_from_session (natmvp_session_t *session,
				     natmvp_in2out_key_t *key)
{
  key->proto = session->proto;
  key->internal_ip = session->internal_ip;
  key->internal_port = session->internal_port;
  key->remote_ip = session->remote_ip;
  key->remote_port = session->remote_port;
}

static_always_inline void
natmvp_fill_out2in_key_from_session (natmvp_session_t *session,
				     natmvp_out2in_key_t *key)
{
  key->proto = session->proto;
  key->public_ip = session->public_ip;
  key->public_port = session->public_port;
  key->remote_ip = session->remote_ip;
  key->remote_port = session->remote_port;
}

static_always_inline void
natmvp_append_unique_session (natmvp_session_t ***sessions,
			      natmvp_session_t *candidate)
{
  natmvp_session_t **current = *sessions;
  u32 i;

  for (i = 0; i < vec_len (current); i++)
    if (current[i] == candidate)
      return;

  vec_add1 (current, candidate);
  *sessions = current;
}

static void
natmvp_collect_expired_in2out_locked (natmvp_in2out_bucket_t *bucket, f64 now,
				      natmvp_session_t ***sessions_to_delete)
{
  u32 i;
  for (i = vec_len (bucket->entries); i > 0; i--)
    {
      u32 idx = i - 1;
      natmvp_in2out_entry_t *entry = vec_elt_at_index (bucket->entries, idx);
      if (entry->session->exp_time > now)
	continue;

      natmvp_append_unique_session (sessions_to_delete, entry->session);
      vec_del1 (bucket->entries, idx);
    }
}

static void
natmvp_collect_expired_out2in_locked (natmvp_out2in_bucket_t *bucket, f64 now,
				      natmvp_session_t ***sessions_to_delete)
{
  u32 i;
  for (i = vec_len (bucket->entries); i > 0; i--)
    {
      u32 idx = i - 1;
      natmvp_out2in_entry_t *entry = vec_elt_at_index (bucket->entries, idx);
      if (entry->session->exp_time > now)
	continue;

      natmvp_append_unique_session (sessions_to_delete, entry->session);
      vec_del1 (bucket->entries, idx);
    }
}

static int
natmvp_reserve_public_port (u16 *port)
{
  natmvp_main_t *nm = &natmvp_main;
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

void
natmvp_session_delete (natmvp_session_t *session)
{
  natmvp_main_t *nm = &natmvp_main;
  natmvp_in2out_key_t in2out_key;
  natmvp_out2in_key_t out2in_key;
  natmvp_in2out_bucket_t *in_bucket;
  natmvp_out2in_bucket_t *out_bucket;
  u32 in_bucket_idx;
  u32 out_bucket_idx;
  int removed_in;
  int removed_out;

  if (!session)
    return;

  natmvp_fill_in2out_key_from_session (session, &in2out_key);
  natmvp_fill_out2in_key_from_session (session, &out2in_key);

  in_bucket_idx = natmvp_in2out_bucket_index (&in2out_key);
  out_bucket_idx = natmvp_out2in_bucket_index (&out2in_key);
  in_bucket = vec_elt_at_index (nm->in2out_table.buckets, in_bucket_idx);
  out_bucket = vec_elt_at_index (nm->out2in_table.buckets, out_bucket_idx);

  natmvp_lock_bucket_pair (in_bucket_idx, out_bucket_idx);
  removed_in = natmvp_remove_in2out_entry_locked (in_bucket, &in2out_key,
						  session);
  removed_out = natmvp_remove_out2in_entry_locked (out_bucket, &out2in_key,
						  session);
  natmvp_unlock_bucket_pair (in_bucket_idx, out_bucket_idx);

  if (removed_in || removed_out)
    clib_mem_free (session);
}

static clib_error_t *
natmvp_set_feature_on_interface (u32 sw_if_index, u8 enable, u8 **enabled_vec,
				 char *arc_name, char *node_name)
{
  natmvp_main_t *nm = &natmvp_main;
  int rv;

  if (sw_if_index >= vec_len (nm->vnet_main->interface_main.sw_interfaces) ||
      pool_is_free_index (nm->vnet_main->interface_main.sw_interfaces,
			  sw_if_index))
    return clib_error_return (0, "invalid sw_if_index %u", sw_if_index);

  vec_validate_init_empty (*enabled_vec, sw_if_index, 0);
  if (((*enabled_vec)[sw_if_index] != 0) == (enable != 0))
    return 0;

  rv = vnet_feature_enable_disable (arc_name, node_name, sw_if_index,
				    enable, 0, 0);
  if (rv)
    return clib_error_return (
      0, "vnet_feature_enable_disable(%s,%s) failed: %U", arc_name, node_name,
      format_vnet_api_errno, rv);

  (*enabled_vec)[sw_if_index] = enable ? 1 : 0;
  return 0;
}

clib_error_t *
natmvp_set_inside_interface (u32 sw_if_index, u8 enable)
{
  natmvp_main_t *nm = &natmvp_main;
  clib_error_t *err;

  if (enable && sw_if_index < vec_len (nm->outside_if_enabled) &&
      nm->outside_if_enabled[sw_if_index])
    return clib_error_return (0,
			      "interface is already configured as outside");

  err = natmvp_set_feature_on_interface (sw_if_index, enable,
					 &nm->inside_if_enabled,
					 "ip4-unicast", "natmvp-in2out");
  if (err)
    return err;

  return 0;
}

clib_error_t *
natmvp_set_outside_interface (u32 sw_if_index, u8 enable)
{
  clib_error_t *err;
  natmvp_main_t *nm = &natmvp_main;

  if (enable && sw_if_index < vec_len (nm->inside_if_enabled) &&
      nm->inside_if_enabled[sw_if_index])
    return clib_error_return (0,
			      "interface is already configured as inside");

  /* out2in: input path on outside interface */
  err = natmvp_set_feature_on_interface (sw_if_index, enable,
					 &nm->outside_if_enabled,
					 "ip4-unicast", "natmvp-out2in");
  if (err)
    return err;

  return 0;
}

clib_error_t *
natmvp_set_public_addr (ip4_address_t addr)
{
  natmvp_main_t *nm = &natmvp_main;
  nm->public_addr = addr;
  nm->public_addr_set = 1;
  return 0;
}

clib_error_t *
natmvp_set_port_range (u16 start, u16 end)
{
  natmvp_main_t *nm = &natmvp_main;

  if (start == 0 || end == 0 || start > end)
    return clib_error_return (0, "invalid port range %u-%u", start, end);

  clib_spinlock_lock (&nm->port_lock);
  nm->public_port_start = start;
  nm->public_port_end = end;
  nm->next_port = start;
  clib_spinlock_unlock (&nm->port_lock);

  return 0;
}

int
natmvp_get_or_create_outbound (f64 now, u8 proto, ip4_address_t internal_ip,
			       u16 internal_port, ip4_address_t remote_ip,
			       u16 remote_port, natmvp_session_t **result)
{
  natmvp_main_t *nm = &natmvp_main;
  natmvp_in2out_key_t in2out_key = {
    .proto = proto,
    .internal_ip = internal_ip,
    .internal_port = internal_port,
    .remote_ip = remote_ip,
    .remote_port = remote_port,
  };
  u32 in_bucket_idx = natmvp_in2out_bucket_index (&in2out_key);
  natmvp_in2out_bucket_t *in_bucket =
    vec_elt_at_index (nm->in2out_table.buckets, in_bucket_idx);
  natmvp_session_t *session = 0;
  u32 attempts;
  u32 max_attempts;

  *result = 0;
  if (!nm->public_addr_set)
    return -1;

  clib_spinlock_lock (&in_bucket->lock);
  session = natmvp_find_live_in2out_locked (in_bucket, &in2out_key, now);
  clib_spinlock_unlock (&in_bucket->lock);
  if (session)
    {
      *result = session;
      return 0;
    }

  max_attempts = (u32) nm->public_port_end - nm->public_port_start + 1;
  for (attempts = 0; attempts < max_attempts; attempts++)
    {
      natmvp_out2in_key_t out2in_key;
      natmvp_out2in_bucket_t *out_bucket;
      natmvp_in2out_entry_t *new_in_entry;
      natmvp_out2in_entry_t *new_out_entry;
      natmvp_session_t **expired_sessions = 0;
      u32 out_bucket_idx;
      u16 public_port;

      if (natmvp_reserve_public_port (&public_port))
	return -1;

      out2in_key.proto = proto;
      out2in_key.public_ip = nm->public_addr;
      out2in_key.public_port = public_port;
      out2in_key.remote_ip = remote_ip;
      out2in_key.remote_port = remote_port;
      out_bucket_idx = natmvp_out2in_bucket_index (&out2in_key);
      out_bucket =
	vec_elt_at_index (nm->out2in_table.buckets, out_bucket_idx);

      natmvp_lock_bucket_pair (in_bucket_idx, out_bucket_idx);
      session = natmvp_find_live_in2out_locked (in_bucket, &in2out_key, now);
      if (session)
	{
	  natmvp_unlock_bucket_pair (in_bucket_idx, out_bucket_idx);
	  *result = session;
	  return 0;
	}

      if (natmvp_find_live_out2in_locked (out_bucket, &out2in_key, now))
	{
	  natmvp_unlock_bucket_pair (in_bucket_idx, out_bucket_idx);
	  continue;
	}

      if (vec_len (in_bucket->entries) > NATMVP_CRITICAL_BUCKET_SIZE)
	natmvp_collect_expired_in2out_locked (in_bucket, now, &expired_sessions);
      if (vec_len (out_bucket->entries) > NATMVP_CRITICAL_BUCKET_SIZE)
	natmvp_collect_expired_out2in_locked (out_bucket, now, &expired_sessions);

      session = clib_mem_alloc (sizeof (*session));
      if (!session)
	{
	  natmvp_unlock_bucket_pair (in_bucket_idx, out_bucket_idx);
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
      session->exp_time = now + NATMVP_TTL;

      vec_add2 (in_bucket->entries, new_in_entry, 1);
      new_in_entry->key = in2out_key;
      new_in_entry->session = session;

      vec_add2 (out_bucket->entries, new_out_entry, 1);
      new_out_entry->key = out2in_key;
      new_out_entry->session = session;

      natmvp_unlock_bucket_pair (in_bucket_idx, out_bucket_idx);

      for (u32 i = 0; i < vec_len (expired_sessions); i++)
	natmvp_session_delete (expired_sessions[i]);
      vec_free (expired_sessions);

      *result = session;
      return 0;
    }

  return -1;
}

int
natmvp_lookup_inbound (f64 now, u8 proto, ip4_address_t public_ip,
		       u16 public_port, ip4_address_t remote_ip,
		       u16 remote_port, natmvp_session_t **result)
{
  natmvp_main_t *nm = &natmvp_main;
  natmvp_out2in_key_t out2in_key = {
    .proto = proto,
    .public_ip = public_ip,
    .public_port = public_port,
    .remote_ip = remote_ip,
    .remote_port = remote_port,
  };
  u32 out_bucket_idx = natmvp_out2in_bucket_index (&out2in_key);
  natmvp_out2in_bucket_t *out_bucket =
    vec_elt_at_index (nm->out2in_table.buckets, out_bucket_idx);
  natmvp_session_t *session = 0;

  *result = 0;

  clib_spinlock_lock (&out_bucket->lock);
  session = natmvp_find_live_out2in_locked (out_bucket, &out2in_key, now);
  clib_spinlock_unlock (&out_bucket->lock);
  if (!session)
    return -1;

  *result = session;
  return 0;
}

clib_error_t *
natmvp_clear_sessions (void)
{
  natmvp_main_t *nm = &natmvp_main;
  natmvp_session_t **sessions = 0;
  u32 b;

  for (b = 0; b < nm->in2out_table.nbuckets; b++)
    {
      natmvp_in2out_bucket_t *bucket =
	vec_elt_at_index (nm->in2out_table.buckets, b);
      natmvp_in2out_entry_t *entry;

      clib_spinlock_lock (&bucket->lock);
      vec_foreach (entry, bucket->entries)
	natmvp_append_unique_session (&sessions, entry->session);
      clib_spinlock_unlock (&bucket->lock);
    }

  for (b = 0; b < vec_len (sessions); b++)
    natmvp_session_delete (sessions[b]);

  vec_free (sessions);
  return 0;
}

void
natmvp_get_stats (natmvp_stats_t *stats)
{
  natmvp_main_t *nm = &natmvp_main;
  f64 now = vlib_time_now (nm->vlib_main);
  u32 b;

  clib_memset (stats, 0, sizeof (*stats));
  for (b = 0; b < nm->in2out_table.nbuckets; b++)
    {
      natmvp_in2out_bucket_t *bucket =
	vec_elt_at_index (nm->in2out_table.buckets, b);
      natmvp_in2out_entry_t *entry;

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

static clib_error_t *
natmvp_init (vlib_main_t *vm)
{
  natmvp_main_t *nm = &natmvp_main;

  clib_memset (nm, 0, sizeof (*nm));
  nm->vlib_main = vm;
  nm->vnet_main = vnet_get_main ();
  nm->in2out_table.nbuckets = NATMVP_IN2OUT_BUCKETS;
  nm->out2in_table.nbuckets = NATMVP_OUT2IN_BUCKETS;

  vec_validate (nm->in2out_table.buckets, nm->in2out_table.nbuckets - 1);
  vec_validate (nm->out2in_table.buckets, nm->out2in_table.nbuckets - 1);
  for (u32 i = 0; i < nm->in2out_table.nbuckets; i++)
    clib_spinlock_init (&nm->in2out_table.buckets[i].lock);
  for (u32 i = 0; i < nm->out2in_table.nbuckets; i++)
    clib_spinlock_init (&nm->out2in_table.buckets[i].lock);

  clib_spinlock_init (&nm->port_lock);
  nm->public_port_start = NATMVP_DEFAULT_PORT_START;
  nm->public_port_end = NATMVP_DEFAULT_PORT_END;
  nm->next_port = NATMVP_DEFAULT_PORT_START;

  return 0;
}

VLIB_INIT_FUNCTION (natmvp_init);

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "NAT MVP (stateful double-table NAT44)",
  .default_disabled = 1,
};
