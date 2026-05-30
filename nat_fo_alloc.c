/* SPDX-License-Identifier: Apache-2.0 */

#include <nat_fo/nat_fo.h>

static_always_inline int
nat_fo_ip4_equal (ip4_address_t a, ip4_address_t b)
{
  return a.as_u32 == b.as_u32;
}

static int
nat_fo_find_public_addr_for_internal (ip4_address_t internal_ip,
				      ip4_address_t *public_ip)
{
  nat_fo_main_t *nm = &nat_fo_main;
  nat_fo_addr_mapping_t *mapping;

  vec_foreach (mapping, nm->addr_mappings)
    {
      if (nat_fo_ip4_equal (mapping->internal_ip, internal_ip))
	{
	  *public_ip = mapping->public_ip;
	  return 0;
	}
    }

  if (!nm->public_addr_set)
    return -1;

  *public_ip = nm->public_addr;
  return 0;
}

/*
 * Selects the public side of a new outbound session.
 *
 * Benchmark mode deliberately keeps the transport port unchanged:
 * internal_ip:internal_port -> public_ip:internal_port.
 *
 * Public IP selection is intentionally centralized here. Explicit
 * internal->public mappings are preferred; the legacy global public address is
 * kept as a fallback for existing single-lane setups.
 */
int
nat_fo_alloc_outbound_translation (const nat_fo_in2out_key_t *key,
				   ip4_address_t *public_ip, u16 *public_port)
{
  if (nat_fo_find_public_addr_for_internal (key->internal_ip, public_ip))
    return -1;

  *public_port = key->internal_port;
  return 0;
}

clib_error_t *
nat_fo_set_addr_mapping (ip4_address_t internal_ip, ip4_address_t public_ip,
			 u8 enable)
{
  nat_fo_main_t *nm = &nat_fo_main;
  nat_fo_addr_mapping_t *mapping;
  u32 index;

  clib_spinlock_lock (&nm->create_lock);

  vec_foreach_index (index, nm->addr_mappings)
    {
      mapping = vec_elt_at_index (nm->addr_mappings, index);
      if (!nat_fo_ip4_equal (mapping->internal_ip, internal_ip))
	continue;

      if (!enable)
	{
	  vec_del1 (nm->addr_mappings, index);
	  clib_spinlock_unlock (&nm->create_lock);
	  return 0;
	}

      mapping->public_ip = public_ip;
      clib_spinlock_unlock (&nm->create_lock);
      return 0;
    }

  if (enable)
    {
      vec_add2 (nm->addr_mappings, mapping, 1);
      mapping->internal_ip = internal_ip;
      mapping->public_ip = public_ip;
    }

  clib_spinlock_unlock (&nm->create_lock);
  return 0;
}
