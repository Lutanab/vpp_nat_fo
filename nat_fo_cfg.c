/* SPDX-License-Identifier: Apache-2.0 */

#include <vnet/feature/feature.h>
#include <vnet/vnet.h>

#include <nat_fo/nat_fo.h>

/*
 * Включает или выключает feature-ноду на указанном интерфейсе.
 */
static clib_error_t *
nat_fo_set_feature_on_interface (u32 sw_if_index, u8 enable, u8 **enabled_vec,
				 char *arc_name, char *node_name)
{
  nat_fo_main_t *nm = &nat_fo_main;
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

/*
 * Назначает интерфейс в роль inside и управляет включением in2out-обработки.
 */
clib_error_t *
nat_fo_set_inside_interface (u32 sw_if_index, u8 enable)
{
  nat_fo_main_t *nm = &nat_fo_main;
  clib_error_t *err;

  if (enable && sw_if_index < vec_len (nm->outside_if_enabled) &&
      nm->outside_if_enabled[sw_if_index])
    return clib_error_return (0,
			      "interface is already configured as outside");

  err = nat_fo_set_feature_on_interface (sw_if_index, enable,
					 &nm->inside_if_enabled,
					 "ip4-unicast", "nat_fo-in2out");
  if (err)
    return err;

  return 0;
}

/*
 * Назначает интерфейс в роль outside и управляет включением out2in-обработки.
 */
clib_error_t *
nat_fo_set_outside_interface (u32 sw_if_index, u8 enable)
{
  clib_error_t *err;
  nat_fo_main_t *nm = &nat_fo_main;

  if (enable && sw_if_index < vec_len (nm->inside_if_enabled) &&
      nm->inside_if_enabled[sw_if_index])
    return clib_error_return (0,
			      "interface is already configured as inside");

  /* out2in: input path on outside interface */
  err = nat_fo_set_feature_on_interface (sw_if_index, enable,
					 &nm->outside_if_enabled,
					 "ip4-unicast", "nat_fo-out2in");
  if (err)
    return err;

  return 0;
}

/*
 * Устанавливает публичный IPv4-адрес для NAT.
 */
clib_error_t *
nat_fo_set_public_addr (ip4_address_t addr)
{
  nat_fo_main_t *nm = &nat_fo_main;
  nm->public_addr = addr;
  nm->public_addr_set = 1;
  return 0;
}

/*
 * Настраивает диапазон публичных портов для выделения сессиям.
 */
clib_error_t *
nat_fo_set_port_range (u16 start, u16 end)
{
  nat_fo_main_t *nm = &nat_fo_main;

  if (start == 0 || end == 0 || start > end)
    return clib_error_return (0, "invalid port range %u-%u", start, end);

  clib_spinlock_lock (&nm->port_lock);
  nm->public_port_start = start;
  nm->public_port_end = end;
  nm->next_port = start;
  if (nm->shm_header)
    nm->shm_header->next_port = start;
  clib_spinlock_unlock (&nm->port_lock);

  return 0;
}
