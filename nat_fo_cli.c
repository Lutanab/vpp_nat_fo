/* SPDX-License-Identifier: Apache-2.0 */

#include <nat_fo/nat_fo.h>
#include <vnet/ip/format.h>

static clib_error_t *
nat_fo_set_public_addr_command_fn (vlib_main_t *vm, unformat_input_t *input,
				   vlib_cli_command_t *cmd)
{
  CLIB_UNUSED (vlib_main_t * _) = vm;
  CLIB_UNUSED (vlib_cli_command_t * __) = cmd;
  ip4_address_t addr;

  if (!unformat (input, "%U", unformat_ip4_address, &addr))
    return clib_error_return (0, "usage: nat_fo set public-addr <ip4-addr>");

  return nat_fo_set_public_addr (addr);
}

VLIB_CLI_COMMAND (nat_fo_set_public_addr_command, static) = {
  .path = "nat_fo set public-addr",
  .short_help = "nat_fo set public-addr <ip4-addr>",
  .function = nat_fo_set_public_addr_command_fn,
};

static clib_error_t *
nat_fo_map_command_fn (vlib_main_t *vm, unformat_input_t *input,
		       vlib_cli_command_t *cmd)
{
  CLIB_UNUSED (vlib_main_t * _) = vm;
  CLIB_UNUSED (vlib_cli_command_t * __) = cmd;
  ip4_address_t internal_ip;
  ip4_address_t public_ip;
  u8 internal_set = 0;
  u8 public_set = 0;
  u8 enable = 1;

  clib_memset (&internal_ip, 0, sizeof (internal_ip));
  clib_memset (&public_ip, 0, sizeof (public_ip));

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "internal %U", unformat_ip4_address, &internal_ip))
	internal_set = 1;
      else if (unformat (input, "public %U", unformat_ip4_address, &public_ip))
	public_set = 1;
      else if (unformat (input, "external %U", unformat_ip4_address,
			 &public_ip))
	public_set = 1;
      else if (unformat (input, "disable"))
	enable = 0;
      else
	break;
    }

  if (!internal_set || (enable && !public_set))
    return clib_error_return (
      0,
      "usage: nat_fo map internal <ip4-addr> <public|external> <ip4-addr> [disable]");

  return nat_fo_set_addr_mapping (internal_ip, public_ip, enable);
}

VLIB_CLI_COMMAND (nat_fo_map_command, static) = {
  .path = "nat_fo map",
  .short_help =
    "nat_fo map internal <ip4-addr> <public|external> <ip4-addr> [disable]",
  .function = nat_fo_map_command_fn,
};

static clib_error_t *
nat_fo_interface_command_fn (vlib_main_t *vm, unformat_input_t *input,
			     vlib_cli_command_t *cmd)
{
  CLIB_UNUSED (vlib_main_t * _) = vm;
  CLIB_UNUSED (vlib_cli_command_t * __) = cmd;
  nat_fo_main_t *nm = &nat_fo_main;
  u32 sw_if_index = ~0;
  u8 enable = 1;
  u8 is_inside = 0;
  u8 is_outside = 0;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "inside"))
	is_inside = 1;
      else if (unformat (input, "outside"))
	is_outside = 1;
      else if (unformat (input, "disable"))
	enable = 0;
      else if (unformat (input, "sw_if_index %u", &sw_if_index))
	;
      else if (unformat (input, "%U", unformat_vnet_sw_interface, nm->vnet_main,
			 &sw_if_index))
	;
      else
	break;
    }

  if (sw_if_index == ~0 || (is_inside == 0 && is_outside == 0) ||
      (is_inside && is_outside))
    return clib_error_return (
      0,
      "usage: nat_fo interface <inside|outside> <if-name|sw_if_index N> [disable]");

  if (is_inside)
    return nat_fo_set_inside_interface (sw_if_index, enable);
  return nat_fo_set_outside_interface (sw_if_index, enable);
}

VLIB_CLI_COMMAND (nat_fo_interface_command, static) = {
  .path = "nat_fo interface",
  .short_help =
    "nat_fo interface <inside|outside> <if-name|sw_if_index N> [disable]",
  .function = nat_fo_interface_command_fn,
};

static clib_error_t *
nat_fo_clear_sessions_command_fn (vlib_main_t *vm, unformat_input_t *input,
				  vlib_cli_command_t *cmd)
{
  CLIB_UNUSED (vlib_main_t * _) = vm;
  CLIB_UNUSED (unformat_input_t * __) = input;
  CLIB_UNUSED (vlib_cli_command_t * ___) = cmd;
  return nat_fo_clear_sessions ();
}

VLIB_CLI_COMMAND (nat_fo_clear_sessions_command, static) = {
  .path = "nat_fo clear sessions",
  .short_help = "nat_fo clear sessions",
  .function = nat_fo_clear_sessions_command_fn,
};

static clib_error_t *
nat_fo_shm_command_fn (vlib_main_t *vm, unformat_input_t *input,
		       vlib_cli_command_t *cmd)
{
  CLIB_UNUSED (vlib_main_t * _) = vm;
  CLIB_UNUSED (vlib_cli_command_t * __) = cmd;

  if (unformat (input, "clear"))
    return nat_fo_clear_sessions ();
  if (unformat (input, "unlink"))
    return nat_fo_shm_recreate ();

  return clib_error_return (0, "usage: nat_fo shm <clear|unlink>");
}

VLIB_CLI_COMMAND (nat_fo_shm_command, static) = {
  .path = "nat_fo shm",
  .short_help = "nat_fo shm <clear|unlink>",
  .function = nat_fo_shm_command_fn,
};

static void
nat_fo_ha_show_status (vlib_main_t *vm)
{
  nat_fo_ha_status_t status;

  nat_fo_ha_get_status (&status);
  vlib_cli_output (vm, "nat_fo ha role: %s",
		   nat_fo_ha_role_name (status.role));
  vlib_cli_output (vm, "nat_fo ha local-pid: %u", status.local_pid);
  vlib_cli_output (vm, "nat_fo ha local-owner-epoch: %llu",
		   (unsigned long long) status.local_owner_epoch);
  vlib_cli_output (vm, "nat_fo ha shm-owner-pid: %u", status.owner_pid);
  vlib_cli_output (vm, "nat_fo ha shm-owner-epoch: %llu",
		   (unsigned long long) status.owner_epoch);
  vlib_cli_output (vm, "nat_fo ha shm-owner-alive: %s",
		   status.owner_alive ? "yes" : "no");
  vlib_cli_output (vm, "nat_fo ha shm-owner-heartbeat-ns: %llu",
		   (unsigned long long) status.owner_heartbeat_ns);
  vlib_cli_output (vm, "nat_fo ha sessions: local-live=%u local-total=%u shm=%u",
		   status.local_stats.live_sessions,
		   status.local_stats.total_entries, status.shm_sessions);
}

static clib_error_t *
nat_fo_ha_command_fn (vlib_main_t *vm, unformat_input_t *input,
		      vlib_cli_command_t *cmd)
{
  CLIB_UNUSED (vlib_cli_command_t * _) = cmd;
  clib_error_t *err;

  if (unformat (input, "status"))
    {
      nat_fo_ha_show_status (vm);
      return 0;
    }
  if (unformat (input, "standby"))
    return nat_fo_ha_standby ();
  if (unformat (input, "takeover"))
    {
      err = nat_fo_ha_takeover (vm);
      if (err)
	return err;
      nat_fo_ha_show_status (vm);
      return 0;
    }

  return clib_error_return (0, "usage: nat_fo ha <status|standby|takeover>");
}

VLIB_CLI_COMMAND (nat_fo_ha_command, static) = {
  .path = "nat_fo ha",
  .short_help = "nat_fo ha <status|standby|takeover>",
  .function = nat_fo_ha_command_fn,
};

static clib_error_t *
show_nat_fo_command_fn (vlib_main_t *vm, unformat_input_t *input,
			vlib_cli_command_t *cmd)
{
  CLIB_UNUSED (unformat_input_t * _) = input;
  CLIB_UNUSED (vlib_cli_command_t * __) = cmd;
  nat_fo_main_t *nm = &nat_fo_main;
  nat_fo_addr_mapping_t *mapping;
  nat_fo_stats_t stats;

  nat_fo_get_stats (&stats);

  vlib_cli_output (vm, "nat_fo ha role: %s",
		   nat_fo_ha_role_name (nm->ha_role));
  vlib_cli_output (
    vm, "nat_fo public-addr: %s%U", nm->public_addr_set ? "" : "(not set) ",
    format_ip4_address, &nm->public_addr);
  vlib_cli_output (vm,
		   "nat_fo port-mode: identity (public port = internal port)");
  vec_foreach (mapping, nm->addr_mappings)
    {
      vlib_cli_output (vm, "nat_fo map: %U -> %U", format_ip4_address,
		       &mapping->internal_ip, format_ip4_address,
		       &mapping->public_ip);
    }
  if (nm->shm_header)
    vlib_cli_output (vm,
		     "nat_fo shm: path=%s slots=%u recovered=%u expired=%u",
		     NAT_FO_SHM_PATH, nm->shm_header->max_sessions,
		     nm->shm_header->recovered_sessions,
		     nm->shm_header->expired_sessions);
  vlib_cli_output (vm, "nat_fo sessions: live=%u total=%u", stats.live_sessions,
		   stats.total_entries);

  return 0;
}

VLIB_CLI_COMMAND (show_nat_fo_command, static) = {
  .path = "show nat_fo",
  .short_help = "show nat_fo",
  .function = show_nat_fo_command_fn,
};
