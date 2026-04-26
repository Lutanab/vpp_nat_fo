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
nat_fo_set_port_range_command_fn (vlib_main_t *vm, unformat_input_t *input,
				  vlib_cli_command_t *cmd)
{
  CLIB_UNUSED (vlib_main_t * _) = vm;
  CLIB_UNUSED (vlib_cli_command_t * __) = cmd;
  u32 start;
  u32 end;

  if (!unformat (input, "%u %u", &start, &end))
    return clib_error_return (0,
			      "usage: nat_fo set port-range <start> <end>");

  if (start > 65535 || end > 65535)
    return clib_error_return (0, "ports must be in range 1..65535");

  return nat_fo_set_port_range ((u16) start, (u16) end);
}

VLIB_CLI_COMMAND (nat_fo_set_port_range_command, static) = {
  .path = "nat_fo set port-range",
  .short_help = "nat_fo set port-range <start-port> <end-port>",
  .function = nat_fo_set_port_range_command_fn,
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
      else if (unformat (input, "%U", unformat_vnet_sw_interface, nm->vnet_main,
			 &sw_if_index))
	;
      else
	break;
    }

  if (sw_if_index == ~0 || (is_inside == 0 && is_outside == 0) ||
      (is_inside && is_outside))
    return clib_error_return (
      0, "usage: nat_fo interface <inside|outside> <if-name> [disable]");

  if (is_inside)
    return nat_fo_set_inside_interface (sw_if_index, enable);
  return nat_fo_set_outside_interface (sw_if_index, enable);
}

VLIB_CLI_COMMAND (nat_fo_interface_command, static) = {
  .path = "nat_fo interface",
  .short_help = "nat_fo interface <inside|outside> <if-name> [disable]",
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

static clib_error_t *
show_nat_fo_command_fn (vlib_main_t *vm, unformat_input_t *input,
			vlib_cli_command_t *cmd)
{
  CLIB_UNUSED (unformat_input_t * _) = input;
  CLIB_UNUSED (vlib_cli_command_t * __) = cmd;
  nat_fo_main_t *nm = &nat_fo_main;
  nat_fo_stats_t stats;

  nat_fo_get_stats (&stats);

  vlib_cli_output (
    vm, "nat_fo public-addr: %s%U", nm->public_addr_set ? "" : "(not set) ",
    format_ip4_address, &nm->public_addr);
  vlib_cli_output (vm, "nat_fo port-range: %u-%u next=%u", nm->public_port_start,
		   nm->public_port_end, nm->next_port);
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
