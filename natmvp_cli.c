/* SPDX-License-Identifier: Apache-2.0 */

#include <natmvp/natmvp.h>
#include <vnet/ip/format.h>

static clib_error_t *
natmvp_set_public_addr_command_fn (vlib_main_t *vm, unformat_input_t *input,
				   vlib_cli_command_t *cmd)
{
  CLIB_UNUSED (vlib_main_t * _) = vm;
  CLIB_UNUSED (vlib_cli_command_t * __) = cmd;
  ip4_address_t addr;

  if (!unformat (input, "%U", unformat_ip4_address, &addr))
    return clib_error_return (0, "usage: natmvp set public-addr <ip4-addr>");

  return natmvp_set_public_addr (addr);
}

VLIB_CLI_COMMAND (natmvp_set_public_addr_command, static) = {
  .path = "natmvp set public-addr",
  .short_help = "natmvp set public-addr <ip4-addr>",
  .function = natmvp_set_public_addr_command_fn,
};

static clib_error_t *
natmvp_set_port_range_command_fn (vlib_main_t *vm, unformat_input_t *input,
				  vlib_cli_command_t *cmd)
{
  CLIB_UNUSED (vlib_main_t * _) = vm;
  CLIB_UNUSED (vlib_cli_command_t * __) = cmd;
  u32 start;
  u32 end;

  if (!unformat (input, "%u %u", &start, &end))
    return clib_error_return (0,
			      "usage: natmvp set port-range <start> <end>");

  if (start > 65535 || end > 65535)
    return clib_error_return (0, "ports must be in range 1..65535");

  return natmvp_set_port_range ((u16) start, (u16) end);
}

VLIB_CLI_COMMAND (natmvp_set_port_range_command, static) = {
  .path = "natmvp set port-range",
  .short_help = "natmvp set port-range <start-port> <end-port>",
  .function = natmvp_set_port_range_command_fn,
};

static clib_error_t *
natmvp_interface_command_fn (vlib_main_t *vm, unformat_input_t *input,
			     vlib_cli_command_t *cmd)
{
  CLIB_UNUSED (vlib_main_t * _) = vm;
  CLIB_UNUSED (vlib_cli_command_t * __) = cmd;
  natmvp_main_t *nm = &natmvp_main;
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
      0, "usage: natmvp interface <inside|outside> <if-name> [disable]");

  if (is_inside)
    return natmvp_set_inside_interface (sw_if_index, enable);
  return natmvp_set_outside_interface (sw_if_index, enable);
}

VLIB_CLI_COMMAND (natmvp_interface_command, static) = {
  .path = "natmvp interface",
  .short_help = "natmvp interface <inside|outside> <if-name> [disable]",
  .function = natmvp_interface_command_fn,
};

static clib_error_t *
natmvp_clear_sessions_command_fn (vlib_main_t *vm, unformat_input_t *input,
				  vlib_cli_command_t *cmd)
{
  CLIB_UNUSED (vlib_main_t * _) = vm;
  CLIB_UNUSED (unformat_input_t * __) = input;
  CLIB_UNUSED (vlib_cli_command_t * ___) = cmd;
  return natmvp_clear_sessions ();
}

VLIB_CLI_COMMAND (natmvp_clear_sessions_command, static) = {
  .path = "natmvp clear sessions",
  .short_help = "natmvp clear sessions",
  .function = natmvp_clear_sessions_command_fn,
};

static clib_error_t *
show_natmvp_command_fn (vlib_main_t *vm, unformat_input_t *input,
			vlib_cli_command_t *cmd)
{
  CLIB_UNUSED (unformat_input_t * _) = input;
  CLIB_UNUSED (vlib_cli_command_t * __) = cmd;
  natmvp_main_t *nm = &natmvp_main;
  natmvp_stats_t stats;

  natmvp_get_stats (&stats);

  vlib_cli_output (
    vm, "natmvp public-addr: %s%U", nm->public_addr_set ? "" : "(not set) ",
    format_ip4_address, &nm->public_addr);
  vlib_cli_output (vm, "natmvp port-range: %u-%u next=%u", nm->public_port_start,
		   nm->public_port_end, nm->next_port);
  vlib_cli_output (vm, "natmvp sessions: live=%u total=%u", stats.live_sessions,
		   stats.total_entries);

  return 0;
}

VLIB_CLI_COMMAND (show_natmvp_command, static) = {
  .path = "show natmvp",
  .short_help = "show natmvp",
  .function = show_natmvp_command_fn,
};
