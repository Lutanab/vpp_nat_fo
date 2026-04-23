/* SPDX-License-Identifier: Apache-2.0 */

#include <vnet/plugin/plugin.h>
#include <vnet/vnet.h>
#include <vpp/app/version.h>

#include <nat_fo/nat_fo.h>

nat_fo_main_t nat_fo_main;

/*
 * Инициализирует глобальное состояние плагина и значения по умолчанию.
 */
static clib_error_t *
nat_fo_init (vlib_main_t *vm)
{
  nat_fo_main_t *nm = &nat_fo_main;

  clib_memset (nm, 0, sizeof (*nm));
  nm->vlib_main = vm;
  nm->vnet_main = vnet_get_main ();
  nm->in2out_table.nbuckets = NAT_FO_IN2OUT_BUCKETS;
  nm->out2in_table.nbuckets = NAT_FO_OUT2IN_BUCKETS;

  vec_validate (nm->in2out_table.buckets, nm->in2out_table.nbuckets - 1);
  vec_validate (nm->out2in_table.buckets, nm->out2in_table.nbuckets - 1);
  for (u32 i = 0; i < nm->in2out_table.nbuckets; i++)
    clib_spinlock_init (&nm->in2out_table.buckets[i].lock);
  for (u32 i = 0; i < nm->out2in_table.nbuckets; i++)
    clib_spinlock_init (&nm->out2in_table.buckets[i].lock);

  clib_spinlock_init (&nm->port_lock);
  nm->public_port_start = NAT_FO_DEFAULT_PORT_START;
  nm->public_port_end = NAT_FO_DEFAULT_PORT_END;
  nm->next_port = NAT_FO_DEFAULT_PORT_START;

  return 0;
}

VLIB_INIT_FUNCTION (nat_fo_init);

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "NAT FO (stateful double-table NAT44)",
  .default_disabled = 1,
};
