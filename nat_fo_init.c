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
  clib_error_t *err;

  clib_memset (nm, 0, sizeof (*nm));
  nm->vlib_main = vm;
  nm->vnet_main = vnet_get_main ();

  vec_validate (nm->session_locks, NAT_FO_SESSION_LOCK_BUCKETS - 1);
  for (u32 i = 0; i < NAT_FO_SESSION_LOCK_BUCKETS; i++)
    clib_spinlock_init (&nm->session_locks[i]);
  clib_spinlock_init (&nm->create_lock);
  clib_spinlock_init (&nm->pool_alloc_lock);
  clib_spinlock_init (&nm->timer_lock);
  nm->ha_role = NAT_FO_HA_ROLE_STANDBY;
  nm->next_session_generation = 1;
  nm->local_owner_epoch = 0;
  nm->shm_fd = -1;

  err = nat_fo_session_subsystem_init (vm);
  if (err)
    return err;

  return 0;
}

VLIB_INIT_FUNCTION (nat_fo_init);

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "NAT FO (stateful double-table NAT44)",
  .default_disabled = 1,
};
