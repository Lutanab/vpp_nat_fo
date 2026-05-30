# SPDX-License-Identifier: Apache-2.0

add_vpp_plugin(nat_fo
  SOURCES
  nat_fo_init.c
  nat_fo_alloc.c
  nat_fo_session.c
  nat_fo_cfg.c
  nat_fo_cli.c
  nat_fo_node.c
  nat_fo.h
)
