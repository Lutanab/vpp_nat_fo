/* SPDX-License-Identifier: Apache-2.0 */

#include <nat_fo/nat_fo.h>
#include <vnet/feature/feature.h>
#include <vnet/ip/ip4.h>
#include <vnet/tcp/tcp_packet.h>
#include <vnet/udp/udp_packet.h>

typedef enum
{
  NAT_FO_NEXT_DROP,
  NAT_FO_N_NEXT,
} nat_fo_next_t;

typedef enum
{
  NAT_FO_ERROR_MALFORMED,
  NAT_FO_ERROR_MISS,
  NAT_FO_ERROR_UNSUPPORTED_PROTO,
  NAT_FO_ERROR_STANDBY,
  NAT_FO_N_ERROR,
} nat_fo_error_t;

static char *nat_fo_error_strings[] = {
  [NAT_FO_ERROR_MALFORMED] = "malformed packet",
  [NAT_FO_ERROR_MISS] = "session miss",
  [NAT_FO_ERROR_UNSUPPORTED_PROTO] = "unsupported L4 protocol",
  [NAT_FO_ERROR_STANDBY] = "standby drop",
};

static_always_inline uword
nat_fo_drop_frame (vlib_main_t *vm, vlib_node_runtime_t *node,
		   vlib_frame_t *frame, nat_fo_error_t error)
{
  u32 *from = vlib_frame_vector_args (frame);
  u32 n_left = frame->n_vectors;
  u16 nexts[VLIB_FRAME_SIZE];
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE];
  u32 i;

  vlib_get_buffers (vm, from, bufs, n_left);
  for (i = 0; i < n_left; i++)
    {
      bufs[i]->error = node->errors[error];
      nexts[i] = NAT_FO_NEXT_DROP;
    }

  vlib_buffer_enqueue_to_next (vm, node, from, nexts, frame->n_vectors);
  return frame->n_vectors;
}

/*
 * Извлекает L4-порты из IPv4-пакета и валидирует минимальные границы заголовков.
 */
static_always_inline int
nat_fo_get_l4_ports (vlib_main_t *vm, vlib_buffer_t *b, ip4_header_t *ip4,
		     u32 ip4_offset, u16 **src_port, u16 **dst_port,
		     u16 *udp_checksum)
{
  u32 l4_offset;
  u32 packet_len;

  if (ip4_is_fragment (ip4))
    return -1;

  l4_offset = (ip4->ip_version_and_header_length & 0x0f) << 2;
  if (l4_offset < sizeof (*ip4))
    return -1;

  packet_len = vlib_buffer_length_in_chain (vm, b);
  if (packet_len < (ip4_offset + sizeof (*ip4)))
    return -1;

  if (ip4->protocol == IP_PROTOCOL_TCP)
    {
      tcp_header_t *tcp;
      if (packet_len < (ip4_offset + l4_offset + sizeof (*tcp)))
	return -1;
      tcp = (tcp_header_t *) (((u8 *) ip4) + l4_offset);
      *src_port = &tcp->src_port;
      *dst_port = &tcp->dst_port;
      *udp_checksum = 0;
      return 0;
    }
  if (ip4->protocol == IP_PROTOCOL_UDP)
    {
      udp_header_t *udp;
      if (packet_len < (ip4_offset + l4_offset + sizeof (*udp)))
	return -1;
      udp = (udp_header_t *) (((u8 *) ip4) + l4_offset);
      *src_port = &udp->src_port;
      *dst_port = &udp->dst_port;
      *udp_checksum = udp->checksum;
      return 0;
    }

  return 1;
}

/*
 * Пересчитывает контрольные суммы после NAT-перезаписи адресов и портов.
 */
static_always_inline void
nat_fo_fix_checksums (vlib_buffer_t *b, ip4_header_t *ip4, u16 old_udp_checksum,
		      ip_csum_t l3_csum_delta, ip_csum_t l4_csum_delta)
{
  ip_csum_t ip_sum = ip4->checksum;

  ip_sum = ip_csum_sub_even (ip_sum, l3_csum_delta);
  ip4->checksum = ip_csum_fold (ip_sum);
  if (ip4->checksum == 0xffff)
    ip4->checksum = 0;

  if (ip4->protocol == IP_PROTOCOL_TCP)
    {
      tcp_header_t *tcp = ip4_next_header (ip4);
      ip_csum_t tcp_sum = tcp->checksum;

      tcp_sum = ip_csum_sub_even (tcp_sum, l3_csum_delta);
      tcp_sum = ip_csum_sub_even (tcp_sum, l4_csum_delta);
      tcp->checksum = ip_csum_fold (tcp_sum);
    }
  else if (ip4->protocol == IP_PROTOCOL_UDP && old_udp_checksum != 0)
    {
      udp_header_t *udp = ip4_next_header (ip4);
      ip_csum_t udp_sum = udp->checksum;

      udp_sum = ip_csum_sub_even (udp_sum, l3_csum_delta);
      udp_sum = ip_csum_sub_even (udp_sum, l4_csum_delta);
      udp->checksum = ip_csum_fold (udp_sum);
      if (udp->checksum == 0)
	udp->checksum = 0xffff;
    }

  /*
   * We recalculate checksums in software after NAT rewrite.
   * Clear offload hints so interface-output won't try to recompute
   * with potentially stale metadata from the RX path.
   */
  vnet_buffer_offload_flags_clear (b, (VNET_BUFFER_OFFLOAD_F_IP_CKSUM |
				       VNET_BUFFER_OFFLOAD_F_TCP_CKSUM |
				       VNET_BUFFER_OFFLOAD_F_UDP_CKSUM));
}

/*
 * Обрабатывает пачку пакетов для направления inside-to-outside.
 */
static_always_inline uword
nat_fo_in2out_inline (vlib_main_t *vm, vlib_node_runtime_t *node,
		      vlib_frame_t *frame)
{
  u32 *from = vlib_frame_vector_args (frame);
  u32 n_left = frame->n_vectors;
  u16 nexts[VLIB_FRAME_SIZE], *next = nexts;
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;
  f64 now;

  if (PREDICT_FALSE (!nat_fo_ha_is_active ()))
    return nat_fo_drop_frame (vm, node, frame, NAT_FO_ERROR_STANDBY);

  now = vlib_time_now (vm);
  vlib_get_buffers (vm, from, bufs, n_left);

  while (n_left > 0)
    {
      ip4_header_t *ip4;
      u32 ip4_offset = 0;
      u16 *src_port;
      u16 *dst_port;
      u16 old_udp_checksum;
      ip4_address_t translated_ip;
      u16 translated_port;
      ip_csum_t l3_csum_delta;
      ip_csum_t l4_csum_delta;
      int rv;

      vnet_feature_next_u16 (next, b[0]);

      if (PREDICT_FALSE (b[0]->current_length < (ip4_offset + sizeof (*ip4))))
	{
	  b[0]->error = node->errors[NAT_FO_ERROR_MALFORMED];
	  next[0] = NAT_FO_NEXT_DROP;
	  goto next_packet;
	}
      ip4 = (ip4_header_t *) (((u8 *) vlib_buffer_get_current (b[0])) +
			      ip4_offset);

      rv = nat_fo_get_l4_ports (vm, b[0], ip4, ip4_offset, &src_port,
				&dst_port, &old_udp_checksum);
      if (PREDICT_FALSE (rv < 0))
	{
	  b[0]->error = node->errors[NAT_FO_ERROR_MALFORMED];
	  next[0] = NAT_FO_NEXT_DROP;
	  goto next_packet;
	}
      if (PREDICT_FALSE (rv > 0))
	{
	  b[0]->error = node->errors[NAT_FO_ERROR_UNSUPPORTED_PROTO];
	  next[0] = NAT_FO_NEXT_DROP;
	  goto next_packet;
	}

      /* Проверяем/создаем сессию в таблице in2out и получаем трансляцию. */
      rv = nat_fo_get_or_create_outbound (
	now, ip4->protocol, ip4->src_address, clib_net_to_host_u16 (*src_port),
	ip4->dst_address, clib_net_to_host_u16 (*dst_port), &translated_ip,
	&translated_port, &l3_csum_delta, &l4_csum_delta);
      if (PREDICT_FALSE (rv))
	{
	  /* Если не нашли/не смогли создать запись - дропаем пакет. */
	  b[0]->error = node->errors[NAT_FO_ERROR_MISS];
	  next[0] = NAT_FO_NEXT_DROP;
	  goto next_packet;
	}

      /* Переписываем source-адрес и source-порт в in2out направлении. */
      ip4->src_address = translated_ip;
      *src_port = clib_host_to_net_u16 (translated_port);

      nat_fo_fix_checksums (b[0], ip4, old_udp_checksum, l3_csum_delta,
			    l4_csum_delta);

    next_packet:
      b++;
      next++;
      n_left--;
    }

  vlib_buffer_enqueue_to_next (vm, node, from, nexts, frame->n_vectors);
  return frame->n_vectors;
}

/*
 * Обрабатывает пачку пакетов для направления outside-to-inside.
 */
static_always_inline uword
nat_fo_out2in_inline (vlib_main_t *vm, vlib_node_runtime_t *node,
		      vlib_frame_t *frame)
{
  u32 *from = vlib_frame_vector_args (frame);
  u32 n_left = frame->n_vectors;
  u16 nexts[VLIB_FRAME_SIZE], *next = nexts;
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;
  f64 now;

  if (PREDICT_FALSE (!nat_fo_ha_is_active ()))
    return nat_fo_drop_frame (vm, node, frame, NAT_FO_ERROR_STANDBY);

  now = vlib_time_now (vm);
  vlib_get_buffers (vm, from, bufs, n_left);

  while (n_left > 0)
    {
      ip4_header_t *ip4;
      u32 ip4_offset = 0;
      u16 *src_port;
      u16 *dst_port;
      u16 old_udp_checksum;
      ip4_address_t translated_ip;
      u16 translated_port;
      ip_csum_t l3_csum_delta;
      ip_csum_t l4_csum_delta;
      int rv;

      vnet_feature_next_u16 (next, b[0]);

      if (PREDICT_FALSE (b[0]->current_length < (ip4_offset + sizeof (*ip4))))
	{
	  b[0]->error = node->errors[NAT_FO_ERROR_MALFORMED];
	  next[0] = NAT_FO_NEXT_DROP;
	  goto next_packet;
	}
      ip4 = (ip4_header_t *) (((u8 *) vlib_buffer_get_current (b[0])) +
			      ip4_offset);

      rv = nat_fo_get_l4_ports (vm, b[0], ip4, ip4_offset, &src_port,
				&dst_port, &old_udp_checksum);
      if (PREDICT_FALSE (rv < 0))
	{
	  b[0]->error = node->errors[NAT_FO_ERROR_MALFORMED];
	  next[0] = NAT_FO_NEXT_DROP;
	  goto next_packet;
	}
      if (PREDICT_FALSE (rv > 0))
	{
	  b[0]->error = node->errors[NAT_FO_ERROR_UNSUPPORTED_PROTO];
	  next[0] = NAT_FO_NEXT_DROP;
	  goto next_packet;
	}

      /* Проверяем таблицу out2in и ищем inbound-сессию для обратной трансляции. */
      rv = nat_fo_lookup_inbound (
	now, ip4->protocol, ip4->dst_address, clib_net_to_host_u16 (*dst_port),
	ip4->src_address, clib_net_to_host_u16 (*src_port), &translated_ip,
	&translated_port, &l3_csum_delta, &l4_csum_delta);
      if (PREDICT_FALSE (rv))
	{
	  /* Если сессия не найдена (или устарела) - дропаем пакет. */
	  b[0]->error = node->errors[NAT_FO_ERROR_MISS];
	  next[0] = NAT_FO_NEXT_DROP;
	  goto next_packet;
	}

      /* Переписываем destination-адрес и destination-порт в out2in направлении. */
      ip4->dst_address = translated_ip;
      *dst_port = clib_host_to_net_u16 (translated_port);

      nat_fo_fix_checksums (b[0], ip4, old_udp_checksum, l3_csum_delta,
			    l4_csum_delta);

    next_packet:
      b++;
      next++;
      n_left--;
    }

  vlib_buffer_enqueue_to_next (vm, node, from, nexts, frame->n_vectors);
  return frame->n_vectors;
}

/*
 * Входная функция ноды для направления inside-to-outside.
 */
VLIB_NODE_FN (nat_fo_in2out_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return nat_fo_in2out_inline (vm, node, frame);
}

/*
 * Входная функция ноды для направления outside-to-inside.
 */
VLIB_NODE_FN (nat_fo_out2in_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return nat_fo_out2in_inline (vm, node, frame);
}

VLIB_REGISTER_NODE (nat_fo_in2out_node) = {
  .name = "nat_fo-in2out",
  .vector_size = sizeof (u32),
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = ARRAY_LEN (nat_fo_error_strings),
  .error_strings = nat_fo_error_strings,
  .n_next_nodes = NAT_FO_N_NEXT,
  .next_nodes =
    {
      [NAT_FO_NEXT_DROP] = "error-drop",
    },
};

VLIB_REGISTER_NODE (nat_fo_out2in_node) = {
  .name = "nat_fo-out2in",
  .vector_size = sizeof (u32),
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = ARRAY_LEN (nat_fo_error_strings),
  .error_strings = nat_fo_error_strings,
  .n_next_nodes = NAT_FO_N_NEXT,
  .next_nodes =
    {
      [NAT_FO_NEXT_DROP] = "error-drop",
    },
};

VNET_FEATURE_INIT (nat_fo_in2out, static) = {
  .arc_name = "ip4-unicast",
  .node_name = "nat_fo-in2out",
  .runs_before = VNET_FEATURES ("ip4-lookup"),
};

VNET_FEATURE_INIT (nat_fo_out2in, static) = {
  .arc_name = "ip4-unicast",
  .node_name = "nat_fo-out2in",
  .runs_before = VNET_FEATURES ("ip4-lookup"),
};
