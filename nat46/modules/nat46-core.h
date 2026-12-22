/*
 * NAT46 core definitions
 *
 * Copyright (c) 2013-2014 Andrew Yourtchenko <ayourtch@gmail.com>
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License version 2
 * as published by the Free Software Foundation
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 */

#ifndef __NAT46_CORE_H__
#define __NAT46_CORE_H__

#include "nat46-glue.h"

// #define nat46debug(level, format, ...) debug(DBG_V6, level, format, __VA_ARGS__)
// #define nat46debug(level, format, ...)
#define nat46debug(level, format, ...) do { if(nat46->debug >= level) { printk(format "\n", ##__VA_ARGS__); } } while (0)

#define IPV6HDRSIZE 40
#define IPV4HDRSIZE 20
#define IPV6V4HDRDELTA (IPV6HDRSIZE - IPV4HDRSIZE)

/* 
 * A generic v4<->v6 translation structure.
 * The currently supported translation styles:
 */

typedef enum {
  NAT46_XLATE_NONE = 0,
  NAT46_XLATE_MAP,
  NAT46_XLATE_MAP0,
  NAT46_XLATE_RFC6052
} nat46_xlate_style_t;

#define NAT46_SIGNATURE 0x544e3634
#define FREED_NAT46_SIGNATURE 0xdead544e

typedef struct {
  nat46_xlate_style_t style;
  struct in6_addr v6_pref;
  int 		  v6_pref_len;
  u32		  v4_pref;
  int             v4_pref_len;
  int		  ea_len;
  int             psid_offset;
  int             fmr_flag;
} nat46_xlate_rule_t;

typedef struct {
  nat46_xlate_rule_t local;
  nat46_xlate_rule_t remote;
} nat46_xlate_rulepair_t;

typedef struct {
  u32 sig; /* nat46 signature */
  int refcount;
  int debug;

  int npairs;
  nat46_xlate_rulepair_t pairs[]; /* npairs */
} nat46_instance_t;

int nat46_ipv6_input(struct sk_buff *old_skb);
int nat46_ipv4_input(struct sk_buff *old_skb);

/* Single-pass download fastpath (experimental prototype, see DESIGN.md):
 * translate an IPv6 packet in place from a NF_INET_PRE_ROUTING hook and
 * reinject it as IPv4 on @nat46dev via netif_receive_skb(). Returns 1 if
 * the skb was consumed (the hook must then return NF_STOLEN), 0 if the
 * packet was left untouched and the caller must NF_ACCEPT it so the stock
 * path delivers it to nat46_ipv6_input() via the route to the nat46 dev.
 * Caller must hold rcu_read_lock() (the instance is looked up under RCU). */
int nat46_v6_fastpath(struct sk_buff *skb, struct net_device *nat46dev);

int nat46_set_ipair_config(nat46_instance_t *nat46, int ipair, char *buf, int count);
int nat46_set_config(nat46_instance_t *nat46, char *buf, int count);

int nat46_get_ipair_config(nat46_instance_t *nat46, int ipair, char *buf, int count);
int nat46_get_config(nat46_instance_t *nat46, char *buf, int count);

char *get_next_arg(char **ptail);
/* Datapath: call with rcu_read_lock() held; no reference is taken.
 * (Replaces upstream get_nat46_instance() from 1647445.) */
nat46_instance_t *nat46_get_instance_rcu(struct net_device *dev);
/* Control path: returns the instance with a reference held.
 * (Replaces upstream get_nat46_instance_dev() from 14efd84.) */
nat46_instance_t *nat46_get_instance_ref(struct net_device *dev);

nat46_instance_t *alloc_nat46_instance(int npairs, nat46_instance_t *old, int from_ipair, int to_ipair, int remove_ipair);
nat46_instance_t *nat46_swap_instance(nat46_instance_t **slot, nat46_instance_t *new_nat46);
void release_nat46_instance(nat46_instance_t *nat46);

/* Declared here, not in nat46-netdev.h: that header is included from
 * nat46-glue.h before nat46_instance_t is defined in this one. */
nat46_instance_t **netdev_nat46_instance_slot(struct net_device *dev);

#endif
