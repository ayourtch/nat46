/*
 * Network device related boilerplate functions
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



#include <linux/if_arp.h>
#include <linux/netdevice.h>
#include <linux/route.h>
#include <linux/skbuff.h>
#include <net/ip6_fib.h>
#include <net/ip6_route.h>
#include <net/ipv6.h>
#include <linux/version.h>
#include "nat46-core.h"
#include "nat46-module.h"

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6,9,0)
#define dev_lock_list() rcu_read_lock()
#define dev_unlock_list() rcu_read_unlock()
#else
#define dev_lock_list() read_lock(&dev_base_lock)
#define dev_unlock_list() read_unlock(&dev_base_lock)
#endif

#define NETDEV_DEFAULT_NAME "nat46."

typedef struct {
  u32 sig;
  nat46_instance_t *nat46;
} nat46_netdev_priv_t;

static u8 netdev_count = 0;

static int nat46_netdev_up(struct net_device *dev);
static int nat46_netdev_down(struct net_device *dev);

static netdev_tx_t nat46_netdev_xmit(struct sk_buff *skb, struct net_device *dev);


static const struct net_device_ops nat46_netdev_ops = {
	.ndo_open       = nat46_netdev_up,      /* Called at ifconfig nat46 up */
	.ndo_stop       = nat46_netdev_down,    /* Called at ifconfig nat46 down */
	.ndo_start_xmit = nat46_netdev_xmit,    /* REQUIRED, must return NETDEV_TX_OK */
};

static int nat46_netdev_up(struct net_device *dev)
{
	netif_start_queue(dev);
	return 0;
}

static int nat46_netdev_down(struct net_device *dev)
{
	netif_stop_queue(dev);
	return 0;
}

static netdev_tx_t nat46_netdev_xmit(struct sk_buff *skb, struct net_device *dev)
{
	int ret = 0;

	dev->stats.rx_packets++;
	dev->stats.rx_bytes += skb->len;
	/* else if: in-place translation changes skb->protocol on this very
	 * skb, so a second independent if would translate it back. A nonzero
	 * return means the skb was handed to netif_rx()/defrag and must NOT be
	 * freed here (P3 in-place path returns -EINPROGRESS). */
	if(ETH_P_IP == ntohs(skb->protocol)) {
		ret = nat46_ipv4_input(skb);
	} else if(ETH_P_IPV6 == ntohs(skb->protocol)) {
		ret = nat46_ipv6_input(skb);
	}
	if(0 == ret) {
		dev_kfree_skb_any(skb);
	}
	return NETDEV_TX_OK;
}

void nat46_netdev_count_xmit(struct sk_buff *skb, struct net_device *dev) {
	/* Legacy struct net_device_stats counters: the increments below
	 * are deliberately the same non-atomic pattern as
	 * nat46_netdev_xmit()'s rx counters above. A lost update can only
	 * skew statistics, never corrupt state. Moving to per-CPU
	 * get_stats64 counters needs an ndo_get_stats64/ndo_uninit pair
	 * and a priv-layout change, which is out of proportion (and out
	 * of the hot-path budget) for this fix; see the review report. */
	dev->stats.tx_packets++;
	dev->stats.tx_bytes += skb->len;
}

void *netdev_nat46_instance(struct net_device *dev) {
	nat46_netdev_priv_t *priv = netdev_priv(dev);
	return priv->nat46;
}

nat46_instance_t **netdev_nat46_instance_slot(struct net_device *dev) {
	nat46_netdev_priv_t *priv = netdev_priv(dev);
	return &priv->nat46;
}

static void netdev_nat46_set_instance(struct net_device *dev, nat46_instance_t *new_nat46) {
	nat46_instance_t **slot = netdev_nat46_instance_slot(dev);
	nat46_instance_t *old = nat46_swap_instance(slot, new_nat46);

	/* The pointer is replaced first (nat46_swap_instance), so the slot
	 * never points at freed memory. Then wait for in-flight datapath
	 * readers of the old instance before dropping the slot's reference:
	 * they hold rcu_read_lock(), not a refcount, so this is what keeps
	 * the object alive for them (upstream 1647445, in RCU form). */
	if (old) {
		synchronize_rcu();
		release_nat46_instance(old);
	}
}

static void nat46_netdev_setup(struct net_device *dev)
{
	nat46_netdev_priv_t *priv = netdev_priv(dev);
	nat46_instance_t *nat46 = alloc_nat46_instance(1, NULL, -1, -1, -1);

	memset(priv, 0, sizeof(*priv));
	priv->sig = NAT46_DEVICE_SIGNATURE;
	rcu_assign_pointer(priv->nat46, nat46);

	dev->netdev_ops = &nat46_netdev_ops;
	dev->type = ARPHRD_NONE;
	dev->hard_header_len = 0;
	dev->addr_len = 0;
	dev->mtu = 16384; /* iptables does reassembly. Rather than using ETH_DATA_LEN, let's try to get as much mileage as we can with the Linux stack */
	/* Worst v4->v6 growth: a 40-byte IPv6 header (+8-byte frag
	 * header, only for fragmented traffic which never takes the
	 * GSO path) replacing a minimum 20-byte IPv4 header. */
	dev->needed_headroom = IPV6HDRSIZE + 8 - IPV4HDRSIZE;
	/* Largest aggregate either family can carry in its 16-bit
	 * length field, plus its header. The defaults left by
	 * alloc_netdev (65536 for both) would make
	 * validate_xmit_skb() segment a maximum-size IPv6 aggregate
	 * (65535 + 40 bytes) before xmit; the datapath still guards
	 * the v6->v4 total-length overflow explicitly. */
	dev->gso_max_size = 65535 + IPV6HDRSIZE;
	dev->gso_ipv4_max_size = 65535 + IPV4HDRSIZE;
#if LINUX_VERSION_CODE < KERNEL_VERSION(6,12,0)
	dev->features = NETIF_F_NETNS_LOCAL;
#elif LINUX_VERSION_CODE < KERNEL_VERSION(6,12,114) || \
      (LINUX_VERSION_CODE >= KERNEL_VERSION(6,13,0) && LINUX_VERSION_CODE < KERNEL_VERSION(6,15,0))
	dev->netns_local = true;
#else
	dev->netns_immutable = true;
#endif
	/* GSO passthrough (patch 004). Without these, validate_xmit_skb()
	 * segments every GRO/TSO superpacket on this device before
	 * xmit and each segment pays the full translation plus a second
	 * stack traversal. The set is deliberately minimal:
	 *  - NETIF_F_SG: superpackets stay non-linear (payload frags are
	 *    never touched; only the fixed headers are pulled linear).
	 *  - NETIF_F_IP_CSUM | NETIF_F_IPV6_CSUM (not HW_CSUM): required
	 *    for harmonize_features() to keep the GSO mask at all, and
	 *    they make skb_csum_hwoffload_help() leave CHECKSUM_PARTIAL
	 *    TCP/UDP packets alone (csum_offset check) instead of
	 *    completing the checksum over the payload here. Other
	 *    protocols/offsets still get the software completion, as
	 *    before. The datapath handles PARTIAL by translating the
	 *    seed (non-GSO) or rewriting it (GSO).
	 *  - NETIF_F_TSO | NETIF_F_TSO6 | NETIF_F_TSO_ECN: exactly the
	 *    gso_type bits the datapath converts (TCPV4<->TCPV6, ECN
	 *    preserved). No GSO_ROBUST (DODGY), no GSO_UDP_L4, no SCTP
	 *    and no FRAGLIST: skbs with those types are segmented by
	 *    validate_xmit_skb() before xmit, i.e. they keep today's
	 *    behaviour by construction.
	 *  - NETIF_F_TSO_MANGLEID: needed so that TCPV4|FIXEDID skbs
	 *    reach xmit at all. net_gso_ok() requires every gso_type
	 *    bit to have a matching feature bit, and tcp4_gro_complete()
	 *    sets FIXEDID on ordinary DF client aggregates (shared IP
	 *    ID); without this bit validate_xmit_skb() segments every
	 *    such upload superpacket before nat46 sees it. This is
	 *    safe here: gso_features_check() strips MANGLEID again for
	 *    non-DF TCPv4 (those keep the segmented behaviour), the
	 *    datapath accepts FIXEDID only in the v4->v6 direction and
	 *    drops the bit in the conversion (IPv6 has no ID field),
	 *    and in the v6->v4 direction FIXEDID remains rejected and
	 *    takes nat46's explicit segmentation fallback.
	 *  - vlan_features = features: netif_skb_features() intersects
	 *    the feature set with vlan_features when an skb still
	 *    carries a VLAN tag; the registration default (HIGHDMA
	 *    only) would strip SG/CSUM/TSO and force segmentation of
	 *    an otherwise passthrough-eligible superpacket. nat46
	 *    ignores vlan_all (data is already at IP level), so
	 *    mirroring features here is safe and a no-op in the
	 *    normal untagged case.
	 */
	dev->features |= NETIF_F_SG | NETIF_F_IP_CSUM | NETIF_F_IPV6_CSUM |
			 NETIF_F_TSO | NETIF_F_TSO6 | NETIF_F_TSO_ECN |
			 NETIF_F_TSO_MANGLEID;
	dev->hw_features = dev->features;
	dev->vlan_features = dev->features;
	dev->flags = IFF_NOARP | IFF_POINTOPOINT;
}

static int nat46_netdev_create(struct net *net, char *basename, struct net_device **dev)
{
	int ret = 0;
	char *devname = NULL;
	int automatic_name = 0;

	if (basename && strcmp("", basename)) {
		devname = kmalloc(strlen(basename)+1, GFP_KERNEL);
	} else {
		devname = kmalloc(strlen(NETDEV_DEFAULT_NAME)+3+1, GFP_KERNEL);
		automatic_name = 1;
	}
	if (!devname) {
		pr_err("nat46: can not allocate memory to store device name.\n");
		ret = -ENOMEM;
		goto err;
	}
	if (automatic_name) {
		/* Buffer is strlen(NETDEV_DEFAULT_NAME)+3+1 (see the
		 * kmalloc above); passing one less would truncate the
		 * last digit once netdev_count reaches three figures. */
		snprintf(devname, strlen(NETDEV_DEFAULT_NAME)+3+1, "%s%d", NETDEV_DEFAULT_NAME, netdev_count);
		netdev_count++;
	} else {
		strcpy(devname, basename);
	}

#if LINUX_VERSION_CODE <= KERNEL_VERSION(3,17,0)
	*dev = alloc_netdev(sizeof(nat46_netdev_priv_t), devname, nat46_netdev_setup);
#else
	*dev = alloc_netdev(sizeof(nat46_netdev_priv_t), devname, NET_NAME_UNKNOWN, nat46_netdev_setup);
#endif
	if (!*dev) {
		pr_err("nat46: Unable to allocate nat46 device '%s'.\n", devname);
		ret = -ENOMEM;
		goto err_alloc_dev;
	}

	dev_net_set(*dev, net);
	ret = register_netdev(*dev);
	if(ret) {
		/* Keep register_netdev()'s real errno instead of masking
		 * it as -ENOMEM. */
		pr_err("nat46: Unable to register nat46 device '%s': %d.\n", devname, ret);
		goto err_register_dev;
	}

	pr_info("nat46: netdevice nat46 '%s' created successfully.\n", devname);
	kfree(devname);

	return 0;

err_register_dev:
	/* nat46_netdev_setup() already attached an instance holding the
	 * slot's reference. The device was never registered, so there is
	 * no unregister to do, but the slot reference must still be
	 * dropped before free_netdev() or it leaks. */
	netdev_nat46_set_instance(*dev, NULL);
	free_netdev(*dev);
	*dev = NULL;
err_alloc_dev:
	kfree(devname);
err:
	return ret;
}

static void nat46_netdev_destroy(struct net_device *dev)
{
	/* Drop any single-pass fastpath binding pointing at this device
	 * BEFORE unregister/free: the PRE_ROUTING hook dereferences the
	 * stored pointer inside an RCU section, and the unbind's
	 * synchronize_rcu() is what makes the free below safe. */
	nat46_fastpath_unbind_dev(dev_net(dev), dev);
	dev->flags &= ~IFF_UP;
	netif_stop_queue(dev);
	netdev_nat46_set_instance(dev, NULL);
	unregister_netdev(dev);
	free_netdev(dev);
	pr_info("nat46: Destroying nat46 device.\n");
}

static int is_nat46(struct net_device *dev) {
	nat46_netdev_priv_t *priv;
	if (dev->netdev_ops != &nat46_netdev_ops) {
		return 0;
	}
	priv = netdev_priv(dev);
	return (priv && (NAT46_DEVICE_SIGNATURE == priv->sig));
}

/* Exported for the fastpath binder (nat46-module.c), which must refuse
 * binding a nat46 device as another device's underlay. */
int nat46_is_nat46_dev(struct net_device *dev) {
	return dev ? is_nat46(dev) : 0;
}

struct net_device *nat46_lookup_dev(struct net *net, char *name, int nat46_only)
{
	struct net_device *dev;
	struct net_device *out = NULL;

	if (!net || !name)
		return NULL;
	dev_lock_list();
	dev = first_net_device(net);
	while (dev) {
		if ((0 == strcmp(dev->name, name)) && (!nat46_only || is_nat46(dev))) {
			/* A device still linked in dev_base holds a reference
			 * from registration, so this increment (same pattern as
			 * dev_get_by_name()) cannot resurrect a dying device. */
			dev_hold(dev);
			out = dev;
			break;
		}
		dev = next_net_device(dev);
	}
	dev_unlock_list();
	return out;
}

static struct net_device *find_dev(struct net *net, char *name) {
	struct net_device *dev;
	struct net_device *out = NULL;

	if(!name) {
		return NULL;
	}

	dev_lock_list();
	dev = first_net_device(net);
	while (dev) {
		if((0 == strcmp(dev->name, name)) && is_nat46(dev)) {
			if(debug) {
				pr_info("found [%s]\n", dev->name);
			}
			out = dev;
			break;
		}
		dev = next_net_device(dev);
	}
	dev_unlock_list();
	return out;
}

int nat46_create(struct net *net, char *devname) {
	int ret = 0;
	struct net_device *dev = find_dev(net, devname);
	if (dev) {
		pr_err("Can not add: device '%s' already exists!\n", devname);
		return -1;
	}
	ret = nat46_netdev_create(net, devname, &dev);
	return ret;
}

int nat46_destroy(struct net *net, char *devname) {
	struct net_device *dev = find_dev(net, devname);
	if(dev) {
		pr_info("Destroying '%s'\n", devname);
		nat46_netdev_destroy(dev);
		return 0;
	} else {
		pr_err("Could not find device '%s'\n", devname);
		return -1;
	}
}

int nat46_insert(struct net *net, char *devname, char *buf) {
	struct net_device *dev = find_dev(net, devname);
	int ret = -1;
	if(dev) {
		nat46_instance_t *nat46 = nat46_get_instance_ref(dev);
		if (!nat46)
			return -1;
		nat46_instance_t *nat46_new = alloc_nat46_instance(nat46->npairs+1, nat46, 0, 1, -1);
		if(nat46_new) {
			/* Parse the new rule into the private copy before the
			 * packet path can see it, and publish it only if the
			 * whole rule was accepted (upstream 9d951fc). On
			 * failure the copy is released and the live instance
			 * is unchanged, so the RCU datapath sees either the
			 * old rules or a complete new rule, never a partial one. */
			ret = nat46_set_ipair_config(nat46_new, 0, buf, strlen(buf));
			if (0 == ret)
				netdev_nat46_set_instance(dev, nat46_new);
			else
				release_nat46_instance(nat46_new);
		} else {
			pr_err("Could not insert a new rule on device %s\n", devname);
		}
		release_nat46_instance(nat46);
	}
	return ret;
}

int nat46_configure(struct net *net, char *devname, char *buf) {
	struct net_device *dev = find_dev(net, devname);
	if(dev) {
		nat46_instance_t *nat46 = nat46_get_instance_ref(dev);
		int ret = -1;
		if (!nat46)
			return -1;
		/* Copy-on-write: nat46_set_config() edits rules in place, which
		 * an RCU reader could observe half-updated. Build and publish a
		 * complete replacement instead, only if the whole update parsed
		 * (upstream 9d951fc); a rejected update leaves the live rules
		 * unchanged. */
		nat46_instance_t *nat46_new = alloc_nat46_instance(nat46->npairs, nat46, 0, 0, -1);
		if(nat46_new) {
			ret = nat46_set_config(nat46_new, buf, strlen(buf));
			if (0 == ret)
				netdev_nat46_set_instance(dev, nat46_new);
			else
				release_nat46_instance(nat46_new);
		}
		release_nat46_instance(nat46);
		return ret;
	} else {
		return -1;
	}
}

/* Format rule @ipair of @inst into a freshly allocated, NUL-terminated
 * string sized from snprintf()'s own would-be length (two-pass:
 * count=0/buf=NULL measures, second call fills). Returns 0 or a
 * negative errno; on success out/len describe the allocation the
 * caller must kfree().
 *
 * Two passes matter here: the canonical rule is ~227 bytes for a
 * realistic MAP rule (up to ~310 with maximal fields), well over the
 * historical NAT46_CFG_BUFLEN=200. Formatting into a fixed 200-byte
 * buffer truncates, and comparing only the truncated prefix could
 * match the wrong rule (fields past the cut, e.g. debug, would be
 * invisible). Sizing from the measured length compares complete
 * canonical strings, for real rules of any length. */
static int nat46_get_ipair_config_alloc(nat46_instance_t *inst, int ipair,
					char **out, int *len)
{
	char *buf;
	int need, written;

	need = nat46_get_ipair_config(inst, ipair, NULL, 0);
	if (need <= 0)
		return -EINVAL;
	buf = kmalloc(need + 1, GFP_KERNEL);
	if (!buf)
		return -ENOMEM;
	written = nat46_get_ipair_config(inst, ipair, buf, need + 1);
	if (written != need) {
		kfree(buf);
		return -EINVAL;
	}
	*out = buf;
	*len = need;
	return 0;
}

/* Returns 0 on success (rule removed), -ENODEV (no such device/instance),
 * -EINVAL (rule unparseable or not found) or -ENOMEM. The proc writer
 * propagates this, so `echo remove … > control` failing means the rule
 * was NOT removed. */
int nat46_remove(struct net *net, char *devname, char *buf) {
	int ret = -EINVAL;
	char *config_remove = NULL;
	struct net_device *dev;
	/* Initialised: the old code tested `if (nat46)` on the
	 * find_dev()==NULL path, where nat46 was never assigned (UB, and
	 * a wild release if the garbage happened to be non-NULL). */
	nat46_instance_t *nat46 = NULL;
	nat46_instance_t *nat46_remove = NULL;
	int result_rem = 0;
	int i;

	/* Sequential checks, one reference acquired at a time, so every
	 * error path below releases exactly what was acquired:
	 *   dev found          -> no instance reference yet
	 *   nat46 (ref held)   -> must be released on every later path
	 *   nat46_remove (ref) -> must be released on every later path */
	dev = find_dev(net, devname);
	if (!dev)
		return -ENODEV;

	nat46 = nat46_get_instance_ref(dev);
	if (!nat46)
		return -ENODEV;

	nat46_remove = alloc_nat46_instance(1, NULL, -1, -1, -1);
	if (!nat46_remove) {
		ret = -ENOMEM;
		goto out_release;
	}

	if(nat46_set_ipair_config(nat46_remove, 0, buf, NAT46_CFG_BUFLEN) < 0)
		goto out_release;

	ret = nat46_get_ipair_config_alloc(nat46_remove, 0, &config_remove,
					   &result_rem);
	if (ret)
		goto out_release;
	ret = -EINVAL; /* overwritten with 0 only on an actual match */

	for(i = 0; i < nat46->npairs; i++) {
		char *config = NULL;
		int result = 0;

		ret = nat46_get_ipair_config_alloc(nat46, i, &config, &result);
		if (ret)
			break;
		if (result == result_rem &&
		    0 == memcmp(config_remove, config, result_rem)) {
			nat46_instance_t *nat46_new = alloc_nat46_instance(nat46->npairs-1, nat46, 0, 0, i);
			if(nat46_new) {
				netdev_nat46_set_instance(dev, nat46_new);
				ret = 0;
			} else {
				pr_err("Could not remove the rule from device %s\n", devname);
				ret = -ENOMEM;
			}
			kfree(config);
			break;
		}
		kfree(config);
	}
out_release:
	/* nat46_remove is NULL only on its alloc-failure path; guard
	 * anyway so no path can release a reference it does not hold.
	 * nat46's reference is released here on ALL paths past its
	 * acquisition, including the old code's missing-release
	 * set_ipair_config() failure path. */
	kfree(config_remove);
	if (nat46_remove)
		release_nat46_instance(nat46_remove);
	release_nat46_instance(nat46);
	return ret;
}

void nat64_show_all_configs(struct net *net, struct seq_file *m) {
        struct net_device *dev;
	dev_lock_list();
	/* Explicit RCU section also on < 6.9, where dev_lock_list() is the
	 * dev_base_lock read lock instead of rcu_read_lock(). Nesting is
	 * harmless. No refcount is taken here. */
	rcu_read_lock();
	dev = first_net_device(net);
	while (dev) {
		/* Hold the instance alive while formatting: a concurrent
		 * config, insert, remove or del can replace or clear it
		 * (upstream 14efd84 holds a refcount; here the enclosing
		 * rcu_read_lock() plus synchronize_rcu() in
		 * netdev_nat46_set_instance() provide the same guarantee).
		 * Devices with no valid instance (e.g. being deleted) are
		 * skipped. GFP_ATOMIC because sleeping inside RCU is illegal. */
		nat46_instance_t *nat46 = is_nat46(dev) ? nat46_get_instance_rcu(dev) : NULL;
		if(nat46) {
			int ipair = -1;
			char *buf = kmalloc(NAT46_CFG_BUFLEN + 1, GFP_ATOMIC);
			seq_printf(m, "add %s\n", dev->name);
			if(buf) {
				for(ipair = 0; ipair < nat46->npairs; ipair++) {
					nat46_get_ipair_config(nat46, ipair, buf, NAT46_CFG_BUFLEN);
					if(ipair < nat46->npairs-1) {
						seq_printf(m,"insert %s %s\n", dev->name, buf);
					} else {
						seq_printf(m,"config %s %s\n", dev->name, buf);
					}
				}
				seq_printf(m,"\n");
				kfree(buf);
			}
			/* No reference was taken (RCU lookup): nothing to release. */
		}
		dev = next_net_device(dev);
	}
	rcu_read_unlock();
	dev_unlock_list();

}

void nat46_destroy_all(struct net *net) {
        struct net_device *dev;
        struct net_device *nat46dev;
	do {
		dev_lock_list();
		nat46dev = NULL;
		dev = first_net_device(net);
		while (dev) {
			if(is_nat46(dev)) {
				nat46dev = dev;
			}
			dev = next_net_device(dev);
		}
		dev_unlock_list();
		if(nat46dev) {
			nat46_netdev_destroy(nat46dev);
		}
	} while (nat46dev);

}
