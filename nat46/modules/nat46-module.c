/*
 *
 * module-wide functions, mostly boilerplate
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

#include <linux/version.h>
#include <linux/module.h>
#include <linux/capability.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/ip.h>
#include <linux/icmp.h>
#include <linux/inet.h>
#include <linux/icmpv6.h>
#include <linux/inetdevice.h>
#include <linux/types.h>
#include <linux/netfilter_ipv4.h>
#include <linux/nsproxy.h>
#include <linux/sched.h>


#include <linux/fs.h>           // for basic filesystem
#include <linux/proc_fs.h>      // for the proc filesystem
#include <linux/seq_file.h>     // for sequence files

#include <linux/netdevice.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv6.h>
#include <linux/rcupdate.h>
#include <net/netfilter/ipv6/nf_defrag_ipv6.h>

#include <net/ip.h>
#include <net/tcp.h>
#include <net/udp.h>
#include <net/icmp.h>
#include <net/route.h>
#include <net/ip6_route.h>

#include <net/ipv6.h>
#include <net/netns/generic.h>

#include "nat46-core.h"
#include "nat46-module.h"
#include "nat46-netdev.h"

#define NAT46_PROC_NAME	"nat46"
#define NAT46_CONTROL_PROC_NAME "control"

#ifndef NAT46_VERSION
#define NAT46_VERSION __DATE__ " " __TIME__
#endif

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Andrew Yourtchenko <ayourtch@gmail.com>");
MODULE_DESCRIPTION("NAT46 stateless translation");

int debug = 0;
int zero_csum_pass = 0;
int ip_tos_ignore = 0;

module_param(debug, int, 0);
MODULE_PARM_DESC(debug, "debugging messages level (default=0)");

module_param(zero_csum_pass, int, 0);
MODULE_PARM_DESC(zero_csum_pass, "pass all-zero checksum unchanged (default=0)");

module_param(ip_tos_ignore, int, 0);
MODULE_PARM_DESC(ip_tos_ignore, "ignore IPv4/IPv6 DS field and set traffic class or TOS to zero (default=0)");

static DEFINE_MUTEX(add_del_lock);
/* Serializes fastpath binding replacement/removal against
 * nat46_netdev_destroy() (which calls nat46_fastpath_unbind_dev()).
 * Lock order: add_del_lock -> nat46_bind_lock -> nf_defrag_ipv6's
 * defrag6_mutex (taken inside nf_defrag_ipv6_enable/disable()).
 * The PRE_ROUTING hook itself never takes nat46_bind_lock; it only
 * reads the binding under RCU, so the synchronize_rcu()s below
 * cannot deadlock against a hook callback. */
static DEFINE_MUTEX(nat46_bind_lock);

/*
 * Single-pass download fastpath (experimental prototype, see DESIGN.md):
 * an IPv6 PRE_ROUTING hook that translates MAP-domain packets arriving
 * on the configured WAN underlay in place (nat46_v6_fastpath) instead of
 * routing them to the nat46 netdev first.
 *
 * Priority NF_IP6_PRI_CONNTRACK-50 (-250): after the defrag hook
 * (NF_IP6_PRI_CONNTRACK_DEFRAG, -400 -- verified in upstream v6.12
 * net/ipv6/netfilter/nf_defrag_ipv6_hooks.c, ipv6_defrag_ops[]:
 * .priority = NF_IP6_PRI_CONNTRACK_DEFRAG for both the PRE_ROUTING
 * and LOCAL_OUT ops; fragments arrive reassembled, exactly as they
 * do today at routing time) and after the raw table
 * (NF_IP6_PRI_RAW, -300; fw4 raw prerouting still applies), but
 * before conntrack (NF_IP6_PRI_CONNTRACK, -200; handled packets
 * never create a v6 conntrack entry - the v4 conntrack is created
 * after reinjection).
 */
#define NAT46_V6_FASTPATH_PRIO (NF_IP6_PRI_CONNTRACK - 50)

struct nat46_wan_bind {
	int underlay_ifindex;		/* ifindex of the WAN underlay dev */
	struct net_device *nat46dev;	/* raw pointer, RCU+unbind lifetime */
	/* Raw pointer to the underlay, for identity comparison only:
	 * the datapath NEVER dereferences it. It points at the object
	 * that existed at bind time; the NETDEV_UNREGISTER notifier
	 * (nat46_netdev_event()) clears the binding before that object
	 * can be freed and its address/ifindex reused, and the hook
	 * additionally compares ifindex + name. Kept deliberately
	 * without dev_hold(): holding the underlay would block its
	 * unregister. */
	struct net_device *underlay_dev;
	char nat46dev_name[IFNAMSIZ];
	char underlay_name[IFNAMSIZ];
};

struct nat46_nsdata {
	struct proc_dir_entry *proc_entry;
	struct proc_dir_entry *proc_parent;
	struct nf_hook_ops fastpath_hook;
	int fastpath_hook_registered;
	int fastpath_defrag_on;
	struct nat46_wan_bind __rcu *fastpath_bind;
};

static unsigned int nat46_netid;


static struct net *nat46_get_net(void)
{
	struct task_struct *task = current;
	if (!task || !task->nsproxy || !task->nsproxy->net_ns)
		return NULL;

	return task->nsproxy->net_ns;
}

static unsigned int nat46_v6_pre_routing_hook(void *priv, struct sk_buff *skb,
					       const struct nf_hook_state *state)
{
	struct nat46_nsdata *nsdata = priv;
	struct nat46_wan_bind *bind;
	unsigned int verdict = NF_ACCEPT;

	rcu_read_lock();
	bind = rcu_dereference(nsdata->fastpath_bind);
	/* Anti-loop guards, defence in depth (see nat46_v6_fastpath):
	 * this hook is NFPROTO_IPV6-only and the reinjected packet is
	 * ETH_P_IP on the nat46 device, so it cannot re-enter here;
	 * state->in must be the bound underlay (not the nat46dev) and
	 * the skb must still be IPv6.
	 *
	 * ifindex-reuse guard: state->in must be the very underlay
	 * object bound (pointer identity, never dereferencing the
	 * stored pointer), with the bound ifindex AND name. If the
	 * underlay is destroyed and its ifindex is reused by a
	 * different interface, the pointer/name checks stop the hook
	 * from silently translating that other device's traffic; the
	 * notifier clears the stale binding outright. Reading ->name
	 * under rcu_read_lock() follows dev_get_by_name_rcu(). If the
	 * underlay is recreated (same name, different ifindex) the
	 * binding simply stops matching until it is re-bound. */
	if (bind && state->in && bind->underlay_dev &&
	    state->in == bind->underlay_dev &&
	    state->in != bind->nat46dev &&
	    state->in->ifindex == bind->underlay_ifindex &&
	    !strcmp(state->in->name, bind->underlay_name) &&
	    skb->protocol == htons(ETH_P_IPV6) &&
	    nat46_v6_fastpath(skb, bind->nat46dev))
		verdict = NF_STOLEN;
	rcu_read_unlock();
	return verdict;
}

/* Clear the binding (if any) referring to @dev -- either as the nat46
 * device (the destroy path) or as the underlay (the netdevice notifier
 * path) -- and stop the lazy defrag hook once it is gone. Caller must
 * hold nat46_bind_lock. The synchronize_rcu() waits for any hook
 * callback still reading the old binding (hook callbacks never take
 * nat46_bind_lock, so this cannot deadlock). nf_defrag_ipv6_disable()
 * only decrements the per-netns user count (upstream
 * nf_defrag_ipv6_hooks.c): if conntrack IPv6 also enabled defrag, the
 * hook stays registered for it. */
static void nat46_fastpath_unbind_locked(struct net *net,
					 struct nat46_nsdata *nsdata,
					 struct net_device *dev)
{
	struct nat46_wan_bind *bind, *old = NULL;

	bind = rcu_dereference_protected(nsdata->fastpath_bind,
					 lockdep_is_held(&nat46_bind_lock));
	if (bind && (bind->nat46dev == dev || bind->underlay_dev == dev)) {
		rcu_assign_pointer(nsdata->fastpath_bind, NULL);
		old = bind;
		if (nsdata->fastpath_defrag_on) {
			nf_defrag_ipv6_disable(net);
			nsdata->fastpath_defrag_on = 0;
		}
	}
	if (old) {
		/* Log from the binding's own copies, before freeing it:
		 * @dev may be mid-unregister on the notifier path. */
		pr_info("nat46: fastpath binding removed for %s <- %s\n",
		       old->nat46dev_name, old->underlay_name);
		synchronize_rcu();
		kfree(old);
	}
}

void nat46_fastpath_unbind_dev(struct net *net, struct net_device *dev)
{
	struct nat46_nsdata *nsdata;

	if (!net || !dev)
		return;
	nsdata = net_generic(net, nat46_netid);
	mutex_lock(&nat46_bind_lock);
	nat46_fastpath_unbind_locked(net, nsdata, dev);
	mutex_unlock(&nat46_bind_lock);
}

/* Drop the binding when either endpoint device goes away, and keep
 * its stored names current on NETDEV_CHANGENAME. This is what makes
 * the raw underlay_dev pointer in the binding safe: the binding is
 * cleared (and RCU-drained) on NETDEV_UNREGISTER, i.e. before the
 * device memory can be freed and reused, so the hook can never
 * compare against -- let alone translate for -- a new device that
 * recycled the address or the ifindex. (Publication is additionally
 * re-validated under nat46_bind_lock in nat46_fastpath_set_wan(), so
 * a device already in NETREG_UNREGISTERING cannot acquire a fresh
 * binding after this notifier has passed.) NETDEV_UNREGISTER is
 * delivered from process context (unregister_netdevice*()), so
 * taking nat46_bind_lock and synchronize_rcu() here is legal; the
 * CHANGENAME path takes only the mutex.
 * Lock order: the notifier path reaches nat46_bind_lock with RTNL
 * held (unregister path); no path takes RTNL while holding
 * nat46_bind_lock, so the orders cannot invert. Lifetime: the
 * notifier is registered after the pernet ops in nat46_init() and
 * unregistered before them in nat46_exit(); during a netns exit the
 * devices in that netns are unregistered before the pernet .exit
 * handlers run, so net_generic() here is still valid. */
static int nat46_netdev_event(struct notifier_block *nb,
			      unsigned long event, void *ptr)
{
	struct net_device *dev = netdev_notifier_info_to_dev(ptr);
	struct net *net;
	struct nat46_nsdata *nsdata;
	struct nat46_wan_bind *bind;

	if (!dev || (event != NETDEV_UNREGISTER &&
		     event != NETDEV_CHANGENAME))
		return NOTIFY_DONE;
	net = dev_net(dev);
	if (!net)
		return NOTIFY_DONE;
	nsdata = net_generic(net, nat46_netid);
	if (!nsdata)
		return NOTIFY_DONE;
	mutex_lock(&nat46_bind_lock);
	if (event == NETDEV_CHANGENAME) {
		/* Refresh the stored name(s) instead of leaving a stale
		 * binding that silently stops matching (fail-closed but
		 * stuck -EBUSY until nowan). Pointer identity is
		 * authoritative; the name is only an ifindex-reuse
		 * guard. The in-place update races benignly with the
		 * hook's RCU strcmp(): the buffer is fixed-size and
		 * always NUL-terminated (kzalloc + snprintf), so a torn
		 * transient read at worst mismatches (packet falls back
		 * to the stock path) for that one packet. dev->name is
		 * already the new name here (rename precedes notify). */
		bind = rcu_dereference_protected(nsdata->fastpath_bind,
					lockdep_is_held(&nat46_bind_lock));
		if (bind && bind->underlay_dev == dev) {
			snprintf(bind->underlay_name,
				 sizeof(bind->underlay_name), "%s", dev->name);
			pr_info("nat46: fastpath underlay renamed to %s; "
			       "binding %s <- %s refreshed\n",
			       dev->name, bind->nat46dev_name,
			       bind->underlay_name);
		}
		if (bind && bind->nat46dev == dev)
			snprintf(bind->nat46dev_name,
				 sizeof(bind->nat46dev_name), "%s", dev->name);
	} else {
		nat46_fastpath_unbind_locked(net, nsdata, dev);
	}
	mutex_unlock(&nat46_bind_lock);
	return NOTIFY_DONE;
}

static struct notifier_block nat46_netdev_notifier = {
	.notifier_call = nat46_netdev_event,
};

/* Clear whatever binding exists in this netns (namespace teardown). */
static void nat46_fastpath_unbind_all(struct net *net)
{
	struct nat46_nsdata *nsdata = net_generic(net, nat46_netid);
	struct nat46_wan_bind *bind, *old = NULL;

	mutex_lock(&nat46_bind_lock);
	bind = rcu_dereference_protected(nsdata->fastpath_bind,
					 lockdep_is_held(&nat46_bind_lock));
	if (bind) {
		rcu_assign_pointer(nsdata->fastpath_bind, NULL);
		old = bind;
	}
	if (nsdata->fastpath_defrag_on) {
		nf_defrag_ipv6_disable(net);
		nsdata->fastpath_defrag_on = 0;
	}
	mutex_unlock(&nat46_bind_lock);
	if (old) {
		synchronize_rcu();
		kfree(old);
	}
}

/* Endpoint usability for a binding: both devices still registered in
 * this netns. Checked once after lookup and AGAIN under
 * nat46_bind_lock immediately before publication — see the TOCTOU
 * note in nat46_fastpath_set_wan(). */
static bool nat46_bind_endpoints_ok(struct net *net,
				    struct net_device *nat46dev,
				    struct net_device *wan)
{
	return wan && nat46dev &&
	       dev_net(wan) == net && dev_net(nat46dev) == net &&
	       wan->reg_state == NETREG_REGISTERED &&
	       nat46dev->reg_state == NETREG_REGISTERED &&
	       wan->ifindex > 0;
}

static int nat46_fastpath_set_wan(struct net *net, char *nat46dev_name,
				  char *wan_name)
{
	struct nat46_nsdata *nsdata = net_generic(net, nat46_netid);
	struct nat46_wan_bind *bind, *old;
	struct net_device *nat46dev = NULL, *wan = NULL;
	int ret = -ENODEV;

	bind = kzalloc(sizeof(*bind), GFP_KERNEL);
	if (!bind)
		return -ENOMEM;

	/* References are held only to resolve the devices safely here;
	 * the binding intentionally keeps no permanent dev_hold (that
	 * would block free_netdev()). Lifetime is RCU + unbind-before-
	 * destroy (see nat46_fastpath_unbind_dev). */
	nat46dev = nat46_lookup_dev(net, nat46dev_name, 1);
	wan = nat46_lookup_dev(net, wan_name, 0);
	if (!nat46dev || !wan) {
		pr_warn("nat46: wan binding needs an existing "
		       "nat46 device and underlay (got '%s' / '%s')\n",
		       nat46dev_name, wan_name);
		goto put_devs;
	}
	if (wan == nat46dev) {
		/* Self-binding would make the hook match its own
		 * reinjection device: refuse it at config time. */
		pr_warn("nat46: wan binding underlay '%s' is "
		       "the nat46 device itself; refusing\n", wan_name);
		ret = -EINVAL;
		goto put_devs;
	}
	/* Both devices were resolved by name inside @net (references
	 * held), so existence/netns membership are already established.
	 * What remains is to refuse a device that exists only in name --
	 * still being registered or already going away -- and a nat46
	 * device masquerading as an underlay. IFF_UP is deliberately NOT
	 * required: binding before the underlay comes up is legitimate
	 * (the hook simply matches nothing until packets arrive). */
	if (!nat46_bind_endpoints_ok(net, nat46dev, wan)) {
		pr_warn("nat46: wan binding '%s' <- '%s': device not a "
		       "registered netdev in this netns (wan reg_state %d "
		       "ifindex %d, nat46 reg_state %d); refusing\n",
		       nat46dev_name, wan_name, wan->reg_state, wan->ifindex,
		       nat46dev->reg_state);
		ret = -ENODEV;
		goto put_devs;
	}
	if (nat46_is_nat46_dev(wan)) {
		pr_warn("nat46: wan binding underlay '%s' is a nat46 "
		       "device; refusing\n", wan_name);
		ret = -EINVAL;
		goto put_devs;
	}

	bind->underlay_ifindex = wan->ifindex;
	bind->nat46dev = nat46dev;
	bind->underlay_dev = wan;
	snprintf(bind->nat46dev_name, sizeof(bind->nat46dev_name), "%s",
		 nat46dev->name);
	snprintf(bind->underlay_name, sizeof(bind->underlay_name), "%s",
		 wan->name);

	mutex_lock(&nat46_bind_lock);
	/* TOCTOU re-validation (review): the checks above ran without
	 * the lock. unregister_netdevice_many_notify() sets
	 * NETREG_UNREGISTERING *before* invoking our notifier, both
	 * under RTNL. So either (a) the endpoint is already going away
	 * when we re-check now — reject, nothing is published and the
	 * notifier (queued behind this lock) correctly finds no binding
	 * for it — or (b) it is still REGISTERED now, we publish, and
	 * the notifier, serialized behind this same lock, clears the
	 * just-published binding when it runs next. Without this
	 * re-check, order (a) published a binding onto a device that
	 * the notifier had already passed and that could then be freed
	 * and its address/ifindex reused. The dev_hold()s from lookup
	 * keep both objects alive until put_devs, so the fields read
	 * here are stable. Snapshot names/ifindex are refreshed from
	 * the held devices in case of a rename between fill and lock
	 * (pointer identity is authoritative; the name is only a
	 * reuse guard). */
	if (!nat46_bind_endpoints_ok(net, nat46dev, wan) ||
	    wan->ifindex != bind->underlay_ifindex) {
		pr_warn("nat46: wan binding '%s' <- '%s': endpoint going "
		       "away concurrently (wan reg_state %d ifindex %d, "
		       "nat46 reg_state %d); refusing\n",
		       nat46dev_name, wan_name, wan->reg_state,
		       wan->ifindex, nat46dev->reg_state);
		mutex_unlock(&nat46_bind_lock);
		ret = -ENODEV;
		goto put_devs;
	}
	snprintf(bind->nat46dev_name, sizeof(bind->nat46dev_name), "%s",
		 nat46dev->name);
	snprintf(bind->underlay_name, sizeof(bind->underlay_name), "%s",
		 wan->name);
	old = rcu_dereference_protected(nsdata->fastpath_bind,
					lockdep_is_held(&nat46_bind_lock));
	/* One binding per netns (single fastpath_bind pointer). A second,
	 * DIFFERENT binding must not silently replace the first: the
	 * operator would keep believing traffic is bound elsewhere.
	 * Refuse it loudly (-EBUSY, propagated to /proc writers); an
	 * idempotent re-bind of the identical pair succeeds as a no-op,
	 * which keeps the hotplug/benchmark scripts' repeated `wan`
	 * working. Recovery: `nowan <nat46dev>` first, then the new
	 * `wan`. The single-WAN deployment (wan map-wan6_4 eth1.101) is
	 * unaffected. */
	if (old && (old->nat46dev != nat46dev ||
		    old->underlay_dev != wan ||
		    old->underlay_ifindex != wan->ifindex ||
		    strcmp(old->underlay_name, wan->name))) {
		pr_warn("nat46: fastpath already bound in this netns "
		       "(%s <- %s ifindex %d); refusing second binding "
		       "%s <- %s, run 'nowan %s' first\n",
		       old->nat46dev_name, old->underlay_name,
		       old->underlay_ifindex, nat46dev_name, wan_name,
		       old->nat46dev_name);
		mutex_unlock(&nat46_bind_lock);
		ret = -EBUSY;
		goto put_devs;
	}
	if (old) {
		/* Identical re-bind: keep the published binding, drop the
		 * duplicate just allocated. */
		mutex_unlock(&nat46_bind_lock);
		kfree(bind);
		bind = NULL;
		pr_info("nat46: fastpath binding %s <- %s (ifindex %d) "
		       "already active; idempotent re-bind\n",
		       nat46dev->name, wan->name, wan->ifindex);
		ret = 0;
		goto put_devs;
	}
	rcu_assign_pointer(nsdata->fastpath_bind, bind);
	if (!nsdata->fastpath_defrag_on) {
		/* Lazy: fragments must be reassembled before our hook
		 * (priority -250 > defrag -400) only while the fastpath
		 * is bound; leave other netns behaviour untouched.
		 * nf_defrag_ipv6_enable() is refcounted per netns
		 * upstream; if conntrack IPv6 already enabled it, this
		 * just bumps the count. */
		if (nf_defrag_ipv6_enable(net) == 0)
			nsdata->fastpath_defrag_on = 1;
		else
			pr_warn("nat46: nf_defrag_ipv6_enable "
			       "failed; fragmented MAP traffic will use "
			       "the stock per-fragment path\n");
	}
	mutex_unlock(&nat46_bind_lock);
	if (!nsdata->fastpath_hook_registered)
		pr_warn("nat46: fastpath hook not registered in "
		       "this netns; binding '%s' is inert\n", nat46dev_name);
	pr_info("nat46: fastpath binding %s <- %s (ifindex %d)\n",
	       nat46dev->name, wan->name, wan->ifindex);
	ret = 0;

put_devs:
	if (wan)
		dev_put(wan);
	if (nat46dev)
		dev_put(nat46dev);
	if (ret)
		kfree(bind);
	return ret;
}

/* Idempotent by contract: `nowan` is a teardown command, called from
 * hotplug ifdown paths where netifd may already have deleted the
 * nat46 device (and the destroy/notifier paths will already have
 * dropped any binding for it). "Device missing" and "device present
 * but not bound" are therefore both success (0), logged, not -ENODEV:
 * a failed `echo nowan …` on an already-gone device would otherwise
 * turn a no-op into a fatal hotplug error in
 * scripts/20-nat46-singlepass, which exits 1 on a failed nowan.
 * Binding errors that matter (missing args) are still reported by
 * the caller. A nat46dev renamed since binding must be unbound by
 * its current name; the binding itself tracks the device object. */
static int nat46_fastpath_clear_wan(struct net *net, char *nat46dev_name)
{
	struct net_device *nat46dev;

	nat46dev = nat46_lookup_dev(net, nat46dev_name, 1);
	if (!nat46dev) {
		pr_info("nat46: nowan %s: no such nat46 device; nothing "
		       "to clear (idempotent)\n", nat46dev_name);
		return 0;
	}
	nat46_fastpath_unbind_dev(net, nat46dev);
	dev_put(nat46dev);
	return 0;
}

static int nat46_proc_show(struct seq_file *m, void *v)
{
	struct net *net;
	struct nat46_nsdata *nsdata;
	struct nat46_wan_bind *bind;
	char nat46dev_name[IFNAMSIZ] = "";
	char underlay_name[IFNAMSIZ] = "";

	net = (struct net *)m->private;
	nat64_show_all_configs(net, m);

	/* Fastpath binding status line for check-snapshot.sh and
	 * operators: "# fastpath wan <nat46dev> <underlay>" when bound,
	 * "# fastpath none" otherwise. Only the copied-in-module name
	 * strings are used — no device pointer is dereferenced (the
	 * nat46dev/underlay_dev fields are never touched here).
	 *
	 * Locking: seq_file show runs in process context and may sleep,
	 * so nat46_bind_lock (a mutex) is legal here, unlike in the
	 * datapath hook. Taking it gives a consistent snapshot of the
	 * two names: publication (set_wan), unbind and the
	 * NETDEV_CHANGENAME refresh all mutate/replace the binding
	 * under this lock, whereas an RCU read could observe a name
	 * mid-update. The names are copied out under the lock and the
	 * lock is dropped before seq_printf(), so the lock is never
	 * held across the (potentially allocating) seq output path.
	 * The only holders that could delay this reader are control
	 * paths (bind/unbind/rename, incl. their synchronize_rcu()),
	 * never the packet path. */
	if (net) {
		nsdata = net_generic(net, nat46_netid);
		mutex_lock(&nat46_bind_lock);
		bind = rcu_dereference_protected(nsdata->fastpath_bind,
					lockdep_is_held(&nat46_bind_lock));
		if (bind && bind->nat46dev_name[0] && bind->underlay_name[0]) {
			/* Fixed-size arrays on both sides, always
			 * NUL-terminated (kzalloc + snprintf at bind
			 * time); full-array copy, re-assert the NUL. */
			memcpy(nat46dev_name, bind->nat46dev_name,
			       sizeof(nat46dev_name));
			memcpy(underlay_name, bind->underlay_name,
			       sizeof(underlay_name));
			nat46dev_name[IFNAMSIZ - 1] = '\0';
			underlay_name[IFNAMSIZ - 1] = '\0';
		}
		mutex_unlock(&nat46_bind_lock);
	}
	if (nat46dev_name[0] && underlay_name[0])
		seq_printf(m, "# fastpath wan %s %s\n",
			   nat46dev_name, underlay_name);
	else
		seq_printf(m, "# fastpath none\n");
	return 0;
}

static int nat46_proc_open(struct inode *inode, struct file *file)
{
	struct net *net;

	net = nat46_get_net();
	if (!net)
		return -EFAULT;

	return single_open(file, nat46_proc_show, net);
}

static char *get_devname(char **ptail)
{
	const int maxlen = IFNAMSIZ-1;
	char *devname = get_next_arg(ptail);
	if(devname && (strlen(devname) > maxlen)) {
		pr_info("nat46: '%s' is longer than %d chars, truncating\n", devname, maxlen);
		devname[maxlen] = 0;
	}
	return devname;
}

static ssize_t nat46_proc_write(struct file *file, const char __user *buffer,
                              size_t count, loff_t *ppos)
{
	struct net *net;
	char *buf = NULL;
	char *tail = NULL;
	char *devname = NULL;
	char *arg_name = NULL;
	int ret = 0;

	net = nat46_get_net();
	if (!net)
		return -EFAULT;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(3, 8, 0)
	if (!ns_capable(net->user_ns, CAP_NET_ADMIN))
#else
	if (!capable(CAP_NET_ADMIN))
#endif
		return -EPERM;

	buf = kmalloc(sizeof(char) * (count + 1), GFP_KERNEL);
	if (!buf)
		return -ENOMEM;

	if (copy_from_user(buf, buffer, count)) {
		kfree(buf);
		return -EFAULT;
	}
	tail = buf;
	buf[count] = '\0';
	if( (count > 0) && (buf[count-1] == '\n') ) {
		buf[count-1] = '\0';
	}

	while (NULL != (arg_name = get_next_arg(&tail))) {
		if (0 == strcmp(arg_name, "add")) {
			devname = get_devname(&tail);
			pr_info("nat46: adding device (%s)\n", devname);
			mutex_lock(&add_del_lock);
			nat46_create(net, devname);
			mutex_unlock(&add_del_lock);
		} else if (0 == strcmp(arg_name, "del")) {
			devname = get_devname(&tail);
			pr_info("nat46: deleting device (%s)\n", devname);
			mutex_lock(&add_del_lock);
			nat46_destroy(net, devname);
			mutex_unlock(&add_del_lock);
		} else if (0 == strcmp(arg_name, "config")) {
			devname = get_devname(&tail);
			pr_info("nat46: configure device (%s) with '%s'\n", devname, tail);
			mutex_lock(&add_del_lock);
			nat46_configure(net, devname, tail);
			mutex_unlock(&add_del_lock);
			/* Terminal for this write: the rule is the rest
			 * of the buffer and config parsing consumes it
			 * destructively (in its own tail copy), leaving
			 * proc's tail pointing at the first rule token.
			 * Continuing the loop would re-read rule tokens
			 * (e.g. local.style) as commands and fail the
			 * write with -EINVAL. */
			break;
		} else if (0 == strcmp(arg_name, "insert")) {
			devname = get_devname(&tail);
			pr_info("nat46: insert new rule into device (%s) with '%s'\n", devname, tail);
			mutex_lock(&add_del_lock);
			nat46_insert(net, devname, tail);
			mutex_unlock(&add_del_lock);
			/* Terminal for this write, same reason as
			 * config above. */
			break;
		} else if (0 == strcmp(arg_name, "remove")) {
			devname = get_devname(&tail);
			if (!devname) {
				pr_warn("nat46: 'remove' needs <nat46dev>\n");
				ret = -EINVAL;
				break;
			}
			pr_info("nat46: remove a rule from the device (%s) with '%s'\n", devname, tail);
			mutex_lock(&add_del_lock);
			/* Unlike add/config/insert (netifd's map writer,
			 * unchecked), no in-tree caller depends on a
			 * swallowed remove failure, and silently
			 * succeeding while removing nothing is exactly
			 * the bug a failed remove must not hide: propagate
			 * nat46_remove()'s -ENODEV/-EINVAL/-ENOMEM. */
			ret = nat46_remove(net, devname, tail);
			mutex_unlock(&add_del_lock);
			/* Terminal for this write, same reason as
			 * config above (rule = rest of buffer, parsed
			 * destructively); ret already holds any
			 * propagated error. */
			break;
		} else if (0 == strcmp(arg_name, "wan")) {
			char *wanname;

			devname = get_devname(&tail);
			wanname = get_devname(&tail);
			if (!devname || !wanname) {
				pr_warn("nat46: 'wan' needs <nat46dev> "
				       "<underlay>\n");
				ret = -EINVAL;
				break;
			}
			pr_info("nat46: fastpath binding %s <- %s\n", devname, wanname);
			mutex_lock(&add_del_lock);
			ret = nat46_fastpath_set_wan(net, devname, wanname);
			mutex_unlock(&add_del_lock);
			/* Terminal for this write (one binding command
			 * per write in all in-tree callers); ret holds
			 * any propagated error. */
			break;
		} else if (0 == strcmp(arg_name, "nowan")) {
			devname = get_devname(&tail);
			if (!devname) {
				pr_warn("nat46: 'nowan' needs <nat46dev>\n");
				ret = -EINVAL;
				break;
			}
			pr_info("nat46: removing fastpath binding for %s\n", devname);
			mutex_lock(&add_del_lock);
			ret = nat46_fastpath_clear_wan(net, devname);
			mutex_unlock(&add_del_lock);
			/* Terminal for this write, as wan above. */
			break;
		} else {
			/* Unknown command: fail the write instead of
			 * silently reporting success. Commands consumed
			 * earlier in this same write have already been
			 * applied; nothing after the bad token runs. */
			pr_warn("nat46: unknown control command '%s'\n",
			       arg_name);
			ret = -EINVAL;
			break;
		}
	}

	kfree(buf);
	/* A negative return makes write(2) fail, so `echo ... > control`
	 * exits non-zero and hotplug/scripts can react (the fastpath
	 * hotplug script tests exactly that). Until now every path
	 * returned `count`, so a failed `wan` bind was indistinguishable
	 * from success. The legacy add/del/config/insert commands above
	 * keep their historical fire-and-forget reporting (their helpers
	 * return -1/0, and netifd's map writer does not check); `remove`
	 * and `wan`/`nowan` argument/validation errors propagate.
	 * `nowan` itself stays idempotent (missing dev / no binding =
	 * success, see nat46_fastpath_clear_wan()).
	 * Loop terminals: config/insert/remove/wan/nowan end the write
	 * (they consume the rest of the buffer); only add/del — fixed
	 * one-argument commands — may repeat in a single write, and a
	 * genuinely unknown first/next command still fails -EINVAL. */
	return ret ? ret : (ssize_t)count;
}

#if LINUX_VERSION_CODE < KERNEL_VERSION(5,6,0)
static const struct file_operations nat46_proc_fops = {
	.owner		= THIS_MODULE,
	.open		= nat46_proc_open,
	.read		= seq_read,
	.llseek		= seq_lseek,
	.release	= single_release,
	.write		= nat46_proc_write,
};
#else
static const struct proc_ops nat46_proc_fops = {
	.proc_open	= nat46_proc_open,
	.proc_read	= seq_read,
	.proc_lseek	= seq_lseek,
	.proc_release	= single_release,
	.proc_write	= nat46_proc_write,
};
#endif


static int __net_init nat46_ns_init(struct net *net)
{
	struct nat46_nsdata *nsdata;

	nsdata = net_generic(net, nat46_netid);
	nsdata->proc_parent = proc_mkdir(NAT46_PROC_NAME, net->proc_net);
	if (nsdata->proc_parent) {
		nsdata->proc_entry = proc_create(NAT46_CONTROL_PROC_NAME, 0644, nsdata->proc_parent, &nat46_proc_fops);
		if(!nsdata->proc_entry) {
			remove_proc_entry(NAT46_PROC_NAME, net->proc_net);
			nsdata->proc_parent = NULL;
			pr_err("Error creating proc entry");
			return -ENOMEM;
		}
	}

	/* Single-pass fastpath hook (see DESIGN.md). Registration failure
	 * is non-fatal: without it the fastpath binding stays inert and
	 * all traffic uses the stock xmit path. */
	nsdata->fastpath_hook.hook = nat46_v6_pre_routing_hook;
	nsdata->fastpath_hook.pf = NFPROTO_IPV6;
	nsdata->fastpath_hook.hooknum = NF_INET_PRE_ROUTING;
	nsdata->fastpath_hook.priority = NAT46_V6_FASTPATH_PRIO;
	/* No .owner: struct nf_hook_ops has no owner field in 6.12
	 * (upstream netfilter modules just don't set one; the hook is
	 * unregistered in nat46_ns_exit() before the module can go). */
	nsdata->fastpath_hook.priv = nsdata;
	if (nf_register_net_hook(net, &nsdata->fastpath_hook)) {
		pr_warn("nat46: v6 fastpath hook registration "
		       "failed; fastpath disabled in this netns\n");
	} else {
		nsdata->fastpath_hook_registered = 1;
	}
	return 0;
}

static void __net_exit nat46_ns_exit(struct net *net)
{
	struct nat46_nsdata *nsdata;

	nsdata = net_generic(net, nat46_netid);
	/* Stop the hook and drop the binding (and the lazy defrag hook)
	 * BEFORE destroying devices: no callback may dereference the
	 * nsdata or a nat46 device past this point. */
	if (nsdata->fastpath_hook_registered) {
		nf_unregister_net_hook(net, &nsdata->fastpath_hook);
		nsdata->fastpath_hook_registered = 0;
		synchronize_rcu();
	}
	nat46_fastpath_unbind_all(net);

	nat46_destroy_all(net);
	if (nsdata->proc_parent) {
		if (nsdata->proc_entry) {
			remove_proc_entry(NAT46_CONTROL_PROC_NAME, nsdata->proc_parent);
		}
		remove_proc_entry(NAT46_PROC_NAME, net->proc_net);
	}
}

static struct pernet_operations nat46_net_ops = {
  .init = nat46_ns_init,
  .exit = nat46_ns_exit,
  .id = &nat46_netid,
  .size = sizeof(struct nat46_nsdata),
};

static int __init nat46_init(void)
{
	int ret = 0;

	pr_info("nat46: module (version %s) loaded.\n", NAT46_VERSION);
	ret = register_pernet_subsys(&nat46_net_ops);
	if(ret) {
		goto error;
	}
	/* Registered after the pernet ops so nat46_netid is valid in the
	 * callback; removed before them in nat46_exit(). */
	ret = register_netdevice_notifier(&nat46_netdev_notifier);
	if(ret) {
		pr_err("nat46: registering netdevice notifier failed: %d\n",
		       ret);
		unregister_pernet_subsys(&nat46_net_ops);
		goto error;
	}
	return 0;

error:
	return ret;
}

static void __exit nat46_exit(void)
{
	unregister_netdevice_notifier(&nat46_netdev_notifier);
	unregister_pernet_subsys(&nat46_net_ops);
	pr_info("nat46: module unloaded.\n");
}

module_init(nat46_init);
module_exit(nat46_exit);


