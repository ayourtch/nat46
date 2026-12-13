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
	 * the skb must still be IPv6. */
	if (bind && state->in && state->in != bind->nat46dev &&
	    state->in->ifindex == bind->underlay_ifindex &&
	    skb->protocol == htons(ETH_P_IPV6) &&
	    nat46_v6_fastpath(skb, bind->nat46dev))
		verdict = NF_STOLEN;
	rcu_read_unlock();
	return verdict;
}

/* Clear the binding (if any) on @nat46dev and stop the lazy defrag hook
 * once it is gone. Caller must hold nat46_bind_lock. The
 * synchronize_rcu() waits for any hook callback still reading the old
 * binding (hook callbacks never take nat46_bind_lock, so this cannot
 * deadlock). nf_defrag_ipv6_disable() only decrements the per-netns
 * user count (upstream nf_defrag_ipv6_hooks.c): if conntrack IPv6
 * also enabled defrag, the hook stays registered for it. */
static void nat46_fastpath_unbind_locked(struct net *net,
					 struct nat46_nsdata *nsdata,
					 struct net_device *nat46dev)
{
	struct nat46_wan_bind *bind, *old = NULL;

	bind = rcu_dereference_protected(nsdata->fastpath_bind,
					 lockdep_is_held(&nat46_bind_lock));
	if (bind && bind->nat46dev == nat46dev) {
		rcu_assign_pointer(nsdata->fastpath_bind, NULL);
		old = bind;
		if (nsdata->fastpath_defrag_on) {
			nf_defrag_ipv6_disable(net);
			nsdata->fastpath_defrag_on = 0;
		}
	}
	if (old) {
		synchronize_rcu();
		kfree(old);
		pr_info("nat46: fastpath binding removed for %s\n",
		       nat46dev->name);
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

	bind->underlay_ifindex = wan->ifindex;
	bind->nat46dev = nat46dev;
	snprintf(bind->nat46dev_name, sizeof(bind->nat46dev_name), "%s",
		 nat46dev->name);
	snprintf(bind->underlay_name, sizeof(bind->underlay_name), "%s",
		 wan->name);

	mutex_lock(&nat46_bind_lock);
	old = rcu_dereference_protected(nsdata->fastpath_bind,
					lockdep_is_held(&nat46_bind_lock));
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
	if (old) {
		synchronize_rcu();
		kfree(old);
	}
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

static int nat46_fastpath_clear_wan(struct net *net, char *nat46dev_name)
{
	struct net_device *nat46dev;
	int ret = -ENODEV;

	nat46dev = nat46_lookup_dev(net, nat46dev_name, 1);
	if (nat46dev) {
		nat46_fastpath_unbind_dev(net, nat46dev);
		dev_put(nat46dev);
		ret = 0;
	}
	return ret;
}

static int nat46_proc_show(struct seq_file *m, void *v)
{
	struct net *net;

	net = (struct net *)m->private;
	nat64_show_all_configs(net, m);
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
		} else if (0 == strcmp(arg_name, "insert")) {
			devname = get_devname(&tail);
			pr_info("nat46: insert new rule into device (%s) with '%s'\n", devname, tail);
			mutex_lock(&add_del_lock);
			nat46_insert(net, devname, tail);
			mutex_unlock(&add_del_lock);
		} else if (0 == strcmp(arg_name, "remove")) {
			devname = get_devname(&tail);
			pr_info("nat46: remove a rule from the device (%s) with '%s'\n", devname, tail);
			mutex_lock(&add_del_lock);
			nat46_remove(net, devname, tail);
			mutex_unlock(&add_del_lock);
		} else if (0 == strcmp(arg_name, "wan")) {
			char *wanname;

			devname = get_devname(&tail);
			wanname = get_devname(&tail);
			if (devname && wanname) {
				pr_info("nat46: fastpath binding %s <- %s\n", devname, wanname);
				mutex_lock(&add_del_lock);
				nat46_fastpath_set_wan(net, devname, wanname);
				mutex_unlock(&add_del_lock);
			}
		} else if (0 == strcmp(arg_name, "nowan")) {
			devname = get_devname(&tail);
			if (devname) {
				pr_info("nat46: removing fastpath binding for %s\n", devname);
				mutex_lock(&add_del_lock);
				nat46_fastpath_clear_wan(net, devname);
				mutex_unlock(&add_del_lock);
			}
		}
	}

	kfree(buf);
	return count;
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
	return 0;

error:
	return ret;
}

static void __exit nat46_exit(void)
{
	unregister_pernet_subsys(&nat46_net_ops);
	pr_info("nat46: module unloaded.\n");
}

module_init(nat46_init);
module_exit(nat46_exit);


