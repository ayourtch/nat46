/*
 * glue functions, candidates to go to -core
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


#include "nat46-glue.h"
#include "nat46-core.h"

/* Only the (rare) control path serializes on this lock. The datapath uses
 * rcu_read_lock()/rcu_dereference() and takes no lock and no reference. */
static DEFINE_SPINLOCK(ref_lock);
static int is_valid_nat46(nat46_instance_t *nat46) {
  return (nat46 && (nat46->sig == NAT46_SIGNATURE));
}

nat46_instance_t *alloc_nat46_instance(int npairs, nat46_instance_t *old, int from_ipair, int to_ipair, int remove_ipair) {
  nat46_instance_t *nat46 = kzalloc(sizeof(nat46_instance_t) + npairs*sizeof(nat46_xlate_rulepair_t), GFP_KERNEL);
  if (!nat46) {
    pr_err("[nat46] make_nat46_instance: can not alloc a nat46 instance with %d pairs\n", npairs);
    return NULL;
  } else {
    pr_info("[nat46] make_nat46_instance: allocated nat46 instance with %d pairs\n", npairs);
  }
  nat46->sig = NAT46_SIGNATURE;
  nat46->npairs = npairs;
  nat46->refcount = 1; /* The caller gets the reference */
  if (old) {
    nat46->debug = old->debug;
    for(; (from_ipair >= 0) && (to_ipair >= 0) &&
          (from_ipair < old->npairs) && (to_ipair < nat46->npairs); from_ipair++) {
      if (from_ipair != remove_ipair) {
        nat46->pairs[to_ipair] = old->pairs[from_ipair];
        to_ipair++;
      }
    }
  }
  return nat46;
}


/* Replace *slot with new_nat46 under ref_lock and hand back the previous
 * instance. The caller must synchronize_rcu() and then drop the slot's
 * reference with release_nat46_instance(). Reading the pointer *inside*
 * the lock closes the race described in upstream PR #89 (the old code read
 * it before taking the lock, so a concurrent replace could free it first).
 * The release happens in the caller, after the lock is dropped, because
 * release_nat46_instance() takes ref_lock itself; the pointer is replaced
 * first, so the slot never points at freed memory (upstream 1647445,
 * here in RCU form: RCU readers are covered by the caller's
 * synchronize_rcu() instead of a refcount). */
nat46_instance_t *nat46_swap_instance(nat46_instance_t **slot, nat46_instance_t *new_nat46) {
  nat46_instance_t *old;

  spin_lock_bh(&ref_lock);
  old = rcu_dereference_protected(*slot, lockdep_is_held(&ref_lock));
  rcu_assign_pointer(*slot, new_nat46);
  spin_unlock_bh(&ref_lock);
  return old;
}

/* Datapath lookup: the caller holds rcu_read_lock(), so the instance stays
 * alive across the whole translation even if the control path swaps it out.
 * No refcount is touched - this is the hot path (was 2 mutex ops/packet). */
nat46_instance_t *nat46_get_instance_rcu(struct net_device *dev) {
  nat46_instance_t *nat46 = rcu_dereference(*netdev_nat46_instance_slot(dev));
  return is_valid_nat46(nat46) ? nat46 : NULL;
}

/* Control-path lookup: the reference is taken under ref_lock, in the same
 * critical section as the pointer read, so it cannot point at freed memory.
 * (Upstream 1647445/14efd84 form: get_nat46_instance{,_dev}(); here one
 * device-based lookup serves both control paths and the config dump.) */
nat46_instance_t *nat46_get_instance_ref(struct net_device *dev) {
  nat46_instance_t *nat46;

  spin_lock_bh(&ref_lock);
  nat46 = rcu_dereference_protected(*netdev_nat46_instance_slot(dev),
                                    lockdep_is_held(&ref_lock));
  if (is_valid_nat46(nat46)) {
    nat46->refcount++;
    spin_unlock_bh(&ref_lock);
    return nat46;
  }
  spin_unlock_bh(&ref_lock);
  pr_err("[nat46] nat46_get_instance_ref: Could not find a valid NAT46 instance!\n");
  return NULL;
}

void release_nat46_instance(nat46_instance_t *nat46) {
  int free_it;

  spin_lock_bh(&ref_lock);
  free_it = (0 == --nat46->refcount);
  if (free_it)
    nat46->sig = FREED_NAT46_SIGNATURE;
  spin_unlock_bh(&ref_lock);
  if (free_it) {
    pr_info("[nat46] release_nat46_instance: freeing nat46 instance with %d pairs\n", nat46->npairs);
    kfree(nat46);
    return;
  }
}
