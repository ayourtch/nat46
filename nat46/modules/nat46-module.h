/*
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

extern int debug;
extern int zero_csum_pass;
extern int ip_tos_ignore;

/* Single-pass fastpath (see DESIGN.md): drop any fastpath binding that
 * points at @dev. Called from nat46_netdev_destroy() BEFORE the device
 * is unregistered/freed; internally synchronize_rcu()s so the
 * PRE_ROUTING hook can no longer dereference @dev when it returns. */
void nat46_fastpath_unbind_dev(struct net *net, struct net_device *dev);
