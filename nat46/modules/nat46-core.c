/* 
 * core nat46 functionality.
 * It does not know about network devices, modules or anything similar: 
 * those are abstracted away by other layers.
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
#include <linux/if_packet.h>
#include <linux/if_vlan.h>
#include <net/dst.h>
#include <net/route.h>
#include <net/dsfield.h>
#if LINUX_VERSION_CODE < KERNEL_VERSION(4,19,0)
#include <net/ipv6.h>
#else
#include <net/ipv6_frag.h>
#endif
#if IS_ENABLED(CONFIG_NF_CONNTRACK)
#include <net/netfilter/nf_conntrack.h>
#endif
#include <net/netfilter/nf_conntrack_zones.h>
#include <net/netfilter/ipv6/nf_defrag_ipv6.h>
#include <net/checksum.h>
#include <net/gso.h>
#include <net/ip6_checksum.h>
#include <net/ipv6.h>
#include <linux/atomic.h>

#include "nat46-glue.h"
#include "nat46-core.h"
#include "nat46-module.h"

static void
nat46debug_dump(nat46_instance_t *nat46, int level, void *addr, int len)
{
  char tohex[] = "0123456789ABCDEF";
  int i = 0;
  int k = 0;
  unsigned char *pc = addr;

  char buf0[32];                // offset
  char buf1[64];                // hex
  char buf2[64];                // literal

  char *pc1 = buf1;
  char *pc2 = buf2;

  while(--len >= 0) {
    if(i % 16 == 0) {
      for(k=0; k<9; k++) {
        buf0[k] = 0;
      }
      for(k=0; k<8; k++) {
        buf0[7-k] = tohex[ 0xf & (i >> k) ];
      }
      buf0[8] = 0;
      buf1[0] = 0;
      buf2[0] = 0;
      pc1 = buf1;
      pc2 = buf2;
    }
    *pc1++ = tohex[*pc >> 4];
    *pc1++ = tohex[*pc & 15];
    *pc1++ = ' ';

    if(*pc >= 32 && *pc < 127) {
      *pc2++ = *pc;
    } else {
      *pc2++ = '.';
    }
    i++;
    pc++;
    if(i % 16 == 0) {
      *pc1 = 0;
      *pc2 = 0;
      nat46debug(level, "%s:   %s  %s", buf0, buf1, buf2);
    }

  }
  if(i % 16 != 0) {
    while(i % 16 != 0) {
      *pc1++ = ' ';
      *pc1++ = ' ';
      *pc1++ = ' ';
      *pc2++ = ' ';
      i++;
    }
    *pc1 = 0;
    *pc2 = 0;
    nat46debug(level, "%s:   %s  %s", buf0, buf1, buf2);
  }
}

/* return the current arg, and advance the tail to the next space-separated word */
char *get_next_arg(char **ptail) {
  char *pc = NULL;
  while ((*ptail) && (**ptail) && ((**ptail == ' ') || (**ptail == '\n'))) {
    **ptail = 0;
    (*ptail)++;
  }
  pc = *ptail;

  while ((*ptail) && (**ptail) && ((**ptail != ' ') && (**ptail != '\n'))) {
    (*ptail)++;
  }

  while ((*ptail) && (**ptail) && ((**ptail == ' ') || (**ptail == '\n'))) {
    **ptail = 0;
    (*ptail)++;
  }

  if ((pc) && (0 == *pc)) {
    pc = NULL;
  }
  return pc;
}

/* 
 * Parse an IPv6 address (if pref_len is NULL), or prefix (if it isn't).
 * parses destructively (places \0 between address and prefix len)
 */
static int try_parse_ipv6_prefix(struct in6_addr *pref, int *pref_len, char *arg) {
  int err = 0;
  char *arg_plen = strchr(arg, '/');
  if (arg_plen) {
    *arg_plen++ = 0;
    if (pref_len) {
      *pref_len = simple_strtol(arg_plen, NULL, 10);
      if ((*pref_len < 0) || (*pref_len > 128)) {
        return -1;
      }
    }
  }
  err = (1 != in6_pton(arg, -1, (u8 *)pref, '\0', NULL));
  return err;
}

static int try_parse_ipv4_prefix(u32 *v4addr, int *pref_len, char *arg) {
  int err = 0;
  char *arg_plen = strchr(arg, '/');
  if (arg_plen) {
    *arg_plen++ = 0;
    if (pref_len) {
      *pref_len = simple_strtol(arg_plen, NULL, 10);
      if ((*pref_len < 0) || (*pref_len > 32)) {
        return -1;
      }
    }
  }
  err = (1 != in4_pton(arg, -1, (u8 *)v4addr, '/', NULL));
  return err;
}


/* 
 * parse a rule argument and put config into a rule.
 * advance the tail to prepare for the next arg parsing.
 * destructive.
 */

static int try_parse_rule_arg(nat46_xlate_rule_t *rule, char *arg_name, char **ptail) {
  int err = 0;
  char *val = get_next_arg(ptail);
  if (NULL == val) {
    err = -1;
  } else if (0 == strcmp(arg_name, "v6")) {
    err = try_parse_ipv6_prefix(&rule->v6_pref, &rule->v6_pref_len, val);
  } else if (0 == strcmp(arg_name, "v4")) {
    err = try_parse_ipv4_prefix(&rule->v4_pref, &rule->v4_pref_len, val);
  } else if (0 == strcmp(arg_name, "ea-len")) {
    rule->ea_len = simple_strtol(val, NULL, 10);
    if ((rule->ea_len < 0) || (rule->ea_len > 48)) {
      err = -1;
    }
  } else if (0 == strcmp(arg_name, "psid-offset")) {
    rule->psid_offset = simple_strtol(val, NULL, 10);
    if ((rule->psid_offset < 0) || (rule->psid_offset > 16)) {
      err = -1;
    }
  } else if (0 == strcmp(arg_name, "style")) {
    if (0 == strcmp("MAP", val)) {
      rule->style = NAT46_XLATE_MAP;
    } else if (0 == strcmp("MAP0", val)) {
      rule->style = NAT46_XLATE_MAP0;
    } else if (0 == strcmp("RFC6052", val)) {
      rule->style = NAT46_XLATE_RFC6052;
    } else if (0 == strcmp("NONE", val)) {
      rule->style = NAT46_XLATE_NONE;
    } else {
      err = 1;
    }
  }
  return err;
}

/* 
 * Parse the config commands in the buffer, 
 * destructive (puts zero between the args) 
 */

int nat46_set_ipair_config(nat46_instance_t *nat46, int ipair, char *buf, int count) {
  char *tail = buf;
  char *arg_name;
  int err = 0;
  char *val;
  nat46_xlate_rulepair_t *apair = NULL;

  if ((ipair < 0) || (ipair >= nat46->npairs)) {
    return -1;
  }

  apair = &nat46->pairs[ipair];

  while ((0 == err) && (NULL != (arg_name = get_next_arg(&tail)))) {
    if (0 == strcmp(arg_name, "debug")) {
      val = get_next_arg(&tail);
      if (val) {
        nat46->debug = simple_strtol(val, NULL, 10);
      }
    } else if (arg_name == strstr(arg_name, "local.")) {
      arg_name += strlen("local.");
      nat46debug(13, "Setting local xlate parameter");
      err = try_parse_rule_arg(&apair->local, arg_name, &tail);
    } else if (arg_name == strstr(arg_name, "remote.")) {
      arg_name += strlen("remote.");
      nat46debug(13, "Setting remote xlate parameter");
      err = try_parse_rule_arg(&apair->remote, arg_name, &tail);
    }
  }
  return err;
}

int nat46_set_config(nat46_instance_t *nat46, char *buf, int count) {
  int ret = -1;
  if (nat46->npairs > 0) {
    ret = nat46_set_ipair_config(nat46, nat46->npairs-1, buf, count);
  }
  return ret;
}

static char *xlate_style_to_string(nat46_xlate_style_t style) {
  switch(style) {
    case NAT46_XLATE_NONE:
      return "NONE";
    case NAT46_XLATE_MAP:
      return "MAP";
    case NAT46_XLATE_MAP0:
      return "MAP0";
    case NAT46_XLATE_RFC6052:
      return "RFC6052";
  }
  return "unknown";
}

/* 
 * Get the nat46 configuration into a supplied buffer (if non-null).
 */
int nat46_get_ipair_config(nat46_instance_t *nat46, int ipair, char *buf, int count) {
  int ret = 0;
  nat46_xlate_rulepair_t *apair = NULL;
  char *format = "local.v4 %pI4/%d local.v6 %pI6c/%d local.style %s local.ea-len %d local.psid-offset %d remote.v4 %pI4/%d remote.v6 %pI6c/%d remote.style %s remote.ea-len %d remote.psid-offset %d debug %d";

  if ((ipair < 0) || (ipair >= nat46->npairs)) {
    return ret;
  }
  apair = &nat46->pairs[ipair];

  ret = snprintf(buf, count, format,
		&apair->local.v4_pref, apair->local.v4_pref_len,
		&apair->local.v6_pref, apair->local.v6_pref_len,
		xlate_style_to_string(apair->local.style),
		apair->local.ea_len, apair->local.psid_offset,

		&apair->remote.v4_pref, apair->remote.v4_pref_len,
		&apair->remote.v6_pref, apair->remote.v6_pref_len,
		xlate_style_to_string(apair->remote.style),
		apair->remote.ea_len, apair->remote.psid_offset,

		nat46->debug);
  return ret;
}

int nat46_get_config(nat46_instance_t *nat46, char *buf, int count) {
  int ret = 0;
  if (nat46->npairs > 0) {
    ret = nat46_get_ipair_config(nat46, nat46->npairs-1, buf, count);
  } else {
    nat46debug(0, "nat46_get_config: npairs is 0");
  }
  return ret;
}

/*
 * Returns 0 on success, -EINPROGRESS if 'skb' is stolen, or other nonzero
 * value if 'skb' is freed.
 */
static int try_reassembly(struct sk_buff *old_skb) {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,3,0)
  u16 zone_id = NF_CT_DEFAULT_ZONE_ID;
#else
  u16 zone_id = NF_CT_DEFAULT_ZONE;
#endif
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,4,0)
  struct net *net = dev_net(old_skb->dev);
#else
  struct sk_buff *reasm;
#endif
  int err;

#if IS_ENABLED(CONFIG_NF_CONNTRACK)
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,11,0)
  if (skb_nfct(old_skb)) {
#else
  if (old_skb->nfct) {
#endif
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,3,0)
    enum ip_conntrack_info ctinfo;
    const struct nf_conn *ct = nf_ct_get(old_skb, &ctinfo);

    zone_id = nf_ct_zone_id(nf_ct_zone(ct), CTINFO2DIR(ctinfo));
#else
    zone_id = nf_ct_zone((struct nf_conn *)old_skb->nfct);
#endif
  }
#endif

  if (old_skb->protocol == htons(ETH_P_IP)) {
    enum ip_defrag_users user = IP_DEFRAG_CONNTRACK_IN + zone_id;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,4,0)
    err = ip_defrag(net, old_skb, user);
#else
    err = ip_defrag(old_skb, user);
#endif
    if (err) {
      return err;
    }

    old_skb->ignore_df = 1;
  } else if (old_skb->protocol == htons(ETH_P_IPV6)) {
    enum ip6_defrag_users user = IP6_DEFRAG_CONNTRACK_IN + zone_id;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,4,0)
    err = nf_ct_frag6_gather(net, old_skb, user);
    if (err) {
      if (err != -EINPROGRESS) {
        dev_kfree_skb_any(old_skb);
      }
      return err;
    }
#else
    reasm = nf_ct_frag6_gather(old_skb, user);
    if (!reasm) {
      return -EINPROGRESS;
    }

    if (old_skb == reasm) {
      dev_kfree_skb_any(old_skb);
      return -EINVAL;
    }

    skb_get(old_skb);
    nf_ct_frag6_consume_orig(reasm);

    skb_morph(old_skb, reasm);
    old_skb->next = reasm->next;
    dev_consume_skb_any(reasm);
#endif
  } else {
    dev_kfree_skb_any(old_skb);
    return -EPFNOSUPPORT;
  }

  return 0;
}


/********************************************************************

From RFC6052, section 2.2:

    +--+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+
    |PL| 0-------------32--40--48--56--64--72--80--88--96--104---------|
    +--+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+
    |32|     prefix    |v4(32)         | u | suffix                    |
    +--+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+
    |40|     prefix        |v4(24)     | u |(8)| suffix                |
    +--+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+
    |48|     prefix            |v4(16) | u | (16)  | suffix            |
    +--+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+
    |56|     prefix                |(8)| u |  v4(24)   | suffix        |
    +--+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+
    |64|     prefix                    | u |   v4(32)      | suffix    |
    +--+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+
    |96|     prefix                                    |    v4(32)     |
    +--+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+

********************************************************************/

static void xlate_v4_to_nat64(nat46_instance_t *nat46, nat46_xlate_rule_t *rule, void *pipv4, void *pipv6) {
  char *ipv4 = pipv4;
  char *ipv6 = pipv6;

  /* 'u' byte and suffix are zero */
  memset(&ipv6[8], 0, 8);
  switch(rule->v6_pref_len) {
    case 32:
      memcpy(ipv6, &rule->v6_pref, 4);
      memcpy(&ipv6[4], ipv4, 4);
      break;
    case 40:
      memcpy(ipv6, &rule->v6_pref, 5);
      memcpy(&ipv6[5], ipv4, 3);
      ipv6[9] = ipv4[3];
      break;
    case 48:
      memcpy(ipv6, &rule->v6_pref, 6);
      ipv6[6] = ipv4[0];
      ipv6[7] = ipv4[1];
      ipv6[9] = ipv4[2];
      ipv6[10] = ipv4[3];
      break;
    case 56:
      memcpy(ipv6, &rule->v6_pref, 7);
      ipv6[7] = ipv4[0];
      ipv6[9] = ipv4[1];
      ipv6[10] = ipv4[2];
      ipv6[11] = ipv4[3];
      break;
    case 64:
      memcpy(ipv6, &rule->v6_pref, 8);
      memcpy(&ipv6[9], ipv4, 4);
      break;
    case 96:
      memcpy(ipv6, &rule->v6_pref, 12);
      memcpy(&ipv6[12], ipv4, 4);
      break;
  }
}

static int xlate_nat64_to_v4(nat46_instance_t *nat46, nat46_xlate_rule_t *rule, void *pipv6, void *pipv4) {
  char *ipv4 = pipv4;
  char *ipv6 = pipv6;
  int cmp = -1;
  int v6_pref_len = rule->v6_pref_len;

  switch(v6_pref_len) {
    case 32:
      cmp = memcmp(ipv6, &rule->v6_pref, 4);
      break;
    case 40:
      cmp = memcmp(ipv6, &rule->v6_pref, 5);
      break;
    case 48:
      cmp = memcmp(ipv6, &rule->v6_pref, 6);
      break;
    case 56:
      cmp = memcmp(ipv6, &rule->v6_pref, 7);
      break;
    case 64:
      cmp = memcmp(ipv6, &rule->v6_pref, 8);
      break;
    case 96:
      cmp = memcmp(ipv6, &rule->v6_pref, 12);
      break;
  }
  if (cmp) {
    /* Not in NAT64 prefix */
    return 0;
  }
  switch(v6_pref_len) {
    case 32:
      memcpy(ipv4, &ipv6[4], 4);
      break;
    case 40:
      memcpy(ipv4, &ipv6[5], 3);
      ipv4[3] = ipv6[9];
      break;
    case 48:
      ipv4[0] = ipv6[6];
      ipv4[1] = ipv6[7];
      ipv4[2] = ipv6[9];
      ipv4[3] = ipv6[10];
      break;
    case 56:
      ipv4[0] = ipv6[7];
      ipv4[1] = ipv6[9];
      ipv4[2] = ipv6[10];
      ipv4[3] = ipv6[11];
      break;
    case 64:
      memcpy(ipv4, &ipv6[9], 4);
      break;
    case 96:
      memcpy(ipv4, &ipv6[12], 4);
      break;
  }
  return 1;
}

/*

The below bitarray copy code is from

http://stackoverflow.com/questions/3534535/whats-a-time-efficient-algorithm-to-copy-unaligned-bit-arrays

*/

#define CHAR_BIT 8
#define PREPARE_FIRST_COPY()                                      \
    do {                                                          \
    if (src_len >= (CHAR_BIT - dst_offset_modulo)) {              \
        *dst     &= reverse_mask[dst_offset_modulo];              \
        src_len -= CHAR_BIT - dst_offset_modulo;                  \
    } else {                                                      \
        *dst     &= reverse_mask[dst_offset_modulo]               \
              | reverse_mask_xor[dst_offset_modulo + src_len + 1];\
         c       &= reverse_mask[dst_offset_modulo + src_len    ];\
        src_len = 0;                                              \
    } } while (0)


static void
bitarray_copy(const void *src_org, int src_offset, int src_len,
                    void *dst_org, int dst_offset)
{
/*
    static const unsigned char mask[] =
        { 0x55, 0x01, 0x03, 0x07, 0x0f, 0x1f, 0x3f, 0x7f, 0xff };
*/
    static const unsigned char reverse_mask[] =
        { 0x55, 0x80, 0xc0, 0xe0, 0xf0, 0xf8, 0xfc, 0xfe, 0xff };
    static const unsigned char reverse_mask_xor[] =
        { 0xff, 0x7f, 0x3f, 0x1f, 0x0f, 0x07, 0x03, 0x01, 0x00 };

    if (src_len) {
        const unsigned char *src;
              unsigned char *dst;
        int                  src_offset_modulo,
                             dst_offset_modulo;

        src = src_org + (src_offset / CHAR_BIT);
        dst = dst_org + (dst_offset / CHAR_BIT);

        src_offset_modulo = src_offset % CHAR_BIT;
        dst_offset_modulo = dst_offset % CHAR_BIT;

        if (src_offset_modulo == dst_offset_modulo) {
            int              byte_len;
            int              src_len_modulo;
            if (src_offset_modulo) {
                unsigned char   c;

                c = reverse_mask_xor[dst_offset_modulo]     & *src++;

                PREPARE_FIRST_COPY();
                *dst++ |= c;
            }

            byte_len = src_len / CHAR_BIT;
            src_len_modulo = src_len % CHAR_BIT;

            if (byte_len) {
                memcpy(dst, src, byte_len);
                src += byte_len;
                dst += byte_len;
            }
            if (src_len_modulo) {
                *dst     &= reverse_mask_xor[src_len_modulo];
                *dst |= reverse_mask[src_len_modulo]     & *src;
            }
        } else {
            int             bit_diff_ls,
                            bit_diff_rs;
            int             byte_len;
            int             src_len_modulo;
            unsigned char   c;
            /*
             * Begin: Line things up on destination.
             */
            if (src_offset_modulo > dst_offset_modulo) {
                bit_diff_ls = src_offset_modulo - dst_offset_modulo;
                bit_diff_rs = CHAR_BIT - bit_diff_ls;

                c = *src++ << bit_diff_ls;
                c |= *src >> bit_diff_rs;
                c     &= reverse_mask_xor[dst_offset_modulo];
            } else {
                bit_diff_rs = dst_offset_modulo - src_offset_modulo;
                bit_diff_ls = CHAR_BIT - bit_diff_rs;

                c = *src >> bit_diff_rs     &
                    reverse_mask_xor[dst_offset_modulo];
            }
            PREPARE_FIRST_COPY();
            *dst++ |= c;

            /*
             * Middle: copy with only shifting the source.
             */
            byte_len = src_len / CHAR_BIT;

            while (--byte_len >= 0) {
                c = *src++ << bit_diff_ls;
                c |= *src >> bit_diff_rs;
                *dst++ = c;
            }

            /*
             * End: copy the remaining bits;
             */
            src_len_modulo = src_len % CHAR_BIT;
            if (src_len_modulo) {
                c = *src++ << bit_diff_ls;
                c |= *src >> bit_diff_rs;
                c     &= reverse_mask[src_len_modulo];

                *dst     &= reverse_mask_xor[src_len_modulo];
                *dst |= c;
            }
        }
    }
}

static int xlate_map_v4_to_v6(nat46_instance_t *nat46, nat46_xlate_rule_t *rule, void *pipv4, void *pipv6, uint16_t *pl4id, int map_version) {
  int ret = 0;
  u32 *pv4u32 = pipv4;
  uint8_t *p6 = pipv6;

  uint16_t psid;
  uint16_t l4id = pl4id ? *pl4id : 0;
  uint8_t psid_bits_len = rule->ea_len - (32 - rule->v4_pref_len);
  uint8_t v4_lsb_bits_len = 32 - rule->v4_pref_len;

  /* check that the ipv4 address is within the IPv4 map domain and reject if not */

  if ( (ntohl(*pv4u32) & (0xffffffff << v4_lsb_bits_len)) != ntohl(rule->v4_pref) ) {
    nat46debug(5, "xlate_map_v4_to_v6: IPv4 address %pI4 outside of MAP domain %pI4/%d", pipv4, &rule->v4_pref, rule->v4_pref_len);
    return 0;
  }

  if (rule->ea_len < (32 - rule->v4_pref_len) ) {
    nat46debug(0, "xlate_map_v4_to_v6: rule->ea_len < (32 - rule->v4_pref_len)");
    return 0;
  }

  if (!pl4id && psid_bits_len) {
    nat46debug(5, "xlate_map_v4_to_v6: l4id required for MAP domain %pI4/%d (ea-len %d)", &rule->v4_pref, rule->v4_pref_len, rule->ea_len);
    return 0;
  }

  /* zero out the IPv6 address */
  memset(pipv6, 0, 16);

  psid = (ntohs(l4id) >> (16 - psid_bits_len - rule->psid_offset)) & (0xffff >> (16 - psid_bits_len));
  nat46debug(10, "xlate_map_v4_to_v6: ntohs(l4id): %04x psid_bits_len: %d, rule psid-offset: %d, psid: %d\n", ntohs(l4id), psid_bits_len, rule->psid_offset, psid);

  /*
   *     create the IID. pay the attention there can be two formats:
   *
   *     draft-ietf-softwire-map-t-00:
   *
   *
   *   +--+---+---+---+---+---+---+---+---+
   *   |PL|   8  16  24  32  40  48  56   |
   *   +--+---+---+---+---+---+---+---+---+
   *   |64| u | IPv4 address  |  PSID | 0 |
   *   +--+---+---+---+---+---+---+---+---+
   *
   *
   *     latest draft-ietf-softwire-map-t:
   *
   *   |        128-n-o-s bits            |
   *   | 16 bits|    32 bits     | 16 bits|
   *   +--------+----------------+--------+
   *   |   0    |  IPv4 address  |  PSID  |
   *   +--------+----------------+--------+
   *
   *   In the case of an IPv4 prefix, the IPv4 address field is right-padded
   *   with zeros up to 32 bits.  The PSID is zero left-padded to create a
   *   16 bit field.  For an IPv4 prefix or a complete IPv4 address, the
   *   PSID field is zero.
   *
   *   If the End-user IPv6 prefix length is larger than 64, the most
   *   significant parts of the interface identifier is overwritten by the
   *   prefix.
   *
   */
  if (map_version) {
    p6[8] = p6[9] = 0;
    p6[10] = 0xff & (ntohl(*pv4u32) >> 24);
    p6[11] = 0xff & (ntohl(*pv4u32) >> 16);
    p6[12] = 0xff & (ntohl(*pv4u32) >> 8);
    p6[13] = 0xff & (ntohl(*pv4u32));
    p6[14] = 0xff & (psid >> 8);
    p6[15] = 0xff & (psid);
  } else {
    p6[8]  = 0;
    p6[9]  = 0xff & (ntohl(*pv4u32) >> 24);
    p6[10] = 0xff & (ntohl(*pv4u32) >> 16);
    p6[11] = 0xff & (ntohl(*pv4u32) >> 8);
    p6[12] = 0xff & (ntohl(*pv4u32));
    p6[13] = 0xff & (psid >> 8);
    p6[14] = 0xff & (psid);
    p6[15] = 0;
    /* old EID */
  }

  /* copy the necessary part of domain IPv6 prefix into place, w/o overwriting the existing data */
  bitarray_copy(&rule->v6_pref, 0, rule->v6_pref_len, p6, 0);

  if (v4_lsb_bits_len) {
    /* insert the lower 32-v4_pref_len bits of IPv4 address at rule->v6_pref_len */
    bitarray_copy(pipv4, rule->v4_pref_len, v4_lsb_bits_len, p6, rule->v6_pref_len);
  }

  if (psid_bits_len) {
    /* insert the psid bits at rule->v6_pref_len + v4_lsb_bits */
    bitarray_copy(&l4id, rule->psid_offset, psid_bits_len, p6, rule->v6_pref_len + v4_lsb_bits_len);
  }

  ret = 1;

  return ret;
}

static int xlate_map_v6_to_v4(nat46_instance_t *nat46, nat46_xlate_rule_t *rule, void *pipv6, void *pipv4, int version) {
  uint8_t v4_lsb_bits_len = 32 - rule->v4_pref_len;

  if (memcmp(pipv6, &rule->v6_pref, rule->v6_pref_len/8)) {
    /* address not within the MAP IPv6 prefix */
    nat46debug(5, "xlate_map_v6_to_v4: IPv6 address %pI6 outside of MAP domain %pI6/%d", pipv6, &rule->v6_pref, rule->v6_pref_len);
    return 0;
  }
  if (rule->v6_pref_len % 8) {
    uint8_t mask = 0xff << (8 - (rule->v6_pref_len % 8));
    uint8_t *pa1 = (uint8_t *)pipv6 + (rule->v6_pref_len/8);
    uint8_t *pa2 = (uint8_t *)&rule->v6_pref + (rule->v6_pref_len/8);

    if ( (*pa1 & mask) != (*pa2 & mask) ) {
      nat46debug(5, "xlate_map_v6_to_v4: IPv6 address %pI6 outside of MAP domain %pI6/%d (LSB)", pipv6, &rule->v6_pref, rule->v6_pref_len);
      return 0;
    }
  }

  if (rule->ea_len < (32 - rule->v4_pref_len) ) {
    nat46debug(0, "xlate_map_v6_to_v4: rule->ea_len < (32 - rule->v4_pref_len)");
    return 0;
  }

  memcpy(pipv4, &rule->v4_pref, 4);
  if (v4_lsb_bits_len) {
    bitarray_copy(pipv6, rule->v6_pref_len, v4_lsb_bits_len, pipv4, rule->v4_pref_len);
  }
  /*
   * I do not verify the PSID here. The idea is that if the destination port is incorrect, this
   * will be caught in the NAT44 module.
   */
  return 1;
}

static int xlate_v4_to_v6(nat46_instance_t *nat46, nat46_xlate_rule_t *rule, void *pipv4, void *pipv6, uint16_t *pl4id) {
  int ret = 0;
  switch(rule->style) {
    case NAT46_XLATE_NONE: /* always fail unless it is a host 1:1 translation */
      if ( (rule->v6_pref_len == 128) && (rule->v4_pref_len == 32) &&
           (0 == memcmp(pipv4, &rule->v4_pref, sizeof(rule->v4_pref))) ) {
         memcpy(pipv6, &rule->v6_pref, sizeof(rule->v6_pref));
         ret = 1;
      }
      break;
    case NAT46_XLATE_MAP0:
      ret = xlate_map_v4_to_v6(nat46, rule, pipv4, pipv6, pl4id, 0);
      break;
    case NAT46_XLATE_MAP:
      ret = xlate_map_v4_to_v6(nat46, rule, pipv4, pipv6, pl4id, 1);
      break;
    case NAT46_XLATE_RFC6052:
      xlate_v4_to_nat64(nat46, rule, pipv4, pipv6);
      /* NAT46 rules using RFC6052 always succeed since they can map any IPv4 address */
      ret = 1;
      break;
  }
  return ret;
}

static int xlate_v6_to_v4(nat46_instance_t *nat46, nat46_xlate_rule_t *rule, void *pipv6, void *pipv4) {
  int ret = 0;
  switch(rule->style) {
    case NAT46_XLATE_NONE: /* always fail unless it is a host 1:1 translation */
      if ( (rule->v6_pref_len == 128) && (rule->v4_pref_len == 32) &&
           (0 == memcmp(pipv6, &rule->v6_pref, sizeof(rule->v6_pref))) ) {
         memcpy(pipv4, &rule->v4_pref, sizeof(rule->v4_pref));
         ret = 1;
      }
      break;
    case NAT46_XLATE_MAP0:
      ret = xlate_map_v6_to_v4(nat46, rule, pipv6, pipv4, 0);
      break;
    case NAT46_XLATE_MAP:
      ret = xlate_map_v6_to_v4(nat46, rule, pipv6, pipv4, 1);
      break;
    case NAT46_XLATE_RFC6052:
      ret = xlate_nat64_to_v4(nat46, rule, pipv6, pipv4);
      break;
  }
  return ret;
}

static __sum16 csum16_upd(__sum16 csum, u16 old, u16 new) {
  u32 s;
  csum = ntohs(~csum);
  s = (u32)csum + ntohs(~old) + ntohs(new);
  s = ((s >> 16) & 0xffff) + (s & 0xffff);
  s += ((s >> 16) & 0xffff);
  return htons((u16)(~s));
}

/* Add the TCP/UDP pseudoheader, basing on the existing checksum */

static __sum16 csum_tcpudp_remagic(__be32 saddr, __be32 daddr, u32 len,
                  unsigned char proto, u16 csum) {
  u16 *pdata;
  u16 len0, len1;

  pdata = (u16 *)&saddr;
  csum = csum16_upd(csum, 0, *pdata++);
  csum = csum16_upd(csum, 0, *pdata++);
  pdata = (u16 *)&daddr;
  csum = csum16_upd(csum, 0, *pdata++);
  csum = csum16_upd(csum, 0, *pdata++);

  csum = csum16_upd(csum, 0, htons(proto));
  len1 = htons( (len >> 16) & 0xffff );
  len0 = htons(len & 0xffff);
  csum = csum16_upd(csum, 0, len1);
  csum = csum16_upd(csum, 0, len0);
  return csum;
}

/* Undo the IPv6 pseudoheader inclusion into the checksum */
static __sum16 csum_ipv6_unmagic(nat46_instance_t *nat46, const struct in6_addr *saddr,
                        const struct in6_addr *daddr,
                        __u32 len, unsigned short proto,
                        __sum16 csum) {
  u16 *pdata;
  int i;
  u16 len0, len1;

  pdata = (u16 *)saddr;
  for(i=0;i<8;i++) {
    csum = csum16_upd(csum, *pdata, 0);
    pdata++;
  }
  pdata = (u16 *)daddr;
  for(i=0;i<8;i++) {
    csum = csum16_upd(csum, *pdata, 0);
    pdata++;
  }
  csum = csum16_upd(csum, htons(proto), 0);
  len1 = htons( (len >> 16) & 0xffff );
  len0 = htons(len & 0xffff);
  csum = csum16_upd(csum, len1, 0);
  csum = csum16_upd(csum, len0, 0);
  return csum;
}

/* Undo the IPv4 pseudoheader contribution (v4 -> v6), using the same
 * csum16_upd() sign/byte-order convention as csum_ipv6_unmagic():
 * 2+2 address words, 1 proto word, 2 upper-layer length words.
 */
static __sum16 csum_ipv4_unmagic(__be32 saddr, __be32 daddr, u32 len,
                                 unsigned char proto, __sum16 csum) {
  const u16 *pdata;
  u16 len0, len1;

  pdata = (const u16 *)&saddr;
  csum = csum16_upd(csum, *pdata++, 0);
  csum = csum16_upd(csum, *pdata++, 0);
  pdata = (const u16 *)&daddr;
  csum = csum16_upd(csum, *pdata++, 0);
  csum = csum16_upd(csum, *pdata++, 0);

  csum = csum16_upd(csum, htons(proto), 0);
  len1 = htons( (len >> 16) & 0xffff );
  len0 = htons(len & 0xffff);
  csum = csum16_upd(csum, len1, 0);
  csum = csum16_upd(csum, len0, 0);
  return csum;
}

/* Add the IPv6 pseudoheader contribution (v4 -> v6), mirror image of
 * csum_ipv6_unmagic(): 8+8 address words, 1 next-header word, 2 length
 * words. RFC 8200 8.1: next header here is the L4 protocol (6/17/58),
 * NOT 44 when an IPv6 Fragment header is present.
 */
static __sum16 csum_ipv6_remagic(const struct in6_addr *saddr,
                                 const struct in6_addr *daddr, __u32 len,
                                 unsigned short proto, __sum16 csum) {
  const u16 *pdata;
  int i;
  u16 len0, len1;

  pdata = (const u16 *)saddr;
  for(i=0;i<8;i++) {
    csum = csum16_upd(csum, 0, *pdata++);
  }
  pdata = (const u16 *)daddr;
  for(i=0;i<8;i++) {
    csum = csum16_upd(csum, 0, *pdata++);
  }
  csum = csum16_upd(csum, 0, htons(proto));
  len1 = htons( (len >> 16) & 0xffff );
  len0 = htons(len & 0xffff);
  csum = csum16_upd(csum, 0, len1);
  csum = csum16_upd(csum, 0, len0);
  return csum;
}

/* Normalise a completed v6->v4 L4 checksum: a folded result of
 * 0x0000 is the negative zero of one's-complement arithmetic and is
 * transmitted as 0xffff in IPv4 (for UDP 0x0000 would mean "no
 * checksum", RFC 768/8200 8.1); mirror ip6_update_csum() for v4->v6.
 * Never applied to CHECKSUM_PARTIAL seeds, which may legitimately
 * be 0x0000/0xffff (~pseudoheader). ICMP gets the same wire
 * normalisation for consistency; 0x0000 and 0xffff validate alike
 * there, so this cannot change validity. */
static __sum16 nat46_csum16_to_v4(__sum16 csum)
{
  return csum == 0 ? (__sum16)0xffff : csum;
}

/* Drop a stale CHECKSUM_COMPLETE state after in-place translation:
 * skb->csum was computed over the old family's pseudoheader/layout
 * and its csum_start offset shifts with the header. Forcing NONE
 * (as the P5 fastpath already does) makes the receiver of the new
 * family validate from scratch instead of trusting a stale sum;
 * CHECKSUM_PARTIAL/GSO seeds are re-stamped by their callers and
 * are not touched here. */
static void nat46_drop_stale_complete_csum(struct sk_buff *skb)
{
  if (skb->ip_summed == CHECKSUM_COMPLETE) {
    skb->ip_summed = CHECKSUM_NONE;
    skb->csum = 0;
  }
}

/* Update ICMPv6 type/code with incremental checksum adjustment */
static void update_icmp6_type_code(nat46_instance_t *nat46, struct icmp6hdr *icmp6h, u8 type, u8 code) {
  u16 old_tc = *((u16 *)icmp6h);
  u16 new_tc;
  u16 old_csum = icmp6h->icmp6_cksum;
  u16 new_csum;
  icmp6h->icmp6_type = type;
  icmp6h->icmp6_code = code;
  new_tc = *((u16 *)icmp6h);
  /* https://tools.ietf.org/html/rfc1624 */
  new_csum = csum16_upd(old_csum, old_tc, new_tc);
  nat46debug(1, "Updating the ICMPv6 type to ICMP type %d and code to %d. Old T/C: %04X, New T/C: %04X, Old CS: %04X, New CS: %04X", type, code, old_tc, new_tc, old_csum, new_csum);
  icmp6h->icmp6_cksum = new_csum;
}


/* Inner ICMPv6 echo -> ICMPv4 echo inside a quoted packet
 * (xlate_payload6_to4): update_icmp6_type_code() changes BOTH the
 * type/code word and, incrementally, the inner checksum word, and
 * the outer checksum (*ul_sum, covering the quoted packet) must
 * track both deltas -- otherwise it is off by exactly the
 * type/code delta (2x effect vs. checksum-only propagation). */
static void update_icmp6_inner_echo(nat46_instance_t *nat46,
                                    struct icmp6hdr *icmp6h,
                                    u8 type, u16 *ul_sum)
{
  u16 old_tc = *((u16 *)icmp6h);
  u16 old_csum = icmp6h->icmp6_cksum;

  update_icmp6_type_code(nat46, icmp6h, type, icmp6h->icmp6_code);
  if (ul_sum) {
    *ul_sum = csum16_upd(*ul_sum, old_csum, icmp6h->icmp6_cksum);
    *ul_sum = csum16_upd(*ul_sum, old_tc, *((u16 *)icmp6h));
  }
}

static u16 get_next_ip_id(void) {
  static atomic_t id = ATOMIC_INIT(0);

  /* The old "static u16 id++" raced on SMP and could hand the same
   * IPv4 ID to concurrent packets. An atomic counter keeps IDs
   * unique modulo 2^16 (wrapping is fine: IDs are only required
   * to differ for concurrently outstanding datagrams) at the cost
   * of one locked increment on a path already taking RCU locks. */
  return (u16)atomic_inc_return(&id);
}

static u16 fold_ipv6_frag_id(u32 v6id) {
  return ((0xffff & (v6id >> 16)) ^ (v6id & 0xffff));
}

static void *add_offset(void *ptr, u16 offset) {
  return (((char *)ptr)+offset);
}


/* FIXME: traverse the headers properly */
static void *get_next_header_ptr6(void *pv6, int v6_len) {
  struct ipv6hdr *ip6h = pv6;
  void *ret = (ip6h+1);

  if (ip6h->nexthdr == NEXTHDR_FRAGMENT) {
    struct frag_hdr *fh = (struct frag_hdr*)(ip6h + 1);
    if(fh->frag_off == 0) {
      /* Atomic fragment */
      ret = add_offset(ret, 8);
    }
  }
  return ret;
}

static void fill_v4hdr_from_v6hdr(struct iphdr * iph, struct ipv6hdr *ip6h, __u32 v4saddr, __u32 v4daddr, __u16 id, __u16 frag_off, __u16 proto, int l3_payload_len) {
  int tos = ip_tos_ignore ? 0 : ipv6_get_dsfield(ip6h);
  iph->ttl = ip6h->hop_limit;
  iph->saddr = v4saddr;
  iph->daddr = v4daddr;
  iph->protocol = proto;
  *((__be16 *)iph) = htons((4 << 12) | (5 << 8) | (tos & 0xff));
  iph->frag_off = frag_off;
  iph->id = id;
  iph->tot_len = htons( l3_payload_len + IPV4HDRSIZE );
  iph->check = 0;
  iph->check = ip_fast_csum((unsigned char *)iph, iph->ihl);
}

static u16 unchecksum16(void *p, int count, u16 csum) {
  u16 *pu16 = p;
  int i = count;
  while(i--) {
    csum = csum16_upd(csum, *pu16++, 0);
  }
  return csum;
}

static u16 rechecksum16(void *p, int count, u16 csum) {
  u16 *pu16 = p;
  int i = count;
  while(i--) {
    csum = csum16_upd(csum, 0, *pu16++);
  }
  return csum;
}

/* Last rule in group must not have "none" as either source or destination */
static int is_last_pair_in_group(nat46_xlate_rulepair_t *apair) {
  return ( (apair->local.style != NAT46_XLATE_NONE) && (apair->remote.style != NAT46_XLATE_NONE) );
}

static void pairs_xlate_v6_to_v4_inner(nat46_instance_t *nat46, struct ipv6hdr *ip6h, __u32 *pv4saddr, __u32 *pv4daddr) {
  int ipair = 0;
  nat46_xlate_rulepair_t *apair = NULL;
  int xlate_src = -1;
  int xlate_dst = -1;

  for(ipair = 0; ipair < nat46->npairs; ipair++) {
    apair = &nat46->pairs[ipair];

    if(-1 == xlate_dst) {
      if(xlate_v6_to_v4(nat46, &apair->remote, &ip6h->daddr, pv4daddr)) {
        xlate_dst = ipair;
      }
    }
    if(-1 == xlate_src) {
      if(xlate_v6_to_v4(nat46, &apair->local, &ip6h->saddr, pv4saddr)) {
        xlate_src = ipair;
      }
    }
    if((xlate_src >= 0) && (xlate_dst >= 0)) {
      /* we did manage to translate it */
      break;
    } else {
      /* We did not match fully and there are more rules */
      if((ipair+1 < nat46->npairs) && is_last_pair_in_group(apair)) {
        xlate_src = -1;
        xlate_dst = -1;
      }
    }
  }
  nat46debug(5, "[nat46payload] xlate results: src %d dst %d", xlate_src, xlate_dst);
}

/*
 * pv6 is pointing to the ipv6 header inside the payload.
 * Translate this header and attempt to extract the sport/dport
 * so the callers can use them for translation as well.
 */
static int xlate_payload6_to4(nat46_instance_t *nat46, void *pv6, void *ptrans_hdr, int v6_len, u16 *ul_sum, int *ptailTruncSize) {
  struct ipv6hdr *ip6h = pv6;
  __u32 v4saddr, v4daddr;
  struct iphdr new_ipv4;
  struct iphdr *iph = &new_ipv4;
  u16 proto;
  u16 ipid;
  u16 ipflags;
  int infrag_payload_len;

  /* A truncated embedded packet would make the memmove() below wrap its
   * length into a huge size_t (kernel heap overflow). */
  if (v6_len < IPV6HDRSIZE) {
    nat46debug(0, "xlate_payload6_to4: inner packet too short (%d)", v6_len);
    return 0;
  }
  proto = ip6h->nexthdr;
  ipid = get_next_ip_id();
  ipflags = htons(IP_DF);
  infrag_payload_len = ntohs(ip6h->payload_len);

  /*
   * The packet is supposedly our own packet after translation - so the rules
   * will be swapped compared to translation of the outer packet
   */
  pairs_xlate_v6_to_v4_inner(nat46, pv6, &v4saddr, &v4daddr);

  if (proto == NEXTHDR_FRAGMENT) {
    struct frag_hdr *fh = (struct frag_hdr*)(ip6h + 1);
    if(fh->frag_off == 0) {
      /* Atomic fragment */
      proto = fh->nexthdr;
      ipid = fold_ipv6_frag_id(fh->identification);
      v6_len -= 8;
      infrag_payload_len -= 8;
      *ptailTruncSize += 8;
      ipflags = 0;
    }
  }

  /* After the atomic-fragment adjustment v6_len must still cover
   * a full IPv6 header; otherwise the memmove length below would
   * go negative and wrap into a huge size_t. Checked here, before
   * any byte of the quoted packet is mutated. */
  if (v6_len < (int)sizeof(struct ipv6hdr)) {
    nat46debug(0, "xlate_payload6_to4: inner packet too short after frag (%d)", v6_len);
    return 0;
  }

  switch(proto) {
    case NEXTHDR_TCP: {
      struct tcphdr *th = ptrans_hdr;
      u16 sum1 = csum_ipv6_unmagic(nat46, &ip6h->saddr, &ip6h->daddr, infrag_payload_len, NEXTHDR_TCP, th->check);
      u16 sum2 = csum_tcpudp_remagic(v4saddr, v4daddr, infrag_payload_len, NEXTHDR_TCP, sum1); /* add pseudoheader */
      sum2 = nat46_csum16_to_v4(sum2);
      if(ul_sum) {
        *ul_sum = csum16_upd(*ul_sum, th->check, sum2);
        }
      th->check = sum2;
      break;
      }
    case NEXTHDR_UDP: {
      struct udphdr *udp = ptrans_hdr;
      u16 sum1, sum2;
      if ((udp->check == 0) && zero_csum_pass) {
        /* zero checksum and the config to pass it is set - do nothing with it */
        break;
      }
      sum1 = csum_ipv6_unmagic(nat46, &ip6h->saddr, &ip6h->daddr, infrag_payload_len, NEXTHDR_UDP, udp->check);
      sum2 = csum_tcpudp_remagic(v4saddr, v4daddr, infrag_payload_len, NEXTHDR_UDP, sum1); /* add pseudoheader */
      sum2 = nat46_csum16_to_v4(sum2);
      if(ul_sum) {
        *ul_sum = csum16_upd(*ul_sum, udp->check, sum2);
        }
      udp->check = sum2;
      break;
      }
    case NEXTHDR_ICMP: {
      struct icmp6hdr *icmp6h = ptrans_hdr;
      u16 sum0 = icmp6h->icmp6_cksum;
      u16 sum1 = csum_ipv6_unmagic(nat46, &ip6h->saddr, &ip6h->daddr, infrag_payload_len, NEXTHDR_ICMP, icmp6h->icmp6_cksum);
      if(ul_sum) {
        *ul_sum = csum16_upd(*ul_sum, sum0, sum1);
        }
      icmp6h->icmp6_cksum = sum1;
      switch(icmp6h->icmp6_type) {
        case ICMPV6_ECHO_REQUEST:
          update_icmp6_inner_echo(nat46, icmp6h, ICMP_ECHO, ul_sum);
          proto = IPPROTO_ICMP;
          break;
        case ICMPV6_ECHO_REPLY:
          update_icmp6_inner_echo(nat46, icmp6h, ICMP_ECHOREPLY, ul_sum);
          break;
        default:
          /* Unknown (incl. nested-error) inner ICMPv6 types are not
           * translatable by this echo-only mapping: do not claim
           * IPPROTO_ICMP. NEXTHDR_NONE (59) makes the quoted packet
           * unusable to the receiver instead of mislabelling an
           * ICMPv6 type number as an IPv4 ICMP type. */
          proto = NEXTHDR_NONE;
          break;
      }
    }
  }

  fill_v4hdr_from_v6hdr(iph, ip6h, v4saddr, v4daddr, ipid, ipflags, proto, infrag_payload_len);
  if(ul_sum) {
    *ul_sum = unchecksum16(pv6, (((u8 *)ptrans_hdr)-((u8 *)pv6))/2, *ul_sum);
    *ul_sum = rechecksum16(iph, 10, *ul_sum);
  }

  /* Copy only the bytes after the (possibly atomic-fragment) IPv6
   * header: v6_len was already reduced by the fragment header
   * above, so the payload is v6_len - sizeof(struct ipv6hdr).
   * The old length (v6_len - IPV4HDRSIZE) read IPV6V4HDRDELTA
   * bytes past the end of the quoted packet (into whatever
   * followed it in the skb) and relied on the tail trim to drop
   * them; those bytes are now never read. */
  memmove(((char *)pv6) + IPV4HDRSIZE, get_next_header_ptr6(ip6h, v6_len), v6_len - IPV6HDRSIZE);
  memcpy(pv6, iph, IPV4HDRSIZE);
  *ptailTruncSize += IPV6V4HDRDELTA;
  return (v6_len - IPV6V4HDRDELTA);
}

static u8 *icmp_parameter_ptr(struct icmphdr *icmph) {
  u8 *icmp_pptr = ((u8 *)(icmph))+4;
  return icmp_pptr;
}

static u32 *icmp6_parameter_ptr(struct icmp6hdr *icmp6h) {
  u32 *icmp6_pptr = ((u32 *)(icmp6h))+1;
  return icmp6_pptr;
}

static void nat46_fixup_icmp6_dest_unreach(nat46_instance_t *nat46, struct ipv6hdr *ip6h, struct icmp6hdr *icmp6h, struct sk_buff *old_skb, int *ptailTruncSize) {
  /*
   * Destination Unreachable (Type 1)  Set the Type to 3, and adjust
   * the ICMP checksum both to take the type/code change into
   * account and to exclude the ICMPv6 pseudo-header.
   *
   * Translate the Code as follows:
   *
   * Code 0 (No route to destination):  Set the Code to 1 (Host
   *            unreachable).
   *
   * Code 1 (Communication with destination administratively
   *        prohibited):  Set the Code to 10 (Communication with
   *        destination host administratively prohibited).
   *
   * Code 2 (Beyond scope of source address):  Set the Code to 1
   *        (Host unreachable).  Note that this error is very unlikely
   *        since an IPv4-translatable source address is typically
   *        considered to have global scope.
   *
   * Code 3 (Address unreachable):  Set the Code to 1 (Host
   *        unreachable).
   *
   * Code 4 (Port unreachable):  Set the Code to 3 (Port
   *        unreachable).
   *
   * Other Code values:  Silently drop.
   */

  int len;

  switch(icmp6h->icmp6_code) {
    case 0:
    case 2:
    case 3:
      update_icmp6_type_code(nat46, icmp6h, 3, 1);
      break;
    case 1:
      update_icmp6_type_code(nat46, icmp6h, 3, 10);
      break;
    case 4:
      update_icmp6_type_code(nat46, icmp6h, 3, 3);
      break;
    default:
      ip6h->nexthdr = NEXTHDR_NONE;
  }
  len = ntohs(ip6h->payload_len)-sizeof(*icmp6h);
  len = xlate_payload6_to4(nat46, (icmp6h + 1), get_next_header_ptr6((icmp6h + 1), len), len, &icmp6h->icmp6_cksum, ptailTruncSize);
}

static void nat46_fixup_icmp6_pkt_toobig(nat46_instance_t *nat46, struct ipv6hdr *ip6h, struct icmp6hdr *icmp6h, struct sk_buff *old_skb, int *ptailTruncSize) {
  /*
   * Packet Too Big (Type 2):  Translate to an ICMPv4 Destination
   * Unreachable (Type 3) with Code 4, and adjust the ICMPv4
   * checksum both to take the type change into account and to
   * exclude the ICMPv6 pseudo-header.  The MTU field MUST be
   * adjusted for the difference between the IPv4 and IPv6 header
   * sizes, taking into account whether or not the packet in error
   * includes a Fragment Header, i.e., minimum(advertised MTU-20,
   * MTU_of_IPv4_nexthop, (MTU_of_IPv6_nexthop)-20).
   *
   * See also the requirements in Section 6.
   *
   * Section 6 says this for v6->v4 side translation:
   *
   * 2.  In the IPv6-to-IPv4 direction:
   *
   *        A.  If there is a Fragment Header in the IPv6 packet, the last 16
   *            bits of its value MUST be used for the IPv4 identification
   *            value.
   *
   *        B.  If there is no Fragment Header in the IPv6 packet:
   *
   *            a.  If the packet is less than or equal to 1280 bytes:
   *
   *                -  The translator SHOULD set DF to 0 and generate an IPv4
   *                   identification value.
   *
   *                -  To avoid the problems described in [RFC4963], it is
   *                   RECOMMENDED that the translator maintain 3-tuple state
   *                   for generating the IPv4 identification value.
   *
   *            b.  If the packet is greater than 1280 bytes, the translator
   *                SHOULD set the IPv4 DF bit to 1.
   */
  int len = ntohs(ip6h->payload_len)-sizeof(*icmp6h);
  u16 *pmtu = ((u16 *)icmp6h) + 3; /* IPv4-compatible MTU value is 16 bit */
  u16 old_csum = icmp6h->icmp6_cksum;

  if (ntohs(*pmtu) > IPV6V4HDRDELTA) {
    icmp6h->icmp6_cksum = csum16_upd(old_csum, *pmtu, htons(ntohs(*pmtu) - IPV6V4HDRDELTA));
    *pmtu = htons(ntohs(*pmtu) - IPV6V4HDRDELTA);
  }

  len = xlate_payload6_to4(nat46, (icmp6h + 1), get_next_header_ptr6((icmp6h + 1), len), len, &icmp6h->icmp6_cksum, ptailTruncSize);

  update_icmp6_type_code(nat46, icmp6h, 3, 4);

}

static void nat46_fixup_icmp6_time_exceed(nat46_instance_t *nat46, struct ipv6hdr *ip6h, struct icmp6hdr *icmp6h, struct sk_buff *old_skb, int *ptailTruncSize) {
  /*
   * Time Exceeded (Type 3):  Set the Type to 11, and adjust the ICMPv4
   * checksum both to take the type change into account and to
   * exclude the ICMPv6 pseudo-header.  The Code is unchanged.
   */
  int len = ntohs(ip6h->payload_len)-sizeof(*icmp6h);
  len = xlate_payload6_to4(nat46, (icmp6h + 1), get_next_header_ptr6((icmp6h + 1), len), len, &icmp6h->icmp6_cksum, ptailTruncSize);

  update_icmp6_type_code(nat46, icmp6h, 11, icmp6h->icmp6_code);
}

static void nat46_fixup_icmp6_paramprob(nat46_instance_t *nat46, struct ipv6hdr *ip6h, struct icmp6hdr *icmp6h, struct sk_buff *old_skb, int *ptailTruncSize) {
  /*
   *         Parameter Problem (Type 4):  Translate the Type and Code as
   *         follows, and adjust the ICMPv4 checksum both to take the type/
   *         code change into account and to exclude the ICMPv6 pseudo-
   *         header.
   *
   *         Translate the Code as follows:
   *
   *         Code 0 (Erroneous header field encountered):  Set to Type 12,
   *            Code 0, and update the pointer as defined in Figure 6.  (If
   *            the Original IPv6 Pointer Value is not listed or the
   *            Translated IPv4 Pointer Value is listed as "n/a", silently
   *            drop the packet.)
   *
   *         Code 1 (Unrecognized Next Header type encountered):  Translate
   *            this to an ICMPv4 protocol unreachable (Type 3, Code 2).
   *
   *         Code 2 (Unrecognized IPv6 option encountered):  Silently drop.
   *
   *      Unknown error messages:  Silently drop.
   *
   *     +--------------------------------+--------------------------------+
   *     |   Original IPv6 Pointer Value  | Translated IPv4 Pointer Value  |
   *     +--------------------------------+--------------------------------+
   *     |  0  | Version/Traffic Class    |  0  | Version/IHL, Type Of Ser |
   *     |  1  | Traffic Class/Flow Label |  1  | Type Of Service          |
   *     | 2,3 | Flow Label               | n/a |                          |
   *     | 4,5 | Payload Length           |  2  | Total Length             |
   *     |  6  | Next Header              |  9  | Protocol                 |
   *     |  7  | Hop Limit                |  8  | Time to Live             |
   *     | 8-23| Source Address           | 12  | Source Address           |
   *     |24-39| Destination Address      | 16  | Destination Address      |
   *     +--------------------------------+--------------------------------+
   */
  static int ptr6_4[] = { 0, 1, -1, -1, 2, 2, 9, 8,
                          12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12,
                          16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, -1 };
  u32 *pptr6 = icmp6_parameter_ptr(icmp6h);
  u8 *pptr4 = icmp_parameter_ptr((struct icmphdr *)icmp6h);
  int new_pptr = -1;
  int len = ntohs(ip6h->payload_len)-sizeof(*icmp6h);

  switch(icmp6h->icmp6_code) {
    case 0:
      if(*pptr6 < sizeof(ptr6_4)/sizeof(ptr6_4[0])) {
        new_pptr = ptr6_4[*pptr6];
        if (new_pptr >= 0) {
          icmp6h->icmp6_cksum = csum16_upd(icmp6h->icmp6_cksum, (*pptr6 & 0xffff), (new_pptr << 8));
          *pptr4 = 0xff & new_pptr;
          update_icmp6_type_code(nat46, icmp6h, 12, 0);
          len = xlate_payload6_to4(nat46, (icmp6h + 1), get_next_header_ptr6((icmp6h + 1), len), len, &icmp6h->icmp6_cksum, ptailTruncSize);
        } else {
          ip6h->nexthdr = NEXTHDR_NONE;
        }
      } else {
        ip6h->nexthdr = NEXTHDR_NONE;
      }
      break;
    case 1:
      icmp6h->icmp6_cksum = csum16_upd(icmp6h->icmp6_cksum, ((*pptr6 >> 16) & 0xffff), 0);
      icmp6h->icmp6_cksum = csum16_upd(icmp6h->icmp6_cksum, (*pptr6 & 0xffff), 0);
      *pptr6 = 0;
      update_icmp6_type_code(nat46, icmp6h, 3, 2);
      len = xlate_payload6_to4(nat46, (icmp6h + 1), get_next_header_ptr6((icmp6h + 1), len), len, &icmp6h->icmp6_cksum, ptailTruncSize);
      break;
    case 2: /* fallthrough to default */
    default:
      ip6h->nexthdr = NEXTHDR_NONE;
  }
}


/* Fixup ICMP6->ICMP before IP header translation, according to http://tools.ietf.org/html/rfc6145 */

static void nat46_fixup_icmp6(nat46_instance_t *nat46, struct ipv6hdr *ip6h, struct icmp6hdr *icmp6h, struct sk_buff *old_skb, int *ptailTruncSize) {

  if(icmp6h->icmp6_type & 128) {
    /* Informational ICMP */
    switch(icmp6h->icmp6_type) {
      case ICMPV6_ECHO_REQUEST:
        update_icmp6_type_code(nat46, icmp6h, ICMP_ECHO, icmp6h->icmp6_code);
        break;
      case ICMPV6_ECHO_REPLY:
        update_icmp6_type_code(nat46, icmp6h, ICMP_ECHOREPLY, icmp6h->icmp6_code);
        break;
      default:
        ip6h->nexthdr = NEXTHDR_NONE;
    }
  } else {
    /* ICMPv6 errors */
    switch(icmp6h->icmp6_type) {
      case ICMPV6_DEST_UNREACH:
        nat46_fixup_icmp6_dest_unreach(nat46, ip6h, icmp6h, old_skb, ptailTruncSize);
        break;
      case ICMPV6_PKT_TOOBIG:
        nat46_fixup_icmp6_pkt_toobig(nat46, ip6h, icmp6h, old_skb, ptailTruncSize);
        break;
      case ICMPV6_TIME_EXCEED:
        nat46_fixup_icmp6_time_exceed(nat46, ip6h, icmp6h, old_skb, ptailTruncSize);
        break;
      case ICMPV6_PARAMPROB:
        nat46_fixup_icmp6_paramprob(nat46, ip6h, icmp6h, old_skb, ptailTruncSize);
        break;
      default:
        ip6h->nexthdr = NEXTHDR_NONE;
    }
  }
}


static int ip6_input_not_interested(nat46_instance_t *nat46, struct ipv6hdr *ip6h, struct sk_buff *old_skb) {
  if (old_skb->protocol != htons(ETH_P_IPV6)) {
    nat46debug(3, "Not an IPv6 packet");
    return 1;
  }
  if(old_skb->len < sizeof(struct ipv6hdr) ||
     old_skb->len < sizeof(struct ipv6hdr) + ntohs(ip6h->payload_len) ||
     ip6h->version != 6) {
    nat46debug(3, "Invalid IPv6 packet or truncated payload: %d", old_skb->len);
    return 1;
  }
  if (!(ipv6_addr_type(&ip6h->saddr) & IPV6_ADDR_UNICAST)) {
    nat46debug(3, "Source address not unicast");
    return 1;
  }
  return 0;
}

static uint16_t nat46_fixup_icmp_time_exceeded(nat46_instance_t *nat46, struct iphdr *iph, struct icmphdr *icmph, struct sk_buff *old_skb) {
  /*
   * Set the Type to 3, and adjust the
   * ICMP checksum both to take the type change into account and
   * to include the ICMPv6 pseudo-header.  The Code is unchanged.
   */
  icmph->type = 3;
  return 0;
}

static uint16_t nat46_fixup_icmp_parameterprob(nat46_instance_t *nat46, struct iphdr *iph, struct icmphdr *icmph, struct sk_buff *old_skb) {
  /*
   * Set the Type to 4, and adjust the
   * ICMP checksum both to take the type/code change into account
   * and to include the ICMPv6 pseudo-header.
   *
   * Translate the Code as follows:
   *
   * Code 0 (Pointer indicates the error):  Set the Code to 0
   * (Erroneous header field encountered) and update the
   * pointer as defined in Figure 3.  (If the Original IPv4
   * Pointer Value is not listed or the Translated IPv6
   * Pointer Value is listed as "n/a", silently drop the
   * packet.)
   *
   * Code 1 (Missing a required option):  Silently drop.
   *
   * Code 2 (Bad length):  Set the Code to 0 (Erroneous header
   * field encountered) and update the pointer as defined in
   * Figure 3.  (If the Original IPv4 Pointer Value is not
   * listed or the Translated IPv6 Pointer Value is listed as
   * "n/a", silently drop the packet.)
   *
   *            Other Code values:  Silently drop.
   *
   *     +--------------------------------+--------------------------------+
   *     |   Original IPv4 Pointer Value  | Translated IPv6 Pointer Value  |
   *     +--------------------------------+--------------------------------+
   *     |  0  | Version/IHL              |  0  | Version/Traffic Class    |
   *     |  1  | Type Of Service          |  1  | Traffic Class/Flow Label |
   *     | 2,3 | Total Length             |  4  | Payload Length           |
   *     | 4,5 | Identification           | n/a |                          |
   *     |  6  | Flags/Fragment Offset    | n/a |                          |
   *     |  7  | Fragment Offset          | n/a |                          |
   *     |  8  | Time to Live             |  7  | Hop Limit                |
   *     |  9  | Protocol                 |  6  | Next Header              |
   *     |10,11| Header Checksum          | n/a |                          |
   *     |12-15| Source Address           |  8  | Source Address           |
   *     |16-19| Destination Address      | 24  | Destination Address      |
   *     +--------------------------------+--------------------------------+
   */
  static int ptr4_6[] = { 0, 1, 4, 4, -1, -1, -1, -1, 7, 6, -1, -1, 8, 8, 8, 8, 24, 24, 24, 24, -1 };
  u8 *icmp_pptr = icmp_parameter_ptr(icmph);
  u32 *icmp6_pptr = icmp6_parameter_ptr((struct icmp6hdr *)icmph);
  int new_pptr = -1;
  switch (icmph->code) {
    case 0:
    case 2:
      if (*icmp_pptr < (sizeof(ptr4_6)/sizeof(ptr4_6[0]))) {
        icmph->code = 0;
        new_pptr = ptr4_6[*icmp_pptr];
        if(new_pptr >= 0) {
          *icmp6_pptr = htonl(new_pptr);
        }
      } else {
        iph->protocol = NEXTHDR_NONE;
      }
      break;
    default:
      iph->protocol = NEXTHDR_NONE;
  }
  return 0;
}

static uint16_t nat46_fixup_icmp_dest_unreach(nat46_instance_t *nat46, struct iphdr *iph, struct icmphdr *icmph, struct sk_buff *old_skb) {
  /*
   *    Translate the Code as
   *    described below, set the Type to 1, and adjust the ICMP
   *    checksum both to take the type/code change into account and
   *    to include the ICMPv6 pseudo-header.
   *
   *    Translate the Code as follows:
   *
   *    Code 0, 1 (Net Unreachable, Host Unreachable):  Set the Code
   *       to 0 (No route to destination).
   *
   *    Code 2 (Protocol Unreachable):  Translate to an ICMPv6
   *       Parameter Problem (Type 4, Code 1) and make the Pointer
   *       point to the IPv6 Next Header field.
   *
   *    Code 3 (Port Unreachable):  Set the Code to 4 (Port
   *       unreachable).
   *
   *    Code 4 (Fragmentation Needed and DF was Set):  Translate to
   *       an ICMPv6 Packet Too Big message (Type 2) with Code set
   *       to 0.  The MTU field MUST be adjusted for the difference
   *       between the IPv4 and IPv6 header sizes, i.e.,
   *       minimum(advertised MTU+20, MTU_of_IPv6_nexthop,
   *       (MTU_of_IPv4_nexthop)+20).  Note that if the IPv4 router
   *       set the MTU field to zero, i.e., the router does not
   *       implement [RFC1191], then the translator MUST use the
   *       plateau values specified in [RFC1191] to determine a
   *       likely path MTU and include that path MTU in the ICMPv6
   *       packet.  (Use the greatest plateau value that is less
   *       than the returned Total Length field.)
   *
   *       See also the requirements in Section 6.
   *
   *    Code 5 (Source Route Failed):  Set the Code to 0 (No route
   *       to destination).  Note that this error is unlikely since
   *       source routes are not translated.
   *
   *    Code 6, 7, 8:  Set the Code to 0 (No route to destination).
   *
   *    Code 9, 10 (Communication with Destination Host
   *       Administratively Prohibited):  Set the Code to 1
   *       (Communication with destination administratively
   *       prohibited).
   *
   *    Code 11, 12:  Set the Code to 0 (No route to destination).
   *
   *    Code 13 (Communication Administratively Prohibited):  Set
   *       the Code to 1 (Communication with destination
   *       administratively prohibited).
   *
   *    Code 14 (Host Precedence Violation):  Silently drop.
   *
   *    Code 15 (Precedence cutoff in effect):  Set the Code to 1
   *       (Communication with destination administratively
   *       prohibited).
   *
   *    Other Code values:  Silently drop.
   *
   */

  u32 *pptr6 = icmp6_parameter_ptr((struct icmp6hdr *)icmph);
  u16 *pmtu = ((u16 *)icmph) + 3; /* IPv4-compatible MTU value is 16 bit */

  switch (icmph->code) {
    case 0:
    case 1:
      icmph->code = 0;
      break;
    case 2:
      icmph->type = 4;
      icmph->code = 1;
      *pptr6 = htonl(6);
      break;
    case 3:
      icmph->code = 4;
      break;
    case 4:
      /*
       * On adjusting the signaled MTU within packet:
       *
       * IPv4 has 20 bytes smaller header size, so, standard says
       * we can advertise a higher MTU here. However, then we will
       * need to ensure it does not overshoot our egress link MTU,
       * which implies knowing the egress interface, which is
       * not trivial in the current model.
       *
       * So, we'd want to leave the MTU as aside. But, the Section 6
       * has something more to say:
       *
       *   1.  In the IPv4-to-IPv6 direction: if the MTU value of ICMPv4 Packet
       *     Too Big (PTB) messages is less than 1280, change it to 1280.
       *     This is intended to cause the IPv6 host and IPv6 firewall to
       *     process the ICMP PTB message and generate subsequent packets to
       *     this destination with an IPv6 Fragment Header.
       *
       */
      icmph->type = 2;
      icmph->code = 0;
      if (ntohs(*pmtu) < 1280) {
        *pmtu = htons(1280);
      }
      break;
    case 5:
    case 6:
    case 7:
    case 8:
      icmph->code = 0;
      break;
    case 9:
    case 10:
      icmph->code = 1;
      break;
    case 11:
    case 12:
      icmph->code = 0;
      break;
    case 13:
    case 15:
      icmph->code = 1;
      break;
    default:
      iph->protocol = NEXTHDR_NONE;
  }
  return 0;
}


/* Fixup ICMP->ICMP6 before IP header translation, according to http://tools.ietf.org/html/rfc6145 */

static uint16_t nat46_fixup_icmp(nat46_instance_t *nat46, struct iphdr *iph, struct sk_buff *old_skb) {
  /* iph->ihl is checked inside ip4_input_not_interested to be sane */
  struct icmphdr *icmph = (struct icmphdr *)((u8 *)iph + (iph->ihl << 2));
  uint16_t ret = 0;

  iph->protocol = NEXTHDR_ICMP;

  switch(icmph->type) {
    case ICMP_ECHO:
      icmph->type = ICMPV6_ECHO_REQUEST;
      ret = icmph->un.echo.id;
      nat46debug(3, "ICMP echo request translated into IPv6, id: %d", ntohs(ret));
      break;
    case ICMP_ECHOREPLY:
      icmph->type = ICMPV6_ECHO_REPLY;
      ret = icmph->un.echo.id;
      nat46debug(3, "ICMP echo reply translated into IPv6, id: %d", ntohs(ret));
      break;
    case ICMP_TIME_EXCEEDED:
      ret = nat46_fixup_icmp_time_exceeded(nat46, iph, icmph, old_skb);
      break;
    case ICMP_PARAMETERPROB:
      ret = nat46_fixup_icmp_parameterprob(nat46, iph, icmph, old_skb);
      break;
    case ICMP_DEST_UNREACH:
      ret = nat46_fixup_icmp_dest_unreach(nat46, iph, icmph, old_skb);
      break;
    default:
      /* Silently drop. */
      iph->protocol = NEXTHDR_NONE;
  }
  return ret;
}

static int pairs_xlate_v6_to_v4_outer(nat46_instance_t *nat46, struct ipv6hdr *ip6h, uint16_t proto, __u32 *pv4saddr, __u32 *pv4daddr) {
  int ipair = 0;
  nat46_xlate_rulepair_t *apair = NULL;
  int xlate_src = -1;
  int xlate_dst = -1;

  for(ipair = 0; ipair < nat46->npairs; ipair++) {
    apair = &nat46->pairs[ipair];

    if(-1 == xlate_dst) {
      if (xlate_v6_to_v4(nat46, &apair->local, &ip6h->daddr, pv4daddr)) {
        xlate_dst = ipair;
      }
    }
    if(-1 == xlate_src) {
      if (xlate_v6_to_v4(nat46, &apair->remote, &ip6h->saddr, pv4saddr)) {
        xlate_src = ipair;
      }
    }
    if( (xlate_src >= 0) && (xlate_dst >= 0) ) {
      break;
    } else {
      /* We did not match fully and there are more rules */
      if((ipair+1 < nat46->npairs) && is_last_pair_in_group(apair)) {
        xlate_src = -1;
        xlate_dst = -1;
      }
    }
  }
  if (xlate_dst >= 0) {
    if (xlate_src < 0) {
      if(proto == NEXTHDR_ICMP) {
        nat46debug(1, "[nat46] Could not translate remote address v6->v4, ipair %d, for ICMP6 use dest addr", ipair);
        *pv4saddr = *pv4daddr;
        xlate_src = xlate_dst;
      } else {
        nat46debug(5, "[nat46] Could not translate remote address v6->v4, ipair %d", ipair);
      }
    }
  } else {
    nat46debug(1, "[nat46] Could not find a translation pair v6->v4 src %pI6c dst %pI6c", &ip6h->saddr, &ip6h->daddr);
  }
  nat46debug(5, "[nat46] pairs_xlate_v6_to_v4_outer result src %d dst %d", xlate_src, xlate_dst);
  return ( (xlate_src >= 0) && (xlate_dst >= 0) );
}

/*
 * GSO passthrough (patch 004): only plain TCP GSO, optionally carrying
 * the ECN bit that GRO sets for CWR, is translated once as a
 * superpacket. Everything else is segmented explicitly (see
 * nat46_gso_segment_fallback()) and fed through the existing
 * per-segment translation, which is what validate_xmit_skb() did
 * before this device declared any GSO feature.
 *
 * Checksum contract that makes the passthrough safe (verified on
 * kernel 6.12 sources): a TCP GSO skb reaching xmit has
 * ip_summed == CHECKSUM_PARTIAL (tcp_gro_complete() and the TCP TSO
 * send path both set it, with th->check holding
 * ~pseudoheader(aggregate L4 length) and csum_start at the transport
 * header, csum_offset at th->check) or CHECKSUM_UNNECESSARY.
 * CHECKSUM_NONE/COMPLETE never arrive here: netif_needs_gso() already
 * forces segmentation for them in validate_xmit_skb(). In the
 * PARTIAL case the transport header is not trusted as an input (it
 * is not guaranteed to be set on forwarded/GRO/bridged paths): it
 * is re-derived from the validated csum_start inside
 * nat46_gso_tcp_eligible() before tcp_hdr() is used anywhere.
 *
 * For both eligible states we discard whatever th->check holds and,
 * at the very end of the translation, install the seed for the NEW
 * family at the aggregate length: ~csum_tcpudp_magic() for IPv4,
 * ~csum_ipv6_magic() for IPv6 -- the same value
 * tcp4/6_gro_complete() writes. The aggregate L4 length is identical
 * in both families (only the 40<->20 byte outer header changes), so
 * the pseudoheader length term cancels; gso_size is an L4 segment
 * size and is likewise unchanged. The downstream segmenter
 * (tcp_gso_segment()) or HW TSO derives every segment from that seed.
 * No payload byte is ever read for the checksum.
 *
 * fam_bit is SKB_GSO_TCPV6 (v6->v4) or SKB_GSO_TCPV4 (v4->v6).
 */
static int nat46_gso_tcp_eligible(struct sk_buff *skb, unsigned int fam_bit)
{
  struct skb_shared_info *shinfo = skb_shinfo(skb);
  /* gso_type is unsigned int in 6.12 (SKB_GSO_UDP_L4 / FRAGLIST live
   * above bit 15); a u16 truncation would silently turn those bits
   * into "no extra bits" and could pass a UDP/FRAGLIST aggregate. */
  unsigned int type = shinfo->gso_type;
  int net_off = skb_network_offset(skb);
  int l4_off;

  if (!skb_is_gso(skb))
    return 0;
  if (shinfo->gso_size == GSO_BY_FRAGS)
    return 0;
  if ((type & fam_bit) == 0)
    return 0;
  /* No DODGY/PARTIAL/FRAGLIST/tunnel/SCTP/UDP bits: those are
   * segmented by validate_xmit_skb() already (the matching feature
   * bits are not declared), and if one still arrives here through a
   * feature toggle it takes the explicit fallback below.
   *
   * FIXEDID is the one exception, and only for v4->v6: it is a GRO
   * annotation tcp4_gro_complete() adds to DF IPv4 aggregates whose
   * segments share one IP ID (inet_gro_flush() sets ip_fixedid when
   * the second segment arrives with DF and an unchanged ID).
   * IPv6 has no ID field, the v4->v6 conversion below drops the bit,
   * and the downstream TCPv6 segmenter never looks at it, so a DF
   * client TSO/GRO aggregate must be allowed through here (with
   * NETIF_F_TSO_MANGLEID declared on the device, see
   * nat46-netdev.c, or validate_xmit_skb() segments it before xmit
   * and it never reaches this function). Symmetrically FIXEDID
   * stays rejected for v6->v4: IPv6 GRO never sets it, and "keep
   * this ID on every segment" has no meaning for an IPv6 input. */
  if (type & ~(fam_bit | SKB_GSO_TCP_ECN |
               (fam_bit == SKB_GSO_TCPV4 ? SKB_GSO_TCP_FIXEDID : 0)))
    return 0;
  if (shinfo->gso_size < sizeof(struct tcphdr))
    return 0;
  if (skb_has_frag_list(skb))
    return 0;
  if (skb->encapsulation || skb->remcsum_offload)
    return 0;
  if (net_off < 0)
    return 0;
  /* Exact L4 start for a plain (unfragmented, no extension header)
   * aggregate: the callers only invoke the passthrough for
   * proto == TCP at the plain network header. IPv4 reads ihl from
   * the (already pulled) header; a bogus ihl rejects. */
  if (fam_bit == SKB_GSO_TCPV6) {
    l4_off = net_off + (int)sizeof(struct ipv6hdr);
  } else if (fam_bit == SKB_GSO_TCPV4) {
    unsigned int ihl = ip_hdr(skb)->ihl << 2;
    if (ihl < sizeof(struct iphdr))
      return 0;
    l4_off = net_off + (int)ihl;
  } else {
    return 0;
  }
  if (skb->ip_summed == CHECKSUM_PARTIAL) {
    int csum_off;

    if (skb->csum_offset != offsetof(struct tcphdr, check))
      return 0;
    /* Do not require csum_start == transport_header. Neither
     * ip_forward() nor ip6_forward() sets transport_header, and on
     * bridged/DSA/GRO ingress paths it may legitimately be unset
     * (~0U; skb_transport_header_was_set() is false) or reset to
     * skb->data by __netif_receive_skb_core(), i.e. not the TCP
     * header at all, while tcp_hdr() (used below in the v4->v6
     * port lookup) and tcp_gso_segment() (which itself requires
     * csum_start == transport_header) both dereference it.
     * For CHECKSUM_PARTIAL, csum_start is instead the L4 offset
     * the sender/GRO stamped (tcp_gro_complete() and the TCP TSO
     * send path set it to the transport header, with csum_offset
     * checked above). Validate that offset the way
     * skb_partial_csum_set() validates untrusted partial checksums
     * -- non-negative, at or after the network header, and with
     * the whole TCP header inside the linear head -- and then
     * repair transport_header from it, exactly as
     * validate_xmit_skb() derives it from
     * skb_checksum_start_offset() before calling
     * skb_csum_hwoffload_help(). Anything failing validation
     * keeps the conservative segmentation fallback. */
    csum_off = skb_checksum_start_offset(skb);
    /* Exact match, not just >= network header: a seed planted after
     * an extension/other header would make tcp_hdr() (v4->v6 port
     * lookup and the downstream segmenter) read the wrong bytes,
     * and the re-stamped seed below would be written at a
     * different offset than the sender intended. */
    if (csum_off != l4_off)
      return 0;
    if ((unsigned int)csum_off + sizeof(struct tcphdr) >
        skb_headlen(skb))
      return 0;
    skb_set_transport_header(skb, csum_off);
  } else if (skb->ip_summed == CHECKSUM_UNNECESSARY) {
    if (skb->csum_level != 0)
      return 0;
    /* UNNECESSARY carries no csum_start to validate against, and
     * transport_header may be unset/stale on forwarded/GRO paths.
     * tcp_hdr() is used unconditionally below (v4->v6 port lookup,
     * seed install) and by tcp_gso_segment() in the fallback, so
     * repair it to the exact plain-TCP offset here -- but only
     * when the whole TCP header is linear, otherwise take the
     * (now transport-repaired) segmentation fallback instead of
     * dereferencing a stale header pointer. All mutations in this
     * function happen only on the path that returns 1, and they
     * set transport_header to the validated L4 offset, which is
     * also correct for the fallback if the caller then rejects
     * the passthrough on length grounds. */
    if ((unsigned int)l4_off + sizeof(struct tcphdr) > skb_headlen(skb))
      return 0;
    skb_set_transport_header(skb, l4_off);
  } else {
    return 0;
  }
  return 1;
}

/*
 * Segment a GSO skb that will not be translated as one superpacket and
 * run every segment through the regular per-segment input function.
 * Features argument 0 forces a full segmentation, so the recursive
 * calls see plain skbs and cannot recurse again. Segments may still
 * carry CHECKSUM_PARTIAL seeds (tcp_gso_segment() preserves them);
 * the per-segment TCP/UDP branches rewrite those seeds for the new
 * family instead of applying the complete-checksum helpers to them.
 *
 * Returns 1 when the original skb was consumed by the segmentation
 * (the caller must not touch it again), 0 when segmentation failed
 * and the original skb is untouched (the caller drops it through its
 * normal out path). A segment input return of 0 means "caller still
 * owns the segment, free it" (the nat46_netdev_xmit() convention);
 * any nonzero return means the segment was consumed by
 * netif_rx()/defrag and must not be freed here.
 */
static int nat46_gso_segment_fallback(struct sk_buff *skb,
                                      int (*input)(struct sk_buff *))
{
  struct sk_buff *segs, *seg, *next;

  /* tcp_gso_segment() dereferences tcp_hdr(skb); on forwarded/GRO
   * paths transport_header may be unset (~0U) or stale. Repair it
   * to the plain L4 offset (same derivation as the eligibility
   * check) before segmenting so the fallback does not fail with
   * -EINVAL/drop inside the segmenter. For CHECKSUM_PARTIAL with
   * a validated csum_start that value is authoritative; for
   * UNNECESSARY/other states derive it from the network header
   * (ihl for IPv4, fixed 40 for IPv6).
   *
   * Scope note (verified on 6.12 ip6_offload.c/af_inet.c/
   * tcp_offload.c): inet_gso_segment()/ipv6_gso_segment() call
   * skb_reset_transport_header() after pulling the IP header,
   * before tcp_gso_segment(), so a stale-but-set transport_header
   * is corrected by the segmenters themselves; this repair mainly
   * covers the unset (~0U) case reaching a segmenter that reads
   * tcp_hdr() earlier. Conversely a CHECKSUM_PARTIAL skb whose
   * csum_start does not point at the (reset) transport header is
   * rejected by tcp_gso_segment() and dropped by the fallback
   * (return 0 below): we deliberately do NOT rewrite csum_start
   * to the plain L4 offset, because that would apply the
   * sender's seed at a different layer than the one it was
   * planted for. Dropping is the safe outcome there. */
  if (!skb_transport_header_was_set(skb)) {
    int net_off = skb_network_offset(skb);
    int l4_off = -1;
    if (net_off >= 0) {
      if (skb->protocol == htons(ETH_P_IPV6))
        l4_off = net_off + (int)sizeof(struct ipv6hdr);
      else if (skb->protocol == htons(ETH_P_IP))
        l4_off = net_off + (int)(ip_hdr(skb)->ihl << 2);
    }
    if (l4_off >= 0 && (unsigned int)l4_off <= skb_headlen(skb))
      skb_set_transport_header(skb, l4_off);
  }

  segs = skb_gso_segment(skb, 0);
  if (IS_ERR(segs))
    return 0;
  consume_skb(skb);
  skb_list_walk_safe(segs, seg, next) {
    /* Segments come back as a linked list; each one is now fed to
     * the input function (and possibly netif_rx()) as a standalone
     * skb, so unlink it first -- otherwise the consumer can walk
     * into the following segments through seg->next. */
    skb_mark_not_on_list(seg);
    if (0 == input(seg))
      dev_kfree_skb_any(seg);
  }
  return 1;
}

int nat46_ipv6_input(struct sk_buff *old_skb) {
  struct ipv6hdr *ip6h;
  nat46_instance_t *nat46;
  uint16_t proto;
  uint16_t frag_off = 0;
  uint16_t frag_id = 0;

  struct iphdr *iph;
  __u32 v4saddr, v4daddr;
  struct sk_buff *skb = old_skb;
  /* Ownership: when set, 'skb' is our private copy and we must release it
   * on every exit. The original always stays owned by nat46_netdev_xmit(). */
  int own_skb = 0;
  struct net_device *indev = old_skb->dev;
  int err = 0;
  int truncSize = 0;
  int tailTruncSize = 0;
  int v6packet_l3size = sizeof(struct ipv6hdr);
  int l3_infrag_payload_len = 0;
  int check_for_l4 = 0;
  int is_gso_tcp = 0;
  struct ipv6hdr v6hdr_saved;

  /* RCU replaces the two mutex operations per packet. The instance stays
   * alive until rcu_read_unlock() even if the control path swaps it. */
  rcu_read_lock();
  nat46 = nat46_get_instance_rcu(indev);
  if (!nat46)
    goto out;

  /* A shared/cloned buffer cannot be rewritten in place: work on a copy.
   * All later checks and edits use 'skb', never the original. */
  if (unlikely(skb_shared(skb) || skb_cloned(skb))) {
    skb = skb_copy(skb, GFP_ATOMIC);
    if (!skb) {
      nat46debug(0, "[nat46] Could not copy v6 skb");
      goto out;
    }
    own_skb = 1;
  }
  /* With NETIF_F_SG the header is no longer guaranteed linear by
   * validate_xmit_skb(); pull the fixed header before dereferencing
   * it. At this point skb is private (shared/cloned were copied
   * above), so pskb_may_pull() cannot hit a shared buffer. */
  if (!pskb_may_pull(skb, sizeof(struct ipv6hdr)))
    goto out;
  ip6h = ipv6_hdr(skb);

  if(ip6_input_not_interested(nat46, ip6h, skb)) {
    nat46debug(1, "nat46_ipv6_input not interested");
    goto out;
  }
  nat46debug(4, "nat46_ipv6_input packet");
  nat46debug(5, "nat46_ipv6_input next hdr: %d, len: %d, is_fragment: %d",
                ip6h->nexthdr, skb->len, ip6h->nexthdr == NEXTHDR_FRAGMENT);
  l3_infrag_payload_len = ntohs(ip6h->payload_len);
  proto = ip6h->nexthdr;
  if (skb_is_gso(skb)) {
    u32 agg_len = (u32)ntohs(ip6h->payload_len);
    /* Passthrough requires a plain TCP superpacket whose aggregate
     * L4 length still fits the 16-bit IPv4 total length after the
     * header shrinks by 20 bytes, with skb->len exactly covering
     * header + aggregate (no padding), and the TCP header linear. */
    if (proto == NEXTHDR_TCP &&
        agg_len >= sizeof(struct tcphdr) &&
        agg_len <= 65535 - IPV4HDRSIZE &&
        skb->len == sizeof(struct ipv6hdr) + agg_len &&
        pskb_may_pull(skb, sizeof(struct ipv6hdr) + sizeof(struct tcphdr)) &&
        nat46_gso_tcp_eligible(skb, SKB_GSO_TCPV6)) {
      ip6h = ipv6_hdr(skb);
      is_gso_tcp = 1;
      nat46debug(2, "[nat46] GSO TCPv6 passthrough: agg %u segs %u size %u",
                 agg_len, skb_shinfo(skb)->gso_segs, skb_shinfo(skb)->gso_size);
    } else {
      nat46debug(2, "[nat46] GSO fallback segmentation (v6->v4)");
      if (nat46_gso_segment_fallback(skb, nat46_ipv6_input)) {
        if (own_skb) {
          own_skb = 0;
          err = 0;
        } else {
          err = -EINPROGRESS;
        }
      }
      goto out;
    }
  }
  if (proto == NEXTHDR_FRAGMENT) {
    struct frag_hdr *fh;

    if (l3_infrag_payload_len < (int)sizeof(struct frag_hdr) ||
        skb->len < v6packet_l3size + (int)sizeof(struct frag_hdr)) {
      nat46debug(0, "[nat46] Len short for Fragment header");
      goto out;
    }
    if (!pskb_may_pull(skb, v6packet_l3size + (int)sizeof(struct frag_hdr)))
      goto out;
    ip6h = ipv6_hdr(skb);
    fh = (struct frag_hdr*)(ip6h + 1);
    v6packet_l3size += sizeof(struct frag_hdr);
    l3_infrag_payload_len -= sizeof(struct frag_hdr);
    nat46debug(2, "Fragment ID: %08X", fh->identification);
    nat46debug_dump(nat46, 6, fh, ntohs(ip6h->payload_len));

    if(fh->frag_off == 0) {
      /* Atomic fragment */
      proto = fh->nexthdr;
      frag_off = 0; /* no DF bit */
      frag_id = fold_ipv6_frag_id(fh->identification);
      nat46debug(2, "Atomic fragment");
      check_for_l4 = 1;
    } else {
      if (0 == (ntohs(fh->frag_off) & IP6_OFFSET)) {
        /* First fragment. Pretend business as usual, but when creating IP, set the "MF" bit. */
        frag_off = htons(((ntohs(fh->frag_off) & 7) << 13) + (((ntohs(fh->frag_off) >> 3) & 0x1FFF)));
        frag_id = fold_ipv6_frag_id(fh->identification);
	/* ntohs(fh->frag_off) & IP6_MF */
        proto = fh->nexthdr;
        check_for_l4 = 1;
        nat46debug(2, "First fragment, frag_off: %04X, frag id: %04X orig frag_off: %04X", ntohs(frag_off), frag_id, ntohs(fh->frag_off));
      } else {
        /* Not the first fragment - leave as is, allow to translate IPv6->IPv4 */
        proto = fh->nexthdr;
        frag_off = htons(((ntohs(fh->frag_off) & 7) << 13) + (((ntohs(fh->frag_off) >> 3) & 0x1FFF)));
        frag_id = fold_ipv6_frag_id(fh->identification);
        nat46debug(2, "Not first fragment, frag_off: %04X, frag id: %04X orig frag_off: %04X", ntohs(frag_off), frag_id, ntohs(fh->frag_off));
      }
      if (NEXTHDR_ICMP == proto) {
        err = try_reassembly(skb);
        if (err) {
          /* Defrag consumed or freed 'skb'; it must not be touched again.
           * The original skb is still xmit-owned when we made a copy. */
          if (own_skb) {
            own_skb = 0;
            err = 0;
          }
          goto out;
        }
        /* Reassembly may have swapped in a fresh (non-linear) skb:
         * re-pull the IPv6 header before the ICMP fixup memmoves
         * over the inner packet (the ICMP branch below pulls the
         * whole inner packet for errors; this covers the header
         * bytes overwritten by the v4 header build as well). */
        if (!pskb_may_pull(skb, sizeof(struct ipv6hdr)))
          goto out;
        ip6h = ipv6_hdr(skb);
        v6packet_l3size = sizeof(struct ipv6hdr);
        l3_infrag_payload_len = ntohs(ip6h->payload_len);
        frag_off = 0; /* no DF bit */
        check_for_l4 = 1;
      }
    }
  } else {
    frag_off = htons(IP_DF);
    frag_id = get_next_ip_id();
    check_for_l4 = 1;
  }

  if(!pairs_xlate_v6_to_v4_outer(nat46, ip6h, proto, &v4saddr, &v4daddr)) {
    goto out;
  }

  if (check_for_l4) {
    switch(proto) {
      /* CHECKSUMS UPDATE */
      case NEXTHDR_TCP: {
        struct tcphdr *th;
        if (l3_infrag_payload_len < (int)sizeof(*th) ||
            skb->len < v6packet_l3size + (int)sizeof(*th)) {
          nat46debug(0, "[nat46] Len short for v6 TCP header");
          goto out;
        }
        if (!pskb_may_pull(skb, v6packet_l3size + (int)sizeof(*th)))
          goto out;
        ip6h = ipv6_hdr(skb);
        th = add_offset(ip6h, v6packet_l3size);
        if (skb->ip_summed == CHECKSUM_PARTIAL && !is_gso_tcp) {
        /* The field holds a partial seed (~pseudoheader), not a
         * complete checksum: the incremental helpers below are
         * defined for complete checksums and would corrupt a seed.
         * Install the new family's seed for this segment length
         * from scratch (same value tcp4_gro_complete() writes). */
        th->check = ~csum_tcpudp_magic(v4saddr, v4daddr,
                                       l3_infrag_payload_len,
                                       IPPROTO_TCP, 0);
        } else if (!is_gso_tcp) {
        u16 sum1 = csum_ipv6_unmagic(nat46, &ip6h->saddr, &ip6h->daddr, l3_infrag_payload_len, NEXTHDR_TCP, th->check);
        u16 sum2 = csum_tcpudp_remagic(v4saddr, v4daddr, l3_infrag_payload_len, NEXTHDR_TCP, sum1);
        th->check = nat46_csum16_to_v4(sum2);
        }
        /* GSO passthrough: th->check is rewritten as the new-family
         * aggregate seed after the header translation below. */
        break;
        }
      case NEXTHDR_UDP: {
        struct udphdr *udp;
        u16 sum1, sum2;
        if (l3_infrag_payload_len < (int)sizeof(*udp) ||
            skb->len < v6packet_l3size + (int)sizeof(*udp)) {
          nat46debug(0, "[nat46] Len short for v6 UDP header");
          goto out;
        }
        if (!pskb_may_pull(skb, v6packet_l3size + (int)sizeof(*udp)))
          goto out;
        ip6h = ipv6_hdr(skb);
        udp = add_offset(ip6h, v6packet_l3size);
        if (skb->ip_summed == CHECKSUM_PARTIAL) {
          /* Partial seed, not a complete checksum (see TCP above):
           * install the IPv4 seed for this length from scratch. */
          udp->check = ~csum_tcpudp_magic(v4saddr, v4daddr,
                                          l3_infrag_payload_len,
                                          IPPROTO_UDP, 0);
          break;
        }
        if ((udp->check == 0) && zero_csum_pass) {
          /* zero checksum and the config to pass it is set - do nothing with it */
          break;
        }
        sum1 = csum_ipv6_unmagic(nat46, &ip6h->saddr, &ip6h->daddr, l3_infrag_payload_len, NEXTHDR_UDP, udp->check);
        sum2 = csum_tcpudp_remagic(v4saddr, v4daddr, l3_infrag_payload_len, NEXTHDR_UDP, sum1);
        /* RFC 768: computed zero is sent as 0xffff, never 0x0000
         * ("no checksum"). The zero_csum_pass case above keeps an
         * incoming 0 untouched on purpose (explicit local config). */
        udp->check = nat46_csum16_to_v4(sum2);
        break;
        }
      case NEXTHDR_ICMP: {
        struct icmp6hdr *icmp6h;
        u16 sum1;
        if (l3_infrag_payload_len < (int)sizeof(*icmp6h) ||
            skb->len < v6packet_l3size + (int)sizeof(*icmp6h)) {
          nat46debug(0, "[nat46] Len short for ICMPv6 header");
          goto out;
        }
        if (!pskb_may_pull(skb, v6packet_l3size + (int)sizeof(*icmp6h)))
          goto out;
        ip6h = ipv6_hdr(skb);
        icmp6h = add_offset(ip6h, v6packet_l3size);
        /* ICMPv6 errors (type < 128) carry the original IPv6 header.
         * Without this check xlate_payload6_to4() computes a negative
         * memmove length and wraps it into a huge size_t. */
        if (!(icmp6h->icmp6_type & 0x80) &&
            l3_infrag_payload_len < (int)(sizeof(*icmp6h) + sizeof(struct ipv6hdr))) {
          nat46debug(0, "[nat46] ICMPv6 error too short for inner IPv6 header");
          goto out;
        }
        if (!(icmp6h->icmp6_type & 0x80) &&
            !pskb_may_pull(skb, v6packet_l3size + l3_infrag_payload_len)) {
          /* The ICMP fixup memmoves over the whole inner packet: it
           * must be linear (rare path, copying here is the same cost
           * validate_xmit_skb() used to pay for every packet). */
          nat46debug(0, "[nat46] ICMPv6 error inner packet not linearizable");
          goto out;
        }
        ip6h = ipv6_hdr(skb);
        icmp6h = add_offset(ip6h, v6packet_l3size);
        sum1 = csum_ipv6_unmagic(nat46, &ip6h->saddr, &ip6h->daddr, l3_infrag_payload_len, NEXTHDR_ICMP, icmp6h->icmp6_cksum);
        icmp6h->icmp6_cksum = sum1;
        nat46debug_dump(nat46, 10, icmp6h, l3_infrag_payload_len);
        nat46_fixup_icmp6(nat46, ip6h, icmp6h, skb, &tailTruncSize);
        icmp6h->icmp6_cksum = nat46_csum16_to_v4(icmp6h->icmp6_cksum);
        proto = IPPROTO_ICMP;
        break;
        }
      default:
        break;
    }
  } else {
    if(NEXTHDR_ICMP == proto) {
      proto = IPPROTO_ICMP;
    }
  }

  /* Remove any debris in the socket control block and in netfilter. */
  memset(IPCB(skb), 0, sizeof(struct inet_skb_parm));
#if LINUX_VERSION_CODE < KERNEL_VERSION(5,4,0)
  nf_reset(skb);
#else
  nf_reset_ct(skb);
#endif

  /* After skb_pull() the new IPv4 header overlaps the old IPv6 header,
   * so fill_v4hdr_from_v6hdr() must read this snapshot. */
  v6hdr_saved = *ip6h;

  /* modify packet: actual IPv6->IPv4 transformation, in place */
  truncSize = v6packet_l3size - sizeof(struct iphdr); /* chop first 20/28 bytes */
  skb_pull(skb, truncSize);
  if (tailTruncSize > 0) {
    int new_len = (int)sizeof(struct iphdr) + l3_infrag_payload_len - tailTruncSize;
    if (tailTruncSize > skb->len || new_len < (int)sizeof(struct iphdr) ||
        new_len > skb->len) {
      nat46debug(0, "[nat46] Invalid tail truncation");
      goto out;
    }
    /* Trim to the length implied by the (declared) IPv4 tot_len
     * below, not merely by tailTruncSize: skb->len may exceed the
     * declared IPv6 payload (padding/trailing frags), and those
     * bytes must not survive past tot_len. Use pskb_trim(), not
     * skb_trim(): in 6.12 skb_trim() WARNs and is a no-op on a
     * non-linear skb (the ICMP-error pull above linearises only
     * header + declared payload, trailing frags may remain),
     * while pskb_trim() truncates/drops frags correctly. On error
     * (cloned expand) drop instead of emitting a malformed skb
     * whose len disagrees with tot_len. */
    if (pskb_trim(skb, new_len)) {
      nat46debug(0, "[nat46] Could not trim translated skb");
      goto out;
    }
  }
  l3_infrag_payload_len -= tailTruncSize;
  skb_reset_network_header(skb);
  skb_set_transport_header(skb, IPV4HDRSIZE); /* transport header after 20 bytes */

  /* build IPv4 header */
  iph = ip_hdr(skb);
  fill_v4hdr_from_v6hdr(iph, &v6hdr_saved, v4saddr, v4daddr, frag_id, frag_off, proto, l3_infrag_payload_len);
  skb->protocol = htons(ETH_P_IP);

  if (is_gso_tcp) {
    struct tcphdr *th = tcp_hdr(skb);
    /* One translation for the whole superpacket: convert the GSO
     * family (ECN bit preserved, eligibility allowed nothing else),
     * leave gso_size/gso_segs untouched (L4 sizes do not change),
     * and install the IPv4 aggregate-length partial seed. */
    skb_shinfo(skb)->gso_type =
      (skb_shinfo(skb)->gso_type & SKB_GSO_TCP_ECN) | SKB_GSO_TCPV4;
    th->check = ~csum_tcpudp_magic(v4saddr, v4daddr,
                                   ntohs(iph->tot_len) - IPV4HDRSIZE,
                                   IPPROTO_TCP, 0);
    skb->ip_summed = CHECKSUM_PARTIAL;
    skb->csum_start = skb_transport_header(skb) - skb->head;
    skb->csum_offset = offsetof(struct tcphdr, check);
  }

  /* GSO stamp above (if any) already replaced ip_summed; a plain
   * CHECKSUM_COMPLETE skb->csum still refers to the IPv6 layout. */
  nat46_drop_stale_complete_csum(skb);

  if (ntohs(iph->tot_len) >= 2000) {
    nat46debug(1, "Too big IP len: %d", ntohs(iph->tot_len));
  }

  nat46debug(5, "about to send v4 packet, flags: %02x",  IPCB(skb)->flags);
  nat46_netdev_count_xmit(skb, indev);
  netif_rx(skb);
  /* netif_rx() owns the skb now. If it was our copy, xmit must still free
   * the original; otherwise xmit must not touch the (consumed) original. */
  err = own_skb ? 0 : -EINPROGRESS;
  own_skb = 0;

out:
  if (own_skb)
    dev_kfree_skb_any(skb);
  if (own_skb)
    err = 0; /* xmit still owns the original skb */
  rcu_read_unlock();
  return err;
}

/*
 * Single-pass download fastpath (experimental prototype, see DESIGN.md).
 *
 * Called from the NF_INET_PRE_ROUTING IPv6 hook registered at priority
 * NF_IP6_PRI_CONNTRACK-50 (-250) in nat46-module.c: after the IPv6
 * defrag hook (NF_IP6_PRI_CONNTRACK_DEFRAG, -400, verified in upstream
 * net/ipv6/netfilter/nf_defrag_ipv6_hooks.c) and after raw (-300),
 * before conntrack (-200). Fragments therefore arrive reassembled,
 * exactly as they do today at routing time.
 *
 * The packet is translated v6->v4 in place (same conversion as the
 * P3 path in nat46_ipv6_input() above, but without its GSO/fragment/
 * ICMP generality) and reinjected with netif_receive_skb() on the
 * nat46 device, so it enters the one remaining IPv4 giro
 * (PREROUTING conntrack/DNAT -> routing -> FORWARD -> LAN) with
 * skb->dev == nat46dev and skb->protocol == ETH_P_IP, exactly as it
 * does today after netif_rx() from nat46_netdev_xmit().
 *
 * No re-entry into this hook is possible from the reinjection: the
 * hook is registered only for NFPROTO_IPV6, the reinjected skb is
 * ETH_P_IP on nat46dev (whose ifindex differs from the bound WAN
 * underlay checked by the caller), and this function additionally
 * refuses skb->dev == nat46dev. The caller also rejects a binding
 * whose underlay is the nat46 device itself.
 *
 * Strict scope: plain TCP/UDP and eligible plain-TCP GRO
 * superpackets (nat46_gso_tcp_eligible(): classic GRO aggregate,
 * no frag_list, no DODGY/PARTIAL/FRAGLIST bits), not fragmented,
 * not shared/cloned, not encapsulated, unicast host traffic whose
 * src AND dst translate under this instance's rules (the
 * MAP-domain match). Anything else returns 0 with the skb
 * semantically untouched (pskb_may_pull() linearisation aside) and
 * the caller NF_ACCEPTs, so the stock path (route to the nat46
 * netdev -> nat46_ipv6_input()) handles it byte-identically:
 * ICMP errors with inner packets, residual fragments, extension
 * headers/ESP, ineligible/fraglist GRO aggregates, native IPv6,
 * traffic for the router, multicast, hairpin oddities.
 *
 * Checksum contract (mirrors the per-segment branches of
 * nat46_ipv6_input() in this tree):
 *  - CHECKSUM_PARTIAL: the field holds a seed (~pseudoheader), not
 *    a complete checksum, so the incremental helpers must NOT be
 *    applied to it. The seed is validated first (csum_offset at
 *    the L4 check field, csum_start exactly at the plain L4
 *    header, whole L4 header linear); any mismatch returns 0
 *    before the commit point. A valid seed is replaced from
 *    scratch with the IPv4 seed ~csum_tcpudp_magic() and
 *    ip_summed/csum_start/csum_offset are re-stamped for the
 *    IPv4 layout after the header pull.
 *  - otherwise (NONE/COMPLETE/UNNECESSARY): the field holds a
 *    complete checksum and is transformed incrementally exactly
 *    as P1/P3 do. After translation ip_summed is forced to
 *    CHECKSUM_NONE and skb->csum is cleared: an UNNECESSARY claim
 *    from the WAN driver/GRO referred to validation of the *v6*
 *    checksum and a COMPLETE skb->csum was computed over the v6
 *    layout, so neither claim survives translation. Forwarded
 *    packets pay nothing for this (the v4 forward path does not
 *    validate L4 checksums); locally delivered packets are
 *    revalidated by the v4 stack. This is stricter than the
 *    stock path, which propagates ip_summed unchanged.
 *  - GSO TCP superpacket: exactly the P4 contract. The aggregate
 *    field is discarded and replaced with the IPv4 aggregate-length
 *    seed after the header pull (gso_type TCPV6 -> TCPV4, ECN bit
 *    preserved, gso_size/gso_segs untouched), ip_summed is
 *    CHECKSUM_PARTIAL and csum_start/csum_offset are re-stamped for
 *    the IPv4 layout. The downstream segmenter or HW TSO derives
 *    every segment from that seed.
 *
 * Returns 1 when the skb was consumed by netif_receive_skb()
 * (caller must return NF_STOLEN), 0 when not handled (caller
 * must NF_ACCEPT).
 */
int nat46_v6_fastpath(struct sk_buff *skb, struct net_device *nat46dev)
{
  nat46_instance_t *nat46;
  struct ipv6hdr *ip6h;
  struct ipv6hdr v6hdr_saved;
  struct iphdr *iph;
  __u32 v4saddr, v4daddr;
  u16 proto;
  u16 l3_payload_len;
  u16 l4_hdrlen;
  int partial;
  int csum_off;
  int is_gso;
  int ret = 0;
  unsigned int saved_th = 0; /* full field width: preserves the ~0U unset state */
  int saved_th_valid = 0;

  if (!nat46dev)
    return 0;

  rcu_read_lock();
  nat46 = nat46_get_instance_rcu(nat46dev);
  if (!nat46)
    goto out;

  /* Anti-loop belt (see header comment) plus the strict scope:
   * cloned/shared skbs are rewritten only on a copy by the stock
   * path; packet-list, fraglist GRO, non-host traffic, skbs still
   * carrying an 802.1Q tag (already consumed by vlan_do_receive
   * before PRE_ROUTING), encapsulated/remote-csum/nested-checksum
   * skbs and skbs that already carry a dst all take the stock path.
   * GSO TCP aggregates are handled below when
   * nat46_gso_tcp_eligible() accepts them; everything else GSO
   * keeps the stock xmit path. */
  if (unlikely(skb_shared(skb) || skb_cloned(skb) || skb->next ||
               skb_has_frag_list(skb) ||
               skb->pkt_type != PACKET_HOST ||
               skb_vlan_tag_present(skb) ||
               skb->protocol != htons(ETH_P_IPV6) ||
               skb->dev == nat46dev ||
               skb->encapsulation || skb->remcsum_offload ||
               skb->csum_level ||
               skb_dst(skb) ||
               skb->len < (int)sizeof(struct ipv6hdr)))
    goto out;
  /* skb->csum_not_inet exists only under CONFIG_IP_SCTP; this
   * fastpath accepts plain TCP/UDP only (never SCTP), so the check
   * is both redundant for the accepted protocols and a build break
   * with CONFIG_IP_SCTP=n if referenced unguarded. */
#if IS_ENABLED(CONFIG_IP_SCTP)
  if (skb->csum_not_inet)
    goto out;
#endif

  if (!pskb_may_pull(skb, sizeof(struct ipv6hdr)))
    goto out;
  /* Defensive: at PRE_ROUTING the network header is the IPv6 header;
   * reset it ourselves so ipv6_hdr() does not depend on the caller path. */
  skb_reset_network_header(skb);
  ip6h = ipv6_hdr(skb);

  if (ip6_input_not_interested(nat46, ip6h, skb))
    goto out;

  proto = ip6h->nexthdr;
  /* Only plain TCP/UDP and TCP GSO aggregates: fragments (44,
   * residual), ICMPv6 errors and echo, extension headers,
   * ESP/AH/GRE... stay on the stock path. */
  is_gso = skb_is_gso(skb);
  if (proto != NEXTHDR_TCP && proto != NEXTHDR_UDP)
    goto out;
  if (is_gso && proto != NEXTHDR_TCP)
    goto out;
  l4_hdrlen = (proto == NEXTHDR_TCP) ? sizeof(struct tcphdr)
                                      : sizeof(struct udphdr);

  if ((ipv6_addr_type(&ip6h->saddr) & (IPV6_ADDR_LINKLOCAL | IPV6_ADDR_MULTICAST)) ||
      (ipv6_addr_type(&ip6h->daddr) & (IPV6_ADDR_LINKLOCAL | IPV6_ADDR_MULTICAST)))
    goto out;

  /* Never steal traffic addressed to a local IPv6 address (the
   * router itself, incl. MAP-domain/ULA/gateway addresses assigned
   * to any local interface): translating and reinjecting it as
   * IPv4 would bypass the IPv6 firewall/local delivery. Such
   * packets take the stock path. dev == NULL matches an address
   * local on any interface in this netns; strict == 0 also counts
   * tentative/temporary locals the stack would deliver locally.
   * skb->dev is the ingress underlay; fall back to nat46dev's netns
   * (same netns in every supported deployment -- the instance is
   * looked up on nat46dev under the same RCU section). */
  {
    struct net *net = dev_net(skb->dev ? skb->dev : nat46dev);
    if (ipv6_chk_addr(net, &ip6h->daddr, NULL, 0))
      goto out;
  }

  l3_payload_len = ntohs(ip6h->payload_len);
  /* IPv4 tot_len is 16 bit: refuse anything that would wrap; the
   * L4 header must fit inside the declared payload (the stock
   * per-protocol branches check the same bounds). */
  if (l3_payload_len > 65515 || l3_payload_len < l4_hdrlen)
    goto out;
  /* The stock GSO path requires the aggregate to be exactly
   * header + payload: any padding would be lost by the header
   * shrink and the segmenter's arithmetic would change. */
  if (is_gso && skb->len != sizeof(struct ipv6hdr) + l3_payload_len)
    goto out;

  if (!pskb_may_pull(skb, sizeof(struct ipv6hdr) + l4_hdrlen))
    goto out;
  ip6h = ipv6_hdr(skb); /* pskb_may_pull() may have reallocated the head */

  /* CHECKSUM_PARTIAL seed validation (see header comment). Done
   * before the commit point: any mismatch falls back untouched.
   * A GSO aggregate reuses the P4 eligibility check instead: it
   * also validates the seed (or UNNECESSARY at csum_level 0),
   * rejects frag_list/DODGY/PARTIAL/FRAGLIST/tunnel bits and
   * repairs the transport header from csum_start. */
  if (is_gso) {
    /* nat46_gso_tcp_eligible() repairs transport_header in place.
     * Save it so that every fallback below (NF_ACCEPT, skb not
     * consumed) restores the exact incoming state -- the header
     * comment's "semantically untouched" contract. pskb_may_pull()
     * linearisation itself is not (and need not be) undone. */
    saved_th = skb->transport_header;
    saved_th_valid = 1;
    if (!nat46_gso_tcp_eligible(skb, SKB_GSO_TCPV6))
      goto out;
    ip6h = ipv6_hdr(skb);
    partial = (skb->ip_summed == CHECKSUM_PARTIAL);
    if (nat46->debug >= 2 && net_ratelimit())
      nat46debug(2, "[nat46] fastpath GSO TCPv6: agg %u segs %u size %u",
                 l3_payload_len, skb_shinfo(skb)->gso_segs,
                 skb_shinfo(skb)->gso_size);
  } else {
    partial = (skb->ip_summed == CHECKSUM_PARTIAL);
    if (partial) {
      if (skb->csum_offset != ((proto == NEXTHDR_TCP)
                                   ? (u16)offsetof(struct tcphdr, check)
                                   : (u16)offsetof(struct udphdr, check)))
        goto out;
      csum_off = skb_checksum_start_offset(skb);
      if (csum_off != skb_network_offset(skb) + (int)sizeof(struct ipv6hdr))
        goto out;
      if (csum_off + l4_hdrlen > (int)skb_headlen(skb))
        goto out;
    }
  }

  /* The MAP-domain match: dst via the local rule, src via the remote
   * rule. Read-only on the skb; no match -> stock path (native IPv6,
   * router-local traffic, wrong pair group). */
  if (!pairs_xlate_v6_to_v4_outer(nat46, ip6h, proto, &v4saddr, &v4daddr))
    goto out;

  /* ---- commit point: non-cloned verified, head pulled, nothing below
   * can fail. Same L4 checksum update as the P3 stock path, with
   * the CHECKSUM_PARTIAL seed case handled as in nat46_ipv6_input().
   * GSO keeps the P4 contract: its field is replaced after the
   * header pull with the IPv4 aggregate-length seed. ---- */
  if (!is_gso) {
    if (proto == NEXTHDR_TCP) {
      struct tcphdr *th = add_offset(ip6h, sizeof(struct ipv6hdr));
      if (partial) {
        th->check = ~csum_tcpudp_magic(v4saddr, v4daddr,
                                       l3_payload_len, IPPROTO_TCP, 0);
      } else {
        u16 sum1 = csum_ipv6_unmagic(nat46, &ip6h->saddr, &ip6h->daddr,
                                     l3_payload_len, NEXTHDR_TCP, th->check);
        th->check = nat46_csum16_to_v4(csum_tcpudp_remagic(v4saddr, v4daddr,
                                           l3_payload_len, NEXTHDR_TCP, sum1));
      }
    } else {
      struct udphdr *udp = add_offset(ip6h, sizeof(struct ipv6hdr));
      if (partial) {
        udp->check = ~csum_tcpudp_magic(v4saddr, v4daddr,
                                        l3_payload_len, IPPROTO_UDP, 0);
      } else if (!((udp->check == 0) && zero_csum_pass)) {
        u16 sum1 = csum_ipv6_unmagic(nat46, &ip6h->saddr, &ip6h->daddr,
                                     l3_payload_len, NEXTHDR_UDP, udp->check);
        udp->check = nat46_csum16_to_v4(csum_tcpudp_remagic(v4saddr, v4daddr,
                                           l3_payload_len, NEXTHDR_UDP, sum1));
      }
    }
  }

  memset(IPCB(skb), 0, sizeof(struct inet_skb_parm));
  nf_reset_ct(skb);
  skb_dst_drop(skb);
  v6hdr_saved = *ip6h;

  /* Non-fragmented, non-ICMP: header shrinks 40 -> 20, no tail trim. */
  skb_pull(skb, IPV6V4HDRDELTA);
  skb_reset_network_header(skb);
  skb_set_transport_header(skb, IPV4HDRSIZE);

  iph = ip_hdr(skb);
  fill_v4hdr_from_v6hdr(iph, &v6hdr_saved, v4saddr, v4daddr,
                        get_next_ip_id(), htons(IP_DF), proto,
                        l3_payload_len);
  skb->protocol = htons(ETH_P_IP);
  /* fw4 zone matching (iifname "map-wan6_4") must see the nat46 device,
   * exactly as after netif_rx() in the stock path. */
  skb->dev = nat46dev;

  /* Re-stamp the checksum state for the IPv4 layout (see header). */
  if (is_gso) {
    struct tcphdr *th = tcp_hdr(skb);
    /* One translation for the whole superpacket, exactly as the P4
     * branch of nat46_ipv6_input(): convert the GSO family (ECN
     * preserved, eligibility allowed nothing else), leave
     * gso_size/gso_segs untouched (L4 sizes do not change) and
     * install the IPv4 aggregate-length partial seed. */
    skb_shinfo(skb)->gso_type =
      (skb_shinfo(skb)->gso_type & SKB_GSO_TCP_ECN) | SKB_GSO_TCPV4;
    th->check = ~csum_tcpudp_magic(v4saddr, v4daddr,
                                   ntohs(iph->tot_len) - IPV4HDRSIZE,
                                   IPPROTO_TCP, 0);
    skb->ip_summed = CHECKSUM_PARTIAL;
    skb->csum_start = skb_transport_header(skb) - skb->head;
    skb->csum_offset = offsetof(struct tcphdr, check);
  } else if (partial) {
    skb->ip_summed = CHECKSUM_PARTIAL;
    skb->csum_start = skb_transport_header(skb) - skb->head;
    skb->csum_offset = (proto == NEXTHDR_TCP)
                           ? offsetof(struct tcphdr, check)
                           : offsetof(struct udphdr, check);
  } else {
    skb->ip_summed = CHECKSUM_NONE;
    skb->csum = 0;
  }

  nat46_netdev_count_xmit(skb, nat46dev);
  /* Reinjection. ip_rcv()/ip6_rcv() are not exported in 6.12
   * (verified in Module.symvers); netif_receive_skb() is
   * EXPORT_SYMBOL. It is documented for softirq context with
   * interrupts enabled, which is where PRE_ROUTING hooks run on
   * the RX path. Normally it processes the packet synchronously
   * on this CPU (no RPS queue configured -> rps branch in
   * netif_receive_skb_internal() is not taken); if RPS is ever
   * enabled it instead enqueues to the backlog -- ownership is
   * transferred either way, so NF_STOLEN stays correct. The RCU
   * sections are nested (this function's lock inside the
   * caller's, nf_hook's and __netif_receive_skb_core's): legal
   * for rcu_read_lock(), and the outermost section is what a
   * concurrent nat46_netdev_destroy() synchronize_rcu()s
   * against before freeing nat46dev. */
  netif_receive_skb(skb);
  ret = 1;

out:
  if (!ret && saved_th_valid)
    skb->transport_header = saved_th;
  rcu_read_unlock();
  return ret;
}

static void ip6_update_csum(struct sk_buff * skb, struct ipv6hdr * ip6hdr, int do_atomic_frag,
                            __be32 v4saddr, __be32 v4daddr)
{
  u32 ul_len = ntohs(ip6hdr->payload_len) - (do_atomic_frag ? 8 : 0);
  /* At this point ip6hdr->nexthdr is still the L4 protocol; the caller
   * writes NEXTHDR_FRAGMENT only after we return. That is also the value
   * required in the IPv6 pseudoheader (RFC 8200 8.1), even with a
   * fragment header present. */

  switch (ip6hdr->nexthdr) {
    case IPPROTO_TCP: {
      struct tcphdr *th = tcp_hdr(skb);
      __sum16 newsum;

      if (skb->ip_summed == CHECKSUM_PARTIAL) {
        /* Partial seed, not a complete checksum: the incremental
         * helpers would corrupt it. Install the IPv6 seed for this
         * length from scratch (cf. __tcp_v6_send_check()). */
        th->check = ~csum_ipv6_magic(&ip6hdr->saddr, &ip6hdr->daddr,
                                     ul_len, IPPROTO_TCP, 0);
        break;
      }
      /* IPv4 TCP has a pseudoheader: remove it, then add the IPv6 one */
      newsum = csum_ipv4_unmagic(v4saddr, v4daddr, ul_len, ip6hdr->nexthdr, th->check);
      newsum = csum_ipv6_remagic(&ip6hdr->saddr, &ip6hdr->daddr, ul_len, ip6hdr->nexthdr, newsum);
      if (newsum == 0) newsum = 0xffff; /* one's-complement negative zero */
      th->check = newsum;
      break;
      }
    case IPPROTO_UDP: {
      struct udphdr *udp = udp_hdr(skb);
      __sum16 newsum;

      if (skb->ip_summed == CHECKSUM_PARTIAL) {
        /* Partial seed, not a complete checksum (see TCP above). */
        udp->check = ~csum_ipv6_magic(&ip6hdr->saddr, &ip6hdr->daddr,
                                      ul_len, IPPROTO_UDP, 0);
        break;
      }

      /* In IPv4 both 0x0000 and 0xffff mean "no checksum": neither
       * carries a pseudoheader sum that could be adjusted incrementally.
       * A CHECKSUM_PARTIAL seed may legitimately be 0x0000/0xffff
       * (~pseudoheader folding to 0/0xffff): those take the
       * incremental path below like any other seed. */
      if ((udp->check == 0 || udp->check == 0xffff) &&
          skb->ip_summed != CHECKSUM_PARTIAL) {
        if (zero_csum_pass && udp->check == 0) {
          /* same as before: let the zero checksum through unchanged */
          break;
        }
        /* Guard the full recomputation: ul_len comes from the untrusted
         * IPv4 total length and must not drive the checksum past the
         * skb. skb_checksum() walks the frags, so a non-linear payload
         * (now possible with NETIF_F_SG) is handled correctly instead
         * of reading past the linear head. */
        if (ul_len < sizeof(*udp) ||
            ((u8 *)udp - skb->data) + ul_len > skb->len) {
          udp->check = 0xffff;
          break;
        }
        udp->check = 0;
        newsum = csum_ipv6_magic(&ip6hdr->saddr, &ip6hdr->daddr, ul_len,
                                 ip6hdr->nexthdr,
                                 skb_checksum(skb, (u8 *)udp - skb->data,
                                              ul_len, 0));
        if (newsum == 0) newsum = 0xffff; /* RFC 8200 8.1 */
        udp->check = newsum;
        break;
      }

      newsum = csum_ipv4_unmagic(v4saddr, v4daddr, ul_len, ip6hdr->nexthdr, udp->check);
      newsum = csum_ipv6_remagic(&ip6hdr->saddr, &ip6hdr->daddr, ul_len, ip6hdr->nexthdr, newsum);
      if (newsum == 0) newsum = 0xffff; /* zero UDP checksum is illegal in IPv6 */
      udp->check = newsum;
      break;
      }
    case NEXTHDR_ICMP: {
      struct icmp6hdr *icmp6h = icmp6_hdr(skb);
      __sum16 newsum;

      if (do_atomic_frag) {
        /* unchanged behaviour: no ICMP checksum work for atomic frags */
        break;
      }
      /* IPv4 ICMP has NO pseudoheader - only add the IPv6 one. */
      newsum = csum_ipv6_remagic(&ip6hdr->saddr, &ip6hdr->daddr, ul_len, ip6hdr->nexthdr, icmp6h->icmp6_cksum);
      icmp6h->icmp6_cksum = newsum;
      break;
      }
  }
}

static int ip4_input_not_interested(nat46_instance_t *nat46, struct iphdr *iph, struct sk_buff *old_skb) {
  unsigned int header_len;
  unsigned int packet_len;

  if (old_skb->protocol != htons(ETH_P_IP)) {
    nat46debug(3, "Not an IPv4 packet");
    return 1;
  }
  if (old_skb->len < sizeof(struct iphdr)) {
    nat46debug(3, "Invalid IPv4 packet or truncated header: %d", old_skb->len);
    return 1;
  }
  header_len = iph->ihl << 2;
  packet_len = ntohs(iph->tot_len);
  if (iph->version != 4 || header_len < sizeof(struct iphdr) ||
      header_len > packet_len || packet_len > old_skb->len) {
    nat46debug(3, "Invalid IPv4 packet or truncated payload: %d", old_skb->len);
    return 1;
  }
  // FIXME: check source to be within our prefix
  return 0;
}

static int pairs_xlate_v4_to_v6_outer(nat46_instance_t *nat46, struct iphdr *hdr4, uint16_t *sport, uint16_t *dport, void *v6saddr, void *v6daddr) {
  int ipair = 0;
  nat46_xlate_rulepair_t *apair = NULL;
  int xlate_src = -1;
  int xlate_dst = -1;

  for(ipair = 0; ipair < nat46->npairs; ipair++) {
    apair = &nat46->pairs[ipair];

    if(-1 == xlate_src) {
      if(xlate_v4_to_v6(nat46, &apair->local, &hdr4->saddr, v6saddr, sport)) {
        xlate_src = ipair;
      }
    }
    if(-1 == xlate_dst) {
      if(xlate_v4_to_v6(nat46, &apair->remote, &hdr4->daddr, v6daddr, dport)) {
        xlate_dst = ipair;
      }
    }
    if( (xlate_src >= 0) && (xlate_dst >= 0) ) {
      break;
    } else {
      /* We did not match fully and there are more rules */
      if((ipair+1 < nat46->npairs) && is_last_pair_in_group(apair)) {
        xlate_src = -1;
        xlate_dst = -1;
      }
    }
  }
  nat46debug(5, "[nat46] pairs_xlate_v4_to_v6_outer result: src %d dst %d", xlate_src, xlate_dst);
  if ( (xlate_src >= 0) && (xlate_dst >= 0) ) {
    return 1;
  }

  nat46debug(1, "[nat46] Could not find a translation pair v4->v6");

  return 0;
}


int nat46_ipv4_input(struct sk_buff *old_skb) {
  nat46_instance_t *nat46;
  struct sk_buff *skb = old_skb;
  struct sk_buff *new_skb;
  /* Ownership: when set, 'skb' is our private copy and we must release it
   * on every exit. The original always stays owned by nat46_netdev_xmit(). */
  int own_skb = 0;
  struct net_device *indev = old_skb->dev;
  uint16_t sport = 0, dport = 0;

  int err = 0;
  int tclass = 0;
  int flowlabel = 0;
  int check_for_l4 = 0;
  int having_l4 = 0;
  int is_gso_tcp = 0;
  int add_frag_header = 0;
  int v4packet_l3size = 0;
  int v6packet_l3size = 0;
  int header_delta = 0;
  int l4_payload_len = 0;

  struct ipv6hdr * hdr6;
  struct iphdr * hdr4;
  struct iphdr v4hdr_saved;

  char v6saddr[16], v6daddr[16];

  rcu_read_lock();
  nat46 = nat46_get_instance_rcu(indev);
  if (!nat46)
    goto out;

  /* Shared/cloned buffers must not be rewritten in place. Work on a
   * private copy; the original stays owned by the caller. */
  if (unlikely(skb_shared(skb) || skb_cloned(skb))) {
    skb = skb_copy(skb, GFP_ATOMIC);
    if (!skb) {
      nat46debug(0, "[nat46] Could not copy v4 skb");
      goto out;
    }
    own_skb = 1;
  }
  /* NETIF_F_SG: the IPv4 header is no longer guaranteed linear by
   * validate_xmit_skb(). skb is private here (shared/cloned were
   * copied above), so pskb_may_pull() is safe. */
  if (!pskb_may_pull(skb, sizeof(struct iphdr)))
    goto out;
  hdr4 = ip_hdr(skb);

  memset(v6saddr, 1, 16);
  memset(v6daddr, 2, 16);

  if (ip4_input_not_interested(nat46, hdr4, skb)) {
    goto out;
  }
  nat46debug(1, "nat46_ipv4_input packet");
  nat46debug(5, "nat46_ipv4_input protocol: %d, len: %d, flags: %02x", hdr4->protocol, skb->len, IPCB(skb)->flags);
  v4packet_l3size = hdr4->ihl << 2;
  l4_payload_len = ntohs(hdr4->tot_len) - v4packet_l3size;
  /* Linearise the WHOLE IPv4 header (incl. options, up to 60 bytes)
   * before any later path writes the new 40/48-byte IPv6 header
   * in place (memset/fill up to v6packet_l3size) and before the
   * ICMP fixup mutates words at ihl*4. With NETIF_F_SG only the
   * first 20 bytes were guaranteed linear above; an options-carrying
   * packet with headlen == 20 (default and non-first-fragment
   * branches, which read no L4 header and therefore never pull
   * further) would otherwise take an OOB write past the linear
   * head. skb is private here; after cow/push below the linear
   * area covers v6packet_l3size on every branch (delta > 0:
   * headroom via skb_cow_head + headlen >= v4packet_l3size;
   * delta <= 0: the pulled header itself). hdr4 is refreshed
   * because the pull may reallocate the head. */
  if (!pskb_may_pull(skb, v4packet_l3size))
    goto out;
  hdr4 = ip_hdr(skb);
  if (skb_is_gso(skb)) {
    /* Passthrough requires plain unfragmented TCP (no added frag
     * header on the v6 side), the aggregate length covering the
     * whole skb, and a linear TCP header to read the ports from.
     * The aggregate always fits the v6 payload length here
     * (tot_len <= 65535, ihl >= 20), unlike the v6->v4 direction. */
    if (hdr4->protocol == IPPROTO_TCP &&
        0 == (ntohs(hdr4->frag_off) & 0x3FFF) &&
        l4_payload_len >= (int)sizeof(struct tcphdr) &&
        skb->len == ntohs(hdr4->tot_len) &&
        pskb_may_pull(skb, v4packet_l3size + (int)sizeof(struct tcphdr)) &&
        nat46_gso_tcp_eligible(skb, SKB_GSO_TCPV4)) {
      hdr4 = ip_hdr(skb);
      is_gso_tcp = 1;
      nat46debug(2, "[nat46] GSO TCPv4 passthrough: agg %d segs %u size %u",
                 l4_payload_len, skb_shinfo(skb)->gso_segs, skb_shinfo(skb)->gso_size);
    } else {
      nat46debug(2, "[nat46] GSO fallback segmentation (v4->v6)");
      if (nat46_gso_segment_fallback(skb, nat46_ipv4_input)) {
        if (own_skb) {
          own_skb = 0;
          err = 0;
        } else {
          err = -EINPROGRESS;
        }
      }
      goto out;
    }
  }
  if(0 == (ntohs(hdr4->frag_off) & 0x3FFF) ) {
    check_for_l4 = 1;
  } else if (IPPROTO_ICMP == hdr4->protocol) {
    /*
     * receive fragmented ICMP:
     * Need to reassemble it before processing.
     */
    err = try_reassembly(skb);
    if (err) {
      if (own_skb) {
        own_skb = 0;
        err = 0;
      }
      goto out;
    }
    hdr4 = ip_hdr(skb);
    v4packet_l3size = hdr4->ihl << 2;
    l4_payload_len = ntohs(hdr4->tot_len) - v4packet_l3size;
    /* Reassembly may have swapped in a fresh (non-linear) skb:
     * re-apply the whole-header linearisation before any write. */
    if (!pskb_may_pull(skb, v4packet_l3size))
      goto out;
    hdr4 = ip_hdr(skb);
    check_for_l4 = 1;
  } else {
    add_frag_header = 1;
    if (0 == (ntohs(hdr4->frag_off) & 0x1FFF)) {
      check_for_l4 = 1;
    }
  }

  if (check_for_l4) {
    switch(hdr4->protocol) {
      case IPPROTO_TCP: {
	struct tcphdr *th;
	if (l4_payload_len < (int)sizeof(*th) ||
	    skb->len < v4packet_l3size + (int)sizeof(*th)) {
	  nat46debug(0, "[nat46] Len short for v4 TCP header");
	  goto out;
	}
	if (!pskb_may_pull(skb, v4packet_l3size + (int)sizeof(*th)))
	  goto out;
	hdr4 = ip_hdr(skb);
	th = tcp_hdr(skb);
	sport = th->source;
	dport = th->dest;
	having_l4 = 1;
	break;
	}
      case IPPROTO_UDP: {
	struct udphdr *udp;
	if (l4_payload_len < (int)sizeof(*udp) ||
	    skb->len < v4packet_l3size + (int)sizeof(*udp)) {
	  nat46debug(0, "[nat46] Len short for v4 UDP header");
	  goto out;
	}
	if (!pskb_may_pull(skb, v4packet_l3size + (int)sizeof(*udp)))
	  goto out;
	hdr4 = ip_hdr(skb);
	udp = udp_hdr(skb);
	sport = udp->source;
	dport = udp->dest;
	having_l4 = 1;
	break;
	}
      case IPPROTO_ICMP: {
	struct icmphdr *icmph;
	u16 old_icmp_words[4];
	int i;

	if (l4_payload_len < (int)sizeof(*icmph) ||
	    skb->len < v4packet_l3size + (int)sizeof(*icmph)) {
	  nat46debug(0, "[nat46] Len short for ICMPv4 header");
	  goto out;
	}
	if (!pskb_may_pull(skb, v4packet_l3size + (int)sizeof(*icmph)))
	  goto out;
	hdr4 = ip_hdr(skb);
	icmph = (struct icmphdr *)(((u8 *)hdr4) + v4packet_l3size);

	/* nat46_fixup_icmp() edits the ICMP header in place but leaves the
	 * checksum alone. Snapshot every word it can touch (type/code,
	 * pointer, MTU) and fold the delta into the checksum now, so the
	 * pseudoheader swap in ip6_update_csum() starts from a consistent
	 * checksum (the embedded packet is NOT rewritten in this
	 * direction; the snapshot/fold covers every word the fixup can
	 * touch, including the upstream ICMPv6 parameter-pointer writes).
	 * Word 1 is the checksum itself and is skipped. */
	old_icmp_words[0] = ((u16 *)icmph)[0];
	old_icmp_words[1] = ((u16 *)icmph)[1];
	old_icmp_words[2] = ((u16 *)icmph)[2];
	old_icmp_words[3] = ((u16 *)icmph)[3];

	sport = dport = nat46_fixup_icmp(nat46, hdr4, skb);

	for (i = 0; i < 4; i++) {
	  if (i == 1)
	    continue;
	  icmph->checksum = csum16_upd(icmph->checksum, old_icmp_words[i], ((u16 *)icmph)[i]);
	}
	having_l4 = 1;
	break;
	}
      default:
	break;
    }
  } else {
    if (IPPROTO_ICMP == hdr4->protocol) {
      /* should not happen, we reassemble at beginning */
      goto out;
    }
    dport = 0;
    sport = 0;
    having_l4 = 1;
  }

  if(!pairs_xlate_v4_to_v6_outer(nat46, hdr4, having_l4 ? &sport : NULL, having_l4 ? &dport : NULL, v6saddr, v6daddr)) {
    nat46debug(0, "[nat46] Could not translate v4->v6");
    goto out;
  }

  v6packet_l3size = IPV6HDRSIZE + (add_frag_header ? 8 : 0);
  header_delta = v6packet_l3size - v4packet_l3size;

  /* Fast path: no memcpy of the packet body. skb_cow_head() only runs
   * when the existing headroom is too small; it may reallocate the
   * buffer, so refresh hdr4 afterwards. */
  if (header_delta > 0 && skb_headroom(skb) < header_delta) {
    if (skb_cow_head(skb, header_delta)) {
      nat46debug(0, "[nat46] Could not make headroom for v6 header");
      if (is_gso_tcp) {
        /* Nothing has been mutated yet (only ports were read), and
         * the copy fallback below is not built for superpackets:
         * segment the untouched skb and translate per segment. */
        if (nat46_gso_segment_fallback(skb, nat46_ipv4_input)) {
          if (own_skb) {
            own_skb = 0;
            err = 0;
          } else {
            err = -EINPROGRESS;
          }
        }
        goto out;
      }
      goto use_copy;
    }
    hdr4 = ip_hdr(skb);
  }
  /* The new IPv6 header overwrites the old IPv4 header in place, so keep
   * a snapshot of every field still needed below. */
  v4hdr_saved = *hdr4;

  memset(IP6CB(skb), 0, sizeof(struct inet6_skb_parm));
#if LINUX_VERSION_CODE < KERNEL_VERSION(5,4,0)
  nf_reset(skb);
#else
  nf_reset_ct(skb);
#endif

  if (header_delta > 0)
    skb_push(skb, header_delta);
  else if (header_delta < 0)
    skb_pull(skb, -header_delta);
  skb_reset_network_header(skb);
  skb_set_transport_header(skb, v6packet_l3size);

  hdr6 = ipv6_hdr(skb);
  memset(hdr6, 0, v6packet_l3size);

  /* build IPv6 header from the saved IPv4 fields (upstream 1aca482:
   * ip_tos_ignore now covers the DS field in both directions) */
  tclass = ip_tos_ignore ? 0 : ipv4_get_dsfield(&v4hdr_saved);
  *(__be32 *)hdr6 = htonl(0x60000000 | (tclass << 20)) | flowlabel;
  hdr6->payload_len = htons(l4_payload_len + (add_frag_header?8:0));
  hdr6->nexthdr = v4hdr_saved.protocol;
  hdr6->hop_limit = v4hdr_saved.ttl;
  memcpy(&hdr6->saddr, v6saddr, 16);
  memcpy(&hdr6->daddr, v6daddr, 16);

  skb->protocol = htons(ETH_P_IPV6);

  if (add_frag_header) {
    struct frag_hdr *fh = (struct frag_hdr*)(hdr6 + 1);
    fh->frag_off = htons(((ntohs(v4hdr_saved.frag_off) >> 13) & 7) + ((ntohs(v4hdr_saved.frag_off) & 0x1FFF) << 3));
    fh->nexthdr = v4hdr_saved.protocol;
    fh->identification = htonl(ntohs(v4hdr_saved.id));
  }
  /* Non-first fragments carry no L4 header: nothing to translate there.
   * GSO passthrough: the aggregate seed is installed below instead. */
  if (check_for_l4 && !is_gso_tcp)
    ip6_update_csum(skb, hdr6, add_frag_header, v4hdr_saved.saddr, v4hdr_saved.daddr);

  hdr6->nexthdr = add_frag_header ? NEXTHDR_FRAGMENT : v4hdr_saved.protocol;

  if (is_gso_tcp) {
    struct tcphdr *th = tcp_hdr(skb);
    /* One translation for the whole superpacket: convert the GSO
     * family (ECN bit preserved, eligibility allowed nothing else),
     * leave gso_size/gso_segs untouched (L4 sizes do not change),
     * and install the IPv6 aggregate-length partial seed. */
    skb_shinfo(skb)->gso_type =
      (skb_shinfo(skb)->gso_type & SKB_GSO_TCP_ECN) | SKB_GSO_TCPV6;
    th->check = ~csum_ipv6_magic(&hdr6->saddr, &hdr6->daddr,
                                 ntohs(hdr6->payload_len), IPPROTO_TCP, 0);
    skb->ip_summed = CHECKSUM_PARTIAL;
    skb->csum_start = skb_transport_header(skb) - skb->head;
    skb->csum_offset = offsetof(struct tcphdr, check);
  }

  /* GSO stamp above (if any) already replaced ip_summed; otherwise
   * a CHECKSUM_COMPLETE skb->csum still refers to the IPv4 layout
   * (and csum_start shifted by header_delta): drop it. */
  nat46_drop_stale_complete_csum(skb);

  nat46debug(5, "about to send v6 packet, flags: %02x",  IP6CB(skb)->flags);
  nat46_netdev_count_xmit(skb, indev);
  netif_rx(skb);
  err = own_skb ? 0 : -EINPROGRESS;
  own_skb = 0;
  goto out;

use_copy:
  /* Fallback: copy and expand the header, with a checked expansion.
   * The snapshot is taken here too: the goto above skips the fast-path
   * snapshot, and a failed skb_cow_head() left hdr4 unchanged. */
  v4hdr_saved = *hdr4;
  new_skb = skb_copy(skb, GFP_ATOMIC);
  if (!new_skb) {
    nat46debug(0, "[nat46] Could not copy v4 skb");
    goto out;
  }

  memset(IP6CB(new_skb), 0, sizeof(struct inet6_skb_parm));
#if LINUX_VERSION_CODE < KERNEL_VERSION(5,4,0)
  nf_reset(new_skb);
#else
  nf_reset_ct(new_skb);
#endif

  v6packet_l3size = IPV6HDRSIZE + (add_frag_header ? 8 : 0);
  header_delta = v6packet_l3size - v4packet_l3size;
  if (header_delta > 0) {
    if (pskb_expand_head(new_skb, header_delta, 0, GFP_ATOMIC)) {
      nat46debug(0, "[nat46] Could not expand v4 skb for IPv6 header");
      dev_kfree_skb_any(new_skb);
      goto out;
    }
    skb_push(new_skb, header_delta);
  } else if (header_delta < 0) {
    skb_pull(new_skb, -header_delta);
  }

  skb_reset_network_header(new_skb);
  skb_set_transport_header(new_skb, v6packet_l3size);

  hdr6 = ipv6_hdr(new_skb);
  memset(hdr6, 0, v6packet_l3size);

  /* build IPv6 header (upstream 1aca482: ip_tos_ignore now covers the
   * DS field in both directions; <net/dsfield.h> is included above) */
  tclass = ip_tos_ignore ? 0 : ipv4_get_dsfield(&v4hdr_saved); /* traffic class */
  *(__be32 *)hdr6 = htonl(0x60000000 | (tclass << 20)) | flowlabel;
  hdr6->payload_len = htons(l4_payload_len + (add_frag_header?8:0));
  hdr6->nexthdr = v4hdr_saved.protocol;
  hdr6->hop_limit = v4hdr_saved.ttl;
  memcpy(&hdr6->saddr, v6saddr, 16);
  memcpy(&hdr6->daddr, v6daddr, 16);
  new_skb->protocol = htons(ETH_P_IPV6);

  if (add_frag_header) {
    struct frag_hdr *fh = (struct frag_hdr*)(hdr6 + 1);
    fh->frag_off = htons(((ntohs(v4hdr_saved.frag_off) >> 13) & 7) + ((ntohs(v4hdr_saved.frag_off) & 0x1FFF) << 3));
    fh->nexthdr = v4hdr_saved.protocol;
    fh->identification = htonl(ntohs(v4hdr_saved.id));
  }
  if (check_for_l4)
    ip6_update_csum(new_skb, hdr6, add_frag_header, v4hdr_saved.saddr, v4hdr_saved.daddr);

  hdr6->nexthdr = add_frag_header ? NEXTHDR_FRAGMENT : v4hdr_saved.protocol;

  nat46_drop_stale_complete_csum(new_skb);

  nat46debug(5, "about to send v6 packet, flags: %02x",  IP6CB(new_skb)->flags);
  nat46_netdev_count_xmit(new_skb, indev);
  netif_rx(new_skb);
  /* new_skb is consumed; 'skb' (our copy, if any) is no longer needed. */
  err = 0;

out:
  if (own_skb)
    dev_kfree_skb_any(skb);
  if (own_skb)
    err = 0; /* xmit still owns the original skb */
  rcu_read_unlock();
  return err;
}
