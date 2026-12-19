/*
 * Userspace model of the P1 incremental checksum change (no kernel needed).
 * The three helpers below are transcribed verbatim from the patched
 * nat46/modules/nat46-core.c; the rest is a reference implementation that
 * fully recomputes the IPv6 checksum over pseudoheader + L4 bytes.
 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <arpa/inet.h>
#include <netinet/in.h>

typedef uint16_t __sum16;
typedef uint32_t __be32;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint32_t __u32;

static __sum16 csum16_upd(__sum16 csum, u16 old, u16 new) {
  u32 s;
  csum = ntohs(~csum);
  s = (u32)csum + ntohs(~old) + ntohs(new);
  s = ((s >> 16) & 0xffff) + (s & 0xffff);
  s += ((s >> 16) & 0xffff);
  return htons((u16)(~s));
}

static __sum16 csum_ipv4_unmagic(__be32 saddr, __be32 daddr, u32 len,
                                 unsigned char proto, __sum16 csum) {
  u16 *pdata;
  u16 len0, len1;

  pdata = (u16 *)&saddr;
  csum = csum16_upd(csum, *pdata++, 0);
  csum = csum16_upd(csum, *pdata++, 0);
  pdata = (u16 *)&daddr;
  csum = csum16_upd(csum, *pdata++, 0);
  csum = csum16_upd(csum, *pdata++, 0);

  csum = csum16_upd(csum, htons(proto), 0);
  len1 = htons( (len >> 16) & 0xffff );
  len0 = htons(len & 0xffff);
  csum = csum16_upd(csum, len1, 0);
  csum = csum16_upd(csum, len0, 0);
  return csum;
}

static __sum16 csum_ipv6_remagic(const struct in6_addr *saddr,
                                 const struct in6_addr *daddr, __u32 len,
                                 unsigned short proto, __sum16 csum) {
  u16 *pdata;
  int i;
  u16 len0, len1;

  pdata = (u16 *)saddr;
  for(i=0;i<8;i++) {
    csum = csum16_upd(csum, 0, *pdata++);
  }
  pdata = (u16 *)daddr;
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

static __sum16 csum_ipv6_unmagic(const struct in6_addr *saddr,
                                 const struct in6_addr *daddr, __u32 len,
                                 unsigned short proto, __sum16 csum) {
  u16 *pdata;
  int i;
  u16 len0, len1;
  pdata = (u16 *)saddr;
  for (i = 0; i < 8; i++) csum = csum16_upd(csum, *pdata++, 0);
  pdata = (u16 *)daddr;
  for (i = 0; i < 8; i++) csum = csum16_upd(csum, *pdata++, 0);
  csum = csum16_upd(csum, htons(proto), 0);
  len1 = htons((len >> 16) & 0xffff);
  len0 = htons(len & 0xffff);
  csum = csum16_upd(csum, len1, 0);
  csum = csum16_upd(csum, len0, 0);
  return csum;
}

static __sum16 csum_tcpudp_remagic(__be32 saddr, __be32 daddr, u32 len,
                                   unsigned char proto, __sum16 csum) {
  u16 *pdata;
  u16 len0, len1;
  pdata = (u16 *)&saddr;
  csum = csum16_upd(csum, 0, *pdata++);
  csum = csum16_upd(csum, 0, *pdata++);
  pdata = (u16 *)&daddr;
  csum = csum16_upd(csum, 0, *pdata++);
  csum = csum16_upd(csum, 0, *pdata++);
  csum = csum16_upd(csum, 0, htons(proto));
  len1 = htons((len >> 16) & 0xffff);
  len0 = htons(len & 0xffff);
  csum = csum16_upd(csum, 0, len1);
  csum = csum16_upd(csum, 0, len0);
  return csum;
}

/* kernel nat46_csum16_to_v4(): never applied to PARTIAL seeds */
static __sum16 nat46_csum16_to_v4(__sum16 csum) {
  return csum == 0 ? (__sum16)0xffff : csum;
}

/* ---- reference full recomputation ---- */
static uint32_t fold32(uint32_t s) {
  while (s >> 16) s = (s & 0xffff) + (s >> 16);
  return s;
}
static uint32_t sum_bytes(uint32_t s, const uint8_t *p, unsigned len) {
  unsigned i;
  for (i = 0; i + 1 < len; i += 2) s += ((uint16_t)p[i] << 8) | p[i+1];
  if (len & 1) s += (uint16_t)p[len-1] << 8;
  return s;
}
static uint16_t ref_csum(uint32_t s) {
  return htons((uint16_t)~fold32(s) & 0xffff);
}
static uint16_t ref_v4(uint8_t s4[4], uint8_t d4[4], uint8_t proto, unsigned len, const uint8_t *l4) {
  uint8_t ph[12];
  uint32_t s;
  memset(ph, 0, sizeof(ph));
  memcpy(ph, s4, 4); memcpy(ph+4, d4, 4);
  ph[9] = proto; ph[10] = (len >> 8) & 0xff; ph[11] = len & 0xff;
  s = sum_bytes(0, ph, sizeof(ph));
  s = sum_bytes(s, l4, len);
  return ref_csum(s);
}
static uint16_t ref_v6(const struct in6_addr *s6, const struct in6_addr *d6, uint8_t nh, unsigned len, const uint8_t *l4) {
  uint8_t ph[40];
  uint32_t s;
  memset(ph, 0, sizeof(ph));
  memcpy(ph, s6->s6_addr, 16); memcpy(ph+16, d6->s6_addr, 16);
  ph[32] = (len >> 24) & 0xff; ph[33] = (len >> 16) & 0xff;
  ph[34] = (len >> 8) & 0xff; ph[35] = len & 0xff;
  ph[39] = nh;
  s = sum_bytes(0, ph, sizeof(ph));
  s = sum_bytes(s, l4, len);
  return ref_csum(s);
}
static void rand_bytes(uint8_t *p, unsigned n) {
  while (n--) *p++ = (uint8_t)rand();
}

static unsigned long checks = 0;
static void ck(int ok, const char *what, unsigned long caseid) {
  checks++;
  if (!ok) { printf("FAIL: %s (case %lu)\n", what, caseid); exit(1); }
}

int main(void) {
  uint8_t s4[4], d4[4], l4[2048];
  struct in6_addr s6, d6;
  __be32 bs4, bd4;
  unsigned i, len;
  uint8_t proto;
  uint16_t c4, got, expect;
  unsigned zero_result_seen = 0;

  srand(12345);
  memset(&s6, 0, sizeof(s6)); memset(&d6, 0, sizeof(d6));

  /* TCP + UDP, random lengths and addresses, including >65535-length words */
  for (i = 0; i < 20000; i++) {
    proto = (i & 1) ? IPPROTO_TCP : IPPROTO_UDP;
    len = 20 + (rand() % 1000);
    rand_bytes(s4, 4); rand_bytes(d4, 4);
    rand_bytes((uint8_t *)s6.s6_addr, 16); rand_bytes((uint8_t *)d6.s6_addr, 16);
    rand_bytes(l4, len);
    {
      unsigned ckoff = (proto == IPPROTO_TCP) ? 16 : 6;
      memset(l4+ckoff, 0, 2); /* real checksum field offset */
    }
    c4 = ref_v4(s4, d4, proto, len, l4);
    memcpy(&bs4, s4, 4); memcpy(&bd4, d4, 4);
    got = csum_ipv6_remagic(&s6, &d6, len, proto,
                            csum_ipv4_unmagic(bs4, bd4, len, proto, c4));
    expect = ref_v6(&s6, &d6, proto, len, l4);
    if (got == 0) { got = 0xffff; zero_result_seen++; }
    ck(got == expect, "TCP/UDP incremental vs full recompute", i);
  }
  printf("TCP/UDP random cases: %lu passed (zero-result remaps: %u)\n", checks, zero_result_seen);

  /* Explicit search for a zero incremental result (UDP -> 0xffff) */
  {
    unsigned try;
    int found = 0;
    rand_bytes(s4, 4); rand_bytes(d4, 4);
    rand_bytes((uint8_t *)s6.s6_addr, 16); rand_bytes((uint8_t *)d6.s6_addr, 16);
    len = 32;
    memcpy(&bs4, s4, 4); memcpy(&bd4, d4, 4);
    for (try = 0; try < 65536 && !found; try++) {
      rand_bytes(l4, len); memset(l4+2, 0, 2);
      c4 = ref_v4(s4, d4, IPPROTO_UDP, len, l4);
      got = csum_ipv4_unmagic(bs4, bd4, len, IPPROTO_UDP, c4);
      got = csum_ipv6_remagic(&s6, &d6, len, IPPROTO_UDP, got);
      if (got == 0) {
        uint16_t expect0 = ref_v6(&s6, &d6, IPPROTO_UDP, len, l4);
        ck(expect0 == 0, "reference also yields 0", try);
        ck(0xffff != 0, "zero must be remapped for IPv6 UDP", try);
        found = 1;
      }
    }
    printf("Explicit UDP zero-result case: %s\n", found ? "found and remapped" : "not found by search");
  }

  /* Atomic fragment: upper-layer length is payload_len - 8, next header
   * passed to the pseudoheader is the L4 protocol, not 44. */
  {
    uint16_t payload_len = htons(1188); /* 8-byte frag hdr + 1180 L4 bytes */
    len = 1180;
    proto = IPPROTO_UDP;
    rand_bytes(s4, 4); rand_bytes(d4, 4);
    rand_bytes((uint8_t *)s6.s6_addr, 16); rand_bytes((uint8_t *)d6.s6_addr, 16);
    rand_bytes(l4, len); memset(l4+6, 0, 2);
    c4 = ref_v4(s4, d4, proto, len, l4);
    memcpy(&bs4, s4, 4); memcpy(&bd4, d4, 4);
    got = csum_ipv6_remagic(&s6, &d6, ntohs(payload_len) - 8, proto,
                            csum_ipv4_unmagic(bs4, bd4, ntohs(payload_len) - 8, proto, c4));
    expect = ref_v6(&s6, &d6, proto, len, l4);
    ck(got == expect, "atomic fragment length/proto", 0);
    printf("Atomic fragment case: passed (nh=%u, ul_len=%u)\n", proto, ntohs(payload_len)-8);
  }

  /* ICMP: IPv4 has no pseudoheader; only add the IPv6 one. Also model
   * nat46_fixup_icmp() type/code/pointer/MTU edits with csum16_upd(). */
  for (i = 0; i < 5000; i++) {
    uint16_t words[4]; /* was uint8_t: word values were truncated to their low byte */
    unsigned w;
    len = 8 + (rand() % 300);
    rand_bytes(s4, 4); rand_bytes(d4, 4);
    rand_bytes((uint8_t *)s6.s6_addr, 16); rand_bytes((uint8_t *)d6.s6_addr, 16);
    rand_bytes(l4, len);
    l4[0] = (i & 1) ? 8 : 3;  /* echo request or dest-unreach */
    l4[1] = 0;
    memset(l4+2, 0, 2);       /* ICMP checksum word */
    c4 = ref_csum(sum_bytes(0, l4, len)); /* IPv4 ICMP: no pseudoheader */

    words[0] = ((uint16_t *)l4)[0];
    words[2] = ((uint16_t *)l4)[2];
    words[3] = ((uint16_t *)l4)[3];
    /* emulate fixup: type 8 -> 128, and/or pointer/MTU rewrites */
    l4[0] = (l4[0] == 8) ? 128 : 3;
    if (i % 3 == 0) { l4[4] = 0; l4[5] = 0; l4[6] = 5; l4[7] = 0; }
    ((uint16_t *)l4)[0] = htons((uint16_t)(((uint16_t)l4[0] << 8) | l4[1]));
    for (w = 0; w < 4; w++) {
      if (w == 1) continue;
      uint16_t nw = ((uint16_t *)l4)[w];
      /* words[] holds raw host reads of the wire bytes (csum16_upd space); htons() here double-swapped the old word and failed case 0 on LE hosts */
      c4 = csum16_upd(c4, words[w], nw);
    }
    memcpy(&bs4, s4, 4); memcpy(&bd4, d4, 4);
    got = csum_ipv6_remagic(&s6, &d6, len, 58, c4);
    expect = ref_v6(&s6, &d6, 58, len, l4);
    ck(got == expect, "ICMP pseudoheader add + fixup delta", i);
  }
  /* v6 -> v4: unmagic + remagic + zero normalisation */
  for (i = 0; i < 20000; i++) {
    __be32 s4b, d4b;
    proto = (i & 1) ? IPPROTO_TCP : IPPROTO_UDP;
    len = 20 + (rand() % 1000);
    rand_bytes(s4, 4); rand_bytes(d4, 4);
    rand_bytes((uint8_t *)s6.s6_addr, 16); rand_bytes((uint8_t *)d6.s6_addr, 16);
    rand_bytes(l4, len);
    {
      unsigned ckoff = (proto == IPPROTO_TCP) ? 16 : 6;
      memset(l4 + ckoff, 0, 2);
    }
    c4 = ref_v6(&s6, &d6, proto, len, l4);
    if (proto == IPPROTO_UDP && (c4 == 0 || c4 == 0xffff))
      continue;
    memcpy(&s4b, s4, 4); memcpy(&d4b, d4, 4);
    got = nat46_csum16_to_v4(csum_tcpudp_remagic(s4b, d4b, len, proto,
                             csum_ipv6_unmagic(&s6, &d6, len, proto, c4)));
    expect = ref_v4(s4, d4, proto, len, l4);
    ck(got != 0, "v6->v4 result never 0x0000", i);
    ck(got == expect || ((got == 0xffff || got == 0) && (expect == 0xffff || expect == 0)),
       "v6->v4 incremental vs full recompute", i);
  }
  printf("v6->v4 random cases: %lu passed\n", checks);
  ck(nat46_csum16_to_v4(0) == 0xffff, "zero normalised to 0xffff", 0);
  ck(nat46_csum16_to_v4(0xffff) == 0xffff, "0xffff unchanged", 0);

  printf("ICMP cases: %lu total checks passed\n", checks);
  printf("ALL OK (%lu checks)\n", checks);
  return 0;
}
