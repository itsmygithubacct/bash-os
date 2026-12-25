/* SPDX-License-Identifier: MIT */
/* Give the parsers random and damaged messages; the sanitizers judge. */
#include "bos-nl.h"
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
static unsigned long seen;
static void walk (struct nlattr *a, int len, int depth) {
  struct nlattr *tb[17], *p; int left; struct nla_policy pol[17] = { [1] = { .type = NLA_U32 }, [2] = { .type = NLA_NUL_STRING }, [3] = { .type = NLA_U8, .maxlen = 9 } };
  nla_for_each_attr (p, a, len, left) { unsigned char out[8]; seen += nla_memcpy (out, p, 8); seen += nla_get_u64 (p); if (depth < 6) walk (nla_data (p), nla_len (p), depth + 1); }
  if (nla_parse (tb, 16, a, len, pol) == 0) { if (tb[2]) seen += strlen (nla_get_string (tb[2])); if (tb[3]) seen += !nla_strcmp (tb[3], "abc"); }
  seen += nla_find (a, len, 5) != NULL; }
int main (void) { time_t end = time (NULL) + 20; unsigned long n = 0; srandom (7);
  while (time (NULL) < end) for (int k = 0; k < 2000; k++, n++) {
    size_t room = NLMSG_HDRLEN + random () % 300; struct nl_msg *m = nlmsg_alloc_size (room); struct nlattr *st[8]; int d = 0;
    void *g = genlmsg_put (m, 0, 1, 30, 0, 0, 1, 1);
    for (int i = random () % 12; i > 0; i--) { char b[64] = "abc"; int w = random () % 4, t = random () % 20;
      if (w == 0 && d < 8) { if ((st[d] = nla_nest_start (m, t))) d++; } else if (w == 1 && d) { d--; random () % 5 ? (void) nla_nest_end (m, st[d]) : nla_nest_cancel (m, st[d]); } else if (nla_put (m, t, random () % 64, b) < 0) seen++; }
    while (d) nla_nest_end (m, st[--d]);
    struct nlmsghdr *h = nlmsg_hdr (m); if (h->nlmsg_len > room) { printf ("too long\n"); return 1; }
    char *copy = malloc (h->nlmsg_len); memcpy (copy, h, h->nlmsg_len); int len = h->nlmsg_len;
    for (int i = random () % 6; i > 0; i--) if (len > NLMSG_HDRLEN) copy[NLMSG_HDRLEN + random () % (len - NLMSG_HDRLEN)] = random ();
    struct nlmsghdr *c = (struct nlmsghdr *) copy; if (g) { struct genlmsghdr *gh = nlmsg_data (c); walk (genlmsg_attrdata (gh, 0), genlmsg_attrlen (gh, 0), 0); }
    struct nlattr *tb[9]; nlmsg_parse (c, GENL_HDRLEN, tb, 8, NULL); nlmsg_find_attr (c, 40, 3); free (copy); nlmsg_free (m); }
  printf ("PASS %lu damaged messages (%lu)\n", n, seen); return 0; }
