/* SPDX-License-Identifier: MIT */
/* Reading ordinary labels and compression pointers, without allocating. */
#ifndef BASHOS_DNS_WIRE_H
#define BASHOS_DNS_WIRE_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define DN_LABEL 63                     /* ordinary label payload */
#define DN_NAME 255                     /* the longest name on the wire */

static const char dn_short[] = "unexpected end of input", dn_form[] = "FORMERR";

enum bos_dns_name_mode {
    BOS_DNS_LITERAL,                    /* uncompressed wire name */
    BOS_DNS_EXPAND,                     /* expand backwards pointers to wire */
    BOS_DNS_DOTTED                      /* dns: raw labels, bounded pointer count */
};

/* LIMIT is the caller's end of input, including when following pointers.
   AT advances over the original labels and at most the first pointer.
   The wire readers keep that progress on error. The dotted reader passes a
   local offset and can skip the copy with OUT == NULL, with the same bounds. */
static inline const char *
bos_dns_unpack (const uint8_t *msg, size_t limit, size_t *at, uint8_t *out,
                size_t room, enum bos_dns_name_mode mode, int hops)
{
    size_t p = *at, before = p, n = 0;
    int jumped = 0;
    for (;;) {
        if (p >= limit)
            return dn_short;
        unsigned c = msg[p++];
        if (c >= 192) {
            if (p >= limit)
                return dn_short;
            if (mode == BOS_DNS_LITERAL)
                return "disallowed (by application policy)";
            size_t to = (size_t) (c & 63) << 8 | msg[p++];
            if (!jumped)
                *at = p;
            jumped = 1;
            if (mode == BOS_DNS_DOTTED ? hops-- <= 0 : to >= before)
                return "bad compression pointer";
            p = before = to;
            continue;
        }
        if (c > DN_LABEL)
            return "bad label type";
        if (mode == BOS_DNS_DOTTED) {
            /* dns reserves a separator and a NUL even for the first label. */
            if (!room || (c && n + c + 1 >= room))
                return dn_form;
        } else if (n + c + 1 > room)
            return dn_form;
        if (c > limit - p)
            return dn_short;
        if (!jumped)
            *at = p + c;
        if (!c) {
            if (out)
                out[n] = 0;
            return NULL;
        }
        if (mode != BOS_DNS_DOTTED)
            out[n++] = (uint8_t) c;
        else if (n) {
            if (out)
                out[n] = '.';
            n++;
        }
        if (out)
            memcpy (out + n, msg + p, c);
        n += c;
        p += c;
    }
}

#endif
