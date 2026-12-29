/* SPDX-License-Identifier: MIT */
/* UTF-8 names on the command line and in DNS record fields. */
#ifndef BASHOS_DIG_IDN_H
#define BASHOS_DIG_IDN_H

#include <langinfo.h>
#include <wchar.h>
#include <wctype.h>
#include "dns-label.h"

/* Only change a label containing non-ASCII characters. Leave DNS escapes
   to the name reader, including decimal escapes for arbitrary octets. */
BOS_SHARED int
dn_idn_read (const char *s, uint8_t *wire, int *absolute, const char **why, int convert)
{
    const char *p = s;
    while (*p && (unsigned char) *p < 128)
        p++;
    if (!convert || !*p || strcasecmp (nl_langinfo (CODESET), "UTF-8"))
        return dn_name_read (s, wire, absolute, why);

    struct dn_text t = { 0 };
    for (p = s; *p;) {
        const char *first = p;
        int high = 0, escaped = 0;
        while (*p && *p != '.') {
            if (*p == '\\' && p[1]) {
                escaped = 1;
                p++;
            }
            high |= (unsigned char) *p++ >= 128;
        }
        if (high && !escaped) {
            char lower[256], label[256];
            mbstate_t in = { 0 }, out = { 0 };
            size_t n = 0;
            for (const char *q = first; q < p;) {
                wchar_t c;
                size_t used = mbrtowc (&c, q, (size_t) (p - q), &in);
                if (used > (size_t) (p - q) || !used)
                    goto invalid;
                q += used;
                if (n + MB_CUR_MAX > sizeof lower)
                    goto invalid;
                used = wcrtomb (lower + n, towlower (c), &out);
                if (used == (size_t) -1)
                    goto invalid;
                n += used;
            }
            int len = bos_dns_label (lower, n, label, sizeof label);
            if (len < 0 || len > DN_LABEL)
                goto invalid;
            dn_put (&t, label, (size_t) len);
        } else
            dn_put (&t, first, (size_t) (p - first));
        if (*p)
            dn_put (&t, p++, 1);
    }
    int size = dn_name_read (t.s, wire, absolute, why);
    free (t.s);
    return size;
invalid:
    free (t.s);
    *why = "invalid IDN";
    return 0;
}

/* RFC 3492 decoding. Keep the original label on bad digits, overflow or
   unsafe terminal characters. A DNS label bounds both work and storage. */
static int
dn_idn_label (struct dn_text *t, const uint8_t *p, int length)
{
    if (length <= 4 || strncasecmp ((const char *) p, "xn--", 4))
        return 0;
    const uint8_t *end = p + length, *basic = NULL;
    wchar_t chars[DN_LABEL];
    unsigned count = 0, code = 128, pos = 0, bias = 72;
    p += 4;
    for (const uint8_t *q = p; q < end; q++)
        if (*q == '-')
            basic = q;
    if (basic) {
        if (basic == p || basic + 1 == end)
            return 0;
        while (p < basic) {
            if (!isalnum (*p) && *p != '-' && *p != '_')
                return 0;
            chars[count++] = *p++;
        }
        p++;
    }
    while (p < end) {
        unsigned old = pos, weight = 1;
        for (unsigned k = 36;; k += 36) {
            if (p == end)
                return 0;
            int c = tolower (*p++);
            unsigned digit = c >= 'a' && c <= 'z' ? c - 'a' : isdigit (c) ? c - '0' + 26 : 36;
            unsigned limit = k <= bias ? 1 : k >= bias + 26 ? 26 : k - bias;
            if (digit == 36 || digit > (UINT_MAX - pos) / weight)
                return 0;
            pos += digit * weight;
            if (digit < limit)
                break;
            if (weight > UINT_MAX / (36 - limit))
                return 0;
            weight *= 36 - limit;
        }
        unsigned delta = (pos - old) / (old ? 2 : 700);
        delta += delta / (count + 1);
        for (bias = 0; delta > 455; delta /= 35)
            bias += 36;
        bias += 36 * delta / (delta + 38);
        if (pos / (count + 1) > 0x10ffff - code)
            return 0;
        code += pos / (count + 1);
        pos %= count + 1;
        if (!iswgraph (code) || (code >= 0x200b && code <= 0x200f) ||
            (code >= 0x202a && code <= 0x202e) || (code >= 0x2060 && code <= 0x206f))
            return 0;
        memmove (chars + pos + 1, chars + pos, (count - pos) * sizeof *chars);
        chars[pos++] = (wchar_t) code;
        count++;
    }
    char buf[DN_LABEL * 4];
    size_t used = 0;
    mbstate_t state = { 0 };
    for (unsigned i = 0; i < count; i++) {
        char one[MB_LEN_MAX];
        size_t n = wcrtomb (one, chars[i], &state);
        if (n > sizeof buf - used)
            return 0;
        memcpy (buf + used, one, n);
        used += n;
    }
    dn_put (t, buf, used);
    return 1;
}

#endif
