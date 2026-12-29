/* SPDX-License-Identifier: MIT AND ISC AND BSD-3-Clause */
/* Port lookup and argument splitting adapted from OpenSSH 10.0p1 misc.c,
   scaled numbers from OpenSSH 10.0p1 openbsd-compat/fmt_scaled.c. */
/*
 * Copyright (c) 2000 Markus Friedl.  All rights reserved.
 * Copyright (c) 2005-2020 Damien Miller.  All rights reserved.
 * Copyright (c) 2004 Henning Brauer <henning@openbsd.org>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */
/*
 * Copyright (c) 2001, 2002, 2003 Ian F. Darwin.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. The name of the author may not be used to endorse or promote products
 *    derived from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#ifndef BASHOS_SSH_OPTIONS_H
#define BASHOS_SSH_OPTIONS_H

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <netdb.h>
#include <stdlib.h>
#include <string.h>

static int
ssh_option_port (const char *text)
{
    char *end;
    long port = strtol (text, &end, 10);
    if (end != text && !*end)
        return port > 0 && port <= 65535 ? (int) port : 0;
    struct servent *service = getservbyname (text, "tcp");
    return service ? ntohs (service->s_port) : 0;
}

/* A decimal number with an optional binary unit. Check before multiplying,
   including the addition of the fractional part at the upper limit. */
static inline int
ssh_scaled (const char *text, long long *result)
{
    static const char units[] = "BKMGTPE";
    const char *p = text;
    long long whole = 0, fraction = 0, factor = 1;
    int digits = 0, decimals = -1;
    while (isspace ((unsigned char) *p))
        p++;
    int negative = *p == '-';
    if (negative || *p == '+')
        p++;
    for (; *p == '.' || isdigit ((unsigned char) *p); p++) {
        if (*p == '.') {
            if (decimals >= 0)
                return EINVAL;
            decimals = 0;
            continue;
        }
        if (decimals >= 19)
            continue;
        long long *part = decimals < 0 ? &whole : &fraction;
        if (decimals < 0) {
            if (++digits > 20)
                return ERANGE;
        } else
            decimals++;
        if (*part > (LLONG_MAX - (*p - '0')) / 10)
            return ERANGE;
        *part = *part * 10 + (*p - '0');
    }
    if (*p) {
        const char *unit = strchr (units, toupper ((unsigned char) *p));
        if (!unit || isalnum ((unsigned char) p[1]))
            return EINVAL;
        factor <<= 10 * (unit - units);
        while (fraction >= LLONG_MAX / factor) {
            fraction /= 10;
            decimals--;
        }
        fraction *= factor;
        while (decimals-- > 0)
            fraction /= 10;
    } else
        fraction = 0;
    if (whole > (LLONG_MAX - fraction) / factor)
        return ERANGE;
    *result = whole * factor + fraction;
    if (negative)
        *result = -*result;
    return 0;
}

/* Split into a single buffer. A comment starts only between words.
   Keep the vector and its strings together so one free releases both. */
static inline char **
ssh_option_words (const char *text, int *count)
{
    size_t length = strlen (text), slots = length / 2 + 2;
    char **words = xmalloc (slots * sizeof *words + length + 1);
    char *out = (char *) (words + slots);
    int n = 0;
    for (const char *p = text;;) {
        p += strspn (p, " \t");
        if (!*p || *p == '#')
            break;
        char quote = 0;
        words[n++] = out;
        for (; *p; p++) {
            if (*p == '\\' && (p[1] == '\'' || p[1] == '"' || p[1] == '\\' || (!quote && p[1] == ' ')))
                *out++ = *++p;
            else if (!quote && (*p == ' ' || *p == '\t'))
                break;
            else if (!quote && (*p == '"' || *p == '\''))
                quote = *p;
            else if (quote && *p == quote)
                quote = 0;
            else
                *out++ = *p;
        }
        if (quote) {
            free (words);
            return NULL;
        }
        *out++ = 0;
    }
    words[n] = NULL;
    *count = n;
    return words;
}
#endif
