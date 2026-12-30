/* SPDX-License-Identifier: MIT AND GPL-3.0-or-later */
/* MIT, but for this: the quoting follows lib/quotearg.c of GNU coreutils 9.7 (gnulib).
   Copyright (C) 1998-2002, 2004-2025 Free Software Foundation, Inc.
   Licence of those parts: GPL-3.0-or-later, text in loadables/common/COPYING.GPL-3.0.txt. */
/* The quoting engine ls uses for --quoting-style, shared with stat's %N:
   a port of the gnulib quotearg styles coreutils exposes
   (literal, shell, shell-always, shell-escape, shell-escape-always, c,
   c-maybe, escape, locale, clocale).  Output goes to a growable buffer. */
#ifndef BASHOS_GNU_QUOTEARG_H
#define BASHOS_GNU_QUOTEARG_H

#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <wctype.h>

#include "gnu-quote.h"

/* Nongraphic byte in the C locale (used by -q and the quoting engine). */
static inline int
bl_qmark_byte (unsigned char c)
{
    return (c < 0x20 || c == 0x7f || c > 0x7f);
}

enum bl_quoting
  {
    BL_Q_LITERAL, BL_Q_SHELL, BL_Q_SHELL_ALWAYS, BL_Q_SHELL_ESCAPE,
    BL_Q_SHELL_ESCAPE_ALWAYS, BL_Q_C, BL_Q_C_MAYBE, BL_Q_ESCAPE,
    BL_Q_LOCALE, BL_Q_CLOCALE
  };

/* Growable byte buffer for the quoting engine.  */
typedef struct { char *p; size_t len, cap; } bl_buf;

static inline int
bl_buf_reserve (bl_buf *b, size_t need)
{
    if (b->len + need + 1 <= b->cap)
        return 0;
    size_t ncap = b->cap ? b->cap : 128;
    while (ncap < b->len + need + 1)
        ncap *= 2;
    char *np = realloc (b->p, ncap);
    if (np == NULL)
        return -1;
    b->p = np;
    b->cap = ncap;
    return 0;
}

static inline void
bl_buf_ch (bl_buf *b, char c)
{
    if (bl_buf_reserve (b, 1) == 0)
    {
        b->p[b->len++] = c;
        b->p[b->len] = '\0';
    }
}

static inline void
bl_buf_mem (bl_buf *b, const char *s, size_t n)
{
    if (bl_buf_reserve (b, n) == 0)
    {
        memcpy (b->p + b->len, s, n);
        b->len += n;
        b->p[b->len] = '\0';
    }
}

static inline void
bl_buf_str (bl_buf *b, const char *s)
{
    bl_buf_mem (b, s, strlen (s));
}

/* ================= quoting engine =================
 * Port of gnulib quotearg_buffer_restyled for the unibyte C
 * locale, covering the styles ls exposes.  Behavior matched against
 * coreutils 9.7 (see the differential fuzz in the parity TAP).  */

#define BL_QMAP_GET(map, c)  (((map)[(unsigned char)(c) >> 3] >> ((c) & 7)) & 1)
#define BL_QMAP_SET(map, c)  ((map)[(unsigned char)(c) >> 3] |= 1 << ((c) & 7))

/* Append the quoted form of ARG to B.  STYLE is a BL_Q_* style;
   QMAP is the set_char_quoting bitmap (may be NULL).  */
static inline void
bl_quotearg_append (bl_buf *b, const char *arg, int style,
                    const unsigned char *qmap)
{
    int elide_outer_quotes;
    int backslash_escapes;
    const char *quote_string;
    size_t quote_string_len;
    const char *left_quote = NULL;
    int pending_shell_escape_end;
    int encountered_single_quote;
    int all_c_and_shell_quote_compat;
    size_t i;
    size_t start;

restyle:
    elide_outer_quotes = 0;
    backslash_escapes = 0;
    quote_string = NULL;
    quote_string_len = 0;
    pending_shell_escape_end = 0;
    encountered_single_quote = 0;
    all_c_and_shell_quote_compat = 1;
    start = b->len;

    switch (style)
    {
        case BL_Q_C_MAYBE:
            style = BL_Q_C;
            elide_outer_quotes = 1;
            goto c_style;
        case BL_Q_C:
        c_style:
            if (!elide_outer_quotes)
                bl_buf_ch (b, '"');
            backslash_escapes = 1;
            quote_string = "\"";
            quote_string_len = 1;
            break;
        case BL_Q_ESCAPE:
            backslash_escapes = 1;
            break;
        case BL_Q_LOCALE:
        case BL_Q_CLOCALE:
            /* gnulib gettext_quote with no message catalog: U+2018 and
               U+2019 under a UTF-8 charset (so an apostrophe needs no
               escape), else locale quotes 'like this' and clocale
               "like this".  */
            if (bos_quote_utf8 ())
            {
                left_quote = "\xe2\x80\x98";
                quote_string = "\xe2\x80\x99";
            }
            else
                left_quote = quote_string
                    = (style == BL_Q_CLOCALE) ? "\"" : "'";
            if (!elide_outer_quotes)
                bl_buf_str (b, left_quote);
            backslash_escapes = 1;
            quote_string_len = strlen (quote_string);
            break;
        case BL_Q_SHELL_ESCAPE:
            backslash_escapes = 1;
            elide_outer_quotes = 1;
            goto shell_style;
        case BL_Q_SHELL:
            elide_outer_quotes = 1;
            goto shell_style;
        case BL_Q_SHELL_ESCAPE_ALWAYS:
            backslash_escapes = 1;
            goto shell_style;
        case BL_Q_SHELL_ALWAYS:
        shell_style:
            style = BL_Q_SHELL_ALWAYS;
            if (!elide_outer_quotes)
                bl_buf_ch (b, '\'');
            quote_string = "'";
            quote_string_len = 1;
            break;
        case BL_Q_LITERAL:
        default:
            break;
    }

/* Open a backslash escape; in the shell styles also open a $'...'
   segment.  Bails out to outer quoting when eliding.  */
#define BL_START_ESC()                                          \
    do {                                                        \
        if (elide_outer_quotes)                                 \
            goto force_outer_quoting_style;                     \
        escaping = 1;                                           \
        if (style == BL_Q_SHELL_ALWAYS && !pending_shell_escape_end) \
        {                                                       \
            bl_buf_str (b, "'$'");                              \
            pending_shell_escape_end = 1;                       \
        }                                                       \
        bl_buf_ch (b, '\\');                                    \
    } while (0)

#define BL_END_ESC()                                            \
    do {                                                        \
        if (pending_shell_escape_end && !escaping)              \
        {                                                       \
            bl_buf_str (b, "''");                               \
            pending_shell_escape_end = 0;                       \
        }                                                       \
    } while (0)

    for (i = 0; arg[i] != '\0'; i++)
    {
        unsigned char c;
        unsigned char esc;
        int is_right_quote = 0;
        int escaping = 0;
        int c_and_shell_quote_compat = 0;

        if (backslash_escapes
            && style != BL_Q_SHELL_ALWAYS
            && quote_string_len
            && strncmp (arg + i, quote_string, quote_string_len) == 0)
        {
            if (elide_outer_quotes)
                goto force_outer_quoting_style;
            is_right_quote = 1;
        }

        c = (unsigned char) arg[i];
        switch (c)
        {
            case '?':
                if (style == BL_Q_SHELL_ALWAYS && elide_outer_quotes)
                    goto force_outer_quoting_style;
                break;

            case '\a': esc = 'a'; goto c_escape;
            case '\b': esc = 'b'; goto c_escape;
            case '\f': esc = 'f'; goto c_escape;
            case '\n': esc = 'n'; goto c_and_shell_escape;
            case '\r': esc = 'r'; goto c_and_shell_escape;
            case '\t': esc = 't'; goto c_and_shell_escape;
            case '\v': esc = 'v'; goto c_escape;
            case '\\': esc = c;
                /* Never need to escape '\' in shell case.  */
                if (style == BL_Q_SHELL_ALWAYS)
                {
                    if (elide_outer_quotes)
                        goto force_outer_quoting_style;
                    goto store_c;
                }
                /* No need to escape the escape if we are trying to elide
                   outer quotes and nothing else is problematic.  */
                if (backslash_escapes && elide_outer_quotes && quote_string_len)
                    goto store_c;
                /* fall through */
            c_and_shell_escape:
                if (style == BL_Q_SHELL_ALWAYS && elide_outer_quotes)
                    goto force_outer_quoting_style;
                /* fall through */
            c_escape:
                if (backslash_escapes)
                {
                    c = esc;
                    goto store_escape;
                }
                break;

            case '{': case '}': /* sometimes special if isolated */
                if (arg[1] != '\0')
                    break;
                /* fall through */
            case '#': case '~':
                if (i != 0)
                    break;
                /* fall through */
            case ' ':
                c_and_shell_quote_compat = 1;
                /* fall through */
            case '!': /* special in bash */
            case '"': case '$': case '&':
            case '(': case ')': case '*': case ';':
            case '<':
            case '=': /* sometimes special in 0th or (with "set -k") later args */
            case '>': case '[':
            case '^': /* special in old /bin/sh, e.g., Solaris 10 */
            case '`': case '|':
                /* A shell special character.  */
                if (style == BL_Q_SHELL_ALWAYS && elide_outer_quotes)
                    goto force_outer_quoting_style;
                break;

            case '\'':
                encountered_single_quote = 1;
                c_and_shell_quote_compat = 1;
                if (style == BL_Q_SHELL_ALWAYS)
                {
                    if (elide_outer_quotes)
                        goto force_outer_quoting_style;
                    bl_buf_str (b, "'\\'");
                    pending_shell_escape_end = 0;
                }
                break;

            case '%': case '+': case ',': case '-': case '.': case '/':
            case '0': case '1': case '2': case '3': case '4': case '5':
            case '6': case '7': case '8': case '9': case ':':
            case 'A': case 'B': case 'C': case 'D': case 'E': case 'F':
            case 'G': case 'H': case 'I': case 'J': case 'K': case 'L':
            case 'M': case 'N': case 'O': case 'P': case 'Q': case 'R':
            case 'S': case 'T': case 'U': case 'V': case 'W': case 'X':
            case 'Y': case 'Z': case ']': case '_': case 'a': case 'b':
            case 'c': case 'd': case 'e': case 'f': case 'g': case 'h':
            case 'i': case 'j': case 'k': case 'l': case 'm': case 'n':
            case 'o': case 'p': case 'q': case 'r': case 's': case 't':
            case 'u': case 'v': case 'w': case 'x': case 'y': case 'z':
                /* These characters never cause problems.  */
                c_and_shell_quote_compat = 1;
                break;

            default:
            {
                /* Unibyte locale: a single byte, printable iff graphic
                   ASCII (bl_qmark_byte is the complement).  Multibyte
                   locale: one character, printable per iswprint, copied
                   whole (gnulib quotearg), so a printable "é" is not
                   escaped by -b.  */
                size_t m = 1;
                int printable;
                if (MB_CUR_MAX == 1 || c < 0x80)
                    printable = !bl_qmark_byte (c);
                else
                {
                    mbstate_t mbs;
                    wchar_t w;
                    size_t left = strlen (arg + i);
                    memset (&mbs, 0, sizeof mbs);
                    size_t bytes = mbrtowc (&w, arg + i, left, &mbs);
                    if (bytes == 0 || bytes == (size_t) -1)
                        printable = 0;
                    else if (bytes == (size_t) -2)
                    {
                        m = left;
                        printable = 0;
                    }
                    else
                    {
                        m = bytes;
                        printable = iswprint ((wint_t) w) != 0;
                    }
                }
                c_and_shell_quote_compat = printable;
                if (m > 1 || (backslash_escapes && !printable))
                {
                    size_t ilim = i + m;
                    for (;;)
                    {
                        if (backslash_escapes && !printable)
                        {
                            BL_START_ESC ();
                            bl_buf_ch (b, (char) ('0' + (c >> 6)));
                            bl_buf_ch (b, (char) ('0' + ((c >> 3) & 7)));
                            c = (unsigned char) ('0' + (c & 7));
                        }
                        else if (is_right_quote)
                        {
                            bl_buf_ch (b, '\\');
                            is_right_quote = 0;
                        }
                        if (ilim <= i + 1)
                            break;
                        BL_END_ESC ();
                        bl_buf_ch (b, (char) c);
                        c = (unsigned char) arg[++i];
                    }
                    goto store_c;
                }
                break;
            }
        }

        if (!(((backslash_escapes && style != BL_Q_SHELL_ALWAYS)
               || elide_outer_quotes)
              && qmap && BL_QMAP_GET (qmap, c))
            && !is_right_quote)
            goto store_c;

    store_escape:
        BL_START_ESC ();

    store_c:
        BL_END_ESC ();
        bl_buf_ch (b, (char) c);

        if (!c_and_shell_quote_compat)
            all_c_and_shell_quote_compat = 0;
    }

    if (b->len == start && style == BL_Q_SHELL_ALWAYS && elide_outer_quotes)
        goto force_outer_quoting_style;

    /* Single quotes are commonly used as apostrophes; prefer the more
       concise C-quoted form when everything else is compatible.  */
    if (style == BL_Q_SHELL_ALWAYS && !elide_outer_quotes
        && encountered_single_quote && all_c_and_shell_quote_compat)
    {
        b->len = start;
        if (b->p) b->p[b->len] = '\0';
        style = BL_Q_C;
        qmap = NULL;
        goto restyle;
    }

    if (quote_string && !elide_outer_quotes)
        bl_buf_str (b, quote_string);
    return;

force_outer_quoting_style:
    b->len = start;
    if (b->p) b->p[b->len] = '\0';
    /* Don't reuse qmap: outer quotes quote those chars sufficiently.  */
    if (style == BL_Q_SHELL_ALWAYS && backslash_escapes)
        style = BL_Q_SHELL_ESCAPE_ALWAYS;
    qmap = NULL;
    goto restyle;

#undef BL_START_ESC
#undef BL_END_ESC
}
#endif /* BASHOS_GNU_QUOTEARG_H */
