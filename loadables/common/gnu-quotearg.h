/* SPDX-License-Identifier: MIT */
/* File names in the quoting styles of ls, stat and paste. Written from what stat of Debian prints
 * for each byte in each style. */
#ifndef BASHOS_OWN_QUOTEARG_H
#define BASHOS_OWN_QUOTEARG_H

#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#include "loadables.h"
#include "gnu-quote.h"

enum {
    BL_Q_LITERAL, BL_Q_SHELL, BL_Q_SHELL_ALWAYS, BL_Q_SHELL_ESCAPE, BL_Q_SHELL_ESCAPE_ALWAYS,
    BL_Q_C, BL_Q_C_MAYBE, BL_Q_ESCAPE, BL_Q_LOCALE, BL_Q_CLOCALE
};

/* A text that grows. It ends with a null byte once something is in it. */
typedef struct { char *p; size_t n, room; } bl_buf;

static inline void bl_buf_add(bl_buf *b, const char *text, size_t n)
{
    if (b->n + n >= b->room) {
        b->room = (b->n + n + 32) * 2;
        b->p = xrealloc(b->p, b->room);
    }
    memcpy(b->p + b->n, text, n);
    b->p[b->n += n] = '\0';
}

static inline void bl_buf_str(bl_buf *b, const char *text) { bl_buf_add(b, text, strlen(text)); }

/* Characters that get a mark in addition to those of the style */
#define BL_QMAP_SET(map, c) ((map)[(unsigned char)(c) / 8] |= (unsigned char)(1 << (unsigned char)(c) % 8))
static inline bool bl_marked(const unsigned char *map, char c)
{
    return map && map[(unsigned char)c / 8] >> (unsigned char)c % 8 & 1;
}

/* One that does not print, as in C */
static inline void bl_buf_escape(bl_buf *b, const char *text, size_t n)
{
    for (; n; n--, text++) {
        unsigned char c = (unsigned char)*text;
        char letter = bos_quote_letter(c);
        char code[4] = { '\\', letter, 0, 0 };
        if (!letter)
            code[1] = (char)('0' + (c >> 6)), code[2] = (char)('0' + (c >> 3 & 7)), code[3] = (char)('0' + (c & 7));
        bl_buf_add(b, code, letter ? 2 : 4);
    }
}

/* In shell-escape what does not print stands in $'...', and all else in '...'. */
static inline void bl_quote_shell(bl_buf *b, const char *text, bool always, bool escape, const unsigned char *extra)
{
    size_t left = strlen(text), n;
    bool needs = always || !left || strchr("#~", *text) || (left == 1 && strchr("{}", *text));
    bool apostrophe = false, plain = true; /* between double quotes nothing would need a mark */
    mbstate_t state = { 0 };
    for (const char *s = text; left; s += n, left -= n) {
        int prints;
        n = bos_quote_next(s, left, &state, &prints);
        apostrophe |= *s == '\'';
        needs |= (escape && !prints) || strchr("\t\n\r !\"$&'()*;<=>?[\\^`|", *s) || bl_marked(extra, *s);
        plain &= prints && !strchr("!\"#$&()*;<=>?[\\^`{|}~", *s);
    }
    if (!needs) {
        bl_buf_str(b, text);
        return;
    }
    const char *mark = apostrophe && plain ? "\"" : "'";
    bool coded = false;
    memset(&state, 0, sizeof state);
    bl_buf_str(b, mark);
    for (left = strlen(text); left; text += n, left -= n) {
        int prints;
        n = bos_quote_next(text, left, &state, &prints);
        if (escape && !prints) {
            bl_buf_str(b, coded ? "" : "'$'");
            bl_buf_escape(b, text, n);
            coded = true;
            continue;
        }
        if (*text == '\'' && *mark == '\'')
            bl_buf_str(b, "'\\'");
        else if (coded)
            bl_buf_str(b, "''");
        bl_buf_add(b, text, n);
        coded = false;
    }
    bl_buf_str(b, mark);
}

static inline void bl_quotearg_append(bl_buf *b, const char *text, int style, const unsigned char *extra)
{
    if (style == BL_Q_LITERAL) {
        bl_buf_str(b, text);
        return;
    }
    if (style <= BL_Q_SHELL_ESCAPE_ALWAYS) {
        bl_quote_shell(b, text, style == BL_Q_SHELL_ALWAYS || style == BL_Q_SHELL_ESCAPE_ALWAYS,
                       style >= BL_Q_SHELL_ESCAPE, extra);
        return;
    }
    bool curly = style >= BL_Q_LOCALE && bos_quote_utf8();
    const char *open = curly ? "\xe2\x80\x98" : style == BL_Q_LOCALE ? "'" : "\"", *close = curly ? "\xe2\x80\x99" : open;
    size_t left = strlen(text), n, length = strlen(close);
    int prints;
    mbstate_t state = { 0 };
    if (style == BL_Q_C_MAYBE) { /* only if there is something other than a backslash to hide */
        const char *s = text;
        for (; left; s += n, left -= n) {
            n = bos_quote_next(s, left, &state, &prints);
            if (!prints || *s == '"' || bl_marked(extra, *s))
                break;
        }
        if (!left) {
            bl_buf_str(b, text);
            return;
        }
        left = strlen(text);
        memset(&state, 0, sizeof state);
        extra = NULL; /* those are no more than a reason for the quotes */
    }
    bl_buf_str(b, style == BL_Q_ESCAPE ? "" : open);
    for (; left; text += n, left -= n) {
        n = bos_quote_next(text, left, &state, &prints);
        if (!prints) {
            bl_buf_escape(b, text, n);
            continue;
        }
        if (*text == '\\' || bl_marked(extra, *text) || (style != BL_Q_ESCAPE && n == length && !memcmp(text, close, n)))
            bl_buf_str(b, "\\");
        bl_buf_add(b, text, n);
    }
    bl_buf_str(b, style == BL_Q_ESCAPE ? "" : close);
}

#endif
