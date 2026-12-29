/* SPDX-License-Identifier: MIT */
/* The strings of terminfo with their parameters filled in, as tput does it.
   Adapted for bash-os from lib_tparm.c, tparm_type.c and tput.c of ncurses 6.5,
   which have this notice:

   Copyright 2018-2024,2025 Thomas E. Dickey
   Copyright 1998-2016,2017 Free Software Foundation, Inc.

   Permission is hereby granted, free of charge, to any person obtaining a
   copy of this software and associated documentation files (the
   "Software"), to deal in the Software without restriction, including
   without limitation the rights to use, copy, modify, merge, publish,
   distribute, distribute with modifications, sublicense, and/or sell
   copies of the Software, and to permit persons to whom the Software is
   furnished to do so, subject to the following conditions:

   The above copyright notice and this permission notice shall be included
   in all copies or substantial portions of the Software.

   THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
   OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
   MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
   IN NO EVENT SHALL THE ABOVE COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM,
   DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR
   OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR
   THE USE OR OTHER DEALINGS IN THE SOFTWARE.

   Except as contained in this notice, the name(s) of the above copyright
   holders shall not be used in advertising or otherwise to promote the
   sale, use or other dealings in this Software without prior written
   authorization.
*/
#ifndef BASHOS_TERMINFO_EXPAND_H
#define BASHOS_TERMINFO_EXPAND_H

#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { TI_PARAMS = 9, TI_STACK = 20, TI_MOST = 512 * 1024 };

/* A parameter, or an item of the stack: a text, or a number when TEXT is NULL. */
struct ti_param { const char *text; int number; };

/* What a string takes: how many parameters it names, how many it takes from the
   stack without naming one, and a bit for each that has to be a text. */
struct ti_needs { int named, taken; unsigned texts; };

struct ti_text { char *data; size_t used, space; int failed; };

static inline int
ti_room (struct ti_text *out, size_t most)
{
    size_t space = 2 * (out->used + most) + 64;
    char *more;

    if (!out->failed && out->used + most + 1 <= out->space)
        return 1;
    more = out->failed || out->used + most > TI_MOST ? NULL : realloc (out->data, space);
    if (!more) {
        out->failed = 1;
        return 0;
    }
    out->data = more;
    out->space = space;
    return 1;
}

static inline void __attribute__ ((format (printf, 3, 4)))
ti_add (struct ti_text *out, size_t most, const char *format, ...)
{
    va_list args;
    if (!ti_room (out, most))
        return;
    va_start (args, format);
    int n = vsnprintf (out->data + out->used, out->space - out->used, format, args);
    va_end (args);
    if (n > 0)
        out->used += (size_t) n;
}

/* A character; terminals take 0200 for a NUL. One such as 256 still ends the
   string, as it does in ncurses. */
static inline void
ti_add_char (struct ti_text *out, int c)
{
    if (ti_room (out, 1)) {
        out->data[out->used++] = (char) (c ? c : 0200);
        out->data[out->used] = '\0';
    }
}

/* Copy the flags, width and precision at S and the letter that ends them to
   FORMAT, for printf. *MOST: the width of the output. Returns the letter's place. */
static inline const char *
ti_format (const char *s, char *format, int *most)
{
    char *to = format;
    int minus = 0, dot = 0, wrong = 0, value = 0, width = 0;

    *to++ = '%';
    for (;; s++) {
        if (*s && strchr ("cdoxXs", *s)) {
            *to++ = *s;
            break;
        }
        if (*s == ':') {
            minus = 1;
            continue;
        }
        if (*s == '.') {
            wrong |= dot;
            if (!dot)
                width = value;
            dot = 1;
            value = 0;
        } else if (isdigit ((unsigned char) *s)) {
            value = value * 10 + (*s - '0');
            if (value > 10000) {
                wrong = 1;
                value = 10000;
            }
        } else if (*s != '#' && *s != ' ' && (*s != '-' || !minus))
            break;
        *to++ = *s;
    }
    if (wrong) {
        to = format + 1;
        *to++ = *s;
        width = value = 0;
    }
    *to = '\0';
    *most = value > width ? value : width;
    return s;
}

static inline int
ti_scan (const char *string, struct ti_needs *needs)
{
    size_t size = strlen (string);
    char *format = malloc (size + 3);
    int level = -1, last = -1, most;
    const char *s = string, *end = string + size;

    memset (needs, 0, sizeof *needs);
    if (!format)
        return -1;
#define TI_TAKE() ((void) (level < 0 && needs->taken < 2 && needs->taken++))
    for (; s < end; s += *s != '\0') {
        if (*s != '%')
            continue;
        s = ti_format (s + 1, format, &most);
        switch (*s) {
        case 'd': case 'o': case 'x': case 'X': case 'c':
            if (last <= 0)
                TI_TAKE ();
            level--;
            last = -1;
            break;
        case 'l': case 's':
            if (last > 0) {
                level--;
                needs->texts |= 1u << (last - 1);
            }
            TI_TAKE ();
            break;
        case 'p':
            if (s[1])
                s++;
            if (*s >= '0' && *s <= '9') {
                level++;
                last = *s - '0';
                if (last > needs->named)
                    needs->named = last;
            }
            break;
        case 'P':
            s += s[1] != '\0';
            break;
        case 'g':
            level++;
            s += s[1] != '\0';
            break;
        case '\'':
            level++;
            for (int i = 0; i < 2 && s[1]; i++)
                s++;
            last = -1;
            break;
        case '{':
            level++;
            for (s++; isdigit ((unsigned char) *s); s++)
                ;
            break;
        case '+': case '-': case '*': case '/': case 'm': case 'A': case 'O':
        case '&': case '|': case '^': case '=': case '<': case '>':
            TI_TAKE ();
            level--;                    /* two go, one comes */
            last = -1;
            break;
        case '!': case '~':
            TI_TAKE ();
            last = -1;
        }
    }
#undef TI_TAKE
    free (format);
    return 0;
}

static inline void
ti_push (struct ti_param *stack, int *depth, const char *text, int number)
{
    if (*depth < TI_STACK)
        stack[(*depth)++] = (struct ti_param) { text, number };
}

static inline struct ti_param
ti_pop (struct ti_param *stack, int *depth)
{
    return *depth > 0 ? stack[--*depth] : (struct ti_param) { NULL, 0 };
}

/* From the place after a %t whose condition was false or a %e: to the place
   where the string goes on, its %e (only with ELSE_TOO) or %; . */
static inline const char *
ti_skip (const char *s, int else_too)
{
    int level = 0;
    for (; *s; s++) {
        if (*s != '%')
            continue;
        if (!*++s)
            break;
        if (*s == '?')
            level++;
        else if (*s == ';' ? level-- == 0 : *s == 'e' && else_too && !level)
            break;
    }
    return s;
}

/* STRING with the parameters in new memory; NULL when there is not enough.
   *FAULTS: how often the stack was empty or full when it should not. */
static inline char *
ti_expand_told (const char *string, const struct ti_param *given, int *faults)
{
    struct ti_needs needs;
    struct ti_param param[TI_PARAMS], stack[TI_STACK], v;
    struct ti_text out = { 0 };
    int depth = 0, set[52] = { 0 }, most, raised = 0, x, y;
    *faults = 0;
    size_t size = strlen (string);
    const char *s = string, *end = string + size;
    char *format;

    if (ti_scan (string, &needs) < 0 || !(format = malloc (size + 3)))
        return NULL;
    memcpy (param, given, sizeof param);
    /* A string that names no parameter, as in termcap, takes them in turn. */
    if (!needs.named)
        for (int i = needs.taken; i--;)
            ti_push (stack, &depth, param[i].text, param[i].number);
#define TI_POP() (*faults += !depth, ti_pop (stack, &depth))
#define TI_PUSH(text, number) (*faults += depth == TI_STACK, ti_push (stack, &depth, text, number))
    ti_add (&out, 0, "%s", "");
    for (; s < end; s += *s != '\0') {
        if (*s != '%') {
            ti_add_char (&out, *s);
            continue;
        }
        s = ti_format (s + 1, format, &most);
        switch (*s) {
        case '%':
            ti_add_char (&out, '%');
            break;
        case 'd': case 'o': case 'x': case 'X':
            v = TI_POP ();
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wformat-nonliteral"
            ti_add (&out, (size_t) most + 30, format, v.text ? 0 : v.number);
            break;
        case 's':
            v = TI_POP ();
            ti_add (&out, (size_t) most + (v.text ? strlen (v.text) : 0), format, v.text ? v.text : "");
#pragma GCC diagnostic pop
            break;
        case 'c':
            v = TI_POP ();
            ti_add_char (&out, v.text ? 0 : v.number);
            break;
        case 'l':
            v = TI_POP ();
            TI_PUSH (NULL, v.text ? (int) strlen (v.text) : 0);
            break;
        case 'p':
            s += s[1] != '\0';
            if (*s >= '1' && *s <= '9')
                TI_PUSH (param[*s - '1'].text, param[*s - '1'].number);
            break;
        case 'P': case 'g': {
            int store = *s == 'P', at;
            s += s[1] != '\0';
            at = *s >= 'a' && *s <= 'z' ? *s - 'a' : *s >= 'A' && *s <= 'Z' ? 26 + *s - 'A' : -1;
            if (at >= 0 && store) {
                v = TI_POP ();
                set[at] = v.text ? 0 : v.number;
            } else if (at >= 0)
                TI_PUSH (NULL, set[at]);
            break;
        }
        case '\'':
            s += s[1] != '\0';
            TI_PUSH (NULL, (unsigned char) *s);
            s += *s && s[1];
            break;
        case '{': {
            unsigned number = 0;
            for (s++; isdigit ((unsigned char) *s); s++)
                number = number * 10 + (unsigned) (*s - '0');
            TI_PUSH (NULL, (int) number);
            break;
        }
        case '+': case '-': case '*': case '/': case 'm': case 'A': case 'O':
        case '&': case '|': case '^': case '=': case '<': case '>':
            v = TI_POP ();
            y = v.text ? 0 : v.number;
            v = TI_POP ();
            x = v.text ? 0 : v.number;
            /* unsigned where the result may be too large; -1 for the smallest number */
            TI_PUSH (NULL,
                     *s == '+' ? (int) ((unsigned) x + (unsigned) y) : *s == '-' ? (int) ((unsigned) x - (unsigned) y)
                     : *s == '*' ? (int) ((unsigned) x * (unsigned) y)
                     : *s == '/' ? (y == -1 ? (int) (0u - (unsigned) x) : y ? x / y : 0)
                     : *s == 'm' ? (y && y != -1 ? x % y : 0)
                     : *s == 'A' ? x && y : *s == 'O' ? x || y : *s == '&' ? x & y : *s == '|' ? x | y
                     : *s == '^' ? x ^ y : *s == '=' ? x == y : *s == '<' ? x < y : x > y);
            break;
        case '!': case '~':
            v = TI_POP ();
            x = v.text ? 0 : v.number;
            TI_PUSH (NULL, *s == '!' ? !x : ~x);
            break;
        case 'i':
            /* one more for the first two, once */
            for (int i = 0; i < 2 && !raised; i++)
                if (!param[i].text) {
                    param[i].number = (int) ((unsigned) param[i].number + 1u);
                    if (!needs.named)
                        stack[i] = param[i];
                }
            raised = 1;
            break;
        case 't':
            v = TI_POP ();
            if (v.text || !v.number)
                s = ti_skip (s + 1, 1);
            break;
        case 'e':
            s = ti_skip (s + 1, 0);
        }
    }
#undef TI_POP
#undef TI_PUSH
    *faults += depth && !*faults;
    free (format);
    if (out.failed) {
        free (out.data);
        return NULL;
    }
    return out.data;
}

static inline char *
ti_expand (const char *string, const struct ti_param *given)
{
    int faults;
    return ti_expand_told (string, given, &faults);
}

/* Which parameters of the capability NAME are texts, by bits; 0 for the usual
   ones, which take numbers. */
static inline unsigned
ti_texts (const char *name)
{
    static const struct { const char name[12]; unsigned texts; } some[] = {
        { "pkey_key", 2 }, { "pfkey", 2 }, { "pk", 2 }, { "pkey_local", 2 }, { "pfloc", 2 }, { "pl", 2 },
        { "pkey_xmit", 2 }, { "pfx", 2 }, { "px", 2 }, { "plab_norm", 2 }, { "pln", 2 }, { "pn", 2 },
        { "pkey_plab", 6 }, { "pfxl", 6 }, { "xl", 6 }, { "Cs", 1 }, { "Ms", 3 }
    };
    for (size_t i = 0; i < sizeof some / sizeof *some; i++)
        if (!strcmp (some[i].name, name))
            return some[i].texts;
    return 0;
}

/* The string of the capability NAME with the WORDS after it on a command line,
   COUNT of them. *USED: how many are parameters; *NEEDED: how many it takes.
   NULL when nothing is to be written: a text where NAME takes no text. */
static inline char *
ti_expand_words (const char *name, const char *string, const char *const *words, int count, int *used, int *needed)
{
    unsigned texts = ti_texts (name);
    struct ti_param param[TI_PARAMS] = { 0 };
    struct ti_needs needs;
    int n = 0, must = texts == 6 ? 3 : texts == 1 ? 1 : texts ? 2 : 0;

    *used = *needed = 0;
    if (ti_scan (string, &needs) < 0)
        return NULL;
    *needed = must ? must : needs.named > needs.taken ? needs.named : needs.taken;
    if (needs.named > *needed)
        *needed = needs.named;
    for (; n < count; n++) {
        char *end;
        long number = strtol (words[n], &end, 0);
        if (number < 0 || end == words[n] || *end)
            break;
    }
    /* A text may follow where one is taken. */
    for (int i = 0; i < must; i++)
        if (n == i && count > i && (texts & 1u << i))
            n++;
    *used = n;
    if (needs.texts && needs.texts != texts)
        return NULL;
    for (int i = 0; i < TI_PARAMS; i++) {
        const char *word = i < count ? words[i] : "";
        char *end;
        long number = strtol (word, &end, 0);
        param[i].number = *end ? 0 : (int) number;
        if (needs.texts & 1u << i)
            param[i].text = word;
    }
    return ti_expand (string, param);
}
#endif
