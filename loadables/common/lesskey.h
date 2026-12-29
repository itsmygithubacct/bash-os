/* SPDX-License-Identifier: MIT AND BSD-2-Clause */
/* Control lines, comment boundaries and version tests adapted from
   lesskey_parse.c, less 668.

   Copyright (C) 1984-2024  Mark Nudelman

   Redistribution and use in source and binary forms, with or without
   modification, are permitted provided that the following conditions
   are met:
   1. Redistributions of source code must retain the above copyright
      notice, this list of conditions and the following disclaimer.
   2. Redistributions in binary form must reproduce the above copyright
      notice in the documentation and/or other materials provided with
      the distribution.

   THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY
   EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
   IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
   PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR BE LIABLE
   FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
   CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT
   OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR
   BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
   WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE
   OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN
   IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/
/* The source form of lesskey files, as lesskey(1) describes it, made into
   the three sections of the binary form. lesskey writes them to a file,
   less uses them at once.

   An entry of the sections for commands and line editing is the bytes of
   the keys, a NUL byte and the number of the action; when the number has
   the bit 0x80 a string follows that ends with a NUL byte. An entry for a
   variable is the name, a NUL byte, 0x81 and the value as such a string.
   A special key is 0x0b, its number, 6, 1, 1, 1; the key ^K, which is 0x0b
   itself, has the number 40. */
#ifndef BASHOS_COMMON_LESSKEY_H
#define BASHOS_COMMON_LESSKEY_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LK_VERSION 668
#define LK_EXTRA 0x80
#define LK_SPECIAL 0x0b
#define LK_CONTROL_K 40
#define LK_STOP 103

enum { LK_COMMAND, LK_EDIT, LK_VAR, LK_SECTIONS };

typedef struct {
    unsigned char *data;
    size_t len, room;
} lk_bytes;

typedef struct {
    lk_bytes section[LK_SECTIONS];
    int errors;
    int no_memory;
    /* Told of every error: the line and what is wrong with it. */
    void (*report) (void *arg, size_t line, const char *what);
    void *arg;
    size_t line;
} lk_source;

typedef struct { const char *name; unsigned char code; } lk_action;

static const lk_action lk_commands[] = {
    { "back-bracket", 36 }, { "back-line", 2 }, { "back-line-force", 30 },
    { "back-screen", 3 }, { "back-scroll", 4 }, { "back-search", 5 },
    { "back-window", 34 }, { "clear-mark", 62 }, { "clear-search", 70 },
    { "debug", 8 }, { "digit", 6 }, { "display-flag", 7 },
    { "display-option", 7 }, { "end", 16 }, { "end-scroll", 59 },
    { "examine", 9 }, { "filter", 55 }, { "first-cmd", 10 },
    { "firstcmd", 10 }, { "flush-repaint", 11 }, { "forw-bracket", 35 },
    { "forw-forever", 50 }, { "forw-line", 12 }, { "forw-line-force", 29 },
    { "forw-screen", 13 }, { "forw-screen-force", 40 }, { "forw-scroll", 14 },
    { "forw-search", 15 }, { "forw-until-hilite", 56 }, { "forw-window", 33 },
    { "goto-end", 16 }, { "goto-end-buffered", 57 }, { "goto-line", 17 },
    { "goto-mark", 18 }, { "help", 19 }, { "index-file", 38 },
    { "invalid", 102 }, { "left-scroll", 41 }, { "next-file", 20 },
    { "next-tag", 53 }, { "no-scroll", 58 }, { "noaction", 101 },
    { "osc8-back-search", 72 }, { "osc8-forw-search", 71 }, { "osc8-open", 73 },
    { "percent", 21 }, { "pipe", 37 }, { "prev-file", 23 }, { "prev-tag", 54 },
    { "pshell", 69 }, { "quit", 24 }, { "remove-file", 52 }, { "repaint", 25 },
    { "repaint-flush", 11 }, { "repeat-search", 43 },
    { "repeat-search-all", 44 }, { "reverse-search", 45 },
    { "reverse-search-all", 46 }, { "right-scroll", 42 }, { "set-mark", 26 },
    { "set-mark-bottom", 63 }, { "shell", 27 }, { "status", 28 },
    { "toggle-flag", 47 }, { "toggle-option", 47 }, { "undo-hilite", 39 },
    { "version", 31 }, { "visual", 32 }, { NULL, 0 }
};

static const lk_action lk_edits[] = {
    { "abort", 20 }, { "back-complete", 18 }, { "backspace", 1 },
    { "delete", 8 }, { "down", 14 }, { "end", 10 }, { "expand", 15 },
    { "forw-complete", 17 }, { "home", 9 }, { "insert", 7 },
    { "invalid", 102 }, { "kill-line", 2 }, { "left", 4 }, { "literal", 19 },
    { "right", 3 }, { "up", 13 }, { "word-backspace", 11 },
    { "word-delete", 12 }, { "word-left", 5 }, { "word-right", 6 },
    { NULL, 0 }
};

/* The letter after \k; its place here plus one is the key's number. */
static const char lk_special_keys[] = "rludUDhexiLRX1tBb";

static void
lk_put (lk_source *s, lk_bytes *b, const void *data, size_t n)
{
    if (b->len + n > b->room)
    {
        size_t room = (b->len + n) * 2 + 64;
        unsigned char *p = realloc (b->data, room);
        if (!p) { s->no_memory = 1; return; }
        b->data = p;
        b->room = room;
    }
    if (n) memcpy (b->data + b->len, data, n);
    b->len += n;
}

static void
lk_byte (lk_source *s, lk_bytes *b, int c)
{
    unsigned char u = (unsigned char) c;
    lk_put (s, b, &u, 1);
}

static void
lk_free (lk_source *s)
{
    for (int i = 0; i < LK_SECTIONS; i++) free (s->section[i].data);
    memset (s->section, 0, sizeof s->section);
}

static void
lk_error (lk_source *s, const char *before, const char *text, const char *after)
{
    char *what = NULL;
    s->errors++;
    if (asprintf (&what, "%s%s%s", before, text, after) < 0) { s->no_memory = 1; return; }
    if (s->report) s->report (s->arg, s->line, what);
    free (what);
}

/* C as a message shows it. */
static const char *
lk_name (int c, char name[8])
{
    snprintf (name, 8, c >= ' ' && c < 0x7f ? "%c" : "\\x%02x", c);
    return name;
}

static int lk_blank (int c) { return c == ' ' || c == '\t'; }

static char *
lk_skip (char *p)
{
    while (lk_blank (*p)) p++;
    return p;
}

/* Add the character or key that *PP starts with to B and go past it. A NUL
   byte cannot stand in the binary form and is left out. SPECIAL: \k names
   a special key here. */
static void
lk_char (lk_source *s, lk_bytes *b, char **pp, int special)
{
    char *p = *pp;
    int c = (unsigned char) *p++;
    if (c == '^' && *p)
        c = *p++ & 0x1f;
    else if (c == '^')
        c = 0;
    else if (c == '\\' && *p >= '0' && *p <= '7')
    {
        c = 0;
        for (int i = 0; i < 3 && *p >= '0' && *p <= '7'; i++) c = c * 8 + *p++ - '0';
        c &= 0xff;
    }
    else if (c == '\\' && *p == 'k' && special)
    {
        const char *at = p[1] ? strchr (lk_special_keys, p[1]) : NULL;
        if (at)
        {
            unsigned char key[6] = { LK_SPECIAL, (unsigned char) (at - lk_special_keys + 1), 6, 1, 1, 1 };
            lk_put (s, b, key, sizeof key);
        }
        else
        {
            char name[8];
            lk_error (s, "invalid escape sequence \"\\k", lk_name ((unsigned char) p[1], name), "\"");
        }
        *pp = p + (p[1] ? 2 : 1);
        return;
    }
    else if (c == '\\')
    {
        c = (unsigned char) *p;
        if (c) p++;
        switch (c)
        {
        case 'b': c = '\b'; break;
        case 'e': c = 0x1b; break;
        case 'n': c = '\n'; break;
        case 'r': c = '\r'; break;
        case 't': c = '\t'; break;
        }
    }
    if (c == LK_SPECIAL && special)
    {
        static const unsigned char key[6] = { LK_SPECIAL, LK_CONTROL_K, 6, 1, 1, 1 };
        lk_put (s, b, key, sizeof key);
    }
    else if (c) lk_byte (s, b, c);
    *pp = p;
}

/* A line of #command or #line-edit: KEYS ACTION [STRING]. */
static void
lk_binding (lk_source *s, char *p, int section)
{
    lk_bytes *b = &s->section[section];
    size_t start = b->len;
    while (*p && !lk_blank (*p)) lk_char (s, b, &p, 1);
    lk_byte (s, b, 0);
    p = lk_skip (p);
    if (!*p)
    {
        lk_error (s, "missing action", "", "");
        b->len = start;
        return;
    }
    char *name = p;
    while (*p && !lk_blank (*p)) p++;
    char *extra = lk_skip (p);
    *p = '\0';
    const lk_action *a = section == LK_COMMAND ? lk_commands : lk_edits;
    while (a->name && strcmp (a->name, name)) a++;
    if (!a->name)
    {
        lk_error (s, "unknown action: \"", name, "\"");
        b->len = start;
        return;
    }
    lk_byte (s, b, a->code | (*extra ? LK_EXTRA : 0));
    if (!*extra) return;
    while (*extra) lk_char (s, b, &extra, 0);
    lk_byte (s, b, 0);
}

/* The last entry for the variable NAME among those of B before END, or
   NULL. */
static const unsigned char *
lk_find_var (const lk_bytes *b, size_t end, const char *name)
{
    const unsigned char *found = NULL;
    for (size_t at = 0; at < end; )
    {
        const char *entry = (const char *) b->data + at;
        size_t n = strlen (entry) + 2;
        if (!strcmp (entry, name) && b->data[at + n - 1] & LK_EXTRA) found = b->data + at;
        at += n;
        if (b->data[at - 1] & LK_EXTRA) at += strlen ((const char *) b->data + at) + 1;
    }
    return found;
}

/* A line of #env: NAME = VALUE, or NAME += VALUE, which adds to the value
   that the file has given to NAME before. */
static void
lk_variable (lk_source *s, char *p)
{
    lk_bytes *b = &s->section[LK_VAR];
    size_t start = b->len;
    while (*p && !lk_blank (*p) && *p != '=' && !(p[0] == '+' && p[1] == '='))
        lk_char (s, b, &p, 0);
    size_t name_end = b->len;
    lk_byte (s, b, 0);
    lk_byte (s, b, LK_EXTRA | 1);
    p = lk_skip (p);
    int add = p[0] == '+' && p[1] == '=';
    if (add) p++;
    if (*p != '=' || name_end == start || s->no_memory)
    {
        if (!s->no_memory) lk_error (s, "missing = in variable definition", "", "");
        b->len = start;
        return;
    }
    p = lk_skip (p + 1);
    if (add)
    {
        const unsigned char *old = lk_find_var (b, start, (const char *) b->data + start);
        if (old)
        {
            char *value = strdup ((const char *) old + (name_end - start) + 2);
            if (!value) { s->no_memory = 1; b->len = start; return; }
            size_t old_at = (size_t) (old - b->data);
            /* The entry just before this one grows; for another one, a
               new entry with the whole value takes its place. */
            if (old_at + (name_end - start) + 2 + strlen (value) + 1 == start)
                b->len = start - 1;
            else
                lk_put (s, b, value, strlen (value));
            free (value);
        }
    }
    while (*p) lk_char (s, b, &p, 0);
    lk_byte (s, b, 0);
}

/* "#version OP NUMBER LINE": the start of LINE when this version is one
   that OP and NUMBER take in, else NULL. */
static char *
lk_version (lk_source *s, char *p)
{
    p = lk_skip (p);
    int op = *p, equal = 0;
    if (op != '<' && op != '>' && op != '=' && op != '!')
    {
        char name[8];
        lk_error (s, "invalid operator '", lk_name (*p ? (unsigned char) *p : '\n', name), "' in #version line");
        return NULL;
    }
    if (*++p == '=') equal = 1, p++;
    p = lk_skip (p);
    char *end;
    long v = strtol (p, &end, 10);
    if (end == p)
    {
        lk_error (s, "non-numeric version number in #version line", "", "");
        return NULL;
    }
    int yes = op == '=' ? LK_VERSION == v : op == '!' ? LK_VERSION != v
              : (equal && LK_VERSION == v) || (op == '<' ? LK_VERSION < v : LK_VERSION > v);
    return yes ? end : NULL;
}

/* End P before a comment: at the first # without a backslash before it. */
static void
lk_cut_comment (char *p)
{
    char *start = p;
    while (*p && (*p != '#' || (p > start && p[-1] == '\\'))) p++;
    *p = '\0';
}

/* Read all of F. Returns 0, or -1 when memory ran out or F failed. */
static int
lk_read (lk_source *s, FILE *f)
{
    char *line = NULL;
    size_t room = 0;
    int section = LK_COMMAND;
    while (getline (&line, &room, f) >= 0)
    {
        s->line++;
        line[strcspn (line, "\r\n")] = '\0';
        /* Only a directive in column one changes the current table. */
        char *p = line;
        if (!strncmp (p, "#version", 8))
        {
            p = lk_version (s, p + 8);
            if (!p) continue;
            p = lk_skip (p);
        }
        else if (!strncmp (p, "#command", 8)) { section = LK_COMMAND; continue; }
        else if (!strncmp (p, "#line-edit", 10)) { section = LK_EDIT; continue; }
        else if (!strncmp (p, "#env", 4)) { section = LK_VAR; continue; }
        else if (!strncmp (p, "#stop", 5))
        {
            unsigned char stop[2] = { 0, LK_STOP };
            lk_put (s, &s->section[section], stop, 2);
            continue;
        }
        p = lk_skip (p);
        lk_cut_comment (p);
        if (!*p) continue;
        if (section == LK_VAR) lk_variable (s, p);
        else lk_binding (s, p, section);
    }
    free (line);
    return s->no_memory || ferror (f) ? -1 : 0;
}

#endif
