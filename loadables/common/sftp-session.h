/* SPDX-License-Identifier: MIT AND ISC */
/* Batch argument limits, prefixes and option handling adapted from OpenSSH 10.0p1 sftp.c. */
/*
 * Copyright (c) 2001-2004 Damien Miller <djm@openbsd.org>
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
/* The sftp command: its options, and the session with its commands, as the
   sftp of Debian 13 has them. The protocol is in sftp-client.h. */
#ifndef BASHOS_SFTP_SESSION_H
#define BASHOS_SFTP_SESSION_H

#include <ctype.h>
#include <pwd.h>
#include <readline/readline.h>
#include <readline/history.h>
#include "sftp-client.h"
#include "std-files.h"

static struct {
    struct sf_conn *c;
    char *there, *home;                 /* the folder there, now and at first */
    int quiet, preserve, tree, resume, sync;
} sx;

enum sx_what { SX_QUIT, SX_CD, SX_CHGRP, SX_CHMOD, SX_CHOWN, SX_COPY, SX_DF, SX_GET, SX_HELP, SX_LCD, SX_LLS, SX_LMKDIR, SX_LINK, SX_LPWD, SX_LS,
               SX_LUMASK, SX_MKDIR, SX_PROGRESS, SX_PUT, SX_PWD, SX_REGET, SX_RENAME, SX_REPUT, SX_RM, SX_RMDIR, SX_SYMLINK, SX_VERSION, SX_SHELL };

/* COMPLETE says which names the first operand has: 'r' there, 'l' here. */
static const struct sx_command { const char *name, *options; enum sx_what what; char complete; } sx_commands[] = {
    { "bye", "", SX_QUIT, 0 }, { "cd", "", SX_CD, 'r' }, { "chdir", "", SX_CD, 'r' }, { "chgrp", "h", SX_CHGRP, 'r' },
    { "chmod", "h", SX_CHMOD, 'r' }, { "chown", "h", SX_CHOWN, 'r' }, { "copy", "", SX_COPY, 'r' }, { "cp", "", SX_COPY, 'r' },
    { "df", "hi", SX_DF, 'r' }, { "dir", "1afhlnrSt", SX_LS, 'r' }, { "exit", "", SX_QUIT, 0 }, { "get", "afpPrR", SX_GET, 'r' },
    { "help", "", SX_HELP, 0 }, { "lcd", "", SX_LCD, 'l' }, { "lchdir", "", SX_LCD, 'l' }, { "lls", NULL, SX_LLS, 'l' },
    { "lmkdir", "", SX_LMKDIR, 'l' }, { "ln", "s", SX_LINK, 'r' }, { "lpwd", "", SX_LPWD, 'l' }, { "ls", "1afhlnrSt", SX_LS, 'r' },
    { "lumask", "h", SX_LUMASK, 0 }, { "mget", "afpPrR", SX_GET, 'r' }, { "mkdir", "", SX_MKDIR, 'r' }, { "mput", "afpPrR", SX_PUT, 'l' },
    { "progress", "", SX_PROGRESS, 0 }, { "put", "afpPrR", SX_PUT, 'l' }, { "pwd", "", SX_PWD, 'r' }, { "quit", "", SX_QUIT, 0 },
    { "reget", "afpPrR", SX_REGET, 'r' }, { "rename", "l", SX_RENAME, 'r' }, { "reput", "afpPrR", SX_REPUT, 'l' }, { "rm", "", SX_RM, 'r' },
    { "rmdir", "", SX_RMDIR, 'r' }, { "symlink", "", SX_SYMLINK, 'r' }, { "version", "", SX_VERSION, 0 }, { "?", "", SX_HELP, 0 },
    { NULL, NULL, SX_QUIT, 0 }
};

static const char sx_help[] =
    "Available commands:\n"
    "bye                                Quit sftp\n"
    "cd path                            Change remote directory to 'path'\n"
    "chgrp [-h] grp path                Change group of file 'path' to 'grp'\n"
    "chmod [-h] mode path               Change permissions of file 'path' to 'mode'\n"
    "chown [-h] own path                Change owner of file 'path' to 'own'\n"
    "copy oldpath newpath               Copy remote file\n"
    "cp oldpath newpath                 Copy remote file\n"
    "df [-hi] [path]                    Display statistics for current directory or\n"
    "                                   filesystem containing 'path'\n"
    "exit                               Quit sftp\n"
    "get [-afpR] remote [local]         Download file\n"
    "help                               Display this help text\n"
    "lcd path                           Change local directory to 'path'\n"
    "lls [ls-options [path]]            Display local directory listing\n"
    "lmkdir path                        Create local directory\n"
    "ln [-s] oldpath newpath            Link remote file (-s for symlink)\n"
    "lpwd                               Print local working directory\n"
    "ls [-1afhlnrSt] [path]             Display remote directory listing\n"
    "lumask umask                       Set local umask to 'umask'\n"
    "mkdir path                         Create remote directory\n"
    "progress                           Toggle display of progress meter\n"
    "put [-afpR] local [remote]         Upload file\n"
    "pwd                                Display remote working directory\n"
    "quit                               Quit sftp\n"
    "reget [-fpR] remote [local]        Resume download file\n"
    "rename oldpath newpath             Rename remote file\n"
    "reput [-fpR] local [remote]        Resume upload file\n"
    "rm path                            Delete remote file\n"
    "rmdir path                         Remove remote directory\n"
    "symlink oldpath newpath            Symlink remote file\n"
    "version                            Show SFTP version\n"
    "!command                           Execute 'command' in local shell\n"
    "!                                  Escape to local shell\n"
    "?                                  Synonym for help\n";

/* ---- words of a line ---- */

/* The words of LINE. What was quoted keeps a backslash before the characters
   that a pattern would take. Returns NULL after a message. */
static struct sf_args *
sx_words (const char *line)
{
    static struct sf_args words;
    for (int i = 0; i < words.n; i++)
        free (words.v[i]);
    words.n = 0;
    if (strlen (line) >= 8192) {
        sf_say ("string too long");
        return NULL;
    }
    char *word = xmalloc (3 * strlen (line) + 1), *to = word;
    size_t used = 0;
    int quote = 0, inside = 0;
    for (const char *p = line;; p++) {
        if (!quote && (!*p || *p == '#' || isspace ((unsigned char) *p))) {
            if (inside) {
                used += (size_t) (to - word) + 1;
                if (words.n >= 128 || used > 8192) {
                    sf_say ("%s", words.n >= 128 ? "Too many arguments." : "string too long");
                    free (word);
                    return NULL;
                }
                *to = 0;
                sf_arg (&words, "%s", word);
            }
            to = word;
            inside = 0;
            if (!*p || *p == '#')
                break;
            continue;
        }
        if (!*p) {
            sf_say ("Unterminated quoted argument");
            free (word);
            return NULL;
        }
        inside = 1;
        if (!quote && (*p == '"' || *p == '\'')) {
            quote = *p;
        } else if (quote && *p == quote) {
            quote = 0;
        } else if (*p == '\\') {
            if (quote) {
                if (p[1] == quote)
                    *to++ = *++p;
                else {
                    *to++ = '\\';
                    if (p[1] == '\\')
                        *to++ = *++p;
                    else if (p[1] && strchr ("*?[", p[1])) {
                        *to++ = '\\';
                        *to++ = '\\';
                        *to++ = *++p;
                    }
                }
            } else if (p[1]) {
                p++;
                if (strchr ("*?[\\", *p))
                    *to++ = '\\';
                *to++ = *p;
            }
        } else {
            if (quote && strchr ("*?[", *p))
                *to++ = '\\';
            *to++ = *p;
        }
    }
    free (word);
    return &words;
}

/* A word that is one name, not a pattern. */
static char *
sx_name (const char *word)
{
    char *out = xmalloc (strlen (word) + 1), *to = out;
    for (; *word; word++) {
        if (*word == '\\' && word[1] && strchr ("*?[\\", word[1]))
            word++;
        *to++ = *word;
    }
    *to = 0;
    return out;
}

/* ---- listings ---- */

enum { SX_LONG = 1, SX_ONE = 2, SX_ALL = 4, SX_UNSORTED = 8, SX_HUMAN = 16, SX_REVERSE = 32, SX_SIZE = 64, SX_TIME = 128, SX_INODES = 256 };

/* A size in at most three digits and a unit. */
static void
sx_scaled (char *out, size_t room, uint64_t v)
{
    static const char units[] = "BKMGTPE";
    int unit = 0;
    uint64_t scale = 1;
    while (unit < 6 && v / scale >= 1024) {
        scale *= 1024;
        unit++;
    }
    uint64_t whole = v / scale, tenth = 0;
    if (unit)
        tenth = (v % scale / (scale / 1024) * 10 + 512) / 1024;
    if (tenth >= 10) {
        whole++;
        tenth = 0;
    }
    if (!unit)
        snprintf (out, room, "%lluB", (unsigned long long) whole);
    else if (whole >= 100)
        snprintf (out, room, "%llu%c", (unsigned long long) (whole + (tenth >= 5)), units[unit]);
    else
        snprintf (out, room, "%llu.%llu%c", (unsigned long long) whole, (unsigned long long) tenth, units[unit]);
}

static struct sx_id { unsigned id; int group; char *name; } *sx_ids;
static size_t sx_n_ids;

static const char *
sx_id_name (unsigned id, int group)
{
    for (size_t i = 0; i < sx_n_ids; i++)
        if (sx_ids[i].id == id && sx_ids[i].group == group)
            return sx_ids[i].name;
    return NULL;
}

/* Ask for the names of all users and groups in a list that are not known. */
static void
sx_ask_names (const struct sf_list *l)
{
    if (!(sx.c->extensions & SF_X_NAMES))
        return;
    size_t first = sx_n_ids;
    for (size_t i = 0; i < l->n && sx_n_ids - first < 1000; i++)
        for (int group = 0; group < 2; group++) {
            unsigned id = group ? l->e[i].a.gid : l->e[i].a.uid;
            if (sx_id_name (id, group))
                continue;
            sx_ids = xrealloc (sx_ids, (sx_n_ids + 1) * sizeof *sx_ids);
            sx_ids[sx_n_ids++] = (struct sx_id) { id, group, savestring ("") };
        }
    if (sx_n_ids == first)
        return;
    struct sf_buf b = sf_begin (sx.c, SF_EXTENDED), ids[2] = { { 0 }, { 0 } };
    sf_put_text (&b, "users-groups-by-id@openssh.com");
    for (size_t i = first; i < sx_n_ids; i++)
        sf_put_number (&ids[sx_ids[i].group], sx_ids[i].id, 4);
    for (int group = 0; group < 2; group++) {
        sf_put_data (&b, ids[group].p, ids[group].n);
        free (ids[group].p);
    }
    if (sf_ask (sx.c, &b) == SF_EXTENDED_REPLY)
        for (int group = 0; group < 2; group++) {
            size_t n;
            struct sf_buf names = { 0 };
            names.p = (unsigned char *) sf_get_data (&b, &n);
            names.n = n;
            for (size_t i = first; i < sx_n_ids; i++)
                if (sx_ids[i].group == group) {
                    free (sx_ids[i].name);
                    sx_ids[i].name = sf_get_text (&names);
                }
        }
    free (b.p);
}

static void
sx_long_line (const char *name, const struct sf_attr *a, int how)
{
    static const char kinds[] = "?pc?d?b?-?l?s???", rights[] = "rwxrwxrwx";
    char mode[11], size[32], when[32] = "", ids[2][16];
    const char *owner[2];
    mode[0] = kinds[a->mode >> 12 & 15];
    for (int i = 0; i < 9; i++)
        mode[i + 1] = a->mode & 0400 >> i ? rights[i] : '-';
    if (a->mode & S_ISUID)
        mode[3] = a->mode & 0100 ? 's' : 'S';
    if (a->mode & S_ISGID)
        mode[6] = a->mode & 0010 ? 's' : 'S';
    if (a->mode & S_ISVTX)
        mode[9] = a->mode & 0001 ? 't' : 'T';
    mode[10] = 0;
    for (int group = 0; group < 2; group++) {
        snprintf (ids[group], sizeof ids[group], "%u", group ? a->gid : a->uid);
        owner[group] = sx_id_name (group ? a->gid : a->uid, group);
        if (!owner[group] || !*owner[group])
            owner[group] = ids[group];
    }
    if (how & SX_HUMAN)
        sx_scaled (size, sizeof size, a->size);
    else
        snprintf (size, sizeof size, "%llu", (unsigned long long) a->size);
    time_t at = a->mtime, now = time (NULL);
    struct tm *t = localtime (&at);
    if (t)
        strftime (when, sizeof when, now - at > 365 * 86400 / 2 || at > now ? "%b %e  %Y" : "%b %e %H:%M", t);
    sf_show ("%s    ? %-8s %-8s %8s %s %s\n", mode, owner[0], owner[1], size, when, name);
}

static int sx_order;
struct sx_line { char *name; const struct sf_attr *a; size_t at; };

static int
sx_compare (const void *a, const void *b)
{
    const struct sx_line *x = a, *y = b;
    int d;
    if (sx_order & SX_SIZE)
        d = x->a->size > y->a->size ? -1 : x->a->size < y->a->size;
    else if (sx_order & SX_TIME)
        d = x->a->mtime > y->a->mtime ? -1 : x->a->mtime < y->a->mtime;
    else
        d = strcmp (x->name, y->name);
    if (sx_order & SX_REVERSE)
        d = -d;
    return d ? d : x->at < y->at ? -1 : x->at > y->at;
}

/* Print the lines in columns, long, or one by one. WIDEST counts for a name. */
static void
sx_show (struct sx_line *lines, size_t n, size_t widest, int how)
{
    if (!(how & SX_UNSORTED)) {
        sx_order = how;
        qsort (lines, n, sizeof *lines, sx_compare);
    }
    size_t width = sf_width (1), columns = width / (widest + 2), at = 0;
    if (!columns)
        columns = 1;
    int cell = width / columns;
    for (size_t i = 0; i < n && !sf_interrupted; i++) {
        if (how & SX_LONG)
            sx_long_line (lines[i].name, lines[i].a, how);
        else if (how & SX_ONE)
            sf_show ("%s\n", lines[i].name);
        else {
            sf_show ("%-*s", cell, lines[i].name);
            if (++at >= columns) {
                at = 0;
                putchar ('\n');
            }
        }
    }
    if (at)
        putchar ('\n');
}

/* The part of PATH behind the folder BASE, when it is given. */
static const char *
sx_strip (const char *path, const char *base)
{
    size_t n = base ? strlen (base) : 0;
    if (!n || strncmp (path, base, n))
        return path;
    if (base[n - 1] != '/' && path[n] && path[n] != '/')
        return path;
    path += n;
    if (*path == '/')
        path++;
    return path;
}

static int
sx_list_dir (const char *path, const char *base, int how)
{
    struct sf_list l;
    if (sf_read_dir (sx.c, path, &l, 0))
        return -1;
    struct sx_line *lines = xmalloc ((l.n + 1) * sizeof *lines);
    size_t n = 0, widest = 0, before = strlen (sx_strip (path, base));
    if (how & SX_LONG)
        sx_ask_names (&l);
    /* Sort by the name in the folder, and only then add the folder. */
    for (size_t i = 0; i < l.n; i++) {
        if (*l.e[i].name == '.' && !(how & SX_ALL))
            continue;
        if (strlen (l.e[i].name) > widest)
            widest = strlen (l.e[i].name);
        char *full = sf_join (path, l.e[i].name);
        lines[n] = (struct sx_line) { savestring (sx_strip (full, base)), &l.e[i].a, n };
        n++;
        free (full);
    }
    sx_show (lines, n, widest + before, how);
    for (size_t i = 0; i < n; i++)
        free (lines[i].name);
    free (lines);
    sf_free_list (&l);
    return 0;
}

static int
sx_list (const char *path, const char *base, int how)
{
    struct sf_found f = sf_glob (sx.c, path, SF_MARK | SF_BRACES | (how & (SX_UNSORTED | SX_SIZE | SX_TIME) ? 0 : SF_SORT));
    int bad = 0;
    if (!f.matched) {
        if (!sf_interrupted)
            sf_say ("Can't ls: \"%s\" not found", path);
        bad = -1;
    } else if (f.l.n == 1 && sf_is_dir (&f.l.e[0].a))
        bad = sx_list_dir (f.l.e[0].name, base, how);
    else {
        struct sx_line *lines = xmalloc ((f.l.n + 1) * sizeof *lines);
        size_t widest = 0;
        if (how & SX_LONG)
            sx_ask_names (&f.l);
        for (size_t i = 0; i < f.l.n; i++) {
            if (strlen (f.l.e[i].name) > widest)
                widest = strlen (f.l.e[i].name);
            lines[i] = (struct sx_line) { (char *) sx_strip (f.l.e[i].name, base), &f.l.e[i].a, i };
        }
        sx_show (lines, f.l.n, widest, how);
        free (lines);
    }
    sf_free_list (&f.l);
    return bad;
}

static int
sx_space (const char *path, int how)
{
    if (!(sx.c->extensions & SF_X_STATVFS)) {
        sf_say ("Server does not support statvfs@openssh.com extension");
        return -1;
    }
    struct sf_buf b = sf_begin (sx.c, SF_EXTENDED);
    sf_put_text (&b, "statvfs@openssh.com");
    sf_put_text (&b, path);
    if (sf_ask (sx.c, &b) != SF_EXTENDED_REPLY) {
        free (b.p);
        return -1;
    }
    uint64_t v[11];
    for (int i = 0; i < 11; i++)
        v[i] = sf_get_number (&b, 8);
    free (b.p);
    /* The fragment size, then all, free and available blocks and files. */
    uint64_t unit = v[1], *part = how & SX_INODES ? v + 5 : v + 2, shown[4] = { part[0], part[0] - part[1], part[2], part[1] };
    char full[32];
    if (part[0])
        snprintf (full, sizeof full, "%11llu%%", (unsigned long long) (100 * shown[1] / part[0]));
    else
        snprintf (full, sizeof full, "%11s", "ERR");
    if (how & SX_INODES) {
        printf ("     Inodes        Used       Avail      (root)    %%Capacity\n");
        printf ("%11llu %11llu %11llu %11llu %s\n", (unsigned long long) shown[0], (unsigned long long) shown[1],
                (unsigned long long) shown[2], (unsigned long long) shown[3], full);
    } else if (how & SX_HUMAN) {
        char text[4][32];
        for (int i = 0; i < 4; i++) {
            sx_scaled (text[i], sizeof text[i] - 1, shown[i] * unit);
            strcat (text[i], "B");
        }
        printf ("    Size     Used    Avail   (root)    %%Capacity\n");
        printf ("%8s %8s %8s %8s %s\n", text[0], text[1], text[2], text[3], full);
    } else {
        printf ("        Size         Used        Avail       (root)    %%Capacity\n");
        for (int i = 0; i < 4; i++)
            printf ("%12llu ", (unsigned long long) (shown[i] / 1024 * unit + shown[i] % 1024 * unit / 1024));
        printf ("%s\n", full);
    }
    return 0;
}

/* ---- commands on files ---- */

static int
sx_copy (const char *from, const char *to)
{
    struct sf_attr a;
    struct sf_buf in, out;
    if (!(sx.c->extensions & SF_X_COPY)) {
        sf_say ("Server does not support copy-data extension");
        return -1;
    }
    if (sf_look (sx.c, SF_STAT, from, &a, 0))
        return -1;
    if (a.flags & SF_HAS_MODE && !S_ISREG (a.mode)) {
        sf_say ("Cannot copy non-regular file: %s", from);
        return -1;
    }
    unsigned status = sf_open (sx.c, from, SF_FOR_READ, NULL, &in);
    if (status) {
        sf_say ("remote open(\"%s\"): %s", from, sf_error (status));
        return -1;
    }
    /* Emptied first only if it is another file for certain: looked at before
       the source, it is longer. If not, the copy leaves nothing of it. */
    uint64_t had = sf_old_size (sx.c, to);
    struct ce_side source = sf_side_there (sx.c, SF_STAT, from, strlen (from));
    if (had && (had == UINT64_MAX || !source.has_size)) {
        sf_say ("Cannot copy over \"%s\": the server does not tell the size of the files", to);
        sf_close (sx.c, &in);
        return -1;
    }
    int over = source.size >= had;
    a.mode = a.flags & SF_HAS_MODE ? a.mode & 0777 : 0666;
    a.flags = SF_HAS_MODE;
    if ((status = sf_open (sx.c, to, SF_FOR_WRITE | SF_CREATE | (over ? 0 : SF_TRUNCATE), &a, &out))) {
        sf_say ("remote open(\"%s\"): %s", to, sf_error (status));
        sf_close (sx.c, &in);
        return -1;
    }
    struct sf_buf b = sf_begin (sx.c, SF_EXTENDED);
    sf_put_text (&b, "copy-data");
    sf_put_data (&b, in.p, in.n);
    sf_put_number (&b, 0, 8);
    sf_put_number (&b, 0, 8);           /* to the end */
    sf_put_data (&b, out.p, out.n);
    sf_put_number (&b, 0, 8);
    if ((status = sf_ask_status (sx.c, &b)))
        sf_say ("Couldn't copy file \"%s\" to \"%s\": %s", from, to, sf_error (status));
    else if (had && over) {
        /* The source got smaller meanwhile. How much of it was copied is not
           known, and it can be the only copy by now: nothing is cut. */
        struct ce_side there = sf_side_there (sx.c, SF_FSTAT, out.p, out.n);
        source = sf_side_there (sx.c, SF_FSTAT, in.p, in.n);
        if (there.has_size && source.has_size && source.size < there.size) {
            sf_say (CE_MIXED_TEXT, to);
            status = SF_FAILURE;
        }
    }
    sf_close (sx.c, &in);
    sf_close (sx.c, &out);
    return status ? -1 : 0;
}

/* A request with two names. EXTENSION is NULL for one of the protocol itself. */
static unsigned
sx_two (int type, const char *extension, const char *from, const char *to)
{
    struct sf_buf b = sf_begin (sx.c, extension ? SF_EXTENDED : type);
    if (extension)
        sf_put_text (&b, extension);
    sf_put_text (&b, from);
    sf_put_text (&b, to);
    return sf_ask_status (sx.c, &b);
}

static int
sx_link (int symbolic, const char *from, const char *to)
{
    if (!symbolic && !(sx.c->extensions & SF_X_HARDLINK)) {
        sf_say ("Server does not support hardlink@openssh.com extension");
        return -1;
    }
    unsigned status = symbolic ? sx_two (SF_SYMLINK, NULL, from, to) : sx_two (0, "hardlink@openssh.com", from, to);
    if (status)
        sf_say ("remote %s \"%s\" to \"%s\": %s", symbolic ? "symlink file" : "link", from, to, sf_error (status));
    return status ? -1 : 0;
}

static int
sx_get (const char *pattern, const char *to, int how)
{
    char *path = sf_absolute (pattern, sx.there);
    struct sf_found f = sf_glob (sx.c, path, SF_MARK | SF_SORT);
    int bad = 0, several = f.l.n > 1 && to && !sf_local_dir (to);
    if (!f.matched) {
        if (!sf_interrupted)
            sf_say ("File \"%s\" not found.", path);
        bad = -1;
    } else if (several) {
        sf_say ("Multiple source paths, but destination \"%s\" is not a directory", to);
        bad = -1;
    }
    for (size_t i = 0; f.matched && !several && i < f.l.n && !sf_interrupted; i++) {
        const char *from = f.l.e[i].name;
        char *base = sf_base (from), *local;
        if (to && (f.l.n > 1 || sf_local_dir (to)))
            local = sf_join (to, base);
        else
            local = savestring (to ? to : base);
        if (!sx.quiet)
            sf_show (how & SF_RESUME ? "Resuming %s to %s\n" : "Fetching %s to %s\n", from, local);
        if (sf_ends_in_slash (from) && sx.tree ? sf_download_dir (sx.c, from, local, NULL, how | SF_TELL) : sf_download (sx.c, from, local, NULL, how))
            bad = -1;
        free (local);
        free (base);
    }
    sf_free_list (&f.l);
    free (path);
    return bad;
}

static int
sx_put (const char *pattern, const char *to, int how)
{
    struct sf_found f = sf_glob (NULL, pattern, SF_MARK | SF_SORT);
    char *there = to ? sf_absolute (to, sx.there) : NULL;
    int bad = 0, into = there && sf_remote_dir (sx.c, there);
    if (!f.matched) {
        sf_say ("stat %s: %s", f.l.e[0].name, strerror (ENOENT));
        bad = -1;
    } else if (f.l.n > 1 && there && !into) {
        sf_say ("Multiple paths match, but destination \"%s\" is not a directory", there);
        bad = -1;
    } else
        for (size_t i = 0; i < f.l.n && !sf_interrupted; i++) {
            const char *from = f.l.e[i].name;
            struct stat st;
            if (stat (from, &st)) {
                sf_say ("stat %s: %s", from, strerror (errno));
                bad = -1;
                continue;
            }
            char *base = sf_base (from), *remote;
            if (!there)
                remote = sf_absolute (base, sx.there);
            else
                remote = f.l.n > 1 || into ? sf_join (there, base) : savestring (there);
            if (!sx.quiet)
                sf_show (how & SF_RESUME ? "Resuming upload of %s to %s\n" : "Uploading %s to %s\n", from, remote);
            if (sf_ends_in_slash (from) && sx.tree ? sf_upload_dir (sx.c, from, remote, how | SF_TELL) : sf_upload (sx.c, from, remote, how))
                bad = -1;
            free (remote);
            free (base);
        }
    sf_free_list (&f.l);
    free (there);
    return bad;
}

/* rm, chmod, chown and chgrp: something for every file of a pattern. Where an
   error ends the session, as in a batch, the first one ends this too. */
static int
sx_each (enum sx_what what, const char *pattern, unsigned number, int link, int stop)
{
    char *path = sf_absolute (pattern, sx.there);
    struct sf_found f = sf_glob (sx.c, path, SF_SORT);
    int bad = 0;
    for (size_t i = 0; i < f.l.n && !sf_interrupted && !(bad && stop); i++) {
        const char *name = f.l.e[i].name;
        struct sf_attr a = { .flags = SF_HAS_MODE, .mode = number };
        if (what == SX_RM) {
            if (!sx.quiet)
                sf_show ("Removing %s\n", name);
            unsigned status = sf_path_request (sx.c, SF_REMOVE, name);
            if (status) {
                sf_say ("remote delete %s: %s", name, sf_error (status));
                bad = -1;
            }
            continue;
        }
        if (what != SX_CHMOD) {
            struct sf_attr now;
            if (sf_look (sx.c, link ? SF_LSTAT : SF_STAT, name, &now, 0)) {
                bad = -1;
                continue;
            }
            if (!(now.flags & SF_HAS_OWNER)) {
                sf_say ("Can't get current ownership of remote file \"%s\"", name);
                bad = -1;
                continue;
            }
            a = (struct sf_attr) { .flags = SF_HAS_OWNER, .uid = what == SX_CHOWN ? number : now.uid, .gid = what == SX_CHGRP ? number : now.gid };
        }
        if (!sx.quiet)
            sf_show ("Changing %s on %s\n", what == SX_CHMOD ? "mode" : what == SX_CHOWN ? "owner" : "group", name);
        if (sf_set (sx.c, name, &a, link))
            bad = -1;
    }
    sf_free_list (&f.l);
    free (path);
    return bad;
}

static int
sx_cd (const char *to)
{
    struct sf_attr a;
    char *path = to && *to ? sf_absolute (to, sx.there) : savestring (sx.home), *full = sf_real (sx.c, path, 0);
    free (path);
    if (!full)
        return -1;
    if (sf_look (sx.c, SF_STAT, full, &a, 0)) {
        free (full);
        return -1;
    }
    if (a.flags & SF_HAS_MODE && !S_ISDIR (a.mode)) {
        sf_say ("Can't change directory: \"%s\" is not a directory", full);
        free (full);
        return -1;
    }
    free (sx.there);
    sx.there = full;
    return 0;
}

/* A command of this host. ^C is for it alone. */
static void
sx_local (const char *command)
{
    int status;
    fflush (stdout);
    struct sigaction ignore = { .sa_handler = SIG_IGN }, before;
    sigaction (SIGINT, &ignore, &before);
    pid_t pid = fork ();
    if (!pid)
        sf_become_shell (command);
    if (pid < 0)
        sf_die ("Couldn't fork: %s", strerror (errno));
    while (waitpid (pid, &status, 0) < 0 && errno == EINTR)
        ;
    sigaction (SIGINT, &before, NULL);
    if (WIFSIGNALED (status))
        sf_say ("Shell exited abnormally");
    else if (WEXITSTATUS (status))
        sf_say ("Shell exited with status %d", WEXITSTATUS (status));
}

/* ---- one line ---- */

static int
sx_need (const char *format, const char *name)
{
    sf_say (format, name);
    return -1;
}

enum { SX_DONE = 0, SX_FAILED = -1, SX_END = 1 };

/* Do what LINE says. STOP: an error ends the session. TELL: repeat the line. */
static int
sx_do (const char *line, int stop, int tell)
{
    const char *p = line;
    int bad = -1;
    p += strspn (p, " \t\r\n");
    for (;; p++)
        if (*p == '-')
            stop = 0;
        else if (*p == '@')
            tell = 0;
        else
            break;
    p += strspn (p, " \t\r\n");
    if (*p == '!') {
        for (p++; isspace ((unsigned char) *p); p++)
            ;
        if (tell)
            sf_show ("sftp> %s\n", line);
        sx_local (*p ? p : NULL);
        return SX_DONE;
    }
    struct sf_args *words = sx_words (p);
    const struct sx_command *c = sx_commands;
    if (!words)
        goto ready;
    if (!words->n) {
        if (tell)
            sf_show ("sftp> %s\n", line);
        return SX_DONE;
    }
    while (c->name && strcasecmp (c->name, words->v[0]))
        c++;
    if (!c->name) {
        sf_say ("Invalid command.");
        goto ready;
    }
    struct sf_options o = { words->v, words->n, 1, NULL };
    const char *name = c->what == SX_LS ? "ls" : c->name;
    int how = 0, link = 0;
    int preserve = sx.preserve, tree = sx.tree, resume = sx.resume, sync = sx.sync;
    while (c->options && ((o.in && *o.in) || (o.at < o.n && o.v[o.at][0] == '-' && o.v[o.at][1]))) {
        if (!o.in || !*o.in) {
            if (!strcmp (o.v[o.at], "--")) {
                o.at++;
                break;
            }
            o.in = o.v[o.at++] + 1;
        }
        int ch = *o.in++;
        if (!strchr (c->options, ch)) {
            sf_say ("%s: Invalid flag -%c", name, ch);
            goto ready;
        }
        if (c->what == SX_LS || c->what == SX_DF)
            switch (ch) {
            case '1': how = (how & ~SX_LONG) | SX_ONE; break;
            case 'l': case 'n': how = (how & ~SX_ONE) | SX_LONG; break;
            case 'a': how |= SX_ALL; break;
            case 'f': how |= SX_UNSORTED; break;
            case 'h': how |= SX_HUMAN; break;
            case 'i': how |= SX_INODES; break;
            case 'r': how |= SX_REVERSE; break;
            case 'S': how = (how & ~SX_TIME) | SX_SIZE; break;
            case 't': how = (how & ~SX_SIZE) | SX_TIME; break;
            }
        else
            switch (ch) {
            case 'a': resume = 1; break;
            case 'f': sync = 1; break;
            case 'p': case 'P': preserve = 1; break;
            case 'r': case 'R': tree = 1; break;
            case 'h': case 's': case 'l': link = 1; break;
            }
    }
    int n = words->n - o.at;
    char **v = words->v + o.at;
    long long number = 0;
    enum sx_what what = c->what;
    switch (what) {
    case SX_GET: case SX_REGET: case SX_PUT: case SX_REPUT:
        if (n < 1) {
            sx_need ("You must specify at least one path after a %s command.", name);
            goto ready;
        }
        break;
    case SX_LINK: case SX_SYMLINK: case SX_RENAME: case SX_COPY:
        if (n < 2) {
            sx_need ("You must specify two paths after a %s command.", name);
            goto ready;
        }
        break;
    case SX_RM: case SX_MKDIR: case SX_RMDIR: case SX_LMKDIR:
        if (n < 1) {
            sx_need ("You must specify a path after a %s command.", name);
            goto ready;
        }
        break;
    case SX_LUMASK: case SX_CHMOD: case SX_CHOWN: case SX_CHGRP: {
        char *end = NULL;
        errno = 0;
        if (n && isdigit ((unsigned char) v[0][*v[0] == '+']))
            number = strtoll (v[0], &end, what == SX_LUMASK || what == SX_CHMOD ? 8 : 0);
        if (!end || *end || errno || number > UINT_MAX) {
            sx_need ("You must supply a numeric argument to the %s command.", name);
            goto ready;
        }
        if (what != SX_LUMASK && n < 2) {
            sx_need ("You must specify a path after a %s command.", name);
            goto ready;
        }
        break;
    }
    default:
        break;
    }
    if (tell)
        sf_show ("sftp> %s\n", line);
    tell = 0;
    char *one = n > 0 ? sx_name (v[0]) : NULL, *two = n > 1 ? sx_name (v[1]) : NULL, *a = NULL, *b = NULL;
    if (one && !*one) {
        free (one);
        one = NULL;
    }
    if (two && !*two) {
        free (two);
        two = NULL;
    }
    int old_tree = sx.tree, flags = (preserve ? SF_PRESERVE : 0) | (resume || what == SX_REGET || what == SX_REPUT ? SF_RESUME : 0) | (sync ? SF_SYNC : 0);
    unsigned status;
    bad = 0;
    sf_interrupted = 0;
    switch (what) {
    case SX_QUIT:
        free (one);
        free (two);
        return SX_END;
    case SX_HELP:
        fputs (sx_help, stdout);
        break;
    case SX_VERSION:
        printf ("SFTP protocol version %u\n", sx.c->version);
        break;
    case SX_PROGRESS:
        sf_how.meter = !sf_how.meter;
        printf ("Progress meter %s\n", sf_how.meter ? "enabled" : "disabled");
        break;
    case SX_PWD:
        sf_show ("Remote working directory: %s\n", sx.there);
        break;
    case SX_LPWD: {
        char *here = getcwd (NULL, 0);
        if (here)
            sf_show ("Local working directory: %s\n", here);
        else {
            sf_say ("Couldn't get local cwd: %s", strerror (errno));
            bad = -1;
        }
        free (here);
        break;
    }
    case SX_LCD: {
        struct passwd *pw = one ? NULL : getpwuid (getuid ());
        const char *to = one ? one : pw ? pw->pw_dir : "/";
        if (chdir (to)) {
            sf_say ("Couldn't change local directory to \"%s\": %s", to, strerror (errno));
            bad = -1;
        }
        break;
    }
    case SX_LMKDIR:
        if (mkdir (one ? one : "", 0777)) {
            sf_say ("Couldn't create local directory \"%s\": %s", one ? one : "", strerror (errno));
            bad = -1;
        }
        break;
    case SX_LUMASK:
        umask (number & 0777);
        printf ("Local umask: %03llo\n", (unsigned long long) number);
        break;
    case SX_LLS: {
        while (*p && !isspace ((unsigned char) *p))
            p++;
        while (isspace ((unsigned char) *p))
            p++;
        char *command = sf_fmt ("ls%s%s", *p ? " " : "", p);
        sx_local (command);
        free (command);
        break;
    }
    case SX_CD:
        bad = sx_cd (one);
        break;
    case SX_LS:
        if (!one)
            bad = sx_list_dir (sx.there, sx.there, how);
        else {
            a = sf_absolute (v[0], sx.there);
            bad = sx_list (a, *v[0] == '/' ? NULL : sx.there, how);
        }
        break;
    case SX_DF:
        a = one ? sf_absolute (one, sx.there) : savestring (sx.there);
        bad = sx_space (a, how);
        break;
    case SX_MKDIR:
        a = sf_absolute (one ? one : "", sx.there);
        bad = sf_mkdir (sx.c, a, 0777, 0);
        break;
    case SX_RMDIR:
        a = sf_absolute (one ? one : "", sx.there);
        if ((status = sf_path_request (sx.c, SF_RMDIR, a))) {
            sf_say ("remote rmdir \"%s\": %s", a, sf_error (status));
            bad = -1;
        }
        break;
    case SX_RENAME: {
        int posix = sx.c->extensions & SF_X_POSIX_RENAME && !link;
        a = sf_absolute (one ? one : "", sx.there);
        b = sf_absolute (two ? two : "", sx.there);
        if ((status = sx_two (SF_RENAME, posix ? "posix-rename@openssh.com" : NULL, a, b))) {
            sf_say ("remote rename \"%s\" to \"%s\": %s", a, b, sf_error (status));
            bad = -1;
        }
        break;
    }
    case SX_LINK: case SX_SYMLINK:
        if (what == SX_SYMLINK)
            link = 1;
        a = link ? savestring (one ? one : "") : sf_absolute (one ? one : "", sx.there);
        b = sf_absolute (two ? two : "", sx.there);
        bad = sx_link (link, a, b);
        break;
    case SX_COPY:
        a = sf_absolute (one ? one : "", sx.there);
        b = sf_absolute (two ? two : "", sx.there);
        bad = sx_copy (a, b);
        break;
    case SX_RM:
        bad = sx_each (what, v[0], 0, 0, stop);
        break;
    case SX_CHMOD: case SX_CHOWN: case SX_CHGRP:
        bad = sx_each (what, v[1], number, link, stop);
        break;
    case SX_GET: case SX_REGET:
        sx.tree = tree;
        bad = sx_get (v[0], two, flags);
        break;
    case SX_PUT: case SX_REPUT:
        sx.tree = tree;
        bad = sx_put (v[0], two, flags);
        break;
    default:
        break;
    }
    sx.tree = old_tree;
    free (one);
    free (two);
    free (a);
    free (b);
ready:
    if (tell)
        sf_show ("sftp> %s\n", line);
    /* A command that was interrupted is no reason to end the session. */
    return bad && stop ? SX_FAILED : SX_DONE;
}

/* ---- the terminal ---- */

static void
sx_interrupt (int number)
{
    (void) number;
    sf_interrupted = 1;
    if (write (2, "\rInterrupt  \n", 13) < 0)
        return;
}

static int sx_n_offered;
static char **sx_offered;

static char *
sx_offer (const char *text, int state)
{
    static int at;
    (void) text;
    if (!state)
        at = 0;
    if (at >= sx_n_offered)
        return NULL;
    char *name = sx_offered[at++];      /* savestring looks at it twice */
    return savestring (name);
}

static void
sx_add_offer (const char *name)
{
    sx_offered = xrealloc (sx_offered, (sx_n_offered + 1) * sizeof *sx_offered);
    sx_offered[sx_n_offered++] = savestring (name);
}

/* Names for the word that ends at END: commands first, then files. */
static char **
sx_complete (const char *text, int start, int end)
{
    (void) end;
    for (int i = 0; i < sx_n_offered; i++)
        free (sx_offered[i]);
    sx_n_offered = 0;
    rl_attempted_completion_over = 1;
    rl_filename_completion_desired = 0;
    char *before = strndup (rl_line_buffer, start);
    char *first = before + strspn (before, " \t-@");
    if (!*first) {
        for (const struct sx_command *c = sx_commands; c->name; c++)
            if (!strncasecmp (c->name, text, strlen (text)))
                sx_add_offer (c->name);
    } else {
        first[strcspn (first, " \t")] = 0;
        const struct sx_command *c = sx_commands;
        while (c->name && strcasecmp (c->name, first))
            c++;
        /* The second name of a transfer is on the other side. */
        int side = c->name ? c->complete : 0, words = 0;
        for (const char *p = rl_line_buffer + (first - before) + strlen (first); p < rl_line_buffer + start;) {
            while (p < rl_line_buffer + start && isspace ((unsigned char) *p))
                p++;
            if (p < rl_line_buffer + start && *p != '-')
                words++;
            while (p < rl_line_buffer + start && !isspace ((unsigned char) *p))
                p++;
        }
        if (words && c->name && (c->what == SX_GET || c->what == SX_REGET || c->what == SX_PUT || c->what == SX_REPUT))
            side = side == 'r' ? 'l' : 'r';
        if (side) {
            char *plain = sf_plain (text), *cut = strrchr (plain, '/');
            size_t n = cut ? (size_t) (cut + 1 - plain) : 0;
            char *dir = n ? strndup (plain, n) : savestring (""), *path = side == 'r' ? sf_absolute (dir, sx.there) : savestring (*dir ? dir : ".");
            struct sf_list l;
            struct sf_conn *c2 = side == 'r' ? sx.c : NULL;
            if (!(c2 ? sf_read_dir (c2, path, &l, 1) : sf_glob_dir (NULL, path, &l))) {
                for (size_t i = 0; i < l.n; i++) {
                    const char *name = l.e[i].name;
                    if (strncmp (name, plain + n, strlen (plain + n)) || (*name == '.' && plain[n] != '.'))
                        continue;
                    char *full = sf_join (path, name), *out = xmalloc (2 * strlen (dir) + 2 * strlen (name) + 2), *to = out;
                    struct sf_attr a;
                    for (const char *q = dir; *q; *to++ = *q++)
                        if (strchr (" \t\"'\\#*?[", *q))
                            *to++ = '\\';
                    for (const char *q = name; *q; *to++ = *q++)
                        if (strchr (" \t\"'\\#*?[", *q))
                            *to++ = '\\';
                    if (!sf_glob_look (c2, full, &a, 1) && sf_is_dir (&a))
                        *to++ = '/';
                    *to = 0;
                    sx_add_offer (out);
                    free (out);
                    free (full);
                }
                sf_free_list (&l);
            }
            free (path);
            free (dir);
            free (plain);
        }
    }
    free (before);
    if (!sx_n_offered)
        return NULL;
    char **list = rl_completion_matches (text, sx_offer);
    size_t n = list && list[0] ? strlen (list[0]) : 0;
    /* A folder may go on, any other name is complete. */
    rl_completion_append_character = n && list[0][n - 1] == '/' ? 0 : ' ';
    if (list && list[1])
        rl_filename_completion_desired = 0;
    return list;
}

static int
sx_quoted (char *line, int at)
{
    return at > 0 && line[at - 1] == '\\' && !sx_quoted (line, at - 1);
}

/* Without a program name before them, names below a folder show without it. */
static void
sx_matches (char **matches, int n, int longest)
{
    size_t skip = 0;
    if (n) {
        const char *cut = strrchr (matches[0], '/');
        skip = cut ? cut + 1 - matches[0] : 0;
    }
    (void) longest;
    size_t widest = 0;
    for (int i = 1; i <= n; i++)
        if (strlen (matches[i]) - skip > widest)
            widest = strlen (matches[i]) - skip;
    int columns = sf_width (1) / (int) (widest + 2);
    if (columns < 1)
        columns = 1;
    rl_crlf ();
    for (int i = 1; i <= n; i++) {
        fprintf (rl_outstream, "%-*s  ", (int) widest, matches[i] + skip);
        if (i % columns == 0 || i == n)
            rl_crlf ();
    }
    rl_forced_update_display ();
}

static volatile sig_atomic_t sx_line_ended;

/* A character from the terminal. ^C ends the line as Enter does. */
static int
sx_character (FILE *in)
{
    unsigned char ch;
    for (;;) {
        ssize_t n = sx_line_ended ? -1 : read (fileno (in), &ch, 1);
        if (n > 0)
            return ch;
        if (sx_line_ended)
            return '\n';
        if (!n || errno != EINTR)
            return EOF;
    }
}

static void
sx_prompt_interrupt (int number)
{
    (void) number;
    sx_line_ended = 1;
}

/* A line from the terminal, or NULL at the end. ^C gives an empty one. */
static char *
sx_ask (void)
{
    static int ready;
    if (!ready) {
        ready = 1;
        rl_readline_name = "sftp";
        clear_history ();
        rl_attempted_completion_function = sx_complete;
        rl_completion_entry_function = NULL;
        rl_basic_word_break_characters = " \t";
        rl_completer_word_break_characters = " \t";
        rl_completer_quote_characters = "\"'";
        rl_char_is_quoted_p = sx_quoted;
        rl_filename_quote_characters = NULL;
        rl_directory_rewrite_hook = NULL;
        rl_ignore_some_completions_function = NULL;
        rl_completion_display_matches_hook = sx_matches;
        rl_startup_hook = NULL;
        rl_pre_input_hook = NULL;
        rl_event_hook = NULL;
        rl_signal_event_hook = NULL;
        rl_getc_function = sx_character;
        rl_catch_signals = 0;
        rl_instream = stdin;
        rl_outstream = stdout;
        rl_variable_bind ("enable-bracketed-paste", "off");
        rl_variable_bind ("show-all-if-ambiguous", "on");
    }
    struct sigaction act = { .sa_handler = sx_prompt_interrupt }, before;
    sx_line_ended = 0;
    sigaction (SIGINT, &act, &before);
    char *line = readline ("sftp> ");
    sigaction (SIGINT, &before, NULL);
    if (sx_line_ended) {
        free (line);
        return savestring ("");
    }
    if (line && *line)
        add_history (line);
    return line;
}

/* ---- the command ---- */

static const char sx_usage[] =
    "usage: sftp [-46AaCfNpqrv] [-B buffer_size] [-b batchfile] [-c cipher]\n"
    "          [-D sftp_server_command] [-F ssh_config] [-i identity_file]\n"
    "          [-J destination] [-l limit] [-o ssh_option] [-P port]\n"
    "          [-R num_requests] [-S program] [-s subsystem | sftp_server]\n"
    "          [-X sftp_option] destination\n";

static void
sx_show_usage (void)
{
    fputs (sx_usage, stderr);
    fflush (stderr);
    sf_quit (1);
}

static int
sx_session (const char *path, const char *to, FILE *in, int batch, int meter)
{
    int tty = !batch && isatty (0), result = SX_DONE;
    if (!(sx.there = sf_real (sx.c, ".", 0)))
        sf_die ("Need cwd");
    sx.home = savestring (sx.there);
    if (path && *path) {
        char *full = sf_absolute (path, sx.there);
        if (!to && sf_remote_dir (sx.c, full)) {
            if (!sx.quiet)
                sf_show ("Changing to: %s\n", full);
            char *line = sf_fmt ("cd \"%s\"", full);
            result = sx_do (line, 1, 0);
            free (line);
            if (result == SX_FAILED)
                return -1;
        } else {
            /* As on Debian, the path goes through the rules for words. */
            char *line = sf_fmt ("get%s %s%s%s", sx.resume ? " -a" : "", full, to ? " " : "", to ? to : "");
            result = sx_do (line, 1, 0);
            free (line);
            return result == SX_FAILED ? -1 : 0;
        }
        free (full);
    }
    setvbuf (stdout, NULL, _IOLBF, 0);
    sf_how.meter = meter && tty;
    struct sigaction act = { .sa_handler = sx_interrupt };
    char buffer[8192], *line = NULL;
    for (;;) {
        if (tty) {
            sf_interrupted = 0;
            fflush (stdout);
            free (line);
            line = sx_ask ();
            if (!line) {
                putchar ('\n');
                break;
            }
        } else {
            /* Never execute the suffix of an oversized line as a new command. */
            size_t n = 0;
            int ch;
            while ((ch = getc (in)) != EOF && ch != '\n') {
                if (!ch || n == sizeof buffer - 1) {
                    sf_say ("%s", ch ? "string too long" : "Invalid command.");
                    return -1;
                }
                buffer[n++] = ch;
            }
            if (ch == EOF && !n)
                break;
            buffer[n] = 0;
            line = buffer;
        }
        sigaction (SIGINT, &act, NULL);
        result = sx_do (line, batch, !tty);
        if (result != SX_DONE)
            break;
    }
    return result == SX_FAILED ? -1 : 0;
}

static void
sx_main (int argc, char **argv)
{
    struct sf_args ssh = { 0 };
    struct sf_options o = { argv, argc, 1, NULL };
    struct sf_place place = { 0 };
    struct sf_conn c;
    FILE *in = stdin;
    char *value, *program = NULL, *direct = NULL, *subsystem = NULL, *to = NULL;
    int ch, batch = 0, noisy = 0, port = 0, quiet = 0;
    bos_hold_std_files ();              /* for the ssh this one starts too */
    sf_how.prefix = "";
    memset (&sx, 0, sizeof sx);
    sf_arg (&ssh, "ssh");
    sf_arg (&ssh, "-oForwardX11 no");
    sf_arg (&ssh, "-oPermitLocalCommand no");
    sf_arg (&ssh, "-oClearAllForwardings yes");
    sf_arg (&ssh, "-oControlMaster no");
    while ((ch = sf_option (&o, "1246AafhNpqrvCc:D:i:l:o:s:S:b:B:F:J:P:R:X:", &value)))
        switch (ch) {
        case '1': sf_die ("SSH protocol v.1 is no longer supported");
        case '2': break;
        case '4': case '6': case 'A': case 'C':
            sf_arg (&ssh, "-%c", ch);
            break;
        case 'F': case 'J': case 'c': case 'i': case 'o':
            sf_arg (&ssh, "-%c", ch);
            sf_arg (&ssh, "%s", value);
            break;
        case 'q':
            quiet = 1;
            sf_arg (&ssh, "-q");
            break;
        case 'v':
            if (sf_how.verbose++ < 3)
                sf_arg (&ssh, "-v");
            break;
        case 'P':
            if (!(port = ssh_option_port (value)))
                sf_die ("Bad port \"%s\"\n", value);
            break;
        case 'a': sx.resume = 1; break;
        case 'f': sx.sync = 1; break;
        case 'p': sx.preserve = 1; break;
        case 'r': sx.tree = 1; break;
        case 'N': noisy = 1; break;
        case 'D': direct = value; break;
        case 'S': program = value; break;
        case 's': subsystem = value; break;
        case 'l': {
            long long v = sf_number (value, 1, 100 * 1024 * 1024);
            if (v < 0)
                sx_show_usage ();
            sf_how.bits = v * 1024;
            break;
        }
        case 'b':
            if (batch)
                sf_die ("Batch file already specified.");
            if (strcmp (value, "-") && !(in = fopen (value, "re")))
                sf_die ("%s (%s).", strerror (errno), value);
            batch = 1;
            sf_arg (&ssh, "-obatchmode yes");
            break;
        case 'B': case 'R': {
            long long v = sf_number (value, 1, INT_MAX);
            if (v < 0)
                sf_die (ch == 'B' ? "Invalid buffer size \"%s\"" : "Invalid number of requests \"%s\"", value);
            *(ch == 'B' ? &sf_how.buffer : &sf_how.requests) = v;
            break;
        }
        case 'X': sf_special (value); break;
        default: sx_show_usage ();
        }
    sx.quiet = (quiet || batch) && !noisy;
    signal (SIGTERM, sf_killed);
    signal (SIGHUP, sf_killed);
    setvbuf (stdout, NULL, _IOFBF, BUFSIZ);
    if (direct) {
        int count;
        char **server = ssh_option_words (direct, &count);
        if (!server)
            sf_die ("Parse -D arguments: invalid format");
        if (!count)
            sf_die ("No sftp server specified via -D");
        sf_start (&c, server, "exec: ", 1);
        free (server);
    } else {
        if (o.at == argc || argc > o.at + 2)
            sx_show_usage ();
        const char *target = argv[o.at];
        to = argv[o.at + 1];
        int kind = sf_uri ("sftp", target, &place);
        if (kind < 0)
            sx_show_usage ();
        if (!kind) {
            const char *colon = sf_colon (target);
            sf_take_host (target, colon ? (size_t) (colon - target) : strlen (target), &place);
            if (colon)
                place.path = savestring (colon + 1);
        }
        if (place.port)
            port = place.port;
        if (!*target) {
            fputs ("Missing hostname\n", stderr);
            sx_show_usage ();
        }
        sf_arg (&ssh, "-oForwardAgent no");
        if (port)
            sf_arg (&ssh, "-oPort %d", port);
        if (place.user) {
            sf_arg (&ssh, "-l");
            sf_arg (&ssh, "%s", place.user);
        }
        if (!subsystem || !strchr (subsystem, '/'))
            sf_arg (&ssh, "-s");
        sf_arg (&ssh, "--");
        sf_arg (&ssh, "%s", place.host);
        sf_arg (&ssh, "%s", subsystem ? subsystem : "sftp");
        if (program) {
            free (ssh.v[0]);
            ssh.v[0] = savestring (program);
        }
        sf_start (&c, ssh.v, "exec: ", 1);
    }
    sf_hello (&c);
    sx.c = &c;
    if (!sx.quiet) {
        if (direct)
            fprintf (stderr, "Attached to %s.\n", direct);
        else
            fprintf (stderr, "Connected to %s.\n", place.host);
        fflush (stderr);
    }
    /* A meter is for somebody who watches. */
    sf_how.meter = !sx.quiet && isatty (1);
    int bad = sx_session (place.path, to, in, batch, !sx.quiet && isatty (1));
    fflush (stdout);
    sf_end (&c);
    sf_quit (bad ? 1 : 0);
}

#endif
