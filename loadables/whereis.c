/* SPDX-License-Identifier: MIT AND BSD-2-Clause */
/* Direct lookup of exact binary names adapted from
 * freebsd-whereis/whereis.c (supplied snapshot, SHA-256 prefix 8c9506970f5fa2a8).
 *
 * Copyright © 2002, Jörg Wunsch
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR(S) ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR(S) BE LIABLE FOR ANY DIRECT,
 * INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
 * (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
 * STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING
 * IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */
/* whereis: find the program, manual pages and sources of a command. Written
   for bash-os from whereis(1) and the observed behaviour of util-linux 2.41. */
#include <config.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <dirent.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "loadables.h"
#include "bos-gnu-help.h"
#include "exported-env.h"
#include "finish-output.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"

enum { WI_BIN = 1, WI_MAN = 2, WI_SRC = 4, WI_ALL = 7 };

/* Directories in the order they are searched; "/" "*" at the end stands for
   the directories in it. */
static const char *const wi_bin[] = {
    "/usr/bin", "/usr/sbin", "/bin", "/sbin",
#if defined (__x86_64__)
    "/usr/lib/x86_64-linux-gnu",
#elif defined (__aarch64__)
    "/usr/lib/aarch64-linux-gnu",
#elif defined (__arm__)
    "/usr/lib/arm-linux-gnueabihf",
#elif defined (__i386__)
    "/usr/lib/i386-linux-gnu",
#elif defined (__riscv)
    "/usr/lib/riscv64-linux-gnu",
#endif
    "/usr/lib", "/usr/lib32", "/usr/lib64", "/lib", "/lib64", "/etc", "/usr/etc", "/usr/games", "/usr/local/bin",
    "/usr/local/sbin", "/usr/local/etc", "/usr/local/lib", "/usr/local/games", "/usr/include", "/usr/local",
    "/usr/libexec", "/usr/share", "/opt/local/bin", NULL
};
static const char *const wi_man[] = { "/usr/man/*", "/usr/share/man/*", "/usr/local/man/*", "/usr/share/info", NULL };
static const char *const wi_src[] = { "/usr/src/*", NULL };

struct wi_dir { int type; char *path; dev_t dev; ino_t ino; };
static struct { struct wi_dir *dir; size_t count, room; } wi;

static void
wi_add (int type, const char *path)
{
    struct stat st;
    size_t n = strlen (path);
    if (n > 2 && !strcmp (path + n - 2, "/*")) {
        char *top = substring (path, 0, (int) n - 2);
        DIR *d = opendir (top);
        for (struct dirent *e; d && (e = readdir (d));) {
            char *name;
            if (*e->d_name == '.')
                continue;
            name = xmalloc (n + strlen (e->d_name) + 1);
            sprintf (name, "%s/%s", top, e->d_name);
            wi_add (type, name);
            free (name);
        }
        if (d)
            closedir (d);
        free (top);
        return;
    }
    if (stat (path, &st) || !S_ISDIR (st.st_mode))
        return;
    for (size_t i = 0; i < wi.count; i++)
        if (wi.dir[i].type == type && wi.dir[i].dev == st.st_dev && wi.dir[i].ino == st.st_ino)
            return;
    char *real = realpath (path, NULL);
    if (wi.count == wi.room)
        wi.dir = xrealloc (wi.dir, (wi.room = wi.room * 2 + 32) * sizeof *wi.dir);
    wi.dir[wi.count++] = (struct wi_dir) { type, savestring (real ? real : path), st.st_dev, st.st_ino };
    free (real);
}

static void
wi_drop (int type)
{
    size_t k = 0;
    for (size_t i = 0; i < wi.count; i++)
        if (wi.dir[i].type & type)
            free (wi.dir[i].path);
        else
            wi.dir[k++] = wi.dir[i];
    wi.count = k;
}

static void
wi_variable (int type, const char *name)
{
    const char *value = bos_exported (name);
    char *copy = savestring (value ? value : ""), *rest = copy;
    for (char *one; (one = strsep (&rest, ":"));)
        if (*one)
            wi_add (type, one);
    free (copy);
}

/* Whether the file ENTRY belongs to the command NAME. */
static int
wi_fits (int type, const char *entry, const char *name, int glob)
{
    static const char *const packed[] = { ".Z", ".gz", ".xz", ".bz2", ".zst" };
    size_t n = strlen (name), m = strlen (entry);
    if (glob)
        return !fnmatch (name, entry, 0);
    if (!strcmp (entry, name))
        return 1;
    if (type == WI_BIN)
        return 0;
    if (type == WI_SRC && !strncmp (entry, "s.", 2) && wi_fits (type, entry + 2, name, 0))
        return 1;
    if (type == WI_MAN)
        for (size_t i = 0; i < sizeof packed / sizeof *packed; i++) {
            size_t k = strlen (packed[i]);
            if (m > k && !strcmp (entry + m - k, packed[i])) {
                m -= k;
                break;
            }
        }
    if (type == WI_MAN && m == n && !strncmp (entry, name, n))
        return 1;
    return m > n && !strncmp (entry, name, n) && entry[n] == '.' && !memchr (entry + n + 1, '.', m - n - 1);
}

/* -u needs only the first match held back until the second arrives. */
struct wi_matches {
    const char *name, *first_dir;
    char first[NAME_MAX + 1];
    int started;
};

static void
wi_match (struct wi_matches *m, const char *dir, const char *entry)
{
    if (!m->started) {
        if (!m->first_dir) {
            m->first_dir = dir;
            snprintf (m->first, sizeof m->first, "%s", entry);
            return;
        }
        printf ("%s: %s/%s", m->name, m->first_dir, m->first);
        m->started = 1;
    }
    printf (" %s/%s", dir, entry);
}

static void
wi_find (const char *name, int types, int unusual, int glob)
{
    const char *slash = strrchr (name, '/');
    name = slash ? slash + 1 : name;
    struct wi_matches m = { .name = name, .started = !unusual };
    if (!unusual)
        printf ("%s:", name);
    for (size_t i = 0; i < wi.count; i++) {
        struct wi_dir *d = &wi.dir[i];
        if (!(d->type & types))
            continue;
        DIR *dir = opendir (d->path);
        if (!dir)
            continue;
        if (d->type == WI_BIN && !glob) {
            /* A directory entry counts even for a dangling symlink. */
            struct stat st;
            if (!fstatat (dirfd (dir), name, &st, AT_SYMLINK_NOFOLLOW))
                wi_match (&m, d->path, name);
        } else {
            for (struct dirent *e; (e = readdir (dir));)
                if (wi_fits (d->type, e->d_name, name, glob))
                    wi_match (&m, d->path, e->d_name);
        }
        closedir (dir);
    }
    if (m.started)
        putchar ('\n');
}

static WORD_LIST *wi_words;

static void
wi_main (int argc, char **argv)
{
    (void) argc;
    (void) argv;
    WORD_LIST *list = wi_words;
    const char *prog = bos_shim_prog_name ("whereis");
    int types = WI_ALL, unusual = 0, glob = 0, fresh = 0, ended = 0, rc = EXECUTION_SUCCESS;
    memset (&wi, 0, sizeof wi);
    if (!list) {
        builtin_error ("not enough arguments");
        bos_try_help (prog);
        _exit (EXECUTION_FAILURE);
    }
    for (int i = 0; wi_bin[i]; i++)
        wi_add (WI_BIN, wi_bin[i]);
    wi_variable (WI_BIN, "PATH");
    for (int i = 0; wi_man[i]; i++)
        wi_add (WI_MAN, wi_man[i]);
    wi_variable (WI_MAN, "MANPATH");
    for (int i = 0; wi_src[i]; i++)
        wi_add (WI_SRC, wi_src[i]);
    for (WORD_LIST *w = list; w; w = w->next) {
        const char *s = w->word->word;
        if (*s != '-') {
            wi_find (s, types, unusual, glob);
            fresh = 1;
            continue;
        }
        /* Options after a name count for the names that follow. */
        if (fresh) {
            types = WI_ALL;
            unusual = glob = fresh = 0;
        }
        if (w == list && !strcmp (s, "--help"))
            s = "-h";
        else if (w == list && !strcmp (s, "--version"))
            s = "-V";
        for (s++; *s; s++) {
            int type = *s == 'b' || *s == 'B' ? WI_BIN : *s == 'm' || *s == 'M' ? WI_MAN
                       : *s == 's' || *s == 'S' ? WI_SRC : 0;
            switch (*s) {
            case 'b': case 'm': case 's':
                types = types == WI_ALL ? type : types | type;
                break;
            case 'B': case 'M': case 'S':
                if (s[1])
                    goto bad;
                wi_drop (type);
                ended = w->next && *w->next->word->word != '-';
                while (w->next && *w->next->word->word != '-') {
                    w = w->next;
                    wi_add (type, w->word->word);
                }
                /* Any option ends the directories. */
                if (!ended || !w->next || !w->next->word->word[1]) {
                    builtin_error ("option -f is missing");
                    rc = EXECUTION_FAILURE;
                }
                break;
            case 'f': break;
            case 'h':
                if (!bos_gnu_help ("whereis"))
                    builtin_help ();
                goto done;
            case 'V':
                puts ("whereis from util-linux 2.41.5");
                goto done;
            case 'u': unusual = 1; break;
            case 'g': glob = 1; break;
            case 'l':
                for (size_t i = 0; i < wi.count; i++)
                    printf ("%s: %s\n", wi.dir[i].type == WI_BIN ? "bin" : wi.dir[i].type == WI_MAN ? "man" : "src",
                            wi.dir[i].path);
                break;
            default: goto bad;
            }
            if (!type || strchr ("bms", *s))
                continue;
            break;
        }
    }
    goto done;
bad:
    fflush (stdout);
    builtin_error ("bad usage");
    bos_try_help (prog);
    rc = EXECUTION_FAILURE;
done:
    wi_drop (WI_ALL);
    free (wi.dir);
    _exit (bos_finish_output (rc));
}

int
whereis_builtin (WORD_LIST *list)
{
    wi_words = list;
    int rc = bos_run_apart_output (list, wi_main);
    wi_words = NULL;
    return rc;
}

char *whereis_doc[] = {
    "Show where the program, the manual pages and the sources of a command are.",
    "",
    "Options; after a NAME they count only for the names that follow:",
    "  -b         only programs",
    "  -B DIR...  look for programs in these directories; -f ends the list",
    "  -m         only manual and info pages",
    "  -M DIR...  look for pages in these directories; -f ends the list",
    "  -s         only sources",
    "  -S DIR...  look for sources in these directories; -f ends the list",
    "  -f         end of a list of directories",
    "  -u         only names with more than one entry",
    "  -g         a NAME is a pattern",
    "  -l         show the directories that are searched",
    "  -h, --help     show this help",
    "  -V, --version  show the version",
    "",
    "Exit Status:",
    "0, also when nothing was found, or 1 for wrong use.",
    (char *) NULL
};

struct builtin whereis_struct = {
    "whereis", whereis_builtin, BUILTIN_ENABLED, whereis_doc,
    "whereis [OPTION]... [-BMS DIR... -f] NAME...", 0
};
