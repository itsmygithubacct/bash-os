/* SPDX-License-Identifier: MIT */
/* rename.ul: replace a part of file names. Written for bash-os from rename(1)
   and the observed behaviour of util-linux 2.41. */
#include <config.h>
#include <sys/stat.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"
#include "bos-gnu-help.h"
#include "finish-output.h"

enum { RU_FAILED = 1, RU_SOME = 2, RU_NOTHING = 4 };

static WORD_LIST *ru_words;
static const char *ru_prog;
static struct { int verbose, symlink, dry, all, last, keep, ask; } ru;

/* TEXT with FROM replaced by TO, or NULL when that changes nothing. Without
   "/" in either only the last component counts. */
static char *
ru_replace (const char *text, const char *from, const char *to)
{
    size_t n = strlen (from), m = strlen (to), length = strlen (text), start = 0, end = length;
    if (!strchr (from, '/') && !strchr (to, '/')) {
        while (end > 1 && text[end - 1] == '/')
            end--;
        for (size_t i = 0; i < end; i++)
            if (text[i] == '/')
                start = i + 1;
        length = end;
    }
    char *new = xmalloc (start + (length - start + 1) * (m + 1) + m + 1), *out = new;
    memcpy (out, text, start);
    out += start;
    int found = 0;
    size_t at = start, last = 0;
    if (ru.last) {
        for (size_t i = start; i + n <= length; i++)
            if (!memcmp (text + i, from, n)) {
                found = 1;
                last = i;
            }
        if (!found) {
            free (new);
            return NULL;
        }
        found = 0;
    }
    while (at <= length) {
        if (at + n <= length && !memcmp (text + at, from, n) && (ru.last ? at == last : ru.all || !found)) {
            found = 1;
            memcpy (out, to, m);
            out += m;
            at += n;
            if (n)
                continue;
        }
        if (at == length)
            break;
        *out++ = text[at++];
    }
    *out = '\0';
    if (!found || !strcmp (new, text)) {
        free (new);
        return NULL;
    }
    return new;
}

/* Whether NAME may be overwritten. */
static int
ru_ask (const char *name)
{
    char answer[8] = "";
    int c, i = 0;
    printf ("%s: overwrite `%s'? ", ru_prog, name);
    fflush (stdout);
    while ((c = getchar ()) != EOF && c != '\n')
        if (i < 1)
            answer[i++] = (char) c;
    if (c == EOF && !i) {
        puts ("n");
        clearerr (stdin);
    }
    return *answer == 'y' || *answer == 'Y';
}

/* Rename NAME, or change where the link NAME leads: 1 done, 0 not, 2 error. */
static int
ru_one (const char *name, const char *from, const char *to)
{
    struct stat st;
    char target[PATH_MAX], *new;
    const char *old = name;
    if (lstat (name, &st)) {
        builtin_error ("%s: not accessible: %s", name, strerror (errno));
        return 2;
    }
    if (ru.symlink) {
        if (!S_ISLNK (st.st_mode)) {
            builtin_error ("%s: not a symbolic link", name);
            return 2;
        }
        ssize_t n = readlink (name, target, sizeof target - 1);
        if (n < 0) {
            builtin_error ("%s: readlink failed: %s", name, strerror (errno));
            return 2;
        }
        target[n] = '\0';
        old = target;
    }
    if (!(new = ru_replace (old, from, to)))
        return 0;
    int rc = 1;
    /* A directory that is given with "/" at the end is shown without it. */
    char *shown = savestring (old);
    if (!strchr (from, '/') && !strchr (to, '/'))
        for (size_t n = strlen (shown); n > 1 && shown[n - 1] == '/';)
            shown[--n] = '\0';
    int skip = (ru.keep || ru.ask) && !lstat (new, &st) && (ru.keep || ru.dry || !ru_ask (new));
    if (skip) {
        if (ru.verbose && ru.symlink)
            printf ("Skipping existing link: `%s' -> `%s'\n", name, old);
        else if (ru.verbose)
            printf ("Skipping existing file: `%s'\n", new);
        rc = 0;
    } else if (!ru.dry && ru.symlink) {
        if (unlink (name) || symlink (new, name)) {
            builtin_error ("%s: symlinking to %s failed: %s", name, new, strerror (errno));
            rc = 2;
        }
    } else if (!ru.dry && rename (shown, new)) {
        builtin_error ("%s: rename to %s failed: %s", name, new, strerror (errno));
        rc = 2;
    }
    if ((rc == 1 || (skip && ru.dry)) && ru.verbose) {
        if (ru.symlink)
            printf ("%s: ", name);
        printf ("`%s' -> `%s'\n", shown, new);
    }
    free (shown);
    free (new);
    return rc;
}

static void
ru_main (int argc, char **unused)
{
    static const struct bos_longopt longs[] = {
        { "help", BOS_NO_ARG, 'h' }, { "version", BOS_NO_ARG, 'V' }, { "verbose", BOS_NO_ARG, 'v' },
        { "symlink", BOS_NO_ARG, 's' }, { "no-act", BOS_NO_ARG, 'n' }, { "all", BOS_NO_ARG, 'a' },
        { "last", BOS_NO_ARG, 'l' }, { "no-overwrite", BOS_NO_ARG, 'o' }, { "interactive", BOS_NO_ARG, 'i' },
        { NULL, 0, 0 }
    };
    int option, done = 0, bad = 0;
    bos_getopt g;
    (void) argc;
    (void) unused;
    memset (&ru, 0, sizeof ru);
    bos_getopt_init (&g, ru_prog, "vsVhnaloi", longs, ru_words);
    while ((option = bos_getopt_next (&g)) != -1) {
        switch (option) {
        case 'v': ru.verbose = 1; break;
        case 's': ru.symlink = 1; break;
        case 'n': ru.dry = 1; break;
        case 'a': ru.all = 1; break;
        case 'l': ru.last = 1; break;
        case 'o': ru.keep = 1; break;
        case 'i': ru.ask = 1; break;
        case 'V':
            puts ("rename.ul from util-linux 2.41 (bash-os)");
            return;
        case 'h':
            if (!bos_gnu_help ("rename.ul"))
                builtin_help ();
            return;
        default: _exit (RU_FAILED);
        }
        if ((ru.all && ru.last) || (ru.keep && ru.ask)) {
            builtin_error ("mutually exclusive arguments: %s", ru.keep && ru.ask ? "--interactive --no-overwrite"
                           : "--all --last");
            _exit (RU_FAILED);
        }
    }
    if (g.noperands < 3) {
        builtin_error ("not enough arguments");
        bos_try_help (ru_prog);
        _exit (RU_FAILED);
    }
    if (!strcmp (g.operands[0], g.operands[1]))
        _exit (bos_finish_output (RU_NOTHING));
    for (int i = 2; i < g.noperands; i++) {
        int r = ru_one (g.operands[i], g.operands[0], g.operands[1]);
        done += r == 1;
        bad += r == 2;
    }
    _exit (bos_finish_output (bad ? done ? RU_SOME : RU_FAILED : done ? 0 : RU_NOTHING));
}

int
rename_ul_builtin (WORD_LIST *list)
{
    ru_prog = bos_shim_prog_name ("rename.ul");
    ru_words = list;
    return bos_run_apart_output (list, ru_main);
}

char *rename_ul_doc[] = {
    "Replace TEXT by REPLACEMENT in the names of files.",
    "",
    "Only the first TEXT in the last component of a name is replaced; with",
    "\"/\" in TEXT or REPLACEMENT, the first one in the whole name.",
    "",
    "Options:",
    "  -a, --all           replace each TEXT",
    "  -l, --last          replace the last TEXT",
    "  -s, --symlink       change where symbolic links lead, not their names",
    "  -o, --no-overwrite  leave out a file whose new name exists",
    "  -i, --interactive   ask before a file is overwritten",
    "  -n, --no-act        change nothing",
    "  -v, --verbose       say what is renamed",
    "  -h, --help          show this help",
    "  -V, --version       show the version",
    "",
    "Exit Status:",
    "0 when all was renamed, 1 when all failed, 2 when some failed, 4 when",
    "nothing had to be renamed.",
    (char *) NULL
};

struct builtin rename_ul_struct = {
    "rename.ul", rename_ul_builtin, BUILTIN_ENABLED, rename_ul_doc,
    "rename.ul [OPTION]... TEXT REPLACEMENT FILE...", 0
};
