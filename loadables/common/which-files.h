/* SPDX-License-Identifier: MIT */
/* which-files.h: the files that PATH leads to for command names, for which
   and which.debianutils. Written for bash-os from the observed behaviour of
   Debian's which; like it, this looks only at files, never at builtins,
   functions or aliases. */
#ifndef BASHOS_WHICH_FILES_H
#define BASHOS_WHICH_FILES_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/stat.h>
#include "shim-prog-name.h"
#include "findcmd.h"

static int
wh_is_program (const char *path)
{
    struct stat st;
    return stat (path, &st) == 0 && S_ISREG (st.st_mode) && eaccess (path, X_OK) == 0;
}

/* 0 when NAME was found, 1 when not, 2 without memory. */
static int
wh_find (const char *path, const char *name, int all, int silent)
{
    if (strchr (name, '/')) {
        if (!wh_is_program (name))
            return 1;
        if (!silent)
            puts (name);
        return 0;
    }
    int rc = 1;
    size_t name_len = strlen (name);
    char *file = malloc (strlen (path) + name_len + 3);
    if (!file) {
        builtin_error ("memory exhausted");
        return 2;
    }
    /* An empty PATH has no directories; an empty element of a longer one is
       the current directory. */
    for (const char *p = path; *path; p++) {
        size_t n = strcspn (p, ":");
        if (n)
            memcpy (file, p, n);
        else
            file[n++] = '.';
        file[n++] = '/';
        memcpy (file + n, name, name_len + 1);
        if (wh_is_program (file)) {
            rc = 0;
            if (!silent)
                puts (file);
            if (!all)
                break;
        }
        p += strcspn (p, ":");
        /* the last colon of several does not name another folder */
        if (!*p || (!p[1] && (p == path || p[-1] == ':')))
            break;
    }
    free (file);
    return rc;
}

/* The command under the name SELF. */
static int
wh_run (WORD_LIST *list, const char *self)
{
    int all = 0, silent = 0, rc = 0;

    for (; list && list->word->word[0] == '-' && list->word->word[1]; list = list->next) {
        const char *w = list->word->word;
        if (!strcmp (w, "--")) {
            list = list->next;
            break;
        }
        for (const char *p = w + 1; *p; p++) {
            if (*p == 'a')
                all = 1;
            else if (*p == 's')
                silent = 1;
            else {
                fflush (stdout);
                fprintf (stderr, "Illegal option -%c\n", *p);
                if (!silent) {
                    char *file = find_user_command (self);
                    printf ("Usage: %s [-as] args\n", file ? file : bos_shim_prog_name (self));
                    free (file);
                }
                rc = 2;
                goto done;
            }
        }
    }
    const char *path = get_string_value ("PATH");
    if (!list)
        rc = 1;
    for (; list; list = list->next) {
        int r = wh_find (path ? path : "", list->word->word, all, silent);
        if (r > rc)
            rc = r;
    }
done:
    errno = 0;
    if (fflush (stdout) == EOF || ferror (stdout)) {
        builtin_error ("write error: %s", strerror (errno ? errno : ENOSPC));
        clearerr (stdout);
        rc = 1;
    }
    return rc;
}

#endif
