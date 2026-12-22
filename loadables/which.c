/* SPDX-License-Identifier: MIT */
/* which — show the files that PATH leads to for command names. Written for
   bash-os from the observed behaviour of Debian's which; like it, this
   looks only at files, never at builtins, functions or aliases. */
#include <config.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/stat.h>
#include "loadables.h"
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
        if (!*p)
            break;
    }
    free (file);
    return rc;
}

int
which_builtin (WORD_LIST *list)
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
                    char *self = find_user_command ("which");
                    printf ("Usage: %s [-as] args\n", self ? self : bos_shim_prog_name ("which"));
                    free (self);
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
        builtin_error ("write error: %s", strerror (errno ? errno : EIO));
        clearerr (stdout);
        rc = 2;
    }
    return rc;
}

char *which_doc[] = {
    "Show the program file that each command NAME leads to.",
    "",
    "The directories in PATH are searched for a file that you can execute. Shell",
    "builtins, functions and aliases are not looked at; `type' shows those.",
    "",
    "Options:",
    "  -a   show every match in PATH and not only the first",
    "  -s   write nothing and only set the exit status",
    "",
    "Exit Status:",
    "0 when every NAME was found, 1 when one was not, 2 for a wrong option.",
    (char *) NULL
};

struct builtin which_struct = {
    "which", which_builtin, BUILTIN_ENABLED, which_doc,
    "which [-as] NAME...", 0
};
