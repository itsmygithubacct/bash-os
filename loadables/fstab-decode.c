/* SPDX-License-Identifier: MIT */
/* fstab-decode: run a command with words from fstab. Written for bash-os from
   fstab-decode(8), fstab(5) and the observed behaviour of sysvinit-utils. */
#include <config.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include "loadables.h"
#include "child-wait.h"
#include "command-run.h"

/* The five codes that the kernel and fstab have for a character. */
static void
fd_decode (char *out, const char *s)
{
    static const struct { const char *code; char c; } codes[] = { { "\\011", '\t' }, { "\\012", '\n' }, { "\\040", ' ' }, { "\\134", '\\' }, { "\\\\", '\\' } };
    while (*s) {
        size_t i, n = 0;
        for (i = 0; i < sizeof codes / sizeof *codes; i++) {
            n = strlen (codes[i].code);
            if (!strncmp (s, codes[i].code, n)) break;
        }
        if (i < sizeof codes / sizeof *codes) *out++ = codes[i].c, s += n;
        else *out++ = *s++;
    }
    *out = 0;
}

int
fstab_decode_builtin (WORD_LIST *list)
{
    if (!list) {
        fputs ("Usage: fstab-decode command [arguments]\n", stderr);
        return EXECUTION_FAILURE;
    }
    int argc = 0, status = 0;
    for (WORD_LIST *w = list; w; w = w->next) argc++;
    char **argv = xmalloc ((argc + 1) * sizeof *argv);
    argc = 0;
    for (WORD_LIST *w = list; w; w = w->next) {
        argv[argc] = xmalloc (strlen (w->word->word) + 1);
        if (argc) fd_decode (argv[argc], w->word->word);
        else strcpy (argv[argc], w->word->word);
        argc++;
    }
    argv[argc] = NULL;
    maybe_make_export_env ();
    fflush (stdout);
    fflush (stderr);
    bos_child_wait child_wait;
    pid_t pid = -1;
    if (bos_child_wait_begin (&child_wait) < 0 || (pid = fork ()) < 0) {
        fprintf (stderr, "fstab-decode: %s\n", strerror (errno));
        status = 127;
    } else if (!pid) {
        bos_prepare_child ();
        bos_child_wait_child (&child_wait);
        bos_exec_program (argv[0], argv, export_env, 1);
        fprintf (stderr, "fstab-decode: %s: %s\n", argv[0], strerror (errno));
        _exit (127);
    } else {
        while (waitpid (pid, &status, 0) < 0 && errno == EINTR)
            ;
        status = WIFSIGNALED (status) ? 128 + WTERMSIG (status) : WEXITSTATUS (status);
    }
    bos_child_wait_end (&child_wait);
    while (argc) free (argv[--argc]);
    free (argv);
    return status;
}

char *fstab_decode_doc[] = {
    "Run a command with words as they are in /etc/fstab.",
    "",
    "In the ARGUMENTs \\040 becomes a space, \\011 a tab, \\012 a new line, and",
    "\\134 and \\\\ a backslash.",
    "",
    "Exit status: that of the command, or 127 when it cannot be run.",
    (char *) NULL
};

struct builtin fstab_decode_struct = {
    "fstab-decode", fstab_decode_builtin, BUILTIN_ENABLED, fstab_decode_doc, "fstab-decode COMMAND [ARGUMENT]...", 0
};
