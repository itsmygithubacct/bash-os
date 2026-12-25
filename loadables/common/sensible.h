/* SPDX-License-Identifier: MIT */
/* What sensible-editor, sensible-pager, sensible-browser, select-editor,
   editor and pager have in common. All of it runs in a process apart. */
#ifndef BASHOS_SENSIBLE_H
#define BASHOS_SENSIBLE_H

#include <config.h>
#include "loadables.h"
#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "flags.h"
#include "run-apart.h"

static const char *ss_self;
static char *ss_words;          /* the arguments, quoted, each after a space */

__attribute__ ((format (printf, 1, 2))) static char *
ss_text (const char *form, ...)
{
    char *text;
    va_list args;
    va_start (args, form);
    if (vasprintf (&text, form, args) < 0) _exit (EXECUTION_FAILURE);
    va_end (args);
    return text;
}

__attribute__ ((unused, noreturn)) static void
ss_fail (const char *why)
{
    fflush (stdout);
    fprintf (stderr, "%s: %s\n", ss_self, why);
    _exit (EXECUTION_FAILURE);
}

static void
ss_start (int argc, char **argv)
{
    ss_self = argv[0];
    ss_words = ss_text ("%s", "");
    for (int i = 1; i < argc; i++) ss_words = ss_text ("%s %s", ss_words, sh_single_quote (argv[i]));
    /* Variables given with the command ("PAGER=x sensible-pager") last for one
       command of the shell only; here there may be several. */
    bos_builtin_environment (export_env);
    /* What the calling script has set is not for this one. */
    exit_immediately_on_error = errexit_flag = 0;
    unbound_vars_is_error = 0;
    echo_command_at_execute = 0;
    bos_pipe_as_given ();
}

static int
ss_run (const char *line)
{
    int status = parse_and_execute (savestring (line), ss_self, SEVAL_NOHIST);
    fflush (stdout);
    fflush (stderr);
    return status;
}

/* Run COMMAND with the arguments and end with its status, unless there is no
   such program or it cannot be started. */
__attribute__ ((unused)) static void
ss_try (const char *command)
{
    if (!command || !*command) return;
    int status = ss_run (ss_text ("%s%s", command, ss_words));
    if (status != EX_NOEXEC && status != EX_NOTFOUND) _exit (status);
}

__attribute__ ((unused, noreturn)) static void
ss_none (const char *what, const char *variable, const char *kind)
{
    fprintf (stderr, "Couldn't find %s!\nSet the $%s environment variable to your desired %s.\n", what, variable, kind);
    _exit (EXECUTION_FAILURE);
}

/* The program that update-alternatives has for NAME, or USUAL. */
__attribute__ ((unused, noreturn)) static void
ss_alternative (const char *name, const char *usual)
{
    char target[PATH_MAX], *base = NULL;
    ssize_t n = readlink (ss_text ("/etc/alternatives/%s", name), target, sizeof target - 1);
    if (n > 0) {
        target[n] = 0;
        base = strrchr (target, '/');
    }
    if (base && strcmp (base + 1, name) && find_shell_builtin (base + 1)) usual = base + 1;
    else if (base && access (target, X_OK) == 0) usual = target;
    _exit (ss_run (ss_text ("command %s%s", sh_single_quote (usual), ss_words)));
}

#endif
