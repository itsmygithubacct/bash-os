/* SPDX-License-Identifier: MIT */
/* The program name a coreutils-style builtin prints in its "Try 'NAME
   --help' for more information." line. GNU prints the name it was invoked
   by; under the bashy-box /bin shim that is the DISPLAY part of the
   unexported shell variable BASHOS_SHIM_COMMAND=BUILTIN=DISPLAY set for
   the running builtin. Otherwise FALLBACK, the command's usual name. */
#ifndef BASHOS_SHIM_PROG_NAME_H
#define BASHOS_SHIM_PROG_NAME_H

#include "runtime.h"
#include <stdio.h>
#include <string.h>

extern char *this_command_name;

BOS_SHARED const char * bos_shim_prog_name (const char *fallback);

/* Whether this builtin runs as a standalone /bin command under the
   bashy-box shim, which exits as soon as the builtin returns: the
   unexported BASHOS_SHIM_COMMAND names this builtin and the shell is not
   interactive. A command that starts a program (setsid, flock -F) may then
   become that program, keeping its process ID as the exec'd Debian binary
   does. */
extern int interactive_shell;

BOS_SHARED int bos_shim_standalone (void);

BOS_SHARED void bos_shim_try_help (const char *fallback);

/* Set by Bash when a word is a prefix of several long options of the
   builtin: their names, as in config/longopts-extra. Absent when a loadable
   runs in a Bash without that table. */
extern const char *bashos_ambiguous_longopts __attribute__ ((weak));

BOS_SHARED void bos_shim_unrecognized (const char *word);

BOS_SHARED void bos_shim_bad_option (const char *word, int c, const char *fallback);

BOS_SHARED void bos_shim_missing_arg (const char *word, int c, const char *fallback);

BOS_SHARED void bos_shim_procps_usage (const char *word, int c, const char *args, const char *section, const char *fallback);

#ifdef BOS_BODIES
BOS_SHARED const char *
bos_shim_prog_name (const char *fallback)
{
    SHELL_VAR *v = find_variable ("BASHOS_SHIM_COMMAND");
    const char *val, *self = this_command_name;
    size_t n;

    if (v == 0 || exported_p (v) || array_p (v) || assoc_p (v) || self == 0)
        return fallback;
    val = value_cell (v);
    n = strlen (self);
    if (val && strncmp (val, self, n) == 0 && val[n] == '=' && val[n + 1])
        return val + n + 1;
    return fallback;
}

BOS_SHARED int
bos_shim_standalone (void)
{
    SHELL_VAR *v = find_variable ("BASHOS_SHIM_COMMAND");
    const char *val, *self = this_command_name;
    size_t n;

    if (v == 0 || exported_p (v) || array_p (v) || assoc_p (v) || self == 0
        || interactive_shell)
        return 0;
    val = value_cell (v);
    n = strlen (self);
    return val && strncmp (val, self, n) == 0 && val[n] == '=';
}

/* coreutils' usage (EXIT_FAILURE) line. */
BOS_SHARED void
bos_shim_try_help (const char *fallback)
{
    fflush (stdout);
    fprintf (stderr, "Try '%s --help' for more information.\n", bos_shim_prog_name (fallback));
}

/* The diagnostic for a long option WORD that the command does not have. */
BOS_SHARED void
bos_shim_unrecognized (const char *word)
{
    const char *opts = &bashos_ambiguous_longopts ? bashos_ambiguous_longopts : NULL;
    size_t n = strcspn (word + 2, "="), used = 0;
    char text[2048];
    int found = 0, exact = 0;

    for (const char *p = opts; p && *p; p += strcspn (p, " ") + 1) {
        if (strncmp (p, word + 2, n))
            continue;
        int len = (int) strcspn (p, "= ");
        if ((size_t) len == n)
            exact = 1;
        if (used + (size_t) len + 6 < sizeof text)
            used += (size_t) sprintf (text + used, " '--%.*s'", len, p);
        found++;
    }
    /* An exact no-argument name given "=VALUE" (r135-a1-028). An exact
       match wins over a longer option that merely shares the prefix.
       Callers accept "=VALUE" for options that take arguments before
       they reach this diagnostic. */
    if (exact && strchr (word, '='))
        builtin_error ("option '--%.*s' doesn't allow an argument", (int) n, word + 2);
    else if (found > 1)
        builtin_error ("option '%s' is ambiguous; possibilities:%s", word, text);
    else
        builtin_error ("unrecognized option '%s'", word);
}

/* glibc getopt's diagnostic for an unknown option in WORD, then the Try
   line: "unrecognized option '--name'" for a long option (WORD starts with
   "--"), else "invalid option -- 'C'" for the offending character C of a
   short-option cluster. The caller returns its command's usage status
   (1 for most coreutils, 2 for sort, cmp, diff, grep, ...). */
BOS_SHARED void
bos_shim_bad_option (const char *word, int c, const char *fallback)
{
    fflush (stdout);
    if (word[0] == '-' && word[1] == '-')
        bos_shim_unrecognized (word);
    else
        builtin_error ("invalid option -- '%c'", c);
    bos_shim_try_help (fallback);
}

/* glibc getopt's diagnostic for an option missing its argument: "option
   '--name' requires an argument" for a long option WORD (any "=VALUE"
   part is not shown), else "option requires an argument -- 'C'"; then the
   Try line. */
BOS_SHARED void
bos_shim_missing_arg (const char *word, int c, const char *fallback)
{
    fflush (stdout);
    if (word[0] == '-' && word[1] == '-')
        builtin_error ("option '%.*s' requires an argument", (int) strcspn (word, "="), word);
    else
        builtin_error ("option requires an argument -- '%c'", c);
    bos_shim_try_help (fallback);
}

/* A procps tool's usage error (free, vmstat, pgrep, sysctl, ...): the
   getopt diagnostic for WORD as above (none when WORD is NULL), then a
   blank line, "Usage:", " NAME ARGS" and the manual pointer, all on
   stderr; SECTION is the manual section. The caller returns the tool's
   usage status. */
BOS_SHARED void
bos_shim_procps_usage (const char *word, int c, const char *args,
                       const char *section, const char *fallback)
{
    const char *name = bos_shim_prog_name (fallback);

    fflush (stdout);
    if (word && word[0] == '-' && word[1] == '-')
        bos_shim_unrecognized (word);
    else if (word)
        builtin_error ("invalid option -- '%c'", c);
    fprintf (stderr, "\nUsage:\n %s %s\n\nFor more details see %s(%s).\n",
             name, args, name, section);
}
#endif
#endif
