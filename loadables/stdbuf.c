/* SPDX-License-Identifier: MIT */
/* stdbuf.c — run a command with stdio buffering chosen up front.
 *
 * Written from the manual and from Debian's stdbuf (coreutils 9.7):
 * which modes are accepted, the status values, and the diagnostics.
 * The mode is published in _STDBUF_I, _STDBUF_O and _STDBUF_E, which the
 * builtins that keep their own output buffer already read. When
 * libstdbuf.so is installed, it is appended to LD_PRELOAD so a separate
 * program sees the same request.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <inttypes.h>
#include <string.h>
#include <errno.h>
#include <locale.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/wait.h>

#include "loadables.h"
#include "gnu-quote.h"
#include "child-wait.h"
#include "command-run.h"
#include "shim-prog-name.h"
#include "bos-gnu-help.h"

extern char *dist_version;

#define STDBUF_USAGE 125

static const char *const stdbuf_libs[] = {
    "/usr/libexec/coreutils/libstdbuf.so",
    "/usr/lib/coreutils/libstdbuf.so",
    NULL
};

static int
stdbuf_power (char unit)
{
    switch (unit) {
    case 'K': return 1;
    case 'M': return 2;
    case 'G': return 3;
    case 'T': return 4;
    case 'P': return 5;
    case 'E': return 6;
    case 'Z': return 7;
    case 'Y': return 8;
    case 'R': return 9;
    case 'Q': return 10;
    default: return -1;
    }
}

/* 0 and a decimal size, or -1 when MODE is not a size. A single leading
   '+' is allowed. *overflow is set when the size does not fit in
   uintmax_t. "L" and a leading '-' are handled by the caller. */
static int
stdbuf_size (const char *text, char *out, size_t outlen, int *overflow)
{
    const char *p = text;
    uintmax_t n = 0;
    int digits = 0, power, binary = 1, big = 0;
    uintmax_t scale = 1, base;
    *overflow = 0;
    if (!p)
        return -1;
    if (*p == '+')
        p++;
    if (*p < '0' || *p > '9')
        return -1;
    while (*p >= '0' && *p <= '9') {
        unsigned d = (unsigned) (*p - '0');
        if (n > (UINTMAX_MAX - d) / 10)
            big = 1;
        else
            n = n * 10 + d;
        digits = 1;
        p++;
    }
    if (!digits)
        return -1;
    if (*p) {
        char unit = *p++;
        if (unit == 'k')
            unit = 'K';
        power = stdbuf_power (unit);
        if (power < 0)
            return -1;
        if (*p == 'i') {
            if (p[1] != 'B' || p[2])
                return -1;
        } else if (*p == 'B') {
            if (p[1])
                return -1;
            binary = 0;
        } else if (*p)
            return -1;
        base = binary ? 1024u : 1000u;
        while (power--) {
            if (scale > UINTMAX_MAX / base)
                big = 1;
            else
                scale *= base;
        }
    }
    if (n == 0) {
        snprintf (out, outlen, "0");
        return 0;
    }
    if (big || n > UINTMAX_MAX / scale) {
        *overflow = 1;
        return -1;
    }
    n *= scale;
    snprintf (out, outlen, "%ju", (uintmax_t) n);
    return 0;
}

/* Debian stdbuf is a new process. Selecting C.UTF-8 opens the locale
   directory of that spelling, misses it, and then uses C.utf8. The
   missed open stays in errno, and a mode that starts with '-' is
   reported with that error. Other locales do not leave it behind. */
static int
stdbuf_dash_errno (void)
{
    const char *loc = setlocale (LC_CTYPE, NULL);

    if (!loc || strcmp (loc, "C.UTF-8") != 0)
        return 0;
    if (access ("/usr/lib/locale/C.UTF-8/LC_CTYPE", R_OK) == 0)
        return 0;
    if (access ("/usr/lib/locale/C.utf8/LC_CTYPE", R_OK) != 0)
        return 0;
    return ENOENT;
}

static int
stdbuf_mode (const char *text, char *out, size_t outlen)
{
    int overflow = 0;
    const char *quoted;
    if (text && text[0] == 'L' && text[1] == '\0') {
        snprintf (out, outlen, "L");
        return 0;
    }
    if (text && text[0] == '-') {
        int err = stdbuf_dash_errno ();
        quoted = bos_q (text);
        if (err)
            builtin_error ("invalid mode %s: %s", quoted ? quoted : text,
                           strerror (err));
        else
            builtin_error ("invalid mode %s", quoted ? quoted : text);
        return -1;
    }
    if (stdbuf_size (text, out, outlen, &overflow) == 0)
        return 0;
    quoted = bos_q (text ? text : "");
    if (overflow)
        builtin_error ("invalid mode %s: %s", quoted ? quoted : text,
                       strerror (EOVERFLOW));
    else
        builtin_error ("invalid mode %s", quoted ? quoted : text);
    return -1;
}

static void
stdbuf_export (const char *name, const char *value)
{
    SHELL_VAR *var = bind_variable (name, (char *) value, 0);
    if (var)
        VSETATTR (var, att_exported);
    setenv (name, value, 1);
}

static void
stdbuf_preload (void)
{
    const char *have, *lib = NULL;
    char *next;
    size_t n, i;
    for (i = 0; stdbuf_libs[i]; i++)
        if (access (stdbuf_libs[i], R_OK) == 0) {
            lib = stdbuf_libs[i];
            break;
        }
    if (!lib)
        return;
    have = getenv ("LD_PRELOAD");
    if (!have || !have[0]) {
        stdbuf_export ("LD_PRELOAD", lib);
        return;
    }
    n = strlen (have) + 1 + strlen (lib) + 1;
    next = malloc (n);
    if (!next)
        return;
    snprintf (next, n, "%s:%s", have, lib);
    stdbuf_export ("LD_PRELOAD", next);
    free (next);
}

static int
stdbuf_which (const char *key, size_t n, int *kind)
{
    static const char *const names[] = {
        "input", "output", "error", "help", "version", NULL
    };
    int match = -1, count = 0, i;
    for (i = 0; names[i]; i++) {
        if (strncmp (names[i], key, n) == 0 && strlen (names[i]) >= n) {
            match = i;
            count++;
        }
    }
    if (count != 1)
        return -1;
    *kind = match;
    return 0;
}

int
stdbuf_builtin (WORD_LIST *list)
{
    char input[64], output[64], error[64];
    int have_in = 0, have_out = 0, have_err = 0, ended = 0;
    WORD_LIST *command = NULL;
    char **argv = NULL;
    int argc, i, status;
    pid_t pid;

    input[0] = output[0] = error[0] = 0;
    for (; list && !ended; list = list->next) {
        const char *word = list->word->word;
        if (word[0] != '-' || word[1] == '\0')
            break;
        if (word[1] != '-') {
            char flag = word[1];
            const char *mode;
            char *slot;
            int *have;
            if (flag != 'i' && flag != 'o' && flag != 'e') {
                bos_shim_bad_option (word, (unsigned char) flag, "stdbuf");
                return STDBUF_USAGE;
            }
            if (word[2])
                mode = word + 2;
            else if (list->next) {
                list = list->next;
                mode = list->word->word;
            } else {
                bos_shim_missing_arg (word, (unsigned char) flag, "stdbuf");
                return STDBUF_USAGE;
            }
            if (flag == 'i') { slot = input; have = &have_in; }
            else if (flag == 'o') { slot = output; have = &have_out; }
            else { slot = error; have = &have_err; }
            if (flag == 'i' && mode[0] == 'L' && mode[1] == '\0') {
                builtin_error ("line buffering stdin is meaningless");
                bos_shim_try_help ("stdbuf");
                return STDBUF_USAGE;
            }
            if (stdbuf_mode (mode, slot, sizeof input) < 0)
                return STDBUF_USAGE;
            *have = 1;
            continue;
        }
        if (word[2] == '\0') {
            list = list->next;
            ended = 1;
            break;
        }
        {
            const char *body = word + 2;
            const char *eq = strchr (body, '=');
            size_t n = eq ? (size_t) (eq - body) : strlen (body);
            int kind = -1;
            const char *mode = NULL;
            if (n == 0 || stdbuf_which (body, n, &kind) < 0) {
                bos_shim_bad_option (word, 0, "stdbuf");
                return STDBUF_USAGE;
            }
            if (kind == 3 || kind == 4) {
                if (eq) {
                    bos_shim_bad_option (word, 0, "stdbuf");
                    return STDBUF_USAGE;
                }
                if (kind == 3) {
                    if (!bos_gnu_help ("stdbuf")) {
                        const char *name = bos_shim_prog_name ("stdbuf");
                        printf ("Usage: %s OPTION... COMMAND\n", name);
                        puts ("Run COMMAND with a chosen buffer for its standard streams.\n"
                              "\n"
                              "  -i, --input=MODE    standard input\n"
                              "  -o, --output=MODE   standard output\n"
                              "  -e, --error=MODE    standard error\n"
                              "      --help          display this help and exit\n"
                              "      --version       output version information and exit\n"
                              "\n"
                              "MODE is L for a line buffer (not on input), 0 for none, or a\n"
                              "size in bytes. K is 1024, KB is 1000, KiB is 1024, and the\n"
                              "same pattern continues through Q.");
                    }
                    return EXECUTION_SUCCESS;
                }
                printf ("stdbuf (bash-os) %s\n", dist_version ? dist_version : "");
                return EXECUTION_SUCCESS;
            }
            if (eq)
                mode = eq + 1;
            else if (list->next) {
                list = list->next;
                mode = list->word->word;
            } else {
                bos_shim_missing_arg (word, 0, "stdbuf");
                return STDBUF_USAGE;
            }
            if (kind == 0 && mode[0] == 'L' && mode[1] == '\0') {
                builtin_error ("line buffering stdin is meaningless");
                bos_shim_try_help ("stdbuf");
                return STDBUF_USAGE;
            }
            if (kind == 0) {
                if (stdbuf_mode (mode, input, sizeof input) < 0)
                    return STDBUF_USAGE;
                have_in = 1;
            } else if (kind == 1) {
                if (stdbuf_mode (mode, output, sizeof output) < 0)
                    return STDBUF_USAGE;
                have_out = 1;
            } else {
                if (stdbuf_mode (mode, error, sizeof error) < 0)
                    return STDBUF_USAGE;
                have_err = 1;
            }
        }
    }
    command = list;
    if (!command) {
        builtin_error ("missing operand");
        bos_shim_try_help ("stdbuf");
        return STDBUF_USAGE;
    }
    if (!have_in && !have_out && !have_err) {
        builtin_error ("you must specify a buffering mode option");
        bos_shim_try_help ("stdbuf");
        return STDBUF_USAGE;
    }

    argc = 0;
    for (WORD_LIST *p = command; p; p = p->next)
        argc++;
    argv = calloc ((size_t) argc + 1, sizeof *argv);
    if (!argv) {
        builtin_error ("memory exhausted");
        return EXECUTION_FAILURE;
    }
    i = 0;
    for (WORD_LIST *p = command; p; p = p->next)
        argv[i++] = p->word->word;

    bos_child_wait child_wait;
    if (bos_child_wait_begin (&child_wait) < 0) {
        builtin_error ("SIGCHLD setup: %s", strerror (errno));
        free (argv);
        return EXECUTION_FAILURE;
    }
    maybe_make_export_env ();
    fflush (stdout);
    fflush (stderr);
    pid = bos_owns_process () ? 0 : fork ();
    if (pid < 0) {
        builtin_error ("fork: %s", strerror (errno));
        bos_child_wait_end (&child_wait);
        free (argv);
        return EXECUTION_FAILURE;
    }
    if (pid == 0) {
        int err;
        char *quoted;
        bos_prepare_child ();
        bos_child_wait_child (&child_wait);
        if (have_in)
            stdbuf_export ("_STDBUF_I", input);
        if (have_out)
            stdbuf_export ("_STDBUF_O", output);
        if (have_err)
            stdbuf_export ("_STDBUF_E", error);
        stdbuf_preload ();
        array_needs_making = 1;
        maybe_make_export_env ();
        bos_exec_program (argv[0], argv, NULL, 1);
        err = errno;
        quoted = bos_q (argv[0]);
        fprintf (stderr, "stdbuf: failed to run command %s: %s\n",
                 quoted ? quoted : argv[0], strerror (err));
        free (quoted);
        _exit (err == ENOENT ? 127 : 126);
    }
    free (argv);
    status = 0;
    {
        int wrc;
        while ((wrc = bos_wait_program (pid, &status)) < 0 && errno == EINTR)
            ;
        bos_child_wait_end (&child_wait);
        if (wrc < 0) {
            builtin_error ("waitpid: %s", strerror (errno));
            return EXECUTION_FAILURE;
        }
    }
    if (WIFEXITED (status))
        return WEXITSTATUS (status);
    if (WIFSIGNALED (status))
        return 128 + WTERMSIG (status);
    return EXECUTION_FAILURE;
}

char *stdbuf_doc[] = {
    "Run COMMAND with a chosen buffer on its standard streams.",
    "",
    "    stdbuf [-i MODE] [-o MODE] [-e MODE] COMMAND [ARG...]",
    "",
    "MODE is L (a line at a time, not for input), 0 (no buffer), or a",
    "size. K means 1024, KB means 1000, KiB means 1024. The request is",
    "given to COMMAND in _STDBUF_I, _STDBUF_O and _STDBUF_E.",
    "",
    "125 means stdbuf itself failed, 126 that COMMAND cannot be run,",
    "127 that COMMAND was not found. Otherwise the status is COMMAND's.",
    (char *) NULL
};

struct builtin stdbuf_struct = {
    "stdbuf", stdbuf_builtin, BUILTIN_ENABLED, stdbuf_doc,
    "stdbuf [-i MODE] [-o MODE] [-e MODE] COMMAND", 0
};
