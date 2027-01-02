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
#include <ctype.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/wait.h>

#include "loadables.h"
#include "gnu-longopt.h"
#include "sized-number.h"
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

/* Debian stdbuf is a new process. Selecting C.UTF-8 opens the locale
   directory of that spelling, misses it, and then uses C.utf8. The
   missed open stays in errno, and a mode that starts with '-' is
   reported with that error until a numeric conversion clears it. */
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
stdbuf_mode (const char *text, char *out, size_t outlen, int *numeric)
{
    uintmax_t n;
    int err = 0;
    if ((*text == 'L' || (*text >= '0' && *text <= '9')) && !text[1]) {
        if (*text != 'L') *numeric = 1;
        out[0] = *text;
        out[1] = 0;
        return 0;
    }
    if (*text == '-')
        err = *numeric ? 0 : stdbuf_dash_errno ();
    else {
        int rc = bos_sized_number (text, 10, "kKMGTPEZYRQ", &n);
        if (rc == 0) {
            *numeric = 1;
            snprintf (out, outlen, "%ju", n);
            return 0;
        }
        if (rc == BOS_SIZED_LARGE)
            err = EOVERFLOW;
        else if (rc == BOS_SIZED_SUFFIX && errno == ERANGE)
            err = ERANGE;
    }
    const char *quoted = bos_q (text);
    if (err)
        builtin_error ("invalid mode %s: %s", quoted ? quoted : text, strerror (err));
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

int
stdbuf_builtin (WORD_LIST *list)
{
    static const struct bos_longopt opts[] = {
        { "input", BOS_REQ_ARG, 'i' }, { "output", BOS_REQ_ARG, 'o' },
        { "error", BOS_REQ_ARG, 'e' }, { "help", BOS_NO_ARG, BOS_OPT_HELP },
        { "version", BOS_NO_ARG, BOS_OPT_VERSION }, { NULL, 0, 0 }
    };
    bos_getopt g __attribute__ ((cleanup (bos_getopt_free)));
    char input[64], output[64], error[64];
    int c, numeric = 0;
    pid_t pid;

    input[0] = output[0] = error[0] = 0;
    bos_getopt_init_posix (&g, bos_shim_prog_name ("stdbuf"), "i:o:e:", opts, list);
    while ((c = bos_getopt_next (&g)) != -1) {
        if (c == BOS_OPT_ERROR)
            return STDBUF_USAGE;
        if (c == BOS_OPT_HELP) {
            if (!bos_gnu_help ("stdbuf")) {
                printf ("Usage: %s OPTION... COMMAND\n", g.prog);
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
        if (c == BOS_OPT_VERSION) {
            printf ("stdbuf (bash-os) %s\n", dist_version ? dist_version : "");
            return EXECUTION_SUCCESS;
        }
        const char *mode = g.optarg;
        while (isspace ((unsigned char) *mode)) mode++;
        if (c == 'i' && *mode == 'L') {
            builtin_error ("line buffering stdin is meaningless");
            bos_try_help (g.prog);
            return STDBUF_USAGE;
        }
        char *slot = c == 'i' ? input : c == 'o' ? output : error;
        if (stdbuf_mode (mode, slot, sizeof input, &numeric) < 0)
            return STDBUF_USAGE;
    }
    if (!g.noperands || (!input[0] && !output[0] && !error[0])) {
        builtin_error ("%s", g.noperands ? "you must specify a buffering mode option" : "missing operand");
        bos_try_help (g.prog);
        return STDBUF_USAGE;
    }

    char **argv = g.operands;
    bos_child_wait child_wait;
    pid = bos_program_start (&child_wait, 1);
    if (pid < 0)
        return EXECUTION_FAILURE;
    if (pid == 0) {
        if (input[0])
            stdbuf_export ("_STDBUF_I", input);
        if (output[0])
            stdbuf_export ("_STDBUF_O", output);
        if (error[0])
            stdbuf_export ("_STDBUF_E", error);
        stdbuf_preload ();
        array_needs_making = 1;
        maybe_make_export_env ();
        const char *name = bos_q (argv[0]);
        bos_exec_program (argv[0], argv, NULL, 1);
        bos_program_missed ("stdbuf: failed to run command ", name, 125);
    }
    return bos_program_end (&child_wait, pid, EXECUTION_FAILURE);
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
