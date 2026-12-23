/* bashnice.c — POSIX nice(1) as a bash builtin.
 *
 *   bashnice [--help|--version] [-n N] CMD [ARGS...]
 *
 * Adjusts the niceness of the about-to-fork child by N (default +10),
 * then execs CMD. Negative N requires CAP_SYS_NICE / uid 0. Closes a
 * POSIX-2024 medium-impact gap (see POSIX-CONFORMANCE-RESEARCH §4.1).
 *
 * --- LICENSE --- MIT, same boilerplate as binhex.c.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/wait.h>

#include "loadables.h"
#include "shim-prog-name.h"
#include "child-wait.h"
#include "command-run.h"
#include "bos-gnu-help.h"
#include "gnu-quote.h"

extern char *nice_doc[];

/* nice(1)'s own errors exit with EXIT_CANCELED (125), distinct from the
   126/127 used for the command. */
#define BNICE_CANCELED 125

/* Parse an adjustment value (decimal, optional sign). Rejects junk rather
   than coercing it to 0 like atoi, matching GNU's xstrtol validation. */
static int
bnice_parse_adj (const char *s, int *out)
{
    if (!s || !*s)
        return -1;
    char *end = NULL;
    errno = 0;
    long v = strtol (s, &end, 10);
    if ((errno && errno != ERANGE) || end == s || *end != '\0')
        return -1;
    /* Linux clamps niceness to -20..19. Larger adjustments have the same
       effect as +/-40, without narrowing or overflowing current + delta. */
    *out = v > 40 ? 40 : v < -40 ? -40 : (int) v;
    return 0;
}

int
nice_builtin (WORD_LIST *list)
{
    int incr = 10;
    int adjustment_given = 0;
    while (list && list->word->word[0] == '-' && list->word->word[1]) {
        const char *w = list->word->word;
	    if (!strcmp (w, "--help")) {
	        if (!bos_gnu_help ("nice"))
	          for (char **lp = nice_doc; *lp; lp++)
	            puts (*lp);
	        return EXECUTION_SUCCESS;
	    }
	    if (!strcmp (w, "--version")) {
	        puts ("nice 1.0 (bash-loadable, coreutils-compatible)");
	        return EXECUTION_SUCCESS;
	    }
	    if (!strcmp (w, "--")) { list = list->next; break; }
	    if (!strcmp (w, "-n") || !strcmp (w, "--adjustment")) {
	        if (!list->next) { bos_shim_missing_arg (w, 'n', "nice"); return BNICE_CANCELED; }
	        list = list->next;
	        if (bnice_parse_adj (list->word->word, &incr) < 0)
	            { char *q_ = bos_quote (list->word->word); builtin_error ("invalid adjustment %s", q_ ? q_ : list->word->word); free (q_); return BNICE_CANCELED; }
	        adjustment_given = 1;
            list = list->next;
            continue;
        }
	    if (!strncmp (w, "--adjustment=", 13)) {
	        if (bnice_parse_adj (w + 13, &incr) < 0)
	            { char *q_ = bos_quote (w + 13); builtin_error ("invalid adjustment %s", q_ ? q_ : w + 13); free (q_); return BNICE_CANCELED; }
	        adjustment_given = 1;
	        list = list->next;
	        continue;
	    }
	    if (!strncmp (w, "-n", 2) && w[2]) {
	        if (bnice_parse_adj (w + 2, &incr) < 0)
	            { char *q_ = bos_quote (w + 2); builtin_error ("invalid adjustment %s", q_ ? q_ : w + 2); free (q_); return BNICE_CANCELED; }
	        adjustment_given = 1;
	        list = list->next;
	        continue;
	    }
	    if (w[1] == '-' && !isdigit ((unsigned char) w[2])) {
	        bos_shim_bad_option (w, 0, "nice");
	        return BNICE_CANCELED;
	    }
	    /* The old forms -N, -+N and --N. */
	    if (isdigit ((unsigned char) w[1 + (w[1] == '-' || w[1] == '+')])) {
	        if (bnice_parse_adj (w + 1, &incr) < 0)
	            { char *q_ = bos_quote (w + 1); builtin_error ("invalid adjustment %s", q_ ? q_ : w + 1); free (q_); return BNICE_CANCELED; }
	        adjustment_given = 1;
	        list = list->next;
            continue;
	    }
	    bos_shim_bad_option (w, w[1], "nice");
	    return BNICE_CANCELED;
	}
    if (!list) {
        /* GNU: an adjustment without a command is an error. */
        if (adjustment_given) {
            builtin_error ("a command must be given with an adjustment");
            bos_shim_try_help ("nice");
            return BNICE_CANCELED;
        }
        /* POSIX: with no CMD, print current niceness. */
        errno = 0;
        int cur = getpriority (PRIO_PROCESS, 0);
        if (cur == -1 && errno != 0) {
            builtin_error ("getpriority: %s", strerror (errno));
            return EXECUTION_FAILURE;
        }
        printf ("%d\n", cur);
        return EXECUTION_SUCCESS;
    }
    /* Build argv. */
    int argc = 0;
    for (WORD_LIST *p = list; p; p = p->next) argc++;
    char **argv = calloc ((size_t) argc + 1, sizeof *argv);
    if (!argv) { builtin_error ("calloc: %s", strerror (errno)); return EXECUTION_FAILURE; }
    int i = 0;
    for (WORD_LIST *p = list; p; p = p->next) argv[i++] = p->word->word;
    argv[argc] = NULL;

    bos_child_wait child_wait;
    if (bos_child_wait_begin (&child_wait) < 0) {
        builtin_error ("SIGCHLD setup: %s", strerror (errno));
        free (argv); return EXECUTION_FAILURE;
    }

    /* Fork so we don't poison the calling shell's niceness. */
    maybe_make_export_env ();
    fflush (stdout);
    fflush (stderr);
    /* In a child bash forked just for this builtin, run CMD in place (GNU
       nice execs it); that branch never returns. */
    pid_t pid = bos_owns_process () ? 0 : fork ();
    if (pid < 0) {
        int e = errno;
        bos_child_wait_end (&child_wait);
        builtin_error ("fork: %s", strerror (e));
        free (argv);
        return EXECUTION_FAILURE;
    }
    if (pid == 0) {
        bos_prepare_child ();
        bos_child_wait_child (&child_wait);
        errno = 0;
        if (setpriority (PRIO_PROCESS, 0, getpriority (PRIO_PROCESS, 0) + incr) < 0) {
            fprintf (stderr, "nice: cannot set niceness: %s\n", strerror (errno));
            /* POSIX says: continue anyway with the original priority. */
        }
        bos_exec_program (argv[0], argv, NULL, 1);
        int err = errno;
        char *q = bos_quote (argv[0]);
        fprintf (stderr, "nice: %s: %s\n", q ? q : argv[0], strerror (err));
        _exit (err == ENOENT ? 127 : 126);
    }
    free (argv);
    int status = 0;
    pid_t w;
    while ((w = bos_wait_program (pid, &status)) < 0 && errno == EINTR) ;
    if (w < 0) {
        int e = errno;
        bos_child_wait_end (&child_wait);
        builtin_error ("waitpid: %s", strerror (e));
        return EXECUTION_FAILURE;
    }
    bos_child_wait_end (&child_wait);
    if (WIFEXITED (status))   return WEXITSTATUS (status);
    if (WIFSIGNALED (status)) return 128 + WTERMSIG (status);
    return EXECUTION_FAILURE;
}

char *nice_doc[] = {
    "Run CMD with adjusted scheduling niceness (POSIX nice).",
    "Search PATH for CMD. A standalone builtin can supply a missing program.",
    "",
    "    bashnice [--help|--version] [-n N | --adjustment=N | -N | --N] CMD [ARGS...]",
    "    bashnice                 (print current niceness)",
    "",
    "    -n, --adjustment=N  add N to the niceness (default +10)",
    "    --help      show this help",
    "    --version   show version",
    "",
    "An adjustment with no CMD is an error; a non-numeric N is rejected",
    "(both exit 125). Default increment is +10 (lower priority). Negative N requires",
    "CAP_SYS_NICE or uid 0. Setpriority failures are non-fatal: CMD",
    "still execs at the original priority with a stderr warning.",
    (char *)NULL
};

struct builtin bashnice_struct = {
    "bashnice",
    nice_builtin,
    BUILTIN_ENABLED,
    nice_doc,
    "bashnice [--help|--version] [-n N | --adjustment=N | -N] [CMD [ARGS...]]",
    0
};
