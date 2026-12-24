/* SPDX-License-Identifier: MIT */
/* envsubst: copy text and put in the values of environment variables.
   Written for bash-os from the gettext manual and the observed behaviour of
   gettext-runtime 0.23. */
#include <config.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"
#include "bos-gnu-help.h"
#include "exported-env.h"
#include "utility-signal.h"

static const struct bos_longopt es_options[] = {
    { "help", BOS_NO_ARG, 'h' }, { "variables", BOS_NO_ARG, 'v' }, { "version", BOS_NO_ARG, 'V' }, { NULL, 0, 0 }
};

/* The state after the text read so far. */
enum { ES_TEXT, ES_DOLLAR, ES_BRACE, ES_NAME, ES_BRACE_NAME };

static struct {
    int state, limited, listing;
    char *name;                         /* being read */
    size_t length, room;
    char **chosen;                      /* the names that are replaced, when limited */
    size_t n_chosen;
} es;

static void
es_reference (int braces)
{
    const char *value;
    es.name[es.length] = '\0';
    if (es.listing == 1) {
        puts (es.name);
        return;
    }
    if (es.listing) {
        es.chosen = xrealloc (es.chosen, (es.n_chosen + 1) * sizeof *es.chosen);
        es.chosen[es.n_chosen++] = savestring (es.name);
        return;
    }
    int replace = !es.limited;
    for (size_t i = 0; i < es.n_chosen && !replace; i++)
        replace = !strcmp (es.chosen[i], es.name);
    if (!replace)
        printf (braces ? "${%s}" : "$%s", es.name);
    else if ((value = bos_exported (es.name)))
        fputs (value, stdout);
}

/* What was read is no reference after all. */
static void
es_plain (void)
{
    if (es.listing)
        return;
    putchar ('$');
    if (es.state != ES_DOLLAR)
        putchar ('{');
    if (es.state == ES_BRACE_NAME)
        fwrite (es.name, 1, es.length, stdout);
}

static int
es_letter (int c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

/* C is the next character, or EOF. */
static void
es_take (int c)
{
    int in_name = es.state == ES_NAME || es.state == ES_BRACE_NAME;
    if (es.state == ES_DOLLAR && c == '{') {
        es.state = ES_BRACE;
        return;
    }
    if (es.state != ES_TEXT && (es_letter (c) || (in_name && c >= '0' && c <= '9'))) {
        if (!in_name) {
            es.state = es.state == ES_DOLLAR ? ES_NAME : ES_BRACE_NAME;
            es.length = 0;
        }
        if (es.length + 2 > es.room)
            es.name = xrealloc (es.name, es.room = es.room * 2 + 64);
        es.name[es.length++] = (char) c;
        return;
    }
    if (es.state == ES_BRACE_NAME && c == '}') {
        es_reference (1);
        es.state = ES_TEXT;
        return;
    }
    if (es.state == ES_NAME)
        es_reference (0);
    else if (es.state != ES_TEXT)
        es_plain ();
    es.state = c == '$' ? ES_DOLLAR : ES_TEXT;
    if (c != EOF && c != '$' && !es.listing)
        putchar (c);
}

static void
es_text (const char *text)
{
    while (*text)
        es_take ((unsigned char) *text++);
    es_take (EOF);
}

int
envsubst_builtin (WORD_LIST *list)
{
    const char *prog = bos_shim_prog_name ("envsubst");
    int option, variables = 0, rc = EXECUTION_FAILURE;
    bos_getopt g;
    memset (&es, 0, sizeof es);
    bos_getopt_init (&g, prog, "hvV", es_options, list);
    while ((option = bos_getopt_next (&g)) != -1)
        switch (option) {
        case 'v': variables = 1; break;
        case 'h':
            if (!bos_gnu_help ("envsubst"))
                builtin_help ();
            rc = EXECUTION_SUCCESS;
            goto done;
        case 'V':
            printf ("%s (GNU gettext-runtime) 0.23.1\n", prog);
            rc = sh_chkwrite (EXECUTION_SUCCESS);
            goto done;
        default: goto done;
        }
    if (g.noperands > 1) {
        builtin_error ("too many arguments");
        goto done;
    }
    if (variables && !g.noperands) {
        builtin_error ("missing arguments");
        goto done;
    }
    if (g.noperands) {
        es.listing = variables ? 1 : 2;
        es_text (g.operands[0]);
        es.limited = 1;
        es.listing = 0;
    }
    rc = EXECUTION_SUCCESS;
    while (!variables) {
        unsigned char block[16384];
        ssize_t n = read (STDIN_FILENO, block, sizeof block);
        if (n < 0 && errno == EINTR && !interrupt_state && !bos_program_is_dead ())
            continue;
        if (n < 0 && errno != EINTR) {
            int why = errno;
            fflush (stdout);
            builtin_error ("error while reading \"standard input\": %s", strerror (why));
            rc = EXECUTION_FAILURE;
        }
        if (n <= 0)
            break;
        for (ssize_t i = 0; i < n; i++)
            es_take (block[i]);
    }
    if (!variables && rc == EXECUTION_SUCCESS)
        es_take (EOF);
    rc = sh_chkwrite (rc);
done:
    for (size_t i = 0; i < es.n_chosen; i++)
        free (es.chosen[i]);
    free (es.chosen);
    free (es.name);
    bos_getopt_free (&g);
    QUIT;
    return rc;
}

char *envsubst_doc[] = {
    "Put the values of environment variables into text.",
    "",
    "Copies standard input to standard output. Each $NAME and ${NAME} becomes the",
    "value of the exported variable, or nothing when it is not set. With",
    "SHELL-FORMAT, a text that has such references, only the variables that are",
    "named there are replaced.",
    "",
    "Options:",
    "  -v, --variables  only list the names in SHELL-FORMAT, one on a line",
    "  -h, --help       show this help",
    "  -V, --version    show the version",
    (char *) NULL
};

struct builtin envsubst_struct = {
    "envsubst", envsubst_builtin, BUILTIN_ENABLED, envsubst_doc,
    "envsubst [OPTION]... [SHELL-FORMAT]", 0
};
