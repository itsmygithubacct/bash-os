/* SPDX-License-Identifier: MIT */
/* gettext.sh: the functions that show translated messages with the values of
   shell variables. ". gettext.sh" takes the text below when PATH has no file
   of that name (patches/gettext-sh.patch); as a command it tells its use.
   Written for bash-os from the gettext manual and the observed behaviour of
   gettext-runtime 0.23. */
#include <config.h>
#include <stdio.h>
#include <string.h>
#include "loadables.h"
#include "shim-prog-name.h"

/* The last function puts the variables that its operand names into the text on
   standard input, in a process of its own: exporting them stays there. */
const char bashos_gettext_sh[] =
    "echo=echo\n"
    "[ \"$(echo '\\t')\" = '\\t' ] || echo='printf %s\\n'\n"
    "eval_gettext () { gettext \"$1\" | gettext_put_in \"$1\"; }\n"
    "eval_ngettext () { ngettext \"$1\" \"$2\" \"$3\" | gettext_put_in \"$1 $2\"; }\n"
    "eval_pgettext () { gettext --context=\"$1\" \"$2\" | gettext_put_in \"$2\"; }\n"
    "eval_npgettext () { ngettext --context=\"$1\" \"$2\" \"$3\" \"$4\" | gettext_put_in \"$2 $3\"; }\n"
    "gettext_put_in () (\n"
    "    eval \"export PATH $(envsubst --variables \"$1\" | tr '\\n' ' ')\"\n"
    "    envsubst \"$1\"\n"
    ")\n";

/* Whether WORD is NAME or a short form of it, with a letter at least. */
static int
gs_option (const char *word, const char *name)
{
    size_t n = strlen (word);
    return n > 2 && !strncmp (word, name, n);
}

int
gettext_sh_builtin (WORD_LIST *list)
{
    const char *word = list && !list->next ? list->word->word : "";
    if (gs_option (word, "--version")) {
        printf ("%s (GNU gettext-runtime) 0.23.1\n", bos_shim_prog_name ("gettext.sh"));
        return sh_chkwrite (EXECUTION_SUCCESS);
    }
    int help = gs_option (word, "--help");
    FILE *to = help ? stdout : stderr;
    fputs ("Shell functions that show translated messages, as in gettext-runtime 0.23.1\nUsage: . gettext.sh\n", to);
    return help ? sh_chkwrite (EXECUTION_SUCCESS) : EXECUTION_FAILURE;
}

char *gettext_sh_doc[] = {
    "Define functions that show translated messages with variables in them.",
    "",
    "A script reads it with \". gettext.sh\". It then has:",
    "",
    "  eval_gettext MSGID                            as gettext",
    "  eval_ngettext MSGID MSGID-PLURAL COUNT        as ngettext",
    "  eval_pgettext CONTEXT MSGID                   as gettext --context",
    "  eval_npgettext CONTEXT MSGID MSGID-PLURAL COUNT",
    "",
    "In the message, $NAME and ${NAME} become the values of shell variables:",
    "",
    "  eval_gettext 'Cannot open $file'; echo",
    "",
    "The variable echo is set to a command that prints its operand as it is.",
    "",
    "As a command, gettext.sh only tells its use, with exit status 1; --help",
    "and --version end with 0.",
    (char *) NULL
};

struct builtin gettext_sh_struct = {
    "gettext.sh", gettext_sh_builtin, BUILTIN_ENABLED, gettext_sh_doc,
    ". gettext.sh | gettext.sh --help|--version", 0
};
