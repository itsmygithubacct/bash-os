/* SPDX-License-Identifier: MIT */
/* ngettext: gettext for a message with a number. The work is in gettext.c. */
#include <config.h>
#include "loadables.h"

extern int bos_gettext_run (const char *name, WORD_LIST *list, int numbered);

int
ngettext_builtin (WORD_LIST *list)
{
    return bos_gettext_run ("ngettext", list, 1);
}

char *ngettext_doc[] = {
    "Show the translation of a message that depends on a number.",
    "",
    "Prints the form of the message for COUNT in the language of the locale. When",
    "there is no translation, MSGID is printed for 1 and MSGID-PLURAL otherwise.",
    "",
    "Options:",
    "  -d, --domain=TEXTDOMAIN  the catalog to search",
    "  -c, --context=CONTEXT    the context of the message",
    "  -e                       replace escapes such as \\n and \\t in the messages",
    "  -E                       accepted and ignored",
    "  -h, --help               show this help",
    "  -V, --version            show the version",
    "",
    "Without a domain the variable TEXTDOMAIN names it. TEXTDOMAINDIR is the folder",
    "with the catalogs, /usr/share/locale when it is not set.",
    (char *) NULL
};

struct builtin ngettext_struct = {
    "ngettext", ngettext_builtin, BUILTIN_ENABLED, ngettext_doc,
    "ngettext [OPTION]... [TEXTDOMAIN] MSGID MSGID-PLURAL COUNT", 0
};
