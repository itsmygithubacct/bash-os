/* SPDX-License-Identifier: MIT */
/* gettext, and the work of ngettext: show the translation of a message.
   The catalogs are read by bashgettext.c. Written for bash-os from the
   gettext manual and the observed behaviour of gettext-runtime 0.23. */
#include <config.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"
#include "bos-gnu-help.h"
#include "exported-env.h"

extern const char *bashos_gettext_find (const char *, const char *, const char *, const char *, int, unsigned long);
extern unsigned long bashos_gettext_count (const char *);

static const struct bos_longopt gx_options[] = {
    { "context", BOS_REQ_ARG, 'c' }, { "domain", BOS_REQ_ARG, 'd' }, { "help", BOS_NO_ARG, 'h' },
    { "version", BOS_NO_ARG, 'V' }, { NULL, 0, 0 }
};

/* Replace the escapes of TEXT in place. An echo-like \c is dropped and
   noted in *ENDS; without ENDS it is no escape. */
static void
gx_unescape (char *text, int *ends)
{
    static const char from[] = "abfnrtv\\", to[] = "\a\b\f\n\r\t\v\\";
    char *out = text;
    for (const char *p = text; *p;) {
        const char *at;
        if (*p != '\\' || !p[1])
            *out++ = *p++;
        else if ((at = strchr (from, p[1]))) {
            *out++ = to[at - from];
            p += 2;
        } else if (p[1] == 'c' && ends) {
            *ends = 1;
            p += 2;
        } else if (p[1] >= '0' && p[1] <= '7') {
            int value = 0;
            p++;
            for (int i = 0; i < 3 && *p >= '0' && *p <= '7'; i++)
                value = value * 8 + *p++ - '0';
            *out++ = (char) value;
        } else {
            *out++ = *p++;
            *out++ = *p++;
        }
    }
    *out = '\0';
}

static const char *
gx_find (const char *domain, const char *context, const char *id, const char *plural, unsigned long n)
{
    const char *found = NULL;
    if (domain && *domain)
        found = bashos_gettext_find (domain, bos_exported ("TEXTDOMAINDIR"), context, id, plural != NULL, n);
    return found ? found : plural && n != 1 ? plural : id;
}

int
bos_gettext_run (const char *name, WORD_LIST *list, int numbered)
{
    const char *prog = bos_shim_prog_name (name), *domain = NULL, *context = NULL;
    int option, escapes = 0, echo = 0, no_line = 0, rc = EXECUTION_FAILURE;
    bos_getopt g;
    bos_getopt_init (&g, prog, numbered ? "c:d:eEhV" : "c:d:eEhnsV", gx_options, list);
    g.posix = 1;
    while ((option = bos_getopt_next (&g)) != -1)
        switch (option) {
        case 'c': context = g.optarg; break;
        case 'd': domain = g.optarg; break;
        case 'e': escapes = 1; break;
        case 'E': break;
        case 'n': no_line = 1; break;
        case 's': echo = 1; break;
        case 'h':
            if (!bos_gnu_help (name))
                builtin_help ();
            rc = EXECUTION_SUCCESS;
            goto done;
        case 'V':
            printf ("%s (GNU gettext-runtime) 0.23.1\n", prog);
            rc = sh_chkwrite (EXECUTION_SUCCESS);
            goto done;
        default: goto done;
        }
    char **words = g.operands;
    int n = g.noperands, needed = numbered ? 3 : 1;
    if (!echo && n > needed + 1) {
        builtin_error ("too many arguments");
        goto done;
    }
    if (!echo && n < needed) {
        builtin_error ("missing arguments");
        goto done;
    }
    if (!echo && n > needed) {
        domain = *words++;
        n--;
    }
    if (!domain)
        domain = bos_exported ("TEXTDOMAIN");
    char *of_domain = domain ? savestring (domain) : NULL;
    if (escapes)
        for (int i = 0; i < (numbered ? 2 : n); i++)
            gx_unescape (words[i], numbered ? NULL : &no_line);
    if (numbered)
        fputs (gx_find (of_domain, context, words[0], words[1], bashos_gettext_count (words[2])), stdout);
    else
        for (int i = 0; i < n; i++) {
            if (i)
                putchar (' ');
            fputs (gx_find (of_domain, context, words[i], NULL, 1), stdout);
        }
    if (echo && !no_line)
        putchar ('\n');
    free (of_domain);
    rc = sh_chkwrite (EXECUTION_SUCCESS);
done:
    bos_getopt_free (&g);
    return rc;
}

int
gettext_builtin (WORD_LIST *list)
{
    return bos_gettext_run ("gettext", list, 0);
}

char *gettext_doc[] = {
    "Show the translation of a message.",
    "",
    "Prints MSGID in the language of the locale, from the catalog of TEXTDOMAIN,",
    "or MSGID itself when there is no translation. No newline is added.",
    "",
    "Options:",
    "  -d, --domain=TEXTDOMAIN  the catalog to search",
    "  -c, --context=CONTEXT    the context of the message",
    "  -s                       print all operands like echo, each translated",
    "  -n                       with -s: no newline at the end",
    "  -e                       replace escapes such as \\n and \\t in the operands",
    "  -E                       accepted and ignored",
    "  -h, --help               show this help",
    "  -V, --version            show the version",
    "",
    "Without a domain the variable TEXTDOMAIN names it. TEXTDOMAINDIR is the folder",
    "with the catalogs, /usr/share/locale when it is not set.",
    (char *) NULL
};

struct builtin gettext_struct = {
    "gettext", gettext_builtin, BUILTIN_ENABLED, gettext_doc,
    "gettext [OPTION]... [[TEXTDOMAIN] MSGID] | gettext [OPTION]... -s [MSGID]...", 0
};
