/* SPDX-License-Identifier: MIT */
#include <config.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <sys/stat.h>
#include <ctype.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "run-apart.h"
#include "demangle.h"

static void
symbol (cf_parser *d, cf_string raw, struct cf_options opt)
{
    fputs (cf_render (d, raw, opt, CF_FILTER), stdout);
    cf_clear (d);
}

static void
filt_usage (FILE *fp)
{
    fputs ("Usage: c++filt [options] [mangled names]\n"
           "  -_, --strip-underscore     Skip one initial underscore before decoding\n"
           "  -n, --no-strip-underscore  Keep the initial underscore (default)\n"
           "  -p, --no-params            Omit C++ function signatures\n"
           "  -i, --no-verbose           Use shorter names where possible\n"
           "  -R, --recurse-limit        Apply the usual input limit (default)\n"
           "  -r, --no-recurse-limit     Allow longer encodings\n"
           "  -t, --types                Recognize bare C++ types too\n"
           "  -s, --format=STYLE         none, auto, gnu-v3, java, gnat, dlang or rust\n"
           "  @FILE                      Insert arguments from FILE\n"
           "  -h, --help                 Print this summary\n"
           "  -v, --version              Print the binutils version\n"
           "With no arguments, filter symbols in text read from standard input.\n"
           "Unrecognized symbols pass through unchanged.\n", fp);
}

/* Response files can include other files. Bound both the recursion and the
   total work in case of repeated includes. All storage is child-local. */
struct words {
    WORD_LIST *head, **tail;
    size_t bytes, count;
};

static void
argument (struct words *w, char *arg, int depth)
{
    FILE *fp;
    if (depth > 64 || ++w->count > 100000) goto excessive;
    if (*arg != '@' || !(fp = fopen (arg+1, "r"))) {
        *w->tail = make_word_list (make_bare_word (arg), NULL);
        w->tail = &(*w->tail)->next;
        return;
    }
    struct stat st;
    if (!fstat (fileno (fp), &st) && S_ISDIR (st.st_mode)) {
        fputs ("c++filt: error: @-file refers to a directory\n", stderr);
        _exit (1);
    }
    char *buf = NULL;
    size_t size = 0, n = 0;
    int c, quote = 0, escape = 0, active = 0;
    for (;;) {
        c = fgetc (fp);
        if (++w->bytes > 8388608) goto excessive;
        if (n+1 >= size) {
            size = size ? size*2 : 256;
            buf = realloc (buf, size);
            if (!buf) goto excessive;
        }
        if (c == EOF || !c || (!quote && !escape && isspace (c))) {
            if (active) {
                buf[n] = 0;
                argument (w, buf, depth+1);
                active = n = 0;
            }
            if (c == EOF || !c) break;
            continue;
        }
        active = 1;
        if (escape) {
            escape = 0;
            if (c == '\n') continue;
        } else if (c == '\\') { escape = 1; continue; }
        else if (quote == c) { quote = 0; continue; }
        else if (!quote && (c == '\'' || c == '"')) { quote = c; continue; }
        buf[n++] = c;
    }
    free (buf);
    fclose (fp);
    return;
excessive:
    fputs ("c++filt: error: too many @-files encountered\n", stderr);
    _exit (1);
}

static void
filter_text (cf_parser *d, struct cf_options opt)
{
    /* The filter processes at most 32766 bytes as one symbol. The next
       character passes through as the separator, even inside a long word. */
    char word[32768];
    size_t n = 0;
    for (;;) {
        int c = getchar ();
        if (c != EOF && (cf_lower (c) || cf_upper (c) || cf_digit (c) || cf_one_of (c, "_.$") || !c)
            && n < sizeof word - 2) {
            word[n++] = c;
            continue;
        }
        if (n) {
            word[n] = 0;
            symbol (d, word, opt);
            n = 0;
        }
        if (c == EOF) break;
        putchar (c);
        if (c == '\n') fflush (stdout);
    }
}

static void
filt_main (int argc, char **argv)
{
    static const struct bos_longopt opts[] = {
        {"strip-underscore", BOS_NO_ARG, '_'}, {"format", BOS_REQ_ARG, 's'},
        {"help", BOS_NO_ARG, 'h'}, {"no-params", BOS_NO_ARG, 'p'},
        {"no-strip-underscores", BOS_NO_ARG, 'n'}, {"no-verbose", BOS_NO_ARG, 'i'},
        {"types", BOS_NO_ARG, 't'}, {"version", BOS_NO_ARG, 'v'},
        {"recurse-limit", BOS_NO_ARG, 'R'}, {"recursion-limit", BOS_NO_ARG, 'R'},
        {"no-recurse-limit", BOS_NO_ARG, 'r'}, {"no-recursion-limit", BOS_NO_ARG, 'r'},
        {NULL, 0, 0}
    };
    struct cf_options opt = {CF_AUTO, 0, 1, 1, 0, 1};
    struct words words = {0};
    words.tail = &words.head;
    bos_pipe_as_given ();
    for (int i = 1; i < argc; i++) argument (&words, argv[i], 0);
    bos_getopt g;
    bos_getopt_init (&g, "c++filt", "_nips:trRhv", opts, words.head);
    g.no_hint = 1;
    int c;
    while ((c = bos_getopt_next (&g)) != -1) {
        switch (c) {
        case '_': opt.strip = 1; break;
        case 'n': opt.strip = 0; break;
        case 'i': opt.verbose = 0; break;
        case 'p': opt.params = 0; break;
        case 't': opt.types = 1; break;
        case 'R': case 'r': opt.limit = c == 'R'; break;
        case 's': {
            if (!cf_style (&opt, g.optarg)) {
                fprintf (stderr, "c++filt: unknown demangling style `%s'\n", g.optarg);
                _exit (1);
            }
            break;
        }
        case 'v':
            puts ("GNU c++filt (GNU Binutils for Debian) 2.44\n"
                  "Copyright (C) 2025 Free Software Foundation, Inc.\n"
                  "This program is free software; you may redistribute it under the terms of\n"
                  "the GNU General Public License version 3 or (at your option) any later version.\n"
                  "This program has absolutely no warranty.");
            return;
        case 'h': filt_usage (stdout); return;
        default: filt_usage (stderr); _exit (1);
        }
    }
    cf_parser d = {0};
    if (opt.style == CF_JAVA) opt.params = 1;
    if (g.noperands) {
        for (int i = 0; i < g.noperands; i++) {
            symbol (&d, g.operands[i], opt);
            putchar ('\n');
        }
    } else if (opt.style == CF_NONE) {
        fputs ("c++filt: Internal error: no symbol alphabet for current style\n", stderr);
        _exit (1);
    } else filter_text (&d, opt);
}

int
c__filt_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, filt_main);
}

char *c__filt_doc[] = {
    "Decode linker symbols in the supplied arguments or in text from stdin.",
    "Use c++filt --help for styles and display options.", NULL
};
struct builtin c__filt_struct = {
    "c++filt", c__filt_builtin, BUILTIN_ENABLED, c__filt_doc,
    "c++filt [options] [mangled names]", 0
};
