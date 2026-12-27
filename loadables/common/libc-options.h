/* SPDX-License-Identifier: MIT */
#ifndef BOS_LIBC_OPTIONS_H
#define BOS_LIBC_OPTIONS_H
#include "gnu-longopt.h"

/* The two glibc file compilers use the same argp conventions. */
static int compiler_options(bos_getopt *g, WORD_LIST *list, int catalog,
                            const char **output, const char **extra)
{
    enum { FLAG = BOS_OPT_FIRST, USAGE };
    const char *name = catalog ? "gencat" : "iconvconfig";
    const struct bos_longopt opts[] = {
        {"output",1,'o'}, {catalog ? "header" : "prefix",1,'H'},
        {catalog ? "new" : "nostdlib",0,FLAG}, {"usage",0,USAGE},
        {"help",0,BOS_OPT_HELP}, {"version",0,'V'}, {NULL,0,0}
    };
    bos_getopt_init(g,name,catalog ? "H:o:?V" : "o:?V",opts,list);
    g->no_hint=1;
    int flag=0, c;
    while ((c=bos_getopt_next(g))!=-1) {
        switch (c) {
        case 'o': *output=g->optarg; break;
        case 'H': *extra=g->optarg; break;
        case FLAG: flag=1; break;
        case 'V':
            printf("%s (Debian GLIBC 2.41-12+deb13u6) 2.41\n",name);
            return -1;
        case BOS_OPT_ERROR:
            if (g->optopt!='?' || !g->word || g->word[1]=='-') {
                fprintf(stderr,"Try `%s --help' or `%s --usage' for more information.\n",name,name);
                _exit(64);
            }
            /* fall through */
        case BOS_OPT_HELP:
            puts(catalog ?
                "Usage: gencat [OPTION...] -o OUTPUT-FILE [INPUT-FILE]...\n"
                "  or:  gencat [OPTION...] [OUTPUT-FILE [INPUT-FILE]...]\n"
                "Compile numbered messages into a catalog.\n"
                "  -H, --header=NAME   Write C definitions for named messages\n"
                "      --new           Start with an empty catalog" :
                "Usage: iconvconfig [OPTION...] [DIR...]\n"
                "Build the cache of character conversion modules.\n"
                "      --nostdlib      Read only the listed directories\n"
                "      --prefix=PATH   Look up absolute paths below PATH");
            puts("  -o, --output=FILE   Select the destination\n"
                 "  -?, --help          Show these options\n"
                 "      --usage         Show the command syntax\n"
                 "  -V, --version       Show the version");
            return -1;
        case USAGE:
            puts(catalog ?
                "Usage: gencat [-?V] [-H NAME] [-o NAME] [--header=NAME] [--new] [--output=NAME]\n"
                "            [--help] [--usage] [--version] -o OUTPUT-FILE [INPUT-FILE]...\n"
                "  or:  gencat [OPTION...] [OUTPUT-FILE [INPUT-FILE]...]" :
                "Usage: iconvconfig [-?V] [-o FILE] [--nostdlib] [--output=FILE] [--prefix=PATH]\n"
                "            [--help] [--usage] [--version] [DIR...]");
            return -1;
        }
    }
    g->longopts=NULL;
    return flag;
}
#endif
