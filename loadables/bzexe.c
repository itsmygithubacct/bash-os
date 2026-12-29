/* SPDX-License-Identifier: MIT */
/* bzexe is gzexe with bzip2; see gzexe.c. */
#include <config.h>
#include "loadables.h"
#include <sys/stat.h>
#include "utility-signal.h"

extern int bashos_gzexe (WORD_LIST *, const char *, char *, char **);

char *bzexe_doc[] = {
    "Compress programs with bzip2 so that they still run.",
    "",
    "FILE becomes a shell script that unpacks the program and runs it; the",
    "program as it was gets the name FILE~. The script needs mktemp, tail,",
    "bzip2, chmod and rm.",
    "",
    "Options:",
    "  -d          give the programs back their old form",
    "",
    "Exit status: 0, also when a FILE was left out with a message, or 1 when",
    "one is no file or could not be converted.",
    (char *) NULL
};

int
bzexe_builtin (WORD_LIST *list)
{
    if (!list) {
        puts ("compress executables. original file foo is renamed to foo~\n"
              "usage: bzexe [-d] files...\n"
              "   -d  decompress the executables");
        return sh_chkwrite (1);
    }
    int unpack = !strcmp (list->word->word, "-d"), rc = 0;
    WORD_LIST *flag = list;
    if (unpack) list = list->next;
    if (list && list->next && !strcmp (list->word->word, "--"))
        list = list->next;
    for (; list && !bos_stopped (); list = list->next) {
        const char *file = list->word->word;
        const char *base = strrchr (file, '/');
        base = base ? base + 1 : file;
        struct stat st;
        if (stat (file, &st) < 0 || !S_ISREG (st.st_mode)) {
            printf ("bzexe: %s not a file\n", file);
            rc = 1;
        } else if (st.st_mode & (S_ISUID | S_ISGID)) {
            printf ("bzexe: %s has %s permission, unchanged\n", file,
                    st.st_mode & S_ISUID ? "setuid" : "setgid");
        } else if (!unpack && (!strcmp (base, "sed") || !strcmp (base, "bzip2"))) {
            printf ("bzexe: %s would depend on itself\n", file);
        } else {
            /* Pass one literal name to the common, atomic script writer. */
            WORD_LIST operand = { .word = list->word };
            WORD_DESC dash = { .word = "--" };
            WORD_LIST end = { .word = &dash, .next = &operand };
            WORD_LIST decode = { .word = flag->word, .next = &end };
            if (bashos_gzexe (unpack ? &decode : &end, "bzexe", "bzip2", bzexe_doc))
                rc = 1;
        }
    }
    QUIT;
    return sh_chkwrite (rc);
}

struct builtin bzexe_struct = {
    "bzexe", bzexe_builtin, BUILTIN_ENABLED, bzexe_doc, "bzexe [-d] FILE...", 0
};
