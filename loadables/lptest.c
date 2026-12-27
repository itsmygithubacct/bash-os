/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"
#include "run-apart.h"

static void lptest_main (int argc, char **argv);

int lptest_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, lptest_main);
}

char *lptest_doc[] = { "Write a rotating pattern of printable ASCII characters.", NULL };
struct builtin lptest_struct = {
    "lptest", lptest_builtin, BUILTIN_ENABLED, lptest_doc,
    "lptest [length] [count]", 0
};

static void lptest_main (int argc, char **argv)
{
    int width = argc > 1 ? (int)strtol (argv[1], NULL, 10) : 79;
    int rows = argc > 2 ? (int)strtol (argv[2], NULL, 10) : 200;
    bos_pipe_as_given ();
    for (int row = 0; row < rows; row++) {
        int ch = ' ' + (row % 95 + 1) % 95;
        for (int i = 0; i < width; i++) {
            if (putchar (ch) == EOF) return;
            if (++ch > '~') ch = ' ';
        }
        if (putchar ('\n') == EOF) return;
    }
}
