/* SPDX-License-Identifier: MIT */
/* look: show the lines of a sorted file that begin with a string. Written for
   bash-os from look(1) and the observed behaviour of util-linux 2.41. */
#include <config.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"
#include "bos-gnu-help.h"
#include "exported-env.h"
#include "finish-output.h"

#define LK_WORDS "/usr/share/dict/words"
#define LK_WORDS2 "/usr/share/dict/web2"

static WORD_LIST *lk_words;
static const char *lk_prog;
static int lk_letters, lk_fold;

/* How TEXT, without the characters that do not count, compares with the
   line at P: below, equal to or above 0. Only the length of TEXT counts. */
static int
lk_compare (const char *text, const char *p, const char *end)
{
    for (; *text; text++) {
        while (p < end && *p != '\n' && lk_letters && !isalnum ((unsigned char) *p) && !isblank ((unsigned char) *p))
            p++;
        if (p == end || *p == '\n')
            return 1;
        int a = (unsigned char) *text, b = (unsigned char) *p++;
        if (lk_fold) {
            a = tolower (a);
            b = tolower (b);
        }
        if (a != b)
            return a - b;
    }
    return 0;
}

static const char *
lk_next (const char *p, const char *end)
{
    const char *n = p < end ? memchr (p, '\n', (size_t) (end - p)) : NULL;
    return n ? n + 1 : end;
}

/* Show what fits in DATA; whether there was any. */
static int
lk_show (const char *text, const char *data, const char *end)
{
    const char *low = data, *high = end, *p;
    int any = 0;
    /* Halve the part in which the first one must begin. */
    while ((p = lk_next (low + (high - low) / 2, end)) < high && high > low) {
        if (lk_compare (text, p, end) > 0)
            low = p;
        else
            high = p;
    }
    for (p = low; p < end; p = lk_next (p, end)) {
        int c = lk_compare (text, p, end);
        if (c < 0)
            break;
        if (!c) {
            size_t n = (size_t) (lk_next (p, end) - p);
            any = 1;
            if (fwrite (p, 1, n, stdout) != n || interrupt_state)
                break;
        }
    }
    return any;
}

static void
lk_main (int argc, char **unused)
{
    static const struct bos_longopt longs[] = {
        { "alternative", BOS_NO_ARG, 'a' }, { "alphanum", BOS_NO_ARG, 'd' }, { "ignore-case", BOS_NO_ARG, 'f' },
        { "terminate", BOS_REQ_ARG, 't' }, { "version", BOS_NO_ARG, 'V' }, { "help", BOS_NO_ARG, 'h' }, { NULL, 0, 0 }
    };
    const char *file = bos_exported ("WORDLIST"), *data;
    int option, stop = 0, fd, rc = EXECUTION_FAILURE;
    struct stat st;
    char *text = NULL;
    bos_getopt g;
    (void) argc;
    (void) unused;
    lk_letters = lk_fold = 0;
    if (!file || access (file, R_OK))
        file = LK_WORDS;
    bos_getopt_init (&g, lk_prog, "adft:Vh", longs, lk_words);
    while ((option = bos_getopt_next (&g)) != -1)
        switch (option) {
        case 'a': file = LK_WORDS2; break;
        case 'd': lk_letters = 1; break;
        case 'f': lk_fold = 1; break;
        case 't': stop = (unsigned char) *g.optarg; break;
        case 'V':
            puts ("look from util-linux 2.41 (bash-os)");
            rc = EXECUTION_SUCCESS;
            goto done;
        case 'h':
            if (!bos_gnu_help ("look"))
                builtin_help ();
            rc = EXECUTION_SUCCESS;
            goto done;
        default: goto done;
        }
    if (g.noperands < 1 || g.noperands > 2) {
        builtin_error ("bad usage");
        bos_try_help (lk_prog);
        goto done;
    }
    if (g.noperands == 2)
        file = g.operands[1];
    else
        lk_letters = lk_fold = 1;
    text = savestring (g.operands[0]);
    char *cut = stop ? strchr (text, stop) : NULL;
    if (cut)
        cut[1] = '\0';
    if (lk_letters) {
        char *to = text;
        for (const char *from = text; *from; from++)
            if (isalnum ((unsigned char) *from) || isblank ((unsigned char) *from))
                *to++ = *from;
        *to = '\0';
    }
    fd = open (file, O_RDONLY | O_CLOEXEC);
    if (fd < 0 || fstat (fd, &st)) {
        builtin_error ("%s: %s", file, strerror (errno));
        if (fd >= 0)
            close (fd);
        goto done;
    }
    data = mmap (NULL, (size_t) st.st_size, PROT_READ, MAP_SHARED, fd, 0);
    if (data == MAP_FAILED)
        builtin_error ("%s: %s", file, strerror (errno));
    else {
        rc = lk_show (text, data, data + st.st_size) ? EXECUTION_SUCCESS : EXECUTION_FAILURE;
        munmap ((void *) data, (size_t) st.st_size);
    }
    close (fd);
done:
    _exit (bos_finish_output (rc));
}

/* In a process of its own: when the file is cut while it is mapped, reading
   it ends the process, which must not be the shell. */
int
look_builtin (WORD_LIST *list)
{
    lk_prog = bos_shim_prog_name ("look");
    lk_words = list;
    return bos_run_apart_output (list, lk_main);
}

char *look_doc[] = {
    "Show the lines of a sorted FILE that begin with STRING.",
    "",
    "Without FILE, look in the word list $WORDLIST or /usr/share/dict/words,",
    "as with -d and -f.",
    "",
    "Options:",
    "  -a, --alternative     look in /usr/share/dict/web2",
    "  -d, --alphanum        only letters, digits and blanks count",
    "  -f, --ignore-case     upper and lower case are the same",
    "  -t, --terminate CHAR  STRING counts up to the first CHAR in it",
    "  -h, --help            show this help",
    "  -V, --version         show the version",
    "",
    "FILE must be sorted in the way in which the lines are compared.",
    "",
    "Exit Status:",
    "0, or 1 when there is no such line or for an error.",
    (char *) NULL
};

struct builtin look_struct = {
    "look", look_builtin, BUILTIN_ENABLED, look_doc, "look [-adf] [-t CHAR] STRING [FILE]", 0
};
