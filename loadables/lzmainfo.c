/* SPDX-License-Identifier: MIT */
/* lzmainfo shows what the header of a .lzma file says: one byte with the
   coding of the text, four with the size of the dictionary and eight with
   the length of the text, or all bits set where that is not known. */
#include <config.h>
#include "loadables.h"
#include "utility-signal.h"
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <unistd.h>
#include "gnu-longopt.h"
#include "xz-name.h"

#define LI_HEADER 13

extern char *dist_version;
extern char *lzmainfo_doc[];

/* What the header in FD, a file called NAME, says. TITLE goes above it. */
static int
li_show (int fd, const char *name, const char *title)
{
    unsigned char b[LI_HEADER];
    size_t have = 0;
    uint64_t dict = 0, size = 0;

    while (have < sizeof b) {
        ssize_t n = read (fd, b + have, sizeof b - have);
        if (n < 0 && errno == EINTR && !bos_stopped ()) {
            continue;
        }
        if (n < 0) {
            builtin_error ("%s: %s", xz_shown(name), strerror (errno));
            return EXECUTION_FAILURE;
        }
        if (n == 0) {
            builtin_error ("%s: File is too small to be a .lzma file", xz_shown(name));
            return EXECUTION_FAILURE;
        }
        have += (size_t) n;
    }
    int lc = b[0] % 9, lp = b[0] / 9 % 5, pb = b[0] / 45;
    if (pb > 4 || lc + lp > 4) {
        builtin_error ("%s: Not a .lzma file", xz_shown(name));
        return EXECUTION_FAILURE;
    }
    for (int i = 3; i >= 0; i--)
        dict = dict << 8 | b[1 + i];
    for (int i = 7; i >= 0; i--)
        size = size << 8 | b[5 + i];
    int bits = 0;
    while (dict >> bits > 1)
        bits++;

    if (title)
        puts (xz_shown(title));
    fputs ("Uncompressed size:             ", stdout);
    if (size == UINT64_MAX)
        puts ("Unknown");
    else
        printf ("%llu MB (%llu bytes)\n", (unsigned long long) ((size >> 20) + (size >> 19 & 1)),
                (unsigned long long) size);
    printf ("Dictionary size:               %llu MB (2^%d bytes)\n",
            (unsigned long long) ((dict >> 20) + (dict >> 19 & 1)), bits);
    printf ("Literal context bits (lc):     %d\n", lc);
    printf ("Literal pos bits (lp):         %d\n", lp);
    printf ("Number of pos bits (pb):       %d\n", pb);
    return EXECUTION_SUCCESS;
}

int
lzmainfo_builtin (WORD_LIST *list)
{
    static const struct bos_longopt longopts[] = {
        { "help", BOS_NO_ARG, BOS_OPT_HELP }, { "version", BOS_NO_ARG, BOS_OPT_VERSION }, { 0 }
    };
    bos_getopt g;
    int c, rc = EXECUTION_SUCCESS;

    bos_getopt_init (&g, "lzmainfo", "", longopts, list);
    g.no_hint = 1;
    while ((c = bos_getopt_next (&g)) != -1) {
        bos_getopt_free (&g);
        if (c == BOS_OPT_HELP) {
            puts ("Usage: lzmainfo [--help] [--version] [FILE]...");
            for (int i = 0; lzmainfo_doc[i]; i++)
                puts (lzmainfo_doc[i]);
        } else if (c == BOS_OPT_VERSION)
            printf ("lzmainfo (bash-os) %s\n", dist_version ? dist_version : "");
        else
            return EXECUTION_FAILURE;
        return sh_chkwrite (EXECUTION_SUCCESS);
    }
    if (!g.noperands)
        rc = li_show (STDIN_FILENO, "(stdin)", NULL);
    else
        putchar ('\n');
    for (int i = 0; i < g.noperands; i++) {
        const char *file = g.operands[i];
        if (!strcmp (file, "-")) {
            if (li_show (STDIN_FILENO, "(stdin)", NULL))
                rc = EXECUTION_FAILURE;
            continue;
        }
        int fd = open (file, O_RDONLY | O_CLOEXEC | O_NOCTTY);
        if (fd < 0) {
            int saved = errno;
            builtin_error ("%s: %s", xz_shown(file), strerror (saved));
            rc = EXECUTION_FAILURE;
            continue;
        }
        if (li_show (fd, file, file))
            rc = EXECUTION_FAILURE;
        close (fd);
        putchar ('\n');
    }
    bos_getopt_free (&g);
    return sh_chkwrite (rc);
}

char *lzmainfo_doc[] = {
    "Show what the headers of .lzma files say.",
    "",
    "For each FILE: the length of the text, when the header has it, the size of",
    "the dictionary, and the numbers lc, lp and pb of the coding. Without FILE,",
    "or for -, standard input is read.",
    "",
    "Exit status: 0, or 1 when a FILE could not be read or is no .lzma file.",
    (char *) NULL
};

struct builtin lzmainfo_struct = {
    "lzmainfo", lzmainfo_builtin, BUILTIN_ENABLED, lzmainfo_doc, "lzmainfo [FILE]...", 0
};
