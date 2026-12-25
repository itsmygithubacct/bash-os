/* SPDX-License-Identifier: MIT */
/* isutf8: check whether files are valid UTF-8. Written for bash-os from
   isutf8(1) and the observed behaviour of moreutils 0.69. */
#include "moreutils.h"
#include "gnu-longopt.h"
#include <ctype.h>
#include <stdint.h>

static int iu_quiet, iu_list, iu_invert, iu_verbose;

/* The first bytes of characters: how many follow, what the second one may be,
   and how the messages speak of them. */
static const struct {
    unsigned char first, last, more, low, high;
    const char *what, *missing, *byte[3];
} iu_kinds[] = {
    { 0xC2, 0xDF, 1, 0x80, 0xBF, "between C2 and DF", "expecting a 2nd byte.", { "expecting a 2nd byte between 80 and BF" } },
    { 0xE0, 0xE0, 2, 0xA0, 0xBF, "of E0", "expecting two following bytes.", { "expecting a 2nd byte between A0 and BF.", "expecting a 3nd byte between 80 and BF." } },
    { 0xE1, 0xEC, 2, 0x80, 0xBF, "between E1 and EC", "expecting two following bytes.", { "expecting the 2nd byte between 80 and BF.", "expecting the 3rd byte between 80 and BF." } },
    { 0xED, 0xED, 2, 0x80, 0x9F, "of ED", "expecting two following bytes.", { "expecting 2nd byte between 80 and 9F.", "expecting 3rd byte between 80 and BF." } },
    { 0xEE, 0xEF, 2, 0x80, 0xBF, "between EE and EF", "two following bytes.", { "expecting 2nd byte between 80 and BF.", "expecting 3rd byte between 80 and BF." } },
    { 0xF0, 0xF0, 3, 0x90, 0xBF, "of F0", "expecting three following bytes.", { "expecting 2nd byte between 90 and BF.", "expecting 3rd byte between 80 and BF.", "expecting 4th byte between 80 and BF." } },
    { 0xF1, 0xF3, 3, 0x80, 0xBF, "of F1, F2, or F3", "expecting three following bytes.", { "expecting a 2nd byte between 80 and BF.", "expecting a 3rd byte between 80 and BF.", "expecting a 4th byte between 80 and BF." } },
    { 0xF4, 0xF4, 3, 0x80, 0x8F, "of F4", "expecting three following bytes.", { "expecting 2nd byte between 80 and 8F.", "expecting 3rd byte between 80 and BF.", "expecting 4th byte between 80 and BF." } },
};
enum { IU_KINDS = sizeof iu_kinds / sizeof *iu_kinds };

/* The first wrong byte from AT to END, or END. */
static const unsigned char *
iu_check (const unsigned char *at, const unsigned char *end)
{
    while (at < end) {
        if (*at < 0x80) {
            uint64_t word;
            for (; end - at >= 8; at += 8) {
                memcpy (&word, at, 8);
                if (word & 0x8080808080808080u) break;
            }
            while (at < end && *at < 0x80) at++;
            continue;
        }
        int k = 0;
        while (k < IU_KINDS && *at > iu_kinds[k].last) k++;
        if (k == IU_KINDS || *at < iu_kinds[k].first || end - at <= iu_kinds[k].more
            || at[1] < iu_kinds[k].low || at[1] > iu_kinds[k].high) return at;
        for (int i = 2; i <= iu_kinds[k].more; i++)
            if ((at[i] & 0xC0) != 0x80) return at;
        at += iu_kinds[k].more + 1;
    }
    return end;
}

/* Tell of the wrong byte AT; the text goes from START to END. */
static void
iu_tell (const char *name, const unsigned char *start, const unsigned char *at, const unsigned char *end,
         size_t line, size_t column, size_t byte)
{
    int k = 0, wrong = 1;
    if (iu_quiet || iu_invert) return;
    if (iu_list) {
        puts (name);
        return;
    }
    printf ("%s: line %zu, char %zu, byte %zu: ", name, line, column, byte);
    while (k < IU_KINDS && (*at < iu_kinds[k].first || *at > iu_kinds[k].last)) k++;
    if (k == IU_KINDS) puts ("Expecting bytes in the following ranges: 00..7F C2..F4.");
    else if (end - at <= iu_kinds[k].more) printf ("After a first byte %s, %s\n", iu_kinds[k].what, iu_kinds[k].missing);
    else {
        if (at[1] >= iu_kinds[k].low && at[1] <= iu_kinds[k].high)
            for (wrong = 2; (at[wrong] & 0xC0) == 0x80;) wrong++;
        printf ("After a first byte %s, %s\n", iu_kinds[k].what, iu_kinds[k].byte[wrong - 1]);
        wrong++;
    }
    if (!iu_verbose) return;
    /* The bytes around it, with marks below the wrong ones. */
    char hex[64] = "", text[24] = "", marks[64], under[24];
    int before = at - start < 8 ? at - start : 8, n = 0;
    for (const unsigned char *c = at - before; c < end && c < at + 8; c++, n++) {
        sprintf (hex + n * 3, "%02X ", *c);
        text[n] = *c >= 0x20 && *c < 0x7F ? *c : '.';
    }
    text[n] = 0;
    memset (marks, ' ', sizeof marks);
    memset (marks + before * 3, '^', wrong * 3 - 1);
    marks[before * 3 + wrong * 3 - 1] = 0;
    memset (under, ' ', sizeof under);
    memset (under + before, '^', wrong);
    under[before + wrong] = 0;
    printf ("%-49s| %s\n%-49s| %s\n\n", hex, text, marks, under);
}

/* Lines from START to AT, and bytes in the last one, added to the counts. */
static void
iu_count (const unsigned char *start, const unsigned char *at, size_t *line, size_t *column)
{
    for (const unsigned char *c; (c = memchr (start, '\n', at - start)); start = c + 1) ++*line, *column = 0;
    *column += at - start;
}

/* stdin is looked at line by line, as it comes. */
static int
iu_input (void)
{
    struct mu_text text = { 0 };
    size_t line = 1, byte = 0;
    for (ssize_t n = 1; n > 0;) {
        if (text.room - text.size < 1 << 16) text.at = xrealloc (text.at, text.room = text.room * 2 + (1 << 17));
        n = mu_read (STDIN_FILENO, text.at + text.size, text.room - text.size);
        size_t have = text.size;
        if (n > 0) text.size += n;
        const char *last = n > 0 ? memrchr (text.at + have, '\n', n) : text.at + text.size - 1;
        if (!last || !text.size) continue;
        const unsigned char *start = (unsigned char *) text.at, *end = (unsigned char *) last + 1, *at = iu_check (start, end);
        if (at < end) {
            size_t column = 0;
            iu_count (start, at, &line, &column);
            const unsigned char *stop = memchr (at, '\n', end - at), *head = at;
            while (head > start && head[-1] != '\n') head--;
            iu_tell ("(standard input)", head, at, stop ? stop + 1 : end, line, column, byte + (at - start));
            return EXECUTION_FAILURE;
        }
        for (const unsigned char *c = start; (c = memchr (c, '\n', end - c)); c++) line++;
        byte += end - start;
        text.size -= end - start;
        memmove (text.at, end, text.size);
    }
    return 0;
}

static int
iu_file (const char *name)
{
    int fd = open (name, O_RDONLY | O_CLOEXEC), status = 0;
    struct stat s;
    if (fd < 0 || fstat (fd, &s) < 0) {
        fflush (stdout);
        fprintf (stderr, "isutf8: %s: %s\n", name, strerror (errno));
        return EXECUTION_FAILURE;
    }
    struct mu_text text = { 0 };
    void *map = S_ISREG (s.st_mode) && s.st_size ? mmap (NULL, s.st_size, PROT_READ, MAP_PRIVATE, fd, 0) : MAP_FAILED;
    if (map != MAP_FAILED) text.at = map, text.size = s.st_size;
    else if (!S_ISDIR (s.st_mode)) mu_read_all (fd, &text);
    close (fd);
    const unsigned char *start = (unsigned char *) text.at, *end = start + text.size, *at = iu_check (start, end);
    if (at < end) {
        size_t line = 1, column = 0;
        iu_count (start, at, &line, &column);
        iu_tell (name, start, at, end, line, column + 1, at - start);
        status = EXECUTION_FAILURE;
    } else if (iu_invert && !iu_quiet && text.size) puts (name);
    if (map != MAP_FAILED) munmap (map, text.size);
    else free (text.at);
    return status;
}

static void
iu_help (void)
{
    puts ("Usage: isutf8 [OPTION]... [FILE]...\n"
          "Tell which files are not valid UTF-8, and where. Without FILE, look at stdin.\n"
          "\n"
          "  -h, --help       show this text\n"
          "  -q, --quiet      show nothing; only the status counts\n"
          "  -l, --list       show only the names of the files\n"
          "  -i, --invert     show the names of the valid files instead\n"
          "  -v, --verbose    show the bytes around the wrong one as well");
}

static void
iu_main (int argc __attribute__ ((unused)), char **argv __attribute__ ((unused)))
{
    static const struct bos_longopt longs[] = {
        { "help", BOS_NO_ARG, 'h' }, { "quiet", BOS_NO_ARG, 'q' }, { "list", BOS_NO_ARG, 'l' },
        { "invert", BOS_NO_ARG, 'i' }, { "verbose", BOS_NO_ARG, 'v' }, { NULL, 0, 0 }
    };
    int status = 0;
    bos_getopt g;
    bos_getopt_init (&g, "isutf8", "hqliv", longs, mu_list);
    g.no_hint = 1;
    for (int c; (c = bos_getopt_next (&g)) != -1;)
        switch (c) {
        case 'q': iu_quiet = 1; break;
        case 'l': iu_list = 1; break;
        case 'i': iu_invert = 1; break;
        case 'v': iu_verbose = 1; break;
        default:
            iu_help ();
            exit (c != 'h');
        }
    if (!g.noperands) status = iu_input ();
    for (int i = 0; i < g.noperands; i++) status |= iu_file (g.operands[i]);
    exit (bos_finish_output (status));
}

int
isutf8_builtin (WORD_LIST *list)
{
    return mu_start (list, iu_main);
}

char *isutf8_doc[] = {
    "Tell whether files are valid UTF-8.",
    "",
    "For every file that is not, the place of the first wrong byte is shown.",
    "Without FILE, stdin is looked at.",
    "",
    "  -q, --quiet     show nothing; only the status counts",
    "  -l, --list      show only the names of the files",
    "  -i, --invert    show the names of the valid files instead",
    "  -v, --verbose   show the bytes around the wrong one as well",
    "",
    "Exit status: 0 when all are valid, otherwise 1.",
    (char *) NULL
};

struct builtin isutf8_struct = {
    "isutf8", isutf8_builtin, BUILTIN_ENABLED, isutf8_doc, "isutf8 [-qliv] [FILE]...", 0
};
