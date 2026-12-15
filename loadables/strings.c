/* SPDX-License-Identifier: MIT */
/* strings.c - printable strings extractor. */
#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include "loadables.h"

/* Own stdin's stdio state for this invocation. Bash's persistent stdin FILE
   keeps EOF across redirections. Never fclose stdin. */
static FILE *
strings_open_stdin (void)
{
    int fd = dup (STDIN_FILENO);
    FILE *in = fd < 0 ? NULL : fdopen (fd, "rb");
    if (!in) {
        int error = errno;
        if (fd >= 0) close (fd);
        builtin_error ("stdin: %s", strerror (error));
    }
    return in;
}

/* Per-string output prefix, matching binutils print_filename_and_address():
   "FILENAME: " when -f/--print-file-name, then the byte offset of the string
   in the selected radix ("%7lo/%7ld/%7lx ") when -t/-o is given. */
static void
strings_prefix (const char *fname, int print_fname, int radix, long addr)
{
    if (print_fname)
        printf ("%s: ", fname);
    switch (radix) {
        case 8:  printf ("%7lo ", (unsigned long) addr); break;
        case 10: printf ("%7ld ", (long) addr);          break;
        case 16: printf ("%7lx ", (unsigned long) addr); break;
        default: break;   /* radix 0 → no address */
    }
}

/* -e, -U and -s settings for this invocation. */
static int strings_enc = 's';           /* s S b l B L */
static int strings_uni = 'd';           /* d(efault) i l e x h */
static const char *strings_sep = "\n";

/* One run of characters: the bytes to print and its character count. */
typedef struct { char *buf; size_t len, cap, chars; long start; } strings_run;

static int
strings_run_add (strings_run *r, const char *p, size_t n)
{
    if (r->len + n + 1 > r->cap) {
        size_t cap = r->cap ? r->cap * 2 : 64;
        while (cap < r->len + n + 1) cap *= 2;
        char *nb = realloc (r->buf, cap);
        if (!nb) return -1;
        r->buf = nb; r->cap = cap;
    }
    memcpy (r->buf + r->len, p, n);
    r->len += n;
    r->chars++;
    return 0;
}

static void
strings_run_end (strings_run *r, int min, const char *fname, int print_fname, int radix)
{
    if (r->chars >= (size_t) min) {
        strings_prefix (fname, print_fname, radix, r->start);
        fwrite (r->buf, 1, r->len, stdout);
        fputs (strings_sep, stdout);
    }
    r->len = r->chars = 0;
}

/* Length of a valid UTF-8 multibyte sequence at P (N bytes left), else 0. */
static size_t
strings_utf8 (const unsigned char *p, size_t n, unsigned long *cp)
{
    size_t len;
    unsigned long v, min;
    if (p[0] >= 0xC2 && p[0] <= 0xDF) { len = 2; v = p[0] & 0x1F; min = 0x80; }
    else if (p[0] >= 0xE0 && p[0] <= 0xEF) { len = 3; v = p[0] & 0x0F; min = 0x800; }
    else if (p[0] >= 0xF0 && p[0] <= 0xF4) { len = 4; v = p[0] & 0x07; min = 0x10000; }
    else return 0;
    if (n < len) return 0;
    for (size_t i = 1; i < len; i++) {
        if ((p[i] & 0xC0) != 0x80) return 0;
        v = (v << 6) | (p[i] & 0x3F);
    }
    if (v < min || v > 0x10FFFF || (v >= 0xD800 && v <= 0xDFFF)) return 0;
    *cp = v;
    return len;
}

/* Scan F for runs of "graphic" characters of length >= MIN and print them.
   A character is graphic if it is TAB or printable ASCII, as binutils'
   STRING_ISGRAPHIC; -e S adds bytes 128..255 and -w all whitespace. -e b/l/B/L
   read 16- or 32-bit units; -U treats valid UTF-8 sequences as characters. */
static int strings_stream(FILE *f, int min, const char *fname,
                          int print_fname, int radix, int incl_ws) {
    unsigned char *data = NULL;
    size_t cap = 0, n = 0;
    for (;;) {
        if (n == cap) {
            size_t nc = cap ? cap * 2 : 65536;
            unsigned char *nb = realloc (data, nc);
            if (!nb) { free (data); builtin_error ("realloc"); return 1; }
            data = nb; cap = nc;
        }
        size_t got = fread (data + n, 1, cap - n, f);
        n += got;
        if (got == 0) break;
    }
    int rc = ferror (f) ? 1 : 0;
    int width = strings_enc == 'b' || strings_enc == 'l' ? 2
              : strings_enc == 'B' || strings_enc == 'L' ? 4 : 1;
    int big = strings_enc == 'b' || strings_enc == 'B';
    strings_run r = { NULL, 0, 0, 0, 0 };
    size_t i = 0;
    while (i + (size_t) width <= n) {
        unsigned long c = 0;
        for (int k = 0; k < width; k++)
            c |= (unsigned long) data[i + k] << (8 * (big ? width - 1 - k : k));
        int graphic = c <= 255 && (c == '\t' || (c >= 32 && c <= 126)
                      || (strings_enc == 'S' && c > 127)
                      || (incl_ws && isspace ((int) c)));
        size_t step = (size_t) width;
        char out[32];
        size_t olen = 1;
        out[0] = (char) c;
        unsigned long cp;
        size_t ulen;
        if (!graphic && width == 1 && strings_enc == 's' && strings_uni != 'd' && strings_uni != 'i'
            && (ulen = strings_utf8 (data + i, n - i, &cp)) > 0) {
            graphic = 1;
            step = ulen;
            if (strings_uni == 'e' || strings_uni == 'h')
                olen = (size_t) snprintf (out, sizeof out, cp > 0xFFFF ? "\\U%08lx" : "\\u%04lx", cp);
            else if (strings_uni == 'x') {
                olen = (size_t) snprintf (out, sizeof out, "<0x");
                for (size_t k = 0; k < ulen; k++)
                    olen += (size_t) snprintf (out + olen, sizeof out - olen, "%02x", data[i + k]);
                olen += (size_t) snprintf (out + olen, sizeof out - olen, ">");
            } else {
                memcpy (out, data + i, ulen);
                olen = ulen;
            }
        }
        if (graphic) {
            if (r.chars == 0) r.start = (long) i;
            if (strings_run_add (&r, out, olen) < 0) { rc = 1; break; }
        } else {
            strings_run_end (&r, min, fname, print_fname, radix);
            /* Like binutils, resynchronise one byte past the start of a
               non-graphic unit, so wide strings at any offset are found. */
            step = 1;
        }
        i += step;
    }
    strings_run_end (&r, min, fname, print_fname, radix);
    free (r.buf);
    free (data);
    return rc;
}

/* binutils expands @FILE operands: whitespace-separated words with quotes
   and backslash escapes. Returns a new list, or NULL when FILE is unreadable
   (the word then stays literal). */
static WORD_LIST *
strings_response (const char *path, int depth)
{
    FILE *fp = fopen (path, "r");
    if (!fp || depth > 16) { if (fp) fclose (fp); return NULL; }
    WORD_LIST *head = NULL, **tail = &head;
    int c = fgetc (fp);
    for (;;) {
        while (c != EOF && isspace (c)) c = fgetc (fp);
        if (c == EOF) break;
        char *w = NULL; size_t len = 0, cap = 0;
        int quote = 0;
        while (c != EOF && (quote || !isspace (c))) {
            if (c == '\\') { c = fgetc (fp); if (c == EOF) break; }
            else if (quote && c == quote) { quote = 0; c = fgetc (fp); continue; }
            else if (!quote && (c == '\'' || c == '"')) { quote = c; c = fgetc (fp); continue; }
            if (len + 2 > cap) { cap = cap ? cap * 2 : 32; w = xrealloc (w, cap); }
            w[len++] = (char) c;
            c = fgetc (fp);
        }
        if (!w) w = xmalloc (1);
        w[len] = '\0';
        WORD_LIST *sub = w[0] == '@' ? strings_response (w + 1, depth + 1) : NULL;
        if (sub) {
            *tail = sub;
            while (*tail) tail = &(*tail)->next;
            free (w);
        } else {
            *tail = make_word_list (make_bare_word (w), NULL);
            tail = &(*tail)->next;
            free (w);
        }
    }
    fclose (fp);
    if (!head) head = make_word_list (make_bare_word (""), NULL);
    return head;
}

static int parse_min_length(const char *s, int *out) {
    char *end = NULL;
    long v;

    if (s == NULL || *s == '\0')
        return -1;

    errno = 0;
    v = strtol(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0' || v < 1 || v > INT_MAX)
        return -1;

    *out = (int)v;
    return 0;
}

/* Map a -t/--radix argument ("o"/"d"/"x") to a numeric radix; -1 if invalid. */
static int parse_radix(const char *s) {
    if (s && s[0] && s[1] == '\0') {
        if (s[0] == 'o') return 8;
        if (s[0] == 'd') return 10;
        if (s[0] == 'x') return 16;
    }
    return -1;
}

static int strings_main(WORD_LIST *, WORD_LIST **, int *, int *, int *, int *);

int strings_builtin(WORD_LIST *list) {
    int min = 4, rc = EXECUTION_SUCCESS;
    int print_fname = 0, radix = 0, incl_ws = 0;
    WORD_LIST *expanded = NULL, *ops = NULL;
    strings_enc = 's'; strings_uni = 'd'; strings_sep = "\n";
    /* Expand @FILE response files first, as binutils' expandargv does. */
    for (WORD_LIST *p = list; p; p = p->next)
        if (p->word->word[0] == '@') {
            WORD_LIST *out = NULL, **tail = &out;
            for (WORD_LIST *q = list; q; q = q->next) {
                WORD_LIST *sub = q->word->word[0] == '@' ? strings_response (q->word->word + 1, 0) : NULL;
                if (!sub) sub = make_word_list (make_bare_word (q->word->word), NULL);
                *tail = sub;
                while (*tail) tail = &(*tail)->next;
            }
            list = expanded = out;
            break;
        }
    rc = strings_main (list, &ops, &min, &print_fname, &radix, &incl_ws);
    dispose_words (ops);
    if (expanded) dispose_words (expanded);
    return rc;
}

/* Options may follow the file operands, as binutils' getopt_long permutes
   them ("strings FILE -n 6"), unless POSIXLY_CORRECT is set; "--" ends the
   options.  The operands are gathered in *OPSP, which the caller frees. */
static int strings_main(WORD_LIST *list, WORD_LIST **opsp, int *minp, int *pfp, int *radixp, int *wsp) {
    int min = *minp, rc = EXECUTION_SUCCESS;
    int print_fname = *pfp, radix = *radixp, incl_ws = *wsp;
    int posix = getenv ("POSIXLY_CORRECT") != NULL;
    WORD_LIST **ops_tail = opsp;
    while (list) {
        char *w = list->word->word;
        if (w[0] != '-') {
            if (posix) break;
            *ops_tail = make_word_list (make_bare_word (w), NULL);
            ops_tail = &(*ops_tail)->next;
            list = list->next;
            continue;
        }
        if (!strcmp(w, "--")) { list = list->next; break; }
        if (!strcmp(w, "--help") || !strcmp(w, "-h")) {
            builtin_usage();
            return EXECUTION_SUCCESS;
        }
        if (!strcmp(w, "--version") || !strcmp(w, "-v") || !strcmp(w, "-V")) {
            puts("GNU strings (GNU Binutils for Debian) 2.44");
            return EXECUTION_SUCCESS;
        }
        if (!strcmp(w, "-a") || !strcmp(w, "--all")) { list = list->next; continue; }
        if (!strcmp(w, "-f") || !strcmp(w, "--print-file-name")) {
            print_fname = 1; list = list->next; continue;
        }
        if (!strcmp(w, "-w") || !strcmp(w, "--include-all-whitespace")) {
            incl_ws = 1; list = list->next; continue;
        }
        if (!strcmp(w, "-o")) { radix = 8; list = list->next; continue; }
        /* -e ENC, -s SEP and -U MODE, in their short and long spellings. */
        {
            const char *v = NULL;
            int opt = 0;
            if ((w[1] == 'e' || w[1] == 's' || w[1] == 'U') && w[2] != '-') {
                opt = w[1];
                if (w[2]) v = w + 2;
                else if (list->next) { list = list->next; v = list->word->word; }
            } else if (!strncmp (w, "--encoding", 10) && (w[10] == '=' || !w[10])) {
                opt = 'e'; v = w[10] ? w + 11 : list->next ? (list = list->next)->word->word : NULL;
            } else if (!strncmp (w, "--output-separator", 18) && (w[18] == '=' || !w[18])) {
                opt = 's'; v = w[18] ? w + 19 : list->next ? (list = list->next)->word->word : NULL;
            } else if (!strncmp (w, "--unicode", 9) && (w[9] == '=' || !w[9])) {
                opt = 'U'; v = w[9] ? w + 10 : list->next ? (list = list->next)->word->word : NULL;
            }
            if (opt) {
                if (!v) {
                    builtin_error ("option requires an argument -- '%c'", opt);
                    builtin_usage ();
                    return EXECUTION_FAILURE;
                }
                if (opt == 's') strings_sep = v;
                else if (opt == 'e') {
                    if (!v[0] || v[1] || !strchr ("sSblBL", v[0])) {
                        builtin_error ("invalid encoding: %s", v);
                        builtin_usage ();
                        return EXECUTION_FAILURE;
                    }
                    strings_enc = v[0];
                } else {
                    static const char *const modes[] = { "default", "invalid", "locale",
                                                         "escape", "hex", "highlight", NULL };
                    static const char keys[] = "dilexh";
                    int k;
                    for (k = 0; modes[k]; k++)
                        if (!strcmp (v, modes[k]) || (!v[1] && v[0] == keys[k])) break;
                    if (!modes[k]) {
                        builtin_error ("invalid argument to -U/--unicode: %s", v);
                        builtin_usage ();
                        return EXECUTION_FAILURE;
                    }
                    strings_uni = keys[k];
                }
                list = list->next;
                continue;
            }
        }
        /* -t RADIX | --radix RADIX */
        if (!strcmp(w, "-t") || !strcmp(w, "--radix")) {
            if (!list->next) {
                builtin_error("%s requires o, d, or x", w);
                builtin_usage();
                return EXECUTION_FAILURE;
            }
            radix = parse_radix(list->next->word->word);
            if (radix < 0) {
                builtin_error("invalid radix: %s", list->next->word->word);
                builtin_usage();
                return EXECUTION_FAILURE;
            }
            list = list->next->next; continue;
        }
        if (!strncmp(w, "-t", 2) && w[2]) {            /* -tRADIX */
            radix = parse_radix(w + 2);
            if (radix < 0) {
                builtin_error("invalid radix: %s", w + 2);
                builtin_usage();
                return EXECUTION_FAILURE;
            }
            list = list->next; continue;
        }
        if (!strncmp(w, "--radix=", 8)) {
            radix = parse_radix(w + 8);
            if (radix < 0) {
                builtin_error("invalid radix: %s", w + 8);
                builtin_usage();
                return EXECUTION_FAILURE;
            }
            list = list->next; continue;
        }
        /* -n LEN | --bytes LEN */
        if (!strcmp(w, "-n") || !strcmp(w, "--bytes")) {
            if (!list->next) {
                builtin_error("-n requires a length");
                builtin_usage();
                return EXECUTION_FAILURE;
            }
            if (parse_min_length(list->next->word->word, &min) < 0) {
                builtin_error("invalid minimum string length: %s", list->next->word->word);
                builtin_usage();
                return EXECUTION_FAILURE;
            }
            list = list->next->next; continue;
        }
        if (!strncmp(w, "-n", 2) && w[2]) {            /* -nLEN */
            if (parse_min_length(w + 2, &min) < 0) {
                builtin_error("invalid minimum string length: %s", w + 2);
                builtin_usage();
                return EXECUTION_FAILURE;
            }
            list = list->next; continue;
        }
        if (!strncmp(w, "--bytes=", 8)) {
            if (parse_min_length(w + 8, &min) < 0) {
                builtin_error("invalid minimum string length: %s", w + 8);
                builtin_usage();
                return EXECUTION_FAILURE;
            }
            list = list->next; continue;
        }
        if (isdigit((unsigned char)w[1])) {            /* -LEN */
            if (parse_min_length(w + 1, &min) < 0) {
                builtin_error("invalid minimum string length: %s", w + 1);
                builtin_usage();
                return EXECUTION_FAILURE;
            }
            list = list->next; continue;
        }
        if (w[1] == '-')
            builtin_error("unrecognized option '%s'", w);
        else
            builtin_error("invalid option -- '%c'", w[1]);
        builtin_usage();
        return EXECUTION_FAILURE;
    }
    if (list)
        *ops_tail = copy_word_list (list);
    list = *opsp;
    if (!list) {
        FILE *in = strings_open_stdin ();
        int src;
        if (!in)
            return EXECUTION_FAILURE;
        src = strings_stream(in, min, "{standard input}", print_fname,
                             radix, incl_ws);
        fclose (in);
        return src ? EXECUTION_FAILURE : EXECUTION_SUCCESS;
    }
    for (; list; list = list->next) {
        FILE *f = fopen(list->word->word, "rb");
        if (!f) {
            int error = errno;
            const char *name = list->word->word;
            if (error == ENOENT)
                fprintf(stderr, "strings: '%s': No such file\n", name);
            else if (error == ENOTDIR)
                fprintf(stderr, "strings: Warning: could not locate '%s'.  reason: %s\n",
                        name, strerror(error));
            else
                builtin_error("%s: %s", name, strerror(error));
            rc = EXECUTION_FAILURE;
            continue;
        }
        if (strings_stream(f, min, list->word->word, print_fname, radix, incl_ws)) rc = EXECUTION_FAILURE;
        fclose(f);
    }
    return rc;
}

char *strings_doc[] = {
    "Print printable character sequences from files or stdin.",
    "    strings [-afw] [-n LEN|-LEN|--bytes=LEN] [-t o|d|x|-o] [-e ENC] [-s SEP] [-U MODE] [FILE...]",
    "",
    "    -a, --all      scan the whole file (accepted; strings always does)",
    "    -f, --print-file-name  print the file name before each string",
    "    -n LEN, --bytes=LEN, -LEN  require >= LEN printable chars (LEN >= 1)",
    "    -t {o,d,x}, --radix={o,d,x}  print the offset of each string",
    "    -o             like -t o (octal offsets)",
    "    -w, --include-all-whitespace  count newlines/CR/etc. as printable",
    "    -e ENC, --encoding=ENC  character size: s 7-bit (default), S 8-bit,",
    "                   b/l 16-bit big/little endian, B/L 32-bit",
    "    -s SEP, --output-separator=SEP  end each string with SEP, not newline",
    "    -U MODE, --unicode=MODE  UTF-8 handling: default, invalid, locale",
    "                   (raw), escape (\\uXXXX), hex (<0x..>), highlight",
    "    @FILE          read more arguments from FILE",
    "    -h, --help     show this help",
    "    -v, -V, --version  show version",
    "",
    "By default a string is a run of TAB or printable-ASCII bytes (matching",
    "GNU binutils strings); -w additionally keeps all whitespace.",
    (char *)NULL
};

struct builtin strings_struct = {
    "strings", strings_builtin, BUILTIN_ENABLED, strings_doc,
    "strings [-afw] [-n LEN|-LEN|--bytes=LEN] [-t o|d|x|-o] [-e ENC] [-s SEP] [-U MODE] [FILE...]", 0
};
