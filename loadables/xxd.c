/* SPDX-License-Identifier: MIT */
/* xxd.c -- hex dumps and their reverse, as Debian's xxd (2024-12-07) prints
 * and reads them.
 *
 *   xxd [-abCdEeipu] [-c COLS] [-g BYTES] [-l LEN] [-n NAME] [-o OFF]
 *       [-R WHEN] [-s [+][-]SEEK] [INFILE [OUTFILE]]
 *   xxd -r [-bp] [-c COLS] [-s [-]OFF] [INFILE [OUTFILE]]
 *
 * Written for bash-os from the option summary and the observed output of
 * Debian 13's xxd, compared case by case; no xxd source was used. The help
 * text is bash-os's own.
 *
 * --- LICENSE --- MIT, same boilerplate as binhex.c.
 */
#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <ctype.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/stat.h>

#include "loadables.h"
#include "hex.h"
#include "utility-signal.h"

enum xx_kind { XX_HEX, XX_BITS, XX_LITTLE, XX_PLAIN, XX_INCLUDE };

struct xx {
    enum xx_kind kind;
    int bits_include;             /* -i -b: binary C literals */
    int upper, capitalize, decimal, ebcdic, autoskip, revert, color;
    long cols, group;             /* 0: the kind's default */
    int cols_set, group_set;
    long long len;                /* -1: all */
    long long offset;             /* -o */
    long long seek; int seek_set, seek_rel, seek_end;
    const char *name;
    const char *in, *out;
    FILE *fi, *fo;
};

/* The characters -E shows for each byte, as Debian's xxd shows them. */
static const char xx_ebcdic_shown[257] =
    "................................................................"
    " ...........<(+|&.........!$*);~-/.........,%_>?.........`:#@'=\""
    ".abcdefghi.......jklmnopqr^.......stuvwxyz...[...............].."
    "{ABCDEFGHI......}JKLMNOPQR......\\.STUVWXYZ......0123456789......";

static int
xx_usage (void)
{
    fprintf (stderr,
        "Usage:\n"
        "       xxd [options] [infile [outfile]]\n"
        "    or\n"
        "       xxd -r [-s [-]offset] [-c cols] [-ps] [infile [outfile]]\n"
        "Dump a file as hex, bits, plain hex or a C array, or turn a dump back\n"
        "into bytes with -r. Options: -a -b -C -c cols -d -E -e -g bytes -h -i\n"
        "-l len -n name -o off -p -r -R when -s [+][-]seek -u -v.\n");
    return 1;
}

static void
xx_help (void)
{
    puts ("Usage:\n"
          "       xxd [options] [infile [outfile]]\n"
          "    or\n"
          "       xxd -r [-s [-]offset] [-c cols] [-ps] [infile [outfile]]\n"
          "Show a file as a hex dump, or turn such a dump back into bytes.\n"
          "  -a          collapse runs of all-zero lines into '*' (given twice, off)\n"
          "  -b          show bits instead of hex\n"
          "  -C          upper-case the variable names of -i\n"
          "  -c cols     bytes per line (16; -b 6, -i 12, -p 30; -p -c 0: one line)\n"
          "  -d          decimal offsets\n"
          "  -E          show the text column as EBCDIC\n"
          "  -e          little-endian groups\n"
          "  -g bytes    bytes per group (2; -e 4, -b 1; 0: no grouping)\n"
          "  -i          a C array and its length\n"
          "  -l len      stop after len bytes\n"
          "  -n name     the variable name for -i\n"
          "  -o off      add off to the offsets shown\n"
          "  -p          plain hex, no offsets or text\n"
          "  -r          read a dump (or -p hex) and write the bytes; with an\n"
          "              output file, patch it in place\n"
          "  -R when     colour: always, auto or never\n"
          "  -s seek     start at seek (+: from the current position, -: from the end)\n"
          "  -u          upper-case hex\n"
          "  -v          the version");
}

/* strtol with base 0, as the options take numbers: "0x10", "1k" is 1 and
   "abc" is 0. */
static long long
xx_num (const char *s)
{
    return strtoll (s, NULL, 0);
}

/* The option's value: attached ("-c8") unless the word continues as the
   option's long spelling ("-cols"), else the next word. */
static const char *
xx_value (WORD_LIST **wl, const char *word, const char *longrest)
{
    const char *rest = word + 2;
    if (*rest && strncmp (rest, longrest, strlen (longrest)) != 0)
        return rest;
    if (!(*wl)->next)
        return NULL;
    *wl = (*wl)->next;
    return (*wl)->word->word;
}

static int
xx_set_kind (struct xx *x, enum xx_kind k)
{
    /* -b and -i combine into binary C literals; any other pair conflicts. */
    if (x->kind == XX_HEX) { x->kind = k; return 0; }
    if (x->kind == k) return 0;
    if ((x->kind == XX_BITS && k == XX_INCLUDE) || (x->kind == XX_INCLUDE && k == XX_BITS)) {
        x->kind = XX_INCLUDE; x->bits_include = 1; return 0;
    }
    fprintf (stderr, "xxd: only one of -b, -e, -u, -p, -i can be used\n");
    return 1;
}

static int
xx_parse (struct xx *x, WORD_LIST *wl)
{
    const char *operands[3]; int nops = 0;
    int opts = 1;
    for (; wl; wl = wl->next) {
        const char *w = wl->word->word;
        if (!opts || w[0] != '-' || !w[1]) {
            if (nops == 2) return xx_usage ();
            operands[nops++] = w;
            continue;
        }
        if (!strcmp (w, "--")) { opts = 0; continue; }
        if (w[1] == '-') w++;   /* --version, --cols 8: one dash or two alike */
        const char *v;
        switch (w[1]) {
        case 'a': x->autoskip = !x->autoskip; break;
        case 'b': if (xx_set_kind (x, XX_BITS)) return 1; break;
        case 'e': if (xx_set_kind (x, XX_LITTLE)) return 1; break;
        case 'u': x->upper = 1; break;
        case 'p': if (xx_set_kind (x, XX_PLAIN)) return 1; break;
        case 'i': if (xx_set_kind (x, XX_INCLUDE)) return 1; break;
        case 'C': x->capitalize = 1; break;
        case 'd': x->decimal = 1; break;
        case 'E': x->ebcdic = 1; break;
        case 'r': x->revert = 1; break;
        case 'h': xx_help (); return -1;
        case 'v': fprintf (stderr, "xxd (bash-os)\n"); return -1;
        case 'c':
            if (!strncmp (w + 2, "apitalize", 9)) { x->capitalize = 1; break; }
            if (!(v = xx_value (&wl, w, "ols"))) return xx_usage ();
            x->cols = (long) xx_num (v); x->cols_set = 1; break;
        case 'g':
            if (!(v = xx_value (&wl, w, "roup"))) return xx_usage ();
            x->group = (long) xx_num (v); x->group_set = 1; break;
        case 'l':
            if (!(v = xx_value (&wl, w, "en"))) return xx_usage ();
            x->len = xx_num (v); if (x->len < 0) x->len = -1; break;
        case 'o':
            if (!(v = xx_value (&wl, w, "ffset"))) return xx_usage ();
            x->offset = xx_num (v); break;
        case 'n':
            if (!(v = xx_value (&wl, w, "ame"))) return xx_usage ();
            x->name = v; break;
        case 's':
            if (!(v = xx_value (&wl, w, "eek"))) return xx_usage ();
            x->seek_set = 1; x->seek_rel = x->seek_end = 0;
            if (*v == '+') { x->seek_rel = 1; v++; }
            if (*v == '-') { x->seek_end = 1; v++; }
            x->seek = xx_num (v);
            break;
        case 'R':
            if (!(v = xx_value (&wl, w, "")) ) return xx_usage ();
            if (!strcmp (v, "always")) x->color = 1;
            else if (!strcmp (v, "never")) x->color = 0;
            else if (!strcmp (v, "auto")) x->color = -1;
            else return xx_usage ();
            break;
        default:
            return xx_usage ();
        }
    }
    x->in = nops > 0 && strcmp (operands[0], "-") ? operands[0] : NULL;
    x->out = nops > 1 && strcmp (operands[1], "-") ? operands[1] : NULL;
    return 0;
}

/* ---- dumping --------------------------------------------------------- */

/* The colour of each byte under -E, as Debian's xxd gives it: the last
   digit of its SGR code (7 white, 1 red, 3 yellow, 2 green, 4 blue). */
static const char xx_ebcdic_color[257] =
    "7111131111111311111111111111111111111311111111111111111111111111"
    "2111111111122222211111111122222222111111111222221111111112222222"
    "1222222222111111122222222221111111222222221112111111111111111211"
    "2222222222111111222222222211111121222222221111112222222222111114";

static int xx_ebcdic_mode;

static const char *xx_color_of (unsigned char b)
{
    if (xx_ebcdic_mode) {
        static char code[3] = "3x";
        code[1] = xx_ebcdic_color[b];
        return code;
    }
    if (b == 0) return "37";
    if (b == 0xff) return "34";
    if (b == '\t' || b == '\n' || b == '\r') return "33";
    if (b >= 0x20 && b < 0x7f) return "32";
    return "31";
}

static void
xx_byte_digits (struct xx *x, unsigned char b, char *out)
{
    if (x->kind == XX_BITS) {
        for (int i = 0; i < 8; i++) out[i] = (b >> (7 - i)) & 1 ? '1' : '0';
        out[8] = 0;
    } else {
        const char *digits = x->upper ? "0123456789ABCDEF" : "0123456789abcdef";
        out[0] = digits[b >> 4];
        out[1] = digits[b & 15];
        out[2] = 0;
    }
}

static void
xx_digits (struct xx *x, FILE *fo, unsigned char b)
{
    char d[9];
    xx_byte_digits (x, b, d);
    /* bit digits stay plain; only their text column is coloured */
    if (x->color && x->kind != XX_BITS) fprintf (fo, "\033[1;%sm%s\033[0m", xx_color_of (b), d);
    else for (const char *c = d; *c; c++) putc_unlocked (*c, fo);
}

/* -e without colour: each byte's digits go to column 2*i + i/g of the hex
   area, i being its index XOR (g - 1), and the text starts after
   ceil(cols/g) groups. With a group size that is not a power of two (only
   possible when -g exceeds the columns) the digits land where Debian's xxd
   puts them, overlapping included. */
static void
xx_line_le (struct xx *x, FILE *fo, unsigned long long at, const unsigned char *buf, long n)
{
    long cols = x->cols, g = x->group;
    long text = (cols + g - 1) / g * (2 * g + 1) + 1;
    long size = text + cols + 4 * (cols + g) + 8, end = text + n;
    char *line = xmalloc (size);
    memset (line, ' ', size);
    for (long p = 0; p < n; p++) {
        long i = p ^ (g - 1), at_hex = 2 * i + i / g;
        char d[9];
        xx_byte_digits (x, buf[p], d);
        if (at_hex + 2 <= size) { line[at_hex] = d[0]; line[at_hex + 1] = d[1]; }
        if (at_hex + 2 > end) end = at_hex + 2;
        unsigned char b = buf[p];
        line[text + p] = x->ebcdic ? xx_ebcdic_shown[b] : (b >= 0x20 && b < 0x7f ? (char) b : '.');
    }
    if (x->decimal) fprintf (fo, "%08lld: ", (long long) at);
    else fprintf (fo, "%08llx: ", at);
    fwrite (line, 1, (size_t) end, fo);
    fputc ('\n', fo);
    xfree (line);
}

static void
xx_line (struct xx *x, FILE *fo, unsigned long long at, const unsigned char *buf, long n)
{
    if (x->kind == XX_LITTLE && !x->color) { xx_line_le (x, fo, at, buf, n); return; }
    long cols = x->cols, g = x->group ? x->group : cols;
    int width = x->kind == XX_BITS ? 8 : 2;
    if (g > cols) g = cols;
    if (x->decimal) fprintf (fo, "%08lld: ", (long long) at);   /* signed, as -o -1 shows */
    else fprintf (fo, "%08llx: ", at);   /* -u leaves the offset lower case */
    /* Each group ends in a blank. Groups and blanks after the last byte
       count toward PAD instead, and are written once at the end. */
    long missing = cols - n, pad = 0;
    for (long start = 0; start < cols; start += g) {
        long glen = start + g <= cols ? g : cols - start;
        long have = n - start; if (have < 0) have = 0; if (have > glen) have = glen;
        /* -e keeps every group g bytes wide, even one the line cuts short */
        long gw = x->kind == XX_LITTLE ? g : glen;
        if (!have) { pad += gw * width + 1; continue; }
        if (x->kind == XX_LITTLE) {
            /* bytes of a group in reverse; a short group right-aligned */
            for (long i = 0; i < (gw - have) * width; i++) fputc (' ', fo);
            for (long i = have - 1; i >= 0; i--) xx_digits (x, fo, buf[start + i]);
            fputc (' ', fo);
        } else {
            for (long i = 0; i < have; i++) xx_digits (x, fo, buf[start + i]);
            if (have == glen && (!(x->color && missing > 0) || start + glen < n)) putc_unlocked (' ', fo);
            else pad += (glen - have) * width + 1;
        }
    }
    /* With colour, the end of that padding is one coloured blank per
       missing byte, as Debian's xxd writes it. */
    if (x->color && missing > 0) {
        /* PAD plus the blank before the text: plain blanks, one red blank
           per missing byte, and one plain blank (two when an odd number of
           bytes is missing), as Debian's xxd writes them. */
        long total = pad + 1, after = 1 + (missing & 1);
        for (long i = 0; i < total - missing - after; i++) fputc (' ', fo);
        for (long i = 0; i < missing; i++) fputs ("\033[1;31m \033[0m", fo);
        for (long i = 0; i < after; i++) fputc (' ', fo);
    } else {
        for (long i = 0; i < pad; i++) fputc (' ', fo);
        fputc (' ', fo);
    }
    for (long i = 0; i < n; i++) {
        unsigned char b = buf[i];
        char c = x->ebcdic ? xx_ebcdic_shown[b] : (b >= 0x20 && b < 0x7f ? (char) b : '.');
        if (x->color) fprintf (fo, "\033[1;%sm%c\033[0m", xx_color_of (b), c);
        else putc_unlocked (c, fo);
    }
    fputc ('\n', fo);
}

/* Reads up to WANT bytes (fewer only at the end of the input). */
static long
xx_read (FILE *fi, unsigned char *buf, long want, long long *left)
{
    if (*left >= 0 && want > *left) want = (long) *left;
    long n = (long) bos_fread (buf, 1, (size_t) want, fi);
    if (*left >= 0) *left -= n;
    return n;
}

static int
xx_all_zero (const unsigned char *b, long n)
{
    for (long i = 0; i < n; i++) if (b[i]) return 0;
    return 1;
}

static void
xx_dump (struct xx *x, FILE *fi, FILE *fo, unsigned long long pos, long long left)
{
    long cols = x->cols;
    unsigned char *cur = xmalloc (cols), *next = xmalloc (cols), *saved = xmalloc (cols);
    long n = xx_read (fi, cur, cols, &left);
    unsigned long long at = pos + (unsigned long long) x->offset;
    long run = 0, saved_n = 0; unsigned long long saved_at = 0;
    while (n > 0) {
        long m = n == cols ? xx_read (fi, next, cols, &left) : 0;
        int last = m <= 0, zero = x->autoskip && xx_all_zero (cur, n);
        if (zero && !last) {
            if (run == 0) xx_line (x, fo, at, cur, n);
            else if (run == 1) { memcpy (saved, cur, n); saved_n = n; saved_at = at; }
            run++;
        } else {
            if (run > 0) {
                /* a zero line that ends the input belongs to the run */
                long between = run - 1;
                if (between == 1) xx_line (x, fo, saved_at, saved, saved_n);
                else if (between >= 2) fputs ("*\n", fo);
                run = 0;
            }
            xx_line (x, fo, at, cur, n);
        }
        at += (unsigned long long) n;
        unsigned char *t = cur; cur = next; next = t;
        n = m > 0 ? m : 0;
    }
    xfree (cur); xfree (next); xfree (saved);
}

static void
xx_plain (struct xx *x, FILE *fi, FILE *fo, long long left)
{
    unsigned char buf[4096];
    char text[3 * sizeof buf];      /* at most a newline after every byte */
    const char *digits = x->upper ? "0123456789ABCDEF" : "0123456789abcdef";
    long col = 0, n;
    int any = 0;
    while ((n = xx_read (fi, buf, sizeof buf, &left)) > 0) {
        size_t made = 0;
        for (long i = 0; i < n; i++) {
            text[made++] = digits[buf[i] >> 4];
            text[made++] = digits[buf[i] & 15];
            any = 1;
            if (x->cols > 0 && ++col == x->cols) { text[made++] = '\n'; col = 0; any = 0; }
        }
        fwrite (text, 1, made, fo);
    }
    if (any) fputc ('\n', fo);
}

static char *
xx_var_name (struct xx *x)
{
    const char *src = x->name ? x->name : x->in;
    size_t n = strlen (src);
    char *v = xmalloc (n + 3), *p = v;
    if (isdigit ((unsigned char) src[0])) { *p++ = '_'; *p++ = '_'; }
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char) src[i];
        c = isalnum (c) ? c : '_';
        *p++ = x->capitalize ? (char) toupper (c) : (char) c;
    }
    *p = 0;
    return v;
}

static void
xx_include (struct xx *x, FILE *fi, FILE *fo, long long left)
{
    char *var = (x->in || x->name) ? xx_var_name (x) : NULL;
    unsigned char buf[4096];
    long n, col = 0; unsigned long long total = 0;
    if (var) fprintf (fo, "unsigned char %s[] = {\n", var);
    while ((n = xx_read (fi, buf, sizeof buf, &left)) > 0) {
        for (long i = 0; i < n; i++) {
            if (total) fputs (col == 0 ? ",\n" : ", ", fo);
            if (col == 0) fputs ("  ", fo);
            if (x->bits_include) {
                char d[9]; struct xx b = *x; b.kind = XX_BITS;
                xx_byte_digits (&b, buf[i], d);
                fprintf (fo, "0b%s", d);
            } else
                fprintf (fo, x->upper ? "0X%02X" : "0x%02x", buf[i]);
            total++;
            if (++col == x->cols) col = 0;
        }
    }
    if (total) fputc ('\n', fo);
    if (var) {
        fprintf (fo, "};\nunsigned int %s_%s = %llu;\n", var, x->capitalize ? "LEN" : "len", total);
        xfree (var);
    }
}

/* ---- reverting ------------------------------------------------------- */

static int
xx_skip_line (FILE *fi, int c)
{
    while (c != '\n' && c != EOF) c = getc (fi);
    return c;
}

/* Puts the output at position WANT, counted from where it stood when xxd
   began: a seek when it can, else zeros up to it. */
static int
xx_move (FILE *fo, int seekable, long long *have, long long want)
{
    if (seekable) {
        fflush (fo);
        if (fseeko (fo, (off_t) (want - *have), SEEK_CUR) == 0) { *have = want; return 0; }
    }
    if (want < *have) return -2;
    for (; *have < want; (*have)++) putc (0, fo);
    return 0;
}

static int
xx_revert (struct xx *x, FILE *fi, FILE *fo, int seekable)
{
    int plain = x->kind == XX_PLAIN, bits = x->kind == XX_BITS;
    long cols = x->cols;
    long long base = x->seek_set ? (x->seek_end ? -x->seek : x->seek) : 0;
    long long want = 0, have = 0;
    int c, d1 = -1, d2 = 0, d3, lead = 1, nbits = 0, acc = 0;
    long p = cols;
    while ((c = getc (fi)) != EOF) {
        if (c == '\r') continue;
        if (plain && (c == ' ' || c == '\n' || c == '\t')) continue;
        d3 = d2; d2 = d1;
        d1 = bos_hex_value (c);
        if (bits && !(p >= cols)) d1 = (c == '0' || c == '1') ? c - '0' : -1;
        if (d1 < 0 && lead) continue;
        lead = 0;
        if (!plain && p >= cols) {
            /* the offset, up to the first non-hex character */
            d1 = bos_hex_value (c);
            if (d1 < 0) { p = 0; d1 = -1; continue; }
            want = (want << 4) | d1;
            continue;
        }
        if (base + want != have) {
            int m = xx_move (fo, seekable, &have, base + want);
            if (m < 0) {
                fflush (fo);   /* the bytes so far come out before the error */
                fprintf (stderr, m == -2 ? "xxd: Sorry, cannot seek backwards.\n" : "xxd: Sorry, cannot seek.\n");
                return m == -2 ? 5 : 4;
            }
        }
        if (bits) {
            if (d1 >= 0) {
                acc = (acc << 1) | d1;
                if (++nbits == 8) {
                    putc (acc, fo); have++; want++; acc = nbits = 0; d1 = -1;
                    if (++p >= cols) c = xx_skip_line (fi, c);
                }
            } else {
                acc = nbits = 0;
                if (d2 < 0 && d3 < 0) c = xx_skip_line (fi, c);
            }
        } else if (d2 >= 0 && d1 >= 0) {
            putc ((d2 << 4) | d1, fo); have++; want++; d1 = -1;
            if (!plain && ++p >= cols) c = xx_skip_line (fi, c);
        } else if (d1 < 0 && d2 < 0 && d3 < 0)
            c = xx_skip_line (fi, c);
        if (c == '\n') {
            if (!plain) want = 0;
            p = cols; lead = 1; acc = nbits = 0;
        }
    }
    return 0;
}

/* ---- the command ----------------------------------------------------- */

int
xxd_builtin (WORD_LIST *list)
{
    struct xx x = { .kind = XX_HEX, .len = -1, .color = -1 };
    int rc = xx_parse (&x, list ? list : NULL);
    if (rc) return rc < 0 ? 0 : rc;

    if (x.revert && (x.kind == XX_LITTLE || x.kind == XX_INCLUDE)) {
        fprintf (stderr, "xxd: Sorry, cannot revert this type of hexdump\n");
        return 255;
    }
    long dflt = x.kind == XX_BITS || x.bits_include ? 6 : x.kind == XX_INCLUDE ? 12 : x.kind == XX_PLAIN ? 30 : 16;
    if (x.revert && x.kind != XX_PLAIN && x.kind != XX_BITS) dflt = 16;
    if (!x.cols_set || (x.cols == 0 && x.kind != XX_PLAIN)) x.cols = dflt;
    if (x.cols < 0 || (x.cols > 256 && x.kind != XX_PLAIN && x.kind != XX_INCLUDE && !x.revert)) {
        fprintf (stderr, "xxd: invalid number of columns (max. 256).\n");
        return 1;
    }
    if (!x.group_set) x.group = x.kind == XX_BITS ? 1 : x.kind == XX_LITTLE ? 4 : 2;
    if (x.group < 0) x.group = 0;
    if (x.kind == XX_LITTLE && x.group_set && x.group && x.group > x.cols)
        ; /* trimmed to the columns below, unchecked, as Debian's xxd does */
    else if (x.kind == XX_LITTLE && x.group_set && x.group && (x.group & (x.group - 1))) {
        fprintf (stderr, "xxd: number of octets per group must be a power of 2 with -e.\n");
        return 1;
    }
    if (x.kind == XX_LITTLE && (x.group == 0 || x.group > x.cols)) x.group = x.cols;

    int fd_in = 0;
    if (x.in) {
        fd_in = open (x.in, O_RDONLY | O_CLOEXEC);
        if (fd_in < 0) { fprintf (stderr, "xxd: %s: %s\n", x.in, strerror (errno)); return 2; }
    } else if ((fd_in = dup (0)) < 0) {
        fprintf (stderr, "xxd: %s\n", strerror (errno)); return 2;
    }
    FILE *fi = fdopen (fd_in, "rb");
    FILE *fo = stdout;
    int seekable = 0;
    if (x.out) {
        int fd = open (x.out, O_WRONLY | O_CREAT | O_CLOEXEC | (x.revert ? 0 : O_TRUNC), 0666);
        if (fd < 0 || !(fo = fdopen (fd, "wb"))) {
            fprintf (stderr, "xxd: %s: %s\n", x.out, strerror (errno));
            if (fd >= 0) close (fd);
            fclose (fi); return 3;
        }
    }
    fflush (stdout);
    if (x.revert) {
        struct stat st;
        /* a regular file, named or as standard output, is patched by seeking */
        seekable = fstat (fileno (fo), &st) == 0 && S_ISREG (st.st_mode);
        rc = xx_revert (&x, fi, fo, seekable);
        /* What is written next goes to the end, also after a patch before it. */
        if (seekable && !rc) { fflush (fo); fseeko (fo, 0, SEEK_END); }
    } else {
        if (x.color < 0) x.color = isatty (fileno (fo));
        if (x.kind == XX_PLAIN || x.kind == XX_INCLUDE) x.color = 0;
        xx_ebcdic_mode = x.ebcdic;
        unsigned long long pos = 0;
        if (x.seek_set) {
            off_t target;
            if (x.seek_end) {
                struct stat st;
                off_t cur = lseek (fd_in, 0, SEEK_CUR);
                target = fstat (fd_in, &st) == 0 && S_ISREG (st.st_mode) ? st.st_size - (off_t) x.seek : -1;
                if (cur < 0 || target < 0 || lseek (fd_in, target, SEEK_SET) < 0) {
                    fprintf (stderr, "xxd: Sorry, cannot seek.\n");
                    fclose (fi); if (fo != stdout) fclose (fo); return 4;
                }
            } else {
                off_t cur = x.seek_rel ? lseek (fd_in, 0, SEEK_CUR) : 0;
                if (cur < 0) cur = 0;
                target = cur + (off_t) x.seek;
                if (lseek (fd_in, target, SEEK_SET) < 0) {
                    /* a pipe: read past the bytes instead */
                    unsigned char skip[4096];
                    long long n = x.seek;
                    while (n > 0) {
                        size_t r = bos_fread (skip, 1, n > (long long) sizeof skip ? sizeof skip : (size_t) n, fi);
                        if (!r) break;
                        n -= (long long) r;
                    }
                    if (n > 0) {   /* the input ended before the seek did */
                        fprintf (stderr, "xxd: Sorry, cannot seek.\n");
                        fclose (fi); if (fo != stdout) fclose (fo); return 4;
                    }
                }
            }
            pos = (unsigned long long) target;
        }
        if (x.kind == XX_PLAIN) xx_plain (&x, fi, fo, x.len);
        else if (x.kind == XX_INCLUDE) xx_include (&x, fi, fo, x.len);
        else xx_dump (&x, fi, fo, pos, x.len);
    }
    fclose (fi);
    if (fflush (fo) || ferror (fo)) { fprintf (stderr, "xxd: %s\n", strerror (errno ? errno : EIO)); rc = rc ? rc : 1; }
    if (fo != stdout) fclose (fo);
    return rc;
}

char *xxd_doc[] = {
    "Show a file as a hex dump, or turn a dump back into bytes with -r.",
    "Run xxd -h for the options.",
    (char *) 0
};

struct builtin xxd_struct = {
    "xxd", xxd_builtin, BUILTIN_ENABLED, xxd_doc,
    "xxd [options] [infile [outfile]]", 0
};
