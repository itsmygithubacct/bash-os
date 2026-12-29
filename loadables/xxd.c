/* SPDX-License-Identifier: MIT */
/* xxd.c -- hex dumps and their reverse, as Debian's xxd (2024-12-07) prints
 * and reads them.
 *
 *   xxd [-abCdEeipu] [-c COLS] [-g BYTES] [-l LEN] [-n NAME] [-o OFF]
 *       [-R WHEN] [-s [+][-]SEEK] [INFILE [OUTFILE]]
 *   xxd -r [-bp] [-c COLS] [-s [-]OFF] [INFILE [OUTFILE]]
 *
 * Written for bash-os from the option summary and the observed output of
 * Debian 13's xxd, compared case by case. The spellings of -s, the signs of -o
 * and the order of the checks were taken from reading its source, (c) 1990-1998
 * by Juergen Weigert, under the X11-MIT licence that it offers; none of its
 * code is here. The help text is bash-os's own.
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
    int conflict, too_many;       /* kinds that exclude each other, a third operand */
    int upper, capitalize, decimal, ebcdic, autoskip, revert, color;
    long cols, group;             /* 0: the kind's default */
    int cols_set, group_set;
    long long len;                /* -1: all */
    unsigned long long offset;    /* -o, added modulo 2^64 */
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
    fputs ("Usage:\n"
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
          "  -v          the version\n", stderr);
    return 1;
}

/* strtol with base 0, as the options take numbers: "0x10", "1k" is 1 and
   "abc" is 0. */
static long long
xx_num (const char *s)
{
    return strtoll (s, NULL, 0);
}

/* The option's value: attached ("-c8") unless the word continues as one of the
   option's long spellings ("-cols"), else the next word. */
static const char *
xx_value (WORD_LIST **wl, const char *word, const char *longrest, const char *other)
{
    const char *rest = word + 2;
    if (*rest && (!longrest || strncmp (rest, longrest, strlen (longrest)) != 0)
        && (!other || strncmp (rest, other, strlen (other)) != 0))
        return rest;
    if (!(*wl)->next)
        return NULL;
    *wl = (*wl)->next;
    return (*wl)->word->word;
}

/* -b and -i combine into binary C literals; any other pair conflicts, which
   counts only when all options are right. */
static void
xx_set_kind (struct xx *x, enum xx_kind k)
{
    if (x->kind == XX_HEX) x->kind = k;
    else if ((x->kind == XX_BITS && k == XX_INCLUDE) || (x->kind == XX_INCLUDE && k == XX_BITS)) {
        x->kind = XX_INCLUDE;
        x->bits_include = 1;
    } else if (x->kind != k) x->conflict = 1;
}

static int
xx_parse (struct xx *x, WORD_LIST *wl)
{
    const char *operands[3]; int nops = 0;
    int opts = 1;
    for (; wl; wl = wl->next) {
        const char *w = wl->word->word;
        if (!opts || w[0] != '-' || !w[1]) {
            opts = 0;
            if (nops == 2) { x->too_many = 1; break; }
            operands[nops++] = w;
            continue;
        }
        if (!strcmp (w, "--")) { opts = 0; continue; }
        if (w[1] == '-') w++;   /* --version, --cols 8: one dash or two alike */
        const char *v;
        switch (w[1]) {
        case 'a': x->autoskip = !x->autoskip; break;
        case 'b': xx_set_kind (x, XX_BITS); break;
        case 'e': xx_set_kind (x, XX_LITTLE); break;
        case 'u': x->upper = 1; break;
        case 'p': xx_set_kind (x, XX_PLAIN); break;
        case 'i': xx_set_kind (x, XX_INCLUDE); break;
        case 'C': x->capitalize = 1; break;
        case 'd': x->decimal = 1; break;
        case 'E': x->ebcdic = 1; break;
        case 'r': x->revert = 1; break;
        case 'h': return xx_usage ();
        case 'v': fprintf (stderr, "xxd (bash-os)\n"); return -1;
        case 'c':
            if (!strncmp (w + 2, "apitalize", 9)) { x->capitalize = 1; break; }
            if (!(v = xx_value (&wl, w, "ols", NULL))) return xx_usage ();
            x->cols = (int) xx_num (v); x->cols_set = 1; break;
        case 'g':
            if (!(v = xx_value (&wl, w, "roup", NULL))) return xx_usage ();
            x->group = (int) xx_num (v); x->group_set = 1; break;
        case 'l':
            if (!(v = xx_value (&wl, w, "en", NULL))) return xx_usage ();
            x->len = xx_num (v); if (x->len < 0) x->len = -1; break;
        case 'o':
            if (!(v = xx_value (&wl, w, "ffset", NULL))) return xx_usage ();
            /* two signs, as in "+-5", only in a word of its own */
            if (v != w + 2 && *v == '+') v++;
            x->offset = v != w + 2 && *v == '-' ? 0 - strtoull (v + 1, NULL, 0) : strtoull (v, NULL, 0);
            break;
        case 'n':
            if (!(v = xx_value (&wl, w, "ame", NULL))) return xx_usage ();
            x->name = v; break;
        case 's':
            if (!(v = xx_value (&wl, w, "eek", "kip"))) return xx_usage ();
            x->seek_set = 1; x->seek_rel = x->seek_end = 0;
            if (*v == '+') { x->seek_rel = 1; v++; }
            if (*v == '-') { x->seek_end = 1; v++; }
            x->seek = xx_num (v);
            break;
        case 'R':
            if (!(v = xx_value (&wl, w, NULL, NULL))) return xx_usage ();
            if (!strncmp (v, "always", 6)) x->color = 1;
            else if (!strncmp (v, "never", 5)) x->color = 0;
            else if (!strncmp (v, "auto", 4)) x->color = -1;
            else return xx_usage ();
            break;
        default:
            return xx_usage ();
        }
    }
    if (x->conflict) {
        fprintf (stderr, "xxd: only one of -b, -e, -u, -p, -i can be used\n");
        return 1;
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

/* Write one cell into the row. SGR adds eleven bytes to a coloured cell,
   including a blank. Binary digits are always plain. */
static void
xx_cell (char *dest, const char *color, const char *value, int width)
{
    if (color) {
        memcpy (dest, "\033[1;00m", 7);
        memcpy (dest + 4, color, 2);
        dest += 7;
    }
    memcpy (dest, value, width);
    if (color) memcpy (dest + width, "\033[0m", 4);
}

static void
xx_line (struct xx *x, FILE *fo, unsigned long long at, const unsigned char *buf, long n)
{
    long cols = x->cols, g = x->group;
    if (!g || g > cols) g = cols;
    int little = x->kind == XX_LITTLE, bits = x->kind == XX_BITS;
    int color = x->color && !bits;
    int width = bits ? 8 : color ? 13 : 2;
    long groups = (cols + g - 1) / g;
    long text = (little && !color ? groups * g : cols) * width + groups + 1;
    long end = text + n * (x->color ? 12 : 1);
    /* A reversed group may extend into the text, even beyond its end.
       At most 256 columns, and both operands of XOR are below 256. */
    char room[24 + 256 * (13 + 1 + 12) + 3], *line = room + 24, *start = line;
    memset (line, ' ', (size_t) end);
    if (!little && !bits && !x->color && !x->ebcdic) {
        const char *hex = x->upper ? "0123456789ABCDEF" : "0123456789abcdef";
        char *to = line, *shown = line + text;
        long left = g;
        for (long p = 0; p < n; p++) {
            unsigned char b = buf[p];
            *to++ = hex[b >> 4];
            *to++ = hex[b & 15];
            if (!--left) { to++; left = g; }
            shown[p] = b >= 0x20 && b < 0x7f ? (char) b : '.';
        }
    } else for (long p = 0; p < n; p++) {
        unsigned char b = buf[p];
        char digits[9];
        char c = x->ebcdic ? xx_ebcdic_shown[b] : (b >= 0x20 && b < 0x7f ? (char) b : '.');
        const char *sgr = x->color ? xx_color_of (b) : NULL;
        long i = little ? p ^ (g - 1) : p;
        long pos = width * i + i / g;
        xx_byte_digits (x, b, digits);
        xx_cell (line + pos, color ? sgr : NULL, digits, bits ? 8 : 2);
        xx_cell (line + text + p * (x->color ? 12 : 1), sgr, &c, 1);
    }
    if (color && n < cols) {
        long used = n;
        if (little && n % g) {
            /* The missing high bytes precede the low bytes of this word. */
            long first = n - n % g;
            used = first + g;
            for (long j = 0; j < used - n; j++)
                xx_cell (line + first * width + first / g + j * 12, "31", " ", 1);
        }
        /* Count group separators separately on either side of the cut. */
        long missing = cols - used;
        long pos = used * width + used / g + missing + missing / g;
        for (long j = 0; j < missing; j++)
            xx_cell (line + pos + j * 12, "31", " ", 1);
    }
    if (x->decimal) fprintf (fo, "%08lld: ", (long long) at);
    else {
        /* the offset goes in front of the row */
        *--start = ' ';
        *--start = ':';
        for (int digits = 0; digits < 8 || at; digits++, at >>= 4) *--start = "0123456789abcdef"[at & 15];
    }
    line[end] = '\n';
    fwrite (start, 1, (size_t) (line + end + 1 - start), fo);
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
    unsigned long long at = pos + x->offset;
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
    if (!ferror (fi) && (any || !x->cols)) fputc ('\n', fo);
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
    char text[14 * sizeof buf];         /* at most ",\n  0b" and eight digits a byte */
    const char *digits = x->upper ? "0123456789ABCDEF" : "0123456789abcdef";
    long n, col = 0; unsigned long long total = 0;
    if (var) fprintf (fo, "unsigned char %s[] = {\n", var);
    while ((n = xx_read (fi, buf, sizeof buf, &left)) > 0) {
        char *to = text;
        for (long i = 0; i < n; i++) {
            if (total++) *to++ = ',';
            if (col) *to++ = ' ';
            else {
                if (total > 1) *to++ = '\n';
                *to++ = ' ';
                *to++ = ' ';
            }
            *to++ = '0';
            if (x->bits_include) {
                *to++ = 'b';
                for (int k = 7; k >= 0; k--) *to++ = (char) ('0' + (buf[i] >> k & 1));
            } else {
                *to++ = x->upper ? 'X' : 'x';
                *to++ = digits[buf[i] >> 4];
                *to++ = digits[buf[i] & 15];
            }
            if (++col == x->cols) col = 0;
        }
        fwrite (text, 1, (size_t) (to - text), fo);
    }
    if (ferror (fi)) { if (var) xfree (var); return; }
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
    while (c != '\n' && c != EOF) c = getc_unlocked (fi);
    return c;
}

/* Puts the output at position WANT, counted from where it stood when xxd
   began: a seek when it can, else zeros up to it. */
static int
xx_move (FILE *fo, int seekable, long long *have, long long want)
{
    if (seekable) {
        fflush (fo);
        if (fseeko (fo, (off_t) ((unsigned long long) want - *have), SEEK_CUR) == 0) { *have = want; return 0; }
    }
    if (want < *have) return -2;
    for (; *have < want; (*have)++)
        if (putc (0, fo) == EOF) return -1;
    return 0;
}

static int
xx_revert (struct xx *x, FILE *fi, FILE *fo, int seekable)
{
    int plain = x->kind == XX_PLAIN, bits = x->kind == XX_BITS;
    long cols = x->cols;
    /* Accumulate offsets modulo the width of the dump address. Only
       interpret the sum as signed when positioning the output. */
    unsigned long long base = x->seek_end ? 0ULL - x->seek : (unsigned long long) x->seek;
    unsigned long long want = 0;
    long long have = 0;
    int c, d1 = -1, d2 = 0, d3, lead = 1, nbits = 0, acc = 0;
    long p = cols;
    while ((c = getc_unlocked (fi)) != EOF) {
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
        long long target = (long long) (base + want);
        if (target != have) {
            int m = xx_move (fo, seekable, &have, target);
            if (m == -1) return 0; /* report the stream error at close */
            if (m < 0) {
                fflush (fo);   /* the bytes so far come out before the error */
                fprintf (stderr, "xxd: Sorry, cannot seek backwards.\n");
                return 5;
            }
        }
        if (bits) {
            /* Only a newline discards a partial byte. */
            if (d1 >= 0) {
                acc = (acc << 1) | d1;
                if (++nbits == 8) {
                    putc_unlocked (acc, fo); have++; want++; acc = nbits = 0; d1 = -1;
                    if (++p >= cols) c = xx_skip_line (fi, c);
                }
            }
        } else if (d2 >= 0 && d1 >= 0) {
            putc_unlocked ((d2 << 4) | d1, fo); have++; want++; d1 = -1;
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
    const char *no_color = getenv ("NO_COLOR");
    struct xx x = { .kind = XX_HEX, .len = -1, .color = no_color && *no_color ? 0 : -1 };
    int rc = xx_parse (&x, list ? list : NULL);
    if (rc) return rc < 0 ? 0 : rc;

    long dflt = x.kind == XX_BITS || x.bits_include ? 6 : x.kind == XX_INCLUDE ? 12 : x.kind == XX_PLAIN ? 30 : 16;
    if (!x.cols_set || (x.cols == 0 && x.kind != XX_PLAIN)) x.cols = dflt;
    if (x.cols < 0 || (x.cols > 256 && x.kind != XX_PLAIN && x.kind != XX_INCLUDE)) {
        fprintf (stderr, "xxd: invalid number of columns (max. 256).\n");
        return 1;
    }
    if (!x.group_set || x.group < 0) x.group = x.kind == XX_BITS ? 1 : x.kind == XX_LITTLE ? 4 : 2;
    if (x.kind == XX_LITTLE && x.group_set && x.group && x.group > x.cols)
        ; /* trimmed to the columns below, unchecked, as Debian's xxd does */
    else if (x.kind == XX_LITTLE && x.group_set && x.group && (x.group & (x.group - 1))) {
        fprintf (stderr, "xxd: number of octets per group must be a power of 2 with -e.\n");
        return 1;
    }
    if (x.kind == XX_LITTLE && (x.group == 0 || x.group > x.cols)) x.group = x.cols;
    if (x.too_many) return xx_usage ();

    int fd_in = 0;
    if (x.in) {
        fd_in = open (x.in, O_RDONLY | O_CLOEXEC);
        if (fd_in < 0) { fprintf (stderr, "xxd: %s: %s\n", x.in, strerror (errno)); return 2; }
    } else if ((fd_in = dup (0)) < 0) {
        fprintf (stderr, "xxd: %s\n", strerror (errno)); return 2;
    }
    FILE *fi = fdopen (fd_in, "rb");
    if (!fi) {
        fprintf (stderr, "xxd: %s\n", strerror (errno));
        close (fd_in);
        return 2;
    }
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
    if (x.revert && (x.kind == XX_LITTLE || x.kind == XX_INCLUDE)) {
        fprintf (stderr, "xxd: Sorry, cannot revert this type of hexdump\n");
        fclose (fi);
        if (fo != stdout) fclose (fo);
        return 255;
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
        if (x.seek_set && (!x.seek_rel || x.seek_end || x.seek)) {
            off_t target;
            if (x.seek_end) {
                struct stat st;
                off_t cur = lseek (fd_in, 0, SEEK_CUR);
                target = x.seek_rel ? (cur < 0 ? -1 : cur - (off_t) x.seek)
                         : fstat (fd_in, &st) == 0 && S_ISREG (st.st_mode) ? st.st_size - (off_t) x.seek : -1;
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
                    if (n > 0 && !ferror (fi)) {   /* the input ended before the seek did */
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
    if (!x.revert && ferror (fi)) {
        fprintf (stderr, "xxd: %s\n", strerror (errno ? errno : EIO));
        rc = 2;
    }
    fclose (fi);
    int failed = fflush (fo) || ferror (fo);
    if (fo != stdout) failed |= fclose (fo) != 0;
    else if (failed) clearerr (fo);
    if (failed && !rc) {
        fprintf (stderr, "xxd: %s\n", strerror (errno ? errno : EIO));
        rc = 3;
    }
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
