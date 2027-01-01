/* SPDX-License-Identifier: MIT */
/* The numfmt builtin and the "coreutils numfmt" verb share this command. */
#ifndef BASH_OS_NUMFMT_CORE_H
#define BASH_OS_NUMFMT_CORE_H

#include "runtime.h"

BOS_SHARED int bcu_numfmt_cmd (WORD_LIST *list);

/* Modules supply their own copy. In the shell only _runtime/numfmt.c
   supplies the command, using the other runtime helpers by reference. */
#if defined (BOS_BODIES) || defined (BOS_NUMFMT_HERE)

#include "gnu-longopt.h"
#include "own-stdin.h"
#include "name-error.h"
#include <inttypes.h>
#include <stdint.h>
#include <limits.h>
#include <locale.h>
#include <wchar.h>

enum nf_scale { NF_NONE, NF_SI, NF_IEC, NF_IEC_I, NF_AUTO };
enum nf_round { NF_UP, NF_DOWN, NF_AWAY, NF_TRUNC, NF_NEAREST, NF_EVEN };
enum nf_invalid { NF_ABORT, NF_FAIL, NF_WARN, NF_IGNORE };

struct nf_range { uintmax_t first, last; };

struct nf_options {
    int from, to, rounding, invalid;
    int terminator, delimiter, precision, padding, zeros, debug, grouping;
    uintmax_t headers, multiply, divide;
    const char *suffix, *format, *after;
    struct nf_range *ranges;
    size_t nranges, suffix_len, before;
};

static int
nf_digit (char c)
{
    return c >= '0' && c <= '9';
}

enum {
    NF_FROM = BOS_OPT_FIRST, NF_TO, NF_FROM_UNIT, NF_TO_UNIT, NF_GROUP,
    NF_PAD, NF_SUFFIX, NF_FORMAT, NF_FIELD, NF_HEADER, NF_ROUND,
    NF_INVALID, NF_DEBUG
};

static const struct bos_longopt nf_longopts[] = {
    { "from", BOS_REQ_ARG, NF_FROM },
    { "from-unit", BOS_REQ_ARG, NF_FROM_UNIT },
    { "to", BOS_REQ_ARG, NF_TO },
    { "to-unit", BOS_REQ_ARG, NF_TO_UNIT },
    { "round", BOS_REQ_ARG, NF_ROUND },
    { "padding", BOS_REQ_ARG, NF_PAD },
    { "suffix", BOS_REQ_ARG, NF_SUFFIX },
    { "grouping", BOS_NO_ARG, NF_GROUP },
    { "delimiter", BOS_REQ_ARG, 'd' },
    { "field", BOS_REQ_ARG, NF_FIELD },
    { "debug", BOS_NO_ARG, NF_DEBUG },
    { "-debug", BOS_NO_ARG, NF_DEBUG },
    { "header", BOS_OPT_ARG, NF_HEADER },
    { "format", BOS_REQ_ARG, NF_FORMAT },
    { "invalid", BOS_REQ_ARG, NF_INVALID },
    { "zero-terminated", BOS_NO_ARG, 'z' },
    { "help", BOS_NO_ARG, BOS_OPT_HELP },
    { "version", BOS_NO_ARG, BOS_OPT_VERSION },
    { NULL, 0, 0 }
};

static int
nf_keyword (const char *option, const char *arg, const char *const names[],
            const int *values)
{
    int ambiguous;
    int val = bos_argmatch_find (arg, names, values, &ambiguous);
    if (val < 0) {
        fprintf (stderr, "numfmt: %s argument %s for %s\n",
                 ambiguous ? "ambiguous" : "invalid", bos_q (arg), bos_q (option));
        bos_argmatch_list (names, values);
        bos_try_help ("numfmt");
    }
    return val;
}

static void
nf_help (void)
{
    puts ("Usage: numfmt [OPTION]... [NUMBER]...\n"
          "Convert numbers supplied as arguments or in records on standard input.\n"
          "  --from=UNIT, --to=UNIT   none, si (1000), iec (1024), iec-i (Ki, Mi, ...)\n"
          "                           --from=auto accepts both K and Ki\n"
          "  --from-unit=N, --to-unit=N   multiply or divide by N\n"
          "  --round=MODE             up, down, from-zero, towards-zero, nearest\n"
          "  --suffix=TEXT            accept and append TEXT after the number\n"
          "  --format=FORMAT          one %f conversion with optional width and precision\n"
          "  --grouping               use locale digit groups\n"
          "  --padding=N              align right, or left when N is negative\n"
          "  --field=LIST             numbered fields or ranges, starting at 1\n"
          "  -d, --delimiter=CHAR     split fields on CHAR instead of blanks\n"
          "  --header[=N]             copy the first N input records unchanged (default 1)\n"
          "  -z, --zero-terminated    end records with NUL\n"
          "  --invalid=MODE           abort, fail, warn, ignore\n"
          "  --debug                  report conversion warnings\n"
          "  --help, --version        show usage or version information");
}

/* The scanner normally reports errors as the enclosing shell builtin, which
   may be "coreutils". Keep the command name stable in either entry point. */
static void
nf_option_error (const bos_getopt *g)
{
    const char *word = g->word;
    if (!word)
        fputs ("numfmt: memory exhausted\n", stderr);
    else if (word[1] != '-') {
        const char *msg = g->optopt == 'd' ? "option requires an argument" : "invalid option";
        fprintf (stderr, "numfmt: %s -- '%c'\n", msg, g->optopt);
    } else if (g->longname) {
        fprintf (stderr, "numfmt: option '--%s' %s\n", g->longname,
                 strchr (word, '=') ? "doesn't allow an argument" : "requires an argument");
    } else {
        size_t n = strcspn (word + 2, "=");
        int matches = 0;
        for (const struct bos_longopt *o = nf_longopts; o->name; ++o)
            if (!strncmp (word + 2, o->name, n)) {
                if (!matches++)
                    fprintf (stderr, "numfmt: option '%s' is ambiguous; possibilities:", word);
                fprintf (stderr, " '--%s'", o->name);
            }
        if (!matches)
            fprintf (stderr, "numfmt: unrecognized option '%s'", word);
        fputc ('\n', stderr);
    }
    bos_try_help ("numfmt");
}

static int
nf_range_order (const void *a, const void *b)
{
    const struct nf_range *x = a, *y = b;
    return (x->first > y->first) - (x->first < y->first);
}

/* Sorted, disjoint ranges let the record scanner visit each range at most once. */
static int
nf_fields (struct nf_options *opt, const char *p)
{
    size_t count = 0;
    if (opt->ranges) {
        fputs ("numfmt: multiple field specifications\n", stderr);
        return 0;
    }
    size_t cap = 1;
    for (const char *q = p; *q; ++q)
        if (*q == ',' || *q == ' ' || *q == '\t')
            ++cap;
    opt->ranges = calloc (cap, sizeof *opt->ranges);
    if (!opt->ranges) {
        fputs ("numfmt: memory exhausted\n", stderr);
        return 0;
    }
    for (;;) {
        struct nf_range r = { 1, UINTMAX_MAX };
        char *end;
        errno = 0;
        if (nf_digit (*p)) {
            r.first = strtoumax (p, &end, 10);
            if (errno || r.first == UINTMAX_MAX)
                goto overflow;
            p = end;
        } else if (!*p || *p == ',' || *p == ' ' || *p == '\t')
            goto zero;
        else if (*p != '-')
            goto invalid;
        if (*p == '-') {
            ++p;
            if (nf_digit (*p)) {
                r.last = strtoumax (p, &end, 10);
                if (errno || r.last == UINTMAX_MAX)
                    goto overflow;
                p = end;
            }
        } else
            r.last = r.first;
        if (*p == '-') {
            fputs ("numfmt: invalid field range\n", stderr);
            goto fail;
        }
        if (!r.first || !r.last)
            goto zero;
        if (r.first > r.last) {
            fputs ("numfmt: invalid decreasing range\n", stderr);
            goto fail;
        }
        opt->ranges[count++] = r;
        if (!*p)
            break;
        if (*p != ',' && *p != ' ' && *p != '\t')
            goto invalid;
        ++p;
    }
    qsort (opt->ranges, count, sizeof *opt->ranges, nf_range_order);
    size_t used = 1;
    for (size_t i = 1; i < count; ++i) {
        struct nf_range *prev = &opt->ranges[used - 1], r = opt->ranges[i];
        if (r.first > prev->last)
            opt->ranges[used++] = r;
        else if (r.last > prev->last)
            prev->last = r.last;
    }
    opt->nranges = used;
    return 1;

zero:
    fputs ("numfmt: fields are numbered from 1\n", stderr);
    goto fail;
overflow:
    fprintf (stderr, "numfmt: field number %s is too large\n", bos_q (p));
    goto fail;
invalid:
    fprintf (stderr, "numfmt: invalid field value %s\n", bos_q (p));
fail:
    bos_try_help ("numfmt");
    return 0;
}

/* Compile the single conversion into two literal spans and numeric options.
   User text is never passed to printf as a format string. */
static int
nf_format (struct nf_options *opt)
{
    const char *s = opt->format, *p = s;
    while (*p) {
        if (*p != '%' || p[1] == '%') {
            /* A doubled percent counts once toward the prefix length.
               Both literal spans are copied from the original format. */
            if (!opt->after)
                ++opt->before;
            if (*p == '%')
                ++p;
            ++p;
            continue;
        }
        if (opt->after) {
            fprintf (stderr, "numfmt: format %s has too many %% directives\n", bos_q (s));
            return 0;
        }
        if (!*++p) {
            fprintf (stderr, "numfmt: format %s ends in %%\n", bos_q (s));
            return 0;
        }
        int zero = 0;
        while (*p == '0' || *p == '\'') {
            if (*p == '0')
                zero = 1;
            else
                opt->grouping = 1;
            ++p;
        }
        char *end;
        /* Width and precision digits are optional. Some libraries set
           EINVAL when strtol consumes nothing. */
        errno = 0;
        long width = strtol (p, &end, 10);
        if ((end != p && errno) || width < -INT_MAX || width > INT_MAX)
            goto invalid;
        p = end;
        if (width) {
            if (zero && width > 0)
                opt->zeros = width;
            else {
                if (opt->debug && opt->padding)
                    fputs ("numfmt: --format padding overriding --padding\n", stderr);
                opt->padding = width;
            }
        }
        if (*p == '.') {
            ++p;
            errno = 0;
            long prec = strtol (p, &end, 10);
            if ((end != p && errno) || *p == '-' || *p == '+' || prec < 0 || prec > INT_MAX) {
                fprintf (stderr, "numfmt: invalid precision in format %s\n", bos_q (s));
                return 0;
            }
            opt->precision = prec;
            p = end;
        }
        if (*p != 'f')
            goto invalid;
        opt->after = ++p;
    }
    if (!opt->after) {
        fprintf (stderr, "numfmt: format %s has no %% directive\n", bos_q (s));
        return 0;
    }
    return 1;

invalid:
    fprintf (stderr, "numfmt: invalid format %s, directive must be %%[0]['][-][N][.][N]f\n",
             bos_q (s));
    return 0;
}

static const char nf_prefix[] = " KMGTPEZYRQ";

static int
nf_power (char c)
{
    if (c == 'k')
        return 1;
    const char *p = c ? strchr (nf_prefix + 1, c) : NULL;
    return p ? p - nf_prefix : 0;
}

static uintmax_t
nf_unit (const char *s)
{
    char *end;
    errno = 0;
    uintmax_t value = strtoumax (s, &end, 10);
    /* A bare unit prefix has an implicit multiplier of one. */
    if ((end != s && errno) || *s == '-')
        return 0;
    if (!*end)
        return value;
    int power = nf_power (*end);
    if (!power)
        return 0;
    if (s == end)
        value = 1;
    ++end;
    unsigned int base = 1000;
    if (*end == 'i') {
        base = 1024;
        ++end;
    }
    if (*end)
        return 0;
    for (; power; --power) {
        if (value > UINTMAX_MAX / base)
            return 0;
        value *= base;
    }
    return value;
}

static int
nf_parse (struct nf_options *opt, bos_getopt *g)
{
    static const char *const from[] = { "none", "auto", "si", "iec", "iec-i", NULL };
    static const int scales[] = { NF_NONE, NF_AUTO, NF_SI, NF_IEC, NF_IEC_I };
    static const char *const to[] = { "none", "si", "iec", "iec-i", NULL };
    static const char *const round[] = { "up", "down", "from-zero", "towards-zero", "nearest", NULL };
    static const char *const invalid[] = { "abort", "fail", "warn", "ignore", NULL };
    int c;
    while ((c = bos_getopt_next (g)) != -1) {
        const char *arg = g->optarg;
        char *end;
        errno = 0;
        switch (c) {
        case NF_FROM:
            if ((opt->from = nf_keyword ("--from", arg, from, scales)) < 0)
                return 1;
            break;
        case NF_TO:
            if ((opt->to = nf_keyword ("--to", arg, to, NULL)) < 0)
                return 1;
            break;
        case NF_ROUND:
            if ((opt->rounding = nf_keyword ("--round", arg, round, NULL)) < 0)
                return 1;
            break;
        case NF_INVALID:
            if ((opt->invalid = nf_keyword ("--invalid", arg, invalid, NULL)) < 0)
                return 1;
            break;
        case NF_FROM_UNIT:
        case NF_TO_UNIT: {
            uintmax_t size = nf_unit (arg);
            if (!size) {
                fprintf (stderr, "numfmt: invalid unit size: %s\n", bos_q (arg));
                return 1;
            }
            if (c == NF_FROM_UNIT)
                opt->multiply = size;
            else
                opt->divide = size;
            break;
        }
        case NF_PAD: {
            long width = strtol (arg, &end, 10);
            if (errno || *end || !width || width < -INT_MAX || width > INT_MAX) {
                fprintf (stderr, "numfmt: invalid padding value %s\n", bos_q (arg));
                return 1;
            }
            opt->padding = width;
            break;
        }
        case NF_HEADER:
            opt->headers = arg ? strtoumax (arg, &end, 10) : 1;
            if (arg && (errno || *arg == '-' || *end || !opt->headers)) {
                fprintf (stderr, "numfmt: invalid header value %s\n", bos_q (arg));
                return 1;
            }
            break;
        case 'd':
            if (*arg && arg[1]) {
                fputs ("numfmt: the delimiter must be a single character\n", stderr);
                return 1;
            }
            opt->delimiter = (unsigned char) *arg;
            break;
        case 'z': opt->terminator = 0; break;
        case NF_DEBUG: opt->debug = 1; break;
        case NF_GROUP: opt->grouping = 1; break;
        case NF_SUFFIX: opt->suffix = arg; break;
        case NF_FORMAT: opt->format = arg; break;
        case NF_FIELD:
            if (!nf_fields (opt, arg))
                return 1;
            break;
        case BOS_OPT_HELP:
            nf_help ();
            return 0;
        case BOS_OPT_VERSION:
            puts ("numfmt (bash-os)");
            return 0;
        default:
            nf_option_error (g);
            return 1;
        }
    }
    if (opt->format && !nf_format (opt))
        return 1;
    if (opt->grouping && opt->to) {
        fputs ("numfmt: grouping cannot be combined with --to\n", stderr);
        return 1;
    }
    return -1;
}

/* Digits in order of decreasing significance, with the units place just
   before NF_POINT. At most 33 significant digits per part, plus at most
   51 extra places from a quetta prefix and a 64-bit multiplier. Keep room
   on both sides for those shifts and remember any discarded nonzero tail
   for directed rounding. */
enum { NF_POINT = 96, NF_END = NF_POINT + 96 };
struct nf_number {
    unsigned char digit[NF_END];
    int first, end, negative, remainder;
};

static void
nf_trim (struct nf_number *x)
{
    while (x->first < NF_POINT - 1 && !x->digit[x->first])
        ++x->first;
    while (x->end > NF_POINT && !x->digit[x->end - 1])
        --x->end;
}

static void
nf_multiply (struct nf_number *x, uintmax_t factor)
{
    __uint128_t carry = 0;
    for (int i = x->end; i > x->first;) {
        carry += (__uint128_t) x->digit[--i] * factor;
        x->digit[i] = carry % 10;
        carry /= 10;
    }
    while (carry) {
        x->digit[--x->first] = carry % 10;
        carry /= 10;
    }
    nf_trim (x);
}

static void
nf_divide (struct nf_number *x, uintmax_t divisor)
{
    __uint128_t rest = 0;
    int i = x->first;
    while (i < x->end || (rest && i < NF_END)) {
        rest = rest * 10 + x->digit[i];
        x->digit[i++] = rest / divisor;
        rest %= divisor;
    }
    x->end = i;
    x->remainder |= rest != 0;
    nf_trim (x);
}

static int
nf_at_least (const struct nf_number *x, int base)
{
    if (NF_POINT - x->first != 4)
        return NF_POINT - x->first > 4;
    int n = 0;
    for (int i = x->first; i < NF_POINT; ++i)
        n = n * 10 + x->digit[i];
    return n >= base;
}

static void
nf_quantize (struct nf_number *x, int precision, int mode)
{
    int cut = NF_POINT + precision;
    if (cut >= x->end && !x->remainder)
        return;
    int up = mode == NF_AWAY || (mode == NF_UP && !x->negative)
        || (mode == NF_DOWN && x->negative)
        || (mode == NF_NEAREST && x->digit[cut] >= 5)
        || (mode == NF_EVEN && (x->digit[cut] > 5
                                || (x->digit[cut] == 5 && x->digit[cut - 1] % 2)));
    memset (x->digit + cut, 0, NF_END - cut);
    x->end = cut;
    x->remainder = 0;
    if (up) {
        int i = cut;
        while (++x->digit[--i] == 10)
            x->digit[i] = 0;
        if (i < x->first)
            x->first = i;
    }
    nf_trim (x);
}

/* Combine the integer and fractional parts with a single division. This
   also supplies the short scientific notation in range diagnostics. */
static long double
nf_approx (const struct nf_number *x)
{
    long double v = 0, fraction = 0, divisor = 1;
    for (int i = x->first; i < NF_POINT; ++i)
        v = v * 10 + x->digit[i];
    for (int i = NF_POINT; i < x->end; ++i) {
        fraction = fraction * 10 + x->digit[i];
        divisor *= 10;
    }
    v += fraction / divisor;
    return x->negative ? -v : v;
}

/* Directed rounding can expose a residual from the floating-point unit
   conversion even when the decimal quotient fits exactly. Check only
   those boundaries, keeping the decimal digits for all other values.
   The caller has checked that the scaled integer fits in 19 digits. */
static void
nf_boundary (struct nf_number *x, long double magnitude, int precision)
{
    int cut = NF_POINT + precision;
    if (x->end > cut || x->remainder)
        return;
    uintmax_t exact = 0, scale = 1;
    for (int i = x->first; i < cut; ++i)
        exact = exact * 10 + x->digit[i];
    for (int i = 0; i < precision; ++i)
        scale *= 10;
    long double position = magnitude * scale;
    if (position == exact)
        return;
    if (position < exact) {
        /* Express the lower neighbour as its integer part plus a tail. */
        int i = cut;
        while (!x->digit[--i])
            x->digit[i] = 9;
        --x->digit[i];
        x->end = cut;
        nf_trim (x);
    }
    x->remainder = 1;
}

static void
nf_repeat (char c, size_t n)
{
    char block[256];
    if (!n)
        return;
    memset (block, c, sizeof block);
    while (n) {
        size_t k = n > sizeof block ? sizeof block : n;
        if (fwrite (block, 1, k, stdout) != k)
            break;
        n -= k;
    }
}

/* Mark group boundaries from the right. A zero in the locale pattern
   repeats its last group, and CHAR_MAX ends grouping. */
static size_t
nf_groups (unsigned char *mark, size_t n, const char *groups)
{
    size_t count = 0;
    while (*groups > 0 && *groups != CHAR_MAX && n > (size_t) *groups) {
        n -= *groups;
        mark[n] = 1;
        ++count;
        if (groups[1])
            ++groups;
    }
    return count;
}

static void
nf_print (const struct nf_options *opt, const struct nf_number *x, int prec,
          int power, size_t width)
{
    char unit[8] = "";
    if (power > 10)
        strcpy (unit, "(error)");
    else if (power) {
        unit[0] = power == 1 && opt->to == NF_SI ? 'k' : nf_prefix[power];
        if (opt->to == NF_IEC_I)
            unit[1] = 'i';
    }
    unsigned char mark[NF_POINT] = { 0 };
    size_t n = NF_POINT - x->first;
    const struct lconv *lc = localeconv ();
    size_t size = n + x->negative;
    if (opt->grouping)
        size += nf_groups (mark, n, lc->grouping) * strlen (lc->thousands_sep);
    if (prec)
        size += strlen (lc->decimal_point) + prec;
    size_t zeros = (size_t) opt->zeros > size ? opt->zeros - size : 0;
    size += zeros + strlen (unit) + opt->suffix_len;
    if (opt->padding)
        width = abs (opt->padding);
    size_t spaces = width > size ? width - size : 0;
    if (opt->before)
        fwrite (opt->format, 1, opt->before, stdout);
    if (opt->padding >= 0)
        nf_repeat (' ', spaces);
    if (x->negative)
        putchar ('-');
    nf_repeat ('0', zeros);
    for (size_t i = 0; i < n; ++i) {
        if (mark[i])
            fputs (lc->thousands_sep, stdout);
        putchar ('0' + x->digit[x->first + i]);
    }
    if (prec) {
        fputs (lc->decimal_point, stdout);
        int available = x->end - NF_POINT;
        for (int i = 0; i < available; ++i)
            putchar ('0' + x->digit[NF_POINT + i]);
        nf_repeat ('0', prec - available);
    }
    fputs (unit, stdout);
    fputs (opt->suffix, stdout);
    if (opt->padding < 0)
        nf_repeat (' ', spaces);
    if (opt->after)
        fputs (opt->after, stdout);
}

static void
nf_warnings (const struct nf_options *opt, int operands)
{
    if (opt->grouping && !*localeconv ()->thousands_sep)
        fputs ("numfmt: grouping has no effect in this locale\n", stderr);
    if (!opt->from && !opt->to && !opt->grouping && !opt->padding && !opt->format)
        fputs ("numfmt: no conversion option specified\n", stderr);
    if (operands && opt->headers)
        fputs ("numfmt: --header ignored with command-line input\n", stderr);
}

/* Parse the field before applying the command's unit ratio. A prefix on the
   input changes the default output precision to whole units. */
static int
nf_number (const struct nf_options *opt, const char *s, struct nf_number *x)
{
    x->negative = *s == '-';
    const char *p = s + x->negative;
    const char *msg = "invalid number: %s\n";
    int diagnose = opt->invalid != NF_IGNORE;
    while (*p == '0' && nf_digit (p[1]))
        ++p;
    const char *whole = p;
    while (nf_digit (*p) && p - whole <= 33)
        ++p;
    size_t n = p - whole;
    const char *decimal = localeconv ()->decimal_point;
    size_t radix = strlen (decimal);
    int has_fraction = !strncmp (p, decimal, radix);
    if (has_fraction)
        p += radix;
    const char *frac = p;
    while (has_fraction && *p == '0')
        ++p;
    const char *significant = p;
    while (nf_digit (*p) && p - significant <= 33)
        ++p;
    size_t places = p - frac;
    if (n > 33 || p - significant > 33) {
        msg = "value too large to be converted: %s\n";
        goto bad;
    }
    if ((!n && !places) || (has_fraction && !places))
        goto bad;
    x->first = NF_POINT - (n ? n : 1);
    for (size_t i = 0; i < n; ++i)
        x->digit[x->first + i] = whole[i] - '0';
    for (size_t i = 0; i < places && x->end < NF_END; ++i)
        x->digit[x->end++] = frac[i] - '0';
    for (size_t i = NF_END - NF_POINT; i < places; ++i)
        x->remainder |= frac[i] != '0';
    nf_trim (x);
    if (opt->debug && (n > 18 || p - significant > 18))
        fprintf (stderr, "numfmt: large input value %s: possible precision loss\n", bos_q (s));

    if (*p) {
        /* Blanks may precede a unit, but cannot stand alone as a suffix. */
        while (*p == ' ' || *p == '\t')
            ++p;
        int power = nf_power (*p);
        if (opt->from == NF_NONE && (power || !*p)) {
            msg = "rejecting suffix in input: %s (consider using --from)\n";
            goto bad;
        }
        if (opt->from == NF_IEC_I && (!*p || (power && p[1] != 'i'))) {
            msg = "missing 'i' suffix in input: %s (e.g Ki/Mi/Gi)\n";
            goto bad;
        }
        if (!power) {
            msg = "invalid suffix in input: %s\n";
            goto bad;
        }
        ++p;
        int binary = opt->from == NF_IEC;
        if ((opt->from == NF_IEC_I || opt->from == NF_AUTO) && *p == 'i') {
            binary = 1;
            ++p;
        }
        if (*p) {
            if (diagnose) {
                fflush (stdout);
                fprintf (stderr, "numfmt: invalid suffix in input %s: %s\n", bos_q (s), bos_q (p));
            }
            return -1;
        }
        for (; power; --power)
            nf_multiply (x, binary ? 1024 : 1000);
        places = 0;
    }
    return places > INT_MAX ? INT_MAX : (int) places;

bad:
    if (diagnose) {
        char *quoted = bos_quote (s);
        fflush (stdout);
        fputs ("numfmt: ", stderr);
        fprintf (stderr, msg, quoted ? quoted : s);
        free (quoted);
    }
    return -1;
}

static int
nf_convert (const struct nf_options *opt, const char *s, size_t width)
{
    struct nf_number x = { .end = NF_POINT };
    int places = nf_number (opt, s, &x);
    int diagnose = opt->invalid != NF_IGNORE;
    if (places < 0)
        return 0;
    int check_boundary = !opt->to && opt->rounding != NF_NEAREST
        && (x.end > NF_POINT || opt->divide != 1);
    long double magnitude = 0;
    if (check_boundary) {
        long double value = nf_approx (&x);
        magnitude = (x.negative ? -value : value) * opt->multiply / opt->divide;
    }
    if (opt->multiply != 1)
        nf_multiply (&x, opt->multiply);
    if (opt->divide != 1)
        nf_divide (&x, opt->divide);
    int prec = opt->precision;
    int power = 0, negative_zero = 0;
    if (opt->to) {
        int base = opt->to == NF_SI ? 1000 : 1024;
        if (NF_POINT - x.first > 33) {
            if (diagnose) {
                fflush (stdout);
                fprintf (stderr, "numfmt: value too large to be printed: '%Lg' (cannot handle values > 999Q)\n",
                         nf_approx (&x));
            }
            return 0;
        }
        while (nf_at_least (&x, base)) {
            nf_divide (&x, base);
            ++power;
        }
        /* The automatic scale rounds small magnitudes in tenths, but
           suppresses the decimal place when there is no unit prefix. */
        int digits = prec < 0 ? x.first == NF_POINT - 1 : (power ? prec : 0);
        if (digits < NF_END - NF_POINT)
            nf_quantize (&x, digits, opt->rounding);
        if (prec < 0 && !power && digits) {
            negative_zero = x.end > NF_POINT;
            nf_quantize (&x, 0, NF_EVEN);
        }
        if (nf_at_least (&x, base)) {
            nf_divide (&x, base);
            ++power;
        }
        if (prec < 0)
            prec = power && x.first == NF_POINT - 1;
    } else {
        if (prec < 0)
            prec = places;
        if (prec > 18 || NF_POINT - x.first + prec > 19) {
            if (diagnose) {
                fflush (stdout);
                if (prec)
                    fprintf (stderr, "numfmt: value/precision too large to be printed: '%Lg/%d' (consider using --to)\n",
                             nf_approx (&x), prec);
                else
                    fprintf (stderr, "numfmt: value too large to be printed: '%Lg' (consider using --to)\n",
                             nf_approx (&x));
            }
            return 0;
        }
        if (check_boundary)
            nf_boundary (&x, magnitude, prec);
        nf_quantize (&x, prec, opt->rounding);
    }
    if (!negative_zero && x.first == NF_POINT - 1 && !x.digit[x.first] && x.end == NF_POINT)
        x.negative = 0;
    nf_print (opt, &x, prec, power, width);
    return 1;
}

static int
nf_blank (char c)
{
    return c == ' ' || c == '\t';
}

/* musl and glibc disagree on iswblank. Match the C.UTF-8 field
   separators, excluding nonbreaking spaces such as U+2007. */
static int
nf_multibyte_blank (wchar_t wc)
{
    return wc == 0x1680 || (wc >= 0x2000 && wc <= 0x2006)
        || (wc >= 0x2008 && wc <= 0x200a) || wc == 0x205f || wc == 0x3000;
}

/* Default fields start with any run of blanks and newlines, followed by
   one word. Only spaces and tabs are stripped before conversion. */
static char *
nf_field_end (char *p, const char *limit)
{
    int in_word = 0;
    while (p < limit) {
        size_t bytes = 1;
        int separator = nf_blank (*p) || *p == '\n';
        if ((unsigned char) *p >= 0x80 && MB_CUR_MAX > 1) {
            mbstate_t state = { 0 };
            wchar_t wc;
            size_t n = mbrtowc (&wc, p, limit - p, &state);
            if (n && n <= (size_t) (limit - p)) {
                bytes = n;
                separator = nf_multibyte_blank (wc);
            }
        }
        if (!separator)
            in_word = 1;
        else if (in_word)
            break;
        p += bytes;
    }
    return p;
}

/* A single separator byte belongs to the record. Further blanks belong to
   the next field and count towards its automatic alignment. */
static int
nf_record (const struct nf_options *opt, char *line, size_t length)
{
    char *p = line, *limit = line + length;
    size_t range = 0, field = 1;
    int status = 0;
    for (;;) {
        while (range < opt->nranges && field > opt->ranges[range].last)
            ++range;
        if (range == opt->nranges && opt->delimiter >= 0) {
            fwrite (p, 1, limit - p, stdout);
            break;
        }
        char *end;
        if (opt->delimiter < 0)
            end = nf_field_end (p, limit);
        else {
            end = memchr (p, opt->delimiter, limit - p);
            if (!end)
                end = limit;
        }
        if (range < opt->nranges && field >= opt->ranges[range].first) {
            char save = *end;
            *end = 0;
            char *value = p;
            while (nf_blank (*value))
                ++value;
            size_t width = opt->delimiter < 0 && (field > 1 || value != p) ? end - p : 0;
            size_t len = end - value;
            if (opt->suffix_len && len >= opt->suffix_len
                && !memcmp (end - opt->suffix_len, opt->suffix, opt->suffix_len)) {
                len -= opt->suffix_len;
                value[len] = 0;
            }
            int ok = nf_convert (opt, value, width);
            *end = save;
            if (!ok) {
                if (opt->invalid == NF_ABORT)
                    return 2;
                status = 2;
                fwrite (p, 1, (value - p) + len, stdout);
            }
        } else
            fwrite (p, 1, end - p, stdout);
        if (end == limit)
            break;
        putchar (opt->delimiter < 0 ? ' ' : opt->delimiter);
        p = end + 1;
        ++field;
    }
    return status;
}

static int
nf_input (struct nf_options *opt)
{
    FILE *in = bos_own_stdin ();
    char *line = NULL;
    size_t capacity = 0;
    int status = 0;
    ssize_t n;

    if (!in) {
        fprintf (stderr, "numfmt: failed to read input: %s\n", strerror (errno));
        return 1;
    }
    while ((n = getdelim (&line, &capacity, opt->terminator, in)) > 0) {
        int terminated = line[n - 1] == opt->terminator;
        if (terminated)
            line[--n] = 0;
        /* An embedded NUL ends the visible text. Only data records
           emit their newline separately from that text. */
        if (opt->terminator == '\n') {
            char *nul = memchr (line, 0, n);
            if (nul) {
                n = nul - line;
                if (opt->headers)
                    terminated = 0;
            }
        }
        if (opt->headers) {
            --opt->headers;
            fwrite (line, 1, n, stdout);
        } else {
            int result = nf_record (opt, line, n);
            if (result) {
                status = result;
                if (status == 1 || opt->invalid == NF_ABORT)
                    break;
            }
        }
        if (terminated)
            putchar (opt->terminator);
    }
    if (ferror (in)) {
        fprintf (stderr, "numfmt: failed to read input: %s\n", strerror (errno));
        status = 1;
    }
    free (line);
    fclose (in);
    return status;
}

BOS_SHARED int
bcu_numfmt_cmd (WORD_LIST *list)
{
    struct nf_options opt = {
        .rounding = NF_AWAY, .terminator = '\n', .delimiter = -1,
        .multiply = 1, .divide = 1, .precision = -1, .suffix = ""
    };
    struct nf_range first = { 1, 1 };
    bos_getopt g;
    bos_getopt_init (&g, "numfmt", "d:z", nf_longopts, list);
    g.silent = 1;
    int status = nf_parse (&opt, &g);
    if (status < 0) {
        if (!opt.ranges) {
            opt.ranges = &first;
            opt.nranges = 1;
        }
        opt.suffix_len = strlen (opt.suffix);
        if (opt.debug)
            nf_warnings (&opt, g.noperands);
        status = g.noperands ? 0 : nf_input (&opt);
        for (int i = 0; i < g.noperands; ++i) {
            char *s = strdup (g.operands[i]);
            if (!s) {
                fputs ("numfmt: memory exhausted\n", stderr);
                status = 1;
                break;
            }
            int result = nf_record (&opt, s, strlen (s));
            free (s);
            if (result) {
                status = result;
                if (opt.invalid == NF_ABORT)
                    break;
            }
            putchar (opt.terminator);
        }
        if (opt.debug && status == 2 && opt.invalid != NF_ABORT) {
            fflush (stdout);
            fputs ("numfmt: failed to convert some of the input numbers\n", stderr);
        }
        /* An abort or the final debug message flushes the output before
           the diagnostic. A write failure then has no reliable errno. */
        if (status == 2 && (opt.invalid == NF_ABORT || opt.debug) && bos_write_failed ())
            status = 1;
        if (status == 2 && opt.invalid >= NF_WARN)
            status = 0;
    }
    if (opt.ranges != &first)
        free (opt.ranges);
    bos_getopt_free (&g);
    return sh_chkwrite (status);
}

#endif
#endif
