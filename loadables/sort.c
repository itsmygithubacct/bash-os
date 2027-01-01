/* bashsort.c — POSIX sort(1) as a bash builtin.
 *
 * Phase A.3 of bash-os shell-ergonomics. Reads every input whole, computes
 * each line's comparison keys once (the -k/-t spans and, for -n, the parsed
 * number), sorts a compact array of key prefixes with a flag-driven
 * comparator, emits.
 *
 *   bashsort [-zRVbdghnmrufcisM] [-t SEP] [-k KEYDEF] [-o FILE] [FILE...]
 *
 *   -n   numeric compare, GNU sort's rules: leading blanks, an optional '-',
 *        digits and one decimal point; anything else compares as zero
 *   -g   general numeric compare (strtold)
 *   -h   human numeric compare (SI suffix order)
 *   -V   version/natural compare
 *   -R   random compare (shuffle, grouping equal keys)
 *        --random-source=FILE seed random ordering from FILE bytes
 *   -M   month compare (Jan..Dec; unknown names sort before Jan)
 *   -m   merge already-sorted inputs
 *   -b   ignore leading blanks in comparison keys
 *   -d   dictionary order: compare only blanks and alphanumeric bytes
 *   -r   reverse
 *   -u   suppress duplicate adjacent lines (post-sort dedup)
 *   -f   ignore case
 *   -c   check sorted (exit 0 if sorted, 1 otherwise)
 *   -i   ignore non-printable
 *   -s   stable: preserve input order for equal keys
 *   -t SEP   field separator (default: whitespace runs)
 *   -k KEYDEF which field to compare: FIELD[.CHAR][OPTS][,FIELD[.CHAR][OPTS]],
 *            read as GNU sort reads it (a key with letters of its own takes
 *            no global ordering option; one without takes them all)
 *   +POS1 [-POS2]  obsolete origin-zero key, as GNU sort accepts it.
 *            POS is F[.C][OPTS]: skip F fields and C characters; -POS2 is
 *            exclusive. On by default. With _POSIX2_VERSION in 200112..200808
 *            it is on only when -POS2 follows and POSIXLY_CORRECT is unset.
 *            An operand that is not a valid +POS1 stays a file name.
 *   -o FILE  write result to FILE
 *   -z, --zero-terminated  use NUL as the record delimiter
 *   --debug  annotate each output line with its keys and print GNU sort's
 *            usage warnings (incompatible with -c/-C and -o, as in GNU)
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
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
#include <math.h>
#include <stdint.h>
#include <time.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <locale.h>
#include <stdarg.h>
#include <wchar.h>
#include <wctype.h>
#include <sys/stat.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <limits.h>
#include <inttypes.h>

#include "loadables.h"
#include "free-list.h"
#include "gnu-quote.h"
#include "sized-number.h"
#include "gnu-longopt.h"
#include "byte-order.h"
#include "read-all.h"
#include "md5-digest.h"
#include "text-collate.h"
#include "utility-signal.h"

/* Without memory for the copy of a key no order is right, and the comparison
   cannot say so: it takes a note, and nothing more is written. */
static void
bs_no_copy (void)
{
    __atomic_store_n (&tc_no_memory, 1, __ATOMIC_RELAXED);
}

static int
bs_order_lost (void)
{
    return __atomic_load_n (&tc_no_memory, __ATOMIC_RELAXED);
}

typedef struct {
    int field;            /* 1-based start field; 0 = the whole line */
    int start_char;       /* 1-based; 0 = field start */
    int end_field;        /* 1-based; 0 = the end of the line */
    int end_char;         /* 1-based; 0 = the end of the end field */
    int numeric;
    int general_numeric;
    int human_numeric;
    int version;
    int month;
    int random;
    int reverse;
    int skip_start_blanks;
    int skip_end_blanks;
    int dictionary_order;
    int ignore_case;
    int ignore_nonprinting;
    int has_ordering;     /* a letter was given on the key itself */
    int traditional;      /* +POS1 [-POS2]; --debug names that obsolete form */
    int trad_a;           /* number printed after '+' */
    int trad_b;           /* number printed after '-', or -1 when there is no -POS2 */
    int trad_k1;          /* first number of the suggested -k */
    int trad_k2;          /* second number, or -1 when the suggestion has no comma */
} bs_keydef;

typedef struct {
    int nflag, gflag, hflag, vflag, Rflag, bflag, dflag, rflag, uflag, fflag, cflag, Cflag, iflag, sflag, mflag, mergeflag, zflag;
    int check_quiet;
    char tsep;
    int  has_tsep;
    bs_keydef *keys;      /* BS_KEYS, shared by every call */
    int nkeys;            /* after bs_resolve_keys: at least 1 */
} bs_opts;

/* One comparison key of a line, computed once before sorting: the key's
   text within the line and, for a numeric key, its decomposition. */
typedef struct {
    const char *s;      /* key text (no copy, no length limit) */
    size_t len;
    union {
        struct {
            const char *ip; /* -n: integer digits, leading zeros stripped */
            size_t ilen;
            const char *fp; /* -n: fraction digits, trailing zeros stripped */
            size_t flen;
        };
        unsigned char digest[16];   /* -R */
        long double number;         /* -g */
    };
    int sign;           /* -n: -1, 0 or 1; 0 for zero and for a non-number
                           -g: 0 for a non-number, 1 and 2 for -nan and
                           nan, 3 for the others */
    int unit;           /* -h: signed magnitude of the suffix */
} bs_keyval;

typedef struct {
    char *buf;          /* the record, ending in the record delimiter */
    size_t len;
    size_t index;       /* input order */
    bs_keyval *keys;    /* one per key */
} bs_line;

/* What the sort permutes: an order-preserving prefix of the first key and
   the line. 16 bytes, so most comparisons never leave this array. */
typedef struct {
    uint64_t pre;
    bs_line *ln;
} bs_elem;

typedef struct {
    size_t start;
    size_t end;
    size_t pos;
    const char *name;   /* source file name for diagnostics; "-" for stdin */
} bs_run;

/* GNU sort's exit status for trouble; 1 is reserved for -c disorder. */
#define BS_TROUBLE 2

static const bs_opts *bs_cmp_opts;

/* GNU sort's file diagnostics: "WHAT: NAME: ERROR". */
static void
bs_file_error (const char *what, const char *name, int err)
{
    char *q = bos_quotef (name);

    builtin_error ("%s: %s: %s", what, q ? q : name, strerror (err));
    free (q);
}

/* GNU sort looks at its input first, so a closed stdin fails there. */
static void
bs_read_failed (const char *name, int err)
{
    bs_file_error (err == EBADF && !strcmp (name, "-") ? "stat failed" : "read failed", name, err);
}

/* --random-source names its file always quoted, as GNU does. */
static void
bs_source_error (const char *name, const char *msg)
{
    char *q = bos_quoteaf (name);

    builtin_error ("%s: %s", q ? q : name, msg);
    free (q);
}

/* -R orders the keys by the MD5 digest of 16 random bytes and the key, as
   GNU sort does, so that a --random-source gives the same order. */
static bos_md5 bs_random_state;
static int bs_random_collate;   /* the collating locale is not C or POSIX */
static int bs_coll;              /* text compares with strcoll (en_US), not bytes */

/* The name of a collating locale whose order is named by GNU sort, or NULL
   for C and POSIX. musl's setlocale calls C.UTF-8 "C" for LC_COLLATE, so
   the variables decide. */
static const char *
bs_collate_name (void)
{
    static const char *const vars[] = { "LC_ALL", "LC_COLLATE", "LANG" };
    for (size_t i = 0; i < 3; i++) {
        const char *v = getenv (vars[i]);
        if (v && *v)
            return strcmp (v, "C") && strcmp (v, "POSIX") ? v : NULL;
    }
    return NULL;
}

/* Whether the C library has every locale the environment names. */
static int
bs_locale_works (void)
{
    static const struct { const char *var; int mask; } cats[] = {
        { "LC_CTYPE", LC_CTYPE_MASK }, { "LC_NUMERIC", LC_NUMERIC_MASK },
        { "LC_TIME", LC_TIME_MASK }, { "LC_COLLATE", LC_COLLATE_MASK },
        { "LC_MONETARY", LC_MONETARY_MASK }, { "LC_MESSAGES", LC_MESSAGES_MASK },
    };
    for (size_t i = 0; i < sizeof cats / sizeof cats[0]; i++) {
        /* The shell's getenv may free what the call before returned. */
        const char *v = getenv ("LC_ALL");
        if (!v || !*v) v = getenv (cats[i].var);
        if (!v || !*v) v = getenv ("LANG");
        if (!v || !*v) continue;
        locale_t l = newlocale (cats[i].mask, v, (locale_t) 0);
        if (!l) return 0;
        freelocale (l);
    }
    return 1;
}

static int
bs_random_seed (const char *random_source)
{
    unsigned char salt[16];
    const char *name = random_source ? random_source : "/dev/urandom";
    FILE *f = fopen (name, "rb");

    if (!f) {
        bs_file_error ("open failed", name, errno);
        return -1;
    }
    size_t n = fread (salt, 1, sizeof salt, f);
    if (n < sizeof salt) {
        char msg[256] = "end of file";
        if (ferror (f))
            snprintf (msg, sizeof msg, "read error: %s", strerror (errno));
        bs_source_error (name, msg);
        fclose (f);
        return -1;
    }
    if (fclose (f) != 0) {
        bs_file_error ("close failed", name, errno);
        return -1;
    }
    bos_md5_init (&bs_random_state);
    bos_md5_add (&bs_random_state, salt, sizeof salt);
    bs_random_collate = bs_collate_name () != NULL && bs_locale_works ();
    return 0;
}

/* -k FIELD[.CHAR][OPTS][,FIELD[.CHAR][OPTS]], as GNU sort reads it. A
   letter before the comma orders the key, and a b there skips the blanks at
   its start; a letter after the comma orders the key too, and a b there
   skips the blanks at its end. Fields and start chars count from 1; an end
   char of 0 means the end of that field. */
static int
bs_parse_count (const char **sp, unsigned long *out)
{
    const char *s = *sp, *d = s;
    char *end = NULL;

    /* As strtoumax reads it for GNU sort: leading blanks and a plus sign
       are accepted, a minus sign is not, and a count too large for the
       type stands for "beyond every field". */
    while (*d == ' ' || *d == '\t' || *d == '\n' || *d == '\v' || *d == '\f' || *d == '\r')
        d++;
    if (*d == '+')
        d++;
    if (!isdigit ((unsigned char) *d))
        return -1;
    errno = 0;
    *out = strtoul (d, &end, 10);
    if (errno == ERANGE || *out > 2147483647UL)
        *out = 2147483647UL;
    *sp = end;
    return 0;
}

static int
bs_parse_letters (const char **sp, bs_keydef *key, int at_end)
{
    const char *s = *sp;

    for (; *s && *s != ','; s++) {
        switch (*s) {
            case 'b': if (at_end) key->skip_end_blanks = 1; else key->skip_start_blanks = 1; break;
            case 'd': key->dictionary_order = 1; break;
            case 'f': key->ignore_case = 1; break;
            case 'g': key->general_numeric = 1; break;
            case 'h': key->human_numeric = 1; break;
            case 'i': key->ignore_nonprinting = 1; break;
            case 'M': key->month = 1; break;
            case 'n': key->numeric = 1; break;
            case 'r': key->reverse = 1; break;
            case 'R': key->random = 1; break;
            case 'V': key->version = 1; break;
            default: return -1;
        }
        key->has_ordering = 1;
    }
    *sp = s;
    return 0;
}

/* Parse a -k spec. On failure *why names GNU's diagnostic: the
   reason, and at (non-NULL) the rest of the spec for an "invalid count"
   message, otherwise the whole spec is quoted. */
static int
bs_parse_keydef (const char *s, bs_keydef *key, const char **why, const char **at)
{
    unsigned long v;
    const char *rest;

    memset (key, 0, sizeof *key);
    *at = NULL;
    if (!s) s = "";
    rest = s;
    if (bs_parse_count (&s, &v) < 0) {
        *why = "invalid number at field start"; *at = rest; return -1;
    }
    if (v == 0) { *why = "field number is zero"; return -1; }
    key->field = (int) v;
    if (*s == '.') {
        rest = ++s;
        if (bs_parse_count (&s, &v) < 0) {
            *why = "invalid number after '.'"; *at = rest; return -1;
        }
        if (v == 0) { *why = "character offset is zero"; return -1; }
        key->start_char = (int) v;
    }
    if (bs_parse_letters (&s, key, 0) < 0) {
        *why = "stray character in field spec"; return -1;
    }
    if (*s == ',') {
        rest = ++s;
        if (bs_parse_count (&s, &v) < 0) {
            *why = "invalid number after ','"; *at = rest; return -1;
        }
        if (v == 0) { *why = "field number is zero"; return -1; }
        key->end_field = (int) v;
        if (*s == '.') {
            rest = ++s;
            if (bs_parse_count (&s, &v) < 0) {
                *why = "invalid number after '.'"; *at = rest; return -1;
            }
            key->end_char = (int) v;
        }
        if (bs_parse_letters (&s, key, 1) < 0) {
            *why = "stray character in field spec"; return -1;
        }
    }
    if (*s) { *why = "stray character in field spec"; return -1; }
    return 0;
}


/* In a version's nonnumeric segment, tilde precedes even the end, which counts
   as a digit does; then come letters, then every other byte, also NUL. */
static int
bs_version_order (const unsigned char *p, const unsigned char *end)
{
    if (p == end || (*p >= '0' && *p <= '9')) return 0;
    if (*p == '~') return -1;
    if ((*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z')) return *p;
    return *p + 256;
}

static int
bs_version_part (const char *a, size_t na, const char *b, size_t nb)
{
    const unsigned char *pa = (const unsigned char *) a, *ea = pa + na;
    const unsigned char *pb = (const unsigned char *) b, *eb = pb + nb;
    while (pa < ea || pb < eb) {
        while ((pa < ea && !isdigit (*pa)) || (pb < eb && !isdigit (*pb))) {
            int order_a = bs_version_order (pa, ea);
            int order_b = bs_version_order (pb, eb);
            if (order_a != order_b) return order_a < order_b ? -1 : 1;
            if (pa < ea) pa++;
            if (pb < eb) pb++;
        }
        /* Zero-padded numeric keys are equal; -s/-u retain input order. */
        while (pa < ea && *pa == '0') pa++;
        while (pb < eb && *pb == '0') pb++;
        const unsigned char *da = pa, *db = pb;
        while (da < ea && isdigit (*da)) da++;
        while (db < eb && isdigit (*db)) db++;
        size_t la = (size_t) (da - pa), lb = (size_t) (db - pb);
        if (la != lb) return la < lb ? -1 : 1;
        for (size_t i = 0; i < la; i++)
            if (pa[i] != pb[i]) return pa[i] < pb[i] ? -1 : 1;
        pa = da;
        pb = db;
    }
    return 0;
}

static int
bs_version_letter (unsigned char c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '~';
}

/* Compare the name before trailing .letter[letter-or-digit]* suffixes
   first, then the full name. This keeps archive extensions after releases
   but before a later version, including chains such as .tar.gz. */
static size_t
bs_version_prefix (const char *s, size_t n)
{
    size_t end = n;
    while (end) {
        size_t i = end;
        while (i && (bs_version_letter ((unsigned char) s[i-1]) ||
                     (s[i-1] >= '0' && s[i-1] <= '9'))) i--;
        if (i <= 1 || i == end || s[i-1] != '.' ||
            !bs_version_letter ((unsigned char) s[i])) break;
        end = i - 1;
    }
    return end;
}

static int
bs_version_class (const char *s, size_t n)
{
    if (!n) return 0;
    if (*s != '.') return 4;
    return n == 1 ? 1 : n == 2 && s[1] == '.' ? 2 : 3;
}

static int
bs_version_cmp (const char *a, size_t na, const char *b, size_t nb)
{
    int ca = bs_version_class (a, na), cb = bs_version_class (b, nb);
    if (ca != cb) return ca < cb ? -1 : 1;
    size_t pa = bs_version_prefix (a, na), pb = bs_version_prefix (b, nb);
    int cmp = bs_version_part (a, pa, b, pb);
    if (cmp || (pa == na && pb == nb)) return cmp;
    return bs_version_part (a, na, b, nb);
}

/* -g: what is no number comes first, then NaN, then the numbers. */
static int
bs_general_cmp (const bs_keyval *a, const bs_keyval *b)
{
    if (a->sign != b->sign)
        return a->sign < b->sign ? -1 : 1;
    if (a->sign != 3)
        return 0;
    return (a->number > b->number) - (a->number < b->number);
}

static int
bs_month_value (const char *s)
{
    static const char *months[] = {
        "jan", "feb", "mar", "apr", "may", "jun",
        "jul", "aug", "sep", "oct", "nov", "dec"
    };
    char key[4];

    while (*s == ' ' || *s == '\t')
        s++;
    for (int i = 0; i < 3; i++) {
        if (!s[i])
            return 0;
        key[i] = (char) tolower ((unsigned char) s[i]);
    }
    key[3] = '\0';
    for (int i = 0; i < 12; i++) {
        if (strcmp (key, months[i]) == 0)
            return i + 1;
    }
    return 0;
}

/* The keys of the running command; the storage is kept for the next. */
static bs_keydef *bs_keys;
static int bs_keys_cap;

static bs_keydef *
bs_new_key (bs_opts *o)
{
    if (o->nkeys == bs_keys_cap) {
        bs_keys_cap = bs_keys_cap ? bs_keys_cap * 2 : 8;
        bs_keys = xrealloc (bs_keys, (size_t) bs_keys_cap * sizeof *bs_keys);
    }
    o->keys = bs_keys;
    return &bs_keys[o->nkeys];
}

static int
bs_add_keydef (bs_opts *o, const char *s)
{
    const char *why = NULL, *at = NULL;
    if (bs_parse_keydef (s, bs_new_key (o), &why, &at) < 0) {
        /* GNU: "REASON: invalid count at start of 'REST'" when a number
           is missing, else "REASON: invalid field specification 'SPEC'". */
        char *q = bos_quote (at ? at : s ? s : "");
        const char *shown = q ? q : at ? at : s ? s : "";
        if (at) builtin_error ("%s: invalid count at start of %s", why, shown);
        else    builtin_error ("%s: invalid field specification %s", why, shown);
        free (q);
        return -1;
    }
    o->nkeys++;
    return 0;
}

static void
bs_push_key (bs_opts *o, const bs_keydef *key)
{
    *bs_new_key (o) = *key;
    o->nkeys++;
}

/* GNU coreutils posix2_version(): the system _POSIX2_VERSION, unless the
   environment sets a complete integer. 200112..200808 is the POSIX
   1003.1-2001 range in which +POS1 [-POS2] starts disabled. */
static int
bs_posix2_version (void)
{
    long v =
#ifdef _POSIX2_VERSION
        _POSIX2_VERSION
#else
        200809L
#endif
        ;
    const char *s = getenv ("_POSIX2_VERSION");

    if (s && *s) {
        char *e = NULL;
        long i = strtol (s, &e, 10);
        if (e != s && *e == '\0')
            v = i;
    }
    if (v < INT_MIN)
        return INT_MIN;
    if (v > INT_MAX)
        return INT_MAX;
    return (int) v;
}

/* A traditional field count: leading blanks and '+' are accepted, '-' is
   not. A count that does not fit is "beyond every field". -1: no number. */
static int
bs_trad_count (const char **sp, unsigned long *out)
{
    const char *s = *sp;
    char *end = NULL;
    unsigned long v;

    while (isspace ((unsigned char) *s))
        s++;
    if (*s == '-')
        return -1;
    errno = 0;
    v = strtoul (s, &end, 10);
    if (end == s)
        return -1;
    if (errno == ERANGE)
        v = ULONG_MAX;
    *out = v;
    *sp = end;
    return 0;
}

static int
bs_trad_int (unsigned long n)
{
    return n > 2147483647UL ? 2147483647 : (int) n;
}

static int
bs_trad_int_plus (unsigned long n)
{
    if (n >= 2147483647UL)
        return 2147483647;
    return (int) n + 1;
}

/* +A.x [-B.y] stored as the -k fields GNU sort compares.
   y == 0 (omitted or written .0): end field is B, or field 1 when B is 0.
   y > 0: the exclusive end is B+1.y. Character offsets are 0-origin skips. */
static void
bs_trad_place (bs_keydef *key, unsigned long A, int have_dot, unsigned long x,
               int have_end, unsigned long B, int have_ydot, unsigned long y)
{
    unsigned long eword = B;
    unsigned long echar = have_ydot ? y : 0;

    key->field = bs_trad_int_plus (A);
    key->start_char = have_dot ? bs_trad_int_plus (x) : 0;
    key->traditional = 1;
    key->trad_a = bs_trad_int (A);
    key->trad_k1 = bs_trad_int_plus (A);
    key->trad_b = -1;
    key->trad_k2 = -1;
    if (!have_end) {
        key->end_field = 0;
        key->end_char = 0;
        return;
    }
    if (echar == 0 && eword != 0)
        eword--;
    key->end_field = bs_trad_int_plus (eword);
    key->end_char = bs_trad_int (echar);
    if (echar == 0)
        key->trad_b = key->trad_k2 = (B == 0) ? 1 : bs_trad_int (B);
    else
        key->trad_b = key->trad_k2 = bs_trad_int_plus (B);
}

static int
bs_trad_count_error (const char *why, const char *at)
{
    char *q = bos_quote (at ? at : "");
    const char *shown = q ? q : (at ? at : "");

    builtin_error ("%s: invalid count at start of %s", why, shown);
    free (q);
    return -1;
}

static int
bs_trad_stray (const char *spec)
{
    char *q = bos_quote (spec ? spec : "");
    const char *shown = q ? q : (spec ? spec : "");

    builtin_error ("stray character in field spec: invalid field specification %s", shown);
    free (q);
    return -1;
}

/* Parse +POS1, and -POS2 when MINUS is non-NULL. 1: key stored. 0: PLUS is
   not a valid +POS1 (the caller keeps it as a file name, and does not
   consume MINUS). -1: +POS1 was valid and -POS2 was not; a diagnostic was
   printed. Letters are the same set -k accepts. */
static int
bs_parse_obsolete_key (bs_keydef *key, const char *plus, const char *minus)
{
    const char *s, *rest;
    unsigned long A = 0, x = 0, B = 0, y = 0;
    int have_dot = 0, have_ydot = 0;

    memset (key, 0, sizeof *key);
    s = plus + 1;
    if (bs_trad_count (&s, &A) < 0)
        return 0;
    if (*s == '.') {
        s++;
        if (bs_trad_count (&s, &x) < 0)
            return 0;
        have_dot = 1;
    }
    if (bs_parse_letters (&s, key, 0) < 0 || *s)
        return 0;
    if (!minus) {
        bs_trad_place (key, A, have_dot, x, 0, 0, 0, 0);
        return 1;
    }
    s = minus + 1;
    rest = s;
    if (bs_trad_count (&s, &B) < 0)
        return bs_trad_count_error ("invalid number after '-'", rest);
    if (*s == '.') {
        rest = ++s;
        if (bs_trad_count (&s, &y) < 0)
            return bs_trad_count_error ("invalid number after '.'", rest);
        have_ydot = 1;
    }
    if (bs_parse_letters (&s, key, 1) < 0 || *s)
        return bs_trad_stray (minus);
    bs_trad_place (key, A, have_dot, x, 1, B, have_ydot, y);
    return 1;
}

/* GNU sort's inheritance, applied once the options are all read: a key with
   no ordering letter of its own takes every global one (-b -d -f -i -n -g
   -h -M -R -V -r); a key with any letter takes none, not even -r, which then
   only reverses the last-resort comparison. With no -k at all, the whole
   line is the one key. */
static void
bs_resolve_keys (bs_opts *o)
{
    if (o->nkeys == 0) {
        memset (bs_new_key (o), 0, sizeof o->keys[0]);
        o->nkeys = 1;
    }
    for (int i = 0; i < o->nkeys; i++) {
        bs_keydef *k = &o->keys[i];
        if (k->has_ordering)
            continue;
        k->skip_start_blanks = k->skip_end_blanks = o->bflag;
        k->dictionary_order = o->dflag;
        k->ignore_case = o->fflag;
        k->ignore_nonprinting = o->iflag;
        k->numeric = o->nflag;
        k->general_numeric = o->gflag;
        k->human_numeric = o->hflag;
        k->month = o->mflag;
        k->version = o->vflag;
        k->random = o->Rflag;
        k->reverse = o->rflag;
    }
}

/* GNU sort allows at most one of -g -h -M -n and one of -d -i -R -V per key
   (counted as one more ordering), and names the conflicting key's letters in
   its own order, leaving out -b and -r; -d wins over -i. */
static int
bs_check_ordering (const bs_opts *o)
{
    for (int i = 0; i < o->nkeys; i++) {
        const bs_keydef *k = &o->keys[i];
        int ignore = k->dictionary_order || k->ignore_nonprinting;
        if (k->numeric + k->general_numeric + k->human_numeric + k->month
            + (k->version | k->random | ignore) <= 1)
            continue;
        char opts[16], *p = opts;
        if (k->dictionary_order) *p++ = 'd';
        if (k->ignore_case) *p++ = 'f';
        if (k->general_numeric) *p++ = 'g';
        if (k->human_numeric) *p++ = 'h';
        if (k->ignore_nonprinting && !k->dictionary_order) *p++ = 'i';
        if (k->month) *p++ = 'M';
        if (k->numeric) *p++ = 'n';
        if (k->random) *p++ = 'R';
        if (k->version) *p++ = 'V';
        *p = '\0';
        builtin_error ("options '-%s' are incompatible", opts);
        return -1;
    }
    return 0;
}

/* --- input -------------------------------------------------------------
   Each file is read whole into one buffer and split into records in place.
   A record is a span of its buffer ending in the record delimiter; a final
   record that lacks one gets it appended (GNU sort does the same), which is
   why every buffer keeps a spare byte. Nothing is copied per line. */
typedef struct {
    bs_line *lines;
    size_t n, cap;
    char **bufs;            /* one per input, freed at the end */
    size_t nbufs, bufcap;
} bs_input;

/* Read F to end of file: 0 with the data, 1 on a read error (errno set,
   the data read so far is still returned), -1 out of memory. The buffer
   has at least one byte of room past LEN. */
static int
bs_read_stream (FILE *f, char **bufp, size_t *lenp)
{
    size_t cap = 65536, len = 0;
    struct stat st;
    char *buf;

    if (fstat (fileno (f), &st) == 0 && S_ISREG (st.st_mode) && st.st_size > 0
        && (uintmax_t) st.st_size < (size_t) -2)
        cap = (size_t) st.st_size + 2;
    buf = malloc (cap);
    if (!buf)
        return -1;
    for (;;) {
        size_t want = cap - len - 1, got;
        if (want == 0) {
            char *nb;
            if (cap > ((size_t) -1) / 2) {
                free (buf);
                return -1;
            }
            nb = realloc (buf, cap * 2);
            if (!nb) {
                free (buf);
                return -1;
            }
            buf = nb;
            cap *= 2;
            continue;
        }
        got = bos_fread (buf + len, 1, want, f);
        len += got;
        if (got < want) {
            *bufp = buf;
            *lenp = len;
            return ferror (f) || bos_program_is_dead () ? 1 : 0;
        }
    }
}

/* Take ownership of BUF (LEN bytes, room for one more) and split it. */
static int
bs_add_input (bs_input *in, char *buf, size_t len, int delim)
{
    char *p, *e;

    if (in->nbufs >= in->bufcap) {
        size_t ncap = in->bufcap ? in->bufcap * 2 : 8;
        char **nb = realloc (in->bufs, ncap * sizeof *nb);
        if (!nb) {
            free (buf);
            return -1;
        }
        in->bufs = nb;
        in->bufcap = ncap;
    }
    in->bufs[in->nbufs++] = buf;
    if (len == 0)
        return 0;
    if ((unsigned char) buf[len - 1] != (unsigned char) delim)
        buf[len++] = (char) delim;
    for (p = buf, e = buf + len; p < e; ) {
        char *q = memchr (p, delim, (size_t) (e - p));
        bs_line *ln;
        if (!q)
            q = e - 1;
        if (in->n >= in->cap) {
            size_t ncap = in->cap ? in->cap * 2 : 1024;
            bs_line *nl = realloc (in->lines, ncap * sizeof *nl);
            if (!nl)
                return -1;
            in->lines = nl;
            in->cap = ncap;
        }
        ln = &in->lines[in->n];
        ln->buf = p;
        ln->len = (size_t) (q + 1 - p);
        ln->index = in->n;
        ln->keys = NULL;
        in->n++;
        p = q + 1;
    }
    return 0;
}

/* Read one input into IN: 0, or 1 after reporting a read error (what was
   read is kept), or -1 after reporting exhausted memory. */
static int
bs_read_input (bs_input *in, FILE *f, const char *name, int delim)
{
    char *buf = NULL;
    size_t len = 0;
    int r = bs_read_stream (f, &buf, &len);

    if (r < 0) {
        builtin_error ("memory exhausted");
        return -1;
    }
    if (r > 0)
        bs_read_failed (name, errno);
    if (bs_add_input (in, buf, len, delim) < 0) {
        builtin_error ("memory exhausted");
        return -1;
    }
    return r;
}

static void
bs_free_input (bs_input *in)
{
    bos_free_list (in->bufs, in->nbufs);
    free (in->lines);
    in->lines = NULL;
    in->bufs = NULL;
    in->n = in->cap = in->nbufs = in->bufcap = 0;
}

/* --- keys --------------------------------------------------------------
   GNU sort's tables: a blank is what isblank() says plus newline (a record
   under -z may hold one); the decimal point is the locale's when it is a
   single byte, else '.'. A single-byte thousands separator counts in -n
   and -h. Use -1 when absent and -2 for a multibyte separator (--debug). */
static unsigned char bs_blank[256];
static int bs_decimal_point = '.';
static int bs_thousands = -1;

static void
bs_init_tables (void)
{
    struct lconv *lc = localeconv ();

    for (int c = 0; c < 256; c++)
        bs_blank[c] = (c == '\n') || isblank (c);
    bs_decimal_point = (lc && lc->decimal_point[0] && !lc->decimal_point[1])
                       ? (unsigned char) lc->decimal_point[0] : '.';
    bs_thousands = !lc || !lc->thousands_sep[0] ? -1
                   : lc->thousands_sep[1] ? -2 : (unsigned char) lc->thousands_sep[0];
}

#define BS_BLANK(c) (bs_blank[(unsigned char) (c)])
#define BS_ISDIGIT(c) ((unsigned char) ((c) - '0') <= 9)

/* Where a key starts in [line, lim): GNU sort's begfield. A field's leading
   blanks belong to it unless the key skips them; a start char counts from
   the field's start, after that skip. */
static const char *
bs_begfield (const char *line, const char *lim, const bs_opts *o, const bs_keydef *k)
{
    const char *ptr = line;
    int sword = k->field - 1;
    int schar = k->start_char > 0 ? k->start_char - 1 : 0;

    if (o->has_tsep) {
        while (ptr < lim && sword-- > 0) {
            while (ptr < lim && *ptr != o->tsep) ptr++;
            if (ptr < lim) ptr++;
        }
    } else {
        while (ptr < lim && sword-- > 0) {
            while (ptr < lim && BS_BLANK (*ptr)) ptr++;
            while (ptr < lim && !BS_BLANK (*ptr)) ptr++;
        }
    }
    if (k->skip_start_blanks)
        while (ptr < lim && BS_BLANK (*ptr)) ptr++;
    return (lim - ptr < schar) ? lim : ptr + schar;
}

/* Where a key ends: GNU sort's limfield. ",M" is the end of field M's text;
   ",M.C" is C chars into field M (after its blanks, if the key skips them). */
static const char *
bs_limfield (const char *line, const char *lim, const bs_opts *o, const bs_keydef *k)
{
    const char *ptr = line;
    int eword = k->end_field - 1;
    int echar = k->end_char;

    if (echar == 0)
        eword++;                    /* the whole of the end field */
    if (o->has_tsep) {
        while (ptr < lim && eword-- > 0) {
            while (ptr < lim && *ptr != o->tsep) ptr++;
            if (ptr < lim && (eword || echar)) ptr++;
        }
    } else {
        while (ptr < lim && eword-- > 0) {
            while (ptr < lim && BS_BLANK (*ptr)) ptr++;
            while (ptr < lim && !BS_BLANK (*ptr)) ptr++;
        }
    }
    if (echar != 0) {
        if (k->skip_end_blanks)
            while (ptr < lim && BS_BLANK (*ptr)) ptr++;
        ptr = (lim - ptr < echar) ? lim : ptr + echar;
    }
    return ptr;
}

/* The text of one key of a line, as a span [*sp, *sp + *lp) inside the
   line, which runs from LINE for LINE_LEN bytes (the record delimiter
   excluded). No copy, no length limit. */
static void
bs_key_span (const char *line, size_t line_len, const bs_opts *o, const bs_keydef *k, const char **sp, size_t *lp)
{
    const char *lim = line + line_len, *beg, *end;

    if (k->field <= 0) {
        beg = line;
        if (k->skip_start_blanks)
            while (beg < lim && BS_BLANK (*beg)) beg++;
    } else
        beg = bs_begfield (line, lim, o, k);
    end = k->end_field <= 0 ? lim : bs_limfield (line, lim, o, k);
    if (end < beg)
        end = beg;
    *sp = beg;
    *lp = (size_t) (end - beg);
}

/* Where the number at P, after its sign, ends for --debug and for the unit of
   -h: here a separator counts only alone between two digits. NULL without a
   digit. */
static const char *
bs_number_end (const char *p, const char *e)
{
    int digits = 0;

    while (p < e && (BS_ISDIGIT (*p)
                     || (digits && (unsigned char) *p == bs_thousands
                         && p + 1 < e && BS_ISDIGIT (p[1])))) {
        digits = 1;
        p++;
    }
    if (p < e && (unsigned char) *p == bs_decimal_point)
        while (++p < e && BS_ISDIGIT (*p))
            digits = 1;
    return digits ? p : NULL;
}

/* --- numeric keys, GNU sort's -n --------------------------------------
   GNU compares -n keys as strings of digits, never as machine numbers: skip
   leading blanks, an optional '-', leading zeros; then integer digits, one
   decimal point, fraction digits. Anything else (a '+', 'e', "0x", "inf",
   letters) ends the number, and a key with no digits at all is zero -- so
   "abc", "", "-", "+5" and "-0" all compare equal to "0". Precision is
   unbounded: 12345678901234567890 and ...891 are different. Each line's key
   is decomposed once here. A single-byte thousands separator is skipped
   anywhere before the decimal point. ILEN counts only the digits. */
static void
bs_numeric_parse (bs_keyval *k, const bs_keydef *kd)
{
    const char *p = k->s, *e = k->s + k->len;
    int neg = 0;
    int human = kd->human_numeric;

    while (p < e && BS_BLANK (*p))
        p++;
    if (p < e && *p == '-') {
        neg = 1;
        p++;
    }
    const char *digits = p;
    for (;; p++) {
        while (p < e && *p == '0')
            p++;
        if (p == e || (unsigned char) *p != bs_thousands)
            break;
    }
    k->ip = p;
    size_t between = 0;
    for (;; p++, between++) {
        while (p < e && BS_ISDIGIT (*p))
            p++;
        if (p == e || (unsigned char) *p != bs_thousands)
            break;
    }
    k->ilen = (size_t) (p - k->ip) - between;
    const char *suffix = p;
    k->fp = p;
    k->flen = 0;
    if (p < e && (unsigned char) *p == bs_decimal_point) {
        const char *f = ++p;
        while (p < e && BS_ISDIGIT (*p))
            p++;
        suffix = p;
        while (p > f && p[-1] == '0')
            p--;
        k->fp = f;
        k->flen = (size_t) (p - f);
    }
    k->sign = (k->ilen || k->flen) ? (neg ? -1 : 1) : 0;
    k->unit = 0;
    /* -f folds the suffix before the unit table, so "1e" is one exa.
       Without -f only "k" (not "e") is a lowercase unit. */
    if (human && k->sign && bs_thousands >= 0)
        suffix = bs_number_end (digits, e);
    if (human && k->sign && suffix && suffix < e && *suffix) {
        static const char units[] = "KMGTPEZYRQ";
        unsigned char ch = (unsigned char) *suffix;
        if (kd->ignore_case)
            ch = (unsigned char) toupper (ch);
        else if (ch == 'k')
            ch = 'K';
        const char *u = strchr (units, ch);
        if (u) k->unit = k->sign * (int) (u - units + 1);
    }
}

/* The next digit of a whole number at *P, which has one. */
static int
bs_next_digit (const char **p)
{
    while (!BS_ISDIGIT (**p))
        ++*p;
    return *(*p)++;
}

/* Whether nothing separates the whole digits of K: FP is where they end, or
   behind the decimal point after them. */
static int
bs_digits_only (const bs_keyval *k)
{
    size_t n = (size_t) (k->fp - k->ip);

    return n == k->ilen || (n == k->ilen + 1 && (unsigned char) k->fp[-1] == bs_decimal_point);
}

/* Compare the whole digits of two numbers that have as many. */
static int
bs_digits_cmp (const bs_keyval *a, const bs_keyval *b)
{
    const char *p = a->ip, *q = b->ip;

    if (bs_thousands < 0 || (bs_digits_only (a) && bs_digits_only (b)))
        return a->ilen ? memcmp (p, q, a->ilen) : 0;
    for (size_t n = a->ilen; n; n--) {
        int c = bs_next_digit (&p) - bs_next_digit (&q);
        if (c)
            return c;
    }
    return 0;
}

static int
bs_numeric_cmp (const bs_keyval *a, const bs_keyval *b)
{
    int c;

    if (a->sign != b->sign)
        return (a->sign < b->sign) ? -1 : 1;
    if (a->sign == 0)
        return 0;
    if (a->ilen != b->ilen)
        c = (a->ilen < b->ilen) ? -1 : 1;
    else if ((c = bs_digits_cmp (a, b)) == 0) {
        size_t m = a->flen < b->flen ? a->flen : b->flen;
        c = m ? memcmp (a->fp, b->fp, m) : 0;
        if (c == 0)
            c = (a->flen > b->flen) - (a->flen < b->flen);
    }
    c = (c > 0) - (c < 0);
    return a->sign < 0 ? -c : c;
}

/* --- text keys ----------------------------------------------------------- */
static int
bs_dictionary_byte (unsigned char ch)
{
    return isalnum (ch) || ch == ' ' || ch == '\t' || ch == '\n';
}

static int
bs_cmp_bytes (const char *a, size_t la, const char *b, size_t lb, int icase, int ignore_nonprint, int dictionary_order)
{
    size_t ia = 0, ib = 0;

    if (bs_coll) {
        /* GNU: the key, less the bytes -d and -i skip and folded by -f,
           compared with strcoll. */
        char sa[256], sb[256], *ca = sa, *cb = sb;
        size_t na = 0, nb = 0;
        int c;

        if (!icase && !ignore_nonprint && !dictionary_order)
            return tc_memcoll (a, la, b, lb);
        if ((la > sizeof sa && !(ca = malloc (la))) || (lb > sizeof sb && !(cb = malloc (lb)))) {
            if (ca != sa) free (ca);
            bs_no_copy ();
            return 0;
        }
        for (int side = 0; side < 2; side++) {
            const char *src = side ? b : a;
            size_t len = side ? lb : la, *n = side ? &nb : &na;
            char *dst = side ? cb : ca;
            for (size_t i = 0; i < len; i++) {
                unsigned char ch = (unsigned char) src[i];
                if ((ignore_nonprint && !isprint (ch)) || (dictionary_order && !bs_dictionary_byte (ch)))
                    continue;
                dst[(*n)++] = (char) (icase ? toupper (ch) : ch);
            }
        }
        c = tc_memcoll (ca, na, cb, nb);
        if (ca != sa) free (ca);
        if (cb != sb) free (cb);
        return c;
    }
    if (!icase && !ignore_nonprint && !dictionary_order) {
        size_t m = la < lb ? la : lb;
        int c = m ? memcmp (a, b, m) : 0;
        if (c)
            return c;
        return (la > lb) - (la < lb);
    }

    while (ia < la || ib < lb) {
        while (ignore_nonprint && ia < la && !isprint ((unsigned char) a[ia]))
            ia++;
        while (ignore_nonprint && ib < lb && !isprint ((unsigned char) b[ib]))
            ib++;
        while (dictionary_order && ia < la && !bs_dictionary_byte ((unsigned char) a[ia]))
            ia++;
        while (dictionary_order && ib < lb && !bs_dictionary_byte ((unsigned char) b[ib]))
            ib++;
        if (ia >= la || ib >= lb)
            break;
        int ca = (unsigned char) a[ia];
        int cb = (unsigned char) b[ib];
        if (icase) {
            /* GNU -f folds lower case to upper case, so bytes between 'Z'
               and 'a' ('[', '_', ...) sort after the letters. */
            ca = toupper (ca);
            cb = toupper (cb);
        }
        if (ca != cb)
            return ca - cb;
        ia++;
        ib++;
    }
    if (ia >= la && ib >= lb)
        return 0;
    if (ia >= la)
        return -1;
    return 1;
}

/* How a key compares, in GNU sort's precedence. */
enum { BS_TEXT, BS_NUMERIC, BS_GENERAL, BS_HUMAN, BS_MONTH, BS_RANDOM, BS_VERSION };

static int
bs_key_mode (const bs_keydef *k)
{
    if (k->numeric) return BS_NUMERIC;
    if (k->general_numeric) return BS_GENERAL;
    if (k->human_numeric) return BS_HUMAN;
    if (k->month) return BS_MONTH;
    if (k->random) return BS_RANDOM;
    if (k->version) return BS_VERSION;
    return BS_TEXT;
}

/* The digest where the locale has an order of its own: of each piece of the
   key, up to a NUL or its end, what strxfrm makes of it and a NUL. Keys that
   the locale does not tell apart then have the same digest. */
static void
bs_random_digest_locale (bs_keyval *kv, const bs_keydef *k)
{
    bos_md5 m = bs_random_state;
    char text[512], changed[4096], *t = text, *c = changed;
    size_t room = sizeof changed, n = 0;

    if (kv->len >= sizeof text && !(t = malloc (kv->len + 1))) {
        bs_no_copy ();
        memset (kv->digest, 0, sizeof kv->digest);
        return;
    }
    for (size_t i = 0; i < kv->len; i++) {
        unsigned char ch = (unsigned char) kv->s[i];
        if ((k->ignore_nonprinting && !isprint (ch))
            || (k->dictionary_order && !bs_dictionary_byte (ch)))
            continue;
        t[n++] = (char) (k->ignore_case ? toupper (ch) : ch);
    }
    t[n] = '\0';
    for (size_t at = 0; at < n; at += strlen (t + at) + 1) {
        size_t len = strxfrm_l (c, t + at, room, tc_locale);
        if (len >= room) {
            char *more = len < SIZE_MAX / 2 ? malloc (len + 1) : NULL;
            if (!more) {
                bs_no_copy ();
                break;
            }
            if (c != changed)
                free (c);
            c = more;
            room = len + 1;
            len = strxfrm_l (c, t + at, room, tc_locale);
        }
        bos_md5_add (&m, c, len + 1);
    }
    bos_md5_end (&m, kv->digest);
    if (c != changed)
        free (c);
    if (t != text)
        free (t);
}

/* The digest of a -R key: its text as compared (-d, -i and -f applied),
   and where the locale collates the NUL of the transformed string too. */
static void
bs_random_digest (bs_keyval *kv, const bs_keydef *k)
{
    if (bs_coll) {
        bs_random_digest_locale (kv, k);
        return;
    }
    bos_md5 m = bs_random_state;
    unsigned char buf[256];
    size_t n = 0, total = 0;
    int last = 0;

    for (size_t i = 0; i < kv->len; i++) {
        unsigned char c = (unsigned char) kv->s[i];
        if ((k->ignore_nonprinting && !isprint (c))
            || (k->dictionary_order && !bs_dictionary_byte (c)))
            continue;
        if (k->ignore_case)
            c = (unsigned char) toupper (c);
        if (n == sizeof buf) {
            bos_md5_add (&m, buf, n);
            n = 0;
        }
        buf[n++] = c;
        last = c;
        total++;
    }
    bos_md5_add (&m, buf, n);
    if (bs_random_collate && total && last)
        bos_md5_add (&m, "", 1);
    bos_md5_end (&m, kv->digest);
}

static const char *bs_key_cstr (const bs_keyval *kv, char *scratch, size_t sz, char **heap);

static void
bs_general_parse (bs_keyval *kv)
{
    char scratch[256], *heap, *end;
    const char *text = bs_key_cstr (kv, scratch, sizeof scratch, &heap);

    kv->number = strtold (text, &end);
    kv->sign = end == text ? 0 : !isnan (kv->number) ? 3 : signbit (kv->number) ? 1 : 2;
    free (heap);
}

/* Fill KV from the line BUF of LEN bytes (no delimiter) for key K. */
static void
bs_load_key (bs_keyval *kv, const char *buf, size_t len, const bs_opts *o, const bs_keydef *k)
{
    bs_key_span (buf, len, o, k, &kv->s, &kv->len);
    kv->ip = kv->fp = kv->s;
    kv->ilen = kv->flen = 0;
    kv->sign = 0;
    if (k->numeric || k->human_numeric)
        bs_numeric_parse (kv, k);
    else if (bs_key_mode (k) == BS_RANDOM)
        bs_random_digest (kv, k);
    else if (bs_key_mode (k) == BS_GENERAL)
        bs_general_parse (kv);
}

/* A 64-bit prefix of a key that orders like the key: unequal prefixes give
   the key order, equal ones say nothing. For -n: 2^63 for zero, above it
   for positive and below for negative by a code of the digit count (13
   bits), the first 14 digits, integer then fraction, right-padded with
   zeros, and one bit for a number with more digits; so two 14-digit-or-shorter
   numbers are ordered by the prefix alone, and equal if it is.
   For text: the first 8 compared bytes, big-endian, zero-padded. */
static uint64_t
bs_prefix (const bs_keyval *kv, const bs_keydef *k)
{
    int mode = bs_key_mode (k);

    if (mode == BS_NUMERIC) {
        uint64_t half = (uint64_t) 1 << 63, d = 0, code;
        size_t nd = 0, i;

        if (kv->sign == 0)
            return half;
        /* Once the length field fills, the leading digits cannot decide
           the order. Set the low bit so we compare the full numbers. */
        if (kv->ilen >= 8191)
            code = (UINT64_C (8191) << 50) | 1;
        else {
            if (bs_thousands >= 0 && !bs_digits_only (kv)) {
                const char *p = kv->ip;
                for (; nd < kv->ilen && nd < 14; nd++)
                    d = d * 10 + (uint64_t) (bs_next_digit (&p) - '0');
            } else
                for (; nd < kv->ilen && nd < 14; nd++)
                    d = d * 10 + (uint64_t) (kv->ip[nd] - '0');
            for (i = 0; i < kv->flen && nd < 14; i++, nd++)
                d = d * 10 + (uint64_t) (kv->fp[i] - '0');
            for (; nd < 14; nd++)
                d *= 10;
            code = ((uint64_t) kv->ilen << 50) | (d << 1) | (kv->ilen + kv->flen > 14);
        }
        return kv->sign > 0 ? half + code : half - code;
    }
    if (mode == BS_GENERAL) {
        /* The bits of a double order like its value, turned round below
           zero. Rounding to one keeps the order of the numbers. */
        double d = (double) kv->number + 0.0;
        uint64_t p, top = (uint64_t) 1 << 63;

        if (kv->sign != 3)
            return (uint64_t) kv->sign;
        memcpy (&p, &d, sizeof p);
        return p & top ? ~p : p | top;
    }
    if (mode == BS_RANDOM) {
        uint64_t p = 0;
        for (int i = 0; i < 8; i++)
            p = p << 8 | kv->digest[i];
        return p;
    }
    if (mode == BS_TEXT) {
        uint64_t p = 0;
        int nb = 0;

        if (bs_coll)
            return 0;     /* bytes say nothing of strcoll's order */

        for (size_t i = 0; i < kv->len && nb < 8; i++) {
            unsigned char c = (unsigned char) kv->s[i];
            if (k->ignore_nonprinting && !isprint (c))
                continue;
            if (k->dictionary_order && !bs_dictionary_byte (c))
                continue;
            if (k->ignore_case)
                c = (unsigned char) toupper (c);
            p = (p << 8) | c;
            nb++;
        }
        return nb ? p << (8 * (8 - nb)) : 0;
    }
    return 0;
}

/* Default lexicographic sort: one whole-line text key, no -k and no
   byte-skipping flags. The key is the record minus its delimiter, so a
   key block is the same bytes as last-resort memcmp. */
static int
bs_plain_text (const bs_opts *o)
{
    const bs_keydef *k;

    if (o->nkeys != 1)
        return 0;
    k = &o->keys[0];
    if (k->field > 0 || k->end_field > 0 || k->start_char || k->end_char)
        return 0;
    if (k->skip_start_blanks || k->skip_end_blanks)
        return 0;
    if (k->dictionary_order || k->ignore_case || k->ignore_nonprinting)
        return 0;
    if (k->numeric || k->general_numeric || k->human_numeric || k->month || k->version
        || k->random)
        return 0;
    return 1;
}

/* How many bytes all lines begin with alike, up to a limit: these say nothing
   of the order. */
static size_t
bs_common_start (const bs_line *lines, size_t n)
{
    size_t same = lines[0].len - 1 < 256 ? lines[0].len - 1 : 256;

    for (size_t i = 1; i < n && same; i++) {
        size_t k = 0, most = lines[i].len - 1 < same ? lines[i].len - 1 : same;
        while (k < most && lines[i].buf[k] == lines[0].buf[k])
            k++;
        same = k;
    }
    return same;
}

/* The low byte that bs_line_prefix gives a line that goes on behind it, or -1
   when the elements have other prefixes. Lines with an equal prefix and another
   low byte are equal. */
static int bs_goes_on = -1;
/* When a line has one key, for -n: the low bit of the prefix of a number that
   is all in it, or -1. */
static int bs_whole_number = -1;

/* For whole lines as bytes: the seven bytes behind the common start, big-endian
   and with zeros for those that are not there, and how many bytes the line has
   from there on, 8 for more than seven. */
static uint64_t
bs_line_prefix (const bs_line *ln, size_t start)
{
    const char *p = ln->buf + start;
    size_t left = ln->len - 1 - start;
    uint64_t pre = 0;

    if (left > 7)
        return ((uint64_t) bos_be32 (p) << 32 | (bos_be32 (p + 4) & 0xffffff00)) | 8;
    for (size_t i = 0; i < 7; i++)
        pre = pre << 8 | (i < left ? (unsigned char) p[i] : 0);
    return pre << 8 | left;
}

/* Compute the keys of every line -- one bs_keyval per key, in a single
   block -- and the array the sort permutes: the first key's prefix, turned
   round if that key has -r, beside a pointer to the line. The caller frees
   both. Default text sort stores only the prefix array. */
static int
bs_prepare_keys (bs_line *lines, size_t n, const bs_opts *o, bs_keyval **blockp, bs_elem **elemsp)
{
    size_t nslots = (size_t) o->nkeys;
    uint64_t turn = o->keys[0].reverse ? UINT64_MAX : 0;
    bs_keyval *blk = NULL;
    bs_elem *el = NULL;

    *blockp = NULL;
    *elemsp = NULL;
    if (n == 0)
        return 0;
    el = malloc (n * sizeof *el);
    if (!el)
        return -1;
    bs_goes_on = bs_whole_number = -1;
    if (bs_plain_text (o)) {
        size_t start = bs_coll ? 0 : bs_common_start (lines, n);
        if (!bs_coll)
            bs_goes_on = (8 ^ turn) & 0xff;
        for (size_t i = 0; i < n; i++) {
            lines[i].keys = NULL;
            el[i].pre = bs_coll ? 0 : bs_line_prefix (&lines[i], start) ^ turn;
            el[i].ln = &lines[i];
        }
        *elemsp = el;
        return 0;
    }
    if (n > ((size_t) -1) / sizeof *blk / nslots) {
        free (el);
        return -1;
    }
    blk = malloc (n * nslots * sizeof *blk);
    if (!blk) {
        free (el);
        return -1;
    }
    bs_init_tables ();
    if (nslots == 1 && bs_key_mode (&o->keys[0]) == BS_NUMERIC)
        bs_whole_number = turn & 1;
    for (size_t i = 0; i < n; i++) {
        bs_keyval *kv = blk + i * nslots;
        /* Every stored record ends with the delimiter; keys exclude it. */
        size_t llen = lines[i].len ? lines[i].len - 1 : 0;

        lines[i].keys = kv;
        for (size_t s = 0; s < nslots; s++)
            bs_load_key (&kv[s], lines[i].buf, llen, o, &o->keys[s]);
        el[i].pre = bs_prefix (&kv[0], &o->keys[0]) ^ turn;
        el[i].ln = &lines[i];
    }
    *blockp = blk;
    *elemsp = el;
    return 0;
}

/* -M and -g look at NUL-terminated text: a copy of the key, on the stack when
   it fits, on the heap otherwise (*heap, for the caller to free). */
static const char *
bs_key_cstr (const bs_keyval *k, char *scratch, size_t sz, char **heap)
{
    char *d = scratch;

    *heap = NULL;
    if (k->len >= sz) {
        d = malloc (k->len + 1);
        if (!d) {
            bs_no_copy ();
            scratch[0] = '\0';
            return scratch;
        }
        *heap = d;
    }
    memcpy (d, k->s, k->len);
    d[k->len] = '\0';
    return d;
}

/* A -V key, *LEN bytes of any value: in the line, or a copy with -f/-d/-i
   applied, in SCRATCH or *HEAP. The last-resort compare stays on the original
   bytes, so equal folded keys still order by case. */
static const char *
bs_version_text (const bs_keyval *kv, const bs_keydef *k, char *scratch, size_t sz, char **heap, size_t *len)
{
    size_t n = 0, j = 0;
    char *d;

    *heap = NULL;
    *len = kv->len;
    if (!k->ignore_case && !k->ignore_nonprinting && !k->dictionary_order)
        return kv->s;
    for (size_t i = 0; i < kv->len; i++) {
        unsigned char c = (unsigned char) kv->s[i];
        if (k->ignore_nonprinting && !isprint (c))
            continue;
        if (k->dictionary_order && !bs_dictionary_byte (c))
            continue;
        n++;
    }
    *len = n;
    if (n > sz) {
        d = malloc (n);
        if (!d) {
            bs_no_copy ();
            *len = 0;
            return scratch;
        }
        *heap = d;
    } else
        d = scratch;
    for (size_t i = 0; i < kv->len; i++) {
        unsigned char c = (unsigned char) kv->s[i];
        if (k->ignore_nonprinting && !isprint (c))
            continue;
        if (k->dictionary_order && !bs_dictionary_byte (c))
            continue;
        if (k->ignore_case)
            c = (unsigned char) toupper (c);
        d[j++] = (char) c;
    }
    return d;
}

static int
bs_compare_key (const bs_keyval *a, const bs_keyval *b, const bs_keydef *k)
{
    int mode = bs_key_mode (k);
    char sa[256], sb[256], *ha, *hb;
    const char *ax, *bx;
    int cmp;

    if (mode == BS_HUMAN && a->unit != b->unit)
        return a->unit - b->unit;
    if (mode == BS_NUMERIC || mode == BS_HUMAN)
        return bs_numeric_cmp (a, b);
    if (mode == BS_GENERAL)
        return bs_general_cmp (a, b);
    /* Keys with one digest are equal: the locale may not tell them apart. */
    if (mode == BS_RANDOM)
        return memcmp (a->digest, b->digest, sizeof a->digest);
    if (mode == BS_TEXT)
        return bs_cmp_bytes (a->s, a->len, b->s, b->len,
                             k->ignore_case, k->ignore_nonprinting, k->dictionary_order);
    if (mode == BS_VERSION) {
        size_t na, nb;
        ax = bs_version_text (a, k, sa, sizeof sa, &ha, &na);
        bx = bs_version_text (b, k, sb, sizeof sb, &hb, &nb);
        cmp = bs_version_cmp (ax, na, bx, nb);
        free (ha);
        free (hb);
        return cmp;
    }
    ax = bs_key_cstr (a, sa, sizeof sa, &ha);
    bx = bs_key_cstr (b, sb, sizeof sb, &hb);
    cmp = bs_month_value (ax) - bs_month_value (bx);
    free (ha);
    free (hb);
    return cmp;
}

static int bs_last_resort (const bs_line *la, const bs_line *lb, const bs_opts *o);

/* The keys, in order, each with its own -r. What -u calls equal is 0 here.
   A NULL key list is the default whole-line text path: same as last resort. */
static int
bs_compare_keys (const bs_line *la, const bs_line *lb, const bs_opts *o)
{
    if (!la->keys || !lb->keys)
        return bs_last_resort (la, lb, o);
    for (int i = 0; i < o->nkeys; i++) {
        int cmp = bs_compare_key (&la->keys[i], &lb->keys[i], &o->keys[i]);
        if (cmp)
            return o->keys[i].reverse ? -cmp : cmp;
    }
    return 0;
}

static int
bs_index_order (const bs_line *la, const bs_line *lb)
{
    return (la->index > lb->index) - (la->index < lb->index);
}

/* GNU's last resort when the keys are equal: the whole records bytewise,
   delimiter excluded, subject to the global -r. */
static int
bs_last_resort (const bs_line *la, const bs_line *lb, const bs_opts *o)
{
    size_t na = la->len ? la->len - 1 : 0, nb = lb->len ? lb->len - 1 : 0;
    size_t m = na < nb ? na : nb;
    int c = bs_coll ? tc_memcoll (la->buf, na, lb->buf, nb) : m ? memcmp (la->buf, lb->buf, m) : 0;

    if (c == 0 && !bs_coll)
        c = (na > nb) - (na < nb);
    c = (c > 0) - (c < 0);
    return o->rflag ? -c : c;
}

/* The whole order: keys; then, for -s and -u, input order (GNU sort skips
   the last resort under -u too, so the line -u keeps of an equal-key run is
   the first one read); else the last resort. */
static int
bs_full_compare (const bs_line *la, const bs_line *lb, const bs_opts *o)
{
    int cmp = bs_compare_keys (la, lb, o);

    if (cmp)
        return cmp;
    if (o->sflag || o->uflag)
        return bs_index_order (la, lb);
    return bs_last_resort (la, lb, o);
}

static int
bs_compare (const void *va, const void *vb)
{
    const bs_elem *ea = (const bs_elem *) va;
    const bs_elem *eb = (const bs_elem *) vb;
    const bs_opts *o = bs_cmp_opts;

    /* The prefixes are order-preserving: unequal ones settle the first key
       without touching the lines. */
    if (ea->pre != eb->pre)
        return ea->pre < eb->pre ? -1 : 1;
    if (bs_goes_on >= 0 && (int) (ea->pre & 0xff) != bs_goes_on)
        return 0;
    if ((int) (ea->pre & 1) == bs_whole_number && (o->sflag || o->uflag))
        return 0;
    if (bs_goes_on >= 0 || (int) (ea->pre & 1) == bs_whole_number || !ea->ln->keys)
        return bs_last_resort (ea->ln, eb->ln, o);
    return bs_full_compare (ea->ln, eb->ln, o);
}

/* For a sort that is not stable. */
static int
bs_compare_all (const void *va, const void *vb)
{
    int cmp = bs_compare (va, vb);
    return cmp ? cmp : bs_index_order (((const bs_elem *) va)->ln, ((const bs_elem *) vb)->ln);
}

/* Put together the sorted parts [0, MID) and [MID, N) of ITEMS; SCRATCH takes
   the first one. Most comparisons end with the prefixes, here in the loop, and
   the element is chosen without a jump, which nobody could predict. */
static void
bs_merge (bs_elem *items, bs_elem *scratch, size_t mid, size_t n)
{
    const bs_elem *a = scratch, *a_end = scratch + mid, *b = items + mid, *b_end = items + n;

    if (bs_compare (b - 1, b) <= 0)
        return;
    memcpy (scratch, items, mid * sizeof *items);
    while (a < a_end && b < b_end) {
        int later = a->pre != b->pre ? a->pre > b->pre : bs_compare (a, b) > 0;
        const bs_elem *next = later ? b : a;
        *items++ = *next;
        b += later;
        a += !later;
    }
    memcpy (items, a, (size_t) (a_end - a) * sizeof *items);
}

/* A stable sort. SCRATCH has room for half of the N elements. */
static void
bs_merge_sort (bs_elem *items, bs_elem *scratch, size_t n)
{
    if (n > 8) {
        size_t mid = n / 2;
        bs_merge_sort (items, scratch, mid);
        bs_merge_sort (items + mid, scratch, n - mid);
        bs_merge (items, scratch, mid, n);
        return;
    }
    for (size_t i = 1; i < n; i++) {
        bs_elem e = items[i];
        size_t j = i;
        for (; j > 0 && bs_compare (&items[j - 1], &e) > 0; j--)
            items[j] = items[j - 1];
        items[j] = e;
    }
}

/* One part of the sort: COUNT elements, room for half of them and how many
   threads may sort them. */
typedef struct {
    bs_elem *items, *scratch;
    size_t count;
    unsigned long workers;
} bs_sort_job;

static void *
bs_sort_partition (void *arg)
{
    bs_sort_job *job = arg;
    size_t n = job->count;
    if (job->workers > 1 && n >= 8192) {
        /* As many elements for each thread. The two sides together need no
           more room than the merge of them. */
        unsigned long half = job->workers / 2;
        size_t mid = n / job->workers * half;
        bs_sort_job left = { job->items, job->scratch, mid, half };
        bs_sort_job right = { job->items + mid, job->scratch + mid / 2,
                              n - mid, job->workers - half };
        pthread_t thread;
        sigset_t all, old;
        int wrong;
        /* The shell's signal handlers are for its own thread, which goes on
           taking signals. They only take note: no handler leaves the sort. */
        sigfillset (&all);
        wrong = pthread_sigmask (SIG_BLOCK, &all, &old);
        if (!wrong) {
            wrong = pthread_create (&thread, NULL, bs_sort_partition, &left);
            pthread_sigmask (SIG_SETMASK, &old, NULL);
        }
        if (!wrong) {
            bs_sort_partition (&right);
            pthread_join (thread, NULL);
            bs_merge (job->items, job->scratch, mid, n);
            return NULL;
        }
    }
    bs_merge_sort (job->items, job->scratch, n);
    return NULL;
}

/* How many threads sort when up to ASKED are wanted, 0 for the default:
   $OMP_NUM_THREADS or one for each processor this process may use, and no more
   than 8. More threads than processors would not help. */
static unsigned long
bs_sort_workers (unsigned long asked)
{
    cpu_set_t set;
    long cpus = sched_getaffinity (0, sizeof set, &set) == 0 ? CPU_COUNT (&set) : sysconf (_SC_NPROCESSORS_ONLN);

    if (!asked) {
        const char *omp = getenv ("OMP_NUM_THREADS");
        asked = omp ? strtoul (omp, NULL, 10) : 0;
        if (!asked || asked > 8)
            asked = 8;
    }
    if (cpus < 1)
        return 1;
    return asked > (unsigned long) cpus ? (unsigned long) cpus : asked;
}

static void
bs_sort_elements (bs_elem *items, size_t n, unsigned long workers)
{
    bs_elem *scratch = malloc ((n / 2 + 1) * sizeof *items);
    if (scratch) {
        bs_sort_job job = { items, scratch, n, n >= 8192 ? bs_sort_workers (workers) : 1 };
        bs_sort_partition (&job);
    } else
        qsort (items, n, sizeof *items, bs_compare_all);
    free (scratch);
}

/* Finish every comparison, including -u, before -o can truncate an input.
   Compact pointers only. The original lines still own all their storage. */
static size_t
bs_order_elements (bs_elem *items, size_t n, const bs_opts *o, unsigned long workers)
{
    if (n < 2)
        return n;
    bs_sort_elements (items, n, workers);
    if (!o->uflag || bs_order_lost ())
        return n;
    size_t kept = 1;
    for (size_t i = 1; i < n; i++) {
        if (items[kept - 1].pre == items[i].pre) {
            int equal = bs_compare_keys (items[kept - 1].ln, items[i].ln, o) == 0;
            if (bs_order_lost ())
                return 0;
            if (equal)
                continue;
        }
        if (kept != i)
            items[kept] = items[i];
        kept++;
    }
    return kept;
}

/* --- output: one buffer rather than a stdio call per line ----------------- */
typedef struct {
    FILE *f;
    size_t n;
    char buf[32768];
} bs_out;

/* Bytes of the final output so far. Debian's sort hands them to the system in
   blocks of BS_OUT_BLOCK, and an error in the only block is one of fflush. */
#define BS_OUT_BLOCK 4096
static size_t bs_out_total;

static void
bs_out_flush (bs_out *ob)
{
    if (ob->n)
        fwrite (ob->buf, 1, ob->n, ob->f);
    bs_out_total += ob->n;
    ob->n = 0;
}

static void
bs_out_write (bs_out *ob, const char *p, size_t len)
{
    if (len > sizeof ob->buf - ob->n) {
        bs_out_flush (ob);
        if (len >= sizeof ob->buf) {
            fwrite (p, 1, len, ob->f);
            bs_out_total += len;
            return;
        }
    }
    memcpy (ob->buf + ob->n, p, len);
    ob->n += len;
}

/* --- --debug: GNU sort's annotations ------------------------------------
   Each output line is written with tabs shown as '>' and its delimiter as a
   newline, then one underline per key and one for the last-resort whole
   line (none under -s or -u), from GNU's debug_key rules: a numeric or
   month key is narrowed to the number or month name it parses, after
   leading blanks; an empty one is "^ no match for key". Widths count
   display columns, plus one per tab. Comparisons here are always bytewise,
   so the first warning is "simple byte comparison" except under C.UTF-8,
   whose code point order is the same. */
static int bs_debug;
static int bs_debug_nokeys;     /* GNU keylist empty: no -k, no global option */

static size_t
bs_debug_width (const char *s, const char *lim)
{
    size_t width = 0;
    for (const char *t = s; t < lim; t++)
        width += *t == '\t';
    if (MB_CUR_MAX == 1) {
        for (; s < lim; s++) {
            unsigned char c = (unsigned char) *s;
            if (isprint (c) || !iscntrl (c))
                width++;
        }
        return width;
    }
    mbstate_t st;
    memset (&st, 0, sizeof st);
    while (s < lim) {
        wchar_t wc;
        size_t n = mbrtowc (&wc, s, (size_t) (lim - s), &st);
        if (n == (size_t) -2) { width++; break; }
        if (n == (size_t) -1) { memset (&st, 0, sizeof st); width++; s++; continue; }
        if (n == 0) n = 1;
        int w = wcwidth (wc);
        if (w >= 0) width += (size_t) w;
        else if (!iswcntrl (wc)) width++;
        s += n;
    }
    return width;
}

static void
bs_debug_mark (bs_out *ob, size_t offset, size_t width)
{
    while (offset--)
        bs_out_write (ob, " ", 1);
    if (!width) {
        bs_out_write (ob, "^ no match for key\n", 19);
        return;
    }
    while (width--)
        bs_out_write (ob, "_", 1);
    bs_out_write (ob, "\n", 1);
}

/* GNU: -kN.1 and -kN with N = 1 start at the line, not a field. */
static int
bs_debug_sword_none (const bs_keydef *k)
{
    return k->field <= 0 || (k->field == 1 && k->start_char <= 1);
}

static void
bs_debug_key (bs_out *ob, const bs_line *ln, const bs_opts *o, const bs_keydef *k)
{
    const char *text = ln->buf;
    const char *end = ln->buf + (ln->len ? ln->len - 1 : 0);
    const char *beg = text, *lim = end;

    if (k) {
        if (k->field > 0)
            beg = bs_begfield (text, end, o, k);
        if (k->end_field > 0) {
            lim = bs_limfield (text, end, o, k);
            if (lim < beg)
                lim = beg;
        }
        int numeric = k->numeric || k->general_numeric || k->human_numeric;
        if ((k->skip_start_blanks && bs_debug_sword_none (k)) || k->month || numeric) {
            while (beg < lim && BS_BLANK (*beg))
                beg++;
            const char *tight = beg;
            if (k->month) {
                if (lim - beg >= 3) {
                    char name[4] = { beg[0], beg[1], beg[2], 0 };
                    if (bs_month_value (name))
                        tight = beg + 3;
                }
            } else if (k->general_numeric) {
                size_t n = (size_t) (lim - beg);
                char *copy = malloc (n + 1), *stop = NULL;
                if (copy) {
                    memcpy (copy, beg, n);
                    copy[n] = '\0';
                    (void) strtold (copy, &stop);
                    tight = beg + (stop - copy);
                    free (copy);
                }
            } else if (numeric) {
                const char *q = bs_number_end (beg + (beg < lim && *beg == '-'), lim);
                if (q)
                    tight = q + (k->human_numeric && q < lim && strchr ("KMGTPEZYRQk", *q)
                                 && *q);
            } else
                tight = lim;
            lim = tight;
        }
    }
    bs_debug_mark (ob, bs_debug_width (text, beg), bs_debug_width (beg, lim));
}

/* Write one output record; under --debug, annotated. */
static void
bs_write_line (bs_out *ob, const bs_line *ln, const bs_opts *o)
{
    if (!bs_debug) {
        bs_out_write (ob, ln->buf, ln->len);
        return;
    }
    for (size_t i = 0; i < ln->len; i++) {
        char c = ln->buf[i];
        if (c == '\t') c = '>';
        else if (i + 1 == ln->len) c = '\n';
        bs_out_write (ob, &c, 1);
    }
    if (bs_debug_nokeys) {
        bs_debug_key (ob, ln, o, NULL);
        return;
    }
    for (int i = 0; i < o->nkeys; i++)
        bs_debug_key (ob, ln, o, &o->keys[i]);
    if (!(o->uflag || o->sflag))
        bs_debug_key (ob, ln, o, NULL);
}

static void
bs_debug_say (const char *fmt, ...)
{
    va_list ap;
    va_start (ap, fmt);
    fputs ("sort: ", stderr);
    vfprintf (stderr, fmt, ap);
    fputc ('\n', stderr);
    va_end (ap);
}

/* GNU's key_warnings, for the keys bash-os supports. USER_KEYS is
   the key count. */
static void
bs_debug_warnings (const bs_opts *o, int user_keys)
{
    const char *lq = MB_CUR_MAX > 1 ? "\xe2\x80\x98" : "'";
    const char *rq = MB_CUR_MAX > 1 ? "\xe2\x80\x99" : "'";
    int gkey_only = user_keys == 0 && !bs_debug_nokeys;
    int g_ignore = o->dflag ? 'd' : o->iflag ? 'i' : 0;
    int u_ignore = g_ignore, u_translate = o->fflag;
    int u_sblanks = o->bflag, u_eblanks = o->bflag, u_month = o->mflag;
    int u_numeric = o->nflag, u_general = o->gflag, u_human = o->hflag;
    int u_random = o->Rflag, u_version = o->vflag, u_reverse = o->rflag;
    int basic = 0, general = 0, basic_span = 0, general_span = 0;

    /* GNU names any collating locale but C/POSIX. bash-os compares
       bytes in C.UTF-8 and with strcoll in en_US.UTF-8. */
    bs_init_tables ();
    int works = bs_locale_works ();
    if (!works)
        bs_debug_say ("failed to set locale");
    /* Last, as the shell's getenv may free what the call before returned. */
    const char *coll = works ? bs_collate_name () : NULL;
    if (coll && (bs_coll || !strcasecmp (coll, "C.UTF-8") || !strcasecmp (coll, "C.utf8")))
        bs_debug_say ("text ordering performed using %s%s%s sorting rules", lq, coll, rq);
    else
        bs_debug_say ("text ordering performed using simple byte comparison");
    for (int i = 0; !bs_debug_nokeys && i < o->nkeys; i++) {
        const bs_keydef *k = &o->keys[i];
        int numeric = k->numeric || k->general_numeric || k->human_numeric;
        long sword = bs_debug_sword_none (k) ? -1 : k->field - 1;
        long schar = k->start_char > 0 ? k->start_char - 1 : 0;
        long eword = k->end_field > 0 ? k->end_field - 1 : -1;
        int keynum = i + 1;

        if (numeric) {
            if (k->general_numeric) general = 1;
            else basic = 1;
        }
        if (k->traditional) {
            char obuf[48], nbuf[48];
            if (k->trad_b >= 0)
                snprintf (obuf, sizeof obuf, "+%d -%d", k->trad_a, k->trad_b);
            else
                snprintf (obuf, sizeof obuf, "+%d", k->trad_a);
            if (k->trad_k2 >= 0)
                snprintf (nbuf, sizeof nbuf, "-k %d,%d", k->trad_k1, k->trad_k2);
            else
                snprintf (nbuf, sizeof nbuf, "-k %d", k->trad_k1);
            bs_debug_say ("obsolescent key %s%s%s used; consider %s%s%s instead",
                          lq, obuf, rq, lq, nbuf, rq);
        }
        int zero_width = sword >= 0 && eword >= 0 && eword < sword;
        if (zero_width)
            bs_debug_say ("key %d has zero width and will be ignored", keynum);
        int implicit_skip = numeric || k->month;
        int line_offset = eword == 0 && k->end_char != 0;
        if (!zero_width && !gkey_only && !o->has_tsep && !line_offset
            && ((!k->skip_start_blanks && !implicit_skip)
                || (!k->skip_start_blanks && schar)
                || (!k->skip_end_blanks && k->end_char)))
            bs_debug_say ("leading blanks are significant in key %d; "
                          "consider also specifying 'b'", keynum);
        if (!gkey_only && numeric) {
            long s1 = sword + 1, e1 = eword + 1;
            if (!s1) s1++;
            if (!e1 || s1 < e1) {
                bs_debug_say ("key %d is numeric and spans multiple fields", keynum);
                if (k->general_numeric) general_span = 1;
                else basic_span = 1;
            }
        }
        int k_ignore = k->dictionary_order ? 'd' : k->ignore_nonprinting ? 'i' : 0;
        if (u_ignore && u_ignore == k_ignore) u_ignore = 0;
        if (u_translate && k->ignore_case) u_translate = 0;
        u_sblanks &= !k->skip_start_blanks;
        u_eblanks &= !k->skip_end_blanks;
        u_month &= !k->month;
        u_numeric &= !k->numeric;
        u_general &= !k->general_numeric;
        u_human &= !k->human_numeric;
        u_random &= !k->random;
        u_version &= !k->version;
        u_reverse &= !k->reverse;
    }
    int number_warned = 0;
    if (basic_span || general_span) {
        if (o->has_tsep && (unsigned char) o->tsep == bs_decimal_point) {
            bs_debug_say ("field separator %s%c%s is treated as a decimal point in numbers",
                          lq, o->tsep, rq);
            number_warned = 1;
        } else if (basic_span && o->has_tsep && (unsigned char) o->tsep == bs_thousands) {
            bs_debug_say ("field separator %s%c%s is treated as a group separator in numbers",
                          lq, o->tsep, rq);
            number_warned = 1;
        } else if (o->has_tsep && o->tsep == '-')
            bs_debug_say ("field separator %s-%s is treated as a minus sign in numbers", lq, rq);
        else if (general_span && o->has_tsep && o->tsep == '+')
            bs_debug_say ("field separator %s+%s is treated as a plus sign in numbers", lq, rq);
    }
    if ((basic || general) && !number_warned)
        bs_debug_say ("numbers use %s%c%s as a decimal point in this locale",
                      lq, bs_decimal_point, rq);
    if (basic && bs_thousands == -2)
        bs_debug_say ("the multi-byte number group separator in this locale is not supported");
    int keys_listed = !bs_debug_nokeys;
    int u_default = !(u_ignore || u_translate || u_sblanks || u_eblanks || u_numeric
                      || u_general || u_human || u_month || u_version || u_random);
    int unique_or_stable = o->uflag || o->sflag;
    if (!u_default || (u_reverse && unique_or_stable && keys_listed)) {
        char opts[16], *q = opts;
        if (u_sblanks || u_eblanks) *q++ = 'b';
        if (u_ignore == 'd') *q++ = 'd';
        if (u_translate) *q++ = 'f';
        if (u_general) *q++ = 'g';
        if (u_human) *q++ = 'h';
        if (u_ignore == 'i') *q++ = 'i';
        if (u_month) *q++ = 'M';
        if (u_numeric) *q++ = 'n';
        if (u_random) *q++ = 'R';
        if (u_reverse && unique_or_stable) *q++ = 'r';
        if (u_version) *q++ = 'V';
        *q = '\0';
        bs_debug_say (q - opts > 1 ? "options '-%s' are ignored" : "option '-%s' is ignored",
                      opts);
    }
    if (u_reverse && !unique_or_stable && keys_listed)
        bs_debug_say ("option '-r' only applies to last-resort comparison");
}

/* The lines lie anywhere in memory, so ask for those that come next: first for
   where they are, then for the text. */
static void
bs_emit_lines (bs_out *ob, const bs_elem *elems, size_t n, const bs_opts *o)
{
    for (size_t i = 0; i < n; i++) {
        const bs_line *ln = elems[i].ln;
        if (n - i > 16) {
            __builtin_prefetch (elems[i + 16].ln);
            __builtin_prefetch (elems[i + 8].ln->buf);
        }
        bs_write_line (ob, ln, o);
    }
}

/* A merge with -o has already read all inputs. Reuse the pointer array
   to record its result before opening the output file. */
static size_t
bs_merge_elements (bs_elem *items, bs_line *lines, bs_run *runs, size_t nruns, const bs_opts *o)
{
    bs_line *last = NULL;
    size_t kept = 0;

    while (!bs_order_lost () && !bos_program_is_dead ()) {
        size_t best = (size_t) -1;
        for (size_t r = 0; r < nruns; r++) {
            if (runs[r].pos >= runs[r].end)
                continue;
            if (best == (size_t) -1
                || bs_full_compare (&lines[runs[r].pos], &lines[runs[best].pos], o) < 0)
                best = r;
        }
        if (best == (size_t) -1)
            break;
        bs_line *cur = &lines[runs[best].pos++];
        if (o->uflag && last && bs_compare_keys (last, cur, o) == 0)
            continue;
        items[kept++].ln = cur;
        last = cur;
    }
    return kept;
}


/* --- external sort: -S SIZE, -T DIR, and inputs larger than memory -------
   GNU sort bounds its main buffer by -S or by the process limits and spills
   sorted runs to temporary files, merging them at the end. Here, when the
   estimated in-memory size of the input exceeds that budget, the input is
   read in blocks; each block is sorted with the ordinary code and written as
   a run to an unlinked temporary file; the runs are then merged as streams.
   Inputs that fit keep the in-memory path. */

typedef struct {
    FILE **f;               /* sorted runs, oldest input first */
    unsigned char *level;   /* how many merges each run has been through */
    size_t n, cap;
} bs_runs;

typedef struct {
    const char *tmpdir;     /* -T, else $TMPDIR, else /tmp */
    size_t limit;           /* estimated bytes the in-memory phase may use */
    int explicit_size;      /* -S was given */
    int delim;              /* record delimiter */
    const char *compress;   /* --compress-program, or NULL */
} bs_ext;

/* Bytes of bookkeeping per record beyond its text. */
static size_t
bs_ext_record_overhead (const bs_opts *o)
{
    /* The merge takes half an element more. */
    return sizeof (bs_line) + sizeof (bs_elem) + sizeof (bs_elem) / 2 + (size_t) o->nkeys * sizeof (bs_keyval);
}

/* GNU's SIZE: a number with an optional suffix b (bytes), K M G T P E Z Y R
   Q (powers of 1024; K is the default), or % of physical memory. OPTION
   names the option in diagnostics. */
static int
bs_parse_buffer_size (const char *option, const char *arg, size_t *out)
{
    uintmax_t v;
    int r = bos_sized_number (arg, 10, "kKmMgGtTPEZYRQ", &v);
    size_t len = strlen (arg);
    char last = len ? arg[len - 1] : '\0';
    int digits = len > 1 && isdigit ((unsigned char) arg[len - 2]);
    if (r == BOS_SIZED_SUFFIX && digits && last == '%') {
        long pages = sysconf (_SC_PHYS_PAGES), psz = sysconf (_SC_PAGESIZE);
        uintmax_t phys = (pages > 0 && psz > 0) ? (uintmax_t) pages * (uintmax_t) psz : 0;
        *out = v && phys / 100 > SIZE_MAX / v ? SIZE_MAX : (size_t) (phys / 100 * v);
        return 0;
    }
    if (r == BOS_SIZED_SUFFIX && digits && last == 'b')
        r = v == UINTMAX_MAX ? BOS_SIZED_LARGE : 0;
    else if (r != BOS_SIZED_INVALID && last == 'B')
        r = BOS_SIZED_SUFFIX;
    else if (!r && isdigit ((unsigned char) last) && __builtin_mul_overflow (v, 1024, &v))
        r = BOS_SIZED_LARGE;
    if (r || v > SIZE_MAX)
        return bos_sized_error (r ? r : BOS_SIZED_LARGE, option, arg);
    *out = (size_t) v;
    return 0;
}

/* Output goes to one file only. */
static int
bs_set_output (const char **output, const char *name)
{
    if (*output && strcmp (*output, name)) {
        builtin_error ("multiple output files specified");
        return -1;
    }
    *output = name;
    return 0;
}

/* Default budget: a third of the tightest address-space/data limit (the
   shell itself and the sort's temporary arrays need the rest), and at most
   half of physical memory. */
static size_t
bs_default_limit (void)
{
    uintmax_t lim = UINTMAX_MAX;
    struct rlimit rl;
    if (getrlimit (RLIMIT_AS, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY)
        lim = (uintmax_t) rl.rlim_cur / 3;
    if (getrlimit (RLIMIT_DATA, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY
        && (uintmax_t) rl.rlim_cur / 3 < lim)
        lim = (uintmax_t) rl.rlim_cur / 3;
    long pages = sysconf (_SC_PHYS_PAGES), psz = sysconf (_SC_PAGESIZE);
    if (pages > 0 && psz > 0 && (uintmax_t) pages * (uintmax_t) psz / 2 < lim)
        lim = (uintmax_t) pages * (uintmax_t) psz / 2;
    return lim > SIZE_MAX ? SIZE_MAX : (size_t) lim;
}

static FILE *
bs_ext_tempfile (const bs_ext *x)
{
    size_t n = strlen (x->tmpdir) + sizeof "/sortXXXXXX";
    char *path = malloc (n);
    if (!path) {
        builtin_error ("memory exhausted");
        return NULL;
    }
    snprintf (path, n, "%s/sortXXXXXX", x->tmpdir);
    int fd = mkstemp (path);
    if (fd < 0) {
        builtin_error ("cannot create temporary file in '%s': %s", x->tmpdir, strerror (errno));
        free (path);
        return NULL;
    }
    if (unlink (path) < 0) {
        builtin_error ("cannot unlink temporary file: %s", strerror (errno));
        close (fd);
        free (path);
        return NULL;
    }
    fcntl (fd, F_SETFD, FD_CLOEXEC);
    free (path);
    FILE *f = fdopen (fd, "w+");
    if (!f) {
        close (fd);
        builtin_error ("cannot create temporary file in '%s': %s", x->tmpdir, strerror (errno));
    }
    return f;
}

static int bs_ext_merge (FILE **runs, size_t nruns, FILE *out, const bs_opts *o, int delim,
                         const char *compress);

/* --compress-program: the child compresses a run (or, with -d, reads one). */
static void
bs_exec_compress (const char *prog, int decompress)
{
    sigset_t child;
    sigemptyset (&child);
    sigaddset (&child, SIGCHLD);
    sigprocmask (SIG_UNBLOCK, &child, NULL);
    signal (SIGPIPE, SIG_DFL);
    const char *base = strrchr (prog, '/');
    base = base ? base + 1 : prog;
    if (strchr (prog, '/')) {
        if (decompress)
            execl (prog, base, "-d", (char *) NULL);
        else
            execl (prog, base, (char *) NULL);
    } else if (decompress)
        execlp (prog, base, "-d", (char *) NULL);
    else
        execlp (prog, base, (char *) NULL);
    _exit (127);
}

static int
bs_wait_compress (pid_t pid, const char *prog, int report)
{
    int st = 0;

    if (pid <= 0)
        return 0;
    pid_t waited;
    do
        waited = bos_waitpid (pid, &st, 0);
    while (waited < 0 && errno == EINTR);
    if (waited < 0)
        return -1;
    if (WIFEXITED (st) && WEXITSTATUS (st) == 0)
        return 0;
    if (report)
        builtin_error ("'%s' [-d] terminated abnormally", prog);
    return -1;
}

/* Parent writes plaintext; the child writes the compressed run to DEST. */
static FILE *
bs_compress_out (FILE *dest, const char *prog, pid_t *pid)
{
    int sp[2];
    pid_t p;

    *pid = 0;
    if (pipe2 (sp, O_CLOEXEC) < 0) {
        builtin_error ("couldn't create compress pipe: %s", strerror (errno));
        return NULL;
    }
    p = fork ();
    if (p < 0) {
        close (sp[0]);
        close (sp[1]);
        builtin_error ("couldn't create compress process: %s", strerror (errno));
        return NULL;
    }
    if (p == 0) {
        if (dup2 (sp[0], STDIN_FILENO) < 0 ||
            dup2 (fileno (dest), STDOUT_FILENO) < 0)
            _exit (127);
        bs_exec_compress (prog, 0);
    }
    close (sp[0]);
    FILE *w = fdopen (sp[1], "w");
    if (!w) {
        close (sp[1]);
        waitpid (p, NULL, 0);
        builtin_error ("couldn't create compress pipe: %s", strerror (errno));
        return NULL;
    }
    *pid = p;
    return w;
}

/* Parent reads plaintext; the child decompresses SRC. */
static FILE *
bs_compress_in (FILE *src, const char *prog, pid_t *pid)
{
    int sp[2];
    pid_t p;

    *pid = 0;
    if (pipe2 (sp, O_CLOEXEC) < 0) {
        builtin_error ("couldn't create compress pipe: %s", strerror (errno));
        return NULL;
    }
    p = fork ();
    if (p < 0) {
        close (sp[0]);
        close (sp[1]);
        builtin_error ("couldn't create compress process: %s", strerror (errno));
        return NULL;
    }
    if (p == 0) {
        if (dup2 (fileno (src), STDIN_FILENO) < 0 ||
            dup2 (sp[1], STDOUT_FILENO) < 0)
            _exit (127);
        bs_exec_compress (prog, 1);
    }
    close (sp[1]);
    FILE *r = fdopen (sp[0], "r");
    if (!r) {
        close (sp[0]);
        waitpid (p, NULL, 0);
        builtin_error ("couldn't create compress pipe: %s", strerror (errno));
        return NULL;
    }
    *pid = p;
    return r;
}

/* A merge reads one record per run at once. Runs are merged in levels as
   they are produced: when the newest BS_EXT_FANIN runs share a level they
   become one run of the next level, so open descriptors stay near
   BS_EXT_FANIN per level and merged groups are always contiguous in input
   order (which -s and -u rely on). */
#define BS_EXT_FANIN 16

/* Merge runs [FROM, R->n) into one new run at LEVEL. */
static int
bs_ext_merge_tail (bs_runs *r, size_t from, unsigned char level, const bs_opts *o,
                   int delim, const bs_ext *x)
{
    FILE *f = bs_ext_tempfile (x);
    if (!f)
        return -1;
    pid_t cpid = 0;
    FILE *out = f;
    struct sigaction ign, oldsa;
    int saved_pipe = 0;
    if (x->compress) {
        memset (&ign, 0, sizeof ign);
        ign.sa_handler = SIG_IGN;
        sigemptyset (&ign.sa_mask);
        sigaction (SIGPIPE, &ign, &oldsa);
        saved_pipe = 1;
        out = bs_compress_out (f, x->compress, &cpid);
        if (!out) {
            sigaction (SIGPIPE, &oldsa, NULL);
            fclose (f);
            return -1;
        }
    }
    int rc = bs_ext_merge (r->f + from, r->n - from, out, o, delim, x->compress);
    if (out != f) {
        if (fclose (out) == EOF)
            rc = -1;
        if (bs_wait_compress (cpid, x->compress, rc == 0) < 0)
            rc = -1;
    }
    if (saved_pipe)
        sigaction (SIGPIPE, &oldsa, NULL);
    for (size_t j = from; j < r->n; j++)
        fclose (r->f[j]);
    r->n = from;
    if (rc == 0 && (fflush (f) == EOF || ferror (f))) {
        builtin_error ("write error on temporary file: %s", strerror (errno ? errno : EIO));
        rc = -1;
    }
    if (rc < 0) {
        fclose (f);
        return -1;
    }
    rewind (f);
    r->f[r->n] = f;
    r->level[r->n++] = level;
    return 0;
}

/* Sort the records gathered in IN and write them to a new run file. */
static int
bs_ext_spill (bs_input *in, const bs_opts *o, unsigned long workers, const bs_ext *x,
              bs_runs *r)
{
    bs_keyval *blk = NULL;
    bs_elem *elems = NULL;
    FILE *f;
    int rc = -1;

    if (r->n >= r->cap) {
        size_t ncap = r->cap ? r->cap * 2 : 2 * BS_EXT_FANIN;
        FILE **nf = realloc (r->f, ncap * sizeof *nf);
        if (nf)
            r->f = nf;
        unsigned char *nl = nf ? realloc (r->level, ncap) : NULL;
        if (!nf || !nl) {
            builtin_error ("memory exhausted");
            bs_free_input (in);
            return -1;
        }
        r->level = nl;
        r->cap = ncap;
    }
    if (bs_prepare_keys (in->lines, in->n, o, &blk, &elems) < 0) {
        builtin_error ("memory exhausted");
        goto out;
    }
    size_t kept = bs_order_elements (elems, in->n, o, workers);
    if (bs_order_lost ()) {
        builtin_error ("memory exhausted");
        goto out;
    }
    f = bs_ext_tempfile (x);
    if (!f)
        goto out;
    {
        pid_t cpid = 0;
        FILE *sink = f;
        struct sigaction ign, oldsa;
        int saved_pipe = 0;
        if (x->compress) {
            memset (&ign, 0, sizeof ign);
            ign.sa_handler = SIG_IGN;
            sigemptyset (&ign.sa_mask);
            sigaction (SIGPIPE, &ign, &oldsa);
            saved_pipe = 1;
            sink = bs_compress_out (f, x->compress, &cpid);
            if (!sink) {
                sigaction (SIGPIPE, &oldsa, NULL);
                fclose (f);
                goto out;
            }
        }
        bs_out ob;
        ob.f = sink;
        ob.n = 0;
        bs_emit_lines (&ob, elems, kept, o);
        bs_out_flush (&ob);
        if (sink != f) {
            int bad = ferror (sink);
            if (fclose (sink) == EOF)
                bad = 1;
            if (bs_wait_compress (cpid, x->compress, 1) < 0 || bad) {
                if (saved_pipe)
                    sigaction (SIGPIPE, &oldsa, NULL);
                fclose (f);
                goto out;
            }
            if (saved_pipe)
                sigaction (SIGPIPE, &oldsa, NULL);
        } else if (fflush (f) == EOF || ferror (f)) {
            builtin_error ("write error on temporary file: %s", strerror (errno ? errno : EIO));
            fclose (f);
            goto out;
        }
    }
    if (bs_order_lost ()) {
        builtin_error ("memory exhausted");
        fclose (f);
        goto out;
    }
    rewind (f);
    r->f[r->n] = f;
    r->level[r->n++] = 0;
    rc = 0;
out:
    free (blk);
    free (elems);
    bs_free_input (in);
    /* Cascade: BS_EXT_FANIN newest runs of one level become one run. */
    while (rc == 0 && r->n >= BS_EXT_FANIN) {
        size_t from = r->n - BS_EXT_FANIN;
        unsigned char lv = r->level[r->n - 1];
        size_t j;
        for (j = from; j < r->n && r->level[j] == lv; j++)
            ;
        if (j < r->n || lv == UCHAR_MAX)
            break;
        rc = bs_ext_merge_tail (r, from, (unsigned char) (lv + 1), o, x->delim, x);
    }
    return rc;
}

/* Read F in blocks into IN, spilling a run whenever the estimate passes the
   budget: 0, 1 after a reported read error, -1 after a fatal error. */
static int
bs_ext_read (FILE *f, const char *name, int delim, bs_input *in, size_t *estp,
             const bs_opts *o, unsigned long workers, const bs_ext *x, bs_runs *r)
{
    size_t block = x->limit / 4;
    size_t per = bs_ext_record_overhead (o);
    char *carry = NULL;
    size_t carry_len = 0;
    int rc = 0;

    if (block < 1024)
        block = 1024;
    if (block > ((size_t) 64 << 20))
        block = (size_t) 64 << 20;
    for (;;) {
        size_t cap = carry_len + block + 2;
        char *buf = malloc (cap);
        if (!buf) {
            free (carry);
            builtin_error ("memory exhausted");
            return -1;
        }
        if (carry_len)
            memcpy (buf, carry, carry_len);
        free (carry);
        carry = NULL;
        size_t len = carry_len;
        carry_len = 0;
        size_t got = bos_fread (buf + len, 1, block, f);
        len += got;
        int at_end = got < block;
        if (at_end && ferror (f)) {
            bs_read_failed (name, errno);
            rc = 1;
        }
        size_t keep = len;
        if (!at_end) {
            char *last = NULL;
            for (size_t i = len; i > 0; i--)
                if ((unsigned char) buf[i - 1] == (unsigned char) delim) {
                    last = buf + i - 1;
                    break;
                }
            keep = last ? (size_t) (last + 1 - buf) : 0;
            carry_len = len - keep;
            if (carry_len) {
                carry = malloc (carry_len);
                if (!carry) {
                    free (buf);
                    builtin_error ("memory exhausted");
                    return -1;
                }
                memcpy (carry, buf + keep, carry_len);
            }
        }
        if (keep == 0 && !at_end) {
            /* One record longer than the block: keep reading. */
            free (buf);
            block = block > SIZE_MAX / 2 ? block : block * 2;
            continue;
        }
        size_t before = in->n;
        if (bs_add_input (in, buf, keep, delim) < 0) {
            free (carry);
            builtin_error ("memory exhausted");
            return -1;
        }
        *estp += keep + (in->n - before) * per;
        if (*estp > x->limit && in->n > 0) {
            if (bs_ext_spill (in, o, workers, x, r) < 0) {
                free (carry);
                return -1;
            }
            *estp = 0;
        }
        if (at_end)
            break;
    }
    free (carry);
    return rc;
}

typedef struct {
    FILE *f;
    char *buf;
    size_t cap;
    bs_line ln;
    bs_keyval *kv;
    int live;
    pid_t zpid;             /* decompressor, or 0 */
} bs_ext_cursor;

/* The input names when the merge reads the inputs themselves (sort -m),
   for read errors; NULL for temporary runs. */
static const char **bs_ext_names;

static int
bs_ext_next (bs_ext_cursor *c, const bs_opts *o, int delim, size_t run)
{
    ssize_t got = getdelim (&c->buf, &c->cap, delim, c->f);
    if (got <= 0) {
        c->live = 0;
        return ferror (c->f) ? -1 : 0;
    }
    /* A last input record without its delimiter gets one (getdelim leaves
       room for the terminating NUL). */
    if (c->buf[got - 1] != (char) delim)
        c->buf[got++] = (char) delim;
    c->ln.buf = c->buf;
    c->ln.len = (size_t) got;
    c->ln.index = run;      /* runs are in input order: earliest wins ties */
    if (bs_plain_text (o))
        c->ln.keys = NULL;
    else {
        size_t llen = c->ln.len - 1;
        c->ln.keys = c->kv;
        for (int s = 0; s < o->nkeys; s++)
            bs_load_key (&c->kv[s], c->ln.buf, llen, o, &o->keys[s]);
    }
    c->live = 1;
    return 1;
}

static void
bs_ext_read_error (size_t run)
{
    if (bs_ext_names)
        bs_file_error ("read failed", bs_ext_names[run], errno);
    else
        builtin_error ("read error on temporary file: %s", strerror (errno));
}

/* Merge the sorted runs into OUT; -u keeps the first of each equal run.
   It stops when OUT fails while records remain (a closed pipe with SIGPIPE
   ignored) and returns -2 then. */
static int
bs_ext_merge (FILE **runs, size_t nruns, FILE *out, const bs_opts *o, int delim,
              const char *compress)
{
    bs_ext_cursor *cur = calloc (nruns, sizeof *cur);
    char *last = NULL;
    size_t lastcap = 0;
    bs_line lastln;
    bs_keyval *lastkv = o->uflag ? malloc ((size_t) o->nkeys * sizeof *lastkv) : NULL;
    int have_last = 0, rc = 0;
    bs_out ob;

    if (!cur || (o->uflag && !lastkv)) {
        builtin_error ("memory exhausted");
        free (cur);
        free (lastkv);
        return -1;
    }
    ob.f = out;
    ob.n = 0;
    for (size_t r = 0; r < nruns && rc == 0; r++) {
        cur[r].zpid = 0;
        cur[r].f = runs[r];
        if (compress) {
            FILE *in = bs_compress_in (runs[r], compress, &cur[r].zpid);
            if (!in) {
                rc = -1;
                break;
            }
            cur[r].f = in;
        }
        cur[r].kv = malloc ((size_t) o->nkeys * sizeof *cur[r].kv);
        if (!cur[r].kv) {
            builtin_error ("memory exhausted");
            rc = -1;
            break;
        }
        if (bs_ext_next (&cur[r], o, delim, r) < 0) {
            bs_ext_read_error (r);
            rc = -1;
        }
    }
    while (rc == 0) {
        size_t best = (size_t) -1;
        for (size_t r = 0; r < nruns; r++) {
            if (!cur[r].live)
                continue;
            if (best == (size_t) -1 || bs_full_compare (&cur[r].ln, &cur[best].ln, o) < 0)
                best = r;
        }
        if (best == (size_t) -1)
            break;
        if (ferror (out)) {
            rc = -2;
            break;
        }
        bs_line *ln = &cur[best].ln;
        int again = o->uflag && have_last && bs_compare_keys (&lastln, ln, o) == 0;
        if (bs_order_lost ()) {
            builtin_error ("memory exhausted");
            rc = -1;
            break;
        }
        if (!again) {
            bs_out_write (&ob, ln->buf, ln->len);
            if (o->uflag) {
                /* Keep a private copy: the cursor's buffer is reused. */
                if (lastcap < ln->len) {
                    char *nl = realloc (last, ln->len);
                    if (!nl) {
                        builtin_error ("memory exhausted");
                        rc = -1;
                        break;
                    }
                    last = nl;
                    lastcap = ln->len;
                }
                memcpy (last, ln->buf, ln->len);
                lastln = *ln;
                lastln.buf = last;
                if (ln->keys) {
                    for (int s = 0; s < o->nkeys; s++) {
                        lastkv[s] = ln->keys[s];
                        lastkv[s].s = last + (ln->keys[s].s - ln->buf);
                        if (bs_key_mode (&o->keys[s]) == BS_RANDOM || bs_key_mode (&o->keys[s]) == BS_GENERAL)
                            continue;
                        lastkv[s].ip = last + (ln->keys[s].ip - ln->buf);
                        lastkv[s].fp = last + (ln->keys[s].fp - ln->buf);
                    }
                    lastln.keys = lastkv;
                }
                have_last = 1;
            }
        }
        if (bs_ext_next (&cur[best], o, delim, best) < 0) {
            bs_ext_read_error (best);
            rc = -1;
        }
    }
    bs_out_flush (&ob);
    for (size_t r = 0; r < nruns; r++) {
        if (cur[r].zpid) {
            if (cur[r].f)
                fclose (cur[r].f);
            if (bs_wait_compress (cur[r].zpid, compress, rc == 0) < 0)
                rc = -1;
        }
        free (cur[r].buf);
        free (cur[r].kv);
    }
    free (cur);
    free (last);
    free (lastkv);
    return rc;
}

/* Before the final merge, fold the remaining runs (at most BS_EXT_FANIN - 1
   per level) into at most BS_EXT_FANIN, newest groups first. */
static int
bs_ext_reduce (bs_runs *r, const bs_opts *o, const bs_ext *x)
{
    while (r->n > BS_EXT_FANIN) {
        size_t from = r->n - BS_EXT_FANIN;
        if (bs_ext_merge_tail (r, from, r->level[r->n - 1], o, x->delim, x) < 0)
            return -1;
    }
    return 0;
}

/* The whole external path: 0/1 as the builtin's status, after writing. */
static void bs_write_error (const char *);
static int bs_stream_merge (const char **, size_t, const bs_opts *);

/* SRC already holds a finished result. Copy it with a fixed buffer so the
   destination can stay unopened until every comparison has succeeded. */
static int
bs_copy_complete (FILE *src, FILE *dst)
{
    char buf[8192];

    if (fflush (src) == EOF || fseek (src, 0, SEEK_SET) < 0)
        return -1;
    for (;;) {
        size_t n = fread (buf, 1, sizeof buf, src);
        if (n && fwrite (buf, 1, n, dst) != n)
            return -1;
        if (n < sizeof buf)
            return ferror (src) ? -1 : 0;
    }
}

static int
bs_ext_sort (const char **files, size_t n_files, const bs_opts *o, unsigned long workers,
             const bs_ext *x, const char *output_file)
{
    int delim = o->zflag ? '\0' : '\n';
    bs_input in = {0};
    size_t est = 0;
    bs_runs runs = {0};
    int rc = EXECUTION_SUCCESS, fatal = 0;
    size_t nin = n_files ? n_files : 1;

    clearerr (stdin);
    for (size_t i = 0; i < nin && !fatal; i++) {
        const char *name = n_files ? files[i] : "-";
        FILE *f = stdin;
        if (strcmp (name, "-") != 0)
            f = fopen (name, "r");
        else
            clearerr (stdin);
        if (!f) {
            /* GNU: an unreadable input ends the sort before any output. */
            bs_file_error ("cannot read", name, errno);
            fatal = 1;
            break;
        }
        int r = bs_ext_read (f, name, delim, &in, &est, o, workers, x, &runs);
        if (f != stdin)
            fclose (f);
        if (r != 0)
            fatal = 1;          /* a read error, too, ends it before any output */
    }
    /* Nothing spilled: the input fit after all, so sort it in memory.
       -u is resolved here, before -o can truncate an input. */
    int in_memory = !fatal && runs.n == 0;
    bs_keyval *blk = NULL;
    bs_elem *elems = NULL;
    size_t kept = 0;
    FILE *staged = NULL;
    if (in_memory) {
        if (bs_prepare_keys (in.lines, in.n, o, &blk, &elems) < 0) {
            builtin_error ("memory exhausted");
            fatal = 1;
        } else
            kept = bs_order_elements (elems, in.n, o, workers);
        if (!fatal && bs_order_lost ()) {
            builtin_error ("memory exhausted");
            fatal = 1;
        }
    } else {
        if (!fatal && in.n > 0 && bs_ext_spill (&in, o, workers, x, &runs) < 0)
            fatal = 1;
        bs_free_input (&in);
        if (!fatal && bs_ext_reduce (&runs, o, x) < 0)
            fatal = 1;
        /* A named -o stays untouched until the merge, including -u, has
           produced a complete temporary result. Standard output still
           streams, as it does for a pipe. */
        if (!fatal && output_file && strcmp (output_file, "-") != 0) {
            staged = bs_ext_tempfile (x);
            if (!staged)
                fatal = 1;
            else if (bs_ext_merge (runs.f, runs.n, staged, o, delim, x->compress) < 0)
                fatal = 1;
            else if (fflush (staged) == EOF || ferror (staged)) {
                bs_write_error (NULL);
                fatal = 1;
            }
        }
    }

    FILE *outf = stdout;
    int copy_failed = 0;
    /* What was read may not be all, and the output may be the input. */
    if (bos_program_is_dead ())
        fatal = 1;
    if (!fatal) {
        /* Like GNU, the output is opened only after every input is read, so
           -o may name an input file. Comparisons are finished by then too. */
        if (output_file && strcmp (output_file, "-") != 0) {
            outf = fopen (output_file, "w");
            if (!outf) {
                bs_file_error ("open failed", output_file, errno);
                fatal = 1;
            }
        } else
            clearerr (stdout);
    }
    if (!fatal) {
        if (in_memory) {
            bs_out ob;
            ob.f = outf;
            ob.n = 0;
            bs_out_total = 0;
            bs_emit_lines (&ob, elems, kept, o);
            bs_out_flush (&ob);
            if (bs_order_lost ()) {
                builtin_error ("memory exhausted");
                rc = BS_TROUBLE;
            }
        } else if (staged) {
            if (bs_copy_complete (staged, outf) < 0)
                copy_failed = 1;
        } else if (bs_ext_merge (runs.f, runs.n, outf, o, delim, x->compress) < 0)
            fatal = 1;
        if (!fatal && (copy_failed || fflush (outf) == EOF || ferror (outf))) {
            bs_write_error (outf == stdout ? NULL : output_file);
            rc = BS_TROUBLE;
        }
        if (outf != stdout && fclose (outf) != 0) {
            builtin_error ("%s: %s", output_file, strerror (errno));
            rc = BS_TROUBLE;
        }
    }
    if (staged)
        fclose (staged);
    for (size_t r = 0; r < runs.n; r++)
        fclose (runs.f[r]);
    free (runs.f);
    free (runs.level);
    free (blk);
    free (elems);
    bs_free_input (&in);
    return fatal ? BS_TROUBLE : rc;
}

/* Whether the inputs need the external path under budget X. */
static int
bs_ext_needed (const char **files, size_t n_files, const bs_opts *o, const bs_ext *x)
{
    uintmax_t total = 0;
    size_t nin = n_files ? n_files : 1;

    if (x->limit == SIZE_MAX)
        return 0;
    for (size_t i = 0; i < nin; i++) {
        const char *name = n_files ? files[i] : "-";
        struct stat st;
        int ok = strcmp (name, "-") == 0 ? fstat (fileno (stdin), &st) : stat (name, &st);
        if (ok != 0)
            continue;               /* the read reports it */
        if (!S_ISREG (st.st_mode))
            return 1;               /* unknown size: read in blocks */
        total += (uintmax_t) st.st_size;
    }
    /* At least one record per 16 bytes is a conservative overhead guess;
       the block reader measures the real count. */
    uintmax_t est = total + total / 16 * bs_ext_record_overhead (o);
    return est > x->limit;
}

/* -t SEP as GNU sort takes it: one byte, or "\\0" for NUL; the same
   separator may be repeated. Returns -1 after GNU's diagnostic. */
static int
bs_set_tab (bs_opts *o, const char *sep)
{
    int c;

    if (sep[0] == '\0') {
        builtin_error ("empty tab");
        return -1;
    }
    if (sep[1] && strcmp (sep, "\\0") != 0) {
        char *q = bos_quote (sep);
        builtin_error ("multi-character tab %s", q ? q : sep);
        free (q);
        return -1;
    }
    c = sep[1] ? '\0' : (unsigned char) sep[0];
    if (o->has_tsep && (unsigned char) o->tsep != c) {
        builtin_error ("incompatible tabs");
        return -1;
    }
    o->tsep = c;
    o->has_tsep = 1;
    return 0;
}

/* -c or -C, which exclude each other. */
static int
bs_set_check (bs_opts *o, int how)
{
    if (o->cflag && o->Cflag != (how == 'C')) {
        builtin_error ("options '-cC' are incompatible");
        return -1;
    }
    o->cflag = 1;
    o->Cflag = o->check_quiet = how == 'C';
    return 0;
}

/* --files0-from=F: the input names, each ended by a NUL, from F ("-" is
   standard input), in *NAMES. */
static int
bs_read_names (bos_getopt *g, const char *from, char **names)
{
    size_t size = 0;
    int fd = strcmp (from, "-") ? open (from, O_RDONLY) : STDIN_FILENO;
    if (fd < 0) {
        bs_file_error ("open failed", from, errno);
        return -1;
    }
    *names = bos_read_all (fd, 0, &size);
    if (fd != STDIN_FILENO)
        close (fd);
    if (!*names) {
        builtin_error ("cannot read file names from %s", bos_qaf (from));
        return -1;
    }
    unsigned long at = 0;
    for (char *p = *names, *end = p + size; p < end; p += strlen (p) + 1) {
        at++;
        if (!*p) {
            builtin_error ("%s:%lu: invalid zero-length file name", from, at);
            return -1;
        }
        if (bos_getopt_operand (g, p) < 0)
            return -1;
    }
    /* An empty list is an error, never a fallback to stdin. */
    if (!at)
        builtin_error ("no input from %s", bos_qaf (from));
    return at ? 0 : -1;
}

enum { BS_COMPRESS = BOS_OPT_FIRST, BS_DEBUG, BS_FILES0, BS_RANDOM_SOURCE, BS_SORT, BS_BATCH, BS_PARALLEL, BS_CHECK };

static int
bs_sort (bos_getopt *g, char **names)
{
    bs_opts o = {0};
    const char *output_file = NULL;
    const char *random_source = NULL;
    const char *tmpdir = NULL;
    const char *compress_program = NULL;
    size_t buffer_size = 0;
    int have_buffer_size = 0;
    /* Parse flags. */
    unsigned long workers = 0;      /* --parallel, or 0 */
    const char *files0 = NULL;
    int c;
    int posix = getenv ("POSIXLY_CORRECT") != NULL;
    int posix_ver = bs_posix2_version ();
    /* GNU sort: outside POSIX 1003.1-2001 the obsolete key is always
       available. Inside that range, +POS1 -POS2 turns it on for the
       rest of the command unless POSIXLY_CORRECT is set. */
    int traditional = !(200112 <= posix_ver && posix_ver < 200809);
    bs_debug = 0;
    g->in_order = 1;
    while ((c = bos_getopt_next (g)) != -1) {
        const char *value = g->optarg;
        uintmax_t n;
        switch (c) {
        case BOS_OPERAND:
            if (!g->ended && value[0] == '+' && value[1]) {
                const char *endarg = g->next ? g->next->word->word : NULL;
                int minus_pos = endarg && endarg[0] == '-' && endarg[1] >= '0' && endarg[1] <= '9';
                if (minus_pos && !posix)
                    traditional = 1;
                if (traditional) {
                    bs_keydef key;
                    int parsed = bs_parse_obsolete_key (&key, value, minus_pos ? endarg : NULL);
                    if (parsed > 0) {
                        bs_push_key (&o, &key);
                        if (minus_pos)
                            g->next = g->next->next;
                        break;
                    }
                    if (parsed < 0)
                        return EX_USAGE;
                }
            }
            if (bos_getopt_operand (g, (char *) value) < 0)
                return BS_TROUBLE;
            if (posix)
                g->ended = 1;
            break;
        case 'b': o.bflag = 1; break;
        case 'd': o.dflag = 1; break;
        case 'f': o.fflag = 1; break;
        case 'g': o.gflag = 1; break;
        case 'h': o.hflag = 1; break;
        case 'i': o.iflag = 1; break;
        case 'M': o.mflag = 1; break;
        case 'n': o.nflag = 1; break;
        case 'R': o.Rflag = 1; break;
        case 'V': o.vflag = 1; break;
        case 'm': o.mergeflag = 1; break;
        case 'r': o.rflag = 1; break;
        case 's': o.sflag = 1; break;
        case 'u': o.uflag = 1; break;
        case 'z': o.zflag = 1; break;
        case BS_DEBUG: bs_debug = 1; break;
        case BS_CHECK:
            c = 'c';
            if (value) {
                static const char *const words[] = { "quiet", "silent", "diagnose-first", NULL };
                static const int vals[] = { 'C', 'C', 'c' };
                c = bos_argmatch ("sort", "--check", value, words, vals);
                if (c < 0) return EXECUTION_FAILURE;
            }
            /* FALLTHROUGH */
        case 'c':
        case 'C':
            if (bs_set_check (&o, c) < 0) return EX_USAGE;
            break;
        case BS_SORT: {
            static const char *const words[] = { "general-numeric", "human-numeric", "month",
                                                 "numeric", "random", "version", NULL };
            switch (bos_argmatch ("sort", "--sort", value, words, NULL)) {
            case 0: o.gflag = 1; break;
            case 1: o.hflag = 1; break;
            case 2: o.mflag = 1; break;
            case 3: o.nflag = 1; break;
            case 4: o.Rflag = 1; break;
            case 5: o.vflag = 1; break;
            default: return EXECUTION_FAILURE;
            }
            break;
        }
        case 'k':
            if (bs_add_keydef (&o, value) < 0) return EX_USAGE;
            break;
        case 'o':
            if (bs_set_output (&output_file, value) < 0) return EX_USAGE;
            break;
        case 't':
            if (bs_set_tab (&o, value) < 0) return EX_USAGE;
            break;
        case 'S':
            if (bs_parse_buffer_size (g->longname ? "--buffer-size" : "-S", value, &buffer_size) < 0)
                return EX_USAGE;
            have_buffer_size = 1;
            break;
        case 'T':
            if (!tmpdir) tmpdir = value;
            break;
        case 'y':               /* nothing, with an argument of digits (Solaris) */
            if (value)
                break;
            if (!g->next) {
                bos_getopt_wrong (g, "option requires an argument -- '", "y", "'");
                return EX_USAGE;
            }
            if (!g->next->word->word[strspn (g->next->word->word, "0123456789")])
                g->next = g->next->next;
            break;
        case BS_FILES0: files0 = value; break;
        case BS_COMPRESS: compress_program = value; break;      /* wraps spilled runs */
        case BS_RANDOM_SOURCE:
            if (random_source && strcmp (random_source, value) != 0) {
                builtin_error ("multiple random sources specified");
                return EX_USAGE;
            }
            random_source = value;
            break;
        case BS_BATCH: {        /* accepted; the merge fan-in stays BS_EXT_FANIN */
            struct rlimit rl;
            uintmax_t most = getrlimit (RLIMIT_NOFILE, &rl) == 0 ? rl.rlim_cur : 1024;
            most = (most > INT_MAX ? INT_MAX : most) - 3;
            int r = bos_sized_number (value, 10, "", &n);
            if (r && r != BOS_SIZED_LARGE) {
                bos_sized_error (r, "--batch-size", value);
                return EX_USAGE;
            }
            if (n < 2) {
                builtin_error ("invalid --batch-size argument %s", bos_q (value));
                builtin_error ("minimum --batch-size argument is %s", bos_q ("2"));
                return EX_USAGE;
            }
            if (n > most) {
                builtin_error ("--batch-size argument %s too large", bos_q (value));
                builtin_error ("maximum --batch-size argument with current rlimit is %ju", most);
                return EX_USAGE;
            }
            break;
        }
        case BS_PARALLEL:
            int r = bos_sized_number (value, 10, "", &n);
            if (r && r != BOS_SIZED_LARGE) {
                bos_sized_error (r, "--parallel", value);
                return EX_USAGE;
            }
            workers = n > ULONG_MAX ? ULONG_MAX : (unsigned long) n;
            if (!workers) {
                builtin_error ("number in parallel must be nonzero");
                return EX_USAGE;
            }
            break;
        case BOS_OPT_HELP: builtin_help (); return EXECUTION_SUCCESS;
        case BOS_OPT_VERSION: printf ("sort (bash-os builtin, Bash %s)\n", dist_version); return EXECUTION_SUCCESS;
        default: return EX_USAGE;
        }
    }
    if (files0) {
        if (g->noperands) {
            builtin_error ("extra operand %s", bos_qaf (g->operands[0]));
            fprintf (stderr, "file operands cannot be combined with --files0-from\n");
            bos_try_help ("sort");
            return EX_USAGE;
        }
        if (bs_read_names (g, files0, names) < 0)
            return BS_TROUBLE;
    }
    static const char *none[1];
    const char **files = g->operands ? (const char **) g->operands : none;
    size_t n_files = (size_t) g->noperands;

    int user_keys = o.nkeys;
    bs_coll = bs_locale_works () && tc_init ();
    bs_resolve_keys (&o);
    if (bs_check_ordering (&o) < 0)
        return BS_TROUBLE;

    if (o.cflag && output_file) {
        builtin_error ("options '-%co' are incompatible", o.Cflag ? 'C' : 'c');
        return BS_TROUBLE;
    }
    if (bs_debug) {
        /* GNU: annotations go to standard output only. */
        if (o.cflag || output_file) {
            builtin_error ("options '-%c --debug' are incompatible",
                           o.cflag ? (o.Cflag ? 'C' : 'c') : 'o');
            bs_debug = 0;
            return BS_TROUBLE;
        }
        bs_debug_nokeys = user_keys == 0 && !(o.bflag || o.dflag || o.fflag || o.iflag
                          || o.nflag || o.gflag || o.hflag || o.mflag || o.vflag || o.Rflag);
        bs_debug_warnings (&o, user_keys);
    }

    for (int i = 0; i < o.nkeys; i++)
        if (o.keys[i].random) {
            if (bs_random_seed (random_source) < 0)
                return BS_TROUBLE;
            break;
        }

    if (o.cflag && n_files > 1) {
        char *q = bos_quoteaf (files[1]);
        builtin_error ("extra operand %s not allowed with -%c", q ? q : files[1], o.Cflag ? 'C' : 'c');
        free (q);
        return BS_TROUBLE;
    }

    /* Larger than the budget (or -S): sort in runs through temporary files.
       --debug output is annotated in memory. */
    if (!o.cflag && !o.mergeflag && !bs_debug) {
        bs_ext x;
        x.tmpdir = tmpdir;
        if (!x.tmpdir || !*x.tmpdir)
            x.tmpdir = getenv ("TMPDIR");
        if (!x.tmpdir || !*x.tmpdir)
            x.tmpdir = "/tmp";
        x.explicit_size = have_buffer_size;
        x.delim = o.zflag ? '\0' : '\n';
        x.compress = compress_program;
        x.limit = have_buffer_size ? buffer_size : bs_default_limit ();
        if (x.limit < 4096)
            x.limit = 4096;
        if (have_buffer_size || bs_ext_needed (files, n_files, &o, &x)) {
            bs_cmp_opts = &o;
            sigset_t blocked, original;
            if (x.compress) {
                /* Bash's SIGCHLD handler otherwise reaps the compressor. */
                sigemptyset (&blocked);
                sigaddset (&blocked, SIGCHLD);
                if (sigprocmask (SIG_BLOCK, &blocked, &original) < 0)
                    return BS_TROUBLE;
            }
            int result = bs_ext_sort (files, n_files, &o, workers, &x, output_file);
            if (x.compress)
                sigprocmask (SIG_SETMASK, &original, NULL);
            return result;
        }
    }

    /* -m only merges: one record per input is held and output is written
       as it goes, so endless or live inputs stream, as in GNU sort. With
       -o the output may be one of the inputs, so that keeps the path
       below, which reads every input first. */
    if (o.mergeflag && !o.cflag && !bs_debug
        && (!output_file || !strcmp (output_file, "-")))
        return bs_stream_merge (files, n_files, &o);

    /* Read every input whole; a record is a span of that buffer. */
    bs_input in = {0};
    bs_run *runs = calloc ((size_t) (n_files > 0 ? n_files : 1), sizeof *runs);
    size_t nruns = 0;
    if (!runs) {
        builtin_error ("memory exhausted");
        return BS_TROUBLE;
    }
    int record_delim = o.zflag ? '\0' : '\n';

    clearerr (stdin);

    if (n_files == 0) {
        size_t start = in.n;
        int r = bs_read_input (&in, stdin, "-", record_delim);
        if (r != 0) {
            free (runs);
            bs_free_input (&in);
            return BS_TROUBLE;
        }
        runs[nruns++] = (bs_run) { start, in.n, start, "-" };
    } else {
        for (size_t i = 0; i < n_files; i++) {
            FILE *f = stdin;
            size_t start = in.n;
            int r;
            if (strcmp (files[i], "-") != 0)
                f = fopen (files[i], "r");
            else
                clearerr (stdin);
            if (!f) {
                /* GNU: an unreadable input ends the sort before any output;
                   -c reports the open itself. */
                bs_file_error (o.cflag ? "open failed" : "cannot read", files[i], errno);
                free (runs);
                bs_free_input (&in);
                return BS_TROUBLE;
            }
            r = bs_read_input (&in, f, files[i], record_delim);
            if (f != stdin)
                fclose (f);
            /* Nothing is written after a read error: the file of -o would
               lose what was not read. Nor can -c say anything then. */
            if (r != 0) {
                free (runs);
                bs_free_input (&in);
                return BS_TROUBLE;
            }
            runs[nruns++] = (bs_run) { start, in.n, start, files[i] };
        }
    }
    bs_line *lines = in.lines;
    size_t n = in.n;
    int rc = EXECUTION_SUCCESS;

    /* Every comparison key, once per line, and the array the sort moves:
       a prefix of the first key beside a pointer to the line. */
    bs_keyval *keyblk = NULL;
    bs_elem *elems = NULL;
    if (bs_prepare_keys (lines, n, &o, &keyblk, &elems) < 0) {
        builtin_error ("memory exhausted");
        rc = BS_TROUBLE;
        goto out;
    }
    bs_cmp_opts = &o;

    if (o.cflag) {
        /* -c / -C: check if input is already sorted, by the whole order the
         * sort would use; under -u, two lines with equal keys are disorder
         * too, as GNU sort has it.
         * -C (Cflag) is silent; -c emits a GNU-style disorder diagnostic
         *   "sort: <file>:<line>: disorder: <line-content>"
         * where <file> is the source file name ("-" for stdin), <line> is
         * the 1-based line number within that file, and <line-content> is
         * the offending record with its delimiter, which is NUL with -z. */
        for (size_t i = 1; i < n; i++) {
            int d = bs_compare_keys (&lines[i - 1], &lines[i], &o);
            if (d == 0 && o.uflag)
                d = 1;
            else if (d == 0 && !o.sflag)
                d = bs_last_resort (&lines[i - 1], &lines[i], &o);
            if (bs_order_lost ()) {
                builtin_error ("memory exhausted");
                rc = BS_TROUBLE;
                goto out;
            }
            if (d > 0) {
                if (!o.check_quiet) {
                    const char *fname = "-";
                    size_t rel_line = i + 1;
                    for (size_t r = 0; r < nruns; r++) {
                        if (i >= runs[r].start && i < runs[r].end) {
                            fname = runs[r].name ? runs[r].name : "-";
                            rel_line = (i - runs[r].start) + 1;
                            break;
                        }
                    }
                    fprintf (stderr, "sort: %s:%zu: disorder: ", fname, rel_line);
                    fwrite (lines[i].buf, 1, lines[i].len, stderr);
                }
                rc = EXECUTION_FAILURE;
                goto out;
            }
        }
        goto out;
    }

    size_t kept = o.mergeflag
        ? bs_merge_elements (elems, lines, runs, nruns, &o)
        : bs_order_elements (elems, n, &o, workers);
    if (bs_order_lost ()) {
        builtin_error ("memory exhausted");
        rc = BS_TROUBLE;
        goto out;
    }

    FILE *outf = stdout;
    /* What was read may not be all, and the output may be the input. */
    if (bos_program_is_dead ()) {
        rc = BS_TROUBLE;
        goto out;
    }
    if (output_file && strcmp (output_file, "-") != 0) {
        outf = fopen (output_file, "w");
        if (!outf) {
            bs_file_error ("open failed", output_file, errno);
            rc = BS_TROUBLE;
            goto out;
        }
    } else {
        clearerr (stdout);
    }

    {
        bs_out ob;
        ob.f = outf;
        ob.n = 0;
        bs_out_total = 0;
        bs_emit_lines (&ob, elems, kept, &o);
        bs_out_flush (&ob);
        if (bs_order_lost ()) {
            builtin_error ("memory exhausted");
            rc = BS_TROUBLE;
        }
        if (fflush (outf) == EOF || ferror (outf)) {
            bs_write_error (outf == stdout ? NULL : output_file);
            rc = BS_TROUBLE;
        }
    }
    if (outf != stdout && fclose (outf) != 0) {
        builtin_error ("%s: %s", output_file, strerror (errno));
        rc = BS_TROUBLE;
    }

out:
    free (runs);
    free (keyblk);
    free (elems);
    bs_free_input (&in);
    return rc;
}

/* sort -m without -o: merge the inputs as streams. */
static int
bs_stream_merge (const char **files, size_t n_files, const bs_opts *o)
{
    static const char *const dash[] = { "-" };
    const char **names = n_files ? files : (const char **) dash;
    size_t n = n_files ? n_files : 1;
    FILE **f = calloc (n, sizeof *f);
    int rc = EXECUTION_SUCCESS;

    if (!f) {
        builtin_error ("memory exhausted");
        return BS_TROUBLE;
    }
    clearerr (stdin);
    for (size_t i = 0; i < n; i++) {
        f[i] = strcmp (names[i], "-") ? fopen (names[i], "r") : stdin;
        if (!f[i]) {
            bs_file_error ("cannot read", names[i], errno);
            rc = BS_TROUBLE;
            break;
        }
    }
    if (rc == EXECUTION_SUCCESS) {
        bs_init_tables ();
        bs_cmp_opts = o;
        bs_ext_names = names;
        clearerr (stdout);
        bs_out_total = 0;
        int merged = bs_ext_merge (f, n, stdout, o, o->zflag ? '\0' : '\n', NULL);
        if (merged < 0)
            rc = BS_TROUBLE;
        bs_ext_names = NULL;
        if (merged == -2) {
            /* A write failed while merging: GNU's "write failed". */
            builtin_error ("write failed: 'standard output': %s", strerror (errno ? errno : EIO));
            builtin_error ("write error");
            rc = BS_TROUBLE;
        } else if (fflush (stdout) == EOF || ferror (stdout)) {
            bs_write_error (NULL);
            rc = BS_TROUBLE;
        }
    }
    for (size_t i = 0; i < n; i++)
        if (f[i] && f[i] != stdin)
            fclose (f[i]);
    free (f);
    return rc;
}

/* The final flush of the output file NAME (NULL: standard output) failed. */
static void
bs_write_error (const char *name)
{
    int e = errno ? errno : EIO;
    const char *what = bs_out_total > BS_OUT_BLOCK ? "write failed" : "fflush failed";
    if (name)
        bs_file_error (what, name, e);
    else
        builtin_error ("%s: 'standard output': %s", what, strerror (e));
    builtin_error ("write error");
}

int
sort_builtin (WORD_LIST *list)
{
    static const struct bos_longopt longopts[] = {
        { "ignore-leading-blanks", BOS_NO_ARG, 'b' },
        { "check", BOS_OPT_ARG, BS_CHECK },
        { "compress-program", BOS_REQ_ARG, BS_COMPRESS },
        { "debug", BOS_NO_ARG, BS_DEBUG },
        { "dictionary-order", BOS_NO_ARG, 'd' },
        { "ignore-case", BOS_NO_ARG, 'f' },
        { "files0-from", BOS_REQ_ARG, BS_FILES0 },
        { "general-numeric-sort", BOS_NO_ARG, 'g' },
        { "ignore-nonprinting", BOS_NO_ARG, 'i' },
        { "key", BOS_REQ_ARG, 'k' },
        { "merge", BOS_NO_ARG, 'm' },
        { "month-sort", BOS_NO_ARG, 'M' },
        { "numeric-sort", BOS_NO_ARG, 'n' },
        { "human-numeric-sort", BOS_NO_ARG, 'h' },
        { "version-sort", BOS_NO_ARG, 'V' },
        { "random-sort", BOS_NO_ARG, 'R' },
        { "random-source", BOS_REQ_ARG, BS_RANDOM_SOURCE },
        { "sort", BOS_REQ_ARG, BS_SORT },
        { "output", BOS_REQ_ARG, 'o' },
        { "reverse", BOS_NO_ARG, 'r' },
        { "stable", BOS_NO_ARG, 's' },
        { "batch-size", BOS_REQ_ARG, BS_BATCH },
        { "buffer-size", BOS_REQ_ARG, 'S' },
        { "field-separator", BOS_REQ_ARG, 't' },
        { "temporary-directory", BOS_REQ_ARG, 'T' },
        { "unique", BOS_NO_ARG, 'u' },
        { "zero-terminated", BOS_NO_ARG, 'z' },
        { "parallel", BOS_REQ_ARG, BS_PARALLEL },
        { "help", BOS_NO_ARG, BOS_OPT_HELP },
        { "version", BOS_NO_ARG, BOS_OPT_VERSION },
        { NULL, 0, 0 }
    };
    bos_getopt g;
    char *names = NULL;

    bos_getopt_init (&g, "sort", "bcCdfghik:mMno:rRsS:t:T:uVy::z", longopts, list);
    tc_no_memory = 0;
    int rc = bs_sort (&g, &names);
    bs_debug = 0;
    bos_getopt_free (&g);
    free (names);
    return rc;
}

char *sort_doc[] = {
    "Sort lines in FILEs (or stdin).",
    "",
    "    sort [-zRVbdghnmrufcisM] [-t SEP] [-k KEYDEF] [-o FILE] [-S SIZE] [-T DIR] [FILE...]",
    "",
    "    -n   numeric compare, GNU sort's rules: leading blanks, an optional -,",
    "         digits and one decimal point; anything else compares as zero",
    "    -g   general numeric compare (strtold; supports +, exponent, inf, NaN)",
    "    -h   human numeric compare (SI suffix order)",
    "    -V   version/natural compare",
    "    -R   random compare (shuffle, grouping equal keys)",
    "    --sort=WORD  general-numeric, human-numeric, month, numeric, random",
    "         or version: the same as -g, -h, -M, -n, -R or -V",
    "         --random-source=FILE  seed random ordering from FILE bytes",
    "    -M   month compare (Jan..Dec; unknown names sort before Jan)",
    "    --parallel=N  sort with up to N threads, one per available processor",
    "                  by default (at most 8, or fewer with OMP_NUM_THREADS)",
    "    -S, --buffer-size=SIZE  main memory buffer (b, K, M, G, T... or %;",
    "         K is the default); larger input is sorted in runs on disk",
    "    -T, --temporary-directory=DIR  directory for those runs",
    "         (default $TMPDIR, else /tmp)",
    "    -m, --merge  merge already-sorted inputs",
    "    -b   ignore leading blanks in comparison keys",
    "    -d   dictionary order: compare only blanks and alphanumeric bytes",
    "    -r   reverse",
    "    -u   unique (post-sort, key-aware)",
    "    -f   case-insensitive",
    "    -c   check-only: exit 0 if sorted, 1 otherwise (GNU-style disorder diagnostic)",
    "    -C   check-only, silent: exit 0 if sorted, 1 otherwise (no diagnostic)",
    "    --check[=WORD]  -c for diagnose-first, -C for quiet or silent",
    "    -i   ignore non-printable characters in keys",
    "    -s   stable: preserve input order for equal keys",
    "    -z, --zero-terminated  use NUL as the record delimiter",
    "    -t SEP    field separator (default whitespace runs)",
    "    -k KEYDEF  FIELD[.CHAR][OPTS][,FIELD[.CHAR][OPTS]], 1-based, as GNU sort's:",
    "         a key with letters of its own takes no global ordering option",
    "    -o FILE   write result to FILE",
    "    --debug   underline the part of each line used to sort, and warn",
    "              about questionable usage on standard error (GNU sort)",
    (char *)NULL
};

struct builtin sort_struct = {
    "sort",
    sort_builtin,
    BUILTIN_ENABLED,
    sort_doc,
    "sort [-RVbdghnmrufcisM] [-t SEP] [-k KEYDEF] [-o FILE] [-S SIZE] [-T DIR] [--debug] [FILE...]",
    0
};
