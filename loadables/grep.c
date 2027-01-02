/* grep.c — grep(1) as a bash builtin, held to GNU grep's output.
 *
 * The input is read in 96 KB blocks and searched a block at a time, not a
 * line at a time:
 *   - a pattern with no regex operator (or -F) is a fixed-string search over
 *     the block, using memchr to find candidate bytes;
 *   - a single repeated byte or byte list between literals can be
 *     matched directly when the suffix has an unambiguous start;
 *   - a regular expression is prefiltered by a literal that every match must
 *     contain, found the same way, and regexec runs only on the lines that
 *     carry it;
 *   - a regular expression with no such literal runs regexec line by line.
 * Line numbers are counted only when -n asks for them, byte offsets come
 * from the block's file offset, and -B context is read back out of the
 * block, which keeps the lines before the current one.
 *
 * Dialects: the default is BRE as in GNU grep (\( \) \| \+ \? \{ \} are
 * operators, ( ) | + ? { } are literal), -E is ERE, -F fixed strings, -P
 * PCRE2 (libpcre2-8 >= 10.34). The rules GNU grep applies on top
 * of the regex engine are reproduced from grep 3.11: -w retries a shorter
 * match at the same place and then the next start; -x is a match spanning
 * the line; -m keeps printing trailing context; a NUL makes a file binary
 * (NULs then separate lines, output goes quiet, "binary file matches" goes
 * to stderr unless standard output is /dev/null), and a printed line that
 * is not valid in the locale's
 * encoding is withheld while later lines still print, followed by the same
 * message (none with -I); stdin is left positioned just after the last
 * match for -m, or at its end when grep stopped early. tests/grep-parity.sh
 * holds the output to GNU's.
 *
 * Flags: -E -F -G -P -i -y -v -c -l -L -n -b -o -q -s -H -h -w -x -r -R -a
 * -I -Z -z -m N -e PAT -f FILE -A N -B N -C N -NUM --include --exclude
 * --exclude-dir --binary-files --color.
 *
 * SPDX-License-Identifier: MIT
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
#include <wchar.h>
#include <wctype.h>
#include <langinfo.h>
/* The GNU engine of sed supports counted records and keeps anchor constraints
   on copies of repeated groups: RE_BASHOS_REPEAT_ANCHORS. */
static int bg_repeat_anchors = 1;
#include "sed-regex.h"
#include <fnmatch.h>
#include <dirent.h>
#include <fcntl.h>
#include <stdint.h>
#include <sys/stat.h>
#include <sys/types.h>

/* Required by the grep build selection, including static/cross builds. */
#define PCRE2_CODE_UNIT_WIDTH 8
#include <pcre2.h>
#if PCRE2_MAJOR < 10 || (PCRE2_MAJOR == 10 && PCRE2_MINOR < 34)
#error "grep requires PCRE2 >= 10.34 (invalid UTF subject support)"
#endif

#include "loadables.h"
#include "free-list.h"
#include "grow-array.h"
#include "utility-signal.h"

extern char *this_command_name;
/* The first letter of egrep, fgrep or rgrep when that name was used. */
static char bg_name;
#include "text-ctype.h"
#include "bracket-class.h"
#include "gnu-longopt.h"
#include "stdbuf-mode.h"

/* REG_STARTEND lets regexec see a whole line while matching a part of it,
   so \< and \b know the character before the part and a NUL inside the
   line (-a) is data. Both engines above have it. */
#ifndef REG_STARTEND
#  error "grep needs a regex engine with REG_STARTEND"
#endif

#define BG_BLOCK (96 * 1024)
#define BG_NONE    ((size_t) -2)     /* needle cache: no occurrence ahead */
#define BG_UNKNOWN ((size_t) -1)     /* needle cache: not searched yet */
#define BG_NOHIT   ((size_t) -1)     /* bg_memfind: not found */

typedef struct {
    char *s; size_t n;
    size_t k;                   /* index of its rarest byte */
    const char *file; long line;        /* a pattern read with -f: where from */
} bg_str;

typedef struct bg_set bg_set;

enum bg_color { BG_MS, BG_MC, BG_SL, BG_CX, BG_FN, BG_LN, BG_BN, BG_SE, BG_NCOLORS };

enum bg_mode { BG_FIXED, BG_REGEX, BG_PCRE, BG_REPEAT };

typedef struct {
    int iflag, vflag, cflag, lflag, Lflag, nflag, bflag, oflag, rflag, Rflag;
    int Hflag, hflag, Fflag, Gflag, Eflag, Pflag, qflag, sflag, wflag, xflag;
    int initial_tab, Zflag, zdflag, aflag, Iflag;
    long mflag;
    int skip_dirs, devices, line_buffered; /* devices: 0 default, 1 read, -1 skip */
    int out_errno;           /* why the first failed write to stdout failed */
    int mflag_set;           /* -m N */
    int A, B, ctx;                  /* context lines; ctx: any of -A/-B/-C given */
    struct bg_rule { char *glob; int include; } *rules;
    int n_rules, cap_rules;
    char **excl_dir_globs; int n_excl_dir, cap_excl_dir;
    int delim;                      /* record delimiter: '\n', or NUL with -z */
    int mb;                         /* multibyte locale */
    int used;                       /* something was printed: "--" may be needed (across files, as GNU) */
    const char *group_sep;          /* --group-separator=SEP; NULL: "--" */
    int no_group_sep;               /* --no-group-separator */
    const char *label;              /* --label=LABEL: the name of standard input */
    /* the patterns as given, one arm per -e/-f line or positional pattern */
    bg_str *arms; int n_arms, cap_arms;
    /* the matcher */
    enum bg_mode mode;
    bg_str *needles; int n_needles; /* BG_FIXED: sorted longest first */
    bg_set *set, *xset;             /* many needles, and many wrapped ones, as a tree (NULL: one by one) */
    bg_str *xneedles;               /* the same wrapped in the delimiter (-x, ^lit, lit$) */
    int wrap_l, wrap_r;             /* the wrapped needles carry a delimiter on that side */
    int implicit_dot;               /* -r with no operand: the working directory */
    int n_operands;                 /* file operands; several name each file */
    int stdout_reg;                 /* standard output is a regular file */
    dev_t stdout_dev;
    ino_t stdout_ino;
    int stdout_null;                /* standard output is /dev/null: omit "binary file matches" */
    int fold;                       /* the fixed search folds case bytewise */
    unsigned char lower[256];
    union {
        unsigned char alt[256];     /* the other byte folding to the same */
        unsigned char member[256];  /* BG_REPEAT: bytes in the repeated atom */
    };
    bg_str prefix;                  /* BG_REPEAT: the literal before the atom */
    size_t right;                   /* length of the following literal */
    int plus;                       /* at least one repetition */
    bg_str must;                    /* BG_REGEX: a literal every match contains (n == 0: none) */
    regex_t *unchecked_span;        /* longest span before enforcing copied anchors */
    int verify_selection;           /* GNU falls back to its regex engine to select */
    int nl_safe;                    /* BG_REGEX: no match can hold the delimiter: search whole blocks */
    regex_t *re; int n_re;          /* BG_REGEX: one, or one per arm when that is needed */
    regex_t *re_ns;                 /* the same with REG_NOSUB: a faster yes or no (NULL: none) */
    int as_given;                   /* a misplaced operator is left to the engine: look for no literal */
    int runs_on;                    /* -w: a match may begin where the last one ended (bg_word_runs_on) */
    int covers;                     /* bg_emit is asking what the matches of a selected line cover */
    regex_t *span;                  /* what a match covers, when not as in re (NULL: the same) */
    char *combined;                 /* the PCRE pattern built for -w, freed at the end */
    pcre2_code *pcre; pcre2_match_data *pcre_md;
    pcre2_match_context *pcre_ctx;
    int pcre_utf;                  /* effective mode, including (*UTF) */
    size_t *kw_blk, *kw_line;       /* needle caches: the block scan, the line scan */
    char *ob; size_t on;            /* the output buffer: bash line-buffers stdout, a write per line */
    int color, no_erase, reverse_colors;
    const char *sgr[BG_NCOLORS];
    char *color_env;
    int out_tty;                    /* stdout is a terminal: selected lines appear before the next read */
} bg_opts;

#define BG_OUTBUF (64 * 1024)

#define BG_PCRE_DEFAULT_MATCH_LIMIT 1000000u
#define BG_PCRE_DEFAULT_DEPTH_LIMIT 10000u

static int
bg_parse_count (const char *s, int *out)
{
    char *end = NULL;
    long n;
    errno = 0;
    n = strtol (s, &end, 10);
    if (end == s || *end || n < 0)
        return -1;
    *out = n > INT_MAX ? INT_MAX : (int) n;
    return 0;
}

/* ---------------------------------------------------------------- PCRE2 --- */

static pcre2_match_context *
bg_pcre_match_ctx (void)
{
    pcre2_match_context *ctx = pcre2_match_context_create (NULL);
    if (!ctx) return NULL;
    uint32_t mlim = BG_PCRE_DEFAULT_MATCH_LIMIT;
    uint32_t dlim = BG_PCRE_DEFAULT_DEPTH_LIMIT;
    const char *e;
    if ((e = getenv ("BASHPCRE_MATCH_LIMIT")) && *e)
    {
        unsigned long v = strtoul (e, NULL, 10);
        if (v) mlim = (uint32_t) v;
    }
    if ((e = getenv ("BASHPCRE_DEPTH_LIMIT")) && *e)
    {
        unsigned long v = strtoul (e, NULL, 10);
        if (v) dlim = (uint32_t) v;
    }
    pcre2_set_match_limit (ctx, mlim);
    pcre2_set_depth_limit (ctx, dlim);
    return ctx;
}

static pcre2_code *
bg_pcre_compile (const char *pattern, size_t length, bg_opts *o)
{
    /* GNU grep keeps \d/\w/\s ASCII unless the pattern requests UCP.
       Invalid UTF bytes are barriers, not fatal subject errors. */
    uint32_t flags = PCRE2_DOLLAR_ENDONLY;
    if (o->mb) flags |= PCRE2_UTF | PCRE2_MATCH_INVALID_UTF;
    if (o->iflag)
        flags |= PCRE2_CASELESS;

    int errcode;
    PCRE2_SIZE erroffset;
    pcre2_code *code = pcre2_compile ((PCRE2_SPTR) pattern,
                                      length,
                                      flags, &errcode, &erroffset, NULL);
    if (code) {
        uint32_t effective;
        pcre2_pattern_info (code, PCRE2_INFO_ALLOPTIONS, &effective);
        o->pcre_utf = !!(effective & PCRE2_UTF);
        /* A leading (*UTF) can enable UTF in the C locale too. Enabling
           invalid-subject support unconditionally would force byte patterns
           into UTF mode, so recompile only when the pattern requested it. */
        if ((effective & PCRE2_UTF) && !(flags & PCRE2_MATCH_INVALID_UTF)) {
            pcre2_code_free (code);
            code = pcre2_compile ((PCRE2_SPTR) pattern, length,
                                  flags | PCRE2_MATCH_INVALID_UTF,
                                  &errcode, &erroffset, NULL);
        }
    }
    if (!code)
    {
        char buf[256];
        int nmsg;
        /* The compile message is the PCRE2 text alone. No offset clause. */
        (void) erroffset;
        buf[0] = '\0';
        nmsg = pcre2_get_error_message (errcode, (PCRE2_UCHAR *) buf, sizeof buf);
        if (nmsg < 0)
            builtin_error ("internal PCRE2 error %d", errcode);
        else
            builtin_error ("%s", buf);
    }
    return code;
}

static int
bg_pcre_exec (const bg_opts *o, const char *line, size_t llen,
              size_t start, uint32_t match_opts, regmatch_t *m)
{
    /* Keep GNU's invalid starting-offset error even though
       MATCH_INVALID_UTF otherwise accepts continuation-byte offsets. */
    int rc = o->pcre_utf && start && start < llen
             && ((unsigned char) line[start] & 0xC0) == 0x80
        ? PCRE2_ERROR_BADUTFOFFSET
        : pcre2_match (o->pcre, (PCRE2_SPTR) line, llen, start,
                        match_opts, o->pcre_md, o->pcre_ctx);
    if (rc == PCRE2_ERROR_NOMATCH)
        return 0;
    if (rc < 0)
    {
        char buf[128];
        pcre2_get_error_message (rc, (PCRE2_UCHAR *) buf, sizeof buf);
        builtin_error ("PCRE match error: %s", buf);
        return -1;
    }
    PCRE2_SIZE *ovec = pcre2_get_ovector_pointer (o->pcre_md);
    m->rm_so = (regoff_t) ovec[0];
    m->rm_eo = (regoff_t) ovec[1];
    return 1;
}
/* ------------------------------------------------------- byte helpers --- */

static long
bg_memcount (const char *p, size_t n, int c)
{
    long k = 0;
    const char *e = p + n;
    while (p < e && (p = memchr (p, c, (size_t) (e - p))))
    {
        k++;
        p++;
    }
    return k;
}

/* How common a byte is in text, roughly (space and e t a o i n most): the
   search scans for the needle's rarest byte, so that a needle with a digit
   or punctuation in it makes memchr do nearly all the work. */
static unsigned char
bg_freq (unsigned char c)
{
    static const char *order = " etaoinshrdlcumwfgypbvkjxqz";
    if (c >= 'A' && c <= 'Z') c = (unsigned char) (c - 'A' + 'a');
    const char *q = (c < 0x80) ? strchr (order, c) : NULL;
    if (q && c) return (unsigned char) (100 - (q - order) * 3);
    if (c >= '0' && c <= '9') return 30;
    if (c >= 0x80) return 25;
    if (c == '\n' || c == '\t') return 40;
    return 10;
}

static void
bg_set_rare (bg_str *nd)
{
    nd->k = 0;
    for (size_t i = 1; i < nd->n; i++)
        if (bg_freq ((unsigned char) nd->s[i]) < bg_freq ((unsigned char) nd->s[nd->k])) nd->k = i;
}

/* NEEDLE[NLEN] equals HAY[..NLEN], folding case when the search folds. */
static int
bg_eq (const bg_opts *o, const char *hay, const char *needle, size_t nlen)
{
    if (!o->fold)
        return memcmp (hay, needle, nlen) == 0;
    for (size_t k = 0; k < nlen; k++)
        if (o->lower[(unsigned char) hay[k]] != o->lower[(unsigned char) needle[k]])
            return 0;
    return 1;
}

/* The leftmost occurrence of ND in HAY[HLEN] starting at or after FROM, or
   BG_NOHIT. memchr finds the candidates by the needle's rarest byte (both
   cases of it when folding, the second looked for only up to the first),
   and the rest is compared; there is no set-up per call, so a search that
   restarts at every matching line costs nothing extra. */
static size_t
bg_memfind (const bg_opts *o, const char *hay, size_t hlen, size_t from, const bg_str *nd)
{
    size_t nlen = nd->n, k = nd->k;
    if (from > hlen) return BG_NOHIT;
    if (nlen == 0) return from;
    if (nlen > hlen - from) return BG_NOHIT;
    if (nlen == 1 && !o->fold)
    {
        const char *hit = memchr (hay + from, *nd->s, hlen - from);
        return hit ? (size_t) (hit - hay) : BG_NOHIT;
    }
    unsigned char c0 = (unsigned char) nd->s[k], c1 = c0;
    size_t other = k ? 0 : nlen - 1;
    if (o->fold) { c0 = o->lower[c0]; c1 = o->alt[c0]; }
    const char *p = hay + from + k, *end = hay + hlen - nlen + 1 + k;
    while (p < end)
    {
        const char *q = memchr (p, c0, (size_t) (end - p));
        if (!q) q = end;
        if (c1 != c0)
        {
            const char *r = memchr (p, c1, (size_t) (q - p));
            if (r) q = r;
        }
        if (q == end) return BG_NOHIT;
        /* Check another byte before comparing the entire string. */
        const char *match = q - k;
        if ((o->fold || match[other] == nd->s[other]) && bg_eq (o, match, nd->s, nlen))
            return (size_t) (match - hay);
        p = q + 1;
    }
    return BG_NOHIT;
}

/* ---- many needles at once ---- */

/* The needles as one tree of their bytes, so that a place in the text is
   looked at once and not once for each needle. A branch ends where only one
   needle is left; the rest of that one is compared. The branches are in one
   hash table, by the node they leave and their byte. */
typedef struct {
    uint32_t from, to;          /* the nodes; TO is 0 where there is no branch */
    uint32_t key;               /* the needle that ends (or is the only one left) at TO, from 1 */
    unsigned char byte, only;
} bg_branch;

struct bg_set {
    const unsigned char *fold;  /* the case table, or NULL */
    unsigned char *text;        /* the needles, folded */
    struct bg_key { const unsigned char *s; size_t n; } *keys;
    bg_branch *branches; size_t mask;
    bg_branch first[256];       /* from the root, by the byte as it is in the text */
    unsigned char pair[256][32];        /* the first two bytes a needle can have there */
    int one;                    /* the only byte needles begin with, or -1 */
    int empty;                  /* one needle is empty */
};

#ifndef BG_SET_MIN
#define BG_SET_MIN 4            /* fewer needles are searched one by one */
#endif
#ifndef BG_SET_FEW
#define BG_SET_FEW 16           /* so few are searched one by one in a block: memchr is faster there */
#endif
#define BG_SET_NODES (16u * 1024 * 1024)

static int
bg_key_cmp (const void *a, const void *b)
{
    const struct bg_key *x = a, *y = b;
    int c = memcmp (x->s, y->s, x->n < y->n ? x->n : y->n);
    return c ? c : (x->n > y->n) - (x->n < y->n);
}

static size_t
bg_set_slot (const bg_set *set, uint32_t from, unsigned char byte)
{
    uint64_t h = (((uint64_t) from << 8) | byte) * 0x9E3779B97F4A7C15ull;
    size_t i = (size_t) (h >> 32) & set->mask;
    while (set->branches[i].to && (set->branches[i].from != from || set->branches[i].byte != byte))
        i = (i + 1) & set->mask;
    return i;
}

static void
bg_set_free (bg_set *set)
{
    if (!set) return;
    free (set->text); free (set->keys); free (set->branches); free (set);
}

/* The tree of N needles, or NULL when there is no memory for it: they are
   then searched one by one. */
static bg_set *
bg_set_make (const bg_opts *o, const bg_str *needles, int n)
{
    size_t total = 0, nodes = 1, size = 16, k = 0;
    size_t *upto = NULL;
    bg_set *set = calloc (1, sizeof *set);
    if (!set) return NULL;
    set->fold = o->fold ? o->lower : NULL;
    for (int i = 0; i < n; i++) total += needles[i].n;
    set->text = malloc (total + 1);
    set->keys = malloc ((size_t) n * sizeof *set->keys);
    upto = malloc ((size_t) n * sizeof *upto);
    if (!set->text || !set->keys || !upto) goto none;
    total = 0;
    for (int i = 0; i < n; i++)
    {
        unsigned char *t = set->text + total;
        for (size_t j = 0; j < needles[i].n; j++)
        {
            unsigned char c = (unsigned char) needles[i].s[j];
            t[j] = set->fold ? set->fold[c] : c;
        }
        total += needles[i].n;
        if (needles[i].n) set->keys[k++] = (struct bg_key) { t, needles[i].n };
        else set->empty = 1;
    }
    qsort (set->keys, k, sizeof *set->keys, bg_key_cmp);
    size_t unique = 0;
    for (size_t i = 0; i < k; i++)
        if (!unique || bg_key_cmp (&set->keys[unique - 1], &set->keys[i])) set->keys[unique++] = set->keys[i];
    /* How far a needle goes in the tree: one byte beyond what it shares
       with a neighbour in the order. */
    size_t before = 0;
    for (size_t i = 0; i < unique; i++)
    {
        size_t shared = 0;
        const struct bg_key *a = &set->keys[i], *b = a + 1;
        if (i + 1 < unique)
            while (shared < a->n && shared < b->n && a->s[shared] == b->s[shared]) shared++;
        size_t far = (shared > before ? shared : before) + 1;
        upto[i] = far < a->n ? far : a->n;
        nodes += upto[i];
        if (nodes > BG_SET_NODES) goto none;
        before = shared;
    }
    while (size < nodes * 2) size *= 2;
    set->mask = size - 1;
    if (!(set->branches = calloc (size, sizeof *set->branches))) goto none;
    uint32_t last = 0;
    for (size_t i = 0; i < unique; i++)
    {
        uint32_t at = 0;
        bg_branch *b = NULL;
        for (size_t j = 0; j < upto[i]; j++)
        {
            b = &set->branches[bg_set_slot (set, at, set->keys[i].s[j])];
            if (!b->to) *b = (bg_branch) { .from = at, .to = ++last, .byte = set->keys[i].s[j] };
            at = b->to;
        }
        b->key = (uint32_t) i + 1;
        b->only = upto[i] < set->keys[i].n;
    }
    int begins = 0;
    for (int c = 0; c < 256; c++)
    {
        unsigned char f = set->fold ? set->fold[c] : (unsigned char) c;
        const bg_branch *b = &set->branches[bg_set_slot (set, 0, f)];
        if (!b->to) continue;
        set->first[c] = *b;
        set->one = c; begins++;
        for (int d = 0; d < 256; d++)
        {
            unsigned char g = set->fold ? set->fold[d] : (unsigned char) d;
            int can = b->only ? set->keys[b->key - 1].s[1] == g
                              : b->key || set->branches[bg_set_slot (set, b->to, g)].to;
            if (can) set->pair[c][d >> 3] |= (unsigned char) (1 << (d & 7));
        }
    }
    if (begins != 1) set->one = -1;
    free (upto);
    return set;
none:
    free (upto);
    bg_set_free (set);
    return NULL;
}

/* The longest needle at P[N] that is shorter than BELOW: its length, or -1.
   How far the tree was followed is added to *WORK. */
static ssize_t
bg_set_at (const bg_set *set, const char *p, size_t n, size_t below, size_t *work)
{
    ssize_t best = set->empty && below ? 0 : -1;
    if (!n) return best;
    const bg_branch *b = &set->first[(unsigned char) p[0]];
    for (size_t depth = 1; b->to; depth++)
    {
        ++*work;
        if (b->only)
        {
            const struct bg_key *key = &set->keys[b->key - 1];
            if (key->n > n || key->n >= below) break;
            if (!set->fold)
                return memcmp (p + depth, key->s + depth, key->n - depth) ? best : (ssize_t) key->n;
            while (depth < key->n && set->fold[(unsigned char) p[depth]] == key->s[depth]) depth++, ++*work;
            return depth == key->n ? (ssize_t) depth : best;
        }
        if (depth >= below) break;
        if (b->key) best = (ssize_t) depth;
        if (depth == n) break;
        unsigned char c = (unsigned char) p[depth];
        b = &set->branches[bg_set_slot (set, b->to, set->fold ? set->fold[c] : c)];
    }
    return best;
}

/* bg_kw_find with the tree. Where every place in the text begins like long
   needles do, each is followed far for nothing: -1 when *WORK has become
   more than MOST. */
static int
bg_set_find (const bg_set *set, const char *hay, size_t hlen, size_t from, size_t *at, size_t *len, size_t *work, size_t most)
{
    for (size_t i = from; i <= hlen; i++)
    {
        if (!set->empty)
        {
            if (set->one >= 0)
            {
                const char *q = i < hlen ? memchr (hay + i, set->one, hlen - i) : NULL;
                if (!q) return 0;
                i = (size_t) (q - hay);
            }
            else
                while (i < hlen && !set->first[(unsigned char) hay[i]].to) i++;
            if (i >= hlen) return 0;
            if (i + 1 < hlen)
            {
                unsigned char d = (unsigned char) hay[i + 1];
                if (!(set->pair[(unsigned char) hay[i]][d >> 3] & (1 << (d & 7)))) continue;
            }
        }
        ssize_t n = bg_set_at (set, hay + i, hlen - i, (size_t) -1, work);
        if (n >= 0) { *at = i; *len = (size_t) n; return 1; }
        if (*work > most) return -1;
    }
    return 0;
}

/* A set of needles searched over one haystack: NEXT caches where each
   needle occurs next, so a needle is searched once per occurrence rather
   than once per call (with many needles and one frequent, a fresh search
   per call would be quadratic). */
typedef struct {
    const char *hay; size_t hlen; size_t *next;
    int block;                  /* HAY is a block, not a line */
    int one_by_one;             /* the tree is too slow for this block */
    int was_slow;               /* and was for the one before */
    size_t work;                /* bytes followed in the tree in this block */
} bg_kw;

/* The leftmost, then longest, occurrence of any of the N needles in
   HAY[HLEN] at or after FROM: 1 with the position and length, or 0. Needles are sorted
   longest first, so the first at a position is the longest. */
static int
bg_kw_find (const bg_opts *o, bg_kw *kw, const bg_str *needles, int n,
            const char *hay, size_t hlen, size_t from, size_t *at, size_t *len)
{
    const bg_set *set = needles == o->needles ? o->set : o->xset;
    if (set && !kw->one_by_one && !(kw->block && n <= BG_SET_FEW))
    {
        size_t most = hlen * (size_t) (n > 256 ? n / 16 : 16);
        if (kw->was_slow) most /= 4;
        int found = bg_set_find (set, hay, hlen, from, at, len, &kw->work, most + 4096);
        if (found >= 0) return found;
        kw->one_by_one = 1;
    }
    if (kw->hay != hay || kw->hlen != hlen)
    {
        kw->hay = hay; kw->hlen = hlen;
        for (int i = 0; i < n; i++) kw->next[i] = BG_UNKNOWN;
    }
    size_t best = BG_NOHIT, blen = 0;
    for (int i = 0; i < n; i++)
    {
        size_t p = kw->next[i];
        if (p == BG_UNKNOWN || (p != BG_NONE && p < from))
        {
            p = bg_memfind (o, hay, hlen, from, &needles[i]);
            kw->next[i] = (p == BG_NOHIT) ? BG_NONE : p;
        }
        if (p == BG_NONE) continue;
        if (best == BG_NOHIT || p < best) { best = p; blen = needles[i].n; }
    }
    if (best == BG_NOHIT) return 0;
    *at = best; *len = blen;
    return 1;
}

/* ------------------------------------------------- locale: -w and UTF-8 --- */

/* Is the character starting at LINE[POS] a word constituent (alnum or _)?
   In a multibyte locale a multibyte character is decoded, as GNU does;
   an invalid sequence is not a word constituent. */
static int
bg_wordchar_at (const bg_opts *o, const char *line, size_t llen, size_t pos)
{
    if (pos >= llen) return 0;
    unsigned char c = (unsigned char) line[pos];
    if (!o->mb || c < 0x80) return isalnum (c) || c == '_';
    wchar_t wc; mbstate_t st; memset (&st, 0, sizeof st);
    size_t k = mbrtowc (&wc, line + pos, llen - pos, &st);
    if (k == (size_t) -1 || k == (size_t) -2 || k == 0) return 0;
    return iswalnum ((wint_t) wc) || wc == L'_';
}

/* Is the character ending at LINE[POS] (the one before POS) a word
   constituent? */
static int
bg_wordchar_before (const bg_opts *o, const char *line, size_t pos)
{
    if (pos == 0) return 0;
    unsigned char c = (unsigned char) line[pos - 1];
    if (!o->mb || c < 0x80) return isalnum (c) || c == '_';
    for (size_t k = 1; k <= (size_t) MB_CUR_MAX && k <= pos; k++)
    {
        wchar_t wc; mbstate_t st; memset (&st, 0, sizeof st);
        if (mbrtowc (&wc, line + pos - k, k, &st) == k)
            return iswalnum ((wint_t) wc) || wc == L'_';
    }
    return 0;
}

/* Does P[N] hold a byte sequence that is not a character of the locale?
   (Only asked in a multibyte locale; GNU then treats the file as binary.) */
static int
bg_encoding_error (const bg_opts *o, const char *p, size_t n)
{
    if (!o->mb) return 0;
    mbstate_t st; memset (&st, 0, sizeof st);
    size_t i = 0;
    while (i < n)
    {
        if ((unsigned char) p[i] < 0x80)
        {
            uint64_t w;
            while (i + 8 <= n && (memcpy (&w, p + i, 8), !(w & 0x8080808080808080ull))) i += 8;
            if (i < n && (unsigned char) p[i] < 0x80) { i++; continue; }
            if (i >= n) break;
        }
        size_t k = mbrtowc (NULL, p + i, n - i, &st);
        if (k == (size_t) -1 || k == (size_t) -2) return 1;
        i += k ? k : 1;
    }
    return 0;
}

/* ------------------------------------------------------ pattern analysis --- */

/* One arm of the pattern set is classified in its dialect: a pure literal
   (no operator: the unescaped bytes become a needle), or a regex with the
   longest run of literal bytes every match must contain (the prefilter).
   The analysis is conservative: anything not understood ends the run
   without adding to it, which can only shorten the must, never make it
   wrong. */
typedef struct {
    int ere;
    char *run; size_t rn;       /* the current literal run */
    char *best; size_t bn;      /* the longest run so far */
    int ops;                    /* an operator was seen: not a pure literal */
    int backref;                /* \1..\9 present */
    size_t prev_lit;            /* byte length of the previous literal atom */
} bg_ana;

static void bg_ana_end (bg_ana *a)
{
    if (a->rn > a->bn) { memcpy (a->best, a->run, a->rn); a->bn = a->rn; }
    a->rn = 0; a->prev_lit = 0;
}
static void bg_ana_lit (bg_ana *a, char c) { a->run[a->rn++] = c; a->prev_lit = 1; }
static size_t
bg_char_len (const char *p, size_t n)
{
    size_t len = 1;
    if ((unsigned char) *p >= 0x80 && MB_CUR_MAX > 1)
    {
        mbstate_t state = {0};
        size_t used = mbrlen (p, n, &state);
        if (used > 0 && used <= n) len = used;
    }
    return len;
}

static size_t
bg_ana_char (bg_ana *a, const char *p, size_t n)
{
    size_t len = bg_char_len (p, n);
    memcpy (a->run + a->rn, p, len);
    a->rn += len;
    a->prev_lit = len;
    return len;
}
static void bg_ana_op (bg_ana *a) { a->ops = 1; bg_ana_end (a); }
/* A quantifier on the previous atom; an optional one takes it out of the run. */
static void bg_ana_quant (bg_ana *a, int optional)
{
    a->ops = 1;
    if (optional) a->rn -= a->prev_lit;
    bg_ana_end (a);
}

/* Skip the bracket expression opening at P[I]; the index after it. */
static size_t
bg_skip_bracket (const char *p, size_t n, size_t i)
{
    size_t j = i + 1;
    if (j < n && p[j] == '^') j++;
    if (j < n && p[j] == ']') j++;
    while (j < n && p[j] != ']')
    {
        if (p[j] == '[' && j + 1 < n
            && (p[j + 1] == ':' || p[j + 1] == '.' || p[j + 1] == '='))
        {
            char dl = p[j + 1];
            j += 2;
            while (j + 1 < n && !(p[j] == dl && p[j + 1] == ']')) j++;
            j = (j + 1 < n) ? j + 2 : n;
        }
        else j++;
    }
    return j < n ? j + 1 : n;
}

/* The index of the token closing the group opened at P[I] ("(" in ERE,
   "\(" in BRE), or N when unbalanced. */
static size_t
bg_group_close (const char *p, size_t n, size_t i, int ere)
{
    int depth = 0;
    for (size_t j = i; j < n; )
    {
        if (p[j] == '\\' && j + 1 < n)
        {
            if (!ere && p[j + 1] == '(') depth++;
            else if (!ere && p[j + 1] == ')' && --depth == 0) return j;
            j += 2; continue;
        }
        if (p[j] == '[') { j = bg_skip_bracket (p, n, j); continue; }
        if (ere && p[j] == '(') depth++;
        else if (ere && p[j] == ')' && --depth == 0) return j;
        j++;
    }
    return n;
}

/* Is there an alternation at the top level of P[I..E)? */
static int
bg_has_alt (const char *p, size_t e, size_t i, int ere)
{
    int depth = 0;
    for (size_t j = i; j < e; )
    {
        if (p[j] == '\\' && j + 1 < e)
        {
            if (!ere)
            {
                if (p[j + 1] == '(') depth++;
                else if (p[j + 1] == ')') depth--;
                else if (p[j + 1] == '|' && depth == 0) return 1;
            }
            j += 2; continue;
        }
        if (p[j] == '[') { j = bg_skip_bracket (p, e, j); continue; }
        if (ere)
        {
            if (p[j] == '(') depth++;
            else if (p[j] == ')') depth--;
            else if (p[j] == '|' && depth == 0) return 1;
        }
        j++;
    }
    return 0;
}

/* Parse an interval body at P[I] (after "{" or "\{"): the index after the
   closing brace, or 0 when it is not one. *OPTIONAL: the minimum is 0. */
static size_t
bg_interval (const char *p, size_t n, size_t i, int ere, int *optional)
{
    size_t j = i; long lo = -1;
    if (j < n && p[j] >= '0' && p[j] <= '9')
    {
        lo = 0;
        while (j < n && p[j] >= '0' && p[j] <= '9') lo |= p[j++] != '0';
    }
    if (j < n && p[j] == ',')
    {
        j++;
        if (lo < 0) lo = 0;
        while (j < n && p[j] >= '0' && p[j] <= '9') j++;
    }
    if (lo < 0) return 0;
    if (ere)
    {
        if (j < n && p[j] == '}') { *optional = lo == 0; return j + 1; }
        return 0;
    }
    if (j + 1 < n && p[j] == '\\' && p[j + 1] == '}') { *optional = lo == 0; return j + 2; }
    return 0;
}

static void bg_ana_seq (bg_ana *a, const char *p, size_t e, size_t i);

/* A group with content P[CS..CE) whose closing token ends at AFTER: the
   index to continue from. A quantified group is not required as a whole
   and is skipped; one with an alternation inside contributes nothing. */
static size_t
bg_ana_group (bg_ana *a, const char *p, size_t e, size_t cs, size_t ce, size_t after)
{
    int ere = a->ere;
    bg_ana_op (a);
    if (ce >= e) return e;
    size_t q = after;
    if (q < e)
    {
        int opt = 0; size_t j;
        if (ere && (p[q] == '*' || p[q] == '+' || p[q] == '?')) return q + 1;
        if (ere && p[q] == '{') { j = bg_interval (p, e, q + 1, 1, &opt); return j ? j : q + 1; }
        if (!ere && p[q] == '*') return q + 1;
        if (!ere && q + 1 < e && p[q] == '\\' && (p[q + 1] == '+' || p[q + 1] == '?')) return q + 2;
        if (!ere && q + 1 < e && p[q] == '\\' && p[q + 1] == '{')
        { j = bg_interval (p, e, q + 2, 0, &opt); return j ? j : q + 2; }
    }
    if (!bg_has_alt (p, ce, cs, ere)) bg_ana_seq (a, p, ce, cs);
    bg_ana_end (a);
    return after;
}

/* Analyze the sequence P[I..E), which has no top-level alternation. */
static void
bg_ana_seq (bg_ana *a, const char *p, size_t e, size_t i)
{
    int ere = a->ere;
    size_t start = i;
    while (i < e)
    {
        char c = p[i];
        if (c == '\\')
        {
            if (i + 1 >= e) { bg_ana_op (a); i++; continue; }   /* trailing \: regcomp will say */
            char d = p[i + 1];
            if (!ere && d == '(')
            {
                size_t j = bg_group_close (p, e, i, 0);
                i = bg_ana_group (a, p, e, i + 2, j, j < e ? j + 2 : e);
                continue;
            }
            if (!ere && (d == ')' || d == '|')) { bg_ana_op (a); i += 2; continue; }
            if (!ere && d == '{')
            {
                int opt = 0; size_t j = bg_interval (p, e, i + 2, 0, &opt);
                bg_ana_quant (a, j ? opt : 1); i = j ? j : i + 2; continue;
            }
            if (!ere && (d == '+' || d == '?')) { bg_ana_quant (a, d == '?'); i += 2; continue; }
            if (d >= '1' && d <= '9') { a->backref = 1; bg_ana_op (a); i += 2; continue; }
            if (strchr ("<>bBwWsS`'", d)) { bg_ana_op (a); i += 2; continue; }
            i += 1 + bg_ana_char (a, p + i + 1, e - i - 1);
            continue;
        }
        if (c == '[') { size_t j = bg_skip_bracket (p, e, i); bg_ana_op (a); i = j; continue; }
        if (c == '.') { bg_ana_op (a); i++; continue; }
        if (ere)
        {
            if (c == '(') { size_t j = bg_group_close (p, e, i, 1); i = bg_ana_group (a, p, e, i + 1, j, j < e ? j + 1 : e); continue; }
            if (c == ')' || c == '|' || c == '^' || c == '$') { bg_ana_op (a); i++; continue; }
            if (c == '*' || c == '?') { bg_ana_quant (a, 1); i++; continue; }
            if (c == '+') { bg_ana_quant (a, 0); i++; continue; }
            if (c == '{')
            {
                int opt = 0; size_t j = bg_interval (p, e, i + 1, 1, &opt);
                bg_ana_quant (a, j ? opt : 1); i = j ? j : i + 1; continue;
            }
            i += bg_ana_char (a, p + i, e - i);
            continue;
        }
        /* BRE: * is literal at the start of an expression (or after its ^),
           ^ is an anchor only at the start, $ only at the end */
        if (c == '*')
        {
            if (i == start || (i == start + 1 && p[start] == '^')) bg_ana_lit (a, c);
            else bg_ana_quant (a, 1);
            i++; continue;
        }
        if (c == '^') { if (i == start) bg_ana_op (a); else bg_ana_lit (a, c); i++; continue; }
        if (c == '$') { if (i + 1 == e) bg_ana_op (a); else bg_ana_lit (a, c); i++; continue; }
        i += bg_ana_char (a, p + i, e - i);
    }
}

/* Classify ARM: returns 1 for a pure literal with its bytes in *LIT, else
   0 with the must in *MUST (n == 0 when none is known). Both point into
   freshly allocated memory owned by the caller. A literal may be anchored:
   *BOL for a leading ^, *EOL for a trailing $. */
static int
bg_analyze (const bg_str *arm, int ere, bg_str *lit, bg_str *must, int *backref, int *bol, int *eol)
{
    bg_ana a = {0};
    a.ere = ere;
    a.run = malloc (arm->n + 1); a.best = malloc (arm->n + 1);
    lit->s = must->s = NULL; lit->n = must->n = 0; *backref = 0; *bol = *eol = 0;
    if (!a.run || !a.best) { free (a.run); free (a.best); return 0; }
    size_t i = 0, e = arm->n;
    if (bg_has_alt (arm->s, arm->n, 0, ere)) a.ops = 1;
    else
    {
        /* the anchors at the ends are taken off first: what is left may be
           a literal the fixed search can find wrapped in the delimiter */
        if (e > 0 && arm->s[0] == '^') { *bol = 1; i = 1; }
        if (e > i && arm->s[e - 1] == '$')
        {
            size_t bs = 0;
            while (e - 1 - bs > i && arm->s[e - 2 - bs] == '\\') bs++;
            if (bs % 2 == 0) { *eol = 1; e--; }
        }
        bg_ana_seq (&a, arm->s, e, i);
        if (a.ops) *bol = *eol = 0;
    }
    *backref = a.backref;
    if (!a.ops)
    {
        lit->s = a.run; lit->n = a.rn;
        free (a.best);
        return 1;
    }
    bg_ana_end (&a);
    must->s = a.best; must->n = a.bn;
    bg_set_rare (must);
    free (a.run);
    return 0;
}

/* Length of the anchor at P[I] of an ERE, or 0: ^ $ \< \> \b \B \` \'. */
static size_t
bg_ere_anchor (const bg_str *arm, size_t i)
{
    if (arm->s[i] == '^' || arm->s[i] == '$') return 1;
    return arm->s[i] == '\\' && i + 1 < arm->n && strchr ("<>bB`'", arm->s[i + 1]) ? 2 : 0;
}

/* Does GNU grep leave this ERE to the regex engine alone? Its own matcher
   has no back-references, and in a multibyte locale no word anchors, \w or \s, classes, equivalence classes, or ranges but digits. */
static int
bg_ere_engine_only (const bg_opts *o, const bg_str *arm)
{
    const char *p = arm->s;
    for (size_t i = 0, e = arm->n; i < e; )
    {
        if (p[i] == '\\' && i + 1 < e)
        {
            if (p[i + 1] >= '1' && p[i + 1] <= '9') return 1;
            if (o->mb && strchr ("<>bBwWsS", p[i + 1])) return 1;
            i += 2;
        }
        else if (p[i] == '[')
        {
            size_t end = bg_skip_bracket (p, e, i);
            for (size_t k = i + 1; o->mb && k + 1 < end; k++)
            {
                if (p[k] == '[' && strchr (":.=", p[k + 1])) return 1;
                if (p[k] == '-' && k > i + 1 && k + 2 < end
                    && !(isdigit ((unsigned char) p[k - 1]) && isdigit ((unsigned char) p[k + 1]))) return 1;
            }
            i = end;
        }
        else i++;
    }
    return 0;
}

/* GNU grep lets a repetition operator stand at the start of an ERE, with a
   warning, or after an anchor. Choosing lines, it repeats nothing, or the
   anchor: ^*a is a with or without ^, so any a. A { that opens no interval
   is an ordinary character. Return ARM in those terms, or NULL when it has
   no such operator. */
static char *
bg_ere_plain (const bg_str *arm)
{
    size_t i = 0, e = arm->n, o = 0, anchor = 0;
    enum { INSIDE, START, ANCHOR } at = START;
    int leading = 1, changed = 0;
    char *out = malloc (e * 2 + 1);
    if (!out) return NULL;
    while (i < e)
    {
        char c = arm->s[i];
        if (at != INSIDE && (c == '*' || c == '+' || c == '?' || c == '{'))
        {
            int optional = c != '+';
            size_t j = c == '{' ? bg_interval (arm->s, e, i + 1, 1, &optional) : i + 1;
            changed = 1;
            if (!j)
            {
                i++;
                out[o++] = '\\'; out[o++] = c;
                at = INSIDE; leading = 0;
                continue;
            }
            if (leading)
            {
                if (c == '{') fprintf (stderr, "grep: warning: {...} at start of expression\n");
                else fprintf (stderr, "grep: warning: %c at start of expression\n", c);
            }
            if (at == ANCHOR && optional) o = anchor;
            i = j;
            continue;
        }
        size_t k = bg_ere_anchor (arm, i);
        if (k) { anchor = o; at = ANCHOR; }
        else
        {
            k = c == '[' ? bg_skip_bracket (arm->s, e, i) - i : c == '\\' && i + 1 < e ? 2 : 1;
            leading = c == '(' || c == '|';
            at = leading ? START : INSIDE;
        }
        memcpy (out + o, arm->s + i, k);
        o += k; i += k;
    }
    out[o] = '\0';
    if (!changed) { free (out); return NULL; }
    return out;
}

/* Split ARM at its top-level alternations into PIECES (at most N): the
   count. "foo|bar" (-E) or "foo\|bar" are two literal needles, as in GNU. */
static int
bg_split_alt (const bg_str *arm, int ere, bg_str *pieces, int n)
{
    const char *p = arm->s; size_t e = arm->n, i = 0, s = 0;
    int k = 0, depth = 0;
    while (i <= e)
    {
        int cut = (i == e);
        if (!cut)
        {
            if (p[i] == '\\' && i + 1 < e)
            {
                if (!ere && p[i + 1] == '(') depth++;
                else if (!ere && p[i + 1] == ')') depth--;
                else if (!ere && p[i + 1] == '|' && depth == 0) cut = 2;
                if (!cut) { i += 2; continue; }
            }
            else if (p[i] == '[') { i = bg_skip_bracket (p, e, i); continue; }
            else if (ere && p[i] == '(') depth++;
            else if (ere && p[i] == ')') depth--;
            else if (ere && p[i] == '|' && depth == 0) cut = 1;
            if (!cut) { i++; continue; }
        }
        if (k == n) return -1;
        pieces[k].s = (char *) p + s; pieces[k].n = i - s; k++;
        i += cut == 2 ? 2 : 1;
        s = i;
    }
    return k;
}

/* Could a match of ARM hold the record delimiter? If not, a block can be
   searched with one regexec: under REG_NEWLINE . and [^...] exclude the
   newline, so what is left is a literal newline, \s, \W, and a bracket
   expression with a class, a collating element, or a range that may reach
   the newline. With -z (NUL records) [^...] matches NUL, so: yes. */
static int
bg_can_match_delim (const bg_str *arm, int delim)
{
    const char *p = arm->s; size_t n = arm->n;
    if (delim == '\0') return 1;
    for (size_t i = 0; i < n; )
    {
        char c = p[i];
        if (c == '\n') return 1;
        if (c == '\\')
        {
            if (i + 1 >= n) return 1;
            char d = p[i + 1];
            if (d == 's' || d == 'W' || d == '\n') return 1;
            i += 2; continue;
        }
        if (c == '[')
        {
            size_t j = i + 1, end = bg_skip_bracket (p, n, i);
            if (j < n && p[j] == '^') { i = end; continue; }
            for (size_t k = j; k + 1 < end; k++)
            {
                unsigned char b = (unsigned char) p[k];
                if (b == '\n') return 1;
                if (b == '[' && (p[k + 1] == ':' || p[k + 1] == '.' || p[k + 1] == '=')) return 1;
                if (b == '-' && k > j && k + 2 < end)
                {
                    unsigned char lo = (unsigned char) p[k - 1], hi = (unsigned char) p[k + 1];
                    if (lo < 0x20 || hi < 0x20 || lo == '[' || hi == '[') return 1;
                }
            }
            i = end; continue;
        }
        i++;
    }
    return 0;
}

/* A fixed string as a BRE: for the fixed-string arms that must run through
   the regex engine (a case-folded search the byte table cannot do). */
static char *
bg_fixed_to_bre (const bg_str *s)
{
    char *out = malloc (s->n * 2 + 1);
    if (!out) return NULL;
    size_t k = 0;
    for (size_t i = 0; i < s->n; i++)
    {
        if (strchr ("\\.[*^$", s->s[i])) out[k++] = '\\';
        out[k++] = s->s[i];
    }
    out[k] = '\0';
    return out;
}

/* ------------------------------------------------ matching within a line --- */

/* regexec over LINE[START..END) with the rest of the line as context. DELIM
   tells the fallback path whether START is a line start (the block search
   starts at one; -o and -w resume mid-line), so ^ can match there. */
static int
bg_re_exec (const regex_t *re, char *line, size_t llen, size_t start, size_t end,
            int eflags, regmatch_t *m, int delim)
{
    (void) llen; (void) delim;
    m->rm_so = (regoff_t) start; m->rm_eo = (regoff_t) end;
    return regexec (re, line, 1, m, eflags | REG_STARTEND) == 0;
}

/* Every prefix ending within the same run of repeated bytes would
   try the same suffix. Its first byte is outside the set, so the whole
   run must be consumed. On failure skip those overlapping prefixes. */
static int
bg_repeat_search (const bg_opts *o, char *buf, size_t start, size_t end, regmatch_t *m)
{
    size_t left = o->prefix.n;
    const char *suffix = o->arms[0].s + o->arms[0].n - o->right;
    while (start < end && end - start >= left + o->plus + o->right)
    {
        size_t limit = end - o->right - o->plus;
        char *p = memchr (buf + start, *o->prefix.s, limit - start - left + 1);
        if (!p) break;
        size_t at = (size_t) (p - buf);
        if (left > 1)
        {
            at = bg_memfind (o, buf, limit, at, &o->prefix);
            if (at == BG_NOHIT) break;
        }
        size_t i = at + left;
        while (i < end && o->member[(unsigned char) buf[i]]) i++;
        if (i >= at + left + o->plus && end - i >= o->right
            && buf[i] == *suffix && (o->right == 1 || !memcmp (buf + i, suffix, o->right)))
        {
            m->rm_so = (regoff_t) at;
            m->rm_eo = (regoff_t) (i + o->right);
            return 1;
        }
        start = i - left + 1;
    }
    return 0;
}

/* The leftmost, then longest, match over the compiled regexes. */
static int
bg_re_search (const bg_opts *o, char *line, size_t llen, size_t start, size_t end,
              int eflags, regmatch_t *m)
{
    if (o->n_re == 1)
        return bg_re_exec (&o->re[0], line, llen, start, end, eflags, m, o->delim);
    if (o->mode == BG_REPEAT)
        return bg_repeat_search (o, line, start, end, m);
    int found = 0;
    regmatch_t best = {0};
    for (int i = 0; i < o->n_re; i++)
    {
        regmatch_t t;
        if (!bg_re_exec (&o->re[i], line, llen, start, end, eflags, &t, o->delim)) continue;
        if (!found || t.rm_so < best.rm_so || (t.rm_so == best.rm_so && t.rm_eo > best.rm_eo)) best = t;
        found = 1;
    }
    if (found) *m = best;
    return found;
}

/* The same for what a match covers. -w looks for a word there too, except
   that in a single-byte locale GNU grep's line chooser knows words itself. */
static int
bg_span_search (const bg_opts *o, char *line, size_t llen, size_t start, size_t end,
                int eflags, regmatch_t *m)
{
    if (o->span && (o->covers || o->mb)) return bg_re_exec (o->span, line, llen, start, end, eflags, m, o->delim);
    if (!bg_re_search (o, line, llen, start, end, eflags, m)) return 0;
    /* GNU's regex fallback chooses a longest candidate before checking the
       anchors when it fills the registers. If that candidate fails, it
       does not shorten the match or restart the search later in the line.
       Find the candidate without entering the engine's capture walk. */
    if (o->unchecked_span && (o->covers || o->wflag || o->verify_selection))
    {
        regmatch_t candidate;
        if (bg_re_exec (o->unchecked_span, line, llen, start, end, eflags, &candidate, o->delim)
            && (candidate.rm_so < m->rm_so ||
                (candidate.rm_so == m->rm_so && candidate.rm_eo > m->rm_eo)))
            return 0;
    }
    return 1;
}

/* May a word begin at LINE[AT], when the search began at START? */
static int
bg_word_begins (const bg_opts *o, const char *line, size_t at, size_t start)
{
    return (o->runs_on && o->covers && start && at == start) || !bg_wordchar_before (o, line, at);
}

/* The fixed-string search within LINE[LLEN] from START, with -x and -w:
   1 with *M, or 0. -w as GNU: a hit whose left side is a word boundary but
   whose right side is not is retried with the shorter needles at the same
   place, then the search moves on by one byte. */
static int
bg_fixed_line (const bg_opts *o, const char *line, size_t llen, size_t start, regmatch_t *m)
{
    bg_kw kw = { .next = o->kw_line };
    size_t from = start;
    for (;;)
    {
        size_t at, len;
        if (!bg_kw_find (o, &kw, o->needles, o->n_needles, line, llen, from, &at, &len)) return 0;
        if (o->wrap_l && at != 0) return 0;
        if (o->wrap_r && at + len != llen) { if (at >= llen) return 0; from = at + 1; continue; }
        if (!o->wflag) { m->rm_so = (regoff_t) at; m->rm_eo = (regoff_t) (at + len); return 1; }
        if (bg_word_begins (o, line, at, start))
        {
            if (!bg_wordchar_at (o, line, llen, at + len))
            { m->rm_so = (regoff_t) at; m->rm_eo = (regoff_t) (at + len); return 1; }
            if (o->set)
            {
                ssize_t k = (ssize_t) len; size_t work = 0;
                while ((k = bg_set_at (o->set, line + at, llen - at, (size_t) k, &work)) >= 0)
                    if (!bg_wordchar_at (o, line, llen, at + (size_t) k))
                    { m->rm_so = (regoff_t) at; m->rm_eo = (regoff_t) (at + (size_t) k); return 1; }
            }
            else for (int i = 0; i < o->n_needles; i++)
            {
                size_t k = o->needles[i].n;
                if (k >= len || k > llen - at || !bg_eq (o, line + at, o->needles[i].s, k)) continue;
                if (!bg_wordchar_at (o, line, llen, at + k))
                { m->rm_so = (regoff_t) at; m->rm_eo = (regoff_t) (at + k); return 1; }
            }
        }
        if (at >= llen) return 0;
        from = at + 1;
        if (o->mb) while (from < llen && ((unsigned char) line[from] & 0xC0) == 0x80) from++;
    }
}

/* A match in LINE[LLEN] starting at or after START under the mode and -x/-w:
   1 with *M, 0 for none, -1 on an error. */
static int
bg_match_line (const bg_opts *o, char *line, size_t llen, size_t start, regmatch_t *m)
{
    if (o->mode == BG_FIXED)
        return bg_fixed_line (o, line, llen, start, m);
    if (o->mode == BG_PCRE)
    {
        /* Anchoring the engine lets alternatives backtrack to the whole
           record, preserves capture numbering, leading verbs and \K. */
        if (o->xflag && start) return 0;
        uint32_t flags = o->xflag ? PCRE2_ANCHORED | PCRE2_ENDANCHORED : 0;
        return bg_pcre_exec (o, line, llen, start, flags, m);
    }
    if (o->span && !o->covers)                  /* choosing lines */
    {
        if (!bg_re_search (o, line, llen, start, llen, 0, m)) return 0;
        if (!o->wflag) return 1;
    }
    if (!bg_span_search (o, line, llen, start, llen, 0, m)) return 0;
    if (o->xflag) return m->rm_so == 0 && (size_t) m->rm_eo == llen;
    if (!o->wflag) return 1;
    /* -w, as GNU grep: a match that is not word-bounded is retried shorter,
       anchored at the same place (with $ not matching the cut), then the
       search resumes one byte further on. */
    for (;;)
    {
        size_t s = (size_t) m->rm_so, e = (size_t) m->rm_eo;
        int left_ok = bg_word_begins (o, line, s, start);
        if (left_ok && !bg_wordchar_at (o, line, llen, e)) return 1;
        if (left_ok && e > s)
        {
            regmatch_t t;
            if (bg_span_search (o, line, llen, s, e - 1, REG_NOTEOL, &t)
                && (size_t) t.rm_so == s && t.rm_eo > t.rm_so)
            { *m = t; continue; }
        }
        if (s >= llen) return 0;
        /* a match starting inside a run of word characters has one on its
           left and cannot pass: resume after the run (GNU resumes one
           byte on, and finds the same) */
        size_t n = s + 1;
        while (n < llen && bg_wordchar_before (o, line, n)) n++;
        if (o->mb) while (n < llen && ((unsigned char) line[n] & 0xC0) == 0x80) n++;
        if (!bg_span_search (o, line, llen, n, llen, 0, m)) return 0;
    }
}

/* ------------------------------------------------------- the block reader --- */

typedef struct {
    int fd;
    char *base;                 /* base[0] is a delimiter: the sentinel before line 0 */
    char *buf;                  /* base + 1 */
    size_t cap, len;
    off_t off;                  /* file offset of buf[0] */
    int eof;
} bg_in;

typedef struct {
    bg_opts *o;
    const char *name;           /* for prefixes and messages */
    int line_width, byte_width;
    int prefix;                 /* print the file name before lines */
    bg_in in;
    size_t pos, lim;            /* the window [pos, lim) of complete lines */
    bg_kw kw;                   /* the block needle cache */
    size_t nl_idx; long nl_count; int need_nl;   /* lazy line numbers */
    off_t last_out;             /* file offset after the last printed line */
    int pending;                /* -A lines still to print */
    off_t after_last;           /* file offset after the last selected line */
    long count, count_at_null;
    long outleft;               /* selected lines still allowed (-m); -1 unlimited */
    int quiet, done_on_match, done, binary, enc_err, printmode, err;
} bg_state;

static int
bg_in_grow (bg_in *in)
{
    if (bos_grow_array (&in->base, &in->cap, 1, 2) < 0) return -1;
    in->buf = in->base + 1;
    return 0;
}

/* Refill the window: keep the lines -B may still print, move the unconsumed
   part to the front, read until a complete line is present. 1: a window
   [pos, lim) is ready; 0: end of input; -1: read error; -2: skip the file
   (binary, -I). */
static int
bg_fill (bg_state *st)
{
    bg_opts *o = st->o; bg_in *in = &st->in; int d = o->delim;
    size_t keep = st->pos;
    if (o->B > 0 && !st->quiet)
    {
        size_t bp = 0;
        if (st->last_out > in->off) bp = (size_t) (st->last_out - in->off);
        if (bp > keep) bp = keep;
        for (int i = 0; i < o->B && keep > bp; i++)
        {
            char *q = keep - 1 > bp ? memrchr (in->buf + bp, d, keep - 1 - bp) : NULL;
            keep = q ? (size_t) (q - in->buf) + 1 : bp;
        }
    }
    if (st->need_nl)
    {
        if (st->nl_idx < keep)
        {
            st->nl_count += bg_memcount (in->buf + st->nl_idx, keep - st->nl_idx, d);
            st->nl_idx = keep;
        }
        st->nl_idx -= keep;
    }
    if (keep > 0)
    {
        memmove (in->buf, in->buf + keep, in->len - keep);
        in->len -= keep; in->off += (off_t) keep; st->pos -= keep;
    }
    st->kw.hay = NULL;
    st->kw.was_slow = st->kw.one_by_one;
    st->kw.one_by_one = 0; st->kw.work = 0;
    for (;;)
    {
        if (in->eof)
        {
            if (in->len > st->pos)          /* a last line without its delimiter */
            {
                in->buf[in->len++] = (char) d;
                st->lim = in->len;
                return 1;
            }
            st->lim = st->pos;
            return 0;
        }
        if (in->cap - in->len < in->cap / 4 + 2 && bg_in_grow (in) < 0)
        {
            errno = ENOMEM;
            return -1;
        }
        /* A terminal shows what was selected so far before input can block. */
        if (o->out_tty)
        {
            if (o->on) { fwrite (o->ob, 1, o->on, stdout); o->on = 0; }
            fflush (stdout);
        }
        ssize_t n = bos_read (in->fd, in->buf + in->len, in->cap - in->len - 1);
        if (n < 0)
        {
            if (errno == EINTR && !bos_program_is_dead ()) continue;
            return -1;
        }
        if (n == 0) { in->eof = 1; continue; }
        char *nd = in->buf + in->len;
        /* A NUL makes the file binary from here on, as GNU: NULs then
           separate lines, output goes quiet unless -c, and the file is
           skipped with -I. */
        if (d == '\n' && !o->aflag)
        {
            if (!st->binary && memchr (nd, '\0', (size_t) n))
            {
                st->binary = 1;
                if (o->Iflag) return -2;
                if (!o->cflag) { st->quiet = 1; st->done_on_match = 1; st->pending = 0; }
                st->count_at_null = st->count;
            }
            if (st->binary)
                for (char *z = nd; (z = memchr (z, '\0', (size_t) (nd + n - z))); ) *z++ = '\n';
        }
        in->len += (size_t) n;
        char *last = memrchr (nd, d, (size_t) n);
        if (last) { st->lim = (size_t) (last - in->buf) + 1; return 1; }
    }
}

static size_t bg_match_end_delim (const char *buf, size_t lim, size_t at, size_t len, int delim);

/* The next line at or after FROM in the window that matches the pattern:
   1 with its bounds [*LS, *LE) (LE is its delimiter) and the match *M,
   0 for none, -1 on an error. */
static int
bg_find (bg_state *st, size_t from, size_t *ls, size_t *le, regmatch_t *m)
{
    bg_opts *o = st->o; char *buf = st->in.buf; size_t lim = st->lim; int d = o->delim;
    if (from >= lim) return 0;
    if (o->mode == BG_FIXED && (o->wrap_l || o->wrap_r) && !o->wflag)
    {
        /* every line follows a delimiter (buf[-1] is one), so a literal that
           must start or end its line is searched wrapped in the delimiter,
           from the one before FROM; the hit is the literal's position */
        size_t at, len, nlen;
        if (!bg_kw_find (o, &st->kw, o->xneedles, o->n_needles, buf - o->wrap_l, lim + o->wrap_l, from, &at, &len)) return 0;
        nlen = len - o->wrap_l - o->wrap_r;
        size_t s, eidx;
        if (o->wrap_l) s = at;
        else { char *b = at > from ? memrchr (buf + from, d, at - from) : NULL; s = b ? (size_t) (b - buf) + 1 : from; }
        if (o->wrap_r) eidx = at + nlen;
        else eidx = (size_t) ((char *) memchr (buf + at + nlen, d, lim - at - nlen) - buf);
        *ls = s; *le = eidx;
        m->rm_so = (regoff_t) (at - s); m->rm_eo = (regoff_t) (at - s + nlen);
        return 1;
    }
    for (;;)
    {
        size_t s, eidx, at, len;
        if (o->mode == BG_FIXED)
        {
            if (!bg_kw_find (o, &st->kw, o->needles, o->n_needles, buf, lim, from, &at, &len)) return 0;
        }
        else if (o->must.n)
        {
            at = bg_memfind (o, buf, lim, from, &o->must);
            if (at == BG_NOHIT) return 0;
            len = 0;
        }
        else if (o->nl_safe)
        {
            /* one search over the rest of the block: the leftmost match is
               in the first line that matches, and is that line's own
               leftmost-longest match, since no match spans a delimiter */
            regmatch_t bm;
            if (!bg_re_search (o, buf, lim, from, lim, 0, &bm)) return 0;
            at = (size_t) bm.rm_so; len = (size_t) (bm.rm_eo - bm.rm_so);
            if (at >= lim) return 0;                /* an empty match after the last line */
            char *b = at > from ? memrchr (buf + from, d, at - from) : NULL;
            s = b ? (size_t) (b - buf) + 1 : from;
            eidx = (size_t) ((char *) memchr (buf + at, d, lim - at) - buf);
            if (!o->wflag && !o->xflag)
            {
                *ls = s; *le = eidx;
                m->rm_so = (regoff_t) (at - s); m->rm_eo = (regoff_t) (at - s + len);
                return 1;
            }
            int r = bg_match_line (o, buf + s, eidx - s, 0, m);
            if (r < 0) return -1;
            if (r) { *ls = s; *le = eidx; return 1; }
            from = eidx + 1;
            if (from >= lim) return 0;
            continue;
        }
        else
            at = from, len = 0;
        {
            char *b = at > from ? memrchr (buf + from, d, at - from) : NULL;
            s = b ? (size_t) (b - buf) + 1 : from;
            /* len is the fixed-string length, or 0 when the hit is only a
               place to start a line search. A needle that holds the
               delimiter selects through the last record it touches. */
            eidx = bg_match_end_delim (buf, lim, at, len, d);
        }
        if (o->mode == BG_FIXED && !o->wflag)
        {
            *ls = s; *le = eidx;
            m->rm_so = (regoff_t) (at - s); m->rm_eo = (regoff_t) (at - s + len);
            return 1;
        }
        int r;
        if (o->mode == BG_FIXED)
            r = bg_fixed_line (o, buf + s, eidx - s, at - s, m);
        else if (o->re_ns && !o->oflag && !o->wflag && !o->xflag)
        {
            r = bg_re_exec (o->re_ns, buf + s, eidx - s, 0, eidx - s, 0, m, d);   /* yes or no is all that is needed */
            m->rm_so = m->rm_eo = 0;
        }
        else
            r = bg_match_line (o, buf + s, eidx - s, 0, m);
        if (r < 0) return -1;
        if (r) { *ls = s; *le = eidx; return 1; }
        from = eidx + 1;
        if (from >= lim) return 0;
    }
}

/* ---------------------------------------------------------------- output --- */

static long
bg_lineno (bg_state *st, size_t idx)
{
    st->nl_count += bg_memcount (st->in.buf + st->nl_idx, idx - st->nl_idx, st->o->delim);
    st->nl_idx = idx;
    return st->nl_count + 1;
}

/* Output goes through a buffer of our own: bash line-buffers stdout, which
   would be a write(2) per printed line. */
static void
bg_out_flush (bg_opts *o)
{
    if (o->on) {
        errno = 0;
        if (fwrite (o->ob, 1, o->on, stdout) != o->on && !o->out_errno)
            o->out_errno = errno ? errno : EIO;
        o->on = 0;
    }
}

static void
bg_out (bg_opts *o, const char *p, size_t n)
{
    if (n > BG_OUTBUF - o->on)
    {
        bg_out_flush (o);
        if (n > BG_OUTBUF) {
            errno = 0;
            if (fwrite (p, 1, n, stdout) != n && !o->out_errno)
                o->out_errno = errno ? errno : EIO;
            return;
        }
    }
    memcpy (o->ob + o->on, p, n);
    o->on += n;
}

static void
bg_outc (bg_opts *o, int c)
{
    if (o->on == BG_OUTBUF) bg_out_flush (o);
    o->ob[o->on++] = (char) c;
    if (o->line_buffered && (c == o->delim || c == '\n' || !c)) {
        bg_out_flush (o);
        /* Keep the reason: the search loop stops on the error, and by the
           time it is reported (after reads of a pipe, say) errno may say
           something else. */
        if ((fflush (stdout) == EOF || ferror (stdout)) && !o->out_errno)
            o->out_errno = errno ? errno : EIO;
    }
}

static void
bg_out_num (bg_opts *o, long long v, int width)
{
    char d[24]; int k = sizeof d;
    do { d[--k] = (char) ('0' + v % 10); v /= 10; } while (v);
    while (width-- > (int)sizeof d - k) bg_outc (o, ' ');
    bg_out (o, d + k, sizeof d - (size_t) k);
}

static int bg_parse_grep_colors (bg_opts *o);

static int
bg_setup_colors (bg_opts *o)
{
    const char *defaults[] = { "01;31", "01;31", "", "", "35", "32", "32", "36" };
    memcpy (o->sgr, defaults, sizeof defaults);
    /* The old GREP_COLOR still sets the match colour; GREP_COLORS, read
       next, overrides it. The warning comes only if it still has an effect. */
    static char old[128];   /* bash's getenv reuses one buffer: copy */
    const char *ev = getenv ("GREP_COLOR");
    snprintf (old, sizeof old, "%s", ev && strlen (ev) < sizeof old ? ev : "");
    if (*old && !old[strspn (old, "0123456789;")])
        o->sgr[BG_MS] = o->sgr[BG_MC] = old;
    if (bg_parse_grep_colors (o) < 0) return -1;
    if (o->sgr[BG_MS] == old || o->sgr[BG_MC] == old) {
        fflush (stdout);
        fprintf (stderr, "grep: warning: GREP_COLOR='%s' is deprecated; use GREP_COLORS='mt=%s'\n", old, old);
    }
    return 0;
}

static int
bg_parse_grep_colors (bg_opts *o)
{
    const char *names[] = { "ms", "mc", "sl", "cx", "fn", "ln", "bn", "se" };
    const char *env = getenv ("GREP_COLORS");
    if (!env || !*env) return 0;
    o->color_env = strdup (env);
    if (!o->color_env) return -1;
    char *cursor = o->color_env, *cap;
    while ((cap = strsep (&cursor, ":")) != NULL) {
        char *value = strchr (cap, '=');
        if (!value) {
            if (!strcmp (cap, "ne")) o->no_erase = 1;
            if (!strcmp (cap, "rv")) o->reverse_colors = 1;
            continue;
        }
        *value++ = 0;
        if (value[strspn (value, "0123456789;")]) break;
        if (!strcmp (cap, "mt")) o->sgr[BG_MS] = o->sgr[BG_MC] = value;
        for (int c = 0; c < BG_NCOLORS; c++)
            if (!strcmp (cap, names[c])) o->sgr[c] = value;
    }
    return 0;
}

static void
bg_style (bg_opts *o, enum bg_color color, int begin)
{
    if (!o->color || !*o->sgr[color]) return;
    bg_out (o, "\033[", 2);
    if (begin) bg_out (o, o->sgr[color], strlen (o->sgr[color]));
    bg_outc (o, 'm');
    if (!o->no_erase) bg_out (o, "\033[K", 3);
}

static void
bg_separator (bg_opts *o, int c)
{
    if (c) bg_style (o, BG_SE, 1);
    bg_outc (o, c);
    if (c) bg_style (o, BG_SE, 0);
}

static void
bg_filename (bg_opts *o, const char *name)
{
    bg_style (o, BG_FN, 1);
    bg_out (o, name, strlen (name));
    bg_style (o, BG_FN, 0);
}

static void
bg_prefix (bg_state *st, size_t ls, off_t boff, int sep, size_t len)
{
    bg_opts *o = st->o;
    if (st->prefix) { bg_filename (o, st->name); bg_separator (o, o->Zflag ? '\0' : sep); }
    if (o->nflag) {
        bg_style (o, BG_LN, 1); bg_out_num (o, bg_lineno (st, ls), st->line_width); bg_style (o, BG_LN, 0);
        bg_separator (o, sep);
    }
    if (o->bflag) {
        bg_style (o, BG_BN, 1); bg_out_num (o, (long long) boff, st->byte_width); bg_style (o, BG_BN, 0);
        bg_separator (o, sep);
    }
    if (len && o->initial_tab && (st->prefix || o->nflag || o->bflag)) bg_outc (o, '\t');
}

/* Print the line [LS, LE) with SEP (':' selected, '-' context). MATCHING
   says whether it matches the pattern: with -o only its matches print.
   Output that is not valid in the locale is withheld, as GNU grep 3.11
   does: that line (or the rest of its -o matches) is skipped, later lines
   still print, and the file is reported as binary at the end. */
static void
bg_emit (bg_state *st, size_t ls, size_t le, int sep, int matching)
{
    bg_opts *o = st->o;
    char *line = st->in.buf + ls; size_t llen = le - ls;
    off_t base = st->in.off + (off_t) ls;
    if (st->quiet) return;
    enum bg_color line_style = ((sep == ':') != (o->vflag && o->reverse_colors)) ? BG_SL : BG_CX;
    enum bg_color match_style = sep == ':' ? BG_MS : BG_MC;
    if (!o->oflag) {
        if (!o->aflag && bg_encoding_error (o, line, llen)) { st->enc_err = 1; return; }
        bg_prefix (st, ls, base, sep, llen);
    }
    size_t written = 0;
    if (matching && (o->oflag || (o->color && *o->sgr[match_style]))) {
        size_t pos = 0;
        o->covers = 1;
        while (pos < llen) {
            regmatch_t m;
            int r = bg_match_line (o, line, llen, pos, &m);
            if (r < 0) { st->err = 1; break; }
            if (!r) break;
            if (m.rm_eo == m.rm_so) {
                pos = (size_t) m.rm_so + 1;
                if (o->mode == BG_PCRE && o->mb)
                    while (pos < llen && ((unsigned char) line[pos] & 0xC0) == 0x80) pos++;
                continue;
            }
            size_t start = m.rm_so, length = m.rm_eo - m.rm_so;
            if (o->oflag) {
                if (!o->aflag && bg_encoding_error (o, line + start, length))
                { st->enc_err = 1; o->covers = 0; return; }
                bg_prefix (st, ls, base + start, sep, length);
            } else {
                bg_style (o, line_style, 1);
                bg_out (o, line + written, start - written);
            }
            bg_style (o, match_style, 1);
            bg_out (o, line + start, length);
            bg_style (o, match_style, 0);
            if (o->oflag) bg_outc (o, o->delim);
            written = pos = (size_t) m.rm_eo;
        }
        o->covers = 0;
    }
    if (!o->oflag) {
        if (written < llen) {
            bg_style (o, line_style, 1);
            bg_out (o, line + written, llen - written);
            bg_style (o, line_style, 0);
        }
        bg_outc (o, o->delim);
    }
    st->last_out = base + (off_t) llen + 1;
    /* GNU grep 3.11 counts a match that itself contains the record
       delimiter as one line for -n. The delimiters inside it are not
       extra line numbers, and a following record continues from there.
       A non-matching line has no delimiter in [ls, le), so -v still
       numbers every input record. */
    if (o->nflag && llen && memchr (line, o->delim, llen) && st->nl_idx <= ls)
    {
        if (st->nl_idx < ls)
            st->nl_count += bg_memcount (st->in.buf + st->nl_idx, ls - st->nl_idx, o->delim);
        st->nl_count += 1;
        st->nl_idx = le + 1;
    }
}

/* A selected line: count it, print it with its leading context, arm the
   trailing context. */
static void
bg_select (bg_state *st, size_t ls, size_t le)
{
    bg_opts *o = st->o;
    st->count++;
    if (st->outleft > 0) st->outleft--;
    if (!st->quiet)
    {
        char *buf = st->in.buf; int d = o->delim;
        size_t p = ls, bp = 0;
        if (st->last_out > st->in.off) bp = (size_t) (st->last_out - st->in.off);
        for (int i = 0; i < o->B && p > bp; i++)
        {
            char *q = p - 1 > bp ? memrchr (buf + bp, d, p - 1 - bp) : NULL;
            p = q ? (size_t) (q - buf) + 1 : bp;
        }
        if (o->ctx && o->used && st->in.off + (off_t) p != st->last_out
            && !o->no_group_sep)
        {
            const char *sep = o->group_sep ? o->group_sep : "--";
            bg_style (o, BG_SE, 1);
            bg_out (o, sep, strlen (sep));
            bg_style (o, BG_SE, 0);
            bg_outc (o, '\n');
        }
        while (p < ls && !st->quiet)
        {
            char *e = memchr (buf + p, d, ls - p);
            size_t pe = (size_t) (e - buf);
            bg_emit (st, p, pe, '-', o->vflag);
            p = pe + 1;
        }
        if (!st->quiet) bg_emit (st, ls, le, ':', !o->vflag);
        o->used = 1;
    }
    st->after_last = st->in.off + (off_t) le + 1;
    st->pending = st->quiet ? 0 : o->A;
    if (st->done_on_match && st->count > st->count_at_null) st->done = 1;
}

/* The lines [pos, END) do not match the pattern: under -v each one is
   selected; otherwise they only feed the trailing context. */
static void
bg_range_nomatch (bg_state *st, size_t end)
{
    bg_opts *o = st->o; char *buf = st->in.buf; int d = o->delim;
    if (o->vflag)
    {
        if (st->quiet && !st->done_on_match && st->outleft < 0)
        {
            st->count += bg_memcount (buf + st->pos, end - st->pos, d);   /* -v -c */
            st->pos = end;
            return;
        }
        while (st->pos < end && !st->done && st->outleft != 0)
        {
            char *e = memchr (buf + st->pos, d, end - st->pos);
            size_t le = (size_t) (e - buf);
            bg_select (st, st->pos, le);
            st->pos = le + 1;
        }
        return;
    }
    while (st->pending > 0 && st->pos < end)
    {
        char *e = memchr (buf + st->pos, d, end - st->pos);
        size_t le = (size_t) (e - buf);
        bg_emit (st, st->pos, le, '-', 0);
        st->pending--;
        st->pos = le + 1;
    }
    st->pos = end;
}

/* Index of the delimiter that ends the records a match touches. A fixed
   string may contain the record delimiter (-z, and a NUL inside a pattern
   from -f or -e). GNU grep 3.11 then selects every record from the one
   where the match starts through the one where it ends. The window ends
   on a delimiter, so a match that runs to the end still has one. */
static size_t
bg_match_end_delim (const char *buf, size_t lim, size_t at, size_t len, int delim)
{
    size_t from = at + len;
    if (from >= lim)
        return lim ? lim - 1 : 0;
    const char *e = memchr (buf + from, delim, lim - from);
    return e ? (size_t) (e - buf) : lim - 1;
}

/* The common unadorned single-literal search needs no per-line option,
   prefix, or context bookkeeping. Work over complete windows and coalesce
   adjacent selected lines before copying them to the output buffer. Binary
   windows and multibyte encoding errors retain the general path below. */
static void
bg_fixed_window (bg_state *st)
{
    bg_opts *o = st->o;
    char *buf = st->in.buf;
    size_t pos = st->pos, begin = 0, end = 0;
    while (pos < st->lim)
    {
        size_t at = bg_memfind (o, buf, st->lim, pos, &o->needles[0]);
        if (at == BG_NOHIT) break;
        size_t next = bg_match_end_delim (buf, st->lim, at, o->needles[0].n, o->delim) + 1;
        st->count++;
        if (!o->cflag)
        {
            char *b = at > pos ? memrchr (buf + pos, o->delim, at - pos) : NULL;
            size_t first = b ? (size_t) (b - buf) + 1 : pos;
            if (first != end)
            {
                if (end > begin) bg_out (o, buf + begin, end - begin);
                begin = first;
            }
            end = next;
        }
        pos = next;
    }
    if (end > begin) bg_out (o, buf + begin, end - begin);
    st->pos = st->lim;
}

/* ------------------------------------------------------------- one file --- */

static void
bg_file_error (const bg_opts *o, const char *name, int err)
{
    if (!o->sflag) builtin_error ("%s: %s", name, strerror (err));
}

/* GNU grep 3.11 reads a regular file that is also standard output only
   when the output cannot grow without a bound: -q, -c, -l, -L, and
   -m 0 or -m 1. A larger -m, or the default, would otherwise write a
   match and then read that match back. -s still fails and stays quiet. */
static int
bg_guards_stdout (const bg_opts *o)
{
    if (o->qflag || o->cflag || o->lflag || o->Lflag)
        return 0;
    if (o->mflag_set && o->mflag >= 0 && o->mflag <= 1)
        return 0;
    return 1;
}

static int
bg_is_stdout (const bg_opts *o, const struct stat *st)
{
    return o->stdout_reg && S_ISREG (st->st_mode)
        && st->st_dev == o->stdout_dev && st->st_ino == o->stdout_ino;
}

static int bg_glob_any (char **globs, int n, const char *name);

static void
bg_file_summary (bg_state *st)
{
    bg_opts *o = st->o;
    if (o->qflag) return;
    if (o->lflag ? st->count > 0 : o->Lflag && st->count == 0)
    {
        bg_filename (o, st->name);
        bg_outc (o, o->Zflag ? '\0' : '\n');
    }
    else if (o->cflag && !o->lflag && !o->Lflag)
    {
        if (st->prefix) { bg_filename (o, st->name); bg_separator (o, o->Zflag ? '\0' : ':'); }
        bg_out_num (o, st->count, 0); bg_outc (o, '\n');
    }
}

static int
bg_digits (uintmax_t n)
{
    int width = 1;
    while (n >= 10) { n /= 10; width++; }
    return width;
}

/* grep one file (PATH, or stdin when NULL or "-"). Returns the number of
   selected lines, or -1 on an error. */
static long
bg_grep_file (bg_opts *o, int parent_fd, const char *component, const char *path,
              int n_files, int from_recursion)
{
    bg_state st;
    memset (&st, 0, sizeof st);
    st.o = o;
    int is_stdin = path == NULL || (path[0] == '-' && path[1] == '\0');
    st.name = is_stdin ? (o->label ? o->label : "(standard input)") : path;
    st.prefix = o->Hflag || (!o->hflag && (n_files > 1 || from_recursion));
    if (!is_stdin) {
        const char *base = strrchr (path, '/');
        base = base ? base + 1 : path;
        int classify = o->n_rules || o->n_excl_dir || o->devices < 0 || o->skip_dirs;
        struct stat info;
        if (classify && fstatat (parent_fd, component ? component : path, &info, 0) != 0) {
            bg_file_error (o, st.name, errno);
            return -1;
        }
        int directory = classify && S_ISDIR (info.st_mode);
        if (directory && (o->skip_dirs || bg_glob_any (o->excl_dir_globs, o->n_excl_dir, base)))
            return 0;
        if (!directory && o->devices < 0 && !S_ISREG (info.st_mode))
            return 0;
        int allowed = directory || !o->n_rules || !o->rules[0].include;
        for (int i = 0; !directory && i < o->n_rules; i++) {
            /* A command-line file matches when any name suffix does: the
               whole name or a part starting right after a slash. */
            int hit = fnmatch (o->rules[i].glob, base, 0) == 0;
            for (const char *sfx = path; !hit && !from_recursion && sfx; ) {
                hit = fnmatch (o->rules[i].glob, sfx, 0) == 0;
                sfx = strchr (sfx, '/');
                while (sfx && *sfx == '/') sfx++;
                if (sfx && !*sfx) sfx = NULL;
            }
            if (hit) allowed = o->rules[i].include;
        }
        if (!allowed) return 0;
    }
    if (bg_guards_stdout (o))
    {
        struct stat same;
        int have = is_stdin ? fstat (0, &same) == 0
                            : fstatat (parent_fd, component ? component : path, &same, 0) == 0;
        if (have && bg_is_stdout (o, &same))
        {
            if (!o->sflag)
                builtin_error ("%s: input file is also the output", st.name);
            return -1;
        }
    }
    int fd = is_stdin ? 0 : openat (parent_fd, component ? component : path, O_RDONLY | O_CLOEXEC);
    off_t stdin_start = is_stdin ? lseek (0, 0, SEEK_CUR) : -1;
    if (fd < 0) { bg_file_error (o, path, errno); return -1; }
    struct stat sb;
    int have_stat = fstat (fd, &sb) == 0;
    if (have_stat && S_ISDIR (sb.st_mode))
    {
        bg_file_error (o, st.name, EISDIR);
        bg_file_summary (&st);
        bg_out_flush (o);
        if (!is_stdin) close (fd);
        return -1;
    }
    if (o->initial_tab && (o->nflag || o->bflag)) {
        int regular = have_stat && S_ISREG (sb.st_mode);
        uintmax_t bound = regular ? (uintmax_t) sb.st_size : INTMAX_MAX;
        st.line_width = bg_digits (bound + regular);
        st.byte_width = o->nflag ? st.line_width : bg_digits (bound);
    }
    st.in.fd = fd; st.in.cap = BG_BLOCK;
    st.in.base = malloc (st.in.cap + 2);
    if (!st.in.base) { if (!is_stdin) close (fd); builtin_error ("out of memory"); return -1; }
    st.in.buf = st.in.base + 1;
    st.in.base[0] = (char) o->delim;
    st.kw.next = o->kw_blk; st.kw.block = 1;
    st.need_nl = o->nflag;
    st.last_out = -1;
    st.outleft = o->mflag_set ? o->mflag : -1;
    st.done_on_match = o->lflag || o->Lflag || o->qflag;
    st.quiet = o->cflag || st.done_on_match;
    st.printmode = !st.quiet;
    int simple_fixed = !o->line_buffered && o->mode == BG_FIXED && o->n_needles == 1
        && o->needles[0].n > 0 && !o->fold && !o->wrap_l && !o->wrap_r
        && !o->wflag && !o->xflag && !o->vflag && !o->ctx && !o->mflag_set
        && !st.done_on_match && !o->color && !o->oflag && !o->nflag && !o->bflag
        && (o->cflag || !st.prefix);

    for (;;)
    {
        if (ferror (stdout)) break;
        if (st.pos >= st.lim)
        {
            if (st.done || (st.outleft == 0 && st.pending == 0)) break;
            int r = bg_fill (&st);
            if (r < 0)
            {
                if (r == -1) { bg_file_error (o, st.name, errno); st.err = 1; }
                break;
            }
            if (r == 0) break;
        }
        if (simple_fixed && !st.binary
            && (o->cflag || o->aflag
                || !bg_encoding_error (o, st.in.buf + st.pos, st.lim - st.pos)))
        {
            bg_fixed_window (&st);
            continue;
        }
        if (st.outleft == 0)
        {
            /* -m reached: only the trailing context is left to print */
            while (st.pending > 0 && st.pos < st.lim)
            {
                char *e = memchr (st.in.buf + st.pos, o->delim, st.lim - st.pos);
                size_t le = (size_t) (e - st.in.buf);
                bg_emit (&st, st.pos, le, '-', o->vflag);
                st.pending--;
                st.pos = le + 1;
            }
            if (st.pending == 0) { st.done = 1; break; }
            continue;
        }
        size_t ls = 0, le = 0; regmatch_t m;
        int r = bg_find (&st, st.pos, &ls, &le, &m);
        if (r < 0) { st.err = 1; break; }
        bg_range_nomatch (&st, r ? ls : st.lim);
        if (st.done || st.err) break;
        if (!r || st.outleft == 0) continue;
        if (o->vflag)
        {
            if (st.pending > 0) { bg_emit (&st, ls, le, '-', 1); st.pending--; }
        }
        else
            bg_select (&st, ls, le);
        st.pos = le + 1;
        if (st.done || st.err) break;
    }

    if (is_stdin)
    {
        /* As GNU: -m restores the offset after the last selection relative
           to this invocation, even after -A read farther. Other early stops
           consume seekable stdin. Nonseekable input keeps its read-ahead. */
        if (st.outleft == 0 && stdin_start >= 0)
        {
            off_t target = stdin_start + st.after_last;
            off_t read_end = lseek (0, 0, SEEK_CUR);
            /* The final unterminated record has a synthetic delimiter. */
            if (target > read_end) target = read_end;
            lseek (0, target, SEEK_SET);
        }
        else if (!st.in.eof) lseek (0, 0, SEEK_END);
    }
    else
        close (fd);
    free (st.in.base);

    if (!st.err) bg_file_summary (&st);
    bg_out_flush (o);
    /* A file or a pipe still gets the notice. /dev/null is a silent test.
       -I gives none: a NUL already skipped the file, and lines withheld for
       encoding errors (a Latin-1 file in a UTF-8 locale) go unannounced,
       as GNU grep 3.11's --binary-files=without-match. */
    if (!o->stdout_null && st.printmode && !o->Iflag
        && (st.enc_err || (st.binary && st.count_at_null < st.count)))
    {
        fflush (stdout);
        fprintf (stderr, "grep: %s: binary file matches\n", st.name);
    }
    if (st.err) return -1;
    return st.count;
}

/* ------------------------------------------------------------- recursion --- */

static int
bg_glob_any (char **globs, int n, const char *name)
{
    for (int i = 0; i < n; i++)
        if (fnmatch (globs[i], name, 0) == 0) return 1;
    return 0;
}

/* The directories being walked, innermost first. Meeting one again
   (a symlink back up the tree under -R) is GNU grep's
   "recursive directory loop" warning. -s suppresses it. The walk
   still does not descend, so a cycle cannot explode. */
typedef struct bg_anc { dev_t dev; ino_t ino; struct bg_anc *up; } bg_anc;
static bg_anc *bg_ancestors;

/* Walk PATH for -r/-R. Symlinks are followed on the command line and with
   -R; -r skips those met inside a directory, as GNU. */
static long
bg_grep_recursive (bg_opts *o, int parent_fd, const char *component, const char *path,
                   int from_recursion)
{
    struct stat st;
    int nofollow = from_recursion && !o->Rflag;
    int rc = fstatat (parent_fd, component, &st, nofollow ? AT_SYMLINK_NOFOLLOW : 0);
    if (rc != 0)
    {
        bg_file_error (o, path, errno);
        return -1;
    }
    if (S_ISREG (st.st_mode) ||
        (!S_ISDIR (st.st_mode) && !S_ISLNK (st.st_mode) &&
         (o->devices > 0 || (!o->devices && (o->Rflag || !from_recursion)))))
        return bg_grep_file (o, parent_fd, component, path, from_recursion ? 1 : o->n_operands, from_recursion);
    if (!S_ISDIR (st.st_mode)) return 0;
    if (!from_recursion) bg_ancestors = NULL;
    for (bg_anc *a = bg_ancestors; a; a = a->up)
        if (a->dev == st.st_dev && a->ino == st.st_ino)
        {
            if (!o->sflag)
                builtin_error ("%s: warning: recursive directory loop", path);
            return 0;
        }
    /* GNU never excludes the implicit '.' of grep -r with no operand. */
    if (o->n_excl_dir > 0 && (from_recursion || !o->implicit_dot))
    {
        const char *bn = strrchr (path, '/');
        bn = bn ? bn + 1 : path;
        if (bg_glob_any (o->excl_dir_globs, o->n_excl_dir, bn)) return 0;
    }
    int fd = openat (parent_fd, component, O_RDONLY | O_DIRECTORY | O_CLOEXEC |
                     (nofollow ? O_NOFOLLOW : 0));
    DIR *d = fd < 0 ? NULL : fdopendir (fd);
    if (fd >= 0 && !d) { int e = errno; close (fd); errno = e; }
    if (!d)
    {
        bg_file_error (o, path, errno);
        return -1;
    }
    long total = 0; int err = 0;
    struct dirent *de;
    bg_anc self = { st.st_dev, st.st_ino, bg_ancestors };
    bg_ancestors = &self;
    while ((de = readdir (d)) != NULL)
    {
        if (!strcmp (de->d_name, ".") || !strcmp (de->d_name, "..")) continue;
        size_t pl = strlen (path), nl = strlen (de->d_name);
        int slash = (pl > 0 && path[pl - 1] != '/') ? 1 : 0;
        int bare = !from_recursion && o->implicit_dot;      /* grep -r PAT: names relative to ., no ./ */
        char *child = malloc (pl + slash + nl + 1);
        if (!child) continue;
        if (bare) memcpy (child, de->d_name, nl + 1);
        else
        {
            memcpy (child, path, pl);
            if (slash) child[pl] = '/';
            memcpy (child + pl + slash, de->d_name, nl + 1);
        }
        long r = bg_grep_recursive (o, dirfd (d), de->d_name, child, 1);
        free (child);
        if (r < 0) err = 1; else total += r;
        if (o->qflag && total > 0) break;
    }
    bg_ancestors = self.up;
    closedir (d);
    if (err && !(o->qflag && total > 0)) return -1;
    return total;
}

/* ------------------------------------------------------------- set-up --- */

static int
bg_add_arm (bg_opts *o, const char *s, size_t n)
{
    if (o->n_arms == o->cap_arms
        && bos_grow_list (&o->arms, &o->cap_arms, sizeof *o->arms) < 0) return -1;
    char *c = malloc (n + 1);
    if (!c) return -1;
    memcpy (c, s, n); c[n] = '\0';
    o->arms[o->n_arms] = (bg_str) { .s = c, .n = n };
    o->n_arms++;
    return 0;
}

/* Add PATTERN, one arm per line: a newline separates patterns, as in GNU. */
static int
bg_add_patterns (bg_opts *o, const char *s, size_t n)
{
    size_t i = 0;
    for (;;)
    {
        const char *nl = memchr (s + i, '\n', n - i);
        size_t e = nl ? (size_t) (nl - s) : n;
        if (bg_add_arm (o, s + i, e - i) < 0) return -1;
        if (!nl) return 0;
        i = e + 1;                  /* what follows a newline is another pattern, even nothing */
    }
}

static int
bg_add_pattern_file (bg_opts *o, const char *path)
{
    FILE *pf = (path[0] == '-' && path[1] == '\0') ? stdin : fopen (path, "r");
    if (!pf) return -1;
    char *line = NULL; size_t cap = 0; ssize_t rd;
    int rc = 0;
    long line_no = 0;
    if (pf == stdin) clearerr (stdin);
    while ((rd = getline (&line, &cap, pf)) != -1)
    {
        if (rd > 0 && line[rd - 1] == '\n') rd--;
        if (bg_add_arm (o, line, (size_t) rd) < 0) { rc = -1; break; }
        o->arms[o->n_arms - 1].file = path; o->arms[o->n_arms - 1].line = ++line_no;
    }
    if (ferror (pf)) rc = -1;
    int saved_errno = errno;
    free (line);
    if (pf != stdin) fclose (pf);
    errno = saved_errno;
    return rc;
}

/* Can the fixed search fold case for these bytes with the byte table? In
   a unibyte locale always; in a multibyte one only ASCII without i, k and
   s, the letters that non-ASCII characters (İ ı ſ K) fold to. */
static int
bg_fold_safe (const bg_opts *o, const char *s, size_t n)
{
    if (!o->iflag) return 1;
    if (!o->mb) return 1;
    for (size_t i = 0; i < n; i++)
    {
        unsigned char c = (unsigned char) s[i];
        if (c >= 0x80 || strchr ("iIkKsS", c)) return 0;
    }
    return 1;
}

/* The longest span of MUST the folded search can use (the whole of it when
   not folding). */
static void
bg_fold_span (const bg_opts *o, bg_str *must)
{
    if (!o->iflag || !o->mb) return;
    size_t bs = 0, bn = 0, i = 0;
    while (i < must->n)
    {
        size_t j = i;
        while (j < must->n && bg_fold_safe (o, must->s + j, 1)) j++;
        if (j - i > bn) { bs = i; bn = j - i; }
        i = j + 1;
    }
    memmove (must->s, must->s + bs, bn);
    must->n = bn;
}

/* Where a match in a selected line ended, GNU grep 3.11 lets the next one
   begin whatever is before it, but only when it searches for the patterns
   as fixed strings itself: NEEDLES (every pattern is one string), and in
   general at least two that differ. */
static int
bg_word_runs_on (const bg_opts *o, const bg_str *needles, int n)
{
    int differ = 0;
    if (!n) return 0;
    for (int i = 0; i < n; i++)
    {
        const bg_str *a = &needles[i];
        if (a->n != needles[0].n || memcmp (a->s, needles[0].s, a->n)) differ = 1;
        if (!o->mb) continue;
        if (bg_encoding_error (o, a->s, a->n)) return 0;
        if (!o->iflag) continue;
        mbstate_t st; memset (&st, 0, sizeof st);
        for (size_t j = 0; j < a->n; )
        {
            wchar_t wc;
            size_t k = mbrtowc (&wc, a->s + j, a->n - j, &st);
            if (k == 0) k = 1;
            if (k > a->n - j) return 0;
            if (wc < 0x80 ? wc && strchr ("iIsS", (int) wc) != NULL
                          : towlower ((wint_t) wc) != (wint_t) wc || towupper ((wint_t) wc) != (wint_t) wc)
                return 0;
            j += k;
        }
    }
    return differ || (o->Fflag && o->mb);
}

static int
bg_cmp_len_desc (const void *a, const void *b)
{
    size_t x = ((const bg_str *) a)->n, y = ((const bg_str *) b)->n;
    return x > y ? -1 : x < y ? 1 : 0;
}


/* GNU grep composes stacked repetition operators (a\{1\}*, a+*): the
   second applies to the first's result.  glibc's regex mis-handles some
   of these, so fold a pair into one operator when the counts it allows
   form one range (a+* is a*, a\{1,2\}\{2\} is a\{2,4\}).  Other stacks
   (a\{2\}*) get a group around the first repetition when the pattern
   has no back-reference to renumber.  Returns a new pattern, or NULL to
   use PAT as is. */
#define BG_INF (-1L)
static int
bg_read_rep (const char *p, size_t n, size_t i, int ere, long *mn, long *mx, size_t *len)
{
    size_t j = i;
    if (p[j] == '*') { *mn = 0; *mx = BG_INF; *len = 1; return 1; }
    if (ere && (p[j] == '+' || p[j] == '?')) { *mn = p[j] == '+'; *mx = p[j] == '+' ? BG_INF : 1; *len = 1; return 1; }
    if (!ere && p[j] == '\\' && j + 1 < n && (p[j + 1] == '+' || p[j + 1] == '?'))
        { *mn = p[j + 1] == '+'; *mx = p[j + 1] == '+' ? BG_INF : 1; *len = 2; return 1; }
    if (ere ? p[j] == '{' : (p[j] == '\\' && j + 1 < n && p[j + 1] == '{')) {
        j += ere ? 1 : 2;
        long a = -1, b;
        if (j < n && isdigit ((unsigned char) p[j])) { a = 0; while (j < n && isdigit ((unsigned char) p[j]) && a < 100000) a = a * 10 + (p[j++] - '0'); }
        b = a;
        if (j < n && p[j] == ',') {
            j++; b = BG_INF;
            if (j < n && isdigit ((unsigned char) p[j])) { b = 0; while (j < n && isdigit ((unsigned char) p[j]) && b < 100000) b = b * 10 + (p[j++] - '0'); }
        }
        if (a < 0) a = 0;
        if (ere ? (j < n && p[j] == '}') : (j + 1 < n && p[j] == '\\' && p[j + 1] == '}')) {
            if (b != BG_INF && b < a) return 0;
            *mn = a; *mx = b; *len = j + (ere ? 1 : 2) - i; return 1;
        }
    }
    return 0;
}

static char *
bg_fold_reps (const char *pat, int ere)
{
    size_t n = strlen (pat), o = 0;
    char *out = malloc (n * 8 + 64);
    if (!out) return NULL;
    int changed = 0, prev = 0;          /* prev: 0 none, 1 atom, 2 repetition */
    size_t rep_at = 0, atom_at = 0; long rmn = 0, rmx = 0;
    size_t opens[64]; int depth = 0;    /* output offsets of open groups */
    int backrefs = 0;
    for (size_t k = 0; k + 1 < n; k++)
        if (pat[k] == '\\') { if (pat[k + 1] >= '1' && pat[k + 1] <= '9') backrefs = 1; k++; }
    for (size_t i = 0; i < n; ) {
        long mn, mx; size_t len;
        if (prev && bg_read_rep (pat, n, i, ere, &mn, &mx, &len)) {
            if (prev == 2) {
                /* Counts k*[rmn,rmx] for k in [mn,mx]: one range when the
                   ranges for consecutive k meet. */
                int ok = 1;
                if (rmx != BG_INF && rmn > 1) {
                    long kmax = mx == BG_INF ? 64 : mx;
                    for (long k = mn; k < kmax && ok; k++)
                        if ((k + 1) * rmn > k * rmx + 1) ok = 0;
                    if (mx == BG_INF && rmx < 2 * rmn - 1) ok = 0;
                }
                if (mn == 0 && mx == 0) ok = 0;
                if (ok) {
                    long nmn = rmn * mn;
                    long nmx = (rmx == BG_INF || mx == BG_INF) ? (rmx == 0 ? 0 : BG_INF) : rmx * mx;
                    if (rmn == 0 && mn == 0) nmn = 0;
                    o = rep_at;
                    if (nmn == 0 && nmx == BG_INF) out[o++] = '*';
                    else if (nmn == 1 && nmx == BG_INF) o += (size_t) sprintf (out + o, ere ? "+" : "\\+");
                    else if (nmn == 0 && nmx == 1) o += (size_t) sprintf (out + o, ere ? "?" : "\\?");
                    else if (nmx == BG_INF) o += (size_t) sprintf (out + o, ere ? "{%ld,}" : "\\{%ld,\\}", nmn);
                    else o += (size_t) sprintf (out + o, ere ? "{%ld,%ld}" : "\\{%ld,%ld\\}", nmn, nmx);
                    rmn = nmn; rmx = nmx;
                    i += len; changed = 1;
                    continue;
                }
                if (!backrefs) {
                    /* (ATOM OP1) OP2 */
                    size_t gl = ere ? 1 : 2;
                    memmove (out + atom_at + gl, out + atom_at, o - atom_at);
                    memcpy (out + atom_at, ere ? "(" : "\\(", gl);
                    o += gl;
                    memcpy (out + o, ere ? ")" : "\\)", gl); o += gl;
                    changed = 1;
                }
            }
            rep_at = o; rmn = mn; rmx = mx;
            memcpy (out + o, pat + i, len); o += len; i += len;
            prev = 2;
            continue;
        }
        char c = pat[i];
        if (c == '[') {
            size_t j = i + 1;
            if (j < n && pat[j] == '^') j++;
            if (j < n && pat[j] == ']') j++;
            while (j < n && pat[j] != ']') {
                if (pat[j] == '[' && j + 1 < n && strchr (":.=", pat[j + 1])) {
                    const char *q = strstr (pat + j + 2, (char[]) { pat[j + 1], ']', 0 });
                    if (!q) { free (out); return NULL; }
                    j = (size_t) (q - pat) + 2;
                } else j++;
            }
            if (j >= n) { free (out); return NULL; }
            atom_at = o;
            memcpy (out + o, pat + i, j + 1 - i); o += j + 1 - i; i = j + 1;
            prev = 1;
            continue;
        }
        if (c == '\\' && i + 1 < n) {
            char d = pat[i + 1];
            size_t at = o;
            size_t width = 1 + bg_char_len (pat + i + 1, n - i - 1);
            memcpy (out + o, pat + i, width); o += width; i += width;
            if (!ere && d == '(') { if (depth == 64) { free (out); return NULL; } opens[depth++] = at; }
            if (!ere && d == ')' && depth) atom_at = opens[--depth];
            else atom_at = at;
            prev = (!ere && (d == '(' || d == '|')) ? 0 : 1;
            continue;
        }
        size_t at = o;
        size_t width = bg_char_len (pat + i, n - i);
        memcpy (out + o, pat + i, width); o += width; i += width;
        if (ere && c == '(') { if (depth == 64) { free (out); return NULL; } opens[depth++] = at; }
        if (ere && c == ')' && depth) atom_at = opens[--depth];
        else atom_at = at;
        if (ere && (c == '(' || c == '|')) prev = 0;
        else if (c == '^' && (!ere ? o == 1 : 1)) prev = 0;
        else prev = 1;
    }
    out[o] = 0;
    if (!changed) { free (out); return NULL; }
    return out;
}

static int
bg_repeats_anchor (const char *pat)
{
    return strchr (pat, '(') && strpbrk (pat, "*+{")
        && (strchr (pat, '^') || strstr (pat, "\\<")
            || (MB_CUR_MAX == 1 && (strstr (pat, "\\>")
                || (!strchr (pat, '|') && (strstr (pat, "\\b") || strstr (pat, "\\B"))))));
}

/* Compile PAT with the syntax GNU grep uses for -G or -E (REG_EXTENDED):
   NULL, or the message for an invalid pattern. */
static const char *
bg_regcomp (regex_t *re, const char *pat, int flags)
{
    reg_syntax_t syntax = flags & REG_EXTENDED ? RE_SYNTAX_EGREP : RE_SYNTAX_GREP;
    /* a . matches a NUL inside a counted record */
    syntax &= ~RE_DOT_NOT_NULL;
    if (flags & REG_NEWLINE) syntax = (syntax & ~RE_DOT_NEWLINE) | RE_HAT_LISTS_NOT_NEWLINE;
    if (flags & REG_ICASE) syntax |= RE_ICASE;
    if (flags & REG_NOSUB) syntax |= RE_NO_SUB;
    if (bg_repeat_anchors && bg_repeats_anchor (pat)) syntax |= RE_BASHOS_REPEAT_ANCHORS;
    memset (re, 0, sizeof *re);
    re->fastmap = malloc (256);
    if (!re->fastmap) return "memory exhausted";
    reg_syntax_t saved = re_set_syntax (syntax);
    const char *error = re_compile_pattern (pat, strlen (pat), re);
    re_set_syntax (saved);
    if (error) { regfree (re); return error; }
    re->newline_anchor = !!(flags & REG_NEWLINE);
    re_compile_fastmap (re);
    return NULL;
}

static int
bg_compile_one (regex_t *re, const char *pat, int flags)
{
    const char *error = bg_regcomp (re, pat, flags);
    if (error) builtin_error ("%s", error);
    return error ? -1 : 0;
}

/* Compile PAT, known to be valid: NULL when memory runs out. */
static regex_t *
bg_compile (const char *pat, int flags)
{
    regex_t *re = calloc (1, sizeof *re);
    if (re && bg_regcomp (re, pat, flags)) { free (re); re = NULL; }
    return re;
}

/* An arm of letters, digits and the like is valid in every dialect. */
static int
bg_plain_arm (const bg_str *arm)
{
    for (size_t i = 0; i < arm->n; i++)
    {
        unsigned char c = (unsigned char) arm->s[i];
        if (c < ' ' || c > '~' || strchr ("\\[]*.^$+?{}()|", c)) return 0;
    }
    return 1;
}

/* One plain byte or a list of bytes with * (also + in ERE), between
   nonempty ASCII literals. Ranges, escapes and other operators stay with
   the regex engine. In UTF-8 an ASCII byte always starts a character. */
static int
bg_simple_repeat (bg_opts *o)
{
    if (o->n_arms != 1 || o->iflag || o->wflag || o->xflag) return 0;
    char *s = o->arms[0].s, *end = s + o->arms[0].n;
    char *op = strpbrk (s, "*+");
    if (!op || op < s + 2 || op + 1 == end || (*op == '+' && !o->Eflag)) return 0;
    if (o->mb && strcmp (nl_langinfo (CODESET), "UTF-8")) return 0;
    char *atom = op - 1;
    bg_str bytes = { .s = atom, .n = 1 };
    if (*atom == ']')
    {
        atom = memchr (s, '[', (size_t) (op - s));
        if (!atom || atom == s || op - atom < 3) return 0;
        bytes.s = atom + 1;
        bytes.n = (size_t) (op - atom - 2);
        if (memchr (bytes.s, '-', bytes.n)) return 0;
    }
    bg_str left = { .s = s, .n = (size_t) (atom - s) };
    bg_str right = { .s = op + 1, .n = (size_t) (end - op - 1) };
    if (!bg_plain_arm (&left) || !bg_plain_arm (&right) || !bg_plain_arm (&bytes)
        || memchr (bytes.s, *right.s, bytes.n)) return 0;
    memset (o->member, 0, sizeof o->member);
    for (size_t i = 0; i < bytes.n; i++) o->member[(unsigned char) bytes.s[i]] = 1;
    o->prefix = left;
    bg_set_rare (&o->prefix);
    o->right = right.n;
    o->plus = *op == '+';
    o->nl_safe = 1;
    o->mode = BG_REPEAT;
    return 1;
}

/* Report every arm that is no valid pattern, as GNU grep does: 0 or -1. */
static int
bg_check_arms (bg_opts *o, int flags)
{
    int rc = 0;
    for (int i = 0; i < o->n_arms; i++)
    {
        regex_t re;
        if (bg_plain_arm (&o->arms[i])) continue;
        const char *error = bg_regcomp (&re, o->arms[i].s, flags | REG_NOSUB);
        if (!error) { regfree (&re); continue; }
        if (o->arms[i].file) builtin_error ("%s:%ld: %s", o->arms[i].file, o->arms[i].line, error);
        else builtin_error ("%s", error);
        rc = -1;
    }
    return rc;
}

/* The arms as one pattern, one per line: the engine reads a newline as an
   alternation. */
static char *
bg_join_arms (const bg_opts *o, const bg_str *texts)
{
    size_t total = 1, k = 0;
    for (int i = 0; i < o->n_arms; i++) total += strlen (texts[i].s) + 1;
    char *s = malloc (total);
    if (!s) return NULL;
    for (int i = 0; i < o->n_arms; i++)
    {
        size_t n = strlen (texts[i].s);
        if (i) s[k++] = '\n';
        memcpy (s + k, texts[i].s, n); k += n;
    }
    s[k] = '\0';
    return s;
}

/* Build the matcher from the arms: 0, or -1 with the error reported. */
static int
bg_setup (bg_opts *o)
{
    int ere = o->Eflag;
    o->mb = MB_CUR_MAX > 1;
    o->ob = malloc (BG_OUTBUF);
    if (!o->ob) return -1;
    o->out_tty = isatty (STDOUT_FILENO);
    /* stdbuf -oL or -o0 asks for what --line-buffered gives. */
    int sb = bos_stdbuf_output ();
    if (sb == BOS_STDBUF_LINE || sb == BOS_STDBUF_NONE) o->line_buffered = 1;
    for (int c = 0; c < 256; c++) o->lower[c] = (unsigned char) tolower (c);
    for (int c = 0; c < 256; c++) o->alt[c] = (unsigned char) c;
    for (int c = 0; c < 256; c++)
        if (o->lower[c] != c) { o->alt[o->lower[c]] = (unsigned char) c; o->alt[c] = o->lower[c]; }

    if (o->Pflag)
    {
        if (o->n_arms != 1)
        {
            builtin_error ("the -P option only supports a single pattern");
            return -1;
        }
        const char *pattern = o->arms[0].s;
        size_t length = o->arms[0].n;
        /* The lookarounds allow punctuation-only matches too (\b would
           reject them), and let PCRE retry alternatives at the same start. */
        if (o->wflag)
        {
            const char *left = "(?<!\\w)(?:", *right = ")(?!\\w)";
            size_t l = strlen (left), r = strlen (right);
            char *wrapped = malloc (l + length + r + 1);
            if (!wrapped) return -1;
            memcpy (wrapped, left, l);
            memcpy (wrapped + l, pattern, length);
            memcpy (wrapped + l + length, right, r + 1);
            pattern = o->combined = wrapped;
            length += l + r;
        }
        o->mode = BG_PCRE;
        o->pcre = bg_pcre_compile (pattern, length, o);
        if (!o->pcre) return -1;
        o->pcre_md = pcre2_match_data_create_from_pattern (o->pcre, NULL);
        o->pcre_ctx = bg_pcre_match_ctx ();
        if (!o->pcre_md || !o->pcre_ctx)
        { builtin_error ("PCRE2 match allocation failed"); return -1; }
        return 0;
    }

    /* GNU grep rejects "[:space:]" written for "[[:space:]]". */
    if (!o->Fflag)
        for (int i = 0; i < o->n_arms; i++)
            if (bracket_class_confusing (o->arms[i].s, o->arms[i].n))
            {
                builtin_error ("%s", BRACKET_CLASS_MSG);
                return -1;
            }

    int flags = (ere ? REG_EXTENDED : 0) | (o->iflag ? REG_ICASE : 0) | (o->zdflag ? 0 : REG_NEWLINE);
    if (!o->Fflag && bg_check_arms (o, flags) < 0) return -1;
    if (!o->Fflag && bg_simple_repeat (o)) return 0;
    int engine = 0;
    if (!o->Fflag)
        for (int i = 0; i < o->n_arms; i++) engine |= bg_ere_engine_only (o, &o->arms[i]);
    if (ere)
    {
        /* What a match covers (-o, -w, colors) comes from the pattern as
           given, where the regex engine skips a misplaced operator. */
        int spans = !o->xflag && (o->oflag || o->wflag || o->color);
        char *given = NULL;
        for (int i = 0; i < o->n_arms; i++)
        {
            char *plain = bg_ere_plain (&o->arms[i]);
            if (!plain) continue;
            if (engine) { o->as_given = 1; free (plain); continue; }
            if (spans && !given && !(given = bg_join_arms (o, o->arms))) { free (plain); return -1; }
            free (o->arms[i].s);
            o->arms[i].s = plain; o->arms[i].n = strlen (plain);
        }
        if (given)
        {
            o->span = bg_compile (given, flags);
            free (given);
            if (!o->span) return -1;
        }
    }

    /* Every arm a literal (as given with -F, or with no operator, or an
       alternation of literals): the fixed-string search. */
    /* One needle per arm is enough until an alternation splits it. */
    int n_needles = 0, cap_needles = o->n_arms ? o->n_arms : 1;
    int all_literal = !o->span && !o->as_given, bol = 0, eol = 0, whole = 1;
    bg_str *needles = malloc ((size_t) cap_needles * sizeof *needles);
    if (!needles) return -1;
    for (int i = 0; i < o->n_arms && all_literal; i++)
    {
        bg_str pieces[64]; int np;
        if (o->Fflag) { pieces[0] = o->arms[i]; np = 1; }
        else
        {
            np = bg_split_alt (&o->arms[i], ere, pieces, 64);
            if (np < 0) { all_literal = 0; break; }
            if (np > 1) whole = 0;
        }
        for (int j = 0; j < np; j++)
        {
            bg_str lit, must; int br, b, e;
            if (o->Fflag) { lit.s = malloc (pieces[j].n + 1); if (!lit.s) { all_literal = 0; break; } memcpy (lit.s, pieces[j].s, pieces[j].n); lit.n = pieces[j].n; }
            else if (!bg_analyze (&pieces[j], ere, &lit, &must, &br, &b, &e)) { free (must.s); all_literal = 0; break; }
            else if ((b || e) && (np > 1 || o->n_arms > 1)) { free (lit.s); all_literal = 0; break; }   /* an anchored literal: only alone */
            else { bol = b; eol = e; }
            if (n_needles == cap_needles
                && bos_grow_list (&needles, &cap_needles, sizeof *needles) < 0)
            { free (lit.s); all_literal = 0; break; }
            needles[n_needles++] = lit;
        }
    }
    if (all_literal && o->wflag && whole && !bol && !eol) o->runs_on = bg_word_runs_on (o, needles, n_needles);
    if (all_literal)
        for (int i = 0; i < n_needles; i++)
            if (!bg_fold_safe (o, needles[i].s, needles[i].n)) { all_literal = 0; break; }
    if (all_literal)
    {
        o->mode = BG_FIXED;
        o->fold = o->iflag;
        qsort (needles, (size_t) n_needles, sizeof *needles, bg_cmp_len_desc);
        for (int i = 0; i < n_needles; i++) bg_set_rare (&needles[i]);
        o->needles = needles; o->n_needles = n_needles;
        o->wrap_l = o->xflag || bol; o->wrap_r = o->xflag || eol;
        if (o->wrap_l || o->wrap_r)
        {
            o->xneedles = malloc ((size_t) n_needles * sizeof *o->xneedles);
            if (!o->xneedles) return -1;
            for (int i = 0; i < n_needles; i++)
            {
                char *w = malloc (needles[i].n + 2);
                if (!w) return -1;
                size_t k = 0;
                if (o->wrap_l) w[k++] = (char) o->delim;
                memcpy (w + k, needles[i].s, needles[i].n); k += needles[i].n;
                if (o->wrap_r) w[k++] = (char) o->delim;
                o->xneedles[i].s = w; o->xneedles[i].n = k;
                bg_set_rare (&o->xneedles[i]);
            }
        }
        o->kw_blk = malloc ((size_t) n_needles * sizeof *o->kw_blk);
        o->kw_line = malloc ((size_t) n_needles * sizeof *o->kw_line);
        if (!o->kw_blk || !o->kw_line) return -1;
        if (n_needles >= BG_SET_MIN)
        {
            o->set = bg_set_make (o, o->needles, n_needles);
            if (o->xneedles && !o->wflag) o->xset = bg_set_make (o, o->xneedles, n_needles);
        }
        return 0;
    }
    for (int i = 0; i < n_needles; i++) free (needles[i].s);
    free (needles);

    /* The regex engine. -F arms are escaped into BREs. */
    o->mode = BG_REGEX;
    if (o->Fflag) flags &= ~REG_EXTENDED;
    bg_str *texts = malloc ((size_t) o->n_arms * sizeof *texts);
    if (!texts) return -1;
    int any_backref = 0;
    o->nl_safe = 1;
    for (int i = 0; i < o->n_arms; i++)
    {
        if (bg_can_match_delim (&o->arms[i], o->delim)) o->nl_safe = 0;
        if (o->Fflag)
        {
            texts[i].s = bg_fixed_to_bre (&o->arms[i]);
            if (!texts[i].s) { for (int j = 0; j < i; j++) free (texts[j].s); free (texts); return -1; }
            texts[i].n = strlen (texts[i].s);
        }
        else
        {
            if (strlen (o->arms[i].s) == o->arms[i].n) {
                char *folded = bg_fold_reps (o->arms[i].s, ere);
                if (folded) { free (o->arms[i].s); o->arms[i].s = folded; o->arms[i].n = strlen (folded); }
            }
            texts[i].s = o->arms[i].s; texts[i].n = o->arms[i].n;
            bg_str lit, must; int br, b, e;
            if (bg_analyze (&o->arms[i], ere, &lit, &must, &br, &b, &e))
            {
                if (o->n_arms == 1) { o->must = lit; bg_set_rare (&o->must); } else free (lit.s);
            }
            else
            {
                if (o->n_arms == 1) o->must = must; else free (must.s);
            }
            if (br) any_backref = 1;
        }
    }
    if (o->n_arms == 1 && o->Fflag)
    {
        /* a fixed string through the regex engine: itself is its must */
        o->must.s = malloc (o->arms[0].n + 1);
        if (o->must.s) { memcpy (o->must.s, o->arms[0].s, o->arms[0].n); o->must.n = o->arms[0].n; }
    }
    if (o->as_given) o->must.n = 0;
    if (o->must.n && o->iflag) bg_fold_span (o, &o->must);
    if (o->must.n) { o->fold = o->iflag; bg_set_rare (&o->must); }
    else { free (o->must.s); o->must.s = NULL; }

    int rc = 0;
    if (o->n_arms == 1 || !any_backref)
    {
        char *s = bg_join_arms (o, texts);
        o->re = calloc (1, sizeof *o->re);
        if (!s || !o->re || bg_compile_one (&o->re[0], s, flags) < 0) rc = -1;
        else {
            o->n_re = 1;
            if (!o->Fflag && (engine || o->oflag || o->wflag || o->color)
                && bg_repeats_anchor (s)) {
                bg_repeat_anchors = 0;
                o->unchecked_span = bg_compile (s, flags);
                bg_repeat_anchors = 1;
                if (!o->unchecked_span) rc = -1;
                o->verify_selection = engine;
                if (engine) o->nl_safe = 0;
            }
            if (!o->verify_selection) o->re_ns = bg_compile (s, flags | REG_NOSUB);
        }
        free (s);
    }
    else
    {
        o->re = calloc ((size_t) o->n_arms, sizeof *o->re);
        if (!o->re) rc = -1;
        for (int i = 0; i < o->n_arms && rc == 0; i++)
        {
            if (bg_compile_one (&o->re[i], texts[i].s, flags) < 0) rc = -1;
            else o->n_re++;
        }
    }
    if (o->Fflag) for (int i = 0; i < o->n_arms; i++) free (texts[i].s);
    free (texts);
    return rc;
}

static void
bg_free (bg_opts *o)
{
    for (int i = 0; i < o->n_arms; i++) free (o->arms[i].s);
    free (o->arms);
    for (int i = 0; i < o->n_needles; i++) { free (o->needles[i].s); if (o->xneedles) free (o->xneedles[i].s); }
    free (o->needles); free (o->xneedles);
    bg_set_free (o->set); bg_set_free (o->xset);
    free (o->must.s);
    for (int i = 0; i < o->n_re; i++) regfree (&o->re[i]);
    free (o->re);
    if (o->re_ns) { regfree (o->re_ns); free (o->re_ns); }
    if (o->span) { regfree (o->span); free (o->span); }
    if (o->unchecked_span) { regfree (o->unchecked_span); free (o->unchecked_span); }
    free (o->combined);
    if (o->pcre_md) pcre2_match_data_free (o->pcre_md);
    if (o->pcre) pcre2_code_free (o->pcre);
    if (o->pcre_ctx) pcre2_match_context_free (o->pcre_ctx);
    free (o->kw_blk); free (o->kw_line);
    free (o->ob);
    for (int i = 0; i < o->n_rules; i++) free (o->rules[i].glob);
    free (o->rules);
    bos_free_list (o->excl_dir_globs, o->n_excl_dir);
}

/* ------------------------------------------------------------- options --- */

static void
bg_print_help (void)
{
    puts ("Usage: grep [OPTION]... PATTERNS [FILE]...");
    puts ("  -E, --extended-regexp       PATTERNS are extended regular expressions");
    puts ("  -F, --fixed-strings         PATTERNS are strings");
    puts ("  -G, --basic-regexp          PATTERNS are basic regular expressions (default)");
    puts ("  -P, --perl-regexp           PATTERNS are Perl regular expressions (if built in)");
    puts ("  -e, --regexp=PATTERNS       use PATTERNS for matching (a newline separates them)");
    puts ("  -f, --file=FILE             take PATTERNS from FILE (- is stdin)");
    puts ("  -i, -y, --ignore-case       ignore case distinctions");
    puts ("  -w, --word-regexp           match only whole words");
    puts ("  -x, --line-regexp           match only whole lines");
    puts ("  -z, --null-data             a data line ends in NUL, not newline");
    puts ("  -s, --no-messages           suppress error messages");
    puts ("  -v, --invert-match          select non-matching lines");
    puts ("  -m, --max-count=NUM         stop after NUM selected lines");
    puts ("  -T, --initial-tab           align line content after any prefixes");
    puts ("  -b, --byte-offset           print the byte offset with output lines");
    puts ("  -n, --line-number           print line number with output lines");
    puts ("  -H, --with-filename         print file name with output lines");
    puts ("  -h, --no-filename           suppress the file name prefix on output");
    puts ("      --label=LABEL           use LABEL as the standard input file name prefix");
    puts ("  -o, --only-matching         show only nonempty parts of lines that match");
    puts ("  -q, --quiet, --silent       suppress all normal output");
    puts ("      --binary-files=TYPE     TYPE is 'binary', 'text', or 'without-match'");
    puts ("  -a, --text                  equivalent to --binary-files=text");
    puts ("  -I                          equivalent to --binary-files=without-match");
    puts ("      --line-buffered         flush each output record");
    puts ("  -d, --directories=ACTION    read, skip or recurse into directories");
    puts ("  -D, --devices=ACTION        read or skip special files");
    puts ("  -U, --binary                accept binary I/O mode (native on Linux)");
    puts ("      --exclude-from=FILE     read filename exclusion globs from FILE");
    puts ("  -r, --recursive             like --directories=recurse");
    puts ("  -R, --dereference-recursive likewise, but follow all symlinks");
    puts ("      --include=GLOB          search only files that match GLOB");
    puts ("      --exclude=GLOB          skip files that match GLOB");
    puts ("      --exclude-dir=GLOB      skip directories that match GLOB");
    puts ("  -L, --files-without-match   print only names of FILEs with no selected lines");
    puts ("  -l, --files-with-matches    print only names of FILEs with selected lines");
    puts ("  -c, --count                 print only a count of selected lines per FILE");
    puts ("  -Z, --null                  print 0 byte after FILE name");
    puts ("  -B, --before-context=NUM    print NUM lines of leading context");
    puts ("  -A, --after-context=NUM     print NUM lines of trailing context");
    puts ("  -C, --context=NUM, -NUM     print NUM lines of output context");
    puts ("      --group-separator=SEP   print SEP on line between matches with context");
    puts ("      --no-group-separator    do not print separator for matches with context");
    puts ("      --color[=WHEN]          highlight matches (always, auto, never)");
    puts ("Exit status: 0 when a line matched, 1 when none did, 2 after an error.");
}

static void
bg_print_version (void)
{
    puts ("grep (GNU grep) 3.11");
}

static void
bg_usage (void)
{
    fputs ("Usage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.\n", stderr);
}

static int
bg_file_rule (bg_opts *o, const char *glob, int include)
{
    if (o->n_rules == o->cap_rules
        && bos_grow_list (&o->rules, &o->cap_rules, sizeof *o->rules) < 0) return -1;
    char *copy = strdup (glob);
    if (!copy) return -1;
    o->rules[o->n_rules++] = (struct bg_rule) { copy, include };
    return 0;
}

static int
bg_exclude_file (bg_opts *o, const char *name)
{
    FILE *in = !strcmp (name, "-") ? stdin : fopen (name, "r");
    if (!in) return -1;
    char *line = NULL;
    size_t cap = 0;
    ssize_t n;
    int rc = 0;
    while ((n = getline (&line, &cap, in)) >= 0) {
        while (n && isspace ((unsigned char) line[n - 1])) n--;
        line[n] = 0;
        if (bg_file_rule (o, line, 0) < 0) { rc = -1; break; }
    }
    if (ferror (in)) rc = -1;
    int err = errno;
    if (in != stdin) fclose (in);
    free (line);
    errno = err;
    return rc;
}

enum {
    BG_NO_IGNORE_CASE = BOS_OPT_FIRST, BG_LINE_BUFFERED, BG_LABEL, BG_GROUP_SEPARATOR,
    BG_NO_GROUP_SEPARATOR, BG_COLOR, BG_BINARY_FILES, BG_INCLUDE, BG_EXCLUDE,
    BG_EXCLUDE_FROM, BG_EXCLUDE_DIR
};

#define BG_SHORT_OPTIONS "0123456789A:B:C:D:EFGHILPTUVX:abcd:e:f:hilm:noqrRsuvwxyZz"

/* In the order grep lists them when an abbreviation fits several. */
static const struct bos_longopt bg_long_options[] = {
    {"basic-regexp", BOS_NO_ARG, 'G'}, {"extended-regexp", BOS_NO_ARG, 'E'},
    {"fixed-regexp", BOS_NO_ARG, 'F'}, {"fixed-strings", BOS_NO_ARG, 'F'},
    {"perl-regexp", BOS_NO_ARG, 'P'}, {"after-context", BOS_REQ_ARG, 'A'},
    {"before-context", BOS_REQ_ARG, 'B'}, {"binary-files", BOS_REQ_ARG, BG_BINARY_FILES},
    {"byte-offset", BOS_NO_ARG, 'b'}, {"context", BOS_REQ_ARG, 'C'},
    {"color", BOS_OPT_ARG, BG_COLOR}, {"colour", BOS_OPT_ARG, BG_COLOR},
    {"count", BOS_NO_ARG, 'c'}, {"devices", BOS_REQ_ARG, 'D'},
    {"directories", BOS_REQ_ARG, 'd'}, {"exclude", BOS_REQ_ARG, BG_EXCLUDE},
    {"exclude-from", BOS_REQ_ARG, BG_EXCLUDE_FROM}, {"exclude-dir", BOS_REQ_ARG, BG_EXCLUDE_DIR},
    {"file", BOS_REQ_ARG, 'f'}, {"files-with-matches", BOS_NO_ARG, 'l'},
    {"files-without-match", BOS_NO_ARG, 'L'}, {"group-separator", BOS_REQ_ARG, BG_GROUP_SEPARATOR},
    {"help", BOS_NO_ARG, BOS_OPT_HELP}, {"include", BOS_REQ_ARG, BG_INCLUDE},
    {"ignore-case", BOS_NO_ARG, 'i'}, {"no-ignore-case", BOS_NO_ARG, BG_NO_IGNORE_CASE},
    {"initial-tab", BOS_NO_ARG, 'T'}, {"label", BOS_REQ_ARG, BG_LABEL},
    {"line-buffered", BOS_NO_ARG, BG_LINE_BUFFERED}, {"line-number", BOS_NO_ARG, 'n'},
    {"line-regexp", BOS_NO_ARG, 'x'}, {"max-count", BOS_REQ_ARG, 'm'},
    {"no-filename", BOS_NO_ARG, 'h'}, {"no-group-separator", BOS_NO_ARG, BG_NO_GROUP_SEPARATOR},
    {"no-messages", BOS_NO_ARG, 's'}, {"null", BOS_NO_ARG, 'Z'},
    {"null-data", BOS_NO_ARG, 'z'}, {"only-matching", BOS_NO_ARG, 'o'},
    {"quiet", BOS_NO_ARG, 'q'}, {"recursive", BOS_NO_ARG, 'r'},
    {"dereference-recursive", BOS_NO_ARG, 'R'}, {"regexp", BOS_REQ_ARG, 'e'},
    {"invert-match", BOS_NO_ARG, 'v'}, {"silent", BOS_NO_ARG, 'q'},
    {"text", BOS_NO_ARG, 'a'}, {"binary", BOS_NO_ARG, 'U'},
    {"unix-byte-offsets", BOS_NO_ARG, 'u'}, {"version", BOS_NO_ARG, BOS_OPT_VERSION},
    {"with-filename", BOS_NO_ARG, 'H'}, {"word-regexp", BOS_NO_ARG, 'w'},
    {NULL, 0, 0}
};

#define BG_FAIL(code) do { rc = (code); goto out; } while (0)

static int
grep_main (WORD_LIST *list)
{
    bg_opts o;
    memset (&o, 0, sizeof o);
    int rc = EXECUTION_SUCCESS;
    int have_e = 0;                 /* -e or -f given: the first operand is a file */
    int n_files = 0;
    bos_getopt opts;
    size_t words = 1;
    for (WORD_LIST *w = list; w; w = w->next) words++;
    const char **paths = malloc (words * sizeof *paths);
    if (!paths) { builtin_error ("out of memory"); return EXECUTION_FAILURE; }

    int a_set = 0, b_set = 0;       /* -A/-B given: -C no longer sets that side */
    int show_help = 0, show_version = 0;
    const char *after_digit = NULL;     /* where a -NUM goes on */
    int digits = 0;
    int matcher = 0, c;
    /* egrep is grep -E. fgrep is grep -F. A later matcher option conflicts.
       rgrep is grep -r. A later directory action can still replace it. */
    if (bg_name == 'e')
        matcher = 'E';
    else if (bg_name == 'f')
        matcher = 'F';
    if (bg_name == 'r')
    {
        o.rflag = 1;
        o.skip_dirs = 0;
        o.Rflag = 0;
    }
    bos_getopt_init (&opts, "grep", BG_SHORT_OPTIONS, bg_long_options, list);
    opts.no_hint = 1;
    while ((c = bos_getopt_next (&opts)) != -1)
    {
        const char *val = opts.optarg;
        switch (c)
        {
            case 'X':
                if (!strcmp (val, "grep")) c = 'G';
                else if (!strcmp (val, "fgrep")) c = 'F';
                else if (!strcmp (val, "perl")) c = 'P';
                else if (!strcmp (val, "egrep") || !strcmp (val, "awk") || !strcmp (val, "gawk") || !strcmp (val, "posixawk")) c = 'E';
                else { builtin_error ("invalid matcher %s", val); BG_FAIL (2); }
                /* FALLTHROUGH */
            case 'E': case 'G': case 'F': case 'P':
                if (matcher && matcher != c) { builtin_error ("conflicting matchers specified"); BG_FAIL (2); }
                matcher = c;
                break;
            case 'U': break; /* no text/binary fd distinction on Linux */
            case 'i': case 'y': o.iflag = 1; break;
            case BG_NO_IGNORE_CASE: o.iflag = 0; break;
            case 'v': o.vflag = 1; break;
            case 'c': o.cflag = 1; break;
            case 'l': o.lflag = 1; o.Lflag = 0; break;
            case 'L': o.Lflag = 1; o.lflag = 0; break;
            case 'n': o.nflag = 1; break;
            case 'T': o.initial_tab = 1; break;
            case 'u': builtin_error ("warning: --unix-byte-offsets (-u) is obsolete"); break;
            case 'b': o.bflag = 1; break;
            case 'z': o.zdflag = 1; break;
            case 'o': o.oflag = 1; break;
            case 'r': o.rflag = 1; o.skip_dirs = 0; o.Rflag = 0; break;
            case 'R': o.rflag = 1; o.skip_dirs = 0; o.Rflag = 1; break;
            case 'H': o.Hflag = 1; o.hflag = 0; break;
            case 'h': o.hflag = 1; o.Hflag = 0; break;
            case 'V': case BOS_OPT_VERSION: show_version = 1; break;
            case BOS_OPT_HELP: show_help = 1; break;
            case 'q': o.qflag = 1; break;
            case 's': o.sflag = 1; break;
            case 'w': o.wflag = 1; break;
            case 'x': o.xflag = 1; break;
            case 'Z': o.Zflag = 1; break;
            case 'a': o.aflag = 1; break;
            case 'I': o.Iflag = 1; break;
            case BG_LINE_BUFFERED: o.line_buffered = 1; break;
            case BG_LABEL: o.label = val; break;
            case BG_GROUP_SEPARATOR: o.group_sep = val; o.no_group_sep = 0; break;
            case BG_NO_GROUP_SEPARATOR: o.no_group_sep = 1; o.group_sep = NULL; break;
            case BG_COLOR:
                if (!val) val = "auto";
                if (!strcasecmp (val, "always") || !strcasecmp (val, "yes") || !strcasecmp (val, "force")) o.color = 1;
                else if (!strcasecmp (val, "never") || !strcasecmp (val, "no") || !strcasecmp (val, "none")) o.color = 0;
                else if (!strcasecmp (val, "auto") || !strcasecmp (val, "tty") || !strcasecmp (val, "if-tty")) {
                    const char *term = getenv ("TERM");
                    o.color = term && strcmp (term, "dumb") && isatty (STDOUT_FILENO);
                } else show_help = 1;
                break;
            case BG_BINARY_FILES:
                if (!strcmp (val, "text")) { o.aflag = 1; o.Iflag = 0; }
                else if (!strcmp (val, "without-match")) { o.Iflag = 1; o.aflag = 0; }
                else if (!strcmp (val, "binary")) { o.aflag = 0; o.Iflag = 0; }
                else { builtin_error ("unknown binary-files type"); BG_FAIL (EX_USAGE); }
                break;
            case BG_INCLUDE: case BG_EXCLUDE:
                if (bg_file_rule (&o, val, c == BG_INCLUDE) < 0) BG_FAIL (2);
                break;
            case BG_EXCLUDE_FROM:
                if (bg_exclude_file (&o, val) < 0) { builtin_error ("%s: %s", val, strerror (errno)); BG_FAIL (2); }
                break;
            case BG_EXCLUDE_DIR:
            {
                /* A trailing slash (from completion) is dropped, as GNU. */
                if (o.n_excl_dir == o.cap_excl_dir
                    && bos_grow_list (&o.excl_dir_globs, &o.cap_excl_dir, sizeof *o.excl_dir_globs) < 0)
                    BG_FAIL (2);
                char *trim = strdup (val);
                if (!trim) BG_FAIL (2);
                for (size_t k = strlen (trim); k > 1 && trim[k - 1] == '/'; k--) trim[k - 1] = 0;
                o.excl_dir_globs[o.n_excl_dir++] = trim;
                break;
            }
            case 'm':
            {
                char *end;
                long limit = strtol (val, &end, 10);
                if (end == val || *end) { builtin_error ("invalid max count"); BG_FAIL (2); }
                o.mflag = limit < 0 ? -1 : limit;
                o.mflag_set = 1;
                break;
            }
            case 'd':
            {
                static const char *const names[] = { "read", "recurse", "skip", NULL };
                static const int vals[] = { 'r', 'R', 's' };
                int action = bos_argmatch (NULL, "--directories", val, names, vals);
                /* Unlike the other mistakes, this one exits with 1. */
                if (action < 0) { bg_usage (); BG_FAIL (1); }
                o.rflag = action == 'R';
                o.skip_dirs = action == 's';
                break;
            }
            case 'D':
                if (!strcmp (val, "skip")) o.devices = -1;
                else if (!strcmp (val, "read")) o.devices = 1;
                else { builtin_error ("unknown devices method"); BG_FAIL (2); }
                break;
            case 'e':
                if (bg_add_patterns (&o, val, strlen (val)) < 0) BG_FAIL (EXECUTION_FAILURE);
                have_e = 1;
                break;
            case 'f':
                if (bg_add_pattern_file (&o, val) < 0) { bg_file_error (&o, val, errno); BG_FAIL (2); }
                have_e = 1;
                break;
            case 'A': case 'B': case 'C':
            {
                int n;
                if (bg_parse_count (val, &n) < 0)
                {
                    builtin_error ("%s: invalid context length argument", val);
                    BG_FAIL (EX_USAGE);
                }
                /* An explicit -A or -B wins over -C, in any order. */
                if (c == 'A') { o.A = n; a_set = 1; }
                else if (c == 'B') { o.B = n; b_set = 1; }
                else { if (!a_set) o.A = n; if (!b_set) o.B = n; }
                o.ctx = 1;
                break;
            }
            case '0': case '1': case '2': case '3': case '4':
            case '5': case '6': case '7': case '8': case '9':
                /* -NUM: -C NUM */
                if (opts.cluster - 1 != after_digit) digits = 0;
                after_digit = opts.cluster;
                if (digits < 100000000) digits = digits * 10 + (c - '0');
                if (!a_set) o.A = digits;
                if (!b_set) o.B = digits;
                o.ctx = 1;
                break;
            default:
                bg_usage ();
                BG_FAIL (EX_USAGE);
        }
    }
    if (show_version) { bg_print_version (); BG_FAIL (EXECUTION_SUCCESS); }
    if (show_help) { bg_print_help (); BG_FAIL (EXECUTION_SUCCESS); }
    o.Eflag = matcher == 'E'; o.Gflag = matcher == 'G'; o.Fflag = matcher == 'F'; o.Pflag = matcher == 'P';
    if (!have_e && opts.noperands)
    {
        if (bg_add_patterns (&o, opts.operands[0], strlen (opts.operands[0])) < 0) BG_FAIL (EXECUTION_FAILURE);
        have_e = 2;
    }
    for (int i = have_e == 2; i < opts.noperands; i++) paths[n_files++] = opts.operands[i];

    if (o.color && bg_setup_colors (&o) < 0) BG_FAIL (2);
    if (!have_e)
    {
        bg_usage ();
        BG_FAIL (EX_USAGE);
    }
    if (o.xflag) o.wflag = 0;               /* -x takes precedence, as GNU */
    o.delim = o.zdflag ? '\0' : '\n';

    /* No pattern at all (-f /dev/null): nothing matches, which -v turns
       into everything; and -x/-w are moot. As GNU. */
    if (o.n_arms == 0)
    {
        o.vflag = !o.vflag; o.xflag = o.wflag = 0;
        if (bg_add_arm (&o, "", 0) < 0) BG_FAIL (EXECUTION_FAILURE);
    }
    /* Nothing can be selected: -m 0, or -v of the one empty pattern that
       matches every line. GNU exits 1 without reading, and prints nothing. */
    if ((o.mflag_set && o.mflag == 0)
        || (o.n_arms == 1 && o.arms[0].n == 0 && o.vflag && !o.xflag && !o.wflag))
    {
        if (!o.Lflag) BG_FAIL (1);
    }
    /* -q overrides -l/-L, which override -c; no context under any of them. */
    if (o.qflag) o.lflag = o.Lflag = 0;
    if (o.qflag || o.lflag || o.Lflag) { o.cflag = 0; o.A = o.B = 0; }

    if (bg_setup (&o) < 0) BG_FAIL (2);

    {
        struct stat ost;
        if (fstat (STDOUT_FILENO, &ost) == 0)
        {
            if (S_ISREG (ost.st_mode))
            {
                o.stdout_reg = 1;
                o.stdout_dev = ost.st_dev;
                o.stdout_ino = ost.st_ino;
            }
            else if (S_ISCHR (ost.st_mode))
            {
                struct stat nullst;
                /* Same device as /dev/null, including a symlink to it.
                   /dev/zero and a closed standard output still report. */
                if (stat ("/dev/null", &nullst) == 0
                    && ost.st_dev == nullst.st_dev
                    && ost.st_ino == nullst.st_ino)
                    o.stdout_null = 1;
            }
        }
    }
    long total = 0;
    int err = 0, lost = 0;
    if (n_files == 0)
    {
        if (o.rflag) { paths[n_files++] = "."; o.implicit_dot = 1; }
        else
        {
            long c = bg_grep_file (&o, AT_FDCWD, NULL, NULL, 1, 0);
            if (c < 0) err = 1; else total += c;
        }
    }
    o.n_operands = n_files;
    for (int i = 0; i < n_files; i++)
    {
        if (o.qflag && total > 0) break;
        long c = o.rflag && strcmp (paths[i], "-") ? bg_grep_recursive (&o, AT_FDCWD, paths[i], paths[i], 0)
                         : bg_grep_file (&o, AT_FDCWD, paths[i], paths[i], n_files, 0);
        if (c < 0) err = 1; else total += c;
    }
    lost = ferror (stdout) && !o.out_errno;
    errno = 0;
    fflush (stdout);
    /* 0 if any line was selected, 1 if none, 2 on an error; with -q a
       match wins over an earlier error, as GNU. */
    if (o.qflag && total > 0) rc = 0;
    else if (err) rc = 2;
    else rc = total > 0 ? 0 : 1;
out:;
    /* What failed before the end, at a message, leaves no reason. */
    int why = errno;
    if (fflush (stdout) == EOF || ferror (stdout))
    {
        int e = fcntl (STDOUT_FILENO, F_GETFD) < 0 ? EBADF : lost ? 0 : o.out_errno ? o.out_errno : why ? why : EIO;
        if (e) builtin_error ("write error: %s", strerror (e));
        else builtin_error ("write error");
        clearerr (stdout);
        rc = 2;
    }
    free (o.color_env);
    bg_free (&o);
    bos_getopt_free (&opts);
    free (paths);
    return rc;
}

int
grep_builtin (WORD_LIST *list)
{
    /* egrep, fgrep and rgrep are grep, also in messages. */
    char *name = this_command_name;
    bg_name = name && (!strcmp (name, "egrep") || !strcmp (name, "fgrep") || !strcmp (name, "rgrep")) ? name[0] : 0;
    if (bg_name)
        this_command_name = (char *) "grep";
    int rc = bos_run_text_command (grep_main, list, 0);
    this_command_name = name;
    return rc;
}

char *grep_doc[] = {
    "Search FILEs (or standard input) for lines matching PATTERNS.",
    "",
    "    grep [OPTION]... PATTERNS [FILE]...",
    "",
    "PATTERNS are basic regular expressions as in GNU grep (\\( \\) \\| \\+",
    "\\? \\{ \\} are operators); -E makes them extended, -F fixed strings.",
    "A newline in PATTERNS separates patterns, as do repeated -e and the",
    "lines of -f FILE. Output, exit status and the treatment of binary",
    "files, context, -m and -w follow GNU grep 3.11.",
    "",
    "Patterns:",
    "  -E, --extended-regexp     patterns are extended regular expressions",
    "  -F, --fixed-strings       patterns are plain strings",
    "  -G, --basic-regexp        patterns are basic expressions (the default)",
    "  -P, --perl-regexp         patterns are Perl expressions (PCRE2)",
    "  -e, --regexp=PATTERNS     search for PATTERNS",
    "  -f, --file=FILE           read patterns from FILE; - is standard input",
    "  -i, -y, --ignore-case     do not tell upper case from lower case",
    "      --no-ignore-case      tell them apart (the default)",
    "  -w, --word-regexp         match whole words only",
    "  -x, --line-regexp         match whole lines only",
    "  -z, --null-data           lines end with a NUL byte, not a newline",
    "",
    "Output:",
    "  -m, --max-count=NUM       stop after NUM selected lines",
    "  -v, --invert-match        select the lines that do not match",
    "  -b, --byte-offset         show the byte offset with each line",
    "  -n, --line-number         show the line number with each line",
    "      --line-buffered       write out every line at once",
    "  -H, --with-filename       show the file name with each line",
    "  -h, --no-filename         never show the file name",
    "      --label=LABEL         name of standard input in the output",
    "  -o, --only-matching       show only the parts that match",
    "  -q, --quiet, --silent     show nothing; the exit status tells",
    "  -s, --no-messages         say nothing of files that cannot be read",
    "  -L, --files-without-match show the names of files without a match",
    "  -l, --files-with-matches  show the names of files with a match",
    "  -c, --count               show only the number of selected lines",
    "  -T, --initial-tab         line the text up with a tab",
    "  -Z, --null                end file names with a NUL byte",
    "      --color[=WHEN]        mark matches: always, never or auto;",
    "      --colour[=WHEN]         both spellings are the same",
    "",
    "Files:",
    "      --binary-files=TYPE   binary files are binary, text or without-match",
    "  -a, --text                the same as --binary-files=text",
    "  -I                        the same as --binary-files=without-match",
    "  -U, --binary              accepted; it changes nothing here",
    "  -d, --directories=ACTION  for directories: read, recurse or skip",
    "  -D, --devices=ACTION      for devices, pipes and sockets: read or skip",
    "  -r, --recursive           search directories; links only when named",
    "  -R, --dereference-recursive",
    "                            search directories and follow all links",
    "      --include=GLOB        search only files whose name matches GLOB",
    "      --exclude=GLOB        leave out files whose name matches GLOB",
    "      --exclude-from=FILE   leave out files matching the globs in FILE",
    "      --exclude-dir=GLOB    leave out directories matching GLOB",
    "",
    "Context:",
    "  -A, --after-context=NUM   show NUM lines after each match",
    "  -B, --before-context=NUM  show NUM lines before each match",
    "  -C, -NUM, --context=NUM   show NUM lines on both sides",
    "      --group-separator=SEP put SEP between groups instead of --",
    "      --no-group-separator  put nothing between groups",
    "",
    "      --help                show this help and exit",
    "  -V, --version             show the version and exit",
    "",
    "Exit: 0 if a line is selected, 1 if none, 2 on an error.",
    (char *)NULL
};

struct builtin grep_struct = {
    "grep",
    grep_builtin,
    BUILTIN_ENABLED,
    grep_doc,
    "grep [-EFGPiyvwxclLqsnbHhoaIzZrR] [-m N] [-e PAT]... [-f FILE]... [-A N] [-B N] [-C N] [PATTERNS] [FILE...]",
    0
};
