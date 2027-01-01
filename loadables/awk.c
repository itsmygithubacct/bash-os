/* SPDX-License-Identifier: MIT */
/* awk.c — POSIX-subset awk(1) as a bash builtin.
 *
 * Phase A of bash-os shell-ergonomics. Hand-rolled recursive descent,
 * no generated grammar, no vendored bwk source. Targets the patterns that real-world awk
 * one-liners need.
 *
 * Supported (v1):
 *   - BEGIN { ... } / END { ... } blocks
 *   - pattern { action } pairs
 *   - patterns: /regex/, comparison expressions, BEGIN/END
 *   - actions: print, printf, gsub, sub, getline (next-line form),
 *     control flow (if/else, while, for, for-in, break, continue)
 *   - operators: + - * / % ^ **, == != < <= > >=, ~ !~, && || !,
 *     concat (juxtaposition), assignment (= += -= *= /= %= ^= **=),
 *     prefix/postfix ++/-- on variables, arrays, and fields,
 *     and ternary ?:
 *   - variables: NR, FNR, NF, FS, OFS, RS, ORS, FILENAME, $0..$N, user
 *     scalars, assoc arrays. NR and FNR are writable scalar values;
 *     automatic record reads increment their current integer values. FNR
 *     resets at startup and when a new named input file is opened.
 *   - builtins: length, substr, index, split, sprintf, gsub, sub,
 *     match, int, sqrt, sin, cos, log, exp, close, fflush, system
 *     (refuses when BASHAWK_ALLOW_SYSTEM=0 — see security
 *     review §3.4)
 *   - pipe redirections (`print | "cmd"`, `"cmd" | getline`) execute
 *     "/bin/sh -c CMD" via explicit fork+execv with SIGCHLD-disposition
 *     reset + blocked critical section + O_CLOEXEC pipe FDs (V42-11
 *     helper-exec hardening replacing the prior popen()/pclose() pair;
 *     /bin/sh -c quoting/command semantics preserved verbatim)
 *   - flags: -F:, -v var=val, -f script-file, -e SCRIPT (multi-OK)
 *   - NUL bytes as data everywhere (gawk): records, program strings and
 *     escapes ("\0", "\000", "\x00"), -v/-F/operand values, regex literals,
 *     and RS/FS/OFS/ORS/SUBSEP; `print (a, b)` / `printf (fmt, ...)` lists
 *
 * Also supported (added since v1, code-vs-doc audit 2026-05-07):
 *   - user-defined functions: `function name(args, locals) { body }`
 *   - two dialects, each with its own parser and messages: mawk 1.3.4, the
 *     default, with its regular expressions, for-in order, random numbers
 *     and error recovery; and gawk with BASHOS_AWK_DIALECT=gawk
 *   - do-while loops
 *   - nextfile statement
 *   - ENVIRON associative array (populated from host environment)
 *   - getline from FILE (`getline var < "file"`, `getline < "file"`)
 *   - command pipes: `cmd | getline var`
 *   - file/pipe print redirects: `print > "file"`, `print >> "file"`,
 *     `print | "cmd"`
 *   - SUBSEP-shaped multi-dim arrays via `a[i,j]` → `a["i" SUBSEP "j"]`
 *
 * Output buffering (gawk/mawk parity): standard output is fully buffered
 * while it is not a terminal, instead of Bash's line buffering (one write
 * per record). All output is flushed before system(), before a command
 * pipe (`print | "cmd"`, `"cmd" | getline`) starts, before close(), on
 * fflush() and at exit; stdout is flushed at the opening of any other
 * redirection. "/dev/stdout" and "/dev/stderr" name the standard streams
 * themselves. A terminal stdout keeps line buffering, and partial output
 * is flushed before each record read from a terminal. The shell's own
 * line buffering is restored on every exit, including an interrupt.
 *
 * Genuinely out of scope:
 *   - RT (record terminator) variable
 * For those use system+ awk.
 *
 * Re-entrance: all interpreter state in a single context allocated at
 * builtin entry, freed at exit. No static globals. Repeated invocation
 * in one bash session must not leak.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#include <config.h>

#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <langinfo.h>
#include <locale.h>
#include <sys/syscall.h>
#include <stdio_ext.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <errno.h>
#include <limits.h>
/* Records may hold NUL bytes, so matching needs REG_STARTEND and GNU syntax
   bits: use the GNU regex engine of sed. glibc has both, but refuses ranges
   such as [à-ü] in C.UTF-8, which gawk, with an engine of its own, takes:
   RE_BASHOS_WIDE_RANGES. */
#include "sed-regex.h"
#include <math.h>
#include <ctype.h>
#include <wchar.h>
#include <wctype.h>
#include <time.h>
#include <sys/time.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <spawn.h>
#include <sys/stat.h>
#include <sys/resource.h>

#include "loadables.h"
#include "free-list.h"
#include "child-wait.h"
#include "hex.h"
#include "civil-time.h"
#include "zone-display.h"
#include "text-ctype.h"
#include "shim-prog-name.h"
#include "stdbuf-mode.h"
#include "error.h"
#include "utility-signal.h"
#include "write-all.h"
#include "own-stdin.h"
#include "plain-search.h"

/* Use the shell's checked allocation convention throughout the interpreter.
   Returning a null or partially reallocated variable table is not recoverable. */
static void *bawk_calloc (size_t n, size_t size)
{
    if (size && n > SIZE_MAX / size) { fatal_error ("awk: allocation too large"); abort (); }
    size_t total = n * size;
    void *p = xmalloc (total ? total : 1);
    memset (p, 0, total);
    return p;
}
static char *bawk_strndup (const char *s, size_t limit)
{
    size_t n = strnlen (s, limit);
    if (n == SIZE_MAX) { fatal_error ("awk: string too large"); abort (); }
    char *p = xmalloc (n + 1);
    memcpy (p, s, n); p[n] = 0;
    return p;
}
static char *bawk_strdup (const char *s) { return bawk_strndup (s, strlen (s)); }
/* A NUL-terminated copy of the LEN bytes at S, which may themselves hold NUL. */
static char *bawk_strndup_mem (const char *s, size_t len)
{
    if (len == SIZE_MAX) { fatal_error ("awk: string too large"); abort (); }
    char *p = xmalloc (len + 1);
    if (len) memcpy (p, s, len);
    p[len] = 0;
    return p;
}

/* Regular expressions see the whole counted string: REG_STARTEND bounds the
   search, so a NUL is data and \< or ^ know the byte before OFF. Patterns are
   compiled with GNU awk's dot: `.` and [^x] match NUL (gawk, mawk). Offsets in
   *M are from S. Process-global syntax is restored for other loadables. */
/* A compiled pattern. TEXT is the pattern itself if it is only text. */
typedef struct {
    regex_t re;
    char *text;
    size_t text_len;
} bawk_regex;
static const char *bawk_regcomp_raw (bawk_regex *, const char *, size_t);

/* Set for a mawk run. */
static int bawk_lex_mawk;

/* A '{' that cannot begin an interval is an ordinary character in awk
   regexes (mawk, gawk, BWK awk): /{/, /{$/, /a{b}/, "a{". The ERE compiler
   rejects those, so return a copy of PAT with such a brace escaped, or NULL
   when nothing changes. An interval is a '{' after an atom, then DIGITS,
   DIGITS",", DIGITS","DIGITS or ","DIGITS, then '}'. "{}" and "{,}" keep
   that shape and are left for the compiler to judge. A '{' at the start, or
   after '(', '|' or '^', has no atom before it. Bracket expressions and
   escaped characters are copied as they are. */
static char *
bawk_regex_literal_braces (const char *pat, size_t len, size_t *olen)
{
    if (!memchr (pat, '{', len)) return NULL;
    char *out = xmalloc (2 * len + 1);
    size_t o = 0;
    int atom = 0, changed = 0;
    for (size_t i = 0; i < len; i++) {
        char ch = pat[i];
        if (ch == '\\' && i + 1 < len) {
            out[o++] = pat[i++];
            out[o++] = pat[i];
            atom = 1;
            continue;
        }
        if (ch == '[') {
            size_t j = i + 1;
            if (j < len && pat[j] == '^') j++;
            if (j < len && pat[j] == ']') j++;
            while (j < len && pat[j] != ']') {
                if (pat[j] == '[' && j + 1 < len && strchr (":.=", pat[j + 1])) {
                    char cl = pat[j + 1];
                    size_t k = j + 2;
                    while (k + 1 < len && !(pat[k] == cl && pat[k + 1] == ']')) k++;
                    j = k + 1 < len ? k + 2 : len;
                } else j++;
            }
            if (j >= len) j = len - 1;   /* unterminated: the compiler says so */
            memcpy (out + o, pat + i, j - i + 1);
            o += j - i + 1;
            i = j;
            atom = 1;
            continue;
        }
        if (ch == '{') {
            size_t j = i + 1;
            while (j < len && isdigit ((unsigned char) pat[j])) j++;
            if (j < len && pat[j] == ',')
                for (j++; j < len && isdigit ((unsigned char) pat[j]); j++)
                    ;
            if (atom && j < len && pat[j] == '}') {
                memcpy (out + o, pat + i, j - i + 1);
                o += j - i + 1;
                i = j;
                continue;
            }
            out[o++] = '\\';
            out[o++] = '{';
            atom = 1;
            changed = 1;
            continue;
        }
        out[o++] = ch;
        atom = !(ch == '(' || ch == '|' || ch == '^');
    }
    if (!changed) { free (out); return NULL; }
    out[o] = 0;
    *olen = o;
    return out;
}

/* Hard limit on nested expressions and regex groups: prevents stack
   exhaustion by input like `((((((((((((...))))))))))))`. */
#define BAWK_MAX_DEPTH 256

/* ---- mawk's regular expressions ---- */

/* mawk has a matcher of its own: bytes rather than characters, no GNU
   operators (\w is just w), a ')' that closes nothing is an ordinary
   character, [z-a] is the three characters z, - and a, and only [: :] is
   special inside brackets. Rather than teach the matcher all that, rewrite a
   pattern in mawk's syntax as a plain POSIX one, compiled in the C locale. */

typedef struct {
    const char *p, *end;
    const char *error;
    int         some;           /* an operand has been read */
} bawk_mre;
typedef struct {                /* a growing piece of the new pattern */
    char  *s;
    size_t n, cap;
} bawk_mre_text;

static void
bawk_mre_put (bawk_mre_text *t, const char *s, size_t n)
{
    if (t->n + n + 1 > t->cap) {
        t->cap = 2 * (t->n + n) + 16;
        t->s = xrealloc (t->s, t->cap);
    }
    memcpy (t->s + t->n, s, n);
    t->n += n;
    t->s[t->n] = 0;
}
/* T becomes BEFORE T AFTER. */
static void
bawk_mre_wrap (bawk_mre_text *t, const char *before, const char *after)
{
    bawk_mre_text old = *t;
    *t = (bawk_mre_text){0};
    bawk_mre_put (t, before, strlen (before));
    bawk_mre_put (t, old.s ? old.s : "", old.n);
    bawk_mre_put (t, after, strlen (after));
    free (old.s);
}
static void
bawk_mre_put_literal (bawk_mre_text *t, char ch)
{
    if (ch && strchr ("\\^$.[]|()*+?{}", ch)) bawk_mre_put (t, "\\", 1);
    bawk_mre_put (t, &ch, 1);
}
/* The character after a backslash at M->p. */
static char
bawk_mre_escape (bawk_mre *m)
{
    static const char from[] = "abfnrtv", to[] = "\a\b\f\n\r\t\v";
    const char *at;
    int n = 0, v = 0;
    if (*m->p >= '0' && *m->p <= '7') {
        for (; n < 3 && m->p < m->end && *m->p >= '0' && *m->p <= '7'; n++) v = v * 8 + (*m->p++ - '0');
        return (char) v;
    }
    if (*m->p == 'x' && m->p + 1 < m->end && isxdigit ((unsigned char) m->p[1])) {
        for (m->p++; n < 2 && m->p < m->end && isxdigit ((unsigned char) *m->p); n++, m->p++)
            v = v * 16 + (isdigit ((unsigned char) *m->p) ? *m->p - '0' : tolower ((unsigned char) *m->p) - 'a' + 10);
        return (char) v;
    }
    char ch = *m->p++;
    return ch && (at = strchr (from, ch)) ? to[at - from] : ch;
}

/* A bracket expression whose '[' has been read. */
static void
bawk_mre_bracket (bawk_mre *m, bawk_mre_text *t)
{
    static const struct { const char *name; int (*test) (int); } classes[] = {
        {"alnum", isalnum}, {"alpha", isalpha}, {"blank", isblank}, {"cntrl", iscntrl},
        {"digit", isdigit}, {"graph", isgraph}, {"lower", islower}, {"print", isprint},
        {"punct", ispunct}, {"space", isspace}, {"upper", isupper}, {"xdigit", isxdigit},
    };
    char in[256] = {0};
    int negate = 0, prev = -1, first = 1;       /* PREV: what a '-' would extend */
    if (m->p < m->end && *m->p == '^') { negate = 1; m->p++; }
    for (;; first = 0) {
        if (m->p >= m->end) goto bad;
        char ch = *m->p++;
        if (ch == ']' && !first) break;
        if (ch == '[' && m->p < m->end && *m->p == ':') {
            size_t i, n = 0;
            for (i = 0; i < sizeof classes / sizeof *classes; i++) {
                n = strlen (classes[i].name);
                if ((size_t) (m->end - m->p) >= n + 3 && !memcmp (m->p + 1, classes[i].name, n)
                    && !memcmp (m->p + 1 + n, ":]", 2)) break;
            }
            if (i == sizeof classes / sizeof *classes) goto bad;
            for (int k = 0; k < 128; k++) if (classes[i].test (k)) in[k] = 1;
            m->p += n + 3;
            prev = -1;
            continue;
        }
        if (ch == '-' && prev >= 0 && m->p < m->end && *m->p != ']' && !(m->p[0] == '[' && m->p + 1 < m->end && m->p[1] == ':')) {
            const char *back = m->p;
            unsigned char hi = (unsigned char) *m->p++;
            if (hi == '\\' && m->p < m->end) hi = (unsigned char) bawk_mre_escape (m);
            if (hi >= prev) {
                for (int k = prev; k <= hi; k++) in[k] = 1;
                prev = -1;
                continue;
            }
            m->p = back;                        /* not a range */
        } else if (ch == '\\' && m->p < m->end)
            ch = bawk_mre_escape (m);
        prev = (unsigned char) ch;
        in[prev] = 1;
    }
    bawk_mre_put (t, "[", 1);
    for (int k = 0, some = 0; k <= 256; k++) {
        if (k == 256) {
            if (!some) { t->n--; bawk_mre_put (t, "($a)", 4); return; }     /* matches nothing */
            break;
        }
        if (in[k] == negate) continue;
        char ch = (char) k;
        if (k && strchr ("\\]^-[", k)) bawk_mre_put (t, "\\", 1);
        bawk_mre_put (t, &ch, 1);
        some = 1;
    }
    bawk_mre_put (t, "]", 1);
    return;
bad:
    m->error = "bad class -- [], [^] or [";
}

/* The branches up to a ')' that closes DEPTH, or the end. EMPTY is set when
   one of them is empty: 1 if that is the only '|'. */
static void
bawk_mre_branches (bawk_mre *m, bawk_mre_text *out, int depth, int *empty)
{
    int bars = 0;
    *empty = 0;
    if (depth > BAWK_MAX_DEPTH) { m->error = "expression too deep"; return; }
    for (;;) {
        bawk_mre_text t = {0};          /* this branch, its last atom starting at ATOM */
        size_t atom = 0;
        int have = 0, anchor = 0, group = 0;
        while (!m->error && m->p < m->end && *m->p != '|' && !(*m->p == ')' && depth)) {
            char ch = *m->p++;
            const char *brace = m->p;
            if (ch == '{') {            /* DIGITS[,[DIGITS]]} or it is an ordinary '{' */
                while (brace < m->end && isdigit ((unsigned char) *brace)) brace++;
                if (brace < m->end && *brace == ',')
                    for (brace++; brace < m->end && isdigit ((unsigned char) *brace); brace++) ;
                if (brace >= m->end || *brace != '}') brace = NULL;
            }
            if (strchr ("*+?", ch) ? ch != 0 : ch == '{' && brace) {
                if (!have) { m->error = "missing operand"; break; }
                if (anchor) {
                    if (ch == '*' || ch == '+') m->error = "syntax error ^* or ^+";
                    else if (ch == '?' || strtol (m->p, NULL, 10) == 0) {
                        t.n = atom;
                        bawk_mre_put (&t, "()", 2);
                    }
                    anchor = 0;
                    if (ch == '{') m->p = brace + 1;
                    continue;
                }
                if (t.s[atom] == '$') {                 /* the matcher takes no bare $* */
                    t.n = atom;
                    bawk_mre_put (&t, "($)", 3);
                }
                if (ch == '{') {
                    const char *comma = memchr (m->p, ',', (size_t) (brace - m->p));
                    long lo = strtol (m->p, NULL, 10);
                    if (brace == m->p || (comma && comma + 1 < brace && strtol (comma + 1, NULL, 10) < lo)) {
                        m->error = "bad interval expression";
                        break;
                    }
                    if (group && lo == 0 && (!comma || (comma + 1 < brace && strtol (comma + 1, NULL, 10) == 0))) {
                        m->error = "missing ')'";
                        break;
                    }
                    bawk_mre_put (&t, *m->p == ',' ? "{0" : "{", *m->p == ',' ? 2 : 1);
                    bawk_mre_put (&t, m->p, (size_t) (brace + 1 - m->p));
                    m->p = brace + 1;
                } else
                    bawk_mre_put (&t, &ch, 1);
                continue;
            }
            if (ch == '\\' && m->p < m->end && *m->p == '\n') { m->p++; continue; }     /* a line continued */
            if (ch == '(') {
                bawk_mre_text in = {0};
                int gap;
                if (have && !bars && m->p < m->end && *m->p && strchr ("*+?", *m->p)) {
                    char op[] = { ')', *m->p++, 0 };    /* ab(*) is (ab)* */
                    bawk_mre_wrap (&t, "(", op);
                }
                const char *start = m->p;
                bawk_mre_branches (m, &in, depth + 1, &gap);
                if (!m->error && m->p >= m->end) m->error = "missing ')'";
                else if (!m->error && gap && !have) m->error = "missing operand";
                else if (!m->error && gap && m->p > start && gap > 1) m->error = "missing operand";
                if (m->error) { free (in.s); break; }
                m->p++;
                group = m->p - start > 1;
                if (!group) {                /* ab() is ab, as one operand */
                    bawk_mre_wrap (&t, "(", ")");
                    atom = 0;
                } else if (gap) {
                    /* What stands before the group fills the empty branch:
                       ab(|c) is (ab|c). */
                    if (bars) { m->error = "missing operand"; free (in.s); break; }
                    bawk_mre_wrap (&t, "(", "|");
                    bawk_mre_put (&t, in.s, in.n);
                    bawk_mre_put (&t, ")", 1);
                    atom = 0;
                } else {
                    atom = t.n;
                    bawk_mre_put (&t, "(", 1);
                    bawk_mre_put (&t, in.s, in.n);
                    bawk_mre_put (&t, ")", 1);
                }
                free (in.s);
                have = 1;
                anchor = 0;
                continue;
            }
            atom = t.n;
            have = m->some = 1;
            anchor = ch == '^';
            group = 0;
            if (ch == '[') bawk_mre_bracket (m, &t);
            else if (ch == '.' || ch == '^' || ch == '$') bawk_mre_put (&t, &ch, 1);
            else if (ch == '\\' && m->p < m->end) bawk_mre_put_literal (&t, bawk_mre_escape (m));
            else bawk_mre_put_literal (&t, ch);
        }
        if (!m->error && !have) {
            if (m->p >= m->end ? bars && depth : *m->p == '|' && depth && !m->some) m->error = "missing operand";
            ++*empty;
        } else if (!m->error) {
            if (out->n) bawk_mre_put (out, "|", 1);
            bawk_mre_put (out, t.s ? t.s : "", t.n);
        }
        free (t.s);
        if (m->error || m->p >= m->end || *m->p != '|') break;
        m->p++;
        bars++;
    }
    if (*empty && bars > 1) *empty = 2;
}

static const char *
bawk_mre_compile (bawk_regex *re, const char *pat, size_t len)
{
    static locale_t plain;
    bawk_mre m = { .p = pat, .end = pat + len };
    bawk_mre_text t = {0};
    int empty;
    bawk_mre_branches (&m, &t, 0, &empty);
    if (!m.error && empty && len)
        m.error = m.some ? "missing operand" : "resource exhaustion -- regular expression too large";
    if (!m.error) {
        if (!plain) plain = newlocale (LC_ALL_MASK, "C", (locale_t) 0);
        locale_t saved = plain ? uselocale (plain) : (locale_t) 0;
        m.error = bawk_regcomp_raw (re, t.s ? t.s : "", t.n);
        if (plain) uselocale (saved);
    }
    free (t.s);
    return m.error;
}

/* Write the text of a pattern or string in an error message the way mawk
   does, with '@' for a byte that does not print in the C locale. */
static void
bawk_mawk_show (char *s)
{
    for (; *s; s++)
        if (!(*s >= ' ' && *s < 127) && !strchr ("\t\n\v\f\r", *s)) *s = '@';
}

static const char *
bawk_regcomp (bawk_regex *re, const char *pat, size_t len)
{
    if (bawk_lex_mawk) return bawk_mre_compile (re, pat, len);
    size_t blen = 0;
    char *braces = bawk_regex_literal_braces (pat, len, &blen);
    const char *error = bawk_regcomp_raw (re, braces ? braces : pat, braces ? blen : len);
    free (braces);
    return error;
}

static void
bawk_regfree (bawk_regex *r)
{
    regfree (&r->re);
    free (r->text);
    memset (r, 0, sizeof *r);
}

static const char *
bawk_regcomp_raw (bawk_regex *r, const char *pat, size_t len)
{
    regex_t *re = &r->re;
    memset (r, 0, sizeof *r);
    re->fastmap = malloc (256);
    if (!re->fastmap) return "out of memory";
    /* gawk takes a * with nothing before it for an ordinary character. */
    reg_syntax_t saved = re_set_syntax ((RE_SYNTAX_POSIX_EXTENDED | RE_BACKSLASH_ESCAPE_IN_LISTS | RE_BASHOS_WIDE_RANGES)
                                        & ~(RE_DOT_NOT_NULL | RE_CONTEXT_INDEP_OPS | RE_CONTEXT_INVALID_OPS));
    const char *error = re_compile_pattern (pat, len, re);
    re_set_syntax (saved);
    re->newline_anchor = 0;
    if (!error && re_compile_fastmap (re) != 0) error = "cannot compile regex fastmap";
    if (error) { bawk_regfree (r); return error; }
    if (bos_regex_is_text (pat, len) && (r->text = malloc (len))) {
        memcpy (r->text, pat, len);
        r->text_len = len;
    }
    return NULL;
}

static size_t bawk_ascii_run (const char *s, size_t n);

/* The first match at or after OFF of a pattern that is only text. Returns -1
   for a line of another multibyte encoding, or a damaged one: the regex engine
   knows where its characters begin. */
static __attribute__ ((noinline)) int
bawk_text_match (const bawk_regex *r, const char *s, size_t len, size_t off,
                 size_t groups, regmatch_t *mm)
{
    if (!bawk_lex_mawk && MB_CUR_MAX != 1 && bawk_ascii_run (s + off, len - off) != len - off) return -1;
    const char *at = bos_text_find (s + off, len - off, r->text, r->text_len);
    if (!at) return REG_NOMATCH;
    mm[0].rm_so = (regoff_t) (at - s);
    mm[0].rm_eo = mm[0].rm_so + (regoff_t) r->text_len;
    for (size_t i = 1; i < groups; i++) mm[i].rm_so = mm[i].rm_eo = -1;
    return 0;
}

static inline int
bawk_regexec_groups (const bawk_regex *r, const char *s, size_t len, size_t off,
                     size_t groups, regmatch_t *mm)
{
    int found;
    if (len > (size_t) INT_MAX || off > len) return REG_NOMATCH;
    if (r->text && (found = bawk_text_match (r, s, len, off, groups, mm)) >= 0) return found;
    mm[0].rm_so = (regoff_t) off;
    mm[0].rm_eo = (regoff_t) len;
    return regexec (&r->re, s, groups, mm, REG_STARTEND);
}

static int
bawk_regexec (const bawk_regex *re, const char *s, size_t len, size_t off, regmatch_t *m)
{
    regmatch_t unused;
    return bawk_regexec_groups (re, s, len, off, 1, m ? m : &unused);
}


/* ================================================================ */
/* Lexer                                                             */
/* ================================================================ */

typedef enum {
    T_EOF, T_NUMBER, T_STRING, T_REGEX, T_IDENT, T_FUNC,
    T_LBRACE, T_RBRACE, T_LPAREN, T_RPAREN, T_LBRACK, T_RBRACK,
    T_SEMI, T_NEWLINE, T_COMMA,
    T_ASSIGN, T_PLUSEQ, T_MINUSEQ, T_MULEQ, T_DIVEQ, T_MODEQ, T_POWEQ,
    T_INC, T_DEC,
    T_PLUS, T_MINUS, T_MUL, T_DIV, T_MOD, T_POW,
    T_LT, T_LE, T_GT, T_GE, T_EQ, T_NEQ,
    T_AND, T_OR, T_NOT,
    T_PIPE,           /* single '|' — used for print > / | redirects + getline pipe */
    T_APPEND,         /* '>>' — print redirect */
    T_TILDE, T_NTILDE,
    T_QMARK, T_COLON,
    T_DOLLAR,
    T_KW_BEGIN, T_KW_END, T_KW_IF, T_KW_ELSE, T_KW_WHILE,
    T_KW_FOR, T_KW_IN, T_KW_BREAK, T_KW_CONTINUE,
    T_KW_NEXT, T_KW_EXIT, T_KW_RETURN,
    T_KW_PRINT, T_KW_PRINTF, T_KW_GETLINE, T_KW_DELETE,
    T_KW_FUNCTION, T_KW_DO, T_KW_NEXTFILE,
    T_BUILTIN,
    T_UNEXPECTED      /* a character that is in no token */
} bawk_tok;

typedef struct {
    bawk_tok  kind;
    char     *sval;       /* for IDENT, STRING, REGEX, BUILTIN */
    size_t    slen;       /* STRING: byte length (NUL bytes are data) */
    double    nval;       /* for NUMBER */
    int       builtin_id; /* for BUILTIN */
    size_t    off, end;   /* where the token starts and ends in the program text */
    char     *note;       /* mawk: an error to report when the parser gets here */
    int       stray;      /* mawk: a lone backslash follows, reported and passed over */
} bawk_token;

/* Builtin function ids. */
typedef enum {
    BFN_LENGTH, BFN_SUBSTR, BFN_INDEX, BFN_SPLIT, BFN_SPRINTF,
    BFN_GSUB, BFN_SUB, BFN_GENSUB, BFN_MATCH, BFN_INT, BFN_SQRT,
    BFN_SIN, BFN_COS, BFN_LOG, BFN_EXP, BFN_ATAN2, BFN_RAND, BFN_SRAND,
    BFN_CLOSE, BFN_FFLUSH, BFN_SYSTEM,
    BFN_TOLOWER, BFN_TOUPPER, BFN_SYSTIME, BFN_STRFTIME, BFN_MKTIME
} bawk_builtin_id;

typedef struct {
    bawk_token *toks;
    int        n, cap, pos;
    int        stray;     /* as in bawk_token, before the first token */
} bawk_lex;

/* The index of the '(' that the ')' at token I closes, or -1. */
static int
bawk_lex_open (const bawk_lex *L, int i)
{
    for (int depth = 0; i >= 0; i--) {
        if (L->toks[i].kind == T_RPAREN) depth++;
        else if (L->toks[i].kind == T_LPAREN && --depth == 0) return i;
    }
    return -1;
}

/* Does the ')' at token I end what stands between if, while or for, or a
   function's name, and its body? */
static int
bawk_lex_head (const bawk_lex *L, int i)
{
    int open = bawk_lex_open (L, i), depth = 0, loops = 0;
    if (open < 1) return 0;
    bawk_tok head = L->toks[open - 1].kind;
    if (head == T_KW_IF || head == T_KW_FOR) return 1;
    if (open > 1 && L->toks[open - 2].kind == T_KW_FUNCTION) return 1;
    if (head != T_KW_WHILE) return 0;
    /* not the condition that ends a do loop */
    for (int k = open - 2; k >= 0 && depth >= 0 && loops >= 0; k--) {
        bawk_tok kind = L->toks[k].kind;
        if (kind == T_RBRACE) depth++;
        else if (kind == T_LBRACE) depth--;
        else if (!depth && kind == T_KW_WHILE) loops++;
        else if (!depth && kind == T_KW_DO) loops--;
    }
    return loops >= 0;
}

/* mawk skips newlines after a token that cannot end a statement, and after
   one that did. A lone backslash there is reported and passed over, once;
   anywhere else it is a token no rule takes. Say which, and note it. */
static int
bawk_lex_stray (bawk_lex *L)
{
    int i = L->n - 1, *stray;
    while (i > 0 && L->toks[i].kind == T_NEWLINE && L->toks[i - 1].kind == T_NEWLINE) i--;
    if (i > 0 && L->toks[i].kind == T_NEWLINE)
        switch (L->toks[i - 1].kind) {
            case T_LBRACE: case T_RBRACE: case T_SEMI: case T_AND: case T_OR:
            case T_KW_DO: case T_KW_ELSE: i--; break;
            default: break;
        }
    if (i < 0) stray = &L->stray;
    else {
        stray = &L->toks[i].stray;
        switch (L->toks[i].kind) {
            case T_LBRACE: case T_RBRACE: case T_SEMI: case T_AND: case T_OR:
            case T_KW_DO: case T_KW_ELSE: case T_NEWLINE: case T_COMMA: break;
            case T_RPAREN: if (bawk_lex_head (L, i)) break; return 0;
            default: return 0;
        }
    }
    return *stray ? 0 : (*stray = 1);
}

static int
bawk_addtok (bawk_lex *L, bawk_token t)
{
    if (L->n == L->cap) {
        int nc = L->cap ? L->cap * 2 : 64;
        bawk_token *nt = xrealloc (L->toks, (size_t) nc * sizeof *nt);
        if (!nt) return -1;
        L->toks = nt; L->cap = nc;
    }
    L->toks[L->n++] = t;
    return 0;
}

static int
bawk_match_kw (const char *s, bawk_token *out, int *bid)
{
    struct { const char *kw; bawk_tok t; } kws[] = {
        {"BEGIN", T_KW_BEGIN}, {"END", T_KW_END},
        {"if", T_KW_IF}, {"else", T_KW_ELSE}, {"while", T_KW_WHILE},
        {"for", T_KW_FOR}, {"in", T_KW_IN},
        {"break", T_KW_BREAK}, {"continue", T_KW_CONTINUE},
        {"next", T_KW_NEXT}, {"exit", T_KW_EXIT}, {"return", T_KW_RETURN},
        {"print", T_KW_PRINT}, {"printf", T_KW_PRINTF},
        {"getline", T_KW_GETLINE}, {"delete", T_KW_DELETE},
        {"function", T_KW_FUNCTION}, {"func", T_KW_FUNCTION}, {"do", T_KW_DO},
        {"nextfile", T_KW_NEXTFILE},
        {NULL, T_EOF}
    };
    for (int i = 0; kws[i].kw; i++)
        if (!strcmp (s, kws[i].kw) && !(bawk_lex_mawk && !strcmp (s, "func"))) { out->kind = kws[i].t; return 1; }
    if (!bawk_lex_mawk && !strcmp (s, "gensub")) {
        out->kind = T_BUILTIN;
        *bid = BFN_GENSUB;
        return 1;
    }
    struct { const char *n; bawk_builtin_id id; } bfns[] = {
        {"length", BFN_LENGTH}, {"substr", BFN_SUBSTR},
        {"index",  BFN_INDEX},  {"split",  BFN_SPLIT},
        {"sprintf",BFN_SPRINTF},{"gsub",   BFN_GSUB},
        {"sub",    BFN_SUB},    {"match",  BFN_MATCH},
        {"int",    BFN_INT},    {"sqrt",   BFN_SQRT},
        {"sin",    BFN_SIN},    {"cos",    BFN_COS},
        {"log",    BFN_LOG},    {"exp",    BFN_EXP},
        {"atan2",  BFN_ATAN2},  {"rand",   BFN_RAND}, {"srand", BFN_SRAND},
        {"close",  BFN_CLOSE},  {"fflush", BFN_FFLUSH},
        {"system", BFN_SYSTEM},
        {"tolower",BFN_TOLOWER},{"toupper",BFN_TOUPPER},
        {"systime",BFN_SYSTIME},{"strftime",BFN_STRFTIME},
        {"mktime", BFN_MKTIME},
        {NULL, 0}
    };
    for (int i = 0; bfns[i].n; i++)
        if (!strcmp (s, bfns[i].n)) {
            out->kind = T_BUILTIN; *bid = bfns[i].id; return 1;
        }
    return 0;
}

static char
bawk_decode_escape (const char **pp)
{
    const char *p = *pp;
    int v = 0, n = 0, h;
    if (!*p) return '\\';
    switch (*p) {
        case 'n': (*pp)++; return '\n';
        case 't': (*pp)++; return '\t';
        case 'r': (*pp)++; return '\r';
        case 'a': (*pp)++; return '\a';
        case 'b': (*pp)++; return '\b';
        case 'f': (*pp)++; return '\f';
        case 'v': (*pp)++; return '\v';
        case '\\': (*pp)++; return '\\';
        case '"': (*pp)++; return '"';
        case '/': (*pp)++; return '/';
        case 'x':
            p++;
            while (n < 2 && (h = bos_hex_value ((unsigned char) *p)) >= 0) {
                v = (v << 4) | h; p++; n++;
            }
            *pp = p;
            return n ? (char) v : 'x';
        default:
            if (*p >= '0' && *p <= '7') {
                while (n < 3 && *p >= '0' && *p <= '7') {
                    v = (v << 3) | (*p - '0'); p++; n++;
                }
                *pp = p;
                return (char) v;
            }
            (*pp)++;
            return p[0];
    }
}

/* Escape processing for -v and VAR=VALUE values and -F, "as if the value
   appeared in a STRING token" (POSIX). Returns a malloc'd string of *LENP
   bytes; "\0" and the like decode to NUL bytes, which are data (gawk). */
static char *
bawk_unescape (const char *s, size_t *lenp)
{
    size_t l = strlen (s);
    char *out = xmalloc (l + 1), *o = out;
    if (!out) return NULL;
    for (const char *p = s; *p; ) {
        if (*p == '\\' && p[1]) { p++; *o++ = bawk_decode_escape (&p); }
        else *o++ = *p++;
    }
    *o = '\0';
    if (lenp) *lenp = (size_t) (o - out);
    return out;
}

/* A regex literal's awk escapes, decoded the way gawk reads /.../: \n \t \r
   \a \b \f \v, octal \NNN (so \0 is a NUL byte), hex \xHH, \/ and \" become
   the bytes they name, and the decoded byte keeps its regex meaning. Any
   other backslash pair (\. \\ \( ...) is left for the regex compiler. The
   result is malloc'd, *LENP bytes, and may hold NUL bytes. */
static char *
bawk_regex_unescape (const char *s, size_t *lenp)
{
    size_t l = strlen (s);
    char *out = xmalloc (l + 1), *o = out;
    if (!out) return NULL;
    for (const char *p = s; *p; ) {
        if (*p == '\\' && p[1] == '\n') { p += 2; continue; }     /* a line continued */
        if (*p == '\\' && p[1]) {
            char e = p[1];
            if (strchr ("ntrabfv/\"x", e) || (e >= '0' && e <= '7')) {
                p++;
                *o++ = bawk_decode_escape (&p);
                continue;
            }
            *o++ = *p++;
            *o++ = *p++;
            continue;
        }
        *o++ = *p++;
    }
    *o = '\0';
    *lenp = (size_t) (o - out);
    return out;
}

/* Is this operand a VAR=VALUE assignment rather than a file name? */
static int
bawk_operand_assignment (const char *w)
{
    if (!(isalpha ((unsigned char) *w) || *w == '_')) return 0;
    const char *p = w + 1;
    while (isalnum ((unsigned char) *p) || *p == '_') p++;
    return *p == '=';
}

/* String constants follow mawk's escape rules (bawk_lex_mawk, set per run). */
static unsigned char bawk_esc_warned[32];
static void bawk_srcloc (size_t off, char *buf, size_t size);

/* mawk rejects a number that a normal double cannot hold: the error for the
   number P..END with the value V, or NULL. */
static char *
bawk_lex_range (const char *p, const char *end, double v)
{
    size_t n = (size_t) (end - p);
    int zero = 1;
    if (isnormal (v)) return NULL;
    for (const char *q = p; q < end && *q != 'e' && *q != 'E'; q++) zero &= *q == '0' || *q == '.';
    if (zero) return NULL;
    char *note = xmalloc (n + 32);
    sprintf (note, "%.*s : decimal %s", (int) n, p, v == 0 ? "underflow" : "overflow");
    return note;
}

/* mawk stops reading at a string or regular expression that its line does not
   close: the rest of the program is one end token that carries the error.
   S is the first byte after the opening QUOTE, LE where its line ends. */
static int
bawk_lex_runaway (bawk_lex *L, const char *src, const char *s, char quote, size_t le)
{
    char shown[11];
    size_t n = 0;
    for (; s < src + le && n < 10; s++) {
        if (quote == '/' && s[0] == '\\' && s[1] == '/') s++;
        shown[n++] = *s;
    }
    shown[n] = '\0';
    bawk_mawk_show (shown);
    bawk_token t = { .kind = T_EOF, .off = (size_t) (s - src), .end = (size_t) (s - src) };
    t.note = xmalloc (64);
    sprintf (t.note, quote == '/' ? "runaway regular expression /%s ..." : "runaway string constant \"%s ...", shown);
    return bawk_addtok (L, t);
}

/* Lex a script string into the L->toks array. Returns 0 on success. */
static int
bawk_lex_string (bawk_lex *L, const char *src)
{
    const char *p = src;
    int prev_can_regex = 1;    /* /…/ valid after operators / start */
    while (*p)
    {
        bawk_token t = {0};
        if (*p == ' ' || *p == '\t' || (*p == '\\' && p[1] == '\n')) {
            if (*p == '\\') p++;
            p++; continue;
        }
        if (bawk_lex_mawk && *p == '\\') {
            /* mawk lets blanks come between the backslash and the newline. */
            const char *q = p + 1;
            while (*q == ' ' || *q == '\t' || *q == '\r') q++;
            if (*q == '\n') { p = q + 1; continue; }
            if (*q && bawk_lex_stray (L)) { p++; continue; }
        }
        if (*p == '#') { while (*p && *p != '\n') p++; continue; }
        t.off = (size_t) (p - src);
        /* POSIX: a newline may follow a comma (print and printf lists,
           call arguments, parameter lists, subscripts, ranges). It does
           not end anything there, so it is not a token. */
        if (*p == '\n' && L->n > 0 && L->toks[L->n - 1].kind == T_COMMA) {
            p++;
            continue;
        }
        if (*p == '\n' || *p == ';') {
            t.kind = (*p == ';') ? T_SEMI : T_NEWLINE;
            p++;
            t.end = (size_t) (p - src);
            if (bawk_addtok (L, t) < 0) return -1;
            /* mawk still sees the ')' of if (x) when a newline follows it, so
               a / divides there. */
            int before = L->n - 2;
            while (before > 0 && L->toks[before].kind == T_NEWLINE) before--;
            prev_can_regex = !(bawk_lex_mawk && t.kind == T_NEWLINE && before > 0
                               && L->toks[before].kind == T_RPAREN && bawk_lex_head (L, before));
            continue;
        }
        if (*p == '"') {
            p++;
            char *buf = NULL; size_t blen = 0, bcap = 0;
            const char *sstart = p;
            while (*p && *p != '"' && *p != '\n') {
                if (*p == '\\' && p[1] == '\n') { p += 2; continue; }   /* a line continued */
                if (*p == '\\' && p[1]) {
                    p++;
                    if (!strchr ("ntrabfv\\\"x01234567", *p)) {
                        /* Not an escape: mawk keeps the backslash, gawk
                           drops it with a warning (once per character). */
                        unsigned char ch = (unsigned char) *p;
                        if (bawk_lex_mawk) {
                            if (blen+2 >= bcap) {
                                size_t nc = bcap?bcap*2:16;
                                char *nb = xrealloc (buf, nc);
                                if (!nb) { free(buf); builtin_error("oom in string literal"); return -1; }
                                buf = nb; bcap = nc;
                            }
                            buf[blen++] = '\\';
                        } else if (!(bawk_esc_warned[ch / 8] & (1u << (ch % 8)))) {
                            char loc[512];
                            bawk_esc_warned[ch / 8] |= (unsigned char) (1u << (ch % 8));
                            bawk_srcloc ((size_t) (p - src), loc, sizeof loc);
                            builtin_error ("%s: warning: escape sequence `\\%c' treated as plain `%c'", loc, ch, ch);
                        }
                    }
                    char esc = bawk_decode_escape (&p);
                    if (blen+1 >= bcap) {
                        size_t nc = bcap?bcap*2:16;
                        char *nb = xrealloc (buf, nc);
                        if (!nb) { free(buf); builtin_error("oom in string literal"); return -1; }
                        buf = nb; bcap = nc;
                    }
                    buf[blen++] = esc;
                    continue;
                }
                if (blen+1 >= bcap) {
                    size_t nc = bcap?bcap*2:16;
                    char *nb = xrealloc (buf, nc);
                    if (!nb) { free(buf); builtin_error("oom in string literal"); return -1; }
                    buf = nb; bcap = nc;
                }
                buf[blen++] = *p++;
            }
            if (*p != '"') {
                /* A string may not run past the end of its line. */
                size_t ls = (size_t) (sstart - 1 - src), le = ls;
                while (ls > 0 && src[ls - 1] != '\n') ls--;
                while (src[le] && src[le] != '\n') le++;
                free (buf);
                fflush (stdout);
                if (bawk_lex_mawk)
                    return bawk_lex_runaway (L, src, sstart, '"', le);
                else {
                    char loc[512];
                    bawk_srcloc ((size_t) (sstart - 1 - src), loc, sizeof loc);
                    builtin_error ("%s: %.*s", loc, (int) (le - ls), src + ls);
                    builtin_error ("%s: %*s^ unterminated string", loc, (int) ((size_t) (sstart - 1 - src) - ls), "");
                }
                return -1;
            }
            p++;
            if (!buf) buf = bawk_strdup ("");
            else buf[blen] = '\0';
            t.kind = T_STRING; t.sval = buf; t.slen = blen;
            t.end = (size_t) (p - src);
            if (bawk_addtok (L, t) < 0) { free(buf); return -1; }
            prev_can_regex = 0;
            continue;
        }
        if (*p == '/' && prev_can_regex) {
            p++;
            /* After ++ or -- mawk has taken one byte of the pattern as it
               looked for a following operator. */
            if (bawk_lex_mawk && L->n && *p && *p != '/' && *p != '\n'
                && (L->toks[L->n - 1].kind == T_INC || L->toks[L->n - 1].kind == T_DEC))
                p++;
            const char *s = p;
            while (*p && *p != '/' && *p != '\n') {
                if (*p == '\\' && p[1]) p += 2;
                else if (*p == '[') {
                    /* A bracket expression may hold '/', as in gawk: /[/]/.
                       ']' first (after an optional '^') is literal, and
                       [:class:], [.x.] and [=x=] run to their own closer. */
                    const char *q = p + 1;
                    if (*q == '^') q++;
                    if (*q == ']') q++;
                    while (*q && *q != ']' && *q != '\n') {
                        if (*q == '[' && (q[1] == ':' || q[1] == '.' || q[1] == '=')) {
                            char kind = q[1];
                            const char *r = q + 2;
                            while (*r && *r != '\n' && !(r[0] == kind && r[1] == ']')) r++;
                            if (*r == kind) { q = r + 2; continue; }
                        }
                        if (*q == '\\' && q[1] && q[1] != '\n') q++;
                        q++;
                    }
                    /* An unclosed '[' runs to the end of the line, so
                       the regex is unterminated (gawk, mawk). */
                    if (*q != ']') { p = q; break; }
                    p = q + 1;
                }
                else p++;
            }
            if (*p != '/') {
                size_t ls = (size_t) (s - src), le = ls;
                while (ls > 0 && src[ls - 1] != '\n') ls--;
                while (src[le] && src[le] != '\n') le++;
                fflush (stdout);
                if (bawk_lex_mawk)
                    return bawk_lex_runaway (L, src, s, '/', le);
                else {
                    char loc[512];
                    bawk_srcloc ((size_t) (s - src), loc, sizeof loc);
                    builtin_error ("%s: %.*s", loc, (int) (le - ls), src + ls);
                    builtin_error ("%s: %*s^ unterminated regexp", loc, (int) ((size_t) (s - src) - ls), "");
                }
                return -1;
            }
            t.kind = T_REGEX; t.sval = bawk_strndup (s, (size_t)(p-s));
            p++;
            t.end = (size_t) (p - src);
            if (bawk_addtok (L, t) < 0) { free(t.sval); return -1; }
            prev_can_regex = 0;
            continue;
        }
        if ((*p >= '0' && *p <= '9') || (*p == '.' && p[1] >= '0' && p[1] <= '9')) {
            char *end;
            /* mawk numeric literals are decimal. A token that starts with
               0x or 0X is the number 0 beside a name (0x10 is 0 and x10),
               and 010 is ten. strtod on this C library accepts C99 hex
               floats, so the mawk dialect stops after that leading 0.
               The gawk dialect keeps strtod, so 0x10 is sixteen. */
            if (bawk_lex_mawk && p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
                t.nval = 0;
                end = (char *) p + 1;
            } else {
                t.nval = strtod (p, &end);
                if (end == p)
                    end = (char *) p + 1;
            }
            t.kind = T_NUMBER;
            if (bawk_lex_mawk) t.note = bawk_lex_range (p, end, t.nval);
            p = end;
            t.end = (size_t) (p - src);
            if (bawk_addtok (L, t) < 0) return -1;
            prev_can_regex = 0;
            continue;
        }
        if (*p == '_' || (*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z')) {
            const char *s = p;
            while (*p == '_' || (*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z') || (*p >= '0' && *p <= '9'))
                p++;
            char *id = bawk_strndup (s, (size_t)(p - s));
            if (!id) return -1;
            int bid = 0;
            if (bawk_match_kw (id, &t, &bid)) {
                if (t.kind == T_BUILTIN) { t.builtin_id = bid; t.sval = id; }
                else free (id);
            } else {
                t.kind = T_IDENT; t.sval = id;
            }
            /* A '/' after a keyword such as print or return starts a regex;
               after a name it divides. mawk takes the same view of a '/'
               after a built-in function, gawk does not. */
            int is_name = t.kind == T_IDENT || t.kind == T_KW_GETLINE || (t.kind == T_BUILTIN && !bawk_lex_mawk);
            t.end = (size_t) (p - src);
            if (bawk_addtok (L, t) < 0) { free(id); return -1; }
            prev_can_regex = !is_name;
            continue;
        }
        switch (*p) {
            case '$': t.kind = T_DOLLAR; p++; break;
            case '{': t.kind = T_LBRACE; p++; break;
            case '}': t.kind = T_RBRACE; p++; break;
            case '(': t.kind = T_LPAREN; p++; break;
            case ')': t.kind = T_RPAREN; p++; break;
            case '[': t.kind = T_LBRACK; p++; break;
            case ']': t.kind = T_RBRACK; p++; break;
            case ',': t.kind = T_COMMA;  p++; break;
            case '?': t.kind = T_QMARK;  p++; break;
            case ':': t.kind = T_COLON;  p++; break;
            case '+': p++; if (*p=='+'){p++;t.kind=T_INC;}else if (*p=='='){p++;t.kind=T_PLUSEQ;}else t.kind=T_PLUS; break;
            case '-': p++; if (*p=='-'){p++;t.kind=T_DEC;}else if (*p=='='){p++;t.kind=T_MINUSEQ;}else t.kind=T_MINUS; break;
            case '*': p++;
                if (*p=='*' && !bawk_lex_mawk) { p++; if (*p=='='){p++;t.kind=T_POWEQ;}else t.kind=T_POW; }
                else if (*p=='='){p++;t.kind=T_MULEQ;}
                else t.kind=T_MUL;
                break;
            case '/': p++; if (*p=='='){p++;t.kind=T_DIVEQ;}else t.kind=T_DIV; break;
            case '%': p++; if (*p=='='){p++;t.kind=T_MODEQ;}else t.kind=T_MOD; break;
            case '^': p++; if (*p=='='){p++;t.kind=T_POWEQ;}else t.kind=T_POW; break;
            case '<': p++; if (*p=='='){p++;t.kind=T_LE;}else t.kind=T_LT; break;
            case '>': p++;
                if (*p=='=') { p++; t.kind=T_GE; }
                else if (*p=='>') { p++; t.kind=T_APPEND; }
                else t.kind=T_GT;
                break;
            case '=': p++; if (*p=='='){p++;t.kind=T_EQ;}else t.kind=T_ASSIGN; break;
            case '!': p++;
                if (*p=='='){p++;t.kind=T_NEQ;}
                else if (*p=='~'){p++;t.kind=T_NTILDE;}
                else t.kind=T_NOT;
                break;
            case '~': t.kind=T_TILDE; p++; break;
            case '&': p++; if (*p=='&'){p++;t.kind=T_AND;}else t.kind = T_UNEXPECTED; break;
            case '|': p++; if (*p=='|'){p++;t.kind=T_OR;}else { t.kind=T_PIPE; } break;
            default:
                t.kind = T_UNEXPECTED; p++; break;
        }
        t.end = (size_t) (p - src);
        if (bawk_addtok (L, t) < 0) return -1;
        prev_can_regex = (t.kind != T_RPAREN && t.kind != T_RBRACK
                       && t.kind != T_NUMBER && t.kind != T_STRING
                       && t.kind != T_IDENT
                       && (bawk_lex_mawk || (t.kind != T_INC && t.kind != T_DEC)));
    }
    bawk_token eof = { .kind = T_EOF, .off = (size_t) (p - src), .end = (size_t) (p - src) };
    bawk_addtok (L, eof);
    return 0;
}

static void
bawk_lex_free (bawk_lex *L)
{
    for (int i = 0; i < L->n; i++)
        if (L->toks[i].kind == T_IDENT || L->toks[i].kind == T_STRING
         || L->toks[i].kind == T_REGEX || L->toks[i].kind == T_BUILTIN)
            free (L->toks[i].sval);
    for (int i = 0; i < L->n; i++) free (L->toks[i].note);
    free (L->toks);
    memset (L, 0, sizeof *L);
}

/* ================================================================ */
/* Parser — produces an AST                                          */
/* ================================================================ */

typedef enum {
    N_NUMBER, N_STRING, N_REGEX, N_IDENT, N_DOLLAR,
    N_INDEX,      /* a[i] : sval=arr name, A=index expr */
    N_ASSIGN,     /* = += -= *= /= %= : op in nval, A=lhs, B=rhs */
    N_INCDEC,     /* ++/-- : nval=delta, builtin_id=1 prefix / 0 postfix, A=lhs */
    N_BINOP,      /* op field (BAWK_BINOP_*), A=lhs, B=rhs */
    N_UNARY,      /* op (NOT / NEG): A=operand */
    N_TERNARY,    /* ?: : A=cond, B=then, C=else */
    N_REGEX_MATCH,/* lhs ~ /re/ : A=lhs, B=regex node, nval=0 ~, 1 !~ */
    N_CALL,       /* builtin: builtin_id, A=arg_list */
    N_GETLINE,    /* getline [lvalue] [< file]: A=file expr, sval=var or B=a[i]/$n */
    N_GETLINE_PIPE, /* cmd | getline [lvalue]: A=cmd_expr, sval=var or B=a[i]/$n */
    N_LIST,       /* arg list / statement list. A=head, B=tail (linked) */
    N_PRINT,      /* print: A=arg list (or NULL = $0) */
    N_PRINTF,     /* printf: A=arg list */
    N_IF,         /* A=cond, B=then, C=else */
    N_WHILE,      /* A=cond, B=body */
    N_FOR,        /* C-style: A=init, B=cond, C=step, body=loop body */
    N_FORIN,      /* for (k in a) body : sval=k, array_name=a, C=body */
    N_BREAK, N_CONTINUE, N_NEXT, N_NEXTFILE, N_EXIT,
    N_RETURN,     /* return [EXPR]: A=expr (or NULL) */
    N_BLOCK,      /* { stmts } : A=stmt list */
    N_RULE,       /* program rule: A=pattern (or NULL), B=action block, nval: 0=normal, 1=BEGIN, 2=END */
    N_FUNCDEF,    /* function NAME(params) { body }: sval=name, A=param list (chain of N_IDENT via ->next), B=body */
    N_USERCALL,   /* user function call: sval=name, A=arg list (chain via ->next) */
    N_DELETE,     /* delete a[subscript] or delete a : sval=arr name, A=subscript list (NULL = whole array) */
    N_INARRAY     /* (key in array) membership test : sval=arr name, A=subscript expr -> 1/0 */
} bawk_nkind;

typedef enum {
    BAWK_BINOP_CONCAT = -1,
    BAWK_BINOP_ADD = T_PLUS,
    BAWK_BINOP_SUB = T_MINUS,
    BAWK_BINOP_MUL = T_MUL,
    BAWK_BINOP_DIV = T_DIV,
    BAWK_BINOP_MOD = T_MOD,
    BAWK_BINOP_POW = T_POW,
    BAWK_BINOP_LT = T_LT,
    BAWK_BINOP_LE = T_LE,
    BAWK_BINOP_GT = T_GT,
    BAWK_BINOP_GE = T_GE,
    BAWK_BINOP_EQ = T_EQ,
    BAWK_BINOP_NE = T_NEQ,
    BAWK_BINOP_AND = T_AND,
    BAWK_BINOP_OR = T_OR
} bawk_binop;

typedef enum {
    BAWK_SPECIAL_NONE = 0,
    BAWK_SPECIAL_NR,
    BAWK_SPECIAL_FNR,
    BAWK_SPECIAL_NF,
    BAWK_SPECIAL_FS,
    BAWK_SPECIAL_OFS,
    BAWK_SPECIAL_SUBSEP,
    BAWK_SPECIAL_CONVFMT,
    BAWK_SPECIAL_OFMT,
    BAWK_SPECIAL_ORS,
    BAWK_SPECIAL_FILENAME,
    BAWK_SPECIAL_RSTART,
    BAWK_SPECIAL_RLENGTH
} bawk_special_id;

#ifdef BASHAWK_DEBUG_AST
static const char *
bawk_node_kind_name (bawk_nkind k)
{
    static const char *names[] = {
        "N_NUMBER", "N_STRING", "N_REGEX", "N_IDENT", "N_DOLLAR",
        "N_INDEX", "N_ASSIGN", "N_INCDEC", "N_BINOP", "N_UNARY",
        "N_TERNARY", "N_REGEX_MATCH", "N_CALL", "N_GETLINE",
        "N_GETLINE_PIPE", "N_LIST", "N_PRINT", "N_PRINTF", "N_IF",
        "N_WHILE", "N_FOR", "N_FORIN", "N_BREAK", "N_CONTINUE",
        "N_NEXT", "N_NEXTFILE", "N_EXIT", "N_RETURN", "N_BLOCK",
        "N_RULE", "N_FUNCDEF", "N_USERCALL", "N_DELETE", "N_INARRAY"
    };
    if ((unsigned) k < (sizeof names / sizeof names[0])) return names[k];
    return "N_UNKNOWN";
}
#endif

typedef enum {
    BAWK_GETLINE_MAIN = 0,
    BAWK_GETLINE_FILE,
    BAWK_GETLINE_PIPE
} bawk_getline_source;

typedef enum {
    BAWK_GETLINE_TARGET_RECORD = 0,
    BAWK_GETLINE_TARGET_SCALAR,
    BAWK_GETLINE_TARGET_LVALUE      /* getline a[i] / getline $n: B=lvalue */
} bawk_getline_target;

typedef struct bawk_node {
    bawk_nkind kind;
    char *sval, *array_name;
    size_t slen;          /* N_STRING: byte length of sval (may hold NUL) */
    double nval;
    int op;
    int builtin_id;
    bawk_getline_source getline_source;
    bawk_getline_target getline_target;
    struct bawk_node *A, *B, *C;
    struct bawk_node *next;
    /* For FOR (C-style): A=init B=cond C=step; body is in `body`. */
    struct bawk_node *body;
    /* For LIST: head/tail managed via next links. */
    /* Compiled regex (cached for /…/ literals). */
    bawk_regex re;
    int      re_ok;
    int      parenthesized;
    int      range_active;
    size_t   src_off;     /* N_BINOP / N_ASSIGN: offset of the operator */
    struct bawk_var *var; /* what sval names while the scope is var_scope */
    unsigned long var_scope;
} bawk_node;

#define bawk_n_lhs(n)        ((n)->A)
#define bawk_n_rhs(n)        ((n)->B)
#define bawk_n_cond(n)       ((n)->A)
#define bawk_n_then(n)       ((n)->B)
#define bawk_n_else(n)       ((n)->C)
#define bawk_n_array_name(n) ((n)->array_name ? (n)->array_name : (n)->sval)
#define bawk_n_op(n)         ((n)->op)
#define bawk_n_getline_source(n) ((n)->getline_source)
#define bawk_n_getline_target(n) ((n)->getline_target)

static int
bawk_binop_from_token (bawk_tok t)
{
    switch (t) {
        case T_PLUS:  return BAWK_BINOP_ADD;
        case T_MINUS: return BAWK_BINOP_SUB;
        case T_MUL:   return BAWK_BINOP_MUL;
        case T_DIV:   return BAWK_BINOP_DIV;
        case T_MOD:   return BAWK_BINOP_MOD;
        case T_POW:   return BAWK_BINOP_POW;
        case T_LT:    return BAWK_BINOP_LT;
        case T_LE:    return BAWK_BINOP_LE;
        case T_GT:    return BAWK_BINOP_GT;
        case T_GE:    return BAWK_BINOP_GE;
        case T_EQ:    return BAWK_BINOP_EQ;
        case T_NEQ:   return BAWK_BINOP_NE;
        case T_AND:   return BAWK_BINOP_AND;
        case T_OR:    return BAWK_BINOP_OR;
        default:      return 0;
    }
}

#ifdef BASHAWK_DEBUG_AST
static void
bawk_debug_ast_print (FILE *out, const bawk_node *n, int depth)
{
    if (!n) {
        fprintf (out, "%*s(null)\n", depth * 2, "");
        return;
    }
    fprintf (out, "%*s%s", depth * 2, "", bawk_node_kind_name (n->kind));
    if (n->sval) fprintf (out, " sval=%s", n->sval);
    if (n->array_name) fprintf (out, " array=%s", n->array_name);
    if (n->kind == N_BINOP || n->kind == N_IDENT) fprintf (out, " op=%d", n->op);
    fprintf (out, "\n");
    bawk_debug_ast_print (out, n->A, depth + 1);
    bawk_debug_ast_print (out, n->B, depth + 1);
    bawk_debug_ast_print (out, n->C, depth + 1);
    if (n->body) bawk_debug_ast_print (out, n->body, depth + 1);
    for (const bawk_node *p = n->next; p; p = p->next)
        bawk_debug_ast_print (out, p, depth);
}
#endif

typedef struct {
    bawk_lex   *L;
    bawk_node **all;     /* pool for free-on-exit */
    int         n_all, cap_all;
    int         depth;   /* recursion depth in parse_expr / parse_stmt */
    int         print_arg_stop_depth;
    int         regex_error;
    int         const_div_errors;  /* x/0, x%0 with a constant zero divisor */
    int         err_set;   /* a syntax error was found at token err_tok */
    int         err_tok;
    int         in_func;   /* parsing a function body */
    int         rule_kind; /* 1 BEGIN, 2 END, 0 other */
    int         loops;     /* loops around the current statement */
    bawk_node  *fparams;   /* mawk: the function's parameters */
    int         sem_errors;
    int         sem_set;   /* a compile error found by a check (first kept) */
    int         sem_tok;   /* its token, or -1 for the end of the program */
    int         sem_caret; /* gawk shows the source line and a caret */
    char        sem_msg[256];
    struct bawk_mk *mk;        /* state of the mawk dialect's parser */
} bawk_parser;

/* Where each piece of the program text came from, for gawk-style source
   locations in diagnostics: "cmd. line:N" for the program operand and each
   -e SCRIPT, "FILE:N" for each -f FILE, N counting lines within that piece.
   The names point at the builtin's own argument words. */
typedef struct { size_t off; const char *name; } bawk_srcseg;
static bawk_srcseg *bawk_segs;
static int bawk_nsegs, bawk_cap_segs;
static const char *bawk_src;

static void
bawk_seg_add (size_t off, const char *name)
{
    if (bawk_nsegs == bawk_cap_segs) {
        int nc = bawk_cap_segs ? bawk_cap_segs * 2 : 8;
        bawk_segs = xrealloc (bawk_segs, (size_t) nc * sizeof *bawk_segs);
        bawk_cap_segs = nc;
    }
    bawk_segs[bawk_nsegs].off = off;
    bawk_segs[bawk_nsegs].name = name;
    bawk_nsegs++;
}

static void
bawk_srcloc (size_t off, char *buf, size_t size)
{
    const char *name = "cmd. line";
    size_t start = 0;
    long line = 1;
    for (int i = 0; i < bawk_nsegs; i++)
        if (bawk_segs[i].off <= off) { start = bawk_segs[i].off; name = bawk_segs[i].name; }
    if (bawk_src)
        for (size_t k = start; k < off && bawk_src[k]; k++)
            if (bawk_src[k] == '\n') line++;
    snprintf (buf, size, "%s:%ld", name, line);
}

/* The value of a divisor that gawk folds at parse time: a numeric literal,
   possibly under unary minus or !, or a power of such literals, with no
   parentheses. Returns 0 when N is not such a constant. */
static int
bawk_const_value (const bawk_node *n, double *v)
{
    double a, b;
    if (!n || n->parenthesized) return 0;
    if (n->kind == N_NUMBER) { *v = n->nval; return 1; }
    if (n->kind == N_UNARY) {
        /* gawk folds - and ! but not +: 1/+0 fails only when run. */
        if ((int) n->nval == T_PLUS || !bawk_const_value (n->A, &a)) return 0;
        *v = (int) n->nval == T_MINUS ? -a : (a == 0);
        return 1;
    }
    if (n->kind == N_BINOP && n->op == BAWK_BINOP_POW) {
        if (!bawk_const_value (n->A, &a) || !bawk_const_value (n->B, &b)) return 0;
        *v = pow (a, b);
        return 1;
    }
    return 0;
}

static bawk_node *
bawk_new (bawk_parser *P, bawk_nkind k)
{
    bawk_node *n = bawk_calloc (1, sizeof *n);
    if (!n) return NULL;
    n->kind = k;
    if (P->n_all == P->cap_all) {
        int nc = P->cap_all ? P->cap_all * 2 : 64;
        bawk_node **na = xrealloc (P->all, (size_t) nc * sizeof *na);
        if (!na) { free (n); return NULL; }
        P->all = na; P->cap_all = nc;
    }
    P->all[P->n_all++] = n;
    return n;
}

static bawk_token *bawk_peek (bawk_parser *P) { return &P->L->toks[P->L->pos]; }
static bawk_token *bawk_advance (bawk_parser *P) { return &P->L->toks[P->L->pos++]; }
static int bawk_accept (bawk_parser *P, bawk_tok t) {
    if (bawk_peek(P)->kind == t) { bawk_advance(P); return 1; }
    return 0;
}
/* Note a syntax error at the current token. The parse may still recover
   (a probe that backtracks clears it); the last one noted is reported by
   bawk_syntax_report when the parse fails. */
static void bawk_syntax_error (bawk_parser *P) {
    P->err_set = 1;
    P->err_tok = P->L->pos;
}
static int bawk_expect (bawk_parser *P, bawk_tok t, const char *msg) {
    (void) msg;
    if (bawk_peek(P)->kind != t) { bawk_syntax_error (P); return -1; }
    bawk_advance(P); return 0;
}

/* gawk's report of a syntax error: the source line holding the offending
   token, then a caret under it, both prefixed "LOC: " (cmd. line:N or
   FILE:N). At the end of a line or of the program the caret follows the
   line's last character (the line of the last token, for the end of the
   program) and the message is "unexpected newline or end of string";
   otherwise it is "syntax error". */
static void
bawk_syntax_report (bawk_parser *P)
{
    if (!P->err_set || !bawk_src) return;
    bawk_lex *L = P->L;
    int i = P->err_tok < L->n ? P->err_tok : L->n - 1;
    bawk_token *t = &L->toks[i];
    int at_end = t->kind == T_EOF || t->kind == T_NEWLINE;
    size_t off = t->off;
    if (t->kind == T_EOF) {
        while (i > 0 && L->toks[i - 1].kind == T_NEWLINE) i--;
        off = i > 0 ? L->toks[i - 1].off : 0;
    }
    size_t ls = off, le = off;
    while (ls > 0 && bawk_src[ls - 1] != '\n') ls--;
    while (bawk_src[le] && bawk_src[le] != '\n') le++;
    size_t col = at_end ? le - ls : off - ls;
    char loc[512];
    /* gawk has counted the newline it stops at. */
    bawk_srcloc (off + (t->kind == T_NEWLINE), loc, sizeof loc);
    fflush (stdout);
    builtin_error ("%s: %.*s", loc, (int) (le - ls), bawk_src + ls);
    builtin_error ("%s: %*s^ %s", loc, (int) col, "",
                   at_end ? "unexpected newline or end of string" : "syntax error");
}
/* Note a compile error that a parse check found (wrong number of builtin
   arguments, next in BEGIN or END, return outside a function, an undefined
   function under mawk). Parsing goes on; the first one is reported by
   bawk_sem_report and nothing runs. */
static void
bawk_sem_error (bawk_parser *P, int tok, int caret, const char *fmt, ...)
{
    va_list ap;
    if (P->sem_set) return;
    P->sem_set = 1;
    P->sem_tok = tok;
    P->sem_caret = caret;
    va_start (ap, fmt);
    vsnprintf (P->sem_msg, sizeof P->sem_msg, fmt, ap);
    va_end (ap);
}

static void
bawk_sem_report (bawk_parser *P)
{
    bawk_lex *L = P->L;
    size_t off = P->sem_tok >= 0 && P->sem_tok < L->n ? L->toks[P->sem_tok].off : strlen (bawk_src);
    fflush (stdout);
    char loc[512];
    bawk_srcloc (off, loc, sizeof loc);
    if (!P->sem_caret) { builtin_error ("%s: %s", loc, P->sem_msg); return; }
    size_t ls = off, le = off;
    while (ls > 0 && bawk_src[ls - 1] != '\n') ls--;
    while (bawk_src[le] && bawk_src[le] != '\n') le++;
    builtin_error ("%s: %.*s", loc, (int) (le - ls), bawk_src + ls);
    builtin_error ("%s: %*s^ %s", loc, (int) (off - ls), "", P->sem_msg);
}

static void bawk_skip_nl (bawk_parser *P) {
    while (bawk_peek(P)->kind == T_NEWLINE || bawk_peek(P)->kind == T_SEMI) bawk_advance(P);
}

static bawk_node *bawk_parse_stmt (bawk_parser *P);

/* The body of if, else, while, do and for. Newlines may come before it; a
   lone ';' there is an empty statement (POSIX simple_statement may be
   empty), so `while (c) ; print` runs print once, after the loop. */
static bawk_node *
bawk_parse_body (bawk_parser *P)
{
    while (bawk_peek(P)->kind == T_NEWLINE) bawk_advance(P);
    if (bawk_peek(P)->kind == T_SEMI) {
        bawk_advance(P);
        return bawk_new (P, N_BLOCK);
    }
    return bawk_parse_stmt (P);
}

/* forward decls */
static bawk_node *bawk_parse_expr (bawk_parser *P);
static bawk_node *bawk_parse_primary (bawk_parser *P);
static bawk_node *bawk_parse_unary (bawk_parser *P);

static int
bawk_tok_starts_primary (bawk_tok t)
{
    return t == T_NUMBER || t == T_STRING || t == T_REGEX || t == T_IDENT
        || t == T_DOLLAR || t == T_LPAREN || t == T_BUILTIN
        || t == T_KW_GETLINE || t == T_INC || t == T_DEC
        || t == T_MINUS || t == T_PLUS || t == T_NOT;
}
static bawk_node *bawk_parse_block (bawk_parser *P);
static bawk_node *bawk_parse_field_operand (bawk_parser *P);

static bawk_node *
bawk_parse_expr_allow_gt (bawk_parser *P)
{
    int save = P->print_arg_stop_depth;
    P->print_arg_stop_depth = 0;
    bawk_node *n = bawk_parse_expr (P);
    P->print_arg_stop_depth = save;
    return n;
}

static bawk_node *
bawk_parse_print_arg (bawk_parser *P)
{
    int save = P->print_arg_stop_depth;
    P->print_arg_stop_depth = P->depth + 1;
    bawk_node *n = bawk_parse_expr (P);
    P->print_arg_stop_depth = save;
    return n;
}

/* Compile a regex literal once for each /re/ node. */
static int
bawk_compile_regex (bawk_parser *P, bawk_node *n)
{
    size_t len;
    char *pat = bawk_regex_unescape (n->sval, &len);
    if (!pat) return -1;
    const char *error = bawk_regcomp (&n->re, pat, len);
    if (error) {
        char loc[512];
        bawk_srcloc (n->src_off, loc, sizeof loc);
        fflush (stdout);
        builtin_error ("%s: error: %s: /%s/", loc, error, pat);
        P->regex_error = 1;
    }
    free (pat);
    if (error) return -1;
    n->re_ok = 1;
    return 0;
}

static bawk_node *
bawk_parse_getline_after_keyword (bawk_parser *P, bawk_getline_source source,
                                  bawk_node *source_expr)
{
    bawk_node *n = bawk_new (P, source == BAWK_GETLINE_PIPE ? N_GETLINE_PIPE : N_GETLINE);
    if (!n) return NULL;
    n->getline_source = source;
    n->getline_target = BAWK_GETLINE_TARGET_RECORD;
    n->A = source_expr;

    /* Optional VAR after getline: `getline VAR` assigns to VAR instead
       of $0 (and deliberately skips field splitting). */
    if (bawk_peek(P)->kind == T_IDENT) {
        bawk_token *id = bawk_advance(P);
        n->sval = bawk_strdup (id->sval);
        n->getline_target = BAWK_GETLINE_TARGET_SCALAR;
        /* POSIX lvalue: NAME '[' expr_list ']' as well as NAME. */
        if (bawk_peek(P)->kind == T_LBRACK) {
            bawk_advance(P);
            bawk_node *idx_head = bawk_parse_expr_allow_gt (P);
            if (!idx_head) return NULL;
            bawk_node *tail = idx_head;
            while (bawk_accept (P, T_COMMA)) {
                bawk_node *next_idx = bawk_parse_expr_allow_gt (P);
                if (!next_idx) return NULL;
                tail->next = next_idx;
                tail = next_idx;
            }
            if (bawk_expect (P, T_RBRACK, "expected ]") < 0) return NULL;
            bawk_node *lv = bawk_new (P, N_INDEX);
            if (!lv) return NULL;
            lv->sval = n->sval;
            n->sval = NULL;
            lv->A = idx_head;
            n->B = lv;
            n->getline_target = BAWK_GETLINE_TARGET_LVALUE;
        }
    } else if (bawk_peek(P)->kind == T_DOLLAR) {
        /* ... and '$' expr: the line is stored in that field ($0 is
           rebuilt, NF grows), not in $0. */
        bawk_advance(P);
        bawk_node *lv = bawk_new (P, N_DOLLAR);
        if (!lv) return NULL;
        lv->A = bawk_parse_field_operand (P);
        if (!lv->A) return NULL;
        n->B = lv;
        n->getline_target = BAWK_GETLINE_TARGET_LVALUE;
    }

    /* POSIX awk file forms: `getline < FILE` and `getline VAR < FILE`.
       Parse the redirection as part of getline so `<` is not mistaken for
       an ordinary comparison expression. Pipe getline cannot take this
       redirection tail. */
    if (source != BAWK_GETLINE_PIPE && bawk_peek(P)->kind == T_LT) {
        bawk_advance(P);
        n->A = bawk_parse_expr (P);
        if (!n->A) return NULL;
        n->getline_source = BAWK_GETLINE_FILE;
    }
    return n;
}

static bawk_node *
bawk_parse_incdec_node (bawk_parser *P, bawk_node *lhs, bawk_tok op, int prefix)
{
    if (!lhs) return NULL;
    if (lhs->kind != N_IDENT && lhs->kind != N_INDEX && lhs->kind != N_DOLLAR) {
        builtin_error ("parse: ++/-- needs assignable operand");
        return NULL;
    }
    bawk_node *n = bawk_new (P, N_INCDEC);
    if (!n) return NULL;
    n->A = lhs;
    n->nval = (op == T_INC) ? 1.0 : -1.0;
    n->builtin_id = prefix ? 1 : 0;
    return n;
}

/* Parse the expression immediately after `$` without stealing a postfix
   ++/-- that belongs to the resulting field lvalue.  The general primary
   parser must consume postfix increments for `i++`, but `$i++` is `($i)++`
   in awk, not `$(i++)`. */
static bawk_node *
bawk_parse_field_operand (bawk_parser *P)
{
    bawk_token *t = bawk_peek (P);
    if (t->kind == T_NUMBER) {
        bawk_advance(P);
        bawk_node *n = bawk_new (P, N_NUMBER);
        n->nval = t->nval;
        return n;
    }
    if (t->kind == T_STRING) {
        bawk_advance(P);
        bawk_node *n = bawk_new (P, N_STRING);
        n->sval = bawk_strndup_mem (t->sval, t->slen);
        n->slen = t->slen;
        return n;
    }
    if (t->kind == T_REGEX) {
        bawk_advance(P);
        bawk_node *n = bawk_new (P, N_REGEX);
        n->sval = bawk_strdup (t->sval);
        if (bawk_compile_regex (P, n) < 0) return NULL;
        return n;
    }
    if (t->kind == T_LPAREN) {
        bawk_advance(P);
        bawk_node *e = bawk_parse_expr_allow_gt (P);
        if (bawk_expect (P, T_RPAREN, "expected )") < 0) return NULL;
        if (e) e->parenthesized = 1;
        return e;
    }
    if (t->kind == T_IDENT) {
        bawk_token *id = bawk_advance(P);
        /* A blank separates a variable from a concatenated expression. */
        if (bawk_peek(P)->kind == T_LPAREN &&
            bawk_peek(P)->off == id->off + strlen (id->sval)) {
            bawk_advance(P);
            bawk_node *n = bawk_new (P, N_USERCALL);
            n->sval = bawk_strdup (id->sval);
            bawk_node *head = NULL, *tail = NULL;
            if (bawk_peek(P)->kind != T_RPAREN) {
                for (;;) {
                    bawk_node *a = bawk_parse_expr_allow_gt (P);
                    if (!a) return NULL;
                    bawk_node *cell = bawk_new (P, N_LIST);
                    cell->A = a;
                    if (!head) head = cell;
                    if (tail) tail->next = cell;
                    tail = cell;
                    if (!bawk_accept (P, T_COMMA)) break;
                }
            }
            if (bawk_expect (P, T_RPAREN, "expected ) at user-call args") < 0) return NULL;
            n->A = head;
            return n;
        }
        if (bawk_peek(P)->kind == T_LBRACK) {
            bawk_advance(P);
            bawk_node *idx_head = bawk_parse_expr_allow_gt (P);
            if (!idx_head) return NULL;
            bawk_node *tail = idx_head;
            while (bawk_accept (P, T_COMMA)) {
                bawk_node *next_idx = bawk_parse_expr_allow_gt (P);
                if (!next_idx) return NULL;
                tail->next = next_idx;
                tail = next_idx;
            }
            if (bawk_expect (P, T_RBRACK, "expected ]") < 0) return NULL;
            bawk_node *n = bawk_new (P, N_INDEX);
            n->sval = bawk_strdup (id->sval);
            n->A = idx_head;
            return n;
        }
        bawk_node *n = bawk_new (P, N_IDENT);
        n->sval = bawk_strdup (id->sval);
        return n;
    }
    return bawk_parse_primary (P);
}

/* Argument counts: gawk min, max; mawk min, max (-1: no limit);
   whether mawk's grammar (not a count check) rejects the call. */
static const struct { const char *name; signed char gmin, gmax, mmin, mmax, mgram; } bawk_arity[] = {
    [BFN_LENGTH] = {"length", 0, 1, 0, 1, 1},   [BFN_SUBSTR] = {"substr", 2, 3, 2, 3, 0},
    [BFN_INDEX] = {"index", 2, 2, 2, 2, 0},     [BFN_SPLIT] = {"split", 2, 4, 2, 3, 1},
    [BFN_SPRINTF] = {"sprintf", 0, -1, 1, -1, 0}, [BFN_GSUB] = {"gsub", 2, 3, 2, 3, 1},
    [BFN_SUB] = {"sub", 2, 3, 2, 3, 1},         [BFN_MATCH] = {"match", 2, 3, 2, 2, 1},
    [BFN_INT] = {"int", 1, 1, 1, 1, 0},         [BFN_SQRT] = {"sqrt", 1, 1, 1, 1, 0},
    [BFN_SIN] = {"sin", 1, 1, 1, 1, 0},         [BFN_COS] = {"cos", 1, 1, 1, 1, 0},
    [BFN_LOG] = {"log", 1, 1, 1, 1, 0},         [BFN_EXP] = {"exp", 1, 1, 1, 1, 0},
    [BFN_ATAN2] = {"atan2", 2, 2, 2, 2, 0},     [BFN_RAND] = {"rand", 0, 0, 0, 0, 0},
    [BFN_SRAND] = {"srand", 0, 1, 0, 1, 0},     [BFN_CLOSE] = {"close", 1, 2, 1, 1, 0},
    [BFN_FFLUSH] = {"fflush", 0, 1, 0, 1, 0},   [BFN_SYSTEM] = {"system", 1, 1, 1, 1, 0},
    [BFN_TOLOWER] = {"tolower", 1, 1, 1, 1, 0}, [BFN_TOUPPER] = {"toupper", 1, 1, 1, 1, 0},
    [BFN_SYSTIME] = {"systime", 0, 0, 0, 0, 0}, [BFN_STRFTIME] = {"strftime", 0, 3, 0, 3, 0},
    [BFN_GENSUB] = {"gensub", 3, 4, 0, 0, 0},
    [BFN_MKTIME] = {"mktime", 1, 2, 1, 2, 0},
};

/* primary = NUMBER | STRING | REGEX | IDENT (with optional [...] index)
            | $ primary | (expr) | builtin(args) | getline */
static bawk_node *
bawk_parse_primary (bawk_parser *P)
{
    bawk_token *t = bawk_peek (P);
    if (t->kind == T_NUMBER) {
        bawk_advance(P);
        bawk_node *n = bawk_new (P, N_NUMBER);
        n->nval = t->nval;
        return n;
    }
    if (t->kind == T_STRING) {
        bawk_advance(P);
        bawk_node *n = bawk_new (P, N_STRING);
        n->sval = bawk_strndup_mem (t->sval, t->slen);
        n->slen = t->slen;
        return n;
    }
    if (t->kind == T_REGEX) {
        bawk_advance(P);
        bawk_node *n = bawk_new (P, N_REGEX);
        n->sval = bawk_strdup (t->sval);
        if (bawk_compile_regex (P, n) < 0) return NULL;
        return n;
    }
    if (t->kind == T_DOLLAR) {
        bawk_advance(P);
        bawk_node *n = bawk_new (P, N_DOLLAR);
        n->A = bawk_parse_field_operand (P);
        if (!n->A) return NULL;             /* a bare $ is a syntax error */
        if (bawk_peek(P)->kind == T_INC || bawk_peek(P)->kind == T_DEC) {
            bawk_tok op = bawk_advance(P)->kind;
            return bawk_parse_incdec_node (P, n, op, 0);
        }
        return n;
    }
    if (t->kind == T_LPAREN) {
        bawk_advance(P);
        bawk_node *e = bawk_parse_expr_allow_gt (P);
        if (!e) return NULL;
        if (bawk_peek(P)->kind == T_COMMA) {
            /* (e1, e2, ...) is only valid as the LHS of `in` (multi-dim
               membership). Collect the subscript chain and require
               `) in NAME`, building an N_INARRAY directly. */
            bawk_node *tail = e;
            while (bawk_accept (P, T_COMMA)) {
                bawk_node *nx = bawk_parse_expr_allow_gt (P);
                if (!nx) return NULL;
                tail->next = nx; tail = nx;
            }
            if (bawk_expect (P, T_RPAREN, "expected ) after subscript list") < 0) return NULL;
            if (bawk_peek(P)->kind != T_KW_IN) {
                builtin_error ("parse: (subscript list) is only valid before 'in'");
                return NULL;
            }
            bawk_advance(P);
            bawk_token *nm = bawk_peek(P);
            if (nm->kind != T_IDENT) { builtin_error ("'in' expects an array name"); return NULL; }
            bawk_advance(P);
            bawk_node *n = bawk_new (P, N_INARRAY);
            n->sval = bawk_strdup (nm->sval);
            n->A = e;
            return n;
        }
        if (bawk_expect (P, T_RPAREN, "expected )") < 0) return NULL;
        if (e) e->parenthesized = 1;
        return e;
    }
    if (t->kind == T_BUILTIN) {
        bawk_token *bt = bawk_advance(P);
        bawk_node *n = bawk_new (P, N_CALL);
        n->builtin_id = bt->builtin_id;
        n->src_off = bt->off;
        /* POSIX: bare `length` (no parentheses) means length($0). Only
           `length` may be called this way; it is identical to length(). */
        if (n->builtin_id == BFN_LENGTH && bawk_peek (P)->kind != T_LPAREN) {
            n->A = NULL;
            return n;
        }
        if (bawk_expect (P, T_LPAREN, "expected ( after builtin") < 0) return NULL;
        int nargs = 0;
        bawk_node *head = NULL, *tail = NULL;
        if (bawk_peek(P)->kind != T_RPAREN) {
            for (;;) {
                bawk_node *a = bawk_parse_expr (P);
                if (!a) return NULL;
                bawk_node *cell = bawk_new (P, N_LIST);
                cell->A = a;
                if (!head) head = cell;
                if (tail) tail->next = cell;
                tail = cell;
                nargs++;
                if (!bawk_accept (P, T_COMMA)) break;
            }
        }
        int rparen = P->L->pos;
        if (bawk_expect (P, T_RPAREN, "expected ) at builtin args") < 0) return NULL;
        {
            int id = n->builtin_id;
            int mn = bawk_arity[id].gmin, mx = bawk_arity[id].gmax;
            if (nargs < mn || (mx >= 0 && nargs > mx))
                bawk_sem_error (P, rparen, 1, "%d is invalid as number of arguments for %s", nargs, bawk_arity[id].name);
        }
        n->A = head;
        return n;
    }
    if (t->kind == T_KW_GETLINE) {
        bawk_advance(P);
        return bawk_parse_getline_after_keyword (P, BAWK_GETLINE_MAIN, NULL);
    }
    if (t->kind == T_IDENT) {
        bawk_token *id = bawk_advance(P);
        /* User-function call: IDENT immediately followed by `(`. */
        /* A blank separates a variable from a concatenated expression. */
        if (bawk_peek(P)->kind == T_LPAREN &&
            bawk_peek(P)->off == id->off + strlen (id->sval)) {
            bawk_advance(P);
            bawk_node *n = bawk_new (P, N_USERCALL);
            n->sval = bawk_strdup (id->sval);
            bawk_node *head = NULL, *tail = NULL;
            if (bawk_peek(P)->kind != T_RPAREN) {
                for (;;) {
                    bawk_node *a = bawk_parse_expr_allow_gt (P);
                    if (!a) return NULL;
                    bawk_node *cell = bawk_new (P, N_LIST);
                    cell->A = a;
                    if (!head) head = cell;
                    if (tail) tail->next = cell;
                    tail = cell;
                    if (!bawk_accept (P, T_COMMA)) break;
                }
            }
            if (bawk_expect (P, T_RPAREN, "expected ) at user-call args") < 0) return NULL;
            n->A = head;
            return n;
        }
        if (bawk_peek(P)->kind == T_LBRACK) {
            bawk_advance(P);
            /* Parse comma-separated index list. Multiple parts are
               joined with SUBSEP at eval time per POSIX awk. */
            bawk_node *idx_head = bawk_parse_expr_allow_gt (P);
            if (!idx_head) return NULL;
            bawk_node *tail = idx_head;
            while (bawk_accept (P, T_COMMA)) {
                bawk_node *next_idx = bawk_parse_expr_allow_gt (P);
                if (!next_idx) return NULL;
                tail->next = next_idx;
                tail = next_idx;
            }
            if (bawk_expect (P, T_RBRACK, "expected ]") < 0) return NULL;
            bawk_node *n = bawk_new (P, N_INDEX);
            n->sval = bawk_strdup (id->sval);
            n->A = idx_head;
            if (bawk_peek(P)->kind == T_INC || bawk_peek(P)->kind == T_DEC) {
                bawk_tok op = bawk_advance(P)->kind;
                return bawk_parse_incdec_node (P, n, op, 0);
            }
            return n;
        }
        bawk_node *n = bawk_new (P, N_IDENT);
        n->sval = bawk_strdup (id->sval);
        if (bawk_peek(P)->kind == T_INC || bawk_peek(P)->kind == T_DEC) {
            bawk_tok op = bawk_advance(P)->kind;
            return bawk_parse_incdec_node (P, n, op, 0);
        }
        return n;
    }
    if (t->kind == T_INC || t->kind == T_DEC) {
        bawk_tok op = bawk_advance(P)->kind;
        bawk_node *operand = bawk_parse_primary (P);
        return bawk_parse_incdec_node (P, operand, op, 1);
    }
    /* Unary minus / logical-not are handled one precedence level up, in
       bawk_parse_unary (above ^), so that -2^2 parses as -(2^2). */
    bawk_syntax_error (P);
    return NULL;
}

/* exponentiation: ^ / ** (right-assoc). The right operand is a unary
   expression so 2^-2 parses as 2^(-2); the recursion through unary->power
   keeps ^ right-associative (2^3^2 == 2^(3^2)). */
static bawk_node *
bawk_parse_power (bawk_parser *P)
{
    bawk_node *lhs = bawk_parse_primary (P); if (!lhs) return NULL;
    bawk_tok t = bawk_peek(P)->kind;
    if (t == T_POW) {
        bawk_advance(P);
        bawk_node *rhs = bawk_parse_unary (P); if (!rhs) return NULL;
        bawk_node *n = bawk_new (P, N_BINOP);
        bawk_n_op (n) = bawk_binop_from_token (t);
        bawk_n_lhs (n) = lhs; bawk_n_rhs (n) = rhs;
        return n;
    }
    return lhs;
}

/* unary - + ! : bind looser than ^ (POSIX), so -2^2 == -(2^2). Recurses on
   itself for stacked prefixes (e.g. !-x). */
static bawk_node *
bawk_parse_unary (bawk_parser *P)
{
    bawk_tok t = bawk_peek(P)->kind;
    if (t == T_MINUS || t == T_PLUS || t == T_NOT) {
        bawk_advance(P);
        bawk_node *operand = bawk_parse_unary (P); if (!operand) return NULL;
        bawk_node *n = bawk_new (P, N_UNARY);
        n->nval = (double) t;
        n->A = operand;
        return n;
    }
    return bawk_parse_power (P);
}

/* multiplicative: * / %  (left-assoc). LHS is an operand already read, or
   NULL. */
static bawk_node *
bawk_parse_mul (bawk_parser *P, bawk_node *lhs)
{
    if (!lhs) lhs = bawk_parse_unary (P);
    if (!lhs) return NULL;
    while (1) {
        bawk_tok t = bawk_peek(P)->kind;
        if (t != T_MUL && t != T_DIV && t != T_MOD) break;
        size_t off = bawk_peek(P)->off;
        bawk_advance(P);
        bawk_node *rhs = bawk_parse_unary (P); if (!rhs) return NULL;
        bawk_node *n = bawk_new (P, N_BINOP);
        bawk_n_op (n) = bawk_binop_from_token (t);
        bawk_n_lhs (n) = lhs; bawk_n_rhs (n) = rhs;
        n->src_off = off;
        /* gawk rejects a constant zero divisor while parsing: an "error"
           (not fatal), parsing goes on, and nothing runs; status 1. */
        double dv;
        if (t != T_MUL && bawk_const_value (rhs, &dv) && dv == 0) {
            char loc[512];
            bawk_srcloc (off, loc, sizeof loc);
            builtin_error ("%s: error: division by zero attempted%s", loc, t == T_MOD ? " in `%'" : "");
            P->const_div_errors++;
        }
        lhs = n;
    }
    return lhs;
}

/* additive: + -  (left-assoc) */
static bawk_node *
bawk_parse_add (bawk_parser *P, bawk_node *lhs)
{
    lhs = bawk_parse_mul (P, lhs); if (!lhs) return NULL;
    while (1) {
        bawk_tok t = bawk_peek(P)->kind;
        if (t != T_PLUS && t != T_MINUS) break;
        bawk_advance(P);
        bawk_node *rhs = bawk_parse_mul (P, NULL); if (!rhs) return NULL;
        bawk_node *n = bawk_new (P, N_BINOP);
        bawk_n_op (n) = bawk_binop_from_token (t);
        bawk_n_lhs (n) = lhs; bawk_n_rhs (n) = rhs;
        lhs = n;
    }
    return lhs;
}

/* concatenation: juxtaposition (no operator). Parse strings of additive.
   `cmd | getline [VAR]` takes the concatenation before it as the command
   and is an operand in its own right: arithmetic, more text or another
   `| getline` may follow, and a comparison comes after all of them, so
   `while (cmd | getline line > 0)` is `(cmd | getline line) > 0`. */
static bawk_node *
bawk_parse_concat (bawk_parser *P)
{
    bawk_node *lhs = bawk_parse_add (P, NULL); if (!lhs) return NULL;
    while (1) {
        bawk_tok t = bawk_peek(P)->kind;
        if (t == T_PIPE && P->L->pos + 1 < P->L->n && P->L->toks[P->L->pos + 1].kind == T_KW_GETLINE) {
            bawk_advance (P);
            bawk_advance (P);
            lhs = bawk_parse_getline_after_keyword (P, BAWK_GETLINE_PIPE, lhs);
            if (lhs && bawk_peek (P)->kind == T_POW) {
                bawk_advance (P);
                bawk_node *n = bawk_new (P, N_BINOP);
                bawk_n_op (n) = BAWK_BINOP_POW;
                bawk_n_lhs (n) = lhs;
                if (!(bawk_n_rhs (n) = bawk_parse_unary (P))) return NULL;
                lhs = n;
            }
            if (lhs) lhs = bawk_parse_add (P, lhs);
            if (!lhs) return NULL;
            continue;
        }
        /* concat continues if the next token can start a primary, including
           prefix ++/-- and other unary forms used in compact awk scripts. */
        if (bawk_tok_starts_primary (t)) {
            bawk_node *rhs = bawk_parse_add (P, NULL); if (!rhs) return NULL;
            bawk_node *n = bawk_new (P, N_BINOP);
            bawk_n_op (n) = BAWK_BINOP_CONCAT;
            bawk_n_lhs (n) = lhs; bawk_n_rhs (n) = rhs;
            lhs = n;
        } else break;
    }
    return lhs;
}

/* relational: < <= > >= == != */
static bawk_node *
bawk_parse_rel (bawk_parser *P)
{
    bawk_node *lhs = bawk_parse_concat (P); if (!lhs) return NULL;
    bawk_tok t = bawk_peek(P)->kind;
    if (t == T_GT && P->print_arg_stop_depth == P->depth) return lhs;
    if (t == T_LT || t == T_LE || t == T_GT || t == T_GE
     || t == T_EQ || t == T_NEQ) {
        bawk_advance(P);
        bawk_node *rhs = bawk_parse_concat (P); if (!rhs) return NULL;
        bawk_node *n = bawk_new (P, N_BINOP);
        bawk_n_op (n) = bawk_binop_from_token (t);
        bawk_n_lhs (n) = lhs; bawk_n_rhs (n) = rhs;
        lhs = n;
    }
    return lhs;
}

/* regex match: ~ !~ */
static bawk_node *
bawk_parse_regex_match (bawk_parser *P)
{
    bawk_node *lhs = bawk_parse_rel (P); if (!lhs) return NULL;
    bawk_tok t = bawk_peek(P)->kind;
    if (t == T_TILDE || t == T_NTILDE) {
        bawk_advance(P);
        bawk_node *rhs = bawk_parse_rel (P); if (!rhs) return NULL;
        bawk_node *n = bawk_new (P, N_REGEX_MATCH);
        n->A = lhs; n->B = rhs;
        n->nval = (t == T_NTILDE) ? 1 : 0;
        lhs = n;
    }
    return lhs;
}

/* membership: KEY in ARRAY  (binds between matchop ~ and &&). Single-subscript
   form only; multi-dim `(i,j) in a` is not yet parsed. */
static bawk_node *
bawk_parse_in (bawk_parser *P)
{
    bawk_node *lhs = bawk_parse_regex_match (P); if (!lhs) return NULL;
    while (bawk_peek(P)->kind == T_KW_IN) {
        bawk_advance(P);
        bawk_token *nm = bawk_peek(P);
        if (nm->kind != T_IDENT) { builtin_error ("'in' expects an array name"); return NULL; }
        bawk_advance(P);
        bawk_node *n = bawk_new (P, N_INARRAY);
        n->sval = bawk_strdup (nm->sval);
        n->A = lhs;
        lhs = n;
    }
    return lhs;
}

/* logical AND */
static bawk_node *
bawk_parse_and (bawk_parser *P)
{
    bawk_node *lhs = bawk_parse_in (P); if (!lhs) return NULL;
    while (bawk_peek(P)->kind == T_AND) {
        bawk_advance(P);
        /* POSIX: a newline may follow && (line continuation). */
        while (bawk_peek(P)->kind == T_NEWLINE) bawk_advance(P);
        bawk_node *rhs = bawk_parse_in (P); if (!rhs) return NULL;
        bawk_node *n = bawk_new (P, N_BINOP);
        bawk_n_op (n) = BAWK_BINOP_AND;
        bawk_n_lhs (n) = lhs; bawk_n_rhs (n) = rhs;
        lhs = n;
    }
    return lhs;
}

/* logical OR */
static bawk_node *
bawk_parse_or (bawk_parser *P)
{
    bawk_node *lhs = bawk_parse_and (P); if (!lhs) return NULL;
    while (bawk_peek(P)->kind == T_OR) {
        bawk_advance(P);
        /* POSIX: a newline may follow || (line continuation). */
        while (bawk_peek(P)->kind == T_NEWLINE) bawk_advance(P);
        bawk_node *rhs = bawk_parse_and (P); if (!rhs) return NULL;
        bawk_node *n = bawk_new (P, N_BINOP);
        bawk_n_op (n) = BAWK_BINOP_OR;
        bawk_n_lhs (n) = lhs; bawk_n_rhs (n) = rhs;
        lhs = n;
    }
    return lhs;
}

/* ternary ?: — POSIX: non_unary_expr '?' expr ':' expr, so either
   branch may be an unparenthesised assignment (x = c ? y = 2 : 3,
   c ? a = 5 : b = 6). */
static bawk_node *
bawk_parse_tern (bawk_parser *P)
{
    bawk_node *cond = bawk_parse_or (P); if (!cond) return NULL;
    if (bawk_peek(P)->kind == T_QMARK) {
        bawk_advance(P);
        bawk_node *th = bawk_parse_expr (P); if (!th) return NULL;
        if (bawk_expect (P, T_COLON, "expected : after ?") < 0) return NULL;
        /* The last operand ends a print argument as before: in
           `print c ? a : b > "f"` the > is still a redirection. */
        int save = P->print_arg_stop_depth;
        if (save && save == P->depth) P->print_arg_stop_depth = P->depth + 1;
        bawk_node *el = bawk_parse_expr (P);
        P->print_arg_stop_depth = save;
        if (!el) return NULL;
        bawk_node *n = bawk_new (P, N_TERNARY);
        n->A = cond; n->B = th; n->C = el;
        return n;
    }
    return cond;
}

/* assignment (right-assoc): lhs = | += | -= | *= | /= | %= | ^= | **= rhs */
static bawk_node *
bawk_parse_expr (bawk_parser *P)
{
    if (++P->depth > BAWK_MAX_DEPTH) {
        builtin_error ("awk: parse depth limit (%d) exceeded", BAWK_MAX_DEPTH);
        P->depth--;
        return NULL;
    }
    bawk_node *lhs = bawk_parse_tern (P);
    if (!lhs) { P->depth--; return NULL; }
    bawk_tok t = bawk_peek(P)->kind;
    if (t == T_ASSIGN || t == T_PLUSEQ || t == T_MINUSEQ
     || t == T_MULEQ  || t == T_DIVEQ  || t == T_MODEQ
     || t == T_POWEQ) {
        size_t off = bawk_peek(P)->off;
        /* Only a variable, an element or a field takes a value. It may be
           the last operand of a comparison, && or ||: 1 && x = 2. */
        bawk_node **target = &lhs;
        while (!(*target)->parenthesized
               && ((*target)->kind == N_REGEX_MATCH
                   || ((*target)->kind == N_BINOP
                       && ((*target)->op == BAWK_BINOP_AND || (*target)->op == BAWK_BINOP_OR
                           || ((*target)->op >= BAWK_BINOP_LT && (*target)->op <= BAWK_BINOP_NE)))))
            target = &(*target)->B;
        if ((*target)->parenthesized
            || ((*target)->kind != N_IDENT && (*target)->kind != N_INDEX && (*target)->kind != N_DOLLAR)) {
            bawk_syntax_error (P);
            P->depth--;
            return NULL;
        }
        bawk_advance(P);
        bawk_node *rhs = bawk_parse_expr (P);
        if (!rhs) { P->depth--; return NULL; }
        bawk_node *n = bawk_new (P, N_ASSIGN);
        n->src_off = off;
        n->nval = (double) t;
        n->A = *target; n->B = rhs;
        *target = n;
        P->depth--;
        return lhs;
    }
    P->depth--;
    return lhs;
}

static bawk_node *
bawk_parse_loop_body (bawk_parser *P)
{
    P->loops++;
    bawk_node *n = bawk_parse_body (P);
    P->loops--;
    return n;
}

/* statement: print | printf | if | while | for | break | continue
            | next | exit | block | expression-stmt */
static bawk_node *
bawk_parse_stmt (bawk_parser *P)
{
    bawk_skip_nl (P);
    bawk_token *t = bawk_peek (P);
    if (t->kind == T_LBRACE) return bawk_parse_block (P);
    if (t->kind == T_KW_PRINT || t->kind == T_KW_PRINTF) {
        bawk_nkind k = (t->kind == T_KW_PRINT) ? N_PRINT : N_PRINTF;
        bawk_advance(P);
        bawk_node *n = bawk_new (P, k);
        bawk_node *head = NULL, *tail = NULL;
        bawk_token *nt = bawk_peek (P);
        /* print (e1, e2, ...) and printf (fmt, args...): a parenthesized list
           of two or more expressions that ends the statement (or precedes a
           redirection) is the argument list. Anything else, such as
           `print (a, b) in arr` or `print (a) b`, is parsed again as an
           ordinary expression list. */
        if (nt->kind == T_LPAREN) {
            int save_pos = P->L->pos;
            bawk_advance (P);
            int count = 0, ok = 1;
            for (;;) {
                bawk_node *a = bawk_parse_expr_allow_gt (P);
                if (!a) { ok = 0; break; }
                bawk_node *cell = bawk_new (P, N_LIST);
                cell->A = a;
                if (!head) head = cell;
                if (tail) tail->next = cell;
                tail = cell;
                count++;
                if (!bawk_accept (P, T_COMMA)) break;
            }
            bawk_tok after = ok && bawk_accept (P, T_RPAREN) ? bawk_peek (P)->kind : T_LPAREN;
            if (count < 2 || (after != T_RBRACE && after != T_NEWLINE && after != T_SEMI
                              && after != T_EOF && after != T_GT && after != T_APPEND
                              && after != T_PIPE)) {
                P->L->pos = save_pos;
                P->err_set = 0;
                head = tail = NULL;
            }
            nt = bawk_peek (P);
        }
        if (!head && nt->kind != T_RBRACE && nt->kind != T_NEWLINE && nt->kind != T_SEMI && nt->kind != T_EOF
            && nt->kind != T_GT && nt->kind != T_APPEND && nt->kind != T_PIPE) {
            for (;;) {
                bawk_node *a = bawk_parse_print_arg (P); if (!a) return NULL;
                bawk_node *cell = bawk_new (P, N_LIST);
                cell->A = a;
                if (!head) head = cell;
                if (tail) tail->next = cell;
                tail = cell;
                if (!bawk_accept (P, T_COMMA)) break;
            }
        }
        n->A = head;
        /* Stage B: optional redirect — print ARGS [> | >> | |] EXPR.
           Stored in n->B (target expr) + n->nval (op: 1=trunc, 2=append, 3=pipe). */
        n->nval = 0;
        bawk_token *rt = bawk_peek (P);
        if (rt->kind == T_APPEND) { bawk_advance (P); n->nval = 2; n->B = bawk_parse_expr (P); }
        else if (rt->kind == T_PIPE) { bawk_advance (P); n->nval = 3; n->B = bawk_parse_expr (P); }
        else if (rt->kind == T_GT) { bawk_advance (P); n->nval = 1; n->B = bawk_parse_expr (P); }
        /* A redirection needs its target: "print >" is a syntax error. */
        if (n->nval && !n->B) {
            if (!P->err_set) bawk_syntax_error (P);
            return NULL;
        }
        return n;
    }
    if (t->kind == T_KW_DELETE) {
        bawk_advance (P);
        bawk_token *nm = bawk_peek (P);
        if (nm->kind != T_IDENT) { bawk_syntax_error (P); return NULL; }
        bawk_advance (P);
        bawk_node *n = bawk_new (P, N_DELETE);
        n->sval = bawk_strdup (nm->sval);
        n->A = NULL;   /* NULL subscript list = delete the whole array */
        if (bawk_accept (P, T_LBRACK)) {
            /* Chain subscript exprs directly via ->next, matching N_INDEX so
               the SUBSEP key is computed the same way. */
            bawk_node *idx_head = bawk_parse_expr (P); if (!idx_head) return NULL;
            bawk_node *tail = idx_head;
            while (bawk_accept (P, T_COMMA)) {
                bawk_node *nx = bawk_parse_expr (P); if (!nx) return NULL;
                tail->next = nx; tail = nx;
            }
            if (bawk_expect (P, T_RBRACK, "expected ] after delete subscript") < 0) return NULL;
            n->A = idx_head;
        }
        return n;
    }
    if (t->kind == T_KW_IF) {
        bawk_advance(P);
        if (bawk_expect (P, T_LPAREN, "expected ( after if") < 0) return NULL;
        bawk_node *cond = bawk_parse_expr (P); if (!cond) return NULL;
        if (bawk_expect (P, T_RPAREN, "expected )") < 0) return NULL;
        bawk_node *th = bawk_parse_body (P); if (!th) return NULL;
        bawk_skip_nl (P);
        bawk_node *el = NULL;
        if (bawk_accept (P, T_KW_ELSE)) {
            el = bawk_parse_body (P);
        }
        bawk_node *n = bawk_new (P, N_IF);
        n->A = cond; n->B = th; n->C = el;
        return n;
    }
    if (t->kind == T_KW_WHILE) {
        bawk_advance(P);
        if (bawk_expect (P, T_LPAREN, "expected ( after while") < 0) return NULL;
        bawk_node *cond = bawk_parse_expr (P); if (!cond) return NULL;
        if (bawk_expect (P, T_RPAREN, "expected )") < 0) return NULL;
        bawk_node *body = bawk_parse_loop_body (P); if (!body) return NULL;
        bawk_node *n = bawk_new (P, N_WHILE);
        n->A = cond; n->B = body;
        return n;
    }
    if (t->kind == T_KW_FOR) {
        bawk_advance(P);
        if (bawk_expect (P, T_LPAREN, "expected ( after for") < 0) return NULL;
        /* Could be for (k in a) body */
        if (bawk_peek(P)->kind == T_IDENT) {
            int save = P->L->pos;
            bawk_token *id = bawk_advance(P);
            if (bawk_peek(P)->kind == T_KW_IN) {
                bawk_advance(P);
                bawk_token *arr = bawk_peek(P);
                if (arr->kind != T_IDENT) { bawk_syntax_error (P); return NULL; }
                bawk_advance(P);
                if (bawk_expect (P, T_RPAREN, "expected )") < 0) return NULL;
                bawk_node *body = bawk_parse_loop_body (P); if (!body) return NULL;
                bawk_node *n = bawk_new (P, N_FORIN);
                n->sval = bawk_strdup (id->sval);
                n->array_name = bawk_strdup (arr->sval);
                n->C = body;
                return n;
            }
            P->L->pos = save;
            P->err_set = 0;
        }
        /* C-style for (init; cond; step) body */
        bawk_node *init = NULL, *cond = NULL, *step = NULL;
        if (bawk_peek(P)->kind != T_SEMI) init = bawk_parse_expr (P);
        /* A newline may follow each semicolon, though not come before it. */
        if (bawk_expect (P, T_SEMI, "expected ;") < 0) return NULL;
        while (bawk_peek(P)->kind == T_NEWLINE) bawk_advance(P);
        if (bawk_peek(P)->kind != T_SEMI) cond = bawk_parse_expr (P);
        if (bawk_expect (P, T_SEMI, "expected ;") < 0) return NULL;
        while (bawk_peek(P)->kind == T_NEWLINE) bawk_advance(P);
        if (bawk_peek(P)->kind != T_RPAREN) step = bawk_parse_expr (P);
        if (bawk_expect (P, T_RPAREN, "expected )") < 0) return NULL;
        bawk_node *body = bawk_parse_loop_body (P); if (!body) return NULL;
        bawk_node *n = bawk_new (P, N_FOR);
        n->A = init; n->B = cond; n->C = step; n->body = body;
        return n;
    }
    if ((t->kind == T_KW_BREAK || t->kind == T_KW_CONTINUE) && !P->loops)
        bawk_sem_error (P, P->L->pos, 0, "error: `%s' is not allowed outside a loop%s",
                        t->kind == T_KW_BREAK ? "break" : "continue", t->kind == T_KW_BREAK ? " or switch" : "");
    if (t->kind == T_KW_BREAK)    { bawk_advance(P); return bawk_new (P, N_BREAK); }
    if (t->kind == T_KW_CONTINUE) { bawk_advance(P); return bawk_new (P, N_CONTINUE); }
    if (t->kind == T_KW_NEXT) {
        if (P->rule_kind && !P->in_func)
            bawk_sem_error (P, P->L->pos, 0, "error: `next' used in %s action",
                            P->rule_kind == 1 ? "BEGIN" : "END");
        bawk_advance(P); return bawk_new (P, N_NEXT);
    }
    if (t->kind == T_KW_NEXTFILE) {
        bawk_advance(P); return bawk_new (P, N_NEXTFILE);
    }
    if (t->kind == T_KW_EXIT) {
        bawk_advance(P);
        bawk_node *n = bawk_new (P, N_EXIT);
        if (bawk_peek(P)->kind != T_NEWLINE && bawk_peek(P)->kind != T_SEMI
         && bawk_peek(P)->kind != T_RBRACE && bawk_peek(P)->kind != T_EOF)
            n->A = bawk_parse_expr (P);
        return n;
    }
    if (t->kind == T_KW_RETURN) {
        if (!P->in_func)
            bawk_sem_error (P, P->L->pos, 1, "`return' used outside function context");
        bawk_advance(P);
        bawk_node *n = bawk_new (P, N_RETURN);
        if (bawk_peek(P)->kind != T_NEWLINE && bawk_peek(P)->kind != T_SEMI
         && bawk_peek(P)->kind != T_RBRACE && bawk_peek(P)->kind != T_EOF)
            n->A = bawk_parse_expr (P);
        return n;
    }
    if (t->kind == T_KW_DO) {
        /* do { body } while (cond) — represented as N_WHILE with a flag.
           Use sval = "do" to distinguish from regular while. */
        bawk_advance(P);
        bawk_node *body = bawk_parse_loop_body (P); if (!body) return NULL;
        bawk_skip_nl (P);
        if (bawk_expect (P, T_KW_WHILE, "expected while after do-body") < 0) return NULL;
        if (bawk_expect (P, T_LPAREN, "expected ( after while") < 0) return NULL;
        bawk_node *cond = bawk_parse_expr (P); if (!cond) return NULL;
        if (bawk_expect (P, T_RPAREN, "expected )") < 0) return NULL;
        bawk_node *n = bawk_new (P, N_WHILE);
        n->A = cond; n->B = body;
        n->nval = 1;   /* 1 = do-while semantics: run body at least once */
        return n;
    }
    /* Expression statement. */
    return bawk_parse_expr (P);
}

static bawk_node *
bawk_parse_block (bawk_parser *P)
{
    if (bawk_expect (P, T_LBRACE, "expected {") < 0) return NULL;
    bawk_node *blk = bawk_new (P, N_BLOCK);
    bawk_node *head = NULL, *tail = NULL;
    while (1) {
        bawk_skip_nl (P);
        if (bawk_peek(P)->kind == T_RBRACE) break;
        if (bawk_peek(P)->kind == T_EOF) { bawk_syntax_error (P); return NULL; }
        size_t stmt_off = bawk_peek(P)->off;
        bawk_tok first = bawk_peek(P)->kind;
        bawk_node *s = bawk_parse_stmt (P); if (!s) return NULL;
        /* A simple statement ends at a ';', a newline or the '}'. */
        bawk_tok next = bawk_peek(P)->kind;
        if (first != T_LBRACE && first != T_KW_DO && first != T_KW_IF && first != T_KW_WHILE && first != T_KW_FOR
            && next != T_SEMI && next != T_NEWLINE && next != T_RBRACE && next != T_EOF) {
            bawk_syntax_error (P);
            return NULL;
        }
        bawk_node *cell = bawk_new (P, N_LIST);
        cell->A = s;
        cell->src_off = stmt_off;   /* where the statement starts, for diagnostics */
        if (!head) head = cell;
        if (tail) tail->next = cell;
        tail = cell;
        bawk_accept (P, T_SEMI);
    }
    if (bawk_expect (P, T_RBRACE, "expected }") < 0) return NULL;
    blk->A = head;
    return blk;
}

/* Variables the interpreter keeps outside the variable list. */
static int
bawk_special_name (const char *name)
{
    static const char *const names[] = { "NR", "FNR", "NF", "FS", "OFS", "ORS",
        "SUBSEP", "CONVFMT", "OFMT", "FILENAME", "RSTART", "RLENGTH", NULL };
    for (int i = 0; names[i]; i++) if (!strcmp (name, names[i])) return 1;
    return 0;
}

/* Give the parameters of DEF names of their own in the nodes made for its
   body, from node FROM on: a \001 before the name. A parameter hides a
   global of the same name only inside the function, not in the functions it
   calls. (The gawk dialect refuses a built-in variable as a parameter.) */
static void
bawk_localize (bawk_parser *P, bawk_node *def, int from)
{
    for (bawk_node *q = def->A; q; q = q->next) {
        char *name = q->sval, *local = xmalloc (strlen (name) + 2);
        local[0] = '\001';
        strcpy (local + 1, name);
        q->sval = local;
        for (int i = from; i < P->n_all; i++) {
            bawk_node *u = P->all[i];
            char **refs[] = { &u->sval, &u->array_name };
            if (u->kind == N_STRING || u->kind == N_REGEX || u->kind == N_USERCALL || u->kind == N_FUNCDEF) continue;
            for (int k = 0; k < 2; k++)
                if (*refs[k] && !strcmp (*refs[k], name)) {
                    free (*refs[k]);
                    *refs[k] = bawk_strdup (local);
                }
        }
        free (name);
    }
}
/* NAME without the mark bawk_localize gives a parameter. */
static const char *
bawk_shown_name (const char *name)
{
    return name + (*name == '\001');
}

/* gawk's checks of the names in a function definition; HEAD holds the items
   read before it. */
static void
bawk_check_function (bawk_parser *P, bawk_node *head, bawk_node *def)
{
    int tok = P->L->pos - 1, i = 1;
    for (bawk_node *c = head; c; c = c->next)
        if (c->A->kind == N_FUNCDEF && !strcmp (c->A->sval, def->sval))
            bawk_sem_error (P, tok, 0, "error: function name `%s' previously defined", def->sval);
    for (bawk_node *q = def->A; q; q = q->next, i++) {
        int j = 1;
        if (!strcmp (q->sval, def->sval))
            bawk_sem_error (P, tok, 0, "error: function `%s': cannot use function name as parameter name", def->sval);
        if (bawk_special_name (q->sval) || !strcmp (q->sval, "RS") || !strcmp (q->sval, "ENVIRON"))
            bawk_sem_error (P, tok, 0, "error: function `%s': cannot use special variable `%s' as a function parameter",
                            def->sval, q->sval);
        for (bawk_node *r = def->A; r != q; r = r->next, j++)
            if (!strcmp (r->sval, q->sval))
                bawk_sem_error (P, tok, 0, "error: function `%s': parameter #%d, `%s', duplicates parameter #%d",
                                def->sval, i, q->sval, j);
    }
}
/* Once the program is read: no function may also be used as a variable, and
   no variable named before the call called. */
static void
bawk_check_names (bawk_parser *P, bawk_node *head)
{
    for (int i = 0; i < P->n_all; i++) {
        bawk_node *n = P->all[i], *c = head;
        if (!n->sval || (n->kind != N_IDENT && n->kind != N_INDEX && n->kind != N_USERCALL)) continue;
        while (c && !(c->A->kind == N_FUNCDEF && !strcmp (c->A->sval, n->sval))) c = c->next;
        if (n->kind != N_USERCALL && c)
            bawk_sem_error (P, P->L->n - 1, 0, "error: function `%s' called with space between name and `(',\n"
                            "or used as a variable or an array", n->sval);
        if (n->kind != N_USERCALL || c) continue;
        /* A name that only becomes a variable after the call is left for the
           call itself to report. */
        int variable = bawk_special_name (n->sval) || !strcmp (n->sval, "RS") || !strcmp (n->sval, "ENVIRON");
        for (int k = 0; k < i && !variable; k++)
            variable = (P->all[k]->kind == N_IDENT || P->all[k]->kind == N_INDEX)
                && P->all[k]->sval && !strcmp (P->all[k]->sval, n->sval);
        if (variable)
            bawk_sem_error (P, P->L->n - 1, 0, "error: attempt to use non-function `%s' in function call", n->sval);
    }
}

/*
 * awk grammar (EBNF), documenting the hand-written recursive-descent
 * parser below. Newlines and semicolons are statement separators.
 *
 * program      ::= (funcdef | rule)* EOF
 * funcdef      ::= "function" IDENT "(" [ident-list] ")" block
 * rule         ::= "BEGIN" action | "END" action | [expr] action?
 * action       ::= block | default-print
 * block        ::= "{" stmt* "}"
 *
 * stmt         ::= block
 *                | "print" [print-args] [redir]
 *                | "printf" [print-args] [redir]
 *                | "delete" IDENT ["[" expr-list "]"]
 *                | "if" "(" expr ")" stmt ["else" stmt]
 *                | "while" "(" expr ")" stmt
 *                | "do" stmt "while" "(" expr ")"
 *                | "for" "(" IDENT "in" IDENT ")" stmt
 *                | "for" "(" [expr] ";" [expr] ";" [expr] ")" stmt
 *                | "break" | "continue" | "next" | "nextfile"
 *                | "exit" [expr] | "return" [expr] | expr
 *
 * expr         ::= assignment
 * assignment   ::= ternary [("="|"+="|"-="|"*="|"/="|"%="|"^="|"**=") assignment]
 * ternary      ::= or ["?" ternary ":" ternary]
 * or           ::= and ("||" and)* ["|" "getline" [IDENT]]
 * and          ::= in-expr ("&&" in-expr)*
 * in-expr      ::= match-expr ("in" IDENT)*
 * match-expr   ::= relational (("~"|"!~") relational)?
 * relational   ::= concat (("<"|"<="|">"|">="|"=="|"!=") concat)?
 * concat       ::= additive additive*
 * additive     ::= multiplicative (("+"|"-") multiplicative)*
 * multiplicative ::= unary (("*"|"/"|"%") unary)*
 * unary        ::= ("-"|"!") unary | power
 * power        ::= primary [("^"|"**") unary]
 * primary      ::= NUMBER | STRING | REGEX | IDENT ["(" args? ")" | "[" expr-list "]"]
 *                | "$" field-operand | "(" expr ")" | "(" expr-list ")" "in" IDENT
 *                | builtin-call | "getline" [IDENT] [("<" expr)]
 *
 * expr-list    ::= expr ("," expr)*
 * print-args   ::= print-arg ("," print-arg)*
 * redir        ::= (">"|">>"|"|") expr
 */
static bawk_node *
bawk_parse_program (bawk_parser *P)
{
    bawk_node *prog = bawk_new (P, N_LIST);
    bawk_node *head = NULL, *tail = NULL;
    while (1) {
        while (bawk_accept (P, T_NEWLINE)) ;
        /* One ';' may follow an item, on its line or after it. */
        if (P->L->pos && P->L->toks[P->L->pos - 1].kind == T_NEWLINE && head) bawk_accept (P, T_SEMI);
        while (bawk_accept (P, T_NEWLINE)) ;
        if (bawk_peek(P)->kind == T_EOF) break;
        if (bawk_peek(P)->kind == T_SEMI) {
            bawk_sem_error (P, P->L->pos, 0, "each rule must have a pattern or an action part");
            bawk_advance (P);
            continue;
        }
        /* Function definition at top level. */
        if (bawk_peek(P)->kind == T_KW_FUNCTION) {
            bawk_advance (P);
            if (bawk_peek(P)->kind != T_IDENT) {
                bawk_syntax_error (P); return NULL;
            }
            int nodes = P->n_all;
            bawk_node *fdef = bawk_new (P, N_FUNCDEF);
            fdef->sval = bawk_strdup (bawk_peek(P)->sval);
            bawk_advance (P);
            if (bawk_expect (P, T_LPAREN, "expected ( after function name") < 0) return NULL;
            /* Parse comma-separated parameter list. */
            bawk_node *plist = NULL, *ptail = NULL;
            while (bawk_peek(P)->kind == T_IDENT) {
                bawk_node *param = bawk_new (P, N_IDENT);
                param->sval = bawk_strdup (bawk_peek(P)->sval);
                bawk_advance (P);
                if (!plist) plist = param;
                if (ptail) ptail->next = param;
                ptail = param;
                if (bawk_peek(P)->kind == T_COMMA) bawk_advance (P);
                else break;
            }
            if (bawk_expect (P, T_RPAREN, "expected ) after parameters") < 0) return NULL;
            fdef->A = plist;
            bawk_check_function (P, head, fdef);
            bawk_skip_nl (P);
            P->in_func = 1;
            fdef->B = bawk_parse_block (P);
            P->in_func = 0;
            if (!fdef->B) return NULL;
            bawk_localize (P, fdef, nodes);
            bawk_node *cell = bawk_new (P, N_LIST);
            cell->A = fdef;
            if (!head) head = cell;
            if (tail) tail->next = cell;
            tail = cell;
            bawk_accept (P, T_SEMI);
            continue;
        }
        bawk_node *r = bawk_new (P, N_RULE);
        r->src_off = bawk_peek(P)->off;
        P->rule_kind = 0;
        if (bawk_peek(P)->kind == T_KW_BEGIN) { bawk_advance(P); r->nval = 1; P->rule_kind = 1; }
        else if (bawk_peek(P)->kind == T_KW_END) { bawk_advance(P); r->nval = 2; P->rule_kind = 2; }
        else if (bawk_peek(P)->kind != T_LBRACE) {
            r->A = bawk_parse_expr (P); if (!r->A) return NULL;
            if (bawk_accept (P, T_COMMA)) {
                bawk_skip_nl (P);
                r->C = bawk_parse_expr (P);
                if (!r->C) return NULL;
            }
            r->nval = 0;
        }
        if (r->A) {
            /* POSIX: ';' and newline terminate an item. A pattern with no
               action prints the record, and a '{' after that terminator is
               the next item. A '{' with nothing between it and the pattern
               is this item's action (`NR==1 {print}` and `NR==1{print}`). */
            if (bawk_peek(P)->kind == T_LBRACE) {
                r->B = bawk_parse_block (P); if (!r->B) return NULL;
            } else {
                bawk_node *pr = bawk_new (P, N_PRINT);
                r->B = pr;
            }
        } else {
            /* BEGIN and END need an action that starts on the same line. */
            bawk_token *nt = bawk_peek (P);
            if (nt->kind == T_NEWLINE || nt->kind == T_SEMI || nt->kind == T_EOF) {
                char loc[512];
                bawk_srcloc (nt->off + (nt->kind == T_NEWLINE), loc, sizeof loc);
                fflush (stdout);
                builtin_error ("%s: %s blocks must have an action part", loc,
                               r->nval == 1 ? "BEGIN" : "END");
                return NULL;
            }
            r->B = bawk_parse_block (P); if (!r->B) return NULL;
        }
        bawk_node *cell = bawk_new (P, N_LIST);
        cell->A = r;
        if (!head) head = cell;
        if (tail) tail->next = cell;
        tail = cell;
        bawk_accept (P, T_SEMI);
    }
    bawk_check_names (P, head);
    prog->A = head;
    return prog;
}

/* ================================================================ */
/* The mawk dialect's parser                                         */
/* ================================================================ */

/* Debian's awk is mawk, whose grammar is stricter than gawk's in places (an
   assignment needs a plain lvalue before it, a pattern without an action
   needs a terminator) and looser in others (1 == x = 5). It also checks how
   each name is used while it reads: a name is a scalar, an array or a
   function for good. These functions build the same tree as the parser
   above, report every error in mawk's words and go on reading after one, so
   that several errors in a program are all shown (at most five). A function
   that returns NULL has reported its error; bawk_mk_stmt resumes. */

#define BAWK_MK_MAX_ERRORS 5

enum { BAWK_T_NONE, BAWK_T_ARRAY, BAWK_T_VAR, BAWK_T_FUNC };

typedef struct {
    char      *name;
    int        type;
    int        defined;     /* BAWK_T_FUNC: its definition has been read */
    bawk_node *params;      /* N_IDENT chain; ->op holds the type of each */
    int        n_params;
} bawk_mk_sym;

typedef struct {            /* a call argument that is a bare name, or a value */
    int        type;        /* its type when the call was read */
    int        sym;         /* index of the global name, or -1 */
    bawk_node *param;       /* or the caller's own parameter */
} bawk_mk_arg;

typedef struct {
    int          func;
    size_t       off;
    int          n_args;
    bawk_mk_arg *args;
    int          settled;   /* reported, so not checked again */
} bawk_mk_call;

struct bawk_mk {
    int           admitted;     /* tokens counted by bawk_mk_tok so far */
    int           parens, braces;
    int           redirect;     /* a '>' or '|' outside parentheses redirects */
    int           list_at;      /* print's '(', which may hold a list */
    int           group_at;     /* where an operand may be (e1, e2) in NAME */
    int           loops;
    int           stop;         /* give up: end of input, or too many errors */
    int           extra;        /* a ')' or '}' was dropped from this line */
    bawk_mk_sym  *syms;
    int           n_syms, cap_syms;
    bawk_mk_call *calls;
    int           n_calls, cap_calls;
};

static bawk_node *bawk_mk_expr (bawk_parser *P, int min);
static bawk_node *bawk_mk_operators (bawk_parser *P, int min);
static bawk_node *bawk_mk_pow (bawk_parser *P);
static bawk_node *bawk_mk_stmt (bawk_parser *P);
static bawk_node *bawk_mk_atom (bawk_parser *P);
static bawk_node *bawk_mk_lvalue (bawk_parser *P);

/* These five behave as fields in mawk's grammar: they take no subscript and
   cannot be parameters. */
static int
bawk_mk_pseudo_field (const char *name)
{
    return !strcmp (name, "NF") || !strcmp (name, "FS") || !strcmp (name, "RS")
        || !strcmp (name, "CONVFMT") || !strcmp (name, "OFMT");
}

/* "line N: MESSAGE", after "FILE: " when the program came from -f. */
static void
bawk_mk_error (bawk_parser *P, size_t off, const char *fmt, ...)
{
    char msg[512];
    const char *name = "cmd. line";
    size_t start = 0;
    long line = 1;
    va_list ap;
    if (P->mk->stop) return;
    va_start (ap, fmt);
    vsnprintf (msg, sizeof msg, fmt, ap);
    va_end (ap);
    for (int i = 0; i < bawk_nsegs; i++)
        if (bawk_segs[i].off <= off) { start = bawk_segs[i].off; name = bawk_segs[i].name; }
    for (size_t k = start; k < off && bawk_src[k]; k++) line += bawk_src[k] == '\n';
    fflush (stdout);
    if (strcmp (name, "cmd. line")) builtin_error ("%s: line %ld: %s", name, line, msg);
    else builtin_error ("line %ld: %s", line, msg);
    if (++P->sem_errors >= BAWK_MK_MAX_ERRORS) P->mk->stop = 1;
}

/* Report the character CH that no rule takes, at LINE. */
static void
bawk_mk_unexpected (bawk_parser *P, int line, unsigned char ch)
{
    if (P->mk->stop) return;
    fflush (stdout);
    if (ch > ' ' && ch < 127) builtin_error ("%d: unexpected character '%c'", line, ch);
    else builtin_error ("%d: unexpected character 0x%02x", line, ch);
    if (++P->sem_errors >= BAWK_MK_MAX_ERRORS) P->mk->stop = 1;
}

/* The line of the program, or of its -f file, that OFF is on. */
static int
bawk_mk_line (size_t off)
{
    size_t start = 0;
    int line = 1;
    for (int i = 0; i < bawk_nsegs; i++) if (bawk_segs[i].off <= off) start = bawk_segs[i].off;
    for (size_t k = start; k < off; k++) line += bawk_src[k] == '\n';
    return line;
}

/* The current token. The first look at a token counts its bracket, reports
   what the lexer found wrong with it, and drops a ')' or '}' that closes
   nothing. */
static bawk_token *
bawk_mk_tok (bawk_parser *P)
{
    bawk_lex *L = P->L;
    struct bawk_mk *M = P->mk;
    while (M->admitted <= L->pos) {
        bawk_token *t = &L->toks[L->pos];
        if (!M->admitted && L->stray) bawk_mk_unexpected (P, 0, '\\');
        M->admitted = L->pos + 1;
        if (t->stray) bawk_mk_unexpected (P, bawk_mk_line (t->off), '\\');
        if (t->note) bawk_mk_error (P, t->off, "%s", t->note);
        if (t->kind == T_EOF) {
            if (t->note) M->stop = 1;       /* a string or regex that runs on */
            break;
        }
        if (t->kind == T_LPAREN) M->parens++;
        else if (t->kind == T_LBRACE) M->braces++;
        else if (t->kind == T_RPAREN && M->parens-- == 0) {
            bawk_mk_error (P, t->off, "extra ')'");
            M->parens = 0;
            M->extra = 1;
            L->pos++;
        } else if (t->kind == T_RBRACE && M->braces-- == 0) {
            bawk_mk_error (P, t->off, "extra '}'");
            M->braces = 0;
            M->extra = 1;
            if (L->toks[++L->pos].kind == T_SEMI) L->pos++;
        }
    }
    if (M->stop) L->pos = L->n - 1;
    return &L->toks[L->pos];
}
static bawk_tok bawk_mk_kind (bawk_parser *P) { return bawk_mk_tok (P)->kind; }
static bawk_token *bawk_mk_advance (bawk_parser *P)
{
    bawk_token *t = bawk_mk_tok (P);
    if (t->kind != T_EOF) P->L->pos++;
    return t;
}
static int bawk_mk_accept (bawk_parser *P, bawk_tok k)
{
    if (bawk_mk_kind (P) != k) return 0;
    bawk_mk_advance (P);
    return 1;
}
static void bawk_mk_newlines (bawk_parser *P) { while (bawk_mk_accept (P, T_NEWLINE)) ; }

/* Report a syntax error at the current token; returns NULL. */
static bawk_node *
bawk_mk_syntax (bawk_parser *P)
{
    bawk_token *t = bawk_mk_tok (P);
    struct bawk_mk *M = P->mk;
    const char *near = bawk_src + t->off;
    size_t n = t->end - t->off;
    if (t->kind == T_UNEXPECTED) {
        bawk_mk_unexpected (P, bawk_mk_line (t->off), (unsigned char) *near);
        return NULL;
    }
    if (t->kind == T_EOF) { near = "end of file"; n = strlen (near); }
    else if (t->kind == T_NEWLINE) { near = "end of line"; n = strlen (near); }
    else if (t->kind == T_STRING) { near = t->sval; n = t->slen; }
    else if (t->kind == T_APPEND) n = 1;
    else if (t->kind == T_GE && M->redirect) { near++; n = 1; }
    else if (t->kind == T_IDENT && bawk_mk_pseudo_field (t->sval)) { near = "$"; n = 1; }
    if (n > 200) n = 200;
    if (M->parens > 0 && (t->kind == T_NEWLINE || t->kind == T_SEMI || t->kind == T_RBRACE || t->kind == T_EOF)) {
        M->parens = 0;
        bawk_mk_error (P, t->off, "missing ) near %.*s", (int) n, near);
    } else if (M->braces > 0 && (t->kind == T_EOF || t->kind == T_KW_BEGIN || t->kind == T_KW_END)) {
        M->braces = 0;
        bawk_mk_error (P, t->off, "missing } near %.*s", (int) n, near);
    } else
        bawk_mk_error (P, t->off, "syntax error at or near %.*s", (int) n, near);
    if (t->kind == T_EOF) M->stop = 1;
    return NULL;
}
static int
bawk_mk_expect (bawk_parser *P, bawk_tok k)
{
    if (bawk_mk_accept (P, k)) return 1;
    bawk_mk_syntax (P);
    return 0;
}

/* Compile a regex constant; an error in it does not stop the parse. */
static void
bawk_mk_compile (bawk_parser *P, bawk_node *n, const char *pat, size_t len)
{
    const char *error = bawk_regcomp (&n->re, pat, len);
    if (error) {
        char *shown = bawk_strndup_mem (pat, len);
        bawk_mawk_show (shown);
        bawk_mk_error (P, n->src_off, "regular expression compile failed (%s)\n%.400s", error, shown);
        free (shown);
    } else n->re_ok = 1;
}

/* ---- names ---- */

static int
bawk_mk_symbol (bawk_parser *P, const char *name)
{
    struct bawk_mk *M = P->mk;
    for (int i = 0; i < M->n_syms; i++)
        if (!strcmp (M->syms[i].name, name)) return i;
    if (M->n_syms == M->cap_syms) {
        M->cap_syms = M->cap_syms ? M->cap_syms * 2 : 32;
        M->syms = xrealloc (M->syms, (size_t) M->cap_syms * sizeof *M->syms);
    }
    bawk_mk_sym *s = &M->syms[M->n_syms];
    memset (s, 0, sizeof *s);
    s->name = bawk_strdup (name);
    if (!strcmp (name, "ENVIRON") || !strcmp (name, "ARGV")) s->type = BAWK_T_ARRAY;
    else if (bawk_special_name (name) || !strcmp (name, "RS") || !strcmp (name, "ARGC")) s->type = BAWK_T_VAR;
    return M->n_syms++;
}
static bawk_node *
bawk_mk_param (bawk_parser *P, const char *name)
{
    for (bawk_node *q = P->fparams; q; q = q->next)
        if (!strcmp (q->sval, name)) return q;
    return NULL;
}
static int *
bawk_mk_type (bawk_parser *P, const char *name)
{
    bawk_node *q = bawk_mk_param (P, name);
    if (q) return &q->op;
    int i = bawk_mk_symbol (P, name);       /* may move the table */
    return &P->mk->syms[i].type;
}
static int
bawk_mk_is_func (bawk_parser *P, const char *name)
{
    return *bawk_mk_type (P, name) == BAWK_T_FUNC;
}
/* NAME, at token T, is used as TYPE here. */
static void
bawk_mk_use (bawk_parser *P, const bawk_token *t, int type)
{
    int *have = bawk_mk_type (P, t->sval);
    if (*have == BAWK_T_NONE) *have = type;
    else if (*have != type)
        bawk_mk_error (P, t->off, "illegal reference to %s%s %s", bawk_mk_param (P, t->sval) ? "local " : "",
                       *have == BAWK_T_ARRAY ? "array" : "variable", t->sval);
}
/* The array named by the current token, or NULL after an error. */
static bawk_token *
bawk_mk_array_name (bawk_parser *P)
{
    bawk_token *t = bawk_mk_tok (P);
    if (t->kind != T_IDENT || bawk_mk_pseudo_field (t->sval) || bawk_mk_is_func (P, t->sval)) {
        bawk_mk_syntax (P);
        return NULL;
    }
    bawk_mk_use (P, t, BAWK_T_ARRAY);
    return bawk_mk_advance (P);
}

/* ---- function calls ---- */

static int *
bawk_mk_arg_type (bawk_parser *P, bawk_mk_arg *a)
{
    return a->param ? &a->param->op : a->sym >= 0 ? &P->mk->syms[a->sym].type : &a->type;
}
/* Compare a call with what is known of its function, and let each side tell
   the other the type it lacks. Returns whether anything was learnt. */
static int
bawk_mk_check_call (bawk_parser *P, bawk_mk_call *k)
{
    bawk_mk_sym *f = &P->mk->syms[k->func];
    int learnt = 0;
    if (k->settled || !f->defined) return 0;
    if (k->n_args > f->n_params) {
        bawk_mk_error (P, k->off, "too many arguments in call to %s", f->name);
        k->settled = 1;
        return 0;
    }
    for (int i = k->n_args - 1; i >= 0; i--) {
        bawk_node *q = f->params;
        for (int j = 0; j < i; j++) q = q->next;
        int *have = bawk_mk_arg_type (P, &k->args[i]);
        if (q->op == *have) continue;
        if (q->op == BAWK_T_NONE) { q->op = *have; learnt = 1; }
        else if (*have == BAWK_T_NONE) { *have = q->op; learnt = 1; }
        else {
            bawk_mk_error (P, k->off, "type error in arg(%d) in call to %s (actual local %s vs local %s)", i + 1, f->name,
                           *have == BAWK_T_ARRAY ? "array" : "variable", q->op == BAWK_T_ARRAY ? "array" : "variable");
            k->settled = 1;
        }
    }
    return learnt;
}
static void
bawk_mk_add_call (bawk_parser *P, const bawk_token *name, bawk_node *args)
{
    struct bawk_mk *M = P->mk;
    if (M->n_calls == M->cap_calls) {
        M->cap_calls = M->cap_calls ? M->cap_calls * 2 : 16;
        M->calls = xrealloc (M->calls, (size_t) M->cap_calls * sizeof *M->calls);
    }
    bawk_mk_call *k = &M->calls[M->n_calls++];
    memset (k, 0, sizeof *k);
    k->func = bawk_mk_symbol (P, name->sval);
    k->off = name->off;
    for (bawk_node *p = args; p; p = p->next) k->n_args++;
    k->args = bawk_calloc ((size_t) k->n_args + 1, sizeof *k->args);
    int i = 0;
    for (bawk_node *p = args; p; p = p->next, i++) {
        bawk_mk_arg *a = &k->args[i];
        a->sym = -1;
        if (p->A->kind == N_IDENT && !p->A->parenthesized) {
            a->param = bawk_mk_param (P, p->A->sval);
            if (!a->param) a->sym = bawk_mk_symbol (P, p->A->sval);
            a->type = *bawk_mk_arg_type (P, a);
        } else
            a->type = BAWK_T_VAR;
    }
    bawk_mk_check_call (P, k);
}
/* Once the program is read, settle what calls made before a definition left
   open, the latest call first. */
static void
bawk_mk_resolve_calls (bawk_parser *P)
{
    struct bawk_mk *M = P->mk;
    for (int i = M->n_calls - 1; i >= 0; i--)
        if (!M->syms[M->calls[i].func].defined)
            bawk_mk_error (P, strlen (bawk_src), "function %s never defined", M->syms[M->calls[i].func].name);
    for (int learnt = 1; learnt; ) {
        learnt = 0;
        for (int i = M->n_calls - 1; i >= 0; i--) learnt |= bawk_mk_check_call (P, &M->calls[i]);
    }
}

/* ---- expressions ---- */

/* Enter a nested expression, unless it is nested too deeply. */
static int
bawk_mk_deeper (bawk_parser *P)
{
    if (P->depth < BAWK_MAX_DEPTH) { P->depth++; return 1; }
    builtin_error ("parse depth limit (%d) exceeded", BAWK_MAX_DEPTH);
    P->sem_errors++;
    P->mk->stop = 1;
    return 0;
}

/* Append A to the N_LIST chain HEAD..TAIL. */
static void
bawk_mk_append (bawk_parser *P, bawk_node **head, bawk_node **tail, bawk_node *a)
{
    bawk_node *cell = bawk_new (P, N_LIST);
    cell->A = a;
    if (*tail) (*tail)->next = cell; else *head = cell;
    *tail = cell;
}
/* e1, e2, ... linked through ->next, as a subscript is. */
static bawk_node *
bawk_mk_subscript (bawk_parser *P)
{
    bawk_node *head = bawk_mk_expr (P, 0), *tail = head;
    while (tail && bawk_mk_accept (P, T_COMMA)) {
        tail->next = bawk_mk_expr (P, 0);
        tail = tail->next;
    }
    return tail ? head : NULL;
}
static bawk_node *
bawk_mk_binary (bawk_parser *P, int op, bawk_node *a, bawk_node *b, size_t off)
{
    bawk_node *n = bawk_new (P, N_BINOP);
    bawk_n_op (n) = op; bawk_n_lhs (n) = a; bawk_n_rhs (n) = b;
    n->src_off = off;
    return n;
}
/* $x, or a variable that the grammar takes for a field: parentheses around
   it do not make it a value. */
static int
bawk_mk_is_field (const bawk_node *n)
{
    return n->kind == N_DOLLAR || (n->kind == N_IDENT && bawk_mk_pseudo_field (n->sval));
}
static int
bawk_mk_is_lvalue (const bawk_node *n)
{
    return n && !n->parenthesized && (n->kind == N_IDENT || n->kind == N_INDEX || n->kind == N_DOLLAR);
}

/* Does a function call start at the current token, a name? "name(" makes an
   unused name a function; a space may come before the '(' of a function seen
   already. A parameter hides a function of the same name. */
static int
bawk_mk_at_call (bawk_parser *P)
{
    bawk_token *t = bawk_mk_tok (P);
    int *type = bawk_mk_type (P, t->sval);
    if (*type == BAWK_T_NONE && bawk_src[t->end] == '(' && !bawk_mk_param (P, t->sval))
        *type = BAWK_T_FUNC;
    return *type == BAWK_T_FUNC;
}

/* What follows a '$'. A ++ or -- after $NAME changes the field, but after
   $NF or $$1 it changes NF or $1. */
static bawk_node *
bawk_mk_field_index (bawk_parser *P)
{
    bawk_tok k = bawk_mk_kind (P);
    bawk_node *n, *a;
    if (k == T_IDENT && !bawk_mk_pseudo_field (bawk_mk_tok (P)->sval) && !bawk_mk_at_call (P)) return bawk_mk_lvalue (P);
    if (k != T_MINUS && k != T_PLUS && k != T_NOT) return bawk_mk_atom (P);
    bawk_mk_advance (P);
    if (!(a = bawk_mk_field_index (P))) return NULL;
    n = bawk_new (P, N_UNARY);
    n->nval = (double) k;
    n->A = a;
    return n;
}

/* NAME, NAME[...] or $x, without ++ or -- after it. */
static bawk_node *
bawk_mk_lvalue (bawk_parser *P)
{
    bawk_token *t = bawk_mk_tok (P);
    bawk_node *n;
    if (t->kind == T_DOLLAR) {
        bawk_mk_advance (P);
        n = bawk_new (P, N_DOLLAR);
        t = bawk_mk_tok (P);
        if (t->kind == T_NUMBER && t->nval != floor (t->nval))
            bawk_mk_error (P, t->off, "$%g is invalid field index", t->nval);
        if (!bawk_mk_deeper (P)) return NULL;
        n->A = bawk_mk_field_index (P);
        P->depth--;
        return n->A ? n : NULL;
    }
    if (t->kind == T_LPAREN) {          /* a field may be in parentheses */
        bawk_mk_advance (P);
        t = bawk_mk_tok (P);
        if (t->kind != T_DOLLAR && t->kind != T_LPAREN && !(t->kind == T_IDENT && bawk_mk_pseudo_field (t->sval)))
            return bawk_mk_syntax (P);
        if (!bawk_mk_deeper (P)) return NULL;
        n = bawk_mk_lvalue (P);
        P->depth--;
        return n && bawk_mk_expect (P, T_RPAREN) ? n : NULL;
    }
    if (t->kind != T_IDENT || bawk_mk_is_func (P, t->sval)) return bawk_mk_syntax (P);
    bawk_mk_advance (P);
    if (bawk_mk_kind (P) == T_LBRACK && !bawk_mk_pseudo_field (t->sval)) {
        bawk_mk_use (P, t, BAWK_T_ARRAY);
        bawk_mk_advance (P);
        n = bawk_new (P, N_INDEX);
        n->sval = bawk_strdup (t->sval);
        n->A = bawk_mk_subscript (P);
        return n->A && bawk_mk_expect (P, T_RBRACK) ? n : NULL;
    }
    bawk_mk_use (P, t, BAWK_T_VAR);
    n = bawk_new (P, N_IDENT);
    n->sval = bawk_strdup (t->sval);
    return n;
}

static bawk_node *
bawk_mk_getline (bawk_parser *P, bawk_node *cmd)
{
    bawk_node *n = bawk_new (P, cmd ? N_GETLINE_PIPE : N_GETLINE);
    bawk_token *t = bawk_mk_tok (P);
    n->getline_source = cmd ? BAWK_GETLINE_PIPE : BAWK_GETLINE_MAIN;
    n->getline_target = BAWK_GETLINE_TARGET_RECORD;
    n->A = cmd;
    if (t->kind == T_DOLLAR || t->kind == T_LPAREN || (t->kind == T_IDENT && !bawk_mk_is_func (P, t->sval))) {
        bawk_node *lv = bawk_mk_lvalue (P);
        if (!lv) return NULL;
        if (lv->kind == N_IDENT) {
            n->sval = bawk_strdup (lv->sval);
            n->getline_target = BAWK_GETLINE_TARGET_SCALAR;
        } else {
            n->B = lv;
            n->getline_target = BAWK_GETLINE_TARGET_LVALUE;
        }
    }
    if (!cmd && bawk_mk_accept (P, T_LT)) {
        n->getline_source = BAWK_GETLINE_FILE;
        n->A = bawk_mk_pow (P);
        if (!n->A) return NULL;
    }
    return n;
}

/* A string given as a regular expression (a match's right side, or the
   pattern argument of split, sub, gsub and match) is compiled now, so that
   an error in it is found before anything runs. */
static bawk_node *
bawk_mk_as_regex (bawk_parser *P, bawk_node *n, size_t off)
{
    if (!n || n->kind != N_STRING || n->parenthesized) return n;
    bawk_node *r = bawk_new (P, N_REGEX);
    r->sval = bawk_strndup_mem (n->sval, n->slen);
    r->src_off = off;
    bawk_mk_compile (P, r, n->sval, n->slen);
    return r;
}

static bawk_node *
bawk_mk_builtin_call (bawk_parser *P)
{
    bawk_token *bt = bawk_mk_advance (P);
    int id = bt->builtin_id, mn = bawk_arity[id].mmin, mx = bawk_arity[id].mmax, nargs = 0;
    bawk_node *n = bawk_new (P, N_CALL), *head = NULL, *tail = NULL;
    n->builtin_id = id;
    n->src_off = bt->off;
    if (id == BFN_LENGTH && bawk_mk_kind (P) != T_LPAREN) return n;
    if (!bawk_mk_expect (P, T_LPAREN)) return NULL;
    /* These take fixed kinds of argument, so a wrong one is a syntax error
       rather than a wrong count. */
    int fixed = bawk_arity[id].mgram;
    while (bawk_mk_kind (P) != T_RPAREN || (nargs && nargs <= mx) || (fixed && nargs < mn)) {
        bawk_token *t = bawk_mk_tok (P);
        bawk_node *a;
        if (nargs && !bawk_mk_expect (P, T_COMMA)) return NULL;
        if (nargs) t = bawk_mk_tok (P);
        if (id == BFN_SPLIT && nargs == 1) {
            if (!bawk_mk_array_name (P)) return NULL;
            a = bawk_new (P, N_IDENT);
            a->sval = bawk_strdup (t->sval);
        } else if (id == BFN_LENGTH && t->kind == T_IDENT && P->L->toks[P->L->pos + 1].kind == T_RPAREN
                   && !bawk_mk_is_func (P, t->sval)) {
            bawk_mk_advance (P);                /* a scalar or an array */
            a = bawk_new (P, N_IDENT);
            a->sval = bawk_strdup (t->sval);
        } else if ((id == BFN_SUB || id == BFN_GSUB) && nargs == 2)
            a = bawk_mk_lvalue (P);
        else
            a = bawk_mk_expr (P, 0);
        if (!a) return NULL;
        if ((id == BFN_SPLIT && nargs == 2 && !(a->kind == N_STRING && a->slen <= 1))
            || ((id == BFN_SUB || id == BFN_GSUB) && nargs == 0) || (id == BFN_MATCH && nargs == 1))
            a = bawk_mk_as_regex (P, a, t->off);
        bawk_mk_append (P, &head, &tail, a);
        nargs++;
        if (bawk_mk_kind (P) == T_RPAREN && !(fixed && nargs < mn)) break;
        if (fixed && nargs == mx) { bawk_mk_syntax (P); return NULL; }
    }
    size_t off = bawk_mk_tok (P)->off;
    bawk_mk_advance (P);
    if (nargs < mn)
        bawk_mk_error (P, off, "not enough arguments in call to %s: %d (need %d)", bawk_arity[id].name, nargs, mn);
    else if (mx >= 0 && nargs > mx)
        bawk_mk_error (P, off, "too many arguments in call to %s: %d (maximum %d)", bawk_arity[id].name, nargs, mx);
    n->A = head;
    return n;
}

/* The parentheses of a call take a > or | away from print. */
static bawk_node *
bawk_mk_builtin (bawk_parser *P)
{
    int redirect = P->mk->redirect;
    if (P->L->toks[P->L->pos + 1].kind == T_LPAREN) P->mk->redirect = 0;
    bawk_node *n = bawk_mk_builtin_call (P);
    P->mk->redirect = redirect;
    return n;
}

/* An operand with the ++ or -- that belongs to it. */
static bawk_node *
bawk_mk_atom (bawk_parser *P)
{
    bawk_token *t = bawk_mk_tok (P);
    bawk_node *n, *head = NULL, *tail = NULL;
    int at = P->L->pos;
    switch (t->kind) {
        case T_NUMBER:
            bawk_mk_advance (P);
            n = bawk_new (P, N_NUMBER);
            n->nval = t->nval;
            return n;
        case T_STRING:
            bawk_mk_advance (P);
            n = bawk_new (P, N_STRING);
            n->sval = bawk_strndup_mem (t->sval, t->slen);
            n->slen = t->slen;
            return n;
        case T_REGEX: {
            bawk_mk_advance (P);
            n = bawk_new (P, N_REGEX);
            n->sval = bawk_strdup (t->sval);
            n->src_off = t->off;
            bawk_mk_compile (P, n, n->sval, strlen (n->sval));
            return n;
        }
        case T_INC: case T_DEC:
            bawk_mk_advance (P);
            n = bawk_mk_lvalue (P);
            return n ? bawk_parse_incdec_node (P, n, t->kind, 1) : NULL;
        case T_KW_GETLINE:
            bawk_mk_advance (P);
            return bawk_mk_getline (P, NULL);
        case T_BUILTIN:
            return bawk_mk_builtin (P);
        case T_LPAREN: {
            int redirect = P->mk->redirect, group = at == P->mk->group_at;
            bawk_mk_advance (P);
            P->mk->redirect = 0;
            n = bawk_mk_expr (P, 0);
            if (n && bawk_mk_kind (P) == T_COMMA && !group) return bawk_mk_syntax (P);
            if (n && bawk_mk_kind (P) == T_COMMA) {
                /* (e1, e2, ...) in NAME, or the list of a print or printf. */
                head = tail = n;
                while (tail && bawk_mk_accept (P, T_COMMA)) {
                    tail->next = bawk_mk_expr (P, 0);
                    tail = tail->next;
                }
                if (!tail || !bawk_mk_expect (P, T_RPAREN)) return NULL;
                P->mk->redirect = redirect;
                if (bawk_mk_kind (P) != T_KW_IN) {
                    if (at != P->mk->list_at) return bawk_mk_syntax (P);
                    n = bawk_new (P, N_LIST);
                    n->A = head;
                    return n;
                }
                bawk_mk_advance (P);
                if (!(t = bawk_mk_array_name (P))) return NULL;
                n = bawk_new (P, N_INARRAY);
                n->sval = bawk_strdup (t->sval);
                n->A = head;
                switch (bawk_mk_kind (P)) {         /* these bind more tightly than in */
                    case T_MUL: case T_DIV: case T_MOD: case T_POW:
                        return bawk_mk_syntax (P);
                    default:
                        return bawk_tok_starts_primary (bawk_mk_kind (P)) ? bawk_mk_syntax (P) : n;
                }
            }
            if (!n || !bawk_mk_expect (P, T_RPAREN)) return NULL;
            P->mk->redirect = redirect;
            if (bawk_mk_is_field (n)) goto postfix;
            n->parenthesized = 1;
            return n;
        }
        case T_IDENT:
            if (bawk_mk_at_call (P)) {
                int redirect = P->mk->redirect;
                bawk_mk_advance (P);
                if (!bawk_mk_expect (P, T_LPAREN)) return NULL;
                P->mk->redirect = 0;
                if (bawk_mk_kind (P) != T_RPAREN)
                    do {
                        bawk_token *a = bawk_mk_tok (P);
                        bawk_tok after = a->kind == T_IDENT ? P->L->toks[P->L->pos + 1].kind : T_EOF;
                        if ((after == T_COMMA || after == T_RPAREN) && !bawk_mk_pseudo_field (a->sval)
                            && !bawk_mk_is_func (P, a->sval)) {
                            bawk_mk_advance (P);        /* a scalar or an array */
                            n = bawk_new (P, N_IDENT);
                            n->sval = bawk_strdup (a->sval);
                        } else if (!(n = bawk_mk_expr (P, 0)))
                            return NULL;
                        bawk_mk_append (P, &head, &tail, n);
                    } while (bawk_mk_accept (P, T_COMMA));
                if (!bawk_mk_expect (P, T_RPAREN)) return NULL;
                P->mk->redirect = redirect;
                n = bawk_new (P, N_USERCALL);
                n->sval = bawk_strdup (t->sval);
                n->A = head;
                bawk_mk_add_call (P, t, head);
                return n;
            }
        /* FALLTHROUGH */
        case T_DOLLAR:
            n = bawk_mk_lvalue (P);
postfix:
            if (n && (bawk_mk_kind (P) == T_INC || bawk_mk_kind (P) == T_DEC))
                return bawk_parse_incdec_node (P, n, bawk_mk_advance (P)->kind, 0);
            return n;
        default:
            return bawk_mk_syntax (P);
    }
}

static bawk_node *
bawk_mk_unary (bawk_parser *P, bawk_node *(*operand) (bawk_parser *))
{
    bawk_tok t = bawk_mk_kind (P);
    if (t != T_NOT && t != T_MINUS && t != T_PLUS) return operand (P);
    bawk_mk_advance (P);
    if (!bawk_mk_deeper (P)) return NULL;
    bawk_node *a = bawk_mk_unary (P, operand), *n = NULL;
    P->depth--;
    if (a) { n = bawk_new (P, N_UNARY); n->nval = (double) t; n->A = a; }
    return n;
}
static bawk_node *
bawk_mk_pow (bawk_parser *P)
{
    bawk_node *a = bawk_mk_atom (P);
    if (!a || a->kind == N_LIST || bawk_mk_kind (P) != T_POW) return a;
    size_t off = bawk_mk_advance (P)->off;
    bawk_node *b = bawk_mk_unary (P, bawk_mk_pow);
    return b ? bawk_mk_binary (P, BAWK_BINOP_POW, a, b, off) : NULL;
}
/* CMD | getline binds tighter than the arithmetic before it. */
static bawk_node *
bawk_mk_pipe (bawk_parser *P)
{
    bawk_node *a = bawk_mk_pow (P);
    while (a && a->kind != N_LIST && bawk_mk_kind (P) == T_PIPE && !P->mk->redirect) {
        bawk_mk_advance (P);
        if (!bawk_mk_expect (P, T_KW_GETLINE)) return NULL;
        a = bawk_mk_getline (P, a);
    }
    return a;
}
static bawk_node *
bawk_mk_mul (bawk_parser *P)
{
    bawk_node *a = bawk_mk_unary (P, bawk_mk_pipe), *b;
    bawk_tok t;
    while (a && a->kind != N_LIST && ((t = bawk_mk_kind (P)) == T_MUL || t == T_DIV || t == T_MOD)) {
        size_t off = bawk_mk_advance (P)->off;
        if (!(b = bawk_mk_unary (P, bawk_mk_pipe))) return NULL;
        a = bawk_mk_binary (P, bawk_binop_from_token (t), a, b, off);
    }
    return a;
}
static bawk_node *
bawk_mk_add (bawk_parser *P)
{
    bawk_node *a = bawk_mk_mul (P), *b;
    bawk_tok t;
    while (a && a->kind != N_LIST && ((t = bawk_mk_kind (P)) == T_PLUS || t == T_MINUS)) {
        size_t off = bawk_mk_advance (P)->off;
        if (!(b = bawk_mk_mul (P))) return NULL;
        a = bawk_mk_binary (P, bawk_binop_from_token (t), a, b, off);
    }
    return a;
}
static bawk_node *
bawk_mk_cat (bawk_parser *P)
{
    bawk_node *a = bawk_mk_add (P), *b;
    while (a && a->kind != N_LIST && bawk_tok_starts_primary (bawk_mk_kind (P))) {
        if (!(b = bawk_mk_add (P))) return NULL;
        a = bawk_mk_binary (P, BAWK_BINOP_CONCAT, a, b, 0);
    }
    return a;
}

/* How tightly the operators above concatenation bind, or 0. */
static int
bawk_mk_prec (bawk_tok t)
{
    switch (t) {
        case T_QMARK: return 1;
        case T_OR:    return 2;
        case T_AND:   return 3;
        case T_KW_IN: return 4;
        case T_TILDE: case T_NTILDE: return 5;
        case T_EQ: case T_NEQ: case T_LT: case T_LE: case T_GT: case T_GE: return 6;
        default:      return 0;
    }
}

/* An expression of operators that bind more tightly than MIN. All of them
   group to the left, comparisons too. An assignment may be the last operand
   of any of them: 1 && x = 2. */
static bawk_node *
bawk_mk_expr (bawk_parser *P, int min)
{
    if (!bawk_mk_deeper (P)) return NULL;
    bawk_node *n = bawk_mk_operators (P, min);
    P->depth--;
    return n;
}
static bawk_node *
bawk_mk_operators (bawk_parser *P, int min)
{
    P->mk->group_at = P->L->pos;
    bawk_node *a = bawk_mk_cat (P), *b, *n;
    bawk_tok t = bawk_mk_kind (P);
    int prec;
    if (!a || a->kind == N_LIST) return a;
    if (bawk_mk_is_lvalue (a) && t >= T_ASSIGN && t <= T_POWEQ) {
        size_t off = bawk_mk_advance (P)->off;
        if (!(b = bawk_mk_expr (P, 0))) return NULL;
        n = bawk_new (P, N_ASSIGN);
        n->src_off = off;
        n->nval = (double) t;
        n->A = a; n->B = b;
        return n;
    }
    while ((prec = bawk_mk_prec (t = bawk_mk_kind (P))) > min && !(t == T_GT && P->mk->redirect)) {
        /* In a print list >= is a redirection and a stray =. */
        if (t == T_GE && P->mk->redirect) return bawk_mk_syntax (P);
        size_t off = bawk_mk_advance (P)->off;
        if (t == T_KW_IN) {
            bawk_token *nm = bawk_mk_array_name (P);
            if (!nm) return NULL;
            n = bawk_new (P, N_INARRAY);
            n->sval = bawk_strdup (nm->sval);
            n->A = a;
        } else if (t == T_QMARK) {
            if (!(b = bawk_mk_expr (P, 0)) || !bawk_mk_expect (P, T_COLON)) return NULL;
            n = bawk_new (P, N_TERNARY);
            n->A = a; n->B = b;
            if (!(n->C = bawk_mk_expr (P, 0))) return NULL;
        } else {
            if (t == T_AND || t == T_OR) bawk_mk_newlines (P);
            size_t at = bawk_mk_tok (P)->off;
            if (!(b = bawk_mk_expr (P, prec))) return NULL;
            if (prec == 5) {
                n = bawk_new (P, N_REGEX_MATCH);
                n->A = a; n->B = bawk_mk_as_regex (P, b, at);
                n->nval = t == T_NTILDE;
            } else
                n = bawk_mk_binary (P, bawk_binop_from_token (t), a, b, off);
        }
        a = n;
    }
    return a;
}

/* ---- statements ---- */

/* A ';' or newline ends a statement; a '}' does too, but stays. */
static int
bawk_mk_end (bawk_parser *P)
{
    bawk_tok t = bawk_mk_kind (P);
    if (t == T_SEMI || t == T_NEWLINE) bawk_mk_advance (P);
    else if (t != T_RBRACE) { bawk_mk_syntax (P); return 0; }
    return 1;
}

/* The statements up to the '}' of a block whose '{' is the current token. */
static bawk_node *
bawk_mk_block (bawk_parser *P)
{
    if (!bawk_mk_expect (P, T_LBRACE)) return NULL;
    bawk_node *blk = bawk_new (P, N_BLOCK), *tail = NULL;
    while (!bawk_mk_accept (P, T_RBRACE)) {
        if (bawk_mk_kind (P) == T_EOF) return P->mk->stop ? NULL : bawk_mk_syntax (P);
        size_t off = bawk_mk_tok (P)->off;
        bawk_node *s = bawk_mk_stmt (P);
        if (!s) return NULL;
        bawk_mk_append (P, &blk->A, &tail, s);
        tail->src_off = off;
    }
    return blk;
}

static bawk_node *
bawk_mk_print (bawk_parser *P)
{
    bawk_token *t = bawk_mk_advance (P);
    bawk_node *n = bawk_new (P, t->kind == T_KW_PRINT ? N_PRINT : N_PRINTF), *tail = NULL, *a;
    struct bawk_mk *M = P->mk;
    bawk_tok k = bawk_mk_kind (P);
    if (k == T_LPAREN && P->L->toks[P->L->pos + 1].kind == T_RPAREN) {
        bawk_mk_advance (P);
        bawk_mk_advance (P);
    } else if (k != T_RBRACE && k != T_NEWLINE && k != T_SEMI && k != T_GT && k != T_APPEND && k != T_PIPE) {
        M->list_at = P->L->pos;
        M->redirect = 1;
        do {
            if (!(a = bawk_mk_expr (P, 0))) return NULL;
            M->list_at = -1;
            if (a->kind == N_LIST) {
                for (a = a->A; a; ) {
                    bawk_node *next = a->next;
                    a->next = NULL;
                    bawk_mk_append (P, &n->A, &tail, a);
                    a = next;
                }
                break;
            }
            bawk_mk_append (P, &n->A, &tail, a);
        } while (bawk_mk_accept (P, T_COMMA));
        M->redirect = 0;
        M->list_at = -1;
    }
    k = bawk_mk_kind (P);
    if (k == T_GT || k == T_APPEND || k == T_PIPE) {
        bawk_mk_advance (P);
        n->nval = k == T_GT ? 1 : k == T_APPEND ? 2 : 3;
        if (!(n->B = bawk_mk_expr (P, 0))) return NULL;
    }
    if (n->kind == N_PRINTF && !n->A)
        bawk_mk_error (P, t->off, "no arguments in call to printf");
    return bawk_mk_end (P) ? n : NULL;
}

static bawk_node *
bawk_mk_body (bawk_parser *P, int loop)
{
    bawk_mk_newlines (P);
    if (bawk_mk_kind (P) == T_RBRACE) return bawk_new (P, N_BLOCK);
    if (!bawk_mk_deeper (P)) return NULL;
    P->mk->loops += loop;
    bawk_node *n = bawk_mk_stmt (P);
    P->mk->loops -= loop;
    P->depth--;
    return n;
}
static bawk_node *
bawk_mk_condition (bawk_parser *P)
{
    bawk_node *n;
    return bawk_mk_expect (P, T_LPAREN) && (n = bawk_mk_expr (P, 0)) && bawk_mk_expect (P, T_RPAREN) ? n : NULL;
}

static bawk_node *
bawk_mk_for (bawk_parser *P)
{
    bawk_node *n;
    bawk_mk_advance (P);
    if (!bawk_mk_expect (P, T_LPAREN)) return NULL;
    bawk_token *t = bawk_mk_tok (P), *arr;
    if (t->kind == T_IDENT && P->L->toks[P->L->pos + 1].kind == T_KW_IN && !bawk_mk_pseudo_field (t->sval)) {
        bawk_mk_advance (P);
        if (bawk_mk_is_func (P, t->sval)) return bawk_mk_syntax (P);
        bawk_mk_use (P, t, BAWK_T_VAR);
        bawk_mk_advance (P);
        if (!(arr = bawk_mk_array_name (P)) || !bawk_mk_expect (P, T_RPAREN)) return NULL;
        n = bawk_new (P, N_FORIN);
        n->sval = bawk_strdup (t->sval);
        n->array_name = bawk_strdup (arr->sval);
        return (n->C = bawk_mk_body (P, 1)) ? n : NULL;
    }
    /* A newline may follow each semicolon, though not come before it. */
    n = bawk_new (P, N_FOR);
    if (t->kind != T_SEMI && !(n->A = bawk_mk_expr (P, 0))) return NULL;
    if (!bawk_mk_expect (P, T_SEMI)) return NULL;
    bawk_mk_newlines (P);
    if (bawk_mk_kind (P) != T_SEMI && !(n->B = bawk_mk_expr (P, 0))) return NULL;
    if (!bawk_mk_expect (P, T_SEMI)) return NULL;
    bawk_mk_newlines (P);
    if (bawk_mk_kind (P) != T_RPAREN && !(n->C = bawk_mk_expr (P, 0))) return NULL;
    if (!bawk_mk_expect (P, T_RPAREN)) return NULL;
    return (n->body = bawk_mk_body (P, 1)) ? n : NULL;
}

/* After a syntax error, skip the rest of the statement. Returns 0 at the end
   of the program. */
static int
bawk_mk_recover (bawk_parser *P)
{
    P->mk->redirect = 0;
    P->mk->list_at = -1;
    for (;;) {
        bawk_tok t = bawk_mk_kind (P);
        if (P->mk->stop || t == T_EOF) return !P->mk->stop;
        if (t == T_RBRACE) break;
        bawk_mk_advance (P);
        if (t == T_LBRACE) bawk_mk_newlines (P);
        if (t == T_SEMI || t == T_NEWLINE) break;
    }
    P->mk->parens = 0;
    return 1;
}

/* One statement with its terminator, or NULL after a syntax error. */
static bawk_node *
bawk_mk_statement (bawk_parser *P)
{
    bawk_token *t = bawk_mk_tok (P);
    bawk_node *n;
    switch (t->kind) {
        case T_LBRACE:
            if (!bawk_mk_deeper (P)) return NULL;
            n = bawk_mk_block (P);
            P->depth--;
            return n;
        case T_SEMI: case T_NEWLINE:
            bawk_mk_advance (P);
            return bawk_new (P, N_BLOCK);
        case T_KW_PRINT: case T_KW_PRINTF:
            return bawk_mk_print (P);
        case T_KW_IF:
            bawk_mk_advance (P);
            n = bawk_new (P, N_IF);
            if (!(n->A = bawk_mk_condition (P)) || !(n->B = bawk_mk_body (P, 0))) return NULL;
            bawk_mk_newlines (P);
            if (bawk_mk_accept (P, T_KW_ELSE) && !(n->C = bawk_mk_body (P, 0))) return NULL;
            return n;
        case T_KW_WHILE:
            bawk_mk_advance (P);
            n = bawk_new (P, N_WHILE);
            return (n->A = bawk_mk_condition (P)) && (n->B = bawk_mk_body (P, 1)) ? n : NULL;
        case T_KW_DO:
            bawk_mk_advance (P);
            n = bawk_new (P, N_WHILE);
            n->nval = 1;                        /* the body runs first */
            if (!(n->B = bawk_mk_body (P, 1))) return NULL;
            bawk_mk_newlines (P);
            for (;;) {
                /* What follows an error in the loop must again be its while. */
                bawk_tok k = bawk_mk_kind (P);
                if (bawk_mk_expect (P, T_KW_WHILE) && (n->A = bawk_mk_condition (P)) && bawk_mk_end (P)) return n;
                if (k == T_RBRACE || !bawk_mk_recover (P)) return NULL;
            }
        case T_KW_FOR:
            return bawk_mk_for (P);
        case T_KW_BREAK: case T_KW_CONTINUE:
            bawk_mk_advance (P);
            n = bawk_new (P, t->kind == T_KW_BREAK ? N_BREAK : N_CONTINUE);
            if (!bawk_mk_end (P)) return NULL;
            if (!P->mk->loops && !P->sem_errors)
                bawk_mk_error (P, t->off, "%s statement outside of loop", t->kind == T_KW_BREAK ? "break" : "continue");
            return n;
        case T_KW_NEXT: case T_KW_NEXTFILE:
            bawk_mk_advance (P);
            n = bawk_new (P, t->kind == T_KW_NEXT ? N_NEXT : N_NEXTFILE);
            if (!bawk_mk_end (P)) return NULL;
            if (P->in_func || P->rule_kind)
                bawk_mk_error (P, t->off, "improper use of %s", t->kind == T_KW_NEXT ? "next" : "nextfile");
            return n;
        case T_KW_EXIT: case T_KW_RETURN:
            bawk_mk_advance (P);
            n = bawk_new (P, t->kind == T_KW_EXIT ? N_EXIT : N_RETURN);
            if (t->kind == T_KW_RETURN && !P->in_func)
                bawk_mk_error (P, t->off, "return outside function body");
            if (bawk_mk_kind (P) != T_SEMI && bawk_mk_kind (P) != T_NEWLINE && bawk_mk_kind (P) != T_RBRACE
                && !(n->A = bawk_mk_expr (P, 0))) return NULL;
            break;
        case T_KW_DELETE: {
            bawk_mk_advance (P);
            bawk_token *nm = bawk_mk_array_name (P);
            if (!nm) return NULL;
            n = bawk_new (P, N_DELETE);
            n->sval = bawk_strdup (nm->sval);
            if (bawk_mk_accept (P, T_LBRACK)
                && (!(n->A = bawk_mk_subscript (P)) || !bawk_mk_expect (P, T_RBRACK))) return NULL;
            break;
        }
        default:
            if (!(n = bawk_mk_expr (P, 0))) return NULL;
    }
    return bawk_mk_end (P) ? n : NULL;
}

/* A statement. After a syntax error the rest of it is skipped and an empty
   one stands in for it, so that reading goes on; NULL only to give up. */
static bawk_node *
bawk_mk_stmt (bawk_parser *P)
{
    int depth = P->depth, loops = P->mk->loops;
    bawk_node *n = bawk_mk_statement (P);
    if (n) return n;
    P->depth = depth;
    P->mk->loops = loops;
    return bawk_mk_recover (P) ? bawk_new (P, N_BLOCK) : NULL;
}

/* function NAME (PARAMS) { ... } */
static bawk_node *
bawk_mk_function (bawk_parser *P)
{
    bawk_mk_advance (P);
    bawk_token *t = bawk_mk_tok (P);
    if (t->kind != T_IDENT || bawk_mk_pseudo_field (t->sval)) return bawk_mk_syntax (P);
    bawk_mk_advance (P);
    int at = bawk_mk_symbol (P, t->sval);
    bawk_mk_sym *f = &P->mk->syms[at];
    if (f->type != BAWK_T_NONE && f->type != BAWK_T_FUNC)
        bawk_mk_error (P, t->off, "illegal reference to %s %s", f->type == BAWK_T_ARRAY ? "array" : "variable", t->sval);
    else if (f->defined)
        bawk_mk_error (P, t->off, "redefinition of %s", t->sval);
    else
        f->type = BAWK_T_FUNC;
    int nodes = P->n_all;
    bawk_node *def = bawk_new (P, N_FUNCDEF), *tail = NULL;
    def->sval = bawk_strdup (t->sval);
    if (!bawk_mk_expect (P, T_LPAREN)) return NULL;
    int count = 0;
    if (bawk_mk_kind (P) != T_RPAREN)
        do {
            bawk_token *a = bawk_mk_tok (P);
            if (a->kind != T_IDENT || bawk_mk_pseudo_field (a->sval)) return bawk_mk_syntax (P);
            if (!strcmp (a->sval, t->sval)) {
                bawk_mk_error (P, a->off, "function parameter cannot be the function");
                return bawk_mk_syntax (P);
            }
            for (bawk_node *q = def->A; q; q = q->next)
                if (!strcmp (q->sval, a->sval)) {
                    bawk_mk_error (P, a->off, "%s is duplicated in argument list", a->sval);
                    break;
                }
            bawk_mk_advance (P);
            bawk_node *q = bawk_new (P, N_IDENT);
            q->sval = bawk_strdup (a->sval);
            if (tail) tail->next = q; else def->A = q;
            tail = q;
            count++;
        } while (bawk_mk_accept (P, T_COMMA));
    if (!bawk_mk_expect (P, T_RPAREN)) return NULL;
    bawk_mk_newlines (P);
    f = &P->mk->syms[at];
    f->params = def->A;
    f->n_params = count;
    f->defined = 1;
    /* A parameter has the type of the argument in the latest earlier call. */
    for (int i = P->mk->n_calls - 1; i >= 0; i--) {
        bawk_mk_call *k = &P->mk->calls[i];
        bawk_node *q = def->A;
        if (k->func != at) continue;
        for (int j = 0; j < k->n_args && q; j++, q = q->next)
            if (q->op == BAWK_T_NONE) q->op = k->args[j].type;
    }
    P->in_func = 1; P->fparams = def->A;
    def->B = bawk_mk_block (P);
    P->in_func = 0; P->fparams = NULL;
    if (!def->B) return NULL;
    bawk_localize (P, def, nodes);
    return def;
}

/* One function definition or rule, or NULL after a syntax error outside its
   action. */
static bawk_node *
bawk_mk_item (bawk_parser *P)
{
    bawk_token *t = bawk_mk_tok (P);
    P->rule_kind = t->kind == T_KW_BEGIN ? 1 : t->kind == T_KW_END ? 2 : 0;
    if (t->kind == T_KW_FUNCTION) return bawk_mk_function (P);
    bawk_node *r = bawk_new (P, N_RULE);
    r->src_off = t->off;
    r->nval = P->rule_kind;
    if (P->rule_kind)
        bawk_mk_advance (P);
    else if (t->kind != T_LBRACE) {
        if (!(r->A = bawk_mk_expr (P, 0))) return NULL;
        if (bawk_mk_accept (P, T_COMMA) && !(r->C = bawk_mk_expr (P, 0))) return NULL;
        if (bawk_mk_kind (P) != T_LBRACE) {     /* no action: print the record */
            if (!bawk_mk_accept (P, T_SEMI) && bawk_mk_kind (P) != T_NEWLINE) return bawk_mk_syntax (P);
            r->B = bawk_new (P, N_PRINT);
            return r;
        }
    }
    return (r->B = bawk_mk_block (P)) ? r : NULL;
}

static bawk_node *
bawk_mk_program (bawk_parser *P)
{
    struct bawk_mk M = { .list_at = -1, .admitted = 0 };
    bawk_node *prog = bawk_new (P, N_LIST), *tail = NULL;
    P->mk = &M;
    bawk_mk_kind (P);
    if (!M.extra) bawk_mk_newlines (P);
    while (!M.stop && bawk_mk_kind (P) != T_EOF) {
        /* After a bracket that closes nothing the rest of the line must be
           an item. */
        bawk_node *item = M.extra && bawk_mk_kind (P) == T_NEWLINE ? bawk_mk_syntax (P) : bawk_mk_item (P);
        M.extra = 0;
        if (item) bawk_mk_append (P, &prog->A, &tail, item);
        else {
            /* Skip to the next action, which is only checked. */
            P->rule_kind = P->in_func = M.redirect = M.loops = P->depth = 0;
            M.list_at = -1;
            P->fparams = NULL;
            while (!M.stop && bawk_mk_kind (P) != T_LBRACE && bawk_mk_kind (P) != T_EOF) bawk_mk_advance (P);
            M.extra = 0;
            if (bawk_mk_kind (P) == T_LBRACE) bawk_mk_block (P);
        }
        /* An item may be followed by one ';' on its last line. */
        if (P->L->pos && P->L->toks[P->L->pos - 1].kind == T_RBRACE) bawk_mk_accept (P, T_SEMI);
        bawk_mk_kind (P);
        if (!M.extra) bawk_mk_newlines (P);
    }
    if (!P->sem_errors) bawk_mk_resolve_calls (P);
    for (int i = 0; i < M.n_syms; i++) free (M.syms[i].name);
    for (int i = 0; i < M.n_calls; i++) free (M.calls[i].args);
    free (M.syms);
    free (M.calls);
    P->mk = NULL;
    return P->sem_errors ? NULL : prog;
}

static bawk_special_id
bawk_special_id_from_name (const char *s)
{
    if (!s) return BAWK_SPECIAL_NONE;
    if (!strcmp (s, "NR")) return BAWK_SPECIAL_NR;
    if (!strcmp (s, "FNR")) return BAWK_SPECIAL_FNR;
    if (!strcmp (s, "NF")) return BAWK_SPECIAL_NF;
    if (!strcmp (s, "FS")) return BAWK_SPECIAL_FS;
    if (!strcmp (s, "OFS")) return BAWK_SPECIAL_OFS;
    if (!strcmp (s, "SUBSEP")) return BAWK_SPECIAL_SUBSEP;
    if (!strcmp (s, "CONVFMT")) return BAWK_SPECIAL_CONVFMT;
    if (!strcmp (s, "OFMT")) return BAWK_SPECIAL_OFMT;
    if (!strcmp (s, "ORS")) return BAWK_SPECIAL_ORS;
    if (!strcmp (s, "FILENAME")) return BAWK_SPECIAL_FILENAME;
    if (!strcmp (s, "RSTART")) return BAWK_SPECIAL_RSTART;
    if (!strcmp (s, "RLENGTH")) return BAWK_SPECIAL_RLENGTH;
    return BAWK_SPECIAL_NONE;
}

static void
bawk_lower_node (bawk_node *n)
{
    if (!n) return;

    if (n->kind == N_IDENT)
        bawk_n_op (n) = bawk_special_id_from_name (n->sval);

    if (n->kind == N_GETLINE || n->kind == N_GETLINE_PIPE) {
        if (n->kind == N_GETLINE_PIPE)
            bawk_n_getline_source (n) = BAWK_GETLINE_PIPE;
        else if (n->A && bawk_n_getline_source (n) == BAWK_GETLINE_MAIN)
            bawk_n_getline_source (n) = BAWK_GETLINE_FILE;
        bawk_n_getline_target (n) = n->B ? BAWK_GETLINE_TARGET_LVALUE
                                    : n->sval ? BAWK_GETLINE_TARGET_SCALAR
                                    : BAWK_GETLINE_TARGET_RECORD;
    }

    if ((n->kind == N_INDEX || n->kind == N_DELETE || n->kind == N_INARRAY)
        && n->A && n->A->next)
        bawk_n_op (n) = 1;       /* subscript list uses SUBSEP join shape */

    bawk_lower_node (n->A);
    bawk_lower_node (n->B);
    bawk_lower_node (n->C);
    bawk_lower_node (n->body);
    bawk_lower_node (n->next);
}

static void
bawk_lower_program (bawk_parser *P, bawk_node *prog)
{
    (void) P;
    bawk_lower_node (prog);
}

/* ================================================================ */
/* Interpreter                                                       */
/* ================================================================ */

/* Values: number or string. We store strings for everything and lazy-
   convert. Simplification vs full POSIX, but adequate for most uses. */
/* Strings carry their length: NUL bytes are data (gawk, mawk), so records,
   fields and values keep them. s[len] is always a NUL terminator too. */
typedef struct {
    char  *s;
    size_t len;
    double n;
    short  have_n;
    short  lent;    /* a field whose text is in c->fld_text: never freed */
    /* POSIX "numeric string" marking. BAWK_STRNUM: the string came from
       input (a field, getline, -v or VAR=VALUE, split(), ARGV, ENVIRON)
       and compares as a number when it looks like one. BAWK_UNINIT: an
       unset variable, which is both "" and 0. 0: an ordinary string. */
    int    strnum;
} bawk_val;
enum { BAWK_STRNUM = 1, BAWK_UNINIT = 2, BAWK_MAWK_FIELD = 3 };

static void bawk_val_free (bawk_val *v) { free (v->s); v->s = NULL; v->len = 0; v->n = 0; v->have_n = 0; v->strnum = 0; }
/* A copy of the LEN bytes at S, NUL-terminated. */
static char *bawk_memdup (const char *s, size_t len)
{
    if (len == SIZE_MAX) { fatal_error ("awk: string too large"); abort (); }
    char *p = xmalloc (len + 1);
    if (len) memcpy (p, s, len);
    p[len] = 0;
    return p;
}
/* Multibyte text (G148). POSIX defines length, substr, index, match's
   RSTART/RLENGTH, printf's %c and %s width/precision, toupper/tolower and
   split with an empty separator in characters. In a locale with
   MB_CUR_MAX > 1 these helpers count characters with mbrtowc; an invalid
   or truncated byte counts as one character, as in gawk. In the C locale
   every byte is a character and nothing changes. */
static int bawk_mb (void) { return MB_CUR_MAX > 1; }

/* Byte length of the character at S (at most N bytes); always >= 1. */
static size_t bawk_mb_clen (const char *s, size_t n) {
    if (!n) return 0;
    if (!bawk_mb () || (unsigned char) *s < 0x80) return 1;
    mbstate_t st; memset (&st, 0, sizeof st);
    size_t k = mbrtowc (NULL, s, n, &st);
    return (k == (size_t) -1 || k == (size_t) -2 || k == 0) ? 1 : k;
}

/* How many of the N bytes at S come before the first one that is not ASCII. */
static size_t bawk_ascii_run (const char *s, size_t n) {
    size_t i = 0;
    for (uint64_t w; i + 8 <= n; i += 8) {
        memcpy (&w, s + i, 8);
        if (w & UINT64_C (0x8080808080808080)) break;
    }
    while (i < n && !(s[i] & 0x80)) i++;
    return i;
}

static size_t bawk_mb_count (const char *s, size_t n) {
    if (!bawk_mb ()) return n;
    size_t c = 0;
    for (size_t i = 0; i < n; ) {
        size_t run = bawk_ascii_run (s + i, n - i);
        c += run; i += run;
        if (i < n) { i += bawk_mb_clen (s + i, n - i); c++; }
    }
    return c;
}

/* Byte offset of character K (0-based) in S[0..N); N when K is past the end. */
static size_t bawk_mb_off (const char *s, size_t n, size_t k) {
    if (!bawk_mb ()) return k < n ? k : n;
    size_t i = 0;
    while (k && i < n) {
        size_t run = bawk_ascii_run (s + i, n - i < k ? n - i : k);
        i += run; k -= run;
        if (k && i < n) { i += bawk_mb_clen (s + i, n - i); k--; }
    }
    return i < n ? i : n;
}

/* toupper/tolower over characters; returns a malloc'd buffer and its length. */
static char *bawk_mb_case (const char *s, size_t n, int upper, size_t *outlen) {
    char *o = malloc (n * MB_LEN_MAX / 1 + 1);
    size_t op = 0;
    if (!o) { *outlen = 0; return NULL; }
    mbstate_t in, out; memset (&in, 0, sizeof in); memset (&out, 0, sizeof out);
    for (size_t i = 0; i < n; ) {
        wchar_t wc;
        size_t k = (unsigned char) s[i] < 0x80 ? 1 : mbrtowc (&wc, s + i, n - i, &in);
        if ((unsigned char) s[i] < 0x80) {
            o[op++] = (char) (upper ? toupper ((unsigned char) s[i]) : tolower ((unsigned char) s[i]));
            i++; continue;
        }
        if (k == (size_t) -1 || k == (size_t) -2 || k == 0) {
            memset (&in, 0, sizeof in);
            o[op++] = s[i++]; continue;
        }
        wint_t m = upper ? towupper ((wint_t) wc) : towlower ((wint_t) wc);
        size_t w = wcrtomb (o + op, (wchar_t) m, &out);
        if (w == (size_t) -1) { memcpy (o + op, s + i, k); w = k; memset (&out, 0, sizeof out); }
        op += w; i += k;
    }
    o[op] = '\0';
    *outlen = op;
    return o;
}

static void bawk_val_set_mem (bawk_val *v, const char *s, size_t len) {
    char *copy = bawk_memdup (s ? s : "", s ? len : 0);
    free (v->s);
    v->s = copy;
    v->len = s ? len : 0;
    v->have_n = 0;
    v->strnum = 0;
}
static void bawk_val_set_str (bawk_val *v, const char *s) {
    bawk_val_set_mem (v, s, s ? strlen (s) : 0);
}
static void bawk_val_set_num (bawk_val *v, double n) {
    free (v->s); v->s = NULL; v->len = 0;
    v->n = n; v->have_n = 1;
    v->strnum = 0;
}
/* A string from input data: a numeric string when it looks like a number. */
static void bawk_val_set_input_mem (bawk_val *v, const char *s, size_t len) {
    bawk_val_set_mem (v, s, len);
    v->strnum = BAWK_STRNUM;
}
static void bawk_val_set_input (bawk_val *v, const char *s) {
    bawk_val_set_input_mem (v, s, s ? strlen (s) : 0);
}
/* Read a stored scalar into a fresh value, keeping its strnum mark; an unset
   scalar reads as the uninitialized value. */
static void bawk_val_read (bawk_val *r, const bawk_val *v) {
    if (v->have_n) bawk_val_set_num (r, v->n);
    else if (v->s) { bawk_val_set_mem (r, v->s, v->len); r->strnum = v->strnum; }
    else { bawk_val_set_str (r, ""); r->strnum = BAWK_UNINIT; }
}

/* A string's numeric value as gawk reads input and string data: leading
   blanks, then the longest decimal number (sign, digits, fraction,
   exponent). Hexadecimal ("0x1A" is 0), and inf/nan without a sign, are
   not numbers; "+inf", "-inf", "+nan" and "-nan" (any case, alone or
   before blanks) are the special values, though not to mawk. *END is where the number
   ends, S when there is none. */
static double
bawk_strtod (const char *s, const char **end)
{
    const char *p = s;
    while (isspace ((unsigned char) *p)) p++;
    const char *q = p;
    if (*q == '+' || *q == '-') {
        q++;
        if (!bawk_lex_mawk && (!strncasecmp (q, "inf", 3) || !strncasecmp (q, "nan", 3))
            && (q[3] == '\0' || isspace ((unsigned char) q[3]))) {
            if (end) *end = q + 3;
            double v = tolower ((unsigned char) *q) == 'i' ? INFINITY : NAN;
            return *p == '-' ? -v : v;
        }
    }
    if (!(isdigit ((unsigned char) *q) || (*q == '.' && isdigit ((unsigned char) q[1])))) {
        if (end) *end = s;
        return 0;
    }
    if (q[0] == '0' && (q[1] == 'x' || q[1] == 'X')) {
        /* strtod would read hexadecimal: the number is the "0". */
        if (end) *end = q + 1;
        return *p == '-' ? -0.0 : 0.0;
    }
    char *e = NULL;
    double v = strtod (p, &e);
    if (end) *end = e;
    return v;
}

static double
bawk_val_to_num (bawk_val *v)
{
    if (v->have_n) return v->n;
    if (!v->s) return 0;
    return bawk_strtod (v->s, NULL);
}

/* Counter reads copy the scalar value so assignment preserves strings until
   the next numeric operation, just like other writable awk variables. */
static bawk_val
bawk_val_copy (const bawk_val *v)
{
    bawk_val r = {0};
    if (v->s) { bawk_val_set_mem (&r, v->s, v->len); r.strnum = v->strnum; }
    else if (v->have_n) bawk_val_set_num (&r, v->n);
    return r;
}

static void
bawk_counter_advance (bawk_val *v)
{
    double n = bawk_val_to_num (v);
    bawk_val_set_num (v, (bawk_lex_mawk ? n : trunc (n)) + 1);
}

/* mawk keeps a fraction. GNU awk exposes integer counter reads, while an assignment expression
   still returns its original RHS. Preserve an assigned string's spelling
   when its numeric value is already integral. No integer cast is needed. */
static bawk_val
bawk_counter_read (bawk_val *v)
{
    if (bawk_lex_mawk) return bawk_val_copy (v);
    double n = bawk_val_to_num (v), integral = trunc (n);
    if (n != integral) bawk_val_set_num (v, integral);
    return bawk_val_copy (v);
}

/* Active CONVFMT / OFMT formats. bawk_val_to_str takes no ctx, so the
   current CONVFMT is tracked here (reset to "%.6g" at each run start, and
   repointed whenever CONVFMT/OFMT is assigned). Integer-valued numbers are
   always rendered as integers and ignore both formats (POSIX). */
static const char *bawk_convfmt = "%.6g";
static const char *bawk_ofmt    = "%.6g";

/* Render a number with `fmt` (or as an integer when it has no fractional
   part). Used by bawk_val_to_str (CONVFMT) and by print (OFMT). */
static const char *
bawk_num_to_str (double n, const char *fmt, char *buf, size_t bufsz)
{
    if (isfinite (n) && n >= -0x1p63 && n < 0x1p63 && n == trunc (n)) {
        long long whole = (long long) n;
        unsigned long long rest = whole < 0 ? -(unsigned long long) whole : (unsigned long long) whole;
        char text[24], *p = text + sizeof text;
        *--p = '\0';
        do *--p = (char) ('0' + rest % 10); while (rest /= 10);
        if (whole < 0) *--p = '-';
        size_t len = (size_t) (text + sizeof text - p);
        if (len > bufsz) snprintf (buf, bufsz, "%s", p);
        else memcpy (buf, p, len);
        return buf;
    }
    /* Larger integral values keep every digit: always in gawk, from -2^63
       up to 2^64 in mawk. */
    if (isfinite (n) && n == trunc (n) && (!bawk_lex_mawk || (n >= -0x1p63 && n <= 0x1p64))) {
        if ((size_t) snprintf (buf, bufsz, "%.0f", n) < bufsz) return buf;
    }
    if (!isfinite (n) && (!bawk_lex_mawk || fmt == bawk_ofmt)) {
        snprintf (buf, bufsz, "%c%s", signbit (n) ? '-' : '+', isnan (n) ? "nan" : "inf");
        return buf;
    }
    if (!fmt) fmt = "%.6g";
    /* An integer conversion (CONVFMT = "%d", OFMT = "%x", ...) takes the
       value truncated toward zero, as in gawk: rebuild the format with a
       long long length modifier rather than hand snprintf a double. The
       format was checked by bawk_safe_numfmt (one conversion). */
    const char *pct = NULL, *conv = NULL;
    for (const char *p = fmt; *p; p++) {
        if (*p != '%') continue;
        if (p[1] == '%') { p++; continue; }
        const char *q = p + 1;
        while (*q && !strchr ("eEfgGdiouxXc", *q)) q++;
        if (*q) { pct = p; conv = q; }
        break;
    }
    if (conv && strchr ("diouxXc", *conv) && (!isfinite (n) || strlen (fmt) > 200)) {
        snprintf (buf, bufsz, "%g", n);
        return buf;
    }
    if (conv && strchr ("diouxXc", *conv)) {
        char f2[256];
        size_t k = 0;
        for (const char *p = fmt; p < conv && k + 4 < sizeof f2; p++)
            if (p <= pct || !strchr ("hlLjzt", *p))   /* drop the old length modifier */
                f2[k++] = *p;
        if (*conv != 'c') { f2[k++] = 'l'; f2[k++] = 'l'; }
        f2[k++] = *conv;
        size_t rest = strlen (conv + 1);
        if (k + rest >= sizeof f2) { snprintf (buf, bufsz, "%.6g", n); return buf; }
        memcpy (f2 + k, conv + 1, rest + 1);
        double t = trunc (n);
        if (t < -0x1p63) t = -0x1p63;
        if (t >= 0x1p63) t = 0x1p63 - 1024;
        long long iv = (long long) t;
        if (*conv == 'c') snprintf (buf, bufsz, f2, (int) (unsigned char) iv);
        else if (*conv == 'd' || *conv == 'i') snprintf (buf, bufsz, f2, iv);
        else snprintf (buf, bufsz, f2, (unsigned long long) iv);
        return buf;
    }
    snprintf (buf, bufsz, fmt, n);
    return buf;
}

/* Validate a script-supplied CONVFMT/OFMT before it is handed to snprintf()
   in bawk_num_to_str(). The only argument is a scalar double, so the format
   must hold at most one conversion and it must be numeric: reject the %n/%N
   write primitive and the %s pointer deref (mirrors bawk_format()'s
   conversion allow-list). Falls back to the default "%.6g". */
static const char *
bawk_safe_numfmt (const char *fmt)
{
    if (!fmt) return "%.6g";
    int nconv = 0;
    for (const char *p = fmt; *p; p++) {
        if (*p != '%') continue;
        p++;
        if (*p == '%') continue;                 /* literal %% */
        while (*p && strchr ("-+ #0", *p)) p++;
        while (isdigit ((unsigned char) *p)) p++;
        if (*p == '.') { p++; while (isdigit ((unsigned char) *p)) p++; }
        while (*p && strchr ("hlLjzt", *p)) p++;
        if (!*p || !strchr ("eEfgGdiouxXc", *p)) return "%.6g";
        if (++nconv > 1) return "%.6g";
    }
    return fmt;
}

static const char *
bawk_val_to_str (bawk_val *v, char *buf, size_t bufsz)
{
    if (v->s) return v->s;
    if (v->have_n)
        return bawk_num_to_str (v->n, bawk_convfmt, buf, bufsz);
    return "";
}

/* bawk_val_to_str with the string's length, NUL bytes included. */
static const char *
bawk_val_to_strl (bawk_val *v, char *buf, size_t bufsz, size_t *lenp)
{
    if (v->s) { *lenp = v->len; return v->s; }
    const char *s = bawk_val_to_str (v, buf, bufsz);
    *lenp = strlen (s);
    return s;
}

/* Byte comparison of two counted strings (strcmp order for NUL-free ones). */
static int
bawk_memcmp2 (const char *a, size_t al, const char *b, size_t bl)
{
    int r = memcmp (a, b, al < bl ? al : bl);
    if (r) return r;
    return al < bl ? -1 : al > bl;
}

/* Character codes and mawk substr indices take the low signed 32 bits.
   Outside the signed 64-bit range, mawk saturates before narrowing and
   gawk uses zero. Never cast an out-of-range double to an integer. */
static int
bawk_int32 (double n)
{
    if (isnan (n)) return 0;
    if (n >= 0x1p63) return bawk_lex_mawk ? -1 : 0;
    if (n < -0x1p63) return bawk_lex_mawk ? 1 : 0;
    uint32_t low = (uint32_t) (int64_t) n;
    return low <= INT32_MAX ? (int) low : (int) ((int64_t) low - 0x100000000LL);
}

static int
bawk_format_special (char *buf, size_t size, double value)
{
    return snprintf (buf, size, "%c%s", signbit (value) ? '-' : '+', isnan (value) ? "nan" : "inf");
}

static size_t
bawk_char_bytes (char *buf, unsigned int ch)
{
    mbstate_t st = {0};
    size_t len = wcrtomb (buf, (wchar_t) ch, &st);
    if (len != (size_t) -1) return len;
    /* In UTF-8 locales Debian gawk also accepts the original four- to
       six-byte encodings above U+10FFFF. Some C libraries stop there. */
    if (ch < 0x110000 || strcasecmp (nl_langinfo (CODESET), "UTF-8")) return 0;
    len = ch < 0x200000 ? 4 : ch < 0x4000000 ? 5 : 6;
    for (size_t i = len; i > 1; ch >>= 6)
        buf[--i] = (char) (0x80 | (ch & 0x3f));
    buf[0] = (char) ((0xffu << (8 - len)) | ch);
    return len;
}

/* Most conversions fit in the caller's scratch space. Preserve the whole
   conversion when its width or precision needs the growing sprintf buffer. */
static int
bawk_format_chunk (char *scratch, size_t size, char **large, const char *spec, ...)
{
    va_list args, copy;
    va_start (args, spec);
    va_copy (copy, args);
    int n = vsnprintf (scratch, size, spec, args);
    va_end (args);
    if (n >= 0 && (size_t) n >= size) {
        *large = xmalloc ((size_t) n + 1);
        vsnprintf (*large, (size_t) n + 1, spec, copy);
    }
    va_end (copy);
    return n;
}

typedef struct bawk_ctx bawk_ctx;
static void bawk_missing_format_arg (bawk_ctx *, FILE *, const char *, const char *, size_t);
static int bawk_str_looks_numeric (const bawk_val *);
static void bawk_improper_conversion (bawk_ctx *, FILE *, const char *, const char *, size_t, int);

/* Shared awk-style printf formatter. Walks `fmt`, consuming one entry from
   `args[]` per conversion. Returns malloc'd output (caller frees) or NULL
   on internal error / disallowed conversion. Rejects %n/%N (write-pointer
   primitive). A directive with an unknown conversion character is
   copied, except under mawk, which stops with its "improper conversion" run
   time error.
   FMT is FMTLEN bytes and the result is *OUTLEN bytes: either may hold NUL
   bytes (gawk), and %s copies its argument's NUL bytes. */
static char *
bawk_format (bawk_ctx *c, FILE *stream, const char *fmt, size_t fmtlen,
             bawk_val *args, int nargs, size_t *outlen, size_t initial_size)
{
    size_t cap = initial_size > 4096 ? initial_size : 4096; size_t op = 0;
    char *out = xmalloc (cap);
    if (!out) return NULL;
    int ai = 0, nconv = 0;
    const char *fend = fmt + fmtlen;
    *outlen = 0;
    for (const char *p = fmt; p < fend; p++) {
        if (op + 32 >= cap) {
            size_t nc = cap * 2;
            char *no = xrealloc (out, nc);
            if (!no) { free (out); return NULL; }
            out = no; cap = nc;
        }
        if (*p != '%') { out[op++] = *p; continue; }
        p++;
        if (*p == '%') { out[op++] = '%'; continue; }
        const char *start = p - 1;
        nconv++;

        char spec[64]; int sp = 0;
        int grouped = 0;
        spec[sp++] = '%';
        /* The ' (thousands grouping) flag is kept out of spec and put back
           below for the numeric conversions only: gawk and mawk hand it to
           the C library, which groups by the locale (C has no separator). */
        while (*p && strchr ("-+ #0'", *p) && sp < (int) sizeof spec - 1) {
            if (*p == '\'') { grouped = 1; p++; continue; }
            spec[sp++] = *p++;
        }
        if (*p == '*') {
            if (ai == nargs) goto missing_arg;
            bawk_val *w = &args[ai++];
            double dw = bawk_val_to_num (w);
            int width = isfinite (dw) ? (int) dw : 0;
            int n = snprintf (spec + sp, sizeof spec - (size_t) sp, "%d", width);
            if (n < 0 || sp + n >= (int) sizeof spec) { free (out); return NULL; }
            sp += n; p++;
        } else {
            while (isdigit ((unsigned char) *p) && sp < (int) sizeof spec - 1)
                spec[sp++] = *p++;
        }
        if (*p == '.') {
            spec[sp++] = *p++;
            if (*p == '*') {
                if (ai == nargs) goto missing_arg;
                bawk_val *pr = &args[ai++];
                int prec = (int) bawk_val_to_num (pr);
                if (prec < 0) prec = 0;
                int n = snprintf (spec + sp, sizeof spec - (size_t) sp, "%d", prec);
                if (n < 0 || sp + n >= (int) sizeof spec) { free (out); return NULL; }
                sp += n; p++;
            } else {
                while (isdigit ((unsigned char) *p) && sp < (int) sizeof spec - 1)
                    spec[sp++] = *p++;
            }
        }
        /* awk values are stored as strings or doubles, so C printf length
           modifiers do not add storage precision here. Accept the common C
           modifiers for script compatibility, but normalize them away before
           dispatching to snprintf with awk's scalar argument types. */
        int modifier = *p == 'h' || *p == 'l';
        if (modifier) {
            int c = *p++;
            if (*p == c) p++;
        } else if (!bawk_lex_mawk && *p && strchr ("Ljzt", *p) && p + 1 < fend) {
            p++;
        }
        if (!*p || !strchr (modifier && bawk_lex_mawk ? "dioxXu" : "dioxXucsfeEgG", *p)) {
            if (!bawk_lex_mawk) {               /* gawk copies it */
                for (const char *q = start; q <= p && q < fend && op + 1 < cap; q++) out[op++] = *q;
                continue;
            }
            if (ai == nargs) goto missing_arg;
            bawk_improper_conversion (c, stream, fmt, out, op, nconv);
            free (out);
            return NULL;
        }
        char conv = *p;
        /* Integer conversions: widen to long long so large awk numbers (stored
           as doubles) are not truncated by a 32-bit int (e.g. printf "%d" of
           2147483648). Insert the "ll" length modifier before the spec char. */
        /* The fill loops cap sp at sizeof spec - 1 and the precision '.'
           append is unbounded; the "ll" length modifier + conversion char +
           NUL write through index sp+3, so bail once 4 more bytes would not
           fit (sp+4 > sizeof spec, i.e. sp >= 61 for spec[64]). */
        if (sp + 4 > (int) sizeof spec) { free (out); return NULL; }
        if (strchr ("diouxX", conv)) { spec[sp++] = 'l'; spec[sp++] = 'l'; }
        spec[sp++] = conv; spec[sp] = '\0';
        if (grouped && strchr ("diufgG", conv) && sp + 2 <= (int) sizeof spec) {
            memmove (spec + 2, spec + 1, (size_t) sp);
            spec[1] = '\'';
            sp++;
        }
        if (ai == nargs) goto missing_arg;
        bawk_val *a = &args[ai++];
        char chunk[1024];
        char *big = NULL;
        int cn = 0;
        if (conv == 's') {
            /* Strings are not cut at sizeof chunk, and NUL bytes are kept:
               the precision and width count bytes, as in snprintf. */
            char b2[64]; size_t sl;
            const char *sv = bawk_val_to_strl (a, b2, sizeof b2, &sl);
            if (bawk_lex_mawk && !a->s && a->have_n && !isfinite (a->n)) {
                cn = bawk_format_special (chunk, sizeof chunk, a->n);
                goto formatted;
            }
            const char *q = spec + 1;
            int left = 0;
            long width = 0, prec = -1;
            for (; *q && strchr ("-+ #0", *q); q++) if (*q == '-') left = 1;
            for (; isdigit ((unsigned char) *q); q++) if (width < INT_MAX / 10) width = width * 10 + (*q - '0');
            if (*q == '.' && (!bawk_lex_mawk || isdigit ((unsigned char) q[1]))) {
                prec = 0;
                for (q++; isdigit ((unsigned char) *q); q++) if (prec < INT_MAX / 10) prec = prec * 10 + (*q - '0');
            }
            size_t take = (prec >= 0) ? bawk_mb_off (sv, sl, (size_t) prec) : sl;
            size_t tchars = bawk_mb_count (sv, take);
            size_t pad = (size_t) width > tchars ? (size_t) width - tchars : 0;
            if (take + pad > (size_t) INT_MAX) { free (out); return NULL; }
            big = xmalloc (take + pad + 1);
            if (left) { memcpy (big, sv, take); memset (big + take, ' ', pad); }
            else { memset (big, ' ', pad); memcpy (big + pad, sv, take); }
            cn = (int) (take + pad);
        } else if (strchr ("di", conv)) {
            double dv = trunc (bawk_val_to_num (a));
            if (!isfinite (dv)) {
                /* gawk and mawk print the special value, unpadded. */
                cn = bawk_format_special (chunk, sizeof chunk, dv);
            } else if (dv < -0x1p63 || dv >= 0x1p63) {
                /* Beyond a C long: gawk keeps every digit (flags and width
                   apply); mawk prints the digits up to 2^64 and %.6g past it. */
                char wspec[64]; int k = 0;
                for (const char *q = spec; *q && *q != '.' && *q != 'l' && k < 50; q++) wspec[k++] = *q;
                if (bawk_lex_mawk) cn = fabs (dv) <= 0x1p64 ? snprintf (chunk, sizeof chunk, "%.0f", dv)
                                                      : snprintf (chunk, sizeof chunk, "%.6g", dv);
                else {
                    memcpy (wspec + k, ".0f", 4);
                    cn = bawk_format_chunk (chunk, sizeof chunk, &big, wspec, dv);
                }
            } else
                cn = bawk_format_chunk (chunk, sizeof chunk, &big, spec, (long long) dv);
        } else if (strchr ("oxXu", conv)) {
            double dv = bawk_val_to_num (a);
            if (bawk_lex_mawk && conv == 'u' && dv == 0x1p64)
                cn = snprintf (chunk, sizeof chunk, "%.0f", dv);
            else if (!isfinite (dv))
                cn = bawk_format_special (chunk, sizeof chunk, dv);
            else {
                double magnitude = fabs (dv);
                unsigned long long u = magnitude >= 0x1p64 ? ULLONG_MAX : (unsigned long long) magnitude;
                cn = bawk_format_chunk (chunk, sizeof chunk, &big, spec, dv < 0 ? 0ULL - u : u);
            }
        } else if (conv == 'c') {
            /* POSIX: a numeric argument is a character code; a string
               argument contributes its first character. awk stores
               pure numbers with s==NULL and strings with s!=NULL; an input
               field that looks like a number is one, and so is any such
               string in mawk's sprintf, though not in its printf. */
            int text = a->s && !(((bawk_lex_mawk && !stream) || a->strnum == BAWK_STRNUM || a->strnum == BAWK_MAWK_FIELD)
                                 && bawk_str_looks_numeric (a));
            int ch;
            if (text)
                ch = (unsigned char) a->s[0];
            else {
                double dv = bawk_val_to_num (a);
                if (bawk_lex_mawk && !isfinite (dv)) {
                    cn = bawk_format_special (chunk, sizeof chunk, dv);
                    goto formatted;
                }
                ch = bawk_int32 (dv);
            }
            char mbc[MB_LEN_MAX < 6 ? 6 : MB_LEN_MAX]; size_t mbl = 0;
            if (bawk_mb ()) {
                /* A string contributes its first character. A number is a
                   character code in the active locale, or one byte if the
                   conversion fails. */
                if (text) {
                    char b3[64]; size_t al;
                    const char *av = bawk_val_to_strl (a, b3, sizeof b3, &al);
                    mbl = bawk_mb_clen (av, al);
                    if (mbl > 1) memcpy (mbc, av, mbl);
                } else if (ch >= 128)
                    mbl = bawk_char_bytes (mbc, (unsigned int) ch);
            }
            if (mbl > 1) {
                const char *q = spec + 1; int left = 0; long width = 0;
                for (; *q && strchr ("-+ #0", *q); q++) if (*q == '-') left = 1;
                for (; isdigit ((unsigned char) *q); q++) {
                    if (width > (INT_MAX - 10) / 10) { free (out); return NULL; }
                    width = width * 10 + (*q - '0');
                }
                size_t used = text ? 1 : mbl;
                size_t pad = (size_t) width > used ? (size_t) width - used : 0;
                char *dst = chunk;
                if (mbl + pad > sizeof chunk) dst = big = xmalloc (mbl + pad);
                if (left) { memcpy (dst, mbc, mbl); memset (dst + mbl, ' ', pad); }
                else { memset (dst, ' ', pad); memcpy (dst + pad, mbc, mbl); }
                cn = (int) (mbl + pad);
            } else
                cn = bawk_format_chunk (chunk, sizeof chunk, &big, spec, ch);
        } else {
            double fv = bawk_val_to_num (a);
            if (bawk_lex_mawk && !isfinite (fv)) {
                cn = bawk_format_special (chunk, sizeof chunk, fv);
                goto formatted;
            }
            /* GNU awk gives positive special values a sign as well. */
            if (((isinf (fv) && fv > 0) || (!bawk_lex_mawk && isnan (fv) && !signbit (fv))) && sp + 2 <= (int) sizeof spec) {
                memmove (spec + 2, spec + 1, (size_t) sp);
                spec[1] = '+';
            }
            cn = bawk_format_chunk (chunk, sizeof chunk, &big, spec, fv);
        }
    formatted:
        /* %c of NUL (or of an empty string) writes a NUL byte, as in gawk:
           take the snprintf count, not strlen. */
        if (cn < 0) { free (big); free (out); return NULL; }
        const char *src = big ? big : chunk;
        size_t cl = (size_t) cn;
        if (op + cl + 1 > cap) {
            size_t nc = cap;
            while (op + cl + 1 > nc) nc *= 2;
            char *no = xrealloc (out, nc);
            if (!no) { free (out); free (big); return NULL; }
            out = no; cap = nc;
        }
        memcpy (out + op, src, cl); op += cl;
        free (big);
    }
    out[op] = '\0';
    *outlen = op;
    return out;

missing_arg:
    bawk_missing_format_arg (c, stream, fmt, out, op);
    free (out);
    return NULL;
}

/* ---- arrays ---- */

/* An element is found by the hash of its key. A for (k in a) loop visits the
   elements in creation order in the gawk dialect. mawk's order follows from
   the tables it keeps, and scripts that print an array show it, so the mawk
   dialect keeps the same ones:
     - an element made with a whole number as its subscript sits in a table
       indexed by that number, one made with a string in a table indexed by
       the FNV-1a hash of the string, and it is added to the other table when
       it is looked up that way;
     - a new or found element moves to the front of its list, and both tables
       double once their lists hold more than 12 elements on average;
     - a[1], a[2], ... as split makes them are a plain vector until some
       other subscript is used;
     - a loop adds every element to the string table and walks that. */
#define BAWK_ARRAY_BUCKETS 64u
#define BAWK_ARRAY_LOAD    12u

typedef struct bawk_elem {
    struct bawk_elem *next_str, *next_int;      /* lists in the two tables */
    struct bawk_elem *prev, *next;              /* creation order */
    char    *key;           /* NULL until needed for an element made by number */
    size_t   klen;          /* subscripts may contain NUL bytes */
    unsigned hash;
    long     num;
    char     in_str, in_int;
    bawk_val val;
} bawk_elem;

typedef struct {
    bawk_elem **by_str, **by_int;
    bawk_elem **vec;        /* elements 1..n while the array is a vector */
    size_t      cap_vec;
    unsigned    mask;
    int         has_str;    /* every element is in the string table */
    size_t      n;
    bawk_elem  *first, *last;
} bawk_array;

static unsigned
bawk_array_hash (const char *key, size_t len)
{
    unsigned h = 2166136261u;
    for (size_t i = 0; i < len; i++) h = (h ^ (unsigned char) key[i]) * 16777619u;
    return h;
}
static void
bawk_array_tables (bawk_array *a, size_t n)
{
    size_t size = BAWK_ARRAY_BUCKETS;
    while (n > size * BAWK_ARRAY_LOAD) size *= 2;
    a->mask = (unsigned) size - 1;
    a->by_str = bawk_calloc (size, sizeof *a->by_str);
    a->by_int = bawk_calloc (size, sizeof *a->by_int);
}
static void
bawk_array_link_str (bawk_array *a, bawk_elem *e)
{
    char text[32];
    if (!e->key) {
        int n = snprintf (text, sizeof text, "%ld", e->num);
        e->klen = (size_t) n;
        e->key = bawk_memdup (text, e->klen);
    }
    e->hash = bawk_array_hash (e->key, e->klen);
    bawk_elem **list = &a->by_str[e->hash & a->mask];
    e->next_str = *list;
    *list = e;
    e->in_str = 1;
}
static void
bawk_array_link_int (bawk_array *a, bawk_elem *e, long num)
{
    bawk_elem **list = &a->by_int[(unsigned long) num & a->mask];
    e->num = num;
    e->next_int = *list;
    *list = e;
    e->in_int = 1;
}
/* Turn a vector into tables. */
static void
bawk_array_hashed (bawk_array *a)
{
    if (a->by_str) return;
    bawk_array_tables (a, a->n);
    for (size_t i = 0; a->vec && i < a->n; i++) bawk_array_link_int (a, a->vec[i], a->vec[i]->num);
    free (a->vec);
    a->vec = NULL;
    a->cap_vec = 0;
}
/* Make sure the string table holds every element. */
static void
bawk_array_stringed (bawk_array *a)
{
    bawk_array_hashed (a);
    if (a->has_str) return;
    for (size_t i = 0; i <= a->mask; i++)
        for (bawk_elem *e = a->by_int[i]; e; e = e->next_int)
            if (!e->in_str) bawk_array_link_str (a, e);
    a->has_str = 1;
}
/* Double the tables. Each list splits in two that keep its order. */
static void
bawk_array_double (bawk_array *a)
{
    size_t old = (size_t) a->mask + 1;
    a->by_str = xrealloc (a->by_str, 2 * old * sizeof *a->by_str);
    a->by_int = xrealloc (a->by_int, 2 * old * sizeof *a->by_int);
    a->mask = (unsigned) (2 * old - 1);
    for (size_t i = 0; i < old; i++) {
        bawk_elem *e = a->by_str[i], **low = &a->by_str[i], **high = &a->by_str[i + old];
        for (; e; e = e->next_str)
            if (e->hash & old) { *high = e; high = &e->next_str; } else { *low = e; low = &e->next_str; }
        *low = *high = NULL;
        e = a->by_int[i]; low = &a->by_int[i]; high = &a->by_int[i + old];
        for (; e; e = e->next_int)
            if ((unsigned long) e->num & old) { *high = e; high = &e->next_int; } else { *low = e; low = &e->next_int; }
        *low = *high = NULL;
    }
}
/* Add a new element, which is in no table yet. */
static bawk_elem *
bawk_array_add (bawk_array *a)
{
    bawk_elem *e = bawk_calloc (1, sizeof *e);
    e->prev = a->last;
    if (a->last) a->last->next = e; else a->first = e;
    a->last = e;
    a->n++;
    return e;
}
static bawk_elem *
bawk_array_find (bawk_array *a, const char *key, size_t klen, int create)
{
    if (!a->n && !create) return NULL;
    bawk_array_stringed (a);
    unsigned h = bawk_array_hash (key, klen);
    bawk_elem **list = &a->by_str[h & a->mask], *e;
    for (bawk_elem **at = list; (e = *at); at = &e->next_str)
        if (e->hash == h && e->klen == klen && !memcmp (e->key, key, klen)) {
            *at = e->next_str;
            e->next_str = *list;
            *list = e;
            return e;
        }
    if (!create) return NULL;
    e = bawk_array_add (a);
    e->key = bawk_memdup (key, klen);
    e->klen = klen;
    bawk_array_link_str (a, e);
    if (a->n > ((size_t) a->mask + 1) * BAWK_ARRAY_LOAD) bawk_array_double (a);
    return e;
}
/* The same for a whole number as the mawk dialect keeps it. */
static bawk_elem *
bawk_array_find_int (bawk_array *a, long num, int create)
{
    bawk_elem *e;
    if (!a->n && !create) return NULL;
    if (!a->by_str && (a->vec || num == 1)) {
        if (num >= 1 && (unsigned long) num <= a->n) return a->vec[num - 1];
        if (create && num > 0 && (unsigned long) num == a->n + 1) {
            if (a->n == a->cap_vec) {
                a->cap_vec = a->cap_vec ? a->cap_vec * 2 : 8;
                a->vec = xrealloc (a->vec, a->cap_vec * sizeof *a->vec);
            }
            e = bawk_array_add (a);
            e->num = num;
            return a->vec[num - 1] = e;
        }
    }
    bawk_array_hashed (a);
    bawk_elem **list = &a->by_int[(unsigned long) num & a->mask];
    for (bawk_elem **at = list; (e = *at); at = &e->next_int)
        if (e->num == num) {
            *at = e->next_int;
            e->next_int = *list;
            *list = e;
            return e;
        }
    if (a->has_str) {
        char key[32];
        int n = snprintf (key, sizeof key, "%ld", num);
        if ((e = bawk_array_find (a, key, (size_t) n, create))) bawk_array_link_int (a, e, num);
        return e;
    }
    if (!create) return NULL;
    e = bawk_array_add (a);
    bawk_array_link_int (a, e, num);
    if (a->n > ((size_t) a->mask + 1) * BAWK_ARRAY_LOAD) bawk_array_double (a);
    return e;
}
static size_t bawk_array_removals;  /* tells a held element that it may be gone */
static void
bawk_array_free (bawk_array *a)
{
    bawk_array_removals++;
    for (bawk_elem *e = a->first, *next; e; e = next) {
        next = e->next;
        free (e->key);
        bawk_val_free (&e->val);
        free (e);
    }
    free (a->by_str);
    free (a->by_int);
    free (a->vec);
    memset (a, 0, sizeof *a);
}
static void
bawk_array_remove (bawk_array *a, bawk_elem *e)
{
    if (a->n == 1) { bawk_array_free (a); return; }     /* an empty array starts afresh */
    bawk_array_removals++;
    if (a->vec && e->num == (long) a->n)
        a->vec[a->n - 1] = NULL;
    else
        bawk_array_hashed (a);
    if (e->in_str) {
        bawk_elem **at = &a->by_str[e->hash & a->mask];
        while (*at != e) at = &(*at)->next_str;
        *at = e->next_str;
    }
    if (e->in_int) {
        bawk_elem **at = &a->by_int[(unsigned long) e->num & a->mask];
        while (*at != e) at = &(*at)->next_int;
        *at = e->next_int;
    }
    if (e->prev) e->prev->next = e->next; else a->first = e->next;
    if (e->next) e->next->prev = e->prev; else a->last = e->prev;
    a->n--;
    free (e->key);
    bawk_val_free (&e->val);
    free (e);
}

/* Variable store. */
typedef struct bawk_var {
    char      *name;
    bawk_val   val;
    int        is_array;
    bawk_array arr;
    /* A function parameter bound to the caller's array (or to an untyped
       variable that may become one): array operations act on *ref. */
    struct bawk_var *ref;
    struct bawk_var *next;
} bawk_var;

struct bawk_ctx {
    bawk_var *head;
    unsigned long scope, last_scope;    /* a call with parameters is a scope: names mean other variables */
    /* Keep the rendered bytes of every field (including $0) as well as
       its type: assigning the string "0" differs from reading a zero. */
    bawk_val *fld;
    int       mawk;
    int       nf;
    bawk_val  nf_val;       /* what the program assigned to NF, */
    int       nf_assigned;  /* until the number of fields changes */
    int       fld_due;      /* $0 is split only up to field nf: bawk_fields */
    size_t    fld_off;      /* where in $0 the next field begins */
    char     *fld_text;     /* a copy of $0 in which each field ends with a NUL */
    size_t    fld_text_cap;
    struct bawk_var *rs;    /* the variable RS in scope rs_scope */
    unsigned long rs_scope;
    int       fld_cap;
    bawk_val  NR;
    bawk_val  FNR;          /* writable per-file counter; reset at input open */
    char     *FS;
    char     *OFS;
    char     *ORS;
    char     *SUBSEP;       /* multi-dim array key separator (default \034) */
    /* Byte lengths of FS, OFS, ORS and SUBSEP: a separator may be or hold a
       NUL byte (FS = "\0", -F '\0', ORS = sprintf("%c", 0)), as in gawk. */
    size_t    FSlen, OFSlen, ORSlen, SUBSEPlen;
    char     *CONVFMT;      /* number->string format for non-output contexts */
    char     *OFMT;         /* number->string format for print */
    char     *FILENAME;
    long      RSTART;
    long      RLENGTH;
    int       para_newline; /* newline is an extra field separator for this record */
    /* control-flow flags set by statements */
    int       brk_flag;
    int       cont_flag;
    int       next_flag;
    int       nextfile_flag;      /* set by N_NEXTFILE; cleared by outer file walker */
    int       exit_flag;
    int       exit_code;
    int       fatal_flag;         /* fatal runtime error: skip END rules too */
    int       eval_depth;
    int       max_stack;
    char     *stack_base;       /* where awk started, and how far it may go */
    size_t    stack_room;
    /* User-function support. */
    int       return_flag;        /* set by N_RETURN; consumed by N_USERCALL */
    bawk_val  return_val;
    /* User-function table. Linked list keyed by name. */
    struct bawk_func *funcs;
    /* Output: usually stdout. */
    FILE     *out;
    int       interactive, posix_space;
    int       out_unbuffered;     /* stdbuf -o0: flush each print to stdout */
    double    random_seed;
    size_t    sprintf_size;
    int       out_tty;            /* stdout is a terminal: flush before tty reads */
    /* Main input, shared by the rules' record loop and plain `getline
       [VAR]`: the file operands in turn, applying VAR=VALUE operands as
       the walk reaches them, or standard input when no operand names a
       file (POSIX awk OPERANDS). */
    bawk_var *argc_var, *argv_var;
    long      in_next;            /* next ARGV subscript to examine */
    int       in_started;         /* saw a filename or used implicit stdin */
    FILE     *in_fp;              /* current input file; NULL between files */
    int       in_is_stdin;
    int       in_done;            /* the operands are used up */
    int       read_errno;         /* last record read failed with this errno; 0 is EOF */
    /* Source offset of the statement running, for gawk's "LOC: fatal:"
       prefix; cur_off_set once any rule or statement has run. */
    size_t    cur_off;
    int       cur_off_set;
    /* Stage B: open output streams for `print > FILE`, `print >> FILE`,
       `print | "cmd"` and input streams for `"cmd" | getline`.
       Linear lookup; closed in bawk_free_all. For pipe-style streams
       (op 3/4) `pid` is the child /bin/sh fork that bawk_pclose_guarded
       reaps with an EINTR-safe waitpid; for fopen-style streams (op
       1/2/5) `pid` is -1. */
    struct bawk_stream {
        char *key;        /* filename or command string */
        int   op;         /* 1=trunc, 2=append, 3=pipe-out, 4=pipe-in */
        FILE *fp;
        int status_fd;
        int write_errno;
        pid_t pid;        /* child pid for op 3/4; -1 otherwise; -2 for a
                             shared standard stream (/dev/stdout, /dev/stderr)
                             that close() flushes but never fcloses */
        size_t used;      /* when output last went there, by stream_clock */
    } *streams;
    size_t stream_clock;
    size_t n_streams, cap_streams;
};

/* Output printed so far comes before an error message, except where mawk
   writes to a file or pipe: there it stays buffered until the end. */
static void
bawk_flush_for_error (const bawk_ctx *c)
{
    if (c->mawk && !c->out_tty) return;
    if (c->out) fflush (c->out);
    fflush (stdout);
}

/* The second line of every mawk run time error. */
static void
bawk_mawk_where (bawk_ctx *c)
{
    fprintf (stderr, "\tFILENAME=\"%s\" FNR=%.0f NR=%.0f\n", c->FILENAME ? c->FILENAME : "",
             bawk_val_to_num (&c->FNR), bawk_val_to_num (&c->NR));
}

/* mawk stops at a conversion character it does not know (number N). */
static void
bawk_improper_conversion (bawk_ctx *c, FILE *stream, const char *fmt, const char *prefix,
                          size_t len, int n)
{
    if (stream) { fwrite (prefix, 1, len, stream); if (c->out_tty) fflush (stream); }
    builtin_error ("run time error: improper conversion(number %d) in %s(\"%s\")",
                   n, stream ? "printf" : "sprintf", fmt);
    bawk_mawk_where (c);
    c->exit_flag = c->fatal_flag = 1;
    c->exit_code = 2;
}

static void
bawk_missing_format_arg (bawk_ctx *c, FILE *stream, const char *fmt, const char *prefix, size_t len)
{
    if (!fmt) {
        char loc[512];
        bawk_srcloc (c->cur_off, loc, sizeof loc);
        builtin_error ("%s: fatal: %s: no arguments", loc, stream ? "printf" : "sprintf");
    } else if (c->mawk) {
        if (stream) { fwrite (prefix, 1, len, stream); if (c->out_tty) fflush (stream); }
        builtin_error ("run time error: not enough arguments passed to %s(\"%s\")",
                       stream ? "printf" : "sprintf", fmt);
        bawk_mawk_where (c);
    } else {
        char loc[512];
        bawk_srcloc (c->cur_off, loc, sizeof loc);
        builtin_error ("%s: fatal: not enough arguments to satisfy format string", loc);
    }
    c->exit_flag = c->fatal_flag = 1;
    c->exit_code = 2;
}

typedef struct bawk_func {
    char *name;
    char **params;        /* parameter names; NULL-terminated */
    int   n_params;
    bawk_node *body;
    struct bawk_func *next;
} bawk_func;

static bawk_elem *bawk_eval_element (bawk_ctx *c, bawk_var *v, bawk_node *head, int create);

static bawk_var *
bawk_lookup_or_create (bawk_ctx *c, const char *name)
{
    for (bawk_var *v = c->head; v; v = v->next)
        if (!strcmp (v->name, name)) return v;
    bawk_var *v = bawk_calloc (1, sizeof *v);
    v->name = bawk_strdup (name);
    v->next = c->head;
    c->head = v;
    return v;
}

/* The variable that node N names. */
static inline bawk_var *
bawk_node_var (bawk_ctx *c, bawk_node *n)
{
    if (!n->var || n->var_scope != c->scope) {
        n->var = bawk_lookup_or_create (c, n->sval);
        n->var_scope = c->scope;
    }
    return n->var;
}

/* The variable an array operation on V acts on. */
static bawk_var *
bawk_as_array (bawk_var *v)
{
    while (v->ref) v = v->ref;
    return v;
}

static bawk_var *
bawk_lookup_array (bawk_ctx *c, const char *name)
{
    return bawk_as_array (bawk_lookup_or_create (c, name));
}

/* NAME used as a scalar. A parameter bound to an untyped caller variable is
   a local scalar from here on (awk passes scalars by value). */
static bawk_var *
bawk_node_scalar (bawk_ctx *c, bawk_node *n)
{
    bawk_var *v = bawk_node_var (c, n);
    if (v->ref) {
        bawk_var *t = v->ref;
        while (t->ref) t = t->ref;
        if (!t->is_array) v->ref = NULL;
    }
    return v;
}

static bawk_val *
bawk_array_slot (bawk_var *v, const char *key, size_t klen, int create)
{
    v->is_array = 1;
    bawk_elem *e = bawk_array_find (&v->arr, key, klen, create);
    return e ? &e->val : NULL;
}
static bawk_val *
bawk_array_slot_int (bawk_ctx *c, bawk_var *v, long num, int create)
{
    char key[32];
    if (!c->mawk)
        return bawk_array_slot (v, key, (size_t) snprintf (key, sizeof key, "%ld", num), create);
    v->is_array = 1;
    bawk_elem *e = bawk_array_find_int (&v->arr, num, create);
    return e ? &e->val : NULL;
}

/* Ensure c->fld[] has space for index n. Returns 0 on success, -1 on OOM. */
static int
bawk_fld_grow (bawk_ctx *c, int n)
{
    if (n < c->fld_cap) return 0;
    int nc = c->fld_cap ? c->fld_cap : 16;
    while (n >= nc) {
        if (nc > INT_MAX / 2) return -1;
        nc *= 2;
    }
    bawk_val *nf = xrealloc (c->fld, (size_t) nc * sizeof *nf);
    if (!nf) return -1;
    c->fld = nf;
    memset (nf + c->fld_cap, 0, (size_t) (nc - c->fld_cap) * sizeof *nf);
    c->fld_cap = nc;
    return 0;
}

/* Record input and split pieces use mawk's field conversion rules. */
static void
bawk_val_set_field (bawk_ctx *c, bawk_val *v, const char *s, size_t len)
{
    bawk_val_set_mem (v, s, len);
    v->strnum = c->mawk ? BAWK_MAWK_FIELD : BAWK_STRNUM;
}

/* Empty the field at V, whose text may be lent. */
static inline void
bawk_fld_drop (bawk_val *v)
{
    if (!v->lent) free (v->s);
    *v = (bawk_val) {0};
}

/* Store a copy of the LEN bytes at S as field N (already allocated by
   bawk_fld_grow). S may be the text of the field itself. */
static void
bawk_fld_set (bawk_ctx *c, int n, const char *s, size_t len)
{
    bawk_val *v = &c->fld[n];
    if (v->lent) { v->s = NULL; v->lent = 0; }
    bawk_val_set_field (c, v, s, len);
}

/* Field N is the LEN bytes at offset OFF of the record. A separator or the
   end follows them there, and the copy in c->fld_text has a NUL for it. */
static inline void
bawk_fld_lend (bawk_ctx *c, int n, size_t off, size_t len)
{
    bawk_val *v = &c->fld[n];
    if (!v->lent) free (v->s);
    v->s = c->fld_text + off;
    v->s[len] = '\0';
    v->len = len;
    v->n = 0;
    v->have_n = 0;
    v->lent = 1;
    v->strnum = c->mawk ? BAWK_MAWK_FIELD : BAWK_STRNUM;
}

/* Only a nonempty regex match separates fields or records. Advance the
   search past an empty match, leaving the caller's field start intact. */
static int
bawk_find_separator (const bawk_regex *re, const char *s, size_t len, size_t off,
                     regmatch_t *m)
{
    while (off < len && bawk_regexec (re, s, len, off, m) == 0) {
        if (m->rm_eo > m->rm_so) return 1;
        off = (size_t) m->rm_so;
        if (off == len) break;
        off += bawk_mb_clen (s + off, len - off);
    }
    return 0;
}

/* The compiled form of a pattern that is known only at run time (a string, FS,
   RS). The last few are kept, as most programs use the same ones for every
   record; the caller does not free it, and may hold it while others are asked
   for. NULL after a compile error, which stops the program. */
static struct { bawk_regex re; char *pat; size_t len; unsigned long used; } bawk_regexes[16];

static void
bawk_regexes_free (void)
{
    for (size_t i = 0; i < sizeof bawk_regexes / sizeof *bawk_regexes; i++)
        if (bawk_regexes[i].pat) {
            bawk_regfree (&bawk_regexes[i].re);
            free (bawk_regexes[i].pat);
            bawk_regexes[i].pat = NULL;
            bawk_regexes[i].used = 0;
        }
}

static bawk_regex *
bawk_runtime_regex (bawk_ctx *c, const char *pat, size_t len)
{
    static unsigned long uses;
    size_t old = 0;
    for (size_t i = 0; i < sizeof bawk_regexes / sizeof *bawk_regexes; i++) {
        if (bawk_regexes[i].pat && bawk_regexes[i].len == len && !memcmp (bawk_regexes[i].pat, pat, len)) {
            bawk_regexes[i].used = ++uses;
            return &bawk_regexes[i].re;
        }
        if (bawk_regexes[i].used < bawk_regexes[old].used) old = i;
    }
    bawk_regex re;
    const char *error = bawk_regcomp (&re, pat, len);
    if (!error) {
        if (bawk_regexes[old].pat) {
            bawk_regfree (&bawk_regexes[old].re);
            free (bawk_regexes[old].pat);
        }
        bawk_regexes[old].re = re;
        bawk_regexes[old].pat = bawk_strndup_mem (pat, len);
        bawk_regexes[old].len = len;
        bawk_regexes[old].used = ++uses;
        return &bawk_regexes[old].re;
    }
    char *shown = bawk_strndup_mem (pat, len);
    if (c->mawk) bawk_mawk_show (shown);
    bawk_flush_for_error (c);
    if (c->mawk) {
        builtin_error ("run time error: regular expression compile failed (%s)\n%s", error, shown);
        bawk_mawk_where (c);
    } else {
        char loc[512];
        bawk_srcloc (c->cur_off, loc, sizeof loc);
        builtin_error ("%s: fatal: invalid regexp: %s: /%s/", loc, error, shown);
    }
    free (shown);
    c->exit_code = 2;
    c->fatal_flag = c->exit_flag = 1;
    return NULL;
}

/* Report one of mawk's run time errors and stop the program. */
static void
bawk_mawk_run_error (bawk_ctx *c, const char *what)
{
    bawk_flush_for_error (c);
    builtin_error ("run time error: %s", what);
    fprintf (stderr, "\tFILENAME=\"%s\" FNR=%.0f NR=%.0f\n", c->FILENAME ? c->FILENAME : "",
             bawk_val_to_num (&c->FNR), bawk_val_to_num (&c->NR));
    c->exit_code = 2;
    c->fatal_flag = c->exit_flag = 1;
}

/* The same for gawk, which names the place in the program, and the input
   once a record has been read. */
static void
bawk_gawk_fatal (bawk_ctx *c, const char *what)
{
    char loc[512];
    double fnr = bawk_val_to_num (&c->FNR);
    if (c->out) fflush (c->out);
    fflush (stdout);
    bawk_srcloc (c->cur_off, loc, sizeof loc);
    if (fnr > 0)
        builtin_error ("%s: (FILENAME=%s FNR=%.0f) fatal: %s", loc, c->FILENAME && *c->FILENAME ? c->FILENAME : "-", fnr, what);
    else
        builtin_error ("%s: fatal: %s", loc, what);
    c->exit_code = 2;
    c->fatal_flag = c->exit_flag = 1;
}

/* A negative field index ($-1) stops the program. */
static int
bawk_negative_field (bawk_ctx *c, int i)
{
    char what[64];
    if (i >= 0) return 0;
    if (c->fatal_flag) return 1;
    snprintf (what, sizeof what, c->mawk ? "negative field index $%d" : "attempt to access field %d", i);
    if (c->mawk) bawk_mawk_run_error (c, what);
    else bawk_gawk_fatal (c, what);
    return 1;
}

/* Using an array's name as a scalar is fatal (gawk, mawk): status 2, END
   rules skipped. Returns 1 when V, the variable NAME refers to, is or is
   bound to an array. Only the first fatal error is reported. */
static int
bawk_array_as_scalar (bawk_ctx *c, const bawk_var *v, const char *name)
{
    while (v->ref) v = v->ref;
    if (!v->is_array) return 0;
    if (c->fatal_flag) return 1;
    if (c->out) fflush (c->out);
    fflush (stdout);
    name = bawk_shown_name (name);
    if (c->mawk)
        builtin_error ("illegal reference to array %s", name);
    else {
        char loc[512];
        bawk_srcloc (c->cur_off, loc, sizeof loc);
        builtin_error ("%s: fatal: attempt to use array `%s' in a scalar context", loc, name);
    }
    c->exit_code = 2;
    c->fatal_flag = c->exit_flag = 1;
    return 1;
}

/* Under mawk -W posix a newline splits fields only in paragraph mode. */
static const char *
bawk_field_blanks (bawk_ctx *c)
{
    if (c->posix_space) {
        bawk_var *rs = bawk_lookup_or_create (c, "RS");
        if (!rs->val.s || rs->val.len) return " \t";
    }
    return " \t\n";
}

/* Split $0 until it has WANT fields (INT_MAX: all of them), based on FS. On OOM,
   leaves c->nf at the count of successfully-copied fields (caller will see
   truncation). The record may contain NUL bytes, which are ordinary field data.
   What a split depends on may change only after bawk_fields (c, INT_MAX). */
static void
bawk_split_fields (bawk_ctx *c, int want)
{
    const char *line = c->fld[0].s;
    size_t len = c->fld[0].len;
    const char *p = line + c->fld_off, *end = line + len;
    size_t fslen = c->FS ? c->FSlen : 0;

    c->fld_due = 0;
    if (!line) return;
    if (fslen && !c->nf) {      /* no field points into the old copy any more */
        if (c->fld_text_cap <= len) {
            free (c->fld_text);
            c->fld_text_cap = len + 1 > 256 ? len + 1 + len / 2 : 256;
            c->fld_text = xmalloc (c->fld_text_cap);
        }
        memcpy (c->fld_text, line, len);
    }
    if (!fslen) {
        /* FS="": one field per character in gawk, one per byte, including
           newline, in mawk. */
        while (p < end && c->nf < want) {
            size_t k = c->mawk ? 1 : bawk_mb_clen (p, (size_t) (end - p));
            int n = ++c->nf;
            if (bawk_fld_grow (c, n) < 0) { c->nf--; return; }
            bawk_fld_set (c, n, p, k);
            p += k;
        }
        c->fld_due = p < end;
    } else if (fslen == 1 && c->FS[0] == ' ') {
        const char *blanks = bawk_field_blanks (c);
        char nl = blanks[2] ? '\n' : ' ';
#define BLANK(ch) ((ch) == ' ' || (ch) == '\t' || (ch) == nl)
        while (p < end && BLANK (*p)) p++;
        while (p < end && c->nf < want) {
            const char *s = p;
            while (p < end && !BLANK (*p)) p++;
            int n = ++c->nf;
            if (bawk_fld_grow (c, n) < 0) { c->nf--; return; }
            bawk_fld_lend (c, n, (size_t) (s - line), (size_t) (p - s));
            while (p < end && BLANK (*p)) p++;
        }
#undef BLANK
        c->fld_due = p < end;
    } else if (fslen == 1) {
        /* The awk entry point adds newline to paragraph field separators.
           mawk applies FS alone. */
        char delim = c->FS[0], delim2 = c->para_newline ? '\n' : delim;
        while (c->nf < want) {
            const char *s = p;
            if (delim == delim2) {
                p = memchr (p, delim, (size_t) (end - p));
                if (!p) p = end;
            } else
                while (p < end && *p != delim && *p != delim2) p++;
            int n = ++c->nf;
            if (bawk_fld_grow (c, n) < 0) { c->nf--; return; }
            bawk_fld_lend (c, n, (size_t) (s - line), (size_t) (p - s));
            c->fld_due = p < end;       /* a field follows, maybe an empty one */
            if (!c->fld_due) break;
            p++;
        }
    } else {
        /* regex FS — compile & loop */
        char *fsre = NULL;
        const char *fs = c->FS;
        size_t fsrelen = fslen;
        if (c->para_newline) {
            fsre = xmalloc (fslen + 6);
            fsre[0] = '(';
            memcpy (fsre + 1, c->FS, fslen);
            memcpy (fsre + 1 + fslen, ")|\n", 4);
            fsrelen = fslen + 4;
            fs = fsre;
        }
        const bawk_regex *re = bawk_runtime_regex (c, fs, fsrelen);
        free (fsre);
        if (!re) return;
        regmatch_t m;
        size_t off = 0;
        while (bawk_find_separator (re, line, len, off, &m)) {
            int n = ++c->nf;
            if (bawk_fld_grow (c, n) < 0) { c->nf--; return; }
            bawk_fld_lend (c, n, off, (size_t) m.rm_so - off);
            off = (size_t) m.rm_eo;
        }
        int n = ++c->nf;
        if (bawk_fld_grow (c, n) < 0) { c->nf--; return; }
        bawk_fld_lend (c, n, off, len - off);
    }
    c->fld_off = (size_t) (p - line);
}

/* Have the fields up to WANT. */
static inline void
bawk_fields (bawk_ctx *c, int want)
{
    if (c->fld_due && c->nf < want) bawk_split_fields (c, want);
}

/* Make the LEN bytes at LINE $0. Its fields are split when they are asked for;
   at once if FS is a regular expression, which may be wrong, and if the split
   depends on RS. */
static void
bawk_split_record (bawk_ctx *c, const char *line, size_t len)
{
    /* free old fields */
    for (int i = 0; i <= c->nf; i++) bawk_fld_drop (&c->fld[i]);
    c->nf = c->nf_assigned = c->fld_due = 0;
    c->fld_off = 0;
    if (bawk_fld_grow (c, 16) < 0) { builtin_error ("awk: oom in split"); return; }
    if (!line) { line = ""; len = 0; }
    bawk_fld_set (c, 0, line, len);
    if (!len) return;
    c->fld_due = 1;
    if (c->posix_space || (c->FS && c->FSlen > 1)) bawk_fields (c, INT_MAX);
}

/* RS handling. "\n" (the default) or any one character: records end at
   that byte. RS="": paragraph mode, records end at one or more blank lines
   and leading newlines are skipped (POSIX). A longer RS is an extended
   regular expression, as in gawk and mawk; that form reads the rest of the
   stream first. Returns the record length, or -1 at end of input.
   A read error is also -1, with c->read_errno set (0 means end of file). */
typedef struct { FILE *fp; char *buf; size_t len, off; } bawk_rsbuf;
static bawk_rsbuf bawk_rsbufs[16];
static int bawk_rsbufs_used;    /* there was one in this run */
static FILE *bawk_para_end;     /* a paragraph was read here last: the blank lines that follow belong to it */

static void
bawk_rs_forget (FILE *fp)
{
    if (bawk_para_end == fp) bawk_para_end = NULL;
    for (size_t i = 0; i < sizeof bawk_rsbufs / sizeof *bawk_rsbufs; i++)
        if (bawk_rsbufs[i].fp == fp) {
            free (bawk_rsbufs[i].buf);
            bawk_rsbufs[i] = (bawk_rsbuf){0};
        }
}

static int
bawk_line_room (char **line, size_t *cap, size_t need)
{
    if (*line && *cap >= need) return 0;
    size_t nc = *cap ? *cap : 128;
    while (nc < need) nc *= 2;
    char *nl = xrealloc (*line, nc);
    if (!nl) return -1;
    *line = nl; *cap = nc;
    return 0;
}

/* The records that end at a byte or at blank lines, for bawk_read_record. */
static ssize_t
bawk_read_plain (bawk_ctx *c, FILE *fp, const char *rs, size_t rslen, char **line, size_t *cap);

static ssize_t
bawk_read_record (bawk_ctx *c, FILE *fp, char **line, size_t *cap)
{
    const char *rs = "\n";
    size_t rslen = 1;
    char rb[64];
    /* gawk flushes terminal output before it waits on terminal input, so a
       prompt printed without a newline is visible. */
    if (c->out_tty && isatty (fileno (fp))) fflush (stdout);
    if (!c->rs || c->rs_scope != c->scope) {
        c->rs = bawk_lookup_or_create (c, "RS");
        c->rs_scope = c->scope;
    }
    if (c->rs->val.s || c->rs->val.have_n) rs = bawk_val_to_strl (&c->rs->val, rb, sizeof rb, &rslen);
    /* RS of one byte, NUL included (RS = "\0" reads find -print0 output),
       ends records at that byte; RS = "" is paragraph mode. */
    if (c->interactive && fp == stdin) { rs = "\n"; rslen = 1; }
    if (c->para_newline != (!rslen && !c->mawk)) {
        bawk_fields (c, INT_MAX);
        c->para_newline = !c->para_newline;
    }
    c->read_errno = 0;
    bawk_rsbuf *b = NULL;
    for (size_t i = 0; bawk_rsbufs_used && i < sizeof bawk_rsbufs / sizeof *bawk_rsbufs; i++)
        if (bawk_rsbufs[i].fp == fp) { b = &bawk_rsbufs[i]; break; }
    if (bawk_para_end == fp && rslen) {
        int ch = '\n';
        if (b) while (b->off < b->len && b->buf[b->off] == '\n') b->off++;
        else {
            while (ch == '\n') ch = getc (fp);
            if (ch != EOF) ungetc (ch, fp);
        }
    }
    if (!rslen) bawk_para_end = fp;
    else if (bawk_para_end == fp) bawk_para_end = NULL;
    if (rslen <= 1) {
        /* What an RS that was a regular expression has read ahead comes first. */
        FILE *rest = b && b->off < b->len ? fmemopen (b->buf + b->off, b->len - b->off, "r") : NULL;
        ssize_t rd = bawk_read_plain (c, rest ? rest : fp, rs, rslen, line, cap);
        if (rest) {
            b->off += (size_t) ftello (rest);
            fclose (rest);
        }
        return rd;
    }
    if (!b) {
        for (size_t i = 0; i < sizeof bawk_rsbufs / sizeof *bawk_rsbufs; i++)
            if (!bawk_rsbufs[i].fp) { b = &bawk_rsbufs[i]; break; }
        if (!b) { builtin_error ("awk: too many regex-RS inputs"); return -1; }
        b->fp = fp;
        bawk_rsbufs_used = 1;
        size_t bc = 0;
        char chunk[8192]; size_t rd;
        do {
            errno = 0;
            rd = fread (chunk, 1, sizeof chunk, fp);
            if (rd > 0) {
                if (bawk_line_room (&b->buf, &bc, b->len + rd + 1) < 0) break;
                memcpy (b->buf + b->len, chunk, rd);
                b->len += rd;
            }
        } while (rd == sizeof chunk);
        if (ferror (fp)) {
            c->read_errno = errno ? errno : EIO;
            bawk_rs_forget (fp);
            return -1;
        }
        if (bawk_line_room (&b->buf, &bc, b->len + 1) < 0) { bawk_rs_forget (fp); return -1; }
        b->buf[b->len] = '\0';
    }
    if (b->off >= b->len) return -1;
    const bawk_regex *re = bawk_runtime_regex (c, rs, rslen);
    if (!re) return -1;
    const char *p = b->buf + b->off;
    size_t rem = b->len - b->off, rlen = rem, adv = rem;
    regmatch_t m;
    if (bawk_find_separator (re, b->buf, b->len, b->off, &m)) {
        rlen = (size_t) m.rm_so - b->off;
        adv = (size_t) m.rm_eo - b->off;
    }
    if (bawk_line_room (line, cap, rlen + 1) < 0) return -1;
    memcpy (*line, p, rlen);
    (*line)[rlen] = '\0';
    b->off += adv;
    return (ssize_t) rlen;
}

static ssize_t
bawk_read_plain (bawk_ctx *c, FILE *fp, const char *rs, size_t rslen, char **line, size_t *cap)
{
    if (rslen == 1) {
        errno = 0;
        ssize_t rd = getdelim (line, cap, (unsigned char) rs[0], fp);
        if (rd < 0) {
            if (ferror (fp)) c->read_errno = errno ? errno : EIO;
            return rd;
        }
        if (rd > 0 && (*line)[rd - 1] == rs[0]) (*line)[--rd] = '\0';
        return rd;
    }
    char *l = NULL; size_t lc = 0, len = 0; ssize_t rd; int got = 0;
    while (1) {
        errno = 0;
        rd = getline (&l, &lc, fp);
        if (rd == -1) {
            if (ferror (fp)) c->read_errno = errno ? errno : EIO;
            break;
        }
        if (rd > 0 && l[rd - 1] == '\n') l[--rd] = '\0';
        if (rd == 0) { if (got) break; continue; }
        if (bawk_line_room (line, cap, len + (size_t) rd + 2) < 0) break;
        if (got) (*line)[len++] = '\n';
        memcpy (*line + len, l, (size_t) rd);
        len += (size_t) rd;
        got = 1;
    }
    free (l);
    if (c->read_errno) return -1;
    if (!got) return -1;
    (*line)[len] = '\0';
    return (ssize_t) len;
}

static void
bawk_set_record (bawk_ctx *c, const char *line, size_t len)
{
    bawk_split_record (c, line ? line : "", line ? len : 0);
}

static int
bawk_rebuild_record (bawk_ctx *c)
{
    const char *ofs = c->OFS ? c->OFS : " ";
    size_t olen = c->OFS ? c->OFSlen : 1, total = 0;

    for (int i = 1; i <= c->nf; i++) {
        if (i > 1) total += olen;
        total += c->fld[i].len;
    }

    char *buf = xmalloc (total + 1);
    if (!buf) {
        builtin_error ("awk: out of memory rebuilding $0");
        bawk_fld_set (c, 0, "", 0);
        return -1;
    }

    size_t off = 0;
    for (int i = 1; i <= c->nf; i++) {
        const char *field = c->fld[i].s ? c->fld[i].s : "";
        size_t flen = c->fld[i].len;
        if (i > 1 && olen) {
            memcpy (buf + off, ofs, olen);
            off += olen;
        }
        if (flen) {
            memcpy (buf + off, field, flen);
            off += flen;
        }
    }
    buf[off] = '\0';

    bawk_fld_drop (&c->fld[0]);
    if (c->mawk && c->nf == 1)
        c->fld[0] = c->fld[1];  /* mawk retains a lone field's type */
    c->fld[0].lent = 0;
    c->fld[0].s = buf;
    c->fld[0].len = off;
    return 0;
}

static void
bawk_assign_nf (bawk_ctx *c, int newnf)
{
    bawk_fields (c, INT_MAX);
    if (newnf < 0) newnf = 0;
    if (newnf > c->nf) {
        if (bawk_fld_grow (c, newnf) < 0) return;
        while (c->nf < newnf) {
            c->nf++;
            bawk_fld_set (c, c->nf, "", 0);
        }
    } else if (newnf < c->nf) {
        for (int i = newnf + 1; i <= c->nf; i++) {
            bawk_fld_drop (&c->fld[i]);
        }
        c->nf = newnf;
    }
    bawk_rebuild_record (c);
}

static void
bawk_assign_field (bawk_ctx *c, int n, bawk_val *rhs)
{
    if (n < 0 || n > 100000) return;
    char buf[64]; size_t len;
    const char *s = bawk_val_to_strl (rhs, buf, sizeof buf, &len);
    if (n == 0) {
        bawk_set_record (c, s, len);
    } else {
        bawk_fields (c, INT_MAX);
        if (bawk_fld_grow (c, n) < 0) return;
        while (c->nf < n) {
            c->nf_assigned = 0;
            c->nf++;
            bawk_fld_set (c, c->nf, "", 0);
        }
        bawk_fld_set (c, n, s, len);
    }
    c->fld[n].strnum = rhs->strnum;
    c->fld[n].have_n = rhs->have_n;
    c->fld[n].n = rhs->n;
    if (n) bawk_rebuild_record (c);
}

/* What is printed to a command goes through these, so that a command that
   has gone ends awk and not the shell awk runs in. */
static int bawk_pipe_broken;
static ssize_t
bawk_pipe_write (void *cookie, const char *buf, size_t size)
{
    int fd = *(int *) cookie;
    sigset_t pipe_set, old, pending;
    sigemptyset (&pipe_set);
    sigaddset (&pipe_set, SIGPIPE);
    sigprocmask (SIG_BLOCK, &pipe_set, &old);
    sigpending (&pending);
    size_t done = bos_write_until (fd, buf, size, bos_stopped);
    int e = errno;
    if (done < size && e == EPIPE) {
        static const struct timespec now = { 0, 0 };
        bawk_pipe_broken = 1;
        if (!sigismember (&pending, SIGPIPE)) sigtimedwait (&pipe_set, NULL, &now);
    }
    sigprocmask (SIG_SETMASK, &old, NULL);
    errno = e;
    return (ssize_t) done;
}
static int
bawk_pipe_close (void *cookie)
{
    int rc = close (*(int *) cookie);
    free (cookie);
    return rc;
}
static FILE *
bawk_pipe_open (int fd)
{
    cookie_io_functions_t io = { .write = bawk_pipe_write, .close = bawk_pipe_close };
    int *cookie = malloc (sizeof *cookie);
    if (!cookie) return NULL;
    *cookie = fd;
    FILE *fp = fopencookie (cookie, "w", io);
    if (!fp) free (cookie);
    return fp;
}

/* V42-11 helper-exec hardening: explicit fork+execv replacement for
   popen(3). Preserves /bin/sh -c quoting and command semantics while
   adding two properties popen() does not give us:
     - SIGCHLD blocked and SIG_DFL around the fork (bos_child_wait).
     - O_CLOEXEC on the parent pipe FD via pipe2() so the FD does
       not leak across any subsequent execve in the bash process.
   Returns FILE* and writes the child pid into *pid_out on success;
   returns NULL with errno set on failure (errno from pipe2/fork/
   sigprocmask/sigaction/fdopen). */
static FILE *
bawk_popen_guarded (const char *cmd, int read_mode, pid_t *pid_out, int *status_out)
{
    int pfd[2];
    if (pipe2 (pfd, O_CLOEXEC) < 0) return NULL;

    bos_child_wait guard;
    if (bos_child_wait_begin (&guard) < 0) {
        close (pfd[0]); close (pfd[1]); return NULL;
    }

    maybe_make_export_env ();    /* the child gets the shell's exports, as ENVIRON shows */
    int status_pipe[2];
    int has_status = pipe2 (status_pipe, O_CLOEXEC) == 0;
    pid_t pid = has_status ? fork () : -1;
    if (pid < 0) {
        if (has_status) { close (status_pipe[0]); close (status_pipe[1]); }
        bos_child_wait_end (&guard);
        close (pfd[0]); close (pfd[1]);
        return NULL;
    }
    if (pid == 0) {
        /* Bash may reap the intermediate while awk is processing input.
           The intermediate owns the command and reports its status by fd. */
        close (status_pipe[0]);
        pid_t target = fork ();
        if (target != 0) {
            int status, result = -1;
            /* The waiter must not keep any unrelated pipe endpoints open. */
            if (dup2 (status_pipe[1], 3) < 0) _exit (1);
            close (0); close (1); close (2);
#ifdef SYS_close_range
            if (syscall (SYS_close_range, 4U, ~0U, 0U) < 0)
#endif
            {
                long maxfd = sysconf (_SC_OPEN_MAX);
                for (int fd = 4; fd < maxfd; fd++) close (fd);
            }
            if (target > 0) {
                pid_t got;
                do got = waitpid (target, &status, 0); while (got < 0 && errno == EINTR);
                if (got == target)
                    result = WIFEXITED (status) ? WEXITSTATUS (status) : 256 + WTERMSIG (status);
            }
            ssize_t n;
            do n = write (3, &result, sizeof result); while (n < 0 && errno == EINTR);
            _exit (0);
        }
        close (status_pipe[1]);
        /* Child: SIGCHLD already SIG_DFL, from the guard. Wire
           up stdin or stdout to the pipe, clear the other end, restore
           signal mask, and exec /bin/sh -c CMD. */
        if (read_mode) {
            close (pfd[0]);
            if (dup2 (pfd[1], STDOUT_FILENO) < 0) _exit (127);
            close (pfd[1]);
        } else {
            close (pfd[1]);
            if (dup2 (pfd[0], STDIN_FILENO) < 0) _exit (127);
            close (pfd[0]);
        }
        bos_child_wait_child (&guard);
        char *sh_argv[] = { bawk_lex_mawk ? "/bin/sh" : "sh", "-c", (char *) cmd, NULL };
        execve ("/bin/sh", sh_argv, export_env);
        _exit (127);
    }

    /* Parent. Restore signal state. */
    bos_child_wait_end (&guard);

    close (status_pipe[1]);
    int parent_fd;
    if (read_mode) { close (pfd[1]); parent_fd = pfd[0]; }
    else           { close (pfd[0]); parent_fd = pfd[1]; }

    FILE *fp = read_mode ? fdopen (parent_fd, "r") : bawk_pipe_open (parent_fd);
    if (!fp) {
        int save = errno;
        close (parent_fd);
        close (status_pipe[0]);
        int wstat;
        while (bos_waitpid (pid, &wstat, 0) < 0 && errno == EINTR) { /* retry */ }
        errno = save;
        return NULL;
    }
    *status_out = status_pipe[0];
    *pid_out = pid;
    return fp;
}

/* system(3), which does not end its wait when the shell is to end. */
static int
bawk_system (const char *cmd)
{
    char *argv[] = { "sh", "-c", "--", (char *) cmd, NULL };
    struct sigaction ignore = { .sa_handler = SIG_IGN }, before[2];
    static const int keys[] = { SIGINT, SIGQUIT };
    posix_spawnattr_t attr;
    sigset_t block, mask, defaults;
    pid_t pid;
    int status = 127 << 8;

    if (bos_program_is_dead ()) return SIGTERM;
    sigemptyset (&defaults);
    for (int i = 0; i < 2; i++) {
        sigaction (keys[i], &ignore, &before[i]);
        if (before[i].sa_handler != SIG_IGN) sigaddset (&defaults, keys[i]);
    }
    sigemptyset (&block);
    sigaddset (&block, SIGCHLD);
    sigprocmask (SIG_BLOCK, &block, &mask);
    posix_spawnattr_init (&attr);
    posix_spawnattr_setsigdefault (&attr, &defaults);
    posix_spawnattr_setsigmask (&attr, &mask);
    posix_spawnattr_setflags (&attr, POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK);
    if (posix_spawn (&pid, "/bin/sh", NULL, &attr, argv, environ) == 0 && bos_waitpid (pid, &status, 0) < 0)
        status = -1;
    posix_spawnattr_destroy (&attr);
    for (int i = 0; i < 2; i++) sigaction (keys[i], &before[i], NULL);
    sigprocmask (SIG_SETMASK, &mask, NULL);
    return status;
}

/* EINTR-safe paired close for bawk_popen_guarded streams. fclose(fp)
   reaches the child's stdin/stdout EOF; waitpid() drains the child
   status. Returns 0 on clean reap, -1 on a non-EINTR waitpid failure. */
static int
bawk_pclose_guarded (FILE *fp, pid_t pid, int status_fd)
{
    int bad = fclose (fp) != 0, result = -1;
    ssize_t n;
    do n = read (status_fd, &result, sizeof result); while (n < 0 && errno == EINTR && !bos_program_is_dead ());
    close (status_fd);
    while (bos_waitpid (pid, NULL, 0) < 0 && errno == EINTR) { }
    return !bad && n == sizeof result ? result : -1;
}

/* Stage B: open or reuse a stream for redirected I/O. op:
   1 = "w" (truncate), 2 = "a" (append), 3 = pipe out (write to cmd),
   4 = pipe in (read from cmd), 5 = "r" (file getline). Pipe ops use
   the V42-11 guarded fork+execv helper above; file ops use fopen.
   `>` and `>>` on one open file share its stream, as in gawk and mawk: the
   first redirection decides whether the file is truncated, and output
   keeps program order. Two streams would overwrite each other's data.
   Returns FILE* on success, NULL on error. The stream lives until
   bawk_free_all closes it. */
static FILE *
bawk_get_stream (bawk_ctx *c, const char *key, int op)
{
    int file_out = op == 1 || op == 2;
    for (size_t i = 0; i < c->n_streams; i++) {
        int have = c->streams[i].op;
        if ((have == op || (file_out && (have == 1 || have == 2)))
            && strcmp (c->streams[i].key, key) == 0) {
            c->streams[i].used = ++c->stream_clock;
            return c->streams[i].fp;
        }
    }
    /* gawk and mawk write "/dev/stdout" and "/dev/stderr" through the
       standard streams themselves, so buffered output keeps its order and
       a regular-file stdout is not truncated by a second open. */
    FILE *shared = NULL;
    if (op == 1 || op == 2) {
        if (!strcmp (key, "/dev/stdout")) shared = stdout;
        else if (!strcmp (key, "/dev/stderr")) shared = stderr;
    }
    if (c->n_streams + 1 > c->cap_streams) {
        size_t nc = c->cap_streams ? c->cap_streams * 2 : 8;
        struct bawk_stream *ns = xrealloc (c->streams, nc * sizeof *ns);
        if (!ns) return NULL;
        c->streams = ns;
        c->cap_streams = nc;
    }
    FILE *fp = NULL;
    pid_t pid = -1;
    int status_fd = -1;
    /* Standard output written so far precedes anything the new stream
       produces. A command gawk prints to finds every file written out; one
       it reads from only what went to other commands, and any command of
       mawk neither. */
    if (op == 4 && !bawk_lex_mawk) {
        for (size_t i = 0; i < c->n_streams; i++)
            if (c->streams[i].op == 3 && c->streams[i].fp) fflush (c->streams[i].fp);
    } else if (op == 3 && !bawk_lex_mawk) fflush (NULL);
    else if (!shared) fflush (stdout);
    if (shared) { fp = shared; pid = -2; }
    else if (op == 1) fp = fopen (key, "w");
    else if (op == 2) fp = fopen (key, "a");
    else if (op == 3) fp = bawk_popen_guarded (key, 0, &pid, &status_fd);
    else if (op == 4) fp = bawk_popen_guarded (key, 1, &pid, &status_fd);
    else if (op == 5 && !strcmp (key, "-")) fp = bos_own_stdin ();
    else if (op == 5) fp = fopen (key, "r");
    if (!fp) return NULL;
    c->streams[c->n_streams].key = bawk_strdup (key);
    c->streams[c->n_streams].op = op;
    c->streams[c->n_streams].fp = fp;
    c->streams[c->n_streams].pid = pid;
    c->streams[c->n_streams].status_fd = status_fd;
    c->streams[c->n_streams].write_errno = 0;
    c->streams[c->n_streams].used = ++c->stream_clock;
    c->n_streams++;
    return fp;
}

static int
bawk_close_one_stream (bawk_ctx *c, struct bawk_stream *s)
{
    int rc;
    if (!s->fp) return 0;
    bawk_rs_forget (s->fp);
    if (s->pid == -2)
        rc = fflush (s->fp);
    else if (s->op == 3 || s->op == 4)
        rc = bawk_pclose_guarded (s->fp, s->pid, s->status_fd);
    else
        rc = fclose (s->fp);
    if (c->mawk && (s->op == 1 || s->op == 2) && (rc || s->write_errno)) {
        int err = s->write_errno ? s->write_errno : errno;
        builtin_error ("close failed on file \"%s\" (%s)", s->key, strerror (err ? err : EIO));
        if (s->pid == -2) clearerr (s->fp);
        c->exit_code = 2;
        c->fatal_flag = c->exit_flag = 1;
        rc = -1;
    }
    s->fp = NULL;
    s->pid = -1;
    return rc;
}

static int
bawk_close_stream_key (bawk_ctx *c, const char *key)
{
    int found = 0, rc = 0;
    for (size_t i = 0; i < c->n_streams; ) {
        if (strcmp (c->streams[i].key, key) != 0) {
            i++;
            continue;
        }
        found = 1;
        int status = bawk_close_one_stream (c, &c->streams[i]);
        if (status) rc = status;
        free (c->streams[i].key);
        if (i + 1 < c->n_streams)
            memmove (&c->streams[i], &c->streams[i + 1],
                     (c->n_streams - i - 1) * sizeof c->streams[i]);
        c->n_streams--;
    }
    return found ? rc : -1;
}

/* Set when a write to standard output fails, with the reason; awk_builtin
   gives it back in errno for the report. */
static int bawk_stdout_errno;

static int
bawk_flush_output (FILE *fp, int report)
{
    if (fflush (fp) == 0) return 0;
    if (report) {
        builtin_error ("unexpected write error (%s)", strerror (errno));
        clearerr (fp);
    } else if (fp == stdout && !bawk_stdout_errno)
        bawk_stdout_errno = errno;
    return -1;
}

static int
bawk_fflush_stream_key (bawk_ctx *c, const char *key)
{
    int found = !key, rc = 0;
    for (size_t i = 0; i < c->n_streams; i++) {
        struct bawk_stream *s = &c->streams[i];
        if (key ? strcmp (s->key, key) != 0 : s->pid == -2)
            continue;
        if (s->op != 1 && s->op != 2 && s->op != 3)
            continue;
        found = 1;
        if (c->mawk ? bawk_flush_output (s->fp, 1) : fflush (s->fp))
            rc = -1;
    }
    return found ? rc : -1;
}

static bawk_val bawk_eval_inner (bawk_ctx *c, bawk_node *n);

/* Every level of recursion pays for the frame of bawk_eval_inner, so what
   needs large buffers stays out of it. */
#define BAWK_OWN_FRAME __attribute__ ((noinline))

/* Depth-guarded entry. Wrapping the recursive interior is enough — every
   recursive call in bawk_eval_inner spells `bawk_eval(...)` and so is
   re-checked. */
static bawk_val
bawk_eval (bawk_ctx *c, bawk_node *n)
{
    size_t used = (size_t) labs ((char *) __builtin_frame_address (0) - c->stack_base);
    if (++c->eval_depth > c->max_stack || used > c->stack_room) {
        c->eval_depth--;
        if (!c->fatal_flag) builtin_error ("eval depth limit (%d) exceeded", c->eval_depth);
        c->exit_flag = 1; c->exit_code = 2; c->fatal_flag = 1;
        bawk_val r = {0};
        return r;
    }
    bawk_val r = bawk_eval_inner (c, n);
    c->eval_depth--;
    /* The shell is to end: nothing more is done, and nothing is decided by
       what a command said that was not waited for. */
    if (bos_program_is_dead ()) c->exit_flag = c->fatal_flag = 1;
    return r;
}

static void bawk_assign_lhs (bawk_ctx *c, bawk_node *lhs, bawk_val rhs);
static char *bawk_eval_subscript_key (bawk_ctx *c, bawk_node *head, size_t *lenp);

/* Apply a VAR=VALUE operand. */
static void
bawk_apply_assignment (bawk_ctx *c, const char *w)
{
    const char *eq = strchr (w, '=');
    char *name = bawk_strndup (w, (size_t) (eq - w));
    size_t uvl = 0;
    char *uv = bawk_unescape (eq + 1, &uvl);
    bawk_node lhs = {0};
    bawk_val v = {0};
    lhs.kind = N_IDENT;
    lhs.sval = name;
    lhs.op = bawk_special_id_from_name (name);
    if (uv) bawk_val_set_input_mem (&v, uv, uvl);
    else bawk_val_set_input (&v, eq + 1);
    bawk_assign_lhs (c, &lhs, v);
    free (uv);
    free (name);
}

/* gawk's fatal error for a main-input operand that cannot be opened:
   "fatal: cannot open file `F' for reading: ERR", after the location of
   the statement running ("LOC: ") once any has run. Status 2; END rules
   are skipped. */
static void
bawk_input_open_fatal (bawk_ctx *c, const char *name, int err)
{
    bawk_flush_for_error (c);
    if (c->mawk)
        builtin_error ("cannot open \"%s\" (%s)", name, strerror (err));
    else if (c->cur_off_set) {
        char loc[512];
        bawk_srcloc (c->cur_off, loc, sizeof loc);
        builtin_error ("%s: fatal: cannot open file `%s' for reading: %s", loc, name, strerror (err));
    } else
        builtin_error ("fatal: cannot open file `%s' for reading: %s", name, strerror (err));
    c->exit_code = 2;
    c->fatal_flag = c->exit_flag = 1;
}

/* A failed read of the main input is fatal: gawk names the file, mawk
   reports "read error (ERR)". Status 2; END rules are skipped. getline
   does not use this — it returns -1 and the script keeps running. */
static void
bawk_input_read_fatal (bawk_ctx *c, int err)
{
    const char *name = c->FILENAME && c->FILENAME[0] ? c->FILENAME : "-";
    if (!err) err = EIO;
    bawk_flush_for_error (c);
    if (c->mawk)
        builtin_error ("read error (%s)", strerror (err));
    else if (c->cur_off_set) {
        char loc[512];
        bawk_srcloc (c->cur_off, loc, sizeof loc);
        builtin_error ("%s: fatal: error reading input file `%s': %s", loc, name, strerror (err));
    } else
        builtin_error ("fatal: error reading input file `%s': %s", name, strerror (err));
    c->exit_code = 2;
    c->fatal_flag = c->exit_flag = 1;
}

/* Open the next main input. Returns 1 with c->in_fp set, 0 when the
   operands are used up (or a VAR=VALUE operand ran into exit), -1 after a
   fatal open error. A directory operand is skipped with gawk's warning;
   for mawk it is an open error. */
static int
bawk_input_open_next (bawk_ctx *c)
{
    while (c->in_next < bawk_val_to_num (&c->argc_var->val) && c->in_next < LONG_MAX) {
        char text[64];
        bawk_val *slot = bawk_array_slot_int (c, c->argv_var, c->in_next++, 0);
        if (!slot) continue;
        const char *w = bawk_val_to_str (slot, text, sizeof text);
        if (!*w) continue;
        if (bawk_operand_assignment (w)) {
            bawk_apply_assignment (c, w);
            if (c->exit_flag) return 0;
            continue;
        }
        c->in_started = 1;
        int is_stdin = !strcmp (w, "-");
        FILE *f = is_stdin ? stdin : fopen (w, "r");
        if (!f) { bawk_input_open_fatal (c, w, errno); return -1; }
        struct stat st;
        if (!is_stdin && fstat (fileno (f), &st) == 0 && S_ISDIR (st.st_mode)) {
            fclose (f);
            if (c->mawk) { bawk_input_open_fatal (c, w, EISDIR); return -1; }
            if (c->out) fflush (c->out);
            fflush (stdout);
            builtin_warning ("command line argument `%s' is a directory: skipped", w);
            continue;
        }
        c->in_fp = f;
        c->in_is_stdin = is_stdin;
        free (c->FILENAME);
        c->FILENAME = bawk_strdup (w);
        bawk_val_set_num (&c->FNR, 0);   /* gawk: FNR resets to 0 at each new input file */
        return 1;
    }
    if (!c->in_started) {
        c->in_started = 1;
        c->in_fp = stdin;
        c->in_is_stdin = 1;
        free (c->FILENAME);
        c->FILENAME = bawk_strdup ("-");
        return 1;
    }
    return 0;
}

/* Finish the current main input file (at its end, or for `nextfile`). */
static void
bawk_input_close (bawk_ctx *c)
{
    if (!c->in_fp) return;
    bawk_rs_forget (c->in_fp);
    if (c->in_is_stdin) clearerr (c->in_fp);
    else fclose (c->in_fp);
    c->in_fp = NULL;
    c->in_is_stdin = 0;
}

/* The next main-input record, moving on through the operands; NR and FNR
   count it. Returns its length, or -1 at the end of the input, after a
   fatal open error, or when the read itself fails (c->read_errno set, the
   current file left open so the caller can name it). */
static ssize_t
bawk_input_record (bawk_ctx *c, char **line, size_t *cap)
{
    while (!c->in_done && !c->fatal_flag) {
        if (!c->in_fp && bawk_input_open_next (c) <= 0) {
            c->in_done = 1;
            break;
        }
        ssize_t rd = bawk_read_record (c, c->in_fp, line, cap);
        if (rd >= 0) {
            bawk_counter_advance (&c->NR);
            bawk_counter_advance (&c->FNR);
            return rd;
        }
        /* A read error is not end of file. Leave the file in place. */
        if (c->read_errno) return -1;
        bawk_input_close (c);
    }
    return -1;
}

typedef enum {
    BAWK_LREF_BAD,
    BAWK_LREF_SLOT,
    BAWK_LREF_FIELD,
    BAWK_LREF_NF        /* assignment to NF: truncate/pad fields + rebuild $0 */
} bawk_lref_kind;

typedef struct {
    bawk_lref_kind kind;
    bawk_val *slot;
    int field;
    char **special;
    size_t *special_len;    /* FS, OFS, ORS, SUBSEP: byte length of *special */
    bawk_elem *elem;
} bawk_lref;

/* An lref kept while another expression is evaluated, which may delete the
   element it names. */
typedef struct {
    bawk_lref ref;
    size_t removals;
    char *key;              /* the subscript, or NULL: NUM */
    size_t klen;
    long num;
} bawk_held;

static bawk_lref
bawk_lref_resolve (bawk_ctx *c, bawk_node *lhs)
{
    bawk_lref ref = {0};
    if (!lhs) return ref;
    if (lhs->kind == N_IDENT) {
        ref.kind = BAWK_LREF_SLOT;
        switch ((bawk_special_id) bawk_n_op (lhs)) {
        case BAWK_SPECIAL_FS:       ref.special = &c->FS; ref.special_len = &c->FSlen; return ref;
        case BAWK_SPECIAL_OFS:      ref.special = &c->OFS; ref.special_len = &c->OFSlen; return ref;
        case BAWK_SPECIAL_ORS:      ref.special = &c->ORS; ref.special_len = &c->ORSlen; return ref;
        case BAWK_SPECIAL_SUBSEP:   ref.special = &c->SUBSEP; ref.special_len = &c->SUBSEPlen; return ref;
        case BAWK_SPECIAL_CONVFMT:  ref.special = &c->CONVFMT; return ref;
        case BAWK_SPECIAL_OFMT:     ref.special = &c->OFMT; return ref;
        /* FILENAME is assignable; the value read back (and shown in a
           fatal error's "(FILENAME=F FNR=N)") is the one assigned. */
        case BAWK_SPECIAL_FILENAME: ref.special = &c->FILENAME; return ref;
        /* NF is assignable (POSIX): setting it truncates or zero-pads the
           field list and rebuilds $0 via OFS. */
        case BAWK_SPECIAL_NF:       ref.kind = BAWK_LREF_NF; return ref;
        case BAWK_SPECIAL_NR:       ref.slot = &c->NR; return ref;
        case BAWK_SPECIAL_FNR:      ref.slot = &c->FNR; return ref;
        default: break;
        }
        bawk_var *v = bawk_node_scalar (c, lhs);
        if (bawk_array_as_scalar (c, v, lhs->sval)) ref.kind = BAWK_LREF_BAD;
        else ref.slot = &v->val;
        return ref;
    }
    if (lhs->kind == N_INDEX) {
        bawk_var *v = bawk_as_array (bawk_node_var (c, lhs));
        bawk_elem *e = bawk_eval_element (c, v, lhs->A, 1);
        if (e) {
            ref.kind = BAWK_LREF_SLOT;
            ref.slot = &e->val;
            ref.elem = e;
        }
        return ref;
    }
    if (lhs->kind == N_DOLLAR) {
        bawk_val idx = bawk_eval (c, lhs->A);
        int n = (int) bawk_val_to_num (&idx);
        bawk_val_free (&idx);
        if (bawk_negative_field (c, n)) return ref;
        if (n < 0 || n > 100000) return ref;
        ref.kind = BAWK_LREF_FIELD;
        ref.field = n;
        return ref;
    }
    return ref;
}

static bawk_held
bawk_lref_hold (bawk_ctx *c, bawk_node *lhs)
{
    bawk_held h = { .ref = bawk_lref_resolve (c, lhs) };
    bawk_elem *e = h.ref.elem;
    h.removals = bawk_array_removals;
    if (e && e->key) { h.key = bawk_memdup (e->key, e->klen); h.klen = e->klen; }
    else if (e) h.num = e->num;
    return h;
}

/* The reference held, with a new element if the one it named is gone. */
static bawk_lref
bawk_lref_release (bawk_ctx *c, bawk_held *h, bawk_node *lhs)
{
    if (h->ref.elem && h->removals != bawk_array_removals) {
        bawk_var *v = bawk_as_array (bawk_node_var (c, lhs));
        bawk_elem *e = h->key ? bawk_array_find (&v->arr, h->key, h->klen, 1)
                              : bawk_array_find_int (&v->arr, h->num, 1);
        v->is_array = 1;
        h->ref.elem = e;
        h->ref.slot = &e->val;
    }
    free (h->key);
    h->key = NULL;
    return h->ref;
}

static bawk_val
bawk_nf_read (bawk_ctx *c)
{
    bawk_val r = {0};
    if (c->nf_assigned) return bawk_val_copy (&c->nf_val);
    bawk_fields (c, INT_MAX);
    bawk_val_set_num (&r, (double) c->nf);
    return r;
}

static bawk_val
bawk_lref_get (bawk_ctx *c, bawk_lref *ref)
{
    bawk_val r = {0};
    if (!ref || ref->kind == BAWK_LREF_BAD) return r;
    if (ref->kind == BAWK_LREF_NF) return bawk_nf_read (c);
    if (ref->kind == BAWK_LREF_SLOT) {
        if (!ref->special && (ref->slot == &c->NR || ref->slot == &c->FNR))
            return bawk_counter_read (ref->slot);
        if (ref->special) {
            if (ref->special_len) bawk_val_set_mem (&r, *ref->special, *ref->special ? *ref->special_len : 0);
            else bawk_val_set_str (&r, *ref->special ? *ref->special : "");
            return r;
        }
        bawk_val_read (&r, ref->slot);
        return r;
    }
    if (ref->kind == BAWK_LREF_FIELD) {
        int i = ref->field;
        bawk_fields (c, i);
        if (i < 0 || i > c->nf) bawk_val_set_input (&r, "");
        else bawk_val_read (&r, &c->fld[i]);
    }
    return r;
}

static void
bawk_lref_set (bawk_ctx *c, bawk_lref *ref, bawk_val rhs)
{
    if (!ref || ref->kind == BAWK_LREF_BAD) {
        bawk_val_free (&rhs);
        return;
    }
    if (ref->kind == BAWK_LREF_SLOT) {
        if (ref->special) {
            char buf[64]; size_t sl;
            const char *s = bawk_val_to_strl (&rhs, buf, sizeof buf, &sl);
            if (ref->special == &c->FS) bawk_fields (c, INT_MAX);   /* the new one is for the next record */
            free (*ref->special);
            if (ref->special_len) {
                *ref->special = bawk_strndup_mem (s, sl);
                *ref->special_len = sl;
            } else {
                *ref->special = bawk_strdup (s);
            }
            /* Keep the active CONVFMT/OFMT format pointers in sync. The format
               is handed straight to snprintf() in bawk_num_to_str(), so a
               script setting e.g. CONVFMT="%n" would be a format-string sink;
               sanitize it first (mirrors the bawk_format() %n guard). */
            if (ref->special == &c->CONVFMT) bawk_convfmt = bawk_safe_numfmt (*ref->special);
            else if (ref->special == &c->OFMT) bawk_ofmt = bawk_safe_numfmt (*ref->special);
            bawk_val_free (&rhs);
            return;
        }
        bawk_val_free (ref->slot);
        *ref->slot = rhs;
        return;
    }
    if (ref->kind == BAWK_LREF_NF) {
        double count = bawk_val_to_num (&rhs);
        if (count <= -1 || count >= 0x1p31) {
            bawk_val_free (&rhs);
            if (c->fatal_flag) return;
            if (c->mawk) bawk_mawk_run_error (c, "negative value assigned to NF");
            else bawk_gawk_fatal (c, "NF set to negative value");
            return;
        }
        bawk_assign_nf (c, count > 0 ? (int) count : 0);
        bawk_val_free (&c->nf_val);
        c->nf_val = rhs;
        c->nf_assigned = 1;
        return;
    }
    if (ref->kind == BAWK_LREF_FIELD) {
        bawk_assign_field (c, ref->field, &rhs);
        bawk_val_free (&rhs);
    }
}

/* Set lhs := rhs. Handles IDENT, INDEX, DOLLAR. */
static void
bawk_assign_lhs (bawk_ctx *c, bawk_node *lhs, bawk_val rhs)
{
    bawk_lref ref = bawk_lref_resolve (c, lhs);
    bawk_lref_set (c, &ref, rhs);
}

/* getline NAME, where NAME may also be a built-in variable. */
static void
bawk_set_scalar_from_getline (bawk_ctx *c, char *name, const char *line, size_t len)
{
    bawk_val v = {0};
    if (!strcmp (name, "NR") || !strcmp (name, "FNR")) {
        bawk_val_set_mem (!strcmp (name, "NR") ? &c->NR : &c->FNR, line, len);
        return;
    }
    bawk_node lhs = { .kind = N_IDENT, .sval = name, .op = bawk_special_id_from_name (name) };
    bawk_val_set_field (c, &v, line, len);
    bawk_assign_lhs (c, &lhs, v);
}

static BAWK_OWN_FRAME bawk_val
bawk_eval_getline (bawk_ctx *c, bawk_node *n)
{
    bawk_val r = {0};
    bawk_getline_source source = bawk_n_getline_source (n);
    bawk_getline_target target = bawk_n_getline_target (n);
    FILE *src = stdin;
    bawk_val sv = {0};

    if (n->kind == N_GETLINE_PIPE) source = BAWK_GETLINE_PIPE;
    else if (n->A && source == BAWK_GETLINE_MAIN) source = BAWK_GETLINE_FILE;
    if (n->B) target = BAWK_GETLINE_TARGET_LVALUE;
    else if (n->sval) target = BAWK_GETLINE_TARGET_SCALAR;

    /* An a[i] or $n target is resolved before the read, as mawk and gawk
       do: `getline a[NR]` stores under the old NR, and the element exists
       afterwards even when nothing could be read. */
    bawk_held held = {0};
    if (target == BAWK_GETLINE_TARGET_LVALUE)
        held = bawk_lref_hold (c, n->B);

    if (source == BAWK_GETLINE_FILE || source == BAWK_GETLINE_PIPE)
        sv = bawk_eval (c, n->A);
    bawk_lref lv = bawk_lref_release (c, &held, n->B);
    if (source == BAWK_GETLINE_FILE || source == BAWK_GETLINE_PIPE) {
        char sbuf[256];
        const char *key = bawk_val_to_str (&sv, sbuf, sizeof sbuf);
        src = bawk_get_stream (c, key, source == BAWK_GETLINE_PIPE ? 4 : 5);
        bawk_val_free (&sv);
        if (!src) {
            bawk_val_set_num (&r, -1);
            return r;
        }
    }

    char *line = NULL;
    size_t cap = 0;
    /* Plain `getline [VAR]` reads the main input: the next record of the
       current operand, moving on to the next operands (and in BEGIN
       opening the first) as the rules' record loop does. Only this form
       counts NR and FNR; `getline < FILE` and `CMD | getline` leave both
       alone (gawk, mawk). */
    ssize_t rd = source == BAWK_GETLINE_MAIN ? bawk_input_record (c, &line, &cap)
                                             : bawk_read_record (c, src, &line, &cap);
    if (rd < 0) {
        free (line);
        /* POSIX: 1 on a record, 0 at end of file, -1 on an error. A failed
           read of the main input drops that file so the next read opens
           the next operand; it does not abort the program. */
        if (c->read_errno) {
            c->read_errno = 0;
            if (source == BAWK_GETLINE_MAIN)
                bawk_input_close (c);
            bawk_val_set_num (&r, -1);
            return r;
        }
        bawk_val_set_num (&r, c->fatal_flag ? -1 : 0);
        return r;
    }

    if (target == BAWK_GETLINE_TARGET_LVALUE) {
        bawk_val v = {0};
        bawk_val_set_field (c, &v, line, (size_t) rd);
        bawk_lref_set (c, &lv, v);
    } else if (target == BAWK_GETLINE_TARGET_SCALAR)
        bawk_set_scalar_from_getline (c, n->sval, line, (size_t) rd);
    else
        bawk_set_record (c, line, (size_t) rd);

    free (line);
    bawk_val_set_num (&r, 1);
    return r;
}

/* Does the string (ignoring surrounding blanks) parse fully as a number? */
static int
bawk_str_looks_numeric (const bawk_val *v)
{
    const char *s = v->s, *lim = s + v->len;
    while (s < lim && (*s==' '||*s=='\t'||*s=='\n')) s++;
    if (s >= lim) return 0;
    /* mawk treats out-of-range fields as text. Its field whitespace is
       limited to the three characters skipped above, unlike strtod's. */
    if (v->strnum == BAWK_MAWK_FIELD) {
        if (isspace ((unsigned char) *s)) return 0;
        errno = 0;
    }
    const char *end = NULL;
    bawk_strtod (s, &end);
    if (end == s || (v->strnum == BAWK_MAWK_FIELD && errno == ERANGE)) return 0;
    while (end < lim && (*end==' '||*end=='\t'||*end=='\n')) end++;
    return end == lim;
}

/* POSIX comparison typing: a number, an uninitialized value, or a numeric
   string (input data that looks numeric) is numeric. Two numeric operands
   compare as numbers; anything else, including a string constant such as
   "10", compares as strings. */
static int
bawk_val_numeric (const bawk_val *v)
{
    if (v->have_n || !v->s || v->strnum == BAWK_UNINIT) return 1;
    return v->strnum && bawk_str_looks_numeric (v);
}

/* Some mktime implementations ignore an explicit seasonal offset or
   reject a missing wall time. Find a nearby example of the requested
   season and interpret the requested civil clock with that offset. */
static time_t
bawk_local_time (struct tm request)
{
    struct tm tm = request, local;
    time_t ts = mktime (&tm);
    if (request.tm_isdst < 0) {
        if (ts == (time_t) -1) bd_dst_gap_forward (&request, &ts);
        return ts;
    }
    int dst = request.tm_isdst > 0;
    if (ts != (time_t) -1 && localtime_r (&ts, &local) && local.tm_isdst == dst)
        return ts;
    request.tm_isdst = 0;
    time_t wall = timegm (&request);
    for (int i = 0; i <= 13; ++i) {
        for (int direction = -1; direction <= 1; direction += 2) {
            time_t sample = wall + direction * i * 14 * 86400;
            if (localtime_r (&sample, &local) && local.tm_isdst == dst)
                return wall - (timegm (&local) - sample);
        }
    }
    return ts;
}

/* In UTC mode Debian awk prints GMT for %Z. Its %s interprets the
   broken-down clock as local standard time, including under UTC mode.
   Preserve escaped percent signs and leave other directives to libc. */
static char *
bawk_zone_format (const char *fmt, const struct tm *tm, int utc)
{
    if (!strstr (fmt, "%Z") && !(utc && strstr (fmt, "%s"))) return NULL;
    char buf[256], epoch[32];
    const char *zone = utc ? "GMT" : bd_zone_display (tm, 0, buf, sizeof buf);
    if (!zone) return NULL;
    if (utc && strstr (fmt, "%s"))
        snprintf (epoch, sizeof epoch, "%lld", (long long) bawk_local_time (*tm));
    size_t size = strlen (fmt) + 1;
    for (const char *p = fmt; *p; ++p) {
        if (*p != '%' || !p[1]) continue;
        ++p;
        const char *v = *p == 'Z' ? zone : utc && *p == 's' ? epoch : NULL;
        if (!v) continue;
        size_t len = strlen (v);
        if (len > SIZE_MAX - size) return NULL;
        size += len;
    }
    char *result = xmalloc (size), *dst = result;
    while (*fmt) {
        if (*fmt == '%' && fmt[1]) {
            const char *v = fmt[1] == 'Z' ? zone : utc && fmt[1] == 's' ? epoch : NULL;
            if (v) {
                size_t len = strlen (v);
                memcpy (dst, v, len);
                dst += len;
                fmt += 2;
                continue;
            }
            *dst++ = *fmt++;
        }
        *dst++ = *fmt++;
    }
    *dst = 0;
    return result;
}

/* Numeric input keeps its numeric truth value. A literal string such as
   "0" is true because it contains a byte. */
static int
bawk_val_true (bawk_val *v)
{
    return bawk_val_numeric (v) ? bawk_val_to_num (v) != 0 : v->len != 0;
}

static int
bawk_both_numeric (bawk_val *a, bawk_val *b)
{
    return bawk_val_numeric (a) && bawk_val_numeric (b);
}

static BAWK_OWN_FRAME bawk_val
bawk_eval_ident (bawk_ctx *c, bawk_node *n)
{
    bawk_val r = {0};
    switch ((bawk_special_id) bawk_n_op (n)) {
        case BAWK_SPECIAL_NR: return bawk_counter_read (&c->NR);
        case BAWK_SPECIAL_FNR: return bawk_counter_read (&c->FNR);
        case BAWK_SPECIAL_NF: return bawk_nf_read (c);
        case BAWK_SPECIAL_FS: bawk_val_set_mem (&r, c->FS ? c->FS : " ", c->FS ? c->FSlen : 1); return r;
        case BAWK_SPECIAL_OFS: bawk_val_set_mem (&r, c->OFS ? c->OFS : " ", c->OFS ? c->OFSlen : 1); return r;
        case BAWK_SPECIAL_SUBSEP: bawk_val_set_mem (&r, c->SUBSEP ? c->SUBSEP : "\034", c->SUBSEP ? c->SUBSEPlen : 1); return r;
        case BAWK_SPECIAL_CONVFMT: bawk_val_set_str (&r, c->CONVFMT ? c->CONVFMT : "%.6g"); return r;
        case BAWK_SPECIAL_OFMT: bawk_val_set_str (&r, c->OFMT ? c->OFMT : "%.6g"); return r;
        case BAWK_SPECIAL_ORS: bawk_val_set_mem (&r, c->ORS ? c->ORS : "\n", c->ORS ? c->ORSlen : 1); return r;
        case BAWK_SPECIAL_FILENAME: bawk_val_set_str (&r, c->FILENAME ? c->FILENAME : ""); return r;
        case BAWK_SPECIAL_RSTART: bawk_val_set_num (&r, (double) c->RSTART); return r;
        case BAWK_SPECIAL_RLENGTH: bawk_val_set_num (&r, (double) c->RLENGTH); return r;
        case BAWK_SPECIAL_NONE: break;
    }
    bawk_var *v = bawk_node_scalar (c, n);
    if (!bawk_array_as_scalar (c, v, n->sval)) bawk_val_read (&r, &v->val);
    return r;
}

static BAWK_OWN_FRAME bawk_val
bawk_eval_index (bawk_ctx *c, bawk_node *n)
{
    bawk_val r = {0};
    bawk_var *v = bawk_as_array (bawk_node_var (c, n));
    bawk_elem *e = bawk_eval_element (c, v, n->A, 1);
    if (e) bawk_val_read (&r, &e->val);
    else bawk_val_set_str (&r, "");
    return r;
}

/* gawk's fatal error for a zero divisor at run time: "awk: LOC: fatal:
   division by zero attempted[ in `OP']", with "(FILENAME=F FNR=N) " before
   "fatal" once input has been read (FNR > 0). The program stops, END rules
   are skipped and the status is 2. */
static void
bawk_div_zero_fatal (bawk_ctx *c, size_t off, const char *what)
{
    char loc[512];
    double fnr = bawk_val_to_num (&c->FNR);
    bawk_srcloc (off, loc, sizeof loc);
    /* Output printed so far comes first, as gawk flushes it. */
    if (c->out) fflush (c->out);
    fflush (stdout);
    if (fnr > 0)
        builtin_error ("%s: (FILENAME=%s FNR=%ld) fatal: division by zero attempted%s", loc,
                       c->FILENAME && *c->FILENAME ? c->FILENAME : "-", (long) fnr, what);
    else
        builtin_error ("%s: fatal: division by zero attempted%s", loc, what);
    c->exit_flag = 1;
    c->exit_code = 2;
    c->fatal_flag = 1;
}

/* Debian mawk prints a minus sign on NaNs produced by invalid arithmetic.
   Keep the sign of an existing NaN, including one negated by the program. */
static double
bawk_math_result (double v, double a, double b)
{
    return isnan (v) && bawk_lex_mawk && !isnan (a) && !isnan (b) ? -NAN : v;
}

static BAWK_OWN_FRAME bawk_val
bawk_eval_assign (bawk_ctx *c, bawk_node *n)
{
    bawk_val r = {0};
    /* mawk finds the element or field to assign to before it evaluates the
       value, gawk after: a[++i] = i ":" differs. */
    bawk_held held = {0};
    if (c->mawk) held = bawk_lref_hold (c, bawk_n_lhs (n));
    bawk_val rhs = bawk_eval (c, bawk_n_rhs (n));
    int op = (int) n->nval;
    bawk_lref ref = c->mawk ? bawk_lref_release (c, &held, bawk_n_lhs (n)) : bawk_lref_resolve (c, bawk_n_lhs (n));
    if (op == T_ASSIGN) {
        int counter = ref.kind == BAWK_LREF_SLOT && !ref.special
                      && (ref.slot == &c->NR || ref.slot == &c->FNR);
        bawk_val assigned = {0};
        if (counter) assigned = bawk_val_copy (&rhs);
        bawk_lref_set (c, &ref, rhs);
        return counter ? assigned : bawk_lref_get (c, &ref);
    }
    bawk_val cur = bawk_lref_get (c, &ref);
    double a = bawk_val_to_num (&cur);
    double b = bawk_val_to_num (&rhs);
    double v = a;
    switch (op) {
        case T_PLUSEQ:  v = a + b; break;
        case T_MINUSEQ: v = a - b; break;
        case T_MULEQ:   v = a * b; break;
        case T_DIVEQ:   if (b == 0 && !c->mawk) { bawk_div_zero_fatal (c, n->src_off, " in `/='"); v = 0; } else v = a / b; break;
        case T_MODEQ:   if (b == 0 && !c->mawk) { bawk_div_zero_fatal (c, n->src_off, " in `%='"); v = 0; } else v = fmod (a, b); break;
        case T_POWEQ:   v = pow (a, b); break;
    }
    v = bawk_math_result (v, a, b);
    bawk_val nv = {0};
    bawk_val_set_num (&nv, v);
    bawk_val_free (&cur);
    bawk_val_free (&rhs);
    bawk_lref_set (c, &ref, nv);
    bawk_val_set_num (&r, v);
    return r;
}

static BAWK_OWN_FRAME bawk_val
bawk_eval_binop (bawk_ctx *c, bawk_node *n)
{
    bawk_val r = {0};
    int op = bawk_n_op (n);
    if (op == BAWK_BINOP_AND) {
        bawk_val a = bawk_eval (c, bawk_n_lhs (n));
        int t = bawk_val_true (&a);
        bawk_val_free (&a);
        if (!t) { bawk_val_set_num (&r, 0); return r; }
        bawk_val b = bawk_eval (c, bawk_n_rhs (n));
        int u = bawk_val_true (&b);
        bawk_val_free (&b);
        bawk_val_set_num (&r, u ? 1 : 0);
        return r;
    }
    if (op == BAWK_BINOP_OR) {
        bawk_val a = bawk_eval (c, bawk_n_lhs (n));
        int t = bawk_val_true (&a);
        bawk_val_free (&a);
        if (t) { bawk_val_set_num (&r, 1); return r; }
        bawk_val b = bawk_eval (c, bawk_n_rhs (n));
        int u = bawk_val_true (&b);
        bawk_val_free (&b);
        bawk_val_set_num (&r, u ? 1 : 0);
        return r;
    }
    bawk_val A = bawk_eval (c, bawk_n_lhs (n));
    bawk_val B = bawk_eval (c, bawk_n_rhs (n));
    if (op == BAWK_BINOP_CONCAT) {
        char ab[64], bb[64]; size_t ll, rl;
        const char *as = bawk_val_to_strl (&A, ab, sizeof ab, &ll);
        const char *bs = bawk_val_to_strl (&B, bb, sizeof bb, &rl);
        if (ll > SIZE_MAX - rl - 1) { fatal_error ("awk: string too large"); abort (); }
        char *m = xmalloc (ll + rl + 1);
        memcpy (m, as, ll); memcpy (m + ll, bs, rl); m[ll + rl] = '\0';
        free (r.s);
        r.s = m; r.len = ll + rl; r.have_n = 0; r.strnum = 0;
    } else if (op == BAWK_BINOP_ADD || op == BAWK_BINOP_SUB
            || op == BAWK_BINOP_MUL || op == BAWK_BINOP_DIV
            || op == BAWK_BINOP_MOD || op == BAWK_BINOP_POW) {
        double a = bawk_val_to_num (&A), b = bawk_val_to_num (&B), v = 0;
        switch (op) {
            case BAWK_BINOP_ADD: v = a + b; break;
            case BAWK_BINOP_SUB: v = a - b; break;
            case BAWK_BINOP_MUL: v = a * b; break;
            case BAWK_BINOP_DIV: if (b == 0 && !c->mawk) { bawk_div_zero_fatal (c, n->src_off, ""); v = 0; } else v = a / b; break;
            case BAWK_BINOP_MOD: if (b == 0 && !c->mawk) { bawk_div_zero_fatal (c, n->src_off, " in `%'"); v = 0; } else v = fmod (a, b); break;
            case BAWK_BINOP_POW: v = pow (a, b); break;
        }
        bawk_val_set_num (&r, bawk_math_result (v, a, b));
    } else {
        int both_n = bawk_both_numeric (&A, &B);
        int cmp;
        if (both_n) {
            double a = bawk_val_to_num (&A), b = bawk_val_to_num (&B);
            cmp = (a < b) ? -1 : (a > b) ? 1 : 0;
        } else {
            char ab[64], bb[64]; size_t al, bl;
            const char *as = bawk_val_to_strl (&A, ab, sizeof ab, &al);
            const char *bs = bawk_val_to_strl (&B, bb, sizeof bb, &bl);
            cmp = bawk_memcmp2 (as, al, bs, bl);
        }
        int t = 0;
        switch (op) {
            case BAWK_BINOP_EQ: t = (cmp == 0); break;
            case BAWK_BINOP_NE: t = (cmp != 0); break;
            case BAWK_BINOP_LT: t = (cmp <  0); break;
            case BAWK_BINOP_LE: t = (cmp <= 0); break;
            case BAWK_BINOP_GT: t = (cmp >  0); break;
            case BAWK_BINOP_GE: t = (cmp >= 0); break;
        }
        bawk_val_set_num (&r, t);
    }
    bawk_val_free (&A); bawk_val_free (&B);
    return r;
}

/* A pipe whose reader is gone ends the program at the next print. */
static int
bawk_print_ends (bawk_ctx *c)
{
    if (!bawk_pipe_broken || c->fatal_flag) return 0;
    /* mawk dies of the signal; gawk reports the error. */
    for (size_t i = 0; i < c->n_streams && !c->mawk; i++)
        if (c->streams[i].op == 3 && ferror (c->streams[i].fp)) {
            char loc[512];
            bawk_srcloc (c->cur_off, loc, sizeof loc);
            builtin_error ("%s: fatal: print to \"%s\" failed: %s", loc, c->streams[i].key, strerror (EPIPE));
            break;
        }
    c->exit_flag = c->fatal_flag = 1;
    c->exit_code = c->mawk ? 128 + SIGPIPE : 2;
    return 1;
}

/* The COUNT arguments of a print or printf, and the name behind its '>' or '|'
   in TARGET: gawk evaluates the name first, mawk the arguments. */
static bawk_val *
bawk_print_args (bawk_ctx *c, bawk_node *n, int *count, bawk_val *target)
{
    int named = n->nval && n->B, i = 0;
    *count = 0;
    if (named && !c->mawk) *target = bawk_eval (c, n->B);
    for (bawk_node *p = n->A; p; p = p->next) ++*count;
    bawk_val *vals = *count ? bawk_calloc ((size_t) *count, sizeof *vals) : NULL;
    for (bawk_node *p = n->A; p; p = p->next) vals[i++] = bawk_eval (c, p->A);
    if (named && c->mawk) *target = bawk_eval (c, n->B);
    return vals;
}

/* The stream for TARGET (freed), opened only now: an argument may have closed
   it. NULL after a fatal error or an exit, also one in the arguments. */
static FILE *
bawk_print_stream (bawk_ctx *c, bawk_node *n, bawk_val *target)
{
    FILE *out = NULL;
    if (c->fatal_flag || c->exit_flag) ;
    else if (!(n->nval && n->B)) out = c->out;
    else {
        char buf[256];
        const char *name = bawk_val_to_str (target, buf, sizeof buf);
        out = bawk_get_stream (c, name, (int) n->nval);
        if (!out) {
            int err = errno;
            if (c->mawk)
                builtin_error ("cannot open \"%s\" for output (%s)", name, strerror (err));
            else {
                char loc[512];
                bawk_srcloc (c->cur_off, loc, sizeof loc);
                builtin_error ("%s: fatal: cannot redirect to `%s': %s", loc, name, strerror (err));
            }
            c->exit_flag = c->fatal_flag = 1;
            c->exit_code = 2;
        }
    }
    bawk_val_free (target);
    return out;
}

/* After a print or printf to standard output: flush it for -W interactive
   or stdbuf -o0, and stop the program at the first failed write, as gawk
   and mawk do, instead of reading the rest of an unbounded input (a closed
   pipe with SIGPIPE ignored). Nothing is reported here; awk_builtin and
   the shell report the failure as they do when it surfaces at the end. */
static void
bawk_stdout_sent (bawk_ctx *c)
{
    if (c->interactive || c->out_unbuffered) fflush (stdout);
    if (ferror (stdout) && !bawk_stdout_errno) {
        bawk_stdout_errno = errno ? errno : EIO;
        c->exit_flag = c->fatal_flag = 1;
    }
}

static void
bawk_output_sent (bawk_ctx *c, FILE *out)
{
    if (out == stdout) {
        bawk_stdout_sent (c);
        return;
    }
    if (!c->mawk || !ferror (out)) return;
    int err = errno ? errno : EIO;
    for (size_t i = 0; i < c->n_streams; i++) {
        struct bawk_stream *s = &c->streams[i];
        if (s->fp != out || (s->op != 1 && s->op != 2)) continue;
        s->write_errno = err;
        c->exit_code = 2;
        c->fatal_flag = c->exit_flag = 1;
        break;
    }
}

/* OFS or ORS: the LEN bytes at S, or the byte USUAL when S is unset. */
static inline void
bawk_put_separator (const char *s, size_t len, char usual, FILE *out)
{
    if (!s || len == 1) putc_unlocked (s ? *s : usual, out);
    else fwrite_unlocked (s, 1, len, out);
}

static BAWK_OWN_FRAME bawk_val
bawk_eval_print (bawk_ctx *c, bawk_node *n)
{
    bawk_val r = {0}, target = {0};
    int nargs;
    if (bawk_print_ends (c)) return r;
    /* Every argument is evaluated before anything is written, so a fatal error
       in one (division by zero) prints nothing, as in gawk, and one that reads
       an argument OFS=x of the command line counts for this print. */
    bawk_val *vals = bawk_print_args (c, n, &nargs, &target);
    FILE *out = bawk_print_stream (c, n, &target);
    if (out && !n->A && c->fld[0].s) fwrite_unlocked (c->fld[0].s, 1, c->fld[0].len, out);
    for (int i = 0; i < nargs; i++) {
        bawk_val *v = &vals[i];
        if (out) {
            if (i) bawk_put_separator (c->OFS, c->OFSlen, ' ', out);
            char b[64]; size_t sl = 0;
            const char *s = (!v->s && v->have_n)
                ? bawk_num_to_str (v->n, bawk_ofmt, b, sizeof b)
                : bawk_val_to_strl (v, b, sizeof b, &sl);
            if (!v->s && v->have_n) sl = strlen (s);
            fwrite_unlocked (s, 1, sl, out);
        }
        bawk_val_free (v);
    }
    free (vals);
    if (!out) return r;
    bawk_put_separator (c->ORS, c->ORSlen, '\n', out);
    bawk_output_sent (c, out);
    return r;
}

static BAWK_OWN_FRAME bawk_val
bawk_eval_printf (bawk_ctx *c, bawk_node *n)
{
    bawk_val r = {0}, target = {0};
    int nargs;
    if (!n->A) {
        bawk_missing_format_arg (c, c->out, NULL, NULL, 0);
        return r;
    }
    if (bawk_print_ends (c)) return r;
    bawk_val *vals = bawk_print_args (c, n, &nargs, &target);
    FILE *out = bawk_print_stream (c, n, &target);
    if (out) {
        char b[64]; size_t fl, rl = 0;
        const char *fmt = bawk_val_to_strl (&vals[0], b, sizeof b, &fl);
        char *res = bawk_format (c, out, fmt, fl, vals + 1, nargs - 1, &rl, 0);
        if (res) fwrite (res, 1, rl, out);
        bawk_output_sent (c, out);
        free (res);
    }
    for (int i = 0; i < nargs; i++) bawk_val_free (&vals[i]);
    free (vals);
    return r;
}

static BAWK_OWN_FRAME bawk_val
bawk_eval_if (bawk_ctx *c, bawk_node *n)
{
    bawk_val r = {0};
    bawk_val cv = bawk_eval (c, bawk_n_cond (n));
    int t = bawk_val_true (&cv);
    bawk_val_free (&cv);
    if (t) bawk_eval (c, bawk_n_then (n));
    else if (bawk_n_else (n)) bawk_eval (c, bawk_n_else (n));
    return r;
}

static BAWK_OWN_FRAME bawk_val
bawk_eval_while (bawk_ctx *c, bawk_node *n)
{
    bawk_val r = {0};
    int do_while = (int) n->nval;   /* 1 = do-while semantics */
    for (;;) {
        if (!do_while) {
            bawk_val cv = bawk_eval (c, n->A);
            int t = bawk_val_true (&cv);
            bawk_val_free (&cv);
            if (!t) break;
        }
        bawk_val v = bawk_eval (c, n->B);
        bawk_val_free (&v);
        if (c->brk_flag)  { c->brk_flag = 0; break; }
        if (c->cont_flag) { c->cont_flag = 0; }
        if (c->exit_flag || c->next_flag || c->nextfile_flag || c->return_flag) break;
        if (do_while) {
            bawk_val cv = bawk_eval (c, n->A);
            int t = bawk_val_true (&cv);
            bawk_val_free (&cv);
            if (!t) break;
        }
    }
    return r;
}

/* ---- random numbers ---- */

/* rand() gives the numbers that Debian's awk gives for the same srand(), on
   any C library. Both programs use an additive feedback generator: each
   number is the sum of the ones DEG and DEG - SEP places before it, the first
   DEG coming from a multiplicative one. mawk calls glibc's random() (31, 3);
   gawk has its own with 63 terms (63, 1), shuffles the result through a
   table of 512 numbers and takes two of them for one value. */
#define BAWK_RAND_SHUFFLE 512
static struct {
    unsigned r[63];
    int      deg, front, back;
    unsigned shuffle[BAWK_RAND_SHUFFLE], last;
} bawk_rng;

static unsigned
bawk_random_raw (void)
{
    unsigned v = bawk_rng.r[bawk_rng.front] += bawk_rng.r[bawk_rng.back];
    if (++bawk_rng.front == bawk_rng.deg) bawk_rng.front = 0;
    if (++bawk_rng.back == bawk_rng.deg) bawk_rng.back = 0;
    return v >> 1;
}
static unsigned
bawk_random (void)
{
    if (bawk_rng.deg == 31) return bawk_random_raw ();
    unsigned *slot = &bawk_rng.shuffle[bawk_rng.last % BAWK_RAND_SHUFFLE];
    bawk_rng.last = *slot;
    *slot = bawk_random_raw ();
    return bawk_rng.last;
}
static void
bawk_srand (bawk_ctx *c, double value)
{
    unsigned seed = fabs (value) < 0x1p63 ? (unsigned) (long long) value : 0;
    bawk_rng.deg = c->mawk ? 31 : 63;
    bawk_rng.front = c->mawk ? 3 : 1;
    bawk_rng.back = 0;
    if (!seed) seed = c->mawk ? 1 : 0;
    bawk_rng.r[0] = seed;
    int32_t w = (int32_t) seed;
    for (int i = 1; i < bawk_rng.deg; i++) {
        if (!w) w = 123459876;
        w = 16807 * (w % 127773) - 2836 * (w / 127773);
        if (w < 0) w += 2147483647;
        bawk_rng.r[i] = (unsigned) w;
    }
    if (!c->mawk) {
        for (int i = 0; i < BAWK_RAND_SHUFFLE; i++) bawk_rng.shuffle[i] = bawk_random_raw ();
        bawk_rng.last = bawk_random_raw ();
    }
    for (int i = 0; i < 10 * bawk_rng.deg; i++) bawk_random ();
}
/* mawk seeds from the clock in nanoseconds. */
static double
bawk_clock_seed (void)
{
    struct timespec ts;
    clock_gettime (CLOCK_REALTIME, &ts);
    return (double) ts.tv_sec * 1e9 + (double) ts.tv_nsec;
}
static double
bawk_rand (bawk_ctx *c)
{
    double v;
    if (c->mawk) return bawk_random () / 2147483647.0;
    do {
        double low = bawk_random () / 2147483648.0;
        v = 0.5 + (low + bawk_random ()) / 2147483648.0;
        v -= 0.5;
    } while (v >= 1);
    return v;
}

static BAWK_OWN_FRAME bawk_val
bawk_eval_for (bawk_ctx *c, bawk_node *n)
{
    bawk_val r = {0};
    if (n->A) { bawk_val v = bawk_eval (c, n->A); bawk_val_free (&v); }
    for (;;) {
        if (n->B) {
            bawk_val cv = bawk_eval (c, n->B);
            int t = bawk_val_true (&cv);
            bawk_val_free (&cv);
            if (!t) break;
        }
        bawk_val v = bawk_eval (c, n->body);
        bawk_val_free (&v);
        if (c->brk_flag)  { c->brk_flag = 0; break; }
        if (c->cont_flag) { c->cont_flag = 0; }
        if (c->exit_flag || c->next_flag || c->nextfile_flag || c->return_flag) break;
        if (n->C) { bawk_val s = bawk_eval (c, n->C); bawk_val_free (&s); }
    }
    return r;
}

static BAWK_OWN_FRAME bawk_val
bawk_eval_forin (bawk_ctx *c, bawk_node *n)
{
    bawk_val r = {0};
    bawk_var *arr = bawk_lookup_array (c, bawk_n_array_name (n));
    /* The body can delete entries or replace the whole array, so collect the
       keys first. */
    int count = 0;
    bawk_val *keys = bawk_calloc (arr->arr.n + 1, sizeof *keys);
    if (c->mawk && arr->arr.n) {
        bawk_array_stringed (&arr->arr);
        for (size_t i = 0; i <= arr->arr.mask; i++)
            for (bawk_elem *e = arr->arr.by_str[i]; e; e = e->next_str)
                bawk_val_set_mem (&keys[count++], e->key, e->klen);
    } else
        for (bawk_elem *e = arr->arr.first; e; e = e->next)
            bawk_val_set_mem (&keys[count++], e->key, e->klen);

    for (int i = 0; i < count; i++) {
        bawk_var *kv = bawk_node_scalar (c, n);
        bawk_val_free (&kv->val);
        kv->val = keys[i];
        keys[i] = (bawk_val){0};
        bawk_val v = bawk_eval (c, n->C);
        bawk_val_free (&v);
        if (c->brk_flag)  { c->brk_flag = 0; break; }
        if (c->cont_flag) { c->cont_flag = 0; }
        if (c->exit_flag || c->next_flag || c->nextfile_flag || c->return_flag) break;
    }
    for (int i = 0; i < count; i++) bawk_val_free (&keys[i]);
    free (keys);
    return r;
}

/* The subscript of a[e1, e2, ...]: the values joined by SUBSEP, as a
   malloc'd string of *LENP bytes (NUL bytes in the values are kept). */
static char *
bawk_eval_subscript_key (bawk_ctx *c, bawk_node *head, size_t *lenp)
{
    const char *subsep = c->SUBSEP ? c->SUBSEP : "\034";
    size_t sslen = c->SUBSEP ? c->SUBSEPlen : 1;
    size_t cap = 64, len = 0;
    char *skey = xmalloc (cap);
    if (!skey) return NULL;
    skey[0] = '\0';
    for (bawk_node *p = head; p; p = p->next) {
        bawk_val kv = bawk_eval (c, p);
        char tmp[64]; size_t kl;
        const char *ks = bawk_val_to_strl (&kv, tmp, sizeof tmp, &kl);
        size_t need = len + kl + (p != head ? sslen : 0) + 1;
        if (need > cap) {
            while (cap < need) cap *= 2;
            char *ns = xrealloc (skey, cap);
            if (!ns) { free (skey); bawk_val_free (&kv); return NULL; }
            skey = ns;
        }
        if (p != head) { memcpy (skey + len, subsep, sslen); len += sslen; }
        memcpy (skey + len, ks, kl); len += kl; skey[len] = '\0';
        bawk_val_free (&kv);
    }
    *lenp = len;
    return skey;
}

static void
bawk_array_clear (bawk_var *v)
{
    bawk_array_free (&v->arr);
    v->is_array = 1;
}

static void
bawk_split_put (bawk_ctx *c, bawk_var *arr, int index, const char *piece, size_t len)
{
    bawk_val *slot = bawk_array_slot_int (c, arr, index, 1);
    if (slot) bawk_val_set_field (c, slot, piece, len);
}

/* The element of V that the subscript HEAD names, or NULL if there is none
   and CREATE is 0. */
static bawk_elem *
bawk_eval_element (bawk_ctx *c, bawk_var *v, bawk_node *head, int create)
{
    size_t len;
    char *key;
    bawk_elem *e;
    if (!v->is_array && (v->val.have_n || (v->val.s && v->val.strnum != BAWK_UNINIT))) {
        /* mawk found this while it read the program. */
        char loc[512];
        if (c->fatal_flag) return NULL;
        bawk_srcloc (c->cur_off, loc, sizeof loc);
        fflush (stdout);
        builtin_error ("%s: fatal: attempt to use scalar %s`%s' as an array", loc,
                       *v->name == '\001' ? "parameter " : "", bawk_shown_name (v->name));
        c->exit_code = 2;
        c->fatal_flag = c->exit_flag = 1;
        return NULL;
    }
    if (c->mawk && !head->next) {
        bawk_val kv = bawk_eval (c, head);
        if (!kv.s && kv.have_n && kv.n > INT_MIN && kv.n < INT_MAX && kv.n == (int) kv.n)
            e = bawk_array_find_int (&v->arr, (int) kv.n, create);
        else {
            char tmp[64];
            const char *ks = bawk_val_to_strl (&kv, tmp, sizeof tmp, &len);
            e = bawk_array_find (&v->arr, ks, len, create);
        }
        bawk_val_free (&kv);
    } else {
        if (!(key = bawk_eval_subscript_key (c, head, &len))) return NULL;
        e = bawk_array_find (&v->arr, key, len, create);
        free (key);
    }
    v->is_array = 1;
    return e;
}

static BAWK_OWN_FRAME bawk_val
bawk_eval_delete (bawk_ctx *c, bawk_node *n)
{
    bawk_val r = {0};
    bawk_var *v = bawk_as_array (bawk_node_var (c, n));
    bawk_elem *e;
    if (!n->A) bawk_array_clear (v);
    else if ((e = bawk_eval_element (c, v, n->A, 0))) bawk_array_remove (&v->arr, e);
    return r;
}

static BAWK_OWN_FRAME bawk_val
bawk_eval_inarray (bawk_ctx *c, bawk_node *n)
{
    bawk_val r = {0};
    bawk_var *v = bawk_as_array (bawk_node_var (c, n));
    bawk_val_set_num (&r, bawk_eval_element (c, v, n->A, 0) ? 1.0 : 0.0);
    return r;
}

/* The status for exit V. Like any status it is taken modulo 256; a value that
   no long holds counts as the nearest one in mawk and as 0 in gawk. */
static int
bawk_exit_status (bawk_ctx *c, double v)
{
    if (isnan (v)) return 0;
    if (fabs (v) < 0x1p63) return (int) ((long long) v & 255);
    return !c->mawk ? 0 : v > 0 ? 255 : 1;
}

static BAWK_OWN_FRAME bawk_val
bawk_eval_match (bawk_ctx *c, bawk_node *n)
{
    bawk_val r = {0};
    bawk_val A = bawk_eval (c, n->A);
    char buf[64]; size_t sl;
    const char *s = bawk_val_to_strl (&A, buf, sizeof buf, &sl);
    int ok;
    if (n->B->kind == N_REGEX) {
        ok = (bawk_regexec (&n->B->re, s, sl, 0, NULL) == 0);
    } else {
        bawk_val B = bawk_eval (c, n->B);
        char pb[64]; size_t pl;
        const char *ps = bawk_val_to_strl (&B, pb, sizeof pb, &pl);
        const bawk_regex *re = bawk_runtime_regex (c, ps, pl);
        ok = re && bawk_regexec (re, s, sl, 0, NULL) == 0;
        bawk_val_free (&B);
    }
    if ((int) n->nval == 1) ok = !ok;
    bawk_val_free (&A);
    bawk_val_set_num (&r, ok);
    return r;
}

/* A call of a built-in function. */
static BAWK_OWN_FRAME bawk_val
bawk_eval_builtin (bawk_ctx *c, bawk_node *n)
{
    bawk_val r = {0};
    /* gather args */
    int n_args = 0;
    for (bawk_node *p = n->A; p; p = p->next) n_args++;
    bawk_val *args = bawk_calloc ((size_t) (n_args + 1), sizeof *args);
    int i = 0;
    for (bawk_node *p = n->A; p; p = p->next, i++) {
        /* split's destinations, match's third argument (GNU mode) and
           length(ARRAY) name an array, which has no value to read. */
        if (p->A->kind == N_IDENT
            && ((n->builtin_id == BFN_SPLIT && (i == 1 || i == 3))
                || (n->builtin_id == BFN_MATCH && i == 2)
                || (n->builtin_id == BFN_LENGTH
                    && bawk_lookup_array (c, p->A->sval)->is_array)))
            continue;
        /* The target of sub and gsub is found once, below: a[i++]. */
        if (i == 2 && (n->builtin_id == BFN_SUB || n->builtin_id == BFN_GSUB)
            && (p->A->kind == N_IDENT || p->A->kind == N_INDEX || p->A->kind == N_DOLLAR))
            continue;
        args[i] = bawk_eval (c, p->A);
    }
    /* A fatal error in an argument: do not make the call (system()
       would run a command built from the missing value). */
    if (c->fatal_flag) {
        for (int j = 0; j < n_args; j++) bawk_val_free (&args[j]);
        free (args);
        return r;
    }
    switch (n->builtin_id) {
        case BFN_LENGTH: {
            if (n_args == 0) { bawk_val_set_num (&r, (double) bawk_mb_count (c->fld[0].s, c->fld[0].len)); break; }
            /* length(array) returns the element count. Detect an array
               argument from the AST (the evaluated value can't tell us). */
            bawk_node *arg0 = n->A ? n->A->A : NULL;
            if (arg0 && arg0->kind == N_IDENT) {
                bawk_var *v = bawk_lookup_array (c, arg0->sval);
                if (v && v->is_array) { bawk_val_set_num (&r, (double) v->arr.n); break; }
            }
            char b[64]; size_t sl;
            const char *ls = bawk_val_to_strl (&args[0], b, sizeof b, &sl);
            bawk_val_set_num (&r, (double) bawk_mb_count (ls, sl));
            break;
        }
        case BFN_SUBSTR: {
            char b[64]; size_t slen;
            const char *s = bawk_val_to_strl (&args[0], b, sizeof b, &slen);
            long long sl = (long long) bawk_mb_count (s, slen);
            /* Clamp inputs through double to avoid signed-int overflow on
               attacker-controlled arguments (e.g. INT_MIN start). */
            double dstart = bawk_val_to_num (&args[1]);
            double dlen = (n_args >= 3) ? bawk_val_to_num (&args[2]) : (double) sl;
            if (isnan (dstart)) dstart = 0;
            if (isnan (dlen)) dlen = 0;
            if (c->mawk) {
                dstart = bawk_int32 (dstart);
                if (n_args >= 3) dlen = bawk_int32 (dlen);
            }
            if (dstart < -1e15) dstart = -1e15;
            if (dstart > 1e15)  dstart = 1e15;
            int neg_len = dlen < 0;
            if (dlen < -1e15) dlen = -1e15;
            if (dlen > 1e15) dlen = 1e15;
            long long start = (long long) dstart;
            long long len = (long long) dlen;
            /* A negative length is empty, except that mawk first
               lengthens it when the start is below 1 (see below):
               substr("hello", -4, -1) is "hel". */
            if (neg_len && !(c->mawk && start < 1)) { bawk_val_set_str (&r, ""); break; }
            /* mawk (Debian awk/nawk): a start below 1 lengthens the
               slice by the distance below 1 and takes that many
               characters from the front, so substr("hello", -1, 3)
               is "hell" and an omitted length (the string length)
               makes substr(s, 0) and substr(s, -1) the whole string.
               gawk clamps the start to 1 and keeps the length
               ("hel"). Start and length truncate toward zero.
               Offsets stay in characters (bawk_mb_off). */
            if (c->mawk && start < 1) {
                len = bawk_int32 ((double) (len - start));
                start = 1;
            } else if (start < 1)
                start = 1;
            if (len < 0) len = 0;
            if (start - 1 > sl) { bawk_val_set_str (&r, ""); break; }
            if (start - 1 + len > sl) len = sl - (start - 1);
            if (len < 0) len = 0;
            size_t b0 = bawk_mb_off (s, slen, (size_t) (start - 1));
            size_t b1 = bawk_mb_off (s, slen, (size_t) (start - 1 + len));
            bawk_val_set_mem (&r, s + b0, b1 - b0);
            break;
        }
        case BFN_INDEX: {
            char ab[64], bb[64]; size_t hl, nl;
            const char *hay = bawk_val_to_strl (&args[0], ab, sizeof ab, &hl);
            const char *nd  = bawk_val_to_strl (&args[1], bb, sizeof bb, &nl);
            const char *p = memmem (hay, hl, nd, nl);
            bawk_val_set_num (&r, p ? (double) (bawk_mb_count (hay, (size_t) (p - hay)) + 1) : 0);
            break;
        }
        case BFN_SPRINTF: {
            if (n_args == 0) {
                bawk_missing_format_arg (c, NULL, NULL, NULL, 0);
                break;
            }
            char b[64]; size_t fl; const char *fmt = bawk_val_to_strl (&args[0], b, sizeof b, &fl);
            size_t rl = 0;
            char *res = c->fatal_flag ? NULL : bawk_format (c, NULL, fmt, fl, args + 1, n_args - 1, &rl, c->sprintf_size);
            bawk_val_set_mem (&r, res ? res : "", res ? rl : 0);
            free (res);
            break;
        }
        case BFN_INT: {
            bawk_val_set_num (&r, trunc (bawk_val_to_num (&args[0])));
            break;
        }
        case BFN_SQRT: case BFN_SIN: case BFN_COS: case BFN_LOG: {
            double a = bawk_val_to_num (&args[0]);
            double v = n->builtin_id == BFN_SQRT ? sqrt (a)
                     : n->builtin_id == BFN_SIN ? sin (a)
                     : n->builtin_id == BFN_COS ? cos (a) : log (a);
            bawk_val_set_num (&r, bawk_math_result (v, a, 0));
            break;
        }
        case BFN_EXP:  bawk_val_set_num (&r, exp  (bawk_val_to_num (&args[0]))); break;
        case BFN_ATAN2:
            bawk_val_set_num (&r, atan2 (bawk_val_to_num (&args[0]),
                                         bawk_val_to_num (&args[1])));
            break;
        case BFN_RAND:
            bawk_val_set_num (&r, bawk_rand (c));
            break;
        case BFN_SRAND: {
            /* Returns the previous seed. mawk keeps the number given,
               gawk its whole part. */
            double prev = c->random_seed;
            double seed = n_args >= 1 ? bawk_val_to_num (&args[0])
                        : c->mawk ? bawk_clock_seed () : (double) time (NULL);
            if (!c->mawk) seed = fabs (seed) < 0x1p63 ? (double) (long long) seed : -0x1p63;
            bawk_srand (c, seed);
            c->random_seed = seed;
            bawk_val_set_num (&r, prev);
            break;
        }
        case BFN_CLOSE: {
            if (n_args < 1) { bawk_val_set_num (&r, -1); break; }
            char b[256];
            const char *key = bawk_val_to_str (&args[0], b, sizeof b);
            /* gawk synchronizes regular output before closing; with mawk
               what a closed command prints comes first. */
            if (!bawk_lex_mawk) fflush (stdout);
            bawk_val_set_num (&r, (double) bawk_close_stream_key (c, key));
            break;
        }
        case BFN_FFLUSH: {
            int rc;
            if (n_args == 0) {
                if (c->mawk) { bawk_flush_output (stdout, 0); rc = 0; }
                else rc = fflush (NULL);
            } else {
                char b[256];
                const char *key = bawk_val_to_str (&args[0], b, sizeof b);
                if (*key == '\0') {
                    if (c->mawk) {
                        rc = bawk_flush_output (stdout, 1);
                        if (bawk_fflush_stream_key (c, NULL)) rc = -1;
                    } else rc = fflush (NULL);
                } else if (!strcmp (key, "/dev/stdout"))
                    rc = c->mawk ? bawk_flush_output (stdout, 1) : fflush (stdout);
                else if (!strcmp (key, "/dev/stderr"))
                    rc = c->mawk ? bawk_flush_output (stderr, 1) : fflush (stderr);
                else rc = bawk_fflush_stream_key (c, key);
            }
            bawk_val_set_num (&r, rc == 0 ? 0 : -1);
            break;
        }
        case BFN_SYSTIME: {
            bawk_val_set_num (&r, (double) time (NULL));
            break;
        }
        case BFN_STRFTIME: {
            const char *fmt = "%a %b %e %H:%M:%S %Z %Y";
            char fb[128];
            time_t ts = time (NULL);
            if (n_args >= 1) {
                fmt = bawk_val_to_str (&args[0], fb, sizeof fb);
            }
            if (n_args >= 2)
                ts = (time_t) bawk_val_to_num (&args[1]);
            struct tm tmv;
            char out[256];
            int utc = n_args >= 3 && bawk_val_true (&args[2]);
            if (!(utc ? gmtime_r (&ts, &tmv) : localtime_r (&ts, &tmv))) {
                bawk_val_set_str (&r, "");
                break;
            }
            char *zfmt = bawk_zone_format (fmt, &tmv, utc);
            if (strftime (out, sizeof out, zfmt ? zfmt : fmt, &tmv) == 0)
                bawk_val_set_str (&r, "");
            else
                bawk_val_set_str (&r, out);
            free (zfmt);
            break;
        }
        case BFN_MKTIME: {
            if (n_args < 1) { bawk_val_set_num (&r, -1); break; }
            char mb[128];
            const char *s = bawk_val_to_str (&args[0], mb, sizeof mb);
            int y = 0, mo = 0, d = 0, h = 0, mi = 0, se = 0, dst = -1;
            int got = sscanf (s, "%d %d %d %d %d %d %d",
                              &y, &mo, &d, &h, &mi, &se, &dst);
            if (got < 6) { bawk_val_set_num (&r, -1); break; }
            struct tm tmv;
            memset (&tmv, 0, sizeof tmv);
            tmv.tm_year = y - 1900;
            tmv.tm_mon = mo - 1;
            tmv.tm_mday = d;
            tmv.tm_hour = h;
            tmv.tm_min = mi;
            tmv.tm_sec = se;
            tmv.tm_isdst = dst;
            int utc = n_args >= 2 && bawk_val_true (&args[1]);
            time_t ts = utc ? timegm (&tmv) : bawk_local_time (tmv);
            bawk_val_set_num (&r, ts == (time_t) -1 ? -1.0 : (double) ts);
            break;
        }
        case BFN_TOLOWER: {
            char b[64]; size_t sl;
            const char *s = bawk_val_to_strl (&args[0], b, sizeof b, &sl);
            size_t ol; char *lo = bawk_mb_case (s, sl, 0, &ol);
            bawk_val_set_mem (&r, lo ? lo : s, lo ? ol : sl); free (lo);
            break;
        }
        case BFN_TOUPPER: {
            char b[64]; size_t sl;
            const char *s = bawk_val_to_strl (&args[0], b, sizeof b, &sl);
            size_t ol; char *up = bawk_mb_case (s, sl, 1, &ol);
            bawk_val_set_mem (&r, up ? up : s, up ? ol : sl); free (up);
            break;
        }
        case BFN_SYSTEM: {
            const char *allow = getenv ("BASHAWK_ALLOW_SYSTEM");
            if (allow && strcmp (allow, "0") == 0) {
                builtin_error ("system() refused: BASHAWK_ALLOW_SYSTEM=0");
                bawk_val_set_num (&r, 1);
            } else {
                char b[64]; const char *cmd = bawk_val_to_str (&args[0], b, sizeof b);
                fflush (NULL);      /* gawk/mawk: output precedes the command's */
                /* The command gets the shell's exports, as ENVIRON shows. */
                extern char **environ;
                char **saved_env = environ;
                maybe_make_export_env ();
                environ = export_env;
                int st = bawk_system (cmd);
                environ = saved_env;
                if (st >= 0)
                    st = WIFEXITED (st) ? WEXITSTATUS (st) : 256 + WTERMSIG (st);
                bawk_val_set_num (&r, (double) st);
            }
            break;
        }
        case BFN_GENSUB:
        case BFN_GSUB:
        case BFN_SUB: {
            /* gensub returns a new string. Only sub and gsub write
               through an lvalue and return a substitution count. */
            int gen = n->builtin_id == BFN_GENSUB;
            if (n_args < (gen ? 3 : 2)) break;
            double which = n->builtin_id == BFN_SUB ? 1 : 0;
            if (gen) {
                char buf[64];
                size_t len;
                const char *how = bawk_val_to_strl (&args[2], buf, sizeof buf, &len);
                if (!len || (*how != 'g' && *how != 'G')) {
                    which = trunc (bawk_val_to_num (&args[2]));
                    if (!(which >= 1)) {
                        char loc[512];
                        bawk_srcloc (n->src_off, loc, sizeof loc);
                        double fnr = bawk_val_to_num (&c->FNR);
                        if (fnr > 0)
                            builtin_error ("%s: (FILENAME=%s FNR=%.0f) warning: gensub: third argument `%s' treated as 1",
                                           loc, c->FILENAME && *c->FILENAME ? c->FILENAME : "-", fnr, how);
                        else
                            builtin_error ("%s: warning: gensub: third argument `%s' treated as 1",
                                           loc, how);
                        which = 1;
                    }
                }
            }
            /* A copy, except of $0, which stays as it is until the result is stored. */
            const char *src; char *copy = NULL; size_t srclen;
            bawk_lref target_ref = {0};
            int have_target = 0;
            if (!gen && n_args >= 3) {
                bawk_node *cell = n->A;
                if (cell) cell = cell->next;
                if (cell) cell = cell->next;
                if (cell && cell->A) {
                    target_ref = bawk_lref_resolve (c, cell->A);
                    have_target = (target_ref.kind != BAWK_LREF_BAD);
                }
            }
            if (gen && n_args >= 4) {
                char sb[64];
                const char *ts = bawk_val_to_strl (&args[3], sb, sizeof sb, &srclen);
                src = copy = bawk_memdup (ts, srclen);
            } else if (have_target) {
                bawk_val tv = bawk_lref_get (c, &target_ref);
                char sb[64];
                const char *ts = bawk_val_to_strl (&tv, sb, sizeof sb, &srclen);
                src = copy = bawk_memdup (ts, srclen);
                bawk_val_free (&tv);
            } else {
                srclen = c->fld[0].len;
                src = c->fld[0].s ? c->fld[0].s : "";
            }
            char rb[64]; size_t repllen;
            const char *replstr = bawk_val_to_strl (&args[1], rb, sizeof rb, &repllen);
            const char *replend = replstr + repllen;
            /* Use the AST node's pre-compiled regex when the first arg
               is a literal /…/ — avoids per-record regcomp in hot loops. */
            bawk_regex *re_p = NULL;
            if (n->A->A->kind == N_REGEX && n->A->A->re_ok) {
                re_p = &n->A->A->re;
            } else {
                char ab[64]; size_t patlen;
                const char *patstr = bawk_val_to_strl (&args[0], ab, sizeof ab, &patlen);
                re_p = bawk_runtime_regex (c, patstr, patlen);
                if (!re_p) { bawk_val_set_num (&r, 0); free (copy); break; }
            }
#define re (*re_p)  /* lets the unchanged body below say `regexec(&re, ...)` */
            /* Text without \ and & goes in as it is. */
            int repl_text = !memchr (replstr, '\\', repllen) && !memchr (replstr, '&', repllen);
            regmatch_t groups[10];
            long count = 0;
            char *out = NULL; size_t olen = 0, ocap = 0;
            size_t off = 0;
            /* Grow `out` to hold at least `need` bytes; on OOM, jump to gsub_oom. */
#define GSUB_GROW(need_n) do { \
    if ((need_n) >= ocap) { \
size_t nc = ocap ? ocap : 64; \
while (nc < (need_n)) { if (nc > SIZE_MAX/2) goto gsub_oom; nc *= 2; } \
char *nb = xrealloc (out, nc); \
if (!nb) goto gsub_oom; \
out = nb; ocap = nc; \
    } \
} while (0)
            int previous_nonempty = 0;
            while (bawk_regexec_groups (&re, src, srclen, off, gen ? 10 : 1, groups) == 0) {
                size_t mso = (size_t) groups[0].rm_so, meo = (size_t) groups[0].rm_eo;
                if (previous_nonempty && mso == off && meo == off) {
                    if (off == srclen) break;
                    size_t step = bawk_mb_clen (src + off, srclen - off);
                    GSUB_GROW (olen + step + 1);
                    memcpy (out + olen, src + off, step);
                    olen += step;
                    off += step;
                    previous_nonempty = 0;
                    continue;
                }
                /* Suppress an adjacent empty match only after an
                   actual replacement, not a skipped occurrence. */
                previous_nonempty = !which && meo > mso;
                GSUB_GROW (olen + (mso - off) + repllen + 1);
                memcpy (out + olen, src + off, mso - off);
                olen += mso - off;
                count++;
                int replace = !which || count == which;
                if (!replace) {
                    GSUB_GROW (olen + (meo - mso) + 1);
                    memcpy (out + olen, src + mso, meo - mso);
                    olen += meo - mso;
                }
                if (replace && repl_text) {     /* there is room, see above */
                    memcpy (out + olen, replstr, repllen);
                    olen += repllen;
                    replace = 0;
                }
                for (const char *rp = replstr; replace && rp < replend; rp++) {
                    if (gen && *rp == '\\' && rp + 1 < replend) {
                        ++rp;
                        if (*rp >= '0' && *rp <= '9') {
                            regmatch_t part = groups[*rp - '0'];
                            if (part.rm_so >= 0) {
                                size_t len = (size_t) (part.rm_eo - part.rm_so);
                                GSUB_GROW (olen + len + 1);
                                memcpy (out + olen, src + part.rm_so, len);
                                olen += len;
                            }
                        } else {
                            GSUB_GROW (olen + 2);
                            out[olen++] = *rp;
                        }
                        continue;
                    }
                    /* mawk and gawk: a run of N backslashes followed
                       by & gives N/2 backslashes, then a literal & when
                       N is odd or the match when N is even. mawk copies
                       a run before any other character (or at the end)
                       as is, so "\\\\" (the string \\) inserts two
                       backslashes and gsub("/", "\\/") gives \/. gawk
                       does the same except that each \\\\ in such a run
                       gives \\ (N=4 -> 2, N=5 -> 3, N=6 -> 4). */
                    if (*rp == '\\') {
                        const char *bs = rp;
                        while (rp < replend && *rp == '\\') rp++;
                        size_t nbs = (size_t) (rp - bs);
                        if (rp < replend && *rp == '&') {
                            GSUB_GROW (olen + nbs / 2 + 1);
                            memset (out + olen, '\\', nbs / 2);
                            olen += nbs / 2;
                            if (nbs % 2) { out[olen++] = '&'; continue; }
                        } else {
                            if (!bawk_lex_mawk) nbs = nbs / 4 * 2 + nbs % 4;
                            GSUB_GROW (olen + nbs + 1);
                            memset (out + olen, '\\', nbs);
                            olen += nbs;
                            rp--;
                            continue;
                        }
                    }
                    if (*rp == '&') {
                        size_t mlen = meo - mso;
                        GSUB_GROW (olen + mlen + 1);
                        memcpy (out + olen, src + mso, mlen);
                        olen += mlen;
                        continue;
                    }
                    GSUB_GROW (olen + 1);
                    out[olen++] = *rp;
                }
                off = meo;
                if (which && count == which) break;
                if (mso == meo) {
                    if (off >= srclen) break;
                    size_t step = bawk_mb_clen (src + off, srclen - off);
                    GSUB_GROW (olen + step + 1);
                    memcpy (out + olen, src + off, step);
                    olen += step;
                    off += step;
                }
            }
            if (!count && !gen) { free (out); free (copy); bawk_val_set_num (&r, 0); break; }
            /* Append rest. */
            size_t restlen = srclen - off;
            GSUB_GROW (olen + restlen + 1);
            memcpy (out + olen, src + off, restlen);
            olen += restlen;
            if (!out) out = bawk_strdup ("");
            goto gsub_done;
        gsub_oom:
            builtin_error ("awk: out of memory in gsub/sub");
            free (out); out = bawk_strdup ("");
            olen = 0; count = 0;
        gsub_done:
#undef GSUB_GROW
            if (out) out[olen] = '\0';
            if (gen) {
                bawk_val_set_mem (&r, out ? out : "", olen);
            } else if (count && have_target) {
                bawk_val nv = {0};
                bawk_val_set_mem (&nv, out ? out : "", out ? olen : 0);
                bawk_lref_set (c, &target_ref, nv);
            } else if (count) {
                bawk_split_record (c, out ? out : "", out ? olen : 0);
                c->fld[0].strnum = 0;
            }
            if (!gen) bawk_val_set_num (&r, (double) count);
            free (out); free (copy);
#undef re
            break;
        }
        case BFN_MATCH: {
            /* Detect a regex-literal /…/ as the second arg and
             * use the AST node's pre-compiled regex directly.
             * Without this, the eager `bawk_eval(c, p->A)` at
             * the top of N_CALL would route N_REGEX through
             * its eval-as-expression path (line 1948-1956),
             * collapsing /re/ to the boolean ($0 ~ /re/) and
             * leaving args[1] holding "1" or "0". The
             * regcomp("1") fallback would then look for the
             * literal digit `1` in $0, producing the
             * RSTART=4/RLENGTH=1 partial-match shape and the
             * /b/-against-"abc" not-found shape that the
             * 2026-05-19 C02 dialect-counterpart strict-parity
             * sweep surfaced. Mirrors the BFN_GSUB/BFN_SUB
             * pattern at lines 2181–2191; the regex-typed
             * arg is `n->A->next->A` (second arg-list cell,
             * its expression node). */
            char ab[64]; size_t sl;
            const char *s = bawk_val_to_strl (&args[0], ab, sizeof ab, &sl);
            bawk_regex *re_p;
            if (n->A->next && n->A->next->A->kind == N_REGEX
                && n->A->next->A->re_ok) {
                re_p = &n->A->next->A->re;
            } else {
                char bb[64]; size_t pl;
                const char *p = bawk_val_to_strl (&args[1], bb, sizeof bb, &pl);
                re_p = bawk_runtime_regex (c, p, pl);
                if (!re_p) { bawk_val_set_num (&r, 0); break; }
            }
            regmatch_t m;
            int rrc = bawk_regexec (re_p, s, sl, 0, &m);
            if (rrc != 0) {
                c->RSTART = 0;
                c->RLENGTH = -1;
                bawk_val_set_num (&r, 0);
            } else {
                c->RSTART = (long) bawk_mb_count (s, (size_t) m.rm_so) + 1;
                c->RLENGTH = (long) bawk_mb_count (s + m.rm_so, (size_t) (m.rm_eo - m.rm_so));
                bawk_val_set_num (&r, (double) c->RSTART);
            }
            break;
        }
        case BFN_SPLIT: {
            /* split(str, arr [, sep [, seps]]) */
            if (n_args < 2) { bawk_val_set_num (&r, 0); break; }
            char ab[64]; size_t sl;
            const char *s = bawk_val_to_strl (&args[0], ab, sizeof ab, &sl);
            const char *send = s + sl;
            /* Need the array name from the AST, not the value. */
            bawk_node *arr_node = n->A->next ? n->A->next->A : NULL;
            if (!arr_node || arr_node->kind != N_IDENT) { bawk_val_set_num (&r, 0); break; }
            bawk_var *arr = bawk_lookup_array (c, arr_node->sval);
            bawk_var *seps = NULL;
            if (n_args == 4) {
                bawk_node *dest = n->A->next->next->next->A;
                if (dest->kind == N_IDENT)
                    seps = bawk_lookup_array (c, dest->sval);
                if (!seps || seps == arr) {
                    char loc[512];
                    bawk_srcloc (n->src_off, loc, sizeof loc);
                    builtin_error ("%s: fatal: split: %s", loc, seps
                                   ? "cannot use the same array for second and fourth args"
                                   : "fourth argument is not an array");
                    c->exit_flag = c->fatal_flag = 1;
                    c->exit_code = 2;
                    break;
                }
            }
            bawk_array_clear (arr);
            if (seps) bawk_array_clear (seps);
            int cnt = 0;
            /* Detect a regex-literal /.../ as the third arg and
             * use the AST node's pre-compiled regex directly.
             * Without this, the eager `bawk_eval(c, p->A)` at
             * the top of N_CALL would route N_REGEX through
             * its eval-as-expression path, collapsing /sep/ to
             * the boolean ($0 ~ /sep/) and leaving args[2]
             * holding "1" or "0", so the split would use the
             * literal `1` or `0` character instead of the
             * intended regex. Mirrors the BFN_GSUB/BFN_SUB and
             * BFN_MATCH handling; the regex-typed arg is
             * `n->A->next->next->A` (third arg-list cell, its
             * expression node). String / variable separator
             * forms fall through to the string-delim paths
             * (whitespace / single-char / regcomp). */
            bawk_node *sep_node = (n_args >= 3 && n->A->next && n->A->next->next)
                                  ? n->A->next->next->A : NULL;
            bawk_regex *re_p = NULL;
            char db[64]; size_t dl = 0;
            const char *delim = NULL;
            if (sep_node && sep_node->kind == N_REGEX && sep_node->re_ok) {
                re_p = &sep_node->re;
            } else {
                if (n_args >= 3) delim = bawk_val_to_strl (&args[2], db, sizeof db, &dl);
                else { delim = c->FS ? c->FS : " "; dl = c->FS ? c->FSlen : 1; }
            }
            if (re_p) {
                ;
            } else if (!dl) {
                /* Empty FS: one element per character. awk is
                   byte-oriented, so each byte becomes a field (matches
                   GNU awk for single-byte/ASCII text). */
                for (const char *p = s; p < send; ) {
                    size_t k = bawk_mb_clen (p, (size_t) (send - p));
                    if (seps && cnt) bawk_split_put (c, seps, cnt, "", 0);
                    bawk_split_put (c, arr, ++cnt, p, k);
                    p += k;
                }
            } else if (dl == 1 && delim[0] == ' ') {
                const char *blanks = bawk_field_blanks (c);
                const char *p = s;
                while (p < send) {
                    const char *ws = p;
                    while (p < send && (*p && strchr (blanks, *p))) p++;
                    if (seps && p > ws)
                        bawk_split_put (c, seps, cnt, ws, (size_t) (p - ws));
                    if (p >= send) break;
                    const char *q = p;
                    while (p < send && (!*p || !strchr (blanks, *p))) p++;
                    bawk_split_put (c, arr, ++cnt, q, (size_t) (p - q));
                }
            } else if (dl == 1) {
                char d = delim[0];
                const char *p = s;
                for (;;) {
                    const char *q = p;
                    while (p < send && *p != d) p++;
                    if (sl) bawk_split_put (c, arr, ++cnt, q, (size_t) (p - q));
                    if (p >= send) break;
                    if (seps) bawk_split_put (c, seps, cnt, p, 1);
                    p++;
                }
            } else {
                /* multi-char delim: regex split, matching POSIX awk. */
                re_p = bawk_runtime_regex (c, delim, dl);
                if (!re_p) break;
            }
            if (re_p) {
                regmatch_t m;
                size_t off = 0;
                while (bawk_find_separator (re_p, s, sl, off, &m)) {
                    bawk_split_put (c, arr, ++cnt, s + off, (size_t) m.rm_so - off);
                    if (seps) bawk_split_put (c, seps, cnt, s + m.rm_so,
                                             (size_t) (m.rm_eo - m.rm_so));
                    off = (size_t) m.rm_eo;
                }
                if (sl) bawk_split_put (c, arr, ++cnt, s + off, sl - off);
            }
            bawk_val_set_num (&r, (double) cnt);
            break;
        }
    }
    for (int j = 0; j < n_args; j++) bawk_val_free (&args[j]);
    free (args);
    return r;
}

/* A call of a function the program defines. */
static BAWK_OWN_FRAME bawk_val
bawk_eval_usercall (bawk_ctx *c, bawk_node *n)
{
    bawk_val r = {0};
    /* Find function by name. */
    bawk_func *f = c->funcs;
    while (f && strcmp (f->name, n->sval) != 0) f = f->next;
    if (!f) {
        char loc[512];
        bawk_srcloc (c->cur_off, loc, sizeof loc);
        fflush (stdout);
        builtin_error ("%s: fatal: function `%s' not defined", loc, n->sval);
        c->exit_flag = 1;
        c->exit_code = 2;
        c->fatal_flag = 1;
        return r;
    }
    /* Evaluate args first (in caller scope). */
    int n_args = 0;
    for (bawk_node *p = n->A; p; p = p->next) n_args++;
    bawk_val *args = (n_args > 0) ? bawk_calloc ((size_t) n_args, sizeof *args) : NULL;
    /* An argument naming an array, or an untyped variable, is passed
       by reference: resolve the targets before any parameter is
       rebound, since parameters share the global name space. Such an
       argument is not evaluated as a scalar (that would turn an
       untyped forwarded parameter into a local scalar). */
    bawk_var **byref = (f->n_params > 0) ? bawk_calloc ((size_t) f->n_params, sizeof *byref) : NULL;
    int ai = 0;
    for (bawk_node *p = n->A; p && ai < f->n_params; p = p->next, ai++) {
        if (!p->A || p->A->kind != N_IDENT || bawk_special_name (p->A->sval)) continue;
        bawk_var *t = bawk_lookup_array (c, p->A->sval);
        if (t->is_array || (!t->val.s && !t->val.have_n && !t->arr.n))
            byref[ai] = t;
    }
    ai = 0;
    for (bawk_node *p = n->A; p; p = p->next, ai++) {
        if (ai < f->n_params && byref[ai]) { args[ai].strnum = BAWK_UNINIT; continue; }
        args[ai] = bawk_eval (c, p->A);
    }
    /* Each parameter is a new variable that takes the place of the one
       with its name until the call returns. */
    bawk_var *locals = (f->n_params > 0) ? bawk_calloc ((size_t) f->n_params, sizeof *locals) : NULL;
    bawk_var **hidden = (f->n_params > 0) ? bawk_calloc ((size_t) f->n_params, sizeof *hidden) : NULL;
    for (int j = 0; j < f->n_params; j++) {
        bawk_var **at;
        bawk_lookup_or_create (c, f->params[j]);
        for (at = &c->head; strcmp ((*at)->name, f->params[j]); at = &(*at)->next) ;
        hidden[j] = *at;
        locals[j].name = f->params[j];
        locals[j].next = hidden[j]->next;
        locals[j].ref = byref[j];
        if (j < n_args) locals[j].val = args[j];
        *at = &locals[j];
    }
    free (byref);
    unsigned long scope = c->scope;
    if (f->n_params > 0) c->scope = ++c->last_scope;
    /* Eval body. */
    bawk_val v = bawk_eval (c, f->body);
    bawk_val_free (&v);
    c->scope = scope;
    /* Capture return value. */
    bawk_val ret = c->return_val;
    c->return_val = (bawk_val){0};
    c->return_flag = 0;
    for (int j = 0; j < f->n_params; j++) {
        bawk_var **at = &c->head;
        while (*at != &locals[j]) at = &(*at)->next;
        hidden[j]->next = locals[j].next;
        *at = hidden[j];
        bawk_val_free (&locals[j].val);
        bawk_array_free (&locals[j].arr);
    }
    free (locals);
    free (hidden);
    free (args);
    return ret;
}

static bawk_val
bawk_eval_inner (bawk_ctx *c, bawk_node *n)
{
    bawk_val r = {0};
    if (!n) return r;
    if (c->exit_flag || c->next_flag || c->nextfile_flag) return r;

    switch (n->kind) {
        case N_NUMBER:
            bawk_val_set_num (&r, n->nval);
            return r;
        case N_STRING:
            bawk_val_set_mem (&r, n->sval, n->slen);
            return r;
        case N_IDENT:
            return bawk_eval_ident (c, n);
        case N_INDEX:
            return bawk_eval_index (c, n);
        case N_DOLLAR: {
            bawk_val idx = bawk_eval (c, n->A);
            int i = (int) bawk_val_to_num (&idx);
            bawk_val_free (&idx);
            if (bawk_negative_field (c, i)) return r;
            bawk_fields (c, i);
            if (i < 0 || i > c->nf) bawk_val_set_input (&r, "");
            else bawk_val_read (&r, &c->fld[i]);
            return r;
        }
        case N_ASSIGN:
            return bawk_eval_assign (c, n);
        case N_INCDEC: {
            bawk_lref ref = bawk_lref_resolve (c, n->A);
            bawk_val cur = bawk_lref_get (c, &ref);
            double oldv = bawk_val_to_num (&cur);
            double newv = oldv + n->nval;
            bawk_val nv = {0};
            bawk_val_set_num (&nv, newv);
            bawk_lref_set (c, &ref, nv);
            bawk_val_set_num (&r, n->builtin_id ? newv : oldv);
            bawk_val_free (&cur);
            return r;
        }
        case N_UNARY: {
            bawk_val v = bawk_eval (c, n->A);
            if ((int) n->nval == T_MINUS) bawk_val_set_num (&r, -bawk_val_to_num (&v));
            else if ((int) n->nval == T_PLUS) bawk_val_set_num (&r, bawk_val_to_num (&v));
            else                          bawk_val_set_num (&r, !bawk_val_true (&v));
            bawk_val_free (&v);
            return r;
        }
        case N_BINOP:
            return bawk_eval_binop (c, n);
        case N_REGEX: {
            /* Bare /re/ as expression: matches against $0. */
            const char *s = c->fld[0].s ? c->fld[0].s : "";
            int ok = (bawk_regexec (&n->re, s, c->fld[0].len, 0, NULL) == 0);
            bawk_val_set_num (&r, ok);
            return r;
        }
        case N_REGEX_MATCH:
            return bawk_eval_match (c, n);
        case N_TERNARY: {
            bawk_val cv = bawk_eval (c, n->A);
            int t = bawk_val_true (&cv);
            bawk_val_free (&cv);
            r = bawk_eval (c, t ? n->B : n->C);
            return r;
        }
        case N_GETLINE:
        case N_GETLINE_PIPE:
            return bawk_eval_getline (c, n);
        case N_CALL:
            return bawk_eval_builtin (c, n);
        case N_PRINT:
            return bawk_eval_print (c, n);
        case N_PRINTF:
            return bawk_eval_printf (c, n);
        case N_IF:
            return bawk_eval_if (c, n);
        case N_WHILE:
            return bawk_eval_while (c, n);
        case N_FOR:
            return bawk_eval_for (c, n);
        case N_FORIN:
            return bawk_eval_forin (c, n);
        case N_DELETE:
            return bawk_eval_delete (c, n);
        case N_INARRAY:
            return bawk_eval_inarray (c, n);
        case N_BREAK:    c->brk_flag = 1; return r;
        case N_CONTINUE: c->cont_flag = 1; return r;
        case N_NEXT:     c->next_flag = 1; return r;
        case N_NEXTFILE: c->nextfile_flag = 1; return r;
        case N_EXIT:
            /* Evaluate the status expression BEFORE raising exit_flag:
               bawk_eval short-circuits to an empty value once the flag is
               set, which silently turned `exit 3` into `exit 0`. */
            if (n->A) {
                bawk_val v = bawk_eval (c, n->A);
                if (!c->fatal_flag) c->exit_code = bawk_exit_status (c, bawk_val_to_num (&v));
                bawk_val_free (&v);
            }
            c->exit_flag = 1;
            return r;
        case N_RETURN:
            bawk_val_free (&c->return_val);
            if (n->A) c->return_val = bawk_eval (c, n->A);
            else c->return_val = (bawk_val){0};
            c->return_flag = 1;
            return r;
        case N_FUNCDEF: {
            /* Register or update in function table. Idempotent (if program
               re-evaluates the FUNCDEF — shouldn't normally happen). */
            bawk_func *f = c->funcs;
            while (f && strcmp (f->name, n->sval) != 0) f = f->next;
            if (!f) {
                f = bawk_calloc (1, sizeof *f);
                if (!f) return r;
                f->name = bawk_strdup (n->sval);
                f->next = c->funcs;
                c->funcs = f;
            }
            /* Count + capture parameter names (each is an N_IDENT node
               in the linked list under n->A). */
            int np = 0;
            for (bawk_node *p = n->A; p; p = p->next) np++;
            f->params = xrealloc (f->params, (size_t) (np + 1) * sizeof *f->params);
            int i = 0;
            for (bawk_node *p = n->A; p; p = p->next) {
                f->params[i++] = bawk_strdup (p->sval ? p->sval : "");
            }
            f->params[np] = NULL;
            f->n_params = np;
            f->body = n->B;
            return r;
        }
        case N_USERCALL:
            return bawk_eval_usercall (c, n);
        case N_BLOCK: {
            for (bawk_node *p = n->A; p; p = p->next) {
                c->cur_off = p->src_off;
                c->cur_off_set = 1;
                bawk_val v = bawk_eval (c, p->A);
                bawk_val_free (&v);
                if (c->brk_flag || c->cont_flag || c->exit_flag || c->next_flag || c->nextfile_flag || c->return_flag) break;
            }
            return r;
        }
        case N_LIST: case N_RULE:
            /* RULE is handled by the runner, not eval. */
            return r;
        default:
            builtin_warning ("awk: internal: unhandled node kind %d", (int) n->kind);
            return r;
    }
    return r;
}

/* Free everything in a parser pool + ctx. */
static void
bawk_free_all (bawk_parser *P, bawk_ctx *c)
{
    if (P) {
        for (int i = 0; i < P->n_all; i++) {
            bawk_node *n = P->all[i];
            free (n->sval); free (n->array_name);
            if (n->re_ok) bawk_regfree (&n->re);
            free (n);
        }
        free (P->all);
    }
    if (c) {
        for (int i = 0; i <= c->nf; i++) bawk_fld_drop (&c->fld[i]);
        free (c->fld);
        free (c->fld_text);
        bawk_var *v = c->head;
        while (v) {
            bawk_var *nx = v->next;
            free (v->name);
            bawk_val_free (&v->val);
            bawk_array_free (&v->arr);
            free (v);
            v = nx;
        }
        bawk_input_close (c);
        bawk_val_free (&c->NR); bawk_val_free (&c->FNR); bawk_val_free (&c->nf_val);
        /* Regex-RS buffers are per run: the builtin runs in the shell. */
        for (size_t i = 0; i < sizeof bawk_rsbufs / sizeof *bawk_rsbufs; i++) {
            free (bawk_rsbufs[i].buf);
            bawk_rsbufs[i] = (bawk_rsbuf){0};
        }
        bawk_rsbufs_used = 0;
        free (c->FS); free (c->OFS); free (c->ORS); free (c->SUBSEP); free (c->FILENAME);
        free (c->CONVFMT); free (c->OFMT);
        /* Drop the active-format pointers (they aliased freed ctx storage). */
        bawk_convfmt = "%.6g"; bawk_ofmt = "%.6g";
        bawk_regexes_free ();
        /* Stage B: close any open redirected streams. Pipe streams (op
           3/4) use the V42-11 guarded EINTR-safe waitpid reap; file
           streams (op 1/2/5) use plain fclose. mawk starts with the one
           it wrote to last. */
        for (size_t left = bawk_lex_mawk ? c->n_streams : 0; left; left--) {
            struct bawk_stream *last = NULL;
            for (size_t i = 0; i < c->n_streams; i++)
                if (c->streams[i].fp && (!last || c->streams[i].used > last->used)) last = &c->streams[i];
            if (!last) break;
            bawk_close_one_stream (c, last);
        }
        for (size_t i = 0; i < c->n_streams; i++) {
            if (c->streams[i].fp) {
                bawk_close_one_stream (c, &c->streams[i]);
            }
            free (c->streams[i].key);
        }
        free (c->streams);
        c->streams = NULL; c->n_streams = c->cap_streams = 0;
        /* Free user-function table. */
        bawk_func *f = c->funcs;
        while (f) {
            bawk_func *nx = f->next;
            free (f->name);
            bos_free_list (f->params, f->n_params);
            free (f);
            f = nx;
        }
        bawk_val_free (&c->return_val);
    }
}

/* Run one input line through every applicable rule. */
static void
bawk_run_line (bawk_ctx *c, bawk_node *prog, const char *line, size_t len)
{
    bawk_set_record (c, line, len);
    for (bawk_node *p = prog->A; p; p = p->next) {
        bawk_node *r = p->A;
        if (r->kind == N_FUNCDEF) continue;   /* skip funcdefs at run time */
        if ((int) r->nval != 0) continue;   /* skip BEGIN/END */
        c->cur_off = r->src_off;
        c->cur_off_set = 1;
        int matched = 1;
        if (r->A && !r->range_active) {
            bawk_val v = bawk_eval (c, r->A);
            matched = bawk_val_true (&v);
            bawk_val_free (&v);
        }
        if (matched && r->C) {
            bawk_val end = bawk_eval (c, r->C);
            r->range_active = !bawk_val_true (&end);
            bawk_val_free (&end);
        }
        if (matched && r->B) {
            bawk_val v = bawk_eval (c, r->B);
            bawk_val_free (&v);
        }
        if (c->next_flag) { c->next_flag = 0; break; }
        if (c->nextfile_flag) break;   /* propagated to outer file walker */
        if (c->exit_flag) break;
    }
}

static int bawk_main (WORD_LIST *list);

/* Bash line-buffers stdout, which costs one write(2) per record. While
   stdout is not a terminal, buffer it fully for the run, as gawk and mawk
   do, and give the shell back its line buffering afterwards. The unwind
   frame also restores it when an interrupt unwinds the builtin. stdbuf's
   -oL keeps the line buffering. For -o0 the stream is left as it is and
   each print to it is flushed (bawk_ctx.out_unbuffered): setvbuf with
   _IONBF drops the stream's buffer, and glibc and musl do not give one
   back when line buffering is restored, so the shell's stdout would go
   out a few bytes per write(2) from then on. */
static int bawk_stdout_changed;

static void
bawk_stdout_restore (void *unused)
{
    (void) unused;
    fflush (stdout);
    if (bawk_stdout_changed) {
        setvbuf (stdout, NULL, _IOLBF, 0);
        bawk_stdout_changed = 0;
    }
}

/* The name of the command: awk, or mawk, which is always the mawk dialect. */
static const char *bawk_self = "awk";

/* Debian's awk and nawk are mawk, so those names run the mawk dialect.
   The variable BASHOS_AWK_DIALECT set to gawk or mawk chooses one
   whatever the name; under any other name the builtin is GNU awk. */
static int
bawk_mawk_dialect (void)
{
    if (!strcmp (bawk_self, "mawk")) return 1;
    const char *d = get_string_value ("BASHOS_AWK_DIALECT");
    if (d && !strcmp (d, "gawk")) return 0;
    if (d && !strcmp (d, "mawk")) return 1;
    const char *name = bos_shim_prog_name (bawk_self);
    return !strcmp (name, "mawk") || !strcmp (name, "awk") || !strcmp (name, "nawk");
}

static void
bawk_usage (void)
{
    fprintf (stderr, "Usage: %s [-F SEP] [-v VAR=VAL] [-e SCRIPT] [-f FILE] [SCRIPT] [FILE...]\n",
             bos_shim_prog_name (bawk_self));
}

/* An unknown option. mawk names the whole word and exits 2. Otherwise the
   error is worded as GNU getopt does, with the usage line and status 1. */
static void
bawk_bad_option (const char *word, int c)
{
    fflush (stdout);
    if (bawk_mawk_dialect ()) {
        builtin_error ("not an option: %s", word);
        return;
    }
    if (word[1] == '-')
        builtin_error ("unrecognized option '%s'", word);
    else
        builtin_error ("invalid option -- '%c'", c);
    bawk_usage ();
}

/* An option missing its argument: mawk's words and status 2, or gawk's (no
   quotes round the letter), the usage line and status 1. */
static void
bawk_missing_arg (int c)
{
    fflush (stdout);
    if (bawk_mawk_dialect ()) {
        builtin_error ("option -%c lacks argument", c);
        return;
    }
    builtin_error ("option requires an argument -- %c", c);
    bawk_usage ();
}

/* Whether the N bytes at OPT abbreviate one of mawk's long options. */
static int
bawk_mawk_long_option (const char *opt, size_t n)
{
    static const char *const names[] = {
        "version", "dump", "exec", "help", "interactive", "posix", "random",
        "re-interval", "sprintf", "traditional", "usage", "lint", "lint-old",
        "non-decimal-data", NULL };

    for (int i = 0; n && names[i]; i++)
        if (!strncasecmp (names[i], opt, n))
            return 1;
    return 0;
}

int
awk_builtin (WORD_LIST *list)
{
    int rc;
    fflush (stdout);
    begin_unwind_frame ("bashawk-stdout");
    add_unwind_protect (bawk_stdout_restore, NULL);
    int sb = bos_stdbuf_output ();
    if (sb != BOS_STDBUF_LINE && sb != BOS_STDBUF_NONE && !bawk_stdout_changed
        && !isatty (fileno (stdout)) && __flbf (stdout)
        && setvbuf (stdout, NULL, _IOFBF, 0) == 0) {
        bawk_stdout_changed = 1;
#if defined (__GLIBC__)
        /* glibc keeps the empty space of a line buffer until the next write,
           and would send the first piece printed ahead of the rest. */
        if (stdout->_IO_write_base) stdout->_IO_write_end = stdout->_IO_buf_end;
#endif
    }
    bawk_stdout_errno = bawk_pipe_broken = 0;
    rc = bos_run_text_command (bawk_main, list, bawk_mawk_dialect ());
    /* mawk checks standard output as it closes it, status 2. */
    if (bawk_mawk_dialect ()) {
        errno = 0;
        if (fflush (stdout) != 0 || ferror (stdout)) {
            int e = bawk_stdout_errno ? bawk_stdout_errno : errno ? errno : EIO;
            builtin_error ("close failed on file \"/dev/stdout\" (%s)", strerror (e));
            clearerr (stdout);
            rc = 2;
        }
    }
    run_unwind_frame ("bashawk-stdout");
    /* The shell reports a write error with the reason left in errno. */
    if (bawk_stdout_errno) errno = bawk_stdout_errno;
    return rc;
}

static int
bawk_main (WORD_LIST *list)
{
    /* Bash applies builtin redirections by swapping the underlying file
       descriptor for stdio's fd.  The libc FILE object can still carry EOF
       from a prior `awk ... </dev/null`; clear it so later pipeline-fed
       invocations read from their new fd 0. */
    clearerr (stdin);
    clearerr (stdout);
    clearerr (stderr);

    /* Collect script text + flags. */
    char *script = bawk_strdup (""); size_t script_cap = 1, script_len = 0;
    int n_files = 0, files_cap = 8;
    const char **files = xmalloc ((size_t) files_cap * sizeof *files);
    char *fs_override = NULL;
    size_t fs_override_len = 0;

    bawk_ctx ctx = {0};
    ctx.mawk = bawk_mawk_dialect ();
    /* Each run starts a fresh generator: from a fixed seed as gawk does,
       or, for mawk, from the clock (-W random=N overrides it). */
    ctx.random_seed = ctx.mawk ? bawk_clock_seed () : 1;
    bawk_srand (&ctx, ctx.random_seed);
    bawk_val_set_num (&ctx.NR, 0); bawk_val_set_num (&ctx.FNR, 0);
    ctx.out = stdout;
    ctx.out_tty = isatty (fileno (stdout));
    ctx.out_unbuffered = bos_stdbuf_output () == BOS_STDBUF_NONE;
    struct rlimit lim;
    ctx.max_stack = INT_MAX;
    ctx.stack_base = __builtin_frame_address (0);
    ctx.stack_room = 8 << 20;
    if (getrlimit (RLIMIT_STACK, &lim) == 0 && lim.rlim_cur < ctx.stack_room) ctx.stack_room = lim.rlim_cur;
    ctx.stack_room = ctx.stack_room / 8 * 5;
    ctx.FS = bawk_strdup (" "); ctx.OFS = bawk_strdup (" "); ctx.ORS = bawk_strdup ("\n");
    ctx.SUBSEP = bawk_strdup ("\034");
    ctx.FSlen = ctx.OFSlen = ctx.ORSlen = ctx.SUBSEPlen = 1;
    ctx.CONVFMT = bawk_strdup ("%.6g"); ctx.OFMT = bawk_strdup ("%.6g");
    /* Reset the active number-format pointers for this run (they are
       repointed at ctx.CONVFMT/ctx.OFMT storage on assignment). */
    bawk_convfmt = ctx.CONVFMT ? ctx.CONVFMT : "%.6g";
    bawk_ofmt    = ctx.OFMT ? ctx.OFMT : "%.6g";
    ctx.fld_cap = 16;
    ctx.fld = bawk_calloc (16, sizeof *ctx.fld);
    if (!ctx.fld || !ctx.FS || !ctx.OFS || !ctx.ORS || !ctx.SUBSEP || !ctx.CONVFMT || !ctx.OFMT) {
        builtin_error ("awk: out of memory");
        free (ctx.fld); free (ctx.FS); free (ctx.OFS); free (ctx.ORS); free (ctx.SUBSEP);
        free (ctx.CONVFMT); free (ctx.OFMT);
        bawk_convfmt = "%.6g"; bawk_ofmt = "%.6g";
        free ((void *) files);
        return EXECUTION_FAILURE;
    }
    bawk_fld_set (&ctx, 0, "", 0);

    const char *max_stack_env = getenv ("BASHAWK_MAX_STACK");
    if (max_stack_env && *max_stack_env) {
        char *end = NULL;
        errno = 0;
        long n = strtol (max_stack_env, &end, 10);
        if (errno || end == max_stack_env || *end || n < 1 || n > INT_MAX) {
            builtin_error ("BASHAWK_MAX_STACK must be a positive integer");
            bawk_free_all (NULL, &ctx);
            return EX_USAGE;
        }
        ctx.max_stack = (int) n;
    }

    /* Populate ENVIRON from the environment a forked awk would get: bash
       keeps exported variables, and VAR=VALUE prefixes of this command, in
       its own table and builds export_env from it on demand (the C
       `environ` only holds what the shell itself started with). */
    maybe_make_export_env ();
    bawk_var *envv = bawk_lookup_or_create (&ctx, "ENVIRON");
    envv->is_array = 1;
    if (export_env) {
        for (char **e = export_env; *e; e++) {
            const char *eq = strchr (*e, '=');
            if (!eq) continue;
            char *key = bawk_strndup (*e, (size_t) (eq - *e));
            const char *val = eq + 1;
            bawk_val *slot = bawk_array_slot (envv, key, strlen (key), 1);
            if (slot) bawk_val_set_input (slot, val);
            free (key);
        }
    }

    /* preset -v assignments */
    typedef struct { char *name; char *val; } prev_var;
    prev_var *pre_vars = NULL; int n_pre = 0, cap_pre = 0;

    int script_seen = 0, exec_operands = 0, opts_done = 0, dump_only = 0;
    WORD_LIST *p = list;
    bawk_nsegs = 0;
    bawk_src = NULL;
    while (p) {
        const char *w = p->word->word;
        if (!exec_operands && !opts_done && !strcmp (w, "--")) {
            /* "--" ends the options; the next word is the program text. */
            opts_done = 1;
            goto next_word;
        }
        if (!exec_operands && !opts_done && w[0] == '-' && w[1] != '\0') {
	            const char *long_opt = NULL, *pf;
	            if (!strcmp (w, "--help")) {
	                printf ("%s: POSIX-subset awk\n", bawk_self);
	                printf ("Usage: %s [-F SEP] [-v VAR=VAL] [-e SCRIPT] [-f FILE] [SCRIPT] [FILE...]\n", bawk_self);
                    goto option_success;
	            }
                if (!strcmp (w, "--version") || !strcmp (w, "-V")) {
                    puts (strcmp (bawk_self, "mawk") ? "awk 1.0 (bash-loadable)" : "mawk 1.3.4 (bash-os)");
                    goto option_success;
                }
	            if (w[1] == '-') {
	                /* mawk takes its -W options as long options too. */
	                if (!ctx.mawk || !bawk_mawk_long_option (w + 2, strcspn (w + 2, "="))) {
	                    bawk_bad_option (w, 0);
	                    goto err_usage;
	                }
	                long_opt = w + 2;
	            }
	            for (const char *cc = w + 1; *cc; cc++) {
	                switch (long_opt ? 'W' : *cc) {
                    case 'W': {
                        const char *opt = long_opt ? long_opt : cc + 1;
                        if (!long_opt && !*opt) {
                            if (!p->next) { bawk_missing_arg ('W'); goto err_usage; }
                            p = p->next;
                            opt = p->word->word;
                        }
                        /* Several -W options may share one word, split by
                           commas; an unknown one only draws a warning. */
                        const char *whole = opt;
                        char *wlist = bawk_strdup (opt), *wsave = NULL;
                        for (char *item = strtok_r (wlist, long_opt ? "" : ",", &wsave); item;
                             item = strtok_r (NULL, ",", &wsave)) {
                        opt = item;
                        const char *eq = strchr (opt, '=');
                        size_t n = eq ? (size_t) (eq - opt) : strlen (opt);
                        if (!n) continue;
                        if (!strncasecmp ("version", opt, n)) {
                            free (wlist);
                            puts ("mawk 1.3.4 (bash-os: bashawk backend)");
                            goto option_success;
                        }
                        if (!strncasecmp ("help", opt, n) || !strncasecmp ("usage", opt, n)) {
                            free (wlist);
                            printf ("Usage: %s [Options] [Program] [file ...]\n", bos_shim_prog_name (bawk_self));
                            puts ("-W exec FILE, interactive, posix, random=NUM, sprintf=NUM, version");
                            goto option_success;
                        }
                        if (!strncasecmp ("exec", opt, n)) {
                            pf = eq ? whole + (eq + 1 - wlist) : NULL;
                            free (wlist);
                            exec_operands = 1;
                            if (pf) goto have_program_file;
                            /* mawk runs nothing when no file follows. */
                            if (ctx.mawk && !p->next) goto option_success;
                            goto program_file;
                        }
                        if (!strncasecmp ("random", opt, n) || !strncasecmp ("sprintf", opt, n)) {
                            const char *arg = eq && eq[1] ? eq + 1 : NULL;
                            if (!arg && p->next) { p = p->next; arg = p->word->word; }
                            if (!arg) {
                                if (ctx.mawk)
                                    builtin_error ("missing value for -W \"%.*s\"", (int) n, opt);
                                else
                                    bawk_missing_arg ('W');
                                free (wlist);
                                goto err_usage;
                            }
                            char *end;
                            errno = 0;
                            long num = strtol (arg, &end, 10);
                            if (errno || end == arg || *end) {
                                builtin_error ("invalid numeric option: \"%s\"", arg);
                                free (wlist);
                                goto err_usage;
                            }
                            if (!strncasecmp ("random", opt, n)) {
                                /* mawk starts from the same seed for any N, and
                                   srand() then reports 0 as the old one. */
                                ctx.random_seed = 0;
                                bawk_srand (&ctx, 0);
                            } else if (num > 0) ctx.sprintf_size = num > 65536 ? 65536 : (size_t) num;
                            continue;
                        }
                        int known = 1;
                        if (!strncasecmp ("dump", opt, n)) dump_only = 1;
                        else if (!strncasecmp ("interactive", opt, n)) ctx.interactive = 1;
                        else if (!strncasecmp ("posix_space", opt, n)) {
                            /* POSIX mode, so --posix and its abbreviations too. */
                            ctx.posix_space = 1;
                            if (ctx.mawk && !long_opt && n > strlen ("posix"))
                                builtin_error ("deprecated option, use -W posix");
                        }
                        else if (strncasecmp ("traditional", opt, n) && !long_opt) known = 0;
                        if (!known)
                            builtin_error ("vacuous option: -W \"%s\"", whole + (item - wlist));
                        if (eq)
                            builtin_error ("unexpected option value \"%s\"", whole + (item - wlist));
                        if (!known) break;
                        }
                        free (wlist);
                        goto next_word;
                    }
                    case 'F': {
                        const char *val;
                        if (cc[1]) { val = cc + 1; cc += strlen (cc) - 1; }
                        else if (p->next) { p = p->next; val = p->word->word; }
                        else { bawk_missing_arg ('F'); goto err_usage; }
                        free (fs_override); fs_override = bawk_unescape (val, &fs_override_len);
                        goto next_word;
                    }
                    case 'v': {
                        const char *vw;
                        if (cc[1]) { vw = cc + 1; cc += strlen (cc) - 1; }
                        else if (p->next) { p = p->next; vw = p->word->word; }
                        else { bawk_missing_arg ('v'); goto err_usage; }
                        const char *eq = strchr (vw, '=');
                        if (ctx.mawk && (!eq || !bawk_operand_assignment (vw))) {
                            builtin_error ("improper assignment: -v %s", vw);
                            goto err_fatal;
                        }
                        if (!eq) {
                            /* gawk: the message, a blank line, then the usage. */
                            builtin_error ("`%s' argument to `-v' not in `var=value' form", vw);
                            fputc ('\n', stderr);
                            bawk_usage ();
                            goto err;
                        }
                        if (!bawk_operand_assignment (vw)) {
                            builtin_error ("fatal: `%.*s' is not a legal variable name", (int) (eq - vw), vw);
                            goto err_fatal;
                        }
                        if (n_pre == cap_pre) { cap_pre = cap_pre ? cap_pre * 2 : 8; pre_vars = xrealloc (pre_vars, (size_t) cap_pre * sizeof *pre_vars); }
                        pre_vars[n_pre].name = bawk_strndup (vw, (size_t) (eq - vw));
                        pre_vars[n_pre].val  = bawk_strdup (eq + 1);
                        n_pre++;
                        goto next_word;
                    }
                    case 'e': {
                        if (!p->next) { bawk_missing_arg ('e'); goto err_usage; }
                        p = p->next;
                        size_t l = strlen (p->word->word);
                        size_t need = script_len + l + 2;
                        if (script_cap < need) { while (script_cap < need) script_cap = script_cap ? script_cap * 2 : 256; script = xrealloc (script, script_cap); }
                        if (script_len) script[script_len++] = '\n';
                        bawk_seg_add (script_len, "cmd. line");
                        memcpy (script + script_len, p->word->word, l);
                        script_len += l;
                        script[script_len] = '\0';
                        script_seen = 1;
                        goto next_word;
                    }
                    case 'f': {
                        if (cc[1] && *cc == 'f') { pf = cc + 1; goto have_program_file; }
                    program_file:
                        if (!p->next) { bawk_missing_arg ('f'); goto err_usage; }
                        p = p->next;
                        pf = p->word->word;
                    have_program_file:;
                        /* "-" is the program on standard input, as gawk and
                           mawk do. A later operand "-" is still the data
                           stream, and a file whose name is "-" is not opened. */
                        int from_stdin = pf[0] == '-' && pf[1] == '\0';
                        FILE *f = from_stdin ? stdin : fopen (pf, "r");
                        if (!f) {
                            if (ctx.mawk)
                                builtin_error ("cannot open \"%s\" (%s)", pf, strerror (errno));
                            else
                                builtin_error ("fatal: cannot open source file `%s' for reading: %s",
                                               pf, strerror (errno));
                            goto err_fatal;
                        }
                        if (script_len) {
                            if (script_len + 2 > script_cap) {
                                script_cap = script_len + 2;
                                script = xrealloc (script, script_cap);
                            }
                            script[script_len++] = '\n'; script[script_len] = 0;
                        }
                        bawk_seg_add (script_len, pf);
                        char buf[4096]; size_t rd;
                        while ((rd = fread (buf, 1, sizeof buf, f)) > 0) {
                            size_t need = script_len + rd + 2;
                            if (script_cap < need) { while (script_cap < need) script_cap = script_cap ? script_cap * 2 : 256; script = xrealloc (script, script_cap); }
                            memcpy (script + script_len, buf, rd);
                            script_len += rd;
                            script[script_len] = '\0';
                        }
                        int read_failed = ferror (f), read_errno = errno;
                        if (from_stdin)
                            clearerr (f);
                        else if (fclose (f) != 0 && !read_failed) { read_failed = 1; read_errno = errno; }
                        if (read_failed && ctx.mawk) {
                            builtin_error ("read error (%s)", strerror (read_errno ? read_errno : EIO));
                            goto err_fatal;
                        }
                        if (read_failed) {
                            builtin_error ("%s:1: error: cannot read source file `%s': %s",
                                           pf, pf, strerror (read_errno ? read_errno : EIO));
                            goto err;
                        }
                        script_seen = 1;
                        goto next_word;
	                    }
	                    default:
	                        bawk_bad_option (w, *cc);
	                        goto err_usage;
	                }
	            }
	        }
        else if (ctx.mawk && !script_seen && !opts_done && !strcmp (w, "-"))
            goto option_success;
        else if (!script_seen) {
            size_t l = strlen (w);
            size_t need = l + 2;
            if (script_cap < need) { script_cap = need; script = xrealloc (script, script_cap); }
            memcpy (script, w, l);
            script[l] = '\0';
            script_len = l;
            script_seen = 1;
            opts_done = 1;
            bawk_seg_add (0, "cmd. line");
        }
        else {
            opts_done = 1;
            if (n_files == files_cap) { files_cap *= 2; files = xrealloc (files, (size_t) files_cap * sizeof *files); }
            files[n_files++] = w;
        }
    next_word:
        p = p ? p->next : NULL;
    }

    if (!script_seen) {
        /* mawk succeeds without a program. Only a bare command gets usage. */
        if (ctx.mawk && list) goto option_success;
        fflush (stdout);
        bawk_usage ();
        if (ctx.mawk) goto option_success;
        goto err_usage;
    }

    if (fs_override) {
        free (ctx.FS); ctx.FS = fs_override; ctx.FSlen = fs_override_len; fs_override = NULL;
    }

    /* The input walker consults these variables as each operand is needed. */
    {
        bawk_var *argc = bawk_lookup_or_create (&ctx, "ARGC");
        bawk_var *argv = bawk_lookup_or_create (&ctx, "ARGV");
        ctx.argc_var = argc;
        ctx.argv_var = argv;
        bawk_val_set_num (&argc->val, (double) (n_files + 1));
        argv->is_array = 1;
        bawk_val *slot = bawk_array_slot_int (&ctx, argv, 0, 1);
        if (slot) bawk_val_set_str (slot, bawk_self);
        for (int i = 0; i < n_files; i++) {
            slot = bawk_array_slot_int (&ctx, argv, i + 1, 1);
            if (slot) bawk_val_set_input (slot, files[i]);
        }
    }

    /* Lex + parse. mawk adds a newline to the end of the program. */
    if (ctx.mawk) {
        script = xrealloc (script, script_len + 2);
        strcpy (script + script_len, "\n");
    }
    bawk_src = script;
    bawk_lex L = {0};
    bawk_lex_mawk = ctx.mawk;
    memset (bawk_esc_warned, 0, sizeof bawk_esc_warned);
    if (bawk_lex_string (&L, script) < 0) { bawk_lex_free (&L); if (ctx.mawk) goto err_fatal; goto err; }

    bawk_parser P = { .L = &L };
    bawk_node *prog = ctx.mawk ? bawk_mk_program (&P) : bawk_parse_program (&P);
    if (prog && P.sem_set) {
        bawk_sem_report (&P);
        bawk_lex_free (&L); bawk_free_all (&P, NULL);
        if (ctx.mawk) goto err_fatal;
        goto err;
    }
    if (P.regex_error) {
        bawk_lex_free (&L); bawk_free_all (&P, NULL);
        if (ctx.mawk) goto err_fatal;
        goto err;
    }
    if (!prog && !P.sem_errors) bawk_syntax_report (&P);
    if (!prog || P.const_div_errors || P.sem_errors) {
        bawk_lex_free (&L); bawk_free_all (&P, NULL);
        /* Every mawk compile error exits 2. */
        if (ctx.mawk) goto err_fatal;
        goto err;
    }
    bawk_lower_program (&P, prog);
    /* -W dump: the program is checked but not run (mawk lists its own
       byte code here, which this implementation does not have). */
    if (dump_only) ctx.exit_flag = ctx.fatal_flag = 1;

    /* Apply -v presets. */
    for (int i = 0; i < n_pre; i++) {
        bawk_node lhs = {0};
        bawk_val pv = {0};
        lhs.kind = N_IDENT;
        lhs.sval = pre_vars[i].name;
        lhs.op = bawk_special_id_from_name (lhs.sval);
        size_t uvl = 0;
        char *uv = bawk_unescape (pre_vars[i].val, &uvl);
        if (uv) bawk_val_set_input_mem (&pv, uv, uvl);
        else bawk_val_set_input (&pv, pre_vars[i].val);
        free (uv);
        bawk_assign_lhs (&ctx, &lhs, pv);
    }

    /* GNU awk initializes the per-file counter after command-line presets. */
    bawk_val_set_num (&ctx.FNR, 0);

    /* Pre-register all user-defined functions BEFORE any rule runs, so
       BEGIN/per-line/END blocks can call functions regardless of source
       order. */
    for (bawk_node *q = prog->A; q; q = q->next) {
        bawk_node *r = q->A;
        if (r->kind == N_FUNCDEF) {
            bawk_val v = bawk_eval (&ctx, r);
            bawk_val_free (&v);
        }
    }

    /* The main input walk (bawk_input_record). */
    ctx.in_next = 1;

    /* BEGIN blocks. */
    for (bawk_node *q = prog->A; q && !ctx.exit_flag; q = q->next) {
        bawk_node *r = q->A;
        if (r->kind == N_FUNCDEF) continue;
        if ((int) r->nval == 1 && r->B) {
            ctx.cur_off = r->src_off;
            ctx.cur_off_set = 1;
            bawk_val v = bawk_eval (&ctx, r->B);
            bawk_val_free (&v);
        }
    }

    /* Only auto-read input when a normal rule or END block can observe it.
       BEGIN-only programs must return without waiting for stdin; a plain
       getline inside BEGIN reads the main input itself. */
    int needs_input = 0;
    for (bawk_node *q = prog->A; q; q = q->next) {
        bawk_node *r = q->A;
        if (r->kind == N_FUNCDEF) continue;
        int kind = (int) r->nval; /* 0=normal, 1=BEGIN, 2=END */
        if (kind == 0 || kind == 2) {
            needs_input = 1;
            break;
        }
    }

    /* Per-line execution: the records of the main input (see
       bawk_input_record), which BEGIN's plain getline may have started. */
    if (needs_input) {
        char *line = NULL; size_t cap = 0; ssize_t rd;
        while (!ctx.exit_flag && (rd = bawk_input_record (&ctx, &line, &cap)) != -1) {
            bawk_run_line (&ctx, prog, line, (size_t) rd);
            /* `nextfile` abandons the current input file; the eval-time
               short-circuits (in bawk_run_line, the per-rule executor and
               per-statement eval) stop the rules for this record first. */
            if (ctx.nextfile_flag) { ctx.nextfile_flag = 0; bawk_input_close (&ctx); }
        }
        /* The automatic record loop treats a read error as fatal. A
           getline that already reported -1 has cleared read_errno. */
        if (ctx.read_errno && !ctx.fatal_flag)
            bawk_input_read_fatal (&ctx, ctx.read_errno);
        free (line);
    }

    /* END blocks. A user `exit` in BEGIN/main rules still runs the END
       rules (gawk/POSIX); clear the flag so eval does not short-circuit,
       keeping exit_code. Fatal errors leave the flag raised and skip END.
       `exit` inside an END rule re-raises the flag and stops the
       remaining END rules. */
    if (!ctx.fatal_flag) ctx.exit_flag = 0;
    for (bawk_node *q = prog->A; q && !ctx.exit_flag; q = q->next) {
        bawk_node *r = q->A;
        if (r->kind == N_FUNCDEF) continue;
        if ((int) r->nval == 2 && r->B) {
            ctx.cur_off = r->src_off;
            ctx.cur_off_set = 1;
            bawk_val v = bawk_eval (&ctx, r->B);
            bawk_val_free (&v);
        }
    }

    bawk_free_all (&P, &ctx);
    int rc = ctx.exit_code;
    if (bawk_pipe_broken && bawk_lex_mawk) rc = 128 + SIGPIPE;
    bawk_lex_free (&L);
    free (script); free ((void *) files);
    for (int i = 0; i < n_pre; i++) { free (pre_vars[i].name); free (pre_vars[i].val); }
    free (pre_vars);
    return rc == 0 ? EXECUTION_SUCCESS : rc;

    option_success:
        bawk_free_all (NULL, &ctx);
        free (script); free ((void *) files); free (fs_override);
        for (int i = 0; i < n_pre; i++) { free (pre_vars[i].name); free (pre_vars[i].val); }
        free (pre_vars);
        return EXECUTION_SUCCESS;

	err:
	    bawk_free_all (NULL, &ctx);
	    free (script); free ((void *) files); free (fs_override);
	    for (int i = 0; i < n_pre; i++) { free (pre_vars[i].name); free (pre_vars[i].val); }
	    free (pre_vars);
	    return EXECUTION_FAILURE;

	err_usage:;
	    int mawk = ctx.mawk;
	    bawk_free_all (NULL, &ctx);
	    free (script); free ((void *) files); free (fs_override);
	    for (int i = 0; i < n_pre; i++) { free (pre_vars[i].name); free (pre_vars[i].val); }
	    free (pre_vars);
	    return mawk ? 2 : EXECUTION_FAILURE;

	err_fatal:      /* gawk's fatal errors exit with status 2 */
	    bawk_free_all (NULL, &ctx);
	    free (script); free ((void *) files); free (fs_override);
	    for (int i = 0; i < n_pre; i++) { free (pre_vars[i].name); free (pre_vars[i].val); }
	    free (pre_vars);
	    return 2;
}

char *awk_doc[] = {
    "POSIX-subset awk(1) — pattern-action language.",
    "",
    "    awk [-F SEP] [-v VAR=VAL] [-f FILE] [-e SCRIPT] [SCRIPT] [FILE...]",
    "",
    "Supports BEGIN/END, pattern { action }, regex /…/, fields $0..$NF,",
    "NR/FNR/NF/FS/OFS/ORS/FILENAME, assoc arrays (incl. SUBSEP multi-dim),",
    "NR/FNR are writable; FNR resets at startup and for each named input file.",
    "if/else/while/for/for-in/do-while, break/continue/next/nextfile/exit,",
    "+-*/%^ ** == != < <= > >= ~ !~ && || ! ?:, string concat (juxtaposition),",
    "length/substr/index/split/sprintf/gsub/sub/match/int/sqrt/sin/cos/",
    "log/exp/tolower/toupper/systime/strftime/mktime, user-defined",
    "functions, getline (var or from file), ENVIRON, RSTART/RLENGTH,",
    "system (BASHAWK_ALLOW_SYSTEM=0 turns it off).",
    "Plain getline and getline VAR read the next record of the main input",
    "(the file operands in turn, or standard input), in BEGIN too; only",
    "they count NR and FNR. ENVIRON holds the shell's exported variables",
    "and VAR=VALUE prefixes, which commands run by awk also get. Input",
    "and string data convert to numbers as decimal only (\"0x1A\" is 0).",
    "In the mawk dialect a numeric literal is decimal too: 0x10 is 0 next",
    "to the name x10, and 010 is ten. The gawk dialect reads 0x10 as 16.",
    "--version, -V and -W version print the version.",
    "NUL bytes are data (gawk): in input, in strings and escapes (\"\\0\"),",
    "in -v/-F values, in regex literals (/\\0/), and as RS, FS, OFS or ORS.",
    "Output that is not a terminal is fully buffered (gawk/mawk): it is",
    "flushed before system(), a command pipe, close(), on fflush() and at",
    "exit. \"/dev/stdout\" and \"/dev/stderr\" are the standard streams.",
    "Division or modulo by a constant zero is an error before anything runs",
    "(status 1); a zero divisor found while running is fatal (status 2), as",
    "in gawk.",
    "Run as awk, nawk or mawk it follows mawk, as Debian's awk does (no",
    "division error, %.6g for large numbers, mawk's escapes and messages).",
    "BASHOS_AWK_DIALECT=gawk or =mawk picks the dialect under any name.",
    "GNU mode also supports gensub and split with a separator array.",
    "Pipe redirections `print|\"cmd\"` and `\"cmd\"|getline` run /bin/sh -c",
    "via explicit fork+execv (V42-11 helper-exec hardening: SIGCHLD",
    "disposition reset + O_CLOEXEC pipe FDs + EINTR-safe wait).",
    "",
    "Out of scope: RT.",
    "Use system+ awk for those.",
    (char *)NULL
};

int
bashos_awk_as (WORD_LIST *list, const char *self)
{
    bawk_self = self;
    int rc = awk_builtin (list);
    bawk_self = "awk";
    return rc;
}

struct builtin awk_struct = {
    "awk",
    awk_builtin,
    BUILTIN_ENABLED,
    awk_doc,
    "awk [-F SEP] [-v VAR=VAL] [-f FILE] [-e SCRIPT] [SCRIPT] [FILE...]",
    0
};
