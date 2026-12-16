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
   bits. Non-glibc C libraries (musl) lack them; those builds use sed's
   private copy of the GNU regex engine. BASHAWK_PORTABLE_REGEX selects that
   engine on glibc too, so the same path can be checked on the host. */
#if defined (__GLIBC__) && !defined (BASHAWK_PORTABLE_REGEX)
#  include <regex.h>
#else
#  include "sed-regex.h"
#endif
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
#include <sys/stat.h>

#include "loadables.h"
#include "civil-time.h"
#include "zone-display.h"
#include "text-ctype.h"
#include "shim-prog-name.h"
#include "stdbuf-mode.h"
#include "error.h"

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
static const char *bawk_regcomp_raw (regex_t *, const char *, size_t);

/* Set for a mawk run (bawk_lex_mawk): mawk's regex dialect has no GNU
   operators, so \w \W \s \S \y \B \< \> \` and \' match the escaped
   character itself. */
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

static const char *
bawk_regcomp (regex_t *re, const char *pat, size_t len)
{
    char *plain = NULL;
    if (bawk_lex_mawk && memchr (pat, '\\', len)) {
        size_t o = 0;
        int bracket = 0;
        plain = xmalloc (len + 1);
        for (size_t i = 0; i < len; i++) {
            char ch = pat[i];
            if (bracket) {
                if (ch == ']' && bracket > 1) bracket = 0;
                else bracket++;
            } else if (ch == '[') {
                bracket = 1;
                plain[o++] = ch;
                if (i + 1 < len && pat[i + 1] == '^') plain[o++] = pat[++i];
                continue;
            } else if (ch == '\\' && i + 1 < len) {
                if (strchr ("wWsSyB<>`'", pat[i + 1]) && pat[i + 1]) i++;
                else plain[o++] = pat[i++];
                ch = pat[i];
            }
            plain[o++] = ch;
        }
        pat = plain;
        len = o;
    }
    size_t blen = 0;
    char *braces = bawk_regex_literal_braces (pat, len, &blen);
    if (braces) { pat = braces; len = blen; }
    const char *error = bawk_regcomp_raw (re, pat, len);
    free (braces);
    free (plain);
    return error;
}

static const char *
bawk_regcomp_raw (regex_t *re, const char *pat, size_t len)
{
    memset (re, 0, sizeof *re);
    re->fastmap = malloc (256);
    if (!re->fastmap) return "out of memory";
    reg_syntax_t saved = re_set_syntax ((RE_SYNTAX_POSIX_EXTENDED | RE_BACKSLASH_ESCAPE_IN_LISTS) & ~RE_DOT_NOT_NULL);
    const char *error = re_compile_pattern (pat, len, re);
    re_set_syntax (saved);
    re->newline_anchor = 0;
    if (error) { regfree (re); memset (re, 0, sizeof *re); return error; }
    if (re_compile_fastmap (re) != 0) { regfree (re); memset (re, 0, sizeof *re); return "cannot compile regex fastmap"; }
    return NULL;
}
static int
bawk_regexec_groups (const regex_t *re, const char *s, size_t len, size_t off,
                     size_t groups, regmatch_t *mm)
{
    if (len > (size_t) INT_MAX || off > len) return REG_NOMATCH;
    mm[0].rm_so = (regoff_t) off;
    mm[0].rm_eo = (regoff_t) len;
    return regexec (re, s, groups, mm, REG_STARTEND);
}

static int
bawk_regexec (const regex_t *re, const char *s, size_t len, size_t off, regmatch_t *m)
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
    T_BUILTIN
} bawk_tok;

typedef struct {
    bawk_tok  kind;
    char     *sval;       /* for IDENT, STRING, REGEX, BUILTIN */
    size_t    slen;       /* STRING: byte length (NUL bytes are data) */
    double    nval;       /* for NUMBER */
    int       builtin_id; /* for BUILTIN */
    size_t    off;        /* byte offset of the token in the program text */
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
} bawk_lex;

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
        {"function", T_KW_FUNCTION}, {"do", T_KW_DO},
        {"nextfile", T_KW_NEXTFILE},
        {NULL, T_EOF}
    };
    for (int i = 0; kws[i].kw; i++)
        if (!strcmp (s, kws[i].kw)) { out->kind = kws[i].t; return 1; }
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

static int
bawk_hex_digit (int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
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
            while (n < 2 && (h = bawk_hex_digit ((unsigned char) *p)) >= 0) {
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
            if (bawk_addtok (L, t) < 0) return -1;
            prev_can_regex = 1;
            continue;
        }
        if (*p == '"') {
            p++;
            char *buf = NULL; size_t blen = 0, bcap = 0;
            const char *sstart = p;
            while (*p && *p != '"' && *p != '\n') {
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
                long line = 1;
                while (ls > 0 && src[ls - 1] != '\n') ls--;
                while (src[le] && src[le] != '\n') le++;
                free (buf);
                fflush (stdout);
                if (bawk_lex_mawk) {
                    for (const char *k = src; k < sstart; k++) if (*k == '\n') line++;
                    size_t n = (size_t) (src + le - sstart);
                    builtin_error ("line %ld: runaway string constant \"%.*s ...", line,
                                   (int) (n < 10 ? n : 10), sstart);
                } else {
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
            if (bawk_addtok (L, t) < 0) { free(buf); return -1; }
            prev_can_regex = 0;
            continue;
        }
        if (*p == '/' && prev_can_regex) {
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
                long line = 1;
                while (ls > 0 && src[ls - 1] != '\n') ls--;
                while (src[le] && src[le] != '\n') le++;
                fflush (stdout);
                if (bawk_lex_mawk) {
                    for (const char *k = src; k < s; k++) if (*k == '\n') line++;
                    /* After ++ or -- mawk has consumed one lookahead
                       byte from the pattern before reporting this error. */
                    if (s < src + le && L->n &&
                        (L->toks[L->n - 1].kind == T_INC ||
                         L->toks[L->n - 1].kind == T_DEC))
                        s++;
                    builtin_error ("line %ld: runaway regular expression /%.*s ...", line,
                                   (int) ((size_t) (src + le - s) < 10 ? (size_t) (src + le - s) : 10), s);
                } else {
                    char loc[512];
                    bawk_srcloc ((size_t) (s - src), loc, sizeof loc);
                    builtin_error ("%s: %.*s", loc, (int) (le - ls), src + ls);
                    builtin_error ("%s: %*s^ unterminated regexp", loc, (int) ((size_t) (s - src) - ls), "");
                }
                return -1;
            }
            t.kind = T_REGEX; t.sval = bawk_strndup (s, (size_t)(p-s));
            p++;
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
            p = end;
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
            if (bawk_addtok (L, t) < 0) { free(id); return -1; }
            prev_can_regex = 0;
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
                if (*p=='*') { p++; if (*p=='='){p++;t.kind=T_POWEQ;}else t.kind=T_POW; }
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
            case '&': p++; if (*p=='&'){p++;t.kind=T_AND;}else { builtin_error("unexpected &"); return -1; } break;
            case '|': p++; if (*p=='|'){p++;t.kind=T_OR;}else { t.kind=T_PIPE; } break;
            default: builtin_error ("unexpected char '%c' at offset %ld", *p, (long)(p - src)); return -1;
        }
        if (bawk_addtok (L, t) < 0) return -1;
        prev_can_regex = (t.kind != T_RPAREN && t.kind != T_RBRACK
                       && t.kind != T_NUMBER && t.kind != T_STRING
                       && t.kind != T_IDENT  && t.kind != T_DOLLAR);
    }
    bawk_token eof = { .kind = T_EOF, .off = (size_t) (p - src) };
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
    regex_t  re;
    int      re_ok;
    int      parenthesized;
    int      range_active;
    size_t   src_off;     /* N_BINOP / N_ASSIGN: offset of the operator */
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
    int         mawk;      /* report errors the way mawk does */
    int         in_func;   /* parsing a function body */
    int         rule_kind; /* 1 BEGIN, 2 END, 0 other */
    /* The current function's parameters and how each global name has been
       used (bawk_mawk_name_use), and bawk_mawk_error's count. */
    bawk_node  *fparams;
    char      **names;
    int        *name_use;  /* 1 array, 2 scalar */
    int         n_names, cap_names;
    int         sem_errors;
    int         sem_set;   /* a compile error found by a check (first kept) */
    int         sem_tok;   /* its token, or -1 for the end of the program */
    int         sem_caret; /* gawk shows the source line and a caret */
    char        sem_msg[256];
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

/* Hard limit for recursive-descent parser depth — prevents stack
   exhaustion via deeply-nested input like `((((((((((((...))))))))))))`. */
#define BAWK_MAX_DEPTH 256

/* Default runtime eval/user-call stack limit. BASHAWK_MAX_STACK=N can
   lower or raise this guard for focused recursion tests or constrained
   guests without changing the parser recursion limit above. */
#define BAWK_DEFAULT_MAX_STACK 256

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
    if (bawk_lex_mawk) {
        /* mawk's form: "mawk: line N: syntax error at or near TOKEN". */
        const char *s = bawk_src + t->off;
        int line = 1, tl = 1;
        for (const char *q = bawk_src; q < s; q++) line += *q == '\n';
        if (t->kind != T_EOF && t->kind != T_NEWLINE) {
            if (isalnum ((unsigned char) *s) || *s == '_' || *s == '.')
                while (isalnum ((unsigned char) s[tl]) || s[tl] == '_' || s[tl] == '.') tl++;
            else if (s[1] && strchr ("=&|+-<>!", s[1]) && strchr ("=&|+-<>!*/%^", *s))
                tl = 2;
        }
        int braces = 0, parens = 0;
        for (int b = 0; b < i; b++) {
            bawk_tok k = L->toks[b].kind;
            braces += k == T_LBRACE ? 1 : k == T_RBRACE ? -1 : 0;
            parens += k == T_LPAREN ? 1 : k == T_RPAREN ? -1 : 0;
        }
        char near[64];
        int ends = t->kind == T_NEWLINE || t->kind == T_SEMI || t->kind == T_RBRACE || t->kind == T_EOF;
        if (t->kind == T_EOF || t->kind == T_NEWLINE)
            snprintf (near, sizeof near, "end of %s", t->kind == T_EOF ? "file" : "line");
        else
            near[0] = '\0';
        const char *what = near[0] ? near : s;
        if (near[0]) tl = (int) strlen (near);
        fflush (stdout);
        if (parens > 0 && ends)
            builtin_error ("line %d: missing ) near %.*s", line, tl, what);
        else if (t->kind == T_EOF && braces > 0)
            builtin_error ("line %d: missing } near end of file", line);
        else if (t->kind == T_RPAREN && parens <= 0)
            builtin_error ("line %d: extra ')'", line);
        else if (t->kind == T_RBRACE && braces <= 0)
            builtin_error ("line %d: extra '}'", line);
        else
            builtin_error ("line %d: syntax error at or near %.*s", line, tl, what);
        /* mawk reads on after an error inside an action, so it also notices
           an action the program never closes. */
        if (t->kind != T_EOF && braces > 0) {
            for (; i < L->n && L->toks[i].kind != T_EOF && braces > 0; i++)
                braces += L->toks[i].kind == T_LBRACE ? 1 : L->toks[i].kind == T_RBRACE ? -1 : 0;
            if (braces > 0) {
                for (line = 1, s = bawk_src; *s; s++) line += *s == '\n';
                builtin_error ("line %d: missing } near end of file", line);
            }
        }
        return;
    }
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
    if (P->mawk) {
        /* mawk: "line N: MSG", with "FILE: " before it for -f programs;
           the program already ends with the newline mawk adds. */
        const char *name = "cmd. line";
        size_t start = 0;
        long line = 1;
        for (int i = 0; i < bawk_nsegs; i++)
            if (bawk_segs[i].off <= off) { start = bawk_segs[i].off; name = bawk_segs[i].name; }
        for (size_t k = start; k < off && bawk_src[k]; k++)
            if (bawk_src[k] == '\n') line++;
        if (strcmp (name, "cmd. line"))
            builtin_error ("%s: line %ld: %s", name, line, P->sem_msg);
        else
            builtin_error ("line %ld: %s", line, P->sem_msg);
        return;
    }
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

/* mawk rejects some programs at compile time that would otherwise run:
   report "line N: MESSAGE" once per error; the run then exits 2. */
static void
bawk_mawk_error (bawk_parser *P, size_t off, const char *fmt, const char *arg)
{
    int line = 1;
    char msg[256];
    if (bawk_src)
        for (size_t i = 0; i < off && bawk_src[i]; i++) line += bawk_src[i] == '\n';
    snprintf (msg, sizeof msg, fmt, arg);
    fflush (stdout);
    builtin_error ("line %d: %s", line, msg);
    P->sem_errors++;
}

/* A NAME used as an array (USE 1) or assigned as a scalar (USE 2): mawk
   refuses a name used both ways. A function's parameters are tracked
   apart, as "local" names, for the length of its body. */
static void
bawk_mawk_name_use (bawk_parser *P, const char *name, int use, size_t off)
{
    char key[256];
    int local = 0;
    if (!bawk_lex_mawk || !name) return;
    if (P->in_func)
        for (bawk_node *q = P->fparams; q; q = q->next)
            if (q->sval && !strcmp (q->sval, name)) local = 1;
    snprintf (key, sizeof key, "%s%s", local ? "\001" : "", name);
    name = key;
    for (int i = 0; i < P->n_names; i++)
        if (!strcmp (P->names[i], name)) {
            if (P->name_use[i] != use)
                bawk_mawk_error (P, off, P->name_use[i] == 1
                                 ? (local ? "illegal reference to local array %s" : "illegal reference to array %s")
                                 : (local ? "illegal reference to local variable %s" : "illegal reference to variable %s"),
                                 name + local);
            return;
        }
    if (P->n_names == P->cap_names) {
        P->cap_names = P->cap_names ? P->cap_names * 2 : 16;
        P->names = xrealloc (P->names, (size_t) P->cap_names * sizeof *P->names);
        P->name_use = xrealloc (P->name_use, (size_t) P->cap_names * sizeof *P->name_use);
    }
    P->names[P->n_names] = bawk_strdup (name);
    P->name_use[P->n_names++] = use;
}

/* Is NAME defined as a function anywhere in the program? */
static int
bawk_is_function_name (bawk_parser *P, const char *name)
{
    bawk_lex *L = P->L;
    for (int i = 0; i + 1 < L->n; i++)
        if (L->toks[i].kind == T_KW_FUNCTION && L->toks[i + 1].kind == T_IDENT
            && L->toks[i + 1].sval && !strcmp (L->toks[i + 1].sval, name))
            return 1;
    return 0;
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
        builtin_error ("%s: regular expression compile failed (%s): %s", loc, error, pat);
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
            bawk_mawk_name_use (P, lv->sval, 1, id->off);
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
        /* A blank separates a variable from a concatenated expression.
           mawk also accepts a space after a known function name. */
        if (bawk_peek(P)->kind == T_LPAREN &&
            (bawk_peek(P)->off == id->off + strlen (id->sval) ||
             (bawk_lex_mawk && bawk_is_function_name (P, id->sval)))) {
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
            if (idx_head) {
                bawk_node *tail = idx_head;
                while (bawk_accept (P, T_COMMA)) {
                    bawk_node *next_idx = bawk_parse_expr_allow_gt (P);
                    if (!next_idx) break;
                    tail->next = next_idx;
                    tail = next_idx;
                }
            }
            if (bawk_expect (P, T_RBRACK, "expected ]") < 0) return NULL;
            bawk_node *n = bawk_new (P, N_INDEX);
            n->sval = bawk_strdup (id->sval);
            n->A = idx_head;
            bawk_mawk_name_use (P, id->sval, 1, id->off);
            return n;
        }
        bawk_node *n = bawk_new (P, N_IDENT);
        n->sval = bawk_strdup (id->sval);
        return n;
    }
    return bawk_parse_primary (P);
}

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
        /* Argument counts: gawk min, max; mawk min, max (-1: no limit);
           whether mawk's grammar (not a count check) rejects the call. */
        static const struct { const char *name; signed char gmin, gmax, mmin, mmax, mgram; } ac[] = {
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
        int nargs = 0, extra_comma = -1;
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
                if (bawk_peek (P)->kind == T_COMMA && extra_comma < 0
                    && P->mawk && ac[n->builtin_id].mmax >= 0 && nargs >= ac[n->builtin_id].mmax)
                    extra_comma = P->L->pos;
                if (!bawk_accept (P, T_COMMA)) break;
            }
        }
        int rparen = P->L->pos;
        if (bawk_expect (P, T_RPAREN, "expected ) at builtin args") < 0) return NULL;
        {
            int id = n->builtin_id;
            int mn = P->mawk ? ac[id].mmin : ac[id].gmin, mx = P->mawk ? ac[id].mmax : ac[id].gmax;
            if (nargs < mn || (mx >= 0 && nargs > mx)) {
                if (!P->mawk)
                    bawk_sem_error (P, rparen, 1, "%d is invalid as number of arguments for %s", nargs, ac[id].name);
                else if (ac[id].mgram)
                    bawk_sem_error (P, nargs < mn ? rparen : extra_comma, 0, "syntax error at or near %s",
                                    nargs < mn ? ")" : ",");
                else if (nargs < mn)
                    bawk_sem_error (P, rparen, 0, "not enough arguments in call to %s: %d (need %d)",
                                    ac[id].name, nargs, mn);
                else
                    bawk_sem_error (P, rparen, 0, "too many arguments in call to %s: %d (maximum %d)",
                                    ac[id].name, nargs, mx);
            }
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
        /* A blank separates a variable from a concatenated expression.
           mawk also accepts a space after a known function name. */
        if (bawk_peek(P)->kind == T_LPAREN &&
            (bawk_peek(P)->off == id->off + strlen (id->sval) ||
             (bawk_lex_mawk && bawk_is_function_name (P, id->sval)))) {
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
            if (idx_head) {
                bawk_node *tail = idx_head;
                while (bawk_accept (P, T_COMMA)) {
                    bawk_node *next_idx = bawk_parse_expr_allow_gt (P);
                    if (!next_idx) break;
                    tail->next = next_idx;
                    tail = next_idx;
                }
            }
            if (bawk_expect (P, T_RBRACK, "expected ]") < 0) return NULL;
            bawk_node *n = bawk_new (P, N_INDEX);
            n->sval = bawk_strdup (id->sval);
            n->A = idx_head;
            bawk_mawk_name_use (P, id->sval, 1, id->off);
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

/* multiplicative: * / %  (left-assoc) */
static bawk_node *
bawk_parse_mul (bawk_parser *P)
{
    bawk_node *lhs = bawk_parse_unary (P); if (!lhs) return NULL;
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
        if (t != T_MUL && !bawk_lex_mawk && bawk_const_value (rhs, &dv) && dv == 0) {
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
bawk_parse_add (bawk_parser *P)
{
    bawk_node *lhs = bawk_parse_mul (P); if (!lhs) return NULL;
    while (1) {
        bawk_tok t = bawk_peek(P)->kind;
        if (t != T_PLUS && t != T_MINUS) break;
        bawk_advance(P);
        bawk_node *rhs = bawk_parse_mul (P); if (!rhs) return NULL;
        bawk_node *n = bawk_new (P, N_BINOP);
        bawk_n_op (n) = bawk_binop_from_token (t);
        bawk_n_lhs (n) = lhs; bawk_n_rhs (n) = rhs;
        lhs = n;
    }
    return lhs;
}

/* concatenation: juxtaposition (no operator). Parse strings of additive. */
static bawk_node *
bawk_parse_concat (bawk_parser *P)
{
    bawk_node *lhs = bawk_parse_add (P); if (!lhs) return NULL;
    while (1) {
        bawk_tok t = bawk_peek(P)->kind;
        /* concat continues if the next token can start a primary, including
           prefix ++/-- and other unary forms used in compact awk scripts. */
        if (bawk_tok_starts_primary (t)) {
            bawk_node *rhs = bawk_parse_add (P); if (!rhs) return NULL;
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
    /* Stage B-final: `cmd | getline [VAR]` form. Recognized AFTER the
       OR-precedence level so most expressions with `|` are unaffected
       (and awk has no other operator semantics for single `|`). */
    if (bawk_peek (P)->kind == T_PIPE) {
        int p2 = P->L->pos + 1;
        bawk_token *peek2 = (p2 < P->L->n) ? &P->L->toks[p2] : NULL;
        if (peek2 && peek2->kind == T_KW_GETLINE) {
            bawk_advance (P);   /* eat | */
            bawk_advance (P);   /* eat getline */
            lhs = bawk_parse_getline_after_keyword (P, BAWK_GETLINE_PIPE, lhs);
            if (!lhs) return NULL;
            /* `cmd | getline [VAR]` is an operand in its own right: a
               comparison may follow (`while (cmd | getline line > 0)` is
               `(cmd | getline line) > 0`), then && and ||. In a print
               list a '>' stays the output redirection. */
            bawk_tok t = bawk_peek (P)->kind;
            if ((t == T_LT || t == T_LE || t == T_GT || t == T_GE
                 || t == T_EQ || t == T_NEQ)
                && !(t == T_GT && P->print_arg_stop_depth == P->depth)) {
                bawk_advance (P);
                bawk_node *rhs = bawk_parse_concat (P); if (!rhs) return NULL;
                bawk_node *n = bawk_new (P, N_BINOP);
                bawk_n_op (n) = bawk_binop_from_token (t);
                bawk_n_lhs (n) = lhs; bawk_n_rhs (n) = rhs;
                lhs = n;
            }
            while ((t = bawk_peek (P)->kind) == T_AND || t == T_OR) {
                bawk_advance (P);
                while (bawk_peek (P)->kind == T_NEWLINE) bawk_advance (P);
                bawk_node *rhs = t == T_AND ? bawk_parse_in (P) : bawk_parse_and (P);
                if (!rhs) return NULL;
                bawk_node *n = bawk_new (P, N_BINOP);
                bawk_n_op (n) = t == T_AND ? BAWK_BINOP_AND : BAWK_BINOP_OR;
                bawk_n_lhs (n) = lhs; bawk_n_rhs (n) = rhs;
                lhs = n;
            }
        }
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
        if (bawk_lex_mawk && lhs->kind == N_IDENT && lhs->sval) {
            if (bawk_is_function_name (P, lhs->sval))
                bawk_mawk_error (P, off, "syntax error at or near %s", "=");
            else
                bawk_mawk_name_use (P, lhs->sval, 2, off);
        }
        bawk_advance(P);
        bawk_node *rhs = bawk_parse_expr (P);
        if (!rhs) { P->depth--; return NULL; }
        bawk_node *n = bawk_new (P, N_ASSIGN);
        n->src_off = off;
        n->nval = (double) t;
        n->A = lhs; n->B = rhs;
        P->depth--;
        return n;
    }
    P->depth--;
    return lhs;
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
        if (nm->kind != T_IDENT) { builtin_error ("delete: expected array name"); return NULL; }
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
        bawk_node *body = bawk_parse_body (P); if (!body) return NULL;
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
                if (arr->kind != T_IDENT) { builtin_error("for-in needs array name"); return NULL; }
                bawk_advance(P);
                if (bawk_expect (P, T_RPAREN, "expected )") < 0) return NULL;
                bawk_node *body = bawk_parse_body (P); if (!body) return NULL;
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
        bawk_node *body = bawk_parse_body (P); if (!body) return NULL;
        bawk_node *n = bawk_new (P, N_FOR);
        n->A = init; n->B = cond; n->C = step; n->body = body;
        return n;
    }
    if (t->kind == T_KW_BREAK)    { bawk_advance(P); return bawk_new (P, N_BREAK); }
    if (t->kind == T_KW_CONTINUE) { bawk_advance(P); return bawk_new (P, N_CONTINUE); }
    if (t->kind == T_KW_NEXT) {
        /* mawk also refuses next inside a function body. */
        if (P->mawk && P->in_func)
            bawk_sem_error (P, P->L->pos, 0, "improper use of next");
        else if (P->rule_kind && !P->in_func) {
            if (P->mawk) bawk_sem_error (P, P->L->pos, 0, "improper use of next");
            else bawk_sem_error (P, P->L->pos, 0, "error: `next' used in %s action",
                                 P->rule_kind == 1 ? "BEGIN" : "END");
        }
        bawk_advance(P); return bawk_new (P, N_NEXT);
    }
    if (t->kind == T_KW_NEXTFILE) {
        if (P->mawk && (P->in_func || P->rule_kind))
            bawk_sem_error (P, P->L->pos, 0, "improper use of nextfile");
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
            bawk_sem_error (P, P->L->pos, !P->mawk, P->mawk ? "return outside function body"
                                                          : "`return' used outside function context");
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
        bawk_node *body = bawk_parse_body (P); if (!body) return NULL;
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
        bawk_node *s = bawk_parse_stmt (P); if (!s) return NULL;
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
        bawk_skip_nl (P);
        if (bawk_peek(P)->kind == T_EOF) break;
        /* Function definition at top level. */
        if (bawk_peek(P)->kind == T_KW_FUNCTION) {
            bawk_advance (P);
            if (bawk_peek(P)->kind != T_IDENT) {
                bawk_syntax_error (P); return NULL;
            }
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
            bawk_skip_nl (P);
            P->in_func = 1; P->fparams = plist;
            fdef->B = bawk_parse_block (P);
            P->in_func = 0; P->fparams = NULL;
            /* Forget this function's parameters (bawk_mawk_name_use). */
            for (int i = 0; i < P->n_names; )
                if (P->names[i][0] == '\001') {
                    free (P->names[i]);
                    P->names[i] = P->names[--P->n_names];
                    P->name_use[i] = P->name_use[P->n_names];
                } else i++;
            if (!fdef->B) return NULL;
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
            if (!P->mawk && (nt->kind == T_NEWLINE || nt->kind == T_SEMI || nt->kind == T_EOF)) {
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
    prog->A = head;
    if (P->mawk && !P->sem_set) {
        /* mawk resolves every call once the whole program is read. */
        for (int i = 0; i < P->n_all; i++) {
            bawk_node *c = P->all[i], *q;
            if (c->kind != N_USERCALL) continue;
            for (q = head; q && !(q->A->kind == N_FUNCDEF && !strcmp (q->A->sval, c->sval)); q = q->next) ;
            if (!q) { bawk_sem_error (P, -1, 0, "function %s never defined", c->sval); break; }
        }
    }
    return prog;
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
    const char *disable = getenv ("BASHAWK_NO_LOWER");
    if (disable && !strcmp (disable, "1")) return;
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
    int    have_n;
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

static size_t bawk_mb_count (const char *s, size_t n) {
    if (!bawk_mb ()) return n;
    size_t c = 0;
    for (size_t i = 0; i < n; c++) i += bawk_mb_clen (s + i, n - i);
    return c;
}

/* Byte offset of character K (0-based) in S[0..N); N when K is past the end. */
static size_t bawk_mb_off (const char *s, size_t n, size_t k) {
    if (!bawk_mb ()) return k < n ? k : n;
    size_t i = 0;
    while (k-- && i < n) i += bawk_mb_clen (s + i, n - i);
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
   before blanks) are the special values. *END is where the number
   ends, S when there is none. */
static double
bawk_strtod (const char *s, const char **end)
{
    const char *p = s;
    while (isspace ((unsigned char) *p)) p++;
    const char *q = p;
    if (*q == '+' || *q == '-') {
        q++;
        if ((!strncasecmp (q, "inf", 3) || !strncasecmp (q, "nan", 3))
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
    double n = trunc (bawk_val_to_num (v));
    bawk_val_set_num (v, n + 1);
}

/* GNU awk exposes integer counter reads, while an assignment expression
   still returns its original RHS. Preserve an assigned string's spelling
   when its numeric value is already integral. No integer cast is needed. */
static bawk_val
bawk_counter_read (bawk_val *v)
{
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
        snprintf (buf, bufsz, "%lld", (long long) n);
        return buf;
    }
    /* Larger integral values keep every digit: always in gawk, from -2^63
       up to 2^64 in mawk. */
    if (isfinite (n) && n == trunc (n) && (!bawk_lex_mawk || (n >= -0x1p63 && n <= 0x1p64))) {
        if ((size_t) snprintf (buf, bufsz, "%.0f", n) < bufsz) return buf;
    }
    /* mawk's print (OFMT) writes positive infinity as "+inf". */
    if (bawk_lex_mawk && isinf (n) && n > 0 && fmt == bawk_ofmt) {
        snprintf (buf, bufsz, "+inf");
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
static void bawk_improper_conversion (bawk_ctx *, FILE *, const char *, const char *, size_t, int);

/* Shared awk-style printf formatter. Walks `fmt`, consuming one entry from
   `args[]` per conversion. Returns malloc'd output (caller frees) or NULL
   on internal error / disallowed conversion. Rejects %n/%N (write-pointer
   primitive). An unknown conversion character is absorbed, except under
   mawk, which stops with its "improper conversion" run time error.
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
            int width = (int) bawk_val_to_num (w);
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
        if (*p == 'h' || *p == 'l') {
            int c = *p++;
            if (*p == c) p++;
        } else if (*p == 'L' || *p == 'j' || *p == 'z' || *p == 't') {
            p++;
        }
        if (*p == 'n' || *p == 'N') {
            builtin_error ("awk: %%n/%%N is not allowed in format");
            free (out); return NULL;
        }
        if (p >= fend) break;
        if (!*p || !strchr ("dioxXucsfeEgG", *p)) {
            if (!bawk_lex_mawk || !*p) continue;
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
            /* mawk writes a numeric positive infinity as "+inf" here too. */
            if (bawk_lex_mawk && !a->s && a->have_n && isinf (a->n) && a->n > 0) {
                sv = "+inf";
                sl = 4;
            }
            const char *q = spec + 1;
            int left = 0;
            long width = 0, prec = -1;
            for (; *q && strchr ("-+ #0", *q); q++) if (*q == '-') left = 1;
            for (; isdigit ((unsigned char) *q); q++) if (width < INT_MAX / 10) width = width * 10 + (*q - '0');
            if (*q == '.') {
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
                cn = snprintf (chunk, sizeof chunk, "%s%s", signbit (dv) ? "-" : "+", isnan (dv) ? "nan" : "inf");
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
            cn = bawk_format_chunk (chunk, sizeof chunk, &big, spec, (unsigned long long) bawk_val_to_num (a));
        } else if (conv == 'c') {
            /* POSIX: a numeric argument is a character code; a string
               argument contributes its first character. awk stores
               pure numbers with s==NULL and strings with s!=NULL. */
            char mbc[MB_LEN_MAX + 1]; size_t mbl = 0;
            if (bawk_mb ()) {
                /* One character, possibly several bytes: a string's first
                   character, or the encoding of a numeric code point. */
                if (a->s != NULL) {
                    char b3[64]; size_t al;
                    const char *av = bawk_val_to_strl (a, b3, sizeof b3, &al);
                    mbl = bawk_mb_clen (av, al);
                    if (mbl > 1) memcpy (mbc, av, mbl);
                } else {
                    double dv = bawk_val_to_num (a);
                    if (dv >= 128 && dv < 0x110000) {
                        mbstate_t st; memset (&st, 0, sizeof st);
                        mbl = wcrtomb (mbc, (wchar_t) dv, &st);
                        if (mbl == (size_t) -1) mbl = 0;
                    }
                }
            }
            if (mbl > 1) {
                const char *q = spec + 1; int left = 0; long width = 0;
                for (; *q && strchr ("-+ #0", *q); q++) if (*q == '-') left = 1;
                for (; isdigit ((unsigned char) *q); q++) {
                    if (width > (INT_MAX - 10) / 10) { free (out); return NULL; }
                    width = width * 10 + (*q - '0');
                }
                size_t used = a->s != NULL ? 1 : mbl;
                size_t pad = (size_t) width > used ? (size_t) width - used : 0;
                char *dst = chunk;
                if (mbl + pad > sizeof chunk) dst = big = xmalloc (mbl + pad);
                if (left) { memcpy (dst, mbc, mbl); memset (dst + mbl, ' ', pad); }
                else { memset (dst, ' ', pad); memcpy (dst + pad, mbc, mbl); }
                cn = (int) (mbl + pad);
            } else if (a->s != NULL)
                cn = bawk_format_chunk (chunk, sizeof chunk, &big, spec, (int) (unsigned char) a->s[0]);
            else
                cn = bawk_format_chunk (chunk, sizeof chunk, &big, spec, (int) bawk_val_to_num (a));
        } else {
            double fv = bawk_val_to_num (a);
            /* mawk's printf writes positive infinity as "+inf" too. */
            if (bawk_lex_mawk && isinf (fv) && fv > 0 && sp + 2 <= (int) sizeof spec) {
                memmove (spec + 2, spec + 1, (size_t) sp);
                spec[1] = '+';
            }
            cn = bawk_format_chunk (chunk, sizeof chunk, &big, spec, fv);
        }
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

/* Variable / array store. Linear search — fine for the sizes typical
   awk scripts use. */
typedef struct bawk_var {
    char  *name;
    bawk_val val;
    int    is_array;
    /* If is_array, key/val arrays. */
    char     **akey;
    size_t    *aklen;     /* key lengths: subscripts may contain NUL bytes */
    bawk_val  *aval;
    int       n_a, cap_a;
    /* A function parameter bound to the caller's array (or to an untyped
       variable that may become one): array operations act on *ref. */
    struct bawk_var *ref;
    struct bawk_var *next;
} bawk_var;

struct bawk_ctx {
    bawk_var *head;
    /* Keep the rendered bytes of every field (including $0) as well as
       its type: assigning the string "0" differs from reading a zero. */
    bawk_val *fld;
    int       mawk;
    int       nf;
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
    /* User-function support. */
    int       return_flag;        /* set by N_RETURN; consumed by N_USERCALL */
    bawk_val  return_val;
    /* User-function table. Linked list keyed by name. */
    struct bawk_func *funcs;
    /* Output: usually stdout. */
    FILE     *out;
    int       interactive, posix_space;
    int       out_unbuffered;     /* stdbuf -o0: flush each print to stdout */
    unsigned  random_seed;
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
        pid_t pid;        /* child pid for op 3/4; -1 otherwise; -2 for a
                             shared standard stream (/dev/stdout, /dev/stderr)
                             that close() flushes but never fcloses */
    } *streams;
    size_t n_streams, cap_streams;
};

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
    if (stream) { fwrite (prefix, 1, len, stream); fflush (stream); }
    builtin_error ("run time error: improper conversion(number %d) in %s(\"%s\")",
                   n, stream ? "printf" : "sprintf", fmt);
    bawk_mawk_where (c);
    c->exit_flag = c->fatal_flag = 1;
    c->exit_code = 2;
}

static void
bawk_missing_format_arg (bawk_ctx *c, FILE *stream, const char *fmt, const char *prefix, size_t len)
{
    if (!fmt)
        builtin_error ("%s: no arguments", stream ? "printf" : "sprintf");
    else if (c->mawk) {
        if (stream) { fwrite (prefix, 1, len, stream); fflush (stream); }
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

/* Variables the interpreter keeps outside the variable list. */
static int
bawk_special_name (const char *name)
{
    static const char *const names[] = { "NR", "FNR", "NF", "FS", "OFS", "ORS",
        "SUBSEP", "CONVFMT", "OFMT", "FILENAME", "RSTART", "RLENGTH", NULL };
    for (int i = 0; names[i]; i++) if (!strcmp (name, names[i])) return 1;
    return 0;
}

/* The variable an array operation on NAME acts on. */
static bawk_var *
bawk_lookup_array (bawk_ctx *c, const char *name)
{
    bawk_var *v = bawk_lookup_or_create (c, name);
    while (v->ref) v = v->ref;
    return v;
}

/* NAME used as a scalar. A parameter bound to an untyped caller variable is
   a local scalar from here on (awk passes scalars by value). */
static bawk_var *
bawk_lookup_scalar (bawk_ctx *c, const char *name)
{
    bawk_var *v = bawk_lookup_or_create (c, name);
    if (v->ref) {
        bawk_var *t = v->ref;
        while (t->ref) t = t->ref;
        if (!t->is_array) v->ref = NULL;
    }
    return v;
}

static bawk_val *
bawk_array_slot (bawk_var *arr, const char *key, size_t klen, int create)
{
    arr->is_array = 1;
    for (int i = 0; i < arr->n_a; i++)
        if (arr->aklen[i] == klen && !memcmp (arr->akey[i], key, klen)) return &arr->aval[i];
    if (!create) return NULL;
    if (arr->n_a == arr->cap_a) {
        int nc = arr->cap_a ? arr->cap_a * 2 : 8;
        char **nk = xrealloc (arr->akey, (size_t) nc * sizeof *nk);
        arr->akey = nk;
        size_t *nl = xrealloc (arr->aklen, (size_t) nc * sizeof *nl);
        arr->aklen = nl;
        bawk_val *nv = xrealloc (arr->aval, (size_t) nc * sizeof *nv);
        if (!nk || !nl || !nv) return NULL;
        arr->aval = nv; arr->cap_a = nc;
    }
    arr->aklen[arr->n_a] = klen;
    arr->akey[arr->n_a] = bawk_memdup (key, klen);
    memset (&arr->aval[arr->n_a], 0, sizeof arr->aval[arr->n_a]);
    return &arr->aval[arr->n_a++];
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

/* Store the LEN bytes at S as field N (already allocated by bawk_fld_grow). */
static void
bawk_fld_set (bawk_ctx *c, int n, const char *s, size_t len)
{
    bawk_val_set_field (c, &c->fld[n], s, len);
}

/* Only a nonempty regex match separates fields or records. Advance the
   search past an empty match, leaving the caller's field start intact. */
static int
bawk_find_separator (const regex_t *re, const char *s, size_t len, size_t off,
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

/* Every runtime regex consumer stops the program on a compile error. */
static int
bawk_runtime_regex (bawk_ctx *c, regex_t *re, const char *pat, size_t len)
{
    const char *error = bawk_regcomp (re, pat, len);
    if (!error) return 0;
    fflush (stdout);
    builtin_error ("run time error: regular expression compile failed (%s)\n%.*s",
                   error, (int) (len > INT_MAX ? INT_MAX : len), pat);
    if (c->FILENAME)
        fprintf (stderr, "\tFILENAME=\"%s\" FNR=%.0f NR=%.0f\n", c->FILENAME,
                 bawk_val_to_num (&c->FNR), bawk_val_to_num (&c->NR));
    c->exit_code = 2;
    c->fatal_flag = c->exit_flag = 1;
    return -1;
}

/* mawk stops on a negative field index ($-1), with its run time error. */
static int
bawk_negative_field (bawk_ctx *c, int i)
{
    if (i >= 0 || !c->mawk) return 0;
    if (c->out) fflush (c->out);
    fflush (stdout);
    builtin_error ("run time error: negative field index $%d", i);
    fprintf (stderr, "\tFILENAME=\"%s\" FNR=%.0f NR=%.0f\n", c->FILENAME ? c->FILENAME : "",
             bawk_val_to_num (&c->FNR), bawk_val_to_num (&c->NR));
    c->exit_code = 2;
    c->fatal_flag = c->exit_flag = 1;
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

/* Split record into fields based on FS. On OOM, leaves c->nf at the count
   of successfully-copied fields (caller will see truncation). The record is
   LEN bytes and may contain NUL bytes, which are ordinary field data. */
static void
bawk_split_record (bawk_ctx *c, const char *line, size_t len)
{
    /* free old fields */
    for (int i = 0; i <= c->nf; i++) bawk_val_free (&c->fld[i]);
    c->nf = 0;
    if (bawk_fld_grow (c, 16) < 0) { builtin_error ("awk: oom in split"); return; }
    if (!line) { line = ""; len = 0; }
    bawk_fld_set (c, 0, line, len);

    if (!len) return;

    const char *p = line, *end = line + len;
    size_t fslen = c->FS ? c->FSlen : 0;
    if (!fslen && c->mawk) {
        /* mawk with FS="" reads one byte per field, including newline. */
        while (p < end) {
            int n = ++c->nf;
            if (bawk_fld_grow (c, n) < 0) { c->nf--; return; }
            bawk_fld_set (c, n, p++, 1);
        }
    } else if (!fslen) {
        /* gawk with FS="": one field per character. */
        while (p < end) {
            size_t k = bawk_mb_clen (p, (size_t) (end - p));
            int n = ++c->nf;
            if (bawk_fld_grow (c, n) < 0) { c->nf--; return; }
            bawk_fld_set (c, n, p, k);
            p += k;
        }
    } else if (fslen == 1 && c->FS[0] == ' ') {
        const char *blanks = bawk_field_blanks (c);
        while (p < end && (*p && strchr (blanks, *p))) p++;
        while (p < end) {
            const char *s = p;
            while (p < end && (!*p || !strchr (blanks, *p))) p++;
            int n = ++c->nf;
            if (bawk_fld_grow (c, n) < 0) { c->nf--; return; }
            bawk_fld_set (c, n, s, (size_t) (p - s));
            while (p < end && (*p && strchr (blanks, *p))) p++;
        }
    } else if (fslen == 1) {
        /* The awk entry point adds newline to paragraph field separators.
           mawk applies FS alone. */
        char delim = c->FS[0], delim2 = c->para_newline ? '\n' : delim;
        for (;;) {
            const char *s = p;
            while (p < end && *p != delim && *p != delim2) p++;
            int n = ++c->nf;
            if (bawk_fld_grow (c, n) < 0) { c->nf--; return; }
            bawk_fld_set (c, n, s, (size_t) (p - s));
            if (p >= end) break;
            p++;
        }
    } else {
        /* regex FS — compile & loop */
        regex_t re;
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
        int rc = bawk_runtime_regex (c, &re, fs, fsrelen);
        free (fsre);
        if (rc != 0) return;
        regmatch_t m;
        size_t off = 0;
        while (bawk_find_separator (&re, line, len, off, &m)) {
            int n = ++c->nf;
            if (bawk_fld_grow (c, n) < 0) { c->nf--; regfree (&re); return; }
            bawk_fld_set (c, n, line + off, (size_t) m.rm_so - off);
            off = (size_t) m.rm_eo;
        }
        int n = ++c->nf;
        if (bawk_fld_grow (c, n) < 0) { c->nf--; regfree (&re); return; }
        bawk_fld_set (c, n, line + off, len - off);
        regfree (&re);
    }
}

/* RS handling. "\n" (the default) or any one character: records end at
   that byte. RS="": paragraph mode, records end at one or more blank lines
   and leading newlines are skipped (POSIX). A longer RS is an extended
   regular expression, as in gawk and mawk; that form reads the rest of the
   stream first. Returns the record length, or -1 at end of input.
   A read error is also -1, with c->read_errno set (0 means end of file). */
typedef struct { FILE *fp; char *buf; size_t len, off; } bawk_rsbuf;
static bawk_rsbuf bawk_rsbufs[16];

static void
bawk_rs_forget (FILE *fp)
{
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

static ssize_t
bawk_read_record (bawk_ctx *c, FILE *fp, char **line, size_t *cap)
{
    const char *rs = "\n";
    size_t rslen = 1;
    char rb[64];
    /* gawk flushes terminal output before it waits on terminal input, so a
       prompt printed without a newline is visible. */
    if (c->out_tty && isatty (fileno (fp))) fflush (stdout);
    for (bawk_var *v = c->head; v; v = v->next)
        if (!strcmp (v->name, "RS")) {
            if (v->val.s || v->val.have_n) rs = bawk_val_to_strl (&v->val, rb, sizeof rb, &rslen);
            break;
        }
    /* RS of one byte, NUL included (RS = "\0" reads find -print0 output),
       ends records at that byte; RS = "" is paragraph mode. */
    if (c->interactive && fp == stdin) { rs = "\n"; rslen = 1; }
    c->para_newline = !rslen && !c->mawk;
    c->read_errno = 0;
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
    if (!rslen) {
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
    bawk_rsbuf *b = NULL;
    for (size_t i = 0; i < sizeof bawk_rsbufs / sizeof *bawk_rsbufs; i++)
        if (bawk_rsbufs[i].fp == fp) { b = &bawk_rsbufs[i]; break; }
    if (!b) {
        for (size_t i = 0; i < sizeof bawk_rsbufs / sizeof *bawk_rsbufs; i++)
            if (!bawk_rsbufs[i].fp) { b = &bawk_rsbufs[i]; break; }
        if (!b) { builtin_error ("awk: too many regex-RS inputs"); return -1; }
        b->fp = fp;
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
    regex_t re;
    if (bawk_runtime_regex (c, &re, rs, rslen) != 0) return -1;
    const char *p = b->buf + b->off;
    size_t rem = b->len - b->off, rlen = rem, adv = rem;
    regmatch_t m;
    if (bawk_find_separator (&re, b->buf, b->len, b->off, &m)) {
        rlen = (size_t) m.rm_so - b->off;
        adv = (size_t) m.rm_eo - b->off;
    }
    regfree (&re);
    if (bawk_line_room (line, cap, rlen + 1) < 0) return -1;
    memcpy (*line, p, rlen);
    (*line)[rlen] = '\0';
    b->off += adv;
    return (ssize_t) rlen;
}

static void
bawk_set_record (bawk_ctx *c, const char *line, size_t len)
{
    bawk_split_record (c, line ? line : "", line ? len : 0);
}

static void
bawk_set_scalar_from_getline (bawk_ctx *c, const char *name, const char *line, size_t len)
{
    if (!name) return;
    if (!line) { line = ""; len = 0; }
    if (!strcmp (name, "NR") || !strcmp (name, "FNR")) {
        bawk_val_set_mem (!strcmp (name, "NR") ? &c->NR : &c->FNR, line, len);
        return;
    }
    bawk_var *v = bawk_lookup_scalar (c, name);
    if (bawk_array_as_scalar (c, v, name)) return;
    bawk_val_free (&v->val);
    bawk_val_set_field (c, &v->val, line, len);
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

    bawk_val_free (&c->fld[0]);
    if (c->mawk && c->nf == 1)
        c->fld[0] = c->fld[1];  /* mawk retains a lone field's type */
    c->fld[0].s = buf;
    c->fld[0].len = off;
    return 0;
}

static void
bawk_assign_nf (bawk_ctx *c, int newnf)
{
    if (newnf < 0) newnf = 0;
    if (newnf > c->nf) {
        if (bawk_fld_grow (c, newnf) < 0) return;
        while (c->nf < newnf) {
            c->nf++;
            bawk_fld_set (c, c->nf, "", 0);
        }
    } else if (newnf < c->nf) {
        for (int i = newnf + 1; i <= c->nf; i++) {
            bawk_val_free (&c->fld[i]);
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
        if (bawk_fld_grow (c, n) < 0) return;
        while (c->nf < n) {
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

/* V42-11 helper-exec hardening: explicit fork+execv replacement for
   popen(3). Preserves /bin/sh -c quoting and command semantics while
   adding three properties popen() does not give us:
     - SIGCHLD disposition reset to SIG_DFL before fork() so the
       /bin/sh child does not inherit bash's async-aware handler /
       SIG_IGN state (V42-09 class-fix pattern, made fatal by
       V42-10's audit-sigchld-pattern.sh).
     - SIGCHLD blocked around the parent fork() so a stray signal
       can't be delivered before the child's pid is recorded.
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

    sigset_t mask, oldmask;
    sigemptyset (&mask);
    sigaddset (&mask, SIGCHLD);
    if (sigprocmask (SIG_BLOCK, &mask, &oldmask) < 0) {
        close (pfd[0]); close (pfd[1]); return NULL;
    }
    struct sigaction sa_dfl, sa_save;
    memset (&sa_dfl, 0, sizeof sa_dfl);
    sa_dfl.sa_handler = SIG_DFL;
    sigemptyset (&sa_dfl.sa_mask);
    sigaction (SIGCHLD, &sa_dfl, &sa_save);

    maybe_make_export_env ();    /* the child gets the shell's exports, as ENVIRON shows */
    int status_pipe[2];
    int has_status = pipe2 (status_pipe, O_CLOEXEC) == 0;
    pid_t pid = has_status ? fork () : -1;
    if (pid < 0) {
        if (has_status) { close (status_pipe[0]); close (status_pipe[1]); }
        sigaction (SIGCHLD, &sa_save, NULL);
        sigprocmask (SIG_SETMASK, &oldmask, NULL);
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
        /* Child: SIGCHLD already SIG_DFL via sa_dfl inheritance. Wire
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
        sigprocmask (SIG_SETMASK, &oldmask, NULL);
        char *sh_argv[] = { "sh", "-c", (char *) cmd, NULL };
        execve ("/bin/sh", sh_argv, export_env);
        _exit (127);
    }

    /* Parent. Restore signal state. */
    sigaction (SIGCHLD, &sa_save, NULL);
    sigprocmask (SIG_SETMASK, &oldmask, NULL);

    close (status_pipe[1]);
    int parent_fd;
    if (read_mode) { close (pfd[1]); parent_fd = pfd[0]; }
    else           { close (pfd[0]); parent_fd = pfd[1]; }

    FILE *fp = fdopen (parent_fd, read_mode ? "r" : "w");
    if (!fp) {
        int save = errno;
        close (parent_fd);
        close (status_pipe[0]);
        int wstat;
        while (waitpid (pid, &wstat, 0) < 0 && errno == EINTR) { /* retry */ }
        errno = save;
        return NULL;
    }
    *status_out = status_pipe[0];
    *pid_out = pid;
    return fp;
}

/* EINTR-safe paired close for bawk_popen_guarded streams. fclose(fp)
   reaches the child's stdin/stdout EOF; waitpid() drains the child
   status. Returns 0 on clean reap, -1 on a non-EINTR waitpid failure. */
static int
bawk_pclose_guarded (FILE *fp, pid_t pid, int status_fd)
{
    int bad = fclose (fp) != 0, result = -1;
    ssize_t n;
    do n = read (status_fd, &result, sizeof result); while (n < 0 && errno == EINTR);
    close (status_fd);
    while (waitpid (pid, NULL, 0) < 0 && errno == EINTR) { }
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
            && strcmp (c->streams[i].key, key) == 0)
            return c->streams[i].fp;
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
    /* Buffered output written so far precedes anything the new stream
       produces; a command additionally sees every redirection flushed. */
    if (op == 3 || op == 4) fflush (NULL);
    else if (!shared) fflush (stdout);
    if (shared) { fp = shared; pid = -2; }
    else if (op == 1) fp = fopen (key, "w");
    else if (op == 2) fp = fopen (key, "a");
    else if (op == 3) fp = bawk_popen_guarded (key, 0, &pid, &status_fd);
    else if (op == 4) fp = bawk_popen_guarded (key, 1, &pid, &status_fd);
    else if (op == 5 && !strcmp (key, "-")) {
        int fd = fcntl (STDIN_FILENO, F_DUPFD_CLOEXEC, 3);
        if (fd >= 0 && !(fp = fdopen (fd, "r"))) close (fd);
    } else if (op == 5) fp = fopen (key, "r");
    if (!fp) return NULL;
    c->streams[c->n_streams].key = bawk_strdup (key);
    c->streams[c->n_streams].op = op;
    c->streams[c->n_streams].fp = fp;
    c->streams[c->n_streams].pid = pid;
    c->streams[c->n_streams].status_fd = status_fd;
    c->n_streams++;
    return fp;
}

static int
bawk_close_one_stream (struct bawk_stream *s)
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
        int status = bawk_close_one_stream (&c->streams[i]);
        if (status) rc = status;
        free (c->streams[i].key);
        if (i + 1 < c->n_streams)
            memmove (&c->streams[i], &c->streams[i + 1],
                     (c->n_streams - i - 1) * sizeof c->streams[i]);
        c->n_streams--;
    }
    return found ? rc : -1;
}

static int
bawk_fflush_stream_key (bawk_ctx *c, const char *key)
{
    int found = 0, rc = 0;
    for (size_t i = 0; i < c->n_streams; i++) {
        if (strcmp (c->streams[i].key, key) != 0)
            continue;
        if (c->streams[i].op != 1 && c->streams[i].op != 2 && c->streams[i].op != 3)
            continue;
        found = 1;
        if (fflush (c->streams[i].fp) != 0)
            rc = -1;
    }
    return found ? rc : -1;
}

static bawk_val bawk_eval_inner (bawk_ctx *c, bawk_node *n);

/* Depth-guarded entry. Wrapping the recursive interior is enough — every
   recursive call in bawk_eval_inner spells `bawk_eval(...)` and so is
   re-checked. */
static bawk_val
bawk_eval (bawk_ctx *c, bawk_node *n)
{
    int limit = c->max_stack > 0 ? c->max_stack : BAWK_DEFAULT_MAX_STACK;
    if (++c->eval_depth > limit) {
        c->eval_depth--;
        builtin_error ("awk: eval depth limit (%d) exceeded", limit);
        c->exit_flag = 1; c->exit_code = 2; c->fatal_flag = 1;
        bawk_val r = {0};
        return r;
    }
    bawk_val r = bawk_eval_inner (c, n);
    c->eval_depth--;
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
    if (c->out) fflush (c->out);
    fflush (stdout);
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
    if (c->out) fflush (c->out);
    fflush (stdout);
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
        char key[32], text[64];
        snprintf (key, sizeof key, "%ld", c->in_next++);
        bawk_val *slot = bawk_array_slot (c->argv_var, key, strlen (key), 0);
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
} bawk_lref;

static bawk_lref
bawk_lref_resolve (bawk_ctx *c, bawk_node *lhs)
{
    bawk_lref ref = {0};
    if (!lhs) return ref;
    if (lhs->kind == N_IDENT) {
        if (!strcmp (lhs->sval, "FS")) {
            ref.kind = BAWK_LREF_SLOT;
            ref.special = &c->FS;
            ref.special_len = &c->FSlen;
            return ref;
        }
        if (!strcmp (lhs->sval, "OFS")) {
            ref.kind = BAWK_LREF_SLOT;
            ref.special = &c->OFS;
            ref.special_len = &c->OFSlen;
            return ref;
        }
        if (!strcmp (lhs->sval, "ORS")) {
            ref.kind = BAWK_LREF_SLOT;
            ref.special = &c->ORS;
            ref.special_len = &c->ORSlen;
            return ref;
        }
        if (!strcmp (lhs->sval, "SUBSEP")) {
            ref.kind = BAWK_LREF_SLOT;
            ref.special = &c->SUBSEP;
            ref.special_len = &c->SUBSEPlen;
            return ref;
        }
        if (!strcmp (lhs->sval, "CONVFMT")) {
            ref.kind = BAWK_LREF_SLOT;
            ref.special = &c->CONVFMT;
            return ref;
        }
        if (!strcmp (lhs->sval, "OFMT")) {
            ref.kind = BAWK_LREF_SLOT;
            ref.special = &c->OFMT;
            return ref;
        }
        /* FILENAME is assignable; the value read back (and shown in a
           fatal error's "(FILENAME=F FNR=N)") is the one assigned. */
        if (!strcmp (lhs->sval, "FILENAME")) {
            ref.kind = BAWK_LREF_SLOT;
            ref.special = &c->FILENAME;
            return ref;
        }
        /* NF is assignable (POSIX): setting it truncates or zero-pads the
           field list and rebuilds $0 via OFS. */
        if (!strcmp (lhs->sval, "NF")) {
            ref.kind = BAWK_LREF_NF;
            return ref;
        }
        if (!strcmp (lhs->sval, "NR") || !strcmp (lhs->sval, "FNR")) {
            ref.kind = BAWK_LREF_SLOT;
            ref.slot = !strcmp (lhs->sval, "NR") ? &c->NR : &c->FNR;
            return ref;
        }
        bawk_var *v = bawk_lookup_scalar (c, lhs->sval);
        if (bawk_array_as_scalar (c, v, lhs->sval)) return ref;
        ref.kind = BAWK_LREF_SLOT;
        ref.slot = &v->val;
        return ref;
    }
    if (lhs->kind == N_INDEX) {
        bawk_var *v = bawk_lookup_array (c, lhs->sval);
        size_t skey_len;
        char *skey = bawk_eval_subscript_key (c, lhs->A, &skey_len);
        if (!skey) return ref;
        bawk_val *slot = bawk_array_slot (v, skey, skey_len, 1);
        free (skey);
        if (slot) {
            ref.kind = BAWK_LREF_SLOT;
            ref.slot = slot;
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

static bawk_val
bawk_lref_get (bawk_ctx *c, bawk_lref *ref)
{
    bawk_val r = {0};
    if (!ref || ref->kind == BAWK_LREF_BAD) return r;
    if (ref->kind == BAWK_LREF_NF) {
        bawk_val_set_num (&r, (double) c->nf);
        return r;
    }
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
        int newnf = (int) bawk_val_to_num (&rhs);
        bawk_val_free (&rhs);
        bawk_assign_nf (c, newnf);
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

static bawk_val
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
    bawk_lref lv = {0};
    if (target == BAWK_GETLINE_TARGET_LVALUE)
        lv = bawk_lref_resolve (c, n->B);

    if (source == BAWK_GETLINE_FILE || source == BAWK_GETLINE_PIPE) {
        sv = bawk_eval (c, n->A);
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

static bawk_val
bawk_eval_ident (bawk_ctx *c, bawk_node *n)
{
    bawk_val r = {0};
    switch ((bawk_special_id) bawk_n_op (n)) {
        case BAWK_SPECIAL_NR: return bawk_counter_read (&c->NR);
        case BAWK_SPECIAL_FNR: return bawk_counter_read (&c->FNR);
        case BAWK_SPECIAL_NF: bawk_val_set_num (&r, (double) c->nf); return r;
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
    if      (!strcmp (n->sval, "NR")) return bawk_counter_read (&c->NR);
    else if (!strcmp (n->sval, "FNR")) return bawk_counter_read (&c->FNR);
    else if (!strcmp (n->sval, "NF")) bawk_val_set_num (&r, (double) c->nf);
    else if (!strcmp (n->sval, "FS")) bawk_val_set_mem (&r, c->FS ? c->FS : " ", c->FS ? c->FSlen : 1);
    else if (!strcmp (n->sval, "OFS")) bawk_val_set_mem (&r, c->OFS ? c->OFS : " ", c->OFS ? c->OFSlen : 1);
    else if (!strcmp (n->sval, "SUBSEP")) bawk_val_set_mem (&r, c->SUBSEP ? c->SUBSEP : "\034", c->SUBSEP ? c->SUBSEPlen : 1);
    else if (!strcmp (n->sval, "CONVFMT")) bawk_val_set_str (&r, c->CONVFMT ? c->CONVFMT : "%.6g");
    else if (!strcmp (n->sval, "OFMT")) bawk_val_set_str (&r, c->OFMT ? c->OFMT : "%.6g");
    else if (!strcmp (n->sval, "ORS")) bawk_val_set_mem (&r, c->ORS ? c->ORS : "\n", c->ORS ? c->ORSlen : 1);
    else if (!strcmp (n->sval, "FILENAME")) bawk_val_set_str (&r, c->FILENAME ? c->FILENAME : "");
    else if (!strcmp (n->sval, "RSTART")) bawk_val_set_num (&r, (double) c->RSTART);
    else if (!strcmp (n->sval, "RLENGTH")) bawk_val_set_num (&r, (double) c->RLENGTH);
    else {
        bawk_var *v = bawk_lookup_scalar (c, n->sval);
        if (bawk_array_as_scalar (c, v, n->sval)) return r;
        bawk_val_read (&r, &v->val);
    }
    return r;
}

static bawk_val
bawk_eval_index (bawk_ctx *c, bawk_node *n)
{
    bawk_val r = {0};
    bawk_var *v = bawk_lookup_array (c, n->sval);
    size_t skey_len;
    char *skey = bawk_eval_subscript_key (c, n->A, &skey_len);
    if (!skey) { bawk_val_set_str (&r, ""); return r; }
    bawk_val *slot = bawk_array_slot (v, skey, skey_len, 1);
    free (skey);
    bawk_val_read (&r, slot);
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

static bawk_val
bawk_eval_assign (bawk_ctx *c, bawk_node *n)
{
    bawk_val r = {0};
    bawk_val rhs = bawk_eval (c, bawk_n_rhs (n));
    int op = (int) n->nval;
    bawk_lref ref = bawk_lref_resolve (c, bawk_n_lhs (n));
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
    bawk_val nv = {0};
    bawk_val_set_num (&nv, v);
    bawk_val_free (&cur);
    bawk_val_free (&rhs);
    bawk_lref_set (c, &ref, nv);
    bawk_val_set_num (&r, v);
    return r;
}

static bawk_val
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
        bawk_val_set_num (&r, v);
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

static FILE *
bawk_print_stream (bawk_ctx *c, bawk_node *n)
{
    if (!n->nval || !n->B) return c->out;
    bawk_val tv = bawk_eval (c, n->B);
    FILE *out = NULL;
    if (!c->fatal_flag) {
        char buf[256];
        const char *target = bawk_val_to_str (&tv, buf, sizeof buf);
        out = bawk_get_stream (c, target, (int) n->nval);
        if (!out) {
            int err = errno;
            if (c->mawk)
                builtin_error ("cannot open \"%s\" for output (%s)", target, strerror (err));
            else {
                char loc[512];
                bawk_srcloc (c->cur_off, loc, sizeof loc);
                builtin_error ("%s: fatal: cannot redirect to `%s': %s", loc, target, strerror (err));
            }
            c->exit_flag = c->fatal_flag = 1;
            c->exit_code = 2;
        }
    }
    bawk_val_free (&tv);
    return out;
}

/* Set when a write to standard output fails, with the reason; awk_builtin
   gives it back in errno for the report. */
static int bawk_stdout_errno;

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

static bawk_val
bawk_eval_print (bawk_ctx *c, bawk_node *n)
{
    bawk_val r = {0};
    const char *ofs = c->OFS ? c->OFS : " ";
    const char *ors = c->ORS ? c->ORS : "\n";
    size_t ofslen = c->OFS ? c->OFSlen : 1, orslen = c->ORS ? c->ORSlen : 1;
    FILE *out = bawk_print_stream (c, n);
    if (!out) return r;
    if (!n->A) {
        if (c->fld[0].s) fwrite (c->fld[0].s, 1, c->fld[0].len, out);
    } else {
        /* Every argument is evaluated before anything is written, so a
           fatal error in one (division by zero) prints nothing, as gawk. */
        int nargs = 0, i = 0;
        for (bawk_node *p = n->A; p; p = p->next) nargs++;
        bawk_val *vals = bawk_calloc ((size_t) nargs, sizeof *vals);
        for (bawk_node *p = n->A; p; p = p->next) vals[i++] = bawk_eval (c, p->A);
        if (c->fatal_flag) {
            for (i = 0; i < nargs; i++) bawk_val_free (&vals[i]);
            free (vals);
            return r;
        }
        for (i = 0; i < nargs; i++) {
            bawk_val *v = &vals[i];
            if (i) fwrite (ofs, 1, ofslen, out);
            char b[64]; size_t sl = 0;
            const char *s = (!v->s && v->have_n)
                ? bawk_num_to_str (v->n, bawk_ofmt, b, sizeof b)
                : bawk_val_to_strl (v, b, sizeof b, &sl);
            if (!v->s && v->have_n) sl = strlen (s);
            fwrite (s, 1, sl, out);
            bawk_val_free (v);
        }
        free (vals);
    }
    fwrite (ors, 1, orslen, out);
    if (out == stdout) bawk_stdout_sent (c);
    return r;
}

static bawk_val
bawk_eval_printf (bawk_ctx *c, bawk_node *n)
{
    bawk_val r = {0};
    if (!n->A) {
        bawk_missing_format_arg (c, c->out, NULL, NULL, 0);
        return r;
    }
    FILE *out = bawk_print_stream (c, n);
    if (!out) return r;
    bawk_val fmtv = bawk_eval (c, n->A->A);
    char b[64]; size_t fl; const char *fmt = bawk_val_to_strl (&fmtv, b, sizeof b, &fl);
    int nargs = 0;
    for (bawk_node *p = n->A->next; p; p = p->next) nargs++;
    bawk_val *aargs = nargs > 0 ? bawk_calloc ((size_t) nargs, sizeof *aargs) : NULL;
    int ai = 0;
    for (bawk_node *p = n->A->next; p; p = p->next) aargs[ai++] = bawk_eval (c, p->A);
    size_t rl = 0;
    char *res = c->fatal_flag ? NULL : bawk_format (c, out, fmt, fl, aargs, nargs, &rl, 0);
    if (res) fwrite (res, 1, rl, out);
    if (out == stdout) bawk_stdout_sent (c);
    free (res);
    for (int j = 0; j < nargs; j++) bawk_val_free (&aargs[j]);
    free (aargs);
    bawk_val_free (&fmtv);
    return r;
}

static bawk_val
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

static bawk_val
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

static bawk_val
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

static bawk_val
bawk_eval_forin (bawk_ctx *c, bawk_node *n)
{
    bawk_val r = {0};
    bawk_var *arr = bawk_lookup_array (c, bawk_n_array_name (n));
    /* Deleting an element shifts the live array. Iterate its original keys
       so the body can delete entries or replace the whole array. */
    int count = arr->n_a;
    bawk_val *keys = bawk_calloc ((size_t) count, sizeof *keys);
    for (int i = 0; i < count; i++)
        bawk_val_set_mem (&keys[i], arr->akey[i], arr->aklen[i]);

    for (int i = 0; i < count; i++) {
        bawk_var *kv = bawk_lookup_scalar (c, n->sval);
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
    for (int i = 0; i < v->n_a; i++) {
        free (v->akey[i]);
        bawk_val_free (&v->aval[i]);
    }
    v->n_a = 0;
    v->is_array = 1;
}

static void
bawk_split_put (bawk_ctx *c, bawk_var *arr, int index, const char *piece, size_t len)
{
    char key[16];
    int n = snprintf (key, sizeof key, "%d", index);
    bawk_val *slot = bawk_array_slot (arr, key, (size_t) n, 1);
    if (slot) bawk_val_set_field (c, slot, piece, len);
}

static bawk_val
bawk_eval_delete (bawk_ctx *c, bawk_node *n)
{
    bawk_val r = {0};
    bawk_var *v = bawk_lookup_array (c, n->sval);
    v->is_array = 1;
    if (!n->A) {
        bawk_array_clear (v);
        return r;
    }
    size_t skey_len;
    char *skey = bawk_eval_subscript_key (c, n->A, &skey_len);
    if (!skey) return r;
    for (int i = 0; i < v->n_a; i++) {
        if (v->aklen[i] == skey_len && !memcmp (v->akey[i], skey, skey_len)) {
            free (v->akey[i]);
            bawk_val_free (&v->aval[i]);
            for (int j = i + 1; j < v->n_a; j++) { v->akey[j-1] = v->akey[j]; v->aklen[j-1] = v->aklen[j]; v->aval[j-1] = v->aval[j]; }
            v->n_a--;
            break;
        }
    }
    free (skey);
    return r;
}

static bawk_val
bawk_eval_inarray (bawk_ctx *c, bawk_node *n)
{
    bawk_val r = {0};
    bawk_var *v = bawk_lookup_array (c, n->sval);
    if (n->A && !n->A->next) {
        bawk_val kv = bawk_eval (c, n->A);
        char tmp[64]; size_t kl;
        const char *ks = bawk_val_to_strl (&kv, tmp, sizeof tmp, &kl);
        bawk_val *slot = bawk_array_slot (v, ks, kl, 0);
        bawk_val_set_num (&r, slot ? 1.0 : 0.0);
        bawk_val_free (&kv);
        return r;
    }
    size_t skey_len;
    char *skey = bawk_eval_subscript_key (c, n->A, &skey_len);
    if (!skey) return r;
    bawk_val *slot = bawk_array_slot (v, skey, skey_len, 0);
    bawk_val_set_num (&r, slot ? 1.0 : 0.0);
    free (skey);
    return r;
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
        case N_REGEX_MATCH: {
            bawk_val A = bawk_eval (c, n->A);
            char buf[64]; size_t sl;
            const char *s = bawk_val_to_strl (&A, buf, sizeof buf, &sl);
            int ok;
            if (n->B->kind == N_REGEX) {
                ok = (bawk_regexec (&n->B->re, s, sl, 0, NULL) == 0);
            } else {
                bawk_val B = bawk_eval (c, n->B);
                regex_t re;
                char pb[64]; size_t pl;
                const char *ps = bawk_val_to_strl (&B, pb, sizeof pb, &pl);
                if (bawk_runtime_regex (c, &re, ps, pl) != 0) ok = 0;
                else { ok = (bawk_regexec (&re, s, sl, 0, NULL) == 0); regfree (&re); }
                bawk_val_free (&B);
            }
            if ((int) n->nval == 1) ok = !ok;
            bawk_val_free (&A);
            bawk_val_set_num (&r, ok);
            return r;
        }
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
        case N_CALL: {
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
                        if (v && v->is_array) { bawk_val_set_num (&r, (double) v->n_a); break; }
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
                        len -= start;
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
                case BFN_SQRT: bawk_val_set_num (&r, sqrt (bawk_val_to_num (&args[0]))); break;
                case BFN_SIN:  bawk_val_set_num (&r, sin  (bawk_val_to_num (&args[0]))); break;
                case BFN_COS:  bawk_val_set_num (&r, cos  (bawk_val_to_num (&args[0]))); break;
                case BFN_LOG:  bawk_val_set_num (&r, log  (bawk_val_to_num (&args[0]))); break;
                case BFN_EXP:  bawk_val_set_num (&r, exp  (bawk_val_to_num (&args[0]))); break;
                case BFN_ATAN2:
                    bawk_val_set_num (&r, atan2 (bawk_val_to_num (&args[0]),
                                                 bawk_val_to_num (&args[1])));
                    break;
                case BFN_RAND:
                    /* Uniform in [0,1). bash-os uses random(); values differ
                       from gawk's PRNG but the contract (range + reproducible
                       after srand(seed)) matches. */
                    bawk_val_set_num (&r, (double) random () / 2147483648.0);
                    break;
                case BFN_SRAND: {
                    /* Seed the PRNG; return the PREVIOUS seed (POSIX). No arg
                       seeds from the wall clock. */
                    unsigned prev = c->random_seed;
                    unsigned seed = (n_args >= 1)
                        ? (unsigned) bawk_val_to_num (&args[0])
                        : (unsigned) time (NULL);
                    srandom (seed);
                    c->random_seed = seed;
                    bawk_val_set_num (&r, (double) prev);
                    break;
                }
                case BFN_CLOSE: {
                    if (n_args < 1) { bawk_val_set_num (&r, -1); break; }
                    char b[256];
                    const char *key = bawk_val_to_str (&args[0], b, sizeof b);
                    /* gawk synchronizes regular output before closing. */
                    fflush (stdout);
                    bawk_val_set_num (&r, (double) bawk_close_stream_key (c, key));
                    break;
                }
                case BFN_FFLUSH: {
                    int rc;
                    if (n_args == 0) {
                        rc = fflush (NULL);
                    } else {
                        char b[256];
                        const char *key = bawk_val_to_str (&args[0], b, sizeof b);
                        if (*key == '\0') rc = fflush (NULL);
                        else if (!strcmp (key, "/dev/stdout")) rc = fflush (stdout);
                        else if (!strcmp (key, "/dev/stderr")) rc = fflush (stderr);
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
                        int st = system (cmd);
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
                    char *src; size_t srclen;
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
                        src = bawk_memdup (ts, srclen);
                    } else if (have_target) {
                        bawk_val tv = bawk_lref_get (c, &target_ref);
                        char sb[64];
                        const char *ts = bawk_val_to_strl (&tv, sb, sizeof sb, &srclen);
                        src = bawk_memdup (ts, srclen);
                        bawk_val_free (&tv);
                    } else {
                        srclen = c->fld[0].len;
                        src = bawk_memdup (c->fld[0].s ? c->fld[0].s : "", srclen);
                    }
                    if (!src) {
                        bawk_val_set_num (&r, 0);
                        break;
                    }
                    char rb[64]; size_t repllen;
                    const char *replstr = bawk_val_to_strl (&args[1], rb, sizeof rb, &repllen);
                    const char *replend = replstr + repllen;
                    /* Use the AST node's pre-compiled regex when the first arg
                       is a literal /…/ — avoids per-record regcomp in hot loops. */
                    regex_t local_re;
                    regex_t *re_p = NULL;
                    int own_re = 0;
                    if (n->A->A->kind == N_REGEX && n->A->A->re_ok) {
                        re_p = &n->A->A->re;
                    } else {
                        char ab[64]; size_t patlen;
                        const char *patstr = bawk_val_to_strl (&args[0], ab, sizeof ab, &patlen);
                        if (bawk_runtime_regex (c, &local_re, patstr, patlen) != 0) {
                            bawk_val_set_num (&r, 0); free (src); break;
                        }
                        own_re = 1;
                        re_p = &local_re;
                    }
#define re (*re_p)  /* lets the unchanged body below say `regexec(&re, ...)` */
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
                    free (out); free (src);
                    if (own_re) regfree (&re);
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
                    regex_t local_re;
                    regex_t *re_p;
                    int own_re = 0;
                    if (n->A->next && n->A->next->A->kind == N_REGEX
                        && n->A->next->A->re_ok) {
                        re_p = &n->A->next->A->re;
                    } else {
                        char bb[64]; size_t pl;
                        const char *p = bawk_val_to_strl (&args[1], bb, sizeof bb, &pl);
                        if (bawk_runtime_regex (c, &local_re, p, pl) != 0) {
                            bawk_val_set_num (&r, 0); break;
                        }
                        own_re = 1;
                        re_p = &local_re;
                    }
                    regmatch_t m;
                    int rrc = bawk_regexec (re_p, s, sl, 0, &m);
                    if (own_re) regfree (re_p);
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
                    regex_t sre;
                    regex_t *re_p = NULL;
                    int own_re = 0;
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
                        if (bawk_runtime_regex (c, &sre, delim, dl) != 0) break;
                        own_re = 1;
                        re_p = &sre;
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
                        if (own_re) regfree (re_p);
                    }
                    bawk_val_set_num (&r, (double) cnt);
                    break;
                }
            }
            for (int j = 0; j < n_args; j++) bawk_val_free (&args[j]);
            free (args);
            return r;
        }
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
                if (!c->fatal_flag) c->exit_code = (int) bawk_val_to_num (&v);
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
        case N_USERCALL: {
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
                if (t->is_array || (!t->val.s && !t->val.have_n && t->n_a == 0))
                    byref[ai] = t;
            }
            ai = 0;
            for (bawk_node *p = n->A; p; p = p->next, ai++) {
                if (ai < f->n_params && byref[ai]) { args[ai].strnum = BAWK_UNINIT; continue; }
                args[ai] = bawk_eval (c, p->A);
            }
            /* Save each parameter's whole state (for local-scope semantics):
               its scalar, its array and any reference binding. */
            bawk_var *saved = (f->n_params > 0) ? bawk_calloc ((size_t) f->n_params, sizeof *saved) : NULL;
            unsigned char *kept = (f->n_params > 0) ? bawk_calloc ((size_t) f->n_params, 1) : NULL;
            for (int j = 0; j < f->n_params; j++) {
                bawk_var *v = bawk_lookup_or_create (c, f->params[j]);
                bawk_var *self = v;
                while (self->ref) self = self->ref;
                if (byref[j] && byref[j] == self) {
                    /* f(a) with parameter a: the same array already. */
                    kept[j] = 1;
                    if (j < n_args) bawk_val_free (&args[j]);
                    continue;
                }
                saved[j] = *v;
                v->val = (bawk_val){0};
                v->is_array = 0; v->akey = NULL; v->aklen = NULL; v->aval = NULL;
                v->n_a = v->cap_a = 0; v->ref = byref[j];
                /* Bind to arg value (or zero if not enough args). */
                if (j < n_args) v->val = args[j];
            }
            free (byref);
            /* Eval body. */
            bawk_val v = bawk_eval (c, f->body);
            bawk_val_free (&v);
            /* Capture return value. */
            bawk_val ret = c->return_val;
            c->return_val = (bawk_val){0};
            c->return_flag = 0;
            /* Restore params, dropping the call's local arrays. */
            for (int j = 0; j < f->n_params; j++) {
                if (kept[j]) continue;
                bawk_var *v2 = bawk_lookup_or_create (c, f->params[j]);
                bawk_val_free (&v2->val);
                for (int k = 0; k < v2->n_a; k++) { free (v2->akey[k]); bawk_val_free (&v2->aval[k]); }
                free (v2->akey); free (v2->aklen); free (v2->aval);
                v2->val = saved[j].val;
                v2->is_array = saved[j].is_array;
                v2->akey = saved[j].akey; v2->aklen = saved[j].aklen; v2->aval = saved[j].aval;
                v2->n_a = saved[j].n_a; v2->cap_a = saved[j].cap_a;
                v2->ref = saved[j].ref;
            }
            free (saved);
            free (kept);
            free (args);
            return ret;
        }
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
            if (n->re_ok) regfree (&n->re);
            free (n);
        }
        free (P->all);
        for (int i = 0; i < P->n_names; i++) free (P->names[i]);
        free (P->names); free (P->name_use);
        P->names = NULL; P->name_use = NULL; P->n_names = P->cap_names = 0;
    }
    if (c) {
        for (int i = 0; i <= c->nf; i++) bawk_val_free (&c->fld[i]);
        free (c->fld);
        bawk_var *v = c->head;
        while (v) {
            bawk_var *nx = v->next;
            free (v->name);
            bawk_val_free (&v->val);
            for (int i = 0; i < v->n_a; i++) {
                free (v->akey[i]);
                bawk_val_free (&v->aval[i]);
            }
            free (v->akey); free (v->aklen); free (v->aval);
            free (v);
            v = nx;
        }
        bawk_input_close (c);
        bawk_val_free (&c->NR); bawk_val_free (&c->FNR);
        /* Regex-RS buffers are per run: the builtin runs in the shell. */
        for (size_t i = 0; i < sizeof bawk_rsbufs / sizeof *bawk_rsbufs; i++) {
            free (bawk_rsbufs[i].buf);
            bawk_rsbufs[i] = (bawk_rsbuf){0};
        }
        free (c->FS); free (c->OFS); free (c->ORS); free (c->SUBSEP); free (c->FILENAME);
        free (c->CONVFMT); free (c->OFMT);
        /* Drop the active-format pointers (they aliased freed ctx storage). */
        bawk_convfmt = "%.6g"; bawk_ofmt = "%.6g";
        /* Stage B: close any open redirected streams. Pipe streams (op
           3/4) use the V42-11 guarded EINTR-safe waitpid reap; file
           streams (op 1/2/5) use plain fclose. */
        for (size_t i = 0; i < c->n_streams; i++) {
            if (c->streams[i].fp) {
                bawk_close_one_stream (&c->streams[i]);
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
            for (int i = 0; i < f->n_params; i++) free (f->params[i]);
            free (f->params);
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

/* Debian's awk and nawk are mawk, so those names run the mawk dialect.
   The variable BASHOS_AWK_DIALECT set to gawk or mawk chooses one
   whatever the name; under any other name the builtin is GNU awk. */
static int
bawk_mawk_dialect (void)
{
    const char *d = get_string_value ("BASHOS_AWK_DIALECT");
    if (d && !strcmp (d, "gawk")) return 0;
    if (d && !strcmp (d, "mawk")) return 1;
    const char *name = bos_shim_prog_name ("awk");
    return !strcmp (name, "mawk") || !strcmp (name, "awk") || !strcmp (name, "nawk");
}

static void
bawk_usage (void)
{
    fprintf (stderr, "Usage: %s [-F SEP] [-v VAR=VAL] [-e SCRIPT] [-f FILE] [SCRIPT] [FILE...]\n",
             bos_shim_prog_name ("awk"));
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
        && setvbuf (stdout, NULL, _IOFBF, 0) == 0)
        bawk_stdout_changed = 1;
    bawk_stdout_errno = 0;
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
    if (ctx.mawk) {
        struct timespec ts;
        clock_gettime (CLOCK_REALTIME, &ts);
        ctx.random_seed = (unsigned) ts.tv_sec ^ (unsigned) ts.tv_nsec ^ ((unsigned) getpid () << 16);
        srandom (ctx.random_seed);
    } else
        srandom (1);
    bawk_val_set_num (&ctx.NR, 0); bawk_val_set_num (&ctx.FNR, 0);
    ctx.out = stdout;
    ctx.out_tty = isatty (fileno (stdout));
    ctx.out_unbuffered = bos_stdbuf_output () == BOS_STDBUF_NONE;
    ctx.max_stack = BAWK_DEFAULT_MAX_STACK;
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
	                puts ("awk: POSIX-subset awk");
	                puts ("Usage: awk [-F SEP] [-v VAR=VAL] [-e SCRIPT] [-f FILE] [SCRIPT] [FILE...]");
                    goto option_success;
	            }
                if (!strcmp (w, "--version") || !strcmp (w, "-V")) {
                    puts ("awk 1.0 (bash-loadable)");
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
                            printf ("Usage: %s [Options] [Program] [file ...]\n", bos_shim_prog_name ("awk"));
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
                                srandom ((unsigned) num);
                                /* srand() then reports 0 as the old seed, as mawk does. */
                                ctx.random_seed = ctx.mawk ? 0 : (unsigned) num;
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
        char key[32];
        bawk_val_set_num (&argc->val, (double) (n_files + 1));
        argv->is_array = 1;
        bawk_val *slot = bawk_array_slot (argv, "0", 1, 1);
        if (slot) bawk_val_set_str (slot, "awk");
        for (int i = 0; i < n_files; i++) {
            snprintf (key, sizeof key, "%d", i + 1);
            slot = bawk_array_slot (argv, key, strlen (key), 1);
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

    bawk_parser P = { .L = &L, .mawk = ctx.mawk };
    bawk_node *prog = bawk_parse_program (&P);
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

    int rc = ctx.exit_code;
    bawk_free_all (&P, &ctx);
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

struct builtin awk_struct = {
    "awk",
    awk_builtin,
    BUILTIN_ENABLED,
    awk_doc,
    "awk [-F SEP] [-v VAR=VAL] [-f FILE] [-e SCRIPT] [SCRIPT] [FILE...]",
    0
};
