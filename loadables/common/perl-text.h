/* SPDX-License-Identifier: MIT */
/* perl-text.h: the part of Perl that changes a text in $_: expressions with
   scalars, arrays and hashes, s///, m//, tr///, the functions for text, and
   conditions and loops. There are no references, no subs and nothing that
   starts a program. Written for bash-os from perlsyn, perlop, perlre and
   perlfunc and from the observed behaviour of Perl 5.40. */
#ifndef BASHOS_PERL_TEXT_H
#define BASHOS_PERL_TEXT_H

#define PCRE2_CODE_UNIT_WIDTH 8
#include <pcre2.h>
#include <sys/stat.h>
#include <ctype.h>
#include <errno.h>
#include <math.h>
#include <stdarg.h>
#include <stdint.h>
#include <time.h>
#include <wchar.h>
#include <wctype.h>
#include "finish-output.h"

/* End with STATUS. Perl writes what it has printed last of all. */
static void __attribute__ ((noreturn))
pt_exit (int status)
{
    fflush (stderr);
    int error = bos_output_error ();
    if (error) {
        fprintf (stderr, "Unable to flush stdout: %s\n", strerror (error));
        if (!status)
            status = 1;
    }
    _exit (status);
}

/* ---- memory: what lives until the next text ---- */

struct pt_block { struct pt_block *next; };
static struct pt_block *pt_blocks;

static void *
pt_new (size_t size)
{
    struct pt_block *b = xmalloc (16 + size);

    b->next = pt_blocks;
    pt_blocks = b;
    return memset ((char *) b + 16, 0, size);
}

static void
pt_free_all (void)
{
    while (pt_blocks) {
        struct pt_block *next = pt_blocks->next;
        free (pt_blocks);
        pt_blocks = next;
    }
}

/* ---- values ---- */

typedef struct { char *s; size_t n; long double d; int kind; } pt_value;
enum { PT_UNDEF, PT_TEXT, PT_NUMBER };

typedef struct { pt_value *v; size_t n, room; } pt_list;

struct pt_variable {
    struct pt_variable *next;
    char sigil, *name;                  /* '$', '@' or '%' */
    pt_value v;
    pt_list list;                       /* of a hash: keys and values in turn */
    int own;                            /* my: new for each text */
    int gone;                           /* its block has ended */
};

static struct pt_variable *pt_variables, *pt_topic;
static int pt_wide;                     /* the text is UTF-8 */

static pt_value
pt_text (const char *s, size_t n)
{
    pt_value v = { pt_new (n + 1), n, 0, PT_TEXT };

    memcpy (v.s, s, n);
    return v;
}

/* Whole numbers have 64 bits, others those of a double. */
static pt_value
pt_number (long double d)
{
    if (d != floorl (d) || fabsl (d) >= 18446744073709551616.0L)
        d = (double) d;
    return (pt_value) { NULL, 0, d, PT_NUMBER };
}

/* V as a text. */
static pt_value
pt_as_text (pt_value v)
{
    char text[64];

    if (v.kind == PT_TEXT)
        return v;
    if (v.kind == PT_UNDEF)
        return pt_text ("", 0);
    if (v.d == floorl (v.d) && fabsl (v.d) < 18446744073709551616.0L)
        snprintf (text, sizeof text, "%.0Lf", v.d + 0.0L);
    else if (isnan (v.d))
        strcpy (text, "NaN");
    else if (isinf (v.d))
        strcpy (text, v.d < 0 ? "-Inf" : "Inf");
    else
        snprintf (text, sizeof text, "%.15g", (double) v.d);
    return pt_text (text, strlen (text));
}

static long double
pt_as_number (pt_value v)
{
    if (v.kind != PT_TEXT)
        return v.kind == PT_NUMBER ? v.d : 0;
    const char *p = v.s;
    while (isspace ((unsigned char) *p))
        p++;
    const char *q = p + (*p == '-' || *p == '+');
    if (!isdigit ((unsigned char) *q) && !(*q == '.' && isdigit ((unsigned char) q[1])))
        return 0;
    if (*q == '0' && (q[1] == 'x' || q[1] == 'X'))
        return 0;
    return pt_number (p[strspn (p, "+-0123456789")] == '.' || strpbrk (p, "eE") ? strtod (p, NULL) : strtold (p, NULL)).d;
}

static int
pt_is_true (pt_value v)
{
    if (v.kind == PT_NUMBER)
        return v.d != 0;
    return v.kind == PT_TEXT && v.n && !(v.n == 1 && *v.s == '0');
}

static void
pt_push (pt_list *l, pt_value v)
{
    if (l->n == l->room) {
        size_t room = l->room ? l->room * 2 : 8;
        pt_value *more = pt_new (room * sizeof *more);
        if (l->n)
            memcpy (more, l->v, l->n * sizeof *more);
        l->v = more;
        l->room = room;
    }
    l->v[l->n++] = v;
}

/* Store V in a variable, whose text has memory of its own. */
static void
pt_store (pt_value *to, pt_value v)
{
    char *old = to->kind == PT_TEXT ? to->s : NULL;

    if (v.kind == PT_TEXT) {
        char *copy = xmalloc (v.n + 1);
        memcpy (copy, v.s, v.n);
        copy[v.n] = '\0';
        v.s = copy;
    }
    *to = v;
    free (old);
}

/* The element AT of a variable's list, which grows for it. */
static pt_value *
pt_element (pt_list *l, size_t at)
{
    if (at >= l->room) {
        size_t room = at < 8 ? 16 : at * 2;
        l->v = xrealloc (l->v, room * sizeof *l->v);
        memset (l->v + l->room, 0, (room - l->room) * sizeof *l->v);
        l->room = room;
    }
    if (at >= l->n)
        l->n = at + 1;
    return l->v + at;
}

static void
pt_empty (pt_list *l)
{
    for (size_t i = 0; i < l->n; i++)
        pt_store (l->v + i, (pt_value) { 0 });
    l->n = 0;
}

static struct pt_variable *
pt_variable (char sigil, const char *name)
{
    struct pt_variable *v;

    for (v = pt_variables; v; v = v->next)
        if (!v->gone && v->sigil == sigil && !strcmp (v->name, name))
            return v;
    return NULL;
}

static struct pt_variable *
pt_declare (char sigil, const char *name)
{
    struct pt_variable *v = pt_variable (sigil, name);

    if (!v) {
        v = xmalloc (sizeof *v);
        memset (v, 0, sizeof *v);
        v->sigil = sigil;
        v->name = savestring (name);
        v->next = pt_variables;
        pt_variables = v;
    }
    return v;
}

/* The variables made since MARK are no longer seen. */
static void
pt_end_scope (struct pt_variable *mark)
{
    for (struct pt_variable *v = pt_variables; v != mark; v = v->next)
        if (v->own)
            v->gone = 1;
}

/* The value for KEY in the hash H; NULL if there is none and it is not to be MADE. */
static pt_value *
pt_key (struct pt_variable *h, pt_value key, int made)
{
    pt_list *l = &h->list;

    for (size_t i = 0; i + 1 < l->n; i += 2)
        if (l->v[i].n == key.n && !memcmp (l->v[i].s, key.s, key.n))
            return l->v + i + 1;
    if (!made)
        return NULL;
    size_t at = l->n;
    pt_element (l, at + 1);
    pt_store (l->v + at, key);
    return l->v + at + 1;
}

/* ---- the program ---- */

enum pt_op {
    PT_CONST, PT_JOIN_PARTS, PT_SCALAR, PT_ARRAY, PT_HASH, PT_ELEMENT, PT_ENTRY, PT_LAST_INDEX, PT_CAPTURE, PT_NAMED,
    PT_MY, PT_LIST, PT_ASSIGN, PT_CHANGE, PT_AND, PT_OR, PT_DEFINED_OR, PT_NOT, PT_IF, PT_COMPARE, PT_ARITHMETIC,
    PT_NEGATIVE, PT_STEP, PT_MATCH, PT_SUBSTITUTE, PT_TRANSLITERATE, PT_CALL, PT_SLICE, PT_RANGE, PT_MAP, PT_FILE_TEST,
    PT_BLOCK, PT_WHILE, PT_FOREACH, PT_NEXT, PT_LAST, PT_RETURN, PT_NOTHING
};

struct pt_node {
    enum pt_op op;
    int how;                            /* what the operation needs to know */
    struct pt_node *a, *b, *c, *next;   /* next: in a list */
    struct pt_variable *var;
    pt_value v;
    /* m//, s/// and tr/// */
    uint32_t options;
    char *flags;
    pcre2_code *code;
    char *source;
    uint32_t *from, *to;
    size_t n_from, n_to;
    int line;
};

static const char *pt_program, *pt_at;
static const char *pt_outer;            /* the place in the program while a text of it is read */
static unsigned long pt_runs;
static int pt_flow;                     /* PT_NEXT, PT_LAST or PT_RETURN on the way out */

static int
pt_line (const char *at)
{
    int line = 1;

    if (pt_outer)
        at = pt_outer;
    for (const char *p = pt_program; p < at; p++)
        line += *p == '\n';
    return line;
}

static void __attribute__ ((noreturn, format (printf, 1, 2)))
pt_wrong (const char *format, ...)
{
    va_list args;

    va_start (args, format);
    vfprintf (stderr, format, args);
    va_end (args);
    fprintf (stderr, " at line %d, in:\n%s\n", pt_line (pt_at), pt_program);
    pt_exit (2);
}

static const char *pt_near;             /* what a message names, if not the place itself */

static void __attribute__ ((noreturn))
pt_syntax (void)
{
    while (isspace ((unsigned char) *pt_at))
        pt_at++;
    if (*pt_at)
        fprintf (stderr, "syntax error at line %d, near \"%s\"\n", pt_line (pt_at), pt_near ? pt_near : pt_at);
    else
        fprintf (stderr, "syntax error at line %d, at EOF\n", pt_line (pt_at) + 1);
    fprintf (stderr, "Execution of (eval 25) aborted due to compilation errors, in:\n%s\n", pt_program);
    pt_exit (2);
}

static struct pt_node *
pt_node (enum pt_op op, struct pt_node *a, struct pt_node *b)
{
    struct pt_node *n = xmalloc (sizeof *n);

    memset (n, 0, sizeof *n);
    n->op = op;
    n->a = a;
    n->b = b;
    n->line = pt_line (pt_at) + 1;
    return n;
}

static struct pt_node *
pt_constant (const char *s, size_t n)
{
    struct pt_node *c = pt_node (PT_CONST, NULL, NULL);

    c->v.s = xmalloc (n + 1);
    memcpy (c->v.s, s, n);
    c->v.s[n] = '\0';
    c->v.n = n;
    c->v.kind = PT_TEXT;
    return c;
}

static struct pt_node *pt_expression (int level);
static struct pt_node *pt_statements (int inner);
static struct pt_node *pt_braces (void);

static void
pt_space (void)
{
    for (;;) {
        while (isspace ((unsigned char) *pt_at))
            pt_at++;
        if (*pt_at != '#')
            return;
        while (*pt_at && *pt_at != '\n')
            pt_at++;
    }
}

static int
pt_is_name (int c)
{
    return isalnum (c) || c == '_';
}

/* Is WORD next? Then go past it. */
static int
pt_word (const char *word)
{
    size_t n = strlen (word);

    pt_space ();
    if (strncmp (pt_at, word, n) || (pt_is_name ((unsigned char) word[n - 1]) && pt_is_name ((unsigned char) pt_at[n])))
        return 0;
    if (pt_is_name ((unsigned char) *word)) {   /* WORD => and {WORD} are texts */
        const char *p = pt_at + n;
        while (isspace ((unsigned char) *p))
            p++;
        if (p[0] == '=' && p[1] == '>')
            return 0;
    }
    pt_at += n;
    return 1;
}

static void
pt_need (char c)
{
    pt_space ();
    if (*pt_at != c)
        pt_syntax ();
    pt_at++;
}

/* The text up to the end of a quoted thing that starts at pt_at with OPEN. */
static char *
pt_quoted (char open, const char *what, size_t *size)
{
    char close = open == '(' ? ')' : open == '[' ? ']' : open == '{' ? '}' : open == '<' ? '>' : open;
    const char *start = pt_at, *p = pt_at;
    int depth = 1;

    for (; *p; p++) {
        if (*p == '\\' && p[1])
            p++;
        else if (*p == close && !--depth)
            break;
        else if (*p == open && open != close)
            depth++;
    }
    if (!*p) {
        if (!strcmp (what, "string"))
            pt_wrong ("Can't find string terminator %c%c%c anywhere before EOF", close == '"' ? '\'' : '"', close, close == '"' ? '\'' : '"');
        pt_wrong ("%s not terminated", what);
    }
    char *text = xmalloc ((size_t) (p - start) + 1), *q = text;
    for (const char *s = start; s < p; s++) {
        /* A backslash before the delimiter only protects it. */
        if (*s == '\\' && s[1] == close && open == close && ispunct ((unsigned char) close) && !strchr ("|.*+?^$", close))
            s++;
        else if (*s == '\\')
            *q++ = *s++;
        *q++ = *s;
    }
    *q = '\0';
    *size = (size_t) (q - text);
    pt_at = p + 1;
    return text;
}

static size_t
pt_put_utf8 (char *to, uint32_t c)
{
    if (c < 0x80) {
        to[0] = (char) c;
        return 1;
    }
    if (c < 0x800) {
        to[0] = (char) (0xc0 | c >> 6);
        to[1] = (char) (0x80 | (c & 63));
        return 2;
    }
    if (c < 0x10000) {
        to[0] = (char) (0xe0 | c >> 12);
        to[1] = (char) (0x80 | (c >> 6 & 63));
        to[2] = (char) (0x80 | (c & 63));
        return 3;
    }
    to[0] = (char) (0xf0 | c >> 18);
    to[1] = (char) (0x80 | (c >> 12 & 63));
    to[2] = (char) (0x80 | (c >> 6 & 63));
    to[3] = (char) (0x80 | (c & 63));
    return 4;
}

/* The character at *P of a text that ends at END: a byte, or one of UTF-8. */
static uint32_t
pt_character (const char **p, const char *end)
{
    unsigned char c = (unsigned char) *(*p)++;

    if (!pt_wide || c < 0xc2 || c > 0xf4)
        return c;
    int more = c < 0xe0 ? 1 : c < 0xf0 ? 2 : 3;
    uint32_t value = c & (0x3f >> more);
    if (end - *p < more)
        return c;
    for (int i = 0; i < more; i++) {
        if (((*p)[i] & 0xc0) != 0x80)
            return c;
        value = value << 6 | ((*p)[i] & 0x3f);
    }
    *p += more;
    return value;
}

/* The escape after a backslash at *P. */
static uint32_t
pt_escape (const char **p)
{
    char c = *(*p)++;
    char *end;
    uint32_t value;

    switch (c) {
    case 'n': return '\n';
    case 't': return '\t';
    case 'r': return '\r';
    case 'f': return '\f';
    case 'a': return '\a';
    case 'e': return 27;
    case 'x':
        if (**p == '{') {
            value = (uint32_t) strtoul (*p + 1, &end, 16);
            *p = *end == '}' ? end + 1 : end;
            return value;
        }
        for (value = 0, c = 0; c < 2 && isxdigit ((unsigned char) **p); c++) {
            char digit[2] = { *(*p)++, 0 };
            value = value * 16 + (uint32_t) strtoul (digit, NULL, 16);
        }
        return value;
    case '0': case '1': case '2': case '3': case '4': case '5': case '6': case '7':
        for (value = (uint32_t) (c - '0'), c = 0; c < 2 && **p >= '0' && **p <= '7'; c++)
            value = value * 8 + (uint32_t) (*(*p)++ - '0');
        return value;
    }
    return (unsigned char) c;
}

static struct pt_node *
pt_name_of (char sigil, const char *name)
{
    struct pt_node *n = pt_node (sigil == '@' ? PT_ARRAY : sigil == '%' ? PT_HASH : PT_SCALAR, NULL, NULL);

    n->var = pt_variable (sigil, name);
    if (!n->var)
        pt_wrong ("Global symbol \"%c%s\" requires explicit package name (did you forget to declare \"my %c%s\"?)",
                  sigil, name, sigil, name);
    return n;
}

/* A key: {word}, {-word} or {expression}. */
static struct pt_node *
pt_subscript (void)
{
    const char *p = pt_at;

    while (isspace ((unsigned char) *p))
        p++;
    const char *start = p;
    p += *p == '-';
    while (pt_is_name ((unsigned char) *p))
        p++;
    const char *end = p;
    while (isspace ((unsigned char) *p))
        p++;
    if (*p == '}' && end > start && !isdigit ((unsigned char) *start)) {
        pt_at = p + 1;
        return pt_constant (start, (size_t) (end - start));
    }
    struct pt_node *n = pt_expression (0);
    pt_need ('}');
    return n;
}

/* A variable whose sigil is at pt_at. QUOTED: in a text. */
static struct pt_node *
pt_parse_variable (int quoted)
{
    char sigil = *pt_at++, name[200];
    size_t n = 0;
    int braces = 0;

    if (sigil == '$' && *pt_at == '#' && (pt_is_name ((unsigned char) pt_at[1]) || pt_at[1] == '{')) {
        struct pt_node *last;
        pt_at++;
        braces = *pt_at == '{';
        pt_at += braces;
        while (pt_is_name ((unsigned char) *pt_at) && n < sizeof name - 1)
            name[n++] = *pt_at++;
        name[n] = '\0';
        if (braces)
            pt_need ('}');
        last = pt_name_of ('@', name);
        last->op = PT_LAST_INDEX;
        return last;
    }
    if (*pt_at == '{') {
        braces = 1;
        pt_at++;
        pt_space ();
    }
    if (*pt_at == '^' && isalpha ((unsigned char) pt_at[1]))
        pt_wrong ("Variable $^%c is not known here", pt_at[1]);
    int package = 0;
    if (sigil != '%' && *pt_at == ':' && pt_at[1] == ':' && pt_is_name ((unsigned char) pt_at[2])) {
        strcpy (name, "main");
        n = 4;
        package = 1;
    }
    if (pt_is_name ((unsigned char) *pt_at) || package) {
        int digits = isdigit ((unsigned char) *pt_at) != 0;
        while (n < sizeof name - 1 && (digits ? isdigit ((unsigned char) *pt_at) : pt_is_name ((unsigned char) *pt_at)))
            name[n++] = *pt_at++;
        while (!digits && *pt_at == ':' && pt_at[1] == ':' && pt_is_name ((unsigned char) pt_at[2]) && n < sizeof name - 4) {
            package = 1;                /* $main::i needs no "our" */
            name[n++] = *pt_at++;
            name[n++] = *pt_at++;
            while (n < sizeof name - 1 && pt_is_name ((unsigned char) *pt_at))
                name[n++] = *pt_at++;
        }
    } else if (sigil == '$' && *pt_at && strchr ("&`'+!,;/\\", *pt_at))
        name[n++] = *pt_at++;
    else
        pt_syntax ();
    name[n] = '\0';
    if (braces)
        pt_need ('}');
    if (package)
        for (const char *kind = "$@%"; *kind; kind++)
            pt_declare (*kind, name);
    if (sigil == '$' && (isdigit ((unsigned char) *name) || strchr ("&`'", *name)) && *name != '0') {
        struct pt_node *c = pt_node (PT_CAPTURE, NULL, NULL);
        c->how = *name == '&' ? 0 : *name == '`' ? -1 : *name == '\'' ? -2 : atoi (name);
        return c;
    }
    if (!quoted)
        while (*pt_at == ' ')
            pt_at++;
    if (sigil == '$' && *name == '+') {
        struct pt_node *c = pt_node (PT_NAMED, NULL, NULL);
        pt_need ('{');
        c->a = pt_subscript ();
        return c;
    }
    if (sigil == '$' && *pt_at == '[') {
        /* In a pattern, [ may also open a class. */
        const char *p = pt_at + 1;
        while (*p && *p != ']' && (pt_is_name ((unsigned char) *p) || strchr ("$-+ ", *p)))
            p++;
        if (!quoted || (*p == ']' && pt_variable ('@', name))) {
            struct pt_node *e = pt_name_of ('@', name);
            e->op = PT_ELEMENT;
            pt_at++;
            e->a = pt_expression (0);
            pt_need (']');
            return e;
        }
    }
    if (sigil == '$' && *pt_at == '{' && (!quoted || pt_variable ('%', name))) {
        struct pt_node *e = pt_name_of ('%', name);
        e->op = PT_ENTRY;
        pt_at++;
        e->a = pt_subscript ();
        return e;
    }
    if (sigil == '@' && (*pt_at == '[' || *pt_at == '{') && (!quoted || pt_variable (*pt_at == '[' ? '@' : '%', name))) {
        int hash = *pt_at++ == '{';
        struct pt_node *e = pt_name_of (hash ? '%' : '@', name);
        e->op = PT_SLICE;
        e->how = 1 + hash;
        e->b = pt_expression (0);
        pt_need (hash ? '}' : ']');
        return e;
    }
    return pt_name_of (sigil, name);
}

/* The parts of a text in which variables count. PATTERN: it is a regular
   expression, whose escapes stay. */
static struct pt_node *
pt_interpolate (const char *text, size_t size, int pattern)
{
    struct pt_node *all = pt_node (PT_JOIN_PARTS, NULL, NULL), **tail = &all->a;
    const char *end = text + size, *before = pt_at;
    char *plain = xmalloc (size * 4 + 8);
    size_t n = 0;

    for (const char *p = text; p < end;) {
        struct pt_node *part = NULL;
        if (*p == '\\' && p + 1 < end) {
            if (strchr ("ULEQul", p[1])) {
                part = pt_node (PT_NOTHING, NULL, NULL);
                part->how = p[1];
                p += 2;
            } else if (pattern) {
                plain[n++] = *p++;
                plain[n++] = *p++;
                continue;
            } else {
                p++;
                int letter = *p;
                uint32_t c = pt_escape (&p);
                if (c < 256 && !(pt_wide && c > 127 && !((letter) & 0x80)))
                    plain[n++] = (char) c;
                else
                    n += pt_put_utf8 (plain + n, c);
                continue;
            }
        } else if ((*p == '$' && p + 1 < end
                    && (pt_is_name ((unsigned char) p[1]) || (p[1] == '{' && (pt_is_name ((unsigned char) p[2]) || p[2] == '&'))
                        || (p[1] == '&') || (p[1] == '#' && !pattern && pt_is_name ((unsigned char) p[2]))
                        || (p[1] == '+' && p[2] == '{') || (!pattern && (p[1] == '`' || p[1] == '\''))))
                   || (*p == '@' && p + 1 < end && (isalpha ((unsigned char) p[1]) || p[1] == '_'))) {
            const char *outer = pt_outer;
            pt_outer = outer ? outer : before;
            pt_at = p;
            part = pt_parse_variable (1);
            p = pt_at;
            pt_at = before;
            pt_outer = outer;
        } else {
            if (*p == '$' && p + 1 == end && !pattern) {
                pt_at = pt_outer ? pt_outer : pt_at;
                pt_wrong ("Final $ should be \\$ or $name");
            }
            plain[n++] = *p++;
            continue;
        }
        if (n) {
            *tail = pt_constant (plain, n);
            tail = &(*tail)->next;
            n = 0;
        }
        *tail = part;
        tail = &part->next;
    }
    if (n || !all->a)
        *tail = pt_constant (plain, n);
    free (plain);
    if (!all->a->next && all->a->op == PT_CONST)
        return all->a;
    return all;
}

static pcre2_code *
pt_compile (const char *text, size_t size, uint32_t options, int line)
{
    int error;
    PCRE2_SIZE at;
    unsigned char why[200];
    /* without UTF-8, a byte is the character of Latin-1 with that number */
    pcre2_code *code = pcre2_compile ((PCRE2_SPTR) text, size, options | PCRE2_UCP | (pt_wide ? PCRE2_UTF : 0), &error, &at, NULL);

    if (!code) {
        pcre2_get_error_message (error, why, sizeof why);
        const char *known = NULL;
        size_t open[100], depth = 0, class = 0;
        for (size_t i = 0; i < size; i++)       /* the brackets that are still open */
            if (text[i] == '\\')
                i++;
            else if (class)
                class = text[i] == ']' && i > class ? 0 : class;
            else if (text[i] == '[')
                class = i + 1;
            else if (text[i] == '(' && depth < 100)
                open[depth++] = i + 1;
            else if (text[i] == ')' && depth)
                depth--;
        if (error == PCRE2_ERROR_MISSING_CLOSING_PARENTHESIS && depth) {
            known = "Unmatched (";
            at = open[depth - 1];
        } else if (error == PCRE2_ERROR_MISSING_SQUARE_BRACKET && class) {
            known = "Unmatched [";
            at = class;
        } else if (error == PCRE2_ERROR_UNMATCHED_CLOSING_PARENTHESIS) {
            known = "Unmatched )";
            at += at < size && text[at] == ')';
        } else if (error == PCRE2_ERROR_QUANTIFIER_INVALID)
            known = "Quantifier follows nothing", at += at < size && strchr ("*+?", text[at]);
        if (known)
            strcpy ((char *) why, known);
        fprintf (stderr, "%c%s in regex; marked by <-- HERE in m/%.*s <-- HERE %s/ at line %d, in:\n%s\n",
                 toupper (*why), (char *) why + 1, (int) at, text, text + at, line, pt_program);
        pt_exit (2);
    }
    pcre2_jit_compile (code, PCRE2_JIT_COMPLETE);
    return code;
}

/* The letters after a pattern. */
static void
pt_flags (struct pt_node *n, const char *known)
{
    const char *start = pt_at;

    while (isalpha ((unsigned char) *pt_at)) {
        /* A word may follow directly: s/a/b/if ... is not that, "s/a/b/ if" is. */
        if (!strchr (known, *pt_at))
            pt_wrong ("Unknown regexp modifier \"/%c\"", *pt_at);
        switch (*pt_at) {
        case 'i': n->options |= PCRE2_CASELESS; break;
        case 'm': n->options |= PCRE2_MULTILINE; break;
        case 's': n->options |= PCRE2_DOTALL; break;
        case 'n': n->options |= PCRE2_NO_AUTO_CAPTURE; break;
        case 'x': n->options |= pt_at > start && pt_at[-1] == 'x' ? PCRE2_EXTENDED_MORE : PCRE2_EXTENDED; break;
        }
        pt_at++;
    }
    n->flags = xmalloc ((size_t) (pt_at - start) + 1);
    memcpy (n->flags, start, (size_t) (pt_at - start));
    n->flags[pt_at - start] = '\0';
}

static struct pt_node *
pt_match (enum pt_op op, char open, const char *what)
{
    size_t size;
    struct pt_node *n = pt_node (op, NULL, NULL);
    char *text = pt_quoted (open, what, &size);

    n->a = open == '\'' ? pt_constant (text, size) : pt_interpolate (text, size, 1);
    free (text);
    return n;
}

/* What m//, qr// and s/// need after their flags. */
static struct pt_node *
pt_finish_match (struct pt_node *n)
{
    if (n->a->op == PT_CONST)
        n->code = pt_compile (n->a->v.s, n->a->v.n, n->options, pt_line (pt_at));
    return n;
}

static char
pt_second (char open)
{
    if (!strchr ("([{<", open))
        return open;
    pt_space ();
    return *pt_at ? *pt_at++ : open;
}

static struct pt_node *
pt_substitute (char open)
{
    struct pt_node *n = pt_match (PT_SUBSTITUTE, open, "Substitution pattern");
    size_t size;
    char second = pt_second (open), *text = pt_quoted (second, "Substitution replacement", &size);

    pt_flags (n, "imsxgecrnopaul");
    const char *e = strchr (n->flags, 'e');
    if (e && strchr (e + 1, 'e'))
        pt_wrong ("/ee is not known here");
    if (e) {
        const char *program = pt_program, *at = pt_at, *outer = pt_outer;
        struct pt_variable *mark = pt_variables;
        pt_program = pt_at = text;
        pt_outer = NULL;
        n->b = pt_statements (0);
        pt_space ();
        if (*pt_at)
            pt_syntax ();
        pt_end_scope (mark);
        pt_program = program;
        pt_at = at;
        pt_outer = outer;
    } else
        n->b = second == '\'' ? pt_constant (text, size) : pt_interpolate (text, size, 0);
    return pt_finish_match (n);
}

/* The characters of a side of tr///, with ranges. */
static uint32_t *
pt_set (const char *text, size_t size, size_t *count)
{
    uint32_t *set = NULL;
    size_t n = 0, room = 0;
    const char *end = text + size;

    for (const char *p = text; p < end;) {
        int range = *p == '-' && n && p + 1 < end;
        uint32_t c, first;
        p += range;
        if (*p == '\\' && p + 1 < end) {
            p++;
            c = pt_escape (&p);
        } else
            c = pt_character (&p, end);
        first = range ? set[n - 1] + 1 : c;
        if (range && c < set[n - 1])
            pt_wrong ("Invalid range \"%c-%c\" in transliteration operator", (int) set[n - 1], (int) c);
        for (; first <= c; first++) {
            if (n == room)
                set = xrealloc (set, (room = room * 2 + 64) * sizeof *set);
            set[n++] = first;
        }
    }
    *count = n;
    return set;
}

static struct pt_node *
pt_transliterate (char open)
{
    struct pt_node *n = pt_node (PT_TRANSLITERATE, NULL, NULL);
    size_t size;
    char *text = pt_quoted (open, "Transliteration pattern", &size);

    n->from = pt_set (text, size, &n->n_from);
    free (text);
    text = pt_quoted (pt_second (open), "Transliteration replacement", &size);
    n->to = pt_set (text, size, &n->n_to);
    free (text);
    const char *start = pt_at;
    while (*pt_at && strchr ("cdsr", *pt_at))
        pt_at++;
    n->flags = xmalloc ((size_t) (pt_at - start) + 1);
    memcpy (n->flags, start, (size_t) (pt_at - start));
    n->flags[pt_at - start] = '\0';
    return n;
}

/* ---- functions ---- */

enum {
    PF_LC, PF_UC, PF_LCFIRST, PF_UCFIRST, PF_LENGTH, PF_ORD, PF_CHR, PF_INT, PF_ABS, PF_HEX, PF_OCT, PF_SQRT, PF_FLOOR, PF_CEIL, PF_DEFINED,
    PF_QUOTEMETA, PF_CHOMP, PF_CHOP, PF_EXISTS, PF_DELETE, PF_STAT, PF_LOCALTIME, PF_GMTIME, PF_SHIFT, PF_POP, PF_SCALAR,
    PF_KEYS, PF_VALUES, PF_EXIT, PF_UNDEF, PF_RAND,
    PF_ONE,                             /* those above take one value */
    PF_TIME, PF_WANTARRAY, PF_NONE,     /* ... none */
    PF_SUBSTR, PF_INDEX, PF_RINDEX, PF_SPRINTF, PF_JOIN, PF_SPLIT, PF_REVERSE, PF_PUSH, PF_UNSHIFT, PF_SORT, PF_PRINT,
    PF_PRINTF, PF_DIE, PF_WARN, PF_STRFTIME
};

static const struct { const char *name; int id; } pt_functions[] = {
    { "lc", PF_LC }, { "uc", PF_UC }, { "lcfirst", PF_LCFIRST }, { "ucfirst", PF_UCFIRST }, { "length", PF_LENGTH },
    { "ord", PF_ORD }, { "chr", PF_CHR }, { "int", PF_INT }, { "abs", PF_ABS }, { "hex", PF_HEX }, { "oct", PF_OCT },
    { "sqrt", PF_SQRT }, { "floor", PF_FLOOR }, { "ceil", PF_CEIL }, { "defined", PF_DEFINED }, { "quotemeta", PF_QUOTEMETA }, { "chomp", PF_CHOMP }, { "chop", PF_CHOP },
    { "exists", PF_EXISTS }, { "delete", PF_DELETE }, { "stat", PF_STAT }, { "lstat", PF_STAT }, { "localtime", PF_LOCALTIME },
    { "gmtime", PF_GMTIME }, { "shift", PF_SHIFT }, { "pop", PF_POP }, { "scalar", PF_SCALAR }, { "keys", PF_KEYS },
    { "values", PF_VALUES }, { "exit", PF_EXIT }, { "undef", PF_UNDEF }, { "rand", PF_RAND }, { "time", PF_TIME },
    { "substr", PF_SUBSTR }, { "index", PF_INDEX }, { "rindex", PF_RINDEX }, { "sprintf", PF_SPRINTF }, { "join", PF_JOIN },
    { "split", PF_SPLIT }, { "reverse", PF_REVERSE }, { "push", PF_PUSH }, { "unshift", PF_UNSHIFT },
    { "print", PF_PRINT }, { "printf", PF_PRINTF }, { "die", PF_DIE }, { "warn", PF_WARN }, { "strftime", PF_STRFTIME }
};

/* Does an operator or the end follow, and no value? */
static int
pt_no_value (void)
{
    static const char *const words[] = {
        "x", "eq", "ne", "lt", "gt", "le", "ge", "cmp", "and", "or", "xor", "if", "unless", "while", "until", "for", "foreach"
    };

    pt_space ();
    if (!*pt_at || strchr (";),}]:=.?*|><^", *pt_at) || (*pt_at == '&' && pt_at[1] == '&') || (*pt_at == '!' && strchr ("=~", pt_at[1]))
        || (strchr ("+-", *pt_at) && pt_at[1] == ' ') || (*pt_at == '/' && pt_at[1] == '/'))
        return 1;
    for (size_t i = 0; i < sizeof words / sizeof *words; i++) {
        size_t n = strlen (words[i]);
        if (!strncmp (pt_at, words[i], n) && !pt_is_name ((unsigned char) pt_at[n]))
            return 1;
    }
    return 0;
}

enum {
    PL_LOW, PL_AND, PL_NOT, PL_LIST, PL_ASSIGN, PL_TERNARY, PL_RANGE, PL_OR, PL_ANDAND, PL_EQUAL, PL_LESS, PL_UNARY, PL_ADD,
    PL_MULTIPLY, PL_BIND, PL_NOT_SIGN, PL_POWER, PL_STEP, PL_TERM
};

/* The elements of N, if it is a list, else N alone. */
static struct pt_node *
pt_elements (struct pt_node *n)
{
    return n && n->op == PT_LIST ? n->a : n;
}

static struct pt_node *
pt_call (int id)
{
    struct pt_node *n = pt_node (PT_CALL, NULL, NULL);
    int braces;

    n->how = id;
    pt_space ();
    braces = *pt_at == '(';
    if (id == PF_PRINT || id == PF_PRINTF) {    /* print STDERR ... */
        pt_at += braces;
        n->n_to = pt_word ("STDERR");
        if (!n->n_to)
            pt_word ("STDOUT");
        if (braces)
            pt_at--;
        if (braces && *pt_at != '(') {
            pt_at++;
            pt_space ();
            if (*pt_at != ')')
                n->a = pt_elements (pt_expression (0));
            pt_need (')');
            return n;
        }
    }
    if (id > PF_ONE && id < PF_NONE) {
        if (braces) {
            pt_at++;
            pt_need (')');
        }
        return n;
    }
    if (braces) {
        pt_at++;
        pt_space ();
        if (*pt_at != ')')
            n->a = pt_elements (pt_expression (0));
        pt_need (')');
    } else if (!pt_no_value () || (id == PF_SPLIT && *pt_at == '/'))
        n->a = pt_elements (pt_expression (id < PF_ONE ? PL_ADD : PL_LIST));
    if (id < PF_ONE && n->a && n->a->next && id != PF_LOCALTIME && id != PF_GMTIME)
        pt_wrong ("Too many arguments for a function");
    return n;
}

/* map and grep: a block or an expression, and a list. */
static struct pt_node *
pt_map (int grep)
{
    struct pt_node *n = pt_node (PT_MAP, NULL, NULL);
    int braces;

    n->how = grep;
    pt_space ();
    braces = *pt_at == '(';
    pt_at += braces;
    pt_space ();
    if (*pt_at == '{') {
        n->a = pt_braces ();
        pt_word (",");
        n->b = pt_expression (PL_LIST);
    } else {
        struct pt_node *all = pt_expression (PL_LIST);
        if (all->op != PT_LIST || !all->a || !all->a->next)
            pt_syntax ();
        n->a = all->a;
        n->b = all;
        all->a = all->a->next;
        n->a->next = NULL;
    }
    if (braces)
        pt_need (')');
    return n;
}

/* sort: maybe with a block that compares $a and $b. */
static struct pt_node *
pt_sort (void)
{
    struct pt_node *n = pt_node (PT_CALL, NULL, NULL);
    int braces;

    n->how = PF_SORT;
    pt_space ();
    braces = *pt_at == '(';
    pt_at += braces;
    pt_space ();
    if (*pt_at == '{')
        n->b = pt_braces ();
    pt_space ();
    if (*pt_at != ')')
        n->a = pt_elements (pt_expression (PL_LIST));
    if (braces)
        pt_need (')');
    return n;
}

/* The variables after my (OWN is 1), our (0) or local (2). */
static struct pt_node *
pt_my (int own)
{
    struct pt_node *n = pt_node (PT_MY, NULL, NULL), **tail = &n->a;
    int many;

    n->how = own;
    pt_space ();
    many = *pt_at == '(';
    pt_at += many;
    do {
        pt_space ();
        if (many && pt_word ("undef")) {
            *tail = pt_node (PT_NOTHING, NULL, NULL);
            tail = &(*tail)->next;
            continue;
        }
        char sigil = *pt_at, name[200];
        size_t size = 0;
        if (!*pt_at || !strchr ("$@%", sigil))
            pt_syntax ();
        for (pt_at++; pt_is_name ((unsigned char) *pt_at) && size < sizeof name - 1;)
            name[size++] = *pt_at++;
        name[size] = '\0';
        if (!size)
            pt_syntax ();
        struct pt_variable *old = pt_variable (sigil, name);
        if (own == 1 || (!old && !own)) {
            if (own && old) {
                old->gone = 1;          /* this one hides the other */
                pt_declare (sigil, name)->own = 1;
                old->gone = 0;
            } else
                pt_declare (sigil, name)->own = own;
        }
        *tail = pt_name_of (sigil, name);
        tail = &(*tail)->next;
        pt_space ();
    } while (many && *pt_at == ',' && pt_at++);
    if (many)
        pt_need (')');
    n->b = many ? n : NULL;             /* a list is on the left */
    return n;
}

static struct pt_node *
pt_primary (void)
{
    struct pt_node *n;
    size_t size;

    pt_space ();
    char c = *pt_at;
    if (c == '$' || (c == '@' && (pt_is_name ((unsigned char) pt_at[1]))) || (c == '%' && pt_is_name ((unsigned char) pt_at[1])))
        return pt_parse_variable (0);
    if (isdigit ((unsigned char) c) || (c == '.' && isdigit ((unsigned char) pt_at[1]))) {
        char digits[100], *end;
        const char *p = pt_at;
        size = 0;
        n = pt_node (PT_CONST, NULL, NULL);
        n->v.kind = PT_NUMBER;
        if (c == '0' && pt_at[1] && strchr ("xXbB01234567", pt_at[1])) {
            int base = strchr ("xX", pt_at[1]) ? 16 : strchr ("bB", pt_at[1]) ? 2 : 8;
            n->v.d = (long double) strtoull (pt_at + (base == 8 ? 1 : 2), &end, base);
            pt_at = end;
            return n;
        }
        for (; (isdigit ((unsigned char) *p) || *p == '_' || (*p == '.' && p[1] != '.' && !memchr (digits, '.', size))) && size < 90; p++)
            if (*p != '_')
                digits[size++] = *p;
        if ((*p == 'e' || *p == 'E') && (isdigit ((unsigned char) p[1]) || (strchr ("+-", p[1]) && isdigit ((unsigned char) p[2]))))
            for (digits[size++] = *p++, digits[size++] = *p++; isdigit ((unsigned char) *p) && size < 98;)
                digits[size++] = *p++;
        digits[size] = '\0';
        n->v.d = strpbrk (digits, ".e") ? strtod (digits, NULL) : strtold (digits, NULL);
        pt_at = p;
        return n;
    }
    if (c == '"' || c == '\'' || c == '`') {
        if (c == '`')
            pt_wrong ("Commands cannot be run here");
        pt_at++;
        char *text = pt_quoted (c, "string", &size);
        if (c == '"')
            n = pt_interpolate (text, size, 0);
        else {
            size_t k = 0;
            for (size_t i = 0; i < size; i++) {
                if (text[i] == '\\' && i + 1 < size && text[i + 1] == '\\')
                    i++;
                text[k++] = text[i];
            }
            n = pt_constant (text, k);
        }
        free (text);
        return n;
    }
    if (c == '/') {
        pt_at++;
        n = pt_match (PT_MATCH, c, "Search pattern");
        pt_flags (n, "imsxgcnopaul");
        return pt_finish_match (n);
    }
    if (c == '(') {
        pt_at++;
        pt_space ();
        n = pt_node (PT_LIST, NULL, NULL);
        n->how = 1;
        if (*pt_at != ')')
            n->a = pt_elements (pt_expression (0));
        pt_need (')');
        pt_space ();
        if (*pt_at == '[') {
            pt_at++;
            n = pt_node (PT_SLICE, n, pt_expression (0));
            pt_need (']');
        }
        return n;
    }
    if (c == '-' && isalpha ((unsigned char) pt_at[1]) && !pt_is_name ((unsigned char) pt_at[2]) && strchr ("edfslrwxzM", pt_at[1])) {
        n = pt_node (PT_FILE_TEST, NULL, NULL);
        n->how = pt_at[1];
        pt_at += 2;
        if (!pt_no_value ())
            n->a = pt_expression (PL_ADD);
        return n;
    }
    if (!isalpha ((unsigned char) c) && c != '_')
        pt_syntax ();

    /* a word */
    if (!strncmp (pt_at, "POSIX::", 7))
        pt_at += 7;
    const char *start = pt_at, *p = pt_at;
    while (pt_is_name ((unsigned char) *p))
        p++;
    size = (size_t) (p - start);
    const char *after = p;
    while (isspace ((unsigned char) *after))
        after++;
    if (after[0] == '=' && after[1] == '>') {
        pt_at = p;
        return pt_constant (start, size);
    }
#define PT_IS(word) (size == sizeof word - 1 && !memcmp (start, word, size))
    int quote = PT_IS ("s") || PT_IS ("y") || PT_IS ("tr") || PT_IS ("m") || PT_IS ("q") || PT_IS ("qq") || PT_IS ("qw") || PT_IS ("qr");
    if (quote && *after && !(*p != *after && *after == '#')) {
        char open = *after;
        pt_at = after + 1;
        if (PT_IS ("s"))
            return pt_substitute (open);
        if (PT_IS ("y") || PT_IS ("tr"))
            return pt_transliterate (open);
        if (PT_IS ("m") || PT_IS ("qr")) {
            int text = PT_IS ("qr");
            n = pt_match (PT_MATCH, open, "Search pattern");
            pt_flags (n, "imsxgcnopaul");
            pt_finish_match (n);
            if (!text)
                return n;
            /* qr// is the text of a group with its flags */
            struct pt_node *all = pt_node (PT_JOIN_PARTS, NULL, NULL);
            char head[40];
            snprintf (head, sizeof head, "(?%s%s%s%s:", n->options & PCRE2_CASELESS ? "i" : "", n->options & PCRE2_MULTILINE ? "m" : "",
                      n->options & PCRE2_DOTALL ? "s" : "", n->options & PCRE2_EXTENDED ? "x" : "");
            all->a = pt_constant (head, strlen (head));
            all->a->next = n->a;
            n->a->next = pt_constant (")", 1);
            return all;
        }
        char *text = pt_quoted (open, "string", &size);
        if (start[1] == 'q')
            n = pt_interpolate (text, size, 0);
        else if (start[1] == 'w') {
            struct pt_node **tail;
            n = pt_node (PT_LIST, NULL, NULL);
            n->how = 1;
            tail = &n->a;
            for (char *w = strtok (text, " \t\n"); w; w = strtok (NULL, " \t\n")) {
                *tail = pt_constant (w, strlen (w));
                tail = &(*tail)->next;
            }
        } else
            n = pt_constant (text, size);
        free (text);
        return n;
    }
    pt_at = p;
    if (PT_IS ("my") || PT_IS ("our") || PT_IS ("local"))
        return pt_my (PT_IS ("my") ? 1 : PT_IS ("our") ? 0 : 2);
    if (PT_IS ("do")) {
        pt_space ();
        if (*pt_at == '{')
            return pt_braces ();
    }
    if (PT_IS ("sort"))
        return pt_sort ();
    if (PT_IS ("map") || PT_IS ("grep"))
        return pt_map (PT_IS ("grep"));
    if (PT_IS ("next") || PT_IS ("last") || PT_IS ("return")) {
        n = pt_node (PT_IS ("next") ? PT_NEXT : PT_IS ("last") ? PT_LAST : PT_RETURN, NULL, NULL);
        if (n->op == PT_RETURN && !pt_no_value ())
            n->a = pt_expression (PL_LIST);
        return n;
    }
    for (size_t i = 0; i < sizeof pt_functions / sizeof *pt_functions; i++)
        if (strlen (pt_functions[i].name) == size && !memcmp (start, pt_functions[i].name, size))
            return pt_call (pt_functions[i].id);
    static const char *const others[] = {
        "bless", "chdir", "chmod", "chown", "close", "do", "each", "eval", "exec", "fork", "glob", "kill", "link", "mkdir", "open",
        "opendir", "pack", "package", "pos", "qx", "read", "readdir", "readline", "readlink", "ref", "rename", "require", "rmdir",
        "say", "splice", "state", "sub", "symlink", "system", "touch", "unlink", "unpack", "utime", "wantarray", NULL
    };
    for (int i = 0; others[i]; i++)
        if (strlen (others[i]) == size && !memcmp (start, others[i], size))
            pt_wrong ("\"%s\" is not known here", others[i]);
    if (*after == '(' && after[1]) {
        fprintf (stderr, "Undefined subroutine &File::Rename::%.*s called at (eval 25) line %d.\n", (int) size, start, pt_line (start) + 1);
        pt_exit (2);
    }
    if (*after == '(') {
        pt_at = after + 1;
        pt_syntax ();
    }
    pt_wrong ("Bareword \"%.*s\" not allowed while \"strict subs\" in use", (int) size, start);
}

/* An operator of the level LEVEL that is next: its number for the operation, or 0. */
static int
pt_operator (int level)
{
    static const struct { const char *text; int level, id; } all[] = {
        { "or", PL_LOW, 1 }, { "xor", PL_LOW, 2 }, { "and", PL_AND, 1 }, { "..", PL_RANGE, 1 }, { "||", PL_OR, 1 }, { "//", PL_OR, 2 },
        { "&&", PL_ANDAND, 1 }, { "<=>", PL_EQUAL, 3 }, { "==", PL_EQUAL, 1 }, { "!=", PL_EQUAL, 2 }, { "eq", PL_EQUAL, 4 },
        { "ne", PL_EQUAL, 5 }, { "cmp", PL_EQUAL, 6 }, { "<=", PL_LESS, 9 }, { ">=", PL_LESS, 10 }, { "<", PL_LESS, 7 },
        { ">", PL_LESS, 8 }, { "lt", PL_LESS, 11 }, { "gt", PL_LESS, 12 }, { "le", PL_LESS, 13 }, { "ge", PL_LESS, 14 },
        { "+", PL_ADD, '+' }, { "-", PL_ADD, '-' }, { ".", PL_ADD, '.' }, { "**", PL_POWER, '^' }, { "*", PL_MULTIPLY, '*' },
        { "/", PL_MULTIPLY, '/' }, { "%", PL_MULTIPLY, '%' }, { "x", PL_MULTIPLY, 'x' }, { "=~", PL_BIND, 1 }, { "!~", PL_BIND, 2 }
    };

    pt_space ();
    for (size_t i = 0; i < sizeof all / sizeof *all; i++) {
        size_t n = strlen (all[i].text);
        if (strncmp (pt_at, all[i].text, n))
            continue;
        char after = pt_at[n];
        if (isalpha ((unsigned char) *all[i].text) && pt_is_name ((unsigned char) after)
            && !(*all[i].text == 'x' && n == 1 && isdigit ((unsigned char) after)))
            continue;
        if (after == '=' && all[i].level != PL_EQUAL && all[i].level != PL_LESS && all[i].level != PL_BIND
            && !(pt_at[n + 1] == '~' || pt_at[n + 1] == '='))
            return 0;                   /* an assignment */
        if (all[i].level != level)
            return 0;
        pt_at += n;
        return all[i].id;
    }
    return 0;
}

static struct pt_node *
pt_binary (enum pt_op op, struct pt_node *a, struct pt_node *b, int how)
{
    struct pt_node *n = pt_node (op, a, b);

    n->how = how;
    return n;
}

static int
pt_can_change (const struct pt_node *n)
{
    return n->op == PT_SCALAR || n->op == PT_ELEMENT || n->op == PT_ENTRY || n->op == PT_MY || n->op == PT_ARRAY || n->op == PT_HASH
           || n->op == PT_LAST_INDEX || n->op == PT_ASSIGN || n->op == PT_CHANGE || (n->op == PT_CALL && n->how == PF_SUBSTR)
           || n->op == PT_LIST;
}

static struct pt_node *
pt_expression (int level)
{
    struct pt_node *n;
    int id;

    pt_space ();
    if (level == PL_NOT) {
        if (pt_word ("not"))
            return pt_node (PT_NOT, pt_expression (PL_NOT), NULL);
        return pt_expression (PL_LIST);
    }
    if (level == PL_LIST) {
        n = pt_expression (PL_ASSIGN);
        pt_space ();
        if (*pt_at != ',' && !(*pt_at == '=' && pt_at[1] == '>'))
            return n;
        struct pt_node *list = pt_node (PT_LIST, n, NULL), **tail = &n->next;
        for (;;) {
            pt_space ();
            if (*pt_at == ',')
                pt_at++;
            else if (*pt_at == '=' && pt_at[1] == '>')
                pt_at += 2;
            else
                break;
            pt_space ();
            if (!*pt_at || strchr (")];},", *pt_at))
                continue;
            *tail = pt_expression (PL_ASSIGN);
            tail = &(*tail)->next;
        }
        return list;
    }
    if (level == PL_ASSIGN) {
        static const char *const changes[] = { "=", "+=", "-=", "*=", "/=", ".=", "%=", "x=", "**=", "||=", "&&=", "//=", NULL };
        static const char how[] = "=+-*/.%x^|&?";
        n = pt_expression (PL_TERNARY);
        pt_space ();
        for (int i = 0; changes[i]; i++) {
            size_t size = strlen (changes[i]);
            if (strncmp (pt_at, changes[i], size) || (i == 0 && pt_at[1] && strchr ("=~>", pt_at[1])))
                continue;
            if (!pt_can_change (n))
                pt_wrong ("Can't modify this in an assignment");
            pt_at += size;
            return pt_binary (i ? PT_CHANGE : PT_ASSIGN, n, pt_expression (PL_ASSIGN), how[i]);
        }
        return n;
    }
    if (level == PL_TERNARY) {
        n = pt_expression (PL_RANGE);
        pt_space ();
        if (*pt_at != '?')
            return n;
        pt_at++;
        n = pt_node (PT_IF, n, pt_expression (PL_ASSIGN));
        pt_need (':');
        n->c = pt_expression (PL_ASSIGN);
        n->how = 1;
        return n;
    }
    if (level == PL_NOT_SIGN) {
        if (*pt_at == '!' && pt_at[1] != '~') {
            pt_at++;
            return pt_node (PT_NOT, pt_expression (PL_NOT_SIGN), NULL);
        }
        if (*pt_at == '-' && pt_at[1] != '-' && !(isalpha ((unsigned char) pt_at[1]) && !pt_is_name ((unsigned char) pt_at[2]))) {
            pt_at++;
            return pt_node (PT_NEGATIVE, pt_expression (PL_NOT_SIGN), NULL);
        }
        if (*pt_at == '+' && pt_at[1] != '+') {
            pt_at++;
            return pt_expression (PL_NOT_SIGN);
        }
        if (*pt_at == '\\')
            pt_wrong ("References are not known here");
        n = pt_expression (PL_STEP);
        if (pt_operator (PL_POWER))
            n = pt_binary (PT_ARITHMETIC, n, pt_expression (PL_NOT_SIGN), '^');
        return n;
    }
    if (level == PL_STEP) {
        int before = !strncmp (pt_at, "++", 2) ? 1 : !strncmp (pt_at, "--", 2) ? 2 : 0;
        if (before)
            pt_at += 2;
        n = pt_primary ();
        if (!before)
            while (*pt_at == ' ')
                pt_at++;
        int after = before ? 0 : !strncmp (pt_at, "++", 2) ? 3 : !strncmp (pt_at, "--", 2) ? 4 : 0;
        if (after)
            pt_at += 2;
        if (!before && !after)
            return n;
        if (!pt_can_change (n))
            pt_wrong ("Can't modify this in %s", before == 2 || after == 4 ? "a decrement" : "an increment");
        return pt_binary (PT_STEP, n, NULL, before + after);
    }
    if (level == PL_UNARY)
        return pt_expression (PL_ADD);

    /* the operators with a value on both sides, from the left */
    n = pt_expression (level + 1);
    while ((id = pt_operator (level))) {
        struct pt_node *right = level == PL_BIND ? pt_expression (PL_NOT_SIGN) : pt_expression (level + 1);
        switch (level) {
        case PL_LOW: case PL_OR:
            n = pt_binary (id == 2 && level == PL_OR ? PT_DEFINED_OR : PT_OR, n, right, id == 2);
            break;
        case PL_AND: case PL_ANDAND: n = pt_binary (PT_AND, n, right, 0); break;
        case PL_RANGE: n = pt_binary (PT_RANGE, n, right, 0); break;
        case PL_EQUAL: case PL_LESS: n = pt_binary (PT_COMPARE, n, right, id); break;
        case PL_BIND: {
            if (right->op != PT_MATCH && right->op != PT_SUBSTITUTE && right->op != PT_TRANSLITERATE) {
                right = pt_node (PT_MATCH, right, NULL);
                right->flags = savestring ("");
            }
            if (right->op != PT_MATCH && !strchr (right->flags, 'r') && !pt_can_change (n))
                pt_wrong ("Can't modify this in %s", right->op == PT_SUBSTITUTE ? "substitution (s///)" : "transliteration (tr///)");
            right->c = n;
            n = id == 2 ? pt_node (PT_NOT, right, NULL) : right;
            break;
        }
        default: n = pt_binary (PT_ARITHMETIC, n, right, id);
        }
    }
    return n;
}

static struct pt_node *
pt_braces (void)
{
    struct pt_variable *mark = pt_variables;

    pt_need ('{');
    struct pt_node *n = pt_statements (1);
    pt_need ('}');
    pt_end_scope (mark);
    return n;
}

static struct pt_node *
pt_ended (struct pt_node *n)
{
    n->options = 1;
    return n;
}

static struct pt_node *
pt_condition (int negated)
{
    struct pt_node *n;

    pt_need ('(');
    n = pt_expression (0);
    pt_need (')');
    return negated ? pt_node (PT_NOT, n, NULL) : n;
}

static struct pt_node *
pt_if (int negated)
{
    struct pt_node *n = pt_node (PT_IF, NULL, NULL);

    n->a = pt_condition (negated);
    n->b = pt_braces ();
    if (pt_word ("elsif"))
        n->c = pt_if (0);
    else if (pt_word ("else"))
        n->c = pt_braces ();
    return n;
}

/* A statement. One that ends with its block, and needs no semicolon, has "options". */
static struct pt_node *
pt_one_statement (void)
{
    struct pt_node *n;

    if (pt_word ("use") || pt_word ("no")) {    /* nothing has to be loaded */
        while (*pt_at && *pt_at != ';')
            pt_at++;
        return pt_node (PT_NOTHING, NULL, NULL);
    }
    if (pt_word ("if"))
        return pt_ended (pt_if (0));
    if (pt_word ("unless"))
        return pt_ended (pt_if (1));
    if (pt_word ("while") || pt_word ("until")) {
        n = pt_node (PT_WHILE, NULL, NULL);
        n->a = pt_condition (pt_at[-1] == 'l');
        n->b = pt_braces ();
        return pt_ended (n);
    }
    if (pt_word ("foreach") || pt_word ("for")) {
        n = pt_node (PT_FOREACH, NULL, NULL);
        n->var = pt_topic;
        if (pt_word ("my") || pt_word ("our")) {
            struct pt_node *one = pt_my (1);
            n->var = one->a->var;
        } else {
            pt_space ();
            if (*pt_at == '$')
                n->var = pt_parse_variable (0)->var;
        }
        pt_need ('(');
        pt_space ();
        if (*pt_at != ')')
            n->a = pt_expression (0);
        pt_need (')');
        n->b = pt_braces ();
        return pt_ended (n);
    }
    pt_space ();
    if (*pt_at == '{')
        return pt_ended (pt_braces ());
    n = pt_expression (0);
    if (pt_word ("if"))
        return pt_node (PT_IF, pt_expression (0), n);
    if (pt_word ("unless"))
        return pt_node (PT_IF, pt_node (PT_NOT, pt_expression (0), NULL), n);
    if (pt_word ("while") || pt_word ("until")) {
        struct pt_node *loop = pt_node (PT_WHILE, NULL, n);
        int negated = pt_at[-1] == 'l';
        loop->a = pt_expression (0);
        if (negated)
            loop->a = pt_node (PT_NOT, loop->a, NULL);
        loop->how = n->op == PT_BLOCK;  /* do { } while: once before the condition */
        return loop;
    }
    if (pt_word ("foreach") || pt_word ("for")) {
        struct pt_node *loop = pt_node (PT_FOREACH, pt_expression (0), n);
        loop->var = pt_topic;
        return loop;
    }
    return n;
}

static struct pt_node *
pt_statement (void)
{
    struct pt_variable *mark = pt_variables;

    pt_space ();
    struct pt_node *n = pt_one_statement ();
    if (n->options && n->op != PT_MATCH && n->op != PT_SUBSTITUTE)
        pt_end_scope (mark);
    return n;
}

/* Statements up to the end, or up to a closing brace if they are INNER ones. */
static struct pt_node *
pt_statements (int inner)
{
    struct pt_node *block = pt_node (PT_BLOCK, NULL, NULL), **tail = &block->a;

    for (;;) {
        pt_space ();
        if (*pt_at == ';') {
            pt_at++;
            continue;
        }
        if (!inner && *pt_at == '}') {
            int line = pt_line (pt_at) + 1;
            fprintf (stderr, "Unmatched right curly bracket at line %d, at end of line\nsyntax error at line %d, near \"}\n}\"\n"
                     "Execution of (eval 25) aborted due to compilation errors, in:\n%s\n", line, line, pt_program);
            pt_exit (2);
        }
        if (inner && !*pt_at) {
            int line = pt_line (pt_at) + 2;
            fprintf (stderr, "Missing right curly or square bracket at line %d, at end of line\nsyntax error at line %d, at EOF\n"
                     "Execution of (eval 25) aborted due to compilation errors, in:\n%s\n", line, line, pt_program);
            pt_exit (2);
        }
        if (!*pt_at || *pt_at == '}')
            return block;
        const char *start = pt_at;
        *tail = pt_statement ();
        int closed = (int) (*tail)->options && (*tail)->op != PT_MATCH && (*tail)->op != PT_SUBSTITUTE;
        tail = &(*tail)->next;
        pt_space ();
        if (*pt_at && *pt_at != ';' && !(inner && *pt_at == '}') && !closed) {
            pt_near = start;
            pt_syntax ();
        }
    }
}

/* Read the PROGRAM, which is run by pt_run. */
static struct pt_node *
pt_parse (const char *program)
{
    static const char *const known[] = { "_", "0", "!", ",", ";", "/", "\\", "a", "b", NULL };

    for (int i = 0; known[i]; i++)
        pt_declare ('$', known[i]);
    pt_declare ('@', "_");
    pt_declare ('%', "ENV");
    pt_topic = pt_variable ('$', "_");
    pt_program = pt_at = program;
    struct pt_node *n = pt_statements (0);
    return n;
}

/* ---- running it ---- */

static struct pt_saved { struct pt_saved *next; struct pt_variable *var; pt_value v; } *pt_saved;

/* What local has changed since MARK is as it was. */
static void
pt_restore (struct pt_saved *mark)
{
    while (pt_saved != mark) {
        struct pt_saved *one = pt_saved;
        pt_store (&one->var->v, (pt_value) { 0 });
        one->var->v = one->v;
        pt_saved = one->next;
        free (one);
    }
}

static void
pt_save (struct pt_variable *v)
{
    struct pt_saved *one = xmalloc (sizeof *one);

    one->var = v;
    one->v = v->v;
    one->next = pt_saved;
    v->v = (pt_value) { 0 };
    pt_saved = one;
}

static pt_value pt_eval (struct pt_node *n);
static void pt_eval_list (struct pt_node *n, pt_list *out);

/* What the last match has found. */
static struct { pt_value text; size_t *at; int n; pcre2_code *code; } pt_found;

static void __attribute__ ((noreturn, format (printf, 1, 2)))
pt_die (const char *format, ...)
{
    va_list args;

    va_start (args, format);
    vfprintf (stderr, format, args);
    va_end (args);
    pt_exit (2);
}

static pt_value
pt_capture (int i)
{
    if (!pt_found.n)
        return (pt_value) { 0 };
    if (i == -1)
        return pt_text (pt_found.text.s, pt_found.at[0]);
    if (i == -2)
        return pt_text (pt_found.text.s + pt_found.at[1], pt_found.text.n - pt_found.at[1]);
    if (i >= pt_found.n || pt_found.at[2 * i] == PCRE2_UNSET)
        return (pt_value) { 0 };
    return pt_text (pt_found.text.s + pt_found.at[2 * i], pt_found.at[2 * i + 1] - pt_found.at[2 * i]);
}

/* V with the letters from FIRST on, or ONLY_ONE of them, in the other case. */
static pt_value
pt_change_case (pt_value v, size_t first, int upper, int only_one)
{
    if (first >= v.n)
        return v;
    pt_value to = { pt_new (v.n * 2 + 8), first, 0, PT_TEXT };
    const char *end = v.s + v.n;
    memcpy (to.s, v.s, first);
    for (const char *p = v.s + first; p < end;) {
        uint32_t c = pt_character (&p, end);
        if (c == 0xdf && upper) {       /* sharp s */
            to.s[to.n++] = 'S';
            c = only_one ? 's' : 'S';
        } else if (c < 128)
            c = (uint32_t) (upper ? toupper ((int) c) : tolower ((int) c));
        else if (pt_wide)
            c = (uint32_t) (upper ? towupper ((wint_t) c) : towlower ((wint_t) c));
        else if (upper ? c >= 0xe0 && c != 0xf7 && c != 0xff : c >= 0xc0 && c < 0xdf && c != 0xd7)
            c ^= 0x20;
        if (pt_wide && c > 127)
            to.n += pt_put_utf8 (to.s + to.n, c);
        else
            to.s[to.n++] = (char) c;
        if (only_one) {
            memcpy (to.s + to.n, p, (size_t) (end - p));
            to.n += (size_t) (end - p);
            break;
        }
    }
    return to;
}

static pt_value
pt_quote_meta (pt_value v, size_t first)
{
    pt_value to = { pt_new (v.n * 2 + 1), first, 0, PT_TEXT };

    memcpy (to.s, v.s, first);
    for (size_t i = first; i < v.n; i++) {
        unsigned char c = (unsigned char) v.s[i];
        if (!pt_is_name (c) && !(pt_wide && c > 127))
            to.s[to.n++] = '\\';
        to.s[to.n++] = (char) c;
    }
    return to;
}

static pt_value
pt_append (pt_value a, pt_value b)
{
    pt_value v = { pt_new (a.n + b.n + 1), a.n + b.n, 0, PT_TEXT };

    memcpy (v.s, a.s, a.n);
    memcpy (v.s + a.n, b.s, b.n);
    return v;
}

static pt_value
pt_join (const pt_list *l, pt_value between)
{
    size_t size = 0, at = 0;
    pt_value v = { NULL, 0, 0, PT_TEXT };

    for (size_t i = 0; i < l->n; i++) {
        l->v[i] = pt_as_text (l->v[i]);
        size += l->v[i].n + between.n;
    }
    v.s = pt_new (size + 1);
    for (size_t i = 0; i < l->n; i++) {
        if (i) {
            memcpy (v.s + at, between.s, between.n);
            at += between.n;
        }
        memcpy (v.s + at, l->v[i].s, l->v[i].n);
        at += l->v[i].n;
    }
    v.n = at;
    return v;
}

/* A text from its parts, with \U, \L, \Q, \u and \l. */
static pt_value
pt_eval_parts (struct pt_node *part)
{
    pt_value v = pt_text ("", 0);
    size_t letters = 0, meta = 0, once[32];
    int upper = -1, quoting = 0, n_once = 0, kinds[32];

    for (;; part = part->next) {
        int what = part ? part->op == PT_NOTHING ? part->how : 0 : 'E';
        if (what && strchr ("ULE", what) && upper >= 0) {
            v = pt_change_case (v, letters, upper, 0);
            upper = -1;
        }
        if (what == 'E') {              /* now the single letters, and quoting last */
            for (int i = 0; i < n_once; i++)
                v = pt_change_case (v, once[i], kinds[i] == 'u', 1);
            n_once = 0;
            if (quoting)
                v = pt_quote_meta (v, meta);
            quoting = 0;
        }
        if (!part)
            return v;
        if (what == 'U' || what == 'L') {
            upper = what == 'U';
            letters = v.n;
        } else if (what == 'Q') {
            quoting = 1;
            meta = v.n;
        } else if ((what == 'u' || what == 'l') && n_once < 32) {
            if (!n_once || once[n_once - 1] != v.n) {
                once[n_once] = v.n;
                kinds[n_once++] = what;
            }
        } else if (!what) {
            if (part->op == PT_ARRAY || part->op == PT_SLICE) {
                pt_list l = { 0 };
                pt_eval_list (part, &l);
                v = pt_append (v, pt_join (&l, pt_text (" ", 1)));
            } else
                v = pt_append (v, pt_as_text (pt_eval (part)));
        }
    }
}

static pcre2_code *
pt_code (struct pt_node *n)
{
    if (n->a->op == PT_CONST && n->code)
        return n->code;
    pt_value text = pt_as_text (pt_eval (n->a));
    if (n->code && n->source && strlen (n->source) == text.n && !memcmp (n->source, text.s, text.n))
        return n->code;
    /* the old one may still be that of the last match */
    n->code = pt_compile (text.s, text.n, n->options, n->line);
    free (n->source);
    n->source = savestring (text.s);
    return n->code;
}

/* Look for CODE in TEXT from AT on, and note what was found. */
static int
pt_search (pcre2_code *code, pt_value text, size_t at, uint32_t options)
{
    pcre2_match_data *data = pcre2_match_data_create_from_pattern (code, NULL);
    int n = pcre2_match (code, (PCRE2_SPTR) text.s, text.n, at, options, data, NULL);

    if (n > 0) {
        uint32_t count = pcre2_get_ovector_count (data);
        PCRE2_SIZE *found = pcre2_get_ovector_pointer (data);
        pt_found.text = text;
        pt_found.code = code;
        pt_found.n = (int) count;
        pt_found.at = pt_new (2 * count * sizeof *pt_found.at);
        for (uint32_t i = 0; i < 2 * count; i++)
            pt_found.at[i] = i < 2 * (uint32_t) n ? found[i] : PCRE2_UNSET;
    }
    pcre2_match_data_free (data);
    return n > 0;
}

/* Where a value is stored that N names; NULL for one of no place. */
static pt_value *
pt_place (struct pt_node *n)
{
    switch (n->op) {
    case PT_SCALAR: return &n->var->v;
    case PT_ELEMENT: {
        double at = pt_as_number (pt_eval (n->a));
        if (at < 0)
            at += (double) n->var->list.n;
        if (at < 0 || at > 10000000)
            pt_die ("Modification of non-creatable array value attempted, subscript %.0f at (eval 25) line %d.\n", at, n->line);
        return pt_element (&n->var->list, (size_t) at);
    }
    case PT_ENTRY: return pt_key (n->var, pt_as_text (pt_eval (n->a)), 1);
    case PT_MY:
        if (n->how == 2 && n->a->op == PT_SCALAR)
            pt_save (n->a->var);
        else if (n->how)
            pt_store (&n->a->var->v, (pt_value) { 0 });
        return n->a->op == PT_SCALAR ? &n->a->var->v : NULL;
    case PT_ASSIGN: case PT_CHANGE: pt_eval (n); return pt_place (n->a->op == PT_MY ? n->a->a : n->a);
    case PT_LIST: return n->a && !n->a->next ? pt_place (n->a) : NULL;
    default: return NULL;
    }
}

static size_t
pt_offset (pt_value v, double at)
{
    /* the place of a character */
    const char *p = v.s, *end = v.s + v.n;

    if (!pt_wide)
        return at > (double) v.n ? v.n : (size_t) at;
    while (at >= 1 && p < end) {
        pt_character (&p, end);
        at--;
    }
    return (size_t) (p - v.s);
}

static size_t
pt_length (pt_value v)
{
    size_t n = 0;

    if (!pt_wide)
        return v.n;
    for (const char *p = v.s; p < v.s + v.n; n++)
        pt_character (&p, v.s + v.n);
    return n;
}

/* The part of V for substr. */
static int
pt_part (pt_value v, struct pt_node *args, size_t *from, size_t *to)
{
    double size = (double) pt_length (v), start = trunc (pt_as_number (pt_eval (args))), end = size;

    if (start < 0)
        start += size;
    if (args->next) {
        pt_value length = pt_eval (args->next);
        if (length.kind != PT_UNDEF) {
            double n = trunc (pt_as_number (length));
            end = n < 0 ? size + n : start + n;
        }
    }
    if (start > size || (start < 0 && end < 0))
        return 0;
    if (start < 0)
        start = 0;
    if (end > size)
        end = size;
    if (end < start)
        end = start;
    *from = pt_offset (v, start);
    *to = pt_offset (v, end);
    return 1;
}

static void
pt_assign (struct pt_node *n, pt_value v)
{
    if (n->op == PT_LIST && n->a && !n->a->next)
        n = n->a;
    if (n->op == PT_CALL) {             /* substr */
        pt_value *place = n->a ? pt_place (n->a) : NULL;
        size_t from, to;
        if (!place || !n->a->next)
            pt_die ("Can't modify substr at (eval 25) line %d.\n", n->line);
        pt_value old = pt_as_text (*place);
        if (!pt_part (old, n->a->next, &from, &to))
            pt_die ("substr outside of string at (eval 25) line %d.\n", n->line);
        pt_store (place, pt_append (pt_append (pt_text (old.s, from), pt_as_text (v)), pt_text (old.s + to, old.n - to)));
        return;
    }
    pt_value *place = pt_place (n);
    if (!place)
        pt_die ("Can't modify this value at (eval 25) line %d.\n", n->line);
    pt_store (place, v);
}

static int
pt_is_list (const struct pt_node *n)
{
    return n->op == PT_LIST || n->op == PT_ARRAY || n->op == PT_HASH || (n->op == PT_MY && (n->b || n->a->op != PT_SCALAR));
}

/* A list is assigned; gives the number of values on the right. */
static size_t
pt_assign_list (struct pt_node *left, struct pt_node *right)
{
    pt_list values = { 0 };
    size_t at = 0;

    if (right->op == PT_LIST || right->op != PT_NOTHING)
        pt_eval_list (right, &values);
    for (size_t i = 0; i < values.n; i++)       /* a, b = b, a */
        if (values.v[i].kind == PT_TEXT)
            values.v[i] = pt_text (values.v[i].s, values.v[i].n);
    struct pt_node *to = left->op == PT_LIST || left->op == PT_MY ? left->a : left;
    for (int many = left->op == PT_LIST || left->op == PT_MY; to; to = many ? to->next : NULL) {
        struct pt_node *one = to->op == PT_MY && to->a ? to->a : to;
        if (one->op == PT_ARRAY || one->op == PT_HASH) {
            pt_empty (&one->var->list);
            for (; at < values.n; at++) {
                if (one->op == PT_ARRAY)
                    pt_store (pt_element (&one->var->list, one->var->list.n), values.v[at]);
                else {
                    pt_value key = pt_as_text (values.v[at++]);
                    pt_store (pt_key (one->var, key, 1), at < values.n ? values.v[at] : (pt_value) { 0 });
                }
            }
            continue;
        }
        pt_value v = at < values.n ? values.v[at] : (pt_value) { 0 };
        at++;
        if (one->op != PT_NOTHING && !(one->op == PT_CALL && one->how == PF_UNDEF))
            pt_assign (one, v);
    }
    return values.n;
}

static long double
pt_modulo (long double a, long double b)
{
    long double r = fmodl (truncl (a), truncl (b));

    return r && (r < 0) != (b < 0) ? r + truncl (b) : r;
}

static pt_value
pt_arithmetic (int how, pt_value a, pt_value b, int line)
{
    long double x, y;

    if (how == '.')
        return pt_append (pt_as_text (a), pt_as_text (b));
    if (how == 'x') {
        a = pt_as_text (a);
        y = pt_as_number (b);
        size_t times = y > 0 ? (size_t) y : 0;
        if (a.n && times > 100000000 / a.n)
            pt_die ("Out of memory in perl:repeatcpy at (eval 25) line %d.\n", line);
        pt_value v = { pt_new (a.n * times + 1), a.n * times, 0, PT_TEXT };
        for (size_t i = 0; i < times; i++)
            memcpy (v.s + i * a.n, a.s, a.n);
        return v;
    }
    x = pt_as_number (a);
    y = pt_as_number (b);
    switch (how) {
    case '+': return pt_number (x + y);
    case '-': return pt_number (x - y);
    case '*': return pt_number (x * y);
    case '^': return pt_number (powl (x, y));
    }
    if ((how == '/' ? y : truncl (y)) == 0)
        pt_die ("Illegal %s zero at (eval 25) line %d.\n", how == '/' ? "division by" : "modulus", line);
    return pt_number (how == '/' ? x / y : pt_modulo (x, y));
}

static int
pt_order (pt_value a, pt_value b)
{
    a = pt_as_text (a);
    b = pt_as_text (b);
    int c = memcmp (a.s, b.s, a.n < b.n ? a.n : b.n);
    return c ? (c > 0) - (c < 0) : (a.n > b.n) - (a.n < b.n);
}

static pt_value
pt_truth (int is)
{
    return is ? pt_number (1) : pt_text ("", 0);
}

static pt_value
pt_compare (int how, pt_value a, pt_value b)
{
    if (how == 4 || how == 5 || how == 6 || how > 10) {
        int c = pt_order (a, b);
        switch (how) {
        case 4: return pt_truth (!c);
        case 5: return pt_truth (c);
        case 6: return pt_number (c);
        case 11: return pt_truth (c < 0);
        case 12: return pt_truth (c > 0);
        case 13: return pt_truth (c <= 0);
        default: return pt_truth (c >= 0);
        }
    }
    long double x = pt_as_number (a), y = pt_as_number (b);
    switch (how) {
    case 1: return pt_truth (x == y);
    case 2: return pt_truth (x != y);
    case 3: return pt_number ((x > y) - (x < y));
    case 7: return pt_truth (x < y);
    case 8: return pt_truth (x > y);
    case 9: return pt_truth (x <= y);
    default: return pt_truth (x >= y);
    }
}

/* V plus one; a text such as "a9" becomes "b0". */
static pt_value
pt_after (pt_value v)
{
    if (v.kind != PT_TEXT || !v.n)
        return pt_number (pt_as_number (v) + 1);
    size_t letters = 0, i;
    while (isalpha ((unsigned char) v.s[letters]))
        letters++;
    for (i = letters; isdigit ((unsigned char) v.s[i]); i++)
        ;
    if (!letters || i < v.n)
        return pt_number (pt_as_number (v) + 1);
    pt_value to = pt_text (v.s, v.n);
    while (i--) {
        char *c = to.s + i;
        if (*c != '9' && *c != 'z' && *c != 'Z') {
            ++*c;
            return to;
        }
        *c = *c == '9' ? '0' : *c == 'z' ? 'a' : 'A';
    }
    char first[2] = { *to.s == '0' ? '1' : *to.s, 0 };
    return pt_append (pt_text (first, 1), to);
}

static pt_value
pt_format (pt_list *l)
{
    pt_value to = pt_text ("", 0);
    size_t at = 1;

    if (!l->n)
        return to;
    pt_value format = pt_as_text (l->v[0]);
#define PT_ARGUMENT() (at < l->n ? l->v[at++] : (pt_value) { 0 })
    size_t after = 0;                   /* the next value, if one with a number was taken */
    for (const char *p = format.s, *end = format.s + format.n; p < end;) {
        if (after) {
            at = after;
            after = 0;
        }
        const char *next = memchr (p, '%', (size_t) (end - p));
        if (!next)
            next = end;
        to = pt_append (to, pt_text (p, (size_t) (next - p)));
        p = next;
        if (p >= end)
            break;
        char spec[64], text[600];
        int n = 0, stars = 0, star[2];
        spec[n++] = *p++;
        size_t back = at, digits = strspn (p, "0123456789");
        int chosen = digits && digits < 6 && p[digits] == '$';
        if (chosen) {                   /* %2$s */
            at = (size_t) atoi (p);
            p += digits + 1;
            after = back;
        }
        while (p < end && n < 50 && strchr ("-+ 0#.*123456789lhqLV", *p)) {
            if (*p == '*' && stars < 2)
                star[stars++] = (int) pt_as_number (PT_ARGUMENT ());
            if (!strchr ("lhqLV", *p))
                spec[n++] = *p;
            p++;
        }
        char c = p < end ? *p++ : '%';
        /* only as wide as a file name can be */
        spec[n] = '\0';
        char *width = spec + 1 + strspn (spec + 1, "-+ 0#");
        if (atoi (width) > 500 || (stars && abs (star[0]) > 500))
            pt_die ("A width in sprintf is too large.\n");
        if (c == '%') {
            to = pt_append (to, pt_text ("%", 1));
            continue;
        }
        if (c == 's') {
            pt_value v = pt_as_text (PT_ARGUMENT ());
            char *dot = strchr (spec, '.');
            int minus = strchr (spec, '-') != NULL, wide = stars && spec[1 + strspn (spec + 1, "-+ 0#")] == '*' ? star[0] : atoi (width);
            if (dot) {
                double most = dot[1] == '*' ? star[stars - 1] : atoi (dot + 1);
                v = pt_text (v.s, pt_offset (v, most < 0 ? (double) v.n : most));
            }
            if (wide < 0) {
                minus = 1;
                wide = -wide;
            }
            size_t have = pt_length (v), pad = (size_t) wide > have ? (size_t) wide - have : 0;
            pt_value space = pt_text ("", 0);
            if (pad) {
                space = pt_arithmetic ('x', pt_text (!minus && spec[1] == '0' ? "0" : " ", 1), pt_number ((double) pad), 0);
            }
            to = pt_append (to, minus ? pt_append (v, space) : pt_append (space, v));
            continue;
        }
        if (c == 'c') {
            uint32_t code = (uint32_t) pt_as_number (PT_ARGUMENT ());
            n = code < 128 || !pt_wide ? (text[0] = (char) code, 1) : (int) pt_put_utf8 (text, code);
            to = pt_append (to, pt_text (text, (size_t) n));
            continue;
        }
        if (strchr ("diuxXob", c) && c) {
            long double d = truncl (pt_as_number (PT_ARGUMENT ()));
            if (c == 'b') {
                unsigned long long u = d < 0 ? (unsigned long long) (long long) d : (unsigned long long) d;
                char bits[65];
                int k = 64, wide = atoi (width);
                bits[64] = '\0';
                do
                    bits[--k] = (char) ('0' + (u & 1));
                while (u >>= 1);
                snprintf (text, sizeof text, "%*s", wide, bits + k);
                if (spec[1] == '0')
                    for (char *q = text; *q == ' '; q++)
                        *q = '0';
            } else {
                snprintf (spec + n, sizeof spec - (size_t) n, "ll%c", c == 'i' ? 'd' : c);
                long long v = d >= 9223372036854775808.0L ? (long long) (unsigned long long) d : (long long) d;
                if (stars == 2)
                    snprintf (text, sizeof text, spec, star[0], star[1], v);
                else if (stars)
                    snprintf (text, sizeof text, spec, star[0], v);
                else
                    snprintf (text, sizeof text, spec, v);
            }
        } else if (c && strchr ("eEfFgG", c)) {
            double d = (double) pt_as_number (PT_ARGUMENT ());
            spec[n] = c;
            spec[n + 1] = '\0';
            if (stars == 2)
                snprintf (text, sizeof text, spec, star[0], star[1], d);
            else if (stars)
                snprintf (text, sizeof text, spec, star[0], d);
            else
                snprintf (text, sizeof text, spec, d);
        } else {
            spec[n] = c;
            spec[n + 1] = '\0';
            strcpy (text, spec);
        }
        to = pt_append (to, pt_text (text, strlen (text)));
    }
    return to;
}

static void
pt_split (struct pt_node *args, pt_list *out)
{
    pt_value text = pt_as_text (args && args->next ? pt_eval (args->next) : pt_topic->v);
    double most = args && args->next && args->next->next ? pt_as_number (pt_eval (args->next->next)) : 0;
    size_t start = 0, at = 0, first = out->n;

    text = pt_text (text.s, text.n);    /* the pattern may change the variable */
    pcre2_code *code = NULL;
    int words = !args;

    if (args && args->op == PT_MATCH)
        code = pt_code (args);
    else if (args) {
        pt_value v = pt_as_text (pt_eval (args));
        words = v.n == 1 && *v.s == ' ';
        if (!words)
            code = pt_compile (v.s, v.n, 0, args->line);
    }
    if (words) {
        static pcre2_code *spaces;
        if (!spaces)
            spaces = pt_compile ("\\s+", 3, 0, 0);
        code = spaces;
        while (at < text.n && isspace ((unsigned char) text.s[at]))
            at++;
        start = at;
    }
    if (!text.n)
        return;
    while (at <= text.n && (most <= 0 || (double) (out->n - first) + 1 < most) && pt_search (code, text, at, 0)) {
        size_t from = pt_found.at[0], to = pt_found.at[1];
        if (to == from) {               /* between two characters */
            if (from >= text.n)
                break;
            if (from == start) {
                const char *p = text.s + at;
                pt_character (&p, text.s + text.n);
                at = (size_t) (p - text.s);
                if (at >= text.n || !pt_search (code, text, at, 0))
                    break;
                from = pt_found.at[0];
                to = pt_found.at[1];
                if (from >= text.n && to == from)
                    break;
            }
        }
        if (!(from == 0 && to == 0))
            pt_push (out, pt_text (text.s + start, from - start));
        for (int i = 1; i < pt_found.n; i++)
            pt_push (out, pt_capture (i));
        start = to;
        at = to;
    }
    pt_push (out, pt_text (text.s + start, text.n - start));
    if (most == 0)
        while (out->n > first && !pt_as_text (out->v[out->n - 1]).n)
            out->n--;
}

static void
pt_times (int how, double when, pt_list *out)
{
    time_t t = (time_t) when;
    struct tm *tm = how == PF_GMTIME ? gmtime (&t) : localtime (&t);
    const int all[] = { tm->tm_sec, tm->tm_min, tm->tm_hour, tm->tm_mday, tm->tm_mon, tm->tm_year, tm->tm_wday, tm->tm_yday, tm->tm_isdst };

    for (int i = 0; i < 9; i++)
        pt_push (out, pt_number (all[i]));
}

static void
pt_stat (struct pt_node *n, pt_list *out)
{
    struct stat st;

    if (stat (pt_as_text (n->a ? pt_eval (n->a) : pt_topic->v).s, &st))
        return;
    const double all[] = { (double) st.st_dev, (double) st.st_ino, st.st_mode, (double) st.st_nlink, st.st_uid, st.st_gid, (double) st.st_rdev,
                           (double) st.st_size, (double) st.st_atime, (double) st.st_mtime, (double) st.st_ctime, (double) st.st_blksize,
                           (double) st.st_blocks };
    for (int i = 0; i < 13; i++)
        pt_push (out, pt_number (all[i]));
}

static int
pt_by_text (const void *a, const void *b)
{
    return pt_order (*(const pt_value *) a, *(const pt_value *) b);
}

static pt_value
pt_do_call (struct pt_node *n)
{
    pt_list l = { 0 };
    pt_value v = { 0 }, *place;
    double d;
    char text[64];

    if (n->how < PF_ONE) {
        switch (n->how) {
        case PF_DEFINED:
            if (n->a && (n->a->op == PT_ARRAY || n->a->op == PT_HASH))
                return pt_truth (n->a->var->list.n > 0);
            return pt_truth ((n->a ? pt_eval (n->a) : pt_topic->v).kind != PT_UNDEF);
        case PF_CHOMP: case PF_CHOP:
            place = n->a ? pt_place (n->a) : &pt_topic->v;
            if (!place)
                pt_die ("Can't modify this in %s at (eval 25) line %d.\n", n->how == PF_CHOP ? "chop" : "chomp", n->line);
            v = pt_as_text (*place);
            v = pt_text (v.s, v.n);
            if (!v.n || (n->how == PF_CHOMP && v.s[v.n - 1] != '\n'))
                return n->how == PF_CHOP ? pt_text ("", 0) : pt_number (0);
            pt_store (place, pt_text (v.s, v.n - 1));
            return n->how == PF_CHOP ? pt_text (v.s + v.n - 1, 1) : pt_number (1);
        case PF_EXISTS: case PF_DELETE:
            if (!n->a || n->a->op != PT_ENTRY)
                pt_die ("%s argument is not a HASH element at (eval 25) line %d.\n", n->how == PF_EXISTS ? "exists" : "delete", n->line);
            place = pt_key (n->a->var, pt_as_text (pt_eval (n->a->a)), 0);
            if (n->how == PF_EXISTS)
                return pt_truth (place != NULL);
            if (place) {
                pt_list *h = &n->a->var->list;
                v = place->kind == PT_TEXT ? pt_text (place->s, place->n) : *place;
                pt_store (place, h->v[h->n - 1]);
                pt_store (place - 1, h->v[h->n - 2]);
                pt_store (h->v + h->n - 1, (pt_value) { 0 });
                pt_store (h->v + h->n - 2, (pt_value) { 0 });
                h->n -= 2;
            }
            return v;
        case PF_SHIFT: case PF_POP:
            if (!n->a || n->a->op != PT_ARRAY)
                pt_die ("%s needs an array at (eval 25) line %d.\n", n->how == PF_SHIFT ? "shift" : "pop", n->line);
            pt_list *a = &n->a->var->list;
            if (!a->n)
                return v;
            v = a->v[n->how == PF_SHIFT ? 0 : a->n - 1];
            if (v.kind == PT_TEXT)
                v = pt_text (v.s, v.n);
            if (n->how == PF_SHIFT) {
                pt_store (a->v, (pt_value) { 0 });
                memmove (a->v, a->v + 1, (a->n - 1) * sizeof *a->v);
                memset (a->v + a->n - 1, 0, sizeof *a->v);
            } else
                pt_store (a->v + a->n - 1, (pt_value) { 0 });
            a->n--;
            return v;
        case PF_UNDEF:
            if (n->a && pt_is_list (n->a) && n->a->var)
                pt_empty (&n->a->var->list);
            else if (n->a)
                pt_assign (n->a, v);
            return v;
        case PF_KEYS: case PF_VALUES: case PF_STAT:
            pt_eval_list (n, &l);
            return pt_number ((double) l.n);
        case PF_LOCALTIME: case PF_GMTIME: {
            time_t t = n->a ? (time_t) pt_as_number (pt_eval (n->a)) : time (NULL);
            strftime (text, sizeof text, "%a %b %e %H:%M:%S %Y", n->how == PF_GMTIME ? gmtime (&t) : localtime (&t));
            return pt_text (text, strlen (text));
        }
        case PF_EXIT:
            pt_exit (n->a ? (int) pt_as_number (pt_eval (n->a)) & 255 : 0);
        }
        v = n->a ? pt_eval (n->a) : pt_topic->v;
        switch (n->how) {
        case PF_LC: return pt_change_case (pt_as_text (v), 0, 0, 0);
        case PF_UC: return pt_change_case (pt_as_text (v), 0, 1, 0);
        case PF_LCFIRST: return pt_change_case (pt_as_text (v), 0, 0, 1);
        case PF_UCFIRST: return pt_change_case (pt_as_text (v), 0, 1, 1);
        case PF_LENGTH: return v.kind == PT_UNDEF ? v : pt_number ((double) pt_length (pt_as_text (v)));
        case PF_QUOTEMETA: return pt_quote_meta (pt_as_text (v), 0);
        case PF_ORD: {
            v = pt_as_text (v);
            const char *p = v.s;
            return pt_number (v.n ? pt_character (&p, v.s + v.n) : 0);
        }
        case PF_CHR:
            d = pt_as_number (v);
            if (d < 128 || !pt_wide) {
                *text = (char) (int) d;
                return pt_text (text, 1);
            }
            return pt_text (text, pt_put_utf8 (text, (uint32_t) d));
        case PF_INT: return pt_number (truncl (pt_as_number (v)));
        case PF_FLOOR: return pt_number (floorl (pt_as_number (v)));
        case PF_CEIL: return pt_number (ceill (pt_as_number (v)));
        case PF_ABS: return pt_number (fabsl (pt_as_number (v)));
        case PF_SQRT: return pt_number (sqrt ((double) pt_as_number (v)));
        case PF_RAND: d = n->a ? (double) pt_as_number (v) : 1; return pt_number ((d ? d : 1) * (long double) drand48 ());
        case PF_HEX: v = pt_as_text (v); return pt_number ((long double) strtoull (v.s, NULL, 16));
        case PF_OCT: {
            v = pt_as_text (v);
            const char *p = v.s;
            while (isspace ((unsigned char) *p))
                p++;
            int base = !strncasecmp (p, "0x", 2) ? 16 : !strncasecmp (p, "0b", 2) ? 2 : 8;
            return pt_number ((long double) strtoull (base == 8 ? p : p + 2, NULL, base));
        }
        }
        return v;                       /* scalar */
    }
    switch (n->how) {
    case PF_TIME: return pt_number ((double) time (NULL));
    case PF_SPLIT:
        pt_split (n->a, &l);
        return pt_number ((double) l.n);
    case PF_SUBSTR: {
        size_t from, to;
        if (!n->a || !n->a->next)
            pt_die ("Not enough arguments for substr at (eval 25) line %d.\n", n->line);
        v = pt_as_text (pt_eval (n->a));
        if (!pt_part (v, n->a->next, &from, &to))
            return (pt_value) { 0 };
        if (n->a->next->next && n->a->next->next->next) {       /* with a replacement */
            place = pt_place (n->a);
            if (!place)
                pt_die ("Can't modify substr at (eval 25) line %d.\n", n->line);
            pt_value with = pt_as_text (pt_eval (n->a->next->next->next));
            pt_store (place, pt_append (pt_append (pt_text (v.s, from), with), pt_text (v.s + to, v.n - to)));
        }
        return pt_text (v.s + from, to - from);
    }
    case PF_PUSH: case PF_UNSHIFT: {
        if (!n->a || n->a->op != PT_ARRAY)
            pt_die ("%s needs an array at (eval 25) line %d.\n", n->how == PF_PUSH ? "push" : "unshift", n->line);
        pt_list *a = &n->a->var->list;
        for (struct pt_node *e = n->a->next; e; e = e->next)
            pt_eval_list (e, &l);
        size_t old = a->n;
        if (l.n)
            pt_element (a, old + l.n - 1);
        if (n->how == PF_UNSHIFT) {
            memmove (a->v + l.n, a->v, old * sizeof *a->v);
            memset (a->v, 0, l.n * sizeof *a->v);
        }
        for (size_t i = 0; i < l.n; i++)
            pt_store (a->v + (n->how == PF_PUSH ? old : 0) + i, l.v[i]);
        return pt_number ((double) a->n);
    }
    }
    for (struct pt_node *e = n->a; e; e = e->next)
        pt_eval_list (e, &l);
    switch (n->how) {
    case PF_INDEX: case PF_RINDEX: {
        if (l.n < 2)
            pt_die ("Not enough arguments for index at (eval 25) line %d.\n", n->line);
        pt_value in = pt_as_text (l.v[0]), what = pt_as_text (l.v[1]);
        long found = -1, last = (long) in.n - (long) what.n, at = n->how == PF_INDEX ? 0 : last;
        if (l.n > 2) {
            double from = pt_as_number (l.v[2]);
            at = (long) pt_offset (in, from < 0 ? 0 : from);
            if (n->how == PF_RINDEX && at > last)
                at = last;
        }
        for (; at >= 0 && at <= last && found < 0; at += n->how == PF_INDEX ? 1 : -1)
            if (!memcmp (in.s + at, what.s, what.n))
                found = at;
        return pt_number (found < 0 ? -1 : (double) pt_length (pt_text (in.s, (size_t) found)));
    }
    case PF_SPRINTF: return pt_format (&l);
    case PF_JOIN: {
        if (!l.n)
            return pt_text ("", 0);
        pt_list rest = { l.v + 1, l.n - 1, l.n - 1 };
        return pt_join (&rest, pt_as_text (l.v[0]));
    }
    case PF_REVERSE: {
        if (!n->a)
            pt_push (&l, pt_topic->v);
        pt_value all = pt_join (&l, pt_text ("", 0)), to = { pt_new (all.n + 1), all.n, 0, PT_TEXT };
        size_t at = all.n;
        for (const char *p = all.s, *end = all.s + all.n; p < end;) {
            const char *start = p;
            pt_character (&p, end);
            at -= (size_t) (p - start);
            memcpy (to.s + at, start, (size_t) (p - start));
        }
        return to;
    }
    case PF_SORT: return pt_number ((double) l.n);
    case PF_PRINT: case PF_PRINTF: case PF_WARN: case PF_DIE: {
        if (!l.n && n->how == PF_PRINT)
            pt_push (&l, pt_topic->v);
        v = n->how == PF_PRINTF ? pt_format (&l) : pt_join (&l, pt_text ("", 0));
        int message = n->how == PF_WARN || n->how == PF_DIE;
        FILE *to = message || n->n_to ? stderr : stdout;
        if (message) {
            if (!v.n)
                v = pt_text (n->how == PF_DIE ? "Died" : "Warning: something's wrong", n->how == PF_DIE ? 4 : 26);
        }
        fwrite (v.s, 1, v.n, to);
        if (message && v.s[v.n - 1] != '\n')
            fprintf (stderr, " at (eval 25) line %d.\n", n->line);
        if (n->how == PF_DIE) {
            pt_exit (2);
        }
        return pt_number (1);
    }
    case PF_STRFTIME: {
        char *to = pt_new (4096);
        int f[9] = { 0 };
        for (size_t i = 1; i < l.n && i < 10; i++)
            f[i - 1] = (int) pt_as_number (l.v[i]);
        struct tm tm = { .tm_sec = f[0], .tm_min = f[1], .tm_hour = f[2], .tm_mday = f[3], .tm_mon = f[4], .tm_year = f[5], .tm_isdst = -1 };
        mktime (&tm);
        size_t size = l.n ? strftime (to, 4096, pt_as_text (l.v[0]).s, &tm) : 0;
        return pt_text (to, size);
    }
    }
    return v;
}

static pt_value
pt_do_substitute (struct pt_node *n)
{
    int keep = strchr (n->flags, 'r') != NULL, all = strchr (n->flags, 'g') != NULL;
    pt_value *place = keep ? NULL : n->c ? pt_place (n->c) : &pt_topic->v;
    pt_value text = pt_as_text (place ? *place : n->c ? pt_eval (n->c) : pt_topic->v), to = pt_text ("", 0);
    size_t at = 0, copied = 0, room = 0;
    int count = 0;
    uint32_t options = 0;

    if (!keep && !place)
        pt_die ("Can't modify this in substitution (s///) at (eval 25) line %d.\n", n->line);
    text = pt_text (text.s, text.n);
    pcre2_code *code = pt_code (n);
    while (at <= text.n) {
        if (!pt_search (code, text, at, options)) {
            if (!options)
                break;
            /* no other match here: go on after the next character */
            const char *p = text.s + at;
            if (at >= text.n)
                break;
            pt_character (&p, text.s + text.n);
            at = (size_t) (p - text.s);
            options = 0;
            continue;
        }
        size_t from = pt_found.at[0], end = pt_found.at[1];
        count++;
        pt_value with;
        if (strchr (n->flags, 'e')) {
            typeof (pt_found) before = pt_found;
            with = pt_as_text (pt_eval (n->b));
            pt_found = before;
        } else
            with = pt_as_text (pt_eval (n->b));
        size_t need = to.n + (from - copied) + with.n + 1;
        if (need > room) {
            char *more = pt_new (room = need * 2 + 64);
            memcpy (more, to.s, to.n);
            to.s = more;
        }
        memcpy (to.s + to.n, text.s + copied, from - copied);
        to.n += from - copied;
        memcpy (to.s + to.n, with.s, with.n);
        to.n += with.n;
        copied = at = end;
        options = from == end ? PCRE2_NOTEMPTY_ATSTART | PCRE2_ANCHORED : 0;
        if (!all)
            break;
    }
    if (count) {
        to.s[to.n] = '\0';
        to = pt_append (to, pt_text (text.s + copied, text.n - copied));
    }
    if (keep)
        return count ? to : text;
    if (count)
        pt_store (place, to);
    return count ? pt_number (count) : pt_text ("", 0);
}

static pt_value
pt_do_transliterate (struct pt_node *n)
{
    int other = strchr (n->flags, 'c') != NULL, drop = strchr (n->flags, 'd') != NULL, squeeze = strchr (n->flags, 's') != NULL,
        keep = strchr (n->flags, 'r') != NULL;
    pt_value *place = keep ? NULL : n->c ? pt_place (n->c) : &pt_topic->v;
    pt_value text = pt_as_text (place ? *place : n->c ? pt_eval (n->c) : pt_topic->v);
    pt_value to = { pt_new (text.n * 4 + 1), 0, 0, PT_TEXT };
    const char *end = text.s + text.n;
    uint32_t last = UINT32_MAX;
    size_t count = 0;

    if (!keep && !place)
        pt_die ("Can't modify this in transliteration (tr///) at (eval 25) line %d.\n", n->line);
    for (const char *p = text.s; p < end;) {
        uint32_t c = pt_character (&p, end), with = c;
        size_t i = 0;
        while (i < n->n_from && n->from[i] != c)
            i++;
        int found = (i < n->n_from) != other;
        if (found) {
            count++;
            if (other)
                i = n->n_to ? n->n_to - 1 : 0;
            if (!n->n_to)
                with = c;
            else
                with = n->to[i < n->n_to ? i : n->n_to - 1];
            if (drop && (other ? !n->n_to : i >= n->n_to))
                continue;
            if (squeeze && with == last)
                continue;
            last = with;
        } else
            last = UINT32_MAX;
        if (pt_wide && with > 127)
            to.n += pt_put_utf8 (to.s + to.n, with);
        else
            to.s[to.n++] = (char) with;
    }
    if (keep)
        return to;
    if (count && (n->n_to || drop || squeeze))
        pt_store (place, to);
    return pt_number ((double) count);
}

static pt_value
pt_loop (struct pt_node *n)
{
    if (n->op == PT_WHILE) {
        for (long i = 0; (!i && n->how) || pt_is_true (pt_eval (n->a)); i++) {
            pt_eval (n->b);
            if (pt_flow == PT_RETURN)
                break;
            int flow = pt_flow;
            pt_flow = 0;
            if (flow == PT_LAST)
                break;
        }
        return (pt_value) { 0 };
    }
    pt_list l = { 0 };
    if (n->a)
        pt_eval_list (n->a, &l);
    /* The variable stands for an element of one array, or for a copy. */
    struct pt_node *source = pt_elements (n->a);
    pt_list *real = source && !source->next && source->op == PT_ARRAY ? &source->var->list : NULL;
    pt_value old = n->var->v;
    n->var->v = (pt_value) { 0 };
    for (size_t i = 0; i < l.n; i++) {
        pt_store (&n->var->v, l.v[i]);
        pt_eval (n->b);
        if (real && i < real->n)
            pt_store (real->v + i, n->var->v);
        if (pt_flow == PT_RETURN)
            break;
        int flow = pt_flow;
        pt_flow = 0;
        if (flow == PT_LAST)
            break;
    }
    pt_store (&n->var->v, (pt_value) { 0 });
    n->var->v = old;
    return (pt_value) { 0 };
}

static pt_value
pt_file_test (struct pt_node *n)
{
    struct stat st;
    const char *name = pt_as_text (n->a ? pt_eval (n->a) : pt_topic->v).s;

    if (n->how == 'l')
        return pt_truth (!lstat (name, &st) && S_ISLNK (st.st_mode));
    if (stat (name, &st))
        return (pt_value) { 0 };
    switch (n->how) {
    case 'd': return pt_truth (S_ISDIR (st.st_mode));
    case 'f': return pt_truth (S_ISREG (st.st_mode));
    case 's': return st.st_size ? pt_number ((double) st.st_size) : pt_text ("", 0);
    case 'z': return pt_truth (!st.st_size);
    case 'r': return pt_truth (!access (name, R_OK));
    case 'w': return pt_truth (!access (name, W_OK));
    case 'x': return pt_truth (!access (name, X_OK));
    case 'M': return pt_number ((double) (time (NULL) - st.st_mtime) / 86400);
    }
    return pt_truth (1);
}

static pt_value
pt_eval (struct pt_node *n)
{
    pt_value v = { 0 }, *place;
    pt_list l = { 0 };

    switch (n->op) {
    case PT_CONST: return n->v;
    case PT_JOIN_PARTS: return pt_eval_parts (n->a);
    case PT_SCALAR:
        if (n->var->name[0] == '!') {
            const char *why = strerror (errno);
            return pt_text (why, strlen (why));
        }
        v = n->var->v;
        break;
    case PT_ARRAY: return pt_number ((double) n->var->list.n);
    case PT_HASH: return pt_number ((double) (n->var->list.n / 2));
    case PT_LAST_INDEX: return pt_number ((double) n->var->list.n - 1);
    case PT_ELEMENT: {
        double at = pt_as_number (pt_eval (n->a));
        if (at < 0)
            at += (double) n->var->list.n;
        if (at < 0 || at >= (double) n->var->list.n)
            return v;
        v = n->var->list.v[(size_t) at];
        break;
    }
    case PT_ENTRY: {
        pt_value key = pt_as_text (pt_eval (n->a));
        if (!strcmp (n->var->name, "ENV")) {
            const char *text = getenv (key.s);
            return text ? pt_text (text, strlen (text)) : v;
        }
        place = pt_key (n->var, key, 0);
        if (!place)
            return v;
        v = *place;
        break;
    }
    case PT_CAPTURE: return pt_capture (n->how);
    case PT_NAMED: {
        int i = pt_found.n ? pcre2_substring_number_from_name (pt_found.code, (PCRE2_SPTR) pt_as_text (pt_eval (n->a)).s) : -1;
        return i > 0 ? pt_capture (i) : v;
    }
    case PT_MY:
        if (n->how)
            for (struct pt_node *e = n->a; e; e = e->next)
                if (e->op == PT_SCALAR && n->how == 2)
                    pt_save (e->var);
                else if (e->op == PT_SCALAR)
                    pt_store (&e->var->v, v);
                else if (e->var)
                    pt_empty (&e->var->list);
        return v;
    case PT_LIST:                       /* the last one counts */
        for (struct pt_node *e = n->a; e; e = e->next)
            v = pt_eval (e);
        return v;
    case PT_ASSIGN:
        if (pt_is_list (n->a))
            return pt_number ((double) pt_assign_list (n->a, n->b));
        v = pt_eval (n->b);
        pt_assign (n->a, v);
        return v;
    case PT_CHANGE:
        if (n->a->op == PT_ARRAY || n->a->op == PT_HASH)
            pt_die ("Can't modify an array this way at (eval 25) line %d.\n", n->line);
        v = pt_eval (n->a);
        if ((n->how == '|' && pt_is_true (v)) || (n->how == '&' && !pt_is_true (v)) || (n->how == '?' && v.kind != PT_UNDEF))
            return v;
        v = strchr ("|&?", n->how) ? pt_eval (n->b) : pt_arithmetic (n->how, v, pt_eval (n->b), n->line);
        pt_assign (n->a, v);
        return v;
    case PT_AND: v = pt_eval (n->a); return pt_is_true (v) ? pt_eval (n->b) : v;
    case PT_OR:
        v = pt_eval (n->a);
        if (n->how)
            return pt_truth (pt_is_true (v) != pt_is_true (pt_eval (n->b)));
        return pt_is_true (v) ? v : pt_eval (n->b);
    case PT_DEFINED_OR: v = pt_eval (n->a); return v.kind != PT_UNDEF ? v : pt_eval (n->b);
    case PT_NOT: return pt_truth (!pt_is_true (pt_eval (n->a)));
    case PT_IF:
        v = pt_eval (n->a);
        return pt_is_true (v) ? pt_eval (n->b) : n->c ? pt_eval (n->c) : v;
    case PT_COMPARE: v = pt_eval (n->a); return pt_compare (n->how, v, pt_eval (n->b));
    case PT_ARITHMETIC: v = pt_eval (n->a); return pt_arithmetic (n->how, v, pt_eval (n->b), n->line);
    case PT_NEGATIVE:
        v = pt_eval (n->a);
        if (v.kind == PT_TEXT && (isalpha ((unsigned char) *v.s) || *v.s == '_'))
            return pt_append (pt_text ("-", 1), v);
        return pt_number (-pt_as_number (v));
    case PT_STEP: {
        place = pt_place (n->a);
        if (!place)
            pt_die ("Can't modify this value at (eval 25) line %d.\n", n->line);
        v = place->kind == PT_TEXT ? pt_text (place->s, place->n) : *place;
        pt_value next = n->how & 1 ? pt_after (v) : pt_number (pt_as_number (v) - 1);
        pt_store (place, next);
        return n->how < 3 ? next : v.kind == PT_UNDEF ? pt_number (0) : v;
    }
    case PT_MATCH: {
        pt_value text = pt_as_text (n->c ? pt_eval (n->c) : pt_topic->v);
        text = pt_text (text.s, text.n);
        if (!strchr (n->flags, 'g'))
            return pt_truth (pt_search (pt_code (n), text, 0, 0));
        if (n->n_from != pt_runs) {     /* the next one each time */
            n->n_from = pt_runs;
            n->n_to = 0;
        }
        if (n->n_to > text.n || !pt_search (pt_code (n), text, n->n_to, 0)) {
            n->n_to = 0;
            return pt_truth (0);
        }
        n->n_to = pt_found.at[1] + (pt_found.at[1] == pt_found.at[0]);
        return pt_truth (1);
    }
    case PT_SUBSTITUTE: return pt_do_substitute (n);
    case PT_TRANSLITERATE: return pt_do_transliterate (n);
    case PT_CALL: return pt_do_call (n);
    case PT_SLICE:
        pt_eval_list (n, &l);
        return l.n ? l.v[l.n - 1] : v;
    case PT_MAP:
        pt_eval_list (n, &l);
        return pt_number ((double) l.n);
    case PT_RANGE: return pt_truth (pt_is_true (pt_eval (n->a)));
    case PT_FILE_TEST: return pt_file_test (n);
    case PT_BLOCK: {
        struct pt_saved *mark = pt_saved;
        for (struct pt_node *e = n->a; e && !pt_flow; e = e->next)
            v = pt_eval (e);
        pt_restore (mark);
        return v;
    }
    case PT_WHILE: case PT_FOREACH: return pt_loop (n);
    case PT_RETURN:
        if (n->a)
            pt_eval (n->a);
        pt_flow = PT_RETURN;
        return v;
    case PT_NEXT: case PT_LAST: pt_flow = (int) n->op; return v;
    case PT_NOTHING: return v;
    }
    /* a variable may change while its value is still in use */
    return v.kind == PT_TEXT ? pt_text (v.s, v.n) : v;
}

static struct pt_node *pt_sorting;
static struct pt_variable *pt_a, *pt_b;

static int
pt_by_block (const void *a, const void *b)
{
    pt_store (&pt_a->v, *(const pt_value *) a);
    pt_store (&pt_b->v, *(const pt_value *) b);
    long double d = pt_as_number (pt_eval (pt_sorting));
    return (d > 0) - (d < 0);
}

static void
pt_eval_list (struct pt_node *n, pt_list *out)
{
    switch (n->op) {
    case PT_LIST:
        for (struct pt_node *e = n->a; e; e = e->next)
            pt_eval_list (e, out);
        return;
    case PT_ARRAY: case PT_HASH:
        for (size_t i = 0; i < n->var->list.n; i++) {
            pt_value v = n->var->list.v[i];
            pt_push (out, v.kind == PT_TEXT ? pt_text (v.s, v.n) : v);
        }
        return;
    case PT_MY:
        pt_eval (n);
        return;
    case PT_ASSIGN:
        if (!pt_is_list (n->a))
            break;
        pt_assign_list (n->a, n->b);
        for (struct pt_node *e = n->a->op == PT_LIST || n->a->op == PT_MY ? n->a->a : n->a; e; e = e->next)
            pt_eval_list (e, out);
        return;
    case PT_IF: {
        if (!n->how)
            break;
        pt_eval_list (pt_is_true (pt_eval (n->a)) ? n->b : n->c, out);
        return;
    }
    case PT_BLOCK:
        for (struct pt_node *e = n->a; e && !pt_flow; e = e->next)
            if (e->next)
                pt_eval (e);
            else
                pt_eval_list (e, out);
        return;
    case PT_MATCH: {
        pt_value text = pt_as_text (n->c ? pt_eval (n->c) : pt_topic->v);
        text = pt_text (text.s, text.n);
        pcre2_code *code = pt_code (n);
        int all = strchr (n->flags, 'g') != NULL;
        size_t at = 0;
        while (at <= text.n && pt_search (code, text, at, 0)) {
            if (pt_found.n == 1)
                pt_push (out, all ? pt_capture (0) : pt_number (1));
            for (int i = 1; i < pt_found.n; i++)
                pt_push (out, pt_capture (i));
            if (!all)
                break;
            at = pt_found.at[1];
            if (pt_found.at[0] == at) {
                const char *p = text.s + at;
                if (at >= text.n)
                    break;
                pt_character (&p, text.s + text.n);
                at = (size_t) (p - text.s);
            }
        }
        return;
    }
    case PT_SLICE: {
        pt_list from = { 0 }, which = { 0 };
        pt_eval_list (n->b, &which);
        if (n->how == 2) {
            for (size_t i = 0; i < which.n; i++) {
                pt_value *found = pt_key (n->var, pt_as_text (which.v[i]), 0);
                pt_push (out, !found ? (pt_value) { 0 } : found->kind == PT_TEXT ? pt_text (found->s, found->n) : *found);
            }
            return;
        }
        if (n->how == 1)
            for (size_t i = 0; i < n->var->list.n; i++) {
                pt_value v = n->var->list.v[i];
                pt_push (&from, v.kind == PT_TEXT ? pt_text (v.s, v.n) : v);
            }
        else
            pt_eval_list (n->a, &from);
        for (size_t i = 0; from.n && i < which.n; i++) {
            double at = pt_as_number (which.v[i]);
            if (at < 0)
                at += (double) from.n;
            pt_push (out, at >= 0 && at < (double) from.n ? from.v[(size_t) at] : (pt_value) { 0 });
        }
        return;
    }
    case PT_RANGE: {
        pt_value a = pt_eval (n->a), b = pt_eval (n->b);
        if (a.kind == PT_TEXT && a.n && !isdigit ((unsigned char) *a.s) && *a.s != '-') {
            b = pt_as_text (b);
            for (int i = 0; i < 100000 && a.n <= b.n; i++) {
                pt_push (out, a);
                if (!pt_order (a, b))
                    break;
                a = pt_as_text (pt_after (a));
            }
            return;
        }
        long double last = truncl (pt_as_number (b));
        for (long double d = truncl (pt_as_number (a)); d <= last && out->n < 10000000; d++)
            pt_push (out, pt_number (d));
        return;
    }
    case PT_MAP: {
        pt_list l = { 0 };
        pt_eval_list (n->b, &l);
        pt_value old = pt_topic->v;
        pt_topic->v = (pt_value) { 0 };
        for (size_t i = 0; i < l.n; i++) {
            pt_store (&pt_topic->v, l.v[i]);
            if (!n->how)
                pt_eval_list (n->a, out);
            else if (pt_is_true (pt_eval (n->a)))
                pt_push (out, l.v[i]);
        }
        pt_store (&pt_topic->v, (pt_value) { 0 });
        pt_topic->v = old;
        return;
    }
    case PT_CALL: {
        size_t first = out->n;
        switch (n->how) {
        case PF_SPLIT: pt_split (n->a, out); return;
        case PF_KEYS: case PF_VALUES:
            if (!n->a || n->a->op != PT_HASH)
                pt_die ("keys and values need a hash at (eval 25) line %d.\n", n->line);
            for (size_t i = n->how == PF_VALUES; i < n->a->var->list.n; i += 2)
                pt_push (out, n->a->var->list.v[i]);
            return;
        case PF_STAT: pt_stat (n, out); return;
        case PF_LOCALTIME: case PF_GMTIME:
            pt_times (n->how, n->a ? pt_as_number (pt_eval (n->a)) : (double) time (NULL), out);
            return;
        case PF_SORT: case PF_REVERSE:
            for (struct pt_node *e = n->a; e; e = e->next)
                pt_eval_list (e, out);
            if (n->how == PF_SORT && out->n > first) {
                struct pt_node *old = pt_sorting;
                pt_sorting = n->b;
                pt_a = pt_variable ('$', "a");
                pt_b = pt_variable ('$', "b");
                qsort (out->v + first, out->n - first, sizeof *out->v, n->b ? pt_by_block : pt_by_text);
                pt_sorting = old;
            }
            for (size_t i = first, k = out->n; n->how == PF_REVERSE && i + 1 < k; i++) {
                pt_value v = out->v[i];
                out->v[i] = out->v[--k];
                out->v[k] = v;
            }
            return;
        }
        break;
    }
    default: break;
    }
    pt_push (out, pt_eval (n));
}

/* Run PROGRAM with TEXT in $_. NULL if it says "next" or "last", else what is in $_,
   until the next call. */
static const char *
pt_run (struct pt_node *program, const char *text)
{
    pt_free_all ();
    memset (&pt_found, 0, sizeof pt_found);
    for (struct pt_variable *v = pt_variables; v; v = v->next)
        if (v->own) {
            pt_store (&v->v, (pt_value) { 0 });
            pt_empty (&v->list);
        }
    pt_store (&pt_topic->v, pt_text (text, strlen (text)));
    pt_flow = 0;
    pt_runs++;
    pt_eval (program);
    if (pt_flow == PT_NEXT || pt_flow == PT_LAST)
        return NULL;                    /* pt_flow tells which */
    return pt_as_text (pt_topic->v).s;
}

#endif
