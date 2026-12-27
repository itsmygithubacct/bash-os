/* SPDX-License-Identifier: MIT */
/* Message extraction from source and portable object files. Based on
   xgettext(1) and comparisons with Debian gettext-tools 0.23.1.
   The language scanners recognize literal calls without evaluating code.
   A shared catalog merges keys by context and ID before output. */
#include <config.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "finish-output.h"

static WORD_LIST *words;
static void extract (int, char **);

int
xgettext_builtin (WORD_LIST *list)
{
    words = list;
    int status = bos_run_apart_output (list, extract);
    words = NULL;
    return status;
}

char *xgettext_doc[] = {"Collect translation messages from source files into a catalog.", NULL};
struct builtin xgettext_struct = {
    "xgettext", xgettext_builtin, BUILTIN_ENABLED, xgettext_doc,
    "xgettext [OPTION] [INPUTFILE]...", 0
};
enum { OPT_FROM_CODE = BOS_OPT_FIRST,
    OPT_CHECK,
    OPT_SENTENCE_END,
    OPT_FLAG,
    OPT_TAG,
    OPT_ITS,
    OPT_QT,
    OPT_KDE,
    OPT_BOOST,
    OPT_DEBUG,
    OPT_COLOR,
    OPT_STYLE,
    OPT_FORCE_PO,
    OPT_NO_LOCATION,
    OPT_STRICT,
    OPT_PROPERTIES_OUTPUT,
    OPT_STRINGTABLE_OUTPUT,
    OPT_ITSTOOL,
    OPT_NO_WRAP,
    OPT_OMIT_HEADER,
    OPT_COPYRIGHT_HOLDER,
    OPT_FOREIGN_USER,
    OPT_PACKAGE_NAME,
    OPT_PACKAGE_VERSION,
    OPT_MSGID_BUGS_ADDRESS };
static const struct bos_longopt options[] = {
    {"add-comments", BOS_OPT_ARG, 'c'},
    {"add-location", BOS_OPT_ARG, 'n'},
    {"boost", BOS_NO_ARG, OPT_BOOST},
    {"c++", BOS_NO_ARG, 'C'},
    {"check", BOS_REQ_ARG, OPT_CHECK},
    {"color", BOS_OPT_ARG, OPT_COLOR},
    {"copyright-holder", BOS_REQ_ARG, OPT_COPYRIGHT_HOLDER},
    {"debug", BOS_NO_ARG, OPT_DEBUG},
    {"default-domain", BOS_REQ_ARG, 'd'},
    {"directory", BOS_REQ_ARG, 'D'},
    {"escape", BOS_NO_ARG, 'E'},
    {"exclude-file", BOS_REQ_ARG, 'x'},
    {"extract-all", BOS_NO_ARG, 'a'},
    {"files-from", BOS_REQ_ARG, 'f'},
    {"flag", BOS_REQ_ARG, OPT_FLAG},
    {"force-po", BOS_NO_ARG, OPT_FORCE_PO},
    {"foreign-user", BOS_NO_ARG, OPT_FOREIGN_USER},
    {"from-code", BOS_REQ_ARG, OPT_FROM_CODE},
    {"help", BOS_NO_ARG, 'h'},
    {"indent", BOS_NO_ARG, 'i'},
    {"its", BOS_REQ_ARG, OPT_ITS},
    {"itstool", BOS_NO_ARG, OPT_ITSTOOL},
    {"join-existing", BOS_NO_ARG, 'j'},
    {"kde", BOS_NO_ARG, OPT_KDE},
    {"keyword", BOS_OPT_ARG, 'k'},
    {"language", BOS_REQ_ARG, 'L'},
    {"msgid-bugs-address", BOS_REQ_ARG, OPT_MSGID_BUGS_ADDRESS},
    {"msgstr-prefix", BOS_OPT_ARG, 'm'},
    {"msgstr-suffix", BOS_OPT_ARG, 'M'},
    {"no-escape", BOS_NO_ARG, 'e'},
    {"no-location", BOS_NO_ARG, OPT_NO_LOCATION},
    {"no-wrap", BOS_NO_ARG, OPT_NO_WRAP},
    {"omit-header", BOS_NO_ARG, OPT_OMIT_HEADER},
    {"output", BOS_REQ_ARG, 'o'},
    {"output-dir", BOS_REQ_ARG, 'p'},
    {"package-name", BOS_REQ_ARG, OPT_PACKAGE_NAME},
    {"package-version", BOS_REQ_ARG, OPT_PACKAGE_VERSION},
    {"properties-output", BOS_NO_ARG, OPT_PROPERTIES_OUTPUT},
    {"qt", BOS_NO_ARG, OPT_QT},
    {"sentence-end", BOS_REQ_ARG, OPT_SENTENCE_END},
    {"sort-by-file", BOS_NO_ARG, 'F'},
    {"sort-output", BOS_NO_ARG, 's'},
    {"strict", BOS_NO_ARG, OPT_STRICT},
    {"string-limit", BOS_REQ_ARG, 'l'},
    {"stringtable-output", BOS_NO_ARG, OPT_STRINGTABLE_OUTPUT},
    {"style", BOS_REQ_ARG, OPT_STYLE},
    {"tag", BOS_REQ_ARG, OPT_TAG},
    {"trigraphs", BOS_NO_ARG, 'T'},
    {"verbose", BOS_NO_ARG, 'v'},
    {"version", BOS_NO_ARG, 'V'},
    {"width", BOS_REQ_ARG, 'w'},
    {NULL, 0, 0}
};
static const char shortopts[] = "f:D:d:o:p:L:l:Cjx:c::ak::TeEinw:sFm::M::hVv";

/* All catalog and lexer storage belongs to the short-lived extraction
   process. Bound even cumulative growth, including intermediate strings. */
static size_t allocated;

static void __attribute__((noreturn, format(printf,1,2)))
fail (const char *format, ...)
{
    va_list ap;
    fflush (stdout);
    va_start (ap, format);
    vfprintf (stderr, format, ap);
    va_end (ap);
    fputc ('\n', stderr);
    _exit (1);
}

static void *
grow (void *p, size_t n)
{
    if (n > 256 * 1024 * 1024 - allocated || !(p = realloc (p, n)))
        fail ("xgettext: memory exhausted");
    allocated += n;
    return p;
}

#define PUSH(a, item) do { \
    if ((a).n == (a).cap) { \
        (a).cap = (a).cap ? (a).cap * 2 : 4; \
        (a).v = grow ((a).v, (a).cap * sizeof *(a).v); \
    } \
    (a).v[(a).n++] = (item); \
} while (0)

typedef struct { char *v; int n, cap; } Buf;
typedef struct { const char **v; int n, cap; } Strings;
#define STR(b) ((b).v ? (b).v : "")
#define EQ(a,b) (strcmp ((a), (b)) == 0)
#define IN(s,set) ((s) && strchr ((set), (s)) != NULL)

static void
byte (Buf *b, int ch)
{
    PUSH (*b, ch);
    PUSH (*b, 0);
    b->n--;
}

static char *
part (const char *p, size_t n)
{
    char *s = grow (NULL, n + 1);
    memcpy (s, p, n);
    s[n] = 0;
    return s;
}

static char *
fmt (const char *f, ...) __attribute__((format(printf,1,2)));

static char *
fmt (const char *f, ...)
{
    va_list ap;
    va_start (ap, f);
    int n = vsnprintf (NULL, 0, f, ap);
    va_end (ap);
    if (n < 0) fail ("xgettext: string too long");
    char *s = grow (NULL, (size_t)n + 1);
    va_start (ap, f);
    vsnprintf (s, (size_t)n + 1, f, ap);
    va_end (ap);
    return s;
}

static char *
trim (char *s)
{
    while (isspace ((unsigned char)*s)) s++;
    size_t n = strlen (s);
    while (n && isspace ((unsigned char)s[n-1])) s[--n] = 0;
    return s;
}

static void
unique (Strings *a, const char *s)
{
    for (int i = 0; i < a->n; i++)
        if (EQ (a->v[i], s)) return;
    PUSH (*a, s);
}

static int
extended (const char *s)
{
    for (; *s; s++) if ((unsigned char)*s >= 128) return 1;
    return 0;
}

enum { C_SRC, CPP, PY, SH, PO, JS, JAVA, PHP, DESKTOP, PROPERTIES, LUA, AWK, PERL, RUBY, OBJC, VALA, CSHARP, GLADE };
enum { CATALOG, PROP, TABLE };
enum { ASCII, UTF8, LATIN1, CP1252 };
static struct {
    const char *language, *domain, *output, *dir, *tag, *prefix, *suffix,
        *package, *version, *bugs, *holder, *cppfmt, *style, *its;
    int join, all, defaults, encoding, encoding_set, tri, debug, escape, force, indent,
        location, strict, layout, width, nowrap, sort, byfile, omit, foreign,
        checks, html, color, itstool;
    Strings dirs, inputs, lists;
} opt = { .domain = "messages", .defaults = 1, .location = 2, .width = 79,
          .holder = "THE PACKAGE'S COPYRIGHT HOLDER", .bugs = "" };

static const char *file;
static int lang, encoding, errors, unicode_catalog;
static FILE *out;

static char *
readfile (const char *name, int search)
{
    FILE *f = EQ (name, "-") ? stdin : NULL;
    if (!f && search && *name != '/')
        for (int i = 0; i < opt.dirs.n && !f; i++)
            f = fopen (fmt ("%s/%s", opt.dirs.v[i], name), "r");
    if (!f && (!search || !opt.dirs.n || *name == '/')) f = fopen (name, "r");
    if (!f) fail ("xgettext: error while opening \"%s\" for reading: %s", name, strerror (errno));
    Buf b = {0};
    for (;;) {
        if (b.cap - b.n < 4096) {
            b.cap = b.cap ? b.cap * 2 : 8192;
            b.v = grow (b.v, b.cap + 4);
        }
        size_t n = fread (b.v + b.n, 1, b.cap - b.n, f);
        if (!n) break;
        b.n += n;
    }
    if (ferror (f)) fail ("xgettext: error while reading \"%s\": %s", name, strerror (errno));
    if (f != stdin) fclose (f);
    memset (b.v + b.n, 0, 4);
    return b.v;
}

static void
utf8 (Buf *b, unsigned int c)
{
    if (c > 0x10ffff || (c >= 0xd800 && c < 0xe000)) c = 0xfffd;
    if (c < 128) { byte (b, c); return; }
    if (c < 2048) byte (b, 192 | (c >> 6));
    else {
        if (c < 65536) byte (b, 224 | (c >> 12));
        else {
            byte (b, 240 | (c >> 18));
            byte (b, 128 | ((c >> 12) & 63));
        }
        byte (b, 128 | ((c >> 6) & 63));
    }
    byte (b, 128 | (c & 63));
}

/* Decode one escape after the backslash, leaving the cursor on the
   first character that still belongs to the literal. */
static void
escape_char (Buf *b, char **cursor, int python)
{
    char *p = *cursor, c = *p;
    if (!c) return;
    p++;
    const char *keys = "abfnrtv", *k = strchr (keys, c);
    if (k) byte (b, "\a\b\f\n\r\t\v"[k - keys]);
    else if (IN (c, "01234567xuU")) {
        int octal = isdigit ((unsigned char)c), base = octal ? 8 : 16;
        int count = octal ? 3 : c == 'u' ? 4 : c == 'U' ? 8 : (python || lang == SH) ? 2 : INT_MAX;
        if (octal) p--;
        unsigned int value = 0;
        char *start = p;
        while (count-- && isxdigit ((unsigned char)*p)) {
            int d = *p <= '9' ? *p - '0' : tolower ((unsigned char)*p) - 'a' + 10;
            if (d >= base) break;
            value = value * base + d;
            p++;
        }
        if (p == start) byte (b, c);
        else if (python || c == 'u' || c == 'U') utf8 (b, value);
        else byte (b, value & 255);
    } else if (c != '\n') {
        if (!IN (c, "\\\"'") && (python || lang == SH)) byte (b, '\\');
        byte (b, c);
    }
    *cursor = p;
}

typedef struct { const char *name; int line; } Ref;
typedef struct Message Message;
struct Message {
    const char *id, *ctx, *plural, *origin;
    int line, excluded, po_input, po_line, po_charset;
    Strings notes, comments, flags, translations, previous;
    struct { Ref *v; int n, cap; } refs;
    Message *next;
};

static struct { Message **v; int n, cap; } catalog;
static Message *index_by_id[16384];

static Message *
lookup (const char *ctx, const char *id)
{
    unsigned h = 0;
    for (const char *s = ctx; s && *s; s++) h = h * 33 + (unsigned char)*s;
    for (const char *s = id; *s; s++) h = h * 33 + (unsigned char)*s;
    Message **bucket = &index_by_id[h % 16384];
    for (Message *m = *bucket; m; m = m->next)
        if (EQ (m->id, id) && (ctx ? m->ctx && EQ (ctx, m->ctx) : !m->ctx))
            return m;
    Message *m = grow (NULL, sizeof *m);
    *m = (Message){.ctx = ctx, .id = id, .next = *bucket};
    *bucket = m;
    return m;
}

static void
reference (Message *m, const char *name, int line)
{
    if (!opt.location && !opt.byfile) return;
    if (opt.location == 1 && opt.layout != TABLE) line = -1;
    for (int i = m->refs.n; i--;)
        if (m->refs.v[i].line == line && EQ (m->refs.v[i].name, name)) return;
    Ref r = {name, line};
    PUSH (m->refs, r);
}

static void
check_string (const char *s, int line)
{
    const char *problem[] = {
        strstr (s, "...") ? "ASCII ellipsis ('...') instead of Unicode" : NULL,
        strstr (s, " ...") || strstr (s, " …") ? "space before ellipsis found in user visible strings" : NULL,
        strchr (s, '"') ? "ASCII double quote used instead of Unicode" : NULL,
        strstr (s, "\n- ") ? "ASCII bullet ('-') instead of Unicode" :
        strstr (s, "\n* ") ? "ASCII bullet ('*') instead of Unicode" : NULL
    };
    for (int i = 0; i < 4; i++)
        if ((opt.checks & (1 << i)) && problem[i]) {
            fprintf (stderr, "%s:%d: %s\n", file, line, problem[i]);
            errors++;
        }
}

static void
fatal_errors (void)
{
    if (errors) fail ("xgettext: found %d fatal error%s", errors, errors == 1 ? "" : "s");
}

/* Keyword call shapes. Positions are one-based; zero means absent. */
typedef struct {
    const char *name, *note;
    int id, plural, ctx, total, glib;
} Key;
typedef struct { Key *v; int n, cap; } Keys;
static Keys custom, defaults;
typedef struct { const char *name, *flag; int arg; } Flag;
static struct { Flag *v; int n, cap; } flags;
typedef struct { const char *s, *flag; int line; Strings comments; int unicode_escape; } Arg;
typedef struct { Arg *v; int n, cap; } Args;

static void
keyword (Keys *keys, const char *spec)
{
    const char *p = strrchr (spec, ':');
    Key k = {.name = spec};
    if (p && isdigit ((unsigned char)p[1])) {
        k.name = part (spec, p - spec);
        do {
            p++;
            if (*p == '"') {
                const char *end = strchr (++p, '"');
                if (end) k.note = part (p, end - p);
                break;
            }
            char *end;
            long x = strtol (p, &end, 10);
            if (x < 1 || x > INT_MAX) return;
            p = end;
            if (*p == 'c') { k.ctx = x; p++; }
            else if (*p == 't') { k.total = x; p++; }
            else {
                if (*p == 'g') { k.glib = 1; p++; }
                if (!k.id) k.id = x;
                else k.plural = x;
            }
        } while (*p == ',');
    }
    if (!k.id) k.id = 1;
    PUSH (*keys, k);
}

static void
default_keys (void)
{
    defaults.n = 0;
    if (!opt.defaults) return;
    const char *specs;
    switch (lang) {
    case PY: specs = "_ gettext ugettext ngettext:1,2 ungettext:1,2 dgettext:2 dngettext:2,3"; break;
    case SH: specs = "gettext ngettext:1,2 eval_gettext eval_ngettext:1,2 eval_pgettext:1c,2 eval_npgettext:1c,2,3"; break;
    case JAVA: specs = "gettext ngettext:1,2 pgettext:1c,2 npgettext:1c,2,3 getString"; break;
    case JS: specs = "_ gettext dgettext:2 dcgettext:2 ngettext:1,2 dngettext:2,3 pgettext:1c,2 dpgettext:2c,3"; break;
    case DESKTOP: specs = "Name GenericName Comment Keywords"; break;
    case LUA: specs = "_"; break;
    case AWK: specs = "dcgettext dcngettext:1,2"; break;
    case VALA: specs = "_ N_ Q_:1g NC_:1c,2 dgettext:2 dcgettext:2 ngettext:1,2 dngettext:2,3 dpgettext:2g"; break;
    case CSHARP: specs = "GetString GetPluralString:1,2 GetParticularString:1c,2 GetParticularPluralString:1c,2,3"; break;
    case PHP: case RUBY:
        specs = "_ gettext dgettext:2 dcgettext:2 ngettext:1,2 dngettext:2,3 dcngettext:2,3"; break;
    default:
        specs = "gettext gettext_noop dgettext:2 dcgettext:2 ngettext:1,2 dngettext:2,3 dcngettext:2,3 "
                "pgettext:1c,2 dpgettext:2c,3 dcpgettext:2c,3 npgettext:1c,2,3 dnpgettext:2c,3,4 dcnpgettext:2c,3,4";
    }
    if (lang == OBJC) {
        keyword (&defaults, "_");
        keyword (&defaults, "NSLocalizedString");
    }
    char *list = part (specs, strlen (specs)), *s;
    while ((s = strsep (&list, " "))) keyword (&defaults, s);
}

static int
valid_format (const char *s)
{
    static const char *const names[] = {
        "c", "objc", "sh", "python", "python-brace", "java", "java-printf",
        "javascript", "csharp", "php", "perl", "perl-brace", "lua", "awk",
        "qt", "qt-plural", "kde", "kde-kuit", "boost", "ruby", "lisp",
        "elisp", "librep", "scheme", "smalltalk", "tcl", "ycp", "gcc-internal", NULL
    };
    if (!strncmp (s, "pass-", 5)) s += 5;
    if (!strncmp (s, "no-", 3)) s += 3;
    if (!strncmp (s, "possible-", 9)) s += 9;
    for (int i = 0; names[i]; i++) {
        size_t n = strlen (names[i]);
        if (!strncmp (s, names[i], n) && EQ (s+n, "-format")) return 1;
    }
    return 0;
}

static void
add_flag (const char *s)
{
    const char *last = strrchr (s, ':');
    if (last && last > s) {
        char *word = part (s, last - s), *p = strrchr (word, ':');
        if (p) {
            *p++ = 0;
            char *end;
            long n = strtol (p, &end, 10);
            if (n > 0 && n <= INT_MAX && !*end && valid_format (last+1)) {
                Flag f = {word, last+1, n};
                PUSH (flags, f);
                return;
            }
        }
    }
    fail ("xgettext: A --flag argument doesn't have the <keyword>:<argnum>:[pass-]<flag> syntax: %s", s);
}

static const char *
argflag (const char *name, int arg, const char *outer)
{
    if (!name) return NULL;
    for (int i = flags.n; i--;) {
        Flag f = flags.v[i];
        if (f.arg != arg || !EQ (f.name, name)) continue;
        if ((lang == C_SRC && !strstr (f.flag, "c-format"))
            || (lang == PY && !strstr (f.flag, "python"))
            || (lang == SH && !strstr (f.flag, "sh-format"))) continue;
        if (!strncmp (f.flag, "pass-", 5)) return outer;

        return f.flag;
    }
    if (lang == SH && !strncmp (name, "eval_", 5)) return "sh-format";
    if (lang == C_SRC || lang == CPP) {
        if ((arg == 1 && (EQ (name, "printf") || EQ (name, "vprintf")))
            || (arg == 2 && (EQ (name, "fprintf") || EQ (name, "sprintf") || EQ (name, "asprintf")))
            || (arg == 3 && EQ (name, "snprintf"))) return "c-format";
    }
    return outer;
}

/* A width on a literal percent is valid in a known format position,
   but weak evidence for inferring a format on its own. */
static int
percent_format (const char *s, Message *warn)
{
    int seen = 0, unnamed = 0, weak = 0;
    while ((s = strchr (s, '%'))) {
        s++;
        int named = lang == PY && *s == '(';
        if (named) {
            s = strchr (s, ')');
            if (!s) return 0;
            s++;
        }
        const char *start = s;
        s += strspn (s, lang == PY ? "#0- +123456789.*" : "#0- +'I123456789$.*");
        s += strspn (s, lang == PY ? "hlL" : "hlLjztq");
        if (lang != PY && *s == '%' && s != start && !warn) weak = 1;
        if (lang == C_SRC || lang == CPP) {
            const char *width = start + strspn (start, "#0- +'I");
            width += strspn (width, "0123456789");
            if (*width == ' ' && width < s) return 0;
        }
        if (!IN (*s, lang == PY ? "diouxXeEfFgGcrsa%" : "diouxXbBfFeEgGaAcCsSpnm%")) {
            if (warn && lang != PY) {
                fprintf (stderr, "%s:%d: warning: Although being used in a format string position, the msgid is not a valid C format string. Reason: ",
                         warn->origin, warn->line);
                if (!*s) fputs ("The string ends in the middle of a directive.\n", stderr);
                else fprintf (stderr, "In the directive number %d, the character '%c' is not a valid conversion specifier.\n", seen+1, *s);
            }
            return 0;
        }
        if (lang == PY && !named && *s != '%') {
            unnamed++;
            for (const char *p = start; p < s; p++) unnamed += *p == '*';
        }
        seen++;
        s++;
    }
    if (lang == PY && warn && unnamed > 1) {
        int n = fprintf (stderr, "%s:%d: warning: ", warn->origin, warn->line);
        fprintf (stderr, "'msgid' format string with unnamed arguments cannot be properly localized:\n"
                 "%*sThe translator cannot reorder the arguments.\n"
                 "%*sPlease consider using a format string with named arguments,\n"
                 "%*sand a mapping instead of a tuple for the arguments.\n", n, "", n, "", n, "");
    }
    return weak ? -1 : seen;
}

static int ident (unsigned char);

static int
brace_format (const char *s)
{
    while ((s = strchr (s, '{'))) {
        s++;
        if (*s == '{') { s++; continue; }
        if (ident (*s)) {
            while (ident (*s)) s++;
            if (*s == '}' || (*s == ':' && strchr (s, '}'))) return 1;
        }
    }
    return 0;
}

/* Python requires an explicit field name or index. C++ also accepts
   automatic indices, but does not permit named fields. Validate every
   field before attributing a format to the whole message. */
static int
replacement_fields (const char *s)
{
    int found = 0, automatic = 0, indexed = 0;
    while ((s = strpbrk (s, lang == CPP ? "{}" : "{"))) {
        char brace = *s++;
        if (*s == brace) {
            if (lang == CPP) found = 1;
            s++;
            continue;
        }
        if (brace == '}') return 0;
        if (isdigit ((unsigned char)*s)) {
            s += strspn (s, "0123456789");
            indexed = 1;
        } else if (lang == PY) {
            if (!ident (*s)) return 0;
            while (ident (*s)) s++;
        } else automatic = 1;
        if (automatic && indexed) return 0;
        while (lang == PY && IN (*s, ".[")) {
            if (*s++ == '.') {
                if (!ident (*s)) return 0;
                while (ident (*s)) s++;
            } else {
                const char *end = strchr (s, ']');
                if (!end || end == s) return 0;
                s = end+1;
            }
        }
        if (*s == ':') {
            s++;
            if (*s && IN (s[1], "<>^")) s++;
            if (IN (*s, "<>^=")) s++;
            if (IN (*s, " +-")) s++;
            if (*s == '#') s++;
            if (*s == '{') {
                s++;
                if (!ident (*s)) return 0;
                while (ident (*s)) s++;
                if (*s != '}') return 0;
                s++;
            } else s += strspn (s, "0123456789");
            if (*s == '.') {
                s++;
                if (!isdigit ((unsigned char)*s)) return 0;
                s += strspn (s, "0123456789");
            }
            if (IN (*s, lang == PY ? "bcdoxXneEfFgG%" : "bBcdoxXaAeEfFgGps")) s++;
        }
        if (*s != '}') return 0;
        s++;
        found = 1;
    }
    return found;
}

static void
guess (Message *m, const char *flag)
{
    unique (&m->flags, opt.debug ? fmt ("possible-%s", flag) : flag);
}

static void
formats (Message *m, const char *s, const char *flag)
{
    int warn = (lang == PY && s == m->id && !flag) || (flag && EQ (flag, "c-format"));
    int percent = percent_format (s, warn ? m : NULL) > 0;
    if (m->plural && !flag && (lang == CPP || lang == C_SRC)) {
        const char *other = s == m->id ? m->plural : m->id;
        if (strchr (other, '%') && !percent_format (other, NULL)) percent = 0;
    }
    if (flag && !percent && strchr (s, '%') && (EQ (flag, "c-format") || EQ (flag, "possible-c-format"))) return;
    if (flag && !opt.debug && !strncmp (flag, "possible-", 9)) flag += 9;
    if (flag) unique (&m->flags, flag);
    if (lang == GLADE) return;
    if (lang == SH) {
        if (!flag)
            for (const char *p = s; *p; p++)
                if (*p == '$' && (isalpha ((unsigned char)p[1]) || IN (p[1], "_{"))) {
                    guess (m, "sh-format");
                    break;
                }
        return;
    }
    if (percent && !flag && lang != DESKTOP && lang != PROPERTIES && lang != CSHARP) {
        const char *type = lang == JAVA ? "java-printf-format" : lang == PY ? "python-format" : lang == JS ? "javascript-format"
            : lang == PHP ? "php-format" : lang == LUA ? "lua-format" : lang == PERL ? "perl-format"
            : lang == AWK ? "awk-format" : lang == RUBY ? "ruby-format" : "c-format";
        guess (m, type);
    }
    if ((lang == JAVA || lang == CSHARP) && brace_format (s))
        guess (m, lang == JAVA ? "java-format" : "csharp-format");
    if (lang == CPP && s == m->id && (replacement_fields (s)
            || (m->plural && replacement_fields (m->plural)))) guess (m, "c++-format");
    if (lang == PY && replacement_fields (s) && (!flag || !strstr (flag, "brace"))) guess (m, "python-brace-format");
    if (lang == CPP && opt.cppfmt) {
        int boost = EQ (opt.cppfmt, "boost");
        int match = boost && percent && !strstr (s, "%z");
        for (const char *p = s; !match && *p; p++)
            if (*p == '%' && isdigit ((unsigned char)p[1]))
                match = boost ? p[1 + strspn (p+1, "0123456789")] == '%'
                    : !EQ (opt.cppfmt, "kde") || p[1] != '0';
        if (match) guess (m, fmt ("%s-format", opt.cppfmt));
    }
}

static int
valid_utf8 (const char *s)
{
    const unsigned char *p = (const unsigned char *)s;
    while (*p) {
        unsigned c = *p++;
        if (c < 128) continue;
        if (c < 194 || c > 244) return 0;
        if ((c == 224 && *p < 160) || (c == 237 && *p > 159)
            || (c == 240 && *p < 144) || (c == 244 && *p > 143)) return 0;
        int n = c < 224 ? 1 : c < 240 ? 2 : 3;
        while (n--) if ((*p++ & 192) != 128) return 0;
    }
    return 1;
}

static int
charset (const char *s)
{
    if (!strcasecmp (s, "UTF-8")) return UTF8;
    if (!strcasecmp (s, "ISO-8859-1")) return LATIN1;
    if (!strcasecmp (s, "CP1252")) return CP1252;
    if (!strcasecmp (s, "ASCII") || !strcasecmp (s, "US-ASCII")) return ASCII;
    return -1;
}

static int
python_encoding (const char *data)
{
    for (int line = 1; line <= 2 && *data; line++) {
        const char *end = data + strcspn (data, "\n");
        data += strspn (data, " \t");
        if (*data == '#') {
            const char *p = strstr (data, "coding");
            if (p && p < end && IN (p[6], ":=")) {
                p += 7;
                p += strspn (p, " \t");
                const char *start = p;
                while (ident (*p) || IN (*p, ".-")) p++;
                if (p > start) {
                    char *code = part (start, p-start);
                    int enc = charset (code);
                    if (enc != -1) return enc;
                    fprintf (stderr, "xgettext: %s:%d: Unknown encoding \"%s\". Proceeding with ASCII instead.\n", file, line, code);
                    return ASCII;
                }
            }
        }
        data = *end ? end+1 : end;
    }
    return opt.encoding_set ? opt.encoding : UTF8;
}

static void
record (Arg a, const char *ctx, const char *plural, const char *note)
{
    if (!a.s) return;
    Message *m = lookup (ctx, a.s);
    if (m->excluded) return;
    if (!*a.s && !ctx && !opt.omit) {
        int len = fprintf (stderr, "%s:%d: warning: ", file, a.line);
        fprintf (stderr, "Empty msgid.  It is reserved by GNU gettext:\n%*sgettext(\"\") returns the header entry with\n%*smeta information, not the empty string.\n", len, "", len, "");
        reference (m, file, a.line);
        return;
    }
    if (!m->origin) {
        m->origin = file;
        m->line = a.line;
        PUSH (catalog, m);
        check_string (a.s, a.line);
        if (plural) check_string (plural, a.line);
    } else if (!!m->plural != !!plural && !m->po_input) {
        fprintf (stderr, "xgettext: warning: msgid '%s' is used without plural and with plural.\n"
                 "                   %s:%d: Here is the occurrence without plural.\n"
                 "                   %s:%d: Here is the occurrence with plural.\n"
                 "                   Workaround: If the msgid is a sentence, change the wording of the sentence; otherwise, use contexts for disambiguation.\n",
                 a.s, plural ? m->origin : file, plural ? m->line : a.line,
                 plural ? file : m->origin, plural ? a.line : m->line);
    }
    if (plural && !m->plural) m->plural = plural;
    if (extended (a.s) || (ctx && extended (ctx)) || (plural && extended (plural))) {
        if (encoding == ASCII && !a.unicode_escape) {
            if (lang == PY)
                fail ("xgettext: Non-ASCII string at %s:%d.\n          Please specify the source encoding through --from-code or through a comment\n"
                      "          as specified in https://www.python.org/peps/pep-0263.html.\n          ", file, a.line);
            fail ("xgettext: Non-ASCII string at %s:%d.\n          Please specify the source encoding through --from-code.", file, a.line);
        }
        if (!valid_utf8 (a.s) || (ctx && !valid_utf8 (ctx)) || (plural && !valid_utf8 (plural))) {
            if (lang == PY)
                fail ("xgettext: %s:%d: Invalid multibyte sequence.\n          Please specify the correct source encoding through --from-code or through a\n"
                      "          comment as specified in https://www.python.org/peps/pep-0263.html.", file, a.line);
            fail ("xgettext: String at %s:%d is not UTF-8 encoded.\n          Please specify the source encoding through --from-code.", file, a.line);
        }
        unicode_catalog = 1;
    }
    reference (m, file, a.line);
    for (int i = 0; i < a.comments.n; i++) {
        const char *comment = a.comments.v[i];
        if (extended (comment)) {
            if (encoding == ASCII) fail ("xgettext: Non-ASCII comment at or before %s:%d.\n          Please specify the source encoding through --from-code.", file, a.line);
            unicode_catalog = 1;
        }
        if (!strncmp (comment, "xgettext:", 9)) {
            char *directive = trim ((char *)comment+9);
            if (valid_format (directive)) a.flag = directive;
            else if (EQ (directive, "no-wrap")) unique (&m->flags, directive);
        } else PUSH (m->comments, comment);
    }
    if (note) unique (&m->comments, note);
    if (lang == CPP && plural) formats (m, plural, a.flag);
    formats (m, m->id, a.flag);
    if (lang != CPP && plural) formats (m, plural, a.flag);
}

static int
is_keyword (const char *name)
{
    if (!name) return 0;
    for (int i = 0; i < custom.n; i++) if (EQ (name, custom.v[i].name)) return 1;
    for (int i = 0; i < defaults.n; i++) if (EQ (name, defaults.v[i].name)) return 1;
    return 0;
}

static void
call (const char *name, Args args)
{
    if (!name) return;
    Key best = {0};
    int score = 0, ambiguous = 0;
    for (int i = 0; i < custom.n + defaults.n; i++) {
        Key k = i < custom.n ? custom.v[i] : defaults.v[i - custom.n];
        if (!EQ (name, k.name) || (k.total && args.n != k.total)
            || k.id > args.n || k.ctx > args.n || k.plural > args.n) continue;
        if (!args.v[k.id-1].s || (k.ctx && !args.v[k.ctx-1].s)
            || (k.plural && !args.v[k.plural-1].s)) continue;
        int weight = 1 + !!k.plural + !!k.ctx;
        if (weight > score) {
            score = weight;
            best = k;
            ambiguous = 0;
        } else if (weight == score && (k.id != best.id || k.ctx != best.ctx || k.plural != best.plural))
            ambiguous = 1;
    }
    if (!score) return;
    Arg a = args.v[best.id-1];
    if (ambiguous)
        fprintf (stderr, "%s:%d: warning: ambiguous argument specification for keyword '%s'\n", file, a.line, name);
    if (!a.comments.n && best.id > 1) a.comments = args.v[0].comments;
    const char *ctx = best.ctx ? args.v[best.ctx-1].s : NULL;
    const char *pl = best.plural ? args.v[best.plural-1].s : NULL;
    if (best.glib) {
        const char *pipe = strchr (a.s, '|');
        if (pipe) { ctx = part (a.s, pipe - a.s); a.s = pipe+1; }
        if (pl && (pipe = strchr (pl, '|'))) pl = pipe+1;
    }
    record (a, ctx, pl, best.note);
}

typedef struct {
    char *p;
    int line, last_code, last_comment, strip_star;
    Strings comments;
} Lexer;

static void
comment (Lexer *l, char *text)
{
    text = trim (text);
    if (!strncmp (text, "xgettext:", 9)) {
        l->last_comment = l->line;
        PUSH (l->comments, text);
        return;
    }
    if (!opt.tag) return;
    if (l->last_code > l->last_comment && l->last_code < l->line) l->comments = (Strings){0};
    l->last_comment = l->line;
    if (*opt.tag && !l->comments.n) l->strip_star = *text == '*';
    if (l->strip_star && *text == '*') text = trim (text+1);
    if (l->comments.n || !strncmp (text, opt.tag, strlen (opt.tag)))
        PUSH (l->comments, text);
}

static Strings
take_comments (Lexer *l)
{
    Strings saved = {0};
    if (l->last_code <= l->last_comment || l->last_code == l->line)
        saved = l->comments;
    l->comments = (Strings){0};
    return saved;
}

static int
ident (unsigned char c)
{
    return isalnum (c) || c == '_' || c >= 128;
}

static char *
literal (Lexer *l, int raw, int interpolate, int *unicode_escape)
{
    char *p = l->p;
    int q = *p++, triple = lang == PY && p[0] == q && p[1] == q, dynamic = 0;
    if (triple) p += 2;
    Buf b = {0};
    while (*p) {
        if (*p == q && (!triple || (p[1] == q && p[2] == q))) {
            p += triple ? 3 : 1;
            break;
        }
        if (*p == '\n') {
            if (!triple && q != '`') {
                fprintf (stderr, "%s:%d: warning: unterminated string literal\n", file, l->line);
                break;
            }
            l->line++;
        }
        if (*p == '\\') {
            p++;
            if (*p == '\n') l->line++;
            if (!raw) {
                if (IN (*p, "uU")) *unicode_escape = 1;
                escape_char (&b, &p, lang == PY);
            }
            else {
                byte (&b, '\\');
                if (*p) byte (&b, *p++);
            }
        } else if (interpolate && *p == '{') {
            if (p[1] != '{') dynamic = 1;
            else p++;
            byte (&b, *p++);
        } else {
            if (interpolate && *p == '}' && p[1] == '}') p++;
            byte (&b, *p++);
        }
    }
    l->p = p;
    return dynamic ? NULL : STR (b);
}

/* Descend through calls, keeping only literal arguments. Nested calls
   can contribute their own entries even when the enclosing one cannot. */
static void
source (Lexer *l, const char *name, const char *outer, int depth)
{
    if (depth > 256) fail ("xgettext: too many nested parentheses");
    Args args = {0};
    int track = is_keyword (name), position = 1;
    Arg a = {0};
    char *word = NULL;
    int adjacent = 0;
    while (*l->p) {
        char *p = l->p;
        int c = (unsigned char)*p;
        if (isspace (c)) { l->line += c == '\n'; l->p++; continue; }
        if (c == '\\' && p[1] == '\n') { l->line++; l->p += 2; continue; }
        if (c == '#' && (lang == C_SRC || lang == CPP)) {
            char *q = p+1;
            q += strspn (q, " \t");
            if (!strncmp (q, "include", 7) && !ident (q[7])) {
                l->p = q + strcspn (q, "\n");
                continue;
            }
            if (!strncmp (q, "line", 4)) q += 4;
            q += strspn (q, " \t");
            if (isdigit ((unsigned char)*q)) {
                long number = strtol (q, &q, 10);
                if (number > 0 && number < INT_MAX / 2) l->line = number-1;
                q += strspn (q, " \t");
                if (*q == '"') {
                    q++;
                    size_t len = strcspn (q, "\"\n");
                    if (q[len] == '"') file = part (q, len);
                }
                l->p = q + strcspn (q, "\n");
                continue;
            }
        }
        int hash = lang == PY || lang == PERL || lang == AWK || lang == RUBY;
        if ((c == '#' && (hash || lang == PHP)) || (!hash && c == '/' && p[1] == '/')
            || (lang == LUA && c == '-' && p[1] == '-')) {
            p += c == '#' ? 1 : 2;
            l->p = p + strcspn (p, "\n");
            comment (l, part (p, l->p - p));
            continue;
        }
        if (!hash && c == '/' && p[1] == '*') {
            p += 2;
            for (;;) {
                char *start = p;
                while (*p && *p != '\n' && !(p[0] == '*' && p[1] == '/')) p++;
                comment (l, part (start, p - start));
                if (*p != '\n') break;
                l->line++; p++;
            }
            l->p = *p ? p+2 : p;
            continue;
        }
        if (l->last_code > l->last_comment && l->line > l->last_code)
            l->comments = (Strings){0};
        l->last_code = l->line;
        const char *flag = argflag (name, position, outer);
        if (ident (c)) {
            char *end = p;
            do {
                while (ident (*l->p)) *end++ = *l->p++;
                if ((lang != CPP && lang != C_SRC) || l->p[0] != '\\'
                    || l->p[1] != '\n' || !ident (l->p[2])) break;
                l->p += 2;
                l->line++;
            } while (1);
            l->last_code = l->line;
            word = part (p, end - p);
            adjacent = 0;
            continue;
        }
        if (c == '"' || c == '\'' || (lang == JS && c == '`')) {
            int line = l->line;
            int awk_literal = lang == AWK && c == '"' && word && EQ (word, "_") && p[-1] == '_';
            Strings comments = {0};
            if (opt.all || track || awk_literal) comments = take_comments (l);
            int unicode_escape = 0;
            int prefix = lang == PY && word && strspn (word, "rubfRUBF") == strlen (word);
            char *s = NULL;
            if (lang == CPP && c == '"' && word && EQ (word, "R")) {
                char *open = p+1 + strcspn (p+1, "(\n");
                if (*open == '(' && open - p <= 17) {
                    char *endmark = fmt (")%.*s\"", (int)(open-p-1), p+1);
                    char *end = strstr (open+1, endmark);
                    if (end) {
                        s = part (open+1, end-open-1);
                        l->p = end + strlen (endmark);
                        while (p < l->p) l->line += *p++ == '\n';
                    }
                }
            }
            if (!s) s = literal (l, prefix && strpbrk (word, "rR"), prefix && strpbrk (word, "fF"), &unicode_escape);
            if (c == '\'' && (lang == C_SRC || lang == CPP || lang == JAVA)) s = NULL;
            if (lang == JS && c == '`' && s && strstr (s, "${")) s = NULL;
            if (awk_literal && !opt.all)
                record ((Arg){s, flag, line, comments, unicode_escape}, NULL, NULL, NULL);
            else if (s && (opt.all || track)) {
                if (adjacent && a.s) {
                    a.s = fmt ("%s%s", a.s, s);
                    a.unicode_escape |= unicode_escape;
                }
                else {
                    if (opt.all && a.s) record (a, NULL, NULL, NULL);
                    if (opt.all || !a.s) a = (Arg){s, flag, line, comments, unicode_escape};
                }
                adjacent = 1;
            } else adjacent = 0;
            word = NULL;
            continue;
        }
        l->p++;
        if (c == '+' && (lang == PY || lang == JAVA || lang == JS)) continue;
        if (opt.all && a.s) { record (a, NULL, NULL, NULL); a = (Arg){0}; }
        if (c == '(') source (l, word, flag, depth+1);
        else if (c == ')' && depth) {
            if (track && !opt.all) {
                PUSH (args, a);
                call (name, args);
            }
            return;
        } else if (c == ',' && depth) {
            position++;
            if (track && !opt.all) PUSH (args, a);
            a = (Arg){0};
        }
        adjacent = 0;
        word = NULL;
    }
    if (opt.all && a.s) record (a, NULL, NULL, NULL);
    else if (track && !opt.all) { PUSH (args, a); call (name, args); }
}

static void shell_source (Lexer *, int, int);

/* The outer shell consumes one level of escaping before the command
   between backticks is parsed. Keep its closing delimiter out of the
   nested lexer so escaped backticks can start another substitution. */
static void
backticks (Lexer *l, int quoted, int depth)
{
    char *p = l->p, *w = p;
    while (*p && *p != '`') {
        if (*p == '\\' && (IN (p[1], "$`\\") || (quoted && p[1] == '"'))) p++;
        *w++ = *p++;
    }
    char *resume = *p ? p+1 : p;
    *w = 0;
    shell_source (l, 0, depth);
    l->p = resume;
}

/* Shell expansions are dynamic. Scan command substitutions recursively
   without evaluating any part of the input. */
static Arg
shell_word (Lexer *l, int stop, int depth, Strings *notes)
{
    Arg a = {.line = l->line, .comments = take_comments (l)};
    Buf b = {0};
    int quote = 0, dynamic = 0, localize = 0;
    while (*l->p) {
        int c = (unsigned char)*l->p;
        if (!quote && (isspace (c) || IN (c, ";&|()<>") || c == stop)) break;
        l->p++;
        if (c == quote) { quote = 0; continue; }
        if (!quote && IN (c, "'\"")) { quote = c; continue; }
        if (quote != '\'') {
            if (c == '\\' && *l->p) {
                if (*l->p == '\n') { l->p++; l->line++; continue; }
                if (!quote || IN (*l->p, "$`\\\"'")) c = *l->p++;
            } else if (c == '`' || (c == '$' && *l->p == '(')) {
                /* The first substitution can consume a preceding comment
                   even when ordinary arguments occur before it. */
                Strings saved = a.comments.n ? a.comments : *notes;
                for (int i = 0; i < saved.n; i++) PUSH (l->comments, saved.v[i]);
                a.comments = *notes = (Strings){0};
                if (c == '$') {
                    l->p++;
                    shell_source (l, ')', depth+1);
                } else backticks (l, quote == '"', depth+1);
                dynamic = 1;
                continue;
            } else if (c == '$' && !quote && *l->p == '\'') {
                l->p++;
                while (*l->p && *l->p != '\'') {
                    if (*l->p == '\\' && l->p[1]) {
                        l->p++;
                        l->line += *l->p == '\n';
                        if (IN (*l->p, "eE")) { byte (&b, 27); l->p++; }
                        else if (IN (*l->p, "uU")) { byte (&b, '\\'); byte (&b, *l->p++); }
                        else escape_char (&b, &l->p, 0);
                    } else {
                        l->line += *l->p == '\n';
                        byte (&b, *l->p++);
                    }
                }
                if (*l->p) l->p++;
                continue;
            } else if (c == '$' && !quote && *l->p == '"') {
                fprintf (stderr, "%s:%d: warning: the syntax $\"...\" is deprecated due to security reasons; use eval_gettext instead\n", file, l->line);
                localize = 1;
                continue;
            } else if (c == '$' && (ident (*l->p) || IN (*l->p, "{#@*?!-$"))) dynamic = 1;
        }
        if (c == '\n') l->line++;
        byte (&b, c);
    }
    if (!dynamic) a.s = STR (b);
    if (localize && !opt.all) record (a, NULL, NULL, NULL);
    return a;
}

static void
shell_source (Lexer *l, int stop, int depth)
{
    if (depth > 128) fail ("xgettext: too many nested command substitutions");
    const char *name = NULL;
    Args args = {0};
    Strings notes = {0};
    int command = 1, escapes = 0;
    while (1) {
        int c = (unsigned char)*l->p;
        if (c == '\\' && l->p[1] == '\n') { l->p += 2; l->line++; continue; }
        if (c == '#') {
            char *start = ++l->p;
            l->p += strcspn (start, "\n");
            comment (l, part (start, l->p - start));
            continue;
        }
        if (!c || stop == c || IN (c, ";&|()<>\n")) {
            call (name, args);
            name = NULL; command = 1; escapes = 0; args.n = 0;
            notes = (Strings){0};
            if (c) l->p++;
            if (!c || stop == c) return;
            l->line += c == '\n';
            continue;
        }
        if (isspace (c)) { l->p++; continue; }
        char *start = l->p;
        Arg a = shell_word (l, stop, depth, &notes);
        if (opt.all) {
            if (name && !strncmp (name, "eval_", 5) &&
                (args.n || (!EQ (name, "eval_pgettext") && !EQ (name, "eval_npgettext"))))
                a.flag = argflag (name, args.n+1, NULL);
            record (a, NULL, NULL, NULL);
        }
        l->last_code = l->line;
        if (command) {
            if (memchr (start, '=', l->p-start)) continue;
            name = a.s;
            notes = a.comments;
            command = 0;
        } else if (name) {
            if (!args.n && a.s && EQ (a.s, "-e")) { escapes = 1; continue; }
            if (escapes && a.s) {
                Buf b = {0};
                char *p = (char *)a.s;
                while (*p) {
                    if (*p == '\\' && p[1] == 'c') p += 2;
                    else if (*p == '\\' && IN (p[1], "abfnrtv\\01234567")) {
                        p++;
                        escape_char (&b, &p, 0);
                    }
                    else byte (&b, *p++);
                }
                a.s = STR (b);
            }
            a.flag = argflag (name, args.n+1, NULL);
            a.comments = notes;
            PUSH (args, a);
        }
    }
}

/* A PO entry has its own comments and references. Only generated
   entries use the source file itself as a reference. */
static int po_charset;

static void
finish_entry (Message *entry, int exclude)
{
    if (!entry->id) return;
    if (!*entry->id && !entry->ctx && entry->translations.n && !exclude) {
        const char *charset = strstr (entry->translations.v[0], "charset=");
        if (!charset) {
            int n = fprintf (stderr, "%s: warning: ", file);
            fprintf (stderr, "Charset missing in header.\n%*sMessage conversion to user's charset will not work.\n", n, "");
        } else {
            po_charset = 1;
            if (!strncasecmp (charset+8, "UTF-8", 5)) unicode_catalog = 1;
        }
    }
    if (!entry->translations.n) {
        fprintf (stderr, "%s:%d: missing 'msgstr%s' section\n", file, entry->line, entry->plural ? "[]" : "");
        errors++;
    } else if (*entry->id || entry->ctx || opt.omit) {
        Message *m = lookup (entry->ctx, entry->id);
        if (exclude) m->excluded = 1;
        else if (!m->excluded && m->origin) {
            fprintf (stderr, "%s:%d: duplicate message definition...\n%s:%d: ...this is the location of the first definition\n",
                     file, entry->line, m->origin, m->po_input ? m->po_line : m->line);
            errors++;
        } else if (!m->excluded) {
            entry->next = m->next;
            *m = *entry;
            m->po_input = 1;
            m->po_charset = po_charset;
            m->line = m->po_line;
            m->origin = file;
            PUSH (catalog, m);
            if (extended (m->id) || extended (m->translations.v[0])) {
                if (!po_charset && !opt.omit)
                    fail ("xgettext: %s: input file doesn't contain a header entry with a charset specification", file);
                unicode_catalog = 1;
            }
            check_string (m->id, m->line);
        }
    }
    *entry = (Message){0};
}

static void
po_comment (Message *m, char *s)
{
    if (*s == '.') PUSH (m->comments, trim (s+1));
    else if (*s == '|') PUSH (m->previous, trim (s+1));
    else if (*s == ':' || *s == ',') {
        int flag = *s++ == ',';
        char *item;
        while ((item = strsep (&s, flag ? ", " : " \t"))) {
            if (!*item) continue;
            if (flag) unique (&m->flags, item);
            else {
                char *p = strrchr (item, ':');
                int line = -1;
                if (p && isdigit ((unsigned char)p[1])) { *p++ = 0; line = strtol (p, NULL, 10); }
                reference (m, item, line);
            }
        }
    } else PUSH (m->notes, trim (s));
}

static void
parse_po (char *data, int exclude)
{
    po_charset = 0;
    Message entry = {0};
    const char **field = NULL;
    Buf value = {0};
    char *line;
    int number = 0;
    while ((line = strsep (&data, "\n"))) {
        number++;
        char *s = trim (line);
        if (!*s || *s == '#') {
            finish_entry (&entry, exclude);
            field = NULL;
            if (*s == '#' && s[1] != '~') po_comment (&entry, s+1);
            continue;
        }
        if (*s != '"') {
            size_t n = strcspn (s, " \t[\"");
            char *key = part (s, n);
            s += n;
            value = (Buf){0};
            if (EQ (key, "msgctxt") || EQ (key, "msgid")) {
                finish_entry (&entry, exclude);
                field = EQ (key, "msgctxt") ? &entry.ctx : &entry.id;
                entry.line = number;
            } else if (EQ (key, "msgid_plural")) field = &entry.plural;
            else if (EQ (key, "msgstr") && entry.id) {
                if (*s == '[' && strchr (s, ']')) {
                    long index = strtol (s+1, NULL, 10);
                    if (!entry.plural || index != entry.translations.n) {
                        fprintf (stderr, "%s:%d: %s\n", file, number, entry.plural && !entry.translations.n
                                 ? "first plural form has nonzero index" : "plural form has wrong index");
                        errors++;
                    }
                    if (!entry.plural) {
                        fprintf (stderr, "%s:%d: missing 'msgid_plural' section\n", file, entry.line);
                        errors++;
                    }
                    s = strchr (s, ']') + 1;
                } else if (entry.plural) {
                    fprintf (stderr, "%s:%d:%d: syntax error\n", file, number, (int)(strchr (s, '"') ? strchr (s, '"')-line+3 : s-line+1));
                    errors++;
                }
                if (!entry.translations.n) entry.po_line = number;
                PUSH (entry.translations, "");
                field = &entry.translations.v[entry.translations.n-1];
            } else if (EQ (key, "domain")) continue;
            else {
                if (n && !EQ (key, "msgstr")) {
                    fprintf (stderr, "%s:%d: keyword \"%s\" unknown\n", file, number, key);
                    errors++;
                }
                fprintf (stderr, "%s:%d:%d: syntax error\n", file, number, *s ? (int)(s-line+1) : 1);
                while (*s) {
                    s += strspn (s, " \t");
                    if (!ident (*s)) break;
                    char *start = s;
                    while (ident (*s)) s++;
                    fprintf (stderr, "%s:%d: keyword \"%.*s\" unknown\n", file, number, (int)(s-start), start);
                    errors++;
                }
                errors++;
                field = NULL;
                continue;
            }
        }
        s = trim (s);
        if (!field || *s != '"') {
            if (field && *s) {
                fprintf (stderr, "%s:%d: keyword \"%s\" unknown\n", file, number, s);
                errors++;
            }
            fprintf (stderr, "%s:%d:1: syntax error\n", file, number);
            errors++;
            field = NULL;
            continue;
        }
        while (*s == '"') {
            s++;
            while (*s && *s != '"') {
                if (*s == '\\') { s++; escape_char (&value, &s, 0); }
                else byte (&value, *s++);
            }
            if (!*s) {
                fprintf (stderr, "%s:%d: end-of-line within string\n", file, number+1);
                errors++;
                break;
            }
            s = trim (s+1);
        }
        *field = STR (value);
    }
    finish_entry (&entry, exclude);
    fatal_errors ();
}

static int
ref_compare (const void *a, const void *b)
{
    const Ref *x = a, *y = b;
    int r = strcmp (x->name, y->name);
    return r ? r : (x->line > y->line) - (x->line < y->line);
}

static int
message_compare (const void *a, const void *b)
{
    Message *x = *(Message *const *)a, *y = *(Message *const *)b;
    if (opt.byfile) {
        if (!x->refs.n != !y->refs.n) return x->refs.n ? 1 : -1;
        if (x->refs.n) {
            int r = ref_compare (x->refs.v, y->refs.v);
            if (r) return r;
        }
    }
    int r = strcmp (x->id, y->id);
    return r ? r : strcmp (x->ctx ? x->ctx : "", y->ctx ? y->ctx : "");
}

static int
has_flag (Message *m, const char *s)
{
    for (int i = 0; i < m->flags.n; i++) if (EQ (m->flags.v[i], s)) return 1;
    return 0;
}

static const char *
translation (Message *m, int i)
{
    if (i < m->translations.n) return m->translations.v[i];
    if (m->po_input || (!opt.prefix && !opt.suffix)) return "";
    return fmt ("%s%s%s", opt.prefix ? opt.prefix : "", i ? m->plural : m->id, opt.suffix ? opt.suffix : "");
}

static void
print_comments (Strings a, const char *mark)
{
    for (int i = 0; i < a.n; i++)
        fprintf (out, "%s%s%s\n", mark, *a.v[i] ? " " : "", a.v[i]);
}

/* Retain input spelling for lookup and diagnostics. Strip leading ./
   only when serializing a location, after duplicate removal. */
static const char *
display_name (const char *name)
{
    while (!strncmp (name, "./", 2)) name += 2;
    return name;
}

static void
metadata (Message *m)
{
    print_comments (m->notes, "#");
    print_comments (m->comments, "#.");
    int col = 0;
    for (int i = 0; opt.location && i < m->refs.n; i++) {
        Ref r = m->refs.v[i];
        r.name = display_name (r.name);
        if (opt.strict && opt.layout == CATALOG) {
            fprintf (out, "# File: %s, line: %d\n", r.name, r.line);
            continue;
        }
        const char *s = r.name;
        if (strpbrk (s, " \t")) s = fmt ("\342\201\250%s\342\201\251", s);
        if (r.line >= 0) s = fmt ("%s:%d", s, r.line);
        int len = strlen (s);
        if (col && !opt.nowrap && col + 1 + len > opt.width) { fputc ('\n', out); col = 0; }
        if (!col) { fputs ("#:", out); col = 2; }
        fprintf (out, " %s", s);
        col += len+1;
    }
    if (col) fputc ('\n', out);
    for (int i = 0; i < m->flags.n; i++) fprintf (out, "%s, %s", i ? "" : "#", m->flags.v[i]);
    if (m->flags.n) fputc ('\n', out);
    if (!opt.indent) print_comments (m->previous, "#|");
    else for (int i = 0; i < m->previous.n; i++) {
        const char *s = m->previous.v[i], *p = strchr (s, '"');
        if (p && p > s) fprintf (out, "#| %-13.*s%s\n", (int)(p-s), s, p);
        else fprintf (out, "#| %s\n", s);
    }
}

static void
escaped (Buf *b, unsigned char c)
{
    const char *p = "\a\b\f\n\r\t\v\\\"", *k = strchr (p, c);
    if (k && !(opt.layout == TABLE && IN (c, "\a\b\v"))) {
        byte (b, '\\');
        byte (b, "abfnrtv\\\""[k-p]);
    } else if (opt.layout == CATALOG && opt.escape && (c < 32 || c >= 127)) {
        byte (b, '\\');
        byte (b, '0' + (c >> 6));
        byte (b, '0' + ((c >> 3) & 7));
        byte (b, '0' + (c & 7));
    } else byte (b, c);
}

/* Split on real newlines before escaping. Spaces belong to the end of
   the preceding line and a single unbreakable word can exceed width. */
static int
break_after (const char *p)
{
    return p[1] && p[1] != ' ' && (*p == ' ' || (*p == '-' && !isdigit ((unsigned char)p[1])));
}

static int
can_break (const char *s)
{
    for (; *s; s++) if (break_after (s)) return 1;
    return 0;
}

static void
po_field (Message *m, const char *key, const char *value)
{
    int prefix = strlen (key) + 1;
    if (opt.indent) prefix = m->previous.n ? 16 : (prefix + 7) & ~7;
    int indent = opt.indent ? prefix : 0;
    int width = opt.nowrap || has_flag (m, "no-wrap") ? INT_MAX : opt.width;
    int first = 1;
    const char *s = value;
    do {
        Buf line = {0};
        int invalid = opt.omit && !opt.escape && !m->po_charset;
        if (invalid) {
            /* Debian reports unrepresentable bytes in both the width
               calculation and the subsequent escaping pass. */
            for (const unsigned char *p = (const unsigned char *)s; *p && *p != '\n'; p++)
                if (*p >= 128) {
                    fflush (out);
                    fprintf (stderr, "%s:%d: invalid multibyte sequence\n", m->origin, m->line);
                }
        }
        while (*s) {
            unsigned char c = *s++;
            const char *control = "\a\b\f\r\v";
            if (IN (c, control)) {
                fflush (out);
                fprintf (stderr, "%s:%d: warning: internationalized messages should not contain the '\\%c' escape sequence\n",
                         m->origin, m->line, "abfrv"[strchr (control, c) - control]);
            }
            if (c >= 128 && invalid) {
                fprintf (stderr, "%s:%d: invalid multibyte sequence\n", m->origin, m->line);
                continue;
            }
            escaped (&line, c);
            if (c == '\n') break;
        }
        char *p = STR (line);
        if (first) {
            fprintf (out, "%-*s", prefix, key);
            if (!indent && (*s || (prefix + line.n + 2 > width && can_break (p)))) {
                fputs ("\"\"\n", out);
                first = 0;
            }
        }
        int remaining = line.n;
        do {
            int len = remaining, room = width - 2 - (first ? prefix : indent);
            if (remaining > room) {
                int cut = 0;
                for (int i = 0; i < remaining; i++) {
                    if (i >= room && cut) break;
                    if (break_after (p+i)) cut = i+1;
                }
                if (cut) len = cut;
            }
            if (!first && indent) fprintf (out, "%*s", indent, "");
            fprintf (out, "\"%.*s\"\n", len, p);
            first = 0;
            p += len;
            remaining -= len;
        } while (remaining);
    } while (*s);
}

static void
property (const char *s, int key)
{
    const unsigned char *p = (const unsigned char *)s;
    int leading = 1;
    while (*p) {
        unsigned c = *p++;
        if (c >= 128) {
            int n = c < 224 ? 1 : c < 240 ? 2 : 3;
            c &= 127 >> (n+1);
            while (n-- && (*p & 192) == 128) c = (c << 6) + (*p++ & 63);
        }
        if (c == '\n') fputs ("\\n", out);
        else if (c == '\t') fputs ("\\t", out);
        else if (c == '\r') fputs ("\\r", out);
        else if (c == '\f') fputs ("\\f", out);
        else if (c < 32 || c > 126) {
            if (c > 65535) {
                c -= 65536;
                fprintf (out, "\\u%04x", 0xd800 + (c >> 10));
                c = 0xdc00 + (c & 1023);
            }
            fprintf (out, "\\u%04x", c);
        } else {
            if (IN (c, ":=#!\\") || (c == ' ' && (key || leading))) fputc ('\\', out);
            fputc (c, out);
        }
        leading = 0;
    }
}

static void
quoted (const char *s)
{
    Buf b = {0};
    while (*s) escaped (&b, *s++);
    fprintf (out, "\"%s\"", STR (b));
}

static void
table_entry (Message *m, const char *tr, int fuzzy)
{
    if (m->notes.n) {
        fputs ("/* ", out);
        for (int i = 0; i < m->notes.n; i++) {
            if (i) fputc ('\n', out);
            fputs (m->notes.v[i], out);
        }
        fputs (" */\n", out);
    }
    for (int i = 0; i < m->comments.n; i++) fprintf (out, "/* Comment: %s */\n", m->comments.v[i]);
    for (int i = 0; opt.location && i < m->refs.n; i++)
        fprintf (out, "/* File: %s:%d */\n", display_name (m->refs.v[i].name), m->refs.v[i].line);
    if (fuzzy || !*tr) fputs ("/* Flag: untranslated */\n", out);
    for (int i = 0; i < m->flags.n; i++)
        if (!EQ (m->flags.v[i], "fuzzy")) fprintf (out, "/* Flag: %s */\n", m->flags.v[i]);
    quoted (m->id);
    fputs (" = ", out);
    quoted (*tr && !fuzzy ? tr : m->id);
    if (*tr && fuzzy) { fputs (" /* = ", out); quoted (tr); fputs (" */", out); }
    fputs (";\n", out);
}

static void
plain_entry (Message *m)
{
    const char *tr = translation (m, 0);
    int fuzzy = has_flag (m, "fuzzy");
    if (opt.layout == TABLE) { table_entry (m, tr, fuzzy); return; }
    metadata (m);
    if (opt.layout == PROP) {
        if (fuzzy || !*tr) fputc ('!', out);
        property (m->id, 1);
        fputc ('=', out);
        property (tr, 0);
        fputc ('\n', out);
        return;
    }
    if (opt.omit && extended (m->id) && !m->po_charset) {
        fflush (out);
        int n = fprintf (stderr, "%s:%d: warning: ", m->origin, m->line);
        fprintf (stderr, "The following msgid contains non-ASCII characters.\n"
                 "%*sThis will cause problems to translators who use a character encoding\n"
                 "%*sdifferent from yours. Consider using a pure ASCII msgid instead.\n%*s",
                 n, "", n, "", n, "");
        for (const char *p = m->id; *p; p++) {
            fputc (*p, stderr);
            if (*p == '\n') fprintf (stderr, "%*s", n, "");
        }
        fputc ('\n', stderr);
    }
    if (m->ctx) po_field (m, "msgctxt", m->ctx);
    po_field (m, "msgid", m->id);
    if (!m->plural) po_field (m, "msgstr", tr);
    else {
        po_field (m, "msgid_plural", m->plural);
        int n = m->po_input ? m->translations.n : 2;
        for (int i = 0; i < n; i++)
            po_field (m, fmt ("msgstr[%d]", i), i ? translation (m, i) : tr);
    }
}


/* Style already wrapped lines, so neither HTML markup nor terminal
   attributes take space away from the text. Buffer one entry at a time. */
static int ansi;
static const char *css;

static void
styled_text (const char *s, size_t length)
{
    if (!opt.html) { fwrite (s, 1, length, out); return; }
    while (length--) {
        switch (*s) {
        case '<': fputs ("&lt;", out); break;
        case '>': fputs ("&gt;", out); break;
        case '&': fputs ("&amp;", out); break;
        case '"': fputs ("&quot;", out); break;
        case ' ': fputs ("&nbsp;", out); break;
        default: fputc (*s, out);
        }
        s++;
    }
}

static void
span (const char *name)
{
    if (opt.html) fprintf (out, "<span class=\"%s\">", name);
}

static void
end_span (void)
{
    if (opt.html) fputs ("</span>", out);
}

static void
styled_comment (char *s)
{
    const char *type = s[1] == '.' ? "extracted-comment" : s[1] == ':' ? "reference-comment"
        : s[1] == ',' ? "flag-comment" : "translator-comment";
    span ("comment");
    span (type);
    if ((s[1] == ':' || s[1] == ',') && s[2] == ' ') {
        int flag = s[1] == ',';
        styled_text (s, 3);
        char *p = s+3, *token;
        while ((token = strsep (&p, flag ? "," : " "))) {
            span (flag ? "flag" : "reference");
            int underline = ansi && !css && flag && strstr (token, "format");
            if (underline) fputs ("\033[4m", out);
            styled_text (token, strlen (token));
            if (underline) fputs ("\033[24m", out);
            end_span ();
            if (p) {
                if (flag) { fputc (',', out); if (*p == ' ') p++; }
                styled_text (" ", 1);
            }
        }
    } else {
        if (ansi && !css) fputs (s[1] == '.' ? "\033[32m\033[1m" : "\033[32m", out);
        styled_text (s, strlen (s));
        if (ansi && !css) fputs (s[1] == '.' ? "\033[39;49m\033(B\033[m" : "\033[39;49m", out);
    }
    end_span ();
    end_span ();
}

/* Read simple named foreground colors for terminal keywords. */
static int
keyword_color (void)
{
    static const char *const colors[] = {
        "black", "red", "green", "yellow", "blue", "magenta", "cyan", "white"
    };
    const char *rule = css ? strstr (css, ".keyword") : NULL;
    if (!rule) return 0;
    const char *end = strchr (rule, '}'), *p = strstr (rule, "color");
    if (!end || !p || p >= end || !(p = strchr (p, ':')) || p >= end) return 0;
    p += 1 + strspn (p+1, " \t\n");
    for (int i = 0; i < 8; i++)
        if (!strncasecmp (p, colors[i], strlen (colors[i]))) return 30+i;
    return 0;
}

static void
styled_field (char *s, int *translation_line, int format)
{
    char *quote = strchr (s, '"');
    if (!quote || !quote[1]) { styled_text (s, strlen (s)); return; }
    size_t key = strcspn (s, " \"");
    if (key) *translation_line = !strncmp (s, "msgstr", 6);
    span (*translation_line ? "msgstr" : "msgid");
    if (key) {
        span ("keyword");
        int color = ansi ? keyword_color () : 0;
        if (color) fprintf (out, "\033[%dm", color);
        styled_text (s, key);
        if (color) fputs ("\033[39;49m", out);
        end_span ();
    }
    styled_text (s+key, quote-s-key);
    span ("string");
    styled_text ("\"", 1);
    char *p = quote+1;
    p[strlen (p)-1] = 0;
    if (*p) {
        span ("text");
        const char *color = *translation_line ? "\033[34m" : "\033[35m";
        if (ansi && !css) fputs (color, out);
        int bold = 0;
        while (*p) {
            size_t n = 0;
            if (format && *p == '%') {
                n = strspn (p+1, "0123456789$# .+-*lhjzt") + 1;
                if (p[n]) n++;
            }
            if (n || (*p == '\\' && p[1])) {
                span (n ? "format-directive" : "escape-sequence");
                if (n && ansi && !css) { fputs ("\033[1m", out); bold = 1; }
                if (!n) n = 2;
                styled_text (p, n);
                p += n;
                if (bold && *p) { fputs ("\033(B\033[m", out); fputs (color, out); bold = 0; }
                end_span ();
            } else styled_text (p++, 1);
        }
        if (ansi && !css) fputs ("\033[39;49m", out);
        if (bold) fputs ("\033(B\033[m", out);
        end_span ();
    }
    styled_text ("\"", 1);
    end_span ();
    end_span ();
}

static void
write_entry (Message *m)
{
    if ((!opt.html && !ansi) || opt.layout) { plain_entry (m); return; }
    FILE *dest = out;
    char *buffer = NULL;
    size_t size;
    out = open_memstream (&buffer, &size);
    if (!out) fail ("xgettext: memory exhausted");
    plain_entry (m);
    if (ferror (out) || fclose (out)) fail ("xgettext: error writing output");
    out = dest;
    int translated = m->translations.n ? *m->translations.v[0] != 0 : opt.prefix || opt.suffix;
    const char *state = has_flag (m, "fuzzy") ? "fuzzy" : translated ? "translated" : "untranslated";
    char *p = buffer, *line;
    int tr = 0, format = 0;
    for (int i = 0; i < m->flags.n; i++)
        if (strstr (m->flags.v[i], "-format") && strncmp (m->flags.v[i], "no-", 3)) format = 1;
    while (p && *p && (line = strsep (&p, "\n"))) {
        span (state);
        if (*line == '#') styled_comment (line);
        else styled_field (line, &tr, format);
        end_span ();
        fputs (opt.html ? "<br/>" : "\n", out);
    }
    free (buffer);
}

static void
start_style (void)
{
    const char *term = getenv ("TERM");
    ansi = opt.color && !opt.html && term && *term && !EQ (term, "dumb")
           && (opt.color == 1 || isatty (fileno (out)));
    if (opt.html) {
        fputs ("<?xml version=\"1.0\"?>\n<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 4.01//EN\" "
               "\"http://www.w3.org/TR/html4/strict.dtd\">\n<html>\n<head>\n<style type=\"text/css\">\n<!--\n", out);
        css = opt.style ? readfile (opt.style, 0)
            : ".comment { color: green; }\n.msgid .text { color: purple; }\n.msgstr .text { color: blue; }\n"
              ".format-directive, .extracted-comment { font-weight: bold; }\n";
        fputs (css, out);
        fputs ("-->\n</style>\n</head>\n<body>\n", out);
    } else if (opt.style && (ansi || opt.color == 1)) {
        if (access (opt.style, R_OK)) {
            fprintf (stderr, "warning: Could not open file %s\n", opt.style);
            ansi = 0;
        }
        else if (ansi) css = readfile (opt.style, 0);
    }
}

static void
header (int plurals)
{
    Message m = {.id = "", .origin = "header"};
    m.refs = lookup (NULL, "")->refs;
    PUSH (m.notes, "SOME DESCRIPTIVE TITLE.");
    if (opt.foreign) PUSH (m.notes, "This file is put in the public domain.");
    else {
        PUSH (m.notes, fmt ("Copyright (C) YEAR %s", opt.holder));
        PUSH (m.notes, fmt ("This file is distributed under the same license as the %s package.", opt.package ? opt.package : "PACKAGE"));
    }
    PUSH (m.notes, "FIRST AUTHOR <EMAIL@ADDRESS>, YEAR.");
    PUSH (m.notes, "");
    PUSH (m.flags, "fuzzy");
    time_t now = time (NULL);
    char date[64] = "";
    struct tm tm;
    if (localtime_r (&now, &tm)) strftime (date, sizeof date, "%Y-%m-%d %H:%M%z", &tm);
    const char *project = !opt.package ? "PACKAGE VERSION" : !opt.version ? opt.package : fmt ("%s %s", opt.package, opt.version);
    char *body = fmt ("Project-Id-Version: %s\nReport-Msgid-Bugs-To: %s\nPOT-Creation-Date: %s\n"
                      "PO-Revision-Date: YEAR-MO-DA HO:MI+ZONE\nLast-Translator: FULL NAME <EMAIL@ADDRESS>\n"
                      "Language-Team: LANGUAGE <LL@li.org>\nLanguage: \nMIME-Version: 1.0\n"
                      "Content-Type: text/plain; charset=%s\nContent-Transfer-Encoding: 8bit\n%s",
                      project, opt.bugs, date, unicode_catalog || opt.layout ? "UTF-8" : "CHARSET",
                      plurals ? "Plural-Forms: nplurals=INTEGER; plural=EXPRESSION;\n" : "");
    PUSH (m.translations, body);
    write_entry (&m);
}

static int
language (const char *name)
{
    static const struct { const char *name, *extensions; int type; } languages[] = {
        {"C", "c h y l", C_SRC}, {"C++", "C cc cxx cpp c++ hpp hxx hh H", CPP},
        {"Python", "py pyw", PY}, {"Shell", "sh bash bsh ksh zsh", SH},
        {"PO", "po pot", PO}, {"JavaScript", "js mjs", JS}, {"Java", "java", JAVA},
        {"PHP", "php php3 php4 phtml", PHP}, {"Perl", "pl pm", PERL},
        {"Lua", "lua", LUA}, {"Ruby", "rb", RUBY}, {"awk", "awk", AWK},
        {"Desktop", "desktop directory", DESKTOP}, {"JavaProperties", "properties", PROPERTIES},
        {"ObjectiveC", "m", OBJC}, {"C#", "cs", CSHARP}, {"Vala", "vala", VALA},
        {"GCC-source", "", C_SRC}, {"Lisp", "lisp lsp", C_SRC}, {"EmacsLisp", "el", C_SRC},
        {"librep", "jl", C_SRC}, {"Scheme", "scm", C_SRC}, {"Guile", "", C_SRC},
        {"Smalltalk", "st", C_SRC}, {"YCP", "ycp", C_SRC}, {"Tcl", "tcl", C_SRC},
        {"NXStringTable", "strings", C_SRC}, {"RST", "rst", C_SRC}, {"RSJ", "rsj", C_SRC},
        {"Glade", "glade ui", GLADE}
    };
    const char *ext = strrchr (name, '.');
    if (ext && EQ (ext, ".in")) ext = strrchr (part (name, ext-name), '.');
    ext = ext && !strchr (ext, '/') ? ext+1 : "";
    for (size_t i = 0; i < sizeof languages / sizeof *languages; i++) {
        if (opt.language) {
            if (!strcasecmp (languages[i].name, opt.language)) return languages[i].type;
            continue;
        }
        const char *s = languages[i].extensions;
        while (*s) {
            size_t n = strcspn (s, " ");
            if (strlen (ext) == n && !strncmp (s, ext, n)) return languages[i].type;
            s += n;
            if (*s) s++;
        }
    }
    if (opt.language) fail ("xgettext: language '%s' unknown", opt.language);
    fprintf (stderr, "xgettext: warning: file '%s' extension '%s' is unknown; will try C\n", name, ext);
    return C_SRC;
}

static void
key_values (char *data)
{
    char *line;
    int number = 0;
    Lexer l = {0};
    while ((line = strsep (&data, "\n"))) {
        l.line = ++number;
        line = trim (line);
        if (lang == DESKTOP && *line == '#') {
            comment (&l, line+1);
            continue;
        }
        if (!*line || IN (*line, "#![")) continue;
        char *p = strpbrk (line, lang == DESKTOP ? "=" : "=:");
        if (!p) continue;
        *p++ = 0;
        if (lang == DESKTOP) {
            Arg a = {.s = trim (p), .line = number, .comments = take_comments (&l)};
            call (trim (line), (Args){&a, 1, 1});
        } else {
            Message m = {.id = trim (line), .line = number, .po_line = number};
            PUSH (m.translations, trim (p));
            finish_entry (&m, 0);
        }
    }
}


/* Handle text-only elements and simple ITS selectors without resolving
   external entities or following references outside the input. */
static char *
xml_text (const char *s, size_t length)
{
    Buf b = {0};
    const char *end = s + length;
    while (s < end) {
        if (*s == '&') {
            static const char *const names[] = {"amp;", "lt;", "gt;", "quot;", "apos;"};
            int i;
            for (i = 0; i < 5; i++) {
                size_t n = strlen (names[i]);
                if ((size_t)(end-s) > n && !strncmp (s+1, names[i], n)) {
                    byte (&b, "&<>\"'"[i]);
                    s += n+1;
                    break;
                }
            }
            if (i < 5) continue;
            if (s+2 < end && s[1] == '#') {
                char *tail;
                int hex = s[2] == 'x';
                unsigned long cp = strtoul (s+2+hex, &tail, hex ? 16 : 10);
                if (tail < end && *tail == ';' && cp && cp <= 0x10ffff) {
                    utf8 (&b, cp);
                    s = tail+1;
                    continue;
                }
            }
        }
        byte (&b, *s++);
    }
    return STR (b);
}

static const char *
attribute (const char *tag, const char *key)
{
    size_t n = strlen (key);
    const char *p = tag;
    while ((p = strstr (p, key))) {
        int boundary = p == tag || isspace ((unsigned char)p[-1]);
        p += n;
        if (!boundary) continue;
        p += strspn (p, " \t\n");
        if (*p != '=') continue;
        p++;
        p += strspn (p, " \t\n");
        if (IN (*p, "\"'")) {
            const char *end = strchr (p+1, *p);
            if (end) return xml_text (p+1, end-p-1);
        }
    }
    return NULL;
}

static Strings xml_selectors;

static void
its_rules (void)
{
    char *p = readfile (opt.its, 0);
    while ((p = strstr (p, "translateRule"))) {
        char *end = strchr (p, '>');
        if (!end) break;
        *end = 0;
        const char *mode = attribute (p, "translate"), *path = attribute (p, "selector");
        if (mode && EQ (mode, "yes") && path) {
            const char *last = strrchr (path, '/');
            unique (&xml_selectors, last ? last+1 : path);
        }
        p = end+1;
    }
}

static void
xml_entries (char *data)
{
    const char *stack[128];
    int depth = 0, line = 1;
    if (!opt.its)
        fputs ("xgettext: warning: a fallback ITS rule file '/usr/share/gettext-0.23.1/its/gtkbuilder.its' is used; it may not be in sync with the upstream\n", stderr);
    while (*data) {
        if (*data != '<') { line += *data++ == '\n'; continue; }
        char *end;
        if (!strncmp (data, "<!--", 4)) {
            end = strstr (data+4, "-->");
            if (!end) break;
            end += 2;
        } else end = strchr (data, '>');
        if (!end) break;
        char *tag = part (data+1, end-data-1);
        int start = line;
        while (data <= end) line += *data++ == '\n';
        if (*tag == '/') { if (depth) depth--; continue; }
        if (!*tag || IN (*tag, "!?") || end[-1] == '/') continue;
        if (depth == 128) fail ("xgettext: XML nesting too deep");
        char *name = part (tag, strcspn (tag, " \t\r\n"));
        stack[depth++] = name;
        const char *mode = attribute (tag, "translatable");
        int selected = !opt.its && mode && EQ (mode, "yes");
        for (int i = 0; i < xml_selectors.n; i++)
            if (EQ (name, xml_selectors.v[i])) selected = 1;
        if (!selected) continue;
        char *close = strchr (data, '<');
        if (!close || close == data || close[1] != '/') continue;
        Arg a = {.line = start, .s = xml_text (data, close-data)};
        const char *note = attribute (tag, "comments");
        if (note) PUSH (a.comments, note);
        if (opt.itstool) {
            PUSH (a.comments, fmt ("(itstool) path: %s%s%s", depth > 1 ? stack[depth-2] : "", depth > 1 ? "/" : "", name));
            if (!opt.its) a.flag = "no-wrap";
        }
        record (a, attribute (tag, "context"), NULL, NULL);
    }
}

static void
input (const char *name)
{
    lang = opt.its ? GLADE : language (name);
    char *data = readfile (name, 1);
    file = EQ (name, "-") ? "standard input" : name;
    encoding = lang == PY ? python_encoding (data) : opt.encoding;
    if (lang == GLADE) { encoding = UTF8; xml_entries (data); return; }
    if (lang == PO) { parse_po (data, 0); return; }
    if ((encoding == LATIN1 || encoding == CP1252) && extended (data)) {
        static const unsigned short cp1252[] = {
            0x20ac, 0xfffd, 0x201a, 0x0192, 0x201e, 0x2026, 0x2020, 0x2021,
            0x02c6, 0x2030, 0x0160, 0x2039, 0x0152, 0xfffd, 0x017d, 0xfffd,
            0xfffd, 0x2018, 0x2019, 0x201c, 0x201d, 0x2022, 0x2013, 0x2014,
            0x02dc, 0x2122, 0x0161, 0x203a, 0x0153, 0xfffd, 0x017e, 0x0178
        };
        Buf b = {0};
        while (*data) {
            unsigned c = (unsigned char)*data++;
            utf8 (&b, encoding == CP1252 && c >= 128 && c < 160 ? cp1252[c-128] : c);
        }
        data = STR (b);
    }
    if (opt.tri && (lang == C_SRC || lang == CPP)) {
        const char *keys = "=/'()!<>-";
        char *w = data;
        for (char *p = data; *p; p++) {
            if (p[0] == '?' && p[1] == '?' && IN (p[2], keys)) {
                *w++ = "#\\^[]|{}~"[strchr (keys, p[2]) - keys];
                p += 2;
            } else *w++ = *p;
        }
        *w = 0;
    }
    default_keys ();
    Lexer l = {.p = data, .line = 1};
    if (lang == PHP) {
        while ((l.p = strstr (data, "<?"))) {
            while (data < l.p) l.line += *data++ == '\n';
            char *end = strstr (data+2, "?>");
            if (end) *end = 0;
            source (&l, NULL, NULL, 0);
            if (!end) break;
            data = end+2;
        }
    } else if (lang == SH) shell_source (&l, 0, 0);
    else if (lang == DESKTOP || lang == PROPERTIES) key_values (data);
    else source (&l, NULL, NULL, 0);
}

static void
help (void)
{
    puts ("Usage: xgettext [OPTION] [INPUTFILE]...\n"
          "Collect messages for translation. Use - for standard input or output.\n"
          "  -f, --files-from=FILE        read source names, one per line\n"
          "  -D, --directory=DIR          search DIR for inputs\n"
          "  -L, --language=NAME          select a scanner (C, C++, Python, Shell, PO)\n"
          "  -C, --c++                   scan C++\n"
          "      --from-code=NAME        set source character encoding\n"
          "  -k, --keyword[=SPEC]        add NAME:ARG, or clear built-in names\n"
          "  -a, --extract-all           include literals outside calls\n"
          "  -c, --add-comments[=TAG]    retain nearby source comments\n"
          "  -j, --join-existing         read the destination catalog first\n"
          "  -x, --exclude-file=PO       skip IDs present in PO\n"
          "  -d, --default-domain=NAME   select NAME.po as destination\n"
          "  -o, --output=FILE           set the destination explicitly\n"
          "  -p, --output-dir=DIR        write under DIR\n"
          "  -m, --msgstr-prefix[=TEXT]  copy each ID with leading TEXT\n"
          "  -M, --msgstr-suffix[=TEXT]  copy each ID with trailing TEXT\n"
          "  -s, --sort-output           order by message\n"
          "  -F, --sort-by-file          order by source position\n"
          "  -n, --add-location[=MODE]   use full, file or never\n"
          "      --no-location           suppress references\n"
          "  -i, --indent                align quoted values\n"
          "  -w, --width=N               wrap at N columns\n"
          "  -e, --no-escape             keep extended characters\n"
          "  -E, --escape                encode extended bytes in octal\n"
          "      --no-wrap --strict --force-po --omit-header\n"
          "      --properties-output --stringtable-output --itstool\n"
          "      --package-name=NAME --package-version=VERSION --foreign-user\n"
          "      --copyright-holder=NAME --msgid-bugs-address=ADDRESS\n"
          "      --color[=WHEN] --style=FILE --check=NAME --sentence-end=TYPE\n"
          "      --flag=NAME:ARG:FLAG --tag=NAME:FORMAT --its=FILE\n"
          "  -T, --trigraphs --qt --kde --boost --debug\n"
          "  -v, --verbose   -h, --help   -V, --version");
}

static void
bad_value (const char *name, const char *value)
{
    fail ("invalid --%s argument: %s\nTry 'xgettext --help' for more information.", name, value);
}

static int
parse_options (void)
{
    bos_getopt g;
    bos_getopt_init (&g, "xgettext", shortopts, options, words);
    int c;
    while ((c = bos_getopt_next (&g)) != -1) {
        const char *s = g.optarg, *arg = s ? s : "";
        switch (c) {
        case 'h': help (); return 0;
        case 'V': puts ("xgettext (GNU gettext-tools) 0.23.1\nbash-os implementation (MIT)"); return 0;
        case 'l': case 'v': case OPT_TAG: break;
        case OPT_ITSTOOL: opt.itstool = 1; break;
        case 'L': opt.language = s; break;
        case 'C': opt.language = "C++"; break;
        case 'f': PUSH (opt.lists, s); break;
        case 'D': PUSH (opt.dirs, s); break;
        case 'd': opt.domain = s; break;
        case 'o': opt.output = s; break;
        case 'p': opt.dir = s; break;
        case 'j': opt.join = 1; break;
        case 'x':
            if (!opt.dirs.n) PUSH (opt.dirs, ".");
            file = s;
            parse_po (readfile (s, 1), 1);
            break;
        case 'c': opt.tag = arg; break;
        case 'a': opt.all = 1; break;
        case 'k': if (*arg) keyword (&custom, s); else opt.defaults = 0; break;
        case 'T': opt.tri = 1; break;
        case 'e': case 'E': opt.escape = c == 'E'; break;
        case 'i': opt.indent = 1; break;
        case 's': opt.sort = 1; break;
        case 'F': opt.byfile = 1; break;
        case 'm': opt.prefix = arg; break;
        case 'M': opt.suffix = arg; break;
        case 'n':
            if (!s || EQ (s, "full") || EQ (s, "yes")) opt.location = 2;
            else if (EQ (s, "file")) opt.location = 1;
            else if (EQ (s, "never") || EQ (s, "no")) opt.location = 0;
            else bad_value ("add-location", s);
            break;
        case 'w': {
            long n = strtol (s, NULL, 10);
            opt.width = n <= 0 || n > INT_MAX ? INT_MAX : n < 20 ? 20 : n;
            break;
        }
        case OPT_FROM_CODE:
            opt.encoding_set = 1;
            opt.encoding = charset (s);
            if (opt.encoding < 0) {
                opt.encoding = ASCII;
                fprintf (stderr, "xgettext: warning: '%s' is not a valid encoding name.  Using ASCII as fallback.\n", s);
            }
            break;
        case OPT_CHECK:
            if (EQ (s, "ellipsis-unicode")) opt.checks |= 1;
            else if (EQ (s, "space-ellipsis")) opt.checks |= 2;
            else if (EQ (s, "quote-unicode")) opt.checks |= 4;
            else if (EQ (s, "bullet-unicode")) opt.checks |= 8;
            else fail ("xgettext: syntax check '%s' unknown", s);
            break;
        case OPT_SENTENCE_END:
            if (!EQ (s, "single-space") && !EQ (s, "double-space")) fail ("xgettext: sentence end type '%s' unknown", s);
            break;
        case OPT_FLAG: add_flag (s); break;
        case OPT_ITS: opt.its = s; break;
        case OPT_QT: case OPT_KDE: case OPT_BOOST:
            if (opt.cppfmt && !EQ (opt.cppfmt, g.longname))
                fail ("xgettext: --%s and --%s are mutually exclusive", opt.cppfmt, g.longname);
            opt.cppfmt = g.longname;
            break;
        case OPT_DEBUG: opt.debug = 1; break;
        case OPT_COLOR:
            opt.html = s && EQ (s, "html");
            opt.color = !s || EQ (s, "always") || EQ (s, "yes") || opt.html;
            if (!opt.color && !EQ (s, "auto") && !EQ (s, "tty") && !EQ (s, "never") && !EQ (s, "no"))
                bad_value ("color", s);
            if (s && (EQ (s, "auto") || EQ (s, "tty"))) opt.color = 2;
            break;
        case OPT_STYLE: opt.style = s; break;
        case OPT_FORCE_PO: opt.force = 1; break;
        case OPT_NO_LOCATION: opt.location = 0; break;
        case OPT_STRICT: opt.strict = 1; break;
        case OPT_PROPERTIES_OUTPUT: opt.layout = PROP; break;
        case OPT_STRINGTABLE_OUTPUT: opt.layout = TABLE; break;
        case OPT_NO_WRAP: opt.nowrap = 1; break;
        case OPT_OMIT_HEADER: opt.omit = 1; break;
        case OPT_COPYRIGHT_HOLDER: opt.holder = s; break;
        case OPT_FOREIGN_USER: opt.foreign = 1; break;
        case OPT_PACKAGE_NAME: opt.package = s; break;
        case OPT_PACKAGE_VERSION: opt.version = s; break;
        case OPT_MSGID_BUGS_ADDRESS: opt.bugs = s; break;
        default: _exit (1);
        }
    }
    if (opt.sort && opt.byfile) fail ("xgettext: --sort-output and --sort-by-file are mutually exclusive");
    if (!opt.defaults && !custom.n)
        fail ("xgettext: xgettext cannot work without keywords to look for\nTry 'xgettext --help' for more information.");
    if (!g.noperands && !opt.lists.n) fail ("xgettext: no input file given\nTry 'xgettext --help' for more information.");
    if (opt.sort) fputs ("xgettext: The option '--sort-output' is deprecated.\n", stderr);
    if (opt.language) language ("");
    if (opt.join && EQ (opt.domain, "-")) fail ("xgettext: --join-existing cannot be used when output is written to stdout");
    if (!opt.output) opt.output = EQ (opt.domain, "-") ? "-" : fmt ("%s.po", opt.domain);
    if (opt.dir && !EQ (opt.output, "-") && opt.output[0] != '/') opt.output = fmt ("%s/%s", opt.dir, opt.output);
    for (int i = 0; i < opt.lists.n; i++) {
        char *data = readfile (opt.lists.v[i], 0), *line;
        while ((line = strsep (&data, "\n"))) {
            line = trim (line);
            if (*line && *line != '#') unique (&opt.inputs, line);
        }
    }
    for (int i = 0; i < g.noperands; i++) unique (&opt.inputs, g.operands[i]);
    bos_getopt_free (&g);
    return 1;
}

static void
extract (int argc, char **argv)
{
    (void)argc;
    (void)argv;
    if (!parse_options ()) return;
    if (opt.its && access (opt.its, R_OK))
        fail ("xgettext: cannot read %s: failed to load external entity \"%s\"\n\nxgettext: warning: ITS rule file '%s' does not exist", opt.its, opt.its, opt.its);
    if (opt.its) its_rules ();
    int standard = EQ (opt.output, "-");
    if (opt.join && !standard) {
        file = opt.output;
        parse_po (readfile (file, 0), 0);
    }
    for (int i = 0; i < opt.inputs.n; i++) input (opt.inputs.v[i]);
    fatal_errors ();
    if (!opt.force && (!catalog.n || (catalog.n == 1 && !catalog.v[0]->ctx && !*catalog.v[0]->id))) return;
    int plurals = 0;
    for (int i = 0; i < catalog.n; i++) {
        Message *m = catalog.v[i];
        if (m->plural) plurals = 1;
        if (opt.byfile && m->refs.n > 1) qsort (m->refs.v, m->refs.n, sizeof (Ref), ref_compare);
        if (m->refs.n && strpbrk (m->refs.v[0].name, " \t")) unicode_catalog = 1;
    }
    if (opt.layout) {
        for (int context = 1; context >= 0; context--)
            for (int i = 0; i < catalog.n; i++) {
                Message *m = catalog.v[i];
                if (context ? m->ctx : m->plural)
                    fail ("%s:%d: message catalog has %s translations, but the output format does not support them.%s",
                          m->origin, m->line, context ? "context dependent" : "plural form",
                          !context && opt.layout == PROP ? " Try generating a Java class using \"msgfmt --java\", instead of a properties file." : "");
            }
        if (opt.omit && unicode_catalog && (!catalog.n || !catalog.v[0]->po_charset))
            fail ("xgettext: input file doesn't contain a header entry with a charset specification");
    }
    if ((opt.sort || opt.byfile) && catalog.n > 1)
        qsort (catalog.v, catalog.n, sizeof (Message *), message_compare);
    out = standard ? stdout : fopen (opt.output, "w");
    if (!out) fail ("xgettext: cannot create output file \"%s\": %s", opt.output, strerror (errno));
    start_style ();
    if (opt.layout == TABLE && unicode_catalog) fputs ("\357\273\277", out);
    if (!opt.omit) header (plurals);
    for (int i = 0; i < catalog.n; i++) {
        if (i || !opt.omit) {
            if (opt.strict && !opt.layout) fputc ('#', out);
            fputs (opt.html ? "<br/>" : "\n", out);
        }
        write_entry (catalog.v[i]);
    }
    if (opt.html) fputs ("</body>\n</html>\n", out);
    if (ferror (out) || (!standard && fclose (out))) fail ("xgettext: error writing output");
}
