/* SPDX-License-Identifier: MIT */
#ifndef BOS_DEMANGLE_H
#define BOS_DEMANGLE_H
#include <ctype.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "runtime.h"

/* Itanium C++ ABI, section 5.1. Each parse owns its substitutions and a
   bounded string arena. Invalid grammar, excessive expansion and allocation
   failure all have the same result: preserve the original token. */
enum cf_style_id { CF_AUTO, CF_GNU, CF_JAVA, CF_GNAT, CF_DLANG, CF_RUST, CF_NONE };
enum cf_marks { CF_CONST = 1, CF_LREF = 2, CF_RREF = 4, CF_BOUND_REF = 8 };
struct cf_options {
    enum cf_style_id style;
    int strip, params, verbose, types, limit;
};
typedef const char *cf_string;
struct cf_block {
    struct cf_block *prev;
    size_t left;
    char bytes[];
};
typedef struct {
    cf_string p, end, sep, rust_base, last_name;
    unsigned steps;
    struct cf_options opt;
    jmp_buf reject;
    struct cf_block *pool;
    size_t allocated;
    int depth, nsub, nargs, argbase, lambda;
    short param[4096];
    unsigned char declarator[4096];
    cf_string binding;
    cf_string sub[4096], args[512], elements[1024];
    int first[512], count[512], nelements, expanding, element, width;
} cf_parser;
enum cf_mode { CF_FILTER, CF_BFD, CF_ELF };

/* ELF tools abbreviate standard substitutions. c++filt defaults to verbose. */
#define CF_DEFAULT {CF_AUTO, 0, 1, 0, 0, 1}

static inline int cf_digit (char c) { return c >= '0' && c <= '9'; }
static inline int cf_lower (char c) { return c >= 'a' && c <= 'z'; }
static inline int cf_upper (char c) { return c >= 'A' && c <= 'Z'; }
static inline int cf_one_of (char c, cf_string set) { return c && strchr (set, c) != NULL; }

BOS_SHARED int cf_style (struct cf_options *opt, cf_string name);
BOS_SHARED void cf_clear (cf_parser *d);
/* The result borrows raw or the arena until cf_clear. BFD-style consumers
   decode just the core name. readelf gets versions separately from ELF,
   and c++filt handles punctuation in its stream tokenizer. */
BOS_SHARED cf_string cf_render (cf_parser *d, cf_string raw, struct cf_options opt, enum cf_mode mode);

/* In the shell only _runtime/demangle.c compiles what follows. */
#if defined (BOS_BODIES) || defined (BOS_DEMANGLE_HERE)

static void cf_parse_fail (cf_parser *d) __attribute__((noreturn));
static void cf_parse_fail (cf_parser *d) { longjmp (d->reject, 1); }

static char *
cf_space_for (cf_parser *d, size_t n)
{
    struct cf_block *b = d->pool;
    if (!b || b->left < n) {
        size_t size = n < 8192 ? 8192 : n;
        if (size > 4*1024*1024 - d->allocated) cf_parse_fail (d);
        b = malloc (sizeof *b + size);
        if (!b) cf_parse_fail (d);
        b->prev = d->pool;
        d->pool = b;
        d->allocated += size;
        b->left = size;
    }
    b->left -= n;
    return b->bytes + b->left;
}

static cf_string
cf_fmt (cf_parser *d, cf_string format, ...)
{
    va_list a, copy;
    va_start (a, format);
    va_copy (copy, a);
    int n = vsnprintf (NULL, 0, format, copy);
    va_end (copy);
    if (n < 0) cf_parse_fail (d);
    char *s = cf_space_for (d, (size_t)n + 1);
    vsnprintf (s, (size_t)n + 1, format, a);
    va_end (a);
    return s;
}

static int
cf_take (cf_parser *d, cf_string s)
{
    size_t n = strlen (s);
    if (strncmp (d->p, s, n)) return 0;
    d->p += n;
    return 1;
}
static void cf_need (cf_parser *d, cf_string s) { if (!cf_take (d, s)) cf_parse_fail (d); }
static char cf_read_char (cf_parser *d) { if (!*d->p) cf_parse_fail (d); return *d->p++; }
/* Keep a stack and work bound even with -r. Replaying parameter packs or
   following Rust backreferences can otherwise multiply the parse cost. */
static void
cf_descend (cf_parser *d)
{
    if (++d->depth > 1024 || ++d->steps > 65536) cf_parse_fail (d);
}

static int
cf_number (cf_parser *d)
{
    int n = 0;
    if (!cf_digit (*d->p)) cf_parse_fail (d);
    do {
        if (n > 1000000) cf_parse_fail (d);
        n = 10*n + *d->p++ - '0';
    } while (cf_digit (*d->p));
    return n;
}

static cf_string
cf_source_name (cf_parser *d)
{
    int n = cf_number (d);
    if (!n || n > d->end - d->p) cf_parse_fail (d);
    cf_string s = d->p;
    d->p += n;
    if (n >= 11 && !strncmp (s, "_GLOBAL_", 8) && cf_one_of (s[8], "._$") && s[9] == 'N')
        return "(anonymous namespace)";
    return cf_fmt (d, "%.*s", n, s);
}

static cf_string
cf_remember (cf_parser *d, cf_string s)
{
    if (d->nsub >= 4096) cf_parse_fail (d);
    d->param[d->nsub] = -1;
    d->declarator[d->nsub] = 0;
    d->sub[d->nsub++] = s;
    return s;
}

static cf_string cf_decorate (cf_parser *, cf_string, cf_string);

static cf_string
cf_substitution (cf_parser *d, int reference)
{
    cf_need (d, "S");
    char c = *d->p;
    if (cf_lower (c)) {
        d->p++;
        int full = (d->opt.verbose && d->opt.style != CF_JAVA) || cf_one_of (*d->p, "CD");
        switch (c) {
        case 't': return "std";
        case 'a': return "std::allocator";
        case 'b': return "std::basic_string";
        case 's': return full ? "std::basic_string<char, std::char_traits<char>, std::allocator<char> >" : "std::string";
        case 'i': return full ? "std::basic_istream<char, std::char_traits<char> >" : "std::istream";
        case 'o': return full ? "std::basic_ostream<char, std::char_traits<char> >" : "std::ostream";
        case 'd': return full ? "std::basic_iostream<char, std::char_traits<char> >" : "std::iostream";
        default: cf_parse_fail (d);
        }
    }
    int index = 0;
    if (!cf_take (d, "_")) {
        do {
            c = cf_read_char (d);
            if (index > 4096 || !(cf_digit (c) || cf_upper (c))) cf_parse_fail (d);
            index = index*36 + (cf_digit (c) ? c-'0' : c-'A'+10);
        } while (!cf_take (d, "_"));
        index++;
    }
    if (index >= d->nsub) cf_parse_fail (d);
    /* A substituted template parameter names a slot in the current
       template, even if its first use was inside a local function. */
    int i = d->param[index];
    if (i >= 0 && d->lambda) {
        d->binding = d->sub[index];
        return d->lambda > i+1 ? cf_fmt (d, "$T%d", i) : cf_fmt (d, "auto:%d", i+1);
    }
    /* Reference collapsing uses the binding of the original reference
       even after control returns from a nested function template. */
    if (reference && (d->declarator[index] & CF_BOUND_REF)) return d->sub[index];
    if (i >= 0 && i+d->argbase < d->nargs) {
        i += d->argbase;
        if (d->count[i] < 0) {
            cf_string t = d->args[i];
            unsigned marks = d->declarator[index];
            if (marks & CF_CONST) t = cf_decorate (d, t, " const");
            if (marks & CF_LREF) t = cf_decorate (d, t, "&");
            if (marks & CF_RREF) t = cf_decorate (d, t, "&&");
            return t;
        }
        if (d->expanding) {
            if (d->width >= 0 && d->width != d->count[i]) cf_parse_fail (d);
            d->width = d->count[i];
            return d->width ? d->elements[d->first[i]+d->element] : "";
        }
    }
    return d->sub[index];
}

struct cf_op { char code[3]; cf_string text; int arity; };
static const struct cf_op cf_operators[] = {
    {"nw"," new",1},{"na"," new[]",1},{"dl"," delete",1},{"da"," delete[]",1},
    {"ps","+",1},{"ng","-",1},{"ad","&",1},{"de","*",1},{"co","~",1},
    {"pl","+",2},{"mi","-",2},{"ml","*",2},{"dv","/",2},{"rm","%",2},
    {"an","&",2},{"or","|",2},{"eo","^",2},{"aS","=",2},{"pL","+=",2},
    {"mI","-=",2},{"mL","*=",2},{"dV","/=",2},{"rM","%=",2},{"aN","&=",2},
    {"oR","|=",2},{"eO","^=",2},{"ls","<<",2},{"rs",">>",2},{"lS","<<=",2},
    {"rS",">>=",2},{"eq","==",2},{"ne","!=",2},{"lt","<",2},{"gt",">",2},
    {"le","<=",2},{"ge",">=",2},{"ss","<=>",2},{"nt","!",1},{"aa","&&",2},
    {"oo","||",2},{"pp","++",1},{"mm","--",1},{"cm",",",2},{"pm","->*",2},
    {"pt","->",1},{"cl","()",0},{"ix","[]",2},{"qu","?",3},{"aw"," co_await",1},
    {"st","sizeof",1},{"sz","sizeof",1},{"at","alignof",1},{"az","alignof",1},
    {"nx","noexcept",1},{"cc","const_cast",2},{"dc","dynamic_cast",2},
    {"sc","static_cast",2},{"rc","reinterpret_cast",2},{"dt",".",2},
    {"tw","throw",1},{"tr","throw",0},{"sZ","sizeof...",1},{"sP","sizeof...",1},
    {"",NULL,0}
};

static const struct cf_op *
cf_operator_code (cf_parser *d)
{
    for (const struct cf_op *o = cf_operators; o->text; o++)
        if (cf_take (d, o->code)) return o;
    cf_parse_fail (d);
}

static cf_string cf_parse_type (cf_parser *);
struct cf_name_info;
static cf_string cf_parse_name (cf_parser *, struct cf_name_info *);
static cf_string cf_parameters (cf_parser *, int);
static cf_string cf_encoding (cf_parser *, int);
static cf_string cf_expression (cf_parser *);
static cf_string cf_template_args (cf_parser *, int, int);

static cf_string
cf_join_arg (cf_parser *d, cf_string list, cf_string arg)
{
    return *list && *arg ? cf_fmt (d, "%s, %s", list, arg) : (*list ? list : arg);
}

static cf_string
cf_literal (cf_parser *d)
{
    if (cf_take (d, "_Z")) {
        cf_string s = cf_encoding (d, 1);
        cf_need (d, "E");
        return s;
    }
    char code = *d->p;
    cf_string t = cf_parse_type (d);
    int neg = cf_take (d, "n");
    cf_string start = d->p;
    while (*d->p && *d->p != 'E') d->p++;
    cf_string v = cf_fmt (d, "%s%.*s", neg ? "-" : "", (int)(d->p-start), start);
    cf_need (d, "E");
    if (!*v) {
        if (strcmp (t, "decltype(nullptr)")) cf_parse_fail (d);
        return t;
    }
    if (code == 'b' && cf_one_of (*v, "01") && !v[1]) return *v == '1' ? "true" : "false";
    if (cf_one_of (code, "ijlmxy")) {
        cf_string suffix[] = {"","u","l","ul","ll","ull"};
        cf_string keys = "ijlmxy";
        return cf_fmt (d, "%s%s", v, suffix[strchr (keys, code)-keys]);
    }
    return cf_fmt (d, cf_one_of (code, "defg") ? "(%s)[%s]" : "(%s)%s", t, v);
}

/* A qualified name in an expression does not need parentheses when
   used as an operand. A template-id used as a call target does. */
static cf_string
cf_operand (cf_parser *d)
{
    cf_string start = d->p;
    cf_string text = cf_expression (d);
    if (!strncmp (start, "sr", 2) ||
        (!strncmp (start, "L_Z", 3) && !strchr (text, '('))) return text;
    return cf_fmt (d, "(%s)", text);
}

static cf_string
cf_identifier (cf_parser *d)
{
    cf_string name = cf_source_name (d);
    if (cf_take (d, "I")) name = cf_fmt (d, "%s%s", name, cf_template_args (d, 0, 0));
    return name;
}

static cf_string
cf_expression (cf_parser *d)
{
    cf_descend (d);
    cf_string s;
    if (cf_take (d, "L")) s = cf_literal (d);
    else if (cf_digit (*d->p)) s = cf_identifier (d);
    else if (*d->p == 'T') {
        /* A template parameter used as a value is not a type substitution. */
        int prior = d->nsub;
        s = cf_parse_type (d);
        d->nsub = prior;
    }
    else if (cf_take (d, "sr")) {
        cf_string scope;
        if (cf_digit (*d->p)) {
            /* An unresolved identifier is not a substitutable type. */
            scope = "";
            do {
                cf_string id = cf_source_name (d);
                scope = *scope ? cf_fmt (d, "%s%s%s", scope, d->sep, id) : id;
                if (cf_take (d, "I")) scope = cf_fmt (d, "%s%s", scope, cf_template_args (d, 0, 0));
            } while (cf_digit (*d->p));
            if (*d->p == 'E' && cf_digit (d->p[1])) {
                d->p++;
                scope = cf_fmt (d, "%s%s%s", scope, d->sep, cf_identifier (d));
            }
            s = scope;
        } else {
            scope = cf_parse_type (d);
            s = cf_fmt (d, "%s%s%s", scope, d->sep, cf_parse_name (d, NULL));
        }
    } else if (cf_take (d, "cl")) {
        cf_string target, args = "";
        if (cf_take (d, "L_Z")) {
            target = cf_parse_name (d, NULL);
            if (*d->p != 'E') cf_parameters (d, 1);
            cf_need (d, "E");
        } else {
            target = cf_expression (d);
            if (*target && target[strlen (target)-1] == '>') target = cf_fmt (d, "(%s)", target);
        }
        while (!cf_take (d, "E")) args = cf_join_arg (d, args, cf_expression (d));
        s = cf_fmt (d, "%s(%s)", target, args);
    }
    else if (cf_take (d, "fp")) {
        int i = cf_digit (*d->p) ? cf_number (d)+2 : 1;
        cf_need (d, "_");
        s = cf_fmt (d, "{parm#%d}", i);
    } else {
        char second = *d->p ? d->p[1] : 0;
        const struct cf_op *o = cf_operator_code (d);
        if (!o->arity) cf_parse_fail (d);
        if (second == 't' && cf_one_of (o->code[0], "sa"))
            s = cf_fmt (d, "%s (%s)", o->text, cf_parse_type (d));
        else if (o->arity == 1)
            s = cf_fmt (d, "%s%s%s", o->text, !strcmp (o->text, "sizeof") ? " " : "", cf_operand (d));
        else {
            cf_string a = cf_operand (d);
            cf_string b = cf_operand (d);
            s = cf_fmt (d, "%s%s%s", a, o->text, b);
            if (!strcmp (o->text, ">")) s = cf_fmt (d, "(%s)", s);
            if (o->arity == 3) s = cf_fmt (d, "%s : (%s)", s, cf_expression (d));
        }
    }
    d->depth--;
    return s;
}

static cf_string
cf_template_args (cf_parser *d, int save, int pack)
{
    cf_descend (d);
    cf_string list = "";
    int count = 0, base = d->nargs, space = 0;
    while (!cf_take (d, "E")) {
        cf_string arg;
        int first = d->nelements, is_pack = cf_one_of (*d->p, "JI");
        if (cf_take (d, "X")) {
            arg = cf_expression (d);
            cf_need (d, "E");
        } else if (cf_take (d, "L")) arg = cf_literal (d);
        else if (cf_take (d, "J") || cf_take (d, "I")) arg = cf_template_args (d, 0, save ? 2 : 1);
        else arg = cf_parse_type (d);
        space = *arg && arg[strlen(arg)-1] == '>';
        if (pack == 2) {
            if (d->nelements >= 1024) cf_parse_fail (d);
            d->elements[d->nelements++] = arg;
        }
        if (save) {
            if (base + count >= 512) cf_parse_fail (d);
            d->nargs = base+count+1;
            d->args[base+count] = arg;
            d->first[base+count] = first;
            d->count[base+count] = is_pack ? d->nelements-first : -1;
        }
        count++;
        list = cf_join_arg (d, list, arg);
    }
    d->depth--;
    if (pack) return list;
    return cf_fmt (d, "<%s%s>", list, space ? " " : "");
}

static cf_string
cf_parameters (cf_parser *d, int nested)
{
    cf_string list = "";
    int count = 0;
    while (*d->p && !cf_one_of (*d->p, ".E") &&
           !(nested && cf_one_of (*d->p, "RO") && d->p[1] == 'E')) {
        list = cf_join_arg (d, list, cf_parse_type (d));
        count++;
    }
    if (!count) cf_parse_fail (d);
    return cf_fmt (d, "(%s)", !strcmp (list, "void") ? "" : list);
}

static cf_string
cf_qualifiers (cf_parser *d)
{
    cf_string s = "";
    while (cf_one_of (*d->p, "rVK")) {
        char c = *d->p++;
        s = cf_fmt (d, " %s%s", c == 'K' ? "const" : c == 'V' ? "volatile" : "restrict", s);
    }
    return s;
}

/* Only a function template encodes its return type. Constructors and
   conversions are exceptions. The cv/ref suffix belongs after the params. */
struct cf_name_info { cf_string suffix; int returns; };

static cf_string
cf_parse_name (cf_parser *d, struct cf_name_info *fn)
{
    cf_descend (d);
    cf_string prefix = "", last = "", suffix = "";
    int nested = cf_take (d, "N"), returns = 0;
    if (nested) {
        suffix = cf_qualifiers (d);
        if (cf_take (d, "R")) suffix = cf_fmt (d, "%s &", suffix);
        else if (cf_take (d, "O")) suffix = cf_fmt (d, "%s &&", suffix);
    } else if (cf_take (d, "Z")) {
        prefix = cf_encoding (d, 2);
        cf_need (d, "E");
        cf_string part = cf_take (d, "s") ? "string literal" : cf_parse_name (d, fn);
        if (cf_take (d, "_")) {
            int extended = cf_take (d, "_");
            cf_number (d);
            if (extended) cf_need (d, "_");
        }
        d->depth--;
        return cf_fmt (d, "%s%s%s", prefix, d->sep, part);
    } else if (cf_take (d, "St")) prefix = "std";

    do {
        cf_string part;
        int subst = 0, special = 0, closure = 0;
        if (nested && *prefix && !strncmp (d->p, "MUl", 3)) d->p++;
        if (nested && !*prefix && *d->p == 'T') {
            part = cf_parse_type (d);
            subst = 1;
        } else if (*d->p == 'S') {
            if (*prefix) cf_parse_fail (d);
            part = cf_substitution (d, 0);
            subst = 1;
        } else if (cf_digit (*d->p)) part = cf_source_name (d);
        else if (*d->p == 'L' && cf_digit (d->p[1])) {
            d->p++;
            part = cf_source_name (d);
        } else if (cf_one_of (*d->p, "CD") && cf_one_of (d->p[1], *d->p == 'C' ? "12345" : "01245") && *last) {
            part = cf_fmt (d, "%s%s", *d->p == 'D' ? "~" : "", last);
            d->p += 2;
            special = 1;
        } else if (cf_take (d, "cv")) {
            part = cf_fmt (d, "operator %s", cf_parse_type (d));
            special = 1;
        } else if (cf_take (d, "li")) part = cf_fmt (d, "operator\"\" %s", cf_source_name (d));
        else if (cf_take (d, "Ul")) {
            /* A generic lambda can introduce explicit type parameters
               before its ordinary (possibly auto) argument list. */
            int outer = d->lambda, types = 0;
            cf_string params = "";
            while (cf_take (d, "Ty"))
                params = cf_join_arg (d, params, cf_fmt (d, "typename $T%d", types++));
            if (types) params = cf_fmt (d, "<%s>", params);
            d->lambda = types+1;
            cf_string args = cf_parameters (d, 1);
            d->lambda = outer;
            closure = 1;
            cf_need (d, "E");
            int id = cf_digit (*d->p) ? cf_number (d)+2 : 1;
            cf_need (d, "_");
            part = cf_fmt (d, "{lambda%s%s#%d}", params, args, id);
        } else if (cf_take (d, "Ut")) {
            int id = cf_digit (*d->p) ? cf_number (d)+2 : 1;
            cf_need (d, "_");
            part = cf_fmt (d, "{unnamed type#%d}", id);
        } else if (cf_take (d, "DC")) {
            part = "";
            while (!cf_take (d, "E")) part = cf_join_arg (d, part, cf_source_name (d));
            part = cf_fmt (d, "[%s]", part);
        } else {
            cf_string op = cf_operator_code (d)->text;
            part = cf_fmt (d, "operator%s%s", cf_lower (*op) ? " " : "", op);
        }

        last = closure && d->last_name ? d->last_name : part;
        if (subst) {
            cf_string end = part + strcspn (part, "<");
            for (cf_string q = part; q < end; q++) if (*q == ':') last = q+1;
            last = cf_fmt (d, "%.*s", (int)(end-last), last);
        }
        if (!special) d->last_name = last;
        prefix = *prefix ? cf_fmt (d, "%s%s%s", prefix, d->sep, part) : part;
        while (cf_take (d, "B")) {
            prefix = cf_fmt (d, "%s[abi:%s]", prefix, cf_source_name (d));
            subst = 0;
        }
        returns = 0;
        if (cf_take (d, "I")) {
            if (!subst) cf_remember (d, prefix);
            int prior = d->nargs;
            cf_string args = cf_template_args (d, fn != NULL, 0);
            d->last_name = last;
            if (nested && *d->p != 'E') d->nargs = prior;
            returns = !special;
            if (d->opt.style == CF_JAVA && !strcmp (prefix, "JArray"))
                prefix = cf_fmt (d, "%.*s[]", (int)strlen(args)-2, args+1);
            else prefix = cf_fmt (d, "%s%s%s", prefix, *prefix && prefix[strlen(prefix)-1] == '<' ? " " : "", args);
            subst = 0;
        }
        if (nested && subst && *d->p == 'E') cf_parse_fail (d);
        if (!nested || cf_take (d, "E")) break;
        if (!subst) cf_remember (d, prefix);
    } while (1);
    if (fn) *fn = (struct cf_name_info){suffix, returns};
    d->depth--;
    return prefix;
}

/* Insert a pointer or reference into a previously decoded declarator. */
static cf_string
cf_decorate (cf_parser *d, cf_string t, cf_string mark)
{
    /* Parentheses inside template arguments belong to the argument, not
       to the outer type. Look only at top-level declarators. */
    size_t len = strlen (t), extra = strlen (mark);
    if (*mark == ' ' && len >= extra && !strcmp (t+len-extra, mark)) return t;
    cf_string slot = NULL;
    int level = 0;
    for (cf_string p = t; *p; p++) {
        if (*p == '<') level++;
        if (*p == '>' && level) level--;
        if (!level && *p == ' ' && cf_one_of (p[1], "([")) {
            slot = p;
            break;
        }
    }
    if (slot && slot[1] == '[') {
        if (*mark == ' ' && (cf_digit (slot[2]) || slot[2] == ']')) {
            size_t n = slot-t, len = strlen (mark);
            if (n >= len && !strncmp (slot-len, mark, len)) return t;
            return cf_fmt (d, "%.*s%s%s", (int)n, t, mark, slot);
        }
        if ((cf_one_of (*mark, "*&") || strstr (mark, "::*")) &&
            (cf_digit (slot[2]) || slot[2] == ']'))
            return cf_fmt (d, "%.*s (%s)%s", (int)(slot-t), t, mark, slot);
        slot = NULL;
    }
    if (slot && slot[1] == '(' && *mark == '&') {
        cf_string close = strstr (slot+2, "::*)");
        if (close) close += 3;
        if (close)
            return cf_fmt (d, "%.*s%s%s", (int)(close-t), t, mark, close);
    }
    if (slot && cf_one_of (slot[2], "*&")) {
        cf_string close = strchr (slot+2, ')');
        if (close && close > slot+2 && close[-1] == '&' && *mark == '&') {
            if (close[-2] == '&' && !mark[1])
                return cf_fmt (d, "%.*s%s", (int)(close-1-t), t, close);
            return t;
        }
        if (close) return cf_fmt (d, "%.*s%s%s", (int)(close-t), t, mark, close);
    }
    if (*mark == '&' && *t && t[strlen(t)-1] == '&') {
        size_t n = strlen (t);
        if (n > 1 && t[n-2] == '&' && !mark[1])
            return cf_fmt (d, "%.*s", (int)n-1, t);
        return t;
    }
    if (cf_one_of (*mark, "*&") || strstr (mark, "::*")) {
        if (slot && !strstr (t, "(anonymous namespace)"))
            return cf_fmt (d, "%.*s (%s)%s", (int)(slot-t), t, mark, slot+1);
    }
    return cf_fmt (d, "%s%s%s", t, strstr (mark, "::*") ? " " : "", mark);
}

static cf_string
cf_builtin_type (char c, int java)
{
    static cf_string const types[] = {
        "signed char","bool","char","double","long double","float","__float128",
        "unsigned char","int","unsigned int",NULL,"long","unsigned long",
        "__int128","unsigned __int128",NULL,NULL,NULL,"short","unsigned short",
        NULL,"void","wchar_t","long long","unsigned long long","..."
    };
    if (java) {
        if (c == 'b') return "boolean";
        if (c == 'c') return "byte";
        if (c == 'j') return "unsigned";
        if (c == 'w') return "char";
        if (c == 'x') return "long";
    }
    return cf_lower (c) ? types[c-'a'] : NULL;
}

static cf_string cf_type (cf_parser *, int);

static cf_string
cf_parse_type (cf_parser *d)
{
    return cf_type (d, 0);
}

static cf_string
cf_type (cf_parser *d, int reference)
{
    int java = d->opt.style == CF_JAVA, add = 1, param = -1;
    cf_string binding = NULL;
    d->binding = NULL;
    cf_string t = cf_builtin_type (*d->p, java);
    if (t) { d->p++; return t; }
    cf_descend (d);
    char c = *d->p;
    int before = d->nsub;
    if (cf_one_of (c, "rVK")) {
        cf_string q = cf_qualifiers (d);
        int function = *d->p == 'F' || !strncmp (d->p, "DoF", 3);
        t = cf_decorate (d, cf_parse_type (d), q);
        if (function) d->nsub--;
    } else if (cf_one_of (c, "PROCG")) {
        d->p++;
        cf_string base = cf_type (d, c == 'R' || c == 'O');
        cf_string mark = c == 'P' ? (java ? "" : "*") : c == 'R' ? "&" :
                   c == 'O' ? "&&" : c == 'C' ? " _Complex" : " _Imaginary";
        t = cf_decorate (d, base, mark);
        /* An outer T substituted in the lambda signature displays as
           auto there, but later references use the enclosing binding. */
        if (d->lambda && d->binding) binding = cf_decorate (d, d->binding, mark);
    } else if (cf_take (d, "M")) {
        cf_string owner = cf_parse_type (d);
        t = cf_decorate (d, cf_parse_type (d), cf_fmt (d, "%s::*", owner));
    } else if (cf_take (d, "F")) {
        cf_take (d, "Y");
        cf_string result = cf_parse_type (d);
        cf_string args = cf_parameters (d, 1);
        cf_string ref = cf_take (d, "R") ? " &" : cf_take (d, "O") ? " &&" : "";
        cf_need (d, "E");
        /* A function returning a function pointer has its argument list
           inside the pointer declarator, including for member pointers. */
        cf_string slot = NULL;
        int level = 0;
        for (cf_string q = result; *q; q++) {
            if (*q == '<') level++;
            if (*q == '>' && level) level--;
            if (!level && !strncmp (q, "*)(", 3)) { slot = q+1; break; }
        }
        if (slot) t = cf_fmt (d, "%.*s%s%s%s", (int)(slot-result), result, args, ref, slot);
        else t = cf_fmt (d, "%s %s%s", result, args, ref);
    } else if (cf_take (d, "A")) {
        cf_string len = *d->p == '_' ? "" : cf_digit (*d->p) ? cf_fmt (d, "%d", cf_number (d)) : cf_expression (d);
        cf_need (d, "_");
        cf_string base = cf_parse_type (d), slot = strstr (base, " [");
        if (slot) t = cf_fmt (d, "%.*s [%s]%s", (int)(slot-base), base, len, slot+1);
        else if ((slot = strstr (base, "(*") ) && (slot = strchr (slot, ')')))
            t = cf_fmt (d, "%.*s [%s]%s", (int)(slot-base), base, len, slot);
        else t = cf_fmt (d, "%s [%s]", base, len);
    } else if (cf_take (d, "T")) {
        int i = cf_digit (*d->p) ? cf_number (d)+1 : 0;
        cf_need (d, "_");
        if (i >= 512) cf_parse_fail (d);
        param = i;
        i += d->argbase;
        if (d->lambda > param+1) t = cf_fmt (d, "$T%d", param);
        else if (d->lambda) t = cf_fmt (d, "auto:%d", param+1);
        else if (i >= d->nargs) cf_parse_fail (d);
        else t = d->args[i];
        if (!d->lambda && d->count[i] >= 0) {
            int index = d->expanding ? d->element : 0;
            if (d->expanding) {
                if (d->width >= 0 && d->width != d->count[i]) cf_parse_fail (d);
                d->width = d->count[i];
            }
            t = d->count[i] ? d->elements[d->first[i]+index] : "";
        }
        if (cf_take (d, "I")) {
            cf_remember (d, t);
            param = -1;
            t = cf_fmt (d, "%s%s", t, cf_template_args (d, 0, 0));
        }
    } else if (c == 'S' && d->p[1] != 't') {
        t = cf_substitution (d, reference);
        binding = d->binding;
        if (cf_take (d, "I")) {
            binding = NULL;
            t = cf_fmt (d, "%s%s", t, cf_template_args (d, 0, 0));
        }
        else add = 0;
    } else if (cf_take (d, "u")) t = cf_source_name (d);
    else if (c == 'U' && !cf_one_of (d->p[1], "lt")) {
        d->p++;
        cf_string attr = cf_source_name (d);
        if (cf_take (d, "I")) attr = cf_fmt (d, "%s%s", attr, cf_template_args (d, 0, 0));
        t = cf_fmt (d, "%s %s", cf_parse_type (d), attr);
    } else if (cf_take (d, "D")) {
        add = 0;
        switch (cf_read_char (d)) {
        case 'a': t = "auto"; break;
        case 'c': t = "decltype(auto)"; break;
        case 'n': t = "decltype(nullptr)"; break;
        case 'i': t = "char32_t"; break;
        case 's': t = "char16_t"; break;
        case 'u': t = "char8_t"; break;
        case 'h': t = "half"; break;
        case 'f': t = "decimal32"; break;
        case 'd': t = "decimal64"; break;
        case 'e': t = "decimal128"; break;
        case 'F': {
            int width = cf_number (d);
            if (width == 16 && cf_take (d, "b")) t = "std::bfloat16_t";
            else if (cf_take (d, "x")) t = cf_fmt (d, "_Float%dx", width);
            else {
                cf_need (d, "_");
                t = cf_fmt (d, "_Float%d", width);
            }
            break;
        }
        case 'o': t = cf_fmt (d, "%s noexcept", cf_parse_type (d)); break;
        case 'v': {
            int width = cf_number (d);
            cf_need (d, "_");
            t = cf_fmt (d, "%s __vector(%d)", cf_parse_type (d), width);
            add = 1;
            break;
        }
        case 'T': case 't':
            t = cf_fmt (d, "decltype (%s)", cf_expression (d));
            cf_need (d, "E");
            add = 1;
            break;
        case 'p': {
            /* Replay the pattern for each pack element. A pattern contributes
               the same substitution slots regardless of the pack length. */
            if (d->expanding) cf_parse_fail (d);
            cf_string pattern = d->p;
            int base = d->nsub;
            d->expanding = 1;
            d->width = -1;
            t = "";
            for (d->element = 0; ; d->element++) {
                d->p = pattern;
                d->nsub = base;
                cf_string item = cf_parse_type (d);
                if (d->width < 0) t = cf_fmt (d, "(%s)...", item);
                else if (d->width) t = cf_join_arg (d, t, item);
                if (d->element+1 >= d->width) break;
            }
            d->expanding = 0;
            add = 1;
            break;
        }
        default: cf_parse_fail (d);
        }
    } else if (cf_digit (c) || cf_one_of (c, "NZSUpq"))
        t = cf_parse_name (d, NULL);
    else cf_parse_fail (d);
    d->depth--;
    d->binding = binding;
    if (add) {
        cf_remember (d, binding ? binding : t);
        int slot = d->nsub-1;
        d->param[slot] = param;
        if (reference && param >= 0 && !d->lambda) d->declarator[slot] = CF_BOUND_REF;
        /* Reapply qualifiers to the instantiated lambda parameter when a
           later substitution refers to its declaration in the signature. */
        if (d->lambda && slot > before && cf_one_of (c, "KRO") && d->param[slot-1] >= 0) {
            d->param[slot] = d->param[slot-1];
            d->declarator[slot] = d->declarator[slot-1] |
                (c == 'K' ? CF_CONST : c == 'R' ? CF_LREF : CF_RREF);
        }
    }
    return t;
}

static void
cf_offset (cf_parser *d)
{
    cf_take (d, "n");
    cf_number (d);
    cf_need (d, "_");
}

static void
cf_adjustment (cf_parser *d)
{
    int virt = cf_take (d, "v");
    if (!virt) cf_need (d, "h");
    cf_offset (d);
    if (virt) cf_offset (d);
}

static cf_string
cf_encoding (cf_parser *d, int params)
{
    static const struct { cf_string code, desc; } special[] = {
        {"TV","vtable for "},{"TT","VTT for "},{"TI","typeinfo for "},
        {"TS","typeinfo name for "},{"TF","typeinfo fn for "},
        {"TJ","java Class for "},{"GV","guard variable for "},
        {"TH","TLS init function for "},{"TW","TLS wrapper function for "},
        {"GTt","transaction clone for "},{"GTn","non-transaction clone for "},
        {"GA","hidden alias for "},{NULL,NULL}
    };
    cf_descend (d);
    int saved = d->nargs, outer = d->argbase;
    cf_string result = NULL;
    for (int i = 0; special[i].code; i++) {
        if (cf_take (d, special[i].code)) {
            cf_string target = i < 6 ? cf_parse_type (d) : i < 9 ? cf_parse_name (d, NULL) : cf_encoding (d, 1);
            result = cf_fmt (d, "%s%s", special[i].desc, target);
            break;
        }
    }
    if (!result && cf_take (d, "TC")) {
        cf_string derived = cf_parse_type (d);
        cf_offset (d);
        result = cf_fmt (d, "construction vtable for %s-in-%s", cf_parse_type (d), derived);
    } else if (!result && cf_take (d, "GR")) {
        cf_string target = cf_parse_name (d, NULL);
        int id = cf_digit (*d->p) ? cf_number (d) : 0;
        result = cf_fmt (d, "reference temporary #%d for %s", id, target);
    } else if (!result && cf_take (d, "GT")) {
        cf_read_char (d);
        result = cf_fmt (d, "transaction clone for %s", cf_encoding (d, 1));
    } else if (!result && cf_take (d, "T")) {
        int cov = cf_take (d, "c");
        cf_string kind = cov ? "covariant return" : *d->p == 'v' ? "virtual" : "non-virtual";
        cf_adjustment (d);
        if (cov) cf_adjustment (d);
        result = cf_fmt (d, "%s thunk to %s", kind, cf_encoding (d, 1));
    } else if (!result) {
        struct cf_name_info fn = {"", 0};
        result = cf_parse_name (d, &fn);
        if (d->nargs > saved) d->argbase = saved;
        if (params && *d->p == '.') cf_parse_fail (d);
        if (params && *d->p && *d->p != 'E') {
            int has_return = cf_take (d, "J") || fn.returns;
            cf_string ret = has_return ? cf_parse_type (d) : "";
            /* Both the function type and its argument list contribute to
               the nesting of the displayed signature. */
            cf_descend (d);
            cf_descend (d);
            cf_string args = cf_parameters (d, 0);
            d->depth -= 2;
            result = cf_fmt (d, "%s%s%s", result, args, fn.suffix);
            if (*ret && params != 2) result = d->opt.style == CF_JAVA ? cf_fmt (d, "%s%s", result, ret)
                                                    : cf_fmt (d, "%s %s", ret, result);
        } else if (params && *fn.suffix) result = cf_fmt (d, "%s%s", result, fn.suffix);
    }
    d->argbase = outer;
    d->nargs = saved;
    d->depth--;
    return result;
}

static cf_string
cf_itanium (cf_parser *d)
{
    cf_string intro = "";
    int params = d->opt.params;
    if (cf_take (d, "_GLOBAL_")) {
        if (!cf_one_of (*d->p, "._$")) cf_parse_fail (d);
        d->p++;
        if (cf_take (d, "I_")) intro = "global constructors keyed to ";
        else if (cf_take (d, "D_")) intro = "global destructors keyed to ";
        else cf_parse_fail (d);
        params = 1;
    }
    if (!cf_take (d, "_Z")) {
        if (*intro) return cf_fmt (d, "%s%s", intro, d->p);
        if (!d->opt.types || d->opt.style == CF_JAVA) cf_parse_fail (d);
        cf_string t = cf_parse_type (d);
        if (params && *d->p) cf_parse_fail (d);
        return t;
    }
    cf_string s = cf_encoding (d, params);
    if (params) {
        while (*d->p == '.') {
            cf_string start = d->p++;
            if (!cf_lower (*d->p) && !cf_digit (*d->p) && *d->p != '_') cf_parse_fail (d);
            while (cf_lower (*d->p) || cf_digit (*d->p) || *d->p == '_') d->p++;
            while (*d->p == '.' && cf_digit (d->p[1])) {
                d->p++;
                while (cf_digit (*d->p)) d->p++;
            }
            s = cf_fmt (d, "%s [clone %.*s]", s, (int)(d->p-start), start);
        }
        if (*d->p) cf_parse_fail (d);
    }
    return *intro ? cf_fmt (d, "%s%s", intro, s) : s;
}

static cf_string
cf_ada (cf_parser *d)
{
    static const struct { cf_string code, text; } ops[] = {
        {"Oadd","+"},{"Osubtract","-"},{"Omultiply","*"},{"Odivide","/"},
        {"Oexpon","**"},{"Oconcat","&"},{"Omod","mod"},{"Orem","rem"},
        {"Oeq","="},{"One","/="},{"Olt","<"},{"Ole","<="},{"Ogt",">"},
        {"Oge",">="},{"Oand","and"},{"Oor","or"},{"Oxor","xor"},
        {"Oabs","abs"},{"Onot","not"},{NULL,NULL}
    };
    cf_take (d, "_ada_");
    cf_string orig = d->p, s = "";
    if (*orig == '<') return orig;
    for (;;) {
        cf_string start = d->p, part = NULL;
        if (cf_lower (*start)) {
            do d->p++; while (cf_lower (*d->p) || cf_digit (*d->p) ||
                (*d->p == '_' && (cf_lower (d->p[1]) || cf_digit (d->p[1]))));
            part = cf_fmt (d, "%.*s", (int)(d->p-start), start);
        } else {
            for (int i = 0; ops[i].code; i++)
                if (cf_take (d, ops[i].code)) { part = cf_fmt (d, "\"%s\"", ops[i].text); break; }
        }
        if (!part) break;
        s = cf_fmt (d, "%s%s%s", s, *s ? "." : "", part);
        if (cf_take (d, "___elabb")) return cf_fmt (d, "%s'Elab_Body", s);
        if (cf_take (d, "___elabs")) return cf_fmt (d, "%s'Elab_Spec", s);
        if (cf_take (d, "___assign")) return cf_fmt (d, "%s.\":=\"", s);
        if (cf_take (d, "___size")) return cf_fmt (d, "%s'Size", s);
        if (cf_take (d, "___alignment")) return cf_fmt (d, "%s'Alignment", s);
        if (cf_take (d, "X")) while (cf_one_of (*d->p, "nb")) d->p++;
        else if (!cf_take (d, "TKB") && cf_one_of (*d->p, "NP")) d->p++;
        if (!*d->p) return s;
        if (!cf_take (d, "__") && !(cf_take (d, ".") && cf_digit (*d->p))) break;
        if (cf_digit (*d->p)) {
            while (cf_digit (*d->p) || (*d->p == '_' && cf_digit (d->p[1]))) d->p++;
            if (!*d->p) return s;
            break;
        }
    }
    return cf_fmt (d, "<%s>", orig);
}

static cf_string cf_dtype (cf_parser *);

static cf_string
cf_dcomponent (cf_parser *d)
{
    cf_descend (d);
    cf_string id, end = NULL;
    if (cf_digit (*d->p)) {
        cf_string start = d->p;
        int n = cf_number (d);
        if (n > d->end-d->p) cf_parse_fail (d);
        end = d->p + n;
        d->p = start;
        id = cf_source_name (d);
        if (strncmp (id, "__T", 3) && strncmp (id, "__U", 3)) {
            d->depth--;
            return !strcmp (id, "__ctor") ? "this" : !strcmp (id, "__dtor") ? "~this" : id;
        }
        d->p = end-n;
    }
    if (!cf_take (d, "__T") && !cf_take (d, "__U")) cf_parse_fail (d);
    id = cf_dcomponent (d);
    cf_string args = "";
    while (!cf_take (d, "Z")) {
        cf_string value;
        if (cf_take (d, "T")) value = cf_dtype (d);
        else if (cf_take (d, "V")) {
            char kind = *d->p;
            cf_dtype (d);
            cf_take (d, "i");
            int neg = cf_take (d, "N");
            cf_string digits = d->p;
            while (cf_digit (*d->p)) d->p++;
            if (d->p == digits) cf_parse_fail (d);
            if (kind == 'b') value = *digits == '1' ? "true" : "false";
            else value = cf_fmt (d, "%s%.*s%s", neg ? "-" : "", (int)(d->p-digits),
                              digits, kind == 'k' ? "u" : kind == 'm' ? "uL" : kind == 'l' ? "L" : "");
        } else cf_parse_fail (d);
        args = cf_join_arg (d, args, value);
    }
    if (end && d->p != end) cf_parse_fail (d);
    d->depth--;
    return cf_fmt (d, "%s!(%s)", id, args);
}

static cf_string
cf_dpath (cf_parser *d)
{
    cf_string path = cf_dcomponent (d);
    while (cf_digit (*d->p) || !strncmp (d->p, "__T", 3) || !strncmp (d->p, "__U", 3)) {
        cf_string part = cf_dcomponent (d);
        if (!strcmp (part, "__init")) return cf_fmt (d, "initializer for %s", path);
        if (!strcmp (part, "__vtbl")) return cf_fmt (d, "vtable for %s", path);
        if (!strcmp (part, "__Class")) return cf_fmt (d, "ClassInfo for %s", path);
        if (!strcmp (part, "__Interface")) return cf_fmt (d, "Interface for %s", path);
        path = cf_fmt (d, "%s.%s", path, part);
    }
    return path;
}

static cf_string
cf_dparams (cf_parser *d)
{
    if (!cf_one_of (*d->p, "FUWVR")) cf_parse_fail (d);
    d->p++;
    while (d->p[0] == 'N' && cf_one_of (d->p[1], "abcdefijlm")) d->p += 2;
    cf_string args = "";
    while (!cf_one_of (*d->p, "XYZ")) {
        cf_string prefix = cf_take (d, "K") ? "ref " : cf_take (d, "J") ? "out " :
                     cf_take (d, "L") ? "lazy " : "";
        args = cf_join_arg (d, args, cf_fmt (d, "%s%s", prefix, cf_dtype (d)));
    }
    char end = *d->p++;
    return cf_fmt (d, "(%s%s)", args, end == 'Z' ? "" : end == 'Y' && *args ? ", ..." : "...");
}

static cf_string
cf_dtype (cf_parser *d)
{
    static cf_string const simple[] = {
        "char","bool","creal","double","real","float","byte","ubyte","int",
        "ireal","uint","long","ulong","typeof(null)","ifloat","idouble",
        "cfloat","cdouble","short","ushort","wchar","void","dchar",NULL,NULL,NULL
    };
    cf_descend (d);
    char c = cf_read_char (d);
    cf_string s;
    if (cf_lower (c) && simple[c-'a']) s = simple[c-'a'];
    else if (cf_one_of (c, "CSTE")) s = cf_dpath (d);
    else if (c == 'D' || (c == 'P' && cf_one_of (*d->p, "FUWVR"))) {
        cf_string params = cf_dparams (d);
        s = cf_fmt (d, "%s%s %s", cf_dtype (d), params, c == 'D' ? "delegate" : "function");
    } else if (c == 'N' && cf_take (d, "h")) s = cf_fmt (d, "__vector(%s)", cf_dtype (d));
    else if (c == 'z' && cf_take (d, "i")) s = "cent";
    else if (c == 'z' && cf_take (d, "k")) s = "ucent";
    else if (c == 'G') {
        int n = cf_number (d);
        s = cf_fmt (d, "%s[%d]", cf_dtype (d), n);
    } else if (c == 'H') {
        cf_string key = cf_dtype (d);
        s = cf_fmt (d, "%s[%s]", cf_dtype (d), key);
    } else {
        cf_string pattern = c == 'A' ? "%s[]" : c == 'P' ? "%s*" :
            c == 'x' ? "const(%s)" : c == 'y' ? "immutable(%s)" :
            c == 'O' ? "shared(%s)" : NULL;
        if (!pattern) cf_parse_fail (d);
        s = cf_fmt (d, pattern, cf_dtype (d));
    }
    d->depth--;
    return s;
}

static cf_string
cf_dlang (cf_parser *d)
{
    cf_need (d, "_D");
    if (!strcmp (d->p, "main")) return "D main";
    cf_string path = cf_dpath (d);
    for (;;) {
        cf_string q = "";
        if (cf_take (d, "M")) {
            if (cf_take (d, "O")) q = " shared";
            if (cf_take (d, "x")) q = cf_fmt (d, "%s const", q);
            else if (cf_take (d, "y")) q = cf_fmt (d, "%s immutable", q);
            else if (cf_take (d, "Ng")) q = cf_fmt (d, "%s inout", q);
        }
        if (cf_one_of (*d->p, "FUWVR")) {
            path = cf_fmt (d, "%s%s%s", path, cf_dparams (d), q);
            if (cf_digit (*d->p)) {
                path = cf_fmt (d, "%s.%s", path, cf_dpath (d));
                continue;
            }
        } else if (cf_take (d, "Z") && !*d->p) return path;
        cf_dtype (d);
        if (*d->p) cf_parse_fail (d);
        return path;
    }
}

static cf_string
cf_rust_legacy (cf_parser *d)
{
    cf_need (d, "_ZN");
    cf_string s = "";
    for (;;) {
        cf_string part = cf_source_name (d);
        if (cf_take (d, "E")) {
            if (strlen (part) != 17 || *part != 'h' || !*s) cf_parse_fail (d);
            unsigned seen = 0;
            cf_string hex = "0123456789abcdef";
            for (int i = 1; i <= 16; i++) {
                cf_string pos = strchr (hex, part[i]);
                if (!pos) cf_parse_fail (d);
                seen |= 1u << (pos-hex);
            }
            if (__builtin_popcount (seen) < 5 || (*d->p && *d->p != '.')) cf_parse_fail (d);
            return d->opt.verbose ? cf_fmt (d, "%s::%s", s, part) : s;
        }
        if (part[0] == '_' && part[1] == '$') part++;
        char *out = cf_space_for (d, strlen (part)+1), *q = out;
        while (*part) {
            static const struct {cf_string code; char c;} escapes[] = {
                {"$LT$", '<'},{"$GT$", '>'},{"$RF$", '&'},{"$BP$", '*'},
                {"$LP$", '('},{"$RP$", ')'},{"$C$", ','},{"$SP$", '@'},{NULL,0}
            };
            if (!strncmp (part, "..", 2)) { *q++ = ':'; *q++ = ':'; part += 2; }
            else if (*part == '.') { *q++ = '.'; part++; }
            else if (*part == '$') {
                int i = 0;
                while (escapes[i].code && strncmp (part, escapes[i].code, strlen (escapes[i].code))) i++;
                if (escapes[i].code) {
                    *q++ = escapes[i].c;
                    part += strlen (escapes[i].code);
                } else if (part[1] == 'u' && isxdigit ((unsigned char)part[2]) &&
                           isxdigit ((unsigned char)part[3]) && part[4] == '$') {
                    int v = (int)strtol (part+2, NULL, 16);
                    if (v < 32 || v >= 128) cf_parse_fail (d);
                    *q++ = v;
                    part += 5;
                } else *q++ = *part++;
            } else *q++ = *part++;
        }
        *q = 0;
        s = cf_fmt (d, "%s%s%s", s, *s ? "::" : "", out);
    }
}

static uint64_t
cf_rust_number (cf_parser *d)
{
    if (cf_take (d, "_")) return 0;
    uint64_t n = 0;
    do {
        char c = cf_read_char (d);
        if (!(cf_digit (c) || cf_lower (c) || cf_upper (c))) cf_parse_fail (d);
        n = 62*n + (cf_digit (c) ? c-'0' : cf_lower (c) ? c-'a'+10 : c-'A'+36);
    } while (!cf_take (d, "_"));
    return n+1;
}

static uint64_t
cf_rust_index (cf_parser *d)
{
    return cf_take (d, "s") ? cf_rust_number (d)+1 : 0;
}

/* Rust v0 uses the Punycode algorithm of RFC 3492 with '_' as the
   delimiter. Keep code points separate until their positions are known. */
static cf_string
cf_rust_unicode (cf_parser *d, cf_string id)
{
    uint32_t points[1024];
    unsigned n = 128, bias = 72, index = 0, count = 0;
    cf_string delim = strrchr (id, '_');
    if (strlen (id) > 1024) cf_parse_fail (d);
    if (delim) {
        while (id < delim) points[count++] = *id++;
        id++;
    }
    if (!*id) cf_parse_fail (d);
    while (*id) {
        unsigned start = index, weight = 1;
        for (unsigned k = 36; ; k += 36) {
            if (!cf_digit (*id) && !cf_lower (*id)) cf_parse_fail (d);
            unsigned value = cf_digit (*id) ? *id-'0'+26 : *id-'a';
            id++;
            if (value > (UINT32_MAX-index)/weight) cf_parse_fail (d);
            index += value*weight;
            unsigned t = k <= bias ? 1 : k >= bias+26 ? 26 : k-bias;
            if (value < t) break;
            if (weight > UINT32_MAX/(36-t)) cf_parse_fail (d);
            weight *= 36-t;
        }
        unsigned delta = (index-start)/(start ? 2 : 700);
        delta += delta/(count+1);
        bias = 0;
        while (delta > 455) { delta /= 35; bias += 36; }
        bias += 36*delta/(delta+38);
        if (index/(count+1) > 0x10ffff-n) cf_parse_fail (d);
        n += index/(count+1);
        if (n >= 0xd800 && n <= 0xdfff) cf_parse_fail (d);
        index %= count+1;
        memmove (points+index+1, points+index, (count-index)*sizeof *points);
        points[index++] = n;
        count++;
    }
    char *text = cf_space_for (d, 4*count+1), *out = text;
    for (unsigned i = 0; i < count; i++) {
        uint32_t c = points[i];
        if (c < 128) *out++ = c;
        else {
            if (c >= 65536) *out++ = 0xf0 | (c >> 18);
            if (c >= 2048) *out++ = c >= 65536 ? 0x80 | ((c >> 12) & 63) : 0xe0 | (c >> 12);
            *out++ = c >= 2048 ? 0x80 | ((c >> 6) & 63) : 0xc0 | (c >> 6);
            *out++ = 0x80 | (c & 63);
        }
    }
    *out = 0;
    return text;
}

static cf_string cf_rust_path (cf_parser *, int);

static cf_string
cf_rust_const (cf_parser *d)
{
    if (cf_take (d, "p")) return "_";
    char code = *d->p;
    cf_string type_name = cf_rust_path (d, 1);
    int neg = cf_take (d, "n");
    cf_string start = d->p;
    while (cf_digit (*d->p) || cf_one_of (*d->p, "abcdef")) d->p++;
    size_t n = d->p-start;
    if (!n) cf_parse_fail (d);
    cf_need (d, "_");
    unsigned long long v = strtoull (start, NULL, 16);
    cf_string value;
    if (code == 'b' && v <= 1) value = v ? "true" : "false";
    else if (code == 'c' && v >= 32 && v < 127) value = cf_fmt (d, "'%c'", (int)v);
    else if (n > 16) value = cf_fmt (d, "0x%.*s", (int)n, start);
    else value = cf_fmt (d, "%s%llu", neg ? "-" : "", v);
    return d->opt.verbose ? cf_fmt (d, "%s: %s", value, type_name) : value;
}

static cf_string
cf_rust_path (cf_parser *d, int as_type)
{
    static cf_string const types[] = {
        "i8","bool","char","f64","str","f32",NULL,"u8","isize","usize",
        NULL,"i32","u32","i128","u128","_",NULL,NULL,"i16","u16","()",
        "...",NULL,"i64","u64","!"
    };
    cf_descend (d);
    char c = cf_read_char (d);
    cf_string s;
    if (c == 'C' || c == 'N') {
        char ns = 0;
        cf_string parent = "";
        if (c == 'N') {
            ns = cf_read_char (d);
            if (!cf_lower (ns) && !cf_upper (ns)) cf_parse_fail (d);
            parent = cf_rust_path (d, as_type);
        }
        unsigned long long index = cf_rust_index (d);
        int unicode = cf_take (d, "u");
        int len = cf_number (d);
        cf_take (d, "_");
        if (len > d->end - d->p) cf_parse_fail (d);
        for (int i = 0; i < len; i++)
            if (!cf_digit (d->p[i]) && !cf_lower (d->p[i]) && !cf_upper (d->p[i]) && d->p[i] != '_')
                cf_parse_fail (d);
        cf_string id = cf_fmt (d, "%.*s", len, d->p);
        d->p += len;
        if (unicode) id = cf_rust_unicode (d, id);
        if (!ns) s = d->opt.verbose ? cf_fmt (d, "%s[%llx]", id, index) : id;
        else if (cf_upper (ns))
            s = cf_fmt (d, "%s::{%s%s%s#%llu}", parent,
                     ns == 'C' ? "closure" : ns == 'S' ? "shim" : cf_fmt (d, "%c", ns),
                     *id ? ":" : "", id, index);
        else s = *id ? cf_fmt (d, "%s::%s", parent, id) : parent;
    } else if (c == 'I') {
        cf_string parent = cf_rust_path (d, as_type), args = "";
        while (!cf_take (d, "E")) args = cf_join_arg (d, args, cf_rust_path (d, 1));
        s = cf_fmt (d, "%s%s<%s>", parent, as_type ? "" : "::", args);
    } else if (c == 'B') {
        /* A backreference is an offset into the path after _R. */
        size_t here = d->p-1-d->rust_base;
        uint64_t pos = cf_rust_number (d);
        if (pos >= here) cf_parse_fail (d);
        cf_string resume = d->p;
        d->p = d->rust_base + pos;
        s = cf_rust_path (d, as_type);
        if (d->p > d->rust_base+here) cf_parse_fail (d);
        d->p = resume;
    } else if (cf_one_of (c, "MXY")) {
        if (c != 'Y') {
            cf_rust_index (d);
            cf_rust_path (d, 0);
        }
        cf_string self = cf_rust_path (d, 1);
        s = c == 'M' ? cf_fmt (d, "<%s>", self)
                     : cf_fmt (d, "<%s as %s>", self, cf_rust_path (d, 1));
    } else if (as_type && c == 'A') {
        cf_string elem = cf_rust_path (d, 1);
        s = cf_fmt (d, "[%s; %s]", elem, cf_rust_const (d));
    } else if (as_type && c == 'K') s = cf_rust_const (d);
    else if (as_type && c == 'L') {
        if (cf_rust_number (d)) cf_parse_fail (d);
        s = "'_";
    } else if (as_type && c == 'F') {
        cf_string args = "", prefix = cf_take (d, "U") ? "unsafe " : "";
        while (!cf_take (d, "E")) args = cf_join_arg (d, args, cf_rust_path (d, 1));
        cf_string ret = cf_rust_path (d, 1);
        s = cf_fmt (d, "%sfn(%s)%s%s", prefix, args, strcmp (ret, "()") ? " -> " : "",
                 strcmp (ret, "()") ? ret : "");
    } else if (as_type && cf_lower (c) && types[c-'a']) s = types[c-'a'];
    else if (as_type && cf_one_of (c, "RQPOS")) {
        if (cf_one_of (c, "RQ") && cf_take (d, "L") && cf_rust_number (d)) cf_parse_fail (d);
        cf_string form = c == 'R' ? "&%s" : c == 'Q' ? "&mut %s" : c == 'P' ?
                   "*const %s" : c == 'O' ? "*mut %s" : "[%s]";
        s = cf_fmt (d, form, cf_rust_path (d, 1));
    } else if (as_type && c == 'T') {
        cf_string args = "";
        int count = 0;
        while (!cf_take (d, "E")) { args = cf_join_arg (d, args, cf_rust_path (d, 1)); count++; }
        s = cf_fmt (d, "(%s%s)", args, count == 1 ? "," : "");
    } else cf_parse_fail (d);
    d->depth--;
    return s;
}

static cf_string
cf_decode (cf_parser *d, cf_string input, struct cf_options opt)
{
    d->steps = d->lambda = 0;
    d->last_name = NULL;
    d->opt = opt;
    d->sep = opt.style == CF_JAVA ? "." : "::";
    d->argbase = d->nargs = d->nsub = d->depth = d->nelements = d->expanding = 0;
    d->p = input;
    d->end = input + strlen (input);
    if (opt.style == CF_NONE) return input;
    if (opt.style == CF_GNAT) return cf_ada (d);
    if (opt.style == CF_DLANG || (opt.style == CF_AUTO && !strncmp (input, "_D", 2)))
        return cf_dlang (d);
    if (opt.style == CF_RUST || opt.style == CF_AUTO) {
        if (cf_take (d, "_R")) {
            d->rust_base = d->p;
            cf_string path = cf_rust_path (d, 0);
            if (cf_upper (*d->p)) cf_rust_path (d, 0);
            if (*d->p && *d->p != '.') cf_parse_fail (d);
            return path;
        }
        if (opt.style == CF_RUST || (!strncmp (input, "_ZN", 3) && strstr (input, "17h")))
            return cf_rust_legacy (d);
    }
    if (opt.limit && d->end-input > 1024) cf_parse_fail (d);
    return cf_itanium (d);
}

BOS_SHARED int
cf_style (struct cf_options *opt, cf_string name)
{
    static cf_string const styles[] = {"auto","gnu-v3","java","gnat","dlang","rust","none",NULL};
    if (!name) return 1;
    for (int i = 0; styles[i]; i++)
        if (!strcmp (styles[i], name)) {
            opt->style = i;
            return 1;
        }
    return 0;
}

BOS_SHARED void
cf_clear (cf_parser *d)
{
    while (d->pool) {
        struct cf_block *b = d->pool;
        d->pool = b->prev;
        free (b);
    }
    d->allocated = 0;
}

BOS_SHARED cf_string
cf_render (cf_parser *d, cf_string raw, struct cf_options opt, enum cf_mode mode)
{
    if (!*raw && mode != CF_FILTER) return raw;
    if (setjmp (d->reject)) {
        if (opt.style == CF_AUTO && !strncmp (raw, "_ZN", 3) && strstr (raw, "17h")) {
            opt.style = CF_GNU;
            return cf_render (d, raw, opt, mode);
        }
        return raw;
    }
    cf_string input = raw, suffix = NULL;
    size_t dots = 0;
    if (mode == CF_FILTER) {
        dots = *raw == '.';
        input += cf_one_of (*raw, ".$");
        if (opt.strip && *input == '_') input++;
    } else if (mode == CF_BFD) {
        dots = strspn (raw, ".");
        input += dots;
        suffix = strchr (input, '@');
        if (suffix) {
            size_t n = suffix - input;
            char *core = cf_space_for (d, n + 1);
            memcpy (core, input, n);
            core[n] = 0;
            input = core;
        }
    }
    cf_string result = cf_decode (d, input, opt);
    if (dots || suffix)
        return cf_fmt (d, "%.*s%s%s", (int)dots, raw, result, suffix ? suffix : "");
    return result;
}
#endif
#endif
