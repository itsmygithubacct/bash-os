/* SPDX-License-Identifier: MIT */
#include <config.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <sys/stat.h>
#include <ctype.h>
#include <stdarg.h>
#include <setjmp.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "run-apart.h"

/* Itanium C++ ABI, section 5.1. Each parse owns its substitutions and a
   bounded string arena. Invalid grammar, excessive expansion and allocation
   failure all have the same result: preserve the original token. */
enum style { AUTO, GNU, JAVA, GNAT, DLANG, RUST, NONE };
struct options {
    enum style style;
    int strip, params, verbose, types, limit;
};
typedef const char *Str;
struct block {
    struct block *prev;
    size_t left;
    char bytes[];
};
typedef struct {
    Str p, end, sep, rust_base;
    unsigned steps;
    struct options opt;
    jmp_buf reject;
    struct block *pool;
    size_t allocated;
    int depth, nsub, nargs, argbase;
    short param[4096];
    Str sub[4096], args[512], elements[1024];
    int first[512], count[512], nelements, expanding, element, width;
} Parser;

static void parse_fail (Parser *d) __attribute__((noreturn));
static void parse_fail (Parser *d) { longjmp (d->reject, 1); }

static char *
space_for (Parser *d, size_t n)
{
    struct block *b = d->pool;
    if (!b || b->left < n) {
        size_t size = n < 8192 ? 8192 : n;
        if (size > 4*1024*1024 - d->allocated) parse_fail (d);
        b = malloc (sizeof *b + size);
        if (!b) parse_fail (d);
        b->prev = d->pool;
        d->pool = b;
        d->allocated += size;
        b->left = size;
    }
    b->left -= n;
    return b->bytes + b->left;
}

static Str
fmt (Parser *d, Str format, ...)
{
    va_list a, copy;
    va_start (a, format);
    va_copy (copy, a);
    int n = vsnprintf (NULL, 0, format, copy);
    va_end (copy);
    if (n < 0) parse_fail (d);
    char *s = space_for (d, (size_t)n + 1);
    vsnprintf (s, (size_t)n + 1, format, a);
    va_end (a);
    return s;
}

static int cf_digit (char c) { return c >= '0' && c <= '9'; }
static int cf_lower (char c) { return c >= 'a' && c <= 'z'; }
static int cf_upper (char c) { return c >= 'A' && c <= 'Z'; }
static int one_of (char c, Str set) { return c && strchr (set, c) != NULL; }
static int
take (Parser *d, Str s)
{
    size_t n = strlen (s);
    if (strncmp (d->p, s, n)) return 0;
    d->p += n;
    return 1;
}
static void need (Parser *d, Str s) { if (!take (d, s)) parse_fail (d); }
static char read_char (Parser *d) { if (!*d->p) parse_fail (d); return *d->p++; }
/* Keep a stack and work bound even with -r. Replaying parameter packs or
   following Rust backreferences can otherwise multiply the parse cost. */
static void
descend (Parser *d)
{
    if (++d->depth > 1024 || ++d->steps > 65536) parse_fail (d);
}

static int
number (Parser *d)
{
    int n = 0;
    if (!cf_digit (*d->p)) parse_fail (d);
    do {
        if (n > 1000000) parse_fail (d);
        n = 10*n + *d->p++ - '0';
    } while (cf_digit (*d->p));
    return n;
}

static Str
source_name (Parser *d)
{
    int n = number (d);
    if (!n || n > d->end - d->p) parse_fail (d);
    Str s = d->p;
    d->p += n;
    if (n >= 11 && !strncmp (s, "_GLOBAL_", 8) && one_of (s[8], "._$") && s[9] == 'N')
        return "(anonymous namespace)";
    return fmt (d, "%.*s", n, s);
}

static Str
remember (Parser *d, Str s)
{
    if (d->nsub >= 4096) parse_fail (d);
    d->param[d->nsub] = -1;
    d->sub[d->nsub++] = s;
    return s;
}

static Str
substitution (Parser *d)
{
    need (d, "S");
    char c = *d->p;
    if (cf_lower (c)) {
        d->p++;
        int full = (d->opt.verbose && d->opt.style != JAVA) || one_of (*d->p, "CD");
        switch (c) {
        case 't': return "std";
        case 'a': return "std::allocator";
        case 'b': return "std::basic_string";
        case 's': return full ? "std::basic_string<char, std::char_traits<char>, std::allocator<char> >" : "std::string";
        case 'i': return full ? "std::basic_istream<char, std::char_traits<char> >" : "std::istream";
        case 'o': return full ? "std::basic_ostream<char, std::char_traits<char> >" : "std::ostream";
        case 'd': return full ? "std::basic_iostream<char, std::char_traits<char> >" : "std::iostream";
        default: parse_fail (d);
        }
    }
    int index = 0;
    if (!take (d, "_")) {
        do {
            c = read_char (d);
            if (index > 4096 || !(cf_digit (c) || cf_upper (c))) parse_fail (d);
            index = index*36 + (cf_digit (c) ? c-'0' : c-'A'+10);
        } while (!take (d, "_"));
        index++;
    }
    if (index >= d->nsub) parse_fail (d);
    /* A substituted template parameter names a slot in the current
       template, even if its first use was inside a local function. */
    int i = d->param[index];
    if (i >= 0 && i+d->argbase < d->nargs && d->count[i+d->argbase] < 0)
        return d->args[i+d->argbase];
    return d->sub[index];
}

struct op { char code[3]; Str text; int arity; };
static const struct op operators[] = {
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

static const struct op *
operator_code (Parser *d)
{
    for (const struct op *o = operators; o->text; o++)
        if (take (d, o->code)) return o;
    parse_fail (d);
}

static Str parse_type (Parser *);
struct name_info;
static Str parse_name (Parser *, struct name_info *);
static Str parameters (Parser *, int);
static Str encoding (Parser *, int);
static Str expression (Parser *);
static Str template_args (Parser *, int, int);

static Str
join_arg (Parser *d, Str list, Str arg)
{
    return *list && *arg ? fmt (d, "%s, %s", list, arg) : (*list ? list : arg);
}

static Str
literal (Parser *d)
{
    if (take (d, "_Z")) {
        Str s = encoding (d, 1);
        need (d, "E");
        return s;
    }
    char code = *d->p;
    Str t = parse_type (d);
    int neg = take (d, "n");
    Str start = d->p;
    while (*d->p && *d->p != 'E') d->p++;
    Str v = fmt (d, "%s%.*s", neg ? "-" : "", (int)(d->p-start), start);
    need (d, "E");
    if (!*v) {
        if (strcmp (t, "decltype(nullptr)")) parse_fail (d);
        return t;
    }
    if (code == 'b' && one_of (*v, "01") && !v[1]) return *v == '1' ? "true" : "false";
    if (one_of (code, "ijlmxy")) {
        Str suffix[] = {"","u","l","ul","ll","ull"};
        Str keys = "ijlmxy";
        return fmt (d, "%s%s", v, suffix[strchr (keys, code)-keys]);
    }
    return fmt (d, one_of (code, "defg") ? "(%s)[%s]" : "(%s)%s", t, v);
}

static Str
expression (Parser *d)
{
    descend (d);
    Str s;
    if (take (d, "L")) s = literal (d);
    else if (*d->p == 'T') s = parse_type (d);
    else if (take (d, "sr")) {
        Str scope;
        if (cf_digit (*d->p)) {
            /* An unresolved identifier is not a substitutable type. */
            scope = "";
            do {
                Str id = source_name (d);
                scope = *scope ? fmt (d, "%s%s%s", scope, d->sep, id) : id;
                if (take (d, "I")) scope = fmt (d, "%s%s", scope, template_args (d, 0, 0));
            } while (cf_digit (*d->p));
            if (*d->p == 'E' && cf_digit (d->p[1])) {
                d->p++;
                scope = fmt (d, "%s%s%s", scope, d->sep, parse_name (d, NULL));
            }
            s = scope;
        } else {
            scope = parse_type (d);
            s = fmt (d, "%s%s%s", scope, d->sep, parse_name (d, NULL));
        }
    } else if (take (d, "cl")) {
        Str target, args = "";
        if (take (d, "L_Z")) {
            target = parse_name (d, NULL);
            if (*d->p != 'E') parameters (d, 1);
            need (d, "E");
        } else target = expression (d);
        while (!take (d, "E")) args = join_arg (d, args, expression (d));
        s = fmt (d, "%s(%s)", target, args);
    }
    else if (take (d, "fp")) {
        int i = cf_digit (*d->p) ? number (d)+2 : 1;
        need (d, "_");
        s = fmt (d, "{parm#%d}", i);
    } else {
        char second = *d->p ? d->p[1] : 0;
        const struct op *o = operator_code (d);
        if (!o->arity) parse_fail (d);
        Str a = second == 't' && one_of (o->code[0], "sa") ? parse_type (d) : expression (d);
        if (o->arity == 1) s = fmt (d, "%s%s(%s)", o->text,
                                    !strcmp (o->text, "sizeof") ? " " : "", a);
        else {
            Str b = expression (d);
            s = fmt (d, "(%s)%s(%s)", a, o->text, b);
            if (!strcmp (o->text, ">")) s = fmt (d, "(%s)", s);
            if (o->arity == 3) s = fmt (d, "%s : (%s)", s, expression (d));
        }
    }
    d->depth--;
    return s;
}

static Str
template_args (Parser *d, int save, int pack)
{
    descend (d);
    Str list = "";
    int count = 0, base = d->nargs, space = 0;
    while (!take (d, "E")) {
        Str arg;
        int first = d->nelements, is_pack = *d->p == 'J';
        if (take (d, "X")) {
            arg = expression (d);
            need (d, "E");
        } else if (take (d, "L")) arg = literal (d);
        else if (take (d, "J") || take (d, "I")) arg = template_args (d, 0, save ? 2 : 1);
        else arg = parse_type (d);
        space = *arg && arg[strlen(arg)-1] == '>';
        if (pack == 2) {
            if (d->nelements >= 1024) parse_fail (d);
            d->elements[d->nelements++] = arg;
        }
        if (save) {
            if (base + count >= 512) parse_fail (d);
            d->nargs = base+count+1;
            d->args[base+count] = arg;
            d->first[base+count] = first;
            d->count[base+count] = is_pack ? d->nelements-first : -1;
        }
        count++;
        list = join_arg (d, list, arg);
    }
    d->depth--;
    if (pack) return list;
    return fmt (d, "<%s%s>", list, space ? " " : "");
}

static Str
parameters (Parser *d, int nested)
{
    Str list = "";
    int count = 0;
    while (*d->p && !one_of (*d->p, ".E") &&
           !(nested && one_of (*d->p, "RO") && d->p[1] == 'E')) {
        list = join_arg (d, list, parse_type (d));
        count++;
    }
    if (!count) parse_fail (d);
    return fmt (d, "(%s)", !strcmp (list, "void") ? "" : list);
}

static Str
qualifiers (Parser *d)
{
    Str s = "";
    while (one_of (*d->p, "rVK")) {
        char c = *d->p++;
        s = fmt (d, " %s%s", c == 'K' ? "const" : c == 'V' ? "volatile" : "restrict", s);
    }
    return s;
}

/* Only a function template encodes its return type. Constructors and
   conversions are exceptions. The cv/ref suffix belongs after the params. */
struct name_info { Str suffix; int returns; };

static Str
parse_name (Parser *d, struct name_info *fn)
{
    descend (d);
    Str prefix = "", last = "", suffix = "";
    int nested = take (d, "N"), returns = 0;
    if (nested) {
        suffix = qualifiers (d);
        if (take (d, "R")) suffix = fmt (d, "%s &", suffix);
        else if (take (d, "O")) suffix = fmt (d, "%s &&", suffix);
    } else if (take (d, "Z")) {
        prefix = encoding (d, 2);
        need (d, "E");
        Str part = take (d, "s") ? "string literal" : parse_name (d, fn);
        if (take (d, "_")) {
            int extended = take (d, "_");
            number (d);
            if (extended) need (d, "_");
        }
        d->depth--;
        return fmt (d, "%s%s%s", prefix, d->sep, part);
    } else if (take (d, "St")) prefix = "std";

    do {
        Str part;
        int subst = 0, special = 0;
        if (*d->p == 'S') {
            if (*prefix) parse_fail (d);
            part = substitution (d);
            subst = 1;
        } else if (cf_digit (*d->p)) part = source_name (d);
        else if (*d->p == 'L' && cf_digit (d->p[1])) {
            d->p++;
            part = source_name (d);
        } else if (one_of (*d->p, "CD") && one_of (d->p[1], *d->p == 'C' ? "12345" : "01245") && *last) {
            part = fmt (d, "%s%s", *d->p == 'D' ? "~" : "", last);
            d->p += 2;
            special = 1;
        } else if (take (d, "cv")) {
            part = fmt (d, "operator %s", parse_type (d));
            special = 1;
        } else if (take (d, "li")) part = fmt (d, "operator\"\" %s", source_name (d));
        else if (take (d, "Ul")) {
            Str args = parameters (d, 1);
            need (d, "E");
            int id = cf_digit (*d->p) ? number (d)+2 : 1;
            need (d, "_");
            part = fmt (d, "{lambda%s#%d}", args, id);
        } else if (take (d, "Ut")) {
            int id = cf_digit (*d->p) ? number (d)+2 : 1;
            need (d, "_");
            part = fmt (d, "{unnamed type#%d}", id);
        } else if (take (d, "DC")) {
            part = "";
            while (!take (d, "E")) part = join_arg (d, part, source_name (d));
            part = fmt (d, "[%s]", part);
        } else {
            Str op = operator_code (d)->text;
            part = fmt (d, "operator%s%s", cf_lower (*op) ? " " : "", op);
        }

        last = part;
        if (subst) {
            Str end = part + strcspn (part, "<");
            for (Str q = part; q < end; q++) if (*q == ':') last = q+1;
            last = fmt (d, "%.*s", (int)(end-last), last);
        }
        prefix = *prefix ? fmt (d, "%s%s%s", prefix, d->sep, part) : part;
        while (take (d, "B")) {
            prefix = fmt (d, "%s[abi:%s]", prefix, source_name (d));
            subst = 0;
        }
        returns = 0;
        if (take (d, "I")) {
            if (!subst) remember (d, prefix);
            int prior = d->nargs;
            Str args = template_args (d, fn != NULL, 0);
            if (nested && *d->p != 'E') d->nargs = prior;
            returns = !special;
            if (d->opt.style == JAVA && !strcmp (prefix, "JArray"))
                prefix = fmt (d, "%.*s[]", (int)strlen(args)-2, args+1);
            else prefix = fmt (d, "%s%s%s", prefix, *prefix && prefix[strlen(prefix)-1] == '<' ? " " : "", args);
            subst = 0;
        }
        if (nested && subst && *d->p == 'E') parse_fail (d);
        if (!nested || take (d, "E")) break;
        if (!subst) remember (d, prefix);
    } while (1);
    if (fn) *fn = (struct name_info){suffix, returns};
    d->depth--;
    return prefix;
}

/* Insert a pointer or reference into a previously decoded declarator. */
static Str
decorate (Parser *d, Str t, Str mark)
{
    /* Parentheses inside template arguments belong to the argument, not
       to the outer type. Look only at top-level declarators. */
    Str slot = NULL;
    int level = 0;
    for (Str p = t; *p; p++) {
        if (*p == '<') level++;
        if (*p == '>' && level) level--;
        if (!level && *p == ' ' && one_of (p[1], "([")) {
            slot = p;
            break;
        }
    }
    if (slot && slot[1] == '[') {
        if (*mark == ' ' && (cf_digit (slot[2]) || slot[2] == ']')) {
            size_t n = slot-t, len = strlen (mark);
            if (n >= len && !strncmp (slot-len, mark, len)) return t;
            return fmt (d, "%.*s%s%s", (int)n, t, mark, slot);
        }
        if ((one_of (*mark, "*&") || strstr (mark, "::*")) &&
            (cf_digit (slot[2]) || slot[2] == ']'))
            return fmt (d, "%.*s (%s)%s", (int)(slot-t), t, mark, slot);
        slot = NULL;
    }
    if (slot && one_of (slot[2], "*&")) {
        Str close = strchr (slot+2, ')');
        if (close && slot[2] == '&' && *mark == '&') {
            if (slot[3] == '&' && !mark[1])
                return fmt (d, "%.*s%s", (int)(slot+3-t), t, close);
            return t;
        }
        if (close) return fmt (d, "%.*s%s%s", (int)(close-t), t, mark, close);
    }
    if (*mark == '&' && *t && t[strlen(t)-1] == '&') {
        size_t n = strlen (t);
        if (n > 1 && t[n-2] == '&' && !mark[1])
            return fmt (d, "%.*s", (int)n-1, t);
        return t;
    }
    if (one_of (*mark, "*&") || strstr (mark, "::*")) {
        if (slot && !strstr (t, "(anonymous namespace)"))
            return fmt (d, "%.*s (%s)%s", (int)(slot-t), t, mark, slot+1);
    }
    return fmt (d, "%s%s%s", t, strstr (mark, "::*") ? " " : "", mark);
}

static Str
builtin_type (char c, int java)
{
    static Str const types[] = {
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

static Str
parse_type (Parser *d)
{
    int java = d->opt.style == JAVA, add = 1, param = -1;
    Str t = builtin_type (*d->p, java);
    if (t) { d->p++; return t; }
    descend (d);
    char c = *d->p;
    if (one_of (c, "rVK")) {
        Str q = qualifiers (d);
        int function = *d->p == 'F';
        t = decorate (d, parse_type (d), q);
        if (function) d->nsub--;
    } else if (one_of (c, "PROCG")) {
        d->p++;
        Str base = parse_type (d);
        Str mark = c == 'P' ? (java ? "" : "*") : c == 'R' ? "&" :
                   c == 'O' ? "&&" : c == 'C' ? " _Complex" : " _Imaginary";
        t = decorate (d, base, mark);
    } else if (take (d, "M")) {
        Str owner = parse_type (d);
        t = decorate (d, parse_type (d), fmt (d, "%s::*", owner));
    } else if (take (d, "F")) {
        take (d, "Y");
        Str result = parse_type (d);
        Str args = parameters (d, 1);
        Str ref = take (d, "R") ? " &" : take (d, "O") ? " &&" : "";
        need (d, "E");
        t = fmt (d, "%s %s%s", result, args, ref);
    } else if (take (d, "A")) {
        Str len = *d->p == '_' ? "" : cf_digit (*d->p) ? fmt (d, "%d", number (d)) : expression (d);
        need (d, "_");
        Str base = parse_type (d), slot = strstr (base, " [");
        if (slot) t = fmt (d, "%.*s [%s]%s", (int)(slot-base), base, len, slot+1);
        else if ((slot = strstr (base, "(*") ) && (slot = strchr (slot, ')')))
            t = fmt (d, "%.*s [%s]%s", (int)(slot-base), base, len, slot);
        else t = fmt (d, "%s [%s]", base, len);
    } else if (take (d, "T")) {
        int i = cf_digit (*d->p) ? number (d)+1 : 0;
        need (d, "_");
        param = i;
        i += d->argbase;
        if (i >= d->nargs) parse_fail (d);
        t = d->args[i];
        if (d->count[i] >= 0) {
            int index = d->expanding ? d->element : 0;
            if (d->expanding) {
                if (d->width >= 0 && d->width != d->count[i]) parse_fail (d);
                d->width = d->count[i];
            }
            t = d->count[i] ? d->elements[d->first[i]+index] : "";
        }
        if (take (d, "I")) {
            remember (d, t);
            param = -1;
            t = fmt (d, "%s%s", t, template_args (d, 0, 0));
        }
    } else if (c == 'S' && d->p[1] != 't') {
        t = substitution (d);
        if (take (d, "I")) t = fmt (d, "%s%s", t, template_args (d, 0, 0));
        else add = 0;
    } else if (take (d, "u")) t = source_name (d);
    else if (c == 'U' && !one_of (d->p[1], "lt")) {
        d->p++;
        Str attr = source_name (d);
        if (take (d, "I")) attr = fmt (d, "%s%s", attr, template_args (d, 0, 0));
        t = fmt (d, "%s %s", parse_type (d), attr);
    } else if (take (d, "D")) {
        add = 0;
        switch (read_char (d)) {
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
            int width = number (d);
            if (width == 16 && take (d, "b")) t = "std::bfloat16_t";
            else if (take (d, "x")) t = fmt (d, "_Float%dx", width);
            else {
                need (d, "_");
                t = fmt (d, "_Float%d", width);
            }
            break;
        }
        case 'o': t = fmt (d, "%s noexcept", parse_type (d)); add = 1; break;
        case 'v': {
            int width = number (d);
            need (d, "_");
            t = fmt (d, "%s __vector(%d)", parse_type (d), width);
            add = 1;
            break;
        }
        case 'T': case 't':
            t = fmt (d, "decltype (%s)", expression (d));
            need (d, "E");
            add = 1;
            break;
        case 'p': {
            /* Replay the pattern for each pack element. A pattern contributes
               the same substitution slots regardless of the pack length. */
            if (d->expanding) parse_fail (d);
            Str pattern = d->p;
            int base = d->nsub;
            d->expanding = 1;
            d->width = -1;
            t = "";
            for (d->element = 0; ; d->element++) {
                d->p = pattern;
                d->nsub = base;
                Str item = parse_type (d);
                if (d->width < 0) t = fmt (d, "(%s)...", item);
                else if (d->width) t = join_arg (d, t, item);
                if (d->element+1 >= d->width) break;
            }
            d->expanding = 0;
            add = 1;
            break;
        }
        default: parse_fail (d);
        }
    } else if (cf_digit (c) || one_of (c, "NZSUpq"))
        t = parse_name (d, NULL);
    else parse_fail (d);
    d->depth--;
    if (add) {
        remember (d, t);
        d->param[d->nsub-1] = param;
    }
    return t;
}

static void
offset (Parser *d)
{
    take (d, "n");
    number (d);
    need (d, "_");
}

static void
adjustment (Parser *d)
{
    int virt = take (d, "v");
    if (!virt) need (d, "h");
    offset (d);
    if (virt) offset (d);
}

static Str
encoding (Parser *d, int params)
{
    static const struct { Str code, desc; } special[] = {
        {"TV","vtable for "},{"TT","VTT for "},{"TI","typeinfo for "},
        {"TS","typeinfo name for "},{"TF","typeinfo fn for "},
        {"TJ","java Class for "},{"GV","guard variable for "},
        {"TH","TLS init function for "},{"TW","TLS wrapper function for "},
        {"GTt","transaction clone for "},{"GTn","non-transaction clone for "},
        {"GA","hidden alias for "},{NULL,NULL}
    };
    descend (d);
    int saved = d->nargs, outer = d->argbase;
    Str result = NULL;
    for (int i = 0; special[i].code; i++) {
        if (take (d, special[i].code)) {
            Str target = i < 6 ? parse_type (d) : i < 9 ? parse_name (d, NULL) : encoding (d, 1);
            result = fmt (d, "%s%s", special[i].desc, target);
            break;
        }
    }
    if (!result && take (d, "TC")) {
        Str derived = parse_type (d);
        offset (d);
        result = fmt (d, "construction vtable for %s-in-%s", parse_type (d), derived);
    } else if (!result && take (d, "GR")) {
        Str target = parse_name (d, NULL);
        int id = cf_digit (*d->p) ? number (d) : 0;
        result = fmt (d, "reference temporary #%d for %s", id, target);
    } else if (!result && take (d, "GT")) {
        read_char (d);
        result = fmt (d, "transaction clone for %s", encoding (d, 1));
    } else if (!result && take (d, "T")) {
        int cov = take (d, "c");
        Str kind = cov ? "covariant return" : *d->p == 'v' ? "virtual" : "non-virtual";
        adjustment (d);
        if (cov) adjustment (d);
        result = fmt (d, "%s thunk to %s", kind, encoding (d, 1));
    } else if (!result) {
        struct name_info fn = {"", 0};
        result = parse_name (d, &fn);
        if (d->nargs > saved) d->argbase = saved;
        if (params && *d->p == '.') parse_fail (d);
        if (params && *d->p && *d->p != 'E') {
            int has_return = take (d, "J") || fn.returns;
            Str ret = has_return ? parse_type (d) : "";
            /* Both the function type and its argument list contribute to
               the nesting of the displayed signature. */
            descend (d);
            descend (d);
            Str args = parameters (d, 0);
            d->depth -= 2;
            result = fmt (d, "%s%s%s", result, args, fn.suffix);
            if (*ret && params != 2) result = d->opt.style == JAVA ? fmt (d, "%s%s", result, ret)
                                                    : fmt (d, "%s %s", ret, result);
        } else if (params && *fn.suffix) result = fmt (d, "%s%s", result, fn.suffix);
    }
    d->argbase = outer;
    d->nargs = saved;
    d->depth--;
    return result;
}

static Str
itanium (Parser *d)
{
    Str intro = "";
    int params = d->opt.params;
    if (take (d, "_GLOBAL_")) {
        if (!one_of (*d->p, "._$")) parse_fail (d);
        d->p++;
        if (take (d, "I_")) intro = "global constructors keyed to ";
        else if (take (d, "D_")) intro = "global destructors keyed to ";
        else parse_fail (d);
        params = 1;
    }
    if (!take (d, "_Z")) {
        if (*intro) return fmt (d, "%s%s", intro, d->p);
        if (!d->opt.types || d->opt.style == JAVA) parse_fail (d);
        Str t = parse_type (d);
        if (params && *d->p) parse_fail (d);
        return t;
    }
    Str s = encoding (d, params);
    if (params) {
        while (*d->p == '.') {
            Str start = d->p++;
            if (!cf_lower (*d->p) && !cf_digit (*d->p) && *d->p != '_') parse_fail (d);
            while (cf_lower (*d->p) || cf_digit (*d->p) || *d->p == '_') d->p++;
            while (*d->p == '.' && cf_digit (d->p[1])) {
                d->p++;
                while (cf_digit (*d->p)) d->p++;
            }
            s = fmt (d, "%s [clone %.*s]", s, (int)(d->p-start), start);
        }
        if (*d->p) parse_fail (d);
    }
    return *intro ? fmt (d, "%s%s", intro, s) : s;
}

static Str
ada (Parser *d)
{
    static const struct { Str code, text; } ops[] = {
        {"Oadd","+"},{"Osubtract","-"},{"Omultiply","*"},{"Odivide","/"},
        {"Oexpon","**"},{"Oconcat","&"},{"Omod","mod"},{"Orem","rem"},
        {"Oeq","="},{"One","/="},{"Olt","<"},{"Ole","<="},{"Ogt",">"},
        {"Oge",">="},{"Oand","and"},{"Oor","or"},{"Oxor","xor"},
        {"Oabs","abs"},{"Onot","not"},{NULL,NULL}
    };
    take (d, "_ada_");
    Str orig = d->p, s = "";
    if (*orig == '<') return orig;
    for (;;) {
        Str start = d->p, part = NULL;
        if (cf_lower (*start)) {
            do d->p++; while (cf_lower (*d->p) || cf_digit (*d->p) ||
                (*d->p == '_' && (cf_lower (d->p[1]) || cf_digit (d->p[1]))));
            part = fmt (d, "%.*s", (int)(d->p-start), start);
        } else {
            for (int i = 0; ops[i].code; i++)
                if (take (d, ops[i].code)) { part = fmt (d, "\"%s\"", ops[i].text); break; }
        }
        if (!part) break;
        s = fmt (d, "%s%s%s", s, *s ? "." : "", part);
        if (take (d, "___elabb")) return fmt (d, "%s'Elab_Body", s);
        if (take (d, "___elabs")) return fmt (d, "%s'Elab_Spec", s);
        if (take (d, "___assign")) return fmt (d, "%s.\":=\"", s);
        if (take (d, "___size")) return fmt (d, "%s'Size", s);
        if (take (d, "___alignment")) return fmt (d, "%s'Alignment", s);
        if (take (d, "X")) while (one_of (*d->p, "nb")) d->p++;
        else if (!take (d, "TKB") && one_of (*d->p, "NP")) d->p++;
        if (!*d->p) return s;
        if (!take (d, "__") && !(take (d, ".") && cf_digit (*d->p))) break;
        if (cf_digit (*d->p)) {
            while (cf_digit (*d->p) || (*d->p == '_' && cf_digit (d->p[1]))) d->p++;
            if (!*d->p) return s;
            break;
        }
    }
    return fmt (d, "<%s>", orig);
}

static Str dtype (Parser *);

static Str
dcomponent (Parser *d)
{
    descend (d);
    Str id, end = NULL;
    if (cf_digit (*d->p)) {
        Str start = d->p;
        int n = number (d);
        if (n > d->end-d->p) parse_fail (d);
        end = d->p + n;
        d->p = start;
        id = source_name (d);
        if (strncmp (id, "__T", 3) && strncmp (id, "__U", 3)) {
            d->depth--;
            return !strcmp (id, "__ctor") ? "this" : !strcmp (id, "__dtor") ? "~this" : id;
        }
        d->p = end-n;
    }
    if (!take (d, "__T") && !take (d, "__U")) parse_fail (d);
    id = dcomponent (d);
    Str args = "";
    while (!take (d, "Z")) {
        Str value;
        if (take (d, "T")) value = dtype (d);
        else if (take (d, "V")) {
            char kind = *d->p;
            dtype (d);
            take (d, "i");
            int neg = take (d, "N");
            Str digits = d->p;
            while (cf_digit (*d->p)) d->p++;
            if (d->p == digits) parse_fail (d);
            if (kind == 'b') value = *digits == '1' ? "true" : "false";
            else value = fmt (d, "%s%.*s%s", neg ? "-" : "", (int)(d->p-digits),
                              digits, kind == 'k' ? "u" : kind == 'm' ? "uL" : kind == 'l' ? "L" : "");
        } else parse_fail (d);
        args = join_arg (d, args, value);
    }
    if (end && d->p != end) parse_fail (d);
    d->depth--;
    return fmt (d, "%s!(%s)", id, args);
}

static Str
dpath (Parser *d)
{
    Str path = dcomponent (d);
    while (cf_digit (*d->p) || !strncmp (d->p, "__T", 3) || !strncmp (d->p, "__U", 3)) {
        Str part = dcomponent (d);
        if (!strcmp (part, "__init")) return fmt (d, "initializer for %s", path);
        if (!strcmp (part, "__vtbl")) return fmt (d, "vtable for %s", path);
        if (!strcmp (part, "__Class")) return fmt (d, "ClassInfo for %s", path);
        if (!strcmp (part, "__Interface")) return fmt (d, "Interface for %s", path);
        path = fmt (d, "%s.%s", path, part);
    }
    return path;
}

static Str
dparams (Parser *d)
{
    if (!one_of (*d->p, "FUWVR")) parse_fail (d);
    d->p++;
    while (d->p[0] == 'N' && one_of (d->p[1], "abcdefijlm")) d->p += 2;
    Str args = "";
    while (!one_of (*d->p, "XYZ")) {
        Str prefix = take (d, "K") ? "ref " : take (d, "J") ? "out " :
                     take (d, "L") ? "lazy " : "";
        args = join_arg (d, args, fmt (d, "%s%s", prefix, dtype (d)));
    }
    char end = *d->p++;
    return fmt (d, "(%s%s)", args, end == 'Z' ? "" : end == 'Y' && *args ? ", ..." : "...");
}

static Str
dtype (Parser *d)
{
    static Str const simple[] = {
        "char","bool","creal","double","real","float","byte","ubyte","int",
        "ireal","uint","long","ulong","typeof(null)","ifloat","idouble",
        "cfloat","cdouble","short","ushort","wchar","void","dchar",NULL,NULL,NULL
    };
    descend (d);
    char c = read_char (d);
    Str s;
    if (cf_lower (c) && simple[c-'a']) s = simple[c-'a'];
    else if (one_of (c, "CSTE")) s = dpath (d);
    else if (c == 'D' || (c == 'P' && one_of (*d->p, "FUWVR"))) {
        Str params = dparams (d);
        s = fmt (d, "%s%s %s", dtype (d), params, c == 'D' ? "delegate" : "function");
    } else if (c == 'N' && take (d, "h")) s = fmt (d, "__vector(%s)", dtype (d));
    else if (c == 'z' && take (d, "i")) s = "cent";
    else if (c == 'z' && take (d, "k")) s = "ucent";
    else if (c == 'G') {
        int n = number (d);
        s = fmt (d, "%s[%d]", dtype (d), n);
    } else if (c == 'H') {
        Str key = dtype (d);
        s = fmt (d, "%s[%s]", dtype (d), key);
    } else {
        Str pattern = c == 'A' ? "%s[]" : c == 'P' ? "%s*" :
            c == 'x' ? "const(%s)" : c == 'y' ? "immutable(%s)" :
            c == 'O' ? "shared(%s)" : NULL;
        if (!pattern) parse_fail (d);
        s = fmt (d, pattern, dtype (d));
    }
    d->depth--;
    return s;
}

static Str
dlang (Parser *d)
{
    need (d, "_D");
    if (!strcmp (d->p, "main")) return "D main";
    Str path = dpath (d);
    for (;;) {
        Str q = "";
        if (take (d, "M")) {
            if (take (d, "O")) q = " shared";
            if (take (d, "x")) q = fmt (d, "%s const", q);
            else if (take (d, "y")) q = fmt (d, "%s immutable", q);
            else if (take (d, "Ng")) q = fmt (d, "%s inout", q);
        }
        if (one_of (*d->p, "FUWVR")) {
            path = fmt (d, "%s%s%s", path, dparams (d), q);
            if (cf_digit (*d->p)) {
                path = fmt (d, "%s.%s", path, dpath (d));
                continue;
            }
        } else if (take (d, "Z") && !*d->p) return path;
        dtype (d);
        if (*d->p) parse_fail (d);
        return path;
    }
}

static Str
rust_legacy (Parser *d)
{
    need (d, "_ZN");
    Str s = "";
    for (;;) {
        Str part = source_name (d);
        if (take (d, "E")) {
            if (strlen (part) != 17 || *part != 'h' || !*s) parse_fail (d);
            unsigned seen = 0;
            Str hex = "0123456789abcdef";
            for (int i = 1; i <= 16; i++) {
                Str pos = strchr (hex, part[i]);
                if (!pos) parse_fail (d);
                seen |= 1u << (pos-hex);
            }
            if (__builtin_popcount (seen) < 5 || (*d->p && *d->p != '.')) parse_fail (d);
            return d->opt.verbose ? fmt (d, "%s::%s", s, part) : s;
        }
        if (part[0] == '_' && part[1] == '$') part++;
        char *out = space_for (d, strlen (part)+1), *q = out;
        while (*part) {
            static const struct {Str code; char c;} escapes[] = {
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
                    if (v < 32 || v >= 128) parse_fail (d);
                    *q++ = v;
                    part += 5;
                } else *q++ = *part++;
            } else *q++ = *part++;
        }
        *q = 0;
        s = fmt (d, "%s%s%s", s, *s ? "::" : "", out);
    }
}

static uint64_t
rust_number (Parser *d)
{
    if (take (d, "_")) return 0;
    uint64_t n = 0;
    do {
        char c = read_char (d);
        if (!(cf_digit (c) || cf_lower (c) || cf_upper (c))) parse_fail (d);
        n = 62*n + (cf_digit (c) ? c-'0' : cf_lower (c) ? c-'a'+10 : c-'A'+36);
    } while (!take (d, "_"));
    return n+1;
}

static uint64_t
rust_index (Parser *d)
{
    return take (d, "s") ? rust_number (d)+1 : 0;
}

/* Rust v0 uses the Punycode algorithm of RFC 3492 with '_' as the
   delimiter. Keep code points separate until their positions are known. */
static Str
rust_unicode (Parser *d, Str id)
{
    uint32_t points[1024];
    unsigned n = 128, bias = 72, index = 0, count = 0;
    Str delim = strrchr (id, '_');
    if (strlen (id) > 1024) parse_fail (d);
    if (delim) {
        while (id < delim) points[count++] = *id++;
        id++;
    }
    if (!*id) parse_fail (d);
    while (*id) {
        unsigned start = index, weight = 1;
        for (unsigned k = 36; ; k += 36) {
            if (!cf_digit (*id) && !cf_lower (*id)) parse_fail (d);
            unsigned value = cf_digit (*id) ? *id-'0'+26 : *id-'a';
            id++;
            if (value > (UINT32_MAX-index)/weight) parse_fail (d);
            index += value*weight;
            unsigned t = k <= bias ? 1 : k >= bias+26 ? 26 : k-bias;
            if (value < t) break;
            if (weight > UINT32_MAX/(36-t)) parse_fail (d);
            weight *= 36-t;
        }
        unsigned delta = (index-start)/(start ? 2 : 700);
        delta += delta/(count+1);
        bias = 0;
        while (delta > 455) { delta /= 35; bias += 36; }
        bias += 36*delta/(delta+38);
        if (index/(count+1) > 0x10ffff-n) parse_fail (d);
        n += index/(count+1);
        if (n >= 0xd800 && n <= 0xdfff) parse_fail (d);
        index %= count+1;
        memmove (points+index+1, points+index, (count-index)*sizeof *points);
        points[index++] = n;
        count++;
    }
    char *text = space_for (d, 4*count+1), *out = text;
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

static Str rust_path (Parser *, int);

static Str
rust_const (Parser *d)
{
    if (take (d, "p")) return "_";
    char code = *d->p;
    Str type_name = rust_path (d, 1);
    int neg = take (d, "n");
    Str start = d->p;
    while (cf_digit (*d->p) || one_of (*d->p, "abcdef")) d->p++;
    size_t n = d->p-start;
    if (!n) parse_fail (d);
    need (d, "_");
    unsigned long long v = strtoull (start, NULL, 16);
    Str value;
    if (code == 'b' && v <= 1) value = v ? "true" : "false";
    else if (code == 'c' && v >= 32 && v < 127) value = fmt (d, "'%c'", (int)v);
    else if (n > 16) value = fmt (d, "0x%.*s", (int)n, start);
    else value = fmt (d, "%s%llu", neg ? "-" : "", v);
    return d->opt.verbose ? fmt (d, "%s: %s", value, type_name) : value;
}

static Str
rust_path (Parser *d, int as_type)
{
    static Str const types[] = {
        "i8","bool","char","f64","str","f32",NULL,"u8","isize","usize",
        NULL,"i32","u32","i128","u128","_",NULL,NULL,"i16","u16","()",
        "...",NULL,"i64","u64","!"
    };
    descend (d);
    char c = read_char (d);
    Str s;
    if (c == 'C' || c == 'N') {
        char ns = 0;
        Str parent = "";
        if (c == 'N') {
            ns = read_char (d);
            if (!cf_lower (ns) && !cf_upper (ns)) parse_fail (d);
            parent = rust_path (d, as_type);
        }
        unsigned long long index = rust_index (d);
        int unicode = take (d, "u");
        int len = number (d);
        take (d, "_");
        if (len > d->end - d->p) parse_fail (d);
        for (int i = 0; i < len; i++)
            if (!cf_digit (d->p[i]) && !cf_lower (d->p[i]) && !cf_upper (d->p[i]) && d->p[i] != '_')
                parse_fail (d);
        Str id = fmt (d, "%.*s", len, d->p);
        d->p += len;
        if (unicode) id = rust_unicode (d, id);
        if (!ns) s = d->opt.verbose ? fmt (d, "%s[%llx]", id, index) : id;
        else if (cf_upper (ns))
            s = fmt (d, "%s::{%s%s%s#%llu}", parent,
                     ns == 'C' ? "closure" : ns == 'S' ? "shim" : fmt (d, "%c", ns),
                     *id ? ":" : "", id, index);
        else s = *id ? fmt (d, "%s::%s", parent, id) : parent;
    } else if (c == 'I') {
        Str parent = rust_path (d, as_type), args = "";
        while (!take (d, "E")) args = join_arg (d, args, rust_path (d, 1));
        s = fmt (d, "%s%s<%s>", parent, as_type ? "" : "::", args);
    } else if (c == 'B') {
        /* A backreference is an offset into the path after _R. */
        size_t here = d->p-1-d->rust_base;
        uint64_t pos = rust_number (d);
        if (pos >= here) parse_fail (d);
        Str resume = d->p;
        d->p = d->rust_base + pos;
        s = rust_path (d, as_type);
        if (d->p > d->rust_base+here) parse_fail (d);
        d->p = resume;
    } else if (one_of (c, "MXY")) {
        if (c != 'Y') {
            rust_index (d);
            rust_path (d, 0);
        }
        Str self = rust_path (d, 1);
        s = c == 'M' ? fmt (d, "<%s>", self)
                     : fmt (d, "<%s as %s>", self, rust_path (d, 1));
    } else if (as_type && c == 'A') {
        Str elem = rust_path (d, 1);
        s = fmt (d, "[%s; %s]", elem, rust_const (d));
    } else if (as_type && c == 'K') s = rust_const (d);
    else if (as_type && c == 'L') {
        if (rust_number (d)) parse_fail (d);
        s = "'_";
    } else if (as_type && c == 'F') {
        Str args = "", prefix = take (d, "U") ? "unsafe " : "";
        while (!take (d, "E")) args = join_arg (d, args, rust_path (d, 1));
        Str ret = rust_path (d, 1);
        s = fmt (d, "%sfn(%s)%s%s", prefix, args, strcmp (ret, "()") ? " -> " : "",
                 strcmp (ret, "()") ? ret : "");
    } else if (as_type && cf_lower (c) && types[c-'a']) s = types[c-'a'];
    else if (as_type && one_of (c, "RQPOS")) {
        if (one_of (c, "RQ") && take (d, "L") && rust_number (d)) parse_fail (d);
        Str form = c == 'R' ? "&%s" : c == 'Q' ? "&mut %s" : c == 'P' ?
                   "*const %s" : c == 'O' ? "*mut %s" : "[%s]";
        s = fmt (d, form, rust_path (d, 1));
    } else if (as_type && c == 'T') {
        Str args = "";
        int count = 0;
        while (!take (d, "E")) { args = join_arg (d, args, rust_path (d, 1)); count++; }
        s = fmt (d, "(%s%s)", args, count == 1 ? "," : "");
    } else parse_fail (d);
    d->depth--;
    return s;
}

static Str
decode (Parser *d, Str input, struct options opt)
{
    d->steps = 0;
    d->opt = opt;
    d->sep = opt.style == JAVA ? "." : "::";
    d->argbase = d->nargs = d->nsub = d->depth = d->nelements = d->expanding = 0;
    d->p = input;
    d->end = input + strlen (input);
    if (opt.style == NONE) return input;
    if (opt.style == GNAT) return ada (d);
    if (opt.style == DLANG || (opt.style == AUTO && !strncmp (input, "_D", 2)))
        return dlang (d);
    if (opt.style == RUST || opt.style == AUTO) {
        if (take (d, "_R")) {
            d->rust_base = d->p;
            Str path = rust_path (d, 0);
            if (cf_upper (*d->p)) rust_path (d, 0);
            if (*d->p && *d->p != '.') parse_fail (d);
            return path;
        }
        if (opt.style == RUST || (!strncmp (input, "_ZN", 3) && strstr (input, "17h")))
            return rust_legacy (d);
    }
    if (opt.limit && d->end-input > 1024) parse_fail (d);
    return itanium (d);
}

static void
symbol (Parser *d, Str raw, struct options opt)
{
    if (setjmp (d->reject)) {
        if (opt.style == AUTO && !strncmp (raw, "_ZN", 3) && strstr (raw, "17h")) {
            opt.style = GNU;
            symbol (d, raw, opt);
        } else fputs (raw, stdout);
    } else {
        Str input = raw + one_of (*raw, ".$");
        if (opt.strip && *input == '_') input++;
        Str result = decode (d, input, opt);
        if (*raw == '.') putchar ('.');
        fputs (result, stdout);
    }
    while (d->pool) {
        struct block *b = d->pool;
        d->pool = b->prev;
        free (b);
    }
    d->allocated = 0;
}

static void
filt_usage (FILE *fp)
{
    fputs ("Usage: c++filt [options] [mangled names]\n"
           "  -_, --strip-underscore     Skip one initial underscore before decoding\n"
           "  -n, --no-strip-underscore  Keep the initial underscore (default)\n"
           "  -p, --no-params            Omit C++ function signatures\n"
           "  -i, --no-verbose           Use shorter names where possible\n"
           "  -R, --recurse-limit        Apply the usual input limit (default)\n"
           "  -r, --no-recurse-limit     Allow longer encodings\n"
           "  -t, --types                Recognize bare C++ types too\n"
           "  -s, --format=STYLE         none, auto, gnu-v3, java, gnat, dlang or rust\n"
           "  @FILE                      Insert arguments from FILE\n"
           "  -h, --help                 Print this summary\n"
           "  -v, --version              Print the binutils version\n"
           "With no arguments, filter symbols in text read from standard input.\n"
           "Unrecognized symbols pass through unchanged.\n", fp);
}

/* Response files can include other files. Bound both the recursion and the
   total work in case of repeated includes. All storage is child-local. */
struct words {
    WORD_LIST *head, **tail;
    size_t bytes, count;
};

static void
argument (struct words *w, char *arg, int depth)
{
    FILE *fp;
    if (depth > 64 || ++w->count > 100000) goto excessive;
    if (*arg != '@' || !(fp = fopen (arg+1, "r"))) {
        *w->tail = make_word_list (make_bare_word (arg), NULL);
        w->tail = &(*w->tail)->next;
        return;
    }
    struct stat st;
    if (!fstat (fileno (fp), &st) && S_ISDIR (st.st_mode)) {
        fputs ("c++filt: error: @-file refers to a directory\n", stderr);
        _exit (1);
    }
    char *buf = NULL;
    size_t size = 0, n = 0;
    int c, quote = 0, escape = 0, active = 0;
    for (;;) {
        c = fgetc (fp);
        if (++w->bytes > 8388608) goto excessive;
        if (n+1 >= size) {
            size = size ? size*2 : 256;
            buf = realloc (buf, size);
            if (!buf) goto excessive;
        }
        if (c == EOF || !c || (!quote && !escape && isspace (c))) {
            if (active) {
                buf[n] = 0;
                argument (w, buf, depth+1);
                active = n = 0;
            }
            if (c == EOF || !c) break;
            continue;
        }
        active = 1;
        if (escape) {
            escape = 0;
            if (c == '\n') continue;
        } else if (c == '\\') { escape = 1; continue; }
        else if (quote == c) { quote = 0; continue; }
        else if (!quote && (c == '\'' || c == '"')) { quote = c; continue; }
        buf[n++] = c;
    }
    free (buf);
    fclose (fp);
    return;
excessive:
    fputs ("c++filt: error: too many @-files encountered\n", stderr);
    _exit (1);
}

static void
filter_text (Parser *d, struct options opt)
{
    /* The filter processes at most 32766 bytes as one symbol. The next
       character passes through as the separator, even inside a long word. */
    char word[32768];
    size_t n = 0;
    for (;;) {
        int c = getchar ();
        if (c != EOF && (cf_lower (c) || cf_upper (c) || cf_digit (c) || one_of (c, "_.$") || !c)
            && n < sizeof word - 2) {
            word[n++] = c;
            continue;
        }
        if (n) {
            word[n] = 0;
            symbol (d, word, opt);
            n = 0;
        }
        if (c == EOF) break;
        putchar (c);
        if (c == '\n') fflush (stdout);
    }
}

static void
filt_main (int argc, char **argv)
{
    static const struct bos_longopt opts[] = {
        {"strip-underscore", BOS_NO_ARG, '_'}, {"format", BOS_REQ_ARG, 's'},
        {"help", BOS_NO_ARG, 'h'}, {"no-params", BOS_NO_ARG, 'p'},
        {"no-strip-underscores", BOS_NO_ARG, 'n'}, {"no-verbose", BOS_NO_ARG, 'i'},
        {"types", BOS_NO_ARG, 't'}, {"version", BOS_NO_ARG, 'v'},
        {"recurse-limit", BOS_NO_ARG, 'R'}, {"recursion-limit", BOS_NO_ARG, 'R'},
        {"no-recurse-limit", BOS_NO_ARG, 'r'}, {"no-recursion-limit", BOS_NO_ARG, 'r'},
        {NULL, 0, 0}
    };
    static Str const styles[] = {"auto","gnu-v3","java","gnat","dlang","rust","none",NULL};
    struct options opt = {AUTO, 0, 1, 1, 0, 1};
    struct words words = {0};
    words.tail = &words.head;
    bos_pipe_as_given ();
    for (int i = 1; i < argc; i++) argument (&words, argv[i], 0);
    bos_getopt g;
    bos_getopt_init (&g, "c++filt", "_nips:trRhv", opts, words.head);
    g.no_hint = 1;
    int c;
    while ((c = bos_getopt_next (&g)) != -1) {
        switch (c) {
        case '_': opt.strip = 1; break;
        case 'n': opt.strip = 0; break;
        case 'i': opt.verbose = 0; break;
        case 'p': opt.params = 0; break;
        case 't': opt.types = 1; break;
        case 'R': case 'r': opt.limit = c == 'R'; break;
        case 's': {
            int i = 0;
            while (styles[i] && strcmp (styles[i], g.optarg)) i++;
            if (!styles[i]) {
                fprintf (stderr, "c++filt: unknown demangling style `%s'\n", g.optarg);
                _exit (1);
            }
            opt.style = i;
            break;
        }
        case 'v':
            puts ("GNU c++filt (GNU Binutils for Debian) 2.44\n"
                  "Copyright (C) 2025 Free Software Foundation, Inc.\n"
                  "This program is free software; you may redistribute it under the terms of\n"
                  "the GNU General Public License version 3 or (at your option) any later version.\n"
                  "This program has absolutely no warranty.");
            return;
        case 'h': filt_usage (stdout); return;
        default: filt_usage (stderr); _exit (1);
        }
    }
    Parser d = {0};
    if (opt.style == JAVA) opt.params = 1;
    if (g.noperands) {
        for (int i = 0; i < g.noperands; i++) {
            symbol (&d, g.operands[i], opt);
            putchar ('\n');
        }
    } else if (opt.style == NONE) {
        fputs ("c++filt: Internal error: no symbol alphabet for current style\n", stderr);
        _exit (1);
    } else filter_text (&d, opt);
}

int
c__filt_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, filt_main);
}

char *c__filt_doc[] = {
    "Decode linker symbols in the supplied arguments or in text from stdin.",
    "Use c++filt --help for styles and display options.", NULL
};
struct builtin c__filt_struct = {
    "c++filt", c__filt_builtin, BUILTIN_ENABLED, c__filt_doc,
    "c++filt [options] [mangled names]", 0
};
