/* SPDX-License-Identifier: MIT */
/* Floating-point expressions for the current shell. */
#ifndef _GNU_SOURCE
# define _GNU_SOURCE 1
#endif
#include <config.h>
#include <errno.h>
#include <float.h>
#include <inttypes.h>
#include <limits.h>
#include <locale.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#include "loadables.h"
#include "write-all.h"

enum { FLX_DEPTH = 128, FLX_TEXT = 64 };

/* Single-byte operators have their character codes. */
enum flx_token {
    FLX_NUM = 256, FLX_NAME, FLX_INC, FLX_DEC, FLX_POW,
    FLX_LE, FLX_GE, FLX_EQ, FLX_NE, FLX_AND, FLX_OR,
    FLX_ADD_SET, FLX_SUB_SET, FLX_MUL_SET, FLX_DIV_SET, FLX_MOD_SET,
    FLX_POW_SET
};

enum flx_priority {
    FLX_SEQUENCE = 1, FLX_ASSIGN, FLX_CONDITION, FLX_DISJUNCTION,
    FLX_CONJUNCTION, FLX_EQUALITY, FLX_ORDER, FLX_SUM, FLX_PRODUCT,
    FLX_POWER, FLX_PREFIX, FLX_POSTFIX
};

struct flx_parser {
    const char *input, *start, *next;
    int token, failed;
    double number;
    locale_t numeric;
    size_t longest;
    char *name;
};

/* A pending reference is read only when its value is needed. In particular,
   a plain assignment can replace a nonnumeric value without parsing it.
   Keep the subscript, never a shell storage pointer, across the RHS. */
struct flx_value {
    double number;
    const char *name;
    size_t length;
    int indexed;
    int64_t index;
};

static struct flx_value flx_expr (struct flx_parser *, int, int, unsigned);

static struct flx_value
flx_number (double number)
{
    return (struct flx_value) { .number = number };
}

static void
flx_error_at (struct flx_parser *p, const char *at, const char *message)
{
    if (!p->failed && !bos_stopped ())
        builtin_error ("%s at byte %zu", message,
                       (size_t) (at - p->input) + 1);
    p->failed = 1;
}

static void
flx_error (struct flx_parser *p, const char *message)
{
    flx_error_at (p, p->start, message);
}

static const char *
flx_skip_space (const char *s)
{
    while (*s == ' ' || (*s >= '\t' && *s <= '\r'))
        ++s;
    return s;
}

static int
flx_letter (char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

static int
flx_digit (char c)
{
    return c >= '0' && c <= '9';
}

static void
flx_next (struct flx_parser *p)
{
    static const struct {
        const char spelling[4];
        int token;
    } pairs[] = {
        { "**=", FLX_POW_SET }, { "**", FLX_POW },
        { "++", FLX_INC }, { "--", FLX_DEC },
        { "+=", FLX_ADD_SET }, { "-=", FLX_SUB_SET },
        { "*=", FLX_MUL_SET }, { "/=", FLX_DIV_SET }, { "%=", FLX_MOD_SET },
        { "==", FLX_EQ }, { "!=", FLX_NE }, { "<=", FLX_LE }, { ">=", FLX_GE },
        { "&&", FLX_AND }, { "||", FLX_OR }
    };
    p->token = 0;
    if (p->failed || bos_stopped ()) {
        p->failed = 1;
        return;
    }
    const char *s = flx_skip_space (p->next);
    p->start = p->next = s;
    if (!*s)
        return;
    if (flx_digit (*s) || *s == '.') {
        char *end;
        p->number = strtod_l (s, &end, p->numeric);
        if (end == s) {
            flx_error (p, "invalid number");
            return;
        }
        p->next = end;
        p->token = FLX_NUM;
    } else if (flx_letter (*s)) {
        do ++s; while (flx_letter (*s) || flx_digit (*s));
        p->next = s;
        p->token = FLX_NAME;
        size_t n = (size_t) (s - p->start);
        if (n > p->longest)
            p->longest = n;
    } else {
        for (size_t i = 0; i < sizeof pairs / sizeof pairs[0]; ++i) {
            const char *op = pairs[i].spelling;
            if (*s == op[0] && s[1] == op[1] && (!op[2] || s[2] == op[2])) {
                p->token = pairs[i].token;
                p->next = s + (op[2] ? 3 : 2);
                return;
            }
        }
        if (!strchr ("+-*/%!=<>()[]?:,", *s)) {
            flx_error (p, "invalid expression character");
            return;
        }
        p->token = *s;
        p->next = s + 1;
    }
}

static void
flx_expect (struct flx_parser *p, int token, const char *message)
{
    if (p->token == token)
        flx_next (p);
    else
        flx_error (p, message);
}

/* For a binary power the rounding interval can be wider above the value.
   In that case the nearest decimal of a given length may miss below it,
   yet the next decimal of the same length can still round back to it. */
static int
flx_round_up (char *text)
{
    char *end = strchr (text, 'e');
    if (!end)
        return 0;
    while (end > text) {
        --end;
        if (*end == '.')
            continue;
        if (*end != '9') {
            ++*end;
            return 1;
        }
        *end = '0';
    }
    return 0;
}

/* Select the shortest significant digit sequence in the C numeric locale.
   Use plain decimal for ordinary magnitudes even if the sequence is short
   (for instance, 100 has one significant digit). */
static int
flx_decimal (double value, char *out)
{
    if (isnan (value)) {
        strcpy (out, "nan");
        return 1;
    }
    if (signbit (value))
        *out++ = '-';
    if (isinf (value) || value == 0.0) {
        strcpy (out, isinf (value) ? "inf" : "0");
        return 1;
    }
    double x = fabs (value);
    int binary_exp;
    int asymmetric = frexp (x, &binary_exp) == 0.5 && x > DBL_MIN;
    char buf[FLX_TEXT];
    for (int digits = 1; digits <= DBL_DECIMAL_DIG; ++digits) {
        int n = snprintf (buf, sizeof buf, "%.*e", digits - 1, x);
        if (n <= 0 || (size_t) n >= sizeof buf)
            return 0;
        double restored = strtod (buf, NULL);
        if (restored != x && !(asymmetric && restored < x &&
                              flx_round_up (buf) && strtod (buf, NULL) == x))
            continue;

        char *e = strchr (buf, 'e');
        if (!e)
            return 0;
        int exponent = (int) strtol (e + 1, NULL, 10);
        if (exponent < -4 || exponent >= 16) {
            memcpy (out, buf, (size_t) n + 1);
            return 1;
        }
        if (digits > 1)
            memmove (buf + 1, buf + 2, (size_t) digits - 1);
        if (exponent < 0) {
            *out++ = '0';
            *out++ = '.';
            for (int i = -1; i > exponent; --i)
                *out++ = '0';
        }
        for (int i = 0; i < digits || i <= exponent; ++i) {
            if (exponent >= 0 && i == exponent + 1)
                *out++ = '.';
            *out++ = i < digits ? buf[i] : '0';
        }
        *out = '\0';
        return 1;
    }
    return 0;
}

static int
flx_format (struct flx_parser *p, double value, char *out)
{
    /* Restrict the locale switch to conversions, away from shell callbacks. */
    locale_t previous = uselocale (p->numeric);
    if (!previous)
        return 0;
    int ok = flx_decimal (value, out);
    uselocale (previous);
    return ok;
}

static SHELL_VAR *
flx_lookup (struct flx_parser *p, struct flx_value ref)
{
    memcpy (p->name, ref.name, ref.length);
    p->name[ref.length] = '\0';
    return find_variable (p->name);
}

static void
flx_subscript (struct flx_parser *p, struct flx_value *ref, double index)
{
#if defined (ARRAY_VARS)
    /* Stay within the consecutive integer range of binary64. */
    if (!isfinite (index) || fabs (index) >= 0x1p53 || trunc (index) != index) {
        flx_error_at (p, ref->name, "invalid array subscript");
        return;
    }
    int64_t i = (int64_t) index;
    if (i < 0) {
        SHELL_VAR *var = flx_lookup (p, *ref);
        if (var && assoc_p (var)) {
            ref->index = i;
            return;
        }
        if (var && !invisible_p (var)) {
            if (array_p (var) && array_cell (var)) {
                arrayind_t last = array_max_index (array_cell (var));
                if (last >= 0)
                    i = last + (i + 1);
            } else if (value_cell (var))
                ++i;
        }
    }
    arrayind_t sub = (arrayind_t) i;
    if (i < 0 || sub != i) {
        flx_error_at (p, ref->name, "array subscript out of range");
        return;
    }
    ref->index = i;
#else
    (void) index;
    flx_error_at (p, ref->name, "arrays not available");
#endif
}

static double
flx_read (struct flx_parser *p, struct flx_value ref, int run)
{
    if (!run || p->failed)
        return 0;
    if (!ref.name)
        return ref.number;
    SHELL_VAR *var = flx_lookup (p, ref);
    if (!var || invisible_p (var)) {
        if (!ref.indexed) {
            if (!strcmp (p->name, "pi") || !strcmp (p->name, "PI"))
                return 0x1.921fb54442d18p+1;
            if (!strcmp (p->name, "e") || !strcmp (p->name, "E"))
                return 0x1.5bf0a8b145769p+1;
        }
        return 0;
    }
    const char *s;
#if defined (ARRAY_VARS)
    if (array_p (var))
        s = array_cell (var) ?
            array_reference (array_cell (var), (arrayind_t) ref.index) : NULL;
    else if (assoc_p (var)) {
        char key[FLX_TEXT];
        snprintf (key, sizeof key, "%" PRId64, ref.index);
        s = assoc_cell (var) ? assoc_reference (assoc_cell (var), key) : NULL;
    } else
#endif
        s = ref.index == 0 ? value_cell (var) : NULL;
    if (!s)
        return 0;
    s = flx_skip_space (s);
    if (!*s)
        return 0;
    char *end;
    double value = strtod_l (s, &end, p->numeric);
    if (end == s || *flx_skip_space (end))
        flx_error_at (p, ref.name, "nonnumeric variable value");
    return value;
}

static void
flx_store (struct flx_parser *p, struct flx_value ref, double value)
{
    if (p->failed || bos_stopped ()) {
        p->failed = 1;
        return;
    }
    SHELL_VAR *var = flx_lookup (p, ref);
    if (var && (readonly_p (var) || noassign_p (var))) {
        if (readonly_p (var))
            sh_readonly (p->name);
        else
            builtin_error ("%s: cannot set variable", p->name);
        p->failed = 1;
        return;
    }
    char text[FLX_TEXT];
    if (var && integer_p (var)) {
        /* Integer attributes ask the shell to interpret the supplied text
           as integer arithmetic. Only give it a decimal integer. */
        if (!isfinite (value) || trunc (value) != value ||
            value < -0x1p63 || value >= 0x1p63) {
            flx_error_at (p, ref.name, "value cannot be stored in an integer variable");
            return;
        }
        snprintf (text, sizeof text, "%" PRId64, (int64_t) value);
    } else if (!flx_format (p, value, text)) {
        flx_error_at (p, ref.name, "cannot format variable value");
        return;
    }

#if defined (ARRAY_VARS)
    if (ref.indexed && var && assoc_p (var)) {
        char key[FLX_TEXT];
        snprintf (key, sizeof key, "%" PRId64, ref.index);
        var = bind_assoc_variable (var, p->name, savestring (key), text, 0);
    } else if (ref.indexed) {
        if (!var || !array_p (var))
            var = builtin_find_indexed_array (p->name, 0);
        if (var && array_p (var))
            var = bind_array_element (var, (arrayind_t) ref.index, text, 0);
        else
            var = NULL;
    } else
#endif
        var = builtin_bind_variable (p->name, text, 0);
    if (!var || readonly_p (var) || noassign_p (var)) {
        builtin_error ("%s: cannot set variable", p->name);
        p->failed = 1;
    }
}

/* Function argument separators have lower priority than assignment.
   Parentheses within an argument can still contain a comma expression. */
struct flx_function {
    const char *name;
    double (*unary) (double);
    double (*binary) (double, double);
    double (*ternary) (double, double, double);
};

static double flx_isnan (double x)    { return isnan (x) != 0; }
static double flx_isinf (double x)    { return isinf (x) != 0; }
static double flx_isfinite (double x) { return isfinite (x) != 0; }
static double flx_isnormal (double x) { return isnormal (x) != 0; }
static double flx_signbit (double x)  { return signbit (x) != 0; }

static double
flx_scale (double x, double exponent)
{
    if (isnan (exponent))
        return NAN;
    int n = exponent > INT_MAX ? INT_MAX :
            exponent < INT_MIN ? INT_MIN : (int) exponent;
    return ldexp (x, n);
}

static const struct flx_function flx_functions[] = {
    { "abs", .unary = fabs },        { "fabs", .unary = fabs },
    { "sqrt", .unary = sqrt },       { "cbrt", .unary = cbrt },
    { "exp", .unary = exp },         { "exp2", .unary = exp2 },
    { "expm1", .unary = expm1 },     { "log", .unary = log },
    { "ln", .unary = log },          { "log10", .unary = log10 },
    { "log2", .unary = log2 },       { "log1p", .unary = log1p },
    { "logb", .unary = logb },       { "sin", .unary = sin },
    { "cos", .unary = cos },         { "tan", .unary = tan },
    { "asin", .unary = asin },       { "acos", .unary = acos },
    { "atan", .unary = atan },       { "sinh", .unary = sinh },
    { "cosh", .unary = cosh },       { "tanh", .unary = tanh },
    { "asinh", .unary = asinh },     { "acosh", .unary = acosh },
    { "atanh", .unary = atanh },     { "ceil", .unary = ceil },
    { "floor", .unary = floor },     { "round", .unary = round },
    { "trunc", .unary = trunc },     { "rint", .unary = rint },
    { "nearbyint", .unary = nearbyint },
    { "erf", .unary = erf },         { "erfc", .unary = erfc },
    { "tgamma", .unary = tgamma },   { "lgamma", .unary = lgamma },
    { "isnan", .unary = flx_isnan }, { "isinf", .unary = flx_isinf },
    { "isfinite", .unary = flx_isfinite },
    { "isnormal", .unary = flx_isnormal },
    { "signbit", .unary = flx_signbit },
    { "atan2", .binary = atan2 },    { "hypot", .binary = hypot },
    { "pow", .binary = pow },        { "fmod", .binary = fmod },
    { "remainder", .binary = remainder },
    { "min", .binary = fmin },       { "max", .binary = fmax },
    { "fmin", .binary = fmin },      { "fmax", .binary = fmax },
    { "fdim", .binary = fdim },      { "copysign", .binary = copysign },
    { "nextafter", .binary = nextafter },
    { "ldexp", .binary = flx_scale }, { "scalbn", .binary = flx_scale },
    { "fma", .ternary = fma }
};

static double
flx_call (struct flx_parser *p, struct flx_value name, int run, unsigned depth)
{
    const struct flx_function *fn = NULL;
    for (size_t i = 0; i < sizeof flx_functions / sizeof flx_functions[0]; ++i) {
        const char *s = flx_functions[i].name;
        if (strlen (s) == name.length && !memcmp (s, name.name, name.length)) {
            fn = &flx_functions[i];
            break;
        }
    }
    if (!fn) {
        flx_error_at (p, name.name, "unknown function");
        return 0;
    }
    int count = fn->unary ? 1 : fn->binary ? 2 : 3;
    double args[3] = { 0 };
    for (int i = 0; i < count; ++i) {
        flx_next (p);  /* opening parenthesis or comma */
        if (p->token == ')' || p->token == ',' || !p->token) {
            flx_error (p, "missing function argument");
            return 0;
        }
        struct flx_value arg = flx_expr (p, FLX_ASSIGN, run, depth);
        args[i] = flx_read (p, arg, run);
        if (p->failed)
            return 0;
        if ((i + 1 == count && p->token == ',') ||
            (i + 1 < count && p->token != ',')) {
            flx_error (p, "wrong number of function arguments");
            return 0;
        }
    }
    flx_expect (p, ')', "expected ')' after function arguments");
    if (!run || p->failed)
        return 0;
    if (fn->unary)
        return fn->unary (args[0]);
    if (fn->binary)
        return fn->binary (args[0], args[1]);
    return fn->ternary (args[0], args[1], args[2]);
}

static int
flx_priority (int op)
{
    switch (op) {
    case ',': return FLX_SEQUENCE;
    case '=': case FLX_ADD_SET: case FLX_SUB_SET: case FLX_MUL_SET:
    case FLX_DIV_SET: case FLX_MOD_SET: case FLX_POW_SET:
        return FLX_ASSIGN;
    case '?': return FLX_CONDITION;
    case FLX_OR: return FLX_DISJUNCTION;
    case FLX_AND: return FLX_CONJUNCTION;
    case FLX_EQ: case FLX_NE: return FLX_EQUALITY;
    case '<': case '>': case FLX_LE: case FLX_GE: return FLX_ORDER;
    case '+': case '-': return FLX_SUM;
    case '*': case '/': case '%': return FLX_PRODUCT;
    case FLX_POW: return FLX_POWER;
    case FLX_INC: case FLX_DEC: return FLX_POSTFIX;
    default: return 0;
    }
}

static double
flx_binary (struct flx_parser *p, const char *at, int op, double a, double b)
{
    switch (op) {
    case ',': case '=': return b;
    case '+': case FLX_ADD_SET: return a + b;
    case '-': case FLX_SUB_SET: return a - b;
    case '*': case FLX_MUL_SET: return a * b;
    case '/': case FLX_DIV_SET:
    case '%': case FLX_MOD_SET:
        if (b == 0) {
            flx_error_at (p, at, "division by zero");
            return 0;
        }
        return op == '/' || op == FLX_DIV_SET ? a / b : fmod (a, b);
    case FLX_POW: case FLX_POW_SET: return pow (a, b);
    case FLX_EQ: return a == b;
    case FLX_NE: return a != b;
    case '<': return a < b;
    case '>': return a > b;
    case FLX_LE: return a <= b;
    case FLX_GE: return a >= b;
    case FLX_AND: return a != 0 && b != 0;
    case FLX_OR: return a != 0 || b != 0;
    default:
        flx_error_at (p, at, "invalid operator");
        return 0;
    }
}

static struct flx_value
flx_step (struct flx_parser *p, struct flx_value ref, int op, int post, int run)
{
    if (!ref.name)
        flx_error (p, "increment or decrement requires a variable");
    if (!run || p->failed)
        return flx_number (0);
    double old = flx_read (p, ref, run);
    double value = op == FLX_INC ? old + 1 : old - 1;
    flx_store (p, ref, value);
    return flx_number (post ? old : value);
}

static struct flx_value
flx_prefix (struct flx_parser *p, int run, unsigned depth)
{
    int op = p->token;
    if (op == FLX_NUM) {
        double value = p->number;
        flx_next (p);
        return flx_number (value);
    }
    if (op == FLX_NAME) {
        struct flx_value ref = {
            .name = p->start, .length = (size_t) (p->next - p->start)
        };
        flx_next (p);
        if (p->token == '(')
            return flx_number (flx_call (p, ref, run, depth));
        if (ref.length == 3 && !strncasecmp_l (ref.name, "nan", 3, p->numeric))
            return flx_number (NAN);
        if ((ref.length == 3 && !strncasecmp_l (ref.name, "inf", 3, p->numeric)) ||
            (ref.length == 8 && !strncasecmp_l (ref.name, "infinity", 8, p->numeric)))
            return flx_number (INFINITY);
        if (p->token == '[') {
            ref.indexed = 1;
            flx_next (p);
            struct flx_value sub = flx_expr (p, FLX_SEQUENCE, run, depth);
            double index = flx_read (p, sub, run);
            flx_expect (p, ']', "expected ']'");
            if (run && !p->failed)
                flx_subscript (p, &ref, index);
        }
        return ref;
    }
    if (op == '(') {
        flx_next (p);
        struct flx_value value = flx_expr (p, FLX_SEQUENCE, run, depth);
        flx_expect (p, ')', "expected ')'");
        return value;
    }
    if (op == '+' || op == '-' || op == '!' || op == FLX_INC || op == FLX_DEC) {
        flx_next (p);
        struct flx_value arg = flx_expr (p, FLX_PREFIX, run, depth);
        if (op == FLX_INC || op == FLX_DEC)
            return flx_step (p, arg, op, 0, run);
        double x = flx_read (p, arg, run);
        return flx_number (op == '-' ? -x : op == '!' ? x == 0 : x);
    }
    flx_error (p, "expected an operand");
    return flx_number (0);
}

static double
flx_conditional (struct flx_parser *p, int run, double test, unsigned depth)
{
    int take = run && test != 0;
    struct flx_value yes = flx_expr (p, FLX_SEQUENCE, take, depth);
    double a = flx_read (p, yes, take);
    flx_expect (p, ':', "expected ':' in conditional expression");
    struct flx_value no = flx_expr (p, FLX_ASSIGN, run && !take, depth);
    double b = flx_read (p, no, run && !take);
    return take ? a : b;
}

/* Precedence climbing. A flat left-associative chain uses a loop. Every
   nested operand, including a skipped one, shares the same depth budget.
   With run clear we check syntax and lvalues but perform no shell access. */
static struct flx_value
flx_expr (struct flx_parser *p, int minimum, int run, unsigned depth)
{
    if (p->failed)
        return flx_number (0);
    if (depth >= FLX_DEPTH) {
        flx_error (p, "expression nested too deeply");
        return flx_number (0);
    }
    ++depth;
    struct flx_value left = flx_prefix (p, run, depth);
    while (!p->failed) {
        int op = p->token;
        int priority = flx_priority (op);
        if (priority < minimum)
            break;
        if (priority == FLX_ASSIGN && !left.name) {
            flx_error (p, "assignment requires a variable");
            break;
        }
        if (priority == FLX_POSTFIX) {
            left = flx_step (p, left, op, 1, run);
            flx_next (p);
            continue;
        }
        const char *at = p->start;
        double a = op == '=' ? 0 : flx_read (p, left, run);
        flx_next (p);
        if (op == '?') {
            left = flx_number (flx_conditional (p, run, a, depth));
            continue;
        }
        int skip = (op == FLX_OR && a != 0) || (op == FLX_AND && a == 0);
        int right_assoc = priority == FLX_ASSIGN || priority == FLX_POWER;
        struct flx_value right = flx_expr (p, priority + !right_assoc,
                                           run && !skip, depth);
        double b = flx_read (p, right, run && !skip);
        double result = 0;
        if (run && !p->failed) {
            result = flx_binary (p, at, op, a, b);
            if (priority == FLX_ASSIGN && !p->failed)
                flx_store (p, left, result);
        }
        left = flx_number (result);
    }
    return left;
}

static double
flx_parse (struct flx_parser *p, int run)
{
    p->next = p->input;
    flx_next (p);
    struct flx_value value = flx_expr (p, FLX_SEQUENCE, run, 0);
    if (p->token)
        flx_error (p, "unexpected token");
    return flx_read (p, value, run);
}

static int
flx_print (char *text)
{
    size_t n = strlen (text);
    text[n++] = '\n';
    errno = 0;
    if (fflush (stdout) == EOF || ferror (stdout) ||
        bos_write_until (STDOUT_FILENO, text, n, bos_stopped) != n) {
        int error = errno ? errno : EIO;
        clearerr (stdout);
        if (!bos_stopped ())
            builtin_error ("write error: %s", strerror (error));
        return 0;
    }
    return 1;
}

int
fltexpr_builtin (WORD_LIST *list)
{
    int print = 0;
    while (list) {
        const char *word = list->word->word;
        if (!strcmp (word, "--help")) {
            builtin_help ();
            return sh_chkwrite (EXECUTION_SUCCESS);
        }
        if (!strcmp (word, "--")) {
            list = list->next;
            break;
        }
        /* A minus sign or a decrement can begin an expression. */
        if (strcmp (word, "-p"))
            break;
        print = 1;
        list = list->next;
    }
    if (!list || list->next) {
        builtin_usage ();
        return EX_USAGE;
    }

    struct flx_parser parser = { .input = list->word->word };
    parser.numeric = newlocale (LC_NUMERIC_MASK, "C", (locale_t) 0);
    if (!parser.numeric) {
        builtin_error ("cannot initialize numeric locale: %s", strerror (errno));
        return EXECUTION_FAILURE;
    }

    /* Complete a dry pass before the first side effect. It also sizes the
       single reusable name buffer, even for names on unselected paths. */
    flx_parse (&parser, 0);
    if (!parser.failed && parser.longest) {
        parser.name = malloc (parser.longest + 1);
        if (!parser.name)
            flx_error (&parser, "out of memory");
    }
    double result = 0;
    char text[FLX_TEXT];
    if (!parser.failed) {
        result = flx_parse (&parser, 1);
        if (!parser.failed && print && !flx_format (&parser, result, text))
            flx_error (&parser, "cannot format result");
    }
    free (parser.name);
    freelocale (parser.numeric);
    if (parser.failed || bos_stopped () || (print && !flx_print (text)))
        return EXECUTION_FAILURE;
    return result == 0 ? EXECUTION_FAILURE : EXECUTION_SUCCESS;
}

char *fltexpr_doc[] = {
    "Evaluate a floating-point expression.",
    "",
    "Pass EXPRESSION as one word. Quote it to protect its operators.",
    "Use -p to print the result and -- to end option processing.",
    "Assignments update the current shell even when output is disabled.",
    "",
    "Numbers may use a decimal point, an exponent, NaN or infinity.",
    "Variables and indexed elements hold numbers. Unset names yield zero",
    "except for pi, PI, e and E, which default to mathematical constants.",
    "Use parentheses for grouping and commas to evaluate in sequence.",
    "",
    "Operators in descending order of precedence",
    "    ++ --                  postfix increment and decrement",
    "    ++ -- + - !            prefix updates, sign and logical negation",
    "    **                     power, grouped from the right",
    "    * / %                  product, quotient and remainder",
    "    + -                    sum and difference",
    "    < <= > >=              ordering",
    "    == !=                  equality and inequality",
    "    &&                     logical AND",
    "    ||                     logical OR",
    "    ? :                    conditional choice",
    "    = += -= *= /= %= **=   assignment",
    "    ,                      sequence",
    "",
    "Logical operators and conditionals skip unneeded operands.",
    "A zero divisor for / or % is an error. Math functions can return",
    "nan, inf or -inf. Separate arguments with commas, as in hypot(3,4).",
    "",
    "One argument",
    "    abs fabs sqrt cbrt exp exp2 expm1 log ln log10 log2 log1p logb",
    "    sin cos tan asin acos atan sinh cosh tanh asinh acosh atanh",
    "    ceil floor round trunc rint nearbyint erf erfc tgamma lgamma",
    "    isnan isinf isfinite isnormal signbit",
    "Two arguments",
    "    atan2 hypot pow fmod remainder min max fmin fmax fdim copysign",
    "    nextafter ldexp scalbn",
    "Three arguments",
    "    fma",
    "",
    "If the EXPRESSION evaluates to 0, the status is 1. A nonzero result",
    "returns 0. Evaluation errors return 1 without printing a result.",
    NULL
};

struct builtin fltexpr_struct = {
    "fltexpr",
    fltexpr_builtin,
    BUILTIN_ENABLED,
    fltexpr_doc,
    "fltexpr [-p] expression",
    0
};
