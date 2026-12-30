/* SPDX-License-Identifier: MIT */
/* table-filter.h: the filter expressions of util-linux's -Q option, such as
   FSTYPE == "xfs" and ID > 30. Written for bash-os from the scols-filter
   manual page and the observed behaviour of util-linux 2.41: comparisons bind
   tighter than "and" and "or", which are equal and taken from the left, and
   "not" binds tightest. Characters that mean nothing are printed. */
#ifndef BASHOS_TABLE_FILTER_H
#define BASHOS_TABLE_FILTER_H

#include <ctype.h>
#include <errno.h>
#include <regex.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include "runtime.h"

enum { TF_END, TF_HOLDER, TF_STRING, TF_COUNT, TF_FLOAT, TF_TRUE, TF_FALSE, TF_OPEN, TF_CLOSE,
       TF_NOT, TF_AND, TF_OR, TF_EQ, TF_NE, TF_LE, TF_LT, TF_GE, TF_GT, TF_MATCH, TF_NOMATCH };

struct tf_node { int op, left, right, column; char *text; double number; regex_t re; int has_re; };

struct tf {
    struct tf_node *node;
    int count, room, root;
    const char *at;             /* rest of the expression */
    int token;                  /* the one that is looked at */
    char *word;                 /* its text */
    double number;
    char wrong[80];
    int counted;                /* a number was looked at */
    /* the number of a column, or -1; its value in the row that is tested,
       and whether that is a number */
    int (*column) (const char *name);
    const char *(*value) (void *row, int column, int *is_number);
};

BOS_SHARED void tf_free (struct tf *f);
/* Read the expression TEXT; 0, or -1 with the reason in WRONG or, for a
   column that does not exist, its name in WORD. */
BOS_SHARED int tf_parse (struct tf *f, const char *text);
/* Does ROW pass? -1 with errno when that cannot be said. */
BOS_SHARED int tf_test (struct tf *f, void *row);

/* In the shell only _runtime/table-filter.c compiles what follows. */
#if defined (BOS_BODIES) || defined (BOS_TABLE_FILTER_HERE)

struct tf_value { int kind; const char *s; double n; int column, none, whole; };
enum { TF_VBOOL, TF_VNUMBER, TF_VTEXT };

BOS_SHARED void
tf_free (struct tf *f)
{
    for (int i = 0; i < f->count; i++) {
        free (f->node[i].text);
        if (f->node[i].has_re)
            regfree (&f->node[i].re);
    }
    free (f->node);
    free (f->word);
    f->node = NULL;
    f->word = NULL;
    f->count = f->room = 0;
}

static void
tf_next (struct tf *f)
{
    static const struct { const char *s; int token; } signs[] = {
        { "&&", TF_AND }, { "||", TF_OR }, { "==", TF_EQ }, { "!=", TF_NE }, { "<=", TF_LE },
        { ">=", TF_GE }, { "=~", TF_MATCH }, { "!~", TF_NOMATCH }, { "<", TF_LT }, { ">", TF_GT },
        { "!", TF_NOT }, { "(", TF_OPEN }, { ")", TF_CLOSE }
    }, words[] = {
        { "and", TF_AND }, { "or", TF_OR }, { "not", TF_NOT }, { "eq", TF_EQ }, { "ne", TF_NE },
        { "le", TF_LE }, { "lt", TF_LT }, { "ge", TF_GE }, { "gt", TF_GT },
        { "true", TF_TRUE }, { "false", TF_FALSE }
    };
    free (f->word);
    f->word = NULL;
    for (;; f->at++) {
        const char *s = f->at, *end;
        while (isspace ((unsigned char) *s))
            s++;
        f->at = s;
        if (!*s) {
            f->token = TF_END;
            return;
        }
        if ((*s == '"' || *s == '\'') && (end = strchr (s + 1, *s))) {
            f->word = strndup (s + 1, (size_t) (end - s - 1));
            f->token = TF_STRING;
            f->at = end + 1;
            return;
        }
        if (isdigit ((unsigned char) *s)) {
            size_t n = strspn (s, "0123456789");
            f->token = TF_COUNT;
            if (s[n] == '.' && isdigit ((unsigned char) s[n + 1])) {
                n += 1 + strspn (s + n + 1, "0123456789");
                f->token = TF_FLOAT;
            }
            f->word = strndup (s, n);
            f->number = f->word ? strtod (f->word, NULL) : 0;
            static const char units[] = "KMGTPEZY";
            const char *unit = s[n] ? strchr (units, s[n]) : NULL;
            if (unit && f->token == TF_COUNT) {
                for (const char *u = units; u <= unit; u++)
                    f->number *= 1024;
                n += !strncmp (s + n + 1, "iB", 2) ? 3 : s[n + 1] == 'B' ? 2 : 1;
            }
            f->at = s + n;
            return;
        }
        if (isalpha ((unsigned char) *s) || *s == '_') {
            size_t n = 1;
            while (isalnum ((unsigned char) s[n]) || (s[n] && strchr ("_.:%/-", s[n])))
                n++;
            f->word = strndup (s, n);
            f->at = s + n;
            f->token = TF_HOLDER;
            for (size_t i = 0; f->word && i < sizeof words / sizeof *words; i++)
                if (!strcasecmp (f->word, words[i].s))
                    f->token = words[i].token;
            return;
        }
        for (size_t i = 0; i < sizeof signs / sizeof *signs; i++)
            if (!strncmp (s, signs[i].s, strlen (signs[i].s))) {
                f->token = signs[i].token;
                f->at = s + strlen (signs[i].s);
                return;
            }
        putchar (*s);
    }
}

static int
tf_wrong (struct tf *f, int complete)
{
    static const char *const names[] = {
        "end of file", "HOLDER", "STRING", "NUMBER", "FLOAT", "TRUE", "FALSE", "'('", "')'",
        "NEG", "AND", "OR", "EQ", "NE", "LE", "LT", "GE", "GT", "REG", "NREG"
    };
    if (!f->wrong[0])
        snprintf (f->wrong, sizeof f->wrong, "syntax error, unexpected %s%s", names[f->token],
                  complete ? ", expecting end of file" : "");
    return -1;
}

static int
tf_node (struct tf *f, int op, int left, int right)
{
    if (f->count == f->room) {
        int room = f->room ? f->room * 2 : 16;
        struct tf_node *more = realloc (f->node, (size_t) room * sizeof *more);
        if (!more) {
            strcpy (f->wrong, "out of memory");
            return -1;
        }
        f->node = more;
        f->room = room;
    }
    struct tf_node *n = &f->node[f->count];
    memset (n, 0, sizeof *n);
    n->op = op;
    n->left = left;
    n->right = right;
    return f->count++;
}

static int tf_expression (struct tf *f, int depth);

static int
tf_operand (struct tf *f, int depth)
{
    int n, op = f->token;
    if (depth > 200) {
        strcpy (f->wrong, "memory exhausted");
        return -1;
    }
    if (op == TF_NOT) {
        tf_next (f);
        n = tf_operand (f, depth + 1);
        return n < 0 ? n : tf_node (f, TF_NOT, n, -1);
    }
    if (op == TF_OPEN) {
        tf_next (f);
        n = tf_expression (f, depth + 1);
        if (n < 0)
            return n;
        if (f->token != TF_CLOSE)
            return tf_wrong (f, 0);
    } else if (op >= TF_HOLDER && op <= TF_FALSE) {
        n = tf_node (f, op, -1, -1);
        if (n < 0)
            return n;
        f->node[n].text = f->word;
        f->node[n].number = op == TF_TRUE ? 1 : f->number;
        f->word = NULL;
    } else
        return tf_wrong (f, 0);
    tf_next (f);
    return n;
}

static int
tf_comparison (struct tf *f, int depth)
{
    int left = tf_operand (f, depth);
    while (left >= 0 && f->token >= TF_EQ) {
        int op = f->token;
        tf_next (f);
        int right = tf_operand (f, depth);
        if (right < 0)
            return right;
        left = tf_node (f, op, left, right);
        if (left >= 0 && op >= TF_MATCH) {
            struct tf_node *p = &f->node[right], *n = &f->node[left];
            if (p->op != TF_STRING || !p->text) {
                strcpy (f->wrong, "(null)");
                return -1;
            }
            if (regcomp (&n->re, p->text, REG_EXTENDED | REG_NOSUB)) {
                strcpy (f->wrong, "Invalid regular expression");
                return -1;
            }
            n->has_re = 1;
        }
    }
    return left;
}

static int
tf_expression (struct tf *f, int depth)
{
    int left = tf_comparison (f, depth);
    while (left >= 0 && (f->token == TF_AND || f->token == TF_OR)) {
        int op = f->token;
        tf_next (f);
        int right = tf_comparison (f, depth);
        if (right < 0)
            return right;
        left = tf_node (f, op, left, right);
    }
    return left;
}

BOS_SHARED int
tf_parse (struct tf *f, const char *text)
{
    f->at = text;
    tf_next (f);
    f->root = tf_expression (f, 0);
    if (f->root >= 0 && f->token != TF_END)
        f->root = tf_wrong (f, 1);
    if (f->root < 0)
        return -1;
    for (int i = 0; i < f->count; i++)
        if (f->node[i].op == TF_HOLDER && f->node[i].text
            && (f->node[i].column = f->column (f->node[i].text)) < 0) {
            free (f->word);
            f->word = strdup (f->node[i].text);
            return -1;
        }
    return 0;
}

static int
tf_true (const struct tf_value *v)
{
    return v->kind == TF_VTEXT ? *v->s != 0 : v->n != 0;
}

/* Give V the type of TO: 1, 0 when it has no value, or -1 with errno. */
static int
tf_cast (struct tf_value *v, const struct tf_value *to)
{
    char *end;
    if (v->kind == to->kind)
        return to->kind == TF_VTEXT || !v->none || !to->whole || !v->whole;
    if (to->kind == TF_VTEXT) {
        if (v->kind == TF_VBOOL)
            v->s = v->n != 0 ? "true" : "false";
        else if (v->none)
            v->s = "0";
        v->none = 0;
    } else if (v->none && v->kind == TF_VTEXT)
        return 0;
    else if (to->kind == TF_VBOOL)
        v->n = v->kind == TF_VTEXT ? !strcmp (v->s, "1") || !strcasecmp (v->s, "true") : v->n != 0;
    else if (v->kind == TF_VTEXT) {
        v->n = to->whole ? (double) strtoll (v->s, &end, 10) : strtod (v->s, &end);
        if (end == v->s || *end) {
            errno = EINVAL;
            return -1;
        }
    }
    v->kind = to->kind;
    return 1;
}

/* The value of node N for ROW; -1 with errno when it has none. */
static int
tf_value (struct tf *f, int n, void *row, struct tf_value *out)
{
    struct tf_node *e = &f->node[n];
    struct tf_value a, b;
    memset (out, 0, sizeof *out);
    out->kind = TF_VBOOL;
    out->s = "";
    switch (e->op) {
    case TF_TRUE: case TF_FALSE:
        out->n = e->op == TF_TRUE;
        return 0;
    case TF_STRING:
        out->kind = TF_VTEXT;
        out->s = e->text ? e->text : "";
        return 0;
    case TF_COUNT: case TF_FLOAT:
        out->kind = TF_VNUMBER;
        out->s = e->text ? e->text : "";
        out->n = e->number;
        out->whole = e->op == TF_COUNT;
        f->counted = 1;
        return 0;
    case TF_HOLDER: {
        int number = 0;
        const char *s = f->value (row, e->column, &number);
        out->column = 1;
        out->s = s ? s : "";
        out->kind = number ? TF_VNUMBER : TF_VTEXT;
        out->none = !*out->s;
        out->n = number ? strtod (out->s, NULL) : 0;
        out->whole = 1;
        f->counted |= number;
        return 0;
    }
    case TF_NOT:
        if (tf_value (f, e->left, row, &a) < 0)
            return -1;
        out->n = !tf_true (&a);
        return 0;
    case TF_AND: case TF_OR:
        if (tf_value (f, e->left, row, &a) < 0)
            return -1;
        out->n = tf_true (&a);
        if ((out->n != 0) == (e->op == TF_OR))
            return 0;
        if (tf_value (f, e->right, row, &b) < 0)
            return -1;
        out->n = tf_true (&b);
        return 0;
    }
    if (tf_value (f, e->left, row, &a) < 0 || tf_value (f, e->right, row, &b) < 0)
        return -1;
    if (e->has_re) {
        if (a.kind == TF_VBOOL || (a.kind == TF_VNUMBER && !a.column)) {
            /* what is reported depends on whether a number was read before */
            errno = f->counted ? 0 : ENOTTY;
            return -1;
        }
        if (a.kind == TF_VNUMBER && a.none)
            a.s = "0";
        out->n = (regexec (&e->re, a.s, 0, NULL, 0) == 0) == (e->op == TF_MATCH);
        return 0;
    }
    /* the type of a constant decides, otherwise the one of the left side */
    int order, turn = a.column && !b.column;
    if (!a.none || !b.column || a.kind == TF_VTEXT) {
        int good = turn ? tf_cast (&a, &b) : tf_cast (&b, &a);
        if (good <= 0)
            return good;
    }
    if (a.kind == TF_VTEXT)
        order = a.none || b.none ? b.none - a.none : strcmp (a.s, b.s);
    else if (a.column && a.none && (b.column || b.whole))
        return 0;               /* a number that is not there */
    else if (b.column && b.none && a.whole)
        return 0;
    else
        order = (a.n > b.n) - (a.n < b.n);
    out->n = e->op == TF_EQ ? order == 0 : e->op == TF_NE ? order != 0
             : e->op == TF_LE ? order <= 0 : e->op == TF_LT ? order < 0
             : e->op == TF_GE ? order >= 0 : order > 0;
    return 0;
}

BOS_SHARED int
tf_test (struct tf *f, void *row)
{
    struct tf_value v;
    f->counted = 0;
    return tf_value (f, f->root, row, &v) < 0 ? -1 : tf_true (&v);
}

#endif
#endif
