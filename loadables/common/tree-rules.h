/* SPDX-License-Identifier: MIT */
/* tree: the patterns of -P and -I, and the files .gitignore and .info. */
#ifndef BOS_TREE_RULES_H
#define BOS_TREE_RULES_H

#include "free-list.h"

struct tr_text { char **line; size_t count; };

/* One pattern, or in an .info file the last ones of a group with its text. */
struct tr_rule {
    char *pattern;
    int keep;                   /* !PATTERN */
    int dir_only, anchored;
    size_t text;                /* .info: the group */
};

/* The rules of one file. They hold for what is below a folder: SKIP characters
   of a path are before that folder, and BEFORE stands in their place. */
struct tr_rules {
    struct tr_rules *up;
    struct tr_rule *rule;
    size_t rules;
    struct tr_text *text;
    size_t texts, skip;
    char *before;
};

static void
tr_text_add (struct tr_text *t, const char *line, size_t len)
{
    t->line = xrealloc (t->line, (t->count + 1) * sizeof *t->line);
    char *copy = xmalloc (len + 1);
    memcpy (copy, line, len);
    copy[len] = 0;
    t->line[t->count++] = copy;
}

static void
tr_text_free (struct tr_text *t)
{
    bos_free_list (t->line, t->count);
    memset (t, 0, sizeof *t);
}

static int
tr_fold (int c, int fold)
{
    return fold && c < 128 ? tolower (c) : c;
}

/* What a pattern may do: letters in both cases, and [!a] as well as [^a]. */
enum { TR_FOLD = 1, TR_BANG = 2 };

/* Whether C is in the set that begins after the [ at P; *AFTER is behind it.
   -1 for a [ without an end, which stands for itself. */
static int
tr_in_set (const char *p, const char *end, int c, int how, const char **after)
{
    int not = p < end && (*p == '^' || (*p == '!' && how & TR_BANG)), in = 0, first = 1, fold = how & TR_FOLD;
    p += not;
    for (; p < end && (*p != ']' || first); first = 0) {
        if (*p == '\\' && p + 1 < end) p++;
        int from = (unsigned char) *p++, to = from;
        if (p + 1 < end && *p == '-' && p[1] != ']') {
            p++;
            if (*p == '\\' && p + 1 < end) p++;
            to = (unsigned char) *p++;
        }
        if (c >= from && c <= to) in = 1;
        if (fold && ((tolower (c) >= from && tolower (c) <= to) || (toupper (c) >= from && toupper (c) <= to))) in = 1;
    }
    if (p >= end) return -1;
    *after = p + 1;
    return in != not;
}

/* The pattern P..END against all of S. A * stays within a name, ** crosses /.
   A ? is one byte, as for git and for tree itself. */
static int
tr_glob (const char *p, const char *end, const char *s, int how)
{
    const char *star = NULL, *again = NULL;
    for (;;) {
        if (p < end && *p == '*') {
            if (p + 1 < end && p[1] == '*') {
                while (p < end && *p == '*') p++;
                if (p < end && *p == '/') {     /* also no folder at all */
                    if (tr_glob (p + 1, end, s, how)) return 1;
                    for (; *s; s++) if (*s == '/' && tr_glob (p + 1, end, s + 1, how)) return 1;
                    return 0;
                }
                if (p == end) return 1;
                for (;; s++) {
                    if (tr_glob (p, end, s, how)) return 1;
                    if (!*s) return 0;
                }
            }
            star = ++p;
            again = s;
            continue;
        }
        if (p == end && !*s) return 1;
        if (p < end && *s) {
            const char *next = p + 1;
            int c = (unsigned char) *s, same;
            if (*p == '?') {
                if (c != '/') { s++; p = next; continue; }
                same = 0;
            } else if (*p == '[' && (same = tr_in_set (p + 1, end, c, how, &next)) >= 0) {
                if (c == '/') same = 0;
            } else {
                if (*p == '\\' && p + 1 < end) { p++; next = p + 1; }
                same = tr_fold (c, how & TR_FOLD) == tr_fold ((unsigned char) *p, how & TR_FOLD);
            }
            if (same) { s++; p = next; continue; }
        }
        if (!star || !*again || *again == '/') return 0;
        s = ++again;
        p = star;
    }
}

/* A pattern of -P or -I: parts between |; one with / at its end is for folders,
   and an empty one beside others agrees with any name. */
static int
tr_choice (const char *p, const char *name, int dir, int fold)
{
    if (!*p) return 0;
    for (;;) {
        const char *end = p;
        int set = 0;
        for (; *end && (set || *end != '|'); end++) {
            if (*end == '\\' && end[1]) end++;
            else if (*end == '[') set = strchr (end, ']') != NULL;
            else if (*end == ']') set = 0;
        }
        const char *stop = end;
        if (stop == p) return 1;
        int only = stop > p + 1 && stop[-1] == '/';
        if (only) stop--;
        /* A name has no / that could agree with one in the middle. */
        if ((!only || dir) && !memchr (p, '/', (size_t) (stop - p)) && tr_glob (p, stop, name, fold)) return 1;
        if (!*end) return 0;
        p = end + 1;
    }
}

static int
tr_any (const struct tr_text *patterns, const char *name, int dir, int fold)
{
    for (size_t i = 0; i < patterns->count; i++)
        if (tr_choice (patterns->line[i], name, dir, fold)) return 1;
    return 0;
}

static void
tr_rules_free (struct tr_rules *r)
{
    if (!r) return;
    for (size_t i = 0; i < r->rules; i++) free (r->rule[i].pattern);
    for (size_t i = 0; i < r->texts; i++) tr_text_free (&r->text[i]);
    free (r->rule);
    free (r->text);
    free (r->before);
    free (r);
}

static void
tr_rule_add (struct tr_rules *r, const char *line, size_t len, int info)
{
    struct tr_rule one = { 0 };
    if (!info && *line == '!') { one.keep = 1; line++; len--; }
    else if (!info && *line == '\\' && len > 1 && (line[1] == '#' || line[1] == '!')) { line++; len--; }
    if (len > 1 && line[len - 1] == '/') { one.dir_only = 1; len--; }
    if (len && *line == '/') { one.anchored = 1; line++; len--; }
    if (!len) return;
    one.pattern = xmalloc (len + 1);
    memcpy (one.pattern, line, len);
    one.pattern[len] = 0;
    if (info || strchr (one.pattern, '/')) one.anchored = 1;
    one.text = r->texts;
    r->rule = xrealloc (r->rule, (r->rules + 1) * sizeof *r->rule);
    r->rule[r->rules++] = one;
}

/* Read the rules of FILE, above those of UP. NULL when it cannot be read. */
static struct tr_rules *
tr_rules_read (const char *file, int info, struct tr_rules *up, size_t skip, const char *before)
{
    FILE *f = fopen (file, "re");
    struct stat st;
    if (!f) return NULL;
    if (fstat (fileno (f), &st) == 0 && S_ISDIR (st.st_mode)) { fclose (f); return NULL; }
    struct tr_rules *r = xmalloc (sizeof *r);
    struct tr_text text = { 0 };
    char *line = NULL;
    size_t room = 0;
    ssize_t n;
    memset (r, 0, sizeof *r);
    r->up = up;
    r->skip = skip;
    r->before = savestring (before);
    while ((n = getline (&line, &room, f)) > 0) {
        size_t len = (size_t) n;
        if (line[len - 1] == '\n') line[--len] = 0;
        if (len && line[len - 1] == '\r') line[--len] = 0;
        if (info && *line == '\t') {
            if (r->rules) tr_text_add (&text, line + 1, len - 1);
            continue;
        }
        if (text.count) {       /* the group is complete */
            r->text = xrealloc (r->text, (r->texts + 1) * sizeof *r->text);
            r->text[r->texts++] = text;
            memset (&text, 0, sizeof text);
        }
        if (!info) while (len && line[len - 1] == ' ' && !(len > 1 && line[len - 2] == '\\')) line[--len] = 0;
        if (len && *line != '#') tr_rule_add (r, line, len, info);
    }
    if (info) {
        r->text = xrealloc (r->text, (r->texts + 1) * sizeof *r->text);
        r->text[r->texts++] = text;
    }
    free (line);
    fclose (f);
    return r;
}

/* The last rule that PATH, a DIR or not, agrees with; the nearest file first. */
static const struct tr_rule *
tr_rules_find (const struct tr_rules *r, const char *path, int dir, int fold, const struct tr_rules **from)
{
    for (; r; r = r->up) {
        if (strlen (path) < r->skip) continue;
        char *whole = xmalloc (strlen (r->before) + strlen (path + r->skip) + 1);
        const struct tr_rule *found = NULL;
        strcpy (whole, r->before);
        strcat (whole, path + r->skip);
        const char *base = strrchr (whole, '/');
        base = base ? base + 1 : whole;
        for (size_t i = r->rules; i-- && !found;) {
            const struct tr_rule *one = &r->rule[i];
            if (one->dir_only && !dir) continue;
            if (tr_glob (one->pattern, one->pattern + strlen (one->pattern), one->anchored ? whole : base, (fold ? TR_FOLD : 0) | TR_BANG)) found = one;
        }
        free (whole);
        if (found) { *from = r; return found; }
    }
    return NULL;
}
#endif
#include "free-list.h"
