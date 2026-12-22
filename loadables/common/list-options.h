/* SPDX-License-Identifier: MIT */
/* list-options.h: what the util-linux commands that print a table have in
   common: the names of the columns, -o, --output-all, --list-columns, and
   options that exclude each other. Include text-table.h's users' headers and
   loadables.h first. */
#ifndef BASHOS_LIST_OPTIONS_H
#define BASHOS_LIST_OPTIONS_H

#include "output-columns.h"
#include "text-table.h"

struct lo_col {
    const char *name;
    int hint;
    unsigned int flags;                 /* TT_* */
    const char *help;
};

/* Read the list of -o into S. A list that starts with "+" adds to what is
   there. 0, or -1 when a name is unknown or empty. */
static int
lo_select (struct bos_columns *s, const char *list, const struct lo_col *all, int n)
{
    const char *names[TT_COLUMNS];
    for (int i = 0; i < n; i++)
        names[i] = all[i].name;
    /* An empty list, or one that starts with a comma, ends the command
       without a word. */
    const char *first = *list == '+' ? list + 1 : list;
    if (!*first || *first == ',')
        return -1;
    size_t length = strlen (list);
    if (list[length - 1] == ',') {
        /* The last name is taken with the comma, if the others are known. */
        size_t last = length - 1;
        while (last && list[last - 1] != ',')
            last--;
        char *before = strndup (list, last ? last - 1 : 0);
        int bad = last > 1 && bos_select_columns (s, before, names, n);
        free (before);
        if (!bad)
            builtin_error ("unknown column: %s", list + last);
        return -1;
    }
    if (bos_select_columns (s, list, names, n))
        return -1;
    if (s->count > TT_COLUMNS) {
        builtin_error ("too many output columns");
        return -1;
    }
    return 0;
}

static void
lo_all (struct bos_columns *s, int n)
{
    s->count = 0;
    while (s->count < n) {
        s->index[s->count] = s->count;
        s->count++;
    }
}

/* Take the columns of S into T. */
static void
lo_table (struct tt *t, const struct bos_columns *s, const struct lo_col *all)
{
    t->ncols = s->count;
    for (int i = 0; i < s->count; i++)
        t->col[i] = (struct tt_col) { .name = all[s->index[i]].name, .hint = all[s->index[i]].hint,
                                      .flags = all[s->index[i]].flags };
}

/* What --list-columns prints: the columns of the command NAME, in the form
   of T, which is not used for anything else. The help of a column is its
   type and its description, separated by a "|" that follows "<...>". */
__attribute__ ((unused)) static void
lo_list (struct tt *t, const char *name, const struct lo_col *all, int n)
{
    static char title[64];
    snprintf (title, sizeof title, "%s-columns", name);
    t->title = title;
    t->no_heads = 1;
    t->ncols = 3;
    t->col[0] = (struct tt_col) { .name = "HOLDER", .flags = TT_RIGHT };
    t->col[1] = (struct tt_col) { .name = "TYPE" };
    t->col[2] = (struct tt_col) { .name = "DESCRIPTION" };
    t->ascii = tt_locale_ascii ();
    t->screen = tt_screen ();
    for (int i = 0; i < n; i++) {
        int row = tt_add (t, -1);
        const char *bar = strstr (all[i].help, ">|");
        if (row < 0 || !bar)
            continue;
        t->row[row].cell[0] = strdup (all[i].name);
        t->row[row].cell[1] = strndup (all[i].help, (size_t) (bar + 1 - all[i].help));
        t->row[row].cell[2] = strdup (bar + 2);
    }
    tt_print (t);
}

/* Options that exclude each other: GROUP has their characters in the order in
   which they are named. TAKEN is the one given before, 0 for none; returns -1
   with a message when NOW is another one of the group. */
static int
lo_exclusive (int *taken, int now, const char *group, const struct bos_longopt *longs)
{
    char text[200] = "";
    size_t n = 0;
    if (!strchr (group, now))
        return 0;
    if (!*taken || *taken == now) {
        *taken = now;
        return 0;
    }
    for (; *group; group++)
        for (const struct bos_longopt *l = longs; l->name; l++)
            if (l->val == *group) {
                n += (size_t) snprintf (text + n, sizeof text - n, " --%s", l->name);
                break;
            }
    builtin_error ("mutually exclusive arguments:%s", text);
    return -1;
}

#endif
