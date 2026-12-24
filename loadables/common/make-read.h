/* SPDX-License-Identifier: MIT */
/* make-read.h: the makefiles of make: lines, conditionals, definitions,
   includes and rules, and the table of files the rules are about. Written
   for bash-os from the make manual, POSIX and the observed behaviour of GNU
   make 4.4.1; no code is copied from it. */
#ifndef BASHOS_MAKE_READ_H
#define BASHOS_MAKE_READ_H

/* ---- files, prerequisites and recipes ---- */

/* Times are nanoseconds, with four that stand for something else. */
typedef long long mk_time;
#define MK_UNASKED 0
#define MK_ABSENT 1
#define MK_ANCIENT 2
#define MK_NOW LLONG_MAX

struct mk_recipe {
    struct mk_loc at;                   /* its first line */
    char *text;
    char **lines;                       /* split by mk_recipe_lines */
    unsigned char *runs_make;           /* the line has $(MAKE) in it */
    int n, builtin;
};

struct mk_dep {
    struct mk_dep *next;
    char *name;
    struct mk_file *file;
    char *stem;                         /* of a static pattern rule */
    int order_only, wait, changed, implicit;
    int again;                          /* name is text to expand once more */
};

enum mk_stage { MK_IDLE, MK_WAITING, MK_RUNNING, MK_FINISHED };

struct mk_file {
    char *name;
    char *found;                        /* where VPATH led to */
    struct mk_file *alias;              /* a file with that name is known */
    struct mk_dep *deps;
    struct mk_recipe *recipe;
    char *stem;
    struct mk_file *next_colon;         /* the next `::' rule for this name */
    struct mk_file *head;               /* the first of them */
    struct mk_file *parent;
    struct mk_file **siblings;          /* made by the same run */
    int n_siblings;
    struct mk_scope *scope;
    struct mk_loc at;
    mk_time time, time_before;
    enum mk_stage stage;
    int status;                         /* MK_OK and so on, once done */
    int is_target, double_colon, phony, precious, intermediate, secondary, keep;
    int silent, ignore, explicit, builtin;
    int tried_implicit, updating, done, ran, quiet_absent, local, pattern_scoped, expanded, reported;
    int pass, own_scope, recipe_target, no_parallel, shuffled;
};

enum { MK_OK, MK_NEEDED, MK_FAILED };

MK_STATE struct mk_table mk_files;
MK_STATE struct mk_file **mk_file_list;   /* in the order they were met */
MK_STATE size_t mk_n_files, mk_file_room;

static struct mk_file *
mk_known (const char *name)
{
    struct mk_entry *e = mk_find (&mk_files, name, strlen (name), 0);
    struct mk_file *f = e ? e->value : NULL;
    while (f && f->alias)
        f = f->alias;
    return f;
}

static struct mk_file *
mk_new_file (const char *name)
{
    struct mk_file *f = xmalloc (sizeof *f);
    memset (f, 0, sizeof *f);
    f->name = savestring (name);
    f->head = f;
    if (mk_n_files == mk_file_room)
        mk_file_list = xrealloc (mk_file_list, (mk_file_room = mk_file_room * 2 + 64) * sizeof *mk_file_list);
    mk_file_list[mk_n_files++] = f;
    return f;
}

static struct mk_file *
mk_file (const char *name)
{
    struct mk_file *f = mk_known (name);
    if (f)
        return f;
    f = mk_new_file (name);
    mk_find (&mk_files, name, strlen (name), 1)->value = f;
    return f;
}

static struct mk_scope *
mk_file_scope (struct mk_file *f)
{
    if (!f->scope)
        f->scope = mk_push_scope (&mk_globals);
    return f->scope;
}

/* ---- pattern rules and pattern variables ---- */

struct mk_pattern {
    struct mk_pattern *next;
    char **targets;
    struct { char *text, *percent; size_t fixed; } *shape;      /* the targets, unquoted */
    int n;
    struct mk_dep *deps;
    struct mk_recipe *recipe;
    int terminal, in_use;
};

MK_STATE struct mk_pattern *mk_patterns;
MK_STATE size_t mk_n_patterns;

struct mk_pattern_var {
    struct mk_pattern_var *next;
    char *pattern;
    const char *percent;
    struct mk_define *define;
};

MK_STATE struct mk_pattern_var *mk_pattern_vars;

/* vpath lines: the directories to look in for names of a pattern. */
struct mk_vpath { struct mk_vpath *next; char *pattern; const char *percent; char **dirs; int n; };

MK_STATE struct mk_vpath *mk_vpaths;

/* ---- words of a rule ---- */

/* The first of the letters of STOP in P that is not quoted by a backslash
   and does not stand inside a variable reference. */
static char *
mk_unquoted (const char *p, const char *stop)
{
    for (; *p; p++) {
        if (*p == '\\' && p[1]) {
            p++;
            continue;
        }
        if (*p == '$') {
            if (p[1] == '(' || p[1] == '{') {
                const char *end = mk_closing (p + 2, p[1], p[1] == '(' ? ')' : '}');
                if (!end)
                    return NULL;
                p = end;
            } else if (p[1])
                p++;
            continue;
        }
        if (strchr (stop, *p))
            return (char *) p;
    }
    return NULL;
}

struct mk_names { char **v; int n; };

static void
mk_add_name (struct mk_names *names, char *name)
{
    if (!(names->n & (names->n + 1)) || !names->v)
        names->v = xrealloc (names->v, (names->n * 2 + 2) * sizeof *names->v);
    names->v[names->n++] = name;
}

/* Split TEXT into file names: backslashes that quote are taken out, `./' in
   front goes, wildcards and ~ are replaced by what they stand for, and
   lib(a b) is lib(a) and lib(b). */
static struct mk_names
mk_file_names (const char *text, int globs)
{
    struct mk_names names = { 0 };
    const char *p = text;
    while (*(p = mk_skip (p))) {
        struct mk_text word = { 0 };
        int wild = 0;
        const char *start = p;
        for (; *p && !MK_SPACE (*p); p++) {
            if (*p == '\\' && p[1] && (MK_SPACE (p[1]) || strchr (":#=|\\", p[1]))) {
                /* Only backslashes before something special quote. */
                const char *q = p;
                while (*q == '\\')
                    q++;
                size_t slashes = q - p;
                if (!*q || !(MK_SPACE (*q) || strchr (":#=|", *q))) {
                    mk_put (&word, p, slashes);
                    p = q - 1;
                    continue;
                }
                mk_put (&word, p, slashes / 2);
                p = q - 1;
                if (slashes % 2) {
                    mk_putc (&word, *q);
                    p = q;
                }
                continue;
            }
            if (strchr ("*?[", *p))
                wild = 1;
            mk_putc (&word, *p);
        }
        char *name = mk_text_done (&word);
        /* lib(a b): the members up to the closing bracket. */
        char *open = strchr (name, '(');
        if (open && open != name && name[strlen (name) - 1] != ')') {
            const char *close = strchr (start, ')');
            if (close && !MK_SPACE (close[-1])) {
                char *archive = mk_dup (name, open - name);
                const char *member = strchr (start, '(') + 1;
                size_t len;
                char *inside = mk_dup (member, close - member);
                const char *q = inside;
                for (char *w; (w = mk_next_word (&q, &len));)
                    mk_add_name (&names, mk_format ("%s(%.*s)", archive, (int) len, w));
                p = close + 1;
                continue;
            }
        }
        while (name[0] == '.' && name[1] == '/') {
            char *rest = name + 2;
            while (*rest == '/')
                rest++;
            if (!*rest) {
                name = "./";
                break;
            }
            name = rest;
        }
        char *home = globs ? mk_tilde (name) : NULL;
        if (home)
            name = home;
        if (globs && wild) {
            glob_t found;
            memset (&found, 0, sizeof found);
            if (glob (name, 0, NULL, &found) == 0 && found.gl_pathc) {
                for (size_t i = 0; i < found.gl_pathc; i++)
                    mk_add_name (&names, savestring (found.gl_pathv[i]));
                globfree (&found);
                continue;
            }
        }
        mk_add_name (&names, name);
    }
    return names;
}

/* A file named on the command line is one word, whatever is in it. */
static char *
mk_command_line_file (const char *word)
{
    if (!*word)
        mk_fatal (NULL, "empty string invalid as file name");
    char *name = mk_tilde (word);
    if (!name)
        name = savestring (word);
    while (name[0] == '.' && name[1] == '/') {
        name += 2;
        while (*name == '/')
            name++;
    }
    return *name ? name : "./";
}

/* The prerequisites a text lists: those after a `|' are only for order. */
static struct mk_dep *
mk_read_deps (const char *text)
{
    struct mk_dep *first = NULL, **last = &first;
    char *copy = savestring (text), *bar = mk_unquoted (copy, "|");
    char *part[2] = { copy, bar ? bar + 1 : NULL };
    if (bar)
        *bar = '\0';
    int wait = 0;
    for (int k = 0; k < 2 && part[k]; k++) {
        struct mk_names names = mk_file_names (part[k], 1);
        for (int i = 0; i < names.n; i++) {
            if (!strcmp (names.v[i], ".WAIT")) {
                wait = 1;
                continue;
            }
            struct mk_dep *d = xmalloc (sizeof *d);
            memset (d, 0, sizeof *d);
            d->name = names.v[i];
            d->order_only = k;
            d->wait = wait;
            wait = 0;
            *last = d;
            last = &d->next;
        }
    }
    return first;
}

/* ---- definitions ---- */

enum mk_flavor { MK_RECURSIVE, MK_SIMPLE, MK_POSIX_SIMPLE, MK_SHELL, MK_APPEND, MK_CONDITIONAL };

struct mk_define {
    char *name, *value;                 /* as written, not yet expanded */
    enum mk_flavor flavor;
    int override, private, export, is_define, is_undefine;
    struct mk_loc at;
};

/* Whether P starts an assignment: a name, blanks and an operator. */
static int
mk_assignment (const char *p, struct mk_define *def)
{
    const char *start = p = mk_skip (p), *name_end = NULL;
    for (;; p++) {
        if (!*p)
            return 0;
        if (*p == '$') {
            if (name_end)
                return 0;
            if (p[1] == '(' || p[1] == '{') {
                const char *end = mk_closing (p + 2, p[1], p[1] == '(' ? ')' : '}');
                if (!end)
                    return 0;
                p = end;
            } else if (p[1])
                p++;
            continue;
        }
        if (MK_SPACE (*p)) {
            if (!name_end)
                name_end = p;
            continue;
        }
        const char *op = p;
        enum mk_flavor flavor;
        size_t len;
        if (*p == '=')
            flavor = MK_RECURSIVE, len = 1;
        else if (!strncmp (p, ":::=", 4))
            flavor = MK_POSIX_SIMPLE, len = 4;
        else if (!strncmp (p, "::=", 3))
            flavor = MK_SIMPLE, len = 3;
        else if (!strncmp (p, ":=", 2))
            flavor = MK_SIMPLE, len = 2;
        else if (!strncmp (p, "+=", 2))
            flavor = MK_APPEND, len = 2;
        else if (!strncmp (p, "?=", 2))
            flavor = MK_CONDITIONAL, len = 2;
        else if (!strncmp (p, "!=", 2))
            flavor = MK_SHELL, len = 2;
        else if (*p == ':' || name_end)
            return 0;
        else
            continue;
        if (!name_end)
            name_end = op;
        def->flavor = flavor;
        def->name = mk_dup (start, name_end - start);
        def->value = savestring (mk_skip (op + len));
        return 1;
    }
}

static int
mk_is_word (const char *p, const char *word)
{
    size_t n = strlen (word);
    return !strncmp (p, word, n) && (!p[n] || MK_SPACE (p[n]));
}

/* An assignment with the words that may stand in front of one, or the first
   line of a `define', or an `undefine'. */
static int
mk_read_define (const char *p, struct mk_define *def)
{
    memset (def, 0, sizeof *def);
    def->at = mk.at ? *mk.at : (struct mk_loc) { NULL, 0 };
    for (;;) {
        p = mk_skip (p);
        if (!*p)
            return 0;
        if (mk_assignment (p, def))
            return 1;
        if (mk_is_word (p, "export"))
            def->export = 1;
        else if (mk_is_word (p, "override"))
            def->override = 1;
        else if (mk_is_word (p, "private"))
            def->private = 1;
        else if (mk_is_word (p, "define")) {
            def->is_define = 1;
            p = mk_skip (mk_word_end (p));
            def->flavor = MK_RECURSIVE;
            def->value = NULL;
            struct mk_define inner;
            if (mk_assignment (p, &inner)) {
                def->name = inner.name;
                def->flavor = inner.flavor;
                if (*inner.value)
                    mk_warn (mk.at, "extraneous text after 'define' directive");
            } else
                def->name = mk_trim (savestring (p));
            return 1;
        } else if (mk_is_word (p, "undefine")) {
            def->is_undefine = 1;
            def->name = mk_trim (savestring (mk_skip (mk_word_end (p))));
            return 1;
        } else
            return 0;
        p = mk_word_end (p);
    }
}

/* Give NAME its value in SCOPE. */
static struct mk_var *
mk_define_in (struct mk_scope *scope, const char *name, const char *text, enum mk_flavor flavor,
              enum mk_origin origin)
{
    struct mk_scope *was = mk_scope;
    mk_scope = scope;
    struct mk_var *old = mk_var (name), *own = mk_var_in (scope, name, strlen (name)), *v = NULL;
    char *value;
    switch (flavor) {
    case MK_SIMPLE:
        value = mk_expand (text);
        v = mk_set_in (scope, name, strlen (name), value, origin, 0);
        break;
    case MK_POSIX_SIMPLE: {
        struct mk_text quoted = { 0 };
        value = mk_expand (text);
        for (const char *p = value; *p; p++) {
            if (*p == '$')
                mk_putc (&quoted, '$');
            mk_putc (&quoted, *p);
        }
        v = mk_set_in (scope, name, strlen (name), mk_text_done (&quoted), origin, 1);
        break;
    }
    case MK_SHELL:
        value = mk_expand (text);
        v = mk_set_in (scope, name, strlen (name), mk_shell_output (value), origin, 1);
        break;
    case MK_CONDITIONAL:
        v = old ? old : mk_set_in (scope, name, strlen (name), text, origin, 1);
        break;
    case MK_APPEND:
        if (own) {
            /* The command line's value is not added to. */
            if ((int) own->origin > (int) origin) {
                v = own;
                break;
            }
            value = own->recursive ? savestring (text) : mk_expand (text);
            char *whole = *own->value ? mk_format ("%s %s", own->value, value) : value;
            int append = own->append;
            v = mk_set_in (scope, name, strlen (name), whole, origin, own->recursive);
            v->append = append;
        } else if (scope != &mk_globals) {
            int simple = old && !old->recursive;
            value = simple ? mk_expand (text) : savestring (text);
            v = mk_set_in (scope, name, strlen (name), value, origin, !simple);
            v->append = 1;
        } else
            v = mk_set_in (scope, name, strlen (name), text, origin, 1);
        break;
    default:
        v = mk_set_in (scope, name, strlen (name), text, origin, 1);
    }
    mk_scope = was;
    /* The command line wins over what is set for one target, too. */
    struct mk_var *global = scope == &mk_globals || origin >= MK_COMMAND ? NULL : mk_var_in (&mk_globals, name, strlen (name));
    if (global && (global->origin == MK_COMMAND || global->origin == MK_ENV_WINS)) {
        v = mk_set_in (scope, name, strlen (name), global->value, global->origin, global->recursive);
        v->append = 0;
    }
    if (scope == &mk_globals && !strcmp (name, ".RECIPEPREFIX"))
        mk.recipe_prefix = *v->value ? *v->value : '\t';
    if (scope == &mk_globals && !strcmp (name, "MAKEFLAGS"))
        mk_flags_changed ();
    return v;
}

static struct mk_var *
mk_apply_define (struct mk_scope *scope, struct mk_define *def)
{
    char *name = mk_trim (mk_expand (def->name));
    if (!*name)
        mk_fatal (&def->at, "empty variable name");
    enum mk_origin origin = def->override ? MK_OVERRIDE : MK_FILE;
    if (def->is_undefine) {
        mk_undefine (scope, name, origin);
        return NULL;
    }
    struct mk_var *v = mk_define_in (scope, name, def->value, def->flavor, origin);
    if (def->private)
        v->private = 1;
    if (def->export)
        v->export = MK_EXPORT_YES;
    return v;
}

/* ---- the rule being read ---- */

MK_STATE struct mk_pending {
    int open;
    struct mk_names targets;
    char *deps;                         /* text, expanded once */
    char *pattern;                      /* of a static pattern rule */
    int double_colon, grouped;
    struct mk_loc at, recipe_at;
    struct mk_text recipe;
    int has_recipe;
} mk_rule;

MK_STATE int mk_goals_from_here = 1;      /* not in the files of $MAKEFILES */

static int
mk_is_special (const char *name)
{
    static const char *const names[] = {
        ".PHONY", ".SUFFIXES", ".DEFAULT", ".PRECIOUS", ".INTERMEDIATE", ".NOTINTERMEDIATE", ".SECONDARY",
        ".SECONDEXPANSION", ".DELETE_ON_ERROR", ".IGNORE", ".LOW_RESOLUTION_TIME", ".SILENT",
        ".EXPORT_ALL_VARIABLES", ".NOTPARALLEL", ".ONESHELL", ".POSIX", ".WAIT", NULL
    };
    for (int i = 0; names[i]; i++)
        if (!strcmp (names[i], name))
            return 1;
    return 0;
}

/* A target such as .c or .c.o whose suffixes are all known is a rule for
   those suffixes. */
static int
mk_suffix_pair (const char *name, char **from, char **to)
{
    struct mk_file *known = mk_known (".SUFFIXES");
    if (*name != '.' || strchr (name, '/') || !known)
        return 0;
    for (struct mk_dep *a = known->deps; a; a = a->next) {
        size_t n = strlen (a->name);
        if (strncmp (name, a->name, n))
            continue;
        if (!name[n]) {
            *from = a->name;
            *to = NULL;
            return 1;
        }
        for (struct mk_dep *b = known->deps; b; b = b->next)
            if (!strcmp (b->name, name + n)) {
                *from = a->name;
                *to = b->name;
                return 1;
            }
    }
    return 0;
}

static struct mk_dep *
mk_copy_deps (const struct mk_dep *deps)
{
    struct mk_dep *first = NULL, **last = &first;
    for (; deps; deps = deps->next) {
        struct mk_dep *d = xmalloc (sizeof *d);
        *d = *deps;
        d->name = savestring (deps->name);
        d->next = NULL;
        *last = d;
        last = &d->next;
    }
    return first;
}

/* Text that is to be expanded a second time stands as one prerequisite until
   then. */
static struct mk_dep *
mk_deps_from (const char *text)
{
    if (!mk.second_expansion || !strchr (text, '$'))
        return mk_read_deps (text);
    struct mk_dep *d = xmalloc (sizeof *d);
    memset (d, 0, sizeof *d);
    d->name = savestring (text);
    d->again = 1;
    return d;
}

static int
mk_same_deps (const struct mk_dep *a, const struct mk_dep *b)
{
    for (; a && b; a = a->next, b = b->next)
        if (strcmp (a->name, b->name))
            return 0;
    return !a && !b;
}

/* Add a pattern rule; one with the same targets and prerequisites goes. */
static void
mk_add_pattern (char **targets, int n, struct mk_dep *deps, struct mk_recipe *recipe, int terminal,
                int replace)
{
    struct mk_pattern **at = &mk_patterns;
    while (*at) {
        struct mk_pattern *r = *at;
        int same = r->n == n && mk_same_deps (r->deps, deps);
        for (int i = 0; i < n && same; i++)
            same = !strcmp (r->targets[i], targets[i]);
        if (same) {
            if (!replace)
                return;
            *at = r->next;
            mk_n_patterns--;
            continue;
        }
        at = &r->next;
    }
    struct mk_pattern *r = xmalloc (sizeof *r);
    memset (r, 0, sizeof *r);
    r->targets = targets;
    r->n = n;
    r->deps = deps;
    r->recipe = recipe;
    r->terminal = terminal;
    r->shape = xmalloc (n * sizeof *r->shape);
    for (int i = 0; i < n; i++) {
        r->shape[i].text = savestring (targets[i]);
        r->shape[i].percent = mk_percent (r->shape[i].text);
        r->shape[i].fixed = strlen (r->shape[i].text) - 1;
    }
    *at = r;
    mk_n_patterns++;
}

static void
mk_default_goal (const char *name)
{
    char *from, *to;
    if (!mk_goals_from_here || (*name == '.' && !strchr (name, '/')) || mk_suffix_pair (name, &from, &to))
        return;
    struct mk_var *goal = mk_var (".DEFAULT_GOAL");
    if (!goal || !*goal->value)
        mk_set (".DEFAULT_GOAL", name, MK_FILE, 0);
}

static struct mk_recipe *
mk_new_recipe (const char *text, struct mk_loc at)
{
    struct mk_recipe *r = xmalloc (sizeof *r);
    memset (r, 0, sizeof *r);
    r->text = savestring (text);
    r->at = at;
    return r;
}

static void
mk_special_target (const char *name)
{
    if (!strcmp (name, ".POSIX")) {
        mk.posix = 1;
        mk_set (".SHELLFLAGS", "-ec", MK_DEFAULT, 0);
        static const char *const posix[][2] = { { "ARFLAGS", "-rv" }, { "CC", "c99" }, { "CFLAGS", "-O1" },
                                                { "FC", "fort77" }, { "FFLAGS", "-O1" }, { "SCCSGETFLAGS", "-s" } };
        for (size_t i = 0; i < sizeof posix / sizeof *posix; i++)
            mk_set (posix[i][0], posix[i][1], MK_DEFAULT, 1);
    } else if (!strcmp (name, ".SECONDEXPANSION"))
        mk.second_expansion = 1;
    else if (!strcmp (name, ".ONESHELL"))
        mk.one_shell = 1;
}

/* Put DEPS with those a file has; the ones of the rule with the recipe are
   first, so that $< is one of them. */
static void
mk_join_deps (struct mk_file *f, struct mk_dep *deps, int first)
{
    if (!deps)
        return;
    struct mk_dep **end = first ? &deps : &f->deps;
    while (*end)
        end = &(*end)->next;
    if (first) {
        *end = f->deps;
        f->deps = deps;
    } else
        *end = deps;
}

/* The rule that has been read is complete: enter it. */
static void
mk_close_rule (void)
{
    struct mk_pending *r = &mk_rule;
    if (!r->open)
        return;
    r->open = 0;
    struct mk_loc *was = mk.at;
    mk.at = &r->at;
    struct mk_recipe *recipe = r->has_recipe ? mk_new_recipe (mk_text_done (&r->recipe), r->recipe_at) : NULL;
    int n_patterns = 0;
    for (int i = 0; i < r->targets.n; i++) {
        char *copy = savestring (r->targets.v[i]);
        if (!r->pattern && mk_percent (copy))
            n_patterns++;
        free (copy);
    }
    if (n_patterns) {
        /* The targets of an implicit rule go together. */
        char **targets = xmalloc (r->targets.n * sizeof *targets);
        int n = 0;
        for (int i = 0; i < r->targets.n; i++) {
            char *copy = savestring (r->targets.v[i]);
            if (mk_percent (copy))
                targets[n++] = savestring (r->targets.v[i]);
        }
        if (n < r->targets.n)
            mk_warn (mk.at, "*** mixed implicit and normal rules: deprecated syntax");
        mk_add_pattern (targets, n, mk_deps_from (r->deps), recipe, r->double_colon, 1);
        if (n == r->targets.n) {
            mk.at = was;
            return;
        }
    }
    if (r->grouped && !recipe)
        mk_fatal (mk.at, "grouped targets must provide a recipe");
    struct mk_file **group = r->grouped ? xmalloc (r->targets.n * sizeof *group) : NULL;
    int n_group = 0;
    char *percent = r->pattern ? mk_percent (r->pattern) : NULL;
    struct mk_table seen = { 0 };
    for (int i = 0; i < r->targets.n; i++) {
        char *name = r->targets.v[i], *copy = savestring (name);
        if (!r->pattern && mk_percent (copy))
            continue;
        char *stem = NULL;
        struct mk_dep *deps = NULL;
        if (percent && !mk_matches (r->pattern, percent, name, strlen (name)))
            mk_warn (mk.at, "target '%s' doesn't match the target pattern", name);
        else if (percent) {
            size_t head = percent - r->pattern, tail = strlen (percent + 1);
            stem = mk_dup (name + head, strlen (name) - head - tail);
            deps = mk_deps_from (r->deps);
            for (struct mk_dep *d = deps; d; d = d->next) {
                if (d->again) {
                    d->stem = stem;
                    continue;
                }
                char *at = mk_percent (d->name);
                if (at) {
                    d->name = mk_format ("%.*s%s%s", (int) (at - d->name), d->name, stem, at + 1);
                    if (!*d->name)
                        mk_fatal (mk.at, "target '%s' leaves prerequisite pattern empty", name);
                }
                d->stem = stem;
            }
        } else
            deps = mk_deps_from (r->deps);

        mk_special_target (name);
        struct mk_file *f = mk_known (name);
        if (!strcmp (name, ".SUFFIXES")) {
            f = mk_file (name);
            if (!deps && !recipe)
                f->deps = NULL;
            f->is_target = 1;
            mk_join_deps (f, deps, 0);
            continue;
        }
        struct mk_entry *repeat = mk_find (&seen, name, strlen (name), 1);
        if (f && f->is_target && f->double_colon != r->double_colon)
            mk_fatal (mk.at, "target file '%s' has both : and :: entries", name);
        if (repeat->value && !r->double_colon) {
            mk_warn (mk.at, "target '%s' given more than once in the same rule", name);
            continue;
        }
        repeat->value = name;
        if (r->double_colon && f && f->is_target) {
            struct mk_file *next = mk_new_file (name);
            next->head = f;
            next->scope = f->scope;
            struct mk_file *last = f;
            while (last->next_colon)
                last = last->next_colon;
            last->next_colon = next;
            f = next;
        } else
            f = mk_file (name);
        if (recipe && f->recipe && !f->double_colon) {
            if (!f->recipe->builtin) {
                mk_warn (&recipe->at, "warning: overriding recipe for target '%s'", f->name);
                mk_warn (&f->recipe->at, "warning: ignoring old recipe for target '%s'", f->name);
            }
            f->recipe = NULL;
        }
        f->is_target = 1;
        f->explicit = 1;
        f->builtin = 0;
        f->double_colon = r->double_colon;
        if (!f->at.file || recipe)
            f->at = r->at;
        mk_join_deps (f, deps, recipe != NULL);
        if (recipe) {
            f->recipe = recipe;
            f->stem = stem;
        } else if (stem && !f->recipe)
            f->stem = stem;
        if (group)
            group[n_group++] = f;
        mk_default_goal (name);
    }
    for (int i = 0; i < n_group; i++) {
        group[i]->siblings = group;
        group[i]->n_siblings = n_group;
    }
    mk.at = was;
}

/* ---- conditionals ---- */

struct mk_if { struct mk_if *outer; int taken, active, had_else; };

struct mk_reader {
    const char *text;
    size_t pos, len;
    struct mk_loc at;
    struct mk_if *ifs;
    int no_targets;                     /* the last rule named nothing */
};

static int
mk_reading (const struct mk_reader *r)
{
    for (struct mk_if *i = r->ifs; i; i = i->outer)
        if (!i->active)
            return 0;
    return 1;
}

/* An argument of ifeq: up to the comma or the bracket, or in quotes. */
static int
mk_if_arguments (char *p, char **a, char **b)
{
    p = mk_skip (p);
    if (*p == '(') {
        int depth = 0;
        char *comma = NULL, *q = p + 1;
        for (; *q; q++) {
            if (*q == '(')
                depth++;
            else if (*q == ')' && depth-- == 0)
                break;
            else if (*q == ',' && !depth && !comma)
                comma = q;
        }
        if (!*q || !comma)
            return -1;
        *a = mk_dup (p + 1, comma - p - 1);
        size_t n = strlen (*a);
        while (n && MK_SPACE ((*a)[n - 1]))
            (*a)[--n] = '\0';
        comma = mk_skip (comma + 1);
        *b = comma < q ? mk_dup (comma, q - comma) : "";
        if (*mk_skip (q + 1))
            mk_warn (mk.at, "extraneous text after 'ifeq' directive");
        return 0;
    }
    char **to[2] = { a, b };
    for (int i = 0; i < 2; i++) {
        p = mk_skip (p);
        if (*p != '"' && *p != '\'')
            return -1;
        char *end = strchr (p + 1, *p);
        if (!end)
            return -1;
        *to[i] = mk_dup (p + 1, end - p - 1);
        p = end + 1;
    }
    if (*mk_skip (p))
        mk_warn (mk.at, "extraneous text after 'ifeq' directive");
    return 0;
}

/* Whether the test at P holds; -1 when it is not one. */
static int
mk_if_holds (char *p)
{
    char *word = p, *rest = mk_word_end (p);
    int is_not = word[2] == 'n';
    if (!strncmp (word + 2 + is_not, "def", 3)) {
        char *name = mk_trim (mk_expand (mk_skip (rest)));
        if (*mk_word_end (name))
            return -1;
        struct mk_var *v = mk_var (name);
        return (v && *v->value) != is_not;
    }
    char *a, *b;
    if (mk_if_arguments (rest, &a, &b) < 0)
        return -1;
    return (strcmp (mk_expand (a), mk_expand (b)) == 0) != is_not;
}

static int
mk_is_if (const char *p)
{
    return mk_is_word (p, "ifeq") || mk_is_word (p, "ifneq") || mk_is_word (p, "ifdef") || mk_is_word (p, "ifndef");
}

/* 1 when the line is a conditional and has been dealt with. */
static int
mk_conditional (struct mk_reader *r, char *p)
{
    if (mk_is_if (p)) {
        struct mk_if *i = xmalloc (sizeof *i);
        memset (i, 0, sizeof *i);
        int outside = mk_reading (r), holds = 0;
        if (outside) {
            holds = mk_if_holds (p);
            if (holds < 0)
                mk_fatal (mk.at, "invalid syntax in conditional");
        }
        i->active = i->taken = holds;
        i->outer = r->ifs;
        r->ifs = i;
        return 1;
    }
    if (mk_is_word (p, "endif")) {
        if (!r->ifs)
            mk_fatal (mk.at, "extraneous 'endif'");
        if (*mk_skip (p + 5))
            mk_warn (mk.at, "extraneous text after 'endif' directive");
        r->ifs = r->ifs->outer;
        return 1;
    }
    if (mk_is_word (p, "else")) {
        struct mk_if *i = r->ifs;
        if (!i)
            mk_fatal (mk.at, "extraneous 'else'");
        if (i->had_else)
            mk_fatal (mk.at, "only one 'else' per conditional");
        p = mk_skip (p + 4);
        r->ifs = i->outer;
        int outside = mk_reading (r);
        r->ifs = i;
        if (!*p) {
            i->had_else = 1;
            i->active = !i->taken;
        } else if (!mk_is_if (p)) {
            mk_warn (mk.at, "extraneous text after 'else' directive");
            i->had_else = 1;
            i->active = !i->taken;
        } else {
            i->active = 0;
            if (outside && !i->taken) {
                int holds = mk_if_holds (p);
                if (holds < 0)
                    mk_fatal (mk.at, "invalid syntax in conditional");
                i->active = i->taken = holds;
            }
        }
        return 1;
    }
    return 0;
}

/* ---- lines ---- */

/* The next line with those that continue it, its newline taken off; NULL at
   the end. The newlines inside stay. */
static char *
mk_next_line (struct mk_reader *r, int *n_lines)
{
    if (r->pos >= r->len)
        return NULL;
    struct mk_text line = { 0 };
    *n_lines = 0;
    for (;;) {
        const char *start = r->text + r->pos;
        const char *end = memchr (start, '\n', r->len - r->pos);
        size_t n = end ? (size_t) (end - start) : r->len - r->pos;
        r->pos += n + (end != NULL);
        ++*n_lines;
        if (memchr (start, '\0', n)) {
            mk_warn (&r->at, "warning: NUL character seen; rest of line ignored");
            n = strlen (start);
        }
        if (end && n && start[n - 1] == '\r')
            n--;
        mk_put (&line, start, n);
        size_t slashes = 0;
        while (slashes < n && start[n - 1 - slashes] == '\\')
            slashes++;
        if (!(slashes % 2) || !end || r->pos >= r->len)
            return mk_text_done (&line);
        mk_putc (&line, '\n');
    }
}

/* Lines joined by a backslash are one: the break and the blanks round it are
   a single space. */
static char *
mk_join_lines (const char *line)
{
    struct mk_text out = { 0 };
    for (const char *p = line; *p; p++) {
        if (*p != '\n') {
            mk_putc (&out, *p);
            continue;
        }
        size_t slashes = 0;
        while (slashes < out.n && out.p[out.n - 1 - slashes] == '\\')
            slashes++;
        out.n -= (slashes + 1) / 2;
        out.p[out.n] = '\0';
        if (!(slashes % 2)) {
            mk_putc (&out, '\n');
            continue;
        }
        while (out.n && MK_BLANK (out.p[out.n - 1]))
            out.p[--out.n] = '\0';
        while (MK_BLANK (p[1]))
            p++;
        mk_putc (&out, ' ');
    }
    return mk_text_done (&out);
}

/* Cut the line at a `#' that is not quoted. */
static void
mk_cut_comment (char *line)
{
    char *out = line;
    for (char *p = line; *p;) {
        if (*p == '\\') {
            size_t slashes = strspn (p, "\\");
            if (p[slashes] == '#') {
                memset (out, '\\', slashes / 2);
                out += slashes / 2;
                p += slashes;
                if (!(slashes % 2))
                    break;
                *out++ = *p++;
                continue;
            }
            memmove (out, p, slashes);
            out += slashes;
            p += slashes;
            continue;
        }
        if (*p == '#')
            break;
        *out++ = *p++;
    }
    *out = '\0';
}

static void mk_eval (struct mk_reader *r);
static void mk_include (const char *names, int may_lack, struct mk_loc at);

/* The body of a `define', up to its `endef'. */
static char *
mk_read_body (struct mk_reader *r, struct mk_loc start)
{
    struct mk_text body = { 0 };
    int depth = 1, n, any = 0;
    for (char *line; (line = mk_next_line (r, &n));) {
        r->at.line += n;
        if (*line != mk.recipe_prefix) {
            char *plain = mk_join_lines (line);
            char *p = mk_skip (plain);
            if (mk_is_word (p, "endef")) {
                mk_cut_comment (p);
                if (!--depth) {
                    if (*mk_skip (p + 5)) {
                        struct mk_loc at = { r->at.file, r->at.line - n };
                        mk_warn (&at, "extraneous text after 'endef' directive");
                    }
                    return mk_text_done (&body);
                }
            } else if (mk_is_word (p, "define"))
                depth++;
        }
        if (any++)
            mk_putc (&body, '\n');
        mk_puts (&body, line);
    }
    mk_fatal (&start, "missing 'endef', unterminated 'define'");
}

static void
mk_read_vpath (char *rest)
{
    char *text = mk_expand (rest);
    size_t n;
    const char *p = text;
    char *w = mk_next_word (&p, &n);
    if (!w) {
        mk_vpaths = NULL;
        return;
    }
    char *pattern = mk_dup (w, n), *percent = mk_percent (pattern);
    char *dirs = mk_trim (savestring (p));
    if (!*dirs) {
        for (struct mk_vpath **at = &mk_vpaths; *at;)
            if (!strcmp ((*at)->pattern, pattern))
                *at = (*at)->next;
            else
                at = &(*at)->next;
        return;
    }
    struct mk_vpath *v = xmalloc (sizeof *v);
    memset (v, 0, sizeof *v);
    v->pattern = pattern;
    v->percent = percent;
    for (char *dir = strtok (dirs, ": \t"); dir; dir = strtok (NULL, ": \t")) {
        v->dirs = xrealloc (v->dirs, (v->n + 1) * sizeof *v->dirs);
        v->dirs[v->n++] = dir;
    }
    struct mk_vpath **at = &mk_vpaths;
    while (*at)
        at = &(*at)->next;
    *at = v;
}

static void
mk_read_export (const char *rest, int yes)
{
    char *text = mk_expand (rest);
    size_t n, count = 0;
    const char *p = text;
    for (char *w; (w = mk_next_word (&p, &n)); count++) {
        struct mk_entry *e = mk_find (&mk_globals.vars, w, n, 0);
        struct mk_var *v = e ? e->value : NULL;
        if (!v)
            v = mk_set_in (&mk_globals, w, n, "", MK_FILE, 0);
        v->export = yes ? MK_EXPORT_YES : MK_EXPORT_NO;
    }
    if (!count)
        mk.export_all = yes;
}

/* A variable for one target, or for all that match a pattern. */
static void
mk_target_variable (struct mk_names targets, struct mk_define *def)
{
    for (int i = 0; i < targets.n; i++) {
        char *name = savestring (targets.v[i]), *percent = mk_percent (name);
        if (!percent) {
            struct mk_file *f = mk_file (targets.v[i]);
            mk_apply_define (mk_file_scope (f), def);
            continue;
        }
        struct mk_pattern_var *v = xmalloc (sizeof *v);
        v->pattern = name;
        v->percent = percent;
        v->define = xmalloc (sizeof *v->define);
        *v->define = *def;
        /* A simple one is worked out where it stands. */
        if (def->flavor == MK_SIMPLE) {
            char *value = mk_expand (def->value);
            struct mk_text quoted = { 0 };
            for (const char *p = value; *p; p++) {
                if (*p == '$')
                    mk_putc (&quoted, '$');
                mk_putc (&quoted, *p);
            }
            v->define->value = mk_text_done (&quoted);
        }
        /* The longer patterns come later, and so win. */
        struct mk_pattern_var **at = &mk_pattern_vars;
        while (*at && strlen ((*at)->pattern) <= strlen (name))
            at = &(*at)->next;
        v->next = *at;
        *at = v;
    }
}

/* A line that is not a directive: a rule, or variables for targets. LINE is
   as written, with its comment and its breaks. */
static void
mk_read_rule (struct mk_reader *r, char *line)
{
    char *raw = savestring (line);
    /* What follows a `;' is recipe, comments and breaks and all. */
    char *stop = mk_unquoted (raw, ";#"), *recipe = NULL;
    if (stop) {
        if (*stop == ';')
            recipe = stop + 1;
        *stop = '\0';
    }
    char *text = mk_join_lines (raw);
    char *colon = mk_unquoted (text, ":");
    char *targets, *rest;
    if (colon) {
        targets = mk_expand_n (text, colon - text);
        /* A value may bring a colon of its own. */
        char *inner = mk_unquoted (targets, ":");
        if (inner) {
            rest = mk_format ("%s:%s", inner + 1, colon + 1);
            *inner = '\0';
        } else
            rest = colon + 1;
    } else {
        targets = mk_expand (text);
        colon = mk_unquoted (targets, ":");
        if (!colon) {
            if (!*mk_skip (targets)) {
                r->no_targets = 1;
                return;
            }
            char *p = mk_skip (text);
            if (!strncmp (text, "        ", 8))
                mk_fatal (mk.at, "missing separator (did you mean TAB instead of 8 spaces?)");
            if (!strncmp (p, "ifeq", 4) || !strncmp (p, "ifneq", 5))
                mk_fatal (mk.at, "missing separator (ifeq/ifneq must be followed by whitespace)");
            mk_fatal (mk.at, "missing separator");
        }
        *colon = '\0';
        rest = colon + 1;
        if (!recipe) {
            char *semi = mk_unquoted (rest, ";");
            if (semi) {
                *semi = '\0';
                recipe = semi + 1;
            }
        }
    }
    int double_colon = 0, grouped = 0;
    size_t n = strlen (targets);
    if (n && targets[n - 1] == '&' && (n < 2 || targets[n - 2] != '\\')) {
        grouped = 1;
        targets[n - 1] = '\0';
    }
    if (*rest == ':') {
        double_colon = 1;
        rest++;
    }
    struct mk_names names = mk_file_names (targets, 1);
    if (!names.n) {
        r->no_targets = 1;
        return;
    }
    r->no_targets = 0;

    struct mk_define def;
    if (mk_read_define (rest, &def) && !def.is_define && !def.is_undefine) {
        if (recipe) {                   /* the semicolon was part of the value */
            char *whole = mk_join_lines (mk_format ("%s;%s", rest, recipe));
            mk_cut_comment (whole);
            mk_read_define (whole, &def);
        }
        mk_target_variable (names, &def);
        return;
    }
    char *deps = mk_expand (rest);
    if (!recipe) {
        char *semi = mk_unquoted (deps, ";");
        if (semi) {
            *semi = '\0';
            recipe = semi + 1;
        }
    }
    char *pattern = NULL, *second = mk_unquoted (deps, ":");
    if (second) {
        *second = '\0';
        struct mk_names one = mk_file_names (deps, 0);
        if (!one.n)
            mk_fatal (mk.at, "missing target pattern");
        if (one.n > 1)
            mk_fatal (mk.at, "multiple target patterns");
        pattern = one.v[0];
        char *probe = savestring (pattern);
        if (!mk_percent (probe))
            mk_fatal (mk.at, "target pattern contains no '%%'");
        deps = second + 1;
    }
    memset (&mk_rule, 0, sizeof mk_rule);
    mk_rule.open = 1;
    mk_rule.targets = names;
    mk_rule.deps = deps;
    mk_rule.pattern = pattern;
    mk_rule.double_colon = double_colon;
    mk_rule.grouped = grouped;
    mk_rule.at = *mk.at;
    if (recipe) {
        mk_rule.has_recipe = 1;
        mk_rule.recipe_at = *mk.at;
        mk_puts (&mk_rule.recipe, mk_skip (recipe));
        mk_putc (&mk_rule.recipe, '\n');
    }
    /* Settings that change how the next lines are read. */
    for (int i = 0; i < names.n; i++)
        mk_special_target (names.v[i]);
}

static void
mk_eval (struct mk_reader *r)
{
    struct mk_loc here = r->at, *was = mk.at;
    mk.at = &here;
    int n, ignored_define = 0;
    for (char *line; (line = mk_next_line (r, &n));) {
        here = r->at;
        r->at.line += n;
        if (*line == mk.recipe_prefix) {
            if (r->no_targets)
                continue;
            if (mk_rule.open) {
                if (!mk_reading (r))
                    continue;
                if (!mk_rule.has_recipe) {
                    mk_rule.has_recipe = 1;
                    mk_rule.recipe_at = here;
                }
                mk_puts (&mk_rule.recipe, line + 1);
                mk_putc (&mk_rule.recipe, '\n');
                continue;
            }
        }
        char *text = mk_join_lines (line);
        mk_cut_comment (text);
        char *p = mk_skip (text);
        if (ignored_define) {
            if (mk_is_word (p, "endef"))
                ignored_define--;
            else if (mk_is_word (p, "define"))
                ignored_define++;
            continue;
        }
        if (!*p)
            continue;
        struct mk_define def;
        if (mk_read_define (text, &def)) {
            if (!mk_reading (r)) {
                ignored_define = def.is_define;
                continue;
            }
            mk_close_rule ();
            r->no_targets = 0;
            if (def.is_undefine && !*def.name)
                mk_fatal (mk.at, "empty variable name");
            if (def.is_define) {
                char *name = mk_trim (mk_expand (def.name));
                if (!*name)
                    mk_fatal (mk.at, "empty variable name");
                def.value = mk_read_body (r, here);
            }
            /* The blanks at the end of a value are part of it. */
            mk_apply_define (&mk_globals, &def);
            continue;
        }
        if (mk_conditional (r, p))
            continue;
        if (!mk_reading (r))
            continue;
        if (mk_is_word (p, "export") || mk_is_word (p, "unexport")) {
            mk_close_rule ();
            r->no_targets = 0;
            mk_read_export (mk_word_end (p), *p == 'e');
            continue;
        }
        if (mk_is_word (p, "vpath")) {
            mk_close_rule ();
            r->no_targets = 0;
            mk_read_vpath (mk_word_end (p));
            continue;
        }
        if (mk_is_word (p, "include") || mk_is_word (p, "-include") || mk_is_word (p, "sinclude")) {
            int may_lack = *p != 'i';
            char *names = mk_expand (mk_word_end (p));
            mk_close_rule ();
            r->no_targets = 0;
            if (*mk_skip (names)) {
                struct mk_if *ifs = r->ifs;
                r->ifs = NULL;
                mk_include (names, may_lack, here);
                r->ifs = ifs;
            }
            continue;
        }
        if (mk_is_word (p, "load") || mk_is_word (p, "-load")) {
            /* Extensions are programs for the other make. */
            mk_close_rule ();
            if (*p == '-')
                continue;
            mk_fatal (mk.at, "%s: failed to load", mk_trim (mk_expand (mk_word_end (p))));
        }
        if (*line == mk.recipe_prefix)
            mk_fatal (mk.at, "recipe commences before first target");
        mk_close_rule ();
        mk_read_rule (r, line);
    }
    if (r->ifs) {
        here = r->at;
        mk_fatal (mk.at, "missing 'endif'");
    }
    mk_close_rule ();
    mk.at = was;
}

static void
mk_eval_text (const char *text)
{
    struct mk_reader r;
    memset (&r, 0, sizeof r);
    r.text = savestring (text);
    r.len = strlen (text);
    if (mk.at)
        r.at = *mk.at;
    struct mk_pending held = mk_rule;
    memset (&mk_rule, 0, sizeof mk_rule);
    struct mk_scope *was = mk_scope;
    mk_scope = &mk_globals;
    mk_eval (&r);
    mk_scope = was;
    mk_rule = held;
}

/* ---- makefiles ---- */

struct mk_makefile {
    struct mk_makefile *next;
    char *name;
    int may_lack, missing, err, from_line, told;
    struct mk_loc at;
    mk_time time;
};

MK_STATE struct mk_makefile *mk_makefiles, **mk_last_makefile = &mk_makefiles;
MK_STATE char **mk_include_dirs;
MK_STATE int mk_n_include_dirs;

static void mk_on_interrupt (void);

static char *
mk_slurp (int fd, size_t *len)
{
    struct mk_text all = { 0 };
    char block[65536];
    ssize_t got;
    while ((got = read (fd, block, sizeof block)) != 0) {
        if (got < 0) {
            if (errno == EINTR) {
                mk_on_interrupt ();
                continue;
            }
            return NULL;
        }
        mk_put (&all, block, got);
    }
    *len = all.n;
    return mk_text_done (&all);
}

/* Read NAME, looking in the include directories when SEARCH. */
static struct mk_makefile *
mk_read_makefile (char *name, int search, int may_lack, struct mk_loc at)
{
    char *home = mk_tilde (name), *path = home ? home : name;
    int fd = open (path, O_RDONLY | O_CLOEXEC), err = errno;
    struct stat st;
    if (fd >= 0 && fstat (fd, &st) == 0 && S_ISDIR (st.st_mode)) {
        close (fd);
        fd = -1;
        err = EISDIR;
    }
    if (mk.debug & (MK_DEBUG_VERBOSE | MK_DEBUG_MAKEFILES)) {
        printf ("Reading makefile '%s'", path);
        printf ("%s%s...\n", search ? " (search path)" : "", may_lack ? " (don't care)" : "");
    }
    for (int i = 0; fd < 0 && err == ENOENT && search && *path != '/' && i < mk_n_include_dirs; i++) {
        char *there = mk_format ("%s/%s", mk_include_dirs[i], path);
        if ((fd = open (there, O_RDONLY | O_CLOEXEC)) >= 0)
            path = there;
    }
    struct mk_makefile *m = xmalloc (sizeof *m);
    memset (m, 0, sizeof *m);
    m->name = path;
    m->may_lack = may_lack;
    m->at = at;
    m->from_line = search;
    *mk_last_makefile = m;
    mk_last_makefile = &m->next;
    if (fd < 0) {
        m->missing = 1;
        m->err = err;
        return m;
    }
    struct mk_reader r;
    memset (&r, 0, sizeof r);
    r.text = mk_slurp (fd, &r.len);
    if (!r.text)
        mk_fatal (search ? &at : NULL, "%s: %s", path, strerror (errno));
    close (fd);
    if (r.len >= 3 && !memcmp (r.text, "\357\273\277", 3))
        r.pos = 3;
    r.at.file = path;
    r.at.line = 1;
    mk_apply_define (&mk_globals, &(struct mk_define) { .name = "MAKEFILE_LIST", .value = path,
                                                        .flavor = MK_APPEND });
    mk_eval (&r);
    return m;
}

static void
mk_include (const char *text, int may_lack, struct mk_loc at)
{
    struct mk_names names = mk_file_names (text, 1);
    struct mk_loc *was = mk.at;
    for (int i = 0; i < names.n; i++) {
        mk_read_makefile (names.v[i], 1, may_lack, at);
        mk.at = was;
    }
}

#endif
