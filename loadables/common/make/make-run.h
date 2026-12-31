/* SPDX-License-Identifier: MIT */
/* make-run.h: the part of make that brings files up to date: their times,
   the search for implicit rules, the order of the work and the jobs that do
   it. Written for bash-os from the make manual, POSIX and the observed
   behaviour of GNU make 4.4.1; no code is copied from it. */
#ifndef BASHOS_MAKE_RUN_H
#define BASHOS_MAKE_RUN_H

MK_STATE int mk_depth;

static void __attribute__ ((format (printf, 2, 3)))
mk_debug (int kind, const char *format, ...)
{
    if (!(mk.debug & kind) || (mk.rebuilding && !(mk.debug & MK_DEBUG_MAKEFILES)))
        return;
    printf ("%*s", mk_depth, "");
    va_list args;
    va_start (args, format);
    vprintf (format, args);
    va_end (args);
    fflush (stdout);
}

/* ---- times ---- */

static const char *
mk_shown (const struct mk_file *f)
{
    return f->found && !f->local ? f->found : f->name;
}

/* The archive and member of a name like lib(member). */
static int
mk_is_member (const char *name, char **archive, char **member)
{
    const char *open = strchr (name, '(');
    size_t n = strlen (name);
    if (!open || open == name || name[n - 1] != ')' || open + 2 >= name + n)
        return 0;
    if (archive)
        *archive = mk_dup (name, open - name);
    if (member)
        *member = mk_dup (open + 1, name + n - open - 2);
    return 1;
}

/* When MEMBER was put into the archive. */
static mk_time
mk_member_time (const char *archive, const char *member)
{
    FILE *file = fopen (archive, "r");
    char magic[8], head[61], *names = NULL;
    mk_time when = MK_ABSENT;
    if (!file)
        return when;
    if (fread (magic, 1, 8, file) != 8 || memcmp (magic, "!<arch>\n", 8)) {
        fclose (file);
        return when;
    }
    while (fread (head, 1, 60, file) == 60) {
        head[60] = '\0';
        long size = atol (mk_dup (head + 48, 10));
        char *name = mk_dup (head, 16);
        long at = ftell (file);
        if (!strncmp (name, "// ", 3)) {
            names = xmalloc (size + 1);
            names[fread (names, 1, size, file)] = '\0';
        } else if (name[0] == '/' && isdigit ((unsigned char) name[1]) && names) {
            char *full = names + atol (name + 1);
            name = mk_dup (full, strcspn (full, "/\n"));
        } else {
            char *end = strrchr (name, '/');
            if (end && end != name)
                *end = '\0';
            else
                mk_trim (name);
        }
        if (!strcmp (name, member)) {
            when = atoll (mk_dup (head + 16, 12)) * 1000000000LL + 3;
            break;
        }
        if (fseek (file, at + size + (size & 1), SEEK_SET) < 0)
            break;
    }
    fclose (file);
    return when;
}

static mk_time
mk_stat_time (const char *name)
{
    char *archive, *member;
    if (mk_is_member (name, &archive, &member))
        return mk_member_time (archive, member);
    struct stat st;
    int e;
    while ((e = stat (name, &st)) < 0 && errno == EINTR)
        ;
    if (e < 0) {
        if (errno != ENOENT && errno != ENOTDIR)
            mk_warn (NULL, "*** %s: %s", name, strerror (errno));
        return MK_ABSENT;
    }
    mk_time when = st.st_mtim.tv_sec * 1000000000LL + st.st_mtim.tv_nsec;
    if (mk.check_links) {
        struct stat link;
        if (lstat (name, &link) == 0 && S_ISLNK (link.st_mode)) {
            mk_time own = link.st_mtim.tv_sec * 1000000000LL + link.st_mtim.tv_nsec;
            if (own > when)
                when = own;
        }
    }
    return when <= MK_ANCIENT ? MK_ANCIENT + 1 : when;
}

MK_STATE int mk_started;                /* commands so far */

/* Whether NAME is there. The search for rules asks this very often, so each
   directory is read once; again only after a command has run and the
   directory has changed. */
struct mk_listing { struct mk_table names; struct timespec changed; int readable, sure, started; };

static int
mk_there (const char *name)
{
    MK_STATE struct mk_table listings;
    const char *slash = strrchr (name, '/'), *base = slash ? slash + 1 : name;
    if (!*base || !strcmp (base, ".") || !strcmp (base, ".."))
        return access (name, F_OK) == 0;
    size_t n = slash ? slash == name ? 1 : slash - name : 1;
    const char *dir = slash ? name : ".";
    struct mk_entry *e = mk_find (&listings, dir, n, 1);
    struct mk_listing *l = e->value;
    if (!l) {
        e->value = l = xmalloc (sizeof *l);
        memset (l, 0, sizeof *l);
        l->started = -1;
    }
    if (l->started != mk_started) {
        struct stat st;
        int there = stat (e->name, &st) == 0;
        if (l->started < 0 || !l->sure || !there || st.st_mtim.tv_sec != l->changed.tv_sec ||
            st.st_mtim.tv_nsec != l->changed.tv_nsec) {
            struct timespec now;
            clock_gettime (CLOCK_REALTIME, &now);
            memset (&l->names, 0, sizeof l->names);
            DIR *d = there ? opendir (e->name) : NULL;
            l->readable = !there || d;
            for (struct dirent *one; d && (one = readdir (d));)
                mk_find (&l->names, one->d_name, strlen (one->d_name), 1);
            if (d)
                closedir (d);
            if (there)
                l->changed = st.st_mtim;
            /* A change within the same tick of the clock would not show. */
            l->sure = there && now.tv_sec - st.st_mtim.tv_sec > 1;
        }
        l->started = mk_started;
    }
    return l->readable ? mk_find (&l->names, base, strlen (base), 0) != NULL : access (name, F_OK) == 0;
}

/* A directory in front of NAME where the file is, or will be, by the vpath
   lines and $(VPATH). */
static char *
mk_look_in (char **dirs, int n, const char *name)
{
    for (int i = 0; i < n; i++) {
        size_t len = strlen (dirs[i]);
        while (len > 1 && dirs[i][len - 1] == '/')
            len--;
        char *path = len == 1 && *dirs[i] == '.' ? savestring (name)
            : mk_format ("%.*s%s%s", (int) len, dirs[i], len == 1 && *dirs[i] == '/' ? "" : "/", name);
        struct mk_file *f = mk_known (path);
        if (mk_there (path) || (f && f->is_target))
            return path;
        free (path);
    }
    return NULL;
}

static char *
mk_search_path (const char *name)
{
    if (*name == '/')
        return NULL;
    size_t n = strlen (name);
    for (struct mk_vpath *v = mk_vpaths; v; v = v->next)
        if (v->percent ? mk_matches (v->pattern, v->percent, name, n) : !strcmp (v->pattern, name)) {
            char *found = mk_look_in (v->dirs, v->n, name);
            if (found)
                return found;
        }
    MK_STATE char *text, **dirs;
    MK_STATE int count;
    struct mk_scope *was = mk_scope;
    mk_scope = &mk_globals;
    char *value = mk_get ("VPATH");
    mk_scope = was;
    if (!text || strcmp (text, value)) {
        text = savestring (value);
        count = 0;
        for (char *dir = strtok (value, ": \t\n"); dir; dir = strtok (NULL, ": \t\n")) {
            dirs = xrealloc (dirs, (count + 1) * sizeof *dirs);
            dirs[count++] = savestring (dir);
        }
    }
    return count ? mk_look_in (dirs, count, name) : NULL;
}

/* The file of a library named as -lNAME, by the patterns of .LIBPATTERNS. */
static char *
mk_search_library (const char *name)
{
    size_t count;
    char **patterns = mk_split (mk_get (".LIBPATTERNS"), &count);
    static const char *const usual[] = { "/lib", "/usr/lib", "/usr/lib/x86_64-linux-gnu", "/usr/local/lib" };
    for (size_t i = 0; i < count; i++) {
        char *percent = mk_percent (patterns[i]);
        if (!percent)
            continue;
        char *file = mk_format ("%.*s%s%s", (int) (percent - patterns[i]), patterns[i], name + 2, percent + 1);
        if (access (file, F_OK) == 0)
            return file;
        char *found = mk_search_path (file);
        for (size_t k = 0; !found && k < sizeof usual / sizeof *usual; k++) {
            char *path = mk_format ("%s/%s", usual[k], file);
            if (access (path, F_OK) == 0)
                found = path;
        }
        if (found)
            return found;
    }
    return NULL;
}

static mk_time
mk_file_time (struct mk_file *f)
{
    if (f->time != MK_UNASKED)
        return f->time;
    f->time = mk_stat_time (mk_shown (f));
    if (f->time == MK_ABSENT && !f->found && !f->local && !f->phony) {
        char *found = !strncmp (f->name, "-l", 2) && f->name[2] ? mk_search_library (f->name)
                                                               : mk_search_path (f->name);
        if (found) {
            f->found = found;
            f->time = mk_stat_time (found);
        }
    }
    if (f->time > MK_ANCIENT && f->time != MK_NOW && !f->phony) {
        struct timespec now;
        clock_gettime (CLOCK_REALTIME, &now);
        mk_time present = now.tv_sec * 1000000000LL + now.tv_nsec;
        /* A clock tick or two ahead is only how the kernel rounds. */
        if (f->time > present + 100000000LL) {
            double ahead = (f->time - present) / 1e9;
            char amount[64];
            snprintf (amount, sizeof amount, ahead >= 99.5 ? "%.0f" : "%.2g", ahead);
            mk_warn (NULL, "Warning: File '%s' has modification time %s s in the future", mk_shown (f), amount);
            mk.skewed = 1;
        }
    }
    return f->time;
}

/* ---- automatic variables ---- */

static struct mk_dep *mk_expand_deps (struct mk_file *f, struct mk_dep *deps, const char *stem);

static struct mk_file *
mk_real (struct mk_file *f)
{
    while (f->alias)
        f = f->alias;
    return f;
}

static const char *
mk_dep_shown (const struct mk_dep *d)
{
    return d->file ? mk_shown (mk_real (d->file)) : d->name;
}

/* The name a prerequisite has in $^ and the like: of lib(member), the
   member. */
static const char *
mk_dep_plain (const struct mk_dep *d)
{
    char *member;
    const char *name = mk_dep_shown (d);
    return mk_is_member (name, NULL, &member) ? member : name;
}

static void
mk_add_unique (struct mk_text *out, struct mk_table *seen, const char *name)
{
    if (seen) {
        struct mk_entry *e = mk_find (seen, name, strlen (name), 1);
        if (e->value)
            return;
        e->value = e;
    }
    if (out->n)
        mk_putc (out, ' ');
    mk_puts (out, name);
}

static void
mk_automatic (struct mk_file *f, const char *stem)
{
    struct mk_scope *scope = mk_file_scope (f);
    struct { const char *name; char *value; } v[8];
    char *archive, *member;
    const char *shown = mk_shown (f);
    v[0].name = "@", v[1].name = "%";
    if (mk_is_member (shown, &archive, &member))
        v[0].value = archive, v[1].value = member;
    else
        v[0].value = (char *) shown, v[1].value = "";
    v[2].name = "*";
    if (!stem) {
        /* Outside an implicit rule: the name without a suffix that is known. */
        stem = "";
        const char *name = *v[1].value ? v[1].value : f->name;
        size_t n = strlen (name);
        struct mk_file *known = mk_known (".SUFFIXES");
        for (struct mk_dep *s = known ? known->deps : NULL; s; s = s->next) {
            size_t len = strlen (s->name);
            if (n > len && !strcmp (name + n - len, s->name)) {
                stem = mk_dup (name, n - len);
                break;
            }
        }
    }
    v[2].value = (char *) stem;
    struct mk_text all = { 0 }, each = { 0 }, newer = { 0 }, order = { 0 };
    struct mk_table seen = { 0 }, seen_newer = { 0 }, normal = { 0 };
    const char *first = NULL;
    for (struct mk_dep *d = f->deps; d; d = d->next)
        if (!d->again && !d->order_only)
            mk_find (&normal, mk_dep_plain (d), strlen (mk_dep_plain (d)), 1);
    for (struct mk_dep *d = f->deps; d; d = d->next) {
        if (d->again)
            continue;
        const char *name = mk_dep_plain (d);
        if (d->order_only) {
            if (!mk_find (&normal, name, strlen (name), 0))
                mk_add_unique (&order, &seen, name);
            continue;
        }
        if (!first)
            first = mk_dep_shown (d);
        mk_add_unique (&all, &seen, name);
        mk_add_unique (&each, NULL, name);
        if (d->changed)
            mk_add_unique (&newer, &seen_newer, name);
    }
    char *of_member;
    if (first && mk_is_member (first, NULL, &of_member))
        first = of_member;
    struct mk_file *usual = mk_known (".DEFAULT");
    if (!first && usual && f->recipe && f->recipe == usual->recipe)
        first = v[0].value;
    v[3].name = "<", v[3].value = (char *) (first ? first : "");
    v[4].name = "^", v[4].value = mk_text_done (&all);
    v[5].name = "+", v[5].value = mk_text_done (&each);
    v[6].name = "?", v[6].value = mk_text_done (&newer);
    v[7].name = "|", v[7].value = mk_text_done (&order);
    for (int i = 0; i < 8; i++)
        mk_set_in (scope, v[i].name, 1, v[i].value, MK_AUTOMATIC, 0);
}

/* Give F the scopes its variables are looked up in: its own, the patterns
   it matches, and those of the target it is made for. */
static void
mk_link_scope (struct mk_file *f)
{
    struct mk_scope *own = mk_file_scope (f), *outer = &mk_globals;
    int parent = 0;
    if (f->parent && f->parent != f) {
        outer = mk_file_scope (f->parent);
        parent = 1;
    }
    if (f->own_scope)
        return;
    f->own_scope = 1;
    own->next = outer;
    own->next_is_parent = parent;
    size_t n = strlen (f->name);
    struct mk_scope *patterns = NULL;
    for (struct mk_pattern_var *v = mk_pattern_vars; v; v = v->next) {
        if (!mk_matches (v->pattern, v->percent, f->name, n))
            continue;
        if (!patterns) {
            patterns = mk_push_scope (outer);
            patterns->next_is_parent = parent;
            own->next = patterns;
            own->next_is_parent = 0;
        }
        struct mk_loc *was = mk.at;
        mk.at = &v->define->at;
        struct mk_var *set = mk_apply_define (patterns, v->define);
        if (set && (v->define->flavor == MK_SIMPLE))
            set->value = mk_expand (set->value), set->recursive = 0;
        mk.at = was;
    }
}

/* ---- implicit rules ---- */

struct mk_plan {
    struct mk_pattern *rule;
    char *stem;
    struct mk_dep *deps;
    struct mk_plan **parts;             /* how to make the ones that are not there */
    int n;
};

struct mk_try { struct mk_pattern *rule; int target; size_t stem; int in_dir; size_t weight; };

/* Expand the prerequisites that were kept for a second time round. */
static struct mk_dep *
mk_expand_deps (struct mk_file *f, struct mk_dep *deps, const char *stem)
{
    struct mk_dep *first = NULL, **last = &first;
    for (struct mk_dep *d = deps, *next; d; d = next) {
        next = d->next;
        d->next = NULL;
        if (!d->again) {
            *last = d;
            last = &d->next;
            continue;
        }
        const char *own = d->stem ? d->stem : stem;
        /* The automatic variables show what is known so far. */
        struct mk_dep *held = f->deps;
        f->deps = first;
        mk_automatic (f, own);
        f->deps = held;
        char *text = d->name;
        if (d->stem) {
            struct mk_text filled = { 0 };
            size_t n;
            const char *p = text;
            /* `%' stands for the stem, once in each word. */
            while (*p) {
                size_t blank = strspn (p, " \t\n");
                mk_put (&filled, p, blank);
                p += blank;
                n = strcspn (p, " \t\n");
                const char *percent = memchr (p, '%', n);
                if (percent) {
                    mk_put (&filled, p, percent - p);
                    mk_puts (&filled, "$*");
                    mk_put (&filled, percent + 1, n - (percent - p) - 1);
                } else
                    mk_put (&filled, p, n);
                p += n;
            }
            text = mk_text_done (&filled);
        }
        struct mk_scope *was = mk_scope;
        mk_scope = mk_file_scope (f);
        char *full = mk_expand (text);
        mk_scope = was;
        struct mk_dep *more = mk_read_deps (full);
        for (struct mk_dep *m = more; m; m = m->next)
            m->stem = d->stem;
        *last = more;
        while (*last)
            last = &(*last)->next;
    }
    return first;
}

static struct mk_plan *mk_search_rules (struct mk_file *f, const char *name, int member, int depth);

static int
mk_try_order (const void *a, const void *b)
{
    const struct mk_try *x = a, *y = b;
    return x->weight < y->weight ? -1 : x->weight > y->weight;
}

static int
mk_listed (const struct mk_file *f, const char *name)
{
    for (const struct mk_dep *d = f->deps; d; d = d->next)
        if (!d->again && !strcmp (d->name, name))
            return 1;
    return 0;
}

/* Files that no chain of rules can make; without this the search grows with
   every rule that could come before another. */
MK_STATE struct mk_table mk_hopeless;

/* A look at whether a rule is of no use, before anything is set up for it:
   one of its prerequisites is neither there nor known, and (with CHAIN)
   cannot be made. */
static int
mk_no_use (const struct mk_file *f, const struct mk_try *t, const char *name, const char *base, int chain)
{
    const struct mk_pattern *r = t->rule;
    size_t dir = t->in_dir ? base - name : 0;
    const char *stem = name + dir + (r->shape[t->target].percent - r->shape[t->target].text);
    char full[PATH_MAX];
    for (const struct mk_dep *d = r->deps; d; d = d->next) {
        const char *percent = strchr (d->name, '%');
        if (d->again || strchr (d->name, '\\') || dir + strlen (d->name) + t->stem >= sizeof full)
            return 0;
        size_t n;
        if (percent)
            n = snprintf (full, sizeof full, "%.*s%.*s%.*s%s", (int) dir, name, (int) (percent - d->name), d->name,
                          (int) t->stem, stem, percent + 1);
        else
            n = strlen (strcpy (full, d->name));
        struct mk_entry *e = mk_find (&mk_files, full, n, 0);
        const struct mk_file *known = e ? e->value : NULL;
        if ((known && (known->explicit || known->time == MK_NOW || !known->intermediate)) || strchr (full, '(') ||
            mk_there (full) || (chain && !r->terminal && !mk_find (&mk_hopeless, full, n, 0)) || mk_listed (f, full))
            continue;
        char *found = mk_search_path (full);
        free (found);
        if (!found)
            return 1;
    }
    return 0;
}

/* A way to make NAME: a rule whose prerequisites are there, or, on the
   second look, can be made by further rules. */
static struct mk_plan *
mk_search_rules (struct mk_file *f, const char *name, int member, int depth)
{
    if (depth && mk_find (&mk_hopeless, name, strlen (name), 0))
        return NULL;
    size_t len = strlen (name);
    const char *slash = member ? NULL : strrchr (name, '/');
    const char *base = slash ? slash + 1 : name;
    struct mk_try *tries = xmalloc ((mk_n_patterns * 2 + 1) * sizeof *tries);
    size_t n = 0, room = mk_n_patterns * 2 + 1;
    int specific = 0;
    for (struct mk_pattern *r = mk_patterns; r; r = r->next) {
        if (r->deps && !r->recipe)
            continue;                   /* takes a rule away */
        if (r->in_use)
            continue;
        for (int i = 0; i < r->n; i++) {
            const char *copy = r->shape[i].text, *percent = r->shape[i].percent;
            size_t fixed = r->shape[i].fixed;
            int any = !fixed;
            if (any && depth && !r->terminal)
                continue;
            int in_dir = slash && !strchr (copy, '/');
            const char *word = in_dir ? base : name;
            size_t word_len = in_dir ? strlen (base) : len;
            if (word_len > fixed && mk_matches (copy, percent, word, word_len)) {
                if (!any)
                    specific = 1;
                if (r->recipe) {
                    if (n == room)
                        tries = xrealloc (tries, (room *= 2) * sizeof *tries);
                    tries[n++] = (struct mk_try) { r, i, word_len - fixed, in_dir, 0 };
                    /* The directory counts, or it would beat a rule that names it. */
                    tries[n - 1].weight = tries[n - 1].stem + (in_dir ? base - name : 0);
                }
            }
        }
    }
    if (specific) {
        size_t kept = 0;
        for (size_t i = 0; i < n; i++)
            if (strcmp (tries[i].rule->targets[tries[i].target], "%") || tries[i].rule->terminal)
                tries[kept++] = tries[i];
        n = kept;
    }
    /* The shortest stem fits best; among equals the first one written. */
    for (size_t i = 1; i < n; i++)
        for (size_t k = i; k && mk_try_order (&tries[k - 1], &tries[k]) > 0; k--) {
            struct mk_try swap = tries[k];
            tries[k] = tries[k - 1];
            tries[k - 1] = swap;
        }

    struct mk_plan *fallback = NULL;
    for (int chain = 0; chain < 2; chain++)
        for (size_t i = 0; i < n; i++) {
            if (!(mk.debug & MK_DEBUG_IMPLICIT) && mk_no_use (f, &tries[i], name, base, chain))
                continue;
            struct mk_pattern *r = tries[i].rule;
            const char *word = tries[i].in_dir ? base : name;
            const char *copy = r->shape[tries[i].target].text, *percent = r->shape[tries[i].target].percent;
            char *stem = mk_dup (word + (percent - copy), tries[i].stem);
            char *full_stem = tries[i].in_dir ? mk_format ("%.*s%s", (int) (base - name), name, stem) : stem;
            struct mk_plan *plan = xmalloc (sizeof *plan);
            memset (plan, 0, sizeof *plan);
            plan->rule = r;
            plan->stem = full_stem;
            struct mk_dep *deps = mk_copy_deps (r->deps);
            mk_debug (MK_DEBUG_IMPLICIT, "Trying pattern rule with stem '%s'.\n", stem);
            struct mk_dep **last = &plan->deps;
            for (struct mk_dep *d = deps, *next; d; d = next) {
                next = d->next;
                d->next = NULL;
                if (d->again) {
                    char *text = d->name;
                    d->stem = full_stem;
                    d->name = text;
                    struct mk_dep *held = f->deps;
                    f->deps = NULL;
                    d = mk_expand_deps (f, d, full_stem);
                    f->deps = held;
                } else {
                    char *at = mk_percent (d->name);
                    if (at)
                        d->name = mk_format ("%.*s%.*s%s%s", tries[i].in_dir ? (int) (base - name) : 0, name,
                                             (int) (at - d->name), d->name, stem, at + 1);
                }
                *last = d;
                while (*last)
                    last = &(*last)->next;
            }
            int ok = 1, compat = 0;
            for (struct mk_dep *d = plan->deps; d && ok; d = d->next) {
                plan->parts = xrealloc (plan->parts, (plan->n + 1) * sizeof *plan->parts);
                plan->parts[plan->n++] = NULL;
                struct mk_file *known = mk_known (d->name);
                mk_debug (MK_DEBUG_IMPLICIT, "Trying implicit prerequisite '%s'.\n", d->name);
                if ((known && known->explicit) || mk_listed (f, d->name))
                    continue;
                if ((known && known->time == MK_NOW) || mk_there (d->name) ||
                    (mk_is_member (d->name, NULL, NULL) && mk_stat_time (d->name) != MK_ABSENT))
                    continue;
                char *found = mk_search_path (d->name);
                if (found) {
                    mk_debug (MK_DEBUG_IMPLICIT, "Found prerequisite '%s' as VPATH '%s'\n", d->name, found);
                    continue;
                }
                if (chain && !r->terminal) {     /* a terminal rule ends the chain */
                    r->in_use = 1;
                    mk_depth++;
                    struct mk_file *through = mk_known (d->name);
                    if (!through) {
                        through = xmalloc (sizeof *through);
                        memset (through, 0, sizeof *through);
                        through->name = d->name;
                        through->head = through;
                    }
                    mk_debug (MK_DEBUG_IMPLICIT, "Looking for a rule with intermediate file '%s'.\n", d->name);
                    plan->parts[plan->n - 1] = mk_search_rules (through, d->name, 0, depth + 1);
                    mk_depth--;
                    r->in_use = 0;
                    if (plan->parts[plan->n - 1])
                        continue;
                }
                if (known && !known->intermediate) {
                    compat = 1;
                    continue;
                }
                ok = 0;
            }
            if (ok && !compat) {
                free (tries);
                return plan;
            }
            if (ok && !fallback)
                fallback = plan;
        }
    free (tries);
    if (!fallback && depth)
        mk_find (&mk_hopeless, name, len, 1);
    return fallback;
}

/* Put a plan to work: F gets its recipe and prerequisites, and the files in
   between come into being. */
static void
mk_use_plan (struct mk_file *f, struct mk_plan *plan)
{
    int i = 0;
    for (struct mk_dep *d = plan->deps; d; d = d->next, i++) {
        d->implicit = 1;
        struct mk_file *known = mk_known (d->name);
        if (plan->parts[i]) {
            struct mk_file *between = mk_file (d->name);
            if (!known || (!known->explicit && !known->is_target)) {
                between->intermediate = !between->precious;
                between->tried_implicit = 1;
            }
            mk_use_plan (between, plan->parts[i]);
        }
    }
    struct mk_dep **end = &plan->deps;
    while (*end)
        end = &(*end)->next;
    *end = f->deps;
    f->deps = plan->deps;
    f->recipe = plan->rule->recipe;
    f->stem = plan->stem;
    f->tried_implicit = 1;
    f->at = plan->rule->recipe->at;
    f->expanded = 1;
    /* The other targets of the rule are made along with this one. */
    if (plan->rule->n > 1) {
        f->siblings = xmalloc (plan->rule->n * sizeof *f->siblings);
        const char *slash = strrchr (plan->stem, '/');
        for (int k = 0; k < plan->rule->n; k++) {
            char *target = savestring (plan->rule->targets[k]), *percent = mk_percent (target);
            int in_dir = slash && !strchr (target, '/');
            char *name = mk_format ("%.*s%.*s%s%s", in_dir ? (int) (slash + 1 - plan->stem) : 0, plan->stem,
                                    (int) (percent - target), target, in_dir ? slash + 1 : plan->stem, percent + 1);
            struct mk_file *other = mk_file (name);
            f->siblings[f->n_siblings++] = other;
        }
    }
}

static void
mk_find_implicit (struct mk_file *f)
{
    if (f->tried_implicit)
        return;
    f->tried_implicit = 1;
    mk_debug (MK_DEBUG_IMPLICIT, "Looking for an implicit rule for '%s'.\n", f->name);
    char *archive, *member;
    struct mk_plan *plan = NULL;
    if (mk_is_member (f->name, &archive, &member)) {
        struct mk_file *inner = f;
        plan = mk_search_rules (inner, mk_format ("(%s)", member), 1, 0);
        if (plan)
            plan->stem = member;
    }
    if (!plan)
        plan = mk_search_rules (f, f->name, 0, 0);
    if (plan) {
        mk_use_plan (f, plan);
        mk_debug (MK_DEBUG_IMPLICIT, "Found an implicit rule for '%s'.\n", f->name);
    } else
        mk_debug (MK_DEBUG_IMPLICIT, "No implicit rule found for '%s'.\n", f->name);
}

/* Turn the suffix rules into pattern rules, and give the special targets
   their meaning. */
static void
mk_convert_suffixes (void)
{
    struct mk_file *known = mk_known (".SUFFIXES");
    for (struct mk_dep *a = known ? known->deps : NULL; a; a = a->next) {
        char **one = xmalloc (sizeof *one);
        one[0] = mk_format ("%%%s", a->name);
        mk_add_pattern (one, 1, NULL, NULL, 0, 0);
        struct mk_file *f = mk_known (a->name);
        if (f && f->recipe) {
            one = xmalloc (sizeof *one);
            one[0] = "%";
            mk_add_pattern (one, 1, mk_read_deps (mk_format ("%%%s", a->name)), f->recipe, 0, 0);
        }
        for (struct mk_dep *b = known->deps; b; b = b->next) {
            char *name = mk_format ("%s%s", a->name, b->name);
            f = mk_known (name);
            if (!f || !f->recipe || (f->deps && mk.posix))
                continue;
            if (!strcmp (b->name, ".a")) {
                one = xmalloc (sizeof *one);
                one[0] = "(%.o)";
                mk_add_pattern (one, 1, mk_read_deps (mk_format ("%%%s", a->name)), f->recipe, 0, 0);
            }
            one = xmalloc (sizeof *one);
            one[0] = mk_format ("%%%s", b->name);
            mk_add_pattern (one, 1, mk_read_deps (mk_format ("%%%s", a->name)), f->recipe, 0, 0);
        }
    }
}

static struct mk_dep *
mk_deps_of (const char *name, int *there)
{
    struct mk_file *f = mk_known (name);
    if (there)
        *there = f && f->is_target;
    if (!f || !f->is_target)
        return NULL;
    for (struct mk_dep *d = f->deps = mk_expand_deps (f, f->deps, NULL); d; d = d->next)
        d->file = mk_file (d->name);
    return f->deps;
}

MK_STATE struct mk_dep *mk_precious_patterns;

static void
mk_settle_special (void)
{
    int there;
    /* A prerequisite that is written down is no intermediate file. */
    for (size_t i = 0; i < mk_n_files; i++)
        for (struct mk_file *f = mk_file_list[i]; f && f == mk_file_list[i]; f = NULL)
            if (!mk_is_special (f->name))
                for (struct mk_dep *d = f->deps; d; d = d->next)
                    if (!d->again && f->is_target)
                        mk_file (d->name)->explicit = 1;
    for (struct mk_dep *d = mk_deps_of (".PHONY", NULL); d; d = d->next) {
        d->file->phony = 1;
        d->file->is_target = 1;
        d->file->tried_implicit = 1;
        d->file->time = MK_ABSENT;
    }
    for (struct mk_dep *d = mk_deps_of (".PRECIOUS", &there); d; d = d->next) {
        d->file->precious = 1;
        mk_precious_patterns = mk_known (".PRECIOUS")->deps;
    }
    if (there && !mk_known (".PRECIOUS")->deps)
        mk.all_precious = 1;
    for (struct mk_dep *d = mk_deps_of (".NOTINTERMEDIATE", &there); d; d = d->next)
        d->file->explicit = 1, d->file->keep = 1;
    if (there && !mk_known (".NOTINTERMEDIATE")->deps)
        mk.all_notintermediate = 1;
    for (struct mk_dep *d = mk_deps_of (".INTERMEDIATE", &there); d; d = d->next) {
        if (d->file->keep)
            mk_fatal (NULL, "%s cannot be both .NOTINTERMEDIATE and .INTERMEDIATE", d->file->name);
        d->file->intermediate = 1;
    }
    for (struct mk_dep *d = mk_deps_of (".SECONDARY", &there); d; d = d->next) {
        if (d->file->keep)
            mk_fatal (NULL, "%s cannot be both .NOTINTERMEDIATE and .SECONDARY", d->file->name);
        d->file->intermediate = d->file->secondary = 1;
    }
    if (there && !mk_known (".SECONDARY")->deps) {
        if (mk.all_notintermediate)
            mk_fatal (NULL, ".NOTINTERMEDIATE and .SECONDARY are mutually exclusive");
        mk.all_secondary = 1;
    }
    for (struct mk_dep *d = mk_deps_of (".IGNORE", &there); d; d = d->next)
        d->file->ignore = 1;
    if (there && !mk_known (".IGNORE")->deps)
        mk.ignore_all = 1;
    for (struct mk_dep *d = mk_deps_of (".SILENT", &there); d; d = d->next)
        d->file->silent = 1;
    if (there && !mk_known (".SILENT")->deps)
        mk.silent_all = 1;
    mk_deps_of (".DELETE_ON_ERROR", &mk.delete_on_error);
    mk_deps_of (".EXPORT_ALL_VARIABLES", &there);
    mk.export_all |= there;
    for (struct mk_dep *d = mk_deps_of (".NOTPARALLEL", &there); d; d = d->next)
        d->file->no_parallel = 1;
    if (there && !mk_known (".NOTPARALLEL")->deps)
        mk.not_parallel = 1;
}

static int
mk_is_precious (const struct mk_file *f)
{
    if (f->precious || f->phony || mk.all_precious)
        return 1;
    for (struct mk_dep *d = mk_precious_patterns; d; d = d->next) {
        char *pattern = savestring (d->name), *percent = mk_percent (pattern);
        if (percent && mk_matches (pattern, percent, f->name, strlen (f->name)))
            return 1;
    }
    return 0;
}

/* ---- the environment of what is run ---- */

MK_STATE char *mk_env_shell;              /* the SHELL make was given */

static int
mk_is_exported (const struct mk_var *v)
{
    if (v->export == MK_EXPORT_YES)
        return 1;
    if (v->export == MK_EXPORT_NO || v->origin == MK_AUTOMATIC || v->origin == MK_DEFAULT)
        return 0;
    if (v->origin == MK_ENV || v->origin == MK_ENV_WINS || v->origin == MK_COMMAND) {
        /* These go on under any name a shell can take. */
    } else if (!mk.export_all)
        return 0;
    if (!isalpha ((unsigned char) *v->name) && *v->name != '_')
        return 0;
    for (const char *p = v->name; *p; p++)
        if (!isalnum ((unsigned char) *p) && *p != '_')
            return 0;
    return 1;
}

static char *mk_flags_value (int for_child);

static char **
mk_environment (struct mk_scope *scope, int for_shell)
{
    struct mk_table seen = { 0 };
    struct mk_scope *was = mk_scope;
    struct mk_loc *at = mk.at;
    char **env = NULL;
    size_t n = 0, room = 0;
    int parent = 0;
    mk_scope = scope;
    for (struct mk_scope *s = scope; s; parent |= s->next_is_parent, s = s->next)
        for (size_t i = 0; i < s->vars.n_slots; i++)
            for (struct mk_entry *e = s->vars.slots[i]; e; e = e->next) {
                struct mk_var *v = e->value;
                if (!v || (parent && v->private))
                    continue;
                /* An export of the outer variable holds for the inner one. */
                struct mk_var *global = v->export == MK_EXPORT_USUAL ? mk_var_in (&mk_globals, v->name, strlen (v->name))
                                                                    : NULL;
                struct mk_entry *known = mk_find (&seen, v->name, strlen (v->name), 1);
                if (known->value)
                    continue;
                known->value = v;
                if (!(global && global->export != MK_EXPORT_USUAL ? global->export == MK_EXPORT_YES
                      : mk_is_exported (v) || (global && global != v && mk_is_exported (global))))
                    continue;
                if (!strcmp (v->name, "MAKELEVEL") || !strcmp (v->name, "MAKEFLAGS"))
                    continue;
                if (!strcmp (v->name, "SHELL") && v->export != MK_EXPORT_YES)
                    continue;
                if (n + 8 > room)
                    env = xrealloc (env, (room = room * 2 + 64) * sizeof *env);
                char *value;
                if (for_shell && v->expanding) {
                    /* It is this very variable that is being worked out. */
                    const char *old = getenv (v->name);
                    if (!old)
                        continue;
                    value = savestring (old);
                } else {
                    mk.at = v->at.file ? &v->at : at;
                    value = mk_full_value (v, v->name, strlen (v->name));
                }
                env[n++] = mk_format ("%s=%s", v->name, value);
                free (value);
            }
    mk_scope = was;
    mk.at = at;
    if (n + 8 > room)
        env = xrealloc (env, (room + 64) * sizeof *env);
    struct mk_var *shell = mk_var_in (&mk_globals, "SHELL", 5);
    if (mk_env_shell && !(shell && shell->export == MK_EXPORT_YES))
        env[n++] = mk_format ("SHELL=%s", mk_env_shell);
    struct mk_var *flags = mk_var_in (&mk_globals, "MAKEFLAGS", 9);
    if (!flags || flags->export != MK_EXPORT_NO)
        env[n++] = mk_format ("MAKEFLAGS=%s", mk_flags_value (1));
    env[n++] = mk_format ("MAKELEVEL=%d", mk.level + 1);
    env[n] = NULL;
    return env;
}

/* ---- commands ---- */

static int
mk_is_shell_word (const char *word, size_t n)
{
    static const char *const words[] = {
        ".", ":", "alias", "bg", "break", "case", "cd", "command", "continue", "eval", "exec", "exit", "export",
        "fc", "fg", "for", "getopts", "hash", "if", "jobs", "login", "logout", "read", "readonly", "return",
        "set", "shift", "test", "times", "trap", "type", "ulimit", "umask", "unalias", "unset", "wait", "while",
        NULL
    };
    for (int i = 0; words[i]; i++)
        if (strlen (words[i]) == n && !strncmp (words[i], word, n))
            return 1;
    return 0;
}

/* The words of a command that needs no shell to read it, or NULL. */
static char **
mk_plain_words (const char *line)
{
    char **argv = NULL;
    size_t n = 0;
    const char *p = line;
    while (*(p = mk_skip (p))) {
        struct mk_text word = { 0 };
        const char *start = p;
        mk_put (&word, "", 0);
        for (; *p && !MK_SPACE (*p); p++) {
            if (strchr ("#;*?[]&|<>(){}$`^~!", *p) || (*p == '=' && !n))
                return NULL;
            if (*p == '\\') {
                if (!p[1] || p[1] == '\n')
                    return NULL;
                mk_putc (&word, *++p);
            } else if (*p == '\'' || *p == '"') {
                char quote = *p++;
                for (; *p && *p != quote; p++) {
                    if (*p == '\n' || (quote == '"' && strchr ("\\$`", *p)))
                        return NULL;
                    mk_putc (&word, *p);
                }
                if (!*p)
                    return NULL;
            } else
                mk_putc (&word, *p);
        }
        if (!n && mk_is_shell_word (start, p - start))
            return NULL;
        argv = xrealloc (argv, (n + 2) * sizeof *argv);
        argv[n++] = mk_text_done (&word);
        argv[n] = NULL;
    }
    return argv;
}

/* What to run for a line of recipe; NULL when it is blank. */
static char **
mk_command (const char *line)
{
    if (!*mk_skip (line))
        return NULL;
    char *shell = mk_get ("SHELL"), *flags = mk_get (".SHELLFLAGS");
    if (!*mk_skip (shell))
        shell = "/bin/sh";
    char **argv = NULL;
    if (!mk.one_shell && !strcmp (shell, "/bin/sh") && (!*flags || !strcmp (flags, "-c") || !strcmp (flags, "-ec")))
        argv = mk_plain_words (line);
    if (argv)
        return argv;
    size_t n_shell, n_flags;
    char **first = mk_split (shell, &n_shell), **then = mk_split (flags, &n_flags);
    argv = xmalloc ((n_shell + n_flags + 2) * sizeof *argv);
    memcpy (argv, first, n_shell * sizeof *argv);
    if (n_flags)
        memcpy (argv + n_shell, then, n_flags * sizeof *argv);
    argv[n_shell + n_flags] = (char *) line;
    argv[n_shell + n_flags + 1] = NULL;
    return argv;
}

static void mk_catch_signals (int on);

/* In the child: become the command. */
static void __attribute__ ((noreturn))
mk_become (char **argv, char **env)
{
    mk_catch_signals (0);
    bos_prepare_child ();
    for (int i = 0; environ && i < 1; i++)
        environ = env;
    if (!strchr (argv[0], '/'))
        bos_run_program (argv[0], argv, env);
    bos_exec_program (argv[0], argv, env, 1);
    int err = errno;
    /* A system that is this shell alone has no /bin/sh to call. */
    if (err == ENOENT && !strcmp (argv[0], "/bin/sh")) {
        argv[0] = "sh";
        execve ("/proc/self/exe", argv, env);
    }
    fflush (stdout);
    fprintf (stderr, "%s: %s: %s\n", mk_name (), argv[0], strerror (err));
    fflush (stderr);
    _exit (127);
}

/* The output of a command, its newlines turned into blanks. */
static char *
mk_shell_output (const char *command)
{
    char **argv = mk_command (command), **env = mk_environment (&mk_globals, 1);
    int fd[2], status = 0;
    if (!argv)
        return savestring ("");
    fflush (stdout);
    fflush (stderr);
    if (pipe2 (fd, O_CLOEXEC) < 0)
        mk_fatal (mk.at, "pipe: %s", strerror (errno));
    pid_t pid = fork ();
    if (pid < 0)
        mk_fatal (mk.at, "fork: %s", strerror (errno));
    if (!pid) {
        dup2 (fd[1], STDOUT_FILENO);
        mk_become (argv, env);
    }
    close (fd[1]);
    size_t len;
    char *text = mk_slurp (fd[0], &len);
    close (fd[0]);
    while (waitpid (pid, &status, 0) < 0 && errno == EINTR)
        ;
    mk_on_interrupt ();
    if (!text)
        text = savestring ("");
    char number[16];
    snprintf (number, sizeof number, "%d", WIFSIGNALED (status) ? WTERMSIG (status) + 128 : WEXITSTATUS (status));
    mk_set (".SHELLSTATUS", number, MK_OVERRIDE, 0);
    len = strlen (text);
    while (len && text[len - 1] == '\n')
        text[--len] = '\0';
    char *out = text;
    for (char *p = text; *p; p++) {
        if (*p == '\r' && p[1] == '\n')
            continue;
        *out++ = *p == '\n' ? ' ' : *p;
    }
    *out = '\0';
    return text;
}

/* ---- job slots ---- */

MK_STATE struct mk_slots {
    int max;                            /* 0: as many as there are */
    int fd;                             /* where tokens come from, or -1 */
    int out;                            /* where they go back */
    char *path;                         /* the fifo this make made */
    char *auth;                         /* how a make below finds them */
} mk_slots = { 1, -1, -1, NULL, NULL };

struct mk_job {
    struct mk_job *next;
    struct mk_file *file;
    char **lines;
    int line;
    char *rest;                         /* of the line, from a newline on */
    pid_t pid;
    int ignore, recursive, token, has_token, out, err;
    char **env;
};

MK_STATE struct mk_job *mk_jobs;
MK_STATE int mk_n_jobs, mk_interrupted;

MK_STATE volatile sig_atomic_t mk_signal;
MK_STATE int mk_wake[2] = { -1, -1 };

static void
mk_on_signal (int sig)
{
    if (sig != SIGCHLD)
        mk_signal = sig;
    int saved = errno;
    if (mk_wake[1] >= 0 && write (mk_wake[1], "", 1) < 0) {
        /* the pipe is full of news already */
    }
    errno = saved;
}

static void
mk_catch_signals (int on)
{
    static const int caught[] = { SIGINT, SIGTERM, SIGHUP, SIGQUIT, SIGCHLD };
    MK_STATE struct sigaction before[5];
    MK_STATE int set;
    if (on && mk_wake[0] < 0 && pipe2 (mk_wake, O_CLOEXEC | O_NONBLOCK) < 0)
        mk_fatal (NULL, "pipe: %s", strerror (errno));
    for (int i = 0; i < 5; i++) {
        if (on) {
            struct sigaction action;
            memset (&action, 0, sizeof action);
            action.sa_handler = mk_on_signal;
            sigemptyset (&action.sa_mask);
            sigaction (caught[i], NULL, &before[i]);
            if (before[i].sa_handler != SIG_IGN || caught[i] == SIGCHLD)
                sigaction (caught[i], &action, NULL);
        } else if (set)
            sigaction (caught[i], &before[i], NULL);
    }
    set = on;
}

static void mk_job_done (struct mk_job *job, int status);
static int mk_next_step (struct mk_job *job);

/* The recipe line that JOB has got to, for messages. */
static char *
mk_where_job (const struct mk_job *job)
{
    const struct mk_recipe *r = job->file->recipe;
    if (!r->at.file)
        return mk_format ("<builtin>: %s", mk_shown (job->file));
    return mk_format ("%s:%lu: %s", r->at.file, r->at.line + (mk.one_shell ? 0 : job->line), mk_shown (job->file));
}

static void
mk_drop_target (struct mk_job *job, struct mk_file *f)
{
    if (mk_is_precious (f) || f->phony || mk_is_member (f->name, NULL, NULL))
        return;
    struct stat st;
    if (stat (mk_shown (f), &st) < 0 || !S_ISREG (st.st_mode))
        return;
    mk_time now = mk_stat_time (mk_shown (f));
    if (now == f->time)
        return;
    if (f != job->file)
        mk_warn (NULL, "*** [%s] Deleting file '%s'", mk_shown (job->file), mk_shown (f));
    else
        mk_warn (NULL, "*** Deleting file '%s'", mk_shown (f));
    if (unlink (mk_shown (f)) < 0 && errno != ENOENT)
        mk_warn (NULL, "unlink: %s: %s", mk_shown (f), strerror (errno));
}

static void
mk_drop_targets (struct mk_job *job)
{
    mk_drop_target (job, job->file);
    for (int i = 0; i < job->file->n_siblings; i++)
        if (job->file->siblings[i] != job->file)
            mk_drop_target (job, job->file->siblings[i]);
}

static void
mk_copy_out (int from, int to)
{
    char block[16384];
    ssize_t got;
    if (from < 0 || lseek (from, 0, SEEK_SET) < 0)
        return;
    while ((got = read (from, block, sizeof block)) > 0)
        for (ssize_t done = 0, n; done < got; done += n)
            if ((n = write (to, block + done, got - done)) <= 0) {
                if (to == STDOUT_FILENO && !mk_lost) {  /* said once */
                    fprintf (stderr, "fwrite(): %s\n", strerror (errno));
                    mk_lost = 1;
                }
                return;
            }
    if (ftruncate (from, 0) == 0)
        lseek (from, 0, SEEK_SET);
}

/* Show what a job has written while its output was held back. */
static void
mk_release_output (struct mk_job *job)
{
    if (job->out < 0)
        return;
    fflush (stdout);
    fflush (stderr);
    mk_copy_out (job->out, STDOUT_FILENO);
    if (job->err != job->out)
        mk_copy_out (job->err, STDERR_FILENO);
}

static void
mk_say_job (struct mk_job *job, FILE *stream, const char *text)
{
    if (job->out >= 0) {
        int fd = stream == stdout ? job->out : job->err;
        if (write (fd, text, strlen (text)) < 0)
            return;
        return;
    }
    if (stream == stderr)
        fflush (stdout);
    fputs (text, stream);
    fflush (stream);
}

static void
mk_give_token (struct mk_job *job)
{
    if (job->has_token && mk_slots.out >= 0 && write (mk_slots.out, "+", 1) != 1)
        mk_warn (NULL, "write jobserver: %s", strerror (errno));
    job->has_token = 0;
}

static struct mk_job *
mk_job_of (pid_t pid)
{
    for (struct mk_job *job = mk_jobs; job; job = job->next)
        if (job->pid == pid)
            return job;
    return NULL;
}

/* Everything stops for a signal: the jobs get it too, and what they were
   making is not left half done. */
static void
mk_on_interrupt (void)
{
    int sig = mk_signal;
    if (!sig || mk_interrupted)
        return;
    mk_interrupted = 1;
    for (struct mk_job *job = mk_jobs; job; job = job->next)
        if (job->pid > 0 && sig != SIGINT)
            kill (job->pid, sig);
    for (struct mk_job *job = mk_jobs; job; job = job->next) {
        if (job->pid > 0)
            while (waitpid (job->pid, NULL, 0) < 0 && errno == EINTR)
                ;
        mk_drop_targets (job);
        char *where = mk_where_job (job);
        fflush (stdout);
        fprintf (stderr, "%s: *** [%s] %s\n", mk_name (), where, strsignal (sig));
        mk_give_token (job);
    }
    fflush (stderr);
    mk_jobs = NULL;
    mk_n_jobs = 0;
    /* As make: no core file of it for ^\, only a status. */
    if (sig == SIGQUIT)
        mk_exit (1);
    mk.dying = sig;
    mk_exit (2);
}

/* The makefile that is being remade. That it is missing is only said when it
   turns out that it cannot be made either. */
MK_STATE struct mk_makefile *mk_remaking;

static void
mk_say_missing (void)
{
    struct mk_makefile *m = mk_remaking;
    if (!m || !m->missing || m->may_lack || m->told++)
        return;
    mk_warn (m->at.file ? &m->at : NULL, "%s: %s", m->name, strerror (m->err));
}

/* Deal with a job whose process has ended. */
static void
mk_reaped (struct mk_job *job, int status)
{
    int bad = !WIFEXITED (status) || WEXITSTATUS (status);
    struct mk_file *f = job->file;
    job->pid = 0;
    if (bad) {
        char *where = mk_where_job (job), *how;
        int question = mk.question && WIFEXITED (status) && WEXITSTATUS (status) == 1;
        if (WIFSIGNALED (status))
            how = mk_format ("%s%s", strsignal (WTERMSIG (status)), WCOREDUMP (status) ? " (core dumped)" : "");
        else
            how = mk_format ("Error %d", WEXITSTATUS (status));
        if (job->ignore) {
            if (!mk.silent && !mk.silent_all)
                mk_say_job (job, stderr, mk_format ("%s: [%s] %s (ignored)\n", mk_name (), where, how));
            bad = 0;
        } else {
            mk_say_missing ();
            if (!question && !(mk_remaking && mk_remaking->may_lack))
                mk_say_job (job, stderr, mk_format ("%s: *** [%s] %s\n", mk_name (), where, how));
            if (mk.delete_on_error || WIFSIGNALED (status))
                mk_drop_targets (job);
            f->status = question ? MK_NEEDED : MK_FAILED;
        }
    }
    if (mk.sync == 1)
        mk_release_output (job);
    if (bad)
        mk_job_done (job, f->status);
    else if (!mk_next_step (job))
        mk_job_done (job, MK_OK);
}

/* Look for ended jobs; with BLOCK, wait for one. */
static int
mk_reap (int block)
{
    int any = 0;
    while (mk_n_jobs) {
        mk_on_interrupt ();
        int status;
        pid_t pid = waitpid (-1, &status, block && !any ? 0 : WNOHANG);
        if (pid < 0 && errno == EINTR)
            continue;
        if (pid <= 0)
            break;
        struct mk_job *job = mk_job_of (pid);
        if (!job)
            continue;
        any = 1;
        mk_reaped (job, status);
    }
    mk_on_interrupt ();
    return any;
}

static void
mk_close_slots (void)
{
    if (mk_slots.path && mk.pid == getpid ())
        unlink (mk_slots.path);
    mk_slots.path = NULL;
}

/* Set up what the makes below and this one take their job slots from. */
static void
mk_open_slots (void)
{
    if (mk.jobs == 1 || mk.jobs == 0 || mk_slots.auth)
        return;
    const char *dir = getenv ("TMPDIR");
    char *path = mk_format ("%s/GMfifo%ld", dir && *dir ? dir : "/tmp", (long) mk.pid);
    if (mk.style && !strcmp (mk.style, "pipe")) {
        int fd[2];
        if (pipe (fd) < 0)
            mk_fatal (NULL, "creating jobs pipe: %s", strerror (errno));
        mk_slots.fd = fd[0];
        mk_slots.out = fd[1];
        mk_slots.auth = mk_format ("%d,%d", fd[0], fd[1]);
        fcntl (fd[0], F_SETFL, O_NONBLOCK);
    } else {
        if (mkfifo (path, 0600) < 0)
            mk_fatal (NULL, "cannot open jobserver %s: %s", path, strerror (errno));
        mk_slots.path = path;
        mk_slots.fd = open (path, O_RDWR | O_NONBLOCK | O_CLOEXEC);
        mk_slots.out = open (path, O_WRONLY | O_CLOEXEC);
        if (mk_slots.fd < 0 || mk_slots.out < 0)
            mk_fatal (NULL, "cannot open jobserver %s: %s", path, strerror (errno));
        mk_slots.auth = mk_format ("fifo:%s", path);
    }
    for (int i = 1; i < mk.jobs; i++)
        if (write (mk_slots.out, "+", 1) != 1)
            mk_fatal (NULL, "init jobserver pipe: %s", strerror (errno));
}

/* Use the slots of the make above, whose --jobserver-auth is AUTH. */
static int
mk_join_slots (const char *auth)
{
    int in, out;
    if (!strncmp (auth, "fifo:", 5)) {
        in = open (auth + 5, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
        out = in < 0 ? -1 : open (auth + 5, O_WRONLY | O_CLOEXEC);
    } else if (sscanf (auth, "%d,%d", &in, &out) == 2 && fcntl (in, F_GETFD) >= 0 && fcntl (out, F_GETFD) >= 0) {
        /* An own description, so that not waiting is this make's affair. */
        char *path = mk_format ("/proc/self/fd/%d", in);
        in = open (path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    } else
        in = out = -1;
    if (in < 0 || out < 0)
        return -1;
    mk_slots.fd = in;
    mk_slots.out = out;
    mk_slots.auth = savestring (auth);
    return 0;
}

/* Wait until another job may start. */
static int
mk_take_slot (void)
{
    int max = mk.not_parallel ? 1 : mk.jobs;
    if (max == 1 || mk_slots.fd < 0) {
        while (max && mk_n_jobs >= max)
            mk_reap (1);
    }
    int got = 0;
    while (max != 1 && mk_slots.fd >= 0 && mk_n_jobs) {
        char token;
        ssize_t n = read (mk_slots.fd, &token, 1);
        if (n == 1) {
            got = 1;
            break;
        }
        if (n < 0 && errno != EAGAIN && errno != EINTR)
            mk_fatal (NULL, "read jobs pipe: %s", strerror (errno));
        if (mk_reap (0))
            continue;
        struct pollfd fds[2] = { { mk_slots.fd, POLLIN, 0 }, { mk_wake[0], POLLIN, 0 } };
        poll (fds, 2, n == 0 ? 100 : -1);
        char drain[64];
        while (read (mk_wake[0], drain, sizeof drain) > 0)
            ;
    }
    while (mk.load > 0 && mk_n_jobs) {
        double now[1];
        if (getloadavg (now, 1) < 1 || now[0] < mk.load)
            break;
        struct pollfd wake = { mk_wake[0], POLLIN, 0 };
        poll (&wake, 1, 1000);
        char drain[64];
        while (read (mk_wake[0], drain, sizeof drain) > 0)
            ;
        mk_reap (0);
    }
    return got;
}

/* ---- recipes ---- */

/* Split a recipe into its lines, each with those that continue it. */
static void
mk_recipe_lines (struct mk_recipe *r)
{
    if (r->lines)
        return;
    r->lines = xmalloc (sizeof *r->lines);
    r->runs_make = xmalloc (1);
    size_t room = 1;
    const char *p = r->text;
    while (*p) {
        const char *start = p, *end;
        for (;;) {
            end = strchr (p, '\n');
            if (!end)
                end = p + strlen (p);
            else if (mk.one_shell && end[1]) {
                p = end + 1;
                continue;
            }
            size_t slashes = 0;
            while (end - slashes > start && end[-1 - (long) slashes] == '\\')
                slashes++;
            if (!*end || !(slashes % 2) || !end[1])
                break;
            p = end + 1;
        }
        if ((size_t) r->n + 1 > room) {
            room = room * 2 + 8;
            r->lines = xrealloc (r->lines, room * sizeof *r->lines);
            r->runs_make = xrealloc (r->runs_make, room);
        }
        char *line = mk_dup (start, end - start);
        /* A line that goes on may start with the recipe prefix once more. */
        char *out = line;
        for (char *q = line; *q; q++) {
            *out++ = *q;
            if (*q == '\n' && q[1] == mk.recipe_prefix)
                q++;
        }
        *out = '\0';
        r->lines[r->n] = line;
        r->runs_make[r->n] = strstr (line, "$(MAKE)") || strstr (line, "${MAKE}");
        r->n++;
        p = *end ? end + 1 : end;
    }
}

/* Inside a reference a joined line is one line. */
static char *
mk_join_in_references (const char *line)
{
    struct mk_text out = { 0 };
    int depth = 0;
    for (const char *p = line; *p; p++) {
        if (*p == '$' && p[1] == '$' && !depth) {
            mk_puts (&out, "$$");
            p++;
            continue;
        }
        if (*p == '$' && (p[1] == '(' || p[1] == '{') && !depth) {
            depth = 1;
            mk_putc (&out, *p++);
            mk_putc (&out, *p);
            continue;
        }
        if (depth) {
            if (*p == '(' || *p == '{')
                depth++;
            else if (*p == ')' || *p == '}')
                depth--;
            else if (*p == '\\' && p[1] == '\n') {
                while (out.n && MK_BLANK (out.p[out.n - 1]))
                    out.n--;
                p++;
                while (MK_BLANK (p[1]))
                    p++;
                mk_putc (&out, ' ');
                continue;
            }
        }
        mk_putc (&out, *p);
    }
    return mk_text_done (&out);
}

static int mk_output_file (void);

/* Go on with JOB: start its next command, or run through those that need no
   process. 0 when there is nothing left to do. */
static int
mk_next_step (struct mk_job *job)
{
    struct mk_file *f = job->file;
    struct mk_recipe *r = f->recipe;
    MK_STATE struct mk_loc at;
    for (;;) {
        char *p = job->rest;
        if (!p || !*p) {
            if (!job->lines[++job->line])
                return 0;
            p = job->lines[job->line];
        }
        int quiet = f->silent || mk.silent_all || mk.silent, always = r->runs_make[job->line];
        job->ignore = f->ignore || mk.ignore_all || mk.ignore_errors;
        /* The marks before a variable count for every line it brings. */
        for (const char *mark = r->lines[job->line]; *mark && strchr ("@-+ \t", *mark); mark++) {
            quiet |= *mark == '@';
            job->ignore |= *mark == '-';
            always |= *mark == '+';
        }
        for (;; p++)
            if (*p == '@')
                quiet = 1;
            else if (*p == '-')
                job->ignore = 1;
            else if (*p == '+')
                always = 1;
            else if (!MK_BLANK (*p) && !(*p == '\n' && mk.one_shell))
                break;
        /* An expansion can bring several lines; they run one after another. */
        char *end = p;
        while (!mk.one_shell && *end && !(*end == '\n')) {
            if (*end == '\\' && end[1])
                end++;
            end++;
        }
        if (mk.one_shell)
            end += strlen (end);
        char *line = mk_dup (p, end - p);
        job->rest = *end ? end + 1 : end;
        if (mk.one_shell && mk_command_is_bourne ()) {
            /* The marks go from every line; only those of the first count. */
            char *out = line;
            for (char *q = line; *q;) {
                while (MK_BLANK (*q) || *q == '@' || *q == '-' || *q == '+')
                    q++;
                while (*q && *q != '\n')
                    *out++ = *q++;
                if (*q)
                    *out++ = *q++;
            }
            *out = '\0';
        }
        mk_scope = mk_file_scope (f);
        at = r->at;
        at.line += job->line;
        mk.at = r->at.file ? &at : NULL;
        char **argv = mk_command (line);
        mk_scope = &mk_globals;
        mk.at = NULL;
        if (!argv)
            continue;
        if (mk.question && !always) {
            f->status = MK_NEEDED;
            job->rest = NULL;
            while (job->lines[job->line])
                job->line++;
            job->line--;
            return 0;
        }
        if (mk.touch && !always)
            continue;
        if (mk.just_print || mk.trace || (mk.debug & MK_DEBUG_PRINT) || !quiet)
            mk_say_job (job, stdout, mk_format ("%s\n", line));
        mk_started++;
        f->ran = 1;
        if (mk.just_print && !always)
            continue;
        /* `:' on its own does nothing, and that needs no process. */
        if (argv[0] && argv[1] && argv[2] && !argv[3] && !strcmp (argv[0], "/bin/sh") && !strcmp (argv[2], ":"))
            continue;
        if (!job->env)
            job->env = mk_environment (mk_file_scope (f), 0);
        fflush (stdout);
        fflush (stderr);
        pid_t pid = fork ();
        if (pid < 0)
            mk_fatal (NULL, "fork: %s", strerror (errno));
        if (!pid) {
            if (job->out >= 0 && !(always && mk.sync != 3)) {
                dup2 (job->out, STDOUT_FILENO);
                dup2 (job->err, STDERR_FILENO);
            }
            /* Only one job can have the terminal's input. */
            if (job->token) {
                int none = open ("/dev/null", O_RDONLY);
                dup2 (none, STDIN_FILENO);
                close (none);
            }
            mk_become (argv, job->env);
        }
        job->pid = pid;
        return 1;
    }
}

static int
mk_output_file (void)
{
    const char *dir = getenv ("TMPDIR");
    char *path = mk_format ("%s/GmXXXXXX", dir && *dir ? dir : "/tmp");
    int fd = mkostemp (path, O_CLOEXEC | O_APPEND);
    if (fd >= 0)
        unlink (path);
    return fd;
}

static void mk_finish_file (struct mk_file *f);

static void
mk_job_done (struct mk_job *job, int status)
{
    struct mk_file *f = job->file;
    for (struct mk_job **at = &mk_jobs; *at; at = &(*at)->next)
        if (*at == job) {
            *at = job->next;
            mk_n_jobs--;
            break;
        }
    mk_release_output (job);
    if (job->out >= 0) {
        if (job->err != job->out)
            close (job->err);
        close (job->out);
    }
    mk_give_token (job);
    if (f->status == MK_OK)
        f->status = status;
    mk_finish_file (f);
    if (f->status == MK_FAILED && mk_n_jobs && !mk.keep_going) {
        MK_STATE int told;
        if (!told++)
            mk_warn (NULL, "*** Waiting for unfinished jobs....");
    }
}

/* Start the recipe of F. */
static void
mk_run_recipe (struct mk_file *f)
{
    struct mk_recipe *r = f->recipe;
    mk_recipe_lines (r);
    struct mk_job *job = xmalloc (sizeof *job);
    memset (job, 0, sizeof *job);
    job->file = f;
    job->line = -1;
    job->out = job->err = -1;
    int any = 0;
    for (int i = 0; i < r->n && !any; i++)
        any = r->runs_make[i] || *mk_skip (r->lines[i]);
    if (any)
        job->has_token = mk_take_slot ();
    job->token = mk_n_jobs > 0;
    f->stage = MK_RUNNING;
    mk_automatic (f, f->stem);
    job->lines = xmalloc ((r->n + 1) * sizeof *job->lines);
    mk_scope = mk_file_scope (f);
    MK_STATE struct mk_loc at;
    for (int i = 0; i < r->n; i++) {
        at = r->at;
        at.line += i;
        mk.at = r->at.file ? &at : NULL;
        job->lines[i] = mk_expand (mk_join_in_references (r->lines[i]));
    }
    mk.at = NULL;
    mk_scope = &mk_globals;
    job->lines[r->n] = NULL;
    if (mk.sync && mk.jobs != 1 && !mk_mute) {
        struct stat a, b;
        job->out = mk_output_file ();
        job->err = fstat (1, &a) == 0 && fstat (2, &b) == 0 && a.st_dev == b.st_dev && a.st_ino == b.st_ino
            ? job->out : mk_output_file ();
    }
    job->next = mk_jobs;
    mk_jobs = job;
    mk_n_jobs++;
    if (!mk_next_step (job)) {
        mk_job_done (job, MK_OK);
        return;
    }
    if (mk.jobs == 1 || mk.not_parallel)
        while (f->stage == MK_RUNNING)
            mk_reap (1);
}

/* ---- bringing files up to date ---- */

MK_STATE int mk_pass;

static void
mk_no_rule (struct mk_file *f)
{
    if (f->reported || f->quiet_absent || (mk_remaking && mk_remaking->may_lack))
        return;
    f->reported = 1;
    mk_say_missing ();
    const char *stop = mk.keep_going ? "." : ".  Stop.";
    char *text = f->parent
        ? mk_format ("*** No rule to make target '%s', needed by '%s'", f->name, f->parent->name)
        : mk_format ("*** No rule to make target '%s'", f->name);
    mk_say_at (NULL, text, stop);
}

static int
mk_touch_file (struct mk_file *f)
{
    if (f->phony)
        return 0;
    if (!mk.silent)
        printf ("touch %s\n", mk_shown (f));
    fflush (stdout);
    mk_started++;
    if (mk.just_print)
        return 0;
    int bad = 0;
    int fd = open (mk_shown (f), O_RDWR | O_CREAT | O_CLOEXEC, 0666);
    if (fd < 0 || futimens (fd, NULL) < 0)
        mk_warn (NULL, "touch: open: %s: %s", mk_shown (f), strerror (errno)), bad = -1;
    if (fd >= 0)
        close (fd);
    return bad;
}

/* How many lines of the recipe run even with -n, -q or -t. When all do, the
   file's own time counts afterwards. */
static int
mk_lines_that_run (struct mk_recipe *r)
{
    int n = 0;
    mk_recipe_lines (r);
    for (int i = 0; i < r->n; i++)
        n += r->runs_make[i] || r->lines[i][strspn (r->lines[i], "@- \t")] == '+';
    return n;
}

static int
mk_all_run (struct mk_recipe *r)
{
    return mk_lines_that_run (r) == r->n && r->n;
}

static int
mk_any_run (struct mk_recipe *r)
{
    return mk_lines_that_run (r) > 0;
}

/* F is done, one way or the other: take its new time, and that of the files
   made along with it. */
static void
mk_finish_file (struct mk_file *f)
{
    int every = f->recipe && mk_all_run (f->recipe);
    f->stage = MK_FINISHED;
    f->done = 1;
    int touched = 0;
    if (mk.touch && f->status == MK_OK && f->recipe) {
        mk_recipe_lines (f->recipe);
        if (f->recipe->n && !every) {
            if (mk_touch_file (f) < 0)
                f->status = MK_FAILED;
            touched = 1;
        }
    }
    int pretend = 0;
    if ((mk.just_print || mk.question || (mk.touch && !touched)) && f->recipe)
        pretend = !every;
    else if (f->is_target && !f->recipe)
        pretend = mk_stat_time (mk_shown (f)) == MK_ABSENT;     /* one that is there keeps its time */
    pretend |= touched;
    if (f->phony)
        f->time = MK_ABSENT;
    else if (f->ran || touched || pretend || (f->recipe && f->status == MK_OK)) {
        f->time = pretend ? MK_NOW : MK_UNASKED;
        if (!pretend)
            mk_file_time (f);
    }
    if (f->double_colon && f->head != f && f->time > f->head->time)
        f->head->time = f->time;
    for (int i = 0; i < f->n_siblings; i++) {
        struct mk_file *s = f->siblings[i];
        if (s == f || s->done)
            continue;
        s->stage = MK_FINISHED;
        s->done = 1;
        s->status = f->status;
        s->ran = f->ran;
        if (!s->phony) {
            s->time = pretend ? MK_NOW : MK_UNASKED;
            if (!pretend)
                mk_file_time (s);
        }
    }
}

static int mk_bring_one (struct mk_file *f);

/* Bring F up to date, with all the `::' rules it has. */
static int
mk_bring (struct mk_file *f)
{
    int status = MK_OK, more = 0;
    f = mk_real (f)->head;
    if (f->pass == mk_pass && !f->next_colon && f->stage != MK_RUNNING && f->stage != MK_FINISHED)
        return f->status;
    for (struct mk_file *one = f; one; one = one->next_colon) {
        one->pass = mk_pass;
        one->parent = f->parent;
        int s = mk_bring_one (one);
        if (s > status)
            status = s;
        if (one->stage == MK_RUNNING || one->stage == MK_WAITING) {
            more = 1;
            break;
        }
        if (s && !mk.keep_going)
            break;
    }
    if (f->next_colon) {
        if (more && f->stage == MK_FINISHED)
            f->stage = MK_WAITING;
        else if (!more && f->stage == MK_WAITING)
            f->stage = MK_FINISHED;
        if (status > f->status && !more)
            f->status = status;
    }
    return status;
}

static int
mk_busy (const struct mk_file *f)
{
    return f->stage == MK_RUNNING || f->stage == MK_WAITING;
}

/* Attach files to the prerequisites, and expand those that were left for a
   second time. */
static void
mk_attach_deps (struct mk_file *f)
{
    if (!f->expanded) {
        f->expanded = 1;
        f->deps = mk_expand_deps (f, f->deps, f->stem);
    }
    for (struct mk_dep *d = f->deps; d; d = d->next)
        if (!d->file)
            d->file = mk_file (d->name);
    if (mk.shuffle && !f->shuffled) {
        f->shuffled = 1;
        mk_shuffle_deps (&f->deps);
    }
}

/* See to the prerequisite F of something as old as SINCE. An intermediate
   file that is not there does no harm as long as what it is made from is
   older; *NEWER says whether there is something to do. */
static int
mk_check_dep (struct mk_file *f, mk_time since, int *newer)
{
    int status = MK_OK;
    mk_depth++;
    f = mk_real (f);
    if (f->phony || !f->intermediate) {
        f->updating = 1;
        status = mk_bring (f);
        f = mk_real (f);
        mk_time time = mk_file_time (f->head);
        f->updating = 0;
        if (time == MK_ABSENT || time > since)
            *newer = 1;
        mk_depth--;
        return status;
    }
    mk_link_scope (f);
    if (!f->recipe && !f->tried_implicit)
        mk_find_implicit (f);
    struct mk_file *usual = mk_known (".DEFAULT");
    if (!f->recipe && !f->is_target && usual && usual->recipe)
        f->recipe = usual->recipe;
    mk_time time = mk_file_time (f);
    if (time != MK_ABSENT && time > since)
        *newer = 1;
    else {
        mk_attach_deps (f);
        f->updating = 1;
        int busy = 0;
        struct mk_dep **at = &f->deps;
        while (*at) {
            struct mk_dep *d = *at;
            struct mk_file *g = mk_real (d->file);
            if (g->updating) {
                mk_warn (NULL, "Circular %s <- %s dependency dropped.", f->name, g->name);
                *at = d->next;
                continue;
            }
            g->parent = f;
            int maybe = *newer;
            status |= mk_check_dep (g, time == MK_ABSENT ? since : time < since ? time : since, &maybe);
            if (!d->order_only)
                *newer = maybe;
            busy |= mk_busy (mk_real (g)->head);
            if (status && !mk.keep_going)
                break;
            at = &d->next;
        }
        f->updating = 0;
        if (busy)
            f->stage = MK_WAITING;
        else if (f->stage == MK_WAITING)
            f->stage = MK_IDLE;
        if (status)
            f->status = status;
    }
    mk_depth--;
    return status;
}

static int
mk_bring_one (struct mk_file *f)
{
    if (f->done) {
        if (f->status > MK_NEEDED && !f->recipe && !f->is_target)
            mk_no_rule (f);
        mk_debug (MK_DEBUG_VERBOSE, f->status ? "Recently tried and failed to update file '%s'.\n"
                                              : "File '%s' was considered already.\n", f->name);
        return f->status;
    }
    if (f->stage == MK_RUNNING)
        return MK_OK;
    if (f->stage == MK_FINISHED)
        return f->status;
    f->updating = 1;
    mk_debug (MK_DEBUG_VERBOSE, "Considering target file '%s'.\n", f->name);
    mk_link_scope (f);
    mk_time own = mk_file_time (f);
    int absent = own == MK_ABSENT, must = absent;
    if (absent)
        mk_debug (MK_DEBUG_BASIC, " File '%s' does not exist.\n", f->name);
    if (!f->phony && !f->recipe && !f->tried_implicit)
        mk_find_implicit (f);
    struct mk_file *usual = mk_known (".DEFAULT");
    if (!f->recipe && !f->is_target && usual && usual->recipe) {
        f->recipe = usual->recipe;
        mk_debug (MK_DEBUG_IMPLICIT, "Using default recipe for '%s'.\n", f->name);
    }
    mk_attach_deps (f);

    int status = MK_OK, busy = 0;
    for (int sibling = -1; sibling < f->n_siblings; sibling++) {
        /* What the other targets of the group need is needed as well. */
        struct mk_file *of = sibling < 0 ? f : f->siblings[sibling];
        if (sibling >= 0 && (of == f || !f->siblings[sibling]->explicit))
            continue;
        if (of != f)
            mk_attach_deps (of);
        struct mk_dep **at = &of->deps;
        while (*at) {
            struct mk_dep *d = *at;
            struct mk_file *g = mk_real (d->file);
            if ((d->wait || f->no_parallel) && busy)
                break;
            if (g->updating) {
                mk_warn (NULL, "Circular %s <- %s dependency dropped.", f->name, g->name);
                *at = d->next;
                continue;
            }
            mk_time before = mk_file_time (g);
            if (!g->head->pass || !g->parent || g->pass != mk_pass)
                g->parent = f;
            int maybe = must;
            int s = mk_check_dep (g, own, &maybe);
            status = s > status ? s : status;
            if (!d->order_only)
                must = maybe;
            g = mk_real (d->file);
            if (mk_busy (g->head))
                busy = 1;
            else if (!d->changed)
                d->changed = (g->phony && g->recipe) || mk_file_time (g->head) != before;
            if (status && !mk.keep_going)
                break;
            at = &d->next;
        }
        if (status && !mk.keep_going)
            break;
    }
    /* Something is to be done, so the intermediate files are needed too. */
    if ((must || mk.always) && !busy && !(status && !mk.keep_going))
        for (struct mk_dep *d = f->deps; d; d = d->next) {
            struct mk_file *g = mk_real (d->file);
            if (!g->intermediate || g->phony)
                continue;
            mk_time before = mk_file_time (g);
            g->parent = f;
            int s = mk_bring (g);
            status = s > status ? s : status;
            if (mk_busy (g->head))
                busy = 1;
            else if (!d->changed)
                d->changed = (g->phony && g->recipe) || mk_file_time (g) != before;
            if (status && !mk.keep_going)
                break;
        }
    f->updating = 0;
    if (busy) {
        f->stage = MK_WAITING;
        mk_debug (MK_DEBUG_VERBOSE, "The prerequisites of '%s' are being made.\n", f->name);
        return MK_OK;
    }
    mk_debug (MK_DEBUG_VERBOSE, "Finished prerequisites of target file '%s'.\n", f->name);
    if (f->stage == MK_WAITING)
        f->stage = MK_IDLE;
    if (status) {
        f->status = status;
        f->stage = MK_FINISHED;
        f->done = 1;
        mk_debug (MK_DEBUG_VERBOSE, "Giving up on target file '%s'.\n", f->name);
        if (!mk_depth && mk.keep_going && !mk.just_print && !mk.question && status > MK_NEEDED)
            mk_warn (NULL, "Target '%s' not remade because of errors.", f->name);
        return status;
    }

    int changed = 0, any_deps = 0;
    const char *why = NULL;
    for (struct mk_dep *d = f->deps; d; d = d->next) {
        struct mk_file *g = mk_real (d->file)->head;
        mk_time time = mk_file_time (g);
        if (d->order_only) {
            d->changed = 0;
            continue;
        }
        any_deps = 1;
        changed |= d->changed || time == MK_ABSENT;
        if (time == MK_ABSENT && !g->phony && !absent)
            mk_debug (MK_DEBUG_BASIC, "Prerequisite '%s' of target '%s' does not exist.\n", g->name, f->name);
        d->changed |= absent || time > own || time == MK_ABSENT;
        if (d->changed && !why)
            why = mk_shown (g);
        if (!absent && (mk.debug & (MK_DEBUG_BASIC | MK_DEBUG_VERBOSE))) {
            if (d->changed)
                mk_debug (MK_DEBUG_BASIC, "Prerequisite '%s' is newer than target '%s'.\n", g->name, f->name);
            else
                mk_debug (MK_DEBUG_VERBOSE, "Prerequisite '%s' is older than target '%s'.\n", g->name, f->name);
        }
    }
    if (must && f->double_colon && !any_deps && !f->deps)
        must = 1;
    else if (f->double_colon && !f->deps)
        must = 1;
    else if (!absent && f->is_target && !changed && !f->recipe && !mk.always)
        must = 0;
    else if (!must && f->recipe && mk.always)
        must = 1;
    if (!must) {
        mk_debug (MK_DEBUG_VERBOSE, "No need to remake target '%s'%s\n", f->name,
                  f->found ? mk_format ("; using VPATH name '%s'.", f->found) : ".");
        f->stage = MK_FINISHED;
        f->done = 1;
        return MK_OK;
    }
    mk_debug (MK_DEBUG_BASIC, "Must remake target '%s'.\n", f->name);
    if (f->found) {
        /* GPATH keeps what is made where the old one was found. */
        char *dirs = mk_get ("GPATH");
        size_t n_dirs, dir = strrchr (f->found, '/') - f->found;
        char **keep = mk_split (dirs, &n_dirs);
        int stay = 0;
        for (size_t i = 0; i < n_dirs; i++)
            stay |= strlen (keep[i]) == dir && !strncmp (keep[i], f->found, dir);
        f->local = !stay;
    }
    if (!f->recipe) {
        if (!f->phony && !f->is_target) {
            f->status = MK_FAILED;
            if (!mk.rebuilding || !f->quiet_absent)
                mk_no_rule (f);
        }
        mk_finish_file (f);
        return f->status;
    }
    if ((mk.trace || (mk.debug & MK_DEBUG_WHY)) && f->recipe->at.file) {
        char *reason = f->phony ? savestring ("target is .PHONY") : absent ? savestring ("target does not exist")
            : why ? NULL : savestring ("unknown reasons");
        if (!reason) {
            struct mk_text newer = { 0 };
            for (struct mk_dep *d = f->deps; d; d = d->next)
                if (d->changed)
                    mk_add_unique (&newer, NULL, mk_dep_plain (d));
            reason = mk_text_done (&newer);
        }
        printf ("%s:%lu: update target '%s' due to: %s\n", f->recipe->at.file, f->recipe->at.line, mk_shown (f), reason);
        fflush (stdout);
    } else if (mk.trace) {
        printf ("<builtin>: update target '%s' due to: %s\n", mk_shown (f),
                f->phony ? "target is .PHONY" : absent ? "target does not exist" : why ? why : "unknown reasons");
        fflush (stdout);
    }
    mk_recipe_lines (f->recipe);
    if (mk.touch && !mk_any_run (f->recipe)) {
        mk_finish_file (f);
        return f->status;
    }
    mk_run_recipe (f);
    if (f->stage == MK_RUNNING)
        return MK_OK;
    mk_debug (MK_DEBUG_BASIC, f->status ? "Failed to remake target file '%s'.\n"
                                        : "Successfully remade target file '%s'.\n", f->name);
    return f->status;
}

/* ---- goals ---- */

struct mk_goal {
    struct mk_goal *next;
    char *name;
    struct mk_file *file;
    struct mk_makefile *makefile;
    int changed, over, status;
};

/* Bring all goals up to date; the worst of their statuses. */
static int
mk_bring_goals (struct mk_goal *goals, int makefiles)
{
    int status = MK_OK, left = 0, stop = 0;
    mk.rebuilding = makefiles;
    for (struct mk_goal *g = goals; g; g = g->next)
        left++;
    while (left && !stop) {
        int before = mk_started, over = 0;
        mk_pass++;
        for (struct mk_goal *g = goals; g && !stop; g = g->next) {
            if (g->over)
                continue;
            mk_reap (0);
            mk_depth = makefiles;
            int was = mk_started;
            mk_remaking = g->makefile;
            struct mk_file *f = mk_real (g->file)->head;
            int s = mk_bring (f);
            f = mk_real (g->file)->head;
            if (mk_started > was)
                g->changed = 1;
            if (mk_busy (f))
                continue;
            g->over = 1;
            g->status = s > f->status ? s : f->status;
            over = 1;
            left--;
            if (g->status > status)
                status = g->status;
            if (g->status && !mk.keep_going && !(g->makefile && g->makefile->may_lack)) {
                stop = 1;
                break;
            }
            if (!makefiles && !g->status && !g->changed && !mk.silent && !mk.question) {
                printf (f->phony || !f->recipe ? "%s: Nothing to be done for '%s'.\n" : "%s: '%s' is up to date.\n",
                        mk_name (), f->name);
                fflush (stdout);
            }
        }
        if (left && !stop && !over && (before == mk_started || mk_n_jobs))
            if (!mk_reap (1) && before == mk_started && !mk_n_jobs)
                break;
    }
    while (mk_n_jobs)
        mk_reap (1);
    for (struct mk_goal *g = goals; g; g = g->next)
        if (!g->over && mk_real (g->file)->head->status > status)
            status = mk_real (g->file)->head->status;
    mk.rebuilding = 0;
    mk_remaking = NULL;
    return status;
}

/* The files that were only a step on the way go when all is done. */
static void
mk_remove_between (int interrupted)
{
    int any = 0;
    if (mk.question || mk.touch || mk.all_secondary)
        return;
    for (size_t i = 0; i < mk_n_files; i++) {
        struct mk_file *f = mk_file_list[i];
        if (!f->intermediate || f->secondary || mk_is_precious (f) || !f->ran ||
            f->status == MK_NEEDED || mk.all_notintermediate)
            continue;
        if (mk.just_print) {
            if (!mk.silent)
                printf (any++ ? " %s" : "rm %s", mk_shown (f));
            continue;
        }
        if (unlink (mk_shown (f)) < 0) {
            if (errno != ENOENT)
                mk_warn (NULL, "unlink: %s: %s", mk_shown (f), strerror (errno));
            continue;
        }
        if (interrupted)
            mk_warn (NULL, "*** Deleting intermediate file '%s'", mk_shown (f));
        else if (!mk.silent)
            printf (any++ ? " %s" : "rm %s", mk_shown (f));
    }
    if (any)
        putchar ('\n');
    fflush (stdout);
}

#endif
