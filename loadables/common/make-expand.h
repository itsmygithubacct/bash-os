/* SPDX-License-Identifier: MIT */
/* make-expand.h: the parts of make that work on text: growing strings,
   variables with their scopes and origins, expansion and the functions.
   Written for bash-os from the make manual, POSIX and the observed behaviour
   of GNU make 4.4.1; no code is copied from it.

   make runs in a child process of its own, so what it allocates is left for
   the end of that process to free. */
#ifndef BASHOS_MAKE_EXPAND_H
#define BASHOS_MAKE_EXPAND_H

/* ---- text ---- */

struct mk_text { char *p; size_t n, room; };

static void
mk_put (struct mk_text *t, const char *s, size_t n)
{
    if (t->n + n + 1 > t->room) {
        t->room = (t->n + n + 1) * 2 + 64;
        t->p = xrealloc (t->p, t->room);
    }
    if (n)
        memcpy (t->p + t->n, s, n);
    t->n += n;
    t->p[t->n] = '\0';
}

static void mk_puts (struct mk_text *t, const char *s) { mk_put (t, s, strlen (s)); }
static void mk_putc (struct mk_text *t, char c) { mk_put (t, &c, 1); }

static char *
mk_text_done (struct mk_text *t)
{
    if (!t->p)
        mk_put (t, "", 0);
    return t->p;
}

static char *
mk_dup (const char *s, size_t n)
{
    char *copy = xmalloc (n + 1);
    memcpy (copy, s, n);
    copy[n] = '\0';
    return copy;
}

static char *__attribute__ ((format (printf, 1, 2)))
mk_format (const char *format, ...)
{
    char *out = NULL;
    va_list args;
    va_start (args, format);
    if (vasprintf (&out, format, args) < 0)
        abort ();
    va_end (args);
    return out;
}

#define MK_BLANK(c) ((c) == ' ' || (c) == '\t')
#define MK_SPACE(c) (isspace ((unsigned char) (c)))

static char *mk_skip (const char *p) { while (*p && MK_SPACE (*p)) p++; return (char *) p; }
static char *mk_word_end (const char *p) { while (*p && !MK_SPACE (*p)) p++; return (char *) p; }

/* The next blank-separated word of *P, or NULL; *P moves past it. */
static char *
mk_next_word (const char **p, size_t *n)
{
    char *start = mk_skip (*p);
    if (!*start)
        return NULL;
    char *end = mk_word_end (start);
    *n = end - start;
    *p = end;
    return start;
}

/* ---- where something was written, and complaints ---- */

struct mk_loc { const char *file; unsigned long line; };

MK_STATE struct mk_state {
    const char *prog;
    int level;
    /* options */
    int always, just_print, touch, question, keep_going, ignore_errors, silent, env_wins;
    int no_rules, no_vars, print_dir, debug, trace, warn_undefined, print_db, check_links, old_shell;
    int jobs, jobs_given, sync, shuffle, silent_given, print_dir_given;
    unsigned shuffle_seed;
    double load;
    const char *style;
    /* what the makefiles asked for */
    int posix, second_expansion, one_shell, export_all, ignore_all, silent_all, delete_on_error;
    int not_parallel, all_secondary, all_precious, all_notintermediate;
    char recipe_prefix;
    struct mk_loc *at;                  /* what is being read or run */
    const struct mk_loc *inside;        /* the variable that is expanded */
    int rebuilding;                     /* the makefiles themselves */
    int restarts, entered, dying, skewed;
    pid_t pid;
    char *start_dir;
} mk;

enum { MK_DEBUG_BASIC = 1, MK_DEBUG_VERBOSE = 2, MK_DEBUG_JOBS = 4, MK_DEBUG_IMPLICIT = 8,
       MK_DEBUG_MAKEFILES = 16, MK_DEBUG_PRINT = 32, MK_DEBUG_WHY = 64 };

static void mk_exit (int status) __attribute__ ((noreturn));

static const char *
mk_name (void)
{
    MK_STATE char *name;
    if (!name)
        name = mk.level ? mk_format ("%s[%d]", mk.prog, mk.level) : (char *) mk.prog;
    return name;
}

static void
mk_say_at (const struct mk_loc *at, const char *text, const char *end)
{
    fflush (stdout);
    if (at && at->file)
        fprintf (stderr, "%s:%lu: %s%s\n", at->file, at->line, text, end);
    else
        fprintf (stderr, "%s: %s%s\n", mk_name (), text, end);
    fflush (stderr);
}

static void __attribute__ ((format (printf, 2, 3)))
mk_warn (const struct mk_loc *at, const char *format, ...)
{
    char *text = NULL;
    va_list args;
    va_start (args, format);
    if (vasprintf (&text, format, args) < 0)
        abort ();
    va_end (args);
    mk_say_at (at, text, "");
    free (text);
}

static void __attribute__ ((format (printf, 2, 3), noreturn))
mk_fatal (const struct mk_loc *at, const char *format, ...)
{
    char *text = NULL;
    va_list args;
    va_start (args, format);
    if (vasprintf (&text, format, args) < 0)
        abort ();
    va_end (args);
    char *full = mk_format ("*** %s", text);
    mk_say_at (at, full, ".  Stop.");
    mk_exit (2);
}

/* Where a mistake in an expansion was written: in the variable that is being
   expanded, or on the line that is read. */
static const struct mk_loc *
mk_where (void)
{
    return mk.inside ? mk.inside : mk.at;
}

/* ---- names looked up in tables ---- */

struct mk_entry { struct mk_entry *next; char *name; void *value; unsigned hash; };
struct mk_table { struct mk_entry **slots; size_t n_slots, n; };

static unsigned
mk_hash (const char *s, size_t n)
{
    unsigned h = 2166136261u;
    while (n--)
        h = (h ^ (unsigned char) *s++) * 16777619u;
    return h;
}

/* The slot for NAME; made, with a value of NULL, when ADD. */
static struct mk_entry *
mk_find (struct mk_table *table, const char *name, size_t n, int add)
{
    unsigned hash = mk_hash (name, n);
    if (table->n_slots)
        for (struct mk_entry *e = table->slots[hash % table->n_slots]; e; e = e->next)
            if (e->hash == hash && !strncmp (e->name, name, n) && !e->name[n])
                return e;
    if (!add)
        return NULL;
    if (table->n >= table->n_slots) {
        size_t next = table->n_slots ? table->n_slots * 2 : 16;
        struct mk_entry **slots = xmalloc (next * sizeof *slots);
        memset (slots, 0, next * sizeof *slots);
        for (size_t i = 0; i < table->n_slots; i++)
            for (struct mk_entry *e = table->slots[i], *after; e; e = after) {
                after = e->next;
                e->next = slots[e->hash % next];
                slots[e->hash % next] = e;
            }
        free (table->slots);
        table->slots = slots;
        table->n_slots = next;
    }
    struct mk_entry *e = xmalloc (sizeof *e);
    e->name = mk_dup (name, n);
    e->hash = hash;
    e->value = NULL;
    e->next = table->slots[hash % table->n_slots];
    table->slots[hash % table->n_slots] = e;
    table->n++;
    return e;
}

/* ---- variables ---- */

/* Where a value came from, the weaker first: a weaker origin never replaces
   a stronger one. */
enum mk_origin { MK_DEFAULT, MK_ENV, MK_FILE, MK_ENV_WINS, MK_COMMAND, MK_OVERRIDE, MK_AUTOMATIC };
enum mk_export { MK_EXPORT_USUAL, MK_EXPORT_YES, MK_EXPORT_NO };

struct mk_var {
    char *name, *value;
    enum mk_origin origin;
    enum mk_export export;
    int recursive, append, private, expanding, call_ok;
    const char *(*special) (void);      /* works the value out when asked */
    struct mk_loc at;
};

struct mk_scope {
    struct mk_table vars;
    struct mk_scope *next;
    int next_is_parent;                 /* private variables stop here */
};

MK_STATE struct mk_scope mk_globals;
MK_STATE struct mk_scope *mk_scope = &mk_globals;

static struct mk_var *
mk_var_in (struct mk_scope *scope, const char *name, size_t n)
{
    struct mk_entry *e = mk_find (&scope->vars, name, n, 0);
    return e ? e->value : NULL;
}

static struct mk_var *
mk_var_n (const char *name, size_t n)
{
    int parent = 0;
    for (struct mk_scope *s = mk_scope; s; s = s->next) {
        struct mk_var *v = mk_var_in (s, name, n);
        if (v && !(parent && v->private)) {
            if (v->special) {
                v->value = (char *) v->special ();
            }
            return v;
        }
        parent |= s->next_is_parent;
    }
    return NULL;
}

static struct mk_var *mk_var (const char *name) { return mk_var_n (name, strlen (name)); }

static struct mk_var *
mk_set_in (struct mk_scope *scope, const char *name, size_t n, const char *value,
           enum mk_origin origin, int recursive)
{
    struct mk_entry *e = mk_find (&scope->vars, name, n, 1);
    struct mk_var *v = e->value;
    if (v && (int) v->origin > (int) origin)
        return v;
    if (!v) {
        v = e->value = xmalloc (sizeof *v);
        memset (v, 0, sizeof *v);
        v->name = e->name;
    }
    /* What -e protects shows as such once a makefile has touched it. */
    if (mk.env_wins && v->origin == MK_ENV && origin == MK_FILE) {
        v->origin = MK_ENV_WINS;
        return v;
    }
    v->value = savestring (value);
    v->origin = origin;
    v->recursive = recursive;
    v->append = 0;
    v->special = NULL;
    v->at = mk.at ? *mk.at : (struct mk_loc) { NULL, 0 };
    return v;
}

static struct mk_var *
mk_set (const char *name, const char *value, enum mk_origin origin, int recursive)
{
    return mk_set_in (&mk_globals, name, strlen (name), value, origin, recursive);
}

static void
mk_undefine (struct mk_scope *scope, const char *name, enum mk_origin origin)
{
    struct mk_entry *e = mk_find (&scope->vars, name, strlen (name), 0);
    struct mk_var *v = e ? e->value : NULL;
    if (v && (int) v->origin <= (int) origin)
        e->value = NULL;
}

static struct mk_scope *
mk_push_scope (struct mk_scope *next)
{
    struct mk_scope *s = xmalloc (sizeof *s);
    memset (s, 0, sizeof *s);
    s->next = next;
    return s;
}

/* ---- patterns ---- */

/* The first `%' of a pattern that is not quoted by a backslash; the quoting
   backslashes before it are taken out of the string. */
static char *
mk_percent (char *pattern)
{
    char *from = pattern;
    for (;;) {
        char *p = strchr (from, '%');
        if (!p)
            return NULL;
        size_t slashes = 0;
        while (p - slashes > pattern && p[-1 - (long) slashes] == '\\')
            slashes++;
        if (!slashes)
            return p;
        size_t drop = (slashes + 1) / 2;
        memmove (p - drop, p, strlen (p) + 1);
        p -= drop;
        if (!(slashes % 2))
            return p;
        from = p + 1;
    }
}

static int
mk_matches (const char *pattern, const char *percent, const char *word, size_t n)
{
    size_t head = percent - pattern, tail = strlen (percent + 1);
    return n >= head + tail && !strncmp (word, pattern, head) &&
           !strncmp (word + n - tail, percent + 1, tail);
}

/* ---- expansion ---- */

static void mk_expand_to (struct mk_text *out, const char *s);
static int mk_function (struct mk_text *out, const char **at);

static char *
mk_expand (const char *s)
{
    struct mk_text out = { 0 };
    mk_expand_to (&out, s);
    return mk_text_done (&out);
}

static char *
mk_expand_n (const char *s, size_t n)
{
    char *copy = mk_dup (s, n);
    char *out = mk_expand (copy);
    free (copy);
    return out;
}

/* The value of V as it stands in text, expanded when it is a recursive one. */
static char *
mk_value (struct mk_var *v)
{
    if (!v->recursive)
        return savestring (v->value);
    if (v->expanding && !v->call_ok) {
        const struct mk_loc *at = v->at.file ? &v->at : mk.at;
        mk_fatal (at, "Recursive variable '%s' references itself (eventually)", v->name);
    }
    const struct mk_loc *was = mk.inside;
    if (v->at.file)
        mk.inside = &v->at;
    v->expanding++;
    char *out = mk_expand (v->value);
    v->expanding--;
    mk.inside = was;
    return out;
}

static char *
mk_get (const char *name)
{
    struct mk_var *v = mk_var (name);
    return v ? mk_value (v) : savestring ("");
}

/* Values that += built up for a target are the outer value and the added
   part, put together when they are asked for. */
static char *
mk_full_value (struct mk_var *v, const char *name, size_t n)
{
    if (!v->append)
        return mk_value (v);
    struct mk_scope *inner = mk_scope, *s = mk_scope;
    while (s && mk_var_in (s, name, n) != v)
        s = s->next;
    struct mk_text out = { 0 };
    if (s && s->next) {
        mk_scope = s->next;
        struct mk_var *outer = mk_var_n (name, n);
        /* a private value of the parent is not seen from here */
        if (outer && s->next_is_parent && outer->private)
            outer = NULL;
        char *before = outer ? mk_full_value (outer, name, n) : NULL;
        mk_scope = inner;
        if (before && *before) {
            mk_puts (&out, before);
            mk_putc (&out, ' ');
        }
        free (before);
    }
    char *own = mk_value (v);
    mk_puts (&out, own);
    free (own);
    return mk_text_done (&out);
}

static void
mk_undefined (const char *name, size_t n)
{
    if (!mk.warn_undefined)
        return;
    static const char *const known[] = { "MAKECMDGOALS", "MAKE_RESTARTS", "MAKE_TERMOUT", "MAKE_TERMERR",
                                         "MAKEOVERRIDES", ".DEFAULT", "-*-command-variables-*-",
                                         "-*-eval-flags-*-", "VPATH", "GPATH", NULL };
    for (int i = 0; known[i]; i++)
        if (strlen (known[i]) == n && !strncmp (known[i], name, n))
            return;
    mk_warn (mk.at, "warning: undefined variable '%.*s'", (int) n, name);
}

static void
mk_reference (struct mk_text *out, const char *name, size_t n)
{
    struct mk_var *v = mk_var_n (name, n);
    if (!v) {
        mk_undefined (name, n);
        return;
    }
    char *value = mk_full_value (v, name, n);
    mk_puts (out, value);
    free (value);
}

/* Replace the words of TEXT that match PATTERN, with a `%' standing for the
   same letters in both. */
static void
mk_patsubst (struct mk_text *out, const char *text, char *pattern, char *replace)
{
    char *from = mk_percent (pattern);
    char *to = from ? mk_percent (replace) : NULL;
    size_t n;
    int first = 1;
    for (char *w; (w = mk_next_word (&text, &n)); first = 0) {
        if (!first)
            mk_putc (out, ' ');
        if (from ? !mk_matches (pattern, from, w, n)
                 : strlen (pattern) != n || strncmp (pattern, w, n)) {
            mk_put (out, w, n);
            continue;
        }
        if (!to) {
            mk_puts (out, replace);
            continue;
        }
        size_t head = from - pattern, tail = strlen (from + 1);
        mk_put (out, replace, to - replace);
        mk_put (out, w + head, n - head - tail);
        mk_puts (out, to + 1);
    }
}

/* The bracket that closes the one before S, or NULL. */
static const char *
mk_closing (const char *s, char open, char close)
{
    int depth = 0;
    for (; *s; s++)
        if (*s == open)
            depth++;
        else if (*s == close && depth-- == 0)
            return s;
    return NULL;
}

static void
mk_expand_to (struct mk_text *out, const char *s)
{
    for (;;) {
        const char *dollar = strchr (s, '$');
        if (!dollar) {
            mk_puts (out, s);
            return;
        }
        mk_put (out, s, dollar - s);
        s = dollar + 1;
        if (*s == '$') {
            mk_putc (out, '$');
            s++;
            continue;
        }
        if (!*s) {
            mk_putc (out, '$');
            return;
        }
        if (*s != '(' && *s != '{') {
            if (!MK_SPACE (*s))
                mk_reference (out, s, 1);
            s++;
            continue;
        }
        if (mk_function (out, &s))
            continue;
        char open = *s, close = open == '(' ? ')' : '}';
        const char *name = s + 1, *end = mk_closing (name, open, close);
        if (!end)
            mk_fatal (mk_where (), "unterminated variable reference");
        s = end + 1;
        char *text = memchr (name, '$', end - name) ? mk_expand_n (name, end - name)
                                                    : mk_dup (name, end - name);
        /* $(NAME:FROM=TO), unless the colon belongs to the name. */
        char *colon = strchr (text, ':');
        char *equal = colon ? strchr (colon + 1, '=') : NULL;
        if (!equal) {
            mk_reference (out, text, strlen (text));
            free (text);
            continue;
        }
        struct mk_var *v = mk_var_n (text, colon - text);
        if (!v)
            mk_undefined (text, colon - text);
        else {
            char *value = mk_full_value (v, text, colon - text);
            *equal = '\0';
            char *from = colon + 1, *to = equal + 1, *probe = savestring (from);
            if (!mk_percent (probe)) {
                from = mk_format ("%%%s", from);
                to = mk_format ("%%%s", to);
            }
            mk_patsubst (out, value, from, to);
            free (value);
            free (probe);
        }
        free (text);
    }
}

/* ---- file names in text ---- */

/* ~ and ~USER at the start of a name. */
static char *
mk_tilde (const char *name)
{
    if (name[0] != '~')
        return NULL;
    size_t n = strcspn (name, "/");
    const char *home = NULL;
    if (n == 1) {
        struct mk_scope *was = mk_scope;
        mk_scope = &mk_globals;
        char *value = mk_get ("HOME");
        mk_scope = was;
        home = *value ? value : NULL;
        struct passwd *pw = home ? NULL : getpwuid (getuid ());
        if (pw)
            home = pw->pw_dir;
    } else {
        char *user = mk_dup (name + 1, n - 1);
        struct passwd *pw = getpwnam (user);
        if (pw)
            home = pw->pw_dir;
        free (user);
    }
    return home ? mk_format ("%s%s", home, name + n) : NULL;
}

/* The files that a pattern names, in order; the pattern itself is left out
   when there are none. */
static void
mk_glob (struct mk_text *out, const char *pattern)
{
    char *plain = mk_tilde (pattern);
    if (plain)
        pattern = plain;
    glob_t found;
    memset (&found, 0, sizeof found);
    if (glob (pattern, 0, NULL, &found) == 0)
        for (size_t i = 0; i < found.gl_pathc; i++) {
            /* A name without a wildcard is found by glob whether it exists. */
            struct stat st;
            if (lstat (found.gl_pathv[i], &st) < 0)
                continue;
            if (out->n)
                mk_putc (out, ' ');
            mk_puts (out, found.gl_pathv[i]);
        }
    globfree (&found);
    free (plain);
}

/* ---- running a command for its output ---- */

static char *mk_shell_output (const char *command);

/* ---- functions ---- */

/* Each gets its arguments already expanded, except where RAW. */
struct mk_fn {
    const char *name;
    int least, most;                    /* arguments; most 0: any number */
    int raw;
    void (*run) (struct mk_text *out, char **arg, int n, const char *name);
};

/* A blank before every word but the first. */
static void
mk_joined (struct mk_text *out, int *first)
{
    if (!*first)
        mk_putc (out, ' ');
    *first = 0;
}

static char *
mk_trim (char *s)
{
    s = mk_skip (s);
    size_t n = strlen (s);
    while (n && MK_SPACE (s[n - 1]))
        n--;
    s[n] = '\0';
    return s;
}

static void
mk_fn_subst (struct mk_text *out, char **arg, int n, const char *name)
{
    (void) n, (void) name;
    size_t len = strlen (arg[0]);
    const char *text = arg[2];
    if (!len) {
        mk_puts (out, text);
        mk_puts (out, arg[1]);
        return;
    }
    for (const char *at; (at = strstr (text, arg[0])); text = at + len) {
        mk_put (out, text, at - text);
        mk_puts (out, arg[1]);
    }
    mk_puts (out, text);
}

static void
mk_fn_patsubst (struct mk_text *out, char **arg, int n, const char *name)
{
    (void) n, (void) name;
    mk_patsubst (out, arg[2], mk_trim (arg[0]), mk_trim (arg[1]));
}

static void
mk_fn_strip (struct mk_text *out, char **arg, int n, const char *name)
{
    (void) n, (void) name;
    const char *p = arg[0];
    size_t len;
    int first = 1;
    for (char *w; (w = mk_next_word (&p, &len));) {
        mk_joined (out, &first);
        mk_put (out, w, len);
    }
}

static void
mk_fn_findstring (struct mk_text *out, char **arg, int n, const char *name)
{
    (void) n, (void) name;
    if (strstr (arg[1], arg[0]))
        mk_puts (out, arg[0]);
}

static void
mk_fn_filter (struct mk_text *out, char **arg, int n, const char *name)
{
    (void) n;
    int keep = !strcmp (name, "filter"), first = 1, n_patterns = 0;
    char **patterns = NULL, **percents = NULL;
    struct mk_table exact = { 0 };
    const char *p = arg[0];
    size_t len;
    for (char *w; (w = mk_next_word (&p, &len));) {
        char *pattern = mk_dup (w, len), *percent = mk_percent (pattern);
        if (!percent) {
            mk_find (&exact, pattern, strlen (pattern), 1);
            continue;
        }
        patterns = xrealloc (patterns, (n_patterns + 1) * sizeof *patterns);
        percents = xrealloc (percents, (n_patterns + 1) * sizeof *percents);
        patterns[n_patterns] = pattern;
        percents[n_patterns++] = percent;
    }
    p = arg[1];
    for (char *w; (w = mk_next_word (&p, &len));) {
        int hit = mk_find (&exact, w, len, 0) != NULL;
        for (int i = 0; i < n_patterns && !hit; i++)
            hit = mk_matches (patterns[i], percents[i], w, len);
        if (hit != keep)
            continue;
        mk_joined (out, &first);
        mk_put (out, w, len);
    }
}

static int
mk_word_order (const void *a, const void *b)
{
    return strcmp (*(char *const *) a, *(char *const *) b);
}

static char **
mk_split (const char *text, size_t *n)
{
    char **words = NULL;
    size_t room = 0, len;
    *n = 0;
    for (char *w; (w = mk_next_word (&text, &len));) {
        if (*n + 1 >= room)
            words = xrealloc (words, (room = room * 2 + 16) * sizeof *words);
        words[(*n)++] = mk_dup (w, len);
    }
    return words;
}

static void
mk_fn_sort (struct mk_text *out, char **arg, int n, const char *name)
{
    (void) n, (void) name;
    size_t count;
    char **words = mk_split (arg[0], &count);
    if (count)
        qsort (words, count, sizeof *words, mk_word_order);
    int first = 1;
    for (size_t i = 0; i < count; i++) {
        if (i && !strcmp (words[i], words[i - 1]))
            continue;
        mk_joined (out, &first);
        mk_puts (out, words[i]);
    }
}

/* A number given to NAME; WHICH says which argument it was. */
static long long
mk_number (char *text, const char *which, const char *name)
{
    char *start = mk_trim (text), *end;
    errno = 0;
    long long value = strtoll (start, &end, 10);
    if (!*start)
        mk_fatal (mk_where (), "%s argument to '%s' function: empty value", which, name);
    if (*end || end == start)
        mk_fatal (mk_where (), "%s argument to '%s' function: '%s'", which, name, text);
    if (errno)
        mk_fatal (mk_where (), "%s argument to '%s' function: '%s' out of range", which, name, text);
    return value;
}

static void
mk_fn_word (struct mk_text *out, char **arg, int n, const char *name)
{
    (void) n;
    long long want = mk_number (arg[0], "invalid first", name);
    if (want <= 0)
        mk_fatal (mk_where (), "first argument to 'word' function must be greater than 0");
    const char *p = arg[1];
    size_t len;
    for (char *w; (w = mk_next_word (&p, &len));)
        if (!--want) {
            mk_put (out, w, len);
            return;
        }
}

static void
mk_fn_wordlist (struct mk_text *out, char **arg, int n, const char *name)
{
    (void) n;
    long long from = mk_number (arg[0], "invalid first", name), to = mk_number (arg[1], "invalid second", name);
    if (from < 1)
        mk_fatal (mk_where (), "invalid first argument to 'wordlist' function: '%s'", arg[0]);
    if (to < 0)
        mk_fatal (mk_where (), "invalid second argument to 'wordlist' function: '%s'", arg[1]);
    const char *p = arg[2];
    size_t len;
    int first = 1;
    long long i = 0;
    for (char *w; i < to && (w = mk_next_word (&p, &len));)
        if (++i >= from) {
            mk_joined (out, &first);
            mk_put (out, w, len);
        }
}

static void
mk_fn_words (struct mk_text *out, char **arg, int n, const char *name)
{
    (void) n;
    const char *p = arg[0];
    size_t len, count = 0, last_len = 0;
    char *w, *last = NULL;
    while ((w = mk_next_word (&p, &len))) {
        last = w;
        last_len = len;
        if (!count++ && !strcmp (name, "firstword"))
            break;
    }
    if (!strcmp (name, "words")) {
        char text[32];
        snprintf (text, sizeof text, "%zu", count);
        mk_puts (out, text);
    } else if (last)
        mk_put (out, last, last_len);
}

/* dir, notdir, suffix and basename, a word at a time. */
static void
mk_fn_part (struct mk_text *out, char **arg, int n, const char *name)
{
    (void) n;
    const char *p = arg[0];
    size_t len;
    int first = 1;
    for (char *w; (w = mk_next_word (&p, &len));) {
        size_t slash = len, dot = len;
        while (slash && w[slash - 1] != '/')
            slash--;
        while (dot > slash && w[dot - 1] != '.')
            dot--;
        int has_dot = dot > slash;
        if (*name == 's' && !has_dot)
            continue;
        mk_joined (out, &first);
        if (*name == 'd')
            slash ? mk_put (out, w, slash) : mk_puts (out, "./");
        else if (*name == 'n')
            mk_put (out, w + slash, len - slash);
        else if (*name == 's')
            mk_put (out, w + dot - 1, len - dot + 1);
        else
            mk_put (out, w, has_dot ? dot - 1 : len);
    }
}

static void
mk_fn_affix (struct mk_text *out, char **arg, int n, const char *name)
{
    (void) n;
    const char *p = arg[1];
    size_t len;
    int first = 1;
    for (char *w; (w = mk_next_word (&p, &len));) {
        mk_joined (out, &first);
        if (!strcmp (name, "addprefix"))
            mk_puts (out, arg[0]);
        mk_put (out, w, len);
        if (!strcmp (name, "addsuffix"))
            mk_puts (out, arg[0]);
    }
}

static void
mk_fn_join (struct mk_text *out, char **arg, int n, const char *name)
{
    (void) n, (void) name;
    const char *a = arg[0], *b = arg[1];
    size_t len_a = 0, len_b = 0;
    int first = 1;
    for (;;) {
        char *x = mk_next_word (&a, &len_a), *y = mk_next_word (&b, &len_b);
        if (!x && !y)
            return;
        mk_joined (out, &first);
        if (x)
            mk_put (out, x, len_a);
        if (y)
            mk_put (out, y, len_b);
    }
}

static void
mk_fn_wildcard (struct mk_text *out, char **arg, int n, const char *name)
{
    (void) n, (void) name;
    struct mk_text found = { 0 };
    const char *p = arg[0];
    size_t len;
    for (char *w; (w = mk_next_word (&p, &len));) {
        char *pattern = mk_dup (w, len);
        mk_glob (&found, pattern);
        free (pattern);
    }
    mk_puts (out, mk_text_done (&found));
}

/* A name without `.', `..' and doubled slashes, from the root. */
static char *
mk_absolute (const char *path)
{
    struct mk_text out = { 0 };
    if (*path != '/')
        mk_puts (&out, mk.start_dir);
    while (out.n && out.p[out.n - 1] == '/')
        out.p[--out.n] = '\0';
    while (*path) {
        while (*path == '/')
            path++;
        size_t len = strcspn (path, "/");
        if (len == 2 && !strncmp (path, "..", 2)) {
            while (out.n && out.p[out.n - 1] != '/')
                out.n--;
            if (out.n)
                out.n--;
            if (out.p)
                out.p[out.n] = '\0';
        } else if (len && !(len == 1 && *path == '.')) {
            mk_putc (&out, '/');
            mk_put (&out, path, len);
        }
        path += len;
    }
    if (!out.n)
        mk_putc (&out, '/');
    return out.p;
}

static void
mk_fn_path (struct mk_text *out, char **arg, int n, const char *name)
{
    (void) n;
    const char *p = arg[0];
    size_t len;
    int first = 1;
    for (char *w; (w = mk_next_word (&p, &len));) {
        char *word = mk_dup (w, len);
        char *path = *name == 'r' ? realpath (word, NULL) : mk_absolute (word);
        struct stat st;
        if (path && (*name != 'r' || stat (path, &st) == 0)) {
            mk_joined (out, &first);
            mk_puts (out, path);
        }
        free (word);
    }
}

static void
mk_fn_message (struct mk_text *out, char **arg, int n, const char *name)
{
    (void) out, (void) n;
    if (*name == 'e')
        mk_fatal (mk.at, "%s", arg[0]);
    if (*name == 'w')
        mk_warn (mk.at, "%s", arg[0]);
    else {
        printf ("%s\n", arg[0]);
        fflush (stdout);
    }
}

static void
mk_fn_shell (struct mk_text *out, char **arg, int n, const char *name)
{
    (void) n, (void) name;
    mk_puts (out, mk_shell_output (arg[0]));
}

static void
mk_fn_value (struct mk_text *out, char **arg, int n, const char *name)
{
    (void) n, (void) name;
    struct mk_var *v = mk_var (arg[0]);
    if (v)
        mk_puts (out, v->value);
}

static void
mk_fn_origin (struct mk_text *out, char **arg, int n, const char *name)
{
    (void) n;
    struct mk_var *v = mk_var (arg[0]);
    if (*name == 'f') {
        mk_puts (out, !v ? "undefined" : v->recursive ? "recursive" : "simple");
        return;
    }
    static const char *const origins[] = { "default", "environment", "file", "environment override",
                                           "command line", "override", "automatic" };
    mk_puts (out, v ? origins[v->origin] : "undefined");
}

/* foreach and let set variables for a while: in a scope of their own. */
static void
mk_fn_foreach (struct mk_text *out, char **arg, int n, const char *name)
{
    (void) n, (void) name;
    char *var = mk_expand (arg[0]), *list = mk_expand (arg[1]);
    var = mk_trim (var);
    struct mk_scope *was = mk_scope, *own = mk_push_scope (was);
    const char *p = list;
    size_t len;
    int first = 1;
    for (char *w; (w = mk_next_word (&p, &len));) {
        char *word = mk_dup (w, len);
        mk_scope = own;
        mk_set_in (own, var, strlen (var), word, MK_AUTOMATIC, 0);
        char *text = mk_expand (arg[2]);
        mk_scope = was;
        mk_joined (out, &first);
        mk_puts (out, text);
        free (text);
        free (word);
    }
}

static void
mk_fn_let (struct mk_text *out, char **arg, int n, const char *name)
{
    (void) n, (void) name;
    char *names = mk_expand (arg[0]), *list = mk_expand (arg[1]);
    struct mk_scope *was = mk_scope, *own = mk_push_scope (was);
    size_t count, len;
    char **vars = mk_split (names, &count);
    const char *p = list;
    for (size_t i = 0; i < count; i++) {
        char *value;
        if (i + 1 == count)
            value = mk_trim (savestring (p));
        else {
            char *w = mk_next_word (&p, &len);
            value = w ? mk_dup (w, len) : "";
        }
        mk_set_in (own, vars[i], strlen (vars[i]), value, MK_AUTOMATIC, 0);
    }
    mk_scope = own;
    mk_expand_to (out, arg[2]);
    mk_scope = was;
}

static void
mk_fn_if (struct mk_text *out, char **arg, int n, const char *name)
{
    (void) name;
    char *test = mk_expand (mk_trim (arg[0]));
    if (*test)
        mk_expand_to (out, arg[1]);
    else if (n > 2)
        mk_expand_to (out, arg[2]);
}

static void
mk_fn_logic (struct mk_text *out, char **arg, int n, const char *name)
{
    char *value = "";
    for (int i = 0; i < n; i++) {
        value = mk_expand (mk_trim (arg[i]));
        if (!*value == (*name == 'a'))
            break;
    }
    mk_puts (out, value);
}

static void
mk_fn_intcmp (struct mk_text *out, char **arg, int n, const char *name)
{
    char *left = mk_expand (arg[0]), *right = mk_expand (arg[1]);
    long long a = mk_number (left, "non-numeric first", name), b = mk_number (right, "non-numeric second", name);
    if (n == 2) {
        if (a == b)
            mk_puts (out, mk_format ("%lld", a));
        return;
    }
    int which = a < b ? 2 : a == b ? 3 : 4;
    if (which == 4 && n == 4)
        which = 3;
    if (which < n)
        mk_expand_to (out, arg[which]);
}

static const struct mk_fn mk_functions[];

static void
mk_fn_call (struct mk_text *out, char **arg, int n, const char *name)
{
    (void) name;
    char *called = mk_trim (arg[0]);
    if (!*called)
        return;
    /* The name of a function works too. */
    for (const struct mk_fn *f = mk_functions; f->name; f++)
        if (!strcmp (f->name, called)) {
            if (n - 1 < f->least)
                mk_fatal (mk_where (), "insufficient number of arguments (%d) to function '%s'", n - 1, called);
            if (f->most && n - 1 > f->most)
                n = f->most + 1;
            f->run (out, arg + 1, n - 1, f->name);
            return;
        }
    struct mk_var *v = mk_var (called);
    if (!v) {
        mk_undefined (called, strlen (called));
        return;
    }
    if (!*v->value)
        return;
    struct mk_scope *was = mk_scope, *own = mk_push_scope (was);
    MK_STATE int most;
    for (int i = 0; i < n || i < most; i++) {
        char number[16];
        int len = snprintf (number, sizeof number, "%d", i);
        mk_set_in (own, number, len, i < n ? arg[i] : "", MK_AUTOMATIC, 0);
    }
    int saved = most;
    most = n;
    mk_scope = own;
    v->call_ok++;
    int recursive = v->recursive;
    v->recursive = 1;
    char *value = mk_full_value (v, called, strlen (called));
    v->recursive = recursive;
    v->call_ok--;
    mk_scope = was;
    most = saved;
    mk_puts (out, value);
}

static void
mk_fn_file (struct mk_text *out, char **arg, int n, const char *name)
{
    (void) name;
    char *p = mk_skip (arg[0]);
    if (*p == '>') {
        int append = p[1] == '>';
        char *path = mk_trim (p + 1 + append);
        if (!*path)
            mk_fatal (mk_where (), "file: missing filename");
        FILE *file = fopen (path, append ? "a" : "w");
        if (!file)
            mk_fatal (mk_where (), "open: %s: %s", path, strerror (errno));
        int bad = 0;
        if (n > 1) {
            size_t len = strlen (arg[1]);
            bad = fputs (arg[1], file) == EOF || (!(len && arg[1][len - 1] == '\n') && putc ('\n', file) == EOF);
        }
        if (fclose (file) || bad)
            mk_fatal (mk_where (), "write: %s: %s", path, strerror (errno));
    } else if (*p == '<') {
        char *path = mk_trim (p + 1);
        if (!*path)
            mk_fatal (mk_where (), "file: missing filename");
        if (n > 1)
            mk_fatal (mk_where (), "file: too many arguments");
        FILE *file = fopen (path, "r");
        if (!file) {
            if (errno == ENOENT)
                return;
            mk_fatal (mk_where (), "open: %s: %s", path, strerror (errno));
        }
        char block[8192];
        size_t got, start = out->n;
        while ((got = fread (block, 1, sizeof block, file)) > 0)
            mk_put (out, block, got);
        if (ferror (file))
            mk_fatal (mk_where (), "read: %s: %s", path, strerror (errno));
        fclose (file);
        if (out->n > start && out->p[out->n - 1] == '\n')
            out->p[--out->n] = '\0';
    } else
        mk_fatal (mk_where (), "file: invalid file operation: %s", p);
}

static void mk_eval_text (const char *text);

static void
mk_fn_eval (struct mk_text *out, char **arg, int n, const char *name)
{
    (void) out, (void) n, (void) name;
    mk_eval_text (arg[0]);
}

static const struct mk_fn mk_functions[] = {
    { "abspath", 0, 1, 0, mk_fn_path }, { "addprefix", 2, 2, 0, mk_fn_affix },
    { "addsuffix", 2, 2, 0, mk_fn_affix }, { "and", 1, 0, 1, mk_fn_logic },
    { "basename", 0, 1, 0, mk_fn_part }, { "call", 1, 0, 0, mk_fn_call },
    { "dir", 0, 1, 0, mk_fn_part }, { "error", 0, 1, 0, mk_fn_message },
    { "eval", 0, 1, 0, mk_fn_eval }, { "file", 1, 2, 0, mk_fn_file },
    { "filter", 2, 2, 0, mk_fn_filter }, { "filter-out", 2, 2, 0, mk_fn_filter },
    { "findstring", 2, 2, 0, mk_fn_findstring }, { "firstword", 0, 1, 0, mk_fn_words },
    { "flavor", 0, 1, 0, mk_fn_origin }, { "foreach", 3, 3, 1, mk_fn_foreach },
    { "if", 2, 3, 1, mk_fn_if }, { "info", 0, 1, 0, mk_fn_message },
    { "intcmp", 2, 5, 1, mk_fn_intcmp }, { "join", 2, 2, 0, mk_fn_join },
    { "lastword", 0, 1, 0, mk_fn_words }, { "let", 3, 3, 1, mk_fn_let },
    { "notdir", 0, 1, 0, mk_fn_part }, { "or", 1, 0, 1, mk_fn_logic },
    { "origin", 0, 1, 0, mk_fn_origin }, { "patsubst", 3, 3, 0, mk_fn_patsubst },
    { "realpath", 0, 1, 0, mk_fn_path }, { "shell", 0, 1, 0, mk_fn_shell },
    { "sort", 0, 1, 0, mk_fn_sort }, { "strip", 0, 1, 0, mk_fn_strip },
    { "subst", 3, 3, 0, mk_fn_subst }, { "suffix", 0, 1, 0, mk_fn_part },
    { "value", 0, 1, 0, mk_fn_value }, { "warning", 0, 1, 0, mk_fn_message },
    { "wildcard", 0, 1, 0, mk_fn_wildcard }, { "word", 2, 2, 0, mk_fn_word },
    { "wordlist", 3, 3, 0, mk_fn_wordlist }, { "words", 0, 1, 0, mk_fn_words },
    { NULL, 0, 0, 0, NULL }
};

/* Run the function that the reference at *AT names, if it names one, and
   move *AT past it. */
static int
mk_function (struct mk_text *out, const char **at)
{
    char open = **at, close = open == '(' ? ')' : '}';
    const char *start = *at + 1;
    size_t len = strspn (start, "abcdefghijklmnopqrstuvwxyz-");
    if (!len || (!MK_SPACE (start[len]) && start[len] != close))
        return 0;
    const struct mk_fn *f = mk_functions;
    while (f->name && (strlen (f->name) != len || strncmp (f->name, start, len)))
        f++;
    if (!f->name)
        return 0;
    if (start[len] == close)
        return 0;                       /* a variable of that name */
    const char *p = mk_skip (start + len), *begin = p;
    char *args[256];
    int n = 0, depth = 0, most = f->most ? f->most : 255;
    for (;; p++) {
        if (!*p)
            mk_fatal (mk_where (), "unterminated call to function '%s': missing '%c'", f->name, close);
        if (*p == open)
            depth++;
        else if (*p == close && depth-- == 0)
            break;
        else if (*p == ',' && !depth && n + 1 < most) {
            args[n++] = mk_dup (begin, p - begin);
            begin = p + 1;
        }
    }
    args[n++] = mk_dup (begin, p - begin);
    *at = p + 1;
    if (n < f->least)
        mk_fatal (mk_where (), "insufficient number of arguments (%d) to function '%s'", n, f->name);
    if (!f->raw)
        for (int i = 0; i < n; i++) {
            char *text = mk_expand (args[i]);
            free (args[i]);
            args[i] = text;
        }
    f->run (out, args, n, f->name);
    return 1;
}

#endif
