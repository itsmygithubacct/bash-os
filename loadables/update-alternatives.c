/* SPDX-License-Identifier: MIT */
/* update-alternatives: the symbolic links that say which of several programs
   stands behind a common name. Written for bash-os from the manual page
   update-alternatives(1) and the observed behaviour of dpkg 1.22. */
#include <config.h>
#include <sys/types.h>
#include <signal.h>
#include <time.h>
#include "loadables.h"
#include "bos-gnu-help.h"
#include "run-apart.h"
#include "dpkg-db.h"

static const char *ua_root, *ua_instdir, *ua_admindir, *ua_altdir, *ua_log_path;
static int ua_chatter;                  /* -1 is quiet, 1 says more, 2 is for debugging */
static int ua_force, ua_skip_auto, ua_pipe_ignored, ua_others;
static FILE *ua_log_file;
static char **ua_argv;

/* A link that goes with the main one of its group. */
struct ua_slave {
    char *name, *link;
    int fresh;                          /* it came with this call */
    struct ua_slave *next;
};

/* A file that belongs to an alternative, for the slave NAME. */
struct ua_file {
    char *name, *path;
    struct ua_file *next;
};

struct ua_choice {
    char *path;
    int priority;
    struct ua_file *files;
    struct ua_choice *next;
};

struct ua_group {
    char *name, *link;
    int is_auto, modified, fresh;
    struct ua_slave *slaves;            /* new ones at the end; sorted in the file */
    struct ua_choice *choices;          /* the same */
};

/* A rename to do once all is prepared. Without TO, FROM is removed. */
struct ua_rename {
    const char *from, *to, *model;      /* the link gets the time of MODEL */
    struct ua_rename *next;
};

static struct ua_rename *ua_renames, **ua_last_rename = &ua_renames;

/* ---- messages: no colours here, and all that was shown comes first ---- */

static void
ua_vsay (FILE *out, const char *kind, const char *format, va_list args)
{
    fflush (stdout);
    fprintf (out, "%s: %s", dp_program, kind);
    vfprintf (out, format, args);
    putc ('\n', out);
    fflush (out);
}

/* What is being done, for those who want to hear LEVEL. */
static void __attribute__ ((format (printf, 2, 3)))
ua_info (int level, const char *format, ...)
{
    if (ua_chatter < level)
        return;
    va_list args;
    va_start (args, format);
    ua_vsay (stdout, "", format, args);
    va_end (args);
}

static void __attribute__ ((format (printf, 1, 2)))
ua_debug (const char *format, ...)
{
    if (ua_chatter < 2)
        return;
    va_list args;
    va_start (args, format);
    fflush (stdout);
    fputs ("DEBUG: ", stderr);
    vfprintf (stderr, format, args);
    putc ('\n', stderr);
    va_end (args);
}

static void __attribute__ ((format (printf, 1, 2)))
ua_warning (const char *format, ...)
{
    if (ua_chatter < 0)
        return;
    va_list args;
    va_start (args, format);
    ua_vsay (stderr, "warning: ", format, args);
    va_end (args);
}

static void __attribute__ ((format (printf, 1, 2), noreturn))
ua_error (const char *format, ...)
{
    va_list args;
    va_start (args, format);
    ua_vsay (stderr, "error: ", format, args);
    va_end (args);
    dp_end (2);
}

static void __attribute__ ((format (printf, 1, 2), noreturn))
ua_usage (const char *format, ...)
{
    va_list args;
    va_start (args, format);
    ua_vsay (stderr, "", format, args);
    va_end (args);
    fprintf (stderr, "\nUse '%s --help' for program usage information.\n", dp_program);
    dp_end (2);
}

/* ---- the log ---- */

static void __attribute__ ((format (printf, 1, 2)))
ua_log (const char *format, ...)
{
    char stamp[32];
    time_t now = time (NULL);
    struct tm *tm = localtime (&now);
    va_list args;

    if (!ua_log_file)
        return;
    if (!tm || !strftime (stamp, sizeof stamp, "%Y-%m-%d %H:%M:%S", tm))
        ua_error ("cannot get local time to log into '%s': %s", ua_log_path, strerror (errno));
    fprintf (ua_log_file, "%s %s: ", dp_program, stamp);
    va_start (args, format);
    vfprintf (ua_log_file, format, args);
    va_end (args);
    putc ('\n', ua_log_file);
}

static void
ua_log_end (void)
{
    FILE *f = ua_log_file;

    ua_log_file = NULL;
    dp_at_end = NULL;
    if (f && fclose (f))
        ua_error ("cannot append to '%s': %s", ua_log_path, strerror (errno));
}

/* Make the folder PATH and those above it. */
static int
ua_make_folder (const char *path)
{
    char *copy = dp_text ("%s", path);
    struct stat st;

    if (!stat (path, &st))
        return 0;
    for (char *p = copy + 1; *p; p++)
        if (*p == '/') {
            *p = '\0';
            if (mkdir (copy, 0755) && errno != EEXIST)
                return -1;
            *p = '/';
        }
    return mkdir (copy, 0755) && errno != EEXIST ? -1 : 0;
}

/* The folder that PATH is in. */
static char *
ua_folder_of (const char *path)
{
    const char *slash = strrchr (path, '/');
    return dp_text ("%.*s", slash ? (int) (slash - path) : 1, slash ? path : ".");
}

/* From now on what is done is logged. */
static void
ua_log_begin (void)
{
    if (ua_log_file || dp_at_end)
        return;
    dp_at_end = ua_log_end;
    ua_log_file = fopen (ua_log_path, "ae");
    if (!ua_log_file && errno == ENOENT) {
        const char *folder = ua_folder_of (ua_log_path);
        if (ua_make_folder (folder))
            ua_error ("cannot create log directory '%s': %s", folder, strerror (errno));
        ua_log_file = fopen (ua_log_path, "ae");
    }
    if (!ua_log_file) {
        if (errno != EACCES)
            ua_error ("cannot append to '%s': %s", ua_log_path, strerror (errno));
        return;
    }
    char *all = NULL;
    size_t size = 0;
    FILE *text = open_memstream (&all, &size);
    for (char **a = ua_argv + 1; *a; a++)
        fprintf (text, " %s", *a);
    fclose (text);
    ua_log ("run with%s", all);
}

/* ---- files ---- */

static const char *
ua_in_root (const char *path)
{
    return dp_text ("%s%s", ua_root, path);
}

static const char *
ua_alt (const char *name)
{
    return dp_text ("%s%s/%s", ua_root, ua_altdir, name);
}

/* The generic name LINK. */
static const char *
ua_generic (const char *link)
{
    return dp_text ("%s%s", ua_instdir, link);
}

/* Is there a file PATH, in the root folder? */
static int
ua_exists (const char *path)
{
    struct stat st;

    path = ua_in_root (path);
    if (!stat (path, &st))
        return 1;
    if (errno != ENOENT)
        ua_error ("cannot stat file '%s': %s", path, strerror (errno));
    return 0;
}

/* Is PATH a symbolic link (1), something else (-1) or nothing (0)? */
static int
ua_kind (const char *path)
{
    struct stat st;

    if (!lstat (path, &st))
        return S_ISLNK (st.st_mode) ? 1 : -1;
    if (errno != ENOENT)
        ua_error ("cannot stat file '%s': %s", path, strerror (errno));
    return 0;
}

/* Where the link PATH leads; NULL if it is not there. */
static char *
ua_target (const char *path)
{
    struct stat st;

    if (lstat (path, &st)) {
        if (errno == ENOENT)
            return NULL;
        ua_error ("cannot stat file '%s': %s", path, strerror (errno));
    }
    if (!S_ISLNK (st.st_mode))
        ua_error ("cannot stat file '%s': %s", path, strerror (EINVAL));
    char *to = xmalloc (PATH_MAX + 1);
    ssize_t n = readlink (path, to, PATH_MAX);
    if (n < 0)
        ua_error ("unable to read link '%s': %s", path, strerror (errno));
    to[n] = '\0';
    return to;
}

/* Remove PATH, if it is there. */
static void
ua_remove (const char *path)
{
    if (unlink (path) && errno != ENOENT)
        ua_error ("unable to remove '%s': %s", path, strerror (errno));
}

/* Remove the generic name PATH; a real file only with --force. */
static void
ua_remove_link (const char *path)
{
    ua_remove (dp_text ("%s.dpkg-tmp", path));
    int kind = ua_kind (path);
    if (kind > 0 || (kind && ua_force))
        ua_remove (path);
}

/* Rename FROM to TO; into it, if that is a folder, as mv does it. */
static void
ua_rename (const char *from, const char *to)
{
    if (!rename (from, to))
        return;
    if (errno == EISDIR || errno == ENOTEMPTY || errno == EEXIST) {
        const char *slash = strrchr (from, '/');
        if (!rename (from, dp_text ("%s/%s", to, slash ? slash + 1 : from)))
            return;
    }
    ua_error ("unable to install '%.250s' as '%.250s': %s", from, to, strerror (errno));
}

/* ---- groups ---- */

/* The place in the sorted list *LIST for NAME; its first member is the key. */
#define UA_PLACE(list, key, name) ({ __typeof__ (list) *p_ = &(list); \
    while (*p_ && strcmp ((*p_)->key, (name)) < 0) { p_ = &(*p_)->next; } \
    p_; })

static struct ua_choice *
ua_find (const struct ua_group *g, const char *path)
{
    for (struct ua_choice *c = g->choices; c && path; c = c->next)
        if (!strcmp (c->path, path))
            return c;
    return NULL;
}

static const char *
ua_file (const struct ua_choice *c, const char *slave)
{
    for (const struct ua_file *f = c->files; f; f = f->next)
        if (!strcmp (f->name, slave))
            return f->path;
    return NULL;
}

static void
ua_add_file (struct ua_choice *c, const char *name, const char *path)
{
    struct ua_file *f = xmalloc (sizeof *f);
    *f = (struct ua_file) { dp_text ("%s", name), dp_text ("%s", path), c->files };
    c->files = f;
}

/* Put C into G, in place of one with the same path. */
static void
ua_add_choice (struct ua_group *g, struct ua_choice *c)
{
    struct ua_choice **p = &g->choices;

    while (*p && strcmp ((*p)->path, c->path))
        p = &(*p)->next;
    c->next = *p ? (*p)->next : NULL;
    *p = c;
}

static void
ua_drop_choice (struct ua_group *g, const struct ua_choice *c)
{
    for (struct ua_choice **p = &g->choices; *p; p = &(*p)->next)
        if (*p == c) {
            *p = c->next;
            g->modified = 1;
            return;
        }
}

static struct ua_slave *
ua_find_slave (const struct ua_group *g, const char *name)
{
    for (struct ua_slave *s = g->slaves; s; s = s->next)
        if (!strcmp (s->name, name))
            return s;
    return NULL;
}

static struct ua_slave *
ua_add_slave (struct ua_group *g, const char *name, const char *link)
{
    struct ua_slave **p = &g->slaves, *s = xmalloc (sizeof *s);

    while (*p)
        p = &(*p)->next;
    *s = (struct ua_slave) { dp_text ("%s", name), dp_text ("%s", link), 0, NULL };
    return *p = s;
}

/* The one with the highest priority; of several NOW, else the first. */
static const struct ua_choice *
ua_best (const struct ua_group *g, const char *now)
{
    const struct ua_choice *best = ua_find (g, now);
    for (const struct ua_choice *c = g->choices; c; c = c->next)
        if (!best || c->priority > best->priority)
            best = c;
    return best;
}

static const char *
ua_mode (const struct ua_group *g)
{
    return g->is_auto ? "auto" : "manual";
}

static void
ua_set_mode (struct ua_group *g, int is_auto)
{
    if (g->is_auto == is_auto)
        return;
    g->is_auto = is_auto;
    g->modified = 1;
    ua_log ("status of link group %s set to %s", g->link, ua_mode (g));
}

/* ---- the file of a group ---- */

struct ua_reader {
    FILE *in;
    const char *path;
    const char *why;                    /* what is wrong; no more is read */
};

static char *
ua_line (struct ua_reader *r, const char *what)
{
    char *line = NULL;
    size_t size = 0;

    if (r->why)
        return NULL;
    errno = 0;
    ssize_t n = getline (&line, &size, r->in);
    size_t length = n > 0 ? strlen (line) : 0;      /* a NUL ends it early */
    if (length && line[length - 1] == '\n') {
        line[length - 1] = '\0';
        return line;
    }
    if (ferror (r->in))
        r->why = dp_text ("while reading %s: %s", what, strerror (errno));
    else if (n < 0)
        r->why = dp_text ("unexpected end of file while trying to read %s", what);
    else
        r->why = dp_text ("line not terminated while trying to read %s", what);
    return NULL;
}

static void
ua_parse (struct ua_reader *r, struct ua_group *g, int say)
{
    char *s, *end;

    if (!(s = ua_line (r, "status")))
        return;
    if (strcmp (s, "auto") && strcmp (s, "manual")) {
        r->why = "invalid status";
        return;
    }
    g->is_auto = *s == 'a';
    if (!(g->link = ua_line (r, "master link")))
        return;
    while ((s = ua_line (r, "slave name")) && *s) {
        if (ua_find_slave (g, s)) {
            r->why = dp_text ("duplicate slave name %s", s);
            return;
        }
        char *link = ua_line (r, "slave link");
        if (!link)
            return;
        if (!strcmp (link, g->link)) {
            r->why = dp_text ("slave link same as main link %s", g->link);
            return;
        }
        for (struct ua_slave *t = g->slaves; t; t = t->next)
            if (!strcmp (t->link, link)) {
                r->why = dp_text ("duplicate slave link %s", link);
                return;
            }
        ua_add_slave (g, s, link);
    }
    while ((s = ua_line (r, "master file")) && *s) {
        if (ua_find (g, s)) {
            r->why = dp_text ("duplicate path %s", s);
            return;
        }
        struct ua_choice *c = xmalloc (sizeof *c);
        *c = (struct ua_choice) { .path = s };
        int there = ua_exists (s);
        if (!there && say)
            ua_warning ("alternative %s (part of link group %s) doesn't exist; removing from list of alternatives",
                        s, g->name);
        if (!(s = ua_line (r, "priority")))
            return;
        errno = 0;
        long n = strtol (s, &end, 10);
        if (there && (end == s || *end)) {
            r->why = dp_text ("priority of %s: %s", c->path, s);
            return;
        }
        if (there && (errno || n < INT_MIN || n > INT_MAX)) {
            r->why = dp_text ("priority of %s is out of range: %s", c->path, s);
            return;
        }
        c->priority = (int) n;
        for (struct ua_slave *t = g->slaves; t; t = t->next) {
            if (!(s = ua_line (r, "slave file")))
                return;
            if (*s)
                ua_add_file (c, t->name, s);
        }
        if (there)
            ua_add_choice (g, c);
        else
            g->modified = 1;
    }
}

/* Load the group NAME; NULL if it is not there. With LAX, also if its file
   is damaged. */
static struct ua_group *
ua_load (const char *name, int lax, int say)
{
    struct ua_reader r = { .path = dp_text ("%s/%s", ua_admindir, name) };
    struct ua_group *g = xmalloc (sizeof *g);
    struct stat st;

    *g = (struct ua_group) { .name = dp_text ("%s", name) };
    if (!(r.in = fopen (r.path, "re"))) {
        if (errno == ENOENT)
            return NULL;
        ua_error ("unable to open file '%s': %s", r.path, strerror (errno));
    }
    if (fstat (fileno (r.in), &st))
        ua_error ("cannot stat file '%s': %s", r.path, strerror (errno));
    if (!st.st_size && S_ISREG (st.st_mode)) {
        fclose (r.in);
        return NULL;
    }
    ua_parse (&r, g, say);
    fclose (r.in);
    if (r.why && !lax)
        ua_error ("%s corrupt: %s", r.path, r.why);
    return r.why ? NULL : g;
}

static int
ua_collate (const void *a, const void *b)
{
    const char *x = *(char *const *) a, *y = *(char *const *) b;
    int d = strcoll (x, y);
    return d ? d : strcmp (x, y);
}

/* The names of all groups, sorted. */
static char **
ua_names (void)
{
    DIR *d = opendir (ua_admindir);
    char **list = xmalloc (sizeof *list);
    size_t n = 0;

    *list = NULL;
    if (!d) {
        if (errno == ENOENT)
            return list;
        ua_error ("cannot scan directory '%.255s': %s", ua_admindir, strerror (errno));
    }
    for (struct dirent *e; (e = readdir (d));) {
        size_t size = strlen (e->d_name);
        if (*e->d_name == '.' || (size > 9 && !strcmp (e->d_name + size - 9, ".dpkg-tmp")))
            continue;
        list = xrealloc (list, (n + 2) * sizeof *list);
        list[n++] = dp_text ("%s", e->d_name);
        list[n] = NULL;
    }
    closedir (d);
    qsort (list, n, sizeof *list, ua_collate);
    return list;
}

/* All groups that are not damaged, sorted, with a NULL at the end. */
static struct ua_group **
ua_load_all (void)
{
    char **names = ua_names ();
    size_t n = 0, k = 0;

    while (names[n])
        n++;
    struct ua_group **all = xmalloc ((n + 1) * sizeof *all);
    for (size_t i = 0; i < n; i++)
        if ((all[k] = ua_load (names[i], 1, 0)))
            k++;
    all[k] = NULL;
    return all;
}

/* ---- the links ---- */

/* Later: rename FROM to TO, or remove it. */
static void
ua_later (const char *from, const char *to, const char *model)
{
    struct ua_rename *r = xmalloc (sizeof *r);

    *r = (struct ua_rename) { from, to, model, NULL };
    *ua_last_rename = r;
    ua_last_rename = &r->next;
}

/* Prepare the link PATH to TARGET. */
static void
ua_prepare (const char *path, const char *target, const char *model)
{
    const char *new = dp_text ("%s.dpkg-tmp", path);

    ua_remove (new);
    if (symlink (target, new))
        ua_error ("error creating symbolic link '%.255s': %s", new, strerror (errno));
    ua_later (new, path, model);
}

/* Prepare the generic name LINK, for the alternative NAME, which is FILE. */
static void
ua_prepare_pair (const char *link, const char *name, const char *file)
{
    const char *path = ua_generic (link), *alt = ua_alt (name), *to = dp_text ("%s/%s", ua_altdir, name);
    const char *folder = ua_in_root (ua_altdir), *now;

    if (ua_make_folder (folder))
        ua_error ("cannot create alternatives directory '%s': %s", folder, strerror (errno));
    ua_prepare (alt, file, ua_in_root (file));
    int kind = ua_kind (path);
    if (kind < 0 && !ua_force) {
        ua_warning ("not replacing %s with a link", link);
        return;
    }
    if (kind <= 0 || !(now = ua_target (path)) || strcmp (now, to))
        ua_prepare (path, to, alt);
}

/* Do all that was prepared. */
static void
ua_commit (void)
{
    for (struct ua_rename *r = ua_renames; r; r = r->next) {
        struct stat st;
        if (!r->to) {
            ua_remove (r->from);
            continue;
        }
        ua_rename (r->from, r->to);
        if (lstat (r->model, &st)) {
            if (errno != ENOENT)
                ua_error ("unable to get file '%s' metadata: %s", r->model, strerror (errno));
            continue;
        }
        struct timespec times[2] = { st.st_mtim, st.st_mtim };
        if (utimensat (AT_FDCWD, r->to, times, AT_SYMLINK_NOFOLLOW) && errno != ENOENT && errno != ENOSYS)
            ua_error ("cannot set symlink '%s' timestamp: %s", r->to, strerror (errno));
    }
    ua_renames = NULL;
    ua_last_rename = &ua_renames;
}

/* Later: remove what stands for the slave S. */
static void
ua_remove_slave (const struct ua_slave *s)
{
    const char *path = ua_generic (s->link), *alt = ua_alt (s->name);
    int kind = ua_kind (path);

    if (kind < 0 && !ua_force)
        ua_warning ("not removing %s since it's not a symlink", s->link);
    else if (kind)
        ua_later (path, NULL, NULL);
    if (ua_kind (alt))
        ua_later (alt, NULL, NULL);
}

/* Prepare all links of G for its alternative PATH. */
static void
ua_install_links (const struct ua_group *g, const char *path)
{
    const struct ua_choice *c = ua_find (g, path);

    if (!c)
        ua_error ("can't install unknown choice %s", path ? path : "(null)");
    ua_prepare_pair (g->link, g->name, c->path);
    for (const struct ua_slave *s = g->slaves; s; s = s->next) {
        const char *file = ua_file (c, s->name);
        if (file && ua_exists (file)) {
            ua_prepare_pair (s->link, s->name, file);
            continue;
        }
        if (file)
            ua_warning ("skip creation of %s because associated file %s (of link group %s) doesn't exist", s->link,
                        file, g->name);
        ua_remove_slave (s);
    }
}

/* Remove G with all its links. */
static void
ua_remove_group (const struct ua_group *g)
{
    ua_log ("link group %s fully removed", g->name);
    ua_remove_link (ua_generic (g->link));
    ua_remove (dp_text ("%s.dpkg-tmp", ua_alt (g->name)));
    ua_remove (ua_alt (g->name));
    for (const struct ua_slave *s = g->slaves; s; s = s->next) {
        ua_remove_link (ua_generic (s->link));
        ua_remove (dp_text ("%s.dpkg-tmp", ua_alt (s->name)));
        ua_remove (ua_alt (s->name));
    }
    ua_remove (dp_text ("%s/%s", ua_admindir, g->name));
}

/* ---- writing ---- */

/* One line of the file OUT. */
static void
ua_put (FILE *out, const char *line)
{
    if (strchr (line, '\n'))
        ua_error ("newlines prohibited in update-alternatives files (%s)", line);
    fprintf (out, "%s\n", line);
}

/* Drop the slaves of G that no alternative uses. */
static void
ua_drop_slaves (struct ua_group *g)
{
    for (struct ua_slave **p = &g->slaves; *p;) {
        struct ua_slave *s = *p;
        struct ua_choice *c = g->choices;
        while (c && !ua_file (c, s->name))
            c = c->next;
        if (c) {
            p = &s->next;
            continue;
        }
        ua_info (1, "discarding obsolete slave link %s (%s)", s->name, s->link);
        *p = s->next;
    }
}

static void
ua_save (struct ua_group *g)
{
    const char *path = dp_text ("%s/%s", ua_admindir, g->name), *new = dp_text ("%s.dpkg-tmp", path);

    struct ua_slave *all = g->slaves;
    for (g->slaves = NULL; all;) {
        struct ua_slave *s = all, **p = UA_PLACE (g->slaves, name, s->name);
        all = s->next;
        s->next = *p;
        *p = s;
    }
    struct ua_choice *choices = g->choices;
    for (g->choices = NULL; choices;) {
        struct ua_choice *c = choices, **p = UA_PLACE (g->choices, path, c->path);
        choices = c->next;
        c->next = *p;
        *p = c;
    }
    ua_drop_slaves (g);
    if (ua_make_folder (ua_admindir))
        ua_error ("cannot create administrative directory '%s': %s", ua_admindir, strerror (errno));
    FILE *out = fopen (new, "we");
    if (!out)
        ua_error ("unable to create file '%s': %s", new, strerror (errno));
    ua_put (out, ua_mode (g));
    ua_put (out, g->link);
    for (const struct ua_slave *s = g->slaves; s; s = s->next) {
        ua_put (out, s->name);
        ua_put (out, s->link);
    }
    ua_put (out, "");
    for (const struct ua_choice *c = g->choices; c; c = c->next) {
        ua_put (out, c->path);
        fprintf (out, "%d\n", c->priority);
        for (const struct ua_slave *s = g->slaves; s; s = s->next) {
            const char *f = ua_file (c, s->name);
            ua_put (out, f ? f : "");
        }
    }
    ua_put (out, "");
    if (ferror (out))
        ua_error ("unable to write file '%s': %s", new, strerror (errno));
    if (fflush (out))
        ua_error ("unable to flush file '%s': %s", new, strerror (errno));
    if (fsync (fileno (out)) && errno != EINVAL && errno != EROFS)
        ua_error ("unable to sync file '%s': %s", new, strerror (errno));
    if (fclose (out))
        ua_error ("unable to close file '%s': %s", new, strerror (errno));
    ua_rename (new, path);
}

/* Does the pair of links for NAME lead to FILE? */
static int
ua_pair_ok (const char *link, const char *name, const char *file)
{
    const char *path = ua_generic (link), *to;

    if (ua_kind (path) <= 0 || !(to = ua_target (path)) || strcmp (to, dp_text ("%s/%s", ua_altdir, name)))
        return 0;
    path = ua_alt (name);
    return ua_kind (path) > 0 && (to = ua_target (path)) && !strcmp (to, file);
}

enum { UA_FINE, UA_NEW_SLAVES, UA_BROKEN };

/* The state of the links of G, whose main one leads to NOW. */
static int
ua_check (const struct ua_group *g, const char *now)
{
    const struct ua_choice *c = ua_find (g, now);
    int state = UA_FINE;

    if (!now)
        return UA_BROKEN;
    if (!ua_pair_ok (g->link, g->name, now))
        return UA_BROKEN;
    if (!c)
        return UA_FINE;
    for (const struct ua_slave *s = g->slaves; s; s = s->next) {
        const char *file = ua_file (c, s->name);
        int ok = file && ua_exists (file) ? ua_pair_ok (s->link, s->name, file)
            : !ua_kind (ua_generic (s->link)) && !ua_kind (ua_alt (s->name));
        if (!ok && !s->fresh)
            return UA_BROKEN;
        if (!ok)
            state = UA_NEW_SLAVES;
    }
    return state;
}

/* ---- the actions ---- */

/* What a call does with one group. */
enum ua_action { UA_NONE, UA_INSTALL, UA_SET, UA_AUTO, UA_REMOVE, UA_REMOVE_ALL, UA_CONFIG, UA_DISPLAY,
    UA_QUERY, UA_LIST, UA_GET, UA_PUT, UA_ALL };

static void
ua_display (const struct ua_group *g)
{
    printf ("%s - %s mode\n", g->name, ua_mode (g));
    const char *now = ua_target (ua_alt (g->name));
    const struct ua_choice *best = ua_best (g, now);
    if (best)
        printf ("  link best version is %s\n", best->path);
    else
        puts ("  link best version not available");
    if (now)
        printf ("  link currently points to %s\n", now);
    else
        puts ("  link currently absent");
    printf ("  link %s is %s\n", g->name, g->link);
    for (const struct ua_slave *s = g->slaves; s; s = s->next)
        printf ("  slave %s is %s\n", s->name, s->link);
    for (const struct ua_choice *c = g->choices; c; c = c->next) {
        printf ("%s - priority %d\n", c->path, c->priority);
        for (const struct ua_slave *s = g->slaves; s; s = s->next)
            if (ua_file (c, s->name))
                printf ("  slave %s: %s\n", s->name, ua_file (c, s->name));
    }
}

/* Ask which alternative of G shall be used; NOW is the present one. NULL if
   that is to stay. *IS_AUTO is changed with it. */
static const char *
ua_ask (const struct ua_group *g, const char *now, int *is_auto)
{
    int count = 0, width = 15;
    const struct ua_choice *best = ua_best (g, now);

    if (!best) {
        printf ("There is no program which provides %s.\nNothing to configure.\n", g->name);
        return NULL;
    }
    for (const struct ua_choice *c = g->choices; c; c = c->next) {
        count++;
        if ((int) strlen (c->path) + 1 > width)
            width = (int) strlen (c->path) + 1;
    }
    for (;;) {
        char line[1024], *end;
        int n = 0, own = g->is_auto && now && !strcmp (now, best->path);
        printf (count == 1 ? "There is %d choice for the alternative %s (providing %s).\n\n"
                : "There are %d choices for the alternative %s (providing %s).\n\n", count, g->name, g->link);
        printf ("  %-12.12s %-*.*s %-10.10s %s\n", "Selection", width, width, "Path", "Priority", "Status");
        puts ("------------------------------------------------------------");
        printf ("%c %-12d %-*s % -10d %s\n", own ? '*' : ' ', 0, width, best->path, best->priority, "auto mode");
        for (const struct ua_choice *c = g->choices; c; c = c->next)
            printf ("%c %-12d %-*s % -10d %s\n", !g->is_auto && now && !strcmp (now, c->path) ? '*' : ' ', ++n, width,
                    c->path, c->priority, "manual mode");
        printf ("\nPress <enter> to keep the current choice[*], or type selection number: ");
        fflush (stdout);
        if (!fgets (line, sizeof line, stdin) || !*line)
            return NULL;
        end = strchr (line, '\n');
        if (!end || end == line)
            return NULL;
        *end = '\0';
        errno = 0;
        long k = strtol (line, &end, 10);
        if (end != line && !*end && !errno && k >= 0 && k <= count) {
            *is_auto = !k;
            if (!k)
                return best->path;
            const struct ua_choice *c = g->choices;
            while (--k)
                c = c->next;
            return c->path;
        }
        const struct ua_choice *c = ua_find (g, line);
        if (c) {
            *is_auto = 0;
            return c->path;
        }
    }
}

/* Take the slaves of the new alternative C over into G; NEW is what the
   command line says. */
static void
ua_merge (struct ua_group *g, const struct ua_group *new, struct ua_choice *c, const char *now)
{
    ua_add_choice (g, c);
    g->modified = 1;
    const struct ua_choice *present = ua_find (g, now);

    if (strcmp (g->link, new->link)) {
        const char *old = ua_generic (g->link), *to = ua_generic (new->link);
        if (ua_kind (old) > 0) {
            ua_info (0, "renaming %s link from %s to %s", g->name, old, to);
            ua_rename (old, to);
        }
        g->link = new->link;
    }
    for (const struct ua_slave *n = new->slaves; n; n = n->next) {
        struct ua_slave *s = ua_find_slave (g, n->name);
        if (!s) {
            ua_add_slave (g, n->name, n->link)->fresh = 1;
            continue;
        }
        if (!strcmp (s->link, n->link))
            continue;
        const char *old = ua_generic (s->link), *to = ua_generic (n->link);
        const char *file = ua_target (ua_alt (s->name));
        if (file && present)
            file = ua_file (present, s->name);
        if (ua_kind (old) > 0) {
            if (file && ua_exists (file)) {
                ua_info (0, "renaming %s slave link from %s to %s", s->name, old, to);
                ua_rename (old, to);
            } else if (strcmp (s->link, new->link))     /* that is the main one now */
                ua_later (old, NULL, NULL);
            s->fresh = 1;
        }
        s->link = n->link;
    }
}

/* Do ACTION with the group G, for the alternative PATH. NEW is a group with
   what --install brings; it takes the place of a missing G. UA_PUT is a line
   of --set-selections: PATH, or automatic mode without it. */
static void
ua_change (struct ua_group *g, enum ua_action action, const char *path, const struct ua_group *new)
{
    const char *target = NULL, *now;
    int first = 0;

    if (!g) {
        g = xmalloc (sizeof *g);
        *g = (struct ua_group) { .name = new->name, .link = new->link, .is_auto = 1 };
        first = 1;
    }
    ua_log_begin ();
    if (action == UA_PUT)               /* a selection is made before the look at the link */
        ua_set_mode (g, !path);
    now = ua_target (ua_alt (g->name));
    if (!now) {
        ua_info (1, "setting up automatic selection of %s", g->name);
        ua_set_mode (g, 1);
    } else if (!ua_find (g, now)) {
        if (!ua_exists (now)) {
            ua_warning ("%s is dangling; it will be updated with best choice", ua_alt (g->name));
            ua_set_mode (g, 1);
        } else if (g->is_auto) {
            ua_warning ("%s has been changed (manually or by a script); switching to manual updates only",
                        ua_alt (g->name));
            if (!first)
                ua_set_mode (g, 0);
        }
    }

    switch (action) {
    case UA_INSTALL:
        ua_merge (g, new, new->choices, now);
        if (g->is_auto)
            target = ua_best (g, now)->path;
        else {
            ua_info (1, "automatic updates of %s/%s are disabled; leaving it alone", ua_altdir, g->name);
            ua_info (1, "to return to automatic updates use '%s --auto %s'", dp_program, g->name);
        }
        break;
    case UA_REMOVE_ALL:
        while (g->choices)
            ua_drop_choice (g, g->choices);
        break;
    case UA_REMOVE: {
        const struct ua_choice *c = ua_find (g, path);
        int present = now && !strcmp (now, path);
        if (!c)
            ua_info (1, "alternative %s for %s not registered; not removing", path, g->name);
        if (present && !g->is_auto) {
            ua_info (0, "removing manually selected alternative - switching %s to auto mode", g->name);
            ua_set_mode (g, 1);
        }
        if (c)
            ua_drop_choice (g, c);
        if (present && g->choices)
            target = ua_best (g, now)->path;
        break;
    }
    case UA_SET:
        if (!ua_find (g, path))
            ua_error ("alternative %s for %s not registered; not setting", path, g->name);
        ua_set_mode (g, 0);
        target = path;
        break;
    case UA_AUTO:
        ua_set_mode (g, 1);
        if (g->choices)
            target = ua_best (g, now)->path;
        else
            ua_info (0, "there is no program which provides %s", g->name);
        break;
    case UA_PUT:
        target = path ? path : g->choices ? ua_best (g, now)->path : NULL;
        break;
    case UA_CONFIG:
        if (!(ua_skip_auto && g->is_auto && g->choices)) {
            int is_auto = g->is_auto;
            if ((target = ua_ask (g, now, &is_auto)))
                ua_set_mode (g, is_auto);
        } else
            ua_display (g);
        break;
    default:
        break;
    }

    if (!g->choices) {
        ua_remove_group (g);
        return;
    }
    int state = target && now && !strcmp (now, target) ? ua_check (g, now) : UA_FINE;
    if (first && now && ua_others && strcmp (now, target)) {
        /* an old link in the place of a new group counts as a broken one */
        state = UA_BROKEN;
        now = target;
    } else if (!target)
        state = ua_check (g, now);
    if (target && (!now || strcmp (now, target))) {
        ua_info (0, "using %s to provide %s (%s) in %s mode", target, g->link, g->name, ua_mode (g));
        ua_debug ("prepare_install(%s)", target);
        ua_log ("link group %s updated to point to %s", g->name, target);
        ua_install_links (g, target);
    } else
        switch (state) {
        case UA_BROKEN:
            ua_warning ("forcing reinstallation of alternative %s because link group %s is broken",
                        now ? now : "(null)", g->name);
            ua_log ("auto-repair link group %s", g->name);
            if (now && !ua_find (g, now)) {
                target = ua_best (g, now)->path;
                ua_warning ("current alternative %s is unknown, switching to %s for link group %s", now, target,
                            g->name);
                ua_set_mode (g, 1);
                now = target;
            }
            if (now)
                ua_install_links (g, now);
            break;
        case UA_NEW_SLAVES:
            ua_info (0, "updating alternative %s because link group %s has changed slave links", now, g->name);
            ua_log ("link group %s updated with changed slaves", g->name);
            ua_install_links (g, now);
            break;
        }
    if (g->modified) {
        ua_debug ("%s is modified and will be saved", g->name);
        ua_save (g);
    }
    ua_commit ();
}

/* ---- the other actions ---- */

static void
ua_query (const struct ua_group *g)
{
    const char *now = ua_target (ua_alt (g->name));
    const struct ua_choice *best = ua_best (g, now);

    printf ("Name: %s\nLink: %s\n", g->name, g->link);
    if (g->slaves)
        puts ("Slaves:");
    for (const struct ua_slave *s = g->slaves; s; s = s->next)
        printf (" %s %s\n", s->name, s->link);
    printf ("Status: %s\n", ua_mode (g));
    if (best)
        printf ("Best: %s\n", best->path);
    printf ("Value: %s\n", now ? now : "none");
    for (const struct ua_choice *c = g->choices; c; c = c->next) {
        printf ("\nAlternative: %s\nPriority: %d\n", c->path, c->priority);
        if (g->slaves)
            puts ("Slaves:");
        for (const struct ua_slave *s = g->slaves; s; s = s->next)
            if (ua_file (c, s->name))
                printf (" %s %s\n", s->name, ua_file (c, s->name));
    }
}

static void
ua_get_selections (void)
{
    for (struct ua_group **g = ua_load_all (); *g; g++) {
        const char *now = ua_target (ua_alt ((*g)->name));
        printf ("%-30s %-8s %s\n", (*g)->name, ua_mode (*g), now ? now : "");
    }
}

/* Bring NAME, one of the groups in ALL, into the state STATUS, for "manual" with CHOICE. */
static void
ua_set_selection (struct ua_group **all, const char *name, const char *status, const char *choice)
{
    ua_debug ("set_selection(%s, %s, %s)", name, status, choice);
    while (*all && strcmp ((*all)->name, name))
        all++;
    struct ua_group *g = *all;
    if (!g)
        ua_info (0, "skip unknown alternative %s", name);
    else if (!strcmp (status, "auto")) {
        ua_info (0, "selecting alternative %s as auto", name);
        if (g->choices)
            ua_change (g, UA_PUT, NULL, NULL);
        else {                          /* the file of the group stays as it is */
            ua_set_mode (g, 1);
            ua_info (0, "there is no program which provides %s", name);
        }
    } else if (!ua_find (g, choice))
        ua_info (0, "alternative %s unchanged because choice %s is not available", name, choice);
    else {
        ua_info (0, "selecting alternative %s as choice %s", name, choice);
        ua_change (g, UA_PUT, choice, NULL);
    }
}

/* Cut the next word off S. */
static char *
ua_word (char **s)
{
    char *word = *s, *end = word + strcspn (word, " \t\n");

    if (!*end)
        return NULL;
    *end++ = '\0';
    *s = end + strspn (end, " \t");
    return word;
}

static void
ua_set_selections (void)
{
    char line[1024];
    struct ua_group **all = ua_load_all ();

    while (fgets (line, sizeof line, stdin)) {
        char *rest = line, *name, *status = NULL;
        size_t n = strlen (line);
        if (!n || line[n - 1] != '\n')
            ua_error ("line too long or not terminated while trying to read %s", "<standard input>");
        line[n - 1] = '\0';
        if (!(name = ua_word (&rest)) || !(status = ua_word (&rest)) || !*rest) {
            ua_info (0, "skip invalid selection line: %s", line);
            continue;
        }
        ua_set_selection (all, name, status, rest);
    }
    if (ferror (stdin))
        ua_error ("read error in %.250s: %s", "<standard input>", strerror (errno));
}

/* ---- the command line ---- */

struct ua_command {
    const char *name;
    enum ua_action action;
};

static const struct ua_command ua_commands[] = {
    { "display", UA_DISPLAY }, { "query", UA_QUERY }, { "list", UA_LIST }, { "get-selections", UA_GET },
    { "config", UA_CONFIG }, { "set", UA_SET }, { "set-selections", UA_PUT }, { "install", UA_INSTALL },
    { "remove", UA_REMOVE }, { "all", UA_ALL }, { "remove-all", UA_REMOVE_ALL }, { "auto", UA_AUTO },
    { NULL, UA_NONE }
};

static void
ua_check_name (const char *name)
{
    if (strpbrk (name, "/ \t"))
        ua_error ("alternative name (%s) must not contain '/' and spaces", name);
}

static void
ua_check_link (const char *link)
{
    if (*link != '/')
        ua_error ("alternative link is not absolute as it should be: %s", link);
}

static void
ua_check_path (const char *path)
{
    if (!path || *path != '/')
        ua_error ("alternative path is not absolute as it should be: %s", path ? path : "(null)");
}

/* May NEW have the generic name LINK for its alternative NAME, beside the
   COUNT groups in ALL? */
static void
ua_check_owner (struct ua_group **all, size_t count, const struct ua_group *new, const char *name,
                const char *link)
{
    for (size_t i = 0; i < count; i++) {
        int self = !strcmp (all[i]->name, new->name);
        if (!strcmp (all[i]->link, link) && !self)
            ua_error ("alternative link %s is already managed by %s", link, all[i]->name);
        for (const struct ua_slave *t = all[i]->slaves; t; t = t->next)
            if (!strcmp (t->link, link) && !self)
                ua_error ("alternative link %s is already managed by %s", link, all[i]->name);
            else if (!strcmp (t->link, link) && strcmp (t->name, name) && strcmp (name, new->name))
                ua_error ("alternative link %s is already managed by %s (slave of %s)", link, t->name, all[i]->name);
    }
}

/* See whether what --install brings, NEW, can stand beside the other groups. */
static void
ua_check_install (const struct ua_group *new)
{
    ua_check_name (new->name);
    ua_check_link (new->link);
    ua_check_path (new->choices->path);

    struct ua_group **all = ua_load_all ();
    size_t groups = 0;
    while (all[groups])
        groups++;
    ua_others = groups > 0;
    for (size_t i = 0; i < groups; i++)
        if (ua_find_slave (all[i], new->name))
            ua_error ("alternative %s can't be master: it is a slave of %s", new->name, all[i]->name);
    ua_check_owner (all, groups, new, new->name, new->link);
    if (!ua_exists (new->choices->path))
        ua_error ("alternative path %s doesn't exist", ua_in_root (new->choices->path));
    for (const struct ua_slave *s = new->slaves; s; s = s->next) {
        ua_check_name (s->name);
        ua_check_link (s->link);
        ua_check_path (ua_file (new->choices, s->name));
        for (size_t i = 0; i < groups; i++) {
            const struct ua_group *g = all[i];
            if (!strcmp (g->name, s->name))
                ua_error ("alternative %s can't be slave of %s: it is a master alternative", s->name, new->name);
            if (strcmp (g->name, new->name) && ua_find_slave (g, s->name))
                ua_error ("alternative %s can't be slave of %s: it is a slave of %s", s->name, new->name, g->name);
        }
        ua_check_owner (all, groups, new, s->name, s->link);
    }
}

static int
ua_run (int argc, char **argv)
{
    const struct ua_command *command = NULL;
    const char *name = NULL, *path = NULL;
    struct ua_group new = { .is_auto = 1, .fresh = 1 };
    struct ua_choice choice = { .path = NULL };

    for (int i = 1; i < argc; i++) {
        const char *word = argv[i] + 2;
        if (strncmp (argv[i], "--", 2))
            ua_error ("unknown argument '%s'", argv[i]);
        if (!strcmp (word, "help")) {
            if (!bos_gnu_help (dp_program))
                builtin_help ();
            return 0;
        }
        if (!strcmp (word, "version")) {
            printf ("%s version %s.\n", dp_program, "1.22.22");
            return 0;
        }
        const struct ua_command *c = ua_commands;
        while (c->name && strcmp (c->name, word))
            c++;
        if (c->name) {
            if (command)
                ua_usage ("two commands specified: --%s and --%s", command->name, c->name);
            command = c;
            switch (c->action) {
            case UA_INSTALL: {
                char *end;
                if (argc - i <= 4)
                    ua_usage ("--install needs <link> <name> <path> <priority>");
                new.link = argv[++i];
                new.name = argv[++i];
                choice.path = argv[++i];
                const char *priority = argv[++i];
                if (!strcmp (new.link, choice.path))
                    ua_usage ("<link> '%s' is the same as <path>", new.link);
                errno = 0;
                long n = strtol (priority, &end, 10);
                if (end == priority || *end)
                    ua_usage ("priority '%s' must be an integer", priority);
                if (errno || n < INT_MIN || n > INT_MAX)
                    ua_usage ("priority '%s' is out of range", priority);
                choice.priority = (int) n;
                new.choices = &choice;
                break;
            }
            case UA_REMOVE:
            case UA_SET:
                if (argc - i <= 2)
                    ua_usage ("--%s needs <name> <path>", c->name);
                name = argv[++i];
                path = argv[++i];
                ua_check_name (name);
                ua_check_path (path);
                break;
            case UA_DISPLAY:
            case UA_QUERY:
            case UA_AUTO:
            case UA_CONFIG:
            case UA_LIST:
            case UA_REMOVE_ALL:
                if (argc - i <= 1)
                    ua_usage ("--%s needs <name>", c->name);
                name = argv[++i];
                ua_check_name (name);
                break;
            default:
                break;
            }
        } else if (!strcmp (word, "slave")) {
            if (!command || command->action != UA_INSTALL)
                ua_usage ("--%s only allowed with --%s", "slave", "install");
            if (argc - i <= 3)
                ua_usage ("--slave needs <link> <name> <path>");
            const char *link = argv[++i], *slave = argv[++i], *file = argv[++i];
            if (!strcmp (link, file))
                ua_usage ("<link> '%s' is the same as <path>", link);
            if (!strcmp (slave, new.name))
                ua_usage ("<name> '%s' is both primary and slave", slave);
            if (!strcmp (link, new.link))
                ua_usage ("<link> '%s' is both primary and slave", link);
            if (ua_find_slave (&new, slave))
                ua_usage ("duplicate slave <name> '%s'", slave);
            for (const struct ua_slave *s = new.slaves; s; s = s->next)
                if (!strcmp (s->link, link))
                    ua_usage ("duplicate slave <link> '%s'", link);
            ua_add_slave (&new, slave, link);
            ua_add_file (&choice, slave, file);
        } else if (!strcmp (word, "altdir") || !strcmp (word, "admindir") || !strcmp (word, "instdir")
                   || !strcmp (word, "root") || !strcmp (word, "log")) {
            if (argc - i <= 1)
                ua_usage (*word == 'l' ? "--%s needs a <file> argument" : "--%s needs a <directory> argument", word);
            const char *value = argv[++i];
            if (*word == 'l')
                ua_log_path = value;
            else if (*word == 'i')
                ua_instdir = value;
            else if (*word == 'r') {    /* this one sets all the others, too */
                ua_root = value;
                ua_altdir = "/etc/alternatives";
                ua_instdir = ua_admindir = ua_log_path = NULL;
            }
            else if (word[1] == 'l')
                ua_altdir = value;
            else
                ua_admindir = value;
        } else if (!strcmp (word, "force"))
            ua_force = 1;
        else if (!strcmp (word, "skip-auto"))
            ua_skip_auto = 1;
        else if (!strcmp (word, "quiet"))
            ua_chatter = -1;
        else if (!strcmp (word, "verbose"))
            ua_chatter = 1;
        else if (!strcmp (word, "debug"))
            ua_chatter = 2;
        else
            ua_usage ("unknown option '%s'", argv[i]);
    }
    if (!command)
        ua_usage ("need --display, --query, --list, --get-selections, --config, --set, --set-selections, --install, "
                  "--remove, --all, --remove-all or --auto");

    if (!ua_instdir)
        ua_instdir = ua_root;
    if (!ua_admindir)
        ua_admindir = dp_text ("%s%s", ua_root, "/var/lib/dpkg/alternatives");
    ua_log_path = ua_in_root (ua_log_path ? ua_log_path : "/var/log/alternatives.log");
    ua_debug ("root=%s admdir=%s altdir=%s", ua_root, ua_admindir, ua_altdir);

    struct ua_group *g = NULL;
    int shows = command->action == UA_DISPLAY || command->action == UA_QUERY || command->action == UA_LIST;
    switch (command->action) {
    case UA_GET:
        ua_get_selections ();
        return 0;
    case UA_PUT:
        ua_log_begin ();
        ua_set_selections ();
        return 0;
    case UA_ALL:
        ua_log_begin ();
        for (struct ua_group **all = ua_load_all (); *all; all++)
            ua_change (*all, UA_CONFIG, NULL, NULL);
        return 0;
    case UA_INSTALL:
        ua_check_install (&new);
        g = ua_load (new.name, 0, 1);
        break;
    default:
        g = ua_load (name, 0, 1);
        if (!g && command->action == UA_REMOVE) {
            ua_info (1, "no alternatives for %s", name);
            return 0;
        }
        if (!g)
            ua_error ("no alternatives for %s", name);
        break;
    }
    if (!shows)
        ua_change (g, command->action, path, &new);
    else if (command->action == UA_DISPLAY)
        ua_display (g);
    else if (command->action == UA_QUERY)
        ua_query (g);
    else
        for (const struct ua_choice *c = g->choices; c; c = c->next)
            puts (c->path);
    return 0;
}

static void
ua_main (int argc, char **argv)
{
    const char *root, *admin;

    dp_begin ("update-alternatives", ua_pipe_ignored);
    umask (022);
    ua_argv = argv;
    ua_chatter = ua_force = ua_skip_auto = 0;
    ua_log_file = NULL;
    ua_log_path = ua_instdir = ua_admindir = NULL;
    root = bos_exported ("DPKG_ROOT");
    ua_root = root ? root : "";
    ua_altdir = "/etc/alternatives";
    if ((admin = bos_exported ("DPKG_ADMINDIR")))
        ua_admindir = dp_text ("%s/%s", admin, "alternatives");
    int status = ua_run (argc, argv);
    fflush (stdout);
    dp_end (status);
}

int
update_alternatives_builtin (WORD_LIST *list)
{
    struct sigaction now;

    ua_pipe_ignored = !sigaction (SIGPIPE, NULL, &now) && now.sa_handler == SIG_IGN;
    return bos_run_apart (list, ua_main);
}

char *update_alternatives_doc[] = {
    "Say which of several programs stands behind a common name.",
    "",
    "A generic name such as /usr/bin/editor is a link to /etc/alternatives/editor,",
    "and that is a link to one of the programs in the group \"editor\". Links that",
    "go with it, such as the one for the manual page, are its slaves. A group in",
    "automatic mode leads to the program with the highest priority.",
    "",
    "Actions, one of them:",
    "  --install LINK NAME PATH PRIORITY [--slave LINK NAME PATH]...",
    "                       add PATH to the group NAME, or make the group",
    "  --remove NAME PATH   take PATH out of the group",
    "  --remove-all NAME    remove the group with its links",
    "  --set NAME PATH      use PATH from now on, in manual mode",
    "  --auto NAME          put the group into automatic mode",
    "  --config NAME        show what there is, and ask",
    "  --all                do that for all groups",
    "  --display NAME       show the group",
    "  --query NAME         show it for programs to read",
    "  --list NAME          show the paths of the group",
    "  --get-selections     show all groups, their mode and what they lead to",
    "  --set-selections     read such a list and do what it says",
    "  --help               show this help",
    "  --version            show the version",
    "",
    "Options:",
    "  --altdir FOLDER      the folder of the links; /etc/alternatives is usual",
    "  --admindir FOLDER    the folder of the groups; /var/lib/dpkg/alternatives",
    "                       is usual",
    "  --instdir FOLDER     the folder below which the generic names are",
    "  --root FOLDER        the folder that has the system in it",
    "  --log FILE           the log; /var/log/alternatives.log is usual",
    "  --force              also replace or remove real files with the names of links",
    "  --skip-auto          do not ask about groups in automatic mode",
    "  --quiet              show errors only",
    "  --verbose            show more of what is done",
    "  --debug              show still more",
    "",
    "Exit Status:",
    "0, or 2 for errors.",
    (char *) NULL
};

struct builtin update_alternatives_struct = {
    "update-alternatives", update_alternatives_builtin, BUILTIN_ENABLED, update_alternatives_doc,
    "update-alternatives [OPTION]... ACTION", 0
};
