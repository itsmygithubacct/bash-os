/* SPDX-License-Identifier: MIT */
/* Debconf databases, frontends and configuration protocol. All the commands run
   apart, so a session owns its database, buffers and child processes. */
#include <config.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <errno.h>
extern char **environ;
#include <stdio.h>
#include <ctype.h>
#include <fcntl.h>
#include <limits.h>
#include <regex.h>
#include <stdarg.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <termios.h>
#include <readline/readline.h>
#include <sys/wait.h>
#include "loadables.h"
#include "run-apart.h"

#define LIMIT (1024 * 1024)
#define eq(a,b) (!strcmp ((a), (b)))
static char *prog, *owner = "unknown", *frontend, *priority;
static int verbose, check, unseen, escape, listowners, listdbs, force, noreload, apt;
static char *dbopt, *pattern, *owner_pattern;
static regex_t debug_pattern;
static int debug_enabled;

static int
trace_enabled (const char *area)
{
    return debug_enabled && !regexec (&debug_pattern, area, 0, NULL, 0);
}

static void
finish (int rc)
{
    if (fflush (stdout) && !rc) rc = 1;
    fflush (stderr);
    _exit (rc);
}

static void *
allocmem (size_t n)
{
    static size_t total;
    if (n > 128 * LIMIT - total) {
        fprintf (stderr, "debconf: input too large\n");
        finish (1);
    }
    total += n;
    void *p = calloc (1, n);
    if (!p) finish (1);
    return p;
}

static char *
fmt (const char *format, ...)
{
    va_list ap;
    va_start (ap, format);
    int n = vsnprintf (NULL, 0, format, ap);
    va_end (ap);
    if (n < 0 || n > 4 * LIMIT) finish (1);
    char *s = allocmem (n + 1);
    va_start (ap, format);
    vsnprintf (s, n + 1, format, ap);
    va_end (ap);
    return s;
}

/* Save the original words before option parsing splits --option=value.
   Only run the installed Debian program, never another bash-os link. */
static char **original;

static void
debian_fallback (void)
{
    char *path = fmt ("/usr/%s/%s", !strncmp (prog, "dpkg-", 5) ? "sbin" : "bin", prog);
    struct stat file, self;
    if (stat (path, &file) || stat ("/proc/self/exe", &self) ||
        (self.st_dev == file.st_dev && self.st_ino == file.st_ino) || access (path, X_OK)) return;
    bos_pipe_as_given ();
    execve (path, original, environ);
    signal (SIGPIPE, SIG_IGN);
}

static char *
lineof (FILE *f)
{
    static char buf[LIMIT + 2];
    if (!fgets (buf, sizeof buf, f)) {
        if (ferror (f)) finish (1);
        return NULL;
    }
    size_t n = strlen (buf);
    if (n > LIMIT) finish (1);
    if (n && buf[n-1] == '\n') buf[n-1] = 0;
    return fmt ("%s", buf);
}

static char *
skip (char *s)
{
    return s + strspn (s, " \t\r");
}

static char *
word (char **s)
{
    char *a = skip (*s);
    *s = a + strcspn (a, " \t\r");
    if (**s) *(*s)++ = 0;
    return a;
}

static char *
convert (char *s, int encode, int file)
{
    char *buf = allocmem (2 * strlen (s) + 1), *p = buf;
    for (; *s; s++) {
        if (encode && (*s == '\n' || (*s == '\\' && !file))) {
            *p++ = '\\';
            *p++ = *s == '\n' ? 'n' : '\\';
        } else if (!encode && *s == '\\' && s[1] && (!file || s[1] == 'n')) {
            s++;
            *p++ = *s == 'n' ? '\n' : *s;
        } else *p++ = *s;
    }
    return buf;
}

/* Fields and records are ordered by key. Keep unfamiliar fields (including
   translations) when updating an existing file. */
typedef struct item {
    char *key, *val;
    struct item *next, *fields;
} Item;
typedef struct database {
    Item *conf, *rows;
    int dirty, loaded, locked, count, private_file;
    struct database *parts[64];
    struct database *next;
} Db;
static Db *drivers, *questions, *templates;
static Item *settings, *extra;

static Item *
lookup (Item **head, char *key, int create)
{
    while (*head && strcmp ((*head)->key, key) < 0) head = &(*head)->next;
    if (*head && eq ((*head)->key, key)) return *head;
    if (!create) return NULL;
    Item *i = allocmem (sizeof *i);
    i->key = key;
    i->next = *head;
    return *head = i;
}

static char *
field (Item *r, char *key)
{
    for (Item *i = r ? r->fields : NULL; i; i = i->next)
        if (!strcasecmp (i->key, key)) return i->val;
    return NULL;
}

static char *
get (Item *r, char *key)
{
    char *s = field (r, key);
    return s ? s : "";
}

static void
put (Item *r, char *key, char *value)
{
    for (Item *i = r->fields; i; i = i->next)
        if (!strcasecmp (i->key, key)) { i->val = value; return; }
    lookup (&r->fields, key, 1)->val = value;
}

static int
contains (char *s, char *key)
{
    size_t n = strlen (key);
    while (*s) {
        s += strspn (s, ", ");
        size_t m = strcspn (s, ", ");
        if (m == n && !strncmp (s, key, n)) return 1;
        s += m;
    }
    return 0;
}

static void
change_member (Item *r, char *k, char *name, int add)
{
    char *s = get (r, k);
    if (contains (s, name) == add) return;
    char *out = allocmem (strlen (s) + strlen (name) + 4);
    char *rest = fmt ("%s", s), *v;
    while ((v = strsep (&rest, ","))) {
        v = skip (v);
        if (!*v || eq (v, name)) continue;
        if (add && strcmp (name, v) < 0) {
            strcat (out, name); strcat (out, ", "); add = 0;
        }
        strcat (out, v); strcat (out, ", ");
    }
    if (add) strcat (out, name);
    else if (*out) out[strlen (out)-2] = 0;
    put (r, k, *out ? out : NULL);
}

static Db *
driver (char *name)
{
    for (Db *d = drivers; d; d = d->next)
        if (eq (name, get (d->conf, "Name"))) return d;
    return NULL;
}

static Db *
add_driver (Item *r)
{
    Db *d = allocmem (sizeof *d);
    d->next = drivers;
    d->conf = r;
    return drivers = d;
}

static void
config_field (Item *r, char *s)
{
    char *v = strchr (s, ':');
    if (v) { *v++ = 0; put (r, s, skip (v)); }
}

/* A stack refers to earlier drivers, in the order in its Stack field. */
static void
resolve_stack (Db *d)
{
    if (!eq (get (d->conf, "Driver"), "Stack")) return;
    char *s = fmt ("%s", get (d->conf, "Stack")), *v;
    while ((v = strsep (&s, ", "))) if (*v) {
        Db *part = driver (v);
        if (!part || part == d || d->count == 64) {
            fprintf (stderr, "debconf: DbDriver \"%s\": could not find a db named \"%s\" to use in the stack (it should be defined before the stack in the config file)\n",
                     get (d->conf, "Name"), v);
            finish (1);
        }
        d->parts[d->count++] = part;
    }
}

static Db *
env_driver (char *kind)
{
    char *spec = getenv (fmt ("DEBCONF_DB_%s", kind));
    if (!spec || !*spec) return NULL;
    char *name = fmt ("_ENV_%s", kind), *s = fmt ("%s", spec);
    char *type = strsep (&s, "{");
    if (!s && driver (type)) return driver (type);
    Item *conf = allocmem (sizeof *conf);
    put (conf, "Name", name);
    put (conf, "Driver", type);
    if (s) {
        s[strcspn (s, "}")] = 0;
        char *v;
        while ((v = strsep (&s, " \t"))) if (*v) {
            if (strchr (v, ':')) config_field (conf, v);
            else put (conf, "Filename", v);
        }
    }
    Db *d = add_driver (conf);
    resolve_stack (d);
    return d;
}

static void
environment_stack (void)
{
    Db *base = env_driver ("REPLACE");
    if (base) questions = base;
    Db *first = env_driver ("OVERRIDE"), *last = env_driver ("FALLBACK");
    if (!first && !last) return;
    Item *conf = allocmem (sizeof *conf);
    put (conf, "Name", "_ENV_stack");
    put (conf, "Driver", "Stack");
    Db *d = add_driver (conf);
    if (first) d->parts[d->count++] = first;
    d->parts[d->count++] = questions;
    if (last) d->parts[d->count++] = last;
    questions = d;
}

static void
configure (void)
{
    char *rc = getenv ("DEBCONF_SYSTEMRC"), *home = getenv ("HOME");
    FILE *f = home ? fopen (fmt ("%s/.debconfrc", home), "r") : NULL;
    if (!f) f = fopen (rc ? rc : "/etc/debconf.conf", "r");
    if (!f) { debian_fallback (); fprintf (stderr, "debconf: Can't find a debconf configuration file.\n"); finish (1); }
    Item *r = NULL;
    char *s;
    while ((s = lineof (f))) {
        s = skip (s);
        if (*s == '#') continue;
        if (!*s) { if (r && r != settings) resolve_stack (drivers); r = NULL; continue; }
        if (!r) {
            r = allocmem (sizeof *r);
            if (!settings) settings = r;
            else add_driver (r);
        }
        config_field (r, s);
    }
    fclose (f);
    if (r && r != settings) resolve_stack (drivers);
    if (extra) resolve_stack (add_driver (extra));
    questions = driver (get (settings, "Config"));
    templates = driver (get (settings, "Templates"));
    if (!questions || !templates) { debian_fallback (); finish (1); }
    environment_stack ();
    for (Db *d = drivers; d; d = d->next)
        if (!contains ("File Stack Cache Pipe", get (d->conf, "Driver"))) debian_fallback ();
}

static void
db_error (Db *d, char *what)
{
    fprintf (stderr, "debconf: DbDriver \"%s\": %s %s: %s\n", get (d->conf, "Name"),
             what, get (d->conf, "Filename"), strerror (errno));
    finish (1);
}

static FILE *
pipe_stream (Db *d, int output)
{
    char *s = get (d->conf, output ? "OutFd" : "InFd");
    if (!strcasecmp (s, "none")) return NULL;
    char *end;
    long n = strtol (s, &end, 10);
    if (*end || n < 0 || n > INT_MAX) finish (1);
    int fd = fcntl (*s ? (int)n : output, F_DUPFD_CLOEXEC, 3);
    FILE *f = fd < 0 ? NULL : fdopen (fd, output ? "w" : "r");
    if (!f) db_error (d, "cannot open pipe");
    return f;
}

static void
read_rows (Db *d, FILE *f, int writeable)
{
    Item *r = NULL, **tail = &d->rows;
    char *s;
    while ((s = lineof (f))) {
        if (!*s || *s == '#') continue;
        if (*s == ' ' && r) {
            char *v = strstr (s, " = ");
            if (v) { *v = 0; put (r, fmt ("@%s", s+1), convert (v+3, 0, 1)); }
            continue;
        }
        char *v = strchr (s, ':');
        if (!v) { if (writeable) finish (1); continue; }
        *v++ = 0;
        if (*v == ' ') v++;
        if (eq (s, "Name")) {
            if (r && strcmp (r->key, v) >= 0) tail = &d->rows;
            r = lookup (tail, v, 1);
            tail = &r->next;
        } else if (r && !eq (s, "Variables")) put (r, s, convert (v, 0, 1));
    }
}

static void
load (Db *d, int writeable)
{
    if (!d || d->loaded) return;
    d->loaded = 1;
    char *kind = get (d->conf, "Driver");
    if (eq (kind, "Stack")) {
        for (int i = 0; i < d->count; i++) load (d->parts[i], writeable);
        if (trace_enabled ("db")) fprintf (stderr, "debconf (db): making DbDriver of type Stack\n");
        return;
    }
    if (eq (kind, "Pipe")) {
        FILE *input = pipe_stream (d, 0);
        if (input) {
            read_rows (d, input, 0);
            fclose (input);
        }
        d->locked = writeable;
        return;
    }
    if (eq (kind, "Cache")) { d->locked = 1; return; }
    if (!eq (kind, "File")) { fprintf (stderr, "debconf: unsupported database driver %s\n", kind); finish (1); }
    char *path = get (d->conf, "Filename");
    if (trace_enabled ("db")) {
        char *name = get (d->conf, "Name");
        fprintf (stderr, "debconf (db): making DbDriver of type %s\n"
                 "debconf (db %s): started; filename is %s\n"
                 "debconf (db %s): loading database\n", kind, name, path, name);
    }
    int mode = strtol (get (d->conf, "Mode"), NULL, 8) & 0777;
    if (eq (get (d->conf, "Readonly"), "true")) writeable = 0;
    d->private_file = contains (get (d->conf, "Accept-Type"), "password");
    if (d->private_file) mode = 0600;
    int fd = open (path, O_CLOEXEC | (writeable ? O_RDWR | O_CREAT : O_RDONLY), mode ? mode : 0600);
    if (fd < 0) {
        if (eq (get (d->conf, "Required"), "false") || (!writeable && errno == ENOENT)) return;
        db_error (d, "could not open");
    }
    if (writeable) {
        /* Perl's flock uses the BSD lock namespace. Lock the actual data
           inode, then check that a concurrent rename did not replace it. */
        if (flock (fd, LOCK_EX | LOCK_NB)) {
            fprintf (stderr, "debconf: DbDriver \"%s\": %s is locked by another process: %s\n",
                     get (d->conf, "Name"), path, strerror (errno));
            finish (1);
        }
        struct stat a, b;
        if (fstat (fd, &a) || stat (path, &b) || a.st_dev != b.st_dev || a.st_ino != b.st_ino)
            db_error (d, "database changed while opening");
        if (d->private_file && (a.st_mode & 0777) != 0600 && fchmod (fd, 0600))
            db_error (d, "cannot protect");
        d->locked = 1;
    }
    FILE *f = fdopen (fd, "r");
    if (!f) db_error (d, "could not read");
    read_rows (d, f, writeable);
    /* Keep the descriptor open until commit for the advisory lock. */
    if (!writeable) fclose (f);
}

static void
write_field (FILE *f, Item *r, char *key)
{
    char *s = field (r, key);
    if (s) fprintf (f, "%s: %s\n", key, convert (s, 1, 1));
}

static void
write_rows (Db *d, FILE *f)
{
    for (Item *r = d->rows; r; r = r->next) {
        if (!field (r, "Owners")) continue;
        fprintf (f, "Name: %s\n", r->key);
        write_field (f, r, "Template");
        for (Item *i = r->fields; i; i = i->next)
            if (*i->key != '!' && *i->key != '@' && !contains ("Template Owners Flags", i->key))
                write_field (f, r, i->key);
        write_field (f, r, "Owners");
        write_field (f, r, "Flags");
        int vars = 0;
        for (Item *i = r->fields; i; i = i->next)
            if (*i->key == '@' && i->val) {
                if (!vars++) fputs ("Variables:\n", f);
                fprintf (f, " %s = %s\n", i->key+1, convert (i->val, 1, 1));
            }
        fputc ('\n', f);
    }
}

static void
save (Db *d)
{
    if (trace_enabled ("db") && d->loaded && eq (get (d->conf, "Driver"), "File"))
        fprintf (stderr, "debconf (db %s): %s\n", get (d->conf, "Name"),
                 d->dirty ? "saving database" : "no database changes, not saving");
    if (!d->dirty || eq (get (d->conf, "Driver"), "Cache")) return;
    char *path = get (d->conf, "Filename");
    if (!d->locked) { errno = EROFS; db_error (d, "cannot write"); }
    if (eq (get (d->conf, "Driver"), "Pipe")) {
        FILE *output = pipe_stream (d, 1);
        if (output) {
            write_rows (d, output);
            if (ferror (output) || fclose (output)) db_error (d, "cannot write pipe");
        }
        return;
    }
    char *tmp = fmt ("%s.XXXXXX", path);
    int fd = mkstemp (tmp);
    if (fd < 0) db_error (d, "cannot write");
    struct stat st;
    if (flock (fd, LOCK_EX | LOCK_NB) || stat (path, &st) ||
        fchmod (fd, d->private_file ? 0600 : st.st_mode & 0777)) {
        unlink (tmp); db_error (d, "cannot prepare");
    }
    FILE *f = fdopen (fd, "w");
    if (!f) { unlink (tmp); db_error (d, "cannot write"); }
    write_rows (d, f);
    if (ferror (f) || fflush (f) || fsync (fd)) {
        unlink (tmp); db_error (d, "cannot write");
    }
    if (strcasecmp (get (d->conf, "Backup"), "false")) {
        char *old = fmt ("%s-old", path);
        if (unlink (old) && errno != ENOENT) {
            unlink (tmp); db_error (d, "cannot back up");
        }
        if (link (path, old)) {
            unlink (tmp); db_error (d, "cannot back up");
        }
    }
    /* Keep both locks until the whole session ends. Flush the directory
       entry as well as the file, so readers see a complete generation. */
    char *parent = fmt ("%s", path), *slash = strrchr (parent, '/');
    if (slash) slash[slash == parent] = 0;
    int dirfd = open (slash ? parent : ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirfd < 0 || rename (tmp, path)) {
        unlink (tmp); db_error (d, "cannot write");
    }
    if (fsync (dirfd)) db_error (d, "cannot sync directory for");
    close (dirfd);
}

static Db *
find_db (Db *d, char *name, char *type, int create, int depth)
{
    if (depth > 16) finish (1);
    if (eq (get (d->conf, "Driver"), "Stack")) {
        for (int i = 0; i < d->count; i++) {
            Db *part = find_db (d->parts[i], name, type, create, depth+1);
            if (part) return part;
        }
        return NULL;
    }
    if (!create) return lookup (&d->rows, name, 0) ? d : NULL;
    if (*get (d->conf, "Accept-Type") && !contains (get (d->conf, "Accept-Type"), type)) return NULL;
    if (contains (get (d->conf, "Reject-Type"), type)) return NULL;
    return d;
}

static Db *
locate (Db *base, char *name, char *type)
{
    Db *d = find_db (base, name, type, 0, 0);
    if (!d) d = find_db (base, name, type, 1, 0);
    if (!d || (eq (type, "password") && contains (get (d->conf, "Reject-Type"), type))) {
        fprintf (stderr, "debconf: no suitable database for %s\n", name);
        finish (1);
    }
    return d;
}

static Item *
row (Db *base, char *name, char *type, int create)
{
    Db *d = locate (base, name, type);
    if (create) {
        d->dirty = 1;
        if (base == questions && !strcasecmp (type, "password")) d->private_file = 1;
    }
    Item *r = lookup (&d->rows, name, create);
    return create || field (r, "Owners") ? r : NULL;
}

static Item *
question (char *name)
{
    return row (questions, name, "", 0);
}

static Item *
template_of (Item *q)
{
    return row (templates, get (q, "Template"), "", 0);
}

static int
is_password (Item *q)
{
    if (!q) return 0;
    Db *d = locate (questions, q->key, "");
    return !strcasecmp (get (template_of (q), "Type"), "password") ||
           field (q, "!private") || contains (get (d->conf, "Accept-Type"), "password");
}

static Item *
register_q (Item *t, char *name, char *pkg)
{
    Item *q = row (questions, name, get (t, "Type"), 1);
    if (eq (get (t, "Type"), "password")) put (q, "!private", "true");
    put (q, "Template", t->key);
    change_member (q, "Owners", pkg, 1);
    change_member (t, "Owners", name, 1);
    locate (templates, t->key, "")->dirty = 1;
    return q;
}

static void
installer_databases (void)
{
    char *dir = "/var/log/installer/cdebconf";
    char *path = fmt ("%s/questions.dat", dir);
    if (access (path, R_OK)) {
        const char *module = "/usr/share/perl5/Debconf/DbDriver/File.pm";
        fprintf (stderr, "Use of uninitialized value in concatenation (.) or string at %s line 53.\n"
                 "Use of uninitialized value in -e at %s line 55.\n"
                 "Use of uninitialized value in sysopen at %s line 58.\n"
                 "Use of uninitialized value in concatenation (.) or string at %s line 58.\n"
                 "debconf: DbDriver \"di_questions\": could not open \n", module, module, module, module);
        finish (1);
    }
    for (int k = 0; k < 2; k++) {
        Item *conf = allocmem (sizeof *conf);
        put (conf, "Name", k ? "di_templates" : "di_questions");
        put (conf, "Driver", "File");
        put (conf, "Filename", k ? fmt ("%s/templates.dat", dir) : path);
        if (k) templates = add_driver (conf);
        else questions = add_driver (conf);
    }
}

static char *
value (Item *q)
{
    return field (q, "Value") ? field (q, "Value") : get (template_of (q), "Default");
}

static char *
expand_text (Item *q, char *s)
{
    char *out = "", *p, *end;
    while ((p = strstr (s, "${")) && (end = strchr (p+2, '}'))) {
        char *key = fmt ("@%.*s", (int)(end-p-2), p+2);
        out = fmt ("%s%.*s%s", out, (int)(p-s), s, get (q, key));
        s = end+1;
    }
    return fmt ("%s%s", out, s);
}

/* Debian stores translated fields alongside the base text. The name
   before the territory is the fallback for a language such as de_AT. */
static char *
translated (Item *t, char *key)
{
    char *locale = getenv ("LC_ALL");
    if (!locale || !*locale) locale = getenv ("LC_MESSAGES");
    if (!locale || !*locale) locale = getenv ("LANG");
    if (!locale || !*locale || eq (locale, "C") || eq (locale, "POSIX"))
        return get (t, key);
    char *langs = getenv ("LANGUAGE");
    char *list = fmt ("%s:%s", langs ? langs : "", locale), *lang;
    while ((lang = strsep (&list, ":"))) {
        lang[strcspn (lang, ".@")] = 0;
        if (!*lang) continue;
        if (eq (lang, "C") || eq (lang, "POSIX")) break;
        for (;;) {
            char *v = field (t, fmt ("%s-%s.utf-8", key, lang));
            if (!v) v = field (t, fmt ("%s-%s", key, lang));
            if (v) return v;
            char *territory = strchr (lang, '_');
            if (!territory) break;
            *territory = 0;
        }
    }
    return get (t, key);
}

/* A translated menu still returns canonical choices to the maintainer
   script. Commas may be quoted with a backslash. */
static char *
next_choice (char **rest)
{
    if (!*rest) return NULL;
    char *start = skip (*rest), *p = start, *out = start;
    while (*p && *p != ',') {
        if (*p == '\\' && p[1] == ',') p++;
        *out++ = *p++;
    }
    *rest = *p ? p+1 : NULL;
    *out = 0;
    return start;
}

static char *
selection_value (Item *q, char *input)
{
    char *out = "", *token;
    while ((token = strsep (&input, ", \t"))) {
        if (!*token) continue;
        char *base = expand_text (q, get (template_of (q), "Choices"));
        char *local = expand_text (q, translated (template_of (q), "Choices"));
        char *v, *label, *end;
        long index = strtol (token, &end, 10);
        int i = 0;
        while ((v = next_choice (&base))) {
            label = next_choice (&local);
            i++;
            if ((!*end && i == index) || (label && !strcasecmp (label, token)) || !strcasecmp (v, token)) break;
        }
        if (!v) return NULL;
        out = fmt ("%s%s%s", out, *out ? ", " : "", v);
        if (eq (get (template_of (q), "Type"), "select")) break;
    }
    return out;
}

static int
selections (FILE *f)
{
    int rc = 0, n = 0;
    char *s;
    while ((s = lineof (f))) {
        n++;
        s = skip (s);
        if (!*s || *s == '#') continue;
        while (*s && s[strlen (s)-1] == '\\') {
            s[strlen (s)-1] = 0;
            char *more = lineof (f);
            if (!more) break;
            n++;
            s = fmt ("%s%s", s, more);
        }
        char *v = fmt ("%s", s), *pkg = word (&v), *name = word (&v), *type = word (&v);
        if (!*type) {
            fprintf (stderr, "error: parse error on line %d: '%s'\n", n, s);
            rc = 1;
        } else if (eq (type, "seen")) {
            if (verbose) fprintf (stderr, "info: Trying to set 'seen' flag to '%s'\ninfo: Setting seen flag\n", v);
            Item *q = question (name);
            if (!q) {
                fprintf (stderr, "error: Cannot find a question for %s\n", name);
                rc = 1;
            } else {
                change_member (q, "Flags", "seen", eq (v, "true"));
                locate (questions, name, "")->dirty = 1;
            }
        } else if (!contains ("boolean string select multiselect password note text title", type)) {
            fprintf (stderr, "warning: Unknown type %s, skipping line %d\n", type, n);
        } else {
            if (is_password (question (name))) type = "password";
            if (verbose) fprintf (stderr, "info: Trying to set '%s' [%s] to '%s'\ninfo: Loading answer for '%s'\n", name, type, eq (type, "password") ? "(password omitted)" : v, name);
            Item *t = row (templates, name, type, 1);
            if (!field (t, "Type")) {
                put (t, "Description", "Dummy template");
                put (t, "Extended_description", "This is a fake template used to pre-seed the debconf database. If you are seeing this, something is probably wrong.");
            }
            put (t, "Type", type);
            Item *q = register_q (t, name, pkg);
            put (q, "Value", v);
            if (!unseen) change_member (q, "Flags", "seen", 1);
        }
    }
    return rc;
}

static int
load_templates (char *file, char *pkg)
{
    FILE *f = fopen (file, "r");
    if (!f) return errno;
    char *s, *key = NULL;
    Item *t = NULL;
    while ((s = lineof (f))) {
        if (!*s) {
            if (t) register_q (t, t->key, pkg);
            t = NULL; key = NULL; continue;
        }
        if (*s == '#') continue;
        if (isspace ((unsigned char)*s) && t && key) {
            char *ext = fmt ("Extended_%s", key);
            ext[9] = tolower ((unsigned char)ext[9]);
            char *old = get (t, ext);
            if (eq (s+1, ".")) put (t, ext, fmt ("%s\n\n", old));
            else put (t, ext, fmt ("%s%s%s", old, *old && old[strlen(old)-1] != '\n' ? " " : "", s+1));
            continue;
        }
        char *v = strchr (s, ':');
        if (!v) { fclose (f); return EINVAL; }
        *v++ = 0;
        v = skip (v);
        if (!strcasecmp (s, "Template")) {
            t = row (templates, v, "", 1);
            key = NULL;
        } else if (t) {
            for (char *p = s+1; *p; p++) *p = tolower ((unsigned char)*p);
            *s = toupper ((unsigned char)*s);
            key = s;
            put (t, key, v);
        }
    }
    if (t) register_q (t, t->key, pkg);
    fclose (f);
    return 0;
}

static Item *
all_rows (Db *base)
{
    if (!eq (get (base->conf, "Driver"), "Stack")) return base->rows;
    Item *head = NULL;
    for (int k = 0; k < base->count; k++) {
        Item **tail = &head;
        for (Item *r = all_rows (base->parts[k]); r; r = r->next) {
            Item *i = lookup (tail, r->key, 1);
            if (!i->fields) i->fields = r->fields;
            tail = &i->next;
        }
    }
    return head;
}

static void
list_stack (Db *d, char *prefix)
{
    char *name = fmt ("%s%s", prefix, get (d->conf, "Name"));
    puts (name);
    for (int i = 0; i < d->count; i++) list_stack (d->parts[i], fmt ("%s/", name));
}

static void
display (int argc, char **argv, int dump)
{
    Db *d = dbopt ? driver (dbopt) : questions;
    if (!d) {
        fprintf (stderr, "%s: unknown database at /usr/bin/debconf-show line 60.\n", dbopt);
        finish (25);
    }
    load (d, 0);
    if (listdbs) {
        list_stack (questions, "");
        return;
    }
    Item *owners = NULL;
    for (Item *q = all_rows (d); q; q = q->next) {
        char *o = get (q, "Owners"), *v = value (q);
        Item *t = template_of (q);
        char *type = get (t, "Type");
        if (dump || listowners) {
            if (dump) {
                if (!*type || contains ("title text", type)) continue;
                printf ("# %s\n", expand_text (q, get (t, "Description")));
                if (contains ("select multiselect", type))
                    printf ("# Choices: %s\n", expand_text (q, get (t, "Choices")));
            }
            char *rest = fmt ("%s", o), *pkg;
            while ((pkg = strsep (&rest, ", "))) {
                if (!*pkg) continue;
                if (dump) printf ("%s\t%s\t%s\t%s\n", pkg, q->key, type, v);
                else lookup (&owners, pkg, 1);
            }
        } else for (int i = 0; i < argc; i++) if (contains (o, argv[i])) {
            if (is_password (q) || contains (get (d->conf, "Accept-Type"), "password")) v = "(password omitted)";
            printf ("%c %s:%s%s\n", contains (get (q, "Flags"), "seen") ? '*' : ' ',
                    q->key, *v ? " " : "", v);
            break;
        }
    }
    for (Item *i = owners; i; i = i->next) puts (i->key);
}

static void
copydb (char **args)
{
    Db *src = driver (args[0]), *dst = driver (args[1]);
    if (!src || !dst) {
        fprintf (stderr, "/usr/bin/debconf-copydb: %s database, \"%s\" does not exist\n",
                 src ? "destination" : "source", args[src != NULL]);
        finish (25);
    }
    load (dst, 1);
    load (src, 0);
    regex_t pat, op;
    if ((pattern && regcomp (&pat, pattern, REG_EXTENDED | REG_NOSUB)) ||
        (owner_pattern && regcomp (&op, owner_pattern, REG_EXTENDED | REG_NOSUB))) finish (1);
    for (Item *r = all_rows (src); r; r = r->next) {
        if (pattern && regexec (&pat, r->key, 0, NULL, 0)) continue;
        if (owner_pattern && regexec (&op, get (r, "Owners"), 0, NULL, 0)) continue;
        row (dst, r->key, get (template_of (r), "Type"), 1)->fields = r->fields;
    }
}
/* A frontend queues INPUT requests until GO. Only change the stored
   answer after the terminal supplied a line. */
static Item *pending, **next_question, *asked, *busy, *deferred_seen;
static int interactive_mode, terse, default_priority;

static int
rank_of (char *p)
{
    if (!p) return 1;
    if (eq (p, "low")) return 0;
    if (eq (p, "medium")) return 1;
    if (eq (p, "high")) return 2;
    return 3;
}

static void
clear_queue (void)
{
    pending = busy = deferred_seen = NULL;
    next_question = &pending;
}

/* Restore the controlling terminal even when a read is interrupted. */
static struct termios saved_tty;
static volatile sig_atomic_t noecho;

static void
restore_tty (int sig)
{
    if (noecho) tcsetattr (STDIN_FILENO, TCSANOW, &saved_tty);
    if (sig) _exit (128 + sig);
}

static char *
read_hidden (void)
{
    int signals[] = { SIGINT, SIGQUIT, SIGTERM, SIGHUP, SIGTSTP, SIGPIPE };
    struct sigaction old[6], trap = { .sa_handler = restore_tty };
    sigfillset (&trap.sa_mask);
    if (tcgetattr (0, &saved_tty)) return NULL;
    struct termios mode = saved_tty;
    mode.c_lflag &= ~(ECHO | ECHONL);
    for (int i = 0; i < 6; i++) sigaction (signals[i], &trap, &old[i]);
    noecho = 1;
    if (tcsetattr (0, TCSANOW, &mode)) restore_tty (SIGTERM);
    fflush (stdout);
    char buf[8192];
    char *s = fgets (buf, sizeof buf, stdin);
    restore_tty (0);
    noecho = 0;
    for (int i = 0; i < 6; i++) sigaction (signals[i], &old[i], NULL);
    if (!s || !strchr (s, '\n')) finish (1);
    s[strcspn (s, "\n")] = 0;
    return fmt ("%s", s);
}

static int
child_status (pid_t pid)
{
    if (pid < 0) return 1;
    int status;
    while (waitpid (pid, &status, 0) < 0) if (errno != EINTR) return 1;
    return WIFEXITED (status) ? WEXITSTATUS (status) : 128 + WTERMSIG (status);
}

static void
set_answer (Item *q, char *answer)
{
    put (q, "Value", answer);
    locate (questions, q->key, "")->dirty = 1;
    lookup (&asked, q->key, 1);
}

/* Never put a password in the editor file or on a program's argv. */
static void
edit_questions (void)
{
    char *dir = getenv ("TMPDIR"), *editor = getenv ("VISUAL");
    if (!editor || !*editor) editor = getenv ("EDITOR");
    if (!editor || !*editor) editor = "editor";
    char *path = fmt ("%s/debconf.XXXXXX", dir && *dir ? dir : "/tmp");
    int fd = mkstemp (path);
    if (fd < 0) return;
    FILE *f = fdopen (fd, "w");
    if (!f) { close (fd); unlink (path); return; }
    for (Item *r = pending; r; r = r->next) {
        Item *q = question (r->key), *t = template_of (q);
        if (!q || is_password (q)) continue;
        char *desc = expand_text (q, translated (t, "Description"));
        fprintf (f, "# %s\n%s=\"", desc, q->key);
        for (char *p = value (q); *p; p++) {
            if (*p == '\\' || *p == '"') fputc ('\\', f);
            if (*p == '\n') fputs ("\\n", f);
            else fputc (*p, f);
        }
        fputs ("\"\n\n", f);
    }
    if (fclose (f)) { unlink (path); return; }
    pid_t pid = fork ();
    if (!pid) {
        char *args[] = { editor, path, NULL };
        bos_exec_program (editor, args, environ, 1);
        _exit (127);
    }
    if (child_status (pid) || !(f = fopen (path, "r"))) { unlink (path); return; }
    unlink (path);
    char *s;
    while ((s = lineof (f))) {
        char *v = strchr (s, '=');
        if (!v || *s == '#') continue;
        *v++ = 0;
        if (*v == '"' && strlen (v) >= 2 && v[strlen (v)-1] == '"') {
            v[strlen (v)-1] = 0;
            v++;
        }
        for (Item *r = pending; r; r = r->next) if (eq (r->key, s)) {
            Item *q = question (s);
            if (q && !is_password (q))
                set_answer (q, convert (v, 0, 0));
        }
    }
    fclose (f);
}

static char *dialog_tool;

static char *
dialog_question (Item *q, char *desc, char *longdesc, char *choices)
{
    char *type = get (template_of (q), "Type");
    char **args = allocmem ((2 * strlen (choices) + 32) * sizeof *args);
    int n = 0;
    args[n++] = dialog_tool;
    int pipefd[2];
    if (pipe (pipefd)) return NULL;
    args[n++] = "--output-fd";
    args[n++] = fmt ("%d", pipefd[1]);
    int menu = contains ("select multiselect", type);
    args[n++] = menu ? (eq (type, "select") ? "--menu" : "--checklist") :
                eq (type, "boolean") ? "--yesno" : eq (type, "password") ? "--passwordbox" :
                contains ("note error text", type) ? "--msgbox" : "--inputbox";
    args[n++] = fmt ("%s\n\n%s", longdesc, desc);
    args[n++] = "0";
    args[n++] = "0";
    if (menu) {
        args[n++] = "0";
        int i = 0;
        char *v;
        while ((v = next_choice (&choices))) {
            args[n++] = fmt ("%d", ++i);
            args[n++] = v;
            if (eq (type, "multiselect")) args[n++] = "off";
        }
    } else if (eq (type, "string")) args[n++] = value (q);
    pid_t pid = fork ();
    if (!pid) {
        close (pipefd[0]);
        /* Keep stdout attached to the terminal for the widget display. */
        bos_exec_program (args[0], args, environ, 1);
        _exit (127);
    }
    close (pipefd[1]);
    FILE *f = fdopen (pipefd[0], "r");
    if (!f) finish (1);
    char *s = lineof (f);
    fclose (f);
    int rc = child_status (pid);
    if (eq (type, "boolean") && rc <= 1) return rc ? "false" : "true";
    if (rc) return NULL;
    if (menu && s) for (char *p = s; *p; p++) if (*p == '"') *p = ' ';
    return s ? s : "";
}

static void
ask_questions (void)
{
    for (Item *i = deferred_seen; i; i = i->next) lookup (&asked, i->key, 1);
    if (pending && !strcasecmp (frontend, "editor")) edit_questions ();
    for (Item *r = pending; r; r = r->next) {
        Item *q = question (r->key);
        if (!q) continue;
        Item *t = template_of (q);
        char *type = get (t, "Type"), *desc = expand_text (q, translated (t, "Description"));
        char *longdesc = terse ? "" : expand_text (q, translated (t, "Extended_description"));
        char *choices = expand_text (q, translated (t, "Choices")), *s;
        int hidden = is_password (q);
        if (!strcasecmp (frontend, "editor") && !hidden) continue;
        if (dialog_tool && (!hidden || eq (type, "password"))) s = dialog_question (q, desc, longdesc, choices);
        else {
            if (r != pending) puts ("");
            if (*longdesc) printf ("%s\n\n", longdesc);
            if (*choices) {
                char *rest = fmt ("%s", choices), *v;
                int k = 0;
                while ((v = next_choice (&rest))) printf ("  %d. %s", ++k, v);
                printf ("\n\n");
            }
            char *prompt = fmt ("%s%s ", desc, eq (type, "boolean") ? " [yes/no]" : "");
            if (!hidden && !strcasecmp (frontend, "readline")) {
                rl_instream = stdin;
                rl_outstream = stdout;
                s = readline (prompt);
            } else {
                fputs (prompt, stdout);
                if (hidden) s = read_hidden ();
                else { fflush (stdout); s = lineof (stdin); }
            }
            printf ("\n\n");
        }
        if (!s) continue;
        if (*s && eq (type, "boolean")) {
            if (strchr ("yYtT1", *s)) s = "true";
            else if (strchr ("nNfF0", *s)) s = "false";
            else continue;
        }
        if (*choices && *s && contains ("select multiselect", type)) {
            s = selection_value (q, s);
            if (!s) continue;
        }
        set_answer (q, *s || hidden ? s : value (q));
    }
    clear_queue ();
}

static void
unregister_q (Item *q)
{
    Item *t = template_of (q);
    change_member (q, "Owners", owner, 0);
    locate (questions, q->key, "")->dirty = 1;
    if (!field (q, "Owners") && t) {
        change_member (t, "Owners", q->key, 0);
        locate (templates, t->key, "")->dirty = 1;
    }
}

static char *
answer (char *s)
{
    if (escape) return fmt ("1 %s", convert (s, 1, 0));
    return fmt ("0 %.*s", (int)strcspn (s, "\n"), s);
}

static char *
join_words (char *s)
{
    char *out = allocmem (strlen (s)+1), *p = out;
    while (*(s = skip (s))) {
        char *a = word (&s);
        if (p != out) *p++ = ' ';
        memcpy (p, a, strlen (a));
        p += strlen (a);
    }
    return escape ? convert (out, 0, 0) : out;
}

static int in_progress, debug_protocol;

static char *
protocol (char *line, int number)
{
    char *args = fmt ("%s", line), *cmd = word (&args);
    for (char *p = cmd; *p; p++) *p = tolower ((unsigned char)*p);
    char *rest = fmt ("%s", args), *a = word (&args), *after = fmt ("%s", args);
    char *b = word (&args), *c = word (&args), *e = word (&args);
    int n = *skip (args) ? 5 : *e ? 4 : *c ? 3 : *b ? 2 : *a ? 1 : 0;
    char *wrong = "20 Incorrect number of arguments";
    if (!*cmd) return fmt ("20 Bad line \"%s\" received from confmodule.", line);
    if (eq (cmd, "stop")) return "";
    if (eq (cmd, "version")) {
        if (n > 1) return wrong;
        if (n && !isdigit ((unsigned char)*a) && *a != '-' && *a != '+')
            fprintf (stderr, "Argument \"%s\" isn't numeric in int at /usr/share/perl5/Debconf/ConfModule.pm line 246, <STDIN> line %d.\n", a, number);
        if (n && atoi (a) != 2) return fmt ("30 Version too %s (%s)", atoi (a) < 2 ? "low" : "high", a);
        return "0 2.0";
    }
    if (eq (cmd, "capb")) {
        escape = contains (rest, "escape");
        return "0 multiselect escape ";
    }
    if (eq (cmd, "title")) return "0";
    if (eq (cmd, "go")) {
        if (n) return wrong;
        ask_questions ();
        return "0 ok";
    }
    if (eq (cmd, "clear") && !n) clear_queue ();
    if (contains ("beginblock endblock", cmd)) return "0";
    if (eq (cmd, "clear")) return n ? wrong : "0";
    if (eq (cmd, "purge")) {
        if (n) return wrong;
        for (Item *r = all_rows (questions); r; r = r->next)
            if (contains (get (r, "Owners"), owner)) unregister_q (question (r->key));
        return "0";
    }
    if (eq (cmd, "register")) {
        if (n != 2) return wrong;
        Item *t = row (templates, a, "", 0);
        if (!t) return fmt ("10 No such template, \"%s\"", a);
        register_q (t, b, owner);
        return "0";
    }
    if (eq (cmd, "x_loadtemplatefile")) {
        if (!n || n > 2) return wrong;
        int err = load_templates (a, n == 2 ? b : owner);
        return err ? fmt ("10 failed to open %s: %s", a, strerror (err)) : "0";
    }
    if (eq (cmd, "data")) {
        if (n < 2) return wrong;
        if (eq (b, "type")) {
            Item *t = row (templates, a, c, 1);
            if (field (t, "Type")) return "10 Template type already set";
            put (t, "Type", c);
            register_q (t, a, owner);
        } else if (!question (a))
            return fmt ("10 Template data field '%s' received before type field", b);
        return "0";
    }
    if (eq (cmd, "progress")) {
        for (char *p = a; *p; p++) *p = tolower ((unsigned char)*p);
        if (!contains ("start set step info stop", a)) return "20 Unknown subcommand";
        if (n != (eq (a, "start") ? 4 : eq (a, "stop") ? 1 : 2)) return wrong;
        char *name = eq (a, "start") ? e : eq (a, "info") ? b : NULL;
        if (name && !question (name)) return fmt ("10 %s doesn't exist", name);
        if (eq (a, "start")) in_progress = 1;
        else if (!in_progress && !eq (a, "info")) {
            int where = eq (a, "step") ? 135 : eq (a, "set") ? 127 : 150;
            fprintf (stderr, "Can't call method \"%s\" on an undefined value at /usr/share/perl5/Debconf/FrontEnd.pm line %d, <STDIN> line %d.\n",
                     eq (a, "step") ? "progress_cur" : a, where, number);
            finish (255);
        } else if (eq (a, "stop")) in_progress = 0;
        return "0 OK";
    }
    if (eq (cmd, "info") && !n) return "0";
    if (contains ("get reset exist unregister settitle info", cmd)) {
        if (n != 1) return wrong;
    } else if (contains ("input visible metaget fget", cmd)) {
        if (n != 2) return wrong;
    } else if (eq (cmd, "fset")) {
        if (n != 3) return wrong;
    } else if (eq (cmd, "set") || eq (cmd, "subst")) {
        if (n < (eq (cmd, "set") ? 1 : 2)) return wrong;
    } else return fmt ("20 Unsupported command \"%s\" (full line was \"%s\") received from confmodule.", cmd, line);
    char *name = contains ("input visible", cmd) ? b : a;
    Item *q = question (name);
    if (eq (cmd, "exist")) return q ? "0 true" : "0 false";
    if (!q) return fmt (contains ("input settitle info", cmd) ?
                         "10 \"%s\" doesn't exist" : "10 %s doesn't exist", name);
    if (eq (cmd, "input")) {
        if (!contains ("low medium high critical", a)) return fmt ("20 \"%s\" is not a valid priority", a);
        lookup (&busy, name, 1);
        if (!eq (get (locate (questions, name, "")->conf, "Readonly"), "true"))
            locate (questions, name, "")->dirty = 1;
        if (rank_of (a) < rank_of (priority) ||
            (contains (get (q, "Flags"), "seen") && (unseen || !eq (prog, "dpkg-reconfigure")))) return "30 question skipped";
        if (!interactive_mode) {
            char *seen = getenv ("DEBCONF_NONINTERACTIVE_SEEN");
            if (seen && eq (seen, "true")) lookup (&deferred_seen, q->key, 1);
            return "30 question skipped";
        }
        Item *r = allocmem (sizeof *r);
        r->key = name;
        *next_question = r;
        next_question = &r->next;
        return "0 question will be asked";
    }
    if (eq (cmd, "visible")) return "0 true";
    if (eq (cmd, "settitle") || eq (cmd, "info")) return "0";
    if (eq (cmd, "get")) return answer (value (q));
    if (eq (cmd, "metaget")) {
        if (eq (b, "name")) return answer (name);
        if (eq (b, "value")) return answer (value (q));
        if (contains ("owners template", b)) return answer (get (q, b));
        return answer (expand_text (q, translated (template_of (q), b)));
    }
    if (eq (cmd, "fget")) {
        char *v = field (q, fmt ("!%s", b));
        return fmt ("0 %s", v ? v : contains (get (q, "Flags"), b) ? "true" : "false");
    }
    locate (questions, name, "")->dirty = 1;
    if (eq (cmd, "set")) {
        put (q, "Value", join_words (after));
        return "0 value set";
    }
    if (eq (cmd, "fset")) {
        change_member (q, "Flags", b, eq (c, "true"));
        put (q, fmt ("!%s", b), c);
        return fmt ("0 %s", c);
    }
    if (eq (cmd, "subst")) {
        word (&after);
        put (q, fmt ("@%s", b), join_words (after));
    } else if (eq (cmd, "reset")) {
        put (q, "Value", get (template_of (q), "Default"));
        change_member (q, "Flags", "seen", 0);
        put (q, "!seen", NULL);
    } else if (lookup (&busy, name, 0)) return fmt ("10 %s is busy, cannot unregister right now", name);
    else unregister_q (q);
    return "0";
}

static int
communicate (FILE *in, FILE *out, int module)
{
    int rc = 127, n = 0, stopped = 0;
    char *s;
    escape = 0;
    clear_queue ();
    while ((s = lineof (in))) {
        n++;
        int sensitive = 0;
        if (debug_protocol) {
            char *args = fmt ("%s", s);
            word (&args);
            char *name = word (&args);
            Item *q = question (name);
            sensitive = is_password (q);
            fprintf (stderr, "debconf (developer): <-- %s\n", sensitive ? "(password omitted)" : s);
        }
        char *reply = protocol (s, n);
        stopped = !*reply;
        if (module && stopped) return 0;
        if (debug_protocol && !stopped) fprintf (stderr, "debconf (developer): --> %s\n", sensitive ? "(password omitted)" : reply);
        if (fprintf (out, "%s\n", reply) < 0 || fflush (out)) return module ? 128 : 1;
        rc = atoi (reply);
    }
    if (stopped)
        fprintf (stderr, "Use of uninitialized value $code in exit at /usr/bin/debconf-communicate line 33, <STDIN> line %d.\n", n);
    return rc;
}

/* Build the environment passed to exec explicitly. Bash maintains a
   separate export table, so setenv alone need not reach the module. */
static const char *script_arch, *script_kind;

static char **
module_environment (void)
{
    size_t n = 0;
    while (environ[n]) n++;
    char **env = allocmem ((n + 6) * sizeof *env);
    size_t k = 0;
    for (size_t i = 0; i < n; i++) {
        char *e = environ[i];
        if (!strncmp (e, "DEBIAN_HAS_FRONTEND=", 20)) continue;
        if (script_kind && (!strncmp (e, "DEBCONF_RECONFIGURE=", 20) ||
                            !strncmp (e, "DPKG_MAINTSCRIPT_PACKAGE=", 25) ||
                            !strncmp (e, "DPKG_MAINTSCRIPT_ARCH=", 22) ||
                            !strncmp (e, "DPKG_MAINTSCRIPT_NAME=", 22))) continue;
        env[k++] = e;
    }
    env[k++] = "DEBIAN_HAS_FRONTEND=1";
    if (script_kind) {
        env[k++] = "DEBCONF_RECONFIGURE=1";
        env[k++] = fmt ("DPKG_MAINTSCRIPT_PACKAGE=%s", owner);
        env[k++] = fmt ("DPKG_MAINTSCRIPT_ARCH=%s", script_arch);
        env[k++] = fmt ("DPKG_MAINTSCRIPT_NAME=%s", script_kind);
    }
    return env;
}

/* A confmodule writes requests on stdout and reads replies on stdin.
   Its stderr stays connected to the caller. */
static int
run_module (char **argv)
{
    if (debug_protocol) {
        fprintf (stderr, "debconf (developer): starting");
        fprintf (stderr, " %s", argv[0]);
        fputc ('\n', stderr);
    }
    int req[2], res[2], status;
    if (pipe (req) || pipe (res)) return 1;
    pid_t pid = fork ();
    if (pid < 0) return 1;
    if (!pid) {
        close (req[0]); close (res[1]);
        if (dup2 (req[1], 1) < 0 || dup2 (res[0], 0) < 0) _exit (1);
        close (req[1]); close (res[0]);
        bos_pipe_as_given ();
        bos_exec_program (argv[0], argv, module_environment (), 1);
        int error = errno;
        fprintf (stderr, "open2: exec of %s failed: %s at /usr/share/perl5/Debconf/ConfModule.pm line 60.\n", argv[0], strerror (error));
        _exit (error);
    }
    close (req[1]); close (res[0]);
    FILE *in = fdopen (req[0], "r"), *out = fdopen (res[1], "w");
    if (!in || !out) finish (1);
    int rc = communicate (in, out, 1);
    fclose (out); fclose (in);
    while (waitpid (pid, &status, 0) < 0) if (errno != EINTR) return 1;
    if (rc == 128) return 128;
    return WIFEXITED (status) ? WEXITSTATUS (status) : 128 + WTERMSIG (status);
}

/* Use the same package identity and Multi-Arch rules as dpkg-query. */
#include "dpkg-db.h"

static int
reconfigure (int ac, char **av)
{
    if (!ac) {
        fprintf (stderr, "/usr/sbin/dpkg-reconfigure: please specify a package to reconfigure\n");
        return 1;
    }
    const char *dir = getenv ("DPKG_ADMINDIR");
    struct dp_db *db = dp_open (dir && *dir ? dir : "/var/lib/dpkg", 0);
    for (int i = 0; i < ac; i++) {
        const char *why;
        struct dp_pkg *p = dp_look_up (db, av[i], &why);
        if (why || !p || !p->entry || p->state == DP_NOT_INSTALLED) {
            if (why) fprintf (stderr, "dpkg-query: error: %s\n", why);
            else fprintf (stderr, "dpkg-query: package '%s' is not installed and no information is available\n"
                          "Use dpkg --info (= dpkg-deb --info) to examine archive files.\n", av[i]);
            if (force && !why) {
                fprintf (stderr, "dpkg-query: error: package '%s' is not installed\n", av[i]);
                continue;
            }
            fprintf (stderr, "/usr/sbin/dpkg-reconfigure: %s is not installed\n", av[i]);
            return 1;
        }
        if (!force && p->state != DP_INSTALLED) {
            fprintf (stderr, "/usr/sbin/dpkg-reconfigure: %s is broken or not fully installed\n", av[i]);
            return 1;
        }
        owner = fmt ("%s", p->set->name);
        char *tpl = fmt ("%s", dp_info_path (db, p, "templates"));
        if (!noreload && !access (tpl, F_OK) && load_templates (tpl, owner)) return 1;
        script_arch = dp_arch (p);
        for (int k = 0; k < 2; k++) {
            char *kind = k ? "postinst" : "config";
            char *path = fmt ("%s", dp_info_path (db, p, kind));
            if (access (path, X_OK)) continue;
            script_kind = kind;
            char *args[] = { path, k ? "configure" : "reconfigure", (char *)p->value[DF_VERSION], NULL };
            int rc = run_module (args);
            if (rc) return rc;
        }
    }
    return 0;
}

/* Extract only the control archive. Use a private directory, and never
   construct a shell command from an archive name. */
static int
preconfigure (char *path)
{
    if (access (path, R_OK)) {
        int err = errno;
        fprintf (stderr, "E: Could not open file %s - open (%d: %s)\n"
                 "E: Internal error, could not locate member control.tar{.zst,.lz4,.gz,.xz,.bz2,.lzma,}\n"
                 "E: Prior errors apply to %s\ndebconf: apt-extracttemplates failed: 25600\n",
                 path, err, strerror (err), path);
        return 0;
    }
    char *tmp = getenv ("TMPDIR");
    char *dir = fmt ("%s/debconf.XXXXXX", tmp && *tmp ? tmp : "/tmp");
    if (!mkdtemp (dir)) return 1;
    int status, rc = 1;
    pid_t pid = fork ();
    if (!pid) {
        char *args[] = { "dpkg-deb", "--control", "--", path, dir, NULL };
        bos_exec_program (args[0], args, environ, 1);
        _exit (127);
    }
    if (pid > 0) {
        while (waitpid (pid, &status, 0) < 0) if (errno != EINTR) goto done;
        if (WIFEXITED (status) && !WEXITSTATUS (status)) {
            char *config = fmt ("%s/config", dir), *tpl = fmt ("%s/templates", dir);
            struct dp_pkg *p = dp_read_control (fmt ("%s/control", dir));
            owner = fmt ("%s", p->set->name);
            rc = 0;
            if (!access (tpl, F_OK)) rc = load_templates (tpl, owner);
            if (!rc && !access (config, X_OK)) {
                char *args[] = { config, "configure", "", NULL };
                rc = run_module (args);
            }
        }
    }
done:
    DIR *folder = opendir (dir);
    if (folder) {
        struct dirent *e;
        while ((e = readdir (folder)))
            if (!eq (e->d_name, ".") && !eq (e->d_name, ".."))
                unlinkat (dirfd (folder), e->d_name, 0);
        closedir (folder);
    }
    rmdir (dir);
    return rc;
}

static int
packages (int ac, char **av)
{
    if (eq (prog, "dpkg-reconfigure")) return reconfigure (ac, av);
    if (!ac && !apt) {
        fprintf (stderr, "dpkg-preconfigure: must specify some debs to preconfigure\n");
        return 1;
    }
    int rc = 0;
    if (apt && !ac) {
        char *path;
        while ((path = lineof (stdin))) if (*path) rc |= preconfigure (path);
    } else for (int i = 0; i < ac; i++) rc |= preconfigure (av[i]);
    return rc;
}

static int encode, decode, installer;

static void
usage (void)
{
    if (eq (prog, "debconf-show"))
        fprintf (stderr, "Usage:\n    debconf-show packagename [...] [--db=dbname]\n    debconf-show --listowners [--db=dbname]\n    debconf-show --listdbs\n");
    else if (eq (prog, "debconf-set-selections"))
        fprintf (stderr, "Usage: debconf-set-selections [-vcu] [file]\n  -v, --verbose     report each answer\n  -c, --checkonly   validate without saving\n  -u, --unseen      leave the seen flag unchanged\n");
    else if (eq (prog, "debconf-copydb"))
        fprintf (stderr, "Usage: debconf-copydb sourcedb destdb [--pattern=pattern] [--owner-pattern=pattern] [--config=Foo:bar]\n");
    else if (eq (prog, "debconf-escape"))
        fprintf (stderr, "Usage: debconf-unescape -e|-u < input-text\n  -e, --escape      quote newlines and backslashes\n  -u, --unescape    remove quoting\n\nChoose one mode.\n");
    else if (eq (prog, "debconf-loadtemplate")) {
        fprintf (stderr, "Usage: /usr/bin/debconf-loadtemplate owner file\n");
        finish (255);
    } else {
        char *arg = eq (prog, "debconf") ? "command [args]" :
                    eq (prog, "dpkg-reconfigure") ? "packages" :
                    eq (prog, "dpkg-preconfigure") ? "[debs]" : "[package]";
        fprintf (stderr, "Usage: %s [options] %s\n", prog, arg);
        if (eq (prog, "debconf")) fprintf (stderr, "  -o, --owner=package    assign new questions to this package\n");
        if (eq (prog, "dpkg-reconfigure"))
            fprintf (stderr, "  -u, --unseen-only      skip answered questions\n      --default-priority respect the configured threshold\n      --force            allow partially installed packages\n      --no-reload        keep current templates\n");
        if (eq (prog, "dpkg-preconfigure")) fprintf (stderr, "      --apt              read archive paths from stdin\n");
        fprintf (stderr, "  -f, --frontend         choose the user interface\n  -p, --priority         set the question threshold\n      --terse            shorten prompts\n");
    }
    finish (1);
}

/* Getopt::Long accepts single-dash names and unambiguous prefixes.
   The frontend commands also allow attached short option arguments. */
static int
options (int ac, char **av)
{
    char *spec = "frontend: priority: terse help";
    int front = 0, end = 0, count = 0;
    if (eq (prog, "debconf-show")) spec = "db: listdbs listowners";
    else if (eq (prog, "debconf-escape")) spec = "escape unescape";
    else if (eq (prog, "debconf-set-selections")) spec = "verbose checkonly unseen";
    else if (eq (prog, "debconf-copydb")) spec = "pattern: owner-pattern: config:";
    else if (eq (prog, "debconf-get-selections") || eq (prog, "debconf-loadtemplate")) return ac;
    else {
        front = 1;
        if (eq (prog, "debconf")) spec = fmt ("%s owner:", spec);
        if (eq (prog, "dpkg-reconfigure")) spec = fmt ("%s unseen-only default-priority force no-reload", spec);
        if (eq (prog, "dpkg-preconfigure")) spec = fmt ("%s apt", spec);
    }
    for (int i = 0; i < ac; i++) {
        char *s = av[i];
        if (end || *s != '-' || !s[1]) {
            av[count++] = s;
            if (eq (prog, "debconf")) end = 1;
            continue;
        }
        if (eq (s, "--")) { end = 1; continue; }
        s++;
        char *v = NULL;
        if (*s == '-') s++;
        else if (front && strchr ("fpo", *s) && s[1]) { v = s+1; s = fmt ("%c", *s); }
        if (!v && (v = strchr (s, '='))) *v++ = 0;
        char *opts = fmt ("%s", spec), *opt, *match = NULL;
        int takes = 0;
        while ((opt = strsep (&opts, " "))) {
            int arg = opt[strlen (opt)-1] == ':';
            if (arg) opt[strlen (opt)-1] = 0;
            if (strncasecmp (opt, s, strlen (s))) continue;
            if (match) {
                fprintf (stderr, "Option %s is ambiguous (%s, %s)\n", s, match, opt);
                usage ();
            }
            match = opt; takes = arg;
            if (!strcasecmp (s, opt) || (front && strlen (s) == 1)) break;
        }
        if (!match) { debian_fallback (); fprintf (stderr, "Unknown option: %s\n", s); usage (); }
        if (takes && !v) {
            if (++i == ac) { fprintf (stderr, "Option %s requires an argument\n", s); usage (); }
            v = av[i];
        } else if (!takes && v) {
            fprintf (stderr, "Option %s does not take an argument\n", s); usage ();
        }
        if (eq (match, "help")) usage ();
        if (eq (match, "terse")) terse = 1;
        if (eq (match, "verbose")) verbose = 1;
        if (eq (match, "checkonly")) check = 1;
        if (eq (match, "unseen") || eq (match, "unseen-only")) unseen = 1;
        if (eq (match, "listowners")) listowners = 1;
        if (eq (match, "listdbs")) listdbs = 1;
        if (eq (match, "db")) dbopt = v;
        if (eq (match, "escape")) encode = 1;
        if (eq (match, "unescape")) decode = 1;
        if (eq (match, "frontend")) frontend = v;
        if (eq (match, "priority")) priority = v;
        if (eq (match, "owner")) owner = v;
        if (eq (match, "default-priority")) default_priority = 1;
        if (eq (match, "force")) force = 1;
        if (eq (match, "no-reload")) noreload = 1;
        if (eq (match, "apt")) apt = 1;
        if (eq (match, "pattern")) pattern = v;
        if (eq (match, "owner-pattern")) owner_pattern = v;
        if (eq (match, "config")) {
            if (!extra) extra = allocmem (sizeof *extra);
            config_field (extra, v);
        }
    }
    av[count] = NULL;
    return count;
}

static void
stream_escape (void)
{
    if (encode == decode) usage ();
    int c;
    while ((c = getchar ()) != EOF) {
        if (encode && (c == '\n' || c == '\\')) {
            putchar ('\\'); putchar (c == '\n' ? 'n' : c);
        } else if (decode && c == '\\') {
            int next = getchar ();
            putchar (next == EOF ? c : next == 'n' ? '\n' : next);
        } else putchar (c);
    }
    finish (ferror (stdin) || ferror (stdout));
}

static void
init_frontend (void)
{
    debug_protocol = trace_enabled ("developer");
    char *env = getenv ("DEBIAN_PRIORITY");
    if (env && *env) priority = env;
    if (!priority && eq (prog, "dpkg-reconfigure") && !default_priority) priority = "low";
    if (!priority) priority = value (question ("debconf/priority"));
    if (priority && !*priority) priority = NULL;
    if (priority && !contains ("low medium high critical", priority)) {
        fprintf (stderr, "debconf: Ignoring invalid priority \"%s\"\ndebconf: Valid priorities are: low medium high critical\n", priority);
        if (eq (prog, "debconf")) {
            fprintf (stderr, "Can't call method \"exists\" on an undefined value at /usr/share/perl5/Debconf/Question.pm line 40.\n");
            usage ();
        }
        priority = NULL;
    }
    if (!frontend || !*frontend) frontend = value (question ("debconf/frontend"));
    if (!*frontend) frontend = "dialog";
    char *order[] = { "Dialog", "Readline", "Teletype", "Noninteractive", NULL };
    int first = 0;
    if (!strcasecmp (frontend, "editor")) { interactive_mode = 1; return; }
    if (!strcasecmp (frontend, "readline")) {
        order[0] = "Readline"; order[1] = "Teletype"; order[2] = "Dialog";
    } else if (!strcasecmp (frontend, "teletype")) first = 2;
    else if (!strcasecmp (frontend, "noninteractive")) first = 3;
    char *term = getenv ("TERM");
    for (int i = first; order[i]; i++) {
        frontend = order[i];
        if (i != first) fprintf (stderr, "debconf: falling back to frontend: %s\n", frontend);
        if (trace_enabled ("user")) fprintf (stderr, "debconf (user): trying frontend %s\n", frontend);
        if (eq (frontend, "Noninteractive")) return;
        const char *reason = NULL;
        if (eq (frontend, "Dialog")) {
            if (!term || !*term) reason = "TERM is not set, so the dialog frontend is not usable.";
            else if (eq (term, "dumb") || eq (term, "emacs"))
                reason = "Dialog frontend will not work on a dumb terminal, an emacs shell buffer, or without a controlling terminal.";
            else {
                const char *tools[] = { "whiptail", "dialog", NULL };
                for (int j = 0; tools[j]; j++) {
                    if (bos_path_builtin (tools[j]) || !access (fmt ("/usr/bin/%s", tools[j]), X_OK)) {
                        dialog_tool = (char *)tools[j];
                        break;
                    }
                }
                if (!dialog_tool) reason = "No usable dialog-like program is installed, so the dialog based frontend cannot be used.";
            }
        } else if (!isatty (0)) reason = "This frontend requires a controlling tty.";
        if (!reason) { interactive_mode = 1; return; }
        fprintf (stderr, "debconf: unable to initialize frontend: %s\ndebconf: (%s)\n", frontend, reason);
    }
}

/* apt supplies progress on one descriptor and uses two others for the
   debconf passthrough frontend. Keep these streams separate from output. */
#include <poll.h>

static int progress_parent, range_from, range_to = 100;
static char *progress_log;
static int log_stderr;

static char *
progress_request (char *s)
{
    if (!progress_parent) return protocol (s, 0);
    puts (s);
    if (fflush (stdout)) finish (1);
    char *reply = lineof (stdin);
    if (!reply) finish (1);
    return reply;
}

static void
progress_update (char *s)
{
    char *kind = strsep (&s, ":");
    if (!s || !contains ("dlstatus pmstatus", kind)) return;
    strsep (&s, ":");
    if (!s) return;
    char *number = strsep (&s, ":");
    double pct = strtod (number, NULL);
    if (!s || !(pct >= 0 && pct <= 100)) return;
    double fraction = eq (kind, "dlstatus") ? pct * .0015 : .15 + pct * .0085;
    int value = range_from + (int)((range_to - range_from) * fraction);
    progress_request (fmt ("PROGRESS SET %d", value));
    progress_request (fmt ("SUBST debconf-apt-progress/info DESCRIPTION %s", s));
    progress_request ("PROGRESS INFO debconf-apt-progress/info");
}

static void
apt_exec (int ac, char **av, int status_fd, int read_fd, int write_fd, char *level)
{
    int fds[] = { status_fd, read_fd, write_fd };
    for (int i = 0; i < 3; i++) {
        fds[i] = fcntl (fds[i], F_DUPFD_CLOEXEC, 7);
        if (fds[i] < 0) _exit (1);
    }
    for (int i = 0; i < 3; i++) if (dup2 (fds[i], i+4) < 0) _exit (1);
    int out = log_stderr ? 2 : open (progress_log ? progress_log : "/dev/null",
                                     O_WRONLY | O_APPEND | O_CREAT, 0600);
    if (out < 0 || dup2 (out, 1) < 0 || dup2 (out, 2) < 0) _exit (1);
    if (out > 2) close (out);
    int in = open ("/dev/null", O_RDONLY);
    if (in < 0 || dup2 (in, 0) < 0) _exit (1);
    if (in) close (in);
    char **args = allocmem ((ac+7) * sizeof *args);
    args[0] = av[0];
    args[1] = args[3] = args[5] = "-o";
    args[2] = "APT::Status-Fd=4";
    args[4] = "APT::Keep-Fds::=5";
    args[6] = "APT::Keep-Fds::=6";
    for (int i = 1; i < ac; i++) args[i+6] = av[i];
    size_t n = 0, k = 0;
    while (environ[n]) n++;
    char **env = allocmem ((n+7) * sizeof *env);
    for (size_t i = 0; i < n; i++) {
        char *name = fmt ("%.*s", (int)strcspn (environ[i], "="), environ[i]);
        if (!contains ("DEBIAN_HAS_FRONTEND DEBIAN_FRONTEND DEBIAN_PRIORITY DEBCONF_READFD DEBCONF_WRITEFD APT_LISTCHANGES_FRONTEND", name))
            env[k++] = environ[i];
    }
    env[k++] = "DEBIAN_FRONTEND=passthrough";
    env[k++] = "DEBCONF_READFD=5";
    env[k++] = "DEBCONF_WRITEFD=6";
    env[k++] = "APT_LISTCHANGES_FRONTEND=none";
    env[k++] = fmt ("DEBIAN_PRIORITY=%s", level);
    bos_pipe_as_given ();
    bos_exec_program (args[0], args, env, 1);
    _exit (errno == ENOENT ? 127 : 126);
}

static int
apt_run (int ac, char **av)
{
    progress_request ("PROGRESS INFO debconf-apt-progress/preparing");
    char *level = progress_request ("GET debconf/priority");
    word (&level);
    if (!ac) return 2;
    int statfd[2], req[2], res[2];
    if (pipe2 (statfd, O_CLOEXEC) || pipe2 (req, O_CLOEXEC) || pipe2 (res, O_CLOEXEC)) return 1;
    pid_t child = fork ();
    if (child < 0) return 1;
    if (!child) apt_exec (ac, av, statfd[1], res[0], req[1], level);
    close (statfd[1]); close (req[1]); close (res[0]);
    struct pollfd p[2] = { {statfd[0], POLLIN, 0}, {req[0], POLLIN, 0} };
    char *lines[2] = { allocmem (LIMIT+1), allocmem (LIMIT+1) };
    size_t used[2] = {0};
    while (p[0].fd >= 0 || p[1].fd >= 0) {
        if (poll (p, 2, -1) < 0) {
            if (errno == EINTR) continue;
            break;
        }
        for (int i = 0; i < 2; i++) if (p[i].revents) {
            char buf[4096];
            ssize_t got = read (p[i].fd, buf, sizeof buf);
            if (got < 0 && errno == EINTR) continue;
            if (got <= 0) { close (p[i].fd); p[i].fd = -1; continue; }
            for (ssize_t j = 0; j < got; j++) {
                if (buf[j] == '\n') {
                    lines[i][used[i]] = 0;
                    if (i) {
                        char *response = progress_request (lines[i]);
                        if (dprintf (res[1], "%s\n", response) < 0) break;
                    } else progress_update (lines[i]);
                    used[i] = 0;
                } else if (used[i] < LIMIT) lines[i][used[i]++] = buf[j];
                else finish (1);
            }
        }
    }
    close (res[1]);
    return child_status (child);
}

static void
apt_progress (int ac, char **av)
{
    int config = 0, start = 0, stop = 0, range = 0;
    while (ac && **av == '-') {
        char *opt = *av++;
        ac--;
        if (eq (opt, "--")) break;
        while (*opt == '-') opt++;
        char *arg = strchr (opt, '=');
        if (arg) *arg++ = 0;
        if (eq (opt, "config")) config = 1;
        else if (eq (opt, "start")) start = 1;
        else if (eq (opt, "stop")) stop = 1;
        else if (eq (opt, "logstderr")) log_stderr = 1;
        else if (contains ("from to logfile", opt)) {
            if (!arg && ac) { arg = *av++; ac--; }
            if (!arg) { debian_fallback (); finish (2); }
            if (eq (opt, "logfile")) progress_log = arg;
            else {
                long n = strtol (arg, NULL, 10);
                if (n < 0 || n > 100) { debian_fallback (); finish (2); }
                range = 1;
                if (eq (opt, "from")) range_from = n;
                else range_to = n;
            }
        } else {
            debian_fallback ();
            fprintf (stderr, "Unknown option: %s\nUnknown option: %s\n", opt, opt);
            finish (2);
        }
    }
    if (config + start + stop > 1) {
        fprintf (stderr, "/usr/bin/debconf-apt-progress: must use only one of --config, --start, or --stop\n");
        finish (255);
    }
    if (config) {
        puts ("DEBCONF_APT_PROGRESS_DB_REPLACE=\"$DEBCONF_DB_REPLACE\"\n"
              "DEBCONF_APT_PROGRESS_DB_OVERRIDE=\"$DEBCONF_DB_OVERRIDE\"\n"
              "export DEBCONF_APT_PROGRESS_DB_REPLACE DEBCONF_APT_PROGRESS_DB_OVERRIDE\n"
              "DEBCONF_DB_REPLACE=configdb\nDEBCONF_DB_OVERRIDE='Pipe{infd:none outfd:none}'\n"
              "export DEBCONF_DB_REPLACE DEBCONF_DB_OVERRIDE");
        finish (0);
    }
    progress_parent = getenv ("DEBIAN_HAS_FRONTEND") != NULL;
    if (!progress_parent) {
        /* Debian can also negotiate media changes, cancellation and an
           independent frontend with the package manager. */
        debian_fallback ();
        configure ();
        load (questions, 1);
        load (templates, 1);
    }
    if (start || (!stop && !range)) {
        progress_request (fmt ("PROGRESS START %d %d debconf-apt-progress/title", range_from, range_to));
        progress_request ("PROGRESS INFO debconf-apt-progress/preparing");
    }
    int rc = 0;
    if (!start && !stop) {
        rc = apt_run (ac, av);
        progress_request (fmt ("PROGRESS SET %d", range_to));
    }
    if (stop || (!start && !range)) progress_request ("PROGRESS STOP");
    if (!progress_parent) for (Db *d = drivers; d; d = d->next) save (d);
    finish (rc);
}

static void
debconf_main (int ac, char **av)
{
    prog = av[0];
    char *debug = getenv ("DEBCONF_DEBUG");
    debug_enabled = debug && *debug && !regcomp (&debug_pattern, debug, REG_EXTENDED | REG_NOSUB);
    original = allocmem ((ac+1) * sizeof *original);
    for (int i = 0; i < ac; i++) original[i] = fmt ("%s", av[i]);
    av++;
    if (eq (prog, "debconf-apt-progress")) apt_progress (ac-1, av);
    ac = options (ac-1, av);
    /* Hand off before opening a database or consuming stdin. Postinst
       processing can enqueue dpkg triggers and requires dpkg's full
       script environment. Apt mode needs apt-extracttemplates batching. */
    if (eq (prog, "dpkg-preconfigure") && (apt || ac > 1)) debian_fallback ();
    if (eq (prog, "dpkg-reconfigure")) {
        const char *dir = getenv ("DPKG_ADMINDIR");
        if (!dir || !*dir) dir = "/var/lib/dpkg";
        for (int i = 0; i < ac; i++) {
            if (strchr (av[i], '/') || strchr (av[i], ':') ||
                !access (fmt ("%s/info/%s.postinst", dir, av[i]), F_OK) ||
                !access (fmt ("%s/info/%s.triggers", dir, av[i]), F_OK))
                debian_fallback ();
        }
    }
    char *env_frontend = getenv ("DEBIAN_FRONTEND");
    if (env_frontend && *env_frontend) frontend = env_frontend;
    int rc = 0;
    if (eq (prog, "dpkg-reconfigure") && geteuid ()) {
        fprintf (stderr, "/usr/sbin/dpkg-reconfigure must be run as root\n");
        finish (1);
    }
    if (eq (prog, "debconf-escape")) { bos_pipe_as_given (); stream_escape (); }
    if (eq (prog, "debconf") && !ac) {
        fprintf (stderr, "Usage: debconf [options] command [args]\n");
        finish (255);
    }
    int show = eq (prog, "debconf-show"), dump = eq (prog, "debconf-get-selections");
    int copy = eq (prog, "debconf-copydb"), files = eq (prog, "debconf-loadtemplate");
    int set = eq (prog, "debconf-set-selections");
    if ((show && !ac && !listowners && !listdbs) || (copy && ac != 2) || (files && ac < 2)) usage ();
    if (dump && ac && eq (av[0], "--installer")) installer = 1;
    if (installer) installer_databases ();
    else configure ();
    if (!copy && !files && !set && !show && !dump) {
        /* Use Debian's full widget and editor implementations where
           available (navigation, validation and multi-page layouts). */
        int native = frontend && (!strcasecmp (frontend, "teletype") ||
                                    !strcasecmp (frontend, "noninteractive"));
        if (!native && !getenv ("DEBCONF_DEBUG") &&
            (isatty (0) || (frontend && !strcasecmp (frontend, "editor")) ||
             (frontend && strcasecmp (frontend, "dialog") && strcasecmp (frontend, "readline"))))
            debian_fallback ();
    }
    if (copy) copydb (av);
    else {
        load (questions, !show && !dump);
        load (templates, !show && !dump);
        if (show || dump) {
            bos_pipe_as_given ();
            display (ac, av, dump);
        } else if (set) {
            if (!ac) rc = selections (stdin);
            for (int i = 0; i < ac; i++) {
                FILE *f = eq (av[i], "-") ? stdin : fopen (av[i], "r");
                if (!f) {
                    fprintf (stderr, "%s at /usr/bin/debconf-set-selections line 122.\n", strerror (errno));
                    continue;
                }
                rc |= selections (f);
                if (f != stdin) fclose (f);
            }
        } else if (files) {
            for (int i = 1; i < ac; i++) {
                int err = load_templates (av[i], av[0]);
                if (err) {
                    fprintf (stderr, "%s: %s at /usr/share/perl5/Debconf/Template.pm line 114.\n", av[i], strerror (err));
                    finish (err);
                }
            }
        } else {
            init_frontend ();
            if (eq (prog, "debconf-communicate")) {
                if (ac) owner = av[0];
                rc = communicate (stdin, stdout, 0);
            } else if (eq (prog, "debconf")) rc = run_module (av);
            else rc = packages (ac, av);
        }
    }
    for (Item *i = asked; i; i = i->next) {
        Item *q = question (i->key);
        if (q) {
            change_member (q, "Flags", "seen", 1);
            locate (questions, q->key, "")->dirty = 1;
        }
    }
    if (!check) {
        /* Publish new templates before referring to them from answers. */
        if (templates && templates->dirty) save (templates);
        if (questions && questions != templates) save (questions);
        for (Db *d = drivers; d; d = d->next)
            if (d != questions && (d != templates || !d->dirty)) save (d);
    }
    finish (rc);
}

int
bos_debconf (WORD_LIST *list)
{
    return bos_run_apart (list, debconf_main);
}

int
debconf_builtin (WORD_LIST *list)
{
    return bos_debconf (list);
}

char *debconf_doc[] = { "Run a command with a debconf frontend on its standard streams.", NULL };
struct builtin debconf_struct = {
    "debconf", debconf_builtin, BUILTIN_ENABLED, debconf_doc,
    "debconf [options] command [args]", 0
};
