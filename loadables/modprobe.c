/* SPDX-License-Identifier: MIT */
/* modprobe: put a module and what it needs into the kernel, or take it out, as
   kmod 34 does. Written from the manual pages modprobe(8) and modprobe.d(5) and
   from observed behaviour; the indexes are read by common/kmod-files.h and the
   kernel is asked by common/kmod-change.h.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#include <config.h>

#include "loadables.h"

#include <fnmatch.h>
#include <sys/utsname.h>
#include <sys/wait.h>

#include "bos-gnu-help.h"
#include "gnu-longopt.h"
#include "kmod-change.h"
#include "run-apart.h"

static struct
{
    int all, dry, show, verbose, first_time, no_commands, blacklist, holders, flags;
    unsigned long wait;
} mp;

static char *mp_dir;            /* .../lib/modules/VERSION */
static char *mp_options;        /* MODPROBE_OPTIONS for the commands that we run */

/* What stops everything, unless there are more modules to look at (-a). */
static void __attribute__ ((format (printf, 1, 2)))
mp_fatal (const char *format, ...)
{
    char text[PATH_MAX + 300];
    va_list args;

    va_start (args, format);
    vsnprintf (text, sizeof text, format, args);
    va_end (args);
    kc_say (mp.all ? "WARNING" : "FATAL", "%s", text);
    if (!mp.all)
    {
        fflush (stdout);
        _exit (1);
    }
}

/* ---- modprobe.d ---- */

struct mp_pair { char *name, *value; };
struct mp_pairs { struct mp_pair *v; size_t n; };
struct mp_soft { char *name; struct kf_strings before, after; };

static struct
{
    struct kf_strings blacklist;
    struct mp_pairs alias, install, remove, options, weak;
    struct mp_soft *soft;
    size_t softs;
} mp_conf;

static void
mp_pair (struct mp_pairs *l, char *name, const char *value)
{
    l->v = kf_alloc (l->v, (l->n + 1) * sizeof *l->v);
    l->v[l->n].name = name;
    l->v[l->n++].value = kf_copy (value, strlen (value));
}

/* The next word at *P, which goes behind it and one blank. */
static char *
mp_token (char **p)
{
    char *start = *p + strspn (*p, " \t"), *end = start + strcspn (start, " \t");

    *p = *end ? end + 1 : end;
    *end = '\0';
    return start;
}

/* `pre: A B post: C' */
static void
mp_soft (char *name, char *rest)
{
    struct mp_soft s = { name, { 0 }, { 0 } };
    struct kf_strings *to = NULL;
    char *word;

    while (*(word = mp_token (&rest)))
        if (strcmp (word, "pre:") == 0)
            to = &s.before;
        else if (strcmp (word, "post:") == 0)
            to = &s.after;
        else if (to)
            kf_strings_add (to, word, strlen (word));
    mp_conf.soft = kf_alloc (mp_conf.soft, (mp_conf.softs + 1) * sizeof s);
    mp_conf.soft[mp_conf.softs++] = s;
}

/* One line; 0 when it says nothing that we know. */
static int
mp_line (char *line, const char *path)
{
    char *command = mp_token (&line), *name;

    if (*command == '\0')
        return 1;
    if (strcmp (command, "include") == 0 || strcmp (command, "config") == 0)
    {
        fprintf (stderr, "libkmod: ERROR: kmod_config_parse: %s: command %s is deprecated and not parsed anymore\n", path, command);
        return 1;
    }
    name = kf_alias_key (mp_token (&line));
    if (name == NULL || *name == '\0')
        return 0;
    if (strcmp (command, "blacklist") == 0)
        kf_strings_add (&mp_conf.blacklist, name, strlen (name));
    else if (*line == '\0')
        return 0;
    else if (strcmp (command, "alias") == 0)
    {
        char *module = kf_alias_key (mp_token (&line));

        if (module == NULL || *module == '\0')
            return 0;
        mp_pair (&mp_conf.alias, name, module);
    }
    else if (strcmp (command, "install") == 0)
        mp_pair (&mp_conf.install, name, line);
    else if (strcmp (command, "remove") == 0)
        mp_pair (&mp_conf.remove, name, line);
    else if (strcmp (command, "options") == 0)
    {
        for (char *p = line; *p; p++)
            if (*p == '\t')
                *p = ' ';
        mp_pair (&mp_conf.options, name, line);
    }
    else if (strcmp (command, "softdep") == 0)
        mp_soft (name, line);
    else if (strcmp (command, "weakdep") == 0)
        mp_pair (&mp_conf.weak, name, line);
    else
        return 0;
    return 1;
}

/* A backslash takes away the meaning of the character behind it; at the end of
   a line it makes the next one part of it. */
static void
mp_file (const char *path)
{
    FILE *in = fopen (path, "re");
    struct kf_text line = { 0 };
    unsigned number = 1;
    int c;

    if (in == NULL)
        return;
    kf_text_add (&line, "", 0);
    do
    {
        char letter = (char) (c = getc (in));

        if (c == '\\')
        {
            letter = (char) (c = getc (in));
            if (c == '\n')
                number++;
            else if (c != EOF)
                kf_text_add (&line, &letter, 1);
            if (c != EOF)
                continue;
        }
        if (c != '\n' && c != EOF)
        {
            kf_text_add (&line, &letter, 1);
            continue;
        }
        if (line.p[0] != '#')
        {
            const char *start = line.p + strspn (line.p, " \t");
            char *word = kf_copy (start, strcspn (start, " \t"));

            if (!mp_line (line.p, path))
                fprintf (stderr, "libkmod: ERROR: kmod_config_parse: %s line %u: ignoring bad line starting with '%s'\n",
                         path, number, word);
            free (word);
        }
        number++;
        line.n = 0;
        line.p[0] = '\0';
    }
    while (c != EOF);
    free (line.p);
    fclose (in);
}

static int
mp_by_name (const void *a, const void *b)
{
    return strcmp (((const struct mp_pair *) a)->name, ((const struct mp_pair *) b)->name);
}

/* Take PATH, or the .conf files in it, unless there is one of that name. */
static void
mp_place (struct mp_pairs *files, const char *path)
{
    struct stat st;
    struct dirent *e;
    DIR *d;

    if (stat (path, &st) < 0)
        return;
    if (!S_ISDIR (st.st_mode))
    {
        const char *base = strrchr (path, '/');

        base = base ? base + 1 : path;
        for (size_t i = 0; i < files->n; i++)
            if (strcmp (files->v[i].name, base) == 0)
                return;
        mp_pair (files, kf_copy (base, strlen (base)), path);
        return;
    }
    d = opendir (path);
    if (d == NULL)
        return;
    while ((e = readdir (d)))
    {
        size_t n = strlen (e->d_name);
        char *file;
        int known = 0;

        if (e->d_name[0] == '.' || n < 6 || strcmp (e->d_name + n - 5, ".conf"))
            continue;
        for (size_t i = 0; i < files->n; i++)
            known |= strcmp (files->v[i].name, e->d_name) == 0;
        file = kf_join (path, "/", e->d_name);
        if (stat (file, &st) < 0)
            fprintf (stderr, "libkmod: ERROR: conf_files_filter_out: Cannot stat directory entry: %s\n", file);
        else if (S_ISDIR (st.st_mode))
            fprintf (stderr, "libkmod: ERROR: conf_files_filter_out: Directories inside directories are not supported: %s\n", file);
        else if (!known)
            mp_pair (files, kf_copy (e->d_name, n), file);
        free (file);
    }
    closedir (d);
}

/* `MODULE.NAME=VALUE' and `modprobe.blacklist=A,B' of the kernel's command line. */
static void
mp_kernel_line (void)
{
    char line[8192], *p = line, *out, *start, *dot, *equal;
    FILE *in = fopen ("/proc/cmdline", "re");
    size_t n = in ? fread (line, 1, sizeof line - 1, in) : 0;

    if (in)
        fclose (in);
    line[n] = '\0';
    while (*(p += strspn (p, " \t\n")))
    {
        int quoted = 0;

        for (start = p; *p && (quoted || !strchr (" \t\n", *p)); p++)
            if (*p == '"')
                quoted = !quoted;
        if (*start == '"')      /* "NAME=A B" is NAME="A B" */
        {
            out = kf_copy (start + 1, (size_t) (p - start - 1));
            out[strcspn (out, "\"")] = '\0';
            equal = strchr (out, '=');
            if (equal)
                out = kf_join (kf_copy (out, (size_t) (equal + 1 - out)), "\"", kf_join (equal + 1, "\"", ""));
        }
        else
            out = kf_copy (start, (size_t) (p - start));
        equal = strchr (out, '=');
        dot = strchr (out, '.');
        if (dot == NULL || (equal && equal < dot))
            continue;
        *dot++ = '\0';
        if (strcmp (out, "modprobe") == 0 && strncmp (dot, "blacklist=", 10) == 0)
        {
            for (char *name = strtok (dot + 10, ","); name; name = strtok (NULL, ","))
                kf_strings_add (&mp_conf.blacklist, name, strlen (name));
            continue;
        }
        for (char *c = out; *c; c++)
            if (*c == '-')
                *c = '_';
        mp_pair (&mp_conf.options, out, dot);
    }
}

static void
mp_configure (const struct kf_strings *places)
{
    static const char *const usual[] = { "/etc/modprobe.d", "/run/modprobe.d", "/usr/local/lib/modprobe.d",
                                         "/usr/lib/modprobe.d", "/lib/modprobe.d" };
    struct mp_pairs files = { 0 };

    if (places->n)
        for (size_t i = 0; i < places->n; i++)
            mp_place (&files, places->v[i]);
    else
        for (size_t i = 0; i < sizeof usual / sizeof *usual; i++)
            mp_place (&files, usual[i]);
    if (files.n)
        qsort (files.v, files.n, sizeof *files.v, mp_by_name);
    for (size_t i = 0; i < files.n; i++)
        mp_file (files.v[i].value);
    mp_kernel_line ();
    mp_file (kf_join (mp_dir, "/", "modules.softdep"));
    mp_file (kf_join (mp_dir, "/", "modules.weakdep"));
}

static const char *
mp_value (const struct mp_pairs *l, const char *name)
{
    for (size_t i = 0; i < l->n; i++)
        if (strcmp (l->v[i].name, name) == 0)
            return l->v[i].value;
    return NULL;
}

/* ---- showing it all ---- */

static void
mp_show_pairs (const char *what, const struct mp_pairs *l)
{
    for (size_t i = 0; i < l->n; i++)
        printf ("%s %s %s\n", what, l->v[i].name, l->v[i].value);
}

/* Every key below a node with its values. */
static void
mp_show_node (struct kf_index *x, uint32_t where, struct kf_text *t, int depth)
{
    struct kf_values l = { 0 };
    struct kf_node n;
    size_t length = t->n;

    if (depth > 4000 || !kf_node (x, where, &n))
        return;
    kf_text_add (t, n.prefix, strlen (n.prefix));
    kf_take (x, &n, &l);
    for (size_t i = 0; i < l.n; i++)
    {
        printf ("alias %s %s\n", t->p, l.v[i].text);
        free (l.v[i].text);
    }
    free (l.v);
    for (unsigned c = n.first; c <= n.last; c++)
    {
        uint32_t next = kf_child (x, &n, c);
        char letter = (char) c;

        if (next == 0 || (next & KF_NODE_AT) <= (where & KF_NODE_AT))
            continue;
        kf_text_add (t, &letter, 1);
        mp_show_node (x, next, t, depth + 1);
        t->n--;
        t->p[t->n] = '\0';
    }
    t->n = length;
    t->p[length] = '\0';
}

static void
mp_show_words (const char *title, const struct kf_strings *l)
{
    if (l->n)
        fputs (title, stdout);
    for (size_t i = 0; i < l->n; i++)
        printf ("%s%s", i ? " " : "", l->v[i]);
}

static void
mp_show_configuration (void)
{
    static const char *const indexes[] = { "modules.alias.bin", "modules.symbols.bin" };

    for (size_t i = 0; i < mp_conf.blacklist.n; i++)
        printf ("blacklist %s\n", mp_conf.blacklist.v[i]);
    mp_show_pairs ("install", &mp_conf.install);
    mp_show_pairs ("remove", &mp_conf.remove);
    mp_show_pairs ("alias", &mp_conf.alias);
    mp_show_pairs ("options", &mp_conf.options);
    for (size_t i = 0; i < mp_conf.softs; i++)
    {
        printf ("softdep %s ", mp_conf.soft[i].name);
        mp_show_words ("pre: ", &mp_conf.soft[i].before);
        mp_show_words ("post: ", &mp_conf.soft[i].after);
        putchar ('\n');
    }
    mp_show_pairs ("weakdep", &mp_conf.weak);
    puts ("\n# End of configuration files. Dumping indexes now:\n");
    for (size_t i = 0; i < 2; i++)
    {
        struct kf_index x;
        struct kf_text t = { 0 };

        if (!kf_index_open (mp_dir, indexes[i], &x))
            continue;
        kf_text_add (&t, "", 0);
        mp_show_node (&x, (uint32_t) kf_number (&x.file, 8, 4), &t, 0);
        free (t.p);
        kf_close (&x.file);
    }
}

/* ---- modules ---- */

struct mp_module
{
    char *name, *alias, *path;  /* ALIAS: what it was found by, when not its name */
    int builtin, seen;
    struct mp_module *next;
};
struct mp_list { struct mp_module **v; size_t n; };

static struct mp_module *mp_modules;

/* The one module of this NAME and ALIAS. */
static struct mp_module *
mp_module (const char *name, const char *alias)
{
    struct mp_module *m;

    for (m = mp_modules; m; m = m->next)
        if (strcmp (m->name, name) == 0 && (alias ? m->alias && strcmp (m->alias, alias) == 0 : m->alias == NULL))
            return m;
    m = kf_alloc (NULL, sizeof *m);
    memset (m, 0, sizeof *m);
    m->name = kf_copy (name, strlen (name));
    m->alias = alias ? kf_copy (alias, strlen (alias)) : NULL;
    m->next = mp_modules;
    return mp_modules = m;
}

static void
mp_add (struct mp_list *l, struct mp_module *m)
{
    l->v = kf_alloc (l->v, (l->n + 1) * sizeof *l->v);
    l->v[l->n++] = m;
}

/* The values of KEY in the index NAME, which is read once. */
static struct kf_values
mp_look_up (const char *name, const char *key, int patterns)
{
    static struct { const char *name; int open; struct kf_index x; } known[8];
    struct kf_values l = { 0 };
    size_t i;

    for (i = 0; known[i].name && strcmp (known[i].name, name); i++)
        ;
    if (known[i].name == NULL)
    {
        known[i].name = name;
        known[i].open = kf_index_open (mp_dir, name, &known[i].x);
    }
    if (known[i].open)
    {
        known[i].x.steps = (long) known[i].x.file.size + 1000;
        kf_search (&known[i].x, key, patterns, &l);
    }
    return l;
}

static char *
mp_path (const char *text)
{
    return text[0] == '/' ? kf_copy (text, strlen (text)) : kf_join (mp_dir, "/", text);
}

/* The line of M in modules.dep: its file and, in LIST, what it needs, as it is
   to be loaded. */
static void
mp_needs (struct mp_module *m, struct mp_list *list)
{
    struct kf_values l = mp_look_up ("modules.dep.bin", m->name, 0);
    struct kf_strings words = { 0 };
    char *p;

    if (l.n == 0)
        return;
    p = strchr (l.v[0].text, ':');
    if (p == NULL)
        return;
    *p++ = '\0';
    if (m->path == NULL)
        m->path = mp_path (l.v[0].text);
    if (list == NULL)
        return;
    for (char *word; *(word = mp_token (&p));)
        kf_strings_add (&words, word, strlen (word));
    for (size_t i = words.n; i-- > 0;)
    {
        struct mp_module *needed = mp_module (kf_module_name (words.v[i]), NULL);

        if (needed->path == NULL)
            needed->path = mp_path (words.v[i]);
        mp_add (list, needed);
    }
}

static void
mp_found (struct mp_list *l, const char *name, const char *alias)
{
    struct mp_module *m = mp_module (name, alias);

    mp_needs (m, NULL);
    m->builtin = m->path == NULL && mp_look_up ("modules.builtin.bin", name, 0).n > 0;
    mp_add (l, m);
}

/* The modules that GIVEN stands for. */
static struct mp_list
mp_find (const char *given)
{
    static const struct { const char *index; int patterns; } places[] = {
        { "modules.alias.bin", 1 }, { "modules.builtin.alias.bin", 1 }
    };
    struct mp_list l = { 0 };
    struct kf_values found;
    char *key = kf_alias_key (given);

    if (key == NULL || *key == '\0')
        return l;
    for (size_t i = 0; i < mp_conf.alias.n; i++)
        if (fnmatch (mp_conf.alias.v[i].name, key, 0) == 0)
            mp_found (&l, mp_conf.alias.v[i].value, mp_conf.alias.v[i].name);
    if (l.n)
        return l;
    if (mp_value (&mp_conf.install, key) || mp_value (&mp_conf.remove, key)
        || mp_look_up ("modules.dep.bin", key, 0).n)
    {
        mp_found (&l, key, NULL);
        return l;
    }
    if (strncmp (key, "symbol:", 7) == 0)
    {
        found = mp_look_up ("modules.symbols.bin", key, 0);
        for (size_t i = 0; i < found.n; i++)
            mp_found (&l, found.v[i].text, key);
    }
    for (size_t p = 0; p < 2 && l.n == 0; p++)
    {
        found = mp_look_up (places[p].index, key, places[p].patterns);
        for (size_t i = 0; i < found.n; i++)
            mp_found (&l, found.v[i].text, key);
    }
    if (l.n == 0 && mp_look_up ("modules.builtin.bin", key, 0).n)
        mp_found (&l, key, NULL);
    return l;
}

static const struct mp_soft *
mp_soft_of (const struct mp_module *m)
{
    for (size_t i = 0; i < mp_conf.softs; i++)
        if (strcmp (mp_conf.soft[i].name, m->name) == 0)
            return &mp_conf.soft[i];
    return NULL;
}

static int
mp_unwanted (const struct mp_module *m)
{
    if (!mp.blacklist && m->alias == NULL)
        return 0;
    for (size_t i = 0; i < mp_conf.blacklist.n; i++)
        if (strcmp (mp_conf.blacklist.v[i], m->name) == 0)
            return 1;
    return 0;
}

/* ---- commands of install and remove ---- */

/* Set NAME for the program that this process becomes. The setenv of the shell
   would set one of its own variables. */
static void
mp_give (const char *name, const char *value)
{
    extern char **environ;
    size_t n = 0, length = strlen (name);
    char **fresh;

    while (environ[n])
        n++;
    fresh = kf_alloc (NULL, (n + 2) * sizeof *fresh);
    n = 0;
    for (char **e = environ; *e; e++)
        if (strncmp (*e, name, length) || (*e)[length] != '=')
            fresh[n++] = *e;
    fresh[n++] = kf_join (name, "=", value);
    fresh[n] = NULL;
    environ = fresh;
}

/* COMMAND with OPTIONS in the place of $CMDLINE_OPTS. */
static char *
mp_with_options (const char *command, const char *options)
{
    char *whole = kf_copy ("", 0);
    const char *at;

    for (; (at = strstr (command, "$CMDLINE_OPTS")); command = at + strlen ("$CMDLINE_OPTS"))
        whole = kf_join (whole, kf_copy (command, (size_t) (at - command)), options);
    return kf_join (whole, command, "");
}

/* Run COMMAND with the shell; its status, 0 when a signal ended it. */
static int
mp_run (const struct mp_module *m, const char *command)
{
    int status = 0;
    pid_t pid;

    pid = fork ();
    if (pid == 0)
    {
        mp_give ("MODPROBE_MODULE", m->name);
        if (mp_options)
            mp_give ("MODPROBE_OPTIONS", mp_options);
        signal (SIGPIPE, SIG_DFL);
        execl ("/bin/sh", "sh", "-c", command, (char *) NULL);
        execl ("/proc/self/exe", "sh", "-c", command, (char *) NULL);
        _exit (127);
    }
    if (pid < 0)
        return errno;
    while (waitpid (pid, &status, 0) < 0 && errno == EINTR)
        ;
    return WIFEXITED (status) ? WEXITSTATUS (status) : 0;
}

/* ---- loading ---- */

/* The options for M; with QUOTED as the kernel is to have them. */
static char *
mp_options_of (const struct mp_module *m, char *const *extra, int count, int quoted)
{
    char *own = NULL, *given = NULL;

    for (size_t i = 0; i < mp_conf.options.n; i++)
        if (strcmp (mp_conf.options.v[i].name, m->name) == 0
            || (m->alias && strcmp (mp_conf.options.v[i].name, m->alias) == 0))
            own = own ? kf_join (own, " ", mp_conf.options.v[i].value)
                : kf_copy (mp_conf.options.v[i].value, strlen (mp_conf.options.v[i].value));
    for (int i = 0; i < count; i++)
        given = kc_parameter (given, extra[i], quoted);
    return kf_join (own ? own : "", own ? " " : "", given ? given : "");
}

struct mp_step { struct mp_module *m; int required, main; };
struct mp_steps { struct mp_step *v; size_t n; };

static void mp_plan (struct mp_module *, struct mp_steps *, int, int);

static void
mp_plan_soft (const struct kf_strings *names, struct mp_steps *steps)
{
    for (size_t i = 0; i < names->n; i++)
    {
        struct mp_list l = mp_find (names->v[i]);

        for (size_t k = 0; k < l.n; k++)
            mp_plan (l.v[k], steps, 0, 0);
    }
}

/* M itself, between what its softdep line wants before and after it. */
static void
mp_plan_one (struct mp_module *m, struct mp_steps *steps, int required, int main_one)
{
    const struct mp_soft *s = main_one && mp.no_commands ? NULL : mp_soft_of (m);

    if (s)
        mp_plan_soft (&s->before, steps);
    steps->v = kf_alloc (steps->v, (steps->n + 1) * sizeof *steps->v);
    steps->v[steps->n++] = (struct mp_step) { m, required, main_one };
    if (s)
        mp_plan_soft (&s->after, steps);
}

static void
mp_plan (struct mp_module *m, struct mp_steps *steps, int required, int main_one)
{
    struct mp_list needs = { 0 };

    if (m->seen)
        return;
    m->seen = 1;
    mp_needs (m, &needs);
    for (size_t i = 0; i < needs.n; i++)
        mp_plan_one (needs.v[i], steps, required, 0);
    mp_plan_one (m, steps, required, main_one);
}

static int
mp_step (const struct mp_step *s, char *const *extra, int count)
{
    struct mp_module *m = s->m;
    const char *command = s->main && mp.no_commands ? NULL : mp_value (&mp_conf.install, m->name);
    char *options, *run;
    int code;

    if (m->builtin)
    {
        if (mp.show)
            printf ("builtin %s\n", m->name);
        return 0;
    }
    if (!mp.show && kc_state (m->name) == KC_LIVE)
        return 0;
    options = mp_options_of (m, extra, count, 1);
    if (command && mp_soft_of (m) == NULL)
    {
        if (mp.show || (mp.verbose && !kc_quiet))
            printf ("install %s %s\n", command, options);
        if (mp.dry)
            return 0;
        run = mp_with_options (command, mp_options_of (m, extra, count, 0));
        code = mp_run (m, run);
        if (code)
        {
            kc_say ("ERROR", "Error running install command '%s' for module %s: retcode %d", run, m->name, code);
            return EINVAL;
        }
        return 0;
    }
    if (m->path == NULL)
    {
        if (!mp.dry)
            kc_say ("ERROR", "could not find module by name='%s'", m->name);
        return mp.dry ? 0 : ENOENT;
    }
    if (mp.show || (mp.verbose && !kc_quiet))
        printf ("insmod %s %s\n", m->path, options);
    return mp.dry ? 0 : kc_insert (m->path, options, mp.flags);
}

/* Load M; whether that failed. */
static int
mp_insert (struct mp_module *m, char *const *extra, int count)
{
    struct mp_steps steps = { 0 };
    int wrong = 0;

    if (!mp.show && (m->builtin || kc_state (m->name) == KC_LIVE))
    {
        if (!mp.first_time)
            return 0;
        kc_say ("ERROR", "could not insert '%s': Module already in kernel", m->name);
        return 1;
    }
    for (struct mp_module *p = mp_modules; p; p = p->next)
        p->seen = 0;
    mp_plan (m, &steps, 1, 1);
    for (size_t i = 0; i < steps.n; i++)
    {
        wrong = mp_step (&steps.v[i], extra, steps.v[i].m == m ? count : 0);
        if (wrong == 0 || !steps.v[i].required || (wrong == EEXIST && !(mp.first_time && steps.v[i].main)))
            continue;
        kc_say ("ERROR", "could not insert '%s': %s", m->name,
                wrong == EEXIST ? "Module already in kernel"
                : wrong == ENOENT ? "Unknown symbol in module, or unknown parameter (see dmesg)" : strerror (wrong));
        free (steps.v);
        return 1;
    }
    free (steps.v);
    return 0;
}

/* ---- taking out ---- */

static int
mp_take_out (const struct mp_module *m, unsigned long wait)
{
    if (mp.verbose && !kc_quiet)
        printf ("rmmod %s\n", m->name);
    return mp.dry ? 0 : kc_delete (m->name, mp.flags != 0, wait);
}

/* Take M out with the modules that its softdep line names and those that it
   alone needed; whether that failed. A circle of softdep lines ends where a
   module comes up for the second time. */
static int
mp_remove (struct mp_module *m, int main_one, int holders)
{
    const struct mp_soft *s = main_one && mp.no_commands ? NULL : mp_soft_of (m);
    const char *command = main_one && mp.no_commands ? NULL : mp_value (&mp_conf.remove, m->name);
    struct mp_list l = { 0 };
    long users;

    if (command == NULL && m->builtin)
    {
        if (!main_one)
            return 0;
        mp_fatal ("Module %s is builtin.", m->name);
        return 1;
    }
    if (command == NULL && kc_state (m->name) == KC_ABSENT)
    {
        if (!mp.first_time)
            return 0;
        mp_fatal ("Module %s is not in kernel.", m->name);
        return 1;
    }
    if (m->seen)
        return 0;
    m->seen = 1;
    for (size_t i = s ? s->after.n : 0; i-- > 0;)
    {
        l = mp_find (s->after.v[i]);
        for (size_t k = 0; k < l.n; k++)
            mp_remove (l.v[k], 0, 0);
    }
    if (command)
    {
        command = mp_with_options (command, "");
        if (mp.verbose && !kc_quiet)
            printf ("remove %s\n", command);
        if (!mp.dry && mp_run (m, command))
        {
            mp_fatal ("Error running remove command for %s", m->name);
            return 1;
        }
    }
    else
    {
        if (holders)
        {
            struct kf_strings names = { 0 };

            kc_holders (m->name, &names);
            for (size_t i = names.n; i-- > 0;)
            {
                struct mp_module *user = mp_module (names.v[i], NULL);

                if (user != m && mp_remove (user, 0, 0))
                    return 1;
            }
        }
        if (mp.wait == 0 && kc_number (m->name, "refcnt", &users) == 0 && users > 0)
        {
            mp_fatal ("Module %s is in use.", m->name);
            return 1;
        }
        if (mp_take_out (m, mp.wait))
            return 1;
        l = (struct mp_list) { 0 };
        mp_needs (m, &l);
        for (size_t i = 0; i < l.n; i++)
            if (kc_state (l.v[i]->name) != KC_ABSENT && kc_number (l.v[i]->name, "refcnt", &users) == 0 && users == 0)
                mp_take_out (l.v[i], 0);
    }
    for (size_t i = s ? s->before.n : 0; i-- > 0;)
    {
        l = mp_find (s->before.v[i]);
        for (size_t k = 0; k < l.n; k++)
            mp_remove (l.v[k], 0, 0);
    }
    return 0;
}

/* ---- what a file says ---- */

/* The versions that the module in PATH wants or, with GIVES, has to give. */
static int
mp_show_versions (const char *path, int gives)
{
    const char *what = gives ? "symbols" : "modversions";
    struct kf_symbols own = { 0 }, needs = { 0 };
    struct kf_section s;
    struct kf_file f = { 0 };
    struct stat st;
    int wrong;

    if (stat (path, &st) < 0)
    {
        mp_fatal ("Module %s not found.", path);
        return 1;
    }
    wrong = kf_open (path, &f);
    if (wrong == 0 && gives)
    {
        kf_symbols (&f, &own, &needs);
        for (size_t i = 0; i < own.n; i++)
            printf ("0x%08llx\t%s\n", (unsigned long long) own.v[i].crc, own.v[i].name);
        wrong = own.n ? 0 : ENODATA;
    }
    else if (wrong == 0 && (wrong = kf_find (&f, "__versions", &s)) == 0)
    {
        unsigned wide = f.wide ? 8 : 4;

        for (uint64_t at = 0; at + 64 <= s.size; at += 64)
        {
            const char *name = (const char *) f.data + s.at + at + wide;

            printf ("0x%08llx\t%.*s\n", (unsigned long long) kf_number (&f, s.at + at, (int) wide),
                    (int) strnlen (name, 64 - wide), name);
        }
        wrong = s.size >= 64 ? 0 : ENODATA;
    }
    if (wrong)
        mp_fatal ("could not get %s of %s: %s", what, path, strerror (wrong));
    kf_close (&f);
    return wrong != 0;
}

/* ---- the command ---- */

/* The words of MODPROBE_OPTIONS go before those of the command line. */
static WORD_LIST *
mp_environment (WORD_LIST *words)
{
    const char *p = getenv ("MODPROBE_OPTIONS");
    struct kf_strings l = { 0 };

    while (p && *(p += strspn (p, " \t")))
    {
        struct kf_text word = { 0 };

        kf_text_add (&word, "", 0);
        while (*p && *p != ' ' && *p != '\t')
        {
            const char *close = *p == '\'' || *p == '"' ? strchr (p + 1, *p) : NULL;

            if (close)
            {
                kf_text_add (&word, p + 1, (size_t) (close - p - 1));
                p = close + 1;
            }
            else if (*p == '\'' || *p == '"')   /* it stands for itself, and so does the rest */
            {
                kf_text_add (&word, p, strlen (p));
                p += strlen (p);
            }
            else
                kf_text_add (&word, p++, 1);
        }
        kf_strings_add (&l, word.p, word.n);
        free (word.p);
    }
    for (size_t i = l.n; i-- > 0;)
        words = make_word_list (make_word (l.v[i]), words);
    return words;
}

/* The commands that we run get this option too. */
static void
mp_pass_on (const char *option, const char *value)
{
    mp_options = mp_options && *mp_options ? kf_join (mp_options, " ", option) : kf_copy (option, strlen (option));
    if (value)
        mp_options = kf_join (mp_options, " ", value);
}

/* The modules for GIVEN: a file with a path, a name or an alias. */
static struct mp_list
mp_given (const char *given)
{
    struct mp_list l = { 0 };
    struct mp_module *m;
    struct stat st;

    if (given[0] != '/' && strncmp (given, "./", 2))
    {
        l = mp_find (given);
        if (l.n == 0)
            mp_fatal ("Module %s not found in directory %s", given, mp_dir);
        return l;
    }
    if (stat (given, &st) < 0)
    {
        mp_fatal ("Failed to get module from path %s: %s", given, strerror (errno));
        return l;
    }
    m = mp_module (kf_module_name (given), NULL);
    m->path = kf_absolute (given);
    mp_add (&l, m);
    return l;
}

enum { MP_SHOW_CONFIG = 256, MP_VERSIONS, MP_EXPORTS, MP_FIRST, MP_HOLDERS, MP_NO_VERSIONS, MP_NO_MAGIC };

static void
mp_main (int argc, char **argv)
{
    static const struct bos_longopt longs[] = {
        { "all", BOS_NO_ARG, 'a' }, { "remove", BOS_NO_ARG, 'r' }, { "remove-dependencies", BOS_NO_ARG, MP_HOLDERS },
        { "remove-holders", BOS_NO_ARG, MP_HOLDERS }, { "wait", BOS_REQ_ARG, 'w' },
        { "resolve-alias", BOS_NO_ARG, 'R' }, { "first-time", BOS_NO_ARG, MP_FIRST },
        { "ignore-install", BOS_NO_ARG, 'i' }, { "ignore-remove", BOS_NO_ARG, 'i' },
        { "use-blacklist", BOS_NO_ARG, 'b' }, { "force", BOS_NO_ARG, 'f' },
        { "force-modversion", BOS_NO_ARG, MP_NO_VERSIONS }, { "force-vermagic", BOS_NO_ARG, MP_NO_MAGIC },
        { "show-depends", BOS_NO_ARG, 'D' }, { "showconfig", BOS_NO_ARG, 'c' }, { "show-config", BOS_NO_ARG, 'c' },
        { "show-modversions", BOS_NO_ARG, MP_VERSIONS }, { "dump-modversions", BOS_NO_ARG, MP_VERSIONS },
        { "show-exports", BOS_NO_ARG, MP_EXPORTS }, { "dry-run", BOS_NO_ARG, 'n' }, { "show", BOS_NO_ARG, 'n' },
        { "config", BOS_REQ_ARG, 'C' }, { "dirname", BOS_REQ_ARG, 'd' }, { "set-version", BOS_REQ_ARG, 'S' },
        { "syslog", BOS_NO_ARG, 's' }, { "quiet", BOS_NO_ARG, 'q' }, { "verbose", BOS_NO_ARG, 'v' },
        { "version", BOS_NO_ARG, 'V' }, { "help", BOS_NO_ARG, 'h' }, { NULL, 0, 0 }
    };
    struct kf_strings places = { 0 };
    struct utsname u;
    WORD_LIST *words = NULL;
    const char *root = "", *release = NULL;
    char *end;
    bos_getopt g;
    int c, taking = 0, resolve = 0, configuration = 0, versions = 0, quiet = 0, failed = 0;

    bos_pipe_as_given ();
    for (int i = argc - 1; i > 0; i--)
        words = make_word_list (make_word (argv[i]), words);
    words = mp_environment (words);
    if (getenv ("MODPROBE_OPTIONS"))
        mp_options = kf_copy (getenv ("MODPROBE_OPTIONS"), strlen (getenv ("MODPROBE_OPTIONS")));
    bos_getopt_init (&g, "modprobe", "arw:RibfDcnC:d:S:sqvVh", longs, words);
    g.no_hint = 1;
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c)
        {
        case 'a': mp.all = 1; break;
        case 'r': taking = 1; break;
        case MP_HOLDERS: mp.holders = 1; break;
        case 'w':
            errno = 0;
            mp.wait = strtoul (g.optarg, &end, 0);
            if (end == g.optarg || *end || errno)
            {
                kc_say ("ERROR", "unexpected wait value '%s'.", g.optarg);
                failed = 1;
                goto out;
            }
            break;
        case 'R': resolve = 1; break;
        case MP_FIRST: mp.first_time = 1; break;
        case 'i': mp.no_commands = 1; break;
        case 'b': mp.blacklist = 1; break;
        case 'f': mp.flags |= KC_VERSIONS | KC_MAGIC; break;
        case MP_NO_VERSIONS: mp.flags |= KC_VERSIONS; break;
        case MP_NO_MAGIC: mp.flags |= KC_MAGIC; break;
        case 'D': mp.show = mp.dry = mp.verbose = 1; break;
        case 'n': mp.dry = 1; break;
        case 'c': configuration = 1; break;
        case MP_VERSIONS: versions = 1; break;
        case MP_EXPORTS: versions = 2; break;
        case 'C':
            kf_strings_add (&places, g.optarg, strlen (g.optarg));
            mp_pass_on ("-C", g.optarg);
            break;
        case 'd': root = g.optarg; break;
        case 'S': release = g.optarg; break;
        case 's':
            kc_to_log = 1;
            openlog ("modprobe", LOG_CONS, LOG_DAEMON);
            mp_pass_on ("-s", NULL);
            break;
        case 'q':
            quiet = 1;
            mp_pass_on ("-q", NULL);
            break;
        case 'v':
            mp.verbose = 1;
            mp_pass_on ("-v", NULL);
            break;
        case 'V':
            kf_version ();
            goto out;
        case 'h':
            if (!bos_gnu_help ("modprobe"))
                builtin_usage ();
            goto out;
        default:
            failed = 1;
            goto out;
        }
    kc_quiet = quiet;
    if (g.noperands == 0 && !configuration)
    {
        kc_say ("ERROR", "missing parameters. See -h.");
        failed = 1;
        goto out;
    }
    if (release == NULL)
    {
        uname (&u);
        release = u.release;
    }
    if (*root)
        root = kf_absolute (root);
    mp_dir = kf_join (root, "/lib/modules/", release);
    if (versions)
    {
        failed = mp_show_versions (g.operands[0], versions == 2);
        goto out;
    }
    mp_configure (&places);
    if (configuration)
    {
        mp_show_configuration ();
        goto out;
    }
    for (int i = 0; i < g.noperands; i++)
    {
        const char *given = g.operands[i];
        struct mp_list l;
        int wrong = 0;

        if (taking)
        {
            char *key = kf_alias_key (given);

            if (key == NULL)
            {
                failed = 1;
                continue;
            }
            free (key);
            l = mp_find (given);
            if (l.n == 0)
                mp_fatal ("Module %s not found.", given);
            for (struct mp_module *m = mp_modules; m; m = m->next)
                m->seen = 0;
            for (size_t k = 0; k < l.n; k++)
                wrong = mp_remove (l.v[k], 1, mp.holders);
            failed |= wrong || l.n == 0;
            continue;
        }
        l = mp_given (given);
        failed |= l.n == 0;
        for (size_t k = 0; k < l.n; k++)
            if (resolve)
                puts (l.v[k]->name);
            else if (!mp_unwanted (l.v[k]))
                wrong = mp_insert (l.v[k], g.operands + i + 1, mp.all ? 0 : g.noperands - i - 1);
        failed |= wrong;
        if (!mp.all)
            break;              /* the other words are options of the module */
    }
out:
    fflush (stdout);
    _exit (failed);
}

int
modprobe_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, mp_main);
}

char *modprobe_doc[] = {
    "Put a module into the kernel, with all that it needs, or take it out.",
    "",
    "MODULE is a name, an alias, or a file given as /PATH or ./PATH. Each further",
    "word is a parameter for the module, as NAME=VALUE. The files in",
    "/etc/modprobe.d and its companions hold aliases, options and commands.",
    "",
    "What to do:",
    "  -a, --all                  each word is a module; none has parameters",
    "  -r, --remove               take modules out, and what only they needed",
    "      --remove-holders       with -r, first take out the modules that use it",
    "  -w, --wait=MSEC            with -r, wait this long for a module in use",
    "      --first-time           fail when there is nothing to do",
    "  -i, --ignore-install, --ignore-remove",
    "                             leave out the commands and softdeps of MODULE",
    "  -b, --use-blacklist        a blacklist line also holds for names",
    "  -f, --force                as both of these; this can crash the kernel",
    "      --force-modversion     do not compare the versions of symbols",
    "      --force-vermagic       do not compare what the module was built for",
    "",
    "What to show:",
    "  -D, --show-depends         what would be loaded, in order",
    "  -R, --resolve-alias        the modules that MODULE stands for",
    "  -c, --showconfig           the configuration and all aliases",
    "      --show-modversions     the versions that the module in a FILE wants",
    "      --show-exports         the symbols that the module in a FILE gives",
    "",
    "Other:",
    "  -n, --dry-run, --show      only pretend",
    "  -C, --config=PLACE         read this file or directory, not the usual ones",
    "  -d, --dirname=DIR          look below DIR for lib/modules",
    "  -S, --set-version=VERSION  the modules of this kernel, not the running one",
    "  -s, --syslog               send errors to the system log, not to the terminal",
    "  -q, --quiet                do not report errors",
    "  -v, --verbose              show each step",
    "  -V, --version              show the version",
    "  -h, --help                 show this help",
    "",
    "Exit Status:",
    "0, or 1 when a module was not found or could not be loaded or taken out.",
    (char *) NULL
};

struct builtin modprobe_struct = {
    "modprobe", modprobe_builtin, BUILTIN_ENABLED, modprobe_doc, "modprobe [OPTION]... MODULE [NAME=VALUE]...", 0
};
