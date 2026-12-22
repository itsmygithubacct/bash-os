/* SPDX-License-Identifier: MIT */
/* modinfo: what a kernel module says about itself, as kmod 34 shows it.
   Written from the manual page and observed behaviour; the files are read in
   common/kmod-files.h.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#include <config.h>

#include "loadables.h"

#include <stdarg.h>
#include <sys/utsname.h>

#include "bos-gnu-help.h"
#include "gnu-longopt.h"
#include "kmod-files.h"
#include "run-apart.h"

static const char *mi_field;    /* only this one */
static char mi_end = '\n';
static char *mi_dir;            /* .../lib/modules/VERSION */

static void __attribute__ ((format (printf, 1, 2)))
mi_error (const char *format, ...)
{
    char text[PATH_MAX + 200];
    va_list args;

    va_start (args, format);
    vsnprintf (text, sizeof text, format, args);
    va_end (args);
    fflush (stdout);
    builtin_error ("ERROR: %s", text);
}

/* `KEY:  VALUE', in a column when KEY is short. */
static void
mi_show (const char *key, size_t length, const char *value)
{
    printf ("%.*s:%*s%s%c", (int) length, key, length < 15 ? (int) (15 - length) : 0, "", value, mi_end);
}

/* ---- parameters ---- */

struct mi_parameter
{
    const char *name, *about, *type;
    size_t length, about_length;
};

/* Collect `parm=NAME:TEXT' and `parmtype=NAME:TYPE'. */
static void
mi_parameter (struct mi_parameter **list, size_t *count, const char *key, const char *value)
{
    const char *colon = strchr (value, ':');
    struct mi_parameter *p = NULL;

    if (colon == NULL)
    {
        mi_error ("Found invalid \"%s=%s\": missing ':'", key, value);
        return;
    }
    for (size_t i = 0; i < *count; i++)
        if ((*list)[i].length == (size_t) (colon - value) && memcmp ((*list)[i].name, value, (size_t) (colon - value)) == 0)
            p = &(*list)[i];
    if (p == NULL)
    {
        *list = kf_alloc (*list, (*count + 1) * sizeof **list);
        p = &(*list)[(*count)++];
        memset (p, 0, sizeof *p);
        p->name = value;
        p->length = (size_t) (colon - value);
    }
    if (strcmp (key, "parm") == 0)
        p->about = colon + 1;
    else
        p->type = colon + 1;
}

/* The last one first. */
static void
mi_show_parameters (const struct mi_parameter *list, size_t count)
{
    while (count--)
    {
        const struct mi_parameter *p = &list[count];

        if (mi_field == NULL)
            fputs ("parm:           ", stdout);
        printf ("%.*s:", (int) p->length, p->name);
        if (p->about && p->type)
            printf ("%s (%s)", p->about, p->type);
        else if (p->about)
            fputs (p->about, stdout);
        else
            printf (mi_field ? " (%s)" : "%s", p->type);
        putchar (mi_end);
    }
}

/* ---- one module ---- */

/* `01:02:...', a new line after 20 bytes. */
static char *
mi_hex (const unsigned char *bytes, size_t size)
{
    char *text = kf_alloc (NULL, size * 3 + size / 20 * 3 + 1), *p = text;

    *p = '\0';
    for (size_t i = 0; i < size; i++)
    {
        p += sprintf (p, "%02X", bytes[i]);
        if (i + 1 < size)
            p += sprintf (p, i % 20 == 19 ? ":\n\t\t" : ":");
    }
    return text;
}

static void
mi_pair (const char *key, size_t length, const char *value)
{
    if (mi_field)
    {
        if (strlen (mi_field) == length && memcmp (mi_field, key, length) == 0)
            printf ("%s%c", value, mi_end);
    }
    else if (mi_end == '\0')
        printf ("%.*s=%s%c", (int) length, key, value, mi_end);
    else
        mi_show (key, length, value);
}

/* Show the module NAME in the file PATH, or the one built into the kernel;
   the status. */
static int
mi_module (const char *name, const char *path, int built_in)
{
    struct kf_strings l = { 0 };
    struct kf_file f = { 0 };
    struct mi_parameter *parameters = NULL;
    size_t count = 0;
    int wrong;

    if (path == NULL && (mi_field == NULL || strcmp (mi_field, "name") == 0))
    {
        if (mi_field)
            printf ("%s%c", name, mi_end);
        else
            mi_show ("name", 4, name);
    }
    if (mi_field == NULL || strcmp (mi_field, "filename") == 0)
    {
        if (mi_field)
            printf ("%s%c", path ? path : "(builtin)", mi_end);
        else
            mi_show ("filename", 8, path ? path : "(builtin)");
        if (mi_field)
            return 0;
    }
    if (built_in)
    {
        wrong = kf_builtin_modinfo (mi_dir, name, &l);
        if (wrong == ENOENT && path == NULL)
            wrong = 0;
    }
    else
    {
        wrong = kf_open (path, &f);
        if (wrong == 0)
            wrong = kf_modinfo (&f, &l);
    }
    if (wrong)
    {
        mi_error ("could not get modinfo from '%s': %s", name, strerror (wrong));
        kf_strings_free (&l);
        kf_close (&f);
        return 1;
    }
    for (size_t i = 0; i < l.n; i++)
    {
        char *key = l.v[i], *value = strchr (key, '=');
        size_t length = value ? (size_t) (value - key) : strlen (key);

        value = value ? value + 1 : key + length;
        if (mi_field && strcmp (mi_field, "parm") != 0)
            mi_pair (key, length, value);
        else if (length == 4 && memcmp (key, "parm", 4) == 0)
            mi_parameter (&parameters, &count, "parm", value);
        else if (length == 8 && memcmp (key, "parmtype", 8) == 0)
            mi_parameter (&parameters, &count, "parmtype", value);
        else if (mi_field == NULL)
            mi_pair (key, length, value);
    }
    struct kf_signature s;
    if (!built_in && (mi_field == NULL || strcmp (mi_field, "parm") != 0) && kf_signature (&f, &s))
    {
        char *signer = kf_copy ((const char *) s.signer, s.signer_size);
        char *key = mi_hex (s.key, s.key_size), *bytes = mi_hex (s.bytes, s.size);

        mi_pair ("sig_id", 6, s.kind);
        mi_pair ("signer", 6, signer);
        mi_pair ("sig_key", 7, key);
        mi_pair ("sig_hashalgo", 12, s.hash);
        mi_pair ("signature", 9, bytes);
        free (signer);
        free (key);
        free (bytes);
    }
    mi_show_parameters (parameters, count);
    free (parameters);
    kf_strings_free (&l);
    kf_close (&f);
    return 0;
}

/* ---- finding by name ---- */

/* The values of KEY in the index FILE; how many. */
static size_t
mi_look_up (const char *file, const char *key, int patterns, struct kf_values *l)
{
    struct kf_index x;

    if (kf_index_open (mi_dir, file, &x))
    {
        kf_search (&x, key, patterns, l);
        kf_close (&x.file);
    }
    return l->n;
}

static void
mi_values_free (struct kf_values *l)
{
    for (size_t i = 0; i < l->n; i++)
        free (l->v[i].text);
    free (l->v);
    memset (l, 0, sizeof *l);
}

/* The module called NAME, wherever it is. */
static int
mi_named (const char *name)
{
    struct kf_values l = { 0 };
    char *path = NULL;
    int built_in, status;

    if (mi_look_up ("modules.dep.bin", name, 0, &l))
    {
        char *text = l.v[0].text;

        text[strcspn (text, ":")] = '\0';
        path = text[0] == '/' ? kf_copy (text, strlen (text)) : kf_join (mi_dir, "/", text);
    }
    mi_values_free (&l);
    built_in = path == NULL || mi_look_up ("modules.builtin.bin", name, 0, &l);
    mi_values_free (&l);
    status = mi_module (name, path, built_in);
    free (path);
    return status;
}

static int
mi_word (const char *word, int by_name)
{
    struct kf_values l = { 0 };
    struct stat st;
    char *key, *name;
    int status = 0;

    if (!by_name && kf_is_module_name (word, NULL) && stat (word, &st) == 0 && S_ISREG (st.st_mode))
    {
        char *path = kf_absolute (word);

        name = kf_module_name (word);
        status = mi_module (name, path, 0);
        free (name);
        free (path);
        return status;
    }
    if (by_name)
    {
        name = kf_module_name (word);
        if (strchr (word, '/'))
            ;
        else if (mi_look_up ("modules.dep.bin", name, 0, &l) || mi_look_up ("modules.builtin.bin", name, 0, &l))
            status = mi_named (name);
        else if (mi_look_up ("modules.builtin.alias.bin", name, 1, &l))
            status = mi_named (l.v[0].text);
        if (l.n == 0)
        {
            mi_error ("Module name %s not found.", word);
            status = 1;
        }
        free (name);
        mi_values_free (&l);
        return status;
    }
    key = kf_alias_key (word);
    if (key == NULL)
    {
        mi_error ("Module alias %s not found.", word);
        return 1;
    }
    if (mi_look_up ("modules.dep.bin", key, 0, &l))
        status = mi_named (key);
    else if ((strncmp (key, "symbol:", 7) == 0 && mi_look_up ("modules.symbols.bin", key, 0, &l))
             || mi_look_up ("modules.alias.bin", key, 1, &l) || mi_look_up ("modules.builtin.alias.bin", key, 1, &l))
        for (size_t i = 0; i < l.n; i++)
            status |= mi_named (l.v[i].text);
    else if (mi_look_up ("modules.builtin.bin", key, 0, &l))
        status = mi_named (key);
    else
    {
        mi_error ("Module %s not found.", word);
        status = 1;
    }
    free (key);
    mi_values_free (&l);
    return status;
}

static void
mi_main (int argc, char **argv)
{
    static const struct bos_longopt longs[] = {
        { "author", BOS_NO_ARG, 'a' }, { "description", BOS_NO_ARG, 'd' }, { "license", BOS_NO_ARG, 'l' },
        { "parameters", BOS_NO_ARG, 'p' }, { "filename", BOS_NO_ARG, 'n' }, { "null", BOS_NO_ARG, '0' },
        { "modname", BOS_NO_ARG, 'm' }, { "field", BOS_REQ_ARG, 'F' }, { "set-version", BOS_REQ_ARG, 'k' },
        { "basedir", BOS_REQ_ARG, 'b' }, { "version", BOS_NO_ARG, 'V' }, { "help", BOS_NO_ARG, 'h' },
        { NULL, 0, 0 }
    };
    WORD_LIST *words = NULL;
    bos_getopt g;
    struct utsname u;
    const char *version = NULL, *base = NULL;
    int c, by_name = 0, status = 0;

    signal (SIGPIPE, SIG_DFL);
    for (int i = argc - 1; i > 0; i--)
        words = make_word_list (make_word (argv[i]), words);
    bos_getopt_init (&g, "modinfo", "adlpn0mF:k:b:Vh", longs, words);
    g.no_hint = 1;
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c)
        {
        case 'a': mi_field = "author"; break;
        case 'd': mi_field = "description"; break;
        case 'l': mi_field = "license"; break;
        case 'p': mi_field = "parm"; break;
        case 'n': mi_field = "filename"; break;
        case '0': mi_end = '\0'; break;
        case 'm': by_name = 1; break;
        case 'F': mi_field = g.optarg; break;
        case 'k': version = g.optarg; break;
        case 'b': base = g.optarg; break;
        case 'V':
            kf_version ();
            goto out;
        case 'h':
            if (!bos_gnu_help ("modinfo"))
                builtin_usage ();
            goto out;
        default:
            status = 1;
            goto out;
        }
    if (g.noperands == 0)
    {
        mi_error ("missing module or filename.");
        status = 1;
        goto out;
    }
    if (version == NULL)
    {
        uname (&u);
        version = u.release;
    }
    base = base ? kf_absolute (base) : "";
    mi_dir = kf_join (base, "/lib/modules/", version);
    for (int i = 0; i < g.noperands; i++)
        if (mi_word (g.operands[i], by_name))
            status = 1;
out:
    fflush (stdout);
    _exit (status);
}

int
modinfo_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, mi_main);
}

char *modinfo_doc[] = {
    "Show what a kernel module says about itself.",
    "",
    "MODULE is a file (.ko, .ko.xz or .ko.zst), the name of a module of the running",
    "kernel, or an alias that some modules have.",
    "",
    "  -a, --author               only the authors",
    "  -d, --description          only the description",
    "  -l, --license              only the licence",
    "  -p, --parameters           only the parameters",
    "  -n, --filename             only the name of the file",
    "  -F, --field=FIELD          only the lines of this field",
    "  -0, --null                 end each entry with a zero byte, not a new line",
    "  -m, --modname              MODULE is a name, never a file or an alias",
    "  -k, --set-version=VERSION  the modules of this kernel, not the running one",
    "  -b, --basedir=DIR          look below DIR for lib/modules",
    "  -V, --version              show the version",
    "  -h, --help                 show this help",
    "",
    "Exit Status:",
    "0, or 1 when a module is not found or cannot be read.",
    (char *) NULL
};

struct builtin modinfo_struct = {
    "modinfo", modinfo_builtin, BUILTIN_ENABLED, modinfo_doc,
    "modinfo [-adlpn0m] [-F FIELD] [-k VERSION] [-b DIR] MODULE...", 0
};
