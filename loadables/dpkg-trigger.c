/* SPDX-License-Identifier: MIT */
/* dpkg-trigger: set off a trigger of packages from a script of a package.
   Written for bash-os from the manual page, deb-triggers(5) and the observed
   behaviour of dpkg 1.22. */
#include <config.h>
#include <sys/types.h>
#include <signal.h>
#include "loadables.h"
#include "bos-gnu-help.h"
#include "run-apart.h"
#include "dpkg-tool.h"

static const char *dt_package, *dt_no_act;
static int dt_await, dt_pipe_ignored;

static const char *
dt_file (const char *name)
{
    return dp_text ("%s/triggers/%s", dp_admindir, name);
}

/* Who waits for the trigger: a name of a package, or "-" for nobody. */
static const char *
dt_awaiter (void)
{
    const char *script = bos_exported ("DPKG_MAINTSCRIPT_PACKAGE"), *arch = bos_exported ("DPKG_MAINTSCRIPT_ARCH");
    const char *spec = dt_package, *wrong, *what = "package";

    if (!dt_await)
        return "-";
    if (!spec && script && arch)
        spec = dp_text ("%s:%s", script, arch);
    if (!spec)
        dp_usage ("must be called from a maintainer script (or with a --by-package option)");
    if (!strcmp (spec, "-"))
        return spec;
    char *name = savestring (spec), *colon = strchr (name, ':');
    if (colon)
        *colon++ = '\0';
    if (!(wrong = dp_bad_name (name)) && colon && (wrong = dp_bad_arch (colon)))
        what = "architecture";
    if (wrong)
        dp_usage ("illegal awaited package name '%s': illegal %s name in specifier '%s': %s",
                  dt_package ? dt_package : "(null)", what, spec, wrong);
    return dp_lower (name);
}

static int
dt_graph (int c)
{
    return c > ' ' && c < 127;
}

/* Copy the line S, number LINE of the file PATH, to OUT, with AWAITER put in
   front if it is about the trigger NAME. 1 if it was, 0 if not. */
static int
dt_line (const char *s, int line, const char *path, FILE *out, const char *name, const char *awaiter)
{
    const char *start = s, *word;
    int ours;
    struct dp_buffer rest = { NULL, 0, 0 };

    s += strspn (s, " \t");
    if (!*s || *s == '#')
        return 0;
    for (word = s; dt_graph ((unsigned char) *s); s++)
        ;
    if (s == word || !*s)
        goto wrong;
    ours = strlen (name) == (size_t) (s - word) && !strncmp (name, word, (size_t) (s - word));
    fprintf (out, "%.*s", (int) (s - word), word);
    for (s++; *s; s++) {
        s += strspn (s, " \t");
        if (!islower ((unsigned char) *s) && !isdigit ((unsigned char) *s) && *s != '-')
            goto wrong;
        for (word = s; islower ((unsigned char) *s) || isdigit ((unsigned char) *s) || (*s && strchr ("-+.:", *s)); s++)
            ;
        if (*s && *s != ' ' && *s != '\t' && *s != '#')
            goto wrong;
        if (*word == '-' && s > word + 1)
            dp_error ("invalid package name '%.*s' in triggers deferred file '%s'", (int) (s - word), word, path);
        if (!ours || strlen (awaiter) != (size_t) (s - word) || strncmp (awaiter, word, (size_t) (s - word))) {
            dp_adds (&rest, " ");
            dp_add (&rest, word, (size_t) (s - word));
        }
        if (!*s)
            break;
    }
    if (ours)
        fprintf (out, " %s", awaiter);
    fprintf (out, "%s\n", rest.text ? rest.text : "");
    return ours;
wrong:
    dp_error ("syntax error in triggers deferred file '%s' at line %d character %td '%s'", path, line, s - start + 1, s);
}

/* Write into the file of what is to be done that AWAITER waits for NAME. */
static int
dt_add (const char *name, const char *awaiter)
{
    const char *path = dt_file ("Unincorp"), *new = dt_file ("Unincorp.new"), *lock = dt_file ("Lock");
    char line[2048];                    /* as long as dpkg allows */
    int found = 0, number = 0;
    FILE *out = NULL, *in;

    if (!dt_no_act) {
        int fd = open (lock, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (fd < 0 && errno == ENOENT)
            return 0;                   /* no database, or one without triggers */
        if (fd < 0)
            dp_error ("unable to open/create triggers lock file '%s': %s", lock, strerror (errno));
        struct flock all = { .l_type = F_WRLCK, .l_whence = SEEK_SET };
        while (fcntl (fd, F_SETLKW, &all) < 0)
            if (errno != EINTR)
                dp_error ("unable to lock triggers area: %s", strerror (errno));
    }
    if (!(in = fopen (path, "re"))) {
        if (errno == ENOENT)
            return 0;
        dp_error ("unable to open triggers deferred file '%s': %s", path, strerror (errno));
    }
    if (!(out = fopen (dt_no_act ? "/dev/null" : new, "we")))
        dp_error ("unable to open/create new triggers deferred file '%s': %s", new, strerror (errno));
    while (fgets (line, sizeof line, in)) {
        size_t n = strlen (line);
        if (!n)
            dp_error ("fgets gave an empty string from '%s'", path);
        if (line[n - 1] != '\n')
            dp_error ("too-long line or missing newline in '%s'", path);
        line[n - 1] = '\0';
        if (n == 1)
            break;                      /* as for dpkg, an empty line ends it */
        found |= dt_line (line, ++number, path, out, found ? "" : name, awaiter);
    }
    if (ferror (in))
        dp_error ("read error in '%s': %s", path, strerror (errno));
    if (!found)
        fprintf (out, "%s %s\n", name, awaiter);
    if (ferror (out) || fflush (out))
        dp_error ("unable to write new triggers deferred file '%s': %s", new, strerror (errno));
    if (fclose (out))
        dp_error ("unable to close new triggers deferred file '%s': %s", new, strerror (errno));
    if (!dt_no_act && rename (new, path))
        dp_error ("unable to install new triggers deferred file '%s': %s", path, strerror (errno));
    return 0;
}

static int
dt_trigger (char **args)
{
    if (!args[0] || args[1])
        dp_usage ("takes one argument, the trigger name");
    const char *awaiter = dt_awaiter (), *why = *args[0] ? NULL : "empty trigger names are not permitted";
    for (const char *s = args[0]; *s && !why; s++)
        if (!dt_graph ((unsigned char) *s))
            why = "trigger name contains invalid character";
    if (why)
        dp_usage ("invalid trigger name '%s': %s", args[0], why);
    return dt_add (args[0], awaiter);
}

static int
dt_supported (char **args)
{
    struct stat st;

    if (args[0])
        dp_usage ("--%s takes no arguments", "check-supported");
    if (!stat (dt_file ("Unincorp"), &st))
        return 0;
    if (errno != ENOENT)
        dp_error ("unable to stat triggers deferred file '%s': %s", dt_file ("Unincorp"), strerror (errno));
    dp_notice ("trigger records not yet in existence");
    return 1;
}

static int
dt_help (char **args)
{
    if (!bos_gnu_help ("dpkg-trigger"))
        builtin_help ();
    return 0;
}

static int
dt_version (char **args)
{
    puts ("Debian dpkg-trigger package trigger utility version 1.22.22 (" DP_NATIVE ").");
    return 0;
}

static void
dt_set_await (const char *none)
{
    dt_await = 1;
}

static void
dt_set_no_await (const char *none)
{
    dt_await = 0;
}

static const struct dp_option dt_options[] = {
    { "check-supported", 0, DO_FLAG, dt_supported, NULL, NULL }, { "help", '?', DO_FLAG, dt_help, NULL, NULL },
    { "version", 0, DO_FLAG, dt_version, NULL, NULL }, { "admindir", 0, DO_VALUE, NULL, &dp_admindir, NULL },
    { "root", 0, DO_VALUE, NULL, NULL, dp_set_root }, { "by-package", 0, DO_VALUE, NULL, &dt_package, NULL },
    { "await", 0, DO_FLAG, NULL, NULL, dt_set_await }, { "no-await", 0, DO_FLAG, NULL, NULL, dt_set_no_await },
    { "no-act", 0, DO_FLAG, NULL, &dt_no_act, NULL }, { NULL, 0, 0, NULL, NULL, NULL }
};

static void
dt_main (int argc, char **argv)
{
    dt_package = dt_no_act = NULL;
    dt_await = 1;
    dp_hint = "Type dpkg-trigger --help for help about this utility.";
    dp_begin ("dpkg-trigger", dt_pipe_ignored);
    dp_folders_begin ();
    int at = dp_options (argc, argv, dt_options);
    dp_folders_end ();
    dp_exit (dp_action ? dp_action->action (argv + at) : dt_trigger (argv + at));
}

int
dpkg_trigger_builtin (WORD_LIST *list)
{
    struct sigaction now;

    dt_pipe_ignored = !sigaction (SIGPIPE, NULL, &now) && now.sa_handler == SIG_IGN;
    return bos_run_apart (list, dt_main);
}

char *dpkg_trigger_doc[] = {
    "Set off a trigger: packages that are interested in NAME will be told when",
    "dpkg has done its other work. For scripts of packages.",
    "",
    "Command in place of NAME:",
    "  --check-supported        is there a database with triggers? 0 if so, else 1",
    "",
    "Options:",
    "  --by-package=PACKAGE     PACKAGE waits for it; in a script of a package that",
    "                           is known",
    "  --no-await               no package waits for it",
    "  --await                  the package waits for it (usual)",
    "  --no-act                 only look whether it can be done",
    "  --admindir=FOLDER        the folder of the database; /var/lib/dpkg is usual",
    "  --root=FOLDER            the folder that has the system in it",
    "  -?, --help               show this help",
    "      --version            show the version",
    "",
    "Exit Status:",
    "0; 1 for no with --check-supported; 2 for errors.",
    (char *) NULL
};

struct builtin dpkg_trigger_struct = {
    "dpkg-trigger", dpkg_trigger_builtin, BUILTIN_ENABLED, dpkg_trigger_doc,
    "dpkg-trigger [OPTION]... NAME|COMMAND", 0
};
