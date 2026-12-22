/* SPDX-License-Identifier: MIT */
/* service: run an init script, or ask systemd for the unit of that name.
   Written for bash-os from the manual page and the observed behaviour of
   init-system-helpers 1.69. */
#include <config.h>
#include <ctype.h>
#include <glob.h>
#include "loadables.h"
#include "bos-gnu-help.h"
#include "exported-env.h"
#include "run-apart.h"
#include "init-scripts.h"

#define SV_NAME "service"
#define SV_SCRIPTS "/etc/init.d/"

/* The only variables that a script gets. */
static char **
sv_environment (void)
{
    static const char *const names[] = { "LANG", "LANGUAGE", "LC_CTYPE", "LC_NUMERIC", "LC_TIME", "LC_COLLATE",
        "LC_MONETARY", "LC_MESSAGES", "LC_PAPER", "LC_NAME", "LC_ADDRESS", "LC_TELEPHONE", "LC_MEASUREMENT",
        "LC_IDENTIFICATION", "LC_ALL", "PATH", "TERM", NULL };
    static char *env[sizeof names / sizeof *names];
    int n = 0;

    for (; names[n]; n++) {
        const char *value = bos_exported (names[n]);
        if (!value)
            value = strcmp (names[n], "PATH") ? "" : "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
        env[n] = xmalloc (strlen (names[n]) + strlen (value) + 2);
        sprintf (env[n], "%s=%s", names[n], value);
    }
    return env;
}

static char *
sv_join (const char *a, const char *b)
{
    char *text = xmalloc (strlen (a) + strlen (b) + 1);
    return strcat (strcpy (text, a), b);
}

static void __attribute__ ((noreturn))
sv_leave (int status)
{
    if (fflush (stdout) == EOF) {
        fprintf (stderr, SV_NAME ": write error: %s\n", strerror (errno));
        status = 1;
    }
    _exit (status);
}

/* Is this file of /etc/init.d no script of a service? */
static int
sv_not_a_service (const char *name)
{
    static const char *const others[] = { "functions", "halt", "killall", "single", "linuxconf", "kudzu", "reboot",
        "rc", "rcS", "README", "skeleton", NULL };
    size_t n = strlen (name);

    return in_among (name, others) || (n > 9 && !strcmp (name + n - 9, ".dpkg-old"))
        || (n > 10 && !strcmp (name + n - 10, ".dpkg-dist"));
}

static int
sv_compare (const void *a, const void *b)
{
    return strcmp (*(char *const *) a, *(char *const *) b);
}

static void __attribute__ ((noreturn))
sv_status_all (char **env)
{
    glob_t files;

    if (chdir (SV_SCRIPTS) < 0) {
        fprintf (stderr, SV_NAME ": cannot go to /etc/init.d: %s\n", strerror (errno));
        sv_leave (0);
    }
    if (glob ("*", GLOB_NOSORT, NULL, &files))
        sv_leave (0);
    /* in the order of the bytes, as the original has them */
    qsort (files.gl_pathv, files.gl_pathc, sizeof *files.gl_pathv, sv_compare);
    for (size_t i = 0; i < files.gl_pathc; i++) {
        const char *name = files.gl_pathv[i];
        if (sv_not_a_service (name) || access (name, X_OK) < 0)
            continue;
        char *path = sv_join (SV_SCRIPTS, name), *text;
        int status = in_is_dir (path) ? 126 : in_run (SV_NAME, (char *const []) { path, "status", NULL }, env, IN_ERR_TOO, &text);
        if (in_is_dir (path))
            text = NULL;
        size_t n = text ? strlen (text) : 0;
        while (n && text[n - 1] == '\n')
            text[--n] = 0;
        if (text && strcasestr (text, "usage:")) {
            fflush (stdout);
            fprintf (stderr, " [ ? ]  %s\n", name);
        } else
            printf (" [ %c ]  %s\n", !status && n ? '+' : '-', name);
        free (text);
        free (path);
    }
    sv_leave (0);
}

/* The sockets that start UNIT are started and stopped with it. */
static void
sv_sockets (char *action, const char *unit)
{
    char *text = NULL, *want = sv_join ("Triggers=", unit), *save = NULL;

    IN_CALL (SV_NAME, IN_NO_ERR, &text, "systemctl", "list-unit-files", "--full", "--type=socket");
    for (char *line = strtok_r (text, "\n", &save); line; line = strtok_r (NULL, "\n", &save)) {
        /* a name and at most one word: with a third column, which newer
           versions print, the original finds none either */
        line += strspn (line, " ");
        size_t n = strcspn (line, " "), end = n + strspn (line + n, " ");
        while (islower ((unsigned char) line[end]))
            end++;
        if (n < 8 || strncmp (line + n - 7, ".socket", 7) || line[end + strspn (line + end, " ")])
            continue;
        char *shown = NULL;
        line[n] = 0;
        IN_CALL (SV_NAME, IN_NO_ERR, &shown, "systemctl", "-p", "Triggers", "show", line);
        if (in_has_line (shown, want))
            IN_CALL (SV_NAME, 0, NULL, "systemctl", action, line);
        free (shown);
    }
    free (text);
    free (want);
}

/* What systemd does for ACTION; -1: nothing, it is for the script. */
static int
sv_systemd (const char *name, char *action, int again)
{
    static const char *const plain[] = { "restart", "status", "try-restart", NULL };
    char *unit = in_unit (name);
    int busy;

    if (again)
        return IN_CALL (SV_NAME, 0, NULL, "systemctl", "restart", unit);
    if (!action)
        return -1;
    if (in_among (action, plain))
        return IN_CALL (SV_NAME, 0, NULL, "systemctl", action, unit);
    if (!strcmp (action, "start") || !strcmp (action, "stop")) {
        sv_sockets (action, unit);
        return IN_CALL (SV_NAME, 0, NULL, "systemctl", action, unit);
    }
    if (!strcmp (action, "reload") || !strcmp (action, "force-reload"))
        return in_systemd_reload (SV_NAME, unit, *action == 'f', &busy);
    if (!strcmp (action, "force-stop"))
        return IN_CALL (SV_NAME, 0, NULL, "systemctl", "--signal=KILL", "kill", unit);
    return -1;
}

static void
sv_main (int argc, char **argv)
{
    char *name = NULL, **rest = xmalloc ((argc + 2) * sizeof *rest), **env;
    int words = 1, again = 0, status;

    if (argc < 2) {
        fputs ("Usage: " SV_NAME " < option > | --status-all | [ service_name [ command | --full-restart ] ]\n", stderr);
        _exit (1);
    }
    env = sv_environment ();
    for (int i = 1; i < argc; i++) {
        if (!strcmp (argv[i], "-h") || !strcmp (argv[i], "--help")) {
            fputs ("Usage: " SV_NAME " < option > | --status-all | [ service_name [ command | --full-restart ] ]\n", stderr);
            _exit (0);
        }
        if (!strcmp (argv[i], "-V") || !strcmp (argv[i], "--version")) {
            fputs (SV_NAME " (bash-os), as of init-system-helpers 1.69\n", stderr);
            _exit (0);
        }
        if (!name && i + 1 == argc && !strcmp (argv[i], "--status-all"))
            sv_status_all (env);
        if (i + 2 == argc && !strcmp (argv[i + 1], "--full-restart")) {
            name = argv[i];
            again = 1;
            break;
        }
        if (!name)
            name = *argv[i] ? argv[i] : NULL;
        else if (words > 1 || *argv[i])
            rest[words++] = argv[i];
    }
    rest[words] = NULL;
    if (!name)
        name = "";
    if (chdir ("/") < 0)
        fprintf (stderr, SV_NAME ": /: %s\n", strerror (errno));
    if (in_is_dir ("/run/systemd/system")
        && (status = sv_systemd (name, words > 1 ? rest[1] : NULL, again)) >= 0)
        _exit (status);
    rest[0] = sv_join (SV_SCRIPTS, name);
    if (!*name || access (rest[0], X_OK) < 0) {
        fprintf (stderr, "%s: unrecognized service\n", name);
        _exit (1);
    }
    if (again) {
        in_run (SV_NAME, (char *const []) { rest[0], "stop", NULL }, env, 0, NULL);
        status = in_run (SV_NAME, (char *const []) { rest[0], "start", NULL }, env, 0, NULL);
    } else
        status = in_run (SV_NAME, rest, env, 0, NULL);
    _exit (status);
}

int
service_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, sv_main);
}

char *service_doc[] = {
    "Run the init script /etc/init.d/NAME with ACTION, for example start, stop,",
    "restart or status. Where systemd runs, it is asked for the unit NAME.service.",
    "The script starts in / and gets only the variables of the language, PATH and",
    "TERM.",
    "",
    "Options:",
    "      --status-all      ask every script for its status: + runs, - does not,",
    "                        ? cannot say",
    "      --full-restart    in the place of ACTION: stop, then start",
    "  -h, --help            show how it is called",
    "  -V, --version         show the version",
    "",
    "Exit Status:",
    "That of the script or of systemd; 1 if there is no service NAME.",
    (char *) NULL
};

struct builtin service_struct = {
    "service", service_builtin, BUILTIN_ENABLED, service_doc,
    "service [--status-all] [NAME [ACTION [ARG]...]]", 0
};
