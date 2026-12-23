/* SPDX-License-Identifier: MIT */
/* invoke-rc.d: run an init script for the scripts of packages, when the
   runlevel and the policy of the machine allow it. Written for bash-os from
   the manual page, the description of policy-rc.d and the observed behaviour
   of init-system-helpers 1.69. */
#include <config.h>
#include <ctype.h>
#include <dirent.h>
#include <stdarg.h>
#include "loadables.h"
#include "bos-gnu-help.h"
#include "run-apart.h"
#include "init-scripts.h"

#define RC_NAME "invoke-rc.d"
#define RC_POLICY "/usr/sbin/policy-rc.d"
#define RC_INIT "/sbin/init"
#define RC_RUNLEVEL "/sbin/runlevel"

/* The statuses that the manual page names. */
enum { RC_DENIED = 101, RC_BROKEN = 102, RC_SYNTAX = 103, RC_ALLOWED = 104, RC_UNSURE = 105, RC_INSTEAD = 106 };

extern char *invoke_rc_d_doc[];
static int rc_quiet, rc_systemd, rc_openrc, rc_skip_native;
static int rc_busy;                     /* the machine is still starting */
static char *rc_id, *rc_script, *rc_unit, **rc_extra;

static void __attribute__ ((format (printf, 1, 2)))
rc_say (const char *format, ...)
{
    va_list args;

    if (rc_quiet)
        return;
    fflush (stdout);
    fputs (RC_NAME ": ", stderr);
    va_start (args, format);
    vfprintf (stderr, format, args);
    va_end (args);
    putc ('\n', stderr);
}

static char * __attribute__ ((format (printf, 1, 2)))
rc_text (const char *format, ...)
{
    va_list args;
    char *text = NULL;

    va_start (args, format);
    if (vasprintf (&text, format, args) < 0)
        _exit (RC_BROKEN);
    va_end (args);
    return text;
}

static void __attribute__ ((noreturn))
rc_syntax (const char *what, const char *word)
{
    if (word)
        rc_say ("syntax error: %s \"%s\"", what, word);
    else
        rc_say ("syntax error: %s", what);
    _exit (RC_SYNTAX);
}

static void
rc_help (void)
{
    fputs ("Usage: " RC_NAME " [options] <basename> <action> [extra parameters]\n", stdout);
    for (char **line = invoke_rc_d_doc; *line; line++)
        puts (*line);
}

/* ---- may it run? ---- */

static int
rc_order (const struct dirent **a, const struct dirent **b)
{
    return strcmp ((*a)->d_name, (*b)->d_name);
}

/* Is there a link of KIND (S or K) that leads to a program, for the script in
   the folder of LEVEL? With systemd any link will do. With BAD everything of
   that name has to be a link that leads somewhere: *BAD tells of others. */
static int
rc_link (char kind, const char *level, int *bad)
{
    char *dir = rc_text ("/etc/rc%s.d", level), *name;
    struct dirent **files = NULL;
    int found = 0, count = scandir (dir, &files, NULL, rc_order);

    for (int i = 0; i < count; i++) {
        name = files[i]->d_name;
        if (name[0] != kind || !isdigit ((unsigned char) name[1]) || !isdigit ((unsigned char) name[2])
            || strcmp (name + 3, rc_id))
            continue;
        char *path = rc_text ("%s/%s", dir, name);
        struct stat st;
        if (bad) {
            const char *wrong = lstat (path, &st) < 0 || !S_ISLNK (st.st_mode) ? "not a symlink"
                : access (path, F_OK) < 0 ? "dangling symlink" : NULL;
            if (wrong) {
                rc_say ("%s: %s", wrong, path);
                *bad = 1;
            }
        }
        found |= rc_systemd || access (path, X_OK) == 0;
        free (path);
    }
    free (files);
    free (dir);
    return found;
}

/* The runlevel: the second word that runlevel prints, or its only one. ""
   when not known. */
static char *
rc_runlevel (void)
{
    char *text = NULL;
    int failed = IN_CALL (RC_NAME, IN_MAY_LACK, &text, RC_RUNLEVEL);
    char *word = text + strcspn (text, " \t\n");

    if (failed) {
        if (rc_systemd && !IN_CALL (RC_NAME, 0, NULL, "systemctl", "is-active", "--quiet", "sysinit.target"))
            return "5";
        rc_say ("could not determine current runlevel");
        return "";
    }
    word += strspn (word, " \t\n");
    if (!*word)
        word = text;
    word[strcspn (word, " \t\n")] = 0;
    return word;
}

/* May the script be started in runlevel LEVEL? */
static int
rc_start_allowed (const char *level)
{
    if (rc_systemd) {
        if (!IN_CALL (RC_NAME, IN_NO_ERR, NULL, "systemctl", "--quiet", "is-enabled", rc_unit))
            return 1;
        for (const char *at = "2\0003\0004\0005\0S\0"; *at; at += 2)
            if (rc_link ('S', at, NULL))
                return 1;
        return !IN_CALL (RC_NAME, IN_NO_ERR, NULL, "systemctl", "--quiet", "is-active", rc_unit);
    }
    if (*level && rc_link ('S', level, NULL))
        return 1;
    return *level && !rc_link ('K', level, NULL) && rc_link ('S', "S", NULL);
}

/* Ask the policy of the machine. *INSTEAD gets the actions it names. */
static int
rc_policy (char *action, char *level, int start_denied, int force, char **instead)
{
    char *argv[6], *text = NULL;
    int n = 0, status;

    argv[n++] = RC_POLICY;
    if (rc_quiet)
        argv[n++] = "--quiet";
    argv[n++] = rc_id;
    argv[n++] = start_denied ? rc_text ("(%s)", action) : action;
    if (*level)
        argv[n++] = level;
    argv[n] = NULL;
    status = in_run (RC_NAME, argv, NULL, 0, &text);
    *instead = text;
    switch (status) {
    case 0:
        return RC_ALLOWED;
    case 1:
        return RC_UNSURE;
    case RC_DENIED:
        rc_say ("%spolicy-rc.d denied execution of %s.", force ? "Overriding " : "", action);
        return force ? RC_ALLOWED : status;
    case 100:
    case RC_BROKEN:
    case RC_SYNTAX:
    case RC_ALLOWED:
    case RC_UNSURE:
    case RC_INSTEAD:
        return status;
    }
    rc_say ("WARNING: policy-rc.d returned unexpected error status %d, 102 used instead.", status);
    return RC_BROKEN;
}

/* ---- running it ---- */

static int
rc_run_script (char *action)
{
    size_t n = 0;
    char **argv;

    if (rc_openrc)
        return IN_CALL (RC_NAME, 0, NULL, "rc-service", rc_id, action);
    while (rc_extra[n])
        n++;
    argv = xmalloc ((n + 3) * sizeof *argv);
    argv[0] = rc_script;
    argv[1] = action;
    memcpy (argv + 2, rc_extra, (n + 1) * sizeof *argv);
    return in_run (RC_NAME, argv, NULL, 0, NULL);
}
/* Is the unit one that systemd made from the init script? */
static int
rc_from_script (void)
{
    char *text = NULL;
    IN_CALL (RC_NAME, 0, &text, "systemctl", "show", "--value", "--property", "SourcePath", rc_unit);
    return !strncmp (text, "/etc/init.d/", 12);
}


static int
rc_run (char *action)
{
    static const char *const start[] = { "start", "restart", "try-restart", NULL };
    static const char *const reload[] = { "reload", "force-reload", NULL };
    int starts = in_among (action, start), status;
    char *text = NULL;

    if (!rc_systemd)
        return rc_run_script (action);
    if (rc_skip_native && !rc_from_script ())
        _exit (0);
    IN_CALL (RC_NAME, IN_NO_ERR, &text, "systemctl", "-p", "LoadState", "show", rc_unit);
    if ((starts || in_among (action, reload)) && in_has_line (text, "LoadState=masked"))
        return 0;
    if (starts || !strcmp (action, "stop") || !strcmp (action, "status"))
        return rc_busy ? IN_CALL (RC_NAME, 0, NULL, "systemctl", "--no-block", action, rc_unit)
            : IN_CALL (RC_NAME, 0, NULL, "systemctl", action, rc_unit);
    if (!strcmp (action, "force-stop"))
        return IN_CALL (RC_NAME, 0, NULL, "systemctl", "--signal=KILL", "kill", rc_unit);
    if (in_among (action, reload) && (status = in_systemd_reload (RC_NAME, rc_unit, *action == 'f', &rc_busy)) >= 0)
        return status;
    return rc_run_script (action);
}

static void
rc_main (int argc, char **argv)
{
    static const char *const starting[] = { "start", "restart", "try-restart", NULL };
    int force = 0, try_anyway = 0, disclose = 0, query = 0, no_fallback = 0;
    int verdict = RC_UNSURE, start_denied = 0, status = 0, shutdown = 0, runnable, words = 0;
    char *action = NULL, *level, *instead = NULL, *actions[2];

    if (argc < 2) {
        rc_help ();
        fflush (stdout);
        rc_syntax ("missing required parameter, --help assumed", NULL);
    }
    for (int i = 1; i < argc && words < 2; i++) {
        char *w = argv[i];
        if (!strcmp (w, "--help")) {
            rc_help ();
            _exit (fflush (stdout) == EOF);
        } else if (!strcmp (w, "--quiet"))
            rc_quiet = 1;
        else if (!strcmp (w, "--force"))
            force = try_anyway = 1;
        else if (!strcmp (w, "--try-anyway"))
            try_anyway = 1;
        else if (!strcmp (w, "--disclose-deny"))
            disclose = 1;
        else if (!strcmp (w, "--query"))
            query = 1;
        else if (!strcmp (w, "--no-fallback"))
            no_fallback = 1;
        else if (!strcmp (w, "--skip-systemd-native"))
            rc_skip_native = 1;
        else if (!strncmp (w, "--", 2))
            rc_syntax ("unknown option", w);
        else {
            if (!*w)
                rc_syntax ("invalid empty parameter", NULL);
            if (strpbrk (w, " \t\n"))
                rc_syntax ("embedded blanks are not allowed in", w);
            if (words++)
                action = w;
            else
                rc_id = w;
            rc_extra = argv + i + 1;
        }
    }
    if (words < 2)
        rc_syntax ("missing required parameter", NULL);

    rc_systemd = in_is_dir ("/run/systemd/system");
    rc_openrc = !rc_systemd && access ("/run/openrc/softlevel", F_OK) == 0;
    rc_script = rc_text ("/etc/init.d/%s", rc_id);
    rc_unit = in_unit (rc_id);
    if (!rc_systemd && !rc_openrc && (access (rc_script, F_OK) < 0 || in_is_dir (rc_script)))
        rc_say ("unknown initscript, %s not found.", rc_script);
    runnable = rc_systemd || (access (rc_script, X_OK) == 0 && !in_is_dir (rc_script));

    level = rc_runlevel ();
    if (!strcmp (level, "0") || !strcmp (level, "6")) {
        static const char line[] = "-----------------------------------------------------";
        rc_quiet = 0;
        rc_say ("%s", line);
        rc_say ("WARNING: 'invoke-rc.d %s %s' called", rc_id, action);
        rc_say ("during shutdown sequence.");
        rc_say ("enabling safe mode: initscript policy layer disabled");
        rc_say ("%s", line);
        shutdown = 1;
    }

    if (!rc_systemd && !rc_openrc && *level) {
        int bad = 0;
        rc_link ('S', level, &bad);
        rc_link ('K', level, &bad);
        rc_link ('S', "S", &bad);
        if (bad && !try_anyway && !shutdown)
            _exit (RC_BROKEN);
    }
    if (in_among (action, starting)) {
        start_denied = !rc_start_allowed (level);
        verdict = start_denied ? RC_DENIED : RC_ALLOWED;
    }
    int asked = !shutdown && runnable && access (RC_POLICY, X_OK) == 0;
    if (!runnable)
        verdict = RC_DENIED;
    else if (asked)
        verdict = rc_policy (action, level, start_denied, force, &instead);
    else if (access (RC_INIT, F_OK) < 0) {
        /* as in a container: only a policy can say that services may run */
        if (force || shutdown)
            rc_say ("WARNING: No init system and policy-rc.d missing, but force specified so proceeding.");
        else {
            rc_say ("WARNING: No init system and policy-rc.d missing! Defaulting to block.");
            verdict = RC_DENIED;
        }
    }
    if (query)
        _exit (verdict);

    /* what the policy wants instead, as words in a row */
    char *shown = xmalloc (2 * strlen (instead ? instead : "") + 1), *put = shown, *save = NULL;
    int count = 0;
    *put = 0;
    for (char *w = verdict == RC_INSTEAD ? strtok_r (instead, " \t\n", &save) : NULL; w; w = strtok_r (NULL, " \t\n", &save))
        put += sprintf (put, "%s%s", count++ ? ", " : "", w);

    if (force || shutdown) {
        if (verdict == RC_INSTEAD)
            rc_say ("ignoring policy-rc.d fallback request: %s.", shown);
        else if (verdict == 100 || verdict == RC_BROKEN || verdict == RC_SYNTAX)
            rc_say ("policy-rc.d returned error status %d", verdict);
        else if (asked && verdict == RC_UNSURE)
            goto unsure;
        if (!runnable)
            _exit (RC_BROKEN);
        verdict = RC_ALLOWED;
    }
    switch (verdict) {
    case RC_UNSURE:
    unsure:
        if (asked) {
            rc_say ("policy-rc.d query returned \"behaviour undefined\",");
            rc_say ("assuming \"%s\" is allowed.", action);
        }
        break;
    case RC_INSTEAD:
        if (!no_fallback)
            break;
        rc_say ("ignoring policy-rc.d fallback request: %s.", shown);
        /* fall through */
    case RC_DENIED:
        if (!disclose && !strcmp (action, "status")) {
            rc_say ("emulating initscript action \"status\", returning \"unknown\"");
            _exit (4);
        }
        if (!disclose)
            _exit (0);
        rc_say ("initscript action \"%s\" not executed.", action);
        _exit (RC_DENIED);
    case 100:
    case RC_BROKEN:
    case RC_SYNTAX:
        rc_say ("policy-rc.d returned error status %d", verdict);
        if (!try_anyway)
            _exit (verdict);
        rc_say ("initscript action \"%s\" not executed.", action);
        _exit (RC_BROKEN);
    }
    if (verdict != RC_INSTEAD || count == 1) {
        if (verdict == RC_INSTEAD)
            rc_say ("executing action \"%s\" instead due to policy-rc.d request.", action = shown);
        actions[0] = action;
        status = rc_run (action);
    } else {
        rc_say ("executing actions \"%s\" instead due to policy-rc.d request.", shown);
        status = RC_BROKEN;
        actions[0] = "";
        for (char *w = strtok_r (shown, ", ", &save); w; w = actions[1]) {
            actions[0] = w;
            actions[1] = strtok_r (NULL, ", ", &save);
            rc_say ("executing initscript action \"%s\"...", w);
            if (!(status = rc_run (w)))
                break;
            if (actions[1])
                rc_say ("action \"%s\" failed, trying next action...", w);
        }
    }
    if (status) {
        rc_say ("initscript %s, action \"%s\" failed.", rc_id, actions[0]);
        if (rc_systemd && in_among (actions[0], starting))
            IN_CALL (RC_NAME, 0, NULL, "systemctl", "status", "--full", "--no-pager", rc_unit);
    }
    _exit (status);
}

int
invoke_rc_d_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, rc_main);
}

char *invoke_rc_d_doc[] = {
    "Run the init script /etc/init.d/NAME with ACTION for the scripts of packages:",
    "only when it belongs to the runlevel and /usr/sbin/policy-rc.d, if there is",
    "one, allows it. Where systemd runs, it is asked for the unit NAME.service.",
    "ACTION is start, stop, force-stop, restart, try-restart, reload, force-reload",
    "or status; others are given to the script.",
    "",
    "Options:",
    "      --quiet                  no messages about errors",
    "      --force                  run it whatever the policy says",
    "      --try-anyway             run it after an error that is not fatal",
    "      --disclose-deny          status 101, not 0, when it is not allowed",
    "      --query                  run nothing, only say with the status 100 to 106",
    "                               what would be done",
    "      --no-fallback            no other actions that the policy names",
    "      --skip-systemd-native    do nothing for a unit of systemd that was not",
    "                               made from an init script",
    "      --help                   show this help",
    "",
    "Exit Status:",
    "That of the script; 0 also when it is not allowed; 102 for a broken policy,",
    "103 for a wrong option.",
    (char *) NULL
};

struct builtin invoke_rc_d_struct = {
    "invoke-rc.d", invoke_rc_d_builtin, BUILTIN_ENABLED, invoke_rc_d_doc,
    "invoke-rc.d [OPTION]... NAME ACTION [ARG]...", 0
};
