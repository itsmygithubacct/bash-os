/* SPDX-License-Identifier: MIT */
/* update-rc.d: make and remove the links of an init script in /etc/rc?.d.
   Written for bash-os from the manual page and the observed behaviour of
   init-system-helpers 1.69. */
#include <config.h>
#include <ctype.h>
#include <dirent.h>
#include <stdarg.h>
#include "loadables.h"
#include "bos-gnu-help.h"
#include "exported-env.h"
#include "run-apart.h"
#include "init-scripts.h"

#define UR_NAME "update-rc.d"

static const char *ur_root;
static char *ur_name, *ur_script;
static int ur_insserv;

static char * __attribute__ ((format (printf, 1, 2)))
ur_text (const char *format, ...)
{
    va_list args;
    char *text = NULL;

    va_start (args, format);
    if (vasprintf (&text, format, args) < 0)
        _exit (1);
    va_end (args);
    return text;
}

static void __attribute__ ((format (printf, 1, 2)))
ur_warn (const char *format, ...)
{
    va_list args;

    fputs (UR_NAME ": warning: ", stderr);
    va_start (args, format);
    vfprintf (stderr, format, args);
    va_end (args);
    putc ('\n', stderr);
}

static void __attribute__ ((noreturn, format (printf, 2, 3)))
ur_die (int status, const char *format, ...)
{
    va_list args;

    fflush (stdout);
    fputs (UR_NAME ": error: ", stderr);
    va_start (args, format);
    vfprintf (stderr, format, args);
    va_end (args);
    putc ('\n', stderr);
    _exit (status);
}

static void __attribute__ ((noreturn))
ur_usage (const char *problem)
{
    if (problem)
        fprintf (stderr, UR_NAME ": error: %s\n", problem);
    fputs ("usage: " UR_NAME " [-f] <basename> remove\n"
           "       " UR_NAME " [-f] <basename> defaults\n"
           "       " UR_NAME " [-f] <basename> defaults-disabled\n"
           "       " UR_NAME " <basename> disable|enable [S|2|3|4|5]\n"
           "\t\t-f: force\n", stderr);
    _exit (1);
}

/* ---- what the head of the script says ---- */

struct ur_words { char **at; size_t count; };

struct ur_head {
    int read;                           /* could be read */
    struct ur_words start, stop;        /* the runlevels it names */
};

static void
ur_push (struct ur_words *list, char *word)
{
    list->at = xrealloc (list->at, (list->count + 2) * sizeof *list->at);
    list->at[list->count++] = word;
    list->at[list->count] = NULL;
}

static struct ur_words
ur_split (const char *text)
{
    struct ur_words list = { NULL, 0 };
    char *copy = ur_text ("%s", text), *save = NULL;
    for (char *w = strtok_r (copy, " \t\r\n\f\v", &save); w; w = strtok_r (NULL, " \t\r\n\f\v", &save))
        ur_push (&list, w);
    return list;
}

/* Is the line WORDS and nothing else but blanks behind them? */
static int
ur_is_line (const char *line, const char *words)
{
    size_t n = strlen (words);
    return !strncmp (line, words, n) && !line[n + strspn (line + n, " \t\r\n\f\v")];
}

static struct ur_head
ur_read_head (const char *path)
{
    struct ur_head head = { 0 };
    char *line = NULL;
    size_t room = 0;
    FILE *in = fopen (path, "re");
    int is = 0;

    if (!in)
        return head;
    head.read = 1;
    while (getline (&line, &room, in) > 0) {
        if (ur_is_line (line, "### BEGIN INIT INFO"))
            is = 1;
        else if (ur_is_line (line, "### END INIT INFO"))
            break;
        else if (is && !strncmp (line, "# Default-Start:", 16))
            head.start = ur_split (line + 16);
        else if (is && !strncmp (line, "# Default-Stop:", 15))
            head.stop = ur_split (line + 15);
    }
    free (line);
    fclose (in);
    return head;
}

/* ---- the links ---- */

/* The part of a link's name behind S or K and its two digits, or NULL. */
static const char *
ur_link_name (const char *file)
{
    return (*file == 'S' || *file == 'K') && isdigit ((unsigned char) file[1]) && isdigit ((unsigned char) file[2])
        ? file + 3 : NULL;
}

/* Look at the links of the script in every folder /etc/rc?.d, and with REMOVE
   take them away. Is there one? */
static int
ur_links (int remove)
{
    char *etc = ur_text ("%s/etc", ur_root);
    DIR *folders = opendir (etc);
    struct dirent *e, *f;
    int found = 0;

    while (folders && (e = readdir (folders))) {
        const char *d = e->d_name, *name;
        if (strlen (d) != 5 || strncmp (d, "rc", 2) || strcmp (d + 3, ".d"))
            continue;
        char *dir = ur_text ("%s/%s", etc, d);
        DIR *files = opendir (dir);
        while (files && (f = readdir (files))) {
            struct stat st;
            if (!(name = ur_link_name (f->d_name)) || strcmp (name, ur_name))
                continue;
            found = 1;
            /* only links: a file of that name is somebody's own */
            if (remove && !fstatat (dirfd (files), f->d_name, &st, AT_SYMLINK_NOFOLLOW) && S_ISLNK (st.st_mode))
                unlinkat (dirfd (files), f->d_name, 0);
        }
        if (files)
            closedir (files);
        free (dir);
    }
    if (folders)
        closedir (folders);
    free (etc);
    return found;
}

static void
ur_make (struct ur_words levels, char kind)
{
    char *to = ur_text ("../init.d/%s", ur_name);

    for (size_t i = 0; i < levels.count; i++) {
        const char *level = levels.at[i];
        if (strlen (level) != 1 || !isalnum ((unsigned char) *level)) {
            ur_warn ("%s: no runlevel: %s", ur_name, level);
            continue;
        }
        char *dir = ur_text ("%s/etc/rc%s.d", ur_root, level), *link = ur_text ("%s/%c01%s", dir, kind, ur_name);
        mkdir (dir, 0755);
        if (symlink (to, link) < 0 && errno != EEXIST)
            ur_warn ("%s: %s", link, strerror (errno));
        free (link);
        free (dir);
    }
    free (to);
}

/* Turn the links in LEVELS into those that start the script, or not. */
static void
ur_toggle (const char *action, struct ur_words levels)
{
    int count = 0;

    for (size_t i = 0; i < levels.count; i++) {
        const char *level = levels.at[i], *name;
        if (strlen (level) != 1 || !strchr ("S2345", *level)) {
            ur_warn ("%s action will have no effect on runlevel %s", action, level);
            continue;
        }
        char *dir = ur_text ("%s/etc/rc%s.d", ur_root, level);
        DIR *files = opendir (dir);
        struct dirent *f;
        struct ur_words mine = { NULL, 0 };
        while (files && (f = readdir (files)))
            if ((name = ur_link_name (f->d_name)) && !strcmp (name, ur_name))
                ur_push (&mine, ur_text ("%s", f->d_name));
        for (size_t k = 0; k < mine.count; k++) {
            char *new = ur_text ("%c%s", *action == 'e' ? 'S' : 'K', mine.at[k] + 1);
            if (strcmp (new, mine.at[k]) && renameat (dirfd (files), mine.at[k], dirfd (files), new) < 0)
                ur_die (1, "%s", strerror (errno));
            count++;
        }
        if (files)
            closedir (files);
        free (dir);
    }
    if (!count)
        ur_die (1, "no runlevel symlinks to modify, aborting!");
}

static int
ur_compare (const void *a, const void *b)
{
    return strcmp (*(char *const *) a, *(char *const *) b);
}

static char *
ur_join (struct ur_words list)
{
    char *text = ur_text ("%s", "");
    for (size_t i = 0; i < list.count; i++) {
        char *longer = ur_text ("%s%s%s", text, i ? " " : "", list.at[i]);
        free (text);
        text = longer;
    }
    return text;
}

/* Say so when the runlevels GIVEN with the old actions are not the script's. */
static void
ur_check_levels (const char *kind, const char *field, struct ur_words given, struct ur_words has)
{
    char *shown = ur_join (given), *wanted = ur_join (has);

    if (given.count)
        qsort (given.at, given.count, sizeof *given.at, ur_compare);
    if (has.count) {
        struct ur_words copy = ur_split (wanted);
        qsort (copy.at, copy.count, sizeof *copy.at, ur_compare);
        has = copy;
    }
    if (strcmp (ur_join (given), ur_join (has)))
        ur_warn ("%s runlevel arguments (%s) do not match %s %s values (%s)", kind, given.count ? shown : "none",
                 ur_name, field, has.count ? wanted : "none");
}

/* ---- the other programs ---- */

static void
ur_call_insserv (const char *option, char *name)
{
    char *argv[6], *path = access ("/sbin/insserv", X_OK) ? "/usr/lib/insserv/insserv" : "/sbin/insserv";
    int n = 0, status;

    argv[n++] = path;
    argv[n++] = "-f";
    argv[n++] = "-f";
    if (option)
        argv[n++] = (char *) option;
    argv[n++] = name;
    argv[n] = NULL;
    /* a script that is not in order can still be taken out */
    if ((status = in_run (UR_NAME, argv, NULL, 0, NULL)) && !option)
        ur_die (status, "insserv rejected the script header");
}

static void
ur_openrc (char *action, struct ur_words levels)
{
    struct ur_words call = { NULL, 0 };

    if (*ur_root || access ("/sbin/openrc", X_OK))
        return;
    ur_push (&call, "rc-update");
    if (!action) {
        ur_push (&call, "-qqa");
        action = "delete";
    }
    ur_push (&call, action);
    ur_push (&call, ur_name);
    for (size_t i = 0; i < levels.count; i++)
        ur_push (&call, levels.at[i]);
    in_run (UR_NAME, call.at, NULL, 0, NULL);
}

/* The runlevel of openrc for one of these, "" if there is none. */
static char *
ur_openrc_level (const char *level)
{
    if (!*level || level[1])
        return "";
    return *level == 'S' ? "sysinit" : *level == '1' ? "recovery" : strchr ("2345", *level) ? "default" : "";
}

/* Add the script to the runlevels of openrc in which its links start it; not
   when it is only switched off there. */
static void
ur_openrc_add (void)
{
    static const char known[] = "12345S06";
    struct ur_words levels = { NULL, 0 };
    int off = 0, stops = 0;

    for (const char *p = known; *p; p++) {
        char at[2] = { *p, 0 }, *dir = ur_text ("%s/etc/rc%s.d", ur_root, at), *level = ur_openrc_level (at);
        DIR *files = opendir (dir);
        struct dirent *f;
        const char *name;
        while (files && (f = readdir (files))) {
            if (!(name = ur_link_name (f->d_name)) || strcmp (name, ur_name))
                continue;
            if (*f->d_name == 'K')
                *level ? (off = 1) : (stops = 1);
            else if (*level && (!levels.count || strcmp (levels.at[levels.count - 1], level)))
                ur_push (&levels, level);
        }
        if (files)
            closedir (files);
        free (dir);
    }
    if (!levels.count) {
        if (off)
            return;
        ur_push (&levels, stops ? "off" : "");
    }
    ur_openrc ("add", levels);
}

/* The same for enable and disable, with the runlevels in their order. */
static void
ur_openrc_able (const char *action, struct ur_words levels)
{
    struct ur_words list = { NULL, 0 };

    for (size_t i = 0; i < levels.count; i++) {
        char *level = ur_openrc_level (levels.at[i]);
        size_t k = 0;
        while (k < list.count && strcmp (list.at[k], level))
            k++;
        if (k == list.count)
            ur_push (&list, level);
    }
    ur_openrc (*action == 'e' ? "add" : "del", list);
}

/* Has the system that is changed a systemctl? */
static int
ur_has_systemctl (void)
{
    return !access (ur_text ("%s/bin/systemctl", ur_root), X_OK)
        || !access (ur_text ("%s/usr/bin/systemctl", ur_root), X_OK);
}

static void __attribute__ ((noreturn))
ur_done (void)
{
    if (!*ur_root && ur_has_systemctl () && in_is_dir ("/run/systemd/system"))
        IN_CALL (UR_NAME, 0, NULL, "systemctl", "daemon-reload");
    _exit (0);
}

/* enable, disable, and the second half of defaults-disabled */
static struct ur_words
ur_able (char *action, struct ur_words levels)
{
    const char *const places[] = { "/etc/insserv/overrides", "/usr/share/insserv/overrides", NULL };
    char *path = NULL;

    for (int i = 0; places[i] && !path; i++) {
        path = ur_text ("%s/%s", places[i], ur_name);
        if (access (path, F_OK) < 0)
            path = NULL;
    }
    if (!path && access (ur_script, F_OK) == 0)
        path = ur_script;
    if (!path)
        ur_die (1, "cannot find a LSB script for %s", ur_name);
    if (!levels.count) {
        struct ur_head head = ur_read_head (path);
        if (!head.read)
            ur_die (1, "unable to read %s", path);
        levels = head.start;
        if (!levels.count)
            ur_die (1, "%s Default-Start contains no runlevels, aborting.", ur_name);
    }
    ur_toggle (action, levels);
    return levels;
}

static void
ur_main (int argc, char **argv)
{
    char *action;
    struct ur_words levels = { NULL, 0 };
    int i = 1;

    for (; i < argc && *argv[i] == '-'; i++) {
        if (!strcmp (argv[i], "-h") || !strcmp (argv[i], "--help"))
            ur_usage (NULL);
        if (strcmp (argv[i], "-f"))
            ur_usage ("unknown option");
    }
    if (argc - i < 2)
        ur_usage ("not enough arguments");
    ur_name = argv[i++];
    action = argv[i++];
    ur_root = bos_exported ("DPKG_ROOT");
    if (!ur_root)
        ur_root = "";
    ur_script = ur_text ("%s/etc/init.d/%s", ur_root, ur_name);
    ur_insserv = !*ur_root && !access ("/etc/insserv.conf", F_OK)
        && (!access ("/sbin/insserv", X_OK) || !access ("/usr/lib/insserv/insserv", X_OK));

    if (!strcmp (action, "remove")) {
        if (!ur_insserv)
            ur_links (1);
        else if (!access (ur_script, F_OK))
            ur_call_insserv ("-r", ur_name);
        else
            ur_call_insserv (NULL, NULL);
        ur_openrc (NULL, levels);
        ur_done ();
    }
    if (!strcmp (action, "enable") || !strcmp (action, "disable")) {
        while (i < argc)
            ur_push (&levels, argv[i++]);
        levels = ur_able (action, levels);
        if (ur_insserv)
            ur_call_insserv (NULL, ur_name);
        ur_openrc_able (action, levels);
        if (ur_has_systemctl ())
            IN_CALL (UR_NAME, 0, NULL, "systemctl", ur_text ("--root=%s", *ur_root ? ur_root : "/"), "--quiet", action,
                     ur_name);
        ur_done ();
    }

    int old = !strcmp (action, "start") || !strcmp (action, "stop"), off = !strcmp (action, "defaults-disabled");
    if (!old && !off && strcmp (action, "defaults"))
        ur_usage (NULL);
    struct ur_head head = ur_read_head (ur_script);
    if (old && !head.read)
        ur_die (1, "unable to read %s", ur_script);
    if (old && (head.start.count || head.stop.count)) {
        struct ur_words given[2] = { { NULL, 0 }, { NULL, 0 } };
        int now = 0;
        ur_warn ("start and stop actions are no longer supported; falling back to defaults");
        /* the word of the action may be there twice */
        for (i -= i >= argc || strcmp (argv[i], action); i < argc; i++) {
            int stop = !strcmp (argv[i], "stop");
            if (stop || !strcmp (argv[i], "start")) {
                now = stop;
                i++;                    /* the number of the link */
            } else if (strcmp (argv[i], ".")) {
                /* what starts in 0 and 6 is run there to stop something */
                now |= !strcmp (argv[i], "0") || !strcmp (argv[i], "6");
                ur_push (&given[now], argv[i]);
            }
        }
        ur_check_levels ("start", "Default-Start", given[0], head.start);
        ur_check_levels ("stop", "Default-Stop", given[1], head.stop);
    }
    if (ur_insserv) {
        if (access (ur_script, F_OK) && !(off && ur_links (0)))
            ur_die (1, "initscript does not exist: %s", ur_script);
        if (!off) {
            ur_call_insserv (NULL, ur_name);
            ur_openrc_add ();
        } else if (!ur_links (0)) {
            ur_call_insserv (NULL, ur_name);
            ur_able ("disable", levels);
        }
        ur_done ();
    }
    if (!ur_links (0)) {
        if (!head.read)
            ur_die (1, "unable to read %s", ur_script);
        ur_make (head.start, off ? 'K' : 'S');
        ur_make (head.stop, 'K');
    }
    if (!off)
        ur_openrc_add ();
    ur_done ();
}

int
update_rc_d_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, ur_main);
}

char *update_rc_d_doc[] = {
    "Make, change or remove the links in /etc/rc?.d by which the init script",
    "/etc/init.d/NAME is started and stopped. The runlevels are those of",
    "Default-Start and Default-Stop in the head of the script. ACTION is:",
    "",
    "  defaults             make the links if there are none",
    "  defaults-disabled    the same, but the script is not started",
    "  remove               remove the links",
    "  enable, disable      start the script, or not, in the runlevels S, 2, 3, 4",
    "                       and 5, or only in those that are named",
    "",
    "Options:",
    "  -f                   accepted; remove does not ask whether the script is gone",
    "",
    "systemd, insserv and openrc are told about it where they are in use.",
    "$DPKG_ROOT is the folder with the system.",
    "",
    "Exit Status:",
    "0, or 1 for an error.",
    (char *) NULL
};

struct builtin update_rc_d_struct = {
    "update-rc.d", update_rc_d_builtin, BUILTIN_ENABLED, update_rc_d_doc,
    "update-rc.d [-f] NAME ACTION [RUNLEVEL]...", 0
};
