/* SPDX-License-Identifier: MIT */
/* nmcli: connections of NetworkManager from the command line, written for
   bash-os from the behaviour of nmcli 1.52. This reads the command line; what
   the service has is shown by nm-look.c. */
#include <config.h>
#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#include "loadables.h"
#include "_nm_nm-cli.h"

#define NC_VERSION "1.52.1"
#define NC_FILE_MAX (16 << 20)
#define NC_NO_FILE NC_NO_START

/* In the order in which the beginning of a word finds them. */
static const struct { const char *name; int takes; } nc_options[] = {
    { "overview", 0 }, { "offline", 0 }, { "terse", 0 }, { "pretty", 0 }, { "mode", 1 }, { "colors", 1 }, { "escape", 1 }, { "fields", 1 }, { "get-values", 1 },
    { "nocheck", 0 }, { "wait", 1 }, { "ask", 0 }, { "show-secrets", 0 }, { "version", 0 }, { "help", 0 } };
enum { NC_OVERVIEW, NC_OFFLINE, NC_TERSE, NC_PRETTY, NC_MODE, NC_COLORS, NC_ESCAPE, NC_FIELDS, NC_VALUES, NC_NOCHECK, NC_WAIT, NC_ASK, NC_SECRETS, NC_SHOW_VERSION, NC_HELP, NC_OPTIONS };

static const char *const nc_objects[] = { "general", "monitor", "networking", "radio", "connection", "device", "agent", "help", NULL };
static const char *const nc_connection[] = { "show", "up", "down", "add", "edit", "delete", "reload", "load", "modify", "clone", "import", "export", "migrate", "monitor", "help", NULL };

static const char *const nc_general[] = { "status", "hostname", "permissions", "logging", "reload", "help", NULL };
static const char *const nc_networking[] = { "on", "off", "connectivity", "help", NULL };
static const char *const nc_radio[] = { "all", "wifi", "wwan", "help", NULL };
static const char *const nc_device[] = { "status", "show", "connect", "disconnect", "delete", "reapply", "modify", "monitor", "wifi", "lldp", "set", "up", "down", "checkpoint", "help", NULL };
static const char *const nc_wifi[] = { "list", "connect", "hotspot", "rescan", "show-password", "help", NULL };

struct nc_state { struct nc nc; int seen[NC_OPTIONS]; };

void
nc_error (const char *format, ...)
{
    char *text = NULL;
    va_list ap;

    va_start (ap, format);
    if (vasprintf (&text, format, ap) < 0) text = NULL;
    va_end (ap);
    fflush (stdout);
    builtin_error ("%s", text ? text : "out of memory");
    free (text);
}

/* Run the exact argument vector following the checkpoint separator.
   Block SIGCHLD until we have reaped this child. The shell owns any
   other children and may have its own handler for that signal. */
int
nc_child (char **argv)
{
    posix_spawnattr_t attr;
    sigset_t blocked, saved, defaults;
    pid_t child;
    int status, err;

    maybe_make_export_env ();
    fflush (stdout);
    sigemptyset (&blocked);
    sigaddset (&blocked, SIGCHLD);
    if (sigprocmask (SIG_BLOCK, &blocked, &saved) < 0) return errno;
    err = posix_spawnattr_init (&attr);
    if (!err) {
        sigemptyset (&defaults);
        sigaddset (&defaults, SIGINT); sigaddset (&defaults, SIGQUIT);
        err = posix_spawnattr_setsigmask (&attr, &saved);
        if (!err) err = posix_spawnattr_setsigdefault (&attr, &defaults);
        if (!err) err = posix_spawnattr_setflags (&attr, POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF);
        if (!err) err = posix_spawnp (&child, *argv, NULL, &attr, argv, export_env);
        posix_spawnattr_destroy (&attr);
    }
    if (!err) {
        /* The user decides whether to commit even when the command failed. */
        while (waitpid (child, &status, 0) < 0)
            if (errno != EINTR) { err = errno; break; }
    }
    sigprocmask (SIG_SETMASK, &saved, NULL);
    return err;
}

int nc_interrupted (void) { return interrupt_state != 0; }

/* The option WORD is, with one dash or two, or -1. */
static int
nc_option (const char *word, char **value)
{
    size_t n;

    word += word[1] == '-' ? 2 : 1;
    n = strcspn (word, "=");
    *value = word[n] ? (char *) word + n + 1 : NULL;
    for (int i = 0; i < NC_OPTIONS; i++) if (!strncmp (nc_options[i].name, word, n) && (!*value || nc_options[i].takes)) return i;
    return -1;
}

static int
nc_begins_one (const char *word, const char *list)
{
    const char *p = list;
    size_t n = strlen (word);

    while (n && p) {
        if (!strncmp (p, word, n)) return 1;
        if ((p = strchr (p, ','))) p++;
    }
    return 0;
}

/* Which of LIST begins with WORD, or -1. */
static int
nc_which (const char *word, const char *const *list)
{
    for (int i = 0; *word && list[i]; i++) if (!strncmp (list[i], word, strlen (word))) return i;
    return -1;
}

/* Colours are for a terminal that is not told otherwise. */
static int
nc_auto_colour (void)
{
    const char *term = getenv ("TERM"), *none = getenv ("NO_COLOR");
    return isatty (1) && term && strcmp (term, "dumb") && !(none && *none);
}

static int
nc_take_option (struct nc_state *n, int is, const char *value)
{
    char *end;
    long v;

    if ((is == NC_TERSE && n->seen[NC_PRETTY]) || (is == NC_PRETTY && n->seen[NC_TERSE])) { builtin_error ("--terse and --pretty exclude each other"); return -1; }
    if ((is == NC_TERSE || is == NC_PRETTY) && n->seen[is]) { builtin_error ("--%s is given twice", nc_options[is].name); return -1; }
    n->seen[is] = 1;
    switch (is) {
    case NC_OFFLINE: n->nc.offline = 1; break;
    case NC_ASK: n->nc.ask = 1; break;
    case NC_SECRETS: n->nc.secrets = 1; break;
    case NC_TERSE: n->nc.view.terse = 1; break;
    case NC_PRETTY: n->nc.view.pretty = 1; break;
    case NC_FIELDS: n->nc.fields = value; break;
    case NC_VALUES: n->nc.fields = value; n->nc.view.terse = 1; if (!n->nc.view.mode) n->nc.view.mode = NT_TABULAR; break;
    case NC_MODE: if (!nc_begins_one (value, "tabular,multiline")) { builtin_error ("--mode: '%s' is neither tabular nor multiline", value); return -1; } n->nc.view.mode = nc_is (value, "tabular") ? NT_TABULAR : NT_MULTI; break;
    case NC_COLORS: if (!nc_begins_one (value, "auto,yes,no")) { builtin_error ("--colors: '%s' is not auto, yes or no", value); return -1; } n->nc.view.colour = nc_is (value, "yes") ? 1 : nc_is (value, "no") ? 0 : nc_auto_colour (); break;
    case NC_ESCAPE: if (!nc_begins_one (value, "yes,no")) { builtin_error ("--escape: '%s' is neither yes nor no", value); return -1; } n->nc.view.plain = !nc_is (value, "yes"); break;
    case NC_WAIT:
        errno = 0; v = strtol (value, &end, 10);
        if (!*value || *end || errno || v < 0 || v > INT_MAX) { builtin_error ("--wait: '%s' is no number of seconds", value); return -1; }
        n->nc.wait = v;
    }
    return 0;
}

/* All of standard input, or NULL. */
static char *
nc_read (size_t *size)
{
    char *data = NULL, *more;
    size_t n = 0, room = 0;
    ssize_t got;

    for (;;) {
        if (n + 1 >= room) {
            room = room ? room * 2 : 8192;
            if (room > NC_FILE_MAX || !(more = realloc (data, room))) { builtin_error ("standard input is too big for a connection file"); free (data); return NULL; }
            data = more;
        }
        got = read (0, data + n, room - n - 1);
        if (got < 0 && errno == EINTR && !interrupt_state) continue;
        if (got < 0) { if (errno != EINTR) builtin_error ("standard input: %s", strerror (errno)); free (data); return NULL; }
        if (!got) break;
        n += got;
    }
    data[n] = 0;
    *size = n;
    return data;
}

/* `connection add` and `connection modify` without a service: the file comes
   from standard input, or begins empty, and goes to standard output. */
static int
nc_offline (int adding, char **word)
{
    struct nm_buf say = { 0 };
    struct nm_conn *c = NULL;
    char err[512] = "", unused[512] = "", dir[PATH_MAX], *data = NULL, *text = NULL;
    size_t size;
    int rc = NC_USAGE;

    if (adding) c = nm_conn_new ();
    else {
        if (!(data = nc_read (&size))) return EXECUTION_FAILURE;
        if (!getcwd (dir, sizeof dir)) strcpy (dir, ".");
        if (!(c = nm_file_read (data, size, dir, err, sizeof err))) { rc = nm_file_began (data, size) ? EXECUTION_FAILURE : NC_NO_FILE; goto done; }
        nm_conn_check (c, unused, sizeof unused);       /* what is missing may still be given */
        c->checked = 1;
    }
    if (adding ? nm_line_add (c, word, NULL, &say, err, sizeof err) : nm_line_modify (c, word, NULL, &say, err, sizeof err)) goto done;
    rc = EXECUTION_FAILURE;
    if (nm_conn_check (c, err, sizeof err)) goto done;
    text = nm_file_write (c, &size);
    rc = EXECUTION_SUCCESS;
done:
    if (say.n) fwrite (say.s, 1, say.n, stdout);
    if (text) fwrite (text, 1, size, stdout);
    if (rc) builtin_error ("%s", err);
    free (say.s); free (data); free (text);
    nm_conn_free (c);
    return rc;
}

/* The service and all it has; without it this says so. */
static int
nc_open (struct nc *n)
{
    n->k = nk_open ();
    if (n->k && n->k->owner && !nk_load (n->k)) return 0;
    builtin_error ("NetworkManager is not running");
    return -1;
}

static int
nc_wants_help (char **word)
{
    if (!*word || !nm_word_in ("help,-h,-help,--help", *word)) return 0;
    builtin_help ();
    return 1;
}

static int
nc_not_yet (const char *what, const char *command)
{
    builtin_error ("%s %s is not available yet", what, command);
    return EXECUTION_FAILURE;
}

/* general, networking, radio and device; WORD begins after that. */
static int
nc_command (struct nc *n, const char *what, char **word)
{
    const char *const *list = !strcmp (what, "general") ? nc_general : !strcmp (what, "networking") ? nc_networking : !strcmp (what, "radio") ? nc_radio : nc_device;
    int which = 0, given = *word != NULL;
    const char *command;

    if (nc_wants_help (word)) return EXECUTION_SUCCESS;
    if (given && (which = nc_which (*word, list)) < 0) { builtin_error ("%s: '%s' is no command", what, *word); return NC_USAGE; }
    command = list[which];
    if (given && !strcmp (command, "help")) { builtin_help (); return EXECUTION_SUCCESS; }
    if (given) word++;
    if (nc_wants_help (word)) return EXECUTION_SUCCESS;
    if (nc_open (n)) return NC_NOT_RUNNING;
    if (list == nc_general) {
        if (!strcmp (command, "status")) return nl_general (n);
        if (!strcmp (command, "permissions")) return nl_permissions (n);
        if (!strcmp (command, "logging")) return *word ? ne_logging (n, word) : nl_logging (n);
        if (!strcmp (command, "hostname")) return *word ? ne_hostname (n, word) : nl_hostname (n);
        return ne_general_reload (n, word);
    }
    if (list == nc_networking) {
        if (!given) return nl_networking (n);
        if (strcmp (command, "connectivity")) return ne_networking (n, !strcmp (command, "on"));
        if (*word && (!nc_is (*word, "check") || word[1])) { builtin_error ("networking connectivity: '%s' is one word too many", nc_is (*word, "check") ? word[1] : *word); return NC_USAGE; }
        return nl_connectivity (n, *word != NULL);
    }
    if (list == nc_radio) {
        if (*word && !nm_word_in ("on,off", *word)) { builtin_error ("radio %s: '%s' is neither on nor off", command, *word); return NC_USAGE; }
        return *word ? ne_radio (n, command, !strcmp (*word, "on")) : nl_radio (n, command);
    }
    if (!strcmp (command, "status")) return nl_devices (n, word);
    if (!strcmp (command, "show")) return nl_device_show (n, word);
    if (!strcmp (command, "lldp")) return nl_lldp (n, word);
    if (nm_word_in ("connect,up", command)) return ne_device_connect (n, word);
    if (nm_word_in ("disconnect,down", command)) return ne_device_disconnect (n, word);
    if (!strcmp (command, "delete")) return ne_device_delete (n, word);
    if (!strcmp (command, "reapply")) return ne_device_reapply (n, word);
    if (!strcmp (command, "modify")) return ne_device_modify (n, word);
    if (!strcmp (command, "set")) return ne_device_set (n, word);
    if (!strcmp (command, "monitor")) return nw_monitor (n, NW_DEVICE, word);
    if (!strcmp (command, "checkpoint")) return ne_checkpoint (n, word);
    if (strcmp (command, "wifi")) return nc_not_yet (what, command);
    which = *word ? nc_which (*word, nc_wifi) : 0;
    if (which < 0) { builtin_error ("device wifi: '%s' is no command", *word); return NC_USAGE; }
    if (*word) word++;
    if (!strcmp (nc_wifi[which], "help")) { builtin_help (); return EXECUTION_SUCCESS; }
    if (!strcmp (nc_wifi[which], "list")) return nl_wifi (n, word);
    if (!strcmp (nc_wifi[which], "show-password")) return nl_wifi_password (n, word);
    if (!strcmp (nc_wifi[which], "connect")) return nj_connect (n, word);
    if (!strcmp (nc_wifi[which], "hotspot")) return nj_hotspot (n, word);
    return nj_rescan (n, word);
}

/* Takes --temporary, which can be shortened and have one dash. */
static int
nc_temporary (char ***word)
{
    const char *w = **word;

    if (!w || *w != '-' || !nc_is (w + 1 + (w[1] == '-'), "temporary")) return 0;
    ++*word;
    return 1;
}

static int
nc_connection_command (struct nc_state *n, char **word)
{
    const char *name;
    char *value;
    int is, command, temporary = 0;

    while (*word && **word == '-') {
        is = nc_option (*word, &value);
        if (is == NC_HELP) { builtin_help (); return EXECUTION_SUCCESS; }
        if (is != NC_ASK && is != NC_SECRETS) { builtin_error ("%s: not an option of connection", *word); return NC_USAGE; }
        nc_take_option (n, is, NULL);
        word++;
    }
    command = *word ? nc_which (*word, nc_connection) : 0;
    if (command < 0) { builtin_error ("connection: '%s' is no command", *word); return NC_USAGE; }
    if (!strcmp (nc_connection[command], "help")) { builtin_help (); return EXECUTION_SUCCESS; }
    if (*word) word++;
    name = nc_connection[command];
    if (!strcmp (name, "add") || !strcmp (name, "modify")) {
        int adding = *name == 'a';
        if (*word && (!strcmp (*word, "help") || !strcmp (*word, "-h") || !strcmp (*word, "-help") || !strcmp (*word, "--help"))) { builtin_help (); return EXECUTION_SUCCESS; }
        if (!adding) temporary = nc_temporary (&word);
        if (n->nc.offline && n->nc.ask) { builtin_error ("--ask is not available yet"); return NC_USAGE; }
        if (n->nc.offline) return nc_offline (adding, word);
    }
    if (n->nc.offline) { builtin_error ("connection %s does not work with --offline", name); return NC_USAGE; }
    if (nc_wants_help (word)) return EXECUTION_SUCCESS;
    if (nc_open (&n->nc)) return NC_NOT_RUNNING;
    if (!command) return nl_connections (&n->nc, word);
    if (!strcmp (name, "up")) return ne_up (&n->nc, word);
    if (!strcmp (name, "down")) return ne_down (&n->nc, word);
    if (!strcmp (name, "delete")) return ne_delete (&n->nc, word);
    if (!strcmp (name, "monitor")) return nw_monitor (&n->nc, NW_CONNECTION, word);
    if (!strcmp (name, "migrate")) return ne_migrate (&n->nc, word);
    if (!strcmp (name, "add")) return ne_add (&n->nc, word);
    if (!strcmp (name, "modify")) return ne_modify (&n->nc, word, temporary);
    if (!strcmp (name, "clone")) { temporary = nc_temporary (&word); return ne_clone (&n->nc, word, temporary); }
    if (!strcmp (name, "reload")) return ne_reload (&n->nc);
    if (!strcmp (name, "load")) return ne_load (&n->nc, word);
    return nc_not_yet ("connection", name);
}

/* In completion mode the last word is unfinished, even when it is
   empty. Never dispatch the command, ask a question or open an input. */
static int
nc_complete (struct nc_state *n, char **word, int count)
{
    static const char *const agent[] = { "secret", "polkit", "all", "help", NULL };
    static const char *const devices[] = { "checkpoint", "connect", "disconnect", "delete", "down", "lldp", "monitor",
        "modify", "reapply", "status", "set", "show", "up", "wifi", "help", NULL };
    const char *const *commands;
    const char *object;
    char **last, *value;
    int ended = 0, is;

    if (!count) return 0;
    for (int i = 0; i < count; i++) if (strpbrk (word[i], "\r\n")) return 0;
    last = word + count - 1;
    while (word < last && **word == '-') {
        char *arg = *word++;
        if (!strcmp (arg, "-")) continue;
        if (!strcmp (arg, "--")) { ended = 1; break; }
        is = nc_option (arg, &value);
        if (is < 0 || is == NC_HELP || is == NC_SHOW_VERSION) return 0;
        if (is == NC_OFFLINE) n->nc.offline = 1;
        if ((is == NC_TERSE || is == NC_PRETTY) && (n->seen[NC_TERSE] || n->seen[NC_PRETTY])) return 0;
        n->seen[is] = 1;
        if (nc_options[is].takes && !value) {
            if (word == last) return ncomp_value (nc_options[is].name, *last, *last);
            value = *word++;
        }
        if (is == NC_FIELDS || is == NC_VALUES) n->nc.fields = value;
        if (is == NC_MODE && !nc_begins_one (value, "tabular,multiline")) return 0;
        if (is == NC_COLORS && !nc_begins_one (value, "auto,yes,no")) return 0;
        if (is == NC_ESCAPE && !nc_begins_one (value, "yes,no")) return 0;
        if (is == NC_WAIT) {
            char *end;
            errno = 0;
            long t = strtol (value, &end, 10);
            if (!*value || *end || errno || t < 0 || t > INT_MAX) return 0;
        }
    }
    if (word == last) {
        if (!ended && **word == '-') {
            static const int order[] = { NC_ASK, NC_SECRETS, NC_OVERVIEW, NC_OFFLINE, NC_TERSE, NC_PRETTY,
                NC_MODE, NC_COLORS, NC_ESCAPE, NC_FIELDS, NC_VALUES, NC_NOCHECK, NC_WAIT, NC_SHOW_VERSION, NC_HELP };
            const char *prefix = *word;
            if (strchr (prefix, '=')) {
                is = nc_option (prefix, &value);
                return is < 0 ? 0 : ncomp_value (nc_options[is].name, prefix, value);
            }
            if (prefix[1] && prefix[1] != '-') return 0;
            prefix += prefix[1] ? 2 : 1;
            for (size_t i = 0; i < sizeof order / sizeof *order; i++) {
                const char *name = nc_options[order[i]].name;
                if (!strncmp (name, prefix, strlen (prefix))) printf ("--%s\n", name);
            }
            return 0;
        }
        return ncomp_choices (nc_objects, *last);
    }
    if ((is = nc_which (*word++, nc_objects)) < 0) return 0;
    object = nc_objects[is];
    if (n->nc.offline && strcmp (object, "connection")) return 0;
    if (!strcmp (object, "connection")) commands = nc_connection;
    else if (!strcmp (object, "general")) commands = nc_general;
    else if (!strcmp (object, "networking")) commands = nc_networking;
    else if (!strcmp (object, "radio")) commands = nc_radio;
    else if (!strcmp (object, "device")) commands = devices;
    else if (!strcmp (object, "agent")) commands = agent;
    else return 0;
    while (word < last && **word == '-') {
        is = nc_option (*word++, &value);
        if (is != NC_ASK && is != NC_SECRETS) return 0;
    }
    if (word == last) return ncomp_choices (commands, *last);
    if ((is = nc_which (*word++, commands)) < 0) return 0;
    return ncomp_args (&n->nc, object, commands[is], word, last);
}

int
nmcli_builtin (WORD_LIST *list)
{
    struct nc_state n = { .nc = { .wait = -1 } };
    char **word, **all, *value;
    int count = 0, is, rc = NC_USAGE;

    for (WORD_LIST *l = list; l; l = l->next) count++;
    if (!(all = word = calloc (count + 1, sizeof *word))) { builtin_error ("out of memory"); return EXECUTION_FAILURE; }
    count = 0;
    for (WORD_LIST *l = list; l; l = l->next) all[count++] = l->word->word;
    if (*word && !strcmp (*word, "--complete-args")) {
        rc = nc_complete (&n, word + 1, count - 1);
        goto done;
    }

    while (*word && **word == '-') {
        if (!strcmp (*word, "-")) { word++; continue; }
        if (!strcmp (*word, "--")) { word++; break; }
        if ((is = nc_option (*word, &value)) < 0) { builtin_error ("%s: no such option; try nmcli --help", *word); goto done; }
        if (is == NC_HELP) { builtin_help (); rc = EXECUTION_SUCCESS; goto done; }
        if (is == NC_SHOW_VERSION) { puts ("nmcli tool, version " NC_VERSION); rc = EXECUTION_SUCCESS; goto done; }
        if (nc_options[is].takes && !value && !(value = *++word)) { builtin_error ("--%s needs a value", nc_options[is].name); goto done; }
        if (nc_take_option (&n, is, value)) goto done;
        word++;
    }
    is = *word ? nc_which (*word, nc_objects) : 0;
    if (is < 0) { builtin_error ("'%s' is not something nmcli knows; try nmcli --help", *word); goto done; }
    if (*word && !strcmp (nc_objects[is], "help")) { builtin_help (); rc = EXECUTION_SUCCESS; goto done; }
    if (!n.seen[NC_COLORS]) n.nc.view.colour = nc_auto_colour ();
    if (*word && !strcmp (nc_objects[is], "connection")) { rc = nc_connection_command (&n, word + 1); goto done; }
    if (n.nc.offline) { builtin_error ("%s does not work with --offline", *word ? nc_objects[is] : "nmcli without a command"); goto done; }
    if (!*word) {
        if (nc_open (&n.nc)) rc = NC_NOT_RUNNING;
        else rc = nl_overview (&n.nc);
    } else if (!strcmp (nc_objects[is], "monitor") || !strcmp (nc_objects[is], "agent")) {
        if (nc_wants_help (word + 1)) rc = EXECUTION_SUCCESS;
        else if (!strcmp (nc_objects[is], "monitor")) {
            n.nc.k = nk_open ();
            if (!n.nc.k || (n.nc.k->owner && nk_load (n.nc.k))) { nc_error ("cannot open the system bus"); rc = NC_NOT_RUNNING; }
            else rc = nw_monitor (&n.nc, NW_ALL, word + 1);
        } else rc = nc_open (&n.nc) ? NC_NOT_RUNNING : nc_not_yet ("nmcli", nc_objects[is]);
    } else rc = nc_command (&n.nc, nc_objects[is], word + 1);
done:
    free (n.nc.words); free (n.nc.answer);
    if (n.nc.k) nk_close (n.nc.k);
    free (all);
    return sh_chkwrite (rc);
}

char *nmcli_doc[] = {
    "Show what NetworkManager does, tell it what to do, and make and change its",
    "connection files.",
    "",
    "    nmcli                                everything at a glance",
    "    nmcli --complete-args [WORD ...] PREFIX",
    "    nmcli monitor | connection monitor [NAME ...] | device monitor [NAME ...]",
    "    nmcli general [status | hostname [NAME] | permissions |",
    "                  logging [level LEVEL] [domains A,B] | reload [WHAT,...]]",
    "    nmcli networking [on | off | connectivity [check]]",
    "    nmcli radio [all | wifi | wwan] [on | off]",
    "    nmcli connection show [--active] [--order ORDER] [[id | uuid | path |",
    "                          apath | filename] NAME ...]",
    "    nmcli connection up [NAME] [ifname NAME] [ap ADDRESS] [passwd-file FILE]",
    "    nmcli connection down NAME ...",
    "    nmcli connection add type TYPE [ifname NAME] [WORD VALUE ...]",
    "    nmcli connection modify [--temporary] NAME [WORD VALUE |",
    "                            remove SETTING ...]",
    "    nmcli connection clone [--temporary] NAME NEW",
    "    nmcli connection migrate [--plugin PLUGIN] [NAME ...]",
    "    nmcli connection delete NAME ... | reload | load FILE ...",
    "    nmcli device [status | show [NAME] | lldp [list [ifname NAME]]]",
    "    nmcli device connect | reapply NAME",
    "    nmcli device disconnect | delete NAME ...",
    "    nmcli device modify NAME [WORD VALUE | remove SETTING ...]",
    "    nmcli device checkpoint [--timeout SECONDS] [NAME ...] -- COMMAND ...",
    "    nmcli device set NAME [autoconnect yes|no] [managed yes|no]",
    "    nmcli device wifi [list [ifname NAME] [bssid ADDRESS]",
    "                      [--rescan auto|yes|no] | show-password [ifname NAME]]",
    "    nmcli device wifi connect NETWORK [password PASSWORD] [ifname NAME]",
    "                      [bssid ADDRESS] [name NAME] [wep-key-type key|phrase]",
    "                      [private yes|no] [hidden yes|no]",
    "    nmcli device wifi hotspot [ifname NAME] [con-name NAME] [ssid SSID]",
    "                      [band a|bg [channel CHANNEL]] [password PASSWORD]",
    "    nmcli device wifi rescan [ifname NAME] [ssid SSID ...]",
    "    nmcli --offline connection add type TYPE [ifname NAME] [WORD VALUE ...]",
    "    nmcli --offline connection modify [WORD VALUE | remove SETTING ...]",
    "",
    "Options come before the command: -t for programs, -p for people, -f A,B or",
    "-g A,B to choose fields (or all), -m tabular or multiline, -c yes, no or auto",
    "for colours, -e no to leave out the \\ before : and \\ of -t, -s to show",
    "passwords. -a asks for passwords that are needed, -w SECONDS is the longest",
    "wait; with -w 0 nothing is waited for. ORDER is made of active, name, type and",
    "path with : between them and - before one that is to be turned round.",
    "",
    "With --complete-args first, print possible completions of the last word,",
    "one per line. Use an empty last word after a space. Status 65 asks the caller",
    "to complete a file name. The command itself is never run.",
    "",
    "The NAME of a connection is its name, its UUID or its path on D-Bus; id, uuid,",
    "path or filename before it says which. A passwd-file has lines such as",
    "802-11-wireless-security.psk:PASSWORD.",
    "",
    "With --offline before connection, add writes a new connection to standard",
    "output; modify reads one from standard input and writes it with the changes to",
    "standard output.",
    "Files for NetworkManager belong in /etc/NetworkManager/system-connections,",
    "readable by root only, with names that end in .nmconnection.",
    "",
    "WORD is SETTING.PROPERTY, as in ipv4.method, or a short word such as con-name,",
    "ifname, ssid, ip4 or gw4. +SETTING.PROPERTY adds to the value and",
    "-SETTING.PROPERTY takes from it. Settings, properties, types and commands can",
    "be shortened to a beginning.",
    "",
    "A checkpoint covers all devices by default. It lasts 15 seconds unless",
    "you change the timeout. Type Yes to keep the changes after COMMAND.",
    "Migration uses keyfile by default and selects all profiles without NAME.",
    "",
    "agent and connection edit, import and export are not here yet.",
    "",
    "Exit status: 0, 1 when something failed, 2 for a wrong command line, 3 when it",
    "took too long, 4 when a connection did not come up or standard input is no",
    "connection file, 6 when a device was not disconnected, 7 when a connection was",
    "not deleted, 8 without the service, 10 when there is no such connection,",
    "device or access point.",
    (char *) NULL
};

struct builtin nmcli_struct = {
    "nmcli", nmcli_builtin, BUILTIN_ENABLED, nmcli_doc,
    "nmcli [OPTION ...] [general | networking | radio | connection | device] [WORD ...]", 0
};
