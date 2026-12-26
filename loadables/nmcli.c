/* SPDX-License-Identifier: MIT */
/* nmcli: connections of NetworkManager from the command line, written for
   bash-os from the behaviour of nmcli 1.52. So far this makes and changes
   connection files (--offline); the service is yet to come. */
#include <config.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#include "loadables.h"
#include "_nm_nm-conn.h"

#define NC_VERSION "1.52.1"
#define NC_FILE_MAX (16 << 20)
enum { NC_USAGE = 2, NC_NO_FILE = 4, NC_NOT_RUNNING = 8 };

/* In the order in which the beginning of a word finds them. */
static const struct { const char *name; int takes; } nc_options[] = {
    { "overview", 0 }, { "offline", 0 }, { "terse", 0 }, { "pretty", 0 }, { "mode", 1 }, { "colors", 1 }, { "escape", 1 }, { "fields", 1 }, { "get-values", 1 },
    { "wait", 1 }, { "ask", 0 }, { "show-secrets", 0 }, { "version", 0 }, { "help", 0 } };
enum { NC_OVERVIEW, NC_OFFLINE, NC_TERSE, NC_PRETTY, NC_MODE, NC_COLORS, NC_ESCAPE, NC_FIELDS, NC_VALUES, NC_WAIT, NC_ASK, NC_SECRETS, NC_SHOW_VERSION, NC_HELP, NC_OPTIONS };

static const char *const nc_objects[] = { "general", "monitor", "networking", "radio", "connection", "device", "agent", "help", NULL };
static const char *const nc_connection[] = { "show", "up", "down", "add", "modify", "clone", "edit", "delete", "reload", "load", "import", "export", "monitor", "migrate", "help", NULL };

struct nc_state { int offline, ask, seen[NC_OPTIONS]; };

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

static int
nc_take_option (struct nc_state *n, int is, const char *value)
{
    char *end;
    long v;

    if ((is == NC_TERSE && n->seen[NC_PRETTY]) || (is == NC_PRETTY && n->seen[NC_TERSE])) { builtin_error ("--terse and --pretty exclude each other"); return -1; }
    if ((is == NC_TERSE || is == NC_PRETTY) && n->seen[is]) { builtin_error ("--%s is given twice", nc_options[is].name); return -1; }
    n->seen[is] = 1;
    switch (is) {
    case NC_OFFLINE: n->offline = 1; break;
    case NC_ASK: n->ask = 1; break;
    case NC_MODE: if (!nc_begins_one (value, "tabular,multiline")) { builtin_error ("--mode: '%s' is neither tabular nor multiline", value); return -1; } break;
    case NC_COLORS: if (!nc_begins_one (value, "auto,yes,no")) { builtin_error ("--colors: '%s' is not auto, yes or no", value); return -1; } break;
    case NC_ESCAPE: if (!nc_begins_one (value, "yes,no")) { builtin_error ("--escape: '%s' is neither yes nor no", value); return -1; } break;
    case NC_WAIT:
        errno = 0; v = strtol (value, &end, 10);
        if (!*value || *end || errno || v < 0 || v > INT_MAX) { builtin_error ("--wait: '%s' is no number of seconds", value); return -1; }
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
    if (adding ? nm_line_add (c, word, &say, err, sizeof err) : nm_line_modify (c, word, &say, err, sizeof err)) goto done;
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

static int
nc_connection_command (struct nc_state *n, char **word)
{
    char *value;
    int is, command;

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
    if (!strcmp (nc_connection[command], "add") || !strcmp (nc_connection[command], "modify")) {
        int adding = *nc_connection[command] == 'a';
        if (*word && (!strcmp (*word, "help") || !strcmp (*word, "-h") || !strcmp (*word, "-help") || !strcmp (*word, "--help"))) { builtin_help (); return EXECUTION_SUCCESS; }
        if (!adding && *word && !strcmp (*word, "--temporary")) word++;
        if (n->offline && n->ask) { builtin_error ("--ask is not available yet"); return NC_USAGE; }
        if (n->offline) return nc_offline (adding, word);
    }
    if (n->offline) { builtin_error ("connection %s does not work with --offline", nc_connection[command]); return NC_USAGE; }
    builtin_error ("NetworkManager is not running");
    return NC_NOT_RUNNING;
}

int
nmcli_builtin (WORD_LIST *list)
{
    struct nc_state n = { 0 };
    char **word, **all, *value;
    int count = 0, is, rc = NC_USAGE;

    for (WORD_LIST *l = list; l; l = l->next) count++;
    if (!(all = word = calloc (count + 1, sizeof *word))) { builtin_error ("out of memory"); return EXECUTION_FAILURE; }
    count = 0;
    for (WORD_LIST *l = list; l; l = l->next) all[count++] = l->word->word;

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
    if (*word && !strcmp (nc_objects[is], "connection")) { rc = nc_connection_command (&n, word + 1); goto done; }
    if (!n.offline && *word && word[1] && !strcmp (word[1], "help")) { builtin_help (); rc = EXECUTION_SUCCESS; goto done; }
    if (n.offline) builtin_error ("%s does not work with --offline", *word ? nc_objects[is] : "nmcli without a command");
    else { builtin_error ("NetworkManager is not running"); rc = NC_NOT_RUNNING; }
done:
    free (all);
    return sh_chkwrite (rc);
}

char *nmcli_doc[] = {
    "Make and change connection files of NetworkManager.",
    "",
    "    nmcli --offline connection add type TYPE [ifname NAME] [WORD VALUE ...]",
    "    nmcli --offline connection modify [WORD VALUE | remove SETTING ...]",
    "",
    "add writes a new connection to standard output. modify reads one from",
    "standard input and writes it with the changes to standard output. Files for",
    "NetworkManager belong in /etc/NetworkManager/system-connections, readable by",
    "root only, with names that end in .nmconnection.",
    "",
    "WORD is SETTING.PROPERTY, as in ipv4.method, or a short word such as con-name,",
    "ifname, ssid, ip4 or gw4. +SETTING.PROPERTY adds to the value and",
    "-SETTING.PROPERTY takes from it. Settings, properties and types can be",
    "shortened to a beginning that only one of them has.",
    "",
    "The options -t, -p, -m, -c, -f, -g, -e, -w and -s are taken as well. The",
    "commands that need the NetworkManager service are not here yet.",
    "",
    "Exit status: 0, 1 when the connection is not valid, 2 for a wrong command",
    "line, 4 when standard input is no connection file, 8 without the service.",
    (char *) NULL
};

struct builtin nmcli_struct = {
    "nmcli", nmcli_builtin, BUILTIN_ENABLED, nmcli_doc,
    "nmcli [--offline] connection {add|modify} [WORD VALUE ...]", 0
};
