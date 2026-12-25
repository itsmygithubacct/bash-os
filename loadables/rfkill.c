/* SPDX-License-Identifier: MIT */
/* rfkill: show and switch the software blocks of radios, written for bash-os
   from the kernel's public interface (linux/rfkill.h, /sys/class/rfkill) and
   the observed behaviour of util-linux 2.41. */
#include <config.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/time.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>
#include <linux/rfkill.h>

#include "loadables.h"
#include "gnu-longopt.h"
#include "output-columns.h"

#define RK_DEVICE "/dev/rfkill"

enum { RK_COL_DEVICE, RK_COL_ID, RK_COL_TYPE, RK_COL_DESC, RK_COL_SOFT, RK_COL_HARD, RK_COLUMNS };
static const char *const rk_columns[] = { "DEVICE", "ID", "TYPE", "TYPE-DESC", "SOFT", "HARD" };

/* The first name of a type is the one the kernel uses in /sys. */
static const struct { const char *name, *also, *text; } rk_types[] = {
    { "all", NULL, "" }, { "wlan", "wifi", "Wireless LAN" }, { "bluetooth", NULL, "Bluetooth" },
    { "ultrawideband", "uwb", "Ultra-Wideband" }, { "wimax", NULL, "WiMAX" }, { "wwan", NULL, "Wireless WAN" },
    { "gps", NULL, "GPS" }, { "fm", NULL, "FM" }, { "nfc", NULL, "NFC" } };
#define RK_TYPES (sizeof rk_types / sizeof rk_types[0])

struct rk_which { int by_index; unsigned type; uint32_t index; };
struct rk_row { char id[12], type[64], device[256]; const char *field[RK_COLUMNS]; };
struct rk_view { struct bos_columns cols; int headings, raw, json, chosen; };
struct rk_table { struct rk_row *row; size_t n; };

/* A line of a file about radio INDEX. */
static int
rk_attribute (uint32_t index, const char *name, char *to, size_t size)
{
    char path[64];
    FILE *f;
    int ok;

    *to = 0;
    snprintf (path, sizeof path, "/sys/class/rfkill/rfkill%u/%s", index, name);
    if (!(f = fopen (path, "re"))) return 0;
    ok = fgets (to, size, f) != NULL;
    fclose (f);
    to[strcspn (to, "\n")] = 0;
    return ok;
}

static int
rk_identify (const char *word, struct rk_which *which)
{
    char path[64], *end;
    unsigned long long n;

    memset (which, 0, sizeof *which);
    for (size_t t = 0; t < RK_TYPES; t++)
        if (!strcmp (word, rk_types[t].name) || (rk_types[t].also && !strcmp (word, rk_types[t].also))) {
            which->type = t;
            return 0;
        }
    if (isdigit ((unsigned char) *word)) {
        errno = 0;
        n = strtoull (word, &end, 10);
        if (*end) { builtin_error ("invalid identifier: '%s'", word); return -1; }
        if (errno || n > UINT32_MAX) { builtin_error ("invalid identifier: '%s': %s", word, strerror (ERANGE)); return -1; }
        which->by_index = 1;
        which->index = n;
        snprintf (path, sizeof path, "/sys/class/rfkill/rfkill%u/name", which->index);
        if (access (path, F_OK) == 0) return 0;
    }
    builtin_error ("invalid identifier: %s", word);
    return -1;
}

static int
rk_open (int flags)
{
    int fd = open (RK_DEVICE, flags | O_CLOEXEC);
    if (fd < 0) builtin_error ("cannot open %s: %s", RK_DEVICE, strerror (errno));
    return fd;
}

/* 1: an event, 0: none left for now, -1: an error, already reported. The
   kernel may send longer events than this one; it cuts them to fit. */
static int
rk_read (int fd, struct rfkill_event *e)
{
    ssize_t n;
    while ((n = read (fd, e, sizeof *e)) < 0 && errno == EINTR) QUIT;
    if (n == (ssize_t) sizeof *e) return 1;
    if (n == 0 || (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))) return 0;
    if (n < 0) builtin_error ("cannot read %s: %s", RK_DEVICE, strerror (errno));
    else builtin_error ("event of a wrong size: %zd < %zu", n, sizeof *e);
    return -1;
}

static int
rk_matches (const struct rfkill_event *e, const struct rk_which *which)
{
    if (e->op != RFKILL_OP_ADD) return 0;
    return which->by_index ? e->idx == which->index : which->type == RFKILL_TYPE_ALL || e->type == which->type;
}

static const char *rk_text (unsigned type) { return type && type < RK_TYPES ? rk_types[type].text : "unknown"; }

/* Print in the long form, or collect for a table. */
static int
rk_list (const struct rk_which *which, struct rk_table *table)
{
    struct rfkill_event e;
    int fd = rk_open (O_RDONLY | O_NONBLOCK), got;

    if (fd < 0) return EXECUTION_FAILURE;
    while ((got = rk_read (fd, &e)) > 0) {
        struct rk_row r;
        if (!rk_matches (&e, which)) continue;
        memset (&r, 0, sizeof r);
        rk_attribute (e.idx, "name", r.device, sizeof r.device);
        if (!table) {
            printf ("%u: %s: %s\n\tSoft blocked: %s\n\tHard blocked: %s\n", e.idx, r.device, rk_text (e.type),
                    e.soft ? "yes" : "no", e.hard ? "yes" : "no");
            continue;
        }
        snprintf (r.id, sizeof r.id, "%u", e.idx);
        rk_attribute (e.idx, "type", r.type, sizeof r.type);
        r.field[RK_COL_DESC] = rk_text (e.type);
        r.field[RK_COL_SOFT] = e.soft ? "blocked" : "unblocked";
        r.field[RK_COL_HARD] = e.hard ? "blocked" : "unblocked";
        table->row = xrealloc (table->row, (table->n + 1) * sizeof r);
        table->row[table->n++] = r;
    }
    close (fd);
    return got < 0 ? EXECUTION_FAILURE : EXECUTION_SUCCESS;
}

static const char *
rk_field (const struct rk_row *r, int column)
{
    return column == RK_COL_ID ? r->id : column == RK_COL_TYPE ? r->type : column == RK_COL_DEVICE ? r->device : r->field[column];
}

static void
rk_json_text (const char *s)
{
    putchar ('"');
    for (; *s; s++)
        if (*s == '"' || *s == '\\') printf ("\\%c", *s);
        else if ((unsigned char) *s < 0x20) printf ("\\u%04x", *s);
        else putchar (*s);
    putchar ('"');
}

static void
rk_show_json (const struct rk_view *v, const struct rk_table *t)
{
    fputs ("{\n   \"rfkilldevices\": [\n", stdout);
    for (size_t i = 0; i < t->n; i++) {
        fputs (i ? ",{\n" : "      {\n", stdout);
        for (int j = 0; j < v->cols.count; j++) {
            int c = v->cols.index[j];
            const char *s = rk_field (&t->row[i], c);
            fputs ("         \"", stdout);
            for (const char *n = rk_columns[c]; *n; n++) putchar (tolower ((unsigned char) *n));
            fputs ("\": ", stdout);
            if (c == RK_COL_ID) fputs (s, stdout);
            else if (*s) rk_json_text (s);
            else fputs ("null", stdout);
            puts (j + 1 < v->cols.count ? "," : "");
        }
        fputs ("      }", stdout);
    }
    puts ("\n   ]\n}");
}

static void
rk_show_table (const struct rk_view *v, const struct rk_table *t)
{
    int width[RK_COLUMNS] = { [RK_COL_ID] = 2 };

    if (!t->n) return;
    for (int c = 0; c < RK_COLUMNS; c++) {
        if (v->headings && width[c] < (int) strlen (rk_columns[c])) width[c] = strlen (rk_columns[c]);
        for (size_t i = 0; i < t->n; i++) {
            int n = strlen (rk_field (&t->row[i], c));
            if (n > width[c]) width[c] = n;
        }
    }
    for (size_t i = v->headings ? 0 : 1; i <= t->n; i++)
        for (int j = 0; j < v->cols.count; j++) {
            int c = v->cols.index[j], last = j + 1 == v->cols.count;
            const char *s = i ? rk_field (&t->row[i - 1], c) : rk_columns[c];
            if (v->raw)
                for (; *s; s++)
                    if (*s == '\\' || isspace ((unsigned char) *s) || iscntrl ((unsigned char) *s)) printf ("\\x%02x", (unsigned char) *s);
                    else putchar (*s);
            else if (c == RK_COL_DEVICE || c == RK_COL_TYPE || c == RK_COL_DESC) printf ("%-*s", last ? 0 : width[c], s);
            else printf ("%*s", width[c], s);
            putchar (last ? '\n' : ' ');
        }
}

static void
rk_write (int fd, const struct rfkill_event *e)
{
    if (write (fd, e, sizeof *e) < 0) builtin_error ("write failed: %s: %s", RK_DEVICE, strerror (errno));
}

static void
rk_record (const char *what, const char *word)
{
    openlog ("rfkill", 0, LOG_USER);
    syslog (LOG_NOTICE, "%s set for %s%s", what, isdigit ((unsigned char) *word) ? "id " : "type ", word);
    closelog ();
}

static int
rk_switch (const char *word, const struct rk_which *which, int blocked)
{
    struct rfkill_event e = { .op = which->by_index ? RFKILL_OP_CHANGE : RFKILL_OP_CHANGE_ALL,
                              .idx = which->index, .type = which->type, .soft = blocked };
    int fd = rk_open (O_RDWR);

    if (fd < 0) return EXECUTION_FAILURE;
    rk_write (fd, &e);
    close (fd);
    rk_record (blocked ? "block" : "unblock", word);
    return EXECUTION_SUCCESS;
}

/* Every radio found asks for the opposite of its own state: for a type, that
   request goes to the whole type, as with util-linux. */
static int
rk_toggle (const char *word, const struct rk_which *which)
{
    struct rfkill_event e;
    int fd = rk_open (O_RDWR | O_NONBLOCK), got;

    if (fd < 0) return EXECUTION_FAILURE;
    while ((got = rk_read (fd, &e)) > 0) {
        struct rfkill_event to = { .op = which->by_index ? RFKILL_OP_CHANGE : RFKILL_OP_CHANGE_ALL,
                                   .idx = which->index, .type = which->type, .soft = !e.soft };
        if (rk_matches (&e, which)) rk_write (fd, &to);
    }
    close (fd);
    rk_record ("toggle", word);
    return got < 0 ? EXECUTION_FAILURE : EXECUTION_SUCCESS;
}

/* Until interrupted, or until nobody reads the output any more. */
static int
rk_follow (void)
{
    struct rfkill_event e;
    int fd = rk_open (O_RDONLY | O_NONBLOCK), got;

    if (fd < 0) return EXECUTION_FAILURE;
    for (;;) {
        struct pollfd p[2] = { { fd, POLLIN, 0 }, { STDOUT_FILENO, 0, 0 } };
        while ((got = rk_read (fd, &e)) > 0) {
            struct timeval now;
            struct tm t;
            char date[32], zone[8];
            gettimeofday (&now, NULL);
            time_t s = now.tv_sec;
            localtime_r (&s, &t);
            strftime (date, sizeof date, "%Y-%m-%d %H:%M:%S", &t);
            strftime (zone, sizeof zone, "%z", &t);
            printf ("%s,%06ld%.3s:%s: idx %u type %u op %u soft %u hard %u\n", date, (long) now.tv_usec, zone, zone + 3,
                    e.idx, e.type, e.op, e.soft, e.hard);
        }
        if (got < 0 || fflush (stdout) == EOF) break;
        if (poll (p, 2, -1) < 0) {
            if (errno == EINTR) { QUIT; continue; }
            builtin_error ("cannot wait for %s: %s", RK_DEVICE, strerror (errno));
            got = -1;
            break;
        }
        if (p[1].revents || (p[0].revents & ~POLLIN)) break;
    }
    close (fd);
    return got < 0 ? EXECUTION_FAILURE : EXECUTION_SUCCESS;
}

extern char *rfkill_doc[];

int
rfkill_builtin (WORD_LIST *list)
{
    static const struct bos_longopt longopts[] = {
        { "help", BOS_NO_ARG, 'h' }, { "json", BOS_NO_ARG, 'J' }, { "noheadings", BOS_NO_ARG, 'n' },
        { "output", BOS_REQ_ARG, 'o' }, { "output-all", BOS_NO_ARG, BOS_OPT_FIRST }, { "raw", BOS_NO_ARG, 'r' },
        { "version", BOS_NO_ARG, 'V' }, { NULL, 0, 0 } };
    static const struct bos_columns usual = { 5, { RK_COL_ID, RK_COL_TYPE, RK_COL_DEVICE, RK_COL_SOFT, RK_COL_HARD } },
        every = { 6, { RK_COL_ID, RK_COL_TYPE, RK_COL_DEVICE, RK_COL_DESC, RK_COL_SOFT, RK_COL_HARD } };
    struct rk_view v = { .cols = usual, .headings = 1 };
    struct rk_table table = { NULL, 0 }, *into = NULL;
    struct rk_which which = { 0 };
    const char *columns = NULL, *command, *word;
    int c, rc = EXECUTION_FAILURE, all = 0;
    bos_getopt g;

    bos_getopt_init (&g, "rfkill", "Jno:rVh", longopts, list);
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c) {
        case 'J': case 'r':
            if (c == 'J' ? v.raw : v.json) { builtin_error ("mutually exclusive arguments: --json --raw"); goto done; }
            if (c == 'J') v.json = 1; else v.raw = 1;
            break;
        case 'n': v.headings = 0; break;
        case 'o': columns = g.optarg; break;
        case BOS_OPT_FIRST: all = 1; break;
        case 'h': goto help;
        case 'V': puts ("rfkill (bash-os)"); rc = EXECUTION_SUCCESS; goto done;
        default: goto done;
        }
    if (all) v.cols = every;
    if (columns) {
        size_t n = strlen (columns);
        v.cols = usual;
        /* An empty name is refused without a word, as util-linux does. */
        if (!n || columns[0] == ',' || columns[n - 1] == ',' || strstr (columns, ",,")) goto done;
        if (bos_select_columns (&v.cols, columns, rk_columns, RK_COLUMNS) < 0) goto done;
    }

    command = g.noperands ? g.operands[0] : "list";
    if (!strcmp (command, "help")) goto help;
    if (!strcmp (command, "event")) rc = rk_follow ();
    else if (!strcmp (command, "list")) {
        if (!g.noperands || columns || all) into = &table;
        rc = EXECUTION_SUCCESS;
        if (g.noperands < 2) rc = rk_list (&which, into);
        for (int i = 1; i < g.noperands; i++)
            if (rk_identify (g.operands[i], &which) < 0 || rk_list (&which, into)) rc = EXECUTION_FAILURE;
        if (into && (table.n || rc == EXECUTION_SUCCESS || g.noperands > 1)) {
            if (v.json) rk_show_json (&v, into); else rk_show_table (&v, into);
        }
    } else if ((c = !strcmp (command, "block") ? 'b' : !strcmp (command, "unblock") ? 'u' : !strcmp (command, "toggle") ? 't' : 0)) {
        rc = EXECUTION_SUCCESS;
        for (int i = 1; i < g.noperands; i++) {
            word = g.operands[i];
            if (rk_identify (word, &which) < 0 || (c == 't' ? rk_toggle (word, &which) : rk_switch (word, &which, c == 'b')))
                rc = EXECUTION_FAILURE;
        }
    } else bos_try_help ("rfkill");
    goto done;
help:
    for (char **line = rfkill_doc; *line; line++) puts (*line);
    rc = EXECUTION_SUCCESS;
done:
    free (table.row);
    bos_getopt_free (&g);
    if (fflush (stdout) == EOF) { builtin_error ("write error: %s", strerror (errno)); clearerr (stdout); rc = EXECUTION_FAILURE; }
    return rc;
}

char *rfkill_doc[] = {
    "Show radios and switch their software blocks.",
    "",
    "    rfkill [-Jnr] [-o LIST] [COMMAND [RADIO ...]]",
    "",
    "Commands: list (also without a command, as a table), block, unblock,",
    "toggle, event (follow changes until interrupted) and help.",
    "RADIO is a number from the list, or a type: all, wlan (wifi), bluetooth,",
    "uwb (ultrawideband), wimax, wwan, gps, fm or nfc.",
    "",
    "Columns: ID TYPE DEVICE SOFT HARD by default, and TYPE-DESC.",
    "-o/--output chooses columns (+NAME adds one), --output-all shows all,",
    "-n/--noheadings leaves out the headings, -r/--raw separates values by",
    "one space, -J/--json prints JSON.",
    "A hard block is a switch of the machine; no command can lift it.",
    (char *) NULL
};

struct builtin rfkill_struct = {
    "rfkill", rfkill_builtin, BUILTIN_ENABLED, rfkill_doc,
    "rfkill [-Jnr] [-o LIST] [COMMAND [RADIO ...]]", 0
};
