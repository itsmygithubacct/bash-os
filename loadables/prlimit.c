/* rash: prlimit. SPDX-License-Identifier: MIT
 *
 * Written from general knowledge of prlimit and from what that of Debian prints, and compared
 * with the manual prlimit(1) afterwards. How a table is made to fit to a narrow terminal was
 * worked out from its output alone. --json and --resource are those of Bash OS. */
#include <config.h>

#include "own.h"

#include <inttypes.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <unistd.h>

#include "command-run.h"

typedef struct {
    const char *name, *text, *unit;
    int number;
    char letter;
} Resource;

static const Resource resources[] = {
    { "AS", "address space limit", "bytes", RLIMIT_AS, 'v' },
    { "CORE", "max core file size", "bytes", RLIMIT_CORE, 'c' },
    { "CPU", "CPU time", "seconds", RLIMIT_CPU, 't' },
    { "DATA", "max data size", "bytes", RLIMIT_DATA, 'd' },
    { "FSIZE", "max file size", "bytes", RLIMIT_FSIZE, 'f' },
    { "LOCKS", "max number of file locks held", "locks", RLIMIT_LOCKS, 'x' },
    { "MEMLOCK", "max locked-in-memory address space", "bytes", RLIMIT_MEMLOCK, 'l' },
    { "MSGQUEUE", "max bytes in POSIX mqueues", "bytes", RLIMIT_MSGQUEUE, 'q' },
    { "NICE", "max nice prio allowed to raise", "", RLIMIT_NICE, 'e' },
    { "NOFILE", "max number of open files", "files", RLIMIT_NOFILE, 'n' },
    { "NPROC", "max number of processes", "processes", RLIMIT_NPROC, 'u' },
    { "RSS", "max resident set size", "bytes", RLIMIT_RSS, 'm' },
    { "RTPRIO", "max real-time priority", "", RLIMIT_RTPRIO, 'r' },
    { "RTTIME", "timeout for real-time tasks", "microsecs", RLIMIT_RTTIME, 'y' },
    { "SIGPENDING", "max number of pending signals", "signals", RLIMIT_SIGPENDING, 'i' },
    { "STACK", "max stack size", "bytes", RLIMIT_STACK, 's' },
};
enum { RESOURCES = sizeof resources / sizeof *resources };

/* A limit to show, or with SET to change. What is not GIVEN stays as it is. */
typedef struct {
    const Resource *resource;
    bool set, soft_given, hard_given;
    struct rlimit limit;
} Request;

typedef enum { RESOURCE, DESCRIPTION, SOFT, HARD, UNITS } Column;
static const char *const column_names[] = { "RESOURCE", "DESCRIPTION", "SOFT", "HARD", "UNITS" };
enum { COLUMNS = sizeof column_names / sizeof *column_names };

typedef struct {
    Request *requests;
    size_t count;
    Column *columns;
    size_t shown;
    pid_t pid;
    bool pid_given, raw, json, verbose, bare;
    /* What there is to say waits here until the end: a command that is started instead has
     * nothing of it in its output. Only a terminal gets it at once. */
    FILE *out;
    char *text;
    size_t length;
} Prlimit;

static Request *add_request(Prlimit *p, const Resource *resource)
{
    p->requests = xreallocarray(p->requests, p->count + 1, sizeof *p->requests);
    Request *r = &p->requests[p->count++];
    *r = (Request){ .resource = resource };
    return r;
}

/* --- options -------------------------------------------------------------- */

static bool read_number(const char **text, rlim_t *number)
{
    static const char unlimited[] = "unlimited";
    if (!strncmp(*text, unlimited, sizeof unlimited - 1)) {
        *text += sizeof unlimited - 1;
        *number = RLIM_INFINITY;
        return true;
    }
    char *end;
    errno = 0;
    *number = strtoull(*text, &end, 10);
    bool good = !errno && end != *text;
    *text = end;
    return good;
}

/* SOFT:HARD, SOFT:, :HARD, or one value for both */
static bool read_limit(Request *r, const char *text)
{
    r->set = true;
    if (*text == ':') {
        text++;
        r->hard_given = true;
        return read_number(&text, &r->limit.rlim_max) && !*text;
    }
    r->soft_given = true;
    if (!read_number(&text, &r->limit.rlim_cur))
        return false;
    if (!*text) {
        r->hard_given = true;
        r->limit.rlim_max = r->limit.rlim_cur;
        return true;
    }
    if (*text++ != ':')
        return false;
    if (!*text)
        return true;
    r->hard_given = true;
    return read_number(&text, &r->limit.rlim_max) && !*text;
}

static int add_limit(Prlimit *p, const Resource *resource, const char *text)
{
    Request *r = add_request(p, resource);
    if (!text || read_limit(r, text + (*text == '=')))
        return -1;
    builtin_error("failed to parse %s limit", resource->name);
    return 1;
}

static const Resource *resource_named(const char *name)
{
    for (int i = 0; i < RESOURCES; i++)
        if (!strcasecmp(name, resources[i].name))
            return &resources[i];
    return NULL;
}

static int read_columns(Prlimit *p, const char *list)
{
    p->shown = 0;
    p->columns = xreallocarray(p->columns, strlen(list) + 1, sizeof *p->columns);
    do {
        const char *comma = strchr(list, ',');
        if ((comma == list && comma[1]) || !*list)
            return 1;
        /* A comma at the end is one of the name. */
        size_t length = comma && comma[1] ? (size_t)(comma - list) : strlen(list);
        int i = 0;
        while (i < COLUMNS && (strlen(column_names[i]) != length || strncasecmp(list, column_names[i], length)))
            i++;
        if (i == COLUMNS) {
            builtin_error("unknown column: %s", list);
            return 1;
        }
        p->columns[p->shown++] = (Column)i;
        list += length;
    } while (*list++);
    return -1;
}

static int read_pid(Prlimit *p, const char *text)
{
    if (p->pid_given) {
        builtin_error("option --pid may be specified only once");
        return 1;
    }
    char *end;
    errno = 0;
    long pid = strtol(text, &end, 10);
    if (end == text || *end) {
        builtin_error("invalid PID argument: '%s'", text);
        return 1;
    }
    if (errno || pid != (pid_t)pid) {
        builtin_error("invalid PID argument: '%s': %s", text, strerror(ERANGE));
        return 1;
    }
    p->pid = (pid_t)pid;
    p->pid_given = true;
    return -1;
}

/* --- the limits ----------------------------------------------------------- */

static void written(Prlimit *p)
{
    if (p->out != stdout) {
        fclose(p->out);
        fwrite(p->text, 1, p->length, stdout);
        free(p->text);
    }
    fflush(stdout);
}

static const char *limit_text(rlim_t limit, char *out, size_t room)
{
    if (limit == RLIM_INFINITY)
        return "unlimited";
    snprintf(out, room, "%ju", (uintmax_t)limit);
    return out;
}

static bool set_limit(Prlimit *p, Request *r)
{
    const char *name = r->resource->name;
    struct rlimit old;
    if (!r->soft_given || !r->hard_given) {
        if (prlimit(p->pid, r->resource->number, NULL, &old)) {
            builtin_error("failed to get old %s limit: %s", name, strerror(errno));
            return false;
        }
        if (!r->soft_given)
            r->limit.rlim_cur = old.rlim_cur;
        if (!r->hard_given)
            r->limit.rlim_max = old.rlim_max;
    }
    if (r->limit.rlim_cur > r->limit.rlim_max) {
        builtin_error("the soft limit %s cannot exceed the hard limit", name);
        return false;
    }
    if (p->verbose) {
        char soft[24], hard[24];
        fprintf(p->out, "New %s limit for pid %d: <%s:%s>\n", name, (int)(p->pid ? p->pid : getpid()),
                limit_text(r->limit.rlim_cur, soft, sizeof soft), limit_text(r->limit.rlim_max, hard, sizeof hard));
    }
    if (prlimit(p->pid, r->resource->number, &r->limit, NULL)) {
        builtin_error("failed to set the %s resource limit: %s", name, strerror(errno));
        return false;
    }
    return true;
}

static bool get_limit(Prlimit *p, Request *r)
{
    if (!prlimit(p->pid, r->resource->number, NULL, &r->limit))
        return true;
    builtin_error("failed to get the %s resource limit: %s", r->resource->name, strerror(errno));
    return false;
}

/* --- what is shown -------------------------------------------------------- */

static const char *cell(const Request *r, Column column, char *number, size_t room)
{
    switch (column) {
    case RESOURCE: return r->resource->name;
    case DESCRIPTION: return r->resource->text;
    case UNITS: return r->resource->unit;
    case SOFT: return limit_text(r->limit.rlim_cur, number, room);
    default: return limit_text(r->limit.rlim_max, number, room);
    }
}

/* What the lengths of the texts in a column say about its width. */
typedef struct {
    size_t column;         /* the place in the table */
    size_t natural, least; /* the width that it needs, and the one that it has to have */
    long long sum, spread; /* of the lengths: N * the sum of their squares - the square of their sum */
    size_t usual;          /* mean and standard deviation together */
} Room;

/* The usual widths first, then the spreads, and of those that are alike the later one. */
static int by_usual_width(const void *a, const void *b)
{
    const Room *x = a, *y = b;
    if (x->usual != y->usual)
        return x->usual < y->usual ? 1 : -1;
    if (x->spread != y->spread)
        return x->spread < y->spread ? 1 : -1;
    return x->column < y->column ? 1 : -1;
}

static int by_spread(const void *a, const void *b)
{
    const Room *x = a, *y = b;
    if (x->spread != y->spread)
        return x->spread < y->spread ? 1 : -1;
    return x->column < y->column ? 1 : -1;
}

static bool is_number(const Prlimit *p, size_t i)
{
    return p->columns[i] == SOFT || p->columns[i] == HARD;
}

/* The deviation is that of a sample: its square is SPREAD / (rows * (rows - 1)). */
static void measure(const Prlimit *p, size_t i, size_t width, long long rows, Room *room)
{
    char number[24];
    long long squares = 0;
    *room = (Room){ .column = i, .natural = width, .least = p->bare ? width > 0 : strlen(column_names[p->columns[i]]) };
    for (size_t j = 0; j < p->count; j++) {
        long long n = p->requests[j].set ? 0 : (long long)strlen(cell(&p->requests[j], p->columns[i], number, sizeof number));
        room->sum += n;
        squares += n * n;
    }
    room->spread = rows * squares - room->sum * room->sum;
    long long usual = room->sum / rows;
    for (long long over; rows > 1; usual++) {
        over = (usual + 1) * rows - room->sum;
        if (over * over * (rows - 1) > rows * room->spread)
            break;
    }
    room->usual = (size_t)usual;
}

/* Take the CHOSEN columns down in rounds: the first one of all loses three places, each other one. */
static void squeeze(const Prlimit *p, const Room *rooms, const bool *chosen, size_t *widths, size_t *line, size_t space)
{
    for (bool more = true; more && *line > space;) {
        more = false;
        for (size_t i = 0; i < p->shown && *line > space; i++) {
            size_t *width = &widths[rooms[i].column], least = rooms[i].least;
            size_t less = !chosen[i] || *width <= least ? 0 : i ? 1 : *width - least < 3 ? *width - least : 3;
            *width -= less;
            *line -= less;
            more |= less > 0;
        }
    }
}

/* On a narrow terminal text is cut, down to the width of the heading. Debian's prlimit does it
 * like this; found by comparing 47,000 tables. */
static void fit_terminal(const Prlimit *p, size_t *widths)
{
    struct winsize size;
    long long rows = 0;
    if (!isatty(STDOUT_FILENO) || ioctl(STDOUT_FILENO, TIOCGWINSZ, &size) || !size.ws_col)
        return;
    size_t line = p->shown - 1, space = size.ws_col;
    for (size_t i = 0; i < p->shown; i++)
        line += widths[i];
    for (size_t j = 0; j < p->count; j++)
        rows += !p->requests[j].set;
    if (line <= space || !rows)
        return;
    Room *rooms = xmalloc(p->shown * sizeof *rooms);
    bool *chosen = xmalloc(p->shown * sizeof *chosen);
    for (size_t i = 0; i < p->shown; i++)
        measure(p, i, widths[i], rows, &rooms[i]);
    /* First to the usual width, unless the texts are almost of one length or a name takes less than a quarter. */
    qsort(rooms, p->shown, sizeof *rooms, by_spread);
    for (size_t i = 0; i < p->shown; i++) {
        const Room *r = &rooms[i];
        size_t least = r->usual > r->least ? r->usual : r->least;
        if (is_number(p, r->column) || r->spread < rows * (rows - 1) || (p->columns[r->column] == RESOURCE && r->natural < space / 4))
            continue;
        for (; line > space && widths[r->column] > least; line--)
            widths[r->column]--;
    }
    /* Then those whose deviation is more than 0.456 of the mean, and at last all of them. */
    qsort(rooms, p->shown, sizeof *rooms, by_usual_width);
    for (int all = 0; all < 2; all++) {
        for (size_t i = 0; i < p->shown; i++)
            chosen[i] = !is_number(p, rooms[i].column) && (all || (rows > 1 && 1000 * rows * rooms[i].spread > 208 * (rows - 1) * rooms[i].sum * rooms[i].sum));
        squeeze(p, rooms, chosen, widths, &line, space);
    }
    /* Three places at once can be too many. The last column gets them back. */
    if (line < space && !is_number(p, p->shown - 1))
        widths[p->shown - 1] += space - line;
    free(chosen);
    free(rooms);
}

static void put_cell(const Prlimit *p, size_t i, const char *text, size_t width)
{
    bool last = i == p->shown - 1;
    if (p->raw) {
        for (; *text; text++)
            if (*text == ' ')
                fputs("\\x20", p->out);
            else
                putc(*text, p->out);
    } else if (p->columns[i] == SOFT || p->columns[i] == HARD) {
        fprintf(p->out, "%*s", (int)width, text);
    } else {
        fprintf(p->out, "%-*.*s", last ? 0 : (int)width, (int)width, text);
    }
    putc(last ? '\n' : ' ', p->out);
}

static void show_table(Prlimit *p)
{
    size_t *widths = xmalloc(p->shown * sizeof *widths);
    char number[24];
    for (size_t i = 0; i < p->shown; i++) {
        widths[i] = p->bare ? 0 : strlen(column_names[p->columns[i]]);
        for (size_t j = 0; j < p->count; j++) {
            size_t n = p->requests[j].set ? 0 : strlen(cell(&p->requests[j], p->columns[i], number, sizeof number));
            widths[i] = n > widths[i] ? n : widths[i];
        }
    }
    fit_terminal(p, widths);
    for (size_t i = 0; !p->bare && i < p->shown; i++)
        put_cell(p, i, column_names[p->columns[i]], widths[i]);
    for (size_t j = 0; j < p->count; j++)
        for (size_t i = 0; !p->requests[j].set && i < p->shown; i++)
            put_cell(p, i, cell(&p->requests[j], p->columns[i], number, sizeof number), widths[i]);
    free(widths);
}

static void show_json(Prlimit *p, size_t shown)
{
    int pid = (int)(p->pid ? p->pid : getppid());
    bool one = p->count == 1, first = true;
    if (shown && !one)
        fprintf(p->out, "{\"pid\":%d,\"limits\":[", pid);
    for (size_t i = 0; i < p->count; i++) {
        const Request *r = &p->requests[i];
        char soft[24], hard[24];
        if (r->set)
            continue;
        fprintf(p->out, "%s{\"pid\":%d,\"resource\":\"%s\",\"soft\":\"%s\",\"hard\":\"%s\"}", first ? "" : ",", pid, r->resource->name,
                limit_text(r->limit.rlim_cur, soft, sizeof soft), limit_text(r->limit.rlim_max, hard, sizeof hard));
        first = false;
    }
    fputs(shown && !one ? "]}\n" : "\n", p->out);
}

/* Returns only if the command could not be started. */
static int start(char **command)
{
    bos_exec_program(command[0], command, NULL, 1);
    int error = errno;
    builtin_error("failed to execute %s: %s", command[0], strerror(error));
    return error == ENOENT ? 127 : 126;
}

static int work(Prlimit *p, char **command)
{
    size_t shown = 0;
    if (!p->count)
        for (int i = 0; i < RESOURCES; i++)
            add_request(p, &resources[i]);
    for (size_t i = 0; i < p->count; i++) {
        Request *r = &p->requests[i];
        if (!(r->set ? set_limit(p, r) : get_limit(p, r)))
            return 1;
        shown += !r->set;
    }
    if (p->json)
        show_json(p, shown);
    else if (shown)
        show_table(p);
    fflush(p->out);
    return *command ? start(command) : 0;
}

static int work_and_write(Prlimit *p, char **command)
{
    int status = 1;
    if (!isatty(STDOUT_FILENO))
        p->out = open_memstream(&p->text, &p->length);
    if (p->out) {
        status = work(p, command);
    } else {
        p->out = stdout;
        builtin_error("%s", strerror(errno));
    }
    written(p);
    return status;
}

/* This may be in the process of the shell, which is not to get the new limits. */
static int work_apart(Prlimit *p, char **command)
{
    bool apart = *command || p->json;
    for (size_t i = 0; i < p->count; i++)
        apart |= p->requests[i].set;
    if (p->pid || !apart)
        return work_and_write(p, command);
    bos_child_wait guard;
    pid_t child = bos_program_start(&guard, 1);
    if (!child)
        _exit(work_and_write(p, command));
    return child > 0 ? bos_program_end(&guard, child, 1) : 1;
}

enum { RAW = BOS_OPT_FIRST, BARE, VERBOSE, JSON, NAMED };

static const struct bos_longopt options[] = {
    { "as", BOS_OPT_ARG, 'v' }, { "core", BOS_OPT_ARG, 'c' }, { "cpu", BOS_OPT_ARG, 't' }, { "data", BOS_OPT_ARG, 'd' },
    { "fsize", BOS_OPT_ARG, 'f' }, { "locks", BOS_OPT_ARG, 'x' }, { "memlock", BOS_OPT_ARG, 'l' }, { "msgqueue", BOS_OPT_ARG, 'q' },
    { "nice", BOS_OPT_ARG, 'e' }, { "nofile", BOS_OPT_ARG, 'n' }, { "nproc", BOS_OPT_ARG, 'u' }, { "rss", BOS_OPT_ARG, 'm' },
    { "rtprio", BOS_OPT_ARG, 'r' }, { "rttime", BOS_OPT_ARG, 'y' }, { "sigpending", BOS_OPT_ARG, 'i' }, { "stack", BOS_OPT_ARG, 's' },
    { "pid", BOS_REQ_ARG, 'p' }, { "output", BOS_REQ_ARG, 'o' }, { "raw", BOS_NO_ARG, RAW }, { "noheadings", BOS_NO_ARG, BARE },
    { "verbose", BOS_NO_ARG, VERBOSE }, { "json", BOS_NO_ARG, JSON }, { "resource", BOS_REQ_ARG, NAMED }, OWN_LONGOPTS
};

/* -1 to go on, or the status. The word after that of --resource can be the value. */
static int take_option(Prlimit *p, bos_getopt *g, int option)
{
    switch (option) {
    case 'p': return read_pid(p, g->optarg);
    case 'o': return read_columns(p, g->optarg);
    case RAW: p->raw = true; return -1;
    case BARE: p->bare = true; return -1;
    case VERBOSE: p->verbose = true; return -1;
    case JSON: p->json = true; return -1;
    case NAMED: {
        const Resource *resource = resource_named(g->optarg);
        const char *value = g->next && *g->next->word->word != '-' ? g->next->word->word : NULL;
        if (!resource) {
            builtin_error("unknown resource: %s", g->optarg);
            return 2;
        }
        if (value)
            g->next = g->next->next;
        return add_limit(p, resource, value);
    }
    default:
        for (int i = 0; i < RESOURCES; i++)
            if (resources[i].letter == option)
                return add_limit(p, &resources[i], g->optarg);
        return -2;
    }
}

int prlimit_builtin(WORD_LIST *list)
{
    static const Column usual[] = { RESOURCE, DESCRIPTION, SOFT, HARD, UNITS };
    Prlimit p = { .out = stdout };
    bos_getopt g;
    int option, status = -1;
    bos_getopt_init(&g, "prlimit", "v::c::t::d::f::x::l::q::e::n::u::m::r::y::i::s::p:o:hV", options, list);
    g.posix = 1; /* COMMAND has options of its own */
    p.columns = xmalloc(sizeof usual);
    memcpy(p.columns, usual, sizeof usual);
    p.shown = COLUMNS;
    while (status == -1 && (option = bos_getopt_next(&g)) != -1) {
        option = option == 'h' ? BOS_OPT_HELP : option == 'V' ? BOS_OPT_VERSION : option;
        status = take_option(&p, &g, option);
        if (status == -2) {
            free(p.requests);
            free(p.columns);
            return own_other(&g, option, OWN_VERSION, 1);
        }
    }
    if (status == -1 && p.json && p.raw) {
        builtin_error("choose only one output mode");
        status = 2;
    }
    if (status == -1 && p.pid_given && g.noperands) {
        builtin_error("options --pid and COMMAND are mutually exclusive");
        status = 1;
    }
    if (status == -1) {
        char *none[] = { NULL };
        status = work_apart(&p, g.noperands ? g.operands : none);
    }
    free(p.requests);
    free(p.columns);
    bos_getopt_free(&g);
    return status;
}

char *prlimit_doc[] = {
    "Show or change the limits on what a process can use.",
    "",
    "Without a COMMAND it shows the limits, those of the process PID or its own, which are",
    "those of the shell. With new ones it changes them for PID, or starts COMMAND with them.",
    "To change those of the shell itself, use ulimit or --pid $$.",
    "",
    "Limits, each with a new value or without one to show it:",
    "  -v, --as[=LIMIT]             the address space",
    "  -c, --core[=LIMIT]           the size of a core file",
    "  -t, --cpu[=LIMIT]            the time on the processor, in seconds",
    "  -d, --data[=LIMIT]           the data segment",
    "  -f, --fsize[=LIMIT]          the size of a file",
    "  -x, --locks[=LIMIT]          locks of files",
    "  -l, --memlock[=LIMIT]        memory that is kept from being swapped out",
    "  -q, --msgqueue[=LIMIT]       bytes in POSIX message queues",
    "  -e, --nice[=LIMIT]           how far the nice value can be raised",
    "  -n, --nofile[=LIMIT]         open files",
    "  -u, --nproc[=LIMIT]          processes of the user",
    "  -m, --rss[=LIMIT]            memory in RAM",
    "  -r, --rtprio[=LIMIT]         the priority of real-time processes",
    "  -y, --rttime[=LIMIT]         the time of a real-time process without a pause, in microseconds",
    "  -i, --sigpending[=LIMIT]     signals that wait",
    "  -s, --stack[=LIMIT]          the stack",
    "      --resource NAME [LIMIT]  any of them, by its name",
    "",
    "LIMIT is SOFT:HARD, one number for both, SOFT: or :HARD. The word unlimited is a number",
    "too.",
    "",
    "Options:",
    "  -p, --pid PID                the process",
    "  -o, --output LIST            these columns: RESOURCE, DESCRIPTION, SOFT, HARD, UNITS",
    "      --noheadings             no line with the names of the columns",
    "      --raw                    one blank between columns, and \\x20 for a blank in them",
    "      --json                   as JSON",
    "      --verbose                tell about each new limit",
    "  -h, --help                   show this help",
    "  -V, --version                show the version",
    "",
    "Exit status: that of COMMAND, 127 if it is not found, 126 if it cannot be started, and 1",
    "after another error.",
    NULL
};

struct builtin prlimit_struct = {
    "prlimit", prlimit_builtin, BUILTIN_ENABLED, prlimit_doc, "prlimit [OPTION]... [--LIMIT[=VALUE]]... [-p PID | COMMAND [ARG]...]", NULL
};
