/* rash: pidof. SPDX-License-Identifier: MIT
 *
 * Written from what pidof of Debian prints, and compared with the manual pidof(8) afterwards. */
#include <config.h>

#include "own.h"
#include "command-run.h"

#include <ctype.h>
#include <dirent.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef struct {
    pid_t pid, parent;
    char state;
    char name[64];  /* that of the kernel, which cuts it after 15 bytes */
    char *arguments; /* what it was started with, each with a NUL at its end */
    size_t length;
    char program[PATH_MAX];
} Process;

typedef struct {
    Process *processes;
    size_t count;
    pid_t caller; /* the process that runs the builtin */
    pid_t *omitted;
    size_t omissions;
    char **names;
    size_t named;
    char separator;
    bool one, quiet, scripts, ended, same_root, help, omits_starter;
} Pidof;

/* Debian's has these in the system's log. It shows them too if its input is a terminal, with an empty line. */
static void say(const char *what, const char *value)
{
    if (isatty(STDIN_FILENO))
        value ? builtin_error("%s (%s)!\n", what, value) : builtin_error("%s!\n", what);
}

/* --- processes ------------------------------------------------------------ */

static char *read_file(int folder, const char *name, size_t *length)
{
    size_t room = 1024;
    ssize_t got = 0;
    char *text = xmalloc(room);
    int file = openat(folder, name, O_RDONLY | O_CLOEXEC);
    *length = 0;
    while (file >= 0 && (got = read(file, text + *length, room - *length - 1)) > 0) {
        *length += (size_t)got;
        if (room - *length < 2)
            text = xrealloc(text, room *= 2);
    }
    if (file >= 0)
        close(file);
    text[*length] = 0;
    return text;
}

static bool link_target(int folder, const char *name, char target[PATH_MAX])
{
    ssize_t length = readlinkat(folder, name, target, PATH_MAX - 1);
    target[length > 0 ? length : 0] = 0;
    return length > 0;
}

static const char *base_of(const char *path)
{
    const char *slash = strrchr(path, '/');
    return slash ? slash + 1 : path;
}

/* The first argument that is no option, for a script that the kernel has started: such a
 * process has the name of the script. */
static const char *script_of(const Process *p)
{
    const char *end = p->arguments + p->length, *word = p->arguments;
    do
        word += strlen(word) + 1;
    while (word < end && *word == '-');
    return word < end && *word && !strncmp(p->name, base_of(word), 15) ? word : NULL;
}

/* A command of Bash OS as a file is a link to one script for all of them, which has the shell
 * run it. Then PROGRAM gets its path, without other links in it. */
static bool is_command(const char *path, char program[PATH_MAX])
{
    static const char script[] = "_bash_shim";
    const char *base = base_of(path);
    char *real = realpath(path, NULL);
    bool is = real && strcmp(base, script) && !strcmp(base_of(real), script);
    free(real);
    if (is) {
        char *place = savestring(path);
        place[base - path] = 0;
        real = realpath(place, NULL);
        snprintf(program, PATH_MAX, "%s/%s", real && real[1] ? real : "", base);
        free(real);
        free(place);
    }
    return is;
}

/* The first process of Bash OS and its services are scripts as well, known by their places. */
static bool is_service(const char *path, char program[PATH_MAX])
{
    bool is = !strcmp(path, "/init") || !strncmp(path, "/bash-os/", 9);
    if (is)
        snprintf(program, PATH_MAX, "%s", path);
    return is;
}

/* The process of these is that of the shell with a script, but counts as the command. */
static void find_command(Process *p, int folder)
{
    const char *script = script_of(p);
    char path[2 * PATH_MAX], place[PATH_MAX] = "";
    if (!script || (*script != '/' && !link_target(folder, "cwd", place)))
        return;
    snprintf(path, sizeof path, "%s%s%s", place, *place ? "/" : "", script);
    if (is_service(script, p->program) || is_command(path, p->program)) {
        p->length -= (size_t)(script - p->arguments);
        memmove(p->arguments, script, p->length + 1);
    }
}

/* What /proc has of a process. False if it is gone. */
static bool read_process(Process *p, int folder)
{
    size_t length;
    char *stat = read_file(folder, "stat", &length), *start = strchr(stat, '('), *end = strrchr(stat, ')');
    bool good = start && end && end > start && end[1] == ' ';
    if (good) {
        *end = 0;
        snprintf(p->name, sizeof p->name, "%s", start + 1);
        p->state = end[2];
        p->parent = (pid_t)strtol(end + 3, NULL, 10);
        p->arguments = read_file(folder, "cmdline", &p->length);
        link_target(folder, "exe", p->program);
        find_command(p, folder);
    }
    free(stat);
    return good;
}

static int by_number(const void *a, const void *b)
{
    pid_t x = ((const Process *)a)->pid, y = ((const Process *)b)->pid;
    return (x < y) - (x > y);
}

static void omit(Pidof *p, pid_t pid)
{
    p->omitted = xrealloc(p->omitted, (p->omissions + 1) * sizeof *p->omitted);
    p->omitted[p->omissions++] = pid;
}

static const Process *process_of(const Pidof *p, pid_t pid)
{
    size_t i = 0;
    while (i < p->count && p->processes[i].pid != pid)
        i++;
    return i < p->count ? &p->processes[i] : NULL;
}

/* Whether a shell is there only to run pidof, as its command as a file */
static bool is_pidof(const Process *p)
{
    const char *title = p->arguments, *next = title + strlen(title) + 1;
    return !strcmp(base_of(title), "pidof") || (next < title + p->length && !strcmp(next, "--applet"));
}

/* As a program, pidof is one process, and the one that has started it is the shell. Here the caller
 * or a child of it looks for the processes. Then the caller counts as pidof, too, if it is a
 * subshell, which most often exists only for that, or a shell that does nothing else. */
static void find_starter(Pidof *p)
{
    const Process *starter = process_of(p, p->caller);
    while (starter && (starter->pid == dollar_dollar_pid ? is_pidof(starter) : starter->pid == p->caller)) {
        if (starter->pid != getpid())
            omit(p, starter->pid);
        starter = process_of(p, starter->parent);
    }
    if (starter && p->omits_starter)
        omit(p, starter->pid);
}

/* All processes, the one with the highest number first */
static bool read_processes(Pidof *p)
{
    char root[PATH_MAX], other[PATH_MAX];
    DIR *proc = opendir("/proc");
    if (!proc) {
        builtin_error("/proc: %s", strerror(errno));
        return false;
    }
    if (p->same_root && (geteuid() || !link_target(dirfd(proc), "self/root", root)))
        p->same_root = false; /* only root sees that of others */
    for (struct dirent *entry; (entry = readdir(proc));) {
        if (!isdigit((unsigned char)*entry->d_name))
            continue;
        int folder = openat(dirfd(proc), entry->d_name, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (folder < 0)
            continue;
        p->processes = xrealloc(p->processes, (p->count + 1) * sizeof *p->processes);
        Process *process = &p->processes[p->count];
        process->pid = (pid_t)strtol(entry->d_name, NULL, 10);
        if (process->pid == getpid()) { /* as a child of the shell it still looks like that */
            *process = (Process){ .pid = process->pid, .parent = getppid(), .state = 'R', .name = "pidof", .arguments = savestring("pidof"), .length = 5 };
            p->count++;
        } else if (!(p->same_root && (!link_target(folder, "root", other) || strcmp(root, other))) && read_process(process, folder)) {
            p->count++;
        }
        close(folder);
    }
    closedir(proc);
    if (p->count)
        qsort(p->processes, p->count, sizeof *p->processes, by_number);
    return true;
}

/* --- names ---------------------------------------------------------------- */

/* Like a login shell: a dash in front of the first argument, and all others are options. */
static bool like_login(const Process *p)
{
    size_t at = 0;
    while (at < p->length && p->arguments[at] == '-')
        at += strlen(p->arguments + at) + 1;
    return at && (at >= p->length || !p->arguments[at]);
}

/* A name, or a path that is not an absolute one */
static bool fits_name(const Process *p, const char *name)
{
    const char *base = base_of(name), *title = p->arguments;
    /* The name of the process counts only if its first argument is empty, has a blank in it
     * or is like that of a login shell. */
    if ((!*title || strchr(title, ' ') || like_login(p)) && !strcmp(p->name, base))
        return true;
    return !strcmp(title, base) || !strcmp(base == name ? base_of(title) : title, name);
}

/* An absolute path: PATH is without links what NAME is, or NULL if it is not there. */
static bool fits_path(const Process *p, const char *name, const char *path)
{
    return path && (!strcmp(p->program, path) || !strcmp(p->arguments, name));
}

/* An absolute path of a program that was deleted or replaced since, or that is not to be
 * seen, as those of other users. Then its name has to do. */
static bool fits_old_path(const Process *p, const char *name)
{
    size_t length = strlen(name);
    if (!*p->program)
        return fits_name(p, name);
    return !strncmp(p->program, name, length) && (!p->program[length] || !strcmp(p->program + length, " (deleted)"));
}

static bool fits_script(const Process *p, const char *name)
{
    const char *script = script_of(p);
    return script && !strcmp(strchr(name, '/') ? script : base_of(script), name);
}

/* Whether PROCESS may be shown at all: -z and -o decide that. */
static bool admitted(const Pidof *p, const Process *process)
{
    size_t left = p->omissions;
    while (left && p->omitted[left - 1] != process->pid)
        left--;
    return !left && (p->ended || process->state != 'Z');
}

/* Shows the processes for NAME, with OLD those that are left if there are no others. */
static bool show_name(const Pidof *p, const char *name, const char *path, bool old, bool *any)
{
    bool found = false;
    for (size_t i = 0; i < p->count && !(found && p->one); i++) {
        const Process *process = &p->processes[i];
        if (!admitted(p, process))
            continue;
        bool fits = *name != '/' ? fits_name(process, name)
            : !old ? fits_path(process, name, path)
            : fits_old_path(process, name) || (p->scripts && fits_name(process, name));
        if (!fits && !(p->scripts && fits_script(process, name)))
            continue;
        if (!p->quiet) {
            if (*any)
                putchar(p->separator);
            printf("%d", (int)process->pid);
        }
        found = *any = true;
    }
    return found;
}

static int show(const Pidof *p)
{
    bool any = false;
    for (size_t i = 0; i < p->named; i++) {
        const char *name = p->names[i];
        if (!*base_of(name))
            continue;
        char command[PATH_MAX], *path = *name != '/' ? NULL : is_command(name, command) ? savestring(command) : realpath(name, NULL);
        if (!show_name(p, name, path, false, &any) && *name == '/')
            show_name(p, name, path, true, &any);
        free(path);
    }
    if (any && !p->quiet)
        putchar('\n');
    return !any;
}

/* --- options -------------------------------------------------------------- */

static void omit_all(Pidof *p, const char *list)
{
    char *copy = savestring(list), *rest = copy;
    for (char *word; (word = strsep(&rest, ":,;"));) {
        pid_t pid = (pid_t)strtol(word, NULL, 10);
        if (!strcmp(word, "%PPID"))
            p->omits_starter = true;
        else if (pid < 1)
            say("illegal omit pid value", word);
        else
            omit(p, pid);
    }
    free(copy);
}

/* False after a wrong one */
static bool read_options(Pidof *p, WORD_LIST *list)
{
    bool operands = false;
    for (; list; list = list->next) {
        char *word = list->word->word;
        if (operands || *word != '-' || !word[1]) {
            p->names = xrealloc(p->names, (p->named + 1) * sizeof *p->names);
            p->names[p->named++] = word;
            continue;
        }
        if (word[1] == '-') {
            if (word[2])
                return false;
            operands = true;
            continue;
        }
        while (*++word) {
            switch (*word) {
            case 'c': p->same_root = true; break;
            case 'h': p->help = true; break;
            case 'n': break; /* no file is looked at that can be on another machine */
            case 'q': p->quiet = true; break;
            case 's': p->one = true; break;
            case 'x': p->scripts = true; break;
            case 'z': p->ended = true; break;
            case 'd':
            case 'o': {
                const char *value = word + 1;
                if (!*value) {
                    if (!(list = list->next))
                        return false;
                    value = list->word->word;
                }
                if (*word == 'd')
                    p->separator = *value;
                else
                    omit_all(p, value);
                goto next;
            }
            default: return false;
            }
        }
    next:;
    }
    return true;
}

int pidof_builtin(WORD_LIST *list)
{
    Pidof p = { .separator = ' ', .caller = getpid() };
    int status = 1;
    if (!read_options(&p, list)) {
        say("invalid options on command line", NULL);
    } else if (p.help) {
        builtin_help();
        status = 0;
    } else if (p.named) {
        /* In a process of its own, as the shell is one of those that can be asked for. */
        bos_child_wait guard;
        pid_t child = bos_program_start(&guard, 1);
        if (!child) {
            status = 1;
            if (read_processes(&p)) {
                find_starter(&p);
                status = show(&p);
            }
            fflush(stdout);
            _exit(status);
        }
        if (child > 0)
            status = bos_program_end(&guard, child, 1);
    }
    free(p.omitted);
    free(p.names);
    return status;
}

char *pidof_doc[] = {
    "Show the numbers of the processes of each PROGRAM, the newest first.",
    "",
    "PROGRAM is a name, or a path. An absolute one also finds processes that were started",
    "by another name.",
    "",
    "  -c          only those with the same root directory; for root only",
    "  -d CHAR     put CHAR between the numbers, not a blank",
    "  -n          accepted: no file is looked at that could be on another machine",
    "  -o PID,...  leave these out. %PPID is the process that has started pidof.",
    "  -q          show nothing",
    "  -s          only one for each PROGRAM",
    "  -x          also scripts with this name, if they were started by it",
    "  -z          also those that have ended and still wait for their parent",
    "  -h          show this help",
    "",
    "Exit status: 0 if there is one, otherwise 1.",
    NULL
};

struct builtin pidof_struct = {
    "pidof", pidof_builtin, BUILTIN_ENABLED, pidof_doc, "pidof [-cnqsxz] [-d CHAR] [-o PID,...]... PROGRAM...", NULL
};
