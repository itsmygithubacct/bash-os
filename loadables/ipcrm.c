/* SPDX-License-Identifier: MIT */
/* ipcrm: remove System V and POSIX message queues, shared memory and
   semaphores. Written for bash-os from ipcrm(1), msgctl(2), shmctl(2),
   semctl(2), mq_overview(7), shm_overview(7), sem_overview(7) and the observed
   behaviour of util-linux 2.41. */
#include <config.h>
#include <sys/types.h>
#include <sys/ipc.h>
#include <sys/msg.h>
#include <sys/sem.h>
#include <sys/shm.h>
#include <sys/syscall.h>
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"
#include "bos-gnu-help.h"
#include "finish-output.h"

enum { IR_SHM, IR_PSHM, IR_SEM, IR_PSEM, IR_MSG, IR_PMSG, IR_KINDS };
static const struct { const char *word, *name, *file; } ir_kind[IR_KINDS] = {
    { "shm", "shared memory segment", "/proc/sysvipc/shm" }, { "pshm", "POSIX shared memory", "/dev/shm" },
    { "sem", "semaphore", "/proc/sysvipc/sem" }, { "psem", "POSIX semaphore", "/dev/shm" },
    { "msg", "message queue", "/proc/sysvipc/msg" }, { "pmsg", "POSIX message queue", "/dev/mqueue" }
};

static WORD_LIST *ir_words;
static const char *ir_prog;
static int ir_verbose;

static void __attribute__ ((noreturn))
ir_usage (const char *before, const char *what)
{
    fflush (stdout);
    builtin_error ("%s%s", before, what);
    bos_try_help (ir_prog);
    _exit (EXECUTION_FAILURE);
}

static int
ir_drop (int kind, int id)
{
    if (kind == IR_SHM)
        return shmctl (id, IPC_RMID, NULL);
    if (kind == IR_MSG)
        return msgctl (id, IPC_RMID, NULL);
    return semctl (id, 0, IPC_RMID, 0);
}

/* Say why TEXT, a key or an id, was refused. */
static int
ir_refused (const char *what, const char *text, int error)
{
    if (error == EACCES || error == EPERM)
        builtin_error ("permission denied for %s (%s)", what, text);
    else if (error == EINVAL)
        builtin_error ("invalid %s (%s)", what, text);
    else if (error == EIDRM)
        builtin_error ("already removed %s (%s)", what, text);
    else if (error == ENOENT)
        builtin_error ("invalid %s (%s)", what, text);
    else
        builtin_error ("%s failed: %s", what, strerror (error));
    return 1;
}

static int
ir_id (int kind, int id, const char *text)
{
    if (ir_verbose)
        printf ("removing %s id `%d'\n", ir_kind[kind].name, id);
    return ir_drop (kind, id) ? ir_refused ("id", text, errno) : 0;
}

static int
ir_number (const char *text)
{
    char *end;
    errno = 0;
    long n = strtol (text, &end, 10);
    if (end == text || *end) {
        builtin_error ("failed to parse argument: '%s'", text);
        _exit (EXECUTION_FAILURE);
    }
    if (errno || n < INT_MIN || n > INT_MAX) {
        builtin_error ("failed to parse argument: '%s': %s", text, strerror (ERANGE));
        _exit (EXECUTION_FAILURE);
    }
    return (int) n;
}

static int
ir_key (int kind, const char *text)
{
    char *end;
    errno = 0;
    unsigned long key = strtoul (text, &end, 0);
    if (end == text || *end || errno) {
        if (errno && end != text && !*end)
            builtin_error ("failed to parse argument: '%s': %s", text, strerror (errno));
        else
            builtin_error ("failed to parse argument: '%s'", text);
        _exit (EXECUTION_FAILURE);
    }
    if ((key_t) key == IPC_PRIVATE) {
        builtin_error ("illegal key (%s)", text);
        return 1;
    }
    int id = kind == IR_SHM ? shmget ((key_t) key, 0, 0) : kind == IR_MSG ? msgget ((key_t) key, 0)
             : semget ((key_t) key, 0, 0);
    if (id < 0)
        return ir_refused ("key", text, errno);
    return ir_id (kind, id, text);
}

/* Remove a POSIX object by name, which may begin with "/". */
static int
ir_name (int kind, const char *name)
{
    char path[PATH_MAX];
    const char *bare = name + strspn (name, "/");
    int rc;
    if (ir_verbose)
        printf ("removing %s `%s'\n", ir_kind[kind].name, name);
    if (kind == IR_PMSG) {
        rc = *name == '/' ? (int) syscall (SYS_mq_unlink, name + 1) : -1;
        if (*name != '/')
            errno = EINVAL;
    } else if (!*bare || strchr (bare, '/')
               || (size_t) snprintf (path, sizeof path, "/dev/shm/%s%s", kind == IR_PSEM ? "sem." : "", bare)
                      >= sizeof path) {
        rc = -1;
        errno = ENOENT;
    } else
        rc = unlink (path);
    if (!rc)
        return 0;
    if (errno == ENOENT)
        builtin_error ("name `%s' not found", name);
    else if (errno == EACCES || errno == EPERM)
        builtin_error ("permission denied for name `%s'", name);
    else
        builtin_error ("name failed: %s", strerror (errno));
    return 1;
}

static int
ir_all (int kind)
{
    char text[NAME_MAX + 2];
    int bad = 0;
    if (kind == IR_SHM || kind == IR_SEM || kind == IR_MSG) {
        FILE *f = fopen (ir_kind[kind].file, "re");
        char *line = NULL;
        size_t room = 0, n = 0;
        int id, *ids = NULL;
        while (f && getline (&line, &room, f) > 0)
            if (sscanf (line, "%*d %d", &id) == 1) {
                ids = xrealloc (ids, (n + 1) * sizeof *ids);
                ids[n++] = id;
            }
        for (size_t i = 0; i < n; i++) {
            snprintf (text, sizeof text, "%d", ids[i]);
            bad |= ir_id (kind, ids[i], text);
        }
        free (ids);
        free (line);
        if (f)
            fclose (f);
        return bad;
    }
    DIR *d = opendir (ir_kind[kind].file);
    for (struct dirent *e; d && !bad && (e = readdir (d));) {
        int sem = !strncmp (e->d_name, "sem.", 4);
        if (!strcmp (e->d_name, ".") || !strcmp (e->d_name, "..") || (kind != IR_PMSG && sem != (kind == IR_PSEM)))
            continue;
        snprintf (text, sizeof text, "%s%s", kind == IR_PMSG ? "/" : "", e->d_name + (kind == IR_PSEM ? 4 : 0));
        /* Debian's names each one twice. */
        if (ir_verbose)
            printf ("removing %s `%s'\n", ir_kind[kind].name, text);
        bad = ir_name (kind, text);
    }
    if (d)
        closedir (d);
    /* What cannot be removed there ends the command. */
    if (bad)
        _exit (bos_finish_output (EXECUTION_FAILURE));
    return 0;
}

/* The old way: ipcrm shm|msg|sem ID... */
static int
ir_old (WORD_LIST *w)
{
    const char *word = w->word->word;
    int bad = 0, kind = !strcmp (word, "shm") ? IR_SHM : !strcmp (word, "msg") ? IR_MSG : IR_SEM;
    if (!w->next)
        ir_usage ("not enough arguments", "");
    while ((w = w->next)) {
        char *end;
        errno = 0;
        long id = strtol (w->word->word, &end, 10);
        if (end == w->word->word || *end || errno || id < INT_MIN || id > INT_MAX) {
            builtin_error ("invalid id: %s", w->word->word);
            bad = 1;
        } else if (ir_drop (kind, (int) id))
            bad = ir_refused ("id", w->word->word, errno);
    }
    if (!bad)
        puts ("resource(s) deleted");
    return bad;
}

static void
ir_main (int argc, char **unused)
{
    static const struct bos_longopt longs[] = {
        { "shmem-id", BOS_REQ_ARG, 'm' }, { "shmem-key", BOS_REQ_ARG, 'M' },
        { "posix-shmem", BOS_REQ_ARG, BOS_OPT_FIRST + IR_PSHM }, { "queue-id", BOS_REQ_ARG, 'q' },
        { "queue-key", BOS_REQ_ARG, 'Q' }, { "posix-mqueue", BOS_REQ_ARG, BOS_OPT_FIRST + IR_PMSG },
        { "semaphore-id", BOS_REQ_ARG, 's' }, { "semaphore-key", BOS_REQ_ARG, 'S' },
        { "posix-semaphore", BOS_REQ_ARG, BOS_OPT_FIRST + IR_PSEM }, { "all", BOS_OPT_ARG, 'a' },
        { "verbose", BOS_NO_ARG, 'v' }, { "version", BOS_NO_ARG, 'V' }, { "help", BOS_NO_ARG, 'h' }, { NULL, 0, 0 }
    };
    int option, bad = 0, all = 0, kind = -1;
    bos_getopt g;
    (void) argc;
    (void) unused;
    ir_verbose = 0;
    if (!ir_words)
        ir_usage ("bad usage", "");
    if (!strcmp (ir_words->word->word, "shm") || !strcmp (ir_words->word->word, "msg")
        || !strcmp (ir_words->word->word, "sem"))
        _exit (bos_finish_output (ir_old (ir_words)));
    bos_getopt_init (&g, ir_prog, "m:M:q:Q:s:S:a::vhV", longs, ir_words);
    while ((option = bos_getopt_next (&g)) != -1)
        switch (option) {
        case 'm': bad |= ir_id (IR_SHM, ir_number (g.optarg), g.optarg); break;
        case 'q': bad |= ir_id (IR_MSG, ir_number (g.optarg), g.optarg); break;
        case 's': bad |= ir_id (IR_SEM, ir_number (g.optarg), g.optarg); break;
        case 'M': bad |= ir_key (IR_SHM, g.optarg); break;
        case 'Q': bad |= ir_key (IR_MSG, g.optarg); break;
        case 'S': bad |= ir_key (IR_SEM, g.optarg); break;
        case BOS_OPT_FIRST + IR_PSHM: case BOS_OPT_FIRST + IR_PMSG: case BOS_OPT_FIRST + IR_PSEM:
            bad |= ir_name (option - BOS_OPT_FIRST, g.optarg);
            break;
        case 'a':
            all = 1;
            kind = -1;
            for (int i = 0; g.optarg && i < IR_KINDS; i++)
                if (!strcmp (g.optarg, ir_kind[i].word))
                    kind = i;
            if (g.optarg && kind < 0) {
                builtin_error ("unknown argument: %s", g.optarg);
                _exit (EXECUTION_FAILURE);
            }
            break;
        case 'v': ir_verbose = 1; break;
        case 'h':
            if (!bos_gnu_help ("ipcrm"))
                builtin_help ();
            return;
        case 'V':
            puts ("ipcrm from util-linux 2.41 (bash-os)");
            return;
        default:
            fflush (stdout);
            _exit (EXECUTION_FAILURE);
        }
    for (int i = 0; all && i < IR_KINDS; i++)
        if (kind < 0 || kind == i)
            bad |= ir_all (i);
    if (g.noperands)
        ir_usage ("unknown argument: ", g.operands[0]);
    _exit (bos_finish_output (bad));
}

int
ipcrm_builtin (WORD_LIST *list)
{
    ir_prog = bos_shim_prog_name ("ipcrm");
    ir_words = list;
    return bos_run_apart_output (list, ir_main);
}

char *ipcrm_doc[] = {
    "Remove message queues, shared memory and semaphores.",
    "",
    "Options:",
    "  -m, --shmem-id ID           a shared memory segment",
    "  -M, --shmem-key KEY         the one with this key",
    "      --posix-shmem NAME      POSIX shared memory",
    "  -q, --queue-id ID           a message queue",
    "  -Q, --queue-key KEY         the one with this key",
    "      --posix-mqueue NAME     a POSIX message queue; NAME begins with /",
    "  -s, --semaphore-id ID       a set of semaphores",
    "  -S, --semaphore-key KEY     the one with this key",
    "      --posix-semaphore NAME  a POSIX semaphore",
    "  -a, --all[=KIND]            all, or all of shm, pshm, msg, pmsg, sem or psem;",
    "                              pshm is every file in /dev/shm",
    "  -v, --verbose               say what is removed",
    "  -h, --help                  show this help",
    "  -V, --version               show the version",
    "",
    "The older form names a kind and its ids: ipcrm shm|msg|sem ID...",
    "",
    "Exit Status:",
    "0, or 1 when something could not be removed.",
    (char *) NULL
};

struct builtin ipcrm_struct = {
    "ipcrm", ipcrm_builtin, BUILTIN_ENABLED, ipcrm_doc,
    "ipcrm [OPTION]... | ipcrm shm|msg|sem ID...", 0
};
