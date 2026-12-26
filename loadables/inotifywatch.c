/* SPDX-License-Identifier: MIT */
/* inotifywatch: count what happens to files. Written for bash-os from the manual
   page and the observed behaviour of inotify-tools 4.23. */
#include <config.h>
#include "loadables.h"
#include "inotify-watch.h"

static WORD_LIST *ic_words;
static volatile sig_atomic_t ic_stop;
static uint32_t ic_key;                 /* the events to sort by; 0: all */
static int ic_ascending;

static const struct bos_longopt ic_longs[] = {
    IW_LONG_OPTIONS,
    { "verbose", BOS_NO_ARG, 'v' }, { "zero", BOS_NO_ARG, 'z' }, { "ascending", BOS_REQ_ARG, 'a' },
    { "descending", BOS_REQ_ARG, 'd' }, { NULL, 0, 0 }
};

/* The columns. */
static const struct iw_name ic_columns[] = {
    { "access", IN_ACCESS }, { "modify", IN_MODIFY }, { "attrib", IN_ATTRIB }, { "close_write", IN_CLOSE_WRITE },
    { "close_nowrite", IN_CLOSE_NOWRITE }, { "open", IN_OPEN }, { "moved_from", IN_MOVED_FROM },
    { "moved_to", IN_MOVED_TO }, { "move_self", IN_MOVE_SELF }, { "create", IN_CREATE }, { "delete", IN_DELETE },
    { "delete_self", IN_DELETE_SELF }, { "unmount", IN_UNMOUNT }, { NULL, 0 }
};

static void
ic_signal (int number)
{
    (void) number;
    ic_stop = 1;
}

/* How often an event of MASK happened to F. */
static unsigned long
ic_count (const struct iw_file *f, uint32_t mask)
{
    unsigned long sum = 0;

    for (int bit = 0; bit < 32; bit++)
        if (mask >> bit & 1)
            sum += f->count[bit];
    return sum;
}

static int
ic_order (const void *a, const void *b)
{
    const struct iw_file *x = a, *y = b;
    unsigned long m = ic_key ? ic_count (x, ic_key) : x->total, n = ic_key ? ic_count (y, ic_key) : y->total;

    if (m != n)
        return (m < n) == ic_ascending ? -1 : 1;
    return (x->wd > y->wd) - (x->wd < y->wd);
}

static void
ic_show (int zero, int all)
{
    unsigned long sum[sizeof ic_columns / sizeof *ic_columns] = { 0 }, total = 0;

    for (size_t i = 0; i < iw_nfiles; i++) {
        total += iw_files[i].total;
        for (int c = 0; ic_columns[c].name; c++)
            sum[c] += ic_count (iw_files + i, ic_columns[c].mask);
    }
    if (!total) {
        iw_say ("No events occurred.");
        return;
    }
    for (int c = 0; ic_columns[c].name; c++)    /* now: is there such a column? */
        sum[c] = sum[c] || (zero && (iw_wanted & ic_columns[c].mask) && !(all && ic_columns[c].mask == IN_UNMOUNT));
    qsort (iw_files, iw_nfiles, sizeof *iw_files, ic_order);
    fputs ("total  ", stdout);
    for (int c = 0; ic_columns[c].name; c++)
        if (sum[c])
            printf ("%s  ", ic_columns[c].name);
    puts ("filename");
    for (size_t i = 0; i < iw_nfiles; i++) {
        const struct iw_file *f = iw_files + i;
        if (f->gone || (!f->total && !zero))
            continue;
        printf ("%-5lu  ", f->total);
        for (int c = 0; ic_columns[c].name; c++)
            if (sum[c])
                printf ("%-*lu  ", (int) strlen (ic_columns[c].name), ic_count (f, ic_columns[c].mask));
        puts (f->path);
    }
}

static void
ic_main (int argc, char **argv)
{
    const char *names = NULL, *key = NULL;
    int verbose = 0, zero = 0;
    long seconds = 0;
    bos_getopt g;

    (void) argc;
    (void) argv;
    iw_program = "inotifywatch";
    bos_getopt_init (&g, iw_program, "hrPa:d:zve:t:", ic_longs, ic_words);
    g.no_hint = 1;
    for (int c; (c = bos_getopt_next (&g)) != -1;)
        switch (c) {
        case 'v': verbose = 1; break;
        case 'z': zero = 1; break;
        case 't': seconds = iw_seconds (g.optarg); break;
        case 'a':
        case 'd':
            if (key)
                IW_FAIL ("Please specify -a or -d once only!");
            key = g.optarg;
            ic_ascending = c == 'a';
            ic_key = iw_event_mask (key, strlen (key));
            if (!ic_key && strcasecmp (key, "total"))
                IW_FAIL ("'%s' is not a valid key for sorting!", key);
            break;
        default: iw_option (c, g.optarg, &names);
        }
    if (iw_wanted && ic_key && !(iw_wanted & ic_key))
        IW_FAIL ("Can't sort by an event which isn't being watched for!");
    int all = !iw_wanted;
    iw_take_names (names, &g);
    iw_open (0);                        /* only a wanted event tells of a new folder */
    iw_say ("Establishing watches...");
    for (size_t i = 0; i < iw_npaths; i++) {
        if (verbose && iw_recursive)
            iw_say ("Setting up watch(es) on %s", iw_paths[i]);
        if (iw_add_path (iw_paths[i]))
            iw_cannot ("Failed to watch", iw_paths[i]);
        if (verbose && iw_recursive)
            iw_say ("OK, %s is now being watched.", iw_paths[i]);
    }
    if (verbose)
        iw_say ("Total of %zu watches.", iw_nfiles);
    iw_say ("Finished establishing watches, now collecting statistics.");
    if (seconds < 0)
        IW_FAIL ("Negative timeout specified - abort!");
    if (verbose && seconds)
        iw_say ("Will listen for events for %ld seconds.", seconds);

    /* until a signal comes, also the one of the clock */
    static const int ends[] = { SIGINT, SIGHUP, SIGTERM, SIGALRM };
    struct sigaction act = { .sa_handler = ic_signal };
    sigset_t blocked, open;
    sigemptyset (&blocked);
    for (int i = 0; i < 4; i++) {
        sigaddset (&blocked, ends[i]);
        sigaction (ends[i], &act, NULL);
    }
    sigprocmask (SIG_BLOCK, &blocked, &open);
    for (int i = 0; i < 4; i++)
        sigdelset (&open, ends[i]);
    if (seconds)
        alarm (seconds > UINT_MAX ? UINT_MAX : (unsigned) seconds);
    const struct inotify_event *e;
    for (struct iw_file *f; (e = iw_next (&f, NULL, &open, &ic_stop));) {
        if (!iw_passes (f, e))
            continue;
        if (e->mask & (iw_wanted | IN_IGNORED)) {
            f->total++;                 /* also the end of a watch */
            for (int bit = 0; bit < 32; bit++)
                f->count[bit] += e->mask & iw_wanted & (IN_ALL_EVENTS | IN_UNMOUNT) & UINT32_C (1) << bit ? 1 : 0;
        }
        if (iw_recursive)
            iw_follow (f, e);
    }
    ic_show (zero, all);
    iw_end (0);
}

int
inotifywatch_builtin (WORD_LIST *list)
{
    ic_words = list;
    return bos_run_apart (list, ic_main);
}

char *inotifywatch_doc[] = {
    "Count the events of each FILE, and of the files in a folder, until the time is",
    "over or a signal such as that of Ctrl-C comes; then show a table.",
    "",
    "Options:",
    "  -t, --timeout SECONDS   end after so long",
    "  -r, --recursive         also watch all folders in a folder, new ones too",
    "  -P, --no-dereference    watch links themselves",
    "  -e, --event EVENT[,...] count only these events",
    "  -z, --zero              also show files and events without a count",
    "  -a, --ascending EVENT   sort by EVENT, or \"total\", with the least first",
    "  -d, --descending EVENT  the same with the most first",
    "      --fromfile FILE     read names from FILE, one in a line (\"-\": stdin)",
    "  @FILE                   leave out this file or folder",
    "      --exclude REGEX     leave out events of paths that match",
    "      --excludei REGEX    the same for letters of either case",
    "      --include REGEX     only events of paths that match",
    "      --includei REGEX    the same for letters of either case",
    "  -v, --verbose           tell more of what is done",
    "  -h, --help              show this help",
    "",
    "Events:",
    "  access modify attrib close_write close_nowrite close open moved_from",
    "  moved_to move move_self create delete delete_self unmount",
    "",
    "Exit Status:",
    "0; 1 for errors.",
    (char *) NULL
};

struct builtin inotifywatch_struct = {
    "inotifywatch", inotifywatch_builtin, BUILTIN_ENABLED, inotifywatch_doc,
    "inotifywatch [OPTION]... FILE...", 0
};
