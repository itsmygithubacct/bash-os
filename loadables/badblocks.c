/* SPDX-License-Identifier: MIT */
/* badblocks: look for blocks of a disk that cannot be read or written, as in
   e2fsprogs 1.47. Written from the manual page and observed behaviour.

   The block numbers of -w are the right ones: Debian's program adds the
   length of the chunk to those that fail the comparison.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#include <config.h>

#include "loadables.h"

#include <fcntl.h>
#include <linux/fs.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/random.h>
#include <sys/time.h>
#include <time.h>

#include "bos-gnu-help.h"
#include "ext-mounted.h"
#include "gnu-longopt.h"
#include "run-apart.h"

enum { BB_READ, BB_WRITE, BB_KEEP };
enum { BB_ERR_READ, BB_ERR_WRITE, BB_ERR_CONTENT };
enum { BB_ALIGN = 4096, BB_RANDOM = -1, BB_ERASED = 49 };

static uint64_t bb_total;               /* what the percentage refers to */
static int bb_fd, bb_verbose, bb_show, bb_buffered, bb_direct;
static size_t bb_size = 1024;
static uint64_t bb_chunk = 64, bb_first, bb_end, bb_limit, bb_delay;
static volatile uint64_t bb_at;
static uint64_t *bb_list;               /* the known bad blocks, in order */
static size_t bb_known, bb_room;
static unsigned bb_errors[3], bb_found;
static FILE *bb_out;
static struct timespec bb_start;
static int64_t *bb_patterns;
static size_t bb_npatterns;

static const int bb_ends[] = { SIGHUP, SIGINT, SIGPIPE, SIGTERM, SIGUSR1, SIGUSR2 };

static void __attribute__ ((noreturn))
bb_usage (void)
{
    fputs ("Usage: badblocks [-b block_size] [-i input_file] [-o output_file] [-svwnfBX]\n"
           "       [-c blocks_at_once] [-d delay_factor_between_reads] [-e max_bad_blocks]\n"
           "       [-p num_passes] [-t test_pattern [-t test_pattern [...]]]\n"
           "       device [last_block [first_block]]\n", stderr);
    _exit (1);
}

static uint64_t
bb_number (const char *text, const char *what, uint64_t most)
{
    char *end;
    unsigned long long n = strtoull (text, &end, 0);

    if (*end)
        fprintf (stderr, "badblocks: invalid %s - %s\n", what, text);
    else if (n > most)
        fprintf (stderr, "badblocks: %s too large - %llu\n", what, n);
    else
        return n;
    _exit (1);
}

static void __attribute__ ((noreturn))
bb_fail (const char *what)
{
    fprintf (stderr, "badblocks: %s while %s\n", strerror (errno), what);
    _exit (1);
}

/* ---- the list ---- */

/* The place of BLOCK in the list, or where it would be. */
static size_t
bb_place (uint64_t block)
{
    size_t low = 0, high = bb_known;

    while (low < high)
    {
        size_t middle = (low + high) / 2;
        if (bb_list[middle] < block)
            low = middle + 1;
        else
            high = middle;
    }
    return low;
}

static int
bb_add (uint64_t block)
{
    size_t at = bb_place (block);

    if (at < bb_known && bb_list[at] == block)
        return 0;
    if (bb_known == bb_room)
    {
        size_t room = bb_room ? bb_room * 2 : 256;
        uint64_t *list = realloc (bb_list, room * sizeof *list);
        if (list == NULL)
            bb_fail ("adding to in-memory bad block list");
        bb_list = list;
        bb_room = room;
    }
    memmove (bb_list + at + 1, bb_list + at, (bb_known - at) * sizeof *bb_list);
    bb_list[at] = block;
    bb_known++;
    return 1;
}

static void
bb_bad (uint64_t block, int kind)
{
    if (!bb_add (block))
        return;
    fprintf (bb_out, "%llu\n", (unsigned long long) block);
    fflush (bb_out);
    bb_found++;
    bb_errors[kind]++;
}

static void
bb_read_list (const char *name)
{
    FILE *in = strcmp (name, "-") == 0 ? stdin : fopen (name, "re");
    unsigned long long n;
    int r;

    if (in == NULL)
    {
        fprintf (stderr, "badblocks: %s while trying to open %s\n", strerror (errno), name);
        _exit (1);
    }
    while ((r = fscanf (in, "%llu", &n)) == 1)
        bb_add (n);
    if (r == 0)
    {
        fputs ("badblocks: input file - bad format\n", stderr);
        _exit (1);
    }
    if (in != stdin)
        fclose (in);
}

/* ---- what the user sees ---- */

static void
bb_progress (void)
{
    char text[160];
    struct timespec now;
    unsigned long s;
    double done = bb_total ? 100.0 * (double) bb_at / (double) bb_total : 0;
    int n;

    if (bb_total == 0)
        return;
    clock_gettime (CLOCK_MONOTONIC, &now);
    s = (unsigned long) (now.tv_sec - bb_start.tv_sec);
    n = snprintf (text, sizeof text, "%6.2f%% done, ", done);
    if (s >= 3600)
        n += snprintf (text + n, sizeof text - (size_t) n, "%lu:%02lu:%02lu", s / 3600, s / 60 % 60, s % 60);
    else
        n += snprintf (text + n, sizeof text - (size_t) n, "%lu:%02lu", s / 60, s % 60);
    n += snprintf (text + n, sizeof text - (size_t) n, " elapsed. (%u/%u/%u errors)", bb_errors[0], bb_errors[1], bb_errors[2]);
    fputs (text, stderr);
    memset (text, '\b', (size_t) n);
    fwrite (text, 1, (size_t) n, stderr);
    fflush (stderr);
}

static volatile sig_atomic_t bb_tick, bb_stop;

static void
bb_on_alarm (int sig)
{
    (void) sig;
    bb_tick = 1;
    alarm (1);
}

static void
bb_on_end (int sig)
{
    (void) sig;
    bb_stop = 1;
}

/* Between two accesses: the state of the test, or its end. */
static void
bb_look (void)
{
    if (bb_stop)
    {
        fflush (bb_out);
        fprintf (stderr, "\n\nInterrupted at block %llu\n", (unsigned long long) bb_at);
        fflush (stderr);
        _exit (1);
    }
    if (bb_tick)
    {
        bb_tick = 0;
        bb_progress ();
    }
}

static void
bb_phase (int comparing)
{
    bb_total = comparing ? bb_end : bb_end - 1;
    bb_at = bb_first;
    if (bb_show)
    {
        bb_progress ();
        bb_tick = 0;
        signal (SIGALRM, bb_on_alarm);
        alarm (1);
    }
}

static void
bb_phase_end (void)
{
    if (bb_show)
    {
        alarm (0);
        bb_tick = 0;
    }
    if (bb_show || bb_verbose)
        fprintf (stderr, "done%*s\n", BB_ERASED, "");
}

static int
bb_enough (void)
{
    if (!bb_limit || bb_found < bb_limit)
        return 0;
    fputs ("Too many bad blocks, aborting test\n", stderr);
    return 1;
}

/* ---- the disk ---- */

static void
bb_sync (void)
{
    if (!bb_buffered)
        return;
    if (fsync (bb_fd) == 0 && ioctl (bb_fd, BLKFLSBUF, 0) == 0)
        return;
    fprintf (stderr, "badblocks: %s during ext2fs_sync_device\n", strerror (errno));
}

/* Past the cache of the system when the size, the place and the buffer allow it. */
static void
bb_set_direct (const unsigned char *data, uint64_t count, uint64_t block)
{
    int want = !bb_buffered && ((count * bb_size) | (block * bb_size) | (uintptr_t) data) % BB_ALIGN == 0, flags;

    if (want == bb_direct)
        return;
    bb_direct = want;
    flags = fcntl (bb_fd, F_GETFL);
    if (flags < 0 || fcntl (bb_fd, F_SETFL, want ? flags | O_DIRECT : flags & ~O_DIRECT) < 0)
        fprintf (stderr, "set_o_direct: %s\n", strerror (errno));
}

static int
bb_seek (uint64_t block)
{
    off_t to = (off_t) (block * bb_size);

    errno = 0;
    if (lseek (bb_fd, to, SEEK_SET) == to)
        return 0;
    fprintf (stderr, "badblocks: %s%sduring seek\n", errno ? strerror (errno) : "", errno ? " " : "");
    return -1;
}

/* Read COUNT blocks; how many could be read. */
static uint64_t
bb_get (unsigned char *data, uint64_t count, uint64_t block)
{
    struct timespec before, after;
    ssize_t got;

    bb_look ();
    bb_set_direct (data, count, block);
    bb_seek (block);
    clock_gettime (CLOCK_MONOTONIC, &before);
    got = read (bb_fd, data, count * bb_size);
    if (bb_delay)
    {
        int64_t us;

        clock_gettime (CLOCK_MONOTONIC, &after);
        us = (after.tv_sec - before.tv_sec) * 1000000 + (after.tv_nsec - before.tv_nsec) / 1000;
        us = us * (int64_t) bb_delay / 100;
        us = us < 100 ? 100 : us;
        after.tv_sec = us / 1000000;
        after.tv_nsec = us % 1000000 * 1000;
        nanosleep (&after, NULL);
    }
    if (got < 0)
        got = 0;
    if (got & 511)
        fprintf (stderr, "Weird value (%zd) in do_read\n", got);
    return (uint64_t) got / bb_size;
}

static uint64_t
bb_put (const unsigned char *data, uint64_t count, uint64_t block)
{
    ssize_t got;

    bb_set_direct (data, count, block);
    bb_seek (block);
    got = write (bb_fd, data, count * bb_size);
    return got < 0 ? 0 : (uint64_t) got / bb_size;
}

static unsigned char *
bb_buffer (uint64_t blocks)
{
    void *memory = NULL;

    if (blocks > SIZE_MAX / 2 / bb_size || posix_memalign (&memory, BB_ALIGN, blocks * bb_size))
    {
        fprintf (stderr, "badblocks: %s while allocating buffers\n", strerror (ENOMEM));
        _exit (1);
    }
    return memory;
}

/* Fill COUNT blocks with PATTERN and say which it is. */
static void
bb_fill (unsigned char *data, uint64_t count, int64_t pattern)
{
    size_t size = count * bb_size;
    unsigned char part[4];
    int n;

    if (pattern == BB_RANDOM)
    {
        for (size_t at = 0; at < size;)
        {
            ssize_t got = getrandom (data + at, size - at, 0);
            if (got > 0)
                at += (size_t) got;
            else if (errno != EINTR)
                bb_fail ("making a random pattern");
        }
        if (bb_show || bb_verbose)
            fputs ("Testing with random pattern: ", stderr);
        return;
    }
    n = pattern > 0xFFFFFF ? 4 : pattern > 0xFFFF ? 3 : pattern > 0xFF ? 2 : 1;
    for (int i = 0; i < n; i++)
        part[i] = (unsigned char) (pattern >> 8 * (n - 1 - i));
    for (size_t i = 0; i < size; i++)
        data[i] = part[i % (size_t) n];
    if (bb_show || bb_verbose)
    {
        fputs ("Testing with pattern 0x", stderr);
        for (int i = 0; i < n; i++)
            fprintf (stderr, "%02x", part[i]);
        fputs (": ", stderr);
    }
}

/* ---- the tests ---- */

/* Go through the blocks once: read them (and compare them with WANT when it
   is given), or write WANT. A chunk that fails is repeated block for block. */
static void
bb_walk (unsigned char *data, const unsigned char *want, int writing)
{
    uint64_t try = bb_chunk, recover = UINT64_MAX;

    while (bb_at < bb_end)
    {
        const unsigned char *part = want ? want + (bb_at - bb_first) % bb_chunk * bb_size : NULL;
        uint64_t at = bb_at, got;
        size_t next = bb_place (at);

        if (bb_enough ())
            break;
        if (next < bb_known && bb_list[next] == at)
        {
            bb_at = at + 1;
            goto recovered;
        }
        if (next < bb_known && at + try > bb_list[next])
            try = bb_list[next] - at;
        if (at + try > bb_end)
            try = bb_end - at;
        if (writing)
        {
            bb_look ();
            got = bb_put (part, try, at);
        }
        else
        {
            got = bb_get (data, try, at);
            for (uint64_t i = 0; part && i < got; i++)
                if (memcmp (data + i * bb_size, part + i * bb_size, bb_size))
                    bb_bad (at + i, BB_ERR_CONTENT);
        }
        if (got == 0 && try == 1)
        {
            bb_bad (at, writing ? BB_ERR_WRITE : BB_ERR_READ);
            got = 1;
        }
        bb_at = at + got;
        if (got != try)
        {
            try = 1;
            if (recover == UINT64_MAX)
                recover = at + bb_chunk;
            continue;
        }
    recovered:
        if (recover != UINT64_MAX && bb_at >= recover)
        {
            try = bb_chunk;
            recover = UINT64_MAX;
        }
    }
}

static void
bb_test_read (void)
{
    unsigned char *data = bb_buffer (bb_chunk), *want = NULL;

    bb_sync ();
    if (bb_verbose)
        fprintf (stderr, "Checking blocks %llu to %llu\n", (unsigned long long) bb_first, (unsigned long long) bb_end - 1);
    if (bb_npatterns)
    {
        if (bb_show || bb_verbose)
            fputs ("Checking for bad blocks in read-only mode\n", stderr);
        want = bb_buffer (bb_chunk * 2);
        bb_fill (want, bb_chunk * 2, bb_patterns[0]);
    }
    else if (bb_show || bb_verbose)
        fputs ("Checking for bad blocks (read-only test): ", stderr);
    bb_phase (0);
    bb_walk (data, want, 0);
    bb_phase_end ();
    free (data);
    free (want);
}

static void
bb_test_write (void)
{
    static const int64_t usual[] = { 0xaa, 0x55, 0xff, 0x00 };
    const int64_t *patterns = bb_npatterns ? bb_patterns : usual;
    size_t n = bb_npatterns ? bb_npatterns : 4;
    unsigned char *data = bb_buffer (bb_chunk), *want = bb_buffer (bb_chunk * 2);

    bb_sync ();
    if (bb_verbose)
        fprintf (stderr, "Checking for bad blocks in read-write mode\nFrom block %llu to %llu\n", (unsigned long long) bb_first,
                 (unsigned long long) bb_end - 1);
    for (size_t i = 0; i < n; i++)
    {
        bb_fill (want, bb_chunk, patterns[i]);
        memcpy (want + bb_chunk * bb_size, want, bb_chunk * bb_size);
        bb_phase (0);
        bb_walk (NULL, want, 1);
        bb_phase_end ();
        bb_sync ();
        if (bb_show || bb_verbose)
            fputs ("Reading and comparing: ", stderr);
        bb_phase (1);
        bb_walk (data, want, 0);
        bb_phase_end ();
        bb_sync ();
    }
    free (data);
    free (want);
}

/* Read a chunk, write something else, compare it and write the old content
   back. In between the program cannot be interrupted. */
static void
bb_test_keep (void)
{
    static const int64_t usual[] = { BB_RANDOM };
    const int64_t *patterns = bb_npatterns ? bb_patterns : usual;
    size_t n = bb_npatterns ? bb_npatterns : 1;
    unsigned char *old = bb_buffer (bb_chunk), *want = bb_buffer (bb_chunk), *data = bb_buffer (bb_chunk);
    sigset_t ends, before;

    sigemptyset (&ends);
    for (size_t i = 0; i < sizeof bb_ends / sizeof *bb_ends; i++)
        sigaddset (&ends, bb_ends[i]);
    sigaddset (&ends, SIGTSTP);
    bb_sync ();
    if (bb_verbose)
        fprintf (stderr, "Checking for bad blocks in non-destructive read-write mode\nFrom block %llu to %llu\n",
                 (unsigned long long) bb_first, (unsigned long long) bb_end - 1);
    if (bb_show)
        fputs ("Checking for bad blocks (non-destructive read-write test)\n", stderr);
    for (size_t p = 0; p < n; p++)
    {
        uint64_t try = bb_chunk, recover = UINT64_MAX;

        bb_fill (want, bb_chunk, patterns[p]);
        bb_phase (0);
        while (bb_at < bb_end && !bb_enough ())
        {
            uint64_t at = bb_at, got, put, back;
            size_t next = bb_place (at);

            if (next < bb_known && bb_list[next] == at)
            {
                bb_at = at + 1;
                goto recovered;
            }
            if (next < bb_known && at + try > bb_list[next])
                try = bb_list[next] - at;
            if (at + try > bb_end)
                try = bb_end - at;
            got = bb_get (old, try, at);
            if (got == 0 && try == 1)
            {
                bb_bad (at, BB_ERR_READ);
                bb_at = at + 1;
                goto recovered;
            }
            if (got)
            {
                sigprocmask (SIG_BLOCK, &ends, &before);
                errno = 0;
                put = bb_put (want, got, at);
                if (put != got)
                    fprintf (stderr, "badblocks: %s during test data write, block %llu\n", strerror (errno ? errno : EIO), (unsigned long long) (at + put));
                bb_sync ();
                back = 0;
                while (back < got)
                {
                    uint64_t m;

                    bb_set_direct (data + back * bb_size, got - back, at + back);
                    bb_seek (at + back);
                    ssize_t r = read (bb_fd, data + back * bb_size, (got - back) * bb_size);
                    m = r < 0 ? 0 : (uint64_t) r / bb_size;
                    if (m == 0)
                    {
                        bb_bad (at + back, BB_ERR_READ);
                        back++;
                        continue;
                    }
                    for (uint64_t i = back; i < back + m; i++)
                        if (memcmp (data + i * bb_size, want + i * bb_size, bb_size))
                            bb_bad (at + i, BB_ERR_CONTENT);
                    back += m;
                }
                for (back = 0; back < got; back += put)
                {
                    put = bb_put (old + back * bb_size, got - back, at + back);
                    if (put == 0)
                    {
                        bb_bad (at + back, BB_ERR_WRITE);
                        put = 1;
                    }
                }
                sigprocmask (SIG_SETMASK, &before, NULL);
            }
            bb_at = at + got;
            if (got != try)
            {
                try = 1;
                if (recover == UINT64_MAX)
                    recover = at + bb_chunk;
                continue;
            }
        recovered:
            if (recover != UINT64_MAX && bb_at >= recover)
            {
                try = bb_chunk;
                recover = UINT64_MAX;
            }
        }
        if (bb_show)
            bb_phase_end ();
        bb_sync ();
    }
    free (old);
    free (want);
    free (data);
}

/* ---- the program ---- */

/* How many blocks NAME has. */
static uint64_t
bb_device_blocks (const char *name)
{
    struct stat st;
    uint64_t size = 0;
    int fd = open (name, O_RDONLY | O_CLOEXEC);

    if (fd < 0)
        bb_fail ("trying to determine device size");
    if (fstat (fd, &st) == 0 && S_ISREG (st.st_mode))
        size = (uint64_t) st.st_size;
    else if (ioctl (fd, BLKGETSIZE64, &size) < 0)
        size = 0;
    close (fd);
    return size / bb_size;
}

static void
bb_check_use (const char *name, int force)
{
    char where[256];
    int use = xm_use (name, where, sizeof where);

    if (use & XM_MOUNTED)
        fprintf (stderr, "%s is mounted; ", name);
    else if (use & XM_BUSY)
        fprintf (stderr, "%s is apparently in use by the system; ", name);
    else
        return;
    if (!force)
    {
        fputs ("it's not safe to run badblocks!\n", stderr);
        _exit (1);
    }
    fputs (use & XM_MOUNTED ? "badblocks forced anyway.  Hope /etc/mtab is incorrect.\n" : "badblocks forced anyway.\n", stderr);
}

static void
bb_main (int argc, char **argv)
{
    WORD_LIST *words = NULL;
    const char *in = NULL, *out = NULL, *host = NULL, *name;
    bos_getopt g;
    uint64_t passes = 0, clean = 0;
    int c, mode = BB_READ, force = 0, exclusive = 0;
    struct sigaction action = { 0 };

    bb_patterns = calloc ((size_t) argc + 1, sizeof *bb_patterns);
    if (bb_patterns == NULL)
        bb_fail ("allocating memory");
    for (int i = argc - 1; i > 0; i--)
        words = make_word_list (make_word (argv[i]), words);
    setvbuf (stderr, NULL, _IOLBF, BUFSIZ);
    bos_getopt_init (&g, "badblocks", "b:d:e:fi:o:svwnc:p:h:t:BX", NULL, words);
    g.no_hint = g.short_only = 1;
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c)
        {
        case 'b': bb_size = bb_number (g.optarg, "block size", UINT32_MAX); break;
        case 'd': bb_delay = bb_number (g.optarg, "read delay factor", UINT32_MAX); break;
        case 'e': bb_limit = bb_number (g.optarg, "max bad block count", UINT32_MAX); break;
        case 'f': force = 1; break;
        case 'i': in = g.optarg; break;
        case 'o': out = g.optarg; break;
        case 's': bb_show = 1; break;
        case 'v': bb_verbose = 1; break;
        case 'w':
        case 'n':
            if (mode != BB_READ && mode != (c == 'w' ? BB_WRITE : BB_KEEP))
            {
                fputs ("badblocks: The -n and -w options are mutually exclusive.\n\n", stderr);
                _exit (1);
            }
            mode = c == 'w' ? BB_WRITE : BB_KEEP;
            break;
        case 'c': bb_chunk = bb_number (g.optarg, "blocks at once", UINT32_MAX); break;
        case 'p': passes = bb_number (g.optarg, "number of clean passes", UINT32_MAX); break;
        case 't':
            bb_patterns[bb_npatterns++] = strcmp (g.optarg, "random") == 0 ? BB_RANDOM
                                                                          : (int64_t) bb_number (g.optarg, "test pattern", UINT32_MAX);
            break;
        case 'h': host = g.optarg; break;
        case 'B': bb_buffered = 1; break;
        case 'X': exclusive = 1; break;
        default: bb_usage ();
        }
    if (mode == BB_READ && bb_npatterns > 1)
    {
        fputs ("badblocks: Maximum of one test_pattern may be specified in read-only mode\n", stderr);
        _exit (1);
    }
    if (mode == BB_READ && bb_npatterns && bb_patterns[0] == BB_RANDOM)
    {
        fputs ("badblocks: Random test_pattern is not allowed in read-only mode\n", stderr);
        _exit (1);
    }
    if (bb_size == 0 || bb_size > 1u << 24 || bb_size & (bb_size - 1))
    {
        fprintf (stderr, "badblocks: Invalid block size: %zu\n\n", bb_size);
        _exit (1);
    }
    if (bb_chunk == 0)
    {
        fprintf (stderr, "badblocks: Invalid number of blocks: %llu\n\n", (unsigned long long) bb_chunk);
        _exit (1);
    }
    if (g.noperands == 0)
        bb_usage ();
    name = g.operands[0];
    if (g.noperands > 1)
        bb_end = bb_number (g.operands[1], "last block", UINT32_MAX) + 1;
    else
        bb_end = bb_device_blocks (name);
    if (g.noperands > 2)
        bb_first = bb_number (g.operands[2], "first block", UINT32_MAX);
    if (bb_first >= bb_end)
    {
        fprintf (stderr, "badblocks: invalid starting block (%llu): must be less than %llu\n", (unsigned long long) bb_first,
                 (unsigned long long) bb_end);
        _exit (1);
    }
    if (bb_end > UINT32_MAX)
    {
        fprintf (stderr, "badblocks: %s invalid end block (%llu): must be 32-bit value\n", strerror (EOVERFLOW), (unsigned long long) bb_end);
        _exit (1);
    }
    if (mode != BB_READ)
        bb_check_use (name, force);
    bb_fd = open (name, (mode == BB_READ ? O_RDONLY : O_RDWR) | O_CLOEXEC | (exclusive ? O_EXCL : 0));
    /* The device below it has to be there as well, but is not tested. */
    if (bb_fd >= 0 && host && open (name = host, (mode == BB_READ ? O_RDONLY : O_RDWR) | O_CLOEXEC | (exclusive ? O_EXCL : 0)) < 0)
        bb_fd = -1;
    if (bb_fd < 0)
    {
        fprintf (stderr, "badblocks: %s while trying to open %s\n", strerror (errno), name);
        _exit (1);
    }
    if (in)
        bb_read_list (in);
    bb_out = out && strcmp (out, "-") ? fopen (out, "we") : stdout;
    if (bb_out == NULL)
    {
        fprintf (stderr, "badblocks: %s while trying to open %s\n", strerror (errno), out);
        _exit (1);
    }
    action.sa_handler = bb_on_end;
    for (size_t i = 0; i < sizeof bb_ends / sizeof *bb_ends; i++)
        sigaction (bb_ends[i], &action, NULL);
    clock_gettime (CLOCK_MONOTONIC, &bb_start);
    do
    {
        bb_found = 0;
        if (mode == BB_READ)
            bb_test_read ();
        else if (mode == BB_WRITE)
            bb_test_write ();
        else
            bb_test_keep ();
        clean = bb_found ? 0 : clean + 1;
        if (bb_verbose)
            fprintf (stderr, "Pass completed, %u bad blocks found. (%u/%u/%u errors)\n", bb_found, bb_errors[0], bb_errors[1], bb_errors[2]);
    } while (clean < passes);
    close (bb_fd);
    fflush (stderr);
    if (fflush (bb_out) || ferror (bb_out))
        _exit (1);
    _exit (0);
}

int
badblocks_builtin (WORD_LIST *list)
{
    if (list && list->next == NULL && strcmp (list->word->word, "--help") == 0)
    {
        if (!bos_gnu_help ("badblocks"))
            builtin_usage ();
        return EXECUTION_SUCCESS;
    }
    return bos_run_apart (list, bb_main);
}

char *badblocks_doc[] = {
    "Look for blocks of a disk that cannot be read or written.",
    "",
    "Reads the blocks FIRST to LAST of DEVICE, which can be an image file, and",
    "prints the numbers of those that fail.",
    "",
    "  -b SIZE     size of a block in bytes (1024)",
    "  -c COUNT    blocks to test at a time (64)",
    "  -d PERCENT  wait between reads for PERCENT of the time that they take",
    "  -e COUNT    stop when COUNT bad blocks are found",
    "  -i FILE     skip the bad blocks that FILE lists",
    "  -o FILE     write the list into FILE",
    "  -p PASSES   repeat until PASSES passes in a row find nothing new",
    "  -n          write to each block as well, and restore its content",
    "  -w          write to each block as well: THIS ERASES THE DEVICE",
    "  -t PATTERN  a number, or `random', to write or, without -n and -w, to",
    "              expect; may be repeated",
    "  -f          write also when the device is mounted or in use",
    "  -s          show the progress",
    "  -v          say what is done and how many errors there were",
    "  -B          go through the cache of the system",
    "  -X          open the device for this program alone",
    "",
    "Exit Status:",
    "0 also when bad blocks are found, 1 when the test cannot be done.",
    (char *) NULL
};

struct builtin badblocks_struct = {
    "badblocks", badblocks_builtin, BUILTIN_ENABLED, badblocks_doc,
    "badblocks [-nwfsvBX] [-b SIZE] [-c COUNT] [-d PERCENT] [-e COUNT] [-i FILE] [-o FILE] [-p PASSES] [-t PATTERN]... DEVICE [LAST [FIRST]]", 0
};
