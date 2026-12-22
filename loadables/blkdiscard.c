/* SPDX-License-Identifier: MIT */
/* blkdiscard DEVICE: tell a block device that sectors are not in use.

   Everything on them is lost, so a device that is in use is refused, and one
   with a known file system or partition table too when a person is at the
   terminal.

   Written for bash-os from blkdiscard(8), linux/fs.h and the behaviour of
   util-linux 2.41. */
#include <config.h>

#include <blkid/blkid.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "loadables.h"
#include "bos-gnu-help.h"
#include "finish-output.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"
#include "util-size.h"

static WORD_LIST *bd_words;
static const char *bd_prog;

static uint64_t
bd_size (const char *text, const char *what)
{
    uint64_t n = 0;
    int error = -bashos_parse_size (text, &n);
    if (error) {
        builtin_error ("failed to parse %s: '%s': %s", what, text, strerror (error));
        _exit (EXECUTION_FAILURE);
    }
    return n;
}

/* Name what is on the device FD; 1 when there is something. */
static int
bd_probe (int fd, const char *path, int quiet)
{
    const char *type = NULL;
    int found = 0;
    blkid_probe probe = blkid_new_probe ();
    if (!probe)
        return 0;
    if (!blkid_probe_set_device (probe, fd, 0, 0)) {
        blkid_probe_enable_superblocks (probe, 1);
        blkid_probe_set_superblocks_flags (probe, BLKID_SUBLKS_TYPE);
        blkid_probe_enable_partitions (probe, 1);
        found = !blkid_do_fullprobe (probe);
    }
    if (found && !quiet) {
        if (!blkid_probe_lookup_value (probe, "TYPE", &type, NULL))
            builtin_error ("%s contains existing file system (%s).", path, type);
        else if (!blkid_probe_lookup_value (probe, "PTTYPE", &type, NULL))
            builtin_error ("%s contains existing partition (%s).", path, type);
        else
            builtin_error ("%s contains existing signature.", path);
    }
    blkid_free_probe (probe);
    return found;
}

static void
bd_main (int argc, char **argv)
{
    static const struct bos_longopt longs[] = {
        { "help", BOS_NO_ARG, 'h' }, { "version", BOS_NO_ARG, 'V' }, { "offset", BOS_REQ_ARG, 'o' },
        { "force", BOS_NO_ARG, 'f' }, { "length", BOS_REQ_ARG, 'l' }, { "secure", BOS_NO_ARG, 's' },
        { "step", BOS_REQ_ARG, 'p' }, { "verbose", BOS_NO_ARG, 'v' }, { "zeroout", BOS_NO_ARG, 'z' },
        { "quiet", BOS_NO_ARG, 'q' }, { NULL, 0, 0 }
    };
    static const struct { unsigned long request; const char *name, *done; } acts[] = {
        { BLKDISCARD, "BLKDISCARD", "Discarded" }, { BLKSECDISCARD, "BLKSECDISCARD", "Discarded" },
        { BLKZEROOUT, "BLKZEROOUT", "Zero-filled" }
    };
    bos_getopt g;
    int option, force = 0, quiet = 0, verbose = 0, act = 0, sector = 0;
    uint64_t offset = 0, length = UINT64_MAX, step = 0, size = 0, range[2];
    struct stat st;
    (void) argc;
    (void) argv;
    bos_getopt_init (&g, bd_prog, "hfVsvo:l:p:qz", longs, bd_words);
    while ((option = bos_getopt_next (&g)) != -1)
        switch (option) {
        case 'f': force = 1; break;
        case 'l': length = bd_size (g.optarg, "length"); break;
        case 'o': offset = bd_size (g.optarg, "offset"); break;
        case 'p': step = bd_size (g.optarg, "step"); break;
        case 'q': quiet = 1; break;
        case 's': act = 1; break;
        case 'z': act = 2; break;
        case 'v': verbose = 1; break;
        case 'h':
            if (!bos_gnu_help ("blkdiscard"))
                builtin_help ();
            return;
        case 'V':
            puts ("blkdiscard from util-linux 2.41 (bash-os)");
            return;
        default: _exit (EXECUTION_FAILURE);
        }
    if (!g.noperands) {
        builtin_error ("no device specified");
        _exit (EXECUTION_FAILURE);
    }
    if (g.noperands > 1) {
        builtin_error ("unexpected number of arguments");
        bos_try_help (bd_prog);
        _exit (EXECUTION_FAILURE);
    }
    const char *path = g.operands[0];
    /* With O_EXCL a mounted device, or one in use as swap, is "busy". */
    int fd = open (path, O_RDWR | O_CLOEXEC | (force ? 0 : O_EXCL));
    if (fd < 0) {
        builtin_error ("cannot open %s: %s", path, strerror (errno));
        _exit (EXECUTION_FAILURE);
    }
    if (fstat (fd, &st)) {
        builtin_error ("stat of %s failed: %s", path, strerror (errno));
        _exit (EXECUTION_FAILURE);
    }
    if (!S_ISBLK (st.st_mode)) {
        builtin_error ("%s: not a block device", path);
        _exit (EXECUTION_FAILURE);
    }
    if (ioctl (fd, BLKGETSIZE64, &size)) {
        builtin_error ("%s: BLKGETSIZE64 ioctl failed: %s", path, strerror (errno));
        _exit (EXECUTION_FAILURE);
    }
    if (ioctl (fd, BLKSSZGET, &sector) || sector <= 0) {
        builtin_error ("%s: BLKSSZGET ioctl failed: %s", path, strerror (errno));
        _exit (EXECUTION_FAILURE);
    }
    if (offset % (unsigned) sector) {
        builtin_error ("%s: offset %llu is not aligned to sector size %d", path, (unsigned long long) offset, sector);
        _exit (EXECUTION_FAILURE);
    }
    if (offset > size) {
        builtin_error ("%s: offset is greater than device size", path);
        _exit (EXECUTION_FAILURE);
    }
    if (length > size - offset)
        length = size - offset;
    if (length % (unsigned) sector || step % (unsigned) sector) {
        builtin_error ("%s: length %llu is not aligned to sector size %d", path,
                       (unsigned long long) (step % (unsigned) sector ? step : length), sector);
        _exit (EXECUTION_FAILURE);
    }
    if (!step || step > length)
        step = length;
    if (force) {
        if (!quiet)
            builtin_error ("Operation forced, data will be lost!");
    } else if (bd_probe (fd, path, quiet) && isatty (STDIN_FILENO)) {
        builtin_error ("This is destructive operation, data will be lost! Use the -f option to override.");
        _exit (EXECUTION_FAILURE);
    }
    uint64_t end = offset + length, from = offset;
    struct timespec now, last;
    clock_gettime (CLOCK_MONOTONIC, &last);
    for (range[0] = offset; range[0] < end; range[0] += step) {
        range[1] = step < end - range[0] ? step : end - range[0];
        if (ioctl (fd, acts[act].request, range)) {
            int error = errno;
            builtin_error ("%s: %s ioctl failed: %s", acts[act].name, path, strerror (error));
            fflush (stdout);
            _exit (error == EOPNOTSUPP ? 2 : EXECUTION_FAILURE);
        }
        /* With --step, what was done is said about once a second. */
        uint64_t done = range[0] + range[1];
        clock_gettime (CLOCK_MONOTONIC, &now);
        if (verbose && (done == end || (step < length && now.tv_sec > last.tv_sec))) {
            printf ("%s: %s %llu bytes from the offset %llu\n", path, acts[act].done,
                    (unsigned long long) (done - from), (unsigned long long) from);
            fflush (stdout);
            from = done;
            last = now;
        }
    }
    close (fd);
}

int
blkdiscard_builtin (WORD_LIST *list)
{
    bd_prog = bos_shim_prog_name ("blkdiscard");
    bd_words = list;
    return bos_run_apart_output (list, bd_main);
}

char *blkdiscard_doc[] = {
    "Tell a block device that sectors are not in use any more.",
    "",
    "All data on them is LOST. Without --offset and --length this is the whole",
    "device. A mounted device is refused, and at a terminal also one with a file",
    "system or a partition table.",
    "",
    "Options:",
    "  -o, --offset NUM  the first byte (default 0)",
    "  -l, --length NUM  the number of bytes (default: up to the end)",
    "  -p, --step NUM    discard this many bytes at a time",
    "  -s, --secure      also erase copies that the device made by itself",
    "  -z, --zeroout     fill with zeros instead",
    "  -f, --force       do it in spite of all that is said above",
    "  -q, --quiet       no warnings",
    "  -v, --verbose     say what was done",
    "  -h, --help        show this help",
    "  -V, --version     show the version",
    "",
    "NUM can end in K, M, G, T, P or E (1024) or KB, MB ... (1000).",
    "",
    "Exit Status:",
    "0, 1 after an error, or 2 when the device cannot do it.",
    (char *) NULL
};

struct builtin blkdiscard_struct = {
    "blkdiscard", blkdiscard_builtin, BUILTIN_ENABLED, blkdiscard_doc,
    "blkdiscard [-fqsvz] [-o NUM] [-l NUM] [-p NUM] DEVICE", 0
};
