/* SPDX-License-Identifier: MIT */
/* pzstd compresses like zstd, in frames that can be decompressed at the same
   time. In front of each frame a skippable frame holds its length. The
   options, the frame sizes and the messages are those of Debian's pzstd
   1.5.7, from its manual and behaviour. This one works on one frame after
   the other; -p only chooses the size of the frames. */
#include <config.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
/* for ZSTD_getCParams */
#define ZSTD_STATIC_LINKING_ONLY
#include <zstd.h>
#include "loadables.h"
#include "utility-signal.h"

extern volatile sig_atomic_t interrupt_state, terminating_signal;

#define PZ_SKIPPABLE 0x184D2A50u

struct pz_opt {
    int level, ultra, decode, test, force, remove, check, to_stdout, verbosity, recursive;
    unsigned threads;
    const char *output;
};

struct pz_names { char **v; size_t n, cap; };

static int
pz_stopped (void)
{
    return interrupt_state || bos_program_is_dead ();
}

static void
pz_add (struct pz_names *names, char *name)
{
    if (names->n == names->cap) {
        names->cap = names->cap ? 2 * names->cap : 16;
        names->v = xrealloc (names->v, names->cap * sizeof *names->v);
    }
    names->v[names->n++] = name;
}

static int
pz_fail (const struct pz_opt *o, const char *name, const char *what)
{
    if (o->verbosity > 0 && !pz_stopped ())
        fprintf (stderr, "pzstd: %s: %s\n", name, what);
    return 1;
}

static ssize_t
pz_read (int fd, void *buf, size_t want)
{
    size_t have = 0;
    while (have < want && !pz_stopped ()) {
        ssize_t n = read (fd, (char *) buf + have, want - have);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            return -1;
        if (!n)
            break;
        have += (size_t) n;
    }
    return pz_stopped () ? -1 : (ssize_t) have;
}

static int
pz_write (int fd, const void *buf, size_t n)
{
    const char *p = buf;
    while (fd >= 0 && n) {
        ssize_t w = write (fd, p, n);
        if (w < 0 && errno == EINTR && !pz_stopped ())
            continue;
        if (w < 0)
            return -1;
        p += w;
        n -= (size_t) w;
    }
    return 0;
}

/* One frame of up to STEP input bytes is collected in memory, because its
   length is written before it. */
static const char *
pz_encode (int in_fd, int out_fd, const struct pz_opt *o, size_t step, unsigned long long *in, unsigned long long *out)
{
    size_t in_size = ZSTD_CStreamInSize (), cap = 0, used;
    char *input = malloc (in_size), *frame = NULL;
    const char *error = NULL;
    ZSTD_CCtx *cctx = ZSTD_createCCtx ();
    int end = 0;
    if (!input || !cctx)
        error = "Out of memory.";
    else {
        ZSTD_CCtx_setParameter (cctx, ZSTD_c_compressionLevel, o->level);
        ZSTD_CCtx_setParameter (cctx, ZSTD_c_checksumFlag, o->check);
    }
    for (int first = 1; !error && !end; first = 0) {
        size_t left = step, result = 1;
        int begun = 0;
        used = 12;
        do {
            size_t want = left < in_size ? left : in_size;
            ssize_t got = pz_read (in_fd, input, want);
            if (got < 0) {
                error = "Failed to read input.";
                break;
            }
            *in += (unsigned long long) got;
            left -= (size_t) got;
            if ((size_t) got < want)
                end = 1;
            if (!got && left == step && !first)
                goto done;              /* the last frame was full */
            ZSTD_inBuffer source = { input, (size_t) got, 0 };
            do {
                if (cap - used < ZSTD_CStreamOutSize () || cap < used) {
                    char *more = realloc (frame, cap = 2 * cap + used + ZSTD_CStreamOutSize ());
                    if (!more) {
                        error = "Out of memory.";
                        break;
                    }
                    frame = more;
                }
                ZSTD_outBuffer target = { frame + used, cap - used, 0 };
                /* The end is a call of its own, so that the frame is set up
                   without knowing the size of the input. */
                int last = (end || !left) && source.pos == source.size && begun;
                result = ZSTD_compressStream2 (cctx, &target, &source, last ? ZSTD_e_end : ZSTD_e_continue);
                begun = 1;
                used += target.pos;
                if (ZSTD_isError (result))
                    error = ZSTD_getErrorName (result);
                else if (last && !result)
                    break;
            } while (!error && (source.pos < source.size || end || !left));
        } while (!error && !end && left);
        if (error)
            break;
        uint32_t size = (uint32_t) (used - 12);
        unsigned char head[12] = { 0x50, 0x2A, 0x4D, 0x18, 4, 0, 0, 0, (unsigned char) size, (unsigned char) (size >> 8),
                                   (unsigned char) (size >> 16), (unsigned char) (size >> 24) };
        memcpy (frame, head, sizeof head);
        if (pz_write (out_fd, frame, used) < 0)
            error = "Failed to write output.";
        *out += used;
    }
done:
    ZSTD_freeCCtx (cctx);
    free (input);
    free (frame);
    return error;
}

static const char *
pz_decode (int in_fd, int out_fd, unsigned long long *in, unsigned long long *out)
{
    size_t in_size = ZSTD_DStreamInSize (), out_size = ZSTD_DStreamOutSize (), result = 0;
    char *input = malloc (in_size), *output = malloc (out_size);
    ZSTD_DCtx *dctx = ZSTD_createDCtx ();
    const char *error = !input || !output || !dctx ? "Out of memory." : NULL;
    ssize_t got = 0;
    while (!error && (got = pz_read (in_fd, input, in_size)) > 0) {
        ZSTD_inBuffer source = { input, (size_t) got, 0 };
        *in += (unsigned long long) got;
        int full = 0;
        while (!error && (source.pos < source.size || full)) {
            ZSTD_outBuffer target = { output, out_size, 0 };
            result = ZSTD_decompressStream (dctx, &target, &source);
            full = target.pos == target.size;
            if (ZSTD_isError (result))
                error = !strcmp (ZSTD_getErrorName (result), "Unknown frame descriptor") ? "Unknown frame descriptor." : ZSTD_getErrorName (result);
            else if (pz_write (out_fd, output, target.pos) < 0)
                error = "Failed to write output.";
            *out += target.pos;
            if (!result)
                full = 0;
        }
    }
    if (!error && got < 0)
        error = "Failed to read input.";
    if (!error && result)
        error = "Incomplete block.";
    ZSTD_freeDCtx (dctx);
    free (input);
    free (output);
    return error;
}

static int
pz_one (const char *file, const struct pz_opt *o)
{
    int from_stdin = !strcmp (file, "-"), in_fd = STDIN_FILENO, out_fd = STDOUT_FILENO, created = 0;
    const char *shown = from_stdin ? "stdin" : file, *dest = o->output;
    char *made = NULL;
    struct stat st;
    int rc = 1;
    if (!from_stdin) {
        if (stat (file, &st) == 0 && S_ISDIR (st.st_mode))
            return pz_fail (o, file, "Output file is a directory -- ignored.");
        if ((in_fd = open (file, O_RDONLY | O_CLOEXEC)) < 0)
            return pz_fail (o, file, "Failed to open input file.");
    }
    if (o->test)
        out_fd = -1;
    else if (o->to_stdout || (dest ? !strcmp (dest, "-") : from_stdin))
        dest = "stdout";
    else {
        if (!dest) {
            size_t n = strlen (file);
            made = xmalloc (n + 5);
            strcpy (made, file);
            if (!o->decode)
                strcpy (made + n, ".zst");
            else if (n > 4 && !strcmp (file + n - 4, ".zst"))
                made[n - 4] = 0;
            else {
                pz_fail (o, file, "Input file does not have extension .zst.");
                goto out;
            }
            dest = made;
        }
        if (!o->force && access (dest, F_OK) == 0) {
            char c = 0, more;
            if (o->verbosity <= 1 || from_stdin) {
                pz_fail (o, shown, "Output file exists.");
                goto out;
            }
            fprintf (stderr, "pzstd: %s already exists; do you wish to overwrite (y/n) ? ", dest);
            if (read (STDIN_FILENO, &c, 1) == 1 && c != '\n')
                while (read (STDIN_FILENO, &more, 1) == 1 && more != '\n')
                    ;
            if (c != 'y' && c != 'Y') {
                pz_fail (o, shown, "Not overwritten.");
                goto out;
            }
        }
        if ((out_fd = open (dest, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0666)) < 0) {
            pz_fail (o, shown, "Failed to open output file.");
            goto out;
        }
        created = 1;
    }

    unsigned long long in = 0, out = 0;
    ZSTD_compressionParameters params = ZSTD_getCParams (o->level, 0, 0);
    size_t step = o->threads > 1 ? (size_t) 1 << (params.windowLog + 2) : SIZE_MAX;
    int decode = o->decode || o->test;
    if (o->verbosity > 2 && !decode)
        fprintf (stderr, "Chosen frame size: %zu\n", step);
    const char *error = decode ? pz_decode (in_fd, out_fd, &in, &out) : pz_encode (in_fd, out_fd, o, step, &in, &out);
    if (created && close (out_fd) < 0 && !error)
        error = "Failed to write output.";
    if (o->verbosity >= 2)
        fprintf (stderr, "\r%79s\r", "");
    if (error) {
        pz_fail (o, shown, error);
        if (created)
            unlink (dest);
        goto out;
    }
    rc = 0;
    if (o->verbosity >= 2) {
        if (decode)
            fprintf (stderr, "%-20s: %llu bytes \n", shown, out);
        else
            fprintf (stderr, "%-20s :%6.2f%%   (%6llu => %6llu bytes, %s)\n", shown,
                     in ? (double) out / (double) in * 100 : 0.0, in, out, dest);
    }
    if (o->remove && created && !from_stdin && unlink (file) < 0)
        rc = pz_fail (o, file, "Failed to remove input file.");
out:
    if (!from_stdin)
        close (in_fd);
    free (made);
    return rc;
}

static void
pz_walk (struct pz_names *names, const char *dir)
{
    DIR *d = opendir (dir);
    struct dirent *e;
    if (!d)
        return;
    while ((e = readdir (d))) {
        struct stat st;
        if (!strcmp (e->d_name, ".") || !strcmp (e->d_name, ".."))
            continue;
        char *path = xmalloc (strlen (dir) + strlen (e->d_name) + 2);
        sprintf (path, "%s/%s", dir, e->d_name);
        if (lstat (path, &st) == 0 && S_ISDIR (st.st_mode)) {
            pz_walk (names, path);
            free (path);
        } else
            pz_add (names, path);
    }
    closedir (d);
}

static void
pz_help (void)
{
    puts ("Usage: pzstd [OPTION]... [FILE]...\n"
          "Compress FILEs, or standard input, in zstd frames that can be decompressed\n"
          "at the same time.\n\n"
          "  -p, --processes N   choose the frame size for N threads (one per processor)\n"
          "  -1 ... -19          compression level (3); --ultra allows up to -22\n"
          "  -d, --decompress    decompress\n"
          "  -t, --test          check compressed files\n"
          "  -o FILE             write to FILE; for a single input\n"
          "  -c, --stdout        write to standard output\n"
          "  -f, --force         replace outputs without asking\n"
          "  -k, --keep          keep the input (the default); --rm removes it\n"
          "  -r                  compress the files below a directory\n"
          "  -C, --check         add a checksum (the default); --no-check leaves it out\n"
          "  -v, --verbose       more messages; -q, --quiet fewer\n"
          "  -h, --help          this help\n"
          "  -V, --version       the version");
}

int
pzstd_builtin (WORD_LIST *list)
{
    struct pz_opt o = { .level = 3, .check = 1, .verbosity = 2 };
    struct pz_names names = { 0 };
    static const struct { const char *name; char letter; } longs[] = {
        { "decompress", 'd' }, { "force", 'f' }, { "keep", 'k' }, { "help", 'h' }, { "version", 'V' },
        { "verbose", 'v' }, { "quiet", 'q' }, { "stdout", 'c' }, { "check", 'C' }, { "test", 't' },
        { "processes", 'p' }, { "rm", 1 }, { "ultra", 2 }, { "no-check", 3 }, { NULL, 0 }
    };
    long cpus = sysconf (_SC_NPROCESSORS_ONLN);
    int ended = 0, rc = 1;
    o.threads = cpus > 0 ? (unsigned) cpus : 1;
    for (; list; list = list->next) {
        const char *w = list->word->word, *p;
        char one[2] = { 0, 0 };
        if (ended || w[0] != '-' || !w[1]) {
            pz_add (&names, savestring (w));
            continue;
        }
        if (!strcmp (w, "--")) {
            ended = 1;
            continue;
        }
        p = w + 1;
        if (*p == '-') {
            for (int i = 0; longs[i].name && !one[0]; i++)
                if (!strcmp (w + 2, longs[i].name))
                    one[0] = longs[i].letter;
            if (!one[0]) {
                fprintf (stderr, "Invalid argument: %s\n", w);
                goto out;
            }
            p = one;
        }
        while (*p) {
            char c = *p++;
            if (c >= '0' && c <= '9') {
                char *end;
                long level = strtol (p - 1, &end, 10);
                o.level = level > 1000 ? 1000 : (int) level;
                p = end;
                continue;
            }
            switch (c) {
            case 1: o.remove = 1; break;
            case 2: o.ultra = 1; break;
            case 3: o.check = 0; break;
            case 'd': o.decode = 1; break;
            case 'f': o.force = 1; break;
            case 'k': o.remove = 0; break;
            case 'c': o.to_stdout = 1; break;
            case 'C': o.check = 1; break;
            case 't': o.test = 1; break;
            case 'r': o.recursive = 1; break;
            case 'v': o.verbosity++; break;
            case 'q': if (o.verbosity) o.verbosity--; break;
            case 'h': case 'H': pz_help (); rc = 0; goto out;
            case 'V': fprintf (stderr, "PZSTD version: %s.\n", ZSTD_versionString ()); rc = 0; goto out;
            case 'b': case 'e': case 'i': case 'B':
                fputs ("Operation not supported: Zstd benchmarking options.\n", stderr);
                goto out;
            case 's': case 'D': fputs ("Operation not supported: Zstd dictionaries.\n", stderr); goto out;
            case 'o': case 'p': {
                const char *value = *p ? p : NULL;
                if (!value) {
                    if (!list->next) {
                        fprintf (stderr, "Option -%c requires an argument, but none provided\n", c);
                        goto out;
                    }
                    list = list->next;
                    value = list->word->word;
                }
                p = "";
                if (c == 'o') {
                    o.output = value;
                    break;
                }
                char *end;
                unsigned long n = strtoul (value, &end, 10);
                if (*value < '0' || *value > '9' || *end || n > UINT_MAX) {
                    fprintf (stderr, "Option -p expects a number, but %s provided\n", value);
                    goto out;
                }
                o.threads = (unsigned) n;
                break;
            }
            default:
                fprintf (stderr, "Invalid argument: %s\n", w);
                goto out;
            }
        }
    }
    if (!o.threads) {
        fputs ("Invalid arguments: # of threads not specified and unable to determine hardware concurrency.\n", stderr);
        goto out;
    }
    if (o.level < 1 || o.level > (o.ultra ? ZSTD_maxCLevel () : 19)) {
        fprintf (stderr, "Invalid compression level %d.\n", o.level);
        goto out;
    }
    if (o.recursive) {
        struct pz_names all = { 0 };
        for (size_t i = 0; i < names.n; i++) {
            struct stat st;
            if (stat (names.v[i], &st) == 0 && S_ISDIR (st.st_mode)) {
                pz_walk (&all, names.v[i]);
                free (names.v[i]);
            } else
                pz_add (&all, names.v[i]);
        }
        free (names.v);
        names = all;
    }
    if (!names.n && !o.recursive)
        pz_add (&names, savestring ("-"));
    if ((o.output || o.to_stdout) && names.n > 1 && !o.test) {
        fputs ("Cannot specify an output file when handling multiple inputs\n", stderr);
        goto out;
    }
    /* A summary for each file is only wanted for a single one, and not when
       standard input goes to standard output. */
    if (o.verbosity == 2 && (names.n > 1 || (names.n && !strcmp (names.v[0], "-") && !o.test
                                             && (o.to_stdout || !o.output || !strcmp (o.output, "-")))))
        o.verbosity = 1;
    rc = 0;
    fflush (stdout);
    for (size_t i = 0; i < names.n && !pz_stopped (); i++)
        rc |= pz_one (names.v[i], &o);
out:
    if (fflush (stdout))
        rc = 1;
    for (size_t i = 0; i < names.n; i++)
        free (names.v[i]);
    free (names.v);
    return rc;
}

char *pzstd_doc[] = {
    "Compress files with zstd, in frames that can be decompressed at the same time.",
    "",
    "The options are close to those of zstd: -1 to -19 set the level, -d",
    "decompresses, -t tests, -c writes to standard output, -o names the output,",
    "-f replaces files and --rm removes the input. -p N chooses the frame size",
    "for N threads. With no FILE, read standard input.",
    (char *) NULL
};

struct builtin pzstd_struct = {
    "pzstd", pzstd_builtin, BUILTIN_ENABLED, pzstd_doc,
    "pzstd [OPTION]... [FILE]...", 0
};
