/* SPDX-License-Identifier: MIT */
/* Initial bytes or records of each input, with an optional suffix held back. */
#include <config.h>

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdio_ext.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "loadables.h"
#include "gnu-longopt.h"
#include "name-error.h"
#include "sized-number.h"
#include "utility-signal.h"

#define HEAD_USAGE "head [-qvz] [-n COUNT | -c COUNT | -NUMBER] [FILE...]"

char *head_doc[] = {
    "Print the first N lines (default 10) of FILE(s) or stdin.",
    "",
    "Read each FILE in order. A dash or an empty file list selects standard input.",
    "With several files, a header identifies each one.",
    "",
    "  -n, --lines=COUNT      select COUNT lines",
    "  -c, --bytes=COUNT      select COUNT bytes",
    "  -z, --zero-terminated  use NUL to end each record",
    "  -q, --quiet, --silent  omit file headers",
    "  -v, --verbose          include a header even for one input",
    "      --help             display these instructions",
    "      --version          display the version",
    "",
    "A negative COUNT leaves that many bytes or records off the end.",
    "Use +N or N for the first N units. A suffix scales the count, for",
    "example b by 512, K or KiB by 1024, and kB by 1000. Larger units",
    "use M, G, T, P, E, Z, Y, R or Q.",
    "An initial -NUMBER also selects lines. Append c for bytes, or b, k",
    "or m for blocks of 512, 1024 or 1048576 bytes respectively.",
    "",
    "Returns zero on success and one on an option or I/O error.",
    NULL
};

enum head_headers { HEAD_AUTO, HEAD_ALWAYS, HEAD_NEVER };

struct head_options {
    uintmax_t count;
    int bytes, exclude;
    unsigned char delimiter;
    enum head_headers headers;
    int stream;
};

static const struct bos_longopt head_options_long[] = {
    { "bytes",           BOS_REQ_ARG, 'c' },
    { "lines",           BOS_REQ_ARG, 'n' },
    { "quiet",           BOS_NO_ARG,  'q' },
    { "silent",          BOS_NO_ARG,  'q' },
    { "verbose",         BOS_NO_ARG,  'v' },
    { "zero-terminated", BOS_NO_ARG,  'z' },
    { "-presume-input-pipe", BOS_NO_ARG, BOS_OPT_FIRST },
    { "help",            BOS_NO_ARG,  BOS_OPT_HELP },
    { "version",         BOS_NO_ARG,  BOS_OPT_VERSION },
    { NULL, 0, 0 }
};

static int
head_count (struct head_options *opt, int bytes, const char *arg)
{
    uintmax_t value;
    /* Each -n or -c replaces the previous count, including its sign.
       Save the sign separately so -0 still selects the whole input. */
    opt->exclude = *arg == '-';
    if (opt->exclude)
        arg++;
    int rc = bos_sized_number (arg, 10, "bkmKMGTPEZYRQ", &value);
    if (rc && rc != BOS_SIZED_LARGE) {
        fprintf (stderr, "head: invalid number of %s: %s\n",
                 bytes ? "bytes" : "lines", bos_q (arg));
        return -1;
    }
    opt->count = rc == BOS_SIZED_LARGE ? UINTMAX_MAX : value;
    opt->bytes = bytes;
    return 0;
}

/* The old syntax is confined to the first word. The letters after its
   decimal digits are individual switches, unlike the units of -n and -c. */
static int
head_legacy (struct head_options *opt, const char *p)
{
    uintmax_t value = 0, scale = 1;
    do {
        unsigned int digit = (unsigned int) (*p++ - '0');
        value = value > (UINTMAX_MAX - digit) / 10
                ? UINTMAX_MAX : value * 10 + digit;
    } while (*p >= '0' && *p <= '9');

    for (; *p; p++) {
        switch (*p) {
        case 'l': opt->bytes = 0; scale = 1; break;
        case 'c': opt->bytes = 1; scale = 1; break;
        case 'b': opt->bytes = 1; scale = 512; break;
        case 'k': opt->bytes = 1; scale = 1024; break;
        case 'm': opt->bytes = 1; scale = 1048576; break;
        case 'q': opt->headers = HEAD_NEVER; break;
        case 'v': opt->headers = HEAD_ALWAYS; break;
        case 'z': opt->delimiter = 0; break;
        default:
            builtin_error ("invalid trailing option -- %c", *p);
            bos_try_help ("head");
            return -1;
        }
    }
    opt->count = value > UINTMAX_MAX / scale ? UINTMAX_MAX : value * scale;
    return 0;
}

/* Use descriptors for all data. In particular the shell's stdin FILE may
   have an EOF indicator from a different redirection. */
enum head_status {
    HEAD_OK, HEAD_READ_ERROR, HEAD_SEEK_ERROR, HEAD_WRITE_ERROR, HEAD_NO_MEMORY
};

static ssize_t
head_read (int fd, unsigned char *buffer, size_t size, off_t position)
{
    while (!bos_stopped ()) {
        ssize_t n = position < 0 ? read (fd, buffer, size)
                                 : pread (fd, buffer, size, position);
        if (n >= 0 || errno != EINTR)
            return n;
    }
    errno = EINTR;
    return -1;
}

static size_t
head_write (const void *data, size_t length)
{
    if (bos_stopped ()) {
        errno = EINTR;
        return 0;
    }
    return fwrite (data, 1, length, stdout);
}

static int
head_text (const char *text)
{
    size_t n = strlen (text);
    return head_write (text, n) == n ? 0 : -1;
}

/* Take up to *left units from this span. A record that crosses the right
   edge contributes bytes here but counts only where its delimiter lies. */
static size_t
head_take (const unsigned char *data, size_t len, int bytes,
           unsigned char delimiter, uintmax_t *left)
{
    if (bytes) {
        if (*left < len)
            len = (size_t) *left;
        *left -= len;
        return len;
    }
    for (size_t i = 0; i < len; i++)
        if (data[i] == delimiter && --*left == 0)
            return i + 1;
    return len;
}

enum { HEAD_BLOCK = 32768, HEAD_RECORD_READ = 8192 };

static enum head_status
head_prefix (int fd, uintmax_t left, int bytes, unsigned char delimiter,
             unsigned char *buffer)
{
    while (left) {
        /* Byte requests can stop exactly even on a pipe. Record requests
           use block reads and give back any excess on seekable input. */
        size_t want = bytes ? HEAD_BLOCK : HEAD_RECORD_READ;
        if (bytes && left < want)
            want = (size_t) left;
        ssize_t n = head_read (fd, buffer, want, -1);
        if (n <= 0)
            return n == 0 ? HEAD_OK : HEAD_READ_ERROR;
        size_t take = head_take (buffer, (size_t) n, bytes, delimiter, &left);
        size_t done = head_write (buffer, take);
        if (done < (size_t) n) {
            int saved = errno;
            if (lseek (fd, -(off_t) ((size_t) n - done), SEEK_CUR) < 0 &&
                errno != ESPIPE && done == take)
                return HEAD_SEEK_ERROR;
            errno = saved;
        }
        if (done < take)
            return HEAD_WRITE_ERROR;
    }
    return HEAD_OK;
}

/* Find the prefix length without disturbing the shared file position.
   A separator at EOF belongs to the last record. Each earlier separator
   marks the start of one more record to its right. A short file can
   indicate a synthetic size or concurrent truncation, so allow a retry
   from the original position using the stream algorithm. */
static int
head_measure (int fd, off_t start, off_t end, const struct head_options *opt,
              unsigned char *buffer, uintmax_t *length)
{
    uintmax_t skip = opt->count;
    uintmax_t available = (uintmax_t) (end - start);
    *length = 0;
    if (opt->bytes || !skip || skip >= available) {
        /* This path would otherwise trust the size without reading at
           all. Test the extent first, even if no output is due. */
        ssize_t last = head_read (fd, buffer, 1, end - 1);
        if (last <= 0)
            return last < 0 ? -1 : 0;
        if (skip < available)
            *length = available - skip;
        return 1;
    }
    off_t pos = end;
    while (pos > start) {
        size_t size = pos - start > HEAD_BLOCK ? HEAD_BLOCK : (size_t) (pos - start);
        pos -= (off_t) size;
        size_t used = 0;
        while (used < size) {
            ssize_t got = head_read (fd, buffer + used, size - used,
                                     pos + (off_t) used);
            if (got <= 0)
                return got < 0 ? -1 : 0;
            used += (size_t) got;
        }
        for (size_t i = size; i; i--) {
            if (buffer[i - 1] != opt->delimiter || pos + (off_t) i == end)
                continue;
            if (--skip == 0) {
                *length = (uintmax_t) (pos - start) + i;
                return 1;
            }
        }
    }
    return 1;
}

/* Only the still undecided suffix needs storage. Use packed blocks so
   neither a large count nor a run of empty records reserves a table of
   record pointers. A record can span any number of blocks. */
struct head_chunk {
    struct head_chunk *next;
    size_t begin, end;
    unsigned char data[HEAD_BLOCK];
};

static enum head_status
head_stream (int fd, const struct head_options *opt, int seekable)
{
    struct head_chunk *front = NULL, *back = NULL;
    uintmax_t room = opt->count, pending = 0;
    enum head_status status = HEAD_OK;
    int at_start = 1;

    for (;;) {
        if (!back || back->end == HEAD_BLOCK) {
            struct head_chunk *chunk = malloc (sizeof *chunk);
            if (!chunk) {
                status = HEAD_NO_MEMORY;
                break;
            }
            chunk->next = NULL;
            chunk->begin = chunk->end = 0;
            if (back)
                back->next = chunk;
            else
                front = chunk;
            back = chunk;
        }
        unsigned char *data = back->data + back->end;
        ssize_t n = head_read (fd, data, HEAD_BLOCK - back->end, -1);
        if (n <= 0) {
            if (n < 0)
                status = HEAD_READ_ERROR;
            break;
        }
        back->end += (size_t) n;
        pending += (size_t) n;

        /* Count starts, so an unterminated final record occupies a slot
           as soon as its first byte arrives. A trailing delimiter alone
           must never create an extra record. */
        uintmax_t added = (size_t) n;
        if (!opt->bytes) {
            added = (unsigned int) at_start;
            for (size_t i = 1; i < (size_t) n; i++)
                added += data[i - 1] == opt->delimiter;
            at_start = data[n - 1] == opt->delimiter;
        }
        if (added <= room) {
            room -= added;
            continue;
        }
        uintmax_t release = added - room;
        room = 0;
        while (release) {
            unsigned char *p = front->data + front->begin;
            size_t take = head_take (p, front->end - front->begin,
                                     opt->bytes, opt->delimiter, &release);
            size_t done = head_write (p, take);
            pending -= done;
            if (done != take) {
                status = HEAD_WRITE_ERROR;
                goto finish;
            }
            front->begin += done;
            if (front->begin == front->end) {
                struct head_chunk *old = front;
                front = old->next;
                free (old);
                if (!front)
                    back = NULL;
            }
        }
    }

finish:
    {
        int saved = errno;
        while (front) {
            struct head_chunk *next = front->next;
            free (front);
            front = next;
        }
        /* A size-less input may still be seekable. Rewind in bounded
           steps so each displacement fits even in a narrow off_t. */
        while (seekable && pending) {
            off_t step = pending > HEAD_BLOCK ? HEAD_BLOCK : (off_t) pending;
            if (lseek (fd, -step, SEEK_CUR) < 0) {
                if (status == HEAD_OK)
                    return HEAD_SEEK_ERROR;
                break;
            }
            pending -= (uintmax_t) step;
        }
        errno = saved;
    }
    return status;
}

static enum head_status
head_input (int fd, const struct head_options *opt, unsigned char *buffer)
{
    if (!opt->exclude)
        return head_prefix (fd, opt->count, opt->bytes, opt->delimiter, buffer);
    off_t start = lseek (fd, 0, SEEK_CUR);
    struct stat st;
    if (!opt->stream && start >= 0 && fstat (fd, &st) == 0 &&
        S_ISREG (st.st_mode) && st.st_size > start) {
        uintmax_t length;
        int measured = head_measure (fd, start, st.st_size, opt, buffer, &length);
        if (measured < 0)
            return HEAD_READ_ERROR;
        if (measured)
            return head_prefix (fd, length, 1, 0, buffer);
    }
    if (!opt->count)
        return head_prefix (fd, UINTMAX_MAX, 1, 0, buffer);
    return head_stream (fd, opt, start >= 0);
}

/* Never let a named input stand in for a closed standard descriptor. */
static int
head_open (const char *name)
{
    int fd;
    do {
        fd = open (name, O_RDONLY | O_CLOEXEC);
    } while (fd < 0 && errno == EINTR && !bos_stopped ());
    if (fd >= 0 && fd <= STDERR_FILENO) {
        int copy = fcntl (fd, F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
        int saved = errno;
        close (fd);
        errno = saved;
        fd = copy;
    }
    return fd;
}

static int
head_write_error (int error)
{
    if (!bos_stopped ())
        fprintf (stderr, "head: write error: %s\n", strerror (error ? error : EIO));
    return EXECUTION_FAILURE;
}

static int
head_files (const struct head_options *opt, const bos_getopt *args)
{
    int show = opt->headers == HEAD_ALWAYS ||
               (opt->headers == HEAD_AUTO && args->noperands > 1);
    int first = 1, used_stdin = 0, rc = EXECUTION_SUCCESS;
    int files = args->noperands ? args->noperands : 1;
    unsigned char buffer[HEAD_BLOCK];

    for (int i = 0; i < files && !bos_stopped (); i++) {
        const char *path = args->noperands ? args->operands[i] : "-";
        int borrowed = strcmp (path, "-") == 0;
        const char *name = borrowed ? "standard input" : path;
        int fd = borrowed ? STDIN_FILENO : head_open (path);
        used_stdin |= borrowed;
        if (fd < 0) {
            int error = errno;
            if (!bos_stopped () && fflush (stdout) == EOF)
                return head_write_error (errno);
            if (!bos_stopped ())
                fprintf (stderr, "head: cannot open %s for reading: %s\n",
                         bos_qaf (path), strerror (error));
            rc = EXECUTION_FAILURE;
            continue;
        }

        enum head_status status = HEAD_OK;
        if (show) {
            if (head_text (first ? "==> " : "\n==> ") ||
                head_text (name) || head_text (" <==\n"))
                status = HEAD_WRITE_ERROR;
            first = 0;
        }
        if (status == HEAD_OK)
            status = head_input (fd, opt, buffer);
        int error = errno;
        int close_error = !borrowed && close (fd) < 0 ? errno : 0;
        if (bos_stopped ())
            return EXECUTION_FAILURE;
        if (status == HEAD_WRITE_ERROR)
            return head_write_error (error);
        if (status == HEAD_NO_MEMORY) {
            builtin_error ("memory exhausted");
            return EXECUTION_FAILURE;
        }
        if ((status == HEAD_READ_ERROR || close_error) && fflush (stdout) == EOF)
            return head_write_error (errno);
        if (status == HEAD_READ_ERROR) {
            fprintf (stderr, "head: error reading %s: %s\n",
                     bos_qaf (name), strerror (error));
            rc = EXECUTION_FAILURE;
        } else if (status == HEAD_SEEK_ERROR) {
            builtin_error ("cannot reposition %s: %s", bos_qaf (name), strerror (error));
            rc = EXECUTION_FAILURE;
        }
        if (close_error) {
            builtin_error ("%s: %s", bos_qf (name), strerror (close_error));
            rc = EXECUTION_FAILURE;
        }
    }
    if (bos_stopped () || bos_stdin_lost (used_stdin))
        return EXECUTION_FAILURE;
    return rc;
}

static int
head_run (bos_getopt *args, struct head_options *opt)
{
    int c;
    while ((c = bos_getopt_next (args)) != -1) {
        switch (c) {
        case 'c':
        case 'n':
            if (head_count (opt, c == 'c', args->optarg) < 0)
                return EXECUTION_FAILURE;
            break;
        case 'q': opt->headers = HEAD_NEVER; break;
        case 'v': opt->headers = HEAD_ALWAYS; break;
        case 'z': opt->delimiter = 0; break;
        case BOS_OPT_FIRST: opt->stream = 1; break;
        case BOS_OPT_HELP:
            if (head_text ("Usage: " HEAD_USAGE "\n"))
                return head_write_error (errno);
            for (size_t i = 0; head_doc[i]; i++)
                if (head_text (head_doc[i]) || head_text ("\n"))
                    return head_write_error (errno);
            return EXECUTION_SUCCESS;
        case BOS_OPT_VERSION:
            if (head_text ("head (bash-os) 1.0\n"))
                return head_write_error (errno);
            return EXECUTION_SUCCESS;
        case BOS_OPT_ERROR:
            return EXECUTION_FAILURE;
        default:
            builtin_error ("option used in invalid context -- %c", c);
            return EXECUTION_FAILURE;
        }
    }
    return head_files (opt, args);
}

int
head_builtin (WORD_LIST *list)
{
    struct head_options opt = { .count = 10, .delimiter = '\n' };
    bos_getopt args;

    /* Let the shell buffer redirected output across input files. Keep
       earlier shell output separate from the bytes of this invocation. */
    clearerr (stdout);
    if (fflush (stdout) == EOF) {
        int saved = errno;
        clearerr (stdout);
        return head_write_error (saved);
    }
    if (list) {
        const char *word = list->word->word;
        if (word[0] == '-' && word[1] >= '0' && word[1] <= '9') {
            if (head_legacy (&opt, word + 1) < 0)
                return EXECUTION_FAILURE;
            list = list->next;
        }
    }
    bos_getopt_init (&args, "head", "c:n:qvz0123456789", head_options_long, list);
    int rc = head_run (&args, &opt);
    bos_getopt_free (&args);
    if (bos_stopped ()) {
        /* A signal ends the command before its pending output is sent. */
        __fpurge (stdout);
        clearerr (stdout);
        return EXECUTION_FAILURE;
    }
    if (fflush (stdout) == EOF || ferror (stdout)) {
        int error = errno;
        __fpurge (stdout);
        clearerr (stdout);
        if (rc == EXECUTION_SUCCESS)
            return head_write_error (error);
    }
    return rc;
}

struct builtin head_struct = {
    "head",
    head_builtin,
    BUILTIN_ENABLED,
    head_doc,
    HEAD_USAGE,
    0
};
