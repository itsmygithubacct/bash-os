/* SPDX-License-Identifier: MIT */
/* xz compresses a file or a stream and decompresses with -d.
   A file name gains .xz. .xz and .txz lose that suffix on decompression.
   Bytes are an lzma2 .xz stream with a CRC64 check. */
#include <config.h>
#include <errno.h>
#include <fcntl.h>
#include <lzma.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "loadables.h"

extern char *this_command_name;

struct xz_opt {
    int decode, to_stdout, keep, force, test, quiet, level;
};

static int xz_merge(int rc, int one)
{
    if (rc == 1 || one == 1)
        return 1;
    return one > rc ? one : rc;
}

static int xz_write_all(int fd, const unsigned char *buf, size_t n)
{
    size_t off = 0;
    while (off < n) {
        ssize_t w = write(fd, buf + off, n - off);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (w == 0) {
            errno = EIO;
            return -1;
        }
        off += (size_t)w;
    }
    return 0;
}

static const char *xz_fail_text(lzma_ret ret)
{
    if (ret == LZMA_FORMAT_ERROR)
        return "File format not recognized";
    if (ret == LZMA_BUF_ERROR)
        return "Unexpected end of input";
    if (ret == LZMA_MEM_ERROR)
        return "Memory allocation failed";
    return "Compressed data is corrupt";
}

static const unsigned char xz_magic[6] = { 0xFD, '7', 'z', 'X', 'Z', 0 };

/* Read up to WANT bytes. *GOT is how many arrived. Returns -1 on a read error. */
static int xz_read_some(int fd, unsigned char *buf, size_t want, size_t *got)
{
    *got = 0;
    while (*got < want) {
        ssize_t n;
        do n = read(fd, buf + *got, want - *got);
        while (n < 0 && errno == EINTR);
        if (n < 0)
            return -1;
        if (n == 0)
            break;
        *got += (size_t)n;
    }
    return 0;
}

/* Copy IN to OUT. DECODE reads an .xz stream. TEST discards the result.
   Returns 0, or 1 after a message. A stream that does not begin with the
   .xz magic is not a truncated file: xz reports the format, not the length. */
static int xz_filter(int in_fd, int out_fd, const struct xz_opt *o, const char *name)
{
    lzma_stream strm = LZMA_STREAM_INIT;
    int decoding = o->decode || o->test;
    unsigned char prime[6];
    size_t primed = 0;
    int use_prime = 0;
    if (decoding) {
        if (xz_read_some(in_fd, prime, sizeof prime, &primed) < 0) {
            builtin_error("%s: %s", name, strerror(errno));
            return 1;
        }
        if (primed != sizeof prime || memcmp(prime, xz_magic, sizeof prime) != 0) {
            builtin_error("%s: File format not recognized", name);
            return 1;
        }
        use_prime = 1;
    }
    lzma_ret init = decoding
        ? lzma_stream_decoder(&strm, UINT64_MAX, LZMA_CONCATENATED)
        : lzma_easy_encoder(&strm, (uint32_t)o->level, LZMA_CHECK_CRC64);
    if (init != LZMA_OK) {
        builtin_error("%s: %s", name, xz_fail_text(init));
        return 1;
    }
    unsigned char inbuf[65536], outbuf[65536];
    lzma_action action = LZMA_RUN;
    int rc = 0;
    for (;;) {
        if (!strm.avail_in && action != LZMA_FINISH) {
            if (use_prime) {
                strm.next_in = prime;
                strm.avail_in = primed;
                use_prime = 0;
            } else {
                ssize_t n;
                do n = read(in_fd, inbuf, sizeof inbuf);
                while (n < 0 && errno == EINTR);
                if (n < 0) {
                    builtin_error("%s: %s", name, strerror(errno));
                    rc = 1;
                    break;
                }
                strm.next_in = inbuf;
                strm.avail_in = (size_t)n;
                if (n == 0)
                    action = LZMA_FINISH;
            }
        }
        strm.next_out = outbuf;
        strm.avail_out = sizeof outbuf;
        lzma_ret ret = lzma_code(&strm, action);
        size_t produced = sizeof outbuf - strm.avail_out;
        if (produced && !o->test && xz_write_all(out_fd, outbuf, produced) < 0) {
            builtin_error("%s: %s", name, strerror(errno));
            rc = 1;
            break;
        }
        if (ret == LZMA_STREAM_END)
            break;
        if (ret != LZMA_OK) {
            builtin_error("%s: %s", name, xz_fail_text(ret));
            rc = 1;
            break;
        }
    }
    lzma_end(&strm);
    return rc;
}

static int xz_ends(const char *name, const char *suffix)
{
    size_t n = strlen(name), m = strlen(suffix);
    return n > m && !memcmp(name + n - m, suffix, m);
}

/* True when FD begins with the .xz magic. The read is rewound. */
static int xz_has_magic(int fd)
{
    unsigned char buf[6];
    size_t got = 0;
    if (xz_read_some(fd, buf, sizeof buf, &got) < 0)
        return -1;
    if (lseek(fd, 0, SEEK_SET) < 0)
        return -1;
    return got == sizeof buf && !memcmp(buf, xz_magic, sizeof buf);
}

static int xz_one(const char *file, const struct xz_opt *o)
{
    int from_stdin = !file || !strcmp(file, "-");
    const char *shown = from_stdin ? "(stdin)" : file;
    struct stat st;
    memset(&st, 0, sizeof st);
    if (!from_stdin) {
        if (lstat(file, &st) < 0) {
            builtin_error("%s: %s", file, strerror(errno));
            return 1;
        }
        if (S_ISLNK(st.st_mode) && !o->force && !o->to_stdout && !o->test) {
            builtin_error("%s: Is a symbolic link, skipping", file);
            return 2;
        }
        if (S_ISDIR(st.st_mode)) {
            builtin_error("%s: Is a directory, skipping", file);
            return 2;
        }
        if (!o->force && !o->to_stdout && !o->test && st.st_nlink > 1) {
            builtin_error("%s: Input file has more than one hard link, skipping", file);
            return 2;
        }
        if (!o->decode && !o->test && (xz_ends(file, ".xz") || xz_ends(file, ".txz"))) {
            builtin_error("%s: File already has '%s' suffix, skipping", file,
                          xz_ends(file, ".txz") ? ".txz" : ".xz");
            return 2;
        }
    }
    int in = from_stdin ? STDIN_FILENO : open(file, O_RDONLY | O_CLOEXEC);
    if (in < 0) {
        builtin_error("%s: %s", shown, strerror(errno));
        return 1;
    }
    if (!from_stdin && o->decode && !o->test && !o->to_stdout &&
        !xz_ends(file, ".xz") && !xz_ends(file, ".txz")) {
        int magic = xz_has_magic(in);
        if (magic < 0) {
            builtin_error("%s: %s", file, strerror(errno));
            close(in);
            return 1;
        }
        close(in);
        if (magic)
            builtin_error("%s: Filename has an unknown suffix, skipping", file);
        else
            builtin_error("%s: File format not recognized", file);
        return magic ? 2 : 1;
    }
    if (from_stdin || o->to_stdout || o->test) {
        int rc = xz_filter(in, STDOUT_FILENO, o, shown);
        if (!from_stdin)
            close(in);
        return rc;
    }

    char *dest = NULL;
    if (o->decode) {
        size_t n = strlen(file);
        if (xz_ends(file, ".txz")) {
            dest = malloc(n - 4 + 5);
            if (dest) {
                memcpy(dest, file, n - 4);
                memcpy(dest + n - 4, ".tar", 5);
            }
        } else {
            dest = strndup(file, n - 3);
        }
    } else {
        dest = malloc(strlen(file) + 4);
        if (dest)
            sprintf(dest, "%s.xz", file);
    }
    if (!dest) {
        close(in);
        builtin_error("%s: %s", shown, strerror(ENOMEM));
        return 1;
    }
    struct stat existing;
    if (!o->force && lstat(dest, &existing) == 0) {
        builtin_error("%s: File exists", dest);
        free(dest);
        close(in);
        return 1;
    }
    char *temp = malloc(strlen(dest) + 8);
    if (!temp) {
        free(dest);
        close(in);
        builtin_error("%s: %s", shown, strerror(ENOMEM));
        return 1;
    }
    sprintf(temp, "%s.XXXXXX", dest);
    int out = mkstemp(temp);
    if (out < 0) {
        builtin_error("%s: %s", dest, strerror(errno));
        free(temp);
        free(dest);
        close(in);
        return 1;
    }
    int rc = xz_filter(in, out, o, shown);
    if (!from_stdin)
        close(in);
    if (!rc && fchmod(out, st.st_mode & 0777) < 0)
        rc = 1;
    if (close(out) < 0)
        rc = 1;
    if (!rc && rename(temp, dest) < 0) {
        builtin_error("%s: %s", dest, strerror(errno));
        rc = 1;
    }
    if (rc)
        unlink(temp);
    else if (!o->keep && unlink(file) < 0) {
        builtin_error("%s: %s", file, strerror(errno));
        rc = 1;
    }
    free(temp);
    free(dest);
    return rc;
}

static void xz_reject(const struct xz_opt *o, const char *text)
{
    builtin_error("%s", text);
    if (!o->quiet)
        builtin_error("Try 'xz --help' for more information.");
}

static int xz_take_flag(struct xz_opt *o, const char *word)
{
    if (!strcmp(word, "--"))
        return 1;
    if (!strcmp(word, "--help"))
        return 2;
    if (!strcmp(word, "--version"))
        return 3;
    if (!strcmp(word, "--decompress") || !strcmp(word, "--uncompress")) {
        o->decode = 1;
        return 0;
    }
    if (!strcmp(word, "--compress")) {
        o->decode = 0;
        o->test = 0;
        return 0;
    }
    if (!strcmp(word, "--keep")) {
        o->keep = 1;
        return 0;
    }
    if (!strcmp(word, "--force")) {
        o->force = 1;
        return 0;
    }
    if (!strcmp(word, "--test")) {
        o->test = 1;
        o->decode = 1;
        return 0;
    }
    if (!strcmp(word, "--stdout") || !strcmp(word, "--to-stdout")) {
        o->to_stdout = 1;
        return 0;
    }
    if (!strcmp(word, "--quiet")) {
        o->quiet = 1;
        return 0;
    }
    if (!strcmp(word, "--fast")) {
        o->level = 0;
        return 0;
    }
    if (!strcmp(word, "--best")) {
        o->level = 9;
        return 0;
    }
    if (!strcmp(word, "--no-warn"))
        return 0;
    if (word[0] == '-' && word[1] == '-') {
        char *text = malloc(strlen(word) + 32);
        if (!text)
            return -2;
        sprintf(text, "unrecognized option '%s'", word);
        xz_reject(o, text);
        free(text);
        return -2;
    }
    if (word[0] != '-' || !word[1])
        return -1;
    for (const char *p = word + 1; *p; p++) {
        if (*p >= '0' && *p <= '9')
            o->level = *p - '0';
        else if (*p == 'd')
            o->decode = 1;
        else if (*p == 'z') {
            o->decode = 0;
            o->test = 0;
        } else if (*p == 'k')
            o->keep = 1;
        else if (*p == 'f')
            o->force = 1;
        else if (*p == 't') {
            o->test = 1;
            o->decode = 1;
        } else if (*p == 'c')
            o->to_stdout = 1;
        else if (*p == 'q')
            o->quiet = 1;
        else if (*p == 'Q')
            ;
        else if (*p == 'h')
            return 2;
        else {
            char text[64];
            sprintf(text, "invalid option -- '%c'", *p);
            xz_reject(o, text);
            return -2;
        }
    }
    return 0;
}

int xz_builtin(WORD_LIST *list)
{
    struct xz_opt o = { .level = 6 };
    if (this_command_name && !strcmp(this_command_name, "unxz"))
        o.decode = 1;
    if (this_command_name && !strcmp(this_command_name, "xzcat")) {
        o.decode = 1;
        o.to_stdout = 1;
    }
    WORD_LIST *start = list;
    int end = 0, help = 0, version = 0, any = 0;
    for (; list; list = list->next) {
        const char *w = list->word->word;
        if (!end && w[0] == '-' && w[1]) {
            int took = xz_take_flag(&o, w);
            if (took == 1)
                end = 1;
            else if (took == 2)
                help = 1;
            else if (took == 3)
                version = 1;
            else if (took < 0)
                return 1;
            continue;
        }
        any = 1;
    }
    if (help) {
        puts("Usage: xz [-cdfkqt0123456789] [FILE...]\n"
             "Compress files, or standard input when no FILE is given.\n"
             "-d decompresses, -c writes to standard output, -k keeps the input,\n"
             "-f replaces an existing output, -t tests a compressed stream,\n"
             "and -0 through -9 select the level. --fast is -0 and --best is -9.\n"
             "A compressed file is named FILE.xz. Decompression of FILE.txz writes FILE.tar.");
        return 0;
    }
    if (version) {
        puts("xz compresses and decompresses files and standard input.");
        return 0;
    }
    if (!any)
        return xz_one(NULL, &o);
    end = 0;
    int rc = 0;
    for (list = start; list; list = list->next) {
        const char *w = list->word->word;
        if (!end && w[0] == '-' && w[1]) {
            if (!strcmp(w, "--"))
                end = 1;
            continue;
        }
        rc = xz_merge(rc, xz_one(w, &o));
    }
    return rc;
}

static char *xz_doc[] = {
    "Compress or decompress files with xz.",
    "With no FILE, read standard input and write standard output.",
    "-d decompresses. -c writes to standard output and keeps the input.",
    "-k keeps the input. -f replaces an existing output file.",
    "-t tests a compressed stream. -0 through -9 set the level (default -6).",
    "A compressed file is named FILE.xz. Decompression of FILE.txz writes FILE.tar.",
    (char *)NULL
};

struct builtin xz_struct = {
    "xz", xz_builtin, BUILTIN_ENABLED, xz_doc,
    "xz [-cdfkqt0123456789] [FILE...]", 0
};
