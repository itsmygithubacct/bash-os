/* SPDX-License-Identifier: MIT */
/* bzip2 compresses a file or a stream and decompresses with -d.
   A file name gains .bz2. .bz2 and .tbz2 lose that suffix on decompression.
   Bytes are the block-sorting stream from libbz2 at the chosen 100k block size. */
#include <config.h>
#include <bzlib.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "loadables.h"

extern char *this_command_name;

struct bz_opt {
    int decode, to_stdout, keep, force, test, small, level;
};

static int bz_write_all(int fd, const char *buf, int n)
{
    int off = 0;
    while (off < n) {
        ssize_t w = write(fd, buf + off, (size_t)(n - off));
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        off += (int)w;
    }
    return 0;
}

/* Copy IN to OUT. DECODE reads a bzip2 stream. TEST discards the result.
   Returns 0, or 2 when the stream is not intact. */
static int bz_filter(int in_fd, int out_fd, const struct bz_opt *o, const char *name)
{
    int dup_in = dup(in_fd);
    FILE *in = dup_in < 0 ? NULL : fdopen(dup_in, "rb");
    if (!in) {
        if (dup_in >= 0) close(dup_in);
        builtin_error("%s: %s", name, strerror(errno));
        return 1;
    }
    int bzerror = BZ_OK;
    if (!o->decode && !o->test) {
        int dup_out = dup(out_fd);
        FILE *out = dup_out < 0 ? NULL : fdopen(dup_out, "wb");
        if (!out) {
            if (dup_out >= 0) close(dup_out);
            fclose(in);
            builtin_error("%s: %s", name, strerror(errno));
            return 1;
        }
        BZFILE *b = BZ2_bzWriteOpen(&bzerror, out, o->level, 0, 0);
        char buf[65536];
        ssize_t n = 0;
        while (b && bzerror == BZ_OK && (n = read(in_fd, buf, sizeof buf)) > 0) {
            BZ2_bzWrite(&bzerror, b, buf, (int)n);
        }
        if (n < 0) bzerror = BZ_IO_ERROR;
        int close_error = BZ_OK;
        if (b) BZ2_bzWriteClose(&close_error, b, bzerror != BZ_OK, NULL, NULL);
        if (fflush(out) || ferror(out)) close_error = BZ_IO_ERROR;
        fclose(out);
        fclose(in);
        if (bzerror != BZ_OK || close_error != BZ_OK) {
            builtin_error("%s: compressed data error", name);
            return 2;
        }
        return 0;
    }
    BZFILE *b = BZ2_bzReadOpen(&bzerror, in, 0, o->small, NULL, 0);
    char buf[65536];
    while (b && bzerror == BZ_OK) {
        int n = BZ2_bzRead(&bzerror, b, buf, (int)sizeof buf);
        if (n > 0 && !o->test && bz_write_all(out_fd, buf, n) < 0) bzerror = BZ_IO_ERROR;
    }
    int read_error = bzerror;
    if (b) BZ2_bzReadClose(&bzerror, b);
    fclose(in);
    if (read_error == BZ_STREAM_END) return 0;
    if (read_error == BZ_DATA_ERROR_MAGIC) {
        if (o->test) {
            builtin_error("%s: bad magic number (file not created by bzip2)", name);
            fputs("\nYou can use the `bzip2recover' program to attempt to recover\n"
                  "data from undamaged sections of corrupted files.\n\n", stderr);
        } else {
            builtin_error("%s is not a bzip2 file.", name);
        }
        return 2;
    }
    builtin_error("%s: compressed data error", name);
    return 2;
}

static int bz_ends(const char *name, const char *suffix)
{
    size_t n = strlen(name), m = strlen(suffix);
    return n > m && !strcmp(name + n - m, suffix);
}

static int bz_one(const char *file, const struct bz_opt *o)
{
    int from_stdin = !file || !strcmp(file, "-");
    const char *shown = from_stdin ? "(stdin)" : file;
    struct stat st;
    if (!from_stdin) {
        if (lstat(file, &st) < 0) {
            builtin_error("Can't open input file %s: %s.", file, strerror(errno));
            return 1;
        }
        if (S_ISDIR(st.st_mode)) {
            builtin_error("Input file %s is a directory.", file);
            return 1;
        }
        if (!o->force && !o->to_stdout && !o->test && st.st_nlink > 1) {
            unsigned long others = (unsigned long)st.st_nlink - 1;
            builtin_error("Input file %s has %lu other link%s.", file, others, others == 1 ? "" : "s");
            return 1;
        }
        if (!o->decode && !o->test && !o->force && bz_ends(file, ".bz2")) {
            builtin_error("Input file %s already has .bz2 suffix.", file);
            return 1;
        }
    }
    int in = from_stdin ? STDIN_FILENO : open(file, O_RDONLY | O_CLOEXEC);
    if (in < 0) {
        builtin_error("Can't open input file %s: %s.", file, strerror(errno));
        return 1;
    }
    if (from_stdin || o->to_stdout || o->test) {
        int rc = bz_filter(in, STDOUT_FILENO, o, shown);
        if (!from_stdin) close(in);
        return rc;
    }

    char *dest = NULL;
    int guessed = 0;
    if (o->decode) {
        if (bz_ends(file, ".tbz2")) {
            dest = malloc(strlen(file) + 1);
            if (dest) {
                size_t n = strlen(file) - 5;
                memcpy(dest, file, n);
                memcpy(dest + n, ".tar", 5);
            }
        } else if (bz_ends(file, ".bz2")) {
            dest = strndup(file, strlen(file) - 4);
        } else {
            guessed = 1;
            dest = malloc(strlen(file) + 5);
            if (dest) sprintf(dest, "%s.out", file);
            builtin_error("Can't guess original name for %s -- using %s", file, dest ? dest : file);
        }
    } else {
        dest = malloc(strlen(file) + 5);
        if (dest) sprintf(dest, "%s.bz2", file);
    }
    if (!dest) {
        close(in);
        builtin_error("out of memory");
        return 1;
    }
    struct stat existing;
    if (!o->force && lstat(dest, &existing) == 0) {
        builtin_error("Output file %s already exists.", dest);
        free(dest);
        close(in);
        return 1;
    }
    char *temp = malloc(strlen(dest) + 8);
    if (!temp) {
        free(dest);
        close(in);
        builtin_error("out of memory");
        return 1;
    }
    sprintf(temp, "%s.XXXXXX", dest);
    int out = mkstemp(temp);
    if (out < 0) {
        builtin_error("Can't create output file %s: %s.", dest, strerror(errno));
        free(temp);
        free(dest);
        close(in);
        return 1;
    }
    int rc = bz_filter(in, out, o, shown);
    if (!from_stdin) close(in);
    if (!rc && fchmod(out, from_stdin ? 0600 : (st.st_mode & 0777)) < 0) rc = 1;
    if (close(out) < 0) rc = 1;
    if (!rc && rename(temp, dest) < 0) {
        builtin_error("Can't create output file %s: %s.", dest, strerror(errno));
        rc = 1;
    }
    if (rc) unlink(temp);
    else if (!o->keep) unlink(file);
    free(temp);
    free(dest);
    (void)guessed;
    return rc;
}

static int bz_take_flag(struct bz_opt *o, const char *word)
{
    if (!strcmp(word, "--")) return 1;
    if (!strcmp(word, "--decompress")) { o->decode = 1; return 0; }
    if (!strcmp(word, "--compress")) { o->decode = 0; return 0; }
    if (!strcmp(word, "--keep")) { o->keep = 1; return 0; }
    if (!strcmp(word, "--force")) { o->force = 1; return 0; }
    if (!strcmp(word, "--test")) { o->test = o->decode = 1; return 0; }
    if (!strcmp(word, "--stdout")) { o->to_stdout = 1; return 0; }
    if (!strcmp(word, "--quiet")) return 0;
    if (!strcmp(word, "--small")) { o->small = 1; return 0; }
    if (!strcmp(word, "--fast")) { o->level = 1; return 0; }
    if (!strcmp(word, "--best")) { o->level = 9; return 0; }
    if (!strcmp(word, "--help") || !strcmp(word, "--version") || !strcmp(word, "--license")) return 2;
    if (word[0] != '-' || !word[1]) return -1;
    if (word[1] == '-') {
        builtin_error("Bad flag `%s'", word);
        return -2;
    }
    for (const char *p = word + 1; *p; p++) {
        if (*p >= '1' && *p <= '9') o->level = *p - '0';
        else if (*p == 'd') o->decode = 1;
        else if (*p == 'z') o->decode = 0;
        else if (*p == 'k') o->keep = 1;
        else if (*p == 'f') o->force = 1;
        else if (*p == 't') { o->test = 1; o->decode = 1; }
        else if (*p == 'c') o->to_stdout = 1;
        else if (*p == 'q') ;
        else if (*p == 's') o->small = 1;
        else if (*p == 'v' || *p == 'L' || *p == 'V' || *p == 'h') {
            if (*p == 'h') return 2;
        } else {
            char flag[3] = { '-', *p, 0 };
            builtin_error("Bad flag `%s'", flag);
            return -2;
        }
    }
    return 0;
}

int bzip2_builtin(WORD_LIST *list)
{
    struct bz_opt o = { .level = 9 };
    if (this_command_name && !strcmp(this_command_name, "bunzip2")) o.decode = 1;
    if (this_command_name && !strcmp(this_command_name, "bzcat")) { o.decode = 1; o.to_stdout = 1; }
    const char *files[256];
    int nfiles = 0, end = 0, rc = 0, help = 0;
    for (; list; list = list->next) {
        const char *w = list->word->word;
        if (!end && w[0] == '-' && w[1]) {
            int took = bz_take_flag(&o, w);
            if (took == 1) end = 1;
            else if (took == 2) help = 1;
            else if (took < 0) return 1;
            continue;
        }
        if (nfiles < 256) files[nfiles++] = w;
    }
    if (help) {
        puts("Usage: bzip2 [-cdfkqst123456789] [FILE...]\n"
             "Compress files, or standard input when no FILE is given.\n"
             "-d decompresses, -c writes to standard output, -k keeps the input,\n"
             "-f replaces an existing output, -t tests a compressed stream,\n"
             "and -1 through -9 select the block size. --fast is -1 and --best is -9.");
        return 0;
    }
    if (!nfiles) return bz_one(NULL, &o);
    for (int i = 0; i < nfiles; i++) {
        int one = bz_one(files[i], &o);
        if (one > rc) rc = one;
    }
    return rc;
}

static char *bzip2_doc[] = {
    "Compress or decompress files with bzip2.",
    "With no FILE, read standard input and write standard output.",
    "-d decompresses. -c writes to standard output and keeps the input.",
    "-k keeps the input. -f replaces an existing output file.",
    "-t tests a compressed stream. -1 through -9 set the block size (default -9).",
    "A compressed file is named FILE.bz2. Decompression of FILE.tbz2 writes FILE.tar.",
    (char *)NULL
};

struct builtin bzip2_struct = {
    "bzip2", bzip2_builtin, BUILTIN_ENABLED, bzip2_doc,
    "bzip2 [-cdfkqst123456789] [FILE...]", 0
};
