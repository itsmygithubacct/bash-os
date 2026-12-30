/* SPDX-License-Identifier: MIT */
/* funzip: the first file of a zip archive, or a gzip file, to standard output. Reads from a pipe too.
   Written for bash-os from funzip(1), PKWARE's APPNOTE.TXT, RFC 1952 and the observed behaviour of UnZip 6.00. */
#include <config.h>
#include "loadables.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "finish-output.h"
#pragma GCC diagnostic ignored "-Wunused-function"
#include "zip-read.h"
#include "zip-ask.h"

enum { FZ_NO_FILE = 2, FZ_BAD = 3, FZ_WRONG = 4, FZ_FULL = 9 };

/* Large and zero until fz_main, so that they take no room in the program. */
static struct zip_file fz_in;
static struct zip_source fz_data;
static uint32_t fz_crc;
static uint64_t fz_size;

static void __attribute__ ((noreturn))
fz_fail (int status, const char *what)
{
    fflush (stdout);
    fprintf (stderr, "funzip error: %s\n", what);
    _exit (status);
}

static int
fz_put (void *arg, const unsigned char *data, size_t n)
{
    (void) arg;
    fz_crc = (uint32_t) crc32 (fz_crc, data, (uInt) n);
    fz_size += n;
    return fwrite (data, 1, n, stdout) != n;
}

/* Up to N bytes of what follows the last ones that were used. */
static size_t
fz_next (void *to, size_t n)
{
    size_t have = fz_data.held < n ? fz_data.held : n;
    memcpy (to, fz_data.next, have);
    fz_data.next += have;
    fz_data.held -= have;
    size_t more = zip_read (&fz_in, fz_data.at, (unsigned char *) to + have, n - have);
    fz_data.at += more;
    return have + more;
}

static void
fz_unpack (const struct zip_entry *e)
{
    switch (zip_unpack (&fz_data, e, fz_put, NULL)) {
        case ZIP_FINE: break;
        case ZIP_NO_ROOM: fz_fail (FZ_BAD, "out of memory");
        case ZIP_STOPPED:
            if (errno == EPIPE) _exit (bos_finish_output (0));
            fz_fail (FZ_FULL, "out of space on stdout");
        default: fz_fail (FZ_WRONG, "invalid compressed data--format violated");
    }
}

static void
fz_gzip (void)
{
    unsigned char h[8], tail[8], c;
    struct zip_entry e = { .method = 8 };
    if (fz_next (h, 8) < 8) fz_fail (FZ_BAD, "invalid gzip file");
    if (h[0] != 8) fz_fail (FZ_BAD, "gzip file not deflated");
    if (h[1] & 2) fz_fail (FZ_BAD, "cannot handle multi-part gzip files");
    if (h[1] & 32) fz_fail (FZ_BAD, "cannot handle encrypted gzip files");
    if (h[1] & 4) {
        if (fz_next (h + 2, 2) < 2) fz_fail (FZ_BAD, "invalid gzip file");
        for (unsigned n = zip_16 (h + 2); n && fz_next (&c, 1); n--) {}
    }
    for (int bit = 8; bit < 32; bit *= 2)       /* the name and the comment */
        if (h[1] & bit) do c = 0; while (fz_next (&c, 1) && c);
    /* What was read ahead is where the data starts. */
    fz_unpack (&e);
    if (fz_next (tail, 8) < 8) fz_fail (FZ_BAD, "gzip file ended prematurely");
    if (zip_32 (tail) != fz_crc) fz_fail (FZ_WRONG, "invalid compressed data--crc error");
    if (zip_32 (tail + 4) != (uint32_t) fz_size) fz_fail (FZ_WRONG, "invalid compressed data--length error");
}

/* The sizes that follow the data: with a mark before them or not, and of 4 or 8 bytes. */
static void
fz_later (void)
{
    unsigned char b[25];
    uint64_t start = fz_data.at - fz_data.held;
    size_t held = fz_data.held < 24 ? fz_data.held : 24, n;
    memcpy (b, fz_data.next, held);
    n = held + zip_read (&fz_in, fz_data.at, b + held, 24 - held);
    int marked = n >= 4 && zip_32 (b) == 0x08074b50;
    size_t used = 0;
    for (size_t at = marked ? 4 : 0; !used; at = 0) {
        if (n >= at + 20 && zip_32 (b + at) == fz_crc && zip_64 (b + at + 12) == fz_size) used = at + 20;
        else if (n >= at + 12 && zip_32 (b + at) == fz_crc && zip_32 (b + at + 8) == (uint32_t) fz_size) used = at + 12;
        else if (!at) break;
    }
    if (!used) {
        size_t at = marked ? 4 : 0;
        if (n < at + 12) fz_fail (FZ_BAD, "zipfile ended prematurely");
        fz_fail (FZ_WRONG, zip_32 (b + at) == fz_crc ? "invalid compressed data--length error" : "invalid compressed data--crc error");
    }
    n = used < held ? used : held;
    fz_data.next += n;
    fz_data.held -= n;
    fz_data.at = start + used + fz_data.held;
}

static void
fz_zip (const char *password)
{
    unsigned char h[ZIP_LOCAL_SIZE], head[12], mark[4];
    struct zip_entry e = { 0 };
    struct zip_keys keys;
    char typed[82];
    if (fz_next (h + 2, sizeof h - 2) < sizeof h - 2 || h[2] != 3 || h[3] != 4) fz_fail (FZ_BAD, "invalid zipfile");
    e.flags = zip_16 (h + 6);
    e.method = zip_16 (h + 8);
    e.time = zip_16 (h + 10);
    e.crc = zip_32 (h + 14);
    e.packed = zip_32 (h + 18);
    e.size = zip_32 (h + 22);
    size_t skip = zip_16 (h + 26), more_size = zip_16 (h + 28), n = 0;
    unsigned char *more = xmalloc (skip + more_size + 1);
    if (e.method && e.method != 8 && e.method != 9) fz_fail (FZ_BAD, "first entry not deflated or stored--cannot unpack");
    if (fz_next (more, skip + more_size) < skip + more_size) fz_fail (FZ_WRONG, "invalid compressed data--format violated");
    const unsigned char *p = zip_field (more + skip, more_size, 1, &n);
    if (p && e.size == 0xffffffff && n >= 8) e.size = zip_64 (p), p += 8, n -= 8;
    if (p && e.packed == 0xffffffff && n >= 8) e.packed = zip_64 (p);
    free (more);
    uint64_t net = e.packed;
    if (e.flags & ZIP_FLAG_SECRET) {
        if (!password) {
            if (zip_ask_password ("Enter password: ", typed, sizeof typed)) fz_fail (1, "no tty to prompt for password");
            password = typed;
        }
        if (fz_next (head, 12) < 12 || !zip_password_fits (&e, head, password, &keys)) fz_fail (FZ_BAD, "incorrect password for first entry");
        fz_data.keys = &keys;
        /* What follows the data must not go through the cipher. */
        if (e.flags & ZIP_FLAG_LATER || net < 12) fz_data.piece = 1;
        else fz_data.left = net - 12;
        net -= net < 12 ? net : 12;
    }
    if (!e.method) {
        if (e.flags & ZIP_FLAG_LATER && !net) fz_fail (FZ_BAD, "first entry is stored without its size--cannot unpack");
        if (net != e.size) {
            fprintf (stderr, "len %llu, siz %llu\n", (unsigned long long) e.size, (unsigned long long) net);
            fz_fail (FZ_WRONG, "invalid compressed data--length mismatch");
        }
        fz_data.left = net;
    }
    fz_unpack (&e);
    fz_data.keys = NULL;
    if (e.flags & ZIP_FLAG_LATER) fz_later ();
    else {
        if (e.crc != fz_crc) fz_fail (FZ_WRONG, "invalid compressed data--crc error");
        if (e.size != fz_size) fz_fail (FZ_WRONG, "invalid compressed data--length error");
    }
    if (fflush (stdout) || ferror (stdout)) return;
    if (fz_next (mark, 4) == 4 && zip_32 (mark) == ZIP_LOCAL)
        fputs ("funzip warning: zipfile has more than one entry--rest ignored\n", stderr);
}

static void
fz_main (int argc, char **argv)
{
    const char *password = NULL;
    unsigned char h[2];
    int at = 1;
    fz_in.stream = 1;
    fz_data.file = &fz_in;
    fz_data.left = UINT64_MAX;
    fz_data.next = fz_data.space;
    if (at < argc && *argv[at] == '-') password = argv[at++] + 1;
    if (at < argc) {
        fz_in.fd = open (argv[at], O_RDONLY | O_CLOEXEC);
        if (fz_in.fd < 0) fz_fail (FZ_NO_FILE, "cannot find input file");
    } else if (fcntl (0, F_GETFD) < 0) fz_fail (FZ_NO_FILE, "cannot find stdin");
    else if (isatty (0)) {
        fputs ("Usage: ... | funzip [-PASSWORD] | ...\n"
               "       funzip [-PASSWORD] FILE.zip > OUTPUT\n"
               "       funzip [-PASSWORD] FILE.gz > OUTPUT\n"
               "Writes the first file of a zip archive, or the content of a gzip file, to\n"
               "standard output.\n", stderr);
        _exit (FZ_BAD);
    }
    size_t n = fz_next (h, 2);
    if (n == 2 && h[0] == 'P' && h[1] == 'K') fz_zip (password);
    else if (n == 2 && h[0] == 0x1f && h[1] == 0x8b) fz_gzip ();
    else fz_fail (FZ_BAD, "input not a zip or gzip file");
    if ((fflush (stdout) || ferror (stdout)) && errno != EPIPE) fz_fail (FZ_FULL, "out of space on stdout");
    _exit (bos_finish_output (0));
}

int
funzip_builtin (WORD_LIST *list)
{
    return bos_run_apart_output (list, fz_main);
}

char *funzip_doc[] = {
    "Unpack the first file of a zip archive to standard output.",
    "",
    "The archive comes from FILE or standard input, which can be a pipe. A gzip",
    "file is unpacked as well. A first argument that starts with a hyphen is the",
    "password; without it the terminal is asked for one that is needed.",
    "",
    "Exit status: 0, 1 when no password could be asked for, 2 when there is no",
    "such file, 3 when it is no archive that can be read, 4 when its data are",
    "damaged, 9 when the output cannot be written.",
    (char *) NULL
};

struct builtin funzip_struct = {
    "funzip", funzip_builtin, BUILTIN_ENABLED, funzip_doc, "funzip [-PASSWORD] [FILE]", 0
};
