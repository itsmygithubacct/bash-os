/* SPDX-License-Identifier: MIT */
/* Backward literal record scan for tac and coreutils tac. */
#ifndef BASHOS_TAC_LITERAL_H
#define BASHOS_TAC_LITERAL_H

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "bl-output.h"
#include "env.h"
#include "write-all.h"

/* Input and record sizes never determine the literal scanner's allocation.
   Keep record offsets and reread their bytes in forward order when emitting. */
#define TAC_BLOCK 65536

typedef struct {
    int fd;
    off_t start, end, base;
    size_t used;
    char *data;
} tac_input;

static int
tac_literal_buffer (tac_input *in, size_t slen)
{
    if (slen > SIZE_MAX - TAC_BLOCK) { errno = EOVERFLOW; return -1; }
    in->data = malloc (TAC_BLOCK + slen);
    return in->data ? 0 : -1;
}

static int
tac_read_at (int fd, char *data, size_t length, off_t offset)
{
    while (length) {
        if (bos_program_is_dead ()) { errno = EINTR; return -1; }
        ssize_t n = pread (fd, data, length, offset);
        if (n < 0 && errno == EINTR && !bos_program_is_dead ()) continue;
        if (n <= 0) { if (!n) errno = EIO; return -1; }
        data += n; length -= n; offset += n;
    }
    return 0;
}

/* The scan cache usually contains the entire record. A separate fixed buffer
   handles huge records without disturbing the backward search cache. */
static int
tac_output_range (tac_input *in, off_t start, off_t end, bl_output *out)
{
    char buffer[TAC_BLOCK];
    while (start < end && !out->error) {
        if (start >= in->base && start < in->base + (off_t) in->used) {
            off_t stop = in->base + (off_t) in->used;
            if (stop > end) stop = end;
            bl_output_write (out, in->data + (size_t) (start - in->base),
                             (size_t) (stop - start));
            start = stop;
        } else {
            size_t n = end - start > TAC_BLOCK ? TAC_BLOCK : (size_t) (end - start);
            if (tac_read_at (in->fd, buffer, n, start) < 0) return -1;
            bl_output_write (out, buffer, n);
            start += n;
        }
    }
    return out->error ? -1 : 0;
}

/* Search starts in [lo, hi), with at most slen - 1 bytes of lookahead
   into the pending record. Consume all nonoverlapping matches in a cache
   block before refilling it, even when the search window is much larger.
   The caller supplies TAC_BLOCK + slen bytes and emits the final prefix. */
static int
tac_scan_window (tac_input *in, const char *sep, size_t slen, int before,
                 off_t lo, off_t hi, off_t *past, bl_output *out)
{
    off_t extra = (off_t) (slen - 1);
    if (hi > *past - extra) hi = *past - extra;
    while (hi > lo && !out->error) {
        off_t end = hi + extra;
        if (hi <= in->base || end > in->base + (off_t) in->used) {
            in->base = hi - in->start > TAC_BLOCK ? hi - TAC_BLOCK : in->start;
            in->used = (size_t) (end - in->base);
            if (tac_read_at (in->fd, in->data, in->used, in->base) < 0)
                return -1;
        }
        off_t low = lo > in->base ? lo : in->base;
        const char *data = in->data + (size_t) (low - in->base);
        size_t limit = (size_t) (hi - low);
        hi = low;
        while (limit && !out->error) {
            const char *match = memrchr (data, (unsigned char) sep[0], limit);
            if (!match) break;
            limit = (size_t) (match - data);
            if (slen > 1 && memcmp (match, sep, slen)) continue;
            off_t found = low + (off_t) limit;
            off_t boundary = before ? found : found + (off_t) slen;
            if (*past <= in->base + (off_t) in->used)
                bl_output_write (out, in->data + (size_t) (boundary - in->base),
                                 (size_t) (*past - boundary));
            else if (tac_output_range (in, boundary, *past, out) < 0)
                return -1;
            *past = boundary;
            /* Skip overlapping starts even across a cache block edge. */
            if (limit < slen) { hi = found - extra; break; }
            limit -= slen - 1;
        }
    }
    return out->error ? -1 : 0;
}

/* A pipe spool belongs exclusively to this call. Unlink immediately: normal
   errors, output failures and process exit cannot leave a pathname behind. */
static int
tac_spool (int fd, const char *prefix, size_t length)
{
    const char *tmpdir = bos_env ("TMPDIR", "/tmp");
    size_t n = strlen (tmpdir);
    if (n > SIZE_MAX - 24) { errno = EOVERFLOW; return -1; }
    char *name = malloc (n + 24);
    if (!name) return -1;
    snprintf (name, n + 24, "%s/tac.XXXXXX", tmpdir);
    int spool = mkstemp (name);
    if (spool >= 0 && unlink (name) < 0) {
        int error = errno; close (spool); spool = -1; errno = error;
    }
    free (name);
    if (spool < 0) return -1;
    /* A closed stdout must not turn the spool into the output file. */
    if (spool == STDOUT_FILENO) {
        int copy = fcntl (spool, F_DUPFD_CLOEXEC, 3);
        if (copy < 0) goto fail;
        close (spool);
        spool = copy;
    } else if (fcntl (spool, F_SETFD, FD_CLOEXEC) < 0) goto fail;
    if (length && bos_write_all (spool, prefix, length) < 0) goto fail;
    char buffer[TAC_BLOCK];
    for (;;) {
        ssize_t count = bos_read (fd, buffer, sizeof buffer);
        if (count < 0 && errno == EINTR && !bos_program_is_dead ()) continue;
        if (count < 0) break;
        if (!count) return spool;
        if (bos_write_all (spool, buffer, (size_t) count) < 0) break;
    }
fail:
    { int error = errno; close (spool); errno = error; }
    return -1;
}

#endif
