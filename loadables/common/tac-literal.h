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

#define TAC_BLOCK 65536

typedef struct {
    int fd;
    off_t start, end, base;
    size_t used;
    char *data;
    size_t *border;
} tac_input;

/* Leave the spool anonymous even on a read, write or seek failure. */
static int
tac_spool (int fd, const char *prefix, size_t length)
{
    const char *dir = bos_env ("TMPDIR", "/tmp");
    const char suffix[] = "/tac.XXXXXX";
    char *name = malloc (strlen (dir) + sizeof suffix);
    if (!name) return -1;
    strcpy (name, dir);
    strcat (name, suffix);
    int tmp = mkstemp (name);
    if (tmp >= 0 && unlink (name) < 0) {
        int e = errno;
        close (tmp);
        errno = e;
        tmp = -1;
    }
    free (name);
    if (tmp < 0) return -1;
    if (tmp <= STDERR_FILENO) {
        int copy = fcntl (tmp, F_DUPFD, STDERR_FILENO + 1);
        int e = errno;
        close (tmp);
        if (copy < 0) { errno = e; return -1; }
        tmp = copy;
    }
    char buf[TAC_BLOCK];
    for (;;) {
        if (length && bos_write_all (tmp, prefix, length) < 0) break;
        ssize_t n;
        do n = bos_read (fd, buf, sizeof buf);
        while (n < 0 && errno == EINTR && !bos_program_is_dead ());
        if (!n) return tmp;
        if (n < 0) break;
        prefix = buf;
        length = (size_t) n;
    }
    int e = errno;
    close (tmp);
    errno = e;
    return -1;
}

static int
tac_read_at (int fd, char *dest, size_t count, off_t at)
{
    while (count) {
        if (bos_program_is_dead ()) { errno = EINTR; return -1; }
        ssize_t n = pread (fd, dest, count, at);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            if (!n) errno = EIO;
            return -1;
        }
        dest += n;
        at += n;
        count -= n;
    }
    return 0;
}

/* The caller may also prime the cache directly from a small stream. */
static int
tac_cache (tac_input *in, off_t pos)
{
    if (pos >= in->base && pos < in->base + (off_t) in->used) return 0;
    off_t base = pos - (pos - in->start) % TAC_BLOCK;
    size_t n = in->end - base < TAC_BLOCK ? (size_t) (in->end - base) : TAC_BLOCK;
    if (tac_read_at (in->fd, in->data, n, base) < 0) return -1;
    in->base = base;
    in->used = n;
    return 0;
}

/* Printing the uncached tail must not evict the block being searched. */
static int
tac_output_range (tac_input *in, off_t lo, off_t hi, bl_output *out)
{
    char buf[TAC_BLOCK];
    while (lo < hi && !out->error) {
        const char *p;
        size_t n = hi - lo < TAC_BLOCK ? (size_t) (hi - lo) : TAC_BLOCK;
        off_t limit = in->base + (off_t) in->used;
        if (lo >= in->base && lo < limit) {
            if ((off_t) n > limit - lo) n = limit - lo;
            p = in->data + (lo - in->base);
        } else {
            if (tac_read_at (in->fd, buf, n, lo) < 0) return -1;
            p = buf;
        }
        bl_output_write (out, p, n);
        lo += n;
    }
    return out->error ? -1 : 0;
}

static int
tac_literal_buffer (tac_input *in, size_t len)
{
    /* One extra byte for the dispatcher's stream lookahead. Reserve the
       aligned tail for the failure links of a multibyte separator. */
    const size_t bytes = TAC_BLOCK + sizeof (size_t);
    if (len > (SIZE_MAX - bytes) / sizeof (size_t)) {
        errno = EOVERFLOW;
        return -1;
    }
    in->data = malloc (bytes + len * sizeof (size_t));
    return in->data ? 0 : -1;
}

/* KMP on the reversed separator. A partial match survives cache changes,
   while a completed one consumes its entire span in this window. */
static int
tac_scan_window (tac_input *in, const char *sep, size_t len, int before,
                 off_t low, off_t high, off_t *past, bl_output *out)
{
    if (!in->border && len > 1) {
        in->border = (size_t *) (in->data + TAC_BLOCK + sizeof (size_t));
        in->border[0] = 0;
        for (size_t i = 1, j = 0; i < len; i++) {
            char c = sep[len - 1 - i];
            while (j && c != sep[len - 1 - j]) j = in->border[j - 1];
            j += c == sep[len - 1 - j];
            in->border[i] = j;
        }
    }
    /* A new window may finish a separator in the pending record, but its
       first byte must belong to the newly exposed interval [low,high). */
    off_t extra = *past - high;
    off_t pos = high + (extra < (off_t) len ? extra : (off_t) len - 1);
    size_t matched = 0;
    while (pos > low) {
        if (tac_cache (in, pos - 1) < 0) return -1;
        off_t stop = low > in->base ? low : in->base;
        while (pos > stop) {
            if (len == 1) {
                char *match = memrchr (in->data + (stop - in->base), *sep, pos - stop);
                if (!match) { pos = stop; break; }
                pos = in->base + (match - in->data);
                off_t cut = pos + !before;
                if (tac_output_range (in, cut, *past, out) < 0) return -1;
                *past = cut;
                continue;
            }
            char c = in->data[--pos - in->base];
            while (matched && c != sep[len - 1 - matched])
                matched = in->border[matched - 1];
            if (c != sep[len - 1 - matched]) continue;
            if (++matched == len) {
                off_t cut = before ? pos : pos + (off_t) len;
                if (tac_output_range (in, cut, *past, out) < 0) return -1;
                *past = cut;
                matched = 0;
            }
        }
    }
    return 0;
}
#endif
