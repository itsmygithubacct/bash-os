/* SPDX-License-Identifier: MIT */
/* Per-invocation output buffering without changing Bash's stdout buffering. */
#ifndef BASH_OS_BL_OUTPUT_H
#define BASH_OS_BL_OUTPUT_H
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include "stdbuf-mode.h"
#include "utility-signal.h"

/* TERMINAL: stdout is one. LINE: a newline sends what is buffered (a
   terminal, or stdbuf -oL); UNBUFFERED: every write goes out (stdbuf -o0).
   stdbuf's modes apply to standard output only. */
typedef struct {
    int fd, error, terminal, line, unbuffered;
    size_t used;
    unsigned char data[65536];
} bl_output;

static void
bl_output_init (bl_output *out, FILE *stream)
{
    out->fd = fileno (stream);
    out->terminal = isatty (out->fd);
    out->line = out->terminal;
    out->unbuffered = 0;
    if (out->fd == STDOUT_FILENO) {
        int mode = bos_stdbuf_output ();
        out->line = bos_stdbuf_line_output (out->fd);
        out->unbuffered = mode == BOS_STDBUF_NONE;
    }
    out->used = 0;
    out->error = fflush (stream) == EOF ? (errno ? errno : EIO) : 0;
}

static void
bl_output_flush (bl_output *out)
{
    size_t offset = 0;
    if (bos_program_is_dead () && !out->error)
        out->error = EINTR;
    while (!out->error && offset < out->used) {
        ssize_t n = write (out->fd, out->data + offset, out->used - offset);
        if (n < 0 && errno == EINTR && !bos_program_is_dead ()) continue;
        if (n <= 0) { out->error = n < 0 ? errno : EIO; break; }
        offset += (size_t) n;
    }
    out->used = 0;
}

static void
bl_output_write (bl_output *out, const void *bytes, size_t length)
{
    const unsigned char *data = bytes;
    while (length && !out->error) {
        size_t n = sizeof out->data - out->used;
        if (n > length) n = length;
        memcpy (out->data + out->used, data, n);
        out->used += n;
        int newline = out->line && memchr (data, '\n', n) != NULL;
        data += n; length -= n;
        if (out->used == sizeof out->data || newline) bl_output_flush (out);
    }
    if (out->unbuffered && out->used) bl_output_flush (out);
}

static inline void
bl_output_byte (bl_output *out, unsigned char byte)
{
    bl_output_write (out, &byte, 1);
}
#endif
