/* SPDX-License-Identifier: MIT */
/* Shared binary-safe base64 encoder. */
#define B64_BUFSZ 4096
#include "utility-signal.h"
#include "base64.h"


/* write() the full buffer, retrying short writes / EINTR. Standard output
   goes through stdio, whose buffer the shell sets as the program would. */
static int
b64_write_all (int fd, const char *buf, size_t n)
{
    size_t off = 0;
    if (fd == STDOUT_FILENO && fwrite (buf, 1, n, stdout) != n) {
        builtin_error ("write error: %s", strerror (errno));
        return -1;
    }
    while (fd != STDOUT_FILENO && off < n) {
        ssize_t w = write (fd, buf + off, n - off);
        if (w <= 0) {
            if (w == 0) errno = EIO;
            if (errno == EINTR && !bos_program_is_dead ()) continue;
            builtin_error ("write error: %s", strerror (errno));
            return -1;
        }
        off += (size_t) w;
    }
    return 0;
}

/* Emit N base64 chars, inserting '\n' every WRAP chars (GNU `base64 -w`).
   *col tracks the column across chunks. WRAP == 0 disables wrapping. */
static int
b64_emit (int out_fd, const char *buf, size_t n, size_t wrap, size_t *col)
{
    if (wrap == 0)
        return b64_write_all (out_fd, buf, n);
    size_t i = 0;
    while (i < n) {
        if (*col == wrap) {
            if (b64_write_all (out_fd, "\n", 1) < 0) return -1;
            *col = 0;
        }
        size_t span = wrap - *col;
        if (span > n - i) span = n - i;
        if (b64_write_all (out_fd, buf + i, span) < 0) return -1;
        *col += span;
        i += span;
    }
    return 0;
}

/* Encode in_fd → out_fd. Returns 0 on success, 1 on I/O error.
   WRAP > 0 line-wraps every WRAP chars (GNU -w); 0 = single line (the
   bash-os shell-variable-round-trip default). */
static int
b64_encode (int in_fd, int out_fd, int url_safe, size_t wrap, const char *read_error)
{
    const char *alpha = url_safe ? bos_base64url_letters : bos_base64_letters;
    unsigned char inbuf[B64_BUFSZ * 3 + 2];  /* + carry from prior read */
    char outbuf[B64_BUFSZ * 4 + 1];
    ssize_t n;
    size_t col = 0;
    size_t carry = 0;
    for (;;) {
        n = read (in_fd, inbuf + carry, sizeof inbuf - carry);
        if (n < 0 && errno == EINTR && !bos_program_is_dead ()) continue;
        if (n <= 0) break;
        size_t total = carry + (size_t) n;
        size_t groups = (total / 3) * 3;
        size_t o = bos_base64_encode (inbuf, groups, outbuf, alpha, 1);
        if (b64_emit (out_fd, outbuf, (size_t) o, wrap, &col) < 0)
            return 1;
        carry = total - groups;
        if (carry)
            memmove (inbuf, inbuf + groups, carry);
    }
    if (n < 0) {
        builtin_error ("%s: %s", read_error, strerror (errno));
        return 1;
    }
    if (carry) {
        size_t o = bos_base64_encode (inbuf, carry, outbuf, alpha, 1);
        if (b64_emit (out_fd, outbuf, o, wrap, &col) < 0)
            return 1;
    }
    /* GNU base64 emits a final newline only for wrapped output. `-w0` is
       exact byte output with no terminator. */
    if (wrap > 0 && col > 0 && b64_write_all (out_fd, "\n", 1) < 0) return 1;
    return 0;
}
