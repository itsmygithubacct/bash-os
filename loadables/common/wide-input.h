/* SPDX-License-Identifier: MIT */
/* wide-input.h — read a stream as characters of the current locale.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#ifndef BOS_WIDE_INPUT_H
#define BOS_WIDE_INPUT_H

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <wchar.h>

/* The next character of F, or WEOF: *ERROR is then 0 at the end of the input
   (a character cut off there is dropped), EILSEQ after a byte that is no
   part of a character, or what made reading fail. In the C locale every byte
   above 127 is invalid (musl gives those characters of its own). */
static inline wint_t
bos_read_wide (FILE *f, int *error)
{
    mbstate_t state;
    wchar_t wc;
    int c;

    *error = 0;
    memset (&state, 0, sizeof state);
    for (;;) {
        if ((c = getc (f)) == EOF) {
            if (ferror (f))
                *error = errno ? errno : EIO;
            return WEOF;
        }
        if (c < 0x80 && mbsinit (&state))
            return (wint_t) c;
        char byte = (char) c;
        size_t n = MB_CUR_MAX == 1 ? (size_t) -1 : mbrtowc (&wc, &byte, 1, &state);
        if (n == (size_t) -1) {
            *error = EILSEQ;
            return WEOF;
        }
        if (n != (size_t) -2)
            return (wint_t) wc;
    }
}

/* Write WC in the locale's encoding. */
static inline void
bos_write_wide (wchar_t wc, FILE *f)
{
    char text[MB_LEN_MAX];
    mbstate_t state;
    size_t n;

    memset (&state, 0, sizeof state);
    n = wcrtomb (text, wc, &state);
    if (n != (size_t) -1)
        fwrite (text, 1, n, f);
}

/* A stream of this command's own on standard input, so that what it has
   buffered does not outlive the command. NULL when it is not open. */
static inline FILE *
bos_own_stdin (void)
{
    int fd = dup (STDIN_FILENO);
    FILE *f = fd < 0 ? NULL : fdopen (fd, "r");

    if (!f && fd >= 0)
        close (fd);
    return f;
}

#endif
