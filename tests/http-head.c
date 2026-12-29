/* SPDX-License-Identifier: MIT */
/* The scanner keeps an offset across reads. Exercise every split, including
   splits inside CRLF and the boundary between two response heads. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "../loadables/common/http-framing.h"

static void
splits (const char *text, enum bos_http_lines mode, size_t end)
{
    size_t n = strlen (text);
    for (size_t i = 0; i <= n; i++) {
        size_t first = bos_http_head_length (text, 0, i, mode);
        assert (first == (i < end ? 0 : end));
        if (!first)
            assert (bos_http_head_length (text, i, n, mode) == end);
    }
    for (size_t i = 0; i < n && (!end || i < end); i++)
        assert (bos_http_head_length (text, i, i + 1, mode) == (i + 1 == end ? end : 0));
}

int
main (void)
{
    static const char first[] = "HTTP/1.1 100 Continue\r\n\r\n";
    static const char final[] = "HTTP/1.1 200 OK\r\nX: y\r\n\r\n";
    static const char body[] = "a\n\nb\r\n\r\n";
    char both[sizeof first + sizeof final + sizeof body];
    snprintf (both, sizeof both, "%s%s%s", first, final, body);
    splits (both, BOS_HTTP_ALLOW_LF, sizeof first - 1);
    splits (both + sizeof first - 1, BOS_HTTP_ALLOW_LF, sizeof final - 1);
    splits (both + sizeof first - 1, BOS_HTTP_CRLF, sizeof final - 1);
    splits ("x\n\ny", BOS_HTTP_ALLOW_LF, 3);
    splits ("x\n\r\ny", BOS_HTTP_ALLOW_LF, 4);
    splits ("\r\n\n", BOS_HTTP_ALLOW_LF, 3);
    splits ("\n\n", BOS_HTTP_CRLF, 0);
    splits ("x\n\r\ny", BOS_HTTP_CRLF, 0);
    splits ("x\r\n\n", BOS_HTTP_CRLF, 0);
    splits ("x\r\n\r", BOS_HTTP_CRLF, 0);
    puts ("HTTP header splits passed");
    return 0;
}
