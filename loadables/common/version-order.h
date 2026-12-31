/* SPDX-License-Identifier: MIT */
/* The order that the manual page strverscmp(3) describes. Written from that page. */
#ifndef BASHOS_VERSION_ORDER_H
#define BASHOS_VERSION_ORDER_H
#include <stddef.h>

static inline int version_digit(char c) { return c >= '0' && c <= '9'; }

/* Zeros in front of a number that has something after them. */
static inline size_t version_zeros(const char *digits, size_t length)
{
    size_t n = 0;
    while (n + 1 < length && digits[n] == '0')
        n++;
    return n;
}

/* Less than, equal to or greater than 0, as strcmp has it. */
static inline int version_order(const char *a, const char *b)
{
    size_t start = 0, end_a, end_b, zeros_a, zeros_b, at;
    while (a[start] && a[start] == b[start])
        start++;
    int bytes = (int)(unsigned char)a[start] - (int)(unsigned char)b[start];
    if (!bytes)
        return 0;
    at = start;
    while (start && version_digit(a[start - 1]))
        start--;
    for (end_a = at; version_digit(a[end_a]); end_a++)
        ;
    for (end_b = at; version_digit(b[end_b]); end_b++)
        ;
    if (end_a == start || end_b == start)
        return bytes;
    /* More zeros in front come first. Then it is as with decimals: the first digit that differs decides. */
    zeros_a = version_zeros(a + start, end_a - start);
    zeros_b = version_zeros(b + start, end_b - start);
    if (zeros_a != zeros_b)
        return zeros_a > zeros_b ? -1 : 1;
    if (!zeros_a && end_a != end_b)
        return end_a > end_b ? 1 : -1;
    return bytes;
}
#endif
