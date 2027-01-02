/* SPDX-License-Identifier: MIT */
/* Growth, trailing room and failures that must leave both fields intact. */
#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>

static int fail;
static void *
resize (void *p, size_t size)
{
    if (!fail) return realloc (p, size);
    errno = ENOMEM;
    return NULL;
}

#define realloc resize
#include "../loadables/common/grow-array.h"
#undef realloc

int
main (void)
{
    int *v = NULL, cap = 0;
    for (int i = 0; i < 4097; i++) {
        if (i == cap)
            assert (bos_grow_list (&v, &cap, sizeof *v) == 0);
        assert (cap > i);
        v[i] = i;
    }
    for (int i = 0; i < 4097; i++) assert (v[i] == i);

    int *saved = v;
    int old = cap;
    fail = 1;
    assert (bos_grow_list (&v, &cap, sizeof *v) == -1);
    assert (errno == ENOMEM && v == saved && cap == old);
    fail = 0;
    cap = INT_MAX / 2 + 1;
    errno = 0;
    assert (bos_grow_list (&v, &cap, sizeof *v) == -1);
    assert (errno == ENOMEM && v == saved && cap == INT_MAX / 2 + 1);
    free (v);

    unsigned char *p = NULL;
    size_t n = 0;
    for (int i = 0; i < 8; i++) {
        size_t prev = n;
        assert (bos_grow_array (&p, &n, 3, 2) == 0 && n > prev);
        if (prev) assert (p[3 * prev + 1] == i);
        p[3 * n + 1] = (unsigned char) (i + 1);
    }
    unsigned char *before = p;
    size_t sizes[][3] = {
        { SIZE_MAX / 2 + 1, 1, 0 }, { 2, SIZE_MAX / 2 + 1, 0 },
        { 8, 1, SIZE_MAX }, { 8, 1, PTRDIFF_MAX }, { 8, 0, 0 }
    };
    for (size_t i = 0; i < sizeof sizes / sizeof *sizes; i++) {
        n = sizes[i][0];
        errno = 0;
        assert (bos_grow_array (&p, &n, sizes[i][1], sizes[i][2]) == -1);
        assert (errno == ENOMEM && p == before && n == sizes[i][0]);
    }
    free (p);
    return 0;
}
