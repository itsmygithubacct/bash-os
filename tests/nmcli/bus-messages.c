/* SPDX-License-Identifier: MIT */
/* Reads messages (4 bytes of length, then the message) and answers each with the
   same message written again, or with length 0 when it is refused. */
#include "nm-bus.h"
#include <stdio.h>
#include <stdlib.h>

int
main (void)
{
    uint32_t n;
    while (fread (&n, 4, 1, stdin) == 1) {
        unsigned char *d = malloc (n ? n : 1);
        struct nb_out o = { 0 };
        struct nb_msg *m;
        if (!d || fread (d, 1, n, stdin) != n) return 1;
        if ((m = nb_decode (d, n))) { nb_encode (m, &o); m->nfds = 0; }
        n = o.n;
        fwrite (&n, 4, 1, stdout);
        if (o.n) fwrite (o.d, 1, o.n, stdout);
        nb_free (m); free (o.d); free (d);
    }
    return 0;
}
