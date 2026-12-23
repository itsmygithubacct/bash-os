/* SPDX-License-Identifier: MIT */
/* SHA-1 of text that begins at any address: the same digest from each, and
   the known one. Built with the sanitizers, it also shows a read of words
   from an odd address, which other tests meet only now and then. */
#include <stdio.h>
#include <string.h>
#include "sha1.h"

static void
digest (const char *text, size_t len, unsigned char out[20])
{
    SHA1_CTX ctx;
    SHA1DCInit (&ctx);
    SHA1DCUpdate (&ctx, text, len);
    SHA1DCFinal (out, &ctx);
}

int
main (void)
{
    /* 448 bits of text, from FIPS 180, then the same four times over */
    static const char text[] = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    static const unsigned char known[20] = {
        0x84, 0x98, 0x3e, 0x44, 0x1c, 0x3b, 0xd2, 0x6e, 0xba, 0xae,
        0x4a, 0xa1, 0xf9, 0x51, 0x29, 0xe5, 0xe5, 0x46, 0x70, 0xf1 };
    static _Alignas (16) char room[8 + 4 * sizeof text];
    unsigned char first[20], got[20];
    size_t len = sizeof text - 1;
    int checks = 0;
    for (int at = 0; at < 8; at++) {
        for (int i = 0; i < 4; i++) memcpy (room + at + i * len, text, len);
        digest (room + at, len, got);
        if (memcmp (got, known, sizeof got)) return 1;
        digest (room + at, 4 * len, got);
        if (!at) memcpy (first, got, sizeof first);
        if (memcmp (got, first, sizeof got)) return 1;
        checks += 2;
    }
    printf ("sha1-any-address: %d checks passed\n", checks);
    return 0;
}
