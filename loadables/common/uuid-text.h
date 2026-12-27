/* SPDX-License-Identifier: MIT */
/* The 36 characters of a UUID. */
#ifndef BASHOS_UUID_TEXT_H
#define BASHOS_UUID_TEXT_H

#include "runtime.h"
#include <stdio.h>

enum { BOS_UUID_TEXT = 37 };

BOS_SHARED void bos_uuid_text (char *out, const unsigned char *u);
BOS_SHARED void bos_guid_text (char *out, const unsigned char *u);

#ifdef BOS_BODIES
/* The 16 bytes at U in their order. */
BOS_SHARED void
bos_uuid_text (char *out, const unsigned char *u)
{
    snprintf (out, BOS_UUID_TEXT, "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
              u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7], u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
}

/* The same as a GPT holds it: the first three fields are little-endian. */
BOS_SHARED void
bos_guid_text (char *out, const unsigned char *u)
{
    const unsigned char swapped[16] = { u[3], u[2], u[1], u[0], u[5], u[4], u[7], u[6],
                                        u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15] };
    bos_uuid_text (out, swapped);
}
#endif

#endif
