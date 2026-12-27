/* SPDX-License-Identifier: MIT */
#ifndef BASHOS_BLKID_TAGS_H
#define BASHOS_BLKID_TAGS_H

#include <blkid/blkid.h>

/* Only for textual tags. Magic strings and raw labels can contain NULs. */
static inline const char *
bos_blkid_text (blkid_probe pr, const char *key)
{
    const char *value;
    return blkid_probe_lookup_value (pr, key, &value, NULL) ? "" : value;
}
#endif
