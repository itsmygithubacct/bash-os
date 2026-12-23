/* SPDX-License-Identifier: MIT */
/* A copy between two machines writes over the target in its place and never
   empties it first: the two can be one file, under other names, and no
   attribute that a server gives can rule that out. This decides, when the
   data has come, what becomes of old bytes behind the new ones. */
#ifndef BASHOS_COPY_END_H
#define BASHOS_COPY_END_H

#include <stdint.h>

/* One side as it is now. */
struct ce_side { int has_size, has_time; uint64_t size; int64_t time; };

enum ce_end {
  CE_KEEP,                      /* all is right as it is */
  CE_CUT,                       /* the target ends where the new data ends */
  CE_MORE,                      /* the source has grown: go on copying */
  CE_MIXED                      /* the new data can have old bytes behind it */
};

enum { CE_ROUNDS = 3, CE_CLOCK = 120 };

/* AT bytes are written. WHOLE when that was all of the source; ROUND counts
   the CE_MORE before this, and the last of them brought new bytes if MOVED.
   The target has to be looked at first and the source after it: if they are
   one file, then the source is not the smaller or the older one. */
static enum ce_end
ce_decide (int whole, uint64_t at, int round, int moved, const struct ce_side *target, const struct ce_side *source)
{
  if (target->has_size && target->size <= at)
    return CE_KEEP;
  if (whole)
    {
      /* The target is longer, or can be. Is it the source, then that has more
         to read by now, also when no size of it is known. A size with no data
         behind it, as in /sys, brings nothing new. */
      if ((!source->has_size || source->size > at) && (!round || moved))
        return round < CE_ROUNDS ? CE_MORE : CE_KEEP;
      return CE_CUT;
    }
  /* Broken off. A target that was just written to is newer than another file;
     if that is not to be seen for certain, nothing is taken away. */
  if (!at)
    return CE_KEEP;
  return target->has_time && source->has_time && source->time + CE_CLOCK < target->time ? CE_CUT : CE_MIXED;
}

#define CE_MIXED_TEXT "%s is incomplete: old data can follow the new"

#endif
