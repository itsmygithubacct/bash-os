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
enum { CE_AT_LEAST = 2 };       /* for has_size: there can be more behind it */

/* A copy from one decision to the next; all 0 at its start. */
struct ce_run { int rounds; uint64_t at, until; };

enum ce_end {
  CE_KEEP,                      /* all is right as it is */
  CE_CUT,                       /* the target ends where the new data ends */
  CE_MORE,                      /* the source has grown: go on copying */
  CE_MIXED                      /* the new data can have old bytes behind it: said, and an error */
};

enum { CE_ROUNDS = 100, CE_CLOCK = 120 };

/* AT bytes are written. WHOLE when that was all of the source. The target has
   to be looked at first and the source after it: if they are one file, then
   the source is not the smaller or the older one.
   A copy with status 0 never leaves old bytes behind the new ones.
   A size below AT is not true, or not any more, and counts as none. */
static enum ce_end
ce_decide (int whole, uint64_t at, struct ce_run *run, const struct ce_side *target, const struct ce_side *source)
{
  int moved = !run->rounds++ || at > run->at;
  run->at = at;
  int told = target->has_size && target->size >= at, exact = told && target->has_size == 1;
  if (told && target->size == at)
    return CE_KEEP;
  if (whole)
    {
      /* All that the target had at the first look is written over. What it has
         more by now came later: it is the source, and grows. */
      if (run->until && at >= run->until)
        return CE_KEEP;
      /* Two files, as the source is the smaller one. */
      if (source->has_size && source->size >= at && (source->size == at || (exact && source->size < target->size)))
        return CE_CUT;
      /* A source that is the target has more to read. A size with no data
         behind it, as in /sys, brings nothing new. */
      if (!moved)
        return CE_CUT;
      /* Two files or one: the source goes at least as far as the target did,
         so reading on up to there settles it. */
      if (exact && !run->until)
        run->until = target->size;
      return run->until || run->rounds < CE_ROUNDS ? CE_MORE : CE_MIXED;
    }
  /* Broken off. A target that was just written to is newer than another file;
     if that is not to be seen for certain, nothing is taken away. */
  if (!at)
    return CE_KEEP;
  return target->has_time && source->has_time && source->time + CE_CLOCK < target->time ? CE_CUT : CE_MIXED;
}

#define CE_MIXED_TEXT "%s is incomplete: old data can follow the new"

#endif
