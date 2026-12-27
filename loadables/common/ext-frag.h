/* SPDX-License-Identifier: MIT */
#ifndef BOS_EXT_FRAG_H
#define BOS_EXT_FRAG_H
#include "ext-make.h"
#include <inttypes.h>

static int
ext_frag (struct xf *x, const char *path, uint64_t kb)
{
    uint64_t chunk = kb / (x->bs/1024), freeblocks = xw_free_blocks (x);
    if (kb && !chunk)
    {
        fputs ("e2freefrag: chunksize must be greater than or equal to filesystem blocksize.\n",stderr);
        return 1;
    }
    uint64_t bins[64] = {0}, totals[64] = {0}, min = UINT64_MAX, max = 0;
    uint64_t run = 0, full = 0, count = 0, sum = 0;
    unsigned char *map = xf_alloc (x->bs);
    for (uint64_t b = x->first; b <= x->blocks; b++)
    {
        unsigned bit = (b-x->first)%x->group_blocks;
        if (b < x->blocks && !bit && xf_group_map (x,(b-x->first)/x->group_blocks,0,map))
        { free (map); return 1; }
        if (b < x->blocks && !xf_bit (map,bit/x->ratio))
        {
            run++;
            if (chunk && run >= chunk && (b+1)%chunk == 0) full++;
        }
        else if (run)
        {
            unsigned k = 63 - __builtin_clzll (run);
            bins[k]++;
            totals[k] += run;
            if (run < min) min = run;
            if (run > max) max = run;
            sum += run;
            count++;
            run = 0;
        }
    }
    free (map);
    printf ("Device: %s\nBlocksize: %u bytes\nTotal blocks: %" PRIu64 "\nFree blocks: %" PRIu64 " (%.1f%%)\n\n",
            path,x->bs,x->blocks,freeblocks,100.0*freeblocks/x->blocks);
    if (chunk)
    {
        uint64_t total = x->blocks/chunk+1;
        printf ("Chunksize: %" PRIu64 " bytes (%" PRIu64 " blocks)\nTotal chunks: %" PRIu64 "\nFree chunks: %" PRIu64 " (%.1f%%)\n\n",
                kb*1024,chunk,total,full,100.0*full/total);
    }
    uint64_t scale = x->bs/1024;
    if (count)
        printf ("Min. free extent: %" PRIu64 " KB \nMax. free extent: %" PRIu64 " KB\nAvg. free extent: %" PRIu64 " KB\nNum. free extent: %" PRIu64 "\n\n",
                min*scale,max*scale,sum/count*scale,count);
    puts ("HISTOGRAM OF FREE EXTENT SIZES:\nExtent Size Range :  Free extents   Free Blocks  Percent");
    for (unsigned i = 0; i < 64; i++)
        if (bins[i])
        {
            uint64_t size = scale << i;
            const char *units = "KMGTPE";
            while (size >= 1024 && units[1]) { size /= 1024; units++; }
            printf ("%5" PRIu64 "%c...%5" PRIu64 "%c-  : %13" PRIu64 " %13" PRIu64 "  %6.2f%%\n",
                    size,*units,size == 512 ? 1 : size*2,size == 512 ? units[1] : *units,
                    bins[i],totals[i],freeblocks ? 100.0*totals[i]/freeblocks : 0);
        }
    return 0;
}
#endif
