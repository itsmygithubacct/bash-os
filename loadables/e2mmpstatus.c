/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"
#include "ext-cli.h"
#include "ext-show.h"
#include "ext-open.h"
#include "ext-options.h"
static void
usage (void)
{
    fputs ("Usage: e2mmpstatus [-bfghimxV] [-o superblock=<num>] [-o blocksize=<num>] device\n",stderr);
    _exit (1);
}
static void
run (int argc, char **argv)
{
    bos_getopt g;
    int c, info = 0, how = XF_SUPER_ONLY;
    uint64_t sb = 0;
    uint32_t bs = 0;
    struct xf x;
    ext_options (&g,argc,argv,"bfghimxVo:");
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c)
        {
        case 'i': info = 1; break;
        case 'f': how |= XF_FORCE; break;
        case 'o': ext_extended (g.optarg,&sb,&bs); break;
        case 'V': fputs ("\tUsing EXT2FS Library version 1.47.2\n",stderr); return;
        case '?': usage ();
        }
    if (g.noperands != 1) usage ();
    const char *name = g.operands[0];
    if (sb && !bs)
        for (bs = 1024; bs < 65536; bs *= 2)
            if (!xf_open (&x,name,how|XF_NO_CSUM,sb,bs,NULL))
            { xf_close (&x); break; }
    int checksum = 0;
    const char *why = xf_open (&x,name,how,sb,bs,&checksum);
    const char *warning = NULL;
    if (why && checksum)
    {
        warning = why;
        why = xf_open (&x,name,how|XF_NO_CSUM,sb,bs,NULL);
    }
    if (why)
    {
        fprintf (stderr,"e2mmpstatus: %s while trying to open %s\n",why,name);
        puts ("Couldn't find valid filesystem superblock.");
        if (!strncmp (why,"Bad magic",9)) xo_contains (name);
        ext_done (xo_status (why));
    }
    int status = 0;
    if (info && (x.incompat & FI_MMP))
    {
        xs_mmp (&x,"e2mmpstatus",name);
        printf ("    mmp_block_number: %llu\n",(unsigned long long)xf_g64 (x.sb+SB_MMP_BLOCK));
    }
    else status = xs_mmp_state (&x,"e2mmpstatus",name);
    if (warning)
    {
        fprintf (stderr,"e2mmpstatus: %s while trying to open %s\n",warning,name);
        puts ("*** Run e2fsck now!\n");
    }
    ext_done (status);
}

int e2mmpstatus_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, run);
}
char *e2mmpstatus_doc[] = { "Check multiple mount protection or display its record with -i.", NULL };
struct builtin e2mmpstatus_struct = {
    "e2mmpstatus", e2mmpstatus_builtin, BUILTIN_ENABLED, e2mmpstatus_doc,
    "e2mmpstatus [-i] device", 0
};
