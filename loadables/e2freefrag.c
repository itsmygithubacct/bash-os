/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"
#include "ext-cli.h"
#include "ext-frag.h"
static void
usage (void)
{
    fputs ("usage: e2freefrag [-c chunksize in kb] [-h] device_name\n",stderr);
    _exit (1);
}
static void
run (int argc, char **argv)
{
    bos_getopt g;
    int c;
    uint64_t kb = 0;
    struct xf x;
    ext_options (&g,argc,argv,"hc:");
    while ((c = bos_getopt_next (&g)) != -1)
    {
        if (c != 'c') usage ();
        char *end;
        kb = strtoull (g.optarg,&end,0);
        if (!kb || *end || kb > UINT32_MAX)
        {
            fprintf (stderr,"e2freefrag: bad chunk size '%s'\n",g.optarg);
            usage ();
        }
        if (kb & (kb-1))
        {
            fputs ("e2freefrag: chunk size must be a power of 2.\n",stderr);
            usage ();
        }
    }
    if (!g.noperands) { fputs ("e2freefrag: missing device name.\n",stderr); usage (); }
    const char *name = g.operands[0], *why = ext_open_error (xf_open (&x,name,0,0,0,NULL));
    if (why) { fprintf (stderr,"%s: %s while opening filesystem\n",name,why); _exit (1); }
    ext_done (ext_frag (&x,name,kb));
}

int e2freefrag_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, run);
}
char *e2freefrag_doc[] = { "Show the distribution of contiguous free space in an ext filesystem.", NULL };
struct builtin e2freefrag_struct = {
    "e2freefrag", e2freefrag_builtin, BUILTIN_ENABLED, e2freefrag_doc,
    "e2freefrag [-c chunk_kb] device", 0
};
