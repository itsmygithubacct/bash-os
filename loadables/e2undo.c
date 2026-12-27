/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"
#include "ext-cli.h"
#include "ext-undo.h"
#include "ext-mounted.h"
#include <inttypes.h>

struct record { uint64_t from, to; unsigned bytes, crc; };

static int
by_block (const void *a, const void *b)
{
    const struct record *x = a, *y = b;
    return x->to < y->to ? -1 : x->to > y->to;
}

static void
die (const char *msg)
{
    fprintf (stderr,"%s\n",msg);
    _exit (1);
}

static void
run (int argc, char **argv)
{
    static const char usage[] = "Usage: e2undo [-f] [-h] [-n] [-o offset] [-v] [-z undo_file] <transaction file> <filesystem>";
    static const char short_read[] = "e2undo: Attempt to read block from filesystem resulted in short read while reading undo file";
    bos_getopt g;
    int c, force = 0, dry = 0, verbose = 0, header = 0;
    uint64_t base = 0;
    const char *z = NULL;
    ext_options (&g,argc,argv,"fhno:vz:");
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c)
        {
        case 'f': force = 1; break;
        case 'h': header = 1; break;
        case 'n': dry = 1; break;
        case 'v': verbose = 1; break;
        case 'z': z = g.optarg; break;
        case 'o': {
            char *end;
            base = strtoull (g.optarg,&end,0);
            if (*end || base > INT64_MAX-2048)
            { fprintf (stderr,"e2undo: illegal offset - %s\n",g.optarg); _exit (1); }
            break;
        }
        default: die (usage);
        }
    if (g.noperands != 2) die (usage);
    char *path = g.operands[0], *dest = g.operands[1];
    int in = open (path,O_RDONLY|O_CLOEXEC);
    if (in < 0) { fprintf (stderr,"e2undo: %s while opening undo file `%s'\n\n",strerror (errno),path); _exit (1); }
    unsigned char h[512], sb[1024], actual[1024];
    if (xf_pread_now (in,h,512,0)) die (short_read);
    if (memcmp (h,"E2UNDO02",8)) { fprintf (stderr,"%s: Not an undo file.\n",path); _exit (1); }
    uint64_t count = xf_g64 (h+8), super = xf_g64 (h+16), key = xf_g64 (h+24);
    unsigned bs = xf_g32 (h+32), fbs = xf_g32 (h+36);
    if (header)
    {
        printf ("nr keys:\t%" PRIu64 "\nsuper block:\t%" PRIu64 "\nkey block:\t%" PRIu64 "\nblock size:\t%u\nfs block size:\t%u\n",
                count,super,key,bs,fbs);
        printf ("super crc:\t0x%x\nstate:\t\t0x%x\ncompat:\t\t0x%x\nincompat:\t0x%x\nrocompat:\t0x%x\nheader crc:\t0x%x\n",
                xf_g32 (h+40),xf_g32 (h+44),xf_g32 (h+48),xf_g32 (h+52),xf_g32 (h+56),xf_g32 (h+508));
        ext_done (1);
    }
    struct stat st, target;
    if (fstat (in,&st) || bs < 512 || bs > 1048576 || bs%16 || fbs < 512 || fbs > 65536 ||
        count > (uint64_t)st.st_size/bs || count > 16000000 || super > (uint64_t)st.st_size/bs ||
        xf_g32 (h+52) || (!force && xf_crc (~0u,h,508) != xf_g32 (h+508)))
        die ("e2undo: Invalid undo file header");
    int fd = open (dest,(dry ? O_RDONLY : O_RDWR)|O_CLOEXEC);
    if (fd < 0) { fprintf (stderr,"e2undo: %s while opening `%s'\n",strerror (errno),dest); _exit (1); }
    if (fstat (fd,&target) || (target.st_dev == st.st_dev && target.st_ino == st.st_ino) ||
        (!dry && xm_use (dest,NULL,0) & (XM_MOUNTED|XM_BUSY|XM_SWAP))) die ("e2undo: Device or resource busy");
    if (xf_pread_now (in,sb,1024,super*bs)) die (short_read);
    sb[56] ^= 255;
    sb[57] ^= 255;
    if (!force && (xf_pread_now (fd,actual,1024,base+1024) || memcmp (sb,actual,1024) ||
                   xf_crc (~0u,sb,1024) != xf_g32 (h+40)))
        die ("The file system superblock doesn't match the undo file.");
    struct record *records = xf_alloc (count*sizeof *records);
    unsigned char *buf = xf_alloc (bs);
    for (uint64_t i = 0; i < count;)
    {
        if (key >= (uint64_t)st.st_size/bs || xf_pread_now (in,buf,bs,key*bs)) die (short_read);
        unsigned check = xf_g32 (buf+4);
        xf_p32 (buf+4,0);
        if (xf_g32 (buf) != 0xcadecade || (!force && xf_crc (~0u,buf,bs) != check))
            die ("e2undo: Invalid key block");
        key++;
        for (unsigned j = 16; j < bs && i < count; j += 16,i++)
        {
            struct record *r = records+i;
            r->from = key;
            r->to = xf_g64 (buf+j);
            r->crc = xf_g32 (buf+j+8);
            r->bytes = xf_g32 (buf+j+12);
            if (!r->bytes || r->to > (INT64_MAX-base)/fbs ||
                r->bytes > INT64_MAX-base-r->to*fbs || key > (uint64_t)st.st_size/bs ||
                r->bytes > (uint64_t)st.st_size-key*bs ||
                (S_ISREG (target.st_mode) && base+r->to*fbs+r->bytes > (uint64_t)target.st_size))
                die ("e2undo: Invalid undo record");
            key += ((uint64_t)r->bytes+bs-1)/bs;
        }
    }
    qsort (records,count,sizeof *records,by_block);
    /* Stage all records. A corrupt final key must not leave half a replay. */
    if (!dry && z)
        printf ("Overwriting existing filesystem; this can be undone using the command:\n    e2undo %s %s\n\n",z,dest);
    if (!dry) xh_begin (fbs);
    for (uint64_t i = 0; i < count; i++)
    {
        struct record r = records[i];
        unsigned crc = ~0u;
        for (uint64_t off = 0; off < r.bytes; off += bs)
        {
            unsigned len = r.bytes-off < bs ? r.bytes-off : bs;
            if (xf_pread_now (in,buf,len,r.from*bs+off)) die (short_read);
            crc = xf_crc (crc,buf,len);
            if (!dry && xf_pwrite (fd,buf,len,base+r.to*fbs+off)) die ("e2undo: Error staging block");
        }
        if (!force && crc != r.crc) die ("e2undo: Block checksum mismatch");
        if (verbose) printf ("Replayed block of size %u from %" PRIu64 " to %" PRIu64 "\n",r.bytes,r.from,r.to);
    }
    if (!dry && ((z && undo_save (fd,z,base)) || xh_reserve (fd) || xh_release (fd) || fsync (fd)))
        die ("e2undo: Error writing transaction");
}

int e2undo_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, run);
}
char *e2undo_doc[] = { "Verify and replay an ext undo transaction. Use -n to check without writing.", NULL };
struct builtin e2undo_struct = {
    "e2undo", e2undo_builtin, BUILTIN_ENABLED, e2undo_doc,
    "e2undo [-fhnv] [-o offset] [-z undo_file] transaction filesystem", 0
};
