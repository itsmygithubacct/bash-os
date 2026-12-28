/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"
#include "ext-cli.h"
#include "ext-image.h"
#include "ext-walk.h"
#include "ext-mounted.h"
#include <inttypes.h>

static struct xf fs;
static struct xw_bits copy;
static struct dir_range { uint64_t start, end; uint32_t seed; } *directories;
static size_t nr_dirs, allocated_dirs;
static uint32_t dir_seed;
static int existing;

static int
physical_order (const void *a, const void *b)
{
    const struct dir_range *x = a, *y = b;
    return x->start < y->start ? -1 : x->start > y->start;
}
static int all, scramble, dry, compare, progress, stream, output, qcow;
static uint64_t offset, selected, same;

static void
fail (const char *message)
{
    fprintf (stderr,"%s\n",message);
    _exit (1);
}

static void
usage (void)
{
    fail ("Usage: e2image [ -r|-Q ] [ -f ] [ -b superblock ] [ -B blocksize ] device image-file\n"
          "       e2image -I device image-file\n"
          "       e2image -ra [ -cfnp ] [ -o src_offset ] [ -O dest_offset ] src_fs [ dest_fs ]");
}

static void
select_blocks (uint64_t at, uint32_t count)
{
    if (at >= fs.blocks || count > fs.blocks-at) fail ("e2image: invalid block range");
    while (count--)
    {
        if (!xw_bits_get (&copy,at)) selected++;
        xw_bits_set (&copy,at++);
    }
}

static int
select_inode (void *data, int kind, uint64_t at, uint64_t logical, uint32_t count, unsigned char *block)
{
    (void)logical;
    (void)block;
    int directory = *(int *)data;
    if (all || directory || kind == XG_MAP) select_blocks (at,count);
    if (scramble && directory == 1 && kind == XG_DATA)
    {
        if (nr_dirs == allocated_dirs)
        {
            allocated_dirs = allocated_dirs ? allocated_dirs*2 : 128;
            directories = realloc (directories,allocated_dirs*sizeof *directories);
            if (!directories) fail ("e2image: out of memory");
        }
        directories[nr_dirs++] = (struct dir_range){at,at+count,dir_seed};
    }
    return 0;
}

static void
scan (void)
{
    unsigned char *map = xf_alloc (fs.bs), *ip = xf_alloc (fs.inode_size);
    xw_bits_begin (&copy,fs.blocks);
    select_blocks (1024/fs.bs,1+fs.desc_blocks);
    for (unsigned g = 0; g < fs.groups; g++)
    {
        select_blocks (xf_gd_block (&fs,g,GD_BLOCK_MAP),1);
        select_blocks (xf_gd_block (&fs,g,GD_INODE_MAP),1);
        unsigned used = fs.group_inodes;
        if (fs.ro_compat & (FR_CSUM|FR_GDT_CSUM))
        {
            unsigned unused = xf_gd_count (&fs,g,GD_UNUSED);
            if (unused <= used) used -= unused;
        }
        select_blocks (xf_gd_block (&fs,g,GD_TABLE),((uint64_t)used*fs.inode_size+fs.bs-1)/fs.bs);
        if (xf_group_map (&fs,g,1,map)) fail ("e2image: cannot read inode bitmap");
        for (unsigned j = 0; j < used; j++)
            if (xf_bit (map,j))
            {
                unsigned n = g*fs.group_inodes+j+1;
                if (xf_inode (&fs,n,ip)) fail ("e2image: cannot read inode");
                uint64_t acl = xf_g32 (ip+104) | (uint64_t)xf_g16 (ip+118)<<32;
                if (acl) select_blocks (acl,1);
                int dir = S_ISDIR (xf_g16 (ip)) ? 1 : n == 7 || n == xf_g32 (fs.sb+SB_ORPHAN_FILE) ||
                    n == xf_g32 (fs.sb+SB_JOURNAL_INODE) ||
                    S_ISLNK (xf_g16 (ip)) ? 2 : 0;
                if (scramble && dir == 1)
                {
                    unsigned char ino[4];
                    if (xf_g32 (ip+32) & (0x1000|0x10000000)) fail ("e2image: cannot scramble indexed or inline directories");
                    xf_p32 (ino,n);
                    dir_seed = xf_crc (xf_crc (fs.seed,ino,4),ip+100,4);
                }
                if (xg_walk (&fs,ip,select_inode,&dir)) fail ("e2image: invalid inode block map");
            }
    }
    if (fs.incompat & FI_MMP) select_blocks (xf_g64 (fs.sb+SB_MMP_BLOCK),1);
    free (ip);
    free (map);
}

static void
write_at (const void *buf, size_t bytes, uint64_t pos)
{
    if (xf_pwrite_now (output,buf,bytes,pos)) fail ("e2image: error writing image");
}

/* QCOW2 v2 with 64 KiB clusters. Allocate L2 tables and data clusters
   lazily, then write one reference count for each allocated cluster. */
enum { CL = 65536 };
static unsigned char *l1, *l2, *refs;
static uint64_t next_cluster, last_l1 = UINT64_MAX, last_data = UINT64_MAX, data_pos, table_pos;
static unsigned refblocks;

static void
big (unsigned char *p, uint64_t v, int len)
{
    while (len) { p[--len] = v; v >>= 8; }
}

static void
qc_begin (uint64_t bytes)
{
    unsigned char h[72] = {0};
    uint64_t chunks = (bytes+CL-1)/CL, tables = (chunks+CL/8-1)/(CL/8);
    if (tables > CL/8) fail ("e2image: QCOW2 image too large");
    refblocks = (chunks+tables+3)/(CL/2-1)+1;
    l1 = xf_alloc (CL);
    l2 = xf_alloc (CL);
    refs = xf_alloc (CL);
    next_cluster = 3+refblocks;
    memcpy (h,"QFI\xfb",4);
    big (h+4,2,4);
    big (h+20,16,4);
    big (h+24,bytes,8);
    big (h+36,tables,4);
    big (h+40,CL,8);
    big (h+48,2*CL,8);
    big (h+56,1,4);
    write_at (h,sizeof h,0);
}

static void
qc_data (uint64_t pos, unsigned char *buf)
{
    uint64_t cluster = pos/CL, index = cluster/(CL/8);
    if (index != last_l1)
    {
        if (last_l1 != UINT64_MAX) write_at (l2,CL,table_pos);
        memset (l2,0,CL);
        last_l1 = index;
        table_pos = next_cluster++*CL;
        big (l1+8*index,table_pos | (UINT64_C(1)<<63),8);
    }
    if (cluster != last_data)
    {
        last_data = cluster;
        data_pos = next_cluster++*CL;
        big (l2+8*(cluster%(CL/8)),data_pos | (UINT64_C(1)<<63),8);
    }
    write_at (buf,fs.bs,data_pos+pos%CL);
}

static void
qc_finish (void)
{
    if (last_l1 != UINT64_MAX) write_at (l2,CL,table_pos);
    write_at (l1,CL,CL);
    memset (l1,0,CL);
    for (unsigned i = 0; i < refblocks; i++)
    {
        big (l1+8*i,(uint64_t)(3+i)*CL,8);
        for (unsigned j = 0; j < CL/2; j++) refs[2*j+1] = (uint64_t)i*(CL/2)+j < next_cluster;
        write_at (refs,CL,(uint64_t)(3+i)*CL);
    }
    write_at (l1,CL,2*CL);
    if (ftruncate (output,next_cluster*CL)) fail ("e2image: cannot set image length");
}

static void
raw_image (void)
{
    unsigned char *buf = xf_alloc (fs.bs), *old = xf_alloc (fs.bs);
    if (progress) fputs ("Scanning inodes...\n",stderr);
    scan ();
    size_t d = 0;
    time_t started = time (NULL);
    if (nr_dirs) qsort (directories,nr_dirs,sizeof *directories,physical_order);
    if (progress) fprintf (stderr,"Copying 0 / %" PRIu64 " blocks (0%%)\r",selected);
    if (qcow && !dry) qc_begin (fs.blocks*fs.bs);
    for (uint64_t b = 0; b < fs.blocks; b++)
    {
        uint64_t pos = offset+b*fs.bs;
        if (!xw_bits_get (&copy,b))
        {
            if (!stream || dry) continue;
            memset (buf,0,fs.bs);
        }
        else if (xf_read (&fs,b,buf)) fail ("e2image: error reading block");
        while (d < nr_dirs && directories[d].end <= b) d++;
        if (d < nr_dirs && directories[d].start <= b)
        {
            for (unsigned j = 0; j+8 <= xw_dir_room (&fs);)
            {
                unsigned len = xf_g16 (buf+j+4), n = buf[j+6];
                if (len < 8+n || len > fs.bs-j) fail ("e2image: malformed directory");
                if (!(n == 1 && buf[j+8] == '.') && !(n == 2 && !memcmp (buf+j+8,"..",2)))
                    for (unsigned k = 0; k < n; k++) buf[j+8+k] = 'a'+rand ()%26;
                memset (buf+j+8+n,0,len-8-n);
                j += len;
            }
            if (fs.ro_compat & FR_CSUM)
                xf_p32 (buf+fs.bs-4,xf_crc (directories[d].seed,buf,fs.bs-12));
        }
        if (compare && !xf_pread_now (output,old,fs.bs,pos) && !memcmp (buf,old,fs.bs)) { same++; continue; }
        if (dry)
        {
            if (existing || stream || !xf_is_zero (buf,fs.bs))
                printf ("Writing block %" PRIu64 "\n",b);
        }
        else if (stream)
        {
            if (fwrite (buf,1,fs.bs,stdout) != fs.bs) fail ("e2image: write failed");
        }
        else if (compare || offset || !xf_is_zero (buf,fs.bs))
        {
            if (qcow) qc_data (pos,buf);
            else write_at (buf,fs.bs,pos);
        }
    }
    if (!dry && qcow) qc_finish ();
    if (progress)
    {
        unsigned elapsed = time (NULL)-started;
        fprintf (stderr,"Copied %" PRIu64 " / %" PRIu64 " blocks (100%%) in %02u:%02u:%02u        \n",
                 selected,selected,elapsed/3600,elapsed/60%60,elapsed%60);
    }
    if (compare) fprintf (stderr,"%" PRIu64 " blocks already contained the data to be copied\n",same);
}

static uint64_t
compact (const char *path)
{
    unsigned bs = fs.bs;
    uint64_t table = (uint64_t)(2+fs.desc_blocks)*bs;
    uint64_t blocks = table+(uint64_t)fs.groups*fs.table_blocks*bs;
    uint64_t inodes = blocks+(((uint64_t)fs.groups*fs.group_clusters+8*bs-1)/(8*bs))*bs;
    uint64_t end = inodes+(((uint64_t)fs.inodes+8*bs-1)/(8*bs))*bs;
    if (end > UINT32_MAX) fail ("e2image: image too large");
    unsigned char h[512] = {0}, *buf = xf_alloc (bs);
    struct stat st;
    xf_p32 (h,IMAGE_MAGIC);
    memcpy (h+4,"Ext2 Image 1.0",14);
    gethostname ((char *)h+20,64);
    snprintf ((char *)h+124,64,"%s",path);
    memcpy (h+188,fs.sb+SB_UUID,16);
    xf_p32 (h+204,bs);
    if (!fstat (fs.fd,&st)) { xf_p32 (h+240,st.st_dev); xf_p32 (h+244,st.st_ino); }
    xf_p32 (h+248,time (NULL));
    xf_p32 (h+284,bs);
    xf_p32 (h+288,table);
    xf_p32 (h+292,inodes);
    xf_p32 (h+296,blocks);
    write_at (h,sizeof h,0);
    write_at (fs.sb,1024,bs);
    write_at (fs.gdt,(size_t)fs.desc_blocks*bs,2*bs);
    for (unsigned g = 0; g < fs.groups; g++)
    {
        for (unsigned i = 0; i < fs.table_blocks; i++,table += bs)
        {
            if (xf_read (&fs,xf_gd_block (&fs,g,GD_TABLE)+i,buf)) fail ("e2image: cannot read inode table");
            if (!xf_is_zero (buf,bs)) write_at (buf,bs,table);
        }
        for (int k = 0; k < 2; k++)
        {
            unsigned size = (k ? fs.group_inodes : fs.group_clusters)/8;
            if (xf_group_map (&fs,g,k,buf)) fail ("e2image: cannot read bitmap");
            write_at (buf,size,(k ? inodes : blocks)+(uint64_t)g*size);
        }
    }
    return end;
}

static void
install (const char *dest, const char *image)
{
    unsigned char h[512];
    const char *why = image_read (&fs,image,h);
    if (why)
    {
        fprintf (stderr,"e2image: %s while trying to open %s\n",why,image);
        _exit (1);
    }
    struct stat st, src;
    output = open (dest,O_RDWR|O_CLOEXEC);
    if (output < 0 || fstat (output,&st) || fstat (fs.fd,&src) || !S_ISREG (st.st_mode) ||
        (st.st_dev == src.st_dev && st.st_ino == src.st_ino) || xm_use (dest,NULL,0) ||
        fs.blocks > (uint64_t)st.st_size/fs.bs || fs.incompat & FI_META_BG) fail ("e2image: unsuitable restore target");
    unsigned char *buf = xf_alloc (fs.bs);
    xh_begin (fs.bs);
    uint64_t pos = xf_g32 (h+288);
    for (unsigned g = 0; g < fs.groups; g++)
        for (unsigned i = 0; i < fs.table_blocks; i++,pos += fs.bs)
        {
            uint64_t at = xf_gd_block (&fs,g,GD_TABLE)+i;
            if (at >= fs.blocks || xf_pread_now (fs.fd,buf,fs.bs,pos) ||
                xf_pwrite (output,buf,fs.bs,at*fs.bs)) fail ("e2image: invalid inode table");
        }
    for (unsigned g = 0; g < fs.groups; g++)
        for (int k = 0; k < 2; k++)
        {
            unsigned len = (k ? fs.group_inodes : fs.group_clusters)/8;
            uint64_t srcpos = xf_g32 (h+(k ? 292 : 296))+(uint64_t)g*len;
            uint64_t at = xf_gd_block (&fs,g,k ? GD_INODE_MAP : GD_BLOCK_MAP);
            if (xw_lazy (&fs) && (xf_g16 (xf_gd (&fs,g)+GD_FLAGS) & (k ? GF_INODE_UNINIT : GF_BLOCK_UNINIT))) continue;
            memset (buf,255,fs.bs);
            if (!at || at >= fs.blocks || xf_pread_now (fs.fd,buf,len,srcpos) ||
                xf_pwrite (output,buf,fs.bs,at*fs.bs)) fail ("e2image: invalid bitmap");
        }
    if (xf_pwrite (output,fs.sb,1024,1024) ||
        xf_pwrite (output,fs.gdt,(size_t)fs.desc_blocks*fs.bs,(uint64_t)(1024/fs.bs+1)*fs.bs) ||
        xh_reserve (output) || xh_release (output) || fsync (output)) fail ("e2image: restore failed");
}

static void
run (int argc, char **argv)
{
    bos_getopt g;
    int raw = 0, restore = 0, force = 0, c;
    uint64_t sb = 0, base = 0;
    unsigned bs = 0;
    fputs ("e2image " XF_VERSION "\n",stderr);
    ext_options (&g,argc,argv,"rQafcnpsIb:B:o:O:");
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c)
        {
        case 'r': raw = 1; break;
        case 'Q': qcow = 1; break;
        case 'a': all = 1; break;
        case 'f': force = 1; break;
        case 'c': compare = 1; break;
        case 'n': dry = 1; break;
        case 'p': progress = 1; break;
        case 's': scramble = 1; break;
        case 'I': restore = 1; break;
        case 'b': case 'B': case 'o': case 'O': {
            char *end;
            uint64_t n = strtoull (g.optarg,&end,0);
            if (*end || n > INT64_MAX || (c == 'B' && n > 65536)) usage ();
            if (c == 'b') sb = n;
            if (c == 'B') bs = n;
            if (c == 'o') base = n;
            if (c == 'O') offset = n;
            break;
        }
        default: usage ();
        }
    if (g.noperands != 2 || (raw && qcow) || (restore && (raw || qcow || dry))) usage ();
    if (!raw && !qcow && all) fail ("e2image: -a option can only be used with raw or QCOW2 images.");
    if (!raw && !qcow && sb) fail ("e2image: -b option can only be used with raw or QCOW2 images.");
    if (!raw && compare) fail ("The -c option only supported in raw mode");
    if (!raw && progress) fail ("The -p option only supported in raw mode");
    const char *path = g.operands[0], *dest = g.operands[1], *why = NULL;
    if (restore) { install (path,dest); return; }
    if (base)
    {
        if (!raw || sb || base > INT64_MAX-65536) usage ();
        fs.fd = open (path,O_RDONLY|O_CLOEXEC);
        fs.base = base;
        if (fs.fd < 0 || xf_pread (fs.fd,fs.sb,1024,base+1024) || xf_g16 (fs.sb+56) != 0xef53 ||
            xf_understand (&fs,0) || fs.incompat & FI_META_BG ||
            (uint64_t)fs.desc_blocks*fs.bs > 1u<<28) fail ("e2image: invalid filesystem at offset");
        fs.gdt = xf_alloc ((size_t)fs.desc_blocks*fs.bs);
        if (xf_pread (fs.fd,fs.gdt,(size_t)fs.desc_blocks*fs.bs,base+(1024/fs.bs+1)*fs.bs)) fail ("e2image: cannot read group descriptors");
    }
    else
    {
        if (sb && !bs) why = "Invalid argument passed to ext2 library";
        else
        {
            if (sb && sb > INT64_MAX/bs) usage ();
            why = ext_open_error (xf_open (&fs,path,XF_NO_CSUM,sb,bs,NULL));
        }
    }
    if (!why && bs && bs != fs.bs) why = "Filesystem has unexpected block size";
    if (why)
    {
        fprintf (stderr,"e2image: %s while trying to open %s\n",why,path);
        puts ("Couldn't find valid filesystem superblock.");
        ext_done (1);
    }
    if (fs.blocks > (INT64_MAX-base)/fs.bs || fs.blocks > (INT64_MAX-offset)/fs.bs ||
        fs.incompat & FI_META_BG) fail ("e2image: unsupported filesystem geometry");
    if (!force && (xm_use (path,NULL,0) & (XM_MOUNTED|XM_READONLY)) == XM_MOUNTED)
        fail ("e2image: source filesystem is mounted read-write");
    stream = !strcmp (dest,"-");
    if (stream && (!raw || compare || offset)) usage ();
    if (offset && !raw) usage ();
    struct stat st, src;
    existing = !stream && stat (dest,&st) == 0 && st.st_size;
    if (!stream && (!dry || compare))
    {
        output = open (dest,(dry ? O_RDONLY : O_RDWR|O_CREAT)|O_CLOEXEC,0600);
        if (output < 0 || fstat (output,&st) || fstat (fs.fd,&src)) { perror (dest); _exit (1); }
        if (src.st_dev == st.st_dev && src.st_ino == st.st_ino) fail ("e2image: input and output are the same file");
        if (!S_ISREG (st.st_mode)) fail ("e2image: output must be a regular file");
        if (!dry && !compare && !offset && ftruncate (output,0)) fail ("e2image: cannot truncate image");
    }
    uint64_t len = offset+fs.blocks*fs.bs;
    if (raw || qcow) raw_image ();
    else if (!dry) len = compact (path);
    else
        for (unsigned i = 0; i < 2; i++)
            printf ("Writing block %" PRIu64 "\n",UINT64_MAX);
    if (!dry && !stream && !qcow && ((!offset || (uint64_t)st.st_size < len) && ftruncate (output,len)))
        fail ("e2image: cannot set image length");
}

int e2image_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, run);
}
char *e2image_doc[] = { "Save ext metadata, a raw image (-r), or a QCOW2 image (-Q). Include file data with -a.", NULL };
struct builtin e2image_struct = {
    "e2image", e2image_builtin, BUILTIN_ENABLED, e2image_doc,
    "e2image [-rQaIfcnps] device image-file", 0
};
