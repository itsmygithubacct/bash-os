/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "disk-cli.h"
#include "cramfs.h"
#include <dirent.h>

struct node {
    struct node *next, *children, *same;
    char *path, *name;
    struct stat st;
    unsigned inode, size, offset;
    unsigned char *data;
};

static unsigned capacity, files, blocks, holes;
static int strict, warning;
static struct node *contents[4096];

static unsigned
reserve_bytes (unsigned n)
{
    unsigned start = length;
    if (n > CRAM_LIMIT-length) fail (8,"filesystem too large");
    length += n;
    if (length > capacity) {
        unsigned cap = length <= CRAM_LIMIT/2 ? length*2 : CRAM_LIMIT;
        if (!(image = realloc (image,cap))) fail (8,"out of memory");
        memset (image+capacity,0,cap-capacity);
        capacity = cap;
    }
    return start;
}

static void
metadata (struct node *p)
{
    if (lstat (p->path,&p->st)) fail (16,"stat of %s failed: %s",p->path,strerror (errno));
    if (++files > 1000000) fail (8,"too many files");
    if (*p->name) {
        if (p->st.st_uid > 65535) warning |= 4;
        if (p->st.st_gid > 255) warning |= 1;
    }
    if (S_ISREG (p->st.st_mode) || S_ISLNK (p->st.st_mode)) {
        if (p->st.st_size > 0xffffff) warning |= 2;
        p->size = p->st.st_size > 0xffffff ? 0xffffff : p->st.st_size;
    } else if (!S_ISDIR (p->st.st_mode)) p->size = p->st.st_rdev & 0xffffff;
}

static int
by_name (const struct dirent **a, const struct dirent **b)
{
    return strcmp ((*a)->d_name,(*b)->d_name);
}

/* Lay out each directory contiguously, then descend into its children. */
static void
directory (struct node *p, unsigned depth)
{
    struct dirent **list;
    if (depth > 128) fail (8,"directory tree too deep");
    int n = scandir (p->path,&list,NULL,by_name);
    if (n < 0) fail (8,"could not read directory %s: %s",p->path,strerror (errno));
    if (verbose && depth && n > 2) printf ("'%s':\n",p->name);
    struct node **tail = &p->children;
    p->offset = length;
    for (int i = 0; i < n; i++) {
        char *s = list[i]->d_name;
        if (!strcmp (s,".") || !strcmp (s,"..")) continue;
        struct node *q = calloc (1,sizeof *q);
        if (!q || asprintf (&q->path,"%s/%s",p->path,s) < 0) fail (8,"out of memory");
        if (strlen (s)>252) fail (8,"filename too long: %s",s);
        q->name = s;
        metadata (q);
        q->inode = reserve_bytes (12+aligned4 (strlen (s)));
        memcpy (image+q->inode+12,s,strlen (s));
        *tail = q;
        tail = &q->next;
        if (verbose) printf ("  %s\n",s);
    }
    p->size = length-p->offset;
    if (p->size > 0xffffff) fail (8,"directory too large");
    if (!p->size && depth) p->offset = 0;
    for (struct node *q = p->children; q; q = q->next)
        if (S_ISDIR (q->st.st_mode)) directory (q,depth+1);
}

static void
compress_file (struct node *p)
{
    unsigned size = p->size;
    if (!(p->data = malloc (size))) fail (8,"out of memory");
    if (S_ISLNK (p->st.st_mode)) {
        if (readlink (p->path,(char *)p->data,size) != size) fail (8,"readlink failed: %s",p->path);
    } else {
        int fd = open (p->path,O_RDONLY|O_NOFOLLOW|O_NONBLOCK);
        if (fd < 0) fail (8,"cannot open %s: %s",p->path,strerror (errno));
        read_bytes (fd,p->data,size,p->path);
        close (fd);
    }
    unsigned hash = crc32 (0,p->data,size)%4096;
    for (struct node *q = contents[hash]; q; q = q->same)
        if (q->size == size && !memcmp (q->data,p->data,size)) {
            p->offset = q->offset;
            free (p->data);
            p->data = NULL;
            return;
        }
    p->same = contents[hash];
    contents[hash] = p;
    unsigned count = (size+block-1)/block;
    p->offset = reserve_bytes (count*4);
    blocks += count;
    for (unsigned i = 0; i < count; i++) {
        unsigned n = size-i*block;
        if (n > block) n = block;
        unsigned char *src = p->data+i*block;
        if (!holes || *src || memcmp (src,src+1,n-1)) {
            uLongf bytes = compressBound (n);
            unsigned at = reserve_bytes (bytes);
            if (compress (image+at,&bytes,src,n) != Z_OK) fail (8,"compression failed");
            length = at+bytes;
        }
        put32 (p->offset+i*4,length);
    }
    unsigned pad = aligned4 (length)-length;
    unsigned at = reserve_bytes (pad);
    memset (image+at,0,pad);
    int delta = (int)(length-p->offset)-(int)size;
    if (verbose) printf ("%.2f%% (%+d bytes)\t%s\n",100.0*delta/size,delta,p->name);
}

static void
emit (struct node *p)
{
    unsigned mode = p->st.st_mode & 65535, uid = p->st.st_uid & 65535, gid = p->st.st_gid & 255;
    if (p->size && (S_ISREG (mode) || S_ISLNK (mode))) compress_file (p);
    if (p->offset >= 1u<<28) fail (8,"filesystem too large");
    unsigned names = aligned4 (strlen (p->name))/4;
    put32 (p->inode,big ? mode<<16 | uid : uid<<16 | mode);
    put32 (p->inode+4,big ? p->size<<8 | gid : gid<<24 | p->size);
    put32 (p->inode+8,big ? names<<26 | p->offset/4 : p->offset<<4 | names);
    for (struct node *q = p->children; q; q = q->next) emit (q);
}

static void
run (int argc, char **argv)
{
    const char *locking = NULL;
    static const struct bos_longopt options[] = {STANDARD};
    unsigned boot = 0, edition = 0;
    const char *name = "Compressed", *insert = NULL;
    int c, lock = 0;
    usage_status = 16;
    lost_status = 8;
    block_size (NULL);
    parse ("vEb:e:N:i:n:pszl::hV",options);
    opts.short_only = !(argc >= 2 && (!strcmp (argv[1],"--help") || !strcmp (argv[1],"--version")));
    while ((c = option ("\nUsage:\n mkfs.cramfs [options] dirname outfile\n"
        " -v verbose   -E fail on warnings   -b bytes per block   -e edition\n"
        " -N big|little|host    -i insert file   -n label    -p boot padding\n"
        " -s sorted names (default)   -z sparse blocks    -l[=yes|no|nonblock]")) != -1)
        switch (c) {
        case 'v': verbose++; break;
        case 'E': strict = 1; break;
        case 'b': block_size (opts.optarg); break;
        case 'e': edition = number (opts.optarg,10,UINT_MAX,"invalid edition number argument",16); break;
        case 'N':
            if (!strcmp (opts.optarg,"big")) big = 1;
            else if (!strcmp (opts.optarg,"little")) big = 0;
            else if (!strcmp (opts.optarg,"host")) big = __BYTE_ORDER == __BIG_ENDIAN;
            else fail (16,"invalid endianness given; must be 'big', 'little', or 'host'");
            break;
        case 'p': boot = 512; break;
        case 'i': insert = opts.optarg; break;
        case 'n': name = opts.optarg; break;
        case 'z': holes = 1; break;
        case 'l': locking = !opts.optarg ? "yes" : *opts.optarg == '=' ? opts.optarg+1 : opts.optarg; break;
        }
    if (opts.noperands != 2) fail (0,"bad usage");
    struct node root = {.path=opts.operands[0],.name="",.inode=boot+64};
    metadata (&root);
    reserve_bytes (boot+CRAM_HEADER);
    if (insert) {
        struct stat st;
        if (stat (insert,&st)) fail (16,"stat of %s failed: %s",insert,strerror (errno));
        if (st.st_size < 0 || st.st_size > CRAM_LIMIT) fail (8,"insert too large");
        int fd = open (insert,O_RDONLY);
        if (fd < 0) fail (8,"cannot open %s: %s",insert,strerror (errno));
        if (verbose) printf ("Including: %s\n",insert);
        unsigned at = reserve_bytes (aligned4 (st.st_size));
        read_bytes (fd,image+at,st.st_size,insert);
        close (fd);
    }
    directory (&root,0);
    if (verbose) printf ("Directory data: %u bytes\n",length);
    emit (&root);
    unsigned padded = (length+block-1)/block*block;
    unsigned at = reserve_bytes (aligned4 (padded)-length);
    memset (image+at,0,length-at);
    put32 (boot,CRAM_MAGIC);
    put32 (boot+4,length);
    put32 (boot+8,3 | (holes ? 256 : 0) | (insert ? 1024 : 0));
    memcpy (image+boot+16,"Compressed ROMFS",16);
    put32 (boot+36,edition);
    put32 (boot+40,blocks);
    put32 (boot+44,files);
    memcpy (image+boot+48,name,strnlen (name,16));
    unsigned crc = crc32 (0,image+boot,length-boot);
    put32 (boot+32,crc);
    if (verbose) printf ("Everything: %u kilobytes\nSuper block: 76 bytes\nCRC: %x\n",length/1024,crc);
    const char *out = opts.operands[1];
    int fd = open (out,O_WRONLY|O_CREAT,0666);
    if (fd < 0) fail (16,"cannot open %s: %s",out,strerror (errno));
    lock = lock_mode (locking,8);
    if (lock && flock (fd,lock)) fail (8,"cannot lock %s: %s",out,strerror (errno));
    struct stat st;
    if (fstat (fd,&st) || (S_ISREG (st.st_mode) && ftruncate (fd,0)) ||
        write (fd,image,length) != length || close (fd)) fail (8,"write failed: %s",strerror (errno));
    if (warning & 4) fprintf (stderr,"%s: warning: uids truncated to 16 bits.  (This may be a security concern.)\n",prog);
    if (warning & 1) fprintf (stderr,"%s: warning: gids truncated to 8 bits.  (This may be a security concern.)\n",prog);
    if (warning & 2) fprintf (stderr,"%s: warning: truncated oversized files\n",prog);
    if (strict && warning) _exit (bos_finish_output (8));
}

DISK_TOOL (mkfs_cramfs, "mkfs.cramfs", "Build a compressed ROM filesystem.",
           "mkfs.cramfs [-h] [-v] [-b blksize] [-e edition] [-N endian] [-i file] [-n name] dirname outfile");
