/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "disk-cli.h"
#include "cramfs.h"
#include <time.h>

/* Walk only within the verified image. Create a fresh destination and keep
   directory descriptors open so an archive symlink cannot redirect a write. */
static unsigned visits;
static int extract;
static unsigned char *page;

static unsigned
file_offset (unsigned inode)
{
    unsigned word = get32 (inode+8);
    return (big ? word & 0x3ffffff : word>>6)*4;
}

static void
bounds (unsigned at, unsigned n)
{
    if (at > length || n > length-at) fail (4,"file extends past end of filesystem");
}

static void
unpack (unsigned start, unsigned size, int fd, char *link)
{
    unsigned count = (size+block-1)/block;
    bounds (start,count*4);
    unsigned pos = start+count*4;
    for (unsigned i = 0; i < count; i++) {
        unsigned end = get32 (start+4*i);
        if (end < pos || end > length) fail (4,"bad compressed block pointer");
        if (verbose > 1 && !link) printf ("  uncompressing block at %u to %u (%u)\n",pos,end,end-pos);
        uLongf n = block;
        int rc = uncompress (page,&n,image+pos,end-pos);
        if (rc != Z_OK || n != (size < block ? size : block))
            fail (4,"decompression error: data error");
        if (link) memcpy (link+i*block,page,n);
        if (fd >= 0 && write (fd,page,n) != (ssize_t)n) fail (8,"write failed: %s",strerror (errno));
        pos = end;
        size -= n;
    }
}

static void
walk (unsigned inode, int parent, const char *name, const char *path, unsigned depth)
{
    if (depth > 128 || ++visits > length/12) fail (4,"invalid directory tree");
    bounds (inode,12);
    unsigned a = get32 (inode), b = get32 (inode+4);
    unsigned mode = big ? a>>16 : a&65535, uid = big ? a&65535 : a>>16;
    unsigned size = big ? b>>8 : b&0xffffff, gid = big ? b&255 : b>>24;
    unsigned at = file_offset (inode);
    int fd = -1;
    char kind = S_ISDIR (mode) ? 'd' : S_ISREG (mode) ? 'f' : S_ISLNK (mode) ? 'l' :
                S_ISFIFO (mode) ? 'p' : S_ISCHR (mode) ? 'c' : S_ISBLK (mode) ? 'b' : 's';
    if (verbose) printf ("%c %04o %9u %5u:%-3u %s",kind,mode&07777,size,uid,gid,path);
    if (kind == 'l') {
        char target[PATH_MAX];
        if (!size || size >= sizeof target) fail (4,"invalid symlink length");
        unpack (at,size,-1,target);
        target[size] = 0;
        if (verbose) printf (" -> %s",target);
        if (extract && symlinkat (target,parent,name)) fail (8,"symlink failed: %s: %s",path,strerror (errno));
    }
    if (verbose) putchar ('\n');
    if (kind == 'l' && verbose > 1) {
        unsigned count = (size+block-1)/block, pos = at+4*count;
        for (unsigned i = 0; i < count; i++) {
            unsigned end = get32 (at+i*4);
            printf ("  uncompressing block at %u to %u (%u)\n",pos,end,end-pos);
            pos = end;
        }
    }
    if (kind == 'd') {
        bounds (at,size);
        if (extract) {
            if (mkdirat (parent,name,0700)) fail (8,"mkdir failed: %s: %s",path,strerror (errno));
            fd = openat (parent,name,O_DIRECTORY|O_RDONLY|O_NOFOLLOW);
            if (fd < 0) fail (8,"cannot open %s: %s",path,strerror (errno));
        }
        while (size) {
            if (size < 16 || at <= inode) fail (4,"invalid directory entry");
            unsigned word = get32 (at+8);
            unsigned n = (big ? word>>26 : word&63)*4;
            if (!n || n+12 > size) fail (4,"invalid filename length");
            char child[253], *full;
            memcpy (child,image+at+12,n);
            child[n] = 0;
            if (!*child || strchr (child,'/') || !strcmp (child,".") || !strcmp (child,".."))
                fail (4,"invalid filename");
            if (asprintf (&full,"%s%s%s",path,!strcmp (path,"/") ? "" : "/",child)<0)
                fail (8,"out of memory");
            walk (at,fd,child,full,depth+1);
            free (full);
            at += 12+n;
            size -= 12+n;
        }
    } else if (kind == 'f') {
        if (extract) {
            fd = openat (parent,name,O_CREAT|O_EXCL|O_NOFOLLOW|O_WRONLY,0600);
            if (fd < 0) fail (8,"cannot open %s: %s",path,strerror (errno));
        }
        if (size) unpack (at,size,fd,NULL);
    } else if (kind != 'l') {
        if (at) fail (4,"special file has non-zero offset: %s",path);
        if (extract && mknodat (parent,name,mode,size)) fail (8,"mknod failed: %s: %s",path,strerror (errno));
    }
    if (fd >= 0) {
        struct timespec epoch[2] = {{0,0},{0,0}};
        if ((!geteuid () && fchown (fd,uid,gid)) || fchmod (fd,mode & (geteuid () ? 0777 : 07777)) ||
            futimens (fd,epoch) || close (fd)) fail (8,"%s: %s",path,strerror (errno));
    }
}

static void
run (int argc, char **argv)
{
    static const struct bos_longopt options[] = {
        {"verbose",0,'v'},{"blocksize",1,'b'},{"extract",2,'x'},STANDARD};
    int c, test = 0;
    const char *dest = "/";
    usage_status = 16;
    block_size (NULL);
    parse ("avb:yhV",options);
    while ((c = option ("\nUsage:\n fsck.cramfs [options] <file>\n"
        " -v, --verbose   Show image details   -b, --blocksize BYTES\n"
        " --extract[=DIR]   Decode files, optionally saving them under DIR\n"
        " -a, -y   Accepted for fsck compatibility")) != -1) {
        if (c == 'v') verbose++;
        if (c == 'b') block_size (opts.optarg);
        if (c == 'x') {
            test = 1;
            if (opts.optarg) { extract = 1; dest = opts.optarg; }
        }
    }
    if (opts.noperands != 1) fail (0,"bad usage");
    const char *path = opts.operands[0];
    int fd = open (path,O_RDONLY|O_NONBLOCK);
    struct stat st;
    if (fd < 0 || fstat (fd,&st)) fail (8,"cannot open %s: %s",path,strerror (errno));
    uint64_t bytes = st.st_size;
    if (S_ISBLK (st.st_mode)) {
        if (ioctl (fd,BLKGETSIZE64,&bytes)) fail (8,"cannot determine size of %s",path);
    } else if (!S_ISREG (st.st_mode)) fail (8,"not a block device or file: %s",path);
    if (bytes < CRAM_HEADER) fail (4,"file length too short");
    unsigned char header[CRAM_HEADER+512];
    image = header;
    unsigned got = bytes < sizeof header ? bytes : sizeof header;
    read_bytes (fd,header,got,path);
    unsigned boot = 0;
    for (;;) {
        big = 0;
        if (get32 (boot) == CRAM_MAGIC) break;
        big = 1;
        if (get32 (boot) == CRAM_MAGIC) break;
        if (boot || got < sizeof header) fail (4,"superblock magic not found");
        boot = 512;
    }
    if (verbose) printf ("cramfs endianness is %s\n",big ? "big" : "little");
    unsigned flags = get32 (boot+8);
    if (flags & ~255u) fail (8,"unsupported filesystem features");
    length = get32 (boot+4);
    if (!(flags & 1)) {
        fprintf (stderr,"%s: old cramfs format\n%s: unable to test CRC: old cramfs format\n",prog,prog);
        if (bytes > CRAM_LIMIT) fail (4,"filesystem too large");
        length = bytes;
    }
    if (length < CRAM_HEADER+boot) fail (4,"superblock size (%u) too small",length);
    if (length > bytes || length > CRAM_LIMIT) fail (4,"file length too short");
    if (length < bytes && S_ISREG (st.st_mode)) fprintf (stderr,"%s: file extends past end of filesystem\n",prog);
    image = malloc (length);
    if (!image) fail (8,"out of memory");
    if (got > length) got = length;
    memcpy (image,header,got);
    read_bytes (fd,image+got,length-got,path);
    if (flags & 1) {
        unsigned expected = get32 (boot+32);
        put32 (boot+32,0);
        if (crc32 (0,image+boot,length-boot) != expected) fail (4,"crc error");
    }
    if (test) {
        unsigned root = boot+64;
        if ((flags&1) && !get32 (boot+44)) fail (4,"zero file count");
        if (!S_ISDIR (big ? get32 (root)>>16 : get32 (root)&65535)) fail (4,"root inode is not directory");
        if (file_offset (root) != boot+CRAM_HEADER) fail (4,"bad root offset (%u)",file_offset (root));
        if (!(page = malloc (block))) fail (8,"out of memory");
        walk (root,AT_FDCWD,dest,dest,0);
    }
    if (verbose) printf ("%s: OK\n",path);
}

DISK_TOOL (fsck_cramfs, "fsck.cramfs", "Verify or extract a compressed ROM filesystem.",
           "fsck.cramfs [options] <file>");
