/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "disk-cli.h"
#include <linux/fs.h>
#include <time.h>
#include <endian.h>

static void
run (int argc, char **argv)
{
    const char *locking = NULL;
    enum { LOCK = BOS_OPT_FIRST };
    static const struct bos_longopt options[] = {{"inodes",1,'N'},{"vname",1,'L'},
        {"fname",1,'F'},{"verbose",0,'v'},{"lock",2,LOCK},STANDARD};
    int c, verbose = 0, lock = 0;
    unsigned inodes = 0;
    const char *vol = NULL, *name = NULL;
    if (argc == 2 && !strcmp (argv[1],"-V")) { printf ("%s from util-linux 2.41.5\n",prog); return; }
    parse ("N:V:F:vclh",options);
    while ((c = option ("Usage: mkfs.bfs [options] device [block-count]\n\n"
        " -N, --inodes NUM   -V, --vname LABEL   -F, --fname NAME\n"
        " -v, --verbose      --lock[=yes|no|nonblock]   -c, -l (ignored)")) != -1)
        switch (c) {
        case 'N': {
            uint64_t value = number (opts.optarg,10,LLONG_MAX,"invalid number of inodes",1);
            inodes = value > 512 ? 513 : value;
            break;
        }
        case 'V': case 'L': vol = opts.optarg; break;
        case 'F': name = opts.optarg; break;
        case LOCK: locking = opts.optarg ? opts.optarg : "yes"; break;
        case 'v': verbose = 1; break;
        }
    if (name && strlen (name)>6) fail (1,"fsname name too long");
    if (vol && strlen (vol)>6) fail (1,"volume name too long");
    if (!opts.noperands) fail (0,argc == 1 ? "not enough arguments" : "no device specified");
    const char *path = opts.operands[0];
    struct stat st;
    if (stat (path,&st)) fail (1,"stat of %s failed: %s",path,strerror (errno));
    if (opts.noperands > 2) fail (0,"bad usage");
    uint64_t blocks = opts.noperands == 2 ? number (opts.operands[1],10,UINT_MAX,"invalid block-count",1) : 0;
    int fd = device_open (path,O_RDWR | (S_ISBLK (st.st_mode) ? O_EXCL : 0));
    lock = lock_mode (locking,8);
    if (lock && flock (fd,lock)) fail (1,"cannot lock %s: %s",path,strerror (errno));
    uint64_t bytes = st.st_size;
    if (S_ISBLK (st.st_mode) && ioctl (fd,BLKGETSIZE64,&bytes))
        fail (1,"cannot determine size of %s",path);
    if (!blocks) blocks = bytes/512;
    if (blocks > bytes/512) fail (1,"blocks argument too large, max is %llu",(unsigned long long)bytes/512);
    if (!inodes) inodes = blocks < 4800 ? 48 : blocks >= 51200 ? 512 : (blocks/800)*8;
    if (inodes > 512) fail (1,"too many inodes - max is 512");
    int ib = (inodes+7)/8, root = ib+1;
    if (blocks >= (unsigned)root && blocks < (unsigned)root+32)
        fail (1,"not enough space, need at least %d blocks",root+32);
    uint32_t image[66*128] = {0};
    image[0] = htole32 (0x1badface);
    image[1] = htole32 (512+64*inodes);
    image[2] = htole32 (blocks*512-1);
    memset (image+3,0xff,16);
    char *labels = (char *)(image+7);
    memset (labels,' ',12);
    if (name) memcpy (labels,name,strlen (name));
    if (vol) memcpy (labels+6,vol,strlen (vol));
    if (verbose)
        fprintf (stderr,"Device: %s\nVolume: <%.6s>\nFSname: <%.6s>\nBlockSize: 512\n"
                 "Inodes: %u (in %d block%s)\nBlocks: %u\nInode end: %u, Data end: %d\n",
                 path,labels+6,labels,inodes,ib,ib==1 ? "" : "s",(unsigned)blocks,
                 511+64*inodes,(int)(blocks*512-1));
    uint32_t *inode = image+128;
    inode[0] = htole32 (2);
    /* Reserve a 16-byte directory slot for each inode. Initially only
       the two dot entries contribute to the directory's byte length. */
    inode[1] = htole32 (root);
    inode[2] = htole32 (root+(inodes-1)/32);
    inode[3] = htole32 (root*512+31);
    inode[4] = inode[8] = htole32 (2);
    inode[5] = htole32 (S_IFDIR|0755);
    inode[7] = htole32 (1);
    inode[9] = inode[10] = inode[11] = htole32 (time (NULL));
    char *dir = (char *)image+root*512;
    memcpy (dir,"\002\0.",3);
    memcpy (dir+16,"\002\0..",4);
    int len = 512+64*inodes;
    if (pwrite (fd,image,len,0) != len || pwrite (fd,dir,32,root*512) != 32 || close (fd)) fail (1,"write failed: %s",strerror (errno));
}

DISK_TOOL (mkfs_bfs, "mkfs.bfs", "Create an SCO boot filesystem.",
           "mkfs.bfs [options] device [block-count]");
