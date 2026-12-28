/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"
#include "ext-cli.h"
#include <linux/fiemap.h>
#include <linux/fs.h>
#include <sys/vfs.h>
#include <ftw.h>
#include <mntent.h>
#include <inttypes.h>

/* Linux EXT4_IOC_MOVE_EXT exchanges ranges with an unwritten donor. */
struct move_range {
    uint32_t reserved, donor;
    uint64_t source_start, donor_start, length, moved;
};
#define MOVE_RANGE _IOWR ('f',15,struct move_range)
struct result { char *name; uint64_t blocks, best; unsigned count; };
static struct result top[5];
static unsigned checking, verbose, total, index_now, good, bs, tree, fragmented, after_frag;
static uint64_t before, after, ideal, blocks;

static struct fiemap *
ranges (int fd)
{
    struct fiemap query = {.fm_length = UINT64_MAX, .fm_flags = FIEMAP_FLAG_SYNC};
    if (ioctl (fd,FS_IOC_FIEMAP,&query) || !query.fm_mapped_extents || query.fm_mapped_extents > 1048576) return NULL;
    struct fiemap *m = xf_alloc (sizeof *m + query.fm_mapped_extents*sizeof (struct fiemap_extent));
    m->fm_length = UINT64_MAX;
    m->fm_extent_count = query.fm_mapped_extents;
    if (ioctl (fd,FS_IOC_FIEMAP,m) || !m->fm_mapped_extents ||
        !(m->fm_extents[m->fm_mapped_extents-1].fe_flags & FIEMAP_EXTENT_LAST))
    { free (m); return NULL; }
    return m;
}

static int
move_data (int fd, const char *name, struct fiemap *m)
{
    char *dir = savestring (name), *sep = strrchr (dir,'/');
    if (sep) sep[1] = 0;
    int donor = open (sep ? dir : ".",O_TMPFILE|O_RDWR|O_CLOEXEC,0600);
    free (dir);
    if (donor < 0) return -1;
    int result = -1;
    for (unsigned i = 0; i < m->fm_mapped_extents; i++)
    {
        struct fiemap_extent *e = &m->fm_extents[i];
        if ((e->fe_flags & ~FIEMAP_EXTENT_LAST) || e->fe_length%bs ||
            fallocate (donor,0,e->fe_logical,e->fe_length)) goto end;
    }
    struct fiemap *d = ranges (donor);
    int better = d && d->fm_mapped_extents < m->fm_mapped_extents;
    free (d);
    if (better)
    {
        for (unsigned i = 0; i < m->fm_mapped_extents; i++)
        {
            struct fiemap_extent *e = &m->fm_extents[i];
            struct move_range r = {0,donor,e->fe_logical/bs,e->fe_logical/bs,e->fe_length/bs,0};
            if (ioctl (fd,MOVE_RANGE,&r) || r.moved != r.length) goto end;
        }
        if (fsync (fd)) goto end;
    }
    result = 0;
end:
    close (donor);
    return result;
}

static int
count_file (const char *path, const struct stat *st, int type, struct FTW *info)
{
    (void)path; (void)st; (void)type; (void)info;
    total++;
    return 0;
}

static void
row (const char *name, unsigned count, uint64_t best, uint64_t size)
{
    printf ("%-45s%5u/%-5" PRIu64 "%11" PRIu64 " KB\n",name,count,best,size*bs/1024/count);
}

static int
process (const char *name, const struct stat *st, int type, struct FTW *info)
{
    (void)info;
    const char *problem = NULL;
    int fd = -1;
    struct fiemap *m = NULL;
    index_now++;
    if (verbose && (!checking || tree)) printf ("[%u/%u]",index_now,total);
    const char *base = strrchr (name,'/');
    if (!strcmp (base ? base+1 : name,"lost+found")) problem = "Can not process \"lost+found\"";
    else if (type != FTW_F || !S_ISREG (st->st_mode)) problem = "File is not regular file";
    else if (!st->st_size) problem = "File size is 0";
    else
    {
        fd = open (name,(checking ? O_RDONLY : O_RDWR)|O_NOFOLLOW|O_CLOEXEC);
        if (fd < 0 || !(m = ranges (fd))) problem = strerror (errno);
    }
    if (problem) goto end;
    unsigned n = m->fm_mapped_extents, now = n;
    uint64_t size = 0;
    for (unsigned i = 0; i < n; i++)
    {
        struct fiemap_extent *e = &m->fm_extents[i];
        size += e->fe_length/bs;
        if (checking && verbose && !tree)
            printf ("[ext %u]:\tstart %llu:\tlogical %llu:\tlen %llu\n",i+1,e->fe_physical/bs,e->fe_logical/bs,e->fe_length/bs);
    }
    uint64_t best = (size+32767)/32768;
    if (!size) { problem = "File has no blocks"; goto end; }
    if (checking)
    {
        if (!tree && !verbose) row (name,n,best,size);
        if (tree && verbose)
        {
            char label[4200];
            snprintf (label,sizeof label,"[%u/%u]%s",index_now,total,name);
            fputs ("\033[79;0H\033[K",stdout);
            row (label,n,best,size);
        }
        if (tree)
            for (int i = 0; i < 5; i++)
                if (!top[i].name || (n-best)*top[i].blocks >= (top[i].count-top[i].best)*size)
                {
                    free (top[4].name);
                    memmove (top+i+1,top+i,(4-i)*sizeof *top);
                    top[i] = (struct result){savestring (name),size,best,n};
                    break;
                }
    }
    else
    {
        if (n > best)
        {
            printf ("\033[79;0H\033[K[%u/%u]%s:\t  0%%",index_now,total,name);
            if (move_data (fd,name,m)) { problem = "Failed to move extents"; goto end; }
            struct fiemap *newmap = ranges (fd);
            if (!newmap) { problem = "Failed to read extent map"; goto end; }
            now = newmap->fm_mapped_extents;
            free (newmap);
        }
        printf ("\033[79;0H\033[K[%u/%u]%s:\t100%%",index_now,total,name);
        if (verbose) printf ("  extents: %u -> %u",n,now);
        puts ("\t[ OK ]");
    }
    good++;
    before += n;
    after += now;
    ideal += best;
    blocks += size;
    fragmented += n > 1;
    after_frag += now > 1;
end:
    if (problem && verbose)
        fprintf (checking && !tree ? stderr : stdout," \"%s\"\n\t%s%s\n",name,problem,checking ? "" : "\t\t[ NG ]");
    free (m);
    if (fd >= 0) close (fd);
    return 0;
}

static int
target (const char *name)
{
    struct stat st;
    struct statfs v;
    char path[4096];
    if (lstat (name,&st) || !realpath (name,path))
    { fprintf (stderr,"Failed to get file information: %s\n \"%s\"\n",strerror (errno),name); return 1; }
    int dev = S_ISBLK (st.st_mode);
    if (dev)
    {
        FILE *fp = setmntent ("/proc/mounts","r");
        struct mntent *e;
        if (!fp) return 1;
        while ((e = getmntent (fp)))
            if (!strcmp (e->mnt_fsname,path)) { snprintf (path,sizeof path,"%s",e->mnt_dir); break; }
        endmntent (fp);
        if (!e) { fprintf (stderr,"%s is not mounted\n",name); return 1; }
    }
    if (statfs (path,&v) || v.f_type != 0xef53)
    { fputs ("Filesystem is not ext4 filesystem\n",stderr); return 1; }
    bs = v.f_bsize;
    tree = dev || S_ISDIR (st.st_mode);
    const char *kind = dev ? "device" : tree ? "directory" : "file";
    total = index_now = good = fragmented = after_frag = 0;
    before = after = ideal = blocks = 0;
    if (tree) nftw (path,count_file,16,FTW_PHYS|FTW_MOUNT);
    else total = 1;
    if (!checking)
    {
        if (tree) printf ("ext4 defragmentation for %s(%s)\n",kind,name);
        else printf ("ext4 defragmentation for %s\n",name);
    }
    else if (verbose && !tree) puts ("<File>");
    else if ((verbose && tree) || (!tree && st.st_size))
        puts ("<File>                                         now/best       size/ext");
    if (tree) nftw (path,process,16,FTW_PHYS|FTW_MOUNT);
    else process (name,&st,FTW_F,NULL);
    if (checking)
    {
        if (tree && good)
        {
            if (verbose) putchar ('\n');
            puts ("<Fragmented files>                             now/best       size/ext");
            for (int i = 0; i < 5 && top[i].name; i++)
            {
                char label[4200];
                snprintf (label,sizeof label,"%d. %s",i+1,top[i].name);
                row (label,top[i].count,top[i].best,top[i].blocks);
                free (top[i].name);
                top[i].name = NULL;
            }
        }
        if (!good) printf ("%s This %s(%s) can't be defragmented.\n",verbose ? "\n" : "",kind,name);
        else
        {
            double ratio = 100.0*(before-ideal)/blocks;
            unsigned score = (ratio > 10 ? 80+ratio/5 : ratio*8)+0.5;
            printf ("\n Total/best extents\t\t\t\t%" PRIu64 "/%" PRIu64 "\n Average size per extent\t\t\t%" PRIu64 " KB\n Fragmentation score\t\t\t\t%u\n",
                    before,ideal,blocks*bs/1024/before,score);
            puts (" [0-30 no problem: 31-55 a little bit fragmented: 56- needs defrag]");
            printf (" This %s (%s) %s defragmentation.\n",kind,name,score > 55 ? "needs" : "does not need");
        }
        puts (" Done.");
    }
    else if (!tree) printf (" Success:\t\t\t[%u/1]\n",good);
    else
    {
        printf ("\n\tSuccess:\t\t\t[ %u/%u ]\n\tFailure:\t\t\t[ %u/%u ]\n",good,total,total-good,total);
        if (verbose && good)
            printf ("\tTotal extents:\t\t\t%4" PRIu64 "->%" PRIu64 "\n\tFragmented percentage:\t\t%3u%%->%u%%\n",
                    before,after,100*fragmented/good,100*after_frag/good);
    }
    return !good;
}

static void
run (int argc, char **argv)
{
    bos_getopt g;
    int c, bad = 0, status = 1;
    ext_options (&g,argc,argv,"cv");
    while ((c = bos_getopt_next (&g)) != -1)
        if (c == 'c') checking = 1;
        else if (c == 'v') verbose = 1;
        else { bad = 1; break; }
    static char buffer[BUFSIZ];
    if (!isatty (STDOUT_FILENO)) setvbuf (stdout,buffer,_IOFBF,sizeof buffer);
    puts ("e4defrag " XF_VERSION);
    if (!g.noperands || bad)
    {
        puts ("Usage\t: e4defrag [-v] file...| directory...| device...\n\t: e4defrag  -c  file...| directory...| device...");
        ext_done (1);
    }
    for (int i = 0; i < g.noperands; i++)
    {
        if (i && checking) putchar ('\n');
        status &= target (g.operands[i]);
    }
    ext_done (status);
}

int e4defrag_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, run);
}
char *e4defrag_doc[] = { "Check ext4 fragmentation with -c or move fragmented file extents.", NULL };
struct builtin e4defrag_struct = {
    "e4defrag", e4defrag_builtin, BUILTIN_ENABLED, e4defrag_doc,
    "e4defrag [-cv] file...", 0
};
