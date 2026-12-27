/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "disk-cli.h"
#include <dirent.h>
#include "disk-label.h"
#include "partition-ioctl.h"

static int dry, show;

/* A mounted partition can prevent a whole-disk reread even when its
   mapping is unchanged. Reconcile the other slots separately in that case. */
static int
refresh (const struct dl_disk *d, dev_t dev)
{
    if (!ioctl (d->fd,BLKRRPART)) return 0;
    if (errno != EBUSY || !d->label) return -1;
    for (int i = 0; i < d->slots; i++) {
        const struct dl_part *p = d->part+i;
        unsigned long long start, size;
        int present = !px_geometry (dev,i+1,"start",&start);
        if (!present && errno != ENOENT) return -1;
        if (!present && !p->used) continue;
        if (p->used && (p->start > LLONG_MAX/d->sector || p->size > LLONG_MAX/d->sector))
            return errno = EINVAL,-1;
        uint64_t from = p->start*d->sector, bytes = p->size*d->sector;
        if (i == d->ext && bytes > 1024) bytes = 1024;
        if (present && p->used && start == from/512) {
            if (px_geometry (dev,i+1,"size",&size)) return -1;
            if (size != bytes/512 && px_ioctl (d->fd,BLKPG_RESIZE_PARTITION,i+1,from,bytes))
                return -1;
            continue;
        }
        if (present && px_ioctl (d->fd,BLKPG_DEL_PARTITION,i+1,0,0)) return -1;
        if (p->used && px_ioctl (d->fd,BLKPG_ADD_PARTITION,i+1,from,bytes)) return -1;
    }
    return 0;
}

static int
probe (const char *path)
{
    char full[PATH_MAX];
    struct stat st;
    if (stat (path,&st) || !realpath (path,full)) {
        fprintf (stderr,"Error: Could not stat device %s - %s.\n",path,strerror (errno));
        return 1;
    }
    struct dl_disk d;
    int err = dl_open (&d,full,0,0);
    if (err) {
        if (S_ISDIR (st.st_mode) && st.st_size >= 512) {
            fprintf (stderr,"Warning: Unable to open %s read-write (Is a directory).  %s has been opened read-only.\n",full,full);
            if (show) printf ("%s: msdos partitions\n",full);
            return 0;
        }
        if ((!S_ISBLK (st.st_mode) && st.st_size < 512) || S_ISCHR (st.st_mode)) {
            fprintf (stderr,"Error: The device %s is so small that it cannot possibly store a file system or partition table.  Perhaps you selected the wrong device?\n",full);
            if (S_ISCHR (st.st_mode)) fprintf (stderr,"Warning: Error fsyncing/closing %s: Invalid argument\n",full);
        } else fprintf (stderr,"Error: Error opening %s: %s\n",full,strerror (err));
        return 1;
    }
    int rc = 0;
    if (!dry && !d.regular && refresh (&d,st.st_rdev)) {
        fprintf (stderr,"Error: Error informing the kernel about modifications to partition table on %s: %s\n",
                 full,strerror (errno));
        rc = 1;
    }
    if (show && !rc) {
        printf ("%s: %s partitions",full,d.label == DL_GPT ? "gpt" : "msdos");
        int *order = calloc ((size_t)d.slots+1,sizeof *order), n = 0;
        if (!order) fail (1,"out of memory");
        for (int i = 0; i < d.slots; i++) {
            if (!d.part[i].used) continue;
            int j = n++;
            while (j && d.part[order[j-1]].start > d.part[i].start) {
                order[j] = order[j-1]; j--;
            }
            order[j] = i;
        }
        for (int j = 0; j < n; j++) {
            int i = order[j];
            if (d.label == DL_DOS && i >= 4) continue;
            printf (" %d",i+1);
            if (d.label == DL_DOS && i == d.ext) {
                printf (" <");
                for (int k = 4; k < d.slots; k++)
                    if (d.part[k].used) printf ("%s%d",k == 4 ? "" : " ",k+1);
                putchar ('>');
            }
        }
        free (order);
        putchar ('\n');
    }
    dl_close (&d);
    return rc;
}

static void
run (int argc, char **argv)
{
    static const struct bos_longopt options[] = {{"summary",0,'s'},{"dry-run",0,'d'},
        {"help",0,'h'},{"version",0,'v'},{NULL,0,0}};
    parse ("dshv",options);
    opts.no_hint = 1;
    int c, rc = 0;
    while ((c = bos_getopt_next (&opts)) != -1) {
        if (c == 's') show = 1;
        else if (c == 'd') dry = 1;
        else if (c == 'h') {
            puts ("Usage: partprobe [OPTION] [DEVICE]...\n"
                  " -d, --dry-run   Leave kernel mappings unchanged\n"
                  " -s, --summary   List partition numbers\n"
                  " -h, --help      Show options\n -v, --version   Show release number");
            return;
        } else if (c == 'v') { puts ("partprobe (GNU parted) 3.6"); return; }
        else { fprintf (stderr,"Try `partprobe --help' for more information.\n"); _exit (1); }
    }
    dl_quiet = 1;
    if (opts.noperands) {
        for (int i = 0; i < opts.noperands; i++) rc |= probe (opts.operands[i]);
    } else {
        struct dirent **dirs;
        int n = scandir ("/sys/block",&dirs,NULL,alphasort);
        for (int i = 0; i < n; i++) {
            char *name = dirs[i]->d_name, path[320];
            if (*name == '.' || !strncmp (name,"ram",3) || !strncmp (name,"loop",4) ||
                !strncmp (name,"sr",2)) continue;
            snprintf (path,sizeof path,"/dev/%s",name);
            if (!access (path,F_OK)) rc |= probe (path);
        }
    }
    if (rc) _exit (bos_finish_output (rc));
}

DISK_TOOL (partprobe, "partprobe", "Refresh partition mappings.",
           "partprobe [OPTION] [DEVICE]...");
