/* SPDX-License-Identifier: MIT */
/* Validate the BPB before using any offsets from an untrusted volume. */
#include "fat.h"
#include <ctype.h>

static struct {
    const char *path;
    int fd, verbose, atari;
    fat_byte boot[512], *table;
    unsigned ss, cluster, reserved, copies, roots, total, bits, length, root, data;
    unsigned count, ext, first, backup, info;
    size_t table_size;
    uint64_t label_pos, free_pos;
    fat_byte label[32], summary[512];
    int summary_changed;
} vol;

static void
vol_read (uint64_t pos, void *buf, size_t size)
{
    ssize_t n = pread (vol.fd,buf,size,pos);
    if (n < 0) fat_error (1,"Read %zu bytes at %llu:%s",size,(unsigned long long)pos,strerror (errno));
    if ((size_t)n != size) fat_error (1,"Got %zd bytes instead of %zu at %llu",n,size,(unsigned long long)pos);
}

static void
vol_open (const char *path, int write)
{
    fat_byte *p = vol.boot, last[512];
    vol.path = path;
    vol.fd = open (path,write ? O_RDWR : O_RDONLY);
    if (vol.fd < 0) fat_error (6,"open: %s",strerror (errno));
    vol_read (0,p,512);
    vol.ss = fat16 (p+11);
    if (!vol.ss) fat_error (1,"Logical sector size is zero.");
    if (vol.ss%512) fat_error (1,"Logical sector size (%u bytes) is not a multiple of the physical sector size.",vol.ss);
    vol.cluster = vol.ss*p[13];
    if (!vol.cluster) fat_error (1,"Cluster size is zero.");
    vol.reserved = fat16 (p+14);
    vol.copies = p[16];
    vol.roots = fat16 (p+17);
    vol.total = fat16 (p+19);
    if (!vol.total) vol.total = fat32 (p+32);
    if (!vol.copies || vol.copies > 2)
        fat_error (1,"Currently, only 1 or 2 FATs are supported, not %u.\n",vol.copies);
    if (vol.verbose) puts ("Checking we can access the last sector of the filesystem");
    unsigned last_sector = vol.total - (vol.ss == 512 ? vol.total%2 : 0) - 1;
    if (pread (vol.fd,last,512,(uint64_t)last_sector*vol.ss) != 512)
        fat_error (1,"Failed to read sector %u.",last_sector);
    vol.length = fat16 (p+22);
    int wide = !vol.length;
    if (wide) vol.length = fat32 (p+36);
    uint64_t root = vol.reserved + (uint64_t)vol.length*vol.copies;
    uint64_t data = root + ((vol.roots*32+vol.ss-1)/vol.ss);
    if (data >= vol.total || vol.total-data < p[13])
        fat_error (1,"Filesystem has no space for any data clusters");
    vol.root = root;
    vol.data = data;
    vol.count = (vol.total-data)/p[13];
    vol.bits = wide ? 32 : vol.count >= 4085 || (vol.atari && vol.boot[21] == 248) ? 16 : 12;
    vol.ext = wide ? 64 : 36;
    if (wide) {
        vol.first = fat32 (p+44);
        vol.info = fat16 (p+48);
        vol.backup = fat16 (p+50);
        if (!vol.first && !vol.roots) fat_error (1,"No root directory!");
        if (vol.first && vol.roots)
            fprintf (stderr,"Warning: FAT32 root dir is in a cluster chain, but a separate root dir\n"
                     "  area is defined. Cannot fix this easily.\n");
        if (vol.count < 65525)
            fprintf (stderr,"Warning: Filesystem is FAT32 according to fat_length and fat32_length fields,\n"
                     "  but has only %u clusters, less than the required minimum of 65525.\n"
                     "  This may lead to problems on some systems.\n",vol.count);
        if (vol.count > 0xffffff5) fat_error (1,"Too many clusters (%u) for FAT32 filesystem.",vol.count);
    } else {
        if (vol.count > 65525) fat_error (1,"Too many clusters (%u) for FAT16 filesystem.",vol.count);
    }
}

static void
vol_validate (void)
{
    if (!vol.first && !vol.roots)
        fat_error (1,"Root directory has zero size.");
    if (vol.roots*32%vol.ss)
        fat_error (1,"Root directory (%u entries) doesn't span an integral number of sectors.",vol.roots);
    uint64_t needed = (((uint64_t)vol.count+2)*vol.bits+7)/8;
    uint64_t capacity = (uint64_t)vol.ss*vol.length*8/vol.bits;
    if (capacity < vol.count+2)
        fat_error (1,"Filesystem has %u clusters but only space for %lld FAT entries.",
                   vol.count,(long long)capacity-2);
    if (needed > 256*1024*1024) fat_error (1,"Invalid FAT size.");
    vol.table_size = needed;
}

static void
vol_table (unsigned copy)
{
    vol.table = malloc (vol.table_size);
    if (!vol.table) fat_error (1,"Out of memory");
    uint64_t pos = ((uint64_t)copy*vol.length+vol.reserved)*vol.ss;
    vol_read (pos,vol.table,vol.table_size);
    /* Pending FSINFO repairs are visible to subsequent reads, even
       when a damaged BPB points the summary into a FAT. */
    uint64_t info = (uint64_t)vol.info*vol.ss;
    if (vol.summary_changed && info >= pos && info-pos < vol.table_size) {
        size_t left = vol.table_size-(info-pos);
        memcpy (vol.table+(info-pos),vol.summary,left < 512 ? left : 512);
    }
}

static int
vol_intact (const fat_byte *table)
{
    unsigned mask = vol.bits == 32 ? 0xffffff0 : vol.bits == 16 ? 0xfff0 : 0xff0;
    return (fat_get (table,vol.bits,0)&mask) == mask;
}

static uint64_t
vol_cluster (unsigned n)
{
    return (uint64_t)vol.data*vol.ss + (uint64_t)(n-2)*vol.cluster;
}

static void
vol_decode (char *out, const fat_byte *p, size_t len)
{
    size_t room = 63;
    while (len && p[len-1] == ' ') --len;
    iconv_t cd = iconv_open (nl_langinfo (CODESET),fat_cp);
    if (cd == (iconv_t)-1) {
        memcpy (out,p,len);
        out[len] = 0;
        return;
    }
    char *src = (char *)p;
    while (len && room) {
        if (iconv (cd,&src,&len,&out,&room) == (size_t)-1) {
            *out++ = '?';
            --room;
            ++src;
            --len;
        }
    }
    *out = 0;
    iconv_close (cd);
}

static void
vol_name (char *out, const fat_byte *p)
{
    vol_decode (out,p,11);
}

/* A missing extended BPB makes the old serial and type fields undefined. */
static void
vol_extend (void)
{
    fat_byte *ext = vol.boot+vol.ext;
    if (ext[2] == 0x29) return;
    ext[2] = 0x29;
    set32 (ext+3,0);
    memcpy (ext+7,FAT_NONE,11);
    memcpy (ext+18,vol.bits == 32 ? "FAT32   " : vol.bits == 16 ? "FAT16   " : "FAT12   ",8);
}

static void
vol_save_boot (void)
{
    fat_write (vol.fd,0,vol.boot,512);
    if (vol.backup)
        fat_write (vol.fd,(uint64_t)vol.backup*vol.ss,vol.boot,512);
}

static int
vol_check_backup (void)
{
    if (!vol.first) return 0;
    if (!vol.backup) {
        puts ("There is no backup boot sector.");
        if (vol.reserved < 3) {
            puts ("And there is no space for creating one!");
            return 0;
        }
        vol.backup = vol.reserved > 6 ? 6 : vol.reserved-1;
        if (vol.backup == vol.info) vol.backup = 1;
        set16 (vol.boot+50,vol.backup);
        puts ("  Auto-creating backup boot block.");
        printf ("Created backup of boot sector in sector %u\n",vol.backup);
        return 1;
    }
    fat_byte backup[512];
    vol_read ((uint64_t)vol.backup*vol.ss,backup,512);
    if (memcmp (vol.boot,backup,512)) {
        puts ("There are differences between boot sector and its backup.\n"
              "This is mostly harmless. Differences: (offset:original/backup)");
        unsigned column = 0, printed = 0;
        for (unsigned i = 0; i < 512; ++i)
            if (backup[i] != vol.boot[i]) {
                if (column > 65) {
                    printf ("\n  ");
                    column = 2;
                }
                column += printf ("%s%u:%02x/%02x",printed++ ? ", " : "  ",i,vol.boot[i],backup[i]);
            }
        puts ("\n  Not automatically fixing this.");
    }
    return 0;
}

static void
vol_info (void)
{
    if (vol.bits == 32) {
        if (!vol.info) puts ("No FSINFO sector\n  Not automatically creating it.");
        else {
            static const unsigned offsets[] = {0,484,508};
            static const unsigned magic[] = {0x41615252,0x61417272,0xaa550000};
            vol_read ((uint64_t)vol.info*vol.ss,vol.summary,512);
            for (int i = 0; i < 3; ++i) {
                unsigned actual = fat32 (vol.summary+offsets[i]);
                if (actual == magic[i]) continue;
                if (!vol.summary_changed) puts ("FSINFO sector has bad magic number(s):");
                printf ("  Offset %u: 0x%08x != expected 0x%08x\n",offsets[i],actual,magic[i]);
                vol.summary_changed = 1;
            }
            if (vol.summary_changed) {
                puts ("  Auto-correcting it.");
                memset (vol.summary,0,512);
                for (int i = 0; i < 3; ++i) set32 (vol.summary+offsets[i],magic[i]);
                set32 (vol.summary+488,UINT32_MAX);
                set32 (vol.summary+492,2);
            }
        }
    }
    vol_validate ();
}
