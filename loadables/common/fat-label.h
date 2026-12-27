/* SPDX-License-Identifier: MIT */
#include "fat-read.h"

static void
label_find (void)
{
    unsigned n = vol.first;
    if (n && (n < 2 || n-2 >= vol.count)) {
        /* Report a short read before rejecting an out-of-range FAT index. */
        if (n >= 2) vol_read (vol_cluster (n),vol.label,32);
        fat_error (1,"Invalid root directory chain.");
    }
    if (n) vol_table (0);
    for (unsigned step = 0; step < vol.count; ++step) {
        uint64_t pos = n ? vol_cluster (n) : (uint64_t)vol.root*vol.ss;
        unsigned size = n ? vol.cluster : vol.roots*32;
        for (unsigned i = 0; i < size; i += 32) {
            fat_byte *p = vol.label;
            vol_read (pos+i,p,32);
            if (!*p || *p == 229) {
                if (!vol.free_pos) vol.free_pos = pos+i;
                if (!*p) return;
            } else if ((p[11]&0x3f) == 8) {
                vol.label_pos = pos+i;
                return;
            }
        }
        if (!n) return;
        n = fat_get (vol.table,32,n);
        if (n >= 0xffffff8) return;
        if (n < 2 || n-2 >= vol.count) break;
    }
    fat_error (1,"Invalid root directory chain.");
}

static void
label_usage (int error)
{
    fputs ("Usage: fatlabel [OPTIONS] DEVICE [NEW]\n"
           "Read the volume name or replace it with NEW.\n"
           "  -i, --volume-id   read or set the hexadecimal serial instead\n"
           "  -r, --reset       clear the name or assign a fresh serial\n"
           "  -c, --codepage=N  specify the DOS character encoding\n"
           "  -h, --help        list options\n"
           "  -V, --version     report the version\n",error ? stderr : stdout);
    _exit (bos_finish_output (error));
}

static void
fatlabel_main (int argc, char **argv)
{
    static const struct bos_longopt opts[] = {
        {"volume-id",BOS_NO_ARG,'i'}, {"reset",BOS_NO_ARG,'r'}, {"codepage",BOS_REQ_ARG,'c'},
        {"help",BOS_NO_ARG,'h'}, {"version",BOS_NO_ARG,'V'}, {NULL,0,0}
    };
    (void)argc;
    (void)argv;
    bos_getopt g;
    int id = 0, reset = 0, c;
    unsigned serial = 0;
    fat_byte name[11];
    bos_getopt_init (&g,fat_prog,"irc:hV",opts,fat_words);
    g.no_hint = 1;
    /* Option errors use argv[0], label validation always says fatlabel. */
    fat_prog = "fatlabel";
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c) {
        case 'i': id = 1; break;
        case 'r': reset = 1; break;
        case 'c': if (!fat_codepage (g.optarg)) label_usage (1); break;
        case 'V': puts ("fatlabel" FAT_VERSION); return;
        case 'h': label_usage (0); return;
        default: label_usage (1);
        }
    if (g.noperands < 1 || g.noperands > 2) label_usage (1);
    const char *arg = g.noperands == 2 ? g.operands[1] : NULL;
    if (reset && arg) fat_error (0,"giving new value with --reset not allowed");
    if (id && arg) {
        char *end;
        errno = 0;
        uint64_t v = strtoull (arg,&end,16);
        if (*end || end == arg) fat_error (0,"volume ID must be a hexadecimal number");
        if (errno || v > UINT32_MAX) fat_error (0,"given volume ID does not fit in 32 bit");
        serial = v;
    } else if (arg) fat_label (name,arg,0);
    vol_open (g.operands[0],arg || reset);
    vol_check_backup ();
    vol_info ();
    vol_extend ();
    fat_byte *ext = vol.boot+vol.ext;
    if (id) {
        if (!arg && !reset) {
            printf ("%08x\n",fat32 (ext+3));
            return;
        }
        set32 (ext+3,reset ? fat_serial () : serial);
    } else {
        label_find ();
        if (!arg && !reset) {
            if (vol.label_pos) {
                char text[64];
                vol_name (text,vol.label);
                puts (text);
            }
            return;
        }
        if (vol.first && vol.copies == 2) {
            fat_byte *first = vol.table;
            vol_table (1);
            if (!vol_intact (first) && !vol_intact (vol.table))
                fat_error (1,"Both FATs appear to be corrupt. Giving up. Run fsck.fat with non-zero -F option.");
            if (memcmp (first,vol.table,vol.table_size))
                fat_error (1,"FATs differ, please run fsck.fat");
            free (first);
        }
        if (reset) {
            memcpy (ext+7,FAT_NONE,11);
            if (vol.label_pos) {
                vol.label[0] = 229;
                vol.label[11] = 0;
                fat_write (vol.fd,vol.label_pos,vol.label,32);
            }
        } else {
            if (!vol.label_pos && !vol.free_pos) fat_error (1,"Root directory is full.");
            fat_byte entry[32];
            fat_entry (entry,name,0);
            if (vol.label_pos) memcpy (entry+12,vol.label+12,10);
            fat_write (vol.fd,vol.label_pos ? vol.label_pos : vol.free_pos,entry,32);
            memcpy (ext+7,name,11);
        }
    }
    if (vol.summary_changed) fat_write (vol.fd,(uint64_t)vol.info*vol.ss,vol.summary,512);
    vol_save_boot ();
    if (fsync (vol.fd)) fat_error (1,"Write failed");
}
