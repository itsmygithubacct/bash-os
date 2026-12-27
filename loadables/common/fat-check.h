/* SPDX-License-Identifier: MIT */
#include "fat-read.h"

static struct {
    int mode, list, verify, boot, upper, test, salvage, immediate, strict;
    int changed, table_changed, boot_changed, info_changed;
    unsigned selected, files, used;
    fat_byte *seen, info[512];
    char *drop, *recover;
    uint64_t slots[10000];
    fat_byte names[10000];
    unsigned free_slots, renamed;
    struct ck_edit {
        uint64_t pos;
        fat_byte data[32];
        struct ck_edit *next;
    } *edits[1024];
} ck;

static void __attribute__((noreturn))
ck_usage (int error)
{
    fputs ("Usage: fsck.fat [OPTIONS] DEVICE\n"
           "Inspect FAT allocation and directory structures.\n"
           "  -n         report without writing\n"
           "  -a -p -y   apply automatic repairs\n"
           "  -r         ask before committing repairs\n"
           "  -b         inspect the boot area only\n"
           "  -F N       prefer allocation table N\n"
           "  -l -v      list files or show filesystem details\n"
           "  -V         run a second check\n"
           "  -t         test cluster readability\n"
           "  -c N       DOS character encoding\n"
           "  -A, --variant=atari  interpret Atari volumes\n"
           "  -U         require uppercase labels\n"
           "  -d PATH    drop a short-name entry\n"
           "  -u PATH    restore a deleted contiguous file\n"
           "  -S         check for spaces inside short names\n"
           "  -w         write directory updates immediately\n"
           "  -f         recover orphan chains as files\n"
           "  --help     display these options\n",error ? stderr : stdout);
    _exit (bos_finish_output (error ? 2 : 0));
}

static void
ck_report (void)
{
    fat_byte *b = vol.boot;
    const char *media;
    switch (b[21]) {
    case 0xf0: media = "5.25\" or 3.5\" HD floppy"; break;
    case 0xf8: media = "hard disk"; break;
    case 0xf9: media = "3,5\" 720k floppy 2s/80tr/9sec or 5.25\" 1.2M floppy 2s/80tr/15sec"; break;
    case 0xfd: media = "5.25\" 360k floppy 2s/40tr/9sec"; break;
    default: media = "unknown";
    }
    puts ("Boot sector contents:");
    printf ("System ID \"%.8s\"\nMedia byte 0x%02x (%s)\n",b+3,b[21],media);
    printf ("%10u bytes per logical sector\n%10u bytes per cluster\n",vol.ss,vol.cluster);
    printf ("%10u reserved sector%s\n",vol.reserved,vol.reserved == 1 ? "" : "s");
    printf ("First FAT starts at byte %u (sector %u)\n",vol.reserved*vol.ss,vol.reserved);
    printf ("%10u FATs, %u bit entries\n",vol.copies,vol.bits);
    printf ("%10llu bytes per FAT (= %u sectors)\n",(unsigned long long)vol.length*vol.ss,vol.length);
    if (vol.first)
        printf ("Root directory start at cluster %u (arbitrary size)\n",vol.first);
    else {
        printf ("Root directory starts at byte %llu (sector %u)\n",(unsigned long long)vol.root*vol.ss,vol.root);
        printf ("%10u root directory entries\n",vol.roots);
    }
    printf ("Data area starts at byte %llu (sector %u)\n",(unsigned long long)vol.data*vol.ss,vol.data);
    printf ("%10u data clusters (%llu bytes)\n",vol.count,(unsigned long long)vol.count*vol.cluster);
    printf ("%u sectors/track, %u heads\n",fat16 (b+24),fat16 (b+26));
    printf ("%10u hidden sectors\n%10u sectors total\n",fat32 (b+28),vol.total);
}

static void
ck_tables (void)
{
    if (ck.selected > vol.copies) fat_error (1,"Requested FAT table %u does not exist.",ck.selected);
    if (ck.selected) printf ("Using %s FAT.\n",ck.selected == 1 ? "first" : "second");
    vol_table (0);
    if (vol.copies == 2) {
        fat_byte *first = vol.table;
        vol_table (1);
        fat_byte *second = vol.table;
        int ok1 = first[0] >= 240 && first[1] == 255;
        int ok2 = second[0] >= 240 && second[1] == 255;
        if (!ck.selected && !ok1 && !ok2)
            fat_error (1,"Both FATs appear to be corrupt. Giving up. Run fsck.fat with non-zero -F option.");
        if (memcmp (first,second,vol.table_size)) {
            if (!ck.selected) {
                if (ok1 && ok2) puts ("FATs differ but appear to be intact.\n  Using first FAT.");
                else printf ("FATs differ - using %s FAT.\n",ok1 ? "first" : "second");
            }
            ck.table_changed = 1;
        }
        vol.table = ck.selected == 2 || (!ck.selected && !ok1) ? second : first;
        free (vol.table == first ? second : first);
    }
    if (ck.selected && (vol.table[0] < 240 || vol.table[1] != 255)) {
        fat_set (vol.table,vol.bits,0,0xfffff00 | vol.boot[21]);
        ck.table_changed = 1;
    }
}

static unsigned
ck_next (unsigned n)
{
    return fat_get (vol.table,vol.bits,n);
}

static unsigned
ck_end (void)
{
    return vol.bits == 32 ? 0xffffff8 : vol.bits == 16 ? 0xfff8 : 0xff8;
}

/* Keep pending directory changes visible to the verification pass.
   A failed traversal must not commit a partial repair. */
static void
ck_entry (uint64_t pos, fat_byte *data, int update)
{
    struct ck_edit **link = &ck.edits[(pos/32)%1024];
    while (*link && (*link)->pos != pos) link = &(*link)->next;
    if (!update) {
        if (*link) memcpy (data,(*link)->data,32);
        return;
    }
    ck.changed = 1;
    if (!*link) {
        *link = calloc (1,sizeof **link);
        if (!*link) fat_error (1,"Out of memory");
        (*link)->pos = pos;
    }
    memcpy ((*link)->data,data,32);
    if (ck.immediate && ck.mode == 2) fat_write (vol.fd,pos,data,32);
}

static void
ck_salvage (unsigned lost)
{
    unsigned chains = 0, id = 0;
    /* Mark the internal links so that chains are recovered from their
       heads. The second pass handles cycles with no unreferenced head. */
    for (unsigned n = 2; n-2 < vol.count; ++n) {
        unsigned next = ck_next (n);
        if (ck.seen[n-2] != 1 && next >= 2 && next-2 < vol.count && !ck.seen[next-2])
            ck.seen[next-2] = 2;
    }
    for (int pass = 0; pass < 2; ++pass)
        for (unsigned n = 2; n-2 < vol.count; ++n) {
            unsigned cur = n, size = 0;
            if (ck.seen[n-2] == 1 || (!pass && ck.seen[n-2]) || !ck_next (n)) continue;
            while (id < 10000 && ck.names[id]) ++id;
            if (id == 10000 || chains >= ck.free_slots) fat_error (1,"Root directory is full.");
            while (1) {
                ck.seen[cur-2] = 1;
                if (size > UINT32_MAX-vol.cluster) fat_error (1,"Recovered file is too large.");
                size += vol.cluster;
                unsigned next = ck_next (cur);
                if (next >= ck_end ()) break;
                if (next < 2 || next-2 >= vol.count || ck.seen[next-2] == 1 || !ck_next (next)) {
                    fat_set (vol.table,vol.bits,cur,ck_end ());
                    ck.table_changed = 1;
                    break;
                }
                cur = next;
            }
            fat_byte entry[32] = {0};
            snprintf ((char *)entry,sizeof entry,"FSCK%04uREC",id++);
            if (vol.first) set16 (entry+20,n>>16);
            set16 (entry+26,n);
            set32 (entry+28,size);
            ck_entry (ck.slots[chains++],entry,1);
        }
    ck.files += chains;
    ck.used += lost;
    printf ("Reclaimed %u unused cluster%s (%llu bytes) in %u chain%s.\n",lost,
            lost == 1 ? "" : "s",(unsigned long long)lost*vol.cluster,chains,chains == 1 ? "" : "s");
}

static void
ck_undelete (fat_byte *p, uint64_t pos, const char *parent)
{
    const char *name = strrchr (ck.recover,'/')+1;
    if (p[11]&24 || !*name || (size_t)(name-ck.recover-1) != strlen (parent) ||
        strncasecmp (ck.recover,parent,strlen (parent))) return;
    char wanted[12];
    const char *dot = strchr (name,'.');
    unsigned base = dot ? (unsigned)(dot-name) : strlen (name);
    if (base > 8 || (dot && strlen (dot+1) > 3)) return;
    snprintf (wanted,sizeof wanted,"%-8.*s%-3.3s",(int)base,name,dot ? dot+1 : "");
    if (memcmp (wanted+1,p+1,10)) return;
    unsigned start = fat16 (p+26), size = fat32 (p+28);
    if (vol.first) start |= fat16 (p+20)<<16;
    unsigned length = ((uint64_t)size+vol.cluster-1)/vol.cluster;
    if (length && (start < 2 || (uint64_t)start+length > vol.count+2)) return;
    for (unsigned i = 0; i < length; ++i)
        if (ck_next (start+i)) return;
    for (unsigned i = 0; i < length; ++i)
        fat_set (vol.table,vol.bits,start+i,i+1 == length ? ck_end () : start+i+1);
    printf ("Undeleting %s\n",name);
    p[0] = *name;
    ck_entry (pos,p,1);
    ck.table_changed = 1;
    ck.recover = NULL;
}

/* Inspect the complete chain, including an overlong tail. Keep detached
   clusters marked until every file has been visited, so a cross-link
   cannot cause a live file's clusters to be released. */
static void
ck_file (fat_byte *entry, uint64_t pos, const char *path, unsigned start)
{
    unsigned n = start, prev = 0, size = fat32 (entry+28), keep = 0;
    unsigned required = ((uint64_t)size + vol.cluster-1)/vol.cluster;
    int truncated = 0;
    if (n && (n == 1 || n-2 >= vol.count)) {
        if (n == 1) printf ("%s\n  Bad start cluster 1. Truncating file.\n",path);
        else printf ("%s\n  Start cluster beyond limit (%u > %u). Truncating file.\n",path,n,vol.count+1);
        n = 0;
        truncated = 1;
    }
    while (n && n < ck_end ()) {
        if (n < 2 || n-2 >= vol.count || ck.seen[n-2])
            fat_error (1,"%s: invalid or shared cluster %u",path,n);
        unsigned next = ck_next (n);
        if (!next || next == ck_end ()-1) {
            printf ("%s\n  Contains a %s cluster (%u). Assuming EOF.\n",path,next ? "bad" : "free",n);
            truncated = 1;
            break;
        }
        if (keep == required) {
            if (!truncated)
                printf ("%s\n  File size is %u bytes, cluster chain length is > %llu bytes.\n"
                        "  Truncating file to %u bytes.\n",path,size,(unsigned long long)keep*vol.cluster,size);
            truncated = 1;
            ck.seen[n-2] = 3;
        } else {
            ck.seen[n-2] = 1;
            prev = n;
            ++keep;
        }
        n = next;
    }
    if (truncated && prev) {
        fat_set (vol.table,vol.bits,prev,ck_end ());
        ck.table_changed = 1;
    } else if (truncated) {
        set16 (entry+26,0);
        if (vol.first) set16 (entry+20,0);
    }
    if (keep < required) {
        unsigned actual = keep*vol.cluster;
        printf ("%s\n  File size is %u bytes, cluster chain length is %u bytes.\n"
                "  Truncating file to %u bytes.\n",path,size,actual,actual);
        set32 (entry+28,actual);
        truncated = 1;
    }
    if (truncated) ck_entry (pos,entry,1);
}

/* Mark chains while visiting the directory tree. A repeated cluster
   means that traversal must stop before any automatic reclamation. */
static void
ck_directory (unsigned n, const char *parent, unsigned depth)
{
    if (depth > 64) fat_error (1,"Directory nesting too deep.");
    do {
        if (n) {
            if (n < 2 || n-2 >= vol.count || ck.seen[n-2])
                fat_error (1,"%s: invalid or shared cluster %u",parent,n);
            ck.seen[n-2] = 1;
        }
        {
            unsigned size = n ? vol.cluster : vol.roots*32;
            uint64_t pos = n ? vol_cluster (n) : (uint64_t)vol.root*vol.ss;
            fat_byte buf[4096];
            for (unsigned i = 0; i < size; i += 32) {
                if (!(i%sizeof buf)) vol_read (pos+i,buf,size-i < sizeof buf ? size-i : sizeof buf);
                fat_byte *p = buf+i%sizeof buf;
                ck_entry (pos+i,p,0);
                if (p[0] == 229 && ck.recover) ck_undelete (p,pos+i,parent);
                if (!p[0] || p[0] == 229) {
                    if (!depth && ck.free_slots < 10000) ck.slots[ck.free_slots++] = pos+i;
                    continue;
                }
                if (p[11] == 15 || p[0] == '.') continue;
                if (!depth && !memcmp (p,"FSCK",4) && !memcmp (p+8,"REC",3)) {
                    unsigned id = 0;
                    for (int k = 4; k < 8; ++k) id = id*10 + (isdigit (p[k]) ? p[k]-'0' : 10000);
                    if (id < 10000) ck.names[id] = 1;
                }
                char name[64], path[4096];
                if (p[11]&8) vol_name (name,p);
                else {
                    int j = 8, k = 11;
                    while (j && p[j-1] == ' ') --j;
                    while (k > 8 && p[k-1] == ' ') --k;
                    snprintf (name,sizeof name,"%.*s%s%.*s",j,p,k > 8 ? "." : "",k-8,p+8);
                }
                if (snprintf (path,sizeof path,"%s/%s",parent,name) >= (int)sizeof path)
                    fat_error (1,"Path too long.");
                if (ck.drop && !strcasecmp (ck.drop,path)) {
                    printf ("Dropping %s\n",name);
                    ck.drop = NULL;
                    p[0] = 229;
                    ck_entry (pos+i,p,1);
                    continue;
                }
                if (ck.list) printf ("Checking file %s\n",path);
                if (!(p[11]&8) && ck.strict && strchr (name,' ')) {
                    if (ck.renamed >= 10000) fat_error (1,"Too many invalid names.");
                    printf ("%s\n  Bad short file name (%s).\n  Auto-renaming it.\n",path,name);
                    snprintf (name,sizeof name,"FSCK%04u.000",ck.renamed++);
                    printf ("  Renamed to %s\n",name);
                    memcpy (p,name,8);
                    memcpy (p+8,"000",3);
                    ck_entry (pos+i,p,1);
                    snprintf (path,sizeof path,"%s/%s",parent,name);
                }
                ++ck.files;
                if (p[11]&8) {
                    if (!depth) {
                        vol.label_pos = pos+i;
                        memcpy (vol.label,p,32);
                    }
                } else {
                    unsigned start = fat16 (p+26);
                    if (vol.first) start |= fat16 (p+20)<<16;
                    if (!(p[11]&16)) ck_file (p,pos+i,path,start);
                    else if (start) ck_directory (start,path,depth+1);
                    else fat_error (1,"%s: invalid start cluster",path);
                }
            }
        }
        if (!n) return;
        n = ck_next (n);
        if (!n) fat_error (1,"%s: cluster chain ends in a free cluster",parent);
    } while (n < ck_end ());
}

static void
ck_labels (void)
{
    fat_byte *ext = vol.boot+vol.ext, *label = ext+7;
    char root[64], boot[64];
    vol_name (root,vol.label);
    vol_name (boot,label);
    if (ext[2] != 0x29) boot[0] = 0;
    if (vol.label_pos && ck.upper && strpbrk (root,"abcdefghijklmnopqrstuvwxyz")) {
        printf ("Volume label '%s' stored in root directory contains lowercase characters.\n"
                "  Auto-changing lowercase characters to uppercase\n",root);
        for (int i = 0; i < 11; ++i) vol.label[i] = toupper (vol.label[i]);
        memcpy (label,vol.label,11);
        ck_entry (vol.label_pos,vol.label,1);
        ck.boot_changed = 1;
    } else if (vol.label_pos && strcmp (boot,root)) {
        printf ("Volume label '%s' stored in root directory and label '%s' stored in boot sector and different.\n"
                "  Auto-copying volume label from root directory to boot sector.\n",root,boot);
        memcpy (label,vol.label,11);
        ck.boot_changed = 1;
    } else if (!vol.label_pos && strcmp (boot,"NO NAME")) {
        if (!*boot) puts ("Label '' stored in boot sector is not valid.");
        else printf ("Label in boot sector is '%s', but there is no volume label in root directory.\n",boot);
        if (!ck.mode && !*boot) {
            printf ("1) Remove invalid label from boot sector\n2) Enter new label\n[12?q]? ");
            fflush (stdout);
            if (getchar () != '1') _exit (1);
        } else puts ("  Auto-removing label from boot sector.");
        ext[2] = 0x29;
        memcpy (label,FAT_NONE,11);
        ck.boot_changed = 1;
    }
    if (ext[1]&1) {
        puts ("Dirty bit is set. Fs was not properly unmounted and some data may be corrupt.");
        if (!ck.mode) {
            printf ("1) Remove dirty bit\n2) No action\n[12?q]? ");
            fflush (stdout);
            if (getchar () != '1') _exit (1);
        } else puts (" Automatically removing dirty bit.");
        ext[1] &= ~1;
        ck.boot_changed = 1;
    }
}

static void
ck_pass (void)
{
    ck.files = ck.used = ck.free_slots = 0;
    vol.label_pos = 0;
    memset (ck.seen,0,vol.count);
    if (ck.list && vol.first) puts ("Checking file /");
    ck_directory (vol.first,"",0);
    if (ck.test) {
        fat_byte buf[32768];
        if (vol.verbose) puts ("Checking for bad clusters.");
        for (unsigned n = 2; n-2 < vol.count; ++n)
            if (ck_next (n) != ck_end ()-1)
                for (unsigned j = 0; j < vol.cluster; j += sizeof buf)
                    vol_read (vol_cluster (n)+j,buf,vol.cluster-j < sizeof buf ? vol.cluster-j : sizeof buf);
    }
    ck_labels ();
    if (vol.verbose) puts (ck.salvage ? "Reclaiming unconnected clusters." : "Checking for unused clusters.");
    unsigned lost = 0;
    for (unsigned n = 2; n-2 < vol.count; ++n) {
        unsigned v = ck_next (n);
        if (!v) continue;
        if (ck.seen[n-2] == 3) {
            fat_set (vol.table,vol.bits,n,0);
            ck.table_changed = 1;
            continue;
        }
        if (ck.seen[n-2] || v == ck_end ()-1) { ++ck.used; ck.seen[n-2] = 1; }
        else {
            ++lost;
            if (!ck.salvage) fat_set (vol.table,vol.bits,n,0);
        }
    }
    if (lost && ck.salvage) ck_salvage (lost);
    else if (lost) {
        printf ("Reclaimed %u unused cluster%s (%llu bytes).\n",lost,lost == 1 ? "" : "s",(unsigned long long)lost*vol.cluster);
        ck.table_changed = 1;
    }
    if (vol.info) {
        if (vol.verbose) puts ("Checking free cluster summary.");
        unsigned count = fat32 (ck.info+488), actual = vol.count-ck.used;
        if (count != actual && count != UINT32_MAX) {
            printf ("Free cluster summary wrong (%u vs. really %u)\n  Auto-correcting.\n",count,actual);
            set32 (ck.info+488,actual);
            ck.info_changed = 1;
        }
    }
}

static void
ck_finish (void)
{
    ck.changed |= ck.boot_changed | ck.table_changed | ck.info_changed;
    if (ck.changed && ck.mode == 1)
        puts ("\nLeaving filesystem unchanged.");
    else if (ck.changed) {
        puts ("\n*** Filesystem was changed ***");
        if (!ck.mode) {
            printf ("1) Write changes\n2) Leave filesystem unchanged\n[12?q]? ");
            fflush (stdout);
            if (getchar () != '1') _exit (1);
        } else puts ("Writing changes.");
        for (int i = 0; i < 1024; ++i)
            for (struct ck_edit *e = ck.edits[i]; e; e = e->next)
                fat_write (vol.fd,e->pos,e->data,32);
        if (ck.boot_changed) vol_save_boot ();
        if (ck.table_changed)
            for (unsigned i = 0; i < vol.copies; ++i)
                fat_write (vol.fd,((uint64_t)i*vol.length+vol.reserved)*vol.ss,vol.table,vol.table_size);
        if (ck.info_changed) fat_write (vol.fd,(uint64_t)vol.info*vol.ss,ck.info,512);
        if (fsync (vol.fd)) fat_error (1,"Write failed");
    }
    if (!ck.boot)
        printf ("%s: %u files, %u/%u clusters\n",vol.path,ck.files,ck.used,vol.count);
    _exit (bos_finish_output (ck.changed ? 1 : 0));
}

static void
fsck_fat_main (int argc, char **argv)
{
    static const struct bos_longopt opts[] = {
        {"help",BOS_NO_ARG,BOS_OPT_HELP}, {"variant",BOS_REQ_ARG,BOS_OPT_FIRST}, {NULL,0,0}
    };
    (void)argc;
    (void)argv;
    bos_getopt g;
    int c;
    bos_getopt_init (&g,fat_prog,"aAbc:d:fF:lnprStu:UvVwy",opts,fat_words);
    g.no_hint = 1;
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c) {
        case 'a': case 'p': case 'y': ck.mode = 2; ck.salvage = 1; break;
        case 'r': ck.mode = 0; break;
        case 'b': ck.boot = 1; ck.mode = 1; break;
        case 'n': ck.mode = 1; break;
        case 'A': vol.atari ^= 1; break;
        case 'l': ck.list = 1; break;
        case 'v': vol.verbose = 1; break;
        case 'V': ck.verify = 1; break;
        case 'S': ck.strict = 1; break;
        case 'U': ck.upper = 1; break;
        case 't': ck.test = 1; break;
        case 'w': ck.immediate = 1; break;
        case 'f': ck.salvage = 1; break;
        case 'c': if (!fat_codepage (g.optarg)) ck_usage (1); break;
        case 'F': {
            char *end;
            long v = strtol (g.optarg,&end,10);
            if (*end || v < 0 || v > 255) {
                fprintf (stderr,"Invalid FAT table : %s\n",g.optarg);
                ck_usage (1);
            }
            ck.selected = v;
            break;
        }
        case 'd': case 'u': {
            if (*g.optarg != '/') fat_error (1,"%s: Absolute path required.",g.optarg);
            char *s = strdup (g.optarg);
            if (!s) fat_error (1,"Out of memory");
            for (char *p = s; *p; ++p) *p = toupper ((unsigned char)*p);
            if (c == 'd') ck.drop = s;
            else ck.recover = s;
            break;
        }
        case BOS_OPT_FIRST:
            if (!strcasecmp (g.optarg,"atari")) vol.atari = 1;
            else if (!strcasecmp (g.optarg,"standard")) vol.atari = 0;
            else { fprintf (stderr,"Unknown variant: %s\n",g.optarg); ck_usage (1); }
            break;
        case BOS_OPT_HELP: ck_usage (0);
        default: ck_usage (1);
        }
    if (g.noperands != 1) ck_usage (1);
    if (ck.mode == 1 && (ck.test || ck.immediate))
        fat_error (2,"-t and -w can not be used in read only mode");
    puts ("fsck.fat" FAT_VERSION);
    vol_open (g.operands[0],ck.mode != 1);
    if (!ck.mode && vol.first && !vol.backup && vol.reserved >= 3) {
        printf ("There is no backup boot sector.\n1) Create one\n2) Do without a backup\n[12?q]? ");
        fflush (stdout);
        if (getchar () != '1') _exit (1);
    }
    ck.boot_changed = vol_check_backup ();
    if (vol.verbose) ck_report ();
    if (ck.boot) ck_finish ();
    if (vol.info) vol_read ((uint64_t)vol.info*vol.ss,ck.info,sizeof ck.info);
    ck.seen = calloc (vol.count,1);
    if (!ck.seen) fat_error (1,"Out of memory");
    if (ck.verify) puts ("Starting check/repair pass.");
    ck_tables ();
    ck_pass ();
    if (ck.verify) {
        puts ("Starting verification pass.");
        ck_pass ();
    }
    if (ck.drop) printf ("Warning: did not drop file %s\n",ck.drop+1);
    if (ck.recover) printf ("Warning: did not undelete file %s\n",ck.recover+1);
    ck_finish ();
}
