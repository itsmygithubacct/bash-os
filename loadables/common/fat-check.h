/* SPDX-License-Identifier: MIT */
#include "fat-read.h"

static struct {
    int mode, list, verify, boot, upper, test, salvage, immediate, strict;
    int changed, table_changed, boot_changed, clear_dirty;
    unsigned selected, files, used;
    fat_byte *seen;
    char *drop, *recover;
    uint64_t slots[10000];
    fat_byte names[10000];
    unsigned free_slots, renamed;
    size_t pending;
    struct ck_edit {
        uint64_t pos;
        fat_byte data[32];
        struct ck_edit *next;
    } *edits[1024];
} ck;

static void __attribute__((noreturn))
ck_usage (int error)
{
    fprintf (error ? stderr : stdout, "Usage: %s [OPTIONS] DEVICE\n"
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
           "  --help     display these options\n",fat_prog);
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
    case 0xfa: media = "5.25\" 320k floppy 1s/80tr/8sec"; break;
    case 0xfb: media = "3.5\" 640k floppy 2s/80tr/8sec"; break;
    case 0xfc: media = "5.25\" 180k floppy 1s/40tr/9sec"; break;
    case 0xfe: media = "5.25\" 160k floppy 1s/40tr/8sec"; break;
    case 0xff: media = "5.25\" 320k floppy 2s/40tr/8sec"; break;
    default: media = "undefined";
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
    if (vol.copies == 1 && !ck.selected && !vol_intact (vol.table))
        fat_error (1,"First FAT appears to be corrupt and second FAT does not exist. Giving up. Run fsck.fat with -F 1 option.");
    if (vol.copies == 2) {
        fat_byte *first = vol.table;
        vol_table (1);
        fat_byte *second = vol.table;
        int ok1 = vol_intact (first);
        int ok2 = vol_intact (second);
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
    if (ck.selected && !vol_intact (vol.table)) {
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

enum ck_cluster_state {
    CK_FREE, CK_USED, CK_LINKED, CK_TRUNCATED, CK_HEAD, CK_BODY
};

static void
ck_salvage (unsigned lost)
{
    unsigned chains = 0, id = 0;
    /* Mark the internal links so that chains are recovered from their
       heads. The second pass handles cycles with no unreferenced head. */
    for (unsigned n = 2; n-2 < vol.count; ++n) {
        unsigned next = ck_next (n);
        if (ck.seen[n-2] != CK_USED && next >= 2 && next-2 < vol.count && !ck.seen[next-2])
            ck.seen[next-2] = CK_LINKED;
    }
    /* Walk from each head, then break each remaining cycle at its
       lowest numbered cluster. Allocate recovery names in head order. */
    for (int pass = 0; pass < 2; ++pass)
        for (unsigned n = 2; n-2 < vol.count; ++n) {
            if (ck.seen[n-2] != (pass ? CK_LINKED : CK_FREE) || !ck_next (n)) continue;
            unsigned cur = n;
            if (pass) {
                cur = ck_next (n);
                printf ("Broke cycle at cluster %u in free chain.\n",n);
                fat_set (vol.table,vol.bits,n,ck_end ());
                ck.table_changed = 1;
            }
            unsigned head = cur;
            while (cur >= 2 && cur-2 < vol.count && ck_next (cur) &&
                   (ck.seen[cur-2] == CK_FREE || ck.seen[cur-2] == CK_LINKED)) {
                ck.seen[cur-2] = cur == head ? CK_HEAD : CK_BODY;
                cur = ck_next (cur);
            }
        }
    for (unsigned n = 2; n-2 < vol.count; ++n) {
        unsigned cur = n, size = 0;
        if (ck.seen[n-2] != CK_HEAD) continue;
        while (id < 10000 && ck.names[id]) ++id;
        if (id == 10000 || chains >= ck.free_slots) fat_error (1,"Root directory is full.");
        while (1) {
            ck.seen[cur-2] = CK_USED;
            if (size > UINT32_MAX-vol.cluster) fat_error (1,"Recovered file is too large.");
            size += vol.cluster;
            unsigned next = ck_next (cur);
            if (next >= ck_end ()) break;
            if (next < 2 || next-2 >= vol.count || ck.seen[next-2] == CK_USED || !ck_next (next)) {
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
            ck.seen[n-2] = CK_TRUNCATED;
        } else {
            ck.seen[n-2] = CK_USED;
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

/* VFAT stores 13 UTF-16 code units per slot, in reverse slot order.
   Keep offsets across sector and cluster boundaries for deferred edits. */
struct ck_lfn {
    fat_byte raw[20*26];
    uint64_t pos[20];
    unsigned count, expected, checksum;
};

static void
ck_long_text (char text[1041], const fat_byte *raw, size_t length)
{
    iconv_t cd = iconv_open (nl_langinfo (CODESET),"UTF-16LE");
    char *src = (char *)raw, *dest = text;
    size_t room = 1040;
    for (size_t i = 0; i < length; i += 2)
        if (!fat16 (raw+i) || fat16 (raw+i) == 65535) {
            length = i;
            break;
        }
    while (length) {
        size_t left = length;
        if (cd != (iconv_t)-1 && iconv (cd,&src,&left,&dest,&room) != (size_t)-1) break;
        if (!room || left < 2) break;
        *dest++ = '?';
        --room;
        src += 2;
        length = left-2;
    }
    *dest = 0;
    if (cd != (iconv_t)-1) iconv_close (cd);
}

static void
ck_lfn_delete (const struct ck_lfn *lf)
{
    fat_byte deleted[32] = {229};
    for (unsigned i = 0; i < lf->count; ++i) ck_entry (lf->pos[i],deleted,1);
}

static void
ck_orphan (struct ck_lfn *lf)
{
    if (!lf->count) return;
    char text[1041];
    ck_long_text (text,lf->raw+lf->expected*26,lf->count*26);
    printf ("Orphaned long file name part \"%s\"\n  Auto-deleting.\n",text);
    ck_lfn_delete (lf);
    lf->count = 0;
}

static void
ck_fragment (struct ck_lfn *lf, fat_byte *p, uint64_t pos)
{
    unsigned seq = p[0]&63;
    fat_byte fragment[26];
    char current[1041], previous[1041];
    memcpy (fragment,p+1,10);
    memcpy (fragment+10,p+14,12);
    memcpy (fragment+22,p+28,4);
    if (!lf->expected) ck_orphan (lf);
    if (lf->count) ck_long_text (previous,lf->raw+lf->expected*26,lf->count*26);
    if (p[0]&64) {
        if (lf->count) {
            ck_long_text (current,fragment,26);
            printf ("A new long file name starts within an old one.\n"
                    "  It could be that the LFN start bit is wrong here\n"
                    "  if \"%s\" seems to match \"%s\".\n  Not auto-correcting this.\n",current,previous);
        }
        lf->count = 0;
        lf->expected = seq;
        lf->checksum = p[13];
    } else if (!lf->count) {
        ck_long_text (current,fragment,26);
        printf ("Long filename fragment \"%s\" found outside a LFN sequence.\n"
                "  (Maybe the start bit is missing on the last fragment)\n"
                "  Not auto-correcting this.\n",current);
        return;
    }
    if (!seq || seq > 20 || seq != lf->expected) {
        printf ("Unexpected long filename sequence number (%u vs. expected %d).\n",
                seq,lf->count ? (int)lf->expected : -1);
        if (lf->count) {
            ck_long_text (current,fragment,26);
            printf ("  It could be that just the number is wrong\n"
                    "  if \"%s\" seems to match \"%s\".\n",current,previous);
        }
        puts ("  Not auto-correcting this.");
        lf->count = 0;
        return;
    }
    if (lf->checksum != p[13])
        printf ("Checksum in long filename part wrong (%02x vs. expected %02x).\n"
                "  Not auto-correcting this.\n",p[13],lf->checksum);
    if (p[12] || fat16 (p+26)) {
        if (p[12]) printf ("Reserved field in VFAT long filename slot is not 0 (but 0x%02x).\nAuto-setting to 0.\n",p[12]);
        if (fat16 (p+26)) printf ("Start cluster field in VFAT long filename slot is not 0 (but 0x%04x).\nAuto-setting to 0.\n",fat16 (p+26));
        p[12] = 0;
        set16 (p+26,0);
        ck_entry (pos,p,1);
    }
    memcpy (lf->raw+26*(seq-1),fragment,26);
    lf->pos[lf->count++] = pos;
    lf->expected = seq-1;
}

static int
ck_long_name (struct ck_lfn *lf, const fat_byte *p, const char *name, char *text)
{
    if (!lf->count) return 0;
    ck_long_text (text,lf->raw+lf->expected*26,lf->count*26);
    if (lf->expected) {
        printf ("Unfinished long file name \"%s\".\n  (Start may have been overwritten by %s)\n"
                "  Not auto-correcting this.\n",text,name);
        lf->count = 0;
        return 0;
    }
    fat_byte sum = 0;
    for (int i = 0; i < 11; ++i) sum = (sum>>1)+(sum<<7)+p[i];
    if (sum != lf->checksum)
        printf ("Wrong checksum for long file name \"%s\".\n"
                "  (Short name %s may have changed without updating the long name)\n"
                "  Not auto-correcting this.\n",text,name);
    return 1;
}

static int
ck_short_name (char name[64], const fat_byte *p)
{
    int bad = *p == ' ' || (p[12]&32);
    fat_byte raw[12];
    unsigned j = 8, k = 11;
    while (j && p[j-1] == ' ') --j;
    while (k > 8 && p[k-1] == ' ') --k;
    memcpy (raw,p,j);
    if (k > 8) {
        raw[j++] = '.';
        memcpy (raw+j,p+8,k-8);
        j += k-8;
    }
    vol_decode (name,raw,j);
    for (int i = 0; i < 11; ++i)
        if (p[i] == 127 || (p[i] < 32 && (i || p[i] != 5)) || strchr ("*?.,;:/\\|+=<>[]\"",p[i])) bad = 1;
    return bad || (ck.strict && strchr (name,' '));
}

/* Mark chains while visiting the directory tree. A repeated cluster
   means that traversal must stop before any automatic reclamation. */
static void
ck_directory (unsigned n, const char *parent, unsigned depth)
{
    /* List the directory before reporting file-chain and short-name
       repairs. Bound memory across all active levels of the tree. */
    struct item {
        struct item *next;
        uint64_t pos;
        fat_byte data[32];
        int rename;
        char name[64], display[];
    } *items = NULL, **tail = &items;
    struct ck_lfn lf = {0};
    if (depth > 64) fat_error (1,"Directory nesting too deep.");
    do {
        if (n) {
            if (n < 2 || n-2 >= vol.count || ck.seen[n-2])
                fat_error (1,"%s: invalid or shared cluster %u",parent,n);
            ck.seen[n-2] = CK_USED;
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
                    ck_orphan (&lf);
                    if (!depth && ck.free_slots < 10000) ck.slots[ck.free_slots++] = pos+i;
                    continue;
                }
                if (p[11] == 15) {
                    ck_fragment (&lf,p,pos+i);
                    continue;
                }
                if (depth && (!memcmp (p,".          ",11) || !memcmp (p,"..         ",11))) {
                    ck_orphan (&lf);
                    continue;
                }
                if (!depth && !memcmp (p,"FSCK",4) && !memcmp (p+8,"REC",3)) {
                    unsigned id = 0;
                    for (int k = 4; k < 8; ++k) id = id*10 + (isdigit (p[k]) ? p[k]-'0' : 10000);
                    if (id < 10000) ck.names[id] = 1;
                }
                char name[64], path[4096], text[1041];
                int bad = ck_short_name (name,p);
                int has_long = ck_long_name (&lf,p,name,text);
                if (snprintf (path,sizeof path,"%s/%s",parent,has_long ? text : name) >= (int)sizeof path)
                    fat_error (1,"Path too long.");
                if (ck.drop && !strcasecmp (ck.drop,path)) {
                    printf ("Dropping %s\n",name);
                    ck.drop = NULL;
                    ck_lfn_delete (&lf);
                    lf.count = 0;
                    p[0] = 229;
                    ck_entry (pos+i,p,1);
                    continue;
                }
                if (ck.list) {
                    if (has_long) printf ("Checking file %s (%s)\n",path,name);
                    else printf ("Checking file %s\n",path);
                }
                const char *display = has_long ? text : name;
                size_t bytes = sizeof (struct item)+strlen (display)+1;
                if (bytes > 64*1024*1024-ck.pending) fat_error (1,"Directory too large.");
                struct item *file = malloc (bytes);
                if (!file) fat_error (1,"Out of memory");
                ck.pending += bytes;
                file->next = NULL;
                file->pos = pos+i;
                file->rename = !(p[11]&8) && bad;
                memcpy (file->data,p,32);
                strcpy (file->name,name);
                strcpy (file->display,display);
                *tail = file;
                tail = &file->next;
                if (file->rename) ck_lfn_delete (&lf);
                lf.count = 0;
            }
        }
        if (!n) break;
        n = ck_next (n);
        if (!n) fat_error (1,"%s: cluster chain ends in a free cluster",parent);
    } while (n < ck_end ());
    ck_orphan (&lf);
    while (items) {
        struct item *file = items;
        items = file->next;
        fat_byte *p = file->data;
        char path[4096], *name = file->name;
        snprintf (path,sizeof path,"%s/%s",parent,file->display);
        if (file->rename) {
            p[12] &= ~32;
            if (ck.renamed >= 10000) fat_error (1,"Too many invalid names.");
            printf ("%s\n  Bad short file name (%s).\n  Auto-renaming it.\n",path,name);
            snprintf (name,sizeof file->name,"FSCK%04u.000",ck.renamed++);
            printf ("  Renamed to %s\n",name);
            memcpy (p,name,8);
            memcpy (p+8,"000",3);
            ck_entry (file->pos,p,1);
            snprintf (path,sizeof path,"%s/%s",parent,name);
        }
        ++ck.files;
        if (p[11]&8) {
            if (!depth) {
                vol.label_pos = file->pos;
                memcpy (vol.label,p,32);
            }
        } else {
            unsigned start = fat16 (p+26);
            if (vol.first) start |= fat16 (p+20)<<16;
            if (!(p[11]&16)) ck_file (p,file->pos,path,start);
            else if (start) ck_directory (start,path,depth+1);
            else {
                printf ("%s\n Start does point to root directory. Deleting dir. \n",path);
                p[0] = 229;
                ck_entry (file->pos,p,1);
            }
        }
        ck.pending -= sizeof *file+strlen (file->display)+1;
        free (file);
    }
}

static int
ck_invalid_label (const fat_byte *label)
{
    if (*label == ' ') return 1;
    for (int i = 0; i < 11; ++i)
        if (label[i] < 32 || label[i] >= 128 || strchr ("*?.,;:/\\|+=<>[]\"",label[i])) return 1;
    return 0;
}

static void
ck_labels (void)
{
    fat_byte *ext = vol.boot+vol.ext, *label = ext+7;
    char root[64], boot[64];
    vol_name (root,vol.label);
    vol_name (boot,label);
    if (ext[2] != 0x29) boot[0] = 0;
    int invalid = ext[2] != 0x29 || ck_invalid_label (label);
    if (vol.label_pos && ck_invalid_label (vol.label)) {
        printf ("Volume label '%s' stored in root directory is not valid.\n  Auto-removing label.\n",root);
        vol.label[0] = 229;
        vol.label[11] = 0;
        ck_entry (vol.label_pos,vol.label,1);
        vol_extend ();
        memcpy (label,FAT_NONE,11);
        ck.boot_changed = 1;
    } else if (vol.label_pos && ck.upper && strpbrk (root,"abcdefghijklmnopqrstuvwxyz")) {
        printf ("Volume label '%s' stored in root directory contains lowercase characters.\n"
                "  Auto-changing lowercase characters to uppercase\n",root);
        for (int i = 0; i < 11; ++i) vol.label[i] = toupper (vol.label[i]);
        vol_extend ();
        memcpy (label,vol.label,11);
        ck_entry (vol.label_pos,vol.label,1);
        ck.boot_changed = 1;
    } else if (vol.label_pos && strcmp (boot,root)) {
        if (!invalid && !memcmp (label,FAT_NONE,11))
            printf ("There is no label in boot sector, but there is volume label '%s' stored in root directory\n",root);
        else
            printf ("Volume label '%s' stored in root directory and label '%s' stored in boot sector and different.\n",root,boot);
        puts ("  Auto-copying volume label from root directory to boot sector.");
        vol_extend ();
        memcpy (label,vol.label,11);
        ck.boot_changed = 1;
    } else if (!vol.label_pos && (invalid || memcmp (label,FAT_NONE,11))) {
        if (invalid) printf ("Label '%s' stored in boot sector is not valid.\n",boot);
        else printf ("Label in boot sector is '%s', but there is no volume label in root directory.\n",boot);
        if (!ck.mode && invalid) {
            printf ("1) Remove invalid label from boot sector\n2) Enter new label\n[12?q]? ");
            fflush (stdout);
            if (getchar () != '1') _exit (1);
        } else puts ("  Auto-removing label from boot sector.");
        vol_extend ();
        memcpy (label,FAT_NONE,11);
        ck.boot_changed = 1;
    }
}

static void
ck_dirty (void)
{
    fat_byte *ext = vol.boot+vol.ext;
    unsigned clean = vol.bits == 32 ? 0x8000000 : vol.bits == 16 ? 0x8000 : 0;
    if (((ext[1]&1) && !ck.clear_dirty) || (clean && !(ck_next (1)&clean))) {
        puts ("Dirty bit is set. Fs was not properly unmounted and some data may be corrupt.");
        if (!ck.mode) {
            printf ("1) Remove dirty bit\n2) No action\n[12?q]? ");
            fflush (stdout);
            if (getchar () != '1') _exit (1);
        } else puts (" Automatically removing dirty bit.");
        if (ext[1]&1) ck.clear_dirty = 1;
        if (clean && !(ck_next (1)&clean)) {
            fat_set (vol.table,vol.bits,1,ck_next (1)|clean);
            ck.table_changed = 1;
        }
    }
}

static void
ck_pass (void)
{
    ck.files = ck.used = ck.free_slots = 0;
    vol.label_pos = 0;
    memset (ck.seen,0,vol.count);
    if (ck.list && vol.first) puts ("Checking file /");
    if (vol.first == 1 || vol.first > vol.count+1) {
        if (vol.first == 1) {
            puts ("/\n  Bad start cluster 1. Truncating file.");
            fat_error (1,"Bad FAT32 root directory! (bad start cluster 1)\n");
        }
        printf ("/\n  Start cluster beyond limit (%u > %u). Truncating file.\n",vol.first,vol.count+1);
        fat_error (1,"Bad FAT32 root directory! (start cluster beyond limit: %u > %u)\n",vol.first,vol.count+1);
    }
    if (vol.first && (!ck_next (vol.first) || ck_next (vol.first) == ck_end ()-1)) {
        printf ("/\n  Contains a %s cluster (%u). Assuming EOF.\n",ck_next (vol.first) ? "bad" : "free",vol.first);
        fat_error (1,"FAT32 root dir starts with a bad cluster!");
    }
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
        if (ck.seen[n-2] == CK_TRUNCATED) {
            fat_set (vol.table,vol.bits,n,0);
            ck.table_changed = 1;
            continue;
        }
        if (ck.seen[n-2] || v == ck_end ()-1) { ++ck.used; ck.seen[n-2] = CK_USED; }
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
    ck_dirty ();
    if (vol.info) {
        if (vol.verbose) puts ("Checking free cluster summary.");
        unsigned count = fat32 (vol.summary+488), actual = vol.count-ck.used;
        if (count == UINT32_MAX) {
            printf ("Free cluster summary uninitialized (should be %u)\n",actual);
            if (ck.mode == 2) {
                puts ("  Auto-setting.");
                set32 (vol.summary+488,actual);
                vol.summary_changed = 1;
            }
        } else if (count != actual) {
            printf ("Free cluster summary wrong (%u vs. really %u)\n  Auto-correcting.\n",count,actual);
            set32 (vol.summary+488,actual);
            vol.summary_changed = 1;
        }
    }
}

static void
ck_finish (void)
{
    ck.changed |= ck.clear_dirty | ck.boot_changed | ck.table_changed | vol.summary_changed;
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
        /* The mount flag belongs to the live volume. Clearing it does
           not synchronize unrelated differences with the backup. */
        if (ck.clear_dirty) {
            fat_byte flags = vol.boot[vol.ext+1]&~1;
            fat_write (vol.fd,vol.ext+1,&flags,1);
        }
        if (ck.table_changed)
            for (unsigned i = 0; i < vol.copies; ++i)
                fat_write (vol.fd,((uint64_t)i*vol.length+vol.reserved)*vol.ss,vol.table,vol.table_size);
        if (vol.summary_changed) fat_write (vol.fd,(uint64_t)vol.info*vol.ss,vol.summary,512);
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
    vol_info ();
    if (vol.verbose) ck_report ();
    if (ck.boot) ck_finish ();

    ck.seen = calloc (vol.count,1);
    if (!ck.seen) fat_error (1,"Out of memory");
    if (ck.verify) puts ("Starting check/repair pass.");
    ck_tables ();
    for (unsigned n = 2; n-2 < vol.count; ++n) {
        unsigned next = ck_next (n);
        if (next == 1 || (next > vol.count+1 && next < ck_end ()-1)) {
            if (next == 1) printf ("Cluster %u out of range (1). Setting to EOF.\n",n-2);
            else printf ("Cluster %u out of range (%u > %u). Setting to EOF.\n",n-2,next,vol.count+1);
            fat_set (vol.table,vol.bits,n,ck_end ());
            ck.table_changed = 1;
        }
    }
    ck_pass ();
    if (ck.verify) {
        puts ("Starting verification pass.");
        ck_pass ();
    }
    if (ck.drop) printf ("Warning: did not drop file %s\n",ck.drop+1);
    if (ck.recover) printf ("Warning: did not undelete file %s\n",ck.recover+1);
    ck_finish ();
}
