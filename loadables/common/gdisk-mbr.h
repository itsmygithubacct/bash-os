/* SPDX-License-Identifier: MIT */
/* MBR editor shared by FixParts and the gdisk conversion menu. */
#ifndef BOS_GDISK_MBR_H
#define BOS_GDISK_MBR_H
/* Keep the proposed status separate from partition numbering until write. */
enum { PRIMARY = 1, LOGICAL, OMITTED };
static const char *const status_name[] = { "", "primary", "logical", "omitted" };

static int
can_logical (int i)
{
    struct dl_part *p = disk.part + i;
    if (p->start < 2)
        return 0;
    for (int j = 0; j < disk.slots; j++) {
        struct dl_part *q = disk.part + j;
        if (j != i && q->used && q->used != OMITTED && q->start + q->size == p->start)
            return 0;
    }
    return 1;
}

static int
write_mbr (void)
{
    struct dl_part result[DL_DOS_SLOTS] = { 0 };
    int ext = -1, log = 0;
    uint64_t start = UINT64_MAX, end = 0;
    for (int i = 0; i < disk.slots; i++) {
        struct dl_part p = disk.part[i];
        if (!p.used || p.used == OMITTED)
            continue;
        if (!p.size || !p.start || p.start + p.size > disk.sectors || p.start + p.size - 1 > UINT32_MAX)
            return 0;
        if (p.used == PRIMARY) {
            int pos = i < 4 ? i : 0;
            while (pos < 4 && result[pos].used) pos++;
            if (pos == 4) return 0;
            result[pos] = p;
        } else {
            if (!can_logical (i) || log >= DL_LOGICALS) return 0;
            p.ebr = p.start - 1;
            p.sector = NULL;
            p.where = 0;
            if (p.ebr < start) start = p.ebr;
            if (p.start + p.size > end) end = p.start + p.size;
            result[4 + log++] = p;
        }
    }
    if (log) {
        ext = 0;
        while (ext < 4 && result[ext].used) ext++;
        if (ext == 4)
            return 0;
        qsort (result + 4, (size_t) log, sizeof *result, sort_part);
        result[ext] = (struct dl_part) { .used = 1, .type = 0x0f, .start = start, .size = end - start };
    }
    for (int i = 0; i < DL_DOS_SLOTS; i++) {
        struct dl_part *p = result + i;
        if (!p->used || dl_is_extended (p->type))
            continue;
        if (i < 4 && log && p->start < end && p->start + p->size > start)
            return 0;
        for (int j = 0; j < i; j++) {
            struct dl_part *q = result + j;
            if (q->used && !dl_is_extended (q->type) && p->start < q->start + q->size && q->start < p->start + p->size)
                return 0;
        }
    }
    if (!writable ())
        return 0;
    disk.ext = ext;
    disk.logicals = log;
    memcpy (disk.part, result, sizeof result);
    if (dl_commit (&disk))
        return 0;
    return 1;
}

static int
edit_mbr (int converting)
{
    int first = 1;
    for (;;) {
        int c = tolower ((unsigned char) *ask ("\nMBR command (? for help): "));
        if (c == 'q') {
            if (confirm ("This will abandon your changes. Are you sure? (Y/N): "))
                return 0;
        } else if (c == 'p') {
            if (first)
                puts ("\n** NOTE: Partition numbers do NOT indicate final primary/logical status,\n"
                      "** unlike in most MBR partitioning tools!\n\a\n"
                      "** Extended partitions are not displayed, but will be generated as required.");
            first = 0;
            mbr_heading (1);
            for (int i = 0; i < disk.slots; i++) {
                struct dl_part *p = disk.part + i;
                if (p->used)
                    mbr_line (i + 1, p->boot, p->start, p->start + p->size - 1,
                              status_name[p->used], can_logical (i), 1, p->type);
            }
        } else if (c == 'w' && converting) {
            int count = 0;
            for (int i = 0; i < disk.slots; i++)
                if (disk.part[i].used && disk.part[i].used != OMITTED)
                    count++;
            printf ("\nConverted %d partitions. ", count);
            return confirm ("Finalize and exit? (Y/N): ");
        } else if (c == 'w') {
            if (confirm ("\nFinal checks complete. About to write MBR data. THIS WILL OVERWRITE EXISTING\n"
                         "PARTITIONS!!\n\nDo you want to proceed? (Y/N): ")) {
                if (!write_mbr ()) {
                    fprintf (stderr, "Unable to write MBR data!\n");
                    finish (1);
                }
                puts ("Done writing data!");
                reread ();
                return 1;
            }
        } else if (c == 's')
            qsort (disk.part, (size_t) disk.slots, sizeof *disk.part, sort_part);
        else if (c == 'c')
            memset (disk.mbr + 446, 0, 64);
        else if (c && strchr ("alort", c)) {
            const char *prompt = c == 'a' ? "Toggle active flag for partition: " :
                c == 't' ? "Partition to change type code: " : c == 'l' ? "Partition to set as logical: " :
                c == 'r' ? "Partition to set as primary: " : "Partition to omit: ";
            int n = number (ask (prompt));
            struct dl_part *p = slot (n);
            if (!p || !p->used) continue;
            if (c == 'a') p->boot ^= 128;
            if (c == 't') {
                unsigned long type = strtoul (ask ("Enter an MBR hex code: "), NULL, 16);
                if (type && type < 256 && !dl_is_extended ((int) type))
                    p->type = (uint8_t) type;
            }
            if (c == 'o') p->used = OMITTED;
            if (c == 'r') p->used = PRIMARY;
            if (c == 'l') {
                if (can_logical (n - 1)) p->used = LOGICAL;
                else fprintf (stderr, "Specified change is not legal! Aborting change!\n");
            }
        } else
            puts ("a  toggle boot flag    c  refresh CHS    l  logical    o  omit\n"
                  "p  print    q  quit    r  primary    s  sort    t  set type    w  write");
    }
}
#endif
