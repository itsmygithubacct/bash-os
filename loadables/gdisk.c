/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"
#include "run-apart.h"
#include "gdisk-core.h"
#include "gdisk-mbr.h"

static int
choose_part (void)
{
    int low = 0, high = 0;
    for (int i = 1; i <= disk.slots; i++)
        if (slot (i)->used) {
            if (!low) low = i;
            high = i;
        }
    if (!low)
        puts ("No partitions");
    else if (low == high)
        printf ("Using %d\n", low);
    else {
        for (;;) {
            printf ("Partition number (%d-%d): ", low, high);
            int n = number (ask (""));
            if (n < low || n > high) {
                puts ("Value out of range");
                continue;
            }
            if (!slot (n)->used) {
                printf ("Partition #%d does not exist.\n", n);
                return 0;
            }
            return n;
        }
    }
    return low;
}

static void
search_types (void)
{
    char *pattern = ask ("Type search string, or <Enter> to show all codes: ");
    char *query = savestring (pattern);
    int count = 0;
    for (int i = 0; gd_types[i].guid; i++) {
        const char *name = gd_types[i].name;
        if (!strcasestr (name, query))
            continue;
        printf ("%04x %-34.34s%s", gd_types[i].code, name, ++count % 2 ? "  " : "\n");
        if (!(count % 42) && tolower ((unsigned char) *ask ("Press the <Enter> key to see more codes, q to quit: ")) == 'q')
            break;
    }
    putchar ('\n');
    free (query);
}

static void
choose_type (struct dl_part *p)
{
    char name[160];
    const struct gd_type *old = part_type (p);
    int automatic = !*ds_name (p, name) || !strcmp (old->name, name);
    printf ("Current type is %04X (%s)\n", old->code, old->name);
    for (;;) {
        printf ("Hex code or GUID (L to show codes, Enter = %04X): ", old->code);
        char *s = ask ("");
        if (!strcasecmp (s, "L"))
            search_types ();
        else if (!*s || set_type (p, s))
            break;
    }
    if (automatic)
        rename_part (p, part_type (p)->name);
    printf ("Changed type of partition to '%s'\n", part_type (p)->name);
}

static void
interactive_new (void)
{
    int n, next = first_unused ();
    struct space s = room (0), gap;
    if (!s.count || next > disk.slots) {
        puts ("No free sectors available");
        return;
    }
    for (;;) {
        printf ("Partition number (%d-%d, default %d): ", next, disk.slots, next);
        char *answer = ask ("");
        n = *answer ? number (answer) : next;
        if (n < next || !slot (n))
            puts ("Value out of range");
        else if (slot (n)->used)
            printf ("partition %d is in use.\n", n);
        else
            break;
    }
    uint64_t first, last;
    do {
        printf ("First sector (" U64 "-" U64 ", default = " U64 ") or {+-}size{KMGTP}: ",
                disk.first, disk.last, s.aligned);
        first = sector_input (ask (""), s.aligned, s.aligned, s.last, 0);
        gap = room (first);
    } while (!first || !gap.largest);
    uint64_t end = dl_down (&disk, gap.last + 1);
    if (end <= first)
        end = gap.last + 1;
    do {
        printf ("Last sector (" U64 "-" U64 ", default = " U64 ") or {+-}size{KMGTP}: ",
                first, gap.last, end - 1);
        last = sector_input (ask (""), end - 1, first, gap.last, 1);
    } while (last < first || last > gap.last);
    char a[32], b[32];
    snprintf (a, sizeof a, U64, first);
    snprintf (b, sizeof b, U64, last);
    if (create_part (n, a, b))
        choose_type (slot (n));
}

static void
move_array (int secondary)
{
    uint64_t length = dl_gpt_sectors (&disk, (unsigned) disk.slots);
    uint64_t low = 2, high = disk.backup - length;
    uint64_t current = secondary ? disk.last + 1 : dl_le64 (disk.header + 72);
    for (int i = 0; i < disk.slots; i++) {
        struct dl_part *p = disk.part + i;
        if (!p->used) continue;
        if (secondary && p->start + p->size > low)
            low = p->start + p->size;
        if (!secondary && p->start >= length && p->start - length < high)
            high = p->start - length;
    }
    printf ("Currently, %s partition table begins at sector " U64 " and ends at%ssector " U64 "\n",
            secondary ? "backup" : "main", current, secondary ? "\n" : " ", current + length - 1);
    for (;;) {
        uint64_t def = secondary ? high : low;
        printf ("Enter new starting location (" U64 " to " U64 "; default is " U64 "; 1 to abort): ", low, high, def);
        char *s = ask ("");
        uint64_t at = *s ? strtoull (s, NULL, 10) : def;
        if (at == 1) {
            puts ("Aborting change!");
            return;
        }
        if (at < low || at > high) {
            puts ("Value out of range");
            continue;
        }
        if (secondary)
            disk.last = at - 1;
        else {
            dl_put (disk.header + 72, at, 8);
            disk.first = at + length;
        }
        return;
    }
}

static void
convert_to_mbr (void)
{
    if (!valid_layout ())
        return;
    struct dl_disk gpt = disk;
    struct dl_part proposal[DL_DOS_SLOTS] = { 0 };
    int count = 0;
    for (int i = 0; i < disk.slots; i++) {
        struct dl_part *p = disk.part + i;
        if (!p->used)
            continue;
        if (count == DL_DOS_SLOTS || p->start + p->size - 1 > UINT32_MAX) {
            puts ("Unable to fit all partitions in an MBR!");
            return;
        }
        proposal[count] = *p;
        proposal[count].type = (uint8_t) (part_type (p)->code >> 8);
        count++;
    }
    disk.label = DL_DOS;
    disk.part = proposal;
    disk.slots = DL_DOS_SLOTS;
    disk.mbr = xmalloc (disk.sector);
    memcpy (disk.mbr, gpt.mbr, disk.sector);
    memset (disk.mbr + 446, 0, 64);
    if (count > 4)
        for (int i = 3; i < count; i++)
            proposal[i].used = can_logical (i) && proposal[i].start > disk.first ? LOGICAL : OMITTED;
    int save = edit_mbr (1);
    if (save) {
        if (!write_mbr ())
            finish (1);
        gpt.fd = disk.fd;
    }
    free (disk.mbr);
    disk = gpt;
    if (save)
        finish (zap (0, 0) ? 0 : 1);
    protect ();
    puts ("Note: New protective MBR created\n");
}

static void
recover_copy (int c)
{
    int array = c == 'c' || c == 'e', secondary = c == 'b' || c == 'c';
    if (array && !confirm ("Warning! This will probably do weird things if you've converted an MBR to\n"
                           "GPT form and haven't yet saved the GPT! Proceed? (Y/N): "))
        return;
    unsigned char *entries, *h = dl_read_header (&disk, secondary ? disk.backup : 1, &entries);
    if (!h || dl_le32 (h + 80) != (unsigned) disk.slots) {
        fprintf (stderr, "Unable to read partition data!\n");
    } else if (array) {
        memset (disk.part, 0, (size_t) disk.slots * sizeof *disk.part);
        unpack_entries (entries, (unsigned) disk.slots);
        fault = GOOD;
    } else {
        memcpy (disk.gpt_id, h + 56, 16);
        disk.first = dl_le64 (h + 40);
        disk.last = dl_le64 (h + 48);
        if (!secondary)
            dl_put (disk.header + 72, dl_le64 (h + 72), 8);
    }
    free (entries);
    free (h);
}

static void
interactive_hybrid (void)
{
    puts ("\nWARNING! Hybrid MBRs are flaky and dangerous! If you decide not to use one,\n"
          "just hit the Enter key at the below prompt and your MBR partition table will\nbe untouched.\n");
    char *s = ask ("\aType from one to three GPT partition numbers, separated by spaces, to be\n"
                   "added to the hybrid MBR, in sequence: ");
    int nums[3], count = 0;
    uint64_t first = disk.sectors, end = 0;
    while (s && *s) {
        char *word = strsep (&s, " \t");
        if (!*word) continue;
        int n = number (word);
        struct dl_part *p = slot (n);
        if (!p || !p->used || count == 3 || p->start + p->size - 1 > UINT32_MAX)
            return;
        for (int i = 0; i < count; i++)
            if (nums[i] == n) return;
        nums[count++] = n;
        if (first > p->start) first = p->start;
        if (end < p->start + p->size) end = p->start + p->size;
    }
    if (!count)
        return;
    int ee = confirm ("Place EFI GPT (0xEE) partition first in MBR (good for GRUB)? (Y/N): ");
    unsigned char entries[64] = { 0 };
    dl_put_entry (entries + (ee ? 0 : count * 16), 0, 1, first - 1, 238, 0);
    for (int i = 0; i < count; i++) {
        struct dl_part *p = slot (nums[i]);
        unsigned type = part_type (p)->code >> 8;
        printf ("\nCreating entry for GPT partition #%d (MBR partition #%d)\n"
                "Enter an MBR hex code (default %02X): ", nums[i], i + ee + 1, type);
        char *code = ask ("");
        if (*code) type = (unsigned) strtoul (code, NULL, 16);
        int active = confirm ("Set the bootable flag? (Y/N): ");
        dl_put_entry (entries + 16 * (i + ee), 0, p->start, p->size, (int) type, active ? 128 : 0);
    }
    if (count < 3 && end < disk.sectors &&
        confirm ("\nUnused partition space(s) found. Use one to protect more partitions? (Y/N): ")) {
        char *code = ask ("Note: Default is 0xEE, but this may confuse Mac OS X.\nEnter an MBR hex code (default EE): ");
        uint64_t size = disk.sectors - end;
        dl_put_entry (entries + 48, 0, end, size > UINT32_MAX ? UINT32_MAX : size,
                      *code ? (int) strtoul (code, NULL, 16) : 238, 0);
    }
    memcpy (disk.mbr + 446, entries, 64);
    hybrid = 1;
}

static const char *
attribute_name (int bit)
{
    static char unknown[40];
    if (attr_names[bit])
        return attr_names[bit];
    snprintf (unknown, sizeof unknown, "Undefined bit #%d", bit);
    return unknown;
}

static void
edit_bits (struct dl_part *p)
{
    puts ("Known attributes are:");
    for (int i = 0; i < 64; i++)
        if (attr_names[i])
            printf ("%d: %s\n", i, attr_names[i]);
    putchar ('\n');
    for (;;) {
        printf ("Attribute value is %016" PRIX64 ". Set fields are:\n", p->attrs);
        if (!p->attrs)
            puts ("  No fields set");
        for (int i = 0; i < 64; i++)
            if ((p->attrs >> i) & 1)
                printf ("%d (%s)\n", i, attribute_name (i));
        char *s = ask ("\nToggle which attribute field (0-63, 64 or <Enter> to exit): ");
        int bit = number (s);
        if (!*s || bit < 0 || bit >= 64)
            break;
        p->attrs ^= UINT64_C (1) << bit;
        printf ("Have %s the '%s' attribute.\n", (p->attrs >> bit) & 1 ? "enabled" : "disabled", attribute_name (bit));
    }
}

static void
expert (int c)
{
    char buf[37];
    int n;
    struct dl_part *p;
    switch (c) {
    case 'a': if ((p = slot (choose_part ()))) edit_bits (p); break;
    case 'c':
        if ((p = slot (choose_part ()))) {
            read_id (ask ("Enter the partition's new unique GUID ('R' to randomize): "), p->uuid);
            printf ("New GUID is %s\n", dl_guid_text (p->uuid, buf));
        }
        break;
    case 'd': printf ("Partitions will begin on " U64 "-sector boundaries.\n", disk.grain); break;
    case 'e': puts ("Relocating backup data structures to the end of the disk"); relocate (); break;
    case 'b':
        if ((p = slot (choose_part ()))) {
            struct dl_part swapped = *p;
            char text[160];
            for (int i = 0; i < 36; i++)
                swapped.name[i] = (uint16_t) ((p->name[i] >> 8) | (p->name[i] << 8));
            printf ("Current name is: %s\n", ds_name (p, text));
            printf ("Byte-swapped name is: %s\n", ds_name (&swapped, text));
            if (confirm ("Do you want to byte-swap the name? (Y/N): "))
                *p = swapped;
        }
        break;
    case 'f':
        dl_guid_new (disk.gpt_id);
        for (int i = 0; i < disk.slots; i++)
            if (disk.part[i].used)
                dl_guid_new (disk.part[i].uuid);
        break;
    case 'i':
        n = choose_part ();
        if (n) info (n);
        break;
    case 'h':
        for (int i = 0; i < 4; i++) {
            unsigned char *e = disk.mbr + 446 + 16 * i;
            if (e[4])
                dl_put_entry (e, 0, dl_le32 (e + 8), dl_le32 (e + 12), e[4], e[0]);
        }
        break;
    case 'g':
        read_id (ask ("Enter the disk's unique GUID ('R' to randomize): "), disk.gpt_id);
        printf ("The new disk GUID is %s\n", dl_guid_text (disk.gpt_id, buf));
        break;
    case 'j': case 'k': move_array (c == 'k'); break;
    case 'l':
        printf ("Enter the sector alignment value (1-65536, default = " U64 "): ", disk.grain);
        n = number (ask (""));
        if (n > 0 && n <= 65536)
            disk.grain = (unsigned) n;
        break;
    case 'n': protect (); break;
    case 's':
        printf ("Current partition table size is %d.\nEnter new size (4 up, default %d): ", disk.slots, disk.slots);
        n = number (ask (""));
        if (n && !resize_table (n))
            puts ("Unable to resize partition table!");
        break;
    case 't':
        if ((p = slot (choose_part ()))) {
            printf ("New partition number (1-%d, default %d): ", disk.slots, first_unused ());
            char *s = ask ("");
            struct dl_part *q = slot (*s ? number (s) : first_unused ());
            if (q) {
                struct dl_part tmp = *q;
                *q = *p;
                *p = tmp;
            }
        }
        break;
    case 'u': {
        char *to = ask ("Type device filename, or press <Enter> to exit: ");
        if (*to)
            replicate (to);
        break;
    }
    case 'z':
        printf ("\a\aAbout to wipe out GPT on %s. ", disk.path);
        if (confirm ("Proceed? (Y/N): ")) {
            if (!zap (0, 0)) finish (1);
            if (confirm ("Blank out MBR? (Y/N): ")) {
                memset (disk.mbr, 0, disk.sector);
                if (dl_write (&disk, 0, disk.mbr, disk.sector) || fsync (disk.fd))
                    finish (1);
            }
            finish (0);
        }
        break;
    default:
        puts ("a  attributes    c  partition GUID    d  alignment    e  relocate backup\n"
              "f  randomize GUIDs    h  recalculate CHS    g  disk GUID    l  set alignment    m  main menu\n"
              "n  protective MBR    o  inspect MBR    s  resize table    t  exchange entries\n"
              "p  print    q  quit    v  verify    w  write    z  erase GPT");
    }
}

static void
gdisk_main (int argc, char **argv)
{
    bos_pipe_as_given ();
    puts ("GPT fdisk (gdisk) version 1.0.10\n");
    int list = argc == 3 && (!strcmp (argv[1], "-l") || !strcmp (argv[2], "-l"));
    if (argc > 2 && !list) {
        fflush (stdout);
        fprintf (stderr, "Usage: gdisk [-l] device_file\n");
        finish (1);
    }
    const char *path = argc == 1 ? device_prompt () : argv[list && !strcmp (argv[1], "-l") ? 2 : 1];
    if (!read_disk (path, 1))
        finish (list);
    if (list) {
        show_table ();
        return;
    }
    int menu = 0;
    for (;;) {
        const char *prompt = menu == 'x' ? "\nExpert command (? for help): " :
            menu == 'r' ? "\nRecovery/transformation command (? for help): " : "\nCommand (? for help): ";
        int c = tolower ((unsigned char) *ask (prompt));
        if (c == 'q') return;
        if (c == 'x' || c == 'r') menu = c;
        else if (c == 'm' && menu) menu = 0;
        else if (c == 'p') show_table ();
        else if (c == 'v') verify ();
        else if (c == 'o' && menu) show_mbr ();
        else if (c == 'w') {
            if (!confirm ("\nFinal checks complete. About to write GPT data. THIS WILL OVERWRITE EXISTING\n"
                          "PARTITIONS!!\n\nDo you want to proceed? (Y/N): ")) {
                puts ("Aborting write of new partition table.");
                continue;
            }
            printf ("OK; writing new GUID partition table (GPT) to %s.\n", path);
            finish (commit_table () ? 0 : 1);
        } else if (menu == 'x')
            expert (c);
        else if (menu == 'r') {
            if (c == 'l') restore (ask ("Enter backup filename to load: "));
            else if (c == 'i') {
                int n = choose_part ();
                if (n) info (n);
            } else if (c == 't') {
                struct dl_part *p = slot (choose_part ());
                if (p) {
                    unsigned code = part_type (p)->code;
                    if (code == 0xa500 || code == 0xa600 || code == 0xa900 ||
                        confirm ("Specified partition doesn't have a disklabel partition type code.\nContinue anyway? (Y/N): "))
                        transform_bsd (p);
                }
            } else if (c == 'g') convert_to_mbr ();
            else if (c == 'h') interactive_hybrid ();
            else if (c && strchr ("bcde", c)) recover_copy (c);
            else puts ("b/c  recover secondary copy    d/e  recover primary copy    g  convert to MBR\n"
                       "h  hybrid MBR    i  details    l  load backup    m  main menu    o  inspect MBR\n"
                       "p  print    q  quit    v  verify    w  write    x  expert menu");
        } else if (c == 'n') interactive_new ();
        else if (c == 'l') search_types ();
        else if (c == 'o') {
            if (confirm ("This option deletes all partitions and creates a new protective MBR.\nProceed? (Y/N): "))
                fresh ();
        } else if (c && strchr ("cdti", c)) {
            int n = choose_part ();
            struct dl_part *p = slot (n);
            if (!p) continue;
            if (c == 'i') info (n);
            if (c == 't') choose_type (p);
            if (c == 'd') delete_part (p);
            if (c == 'c') rename_part (p, ask ("Enter name: "));
        } else if (c == 'b') backup (ask ("Enter backup filename to save: "));
        else if (c == 's') {
            qsort (disk.part, (size_t) disk.slots, sizeof *disk.part, sort_part);
            puts ("You may need to edit /etc/fstab and/or your boot loader configuration!");
        } else
            puts ("b  save backup    c  rename    d  delete    i  details    l  type list\n"
                  "n  add entry    o  start over    p  print    q  quit    r  recovery menu\n"
                  "s  sort    t  type    v  verify    w  write    x  expert menu");
    }
}

int
gdisk_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, gdisk_main);
}

char *gdisk_doc[] = { "Inspect and edit a GUID partition table interactively.", NULL };
struct builtin gdisk_struct = {
    "gdisk", gdisk_builtin, BUILTIN_ENABLED, gdisk_doc, "gdisk [-l] device_file", 0
};
