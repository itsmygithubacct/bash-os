/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"
#include "run-apart.h"
#include "gdisk-core.h"

static const struct gd_option {
    char key;
    const char *name, *value, *description;
} gd_options[] = {
    { 'A', "attributes", "list|[partnum:show|or|nand|xor|=|set|clear|toggle|get[:bitnum|hexbitmask]]", "Read or modify attribute bits" },
    { 'a', "set-alignment", "value", "Choose the alignment in sectors" },
    { 'b', "backup", "file", "Save a copy of the table" },
    { 'B', "byte-swap-name", "partnum", "Reverse the bytes in each name character" },
    { 'c', "change-name", "partnum:name", "Assign a partition label" },
    { 'C', "recompute-chs", "", "Refresh MBR geometry fields" },
    { 'd', "delete", "partnum", "Remove an entry" },
    { 'D', "display-alignment", "", "Report the current alignment" },
    { 'e', "move-second-header", "", "Relocate the alternate GPT to the end" },
    { 'E', "end-of-largest", "", "Report the final sector of the largest gap" },
    { 'f', "first-in-largest", "", "Report the beginning of the largest gap" },
    { 'F', "first-aligned-in-largest", "", "Report its first aligned sector" },
    { 'g', "mbrtogpt", "", "Allow writing a converted DOS table" },
    { 'G', "randomize-guids", "", "Generate fresh identifiers" },
    { 'h', "hybrid", "partnum[:partnum...][:EE]", "Mirror selected entries in the protective MBR" },
    { 'i', "info", "partnum", "Describe one entry" },
    { 'I', "align-end", "", "Round ends down to a sector boundary" },
    { 'j', "move-main-table", "sector", "Relocate the primary array" },
    { 'k', "move-backup-table", "sector", "Relocate the secondary array" },
    { 'l', "load-backup", "file", "Restore a saved table" },
    { 'L', "list-types", "", "Enumerate partition identifiers" },
    { 'm', "gpttombr", "partnum[:partnum...]", "Replace GPT with selected MBR entries" },
    { 'n', "new", "partnum:start:end", "Allocate a range of sectors" },
    { 'N', "largest-new", "partnum", "Use the largest gap" },
    { 'o', "clear", "", "Start with an empty GPT" },
    { 'O', "print-mbr", "", "Show legacy entries" },
    { 'p', "print", "", "Show GPT entries" },
    { 'P', "pretend", "", "Skip committing edits to the target" },
    { 'r', "transpose", "partnum:partnum", "Exchange entry numbers" },
    { 'R', "replicate", "device_filename", "Copy this layout to another disk" },
    { 's', "sort", "", "Renumber in sector order" },
    { 'S', "resize-table", "numparts", "Choose the number of entries" },
    { 't', "typecode", "partnum:{hexcode|GUID}", "Assign a type identifier" },
    { 'T', "transform-bsd", "partnum", "Expand a BSD label into GPT entries" },
    { 'u', "partition-guid", "partnum:guid", "Assign an entry identifier" },
    { 'U', "disk-guid", "guid", "Assign the disk identifier" },
    { 'v', "verify", "", "Check layout and alignment" },
    { 'V', "version", "", "Print the program release" },
    { 'z', "zap", "", "Erase GPT metadata" },
    { 'Z', "zap-all", "", "Erase both GPT and MBR metadata" },
    { '?', "help", "", "Describe these switches" },
    { ':', "usage", "", "Summarize the syntax" },
};

static const char usage_text[] =
    "Usage: sgdisk [-CDeEfFgGILoOpPsvVzZ?]\n"
    "        [-A|--attributes=list|[partnum:show|or|nand|xor|=|set|clear|toggle|get[:bitnum|hexbitmask]]]\n"
    "        [-a|--set-alignment=value] [-b|--backup=file]\n"
    "        [-B|--byte-swap-name=partnum] [-c|--change-name=partnum:name]\n"
    "        [-C|--recompute-chs] [-d|--delete=partnum] [-D|--display-alignment]\n"
    "        [-e|--move-second-header] [-E|--end-of-largest]\n"
    "        [-f|--first-in-largest] [-F|--first-aligned-in-largest]\n"
    "        [-g|--mbrtogpt] [-G|--randomize-guids]\n"
    "        [-h|--hybrid=partnum[:partnum...][:EE]] [-i|--info=partnum]\n"
    "        [-I|--align-end] [-j|--move-main-table=sector]\n"
    "        [-k|--move-backup-table=sector] [-l|--load-backup=file]\n"
    "        [-L|--list-types] [-m|--gpttombr=partnum[:partnum...]]\n"
    "        [-n|--new=partnum:start:end] [-N|--largest-new=partnum] [-o|--clear]\n"
    "        [-O|--print-mbr] [-p|--print] [-P|--pretend]\n"
    "        [-r|--transpose=partnum:partnum] [-R|--replicate=device_filename]\n"
    "        [-s|--sort] [-S|--resize-table=numparts]\n"
    "        [-t|--typecode=partnum:{hexcode|GUID}] [-T|--transform-bsd=partnum]\n"
    "        [-u|--partition-guid=partnum:guid] [-U|--disk-guid=guid]\n"
    "        [-v|--verify] [-V|--version] [-z|--zap] [-Z|--zap-all] [-?|--help]\n"
    "        [--usage]  [OPTION...] <device>\n"
    ;

#define GD_OPTIONS (sizeof gd_options / sizeof *gd_options)
struct operation { char key; char *arg; };
static int pretend, changed, erase, last_new;

static void
option_help (void)
{
    puts ("Usage: sgdisk  [OPTION...] <device>");
    for (size_t i = 0; i < GD_OPTIONS; i++) {
        const struct gd_option *o = gd_options + i;
        if (o->key != ':')
            printf ("  -%c, ", o->key);
        else
            printf ("      ");
        printf ("--%s%s%s  %s\n", o->name, *o->value ? "=" : "", o->value, o->description);
    }
}

/* Debian uses popt, with exact long names. Keep repeated options in
   order, but recognize pretend before doing any I/O. */
static const char *
options (int argc, char **argv, struct operation **ops, size_t *count)
{
    const char *path = NULL;
    int end = 0;
    size_t cap = 0;
    for (int i = 1; i < argc; i++) {
        char *s = argv[i];
        if (end || s[0] != '-' || !s[1]) {
            if (!path)
                path = s;
            continue;
        }
        if (!strcmp (s, "--")) {
            end = 1;
            continue;
        }
        int longopt = *++s == '-';
        s += longopt;
        while (*s) {
            size_t len = longopt ? strcspn (s, "=") : 1;
            const struct gd_option *o = NULL;
            for (size_t k = 0; k < GD_OPTIONS; k++) {
                const struct gd_option *t = gd_options + k;
                if (longopt ? strlen (t->name) == len && !memcmp (t->name, s, len) : t->key == *s) {
                    o = t;
                    break;
                }
            }
            if (!o)
                return path;
            s += len;
            char *arg = NULL;
            if (*o->value) {
                if (*s) {
                    arg = s + (*s == '=');
                    s += strlen (s);
                } else if (++i < argc)
                    arg = argv[i];
                else
                    return path;
            } else if (longopt && *s)
                return path;
            switch (o->key) {
            case '?': option_help (); finish (0);
            case ':': fputs (usage_text, stdout); finish (0);
            case 'V': puts ("GPT fdisk (sgdisk) version 1.0.10\n"); break;
            case 'L': list_types (); break;
            case 'A':
                if (!strcmp (arg, "list")) {
                    for (int j = 0; j < 64; j++)
                        if (attr_names[j])
                            printf ("%d: %s\n", j, attr_names[j]);
                    continue;
                }
                break;
            case 'P': pretend = 1; break;
            }
            if (*count == cap) {
                cap = cap ? cap * 2 : 16;
                *ops = xrealloc (*ops, cap * sizeof **ops);
            }
            (*ops)[(*count)++] = (struct operation) { o->key, arg };
        }
    }
    return path;
}

static int
attributes (int n, struct dl_part *p, const char *op, const char *value)
{
    if (!p) {
        fprintf (stderr, "Error: Invalid partition number %d\n", n);
        return 0;
    }
    uint64_t bits = p->attrs, mask = strtoull (value, NULL, 16);
    int bit = number (value);
    uint64_t one = UINT64_C (1) << ((unsigned) bit % 64);
    if (!strcmp (op, "show")) {
        for (int i = 0; i < 64; i++)
            if ((bits >> i) & 1) {
                if (attr_names[i])
                    printf ("%d:%d:1 (%s)\n", n, i, attr_names[i]);
                else
                    printf ("%d:%d:1 (Undefined bit #%d)\n", n, i, i);
            }
        return 1;
    }
    if (!strcmp (op, "get")) {
        printf ("%d:%d:%d\n", n, bit, !!(bits & one));
        return 1;
    }
    if (!strcmp (op, "set")) bits |= one;
    else if (!strcmp (op, "clear")) bits &= ~one;
    else if (!strcmp (op, "toggle")) bits ^= one;
    else if (!strcmp (op, "or")) bits |= mask;
    else if (!strcmp (op, "nand")) bits &= ~mask;
    else if (!strcmp (op, "xor")) bits ^= mask;
    else if (!strcmp (op, "=")) bits = mask;
    else {
        fprintf (stderr, "Unknown attributes operator: %s\n", op);
        return 0;
    }
    p->attrs = bits;
    changed = 1;
    return 1;
}

static int
make_mbr (char *arg, int with_gpt)
{
    int after = with_gpt && strstr (arg, ":EE");
    unsigned char entries[64] = { 0 };
    int pos = with_gpt && !after;
    uint64_t first = disk.sectors;
    while (arg) {
        char *item = strsep (&arg, ":");
        if (!strcmp (item, "EE") && after)
            continue;
        struct dl_part *p = slot (number (item));
        if (pos >= 4 - after)
            return 0;
        if (!p || !p->used || p->start > UINT32_MAX || p->size > UINT32_MAX) {
            fprintf (stderr, "Original partition %d does not exist or is too big! Aborting operation!\n", number (item));
            return 0;
        }
        dl_put_entry (entries + 16 * pos++, 0, p->start, p->size, (int) (part_type (p)->code >> 8), 0);
        if (first > p->start) first = p->start;
    }
    if (with_gpt) {
        uint64_t base = 1, size = first - 1;
        dl_put_entry (entries + (after ? pos * 16 : 0), 0, base, size > UINT32_MAX ? UINT32_MAX : size, 238, 0);
    } else
        erase = 'm';
    memcpy (disk.mbr + 446, entries, 64);
    hybrid = expanded_mbr = 1;
    return 1;
}

static int
apply_option (char key, char *arg)
{
    char *rest = arg, *field = "", *value = "";
    int n = arg ? number (arg) : 0;
    if (arg && strchr ("nActru", key)) {
        strsep (&rest, ":");
        if (rest) field = strsep (&rest, ":");
        if (rest) value = strsep (&rest, ":");
    }
    if (!n && strchr ("Actu", key))
        n = last_new;
    struct dl_part *p = slot (n);
    switch (key) {
    case 'P': return 1;
    case 'L': case 'V': fprintf (stderr, "Unknown option (-%d)!\n", key); return 1;
    case 'p': show_table (); return 1;
    case 'O': show_mbr (); return 1;
    case 'v': verify (); return 1;
    case 'i': info (n); return 1;
    case 'D': printf (U64 "\n", disk.grain); return 1;
    case 'f': case 'F': case 'E': {
        struct space s = room (0);
        printf (U64 "\n", key == 'f' ? s.first : key == 'F' ? s.aligned : s.count ? s.last : disk.first - 1);
        return 1;
    }
    case 'a':
        if (n > 0) disk.grain = (unsigned) n;
        else puts ("Attempt to set partition alignment to 0!");
        return 1;
    case 'I': align_end = 1; return 1;
    case 'o': fresh (); break;
    case 'n': case 'N':
        if (!n) n = first_unused ();
        last_new = n;
        if (!create_part (n, field, value))
            return 0;
        break;
    case 'd':
        if (!p || !p->used) {
            fprintf (stderr, "Partition number %d out of range!\nError %d deleting partition!\n",
                     n, !original_gpt || changed || !disk.regular ? 0 : ENOTTY);
            return 0;
        }
        delete_part (p);
        break;
    case 't':
        if (!n) return 1;
        if (!p || !p->used || !set_type (p, field)) {
            fprintf (stderr, "Could not change partition %d's type code to %s!\n", n, field);
            return 0;
        }
        break;
    case 'c':
        if (!n) return 1;
        if (!p || !p->used) {
            fprintf (stderr, "Unable to set partition %d's name to '%s'!\n", n, field);
            return 0;
        }
        rename_part (p, field);
        break;
    case 'A': return attributes (n, p, field, value);
    case 'B':
        if (p && p->used) {
            for (int j = 0; j < 36; j++)
                p->name[j] = (uint16_t) ((p->name[j] << 8) | (p->name[j] >> 8));
            char name[160];
            printf ("Changed partition %d's name to %s\n", n, ds_name (p, name));
        }
        break;
    case 'C':
        for (int j = 0; j < 4; j++) {
            unsigned char *e = disk.mbr + 446 + 16 * j;
            if (e[4])
                dl_put_entry (e, 0, dl_le32 (e + 8), dl_le32 (e + 12), e[4], e[0]);
        }
        break;
    case 's': qsort (disk.part, (size_t) disk.slots, sizeof *disk.part, sort_part); break;
    case 'r': {
        struct dl_part *q = slot (number (field));
        if (!p || !q) {
            fprintf (stderr, "Cannot swap partitions %d and %d\n", n, number (field));
            return 0;
        }
        struct dl_part tmp = *p;
        *p = *q;
        *q = tmp;
        break;
    }
    case 'G':
        dl_guid_new (disk.gpt_id);
        for (int i = 0; i < disk.slots; i++)
            if (disk.part[i].used)
                dl_guid_new (disk.part[i].uuid);
        break;
    case 'U': read_id (arg, disk.gpt_id); break;
    case 'u': if (p) read_id (field, p->uuid); break;
    case 'S':
        if (!n) return 1;
        if (!resize_table (n)) return 0;
        break;
    case 'e': relocate (); break;
    case 'j': case 'k': {
        uint64_t at = strtoull (arg, NULL, 10);
        uint64_t length = dl_gpt_sectors (&disk, (unsigned) disk.slots);
        if (key == 'j') {
            dl_put (disk.header + 72, at, 8);
            disk.first = at + length;
        } else
            disk.last = at - 1;
        if (!valid_layout ()) {
            fprintf (stderr, "Unable to set the %s partition table's location to " U64 "!\n",
                     key == 'j' ? "main" : "secondary", at);
            return 0;
        }
        break;
    }
    case 'b': backup (arg); return 1;
    case 'l':
        if (!restore (arg)) {
            fprintf (stderr, "Error loading backup file!\n");
            return 0;
        }
        break;
    case 'g': converted = 0; break;
    case 'm': case 'h':
        if (!make_mbr (arg, key == 'h')) {
            fprintf (stderr, "Problem creating MBR!\n");
            return 1;
        }
        break;
    case 'z': case 'Z': erase = key; return 1;
    case 'T':
        transform_bsd (p);
        break;
    }
    changed = 1;
    return 1;
}

static void
sgdisk_main (int argc, char **argv)
{
    bos_pipe_as_given ();
    if (argc == 1) {
        fputs (usage_text, stderr);
        finish (1);
    }
    struct operation *ops = NULL;
    size_t count = 0;
    const char *path = options (argc, argv, &ops, &count);
    if (!path)
        return;
    if (!read_disk (path, 0))
        finish (2);
    int ok = 1;
    const char *copy = NULL;
    for (size_t i = 0; i < count; i++) {
        if (ops[i].key == 'R')
            copy = ops[i].arg;
        else {
            fflush (stdout);
            ok &= apply_option (ops[i].key, ops[i].arg);
        }
    }
    fflush (stdout);
    if (!ok) {
        fprintf (stderr, "Error encountered; not saving changes.\n");
        finish (4);
    }
    if (pretend)
        return;
    if (erase) {
        if (!zap (erase != 'z', erase == 'm'))
            finish (4);
    } else if (changed) {
        if (converted) {
            puts ("Non-GPT disk; not saving changes. Use -g to override.");
            finish (3);
        }
        if (!commit_table ()) {
            fprintf (stderr, "Error encountered; not saving changes.\n");
            finish (4);
        }
    }
    if (copy && !replicate (copy))
        finish (8);
}

int
sgdisk_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, sgdisk_main);
}

char *sgdisk_doc[] = { "Inspect and edit GUID partition tables from scripts.", NULL };
struct builtin sgdisk_struct = {
    "sgdisk", sgdisk_builtin, BUILTIN_ENABLED, sgdisk_doc, "sgdisk [OPTION...] <device>", 0
};
