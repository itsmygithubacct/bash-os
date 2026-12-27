/* SPDX-License-Identifier: MIT */
/* Script fields, labels and reports shared by sfdisk and the fdisk dialog. */
#ifndef BASHOS_DISK_SCRIPT_H
#define BASHOS_DISK_SCRIPT_H

/* ---- names, sizes, attributes ---- */

static int
sf_read_attrs (const char *s, uint64_t *out)
{
    uint64_t bits = 0;
    while (*s) {
        s += strspn (s, ", \t");
        if (!*s)
            break;
        const char *word = s;
        int bit = -1;
        if (!strncmp (s, "GUID:", 5))
            s += 5;
        if (isdigit ((unsigned char) *s)) {
            char *end;
            long v = strtol (s, &end, 10);
            if ((v >= 0 && v <= 2 && word == s) || (v >= 48 && v < 64))
                bit = (int) v;
            s = end;
        } else
            for (int i = 0; i < 3 && bit < 0; i++) {
                size_t n = strlen (ds_attr_names[i]);
                if (!strncmp (s, ds_attr_names[i], n)) {
                    bit = i;
                    s += n;
                }
            }
        if (bit < 0 || (*s && !strchr (", \t", *s))) {
            dl_note ("unsupported GPT attribute bit '%s'", strncmp (word, "GUID:", 5) ? word : word + 5);
            return -1;
        }
        bits |= (uint64_t) 1 << bit;
    }
    *out = bits;
    return 0;
}

/* The name S, always UTF-8, as UTF-16; -1 when it is none or has a character
   that needs two units: P stays as it is then. */
static int
sf_set_name (struct dl_part *p, const char *s)
{
    uint16_t name[36] = { 0 };
    for (int n = 0; *s && n < 36; n++) {
        unsigned char c = (unsigned char) *s++;
        int more = c < 0x80 ? 0 : (c & 0xe0) == 0xc0 ? 1 : (c & 0xf0) == 0xe0 ? 2 : -1;
        unsigned v = more < 1 ? c : c & (0x3fu >> more);
        if (more < 0)
            return -1;
        for (; more; more--) {
            c = (unsigned char) *s;
            if (c && (c & 0xc0) != 0x80)
                return -1;
            v = v << 6 | (c & 63);
            s += !!c;
        }
        if (v >= 0xd800 && v < 0xe000)
            return -1;
        name[n] = (uint16_t) v;
    }
    memcpy (p->name, name, sizeof name);
    return 0;
}

/* Letters and digits of S only, small. */
static void
sf_plain (const char *s, char *out, size_t room)
{
    size_t n = 0;
    for (; *s && n + 1 < room; s++)
        if (isalnum ((unsigned char) *s))
            out[n++] = (char) tolower ((unsigned char) *s);
    out[n] = '\0';
}

static const struct { const char *word, *code; int dos; const char *guid; } sf_short[] = {
    { "linux", "L", 0x83, "0FC63DAF-8483-4772-8E79-3D69D8477DE4" },
    { "swap", "S", 0x82, "0657FD6D-A4AB-43C4-84E5-0933C84B4F4F" },
    { "extended", "Ex", 0x05, NULL },
    { "extended", "E", 0x05, NULL },
    { "linuxex", "X", 0x85, "BC13C2FF-59E6-4262-A352-B275FD6F7172" },
    { "home", "H", -1, "933AC7E1-2EB4-4F13-B844-0E14E2AEF915" },
    { "uefi", "U", 0xef, "C12A7328-F81F-11D2-BA4B-00A0C93EC93B" },
    { "raid", "R", 0xfd, "A19D880F-05FC-4D3B-A006-743F0F84911E" },
    { "lvm", "V", 0x8e, "E6D6D379-F507-44C2-A23C-238F2A3DF928" },
};

static int sf_odd_type;                         /* the last one was larger than a type can be */

/* Read a type into P. A script tries the short names first, a command last;
   0, or -1. */
static int
sf_type (const struct dl_disk *d, const char *s, int script, struct dl_part *p)
{
    char want[256], have[256];
    sf_odd_type = 0;
    for (int round = 0; round < 2; round++) {
        if (round != script) {
            for (size_t i = 0; i < sizeof sf_short / sizeof *sf_short; i++)
                if (!strcmp (s, sf_short[i].code) || !strcmp (s, sf_short[i].word)) {
                    if (d->label == DL_DOS && sf_short[i].dos >= 0) {
                        p->type = (uint8_t) sf_short[i].dos;
                        return 0;
                    }
                    if (d->label == DL_GPT && sf_short[i].guid)
                        return dl_guid_read (sf_short[i].guid, p->kind);
                }
        } else if (d->label == DL_DOS) {
            char *end;
            errno = 0;
            unsigned long v = strtoul (s, &end, 16);
            if (end != s && !*end && !errno) {
                p->type = (uint8_t) v;
                sf_odd_type = v > 255;
                return 0;
            }
        } else if (!dl_guid_read (s, p->kind))
            return 0;
    }
    sf_plain (s, want, sizeof want);
    if (*want && d->label == DL_DOS) {
        for (size_t i = 0; i < sizeof dl_dos_types / sizeof *dl_dos_types; i++) {
            sf_plain (dl_dos_types[i].name, have, sizeof have);
            if (!strcmp (want, have)) {
                p->type = dl_dos_types[i].code;
                return 0;
            }
        }
        p->type = 0;                    /* what is not known is type 0 */
        return 0;
    }
    if (*want)
        for (size_t i = 0; i < sizeof dl_gpt_types / sizeof *dl_gpt_types; i++) {
            sf_plain (dl_gpt_types[i].name, have, sizeof have);
            if (!strcmp (want, have))
                return dl_guid_read (dl_gpt_types[i].guid, p->kind);
        }
    if (d->label == DL_DOS) {
        p->type = 0;
        return 0;
    }
    return -1;
}

static void
sf_dump (const struct dl_disk *d, FILE *out)
{
    char text[512];
    int some = 0;
    fprintf (out, "label: %s\nlabel-id: %s\ndevice: %s\nunit: sectors\n", ds_label_name (d), ds_id (d, text), d->path);
    if (d->label == DL_GPT) {
        fprintf (out, "first-lba: %" PRIu64 "\nlast-lba: %" PRIu64 "\n", d->first, d->last);
        if (d->slots != 128)
            fprintf (out, "table-length: %d\n", d->slots);
    }
    if (d->grain != (1 << 20) / d->sector)
        fprintf (out, "grain: %" PRIu64 "\n", d->grain * d->sector);
    fprintf (out, "sector-size: %u\n", d->sector);
    for (int i = 0; i < d->slots; i++) {
        const struct dl_part *p = &d->part[i];
        if (!p->used)
            continue;
        if (!some++)
            fputc ('\n', out);
        fprintf (out, "%s : start=%12" PRIu64 ", size=%12" PRIu64, ds_node (d, i + 1, text, sizeof text), p->start, p->size);
        if (d->label == DL_DOS)
            fprintf (out, ", type=%x%s", p->type, p->boot == 0x80 ? ", bootable" : "");
        else {
            fprintf (out, ", type=%s", dl_guid_text (p->kind, text));
            fprintf (out, ", uuid=%s", dl_guid_text (p->uuid, text));
            if (*ds_name (p, text)) {
                fprintf (out, ", name=");
                fputc ('"', out);
                for (const unsigned char *q = (unsigned char *) text; *q; q++)
                    if (*q >= ' ' && *q < 0x7f && !strchr ("\"\\`$", *q))
                        fputc (*q, out);
                    else
                        fprintf (out, "\\x%02x", *q);
                fputc ('"', out);
            }
            if (*ds_attrs (p->attrs, text, sizeof text))
                fprintf (out, ", attrs=\"%s\"", text);
        }
        fputc ('\n', out);
    }
}

/* What -F shows: the gaps between partitions, for DOS also those between the
   logical ones. */
static int
sf_free_ranges (const struct dl_disk *d, struct dl_range **out)
{
    int most = d->slots + 2, k = 0;
    struct dl_range *used = malloc ((size_t) most * sizeof *used), *r = malloc (2 * (size_t) most * sizeof *r);
    *out = r;
    if (!used || !r) {
        free (used);
        return 0;
    }
    int extended = 0;
    for (int i = 0; d->label == DL_DOS && i < 4; i++)
        extended += d->part[i].used && dl_is_extended (d->part[i].type);
    /* With two extended ones nothing is offered inside of either. */
    for (int inside = 0; inside <= (d->ext >= 0 && extended == 1); inside++) {
        int from = inside ? 4 : 0, to = inside ? 4 + d->logicals : d->label == DL_DOS ? 4 : d->slots, n = 0;
        uint64_t at = inside ? d->part[d->ext].start : d->first;
        uint64_t end = inside ? at + d->part[d->ext].size - 1 : d->label == DL_DOS ? d->sectors - 1 : d->last;
        for (int i = from; i < to; i++)
            if (d->part[i].used)
                used[n++] = (struct dl_range) { d->part[i].start, d->part[i].start + (d->part[i].size ? d->part[i].size - 1 : 0) };
        qsort (used, (size_t) n, sizeof *used, dl_by_start);
        for (int i = 0; i <= n; i++) {
            /* In front of a logical partition is the sector that describes it. */
            uint64_t raw = inside ? at + d->first - (at != d->part[d->ext].start) : at;
            uint64_t start = dl_up (d, !inside && i && at <= d->first ? d->first + 1 : raw), stop = i < n ? used[i].from - (uint64_t) !inside : end;
            if (i < n && !used[i].from)
                stop = 0;
            if (!inside && i && at <= d->first)
                at = d->first + 1;
            if (!inside && i && at <= stop && stop - at + 1 < d->grain)
                stop = 0;
            if (inside && start != raw && raw < stop && stop - raw + 1 >= d->grain
                && (start > stop || stop - start + 1 <= d->grain))
                start = raw;
            if (!inside && i && start != at) {
                /* Not more than a unit is left behind the aligned start. */
                if (at < stop && stop - at + 1 >= d->grain && (start > stop || stop - start + 1 <= d->grain))
                    start = at;
                else if (at >= stop || stop - at + 1 < d->grain)
                    stop = 0;
            }
            if (start < stop && (!inside || stop - start + 1 >= d->grain))
                r[k++] = (struct dl_range) { start, stop };
            if (i < n && used[i].to + 1 > at)
                at = used[i].to + 1;
        }
    }
    free (used);
    qsort (r, (size_t) k, sizeof *r, dl_by_start);
    return k;
}

static void
sf_list_free (const struct dl_disk *d)
{
    static const struct tt_col columns[] = { { .name = "Start", .flags = TT_RIGHT }, { .name = "End", .hint = 5, .flags = TT_RIGHT },
        { .name = "Sectors", .flags = TT_RIGHT }, { .name = "Size", .hint = 5, .flags = TT_RIGHT } };
    struct dl_range *r = NULL;
    struct tt t = { .mode = TT_TABLE, .bold = ds.color, .screen = tt_screen () };
    uint64_t sum = 0;
    char text[64];
    int n;
    if (!d->label)
        return;
    n = sf_free_ranges (d, &r);
    for (int c = 0; c < 4; c++)
        t.col[t.ncols++] = columns[c];
    for (int i = 0; i < n; i++) {
        uint64_t size = r[i].to - r[i].from + 1;
        int row = tt_add (&t, -1);
        sum += size;
        snprintf (text, sizeof text, "%" PRIu64, r[i].from);
        t.row[row].cell[0] = strdup (text);
        snprintf (text, sizeof text, "%" PRIu64, r[i].to);
        t.row[row].cell[1] = strdup (text);
        snprintf (text, sizeof text, "%" PRIu64, size);
        t.row[row].cell[2] = strdup (text);
        if (ds.bytes)
            snprintf (text, sizeof text, "%" PRIu64, size * d->sector);
        else
            bos_human_size (size * d->sector, 0, text, sizeof text);
        t.row[row].cell[3] = strdup (text);
    }
    if (!ds.quiet) {
        ds_head ("Unpartitioned space %s: %s, %" PRIu64 " bytes, %" PRIu64 " sectors", d->path,
                 ds_fine_size (sum * d->sector, text, sizeof text), sum * d->sector, sum);
        ds_units (d);
    }
    if (n) {
        if (!ds.quiet)
            putchar ('\n');
        tt_print (&t);
    }
    tt_free (&t);
    free (r);
}

/* Look for what cannot be right; how many errors. */
static int
sf_verify (const struct dl_disk *d)
{
    int errors = 0, used = 0;
    if (d->label == DL_GPT && d->misplaced) {
        dl_note ("MyLBA mismatch with real position at backup header.");
        errors++;
    }
    uint64_t taken = 0;
    char text[32];
    if (!d->label) {
        printf ("unrecognized partition table type\n");
        return 0;
    }
    for (int i = 0; i < d->slots; i++) {
        const struct dl_part *p = &d->part[i];
        if (!p->used)
            continue;
        used++;
        uint64_t end = p->start + (p->size ? p->size - 1 : 0);
        if (d->label == DL_GPT && (end > d->last || p->start < d->first)) {
            dl_note (p->start < d->first ? "Partition %d is too small." : "Partition %d is too big for the disk.", i + 1);
            errors++;
        }
        for (int j = 0; j < i; j++) {
            const struct dl_part *q = &d->part[j];
            if (!q->used || !q->size || !p->size || (d->label == DL_DOS && (j == d->ext || i == d->ext || (i >= 4 && j < 4))))
                continue;
            if (p->start <= q->start + q->size - 1 && q->start <= end) {
                if (d->label == DL_GPT)
                    dl_note ("Partition %d overlaps with partition %d.", i + 1, j + 1);
                else
                    dl_note ("Partition %d: overlaps partition %d.", j + 1, i + 1);
                errors++;
            }
        }
        if (d->label == DL_DOS && (i >= 4 || !dl_is_extended (p->type)))
            taken += p->size + (i >= 4);
    }
    for (int i = 4; d->label == DL_DOS && i < 4 + d->logicals; i++) {
        const struct dl_part *p = &d->part[i], *x = &d->part[d->ext];
        if (p->start < x->start || p->start + p->size > x->start + x->size) {
            dl_note ("Logical partition %d: not entirely in partition %d.", i + 1, d->ext + 1);
            errors++;
            break;
        }
    }
    if (errors) {
        printf ("%d error%s detected.\n", errors, errors == 1 ? "" : "s");
        return errors;
    }
    printf ("No errors detected.\n");
    if (d->label == DL_DOS) {
        /* Counted from the first partition on. */
        uint64_t base = d->part[0].used && !dl_is_extended (d->part[0].type) ? d->part[0].start : 1;
        uint64_t all = d->sectors > base ? d->sectors - base : 0;
        if (taken > all)
            printf ("Total allocated sectors %" PRIu64 " greater than the maximum %" PRIu64 ".\n", taken + base,
                    d->sectors);
        else if (all > taken)
            printf ("Remaining %" PRIu64 " unallocated %u-byte sectors.\n", all - taken, d->sector);
        return 0;
    }
    struct dl_range *r = NULL;
    int n = 0;
    uint64_t sum = 0, most = 0;
    r = malloc (((size_t) d->slots + 2) * sizeof *r);
    n = r ? dl_free (d, 0, -1, r) : 0;
    for (int i = 0; i < n; i++) {
        uint64_t size = r[i].to - r[i].from + 1;
        sum += size;
        if (size > most)
            most = size;
    }
    free (r);
    uint32_t v = dl_le32 (d->header + 8);
    printf ("Header version: %u.%u\n", v >> 16, v & 0xffff);
    printf ("Using %d out of %d partitions.\n", used, d->slots);
    printf ("A total of %" PRIu64 " free sectors is available in %d segment%s", sum, n, n == 1 ? "" : "s");
    if (n > 1)
        printf (" (the largest is %s)", ds_long_size (most * d->sector, text, sizeof text));
    printf (".\n");
    return 0;
}

/* ---- adding and changing ---- */

/* What a line of a script asks for. */
struct sf_want {
    int part;                                   /* from 0, or -1 */
    int has_start, has_size, boot;              /* boot: 1, 0, or -1 */
    int start_sign, size_sign, start_bytes, size_bytes, size_max;
    uint64_t start, size;
    char *type, *name, *uuid, *attrs;
};

/* A number as it stands in a script: 0, or -1. BYTES is set when it has a
   unit. */
static int
sf_number (const char *s, uint64_t *out, int *bytes)
{
    char *end;
    errno = 0;
    *bytes = 0;
    if (!isdigit ((unsigned char) *s))
        return -1;
    unsigned long long v = strtoull (s, &end, 0);
    if (errno || end == s)
        return -1;
    if (!*end) {
        *out = v;
        return 0;
    }
    uint64_t part = 0, scale = 1, unit = 1;
    if (*end == '.') {
        for (end++; isdigit ((unsigned char) *end); end++)
            if (scale < 1000000) {
                part = part * 10 + (uint64_t) (*end - '0');
                scale *= 10;
            }
    }
    const char *units = "KMGTPEZY", *u = *end ? strchr (units, toupper ((unsigned char) *end)) : NULL;
    if (!u)
        return -1;
    unsigned step = 1024;
    if (!strcasecmp (end + 1, "B"))
        step = 1000;
    else if (end[1] && strcasecmp (end + 1, "iB"))
        return -1;
    for (int i = 0; i <= u - units; i++)
        if (__builtin_mul_overflow (unit, step, &unit))
            return -1;
    if (__builtin_mul_overflow (v, unit, &v))
        return -1;
    *out = v + (uint64_t) ((unsigned __int128) unit * part / scale);
    *bytes = 1;
    return 0;
}

/* ---- scripts ---- */

struct sf_head { char *label, *id, *first, *last, *length, *grain; uint32_t sector; };

static char *
sf_trim (char *s)
{
    while (isspace ((unsigned char) *s))
        s++;
    size_t n = strlen (s);
    while (n && isspace ((unsigned char) s[n - 1]))
        s[--n] = '\0';
    return s;
}

/* A line NAME: VALUE. 1 when it is one, 0 when not, -1 when it is wrong. */
static int
sf_header (struct dl_disk *d, struct sf_head *h, char *line)
{
    char *colon = strchr (line, ':'), *equal = strchr (line, '=');
    if (!colon || (equal && equal < colon) || (equal && colon < equal))
        return 0;
    *colon = '\0';
    char *name = sf_trim (line), *value = sf_trim (colon + 1);
    if (!*name || !*value)
        return -1;
    char **to = NULL;
    if (!strcmp (name, "label")) {
        if (strcmp (value, "dos") && strcmp (value, "gpt"))
            return -1;
        to = &h->label;
    } else if (!strcmp (name, "unit")) {
        if (strcmp (value, "sectors"))
            return -1;
    } else if (!strcmp (name, "label-id"))
        to = &h->id;
    else if (!strcmp (name, "first-lba"))
        to = &h->first;
    else if (!strcmp (name, "last-lba"))
        to = &h->last;
    else if (!strcmp (name, "table-length"))
        to = &h->length;
    else if (!strcmp (name, "grain"))
        to = &h->grain;
    else if (!strcmp (name, "sector-size")) {
        h->sector = (uint32_t) strtoul (value, NULL, 10);
        if (h->sector && h->sector != d->sector)
            dl_note ("The script and device sector size differ; the sizes will be recalculated to match the device.");
    } else if (strcmp (name, "device")) {
        dl_note ("Unknown script header '%s' -- ignore.", name);
        return 1;
    }
    if (to) {
        free (*to);
        if (!(*to = strdup (value)))
            return -1;
    }
    ds_say ("Script header accepted.\n");
    return 1;
}

/* Take the next value of a list of NAME=VALUE or of plain fields off *AT; it
   ends at a separator. NULL when a quotation is not closed. */
static char *
sf_value (char **at)
{
    char *s = *at, *from, *end;
    while (*s == ' ' || *s == '\t')
        s++;
    from = s;
    if (*s == '"') {
        from = ++s;
        end = strchr (s, '"');
        if (!end)
            return NULL;
        s = end + 1;
        *end = '\0';
    } else {
        s += strcspn (s, " \t,;");
        end = s;
    }
    char *next = s + strspn (s, " \t");
    if (*next == ',' || *next == ';')
        next++;
    else if (*next && next == s)
        return NULL;
    *end = '\0';
    *at = next;
    return from;
}

static int
sf_want_number (const char *s, int size, struct sf_want *w)
{
    int sign = *s == '+' ? 1 : *s == '-' ? -1 : 0;
    uint64_t v = 0;
    int bytes = 0;
    if (!*s || !strcmp (s, "-"))
        return 0;
    if (!strcmp (s, "+")) {
        if (size)
            w->has_size = w->size_max = 1;
        return 0;
    }
    if (sf_number (s + (sign != 0), &v, &bytes))
        return -1;
    if (size)
        w->has_size = 1, w->size = v, w->size_bytes = bytes, w->size_sign = sign, w->size_max = 0;
    else
        w->has_start = 1, w->start = v, w->start_bytes = bytes, w->start_sign = sign;
    return 0;
}

/* Read a line that describes a partition. 0, or -1. */
static int
sf_partition (char *line, struct sf_want *w)
{
    char *s = line, *equal = strchr (s, '='), *colon = strchr (s, ':');
    memset (w, 0, sizeof *w);
    w->part = w->boot = -1;
    if (equal && colon && colon < equal) {
        char *digits = colon;
        while (digits > s && isspace ((unsigned char) digits[-1]))
            digits--;
        *digits = '\0';
        while (digits > s && isdigit ((unsigned char) digits[-1]))
            digits--;
        if (*digits)
            w->part = atoi (digits) - 1;
        s = colon + 1;
    }
    if (equal) {
        while (*(s += strspn (s, " \t"))) {
            static const char *const names[] = { "start=", "size=", "type=", "Id=", "name=", "uuid=", "attrs=" };
            int which = -1;
            if (!strncasecmp (s, "bootable", 8) && !isalnum ((unsigned char) s[8]) && s[8] != '=') {
                s += 8;
                if (!sf_value (&s))
                    return -1;
                w->boot = 1;
                continue;
            }
            for (int i = 0; i < 7 && which < 0; i++)
                if (!strncasecmp (s, names[i], strlen (names[i])))
                    which = i;
            if (which < 0)
                return -1;
            s += strlen (names[which]);
            char *value = sf_value (&s);
            if (!value)
                return -1;
            switch (which) {
            case 0:
            case 1:
                if (sf_want_number (value, which, w))
                    return -1;
                break;
            case 2:
            case 3: w->type = value; break;
            case 4: w->name = value; break;
            case 5: w->uuid = value; break;
            case 6: w->attrs = value; break;
            }
        }
        return 0;
    }
    for (int field = 0; *(s += strspn (s, " \t")); field++) {
        char *value = sf_value (&s);
        if (!value)
            return -1;
        switch (field) {
        case 0:
        case 1:
            if (sf_want_number (value, field, w))
                return -1;
            break;
        case 2:
            if (*value && strcmp (value, "-"))
                w->type = value;
            break;
        case 3:
            if (!strcmp (value, "*") || !strcmp (value, "+"))
                w->boot = 1;
            else if (!strcmp (value, "-"))
                w->boot = 0;
            else if (*value)
                return -1;
        }
    }
    return 0;
}

/* Make the label that the script or --label asks for. 0, or an errno. */
static int
sf_label (struct dl_disk *d, const struct sf_head *h, int had, const char *fallback, int force)
{
    const char *kind = h->label ? h->label : fallback ? fallback : had == DL_GPT ? "gpt" : "dos";
    const struct sf_head other = { .length = h->length };
    char *end, text[40];
    uint64_t grain = 0;
    int rc;
    if (h->grain) {
        int bytes;
        if (sf_number (h->grain, &grain, &bytes))
            return EINVAL;
    }
    if (!strcmp (kind, "dos")) {
        uint32_t id = 0;
        if (h->id) {
            unsigned long v = strtoul (h->id, &end, 0);
            if (end != h->id && !*end && v <= UINT32_MAX)
                id = (uint32_t) v;
        }
        if (!id && getrandom (&id, sizeof id, 0) != (ssize_t) sizeof id)
            id = (uint32_t) getpid ();
        dl_defaults (d, grain);
        rc = dl_new_dos (d, id);
        if (rc)
            return errno;
        ds_too_large (d);
        ds_say ("Created a new DOS (MBR) disklabel with disk identifier 0x%08" PRIx32 ".\n", id);
        return h->length ? EINVAL : 0;
    }
    if (strcmp (kind, "gpt"))
        return EINVAL;
    unsigned char id[16];
    if (!h->id || dl_guid_read (h->id, id))
        dl_guid_new (id);
    dl_defaults (d, grain);
    if (dl_new_gpt (d, id))
        return errno;
    if (h->sector && h->sector != d->sector)
        h = &other;
    for (int i = 0; i < 2; i++) {
        const char *text_of = i ? h->last : h->first;
        if (i && text_of && force) {
            dl_note ("Ignoring last-lba script header.");
            break;
        }
        uint64_t v = text_of ? strtoull (text_of, &end, 10) : 0;
        if (!text_of)
            continue;
        if (end == text_of || *end)
            return EINVAL;
        if (v > d->last || (!i && v < dl_gpt_sectors (d, 128) + 2)) {
            dl_note ("%s LBA specified by script is out of range.", i ? "Last" : "First");
            return ERANGE;
        }
        *(i ? &d->last : &d->first) = v;
    }
    if (h->length) {
        unsigned long v = strtoul (h->length, &end, 10);
        if (end == h->length || *end)
            return EINVAL;
        if (!v)
            return ERANGE;
    }
    ds_say ("Created a new GPT disklabel (GUID: %s).\n", dl_guid_text (id, text));
    if (h->length) {
        unsigned long v = strtoul (h->length, &end, 10);
        if (end == h->length || *end || !v)
            return EINVAL;
        if (v > 65536 || dl_gpt_sectors (d, (uint32_t) v) + 2 > d->first)
            return ENOSPC;
        struct dl_part *more = calloc (v, sizeof *more);
        if (!more)
            return ENOMEM;
        int was = d->slots;
        free (d->part);
        d->part = more;
        d->slots = (int) v;
        if (was != d->slots) {
            if (!h->last)
                d->last = d->sectors - dl_gpt_sectors (d, (uint32_t) v) - 2;
            if (d->slots < was)
                ds_say ("The maximal number of partitions is %d (default is %d).\n", d->slots, was);
        }
    }
    return 0;
}

#endif
