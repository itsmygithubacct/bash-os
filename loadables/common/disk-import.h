/* SPDX-License-Identifier: MIT */
/* Import an sfdisk script into a temporary table before replacing the
   current one. The dialog supplies its own progress callbacks. */
struct fd_dialog {
    struct dl_range *(*ranges) (const struct dl_disk *);
    void (*created) (struct dl_disk *, int);
    void (*break_line) (void);
    int protect;
};

static int
fd_uint (const char *s, uint64_t *value)
{
    char *end;
    errno = 0;
    *value = strtoull (s, &end, 10);
    return isdigit ((unsigned char) *s) && !*end && !errno;
}

static void
fd_gpt_fields (struct dl_disk *d)
{
    dl_put (d->header + 32, d->backup, 8);
    dl_put (d->header + 40, d->first, 8);
    dl_put (d->header + 48, d->last, 8);
    dl_put (d->header + 80, d->slots, 4);
}

/* Build a script in a separate table. An error keeps even unsaved edits. */
static int
fd_script_part (struct dl_disk *d, struct sf_want *w, uint32_t sector, const struct fd_dialog *ui)
{
    struct dl_part p = { .used = 1, .boot = w->boot == 1 ? 0x80 : 0 };
    int dos = d->label == DL_DOS;
    if (sf_type (d, w->type ? w->type : "linux", 1, &p))
        return -1;
    if (!dos) {
        if (!w->uuid)
            dl_guid_new (p.uuid);
        else if (dl_guid_read (w->uuid, p.uuid))
            return -1;
        if ((w->name && sf_set_name (&p, w->name)) || (w->attrs && sf_read_attrs (w->attrs, &p.attrs)))
            return -1;
    }
    int i = w->part;
    if (i < 0)
        for (i = 0; i < d->slots && d->part[i].used; i++)
            ;
    if (i >= d->slots || d->part[i].used)
        return -1;
    int inside = dos && i >= 4;
    if (inside && (d->ext < 0 || i != 4 + d->logicals))
        return -1;
    if (dos && dl_is_extended (p.type) && (inside || d->ext >= 0))
        return -1;
    struct dl_range *r = ui->ranges (d);
    if (!r)
        return -1;
    int n = dl_free (d, inside, -1, r);
    if (!sector)
        sector = d->sector;
    uint64_t start = w->start, size = w->size;
    if ((!w->start_bytes && __builtin_mul_overflow (start, sector, &start))
        || (!w->size_bytes && __builtin_mul_overflow (size, sector, &size)))
        return -1;
    start /= d->sector;
    size /= d->sector;
    for (int k = 0; k < n; k++) {
        uint64_t lo = r[k].from + (inside ? d->first : 0);
        p.start = w->has_start ? start : dl_up (d, lo);
        if (p.start < lo || p.start > r[k].to)
            continue;
        uint64_t avail = r[k].to - p.start + 1;
        p.size = w->has_size && !w->size_max ? size : avail;
        if (!p.size || p.size > avail)
            continue;
        if (inside)
            p.ebr = d->logicals++ ? p.start - d->first : d->part[d->ext].start;
        if (dos && dl_is_extended (p.type))
            d->ext = i;
        d->part[i] = p;
        ui->created (d, i);
        return 0;
    }
    return -1;
}

/* A resized GPT may use sectors that would be reserved for 128 entries.
   Apply its explicit limits after allocating the requested entry count. */
static int
fd_script_label (struct dl_disk *tmp, const struct sf_head *h, int had, const struct fd_dialog *ui)
{
    struct sf_head layout = *h;
    if (h->length)
        layout.first = layout.last = NULL;
    ui->break_line ();
    if (sf_label (tmp, &layout, had, NULL, 0))
        return -1;
    if (!ui->protect)
        memset (tmp->mbr, 0, 440);
    if (h->length && (!h->sector || h->sector == tmp->sector)) {
        uint64_t span = dl_gpt_sectors (tmp, tmp->slots);
        if ((h->first && !fd_uint (h->first, &tmp->first)) || (h->last && !fd_uint (h->last, &tmp->last))
            || tmp->first < span + 2 || tmp->last >= tmp->backup - span || tmp->first > tmp->last)
            return -1;
    }
    return 0;
}

static int
fd_import (struct dl_disk *d, FILE *in, const struct fd_dialog *ui)
{
    struct sf_head h = { 0 };
    struct dl_disk tmp = *d;
    tmp.part = NULL;
    tmp.slots = tmp.label = tmp.logicals = 0;
    tmp.ext = -1;
    tmp.header = NULL;
    tmp.mbr = malloc (d->sector);
    if (!tmp.mbr)
        return ENOMEM;
    memcpy (tmp.mbr, d->mbr, d->sector);
    char line[8192];
    int rc = EINVAL;
    while (fgets (line, sizeof line, in)) {
        if (!strchr (line, '\n') && !feof (in))
            goto done;
        char *s = sf_trim (line);
        if (!*s || *s == '#')
            continue;
        if (!tmp.label) {
            int quiet = ds.quiet;
            ds.quiet = 1;
            int header = sf_header (&tmp, &h, s);
            ds.quiet = quiet;
            if (header < 0)
                goto done;
            if (header)
                continue;
        }
        struct sf_want w;
        if (sf_partition (s, &w) || (!tmp.label && fd_script_label (&tmp, &h, d->label, ui))
            || fd_script_part (&tmp, &w, h.sector, ui))
            goto done;
    }
    if (ferror (in) || (!tmp.label && (!h.label || fd_script_label (&tmp, &h, d->label, ui))))
        goto done;
    if (tmp.label == DL_GPT)
        fd_gpt_fields (&tmp);
    dl_clear (d);
    free (d->mbr);
    *d = tmp;
    rc = 0;
done:
    if (rc) {
        dl_clear (&tmp);
        free (tmp.mbr);
    }
    free (h.label);
    free (h.id);
    free (h.first);
    free (h.last);
    free (h.length);
    free (h.grain);
    return rc;
}
