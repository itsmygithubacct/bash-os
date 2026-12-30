/* SPDX-License-Identifier: MIT */
/* sfdisk DEVICE < SCRIPT, sfdisk --COMMAND DEVICE...: show and change
   partition tables from scripts.

   The tables themselves are read and written by common/disk-label.h. Written
   for bash-os from sfdisk(8) and the behaviour of util-linux 2.41. */
#include <config.h>

#include <blkid/blkid.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "loadables.h"
#include "bos-gnu-help.h"
#include "disk-label.h"
#include "disk-show.h"
#include "exported-env.h"
#include "finish-output.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"
#include "yes-answer.h"

static WORD_LIST *sf_words;
static const char *sf_prog;

static struct {
    int act, append, backup, force, no_reread, no_tell, part, wipe, wipe_never, wipe_parts, move, move_fsync, verify;
    uint32_t sector;
    const char *file, *label, *lock, *move_log;
} sf;

enum { SF_LIST = 1, SF_DUMP, SF_JSON, SF_FREE, SF_VERIFY, SF_GEOMETRY, SF_SIZE, SF_TYPES, SF_ACTIVATE, SF_DELETE,
       SF_REORDER, SF_BACKUP, SF_PART_LABEL, SF_PART_TYPE, SF_PART_UUID, SF_PART_ATTRS, SF_DISK_ID, SF_DISCARD,
       SF_RELOCATE };

/* ---- messages ---- */

static void sf_die (const char *, ...) __attribute__ ((format (printf, 1, 2), noreturn));
#define sf_warn dl_note

/* An error of the command itself. */
static void
sf_die (const char *format, ...)
{
    char text[1024];
    va_list ap;
    va_start (ap, format);
    vsnprintf (text, sizeof text, format, ap);
    va_end (ap);
    builtin_error ("%s", text);
    bos_finish_output (0);
    _exit (EXECUTION_FAILURE);
}

#include "disk-script.h"

static void
sf_json_pair (const char *name, const char *value)
{
    printf (",\n            \"%s\": ", name);
    bos_json_text (value, BOS_JSON_SHORT);
}

static void
sf_json (const struct dl_disk *d)
{
    char text[512];
    int some = 0;
    printf ("{\n   \"partitiontable\": {\n      \"label\": \"%s\",\n      \"id\": \"%s\",\n      \"device\": ",
            ds_label_name (d), ds_id (d, text));
    bos_json_text (d->path, BOS_JSON_SHORT);
    printf (",\n      \"unit\": \"sectors\"");
    if (d->label == DL_GPT) {
        printf (",\n      \"firstlba\": %" PRIu64 ",\n      \"lastlba\": %" PRIu64, d->first, d->last);
        if (d->slots != 128)
            printf (",\n      \"table-length\": \"%d\"", d->slots);
    }
    printf (",\n      \"sectorsize\": %u", d->sector);
    for (int i = 0; i < d->slots; i++) {
        const struct dl_part *p = &d->part[i];
        if (!p->used)
            continue;
        printf ("%s\n            \"node\": ", some++ ? ",{" : ",\n      \"partitions\": [\n         {");
        ds_node (d, i + 1, text, sizeof text);
        bos_json_text (text, BOS_JSON_SHORT);
        printf (",\n            \"start\": %" PRIu64 ",\n            \"size\": %" PRIu64, p->start, p->size);
        if (d->label == DL_DOS) {
            snprintf (text, sizeof text, "%x", p->type);
            sf_json_pair ("type", text);
            if (p->boot == 0x80)
                printf (",\n            \"bootable\": true");
        } else {
            sf_json_pair ("type", dl_guid_text (p->kind, text));
            sf_json_pair ("uuid", dl_guid_text (p->uuid, text));
            if (*ds_name (p, text))
                sf_json_pair ("name", text);
            if (*ds_attrs (p->attrs, text, sizeof text))
                sf_json_pair ("attrs", text);
        }
        printf ("\n         }");
    }
    printf ("%s\n   }\n}\n", some ? "\n      ]" : "");
}

/* The end of a partition from START with SIZE sectors that were given in
   bytes: on a boundary near it when it is larger than the alignment. */
static uint64_t
sf_near_end (const struct dl_disk *d, uint64_t start, uint64_t end, uint64_t limit)
{
    if (end - start < d->grain || end == limit)
        return end;
    if (dl_down (d, limit) < start + (start % d->grain ? d->grain : 1))
        return end - 1;
    uint64_t low = dl_up (d, start), high = dl_down (d, limit), near = (end + d->grain / 2) / d->grain * d->grain;
    if (near < low)
        near = low;
    if (near > high)
        near = high;
    return near > start ? near - 1 : end;
}

/* Is there room for a primary partition? What counts is a whole unit in front
   of one of them, in the order of their numbers, or behind the last one. */
static int
sf_primary_room (const struct dl_disk *d)
{
    uint64_t at = d->first;
    for (int i = 0; i < 4; i++) {
        const struct dl_part *p = &d->part[i];
        if (!p->used)
            continue;
        if (p->start >= at + d->grain)
            return 1;
        at = p->start + p->size;
    }
    return d->last + 1 >= at + d->grain;
}

/* Advance past each partition that covers the candidate, including its
   reserved prefix. With overlapping prefixes a single jump may clear both,
   so adding the spacing to the end of their union would skip usable space. */
static uint64_t
sf_logical_next (const struct dl_disk *d, uint64_t at)
{
    for (int i = 4; i < 4 + d->logicals; i++) {
        const struct dl_part *p = &d->part[i];
        if (p->used && p->size && at + d->first >= p->start && at < p->start + p->size) {
            at = p->start + p->size + d->first;
            i = 3;                              /* partition numbers need not be in order */
        }
    }
    return at;
}

/* Where a logical partition that shall start at GIVEN does so, in the free
   ranges R; an errno. */
static int
sf_logical_start (struct dl_disk *d, const struct dl_range *r, int n, uint64_t given, uint64_t need, int has_size,
                  uint64_t *start, uint64_t *limit)
{
    /* Only the lower bound needs room for a link after the preceding
       partition. An explicit start in a later gap can use its first sector. */
    uint64_t base = d->part[d->ext].start, usual = UINT64_MAX;
    if (!n || r[n - 1].to < base + d->first)
        return ENOSPC;
    if (given <= base && d->first > 1)
        return ERANGE;
    uint64_t at = sf_logical_next (d, base + d->first);
    for (int i = 0; i < n; i++) {
        if (at > r[i].to)
            continue;
        if (r[i].from == base || need - 1 <= r[i].to - at) {
            usual = at;
            break;
        }
        if (given <= r[i].to)
            return ENOSPC;
        at = sf_logical_next (d, r[i].to + 1);
    }
    if (usual == UINT64_MAX)
        return ENOSPC;
    uint64_t last = r[n - 1].to;
    if (given < usual || given > last)
        return ERANGE;
    at = sf_logical_next (d, given);
    if (has_size && at != given) {
        /* Check the requested extent before advancing an occupied start.
           Earlier entries can cut off the search inside a later entry, so
           its end no longer falls in the interval being checked. */
        uint64_t stop = last;
        for (int i = 4; i < 4 + d->logicals; i++) {
            const struct dl_part *p = &d->part[i];
            if (!p->used || !p->size)
                continue;
            uint64_t end = p->start + p->size - 1;
            if (p->start > given + d->first) {
                uint64_t before = p->start - d->first - 1;
                if (before < stop)
                    stop = before;
            } else if (p->start == given + d->first || (given <= end && end <= stop))
                return ENOSPC;
        }
        if (need - 1 > (stop == given ? last : stop) - given)
            return ENOSPC;
    }
    for (int i = 0; i < n; i++) {
        if (at > r[i].to)
            continue;
        /* Debian shortens the upper bound only for a gap ending
           strictly after the selected sector. */
        *limit = at == r[i].to ? r[n - 1].to : r[i].to;
        if (at == given && need - 1 > *limit - at)
            return ENOSPC;
        /* Leave the first sector for the head of the chain. The size
           check uses the requested start, before this one-sector shift. */
        if (d->logicals && at == base + 1) {
            if (at == r[i].to)
                return ENOSPC;
            if (++at == r[i].to)
                *limit = last;
        }
        *start = at;
        return 0;
    }
    return ENOSPC;
}

static int
sf_new_dos (struct dl_disk *d, const struct sf_want *w)
{
    struct dl_range r[DL_DOS_SLOTS + 2];
    int slot = w->part, logical = 0, n, found = 0, spare = 0;
    uint64_t start = 0, end, limit = 0, size = w->size_bytes ? w->size / d->sector : w->size;
    uint64_t given = w->start_bytes ? w->start / d->sector : w->start;
    uint64_t stop;
    int has_start = w->has_start, has_size = w->has_size && !w->size_max, extended = 0, some = 0;
    struct dl_part *p;

    while (spare < 4 && d->part[spare].used)
        spare++;
    for (int i = 0; i < 4; i++)
        some |= d->part[i].used;
    if (w->type) {
        struct dl_part kind;
        sf_type (d, w->type, 1, &kind);
        extended = dl_is_extended (kind.type);
    }
    if (slot >= 0) {
        logical = slot >= 4;
        if (logical && d->ext < 0) {
            sf_warn ("Extended partition does not exists. Failed to add logical partition.");
            return EINVAL;
        }
        if (slot < 4 && d->part[slot].used)
            return EINVAL;
    } else if (has_start && d->ext >= 0 && given >= d->part[d->ext].start
               && given < d->part[d->ext].start + d->part[d->ext].size)
        logical = 1;
    else if (spare == 4) {
        logical = 1;
        if ((has_start || d->ext < 0) && !extended) {
            sf_warn ("Primary partition not available.");
            return ERANGE;
        }
    } else {
        /* A primary one needs room outside of the extended one. */
        n = dl_free (d, 0, -1, r);
        logical = !sf_primary_room (d) && (d->ext >= 0 ? !has_start : sf.part < 0 && (spare < 3 || n));
        if (logical && d->ext < 0)
            ds_say ("All space for primary partitions is in use.\n");
    }
    if (logical && d->ext < 0)
        return EINVAL;
    if (extended && d->ext >= 0) {
        sf_warn ("Extended partition already exists.");
        return EINVAL;
    }
    if (logical && d->logicals >= DL_LOGICALS)
        return ENOSPC;
    if (!logical && slot < 0)
        slot = spare;

    if (!logical && has_start && some && given < d->first && !dl_free (d, 0, -1, r))
        return ENOSPC;
    /* Partitions in front of the usual first sector of the disk or of the
       extended one, as other programs make them: from here on every sector
       will do. */
    if (!logical && has_start && given && given < d->first)
        d->first = 1;
    n = dl_free (d, logical, -1, r);
    if (logical && has_start) {
        uint64_t base = d->part[d->ext].start;
        if (given > base && given < base + d->first) {
            /* The last available sector is fixed before reducing the
               spacing. Recompute interior gaps with the new spacing. */
            if (!n || r[n - 1].to < base + d->first)
                return ENOSPC;
            uint64_t last = r[n - 1].to;
            d->first = 1;
            n = dl_free (d, 1, -1, r);
            while (n && r[n - 1].from > last)
                n--;
            if (n && r[n - 1].to > last)
                r[n - 1].to = last;
        }
    }
    found = 0;
    if (has_start && logical) {
        uint64_t from = d->part[d->ext].start;
        int rc = given >= from + d->part[d->ext].size ? ERANGE
            : sf_logical_start (d, r, n, given, has_size && size ? size : 1, has_size, &start, &limit);
        if (rc == ERANGE)
            sf_warn ("Start sector %" PRIu64 " out of range.", given);
        if (rc)
            return rc;
        if (start != given && !(given == from + 1 && start == from + 2))
            ds_say ("Sector %" PRIu64 " is already allocated.\n", given);
    } else if (has_start) {
        uint64_t from = 1, to = d->last;
        uint64_t need = has_size && size ? size : 1;
        for (int i = 0; i < n; i++)
            if (need - 1 <= r[i].to - r[i].from)
                found = 1;
        if (!found && some)
            return ENOSPC;
        int elsewhere = found;
        found = 0;
        if (given < from || given > to) {
            sf_warn ("Start sector %" PRIu64 " out of range.", given);
            return ERANGE;
        }
        /* The start that would be taken without a wish. */
        uint64_t usual = d->last + 1;
        for (int i = 0; i < n && usual > d->last; i++)
            if (dl_up (d, r[i].from) <= r[i].to)
                usual = dl_up (d, r[i].from);
        for (int i = 0; i < n && !found; i++) {
            uint64_t at = r[i].from;
            if (at < given)
                at = given;
            if (at > r[i].to)
                continue;
            if (need - 1 > r[i].to - at) {
                if (at == given) {
                    elsewhere = 0;
                    break;
                }
                continue;
            }
            start = at;
            limit = r[i].to;
            found = 1;
        }
        if (!found && !elsewhere)
            return ENOSPC;
        if ((given >= usual || d->first == 1) && (!found || start != given)) {
            /* Within another partition: on to the next free sector. */
            if (!found || has_size)
                return ENOSPC;
        } else if (!found || start != given) {
            sf_warn ("Start sector %" PRIu64 " out of range.", given);
            return ERANGE;
        }
        if (start != given)
            ds_say ("Sector %" PRIu64 " is already allocated.\n", given);
    } else {
        /* At a whole unit, unless not more than one is left from there to the
           last free sector. */
        int fallback = -1;
        for (int i = 0; i < n && !found; i++) {
            uint64_t last = r[n - 1].to, raw = r[i].from;
            if (logical)
                raw = sf_logical_next (d, i ? r[i - 1].to + 1 : d->part[d->ext].start + d->first);
            if (raw > r[i].to)
                continue;
            uint64_t at = dl_up (d, raw);
            if (at > last || last - at + 1 <= d->grain)
                at = raw;
            /* Alignment can carry a free start across a small partition. */
            if (logical)
                while (i + 1 < n && r[i + 1].from <= at)
                    i++;
            if (at > r[i].to) {
                if (logical && fallback < 0)
                    fallback = i;
                continue;
            }
            limit = logical && raw == r[i].to ? last : r[i].to;
            if (has_size && size && size - 1 > limit - at)
                continue;
            start = at;
            found = 1;
        }
        if (!found && fallback >= 0) {
            start = r[fallback].from + d->first;
            limit = r[fallback].to;
            found = start <= limit && (!has_size || !size || size - 1 <= limit - start);
        }
        if (found && logical && d->logicals && start == d->part[d->ext].start + 1) {
            start++;
            if (start > limit || (has_size && size && size - 1 > limit - start))
                return ENOSPC;
        }
        if (!found && (logical || some))
            return ENOSPC;
        if (!found) {
            start = d->last + 1;
            limit = d->last;
        }
    }
    if (start > limit)
        end = limit;                            /* nothing is left: size 0 */
    else if (!has_size)
        end = limit;
    else if (w->size_bytes)
        end = d->grain == 1 ? start + (size ? size - 1 : 0) : (stop = start + size > limit ? limit : start + size, sf_near_end (d, start, stop, limit));
    else
        end = start + (size ? size - 1 : 0);
    if (end > limit && start <= limit)
        end = limit;
    if (logical) {
        slot = 4 + d->logicals;
        d->logicals++;
    }
    p = &d->part[slot];
    memset (p, 0, sizeof *p);
    p->type = 0x83;
    if (w->type)
        sf_type (d, w->type, 1, p);
    p->used = 1;
    p->start = start;
    p->size = end + 1 - start;
    p->boot = w->boot == 1 ? 0x80 : 0;
    if (logical) {
        /* The first link is at the start of the extended partition; no other
           may be there. */
        uint64_t base = d->part[d->ext].start, back = d->first;
        p->ebr = slot == 4 ? base : start > base + back ? start - back : start == base + back && back > 1 ? base + 1
                 : start - 1;
    } else if (dl_is_extended (p->type) && d->ext < 0)
        d->ext = slot;
    return -(slot + 1);
}

static int
sf_new_gpt (struct dl_disk *d, const struct sf_want *w)
{
    struct dl_range *r = malloc (((size_t) d->slots + 2) * sizeof *r), *best = NULL;
    int slot = w->part, n;
    uint64_t start, end, limit = 0, size = w->size_bytes ? w->size / d->sector : w->size;
    struct dl_part made = { .used = 1 };
    int rc = 0;
    if (!r)
        return ENOMEM;
    if (slot < 0)
        for (slot = 0; slot < d->slots && d->part[slot].used; slot++)
            ;
    if (slot >= d->slots || d->part[slot].used) {
        rc = slot >= d->slots ? ENOSPC : EINVAL;
        goto out;
    }
    dl_guid_read (sf_short[0].guid, made.kind);
    if (w->type && sf_type (d, w->type, 1, &made)) {
        rc = EINVAL;
        goto out;
    }
    n = dl_free (d, 0, -1, r);
    if (w->has_start) {
        start = w->start_bytes ? w->start / d->sector : w->start;
        for (int i = 0; i < n; i++)
            if (start >= r[i].from && start <= r[i].to)
                best = &r[i];
        if (!best) {
            sf_warn ("Sector %" PRIu64 " already used.", start);
            rc = ERANGE;
            goto out;
        }
    } else {
        for (int i = 0; i < n; i++)
            if (!best || r[i].to - r[i].from > best->to - best->from)
                best = &r[i];
        if (!best) {
            rc = ENOSPC;
            goto out;
        }
        start = dl_up (d, best->from);
        if (best->to - best->from + 1 < d->grain) {
            rc = ENOSPC;
            goto out;
        }
        if (start > best->to || best->to - start < d->grain)
            start = best->from;                 /* a small piece from its beginning */
    }
    limit = best->to;
    /* At the end of the disk the last piece stays free. */
    if (limit == d->last && limit > start)
        limit = (dl_down (d, limit) >= start + (start % d->grain ? d->grain : 1) ? dl_down (d, limit) : limit) - 1;
    if (!w->has_size || w->size_max)
        end = limit;
    else if (w->size_bytes)
        end = d->grain == 1 ? start + (size ? size - 1 : 0) : sf_near_end (d, start, start + (size ? size - 1 : 0), limit);
    else
        end = start + size - 1;
    /* A size of 0, or one past the last number there is, ends before START. */
    if (w->has_size ? end < start : end <= start) {
        sf_warn ("Could not create partition %d", slot + 1);
        rc = EINVAL;
        goto out;
    }
    if (end > d->last) {
        sf_warn ("The last usable GPT sector is %" PRIu64 ", but %" PRIu64 " is requested.", d->last, end);
        rc = EINVAL;
        goto out;
    }
    dl_guid_new (made.uuid);
    if (w->uuid && dl_guid_read (w->uuid, made.uuid)) {
        rc = EINVAL;
        goto out;
    }
    if (w->name)
        sf_set_name (&made, w->name);
    if (w->attrs)
        sf_read_attrs (w->attrs, &made.attrs);
    made.start = start;
    made.size = end + 1 - start;
    d->part[slot] = made;
    rc = -(slot + 1);
out:
    free (r);
    return rc;
}

/* Ask until somebody says yes or no; without an answer it is no. */
static int
sf_ask (const char *question)
{
    char answer[64];
    int said = -1;
    clearerr (stdin);
    putchar ('\n');
    while (said < 0) {
        printf ("%s [Y]es/[N]o: ", question);
        fflush (stdout);
        if (!fgets (answer, sizeof answer, stdin)) {
            clearerr (stdin);
            return 0;
        }
        said = yes_answer (answer);
    }
    return said;
}

/* The signature of a file system, of swap space, or of a RAID member at START of
   the disk, or NULL; with WIPE remove all of them. PARTITIONS looks for
   partition tables, too. */
static char *
sf_signature (const struct dl_disk *d, uint64_t start, uint64_t sectors, int partitions, int wipe)
{
    char *found = NULL;
    blkid_probe probe = sectors ? blkid_new_probe () : NULL;
    if (!probe)
        return NULL;
    if (!blkid_probe_set_device (probe, d->fd, (blkid_loff_t) (start * d->sector), (blkid_loff_t) (sectors * d->sector))) {
        blkid_probe_enable_superblocks (probe, 1);
        blkid_probe_set_superblocks_flags (probe, BLKID_SUBLKS_TYPE | (wipe ? BLKID_SUBLKS_MAGIC : 0));
        blkid_probe_enable_partitions (probe, partitions);
        if (partitions && wipe)
            blkid_probe_set_partitions_flags (probe, BLKID_PARTS_MAGIC);
        while (!blkid_do_probe (probe)) {
            const char *type;
            if (!found && (!blkid_probe_lookup_value (probe, "TYPE", &type, NULL)
                           || !blkid_probe_lookup_value (probe, "PTTYPE", &type, NULL)))
                found = strdup (type);
            if (!wipe || blkid_do_wipe (probe, 0))
                break;
        }
    }
    blkid_free_probe (probe);
    return found;
}

/* A new partition: its number, or 0 after a message. */
static int
sf_new (struct dl_disk *d, const struct sf_want *w, int line)
{
    char size[64];
    int rc = d->label == DL_DOS ? sf_new_dos (d, w) : d->label == DL_GPT ? sf_new_gpt (d, w) : EINVAL;
    if (rc < 0) {
        const struct dl_part *p = &d->part[-rc - 1];
        ds_say ("Created a new partition %d of type '%s' and of size %s.\n", -rc, sf_odd_type ? "Unknown" : dl_type_name (d, p),
                ds_long_size (p->size * d->sector, size, sizeof size));
        char *type = sf_signature (d, p->start, p->size, 0, 0);
        if (type) {
            sf_warn ("Partition #%d contains a %s signature.", -rc, type);
            if (sf.wipe_parts == 2 || (sf.wipe_parts && sf_ask ("Do you want to remove the signature?"))) {
                ds_say ("The signature will be removed by a write command.\n");
                d->part[-rc - 1].wipe = 1;
            }
            free (type);
        }
        if (isatty (STDIN_FILENO) && !ds.quiet) {
            char node[4096];
            bos_human_size (p->size * d->sector, 0, size, sizeof size);
            printf ("%12s : %12" PRIu64 " %12" PRIu64 " (%s) %s\n", ds_node (d, -rc, node, sizeof node), p->start,
                    p->start + p->size - 1, size, dl_type_name (d, p));
        }
        return -rc;
    }
    if (rc == ENOSPC)
        sf_warn (d->label == DL_GPT ? "No enough free sectors available." : "No free sectors available.");
    if (sf.part < 0)
        sf_warn ("Failed to add #%d partition: %s", line, strerror (rc));
    return 0;
}

/* An extended partition that has logical ones stays one. */
static int
sf_in_use (const struct dl_disk *d, int i, const char *type, int script)
{
    struct dl_part kind;
    if (d->label != DL_DOS || i != d->ext || !d->logicals)
        return 0;
    sf_type (d, type, script, &kind);
    if (dl_is_extended (kind.type))
        return 0;
    sf_warn ("Cannot change type of the extended partition which is already used by logical partitions. "
             "Delete logical partitions first.");
    return 1;
}

/* Change the partition of -N; 0, or -1 after a message. */
static int
sf_change (struct dl_disk *d, int i, const struct sf_want *w)
{
    struct dl_part *p = &d->part[i], was = *p;
    struct dl_range *r = NULL;
    int inside = d->label == DL_DOS && i >= 4, n, fits = 0;
    uint64_t start = p->start, size = p->size, limit = 0;
    uint64_t by = w->start_bytes ? w->start / d->sector : w->start, much = w->size_bytes ? w->size / d->sector : w->size;
    if (w->type && sf_in_use (d, i, w->type, 1))
        return -1;
    if (w->type && d->label == DL_DOS && d->ext >= 0 && i != d->ext) {
        struct dl_part kind;
        sf_type (d, w->type, 1, &kind);
        if (dl_is_extended (kind.type)) {
            sf_warn ("Extended partition already exists.");
            return -1;
        }
    }
    if (w->type && sf_type (d, w->type, 1, p))
        return errno = EINVAL, sf_warn ("Failed to set partition type: %s", strerror (EINVAL)), -1;
    if (w->boot >= 0 && d->label == DL_DOS)
        p->boot = w->boot ? 0x80 : 0;
    if (d->label == DL_GPT) {
        if (w->uuid)
            dl_guid_read (w->uuid, p->uuid);
        if (w->name)
            sf_set_name (p, w->name);
        if (w->attrs)
            sf_read_attrs (w->attrs, &p->attrs);
    }
    if (w->has_start)
        start = w->start_sign > 0 ? start + by : w->start_sign < 0 ? start - by : by;
    if (w->has_size && !w->size_max)
        size = w->size_sign > 0 ? size + much : w->size_sign < 0 ? size > much ? size - much : 0 : much;
    if (start == was.start && size == was.size && !w->size_max)
        return 0;
    int wraps = (w->has_start && w->start_sign > 0 && start < by) || (w->has_start && w->start_sign < 0 && by > was.start)
                || (w->has_size && w->size_sign > 0 && size < much);
    r = malloc (((size_t) d->slots + 2) * sizeof *r);
    if (!r)
        return -1;
    n = dl_free (d, inside, i, r);
    for (int k = 0; k < n; k++)
        if ((start >= r[k].from + (inside ? d->first : 0) || start == was.start) && start >= r[k].from && start <= r[k].to) {
            limit = r[k].to;
            fits = 1;
            /* Behind a logical one a gap counts when another could start in it. */
            if (inside && was.start + was.size - 1 <= limit && was.start + was.size - 1 + d->first >= limit)
                limit = was.start + was.size - 1;
        }
    free (r);
    if (w->size_max && fits)
        size = limit - start + 1;
    if (!fits || wraps || start > limit || (w->has_size && w->size_sign < 0 && much > was.size) || (size && size - 1 > limit - start)) {
        *p = was;
        sf_warn ("Failed to resize partition #%d.", i + 1);
        return -1;
    }
    p->start = start;
    p->size = size;
    return 0;
}

/* Say that the disk has the signature TYPE. */
static void
sf_collision (const char *type)
{
    if (ds.quiet)
        return;
    if (sf.wipe)
        sf_warn ("The device contains '%s' signature and it may be removed by a write command. See sfdisk(8) man page "
                 "and --wipe option for more details.", type);
    else
        sf_warn ("The device contains '%s' signature and it may remain on the device. It is recommended to wipe the "
                 "device with wipefs(8) or sfdisk --wipe, in order to avoid possible collisions.", type);
    putchar ('\n');
}

static void
sf_session_help (void)
{
    fputs ("\nHelp:\n Commands:\n"
           "   write    save the table and leave\n"
           "   quit     show the new table, and ask before it is saved\n"
           "   abort    leave without saving\n"
           "   print    show the table as it is now\n"
           "   help     show this text\n"
           "   Ctrl-D   like 'quit'\n\n"
           " A partition:\n"
           "   <start>, <size>, <type>, <bootable>\n\n"
           "   <start>  its first sector, or bytes with a unit:\n"
           "            <number>{K,M,G,T,P,E,Z,Y}; by default the first free place\n\n"
           "   <size>   how many sectors, or bytes with a unit as above;\n"
           "            by default all that is free there\n\n"
           "   <type>   by default Linux data\n"
           "            MBR: a hex number, or L,S,Ex,X,U,R,V\n"
           "            GPT: a UUID, or L,S,H,U,R,V\n\n"
           "   <bootable>  '*' marks an MBR partition as the one to boot\n\n"
           " Example:\n   , 4G     4 GiB at the first free place\n\n", stdout);
}

static char *
sf_directory_name (const char *base)
{
    char *text = NULL;
    const char *home = bos_exported ("HOME"), *name = strrchr (sf.file ? "" : base, '/');
    name = name ? name + 1 : base;
    if (sf.file) {
        name = strrchr (base, '/');
        name = name ? name + 1 : base;
        if (asprintf (&text, "%s-%s", sf.file, name) < 0)
            return NULL;
    } else if (asprintf (&text, "%s/sfdisk-%s", home && *home ? home : ".", name) < 0)
        return NULL;
    return text;
}

/* Save SECTORS sectors from AT in a file of their own. */
static void
sf_save (const struct dl_disk *d, const char *what, const char *base, uint64_t at, uint64_t sectors)
{
    char *name = NULL;
    size_t n = (size_t) (sectors * d->sector);
    unsigned char *data = malloc (n ? n : 1);
    if (!data || asprintf (&name, "%s-0x%08" PRIx64 ".bak", base, at * d->sector) < 0)
        sf_die ("cannot allocate memory");
    if (dl_read (d, at, data, n))
        sf_die ("cannot read %s: %s", d->path, strerror (errno));
    ds_say ("%12s (offset %5" PRIu64 ", size %5zu): %s\n", what, at * d->sector, n, name);
    int fd = open (name, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0)
        sf_die ("cannot open %s: %s", name, strerror (errno));
    if (write (fd, data, n) != (ssize_t) n || close (fd))
        sf_die ("%s: write failed: %s", name, strerror (errno));
    free (data);
    free (name);
}

static void
sf_backup (const struct dl_disk *d)
{
    char *base = sf_directory_name (d->path);
    if (!base)
        sf_die ("cannot allocate memory");
    char *slash = strrchr (base, '/');
    if (slash) {
        *slash = '\0';
        int fd = open (slash == base ? "/" : base, O_DIRECTORY | O_RDONLY | O_CLOEXEC);
        *slash = '/';
        if (fd < 0 || faccessat (fd, ".", W_OK, 0)) {
            ds_say ("Backup files:\n");
            sf_die ("%s: failed to create a backup", d->path);
        }
        close (fd);
    }
    ds_say ("Backup files:\n");
    if (d->label == DL_GPT) {
        uint64_t each = dl_gpt_sectors (d, (uint32_t) d->slots);
        sf_save (d, "PMBR", base, 0, 1);
        sf_save (d, "GPT Header", base, 1, 1);
        sf_save (d, "GPT Entries", base, dl_le64 (d->header + 72), each);
        sf_save (d, "GPT Backup Entries", base, d->backup - each, each);
        sf_save (d, "GPT Backup Header", base, d->backup, 1);
    } else {
        sf_save (d, "MBR", base, 0, 1);
        for (int i = 0; i < d->logicals; i++)
            sf_save (d, "EBR", base, d->part[4 + i].ebr, 1);
    }
    ds_say ("\n");
    free (base);
}

/* The table is written: tell the user and the kernel. */
static void
sf_altered (struct dl_disk *d)
{
    ds_say ("\nThe partition table has been altered.\n");
    if (d->regular || sf.no_tell)
        return;
    ds_say ("Calling ioctl() to re-read partition table.\n");
    if (ioctl (d->fd, BLKRRPART)) {
        sf_warn ("Re-reading the partition table failed.: %s", strerror (errno));
        sf_warn ("The kernel still uses the old table. The new table will be used at the next reboot or after you run "
                 "partprobe(8) or partx(8).");
    }
}

/* Write the table, and have the kernel read it. */
static void
sf_write (struct dl_disk *d)
{
    if (!sf.act) {
        ds_say ("The partition table is unchanged (--no-act).\n");
        return;
    }
    if (dl_commit (d))
        sf_die ("%s: failed to write disklabel: %s", d->path, strerror (errno));
    sf_altered (d);
}

static void
sf_lock (struct dl_disk *d)
{
    const char *how = sf.lock ? sf.lock : bos_exported ("LOCK_BLOCK_DEVICE");
    int operation = LOCK_EX;
    if (!how || !strcasecmp (how, "no") || !strcmp (how, "0"))
        return;
    if (!strcasecmp (how, "nonblock"))
        operation |= LOCK_NB;
    else if (strcasecmp (how, "yes") && strcmp (how, "1"))
        sf_die ("unsupported lock mode: %s", how);
    if (flock (d->fd, operation))
        sf_die (errno == EWOULDBLOCK ? "%s: device already locked" : "%s: failed to get lock", d->path);
}

static void
sf_open (struct dl_disk *d, const char *path, int writable)
{
    int error = dl_open (d, path, writable, sf.sector);
    if (error)
        sf_die ("cannot open %s: %s", path, strerror (error));
    if (writable)
        sf_lock (d);
    ds_too_large (d);
}

/* Move the SECTORS of the partition of -N from FROM to TO; 0, or -1. */
static int
sf_move (struct dl_disk *d, uint64_t from, uint64_t to, uint64_t sectors)
{
    uint64_t step = (1 << 20) / d->sector, steps = (sectors + step - 1) / step, done = 0;
    unsigned char *data = malloc (step * d->sector);
    char node[4096], *name = NULL;
    FILE *log = NULL;
    int rc = 0;
    if (!data)
        sf_die ("cannot allocate memory");
    ds_node (d, sf.part + 1, node, sizeof node);
    if (sf.move_log) {
        const char *base = strrchr (node, '/'), *home = bos_exported ("HOME");
        int plain = strcmp (sf.move_log, "@default") != 0;
        if (asprintf (&name, "%s%s-%s.move", plain ? sf.move_log : home && *home ? home : ".", plain ? "" : "/sfdisk",
                      base ? base + 1 : node) < 0)
            sf_die ("cannot allocate memory");
    }
    if (!ds.quiet) {
        printf ("\nData move:%s\n", sf.act ? "" : " (--no-act)");
        if (name)
            printf (" typescript file: %s\n", name);
        printf ("  start sector: (from/to) %" PRIu64 " / %" PRIu64 "\n  sectors: %" PRIu64 "\n  step size: %" PRIu64
                " bytes\n\n", from, to, sectors, step * d->sector);
    }
    if (name && !(log = fopen (name, "w"))) {
        rc = errno;
        sf_warn ("cannot open %s: %s", name, strerror (rc));
        goto out;
    }
    if (log) {
        unsigned long long n = d->sector;
        fprintf (log, "# sfdisk: util-linux 2.41 (bash-os)\n# Disk: %s\n# Partition: %d\n# Operation: move data\n"
                 "# Sector size: %u\n", node, sf.part + 1, d->sector);
        fprintf (log, "# Original start offset (sectors/bytes): %llu/%llu\n# New start offset (sectors/bytes): %llu/%llu\n",
                 (unsigned long long) from, from * n, (unsigned long long) to, to * n);
        fprintf (log, "# Area size (sectors/bytes): %llu/%llu\n# Step size (sectors/bytes): %llu/%llu\n# Steps: %llu\n#\n"
                 "# <step>: <from> <to> (step offsets in bytes)\n", (unsigned long long) sectors, sectors * n,
                 (unsigned long long) step, step * n, (unsigned long long) steps);
    }
    for (uint64_t i = 1; done < sectors; i++) {
        uint64_t n = sectors - done < step ? sectors - done : step;
        /* From the side where nothing is overwritten that is still needed. */
        uint64_t at = to > from && to - from < sectors ? sectors - done - n : done;
        if (log)
            fprintf (log, "%05" PRIu64 ": %12" PRIu64 " %12" PRIu64 "\n", i, (from + at) * d->sector, (to + at) * d->sector);
        if (sf.act) {
            int bad = dl_read (d, from + at, data, (size_t) n * d->sector);
            if (bad || dl_write (d, to + at, data, (size_t) n * d->sector)) {
                rc = errno ? errno : EIO;
                sf_warn ("cannot %s at offset: %" PRIu64 "; %s", bad ? "read" : "write",
                         (bad ? from + at : to + at) * d->sector, strerror (rc));
                break;
            }
            if (sf.move_fsync)
                fsync (d->fd);
        }
        done += n;
    }
    if (log && fclose (log) && !rc)
        sf_warn ("%s: write failed", name);
    if (!sf.act)
        ds_say ("Your data has not been moved (--no-act).\n");
out:
    if (rc)
        builtin_error ("%s: failed to move data: %s", node, strerror (rc));
    free (name);
    free (data);
    return rc ? -1 : 0;
}

static int
sf_script (const char *path)
{
    struct dl_disk d;
    struct sf_head head = { 0 };
    struct sf_want w;
    char *line = NULL;
    size_t room = 0;
    int number = 0, next = 0, created = 0, fresh = 0, wiped = 0, made = 0, end = 0, had, tty = isatty (STDIN_FILENO);
    enum { S_EOF, S_WRITE, S_QUIT, S_ABORT, S_WRONG, S_FAILED };
    uint64_t old_start = 0, old_size = 0;
    char node[4096], *signature;

    sf_open (&d, path, 1);
    had = d.label;
    if (sf.part >= 0) {
        if (!d.label)
            sf_die ("%s: cannot modify partition %d: no partition table was found", path, sf.part + 1);
        int slots = d.label == DL_DOS ? 4 + d.logicals : d.slots;
        if (sf.part > slots)
            sf_die ("%s: cannot modify partition %d: partition table contains only %d partitions", path, sf.part + 1, slots);
        if (sf.part >= d.slots || !d.part[sf.part].used)
            sf_warn ("warning: %s: partition %d is not defined yet", path, sf.part + 1);
        created = 1;
        next = sf.part;
        if (next < d.slots) {
            old_start = d.part[next].start;
            old_size = d.part[next].size;
        }
    } else if (sf.append) {
        created = 1;
        next = 1;
        for (int i = 0; i < d.slots; i++)
            if (d.part[i].used)
                next = i + 1;
    }
    if (sf.backup && had)
        sf_backup (&d);
    signature = sf_signature (&d, 0, d.sectors, 0, 0);
    if (!ds.quiet) {
        if (tty)
            printf ("\nWelcome to sfdisk (util-linux 2.41).\nChanges will remain in memory only, until you decide to write "
                    "them.\nBe careful before using the write command.\n\n");
        if (!sf.no_reread && sf.act) {
            printf ("Checking that no-one is using this disk right now ...");
            if (!d.regular && ioctl (d.fd, BLKRRPART) && errno == EBUSY) {
                printf (" FAILED\n\n");
                sf_warn ("This disk is currently in use - repartitioning is probably a bad idea.\nUmount all file "
                         "systems, and swapoff all swap partitions on this disk.\nUse the --no-reread flag to suppress "
                         "this check.\n");
                if (!sf.force)
                    sf_die ("Use the --force flag to overrule all checks.");
            } else
                printf (" OK\n\n");
        }
        if (signature)
            sf_collision (signature);
        ds_disk (&d);
        if (d.label) {
            printf ("\nOld situation:\n");
            ds_table (&d, 1);
        }
    }
    if (tty && !ds.quiet && !d.label)
        printf ("\nsfdisk is going to create a new '%s' disk label.\nUse 'label: <name>' before you define a first "
                "partition\nto override the default.\n", sf.label ? sf.label : "dos");
    if (tty && !ds.quiet)
        printf ("\nType 'help' to get more information.\n");
    ds_say ("\n");
    if (sf.append && d.label == DL_DOS && sf.part < 0 && d.ext < 0 && d.part[0].used && d.part[1].used && d.part[2].used
        && d.part[3].used) {
        ds_say ("All partitions used.\n");
        end = S_QUIT;
        goto done;
    }
    for (;;) {
        char *s;
        ssize_t n;
        if (!ds.quiet || tty) {
            if (created && next >= 0)
                printf ("%s: ", ds_node (&d, next + 1, node, sizeof node));
            else
                printf (">>> ");
            if (tty)
                fflush (stdout);
        }
        do {
            number++;
            n = getline (&line, &room, stdin);
            s = n > 0 ? sf_trim (line) : NULL;
            if (s && *s == '#')
                *s = '\0';
        } while (s && !*s);
        if (!s) {
            end = S_EOF;
            break;
        }
        if (!strcmp (s, "write") || !strcmp (s, "quit") || !strcmp (s, "abort")) {
            end = *s == 'w' ? S_WRITE : *s == 'q' ? S_QUIT : S_ABORT;
            break;
        }
        if (!strcmp (s, "print")) {
            ds_table (&d, 1);
            continue;
        }
        if (!strcmp (s, "help")) {
            sf_session_help ();
            continue;
        }
        int is = made ? 0 : sf_header (&d, &head, s);
        if (is > 0)
            continue;
        if (is < 0 || sf_partition (s, &w)) {
            if (tty) {
                sf_warn ("unsupported command");
                continue;
            }
            sf_warn ("line %d: unsupported command", number);
            end = S_WRONG;
            break;
        }
        if (head.sector && head.sector != d.sector) {
            if (w.has_start && !w.start_bytes)
                w.start = w.start * head.sector / d.sector;
            if (w.has_size && !w.size_bytes)
                w.size = w.size * head.sector / d.sector;
        }
        if (sf.part >= 0) {
            if (sf.part < d.slots && d.part[sf.part].used) {
                if (sf_change (&d, sf.part, &w)) {
                    if (tty)
                        continue;
                    end = S_FAILED;
                    break;
                }
            } else if (d.label == DL_DOS ? w.part = sf.part < 4 ? -1 : sf.part, !sf_new (&d, &w, sf.part + 1)
                                         : !sf_new (&d, &w, sf.part + 1)) {
                if (tty)
                    continue;
                end = S_FAILED;
                break;
            }
            made = 1;
            end = S_QUIT;
            break;
        }
        if (!created) {
            int error = sf_label (&d, &head, had, sf.label, sf.force);
            if (error) {
                sf_warn ("Failed to apply script headers, disk label not created: %s", strerror (error));
                if (tty)
                    continue;
                end = S_FAILED;
                break;
            }
            created = fresh = 1;
            if (signature)
                sf_collision (signature);
            else if (sf.wipe_never && had && had != d.label)
                sf_collision (had == DL_GPT ? "gpt" : "dos");
            if (!tty)
                ds_say ("%s: ", ds_node (&d, next + 1, node, sizeof node));
        }
        int slot = sf_new (&d, &w, next + 1);
        if (!slot) {
            if (tty)
                continue;
            end = S_FAILED;
            break;
        }
        made = 1;
        next = slot;
        int left = 0;
        for (int i = 0; i < (d.label == DL_DOS ? 4 : d.slots); i++)
            left += !d.part[i].used;
        if (!left && d.ext < 0) {
            ds_say ("All partitions used.\n");
            end = S_QUIT;
            break;
        }
    }
done:
    free (line);
    if (end == S_EOF)
        ds_say ("Done.\n");
    if ((end == S_EOF || end == S_WRITE) && !created && head.label) {
        /* A script of nothing but a label makes an empty table. */
        int error = sf_label (&d, &head, had, sf.label, sf.force);
        if (error) {
            sf_warn ("Failed to apply script headers, disk label not created.");
            end = S_FAILED;
        }
    }
    if (end != S_ABORT && end != S_FAILED && !ds.quiet) {
        printf ("\nNew situation:\n");
        ds_identity (&d);
        ds_table (&d, 1);
    }
    if (end <= S_QUIT)
        for (int i = 0; i < d.slots; i++)
            if (d.part[i].used && d.part[i].wipe)
                ds_say ("%sFilesystem/RAID signature on partition %d will be wiped.\n", wiped++ ? "" : "\n", i + 1);
    if (end >= S_ABORT) {
        ds_say ("Leaving.\n\n");
        dl_close (&d);
        return 1;
    }
    if (tty && (end == S_EOF || end == S_QUIT) && !sf_ask ("Do you want to write this to disk?")) {
        ds_say ("Leaving.\n");
        dl_close (&d);
        return 0;
    }
    if (!d.label && sf.act) {
        dl_close (&d);
        return 1;
    }
    if (d.label == DL_GPT && sf.act)
        for (int i = 0; i < d.slots; i++)
            for (int k = 0; k < i; k++) {
                const struct dl_part *a = &d.part[i], *b = &d.part[k];
                if (a->used && b->used && a->size && b->size && a->start < b->start + b->size && b->start < a->start + a->size) {
                    dl_close (&d);
                    return 1;
                }
            }
    if (sf.act) {
        for (int i = 0; i < d.slots; i++)
            if (d.part[i].used && d.part[i].wipe)
                free (sf_signature (&d, d.part[i].start, d.part[i].size, 0, 1));
        if (fresh && ((sf.wipe && signature) || (!sf.wipe_never && had && had != d.label)))
            free (sf_signature (&d, 0, d.sectors, 1, 1));
    }
    free (signature);
    if (fresh && sf.wipe)
        memset (d.mbr, 0, 440);                 /* a boot loader, too */
    int rc = 0;
    if (sf.move && old_size) {
        const struct dl_part *p = &d.part[sf.part];
        const char *why = p->start == old_start ? "start of the partition has not been moved"
                          : p->size < old_size ? "new partition is smaller than original" : NULL;
        if (!sf.act)
            sf_write (&d);
        else if (dl_commit (&d))
            sf_die ("%s: failed to write disklabel: %s", d.path, strerror (errno));
        if (why) {
            builtin_error ("%s; ignoring --move-data", why);
            rc = 1;
        } else
            rc = sf_move (&d, old_start, p->start, old_size) != 0;
        if (!rc && sf.act)
            sf_altered (&d);
    } else
        sf_write (&d);
    dl_close (&d);
    return rc;
}

/* ---- the other commands ---- */

static void
sf_need_label (const struct dl_disk *d)
{
    if (!d->label)
        sf_die ("%s: does not contain a recognized partition table", d->path);
}

static int
sf_part_number (const char *s)
{
    char *end;
    errno = 0;
    long v = strtol (s, &end, 10);
    if (end != s && !*end && !v)
        sf_die ("partition number must be a positive number");
    if (end == s || *end || errno || v < 1 || v > INT_MAX)
        sf_die ("failed to parse partition number: '%s'", s);
    return (int) v - 1;
}

static void
sf_activate (struct dl_disk *d, char **arg, int n)
{
    int nested = d->label == DL_GPT, changed = 0;
    struct dl_part pmbr[4], *part = d->part;
    if (nested) {
        ds_say ("Activation is unsupported for GPT -- entering nested PMBR.\n");
        for (int i = 0; i < 4; i++)
            dl_dos_entry (&pmbr[i], d->mbr + 446 + 16 * i, 0);
        part = pmbr;
    } else if (d->label != DL_DOS)
        sf_die ("toggle boot flags is supported for MBR or PMBR only");
    if (!n) {
        char node[4096];
        for (int i = 0; i < 4; i++)
            if (part[i].used && part[i].boot == 0x80)
                printf ("%s\n", ds_node (d, i + 1, node, sizeof node));
        return;
    }
    int slots = nested ? 4 : 4 + d->logicals;
    for (int i = 0; i < slots; i++)
        if (part[i].used && part[i].boot == 0x80) {
            part[i].boot = 0;
            ds_say ("The bootable flag on partition %d is disabled now.\n", i + 1);
        }
    for (int i = 0; i < n && strcmp (arg[0], "-"); i++) {
        int k = sf_part_number (arg[i]);
        if (k >= slots)
            sf_die ("%s: partition %d: failed to toggle bootable flag", d->path, i + 2);
        if (dl_is_extended (part[k].type) && part[k].used)
            sf_warn ("Partition %d: is an extended partition.", k + 1);
        part[k].boot = 0x80;
        part[k].used = 1;
        ds_say ("The bootable flag on partition %d is enabled now.\n", k + 1);
        changed = 1;
    }
    (void) changed;
    if (nested)
        for (int i = 0; i < 4; i++)
            d->mbr[446 + 16 * i] = part[i].boot;
    sf_write (d);
}

static void
sf_delete (struct dl_disk *d, char **arg, int n)
{
    if (!n) {
        for (int i = 0; i < d->slots; i++) {
            free (d->part[i].sector);
            memset (&d->part[i], 0, sizeof d->part[i]);
        }
        d->ext = -1;
        d->logicals = 0;
    }
    for (int k = 0; k < n; k++) {
        int i = sf_part_number (arg[k]);
        if (i >= d->slots || !d->part[i].used)
            sf_die ("%s: partition %d: failed to delete", d->path, i + 1);
        if (d->label == DL_DOS && i >= 4) {
            struct dl_part *p = &d->part[i];
            if (i == 4 && d->logicals > 1) {
                /* The chain begins at the start of the extended partition. */
                unsigned char *s = p->sector;
                p->sector = p[1].sector;
                p[1].sector = s;
                unsigned char where = p->where;
                p->where = p[1].where;
                p[1].where = where;
                p[1].ebr = p->ebr;
            }
            free (p->sector);
            memmove (p, p + 1, (size_t) (4 + d->logicals - 1 - i) * sizeof *p);
            d->logicals--;
            memset (&d->part[4 + d->logicals], 0, sizeof *p);
            continue;
        }
        if (d->label == DL_DOS && i == d->ext) {
            for (int j = 4; j < 4 + d->logicals; j++) {
                free (d->part[j].sector);
                memset (&d->part[j], 0, sizeof d->part[j]);
            }
            d->logicals = 0;
            d->ext = -1;
        }
        memset (&d->part[i], 0, sizeof d->part[i]);
    }
    sf_write (d);
}

static int
sf_by_start (const void *a, const void *b)
{
    const struct dl_part *x = a, *y = b;
    if (!x->used || !y->used)
        return y->used - x->used;
    return x->start < y->start ? -1 : x->start > y->start;
}

static void
sf_reorder (struct dl_disk *d)
{
    if (!ds_wrong_order (d, 1)) {
        ds_say ("Nothing to do. Ordering is correct already.\n");
        return;
    }
    if (d->label == DL_DOS) {
        qsort (d->part, 4, sizeof *d->part, sf_by_start);
        d->ext = -1;
        for (int i = 0; i < 4; i++)
            if (d->ext < 0 && d->part[i].used && dl_is_extended (d->part[i].type))
                d->ext = i;
        if (d->logicals)
            qsort (d->part + 4, (size_t) d->logicals, sizeof *d->part, sf_by_start);
        /* The links stay where they are, in their order. */
        for (int i = 1; i < d->logicals; i++)
            for (int k = i; k > 0 && d->part[4 + k].ebr < d->part[3 + k].ebr; k--) {
                uint64_t other = d->part[4 + k].ebr;
                d->part[4 + k].ebr = d->part[3 + k].ebr;
                d->part[3 + k].ebr = other;
            }
    } else
        qsort (d->part, (size_t) d->slots, sizeof *d->part, sf_by_start);
    ds_say ("Partitions order fixed.\n");
    sf_write (d);
}

static void
sf_field (struct dl_disk *d, int command, const char *number, const char *value)
{
    static const char *const what[] = { [SF_PART_LABEL] = "name", [SF_PART_TYPE] = "type", [SF_PART_UUID] = "UUID",
                                        [SF_PART_ATTRS] = "attributes" };
    int i = sf_part_number (number), slots = d->label == DL_DOS ? 4 + d->logicals : d->slots;
    char old[512], new[512];
    struct dl_part *p;
    if (!d->label)
        sf_die ("%s: no partition table found", d->path);
    if (i >= slots)
        sf_die ("%s: partition %d: partition table contains only %d partitions", d->path, i + 1, slots);
    p = &d->part[i];
    if (!p->used)
        sf_die ("%s: partition %d: partition is unused", d->path, i + 1);
    if (!value) {
        if (command == SF_PART_TYPE && d->label == DL_DOS)
            snprintf (old, sizeof old, "%2x", p->type);
        else if (command == SF_PART_TYPE)
            ds_cell (d, i, SC_TYPE_UUID, old, sizeof old);
        else if (command == SF_PART_ATTRS)
            ds_cell (d, i, SC_ATTRS, old, sizeof old);
        else if (d->label == DL_DOS)
            sf_die ("%s: partition %d: failed to get partition %s", d->path, i + 1, what[command]);
        else
            ds_cell (d, i, command == SF_PART_UUID ? SC_UUID : SC_NAME, old, sizeof old);
        if (command != SF_PART_ATTRS || *old)
            printf ("%s\n", old);
        return;
    }
    switch (command) {
    case SF_PART_TYPE:
        if (sf_in_use (d, i, value, 0) || sf_type (d, value, 0, p))
            sf_die ("%s: partition %d: failed to set partition type", d->path, i + 1);
        if (d->label == DL_DOS && !p->type && !sf_odd_type)
            sf_warn ("Type 0 means free space to many systems. Having partitions of type 0 is probably unwise.");
        break;
    case SF_PART_LABEL:
        if (d->label == DL_GPT) {
            ds_name (p, old);
            if (sf_set_name (p, value)) {
                sf_warn ("Failed to translate partition name, name not changed.: %s", strerror (0));
                break;
            }
            ds_say ("Partition name changed from '%s' to '%s'.\n", old, ds_name (p, new));
        }
        break;
    case SF_PART_UUID:
        if (d->label == DL_GPT) {
            dl_guid_text (p->uuid, old);
            if (dl_guid_read (value, p->uuid))
                sf_die ("%s: partition %d: failed to set partition UUID", d->path, i + 1);
            ds_say ("Partition UUID changed from %s to %s.\n", old, dl_guid_text (p->uuid, new));
        }
        break;
    case SF_PART_ATTRS:
        if (d->label == DL_GPT && sf_read_attrs (value, &p->attrs))
            sf_die ("%s: partition %d: failed to set partition attributes", d->path, i + 1);
        break;
    }
    sf_write (d);
}

static void
sf_disk_id (struct dl_disk *d, const char *value)
{
    char old[40], new[40], *end;
    if (!value) {
        if (d->label)
            printf ("%s\n", ds_id (d, old));
        return;
    }
    if (!d->label)
        sf_die ("%s: failed to set disklabel ID", d->path);
    ds_id (d, old);
    if (d->label == DL_DOS) {
        errno = 0;
        unsigned long v = strtoul (value, &end, 0);
        if (end == value || *end || errno || v > UINT32_MAX) {
            sf_warn ("Incorrect value.");
            sf_die ("%s: failed to set disklabel ID", d->path);
        }
        d->dos_id = (uint32_t) v;
    } else if (dl_guid_read (value, d->gpt_id)) {
        sf_warn ("Failed to parse your UUID.");
        sf_die ("%s: failed to set disklabel ID", d->path);
    }
    ds_say ("Disk identifier changed from %s to %s.\n", old, ds_id (d, new));
    sf_write (d);
}

static void
sf_relocate (struct dl_disk *d, const char *how)
{
    int mini = !strcmp (how, "gpt-bak-mini");
    if (d->label == DL_GPT) {
        uint64_t each = dl_gpt_sectors (d, (uint32_t) d->slots), last = d->sectors - each - 2, used = 0;
        for (int i = 0; i < d->slots; i++)
            if (d->part[i].used && d->part[i].start + d->part[i].size > used)
                used = d->part[i].start + d->part[i].size;
        if (mini)
            last = used > d->first ? used : d->first;
        d->last = last;
        d->backup = last + each + 1;
    }
    sf_write (d);
}

static void
sf_discard (struct dl_disk *d)
{
    struct dl_range *r = NULL;
    int n;
    if (!d->label) {
        sf_warn ("failed to gather unpartitioned space: %s", strerror (0));
        _exit (EXECUTION_FAILURE);
    }
    n = sf_free_ranges (d, &r);
    for (int i = 0; i < n; i++) {
        uint64_t range[2] = { r[i].from * d->sector, (r[i].to - r[i].from + 1) * d->sector };
        printf ("Discarding region %" PRIu64 "-%" PRIu64 "\n", r[i].from, r[i].to);
        if (sf.act && ioctl (d->fd, BLKDISCARD, range)) {
            sf_warn ("BLKDISCARD ioctl failed: %s", strerror (d->regular ? ENOTTY : errno));
            bos_finish_output (0);
            _exit (EXECUTION_FAILURE);
        }
    }
    free (r);
}

static void
sf_list_types (void)
{
    const char *kind = sf.label ? sf.label : "dos";
    if (strcmp (kind, "dos") && strcmp (kind, "gpt"))
        sf_die ("unsupported label '%s'", kind);
    printf ("Id  Name\n\n");
    if (!strcmp (kind, "dos"))
        for (size_t i = 0; i < sizeof dl_dos_types / sizeof *dl_dos_types; i++)
            printf ("%2x  %s\n", dl_dos_types[i].code, dl_dos_types[i].name);
    else
        for (size_t i = 0; i < sizeof dl_gpt_types / sizeof *dl_gpt_types; i++)
            printf ("%s  %s\n", dl_gpt_types[i].guid, dl_gpt_types[i].name);
}

/* The commands that take several devices, or all of the system. */
static int
sf_for_each (int command, char **arg, int n)
{
    char **list = arg, *all[256];
    int rc = 0, count = n;
    if (!n) {
        list = all;
        count = ds_all (all, 256);
    }
    for (int i = 0, shown = 0; i < count; i++) {
        struct dl_disk d;
        struct stat st;
        if (command == SF_VERIFY && i && !ds.quiet)
            printf (" \n");
        int error = dl_open (&d, list[i], 0, sf.sector);
        if (error == EINVAL && command == SF_SIZE && !stat (list[i], &st) && S_ISREG (st.st_mode)) {
            puts ("0");
            continue;
        }
        if (error) {
            if (n || error != ENOMEDIUM) {
                builtin_error ("cannot open %s: %s", list[i], strerror (error));
                rc = n > 0 && command != SF_SIZE;
                if (command == SF_VERIFY || command == SF_GEOMETRY)
                    break;
            }
            continue;
        }
        if (command == SF_SIZE)
            rc = 0;                             /* the last one counts */
        switch (command) {
        case SF_LIST:
            if (n ? i : shown++)
                printf ("\n\n");
            ds_disk (&d);
            if (ds_table (&d, 1) < 0) {
                dl_close (&d);
                return 1;
            }
            if (sf.verify && !ds.quiet)
                sf_verify (&d);
            break;
        case SF_FREE:
            if (n ? i : shown++ && d.label)
                printf ("\n\n");
            sf_list_free (&d);
            break;
        case SF_VERIFY:
            if (ds.quiet)
                break;
            ds_head ("%s:", list[i]);
            sf_verify (&d);
            break;
        case SF_GEOMETRY:
            if (!ds.quiet)
                printf ("%s: %" PRIu64 " cylinders, 255 heads, 63 sectors/track\n", list[i], d.sectors / (255 * 63));
            break;
        case SF_SIZE:
            printf ("%" PRIu64 "\n", d.bytes / 1024);
            break;
        }
        dl_close (&d);
    }
    return rc;
}

static int
sf_wipe_mode (const char *s)
{
    if (strcmp (s, "auto") && strcmp (s, "never") && strcmp (s, "always"))
        sf_die ("unsupported wipe mode");
    return *s == 'n' ? 0 : s[1] == 'l' ? 2 : 1;
}

static void
sf_main (int argc, char **argv)
{
    enum { O_BYTES = BOS_OPT_FIRST, O_COLOR, O_DELETE, O_DISCARD, O_ID, O_LOCK, O_MOVE, O_MOVE_FSYNC, O_NO_REREAD,
           O_NO_TELL, O_ATTRS, O_LABEL, O_TYPE, O_UUID, O_RELOCATE, O_SECTOR };
    static const struct bos_longopt longs[] = {
        { "activate", BOS_NO_ARG, 'A' }, { "append", BOS_NO_ARG, 'a' }, { "backup", BOS_NO_ARG, 'b' },
        { "backup-pt-sectors", BOS_NO_ARG, 'B' }, { "backup-file", BOS_REQ_ARG, 'O' },
        { "bytes", BOS_NO_ARG, O_BYTES }, { "color", BOS_OPT_ARG, O_COLOR }, { "lock", BOS_OPT_ARG, O_LOCK },
        { "delete", BOS_NO_ARG, O_DELETE }, { "dump", BOS_NO_ARG, 'd' }, { "discard-free", BOS_NO_ARG, O_DISCARD },
        { "help", BOS_NO_ARG, 'h' }, { "force", BOS_NO_ARG, 'f' }, { "json", BOS_NO_ARG, 'J' },
        { "label", BOS_REQ_ARG, 'X' }, { "label-nested", BOS_REQ_ARG, 'Y' }, { "list", BOS_NO_ARG, 'l' },
        { "list-free", BOS_NO_ARG, 'F' }, { "list-types", BOS_NO_ARG, 'T' }, { "no-act", BOS_NO_ARG, 'n' },
        { "no-reread", BOS_NO_ARG, O_NO_REREAD }, { "no-tell-kernel", BOS_NO_ARG, O_NO_TELL },
        { "move-data", BOS_OPT_ARG, O_MOVE }, { "move-use-fsync", BOS_NO_ARG, O_MOVE_FSYNC },
        { "output", BOS_REQ_ARG, 'o' }, { "partno", BOS_REQ_ARG, 'N' }, { "reorder", BOS_NO_ARG, 'r' },
        { "show-geometry", BOS_NO_ARG, 'g' }, { "quiet", BOS_NO_ARG, 'q' }, { "relocate", BOS_NO_ARG, O_RELOCATE },
        { "verify", BOS_NO_ARG, 'V' }, { "version", BOS_NO_ARG, 'v' }, { "wipe", BOS_REQ_ARG, 'w' },
        { "wipe-partitions", BOS_REQ_ARG, 'W' }, { "sector-size", BOS_REQ_ARG, O_SECTOR },
        { "part-uuid", BOS_NO_ARG, O_UUID }, { "part-label", BOS_NO_ARG, O_LABEL }, { "part-type", BOS_NO_ARG, O_TYPE },
        { "part-attrs", BOS_NO_ARG, O_ATTRS }, { "disk-id", BOS_NO_ARG, O_ID }, { "show-size", BOS_NO_ARG, 's' },
        { "show-pt-geometry", BOS_NO_ARG, 'G' }, { "unit", BOS_REQ_ARG, 'u' }, { "Linux", BOS_NO_ARG, 'L' },
        { "change-id", BOS_NO_ARG, 'c' }, { "id", BOS_NO_ARG, 'c' }, { "print-id", BOS_NO_ARG, 'c' }, { NULL, 0, 0 }
    };
    bos_getopt g;
    struct dl_disk d;
    int option, command = 0, writable, rc = 0;
    char **arg;
    int n;
    (void) argc;
    (void) argv;
    memset (&sf, 0, sizeof sf);
    memset (&ds, 0, sizeof ds);
    ds_color (NULL);
    dl_quiet = 0;
    sf.act = 1;
    sf.part = -1;
    sf.wipe = sf.wipe_parts = 1;
    bos_getopt_init (&g, sf_prog, "aAbBcdfFgGhJlLo:O:nN:qrsTu:vVX:Y:w:W:", longs, sf_words);
    while ((option = bos_getopt_next (&g)) != -1) {
        char *end;
        switch (option) {
        case 'A': command = SF_ACTIVATE; break;
        case 'a': sf.append = 1; break;
        case 'b': sf.backup = 1; break;
        case 'B': command = SF_BACKUP; break;
        case 'c':
            sf_warn ("sfdisk: --id is deprecated in favour of --part-type");
            command = SF_PART_TYPE;
            break;
        case 'd': if (command != SF_JSON)
                command = SF_DUMP;
            break;
        case 'f': sf.force = 1; break;
        case 'F': command = SF_FREE; break;
        case 'g':
        case 'G': command = SF_GEOMETRY; break;
        case 'J': command = SF_JSON; break;
        case 'l': command = SF_LIST; break;
        case 'L': builtin_error ("--Linux option is unnecessary and deprecated"); break;
        case 'o': ds.output = g.optarg; break;
        case 'O':
            sf.backup = 1;
            sf.file = g.optarg;
            break;
        case 'n': sf.act = 0; break;
        case 'N': sf.part = strcmp (g.optarg, "0") ? sf_part_number (g.optarg) : -1; break;
        case 'q': ds.quiet = dl_quiet = 1; break;
        case 'r': command = SF_REORDER; break;
        case 's': command = SF_SIZE; break;
        case 'T': command = SF_TYPES; break;
        case 'u':
            if (strcmp (g.optarg, "S"))
                sf_die ("unsupported unit '%s'", g.optarg);
            break;
        case 'V':
            sf.verify = 1;
            if (!command)
                command = SF_VERIFY;
            break;
        case 'X': sf.label = g.optarg; break;
        case 'Y': break;
        case 'w': sf.wipe = sf_wipe_mode (g.optarg); break;
        case 'W': sf.wipe_parts = sf_wipe_mode (g.optarg); break;
        case O_BYTES: ds.bytes = 1; break;
        case O_COLOR:
            if (ds_color (g.optarg))
                sf_die ("unsupported color mode: '%s'", g.optarg);
            break;
        case O_DELETE: command = SF_DELETE; break;
        case O_DISCARD: command = SF_DISCARD; break;
        case O_ID: command = SF_DISK_ID; break;
        case O_LOCK:
            sf.lock = g.optarg ? g.optarg + (*g.optarg == '=') : "yes";
            break;
        case O_MOVE:
            sf.move = 1;
            sf.move_log = g.optarg;
            break;
        case O_MOVE_FSYNC: sf.move_fsync = 1; break;
        case O_NO_REREAD: sf.no_reread = 1; break;
        case O_NO_TELL: sf.no_tell = 1; break;
        case O_ATTRS: command = SF_PART_ATTRS; break;
        case O_LABEL: command = SF_PART_LABEL; break;
        case O_TYPE: command = SF_PART_TYPE; break;
        case O_UUID: command = SF_PART_UUID; break;
        case O_RELOCATE: command = SF_RELOCATE; break;
        case O_SECTOR:
            sf.sector = (uint32_t) strtoul (g.optarg, &end, 10);
            if (end == g.optarg || *end)
                sf_die ("invalid sector size argument: '%s'", g.optarg);
            if (sf.sector < 512 || sf.sector > 65536 || sf.sector & (sf.sector - 1))
                sf_die ("invalid sector size argument");
            break;
        case 'h':
            if (!bos_gnu_help ("sfdisk"))
                builtin_help ();
            return;
        case 'v':
            puts ("sfdisk from util-linux 2.41 (bash-os)");
            return;
        default: _exit (EXECUTION_FAILURE);
        }
    }
    /* What is not said is done when somebody sits there. */
    sf.wipe_never = !sf.wipe;
    sf.wipe = sf.wipe == 2 || (sf.wipe && isatty (STDIN_FILENO));
    sf.wipe_parts = sf.wipe_parts == 2 ? 2 : sf.wipe_parts && isatty (STDIN_FILENO);
    arg = g.operands;
    n = g.noperands;
    if (command == SF_TYPES) {
        sf_list_types ();
        return;
    }
    if (command == SF_LIST || command == SF_FREE || command == SF_VERIFY || command == SF_GEOMETRY || command == SF_SIZE) {
        rc = sf_for_each (command, arg, n);
        goto out;
    }
    if (!n)
        sf_die ("no disk device specified");
    if (sf.move && sf.part < 0 && !command)
        sf_die ("--movedata requires -N");
    if (!command) {
        if (n > 1)
            sf.part = sf_part_number (arg[1]) + 1;      /* so counts the original here */
        rc = sf_script (arg[0]);
        goto out;
    }
    if (command == SF_RELOCATE) {
        if (n < 2)
            sf_die ("no disk device specified");
        if (strcmp (arg[0], "gpt-bak-mini") && strcmp (arg[0], "gpt-bak-std"))
            sf_die ("unsupported relocation operation");
        sf_open (&d, arg[1], 1);
        if (!d.label)
            _exit (EXECUTION_FAILURE);
        sf_relocate (&d, arg[0]);
        dl_close (&d);
        return;
    }
    if (command >= SF_PART_LABEL && command <= SF_PART_ATTRS) {
        if (n < 2)
            sf_die ("no partition number specified");
        if (n > 3)
            sf_die ("unexpected arguments");
    } else if (n > (command == SF_DISK_ID ? 2 : command == SF_ACTIVATE || command == SF_DELETE ? INT_MAX : 1))
        sf_die ("unexpected arguments");
    writable = command == SF_DELETE || command == SF_REORDER || command == SF_DISCARD
               || (command == SF_ACTIVATE && n > 1) || (command == SF_DISK_ID && n > 1)
               || (command >= SF_PART_LABEL && command <= SF_PART_ATTRS && n > 2);
    sf_open (&d, arg[0], writable);
    if (writable && sf.backup)
        sf_backup (&d);
    switch (command) {
    case SF_DUMP:
        sf_need_label (&d);
        sf_dump (&d, stdout);
        break;
    case SF_JSON:
        sf_need_label (&d);
        sf_json (&d);
        break;
    case SF_BACKUP:
        sf_need_label (&d);
        sf_backup (&d);
        break;
    case SF_REORDER:
    case SF_DELETE:
        if (d.label && command == SF_REORDER)
            sf_reorder (&d);
        else if (command == SF_DELETE && (d.label || n > 1))
            sf_delete (&d, arg + 1, n - 1);
        else
            _exit (EXECUTION_FAILURE);
        break;
    case SF_ACTIVATE: sf_activate (&d, arg + 1, n - 1); break;
    case SF_DISK_ID: sf_disk_id (&d, n > 1 ? arg[1] : NULL); break;
    case SF_DISCARD: sf_discard (&d); break;
    default: sf_field (&d, command, arg[1], n > 2 ? arg[2] : NULL);
    }
    dl_close (&d);
out:
    if (rc) {
        bos_finish_output (0);
        _exit (EXECUTION_FAILURE);
    }
}

int
sfdisk_builtin (WORD_LIST *list)
{
    sf_prog = bos_shim_prog_name ("sfdisk");
    sf_words = list;
    return bos_run_apart_output (list, sf_main);
}

char *sfdisk_doc[] = {
    "Show and change partition tables (DOS and GPT), for scripts.",
    "",
    "Without a command the wanted partitions are read from standard input, one a",
    "line: START, SIZE, TYPE, BOOTABLE, or NAME=VALUE pairs as --dump writes",
    "them. DEVICE can be a disk or an image file.",
    "",
    "Commands:",
    "  -A, --activate DEVICE [N|-]...  the partitions to boot from",
    "  -d, --dump DEVICE               the table as a script",
    "  -J, --json DEVICE               the table as JSON",
    "  -B, --backup-pt-sectors DEVICE  save the sectors of the table (-O)",
    "  -g, --show-geometry [DEVICE]... cylinders, heads and sectors",
    "  -l, --list [DEVICE]...          the partitions",
    "  -F, --list-free [DEVICE]...     what is not in a partition",
    "  -r, --reorder DEVICE            number the partitions by their start",
    "  -s, --show-size [DEVICE]...     size in KiB",
    "  -T, --list-types                the known types (-X)",
    "  -V, --verify [DEVICE]...        look for mistakes",
    "      --delete DEVICE [N]...      delete partitions, or all",
    "      --part-label, --part-type, --part-uuid, --part-attrs DEVICE N [VALUE]",
    "                                  show or set a field of a partition",
    "      --disk-id DEVICE [ID]       show or set the identifier",
    "      --discard-free DEVICE       tell the device what is not used",
    "      --relocate gpt-bak-std|gpt-bak-mini DEVICE",
    "                                  move the second GPT header",
    "",
    "Options:",
    "  -a, --append             add to the table that is there",
    "  -N, --partno N           change only this partition",
    "  -X, --label NAME         dos or gpt",
    "  -n, --no-act             write nothing",
    "  -b, --backup             save the old sectors first",
    "  -O, --backup-file PATH   beginning of the names of those files",
    "  -f, --force              no checks",
    "  -o, --output LIST        the columns of --list",
    "  -q, --quiet              say less",
    "      --bytes              sizes in bytes",
    "      --lock[=MODE]        lock the device: yes, no or nonblock",
    "      --move-data[=LOG]    with -N: move what the partition has, too",
    "      --move-use-fsync     sync after each piece of that",
    "      --no-reread          do not check whether the disk is in use",
    "      --no-tell-kernel     do not have the kernel read the new table",
    "      --sector-size N      size of a sector",
    "  -w, --wipe MODE          remove old signatures of the disk: auto (in a",
    "                           terminal), always or never",
    "  -W, --wipe-partitions MODE",
    "                           the same for new partitions",
    "  -Y, --label-nested NAME, --color[=WHEN]",
    "                           accepted",
    "  -h, --help               show this help",
    "  -v, --version            show the version",
    "",
    "Exit Status:",
    "0, or 1 after an error.",
    (char *) NULL
};

struct builtin sfdisk_struct = {
    "sfdisk", sfdisk_builtin, BUILTIN_ENABLED, sfdisk_doc,
    "sfdisk [OPTION]... DEVICE [[-N] N], or sfdisk COMMAND [DEVICE]...", 0
};
