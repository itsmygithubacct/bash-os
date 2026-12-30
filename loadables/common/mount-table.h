/* SPDX-License-Identifier: MIT */
/* mount-table.h: the kernel's list of mounts (/proc/self/mountinfo) and
   fstab, and the filters that mount and umount apply to them. Written for
   bash-os from proc(5), fstab(5), mount(8) and the observed behaviour of
   util-linux 2.41. Compiled once: runtime.h. */
#ifndef BASHOS_MOUNT_TABLE_H
#define BASHOS_MOUNT_TABLE_H

#include "runtime.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include "octal-escape.h"

struct mt_row {
    char *line;                 /* owns the text of the other members */
    int id, parent;
    unsigned major, minor;
    char *root, *target, *source, *type;
    char *vfs, *super;          /* options; those of fstab are in VFS */
    char *user;                 /* options from utab, allocated, or NULL */
};

struct mt_table { struct mt_row *row; size_t count, room; };

BOS_SHARED void mt_free (struct mt_table *t);
BOS_SHARED int mt_add (struct mt_table *t, const struct mt_row *r);
/* Take a line of mountinfo apart; 0 when it is one. MOST limits the first octal
   digit of the escapes in it. */
BOS_SHARED int mt_kernel_line (char *line, struct mt_row *r, char most);
/* A line of fstab: 1 an entry, 0 nothing in it, -1 wrong. */
BOS_SHARED int mt_fstab_line (char *line, struct mt_row *r);
/* Read NAME, an fstab when WRONG is given: it is called for every line that
   cannot be used. Return 0, or -1 with errno. */
BOS_SHARED int mt_read_table (struct mt_table *t, const char *name, void (*wrong) (const char *, size_t), char most);
/* Add the options that only programs know, from /run/mount/utab. The newest
   record goes to the topmost mount that it fits. */
BOS_SHARED void mt_read_utab (struct mt_table *t, const char *name);
/* The next word of a comma separated LIST and its length, or NULL. A comma
   inside double quotes does not end it. */
BOS_SHARED const char *mt_option (const char **list, size_t *length);
/* Whether TYPE is wanted by the PATTERN of -t. "no" before the first type
   turns the whole list around, before another one only that type. */
BOS_SHARED int mt_type_wanted (const char *type, const char *pattern);
/* Whether the options in LIST have NAME, of N bytes: "x" also finds "x=1",
   "x=1" only itself. */
BOS_SHARED int mt_has_option (const char *list, const char *name, size_t n);
/* Whether all options in the PATTERN of -O fit those in LIST. */
BOS_SHARED int mt_options_wanted (const char *list, const char *pattern);
/* The mount on top of those at TARGET, or NULL. */
BOS_SHARED struct mt_row *mt_on_top (const struct mt_table *t, const char *target);
/* The first mount of the device DEV, or NULL. */
BOS_SHARED struct mt_row *mt_of_device (const struct mt_table *t, dev_t dev);
/* Is something mounted at TARGET, a resolved name? -1, with errno, when that
   cannot be told. */
BOS_SHARED int mt_is_mounted (const char *target);

static inline int
mt_read (struct mt_table *t, const char *name, void (*wrong) (const char *, size_t))
{
    return mt_read_table (t, name, wrong, '3');
}

#ifdef BOS_BODIES
BOS_SHARED void
mt_free (struct mt_table *t)
{
    for (size_t i = 0; i < t->count; i++) {
        free (t->row[i].line);
        free (t->row[i].user);
    }
    free (t->row);
    memset (t, 0, sizeof *t);
}

static void
mt_unescape (char *s)
{
    octal_unescape (s, s, SIZE_MAX, '3');
}

static char *
mt_field (char **at)
{
    char *s = *at + strspn (*at, " \t");
    if (!*s)
        return NULL;
    *at = s + strcspn (s, " \t");
    if (**at)
        *(*at)++ = '\0';
    return s;
}

BOS_SHARED int
mt_add (struct mt_table *t, const struct mt_row *r)
{
    if (t->count == t->room) {
        size_t room = t->room ? t->room * 2 : 32;
        struct mt_row *more = realloc (t->row, room * sizeof *more);
        if (!more)
            return -1;
        t->row = more;
        t->room = room;
    }
    t->row[t->count++] = *r;
    return 0;
}

BOS_SHARED int
mt_kernel_line (char *line, struct mt_row *r, char most)
{
    char *f[6], *s;
    for (int i = 0; i < 6; i++)
        if (!(f[i] = mt_field (&line)))
            return -1;
    if (sscanf (f[0], "%d", &r->id) != 1 || sscanf (f[1], "%d", &r->parent) != 1
        || sscanf (f[2], "%u:%u", &r->major, &r->minor) != 2)
        return -1;
    while ((s = mt_field (&line)) && strcmp (s, "-"))
        ;
    if (!s || !(r->type = mt_field (&line)))
        return -1;
    /* A mount without a source has two blanks here. */
    r->source = line;
    line += strcspn (line, " \t");
    if (*line)
        *line++ = '\0';
    s = mt_field (&line);
    r->super = s ? s : line;
    r->root = f[3];
    r->target = f[4];
    r->vfs = f[5];
    octal_unescape (r->root, r->root, SIZE_MAX, most);
    octal_unescape (r->target, r->target, SIZE_MAX, most);
    octal_unescape (r->source, r->source, SIZE_MAX, most);
    octal_unescape (r->type, r->type, SIZE_MAX, most);
    return 0;
}

BOS_SHARED int
mt_fstab_line (char *line, struct mt_row *r)
{
    char *number, *end;
    line += strspn (line, " \t");
    if (!*line || *line == '#')
        return 0;
    if (!(r->source = mt_field (&line)) || !(r->target = mt_field (&line)) || !(r->type = mt_field (&line)))
        return -1;
    r->vfs = mt_field (&line);
    if (!r->vfs)
        r->vfs = line;
    for (int i = 0; i < 2 && (number = mt_field (&line)); i++) {
        if (*number == '#')
            break;
        strtol (number, &end, 10);
        if (*end)
            return -1;
    }
    r->root = r->super = line + strlen (line);
    mt_unescape (r->source);
    mt_unescape (r->target);
    mt_unescape (r->type);
    mt_unescape (r->vfs);
    return 1;
}

BOS_SHARED int
mt_read_table (struct mt_table *t, const char *name, void (*wrong) (const char *, size_t), char most)
{
    char *line = NULL;
    size_t room = 0, number = 0;
    ssize_t n;
    int rc = 0;
    FILE *f = fopen (name, "re");
    if (!f)
        return -1;
    while (!rc && (n = getline (&line, &room, f)) >= 0) {
        struct mt_row r = { 0 };
        number++;
        if (n && line[n - 1] == '\n')
            line[n - 1] = '\0';
        int found = wrong ? mt_fstab_line (line, &r) : mt_kernel_line (line, &r, most) ? 0 : 1;
        if (found < 0)
            wrong (name, number);
        if (found <= 0)
            continue;
        r.line = line;
        rc = mt_add (t, &r);
        if (!rc) {
            line = NULL;
            room = 0;
        }
    }
    int saved = rc ? ENOMEM : ferror (f) ? EIO : 0;
    free (line);
    fclose (f);
    errno = saved;
    return saved ? -1 : 0;
}

BOS_SHARED void
mt_read_utab (struct mt_table *t, const char *name)
{
    struct mt_table u = { 0 };
    char *line = NULL, *at, *word;
    size_t room = 0;
    FILE *f = fopen (name, "re");
    while (f && getline (&line, &room, f) >= 0) {
        struct mt_row r = { 0 };
        line[strcspn (line, "\n")] = '\0';
        for (at = line; (word = mt_field (&at));) {
            char *value = strchr (word, '=');
            if (!value)
                continue;
            *value++ = '\0';
            mt_unescape (value);
            if (!strcmp (word, "SRC"))
                r.source = value;
            else if (!strcmp (word, "TARGET"))
                r.target = value;
            else if (!strcmp (word, "ROOT"))
                r.root = value;
            else if (!strcmp (word, "ID"))
                r.id = atoi (value);
            else if (!strcmp (word, "OPTS"))
                r.vfs = value;
        }
        if (!r.source || !r.target || !r.root || !r.vfs || !*r.vfs)
            continue;
        r.line = line;
        if (mt_add (&u, &r))
            break;
        line = NULL;
        room = 0;
    }
    for (size_t i = u.count; i-- > 0;)
        for (size_t k = t->count; k-- > 0;) {
            struct mt_row *r = &t->row[k], *n = &u.row[i];
            if (r->user || (n->id ? r->id != n->id : strcmp (r->source, n->source) || strcmp (r->target, n->target)
                                                     || strcmp (r->root, n->root)))
                continue;
            r->user = strdup (n->vfs);
            break;
        }
    free (line);
    if (f)
        fclose (f);
    mt_free (&u);
}

BOS_SHARED const char *
mt_option (const char **list, size_t *length)
{
    const char *s = *list, *p;
    int quoted = 0;
    while (*s == ',')
        s++;
    if (!*s)
        return NULL;
    for (p = s; *p && (quoted || *p != ','); p++)
        quoted ^= *p == '"';
    *length = (size_t) (p - s);
    *list = p;
    return s;
}

BOS_SHARED int
mt_type_wanted (const char *type, const char *pattern)
{
    const char *s;
    size_t n;
    int none = 0;
    if (!pattern)
        return 1;
    if (!type)
        return 0;
    if (!strncmp (pattern, "no", 2)) {
        none = 1;
        pattern += 2;
    }
    while ((s = mt_option (&pattern, &n))) {
        int not = !none && n > 2 && !strncmp (s, "no", 2);
        if (not) {
            s += 2;
            n -= 2;
        }
        if (strlen (type) == n && !strncmp (type, s, n))
            return !(none || not);
    }
    return none;
}

BOS_SHARED int
mt_has_option (const char *list, const char *name, size_t n)
{
    const char *s;
    size_t m;
    int value = memchr (name, '=', n) != NULL;
    while (list && (s = mt_option (&list, &m)))
        if (m >= n && !strncmp (s, name, n) && (m == n || (!value && s[n] == '=')))
            return 1;
    return 0;
}

BOS_SHARED int
mt_options_wanted (const char *list, const char *pattern)
{
    const char *s;
    size_t n;
    while (pattern && (s = mt_option (&pattern, &n))) {
        int not = n > 2 && !strncmp (s, "no", 2);
        if (*s == '+') {
            s++;
            n--;
            not = 0;
        }
        if (mt_has_option (list, s + 2 * not, n - 2 * (size_t) not) == not)
            return 0;
    }
    return 1;
}

BOS_SHARED struct mt_row *
mt_on_top (const struct mt_table *t, const char *target)
{
    for (size_t i = t->count; i-- > 0;)
        if (!strcmp (t->row[i].target, target))
            return &t->row[i];
    return NULL;
}

BOS_SHARED struct mt_row *
mt_of_device (const struct mt_table *t, dev_t dev)
{
    for (size_t i = 0; i < t->count; i++)
        if (t->row[i].major == major (dev) && t->row[i].minor == minor (dev))
            return &t->row[i];
    return NULL;
}

BOS_SHARED int
mt_is_mounted (const char *target)
{
    struct mt_table t = { 0 };
    int found = mt_read (&t, "/proc/self/mountinfo", NULL) ? -1 : mt_on_top (&t, target) != NULL, error = errno;
    mt_free (&t);
    errno = error;
    return found;
}
#endif
#endif
