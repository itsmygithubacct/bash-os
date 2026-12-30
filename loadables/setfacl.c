/* SPDX-License-Identifier: MIT */
/* setfacl.c — set POSIX.1e file access control lists, as a bash builtin.
 *
 *   setfacl -m ACL  file...     modify/add entries
 *   setfacl -x ACL  file...     remove entries
 *   setfacl -b      file...     remove all extended ACL entries
 *   setfacl --set ACL file...   replace the ACL entirely
 *   setfacl -d/-k/-R, --restore=FILE   default ACLs, recursion, restore
 *
 * ACL is a comma list of:  u:user:perms  g:group:perms  u::perms
 * g::perms  o::perms  m::perms  (perms = rwx letters or an octal digit).
 *
 * As observed of Debian's setfacl: the options are steps, carried out in
 * their order on each file that follows them; an option after a file begins
 * a new list of steps.
 *
 * Reads/writes the system.posix_acl_access xattr; the kernel keeps the file
 * mode in sync. Requires write access (usually ownership) to the file.
 *
 * --- LICENSE --- MIT, same boilerplate as the other bash-os loadables.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <pwd.h>
#include <grp.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <stdint.h>
#include <dirent.h>

#include "loadables.h"
#include "byte-order.h"
#include "gnu-longopt.h"

/* The tags in the order that the kernel wants them. */
enum { ACL_USER_OBJ = 0x01, ACL_USER = 0x02, ACL_GROUP_OBJ = 0x04, ACL_GROUP = 0x08, ACL_MASK = 0x10, ACL_OTHER = 0x20 };
#define ACL_UNDEFINED_ID  ((uint32_t) -1)
#define ACL_BASE (ACL_USER_OBJ | ACL_GROUP_OBJ | ACL_OTHER)
#define ACL_NAMED (ACL_USER | ACL_GROUP)
#define SF_MAX 1024
#define SF_X 8                  /* of a step: x if anyone may already execute it */

static const char *const sf_xattr[2] = { "system.posix_acl_access", "system.posix_acl_default" };

typedef struct { uint16_t tag, perm; uint32_t id; } aclent;
typedef struct { int n; aclent e[SF_MAX]; } sf_acl;

/* OP: 'm' set the entry, 'x' remove it, 'b' only the base entries stay, 'k'
   no default ACL, 's' no entries at all. DEF: in the default ACL. */
typedef struct { char op; unsigned char def; aclent e; } sf_step;

typedef struct {
    sf_step *step;
    size_t n, cap;
    int def, recursive, mask, test;     /* MASK: 1 always computed, -1 never */
    int walk;                           /* 'L' and 'P' as the options */
} sf_ops;

static void
sf_add (sf_ops *o, char op, int def, aclent e)
{
    if (o->n == o->cap)
        o->step = xrealloc (o->step, (o->cap = 2 * o->cap + 16) * sizeof *o->step);
    o->step[o->n++] = (sf_step) { op, (unsigned char) def, e };
}

/* ---- the text of entries ---- */

static const char *
sf_blank (const char *p)
{
    return p + strspn (p, " \t\r\n\v\f");
}

/* The length of the word at P, without the blanks at its end; *NEXT is
   behind it and its colon. */
static size_t
sf_word (const char *p, const char **next)
{
    size_t n = strcspn (p, ":,");
    *next = p + n + (p[n] == ':');
    while (n && strchr (" \t\r\n\v\f", p[n - 1])) n--;
    return n;
}

static int
sf_is (const char *p, size_t n, const char *word)
{
    return n == strlen (word) && !strncmp (p, word, n);
}

/* Octal escapes, as getfacl writes them in names, in place. */
static char *
sf_unquote (char *name)
{
    char *to = name;
    for (const char *p = name; *p; )
        if (p[0] == '\\' && p[1] >= '0' && p[1] <= '3' && p[2] >= '0' && p[2] <= '7' && p[3] >= '0' && p[3] <= '7') {
            *to++ = (char) ((p[1] - '0') << 6 | (p[2] - '0') << 3 | (p[3] - '0'));
            p += 4;
        } else
            *to++ = *p++;
    *to = '\0';
    return name;
}

/* The number of the user or group NAME, which can be a number itself, in C's
   notations. */
static int
sf_id (const char *name, int group, uint32_t *id)
{
    char *end;
    unsigned long n = strtoul (name, &end, 0);
    if (end != name && !*end) {
        *id = (uint32_t) (strchr (name, '-') ? n & 0xFFFF : n);
        return 1;
    }
    struct passwd *pw = group ? NULL : getpwnam (name);
    struct group *gr = group ? getgrnam (name) : NULL;
    if (pw) *id = pw->pw_uid;
    if (gr) *id = gr->gr_gid;
    return pw || gr;
}

/* Read the entry at *AT, with permissions unless OP is 'x', and add it. *AT
   is behind it then. Returns -1 with *AT where it is wrong. */
static int
sf_entry (sf_ops *o, char op, const char **at)
{
    static const struct { char name[8]; uint16_t tag; } types[8] = {
        { "u", ACL_USER_OBJ }, { "user", ACL_USER_OBJ }, { "g", ACL_GROUP_OBJ }, { "group", ACL_GROUP_OBJ },
        { "m", ACL_MASK }, { "mask", ACL_MASK }, { "o", ACL_OTHER }, { "other", ACL_OTHER }
    };
    const char *p = *at, *next;
    size_t n = sf_word (p, &next);
    int def = o->def, type = -1;
    aclent e = { 0, 0, ACL_UNDEFINED_ID };

    /* Blanks may come before this word and before a name, not before a type. */
    const char *first = sf_blank (p);
    size_t rest = first < p + n ? (size_t) (p + n - first) : 0;
    if (!def && (sf_is (first, rest, "d") || sf_is (first, rest, "default"))) {
        def = 1;
        p = next;
        n = sf_word (p, &next);
    }
    for (int i = 0; i < 8; i++)
        if (sf_is (p, n, types[i].name)) type = types[i].tag;
    e.tag = type < 0 ? ACL_USER_OBJ : (uint16_t) type;
    if (e.tag == ACL_MASK || e.tag == ACL_OTHER) {
        p = sf_blank (next);
        if (*p == ':') p++;
    } else {
        /* Without a type it is the name of a user. */
        if (type >= 0) {
            p = next;
            n = sf_word (p, &next);
        }
        const char *name = sf_blank (p);
        if (name < p + n) {
            char *text = savestring (name);
            text[p + n - name] = '\0';
            int known = sf_id (sf_unquote (text), e.tag == ACL_GROUP_OBJ, &e.id);
            free (text);
            if (!known) { *at = p; return -1; }
            e.tag <<= 1;        /* ACL_USER, ACL_GROUP */
        }
        p = next;
    }
    p = sf_blank (p);
    if (op != 'x') {
        const char *start = p;
        if (*p >= '0' && *p <= '7') {
            while (*p == '0') p++;
            if (*p >= '1' && *p <= '7') e.perm = (uint16_t) (*p++ - '0');
        } else
            for (;; p++) {
                uint16_t bit = *p == 'r' ? 4 : *p == 'w' ? 2 : *p == 'x' ? 1 : *p == 'X' ? SF_X : 0;
                if (*p != '-' && (!bit || e.perm & bit)) break;
                e.perm |= bit;
            }
        if (p == start) { *at = p; return -1; }
    }
    *at = p = sf_blank (p);
    if (*p && *p != ',') return -1;
    sf_add (o, op, def, e);
    return 0;
}

/* Of the steps behind the first FROM, which --set and --restore gave, those
   that empty an ACL count only when an entry of this ACL follows. */
static void
sf_replace (sf_ops *o, size_t from)
{
    for (int def = 0; def < 2; def++) {
        size_t i = from + 2;
        while (i < o->n && o->step[i].def != def) i++;
        if (i == o->n) o->step[from + def].op = 0;
    }
}

/* The entries of TEXT, the argument of the option OP ('s' for --set). */
static int
sf_list (sf_ops *o, char op, const char *text)
{
    const char *p = text;
    size_t from = o->n;
    aclent none = { 0, 0, 0 };
    if (op == 's')
        for (int def = 0; def < 2; def++) sf_add (o, 's', def, none);
    while (*p) {
        if (sf_entry (o, op == 's' ? 'm' : op, &p) < 0) {
            if (*p) builtin_error ("Option -%c: Invalid argument near character %ld", op, (long) (p - text) + 1);
            else builtin_error ("Option -%c incomplete", op);
            return -1;
        }
        if (*p) p++;
    }
    if (op == 's') sf_replace (o, from);
    if (!*text) o->n = from;
    return 0;
}

/* The same from FILE: an entry in each line, and comments. */
static int
sf_file (sf_ops *o, char op, const char *file)
{
    FILE *in = strcmp (file, "-") ? fopen (file, "r") : stdin;
    if (!in) { builtin_error ("%s: %s", file, strerror (errno)); return -1; }
    char *line = NULL;
    size_t cap = 0, from = o->n;
    int number = 0, rc = 0;
    aclent none = { 0, 0, 0 };
    if (op == 's')
        for (int def = 0; def < 2; def++) sf_add (o, 's', def, none);
    errno = 0;
    while (!rc && getline (&line, &cap, in) > 0) {
        const char *p = sf_blank (line);
        line[strcspn (line, "#")] = '\0';
        number++;
        if (*p && (sf_entry (o, op == 's' ? 'm' : op, &p) < 0 || *p)) {
            errno = EINVAL;
            rc = -1;
        }
    }
    if (rc || ferror (in)) {
        rc = -1;
        if (in == stdin) builtin_error ("%s in line %d of standard input", strerror (errno), number);
        else builtin_error ("%s in line %d of file %s", strerror (errno), number, file);
    }
    if (op == 's') {
        sf_replace (o, from);
        if (o->n == from + 2) o->n = from;
    }
    free (line);
    if (in == stdin) clearerr (stdin);
    else fclose (in);
    return rc;
}

/* ---- ACLs ---- */

static aclent *
sf_find (sf_acl *a, unsigned tags, uint32_t id)
{
    for (int i = 0; i < a->n; i++)
        if (a->e[i].tag & tags && (!(tags & ACL_NAMED) || id == ACL_UNDEFINED_ID || a->e[i].id == id)) return &a->e[i];
    return NULL;
}

/* Set E, at its place: by tag, and by number for the same one. */
static int
sf_set (sf_acl *a, aclent e)
{
    int i = 0;
    /* The number that stands for none has no place; it is found to be wrong. */
    if (e.tag & ACL_NAMED && e.id == ACL_UNDEFINED_ID) i = a->n;
    while (i < a->n && (a->e[i].tag < e.tag || (a->e[i].tag == e.tag && e.tag & ACL_NAMED && a->e[i].id < e.id))) i++;
    if (i == a->n || a->e[i].tag != e.tag || (e.tag & ACL_NAMED && a->e[i].id != e.id)) {
        if (a->n == SF_MAX) { errno = E2BIG; return -1; }
        memmove (a->e + i + 1, a->e + i, (size_t) (a->n++ - i) * sizeof e);
    }
    a->e[i] = e;
    return 0;
}

/* Keep the entries with TAGS, less that of ID. */
static void
sf_keep (sf_acl *a, unsigned tags, const aclent *less)
{
    int n = 0;
    for (int i = 0; i < a->n; i++)
        if (a->e[i].tag & tags && !(less && a->e[i].tag == less->tag && (!(less->tag & ACL_NAMED) || a->e[i].id == less->id)))
            a->e[n++] = a->e[i];
    a->n = n;
}

static int
sf_load (const char *path, const struct stat *st, int def, sf_acl *a)
{
    unsigned char buf[4 + 8 * SF_MAX];
    ssize_t n = getxattr (path, sf_xattr[def], buf, sizeof buf);
    a->n = 0;
    if (n >= 4 && bos_le32 (buf) == 2 && (n - 4) % 8 == 0) {
        for (const unsigned char *b = buf + 4; b < buf + n; b += 8)
            a->e[a->n++] = (aclent) { bos_le16 (b), bos_le16 (b + 2), bos_le32 (b + 4) };
        return 0;
    }
    if (n >= 0) { errno = EINVAL; return -1; }
    if (errno != ENODATA && errno != EOPNOTSUPP) return -1;
    if (!def) {
        a->n = 3;
        a->e[0] = (aclent) { ACL_USER_OBJ, st->st_mode >> 6 & 7, ACL_UNDEFINED_ID };
        a->e[1] = (aclent) { ACL_GROUP_OBJ, st->st_mode >> 3 & 7, ACL_UNDEFINED_ID };
        a->e[2] = (aclent) { ACL_OTHER, st->st_mode & 7, ACL_UNDEFINED_ID };
    }
    return 0;
}

static int
sf_store (const char *path, const struct stat *st, int def, const sf_acl *a)
{
    unsigned char buf[4 + 8 * SF_MAX], *b = buf + 4;
    if (!a->n)
        return removexattr (path, sf_xattr[def]) < 0 && errno != ENODATA && errno != EOPNOTSUPP ? -1 : 0;
    bos_put_le32 (buf, 2);
    for (int i = 0; i < a->n; i++, b += 8) {
        bos_put_le16 (b, a->e[i].tag);
        bos_put_le16 (b + 2, a->e[i].perm);
        bos_put_le32 (b + 4, a->e[i].id);
    }
    if (setxattr (path, sf_xattr[def], buf, (size_t) (b - buf), 0) == 0) return 0;
    /* A minimal ACL is just the mode, where the file system has no ACLs. */
    if (def || a->n != 3 || (errno != EOPNOTSUPP && errno != ENOSYS)) return -1;
    return chmod (path, (st->st_mode & 07000) | a->e[0].perm << 6 | a->e[1].perm << 3 | a->e[2].perm);
}

/* The number of the first entry that has no place in a valid ACL, or of a
   missing one; 0 when A is valid. */
static int
sf_wrong (const sf_acl *a)
{
    int i = 0, named = 0;
    if (i == a->n || a->e[i].tag != ACL_USER_OBJ) return i + 1;
    for (i++; i < a->n && a->e[i].tag == ACL_USER && a->e[i].id != ACL_UNDEFINED_ID; i++) named = 1;
    if (i == a->n || a->e[i].tag != ACL_GROUP_OBJ) return i + 1;
    for (i++; i < a->n && a->e[i].tag == ACL_GROUP && a->e[i].id != ACL_UNDEFINED_ID; i++) named = 1;
    if (i < a->n && a->e[i].tag == ACL_MASK) i++;
    else if (named) return i + 1;
    if (i == a->n || a->e[i].tag != ACL_OTHER) return i + 1;
    return i + 1 == a->n ? 0 : i + 2;
}

/* Print A with BEFORE each entry: long names in messages, letters for
   --test. */
static void
sf_print (FILE *out, const sf_acl *a, const char *before, int letters)
{
    for (int i = 0; i < a->n; i++) {
        const aclent *e = &a->e[i];
        int user = e->tag & (ACL_USER_OBJ | ACL_USER), group = e->tag & (ACL_GROUP_OBJ | ACL_GROUP);
        const char *type = user ? "user" : group ? "group" : e->tag == ACL_MASK ? "mask" : "other";
        struct passwd *pw = e->tag == ACL_USER ? getpwuid (e->id) : NULL;
        struct group *gr = e->tag == ACL_GROUP ? getgrgid (e->id) : NULL;
        fprintf (out, "%s%s%.*s:", i ? "," : "", before, letters ? 1 : 5, type);
        if (pw || gr) fputs (pw ? pw->pw_name : gr->gr_name, out);
        else if (e->tag & ACL_NAMED) fprintf (out, "%lu", (unsigned long) e->id);
        fprintf (out, ":%c%c%c", e->perm & 4 ? 'r' : '-', e->perm & 2 ? 'w' : '-', e->perm & 1 ? 'x' : '-');
    }
}

static int
sf_same (const sf_acl *a, const sf_acl *b)
{
    return a->n == b->n && !memcmp (a->e, b->e, (size_t) a->n * sizeof *a->e);
}

/* Carry out the steps of O on PATH. */
static int
sf_apply (const char *path, const struct stat *st, const sf_ops *o)
{
    static sf_acl old[2], now[2];
    int touched[2] = { 0, 0 }, masked[2] = { 0, 0 }, dir = S_ISDIR (st->st_mode);

    if (sf_load (path, st, 0, &old[0]) < 0) goto fail;
    old[1].n = 0;
    if (dir && sf_load (path, st, 1, &old[1]) < 0) goto fail;
    memcpy (now, old, sizeof now);
    for (const sf_step *s = o->step; s < o->step + o->n; s++) {
        aclent e = s->e;
        sf_acl *a = &now[s->def];
        switch (s->op) {
        case 'b': {
            const aclent *mask = sf_find (&now[0], ACL_MASK, 0);
            aclent *group = sf_find (&now[0], ACL_GROUP_OBJ, 0);
            if (mask && group) group->perm &= mask->perm;   /* what it really had */
            sf_keep (&now[0], ACL_BASE, NULL);
        }   /* fall through */
        case 'k': now[1].n = 0; break;
        case 's': a->n = 0; break;
        case 'x': sf_keep (a, ~0u, &e); break;
        case 'm':
            if (e.perm & SF_X) {
                int x = dir;
                for (int i = 0; i < a->n; i++) x |= a->e[i].perm & 1;
                e.perm = (uint16_t) ((e.perm & 7) | x);
            }
            if (sf_set (a, e) < 0) goto fail;
        }
        if (s->op == 'm' || s->op == 'x') {
            touched[s->def] = 1;
            if (e.tag == ACL_MASK) masked[s->def] = 1;
        }
    }
    /* A default ACL takes the base entries that it lacks from the other. */
    if (o->recursive && !dir) now[1].n = 0;
    if (now[1].n)
        for (int i = 0; i < now[0].n; i++)
            if (now[0].e[i].tag & ACL_BASE && !sf_find (&now[1], now[0].e[i].tag, 0) && sf_set (&now[1], now[0].e[i]) < 0) goto fail;
    for (int def = 0; def < 2; def++) {
        sf_acl *a = &now[def];
        aclent *mask = sf_find (a, ACL_MASK, 0), *group = sf_find (a, ACL_GROUP_OBJ, 0);
        int named = sf_find (a, ACL_NAMED, ACL_UNDEFINED_ID) != NULL, wrong;
        aclent e = { ACL_MASK, 0, ACL_UNDEFINED_ID };
        if (o->mask > 0 || (!o->mask && !masked[def])) {
            for (int i = 0; i < a->n; i++)
                if (a->e[i].tag & (ACL_NAMED | ACL_GROUP_OBJ)) e.perm |= a->e[i].perm;
        } else {
            if (group) e.perm = group->perm;
            named = named && group && !mask && !masked[def];
            mask = NULL;
        }
        if (touched[def] && (named || mask) && sf_set (a, e) < 0) goto fail;
        if (a->n + !def && (wrong = sf_wrong (a)) != 0) {
            fflush (stdout);
            fprintf (stderr, "setfacl: %s: Malformed %s ACL `", path, def ? "default" : "access");
            sf_print (stderr, a, "", 0);
            fprintf (stderr, "': Missing or wrong entry at entry %d\n", wrong);
            return 1;
        }
    }
    if (o->test) {
        printf ("%s: ", path);
        for (int def = 0; def < 2; def++) {
            if (sf_same (&now[def], &old[def])) putchar ('*');
            else sf_print (stdout, &now[def], def ? "d:" : "", 1);
            putchar (def ? '\n' : ',');
        }
        return 0;
    }
    if (!sf_same (&now[0], &old[0]) && sf_store (path, st, 0, &now[0]) < 0) goto fail;
    if (now[1].n && !dir) {
        builtin_error ("%s: Only directories can have default ACLs", path);
        return 1;
    }
    if (!sf_same (&now[1], &old[1]) && sf_store (path, st, 1, &now[1]) < 0) goto fail;
    return 0;
fail:
    builtin_error ("%s: %s", path, strerror (errno));
    return 1;
}

struct sf_above { dev_t dev; ino_t ino; const struct sf_above *above; };

/* The same on PATH and, with -R, on what is below it, in the folders ABOVE. */
static int
sf_walk (const char *path, const sf_ops *o, const struct sf_above *above)
{
    struct stat st;
    if (lstat (path, &st) < 0) goto fail;
    int link = S_ISLNK (st.st_mode), rc;
    if (link) {
        if (o->walk != 'L' && (above || o->walk == 'P')) return 0;
        if (stat (path, &st) < 0) goto fail;
    }
    rc = sf_apply (path, &st, o);
    if (!o->recursive || !S_ISDIR (st.st_mode) || (link && o->walk != 'L')) return rc;
    /* A link can lead back up. */
    for (const struct sf_above *a = above; a; a = a->above)
        if (a->dev == st.st_dev && a->ino == st.st_ino) return rc;
    struct sf_above here = { st.st_dev, st.st_ino, above };
    DIR *d = opendir (path);
    if (!d) goto fail;
    for (struct dirent *de; !interrupt_state && (de = readdir (d)) != NULL; ) {
        if (!strcmp (de->d_name, ".") || !strcmp (de->d_name, "..")) continue;
        char *child = xmalloc (strlen (path) + strlen (de->d_name) + 2);
        sprintf (child, "%s/%s", path, de->d_name);
        rc |= sf_walk (child, o, &here);
        free (child);
    }
    closedir (d);
    return rc;
fail:
    builtin_error ("%s: %s", path, strerror (errno));
    return 1;
}

/* ---- --restore ---- */

/* The value of the comment "# KEY: value" in LINE, else NULL. */
static char *
sf_comment (char *line, const char *key)
{
    size_t n = strlen (key);
    line = (char *) sf_blank (line + 1);
    if (strncmp (line, key, n) || line[n] != ':') return NULL;
    line += n + 1;
    return (char *) sf_blank (line);
}

/* Apply what getfacl wrote: comments with the name of a file, its owner,
   group and flags, then its entries up to an empty line. */
static int
sf_restore (const char *file, const sf_ops *base)
{
    FILE *in = strcmp (file, "-") ? fopen (file, "r") : stdin;
    if (!in) { builtin_error ("%s: %s", file, strerror (errno)); return 2; }
    char *line = NULL, *name = NULL;
    size_t cap = 0;
    int number = 0, rc = 0, more = 1;
    sf_ops o = *base;
    aclent none = { 0, 0, 0 };
    o.step = NULL;
    o.cap = 0;
    o.def = o.recursive = o.mask = o.walk = 0;
#define NEXT() (more = getline (&line, &cap, in) > 0 && (number++, line[strcspn (line, "\r\n")] = '\0', 1))
    for (NEXT (); more; ) {
        uint32_t id;
        long uid = -1, gid = -1;
        int start = number - 1, comments = 0, seen = 0;
        mode_t flags = 0;
        free (name);
        name = NULL;
        for (; more && (!*sf_blank (line) || *sf_blank (line) == '#'); NEXT ()) {
            static const char *const keys[] = { "file", "owner", "group", "flags" };
            char *comment = (char *) sf_blank (line), *v = NULL;
            int key = 0;
            if (!*comment) continue;
            if (!comments++) start = number - 1;
            while (key < 4 && !(v = sf_comment (comment, keys[key]))) key++;
            if (!v) continue;
            if (seen & 1 << key) goto invalid;
            seen |= 1 << key;
            if (key < 3) sf_unquote (v);
            if (key == 0) name = savestring (v);
            else if (key == 1) { if (sf_id (v, 0, &id)) uid = id; }
            else if (key == 2) { if (sf_id (v, 1, &id)) gid = id; }
            else {
                if (strlen (v) != 3 || !strchr ("s-", v[0]) || !strchr ("s-", v[1]) || !strchr ("t-", v[2])) goto invalid;
                flags = (v[0] == 's' ? S_ISUID : 0) | (v[1] == 's' ? S_ISGID : 0) | (v[2] == 't' ? S_ISVTX : 0);
            }
        }
        if (!comments) break;
        if (!name) {
            builtin_error ("%s: No filename found in line %d, aborting", file, start);
            rc = 1;
            break;
        }
        o.n = 0;
        for (int def = 0; def < 2; def++) sf_add (&o, 's', def, none);
        for (; more && *sf_blank (line); NEXT ()) {
            const char *p = sf_blank (line);
            line[strcspn (line, "#")] = '\0';
            if (*p && (sf_entry (&o, 'm', &p) < 0 || *p)) {
                builtin_error ("%s: Invalid argument in line %d", file, number);
                rc = 1;
                goto out;
            }
        }
        struct stat st;
        if (stat (name, &st) < 0) {
            builtin_error ("%s: %s", name, strerror (errno));
            rc = 1;
            continue;
        }
        if (sf_apply (name, &st, &o)) {
            rc = 1;
            continue;
        }
        if (o.test) continue;
        if (((uid != -1 && (uid_t) uid != st.st_uid) || (gid != -1 && (gid_t) gid != st.st_gid))
            && chown (name, (uid_t) uid, (gid_t) gid) < 0) {
            builtin_error ("%s: Cannot change owner/group: %s", name, strerror (errno));
            rc = 1;
        }
        if (stat (name, &st) < 0 || ((st.st_mode & 07000) != flags && chmod (name, (st.st_mode & 0777) | flags) < 0)) {
            builtin_error ("%s: %s", name, strerror (errno));
            rc = 1;
        }
    }
    if (ferror (in)) {
        builtin_error ("%s: %s", file, strerror (errno));
        rc = 1;
    }
    if (0) {
invalid:
        builtin_error ("%s: %s", file, strerror (EINVAL));
        rc = 1;
    }
#undef NEXT
out:
    free (line);
    free (name);
    free (o.step);
    if (in == stdin) clearerr (stdin);
    else fclose (in);
    return rc;
}

/* ---- the command ---- */

static int
sf_usage (void)
{
    fflush (stdout);
    fputs ("Usage: setfacl [-bkndRLP] { -m|-M|-x|-X ... } file ...\n"
           "Try `setfacl --help' for more information.\n", stderr);
    return EX_USAGE;
}

int
setfacl_builtin (WORD_LIST *list)
{
    enum { SET = BOS_OPT_FIRST, SET_FILE, RESTORE, MASK, TEST };
    static const struct bos_longopt longopts[] = {
        { "set", BOS_REQ_ARG, SET }, { "set-file", BOS_REQ_ARG, SET_FILE },
        { "mask", BOS_NO_ARG, MASK }, { "modify", BOS_REQ_ARG, 'm' }, { "modify-file", BOS_REQ_ARG, 'M' },
        { "remove", BOS_REQ_ARG, 'x' }, { "remove-file", BOS_REQ_ARG, 'X' }, { "remove-all", BOS_NO_ARG, 'b' },
        { "remove-default", BOS_NO_ARG, 'k' }, { "default", BOS_NO_ARG, 'd' }, { "no-mask", BOS_NO_ARG, 'n' },
        { "recursive", BOS_NO_ARG, 'R' }, { "logical", BOS_NO_ARG, 'L' }, { "physical", BOS_NO_ARG, 'P' },
        { "restore", BOS_REQ_ARG, RESTORE }, { "test", BOS_NO_ARG, TEST }, { "version", BOS_NO_ARG, 'v' },
        { "help", BOS_NO_ARG, 'h' }, { NULL, 0, 0 }
    };
    extern char *setfacl_doc[];
    __attribute__ ((cleanup (bos_getopt_free))) bos_getopt g;
    sf_ops o = { 0 };
    aclent none = { 0, 0, 0 };
    int opt, used = 0, waiting = 1, rc = EXECUTION_SUCCESS, r;

    bos_getopt_init (&g, "setfacl", "bkndRLPhvm:x:M:X:", longopts, list);
    g.in_order = g.silent = g.no_hint = 1;
    while ((opt = bos_getopt_next (&g)) != -1) {
        if (opt != BOS_OPERAND) {
            if (used) o.n = 0;
            used = 0;
            waiting = 1;
        }
        switch (opt) {
        case BOS_OPERAND:
            if (!o.n) { rc = sf_usage (); goto out; }
            used = 1;
            waiting = 0;
            if (strcmp (g.optarg, "-")) {
                if (sf_walk (g.optarg, &o, NULL)) rc = EXECUTION_FAILURE;
            } else {
                /* Of these only the last one counts for the status. */
                char *line = NULL;
                size_t cap = 0;
                r = 0;
                while (!interrupt_state && getline (&line, &cap, stdin) > 0) {
                    line[strcspn (line, "\n")] = '\0';
                    r = sf_walk (line, &o, NULL);
                }
                if (r) rc = EXECUTION_FAILURE;
                free (line);
                clearerr (stdin);
            }
            break;
        case 'b': case 'k': sf_add (&o, (char) opt, 0, none); break;
        case 'd': o.def = 1; break;
        case 'n': o.mask = -1; break;
        case MASK: o.mask = 1; break;
        case 'R': o.recursive = 1; break;
        case 'L': case 'P': o.walk = opt; break;
        case TEST: o.test = 1; break;
        case 'm': case 'x': case SET:
            if (sf_list (&o, opt == SET ? 's' : (char) opt, g.optarg) < 0) { rc = EX_USAGE; goto out; }
            break;
        case 'M': case 'X': case SET_FILE:
            if (sf_file (&o, opt == SET_FILE ? 's' : opt == 'M' ? 'm' : 'x', g.optarg) < 0) { rc = EX_USAGE; goto out; }
            break;
        case RESTORE:
            if ((r = sf_restore (g.optarg, &o)) != 0) { rc = r; goto out; }
            waiting = 0;
            break;
        case 'v':
            puts ("setfacl (bash-os) 0.1.5");
            goto out;
        case 'h':
            for (char **lp = setfacl_doc; *lp; lp++) puts (*lp);
            goto out;
        default:
            rc = sf_usage ();
            goto out;
        }
        if (interrupt_state) goto out;
    }
    if (waiting) rc = sf_usage ();
out:
    free (o.step);
    QUIT;
    return sh_chkwrite (rc);
}

char *setfacl_doc[] = {
    "Set POSIX.1e file access control lists.",
    "",
    "    setfacl -m ACL file...     add/modify entries",
    "    setfacl -x ACL file...     remove entries",
    "    setfacl -b file...         remove all extended entries and default ACLs",
    "    setfacl -k file...         remove the default ACL",
    "    setfacl --set ACL file...  replace the ACL",
    "    setfacl -M FILE | -X FILE | --set-file=FILE file...",
    "                     the -m / -x / --set entries read from FILE (- is stdin);",
    "                     one per line, # comments ignored",
    "    setfacl --restore=FILE     apply getfacl output, with owner and flags",
    "                     (\"-\": stdin)",
    "",
    "The options are carried out in their order on the files after them; an",
    "option after a file begins anew. The file - stands for names from stdin.",
    "",
    "    -d, --default    -m/-x/--set apply to the default ACL (or prefix an",
    "                     entry with d: / default:); directories only",
    "    -R, --recursive  apply to directories and their contents; symbolic",
    "                     links below the operands are skipped unless -L",
    "    -L, --logical    follow all symbolic links; -P, --physical: none",
    "    -n, --no-mask    do not recalculate the mask; --mask always does",
    "    --test           print the ACL that would be set, and do not change it",
    "",
    "ACL: comma list of u:user:perms g:group:perms u::perms g::perms",
    "     o::perms m::perms  (perms = rwx letters, X, or an octal digit).",
    "     X is execute only when the file is a directory or already executable.",
    (char *) NULL
};

struct builtin setfacl_struct = {
    "setfacl",
    setfacl_builtin,
    BUILTIN_ENABLED,
    setfacl_doc,
    "setfacl [-bkndRLP] [-m ACL] [-x ACL] [--set ACL] file... | --restore=FILE",
    0
};
