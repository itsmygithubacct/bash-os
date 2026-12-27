/* SPDX-License-Identifier: MIT */
/* man-index.h: whatis and apropos. They read the database that mandb keeps for
   a tree of manual pages (index.db, in the format of gdbm), or else a plain
   text file "whatis" in the tree. Written for bash-os from whatis(1),
   apropos(1), manpath(5) and measured output of man-db 2.13; the layout of a
   gdbm file is described at mi_read_gdbm. */
#ifndef BASHOS_MAN_INDEX_H
#define BASHOS_MAN_INDEX_H

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <iconv.h>
#include <langinfo.h>
#include <regex.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include "exported-env.h"
#include "finish-output.h"
#include "gnu-longopt.h"
#include "locale-list.h"
#include "regex-text.h"

#define MI_DIRS 256
#define MI_NOTHING 16                   /* the status without a hit */

/* A record: KEY is the name as it is looked up, or "name\tsection". */
struct mi_record {
    char *key;                          /* a text line has NULL here */
    char *name, *section, *chapter, *target, *text;     /* section "3perl" of chapter "3" */
    int same;                           /* the name is the key */
    char **list;                        /* more pages of this name: name, section, ..., NULL */
};

struct mi_index { struct mi_record *r; size_t n, room; };

static struct {
    int apropos, all, exact, wildcard, regex, whole;
    char *sections, *manpath, *language, *systems, *config;
    int width;
    char *dir[MI_DIRS], *cache[MI_DIRS];
    int dirs;
    char *map[MI_DIRS][2];              /* MANPATH_MAP: of $PATH, tree */
    int maps;
    char *must[MI_DIRS];                /* MANDATORY_MANPATH */
    int musts;
    char *db[MI_DIRS][2];               /* MANDB_MAP: tree, where its database is */
    int dbs;
    char **shown;                       /* "name (section)" of what was printed */
    size_t nshown, shown_room;
    iconv_t convert;                    /* from UTF-8, or (iconv_t) -1 */
    int utf8;                           /* as the text is */
    regex_t *pattern;
    int *found;
} mi;

/* ---- the database ---- */

static struct mi_record *
mi_new (struct mi_index *x)
{
    if (x->n == x->room) {
        x->room = x->room ? 2 * x->room : 256;
        x->r = xrealloc (x->r, x->room * sizeof *x->r);
    }
    return memset (&x->r[x->n++], 0, sizeof *x->r);
}

static char *
mi_copy (const char *s, size_t n)
{
    char *t = xmalloc (n + 1);
    memcpy (t, s, n);
    t[n] = 0;
    return t;
}

/* The value of a record is either a tab and pairs of name and section, or
   fields between tabs: name ("-": the key), section as in the file name,
   section, time, its nanoseconds, kind, the page it is only another name of
   ("-": none), filter, compression, and the text. */
static void
mi_record (struct mi_index *x, const char *key, size_t nkey, const char *value, size_t nvalue)
{
    if (nkey && !key[nkey - 1])
        nkey--;
    if (nvalue && !value[nvalue - 1])
        nvalue--;
    if (!nkey || *key == '$' || memchr (key, 0, nkey) || !nvalue || memchr (value, 0, nvalue))
        return;
    char *v = mi_copy (value, nvalue), *field[10], *s = v;
    if (*v == '\t') {
        size_t n = 0;
        for (const char *t = v; *t; t++)
            n += *t == '\t';
        if (n & 1) {
            free (v);
            return;
        }
        struct mi_record *r = mi_new (x);
        r->key = mi_copy (key, nkey);
        r->list = xmalloc ((n + 1) * sizeof *r->list);
        for (size_t i = 0; i < n; i++) {
            *s++ = 0;
            r->list[i] = s;
            s += strcspn (s, "\t");
        }
        r->list[n] = NULL;
        return;
    }
    for (int i = 0; i < 10; i++) {
        field[i] = s;
        if (i < 9) {
            s += strcspn (s, "\t");
            if (!*s) {
                free (v);
                return;
            }
            *s++ = 0;
        }
    }
    struct mi_record *r = mi_new (x);
    r->key = mi_copy (key, nkey);
    r->same = !strcmp (field[0], "-");
    r->name = !r->same ? field[0] : mi_copy (key, strcspn (r->key, "\t"));
    r->section = field[1];
    r->chapter = field[2];
    r->target = strcmp (field[6], "-") ? field[6] : NULL;
    r->text = field[9];
}

static uint64_t
mi_number (const unsigned char *p, int size)
{
    uint32_t a;
    uint64_t b;
    if (size == 4)
        return memcpy (&a, p, 4), a;
    return memcpy (&b, p, 8), b;
}

/* A gdbm file. The header has, as numbers of the machine: magic, size of a
   block, place of the directory, its size in bytes, its bits, size of a
   bucket, elements in one. The directory has the places of the buckets, each
   perhaps several times in a row. A bucket has a list of six free places,
   its bits, a count, and the elements: hash (-1: none), the first bytes of
   the key, place of the data, size of the key, size of the value. A place
   has 8 bytes, or 4 with the older magic. */
static int
mi_read_gdbm (struct mi_index *x, const char *path)
{
    struct stat st;
    int fd = open (path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    if (fstat (fd, &st) || !S_ISREG (st.st_mode) || st.st_size < 64 || st.st_size > INT32_MAX) {
        close (fd);
        return -1;
    }
    uint64_t size = (uint64_t) st.st_size;
    unsigned char *f = xmalloc (size);
    for (uint64_t at = 0; at < size;) {
        ssize_t k = read (fd, f + at, size - at);
        if (k < 0 && errno == EINTR)
            continue;
        if (k <= 0) {
            size = at;                          /* it became shorter */
            break;
        }
        at += (uint64_t) k;
    }
    close (fd);
    uint32_t magic = size < 64 ? 0 : (uint32_t) mi_number (f, 4);
    int wide = magic == 0x13579acfu || magic == 0x13579ad1u ? 8 : 4;
    if (!magic || (wide == 4 && magic != 0x13579acdu && magic != 0x13579aceu && magic != 0x13579ad0u)) {
        free (f);
        return -1;
    }
    uint64_t dir = mi_number (f + 8, wide), dir_size = mi_number (f + 8 + wide, 4),
             bucket = mi_number (f + 16 + wide, 4), count = mi_number (f + 20 + wide, 4), last = 0;
    uint64_t head = wide == 8 ? 112 : 60, each = wide == 8 ? 24 : 20;
    if (dir > size || dir_size > size - dir || bucket < head || count > (bucket - head) / each)
        dir_size = 0;
    for (uint64_t i = 0; i + (uint64_t) wide <= dir_size; i += (uint64_t) wide) {
        uint64_t b = mi_number (f + dir + i, wide);
        if (b == last || b > size || bucket > size - b)
            continue;
        last = b;
        for (uint64_t k = 0; k < count; k++) {
            const unsigned char *e = f + b + head + each * k;
            uint64_t at = mi_number (e + 8, wide), nkey = mi_number (e + 8 + wide, 4), nvalue = mi_number (e + 12 + wide, 4);
            if (mi_number (e, 4) == UINT32_MAX || at > size || nkey > size - at || nvalue > size - at - nkey)
                continue;
            mi_record (x, (const char *) f + at, nkey, (const char *) f + at + nkey, nvalue);
        }
    }
    free (f);
    return 0;
}

static int
mi_by_key (const void *a, const void *b)
{
    return strcmp (((const struct mi_record *) a)->key, ((const struct mi_record *) b)->key);
}

static const struct mi_record *
mi_look (const struct mi_index *x, const char *key)
{
    struct mi_record want = { .key = (char *) key };
    return x->n ? bsearch (&want, x->r, x->n, sizeof want, mi_by_key) : NULL;
}

/* The page NAME of SECTION. */
static const struct mi_record *
mi_page (const struct mi_index *x, const char *name, const char *section)
{
    size_t n = strlen (name) + strlen (section) + 2;
    char *key = xmalloc (n);
    snprintf (key, n, "%s\t%s", name, section);
    const struct mi_record *r = mi_look (x, key);
    if (!r) {
        for (size_t i = 0; name[i]; i++)
            key[i] = (char) tolower ((unsigned char) name[i]);
        r = mi_look (x, key);
    }
    if (!r) {
        key[strlen (name)] = 0;
        r = mi_look (x, key);
    }
    free (key);
    return r && !r->list ? r : NULL;
}

/* The lines of a text file. */
static int
mi_read_text (struct mi_index *x, const char *path)
{
    FILE *f = fopen (path, "re");
    char *line = NULL;
    size_t room = 0;
    ssize_t n;
    if (!f)
        return -1;
    while ((n = getline (&line, &room, f)) > 0) {
        line[strcspn (line, "\n")] = 0;
        mi_new (x)->text = mi_copy (line, strlen (line));
    }
    free (line);
    fclose (f);
    return 0;
}

/* The records of tree I. */
static void
mi_load (struct mi_index *x, int i)
{
    char path[2][4300];
    const char *where[2] = { mi.cache[i], mi.dir[i] };
    memset (x, 0, sizeof *x);
    for (int k = !where[0]; k < 2; k++) {
        snprintf (path[k], sizeof path[k], "%s/index.db", where[k]);
        if (!mi_read_gdbm (x, path[k])) {
            if (x->n)
                qsort (x->r, x->n, sizeof *x->r, mi_by_key);
            return;
        }
    }
    for (int k = !where[0]; k < 2; k++) {
        snprintf (path[k], sizeof path[k], "%s/whatis", where[k]);
        if (!mi_read_text (x, path[k]))
            return;
    }
}

/* ---- which trees ---- */

/* manpath(5), from PATH. */
static int
mi_config (const char *path)
{
    FILE *f = fopen (path, "re");
    char line[4096];
    if (!f)
        return -1;
    while (fgets (line, sizeof line, f)) {
        char *save, *word = strtok_r (line, " \t\n", &save), *a = word ? strtok_r (NULL, " \t\n", &save) : NULL;
        char *b = a ? strtok_r (NULL, " \t\n", &save) : NULL;
        if (!a || *word == '#')
            continue;
        if (!strcmp (word, "MANDATORY_MANPATH") && mi.musts < MI_DIRS)
            mi.must[mi.musts++] = savestring (a);
        else if (b && !strcmp (word, "MANPATH_MAP") && mi.maps < MI_DIRS) {
            mi.map[mi.maps][0] = savestring (a);
            mi.map[mi.maps++][1] = savestring (b);
        } else if (b && !strcmp (word, "MANDB_MAP") && mi.dbs < MI_DIRS) {
            mi.db[mi.dbs][0] = savestring (a);
            mi.db[mi.dbs++][1] = savestring (b);
        }
    }
    fclose (f);
    return 0;
}

/* What stands in Debian's /etc/manpath.config, when there is none. */
static void
mi_usual_config (void)
{
    static const char *const maps[][2] = {
        { "/bin", "/usr/share/man" }, { "/usr/bin", "/usr/share/man" }, { "/sbin", "/usr/share/man" },
        { "/usr/sbin", "/usr/share/man" }, { "/usr/local/bin", "/usr/local/man" },
        { "/usr/local/bin", "/usr/local/share/man" }, { "/usr/local/sbin", "/usr/local/man" },
        { "/usr/local/sbin", "/usr/local/share/man" }
    };
    static const char *const dbs[][2] = {
        { "/usr/share/man", "/var/cache/man" }, { "/usr/local/man", "/var/cache/man/oldlocal" },
        { "/usr/local/share/man", "/var/cache/man/local" }
    };
    for (size_t i = 0; i < sizeof maps / sizeof *maps && mi.maps < MI_DIRS; i++, mi.maps++)
        for (int k = 0; k < 2; k++)
            mi.map[mi.maps][k] = savestring (maps[i][k]);
    for (size_t i = 0; i < sizeof dbs / sizeof *dbs && mi.dbs < MI_DIRS; i++, mi.dbs++)
        for (int k = 0; k < 2; k++)
            mi.db[mi.dbs][k] = savestring (dbs[i][k]);
    if (mi.musts + 2 <= MI_DIRS) {
        mi.must[mi.musts++] = savestring ("/usr/share/man");
        mi.must[mi.musts++] = savestring ("/usr/local/share/man");
    }
}

/* Take the tree DIR when it is there and not yet taken; its database is in
   CACHE when that is not NULL. */
static int
mi_take (const char *dir, const char *cache)
{
    struct stat st;
    for (int i = 0; i < mi.dirs; i++)
        if (!strcmp (mi.dir[i], dir))
            return 0;
    if (mi.dirs == MI_DIRS || stat (dir, &st) || !S_ISDIR (st.st_mode))
        return -1;
    mi.dir[mi.dirs] = savestring (dir);
    mi.cache[mi.dirs++] = cache ? savestring (cache) : NULL;
    return 0;
}

/* The tree DIR, behind its parts for the languages. */
static int
mi_tree (const char *dir, const char *languages)
{
    const char *cache = NULL;
    char at[4300], cached[4300], whole[8300];
    size_t n = strlen (dir);
    struct stat st;
    if (n > 4000 || stat (dir, &st))
        return -1;
    if (mi.systems && strcmp (mi.systems, "man")) {
        snprintf (at, sizeof at, "%s/%.200s", dir, mi.systems);
        if (!stat (at, &st))
            return mi_take (at, NULL);
    }
    for (int i = 0; i < mi.dbs && !cache; i++)
        if (!strcmp (mi.db[i][0], dir))
            cache = mi.db[i][1];
    /* A part of such a tree. */
    for (int i = 0; i < mi.dbs && !cache; i++) {
        size_t k = strlen (mi.db[i][0]);
        if (!strncmp (mi.db[i][0], dir, k) && dir[k] == '/') {
            snprintf (whole, sizeof whole, "%.4000s%s", mi.db[i][1], dir + k);
            cache = whole;
        }
    }
    for (const char *l = languages; l && *l;) {
        size_t all = strcspn (l, ":"), base = strcspn (l, ":@"), country = strcspn (l, ":@."), language = strcspn (l, ":@._");
        size_t try[3] = { base, country, language };
        for (int i = 0; i < 3; i++)
            if (try[i] && try[i] < 100 && (!i || try[i] != try[i - 1]) && !memchr (l, '/', try[i])) {
                snprintf (at, sizeof at, "%s/%.*s", dir, (int) try[i], l);
                snprintf (cached, sizeof cached, "%.4000s/%.*s", cache ? cache : "", (int) try[i], l);
                mi_take (at, cache ? cached : NULL);
            }
        l += all + (l[all] == ':');
    }
    return mi_take (dir, cache);
}

/* The trees that belong to $PATH, and those that are always there. */
static void
mi_usual_trees (const char *path, const char *languages)
{
    static const char *const near[] = { "man", "../man", "../share/man", "share/man" };
    char at[4300];
    for (const char *p = path; p && *p;) {
        size_t n = strcspn (p, ":");
        int known = 0;
        for (int i = 0; i < mi.maps; i++)
            if (strlen (mi.map[i][0]) == n && !memcmp (mi.map[i][0], p, n)) {
                mi_tree (mi.map[i][1], languages);
                known = 1;
            }
        for (int i = 0; !known && n && n < 4000 && i < 4; i++) {
            size_t up = n;
            const char *tail = near[i];
            if (!strncmp (tail, "../", 3)) {
                while (up && p[up - 1] == '/')
                    up--;
                while (up && p[up - 1] != '/')
                    up--;
                tail += 3;
            }
            snprintf (at, sizeof at, "%.*s%s%s", (int) up, p, up && p[up - 1] == '/' ? "" : "/", tail);
            mi_tree (at, languages);
        }
        p += n + (p[n] == ':');
    }
    for (int i = 0; i < mi.musts; i++)
        mi_tree (mi.must[i], languages);
}

/* Is NAME a locale with a language? */
static int
mi_has_locale (const char *name)
{
    if (!*name || !strcmp (name, "C") || !strncmp (name, "C.", 2) || !strcmp (name, "POSIX"))
        return 0;
    struct ll_list l = ll_installed ();
    int yes = ll_same (name, "en_US.UTF-8");
    for (int i = 0; i < l.n && !yes; i++)
        yes = ll_same (l.of[i].name, name);
    ll_free (&l);
    if (!yes)
        builtin_error ("can't set the locale; make sure $LC_* and $LANG are correct");
    return yes;
}

static void
mi_find_trees (void)
{
    char *home = NULL, *path = NULL, *manpath = mi.manpath, *languages = mi.language, at[4300];
    const char *s;
    if (!languages) {
        if (!(s = bos_exported ("LC_ALL")) || !*s)
            if (!(s = bos_exported ("LC_MESSAGES")) || !*s)
                s = bos_exported ("LANG");
        languages = savestring (s ? s : "");
        if (!mi_has_locale (languages))
            *languages = 0;
        else if ((s = bos_exported ("LANGUAGE")) && *s)
            languages = savestring (s);
    }
    home = (s = bos_exported ("HOME")) ? savestring (s) : NULL;
    path = (s = bos_exported ("PATH")) ? savestring (s) : NULL;
    if (mi.config)
        mi_config (mi.config);
    else if (home) {
        snprintf (at, sizeof at, "%.4000s/.manpath", home);
        mi_config (at);
    }
    if (mi_config ("/etc/manpath.config"))
        mi_usual_config ();
    if (!manpath && (s = bos_exported ("MANPATH")) && *s) {
        manpath = savestring (s);
        /* An empty part stands for the usual trees. */
        for (char *p = manpath;; p++) {
            size_t n = strcspn (p, ":");
            char end = p[n];
            p[n] = 0;
            if (n)
                mi_tree (p, languages);
            else
                mi_usual_trees (path, languages);
            p += n;
            if (!end)
                break;
        }
        return;
    }
    if (!manpath) {
        mi_usual_trees (path, languages);
        return;
    }
    for (char *save, *p = strtok_r (manpath, ":", &save); p; p = strtok_r (NULL, ":", &save))
        mi_tree (p, languages);
}

/* ---- output ---- */

/* Print N bytes of S, which is UTF-8, in the encoding of the locale without
   what that does not have. */
static void
mi_print (const char *s, size_t n)
{
    if (mi.utf8) {
        fwrite (s, 1, n, stdout);
        return;
    }
    while (n) {
        char out[32], *to = out, *from = (char *) s;
        size_t k = 1, room = sizeof out;
        while (k < n && ((unsigned char) s[k] & 0xc0) == 0x80)
            k++;
        size_t left = k;
        if (mi.convert == (iconv_t) -1) {
            if (k == 1 && !(*s & 0x80))
                putchar (*s);
        } else if (iconv (mi.convert, &from, &left, &to, &room) != 0 || left)
            iconv (mi.convert, NULL, NULL, NULL, NULL);
        else
            fwrite (out, 1, (size_t) (to - out), stdout);
        s += k;
        n -= k;
    }
}

/* How many of at most ROOM bytes of S are whole characters. */
static size_t
mi_fit (const char *s, size_t room)
{
    size_t n = strlen (s);
    if (n <= room)
        return n;
    while (room && ((unsigned char) s[room] & 0xc0) == 0x80)
        room--;
    return room;
}

/* One page, unless the same was shown. */
static void
mi_show (const char *name, const char *section, const char *text)
{
    size_t n = strlen (name) + strlen (section) + 4, half = (size_t) mi.width / 2;
    char *title = xmalloc (n + 4);
    snprintf (title, n, "%s (%s)", name, section);
    for (size_t i = 0; i < mi.nshown; i++)
        if (!strcmp (mi.shown[i], title)) {
            free (title);
            return;
        }
    if (mi.nshown == mi.shown_room) {
        mi.shown_room = mi.shown_room ? 2 * mi.shown_room : 256;
        mi.shown = xrealloc (mi.shown, mi.shown_room * sizeof *mi.shown);
    }
    mi.shown[mi.nshown++] = savestring (title);
    if (!mi.whole && strlen (name) > half)
        snprintf (title, n + 4, "%.*s... (%s)", (int) mi_fit (name, half > 3 ? half - 3 : 0), name, section);
    if (!*text)
        text = "(unknown subject)";
    mi_print (title, strlen (title));
    size_t takes = strlen (title), all = strlen (text);
    printf ("%*s - ", takes < 20 ? (int) (20 - takes) : 0, "");
    size_t used = (takes < 20 ? 20 : takes) + 3, room = (size_t) mi.width > used ? (size_t) mi.width - used : 0;
    if (mi.whole || !room || all <= room)
        mi_print (text, strlen (text));
    else {
        /* With less room than the dots need, the text stays whole. */
        mi_print (text, room < 3 ? strlen (text) : mi_fit (text, room - 3));
        fputs ("...", stdout);
    }
    putchar ('\n');
    free (title);
}

/* The page of R, called NAME. */
static void
mi_show_page (const struct mi_index *x, const struct mi_record *r, const char *name)
{
    const struct mi_record *t = r;
    for (int steps = 0; t && t->target && steps < 10; steps++)
        t = mi_page (x, t->target, t->section);
    if (t && t != r)
        mi_show (t->name, t->section, t->text);
    else
        mi_show (name, r->section, t ? t->text : "");
}

/* ---- the search ---- */

static int
mi_in_sections (const struct mi_record *r)
{
    if (!mi.sections)
        return 1;
    for (const char *s = mi.sections; *s;) {
        size_t n = strcspn (s, ":,");
        if (n && ((!strncmp (s, r->section, n) && !r->section[n]) || (!strncmp (s, r->chapter, n) && !r->chapter[n])))
            return 1;
        s += n + (s[n] != 0);
    }
    return 0;
}

/* The words WORD in TEXT, with other characters or nothing around them. */
static int
mi_has_words (const char *text, const char *word)
{
    size_t n = strlen (word);
    for (const char *s = text; n && *s; s++)
        if (!strncasecmp (s, word, n) && (s == text || (!isalnum ((unsigned char) s[-1]) && s[-1] != '_'))
            && !isalnum ((unsigned char) s[n]) && s[n] != '_')
            return 1;
    return 0;
}

/* With -w the description is matched word by word, as man-db 2.13 does it:
   lower-cased, it is cut at every character that is not a lowercase letter or
   '_', and each piece of two or more characters is matched whole.  A piece is
   only tested when such a character ends it, so a description's last word is
   never tested.  A piece of zero or one characters is passed over by moving
   its start one character, so the piece after a one-letter word keeps the
   separator in front of it (" b_c" in "a b_c d").  These are observed results
   of the reference, reproduced rather than corrected. */
static int
mi_wild_in_text (const char *text, const char *pattern)
{
    size_t len = strlen (text), begin = 0;
    char *low = mi_copy (text, len);
    int match = 0;
    for (size_t i = 0; i < len; i++)
        low[i] = (char) tolower ((unsigned char) low[i]);
    for (size_t i = 0; i < len && !match; i++) {
        if (islower ((unsigned char) low[i]) || low[i] == '_')
            continue;
        if (i <= begin + 1) {
            begin++;
            continue;
        }
        low[i] = 0;
        match = !fnmatch (pattern, low + begin, FNM_CASEFOLD);
        begin = i + 1;
    }
    free (low);
    return match;
}

/* Does the name match keyword WORD, number I? */
static int
mi_name_matches (const char *name, const char *word, int i)
{
    if (mi.wildcard)
        return !fnmatch (word, name, FNM_CASEFOLD);
    if (mi.regex)
        return !regexec (&mi.pattern[i], name, 0, NULL, 0);
    return !strcasecmp (name, word);
}

static int
mi_text_matches (const char *text, const char *word, int i)
{
    if (mi.wildcard)
        return mi_wild_in_text (text, word);
    if (mi.regex)
        return !regexec (&mi.pattern[i], text, 0, NULL, 0);
    return mi_has_words (text, word);
}

/* A line "NAME[, NAME]... (SECTION) - TEXT". */
static int
mi_line_matches (const char *line, const char *word, int i)
{
    const char *open = strchr (line, '('), *close = strchr (line, ')'), *dash = close ? strstr (close, " - ") : NULL;
    if (!mi.apropos && !mi.wildcard && !mi.regex)
        return *word && !strncasecmp (line, word, strlen (word));
    for (const char *s = line; *s && (!open || s < open);) {
        s += strspn (s, ", \t");
        size_t n = strcspn (s, ", \t(");
        if (!n)
            break;
        char *name = mi_copy (s, n);
        int yes = mi_name_matches (name, word, i);
        free (name);
        if (yes)
            return 1;
        s += n;
    }
    return mi.apropos && dash && mi_text_matches (dash + 3, word, i);
}

/* whatis: the pages NAME of X; whether there are any. */
static int
mi_whatis_name (const struct mi_index *x, const char *given)
{
    char *name = savestring (given), *low = savestring (given);
    const struct mi_record *r;
    int hits = 0;
    for (char *s = low; *s; s++)
        *s = (char) tolower ((unsigned char) *s);
    r = mi_look (x, low);
    if (!r && strrchr (low, '/')) {
        name = strrchr (name, '/') + 1;
        r = mi_look (x, strrchr (low, '/') + 1);
    }
    if (!r)
        return 0;
    for (const char *s = mi.sections ? mi.sections : ""; *s || !mi.sections;) {
        size_t n = strcspn (s, ":,");
        if (!r->list) {
            if (!mi.sections || (n && !strncasecmp (s, r->section, n))) {
                mi_show_page (x, r, r->same ? name : r->name);
                hits = 1;
            }
        } else
            for (char **l = r->list; *l; l += 2) {
                const struct mi_record *p;
                if ((mi.sections && !(n && !strncasecmp (s, l[1], n))) || !(p = mi_page (x, l[0], l[1])))
                    continue;
                mi_show_page (x, p, l[0]);
                hits = 1;
            }
        if (!mi.sections)
            break;
        s += n + (s[n] != 0);
    }
    return hits;
}

/* All records of X against the keywords. */
static void
mi_search_all (const struct mi_index *x, char **word, int n)
{
    for (size_t k = 0; k < x->n; k++) {
        const struct mi_record *r = &x->r[k];
        int hits = 0;
        if (r->list || (r->key && !mi_in_sections (r)))
            continue;
        for (int i = 0; i < n; i++)
            if (!r->key ? mi_line_matches (r->text, word[i], i)
                : mi_name_matches (r->name, word[i], i) || (mi.apropos && mi_text_matches (r->text, word[i], i))) {
                mi.found[i] = 1;
                hits++;
            }
        if (!hits || (mi.all && hits < n))
            continue;
        if (r->key)
            mi_show_page (x, r, r->name);
        else {
            mi_print (r->text, strlen (r->text));
            putchar ('\n');
        }
    }
}

static int
mi_screen (void)
{
    static const char *const names[] = { "MANWIDTH", "COLUMNS" };
    struct winsize size;
    for (int i = 0; i < 2; i++) {
        const char *s = bos_exported (names[i]);
        long v = s ? strtol (s, NULL, 10) : 0;
        if (v > 0 && v < 1 << 20)
            return (int) v;
    }
    if (!ioctl (STDOUT_FILENO, TIOCGWINSZ, &size) && size.ws_col)
        return size.ws_col;
    return 80;
}

static void
mi_hint (void)
{
    const char *me = mi.apropos ? "apropos" : "whatis";
    fflush (stdout);
    fprintf (stderr, "Try '%s --help' or '%s --usage' for more information.\n", me, me);
}

static void
mi_help (void)
{
    printf ("Usage: %s [OPTION...] KEYWORD...\n", mi.apropos ? "apropos" : "whatis");
    puts (mi.apropos ? "Search the names and descriptions of the manual pages for each KEYWORD, a\nregular expression.\n"
                     : "Show the description of the manual pages called KEYWORD.\n");
    if (mi.apropos)
        puts ("  -a, --and                  only pages that match all KEYWORDs\n"
              "  -e, --exact                a KEYWORD is a whole name or whole words");
    puts ("  -r, --regex                a KEYWORD is a regular expression\n"
          "  -w, --wildcard             a KEYWORD has shell wildcards\n"
          "  -l, --long                 do not shorten lines to the terminal's width\n"
          "  -s, --sections=LIST        only pages of these sections, with ':' between them\n"
          "  -M, --manpath=PATH         look in the trees of PATH\n"
          "  -m, --systems=SYSTEM       look at the pages of another system\n"
          "  -L, --locale=LOCALE        look at the pages for LOCALE first\n"
          "  -C, --config-file=FILE     read FILE and not ~/.manpath\n"
          "  -d, --debug, -v, --verbose accepted\n"
          "  -?, --help                 show this help\n"
          "      --usage                show the options only\n"
          "  -V, --version              show the version");
}

static void
mi_usage (void)
{
    printf ("Usage: %s [-%s?V] [-C FILE] [-L LOCALE] [-m SYSTEM] [-M PATH] [-s LIST] KEYWORD...\n",
            mi.apropos ? "apropos" : "whatis", mi.apropos ? "dverwal" : "dvrwl");
}

static int
mi_run (WORD_LIST *list)
{
    enum { MI_USAGE = BOS_OPT_FIRST, MI_HELP };
    static const struct bos_longopt longs[] = {
        { "debug", BOS_NO_ARG, 'd' }, { "verbose", BOS_NO_ARG, 'v' }, { "exact", BOS_NO_ARG, 'e' },
        { "regex", BOS_NO_ARG, 'r' }, { "wildcard", BOS_NO_ARG, 'w' }, { "and", BOS_NO_ARG, 'a' },
        { "long", BOS_NO_ARG, 'l' }, { "config-file", BOS_REQ_ARG, 'C' }, { "locale", BOS_REQ_ARG, 'L' },
        { "systems", BOS_REQ_ARG, 'm' }, { "manpath", BOS_REQ_ARG, 'M' }, { "sections", BOS_REQ_ARG, 's' },
        { "section", BOS_REQ_ARG, 's' }, { "help", BOS_NO_ARG, MI_HELP }, { "usage", BOS_NO_ARG, MI_USAGE },
        { "version", BOS_NO_ARG, 'V' }, { NULL, 0, 0 }
    };
    const char *me = mi.apropos ? "apropos" : "whatis";
    bos_getopt g;
    int c, rc = MI_NOTHING;
    bos_getopt_init (&g, me, "dverwalC:L:m:M:s:?V", longs, list);
    g.no_hint = 1;
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c) {
        case 'd': case 'v': break;
        case 'a':
            if (!mi.apropos) {
                fputs ("Usage: whatis [OPTION...] KEYWORD...\n", stderr);
                mi_hint ();
                return EXECUTION_FAILURE;
            }
            mi.all = 1;
            break;
        case 'e': mi.exact = 1; break;
        case 'r': mi.regex = 1; break;
        case 'w': mi.wildcard = 1; break;
        case 'l': mi.whole = 1; break;
        case 'C': mi.config = savestring (g.optarg); break;
        case 'L': mi.language = savestring (g.optarg); break;
        case 'm': mi.systems = savestring (g.optarg); break;
        case 'M': mi.manpath = savestring (g.optarg); break;
        case 's': mi.sections = *g.optarg ? savestring (g.optarg) : NULL; break;
        case MI_HELP: mi_help (); return EXECUTION_SUCCESS;
        case MI_USAGE: mi_usage (); return EXECUTION_SUCCESS;
        case 'V': printf ("%s 2.13.1 (bash-os)\n", me); return EXECUTION_SUCCESS;
        default:
            if (g.optopt == '?') {
                mi_help ();
                return EXECUTION_SUCCESS;
            }
            mi_hint ();
            return EXECUTION_FAILURE;
        }
    if (!g.noperands) {
        printf ("%s what?\n", me);
        return EXECUTION_FAILURE;
    }
    if (mi.wildcard)
        mi.regex = 0;
    else if (mi.apropos && !mi.exact)
        mi.regex = 1;
    char **word = g.operands;
    int n = g.noperands;
    mi.found = xmalloc ((size_t) n * sizeof *mi.found);
    memset (mi.found, 0, (size_t) n * sizeof *mi.found);
    if (mi.regex) {
        mi.pattern = xmalloc ((size_t) n * sizeof *mi.pattern);
        for (int i = 0; i < n; i++) {
            int error = regcomp (&mi.pattern[i], word[i], REG_EXTENDED | REG_ICASE | REG_NOSUB);
            if (error) {
                builtin_error ("fatal: regex `%s': %s", word[i], bos_regex_text (error, word[i]));
                return 2;
            }
        }
    }
    const char *codeset = nl_langinfo (CODESET);
    mi.utf8 = !strcasecmp (codeset, "UTF-8");
    mi.convert = mi.utf8 ? (iconv_t) -1 : iconv_open (codeset, "UTF-8");
    mi.width = mi_screen ();
    mi_find_trees ();
    for (int k = 0; k < mi.dirs; k++) {
        struct mi_index x;
        mi_load (&x, k);
        if (mi.apropos || mi.wildcard || mi.regex)
            mi_search_all (&x, word, n);
        else
            for (int i = 0; i < n; i++) {
                if (x.n && !x.r[0].key) {
                    /* lines of text */
                    for (size_t j = 0; j < x.n; j++)
                        if (mi_line_matches (x.r[j].text, word[i], i)) {
                            mi_print (x.r[j].text, strlen (x.r[j].text));
                            putchar ('\n');
                            mi.found[i] = 1;
                        }
                } else if (mi_whatis_name (&x, word[i]))
                    mi.found[i] = 1;
            }
    }
    /* As with man-db the hits come later when both go to one file. */
    for (int i = 0; i < n; i++)
        if (mi.found[i])
            rc = EXECUTION_SUCCESS;
        else
            fprintf (stderr, "%s: nothing appropriate.\n", word[i]);
    return rc;
}

static WORD_LIST *mi_words;

static void
mi_main (int argc, char **argv)
{
    (void) argc;
    (void) argv;
    _exit (bos_finish_output (mi_run (mi_words)));
}

/* apropos and whatis are of files of their own. */
int
bm_query (WORD_LIST *list, int apropos)
{
    memset (&mi, 0, sizeof mi);
    mi.apropos = apropos;
    mi_words = list;
    return bos_run_apart_output (list, mi_main);
}

#endif
