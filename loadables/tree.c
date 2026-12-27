/* SPDX-License-Identifier: MIT */
/* tree: show folders and what is in them as a tree. Written for bash-os from
   the manual page and the observed behaviour of tree 2.2.1. */
#include <config.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <time.h>
#include <unistd.h>
#include <wchar.h>
#include <wctype.h>
#include "loadables.h"
#include "file-mode-string.h"
#include "text-collate.h"
#include "tree-rules.h"

enum tr_form { TR_TEXT, TR_HTML, TR_XML, TR_JSON };
enum tr_sort { TR_NAME, TR_VERSION, TR_SIZE, TR_MTIME, TR_CTIME, TR_NONE };

struct tr_node {
    char *name, *path, *target;
    struct stat st;             /* of the file itself */
    mode_t there;               /* what a link leads to; 0 for nothing */
    dev_t there_dev;
    ino_t there_ino;
    int dir;                    /* a folder, or a link to one */
    int matched;                /* its name agrees with -P, with --matchdirs */
    int whole;                  /* -P leaves nothing out of it */
    int loaded, missing;
    int crowded;                /* more in it than --filelimit allows */
    int looped;                 /* a link to a folder already shown */
    char *error;                /* why it was not opened */
    const struct tr_text *info;
    struct tr_node **kid;
    size_t kids;
    long long size;
    struct tr_rules *ignore, *infos;    /* for what is in it */
    int own_ignore, own_infos;
};

/* The way down to an entry: whether each folder on it is the last. */
struct tr_way { const struct tr_way *up; int last; };

struct tr_colour { char *key, *value; };

static struct {
    FILE *out;
    enum tr_form form;
    enum tr_sort sort;
    int all, dirs_only, follow, full, one_fs, rerun, fold, match_dirs, meta_first, prune, no_report;
    int question, raw, quote, mode, user, group, size, human, si, du, date, classify, inode, device;
    int ctime, reverse, dirs_first, files_first, flat, no_lines, no_links;
    int from_file, from_tabs, file_links, link, info, ignore;
    long level, limit;
    const char *time_form, *charset, *base, *title, *intro, *outro, *scheme, *authority, *output;
    int cut_root;               /* -H -BASE */
    struct tr_text only, except, git_files, info_files;
    int utf8;                   /* the names are UTF-8 */
    const char *bar, *tee, *corner, *before, *after;
    int braces;                 /* the text of .info files gets round ones */
    struct tr_colour *colours;
    size_t ncolours;
    int coloured;
    struct { dev_t dev; ino_t ino; } *seen;
    size_t nseen;
    unsigned long dirs, files;
    int status;
    char *here;                 /* the real name of the folder now shown */
    size_t root_len;
    time_t now;
} tr;

/* ---- Names ---- */

static void
tr_octal (int c)
{
    fprintf (tr.out, "\\%03o", c);
}

/* A name in the text form. In a locale without UTF-8 also blanks and
   backslashes are escaped, as for a shell. */
static void
tr_name (const char *s)
{
    int bytes = !tr.utf8;
    if (tr.quote) putc ('"', tr.out);
    if (tr.raw) { fputs (s, tr.out); goto end; }
    if (tr.utf8 && mbstowcs (NULL, s, 0) == (size_t) -1) bytes = 2;
    while (*s) {
        unsigned char c = (unsigned char) *s;
        if (!bytes) {
            wchar_t w;
            int n = mbtowc (&w, s, MB_CUR_MAX);
            if (n < 1) n = 1;
            if (iswprint (w)) fwrite (s, 1, (size_t) n, tr.out);
            else if (tr.question) putc ('?', tr.out);
            else for (int i = 0; i < n; i++) tr_octal ((unsigned char) s[i]);
            s += n;
            continue;
        }
        s++;
        if (bytes == 1) {
            static const char from[] = "\a\b\f\n\r\t\v", to[] = "abfnrtv";
            const char *at = strchr (from, c);
            if (at || c == '\\' || (tr.quote ? c == '"' : c == ' ')) {
                putc ('\\', tr.out);
                putc (at ? to[at - from] : c, tr.out);
                continue;
            }
        }
        if (c >= 32 && c < 127) putc (c, tr.out);
        else if (tr.question) putc (bytes == 2 && c >= 128 ? c : '?', tr.out);
        else tr_octal (c);
    }
end:
    if (tr.quote) putc ('"', tr.out);
}

/* The same for HTML and XML. */
static void
tr_entities (const char *s, size_t len)
{
    for (size_t i = 0; i < len; i++)
        switch (s[i]) {
            case '&': fputs ("&amp;", tr.out); break;
            case '<': fputs ("&lt;", tr.out); break;
            case '>': fputs ("&gt;", tr.out); break;
            case '"': fputs ("&quot;", tr.out); break;
            default: putc (s[i], tr.out);
        }
}

static void
tr_json (const char *s)
{
    for (; *s; s++) {
        static const char from[] = "\b\f\n\r\t\"\\", to[] = "bfnrt\"\\";
        const char *at = strchr (from, *s);
        if (at) { putc ('\\', tr.out); putc (to[at - from], tr.out); }
        else if ((unsigned char) *s < 32) fprintf (tr.out, "\\u%04x", *s);
        else putc (*s, tr.out);
    }
}

static void
tr_address (const char *s)
{
    for (; *s; s++) {
        unsigned char c = (unsigned char) *s;
        if (isalnum (c) || (c < 128 && strchr ("/-.<>^_`{|}~ '\\", c))) putc (c, tr.out);
        else fprintf (tr.out, "%%%02X", c);
    }
}

/* ---- Colours ---- */

static const char tr_colour_default[] =
    "no=00:fi=00:di=01;34:ln=01;36:pi=40;33:so=01;35:bd=40;33;01:cd=40;33;01:or=40;31;01:ex=01;32";
static const struct { const char *value, *names; } tr_colour_files[] = {
    { "01;32", "bat BAT btm cmd com dll exe EXE" },
    { "01;31", "arj bz2 deb gz lzh rpm tar taz tb2 tbz tbz2 tgz tz2 z Z zip ZIP zoo" },
    { "01;35", "asf ASF avi AVI bmp BMP flac gif GIF jpg JPG jpeg JPEG m2v mov MOV mp3 MP3 mpeg MPEG mpg MPG "
               "ogg OGG ppm rm RM tga TGA tif TIF wav WAV wmv WMV xbm xpm" } };

static void
tr_colour_add (const char *key, size_t klen, const char *value, size_t vlen)
{
    tr.colours = xrealloc (tr.colours, (tr.ncolours + 1) * sizeof *tr.colours);
    struct tr_colour *c = &tr.colours[tr.ncolours++];
    c->key = xmalloc (klen + 1);
    memcpy (c->key, key, klen);
    c->key[klen] = 0;
    c->value = xmalloc (vlen + 1);
    memcpy (c->value, value, vlen);
    c->value[vlen] = 0;
}

static void
tr_colour_list (const char *list)
{
    while (*list) {
        size_t len = strcspn (list, ":");
        const char *eq = memchr (list, '=', len);
        if (eq) tr_colour_add (list, (size_t) (eq - list), eq + 1, len - (size_t) (eq + 1 - list));
        list += len + (list[len] == ':');
    }
}

static const char *
tr_colour_of (const char *key)
{
    for (size_t i = tr.ncolours; i--;) if (!strcmp (tr.colours[i].key, key)) return *tr.colours[i].value ? tr.colours[i].value : NULL;
    return NULL;
}

/* A copy: getenv has one buffer for all variables of the shell. */
static char *
tr_env (const char *name)
{
    const char *value = getenv (name);
    return value ? savestring (value) : NULL;
}

/* -C, or a terminal with colours in the environment. */
static void
tr_colour_begin (int never, int always)
{
    char *list = tr_env ("TREE_COLORS");
    const char *value;
    if (!list) list = tr_env ("LS_COLORS");
    int given = list && *list;
    if (!always) {
        if (never) goto done;
        if (!((value = getenv ("CLICOLOR_FORCE")) && *value)
            && (!isatty (fileno (tr.out)) || ((value = getenv ("NO_COLOR")) && *value)
                || (!given && !getenv ("CLICOLOR")))) goto done;
    }
    if (!getenv ("TERM") && tr.form == TR_TEXT) goto done;
    tr.coloured = 1;
    if (given) { tr_colour_list (list); goto done; }
    tr_colour_list (tr_colour_default);
    for (size_t i = 0; i < sizeof tr_colour_files / sizeof *tr_colour_files; i++)
        for (const char *p = tr_colour_files[i].names; *p;) {
            char key[16];
            size_t len = strcspn (p, " ");
            snprintf (key, sizeof key, "*.%.*s", (int) len, p);
            tr_colour_add (key, strlen (key), tr_colour_files[i].value, strlen (tr_colour_files[i].value));
            p += len + (p[len] == ' ');
        }
done:
    free (list);
}

/* The colour of a file. ORPHAN: a link to nothing. */
static const char *
tr_colour (mode_t mode, const char *name, int orphan, mode_t there)
{
    const char *c = NULL;
    switch (mode & S_IFMT) {
        case S_IFIFO: return tr_colour_of ("pi");
        case S_IFCHR: return tr_colour_of ("cd");
        case S_IFBLK: return tr_colour_of ("bd");
        case S_IFSOCK: return tr_colour_of ("so");
        case S_IFDIR:
            if ((mode & (S_ISVTX | S_IWOTH)) == (S_ISVTX | S_IWOTH)) c = tr_colour_of ("tw");
            if (!c && mode & S_IWOTH) c = tr_colour_of ("ow");
            if (!c && mode & S_ISVTX) c = tr_colour_of ("st");
            return c ? c : tr_colour_of ("di");
        case S_IFLNK:
            if (orphan && (c = tr_colour_of ("or"))) return c;
            c = tr_colour_of ("ln");
            return c && !strcmp (c, "target") ? tr_colour (there, name, 0, 0) : c;
        case S_IFREG: break;
        default: return (c = tr_colour_of ("mi")) ? c : tr_colour_of ("no");
    }
    if (mode & S_ISUID) c = tr_colour_of ("su");
    if (!c && mode & S_ISGID) c = tr_colour_of ("sg");
    if (!c && mode & (S_IXUSR | S_IXGRP | S_IXOTH)) c = tr_colour_of ("ex");
    if (c) return c;
    size_t len = strlen (name);
    for (size_t i = tr.ncolours; i--;) {
        const char *key = tr.colours[i].key;
        size_t k = strlen (key);
        if (*key == '*' && k - 1 <= len && !strcmp (name + len - (k - 1), key + 1))
            return *tr.colours[i].value ? tr.colours[i].value : NULL;
    }
    return (c = tr_colour_of ("fi")) ? c : tr_colour_of ("no");
}

static void
tr_painted (const char *colour, const char *name)
{
    if (!colour) { tr_name (name); return; }
    const char *left = tr_colour_of ("lc"), *right = tr_colour_of ("rc"), *end = tr_colour_of ("ec"), *reset = tr_colour_of ("rs");
    if (!left) left = "\033[";
    if (!right) right = "m";
    fprintf (tr.out, "%s%s%s", left, colour, right);
    tr_name (name);
    if (end) fputs (end, tr.out);
    else fprintf (tr.out, "%s%s%s", left, reset ? reset : "0", right);
}

/* ---- The entries ---- */

static void
tr_free (struct tr_node *n)
{
    for (size_t i = 0; i < n->kids; i++) if (n->kid[i]) tr_free (n->kid[i]);
    if (n->own_ignore) tr_rules_free (n->ignore);
    if (n->own_infos) tr_rules_free (n->infos);
    free (n->kid);
    free (n->error);
    free (n->target);
    free (n->path);
    free (n->name);
    free (n);
}

static int
tr_by_name (const struct tr_node *a, const struct tr_node *b)
{
    return tc_locale ? strcoll_l (a->name, b->name, tc_locale) : strcmp (a->name, b->name);
}

static int
tr_compare (const void *x, const void *y)
{
    const struct tr_node *a = *(struct tr_node *const *) x, *b = *(struct tr_node *const *) y;
    int way = 0;
    if ((tr.dirs_first || tr.files_first) && a->dir != b->dir) return a->dir == tr.dirs_first ? -1 : 1;
    switch (tr.sort) {
        case TR_VERSION: way = strverscmp (a->name, b->name); break;
        case TR_SIZE: way = a->size > b->size ? -1 : a->size < b->size; break;
        case TR_MTIME: way = a->st.st_mtime < b->st.st_mtime ? -1 : a->st.st_mtime > b->st.st_mtime; break;
        case TR_CTIME: way = a->st.st_ctime < b->st.st_ctime ? -1 : a->st.st_ctime > b->st.st_ctime; break;
        default: break;
    }
    if (!way) way = tr_by_name (a, b);
    return tr.reverse ? -way : way;
}

static void
tr_sort (struct tr_node *n)
{
    if (tr.sort != TR_NONE && n->kids > 1) qsort (n->kid, n->kids, sizeof *n->kid, tr_compare);
}

/* Whether the entry N of the folder IN is shown at all. */
static int
tr_wanted (const struct tr_node *in, struct tr_node *n)
{
    int folder = S_ISDIR (n->st.st_mode) || (n->dir && tr.follow);
    const struct tr_rules *from;
    if (!tr.all && *n->name == '.' && !tr.from_file && !tr.from_tabs) return 0;
    if (tr.dirs_only && !n->dir) return 0;
    if (n->dir) n->matched = tr.match_dirs && tr.only.count && tr_any (&tr.only, n->name, 1, tr.fold);
    if (!folder && tr.only.count && !in->whole && !tr_any (&tr.only, n->name, n->dir, tr.fold)) return 0;
    if (tr.except.count && tr_any (&tr.except, n->name, n->dir, tr.fold)) return 0;
    if (in->ignore) {
        const struct tr_rule *rule = tr_rules_find (in->ignore, n->path, folder, tr.fold, &from);
        if (rule && !rule->keep) return 0;
    }
    if (in->infos) {
        const struct tr_rule *rule = tr_rules_find (in->infos, n->path, folder, tr.fold, &from);
        if (rule && from->text[rule->text].count) n->info = &from->text[rule->text];
    }
    return 1;
}

static struct tr_node *
tr_new (const char *folder, const char *name)
{
    struct tr_node *n = xmalloc (sizeof *n);
    memset (n, 0, sizeof *n);
    n->name = savestring (name);
    if (folder) {
        size_t len = strlen (folder);
        const char *slash = len && folder[len - 1] == '/' ? "" : "/";
        n->path = xmalloc (len + strlen (name) + 2);
        sprintf (n->path, "%s%s%s", folder, slash, name);
    } else n->path = savestring (name);
    return n;
}

/* Fill in what the file system says. */
static int
tr_stat (struct tr_node *n)
{
    struct stat there;
    if (lstat (n->path, &n->st) < 0) return 0;
    n->size = n->st.st_size;
    n->dir = S_ISDIR (n->st.st_mode);
    if (S_ISLNK (n->st.st_mode)) {
        char to[PATH_MAX + 1];
        ssize_t len = readlink (n->path, to, PATH_MAX);
        to[len < 0 ? 0 : len] = 0;
        n->target = savestring (to);
        if (stat (n->path, &there) == 0) {
            n->there = there.st_mode;
            n->there_dev = there.st_dev;
            n->there_ino = there.st_ino;
            n->dir = S_ISDIR (there.st_mode);
        }
    } else {
        n->there_dev = n->st.st_dev;
        n->there_ino = n->st.st_ino;
    }
    return 1;
}

static void
tr_adopt (struct tr_node *n, struct tr_node *kid)
{
    if (!(n->kids & (n->kids + 1)) || !n->kid) n->kid = xrealloc (n->kid, (n->kids * 2 + 2) * sizeof *n->kid);
    n->kid[n->kids++] = kid;
}

/* The size with all below it, and with --prune no empty folders. */
static void
tr_finish (struct tr_node *n)
{
    size_t left = 0;
    for (size_t i = 0; i < n->kids; i++) {
        struct tr_node *k = n->kid[i];
        if (tr.prune && !tr.dirs_only && k->dir && !k->kids && !k->matched) { tr_free (k); continue; }
        if (tr.du) n->size += k->size;
        n->kid[left++] = k;
    }
    n->kids = left;
}

/* Read what is in the folder N, and with DEEP all below it, down to the last
   level that is shown. N is at the level DEPTH. */
static void
tr_load (struct tr_node *n, int deep, long depth)
{
    if (n->loaded) return;
    n->loaded = 1;
    /* As there: what is in a folder that agrees is shown on the first level only. */
    n->whole = n->matched && depth == 1;
    if (tr.follow) {
        for (size_t i = 0; S_ISLNK (n->st.st_mode) && i < tr.nseen; i++)
            if (tr.seen[i].dev == n->there_dev && tr.seen[i].ino == n->there_ino) {
                n->looped = 1;
                n->error = savestring ("recursive, not followed");
                return;
            }
        tr.seen = xrealloc (tr.seen, (tr.nseen + 1) * sizeof *tr.seen);
        /* At the root tree records the operand itself. A link encountered
           below it is followed once before its target counts as seen. */
        tr.seen[tr.nseen].dev = depth ? n->there_dev : n->st.st_dev;
        tr.seen[tr.nseen++].ino = depth ? n->there_ino : n->st.st_ino;
    }
    DIR *d = opendir (n->path);
    if (!d) {
        n->error = savestring ("error opening dir");
        tr.status = 2;
        return;
    }
    size_t len = strlen (n->path) + (n->path[strlen (n->path) - 1] != '/');
    char *file = xmalloc (len + sizeof ".gitignore" + 1);
    struct tr_rules *more;
    if (tr.ignore) {
        sprintf (file, "%.*s/.gitignore", (int) strlen (n->path), n->path);
        if ((more = tr_rules_read (file, 0, n->ignore, len, ""))) { n->ignore = more; n->own_ignore = 1; }
    }
    if (tr.info) {
        sprintf (file, "%.*s/.info", (int) strlen (n->path), n->path);
        if ((more = tr_rules_read (file, 1, n->infos, len, ""))) { n->infos = more; n->own_infos = 1; }
    }
    free (file);
    struct dirent *e;
    while (!interrupt_state && (e = readdir (d))) {
        if (!strcmp (e->d_name, ".") || !strcmp (e->d_name, "..") || (!tr.all && *e->d_name == '.')) continue;
        if (tr.form == TR_HTML && !strcmp (e->d_name, "00Tree.html")) continue;     /* of an earlier -R */
        struct tr_node *k = tr_new (n->path, e->d_name);
        if (!tr_stat (k) || !tr_wanted (n, k)) { tr_free (k); continue; }
        k->ignore = n->ignore;
        k->infos = n->infos;
        tr_adopt (n, k);
    }
    closedir (d);
    if (tr.limit > 0 && n->kids > (size_t) tr.limit) {
        n->crowded = 1;
        if (asprintf (&n->error, "%zu entries exceeds filelimit, not opening dir", n->kids) < 0) n->error = NULL;
        for (size_t i = 0; i < n->kids; i++) tr_free (n->kid[i]);
        n->kids = 0;
        return;
    }
    if (!deep) { tr_sort (n); return; }
    for (size_t i = 0; i < n->kids && !interrupt_state && (!tr.level || depth + 1 < tr.level); i++) {
        struct tr_node *k = n->kid[i];
        if (k->dir && (tr.follow || S_ISDIR (k->st.st_mode)) && !(tr.one_fs && k->there_dev != n->there_dev)) tr_load (k, 1, depth + 1);
    }
    tr_finish (n);
    tr_sort (n);
}

/* ---- Trees from files ---- */

static struct tr_node *
tr_kid (struct tr_node *n, const char *name)
{
    for (size_t i = n->kids; i--;) if (!strcmp (n->kid[i]->name, name)) return n->kid[i];
    struct tr_node *k = tr_new (n->path, name);
    k->loaded = 1;
    tr_adopt (n, k);
    return k;
}

static void
tr_is_folder (struct tr_node *n)
{
    if (!n->dir) { n->dir = 1; n->st.st_mode = S_IFDIR; }
}

/* Leave out what the options do not want, and sort. */
static void
tr_sift (struct tr_node *n)
{
    size_t left = 0;
    for (size_t i = 0; i < n->kids; i++) {
        struct tr_node *k = n->kid[i];
        k->ignore = n->ignore;
        k->infos = n->infos;
        if (!k->dir && !k->st.st_mode) k->st.st_mode = S_IFREG;
        /* Listings prune directories that were empty on input. Name
           filters apply to leaves, so keep their parent paths intact. */
        if (k->dir) {
            if (tr.match_dirs && tr.only.count && tr_any (&tr.only, k->name, 1, tr.fold))
                n->whole = 1;
            if (tr.prune && !tr.dirs_only && !k->kids && !n->whole) { tr_free (k); continue; }
            k->whole = n->whole;
            tr_sift (k);
        } else if (tr.dirs_only || (!n->whole && !tr_wanted (n, k))) {
            tr_free (k);
            continue;
        }
        n->kid[left++] = k;
    }
    n->kids = left;
    tr_sort (n);
}

static void
tr_from_file (struct tr_node *root, FILE *f)
{
    char *line = NULL;
    size_t room = 0, depth = 0, most = 0, number = 0;
    struct tr_node **way = NULL;
    ssize_t n;
    while (!interrupt_state && (n = getline (&line, &room, f)) > 0) {
        char *p = line, *to = NULL;
        size_t tabs = 0;
        number++;
        while (n && (line[n - 1] == '\n' || line[n - 1] == '\r')) line[--n] = 0;
        if (tr.from_tabs) while (*p == '\t') { p++; tabs++; }
        if (!*p) continue;
        if (tr.file_links && (to = strstr (p, " -> "))) { *to = 0; to += 4; if (!*p) continue; }
        struct tr_node *at = root;
        if (tr.from_tabs) {
            if (tabs > depth || (tabs && !depth)) {
                fprintf (stderr, "tree: Orphaned file [%s] on line %zu, check tab depth in file.\n", p, number);
                continue;
            }
            if (tabs) { at = way[tabs - 1]; tr_is_folder (at); }
            at = tr_kid (at, p);
            if (tabs >= most) way = xrealloc (way, (most = tabs + 16) * sizeof *way);
            way[tabs] = at;
            depth = tabs + 1;
        } else {
            int folder = p[strlen (p) - 1] == '/';
            for (char *word = strtok (p, "/"); word; word = strtok (NULL, "/")) {
                if (at != root) tr_is_folder (at);
                at = tr_kid (at, word);
            }
            if (at == root) continue;
            if (folder) tr_is_folder (at);
        }
        if (to && !at->target) { at->target = savestring (to); at->st.st_mode = S_IFLNK; }
    }
    free (way);
    free (line);
    tr_sift (root);
}

/* ---- Output ---- */

/* The size for a person, in four places. */
static void
tr_human (char *to, size_t room, long long size)
{
    static const char units[] = "KMGTPEZ";
    double step = tr.si ? 1000 : 1024, v = (double) size;
    int unit = -1;
    if (v < step) { snprintf (to, room, "%4lld", size); return; }
    while (v >= step && unit < 6) { v /= step; unit++; }
    snprintf (to, room, (v * step + 52) / step < 10 ? "%3.1f%c" : "%3.0f%c", v, tr.si && !unit ? 'k' : units[unit]);
}

static void
tr_time (char *to, size_t room, const struct tr_node *n)
{
    time_t when = tr.ctime ? n->st.st_ctime : n->st.st_mtime;
    struct tm *tm = localtime (&when);
    const char *form = tr.time_form;
    if (!form) form = when > tr.now || when < tr.now - 180 * 86400L ? "%b %e  %Y" : "%b %e %H:%M";
    if (!tm || !strftime (to, room, form, tm)) *to = 0;
}

static const char *
tr_user (uid_t id, char *room)
{
    struct passwd *p = getpwuid (id);
    if (p) return p->pw_name;
    sprintf (room, "%lu", (unsigned long) id);
    return room;
}

static const char *
tr_group (gid_t id, char *room)
{
    struct group *g = getgrgid (id);
    if (g) return g->gr_name;
    sprintf (room, "%lu", (unsigned long) id);
    return room;
}

/* The brackets before a name. Empty without an option that asks for them. */
static void
tr_meta (char *to, size_t room, const struct tr_node *n)
{
    size_t at = 0;
    char number[32], mode[12];
    *to = 0;
#define TR_ADD(...) do { if (at < room) at += (size_t) snprintf (to + at, room - at, __VA_ARGS__); } while (0)
    if (tr.inode) TR_ADD (" %7llu", (unsigned long long) n->st.st_ino);
    if (tr.device) TR_ADD (" %3d", (int) n->st.st_dev);
    if (tr.mode) { bos_file_mode_string (n->st.st_mode, mode); TR_ADD (" %s", mode); }
    if (tr.user) TR_ADD (" %-8.32s", tr_user (n->st.st_uid, number));
    if (tr.group) TR_ADD (" %-8.32s", tr_group (n->st.st_gid, number));
    if (tr.human) { tr_human (number, sizeof number, n->size); TR_ADD (" %s", number); }
    else if (tr.size) TR_ADD (" %11lld", n->size);
    if (tr.date) { char when[256]; tr_time (when, sizeof when, n); TR_ADD (" %s", when); }
    if (at) *to = '[';
    TR_ADD ("%s", at ? "]" : "");
#undef TR_ADD
}

static const char *
tr_type (mode_t mode)
{
    switch (mode & S_IFMT) {
        case S_IFDIR: return "directory";
        case S_IFLNK: return "link";
        case S_IFIFO: return "fifo";
        case S_IFSOCK: return "socket";
        case S_IFCHR: return "char";
        case S_IFBLK: return "block";
        case S_IFREG: return "file";
        default: return "unknown";
    }
}

/* The same for XML and JSON. */
static void
tr_meta_fields (const struct tr_node *n)
{
    int json = tr.form == TR_JSON;
    char text[256];
#define TR_FIELD(name, quote, ...) do { \
        fprintf (tr.out, json ? ",\"%s\":%s" : " %s=%s", name, quote || !json ? "\"" : ""); \
        fprintf (tr.out, __VA_ARGS__); \
        if (quote || !json) putc ('"', tr.out); } while (0)
    if (tr.inode) TR_FIELD ("inode", 0, "%llu", (unsigned long long) n->st.st_ino);
    if (tr.device) TR_FIELD ("dev", 0, "%d", (int) n->st.st_dev);
    if (tr.mode) {
        TR_FIELD ("mode", 1, "%04o", (unsigned) (n->st.st_mode & 07777));
        bos_file_mode_string (n->st.st_mode, text);
        TR_FIELD ("prot", 1, "%s", text);
    }
    if (tr.user) TR_FIELD ("user", 1, "%s", tr_user (n->st.st_uid, text));
    if (tr.group) TR_FIELD ("group", 1, "%s", tr_group (n->st.st_gid, text));
    if (tr.human && json) {
        tr_human (text, sizeof text, n->size);
        TR_FIELD ("size", 1, "%s", text + strspn (text, " "));
    } else if (tr.size || tr.human) TR_FIELD ("size", 0, "%lld", n->size);
    if (tr.date) {
        fputs (json ? ",\"time\":\"" : " time=\"", tr.out);
        tr_time (text, sizeof text, n);
        if (json) tr_json (text);
        else tr_entities (text, strlen (text));
        putc ('"', tr.out);
    }
#undef TR_FIELD
}

/* The lines before an entry; with STEM those that go on below it. */
static void
tr_lines (const struct tr_way *way, int stem)
{
    if (way->up) tr_lines (way->up, 1);
    if (stem) fputs (!way->last ? tr.bar : tr.form == TR_HTML && !*tr.before ? "&nbsp;&nbsp;&nbsp; " : "    ", tr.out);
    else fputs (way->last ? tr.corner : tr.tee, tr.out);
}

static void
tr_indent (int depth)
{
    if (!tr.flat) for (int i = 0; i < depth; i++) fputs ("  ", tr.out);
}

/* The address of an entry in the forms with links. */
static void
tr_link_open (const struct tr_node *n, int depth)
{
    fputs ("\033]8;;", tr.out);
    fputs (tr.scheme, tr.out);
    if (tr.authority) fputs (tr.authority, tr.out);
    tr_address (tr.here);
    if (tr.here[1] || !depth) putc ('/', tr.out);
    if (depth) tr_address (n->path + tr.root_len);
    fputs ("\033\\", tr.out);
}

static int
tr_class (mode_t mode, int plain_link)
{
    if (S_ISDIR (mode)) return tr.dirs_only ? 0 : '/';
    if (S_ISSOCK (mode)) return '=';
    if (S_ISFIFO (mode)) return '|';
    if (S_ISLNK (mode) && plain_link) return '@';
    return S_ISREG (mode) && mode & (S_IXUSR | S_IXGRP | S_IXOTH) ? '*' : 0;
}

static void
tr_text_name (const struct tr_node *n, int depth)
{
    const char *shown = tr.full || !depth ? n->path : n->name;
    int c;
    if (tr.link) tr_link_open (n, depth);
    tr_painted (tr.coloured && !n->missing ? tr_colour (n->st.st_mode, n->name, S_ISLNK (n->st.st_mode) && !n->there, n->there) : NULL, shown);
    if (tr.link) fputs ("\033]8;;\033\\", tr.out);
    if (n->target && depth) {
        fputs (" -> ", tr.out);
        if (tr.link) tr_link_open (n, depth);
        tr_painted (tr.coloured ? tr_colour (n->there, n->target, 0, 0) : NULL, n->target);
        if (tr.link) fputs ("\033]8;;\033\\", tr.out);
        if (tr.classify && (c = tr_class (n->there, 0))) putc (c, tr.out);
    } else if (tr.classify && (c = tr_class (n->st.st_mode, 1))) putc (c, tr.out);
    if (n->error) fprintf (tr.out, "  [%s]", n->error);
}

static void
tr_notes (const struct tr_node *n, const struct tr_way *way, size_t meta)
{
    for (size_t i = 0; i < n->info->count; i++) {
        const char *brace = "[";
        if (tr.braces) brace = n->info->count == 1 ? "{" : !i ? "\u23a7" : i == n->info->count - 1 ? "\u23a9"
                                 : i == (n->info->count - 1) / 2 ? "\u23a8" : "\u23aa";
        if (tr.meta_first && meta) fprintf (tr.out, "%*s", (int) meta + 2, "");
        fputs (tr.before, tr.out);
        if (way) tr_lines (way, 1);
        fprintf (tr.out, "%s %s %s\n", tr.after, brace, n->info->line[i]);
    }
}

static const char *
tr_html_class (const struct tr_node *n)
{
    mode_t mode = S_ISLNK (n->st.st_mode) ? n->there : n->st.st_mode;
    return n->dir ? "DIR" : S_ISFIFO (mode) ? "FIFO" : S_ISCHR (mode) ? "CHAR" : S_ISBLK (mode) ? "BLOCK" : mode & (S_IXUSR | S_IXGRP | S_IXOTH) ? "EXEC" : "NORM";
}

static int tr_roots (const char *const *names, size_t count);

/* -R: a page 00Tree.html of its own for a folder at the last level. */
static void
tr_page (const struct tr_node *n)
{
    char *file = NULL;
    FILE *out;
    if (asprintf (&file, "%s/00Tree.html", n->path) < 0) return;
    if ((out = fopen (file, "we"))) {
        FILE *before = tr.out;
        char *here = tr.here;
        unsigned long dirs = tr.dirs, files = tr.files;
        size_t len = tr.root_len, nseen = tr.nseen;
        void *seen = tr.seen;
        tr.seen = NULL;
        tr.out = out;
        tr.here = NULL;
        tr.dirs = tr.files = 0;
        const char *root = n->path;
        tr_roots (&root, 1);
        fclose (out);
        free (tr.here);
        tr.out = before;
        tr.here = here;
        tr.dirs = dirs;
        tr.files = files;
        tr.root_len = len;
        free (tr.seen);
        tr.seen = seen;
        tr.nseen = nseen;
    } else {
        fprintf (stderr, "tree: invalid filename '%s'\n", file);
        tr.status = 1;
    }
    free (file);
}

static void
tr_html_name (const struct tr_node *n, int depth, int page)
{
    const char *shown = tr.full || !depth ? n->path : n->name;
    fputs ("<a", tr.out);
    if (!n->error || depth || n->crowded) {
        if (tr.coloured) fprintf (tr.out, " class=\"%s\"", tr_html_class (n));
        if (n->info) {
            fputs (" title=\"", tr.out);
            for (size_t i = 0; i < n->info->count; i++) {
                if (i) putc ('\n', tr.out);
                tr_entities (n->info->line[i], strlen (n->info->line[i]));
            }
            putc ('"', tr.out);
        }
        if (!tr.no_links) {
            const char *path = n->path;
            fprintf (tr.out, " href=\"%s", tr.base);
            if (tr.cut_root) path += depth ? tr.root_len - 1 : strlen (n->path);
            tr_address (path);
            if (page) fputs ("/00Tree.html", tr.out);
            else if (n->dir && (!*path || path[strlen (path) - 1] != '/')) putc ('/', tr.out);
            putc ('"', tr.out);
        }
    }
    putc ('>', tr.out);
    tr_entities (shown, strlen (shown));
    fputs ("</a>", tr.out);
    if (n->error) fprintf (tr.out, "  [%s]", n->error);
    fputs ("<br>\n", tr.out);
}

/* What comes between an entry of JSON or XML and what is in it. */
static void
tr_data_open (const struct tr_node *n, int depth)
{
    const char *shown = tr.full || !depth ? n->path : n->name, *type = tr_type (n->missing ? 0 : n->st.st_mode);
    int json = tr.form == TR_JSON;
    tr_indent (depth + 1);
    fprintf (tr.out, json ? "{\"type\":\"%s\",\"name\":\"" : "<%s name=\"", type);
    if (json) tr_json (shown);
    else tr_entities (shown, strlen (shown));
    putc ('"', tr.out);
    if (n->target && depth) {
        fputs (json ? ",\"target\":\"" : " target=\"", tr.out);
        if (json) tr_json (n->target);
        else tr_entities (n->target, strlen (n->target));
        putc ('"', tr.out);
    }
    if (n->info) {
        fputs (json ? ",\"info\":\"" : " info=\"", tr.out);
        for (size_t i = 0; i < n->info->count; i++) {
            if (i) fputs (json ? "\\n" : "\n", tr.out);
            if (json) tr_json (n->info->line[i]);
            else tr_entities (n->info->line[i], strlen (n->info->line[i]));
        }
        putc ('"', tr.out);
    }
    if (!n->missing) tr_meta_fields (n);
    if (!json) putc ('>', tr.out);
}

static void
tr_data_close (const struct tr_node *n, int depth, int more)
{
    const char *end = tr.flat ? "" : "\n";
    if (tr.form == TR_JSON) {
        if (n->error) {
            fprintf (tr.out, ",\"contents\":[{\"error\": \"%s\"}%s", n->error, depth ? "" : end);
            if (n->looped || !depth) tr_indent (depth + 1);
            putc (']', tr.out);
        } else if (n->kids) { tr_indent (depth + 1); putc (']', tr.out); }
        fprintf (tr.out, "}%s%s", more ? "," : "", end);
        return;
    }
    if (n->error) fprintf (tr.out, "<error>%s</error>%s", n->error, depth ? "" : end);
    if (n->looped || n->kids || !depth) tr_indent (depth + 1);
    fprintf (tr.out, "</%s>%s", tr_type (n->missing ? 0 : n->st.st_mode), end);
}

/* Show N and what is below it. MORE: another one follows in the same folder. */
static void
tr_show (struct tr_node *n, struct tr_node *in, int depth, const struct tr_way *way, int more)
{
    char meta[1024];
    int opened = 0, page = 0;

    if (depth) {
        if (n->dir) tr.dirs++;
        else tr.files++;
    }
    if (n->dir && depth && (tr.follow || S_ISDIR (n->st.st_mode)) && !(tr.one_fs && n->there_dev != in->there_dev)) {
        if (!tr.level || depth < tr.level) {
            tr_load (n, 0, depth);
            opened = 1;
            if (n->crowded) tr.status = 2;
        }
        else if (tr.rerun) { page = 1; tr_page (n); }
    } else if (!depth) opened = 1;
    size_t kids = opened ? n->kids : 0;
    /* A readable listing supplies a root even when it has no entries. */
    if (!depth && (kids || n->crowded || ((tr.from_file || tr.from_tabs) && !n->error))) tr.dirs++;
    else if (!depth && n->error && !n->missing) tr.files++;

    if (tr.form == TR_TEXT || tr.form == TR_HTML) {
        int html = tr.form == TR_HTML, bare = html && !depth && n->error && !n->crowded;
        *meta = 0;
        if (!n->missing) tr_meta (meta, sizeof meta, n);
        int tab = html && !tr.flat && !bare && !*tr.before;
        if (tab && !tr.meta_first) putc ('\t', tr.out);
        for (int pass = 0; pass < 2; pass++) {
            if (pass == !tr.meta_first) {
                if (*meta && html) {
                    for (const char *p = meta; *p; p++) if (*p == ' ') fputs ("&nbsp;", tr.out); else putc (*p, tr.out);
                    fputs ("&nbsp;&nbsp;&nbsp;&nbsp;", tr.out);
                } else if (*meta) fprintf (tr.out, "%s  ", meta);
            } else if (depth && !tr.flat) {
                if (tab && tr.meta_first) putc ('\t', tr.out);
                fputs (tr.before, tr.out);
                tr_lines (way, 0);
                fputs (tr.after, tr.out);
            } else if (tab && tr.meta_first) putc ('\t', tr.out);
        }
        if (html) tr_html_name (n, depth, page);
        else {
            tr_text_name (n, depth);
            putc ('\n', tr.out);
            if (n->info) tr_notes (n, way, strlen (meta));
        }
    } else {
        tr_data_open (n, depth);
        if (kids && tr.form == TR_JSON) fputs (",\"contents\":[", tr.out);
        if ((kids && (tr.form == TR_XML || !tr.flat)) || (tr.form == TR_XML && !depth && !n->error)) putc ('\n', tr.out);
    }
    for (size_t i = 0; i < kids && !interrupt_state && !ferror (tr.out); i++) {
        struct tr_way next = { way, i == kids - 1 };
        tr_show (n->kid[i], n, depth + 1, &next, i < kids - 1);
        tr_free (n->kid[i]);
        n->kid[i] = NULL;
    }
    if (tr.form == TR_XML || tr.form == TR_JSON) {
        if (!opened) n->kids = 0;
        tr_data_close (n, depth, more);
    }
}

static void
tr_copy (const char *file)
{
    FILE *f = fopen (file, "re");
    int c;
    if (!f) {
        fprintf (stderr, "tree: could not open %s: %s\n", file, strerror (errno));
        tr.status = 1;
        return;
    }
    while ((c = getc (f)) != EOF) putc (c, tr.out);
    fclose (f);
}

static void
tr_begin (void)
{
    const char *end = tr.flat ? "" : "\n";
    if (tr.form == TR_JSON) fprintf (tr.out, "[%s", end);
    else if (tr.form == TR_XML) {
        fputs ("<?xml version=\"1.0\"", tr.out);
        if (tr.charset) fprintf (tr.out, " encoding=\"%s\"", tr.charset);
        fprintf (tr.out, "?>%s<tree>%s", end, end);
    }
    else if (tr.form == TR_HTML && tr.intro) tr_copy (tr.intro);
    else if (tr.form == TR_HTML) {
        static const char *const rules[][2] = {
            { "BODY", "font-family: monospace, sans-serif; color: black;" },
            { "P", "font-family: monospace, sans-serif; color: black; margin: 0px; padding: 0px;" },
            { "A:link", "text-decoration: none; margin: 0px; padding: 0px;" },
            { "A:visited", "text-decoration: none; margin: 0px; padding: 0px;" },
            { "A:hover", "text-decoration: underline; background-color: yellow; margin: 0px; padding: 0px;" },
            { ".VERSION", "font-size: small; font-family: arial, sans-serif;" },
            { ".NORM", "color: black;" }, { ".FIFO", "color: purple;" }, { ".CHAR", "color: yellow;" },
            { ".DIR", "color: blue;" }, { ".BLOCK", "color: yellow;" }, { ".LINK", "color: aqua;" },
            { ".SOCK", "color: fuchsia;" }, { ".EXEC", "color: green;" } };
        fprintf (tr.out, "<!DOCTYPE html>\n<html>\n<head>\n"
                 " <meta http-equiv=\"Content-Type\" content=\"text/html; charset=%s\">\n"
                 " <meta name=\"GENERATOR\" content=\"tree of bash-os\">\n"
                 " <title>%s</title>\n <style type=\"text/css\">\n", tr.charset ? tr.charset : "iso-8859-1", tr.title);
        for (size_t i = 0; i < sizeof rules / sizeof *rules; i++) fprintf (tr.out, "  %s { %s }\n", rules[i][0], rules[i][1]);
        fprintf (tr.out, " </style>\n</head>\n<body>\n\t<h1>%s</h1><p>\n", tr.title);
    }
}

static void
tr_end (long long size)
{
    const char *end = tr.flat ? "" : "\n";
    if (tr.form == TR_JSON) {
        if (tr.no_report) { fprintf (tr.out, "%s]\n", end); return; }
        putc (',', tr.out);
        fputs (end, tr.out);
        tr_indent (1);
        fputs ("{\"type\":\"report\"", tr.out);
        if (tr.du) fprintf (tr.out, ",\"size\":%lld", size);
        fprintf (tr.out, ",\"directories\":%lu", tr.dirs);
        if (!tr.dirs_only) fprintf (tr.out, ",\"files\":%lu", tr.files);
        fprintf (tr.out, "}%s]\n", end);
        return;
    }
    if (tr.form == TR_XML) {
        if (!tr.no_report) {
            tr_indent (1); fprintf (tr.out, "<report>%s", end);
            if (tr.du) { tr_indent (2); fprintf (tr.out, "<size>%lld</size>%s", size, end); }
            tr_indent (2); fprintf (tr.out, "<directories>%lu</directories>%s", tr.dirs, end);
            if (!tr.dirs_only) { tr_indent (2); fprintf (tr.out, "<files>%lu</files>%s", tr.files, end); }
            tr_indent (1); fprintf (tr.out, "</report>%s", end);
        }
        fputs ("</tree>\n", tr.out);
        return;
    }
    if (tr.form == TR_HTML && !tr.no_report) fputs ("<br><br><p>\n", tr.out);
    if (!tr.no_report) {
        putc ('\n', tr.out);
        if (tr.du) {
            char text[32];
            tr_human (text, sizeof text, size);
            if (tr.human) fprintf (tr.out, " %s used in ", text);
            else fprintf (tr.out, " %11lld bytes used in ", size);
        }
        fprintf (tr.out, tr.dirs == 1 ? "%lu directory" : "%lu directories", tr.dirs);
        if (!tr.dirs_only) fprintf (tr.out, tr.files == 1 ? ", %lu file" : ", %lu files", tr.files);
        putc ('\n', tr.out);
    }
    if (tr.form != TR_HTML) return;
    if (!tr.no_report) fputs ("\n</p>\n", tr.out);
    if (tr.outro) tr_copy (tr.outro);
    else fputs ("\t<hr>\n\t<p class=\"VERSION\">\n\t\t tree of bash-os\n\t</p>\n</body>\n</html>\n", tr.out);
}

/* The rules of the folders above the root HERE, from the top one down. For
   .gitignore no further than the folder that has .git. */
static struct tr_rules *
tr_rules_above (const char *here, size_t skip, int info)
{
    struct tr_rules *all = NULL, *last = NULL;
    size_t len = strlen (here);
    while (len > 1) {
        char *file = xmalloc (len + sizeof "/.gitignore");
        struct stat st;
        sprintf (file, "%.*s/.git", (int) len, here);
        if (!info && lstat (file, &st) == 0) { free (file); break; }
        while (len && here[len - 1] != '/') len--;
        if (len) len--;
        sprintf (file, "%.*s/%s", (int) len, here, info ? ".info" : ".gitignore");
        char *before = xmalloc (strlen (here) - len + 1);
        sprintf (before, "%s/", here + len + 1);
        struct tr_rules *more = tr_rules_read (file, info, NULL, skip, before);
        free (before);
        free (file);
        if (!more) continue;
        if (last) last->up = more;
        else all = more;
        last = more;
    }
    return all;
}

static struct tr_node *
tr_root (const char *name)
{
    struct tr_node *n = tr_new (NULL, name);
    char *real = realpath (name, NULL);
    size_t len = strlen (name);
    if (tr.full && len > 1 && n->path[len - 1] == '/') n->path[--len] = 0;
    tr.root_len = len + !(len && n->path[len - 1] == '/');
    free (tr.here);
    tr.here = real ? real : savestring (name);
    if (!tr_stat (n)) n->missing = 1;
    n->matched = 1;
    if (tr.from_file || tr.from_tabs) {
        FILE *f = !strcmp (name, ".") ? stdin : n->missing ? NULL : fopen (name, "re");
        n->loaded = 1;
        if (!f) { n->error = savestring ("error opening dir"); tr.status = 2; return n; }
        n->size = 0;
        n->dir = 0;
        tr_from_file (n, f);
        if (f != stdin) fclose (f);
        else clearerr (stdin);
        n->dir = 1;
        return n;
    }
    if (n->missing || !n->dir) {
        n->loaded = 1;
        n->error = savestring ("error opening dir");
        if (n->missing) tr.status = 2;
        return n;
    }
    return n;
}

/* A page, or the whole output, with the trees of NAMES. */
static int
tr_roots (const char *const *names, size_t count)
{
    long long size = 0;
    tr_begin ();
    for (size_t i = 0; i < count && !interrupt_state && !ferror (tr.out); i++) {
        struct tr_node *n = tr_root (names[i]);
        struct tr_rules *ignore = NULL, *infos = NULL, *more;
        if (!n->loaded) {
            int before = tr.status;
            if (tr.ignore) {
                char *git = tr_env ("GIT_DIR");
                char *file;
                if (git && asprintf (&file, "%s/info/exclude", git) > 0) {
                    ignore = tr_rules_read (file, 0, NULL, tr.root_len, "");
                    free (file);
                }
                free (git);
                if ((more = tr_rules_above (tr.here, tr.root_len, 0))) {
                    struct tr_rules *top = more;
                    while (top->up) top = top->up;
                    top->up = ignore;
                    ignore = more;
                }
            }
            if (tr.info) infos = tr_rules_above (tr.here, tr.root_len, 1);
            for (size_t k = 0; k < tr.git_files.count; k++)
                if ((more = tr_rules_read (tr.git_files.line[k], 0, ignore, tr.root_len, ""))) ignore = more;
            for (size_t k = 0; k < tr.info_files.count; k++)
                if ((more = tr_rules_read (tr.info_files.line[k], 1, infos, tr.root_len, ""))) infos = more;
            n->ignore = ignore;
            n->infos = infos;
            tr.nseen = 0;
            tr_load (n, tr.du || tr.prune, 0);
            if (n->error && !strcmp (n->error, "error opening dir")) tr.status = before;
        }
        size += n->size;
        tr_show (n, NULL, 0, NULL, i < count - 1);
        tr_free (n);
        for (; ignore; ignore = more) { more = ignore->up; tr_rules_free (ignore); }
        for (; infos; infos = more) { more = infos->up; tr_rules_free (infos); }
    }
    tr_end (size);
    return tr.status;
}

static void
tr_usage (FILE *to, int whole)
{
    fputs ("usage: tree [-acdfghilnpqrstuvxACDFJQNSUX] [-L level [-R]] [-H [-]baseHREF]\n"
           "\t[-T title] [-o filename] [-P pattern] [-I pattern] [--gitignore]\n"
           "\t[--gitfile[=]file] [--matchdirs] [--metafirst] [--ignore-case]\n"
           "\t[--nolinks] [--hintro[=]file] [--houtro[=]file] [--inodes] [--device]\n"
           "\t[--sort[=]name] [--dirsfirst] [--filesfirst] [--filelimit[=]#] [--si]\n"
           "\t[--du] [--prune] [--charset[=]X] [--timefmt[=]format] [--fromfile]\n"
           "\t[--fromtabfile] [--fflinks] [--info] [--infofile[=]file] [--noreport]\n"
           "\t[--hyperlink] [--scheme[=]schema] [--authority[=]host] [--opt-toggle]\n"
           "\t[--version] [--help] [--] [directory ...]\n", to);
    if (!whole) return;
    fputs ("\nWhat is shown:\n"
           "  -a                 hidden files too\n"
           "  -d                 only folders\n"
           "  -l                 what is in folders that links lead to\n"
           "  -x                 nothing of other file systems\n"
           "  -L N               N levels at most\n"
           "  -P PATTERN         only files with such names: * ? [...] ** and | between two\n"
           "  -I PATTERN         no files with such names\n"
           "  --ignore-case      letters are the same in both cases\n"
           "  --matchdirs        -P is also for the names of folders, with --prune\n"
           "  --prune            no empty folders\n"
           "  --filelimit N      do not open folders with more than N entries\n"
           "  --gitignore        nothing that .gitignore files leave out\n"
           "  --gitfile FILE     use FILE as a .gitignore file\n"
           "  --fromfile         read the paths from the files named; . is standard input\n"
           "  --fromtabfile      the same, with a tab for each level before a name\n"
           "  --fflinks          a path there with \" -> \" is a link\n", to);
    fputs ("\nWhat is told of a file:\n"
           "  -f                 the whole path\n"
           "  -p -u -g           mode, owner, group\n"
           "  -s, -h, --si       the size in bytes, in units of 1024, or of 1000\n"
           "  --du               the size of a folder with all in it\n"
           "  -D                 the time of the last change; --timefmt FORMAT: written so\n"
           "  -F                 a sign after the name, as ls -F\n"
           "  --inodes --device  the numbers of the file and its device\n"
           "  --info             the text for it in .info files\n"
           "  --infofile FILE    use FILE as an .info file\n"
           "  -q, -N, -Q         odd characters as ?, as they are, names in quotes\n"
           "\nThe order:\n"
           "  -v -t -c -U        by version, time, time of the last change of state, none\n"
           "  --sort KIND        name, version, size, mtime, ctime or none\n"
           "  -r                 the other way round\n"
           "  --dirsfirst, --filesfirst\n", to);
    fputs ("\nThe form:\n"
           "  -i                 no lines\n"
           "  -A, -S             lines as terminals or PCs draw them\n"
           "  --charset NAME     lines in this character set\n"
           "  -C, -n             colours always, or never\n"
           "  --metafirst        what is told of a file comes before the lines\n"
           "  --noreport         no count at the end\n"
           "  --hyperlink        names are links in the terminal\n"
           "  --scheme NAME      begin these with NAME and not file://\n"
           "  --authority HOST   the name of this computer in them; . for none\n"
           "  -X, -J             XML, JSON\n"
           "  -H ADDRESS         HTML with links below ADDRESS; -ADDRESS: without the root\n"
           "  -T TITLE           the title of the page\n"
           "  -R                 with -H and -L, a page 00Tree.html in each last folder\n"
           "  --nolinks          HTML without links\n"
           "  --hintro FILE, --houtro FILE    the start and the end of the page\n"
           "  -o FILE            write to FILE\n"
           "\n  --opt-toggle       an option given twice is off again\n"
           "  --help, --version\n", to);
}

static int
tr_charset (const char *name)
{
    static const char *const pc[] = { "IBM437", "cp437", "437", "csPC8CodePage437", "IBM850", "cp850", "850", "IBM852", "cp852", "852",
        "IBM855", "cp855", "855", "IBM858", "IBM00858", "CP00858", "IBM863", "cp863", "863", "IBM865", "cp865", "865",
        "IBM866", "cp866", "866", "IBM869", "cp869", "869" };
    static const char *const latin[] = { "ISO-8859-1", "ISO_8859-1", "latin1", "l1", "IBM819", "CP819", "csISOLatin1" };
    tr.bar = "|   ", tr.tee = "|-- ", tr.corner = "`-- ";
    tr.braces = 0;
    if (!strcasecmp (name, "UTF-8") || !strcasecmp (name, "utf8")) {
        tr.bar = "\u2502\u00a0\u00a0 ", tr.tee = "\u251c\u2500\u2500 ", tr.corner = "\u2514\u2500\u2500 ";
        tr.braces = 1;
    } else if (!strcasecmp (name, "KOI8-R") || !strcasecmp (name, "KOI8-U"))
        tr.bar = "\201   ", tr.tee = "\206\200\200 ", tr.corner = "\204\200\200 ";
    for (size_t i = 0; i < sizeof pc / sizeof *pc; i++)
        if (!strcasecmp (name, pc[i])) tr.bar = "\263   ", tr.tee = "\303\304\304 ", tr.corner = "\300\304\304 ";
    for (size_t i = 0; i < sizeof latin / sizeof *latin; i++)
        if (!strcasecmp (name, latin[i])) tr.corner = "&middot;-- ";
    return tr.braces;
}

static int
tr_sort_kind (const char *name)
{
    static const char *const kinds[] = { "name", "version", "size", "mtime", "ctime", "none" };
    for (int i = 0; i < 6; i++)
        if (!strcasecmp (name, kinds[i])) { tr.sort = (enum tr_sort) i; if (i == TR_CTIME) tr.ctime = 1; return 1; }
    fprintf (stderr, "tree: Sort type '%s' not valid, should be one of: name,version,size,mtime,ctime,none\n", name);
    return 0;
}

int
tree_builtin (WORD_LIST *list)
{
    enum { WITH = 1, LIMIT, SORT, CHARSET, TIMEFMT, GITFILE, INFOFILE, HINTRO, HOUTRO, SCHEME, AUTHORITY, DIRS, FILES, DU, SI, GIT,
           INFO, TOGGLE, HELP, VERSION };
    const struct { const char *name; int *flag, kind; } longs[] = {
        { "ignore-case", &tr.fold, 0 }, { "matchdirs", &tr.match_dirs, 0 }, { "metafirst", &tr.meta_first, 0 },
        { "prune", &tr.prune, 0 }, { "noreport", &tr.no_report, 0 }, { "inodes", &tr.inode, 0 }, { "device", &tr.device, 0 },
        { "nolinks", &tr.no_links, 0 }, { "hyperlink", &tr.link, 0 }, { "fromfile", &tr.from_file, 0 },
        { "fromtabfile", &tr.from_tabs, 0 }, { "fflinks", &tr.file_links, 0 }, { "gitignore", &tr.ignore, 0 },
        { "info", &tr.info, 0 }, { "du", &tr.du, 0 }, { "si", &tr.si, SI }, { "dirsfirst", NULL, DIRS }, { "filesfirst", NULL, FILES },
        { "opt-toggle", NULL, TOGGLE }, { "help", NULL, HELP }, { "version", NULL, VERSION },
        { "filelimit", NULL, LIMIT }, { "sort", NULL, SORT }, { "charset", NULL, CHARSET }, { "timefmt", NULL, TIMEFMT },
        { "gitfile", NULL, GITFILE }, { "infofile", NULL, INFOFILE }, { "hintro", NULL, HINTRO }, { "houtro", NULL, HOUTRO },
        { "scheme", NULL, SCHEME }, { "authority", NULL, AUTHORITY } };
    const char **names = NULL, *arg;
    size_t count = 0;
    int plain = 0, toggle = 0, never = 0, always = 0, ansi = 0, forms[4] = { 0 }, form = TR_TEXT, status = EXECUTION_FAILURE;
    char host[256], *scheme = NULL, *charset = tr_env ("TREE_CHARSET");

    memset (&tr, 0, sizeof tr);
    tr.out = stdout;
    tr.title = "Directory Tree";
    tr.before = tr.after = "";
    tr.now = time (NULL);
    tr.utf8 = MB_CUR_MAX > 1;
    tr.charset = charset;
    tr.scheme = "file://";
    host[0] = 0;
    if (gethostname (host, sizeof host - 1) == 0) host[sizeof host - 1] = 0;
    tr.authority = host;
    if (!tr.charset || !*tr.charset) tr.charset = tr.utf8 ? "UTF-8" : NULL;
    tc_init ();

#define TR_SET(flag) ((flag) = toggle ? !(flag) : 1)
    for (; list; list = list->next) {
        const char *word = list->word->word;
        if (plain || *word != '-' || !word[1]) {
            names = xrealloc (names, (count + 1) * sizeof *names);
            names[count++] = word;
            continue;
        }
        if (!strcmp (word, "--")) { plain = 1; continue; }
        if (word[1] == '-') {
            size_t i = 0, len = strcspn (word + 2, "="), many = sizeof longs / sizeof *longs;
            while (i < many && (strncmp (longs[i].name, word + 2, len) || longs[i].name[len])) i++;
            int with = i < many && longs[i].kind >= LIMIT && longs[i].kind <= AUTHORITY;
            if (i == many || (word[2 + len] && !with)) {
                fprintf (stderr, "tree: Invalid argument `%s'.\n", word);
                tr_usage (stderr, 0);
                goto done;
            }
            arg = NULL;
            if (with) {
                if (word[2 + len]) arg = word + 3 + len;
                else if (list->next) { list = list->next; arg = list->word->word; }
                if (!arg || (word[2 + len] && !*arg)) {
                    fprintf (stderr, "tree: Missing argument to --%s%s\n", longs[i].name, word[2 + len] ? "=" : "");
                    if (longs[i].kind == CHARSET)
                        fputs ("Character sets with lines of their own: UTF-8, KOI8-R, and those of PCs as IBM437.\n", stderr);
                    goto done;
                }
            }
            if (longs[i].flag) TR_SET (*longs[i].flag);
            switch (longs[i].kind) {
                case SI: tr.human = tr.si; break;
                case DIRS: TR_SET (tr.dirs_first); tr.files_first = 0; break;
                case FILES: TR_SET (tr.files_first); tr.dirs_first = 0; break;
                case TOGGLE: toggle = 1; break;
                case HELP: tr_usage (stdout, 1); status = EXECUTION_SUCCESS; goto done;
                case VERSION: puts ("tree v2.2.1 (bash-os)"); status = EXECUTION_SUCCESS; goto done;
                case LIMIT: tr.limit = atol (arg); break;
                case SORT: if (!tr_sort_kind (arg)) goto done; break;
                case CHARSET: tr.charset = arg; break;
                case TIMEFMT: tr.time_form = arg; tr.date = 1; break;
                case GITFILE:
                case INFOFILE: {
                    int info = longs[i].kind == INFOFILE;
                    struct tr_rules *rules = tr_rules_read (arg, info, NULL, 0, "");
                    if (!rules) {
                        fputs (info ? "tree: Could not load infofile\n" : "tree: Could not load gitignore file\n", stderr);
                        goto done;
                    }
                    tr_rules_free (rules);
                    tr_text_add (info ? &tr.info_files : &tr.git_files, arg, strlen (arg));
                    if (info) tr.info = 1;
                    else tr.ignore = 1;
                    break;
                }
                case HINTRO: tr.intro = arg; break;
                case HOUTRO: tr.outro = arg; break;
                case SCHEME:
                    free (scheme);
                    if (asprintf (&scheme, "%s%s", arg, strchr (arg, ':') ? "" : "://") < 0) scheme = NULL;
                    if (scheme) tr.scheme = scheme;
                    break;
                case AUTHORITY: tr.authority = strcmp (arg, ".") ? arg : NULL; break;
            }
            continue;
        }
        for (const char *c = word + 1; *c; c++) {
            arg = NULL;
            if (strchr ("LPIHTo", *c)) {
                if (*c == 'L' && isdigit ((unsigned char) c[1])) {
                    char *end;
                    tr.level = strtol (c + 1, &end, 10);
                    c = end - 1;
                    if (tr.level < 1) goto level;
                    continue;
                }
                if (!list->next) {
                    fprintf (stderr, "tree: Missing argument to -%c option.\n", *c);
                    goto done;
                }
                list = list->next;
                arg = list->word->word;
            }
            switch (*c) {
                case 'L':
                    tr.level = strtol (arg, NULL, 10);
                    if (tr.level > 0) break;
                level:
                    fputs ("tree: Invalid level, must be greater than 0.\n", stderr);
                    goto done;
                case 'P': tr_text_add (&tr.only, arg, strlen (arg)); break;
                case 'I': tr_text_add (&tr.except, arg, strlen (arg)); break;
                case 'H':
                    form = TR_SET (forms[TR_HTML]) ? TR_HTML : TR_TEXT;
                    tr.cut_root = *arg == '-';
                    tr.base = arg + tr.cut_root;
                    break;
                case 'T': tr.title = arg; break;
                case 'o': tr.output = arg; break;
                case 'a': TR_SET (tr.all); break;
                case 'd': TR_SET (tr.dirs_only); break;
                case 'l': TR_SET (tr.follow); break;
                case 'f': TR_SET (tr.full); break;
                case 'x': TR_SET (tr.one_fs); break;
                case 'R': TR_SET (tr.rerun); break;
                case 'q': TR_SET (tr.question); break;
                case 'N': TR_SET (tr.raw); break;
                case 'Q': TR_SET (tr.quote); break;
                case 'p': TR_SET (tr.mode); break;
                case 'u': TR_SET (tr.user); break;
                case 'g': TR_SET (tr.group); break;
                case 's': TR_SET (tr.size); break;
                case 'h': TR_SET (tr.human); break;
                case 'D': TR_SET (tr.date); break;
                case 'F': TR_SET (tr.classify); break;
                case 'v': tr.sort = TR_VERSION; break;
                case 't': tr.sort = TR_MTIME; break;
                case 'c': tr.sort = TR_CTIME; tr.ctime = 1; break;
                case 'U': tr.sort = TR_NONE; break;
                case 'r': TR_SET (tr.reverse); break;
                case 'i': TR_SET (tr.flat); break;
                case 'A': TR_SET (ansi); break;
                case 'S': tr.charset = "IBM437"; break;
                case 'n': TR_SET (never); break;
                case 'C': TR_SET (always); break;
                case 'X': form = TR_SET (forms[TR_XML]) ? TR_XML : TR_TEXT; break;
                case 'J': form = TR_SET (forms[TR_JSON]) ? TR_JSON : TR_TEXT; break;
                default:
                    fprintf (stderr, "tree: Invalid argument -`%c'.\n", *c);
                    tr_usage (stderr, 0);
                    goto done;
            }
        }
    }
#undef TR_SET
    tr.form = (enum tr_form) form;
    if (tr.du) tr.size = 1;
    tr_charset (tr.charset ? tr.charset : "");
    if (ansi) {
        tr.before = "\033(0", tr.after = "\033(B";
        tr.bar = "x   ", tr.tee = "tqq ", tr.corner = "mqq ";
    }
    if (tr.output && !(tr.out = fopen (tr.output, "we"))) {
        fprintf (stderr, "tree: invalid filename '%s'\n", tr.output);
        goto done;
    }
    tr_colour_begin (never, always);
    static const char *const here = ".";
    tr_roots (count ? names : &here, count ? count : 1);
    status = tr.status;
    if (tr.out != stdout && (ferror (tr.out) | fclose (tr.out))) {
        fprintf (stderr, "tree: %s: %s\n", tr.output, strerror (errno));
        status = EXECUTION_FAILURE;
    }
done:
    for (size_t i = 0; i < tr.ncolours; i++) { free (tr.colours[i].key); free (tr.colours[i].value); }
    free (tr.colours);
    free (tr.seen);
    free (tr.here);
    free (charset);
    free (scheme);
    free (names);
    tr_text_free (&tr.only);
    tr_text_free (&tr.except);
    tr_text_free (&tr.git_files);
    tr_text_free (&tr.info_files);
    QUIT;
    return sh_chkwrite (status);
}

char *tree_doc[] = {
    "Show folders and what is in them as a tree.",
    "",
    "Without a FOLDER, the current one is shown. At the end the folders and files",
    "are counted.",
    "",
    "  -a, -d          hidden files too; only folders",
    "  -L N            N levels at most",
    "  -P, -I PATTERN  only files with such names, or none of them",
    "  -f, -F          whole paths; a sign after the name as ls -F",
    "  -p -u -g -s -h -D  mode, owner, group, size, time",
    "  --du            the size of a folder with all in it",
    "  -t, -v, -U, -r  sort by time, by version, not at all, or the other way",
    "  --dirsfirst     folders before files",
    "  --gitignore     leave out what .gitignore files name",
    "  --prune         leave out empty folders",
    "  -i, -C, -n      no lines, colours, no colours",
    "  -J, -X, -H ADDRESS  JSON, XML or HTML",
    "  -o FILE         write to FILE",
    "",
    "All options are in the output of `tree --help'.",
    "",
    "Exit status: 0, 1 for a wrong option, or 2 when a folder could not be read.",
    (char *) NULL
};

struct builtin tree_struct = {
    "tree", tree_builtin, BUILTIN_ENABLED, tree_doc,
    "tree [-acdfghilnpqrstuvxACDFJNQRSUX] [-L N] [-P PATTERN] [-I PATTERN] [-o FILE] [--OPTION]... [FOLDER]...", 0
};
