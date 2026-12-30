/* SPDX-License-Identifier: MIT */
/* man.c — man(1) as a bash builtin.
 *
 * Finds a page below $MANPATH, or takes a file, and sets it as text: the
 * macros of man(7) and mdoc(7), tables, and the roff requests below them,
 * in the lines and columns that man of Debian gives. The formatter is in
 * common/man/roff*.h; it was written from the manuals of roff, man, mdoc and tbl.
 *
 * The page is made in a process of its own, so that an interrupt in the
 * middle of it leaves nothing behind in the shell. On a terminal it goes
 * through $MANPAGER, $PAGER or less.
 *
 * The search of apropos.c and whatis.c is here, too (common/man/man-index.h).
 *
 * --- LICENSE --- MIT, same boilerplate as less.c.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <langinfo.h>
#include <locale.h>
#include <regex.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <termios.h>
#include <zlib.h>

#include "loadables.h"
#include "free-list.h"
#include "exported-env.h"
#include "gnu-longopt.h"
#include "run-apart.h"
#include "man/roff-page.h"
#include "man/man-index.h"

#define BM_SECTIONS "1:n:l:8:3:0:2:3type:3posix:3pm:3perl:3am:5:4:9:6:7"
#define BM_NOT_FOUND 16

/* ---- man builtin -------------------------------------------------- */

static struct {
    const char *pager, *prompt, *sections, *extension, *language, *systems, *manpath, *config;
    int global, all, where, local, ascii, exact_case, regex, wildcard, no_subpages, names_only, source;
    int with_section;           /* the name was given as NAME.SECTION */
    char *roots[256];           /* of the manual, in order */
    int n_roots;
    const char *root, *page;    /* of the page that is read now */
    int wrong_include, damaged;
    int shown;                  /* pages so far */
} bm;

enum { BM_MOST = 64 << 20 };    /* bytes of one page */

/* Take TEXT, a gzip file, out into OUT. Returns 0 when it is whole. */
static int
bm_unpack (const struct rf_text *text, struct rf_text *out)
{
    z_stream z;
    char part[16384];
    int rc = Z_STREAM_END;
    memset (&z, 0, sizeof z);
    if (inflateInit2 (&z, 15 + 16) != Z_OK) return -1;
    z.next_in = (Bytef *) text->s;
    z.avail_in = (uInt) text->n;
    while (rc == Z_STREAM_END && z.avail_in > 1 && z.next_in[0] == 0x1f && z.next_in[1] == 0x8b) {
        inflateReset (&z);
        do {
            z.next_out = (Bytef *) part;
            z.avail_out = sizeof part;
            rc = inflate (&z, Z_NO_FLUSH);
            rf_put (out, part, sizeof part - z.avail_out);
        } while (rc == Z_OK && out->n < BM_MOST);
    }
    inflateEnd (&z);
    return rc == Z_STREAM_END ? 0 : -1;
}

/* A page as it is in the file, or taken out of gzip. */
static struct rf_text
bm_read (const char *path, int quiet)
{
    int fd = !strcmp (path, "-") ? dup (0) : open (path, O_RDONLY | O_CLOEXEC | (quiet ? O_NONBLOCK : 0));
    struct stat st;
    if (fd < 0) return (struct rf_text) { 0 };
    if (fstat (fd, &st) || S_ISDIR (st.st_mode) || (quiet && !S_ISREG (st.st_mode))) {
        close (fd);
        errno = EISDIR;
        return (struct rf_text) { 0 };
    }
    struct rf_text t = { NULL, 0, 0 };
    char part[16384];
    ssize_t n = 0;
    rf_put (&t, "", 0);
    while (t.n < BM_MOST && ((n = read (fd, part, sizeof part)) > 0 || (n < 0 && errno == EINTR))) if (n > 0) rf_put (&t, part, (size_t) n);
    int failed = n < 0 ? errno : 0;
    /* Maintenance commands must never replace a file with a partial page. */
    if (quiet == 2 && st.st_size > (off_t) t.n) failed = EFBIG;
    close (fd);
    if (failed) { free (t.s); errno = failed; return (struct rf_text) { 0 }; }
    if (t.n > 1 && (unsigned char) t.s[0] == 0x1f && (unsigned char) t.s[1] == 0x8b) {
        struct rf_text whole = { NULL, 0, 0 };
        rf_put (&whole, "", 0);
        int damaged = bm_unpack (&t, &whole) < 0;
        if (damaged && quiet == 2) {
            free (t.s); free (whole.s);
            errno = EINVAL;
            return (struct rf_text) { 0 };
        }
        if (damaged && !quiet) {
            fflush (stdout);
            fprintf (stderr, "man: %s: the file is damaged or cut off\n", path);
            bm.damaged = 1;
        }
        free (t.s);
        t = whole;
    }
    return t;
}

static FILE *
bm_stream (const char *path, char **buffer)
{
    struct rf_text t = bm_read (path, 0);
    *buffer = t.s;
    if (!t.s) return NULL;
    return t.n ? fmemopen (t.s, t.n, "r") : fopen ("/dev/null", "r");
}

static FILE *
bm_open (const char *path)
{
    /* Included files are closed by the formatter. */
    char *buffer;
    return bm_stream (path, &buffer);
}

static int
bm_there (char *out, size_t size, const char *folder, const char *name)
{
    static const char *const ends[] = { "", ".gz" };
    for (int i = 0; i < 2; i++) {
        struct stat st;
        if (snprintf (out, size, "%s%s%s%s", folder, *folder ? "/" : "", name, ends[i]) >= (int) size) continue;
        if (!stat (out, &st) && !S_ISDIR (st.st_mode)) return 1;
    }
    return 0;
}

/* What .so names is below the root of the manual, or beside the page. */
static int
bm_include_path (const char *name, char *out, size_t size)
{
    char folder[4200];
    if (*name == '/') return bm_there (out, size, "", name);
    if (bm.root) { if (bm_there (out, size, bm.root, name)) return 1; }
    else if (bm.page && strchr (bm.page, '/')) {
        /* man1/x.1 is seen from the folder above that of the page. */
        int n = (int) (strrchr (bm.page, '/') - bm.page);
        snprintf (folder, sizeof folder, "%.*s/..", n, bm.page);
        if (strchr (name, '/') && bm_there (out, size, folder, name)) return 1;
        snprintf (folder, sizeof folder, "%.*s", n, bm.page);
        if (bm_there (out, size, n ? folder : "/", name)) return 1;
    }
    if (bm_there (out, size, "", name)) return 1;
    for (int i = 0; i < bm.n_roots; i++) if (bm_there (out, size, bm.roots[i], name)) return 1;
    return 0;
}

/* Called with a depth when there are too many of them inside of each other. */
static FILE *
bm_include (const char *name, int too_deep)
{
    char path[4400];
    if (too_deep) {
        if (!bm.wrong_include++) fprintf (stderr, "man: %s: .so requests nested too deeply or are recursive\n", bm.page);
        return NULL;
    }
    if (bm_include_path (name, path, sizeof path)) return bm_open (path);
    fprintf (stderr, "man: can't open %s: %s\n", name, strerror (ENOENT));
    return NULL;
}

/* Find where the page at PATH really is: links are followed, and pages that
   only name another one. Returns 0 with a message when there is no end. */
static int
bm_resolve (const char *path, const char *root, char *at, size_t size)
{
    char next[4400], line[4300];
    struct stat st;
    snprintf (at, size, "%s", path);
    for (int i = 0; ; i++) {
        if (i == 10) { fprintf (stderr, "man: %s is self referencing\n", path); return 0; }
        char real[PATH_MAX];
        if (!lstat (at, &st) && S_ISLNK (st.st_mode) && realpath (at, real)) snprintf (at, size, "%s", real);
        bm.root = root;
        bm.page = at;
        char *buffer;
        FILE *in = bm_stream (at, &buffer);
        int more = in && fgets (line, sizeof line, in) && !strncmp (line, ".so ", 4);
        if (in) fclose (in);
        free (buffer);
        if (!more) return 1;
        char *name = line + 4 + strspn (line + 4, " \t");
        name[strcspn (name, " \t\r\n")] = '\0';
        if (!*name || !bm_include_path (name, next, sizeof next)) {
            fprintf (stderr, "man: can't resolve %s\n", name);
            return 0;
        }
        snprintf (at, size, "%s", next);
    }
}

/* ---- where the pages are ---- */

static void
bm_root_add (const char *path, size_t n)
{
    char root[4096];
    struct stat st;
    while (n > 1 && path[n - 1] == '/') n--;
    if (!n || n >= sizeof root || bm.n_roots == 256) return;
    if (*path == '/' || !getcwd (root, sizeof root)) *root = '\0';
    size_t had = strlen (root);
    if (had + n + 2 > sizeof root) return;
    if (had) root[had++] = '/';
    memcpy (root + had, path, n);
    root[had + n] = '\0';
    if (stat (root, &st) || !S_ISDIR (st.st_mode)) return;
    for (int i = 0; i < bm.n_roots; i++) if (!strcmp (bm.roots[i], root)) return;
    bm.roots[bm.n_roots++] = savestring (root);
}

/* Where the pages are: a list with ':' between the trees. */
static const char *
bm_find_roots (void)
{
    memset (&mi, 0, sizeof mi);
    mi.me = "man";
    mi.config = (char *) bm.config;
    const char *system = bm.systems ? bm.systems : bos_exported ("SYSTEM");
    mi_read_config ();
    /* -w without a page shows neither those of -M nor those of -m. */
    const char *plain = mi_path ();
    if (!system && !bm.manpath) system = "";
    mi.systems = system ? savestring (system) : NULL;
    const char *path = bm.manpath ? mi_for_systems (savestring (bm.manpath)) : *system ? mi_path () : plain;
    for (const char *p = path; *p; ) {
        size_t n = strcspn (p, ":");
        if (n) bm_root_add (p, n);
        p += n + (p[n] == ':');
    }
    return plain;
}

static int
bm_same (const char *a, const char *b, size_t n, int any_case)
{
    return any_case ? !strncasecmp (a, b, n) : !strncmp (a, b, n);
}

/* What a folder's FILE is a page of: how long its name is, where its section
   begins and ends. */
static int
bm_page_parts (const char *file, size_t *name, size_t *from, size_t *to)
{
    size_t n = strlen (file);
    static const char *const packed[] = { ".gz", ".z", ".Z" };
    for (size_t i = 0; i < 3; i++) {
        size_t k = strlen (packed[i]);
        if (n > k && !strcmp (file + n - k, packed[i])) { n -= k; break; }
    }
    *to = n;
    while (n && file[n - 1] != '.') n--;
    if (n < 2 || n == *to) return 0;
    *from = n;
    *name = n - 1;
    return 1;
}

/* A page that fits, and how well. */
struct bm_page { char *path; int root, other_name, section, other_section, language, indexed; char *folder, *name; };
static struct { struct bm_page *page; int n, room; } bm_hits;

/* Which page is the better one: with just this name, of a section that comes
   earlier in the list, of that section and not of one that begins like it, in
   the language of the user. Other languages follow by name and those without
   one at last. Of one language the first tree wins, without one the path. */
static int
bm_order (const void *a, const void *b)
{
    const struct bm_page *x = a, *y = b;
    int d = x->other_name - y->other_name;
    if (!d) d = x->section - y->section;
    if (!d && bm.global) d = x->root - y->root;
    if (!d) d = x->other_section - y->other_section;
    if (!d) d = x->language - y->language;
    if (!d) d = strcmp (x->folder, y->folder);
    if (!d && *x->folder) d = x->root - y->root;
    /* For a pattern: the files whose name fits, from behind, and then what only
       the database knows. */
    if (!d) d = x->indexed - y->indexed;
    if (!d && !x->indexed) d = strcasecmp (y->name, x->name);
    if (!d) d = strcmp (x->name, y->name);
    return d ? d : strcmp (x->path, y->path);
}

static int
bm_by_path (const void *a, const void *b)
{
    int d = strcmp (((const struct bm_page *) a)->path, ((const struct bm_page *) b)->path);
    return d ? d : bm_order (a, b);
}

/* Take the page NAME at PATH below the root ROOT. */
static void
bm_hit (int root, const char *folder, int language, const char *path, const char *wanted, const char *name,
        int section, int other_section, int indexed)
{
    if (bm_hits.n == bm_hits.room) {
        bm_hits.room = bm_hits.room ? 2 * bm_hits.room : 64;
        bm_hits.page = xrealloc (bm_hits.page, (size_t) bm_hits.room * sizeof *bm_hits.page);
    }
    bm_hits.page[bm_hits.n++] = (struct bm_page) { savestring (path), root, strcmp (name, wanted) != 0, section,
                                                   other_section, language, indexed, savestring (folder), savestring (name) };
}

static void
bm_free_hit (struct bm_page *page)
{
    free (page->path);
    free (page->folder);
    free (page->name);
}

/* The pages of NAME in SECTION, which is number AT of the list, below ROOT in
   the folder LANG, which is number LANGUAGE. IN_FILE is for the names of files
   when there is a regular expression; what it says of the section goes. */
static void
bm_look (int root, const char *lang, int language, const char *name, const char *section, int at, const regex_t *in_file)
{
    char folder[4096], digit[2] = { *section, 0 };
    size_t want = strlen (name), sect = strlen (section);
    for (int own = 0; own < 2; own++) {
        /* 3pm is in man3 or in man3pm. */
        if (own && !section[1]) break;
        snprintf (folder, sizeof folder, "%s%s%s/man%s", bm.roots[root], *lang ? "/" : "", lang, own ? section : digit);
        DIR *dir = opendir (folder);
        struct dirent *entry;
        if (!dir) continue;
        while ((entry = readdir (dir))) {
            size_t len, from, to;
            const char *f = entry->d_name;
            if (!bm_page_parts (f, &len, &from, &to)) continue;
            char path[4096 + NAME_MAX + 2], only[NAME_MAX + 1];
            memcpy (only, f, len);
            only[len] = '\0';
            if (in_file) {
                if (regexec (in_file, f, 0, NULL, 0)) continue;
            } else {
                size_t k = bm.extension ? strlen (bm.extension) : 0;
                if (to - from < sect || strncmp (f + from, section, sect)) continue;
                if (k && (to - from < k || strncasecmp (f + to - k, bm.extension, k))) continue;
                if (bm.wildcard ? fnmatch (name, only, bm.exact_case ? 0 : FNM_CASEFOLD)
                                : len != want || !bm_same (f, name, len, !bm.exact_case)) continue;
            }
            snprintf (path, sizeof path, "%s/%s", folder, f);
            bm_hit (root, lang, language, path, name, only, at, to - from != sect || strncmp (f + from, section, sect), 0);
        }
        closedir (dir);
    }
}

/* The pages below ROOT whose name or description in the database of mandb fits
   the pattern NAME; RE is that pattern when it is a regular expression. */
static void
bm_look_in_index (int root, char langs[][64], int n_langs, int first, const char *name, const char *sections, const regex_t *re)
{
    static const char *const packed[] = { "", ".gz", ".z", ".Z" };
    for (int l = 0; l <= n_langs; l++) {
        struct mi_index x;
        char at[4300];
        snprintf (at, sizeof at, "%s%s%s", bm.roots[root], *langs[l] ? "/" : "", langs[l]);
        mi.dirs = 0;
        if (mi_tree (at, "") || !mi.dirs) continue;
        mi_load (&x, 0);
        for (size_t i = 0; i < x.n; i++) {
            const struct mi_record *r = &x.r[i], *page = r;
            if (!r->key || r->list) continue;
            if (re ? regexec (re, r->name, 0, NULL, 0) && (bm.names_only || regexec (re, r->text, 0, NULL, 0))
                   : fnmatch (name, r->name, bm.exact_case ? 0 : FNM_CASEFOLD) && (bm.names_only || !mi_wild_in_text (r->text, name)))
                continue;
            for (int steps = 0; page && page->target && steps < 10; steps++) page = mi_page (&x, page->target, page->section);
            if (!page) continue;
            size_t k = bm.extension ? strlen (bm.extension) : 0, e = strlen (page->section);
            if (k && (e < k || strcasecmp (page->section + e - k, bm.extension))) continue;
            int number = 0;
            for (const char *s = sections; *s; number++) {
                size_t n = strcspn (s, ":,");
                if (n == strlen (page->chapter) && !memcmp (s, page->chapter, n)) {
                    for (int p = 0; p < 4; p++) {
                        char path[8600];
                        snprintf (path, sizeof path, "%s/man%s/%s.%s%s", at, page->chapter, page->name, page->section, packed[p]);
                        if (access (path, F_OK)) continue;
                        bm_hit (root, langs[l], l < first ? l : l < n_langs ? first : n_langs + 1, path, name, page->name,
                                number, strcmp (page->section, page->chapter) != 0, 1);
                        break;
                    }
                    break;
                }
                s += n + (s[n] != 0);
            }
        }
    }
}

static int
bm_wrong_regex (const char *text, int code)
{
    fflush (stdout);
    fprintf (stderr, "man: fatal: regex `%s': %s\n", text, bos_regex_text (code, text));
    _exit (2);
}

/* -K tests source lines, including the newline, before resolving .so.
   Release the decompressed text even when thousands of pages are scanned. */
static int
bm_contains (const char *path, const char *term, const regex_t *re)
{
    struct rf_text t = bm_read (path, 1);
    int match = 0;
    for (size_t i = 0; !match && i < t.n; ) {
        char *line = t.s + i, *nl = memchr (line, '\n', t.n - i);
        i = nl ? (size_t) (nl + 1 - t.s) : t.n;
        char saved = t.s[i];
        t.s[i] = '\0';
        match = re ? !regexec (re, line, 0, NULL, 0)
                   : (bm.exact_case ? strstr (line, term) : strcasestr (line, term)) != NULL;
        t.s[i] = saved;
    }
    free (t.s);
    return match;
}

/* Section 3pm can live under any man3* directory. The suffix on
   the file itself determines whether the section matches. */
static void
bm_scan (int root, const char *lang, int language, const char *term,
         const char *section, int at, const regex_t *re)
{
    char base[PATH_MAX], folder[PATH_MAX], path[PATH_MAX];
    size_t n = strlen (section);
    if (snprintf (base, sizeof base, "%s%s%s", bm.roots[root], *lang ? "/" : "", lang) >= (int) sizeof base) return;
    DIR *tree = opendir (base);
    if (!tree) return;
    struct dirent *sub, *entry;
    while ((sub = readdir (tree))) {
        if (strncmp (sub->d_name, "man", 3) || sub->d_name[3] != *section) continue;
        if (snprintf (folder, sizeof folder, "%s/%s", base, sub->d_name) >= (int) sizeof folder) continue;
        DIR *dir = opendir (folder);
        if (!dir) continue;
        while ((entry = readdir (dir))) {
            const char *f = entry->d_name;
            size_t len, from, to;
            if (!bm_page_parts (f, &len, &from, &to) || to - from < n || strncmp (f + from, section, n)) continue;
            if (bm.extension && !strcasestr (f + from, bm.extension)) continue;
            if (snprintf (path, sizeof path, "%s/%s", folder, f) >= (int) sizeof path) continue;
            if (bm_contains (path, term, re))
                bm_hit (root, lang, language, path, f, f, at, 0, 0);
        }
        closedir (dir);
    }
    closedir (tree);
}

/* All pages of NAME, the best first. Returns how many. */
static int
bm_search (const char *name, const char *sections)
{
    static char *languages;
    static int own;             /* so many of its parts are the locale */
    regex_t in_file, in_name;
    char list[4096], *save = NULL, langs[64][64];
    int n_langs = 0, first = 0, at = 0, code;
    if (!languages) {
        const char *locale;
        mi.language = (char *) bm.language;
        char *more = mi_languages (&locale);
        languages = xmalloc (strlen (locale) + strlen (more) + 2);
        sprintf (languages, "%s%s%s", locale, *locale && *more ? ":" : "", more);
        own = !!*locale;
    }
    for (const char *l = languages; *l && n_langs < 60;) {
        size_t all = strcspn (l, ":"), part[3] = { strcspn (l, ":@"), strcspn (l, ":@."), strcspn (l, ":@._") };
        for (int i = 0; i < 3; i++)
            if (part[i] && part[i] < sizeof langs[0] && (!i || part[i] != part[i - 1]) && !memchr (l, '/', part[i]))
                snprintf (langs[n_langs++], sizeof langs[0], "%.*s", (int) part[i], l);
        l += all + (l[all] == ':');
        if (own && !first) first = n_langs;
    }
    *langs[n_langs] = '\0';
    for (int j = 0; j < bm_hits.n; j++) bm_free_hit (&bm_hits.page[j]);
    bm_hits.n = 0;
    if (bm.global && bm.regex && bm.n_roots &&
        (code = regcomp (&in_file, name, REG_EXTENDED | REG_NOSUB | (bm.exact_case ? 0 : REG_ICASE))))
        bm_wrong_regex (name, code);
    int names = !bm.global && bm.regex && !bm.with_section &&     /* PAGE.SECTION is not looked for in the databases */
                !regcomp (&in_name, name, REG_EXTENDED | REG_NOSUB | (bm.exact_case ? 0 : REG_ICASE));
    snprintf (list, sizeof list, "%s", sections);
    for (char *s = strtok_r (list, ":,", &save); s; s = strtok_r (NULL, ":,", &save), at++) {
        if (bm.global) {
            for (int root = 0; root < bm.n_roots; root++)
                for (int l = 0; l <= n_langs; l++) {
                    int seen = 0;
                    for (int j = 0; j < l; j++) if (!strcmp (langs[j], langs[l])) seen = 1;
                    if (!seen) bm_scan (root, langs[l], l, name, s, at, bm.regex ? &in_file : NULL);
                }
            continue;
        }
        if (bm.regex) {
            char whole[4400];
            snprintf (whole, sizeof whole, "%.4000s\\.%.200s.*%.90s%s", name, s, bm.extension ? bm.extension : "",
                      bm.extension ? ".*" : "");
            if ((code = regcomp (&in_file, whole, REG_EXTENDED | REG_NOSUB | (bm.exact_case ? 0 : REG_ICASE))))
                bm_wrong_regex (whole, code);
        }
        for (int root = 0; root < bm.n_roots; root++)
            for (int l = 0; l <= n_langs; l++)
                bm_look (root, langs[l], l < first ? l : l < n_langs ? first : n_langs + 1, name, s, at,
                         bm.regex ? &in_file : NULL);
        if (bm.regex) regfree (&in_file);
    }
    if (bm.global && bm.regex && bm.n_roots) regfree (&in_file);
    if (names || (!bm.global && bm.wildcard && !bm.with_section))
        for (int root = 0; root < bm.n_roots; root++)
            bm_look_in_index (root, langs, n_langs, first, name, sections, names ? &in_name : NULL);
    if (names) regfree (&in_name);
    /* One page can be found for 3 and for 3pm. */
    int kept = 0;
    if (bm_hits.n) qsort (bm_hits.page, (size_t) bm_hits.n, sizeof *bm_hits.page, bm_by_path);
    for (int i = 0; i < bm_hits.n; i++) {
        if (!i || strcmp (bm_hits.page[i].path, bm_hits.page[kept - 1].path)) bm_hits.page[kept++] = bm_hits.page[i];
        else bm_free_hit (&bm_hits.page[i]);
    }
    bm_hits.n = kept;
    if (kept) qsort (bm_hits.page, (size_t) kept, sizeof *bm_hits.page, bm_order);
    return kept;
}

/* ---- showing them ---- */

static int
bm_width (void)
{
    const char *s = bos_exported ("MANWIDTH");
    int n = s ? atoi (s) : 0;
    if (n <= 0 && (s = bos_exported ("COLUMNS"))) n = atoi (s);
    if (n <= 0) {
        struct winsize w;
        for (int fd = 1; fd >= 0 && n <= 0; fd--) if (isatty (fd) && !ioctl (fd, TIOCGWINSZ, &w)) n = w.ws_col;
    }
    if (n <= 0) n = 80;
    return n > 10000 ? 10000 : n < 11 ? 64 : n - 1;
}

static int
bm_in_path (const char *name)
{
    const char *path = bos_exported ("PATH");
    char word[256], at[4400];
    size_t n = strcspn (name, " \t");
    if (n >= sizeof word) return 0;
    memcpy (word, name, n);
    word[n] = '\0';
    if (strchr (word, '/')) return !access (word, X_OK);
    if (builtin_address (word)) return 1;
    for (path = path ? path : "/usr/bin:/bin"; *path; ) {
        n = strcspn (path, ":");
        snprintf (at, sizeof at, "%.*s/%s", (int) n, path, word);
        if (!access (at, X_OK)) return 1;
        path += n + (path[n] == ':');
    }
    return 0;
}

/* Start the pager for the page called TITLE; what is written goes to it. */
static pid_t
bm_pager (const char *title, int *out)
{
    const char *names[] = { bm.pager, bos_exported ("MANPAGER"), bos_exported ("PAGER"), "pager", "less", "more" }, *pager = NULL;
    int fd[2];
    for (size_t i = 0; i < sizeof names / sizeof *names && !pager; i++)
        if (names[i] && *names[i] && (i < 3 || bm_in_path (names[i]))) pager = names[i];
    if (!pager || !strcmp (pager, "cat")) return 0;
    fflush (stdout);
    if (pipe2 (fd, O_CLOEXEC) < 0) return 0;
    pid_t pid = fork ();
    if (pid < 0) { close (fd[0]); close (fd[1]); return 0; }
    if (!pid) {
        extern char **environ;
        struct rf_text less = { NULL, 0, 0 };
        const char *own = bos_exported ("LESS"), *prompt = bm.prompt ? bm.prompt : bos_exported ("MANLESS");
        char standard[1024];
        size_t n = 0;
        dup2 (fd[0], 0);
        signal (SIGPIPE, SIG_DFL);
        /* less takes characters of its own in a prompt: these are escaped. */
        struct rf_text name = { NULL, 0, 0 };
        rf_put (&name, "", 0);
        for (const char *p = title; *p; p++) { if (strchr ("?:.%\\$", *p)) rf_puts (&name, "\\"); rf_put (&name, p, 1); }
        snprintf (standard, sizeof standard, " Manual page %.300s ?ltline %%lt?L/%%L.:byte %%bB?s/%%s..?e (END):?pB %%pB\\%%.. "
                  "(press h for help or q to quit)", name.s);
        if (!prompt) prompt = standard;
        rf_puts (&less, "LESS=-ix8RmPm");
        rf_puts (&less, prompt);
        rf_puts (&less, "$PM");
        rf_puts (&less, prompt);
        rf_puts (&less, "$");
        if (own) rf_puts (&less, own);
        while (environ[n]) n++;
        char **more = xmalloc ((n + 3) * sizeof *more);
        size_t k = 0;
        for (size_t i = 0; i < n; i++) if (strncmp (environ[i], "LESS=", 5)) more[k++] = environ[i];
        more[k++] = less.s;
        more[k++] = "LESSCHARSET=utf-8";
        more[k - (bm.ascii != 0)] = NULL;
        environ = more;
        execlp ("sh", "sh", "-c", pager, (char *) NULL);
        fprintf (stderr, "man: %s: %s\n", pager, strerror (errno));
        _exit (127);
    }
    close (fd[0]);
    *out = fd[1];
    return pid;
}

/* Several pages on a terminal: ask in between. Returns 0 to leave one out. */
static int
bm_ask (const char *title)
{
    char answer[256];
    FILE *tty = fopen ("/dev/tty", "r");
    if (!tty) return 1;
    fprintf (stderr, "--Man-- next: %s [ view (return) | skip (Ctrl-D) | quit (Ctrl-C) ]\n", title);
    int go = fgets (answer, sizeof answer, tty) != NULL;
    fclose (tty);
    if (!go && !bm.global) fputc ('\n', stderr);
    return go;
}

/* Show one page. ROOT is that of the manual it is in, or NULL. */
static int
bm_show (const char *path, const char *root)
{
    bm.damaged = 0;
    char *buffer;
    FILE *in = bm_stream (path, &buffer), *out = stdout;
    int terminal, fd = -1, wrong = 0;
    char title[600];
    size_t len, from, to;
    pid_t pager = 0;
    if (!in) {
        fflush (stdout);
        fprintf (stderr, "man: %s: %s\n", path, strerror (errno));
        free (buffer);
        return BM_NOT_FOUND;
    }
    terminal = isatty (1);
    const char *file = strrchr (path, '/') ? strrchr (path, '/') + 1 : path;
    if (bm_page_parts (file, &len, &from, &to))
        snprintf (title, sizeof title, "%.*s(%.*s)", (int) len, file, (int) (to - from), file + from);
    else snprintf (title, sizeof title, "%s", strcmp (path, "-") ? file : "stdin");
    if (bm.source) {
        char part[8192];
        size_t n;
        while ((n = fread (part, 1, sizeof part, in)) > 0) fwrite (part, 1, n, stdout);
        fclose (in);
        free (buffer);
        return 0;
    }
    if (terminal && bm.shown++ && !bm_ask (title)) { fclose (in); free (buffer); return 0; }
    if (terminal && (pager = bm_pager (title, &fd)) && !(out = fdopen (fd, "w"))) out = stdout;
    const char *formatting = bos_exported ("MAN_KEEP_FORMATTING");
    bm.root = root;
    bm.page = path;
    bm.wrong_include = 0;
    wrong = rf_page (in, out, bm.ascii, !terminal && !(formatting && *formatting), bm_width (), path, bm_include) < 0;
    fclose (in);
    free (buffer);
    if (out != stdout) fclose (out);
    else if (fflush (stdout)) wrong = 1;
    if (pager) {
        int status;
        while (waitpid (pager, &status, 0) < 0 && errno == EINTR) ;
        return WIFEXITED (status) && WEXITSTATUS (status) ? 3 : 0;
    }
    if (!wrong && (bm.wrong_include || bm.damaged)) return 3;
    if (wrong && errno != EPIPE) fprintf (stderr, "man: write error: %s\n", strerror (errno));
    return wrong ? 3 : 0;
}

static int
bm_file (const char *path)
{
    if (bm.where) {
        if (bm.global && bm.local && strcmp (path, "-") && access (path, F_OK)) {
            fprintf (stderr, "man: %s: %s\n", path, strerror (errno));
            return BM_NOT_FOUND;
        }
        puts (bm.global && bm.local && !strcmp (path, "-") ? "" : path);
        return 0;
    }
    return bm_show (path, NULL);
}

/* Show, or name, what is found: a page that has several names only once.
   Returns -1 when none of it is a page. */
static int
bm_results (void)
{
    int status = 0, good = 0, room = 0, all = bm.global || bm.all || bm.regex || bm.wildcard;
    char **shown = NULL;
    for (int i = 0; i < bm_hits.n && (all || !good); i++) {
        char at[4400];
        int seen = 0;
        if (access (bm_hits.page[i].path, F_OK)) continue;      /* a link to nowhere */
        if (!bm_resolve (bm_hits.page[i].path, bm.roots[bm_hits.page[i].root], at, sizeof at)) continue;
        for (int k = 0; k < good && !seen; k++) seen = !strcmp (shown[k], at);
        if (seen) continue;
        if (good == room) shown = xrealloc (shown, (size_t) (room = 2 * room + 16) * sizeof *shown);
        shown[good++] = savestring (at);
        if (bm.where) puts (at);
        else {
            int rc = bm_show (bm_hits.page[i].path, bm.roots[bm_hits.page[i].root]);
            if (rc) status = rc;
        }
    }
    bos_free_list (shown, good);
    return good ? status : -1;
}

static int
bm_is_section (const char *s)
{
    char list[] = ":" BM_SECTIONS ":", one[64];
    snprintf (one, sizeof one, ":%.60s:", s);
    if (*s && strstr (list, one)) return 1;
    if (!isdigit ((unsigned char) *s)) return 0;
    for (const char *p = s + 1; *p; p++) if (!isalpha ((unsigned char) *p)) return 0;
    return 1;
}

/* A section operand can narrow the configured list, e.g. 3 to 3pm.
   A second digit instead makes the word a search term. */
static int
bm_global_section (const char *word)
{
    const char *list = bm.sections ? bm.sections : BM_SECTIONS;
    for (const char *p = list; *p; ) {
        size_t n = strcspn (p, ":,");
        if (n && !strncmp (p, word, n) &&
            (!word[n] || (n == 1 && isdigit ((unsigned char) *p) && !isdigit ((unsigned char) word[n]))))
            return 1;
        p += n + (p[n] != '\0');
    }
    return 0;
}

static void
bm_missing_section (const char *word)
{
    fflush (stdout);
    fprintf (stderr, "No manual entry for %s\n(Alternatively, what manual page do you want from section %s?)\n"
                     "For example, try 'man man'.\n", word, word);
    _exit (1);
}

/* foo.3 and foo(3) name a page with its section. */
static int
bm_search_with_section (const char *name)
{
    char copy[4096];
    size_t n = strlen (name);
    if (n >= sizeof copy || n < 3) return 0;
    memcpy (copy, name, n + 1);
    char *mark = copy[n - 1] == ')' ? strrchr (copy, '(') : strrchr (copy, '.');
    if (!mark || mark == copy) return 0;
    if (*mark == '(') copy[n - 1] = '\0';
    *mark = '\0';
    if (!bm_is_section (mark + 1)) return 0;
    bm.with_section = 1;
    int found = bm_search (copy, mark + 1);
    bm.with_section = 0;
    return found;
}

static int
bm_other (const char *builtin, char **names, int n)
{
    sh_builtin_func_t *run = builtin_address (builtin);
    WORD_LIST *list = NULL;
    if (!run) { fprintf (stderr, "man: %s is not here\n", builtin); return 1; }
    while (n) list = make_word_list (make_word (names[--n]), list);
    list = make_word_list (make_word ("--"), list);
    const struct { const char *option, *value; } given[] = {
        { "-M", bm.manpath }, { "-m", bm.systems }, { "-L", bm.language }, { "-s", bm.sections }, { "-C", bm.config }
    };
    for (size_t i = 0; i < sizeof given / sizeof *given; i++)
        if (given[i].value) {
            list = make_word_list (make_word (given[i].value), list);
            list = make_word_list (make_word (given[i].option), list);
        }
    if (bm.regex) list = make_word_list (make_word ("-r"), list);
    if (bm.wildcard) list = make_word_list (make_word ("-w"), list);
    this_command_name = (char *) builtin;
    int status = run (list);
    fflush (stdout);
    return status;
}

static void
bm_help (void)
{
    puts ("Usage: man [OPTION...] [SECTION] PAGE...\n"
          "Show pages of the manual, or files with a page in them.\n\n"
          "  -l, --local-file          each PAGE is a file; - is standard input\n"
          "  -w, --where, --path       print where a page is; without PAGE, where pages are looked for\n"
          "  -K, --global-apropos      search source lines for text or, with --regex, a pattern\n"
          "  -a, --all                 every page of the name, not only the first\n"
          "  -s, -S, --sections=LIST   look in these sections, in this order (1:8 or 1,8)\n"
          "  -e, --extension=EXT       only pages whose section ends with EXT\n"
          "  -M, --manpath=PATH        look below these folders in place of $MANPATH\n"
          "  -L, --locale=LOCALE       prefer the pages in this language\n"
          "  -m, --systems=SYSTEM      look in the manual of another system\n"
          "  -I, --match-case          the name is written as it is given\n"
          "  -i, --ignore-case         in any case if there is none written so (default)\n"
          "      --regex, --wildcard   all pages whose name fits the pattern\n"
          "      --no-subpages         'man git log' is not a way to say git-log\n"
          "  -P, --pager=PROGRAM       show pages on a terminal with this\n"
          "  -r, --prompt=STRING       the prompt for less\n"
          "  -7, --ascii               only ASCII characters\n"
          "  -E, --encoding=CHARSET    write UTF-8 or ASCII\n"
          "      --nh, --no-hyphenation  do not divide words\n"
          "      --nj, --no-justification  leave the right side uneven\n"
          "  -R, --recode=CHARSET      write the source of the page\n"
          "  -f, --whatis              the same as whatis\n"
          "  -k, --apropos             the same as apropos\n"
          "  -?, --help                print this\n"
          "  -V, --version             print the version\n\n"
          "MANWIDTH or COLUMNS says how wide the lines are. A page on a terminal goes through\n"
          "$MANPAGER, $PAGER or less. Status 16 is for a page that is not there.");
}

enum { BM_O_REGEX = BOS_OPT_FIRST, BM_O_WILDCARD, BM_O_NAMES, BM_O_NO_SUBPAGES, BM_O_NH, BM_O_NJ, BM_O_IGNORED, BM_O_IGNORED_ARG };

static const struct bos_longopt bm_options[] = {
    { "config-file", BOS_REQ_ARG, 'C' }, { "debug", BOS_NO_ARG, 'd' }, { "default", BOS_NO_ARG, 'D' }, { "warnings", BOS_OPT_ARG, BM_O_IGNORED },
    { "whatis", BOS_NO_ARG, 'f' }, { "apropos", BOS_NO_ARG, 'k' }, { "global-apropos", BOS_NO_ARG, 'K' }, { "where", BOS_NO_ARG, 'w' },
    { "path", BOS_NO_ARG, 'w' }, { "location", BOS_NO_ARG, 'w' }, { "where-cat", BOS_NO_ARG, 'W' },
    { "location-cat", BOS_NO_ARG, 'W' }, { "local-file", BOS_NO_ARG, 'l' }, { "catman", BOS_NO_ARG, 'c' },
    { "recode", BOS_REQ_ARG, 'R' }, { "locale", BOS_REQ_ARG, 'L' }, { "systems", BOS_REQ_ARG, 'm' },
    { "manpath", BOS_REQ_ARG, 'M' }, { "sections", BOS_REQ_ARG, 's' }, { "extension", BOS_REQ_ARG, 'e' },
    { "ignore-case", BOS_NO_ARG, 'i' }, { "match-case", BOS_NO_ARG, 'I' }, { "regex", BOS_NO_ARG, BM_O_REGEX },
    { "wildcard", BOS_NO_ARG, BM_O_WILDCARD }, { "names-only", BOS_NO_ARG, BM_O_NAMES }, { "all", BOS_NO_ARG, 'a' }, { "update", BOS_NO_ARG, 'u' },
    { "no-subpages", BOS_NO_ARG, BM_O_NO_SUBPAGES }, { "pager", BOS_REQ_ARG, 'P' }, { "prompt", BOS_REQ_ARG, 'r' }, { "ascii", BOS_NO_ARG, '7' },
    { "encoding", BOS_REQ_ARG, 'E' }, { "no-hyphenation", BOS_NO_ARG, BM_O_NH }, { "nh", BOS_NO_ARG, BM_O_NH },
    { "no-justification", BOS_NO_ARG, BM_O_NJ }, { "nj", BOS_NO_ARG, BM_O_NJ }, { "preprocessor", BOS_REQ_ARG, 'p' }, { "troff", BOS_NO_ARG, 't' },
    { "troff-device", BOS_OPT_ARG, 'T' }, { "html", BOS_OPT_ARG, 'H' }, { "gxditview", BOS_OPT_ARG, 'X' }, { "ditroff", BOS_NO_ARG, 'Z' },
    { "help", BOS_NO_ARG, BOS_OPT_HELP }, { "version", BOS_NO_ARG, BOS_OPT_VERSION }, { NULL, 0, 0 }
};

static void
bm_main (int argc, char **argv)
{
    WORD_LIST *list = NULL;
    bos_getopt g;
    int c, status = 0, patterns = 0;
    const char *other = NULL;
    for (int i = argc; i-- > 1; ) list = make_word_list (make_word (argv[i]), list);
    memset (&bm, 0, sizeof bm);
    bm.ascii = strcasecmp (nl_langinfo (CODESET), "UTF-8") != 0;
    bos_getopt_init (&g, "man", "lwas:S:e:M:L:m:IiP:r:7E:R:fkKudDC:p:WctT::H::X::Z?V", bm_options, list);
    g.no_hint = 1;
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c) {
        case 'l': bm.local = 1; break;
        case 'w': bm.where = 1; break;
        case 'a': bm.all = 1; break;
        case 's': case 'S': bm.sections = g.optarg; break;
        case 'e': bm.extension = g.optarg; break;
        case 'M': bm.manpath = g.optarg; break;
        case 'L': bm.language = g.optarg; break;
        case 'm': bm.systems = g.optarg; break;
        case 'I': bm.exact_case = 1; break;
        case 'i': bm.exact_case = 0; break;
        case 'P': bm.pager = g.optarg; break;
        case 'r': bm.prompt = g.optarg; break;
        case '7': bm.ascii = 1; break;
        case 'E':
            if (!strncasecmp (g.optarg, "utf-8", 5) || !strcasecmp (g.optarg, "utf8")) bm.ascii = 0;
            else if (strcasestr (g.optarg, "ascii")) bm.ascii = 1;
            else { fprintf (stderr, "man: encoding %s is not done here\n", g.optarg); _exit (1); }
            break;
        case 'R': bm.source = 1; break;
        case 'f': other = "whatis"; break;
        case 'K': bm.global = 1; g.posix = 1; break;
        case 'k': other = "apropos"; break;
        case BM_O_REGEX: patterns |= 1; bm.regex = 1; bm.wildcard = 0; break;
        case BM_O_WILDCARD: patterns |= 2; bm.wildcard = 1; bm.regex = 0; break;
        case BM_O_NO_SUBPAGES: bm.no_subpages = 1; break;
        case BM_O_NH: rf_page_no_hyphens = 1; break;
        case BM_O_NJ: rf_page_no_adjust = 1; break;
        case BM_O_NAMES: bm.names_only = 1; break;
        case BM_O_IGNORED: case 'u': case 'd': case 'D': case 'p': break;
        case 'C': bm.config = g.optarg; break;
        case BOS_OPT_HELP: bm_help (); fflush (stdout); _exit (0);
        case 'V': case BOS_OPT_VERSION: puts ("man (bash-os)"); fflush (stdout); _exit (0);
        case '?':
            if (g.optopt == '?' && !strncmp (g.word, "-", 1) && strchr (g.word, '?')) { bm_help (); fflush (stdout); _exit (0); }
            fputs (bm.global ? "Try 'man --help' or 'man --usage' for more information.\n"
                             : "Try 'man --help' for more information.\n", stderr);
            _exit (1);
        default:
            fprintf (stderr, "man: option -%c is not done here\n", c);
            _exit (1);
        }
    char **name = g.operands;
    int n = g.noperands;
    if (bm.global && (patterns == 3 || (other && bm.where))) {
        const char *bad = patterns == 3 ? "--regex --wildcard" : *other == 'a' ? "-k -w" : "-f -w";
        fprintf (stderr, "man: %s : incompatible options\nTry 'man --help' or 'man --usage' for more information.\n", bad);
        _exit (1);
    }
    if (other) _exit (bm_other (other, name, n));
    if (bm.global && (bm.where || !isatty (1))) bos_pipe_as_given ();
    const char *path = bm_find_roots ();
    if (!n) {
        if (bm.where && (!bm.local || bm.global)) {
            puts (path);
            fflush (stdout);
            _exit (0);
        }
        fputs ("What manual page do you want?\nFor example, try 'man man'.\n", stderr);
        _exit (1);
    }
    if (bm.local) {
        for (int i = 0; i < n; i++) { int rc = bm_file (name[i]); if (rc) status = rc; }
        fflush (stdout);
        _exit (status);
    }
    const char *sections = bm.sections ? bm.sections : BM_SECTIONS, *given = NULL;
    int i = 0;
    if (!bm.global && !bm.sections && bm_is_section (name[0])) {
        if (n == 1 && !bm_search (name[0], sections)) bm_missing_section (name[0]);
        if (n > 1) sections = given = name[i++];
    }
    for (; i < n; i++) {
        int rc = 0;
        if (bm.global) {
            int last_section = 0;
            if (bm_global_section (name[i])) {
                if (i + 1 < n) sections = given = name[i++];
                else {
                    last_section = 1;
                    sections = bm.sections ? bm.sections : BM_SECTIONS;
                }
            }
            rc = bm_search (name[i], sections) ? bm_results () : -1;
            if (rc < 0 && last_section) bm_missing_section (name[i]);
        } else if (!strcmp (name[i], "-")) rc = bm_file (name[i]);
        else if (strchr (name[i], '/')) {
            rc = bm_file (name[i]);
            if (rc == BM_NOT_FOUND) fprintf (stderr, "No manual entry for %s\n", name[i]);
        } else {
            int found = 0;
            /* git log is git-log, if there is such a page. */
            for (int k = 0; i + 1 < n && !bm.no_subpages && !bm.regex && !bm.wildcard && k < 2 && !found; k++) {
                char both[4096];
                if (snprintf (both, sizeof both, "%s%c%s", name[i], k ? '_' : '-', name[i + 1]) < (int) sizeof both)
                    found = bm_search (both, sections);
            }
            if (found) i++;
            else found = bm_search (name[i], sections) || bm_search_with_section (name[i]);
            rc = found ? bm_results () : -1;
        }
        if (rc < 0) {
            fflush (stdout);
            fprintf (stderr, "No manual entry for %s%s%s\n", name[i], given ? " in section " : "", given ? given : "");
            rc = BM_NOT_FOUND;
        }
        if (rc) status = rc;
    }
    fflush (stdout);
    _exit (status);
}

int
man_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, bm_main);
}

char *man_doc[] = {
    "Show pages of the manual.",
    "",
    "Finds each PAGE below $MANPATH, in SECTION if one is given, and shows it",
    "as text: through a pager on a terminal, and plain into a pipe or a file.",
    "A PAGE with a slash in it is a file, and - is standard input.",
    "",
    "    -l FILE      show a file",
    "    -w           print where the page is",
    "    -K           search the source of every page for text",
    "    -a           all pages of the name",
    "    -s LIST      look in these sections",
    "    -M PATH      look below these folders",
    "    -P PROGRAM   the pager",
    "    -k, -f       the same as apropos and whatis",
    "",
    "`man --help' has the rest. MANWIDTH sets the width of the lines.",
    "Status 16 is for a page that is not there.",
    (char *)NULL
};

struct builtin man_struct = {
    "man",
    man_builtin,
    BUILTIN_ENABLED,
    man_doc,
    "man [OPTION...] [SECTION] PAGE...",
    0
};

#include "man/man-maintenance.h"
