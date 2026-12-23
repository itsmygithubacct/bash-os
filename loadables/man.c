/* SPDX-License-Identifier: MIT */
/* man.c — man(1) as a bash builtin.
 *
 * Finds a page below $MANPATH, or takes a file, and sets it as text: the
 * macros of man(7) and mdoc(7), tables, and the roff requests below them,
 * in the lines and columns that man of Debian gives. The formatter is in
 * common/roff*.h; it was written from the manuals of roff, man, mdoc and tbl.
 *
 * The page is made in a process of its own, so that an interrupt in the
 * middle of it leaves nothing behind in the shell. On a terminal it goes
 * through $MANPAGER, $PAGER or less.
 *
 * Sibling builtins (apropos.c, whatis.c) use the whatis helpers here.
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
#include "exported-env.h"
#include "gnu-longopt.h"
#include "run-apart.h"
#include "roff-page.h"

#define BM_DEFAULT_MANPATH "/usr/share/man:/usr/local/share/man"
#define BM_SECTIONS "1:n:l:8:3:0:2:3type:3posix:3pm:3perl:3am:5:4:9:6:7"
#define BM_NOT_FOUND 16

/* ---- whatis cache helpers (exported to apropos / whatis) ----- */

/* Check whether any file under <root>/man<N>/ has an mtime newer than
   whatis_mtime. Returns 1 if at least one source file is newer than
   the cache (stale), 0 otherwise. Best-effort: if a directory can't be
   read, it's skipped silently. */
static int
bm_whatis_source_newer (const char *root, time_t whatis_mtime)
{
    for (int section = 1; section <= 9; section++)
    {
        char dirpath[1024];
        if (snprintf (dirpath, sizeof dirpath, "%s/man%d", root, section)
                >= (int) sizeof dirpath)
            continue;
        DIR *d = opendir (dirpath);
        if (!d) continue;
        struct dirent *de;
        while ((de = readdir (d))) {
            if (de->d_name[0] == '.') continue;
            char fp[1280];
            if (snprintf (fp, sizeof fp, "%s/%s", dirpath, de->d_name)
                    >= (int) sizeof fp)
                continue;
            struct stat sb;
            if (stat (fp, &sb) == 0 && sb.st_mtime > whatis_mtime) {
                closedir (d);
                return 1;
            }
        }
        closedir (d);
    }
    return 0;
}

/* Open the first $MANPATH/whatis file we find. Returns NULL if the
   corpus's whatis index is not present — callers should SKIP cleanly.
   Side effect: if any source page in $MANPATH/man[1-9]/ has an mtime
   newer than the whatis cache, emit a one-shot stderr warning
   ("man: whatis cache stale: <X> newer than <whatis_path>"). The
   warning is suppressed by setting BASHMAN_STALE_QUIET=1 in the
   environment so internal callers (tools, pipelines, scripted tests)
   can stay silent. */
FILE *
bm_open_whatis (void)
{
    /* bash hands a loadable one buffer for a variable set for a single
       command (VAR=x man ...) and frees it when the next one is asked for,
       so MANPATH is taken away before BASHMAN_STALE_QUIET is read. */
    const char *mp = getenv ("MANPATH");
    if (!mp || !*mp) mp = BM_DEFAULT_MANPATH;
    char buf[4096];
    strncpy (buf, mp, sizeof buf - 1); buf[sizeof buf - 1] = '\0';
    const char *quiet = getenv ("BASHMAN_STALE_QUIET");
    int do_check = !(quiet && *quiet && quiet[0] != '0');
    char *save = NULL;
    for (char *p = strtok_r (buf, ":", &save); p; p = strtok_r (NULL, ":", &save))
    {
        char cand[1024];
        snprintf (cand, sizeof cand, "%s/whatis", p);
        FILE *f = fopen (cand, "r");
        if (f) {
            if (do_check) {
                struct stat sb;
                if (stat (cand, &sb) == 0
                    && bm_whatis_source_newer (p, sb.st_mtime)) {
                    fprintf (stderr,
                             "man: whatis cache stale: source page "
                             "newer than %s (run mandb to refresh)\n",
                             cand);
                }
            }
            return f;
        }
    }
    return NULL;
}

/* whatis line format (mandoc / man-db convention):
     name(section) - one-line description
   Some indices use whitespace separators instead of "(section)". We
   accept both. Returns 1 if line matches mode/needle, 0 otherwise.
   mode: 0 = substring match anywhere; 1 = exact name match (head). */
int
bm_whatis_match (const char *line, const char *needle, int exact)
{
    if (!line || !needle || !*needle) return 0;
    if (exact)
    {
        /* Match each comma-separated name token at the head. */
        const char *p = line;
        size_t nlen = strlen (needle);
        while (*p && *p != '-')
        {
            while (*p == ' ' || *p == '\t' || *p == ',') p++;
            if (!strncmp (p, needle, nlen)
                && (p[nlen] == ' ' || p[nlen] == '\t'
                    || p[nlen] == '(' || p[nlen] == ','))
                return 1;
            while (*p && *p != ' ' && *p != '\t' && *p != ',' && *p != '-') p++;
        }
        return 0;
    }
    return strstr (line, needle) != NULL;
}

/* ---- man builtin -------------------------------------------------- */

static struct {
    const char *pager, *prompt, *sections, *extension, *language, *systems, *manpath;
    int all, where, local, ascii, exact_case, regex, wildcard, no_subpages, source;
    char *roots[256];           /* of the manual, in order */
    int n_roots;
    char *found[4096];          /* the pages of one name */
    int root_of[4096], n_found;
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
static FILE *
bm_open (const char *path)
{
    int fd = !strcmp (path, "-") ? dup (0) : open (path, O_RDONLY | O_CLOEXEC);
    struct stat st;
    if (fd < 0) return NULL;
    if (!fstat (fd, &st) && S_ISDIR (st.st_mode)) { close (fd); errno = EISDIR; return NULL; }
    struct rf_text t = { NULL, 0, 0 };
    char part[16384];
    ssize_t n = 0;
    rf_put (&t, "", 0);
    while (t.n < BM_MOST && ((n = read (fd, part, sizeof part)) > 0 || (n < 0 && errno == EINTR))) if (n > 0) rf_put (&t, part, (size_t) n);
    int failed = n < 0 ? errno : 0;
    close (fd);
    if (failed) { free (t.s); errno = failed; return NULL; }
    if (t.n > 1 && (unsigned char) t.s[0] == 0x1f && (unsigned char) t.s[1] == 0x8b) {
        struct rf_text whole = { NULL, 0, 0 };
        rf_put (&whole, "", 0);
        if (bm_unpack (&t, &whole) < 0) {
            fflush (stdout);
            fprintf (stderr, "man: %s: the file is damaged or cut off\n", path);
            bm.damaged = 1;
        }
        free (t.s);
        t = whole;
    }
    /* The text stays until this process ends. */
    return t.n ? fmemopen (t.s, t.n, "r") : fopen ("/dev/null", "r");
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
        FILE *in = bm_open (at);
        int more = in && fgets (line, sizeof line, in) && !strncmp (line, ".so ", 4);
        if (in) fclose (in);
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

/* Without a MANPATH the pages are beside the programs of $PATH. */
static void
bm_roots_standard (void)
{
    const char *path = bos_exported ("PATH");
    for (path = path ? path : ""; *path; ) {
        size_t n = strcspn (path, ":");
        char near[4096];
        const char *base = NULL;
        if (n && n < 4000) {
            int k = (int) n;
            while (k > 1 && path[k - 1] == '/') k--;
            if ((k == 4 && !strncmp (path, "/bin", 4)) || (k == 5 && !strncmp (path, "/sbin", 5)) ||
                (k == 8 && !strncmp (path, "/usr/bin", 8)) || (k == 9 && !strncmp (path, "/usr/sbin", 9)) ||
                (k == 10 && !strncmp (path, "/usr/games", 10))) base = "/usr/share/man";
            if (base) bm_root_add (base, strlen (base));
            else {
                int up = k;
                while (up > 0 && path[up - 1] != '/') up--;
                snprintf (near, sizeof near, "%.*sman", up, path);
                bm_root_add (near, strlen (near));
                snprintf (near, sizeof near, "%.*sshare/man", up, path);
                bm_root_add (near, strlen (near));
                snprintf (near, sizeof near, "%.*s/man", k, path);
                bm_root_add (near, strlen (near));
            }
        }
        path += n + (path[n] == ':');
    }
    for (const char *p = BM_DEFAULT_MANPATH; *p; ) {
        size_t n = strcspn (p, ":");
        bm_root_add (p, n);
        p += n + (p[n] == ':');
    }
}

/* An empty place in MANPATH stands for the ones there are without it. */
static void
bm_find_roots (void)
{
    const char *p = bm.manpath ? bm.manpath : bos_exported ("MANPATH");
    if (!p || !*p) { bm_roots_standard (); return; }
    for (;;) {
        size_t n = strcspn (p, ":");
        if (n) bm_root_add (p, n);
        else bm_roots_standard ();
        if (!p[n]) break;
        p += n + 1;
    }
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

static int
bm_order (const void *a, const void *b)
{
    return strcmp (*(char *const *) a, *(char *const *) b);
}

/* The pages of NAME in SECTION below ROOT, in the folder for LANG. */
static void
bm_look (int root, const char *lang, const char *name, const char *section, int any_case, regex_t *re)
{
    char folder[4096], *files[1024], digit[2] = { *section, 0 };
    int n_files = 0;
    size_t want = strlen (name);
    for (int own = 0; own < 2; own++) {
        /* 3pm is in man3 or in man3pm. */
        if (own && !section[1]) break;
        snprintf (folder, sizeof folder, "%s%s%s/man%s", bm.roots[root], *lang ? "/" : "", lang, own ? section : digit);
        DIR *dir = opendir (folder);
        struct dirent *entry;
        if (!dir) continue;
        n_files = 0;
        while ((entry = readdir (dir)) && n_files < 1024) {
            size_t len, from, to, sect = strlen (section);
            const char *f = entry->d_name;
            if (!bm_page_parts (f, &len, &from, &to)) continue;
            if (to - from < sect || strncmp (f + from, section, sect)) continue;
            if (bm.extension) {
                size_t k = strlen (bm.extension);
                if (to - from < k || strncasecmp (f + to - k, bm.extension, k)) continue;
            }
            if (re || bm.wildcard) {
                char only[NAME_MAX + 1];
                memcpy (only, f, len);
                only[len] = '\0';
                if (re ? regexec (re, only, 0, NULL, 0) : fnmatch (name, only, any_case ? FNM_CASEFOLD : 0)) continue;
            } else if (len != want || !bm_same (f, name, len, any_case)) continue;
            files[n_files++] = savestring (f);
        }
        closedir (dir);
        qsort (files, (size_t) n_files, sizeof *files, bm_order);
        for (int i = 0; i < n_files; i++) {
            char path[4096 + NAME_MAX + 2];
            snprintf (path, sizeof path, "%s/%s", folder, files[i]);
            free (files[i]);
            int have = 0;
            for (int k = 0; k < bm.n_found; k++) have |= !strcmp (bm.found[k], path);
            if (have || bm.n_found == 4096) continue;
            bm.root_of[bm.n_found] = root;
            bm.found[bm.n_found++] = savestring (path);
        }
    }
}

/* All pages of NAME, the best first. Returns how many. */
static int
bm_search (const char *name, const char *sections)
{
    regex_t re;
    char list[4096], *save = NULL;
    const char *lang = bm.language ? bm.language : setlocale (LC_MESSAGES, NULL);
    char langs[4][64] = { "", "", "", "" };
    int n_langs = 0;
    if (lang && *lang && strcmp (lang, "C") && strcmp (lang, "POSIX") && strncmp (lang, "C.", 2) && strlen (lang) < 60 && !strchr (lang, '/')) {
        snprintf (langs[n_langs++], sizeof langs[0], "%s", lang);
        size_t n = strcspn (lang, ".@");
        if (lang[n]) snprintf (langs[n_langs++], sizeof langs[0], "%.*s", (int) n, lang);
        n = strcspn (lang, "_.@");
        if (lang[n]) snprintf (langs[n_langs++], sizeof langs[0], "%.*s", (int) n, lang);
    }
    /* Equal pages of several manuals come in the order of their paths. */
    int order[256];
    for (int i = 0, k; i < bm.n_roots; i++) {
        for (k = i; k && strcmp (bm.roots[order[k - 1]], bm.roots[i]) > 0; k--) order[k] = order[k - 1];
        order[k] = i;
    }
    bm.n_found = 0;
    if (bm.regex && regcomp (&re, name, REG_EXTENDED | REG_NOSUB | (bm.exact_case ? 0 : REG_ICASE))) {
        fprintf (stderr, "man: %s: wrong regular expression\n", name);
        return 0;
    }
    /* As it is written first, and in any case when there is none. */
    for (int any_case = bm.regex || (bm.wildcard && !bm.exact_case); any_case < 2 && !bm.n_found; any_case++) {
        if (any_case && bm.exact_case && !bm.regex) break;
        snprintf (list, sizeof list, "%s", sections);
        for (char *s = strtok_r (list, ":,", &save); s; s = strtok_r (NULL, ":,", &save))
            for (int k = 0; k < bm.n_roots; k++) {
                int root = order[k];
                for (int l = 0; l <= n_langs; l++) {
                    int had = bm.n_found;
                    bm_look (root, langs[l < n_langs ? l : 3], name, s, any_case, bm.regex ? &re : NULL);
                    if (bm.n_found > had && l < n_langs) break;
                }
            }
    }
    if (bm.regex) regfree (&re);
    return bm.n_found;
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
    if (!go) fputc ('\n', stderr);
    return go;
}

/* Show one page. ROOT is that of the manual it is in, or NULL. */
static int
bm_show (const char *path, const char *root)
{
    bm.damaged = 0;
    FILE *in = bm_open (path), *out = stdout;
    int terminal, fd = -1, wrong = 0;
    char title[600];
    size_t len, from, to;
    pid_t pager = 0;
    if (!in) {
        fflush (stdout);
        fprintf (stderr, "man: %s: %s\n", path, strerror (errno));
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
        return 0;
    }
    if (terminal && bm.shown++ && !bm_ask (title)) { fclose (in); return 0; }
    if (terminal && (pager = bm_pager (title, &fd)) && !(out = fdopen (fd, "w"))) out = stdout;
    const char *formatting = bos_exported ("MAN_KEEP_FORMATTING");
    bm.root = root;
    bm.page = path;
    bm.wrong_include = 0;
    wrong = rf_page (in, out, bm.ascii, !terminal && !(formatting && *formatting), bm_width (), path, bm_include) < 0;
    fclose (in);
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
    if (bm.where) { puts (path); return 0; }
    return bm_show (path, NULL);
}

/* Show, or name, what is found. Returns -1 when none of it is a page. */
static int
bm_results (void)
{
    int status = 0, good = 0, n = bm.all || bm.regex || bm.wildcard ? bm.n_found : 1;
    for (int i = 0; i < n; i++) {
        char at[4400];
        if (!bm_resolve (bm.found[i], bm.roots[bm.root_of[i]], at, sizeof at)) continue;
        good++;
        if (bm.where) puts (at);
        else {
            int rc = bm_show (bm.found[i], bm.roots[bm.root_of[i]]);
            if (rc) status = rc;
        }
    }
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
    return bm_is_section (mark + 1) ? bm_search (copy, mark + 1) : 0;
}

static int
bm_other (const char *builtin, char **names, int n)
{
    sh_builtin_func_t *run = builtin_address (builtin);
    WORD_LIST *list = NULL;
    if (!run) { fprintf (stderr, "man: %s is not here\n", builtin); return 1; }
    if (bm.manpath) {
        SHELL_VAR *v = bind_variable ("MANPATH", (char *) bm.manpath, 0);
        if (v) VSETATTR (v, att_exported);
        array_needs_making = 1;
    }
    while (n) list = make_word_list (make_word (names[--n]), list);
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
    { "local-file", BOS_NO_ARG, 'l' }, { "where", BOS_NO_ARG, 'w' }, { "path", BOS_NO_ARG, 'w' }, { "location", BOS_NO_ARG, 'w' },
    { "all", BOS_NO_ARG, 'a' }, { "sections", BOS_REQ_ARG, 's' }, { "extension", BOS_REQ_ARG, 'e' }, { "manpath", BOS_REQ_ARG, 'M' },
    { "locale", BOS_REQ_ARG, 'L' }, { "systems", BOS_REQ_ARG, 'm' }, { "match-case", BOS_NO_ARG, 'I' },
    { "ignore-case", BOS_NO_ARG, 'i' }, { "regex", BOS_NO_ARG, BM_O_REGEX }, { "wildcard", BOS_NO_ARG, BM_O_WILDCARD },
    { "names-only", BOS_NO_ARG, BM_O_NAMES }, { "no-subpages", BOS_NO_ARG, BM_O_NO_SUBPAGES }, { "pager", BOS_REQ_ARG, 'P' },
    { "prompt", BOS_REQ_ARG, 'r' }, { "ascii", BOS_NO_ARG, '7' }, { "encoding", BOS_REQ_ARG, 'E' },
    { "no-hyphenation", BOS_NO_ARG, BM_O_NH }, { "nh", BOS_NO_ARG, BM_O_NH }, { "no-justification", BOS_NO_ARG, BM_O_NJ },
    { "nj", BOS_NO_ARG, BM_O_NJ }, { "recode", BOS_REQ_ARG, 'R' }, { "whatis", BOS_NO_ARG, 'f' }, { "apropos", BOS_NO_ARG, 'k' },
    { "global-apropos", BOS_NO_ARG, 'K' }, { "update", BOS_NO_ARG, 'u' }, { "debug", BOS_NO_ARG, 'd' }, { "default", BOS_NO_ARG, 'D' },
    { "config-file", BOS_REQ_ARG, 'C' }, { "preprocessor", BOS_REQ_ARG, 'p' }, { "warnings", BOS_OPT_ARG, BM_O_IGNORED },
    { "where-cat", BOS_NO_ARG, 'W' }, { "location-cat", BOS_NO_ARG, 'W' }, { "catman", BOS_NO_ARG, 'c' }, { "troff", BOS_NO_ARG, 't' },
    { "troff-device", BOS_OPT_ARG, 'T' }, { "html", BOS_OPT_ARG, 'H' }, { "gxditview", BOS_OPT_ARG, 'X' }, { "ditroff", BOS_NO_ARG, 'Z' },
    { "help", BOS_NO_ARG, BOS_OPT_HELP }, { "version", BOS_NO_ARG, BOS_OPT_VERSION }, { NULL, 0, 0 }
};

static void
bm_main (int argc, char **argv)
{
    WORD_LIST *list = NULL;
    bos_getopt g;
    int c, status = 0;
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
        case 'k': other = "apropos"; break;
        case BM_O_REGEX: bm.regex = 1; bm.wildcard = 0; break;
        case BM_O_WILDCARD: bm.wildcard = 1; bm.regex = 0; break;
        case BM_O_NO_SUBPAGES: bm.no_subpages = 1; break;
        case BM_O_NH: rf_page_no_hyphens = 1; break;
        case BM_O_NJ: rf_page_no_adjust = 1; break;
        case BM_O_NAMES: case BM_O_IGNORED: case 'u': case 'd': case 'D': case 'C': case 'p': break;
        case BOS_OPT_HELP: bm_help (); fflush (stdout); _exit (0);
        case BOS_OPT_VERSION: puts ("man (bash-os)"); fflush (stdout); _exit (0);
        case '?':
            if (g.optopt == '?' && !strncmp (g.word, "-", 1) && strchr (g.word, '?')) { bm_help (); fflush (stdout); _exit (0); }
            fputs ("Try 'man --help' for more information.\n", stderr);
            _exit (1);
        default:
            fprintf (stderr, "man: option -%c is not done here\n", c);
            _exit (1);
        }
    char **name = g.operands;
    int n = g.noperands;
    if (other) _exit (bm_other (other, name, n));
    bm_find_roots ();
    if (bm.systems)
        for (int i = 0; i < bm.n_roots; i++) {
            char at[4300];
            snprintf (at, sizeof at, "%s/%s", bm.roots[i], bm.systems);
            bm.roots[i] = savestring (at);
        }
    if (!n) {
        if (bm.where && !bm.local) {
            for (int i = 0; i < bm.n_roots; i++) printf ("%s%s", i ? ":" : "", bm.roots[i]);
            puts ("");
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
    if (!bm.sections && bm_is_section (name[0])) {
        if (n == 1 && !bm_search (name[0], sections)) {
            fprintf (stderr, "No manual entry for %s\n(Alternatively, what manual page do you want from section %s?)\n"
                             "For example, try 'man man'.\n", name[0], name[0]);
            _exit (1);
        }
        if (n > 1) sections = given = name[i++];
    }
    for (; i < n; i++) {
        int rc = 0;
        if (!strcmp (name[i], "-")) rc = bm_file (name[i]);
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
            if (rc < 0) {
                fflush (stdout);
                fprintf (stderr, "No manual entry for %s%s%s\n", name[i], given ? " in section " : "", given ? given : "");
                rc = BM_NOT_FOUND;
            }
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
