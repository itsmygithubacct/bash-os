/* SPDX-License-Identifier: MIT */
/* sysctl.c — sysctl(8) over /proc/sys file I/O.
 *
 *   sysctl KEY [KEY ...]              # read
 *   sysctl -w KEY=VALUE [...]         # write (procps also accepts
 *                                         # KEY=VALUE without -w)
 *   sysctl -a                         # dump all readable keys
 *   sysctl -p [FILE ...]              # load sysctl.conf-shaped files
 *   sysctl --system                   # load standard locations in
 *                                         # the procps-ng order
 *   sysctl -n                         # value only (suppress name = )
 *   sysctl -b                         # value only, without newlines
 *   sysctl -e                         # ignore unknown keys
 *   sysctl -q                         # quiet (no print on write)
 *
 * Source counterparts (read for shape, not ported):
 *   research/refs/procps-ng/src/sysctl.c
 *   research/refs/busybox/procps/sysctl.c
 *   research/refs/toybox/toys/posix/sysctl.c
 *
 * sysctl(2) the syscall was deprecated and removed in Linux 5.5; the
 * surviving interface is plain /proc/sys file I/O. The first separator
 * selects dotted or slash notation, as in procps-ng.
 *
 * --- LICENSE --- MIT, same boilerplate as binhex.c.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <dirent.h>
#include <regex.h>

#include "loadables.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"

#define BSC_PROC_SYS  "/proc/sys"
#define BSC_PATH_MAX  4096
#define BSC_VAL_MAX   65536

/* Flag bits — packed into a single int for easy threading. */
#define BSC_F_SHOW_KEYS      (1 << 0)
#define BSC_F_SHOW_KEY_ERROR (1 << 1)
#define BSC_F_QUIET          (1 << 2)
#define BSC_F_WRITE          (1 << 3)
#define BSC_F_PRELOAD        (1 << 4)
#define BSC_F_SYSTEM         (1 << 5)
#define BSC_F_DUMP_ALL       (1 << 6)
#define BSC_F_NAMES_ONLY     (1 << 7)
#define BSC_F_IGNORE_PERM    (1 << 8)
#define BSC_F_BINARY         (1 << 9)   /* -b: values without their newlines */
#define BSC_F_DRY_RUN        (1 << 10)  /* --dry-run: print, do not write */

/* -r/--pattern: when set, only keys whose dotted name matches this
 * POSIX extended regex are read/written (procps-ng semantics). Reset at
 * each builtin invocation; valid only for the duration of one call. */
static const char *bsc_pattern = NULL;

/* Mirror procps-ng pattern_match(): REG_EXTENDED|REG_NOSUB over the dotted
 * key name. A pattern that fails to compile matches nothing. */
static int
bsc_pattern_match (const char *key)
{
    if (!bsc_pattern)
        return 1;
    regex_t re;
    if (regcomp (&re, bsc_pattern, REG_EXTENDED | REG_NOSUB) != 0)
        return 0;
    int rc = regexec (&re, key, 0, NULL, 0);
    regfree (&re);
    return rc == 0;
}

/* --- key/path mapping ----------------------------------------------- */

/* procps treats the first separator as the notation selector.  In dotted
 * notation both separators are exchanged; slash notation is already a path.
 * Apply this only to the key, never to the /proc/sys prefix. */
static void
bsc_swap_separators (char *name, char old, char desired)
{
    char *p = strpbrk (name, "./");
    if (!p || *p == desired)
        return;
    for (; *p; p++) {
        if (*p == old) *p = desired;
        else if (*p == desired) *p = old;
    }
}

/* Convert a filesystem path under /proc/sys back to dotted key form.
 *
 * Input:  "/proc/sys/kernel/ostype"
 * Output: "kernel.ostype"
 *
 * Writes into OUT (capacity OUTSZ).  Returns 0 on success, -1 on
 * overflow.
 */
static int
bsc_path_to_key (const char *path, char *out, size_t outsz)
{
    const char *p = path;
    size_t pfxlen = strlen (BSC_PROC_SYS "/");

    if (strncmp (p, BSC_PROC_SYS "/", pfxlen) != 0) {
        if (strlen (p) + 1 > outsz) return -1;
        strcpy (out, p);
        return 0;
    }
    p += pfxlen;
    size_t plen = strlen (p);
    if (plen + 1 > outsz) return -1;
    memcpy (out, p, plen + 1);
    bsc_swap_separators (out, '/', '.');
    return 0;
}

/* --- per-key read / write ------------------------------------------- */

static int bsc_dump_dir (const char *, int);

static int
bsc_read_key (const char *display_name, const char *fspath, int flags)
{
    struct stat st;
    if (stat (fspath, &st) < 0) {
        if (errno == EACCES && (flags & BSC_F_DUMP_ALL))
            return EXECUTION_SUCCESS;
        if (!(flags & BSC_F_SHOW_KEY_ERROR))
            return EXECUTION_SUCCESS;
        builtin_error ("cannot stat %s: %s", fspath, strerror (errno));
        return EXECUTION_FAILURE;
    }
    if (!(st.st_mode & S_IRUSR))
        return EXECUTION_SUCCESS;
    if (S_ISDIR (st.st_mode))
        return bsc_dump_dir (fspath, flags);
    if (!bsc_pattern_match (display_name))
        return EXECUTION_SUCCESS;
    if (flags & BSC_F_NAMES_ONLY) {
        printf ("%s\n", display_name);
        return EXECUTION_SUCCESS;
    }

    int fd = open (fspath, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ENOENT) {
            if (!(flags & BSC_F_SHOW_KEY_ERROR))
                return EXECUTION_SUCCESS;
            if (flags & BSC_F_SHOW_KEY_ERROR)
                builtin_error ("\"%s\" is an unknown key", display_name);
            return EXECUTION_FAILURE;
        }
        if (errno == EACCES)
            builtin_error ("permission denied on key '%s'", display_name);
        else if (errno != EIO)
            builtin_error ("reading key \"%s\": %s", display_name, strerror (errno));
        return EXECUTION_FAILURE;
    }

    FILE *fp = fdopen (fd, "r");
    if (!fp) {
        int saved = errno;
        close (fd);
        builtin_error ("reading key \"%s\": %s", display_name, strerror (saved));
        return EXECUTION_FAILURE;
    }
    char *line = NULL;
    size_t capacity = 0;
    ssize_t n;
    int rc = EXECUTION_SUCCESS;
    errno = 0;
    while ((n = getline (&line, &capacity, fp)) > 0) {
        if (flags & BSC_F_SHOW_KEYS) {
            printf ("%s = ", display_name);
            fwrite (line, 1, (size_t)n, stdout);
            if (line[n - 1] != '\n') putchar ('\n');
        } else {
            /* procps -b: each line's newline is dropped. */
            if ((flags & BSC_F_BINARY) && line[n - 1] == '\n') n--;
            fwrite (line, 1, (size_t)n, stdout);
        }
    }
    if (ferror (fp)) {
        int saved = errno;
        if (saved == EACCES)
            builtin_error ("permission denied on key '%s'", display_name);
        else if (saved != EIO)
            builtin_error ("reading key \"%s\"", display_name);
        rc = EXECUTION_FAILURE;
    }
    free (line);
    fclose (fp);
    return rc;
}

static int
bsc_write_key (const char *display_name, const char *fspath,
               const char *value, int flags)
{
    /* -r/--pattern also gates writes (procps-ng filters set keys too). */
    if (!bsc_pattern_match (display_name))
        return EXECUTION_SUCCESS;

    /* procps-ng stats the key before it opens it.  A key it cannot stat
     * fails even on a "-KEY = VALUE" line (only -e and --system silence
     * that), while a key without the owner write bit, or a directory, is
     * reported and left alone with a zero status.  The path printed is
     * the translated one, including interface names containing dots and
     * slash notation. */
    struct stat st;
    if (stat (fspath, &st) < 0) {
        if (!(flags & BSC_F_SHOW_KEY_ERROR))
            return EXECUTION_SUCCESS;
        builtin_error ("cannot stat %s: %s", fspath, strerror (errno));
        return EXECUTION_FAILURE;
    }
    if (!(st.st_mode & S_IWUSR) || S_ISDIR (st.st_mode)) {
        builtin_error ("setting key \"%s\": %s", display_name,
                       strerror ((st.st_mode & S_IWUSR) ? EISDIR : EPERM));
        return EXECUTION_SUCCESS;
    }

    if (flags & BSC_F_DRY_RUN) goto written;
    int fd = open (fspath, O_WRONLY | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ENOENT && !(flags & BSC_F_SHOW_KEY_ERROR))
            return EXECUTION_SUCCESS;
        if ((flags & BSC_F_IGNORE_PERM) && (errno == EACCES || errno == EPERM || errno == EROFS)) {
            builtin_error ("permission denied on key \"%s\", ignoring", display_name);
            return EXECUTION_SUCCESS;
        }
        if (errno == ENOENT)
            builtin_error ("cannot stat %s: %s", fspath, strerror (ENOENT));
        else if (errno == EACCES || errno == EPERM || errno == EROFS)
            builtin_error ("permission denied on key \"%s\"", display_name);
        else
            builtin_error ("setting key \"%s\": %s", display_name, strerror (errno));
        return EXECUTION_FAILURE;
    }
    size_t vlen = strlen (value);
    ssize_t w = write (fd, value, vlen);
    int saved = errno;
    close (fd);
    if (w < 0 || (size_t)w != vlen) {
        builtin_error ("setting key \"%s\": %s", display_name,
                       w < 0 ? strerror (saved) : "short write");
        return EXECUTION_FAILURE;
    }
written:
    if (!(flags & BSC_F_QUIET)) {
        if (flags & BSC_F_NAMES_ONLY)
            printf ("%s\n", display_name);
        else if (flags & BSC_F_SHOW_KEYS)
            printf ("%s = %s\n", display_name, value);
        else
            printf ((flags & BSC_F_BINARY) ? "%s" : "%s\n", value);
    }
    return EXECUTION_SUCCESS;
}

/* --- recursive dump (-a) -------------------------------------------- */

static int
bsc_dump_dir (const char *path, int flags)
{
    DIR *d = opendir (path);
    if (!d) {
        if (errno == EACCES) return EXECUTION_SUCCESS; /* skip silently */
        builtin_error ("opendir '%s': %s", path, strerror (errno));
        return EXECUTION_FAILURE;
    }

    int rc = EXECUTION_SUCCESS;
    struct dirent *e;
    while ((e = readdir (d)) != NULL) {
        if (e->d_name[0] == '.' &&
            (e->d_name[1] == '\0' ||
             (e->d_name[1] == '.' && e->d_name[2] == '\0')))
            continue;

        char childpath[BSC_PATH_MAX];
        int n = snprintf (childpath, sizeof childpath, "%s/%s",
                          path, e->d_name);
        if (n < 0 || (size_t)n >= sizeof childpath) continue;

        struct stat st;
        if (lstat (childpath, &st) < 0) continue;

        if (S_ISDIR (st.st_mode)) {
            if (bsc_dump_dir (childpath, flags) != EXECUTION_SUCCESS)
                rc = EXECUTION_FAILURE;
        } else if (S_ISREG (st.st_mode)) {
            char keybuf[BSC_PATH_MAX];
            if (bsc_path_to_key (childpath, keybuf, sizeof keybuf) < 0)
                continue;
            /* Suppress per-key ENOENT/EACCES warnings during dump-all
             * — many entries are write-only. */
            int sub_flags = flags & ~BSC_F_SHOW_KEY_ERROR;
            if (bsc_read_key (keybuf, childpath, sub_flags) != EXECUTION_SUCCESS && !(flags & BSC_F_DUMP_ALL))
                rc = EXECUTION_FAILURE;
        }
    }
    closedir (d);
    return rc;
}

/* --- argv-side single-token apply ----------------------------------- */

static int
bsc_apply_token (char *raw, int flags)
{
    /* RAW = "KEY" or "KEY=VALUE" or "KEY = VALUE" (preload form).  We
     * normalise to: display_name = the dotted KEY portion; value =
     * pointer into RAW past '=' (write mode); fspath = "/proc/sys/.../KEY".
     *
     * RAW is mutated in place (NUL inserted at '='). */
    char *eq = strchr (raw, '=');
    int writing = (flags & BSC_F_WRITE) ? 1 : 0;
    char *value = NULL;

    if (eq) {
        writing = 1;
        *eq = '\0';
        value = eq + 1;
        /* Trim any trailing whitespace from key (preload-file slack). */
        char *k_end = eq;
        while (k_end > raw &&
               (k_end[-1] == ' ' || k_end[-1] == '\t'))
            *--k_end = '\0';
        /* Trim leading whitespace from value. */
        while (*value == ' ' || *value == '\t') value++;
    } else if (writing) {
        builtin_error ("command line(0): invalid syntax, continuing...");
        return EXECUTION_FAILURE;
    }

    if (raw[0] == '\0') {
        builtin_error ("Path is not under " BSC_PROC_SYS "/: " BSC_PROC_SYS "/");
        return EXECUTION_FAILURE;
    }

    /* display_name = the dotted key as supplied (without value). */
    char display_name[BSC_PATH_MAX];
    if (strlen (raw) + 1 > sizeof display_name) {
        builtin_error ("key too long");
        return EXECUTION_FAILURE;
    }
    strcpy (display_name, raw);
    bsc_swap_separators (display_name, '/', '.');

    /* Build /proc/sys/<key-with-slashes>. */
    char fspath[BSC_PATH_MAX];
    int n = snprintf (fspath, sizeof fspath, "%s/%s", BSC_PROC_SYS, raw);
    if (n < 0 || (size_t)n >= sizeof fspath) {
        builtin_error ("key path too long: %s", raw);
        return EXECUTION_FAILURE;
    }
    bsc_swap_separators (fspath + strlen (BSC_PROC_SYS "/"), '.', '/');

    if (writing)
        return bsc_write_key (display_name, fspath, value, flags);
    else
        return bsc_read_key (display_name, fspath, flags);
}

/* --- preload file (-p / --system) ----------------------------------- */

/* Parse a whole file before applying it, as procps reports syntax errors
 * before write errors.  Keep the assignments in their original order. */
struct bsc_line { char *text; struct bsc_line *next; };

static int
bsc_load_file (const char *path, int flags, int optional, int announce,
               struct bsc_line ***tail)
{
    FILE *fp = fopen (path, "re");
    if (!fp) {
        if (optional && errno == ENOENT) return EXECUTION_SUCCESS;
        builtin_error ("cannot open \"%s\": %s", path, strerror (errno));
        return EXECUTION_FAILURE;
    }
    if (announce && !(flags & BSC_F_QUIET)) printf ("* Applying %s ...\n", path);
    char *line = NULL;
    size_t capacity = 0, lineno = 0;
    ssize_t length;
    int rc = EXECUTION_SUCCESS;
    while ((length = getline (&line, &capacity, fp)) >= 0) {
        lineno++;
        while (length > 0 && (line[length-1] == '\n' || line[length-1] == '\r'))
            line[--length] = '\0';
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (!*p || *p == '#' || *p == ';') continue;
        if (!strchr (p, '=')) {
            /* procps-ng warns and carries on; the status is unchanged. */
            builtin_error ("%s(%zu): invalid syntax, continuing...", path, lineno);
            continue;
        }
        struct bsc_line *item = malloc (sizeof *item);
        if (!item || !(item->text = strdup (p))) {
            free (item);
            builtin_error ("out of memory");
            rc = EXECUTION_FAILURE;
            break;
        }
        size_t end = strlen (item->text);
        while (end && (item->text[end-1] == ' ' || item->text[end-1] == '\t'))
            item->text[--end] = '\0';
        item->next = NULL;
        **tail = item;
        *tail = &item->next;
    }
    if (ferror (fp) && errno != EISDIR) { builtin_error ("read '%s': %s", path, strerror (errno)); rc = EXECUTION_FAILURE; }
    free (line);
    fclose (fp);
    return rc;
}

static int
bsc_apply_lines (struct bsc_line *head, int flags)
{
    int rc = EXECUTION_SUCCESS;
    while (head) {
        struct bsc_line *item = head;
        char *p = item->text;
        int line_flags = flags | BSC_F_WRITE | BSC_F_PRELOAD;
        if (*p == '-') { p++; line_flags |= BSC_F_IGNORE_PERM; }
        /* A leading '-' forgives a denied write (bsc_write_key); any other
         * failure on the line still counts, as in procps-ng. */
        if (bsc_apply_token (p, line_flags) != EXECUTION_SUCCESS)
            rc = EXECUTION_FAILURE;
        head = item->next;
        free (item->text);
        free (item);
    }
    return rc;
}

struct bsc_config { char *name; char *path; };

static int
bsc_cmp_config (const void *a, const void *b)
{
    return strcmp (((const struct bsc_config *)a)->name,
                   ((const struct bsc_config *)b)->name);
}

/* Select the first occurrence of each basename in priority order, then
 * apply the selected files in global lexical basename order. */
static int
bsc_load_system (int flags)
{
    static const char *dirs[] = { "/etc/sysctl.d", "/run/sysctl.d",
        "/usr/local/lib/sysctl.d", "/usr/lib/sysctl.d", "/lib/sysctl.d", NULL };
    struct bsc_config *files = NULL;
    size_t n = 0, cap = 0;
    int rc = EXECUTION_SUCCESS;
    struct bsc_line *head = NULL, **tail = &head;
    for (int i = 0; dirs[i]; i++) {
        DIR *d = opendir (dirs[i]);
        if (!d) {
            if (errno != ENOENT) { builtin_error ("opendir '%s': %s", dirs[i], strerror (errno)); rc = EXECUTION_FAILURE; }
            continue;
        }
        struct dirent *e;
        while ((e = readdir (d))) {
            size_t len = strlen (e->d_name), j;
            if (len < 5 || strcmp (e->d_name + len - 5, ".conf")) continue;
            for (j = 0; j < n; j++) if (!strcmp (files[j].name, e->d_name)) break;
            if (j != n) continue;
            char path[BSC_PATH_MAX];
            int pn = snprintf (path, sizeof path, "%s/%s", dirs[i], e->d_name);
            if (pn < 0 || (size_t)pn >= sizeof path) { rc = EXECUTION_FAILURE; continue; }
            if (n == cap) {
                size_t newcap = cap ? cap * 2 : 16;
                struct bsc_config *tmp = realloc (files, newcap * sizeof *tmp);
                if (!tmp) { rc = EXECUTION_FAILURE; break; }
                files = tmp; cap = newcap;
            }
            files[n].name = strdup (e->d_name);
            files[n].path = strdup (path);
            if (!files[n].name || !files[n].path) {
                free (files[n].name); free (files[n].path); rc = EXECUTION_FAILURE; break;
            }
            n++;
        }
        closedir (d);
    }
    if (n > 1) qsort (files, n, sizeof *files, bsc_cmp_config);
    for (size_t i = 0; i < n; i++) {
        if (bsc_load_file (files[i].path, flags, 0, 1, &tail) != EXECUTION_SUCCESS) rc = EXECUTION_FAILURE;
        free (files[i].name); free (files[i].path);
    }
    free (files);
    struct stat st;
    if (stat ("/etc/sysctl.conf", &st) == 0 && S_ISREG (st.st_mode) &&
        bsc_load_file ("/etc/sysctl.conf", flags, 1, 1, &tail) != EXECUTION_SUCCESS) rc = EXECUTION_FAILURE;
    if (bsc_apply_lines (head, flags & ~BSC_F_SHOW_KEY_ERROR) != EXECUTION_SUCCESS) rc = EXECUTION_FAILURE;
    return rc;
}

/* --- builtin entry point -------------------------------------------- */

static void
bsc_usage (FILE *out)
{
    static const char *const text[] = {
        "",
        "Usage:",
        " sysctl [options] [variable[=value] ...]",
        "",
        "Options:",
        "  -a, --all            show every variable that can be read (also -A and -X)",
        "      --deprecated     leave no variable out of that",
        "      --dry-run        say what would be set, and set nothing",
        "  -b, --binary         print values alone, without line ends",
        "  -e, --ignore         do not complain about unknown variables",
        "  -N, --names          print names alone",
        "  -n, --values         print values alone",
        "  -p, --load[=FILE]    set what FILE says, /etc/sysctl.conf if none (also -f)",
        "      --system         set what all the system's configuration files say",
        "  -r, --pattern EXPR   only variables whose name matches this expression",
        "  -q, --quiet          do not print what was set",
        "  -w, --write          all operands are VARIABLE=VALUE",
        "  -o, -x               accepted, without effect",
        "",
        " -h, --help     print this and end (also -d)",
        " -V, --version  print the version and end", NULL };
    fflush (stdout);
    for (const char *const *l = text; *l; l++) fprintf (out, "%s\n", *l);
}

static int bsc_run (WORD_LIST *list, int flags, const char *load_first);

int
sysctl_builtin (WORD_LIST *list)
{
    enum { OPT_SYSTEM = BOS_OPT_FIRST, OPT_DRY_RUN, OPT_DEPRECATED };
    static const struct bos_longopt longopts[] = {
        { "all", BOS_NO_ARG, 'a' }, { "deprecated", BOS_NO_ARG, OPT_DEPRECATED },
        { "dry-run", BOS_NO_ARG, OPT_DRY_RUN }, { "binary", BOS_NO_ARG, 'b' },
        { "ignore", BOS_NO_ARG, 'e' }, { "names", BOS_NO_ARG, 'N' },
        { "values", BOS_NO_ARG, 'n' }, { "load", BOS_OPT_ARG, 'p' },
        { "quiet", BOS_NO_ARG, 'q' }, { "write", BOS_NO_ARG, 'w' },
        { "system", BOS_NO_ARG, OPT_SYSTEM }, { "pattern", BOS_REQ_ARG, 'r' },
        { "help", BOS_NO_ARG, 'h' }, { "version", BOS_NO_ARG, 'V' }, { NULL, 0, 0 }
    };
    /* Defaults match procps-ng: show keys + warn on unknown. */
    int flags = BSC_F_SHOW_KEYS | BSC_F_SHOW_KEY_ERROR, c, rc;
    const char *load_first = NULL;   /* --load=FILE */
    WORD_LIST *operands = NULL;
    bos_getopt g;

    bsc_pattern = NULL;   /* reset -r/--pattern from any prior invocation */
    bos_getopt_init (&g, "sysctl", "abdefhnNopqr:wxAVX", longopts, list);
    g.no_hint = 1;
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c) {
        case 'a': case 'A': case 'X': flags |= BSC_F_DUMP_ALL; break;
        case 'b': flags = (flags & ~BSC_F_SHOW_KEYS) | BSC_F_BINARY; break;
        case 'e': flags &= ~BSC_F_SHOW_KEY_ERROR; break;
        case 'n': flags &= ~BSC_F_SHOW_KEYS; break;
        case 'N': flags |= BSC_F_NAMES_ONLY; break;
        case 'p': case 'f': flags |= BSC_F_PRELOAD; if (g.optarg) load_first = g.optarg; break;
        case 'q': flags |= BSC_F_QUIET; break;
        case 'r': bsc_pattern = g.optarg; break;
        case 'w': flags |= BSC_F_WRITE; break;
        case 'o': case 'x': case OPT_DEPRECATED: break;
        case OPT_SYSTEM: flags |= BSC_F_SYSTEM; break;
        case OPT_DRY_RUN: flags |= BSC_F_DRY_RUN; break;
        case 'V': puts ("sysctl from procps-ng 4.0.4"); rc = EXECUTION_SUCCESS; goto done;
        case 'h': case 'd': bsc_usage (stdout); rc = EXECUTION_SUCCESS; goto done;
        default: bsc_usage (stderr); rc = EXECUTION_SUCCESS; goto done;   /* procps' status */
        }
    if (!list) {
        bsc_usage (stderr);
        return EXECUTION_FAILURE;
    }
    for (int i = g.noperands - 1; i >= 0; i--)
        operands = make_word_list (make_word (g.operands[i]), operands);
    rc = bsc_run (operands, flags, load_first);
    if (operands) dispose_words (operands);
done:
    bos_getopt_free (&g);
    return rc;
}

static int
bsc_run (WORD_LIST *list, int flags, const char *load_first)
{
    /* Phase 2: dispatch. */
    if (flags & BSC_F_SYSTEM)
        return bsc_load_system (flags);

    if (flags & BSC_F_PRELOAD) {
        struct bsc_line *head = NULL, **tail = &head;
        int rc = EXECUTION_SUCCESS;
        if (load_first &&
            bsc_load_file (load_first, flags, 0, 0, &tail) != EXECUTION_SUCCESS)
            rc = EXECUTION_FAILURE;
        if (!list && !load_first) {
            if (bsc_load_file ("/etc/sysctl.conf", flags, 0, 0, &tail) != EXECUTION_SUCCESS)
                rc = EXECUTION_FAILURE;
        }
        while (list) {
            if (strcmp (list->word->word, "-p") &&
                bsc_load_file (list->word->word, flags, 0, 0, &tail) != EXECUTION_SUCCESS)
                rc = EXECUTION_FAILURE;
            list = list->next;
        }
        if (bsc_apply_lines (head, flags) != EXECUTION_SUCCESS) rc = EXECUTION_FAILURE;
        return rc;
    }

    if (flags & BSC_F_DUMP_ALL) {
        return bsc_dump_dir (BSC_PROC_SYS, flags);
    }

    if (!list) {
        builtin_error ("no variables specified");
        fprintf (stderr, "Try `sysctl --help' for more information.\n");
        return EXECUTION_FAILURE;
    }

    /* Per-token apply (read or write). */
    int rc = EXECUTION_SUCCESS;
    while (list) {
        /* Apply needs a writable copy: bsc_apply_token mutates buf. */
        const char *src = list->word->word;
        size_t L = strlen (src);
        if (L + 1 > BSC_PATH_MAX) {
            builtin_error ("token too long: %.40s...", src);
            rc = EXECUTION_FAILURE;
            list = list->next;
            continue;
        }
        char buf[BSC_PATH_MAX];
        memcpy (buf, src, L + 1);
        if (bsc_apply_token (buf, flags) != EXECUTION_SUCCESS)
            rc = EXECUTION_FAILURE;
        list = list->next;
    }
    return rc;
}

char *sysctl_doc[] = {
    "Read and write kernel parameters via /proc/sys.",
    "",
    "    sysctl KEY [KEY ...]            # read",
    "    sysctl [-w] KEY=VALUE [...]     # write",
    "    sysctl -a                       # dump all readable keys",
    "    sysctl -p [FILE ...]            # load sysctl.conf-shape file",
    "    sysctl --system                 # load standard locations",
    "",
    "Flags: -n/--values value-only, -N/--names names-only,",
    "       -r/--pattern EXPR filter keys by regex, -e ignore unknown,",
    "       -q quiet on write, -b/--binary value-only without newlines.",
    "",
    "KEY syntax: dotted (kernel.ostype) — internally mapped onto",
    "/proc/sys/kernel/ostype.  sysctl(2) the syscall was removed in",
    "Linux 5.5; this builtin uses plain file I/O.",
    (char *)NULL
};

struct builtin sysctl_struct = {
    "sysctl",
    sysctl_builtin,
    BUILTIN_ENABLED,
    sysctl_doc,
    "sysctl [-beNnq] [-r PATTERN] {-a | -p [FILE]... | --system | [-w] KEY[=VAL]...}",
    0
};
