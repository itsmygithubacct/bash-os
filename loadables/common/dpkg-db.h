/* SPDX-License-Identifier: MIT */
/* dpkg-db.h: the package database of Debian: its status and available files,
   the lists of the files of each package, diversions, version numbers, and
   the formats of dpkg-query --show. For programs that run in a process of
   their own (run-apart.h): an error ends it. Written for bash-os from
   deb-control(5), deb-version(7), dpkg-query(1) and the observed behaviour of
   dpkg 1.22. */
#ifndef BASHOS_DPKG_DB_H
#define BASHOS_DPKG_DB_H

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <limits.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <linux/fiemap.h>
#include <linux/fs.h>
#include "closed-stdout.h"
#include "exported-env.h"
#include "runtime.h"

#if defined (__x86_64__) && !defined (__ILP32__)
#  define DP_NATIVE "amd64"
#elif defined (__x86_64__)
#  define DP_NATIVE "x32"
#elif defined (__i386__)
#  define DP_NATIVE "i386"
#elif defined (__aarch64__)
#  define DP_NATIVE "arm64"
#elif defined (__arm__)
#  define DP_NATIVE "armhf"
#elif defined (__riscv) && __riscv_xlen == 64
#  define DP_NATIVE "riscv64"
#elif defined (__powerpc64__)
#  define DP_NATIVE "ppc64el"
#elif defined (__s390x__)
#  define DP_NATIVE "s390x"
#elif defined (__loongarch64)
#  define DP_NATIVE "loong64"
#else
#  define DP_NATIVE "unknown"
#endif

/* What a program of dpkg keeps while it runs: dp_begin sets it back. */
BOS_STATE const char *dp_program, *dp_hint;
BOS_STATE int dp_warnings;              /* how many there were */
BOS_STATE int dp_in_order;              /* standard output comes before the messages that follow it */
BOS_STATE void (*dp_at_end) (void);     /* what is left to do before the program ends, or NULL */
/* Who takes the text of an error instead, or NULL. It does not return when it
   has a place to go on from. */
BOS_STATE void (*dp_catch) (const char *text);

struct dp_version { unsigned long epoch; const char *version, *revision; };

enum { DP_UNKNOWN, DP_INSTALL, DP_HOLD, DP_DEINSTALL, DP_PURGE };
enum { DP_NOT_INSTALLED, DP_CONFIG_FILES, DP_HALF_INSTALLED, DP_UNPACKED, DP_HALF_CONFIGURED,
       DP_TRIGGERS_AWAITED, DP_TRIGGERS_PENDING, DP_INSTALLED };

/* The known fields, in the order in which an entry is written. */
enum dp_id { DF_PACKAGE, DF_ESSENTIAL, DF_PROTECTED, DF_STATUS, DF_PRIORITY, DF_SECTION, DF_SIZE_INSTALLED,
    DF_ORIGIN, DF_MAINTAINER, DF_BUGS, DF_ARCH, DF_MULTI, DF_SOURCE, DF_VERSION, DF_CONFIG_VERSION, DF_REPLACES,
    DF_PROVIDES, DF_DEPENDS, DF_PRE_DEPENDS, DF_RECOMMENDS, DF_SUGGESTS, DF_BREAKS, DF_CONFLICTS, DF_ENHANCES,
    DF_CONFFILES, DF_FILENAME, DF_SIZE, DF_MD5SUM, DF_MSDOS, DF_DESCRIPTION, DF_PENDING, DF_AWAITED, DF_KNOWN,
    DF_REVISION = DF_KNOWN };

enum { DK_NAME, DK_YES, DK_STATUS, DK_PRIORITY, DK_TEXT, DK_ARCH, DK_MULTI, DK_VERSION, DK_CONFIG_VERSION,
    DK_RELATIONS, DK_ALTERNATIVES, DK_CONFFILES, DK_ARCHIVE, DK_PENDING, DK_AWAITED, DK_REVISION };

struct dp_known { const char *name; int kind; };

struct dp_extra { const char *name, *value; struct dp_extra *next; };

/* One entry of a database. */
struct dp_pkg {
    struct dp_set *set;
    int want, eflag, state;
    int updated;                        /* the entry comes from updates/ */
    const char *value[DF_KNOWN];        /* as it is written, or NULL */
    struct dp_extra *extra;
    struct dp_version version;
    char **files;                       /* of the package, once read */
    size_t nfiles;
    unsigned long long disk;            /* where the list of them is */
    size_t order;                       /* the place in its set as read */
    int entry;                          /* there was an entry, no reference */
    struct dp_pkg *avail;               /* what is known as available */
    void *own;                          /* for the program */
};

/* All packages of one name. Those without an entry are only referred to. */
struct dp_set {
    const char *name;
    struct dp_pkg **pkgs;
    size_t count, bin, order;
    struct dp_set *next;
};

enum { DP_SETS = 65521 };               /* as many as dpkg has: the order shows */

struct dp_db {
    const char *dir;                    /* the directory of all databases */
    int available;                      /* it is the one of what is available */
    int single;                         /* the control file of one package */
    int fd;                             /* it comes from there, if not 0 */
    struct dp_set *bin[DP_SETS];
    struct dp_set **sets;               /* by name, after dp_sort */
    size_t nsets;
};

struct dp_buffer { char *text; size_t size, room; };

struct dp_interest { const char *path, *pkg; };
BOS_STATE struct dp_interest *dp_interests;
BOS_STATE size_t dp_ninterests;

struct dp_diversion { char *from, *to, *pkg; };     /* pkg ":": a local one */
BOS_STATE struct dp_diversion *dp_diversions;
BOS_STATE size_t dp_ndiversions;

struct dp_format { char *text; int field, width; struct dp_format *next; };

BOS_STATE const char *const dp_wants[5], *const dp_states[8], *const dp_priorities[6];
BOS_STATE const struct dp_known dp_known[DF_KNOWN];

/* messages, and the end of the program */
BOS_SHARED void dp_end (int status) __attribute__ ((noreturn));
BOS_SHARED void dp_say (const char *kind, const char *format, ...) __attribute__ ((format (printf, 2, 3)));
BOS_SHARED void dp_tell (const char *format, ...) __attribute__ ((format (printf, 1, 2)));
BOS_SHARED void dp_notice (const char *format, ...) __attribute__ ((format (printf, 1, 2)));
BOS_SHARED void dp_warning (const char *format, ...) __attribute__ ((format (printf, 1, 2)));
BOS_SHARED void dp_error (const char *format, ...) __attribute__ ((format (printf, 1, 2), noreturn));
BOS_SHARED void dp_fatal (const char *format, ...) __attribute__ ((format (printf, 1, 2), noreturn));
BOS_SHARED void dp_usage (const char *format, ...) __attribute__ ((format (printf, 1, 2), noreturn));
BOS_SHARED void dp_exit (int status) __attribute__ ((noreturn));
BOS_SHARED void dp_begin (const char *program, int pipe_ignored);

/* texts and files */
BOS_SHARED char *dp_text (const char *format, ...) __attribute__ ((format (printf, 1, 2)));
BOS_SHARED char *dp_read_all (int fd, size_t *size);
BOS_SHARED char *dp_read_file (const char *path, size_t *size);
BOS_SHARED char *dp_next_line (char **text);
BOS_SHARED const char *dp_folder (const char *path);
BOS_SHARED void dp_add (struct dp_buffer *b, const char *s, size_t n);
BOS_SHARED void dp_adds (struct dp_buffer *b, const char *s);
BOS_SHARED char *dp_skip (char *s);
BOS_SHARED char *dp_lower (char *s);

/* names and versions */
BOS_SHARED const char *dp_format_version (const char *s, long *major, long *minor);
BOS_SHARED const char *dp_bad_name (const char *s);
BOS_SHARED const char *dp_bad_arch (const char *s);
BOS_SHARED const char *dp_spec_name (const char *spec);
BOS_SHARED const char *dp_parse_version (char *s, struct dp_version *v, int *hard);
BOS_SHARED char *dp_version_text (const struct dp_version *v);
BOS_SHARED int dp_compare (const struct dp_version *a, const struct dp_version *b);

/* the database */
BOS_SHARED struct dp_db *dp_open (const char *dir, int available);
BOS_SHARED int dp_load (struct dp_db *db, const char *path, int updated);
BOS_SHARED void dp_join (struct dp_db *db, const struct dp_db *available);
BOS_SHARED void dp_sort (struct dp_db *db);
BOS_SHARED struct dp_pkg *dp_read_control (const char *path);
BOS_SHARED struct dp_pkg *dp_read_control_from (const char *path, int fd);
BOS_SHARED void dp_write (const struct dp_pkg *p, FILE *out);
BOS_SHARED struct dp_set *dp_find_set (struct dp_db *db, const char *name, int make);
BOS_SHARED struct dp_pkg *dp_add_pkg (struct dp_set *set, struct dp_pkg *p);
BOS_SHARED struct dp_pkg *dp_look_up (struct dp_db *db, const char *spec, const char **why);
BOS_SHARED struct dp_pkg *dp_find (struct dp_db *db, const char *spec, const char *option);
BOS_SHARED int dp_cmp_names (const void *a, const void *b);

/* a package */
BOS_SHARED const char *dp_arch (const struct dp_pkg *p);
BOS_SHARED int dp_foreign (const char *arch);
BOS_SHARED int dp_same (const struct dp_pkg *p);
BOS_SHARED const char *dp_name (const struct dp_pkg *p);
BOS_SHARED const char *dp_info_path (const struct dp_db *db, const struct dp_pkg *p, const char *kind);
BOS_SHARED const char *dp_path (const char *name);
BOS_SHARED void dp_load_files (const struct dp_db *db, struct dp_pkg *p);
BOS_SHARED struct dp_pkg **dp_load_all_files (const struct dp_db *db, size_t *count, int by_name);
BOS_SHARED void dp_load_diversions (const struct dp_db *db);
BOS_SHARED void dp_load_interests (struct dp_db *db);

/* formats of --show */
BOS_SHARED struct dp_format *dp_parse_format (const char *s, const char **why);
BOS_SHARED void dp_show (const struct dp_db *db, struct dp_pkg *p, const struct dp_format *f, FILE *out);
BOS_SHARED const char *dp_synopsis (const struct dp_pkg *p);
BOS_SHARED const char *dp_abbreviation (const struct dp_pkg *p);

/* For every path of a database: a call of its own would cost time. */
static inline uint32_t
dp_hash (const char *s)
{
    uint32_t h = 2166136261u;
    while (*s)
        h = (h ^ (uint32_t) (signed char) *s++) * 16777619u;
    return h;
}

#ifdef BOS_BODIES
#define DP_HINT "Use --help for help about querying packages."
BOS_STATE const char *dp_program = "dpkg", *dp_hint = DP_HINT;
static int dp_info_format;              /* of the info directory plus one, once known */

BOS_SHARED void
dp_end (int status)
{
    if (dp_at_end)
        dp_at_end ();
    _exit (status);
}

/* ---- messages ---- */

/* The message FORMAT in the manner of dpkg on OUT: KIND is empty, "hint",
   "warning" or "error". */
static void
dp_vsay_to (FILE *out, const char *kind, const char *format, va_list args)
{
    const char *mode = bos_exported ("DPKG_COLORS");
    int color = mode && !strcmp (mode, "always") ? 1 : mode && !strcmp (mode, "never") ? 0 : isatty (fileno (out));

    fprintf (out, color ? "\033[1m%s:\033[0m " : "%s: ", dp_program);
    if (*kind)
        fprintf (out, color ? *kind == 'e' ? "\033[1;31m%s:\033[0m " : *kind == 'h' ? "\033[1;34m%s:\033[0m "
                 : "\033[1;33m%s:\033[0m " : "%s: ", kind);
    char *text;                         /* a zero byte ends it */
    if (vasprintf (&text, format, args) < 0)
        text = "cannot allocate memory";
    fprintf (out, "%s\n", text);
}

static void
dp_vsay (const char *kind, const char *format, va_list args)
{
    if (dp_in_order)
        fflush (stdout);
    dp_vsay_to (stderr, kind, format, args);
}

/* On standard output, as dpkg does with hints. */
BOS_SHARED void
dp_say (const char *kind, const char *format, ...)
{
    va_list args;
    va_start (args, format);
    dp_vsay_to (stdout, kind, format, args);
    va_end (args);
}

/* The same without a KIND. */
BOS_SHARED void
dp_tell (const char *format, ...)
{
    va_list args;
    va_start (args, format);
    dp_vsay_to (stdout, "", format, args);
    va_end (args);
}

BOS_SHARED void
dp_notice (const char *format, ...)
{
    va_list args;
    va_start (args, format);
    dp_vsay ("", format, args);
    va_end (args);
}

BOS_SHARED void
dp_warning (const char *format, ...)
{
    dp_warnings++;
    va_list args;
    va_start (args, format);
    dp_vsay ("warning", format, args);
    va_end (args);
}

/* End with an error. */
BOS_SHARED void
dp_error (const char *format, ...)
{
    va_list args;
    if (dp_catch) {
        char *text;
        va_start (args, format);
        if (vasprintf (&text, format, args) < 0)
            text = "cannot allocate memory";
        va_end (args);
        dp_catch (text);
    }
    va_start (args, format);
    dp_vsay ("error", format, args);
    va_end (args);
    fflush (stdout);
    dp_end (2);
}

/* The same for the files that no action can do without. */
BOS_SHARED void
dp_fatal (const char *format, ...)
{
    char *text;
    va_list args;
    va_start (args, format);
    if (vasprintf (&text, format, args) < 0)
        text = "cannot allocate memory";
    va_end (args);
    dp_notice ("unrecoverable fatal error, aborting:\n %s", text);
    fflush (stdout);
    dp_end (2);
}

/* The same for a wrong command line. */
BOS_SHARED void
dp_usage (const char *format, ...)
{
    va_list args;
    va_start (args, format);
    dp_vsay ("error", format, args);
    va_end (args);
    fprintf (stderr, "\n%s\n", dp_hint);
    _exit (2);
}

/* Write out what is left, then end. */
BOS_SHARED void
dp_exit (int status)
{
    if (fflush (stdout) || ferror (stdout))
        dp_error ("error writing to '<standard output>': %s", strerror (errno));
    dp_end (status);
}

BOS_SHARED char *
dp_text (const char *format, ...)
{
    char *s;
    va_list args;
    va_start (args, format);
    if (vasprintf (&s, format, args) < 0)
        dp_error ("cannot allocate memory");
    va_end (args);
    return s;
}

/* At the start of a program of dpkg in its own process, before it sets any of
   the state above: the process can be the copy of another one, as that of
   dpkg-deb is for dpkg. Standard output goes out in blocks when it is no
   terminal, and a closed pipe ends the program unless SIGPIPE was ignored
   before. */
BOS_SHARED void
dp_begin (const char *program, int pipe_ignored)
{
    extern void bashos_stdout_begin (const char *) __attribute__ ((weak));

    dp_program = program;
    dp_hint = DP_HINT;
    dp_warnings = dp_in_order = dp_info_format = 0;
    dp_at_end = NULL;
    dp_catch = NULL;
    dp_interests = NULL;
    dp_diversions = NULL;
    dp_ninterests = dp_ndiversions = 0;
    if (!pipe_ignored)
        signal (SIGPIPE, SIG_DFL);
    bos_hold_stdout ();
    if (bashos_stdout_begin)
        bashos_stdout_begin (program);
}

/* All that comes from FD, with a NUL after it; NULL if it cannot be read. */
BOS_SHARED char *
dp_read_all (int fd, size_t *size)
{
    size_t n = 0, room = 65536;
    struct stat st;
    ssize_t got;

    if (!fstat (fd, &st) && S_ISREG (st.st_mode) && st.st_size > 0)
        room = (size_t) st.st_size + 2;
    char *text = xmalloc (room);
    while ((got = read (fd, text + n, room - n - 1)) > 0)
        if ((n += (size_t) got) + 1 >= room)
            text = xrealloc (text, room *= 2);
    if (got < 0) {
        free (text);
        return NULL;
    }
    text[n] = '\0';
    if (size)
        *size = n;
    return text;
}

/* The whole of file PATH with a NUL after it; NULL if it is not there. */
BOS_SHARED char *
dp_read_file (const char *path, size_t *size)
{
    int fd = open (path, O_RDONLY | O_CLOEXEC);

    if (fd < 0)
        return NULL;
    char *text = dp_read_all (fd, size);
    int e = errno;
    close (fd);
    errno = e;
    return text;
}

/* Cut the next line off *TEXT. NULL if it has no end, or if it is longer than
   dpkg allows. */
BOS_SHARED char *
dp_next_line (char **text)
{
    char *line = *text;
    size_t n = strcspn (line, "\n");

    if (!line[n] || n > 1022)
        return NULL;
    line[n] = '\0';
    *text = line + n + 1;
    return line;
}

/* The folder PATH as it is named in messages: from the root, without links. */
BOS_SHARED const char *
dp_folder (const char *path)
{
    char *full = realpath (path, NULL), *here;

    if (full || *path == '/' || !*path)
        return full ? full : savestring (path);
    here = getcwd (NULL, 0);
    return here ? dp_text ("%s/%s", here, path) : savestring (path);
}

/* ---- the formats of packages ---- */

/* A version MAJOR.MINOR at S, up to a newline; NULL, or what is wrong. */
BOS_SHARED const char *
dp_format_version (const char *s, long *major, long *minor)
{
    char *end;
    if (!isdigit ((unsigned char) *s))
        return "format version with empty major component";
    errno = 0;
    *major = strtol (s, &end, 10);
    if (errno || *major > INT_MAX)
        return "format version with too big major component";
    if (*end != '.')
        return "format version has no dot";
    s = end + 1;
    if (!isdigit ((unsigned char) *s))
        return "format version with empty minor component";
    *minor = strtol (s, &end, 10);
    if (errno || *minor > INT_MAX)
        return "format version with too big minor component";
    if (*end && *end != '\n')
        return "format version followed by junk";
    return NULL;
}

/* ---- names ---- */

/* What is wrong with the package name S, or NULL. */
BOS_SHARED const char *
dp_bad_name (const char *s)
{
    static char text[96];

    if (!*s)
        return "may not be empty string";
    if (!isascii ((unsigned char) *s) || !isalnum ((unsigned char) *s))
        return "must start with an alphanumeric character";
    for (; *s; s++)
        if (!(isascii ((unsigned char) *s) && isalnum ((unsigned char) *s)) && !strchr ("-+._", *s)) {
            snprintf (text, sizeof text, "character '%c' not allowed (only letters, digits and characters '-+._')", *s);
            return text;
        }
    return NULL;
}

BOS_SHARED const char *
dp_bad_arch (const char *s)
{
    static char text[96];

    if (!*s)
        return "may not be empty string";
    if (!isascii ((unsigned char) *s) || !isalnum ((unsigned char) *s))
        return "must start with an alphanumeric";
    for (; *s; s++)
        if (!(isascii ((unsigned char) *s) && isalnum ((unsigned char) *s)) && *s != '-') {
            snprintf (text, sizeof text, "character '%c' not allowed (only letters, digits and characters '-')", *s);
            return text;
        }
    return NULL;
}

BOS_SHARED char *
dp_lower (char *s)
{
    for (char *p = s; *p; p++)
        if (*p >= 'A' && *p <= 'Z')
            *p += 'a' - 'A';
    return s;
}

/* ---- versions ---- */

/* Take S apart, which is changed. NULL if it is right; else what is wrong,
   and *HARD is set if it cannot be used at all. */
BOS_SHARED const char *
dp_parse_version (char *s, struct dp_version *v, int *hard)
{
    char *colon, *hyphen, *end;

    *hard = 1;
    v->epoch = 0;
    v->version = v->revision = "";
    while (isspace ((unsigned char) *s))
        s++;
    for (end = s + strlen (s); end > s && isspace ((unsigned char) end[-1]);)
        *--end = '\0';
    if (!*s)
        return "version string is empty";
    for (char *p = s; *p; p++)
        if (isspace ((unsigned char) *p))
            return "version string has embedded spaces";
    if ((colon = strchr (s, ':'))) {
        *colon = '\0';
        errno = 0;
        long epoch = strtol (s, &end, 10);
        if (end == s)
            return "epoch in version is empty";
        if (*end)
            return "epoch in version is not number";
        if (epoch < 0)
            return "epoch in version is negative";
        if (epoch > INT_MAX || errno)
            return "epoch in version is too big";
        if (!colon[1])
            return "nothing after colon in version number";
        s = colon + 1;
        v->epoch = (unsigned long) epoch;
    }
    v->version = s;
    if ((hyphen = strrchr (s, '-'))) {
        *hyphen = '\0';
        v->revision = hyphen + 1;
        if (!*v->revision)
            return "revision number is empty";
    }
    if (!*s)
        return "version number is empty";
    *hard = 0;
    if (!isdigit ((unsigned char) *s))
        return "version number does not start with digit";
    for (; *s; s++)
        if (!(isascii ((unsigned char) *s) && isalnum ((unsigned char) *s)) && !strchr (".-+~:", *s))
            return "invalid character in version number";
    for (const char *p = v->revision; *p; p++)
        if (!(isascii ((unsigned char) *p) && isalnum ((unsigned char) *p)) && !strchr (".+~", *p))
            return "invalid character in revision number";
    return NULL;
}

BOS_SHARED char *
dp_version_text (const struct dp_version *v)
{
    char epoch[32] = "";

    if (v->epoch)
        snprintf (epoch, sizeof epoch, "%lu:", v->epoch);
    return dp_text ("%s%s%s%s", epoch, v->version, *v->revision ? "-" : "", v->revision);
}

static int
dp_rank (int c)
{
    return !c || isdigit (c) ? 0 : isalpha (c) ? c : c == '~' ? -1 : c + 256;
}

/* Compare as deb-version(7) says: in turns a part without digits, where ~ is
   before everything and letters are before the rest, and a number. */
static int
dp_compare_part (const char *a, const char *b)
{
    while (*a || *b) {
        int first = 0;
        while ((*a && !isdigit ((unsigned char) *a)) || (*b && !isdigit ((unsigned char) *b))) {
            int x = dp_rank ((unsigned char) *a), y = dp_rank ((unsigned char) *b);
            if (x != y)
                return x < y ? -1 : 1;
            a++;
            b++;
        }
        while (*a == '0')
            a++;
        while (*b == '0')
            b++;
        for (; isdigit ((unsigned char) *a) && isdigit ((unsigned char) *b); a++, b++)
            if (!first)
                first = *a - *b;
        if (isdigit ((unsigned char) *a))
            return 1;
        if (isdigit ((unsigned char) *b))
            return -1;
        if (first)
            return first < 0 ? -1 : 1;
    }
    return 0;
}

BOS_SHARED int
dp_compare (const struct dp_version *a, const struct dp_version *b)
{
    int r = a->epoch != b->epoch ? a->epoch < b->epoch ? -1 : 1 : dp_compare_part (a->version, b->version);
    return r ? r : dp_compare_part (a->revision, b->revision);
}

/* ---- packages ---- */

BOS_STATE const char *const dp_wants[5] = { "unknown", "install", "hold", "deinstall", "purge" };
static const char *const dp_eflags[] = { "ok", "reinstreq" };
BOS_STATE const char *const dp_states[8] = { "not-installed", "config-files", "half-installed", "unpacked",
    "half-configured", "triggers-awaited", "triggers-pending", "installed" };
BOS_STATE const char *const dp_priorities[6] = { "required", "important", "standard", "optional", "extra",
    "unknown" };

BOS_STATE const struct dp_known dp_known[DF_KNOWN] = {
    { "Package", DK_NAME }, { "Essential", DK_YES }, { "Protected", DK_YES }, { "Status", DK_STATUS },
    { "Priority", DK_PRIORITY }, { "Section", DK_TEXT }, { "Installed-Size", DK_TEXT }, { "Origin", DK_TEXT },
    { "Maintainer", DK_TEXT }, { "Bugs", DK_TEXT }, { "Architecture", DK_ARCH }, { "Multi-Arch", DK_MULTI },
    { "Source", DK_TEXT }, { "Version", DK_VERSION }, { "Config-Version", DK_CONFIG_VERSION },
    { "Replaces", DK_RELATIONS }, { "Provides", DK_RELATIONS }, { "Depends", DK_ALTERNATIVES },
    { "Pre-Depends", DK_ALTERNATIVES }, { "Recommends", DK_ALTERNATIVES }, { "Suggests", DK_ALTERNATIVES },
    { "Breaks", DK_RELATIONS }, { "Conflicts", DK_RELATIONS }, { "Enhances", DK_ALTERNATIVES },
    { "Conffiles", DK_CONFFILES }, { "Filename", DK_ARCHIVE }, { "Size", DK_ARCHIVE }, { "MD5sum", DK_ARCHIVE },
    { "MSDOS-Filename", DK_ARCHIVE }, { "Description", DK_TEXT }, { "Triggers-Pending", DK_PENDING },
    { "Triggers-Awaited", DK_AWAITED }
};

/* Names that fields had once. */
static const struct { const char *name; int id; } dp_old[] = {
    { "Recommended", DF_RECOMMENDS }, { "Optional", DF_SUGGESTS }, { "Class", DF_PRIORITY },
    { "Revision", DF_REVISION }, { "Package-Revision", DF_REVISION }, { "Package_Revision", DF_REVISION }
};

BOS_SHARED struct dp_set *
dp_find_set (struct dp_db *db, const char *name, int make)
{
    size_t bin = dp_hash (name) % DP_SETS;
    struct dp_set **at = &db->bin[bin];

    for (; *at; at = &(*at)->next)
        if (!strcmp ((*at)->name, name))
            return *at;
    if (!make)
        return NULL;
    struct dp_set *set = xmalloc (sizeof *set);
    *set = (struct dp_set) { .name = savestring (name), .bin = bin, .order = db->nsets++ };
    return *at = set;
}

BOS_SHARED const char *
dp_arch (const struct dp_pkg *p)
{
    return p->value[DF_ARCH] ? p->value[DF_ARCH] : "";
}

BOS_SHARED int
dp_foreign (const char *arch)
{
    return *arch && strcmp (arch, DP_NATIVE) && strcmp (arch, "all");
}

BOS_SHARED int
dp_same (const struct dp_pkg *p)
{
    return p->value[DF_MULTI] && !strcmp (p->value[DF_MULTI], "same");
}

/* The name of P, with its architecture where that is needed to know which
   one it is. */
BOS_SHARED const char *
dp_name (const struct dp_pkg *p)
{
    if (!dp_same (p) && !dp_foreign (dp_arch (p)))
        return p->set->name;
    return *dp_arch (p) ? dp_text ("%s:%s", p->set->name, dp_arch (p)) : p->set->name;
}

/* Put P, or one without an entry, into SET. */
BOS_SHARED struct dp_pkg *
dp_add_pkg (struct dp_set *set, struct dp_pkg *p)
{
    if (!p) {
        p = xmalloc (sizeof *p);
        *p = (struct dp_pkg) { .set = set };
    }
    p->order = set->count;
    set->pkgs = xrealloc (set->pkgs, (set->count + 1) * sizeof *set->pkgs);
    return set->pkgs[set->count++] = p;
}

static int
dp_cmp_pkgs (const void *a, const void *b)
{
    return strcmp (dp_arch (*(struct dp_pkg *const *) a), dp_arch (*(struct dp_pkg *const *) b));
}

static int
dp_cmp_sets (const void *a, const void *b)
{
    return strcmp ((*(struct dp_set *const *) a)->name, (*(struct dp_set *const *) b)->name);
}

BOS_SHARED void
dp_sort (struct dp_db *db)
{
    size_t n = 0;

    free (db->sets);
    db->sets = xmalloc ((db->nsets + 1) * sizeof *db->sets);
    for (size_t i = 0; i < DP_SETS; i++)
        for (struct dp_set *s = db->bin[i]; s; s = s->next) {
            db->sets[n++] = s;
            if (!s->count)
                dp_add_pkg (s, NULL);
            if (s->count > 1)
                qsort (s->pkgs, s->count, sizeof *s->pkgs, dp_cmp_pkgs);
        }
    qsort (db->sets, n, sizeof *db->sets, dp_cmp_sets);
}

/* ---- reading entries ---- */

struct dp_parse {
    struct dp_db *db;
    const char *path;
    char *at, *end;
    int line;
    struct dp_pkg *pkg;                 /* the entry that is read */
    const char *name;                   /* its name, once that is known */
    int archives;                       /* the values of its archive fields */
};

static void
dp_vwhere (const struct dp_parse *in, const char *kind, const char *format, va_list args)
{
    char *text, *name = NULL;
    if (vasprintf (&text, format, args) < 0)
        text = "out of memory";
    if (in->name) {
        struct dp_set set = { .name = in->name };
        struct dp_pkg p = *in->pkg;
        p.set = &set;
        name = dp_text (" package '%s'", dp_name (&p));
    }
    text = dp_text ("parsing file '%s' near line %d%s:\n %s", in->path, in->line, name ? name : "", text);
    if (*kind == 'e')
        dp_error ("%s", text);
    dp_warning ("%s", text);
}

static void __attribute__ ((format (printf, 2, 3), noreturn))
dp_wrong (const struct dp_parse *in, const char *format, ...)
{
    va_list args;
    va_start (args, format);
    dp_vwhere (in, "error", format, args);
    va_end (args);
    _exit (2);
}

static void __attribute__ ((format (printf, 2, 3)))
dp_doubt (const struct dp_parse *in, const char *format, ...)
{
    va_list args;
    va_start (args, format);
    dp_vwhere (in, "warning", format, args);
    va_end (args);
}

/* What is let pass in a database, but not in the control file of a package. */
static void __attribute__ ((format (printf, 2, 3)))
dp_lax (const struct dp_parse *in, const char *format, ...)
{
    va_list args;
    va_start (args, format);
    dp_vwhere (in, in->db->single ? "error" : "warning", format, args);
    va_end (args);
}

BOS_SHARED void
dp_add (struct dp_buffer *b, const char *s, size_t n)
{
    if (b->size + n + 1 > b->room)
        b->text = xrealloc (b->text, b->room = (b->room + n + 1) * 2);
    memcpy (b->text + b->size, s, n);
    b->text[b->size += n] = '\0';
}

BOS_SHARED void
dp_adds (struct dp_buffer *b, const char *s)
{
    dp_add (b, s, strlen (s));
}

BOS_SHARED char *
dp_skip (char *s)
{
    while (isspace ((unsigned char) *s))
        s++;
    return s;
}

/* The word of LIST that S begins with, in any case, as an index; *S goes on
   after it and the spaces there. */
static int
dp_choice (const struct dp_parse *in, char **s, const char *const *list, int count, const char *what, int last)
{
    if (!**s)
        dp_wrong (in, "%s: is missing a value", what);
    for (int i = 0; i < count; i++)
        if (!strncasecmp (*s, list[i], strlen (list[i]))) {
            *s = dp_skip (*s + strlen (list[i]));
            if (last && **s)
                dp_wrong (in, "%s: has trailing junk", what);
            return i;
        }
    dp_wrong (in, "%s: has invalid value '%.50s'", what, *s);
}

/* A field of references to packages, in the form in which dpkg writes it. */
static const char *
dp_relations (struct dp_parse *in, const char *field, char *s, int id)
{
    struct dp_buffer out = { NULL, 0, 0 };
    int alternatives = dp_known[id].kind == DK_ALTERNATIVES;

    if (!*s)
        return NULL;
    for (;;) {
        char *name = s;
        s += strcspn (s, " \t\n\r\f\v:(,|");
        if (s == name)
            dp_wrong (in, "'%s' field, missing package name, or garbage where package name expected", field);
        size_t n = (size_t) (s - name);
        name = dp_lower (dp_text ("%.*s", (int) n, name));
        const char *why = dp_bad_name (name);
        if (why)
            dp_wrong (in, "'%s' field, invalid package name '%s': %s", field, name, why);
        dp_find_set (in->db, name, 1);
        dp_adds (&out, name);
        if (*s == ':') {
            char *arch = ++s;
            s += strcspn (s, " \t\n\r\f\v(,|");
            if (s == arch)
                dp_wrong (in, "'%s' field, missing architecture name, or garbage where architecture name expected",
                          field);
            arch = dp_text ("%.*s", (int) (s - arch), arch);
            if ((why = dp_bad_arch (arch)))
                dp_wrong (in, "'%s' field, reference to '%s': invalid architecture name '%s': %s", field, name,
                          arch, why);
            dp_adds (&out, ":");
            dp_adds (&out, arch);
        }
        s = dp_skip (s);
        if (*s == '(') {
            const char *relation = "=";
            s = dp_skip (s + 1);
            char c = *s;
            if (c == '<' || c == '>') {
                s++;
                if (*s == '=') {
                    relation = c == '<' ? "<=" : ">=";
                    s++;
                } else if (*s == c) {
                    relation = c == '<' ? "<<" : ">>";
                    s++;
                } else {
                    dp_doubt (in, "'%s' field, reference to '%s':\n '%c' is obsolete, use '%c=' or '%c%c' instead",
                              field, name, c, c, c, c);
                    relation = c == '<' ? "<=" : ">=";
                }
            } else if (c == '=')
                s++;
            else
                dp_doubt (in, "'%s' field, reference to '%s':\n"
                          " implicit exact match on version number, suggest using '=' instead", field, name);
            if (id == DF_PROVIDES && strcmp (relation, "="))
                dp_lax (in, "only exact versions may be used for '%s' field", field);
            if (!isspace ((unsigned char) *s) && !isalnum ((unsigned char) *s))
                dp_doubt (in, "'%s' field, reference to '%s':\n"
                          " version value starts with non-alphanumeric, suggest adding a space", field, name);
            s = dp_skip (s);
            char *version = s;
            while (*s && *s != ')' && *s != '(' && !isspace ((unsigned char) *s))
                s++;
            version = dp_text ("%.*s", (int) (s - version), version);
            s = dp_skip (s);
            if (*s == '(')
                dp_wrong (in, "'%s' field, reference to '%s': version contains '%c'", field, name, *s);
            if (!*s)
                dp_wrong (in, "'%s' field, reference to '%s': version unterminated", field, name);
            if (*s != ')')
                dp_wrong (in, "'%s' field, reference to '%s': version contains '%c' instead of ')'", field, name, *s);
            struct dp_version v;
            int hard;
            char *copy = savestring (version);
            if ((why = dp_parse_version (copy, &v, &hard))) {
                if (hard || in->db->single)
                    dp_wrong (in, "'%s' field, reference to '%s': version '%s': %s", field, name, version, why);
                dp_doubt (in, "'%s' field, reference to '%s': version '%s': %s", field, name, version, why);
            }
            dp_adds (&out, " (");
            dp_adds (&out, relation);
            dp_adds (&out, " ");
            dp_adds (&out, dp_version_text (&v));
            dp_adds (&out, ")");
            s = dp_skip (s + 1);
        }
        if (!*s)
            break;
        if (*s != ',' && *s != '|')
            dp_wrong (in, "'%s' field, syntax error after reference to package '%s'", field, name);
        if (*s == '|' && !alternatives)
            dp_wrong (in, "alternatives ('|') not allowed in '%s' field", field);
        dp_adds (&out, *s == ',' ? ", " : " | ");
        s = dp_skip (s + 1);
    }
    return out.text;
}

static const char *
dp_conffiles (struct dp_parse *in, char *s)
{
    struct dp_buffer out = { NULL, 0, 0 };

    while (*s) {
        if (*s++ != '\n')
            dp_wrong (in, "value for 'Conffiles' field has line starting with non-space '%c'", s[-1]);
        if (*s == '\n' || !*s)
            continue;
        char *line = s + 1;
        s += strcspn (s, "\n");
        line = dp_text ("%.*s", (int) (s - line), line);
        if (!strchr (line, ' ') || (*line != '/' && *line != ' '))
            dp_wrong (in, "value for 'Conffiles' field has malformed line '%s'", line);
        dp_adds (&out, out.size ? "\n " : " ");
        if (*line != '/')
            dp_adds (&out, "/");
        dp_adds (&out, line);
    }
    return out.text;
}

static const char *
dp_trigger_names (struct dp_parse *in, char *s, int pending)
{
    char *list = NULL;

    for (char *word; (word = strtok (s, " \t\n\r\f\v")); s = NULL) {
        const char *why = NULL;
        if (pending) {
            for (const char *p = word; *p && !why; p++)
                if (*p <= ' ' || *p > '~')
                    why = "trigger name contains invalid character";
            if (why)
                dp_wrong (in, "illegal pending trigger name '%s': %s", word, why);
        } else if ((why = dp_bad_name (word)))
            dp_wrong (in, "illegal package name in awaited trigger '%s': illegal package name in specifier '%s': %s",
                      word, word, why);
        else
            dp_find_set (in->db, dp_lower (word), 1);
        size_t n = strlen (word);
        for (const char *p = list; p && *p; p += strcspn (p, " "), p += *p == ' ')
            if (strcspn (p, " ") == n && !strncmp (p, word, n))
                dp_wrong (in, pending ? "duplicate pending trigger '%s'" : "duplicate awaited trigger package '%s'", word);
        list = !list ? savestring (word) : pending ? dp_text ("%s %s", word, list) : dp_text ("%s %s", list, word);
    }
    return list;
}

/* Take the value of a known field. */
static void
dp_take_field (struct dp_parse *in, int id, const char *field, char *s)
{
    static const char *const yes[] = { "yes", "no" }, *const multi[] = { "same", "allowed", "foreign", "no" };
    struct dp_pkg *p = in->pkg;
    struct dp_version v;
    const char *why, **to = &p->value[id == DF_REVISION ? DF_VERSION : id];
    char *copy;
    int n, hard;

    switch (id == DF_REVISION ? DK_REVISION : dp_known[id].kind) {
    case DK_NAME:
        if ((why = dp_bad_name (s)))
            dp_wrong (in, "invalid package name in 'Package' field: %s", why);
        *to = in->name = dp_lower (s);
        break;
    case DK_YES:
        if (*s)
            *to = dp_choice (in, &s, yes, 2, dp_text ("boolean (yes/no) '%s' field", field), 1) ? NULL : "yes";
        break;
    case DK_STATUS:
        if (in->db->available)
            dp_wrong (in, "value for '%s' field not allowed in this context", field);
        p->want = dp_choice (in, &s, dp_wants, 5, "first (want) word in 'Status' field", 0);
        p->eflag = dp_choice (in, &s, dp_eflags, 2, "second (error) word in 'Status' field", 0);
        p->state = dp_choice (in, &s, dp_states, 8, "third (status) word in 'Status' field", 1);
        *to = "";
        break;
    case DK_PRIORITY:
        if (!*s)
            break;
        for (n = 0; n < 6; n++)
            if (!strcasecmp (s, dp_priorities[n]))
                s = (char *) dp_priorities[n];
        *to = s;
        break;
    case DK_ARCH:
        *to = s;
        if (*s && (why = dp_bad_arch (s)))
            dp_doubt (in, "'%s' is not a valid architecture name in '%s' field: %s", s, field, why);
        break;
    case DK_MULTI:
        if (*s && (n = dp_choice (in, &s, multi, 4, "quadstate (foreign/allowed/same/no) 'Multi-Arch' field", 1)) < 3)
            *to = multi[n];
        break;
    case DK_CONFIG_VERSION:
        if (in->db->available)
            dp_wrong (in, "value for '%s' field not allowed in this context", field);
        /* fall through */
    case DK_VERSION:
        copy = savestring (s);
        if ((why = dp_parse_version (copy, &v, &hard))) {
            if (hard || in->db->single)
                dp_wrong (in, "'%s' field value '%s': %s", field, s, why);
            dp_doubt (in, "'%s' field value '%s': %s", field, s, why);
        }
        if (id == DF_VERSION)
            p->version = v;
        *to = dp_version_text (&v);
        break;
    case DK_REVISION:
        dp_doubt (in, "obsolete '%s' field used", field);
        if (!*to || !*s)
            break;
        if (*p->version.revision)
            p->version.version = dp_text ("%s-%s", p->version.version, p->version.revision);
        p->version.revision = s;
        *to = dp_version_text (&p->version);
        break;
    case DK_RELATIONS: case DK_ALTERNATIVES: *to = dp_relations (in, field, s, id); break;
    case DK_CONFFILES: *to = dp_conffiles (in, s); break;
    case DK_ARCHIVE:
        if (!in->db->available)
            dp_wrong (in, "archive details '%s' field not allowed in status file", field);
        if (!*s)
            break;
        n = 0;
        for (const char *at = s; *at; at += strspn (at, " \t\n\r\f\v"), n++)
            at += strcspn (at, " \t\n\r\f\v");
        if (in->archives && n != in->archives)
            dp_wrong (in, "too %s values in archive details '%s' field (compared to others)",
                      n < in->archives ? "few" : "many", field);
        in->archives = n;
        *to = s;
        break;
    case DK_PENDING: case DK_AWAITED:
        if (in->db->available)
            dp_wrong (in, "value for '%s' field not allowed in this context", field);
        *to = dp_trigger_names (in, s, id == DF_PENDING);
        break;
    default:
        if (*s)
            *to = s;
    }
}

/* Check the entry that was read and put it into the database. */
static void
dp_keep (struct dp_parse *in)
{
    struct dp_pkg *p = in->pkg;
    struct dp_db *db = in->db;

    if (!p->value[DF_PACKAGE])
        dp_wrong (in, "missing '%s' field", "Package");
    if (db->available || (p->state != DP_NOT_INSTALLED && p->state != DP_HALF_INSTALLED)) {
        if (!p->value[DF_DESCRIPTION])
            dp_doubt (in, "missing '%s' field", "Description");
        if (!p->value[DF_MAINTAINER])
            dp_doubt (in, "missing '%s' field", "Maintainer");
        if (!p->value[DF_VERSION])
            dp_wrong (in, "missing '%s' field", "Version");
        if (!p->value[DF_ARCH])
            dp_doubt (in, "missing '%s' field", "Architecture");
        else if (!*p->value[DF_ARCH])
            dp_doubt (in, "empty value for '%s' field", "Architecture");
        if (!p->value[DF_DESCRIPTION])
            p->value[DF_DESCRIPTION] = "";
    }
    if (dp_same (p) && !*dp_arch (p))
        dp_wrong (in, "package has 'Multi-Arch: same' field but is missing architecture");
    if (dp_same (p) && !strcmp (dp_arch (p), "all"))
        dp_wrong (in, "package has 'Multi-Arch: same' field but is architecture 'all'");
    if (db->available)
        p->value[DF_CONFFILES] = NULL;
    else {
        const char *state = dp_states[p->state];
        if (p->value[DF_CONFIG_VERSION] && (p->state == DP_INSTALLED || p->state == DP_NOT_INSTALLED
                                            || p->state == DP_TRIGGERS_PENDING))
            dp_wrong (in, "'Config-Version' field present for package with inappropriate 'Status' field");
        if (p->state == DP_TRIGGERS_PENDING && !p->value[DF_PENDING])
            dp_wrong (in, "package has status triggers-pending but no triggers pending");
        if (p->state != DP_TRIGGERS_PENDING && p->state != DP_TRIGGERS_AWAITED && p->value[DF_PENDING])
            dp_wrong (in, "package has status %s but triggers are pending", state);
        if (p->state == DP_TRIGGERS_AWAITED && !p->value[DF_AWAITED])
            dp_wrong (in, "package has status triggers-awaited but no triggers awaited");
        if (p->state != DP_TRIGGERS_AWAITED && p->value[DF_AWAITED])
            dp_wrong (in, "package has status %s but triggers are awaited", state);
        if (p->state == DP_NOT_INSTALLED) {
            if (p->value[DF_CONFFILES]) {
                dp_doubt (in, "package has status not-installed and has conffiles, forgetting them");
                p->value[DF_CONFFILES] = NULL;
            }
            if (p->want == DP_DEINSTALL || p->want == DP_PURGE || (p->want == DP_INSTALL && !*dp_arch (p)))
                p->want = DP_UNKNOWN;
        }
    }

    struct dp_set *set = dp_find_set (db, in->name, 1);
    size_t i;
    p->set = set;
    for (i = 0; i < set->count; i++) {
        struct dp_pkg *old = set->pkgs[i];
        int same_arch = !strcmp (dp_arch (old), dp_arch (p));
        if (db->available) {
            if (same_arch) {
                if (dp_compare (&p->version, &old->version) >= 0)
                    set->pkgs[i] = p;
                return;
            }
        } else if (p->updated) {
            if (same_arch || !dp_same (p) || !dp_same (old)) {
                for (int k = DF_PRIORITY; k <= DF_SECTION; k++)
                    if (!p->value[k])
                        p->value[k] = old->value[k];
                set->pkgs[i] = p;
                return;
            }
        } else if (old->state != DP_NOT_INSTALLED && p->state != DP_NOT_INSTALLED
                   && (same_arch || !dp_same (p) || !dp_same (old)))
            dp_wrong (in, "multiple non-coinstallable package instances present; "
                      "most probably due to an upgrade from an unofficial dpkg");
        else if (same_arch) {
            set->pkgs[i] = p;
            return;
        }
    }
    dp_add_pkg (set, p);
}

enum { DP_CTRL_Z = 26 };                /* ends a line or an entry for dpkg */

/* Read all entries of the file PATH. 0 if there is no such file, else one
   more than there are entries. */
BOS_SHARED int
dp_load (struct dp_db *db, const char *path, int updated)
{
    struct dp_parse in = { .db = db, .path = path };
    size_t size;
    char *text = db->fd ? dp_read_all (db->fd, &size) : dp_read_file (path, &size);

    if (!text) {
        if (errno == EISDIR)
            dp_error ("reading package info file '%s': %s", path, strerror (errno));
        if (errno != ENOENT || db->single)
            dp_error ("failed to open package info file '%s' for reading: %s", path, strerror (errno));
        return 0;
    }
    in.at = text;
    in.end = text + size;
    int entries = 0;
    /* The last byte of the file has to be a newline: reaching it at another
       place is an error. */
#define DP_LAST() (in.at >= in.end)
    for (;;) {
        while (in.at < in.end && *in.at == '\n') {
            in.line++;
            in.at++;
        }
        if (DP_LAST ())
            return entries + 1;
        in.pkg = xmalloc (sizeof *in.pkg);
        *in.pkg = (struct dp_pkg) { .updated = updated, .entry = 1 };
        in.name = NULL;
        in.archives = 0;
        struct dp_extra **tail = &in.pkg->extra;
        char seen[DF_KNOWN] = "";

        for (int more = 1; more;) {
            char *name = in.at, *name_end, *value, *value_end;
            int c = *in.at++;
            if (DP_LAST ()) {           /* dpkg does not see a lone last byte */
                if (!in.pkg->value[DF_PACKAGE] && !in.pkg->extra)
                    return entries + 1;
                break;
            }
            while (!DP_LAST () && !isspace (c) && c != ':' && c != DP_CTRL_Z)
                c = *in.at++;
            name_end = in.at - 1;
            while (!DP_LAST () && c != '\n' && isspace (c))
                c = *in.at++;
            size_t length = (size_t) (name_end - name);
            name = dp_text ("%.*s", (int) (name_end - name), name);
            if (DP_LAST ())
                dp_wrong (&in, "end of file after field name '%s'", name);
            if (!length)
                dp_wrong (&in, "empty field name");
            if (c == '\n')
                dp_wrong (&in, "newline in field name '%s'", name);
            if (c == DP_CTRL_Z)
                dp_wrong (&in, "MSDOS end of file (^Z) in field name '%s'", name);
            if (*name == '-')
                dp_wrong (&in, "field name '%s' cannot start with hyphen", name);
            if (c != ':')
                dp_wrong (&in, "field name '%s' must be followed by colon", name);
            c = *in.at++;
            while (!DP_LAST () && c != '\n' && isspace (c))
                c = *in.at++;
            if (DP_LAST ())
                dp_wrong (&in, "end of file before value of field '%s' (missing final newline)", name);
            if (c == DP_CTRL_Z)
                dp_wrong (&in, "MSDOS end of file (^Z) in value of field '%s' (missing newline?)", name);
            value = in.at - 1;
            for (int blank = 0;;) {
                if (c == '\n' || c == DP_CTRL_Z) {
                    if (blank)
                        dp_lax (&in, "blank line in value of field '%s'", name);
                    in.line++;
                    if (DP_LAST () || *in.at == '\n' || !isspace ((unsigned char) *in.at))
                        break;
                    blank = 1;
                } else if (DP_LAST ())
                    dp_wrong (&in, "end of file during value of field '%s' (missing final newline)", name);
                else if (!isspace (c))
                    blank = 0;
                c = (unsigned char) *in.at++;
            }
            value_end = in.at - 1;
            while (value_end > value && isspace ((unsigned char) value_end[-1]))
                value_end--;
            *value_end = '\0';

            int id = -1;
            for (int i = 0; i < DF_KNOWN && id < 0; i++)
                if (!strcasecmp (name, dp_known[i].name)) {
                    id = i;
                    name = (char *) dp_known[i].name;
                }
            for (size_t i = 0; i < sizeof dp_old / sizeof *dp_old && id < 0; i++)
                if (!strcasecmp (name, dp_old[i].name)) {
                    id = dp_old[i].id;
                    if (id != DF_REVISION)
                        dp_doubt (&in, "obsolete '%s' field used", name);
                }
            if (id < 0 && length < 2)
                dp_wrong (&in, "user-defined field name '%s' too short", name);
            if (id < 0) {
                for (struct dp_extra *e = in.pkg->extra; e; e = e->next)
                    if (!strcasecmp (e->name, name))
                        dp_wrong (&in, "duplicate value for user-defined field '%s'", name);
                *tail = xmalloc (sizeof **tail);
                **tail = (struct dp_extra) { .name = name, .value = value };
                tail = &(*tail)->next;
            } else {
                if (id != DF_REVISION && seen[id]++)
                    dp_wrong (&in, "duplicate value for '%s' field", name);
                dp_take_field (&in, id, name, value);
            }
            if (DP_LAST ())
                more = 0;
            else if (*in.at == '\n' || *in.at == DP_CTRL_Z) {
                in.at++;
                more = 0;
            }
        }
        in.line++;
        if (entries++ && db->single)
            dp_wrong (&in, "several package info entries found, only one allowed");
        dp_keep (&in);
    }
#undef DP_LAST
}

/* The entry in PATH, the control file of a package. With FD, it comes from
   there and PATH is what it is called. */
BOS_SHARED struct dp_pkg *
dp_read_control_from (const char *path, int fd)
{
    struct dp_db *db = xmalloc (sizeof *db);

    memset (db, 0, sizeof *db);
    db->available = db->single = 1;
    db->fd = fd;
    dp_load (db, path, 0);
    for (size_t i = 0; i < DP_SETS; i++)
        if (db->bin[i] && db->bin[i]->count)
            return db->bin[i]->pkgs[0];
    dp_error ("no package information in '%s'", path);
}

BOS_SHARED struct dp_pkg *
dp_read_control (const char *path)
{
    return dp_read_control_from (path, 0);
}

BOS_SHARED int
dp_cmp_names (const void *a, const void *b)
{
    return strcmp (*(char *const *) a, *(char *const *) b);
}

/* Read the status or the available file of the databases in DIR. */
BOS_SHARED struct dp_db *
dp_open (const char *dir, int available)
{
    struct dp_db *db = xmalloc (sizeof *db);

    memset (db, 0, sizeof *db);
    db->dir = dir;
    db->available = available;
    dp_load (db, dp_text ("%s/%s", dir, available ? "available" : "status"), 0);
    if (!available) {
        /* changes that are not in the status file yet, one in a file */
        const char *path = dp_text ("%s/updates", dir);
        DIR *updates = opendir (path);
        if (!updates && errno != ENOENT)
            dp_error ("cannot scan updates directory '%s': %s", path, strerror (errno));
        char **names = NULL;
        size_t n = 0;
        for (struct dirent *e; updates && (e = readdir (updates));)
            if (isdigit ((unsigned char) *e->d_name) && !e->d_name[strspn (e->d_name, "0123456789")]) {
                if (strlen (e->d_name) > 10)
                    dp_error ("updates directory contains file '%s' whose name is too long (length=%zu, max=10)",
                              e->d_name, strlen (e->d_name));
                names = xrealloc (names, (n + 1) * sizeof *names);
                names[n++] = savestring (e->d_name);
            }
        if (updates)
            closedir (updates);
        if (n)
            qsort (names, n, sizeof *names, dp_cmp_names);
        for (size_t i = 0; i < n; i++)
            dp_load (db, dp_text ("%s/%s", path, names[i]), 1);
    }
    dp_sort (db);
    return db;
}

/* Add to DB what AVAILABLE knows. */
BOS_SHARED void
dp_join (struct dp_db *db, const struct dp_db *available)
{
    for (size_t i = 0; i < available->nsets; i++) {
        const struct dp_set *from = available->sets[i];
        struct dp_set *set = dp_find_set (db, from->name, 1);
        for (size_t j = 0; j < from->count; j++) {
            struct dp_pkg *p = NULL, *a = from->pkgs[j];
            if (!a->entry)
                continue;
            for (size_t k = 0; k < set->count && !p; k++)
                if (!strcmp (dp_arch (set->pkgs[k]), dp_arch (a)))
                    p = set->pkgs[k];
            if (!p) {
                p = dp_add_pkg (set, NULL);
                p->value[DF_ARCH] = a->value[DF_ARCH];
                p->entry = 1;
            }
            p->avail = a;
            /* both entries share these two */
            for (int k = DF_PRIORITY; k <= DF_SECTION; k++)
                if (a->value[k])
                    p->value[k] = a->value[k];
                else
                    a->value[k] = p->value[k];
        }
    }
    dp_sort (db);
}

/* The package that SPEC, NAME or NAME:ARCH, means; NULL if there is none.
   *WHY is set if SPEC is wrong. */
BOS_SHARED struct dp_pkg *
dp_look_up (struct dp_db *db, const char *spec, const char **why)
{
    char *name = savestring (spec), *arch = strchr (name, ':');
    const char *wrong, *what = "package";
    struct dp_pkg *found = NULL, *first = NULL;
    int installed = 0;

    *why = NULL;
    if (arch)
        *arch++ = '\0';
    if (!(wrong = dp_bad_name (name)) && arch && (wrong = dp_bad_arch (arch)))
        what = "architecture";
    if (wrong) {
        *why = dp_text ("illegal %s name in specifier '%s': %s", what, spec, wrong);
        return NULL;
    }
    struct dp_set *set = dp_find_set (db, dp_lower (name), 0);
    for (size_t i = 0; set && i < set->count; i++) {
        struct dp_pkg *p = set->pkgs[i];
        if (arch && !strcmp (dp_arch (p), arch))
            return p;
        if (p->state != DP_NOT_INSTALLED && ++installed)
            found = p;
        if (!p->order)
            first = p;
    }
    if (arch)
        return NULL;
    if (installed > 1)
        *why = dp_text ("ambiguous package name '%s' with more than one installed instance", name);
    return found ? found : first;
}

/* The same for an operand of the option OPTION. */
BOS_SHARED struct dp_pkg *
dp_find (struct dp_db *db, const char *spec, const char *option)
{
    const char *why;
    struct dp_pkg *p = dp_look_up (db, spec, &why);

    if (why)
        dp_usage ("--%s needs a valid package name but '%s' is not: %s", option, spec, why);
    return p;
}

/* ---- triggers that a file sets off ---- */

/* The name that SPEC has in messages. */
BOS_SHARED const char *
dp_spec_name (const char *spec)
{
    char *name = dp_lower (savestring (spec)), *colon = strchr (name, ':');

    if (colon && !dp_foreign (colon + 1))
        *colon = '\0';
    return name;
}

/* Read which packages wait for changes of which paths. */
BOS_SHARED void
dp_load_interests (struct dp_db *db)
{
    const char *path = dp_text ("%s/triggers/File", db->dir), *why;
    char *text = dp_read_file (path, NULL);
    int more = 0;

    if (!text && errno != ENOENT)
        dp_error ("unable to read file triggers file '%s': %s", path, strerror (errno));
    while (text && *text) {
        char *file = dp_next_line (&text), *pkg, *slash;
        if (!file)
            dp_error ("too-long line or missing newline in '%s'", path);
        if (*file != '/' || !(pkg = strchr (file, ' ')))
            dp_error ("syntax error in file triggers file '%s'", path);
        *pkg++ = '\0';
        if ((slash = strchr (pkg, '/')))
            *slash = '\0';
        if (!dp_look_up (db, pkg, &why) && !why) {
            /* the package becomes known by this */
            char *name = dp_lower (savestring (pkg)), *arch = strchr (name, ':');
            if (arch)
                *arch++ = '\0';
            struct dp_set *set = dp_find_set (db, name, 1);
            if (arch) {
                struct dp_pkg *p = dp_add_pkg (set, NULL);
                p->value[DF_ARCH] = arch;
                p->entry = 1;
            }
            more = 1;
        }
        if (why)
            dp_error ("file triggers record mentions illegal package name '%s' (for interest in file '%s'): %s",
                      pkg, file, why);
        pkg = (char *) dp_spec_name (pkg);
        for (size_t i = 0; i < dp_ninterests; i++)
            if (!strcmp (dp_interests[i].path, file) && !strcmp (dp_interests[i].pkg, pkg))
                dp_error ("duplicate file trigger interest for filename '%s' and package '%s'", file, pkg);
        dp_interests = xrealloc (dp_interests, (dp_ninterests + 1) * sizeof *dp_interests);
        dp_interests[dp_ninterests++] = (struct dp_interest) { file, pkg };
    }
    if (more)
        dp_sort (db);
}

/* ---- the values of a package ---- */

static const char *
dp_status_text (const struct dp_pkg *p)
{
    return dp_text ("%s %s %s", dp_wants[p->want], dp_eflags[p->eflag], dp_states[p->state]);
}

/* Write the entry of P. */
BOS_SHARED void
dp_write (const struct dp_pkg *p, FILE *out)
{
    for (int i = 0; i < DF_KNOWN; i++) {
        const char *value = p->value[i];
        if (i == DF_STATUS && p->state + p->want + (value != NULL))
            value = dp_status_text (p);
        if (!value || !*value)
            continue;
        fprintf (out, "%s:%s%s\n", dp_known[i].name, i == DF_CONFFILES ? "\n" : " ", value);
    }
    for (struct dp_extra *e = p->extra; e; e = e->next)
        fprintf (out, "%s: %s\n", e->name, e->value);
}

/* ---- the files of packages ---- */

/* The path of the file KIND of P in the info directory. */
BOS_SHARED const char *
dp_info_path (const struct dp_db *db, const struct dp_pkg *p, const char *kind)
{
    if (!dp_info_format) {
        const char *path = dp_text ("%s/info/format", db->dir);
        char *format = dp_read_file (path, NULL), *end;
        if (!format && errno != ENOENT)
            dp_error ("error trying to open %s: %s", path, strerror (errno));
        int n = format ? (int) strtol (format, &end, 10) : 0;
        if (format && end == format)
            dp_error ("corrupt info database format file '%s'", path);
        if (n < 0 || n > 1)
            dp_error ("info database format (%d) is bogus or too new; try getting a newer dpkg", n);
        dp_info_format = n + 1;
    }
    int qualified = dp_info_format > 1 && dp_same (p) && *dp_arch (p);

    return dp_text ("%s/info/%s%s%s%s%s", db->dir, p->set->name, qualified ? ":" : "", qualified ? dp_arch (p) : "",
                    *kind ? "." : "", kind);
}

/* NAME from a list of dpkg with just one slash before it. */
BOS_SHARED const char *
dp_path (const char *name)
{
    const char *rest = name;

    while (*rest == '/' || (*rest == '.' && rest[1] == '/'))
        rest++;
    return rest > name && rest[-1] == '/' ? rest - 1 : dp_text ("/%s", rest);
}

/* Read the list of the files of P. */
BOS_SHARED void
dp_load_files (const struct dp_db *db, struct dp_pkg *p)
{
    const char *path = dp_info_path (db, p, "list");
    size_t size, room = 0;
    char *text;

    if (p->files)
        return;
    p->files = xmalloc (sizeof *p->files);
    if (p->state == DP_NOT_INSTALLED)
        return;
    if (!(text = dp_read_file (path, &size))) {
        if (errno != ENOENT)
            dp_fatal (errno == EISDIR ? "loading files list file for package '%s': %s is not a regular file"
                      : "loading files list file for package '%s': cannot open %s (%s)", dp_name (p), path,
                      strerror (errno));
        if (p->state != DP_CONFIG_FILES && (p->value[DF_CONFIG_VERSION] || p->state >= DP_TRIGGERS_PENDING))
            dp_warning ("files list file for package '%s' missing; assuming package has no files currently installed",
                        dp_name (p));
        return;
    }
    for (char *s = text, *end = text + size; s < end;) {
        char *line = s;
        if (!(s = memchr (s, '\n', (size_t) (end - s))))
            dp_fatal ("files list file for package '%s' is missing final newline", dp_name (p));
        *s++ = '\0';
        size_t n = (size_t) (s - line) - 1;
        if (n && line[n - 1] == '/')
            line[--n] = '\0';
        if (!n)
            dp_fatal ("files list file for package '%s' contains empty filename", dp_name (p));
        line = (char *) dp_path (line);
        if (p->nfiles >= room)
            p->files = xrealloc (p->files, (room = room ? room * 2 : 64) * sizeof *p->files);
        p->files[p->nfiles++] = line;
    }
}

/* Where on its disk the file PATH begins, 0 if that is not known. */
static unsigned long long
dp_disk (const char *path)
{
    union { struct fiemap map; char room[sizeof (struct fiemap) + sizeof (struct fiemap_extent)]; } u;
    int fd = open (path, O_RDONLY | O_CLOEXEC);
    unsigned long long at = 0;

    memset (&u, 0, sizeof u);
    u.map.fm_length = 1;
    u.map.fm_extent_count = 1;
    if (fd >= 0 && !ioctl (fd, FS_IOC_FIEMAP, &u.map) && u.map.fm_mapped_extents)
        at = u.map.fm_extents[0].fe_physical;
    if (fd >= 0)
        close (fd);
    return at;
}

static int
dp_cmp_disk (const void *a, const void *b)
{
    const struct dp_pkg *x = *(struct dp_pkg *const *) a, *y = *(struct dp_pkg *const *) b;
    int r = x->disk < y->disk ? -1 : x->disk > y->disk;

    if (!r)
        r = x->set->bin < y->set->bin ? -1 : x->set->bin > y->set->bin;
    if (!r)
        r = x->set->order < y->set->order ? -1 : x->set->order > y->set->order;
    return r ? r : x->order < y->order ? -1 : x->order > y->order;
}

/* All packages with files, in the order in which dpkg reads their lists: as
   they are on the disk, or BY_NAME. It also decides which owner of a path is
   named first. */
BOS_SHARED struct dp_pkg **
dp_load_all_files (const struct dp_db *db, size_t *count, int by_name)
{
    struct dp_pkg **all = NULL;
    size_t n = 0;

    for (size_t i = 0; i < db->nsets; i++)
        for (size_t j = 0; j < db->sets[i]->count; j++) {
            struct dp_pkg *p = db->sets[i]->pkgs[j];
            if (p->state == DP_NOT_INSTALLED)
                continue;
            p->disk = dp_disk (dp_info_path (db, p, "list"));
            all = xrealloc (all, (n + 1) * sizeof *all);
            all[n++] = p;
        }
    if (n && !by_name)
        qsort (all, n, sizeof *all, dp_cmp_disk);
    for (size_t i = 0; i < n; i++)
        dp_load_files (db, all[i]);
    *count = n;
    return all;
}

BOS_SHARED void
dp_load_diversions (const struct dp_db *db)
{
    const char *path = dp_text ("%s/diversions", db->dir);
    size_t size = 0;
    char *text = dp_read_file (path, &size), *end = text + size, *line[3];

    if (!text && errno == EISDIR)
        dp_fatal ("read error in '%s': %s", path, strerror (errno));
    if (!text && errno != ENOENT)
        dp_fatal ("cannot open %s file: %s", path, strerror (errno));
    while (text < end) {
        for (int i = 0; i < 3; i++) {
            if (text < end && !*text)
                dp_fatal ("fgets gave an empty string from '%s'", path);
            if (text >= end)
                dp_fatal ("unexpected end of file reading '%s'", path);
            if (!(line[i] = dp_next_line (&text)))
                dp_fatal ("too-long line or missing newline in '%s'", path);
        }
        struct dp_diversion new = { (char *) dp_path (line[0]), (char *) dp_path (line[1]), line[2] };
        for (size_t i = 0; i < dp_ndiversions; i++) {
            const struct dp_diversion *old = dp_diversions + i;
            if (!strcmp (old->from, new.from) || !strcmp (old->to, new.from) || !strcmp (old->from, new.to)
                || !strcmp (old->to, new.to))
                dp_fatal ("conflicting diversions involving '%s' or '%s'", new.from, new.to);
        }
        dp_diversions = xrealloc (dp_diversions, (dp_ndiversions + 1) * sizeof *dp_diversions);
        dp_diversions[dp_ndiversions++] = new;
    }
}

/* ---- formats of --show ---- */

/* Take the format S apart; NULL and *WHY if it is wrong. */
BOS_SHARED struct dp_format *
dp_parse_format (const char *s, const char **why)
{
    struct dp_format *first = NULL, **tail = &first;
    struct dp_buffer text = { NULL, 0, 0 };

    if (!*s) {
        *why = "may not be empty string";
        return NULL;
    }
    for (;;) {
        int field = s[0] == '$' && s[1] == '{';
        if (text.size && (field || !*s)) {
            *tail = xmalloc (sizeof **tail);
            **tail = (struct dp_format) { .text = text.text };
            tail = &(*tail)->next;
            text = (struct dp_buffer) { NULL, 0, 0 };
        }
        if (!*s)
            break;
        if (!field) {
            char c = *s++;
            if (c == '\\' && *s) {
                c = *s++;
                c = c == 'n' ? '\n' : c == 't' ? '\t' : c == 'r' ? '\r' : c;
            } else if (c == '\\')
                break;
            dp_add (&text, &c, 1);
            continue;
        }
        const char *end = strchr (s += 2, '}');
        if (!end) {
            *why = "missing closing brace";
            return NULL;
        }
        char *name = dp_text ("%.*s", (int) (end - s), s), *width = strchr (name, ';'), *rest = "";
        long n = 0;
        if (width) {
            *width++ = '\0';
            errno = 0;
            n = strtol (width, &rest, 0);
            if (*rest) {
                *why = dp_text ("invalid character '%c' in field width", *rest);
                return NULL;
            }
            if (errno || n < -INT_MAX || n > INT_MAX) {
                *why = "field width is out of range";
                return NULL;
            }
        }
        *tail = xmalloc (sizeof **tail);
        **tail = (struct dp_format) { .text = name, .field = 1, .width = (int) n };
        tail = &(*tail)->next;
        s = end + 1;
    }
    if (text.size) {
        *tail = xmalloc (sizeof **tail);
        **tail = (struct dp_format) { .text = text.text };
    }
    return first;
}

BOS_SHARED const char *
dp_synopsis (const struct dp_pkg *p)
{
    const char *s = p->value[DF_DESCRIPTION];
    return s ? dp_text ("%.*s", (int) strcspn (s, "\n"), s) : "(no description available)";
}

BOS_SHARED const char *
dp_abbreviation (const struct dp_pkg *p)
{
    return dp_text ("%c%c%c", "uihrp"[p->want], "ncHUFWti"[p->state], " R"[p->eflag]);
}

static const char *
dp_source (const struct dp_pkg *p, int version)
{
    const char *source = p->value[DF_SOURCE], *paren = source ? strchr (source, '(') : NULL;

    if (!version)
        return source ? dp_text ("%.*s", (int) strcspn (source, " "), source) : p->set->name;
    if (paren)
        return dp_text ("%.*s", (int) strcspn (paren + 1, ")"), paren + 1);
    return p->value[DF_VERSION] ? p->value[DF_VERSION] : "";
}

/* The value of the field NAME, which may be one that is worked out; NULL if
   there is no such field. */
static const char *
dp_value (const struct dp_db *db, struct dp_pkg *p, const char *name)
{
    if (strchr (name, ':')) {
        if (!strcasecmp (name, "binary:Package"))
            return dp_name (p);
        if (!strcasecmp (name, "binary:Synopsis") || !strcasecmp (name, "binary:Summary"))
            return dp_synopsis (p);
        if (!db && !strncasecmp (name, "db:Status-", 10))
            return NULL;
        if (!strcasecmp (name, "db:Status-Abbrev"))
            return dp_abbreviation (p);
        if (!strcasecmp (name, "db:Status-Want"))
            return dp_wants[p->want];
        if (!strcasecmp (name, "db:Status-Status"))
            return dp_states[p->state];
        if (!strcasecmp (name, "db:Status-Eflag"))
            return dp_eflags[p->eflag];
        if (!strcasecmp (name, "source:Package"))
            return dp_source (p, 0);
        if (!strcasecmp (name, "source:Version"))
            return dp_source (p, 1);
        if (!strcasecmp (name, "source:Upstream-Version")) {
            struct dp_version v;
            int hard;
            dp_parse_version (savestring (dp_source (p, 1)), &v, &hard);
            return v.version;
        }
        if (!strcasecmp (name, "db-fsys:Files")) {
            struct dp_buffer b = { NULL, 0, 0 };
            if (db)
                dp_load_files (db, p);
            for (size_t i = 0; i < p->nfiles; i++) {
                dp_adds (&b, " ");
                dp_adds (&b, p->files[i]);
                dp_adds (&b, "\n");
            }
            return b.text ? b.text : "";
        }
        if (!strcasecmp (name, "db-fsys:Last-Modified")) {
            struct stat st;
            return db && !stat (dp_info_path (db, p, "list"), &st) ? dp_text ("%lld", (long long) st.st_mtime) : "";
        }
    }
    for (int i = 0; i < DF_KNOWN; i++)
        if (!strcasecmp (name, dp_known[i].name)) {
            if (i == DF_STATUS)
                return db ? dp_status_text (p) : NULL;
            if (i == DF_PACKAGE)
                return p->set->name;
            if ((i == DF_PENDING || i == DF_AWAITED) && p->value[i])
                return dp_text (" %s", p->value[i]);
            return p->value[i] ? p->value[i] : i == DF_ESSENTIAL || i == DF_PROTECTED || i == DF_MULTI ? "no" : "";
        }
    for (struct dp_extra *e = p->extra; e; e = e->next)
        if (!strcasecmp (name, e->name))
            return e->value;
    return NULL;
}

BOS_SHARED void
dp_show (const struct dp_db *db, struct dp_pkg *p, const struct dp_format *f, FILE *out)
{
    for (; f; f = f->next) {
        const char *value = f->field ? dp_value (db, p, f->text) : f->text;
        if (value && f->width)
            fprintf (out, "%*.*s", f->width, abs (f->width), value);
        else if (value)
            fputs (value, out);
    }
}

#endif
#endif
