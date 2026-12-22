/* SPDX-License-Identifier: MIT */
/* dpkg-split: cut a Debian package into parts and put them together again.
   Written for bash-os from the manual pages (dpkg-split(1), deb-split(5)) and
   the observed behaviour of dpkg 1.22. */
#include <config.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <inttypes.h>
#include <signal.h>
#include <time.h>
#include "loadables.h"
#include "bos-gnu-help.h"
#include "run-apart.h"
#include "command-run.h"
#include "_d6_hmacmd5.h"
#include "dpkg-tool.h"

enum { DX_HEAD = 60 };                  /* bytes before each member of ar */

static const char dx_magic[] = "!<arch>\n";
static const char *dx_out, *dx_depot, *dx_msdos, *dx_quiet;
static long long dx_part_size;
static int dx_pipe_ignored, dx_read_one, dx_silent;

/* ---- one part ---- */

struct dx_part {
    const char *file, *version, *package, *pkg_version, *md5, *arch;
    long long total, every;             /* the size of the package, and of a part */
    long long offset, size;             /* of what is in this part */
    long long data, used;               /* where that begins in FILE, and FILE's size */
    int number, count;
};

/* Read N bytes of WHAT from IN. */
static void
dx_need (FILE *in, char *to, size_t n, const char *what, const char *file)
{
    if (fread (to, 1, n, in) == n)
        return;
    if (ferror (in))
        dp_error ("error reading %s: %s", file, strerror (errno));
    dp_error ("unexpected end of file in %s in %s", what, file);
}

/* The next line of *REST, which has the field WHAT. */
static char *
dx_line (char **rest, const char *file, const char *what)
{
    char *line = *rest, *end = strchr (line, '\n');

    if (!end)
        dp_error ("file '%s' is corrupt - missing newline after %s", file, what);
    *rest = end + 1;
    while (end > line && isspace ((unsigned char) end[-1]))
        end--;
    *end = '\0';
    return line;
}

static long long
dx_number (const char *s, const char *file, const char *what)
{
    char *end;

    errno = 0;
    intmax_t n = strtoimax (s, &end, 10);
    if (end == s || *end)
        dp_error ("file '%s' is corrupt - bad digit (code %d) in %s", file, *end, what);
    if (n < 0 || errno == ERANGE)
        dp_error ("file '%s' is corrupt; out of range integer in %s", file, what);
    return n;
}

/* The size in the head H of a member of FILE. */
static long long
dx_member_size (const char *h, const char *file)
{
    char name[17];
    size_t len = 16;
    long long n = 0;

    while (len && h[len - 1] == ' ')
        len--;
    if (len && h[len - 1] == '/')
        len--;
    memcpy (name, h, len);
    name[len] = '\0';

    int i = 48;
    while (i < 58 && h[i] == ' ')
        i++;
    for (; i < 58 && h[i] != ' '; i++) {
        if (!isdigit ((unsigned char) h[i]))
            dp_error ("invalid character '%c' in archive '%s' member '%s' size", h[i], file, name);
        n = n * 10 + (h[i] - '0');
    }
    return n;
}

/* What the file PATH is a part of; NULL if it is none. */
static struct dx_part *
dx_read (const char *path)
{
    FILE *in = strcmp (path, "-") ? fopen (path, "re") : stdin;
    char head[DX_HEAD + 1], *rest, *s, *slash;
    const char *why;
    long major, minor;
    struct stat st;

    if (!in)
        dp_error ("failed to read archive '%.255s': %s", path, strerror (errno));
    struct dx_part *p = xmalloc (sizeof *p);
    *p = (struct dx_part) { .file = path };
    if (fread (head, 1, 8, in) < 8 && ferror (in))
        dp_error ("error reading %s: %s", path, strerror (errno));
    if (feof (in) || memcmp (head, dx_magic, 8)) {
        if (in != stdin)
            fclose (in);
        return NULL;
    }
    head[DX_HEAD] = '\0';
    dx_need (in, head, DX_HEAD, "ar header", path);
    if (strncmp (head, "debian-split", 12) || (head[12] != ' ' && head[12] != '/')
        || strspn (head + 13, " ") < 3) {
        if (in != stdin)
            fclose (in);
        return NULL;
    }
    if (memcmp (head + 58, "`\n", 2))
        dp_error ("file '%s' is corrupt - bad magic at end of first header", path);
    long long size = dx_member_size (head, path), padded = size + (size & 1);
    if (!fstat (fileno (in), &st) && S_ISREG (st.st_mode) && padded > st.st_size)
        dp_error ("unexpected end of file in %s in %s", "reading header member", path);
    if (padded > 1 << 20)
        dp_error ("file '%s' is corrupt - its head is too long", path);
    rest = xmalloc ((size_t) padded + 1);
    dx_need (in, rest, (size_t) padded, "reading header member", path);
    if (size & 1 && rest[size] != '\n')
        dp_error ("file '%s' is corrupt - bad padding character (code %d)", path, rest[size]);
    rest[size] = '\0';
    if (memchr (rest, '\0', (size_t) size))
        dp_error ("file '%s' is corrupt - nulls in info section", path);

    s = dx_line (&rest, path, "format version number");
    if ((why = dp_format_version (s, &major, &minor)))
        dp_error ("file '%s' has invalid format version: %s", path, why);
    if (major != 2)
        dp_error ("file '%s' is format version %ld.%ld; get a newer dpkg-split", path, major, minor);
    p->version = dp_text ("%ld.%ld", major, minor);
    p->package = dx_line (&rest, path, "package name");
    p->pkg_version = dx_line (&rest, path, "package version number");
    p->md5 = dx_line (&rest, path, "package file MD5 checksum");
    if (strlen (p->md5) != 32 || strspn (p->md5, "0123456789abcdef") != 32)
        dp_error ("file '%s' is corrupt - bad MD5 checksum '%.250s'", path, p->md5);
    p->total = dx_number (dx_line (&rest, path, "archive total size"), path, "archive total size");
    p->every = dx_number (dx_line (&rest, path, "archive part offset"), path, "archive part offset");
    s = dx_line (&rest, path, "archive part numbers");
    if (!(slash = strchr (s, '/')))
        dp_error ("file '%s' is corrupt - no slash between archive part numbers", path);
    *slash++ = '\0';
    long long n = dx_number (slash, path, "number of archive parts");
    if (n <= 0 || n > INT_MAX)
        dp_error ("file '%s' is corrupt - bad number of archive parts", path);
    p->count = (int) n;
    n = dx_number (s, path, "archive parts number");
    if (n <= 0 || n > p->count)
        dp_error ("file '%s' is corrupt - bad archive part number", path);
    p->number = (int) n;
    p->arch = *rest ? dx_line (&rest, path, "package architecture") : NULL;

    dx_need (in, head, DX_HEAD, "reading data part member ar header", path);
    if (memcmp (head + 58, "`\n", 2))
        dp_error ("file '%s' is corrupt - bad magic at end of second header", path);
    if (strncmp (head, "data", 4))
        dp_error ("file '%s' is corrupt - second member is not data member", path);
    p->size = dx_member_size (head, path);
    if (p->every <= 0 || p->total / p->every + (p->total % p->every != 0) != p->count)
        dp_error ("file '%s' is corrupt - wrong number of parts for quoted sizes", path);
    p->offset = (p->number - 1) * p->every;
    if (p->size != (p->number == p->count ? p->total - p->offset : p->every))
        dp_error ("file '%s' is corrupt - size is wrong for quoted part number", path);
    p->data = 8 + DX_HEAD + padded + DX_HEAD;
    p->used = p->data + p->size + (p->size & 1);
    if (!fstat (fileno (in), &st) && S_ISREG (st.st_mode) && st.st_size < p->used)
        dp_error ("file '%s' is corrupt - too short", path);
    if (in != stdin)
        fclose (in);
    dx_read_one = 1;
    return p;
}

/* The same for a file that has to be a part. */
static struct dx_part *
dx_must_read (const char *path)
{
    int first = !dx_read_one;
    struct dx_part *p = dx_read (path);

    if (!p)                             /* the reason dpkg gives is an old one */
        dp_error ("file '%s' is not an archive part: %s", path, strerror (first ? ENOTTY : 0));
    return p;
}

static void
dx_show (const struct dx_part *p)
{
    printf ("%s:\n"
            "    Part format version:            %s\n"
            "    Part of package:                %s\n"
            "        ... version:                %s\n"
            "        ... architecture:           %s\n"
            "        ... MD5 checksum:           %s\n"
            "        ... length:                 %lld bytes\n"
            "        ... split every:            %lld bytes\n"
            "    Part number:                    %d/%d\n"
            "    Part length:                    %lld bytes\n"
            "    Part offset:                    %lld bytes\n"
            "    Part file size (used portion):  %lld bytes\n\n",
            p->file, p->version, p->package, p->pkg_version, p->arch ? p->arch : "<unknown>", p->md5, p->total,
            p->every, p->number, p->count, p->size, p->offset, p->used);
}

static int
dx_info (char **args)
{
    if (!*args)
        dp_usage ("--%s requires one or more part file arguments", "info");
    for (; *args; args++) {
        const struct dx_part *p = dx_read (*args);
        if (p)
            dx_show (p);
        else
            printf ("file '%s' is not an archive part\n", *args);
        if (fflush (stdout))
            break;
    }
    return 0;
}

/* ---- putting parts together ---- */

/* Put the parts in LIST, all of them, together in the file PATH. */
static void
dx_assemble (struct dx_part **list, const char *path)
{
    int count = list[0]->count;
    char buffer[65536];

    printf (count == 1 ? "Putting package %s together from %d part: " : "Putting package %s together from %d parts: ",
            list[0]->package, count);
    FILE *out = fopen (path, "we");
    if (!out)
        dp_error ("unable to open output file '%.250s': %s", path, strerror (errno));
    for (int i = 0; i < count; i++) {
        const struct dx_part *p = list[i];
        FILE *in = fopen (p->file, "re");
        if (!in)
            dp_error ("unable to (re)open input part file '%.250s': %s", p->file, strerror (errno));
        if (fseeko (in, p->data, SEEK_SET))
            dp_error ("unable to read part file '%s': %s", p->file, strerror (errno));
        for (long long left = p->size; left > 0;) {
            size_t n = left < (long long) sizeof buffer ? (size_t) left : sizeof buffer;
            dx_need (in, buffer, n, "split package part", p->file);
            if (fwrite (buffer, 1, n, out) != n)
                dp_error ("unable to write file '%s': %s", path, strerror (errno));
            left -= (long long) n;
        }
        fclose (in);
        printf ("%d ", i + 1);
        fflush (stdout);
    }
    if (fflush (out))
        dp_error ("unable to flush file '%s': %s", path, strerror (errno));
    if (fsync (fileno (out)) && errno != EINVAL && errno != EROFS)
        dp_error ("unable to sync file '%s': %s", path, strerror (errno));
    if (fclose (out))
        dp_error ("unable to close file '%s': %s", path, strerror (errno));
    puts ("done");
}

/* Do A and B come from cutting the same package? */
static int
dx_same (const struct dx_part *a, const struct dx_part *b)
{
    return !strcmp (a->md5, b->md5) && a->every == b->every && a->count == b->count && a->total == b->total
        && !strcmp (a->package, b->package) && !strcmp (a->pkg_version, b->pkg_version);
}

static int
dx_join (char **args)
{
    size_t n = 0;
    struct dx_part **parts;

    if (!*args)
        dp_usage ("--%s requires one or more part file arguments", "join");
    while (args[n])
        n++;
    parts = xmalloc (n * sizeof *parts);
    for (size_t i = 0; i < n; i++)
        parts[i] = dx_must_read (args[i]);
    /* the lowest part is the one that the others are compared with */
    const struct dx_part *ref = parts[n - 1];
    for (size_t i = n; i-- > 0;)
        if (parts[i]->number < ref->number)
            ref = parts[i];
    struct dx_part **list = xmalloc ((n + 1) * sizeof *list);
    memset (list, 0, (n + 1) * sizeof *list);
    for (size_t i = n; i-- > 0;) {
        struct dx_part *p = parts[i];
        if (!dx_same (p, ref)) {
            dx_show (p);
            dx_show (ref);
            fflush (stdout);
            dp_error ("files '%.250s' and '%.250s' are not parts of the same file", p->file, ref->file);
        }
        for (size_t j = i + 1; j < n; j++)
            if (parts[j]->number == p->number)
                dp_error ("there are several versions of part %d - at least '%.250s' and '%.250s'", p->number,
                          p->file, parts[j]->file);
        if ((size_t) p->number <= n)    /* else one of the first N is missing */
            list[p->number - 1] = p;
    }
    for (int i = 0; i < ref->count; i++)
        if (!list[i])
            dp_error ("part %d is missing", i + 1);
    const char *path = dx_out;
    if (!path)
        path = dp_text ("%s_%s_%s.deb", ref->package, ref->pkg_version, ref->arch ? ref->arch : "unknown");
    dx_assemble (list, path);
    return 0;
}

/* ---- the depot, where parts wait for the others ---- */

/* A file in the depot. Its name says which part it is: MD5.EVERY.NUMBER.COUNT,
   the numbers in hexadecimal. */
struct dx_file {
    const char *path, *md5;             /* MD5 is NULL for one that is no part */
    long long every;
    int number, count, done;
};

/* Take NAME apart into F. */
static int
dx_file_name (const char *name, struct dx_file *f)
{
    char *end;

    if (strspn (name, "0123456789abcdef") != 32 || name[32] != '.')
        return 0;
    f->md5 = dp_text ("%.32s", name);
    f->every = strtoll (name + 33, &end, 16);
    if (end == name + 33 || *end != '.')
        return 0;
    name = end + 1;
    f->number = (int) strtol (name, &end, 16);
    if (end == name || *end != '.')
        return 0;
    name = end + 1;
    f->count = (int) strtol (name, &end, 16);
    return end > name && !*end;
}

/* All files of the depot, the last one first; *COUNT of them. */
static struct dx_file *
dx_scan (size_t *count)
{
    DIR *d = opendir (dx_depot);
    struct dx_file *all = NULL;
    size_t n = 0;

    *count = 0;
    if (!d && errno == ENOENT)
        return NULL;
    if (!d)
        dp_error ("unable to read depot directory '%.250s': %s", dx_depot, strerror (errno));
    for (struct dirent *e; (e = readdir (d));) {
        if (*e->d_name == '.')
            continue;
        struct dx_file f = { .path = dp_text ("%s/%s", dx_depot, e->d_name) };
        if (!dx_file_name (e->d_name, &f))
            f.md5 = NULL;
        all = xrealloc (all, (n + 1) * sizeof *all);
        all[n++] = f;
    }
    closedir (d);
    for (size_t i = 0; i < n / 2; i++) {
        struct dx_file f = all[i];
        all[i] = all[n - 1 - i];
        all[n - 1 - i] = f;
    }
    *count = n;
    return all;
}

static int
dx_fits (const struct dx_file *f, const struct dx_part *p)
{
    return f->md5 && !strcmp (f->md5, p->md5) && f->every == p->every && f->count == p->count;
}

static int
dx_auto (char **args)
{
    size_t n;

    if (!dx_out)
        dp_usage ("--auto requires the use of the --output option");
    if (!args[0] || args[1])
        dp_usage ("--auto requires exactly one part file argument");
    struct dx_part *p = dx_read (args[0]);
    if (!p) {
        if (!dx_quiet)
            printf ("File '%.250s' is not part of a multipart archive.\n", args[0]);
        return 1;
    }
    struct dx_file *files = dx_scan (&n);
    struct dx_part **parts = xmalloc ((n + 1) * sizeof *parts), **list;
    size_t have = 0, wanted = 0;
    parts[have++] = p;
    for (size_t i = 0; i < n; i++)
        if (dx_fits (files + i, p)) {
            struct dx_part *q = dx_must_read (files[i].path);
            if (q->number != p->number && dx_same (p, q))
                parts[have++] = q;
        }
    /* there are at most HAVE different ones, so a longer list is not complete */
    char *known = xmalloc (have + 1);
    memset (known, 0, have + 1);
    size_t different = 0;
    list = xmalloc (have * sizeof *list);
    for (size_t i = 0; i < have; i++)
        if ((size_t) parts[i]->number <= have && !known[parts[i]->number]) {
            known[parts[i]->number] = 1;
            list[parts[i]->number - 1] = parts[i];
            different++;
        }
    if (different == (size_t) p->count) {
        dx_assemble (list, dx_out);
        for (size_t i = 0; i < n; i++)
            if (dx_fits (files + i, p) && unlink (files[i].path))
                dp_error ("unable to delete used-up depot file '%.250s': %s", files[i].path, strerror (errno));
        return 0;
    }

    const char *new = dp_text ("%s/t.%lx", dx_depot, (unsigned long) getpid ());
    const char *path = dp_text ("%s/%s.%llx.%x.%x", dx_depot, p->md5, p->every, p->number, p->count);
    FILE *in = fopen (p->file, "re"), *out;
    char buffer[65536];
    if (!in)
        dp_error ("unable to reopen part file '%.250s': %s", p->file, strerror (errno));
    if (!(out = fopen (new, "we")))
        dp_error ("unable to open new depot file '%.250s': %s", new, strerror (errno));
    for (long long left = p->used; left > 0;) {
        size_t k = left < (long long) sizeof buffer ? (size_t) left : sizeof buffer;
        dx_need (in, buffer, k, "extracting split part", p->file);
        if (fwrite (buffer, 1, k, out) != k)
            dp_error ("unable to write file '%s': %s", new, strerror (errno));
        left -= (long long) k;
    }
    fclose (in);
    if (fflush (out) || fsync (fileno (out)) || fclose (out))
        dp_error ("unable to write file '%s': %s", new, strerror (errno));
    if (rename (new, path))
        dp_error ("unable to rename new depot file '%.250s' to '%.250s': %s", new, path, strerror (errno));

    printf ("Part %d of package %s filed (still want ", p->number, p->package);
    for (int pass = 0, said = 0; pass < 2; pass++)
        for (int i = 1; i <= p->count; i++) {
            size_t j;
            for (j = 0; j < have && parts[j]->number != i; j++)
                ;
            if (j < have)
                continue;
            if (!pass)
                wanted++;
            else
                printf ("%s%d", !said ? "" : (size_t) said + 1 < wanted ? ", " : " and ", i), said++;
        }
    puts (").");
    return 0;
}

static int
dx_list (char **args)
{
    size_t n, junk = 0;
    struct stat st;

    if (*args)
        dp_usage ("--%s takes no arguments", "listq");
    struct dx_file *files = dx_scan (&n);
    for (size_t i = 0; i < n; i++) {
        if (files[i].md5)
            continue;
        if (!junk++)
            puts ("Junk files left around in the depot directory:");
        if (lstat (files[i].path, &st))
            dp_error ("unable to stat '%.250s': %s", files[i].path, strerror (errno));
        if (S_ISREG (st.st_mode))
            printf (" %s (%lld bytes)\n", files[i].path, (long long) st.st_size);
        else
            printf (" %s (not a plain file)\n", files[i].path);
    }
    if (junk)
        putchar ('\n');
    for (size_t i = 0; i < n; i++) {
        if (!files[i].md5 || files[i].done)
            continue;
        const struct dx_part *p = dx_must_read (files[i].path);
        long long total = 0;
        printf ("Packages not yet reassembled:\n Package %s: part(s) ", p->package);
        files[i].done = 1;
        for (int k = 1; k <= p->count; k++)
            for (size_t j = i; j < n; j++)
                if (dx_fits (files + j, p) && files[j].number == k) {
                    if (lstat (files[j].path, &st))
                        dp_error ("unable to stat '%.250s': %s", files[j].path, strerror (errno));
                    if (!S_ISREG (st.st_mode))
                        dp_error ("part file '%.250s' is not a plain file", files[j].path);
                    printf ("%d ", k);
                    total += st.st_size;
                    files[j].done = 1;
                    break;
                }
        printf ("(total %lld bytes)\n", total);
    }
    return 0;
}

static int
dx_discard (char **args)
{
    size_t n;
    struct dx_file *files = dx_scan (&n);

    for (int parts = 0; parts < 2; parts++)
        for (size_t i = 0; i < n; i++) {
            if (!files[i].md5 != !parts)
                continue;
            if (parts && *args) {
                const struct dx_part *p = dx_must_read (files[i].path);
                char **a;
                for (a = args; *a && strcmp (*a, p->package); a++)
                    ;
                if (!*a)
                    continue;
            }
            if (unlink (files[i].path))
                dp_error ("unable to discard '%.250s': %s", files[i].path, strerror (errno));
            printf ("Deleted %s.\n", files[i].path);
        }
    return 0;
}

/* ---- cutting ---- */

/* What dpkg-deb says about the package PATH. */
static const struct dp_pkg *
dx_control (const char *path)
{
    int ends[2], status;

    fflush (stdout);
    if (pipe (ends) < 0)
        dp_error ("failed to create pipe: %s", strerror (errno));
    pid_t pid = fork ();
    if (pid < 0)
        dp_error ("fork failed: %s", strerror (errno));
    if (!pid) {
        char *argv[] = { "dpkg-deb", "--info", (char *) path, "control", NULL };
        if (ends[1] != STDOUT_FILENO) {
            dup2 (ends[1], STDOUT_FILENO);
            close (ends[1]);
        }
        if (ends[0] != STDOUT_FILENO)
            close (ends[0]);
        bos_run_program (argv[0], argv, NULL);
        execvp (argv[0], argv);
        fprintf (stderr, "dpkg-split (subprocess): unable to execute %s (%s): %s\n", "package field value extraction",
                 argv[0], strerror (errno));
        _exit (2);
    }
    close (ends[1]);
    const struct dp_pkg *p = dp_read_control_from ("<dpkg-deb --info pipe>", ends[0]);
    close (ends[0]);
    while (waitpid (pid, &status, 0) < 0 && errno == EINTR)
        ;
    if (!WIFEXITED (status) || WEXITSTATUS (status))
        dp_error ("package field value extraction subprocess returned error exit status %d",
                  WIFEXITED (status) ? WEXITSTATUS (status) : 128 + WTERMSIG (status));
    return p;
}

/* The time that members get. */
static long long
dx_time (void)
{
    const char *epoch = bos_exported ("SOURCE_DATE_EPOCH");
    char *end;

    if (!epoch || !*epoch)
        return time (NULL);
    errno = 0;
    long long t = strtoll (epoch, &end, 10);
    if (errno)
        dp_error ("unable to parse timestamp '%.255s': %s", epoch, strerror (errno));
    if (end == epoch || *end)
        dp_error ("unable to parse timestamp '%.255s'", epoch);
    return t;
}

/* PREFIX for names as MS-DOS has them, with EXTRA to come after it. A sign
   that is no letter, digit or plus stays, but then the next one is passed
   over and what follows moves down by one: the names have to be Debian's. */
static const char *
dx_short_name (const char *prefix, const char *extra)
{
    const char *slash = strrchr (prefix, '/');
    size_t start = slash ? (size_t) (slash + 1 - prefix) : 0, room = strlen (extra) < 8 ? 8 - strlen (extra) : 0;
    char *name = dp_text ("%s", prefix), *base = name + start;
    size_t len = strlen (base);

    for (size_t from = 0, to = 0; from < len; from++, to++) {
        unsigned char c = (unsigned char) base[from];
        if (c == '+')
            base[to] = 'x';
        else if (c < 128 && isalnum (c))
            base[to] = (char) tolower (c);
        else
            from++;
    }
    if (len > room)
        base[room] = '\0';
    return name;
}

static void
dx_put_head (FILE *out, const char *name, long long when, long long size)
{
    if (when > 999999999999)
        dp_error ("ar member time %lld too large", when);
    fprintf (out, "%-16s%-12lld0     0     100644  %-10lld`\n", name, when, size);
}

static int
dx_split (char **args)
{
    char buffer[65536];
    unsigned char sum[16];
    char md5[33];
    d6_md5_ctx md;
    struct stat st;

    if (!args[0])
        dp_usage ("--split needs a source filename argument");
    if (args[1] && args[2])
        dp_usage ("--split takes at most a source filename and destination prefix");
    const char *source = args[0], *prefix = args[1];
    size_t n = strlen (source);
    if (!prefix)
        prefix = n >= 4 && !strcmp (source + n - 4, ".deb") ? dp_text ("%.*s", (int) n - 4, source) : source;
    FILE *in = fopen (source, "re");
    if (!in)
        dp_error ("unable to open source file '%.250s': %s", source, strerror (errno));
    if (fstat (fileno (in), &st))
        dp_error ("unable to fstat source file: %s", strerror (errno));
    if (!S_ISREG (st.st_mode))
        dp_error ("source file '%.250s' not a plain file", source);
    const struct dp_pkg *p = dx_control (source);

    d6_md5_init (&md);
    long long total = 0;
    while ((n = fread (buffer, 1, sizeof buffer, in)) > 0) {
        d6_md5_update (&md, (unsigned char *) buffer, n);
        total += (long long) n;
    }
    if (ferror (in))
        dp_error ("cannot compute MD5 digest for file '%s': %s", source, strerror (errno));
    d6_md5_final (&md, sum);
    for (int i = 0; i < 16; i++)
        snprintf (md5 + 2 * i, 3, "%02x", sum[i]);
    rewind (in);

    long long when = dx_time (), count = total / dx_part_size + (total % dx_part_size != 0);
    const char *version = dp_version_text (&p->version), *arch = dp_arch (p);
    printf (count == 1 ? "Splitting package %s into %lld part: " : "Splitting package %s into %lld parts: ",
            p->set->name, count);
    for (long long i = 1; i <= count; i++) {
        const char *extra = dp_text ("%lldof%lld", i, count);
        const char *path = dx_msdos ? dp_text ("%s%s.deb", dx_short_name (prefix, extra), extra)
            : dp_text ("%s.%s.deb", prefix, extra);
        long long size = i < count ? dx_part_size : total - (count - 1) * dx_part_size;
        const char *head = dp_text ("%s\n%s\n%s\n%s\n%lld\n%lld\n%lld/%lld\n%s\n", "2.1", p->set->name, version, md5,
                                    total, dx_part_size, i, count, arch);
        int fd = open (path, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0644);
        FILE *out = fd < 0 ? NULL : fdopen (fd, "w");
        if (!out)
            dp_error ("unable to create '%.255s': %s", path, strerror (errno));
        fputs (dx_magic, out);
        dx_put_head (out, "debian-split", when, (long long) strlen (head));
        fputs (head, out);
        if (strlen (head) & 1)
            putc ('\n', out);
        dx_put_head (out, dp_text ("data.%lld", i), when, size);
        for (long long left = size; left > 0;) {
            size_t k = left < (long long) sizeof buffer ? (size_t) left : sizeof buffer;
            dx_need (in, buffer, k, "split package part", source);
            if (fwrite (buffer, 1, k, out) != k)
                break;
            left -= (long long) k;
        }
        if (size & 1)
            putc ('\n', out);
        if (ferror (out) || fflush (out) || (fsync (fd) && errno != EINVAL && errno != EROFS) || fclose (out))
            dp_error ("unable to write file '%s': %s", path, strerror (errno));
        printf ("%lld ", i);
        fflush (stdout);
    }
    puts ("done");
    fclose (in);
    return 0;
}

/* ---- the command line ---- */

static int
dx_help (char **args)
{
    if (!bos_gnu_help ("dpkg-split"))
        builtin_help ();
    return 0;
}

static int
dx_version (char **args)
{
    puts ("Debian 'dpkg-split' package split/join tool; version 1.22.22 (" DP_NATIVE ").");
    return 0;
}

static void
dx_set_size (const char *value)
{
    char *end;

    errno = 0;
    long n = strtol (value, &end, 10);
    if (end == value || *end)
        dp_usage ("invalid integer for --%s: '%.250s'", "partsize", value);
    if (n <= 0 || errno == ERANGE || n > INT_MAX >> 10)
        dp_usage ("part size is far too large or is not positive");
    if (n <= 1)
        dp_usage ("part size must be at least %d KiB (to allow for header)", 2);
    dx_part_size = (n - 1) << 10;       /* one is for the head */
}

static const struct dp_option dx_options[] = {
    { "split", 's', DO_FLAG, dx_split, NULL, NULL }, { "join", 'j', DO_FLAG, dx_join, NULL, NULL },
    { "info", 'I', DO_FLAG, dx_info, NULL, NULL }, { "auto", 'a', DO_FLAG, dx_auto, NULL, NULL },
    { "listq", 'l', DO_FLAG, dx_list, NULL, NULL }, { "discard", 'd', DO_FLAG, dx_discard, NULL, NULL },
    { "help", '?', DO_FLAG, dx_help, NULL, NULL }, { "version", 0, DO_FLAG, dx_version, NULL, NULL },
    { "depotdir", 0, DO_VALUE, NULL, &dx_depot, NULL }, { "admindir", 0, DO_VALUE, NULL, &dp_admindir, NULL },
    { "root", 0, DO_VALUE, NULL, NULL, dp_set_root }, { "partsize", 'S', DO_VALUE, NULL, NULL, dx_set_size },
    { "output", 'o', DO_VALUE, NULL, &dx_out, NULL }, { "npquiet", 'Q', DO_FLAG, NULL, &dx_quiet, NULL },
    { "msdos", 0, DO_FLAG, NULL, &dx_msdos, NULL }, { NULL, 0, 0, NULL, NULL, NULL }
};

static void
dx_main (int argc, char **argv)
{
    dx_out = dx_depot = dx_msdos = dx_quiet = NULL;
    dx_part_size = 449 << 10;
    dx_read_one = 0;
    umask (022);
    dp_hint = "Type dpkg-split --help for help.";
    dp_begin ("dpkg-split", dx_pipe_ignored);
    dp_folders_begin ();
    int at = dp_options (argc, argv, dx_options);
    dp_folders_end ();
    if (!dp_action)
        dp_usage ("need an action option");
    dx_silent = dp_action->action == dx_split || dp_action->action == dx_join || dp_action->action == dx_auto
        || dp_action->action == dx_discard;
    if (!dx_depot) {
        dx_depot = dp_text ("%s/parts", dp_admindir);
        if (dp_action->action == dx_auto && argv[at] && !argv[at + 1] && dx_out && mkdir (dx_depot, 0755)
            && errno != EEXIST)
            dp_error ("cannot create directory %s: %s", dx_depot, strerror (errno));
    }
    int status = dp_action->action (argv + at);
    if (dx_silent && !status) {         /* the file was written, that counts */
        fflush (stdout);
        dp_end (0);
    }
    dp_exit (status);
}

int
dpkg_split_builtin (WORD_LIST *list)
{
    struct sigaction now;

    dx_pipe_ignored = !sigaction (SIGPIPE, NULL, &now) && now.sa_handler == SIG_IGN;
    return bos_run_apart (list, dx_main);
}

char *dpkg_split_doc[] = {
    "Cut a Debian package into smaller files, and put them together again.",
    "",
    "Actions, one of them:",
    "  -s, --split FILE [PREFIX]",
    "                           cut FILE into PREFIX.1ofN.deb, PREFIX.2ofN.deb, ...;",
    "                           without PREFIX they get the name of FILE",
    "  -j, --join PART...       put all parts of a package together",
    "  -I, --info PART...       say what each PART belongs to",
    "  -a, --auto -o FILE PART  keep PART in the depot, or make FILE if it was the",
    "                           last one that was missing",
    "  -l, --listq              what is in the depot",
    "  -d, --discard [PACKAGE]...",
    "                           remove the parts of PACKAGE, or all, from the depot",
    "  -?, --help               show this help",
    "      --version            show the version",
    "",
    "Options:",
    "  -S, --partsize=N         no part is larger than N KiB; 450 is usual",
    "  -o, --output=FILE        the package that --join or --auto makes",
    "  -Q, --npquiet            --auto says nothing if PART is not a part",
    "      --msdos              short names in small letters: at most 8 before .deb",
    "      --depotdir=FOLDER    the depot; the folder parts of the database is usual",
    "      --admindir=FOLDER    the folder of the database; /var/lib/dpkg is usual",
    "      --root=FOLDER        the folder that has the system in it",
    "",
    "Exit Status:",
    "0; 1 if --auto got a file that is not a part; 2 for errors.",
    (char *) NULL
};

struct builtin dpkg_split_struct = {
    "dpkg-split", dpkg_split_builtin, BUILTIN_ENABLED, dpkg_split_doc,
    "dpkg-split [OPTION]... ACTION [ARGUMENT]...", 0
};
