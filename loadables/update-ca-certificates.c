/* SPDX-License-Identifier: MIT */
/* update-ca-certificates: put the certificates that this system trusts into
   /etc/ssl/certs, one by one and all in one file. Written for bash-os from the
   manual page and the observed behaviour of ca-certificates 20250419. */
#include <config.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include "loadables.h"
#include "bos-gnu-help.h"
#include "command-run.h"
#include "run-apart.h"

#define UC_NAME "update-ca-certificates"
#define UC_ALL "ca-certificates.crt"

static const char *uc_list = "/etc/ca-certificates.conf", *uc_shared = "/usr/share/ca-certificates";
static const char *uc_local = "/usr/local/share/ca-certificates", *uc_certs = "/etc/ssl/certs";
static const char *uc_hooks = "/etc/ca-certificates/update.d";

struct uc_names { char **name; size_t n; };

static struct uc_names uc_added, uc_removed;
static FILE *uc_bundle;                 /* all certificates in one file, in the making */

static void __attribute__ ((noreturn))
uc_end (int status)
{
    fflush (stdout);
    _exit (status);
}

static void __attribute__ ((noreturn))
uc_fail (const char *what, const char *path, int status)
{
    int e = errno;

    fflush (stdout);
    fprintf (stderr, UC_NAME ": cannot %s %s: %s\n", what, path, strerror (e));
    _exit (status);
}

static char *
uc_join (const char *folder, const char *name)
{
    char *path = xmalloc (strlen (folder) + strlen (name) + 2);

    sprintf (path, "%s/%s", folder, name);
    return path;
}

static void
uc_keep (struct uc_names *l, char *name)
{
    l->name = xrealloc (l->name, (l->n + 1) * sizeof *l->name);
    l->name[l->n++] = name;
}

static int
uc_order (const void *a, const void *b)
{
    return strcmp (*(char *const *) a, *(char *const *) b);
}

static void
uc_sort (struct uc_names *l)
{
    if (l->n)
        qsort (l->name, l->n, sizeof *l->name, uc_order);
}

/* ---- the folder of certificates, which is the current one ---- */

/* The text of the link PATH; NULL if it is not a link. */
static char *
uc_link (const char *path)
{
    static char text[PATH_MAX];
    ssize_t n = readlink (path, text, sizeof text - 1);

    if (n < 0)
        return NULL;
    text[n] = '\0';
    return text;
}

/* All links in FOLDER and the folders in it. */
static void
uc_links (const char *folder, struct uc_names *links)
{
    struct stat st;
    DIR *dir = opendir (folder);

    for (struct dirent *e; dir && (e = readdir (dir));) {
        if (!strcmp (e->d_name, ".") || !strcmp (e->d_name, ".."))
            continue;
        char *path = uc_join (folder, e->d_name);
        if (!lstat (path, &st) && S_ISDIR (st.st_mode))
            uc_links (path, links);
        else if (!lstat (path, &st) && S_ISLNK (st.st_mode)) {
            uc_keep (links, path);
            continue;
        }
        free (path);
    }
    if (dir)
        closedir (dir);
}

/* Remove the links that lead nowhere; for a FRESH start also those to the
   folders of certificates and to what is not a file. */
static void
uc_clear (int fresh)
{
    struct uc_names links = { 0 };
    struct stat st;

    uc_links (".", &links);
    uc_sort (&links);
    for (int stale = !fresh; stale < 2; stale++)
        for (size_t i = 0; i < links.n; i++) {
            const char *to = uc_link (links.name[i]);
            if (to && (stale ? stat (links.name[i], &st) || (fresh && !S_ISREG (st.st_mode))
                             : !strncmp (to, uc_shared, strlen (uc_shared)) || !strncmp (to, uc_local, strlen (uc_local)))
                && unlink (links.name[i]))
                uc_fail ("remove", links.name[i], 1);
        }
}

/* The name in the folder for the certificate PATH. */
static char *
uc_name (const char *path)
{
    const char *slash = strrchr (path, '/');
    size_t n = strlen (slash + 1);
    char *name = strcpy (xmalloc (n + 5), slash + 1);

    if (n >= 4 && !strcmp (name + n - 4, ".crt"))
        name[n - 4] = '\0';
    for (char *p = name; *p; p++)
        *p = *p == ' ' || *p == ',' ? '_' : *p == '(' || *p == ')' ? '=' : *p;
    return strcat (name, ".pem");
}

static void
uc_add (const char *path)
{
    char *name = uc_name (path), block[8192], last = '\n';
    const char *to = uc_link (name);
    struct stat st;
    size_t n;

    if (!to || strcmp (to, path)) {
        const char *at = !to && !lstat (name, &st) && S_ISDIR (st.st_mode) ? uc_join (name, strrchr (path, '/') + 1) : name;
        if ((unlink (at) && errno != ENOENT) || symlink (path, at))
            uc_fail ("make the link", at, 1);
        uc_keep (&uc_added, name);
    }
    FILE *in = fopen (path, "re");
    if (!in)
        uc_fail ("read", path, 1);
    while ((n = fread (block, 1, sizeof block, in))) {
        fwrite (block, 1, n, uc_bundle);
        last = block[n - 1];
    }
    if (last != '\n')
        putc ('\n', uc_bundle);
    fclose (in);
}

static void
uc_drop (const char *path)
{
    char *name = uc_name (path);

    if (!uc_link (name))
        return;
    if (unlink (name))
        uc_fail ("remove", name, 1);
    uc_keep (&uc_removed, name);
}

/* ---- where they come from ---- */

static void
uc_look (const char *folder, struct uc_names *found)
{
    DIR *dir = opendir (folder);
    struct stat st;

    for (struct dirent *e; dir && (e = readdir (dir));) {
        if (!strcmp (e->d_name, ".") || !strcmp (e->d_name, ".."))
            continue;
        char *path = uc_join (folder, e->d_name);
        size_t n = strlen (path);
        if (!lstat (path, &st) && S_ISDIR (st.st_mode))
            uc_look (path, found);
        else if (n > 4 && !strcmp (path + n - 4, ".crt") && !stat (path, &st) && S_ISREG (st.st_mode)) {
            uc_keep (found, path);
            continue;
        }
        free (path);
    }
    if (dir)
        closedir (dir);
}

static void
uc_folder (const char *folder)
{
    struct uc_names found = { 0 };

    uc_look (folder, &found);
    uc_sort (&found);
    for (size_t i = 0; i < found.n; i++)
        uc_add (found.name[i]);
}

/* What the list wants: with DROP the lines with "!", else the others. */
static void
uc_listed (int drop)
{
    char *line = NULL;
    size_t size = 0;
    ssize_t n;
    struct stat st;
    FILE *in = fopen (uc_list, "re");

    if (!in) {
        if (drop)
            fprintf (stderr, UC_NAME ": cannot read %s: %s\n", uc_list, strerror (errno));
        return;
    }
    /* A last line without an end does not count, as with Debian's. */
    while ((n = getline (&line, &size, in)) > 0 && line[n - 1] == '\n') {
        if (*line == '#' || drop != (*line == '!'))
            continue;
        char *name = line + drop, *end = line + n;
        while (name < end && strchr (" \t\n", *name))
            name++;
        while (end > name && strchr (" \t\n", end[-1]))
            end--;
        *end = '\0';
        if (!*name)
            continue;
        char *path = uc_join (uc_shared, name);
        if (drop)
            uc_drop (path);
        else if (stat (path, &st) || !S_ISREG (st.st_mode))
            fprintf (stderr, "W: %s not found, but listed in %s.\n", path, uc_list);
        else
            uc_add (path);
        free (path);
    }
    if (drop && ferror (in))
        fprintf (stderr, UC_NAME ": cannot read %s: %s\n", uc_list, strerror (errno));
    free (line);
    fclose (in);
}

/* ---- other programs ---- */

static int
uc_wait (pid_t pid)
{
    int status = 0;

    while (pid > 0 && waitpid (pid, &status, 0) < 0 && errno == EINTR)
        ;
    return pid < 0 ? 1 : WIFSIGNALED (status) ? 128 + WTERMSIG (status) : WEXITSTATUS (status);
}

/* Run ARGV with IN as its stdin, if that is a file. */
static pid_t
uc_start (const char **argv, int in, int quiet)
{
    fflush (NULL);
    pid_t pid = fork ();
    if (pid)
        return pid;
    if (!bos_pipe_ignored)
        signal (SIGPIPE, SIG_DFL);
    if (in >= 0)
        dup2 (in, 0);
    int none = quiet ? open ("/dev/null", O_WRONLY | O_CLOEXEC) : -1;
    if (none >= 0)
        dup2 (none, 1);
    bos_exec_program (argv[0], (char **) argv, environ, 1);
    int e = errno;
    fprintf (stderr, UC_NAME ": %s: %s\n", argv[0], e == ENOENT ? "not found" : strerror (e));
    _exit (e == ENOENT ? 127 : 126);
}

static void
uc_tell (FILE *out, const struct uc_names *l, char sign)
{
    for (size_t i = 0; i < l->n; i++)
        fprintf (out, "%c%s/%s\n", sign, uc_certs, l->name[i]);
}

/* The programs in the folder of hooks read what has changed. */
static void
uc_run_hooks (void)
{
    struct uc_names hooks = { 0 };
    struct stat st;
    DIR *dir = opendir (uc_hooks);

    if (!dir)
        return;
    printf ("Running hooks in %s...\n", uc_hooks);
    for (struct dirent *e; (e = readdir (dir));) {
        const char *p = e->d_name;
        while (isascii ((unsigned char) *p) && (isalnum ((unsigned char) *p) || *p == '_' || *p == '-'))
            p++;
        char *path = uc_join (uc_hooks, e->d_name);
        if (!*p && !stat (path, &st) && S_ISREG (st.st_mode) && !access (path, X_OK))
            uc_keep (&hooks, path);
    }
    closedir (dir);
    uc_sort (&hooks);
    for (size_t i = 0; i < hooks.n; i++) {
        const char *argv[] = { hooks.name[i], NULL };
        int fd[2];
        if (pipe2 (fd, O_CLOEXEC))
            uc_fail ("start", hooks.name[i], 1);
        pid_t pid = uc_start (argv, fd[0], 0);
        close (fd[0]);
        FILE *out = fdopen (fd[1], "w");
        if (out) {
            uc_tell (out, &uc_added, '+');
            uc_tell (out, &uc_removed, '-');
            fclose (out);
        }
        int status = uc_wait (pid);
        if (status)
            printf ("E: %s exited with code %d.\n", hooks.name[i], status);
    }
    puts ("done.");
}

/* ---- the program ---- */

static void
uc_main (int argc, char **argv)
{
    static const struct { const char *name; const char **folder; } paths[] = {
        { "--certsconf", &uc_list }, { "--certsdir", &uc_shared }, { "--localcertsdir", &uc_local },
        { "--etccertsdir", &uc_certs }, { "--hooksdir", &uc_hooks },
    };
    int verbose = 0, fresh = 0, all = 0;
    struct stat st;

    for (int i = 1; i < argc; i++) {
        size_t k = 0;
        while (k < sizeof paths / sizeof *paths && strcmp (argv[i], paths[k].name))
            k++;
        if (k < sizeof paths / sizeof *paths) {
            if (++i == argc) {
                fprintf (stderr, UC_NAME ": %s needs a path\n", paths[k].name);
                uc_end (2);
            }
            *paths[k].folder = argv[i];
        } else if (!strcmp (argv[i], "-v") || !strcmp (argv[i], "--verbose"))
            verbose = 1;
        else if (!strcmp (argv[i], "-f") || !strcmp (argv[i], "--fresh"))
            fresh = 1;
        else if (!strcmp (argv[i], "-d") || !strcmp (argv[i], "--default"))
            all = fresh = 1;
        else {
            if ((strcmp (argv[i], "-h") && strcmp (argv[i], "--help")) || !bos_gnu_help (UC_NAME))
                puts ("Usage: " UC_NAME " [--verbose] [--fresh]");
            uc_end (0);
        }
    }
    if (chdir (uc_certs))
        uc_fail ("change to", uc_certs, 2);
    if (stat (uc_list, &st) || !st.st_size)
        fresh = 1;
    if (fresh) {
        printf ("Clearing symlinks in %s...\n", uc_certs);
        fflush (stdout);
        uc_clear (1);
        puts ("done.");
    }
    printf ("Updating certificates in %s...\n", uc_certs);
    fflush (stdout);
    int fd = open (UC_ALL ".new", O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0 || !(uc_bundle = fdopen (fd, "w")))
        uc_fail ("create", UC_ALL ".new", 2);
    if (all)
        uc_folder (uc_shared);
    uc_listed (1);
    uc_listed (0);
    uc_folder (uc_local);
    fflush (uc_bundle);
    if (ferror (uc_bundle) || fstat (fd, &st) || fchmod (fd, 0644) || fclose (uc_bundle)) {
        int e = errno;
        unlink (UC_ALL ".new");
        errno = e;
        uc_fail ("write", UC_ALL ".new", 2);
    }
    if (uc_added.n + uc_removed.n) {
        uc_clear (0);
        const char *rehash[] = { "openssl", "rehash", verbose ? "-v" : ".", verbose ? "." : NULL, NULL };
        int status = uc_wait (uc_start (rehash, -1, !verbose));
        if (status)
            uc_end (status);
    }
    if (!st.st_size)                    /* what was there is better than nothing */
        unlink (UC_ALL ".new");
    else if (rename (UC_ALL ".new", UC_ALL))
        uc_fail ("replace", UC_ALL, 1);
    printf ("%zu added, %zu removed; done.\n", uc_added.n, uc_removed.n);
    uc_run_hooks ();
}

int
update_ca_certificates_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, uc_main);
}

char *update_ca_certificates_doc[] = {
    "Update the certificates that this system trusts.",
    "",
    "/etc/ssl/certs gets a link for each certificate that is listed in",
    "/etc/ca-certificates.conf, where \"!\" in front of a name drops it, and for",
    "each file NAME.crt below /usr/local/share/ca-certificates, and one file with",
    "all of them, ca-certificates.crt. The programs in the folder of hooks read",
    "the paths of what was added, with \"+\", and what was removed, with \"-\".",
    "",
    "Options:",
    "  -v, --verbose             show the links by which openssl finds certificates",
    "  -f, --fresh               remove the links first and make them anew",
    "  -d, --default             fresh, with all certificates of the system",
    "      --certsconf FILE      the list",
    "      --certsdir FOLDER     certificates of the system, for the list",
    "                            (/usr/share/ca-certificates)",
    "      --localcertsdir FOLDER  certificates that are always added",
    "      --etccertsdir FOLDER  where they go",
    "      --hooksdir FOLDER     the hooks (/etc/ca-certificates/update.d)",
    "  -h, --help                show this help",
    "",
    "Exit Status:",
    "0; other values if a file cannot be written.",
    (char *) NULL
};

struct builtin update_ca_certificates_struct = {
    "update-ca-certificates", update_ca_certificates_builtin, BUILTIN_ENABLED, update_ca_certificates_doc,
    "update-ca-certificates [-v] [-f] [OPTION]...", 0
};
