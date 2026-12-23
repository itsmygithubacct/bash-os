/* SPDX-License-Identifier: MIT */
/* gzexe turns a program into a shell script with the program behind it in
   compressed form. The script unpacks it into a new folder that only its
   user can enter, runs it there under its own name and removes the folder.
   The second line, skip=N, says at which line the program begins; that is
   how gzexe -d finds it, in files of gzip's own gzexe too. */
#include <config.h>
#include "loadables.h"
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "unpack-run.h"

extern char *dist_version;
extern int bashos_gzexe (WORD_LIST *, const char *, char *, char **);

static const char gx_script[] =
    "#!/bin/sh\n"
    "skip=16\n"
    "# From line 16 on this is a program, compressed with %s. %s -d gives it back.\n"
    "mask=`umask`\n"
    "umask 77\n"
    "dir=`mktemp -d \"${TMPDIR:-/tmp}/%s.XXXXXXXXXX\"` || exit 1\n"
    "trap 'rm -rf \"$dir\"' 0\n"
    "trap : 2 3\n"
    "trap 'exit 129' 1; trap 'exit 141' 13; trap 'exit 143' 15\n"
    "file=$dir/${0##*/}\n"
    "if tail -n +$skip < \"$0\" | %s -cd > \"$file\" && chmod 700 \"$file\"; then umask \"$mask\"\n"
    "else echo \"$0: cannot be unpacked\" >&2; exit 1\n"
    "fi\n"
    "\"$file\" \"$@\"\n"
    "exit $?\n";

/* Programs that the script needs, or that a system needs to run it. */
static int
gx_needed (const char *file, const char *tool)
{
    static const char *const names[] = {
        "basename", "bash", "bash-os", "busybox", "cat", "chmod", "cp", "dash", "dirname", "expr", "gzip", "ln",
        "mkdir", "mktemp", "mv", "printf", "rm", "sed", "sh", "sleep", "tail", "test"
    };
    const char *slash = strrchr (file, '/'), *base = slash ? slash + 1 : file;
    for (size_t i = 0; i < sizeof names / sizeof *names; i++)
        if (!strcmp (base, names[i]))
            return 1;
    return !strcmp (base, tool);
}

/* The offset behind the script of FD, or 0 when it is not a file of gzexe. */
static off_t
gx_packed (int fd)
{
    char text[16384];
    ssize_t n = pread (fd, text, sizeof text - 1, 0);
    long skip;
    char *end, *p = text;

    if (n < 20)
        return 0;
    text[n] = '\0';
    if (strncmp (p, "#!", 2) || !(p = strchr (p, '\n')) || strncmp (p, "\nskip=", 6) || p[6] < '1' || p[6] > '9')
        return 0;
    skip = strtol (p + 6, &end, 10);
    if (*end != '\n' || skip > 1000)
        return 0;
    p = text;
    for (long line = 1; line < skip; line++) {
        p = memchr (p, '\n', (size_t) (text + n - p));
        if (!p++)
            return 0;
    }
    return p - text;
}

/* Does the text at AT look like what TOOL writes? */
static int
gx_magic (int fd, off_t at, const char *tool)
{
    unsigned char b[3];
    return pread (fd, b, 3, at) == 3
           && (*tool == 'g' ? b[0] == 0x1f && b[1] == 0x8b : b[0] == 'B' && b[1] == 'Z' && b[2] == 'h');
}

/* FILE also gets the name FILE~, in place of what had it. The link to
   the old file is made under another name first, so that there is a file
   with each name at any time. */
static int
gx_backup (const char *file, const char *backup, const char *work)
{
    if (linkat (AT_FDCWD, file, AT_FDCWD, work, 0) == 0) {
        /* Two names of one file: the rename does nothing and WORK stays. */
        int rc = rename (work, backup), saved = errno;
        unlink (work);
        errno = saved;
        return rc;
    }
    if (errno != EPERM && errno != ENOTSUP && errno != EMLINK && errno != ENOSYS)
        return -1;
    /* No links here: a copy. */
    struct stat st;
    char buf[65536];
    ssize_t n = 0;
    int from = open (file, O_RDONLY | O_CLOEXEC), to = -1, ok = 0;
    if (from >= 0 && fstat (from, &st) == 0
        && (to = open (work, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600)) >= 0) {
        ok = 1;
        while (ok && (n = read (from, buf, sizeof buf)) > 0)
            ok = write (to, buf, (size_t) n) == n;
        struct timespec times[2] = { st.st_atim, st.st_mtim };
        ok = ok && n == 0 && fchmod (to, st.st_mode & 07777) == 0 && futimens (to, times) == 0 && fsync (to) == 0
             && rename (work, backup) == 0;
    }
    int saved = errno;
    if (to >= 0) {
        close (to);
        if (!ok)
            unlink (work);
    }
    if (from >= 0)
        close (from);
    errno = saved;
    return ok ? 0 : -1;
}

static int
gx_one (const char *file, int unpack, const char *self, char *tool)
{
    size_t len = strlen (file);
    char *work = xmalloc (3 * (len + 16)), *spare = work + len + 16, *backup = spare + len + 16;
    struct stat st, now;
    int fd = open (file, O_RDONLY | O_CLOEXEC | O_NONBLOCK), out = -1, rc = EXECUTION_FAILURE, status = 1;
    off_t at;

    *work = '\0';
    if (fd < 0 || fstat (fd, &st) < 0 || !S_ISREG (st.st_mode)) {
        /* Debian's gzexe passes over such a name, and bzexe fails. */
        builtin_error (*tool == 'g' ? "%s is not a readable regular file" : "%s not a file", file);
        if (*tool == 'g')
            rc = EXECUTION_SUCCESS;
        goto out;
    }
    at = gx_packed (fd);
    if (at && !gx_magic (fd, at, tool))
        at = 0;
    if (unpack ? !at : at != 0) {
        if (unpack)
            builtin_error ("%s probably not in %s format, file unchanged", file, self);
        else {
            builtin_error ("%s is already %s'd", file, self);
            rc = EXECUTION_SUCCESS;
        }
        goto out;
    }
    if (st.st_mode & (S_ISUID | S_ISGID)) {
        builtin_error ("%s has %s permission, unchanged", file, st.st_mode & S_ISUID ? "setuid" : "setgid");
        rc = EXECUTION_SUCCESS;
        goto out;
    }
    if (!unpack && gx_needed (file, tool)) {
        builtin_error ("%s might depend on itself", file);
        rc = EXECUTION_SUCCESS;
        goto out;
    }

    const char *slash = strrchr (file, '/');
    sprintf (work, "%.*s.%sXXXXXX", (int) (slash ? slash + 1 - file : 0), file, "gx");
    sprintf (backup, "%s~", file);
    out = mkostemp (work, O_CLOEXEC);
    if (out < 0) {
        builtin_error ("%s: %s", file, strerror (errno));
        *work = '\0';
        goto out;
    }
    sprintf (spare, "%s~", work);
    if (!unpack && dprintf (out, gx_script, tool, self, self, tool) < 0) {
        builtin_error ("%s: %s", work, strerror (errno));
        goto out;
    }
    if (lseek (fd, at, SEEK_SET) < 0) {
        builtin_error ("%s: %s", file, strerror (errno));
        goto out;
    }
    /* gzip -d reads FILE behind the script as its standard input. */
    int keep = fcntl (STDIN_FILENO, F_DUPFD_CLOEXEC, 10);
    char *pack_words[] = { tool, "-cv9", "--", strcmp (file, "-") ? (char *) file : "./-", NULL };
    char *unpack_words[] = { tool, "-cd", NULL };
    if (dup2 (fd, STDIN_FILENO) >= 0) {
        struct bos_unpack u = { .tool = unpack ? unpack_words : pack_words, .out_fd = out };
        status = bos_unpack_run (&u);
    } else
        builtin_error ("%s: %s", file, strerror (errno));
    if (keep >= 0) {
        dup2 (keep, STDIN_FILENO);
        close (keep);
    } else
        close (STDIN_FILENO);
    if (status) {
        if (unpack)
            builtin_error ("%s probably not in %s format, file unchanged", file, self);
        else
            builtin_error ("%s: compression not possible, file unchanged", file);
        goto out;
    }

    /* All of it is there: keep owner, mode and the old file, then swap. */
    if (fchown (out, st.st_uid, st.st_gid) < 0 && st.st_uid != geteuid ())
        builtin_warning ("%s belongs to you now", file);
    if (fchmod (out, st.st_mode & 07777) < 0 || fsync (out) < 0) {
        builtin_error ("%s: %s", work, strerror (errno));
        goto out;
    }
    if (stat (file, &now) < 0 || now.st_dev != st.st_dev || now.st_ino != st.st_ino || now.st_size != st.st_size
        || now.st_mtim.tv_sec != st.st_mtim.tv_sec || now.st_mtim.tv_nsec != st.st_mtim.tv_nsec) {
        builtin_error ("%s was changed meanwhile, file unchanged", file);
        goto out;
    }
    if (gx_backup (file, backup, spare) < 0) {
        builtin_error ("cannot backup %s as %s: %s", file, backup, strerror (errno));
        goto out;
    }
    if (rename (work, file) < 0) {
        builtin_error ("%s: %s", file, strerror (errno));
        goto out;
    }
    *work = '\0';
    rc = EXECUTION_SUCCESS;
out:
    if (*work)
        unlink (work);
    if (out >= 0)
        close (out);
    if (fd >= 0)
        close (fd);
    free (work);
    return rc;
}

/* gzexe and bzexe, by the name SELF, the TOOL and the help DOC. */
int
bashos_gzexe (WORD_LIST *list, const char *self, char *tool, char **doc)
{
    int unpack = 0, rc = EXECUTION_SUCCESS;

    for (; list && list->word->word[0] == '-'; list = list->next) {
        const char *w = list->word->word;
        if (!strcmp (w, "--")) {
            list = list->next;
            break;
        }
        if (!strcmp (w, "-d"))
            unpack = 1;
        else if (!strcmp (w, "--help") || !strcmp (w, "-h")) {
            printf ("Usage: %s [OPTION] FILE...\n", self);
            for (int i = 0; doc[i]; i++)
                puts (doc[i]);
            return sh_chkwrite (EXECUTION_SUCCESS);
        } else if (!strcmp (w, "--version")) {
            printf ("%s (bash-os) %s\n", self, dist_version ? dist_version : "");
            return sh_chkwrite (EXECUTION_SUCCESS);
        } else {
            builtin_error ("invalid option -- '%s'", w);
            fprintf (stderr, "Try '%s --help' for more information.\n", self);
            return EXECUTION_FAILURE;
        }
    }
    if (!list) {
        builtin_error ("missing operand");
        fprintf (stderr, "Try '%s --help' for more information.\n", self);
        return EXECUTION_FAILURE;
    }
    for (; list; list = list->next) {
        if (gx_one (list->word->word, unpack, self, tool))
            rc = EXECUTION_FAILURE;
        QUIT;
    }
    return sh_chkwrite (rc);
}

char *gzexe_doc[] = {
    "Compress programs so that they still run.",
    "",
    "FILE becomes a shell script that unpacks the program and runs it; the",
    "program as it was gets the name FILE~. The script needs mktemp, tail,",
    "gzip, chmod and rm.",
    "",
    "Options:",
    "  -d          give the programs back their old form",
    "  --help      show this help",
    "  --version   show the version",
    "",
    "Exit status: 0, also when a FILE was left out with a message, or 1 when",
    "one could not be converted.",
    (char *) NULL
};

int
gzexe_builtin (WORD_LIST *list)
{
    return bashos_gzexe (list, "gzexe", "gzip", gzexe_doc);
}

struct builtin gzexe_struct = {
    "gzexe", gzexe_builtin, BUILTIN_ENABLED, gzexe_doc, "gzexe [-d] FILE...", 0
};
