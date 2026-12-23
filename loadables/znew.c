/* SPDX-License-Identifier: MIT */
/* znew turns files of compress(1), FILE.Z, into FILE.gz. gzip does the work;
   FILE.Z goes only when its new form is complete, so that a damaged one, a
   full disk or an interrupt costs nothing. */
#include <config.h>
#include "loadables.h"
#include <sys/stat.h>
#include "rename-noreplace.h"
#include "unpack-run.h"

extern char *dist_version;
extern char *znew_doc[];

struct zn_options { int pipes, test, keep, force, verbose; struct bos_args gzip; };

/* Run gzip, the program and options in WORDS, with one OPTION more or NULL. */
static int
zn_gzip (const struct bos_args *words, const char *option, const char *file)
{
    struct bos_args args = { 0 };
    bos_args_copy (&args, words);
    if (option)
        bos_args_add (&args, option);
    bos_args_add (&args, "--");
    bos_args_add (&args, file);
    struct bos_unpack u = { .tool = args.v, .out_fd = -1 };
    int rc = bos_unpack_run (&u);
    free (args.v);
    return rc;
}

/* -P: OLD through a pipe into FD, without a file in between. */
static int
zn_pipe (const struct zn_options *o, const char *old, int fd)
{
    char *unpack[] = { "gzip", "-cd", "--", (char *) old, NULL };
    struct bos_args args = { 0 };
    bos_args_copy (&args, &o->gzip);
    bos_args_add (&args, "-c");
    if (o->verbose)
        bos_args_add (&args, "-v");
    struct bos_unpack u = { .first = unpack, .tool = args.v, .out_fd = fd };
    int rc = bos_unpack_run (&u);
    free (args.v);
    return rc ? rc : u.first_status;
}

/* One file: OLD is BASE.Z, and NEW is BASE.gz. */
static int
zn_one (const struct zn_options *o, const char *old, const char *base, const char *new)
{
    struct bos_args plain = { 0 };
    struct stat st, now;
    int rc = EXECUTION_FAILURE, made = 0;

    if (stat (old, &st) < 0 || !S_ISREG (st.st_mode)) {
        fprintf (stderr, "%s not found\n", old);
        return rc;
    }
    if (!o->force && !lstat (new, &now)) {
        builtin_error ("%s already exists; %s is left as it is", new, old);
        return rc;
    }
    bos_args_add (&plain, "gzip");
    if (o->pipes) {
        char *work = xmalloc (strlen (new) + 8);
        sprintf (work, "%s.XXXXXX", new);
        int fd = mkostemp (work, O_CLOEXEC);
        if (fd < 0) {
            builtin_error ("%s: %s", new, strerror (errno));
            free (work);
            goto out;
        }
        int bad = zn_pipe (o, old, fd);
        if (!bad) {
            struct timespec times[2] = { st.st_atim, st.st_mtim };
            if ((st.st_uid != geteuid () || st.st_gid != getegid ()) && fchown (fd, st.st_uid, st.st_gid) < 0)
                st.st_mode &= 0777;
            if (fchmod (fd, st.st_mode & 07777) < 0 || futimens (fd, times) < 0 || fsync (fd) < 0
                || (o->force ? rename (work, new) : bos_rename_noreplace (work, new)) < 0) {
                builtin_error ("%s: %s", new, strerror (errno));
                bad = 1;
            }
        }
        close (fd);
        if (bad)
            unlink (work);
        free (work);
        if (bad) {
            fprintf (stderr, "error while recompressing %s\n", old);
            goto out;
        }
    } else {
        if (!lstat (base, &now)) {
            builtin_error ("%s already exists; %s is left as it is", base, old);
            goto out;
        }
        /* gzip takes its own part away when it fails; what is there then is not ours. */
        if (zn_gzip (&plain, "-dk", old)) {
            fprintf (stderr, "error while uncompressing %s\n", old);
            goto out;
        }
        made = 1;
        if (zn_gzip (&o->gzip, o->force ? o->verbose ? "-fv" : "-f" : o->verbose ? "-v" : NULL, base)) {
            fprintf (stderr, "error while recompressing %s\n", old);
            goto out;
        }
        made = 0;
    }
    if (o->test && zn_gzip (&plain, "-t", new)) {
        fprintf (stderr, "error while testing %s, %s is left as it is\n", new, old);
        unlink (new);
        goto out;
    }
    if (o->keep && !stat (new, &now) && st.st_size < now.st_size) {
        if (o->verbose)
            printf ("%s is smaller than %s -- unchanged\n", old, new);
        if (unlink (new) == 0)
            rc = EXECUTION_SUCCESS;
        goto out;
    }
    if (unlink (old) < 0)
        builtin_error ("%s: %s", old, strerror (errno));
    else
        rc = EXECUTION_SUCCESS;
out:
    if (made)
        unlink (base);
    free (plain.v);
    return rc;
}

int
znew_builtin (WORD_LIST *list)
{
    struct zn_options o = { 0 };
    char set[3] = "-";
    int rc = EXECUTION_SUCCESS, level = 0;

    for (; list && list->word->word[0] == '-'; list = list->next) {
        const char *w = list->word->word;
        if (!strcmp (w, "--")) {
            list = list->next;
            break;
        }
        if (!strncmp (w, "--h", 3)) {
            puts ("Usage: znew [OPTION]... [FILE]...");
            for (int i = 0; znew_doc[i]; i++)
                puts (znew_doc[i]);
            return sh_chkwrite (EXECUTION_SUCCESS);
        }
        if (!strncmp (w, "--v", 3)) {
            printf ("znew (bash-os) %s\n", dist_version ? dist_version : "");
            return sh_chkwrite (EXECUTION_SUCCESS);
        }
        for (w++; *w; w++)
            switch (*w) {
                case 'P': o.pipes = 1; break;
                case 't': o.test = 1; break;
                case 'K': o.keep = o.test = 1; break;
                case 'f': o.force = 1; break;
                case 'v': o.verbose = 1; break;
                case '1': case '2': case '3': case '4': case '5': case '6': case '7': case '8': case '9':
                    level = *w;
                    break;
                default:
                    builtin_error ("invalid option -- '%c'; try 'znew --help' for help", *w);
                    return EXECUTION_FAILURE;
            }
    }
    if (!list) {
        builtin_error ("invalid number of operands; try 'znew --help' for help");
        return EXECUTION_FAILURE;
    }
    bos_args_add (&o.gzip, "gzip");
    if (level) {
        set[1] = (char) level;
        bos_args_add (&o.gzip, set);
    }
    for (; list; list = list->next) {
        const char *w = list->word->word;
        size_t n = strlen (w);
        if (n > 2 && !strcmp (w + n - 2, ".Z"))
            n -= 2;
        char *old = xmalloc (3 * (n + 4)), *base = old + n + 4, *new = base + n + 4;
        sprintf (old, "%.*s.Z", (int) n, w);
        sprintf (base, "%.*s", (int) n, w);
        sprintf (new, "%.*s.gz", (int) n, w);
        if (zn_one (&o, old, base, new) != EXECUTION_SUCCESS)
            rc = EXECUTION_FAILURE;
        free (old);
        QUIT;
    }
    free (o.gzip.v);
    return sh_chkwrite (rc);
}

char *znew_doc[] = {
    "Turn files made by compress, FILE.Z, into gzip files, FILE.gz.",
    "",
    "The .Z may be left out of the names. FILE.Z goes when FILE.gz is complete;",
    "after an error it stays, and a FILE.gz that is there stays without -f.",
    "",
    "Options:",
    "  -f    replace a FILE.gz that is there",
    "  -t    test FILE.gz before FILE.Z goes",
    "  -v    show how much smaller each file is",
    "  -1 to -9  how hard gzip tries",
    "  -P    use a pipe in place of an uncompressed file",
    "  -K    keep FILE.Z in place of FILE.gz when it is smaller; implies -t",
    "",
    "Exit status: 0, or 1 when a file could not be converted.",
    (char *) NULL
};

struct builtin znew_struct = {
    "znew", znew_builtin, BUILTIN_ENABLED, znew_doc, "znew [OPTION]... FILE...", 0
};
