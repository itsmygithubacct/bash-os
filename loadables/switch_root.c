/* SPDX-License-Identifier: MIT */
/* switch_root NEW_ROOT INIT [ARG]...: leave the file system that the kernel
   started with, as the last step of an initramfs.

   /dev, /proc, /sys and /run move to the new root, the new root is mounted
   over the old one, and INIT takes the place of this process. The files of
   the old root are deleted, to give back their memory, but only when it is
   a ramfs or a tmpfs; other file systems mounted there are left alone, and
   so is the new root when it is a directory of the old one.

   Written for bash-os from switch_root(8), the documentation of the kernel
   on initramfs and the behaviour of util-linux 2.41. */
#include <config.h>

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>

#include "loadables.h"
#include "bos-gnu-help.h"
#include "finish-output.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"

#define SW_RAMFS 0x858458f6
#define SW_TMPFS 0x01021994

extern int exec_builtin (WORD_LIST *);

static WORD_LIST *sw_words;
static const char *sw_prog;

/* Delete what is in the directory FD, on the file system DEV only, and
   close it. Returns 1 when the directory KEEP is in it and stays. */
static int
sw_empty (int fd, dev_t dev, const struct stat *keep)
{
    DIR *dir = fdopendir (fd);
    struct dirent *e;
    int kept = 0;
    if (!dir) {
        builtin_error ("failed to open directory: %s", strerror (errno));
        close (fd);
        return 0;
    }
    while (errno = 0, e = readdir (dir)) {
        struct stat st;
        int stays = 0, is_directory = e->d_type == DT_DIR;
        if (!strcmp (e->d_name, ".") || !strcmp (e->d_name, ".."))
            continue;
        if (is_directory || e->d_type == DT_UNKNOWN) {
            if (fstatat (fd, e->d_name, &st, AT_SYMLINK_NOFOLLOW)) {
                builtin_error ("stat of %s failed: %s", e->d_name, strerror (errno));
                continue;
            }
            if (st.st_dev != dev)
                continue;
            is_directory = S_ISDIR (st.st_mode);
        }
        if (is_directory) {
            if (st.st_dev == keep->st_dev && st.st_ino == keep->st_ino)
                stays = 1;
            else {
                int below = openat (fd, e->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
                if (below >= 0)
                    stays = sw_empty (below, dev, keep);
            }
        }
        if (stays)
            kept = 1;
        else if (unlinkat (fd, e->d_name, is_directory ? AT_REMOVEDIR : 0))
            builtin_error ("failed to unlink %s: %s", e->d_name, strerror (errno));
    }
    if (errno)
        builtin_error ("failed to read directory: %s", strerror (errno));
    closedir (dir);
    return kept;
}

/* Change to the new root; 0, or -1 after a message. */
static int
sw_switch (const char *new_root)
{
    static const char *const moved[] = { "/dev", "/proc", "/sys", "/run" };
    struct stat old_st, new_st, st;
    if (stat ("/", &old_st)) {
        builtin_error ("stat of %s failed: %s", "/", strerror (errno));
        return -1;
    }
    if (stat (new_root, &new_st)) {
        builtin_error ("stat of %s failed: %s", new_root, strerror (errno));
        return -1;
    }
    for (size_t i = 0; i < sizeof moved / sizeof *moved; i++) {
        char *there;
        if (stat (moved[i], &st) || st.st_dev == old_st.st_dev)
            continue;                   /* nothing is mounted here */
        there = xmalloc (strlen (new_root) + strlen (moved[i]) + 1);
        sprintf (there, "%s%s", new_root, moved[i]);
        if (stat (there, &st) || st.st_dev != new_st.st_dev)
            /* No place for it, or something is mounted there already. */
            umount2 (moved[i], MNT_DETACH);
        else if (mount (moved[i], there, NULL, MS_MOVE, NULL)) {
            builtin_error ("failed to mount moving %s to %s: %s", moved[i], there, strerror (errno));
            builtin_error ("forcing unmount of %s", moved[i]);
            umount2 (moved[i], MNT_FORCE);
        }
        free (there);
    }
    if (chdir (new_root)) {
        builtin_error ("failed to change directory to %s: %s", new_root, strerror (errno));
        return -1;
    }
    int old = open ("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (old < 0) {
        builtin_error ("cannot open %s: %s", "/", strerror (errno));
        return -1;
    }
    if (mount (new_root, "/", NULL, MS_MOVE, NULL)) {
        builtin_error ("failed to mount moving %s to /: %s", new_root, strerror (errno));
        close (old);
        return -1;
    }
    if (chroot (".")) {
        builtin_error ("failed to change root: %s", strerror (errno));
        close (old);
        return -1;
    }
    if (chdir ("/")) {
        builtin_error ("cannot change directory to %s: %s", "/", strerror (errno));
        close (old);
        return -1;
    }
    pid_t pid = fork ();
    if (!pid) {
        struct statfs fs;
        if (fstatfs (old, &fs))
            builtin_error ("stat of old root failed: %s", strerror (errno));
        else if ((unsigned long) fs.f_type == SW_RAMFS || (unsigned long) fs.f_type == SW_TMPFS)
            sw_empty (old, old_st.st_dev, &new_st);
        _exit (EXECUTION_SUCCESS);
    }
    close (old);
    return 0;
}

/* Start INIT with its arguments in place of this process, which is the
   shell itself when it is process 1. Returns only after an error. */
static int
sw_start (WORD_LIST *words)
{
    const char *init = words->word->word;
    int error = access (init, X_OK) ? errno : 0;
    if (error)
        builtin_error ("cannot access %s: %s", init, strerror (error));
    fflush (stdout);
    if (!error && getpid () == 1) {
        /* The shell knows best how to take back its signals and jobs. The
           name is a path, here, never something to look for in PATH. */
        char *path = xmalloc (strlen (init) + 3);
        sprintf (path, "%s%s", strchr (init, '/') ? "" : "./", init);
        WORD_LIST *list = make_word_list (make_word (path), copy_word_list (words->next));
        list = make_word_list (make_word ("--"), list);
        list = make_word_list (make_word (init), list);
        list = make_word_list (make_word ("-a"), list);
        free (path);
        return exec_builtin (list);
    }
    if (!error) {
        size_t n = 0;
        for (WORD_LIST *w = words; w; w = w->next)
            n++;
        char **argv = xmalloc ((n + 1) * sizeof *argv);
        n = 0;
        for (WORD_LIST *w = words; w; w = w->next)
            argv[n++] = w->word->word;
        argv[n] = NULL;
        signal (SIGPIPE, SIG_DFL);
        execv (init, argv);
        error = errno;
    }
    builtin_error ("failed to execute %s: %s", init, strerror (error));
    return error == ENOENT ? 127 : 126;
}

static int
sw_command (WORD_LIST *list)
{
    static const struct bos_longopt longs[] = {
        { "version", BOS_NO_ARG, 'V' }, { "help", BOS_NO_ARG, 'h' }, { NULL, 0, 0 }
    };
    bos_getopt g;
    int option;
    bos_getopt_init (&g, sw_prog, "Vh", longs, list);
    g.posix = 1;                        /* the rest belongs to INIT */
    while ((option = bos_getopt_next (&g)) != -1) {
        bos_getopt_free (&g);
        if (option == 'V')
            puts ("switch_root from util-linux 2.41 (bash-os)");
        else if (option != 'h')
            return EXECUTION_FAILURE;
        else if (!bos_gnu_help ("switch_root"))
            builtin_help ();
        return EXECUTION_SUCCESS;
    }
    bos_getopt_free (&g);
    if (!list || !list->next) {
        builtin_error ("not enough arguments");
        bos_try_help (sw_prog);
        return EXECUTION_FAILURE;
    }
    if (!*list->word->word || !*list->next->word->word) {
        builtin_error ("bad usage");
        bos_try_help (sw_prog);
        return EXECUTION_FAILURE;
    }
    if (sw_switch (list->word->word)) {
        builtin_error ("failed. Sorry.");
        return EXECUTION_FAILURE;
    }
    return sw_start (list->next);
}

static void
sw_main (int argc, char **argv)
{
    (void) argc;
    (void) argv;
    int status = sw_command (sw_words);
    fflush (stdout);
    if (status)
        _exit (status);
}

int
switch_root_builtin (WORD_LIST *list)
{
    sw_prog = bos_shim_prog_name ("switch_root");
    sw_words = list;
    /* INIT has to become process 1 when this shell is that process, and an
       error must not end it. */
    if (getpid () == 1) {
        int status = sw_command (list);
        fflush (stdout);
        return status;
    }
    return bos_run_apart_output (list, sw_main);
}

char *switch_root_doc[] = {
    "Leave an initramfs: make NEW_ROOT the root and start INIT.",
    "",
    "/dev, /proc, /sys and /run move to NEW_ROOT, which has to be a mount",
    "point. All files of the old root are DELETED when it is a ramfs or a",
    "tmpfs. When this shell is process 1, INIT takes its place.",
    "",
    "Options:",
    "  -h, --help     show this help",
    "  -V, --version  show the version",
    "",
    "Exit Status:",
    "1 after an error, 126 or 127 when INIT cannot be run; otherwise that of",
    "INIT.",
    (char *) NULL
};

struct builtin switch_root_struct = {
    "switch_root", switch_root_builtin, BUILTIN_ENABLED, switch_root_doc,
    "switch_root [-hV] NEW_ROOT INIT [ARG]...", 0
};
