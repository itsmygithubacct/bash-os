/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "runit.h"

static _Noreturn void
switch_error (const char *action, const char *path)
{
    fprintf (stderr, "runsvchdir: fatal: %s%s: %s\n", action, path, svr_why (errno));
    _exit (111);
}

static void
runsvchdir_main (int argc, char **argv)
{
    const char *base = "/etc/runit/runsvdir", *target = argv[1];
    struct stat a, b;
    if (argc < 2) ru_usage ("runsvchdir dir", 1);
    if (*target == '.') {
        fprintf (stderr, "runsvchdir: fatal: %s: must not start with a dot.\n", target);
        _exit (111);
    }
    if (chdir (base)) switch_error ("unable to change directory: ", base);
    if (stat (target, &a)) switch_error ("", target);
    if (!S_ISDIR (a.st_mode)) {
        fprintf (stderr, "runsvchdir: fatal: %snot a directory.\n", target);
        _exit (111);
    }
    if (stat ("current", &b)) switch_error ("unable to stat: ", "current");
    int change = a.st_dev != b.st_dev || a.st_ino != b.st_ino;
    if (change) {
        if (unlink ("current.new") && errno != ENOENT) switch_error ("unable to unlink: ", "current.new");
        if (symlink (target, "current.new")) switch_error ("unable to symlink: ", "current.new");
        if (unlink ("previous") && errno != ENOENT) switch_error ("unable to unlink: ", "previous");
        if (link ("current", "previous")) switch_error ("unable to link: ", "current");
        if (rename ("current.new", "current")) switch_error ("unable to rename: ", "current.new");
    }
    printf ("runsvchdir: %s: %scurrent.\n", target, change ? "now " : "");
}

RU_COMMAND (runsvchdir, "DIR", "Switch the current service directory and preserve the previous link.");
