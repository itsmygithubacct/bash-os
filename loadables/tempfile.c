/* SPDX-License-Identifier: MIT */
/* tempfile: make an empty file with a new name. Written for bash-os from the
   manual page and the observed behaviour of debianutils 5.23. */
#include <config.h>
#include "loadables.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "gnu-longopt.h"

static int
tempfile_make (const char *dir, const char *prefix, const char *suffix, const char *name, mode_t mode)
{
    char path[PATH_MAX];
    int fd;
    if (name) {
        fd = open (name, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, mode);
        if (fd < 0) {
            builtin_error ("cannot make '%s': %s", name, strerror (errno));
            return EXECUTION_FAILURE;
        }
    } else {
        const char *own = get_string_value ("TMPDIR");
        struct stat st;
        if (own && *own) dir = own;
        else if (!dir || stat (dir, &st) < 0 || !S_ISDIR (st.st_mode) || access (dir, W_OK | X_OK) < 0)
            dir = "/tmp";
        size_t len = strlen (dir);
        while (len > 1 && dir[len - 1] == '/') len--;
        int n = snprintf (path, sizeof path, "%.*s/%sXXXXXX%s", (int) len, dir, prefix, suffix);
        if (n < 0 || n >= (int) sizeof path) {
            errno = ENAMETOOLONG;
            fd = -1;
        } else
            fd = mkostemps (path, (int) strlen (suffix), O_CLOEXEC);
        if (fd < 0) {
            builtin_error ("cannot make a file in '%s': %s", dir, strerror (errno));
            return EXECUTION_FAILURE;
        }
        name = path;
    }
    if (fchmod (fd, mode) < 0) {
        builtin_error ("cannot set the mode of '%s': %s", name, strerror (errno));
        close (fd);
        unlink (name);
        return EXECUTION_FAILURE;
    }
    close (fd);
    puts (name);
    if (fflush (stdout) == 0 && !ferror (stdout)) return EXECUTION_SUCCESS;
    /* Nobody would know the name. */
    unlink (name);
    return EXECUTION_FAILURE;
}

int
tempfile_builtin (WORD_LIST *list)
{
    static const struct bos_longopt longopts[] = {
        { "directory", BOS_REQ_ARG, 'd' }, { "mode", BOS_REQ_ARG, 'm' }, { "name", BOS_REQ_ARG, 'n' },
        { "prefix", BOS_REQ_ARG, 'p' }, { "suffix", BOS_REQ_ARG, 's' },
        { "help", BOS_NO_ARG, 'H' }, { "version", BOS_NO_ARG, 'V' }, { NULL, 0, 0 } };
    const char *dir = NULL, *name = NULL, *prefix = "file", *suffix = "";
    char *end;
    long mode = 0600;
    bos_getopt g;
    int c, rc = -1;
    fflush (stdout);
    fputs ("WARNING: tempfile is deprecated; consider using mktemp instead.\n", stderr);
    bos_getopt_init (&g, "tempfile", "d:m:n:p:s:", longopts, list);
    g.no_hint = 1;
    while (rc < 0 && (c = bos_getopt_next (&g)) != -1)
        switch (c) {
            case 'd': dir = g.optarg; break;
            case 'n': name = g.optarg; break;
            case 'p': prefix = g.optarg; break;
            case 's': suffix = g.optarg; break;
            case 'm':
                errno = 0;
                mode = strtol (g.optarg, &end, 8);
                if (errno || !*g.optarg || *end || mode < 0 || mode > 07777) {
                    builtin_error ("the mode '%s' is not an octal number up to 7777", g.optarg);
                    rc = EXECUTION_FAILURE;
                }
                break;
            case 'V': puts ("tempfile (bash-os)"); rc = 0; break;
            case 'H':
                puts ("Usage: tempfile [OPTION]\n"
                      "Make an empty file with a new name, and print the name.\n\n"
                      "  -d, --directory=DIR  in DIR, unless TMPDIR is set\n"
                      "  -m, --mode=MODE      with this octal mode instead of 600\n"
                      "  -n, --name=FILE      with this name; it is an error when it exists\n"
                      "  -p, --prefix=STRING  how the name starts\n"
                      "  -s, --suffix=STRING  how the name ends\n"
                      "      --help\n"
                      "      --version");
                rc = 0;
                break;
            default: fputs ("Try `tempfile --help' for more information.\n", stderr); rc = EXECUTION_FAILURE; break;
        }
    if (rc < 0) rc = tempfile_make (dir, prefix, suffix, name, (mode_t) mode);
    bos_getopt_free (&g);
    return rc;
}

char *tempfile_doc[] = {
    "Make an empty file with a new name, and print the name. Use mktemp instead.",
    "",
    "  -d, --directory=DIR  make it in DIR, unless TMPDIR is set; without both,",
    "                       in /tmp",
    "  -m, --mode=MODE      the octal mode, 600 without this",
    "  -n, --name=FILE      make FILE, which must not exist",
    "  -p, --prefix=STRING  how the name starts",
    "  -s, --suffix=STRING  how the name ends",
    "",
    "Exit status: 0, or 1 when the file cannot be made.",
    (char *) NULL
};

struct builtin tempfile_struct = {
    "tempfile", tempfile_builtin, BUILTIN_ENABLED, tempfile_doc,
    "tempfile [-d DIR] [-p STRING] [-s STRING] [-m MODE] [-n FILE]", 0
};
