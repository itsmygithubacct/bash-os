/* SPDX-License-Identifier: MIT */
/* sponge: take in all of the input, then write the file. Written for bash-os
   from sponge(1) and the observed behaviour of moreutils 0.69. */
#include "moreutils.h"

enum { SG_MEMORY = 1 << 22 };   /* what is held before it goes to the temporary file */

static void
sg_copy (int from, int to, const char *what)
{
    static char space[1 << 17];
    ssize_t n;
    while ((n = mu_read (from, space, sizeof space)) > 0)
        if (mu_write (to, space, n) < 0) mu_die (EXECUTION_FAILURE, "%s: %s", what, strerror (errno));
    if (n < 0) mu_die (EXECUTION_FAILURE, "failed to read file for appending: %s", strerror (errno));
}

static void
sg_main (int argc, char **argv)
{
    static const char wrote[] = "error writing buffer to output file";
    const char *name = NULL;
    int append = 0, ended = 0;
    for (int i = 1; i < argc; i++) {
        if (ended || argv[i][0] != '-' || !argv[i][1]) { if (!name) name = argv[i]; }
        else if (!strcmp (argv[i], "--")) ended = 1;
        else for (const char *c = argv[i] + 1; *c; c++) {
            if (*c == 'a') append = 1;
            else if (*c == 'h') {
                puts ("Usage: sponge [-a] FILE\nTake in all of the input, then write it to FILE; -a adds it to the end.");
                return;
            } else fprintf (stderr, "sponge: invalid option -- '%c'\n", *c);
        }
    }
    const char *folder = mu_temp_folder ();
    char *temp = xmalloc (strlen (folder) + 16);
    sprintf (temp, "%s/sponge.XXXXXX", folder);
    int fd = mu_temp_open (temp, 0);
    if (fd < 0) mu_die (EXECUTION_FAILURE, "mkstemp failed: %s", strerror (errno));

    struct stat old;
    int there = name && lstat (name, &old) == 0, spilled = 0, in;
    /* A file is replaced as a whole; a link, a pipe or a device is written to. */
    int whole = name && (there ? S_ISREG (old.st_mode) : errno == ENOENT);
    struct mu_text text = { 0 };
    ssize_t n;
    for (;;) {
        if (text.size == text.room) text.at = xrealloc (text.at, text.room = text.room ? text.room * 2 : 1 << 16);
        n = mu_read (STDIN_FILENO, text.at + text.size, text.room - text.size);
        if (n <= 0) break;
        text.size += n;
        if (text.size < SG_MEMORY) continue;
        if (!spilled && append && whole && there && (in = open (name, O_RDONLY | O_CLOEXEC)) >= 0)
            sg_copy (in, fd, "error writing to temporary file"), close (in);
        spilled = 1;
        if (mu_write (fd, text.at, text.size) < 0) mu_die (EXECUTION_FAILURE, "error writing buffer to temporary file: %s", strerror (errno));
        text.size = 0;
    }
    if (n < 0 && errno != EBADF) mu_die (EXECUTION_FAILURE, "failed to read from stdin: %s", strerror (errno));

    if (whole) {
        if (!spilled && append && there) {
            if ((in = open (name, O_RDONLY | O_CLOEXEC)) < 0) mu_die (EXECUTION_FAILURE, "error opening output file: %s", strerror (errno));
            sg_copy (in, fd, wrote);
            close (in);
        }
        if (mu_write (fd, text.at, text.size) < 0) mu_die (EXECUTION_FAILURE, "%s: %s", wrote, strerror (errno));
        mode_t mask = umask (0);
        umask (mask);
        fchmod (fd, there ? old.st_mode & 07777 : 0666 & ~mask);
        if (rename (temp, name) == 0) return;
        /* Another file system, or a folder that cannot be changed. */
        fchmod (fd, 0600);
        spilled = 1;
        text.size = 0;
        append = 0;
    }
    int out = STDOUT_FILENO;
    if (name && (out = open (name, O_WRONLY | O_CREAT | O_CLOEXEC | (append ? O_APPEND : O_TRUNC), 0666)) < 0)
        mu_die (EXECUTION_FAILURE, "error opening output file: %s", strerror (errno));
    if (spilled) {
        lseek (fd, 0, SEEK_SET);
        sg_copy (fd, out, wrote);
    }
    if (mu_write (out, text.at, text.size) < 0 || (name && close (out) < 0))
        mu_die (EXECUTION_FAILURE, "%s: %s", wrote, strerror (errno));
}

int
sponge_builtin (WORD_LIST *list)
{
    return mu_start (list, sg_main);
}

char *sponge_doc[] = {
    "Take in all of the input, then write it to a file.",
    "",
    "A pipeline can so read a file and write it again:  sort f | sponge f",
    "",
    "The file is replaced at once and keeps its permissions. A symbolic link stays,",
    "and the file it leads to is written. Without FILE the output is stdout.",
    "",
    "  -a   add to the end of the file",
    "  -h   show how the command is used",
    "",
    "Exit status: 0, or 1 when the file cannot be written.",
    (char *) NULL
};

struct builtin sponge_struct = {
    "sponge", sponge_builtin, BUILTIN_ENABLED, sponge_doc, "sponge [-a] [FILE]", 0
};
