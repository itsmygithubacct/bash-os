/* SPDX-License-Identifier: MIT */
/* zrun: run a command on compressed files. Written for bash-os from zrun(1)
   and the observed behaviour of moreutils 0.69. */
#include "moreutils.h"

static const struct { const char *end, *program; } zr_kinds[] = {
    { ".gz", "gzip" }, { ".Z", "gzip" }, { ".bz2", "bzip2" }, { ".xz", "xz" }, { ".lzma", "lzma" }, { ".lzo", "lzop" }
};

/* The name of a file with the contents of NAME, or NAME when it is not compressed. */
static char *
zr_file (char *name)
{
    size_t i, size = strlen (name), end = 0;
    for (i = 0; i < sizeof zr_kinds / sizeof *zr_kinds; i++) {
        end = strlen (zr_kinds[i].end);
        if (size >= end && !strcmp (name + size - end, zr_kinds[i].end)) break;
    }
    if (i == sizeof zr_kinds / sizeof *zr_kinds) return name;
    const char *base = strrchr (name, '/'), *folder = mu_temp_folder ();
    base = base ? base + 1 : name;
    int rest = name + size - end - base;
    char *temp = xmalloc (strlen (folder) + rest + 16);
    sprintf (temp, "%s/XXXXXX-%.*s", folder, rest, base);
    int fd = mu_temp_open (temp, rest + 1);
    if (fd < 0) mu_die (EXECUTION_FAILURE, "zrun: %s: %s", temp, strerror (errno));
    pid_t pid = mu_fork ();
    if (!pid) {
        char *argv[] = { (char *) zr_kinds[i].program, "-d", "-c", "--", name, NULL };
        mu_child_signals ();
        mu_temp_count = 0;
        mu_move (fd, STDOUT_FILENO);
        mu_exec (argv);
        fprintf (stderr, "zrun: %s: %s\n", argv[0], strerror (errno));
        _exit (127);
    }
    close (fd);
    int status = mu_wait (pid);
    if (status) mu_die (25, "zrun: preprocessing for %s terminated with code %d", name, mu_code (status));
    return temp;
}

static void
zr_main (int argc, char **argv)
{
    int error;
    if (argc < 3) mu_die (255, "Usage: zrun <command> <args>");
    for (int i = 2; i < argc; i++) argv[i] = zr_file (argv[i]);
    int status = mu_run (argv + 1, &error);
    if (error) mu_die (error, "zrun: %s: %s", argv[1], strerror (error));
    if (WIFSIGNALED (status)) mu_die (255, "zrun: %s terminated abnormally: %d", argv[1], WTERMSIG (status));
    exit (WEXITSTATUS (status));
}

int
zrun_builtin (WORD_LIST *list)
{
    return mu_start (list, zr_main);
}

char *zrun_doc[] = {
    "Run a command on compressed files.",
    "",
    "Every ARGUMENT that ends in .gz, .bz2, .Z, .xz, .lzma or .lzo is uncompressed",
    "into a temporary file, and the command gets the name of that file. The",
    "files are removed afterwards.",
    "",
    "  zrun diff old.gz new.xz",
    "",
    "Exit status: that of the command, 25 when a file cannot be uncompressed, 2",
    "when there is no such command, 255 when a signal ended it.",
    (char *) NULL
};

struct builtin zrun_struct = {
    "zrun", zrun_builtin, BUILTIN_ENABLED, zrun_doc, "zrun COMMAND ARGUMENT...", 0
};
