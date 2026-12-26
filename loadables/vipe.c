/* SPDX-License-Identifier: MIT */
/* vipe: edit what goes through a pipe. Written for bash-os from vipe(1) and the
   observed behaviour of moreutils 0.69. */
#include "moreutils.h"
#include "gnu-longopt.h"

static void
vp_main (int argc __attribute__ ((unused)), char **argv __attribute__ ((unused)))
{
    static const struct bos_longopt longs[] = { { "suffix", BOS_REQ_ARG, 's' }, { NULL, 0, 0 } };
    static char space[1 << 16];
    const char *suffix = "", *dot = "";
    bos_getopt g;
    bos_getopt_init (&g, "vipe", "", longs, mu_list);
    g.silent = 1;
    for (int c; (c = bos_getopt_next (&g)) != -1;) {
        if (c != 's') mu_die (255, "Unknown option: %s\nUsage: vipe [--suffix=extension]", g.word + strspn (g.word, "-"));
        suffix = g.optarg;
        dot = *suffix && *suffix != '.' ? "." : "";
    }
    const char *folder = mu_temp_folder ();
    if (access (folder, W_OK)) folder = "/tmp";
    char *temp = xmalloc (strlen (folder) + strlen (suffix) + 16);
    sprintf (temp, "%s/vipeXXXXXX%s%s", folder, dot, suffix);
    int fd = mu_temp_open (temp, strlen (dot) + strlen (suffix));
    if (fd < 0) mu_die (EXECUTION_FAILURE, "vipe: cannot create %s: %s", temp, strerror (errno));
    ssize_t n;
    if (!isatty (STDIN_FILENO))
        while ((n = mu_read (STDIN_FILENO, space, sizeof space)) > 0)
            if (mu_write (fd, space, n) < 0) mu_die (EXECUTION_FAILURE, "vipe: cannot write %s: %s", temp, strerror (errno));
    close (fd);

    /* The editor has the terminal, the pipe gets the result. */
    int out = fcntl (STDOUT_FILENO, F_DUPFD_CLOEXEC, 3), terminal = open ("/dev/tty", O_RDWR);
    if (terminal < 0) mu_die (errno, "vipe: cannot open the terminal: %s", strerror (errno));
    dup2 (terminal, STDIN_FILENO);
    dup2 (terminal, STDOUT_FILENO);
    if (terminal > STDERR_FILENO) close (terminal);
    mu_edit (temp);
    if ((fd = open (temp, O_RDONLY | O_CLOEXEC)) < 0) mu_die (errno, "vipe: cannot read %s: %s", temp, strerror (errno));
    while ((n = mu_read (fd, space, sizeof space)) > 0)
        if (mu_write (out, space, n) < 0) mu_die (EXECUTION_FAILURE, "vipe: write error: %s", strerror (errno));
}

int
vipe_builtin (WORD_LIST *list)
{
    return mu_start (list, vp_main);
}

char *vipe_doc[] = {
    "Edit what goes through a pipe.",
    "",
    "The input is opened in the editor, and what was saved is the output:",
    "",
    "  ls | vipe | xargs rm",
    "",
    "The editor is $VISUAL, $EDITOR, or editor or vi. When it ends with an error,",
    "nothing is written. At a terminal the text is empty at first.",
    "",
    "  --suffix=END   give the file this ending, so that the editor knows the kind",
    "",
    "Exit status: 0, 2 when the editor failed, or another one for other errors.",
    (char *) NULL
};

struct builtin vipe_struct = {
    "vipe", vipe_builtin, BUILTIN_ENABLED, vipe_doc, "vipe [--suffix=END]", 0
};
