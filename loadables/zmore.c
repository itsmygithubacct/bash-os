/* SPDX-License-Identifier: MIT */
/* zmore, xzmore and bzmore page the text of compressed files with more, and
   zless, xzless, bzless and zstdless do so with less. The rules of each, as
   the programs of Debian behave: zmore and the three that leave the files to
   less make one run of the pager; xzmore, bzmore and bzless make one for each
   file, and ask in between. */
#include <config.h>
#include "loadables.h"
#include <termios.h>
#include "unpack-run.h"

extern char *dist_version;
extern int bashos_less_unpack __attribute__ ((weak));     /* less.c */
extern char **environ;

/* What a pager runs on: FILES decompressed by UNPACK one after the other. */
struct zm_run {
    const char *const *unpack;  /* the words in front of the file */
    char **files;
    int nfiles, names;          /* NAMES: each with a heading, as more writes it */
    int errors;                 /* the messages of UNPACK go to the pager too */
    const char *pager;          /* a command for the shell, or */
    const char *program;        /* a program */
};

static int
zm_wait (pid_t pid)
{
    int status = 0;
    while (bos_waitpid (pid, &status, 0) < 0)
        if (errno != EINTR)
            return 2;
    return bos_unpack_status (status);
}

/* The decompressor of FILE, in place of this child. */
static void
zm_unpack (const struct zm_run *run, const char *file)
{
    struct bos_args args = { 0 };
    for (int i = 0; run->unpack[i]; i++)
        bos_args_add (&args, run->unpack[i]);
    if (file)
        bos_args_add (&args, file);
    bos_unpack_child (args.v, -1, -1, -1, NULL, 0);
}

/* The child that writes the text, on standard output. */
static void
zm_write (const struct zm_run *run)
{
    int rc = 0;
    if (run->nfiles < 2)
        zm_unpack (run, run->nfiles ? run->files[0] : NULL);
    bos_prepare_child ();
    signal (SIGCHLD, SIG_DFL);
    for (int i = 0; i < run->nfiles; i++) {
        if (run->names)
            printf ("::::::::::::::\n%s\n::::::::::::::\n", run->files[i]);
        if (fflush (stdout))
            _exit (2);
        pid_t pid = fork ();
        if (pid < 0)
            _exit (2);
        if (!pid)
            zm_unpack (run, run->files[i]);
        rc = zm_wait (pid);
        if (rc == 128 + SIGPIPE)
            break;
    }
    _exit (rc);
}

/* The pager, in place of this child. */
static void
zm_page (const struct zm_run *run)
{
    if (!run->pager) {
        char *argv[] = { (char *) run->program, NULL };
        bos_unpack_child (argv, -1, -1, -1, NULL, 0);
    }
    bos_prepare_child ();
    int rc = parse_and_execute (savestring (run->pager), this_command_name, SEVAL_NOHIST | SEVAL_NOHISTEXP);
    fflush (stdout);
    fflush (stderr);
    _exit (rc);
}

/* Returns the status of the pager. */
static int
zm_pipe (const struct zm_run *run)
{
    int fd[2], rc = 2;
    bos_child_wait wait_state;

    fflush (stdout);
    fflush (stderr);
    if (pipe2 (fd, O_CLOEXEC) < 0 || bos_child_wait_begin (&wait_state) < 0) {
        builtin_error ("pipe: %s", strerror (errno));
        return EXECUTION_FAILURE;
    }
    pid_t writer = fork (), pager = -1;
    if (!writer) {
        bos_child_wait_child (&wait_state);
        dup2 (fd[1], STDOUT_FILENO);
        if (run->errors)
            dup2 (fd[1], STDERR_FILENO);
        close (fd[0]);
        close (fd[1]);
        zm_write (run);
    }
    if (writer > 0)
        pager = fork ();
    if (!pager) {
        bos_child_wait_child (&wait_state);
        dup2 (fd[0], STDIN_FILENO);
        close (fd[0]);
        close (fd[1]);
        zm_page (run);
    }
    int error = errno;
    close (fd[0]);
    close (fd[1]);
    if (pager > 0) {
        int status = 0;
        if (bos_wait_program (pager, &status) > 0)
            rc = bos_unpack_status (status);
    } else
        builtin_error ("fork: %s", strerror (error));
    if (writer > 0)
        zm_wait (writer);
    bos_child_wait_end (&wait_state);
    return rc;
}

/* PAGER as xzmore and zmore see it: a command for the shell. */
static const char *
zm_pager (int empty_too)
{
    SHELL_VAR *var = find_variable ("PAGER");
    const char *value = var && exported_p (var) ? get_variable_value (var) : NULL;
    return value && (*value || empty_too) ? value : NULL;
}

/* Between two files: which one is next, and one key for it when standard
   input is a terminal. */
static int
zm_ask (const char *file)
{
    struct termios old, raw;
    char key = 0;
    printf ("--More--(Next file: %s)", file);
    fflush (stdout);
    if (!tcgetattr (STDIN_FILENO, &old)) {
        raw = old;
        raw.c_lflag &= ~(tcflag_t) (ICANON | ECHO);
        raw.c_cc[VMIN] = 1;
        raw.c_cc[VTIME] = 0;
        tcsetattr (STDIN_FILENO, TCSADRAIN, &raw);
        ssize_t n;
        do
            n = read (STDIN_FILENO, &key, 1);
        while (n < 0 && errno == EINTR && !interrupt_state && !bos_program_is_dead ());
        tcsetattr (STDIN_FILENO, TCSADRAIN, &old);
        if (n < 0) {
            putchar ('\n');
            fflush (stdout);
            QUIT;
            return 'q';
        }
    }
    puts (" ");
    return key;
}

static void
zm_about (const char *self, const char *text)
{
    printf ("Usage: %s [OPTION]... [FILE]...\n%s\n", self, text);
}

/* xzmore (XZ) and bzmore: one run of the pager for each file. */
int
bashos_zmore_each (WORD_LIST *list, int xz, const char *program)
{
    static const char *const by_xz[] = { "xz", "--format=auto", "-cdfqQ", "--", NULL };
    static const char *const by_bzip2[] = { "bzip2", "-cdfq", "--", NULL };
    static const char *const bzip2_input[] = { "bzip2", "-cdfq", NULL };
    const char *self = this_command_name;
    struct zm_run run = { .unpack = xz ? by_xz : by_bzip2, .errors = !xz, .pager = xz ? zm_pager (0) : NULL, .program = program };
    int ask = !xz || isatty (STDOUT_FILENO), before = 0;

    if (list && !strcmp (list->word->word, "--help")) {
        zm_about (self, xz ? "Page the text of xz files, and of the other forms that xz reads."
                           : "Page the text of bzip2 files.");
        return sh_chkwrite (EXECUTION_SUCCESS);
    }
    if (list && !strcmp (list->word->word, "--version")) {
        printf ("%s (bash-os) %s\n", self, dist_version ? dist_version : "");
        return sh_chkwrite (EXECUTION_SUCCESS);
    }
    if (!list) {
        if (isatty (STDIN_FILENO)) {
            printf ("Usage: %s [FILE]...\n", self);
            return xz ? EXECUTION_FAILURE : EXECUTION_SUCCESS;
        }
        if (!xz)
            run.unpack = bzip2_input;
        return zm_pipe (&run);
    }
    for (; list; list = list->next) {
        char *file = list->word->word;
        if (xz) {
            int fd = open (file, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
            if (fd < 0) {
                builtin_error ("%s: %s", file, strerror (errno));
                continue;
            }
            close (fd);
        }
        if (before && ask) {
            int key = zm_ask (file);
            if (key == 'q' || key == 'e')
                break;
            if (key == 's')
                continue;
        }
        before = 1;
        printf ("------> %s <------\n", file);
        run.files = &file;
        run.nfiles = 1;
        zm_pipe (&run);
        QUIT;
    }
    return sh_chkwrite (EXECUTION_SUCCESS);
}

/* zless, xzless and zstdless: less itself runs UNPACK on each file. */
int
bashos_zless_run (WORD_LIST *list, const char *unpack, const char *about)
{
    struct bos_args args = { 0 };
    bos_child_wait wait_state;
    int status = 0;

    if (about && list && !strcmp (list->word->word, "--help")) {
        zm_about (this_command_name, about);
        puts ("The options are those of less.");
        return sh_chkwrite (EXECUTION_SUCCESS);
    }
    if (about && list && !strcmp (list->word->word, "--version")) {
        printf ("%s (bash-os) %s\n", this_command_name, dist_version ? dist_version : "");
        return sh_chkwrite (EXECUTION_SUCCESS);
    }
    bos_args_add (&args, "less");
    if (about)
        bos_args_add (&args, "--show-preproc-errors");
    for (; list; list = list->next)
        bos_args_add (&args, list->word->word);
    fflush (stdout);
    fflush (stderr);
    pid_t pid = -1;
    if (bos_child_wait_begin (&wait_state) == 0) {
        pid = fork ();
        if (!pid) {
            bos_child_wait_child (&wait_state);
            SHELL_VAR *var = bind_global_variable ("LESSOPEN", (char *) unpack, 0);
            if (var)
                VSETATTR (var, att_exported);
            var = about ? bind_global_variable ("LESSMETACHARS", " \t\n';*?\"()<>[|&^`#\\$%=~", 0) : NULL;
            if (var)
                VSETATTR (var, att_exported);
            array_needs_making = 1;
            maybe_make_export_env ();
            environ = export_env;
            if (&bashos_less_unpack)
                bashos_less_unpack = 1;
            bos_unpack_child (args.v, -1, -1, -1, NULL, 0);
        }
        if (pid > 0 && bos_wait_program (pid, &status) < 0)
            status = 0x200;
        bos_child_wait_end (&wait_state);
    }
    if (pid < 0)
        builtin_error ("fork: %s", strerror (errno));
    free (args.v);
    return pid < 0 ? EXECUTION_FAILURE : bos_unpack_status (status);
}

/* zmore: one run of the pager for all files. */
int
zmore_builtin (WORD_LIST *list)
{
    static const char *const by_gzip[] = { "gzip", "-cdfq", "--", NULL };
    struct zm_run run = { .unpack = by_gzip, .errors = 1, .pager = zm_pager (1), .program = "more" };
    struct bos_args files = { 0 };

    if (list && list->word->word[0] == '-' && list->word->word[1]) {
        const char *w = list->word->word;
        if (!strncmp (w, "--h", 3)) {
            zm_about ("zmore", "Page the text of gzip files, and of files that are not compressed.");
            return sh_chkwrite (EXECUTION_SUCCESS);
        }
        if (!strncmp (w, "--v", 3)) {
            printf ("zmore (bash-os) %s\n", dist_version ? dist_version : "");
            return sh_chkwrite (EXECUTION_SUCCESS);
        }
        if (strcmp (w, "--")) {
            builtin_error ("%s: unknown option; try 'zmore --help' for help", w);
            return EXECUTION_FAILURE;
        }
        list = list->next;
    }
    if (!list && isatty (STDIN_FILENO)) {
        builtin_error ("missing operands; try 'zmore --help' for help");
        return EXECUTION_FAILURE;
    }
    for (; list; list = list->next)
        bos_args_add (&files, list->word->word);
    run.files = files.v;
    run.nfiles = files.n;
    run.names = files.n > 1;
    int rc = zm_pipe (&run);
    free (files.v);
    return rc;
}

char *zmore_doc[] = {
    "Page the text of gzip files with more.",
    "",
    "Files that are not compressed are shown as they are. With no FILE, or for",
    "-, read standard input. Several files get a heading each. PAGER names",
    "another command than more, with its arguments.",
    "",
    "Exit status: that of the pager, or 1 for a wrong option.",
    (char *) NULL
};

struct builtin zmore_struct = {
    "zmore", zmore_builtin, BUILTIN_ENABLED, zmore_doc, "zmore [FILE]...", 0
};
