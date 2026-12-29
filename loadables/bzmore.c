/* SPDX-License-Identifier: MIT */
/* bzmore and bzless run the pager once per input. Diagnostics stay on
   stderr even when the pager's output is redirected. */
#include <config.h>
#include "loadables.h"
#include <poll.h>
#include <sys/signalfd.h>
#include <termios.h>
#include "unpack-run.h"

static int
bzmore_key (const char *file)
{
    struct termios saved, single;
    char key = 0;
    printf ("--More--(Next file: %s)", file);
    fflush (stdout);
    if (tcgetattr (STDIN_FILENO, &saved) == 0) {
        /* A default signal disposition can end the process inside read.
           Leave the signal pending until the terminal is back to normal. */
        sigset_t mask, old;
        sigemptyset (&mask);
        sigaddset (&mask, SIGINT);
        sigaddset (&mask, SIGHUP);
        sigaddset (&mask, SIGTERM);
        sigaddset (&mask, SIGQUIT);
        if (sigprocmask (SIG_BLOCK, &mask, &old) < 0) return 'q';
        int fd = signalfd (-1, &mask, SFD_CLOEXEC);
        single = saved;
        single.c_lflag &= ~(tcflag_t) (ICANON | ECHO);
        single.c_cc[VMIN] = 0;
        single.c_cc[VTIME] = 0;
        key = 'q';
        if (fd >= 0 && tcsetattr (STDIN_FILENO, TCSANOW, &single) == 0) {
            struct pollfd wait[] = { { STDIN_FILENO, POLLIN, 0 }, { fd, POLLIN, 0 } };
            while (!bos_stopped ()) {
                int ready = poll (wait, 2, -1);
                if (ready < 0 && errno == EINTR) continue;
                if (ready < 0 || wait[1].revents || !(wait[0].revents & POLLIN)) break;
                ssize_t n = read (STDIN_FILENO, &key, 1);
                if (n < 0 && errno == EINTR) continue;
                break;
            }
            while (tcsetattr (STDIN_FILENO, TCSANOW, &saved) < 0 && errno == EINTR)
                ;
        }
        if (fd >= 0) close (fd);
        sigprocmask (SIG_SETMASK, &old, NULL);
    }
    puts (" ");
    return key;
}

int
bashos_bzmore_each (WORD_LIST *list, char *program)
{
    char *pager[] = { program, NULL };
    char *unpack[] = { "bzip2", "-cdfq", NULL, NULL };
    struct bos_unpack u = { .first = unpack, .tool = pager, .out_fd = -1 };
    if (!list) {
        if (isatty (STDIN_FILENO)) {
            printf ("usage: %s files...\n", this_command_name);
            return sh_chkwrite (0);
        }
        int rc = bos_unpack_run (&u);
        QUIT;
        return rc;
    }
    int before = 0;
    for (; list && !bos_stopped (); list = list->next) {
        char *file = list->word->word;
        if (before) {
            int key = bzmore_key (file);
            if (bos_stopped () || key == 'q' || key == 'e') break;
            if (key == 's') continue;
        }
        printf ("------> %s <------\n", file);
        if (fflush (stdout)) return 1;
        before = 1;
        unpack[2] = file;
        bos_unpack_run (&u);
    }
    QUIT;
    return sh_chkwrite (0);
}

int
bzmore_builtin (WORD_LIST *list)
{
    return bashos_bzmore_each (list, "more");
}

char *bzmore_doc[] = {
    "Page the text of bzip2 files with more.",
    "",
    "Files that are not compressed are shown as they are. With no FILE, read",
    "standard input.",
    "With several files, the name of the next one is shown in between, and a key",
    "starts it; s leaves it out, and q or e ends.",
    "",
    "Exit status: 0; for standard input, that of more.",
    (char *) NULL
};

struct builtin bzmore_struct = {
    "bzmore", bzmore_builtin, BUILTIN_ENABLED, bzmore_doc, "bzmore [FILE]...", 0
};
