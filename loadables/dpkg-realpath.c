/* SPDX-License-Identifier: MIT */
/* dpkg-realpath: where a path leads inside of a folder that is the root of
   another system. Written for bash-os from the manual page and the observed
   behaviour of dpkg 1.22. */
#include <config.h>
#include <sys/types.h>
#include <signal.h>
#include "loadables.h"
#include "bos-gnu-help.h"
#include "run-apart.h"
#include "dpkg-tool.h"

static int dr_pipe_ignored;

enum { DR_LINKS = 25 };                 /* dpkg gives up after as many */

/* PATH in the system below ROOT without links, "." and "..". */
static const char *
dr_resolve (const char *root, const char *path)
{
    char *done = savestring (""), *rest = savestring (path);
    int links = 0;

    while (*rest) {
        rest += strspn (rest, "/");
        size_t n = strcspn (rest, "/");
        if (!n)
            break;
        char *word = dp_text ("%.*s", (int) n, rest), target[PATH_MAX];
        rest += n;
        if (!strcmp (word, "."))
            continue;
        if (!strcmp (word, "..")) {
            char *slash = strrchr (done, '/');
            if (slash)
                *slash = '\0';
            continue;
        }
        char *next = dp_text ("%s/%s", done, word);
        ssize_t size = readlink (dp_text ("%s%s", root, next), target, sizeof target - 1);
        if (size < 0) {
            done = next;
            continue;
        }
        target[size] = '\0';
        if (++links > DR_LINKS)
            dp_error ("too many levels of symbolic links");
        if (*target == '/')
            done = savestring ("");
        rest = dp_text ("%s/%s", target, rest);
    }
    return done;
}

static void
dr_main (int argc, char **argv)
{
    const char *root = bos_exported ("DPKG_ROOT"), *path;
    int at = 1, end = '\n';

    root = savestring (root ? root : "");
    dp_hint = "Use --help for help about this utility.";
    dp_begin ("dpkg-realpath", dr_pipe_ignored);
    for (; at < argc && argv[at][0] == '-' && argv[at][1]; at++) {
        const char *word = argv[at], *name = word + 2, *value = strchr (word, '=');
        if (!strcmp (word, "--")) {
            at++;
            break;
        }
        if (word[1] != '-') {
            for (word++; *word; word++)
                if (*word == 'z')
                    end = '\0';
                else if (*word == '?')
                    goto help;
                else
                    dp_usage ("unknown option -%c", *word);
            continue;
        }
        size_t n = strcspn (name, "=");
        int is_root = (n == 4 && !strncmp (name, "root", n)) || (n == 7 && !strncmp (name, "instdir", n));
        int is_help = n == 4 && !strncmp (name, "help", n), is_version = n == 7 && !strncmp (name, "version", n);
        if (is_root) {
            if (!(root = value ? value + 1 : argv[++at]))
                dp_usage ("--%.*s option takes a value", (int) n, name);
        } else if (!is_help && !is_version && !(n == 4 && !strncmp (name, "zero", n)))
            dp_usage ("unknown option %s", word);
        else if (value)
            dp_usage ("--%.*s option does not take a value", (int) n, name);
        else if (is_help) {
        help:
            if (!bos_gnu_help ("dpkg-realpath"))
                builtin_help ();
            dp_exit (0);
        } else if (is_version) {
            puts ("Debian dpkg-realpath version 1.22.22 (" DP_NATIVE ").");
            dp_exit (0);
        } else
            end = '\0';
    }
    if (at >= argc || !*argv[at])
        dp_usage ("need a pathname argument");
    path = argv[at];
    if (*root) {
        const char *full = realpath (root, NULL);
        root = full ? full : root;
        if (!strcmp (root, "/"))
            root = "";
    }
    if (*path != '/') {
        /* the working folder is named from the root of this system */
        const char *here = getcwd (NULL, 0);
        size_t n = strlen (root);
        if (!here)
            dp_error ("cannot get current directory");
        path = dp_text ("%s/%s", here, path);
        if (n && !strncmp (path, root, n) && path[n] == '/')
            path += n;
    }
    printf ("%s%c", dr_resolve (root, path), end);
    fflush (stdout);
    dp_end (0);
}

int
dpkg_realpath_builtin (WORD_LIST *list)
{
    struct sigaction now;

    dr_pipe_ignored = !sigaction (SIGPIPE, NULL, &now) && now.sa_handler == SIG_IGN;
    return bos_run_apart (list, dr_main);
}

char *dpkg_realpath_doc[] = {
    "Show where PATH leads, with all symbolic links followed, in a system that",
    "is in a folder of its own. PATH need not exist.",
    "",
    "Options:",
    "      --root FOLDER        the folder that has the system in it;",
    "      --instdir FOLDER     the same. Links never lead out of it. $DPKG_ROOT is",
    "                           used when it is not given",
    "  -z, --zero               end the line with a zero byte",
    "      --help               show this help",
    "      --version            show the version",
    "",
    "Exit Status:",
    "0; 2 for errors.",
    (char *) NULL
};

struct builtin dpkg_realpath_struct = {
    "dpkg-realpath", dpkg_realpath_builtin, BUILTIN_ENABLED, dpkg_realpath_doc,
    "dpkg-realpath [OPTION]... PATH", 0
};
