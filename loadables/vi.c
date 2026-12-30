/* SPDX-License-Identifier: MIT */
/* vi.c: the editors vi, view and ex as builtins.
 *
 * common/vi/vi-ex.h has the text, undo, files, buffers, registers and the ex
 * commands, common/vi/vi-regex.h the regular expressions, common/vi/vi-options.h the
 * options, common/vi/vi-normal.h and common/vi/vi-insert.h the commands of Normal,
 * Visual, Insert and Replace mode, and common/vi/vi-screen.h the terminal. The
 * commands take their keys from a string or, on the terminal, ask for the next
 * one, so scripts and the screen know the same commands.
 *
 * Without -u, -C or -N the screen is 'nocompatible', and 'backspace' and
 * 'ruler' are set. Not there: more than one window on the screen, syntax
 * highlighting, plugins, and recovery files.
 *
 *   vi --keys FILE PATH   runs the keys of FILE on PATH, without a terminal
 *   vi selftest           checks the commands on texts of its own (TAP)
 *
 * --- LICENSE ---
 * MIT License, same boilerplate as nano.c. When linked into bash the combined
 * binary is GPL-3+ (bash's license); MIT is compatible.
 */

#include <config.h>

#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ctype.h>
#include <glob.h>
#include <termios.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <poll.h>
#include <signal.h>

#include "loadables.h"
#include "vi/vi-ex.h"

/* Scan a file for the first NUL byte (binary-content tripwire used by
 * vi to refuse opening binary files unless -b is given).
 * Returns the byte offset of the first NUL, or (ssize_t)-1 if the file
 * is NUL-free or unreadable. Reads in 4 KiB chunks; bounded by file
 * size so it scans at most once. */
static ssize_t
bv_path_first_nul (const char *path)
{
    int fd = open (path, O_RDONLY);
    if (fd < 0) return -1;
    char buf[4096];
    size_t total = 0;
    for (;;) {
        ssize_t r = read (fd, buf, sizeof buf);
        if (r < 0) { if (errno == EINTR) continue; close (fd); return -1; }
        if (r == 0) break;
        for (ssize_t i = 0; i < r; i++) {
            if (buf[i] == '\0') { close (fd); return (ssize_t) (total + (size_t) i); }
        }
        total += (size_t) r;
    }
    close (fd);
    return -1;
}

/* ---- selftest ----------------------------------------------------- */

static int
vi_selftest (void)
{
    static const struct { const char *text, *keys, *want; } t[] = {
        { "one two\n", "x", "ne two\n" }, { "one two\n", "wd$", "one \n" },
        { "a\nb\nc\n", "2dd", "c\n" }, { "a\nb\nc\n", "GddkP", "c\na\nb\n" },
        { "one two\n", "cwX\033", "X two\n" }, { "one two\n", "A!\033.", "one two!!\n" },
        { "a\nb\n", "ddu", "a\nb\n" }, { "a\nb\n", "ddu\022", "b\n" },
        { "one two\n", "\"ayw$\"ap", "one twoone \n" }, { "one\ntwo\n", "qaA.\033jq@a", "one.\ntwo.\n" },
        { "f(a, b)\n", "fadi(", "f()\n" }, { "one two\n", "vey$p", "one twoone\n" },
        { "one\ntwo\nsix\n", "Vjd", "six\n" }, { "one\n", "Rab\033", "abe\n" },
        { "one\n", "gUU~", "oNE\n" }, { "a b\nc\n", "J2~", "a b C\n" },
        { "a\nb\na\n", "*x", "a\nb\n\n" }, { "one\ntwo\n", ">>j<<", "\tone\ntwo\n" },
        { "one\n", "\\x", "ne\n" }, { "\303\244b\n", "x", "b\n" },
        { "a1\n", "5\001", "a6\n" }, { "one two\n", "majdd'a", "" }
    };
    int n = 0, bad = 0;
    size_t all = sizeof t / sizeof t[0];
    printf ("TAP version 13\n1..%zu\n", all);
    for (size_t i = 0; i < all; i++) {
        ve_new ("vi");
        ve_compatible (0);
        ve->silent = ve->utf8 = 1;
        ve_lines lines = { NULL, 0, 0 };
        ve_format fm;
        ve_fileopts fo;
        memset (&fm, 0, sizeof fm);
        memset (&fo, 0, sizeof fo);
        fm.exists = 1;
        fo.ff = 'u';
        char *s = savestring (t[i].text), *got = NULL;
        size_t m = 0;
        ve_split_file (s, strlen (s), &lines, &fm, &fo);
        ve_buffer_set (&lines, &fm);
        ve->l = 1;
        ve->c = 0;
        ve_typed_keys (t[i].keys, strlen (t[i].keys));
        memset (&fo, 0, sizeof fo);
        int rc = ve_file_bytes (1, ve->n, 1, &fo, &got, &m);
        int ok = rc >= 0 && m == strlen (t[i].want) && !memcmp (got ? got : "", t[i].want, m);
        printf ("%s %d - ", ok ? "ok" : "not ok", ++n);
        for (const char *q = t[i].keys; *q; q++) if (*q < 0x20) printf ("^%c", *q ^ 0x40); else putchar (*q);
        putchar ('\n');
        bad += !ok;
        free (got);
        ve_free ();
    }
    return bad;
}

static const char *vi_who = "vi";
extern char *vi_doc[];

static void
vi_help (void)
{
    char *const *dp;
    for (dp = vi_doc; *dp; dp++) puts (*dp);
}

static void
vi_version (void)
{
    printf ("%s (bash-os)\n", vi_who);
    puts ("The ex commands follow vim 9.1 as Debian builds it for vim-tiny.");
}

/* vi, ex (EX) and view (READONLY). */
int
bv_editor (const char *who, WORD_LIST *list, int ex, int readonly)
{
    size_t n = 0;
    int keys = -1;
    /* An interrupted earlier run may have left its state. */
    ve_free ();
    vi_status[0] = '\0';
    for (WORD_LIST *l = list; l; l = l->next) n++;
    char **v = xmalloc ((n + 1) * sizeof *v);
    n = 0;
    for (WORD_LIST *l = list; l; l = l->next) v[n++] = l->word->word;
    if (!ex && !readonly) {
        size_t i = 0;
        while (i < n && (!strcmp (v[i], "-b") || !strcmp (v[i], "--binary")
                         || !strcmp (v[i], "-R") || !strcmp (v[i], "--readonly"))) i++;
        if (i < n && !strcmp (v[i], "selftest") && n == i + 1) {
            free (v);
            return vi_selftest () ? EXECUTION_FAILURE : EXECUTION_SUCCESS;
        }
        if (i < n && !strcmp (v[i], "--keys")) keys = (int) i;
    }
    if (keys >= 0 && (size_t) keys + 1 >= n) {
        builtin_error ("vi --keys: KEYFILE required");
        free (v);
        return EX_USAGE;
    }
    vi_who = who;
    int rc = ve_main (who, v, n, ex, readonly, vi_help, vi_version);
    free (v);
    return rc;
}

int
vi_builtin (WORD_LIST *list)
{
    return bv_editor ("vi", list, 0, 0);
}

char *vi_doc[] = {
    "Minimal modal vi editor (POSIX subset) for bash-os.",
    "",
    "Usage:",
    "    vi [OPTION]... [+CMD] [FILE]...   edit on the screen",
    "    vi [OPTION]... -                  edit the text of standard input",
    "    vi -e, ex                         ex commands from standard input",
    "    view                              the same as vi -R",
    "    vi [-b] --keys KEYFILE [PATH]     feed keystrokes from KEYFILE (no TTY)",
    "    vi selftest                       run TAP unit tests",
    "",
    "Options:",
    "    -c CMD, +CMD  run CMD when the first file is loaded; + alone goes to",
    "                  the last line. --cmd CMD runs before the file is loaded.",
    "    -S FILE       run the ex commands of FILE",
    "    -s FILE       take Normal mode keys from FILE",
    "    -e, -E        ex commands instead of the screen; -s behind it (-es)",
    "                  leaves out the prompt and all messages",
    "    -v            the screen, also for ex",
    "    -R, --readonly   :w needs a !       -m, -M   no writing; no changes",
    "    -b, --binary     keep every byte; without it the screen refuses files",
    "                     that contain NUL bytes",
    "    -N, -C        'nocompatible' or 'compatible' (the default)",
    "    -Z            no shell commands",
    "    -u FILE, --clean, -i FILE, -n, -T TERM   taken; no startup file, viminfo",
    "                  or swap file is ever used, except a FILE of -u",
    "    --ex          run -c commands and the ex script of -s, then stop;",
    "                  messages go to standard error",
    "    --help, --version",
    "",
    "Normal mode, most with a count and a register (\"a to \"z, \"0 to \"9, \"_, \"-):",
    "      move  h j k l w W b B e E ge 0 ^ $ G gg H M L f F t T ; , % { } ( )",
    "            / ? n N * # ` ' and the arrow keys; Ctrl-F B D U E Y, z and Enter . -",
    "      then  d c y > < ! gu gU g~ g? gq gw gJ with a motion or with iw aw is as",
    "            ip ap i( a( i[ i{ i< i\" i' i`; v V Ctrl-V select first",
    "      else  i a I A o O R r s S C D x X J p P ~ . u U Ctrl-R q @ m & ZZ ZQ",
    "Insert mode: Ctrl-W Ctrl-U Ctrl-H Ctrl-T Ctrl-D Ctrl-V Ctrl-R Ctrl-O, arrows.",
    "A key that is not known here says so and takes what belongs to it along.",
    "Ex commands (with ranges of numbers, . $ % 'm /re/ ?re? + - , ;):",
    "      s & ~ g v d m t co y pu j > < a i c p nu l = z k ma u red norm",
    "      r w e f n N prev rew la wn x wq q wa qa wqa xa cq up sav args argdo",
    "      ! r! w! sort retab ce ri le set reg marks ju normal so exe if sil",
    "Regular expressions are those of vim, with \\v \\V \\m \\M, \\{n,m}, \\{-},",
    "lookaround, \\zs, \\ze and the classes such as \\s \\w \\d.",
    (char *) NULL
};

struct builtin vi_struct = {
    "vi",
    vi_builtin,
    BUILTIN_ENABLED,
    vi_doc,
    "vi [OPTION]... [+CMD] [FILE]...",
    0
};
