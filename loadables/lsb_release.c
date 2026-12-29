/* SPDX-License-Identifier: MIT */
/* lsb_release: name the distribution, from os-release. Written for bash-os from
   the manual page and the observed behaviour of lsb-release-minimal 12.1. */
#include <config.h>
#include "loadables.h"
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <strings.h>
#include "gnu-longopt.h"

enum { LSB_ID, LSB_NAME, LSB_RELEASE, LSB_CODENAME, LSB_SPELLING, LSB_FIELDS };

/* The value after = in a line of os-release: a word of the shell, without
   expansions. Undoes the quoting in place. */
static void
lsb_plain (char *v)
{
    char *out = v, quote = 0;
    for (; *v && *v != '\n'; v++) {
        if (quote == '\'') {
            if (*v == '\'') quote = 0;
            else *out++ = *v;
        } else if (*v == '\\' && v[1] && (!quote || strchr ("\"\\$`", v[1]))) *out++ = *++v;
        else if (*v == quote) quote = 0;
        else if (!quote && (*v == '"' || *v == '\'')) quote = *v;
        else if (!quote && (*v == ' ' || *v == '\t')) break;
        else *out++ = *v;
    }
    *out = 0;
}

static void
lsb_read (char *field[LSB_FIELDS])
{
    static const char *const keys[LSB_FIELDS] = { "ID", "PRETTY_NAME", "VERSION_ID", "VERSION_CODENAME", "NAME" };
    const char *own = get_string_value ("LSB_OS_RELEASE");
    struct stat st;
    FILE *in = own && *own && strcmp (own, "x") && !stat (own, &st) && S_ISREG (st.st_mode)
               ? fopen (own, "r") : NULL;
    if (!in) in = fopen ("/etc/os-release", "r");
    if (!in) in = fopen ("/usr/lib/os-release", "r");
    if (!in) return;
    /* A damaged release file must not grow the shell without limit. */
    char *line = xmalloc (65536);
    while (!interrupt_state && fgets (line, 65536, in)) {
        if (!strchr (line, '\n') && !feof (in)) {
            int c;
            do c = getc (in); while (c != EOF && c != '\n' && !interrupt_state);
            continue;
        }
        char *p = line + strspn (line, " \t");
        for (int i = 0; i < LSB_FIELDS; i++) {
            size_t n = strlen (keys[i]);
            if (strncmp (p, keys[i], n) || p[n] != '=') continue;
            free (field[i]);
            field[i] = savestring (p + n + 1);
            lsb_plain (field[i]);
        }
    }
    free (line);
    fclose (in);
    /* Some distributions capitalize more than just the first letter. */
    if (field[LSB_ID] && field[LSB_SPELLING] && strcmp (field[LSB_SPELLING], "x")
        && !strcasecmp (field[LSB_ID], field[LSB_SPELLING])) {
        free (field[LSB_ID]);
        field[LSB_ID] = field[LSB_SPELLING];
        field[LSB_SPELLING] = NULL;
    } else if (field[LSB_ID] && *field[LSB_ID] >= 'a' && *field[LSB_ID] <= 'z') *field[LSB_ID] -= 'a' - 'A';
}

static void
lsb_usage (FILE *to)
{
    fputs ("Usage: lsb_release [options]\n\nOptions:\n"
           "  -h, --help         show this help message and exit\n"
           "  -v, --version      show LSB modules this system supports\n"
           "  -i, --id           show distributor ID\n"
           "  -d, --description  show description of this distribution\n"
           "  -r, --release      show release number of this distribution\n"
           "  -c, --codename     show code name of this distribution\n"
           "  -a, --all          show all of the above information\n"
           "  -s, --short        show requested information in short format\n", to);
}

int
lsb_release_builtin (WORD_LIST *list)
{
    static const struct bos_longopt longopts[] = {
        { "help", BOS_NO_ARG, 'h' }, { "version", BOS_NO_ARG, 'v' }, { "id", BOS_NO_ARG, 'i' },
        { "description", BOS_NO_ARG, 'd' }, { "release", BOS_NO_ARG, 'r' },
        { "codename", BOS_NO_ARG, 'c' }, { "all", BOS_NO_ARG, 'a' }, { "short", BOS_NO_ARG, 's' },
        { NULL, 0, 0 } };
    static const char *const labels[LSB_SPELLING] = { "Distributor ID", "Description", "Release", "Codename" };
    int want[LSB_SPELLING] = { 0 }, brief = 0, c, rc = -1;
    int help = 0, warning = 0, options = 0;
    bos_getopt g;
    bos_getopt_init (&g, "lsb_release", "hvidrcas", longopts, list);
    g.no_hint = 1;
    while ((c = bos_getopt_next (&g)) != -1) {
        options = 1;
        switch (c) {
            case 'h': help = 1; break;
            case 'v': warning = 1; break;
            case 'i': want[LSB_ID] = 1; break;
            case 'd': want[LSB_NAME] = 1; break;
            case 'r': want[LSB_RELEASE] = 1; break;
            case 'c': want[LSB_CODENAME] = 1; break;
            case 'a': warning = 1; for (int i = 0; i < LSB_SPELLING; i++) want[i] = 1; break;
            case 's': brief = 1; break;
            default: rc = 2; break;
        }
    }
    if (rc < 0 && help) { lsb_usage (stdout); rc = 0; }
    if (rc < 0 && g.noperands) {
        lsb_usage (stderr);
        fputs ("\nlsb_release: error: No arguments are permitted\n", stderr);
        rc = 2;
    }
    bos_getopt_free (&g);
    if (rc < 0) {
        char *field[LSB_FIELDS] = { NULL };
        lsb_read (field);
        if ((!options || warning) && isatty (STDOUT_FILENO))
            fputs ("No LSB modules are available.\n", stderr);
        for (int i = 0; i < LSB_SPELLING; i++) {
            const char *v = field[i] && *field[i] ? field[i] : "n/a";
            if (want[i] && brief) puts (v);
            else if (want[i]) printf ("%s:\t%s\n", labels[i], v);
        }
        for (int i = 0; i < LSB_FIELDS; i++) free (field[i]);
        rc = 0;
    }
    QUIT;
    return sh_chkwrite (rc);
}

char *lsb_release_doc[] = {
    "Name the distribution, its version and the name of the version.",
    "",
    "  -i  the distribution, such as Debian",
    "  -d  its full name",
    "  -r  the version, such as 13",
    "  -c  the name of the version, such as trixie",
    "  -a  all of these",
    "  -s  only the values, a line for each",
    "",
    "They come from /etc/os-release, or from the file that LSB_OS_RELEASE names.",
    "What is not told there is shown as n/a.",
    "",
    "Exit status: 0, or 2 for wrong use.",
    (char *) NULL
};

struct builtin lsb_release_struct = {
    "lsb_release", lsb_release_builtin, BUILTIN_ENABLED, lsb_release_doc,
    "lsb_release [-idrcas]", 0
};
