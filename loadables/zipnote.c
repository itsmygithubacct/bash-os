/* SPDX-License-Identifier: MIT */
/* zipnote: show or write the comments of a zip archive. Written for bash-os from zipnote(1) and the observed behaviour
   of the one of Zip 3.0 as in Debian 13. */
#include <config.h>
#include "loadables.h"
#include <stdio.h>
#include "finish-output.h"
#include "zip-tool.h"

static const char zn_above[] = "@ (comment above this line)", zn_below[] = "@ (zip file comment below this line)";
static int zn_write;
static const char *zn_temp;
static struct zw_archive zn_old;
static struct zw_out zn_new;

static void
zn_help (void)
{
    puts ("Usage: zipnote [-w] [-q] [-b path] zipfile\n\n"
          "Show the comments of the entries of ZIPFILE and that of the archive, as a text that\n"
          "can be changed and read again.\n\n"
          "  -w  read such a text from standard input and write its comments into the archive\n"
          "  -b  folder for the unfinished archive\n"
          "  -q  fewer messages\n"
          "  -h  this help      -v  the version      -L  the licence\n\n"
          "A line \"@=NAME\" behind \"@ name\" gives that entry another name.");
}

static void
zn_take (char letter, const char *value)
{
    if (letter == 'w') zn_write = 1;
    if (letter == 'q') zw.quiet = 1;
    if (letter == 'b') zn_temp = value;
}

/* Text with lines that end with LF, "\\" in front of "\\" and "@", and no other control characters than tabs. */
static void
zn_show_text (const char *s, size_t n)
{
    char last = 0;
    for (size_t i = 0; i < n; i++) {
        if ((unsigned char) s[i] < ' ' && s[i] != '\t' && s[i] != '\n') continue;
        if (s[i] == '\\' || s[i] == '@') putchar ('\\');
        putchar (last = s[i]);
    }
    if (last && last != '\n') putchar ('\n');
}

static char *
zn_line (void)
{
    static char *line;
    static size_t room;
    ssize_t n;
    do n = getline (&line, &room, stdin);
    while (n < 0 && errno == EINTR && !feof (stdin));
    if (n < 0) return NULL;
    if (n && line[n - 1] == '\n') line[n - 1] = 0;
    return line;
}

struct zn_text { char *s; size_t n; };

/* Another line; the character behind a "\\" stands for itself. Empty lines in front do not count. */
static void
zn_add (struct zn_text *t, const char *line)
{
    size_t n = strlen (line);
    t->s = xrealloc (t->s, t->n + n + 3);
    if (t->n) t->n = (size_t) (stpcpy (t->s + t->n, "\r\n") - t->s);
    for (; *line; line++) {
        if (*line == '\\' && line[1]) line++;
        t->s[t->n++] = *line;
    }
    t->s[t->n] = 0;
    if (t->n > 65535) zw_die (ZW_NOTE, 0, "comment is too long");
}

static void
zn_read (void)
{
    char *line = zn_line ();
    size_t i = 0;
    while (line) {
        if (!strcmp (line, zn_below)) {
            struct zn_text t = { zw_copy (""), 0 };
            while ((line = zn_line ())) zn_add (&t, line);
            zn_old.end.comment = (unsigned char *) t.s;
            zn_old.end.comment_size = t.n;
            return;
        }
        if (strncmp (line, "@ ", 2)) zw_die (ZW_NOTE, 0, "unexpected input");
        /* The names come in the order of the archive. */
        while (i < zn_old.n && strcmp (zn_old.members[i].e.name, line + 2)) i++;
        if (i == zn_old.n) zw_die (ZW_NOTE, 0, "unknown entry name");
        struct zip_entry *e = &zn_old.members[i++].e;
        struct zn_text t = { zw_copy (""), 0 };
        line = zn_line ();
        if (line && !strncmp (line, "@=", 2)) {
            if (!line[2]) zw_die (ZW_NOTE, 0, "an entry needs a name");
            e->name = zw_copy (line + 2);
            e->name_size = strlen (e->name);
            line = zn_line ();
        }
        for (; line && *line != '@'; line = zn_line ()) zn_add (&t, line);
        e->comment = t.s;
        e->comment_size = t.n;
        /* That was the line below the comment, whatever else it says. */
        if (line) line = zn_line ();
    }
}

static void
zn_main (int argc, char **argv)
{
    static const struct zt_long names[] = { { "help", 'h' }, { "version", 'v' }, { "license", 'L' }, { "quiet", 'q' }, { NULL, 0 } };
    zw_start ("zipnote", stderr);
    char *path = zt_words (argc, argv, "wqb:hvL", names, zn_take, zn_help);
    zt_load (&zn_old, path);
    if (!zn_write) {
        for (size_t i = 0; i < zn_old.n; i++) {
            struct zip_entry *e = &zn_old.members[i].e;
            printf ("@ %s\n", e->name);
            zn_show_text (e->comment, e->comment_size);
            puts (zn_above);
        }
        puts (zn_below);
        zn_show_text ((char *) zn_old.end.comment, zn_old.end.comment_size);
        zw_leave (0);
    }
    zn_read ();
    zw_create (&zn_new, path, zn_temp);
    zt_front (&zn_new, &zn_old);
    for (size_t i = 0; i < zn_old.n; i++)
        if (zw_copy_member (&zn_new, &zn_old, &zn_old.members[i])) zw_die (ZW_FORMAT, 0, "%s", path);
    zw_finish (&zn_new, zn_old.end.comment, zn_old.end.comment_size);
    zw_place (&zn_new, &zn_old.st);
    zw_leave (0);
}

int
zipnote_builtin (WORD_LIST *list)
{
    return bos_run_apart_output (list, zn_main);
}

char *zipnote_doc[] = {
    "Show or write the comments of a zip archive.",
    "",
    "Shows the name and the comment of each entry of ZIPFILE and the comment of the",
    "archive. With -w it reads such a text and writes the comments into ZIPFILE.",
    "",
    "Options:",
    "  -w\t\tread the comments from standard input",
    "  -b FOLDER\tput the unfinished archive there",
    "  -q\t\tfewer messages",
    "  -h\t\tshow a help text",
    "",
    "Exit Status:",
    "0, or a number for the kind of failure as zip(1) has them.",
    (char *) NULL
};

struct builtin zipnote_struct = {
    "zipnote", zipnote_builtin, BUILTIN_ENABLED, zipnote_doc, "zipnote [-wqhvL] [-b FOLDER] ZIPFILE", 0
};
