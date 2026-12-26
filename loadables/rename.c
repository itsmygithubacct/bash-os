/* SPDX-License-Identifier: MIT */
/* rename: change the names of files with a Perl expression, as the program of
   that name in Debian (File::Rename) does. perl-text.h runs the expression.
   Written for bash-os from the manual page and the observed behaviour of
   File::Rename 2.02. */
#include <config.h>
#include <locale.h>
#include "loadables.h"
#include "perl-text.h"
#include "run-apart.h"

static int rn_verbose, rn_null, rn_nono, rn_force, rn_base;

static void __attribute__ ((noreturn))
rn_usage (FILE *to, int status)
{
    fputs ("Usage:\n    file-rename [ -h|-m|-V ] [ -v ] [ -0 ] [ -n ] [ -f ] [ -d ] [ -u [enc]]\n"
           "    [ -e|-E perlexpr]*|perlexpr [ files ]\n\n", to);
    if (!status)
        fputs ("Options:\n"
               "    -v, --verbose            show the names of files that were renamed\n"
               "    -0, --null               names on stdin end with a NUL\n"
               "    -n, --nono               only show what would be done\n"
               "    -f, --force              replace files that exist\n"
               "    --path, --fullpath       change the name with its folders (the default)\n"
               "    -d, --filename, --nopath, --nofullpath\n"
               "                             change only the part after the last slash\n"
               "    -u, --unicode [ENCODING] letters are those of the encoding, such as utf8\n"
               "    -e PERLEXPR              what to do with the name in $_; again for more lines\n"
               "    -E STATEMENT             the same, ended by a semicolon\n"
               "    -V, --version            show the version\n"
               "    -h, --help               show this help\n\n", to);
    pt_exit (status);
}

static void __attribute__ ((noreturn, format (printf, 1, 2)))
rn_wrong (const char *format, ...)
{
    va_list args;

    va_start (args, format);
    vfprintf (stderr, format, args);
    va_end (args);
    putc ('\n', stderr);
    rn_usage (stderr, 2);
}

/* CODE is read as Latin-1, also where names are UTF-8, as Perl does without
   "use utf8". */
static char *
rn_widen (const char *code)
{
    char *to = xmalloc (2 * strlen (code) + 1), *p = to;

    for (; *code; code++)
        p += pt_put_utf8 (p, (unsigned char) *code);
    *p = '\0';
    return to;
}

/* NAME, with U+FFFD for each byte that is not part of UTF-8. */
static char *
rn_repair (const char *name)
{
    char *to = xmalloc (3 * strlen (name) + 1), *q = to;
    const char *end = name + strlen (name);

    for (const char *p = name; p < end;) {
        const char *start = p;
        uint32_t c = pt_character (&p, end);
        if (p == start + 1 && c > 127)
            c = 0xfffd;
        q += pt_put_utf8 (q, c);
    }
    *q = '\0';
    return to;
}

/* Rename the file NAME by PROGRAM. */
static void
rn_file (struct pt_node *program, const char *file)
{
    if (pt_flow == PT_LAST)             /* the code has ended the list */
        return;
    char *text = pt_wide ? rn_repair (file) : NULL;
    const char *name = text ? text : file;
    const char *slash = rn_base ? strrchr (name, '/') : NULL, *part = slash ? slash + 1 : name;
    size_t folder = (size_t) (part - name);
    struct stat st;

    const char *changed = rn_base && !*part ? NULL : pt_run (program, part);
    if (!changed || !strcmp (changed, part)) {
        free (text);
        return;
    }
    char *to = xmalloc (folder + strlen (changed) + 1);
    memcpy (to, name, folder);
    strcpy (to + folder, changed);
    if (!rn_force && !stat (to, &st)) {
        const char *quote = strpbrk (name, " \t\n") || strpbrk (to, " \t\n") ? "'" : "";
        fprintf (stderr, "%s%s%s not renamed: %s%s%s already exists\n", quote, name, quote, quote, to, quote);
    } else if (rn_nono)
        printf ("rename(%s, %s)\n", name, to);
    else if (rename (file, to)) {
        int why = errno;
        fprintf (stderr, "Can't rename %s %s: %s\n", name, to, strerror (why));
    } else if (rn_verbose)
        printf ("%s renamed as %s\n", name, to);
    free (to);
    free (text);
}

static void
rn_encoding (const char *name)
{
    if (!isalpha ((unsigned char) *name) || strspn (name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_:.") != strlen (name)) {
        puts ("-u|--unicode argument does not look like an encoding:\n    either give an encoding or put -e as next option");
        rn_usage (stdout, 255);
    }
    if (!strcasecmp (name, "utf8") || !strcasecmp (name, "utf-8"))
        pt_wide = 1;
    else if (strcasecmp (name, "ascii") && strcasecmp (name, "latin1") && strcasecmp (name, "iso-8859-1")) {
        fprintf (stderr, "Unknown encoding '%s'\n", name);
        pt_exit (255);
    }
}

static void
rn_main (int argc, char **argv)
{
    static const struct { const char *name; char letter; } options[] = {
        { "v", 'v' }, { "verbose", 'v' }, { "0", '0' }, { "null", '0' }, { "n", 'n' }, { "nono", 'n' }, { "f", 'f' }, { "force", 'f' },
        { "path", 'p' }, { "fullpath", 'p' }, { "d", 'd' }, { "filename", 'd' }, { "nopath", 'd' }, { "no-path", 'd' },
        { "nofullpath", 'd' }, { "no-fullpath", 'd' }, { "h", 'h' }, { "help", 'h' }, { "m", 'h' }, { "man", 'h' }, { "V", 'V' },
        { "version", 'V' }, { "u", 'u' }, { "unicode", 'u' }, { "e", 'e' }, { "E", 'E' }, { NULL, 0 }
    };
    char *code = NULL;
    int n = 0, only_names = 0, action = 0, wrong = 0;

    bos_pipe_as_given ();
    for (int i = 1; i < argc; i++) {
        char *w = argv[i];
        if (only_names || n || *w != '-' || !w[1]) {
            argv[n++] = w;
            continue;
        }
        if (!strcmp (w, "--")) {
            only_names = 1;
            continue;
        }
        const char *name = w + 1 + (w[1] == '-');
        char *value = strchr (w, '=');
        size_t size = value ? (size_t) (value - name) : strlen (name);
        int k = 0;
        while (options[k].name && (strlen (options[k].name) != size || memcmp (options[k].name, name, size)))
            k++;
        char letter = options[k].letter;
        if (value)
            value++;
        if (!letter || (value && w[1] != '-' && !strchr ("eEu", letter))) {
            fprintf (stderr, "Unknown option: %s\n", name);
            wrong = 1;
            continue;
        }
        if (value && !strchr ("eEu", letter)) {
            fprintf (stderr, "Option %s does not take an argument\n", options[k].name);
            wrong = 1;
            continue;
        }
        switch (letter) {
        case 'v': rn_verbose = 1; break;
        case '0': rn_null = 1; break;
        case 'n': rn_nono = 1; break;
        case 'f': rn_force = 1; break;
        case 'p': rn_base = 0; break;
        case 'd': rn_base = 1; break;
        case 'h': case 'V': action = letter; break;
        case 'u':
            if (!value && i + 1 < argc && *argv[i + 1] != '-')
                value = argv[++i];
            if (value)
                rn_encoding (value);
            break;
        default:
            if (!value && i + 1 < argc)
                value = argv[++i];
            if (!value) {
                fprintf (stderr, "Option %c requires an argument\n", letter);
                wrong = 1;
                break;
            }
            size_t old = code ? strlen (code) : 0;
            code = xrealloc (code, old + strlen (value) + 3);
            sprintf (code + old, "%s%s%s", old ? "\n" : "", value, letter == 'E' ? ";" : "");
        }
    }
    if (wrong)
        rn_usage (stderr, 2);
    if (action == 'h')
        rn_usage (stdout, 0);
    if (action == 'V') {
        puts ("/usr/bin/rename using File::Rename version 2.02, File::Rename::Options version 2.01\n");
        pt_exit (0);
    }
    int first = 0;
    if (!code) {
        if (!n)
            rn_usage (stderr, 2);
        code = argv[first++];
    }
    if (pt_wide) {
        setlocale (LC_CTYPE, "C.UTF-8");
        code = rn_widen (code);
    }
    struct pt_node *program = pt_parse (code);
    for (int i = first; i < n; i++)
        rn_file (program, argv[i]);
    if (first == n) {
        char *line = NULL;
        size_t room = 0;
        int end = rn_null ? '\0' : '\n';
        if (rn_verbose)
            puts ("Reading filenames from file handle (STDIN)");
        for (ssize_t size; (size = getdelim (&line, &room, end, stdin)) > 0;) {
            if (line[size - 1] == end)
                line[size - 1] = '\0';
            rn_file (program, line);
        }
    }
    pt_exit (0);
}

int
rename_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, rn_main);
}

char *rename_doc[] = {
    "Rename each FILE by a Perl expression, which finds the name in $_ and changes",
    "it, as in: rename 's/\\.jpeg$/.jpg/' *.jpeg",
    "",
    "Without a FILE, the names come from stdin, one in a line.",
    "",
    "Options:",
    "  -v            show the names of files that were renamed",
    "  -n            only show what would be done",
    "  -f            replace files that exist",
    "  -d            change only the part after the last slash",
    "  -0            names on stdin end with a NUL",
    "  -u ENCODING   letters are those of the encoding, such as utf8",
    "  -e CODE       more code, a line for each -e",
    "  -E STATEMENT  the same, ended by a semicolon",
    "  -V            show the version",
    "  -h            show the options",
    "",
    "The code can use s///, y///, m//, variables, arrays and hashes, if, for and",
    "while, and functions such as lc, ucfirst, sprintf, substr, join and split.",
    "",
    "Exit Status:",
    "0, also if a file was not renamed; 2 for wrong options or wrong code.",
    (char *) NULL
};

struct builtin rename_struct = {
    "rename", rename_builtin, BUILTIN_ENABLED, rename_doc, "rename [-vnfd0] [-u ENCODING] CODE|-e CODE [FILE]...", 0
};
