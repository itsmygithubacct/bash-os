/* SPDX-License-Identifier: MIT */
/* lesskey turns a file of key bindings for less into the binary form that
   versions of less before 582 needed; less reads both. */
#include <config.h>
#include "loadables.h"
#include <errno.h>
#include <string.h>
#include "lesskey.h"

/* The size of a section is two digits of base 64 in the binary form. */
#define LESSKEY_SECTION_MAX 4096

static void
lesskey_report (void *arg, size_t line, const char *what)
{
    fprintf (stderr, "%s: line %zu: %s\n", (const char *) arg, line, what);
}

static int
lesskey_usage (void)
{
    fputs ("usage: lesskey [-o output] [input]\n", stderr);
    return EXECUTION_FAILURE;
}

/* The file NAME in DIR, or NULL without DIR. */
static char *
lesskey_path (const char *dir, const char *name)
{
    char *path = NULL;
    if (!dir || !*dir || asprintf (&path, "%s/%s", dir, name) < 0) return NULL;
    return path;
}

static char *
lesskey_input (void)
{
    char *path = lesskey_path (getenv ("HOME"), ".lesskey");
    return path ? path : strdup (".lesskey");
}

static char *
lesskey_output (void)
{
    const char *named = getenv ("LESSKEY");
    if (named && *named) return strdup (named);
    char *path = lesskey_path (getenv ("HOME"), ".less");
    return path ? path : strdup (".less");
}

int
lesskey_builtin (WORD_LIST *list)
{
    char *in = NULL, *out = NULL;
    int rc = EXECUTION_FAILURE;

    for (; list && list->word->word[0] == '-' && list->word->word[1]; list = list->next) {
        const char *w = list->word->word;
        const char *value;
        if (!strcmp (w, "--")) {
            list = list->next;
            break;
        }
        if (!strcmp (w, "--version") || w[1] == 'V') {
            printf ("lesskey  version %d\n", LK_VERSION);
            free (out);
            return sh_chkwrite (EXECUTION_SUCCESS);
        }
        if (w[1] == 'o')
            value = w + 2;
        else if (!strncmp (w, "--output", 8) && (!w[8] || w[8] == '='))
            value = w[8] ? w + 9 : "";
        else {
            free (out);
            return lesskey_usage ();
        }
        if (!*value && w[strlen (w) - 1] != '=' && list->next) {
            list = list->next;
            value = list->word->word;
        }
        free (out);
        out = *value ? strdup (value) : NULL;
        if (!out)
            return lesskey_usage ();
    }
    if (list && list->next) {
        free (out);
        return lesskey_usage ();
    }
    in = list ? strdup (list->word->word) : lesskey_input ();
    if (!out)
        out = lesskey_output ();

    lk_source s = { .report = lesskey_report, .arg = in };
    FILE *f = NULL;
    if (!in || !out) {
        builtin_error ("out of memory");
        goto done;
    }
    int standard = !strcmp (in, "-");
    f = standard ? stdin : fopen (in, "r");
    if (!f) {
        fprintf (stderr, "%s: %s\n", in, strerror (errno));
        goto done;
    }
    errno = 0;
    int failed = lk_read (&s, f), error = errno;
    if (standard)
        clearerr (f);
    else
        fclose (f);
    if (failed) {
        fprintf (stderr, "%s: %s\n", in, strerror (error ? error : ENOMEM));
        goto done;
    }
    if (s.errors) {
        fprintf (stderr, "%d errors; no output produced\n", s.errors);
        goto done;
    }
    /* Looked at before the old output file is emptied. */
    for (int i = 0; i < LK_SECTIONS; i++)
        if (s.section[i].len >= LESSKEY_SECTION_MAX) {
            fprintf (stderr, "error: cannot write %zu, max %d\n", s.section[i].len, LESSKEY_SECTION_MAX);
            goto done;
        }
    fputs ("NOTE: lesskey is deprecated.\n"
           "      less 582 and later read the file of key bindings themselves.\n", stderr);
    f = fopen (out, "w");
    if (!f) {
        fprintf (stderr, "%s: %s\n", out, strerror (errno));
        goto done;
    }
    static const char letter[LK_SECTIONS] = { 'c', 'e', 'v' };
    fwrite ("\0M+G", 1, 4, f);
    for (int i = 0; i < LK_SECTIONS; i++) {
        size_t n = s.section[i].len;
        putc (letter[i], f);
        putc ((int) (n % 64), f);
        putc ((int) (n / 64), f);
        if (n)
            fwrite (s.section[i].data, 1, n, f);
    }
    fputs ("xEnd", f);
    int bad = ferror (f);
    if (fclose (f) || bad)
        fprintf (stderr, "%s: %s\n", out, strerror (errno));
    else
        rc = EXECUTION_SUCCESS;
done:
    lk_free (&s);
    free (in);
    free (out);
    return rc;
}

char *lesskey_doc[] = {
    "Turn a file of key bindings into the form that old versions of less read.",
    "",
    "INPUT is ~/.lesskey when it is not given; - is standard input.",
    "The result goes to $LESSKEY, else to ~/.less.",
    "less itself reads the file of key bindings without this step.",
    "",
    "Options:",
    "  -o, --output=output   write the result to this file",
    "  -V, --version         show the version of the file format",
    "",
    "Exit status: 0, or 1 when the input has errors or a file fails.",
    (char *) NULL
};

struct builtin lesskey_struct = {
    "lesskey", lesskey_builtin, BUILTIN_ENABLED, lesskey_doc,
    "lesskey [-o output] [--] [input]", 0
};
