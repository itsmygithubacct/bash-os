/* SPDX-License-Identifier: MIT */
/* git-apply.h - reading patches for `git apply` and `git am`.
 *
 * Included by git.c. A patch is read line by line: the headers `git diff`
 * writes, those of an ordinary diff, and the hunks, whose lines are counted.
 * What does not add up is refused as a whole, before anything is changed.
 */
#ifndef BASH_OS_GIT_APPLY_H
#define BASH_OS_GIT_APPLY_H

/* One line of a hunk, in the text of the patch and without its newline: SIGN
   is the space, plus, minus or backslash in front of it. */
struct git_apply_written {
    const char *text;
    size_t len;
    char sign;
};

/* One hunk of a patch. */
struct git_apply_hunk {
    long old_start, old_count, new_start, new_count;
    struct git_apply_written *lines;
    size_t n_lines;
    const char *raw;                    /* all of it, as the patch has it */
    size_t n_raw;
    long number;                        /* the line it begins at */
    int rejected;
};

/* One file's worth of a patch. */
struct git_apply_file {
    char *old_path, *new_path;
    int is_new, is_delete, is_rename, is_copy, is_binary;
    int quiet;                          /* a rename the header does not speak of */
    int maybe_new;                      /* new unless the file is there */
    unsigned was_mode;                  /* of the file the patch meets */
    unsigned mode;                      /* that it is to have */
    struct stat seen;                   /* the file as it was when it was read, */
    int is_seen;                        /* if it was: 1 its old name, 2 its new one */
    int rewritten;                      /* how much of it is not what it was */
    int score;                          /* how alike the two names' files are */
    unsigned old_mode, new_mode;
    char *name;                         /* from the "diff --git" line */
    char old_id[41], new_id[41];        /* where the index line has them whole */
    char base_id[41], made_id[41];      /* both as they stand there */
    /* The bytes of a file that is not text, one way and back; and whether they
       are a delta. */
    unsigned char *bytes[2];
    size_t n_bytes[2];
    int is_delta[2];
    struct git_apply_hunk *hunks;
    size_t n_hunks;
    size_t added, removed;
    const char *input;                  /* what the patch was read from */
    unsigned rule;                      /* what whitespace is a mistake in it */
    int crlf;                           /* its old lines end in CR LF */
    int merge_only;                     /* there already: -3 or not at all */
    int left;                           /* it did not work out, with --reject */
    int conflict;                       /* and with -3, with its three sides */
    char sides[3][41];
};

/* What git apply was asked for, and what it has found. */
struct git_apply_want {
    int check, stat, numstat, summary, reverse, strip, with_index, cached, allow_empty;
    int loose, apply, nul, threeway, favor, reject, overlap, no_eof, recount, no_add, intent;
    int spaces_pass;                    /* --ignore-whitespace */
    int loud;                           /* 1 for -v, -1 for -q */
    int left_over;                      /* something did not fit, with --reject */
    long context;                       /* -C, or -1 */
    char *root;                         /* --directory, with its slash */
    const char **limits;                /* +PATTERN to take, -PATTERN to leave out */
    int n_limits, only;                 /* only: there is one of the first kind */
    int all_spaces;              /* error-all was asked for: each mistake is told */
    /* --whitespace: 'n'owarn, 'w'arn, 'f'ix, 'e'rror or 'a' for all of them. */
    int spaces;
    long wrong, repaired;               /* lines so far */
    unsigned (*rule_for) (const char *path);
    unsigned rule;                      /* where there is no repository */
};
#define GIT_APPLY_SHOWN 5               /* mistakes of whitespace shown one by one */

struct git_apply_reader {
    const char *text, *end;
    const char *line;                   /* the one at hand, and its length */
    size_t len;
    long number;                        /* counted as git counts it */
    int strip, given;                   /* -p, and whether it was given */
    const char *prefix;                 /* the folder this runs in, "d/e/" */
    struct git_apply_want *want;        /* or NULL */
    const char *input;
    struct git_apply_file *files;
    size_t n, cap;
};

static void
git_apply_drop (struct git_apply_file *file)
{
    for (size_t j = 0; j < file->n_hunks; j++) free (file->hunks[j].lines);
    free (file->hunks);
    free (file->bytes[0]);
    free (file->bytes[1]);
    free (file->name);
    free (file->old_path);
    free (file->new_path);
}

static void
git_apply_release (struct git_apply_file *files, size_t n)
{
    for (size_t i = 0; i < n; i++) git_apply_drop (&files[i]);
    free (files);
}

/* Set while nothing is to be said: git apply -q. */
static int git_apply_silent;

/* Say TEXT on standard error, with a question mark for what could tell the
   terminal something. */
static void
git_apply_plain (const char *text, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char) text[i];
        putc (iscntrl (c) && c != '\t' && c != '\n' ? '?' : c, stderr);
    }
}

static void
git_apply_print (const char *before, const char *format, va_list args)
{
    char *text = NULL;
    if (git_apply_silent) return;
    fflush (stdout);
    fputs (before, stderr);
    int len = vasprintf (&text, format, args);
    if (len > 0) git_apply_plain (text, (size_t) len);
    if (len >= 0) free (text);
}

/* Say something on standard error, unless nothing is to be said. */
static void
git_apply_say (const char *format, ...)
{
    va_list args;
    va_start (args, format);
    git_apply_print ("", format, args);
    va_end (args);
}

/* Say why the patch cannot be read. */
static int
git_apply_wrong (const char *format, ...)
{
    va_list args;
    va_start (args, format);
    git_apply_print ("error: ", format, args);
    va_end (args);
    if (!git_apply_silent) fputc ('\n', stderr);
    return -1;
}

/* Go to the next line. Returns 0 behind the last one. */
static int
git_apply_next (struct git_apply_reader *in)
{
    in->line += in->len;
    in->number++;
    const char *nl = memchr (in->line, '\n', (size_t) (in->end - in->line));
    in->len = nl ? (size_t) (nl - in->line) + 1 : (size_t) (in->end - in->line);
    return in->len > 0;
}

/* Does the line at hand begin with WORD? */
static int
git_apply_at (const struct git_apply_reader *in, const char *word)
{
    size_t len = strlen (word);
    return in->len >= len && !memcmp (in->line, word, len);
}

/* What stands behind the first SKIP characters of the line, for the caller to
   free. Patches that were sent as mail may have come with CR LF. */
static char *
git_apply_rest (const struct git_apply_reader *in, size_t skip)
{
    size_t len = in->len;
    while (len > skip && (in->line[len - 1] == '\n' || in->line[len - 1] == '\r')) len--;
    char *rest = xmalloc (len - skip + 1);
    memcpy (rest, in->line + skip, len - skip);
    rest[len - skip] = '\0';
    return rest;
}

/* What a path in a patch is called once STRIP leading parts are taken off.
   NULL for /dev/null and for a path that has not that many. */
static char *
git_apply_strip_all (const char *path, int strip)
{
    char *held = strdup (path);
    if (!held) return NULL;
    /* A name is quoted where it has to be, and else ends at a tab. */
    if (*held != '"') held[strcspn (held, "\t")] = '\0';
    else git_unquote (held);
    const char *at = strcmp (held, "/dev/null") ? held : NULL;
    for (int i = 0; i < strip && at; i++) {
        at = strchr (at, '/');
        if (at) at++;
    }
    char *name = at && *at ? strdup (at) : NULL;
    free (held);
    return name;
}

/* The same, where two slashes are one. */
static char *
git_apply_strip (const char *path, int strip)
{
    char *name = git_apply_strip_all (path, strip), *to = name;
    for (const char *from = name; from && *from; from++)
        if (*from != '/' || to == name || to[-1] != '/') *to++ = *from;
    if (name) *to = '\0';
    return name;
}

/* The one name both sides of "a/NAME b/NAME" have, or NULL. A patch without
   lines has no other place that tells it. */
static char *
git_apply_name (const char *names, int strip)
{
    size_t len = strlen (names), half = len / 2;
    if (*names == '"') {
        for (half = 1; names[half] && names[half] != '"'; half++)
            if (names[half] == '\\' && names[half + 1]) half++;
        if (names[half]) half++;
    } else if (len && names[len - 1] == '"') {
        const char *second = strstr (names, " \"");
        half = second ? (size_t) (second - names) : 0;
    } else if (!(len & 1)) return NULL;
    if (!half || names[half] != ' ') return NULL;
    char *old = strndup (names, half);
    char *one = old ? git_apply_strip_all (old, strip) : NULL;
    char *two = git_apply_strip_all (names + half + 1, strip);
    free (old);
    if (!one || !two || strcmp (one, two)) {
        free (one);
        one = NULL;
    }
    free (two);
    return one;
}

/* The four numbers of "@@ -1,2 +3,4 @@"; a count that is missing is 1. */
static int
git_apply_range (const char *line, size_t len, struct git_apply_hunk *hunk)
{
    long *into[4] = { &hunk->old_start, &hunk->old_count, &hunk->new_start,
                      &hunk->new_count };
    size_t at = 4;
    if (len < 4 || memcmp (line, "@@ -", 4)) return -1;
    for (int side = 0; side < 2; side++) {
        for (int part = 0; part < 2; part++) {
            long value = 0;
            size_t from = at;
            *into[side * 2 + 1] = 1;
            for (; at < len && isdigit ((unsigned char) line[at]); at++)
                value = value > LONG_MAX / 10 - 10 ? LONG_MAX / 2 : value * 10 + line[at] - '0';
            if (at == from) return -1;
            *into[side * 2 + part] = value;
            if (part || at >= len || line[at] != ',') break;
            at++;
        }
        const char *next = side ? " @@" : " +";
        size_t size = strlen (next);
        if (len - at < size || memcmp (line + at, next, size)) return -1;
        at += size;
    }
    return 0;
}

static struct git_apply_file *
git_apply_file_new (struct git_apply_reader *in)
{
    if (in->n == in->cap) {
        in->cap = in->cap ? in->cap * 2 : 16;
        in->files = xrealloc (in->files, in->cap * sizeof *in->files);
    }
    struct git_apply_file *file = &in->files[in->n++];
    memset (file, 0, sizeof *file);
    file->score = 100;
    return file;
}

/* The bytes of FILE, which is not text: the way there and the way back. */
static int
git_apply_read_bytes (struct git_apply_reader *in, struct git_apply_file *file)
{
    git_apply_next (in);
    for (int back = 0; back < 2; back++) {
        const char *at = in->line;
        long first = in->number;
        if (!git_apply_at (in, "literal ") && !git_apply_at (in, "delta ")) {
            if (back) break;            /* the way back may be left out */
            return git_apply_wrong ("unrecognized binary patch at line %ld", in->number - 1);
        }
        if (bgit_binary_read (&at, in->end, &in->number, &file->bytes[back],
                              &file->n_bytes[back], &file->is_delta[back]) < 0) {
            /* The line that is wrong is shown with its number. */
            for (long skip = in->number - first; skip > 0 && at < in->end; skip--) {
                const char *nl = memchr (at, '\n', (size_t) (in->end - at));
                at = nl ? nl + 1 : in->end;
            }
            const char *nl = memchr (at, '\n', (size_t) (in->end - at));
            size_t width = nl ? (size_t) (nl - at) : (size_t) (in->end - at);
            return git_apply_wrong ("corrupt binary patch at line %ld: %.*s", in->number,
                                    width > 200 ? 200 : (int) width, at);
        }
        const char *nl = memchr (at, '\n', (size_t) (in->end - at));
        in->line = at;
        in->len = nl ? (size_t) (nl - at) + 1 : (size_t) (in->end - at);
    }
    return 0;
}

/* A line with whitespace that is a mistake, FOUND saying which. */
static void
git_apply_space_wrong (struct git_apply_want *want, const char *input, long number,
                       unsigned found, const char *text, size_t len)
{
    char why[128];
    if (!found) return;
    want->wrong++;
    if ((!want->all_spaces && want->wrong > GIT_APPLY_SHOWN) || git_apply_silent) return;
    bgit_space_say (found, why, sizeof why);
    fflush (stdout);
    fprintf (stderr, "%s:%ld: %s.\n%.*s\n", input, number, why, (int) len, text);
}

/* Count the lines of the hunk at hand, whatever its header says. */
static void
git_apply_recount (const struct git_apply_reader *in, struct git_apply_hunk *hunk)
{
    struct git_apply_reader ahead = *in;
    long before = 0, after = 0;
    while (git_apply_next (&ahead)) {
        char sign = *ahead.line;
        if (sign == ' ' || sign == '\n') { before++; after++; }
        else if (sign == '-') before++;
        else if (sign == '+') after++;
        else if (sign != '\\') {
            /* It ends at the next hunk or file, and anything else is no part
               of a patch: then the header is believed. */
            if (git_apply_at (&ahead, "@@ -") || git_apply_at (&ahead, "diff ")) break;
            git_apply_say ("warning: recount: unexpected line: %.*s\n", (int) ahead.len, ahead.line);
            return;
        }
    }
    hunk->old_count = before;
    hunk->new_count = after;
}

/* The hunks of FILE, as long as there are any. */
static int
git_apply_read_hunks (struct git_apply_reader *in, struct git_apply_file *file)
{
    while (git_apply_at (in, "@@ -")) {
        file->hunks = xrealloc (file->hunks, (file->n_hunks + 1) * sizeof *file->hunks);
        struct git_apply_hunk *hunk = &file->hunks[file->n_hunks++];
        memset (hunk, 0, sizeof *hunk);
        if (git_apply_range (in->line, in->len, hunk) < 0)
            return git_apply_wrong ("corrupt patch at line %ld", in->number);
        struct git_apply_want *want = in->want;
        hunk->raw = in->line;
        hunk->number = in->number;
        if (want && want->recount) git_apply_recount (in, hunk);
        long before = hunk->old_count, after = hunk->new_count;
        size_t cap = 0, changes = 0;
        git_apply_next (in);
        for (;;) {
            char sign = in->len ? *in->line : '\0';
            int marker = sign == '\\' && in->len >= 12 && in->line[1] == ' ';
            int over = !before && !after;
            if (over && !marker) break;
            /* An empty line stands for an empty line of context. A line that
               was cut off is none, but for the marker behind the hunk. */
            int bad = !in->len || (!over && in->line[in->len - 1] != '\n');
            if (sign == '\n' || sign == ' ') { before--; after--; }
            else if (sign == '-') { before--; changes++; file->removed++; }
            else if (sign == '+') { after--; changes++; file->added++; }
            else if (!marker) bad = 1;
            if (bad)
                return git_apply_wrong ("corrupt patch at line %ld", in->number);
            size_t len = in->len;
            if (in->line[len - 1] == '\n') len--;
            if (hunk->n_lines == cap) {
                cap = cap ? cap * 2 : 16;
                hunk->lines = xrealloc (hunk->lines, cap * sizeof *hunk->lines);
            }
            struct git_apply_written *line = &hunk->lines[hunk->n_lines++];
            line->sign = len ? *in->line : ' ';
            line->text = in->line + (len != 0);
            line->len = len ? len - 1 : 0;
            /* Where the old lines end in CR LF that is no mistake. */
            if (want && line->len && line->text[line->len - 1] == '\r' &&
                (sign == ' ' || sign == (want->reverse ? '+' : '-'))) {
                file->rule |= BGIT_SPACE_CR;
                file->crlf = 1;
            }
            /* What the patch brings in, and with "fix" what is around it. */
            if (want && want->spaces != 'n' && file->rule &&
                (want->reverse ? sign == '-' : sign == '+' || (want->spaces == 'f' && sign == ' ')))
                git_apply_space_wrong (want, in->input, in->number,
                                       bgit_space_check (line->text, line->len, file->rule),
                                       line->text, line->len);
            git_apply_next (in);
        }
        hunk->n_raw = (size_t) (in->line - hunk->raw);
        if (!changes) return git_apply_wrong ("corrupt patch at line %ld", in->number);
        if (file->is_new && hunk->old_count)
            return git_apply_wrong ("new file %s depends on old contents", file->new_path);
        if (file->is_delete && hunk->new_count)
            return git_apply_wrong ("deleted file %s still has contents", file->old_path);
    }
    return 0;
}

/* A mode as git has it: of a file only whether it can be run counts, and what
   is no file, link or folder is a submodule. */
static unsigned
git_apply_canonical (unsigned mode)
{
    if (S_ISREG (mode)) return mode & 0100 ? 0100755 : 0100644;
    return S_ISLNK (mode) ? 0120000 : S_ISDIR (mode) ? 0040000 : 0160000;
}

static int
git_apply_mode (const struct git_apply_reader *in, size_t skip, unsigned *mode)
{
    size_t at = skip, from;
    while (at < in->len && bgit_is_space (in->line[at])) at++;
    if (at < in->len && in->line[at] == '+') at++;
    for (*mode = 0, from = at; at < in->len && in->line[at] >= '0' && in->line[at] <= '7'; at++)
        *mode = *mode * 8 + (unsigned) (in->line[at] - '0');
    if (at > from && (at == in->len || bgit_is_space (in->line[at]))) {
        *mode = git_apply_canonical (*mode);
        return 0;
    }
    return git_apply_wrong ("invalid mode on line %ld: %.*s", in->number,
                            (int) (in->end - in->line - (long) skip), in->line + skip);
}

/* Take NAME for one side of a file, which may have it from a rename. */
static int
git_apply_side (char **side, char *name, const char *which, long number)
{
    if (*side && (!name || strcmp (*side, name))) {
        free (name);
        return git_apply_wrong ("git apply: bad git-diff - inconsistent %s filename on "
                                "line %ld", which, number);
    }
    if (*side) free (name);
    else *side = name;
    return 0;
}

/* The header `git diff` writes. Returns 1 without one, or -1. */
static int
git_apply_git_header (struct git_apply_reader *in)
{
    if (in->line[in->len - 1] != '\n') {
        /* The last line, cut off. */
        git_apply_next (in);
        return 1;
    }
    struct git_apply_reader first = *in;
    struct git_apply_file *file = git_apply_file_new (in);
    char *rest = git_apply_rest (in, 11);
    file->name = git_apply_name (rest, in->strip);
    free (rest);
    int lines = 0, part = in->strip > 0 ? in->strip - 1 : 0;
    for (; git_apply_next (in); lines++) {
        /* A line that was cut off is none. */
        if (in->line[in->len - 1] != '\n') break;
        size_t skip;
#define IS(word) (git_apply_at (in, word) && (skip = sizeof word - 1))
        if (git_apply_at (in, "@@ -")) break;
        if (IS ("--- ")) {
            rest = git_apply_rest (in, skip);
            char *name = git_apply_strip (rest, in->strip);
            int null = !strncmp (rest, "/dev/null", 9);
            free (rest);
            if (file->is_new && !null) {
                free (name);
                return git_apply_wrong ("git apply: bad git-diff - expected /dev/null on "
                                        "line %ld", first.number + 1);
            }
            if (!file->is_new &&
                git_apply_side (&file->old_path, name, "old", first.number + 1) < 0)
                return -1;
        } else if (IS ("+++ ")) {
            rest = git_apply_rest (in, skip);
            char *name = git_apply_strip (rest, in->strip);
            int null = !strncmp (rest, "/dev/null", 9);
            free (rest);
            if (file->is_delete && !null) {
                free (name);
                return git_apply_wrong ("git apply: bad git-diff - expected /dev/null on "
                                        "line %ld", first.number + 1);
            }
            if (!file->is_delete &&
                git_apply_side (&file->new_path, name, "new", first.number + 1) < 0)
                return -1;
        } else if (IS ("old mode ")) {
            if (git_apply_mode (in, skip, &file->old_mode) < 0) return -1;
        } else if (IS ("new mode ")) {
            if (git_apply_mode (in, skip, &file->new_mode) < 0) return -1;
        } else if (IS ("deleted file mode ")) {
            file->is_delete = 1;
            if (!file->old_path && file->name) file->old_path = strdup (file->name);
            if (git_apply_mode (in, skip, &file->old_mode) < 0) return -1;
        } else if (IS ("new file mode ")) {
            file->is_new = 1;
            if (!file->new_path && file->name) file->new_path = strdup (file->name);
            if (git_apply_mode (in, skip, &file->new_mode) < 0) return -1;
        } else if (IS ("copy from ") || IS ("rename from ") || IS ("rename old ")) {
            *(*in->line == 'c' ? &file->is_copy : &file->is_rename) = 1;
            rest = git_apply_rest (in, skip);
            free (file->old_path);
            file->old_path = git_apply_strip (rest, part);
            free (rest);
        } else if (IS ("copy to ") || IS ("rename to ") || IS ("rename new ")) {
            *(*in->line == 'c' ? &file->is_copy : &file->is_rename) = 1;
            rest = git_apply_rest (in, skip);
            free (file->new_path);
            file->new_path = git_apply_strip (rest, part);
            free (rest);
        } else if (IS ("similarity index ")) file->score = atoi (in->line + skip);
        else if (IS ("dissimilarity index ")) file->rewritten = atoi (in->line + skip);
        else if (IS ("index ")) {
            rest = git_apply_rest (in, skip);
            char *new = strchr (rest, '.'), *mode = new ? strchr (new, ' ') : NULL;
            size_t made = new && new[1] == '.' ? strcspn (new + 2, " ") : 41;
            /* One that is not made of two ids says nothing. */
            if (new && new[1] == '.' && new - rest <= 40)
                snprintf (file->base_id, sizeof file->base_id, "%.*s", (int) (new - rest), rest);
            if (made > 40 || new - rest > 40) { free (rest); continue; }
            /* A mode that did not change stands behind the ids. */
            unsigned both = 0;
            if (mode && git_apply_mode (in, skip + (size_t) (mode - rest) + 1, &both) < 0) {
                free (rest);
                return -1;
            }
            if (both && !file->old_mode && !file->new_mode)
                file->old_mode = file->new_mode = both;
            snprintf (file->made_id, sizeof file->made_id, "%.*s", (int) made, new + 2);
            if (new - rest == 40 && strspn (new + 2, "0123456789abcdef") == 40) {
                snprintf (file->old_id, sizeof file->old_id, "%.40s", rest);
                snprintf (file->new_id, sizeof file->new_id, "%.40s", new + 2);
            }
            free (rest);
        } else break;
#undef IS
    }
    if (!file->old_path && !file->new_path) {
        if (!file->name)
            return git_apply_wrong ("git diff header lacks filename information when "
                                    "removing %d leading pathname component%s (line %ld)",
                                    in->strip, in->strip == 1 ? "" : "s", in->number);
        if (lines) {
            file->old_path = strdup (file->name);
            file->new_path = strdup (file->name);
        }
    }
    if (!lines) {
        /* Such a line alone is text. */
        free (file->name);
        in->n--;
        return 1;
    }
    if ((!file->old_path && !file->is_new) || (!file->new_path && !file->is_delete))
        return git_apply_wrong ("git diff header lacks filename information (line %ld)",
                                in->number);
    if (!file->is_copy && file->old_path && file->new_path &&
        strcmp (file->old_path, file->new_path)) {
        file->quiet = !file->is_rename;
        file->is_rename = 1;
    }
    return 0;
}

/* Is the time behind a name the one that stands for no file at all? */
static int
git_apply_no_time (const char *name)
{
    int year, month, day, hour, minute, second, zone = 0, read = 0;
    const char *at = strchr (name, '\t');
    if (!at || sscanf (at + 1, "%d-%d-%d %d:%d:%d%n", &year, &month, &day, &hour, &minute,
                       &second, &read) < 6)
        return 0;
    at += 1 + read;
    if (*at == '.') at += 1 + strspn (at + 1, "0");
    if (sscanf (at, " %d", &zone) != 1 || second) return 0;
    int away = zone / 100 * 60 + zone % 100, minutes = hour * 60 + minute;
    if (year == 1970 && month == 1 && day == 1) return minutes == away;
    return year == 1969 && month == 12 && day == 31 && minutes - 24 * 60 == away;
}

/* NAME as it is called from the top, for the caller to free. Two slashes in it
   are one. */
static char *
git_apply_from_top (const struct git_apply_reader *in, char *name)
{
    char *to = name;
    for (const char *from = name; from && *from; from++)
        if (*from != '/' || to == name || to[-1] != '/') *to++ = *from;
    if (name) *to = '\0';
    if (!name || !*in->prefix) return name;
    char *full = xmalloc (strlen (in->prefix) + strlen (name) + 1);
    strcpy (stpcpy (full, in->prefix), name);
    free (name);
    return full;
}

/* In a folder, a name that has that folder in front, or behind its first part,
   tells how many parts to take off. Returns -1 for another. */
static int
git_apply_guess (const struct git_apply_reader *in, const char *name)
{
    size_t len = strlen (in->prefix);
    int parts = 0;
    const char *below = strchr (name, '/');
    if (!len || !below) return -1;
    for (const char *p = in->prefix; *p; p++) parts += *p == '/';
    if (!strncmp (name, in->prefix, len)) return parts;
    return !strncmp (below + 1, in->prefix, len) ? parts + 1 : -1;
}

/* The two lines an ordinary diff begins with; the first is at hand. */
static int
git_apply_plain_header (struct git_apply_reader *in)
{
    struct git_apply_reader ahead = *in;
    struct git_apply_hunk unused;
    if (!git_apply_next (&ahead) || !git_apply_at (&ahead, "+++ ")) return 1;
    char *old = git_apply_rest (in, 4), *new = git_apply_rest (&ahead, 4);
    if (!git_apply_next (&ahead) || !git_apply_at (&ahead, "@@ -")) {
        free (old);
        free (new);
        return 1;
    }
    int no_old = !strncmp (old, "/dev/null", 9) , no_new = !strncmp (new, "/dev/null", 9);
    /* Names without a folder in front are taken as they are. */
    if (!in->given && !no_new && !strchr (new, '/') && (no_old || !strchr (old, '/'))) {
        in->strip = 0;
        in->given = 1;
    } else if (!in->given) {
        int strip = no_new ? -1 : git_apply_guess (in, new);
        if (strip < 0 && !no_old) strip = git_apply_guess (in, old);
        if (strip >= 0) {
            in->strip = strip;
            in->given = 1;
        }
    }
    struct git_apply_file *file = git_apply_file_new (in);
    char *one = no_old ? NULL : git_apply_strip (old, in->strip);
    char *two = no_new ? NULL : git_apply_strip (new, in->strip);
    /* Of "f.orig" and "f" it is the shorter one. */
    if (one && two && strcmp (one, two)) {
        char **drop = !strncmp (two, one, strlen (one)) ? &two : &one;
        free (*drop);
        *drop = strdup (drop == &two ? one : two);
    }
    if (!one && two) one = strdup (two);
    if (!two && one) two = strdup (one);
    file->is_new = no_old || git_apply_no_time (old);
    file->is_delete = !file->is_new && (no_new || git_apply_no_time (new));
    free (old);
    free (new);
    if (file->is_new) { free (one); one = NULL; }
    if (file->is_delete) { free (two); two = NULL; }
    file->old_path = one = git_apply_from_top (in, one);
    file->new_path = two = git_apply_from_top (in, two);
    if (!one && !two)
        return git_apply_wrong ("unable to find filename in patch at line %ld", in->number);
    file->maybe_new = !file->is_new && !file->is_delete &&
                      git_apply_range (ahead.line, ahead.len, &unused) == 0 &&
                      !unused.old_count;
    ahead.files = in->files;
    ahead.n = in->n;
    ahead.cap = in->cap;
    ahead.strip = in->strip;
    ahead.given = in->given;
    *in = ahead;
    return 0;
}

/* Put the folder of --directory in front of *NAME. */
static void
git_apply_rooted (const struct git_apply_reader *in, char **name, size_t at)
{
    const char *root = in->want ? in->want->root : NULL;
    if (!*name || !root || !*root) return;
    size_t size = strlen (root), len = strlen (*name);
    if (at > len) at = 0;
    char *full = xmalloc (size + len + 1);
    memcpy (full, *name, at);
    memcpy (full + at, root, size);
    strcpy (full + at + size, *name + at);
    free (*name);
    *name = full;
}

/* Is the file NAME one to take, by the folder this runs in and by --include and
   --exclude, of which the first that fits says it? */
static int
git_apply_taken (const struct git_apply_reader *in, const char *name)
{
    const struct git_apply_want *want = in->want;
    size_t len = strlen (in->prefix);
    if (len && (strncmp (name, in->prefix, len) || !name[len])) return 0;
    for (int i = 0; want && i < want->n_limits; i++)
        if (bgit_glob (want->limits[i] + 1, name, 0)) return *want->limits[i] == '+';
    return !(want && want->only);
}

/* A name as the messages have it, for the caller to free. */
static char *
git_apply_shown (const struct git_apply_file *file)
{
    char one[BGIT_QUOTED_PATH], two[BGIT_QUOTED_PATH];
    const char *old = file->old_path, *new = file->new_path;
    if (!old || !new || !strcmp (old, new))
        return savestring (bgit_quote_path (new ? new : old ? old : "", one, sizeof one));
    old = bgit_quote_path (old, one, sizeof one);
    new = bgit_quote_path (new, two, sizeof two);
    char *both = xmalloc (strlen (old) + strlen (new) + 5);
    sprintf (both, "%s => %s", old, new);
    return both;
}

/* Read a patch into the files and hunks it describes. STRIP below 0 is for one
   that was not given. With SHOWN it is only to be shown, and a file that would
   not change is no fault. REVERSE is for -R. In the folder PREFIX, plain names begin there, and
   what lies outside of it is left out. */
static int
git_apply_parse (const char *text, size_t len, int strip, int shown, int reverse,
                 const char *prefix, struct git_apply_want *want, const char *input,
                 struct git_apply_file **out, size_t *n_out, size_t *n_left_out)
{
    size_t left_out = 0;
    struct git_apply_reader in = { .text = text, .end = text + len, .line = text,
                                   .strip = strip < 0 ? 1 : strip, .given = strip >= 0,
                                   .prefix = prefix, .want = want, .input = input };
    int more = git_apply_next (&in);
    while (more) {
        struct git_apply_hunk hunk;
        int header = 1;
        if (git_apply_at (&in, "@@ -") && git_apply_range (in.line, in.len, &hunk) == 0) {
            char *line = git_apply_rest (&in, 0);
            header = git_apply_wrong ("patch fragment without header at line %ld: %s",
                                      in.number, line);
            free (line);
        } else if (git_apply_at (&in, "diff --git ")) {
            header = git_apply_git_header (&in);
            if (header == 1) {
                in.number++;
                more = in.len > 0;
                continue;
            }
            if (!header) {
                struct git_apply_file *file = &in.files[in.n - 1];
                git_apply_rooted (&in, &file->old_path, 0);
                git_apply_rooted (&in, &file->new_path, 0);
            }
        } else if (git_apply_at (&in, "--- ")) {
            header = git_apply_plain_header (&in);
            if (!header) {
                struct git_apply_file *file = &in.files[in.n - 1];
                git_apply_rooted (&in, &file->old_path, strlen (prefix));
                git_apply_rooted (&in, &file->new_path, strlen (prefix));
            }
        }
        if (header == 1) {
            more = git_apply_next (&in);
            continue;
        }
        struct git_apply_file *file = header ? NULL : &in.files[in.n - 1];
        if (!file) goto wrong;
        /* The name it ends up with counts, which with -R is the old one. */
        const char *name = reverse ? file->old_path : file->new_path;
        if (!name) name = reverse ? file->new_path : file->old_path;
        int taken = !name || git_apply_taken (&in, name);
        file->input = input;
        if (want && taken) file->rule = want->rule_for ? want->rule_for (name ? name : "") : want->rule;
        if (git_apply_read_hunks (&in, file) < 0) goto wrong;
        if (!file->n_hunks) {
            if (git_apply_at (&in, "GIT binary patch") && git_apply_read_bytes (&in, file) < 0)
                goto wrong;
            file->is_binary = file->bytes[0] || git_apply_at (&in, "GIT binary patch") ||
                              git_apply_at (&in, "Binary files ") ||
                              git_apply_at (&in, "Files ");
            if (!shown && !file->is_binary && !file->is_new && !file->is_delete &&
                !(file->is_rename && !file->quiet) &&
                !file->is_copy &&
                !(file->old_mode && file->new_mode && file->old_mode != file->new_mode)) {
                git_apply_wrong ("patch with only garbage at line %ld", in.number);
                goto wrong;
            }
        }
        if (!taken) {
            if (want && want->loud > 0) {
                struct git_apply_file turned = *file;
                if (reverse) {
                    turned.old_path = file->new_path;
                    turned.new_path = file->old_path;
                }
                char *shown = git_apply_shown (&turned);
                git_apply_say ("Skipped patch '%s'.\n", shown);
                free (shown);
            }
            git_apply_drop (file);
            in.n--;
            left_out++;
        }
        more = in.len > 0;
    }
    /* A patch for other folders only is still one. */
    *n_left_out = left_out;
    *out = in.files;
    *n_out = in.n;
    return 0;
wrong:
    git_apply_release (in.files, in.n);
    return -1;
}

#endif /* BASH_OS_GIT_APPLY_H */
