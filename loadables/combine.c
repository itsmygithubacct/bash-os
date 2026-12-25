/* SPDX-License-Identifier: MIT */
/* combine: put the lines of two files together with a logical operation.
   Written for bash-os from combine(1) and the observed behaviour of moreutils
   0.69. */
#include "moreutils.h"
#include <stdint.h>

struct cb_line { const char *at; size_t size; };
struct cb_file { struct mu_text text; struct cb_line *lines; size_t count; };
struct cb_set { size_t *slots, mask; const struct cb_file *file; };

static void
cb_read (const char *name, struct cb_file *file)
{
    int fd = strcmp (name, "-") ? open (name, O_RDONLY | O_CLOEXEC) : STDIN_FILENO;
    if (fd < 0) mu_die (errno, "%s: %s", name, strerror (errno));
    mu_read_all (fd, &file->text);
    if (fd != STDIN_FILENO) close (fd);
    const char *at = file->text.at, *end = at + file->text.size;
    size_t room = 0;
    while (at < end) {
        const char *stop = memchr (at, '\n', end - at);
        if (!stop) stop = end;
        if (file->count == room) file->lines = xrealloc (file->lines, (room = room * 2 + 256) * sizeof *file->lines);
        file->lines[file->count++] = (struct cb_line) { at, stop - at };
        at = stop + 1;
    }
}

static size_t *
cb_slot (const struct cb_set *set, const struct cb_line *line)
{
    uint64_t hash = 14695981039346656037u;
    for (size_t i = 0; i < line->size; i++) hash = (hash ^ (unsigned char) line->at[i]) * 1099511628211u;
    for (size_t i = hash ^ hash >> 32;; i++) {
        size_t *slot = &set->slots[i & set->mask];
        if (!*slot) return slot;
        const struct cb_line *have = &set->file->lines[*slot - 1];
        if (have->size == line->size && !memcmp (have->at, line->at, line->size)) return slot;
    }
}

static struct cb_set
cb_make (const struct cb_file *file)
{
    size_t size = 16;
    while (size < file->count * 2) size *= 2;
    struct cb_set set = { memset (xmalloc (size * sizeof (size_t)), 0, size * sizeof (size_t)), size - 1, file };
    for (size_t i = 0; i < file->count; i++) *cb_slot (&set, &file->lines[i]) = i + 1;
    return set;
}

/* The lines of FILE that are in SET, or those that are not; all without SET. */
static void
cb_show (const struct cb_file *file, const struct cb_set *set, int in)
{
    for (size_t i = 0; i < file->count; i++) {
        const struct cb_line *line = &file->lines[i];
        if (set && (*cb_slot (set, line) != 0) != in) continue;
        fwrite (line->at, 1, line->size, stdout);
        putchar ('\n');
    }
}

static void
cb_main (int argc, char **argv)
{
    static const char *const names[] = { "and", "not", "or", "xor", NULL };
    struct cb_file a = { 0 }, b = { 0 };
    int what = 0;
    if (argc != 4) mu_die (255, "Usage: combine file1 OP file2");
    while (names[what] && strcasecmp (names[what], argv[2])) what++;
    if (!names[what]) mu_die (255, "unknown operation, %s", argv[2]);
    if (what == 2) {
        cb_read (argv[1], &a);
        cb_show (&a, NULL, 1);
        cb_read (argv[3], &b);
        cb_show (&b, NULL, 1);
        return;
    }
    cb_read (argv[3], &b);
    cb_read (argv[1], &a);
    struct cb_set set = cb_make (&b);
    cb_show (&a, &set, what == 0);
    if (what != 3) return;
    set = cb_make (&a);
    cb_show (&b, &set, 0);
}

int
combine_builtin (WORD_LIST *list)
{
    return mu_start (list, cb_main);
}

char *combine_doc[] = {
    "Put the lines of two files together with a logical operation.",
    "",
    "The operation is one of these:",
    "  and   the lines of FILE1 that are in FILE2 as well",
    "  not   the lines of FILE1 that are not in FILE2",
    "  or    the lines of FILE1, then those of FILE2",
    "  xor   the lines that are in one of the files only",
    "",
    "The files need not be sorted, and the lines keep their order. - is stdin.",
    "",
    "Exit status: 0, 2 when there is no such file, 255 for wrong use.",
    (char *) NULL
};

struct builtin combine_struct = {
    "combine", combine_builtin, BUILTIN_ENABLED, combine_doc, "combine FILE1 and|not|or|xor FILE2", 0
};
