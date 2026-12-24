/* SPDX-License-Identifier: MIT */
/* git-apply-hunks.h - finding the place of each hunk of a patch in a file.
 *
 * Included by git.c behind git-apply.h. A hunk is looked for from the line it
 * names outwards, below before above. With -C it may lose lines of context at
 * its two ends. Lines are the same byte by byte, or with --ignore-whitespace
 * and --whitespace=fix but for spaces, and then what is around the change
 * stays as the file, or the repaired patch, has it.
 */
#ifndef BASH_OS_GIT_APPLY_HUNKS_H
#define BASH_OS_GIT_APPLY_HUNKS_H

/* The lines of a file as the hunks find it, each with its newline if it has
   one, and whether an earlier hunk wrote it. */
struct git_apply_line {
    const char *text;
    size_t len;
    int patched;
    long from;                  /* of a hunk's result: which old line it is */
};

struct git_apply_lines {
    struct git_apply_line *line;
    size_t n, cap;
};

/* Text that was made on the way and is needed to the end. */
struct git_apply_kept {
    char **text;
    size_t n;
};

static char *
git_apply_keep (struct git_apply_kept *kept, size_t size)
{
    kept->text = xrealloc (kept->text, (kept->n + 1) * sizeof *kept->text);
    return kept->text[kept->n++] = xmalloc (size + 1);
}

/* Put a line at the end. */
static void
git_apply_line_add (struct git_apply_lines *lines, const char *text, size_t len, int patched,
                    long from)
{
    if (lines->n == lines->cap) {
        lines->cap = lines->cap ? lines->cap * 2 : 64;
        lines->line = xrealloc (lines->line, lines->cap * sizeof *lines->line);
    }
    lines->line[lines->n++] = (struct git_apply_line) { text, len, patched, from };
}

static void
git_apply_split (const char *text, size_t len, struct git_apply_lines *out)
{
    memset (out, 0, sizeof *out);
    for (size_t at = 0; at < len;) {
        const char *nl = memchr (text + at, '\n', len - at);
        size_t line = nl ? (size_t) (nl - (text + at)) + 1 : len - at;
        git_apply_line_add (out, text + at, line, 0, -1);
        at += line;
    }
}

static int
git_apply_blank (const char *text, size_t len)
{
    while (len && bgit_is_space (text[len - 1])) len--;
    return !len;
}

/* One hunk, ready to be looked for. */
struct git_apply_sought {
    struct git_apply_lines old, new;
    size_t leading, trailing;           /* lines of context at its ends */
    size_t top, tail;                   /* how many of them are left out */
    int at_start, at_end;
    int cut;                            /* the last line has lost its newline */
    int uncut;                          /* the file's has not: put it back */
};

/* Are two lines the same where any space is as good as another? */
static int
git_apply_alike (const struct git_apply_line *one, const struct git_apply_line *two)
{
    const char *a = one->text, *b = two->text, *a_end = a + one->len, *b_end = b + two->len;
    while (a_end > a && (a_end[-1] == '\n' || a_end[-1] == '\r')) a_end--;
    while (b_end > b && (b_end[-1] == '\n' || b_end[-1] == '\r')) b_end--;
    while (a < a_end && b < b_end) {
        if (bgit_is_space (*a)) {
            if (!bgit_is_space (*b)) return 0;
            while (a < a_end && bgit_is_space (*a)) a++;
            while (b < b_end && bgit_is_space (*b)) b++;
        }
        else if (*a++ != *b++) return 0;
    }
    return a == a_end && b == b_end;
}

/* Do they differ in more than spaces? That is quick to say. */
static int
git_apply_other (const struct git_apply_line *one, const struct git_apply_line *two)
{
    const char *a = one->text, *b = two->text, *a_end = a + one->len, *b_end = b + two->len;
    for (;;) {
        while (a < a_end && bgit_is_space (*a)) a++;
        while (b < b_end && bgit_is_space (*b)) b++;
        if (a == a_end || b == b_end) return a != a_end || b != b_end;
        if (*a++ != *b++) return 1;
    }
}

/* Does the hunk belong at line AT of LINES? Where that is so but for spaces,
   its lines of context become those that are to stand there. */
static int
git_apply_fits (const struct git_apply_want *want, unsigned rule, struct git_apply_sought *hunk,
                const struct git_apply_lines *lines, size_t at, struct git_apply_kept *kept)
{
    struct git_apply_line *old = hunk->old.line + hunk->top;
    size_t n = hunk->old.n - hunk->top - hunk->tail, there = n;
    if (hunk->at_start && at) return 0;
    if (at + n <= lines->n) {
        if (hunk->at_end && at + n != lines->n) return 0;
    }
    else if (want->spaces == 'f' && (rule & BGIT_SPACE_EOF) && at < lines->n) there = lines->n - at;
    else return 0;
    int same = there == n;
    hunk->uncut = 0;
    for (size_t i = 0; i < there; i++) {
        const struct git_apply_line *have = &lines->line[at + i];
        if (have->patched) return 0;
        size_t len = have->len;
        if (i + 1 == n && len == old[i].len + 1 && have->text[len - 1] == '\n' &&
            (hunk->cut || !hunk->at_end)) {
            /* The patch says that no newline is there. With more behind it the
               newline stays, as two lines would be one. */
            len--;
            hunk->uncut = hunk->cut || at + n < lines->n;
        }
        if (len == old[i].len && !memcmp (have->text, old[i].text, len)) continue;
        if (git_apply_other (have, &old[i])) return 0;
        same = 0;
    }
    if (same) return 1;
    if (!want->spaces_pass && want->spaces != 'f') return 0;
    if (want->spaces_pass) {
        for (size_t i = 0; i < n; i++)
            if (i < there ? !git_apply_alike (&lines->line[at + i], &old[i])
                          : !git_apply_blank (old[i].text, old[i].len)) return 0;
        for (size_t i = 0; i < there; i++) old[i] = lines->line[at + i];
    } else {
        size_t width = rule & BGIT_SPACE_WIDTH, size = 1, used = 0, most = 1;
        for (size_t i = 0; i < n; i++) {
            size += old[i].len * width + 2;
            if (i < there && lines->line[at + i].len > most) most = lines->line[at + i].len;
        }
        char *room = xmalloc (size), *other = xmalloc (most * width + 2);
        size_t *ends = xmalloc ((n + 1) * sizeof *ends);
        int fits = 1;
        for (size_t i = 0; i < n && fits; i++) {
            size_t len, len_there;
            bgit_space_repair (old[i].text, old[i].len, rule, room + used, &len);
            if (i < there) {
                const struct git_apply_line *have = &lines->line[at + i];
                bgit_space_repair (have->text, have->len, rule, other, &len_there);
                fits = len == len_there && !memcmp (room + used, other, len);
            } else fits = git_apply_blank (room + used, len);
            ends[i] = used += len;
        }
        if (fits) {
            char *text = git_apply_keep (kept, used);
            memcpy (text, room, used);
            for (size_t i = 0; i < n; i++) {
                size_t from = i ? ends[i - 1] : 0;
                old[i].text = text + from;
                old[i].len = ends[i] - from;
            }
        }
        free (room);
        free (other);
        free (ends);
        if (!fits) return 0;
    }
    for (size_t i = 0; i < hunk->new.n; i++) {
        long from = hunk->new.line[i].from;
        if (from < (long) hunk->top || from >= (long) (hunk->old.n - hunk->tail)) continue;
        hunk->new.line[i].text = hunk->old.line[from].text;
        hunk->new.line[i].len = hunk->old.line[from].len;
    }
    return 1;
}

/* The line of LINES where the hunk belongs that is nearest to WANTED, or -1. */
static long
git_apply_find (const struct git_apply_want *want, unsigned rule, struct git_apply_sought *hunk,
                const struct git_apply_lines *lines, long wanted, struct git_apply_kept *kept)
{
    long end = (long) lines->n, n = (long) (hunk->old.n - hunk->top - hunk->tail);
    if (hunk->at_start) wanted = 0;
    else if (hunk->at_end) wanted = end - n;
    /* One that would begin above the file is looked for from its end, as Git does. */
    if (wanted > end || wanted < 0) wanted = end;
    for (long away = 0; away <= end; away++)
        for (int side = 0; side < (away ? 2 : 1); side++) {
            long place = side ? wanted - away : wanted + away;
            if (place >= 0 && place <= end &&
                git_apply_fits (want, rule, hunk, lines, (size_t) place, kept))
                return place;
        }
    return -1;
}

/* Take HUNK apart into the lines it takes away and those it puts there. The
   number of blank lines that it adds at its end goes to *BLANKS, and the line of
   the patch where they begin to *FIRST. */
static void
git_apply_ready (struct git_apply_want *want, const struct git_apply_hunk *hunk, unsigned rule,
                 struct git_apply_sought *out, struct git_apply_kept *kept, size_t *blanks,
                 long *first)
{
    size_t size = 0;
    int changed = 0;
    memset (out, 0, sizeof *out);
    *blanks = 0;
    *first = 0;
    for (size_t k = 0; k < hunk->n_lines; k++) size += hunk->lines[k].len + 1;
    char *at = git_apply_keep (kept, size);
    for (size_t k = 0; k < hunk->n_lines; k++) {
        char sign = hunk->lines[k].sign;
        if (sign == '\n') sign = ' ';
        if (sign == '\\') { *blanks = 0; continue; }
        size_t len = hunk->lines[k].len;
        int blank = (rule & BGIT_SPACE_EOF) && git_apply_blank (hunk->lines[k].text, len);
        memcpy (at, hunk->lines[k].text, len);
        /* "\ No newline at end of file" is about the line before it. */
        if (k + 1 == hunk->n_lines || hunk->lines[k + 1].sign != '\\') at[len++] = '\n';
        if (sign == ' ') {
            git_apply_line_add (&out->new, at, len, 1, (long) out->old.n);
            if (!blank) *blanks = 0;
            out->trailing++;
            if (!changed) out->leading++;
        } else {
            out->trailing = 0;
            changed = 1;
        }
        if (sign != '+') git_apply_line_add (&out->old, at, len, 0, -1);
        if (sign == '-') *blanks = 0;
        if (sign == '+' && !want->no_add) {
            const char *text = at;
            size_t text_len = len;
            if (want->spaces == 'f' && want->wrong) {
                char *room = git_apply_keep (kept, len * (rule & BGIT_SPACE_WIDTH) + 2);
                want->repaired += bgit_space_repair (at, len, rule, room, &text_len);
                text = room;
            }
            git_apply_line_add (&out->new, text, text_len, 1, -1);
            if (blank && !(*blanks)++) *first = hunk->number + (long) k + 1;
            if (!blank) *blanks = 0;
        }
        at += len;
    }
    if (want->no_eof && out->old.n && out->new.n) {
        struct git_apply_line *old = &out->old.line[out->old.n - 1],
                              *new = &out->new.line[out->new.n - 1];
        if (old->len && old->text[old->len - 1] == '\n' && new->len &&
            new->text[new->len - 1] == '\n') {
            old->len--;
            new->len--;
            out->cut = 1;
        }
    }
}

/* Apply the hunks of one file to what is in BEFORE. Returns 0 with the new
   content, or -1 having said why not. With --reject the hunks that do not fit
   are marked, and the others are applied. */
static int
git_apply_hunks (struct git_apply_want *want, struct git_apply_file *file, const char *name,
                 const char *before, size_t before_len, char **out, size_t *out_len)
{
    struct git_apply_lines lines;
    struct git_apply_kept kept = { 0 };
    int rc = 0;
    git_apply_split (before, before_len, &lines);
    for (size_t h = 0; !rc && h < file->n_hunks; h++) {
        struct git_apply_hunk *hunk = &file->hunks[h];
        struct git_apply_sought sought;
        size_t blanks;
        long first, wanted = hunk->new_start ? hunk->new_start - 1 : 0, found;
        git_apply_ready (want, hunk, file->rule, &sought, &kept, &blanks, &first);
        size_t leading = sought.leading, trailing = sought.trailing, old_size = 0;
        for (size_t i = 0; i < sought.old.n; i++) old_size += sought.old.line[i].len;
        /* A hunk for the first line belongs at the start of the file, and one
           without context behind its changes at the end. */
        sought.at_start = !hunk->old_start || (hunk->old_start == 1 && !want->loose);
        sought.at_end = !want->loose && !trailing;
        hunk->rejected = 0;
        while ((found = git_apply_find (want, file->rule, &sought, &lines, wanted, &kept)) < 0) {
            if (want->overlap && sought.at_start && sought.at_end) {
                sought.at_start = 0;            /* as Git: then only the end counts */
                continue;
            }
            if (want->context < 0 ||
                ((long) leading <= want->context && (long) trailing <= want->context)) break;
            if (sought.at_start || sought.at_end) {
                sought.at_start = sought.at_end = 0;
                continue;
            }
            /* The longer end loses a line, or both. */
            int above = leading >= trailing, below = trailing >= leading;
            if (above) { sought.top++; leading--; wanted--; }
            if (below) { sought.tail++; trailing--; }
        }
        if (found >= 0) {
            size_t old_n = sought.old.n - sought.top - sought.tail;
            if (blanks && (size_t) found + old_n >= lines.n && (file->rule & BGIT_SPACE_EOF) &&
                want->spaces != 'n') {
                git_apply_space_wrong (want, file->input, first, BGIT_SPACE_EOF, "+", 1);
                if (want->spaces == 'f')
                    while (blanks-- && sought.new.n) sought.new.n--;
            }
            if (want->loud > 0 && !git_apply_silent && found != wanted) {
                long away = want->reverse ? wanted - found : found - wanted;
                fflush (stdout);
                fprintf (stderr, "Hunk #%zu succeeded at %ld (offset %ld line%s).\n", h + 1,
                         found + 1, away, away == 1 ? "" : "s");
            }
            if (!git_apply_silent && (sought.top || sought.tail)) {
                fflush (stdout);
                fprintf (stderr, "Context reduced to (%zu/%zu) to apply fragment at %ld\n",
                         leading, trailing, found + 1);
            }
            if (sought.uncut && sought.new.n) {
                struct git_apply_line *last = &sought.new.line[sought.new.n - 1];
                if (!last->len || last->text[last->len - 1] != '\n') {
                    char *text = git_apply_keep (&kept, last->len + 1);
                    memcpy (text, last->text, last->len);
                    text[last->len++] = '\n';
                    last->text = text;
                }
            }
            size_t have = lines.n - (size_t) found;
            if (old_n > have) old_n = have;
            size_t new_n = sought.new.n - sought.top - sought.tail, rest = have - old_n;
            for (size_t grow = old_n; grow < new_n; grow++)
                git_apply_line_add (&lines, "", 0, 0, -1);
            if (rest) memmove (lines.line + found + new_n, lines.line + found + old_n,
                               rest * sizeof *lines.line);
            lines.n = (size_t) found + new_n + rest;
            for (size_t i = 0; i < new_n; i++) {
                struct git_apply_line *line = &lines.line[(size_t) found + i];
                *line = sought.new.line[sought.top + i];
                line->patched = !want->overlap;
            }
        } else {
            if (!git_apply_silent) {
                fflush (stdout);
                if (want->loud > 0) {
                    fputs ("error: while searching for:\n", stderr);
                    for (size_t i = 0; i < sought.old.n; i++)
                        git_apply_plain (sought.old.line[i].text, sought.old.line[i].len);
                    fputc ('\n', stderr);
                }
                fprintf (stderr, "error: patch failed: %s:%ld\n", name, hunk->old_start);
            }
            if (want->reject) hunk->rejected = 1;
            else rc = -1;
        }
        free (sought.old.line);
        free (sought.new.line);
    }
    if (rc == 0) {
        size_t size = 0;
        for (size_t i = 0; i < lines.n; i++) size += lines.line[i].len;
        char *at = *out = xmalloc (size + 1);
        *out_len = size;
        for (size_t i = 0; i < lines.n; i++) {
            memcpy (at, lines.line[i].text, lines.line[i].len);
            at += lines.line[i].len;
        }
        *at = '\0';
    }
    for (size_t i = 0; i < kept.n; i++) free (kept.text[i]);
    free (kept.text);
    free (lines.line);
    return rc;
}

/* Write what is left over of FILE to its .rej file. Returns 1 if there is
   anything, 0 if not. */
static int
git_apply_rejects (const struct git_apply_want *want, const struct git_apply_file *file,
                   const char *full)
{
    size_t left = 0, size = 0, used;
    char *shown = git_apply_shown (file), *text = NULL;
    const char *name = file->new_path ? file->new_path : file->old_path;
    int loud = want->loud > 0 && !git_apply_silent;
    fflush (stdout);
    for (size_t h = 0; h < file->n_hunks; h++)
        if (file->hunks[h].rejected) { left++; size += file->hunks[h].n_raw + 1; }
    if (!left) {
        if (loud) fprintf (stderr, "Applied patch %s cleanly.\n", shown);
        free (shown);
        return 0;
    }
    if (loud) fprintf (stderr, "Applying patch %s with %zu reject%s...\n", shown, left,
                       left == 1 ? "" : "s");
    free (shown);
    char *path = xmalloc (strlen (full) + 5);
    struct stat st;
    sprintf (path, "%s.rej", full);
    if (lstat (path, &st) == 0 && S_ISDIR (st.st_mode)) {
        git_apply_wrong ("cannot unlink '%s.rej': %s", name, strerror (EISDIR));
        free (path);
        return 1;
    }
    size += 2 * strlen (name) + 64;
    text = xmalloc (size);
    used = (size_t) snprintf (text, size, "diff a/%s b/%s\t(rejected hunks)\n", name, name);
    for (size_t h = 0; h < file->n_hunks; h++) {
        const struct git_apply_hunk *hunk = &file->hunks[h];
        if (loud) fprintf (stderr, hunk->rejected ? "Rejected hunk #%zu.\n"
                                                  : "Hunk #%zu applied cleanly.\n", h + 1);
        if (!hunk->rejected) continue;
        memcpy (text + used, hunk->raw, hunk->n_raw);
        used += hunk->n_raw;
        if (text[used - 1] != '\n') text[used++] = '\n';
    }
    bgit_checkout_write (path, (unsigned char *) text, used, 0100644);
    free (path);
    free (text);
    return 1;
}

#endif /* BASH_OS_GIT_APPLY_HUNKS_H */
