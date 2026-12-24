/* SPDX-License-Identifier: MIT */
/* git-autosquash.h - git rebase --autosquash: commits whose subject says
   "fixup! ", "squash! " or "amend! " go behind the commit they are for.
   Included by git.c only. */
#ifndef BASH_OS_GIT_AUTOSQUASH_H
#define BASH_OS_GIT_AUTOSQUASH_H

struct git_squash_line {
    char *subject;              /* of a line that picks a commit, else NULL */
    char id[41];
    const char *verb;           /* what it becomes, or NULL */
    int next, last;             /* the line behind it, and the last one that is for it */
};

/* The rest of a subject behind one mark, or NULL. */
static const char *
git_squash_mark (const char *subject, const char **verb)
{
    static const char *const marks[][2] = {
        { "fixup!", "fixup" }, { "squash!", "squash" }, { "amend!", "fixup -C" }
    };
    for (size_t i = 0; i < sizeof marks / sizeof *marks; i++) {
        size_t len = strlen (marks[i][0]);
        if (strncmp (subject, marks[i][0], len) || subject[len] != ' ') continue;
        if (verb) *verb = marks[i][1];
        subject += len;
        while (*subject == ' ') subject++;
        return subject;
    }
    return NULL;
}

/* The line before N that WANTED is for: by the whole subject, the name of the
   commit, or how the subject begins. -1 when there is none. */
static int
git_squash_target (git_context *ctx, const struct git_squash_line *lines, int n, const char *wanted)
{
    char id[41];
    for (int i = 0; i < n; i++)
        if (lines[i].subject && !lines[i].verb && !strcmp (lines[i].subject, wanted)) return i;
    if (*wanted && !strpbrk (wanted, " \t") && git_resolve (ctx, wanted, id, NULL) == 0 &&
        bgit_peel_to_type (&ctx->odb, id, BGIT_COMMIT, id) == 0)
        for (int i = 0; i < n; i++)
            if (lines[i].subject && !strcmp (lines[i].id, id)) return i;
    for (int i = 0; i < n; i++)
        if (lines[i].subject && !strncmp (lines[i].subject, wanted, strlen (wanted))) return i;
    return -1;
}

/* Put the N lines of TODO in their new order. */
static void
git_autosquash (git_context *ctx, char (*todo)[GIT_TODO_LINE], int n)
{
    if (n < 2) return;
    struct git_squash_line *lines = xmalloc ((size_t) n * sizeof *lines);
    char (*ordered)[GIT_TODO_LINE] = xmalloc ((size_t) n * sizeof *ordered);
    int moved = 0, at = 0;
    for (int i = 0; i < n; i++) {
        struct git_squash_line *line = &lines[i];
        struct git_commit commit;
        char command[32], name[GIT_TODO_LINE];
        const char *rest = "", *verb, *more;
        memset (line, 0, sizeof *line);
        line->next = i + 1;
        line->last = -1;
        if (!git_rebase_todo_parse (todo[i], command, sizeof command, name, sizeof name, &rest)) continue;
        /* A merge that is made again can be meant as well. */
        int merge = !strcmp (command, "merge") && !strncmp (rest, "-C ", 3);
        if (merge) snprintf (name, sizeof name, "%.*s", (int) strcspn (rest + 3, " "), rest + 3);
        if ((!merge && strcmp (command, "pick")) || git_resolve (ctx, name, line->id, NULL) < 0 ||
            git_commit_read (ctx, line->id, &commit) < 0)
            continue;
        size_t size = strlen (commit.message) + 2;
        line->subject = xmalloc (size);
        git_subject (&commit, line->subject, size);
        git_commit_release (&commit);
        const char *wanted = git_squash_mark (line->subject, &verb);
        if (!wanted || merge) continue;
        while ((more = git_squash_mark (wanted, NULL))) wanted = more;
        int target = git_squash_target (ctx, lines, i, wanted);
        if (target < 0) continue;
        line->verb = verb;
        moved = 1;
        /* Out of its place, and in behind the last one that is for the same. */
        int before = i - 1, behind = lines[target].last < 0 ? target : lines[target].last;
        for (int k = 0; k < i; k++) if (lines[k].next == i) before = k;
        lines[before].next = line->next;
        line->next = lines[behind].next == i ? i + 1 : lines[behind].next;
        lines[behind].next = i;
        lines[target].last = i;
    }
    for (int i = 0; moved && i < n && at < n; i = lines[i].next, at++) {
        const char *rest = todo[i];
        if (lines[i].verb) rest += strcspn (rest, " ");
        snprintf (ordered[at], sizeof *ordered, "%s%s", lines[i].verb ? lines[i].verb : "", rest);
    }
    if (moved && at == n) memcpy (todo, ordered, (size_t) n * sizeof *ordered);
    for (int i = 0; i < n; i++) free (lines[i].subject);
    free (lines);
    free (ordered);
}

/* The commands of -x behind every commit, and behind all that is melded into
   it. Returns the new number of lines. */
static int
git_rebase_commands (char (**todo)[GIT_TODO_LINE], int n, const char *const *commands, int n_commands)
{
    char (*out)[GIT_TODO_LINE] = NULL;
    int made = 0, waits = 0;
    for (int i = 0; i <= n; i++) {
        if (waits && (i == n || (strncmp ((*todo)[i], "fixup ", 6) && strncmp ((*todo)[i], "squash ", 7)))) {
            waits = 0;
            for (int k = 0; k < n_commands; k++) {
                git_rebase_room (&out, made);
                snprintf (out[made++], sizeof *out, "exec %s", commands[k]);
            }
        }
        if (i == n) break;
        waits |= !strncmp ((*todo)[i], "pick ", 5) || !strncmp ((*todo)[i], "merge ", 6);
        git_rebase_room (&out, made);
        memcpy (out[made++], (*todo)[i], sizeof *out);
    }
    if (!made) return n;
    free (*todo);
    *todo = out;
    return made;
}
#endif
