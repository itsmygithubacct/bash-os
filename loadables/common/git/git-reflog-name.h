/* SPDX-License-Identifier: MIT */
/* "main@{2}" and "main@{yesterday}": what a ref was, by its reflog. */

#ifndef BASH_OS_GIT_REFLOG_NAME_H
#define BASH_OS_GIT_REFLOG_NAME_H

#include "git/git-approxidate.h"

static int git_reflog_find (git_context *ctx, const char *name, char *full, size_t size);
static void git_date_mail (long long when, const char *zone, char *out, size_t size);

/* One entry of a reflog. */
struct git_reflog_entry {
    char old[41], new[41], zone[16];
    long long when;
};

/* The colon that parts a revision from a path: not one of the time in
   "main@{10:00}". */
static char *
git_rev_colon (const char *name)
{
    const char *at = strstr (name, "@{"), *colon = strchr (name, ':');
    while (at && colon && at < colon) {
        const char *close = strchr (at, '}');
        if (!close) break;
        if (close > colon) colon = strchr (close, ':');
        at = strstr (close, "@{");
    }
    return (char *) colon;
}

/* Say something about a log, once for each. */
static void
git_reflog_note (const char *text)
{
    static char *said[32];
    size_t i = 0;
    while (i < sizeof said / sizeof *said && said[i])
        if (!strcmp (said[i++], text)) return;
    if (i < sizeof said / sizeof *said) said[i] = savestring (text);
    fflush (stdout);
    fprintf (stderr, "warning: %s\n", text);
}

/* The entries of the log of REF, the oldest first; -1 when there is none.
   One that stands for another and has no log uses the other's. */
static int
git_reflog_entries (git_context *ctx, const char *ref, struct git_reflog_entry **out, size_t *n)
{
    char **lines = NULL, *on = NULL;
    size_t count = 0;
    *out = NULL;
    *n = 0;
    int none = bgit_reflog_lines (&ctx->repo, ref, &lines, &count);
    if (none > 0 && bgit_symref_read (&ctx->repo, ref, &on) == 0 && on)
        none = bgit_reflog_lines (&ctx->repo, on, &lines, &count);
    free (on);
    if (none) return -1;
    struct git_reflog_entry *list = xmalloc ((count + 1) * sizeof *list);
    for (size_t i = 0; i < count; i++) {
        struct git_reflog_entry *one = &list[*n];
        char *line = lines[i], *tab = strchr (line, '\t');
        if (tab) *tab = '\0';
        char *mail = strlen (line) > 82 && line[40] == ' ' && line[81] == ' ' ? strrchr (line, '>') : NULL;
        memset (one, 0, sizeof *one);
        if (mail && sscanf (mail + 1, " %lld %15s", &one->when, one->zone) == 2) {
            memcpy (one->old, line, 40);
            memcpy (one->new, line + 41, 40);
            if (bgit_all_hex (one->old) && bgit_all_hex (one->new)) (*n)++;
        }
        free (line);
    }
    free (lines);
    *out = list;
    return 0;
}

/* What INSIDE of "NAME@{INSIDE}" asks for: 1 for the entry COUNT from the end,
   2 for the moment WHEN, 0 for neither. */
static int
git_reflog_asks (const char *inside, size_t *count, long long *when)
{
    size_t len = strlen (inside);
    if (len && strspn (inside, "0123456789") == len) {
        errno = 0;
        unsigned long long number = strtoull (inside, NULL, 10);
        if (number < 100000000) {
            *count = (size_t) number;
            return 1;
        }
        if (errno || number > LLONG_MAX) number = LLONG_MAX;
        *when = (long long) number;
        return 2;
    }
    if (!len || *inside == '-') return 0;
    int known;
    *when = git_approxidate_at (inside, (long long) time (NULL), &known);
    return known ? 2 : 0;
}

/* The log that NAME means, or that of the ref it stands for when it has none
   of its own, like the HEAD of a remote: 1 when there is one. */
static int
git_reflog_behind (git_context *ctx, const char *name, char *full, size_t size)
{
    static const char *const places[] = { "%s", "refs/%s", "refs/remotes/%s/HEAD" };
    if (git_reflog_find (ctx, name, full, size)) return 1;
    if (!strcmp (name, "@")) name = "HEAD";
    for (size_t i = 0; i < sizeof places / sizeof *places; i++) {
        char *on = NULL;
        int found = snprintf (full, size, places[i], name) < (int) size && bgit_ref_name_ok (full) &&
                    bgit_symref_read (&ctx->repo, full, &on) == 0 && on && bgit_ref_name_ok (on);
        if (found) snprintf (full, size, "%s", on);
        free (on);
        if (found) return 1;
    }
    return 0;
}

/* The id that NAME, the first part of a word in front of "@{INSIDE}", had
   then. PLACE, unless it is NULL, becomes the entry's number from the end, or
   -1 when the log does not reach that far. Returns 0, or -1 when that names
   nothing. */
static int
git_reflog_was (git_context *ctx, const char *name, const char *inside, char id[41], long *place)
{
    char full[4300], shown[4300], date[128], text[4600], now[41] = "", *on = NULL;
    size_t count = 0, n = 0, at;
    long long when = 0;
    int asks = git_reflog_asks (inside, &count, &when), rc = -1;
    struct git_reflog_entry *list;
    if (!asks) return -1;
    snprintf (shown, sizeof shown, "%s", name);
    int bare = !*name;
    if (bare) {
        bgit_symref_read (&ctx->repo, "HEAD", &on);
        name = on ? on : "HEAD";
        snprintf (shown, sizeof shown, "%s", !strncmp (name, "refs/heads/", 11) ? name + 11 : name);
    }
    int found = git_reflog_behind (ctx, name, full, sizeof full);
    free (on);
    if (!found || git_reflog_entries (ctx, full, &list, &n) < 0)
        return bare && asks == 1 && !count ? bgit_ref_resolve (&ctx->repo, "HEAD", id, NULL) : -1;
    int stands = bgit_ref_resolve (&ctx->repo, full, now, NULL) == 0;
    if (place) *place = -1;
    if (!n) {
        free (list);
        if (asks != 1 || count || !stands) {
            if (git_resolve_quiet) return -1;
            exit (git_fatal ("log for %s is empty", full));
        }
        memcpy (id, now, 41);
        return 0;
    }
    /* AT is one more than the number of the entry; 0 is before the first. */
    if (asks == 1) at = count < n ? n - count : 0;
    else for (at = n; at && list[at - 1].when > when; at--) ;
    int before = strspn (list[0].old, "0") < 40;     /* there was something */
    if (!at && (asks == 1 ? count > n || !before : !when)) {
        free (list);
        if (git_resolve_quiet) return -1;
        exit (git_fatal ("log for '%s' only has %zu entries", shown, n));
    }
    if (!at) {
        memcpy (id, before ? list[0].old : list[0].new, 41);
        if (asks == 2 && !git_resolve_quiet) {
            git_date_mail (list[0].when, list[0].zone, date, sizeof date);
            snprintf (text, sizeof text, "log for '%s' only goes back to %s", shown, date);
            git_reflog_note (text);
        }
        rc = 0;
    } else {
        const struct git_reflog_entry *one = &list[at - 1];
        int last = at == n;
        /* The last one tells what the ref is now, or the ref knows better. */
        const char *next = last ? stands ? now : one->new : list[at].old;
        memcpy (id, last ? next : one->new, 41);
        if (strcmp (next, one->new) && !git_resolve_quiet) {
            git_date_mail (one->when, one->zone, date, sizeof date);
            snprintf (text, sizeof text, "log for ref %s %s %s", full,
                      last ? "unexpectedly ended on" : "has gap after", date);
            git_reflog_note (text);
        }
        if (place) *place = (long) (n - at);
        rc = strspn (id, "0") < 40 ? 0 : -1;
    }
    free (list);
    return rc;
}

/* When the first part of NAME is "REF@{...}" and asks the reflog, put the id
   in its place, in OUT: 1 then, 0 when NAME is something else, -1 when it
   names nothing. */
static int
git_reflog_named (git_context *ctx, const char *name, char *out, size_t size)
{
    char ref[4096], inside[256], id[41];
    const char *at = strstr (name, "@{"), *close = at ? strchr (at, '}') : NULL;
    if (!at || strcspn (name, "^~:") < (size_t) (at - name)) return 0;
    if (!close || (size_t) (at - name) >= sizeof ref ||
        (size_t) (close - at - 2) >= sizeof inside)
        return -1;
    snprintf (ref, sizeof ref, "%.*s", (int) (at - name), name);
    snprintf (inside, sizeof inside, "%.*s", (int) (close - at - 2), at + 2);
    if (!strcasecmp (inside, "u") || !strcasecmp (inside, "upstream") || !strcasecmp (inside, "push") ||
        (!*ref && *inside == '-'))
        return 0;
    if ((close[1] && !strchr ("^~:", close[1])) || git_reflog_was (ctx, ref, inside, id, NULL) < 0)
        return -1;
    return (size_t) snprintf (out, size, "%s%s", id, close + 1) < size ? 1 : -1;
}

#endif
