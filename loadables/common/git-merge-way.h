/* SPDX-License-Identifier: MIT */
/* git-merge-way.h - how the lines of a merge are compared, and how its
   conflicts are shown: merge.conflictStyle and the -X options. Included by
   git.c only. */
#ifndef BASH_OS_GIT_MERGE_WAY_H
#define BASH_OS_GIT_MERGE_WAY_H

/* Is one of the limits for a merge no number? */
static int
git_limit_wrong (git_context *ctx)
{
    static const char *const keys[] = { "merge.renamelimit", "diff.renamelimit" };
    for (int i = 0, number; i < 2; i++) {
        const char *value = bgit_config_get (&ctx->cfg, keys[i]);
        if (value && bgit_config_number (value, &number)) return 1;
    }
    return 0;
}

static const char *git_style_given;     /* by --conflict, and goes before merge.conflictStyle */

/* How conflicts are shown, from merge.conflictStyle, and how long renames are looked
   for, from merge.renameLimit. */
static int
git_conflict_style (git_context *ctx)
{
    const char *style = git_style_given ? git_style_given
                      : bgit_config_get (&ctx->cfg, "merge.conflictstyle");
    if (git_setting_number (ctx, "merge.renamelimit") || git_setting_number (ctx, "diff.renamelimit"))
        return -1;
    bgit_merge_rename_limit = bgit_rename_limit (&ctx->cfg, "merge.renamelimit");
    if (!bgit_merge_rename_limit) bgit_merge_rename_limit = BGIT_MERGE_RENAME_LIMIT;
    memset (&bgit_rename_cut, 0, sizeof bgit_rename_cut);
    bgit_merge_way.style = BGIT_STYLE_MERGE;
    if (!style || !strcmp (style, "merge")) return 0;
    if (!strcmp (style, "diff3")) bgit_merge_way.style = BGIT_STYLE_DIFF3;
    else if (!strcmp (style, "zdiff3")) bgit_merge_way.style = BGIT_STYLE_ZDIFF3;
    else {
        fflush (stdout);
        fprintf (stderr, "error: unknown style '%s' given for 'merge.conflictstyle'\n", style);
        git_fatal ("bad config variable 'merge.conflictstyle'");
        return -1;
    }
    return 0;
}

/* What a conflict calls the base of a merge that has these. */
static const char *
git_base_label (git_context *ctx, char (*bases)[41], size_t n, char out[41])
{
    if (n > 1) return "merged common ancestors";
    if (!n) return "empty tree";
    git_abbrev (ctx, bases[0], GIT_ABBREV, out, 41);
    return out;
}

/* One -X option of the merge. -1 when it is not known. */
static int
git_strategy_option (const char *option)
{
    static const struct { const char *name; int flags; } spaces[] = {
        { "ignore-space-change", BGIT_XDIFF_IGNORE_WS_CHANGE },
        { "ignore-all-space", BGIT_XDIFF_IGNORE_WS },
        { "ignore-space-at-eol", BGIT_XDIFF_IGNORE_WS_AT_EOL },
        { "ignore-cr-at-eol", BGIT_XDIFF_IGNORE_CR_AT_EOL },
    };
    /* git takes these, and compares by the histogram all the same. */
    static const char *const ways[] = {
        "histogram", "patience", "diff-algorithm=histogram", "diff-algorithm=patience",
        "diff-algorithm=minimal", "diff-algorithm=myers", "diff-algorithm=default"
    };
    if (!strcmp (option, "ours")) bgit_merge_favor = BGIT_FAVOR_OURS;
    else if (!strcmp (option, "theirs")) bgit_merge_favor = BGIT_FAVOR_THEIRS;
    else {
        for (size_t i = 0; i < sizeof ways / sizeof *ways; i++)
            if (!strcmp (ways[i], option)) return 0;
        size_t i = 0;
        while (i < sizeof spaces / sizeof *spaces && strcmp (spaces[i].name, option)) i++;
        if (i == sizeof spaces / sizeof *spaces) return -1;
        if (bgit_merge_way.algorithm < 0) bgit_merge_way.algorithm = BGIT_XDIFF_HISTOGRAM;
        bgit_merge_way.algorithm |= spaces[i].flags;
    }
    return 0;
}

/* Back to a merge that settles nothing by itself. Several commands may run in
   one process, and one may bring a stash back at its end: what was asked for
   the merge itself must not reach that. */
static void
git_strategy_usual (void)
{
    bgit_merge_favor = BGIT_FAVOR_NONE;
    bgit_merge_way.algorithm = -1;
    bgit_merge_way.marker = 7;
    bgit_merge_way.single = bgit_merge_way.depth = 0;
    bgit_merge_way.base_label = NULL;
    bgit_merge_plain = 0;
}

#endif
