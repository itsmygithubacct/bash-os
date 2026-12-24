/* SPDX-License-Identifier: MIT */
/* _git/patch.h — turning a list of changed paths into what git prints.
 *
 * The name-level diff in diff.h says which paths changed; this writes them
 * out: a unified patch, a diffstat, --numstat, --shortstat, or the summary
 * of created and deleted files that `git commit` ends with.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#ifndef BASH_OS_GIT_PATCH_H
#define BASH_OS_GIT_PATCH_H

#include <stdio.h>

#include "diff.h"
#include "odb.h"
#include "repo.h"
#include "xdiff.h"

enum {
    BGIT_DIFF_ALGORITHM_DEFAULT,
    BGIT_DIFF_ALGORITHM_MINIMAL,
    BGIT_DIFF_ALGORITHM_PATIENCE,
    BGIT_DIFF_ALGORITHM_HISTOGRAM
};

/* The colours of a patch, each the escape that begins it, or an empty string.
   What was begun ends with the plain reset. */
typedef struct {
    const char *meta, *frag, *func, *old, *fresh, *context, *space;
    int show_space;       /* the kinds of line whose stray white space is
                             marked: 1 for added, 2 removed, 4 unchanged */
    const char *moved[2][4];    /* removed and added lines that only moved: 1
                             the other of two blocks side by side, 2 inside of it */
} bgit_patch_paint;

/* What was begun with a colour ends with this. */
#define BGIT_PAINT_END "\033[m"

/* How the versions of one file are compared, as the attributes of its path ask. */
struct bgit_diff_rule {
    int binary;                 /* 0 not, 1 it is, -1 as its contents say */
    int algorithm;              /* one of BGIT_DIFF_ALGORITHM_*, or -1 */
    int marker;                 /* signs in a marker of a conflict */
    int trusted;                /* the command's status says whether they differ */
    const char *textconv;       /* a command that makes text of a version */
    const char *command;        /* one that writes the change itself */
    const char *words;          /* what a word is */
    const struct bgit_headings *headings;
};

/* One version of a file. */
typedef struct {
    const char *path, *sha;
    uint32_t mode;              /* 0 when there is none */
    int worktree;               /* it is the file on disk */
} bgit_diff_side;

struct bgit_patch_options;
struct bgit_moved;

/* How moved lines are marked: each line that is somewhere else too; only blocks;
   blocks in two colours where they touch; and what is inside of them faint. */
enum { BGIT_MOVED_PLAIN = 1, BGIT_MOVED_BLOCKS, BGIT_MOVED_ZEBRA, BGIT_MOVED_DIMMED };
/* Beside BGIT_XDIFF_IGNORE_*: a block may be indented further, all of it alike. */
#define BGIT_MOVED_INDENT 0x10000

/* Fills in RULE, which holds the usual, for PATH. Without it all is usual. */
extern void (*bgit_diff_rule_for) (const char *path, struct bgit_diff_rule *rule);
/* Puts what COMMAND makes of a version in the place of its DATA. */
extern int (*bgit_diff_convert) (const char *command, const bgit_diff_side *side,
                                 char **data, size_t *len);
/* Lets a command write the change of NAME, the NUMBERth of ALL. Returns 0 when
   there is none, 1 when it did, -1 after it said what is wrong. SIDES is NULL
   for a file that is not merged; OTHER is its new name, or NULL, and SAID what
   the head of a patch would say. With NOWHERE only a command whose status
   counts is run, and what it writes goes nowhere. Without a NAME nothing is run,
   and the answer is whether there is one. */
extern int (*bgit_diff_external) (const struct bgit_diff_rule *rule, const char *name,
                                  const bgit_diff_side *sides, char *const data[2],
                                  const size_t len[2], const char *other, const char *said,
                                  size_t number, size_t all, int nowhere);

/* What the attributes of PATH say of its comparison. They are for files, not for
   links or submodules. */
void bgit_diff_rule_of (const char *path, uint32_t mode, struct bgit_diff_rule *rule);

/* Make text of a version, if that is asked for. Returns 1 when it was done, 0
   when not, or -1. */
int bgit_patch_as_text (const struct bgit_patch_options *options,
                        const struct bgit_diff_rule *rule, const bgit_diff_side *side,
                        char **data, size_t *len);

typedef struct bgit_patch_options {
    int context;          /* lines of context; git's default is 3 */
    int inter_context;    /* extra unchanged lines that may join two hunks */
    int abbrev;           /* how much of an id the index line shows; -1 as
                             suits the repository */
    int new_from_worktree;/* the new side is a file on disk, not a blob */
    const char *prefix_old, *prefix_new;   /* "a/" and "b/" */
    const char *line_prefix;               /* what log -p indents with */
    int word_diff;        /* 0 by lines, 1 [-word-]{+by word+}, 2 porcelain */
    int ignore_ws;        /* which whitespace to overlook: see xdiff.h */
    int function_context; /* -W: a hunk covers the definition it sits in */
    int ignore_blank_lines;/* a run of blank lines on its own says nothing */
    int algorithm;       /* one of BGIT_DIFF_ALGORITHM_* */
    const bgit_patch_paint *paint;         /* NULL for no colours at all */
    int old_from_worktree;/* the old side is the file on disk: -R */
    int text;             /* -a: nothing is taken for binary */
    int binary;           /* --binary: a patch that holds such a change */
    int turned;           /* -R, and the prefixes have changed places for it */
    int headers_only;     /* -D: a removed file is named, not shown */
    int no_indent;        /* --no-indent-heuristic */
    const char *word_regex;                /* what a word is, or NULL */
    const char *word_usual;                /* and where no driver says it */
    int algorithm_set;    /* the algorithm is none that a driver may change */
    const char *const *anchors;            /* what --anchored keeps in its place */
    int moved, moved_spaces;               /* BGIT_MOVED_*, and what is overlooked */
    struct bgit_moved *lines;              /* where changed lines are kept meanwhile */
    int textconv;         /* drivers may make text of what they are for */
    int external;         /* commands may write a change in place of a patch */
    /* Writes the change of a submodule, where not the two ids are wanted.
       DIRT is what bgit_submodule_state says of its working tree. */
    int (*submodule) (void *ctx, FILE *out, const bgit_diff_entry *entry,
                      const struct bgit_patch_options *options, int dirt);
    void *submodule_ctx;
    int dirty;            /* the submodule being written has changes that no
                             commit holds */
} bgit_patch_options;

/* Read one part of a "GIT binary patch" from the line TEXT points at, which says
   "literal SIZE" or "delta SIZE", as far as the empty line that ends it. TEXT and
   NUMBER, the number of the line, go behind that. The bytes go to DATA, which the
   caller frees, and whether they are a delta to IS_DELTA. Returns 0, or -1 with
   NUMBER at the line that is wrong. */
int bgit_binary_read (const char **text, const char *end, long *number,
                      unsigned char **data, size_t *len, int *is_delta);

/* Split one side of a change into lines, as the options and RULE have it. TEXT_NOW
   is set for what a command has made text of. */
int bgit_patch_load (bgit_xdiff_file *file, const char *text, size_t len,
                     const bgit_patch_options *options, const struct bgit_diff_rule *rule,
                     int text_now);

/* The commands whose status says whether a change is one, run for that alone.
   Returns 0, or -1. */
int bgit_patch_ask (bgit_odb *odb, const bgit_repo *repo, const bgit_diff_entry *entries,
                    size_t n, const bgit_patch_options *options);

/* A line with its sign, coloured as the options say; WHICH is a bit of
   show_space. BLANK_END is set for a blank line added at the end of a file.
   No line end is written. */
void bgit_paint_line (FILE *out, const bgit_patch_paint *paint, int which,
                      char sign, const char *line, size_t len, int blank_end);

/* A path's old and new name in one, as a stat has it: what the two have in
   common stands once, as in "dir/{old => new}/file". */
const char *bgit_rename_name (const char *from, const char *to, char *buf,
                              size_t size);

void bgit_patch_options_init (bgit_patch_options *options);

/* Load one side of a change: SIDE is 0 for the old, 1 for the new. Returns
   0 with *data owned by the caller, or -1. A side that does not exist (an
   added or deleted path) comes back empty. */
int bgit_patch_content (bgit_odb *odb, const bgit_repo *repo,
                        const bgit_diff_entry *entry, int side,
                        const bgit_patch_options *options,
                        char **data, size_t *len);

/* Write a unified patch for every entry. */
int bgit_patch_write (FILE *out, bgit_odb *odb, const bgit_repo *repo,
                      const bgit_diff_entry *entries, size_t n,
                      const bgit_patch_options *options);

/* How many lines each path gained and lost, for the stat forms. */
typedef struct {
    const bgit_diff_entry *entry;
    size_t added, removed;
    int binary;
} bgit_diffstat_entry;

/* *N_OUT can come back smaller than N: a modified path whose diff turns out
   to say nothing — which whitespace overlooked can do — is left out of the
   stat altogether, as git leaves it out. */
int bgit_diffstat (bgit_odb *odb, const bgit_repo *repo,
                   const bgit_diff_entry *entries, size_t n,
                   const bgit_patch_options *options,
                   bgit_diffstat_entry **out, size_t *n_out);

/* The forms git prints from those counts.

   How wide a stat is drawn and how many of its lines are shown: 0 in a
   field means the width git works out for itself. */
typedef struct {
    int width;         /* the whole line */
    int name_width;    /* the column the paths sit in */
    int graph_width;   /* the column of + and - marks */
    int count;         /* how many files to show, the rest as " ..." */
    int compact;       /* --compact-summary: what came, went or changed its
                          mode is marked beside its name */
    const bgit_patch_paint *paint;
} bgit_diffstat_layout;

void bgit_diffstat_write (FILE *out, const bgit_diffstat_entry *stats,
                          size_t n, const char *line_prefix,
                          const bgit_diffstat_layout *layout);
void bgit_numstat_write (FILE *out, const bgit_diffstat_entry *stats, size_t n,
                         const char *line_prefix, int zero);
void bgit_shortstat_write (FILE *out, const bgit_diffstat_entry *stats,
                           size_t n, const char *line_prefix);
/* " 2 files changed, 3 insertions(+), 1 deletion(-)" */
void bgit_stat_summary (FILE *out, size_t files, size_t added, size_t removed);
/* " create mode 100644 a.txt", as `git commit` and --summary print it. */
void bgit_diff_summary (FILE *out, const bgit_diff_entry *entries, size_t n,
                        const char *line_prefix);

/* What Git takes for whitespace: neither a form feed nor a vertical tab. */
static inline int
bgit_is_space (char c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

/* What whitespace is a mistake: core.whitespace and the attribute of that
   name. The low bits are how wide a tab is. */
#define BGIT_SPACE_WIDTH 63u
#define BGIT_SPACE_END 64u              /* at the end of a line */
#define BGIT_SPACE_BEFORE_TAB 128u      /* in front of a tab of the indent */
#define BGIT_SPACE_NO_TAB 256u          /* an indent with spaces for a tab */
#define BGIT_SPACE_CR 512u              /* a CR at the end is none */
#define BGIT_SPACE_TAB 1024u            /* a tab in the indent */
#define BGIT_SPACE_EOF 2048u            /* blank lines at the end of the file */
#define BGIT_SPACE_USUAL (8u | BGIT_SPACE_END | BGIT_SPACE_BEFORE_TAB | BGIT_SPACE_EOF)

/* The rule TEXT stands for, on top of the usual one. Returns -1 for one that
   contradicts itself. */
int bgit_space_rule (const char *text, unsigned *out);

/* The rule for the file PATH; without it the usual one. */
extern unsigned (*bgit_space_rule_for) (const char *path);

/* What a line without its newline has against RULE, and that in words. */
unsigned bgit_space_check (const char *line, size_t len, unsigned rule);
void bgit_space_say (unsigned found, char *out, size_t size);

/* Write a line, with its newline if it has one, to OUT as RULE wants it, which
   can take as many times its length as a tab is wide. Returns 1 if that changed
   it, but for a CR. */
int bgit_space_repair (const char *line, size_t len, unsigned rule, char *out,
                       size_t *out_len);

/* --check: what whitespace a change brings in and anything that looks like a
   conflict marker left behind, in git's words. Returns 1 when something was
   found, 0 when nothing was, or -1. */
int bgit_patch_check (FILE *out, bgit_odb *odb, const bgit_repo *repo,
                      const bgit_diff_entry *entries, size_t n,
                      const bgit_patch_options *options);

/* A file in the working tree, with a symlink read as git reads one: its
   content is the path it points at. Caller frees *data. */
int bgit_read_worktree_file (const bgit_repo *repo, const char *path,
                            char **data, size_t *len);

/* core.quotePath, which decides whether a byte outside ASCII is written as
   an escape. Set from the configuration; git's default is on. */
extern int bgit_quote_path_fully;

/* What comes off the front of every path a patch or a stat names, which is
   what --relative asks for. NULL, or a directory with a slash at the end. */
extern const char *bgit_relative_to;

/* The same, forcing the quotes where the name holds a space: what the short
   status does, so that its columns can be told apart. */
const char *bgit_quote_path_sp (const char *path, char *buf, size_t size);

/* Two pieces written as one name — "a/" and the path, say. Where either
   wants quoting, the whole is quoted once, as git quotes it. */
const char *bgit_quote_two (const char *first, const char *second, char *buf,
                            size_t size);

/* Room for any path in quotes, four characters for a byte. */
#define BGIT_QUOTED_PATH 16400

/* A path as git shows it, quoted when it holds anything unusual. Returns a
   pointer to BUF or to PATH itself. */
const char *bgit_quote_path (const char *path, char *buf, size_t size);

#endif /* BASH_OS_GIT_PATCH_H */
