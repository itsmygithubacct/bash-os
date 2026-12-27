/* SPDX-License-Identifier: MIT */
/* _git/config.h — git's configuration files.
 *
 * The syntax git-config(1) describes: sections in brackets, subsections in
 * quotes, "key = value" pairs, a key alone meaning true, comments after #
 * or ;, values continued with a trailing backslash, quoted values with the
 * \n \t \b \" \\ escapes, and include.path pulling in another file.
 *
 * Files are read in git's order, each overriding the last: the system file
 * (GIT_CONFIG_SYSTEM, or none with GIT_CONFIG_NOSYSTEM), the user's (GIT_CONFIG_GLOBAL, or
 * ~/.config/git/config and ~/.gitconfig), the repository's, and finally
 * anything given with `git -c`.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#ifndef BASH_OS_GIT_CONFIG_H
#define BASH_OS_GIT_CONFIG_H

#include "regex-any.h"
#include <stddef.h>

#include "repo.h"

typedef struct {
    char *key;     /* lowercase section, subsection as written, lowercase key */
    char *value;   /* NULL for a key with no value, which means true */
    int level;     /* 0 system, 1 global, 2 repository, 3 command line */
    int own;       /* set for this worktree alone */
    char *origin;  /* the file it is from; NULL for the command line */
    int line;      /* and the line there that ends it */
} bgit_config_entry;

typedef struct {
    bgit_config_entry *entries;
    size_t n;
    size_t cap;
} bgit_config;

/* Read one file into CFG at LEVEL, "-" being standard input, with the files it
   includes, or alone. Returns 0, 1 when there is no such file, or -1 with a
   message for one that cannot be understood. */
int bgit_config_read_file (bgit_config *cfg, const char *path, int level);
int bgit_config_key_wrong (const char *key);
int bgit_config_read_alone (bgit_config *cfg, const char *path, int level);

/* Read every file that applies to REPO (which may be NULL, for outside a
   repository), then apply OVERRIDES, the settings from `git -c`: each a key and, after
   a line feed, its value. One without a line feed has no value. */
int bgit_config_load (bgit_config *cfg, const bgit_repo *repo,
                      const char *const *overrides, size_t n_overrides);
/* The same, and without FOLLOW no file reads another one. */
int bgit_config_load_how (bgit_config *cfg, const bgit_repo *repo,
                          const char *const *overrides, size_t n_overrides, int follow);
/* Has every working tree of the repository settings of its own as well? */
int bgit_config_apart (const bgit_config *cfg);
/* One file with those that it includes, where some are for REPO only. */
int bgit_config_read_for (bgit_config *cfg, const bgit_repo *repo, const char *path, int level);
/* TEXT as if it were a file, called NAME in messages. */
int bgit_config_read_text (bgit_config *cfg, const char *name, const char *text, int level,
                           int follow);

/* PATH as messages show it: from the top of the working tree. */
const char *bgit_config_shown_path (const char *path, char *out, size_t outsz);

/* VALUE with "~/" or "~user/" at its start written out, for the caller to free;
   NULL when there is no such user or no home. */
char *bgit_config_home (const char *value);

void bgit_config_release (bgit_config *cfg);

/* The settings given with `git -c` and in the environment, for those who read
   the configuration without being handed them. */
extern const char *const *bgit_config_given;
extern size_t bgit_config_n_given;

/* The last value set for KEY ("user.name"), or NULL. */
const char *bgit_config_get (const bgit_config *cfg, const char *key);

/* Every value for KEY, oldest first; the count is returned. */
size_t bgit_config_get_all (const bgit_config *cfg, const char *key,
                            const char ***values);

/* git's truth values: true/yes/on/1 and a valueless key are true;
   false/no/off/0 and an empty value are false. Anything else is DEFAULT. */
int bgit_config_bool (const bgit_config *cfg, const char *key, int fallback);

/* The number behind VALUE, which can end in k, m or g. Returns 0, 1 where it is no
   number, or 2 where it is too large. */
int bgit_config_number (const char *value, int *number);

/* A change to KEY in one file, which else stays as it is. With PATTERN only the
   values that fit it are meant: an expression, for all others with a '!' before
   it, or with FIXED the value itself. */
enum bgit_config_how {
    BGIT_CONFIG_SET,            /* in the place of the one that is there */
    BGIT_CONFIG_SET_ALL,        /* in the place of all */
    BGIT_CONFIG_ADD,            /* behind them */
    BGIT_CONFIG_LIST,           /* the values are all that is to be there */
    BGIT_CONFIG_UNSET,
    BGIT_CONFIG_UNSET_ALL
};

struct bgit_config_change {
    enum bgit_config_how how;
    const char *key;
    const char *const *values;
    size_t n_values;
    const char *pattern;
    int fixed;
    const char *comment;        /* what is put behind the value, " # ..." */
};

/* Returns 0, -1 with a message, or one of these, with nothing changed: there are
   SEVERAL where one is meant, there is NONE to remove, the PATTERN is no
   expression, or the file is UNREADABLE, which has been said. */
enum { BGIT_CONFIG_SEVERAL = 1, BGIT_CONFIG_NONE, BGIT_CONFIG_PATTERN, BGIT_CONFIG_UNREADABLE };
int bgit_config_change_file (const char *path, const struct bgit_config_change *change);

/* Compile the pattern of a change, without the '!'. 0, or -1. */
int bgit_config_pattern (regex_t *compiled, const char *pattern);

/* The simple ones: 0, or -1 with a message. KEY gets VALUE in the place of all
   others or, with MULTIPLE, behind them; or it goes. */
int bgit_config_set_file (const char *path, const char *key, const char *value,
                          int multiple);
int bgit_config_unset_file (const char *path, const char *key);
/* Make the N VALUES all that KEY has in the file, where the first one was. */
int bgit_config_set_all_file (const char *path, const char *key, const char *const *values,
                              size_t n);

/* Take a whole section out of one file, header and all. Returns 0, or 1
   when the file has no such section. */
int bgit_config_remove_section_file (const char *path, const char *section);

/* Give every section FROM ("branch.old") the name TO, or with COPY put one
   of that name behind it with the same settings. Returns 0, 1 when there is
   no such section, or -1. */
int bgit_config_move_section_file (const char *path, const char *from,
                                   const char *to, int copy);

/* Whether REPO is kept in a way this code can read and write. Returns 0; 1
   when no git may touch it, with git's reason in WHY; or 2 when git could,
   but this code cannot. Nothing may be read or changed after 1 or 2. */
int bgit_repo_format (const bgit_repo *repo, char *why, size_t whysz);

/* extensions.preciousObjects: nothing may ever be deleted from the store. */
int bgit_repo_precious (const bgit_config *cfg);

/* Where `git config` writes without --file: the repository's config. */
int bgit_config_repo_file (const bgit_repo *repo, char *out, size_t outsz);
/* And with --system: GIT_CONFIG_SYSTEM, or /etc/gitconfig. */
int bgit_config_system_file (char *out, size_t outsz);
/* Whether GIT_CONFIG_NOSYSTEM says to do without it: 1 or 0, or -1 when that
   is neither yes nor no. */
int bgit_config_no_system (void);
/* And with --global: GIT_CONFIG_GLOBAL, or ~/.gitconfig, or when only that is
   there ~/.config/git/config. */
int bgit_config_global_file (char *out, size_t outsz);

/* The identity for an author or committer line: the GIT_* variables, then
   user.name and user.email, then a plain fallback. The date comes from
   GIT_AUTHOR_DATE / GIT_COMMITTER_DATE where one is set and otherwise from
   the clock, and is written in git's raw form, "<seconds> <+hhmm>". Returns
   0, -1 when the line will not fit, or -2 when the date in the environment
   is not one git would take — the caller says so in git's words. */
int bgit_ident (const bgit_config *cfg, int committer, char *out, size_t outsz);

/* A date and time named exactly, in git's raw form. 0, or -1 for a TEXT that
   is not one git takes for an author or committer line. */
int bgit_date_raw (const char *text, char *out, size_t outsz);

#endif /* BASH_OS_GIT_CONFIG_H */
