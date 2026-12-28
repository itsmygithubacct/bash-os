/* SPDX-License-Identifier: MIT */
#ifndef BOS_GIT_SERVICE_H
#define BOS_GIT_SERVICE_H
extern int git_builtin (WORD_LIST *);
extern char *git_setting_unquoted (const char **);
extern WORD_LIST *git_alias_words (const char *, const char **);

static inline int
bos_git_command (const char *command, WORD_LIST *args)
{
    WORD_DESC word = { .word = (char *) command };
    WORD_LIST first = { .word = &word, .next = args };
    return git_builtin (&first);
}
#endif
