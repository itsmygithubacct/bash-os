/* SPDX-License-Identifier: MIT */
/* bzgrep searches the text inside a bzip2 file. Decompression is bzip2;
   matching is grep. */
#include <config.h>
#include "loadables.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

extern int bzip2_builtin(WORD_LIST *list);
extern int grep_builtin(WORD_LIST *list);

/* matcher is 0, 'E', or 'F'. A later wrapper selects the grep mode. */
int
bashos_bzgrep_run(WORD_LIST *list, int matcher)
{
    if (!list || !list->next || list->next->next) {
        builtin_error("usage: PATTERN FILE");
        return 2;
    }
    const char *pattern = list->word->word;
    const char *file = list->next->word->word;
    char temp[] = "/tmp/bzgrepXXXXXX";
    int fd = mkstemp(temp);
    if (fd < 0) {
        builtin_error("cannot create a temporary file: %s", strerror(errno));
        return 1;
    }
    int saved = dup(STDOUT_FILENO);
    if (saved < 0 || dup2(fd, STDOUT_FILENO) < 0) {
        builtin_error("cannot redirect output: %s", strerror(errno));
        close(fd);
        if (saved >= 0)
            close(saved);
        unlink(temp);
        return 1;
    }
    close(fd);
    WORD_LIST *args = make_word_list(make_word("-d"),
        make_word_list(make_word("-c"),
            make_word_list(make_word(file), NULL)));
    int drc = bzip2_builtin(args);
    fflush(stdout);
    dup2(saved, STDOUT_FILENO);
    close(saved);
    if (drc != 0) {
        unlink(temp);
        return drc;
    }
    WORD_LIST *gargs = make_word_list(make_word(temp), NULL);
    gargs = make_word_list(make_word(pattern), gargs);
    if (matcher)
    {
        char flag[3] = { '-', (char)matcher, 0 };
        gargs = make_word_list(make_word(flag), gargs);
    }
    int grc = grep_builtin(gargs);
    unlink(temp);
    return grc;
}

int
bzgrep_builtin(WORD_LIST *list)
{
    return bashos_bzgrep_run(list, 0);
}

char *bzgrep_doc[] = {
    "Search a bzip2 file for lines that match a pattern.",
    "The file is decompressed and then searched. The compressed file is kept.",
    (char *)NULL
};

struct builtin bzgrep_struct = {
    "bzgrep", bzgrep_builtin, BUILTIN_ENABLED, bzgrep_doc,
    "bzgrep PATTERN FILE", 0
};
