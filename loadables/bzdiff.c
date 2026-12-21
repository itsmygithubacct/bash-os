/* SPDX-License-Identifier: MIT */
/* bzdiff compares the text inside two bzip2 files. */
#include <config.h>
#include "loadables.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

extern int bzip2_builtin(WORD_LIST *list);
extern int diff_builtin(WORD_LIST *list);

static int
bashos_bzdiff_unpack(const char *file, char *temp)
{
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
    return 0;
}

int
bzdiff_builtin(WORD_LIST *list)
{
    if (!list || !list->next || list->next->next) {
        builtin_error("usage: FILE1 FILE2");
        return 2;
    }
    char temp1[] = "/tmp/bzdiffXXXXXX";
    char temp2[] = "/tmp/bzdiffXXXXXX";
    int rc = bashos_bzdiff_unpack(list->word->word, temp1);
    if (rc != 0)
        return rc;
    rc = bashos_bzdiff_unpack(list->next->word->word, temp2);
    if (rc != 0) {
        unlink(temp1);
        return rc;
    }
    WORD_LIST *args = make_word_list(make_word(temp2), NULL);
    args = make_word_list(make_word(temp1), args);
    int drc = diff_builtin(args);
    unlink(temp1);
    unlink(temp2);
    return drc;
}

char *bzdiff_doc[] = {
    "Compare the text inside two bzip2 files.",
    "Each file is decompressed and then compared. The compressed files are kept.",
    (char *)NULL
};

struct builtin bzdiff_struct = {
    "bzdiff", bzdiff_builtin, BUILTIN_ENABLED, bzdiff_doc,
    "bzdiff FILE1 FILE2", 0
};
