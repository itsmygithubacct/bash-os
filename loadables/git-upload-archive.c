/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"
#include "git-service.h"

int
git_upload_archive_builtin (WORD_LIST *list)
{
    return bos_git_command ("upload-archive", list);
}

char *git_upload_archive_doc[] = {
    "Send an archive of a named tree over the Git protocol.",
    NULL
};

struct builtin git_upload_archive_struct = {
    "git-upload-archive", git_upload_archive_builtin, BUILTIN_ENABLED, git_upload_archive_doc,
    "git-upload-archive <repository>", 0
};
