/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"
#include "git-service.h"

int
git_upload_pack_builtin (WORD_LIST *list)
{
    return bos_git_command ("upload-pack", list);
}

char *git_upload_pack_doc[] = {
    "Serve Git fetch and clone requests.",
    NULL
};

struct builtin git_upload_pack_struct = {
    "git-upload-pack", git_upload_pack_builtin, BUILTIN_ENABLED, git_upload_pack_doc,
    "git-upload-pack [--strict] [--timeout=N] [--stateless-rpc] [--advertise-refs] <directory>", 0
};
