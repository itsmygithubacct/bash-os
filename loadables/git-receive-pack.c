/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"
#include "git-service.h"

int
git_receive_pack_builtin (WORD_LIST *list)
{
    return bos_git_command ("receive-pack", list);
}

char *git_receive_pack_doc[] = {
    "Accept a push and update repository refs.",
    NULL
};

struct builtin git_receive_pack_struct = {
    "git-receive-pack", git_receive_pack_builtin, BUILTIN_ENABLED, git_receive_pack_doc,
    "git-receive-pack <git-dir>", 0
};
