/* SPDX-License-Identifier: MIT */
/* chgpasswd: see useradd.c, which does the work. */
#include <config.h>
#include "loadables.h"

extern int bos_accounts (const char *, WORD_LIST *);

int
chgpasswd_builtin (WORD_LIST *list)
{
    return bos_accounts ("chgpasswd", list);
}

char *chgpasswd_doc[] = {
    "Set passwords of groups from lines of GROUP:PASSWORD on standard input.",
    "Without -c, -e or -m the kind of hash is ENCRYPT_METHOD of login.defs.",
    "",
    "  -c, --crypt-method METHOD  NONE, DES, MD5, SHA256, SHA512 or YESCRYPT",
    "  -e, --encrypted            the passwords are hashes already",
    "  -h, --help                 show this help",
    "  -m, --md5                  the same as -c MD5",
    "  -R, --root DIR             work in DIR as the root directory",
    "  -s, --sha-rounds NUMBER    with -c: the rounds, or the cost of YESCRYPT",
    (char *) NULL
};

struct builtin chgpasswd_struct = {
    "chgpasswd", chgpasswd_builtin, BUILTIN_ENABLED, chgpasswd_doc,
    "chgpasswd [OPTION]...", 0
};
