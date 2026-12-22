/* SPDX-License-Identifier: MIT */
/* chpasswd: see useradd.c, which does the work. */
#include <config.h>
#include "loadables.h"

extern int bos_accounts (const char *, WORD_LIST *);

int
chpasswd_builtin (WORD_LIST *list)
{
    return bos_accounts ("chpasswd", list);
}

char *chpasswd_doc[] = {
    "Set passwords from lines of LOGIN:PASSWORD on standard input.",
    "Without -c, -e or -m the kind of hash is ENCRYPT_METHOD of login.defs. When that",
    "is missing it is argon2id, which the logins of bash-os check.",
    "",
    "  -c, --crypt-method METHOD  NONE, DES, MD5, SHA256, SHA512 or YESCRYPT",
    "  -e, --encrypted            the passwords are hashes already",
    "  -h, --help                 show this help",
    "  -m, --md5                  the same as -c MD5",
    "  -P, --prefix DIR           use the files below DIR",
    "  -R, --root DIR             work in DIR as the root directory",
    "  -s, --sha-rounds NUMBER    with -c: the rounds, or the cost of YESCRYPT",
    (char *) NULL
};

struct builtin chpasswd_struct = {
    "chpasswd", chpasswd_builtin, BUILTIN_ENABLED, chpasswd_doc,
    "chpasswd [OPTION]...", 0
};
