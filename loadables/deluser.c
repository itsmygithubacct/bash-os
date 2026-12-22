/* SPDX-License-Identifier: MIT */
/* deluser: see useradd.c, which does the work. */
#include <config.h>
#include "loadables.h"

extern int bos_accounts (const char *, WORD_LIST *);

int
deluser_builtin (WORD_LIST *list)
{
    return bos_accounts ("deluser", list);
}

char *deluser_doc[] = {
    "Delete a user by the settings in /etc/deluser.conf, or remove one from a group.",
    "deluser USER GROUP removes USER from GROUP.",
    "",
    "Options:",
    "      --backup               keep the files that go away in USER.tar.gz",
    "      --backup-suffix SUFFIX another kind of archive, such as .xz",
    "      --backup-to DIR        put it into DIR",
    "      --conf FILE            settings from FILE",
    "      --debug, --verbose     say more",
    "  -h, --help                 show this help",
    "      --no-preserve-root     root may be deleted",
    "  -q, --quiet                only warnings and errors",
    "      --remove-all-files     delete every file of the user on the system",
    "      --remove-home          delete the home directory and the mail",
    "      --stdoutmsglevel LEVEL, --stderrmsglevel LEVEL",
    "                             print from this level on: trace, debug, info, warn,",
    "                             err or fatal",
    "      --system               only a system user; none is no error",
    "",
    "Exit Status:",
    "0; 12 when the name does not exist, 13 for one of another kind, 42 for no member,",
    "43 for the primary group, 51 for wrong use, 54 without root, 55 for root and 82",
    "when another command failed.",
    (char *) NULL
};

struct builtin deluser_struct = {
    "deluser", deluser_builtin, BUILTIN_ENABLED, deluser_doc,
    "deluser [OPTION]... USER [GROUP]", 0
};
