/* SPDX-License-Identifier: MIT */
/* usermod: see useradd.c, which does the work. */
#include <config.h>
#include "loadables.h"

extern int bos_accounts (const char *, WORD_LIST *);

int
usermod_builtin (WORD_LIST *list)
{
    return bos_accounts ("usermod", list);
}

char *usermod_doc[] = {
    "Change an account.",
    "",
    "Options:",
    "  -a, --append               with -G: keep the other groups",
    "  -b, --badname              do not check the new name",
    "  -c, --comment TEXT         full name or another remark",
    "  -d, --home DIR             the home directory",
    "  -e, --expiredate DATE      the day on which the account ends",
    "  -f, --inactive DAYS        days from the end of the password to the end of",
    "                             the account",
    "  -g, --gid GROUP            the primary group",
    "  -G, --groups GROUP,...     the other groups, all of them",
    "  -h, --help                 show this help",
    "  -l, --login NAME           a new name",
    "  -L, --lock                 lock the password",
    "  -m, --move-home            with -d: move the files there",
    "  -o, --non-unique           with -u: the number may be in use",
    "  -p, --password HASH        the password as it is stored",
    "  -P, --prefix DIR           use the files below DIR",
    "  -r, --remove               with -G: leave these groups",
    "  -R, --root DIR             work in DIR as the root directory",
    "  -s, --shell PATH           the login shell",
    "  -u, --uid NUMBER           a new number; files in the home directory follow",
    "  -U, --unlock               unlock the password",
    "  -v, --add-subuids A-B      add subordinate user ids",
    "  -V, --del-subuids A-B      take subordinate user ids away",
    "  -w, --add-subgids A-B      add subordinate group ids",
    "  -W, --del-subgids A-B      take subordinate group ids away",
    (char *) NULL
};

struct builtin usermod_struct = {
    "usermod", usermod_builtin, BUILTIN_ENABLED, usermod_doc,
    "usermod [OPTION]... LOGIN", 0
};
