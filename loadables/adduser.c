/* SPDX-License-Identifier: MIT */
/* adduser: see useradd.c, which does the work. */
#include <config.h>
#include "loadables.h"

extern int bos_accounts (const char *, WORD_LIST *);

int
adduser_builtin (WORD_LIST *list)
{
    return bos_accounts ("adduser", list);
}

char *adduser_doc[] = {
    "Create a user by the settings in /etc/adduser.conf, or add one to a group.",
    "adduser USER GROUP adds USER to GROUP. Without --comment or --disabled-password",
    "ask for the parts of the comment and for a password.",
    "",
    "Options:",
    "      --add-extra-groups     join the groups of EXTRA_GROUPS",
    "      --allow-all-names      check the name only as useradd does",
    "      --allow-bad-names      do not check it against NAME_REGEX",
    "      --comment TEXT         full name or another remark",
    "      --conf FILE            settings from FILE",
    "      --debug, --verbose     say more",
    "      --disabled-login       no password, and nologin as the shell",
    "      --disabled-password    no password",
    "      --firstuid N, --lastuid N",
    "                             choose the number of the user from this range",
    "      --firstgid N, --lastgid N",
    "                             choose the number of the group from this range",
    "      --gid N                the primary group by number",
    "      --group                create a group; with --system for the user",
    "  -h, --help                 show this help",
    "      --home DIR             the home directory",
    "      --ingroup GROUP        the primary group by name",
    "      --no-create-home       do not create the home directory",
    "  -q, --quiet                only warnings and errors",
    "      --stdoutmsglevel LEVEL, --stderrmsglevel LEVEL",
    "                             print from this level on: trace, debug, info, warn,",
    "                             err or fatal",
    "      --shell PATH           the login shell",
    "      --system               a system user",
    "      --uid N                the number of the user",
    "",
    "Exit Status:",
    "0; 11 when the name exists, 12 when it does not, 13 for one of another kind,",
    "21 and 22 for the number, 31 for the name, 51 for wrong use, 54 without root and",
    "82 when another command failed.",
    (char *) NULL
};

struct builtin adduser_struct = {
    "adduser", adduser_builtin, BUILTIN_ENABLED, adduser_doc,
    "adduser [OPTION]... USER [GROUP]", 0
};
