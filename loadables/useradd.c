/* SPDX-License-Identifier: MIT */
/* useradd, and the work of the other commands for accounts: usermod, userdel,
   newusers, chage, groupadd, groupmod, groupdel, gpasswd, chpasswd, chgpasswd,
   pwck, grpck, pwconv, pwunconv, grpconv, grpunconv, vipw, vigr, expiry,
   adduser, addgroup, deluser, delgroup, chsh and chfn.
   Written for bash-os from the manual pages, the formats of the files and the
   observed behaviour of the programs of Debian 13.

   A file is locked as Debian's programs lock it (/etc/.pwd.lock and
   NAME.lock) and as the passwd of bash-os does (the directory), read, changed
   in memory, written to NAME+ with the owner and mode of the old one, and
   renamed; the old contents stay in NAME-. */
#include <config.h>
#include <sys/types.h>
#include <crypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "loadables.h"
#include "bashansi.h"
#include "_monocypher_monocypher.h"
#include "gnu-longopt.h"
#include "bos-gnu-help.h"
#include "run-apart.h"
#include "useradd/accounts-db.h"
#include "useradd/accounts-users.h"
#include "useradd/accounts-groups.h"
#include "useradd/accounts-check.h"
#include "useradd/accounts-adduser.h"
#include "useradd/accounts-own.h"

static WORD_LIST *ac_words;

static void
ac_main (int argc, char **argv)
{
    static const struct { const char *name; void (*run) (WORD_LIST *); } commands[] = {
        { "useradd", ac_useradd }, { "usermod", ac_usermod }, { "userdel", ac_userdel },
        { "newusers", ac_newusers }, { "chage", ac_chage }, { "groupadd", ac_groupadd },
        { "groupmod", ac_groupmod }, { "groupdel", ac_groupdel }, { "gpasswd", ac_gpasswd },
        { "chpasswd", ac_chpasswd }, { "chgpasswd", ac_chpasswd }, { "pwck", ac_check },
        { "grpck", ac_check }, { "pwconv", ac_convert }, { "pwunconv", ac_convert },
        { "grpconv", ac_convert }, { "grpunconv", ac_convert }, { "vipw", ac_vipw },
        { "vigr", ac_vipw }, { "expiry", ac_expiry }, { "adduser", ac_adduser },
        { "addgroup", ac_adduser }, { "deluser", ac_deluser }, { "delgroup", ac_deluser },
        { "chsh", ac_chsh }, { "chfn", ac_chfn }
    };
    (void) argc, (void) argv;
    bos_pipe_as_given ();
    umask (077);
    for (size_t i = 0; i < sizeof commands / sizeof *commands; i++)
        if (!strcmp (commands[i].name, ac_prog))
            commands[i].run (ac_words);
    ac_exit (0);
}

int
bos_accounts (const char *name, WORD_LIST *list)
{
    ac_prog = name;
    ac_words = list;
    int status = bos_run_apart (list, ac_main);
    QUIT;
    return status;
}

int
useradd_builtin (WORD_LIST *list)
{
    return bos_accounts ("useradd", list);
}

char *useradd_doc[] = {
    "Create an account, or with -D show or change what new accounts get.",
    "",
    "Options:",
    "  -b, --base-dir DIR            home directories go below DIR",
    "      --btrfs-subvolume-home    accepted only on btrfs",
    "  -c, --comment TEXT            full name or another remark",
    "  -d, --home-dir DIR            the home directory",
    "  -D, --defaults                show the defaults; with -b, -e, -f, -g or -s",
    "                                change them",
    "  -e, --expiredate DATE         the day on which the account ends",
    "  -f, --inactive DAYS           days from the end of the password to the end",
    "                                of the account",
    "  -F, --add-subids-for-system   with -r: also give subordinate ids",
    "  -g, --gid GROUP               the primary group, by name or number",
    "  -G, --groups GROUP,...        more groups",
    "  -h, --help                    show this help",
    "  -k, --skel DIR                with -m: take the first files from DIR",
    "  -K, --key KEY=VALUE           a setting in place of the one in login.defs",
    "  -l, --no-log-init             accepted; there are no login records to clear",
    "  -m, --create-home             create the home directory",
    "  -M, --no-create-home          do not create it",
    "  -N, --no-user-group           no group of the same name",
    "  -o, --non-unique              the number may be in use",
    "  -p, --password HASH           the password as it is stored",
    "  -P, --prefix DIR              use the files below DIR",
    "  -r, --system                  a system account",
    "  -R, --root DIR                work in DIR as the root directory",
    "  -s, --shell PATH              the login shell",
    "  -u, --uid NUMBER              the number of the account",
    "  -U, --user-group              also a group of the same name",
    "",
    "Exit Status:",
    "0; 1 when a file cannot be changed, 2 for wrong use, 3 for a wrong value, 4 when",
    "the number is in use, 6 for a missing group, 9 when the name is in use, 10 for",
    "the group file, 12 for the home directory, 16 and 18 for subordinate ids and 19",
    "for a name that is not allowed.",
    (char *) NULL
};

struct builtin useradd_struct = {
    "useradd", useradd_builtin, BUILTIN_ENABLED, useradd_doc,
    "useradd [OPTION]... LOGIN", 0
};
