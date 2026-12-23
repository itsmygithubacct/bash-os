/* SPDX-License-Identifier: MIT */
/* mailx is Debian's other name for mail. The work is in mail.c. */
#include <config.h>
#include "loadables.h"

extern int mail_as_mailx (WORD_LIST *list);

int mailx_builtin (WORD_LIST *list)
{
    return mail_as_mailx (list);
}

char *mailx_doc[] = {
    "Send mail, or read a mailbox. The same as `mail', but every word is an",
    "address: the subcommands of bash-os belong to `mail' only.",
    "`help mail' describes the options.",
    (char *)NULL
};

struct builtin mailx_struct = {
    "mailx", mailx_builtin, BUILTIN_ENABLED, mailx_doc,
    "mailx [-dEIinv] [-a HEADER] [-b ADDR] [-c ADDR] [-r FROM] [-s SUBJECT] ADDR... or mailx [-f [FILE]] [-u USER]", 0
};
