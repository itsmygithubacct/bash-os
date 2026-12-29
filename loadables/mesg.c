/* SPDX-License-Identifier: MIT AND BSD-3-Clause */
/* Terminal selection and permission changes adapted from OpenBSD mesg.c 1.18.
 *
 * Copyright (c) 1987, 1993
 *	The Regents of the University of California.  All rights reserved.
 * (c) UNIX System Laboratories, Inc.
 * All or some portions of this file are derived from material licensed
 * to the University of California by American Telephone and Telegraph
 * Co. or Unix System Laboratories, Inc. and are reproduced herein with
 * the permission of UNIX System Laboratories, Inc.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the University nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */
#include <config.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "loadables.h"
#include "gnu-longopt.h"

int
mesg_builtin (WORD_LIST *list)
{
    static const struct bos_longopt options[] = {
        { "verbose", BOS_NO_ARG, 'v' }, { "version", BOS_NO_ARG, 'V' },
        { "help", BOS_NO_ARG, 'h' }, { NULL, 0, 0 }
    };
    bos_getopt g;
    struct stat st;
    int c, verbose = 0, rc = 2;
    bos_getopt_init (&g, "mesg", "vhV", options, list);
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c) {
        case 'v': verbose = 1; break;
        case 'V':
            puts ("mesg (bash-os)");
            rc = 0;
            goto done;
        case 'h':
            puts ("Usage: mesg [-v] [y|n]\n\nAllow or deny messages on the terminal of standard error.\n"
                  " -v, --verbose  report changes\n -h, --help     show this help\n -V, --version  show the version");
            rc = 0;
            goto done;
        default:
            goto done;
        }
    if (g.noperands > 1 || (g.noperands && strcmp (g.operands[0], "y") && strcmp (g.operands[0], "n"))) {
        builtin_error ("invalid argument");
        bos_try_help ("mesg");
        goto done;
    }
    /* Change the descriptor we checked, even if the terminal name is reused. */
    if (!isatty (STDERR_FILENO))
        goto done;
    if (fstat (STDERR_FILENO, &st) < 0) {
        builtin_error ("cannot stat terminal: %s", strerror (errno));
        goto done;
    }
    if (!g.noperands) {
        rc = !(st.st_mode & S_IWGRP);
        puts (rc ? "is n" : "is y");
    } else {
        int allow = *g.operands[0] == 'y';
        mode_t mode = st.st_mode & 0777;
        if (fchmod (STDERR_FILENO, allow ? mode | S_IWGRP : mode & ~S_IWGRP) < 0) {
            builtin_error ("cannot change terminal permissions: %s", strerror (errno));
            goto done;
        }
        if (verbose)
            puts (allow ? "write access to your terminal is allowed" : "write access to your terminal is denied");
        rc = !allow;
    }
done:
    bos_getopt_free (&g);
    return sh_chkwrite (rc);
}

char *mesg_doc[] = {
    "Allow (y) or deny (n) messages on the terminal of standard error.",
    "Without an argument show its current setting. Use -v to report changes.",
    "Return 0 for y, 1 for n, or 2 on error or without a terminal.",
    (char *) NULL
};

struct builtin mesg_struct = {
    "mesg", mesg_builtin, BUILTIN_ENABLED, mesg_doc, "mesg [-v] [y|n]", 0
};
