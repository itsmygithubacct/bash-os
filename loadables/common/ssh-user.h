/* SPDX-License-Identifier: MIT */
/* The user that runs scp, sftp, ssh-add or sftp-server. As in OpenSSH that is
   the real one, by the entry in /etc/passwd and not by $HOME or $USER. Without
   an entry each of them ends, at a point and with a status of its own. */
#ifndef BASHOS_SSH_USER_H
#define BASHOS_SSH_USER_H

#include <pwd.h>
#include <stdio.h>
#include <unistd.h>

/* The entry. Without one, TEXT, the number and END go to standard error; the
   end is left to the caller, which may be the shell itself. */
static inline struct passwd *
bos_ssh_user (const char *text, const char *end)
{
    struct passwd *user = getpwuid (getuid ());
    if (!user) {
        fprintf (stderr, "%s %lu%s", text, (unsigned long) getuid (), end);
        fflush (stderr);
    }
    return user;
}

/* The folder that "~" stands for on this host, or NULL as above. */
static inline const char *
bos_ssh_home (void)
{
    struct passwd *user = bos_ssh_user ("tilde_expand: No such uid", "\r\n");
    return user ? user->pw_dir : NULL;
}

#endif
