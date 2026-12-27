/* SPDX-License-Identifier: MIT */
/* The answer of ssh connect, sftp and scp to --native. Up to 0.1.7 it chose a
   protocol of bash-os without encryption or login, which no server speaks now. */
#ifndef BASHOS_SSH_NATIVE_GONE_H
#define BASHOS_SSH_NATIVE_GONE_H

/* ASKED is what asked for it, the option or the variable. */
static int
bos_ssh_native_gone (const char *asked)
{
  builtin_error ("%s is gone: it had no encryption and no login; without it, ssh makes the connection", asked);
  return EXECUTION_FAILURE;
}

#endif
