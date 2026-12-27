/* SPDX-License-Identifier: MIT */
#pragma once
#include <errno.h>
#include <string.h>
/* The words that go with an error number in runit's messages. */
static inline const char *
svr_why (int err)
{
  switch (err)
    {
    case EAGAIN: return "temporary failure";
    case ENOENT: return "file does not exist";
    case EACCES: return "access denied";
    case EPERM: return "permission denied";
    case ENOTDIR: return "not a directory";
    case EISDIR: return "is a directory";
    case ENXIO: return "device not configured";
    case ENAMETOOLONG: return "file name too long";
    case EIO: return "input/output error";
    default: return strerror (err);
    }
}
