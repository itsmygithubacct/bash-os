/* SPDX-License-Identifier: MIT */
/* The words of the GNU C library for errors of getaddrinfo, whichever C
   library this shell is built with. */
#ifndef BOS_GAI_TEXT_H
#define BOS_GAI_TEXT_H

#include <errno.h>
#include <netdb.h>
#include <string.h>

static inline const char *
bos_gai_text (int error)
{
    switch (error) {
    case EAI_NONAME: return "Name or service not known";
    case EAI_AGAIN: return "Temporary failure in name resolution";
    case EAI_FAIL: return "Non-recoverable failure in name resolution";
    case EAI_FAMILY: return "ai_family not supported";
    case EAI_SERVICE: return "Servname not supported for ai_socktype";
    case EAI_SOCKTYPE: return "ai_socktype not supported";
    case EAI_BADFLAGS: return "Bad value for ai_flags";
    case EAI_MEMORY: return "Memory allocation failure";
#ifdef EAI_NODATA
    case EAI_NODATA: return "No address associated with hostname";
#endif
#ifdef EAI_ADDRFAMILY
    case EAI_ADDRFAMILY: return "Address family for hostname not supported";
#endif
    case EAI_SYSTEM: return strerror (errno);
    default: return gai_strerror (error);
    }
}

#endif
