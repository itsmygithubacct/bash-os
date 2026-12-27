/* SPDX-License-Identifier: MIT */
#ifndef BOS_FILE_MODE_STRING_H
#define BOS_FILE_MODE_STRING_H
#include "runtime.h"
#include <sys/stat.h>

/* The ten characters of `ls -l'. */
BOS_SHARED void bos_file_mode_string (mode_t m, char out[11]);

#ifdef BOS_BODIES
BOS_SHARED void
bos_file_mode_string (mode_t m, char out[11])
{
  out[0] = S_ISDIR (m) ? 'd' : S_ISLNK (m) ? 'l' : S_ISCHR (m) ? 'c' : S_ISBLK (m) ? 'b'
         : S_ISFIFO (m) ? 'p' : S_ISSOCK (m) ? 's' : '-';
  out[1] = (m & S_IRUSR) ? 'r' : '-';
  out[2] = (m & S_IWUSR) ? 'w' : '-';
  out[3] = (m & S_ISUID) ? ((m & S_IXUSR) ? 's' : 'S') : ((m & S_IXUSR) ? 'x' : '-');
  out[4] = (m & S_IRGRP) ? 'r' : '-';
  out[5] = (m & S_IWGRP) ? 'w' : '-';
  out[6] = (m & S_ISGID) ? ((m & S_IXGRP) ? 's' : 'S') : ((m & S_IXGRP) ? 'x' : '-');
  out[7] = (m & S_IROTH) ? 'r' : '-';
  out[8] = (m & S_IWOTH) ? 'w' : '-';
  out[9] = (m & S_ISVTX) ? ((m & S_IXOTH) ? 't' : 'T') : ((m & S_IXOTH) ? 'x' : '-');
  out[10] = 0;
}
#endif

#endif
