/* SPDX-License-Identifier: MIT */
/* The shell block buffers stdout for a builtin that stands in for a program
   (patches/utility-stdout-buffer.patch). A forked child is given the line
   buffer, so that an _exit loses nothing. A child that carries on as the
   command itself calls bos_stdout_block to buffer as the command does; it
   must then flush stdout before it ends. NAME is the command (NULL: one that
   fills blocks). Weak: under another bash, or
   without that patch, stdout stays as it is. */
#ifndef BASHOS_STDOUT_BLOCK_H
#define BASHOS_STDOUT_BLOCK_H

extern void bashos_stdout_begin (const char *) __attribute__ ((weak));

static inline void
bos_stdout_block (const char *name)
{
    if (bashos_stdout_begin)
        bashos_stdout_begin (name);
}
#endif
