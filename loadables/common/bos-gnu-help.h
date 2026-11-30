/* SPDX-License-Identifier: MIT */
/* bos-gnu-help.h: a builtin that prints its own --help text (after another
   option, or run by timeout or env) goes through the shell's GNU help, the
   program's synopsis line followed by the builtin's own help
   (patches/gnu-help.patch), as `NAME --help` typed in the shell does. */
#ifndef BOS_GNU_HELP_H
#define BOS_GNU_HELP_H

extern int bashos_gnu_help_print (const char *) __attribute__ ((weak));

/* Print NAME's help through the shell; 1 when printed, 0 when the shell
   has no GNU help for NAME (the caller prints its own then). */
static inline int
bos_gnu_help (const char *name)
{
  return bashos_gnu_help_print && bashos_gnu_help_print (name) >= 0;
}

#endif
