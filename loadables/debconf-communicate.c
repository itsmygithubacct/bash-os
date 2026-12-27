/* SPDX-License-Identifier: MIT */
#include <config.h>
#include <unistd.h>
#include <stdio.h>
#include "loadables.h"

extern int bos_debconf (WORD_LIST *);

int
debconf_communicate_builtin (WORD_LIST *list)
{
    return bos_debconf (list);
}

char *debconf_communicate_doc[] = { "Read debconf requests from stdin and print each reply.", NULL };
struct builtin debconf_communicate_struct = {
    "debconf-communicate", debconf_communicate_builtin, BUILTIN_ENABLED, debconf_communicate_doc,
    "debconf-communicate [options] [package]", 0
};
