/* SPDX-License-Identifier: MIT */
#ifndef BOS_LOCALE_CHECK_H
#define BOS_LOCALE_CHECK_H
#include <locale.h>

/* Only used inside bos_run_apart. */
static int locale_available(int category, const char *value)
{
#ifndef __GLIBC__
    /* musl accepts arbitrary names, including missing locales. */
    if (*value && strcmp(value, "C") && strcmp(value, "POSIX") &&
        strcasecmp(value, "C.UTF-8") && strcasecmp(value, "C.utf8")) {
        char path[1024];
        if (strchr(value, '/') || snprintf(path, sizeof path, "/usr/lib/locale/%s/LC_CTYPE", value)
            >= (int)sizeof path || access(path, R_OK)) return 0;
    }
#endif
    return setlocale(category, value) != NULL;
}
#endif
