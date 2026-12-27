/* SPDX-License-Identifier: MIT */
#include <config.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#include <unistd.h>
#include <sys/stat.h>
#include "loadables.h"
#include "run-apart.h"
#include "gnu-longopt.h"

#include "locale-check.h"

static void run(int argc, char **argv)
{
    bos_pipe_as_given();
    if (argc < 2) {
        puts("Usage: /usr/sbin/validlocale <locale>");
        fflush(stdout);
        _exit(1);
    }
    char *name = argv[1];
    if (locale_available(LC_ALL, name)) {
        fprintf(stderr, "locale '%s' valid and available\n", name);
        return;
    }
    fprintf(stderr, "locale '%s' not available\n", name);
    char *code = strchr(name, '.');
    const char *fallback = getenv("DEFAULTCHARSET");
    if (!fallback) fallback = "ISO-8859-1";
    FILE *f = fopen("/usr/share/i18n/SUPPORTED", "r");
    char key[256], value[256], line[1024];
    if (f) {
        while (fgets(line, sizeof line, f))
            if (sscanf(line, "%255s %255s", key, value) == 2 && !strcmp(name, key)) {
                fallback = value;
                code = NULL;
                break;
            }
        fclose(f);
    }
    if (code && code[1]) {
        code = savestring(code);
        fallback = code + 1;
        code[1 + strcspn(code + 1, "@")] = 0;
    }
    printf("%s %s\n", name, fallback);
    fflush(stdout);
    _exit(1);
}

int validlocale_builtin(WORD_LIST *list)
{
    int result = bos_run_apart(list, run);
    return result;
}
char *validlocale_doc[] = {"validlocale LOCALE", NULL};
struct builtin validlocale_struct = {
    "validlocale", validlocale_builtin, BUILTIN_ENABLED, validlocale_doc, "validlocale LOCALE", 0
};
