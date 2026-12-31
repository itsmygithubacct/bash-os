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
#include "finish-output.h"
#include "run-apart.h"
#include "gnu-longopt.h"

#include "locale-check.h"
extern int localedef_builtin(WORD_LIST *);

static int generate(char *name, char *map)
{
    char *source = savestring(name);
    char *dot = strchr(source, '.'), *mod = strchr(source, '@');
    if (dot) memmove(dot, mod && mod > dot ? mod : "", mod && mod > dot ? strlen(mod)+1 : 1);
    if (dot) printf("  %s...", name);
    else printf("  %.*s.%s%s...", (int)strcspn(name, "@"), name, map, mod ? mod : "");
    fflush(stdout);
    /* localedef can take over a standalone command's process. */
    bos_child_wait guard;
    pid_t pid = bos_child_fork(&guard);
    if (!pid) {
        const char *words[] = {"-i", source, "-c", "-f", map, "-A", "/usr/share/locale/locale.alias", "--", name};
        WORD_LIST *list = NULL;
        for (int i = 8; i >= 0; --i)
            list = make_word_list(make_word(words[i]), list);
        this_command_name = "localedef";
        _exit(localedef_builtin(list));
    }
    if (pid > 0) bos_child_status(&guard, pid);
    free(source);
    puts(" done");
    return pid < 0;
}

static void run(int argc, char **argv)
{
    bos_pipe_as_given();
    int keep = argc > 1 && !strcmp(argv[1], "--keep-existing");
    FILE *file = fopen("/etc/locale.gen", "r");
    if (!file) return;
    if (!keep && unlink("/usr/lib/locale/locale-archive") && errno != ENOENT) {
        fprintf(stderr, "rm: cannot remove '/usr/lib/locale/locale-archive': %s\n", strerror(errno));
        _exit(1);
    }
    puts("Generating locales (this might take a while)...");
    if (bos_finish_output(0)) _exit(1);
    char line[8192];
    while (fgets(line, sizeof line, file)) {
        if (!strchr(line, '\n') && !feof(file)) _exit(1);
        char *name = strtok(line, " \t\n");
        if (!name || *name == '#') continue;
        char *map = strtok(NULL, "\n");
        if (map) map += strspn(map, " \t");
        if (!map || !*map) {
            printf("error: Bad entry '%s '\n", name);
            continue;
        }
        if (keep && locale_available(LC_ALL, name)) continue;
        if (strchr(name, '/') || generate(name, map)) _exit(1);
    }
    fclose(file);
    puts("Generation complete.");
    _exit(bos_finish_output(0));
}

int locale_gen_builtin(WORD_LIST *list)
{
    int result = bos_run_apart(list, run);
    return result;
}
char *locale_gen_doc[] = {"locale-gen [--keep-existing]", NULL};
struct builtin locale_gen_struct = {
    "locale-gen", locale_gen_builtin, BUILTIN_ENABLED, locale_gen_doc, "locale-gen [--keep-existing]", 0
};
