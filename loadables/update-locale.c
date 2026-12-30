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
#include <langinfo.h>

struct setting {
    char *key, *value, *original;
    int changed;
};
static struct setting entries[4096];
static int count;

static struct setting *lookup(const char *key)
{
    for (int i = 0; i < count; i++)
        if (entries[i].key && !strcmp(entries[i].key, key)) return entries+i;
    return NULL;
}

static const char *value(const char *key)
{
    struct setting *e = lookup(key);
    if (!e || !e->value) return "";
    /* Keep the spelling in the file, but validate the value without
       surrounding quotes or a trailing comment. */
    char *text=savestring(e->value);
    char *start=text+strspn(text," \t");
    if (*start=='\'' || *start=='"') {
        char *end=strchr(start+1,*start);
        if (end) { *end=0; return start+1; }
    }
    start[strcspn(start," \t#")]=0;
    return start;
}

static void check(void)
{
    const char *all = value("LC_ALL"), *lang = value("LANG");
    const char *keys[] = {"LC_CTYPE","LC_MESSAGES","LC_TIME","LC_NUMERIC",
        "LC_COLLATE","LC_MONETARY","LC_PAPER","LC_NAME","LC_ADDRESS",
        "LC_TELEPHONE","LC_MEASUREMENT","LC_IDENTIFICATION"};
    int invalid = 0;
    for (size_t i = 0; i < sizeof keys/sizeof *keys; i++) {
        const char *v = *all ? all : value(keys[i]);
        if (!*v) v = *lang ? lang : "C";
        if (!locale_available(LC_CTYPE, v)) invalid |= 1 << i;
    }
    if (!invalid) return;
    fprintf(stderr, "*** update-locale: Error: invalid locale settings: ");
    for (int i = 0; i < count; i++)
        if (entries[i].value) fprintf(stderr, " %s=%s", entries[i].key, entries[i].value);
    fprintf(stderr, "\n----------\n");
    for (int i = 0; i < 3; i++)
        if (i == 2 || (invalid & (1 << i)))
            fprintf(stderr, "locale: Cannot set %s to default locale: No such file or directory\n",
                    i == 2 ? "LC_ALL" : keys[i]);
    const char *v = *all ? all : value(keys[0]);
    if (!locale_available(LC_CTYPE, *v ? v : *lang ? lang : "C")) setlocale(LC_CTYPE, "C");
    fprintf(stderr, "%s\n----------\n", nl_langinfo(CODESET));
    _exit(255);
}

static void run(int argc, char **argv)
{
    bos_pipe_as_given();
    char *path = "/etc/locale.conf";
    int reset = 0, checks = 1, n = 0;
    for (int i = 1; i < argc; ++i) {
        char *a = argv[i];
        if (!strcmp(a, "--")) {
            while (++i < argc) argv[n++] = argv[i];
            break;
        }
        char *option = *a=='-' ? a+strspn(a,"-") : NULL;
        if (option && *option) {
            static const char *const options[]={"help","reset","remove","locale-file","no-checks"};
            size_t len=strcspn(option,"=");
            int match=-1;
            for (int j=0;j<5;j++)
                if (!strncasecmp(option,options[j],len)) match=match==-1 ? j : -2;
            if (match==-2) {
                fprintf(stderr,"Option %.*s is ambiguous (remove, reset)\n",(int)len,option);
                continue;
            }
            if (match>=0 && option[len] && match!=3) {
                fprintf(stderr,"Option %.*s does not take an argument\n",(int)len,option);
                continue;
            }
            if (match==3 && option[len]) {
                if (option[len+1]) path=option+len+1;
                else fprintf(stderr,"Option locale-file requires an argument\n");
                continue;
            }
            if (match==2) continue;
            if (match>=0) a=(char *[]){"--help","--reset","","--locale-file","--no-checks"}[match];
        }
        if (!strcmp(a, "--help")) {
            fputs("Usage: update-locale [OPTIONS] [LANG=locale] [LC_NUMERIC=locale] ...\n"
                 "  --reset             Disable omitted settings\n"
                 "  --locale-file=FILE  Update FILE instead of /etc/locale.conf\n"
                 "  --no-checks         Accept unavailable locales\n"
                 "  --help              Show this summary\n", stderr);
            return;
        }
        if (!strcmp(a, "--reset")) reset = 1;
        else if (!strcmp(a, "--no-checks")) checks = 0;
        else if (!strncmp(a, "--locale-file=", 14)) path = a+14;
        else if (!strcmp(a, "--locale-file")) {
            if (++i == argc) {
                fprintf(stderr, "Option locale-file requires an argument\n");
                break;
            }
            path = argv[i];
        } else if (option && *option) {
            option[strcspn(option,"=")] = 0;
            for (char *c = option; *c; c++) *c = tolower((unsigned char) *c);
            fprintf(stderr, "Unknown option: %s\n", option);
        }
        else argv[n++] = a;
    }
    FILE *f = fopen(path, "r");
    if (!f && errno != ENOENT) goto error;
    if (!f) entries[count++].original = "#  File generated by update-locale\n";
    else {
        char line[8192];
        while (fgets(line, sizeof line, f)) {
            if (count == 4096 || (!strchr(line,'\n') && !feof(f))) _exit(1);
            struct setting *e = entries + count++;
            e->original = savestring(line);
            char *key = line + strspn(line," \t");
            if (*key=='#') {
                key++;
                key+=strspn(key," \t");
            }
            size_t len = strspn(key, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_");
            if (!len || key[len] != '=') continue;
            key[len] = 0;
            e->key = savestring(key);
            char *v = key+len+1;
            v[strcspn(v,"\n")] = 0;
            if (*line!='#') {
                struct setting *earlier=lookup(key);
                if (!reset && key==line) earlier->value=savestring(v);
                if (earlier!=e) earlier->changed=1;
                if (reset || earlier!=e || key!=line) e->changed=1;
            }
        }
        if (ferror(f) || fclose(f)) goto error;
    }
    for (int i = 0; i < n; ++i) {
        char *key = argv[i], *v = strchr(key, '=');
        if (v) *v++ = 0;
        struct setting *e = lookup(key);
        if (!e && !v) continue;
        if (!e) {
            if (count == 4096) _exit(1);
            e = entries + count++;
            e->key = key;
        }
        e->changed = 1;
        e->value = v;
    }
    if (checks) {
        struct setting *language = lookup("LANGUAGE"), *lang = lookup("LANG");
        if (lang && lang->changed && lang->value && strchr(lang->value,'.') && language && language->value && !language->changed &&
            strncmp(lang->value, language->value, strcspn(lang->value,"_@."))) {
            fprintf(stderr, "*** update-locale: Warning: LANGUAGE (%s) is not compatible with LANG (%s). Disabling it.\n",
                    language->value, lang->value);
            language->changed = 1;
            language->value = NULL;
        }
        check();
    }
    f = fopen(path, "w");
    if (!f) goto error;
    for (int i = 0; i < count; i++) {
        struct setting *e = entries+i;
        if (e->changed && e->value) fprintf(f, "%s=%s\n", e->key, e->value);
        else if (e->original) {
            if (e->changed && *e->original != '#') fputc('#', f);
            fputs(e->original, f);
        }
    }
    if (!ferror(f) && !fclose(f)) return;
error:
    {
        int err=errno;
        fprintf(stderr, "update-locale: Unable to write %s: %s\n", path, strerror(err));
        _exit(err ? err & 255 : 1);
    }
}

int update_locale_builtin(WORD_LIST *list)
{
    int result = bos_run_apart(list, run);
    return result;
}
char *update_locale_doc[] = {"update-locale [OPTION...] [VAR[=VALUE]...]", NULL};
struct builtin update_locale_struct = {
    "update-locale", update_locale_builtin, BUILTIN_ENABLED, update_locale_doc, "update-locale [OPTION...] [VAR[=VALUE]...]", 0
};
