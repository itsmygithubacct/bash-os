/* SPDX-License-Identifier: MIT */
/* sudo.c - sudo-shaped entry point for doas.c. */

#include <config.h>

#include "loadables.h"

#include "sudo-settings.h"
#include "sudoers.h"
#include <pwd.h>

/* This runs only in the separate command process. Authorization of any
   non-root request remains exclusively with the configured authority. */
static int bos_sudo_list_root(int);

static void
sudo_defaults(bos_sudo_settings *settings)
{
    settings->reset=1;
    settings->keep="";
    /* Others than root cannot read the policy, so they get no word on where
       NAME is looked up: the fixed secure path holds, not their PATH. */
    if (getuid()!=0 || geteuid()!=0) return;
    settings->path=getenv("PATH");
    if (!settings->path) settings->path="";
    struct stat st;
    if (lstat("/etc/sudoers",&st)<0 && errno==ENOENT) return;
    program="sudo";
    trusted_policy=1;
    read_policy("/etc/sudoers",NULL,0);
    if (!pol.nfiles) {
        fputs("sudo: error initializing audit plugin sudoers_audit\n",stderr);
        finish(1);
    }
    /* A wrong line is reported and left out; it must not lock root out. */
    settings->list_root=bos_sudo_list_root;
    for (Setting *d=pol.settings;d;d=d->next) {
        if (d->kind!=GLOBAL && !(d->kind==USER && same(d->binding,"root"))) continue;
        char *p=copystr(d->options),*item;
        while ((item=take(&p,","))) {
            const char *op;
            int assigned=strchr(item,'=')!=NULL;
            char *value=option_parts(item,&op);
            if (same(item,"secure_path") && assigned) settings->path=value;
            else if (same(item,"!secure_path")) settings->path=getenv("PATH");
            else if (same(item,"env_reset")) settings->reset=1;
            else if (same(item,"!env_reset")) settings->reset=0;
            else if (same(item,"!env_keep")) settings->keep="";
            else if (same(item,"env_keep") && assigned) {
                if (*op=='+') settings->keep=format_text("%s %s",settings->keep,value);
                else if (*op=='-') {
                    char *old=copystr(settings->keep),*word;
                    settings->keep="";
                    while ((word=take(&old," \t")))
                        if (*word && !contains_word(value,word))
                            settings->keep=format_text("%s %s",settings->keep,word);
                } else settings->keep=value;
            }
        }
    }
    if (!settings->path) settings->path="";
}

/* Render the simple root entries on machines with a conventional policy
   but no native authority. This output is never an execution decision. */
static int
bos_sudo_list_root(int verbose)
{
    char host[256]={0};
    if (gethostname(host,sizeof host-1)<0) return 1;
    if (pol.settings) {
        printf("Matching Defaults entries for root on %s:\n    ",host);
        int column=4;
        for (Setting *d=pol.settings;d;d=d->next) {
            if (d->kind!=GLOBAL) continue;
            char *p=copystr(d->options),*option;
            while ((option=take(&p,","))) {
                char *out=reserve_bytes(strlen(option)*2+1),*w=out;
                for (char *v=option;*v;v++) {
                    if (*v=='"') continue;
                    if (*v==':') *w++='\\';
                    *w++=*v;
                }
                if (column>4) {
                    putchar(',');
                    if (column+2+strlen(out)>79) { printf("\n    "); column=4; }
                    else { putchar(' '); column+=2; }
                }
                printf("%s",out);
                column+=strlen(out);
            }
        }
        puts("\n");
    }
    printf("User root may run the following commands on %s:\n",host);
    int found=0;
    for (Rule *r=pol.rules;r;r=r->next) {
        if (!same(r->users,"root") && !same(r->users,"ALL")) continue;
        if (!same(r->hosts,"ALL") && !same(r->hosts,host)) continue;
        for (Spec *s=r->spec;s;s=s->next) {
            found++;
            if (verbose) {
                printf("\nSudoers entry: %s\n    RunAsUsers: %s\n",r->loc.file,*s->users?s->users:"root");
                if (*s->groups) printf("    RunAsGroups: %s\n",s->groups);
                printf("    Commands:\n\t%s\n",s->commands);
            } else {
                printf("    (%s",*s->users?s->users:"root");
                if (*s->groups) printf(" : %s",s->groups);
                printf(") ");
                if (*s->tags) printf("%s: ",s->tags);
                puts(s->commands);
            }
        }
    }
    return !found;
}

static void
sudo_main(int argc,char **argv)
{
    if (argc>1 && (same(argv[1],"-V") || same(argv[1],"--version"))) {
        puts("Sudo version 1.9.16p2\nSudoers policy plugin version 1.9.16p2\n"
             "Sudoers file grammar version 50\nSudoers I/O plugin version 1.9.16p2\n"
             "Sudoers audit plugin version 1.9.16p2");
        finish(0);
    }
    bos_sudo_settings settings={0};
    sudo_defaults(&settings);
    finish(bashdoas_with_settings(1,policy_args,&settings));
}

int
sudo_builtin (WORD_LIST *list)
{
    policy_args=list;
    return bos_run_apart(list,sudo_main);
}

char *sudo_doc[] = {
  "sudo - conservative sudo front-end backed by doas policy",
  "usage: sudo [-n] [-u USER] [-g GROUP] [-s|-i] [VAR=value ...] command [args...]",
  "       sudo -l|-ll       (read-only authority policy projection)",
  "       sudo -e FILE...     (sudoedit: edit one or more files via the kernel authority)",
  "       sudo -k|-K|-v     (-k before a command discards the cached credential first)",
  "--authority-v2 selects the separately configured native protocol for every uid.",
  "--authority-v2-qualification selects its disposable guest endpoint.",
  "--authority-v2-legacy-hex explicitly selects a trusted legacy PHC record.",
  "When /dev/bashos-privcmd-v2 exists, callers other than uid 0 use the native",
  "  protocol without a flag: command, -e, -v, -k and -K are decided by that",
  "  kernel authority. Its denial, error, per-user limit or full audit log is",
  "  final and no other route is tried; -s, -i and -l are refused on that route.",
  "Options bundle as in sudo (-iu USER, -ubob); -g without -u runs as the caller.",
  "Lists caller-matching policy entries; listing is not an execution approval.",
  "Root command lookup uses secure_path or the invoking PATH when unset.",
  "Root may request -E or --preserve-env=LIST. Dangerous entries are still removed.",
  "sudoedit (-e/--edit): the kernel safe-opens each policy-bound target, you edit",
  "  private copies AS YOURSELF, then the authority atomically copies them back",
  "  (up to 16 files; the multi-file copyback is not atomic across files).",
  "Non-root callers use v2 authority when available, otherwise external doas;",
  "  that fallback refuses what doas cannot express (-i, -e, -v, -g, VAR=value).",
  (char *) 0
};

struct builtin sudo_struct = {
  "sudo",
  sudo_builtin,
  BUILTIN_ENABLED,
  sudo_doc,
  "sudo [-n] [-u USER] [-g GROUP] command [args...]",
  0
};
