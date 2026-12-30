/* SPDX-License-Identifier: MIT */
/* sudo.c - sudo-shaped entry point for doas.c. */

#include <config.h>

#include "loadables.h"

#include "sudo-cli.h"
#include "sudoers.h"
#include <pwd.h>
#include <limits.h>
#include "doas-check.h"
#include "sudo-list.h"

/* This runs only in the separate command process. Authorization of any
   non-root request remains exclusively with the configured authority. */
extern char *sudo_doc[];
static int bos_sudo_list_root(int);

static void
sudo_defaults(bos_sudo_settings *settings)
{
    settings->reset=1;
    settings->keep=settings->remove="";
    /* Others than root cannot read the policy, so they get no word on where
       NAME is looked up: the fixed secure path holds, not their PATH. */
    if (getuid()!=0 || geteuid()!=0) return;
    settings->path=getenv("PATH");
    if (!settings->path) settings->path="";
    struct stat st;
    if (lstat("/etc/sudoers",&st)<0 && errno==ENOENT) return;
    if (gethostname(list_host,sizeof list_host-1)<0) finish(1);
    struct passwd *pw=getpwuid(getuid());
    if (!pw) finish(1);
    list_user=copystr(pw->pw_name);
    trusted_policy=1;
    read_policy("/etc/sudoers",NULL,0);
    if (!pol.nfiles) {
        fputs("sudo: error initializing audit plugin sudoers_audit\n",stderr);
        finish(1);
    }
    /* A wrong line is reported and left out; it must not lock root out. */
    settings->list_root=bos_sudo_list_root;
    for (Setting *d=pol.settings;d;d=d->next) {
        if (!root_defaults(d)) continue;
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
            else if (same(item,"!env_delete")) settings->remove="";
            else if ((same(item,"env_keep") || same(item,"env_delete")) && assigned) {
                const char **list=same(item,"env_keep")?&settings->keep:&settings->remove;
                if (*op=='+') *list=format_text("%s %s",*list,value);
                else if (*op=='-') {
                    char *old=copystr(*list),*word,*out=reserve_bytes(strlen(*list)+1),*w=out;
                    while ((word=take(&old," \t"))) {
                        if (!*word || contains_word(value,word)) continue;
                        if (w!=out) *w++=' ';
                        w=stpcpy(w,word);
                    }
                    *list=out;
                } else *list=value;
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
    int column=4,printed=0;
    for (Setting *d=pol.settings;d;d=d->next) {
        if (!root_defaults(d)) continue;
        if (!printed++) printf("Matching Defaults entries for %s on %s:\n    ",list_user,list_host);
        char *p=copystr(d->options),*option;
        while ((option=take(&p,","))) {
            char *out=reserve_bytes(strlen(option)*2+1),*w=out;
            for (char *v=option;*v;v++) {
                if (*v=='"' && !strpbrk(option," \t")) continue;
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
    if (printed) puts("\n");
    int found=0;
    for (Rule *r=pol.rules;r;r=r->next) {
        if (root_match(USER,r->users,0)<=0 || root_match(HOST,r->hosts,0)<=0) continue;
        if (!found++) printf("User %s may run the following commands on %s:\n",list_user,list_host);
        list_specs(r,verbose);
    }
    if (!found) printf("User %s is not allowed to run sudo on %s.\n",list_user,list_host);
    return 0;
}

static void
sudo_main(int argc,char **argv)
{
    (void)argc; (void)argv;
    program="sudo";
    if (sudo_confined(program)) finish(1);
    bos_sudo_cli cli={0};
    int rc=sudo_options(&cli,policy_args,0);
    if (rc) finish(rc);
    if (cli.mode=='V') { sudo_version(); finish(0); }
    if (cli.mode=='h') {
        for (char **d=sudo_doc;*d;d++) puts(*d);
        finish(0);
    }
    bos_sudo_settings settings={0};
    sudo_defaults(&settings);
    finish(bashdoas_with_settings(&cli,policy_args,&settings));
}

int
sudo_builtin (WORD_LIST *list)
{
    policy_args=list;
    int rc=bos_run_apart(list,sudo_main);
    policy_args=NULL;
    return rc;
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
