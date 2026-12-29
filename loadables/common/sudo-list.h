/* SPDX-License-Identifier: MIT AND ISC */
/* Short and long command grouping and tag order adapted from
   sudo 1.9.16p2 plugins/sudoers/display.c.
 *
 * Copyright (c) 2004-2005, 2007-2024 Todd C. Miller <Todd.Miller@sudo.ws>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

#include <fnmatch.h>

static char list_host[256];
static const char *list_user;

/* Three results distinguish explicit exclusion from no matching member.
   This describes the current root caller only. Never grants access. */
static int
root_match(int kind,const char *members,int depth)
{
    if (depth>64) return 0;
    int result=0;
    char *p=copystr(members),*word;
    while ((word=take(&p,","))) {
        size_t bangs=strspn(word,"!");
        word=skipws(word+bangs);
        int match=0;
        Alias *a=alias_name(word)?lookup_alias(kind,word):NULL;
        if (a) {
            if (a->active) continue;
            a->active=1;
            match=root_match(kind,a->members,depth+1);
            a->active=0;
        } else if (same(word,"ALL")) match=1;
        else if (kind==HOST) match=fnmatch(unquote_value(word),list_host,FNM_CASEFOLD)==0;
        else if (*word=='%') {
            unsigned id;
            word++;
            if (*word=='#') word++;
            if (dc_id(word,1,&id)) {
                match=getgid()==id;
                if (!match) {
                    struct group *gr=getgrgid(id);
                    if (gr) for (char **m=gr->gr_mem;*m;m++)
                        if (same(*m,list_user)) match=1;
                }
            }
        } else match=same(word,"#0") || !strcasecmp(unquote_value(word),list_user);
        if (match) result=bangs%2?-match:match;
    }
    return result;
}

static int
root_defaults(const Setting *d)
{
    return d->kind==GLOBAL || ((d->kind==USER || d->kind==HOST) &&
        root_match(d->kind,d->binding,0)>0);
}

static void
list_members(int kind,const char *members,const char *sep,int neg,int depth)
{
    char *p=copystr(members),*word;
    int first=1;
    while ((word=take(&p,","))) {
        size_t bangs=strspn(word,"!");
        word=skipws(word+bangs);
        int invert=neg^(bangs%2);
        if (!first) fputs(sep,stdout);
        first=0;
        Alias *a=alias_name(word)?lookup_alias(kind,word):NULL;
        if (a && !a->active && depth<64) {
            a->active=1;
            list_members(kind,a->members,sep,invert,depth+1);
            a->active=0;
        } else {
            if (invert) putchar('!');
            fputs(word,stdout);
        }
    }
}

static void
list_specs(Rule *rule,int verbose)
{
    static const int order[]={4,5,2,3,14,15,0,1,6,7,8,9,10,11,12,13};
    Spec *prev=NULL;
    for (Spec *s=rule->spec;s;s=s->next) {
        const char *users=*s->users?s->users:list_user;
        if (verbose) {
            printf("\nSudoers entry: %s\n    RunAsUsers: ",rule->loc.file);
            list_members(RUNAS,users,", ",0,0);
            if (*s->groups) {
                printf("\n    RunAsGroups: ");
                list_members(RUNAS,s->groups,", ",0,0);
            }
            int first=1;
            for (size_t i=0;i<sizeof order/sizeof *order;i++) {
                int j=order[i];
                if (j>=10 && j<=13) continue;
                if (contains_word(s->tags,tag_names[j])) {
                    printf("%s%s",first?"\n    Options: ":", ",tag_opts[j]);
                    first=0;
                }
            }
            if (s->cwd) printf("\n    Cwd: %s",s->cwd);
            if (s->timeout && !same(s->timeout,"0")) printf("\n    Timeout: %s",s->timeout);
            printf("\n    Commands:\n\t");
            list_members(SUDO_COMMAND_KIND,s->commands,"\n\t",0,0);
            putchar('\n');
        } else {
            if (prev && !s->explicit_runas) printf(", ");
            else {
                if (prev) putchar('\n');
                printf("    (");
                list_members(RUNAS,users,", ",0,0);
                if (*s->groups) {
                    printf(" : ");
                    list_members(RUNAS,s->groups,", ",0,0);
                }
                printf(") ");
                prev=NULL;
            }
            if (s->cwd && (!prev || s->cwd!=prev->cwd)) printf("CWD=%s ",s->cwd);
            if (s->timeout && (!prev || s->timeout!=prev->timeout)) printf("TIMEOUT=%s ",s->timeout);
            for (size_t i=0;i<sizeof order/sizeof *order;i++) {
                const char *tag=tag_names[order[i]];
                if (contains_word(s->tags,tag) && (!prev || !contains_word(prev->tags,tag)))
                    printf("%s: ",tag);
            }
            list_members(SUDO_COMMAND_KIND,s->commands,", ",0,0);
            prev=s;
        }
    }
    if (!verbose) putchar('\n');
}
