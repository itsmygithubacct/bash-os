/* SPDX-License-Identifier: MIT AND ISC */
/* Mode, option and operand checks adapted from sudo 1.9.16p2 src/parse_args.c.
 *
 * Copyright (c) 1993-1996, 1998-2023 Todd C. Miller <Todd.Miller@sudo.ws>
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
 *
 * Sponsored in part by the Defense Advanced Research Projects
 * Agency (DARPA) and Air Force Research Laboratory, Air Force
 * Materiel Command, USAF, under agreement number F39502-99-1-0512.
 */

#include <limits.h>
#include "gnu-longopt.h"
#include <sys/prctl.h>
#include "authority-route.h"
#include "sudo-settings.h"

static const char sudo_usage[]=
    "usage: sudo -h | -K | -k | -V\n"
    "usage: sudo -v [-ABkNnS] [-g group] [-h host] [-p prompt] [-u user]\n"
    "usage: sudo -l [-ABkNnS] [-g group] [-h host] [-p prompt] [-U user]\n"
    "            [-u user] [command [arg ...]]\n"
    "usage: sudo [-ABbEHkNnPS] [-r role] [-t type] [-C num] [-D directory]\n"
    "            [-g group] [-h host] [-p prompt] [-R directory] [-T timeout]\n"
    "            [-u user] [VAR=value] [-i | -s] [command [arg ...]]\n"
    "usage: sudo -e [-ABkNnS] [-r role] [-t type] [-C num] [-D directory]\n"
    "            [-g group] [-h host] [-p prompt] [-R directory] [-T timeout]\n"
    "            [-u user] file ...";
static const char sudoedit_usage[]=
    "usage: sudoedit -h | -V\n"
    "usage: sudoedit [-ABkNnS] [-r role] [-t type] [-C num] [-D directory]\n"
    "                [-g group] [-h host] [-p prompt] [-R directory] [-T timeout]\n"
    "                [-u user] file ...";

static void
sudo_version(void)
{
    puts("Sudo version 1.9.16p2\nSudoers policy plugin version 1.9.16p2\n"
         "Sudoers file grammar version 50\nSudoers I/O plugin version 1.9.16p2\n"
         "Sudoers audit plugin version 1.9.16p2");
}

static int
sudo_assignment(const char *word)
{
    return *word!='/' && *word!='=' && strchr(word,'=')!=NULL;
}

/* A process with the flag "no new privileges" gets no rights from a set-id
   program. sudo says so before it looks at its arguments. The authority of
   bash-os needs no set-id program, and an explicit delegate speaks for
   itself. */
static int
sudo_confined(const char *prog)
{
    if (geteuid()==0 || prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)!=1) return 0;
    if (bashos_route_present(BASHOS_ROUTE_PRIVCMD_NODE) ||
        bashos_route_present(BASHOS_ROUTE_PRIVCMD_NODE "-test") ||
        bashos_route_present("/dev/bashos-auth")) return 0;
    const char *own=getenv("BASHSUDO_EXTERNAL"),*other=getenv("BASHDOAS_EXTERNAL");
    if ((own && *own) || (other && *other)) return 0;
    fprintf(stderr,"%s: The \"no new privileges\" flag is set, which prevents sudo from running as root.\n"
            "%s: If sudo is running in a container, you may need to adjust the container configuration to disable the flag.\n",
            prog,prog);
    return 1;
}

/* The original words also go to explicit delegates. Do not permute them. */
static int
sudo_options(bos_sudo_cli *cli,WORD_LIST *list,int edit)
{
    static const struct bos_longopt options[]={
        {"background",0,'b'},{"preserve-env",2,'E'},{"edit",0,'e'},{"set-home",0,'H'},
        {"login",0,'i'},{"remove-timestamp",0,'K'},{"list",0,'l'},{"preserve-groups",0,'P'},
        {"shell",0,'s'},{"other-user",1,'U'},{"validate",0,'v'},
        {"askpass",0,'A'},{"auth-type",1,'a'},{"bell",0,'B'},{"close-from",1,'C'},
        {"login-class",1,'c'},{"chdir",1,'D'},{"group",1,'g'},{"help",0,'h'},
        {"host",1,'h'},{"reset-timestamp",0,'k'},{"no-update",0,'N'},
        {"non-interactive",0,'n'},{"prompt",1,'p'},{"chroot",1,'R'},{"role",1,'r'},
        {"stdin",0,'S'},{"command-timeout",1,'T'},{"type",1,'t'},{"user",1,'u'},
        {"version",0,'V'},{NULL,0,0}
    };
    const char *prog=edit?"sudoedit":"sudo";
    const char *message=NULL;
    int mode=edit?'e':0,run_flags=0;
    unsigned char *seen=cli->seen;
    bos_getopt g;
    bos_getopt_init(&g,prog,edit?"Aa:BC:c:D:g:h::KkNnp:R:r:ST:t:u:V":
        "Aa:BbC:c:D:Eeg:Hh::iKklNnPp:R:r:SsT:t:U:u:Vv",options+(edit?11:0),list);
    g.no_hint=g.in_order=1;
    for (;;) {
        if (!edit && !g.ended && (!g.cluster || !*g.cluster) && g.next) {
            const char *w=g.next->word->word;
            if (!strcmp(w,"--authority-v2") || !strcmp(w,"--authority-v2-qualification") ||
                !strcmp(w,"--authority-v2-legacy-hex")) {
                cli->authority=1;
                if (!strcmp(w,"--authority-v2-qualification")) cli->qualification=1;
                if (!strcmp(w,"--authority-v2-legacy-hex")) cli->legacy=1;
                g.next=g.next->next;
                continue;
            }
        }
        int c=bos_getopt_next(&g);
        if (c==-1) break;
        const char *arg=g.optarg;
        if (c==BOS_OPERAND) {
            if (!g.ended && sudo_assignment(arg)) {
                if (bos_getopt_operand(&g,(char *)arg)<0) goto usage;
                continue;
            }
            cli->cmdc=1;
            for (WORD_LIST *w=g.next;w;w=w->next) cli->cmdc++;
            break;
        }
        if (c==BOS_OPT_ERROR || c=='a' || c=='c') goto usage;
        if (c=='h' && !arg && !strcmp(g.word,"-h") && g.next &&
            g.next->word->word[0]!='-' && !sudo_assignment(g.next->word->word)) {
            arg=g.next->word->word;
            g.next=g.next->next;
        }
        if (arg && c!='E') {
            if (c=='C') {
                char *end;
                long n=strtol(arg,&end,10);
                if (*end || n<3 || n>INT_MAX) {
                    message="the argument to -C must be a number greater than or equal to 3";
                    goto usage;
                }
            }
            if (cli->value[c] || (!*arg && c!='p' && c!='T')) goto usage;
            cli->value[c]=arg;
        } else if (c=='E' && arg) {
            cli->value[c]=arg;
            continue;
        } else if (strchr("ehKlvV",c)) {
            if (mode && mode!=c && !(edit && (c=='h' || c=='V'))) {
                message="Only one of the -e, -h, -i, -K, -l, -s, -v or -V options may be specified";
                goto usage;
            }
            mode=c;
        }
        if ((c=='N' && (seen['k'] || seen['K'])) || ((c=='k' || c=='K') && seen['N'])) {
            message="Only one of the -K, -k or -N options may be specified";
            goto usage;
        }
        if (strchr("bEHiPs",c)) run_flags=1;
        if (seen[c]<2) seen[c]++;
    }
    if (!mode && seen['k'] && !cli->cmdc && !seen['s'] && !seen['i']) mode='k';
    if (seen['i'] && (seen['s'] || seen['E'])) {
        message=seen['s']?"you may not specify both the -i and -s options":
                          "you may not specify both the -i and -E options";
        goto usage;
    }
    if (mode && (run_flags || (seen['n'] && !strchr("elv",mode)))) goto usage;
    if (mode=='e' && g.noperands) {
        message="you may not specify environment variables in edit mode";
        goto usage;
    }
    if ((seen['u'] || seen['g']) && mode && mode!='e' && mode!='v' &&
        !(mode=='l' && cli->cmdc)) goto usage;
    if (seen['U'] && mode!='l') {
        message="the -U option may only be used with the -l option";
        goto usage;
    }
    if (seen['A'] && seen['S']) {
        message="the -A and -S options may not be used together";
        goto usage;
    }
    if ((mode=='e' && !cli->cmdc) || (mode && mode!='e' && mode!='l' && cli->cmdc) ||
        (!mode && !cli->cmdc && !seen['s'] && !seen['i'])) goto usage;
    cli->mode=mode;
    cli->env=g.operands;
    cli->envc=g.noperands;
    return 0;
usage:
    if (message) fprintf(stderr,"%s: %s\n",prog,message);
    fprintf(stderr,"%s\n",edit?sudoedit_usage:sudo_usage);
    bos_getopt_free(&g);
    return 1;
}
