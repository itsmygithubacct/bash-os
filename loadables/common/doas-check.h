/* SPDX-License-Identifier: MIT AND ISC */
/* Read-only configuration checks. Lexer, grammar and last-match semantics
   adapted from OpenDoas 6.8.2 parse.y and doas.c. */
/*
 * Copyright (c) 2015 Ted Unangst <tedu@openbsd.org>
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

#include <grp.h>
#include <pwd.h>

/* Parse one token at a time. No rule or argument array survives a line. */
enum dc_token {
    DC_END, DC_LINE, DC_OPEN, DC_CLOSE, DC_WORD, DC_PERMIT, DC_DENY,
    DC_AS, DC_CMD, DC_ARGS, DC_NOPASS, DC_PERSIST, DC_KEEP, DC_NOLOG, DC_SET
};

typedef struct {
    FILE *fp;
    unsigned line, column, errors;
    size_t bytes;
    char word[1024];
} dc_input;

static void
dc_error(dc_input *in,const char *what,unsigned column)
{
    if (++in->errors>32) return;
    fprintf(stderr,"doas: %s",what);
    if (column) fprintf(stderr," in column %u",column);
    fprintf(stderr," at line %u\n",in->line);
}

static int
dc_get(dc_input *in)
{
    if (++in->bytes>4*1024*1024) {
        dc_error(in,"config too large",0);
        finish(1);
    }
    return getc(in->fp);
}

static enum dc_token
dc_next(dc_input *in)
{
    static const char *const keywords[]={
        "permit","deny","as","cmd","args","nopass","persist","keepenv","nolog","setenv"
    };
    for (;;) {
        int c=dc_get(in);
        if (c==' ' || c=='\t') { in->column++; continue; }
        if (c=='#') while ((c=dc_get(in))!=EOF && c!='\n') {}
        if (c==EOF) return DC_END;
        if (c=='\n') { in->line++; in->column=0; return DC_LINE; }
        if (c=='{' || c=='}') return c=='{'?DC_OPEN:DC_CLOSE;

        int quoted=0,escaped=0,literal=0;
        unsigned quote_at=0;
        size_t n=0;
        for (;;c=dc_get(in)) {
            if (c==EOF || c=='\n') {
                if (c==EOF && escaped) dc_error(in,"unterminated escape",in->column);
                if (quoted) dc_error(in,"unterminated quotes",quote_at);
                if (c=='\n' && escaped) {
                    escaped=0;
                    literal=1;
                    in->line++;
                    in->column=1;
                    continue;
                }
                break;
            }
            if (!escaped && !quoted && strchr(" \t#{}",c) && c) break;
            in->column++;
            if (!c) {
                dc_error(in,"unallowed character NUL",in->column);
                escaped=0;
                continue;
            }
            if (!escaped && c=='\\') { escaped=1; continue; }
            if (!escaped && c=='"') {
                quoted=!quoted;
                if (quoted) quote_at=in->column;
                literal=1;
                continue;
            }
            in->word[n++]=(char)c;
            if (n==sizeof in->word) { dc_error(in,"too long line",0); n=0; }
            escaped=0;
        }
        if (c!=EOF) ungetc(c,in->fp);
        if (!n && (!quote_at || c==EOF)) continue;
        in->word[n]=0;
        if (!literal)
            for (size_t i=0;i<sizeof keywords/sizeof *keywords;i++)
                if (!strcmp(in->word,keywords[i])) return DC_PERMIT+i;
        return DC_WORD;
    }
}

static int
dc_id(const char *name,int group,unsigned *id)
{
    if (group) {
        struct group *gr=getgrnam(name);
        if (gr) { *id=gr->gr_gid; return *id!=UINT_MAX; }
    } else {
        struct passwd *pw=getpwnam(name);
        if (pw) { *id=pw->pw_uid; return *id!=UINT_MAX; }
    }
    char *end;
    unsigned long value=strtoul(name,&end,10);
    if (end==name || *end || value>=UINT_MAX || strchr(name,'-')) return 0;
    *id=(unsigned)value;
    return 1;
}

static int
dc_caller(const char *name,const gid_t *groups,int count)
{
    unsigned id;
    if (*name!=':') return dc_id(name,0,&id) && id==getuid();
    if (!dc_id(name+1,1,&id)) return 0;
    if (getgid()==id) return 1;
    for (int i=0;i<count;i++) if (groups[i]==id) return 1;
    return 0;
}

/* A check never sets the environment, changes identity or runs the command. */
static void
dc_main(int argc,char **argv)
{
    unsigned target;
    if (!dc_id(argv[2],0,&target)) {
        fputs("doas: unknown user\n",stderr);
        finish(1);
    }
    if (getuid()!=geteuid() || getgid()!=getegid()) finish(1);
    int count=getgroups(0,NULL);
    if (count<0 || count>65536) finish(1);
    gid_t *groups=reserve_bytes(((size_t)count+1)*sizeof *groups);
    if (getgroups(count,groups)<0) finish(1);
    dc_input in={.fp=fopen(argv[1],"r"),.line=1};
    if (!in.fp) {
        fprintf(stderr,"doas: could not open config file %s: %s\n",argv[1],strerror(errno));
        finish(1);
    }
    int result=0,recovering=0;
    enum dc_token tok;
    while ((tok=dc_next(&in))!=DC_END) {
        if (tok==DC_LINE) { if (recovering) recovering--; continue; }
        int permit=tok==DC_PERMIT,nopass=0,persist=0,setenv_seen=0;
        if (!permit && tok!=DC_DENY) goto syntax_error;
        tok=dc_next(&in);
        while (permit && tok>=DC_NOPASS) {
            if (tok==DC_NOPASS) nopass=1;
            if (tok==DC_PERSIST) persist=1;
            if (nopass && persist) {
                dc_error(&in,"can't combine nopass and persist",0);
                goto recover;
            }
            if (tok==DC_SET) {
                if ((tok=dc_next(&in))!=DC_OPEN) goto syntax_error;
                while ((tok=dc_next(&in))==DC_WORD) {}
                if (tok!=DC_CLOSE) goto syntax_error;
                if (setenv_seen++) {
                    dc_error(&in,"can't have two setenv sections",0);
                    goto recover;
                }
            }
            tok=dc_next(&in);
        }
        if (tok!=DC_WORD) goto syntax_error;
        int matches=argc>3 && dc_caller(in.word,groups,count);
        tok=dc_next(&in);
        if (tok==DC_AS) {
            unsigned id;
            if ((tok=dc_next(&in))!=DC_WORD) goto syntax_error;
            matches=matches && dc_id(in.word,0,&id) && id==target;
            tok=dc_next(&in);
        }
        if (tok==DC_CMD) {
            if ((tok=dc_next(&in))!=DC_WORD) goto syntax_error;
            matches=matches && !strcmp(in.word,argv[3]);
            tok=dc_next(&in);
            if (tok==DC_ARGS) {
                int i=4;
                while ((tok=dc_next(&in))==DC_WORD) {
                    matches=matches && i<argc && !strcmp(in.word,argv[i]);
                    i++;
                }
                if (i!=argc) matches=0;
            }
        }
        if (tok!=DC_LINE) goto syntax_error;
        recovering=0;
        if (matches) result=permit?1+nopass:0;
        continue;
syntax_error:
        if (!recovering) dc_error(&in,"syntax error",0);
recover:
        recovering=2;
        while (tok!=DC_LINE && tok!=DC_END) tok=dc_next(&in);
        if (in.errors>=32) break;
    }
    if (ferror(in.fp)) dc_error(&in,"input error reading config",0);
    fclose(in.fp);
    if (in.errors) finish(1);
    if (argc==3) finish(0);
    puts(result==2?"permit nopass":result?"permit":"deny");
    finish(!result);
}

int
bos_doas_check(const char *file,const char *target,WORD_LIST *cmd)
{
    WORD_DESC path={.word=(char *)file},user={.word=(char *)target};
    WORD_LIST tail={.word=&user,.next=cmd},head={.word=&path,.next=&tail};
    return bos_run_apart(&head,dc_main);
}
