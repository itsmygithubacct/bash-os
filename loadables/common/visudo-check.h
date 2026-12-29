/* SPDX-License-Identifier: MIT AND ISC */
/* Validation of continuations, command options, Defaults and time values
   adapted from sudo 1.9.16p2 plugins/sudoers/{toke.l,gram.y,defaults.c,
   timeout.c,gentime.c}. */
/*
 * Copyright (c) 1996, 1998-2005, 2007-2024
 *	Todd C. Miller <Todd.Miller@sudo.ws>
 * Copyright (c) 1996, 1998-2005, 2007-2013, 2014-2024
 *	Todd C. Miller <Todd.Miller@sudo.ws>
 * Copyright (c) 1999-2005, 2007-2023
 *	Todd C. Miller <Todd.Miller@sudo.ws>
 * Copyright (c) 2017 Todd C. Miller <Todd.Miller@sudo.ws>
 * Copyright (c) 2017, 2021 Todd C. Miller <Todd.Miller@sudo.ws>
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

/* Keep the original physical line for diagnostics. The shared parser uses
   byte offsets into one logical line. */
typedef struct {
    const char *file;
    char *text,*original;
    int line,first;
    size_t last;
    struct continuation { size_t offset; char *original; } *parts;
    int count,capacity;
} CheckLine;

static Location
check_location(CheckLine *l,char *at,char **original)
{
    size_t offset=at-l->text;
    int i=l->count;
    while (i && offset<l->parts[i-1].offset) i--;
    if (original) *original=i==l->count?l->original:l->parts[i].original;
    size_t start=i?l->parts[i-1].offset:0;
    return (Location){l->file,l->first+i,(int)(offset-start)+1};
}

static void
check_error(CheckLine *l,char *at,const char *msg)
{
    pol.loc=check_location(l,at,&pol.original);
    pol.line=pol.original;
    syntax(pol.line+(pol.loc.col-1),msg);
}

/* Accept descending units and a final number of seconds. */
static const char *
check_duration(const char *p)
{
    int total=0,unit=0;
    static const int scale[]={86400,3600,60,1};
    const char *units="dhms";
    do {
        char *end;
        long n=strtol(p,&end,10);
        if (end==p) return "invalid timeout value";
        if (n<0 || n>INT_MAX) return "timeout value too large";
        if (*end) {
            int c=(unsigned char)*end++;
            if (c>='A' && c<='Z') c+='a'-'A';
            while (unit<4 && units[unit]!=c) unit++;
            if (unit==4) return "invalid timeout value";
            if (n>(INT_MAX-total)/scale[unit]) return "timeout value too large";
            n*=scale[unit];
        }
        if (n>INT_MAX-total) return "timeout value too large";
        total+=(int)n;
        p=end;
    } while (*p);
    return NULL;
}

static int
check_date(const char *p)
{
    size_t n=strspn(p,"0123456789");
    if (n<10 || n>14 || n%2) return 0;
    p+=n;
    if ((*p=='.' || *p==',') && ba_policy_ascii_isdigit(p[1])) p+=2;
    if (*p=='-' || *p=='+') {
        n=strspn(++p,"0123456789");
        return (n==2 || n==4) && !p[n];
    }
    return !*p || same(p,"Z");
}

static const char *
default_error(char *name,int neg,char op,char *v)
{
    int flag=contains_word(boolean_defaults,name);
    if (!flag && !contains_word(value_defaults,name))
        return format_text("unknown defaults entry \"%s\"",name);
    if (!v) {
        if (flag || contains_word("lecture syslog listpw verifypw",name) ||
            (neg && (!contains_word(required_defaults,name) || same(name,"command_timeout"))))
            return NULL;
        return format_text("no value specified for \"%s\"",name);
    }
    if (op && !contains_word("env_check env_delete env_keep log_servers passprompt_regex",name))
        return format_text("invalid operator \"%c=\" for \"%s\"",op,name);
    if (flag) return format_text("option \"%s\" does not take a value",name);
    if (contains_word("logfile lecture_file mailerpath timestampdir env_file restricted_env_file iolog_dir",name)
        && *v!='/') return format_text("values for \"%s\" must start with a '/'",name);
    int bad=0;
    if (same(name,"lecture")) bad=!contains_word("always once never",v);
    else if (same(name,"command_timeout")) bad=check_duration(v)!=NULL;
    else if (contains_word("passwd_timeout timestamp_timeout",name)) {
        const char *p=v+(*v=='-');
        p+=strspn(p,"0123456789");
        if (*p=='.') { ++p; p+=strspn(p,"0123456789"); }
        bad=*p || !strpbrk(v,"0123456789");
    } else if (contains_word("umask iolog_mode closefrom passwd_tries syslog_maxlen loglinelen",name)) {
        int mode=contains_word("umask iolog_mode",name);
        char *end;
        long n=strtol(v,&end,mode?8:10);
        bad=end==v || *end || (mode?(n<0 || n>0777):same(name,"closefrom")?
            (n<INT_MIN || n>INT_MAX):(n<0 || n>UINT_MAX));
    }
    return bad?format_text("value \"%s\" is invalid for option \"%s\"",v,name):NULL;
}

static void
check_defaults_line(CheckLine *l,char *p)
{
    if (*p && strchr(":@>!",*p)) {
        const char *prefix=":@>!";
        int kind=strchr(prefix,*p)-prefix;
        char *binding=++p;
        p=list_end(p);
        if (binding==p || !*p) { check_error(l,p,NULL); return; }
        *p++=0;
        Setting *d=reserve_bytes(sizeof *d);
        d->kind=kind;
        d->binding=copystr(binding);
        d->next=pol.settings;
        pol.settings=d;
    }
    char *item;
    while ((item=take(&p,","))) {
        char *eq=scan(item,"="),*value=NULL;
        int neg=*item=='!';
        char op=0;
        if (*eq) {
            if (eq>item && (eq[-1]=='+' || eq[-1]=='-')) { op=eq[-1]; eq[-1]=0; }
            *eq=0;
            value=trim(eq+1);
            if (!*value) { check_error(l,value,NULL); return; }
        }
        char *name=trim(item+neg),*end=scan(name," \t");
        if (!*name || *end) { check_error(l,end,NULL); return; }
        char *at=value?value:neg?name:end;
        if (value && *value=='"') {
            size_t n=strlen(value);
            if (n<2 || value[n-1]!='"') {
                check_error(l,value+n,"unexpected line break in string");
                return;
            }
            at+=n-1;
        }
        const char *msg=default_error(name,neg,op,value?unquote_value(value):NULL);
        if (!msg) continue;
        if (!pol.errors++) pol.error_file=l->file;
        Location loc=check_location(l,at,NULL);
        if (!quiet) fprintf(stderr,"%s:%d:%d: %s\n",loc.file,loc.line,loc.col,msg);
    }
}

/* Validate options only at command boundaries. A command argument such as
   TIMEOUT= is ordinary data. No execution settings are built by visudo. */
static int
check_command_prefixes(CheckLine *l,char *p)
{
    for (;;) {
        p=skipws(p);
        if (*p=='(') {
            char *end=scan(p,")");
            if (!*end) return 1;
            char *group=scan(p,":)");
            if (*group==':') {
                while (group<end) {
                    group=skipws(group+1);
                    if (*group=='!') group=skipws(group+1);
                    if (*group=='%' || *group=='+') { check_error(l,group,NULL); return 0; }
                    group=scan(group,",)");
                }
            }
            p=skipws(end+1);
        }
        for (;;) {
            size_t n=strspn(p,"ABCDEFGHIJKLMNOPQRSTUVWXYZ_");
            if (!n || n>24) break;
            char *eq=skipws(p+n);
            if (*eq!='=') break;
            char *key=span(p,n);
            if (!contains_word("TIMEOUT CWD CHROOT NOTBEFORE NOTAFTER ROLE TYPE APPARMOR_PROFILE",key)) break;
            char *value=skipws(eq+1),*end=scan(value," \t,");
            if (value==end) { check_error(l,value,NULL); return 0; }
            char *v=unquote_value(span(value,end-value));
            const char *msg=NULL;
            if (same(key,"TIMEOUT")) msg=check_duration(v);
            else if (same(key,"CWD") || same(key,"CHROOT")) {
                if (*v!='/' && *v!='~' && !same(v,"*"))
                    msg=format_text("values for \"%s\" must start with a '/', '~', or '*'",key);
                else if (strlen(v)>=PATH_MAX) msg=format_text("\"%s\" path too long",key);
            } else if ((same(key,"NOTBEFORE") || same(key,"NOTAFTER")) && !check_date(v))
                msg=same(key,"NOTBEFORE")?"invalid notbefore value":"invalid notafter value";
            if (msg) { check_error(l,value,msg); return 0; }
            memset(p,' ',end-p);
            p=skipws(end);
        }
        char *cmd=p;
        while (*cmd) {
            size_t n=strspn(cmd,"ABCDEFGHIJKLMNOPQRSTUVWXYZ_");
            if (!n || cmd[n]!=':') break;
            int i=0;
            while (tag_names[i] && (strlen(tag_names[i])!=n || strncmp(cmd,tag_names[i],n))) i++;
            if (!tag_names[i]) break;
            cmd=skipws(cmd+n+1);
        }
        cmd=skipws(cmd+strspn(cmd,"!"));
        if (*cmd=='^' && !strchr(cmd,'$')) {
            check_error(l,cmd,"expected a fully-qualified path name");
            return 0;
        }
        if (*cmd=='"') {
            char *end=scan(cmd," \t,");
            if (end>cmd+1 && end[-1]=='"') {
                check_error(l,end-1,"expected a fully-qualified path name");
                return 0;
            }
        }
        if (*cmd>='a' && *cmd<='z' && strncmp(cmd,"sudoedit",8) && strncmp(cmd,"sha",3)) {
            check_error(l,cmd,"expected a fully-qualified path name");
            return 0;
        }
        /* Quotes in a path's arguments are literal, unlike those in names. */
        char *end=cmd;
        while (*end && *end!=',' && *end!='#' && *end!=':') {
            if (*end=='\\' && end[1]) end++;
            else if (*end=='"' && *cmd=='/') *end=' ';
            end++;
        }
        if (*end!=',') return 1;
        p=end+1;
    }
}

static void check_source(const char *,FILE *,int,int);

static void
check_include(CheckLine *l,char *s,int depth)
{
    int dir=!strncmp(s+1,"includedir",10);
    char *path=skipws(s+(dir?11:8));
    if (!*path) { if (*s!='#') check_error(l,path,NULL); return; }
    char *end=scan(path," \t");
    char *rest=skipws(end);
    if (*rest && *rest!='#') { check_error(l,rest,NULL); return; }
    if (*path=='"' && (end==path+1 || end[-1]!='"')) {
        check_error(l,end,"unexpected line break in string");
        return;
    }
    path=unquote_value(span(path,end-path));
    if (strstr(path,"%h")) {
        char host[256]={0};
        if (gethostname(host,sizeof host-1)<0) { check_error(l,s,NULL); return; }
        for (char *h=host;*h;h++) if (*h=='/') *h='_';
        char *out=reserve_bytes(PATH_MAX),*q=out;
        while (*path) {
            int expand=path[0]=='%' && path[1]=='h';
            size_t n=expand?strlen(host):1;
            if (q-out+n>=PATH_MAX) { check_error(l,s,"include path too long"); return; }
            memcpy(q,expand?host:path,n);
            path+=expand?2:1;
            q+=n;
        }
        path=out;
    }
    const char *slash=strrchr(l->file,'/');
    if (*path!='/' && slash)
        path=format_text("%.*s%s",(int)(slash-l->file+1),l->file,path);
    if (!dir) { check_source(path,NULL,depth+1,0); return; }
    DIR *d=opendir(path);
    if (!d) return;
    char *names[256];
    int count=0;
    struct dirent *de;
    while ((de=readdir(d))) {
        char *name=de->d_name;
        if (strchr(name,'.') || name[strlen(name)-1]=='~') continue;
        struct stat st;
        if (fstatat(dirfd(d),name,&st,0)<0 || !S_ISREG(st.st_mode)) continue;
        if (count==256) { check_error(l,s,"too many include files"); break; }
        int i=count++;
        while (i && strcmp(name,names[i-1])<0) { names[i]=names[i-1]; i--; }
        names[i]=copystr(name);
    }
    closedir(d);
    for (int i=0;i<count;i++)
        check_source(format_text("%s/%s",path,names[i]),NULL,depth+1,1);
}

static void
check_line(CheckLine *l,int depth)
{
    char *s=skipws(l->text);
    if (!*s) return;
    if (ba_policy_include_directive(s)) { check_include(l,s,depth); return; }
    if (*s=='#' && !ba_policy_ascii_isdigit(s[1])) return;
    if (!strncmp(s,"Defaults",8) && (!s[8] || strchr(" \t:@>!",s[8]))) {
        for (char *h=scan(s,"#");*h;h=scan(h+1,"#")) {
            if (!ba_policy_ascii_isdigit(h[1])) { *h=0; break; }
        }
        check_defaults_line(l,s+8);
        return;
    }
    int alias=0;
    for (int k=0;k<4;k++) {
        size_t n=strlen(kinds[k]);
        if (strncmp(s,kinds[k],n) || !ba_policy_ascii_isspace(s[n])) continue;
        alias=1;
        char *name=skipws(s+n);
        char *word=span(name,strcspn(name," \t="));
        if (contains_word("CWD CHROOT NOTBEFORE NOTAFTER TIMEOUT ROLE TYPE APPARMOR_PROFILE",word)) {
            check_error(l,name,format_text("syntax error, reserved word %s used as an alias name",
                                          same(word,"TIMEOUT")?"CMND_TIMEOUT":word));
            return;
        }
        break;
    }
    if (!alias) {
        char *eq=scan(s,"=");
        if (*eq) {
            char *hash=scan(s,"#");
            while (hash<eq && ba_policy_ascii_isdigit(hash[1])) hash=scan(hash+1,"#");
            if (hash>=eq && !check_command_prefixes(l,eq+1)) return;
        }
    }
    Rule *last=pol.last;
    parse_line(l->file,l->line,l->text,depth);
    if (l->count) {
        int column=(int)strlen(l->original)+1;
        for (Rule *r=last?last->next:pol.rules;r;r=r->next)
            r->loc.col=column;
    }
}

/* Check the files in place, including an editor's staged versions. Bound
   both the include stack and total input across all the sources. */
static void
check_source(const char *file,FILE *stream,int depth,int from_dir)
{
    if (depth>32 || pol.nfiles==256) {
        if (!quiet) fprintf(stderr,"visudo: %s: too many levels of includes\n",file);
        pol.errors++;
        return;
    }
    FILE *f=stream?stream:fopen(policy_source?policy_source(file):file,"r");
    if (!f) {
        if (!quiet) fprintf(stderr,"visudo: %s%s: %s\n",depth?"":"unable to open ",file,strerror(errno));
        pol.errors++;
        return;
    }
    pol.from_dir[pol.nfiles]=from_dir;
    pol.files[pol.nfiles++]=file;
    CheckLine l={.file=file,.first=1,.line=1,.text=reserve_bytes(65537)};
    size_t n=0;
    for (;;) {
        int ch=getc(f);
        if (ch!=EOF && (++pol.bytes>4*1024*1024 || n>=65536 || !ch)) {
            if (!quiet) fprintf(stderr,"visudo: %s:%d: invalid or oversized input\n",file,l.line);
            pol.errors++;
            break;
        }
        if (ch!=EOF && ch!='\n') { l.text[n++]=ch; continue; }
        if (ch==EOF && n==l.last && !l.count) break;
        if (n>l.last && l.text[n-1]=='\r') n--;
        l.text[n]=0;
        size_t end=n;
        while (end>l.last && (l.text[end-1]==' ' || l.text[end-1]=='\t')) end--;
        if (ch=='\n' && end>l.last && l.text[end-1]=='\\') {
            if (l.count==l.capacity) {
                if (l.capacity>=65536) { pol.errors++; break; }
                l.capacity=l.capacity?l.capacity*2:8;
                struct continuation *v=reserve_bytes(l.capacity*sizeof *v);
                if (l.count) memcpy(v,l.parts,l.count*sizeof *v);
                if (l.parts) allocated-=(size_t)(l.capacity/2)*sizeof *v;
                free(l.parts);
                l.parts=v;
            }
            n=end-1;
            l.parts[l.count++]=(struct continuation){n,copystr(l.text+l.last)};
            l.last=n;
            l.line++;
            continue;
        }
        if (ch==EOF && l.count && n==l.last) {
            pol.loc=(Location){file,l.line,1};
            pol.line=pol.original=l.parts[l.count-1].original;
            syntax(strrchr(pol.line,'\\'),NULL);
            break;
        }
        if (n) {
            l.original=copystr(l.text+l.last);
            check_line(&l,depth);
        }
        if (ch==EOF) break;
        n=l.last=l.count=0;
        l.first=++l.line;
    }
    if (ferror(f)) {
        if (!quiet) fprintf(stderr,"visudo: %s: %s\n",file,strerror(errno));
        pol.errors++;
    }
    if (l.parts) allocated-=(size_t)l.capacity*sizeof *l.parts;
    free(l.parts);
    free(l.text);
    allocated-=65537;
    if (!stream) fclose(f);
}

static void
validate_policy(const char *file,FILE *stream)
{
    check_source(file,stream,0,0);
    /* Defaults can use aliases without requiring every binding to resolve. */
    for (Setting *d=pol.settings;d;d=d->next) {
        char *p=d->binding,*word;
        while ((word=take(&p,","))) {
            Alias *a=lookup_alias(d->kind,word+(*word=='!'));
            if (a) a->used=1;
        }
    }
    pol.settings=NULL;
    check_aliases();
}
