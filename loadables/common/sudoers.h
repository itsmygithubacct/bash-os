/* SPDX-License-Identifier: MIT */
/* Syntax and presentation only. Never use this tree to grant access.
   All objects live for one bos_run_apart invocation. */
#ifndef BOS_SUDOERS_H
#define BOS_SUDOERS_H
#include "run-apart.h"
#include "gnu-longopt.h"
#include <dirent.h>
#include <stdarg.h>
#include <fcntl.h>
#include "sudoers-lex.h"

static WORD_LIST *policy_args;
static const char *program;
static int quiet, strict, checking, trusted_policy;
static size_t allocated;

static void
finish(int status)
{
    if (fflush(stdout) || ferror(stdout)) status = 1;
    _exit(status);
}

static void *
reserve_bytes(size_t n)
{
    if (n > 32*1024*1024 - allocated) {
        fprintf(stderr, "%s: policy too large\n", program);
        finish(1);
    }
    allocated += n;
    void *p = calloc(1, n);
    if (!p) finish(1);
    return p;
}

static char *
span(const char *s, size_t n)
{
    char *p = reserve_bytes(n+1);
    memcpy(p,s,n);
    return p;
}
static char *copystr(const char *s) { return span(s,strlen(s)); }
static int same(const char *a,const char *b) { return strcmp(a,b)==0; }
static char *skipws(char *s) { while (ba_policy_ascii_isspace(*s)) ++s; return s; }
static char *trim(char *s) { return ba_policy_trim(s); }
static char *
format_text(const char *fmt,...)
{
    va_list ap;
    va_start(ap,fmt);
    int n=vsnprintf(NULL,0,fmt,ap);
    va_end(ap);
    if (n<0) finish(1);
    char *p=reserve_bytes((size_t)n+1);
    va_start(ap,fmt);
    vsnprintf(p,n+1,fmt,ap);
    va_end(ap);
    return p;
}

/* Delimiters inside quotes or following a backslash are data. */
static char *
scan(char *s,const char *delims)
{
    int quoted=0;
    for (;*s;s++) {
        if (*s=='\\' && s[1]) { s++; continue; }
        if (*s=='"') quoted=!quoted;
        else if (!quoted && strchr(delims,*s)) break;
    }
    return s;
}
static char *
take(char **rest,const char *delims)
{
    char *s=*rest;
    if (!s) return NULL;
    char *e=scan(s,delims);
    *rest=*e ? e+1 : NULL;
    *e=0;
    return trim(s);
}
static int
contains_word(const char *list,const char *word)
{
    size_t n=strlen(word);
    if (!n) return 0;
    for (const char *p=list; *p;) {
        size_t k=strcspn(p,", ");
        if (k==n && !strncmp(p,word,n)) return 1;
        p+=k;
        if (*p) ++p;
    }
    return 0;
}
static int
alias_name(const char *s)
{
    return *s>='A' && *s<='Z' && !s[strspn(s,"ABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789")] && !same(s,"ALL");
}
enum { USER, HOST, RUNAS, SUDO_COMMAND_KIND, GROUP, GLOBAL };
static const char *const kinds[]={"User_Alias","Host_Alias","Runas_Alias","Cmnd_Alias"};
typedef struct { const char *file; int line,col; } Location;
typedef struct Alias {
    struct Alias *next;
    char *name,*members;
    int kind,active,used;
    Location loc;
} Alias;
typedef struct Spec {
    struct Spec *next;
    char *users,*groups,*tags,*commands;
    int explicit_runas;
    char *cwd,*timeout;
} Spec;
typedef struct Rule {
    struct Rule *next;
    char *users,*hosts;
    Spec *spec;
    char *comment;
    Location loc;
    int continuation;
} Rule;
typedef struct Setting {
    struct Setting *next;
    int kind;
    char *binding,*options;
    Location loc;
} Setting;
typedef struct {
    Rule *rules,*last;
    Setting *settings,*tail;
    Alias *aliases;
    const char *files[256];
    const char *error_file;
    int from_dir[256];
    int nfiles,errors;
    size_t bytes;
    Location loc;
    char *line,*original;
} Policy;
static Policy pol;
static const char *(*policy_source)(const char *);

static Alias *
lookup_alias(int kind,const char *name)
{
    if (kind==GROUP) kind=RUNAS;
    for (Alias *a=pol.aliases;a;a=a->next)
        if (a->kind==kind && same(a->name,name)) return a;
    return NULL;
}

static void
syntax(char *where,const char *message)
{
    if (!pol.errors) pol.error_file=pol.loc.file;
    pol.errors++;
    if (quiet) return;
    size_t offset=where-pol.line, len=strlen(pol.original);
    if (offset>len) offset=len;
    while (offset<len && ba_policy_ascii_isspace(pol.original[offset])) offset++;
    size_t width=strcspn(pol.original+offset," \t,=():!");
    if (offset<len && pol.original[offset]=='\\' && offset+1==len) width=2;
    fprintf(stderr,"%s:%d:%zu: %s\n%s\n",pol.loc.file,pol.loc.line,offset+1,
            message?message:"syntax error",pol.original);
    for (size_t i=0;i<offset;i++) fputc(pol.original[i]=='\t'?'\t':' ',stderr);
    fputc('^',stderr);
    for (size_t i=1;i<width;i++) fputc('~',stderr);
    fputc('\n',stderr);
}

/* Compact a list in place, retaining whitespace in command arguments. */
static char *
compact_list(char *s)
{
    char *start=s,*out=s,*item;
    while ((item=take(&s,","))) {
        size_t n=strlen(item);
        if (out!=start) *out++=',';
        memmove(out,item,n);
        out+=n;
    }
    *out=0;
    return start;
}

static const char *const tag_names[]={
    "NOPASSWD","PASSWD","NOEXEC","EXEC","SETENV","NOSETENV","LOG_INPUT","NOLOG_INPUT",
    "LOG_OUTPUT","NOLOG_OUTPUT","FOLLOW","NOFOLLOW","MAIL","NOMAIL","INTERCEPT","NOINTERCEPT",NULL
};
static const char *const tag_opts[]={
    "!authenticate","authenticate","noexec","!noexec","setenv","!setenv","log_input","!log_input",
    "log_output","!log_output","sudoedit_follow","!sudoedit_follow","mail_all_cmnds","!mail_all_cmnds","intercept","!intercept"
};
static int
command_ok(char *s)
{
    char *p=skipws(s+strspn(s,"!"));
    if (*p=='/') {
        char *end=scan(p," \t");
        if (end-p>=9 && !strncmp(end-9,"/sudoedit",9)) {
            if (strict) { syntax(p,"sudoedit should not be specified with a path"); return 0; }
            memmove(p,end-8,strlen(end-8)+1);
        }
        char *eq=scan(p,"=");
        if (*eq && eq>p && ba_policy_ascii_isspace(eq[-1])) { syntax(eq,NULL); return 0; }
        return 1;
    }
    if (*p=='^' || (!strncmp(p,"sudoedit",8) && (!p[8] || ba_policy_ascii_isspace(p[8])))) return 1;
    if (!*p) { syntax(p,NULL); return 0; }
    if (!strncmp(p,"sha",3) && strchr(p,':')) {
        char *end=scan(p," \t");
        if (*end && *skipws(end)=='/') return 1;
    }
    if (alias_name(p) || same(p,"ALL")) return 1;
    if (*p>='A' && *p<='Z') {
        char *next=skipws(scan(p," \t"));
        syntax(*next=='/'?p+strlen(p):next,NULL);
    }
    else syntax(p,"expected a fully-qualified path name");
    return 0;
}

static Spec *
parse_commands(char *s)
{
    Spec *head=NULL,*last=NULL;
    char *users="",*groups="",*tags="",*part;
    int flags[8]={0};
    char *cwd=NULL,*timeout=NULL;
    while (s) {
        part=skipws(s);
        char *after_runas=(*part=='(')?strchr(part,')'):NULL;
        char *end=scan(after_runas?after_runas:part,",");
        s=*end?end+1:NULL;
        *end=0;
        trim(part);
        int new_spec=*part=='(',explicit_runas=new_spec;
        if (new_spec) {
            char *end=strchr(part,')');
            if (!end) {
                char *next=skipws(scan(skipws(part+1)," \t"));
                syntax(*next=='/'?part+strlen(part):next,NULL);
                return NULL;
            }
            if (end>part+1 && end[-1]==',') { syntax(end,NULL); return NULL; }
            *end=0;
            char *run=part+1;
            users=compact_list(take(&run,":"));
            if (run && strchr(run,':')) { syntax(strchr(run,':'),NULL); return NULL; }
            groups=run?compact_list(trim(run)):"";
            part=skipws(end+1);
        }
        for (;;) {
            if (!strncmp(part,"CWD=",4) || !strncmp(part,"TIMEOUT=",8)) {
                int is_cwd=part[0]=='C';
                char *value=part+(is_cwd?4:8);
                char *stop=scan(value," \t");
                if (stop==value || !*stop) { syntax(stop,NULL); return NULL; }
                *stop=0;
                if (is_cwd) cwd=value;
                else {
                    if (value[strspn(value,"0123456789")]) { syntax(value,"invalid timeout value"); return NULL; }
                    timeout=value;
                }
                new_spec=1;
                part=skipws(stop+1);
                continue;
            }
            char *colon=scan(part,":");
            if (!*colon) break;
            int i=0;
            while (tag_names[i] && (strlen(tag_names[i])!=(size_t)(colon-part) ||
                   strncmp(part,tag_names[i],colon-part))) i++;
            if (!tag_names[i]) break;
            flags[i/2]=i+1;
            tags="";
            for (int j=0;j<8;j++) if (flags[j])
                tags=format_text("%s%s%s",tags,*tags?",":"",tag_names[flags[j]-1]);
            part=skipws(colon+1);
        }
        if (!command_ok(part)) return NULL;
        if (last && !new_spec && same(last->users,users) && same(last->groups,groups) && same(last->tags,tags)) {
            last->commands=format_text("%s,%s",last->commands,part);
        } else {
            Spec *spec=reserve_bytes(sizeof *spec);
            *spec=(Spec){NULL,users,groups,tags,part,explicit_runas,cwd,timeout};
            if (last) last->next=spec; else head=spec;
            last=spec;
        }
    }
    return head;
}

static char *list_end(char *s);

static void
parse_alias(char *s,int kind)
{
    char *name=skipws(s),*eq=scan(name,"= \t");
    pol.loc.col=name-pol.line+1;
    char *value=skipws(eq);
    if (*value!='=') { syntax(value,NULL); return; }
    *eq=0;
    if (!alias_name(name)) {
        syntax(name,same(name,"ALL")?"syntax error, reserved word ALL used as an alias name":NULL);
        return;
    }
    value=trim(value+1);
    if (!*value || value[strlen(value)-1]==',') { syntax(value+strlen(value),NULL); return; }
    Alias *old=lookup_alias(kind,name);
    if (old) {
        syntax(value+strlen(value),format_text("duplicate %s \"%s\", previously defined at %s:%d:%d",
            kinds[kind],name,old->loc.file,old->loc.line,old->loc.col));
        return;
    }
    if (kind!=SUDO_COMMAND_KIND) {
        char *end=list_end(value);
        if (*end) { syntax(skipws(end),NULL); return; }
    }
    if (kind==SUDO_COMMAND_KIND) {
        char *p=value,*cmd;
        while ((cmd=take(&p,","))) {
            if (!command_ok(cmd)) return;
            if (p) p[-1]=',';
        }
    }
    Alias **at=&pol.aliases;
    while (*at && strcmp((*at)->name,name)<0) at=&(*at)->next;
    Alias *a=reserve_bytes(sizeof *a);
    *a=(Alias){*at,name,compact_list(value),kind,0,0,pol.loc};
    *at=a;
}

static const char boolean_defaults[]=
    "always_query_group_plugin always_set_home authenticate case_insensitive_group "
    "case_insensitive_user closefrom_override compress_io exec_background env_editor "
    "env_reset fast_glob log_passwords fqdn ignore_audit_errors ignore_dot "
    "ignore_iolog_errors ignore_logfile_errors ignore_local_sudoers "
    "ignore_unknown_defaults insults log_allowed log_denied log_exit_status log_host "
    "log_input log_output log_server_keepalive log_server_verify log_stderr log_stdin "
    "log_stdout log_subcmds log_ttyin log_ttyout log_year long_otp_prompt mail_all_cmnds "
    "mail_always mail_badpass mail_no_host mail_no_perms mail_no_user match_group_by_gid "
    "intercept intercept_allow_setid intercept_authenticate intercept_verify "
    "netgroup_tuple noexec noninteractive_auth pam_acct_mgmt pam_rhost pam_ruser "
    "pam_session pam_setcred pam_silent passprompt_override path_info preserve_groups "
    "pwfeedback requiretty root_sudo rootpw runas_allow_unknown_id runas_check_shell "
    "runaspw selinux set_home set_logname set_utmp setenv shell_noargs stay_setuid "
    "sudoedit_checkdir sudoedit_follow syslog_pid targetpw tty_tickets umask_override "
    "use_netgroups use_pty user_command_timeouts utmp_runas visiblepw iolog_compress "
    "iolog_flush";
static const char value_defaults[]=
    "closefrom command_timeout log_server_timeout maxseq passwd_tries syslog_maxlen "
    "loglinelen passwd_timeout timestamp_timeout umask apparmor_profile cmddenial_message "
    "authfail_message badpass_message editor intercept_type iolog_dir iolog_file "
    "iolog_flush iolog_group iolog_mode iolog_user lecture_status_dir log_server_cabundle "
    "log_server_peer_cert log_server_peer_key mailsub noexec_file pam_askpass_service "
    "pam_login_service pam_service passprompt role runas_default sudoers_locale "
    "timestamp_type timestampdir timestampowner type admin_flag env_file exempt_group "
    "fdexec group_plugin lecture lecture_file listpw log_format logfile mailerflags "
    "mailerpath mailfrom mailto rlimit_as rlimit_core rlimit_cpu rlimit_data rlimit_fsize "
    "rlimit_locks rlimit_memlock rlimit_nofile rlimit_nproc rlimit_rss rlimit_stack "
    "restricted_env_file runchroot runcwd secure_path syslog syslog_badpri syslog_goodpri "
    "verifypw env_check env_delete env_keep log_servers passprompt_regex";
static const char required_defaults[]=
    "closefrom command_timeout log_server_timeout maxseq passwd_tries syslog_maxlen "
    "apparmor_profile cmddenial_message authfail_message badpass_message editor "
    "intercept_type iolog_dir iolog_file iolog_flush iolog_group iolog_mode iolog_user "
    "lecture_status_dir log_server_cabundle log_server_peer_cert log_server_peer_key "
    "mailsub noexec_file pam_askpass_service pam_login_service pam_service passprompt role"
    " runas_default sudoers_locale timestamp_type timestampdir timestampowner type";
static void
parse_defaults(char *p)
{
    int kind=GLOBAL;
    char *binding="";
    if (*p && strchr(":@>!",*p)) {
        const char *prefixes=":@>!";
        kind=strchr(prefixes,*p)-prefixes;
        p++;
        binding=take(&p," \t");
        if (!p) { syntax(binding+strlen(binding),NULL); return; }
    }
    p=skipws(p);
    char *options=p,*out=p,*item;
    if (!*p) { syntax(p,NULL); return; }
    while ((item=take(&p,","))) {
        char *eq=scan(item,"="),*value=NULL;
        char op=0;
        if (*eq) {
            if (eq>item && (eq[-1]=='+' || eq[-1]=='-')) { op=eq[-1]; eq[-1]=0; }
            *eq=0;
            value=trim(eq+1);
            if (!*value) { syntax(value,NULL); return; }
        }
        trim(item);
        char *name=item+(*item=='!');
        if (!*name || *scan(name," \t")) { syntax(skipws(scan(name," \t")),NULL); return; }
        char *at=value?value:(*item=='!'?name:item+strlen(item));
        if (value && *value=='"') at+=strlen(value)-1;
        pol.loc.col=at-pol.line+1;
        const char *err=NULL;
        if (contains_word(boolean_defaults,name)) {
            if (value) err=format_text("option \"%s\" does not take a value",name);
        } else if (!contains_word(value_defaults,name))
            err=format_text("unknown defaults entry \"%s\"",name);
        else if (!value && (*item!='!' || contains_word(required_defaults,name))) err=format_text("no value specified for \"%s\"",name);
        else if (value && ((contains_word("passwd_tries closefrom syslog_maxlen",name)
                 && value[strspn(value,"0123456789")]) ||
                 (contains_word("passwd_timeout timestamp_timeout",name) && value[strspn(value,"-0123456789.")]) ||
                 (same(name,"lecture") && !contains_word("always once never",value))))
            err=format_text("value \"%s\" is invalid for option \"%s\"",value,name);
        if (checking && err) {
            if (!quiet) fprintf(stderr,"%s:%d:%d: %s\n",pol.loc.file,pol.loc.line,pol.loc.col,err);
            pol.errors++;
        }
        if (out!=options) *out++=',';
        size_t n=strlen(item);
        memmove(out,item,n); out+=n;
        if (value) {
            if (op) *out++=op;
            *out++='=';
            n=strlen(value); memmove(out,value,n); out+=n;
        }
    }
    *out=0;
    Setting *d=reserve_bytes(sizeof *d);
    *d=(Setting){NULL,kind,binding,options,pol.loc};
    if (pol.tail) pol.tail->next=d; else pol.settings=d;
    pol.tail=d;
}

static void read_policy(const char *,FILE *,int);

static void
include_policy(char *p,int depth)
{
    int dir=!strncmp(p+1,"includedir",10);
    p=skipws(p+(dir?11:8));
    if (!*p) { syntax(p,NULL); return; }
    if (*p=='"' && strlen(p)>1 && p[strlen(p)-1]=='"') { p[strlen(p)-1]=0; p++; }
    const char *slash=strrchr(pol.loc.file,'/');
    if (*p!='/' && slash) p=format_text("%.*s%s",(int)(slash-pol.loc.file+1),pol.loc.file,p);
    if (!dir) { read_policy(p,NULL,depth+1); return; }
    DIR *d=opendir(p);
    if (!d) {
        if (errno!=ENOENT) {
            if (!quiet) fprintf(stderr,"%s: %s: %s\n",program,p,strerror(errno));
            pol.errors++;
        }
        return;
    }
    char *names[256];
    int count=0;
    struct dirent *ent;
    while ((ent=readdir(d))) {
        char *name=ent->d_name;
        if (strchr(name,'.') || name[strlen(name)-1]=='~') continue;
        if (count==256) { pol.errors++; break; }
        int i=count++;
        while (i && strcmp(names[i-1],name)>0) { names[i]=names[i-1]; i--; }
        names[i]=copystr(name);
    }
    closedir(d);
    for (int i=0;i<count;i++) {
        int pos=pol.nfiles;
        read_policy(format_text("%s/%s",p,names[i]),NULL,depth+1);
        if (pol.nfiles>pos) pol.from_dir[pos]=1;
    }
}

/* A blank separates two lists except on either side of a comma. */
static char *
list_end(char *s)
{
    for (;;) {
        char *e=scan(s," \t=,");
        char *next=skipws(e);
        if (*next!=',') return e;
        s=skipws(next+1);
    }
}
static void
parse_line(const char *file,int line,char *text,int depth)
{
    pol.original=text;
    pol.line=copystr(text);
    pol.loc=(Location){file,line,(int)strlen(text)+1};
    char *s=trim(pol.line);
    if (ba_policy_include_directive(s)) { include_policy(s,depth); return; }
    for (char *hash=scan(s,"#"); *hash; hash=scan(hash+1,"#")) {
        if (!ba_policy_ascii_isdigit(hash[1])) { pol.loc.col=hash-pol.line+1; *hash=0; break; }
    }
    trim(s);
    if (!*s) return;
    int quoted=0;
    for (char *q=s;*q;q++) {
        if (*q=='\\' && q[1]) ++q;
        else if (*q=='"') quoted=!quoted;
    }
    if (quoted) { syntax(s+strlen(s),"unexpected line break in string"); return; }
    for (int k=0;k<4;k++) {
        size_t n=strlen(kinds[k]);
        if (!strncmp(s,kinds[k],n) && ba_policy_ascii_isspace(s[n])) {
            char *a=s+n;
            while (a) {
                char *next=scan(a,":");
                if (*next && *skipws(next+1)>='A' && *skipws(next+1)<='Z') *next++=0;
                else next=NULL;
                parse_alias(a,k);
                a=next;
            }
            return;
        }
    }
    if (!strncmp(s,"Defaults",8) && (!s[8] || strchr(" \t:@>!",s[8]))) {
        parse_defaults(s+8);
        return;
    }
    char *uend=list_end(s);
    if (!*uend || *uend=='=' || uend==s) { syntax(uend,NULL); return; }
    char *hosts=skipws(uend);
    *uend=0;
    char *users=compact_list(s);
    int continuation=0;
    while (hosts) {
        char *hend=list_end(hosts),*eq=skipws(hend);
        if (*eq!='=' || hosts==hend) { syntax(eq,NULL); return; }
        *hend=0;
        char *commands=skipws(eq+1),*next=NULL;
        /* Colons in Runas pairs, digests and tags are not privilege separators. */
        for (char *c=scan(commands,":");*c;c=scan(c+1,":")) {
            char *start=c;
            while (start>commands && !strchr(" \t,()",start[-1])) start--;
            int tag=0;
            for (int i=0;tag_names[i];i++)
                if ((size_t)(c-start)==strlen(tag_names[i]) && !strncmp(start,tag_names[i],c-start)) tag=1;
            if (tag || (start>commands && start[-1]=='(') || !strncmp(start,"sha",3)) continue;
            if (strchr(c+1,')') && (!strchr(c+1,'(') || strchr(c+1,')')<strchr(c+1,'('))) continue;
            *c=0;
            next=skipws(c+1);
            break;
        }
        Spec *spec=parse_commands(commands);
        if (!spec) return;
        Rule *r=reserve_bytes(sizeof *r);
        *r=(Rule){NULL,users,compact_list(hosts),spec,NULL,pol.loc,continuation};
        if (pol.last) pol.last->next=r; else pol.rules=r;
        pol.last=r;
        continuation=1;
        hosts=next;
    }
}

static void
read_policy(const char *path,FILE *stream,int depth)
{
    if (depth>32 || pol.nfiles==256) {
        if (!quiet) fprintf(stderr,"%s: %s: too many levels of includes\n",program,path);
        pol.errors++;
        return;
    }
    const char *source=policy_source?policy_source(path):path;
    FILE *f=stream;
    if (trusted_policy) {
        /* A file that others than root can change is left out. */
        int fd=open(source,O_RDONLY|O_CLOEXEC|O_NONBLOCK);
        struct stat st;
        if (fd<0 || fstat(fd,&st)<0)
            fprintf(stderr,"%s: unable to open %s: %s\n",program,path,strerror(errno));
        else if (!S_ISREG(st.st_mode))
            fprintf(stderr,"%s: %s is not a regular file\n",program,path);
        else if (st.st_uid)
            fprintf(stderr,"%s: %s is owned by uid %u, should be 0\n",program,path,(unsigned)st.st_uid);
        else if (st.st_mode&S_IWOTH)
            fprintf(stderr,"%s: %s is world writable\n",program,path);
        else if ((st.st_mode&S_IWGRP) && st.st_gid)
            fprintf(stderr,"%s: %s is owned by gid %u, should be 0\n",program,path,(unsigned)st.st_gid);
        else
            f=fdopen(fd,"r");
        if (!f) {
            if (fd>=0) close(fd);
            pol.errors++;
            return;
        }
    } else if (!f) f=fopen(source,"r");
    if (!f) {
        if (!quiet) fprintf(stderr,"%s: %s%s: %s\n",program,depth?"":"unable to open ",path,strerror(errno));
        pol.errors++;
        return;
    }
    pol.files[pol.nfiles++]=path;
    char *buf=reserve_bytes(65537);
    int line=1,ch,continued=0;
    size_t n=0;
    while ((ch=getc(f))!=EOF) {
        if (++pol.bytes>4*1024*1024 || n>=65536 || !ch) {
            if (!quiet) fprintf(stderr,"%s:%d: invalid or oversized input\n",path,line);
            pol.errors++;
            n=0;
            break;
        }
        continued=0;
        if (ch!='\n') { buf[n++]=ch; continue; }
        if (n && buf[n-1]=='\r') --n;
        if (n && buf[n-1]=='\\') { --n; line++; continued=1; continue; }
        if (n) parse_line(path,line,span(buf,n),depth);
        n=0; line++;
    }
    if (continued) {
        buf[n]='\\';
        pol.line=pol.original=span(buf,n+1);
        pol.loc=(Location){path,line,(int)n+1};
        syntax(pol.line+n,NULL);
    } else if (n) parse_line(path,line,span(buf,n),depth);
    if (ferror(f)) {
        if (!quiet) fprintf(stderr,"%s: %s: %s\n",program,path,strerror(errno));
        pol.errors++;
    }
    free(buf); allocated-=65537;
    if (!stream) fclose(f);
}

static void
visit_members(int kind,char *list,Location loc,int depth)
{
    char *rest=copystr(list),*name;
    while ((name=take(&rest,","))) {
        if (*name=='!') name++;
        if (!alias_name(name)) continue;
        Alias *a=lookup_alias(kind,name);
        if (!a || a->active || depth>64) {
            if (checking && !quiet) fprintf(stderr,"%s:%d:%d: %s%s \"%s\"%s\n",
                loc.file,loc.line,loc.col,a?"cycle in ":"",kinds[kind],name,
                a?"":" referenced but not defined");
            if (strict) pol.errors++;
        } else if (!a->used) {
            a->active=a->used=1;
            visit_members(kind,a->members,a->loc,depth+1);
            a->active=0;
        }
    }
}
static void
check_aliases(void)
{
    if (pol.errors) return;
    for (Setting *d=pol.settings;d;d=d->next)
        if (d->kind!=GLOBAL) visit_members(d->kind,d->binding,d->loc,0);
    for (Rule *r=pol.rules;r;r=r->next) {
        visit_members(USER,r->users,r->loc,0);
        visit_members(HOST,r->hosts,r->loc,0);
        for (Spec *s=r->spec;s;s=s->next) {
            visit_members(RUNAS,s->users,r->loc,0);
            visit_members(RUNAS,s->groups,r->loc,0);
            visit_members(SUDO_COMMAND_KIND,s->commands,r->loc,0);
        }
    }
    if (checking && !quiet)
        for (Alias *a=pol.aliases;a;a=a->next) if (!a->used)
            fprintf(stderr,"Warning: %s:%d:%d: unused %s \"%s\"\n",a->loc.file,a->loc.line,a->loc.col,kinds[a->kind],a->name);
}

static char *
spec_options(Spec *s,int json)
{
    char *out="";
    if (json && s->cwd) out=format_text("runcwd=%s",s->cwd);
    if (s->timeout) out=format_text("%s%scommand_timeout=%s",out,*out?",":"",s->timeout);
    if (!json && s->cwd) out=format_text("%s%sruncwd=%s",out,*out?",":"",s->cwd);
    for (int i=0;tag_names[i];i++)
        if (contains_word(s->tags,tag_names[i]) ||
            (json && i==4 && contains_word(s->commands,"ALL") && !contains_word(s->tags,"NOSETENV")))
            out=format_text("%s%s%s",out,*out?",":"",tag_opts[i]);
    return out;
}
static char *
unquote_value(char *p)
{
    if (*p=='"' && strlen(p)>1 && p[strlen(p)-1]=='"') { p[strlen(p)-1]=0; p++; }
    char *out=p;
    for (char *s=p;*s;s++) {
        if (*s=='\\' && s[1]) ++s;
        *out++=*s;
    }
    *out=0;
    return p;
}
static char *
option_parts(char *item,const char **op)
{
    char *eq=strchr(item,'=');
    *op="=";
    if (!eq) return *item=='!'?"false":"true";
    if (eq>item && (eq[-1]=='+' || eq[-1]=='-')) {
        *op=eq[-1]=='+'?"+=":"-=";
        eq[-1]=0;
    }
    *eq=0;
    return unquote_value(eq+1);
}
#endif
