/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"
#include "sudoers-json.h"
#include <fnmatch.h>
#include <limits.h>
#include <pwd.h>
#include <grp.h>

static const char usage_line[]=
    "usage: cvtsudoers [-ehMpV] [-b dn] [-c conf_file ] [-d deftypes] [-f output_format] "
    "[-i input_format] [-I increment] [-m filter] [-o output_file] [-O start_point] "
    "[-P padding] [-s sections] [input_file]";
static const char *const defnames[]={"user","host","runas","command","","global"};
static const char *base,*output,*format="ldif",*input="sudoers",*passwd_file,*group_file;
static unsigned long order=1,increment=1,padding;
static int expand,prune,local_match,suppress[3],deftypes[6],limited,filtered;
static char *filters[4];

static void
usage(void)
{
    fprintf(stderr,"%s\n",usage_line);
    finish(1);
}

static char *
append_member(char *list,char *item)
{
    return list && *list?format_text("%s,%s",list,item):item;
}

static void
make_filter(const char *arg)
{
    char *p=copystr(arg),*expr;
    while ((expr=take(&p,","))) {
        char *name=take(&expr,"=");
        int k=same(name,"user") || same(name,"group")?USER:same(name,"host")?HOST:
            same(name,"cmd") || same(name,"cmnd")?SUDO_COMMAND_KIND:-1;
        if (k<0 || !expr || !*trim(expr)) {
            fprintf(stderr,"cvtsudoers: invalid filter: %s\n",name);
            usage();
        }
        filters[k]=append_member(filters[k],same(name,"group")?format_text("%%%s",trim(expr)):trim(expr));
    }
    filtered=1;
}

static void
select_types(const char *arg,int defaults)
{
    char *p=copystr(arg),*name;
    while ((name=take(&p,","))) {
        if (defaults) {
            limited=1;
            if (same(name,"all")) {
                for (int i=0;i<6;i++) deftypes[i]=1;
                continue;
            }
            int i=0;
            while (i<6 && (!*name || !same(name,defnames[i]))) i++;
            if (i<6) { deftypes[i]=1; continue; }
        } else {
            if (same(name,"defaults")) { suppress[0]=1; continue; }
            if (same(name,"aliases")) { suppress[1]=1; continue; }
            if (same(name,"privileges") || same(name,"privs")) { suppress[2]=1; continue; }
        }
        fprintf(stderr,"cvtsudoers: invalid %s type: %s\n",defaults?"defaults":"suppression",name);
        usage();
    }
}

static unsigned long
order_number(const char *s,const char *label,int min)
{
    char *end;
    errno=0;
    long n=strtol(s,&end,10);
    if (!*s || *end || errno || n<min || n>2147483647L) {
        fprintf(stderr,"cvtsudoers: %s: %s: %s\n",label,s,
                !*s || *end?"invalid value":n<min?"value too small":"value too large");
        usage();
    }
    return n;
}

static int
local_user(char *name,char *member)
{
    FILE *f=passwd_file?fopen(passwd_file,"r"):NULL;
    if (passwd_file && !f) return 0;
    struct passwd *pw=NULL;
    if (f) {
        while ((pw=fgetpwent(f)) && !same(pw->pw_name,name)) {}
        fclose(f);
    } else pw=getpwnam(name);
    if (!pw) return 0;
    if (*member!='%') return same(name,member) || same(member,"ALL");
    gid_t gid=pw->pw_gid;
    f=group_file?fopen(group_file,"r"):NULL;
    if (group_file && !f) return 0;
    struct group *gr=NULL;
    if (f) {
        while ((gr=fgetgrent(f)) && !same(gr->gr_name,member+1)) {}
        fclose(f);
    } else gr=getgrnam(member+1);
    if (!gr) return 0;
    if (gid==gr->gr_gid) return 1;
    for (char **m=gr->gr_mem;*m;m++) if (same(name,*m)) return 1;
    return 0;
}

static char *
expand_list(int kind,char *list,int depth)
{
    if (depth>64) finish(1);
    char *rest=copystr(list),*item,*out="";
    while ((item=take(&rest,","))) {
        int neg=*item=='!';
        Alias *a=lookup_alias(kind,item+neg);
        if (a) {
            if (a->active) {
                fprintf(stderr,"cvtsudoers: cycle in %s \"%s\"\n",kinds[a->kind],a->name);
                finish(1);
            }
            a->active=1;
            char *members=expand_list(kind,a->members,depth+1),*m;
            a->active=0;
            while ((m=take(&members,","))) {
                if (neg) m=*m=='!'?m+1:format_text("!%s",m);
                out=append_member(out,m);
            }
        } else out=append_member(out,item);
    }
    return out;
}

/* CSV formats an expanded alias as a nested member list. */
static char *
expanded_field(int kind,char *list)
{
    if (strcasecmp(format,"csv") || !strchr(list,',')) return expand_list(kind,list,0);
    char *p=copystr(list),*item,*out="";
    while ((item=take(&p,","))) {
        char *v=expand_list(kind,item,0);
        if (strchr(v,',')) v=format_text("\"%s\"",v);
        out=append_member(out,v);
    }
    return out;
}

static int
member_match(int kind,char *member,char *wanted)
{
    if (kind==USER && local_match && *wanted!='%') return local_user(wanted,member);
    if (same(member,"ALL")) return 1;
    if (kind==HOST) return !fnmatch(member,wanted,FNM_CASEFOLD);
    if (kind==SUDO_COMMAND_KIND && !strchr(wanted,' ')) member=span(member,strcspn(member," \t"));
    return !fnmatch(member,wanted,0);
}

static int
matches(int kind,char **list)
{
    if (!filters[kind]) return 1;
    char *p=copystr(*list),*item,*kept="";
    while ((item=take(&p,","))) {
        char *expanded=expand_list(kind,item,0),*m;
        int matched=alias_name(item) && contains_word(filters[kind],item);
        while ((m=take(&expanded,","))) {
            char *f=copystr(filters[kind]),*wanted;
            while ((wanted=take(&f,",")))
                if (member_match(kind,m+(*m=='!'),wanted)) matched=*m!='!';
        }
        if (matched) kept=append_member(kept,item);
    }
    if (prune) *list=kept;
    return *kept!=0;
}

static void
filter_policy(void)
{
    if (suppress[0]) pol.settings=NULL;
    if (suppress[2]) pol.rules=NULL;
    for (Setting **ptr=&pol.settings;*ptr;) {
        Setting *d=*ptr;
        if ((limited && !deftypes[d->kind]) || (d->kind!=GLOBAL && !matches(d->kind,&d->binding)))
            *ptr=d->next;
        else ptr=&d->next;
    }
    for (Rule **ptr=&pol.rules;*ptr;) {
        Rule *r=*ptr;
        int keep=matches(USER,&r->users) && matches(HOST,&r->hosts);
        int any=0;
        for (Spec **q=&r->spec;*q;) {
            Spec *s=*q;
            int match=matches(SUDO_COMMAND_KIND,&s->commands);
            any|=match;
            if (prune && !match) *q=s->next;
            else q=&s->next;
        }
        if (!keep || !any) *ptr=r->next;
        else ptr=&r->next;
    }
    if (filtered) {
        check_aliases();
        for (Alias **a=&pol.aliases;*a;) {
            if (!(*a)->used) *a=(*a)->next;
            else a=&(*a)->next;
        }
    }
    if (expand && strcasecmp(format,"ldif")) {
        for (Setting *d=pol.settings;d;d=d->next)
            if (*d->binding) d->binding=expand_list(d->kind,d->binding,0);
        for (Rule *r=pol.rules;r;r=r->next) {
            r->users=expanded_field(USER,r->users);
            r->hosts=expanded_field(HOST,r->hosts);
            for (Spec *s=r->spec;s;s=s->next) {
                s->users=expanded_field(RUNAS,s->users);
                s->groups=expanded_field(RUNAS,s->groups);
                s->commands=expanded_field(SUDO_COMMAND_KIND,s->commands);
            }
        }
        pol.aliases=NULL;
    }
    if (suppress[1] && strcasecmp(format,"ldif")) pol.aliases=NULL;
}

static void
print_list(FILE *stream,char *list)
{
    char *p=copystr(list),*item;
    while ((item=take(&p,","))) fprintf(stream,"%s%s",item,p?", ":"");
}
static void
print_default(Setting *d)
{
    printf("Defaults");
    if (*d->binding) printf("%c%s",":@>!"[d->kind],d->binding);
    char *p=copystr(d->options),*item;
    while ((item=take(&p,","))) {
        putchar(' ');
        if (!strchr(item,'=')) printf("%s",item);
        else {
            const char *op;
            char *val=option_parts(item,&op);
            printf("%s%s",item,op);
            int quote=!*val || strpbrk(val," \t")!=NULL;
            if (quote) putchar('"');
            for (;*val;val++) {
                if (strchr(quote?"\\\"":"\\\":,=#",*val)) putchar('\\');
                putchar(*val);
            }
            if (quote) putchar('"');
        }
        if (p) putchar(',');
    }
    putchar('\n');
}

static void
write_sudoers(void)
{
    for (Setting *d=pol.settings;d;d=d->next) print_default(d);
    if (pol.settings && pol.aliases) putchar('\n');
    for (Alias *a=pol.aliases;a;a=a->next) {
        printf("%s %s = ",kinds[a->kind],a->name);
        print_list(stdout,a->members); putchar('\n');
    }
    for (Rule *r=pol.rules;r;r=r->next) {
        if (!r->continuation && (pol.settings || pol.aliases || r!=pol.rules)) putchar('\n');
        if (r->comment) printf("# sudoRole %s\n",r->comment);
        char *line=NULL;
        size_t len=0;
        FILE *stream=open_memstream(&line,&len);
        if (!stream) finish(1);
        if (r->continuation) fprintf(stream," : ");
        else { print_list(stream,r->users); fputc(' ',stream); }
        print_list(stream,r->hosts);
        fprintf(stream," = ");
        Spec *prev=NULL;
        for (Spec *s=r->spec;s;s=s->next) {
            if (prev) fprintf(stream,", ");
            if (s->explicit_runas || ((*s->users || *s->groups) && (!prev || !same(prev->users,s->users) || !same(prev->groups,s->groups)))) {
                fputc('(',stream); print_list(stream,s->users);
                if (*s->groups) { fprintf(stream," : "); print_list(stream,s->groups); }
                fprintf(stream,") ");
            }
            if (s->cwd && (!prev || s->cwd!=prev->cwd)) fprintf(stream,"CWD=%s ",s->cwd);
            if (s->timeout && (!prev || s->timeout!=prev->timeout)) fprintf(stream,"TIMEOUT=%s ",s->timeout);
            static const int order_tags[]={2,3,0,1,4,5,6,7,8,9,10,11,12,13,14,15};
            for (int j=0;j<16;j++) {
                const char *tag=tag_names[order_tags[j]];
                if (contains_word(s->tags,tag) && (!prev || !contains_word(prev->tags,tag))) fprintf(stream,"%s: ",tag);
            }
            for (char *q=s->commands;*q;q++) {
                if (*q=='\\' && q[1]) { fputc(*q++,stream); fputc(*q,stream); continue; }
                if (*q=='=') fputc('\\',stream);
                fputc(*q,stream);
                if (*q==',') fputc(' ',stream);
            }
            prev=s;
        }
        if (fclose(stream)) finish(1);
        char *start=line;
        int width=80;
        while (len>(size_t)width) {
            size_t cut=width-1;
            while (cut && start[cut]!=' ') cut--;
            if (!cut) break;
            printf("%.*s\\\n    ",(int)cut,start);
            start+=cut+1;
            len-=cut+1;
            width=76;
        }
        printf("%s",start);
        free(line);
        if (!r->next || !r->next->continuation) putchar('\n');
    }
}

static void
csv_field(char *s,int force)
{
    int quote=force || strpbrk(s,",\"\n")!=NULL;
    if (quote) putchar('"');
    for (;*s;s++) {
        if (*s=='"' && !expand) putchar('"');
        putchar(*s);
    }
    if (quote) putchar('"');
}
static void
write_csv(void)
{
    if (pol.settings) {
        puts("defaults_type,binding,name,operator,value");
        for (Setting *d=pol.settings;d;d=d->next) {
            char *p=copystr(d->options),*item;
            while ((item=take(&p,","))) {
                const char *op;
                char *value=option_parts(item,&op);
                printf("defaults%s%s,",*d->binding?"_":"",*d->binding?defnames[d->kind]:"");
                csv_field(d->binding,0);
                printf(",%s,%s,",item+(*item=='!'),op);
                csv_field(value,0); putchar('\n');
            }
        }
        putchar('\n');
        if (!expand && !suppress[1]) {
            puts("alias_type,alias_name,members");
            for (Alias *a=pol.aliases;a;a=a->next) {
                printf("%s,%s,",kinds[a->kind],a->name);
                csv_field(a->members,0); putchar('\n');
            }
            putchar('\n');
        }
    }
    if (pol.rules) puts("rule,user,host,runusers,rungroups,options,command");
    for (Rule *r=pol.rules;r;r=r->next) for (Spec *s=r->spec;s;s=s->next) {
        printf("rule,"); csv_field(r->users,0); putchar(',');
        csv_field(r->hosts,0); putchar(',');
        csv_field(s->users,0); putchar(',');
        csv_field(s->groups,0); putchar(',');
        csv_field(spec_options(s,0),1); putchar(',');
        csv_field(s->commands,0); putchar('\n');
    }
}

static void
ldif_values(const char *key,char *list,int kind)
{
    if (!*list) return;
    char *p=kind<0?copystr(list):expand_list(kind,list,0),*item;
    while ((item=take(&p,","))) {
        char *eq=kind<0?strchr(item,'='):NULL;
        if (eq) {
            *eq=0;
            printf("%s: %s=%s\n",key,item,unquote_value(eq+1));
        } else printf("%s: %s\n",key,item);
    }
}

static void
ldif_header(char *cn)
{
    printf("dn: cn=%s,%s\nobjectClass: top\nobjectClass: sudoRole\ncn: %s\n",cn,base,cn);
}
static void
write_ldif(void)
{
    if (!base) {
        fprintf(stderr,"cvtsudoers: the SUDOERS_BASE environment variable is not set and the -b option was not specified.\n");
        finish(1);
    }
    unsigned long scale=1;
    for (unsigned long i=0;i<padding;i++) {
        if (scale>ULONG_MAX/10) finish(1);
        scale*=10;
    }
    if (order>ULONG_MAX/scale) finish(1);
    order*=scale;
    unsigned long first=order;
    int defaults=0;
    for (Setting *d=pol.settings;d;d=d->next) if (*d->binding) {
        printf("# Unable to translate %s:%d:%d:\n# ",d->loc.file,d->loc.line,d->loc.col);
        print_default(d); putchar('\n');
    }
    for (Setting *d=pol.settings;d;d=d->next) if (!*d->binding) {
        if (!defaults++) {
            ldif_header("defaults");
            puts("description: Default sudoOption's go here");
        }
        ldif_values("sudoOption",d->options,-1);
    }
    if (defaults) putchar('\n');
    typedef struct Name { struct Name *next; char *cn; int count; } Name;
    Name *names=NULL;
    for (Rule *r=pol.rules;r;r=r->next) {
        char *cn=span(r->users,strcspn(r->users,","));
        if (*cn=='#') cn=format_text("\\%s",cn);
        Name *name=names;
        while (name && !same(name->cn,cn)) name=name->next;
        if (!name) {
            name=reserve_bytes(sizeof *name);
            *name=(Name){names,cn,0};
            names=name;
        }
        for (Spec *s=r->spec;s;s=s->next) {
            ldif_header(name->count?format_text("%s_%d",cn,name->count):cn);
            name->count++;
            ldif_values("sudoUser",r->users,USER);
            ldif_values("sudoHost",r->hosts,HOST);
            ldif_values("sudoRunAsUser",s->users,RUNAS);
            ldif_values("sudoRunAsGroup",s->groups,RUNAS);
            ldif_values("sudoOption",spec_options(s,0),-1);
            ldif_values("sudoCommand",s->commands,SUDO_COMMAND_KIND);
            if (order) {
                if (padding && order-first>=scale) finish(1);
                printf("sudoOrder: %lu\n",order);
                if (order>ULONG_MAX-increment) finish(1);
                order+=increment;
            }
            putchar('\n');
        }
    }
}

typedef struct {
    char *dn,*cn,*users,*hosts,*runas,*groups,*commands,*options;
    int role;
} LdifEntry;
static void
add_entry(LdifEntry *e,const char *file,int line)
{
    if (!e->dn || !e->role || !e->cn) return;
    if (base && !strstr(e->dn,base)) return;
    if (same(e->cn,"defaults")) {
        if (e->options) parse_line(file,line,format_text("Defaults %s",e->options),0);
        return;
    }
    if (!e->users || !e->hosts || !e->commands) return;
    char *tags="",*item;
    while ((item=take(&e->options,","))) {
        for (int i=0;tag_names[i];i++) if (same(item,tag_opts[i])) tags=append_member(tags,(char *)tag_names[i]);
    }
    Spec *s=reserve_bytes(sizeof *s);
    *s=(Spec){NULL,e->runas?e->runas:"",e->groups?e->groups:"",tags,e->commands,0,NULL,NULL};
    Rule *r=reserve_bytes(sizeof *r);
    *r=(Rule){NULL,e->users,e->hosts,s,e->cn,{file,line,1},0};
    if (pol.last) pol.last->next=r; else pol.rules=r;
    pol.last=r;
}

static void
read_ldif(const char *file,FILE *f)
{
    LdifEntry e={0};
    char line[16384];
    int n=0;
    while (fgets(line,sizeof line,f)) {
        n++;
        if ((pol.bytes+=strlen(line))>4*1024*1024) finish(1);
        char *attr=trim(line);
        if (!*attr) { add_entry(&e,file,n); memset(&e,0,sizeof e); continue; }
        if (*attr=='#') continue;
        char *colon=strchr(attr,':');
        if (!colon || colon[1]==':') {
            fprintf(stderr,"cvtsudoers: invalid LDIF attribute: %s\n",attr);
            finish(1);
        }
        *colon=0;
        char *v=copystr(trim(colon+1));
        if (!strcasecmp(attr,"dn")) e.dn=v;
        else if (!strcasecmp(attr,"cn")) e.cn=v;
        else if (!strcasecmp(attr,"objectClass") && !strcasecmp(v,"sudoRole")) e.role=1;
        else if (!strcasecmp(attr,"sudoUser")) e.users=append_member(e.users,v);
        else if (!strcasecmp(attr,"sudoHost")) e.hosts=append_member(e.hosts,v);
        else if (!strcasecmp(attr,"sudoRunAsUser") || !strcasecmp(attr,"sudoRunAs")) e.runas=append_member(e.runas,v);
        else if (!strcasecmp(attr,"sudoRunAsGroup")) e.groups=append_member(e.groups,v);
        else if (!strcasecmp(attr,"sudoCommand")) e.commands=append_member(e.commands,v);
        else if (!strcasecmp(attr,"sudoOption")) e.options=append_member(e.options,v);
    }
    if (ferror(f)) finish(1);
    add_entry(&e,file,n);
}

static void
read_config(const char *path)
{
    FILE *f=fopen(path,"r");
    if (!f) {
        if (errno!=ENOENT || !same(path,"/etc/cvtsudoers.conf"))
            fprintf(stderr,"cvtsudoers: %s: %s\n",path,strerror(errno));
        return;
    }
    char buf[4096];
    while (fgets(buf,sizeof buf,f)) {
        char *p=trim(buf);
        if (!*p || *p=='#') continue;
        char *key=take(&p,"=");
        if (!p) continue;
        char *v=copystr(trim(p));
        int yes=!strcasecmp(v,"yes") || !strcasecmp(v,"true") || same(v,"1");
        if (same(key,"input_format")) input=v;
        else if (same(key,"output_format")) format=v;
        else if (same(key,"sudoers_base")) base=v;
        else if (same(key,"expand_aliases")) expand=yes;
        else if (same(key,"prune_matches")) prune=yes;
        else if (same(key,"match_local")) local_match=yes;
        else if (same(key,"match")) make_filter(v);
        else if (same(key,"defaults")) select_types(v,1);
        else if (same(key,"suppress")) select_types(v,0);
        else if (same(key,"passwd_file")) passwd_file=v;
        else if (same(key,"group_file")) group_file=v;
        else if (same(key,"order_start")) order=order_number(v,"starting order",0);
        else if (same(key,"order_increment")) increment=order_number(v,"order increment",1);
        else if (same(key,"padding")) padding=order_number(v,"padding",0);
    }
    fclose(f);
}

/* A merge retains the input order within each file. Later files take
   precedence. Only coalesce entries with identical command specifications. */
typedef struct {
    char *host;
    Rule *rules;
    Setting *settings;
    Alias *aliases;
} InputPolicy;

static FILE *warnings;
static void
merge_message(Location loc,const char *fmt,...)
{
    FILE *out=warnings?warnings:stderr;
    if (!warnings) fprintf(out,"cvtsudoers: ");
    fprintf(out,"%s:%d:%d: ",loc.file,loc.line,loc.col);
    va_list ap;
    va_start(ap,fmt);
    vfprintf(out,fmt,ap);
    va_end(ap);
    fputc('\n',out);
}

static void
replace_name(char **list,const char *old,char *name)
{
    if (!strstr(*list,old)) return;
    char *p=copystr(*list),*item,*out="";
    while ((item=take(&p,","))) {
        if (same(item,old)) item=name;
        else if (*item=='!' && same(item+1,old)) item=format_text("!%s",name);
        out=append_member(out,item);
    }
    *list=out;
}

static void
rename_alias(InputPolicy *input_policy,Alias *alias,char *name)
{
    char *old=alias->name;
    int kind=alias->kind;
    for (Alias *a=input_policy->aliases;a;a=a->next)
        if (a->kind==kind) replace_name(&a->members,old,name);
    for (Setting *d=input_policy->settings;d;d=d->next)
        if (d->kind==kind) replace_name(&d->binding,old,name);
    for (Rule *r=input_policy->rules;r;r=r->next) {
        if (kind==USER) replace_name(&r->users,old,name);
        if (kind==HOST) replace_name(&r->hosts,old,name);
        for (Spec *s=r->spec;s;s=s->next) {
            if (kind==SUDO_COMMAND_KIND) replace_name(&s->commands,old,name);
            if (kind==RUNAS) {
                replace_name(&s->users,old,name);
                replace_name(&s->groups,old,name);
            }
        }
    }
    alias->name=name;
}

static int
same_specs(Spec *a,Spec *b)
{
    for (;a && b;a=a->next,b=b->next)
        if (!same(a->users,b->users) || !same(a->groups,b->groups) ||
            !same(a->tags,b->tags) || !same(a->commands,b->commands) ||
            a->explicit_runas!=b->explicit_runas || a->cwd || b->cwd || a->timeout || b->timeout)
            return 0;
    return !a && !b;
}

static int
covers_inputs(char *names,InputPolicy *inputs,int n)
{
    if (same(names,"ALL")) return 1;
    for (int i=0;i<n;i++)
        if (!inputs[i].host || !contains_word(names,inputs[i].host)) return 0;
    return 1;
}

static void
merge_policies(InputPolicy *inputs,int count)
{
    pol=(Policy){0};
    for (int i=0;i<count;i++) {
        InputPolicy *in=&inputs[i];
        for (Alias *a=in->aliases;a;a=a->next) {
            Alias *old=lookup_alias(a->kind,a->name);
            if (old && same(old->members,a->members)) {
                merge_message(a->loc,"removing duplicate alias %s",a->name);
                continue;
            }
            if (old) {
                char *name;
                int suffix=1;
                do name=format_text("%s_%d",a->name,suffix++); while (lookup_alias(a->kind,name));
                merge_message(a->loc,"renaming alias %s to %s",a->name,name);
                rename_alias(in,a,name);
            }
            Alias **at=&pol.aliases;
            while (*at && strcmp((*at)->name,a->name)<0) at=&(*at)->next;
            Alias *copy=reserve_bytes(sizeof *copy);
            *copy=*a; copy->next=*at; *at=copy;
        }
        if (in->host)
            for (Rule *r=in->rules;r;r=r->next) if (same(r->hosts,"ALL")) r->hosts=in->host;
    }
    for (int i=0;i<count;i++) {
        InputPolicy *in=&inputs[i];
        for (Setting *d=in->settings;d;d=d->next) {
            char *name=span(d->options,strcspn(d->options,"=,"));
            if (in->host && d->kind==GLOBAL) {
                d->kind=HOST; d->binding=in->host;
                merge_message(d->loc,"made Defaults \"%s\" specific to host %s",name,in->host);
            }
            Setting *old=pol.settings;
            while (old && (old->kind!=d->kind || !same(old->options,d->options))) old=old->next;
            if (old && d->kind==HOST) {
                old->binding=append_member(old->binding,d->binding);
                if (covers_inputs(old->binding,inputs,count)) {
                    merge_message(d->loc,"converting host list to ALL");
                    old->kind=GLOBAL;
                    old->binding="";
                }
                continue;
            }
            if (d->kind==GLOBAL) {
                int later=0;
                for (int j=i+1;j<count;j++) for (Setting *q=inputs[j].settings;q;q=q->next)
                    if (!inputs[j].host && q->kind==GLOBAL && same(q->options,d->options)) later=1;
                if (later) continue;
                merge_message(d->loc,"unable to make Defaults \"%s\" host-specific",name);
            }
            Setting *copy=reserve_bytes(sizeof *copy);
            *copy=*d; copy->next=NULL;
            if (pol.tail) pol.tail->next=copy; else pol.settings=copy;
            pol.tail=copy;
        }
    }
    for (int i=0;i<count;i++) {
        Rule *reversed=NULL;
        for (Rule *r=inputs[i].rules;r;) {
            Rule *next=r->next;
            r->next=reversed;
            reversed=r;
            r=next;
        }
        while (reversed) {
            Rule *r=reversed,*match=NULL;
            reversed=r->next;
            for (int j=i+1;j<count && !match;j++)
                for (Rule *q=inputs[j].rules;q;q=q->next)
                    if (same(q->users,r->users) && same_specs(q->spec,r->spec)) { match=q; break; }
            if (match) {
                if (same(match->hosts,r->hosts) || same(match->hosts,"ALL"))
                    merge_message(r->loc,"removing userspec overridden by subsequent entries");
                else {
                    merge_message(r->loc,"merging userspec into %s:%d:%d",match->loc.file,match->loc.line,match->loc.col);
                    match->hosts=same(r->hosts,"ALL")?"ALL":append_member(r->hosts,match->hosts);
                }
                continue;
            }
            if (covers_inputs(r->hosts,inputs,count)) {
                merge_message(r->loc,"converting host list to ALL");
                r->hosts="ALL";
            }
            r->next=pol.rules;
            pol.rules=r;
        }
    }
}

static void
convert_main(int argc,char **argv)
{
    (void)argc; (void)argv;
    static const struct bos_longopt opts[]={
        {"base",1,'b'},{"config",1,'c'},{"defaults",1,'d'},{"expand-aliases",0,'e'},
        {"output-format",1,'f'},{"help",0,'h'},{"input-format",1,'i'},{"increment",1,'I'},
        {"logfile",1,'l'},{"match",1,'m'},{"match-local",0,'M'},{"output",1,'o'},
        {"order-start",1,'O'},{"prune-matches",0,'p'},{"padding",1,'P'},{"suppress",1,'s'},
        {"version",0,'V'},{"group-file",1,300},{"passwd-file",1,301},{NULL,0,0}
    };
    program="cvtsudoers";
    base=getenv("SUDOERS_BASE");
    const char *config_path="/etc/cvtsudoers.conf",*log=NULL;
    bos_getopt g;
    int c;
    for (int pass=0;pass<2;pass++) {
        bos_getopt_init(&g,program,"b:c:d:ef:hi:I:l:m:Mo:O:pP:s:V",opts,policy_args);
        g.no_hint=1;
        while ((c=bos_getopt_next(&g))!=-1) {
            const char *v=g.optarg;
            if (c==BOS_OPT_ERROR) usage();
            if (!pass) { if (c=='c') config_path=v; continue; }
            switch (c) {
                case 'h':
                    puts("cvtsudoers - convert and filter sudoers policies\n");
                    puts(usage_line);
                    puts("\n-b, --base=DN   LDAP base\n-c, --config=PATH   Read configuration\n"
                         "-d, --defaults=TYPES   Choose Defaults bindings\n-e, --expand-aliases   Substitute alias members\n"
                         "-f, --output-format=FORMAT   Write sudoers, json, csv or ldif\n-i, --input-format=FORMAT   Read sudoers or ldif\n"
                         "-I, --increment=N   Step between orders\n-l, --logfile=FILE   Save warnings\n-m, --match=FILTER   Select rules\n"
                         "-M, --match-local   Resolve accounts\n-o, --output=FILE   Write to file\n-O, --order-start=N   First LDAP order\n"
                         "-p, --prune-matches   Keep matching members\n-P, --padding=N   Reserve order digits\n"
                         "-s, --suppress=SECTIONS   Skip sections\n-h, --help   Show options\n-V, --version   Show versions");
                    return;
                case 'V': puts("cvtsudoers version 1.9.16p2\ncvtsudoers grammar version 50"); return;
                case 'b': base=v; break;
                case 'd': select_types(v,1); break;
                case 'e': expand=1; break;
                case 'f': format=v; break;
                case 'i': input=v; break;
                case 'I': increment=order_number(v,"order increment",1); break;
                case 'l': log=v; break;
                case 'm': make_filter(v); break;
                case 'M': local_match=1; break;
                case 'o': output=v; break;
                case 'O': order=order_number(v,"starting order",0); break;
                case 'p': prune=1; break;
                case 'P': padding=order_number(v,"padding",0); break;
                case 's': select_types(v,0); break;
                case 300: group_file=v; break;
                case 301: passwd_file=v; break;
            }
        }
        if (!pass) { bos_getopt_free(&g); read_config(config_path); }
    }
    if (strcasecmp(input,"sudoers") && strcasecmp(input,"ldif")) {
        fprintf(stderr,"cvtsudoers: unsupported input format %s\n",input);
        usage();
    }
    if (strcasecmp(format,"sudoers") && strcasecmp(format,"ldif") && strcasecmp(format,"csv") && strcasecmp(format,"json")) {
        fprintf(stderr,"cvtsudoers: unsupported output format %s\n",format);
        usage();
    }
    if (log && !(warnings=fopen(log,"a"))) {
        fprintf(stderr,"cvtsudoers: unable to open %s: %s\n",log,strerror(errno));
        finish(1);
    }
    if (g.noperands>256) finish(1);
    InputPolicy inputs[256]={0};
    for (int i=0;i<g.noperands || !i;i++) {
        const char *file=g.noperands?g.operands[i]:"-";
        const char *colon=strchr(file,':');
        char *host=NULL;
        if (colon) { host=span(file,colon-file); file=colon+1; }
        FILE *f=same(file,"-")?stdin:fopen(file,"r");
        if (!f) {
            fprintf(stderr,"cvtsudoers: unable to open %s: %s\n",file,strerror(errno));
            finish(1);
        }
        if (f==stdin) file="stdin";
        pol=(Policy){.bytes=pol.bytes};
        if (!strcasecmp(input,"ldif")) read_ldif(file,f);
        else read_policy(file,f,0);
        if (f!=stdin) fclose(f);
        if (pol.errors) finish(1);
        inputs[i]=(InputPolicy){host,pol.rules,pol.settings,pol.aliases};
    }
    if (g.noperands>1) merge_policies(inputs,g.noperands);
    if (warnings && fclose(warnings)) finish(1);
    filter_policy();
    if (output && !same(output,"-") && !freopen(output,"w",stdout)) {
        fprintf(stderr,"cvtsudoers: unable to open %s: %s\n",output,strerror(errno));
        _exit(1);
    }
    if (!strcasecmp(format,"json")) write_json();
    else if (!strcasecmp(format,"csv")) write_csv();
    else if (!strcasecmp(format,"sudoers")) write_sudoers();
    else write_ldif();
    finish(0);
}
int cvtsudoers_builtin(WORD_LIST *list) { policy_args=list; return bos_run_apart(list,convert_main); }
char *cvtsudoers_doc[]={"Convert or filter a sudoers policy.",NULL};
struct builtin cvtsudoers_struct={"cvtsudoers",cvtsudoers_builtin,BUILTIN_ENABLED,cvtsudoers_doc,"cvtsudoers [options] [input_file ...]",0};
