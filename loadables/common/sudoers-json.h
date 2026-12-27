/* SPDX-License-Identifier: MIT */
/* JSON export for visudo -x and cvtsudoers. */
#include "sudoers.h"

static void
json_string(const char *s)
{
    putchar('"');
    for (;*s;s++) {
        if (*s=='"' || *s=='\\') putchar('\\');
        if ((unsigned char)*s<32) printf("\\u%04x",(unsigned char)*s);
        else putchar(*s);
    }
    putchar('"');
}
static void
indent_line(int n,int comma)
{
    printf("%s\n%*s",comma?",":"",n,"");
}

static void
json_members(const char *key,char *members,int kind,int n,int comma)
{
    static const char *const normal[]={"username","hostname","username","command","usergroup"};
    static const char *const alias[]={"useralias","hostalias","runasalias","cmndalias","runasalias"};
    indent_line(n,comma);
    json_string(key);
    printf(": [");
    int count=0;
    char *list=copystr(members),*item;
    while ((item=take(&list,","))) {
        int neg=*item=='!',number=0;
        if (neg) ++item;
        const char *type=normal[kind];
        if (alias_name(item) && (kind==SUDO_COMMAND_KIND || lookup_alias(kind,item))) type=alias[kind];
        else if (kind==HOST && strchr(item,'/') && ba_policy_ascii_isdigit(*item)) type="networkaddr";
        else if (kind!=SUDO_COMMAND_KIND && kind!=HOST) {
            if (*item=='%') { type="usergroup"; item++; }
            else if (*item=='+') { type="netgroup"; item++; }
            if (*item=='#' && item[1] && !item[1+strspn(item+1,"0123456789")]) {
                type=same(type,"usergroup")?"usergid":"userid";
                item++; number=1;
            }
        }
        indent_line(n+4,count++);
        putchar('{');
        if (neg) indent_line(n+8,0); else putchar(' ');
        printf("\"%s\": ",type);
        if (number) printf("%lu",strtoul(item,NULL,10));
        else json_string(unquote_value(item));
        if (neg) {
            indent_line(n+8,1);
            printf("\"negated\": true");
            indent_line(n+4,0);
        } else putchar(' ');
        putchar('}');
    }
    indent_line(n,0);
    putchar(']');
}

static void
json_options(char *options,int n,int comma)
{
    indent_line(n,comma);
    printf("\"Options\": [");
    char *p=copystr(options),*item;
    int count=0;
    while ((item=take(&p,","))) {
        int boolean=!strchr(item,'=');
        const char *op;
        char *value=option_parts(item,&op),*name=item+(*item=='!');
        indent_line(n+4,count++);
        if (!boolean && contains_word("env_keep env_check env_delete",name)) {
            putchar('{');
            indent_line(n+8,0);
            printf("\"operation\": \"list_%s\"",*op=='+'?"add":*op=='-'?"remove":"assign");
            indent_line(n+8,1);
            json_string(name);
            printf(": [");
            int j=0;
            char *word;
            while ((word=take(&value," \t"))) if (*word) {
                indent_line(n+12,j++);
                json_string(word);
            }
            indent_line(n+8,0); putchar(']');
            indent_line(n+4,0); putchar('}');
        } else {
            printf("{ "); json_string(name); printf(": ");
            if (boolean || (n==20 && same(name,"command_timeout"))) printf("%s",value); else json_string(value);
            printf(" }");
        }
    }
    indent_line(n,0);
    putchar(']');
}

static void
write_json(void)
{
    int sections=0;
    if (!pol.settings && !pol.aliases && !pol.rules) return;
    putchar('{');
    if (pol.settings) {
        indent_line(4,sections++);
        printf("\"Defaults\": [");
        for (Setting *d=pol.settings;d;d=d->next) {
            indent_line(8,d!=pol.settings);
            putchar('{');
            if (*d->binding) json_members("Binding",d->binding,d->kind,12,0);
            json_options(d->options,12,*d->binding!=0);
            indent_line(8,0); putchar('}');
        }
        indent_line(4,0); putchar(']');
    }
    static const char *const keys[]={"User_Aliases","Host_Aliases","Runas_Aliases","Command_Aliases"};
    for (int k=0;k<4;k++) {
        int count=0;
        for (Alias *a=pol.aliases;a;a=a->next) if (a->kind==k) {
            if (!count) {
                indent_line(4,sections++);
                printf("\"%s\": {",keys[k]);
            }
            json_members(a->name,a->members,k,8,count++);
        }
        if (count) { indent_line(4,0); putchar('}'); }
    }
    if (pol.rules) {
        indent_line(4,sections++);
        printf("\"User_Specs\": [");
        for (Rule *r=pol.rules;r;r=r->next) {
            indent_line(8,r!=pol.rules); putchar('{');
            json_members("User_List",r->users,USER,12,0);
            json_members("Host_List",r->hosts,HOST,12,1);
            indent_line(12,1); printf("\"Cmnd_Specs\": [");
            for (Spec *s=r->spec;s;s=s->next) {
                indent_line(16,s!=r->spec); putchar('{');
                int fields=0;
                if (*s->users || s->explicit_runas) json_members("runasusers",s->users,RUNAS,20,fields++);
                if (*s->groups) json_members("runasgroups",s->groups,GROUP,20,fields++);
                char *opts=spec_options(s,1);
                if (*opts) json_options(opts,20,fields++);
                json_members("Commands",s->commands,SUDO_COMMAND_KIND,20,fields);
                indent_line(16,0); putchar('}');
            }
            indent_line(12,0); putchar(']');
            indent_line(8,0); putchar('}');
        }
        indent_line(4,0); putchar(']');
    }
    puts("\n}");
}
