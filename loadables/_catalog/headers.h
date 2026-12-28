/* SPDX-License-Identifier: MIT */
/* Preserve header field order, including unrecognized fields. */
static const char *
field_value (Message *h, const char *key)
{
    if (!h) return NULL;
    size_t n=strlen (key);
    for (const char *p=translation (h,0);*p;) {
        const char *end=p+strcspn (p,"\n");
        if (!strncasecmp (p,key,n) && p[n]==':') {
            p+=n+1;
            p+=strspn (p," \t");
            return part (p,end-p);
        }
        p=end+!!*end;
    }
    return NULL;
}

static void
set_field (Message *h, const char *key, const char *value)
{
    if (!value) return;
    const char *text=translation (h,0), *p=text;
    size_t n=strlen (key);
    while (*p && (strncasecmp (p,key,n) || p[n]!=':')) {
        p+=strcspn (p,"\n");
        if (*p) p++;
    }
    const char *tail=p+strcspn (p,"\n");
    h->translations.v[0]=fmt ("%.*s%s%s: %s\n%s",(int)(p-text),text,
        p!=text && p[-1]!='\n'?"\n":"",key,value,tail+!!*tail);
}

/* msgmerge emits the standard fields in a fixed order, then any
   additional lines (including Plural-Forms) in their input order. */
static void
order_header (Message *h)
{
    static const char *keys[]={
        "Project-Id-Version:", "Report-Msgid-Bugs-To:", "POT-Creation-Date:",
        "PO-Revision-Date:", "Last-Translator:", "Language-Team:", "Language:",
        "MIME-Version:", "Content-Type:", "Content-Transfer-Encoding:"
    };
    enum { count=sizeof keys/sizeof *keys };
    Buffer fields[count+1]={0}, result={0};
    for (const char *s=translation (h,0);*s;) {
        const char *end=s+strcspn (s,"\n");
        int i=0;
        while (i<count && strncasecmp (s,keys[i],strlen (keys[i]))) i++;
        append (&fields[i],s,end-s);
        buffer_byte (&fields[i],'\n');
        s=end+!!*end;
    }
    for (int i=0;i<=count;i++) if (fields[i].n) append (&result,fields[i].s,fields[i].n);
    h->translations.v[0]=result.s?result.s:"";
}

static const char *
encoding_of (Message *h)
{
    const char *type=field_value (h,"Content-Type");
    const char *p=type?strstr (type,"charset="):NULL;
    if (!p) return NULL;
    p+=8;
    return part (p,strcspn (p," ;\t\r"));
}

static int
nonascii (Messages a)
{
    for (int i=0;i<a.n;i++) {
        Message *m=a.v[i];
        if (extended (m->id) || (m->ctx && extended (m->ctx)) || (m->plural && extended (m->plural))) return 1;
        Strings lists[]={m->notes,m->comments,m->translations};
        for (int j=0;j<3;j++) for (int k=0;k<lists[j].n;k++) if (extended (lists[j].v[k])) return 1;
    }
    return 0;
}

typedef struct {
    iconv_t cd;
    const char *from, *to;
    Message *message;
} Conversion;

static const char *
recode (Conversion conv, const char *s)
{
    if (!s || !*s) return s;
    size_t left=strlen (s), room=left*6+8;
    char *p=(char *)s, *result=grow (NULL,room+1), *q=result;
    iconv_t cd=conv.cd;
    iconv (cd,NULL,NULL,NULL,NULL);
    if (iconv (cd,&p,&left,&q,&room)==(size_t)-1)
        fail ("%s:%d: %s: error while converting from \"%s\" encoding to \"%s\" encoding",
              conv.message->origin,conv.message->po_line,conv.message->origin,conv.from,conv.to);
    *q=0;
    return result;
}

static void
convert (Messages a, const char *code)
{
    Message *h=header_of (a);
    const char *from=opt.syntax?"UTF-8":encoding_of (h);
    if (!from || EQ (from,"CHARSET")) {
        if (nonascii (a)) error_out (0,"input file doesn't contain a header entry with a charset specification");
        from="ASCII";
    }
    if (!strcasecmp (code,"utf-8")) code="UTF-8";
    if (!strcasecmp (code,"ascii") || EQ (code,"ANSI_X3.4-1968")) code="ASCII";
    if (!known_encoding (code))
        error_out (0,"target charset \"%s\" is not a portable encoding name.",code);
    if (!known_encoding (from))
        error_out (0,"present charset \"%s\" is not a portable encoding name",from);
    iconv_t cd=iconv_open (code,from);
    if (cd==(iconv_t)-1)
        error_out (0,"target charset \"%s\" is not a portable encoding name.",code);
    for (int i=0;i<a.n;i++) {
        Message *m=a.v[i];
        Conversion conv={cd,from,code,m};
        m->ctx=recode (conv,m->ctx); m->id=recode (conv,m->id); m->plural=recode (conv,m->plural);
        Strings lists[]={m->notes,m->comments,m->translations,m->previous};
        for (int j=0;j<4;j++) for (int k=0;k<lists[j].n;k++)
            lists[j].v[k]=recode (conv,lists[j].v[k]);
    }
    iconv_close (cd);
    if (h && encoding_of (h)) set_field (h,"Content-Type",fmt ("text/plain; charset=%s",code));
}

static int
plural_count (Message *h)
{
    const char *s=field_value (h,"Plural-Forms");
    s=s?strstr (s,"nplurals="):NULL;
    long n=s?strtol (s+9,NULL,10):0;
    return n>0 && n<=100?(int)n:2;
}

static const char *
language (const char *locale)
{
    const char *s=part (locale,strcspn (locale,"."));
    const char *defaults[]={"ro_RO","sl_SI","sk_SK","vi_VN","hr_HR","sr_RS","fr_FR","de_DE","it_IT","es_ES","ja_JP","ru_RU",
        "pl_PL","pt_PT","nl_NL","sv_SE","fi_FI","da_DK","cs_CZ","ko_KR","tr_TR","uk_UA","hu_HU","el_GR",NULL};
    for (int i=0;defaults[i];i++) if (EQ (s,defaults[i])) return part (s,2);
    return s;
}

static const char *
plural_rule (const char *l)
{
    if (!strncmp (l,"fr",2) || EQ (l,"pt_BR")) return "nplurals=2; plural=(n > 1);";
    if (EQ (l,"ja") || EQ (l,"ko") || EQ (l,"vi") || EQ (l,"th"))
        return "nplurals=1; plural=0;";
    if (EQ (l,"ro")) return "nplurals=3; plural=n==1 ? 0 : (n==0 || (n%100 > 0 && n%100 < 20)) ? 1 : 2;";
    if (EQ (l,"sl")) return "nplurals=4; plural=(n%100==1 ? 0 : n%100==2 ? 1 : n%100==3 || n%100==4 ? 2 : 3);";
    if (EQ (l,"ru") || EQ (l,"uk") || !strncmp (l,"sr",2) || EQ (l,"hr") || EQ (l,"be"))
        return "nplurals=3; plural=(n%10==1 && n%100!=11 ? 0 : n%10>=2 && n%10<=4 && (n%100<10 || n%100>=20) ? 1 : 2);";
    if (EQ (l,"pl")) return "nplurals=3; plural=(n==1 ? 0 : n%10>=2 && n%10<=4 && (n%100<10 || n%100>=20) ? 1 : 2);";
    if (EQ (l,"cs") || EQ (l,"sk")) return "nplurals=3; plural=(n==1) ? 0 : (n>=2 && n<=4) ? 1 : 2;";
    if (strlen (l)>=2 && strstr (" en de es it pt nl sv fi da el hu tr bg ca et no nb nn he eu af ",
                               fmt (" %.2s ",l))) return "nplurals=2; plural=(n != 1);";
    return NULL;
}

static const char *
language_name (const char *l)
{
    static const char *names[][2]={{"en","English"},{"fr","French"},{"de","German"},{"es","Spanish"},
        {"ja","Japanese"},{"zh","Chinese"},{"pl","Polish"},{"ru","Russian"},{"pt","Portuguese"},
        {"it","Italian"},{"cs","Czech"},{"ar","Arabic"},{"nl","Dutch"},{"ko","Korean"},{NULL,NULL}};
    const char *name=fmt ("Language %s",l);
    for (int i=0;names[i][0];i++) if (!strncmp (l,names[i][0],2)) name=names[i][1];
    return name;
}

static void
title (Message *h, const char *l)
{
    const char *name=language_name (l), *project=field_value (h,"Project-Id-Version");
    const char *pkg=part (project,strcspn (project," "));
    time_t now=time (NULL);
    struct tm *tm=localtime (&now);
    int year=tm?tm->tm_year+1900:0;
    for (int i=0;i<h->notes.n;i++) {
        const char *s=h->notes.v[i], *p;
        if (EQ (s,"SOME DESCRIPTIVE TITLE.")) s=fmt ("%s translations for %s package.",name,pkg);
        if (!strncmp (s,"FIRST AUTHOR",12)) s=fmt ("Automatically generated, %d.",year);
        if ((p=strstr (s,"YEAR"))) s=fmt ("%.*s%d%s",(int)(p-s),s,year,p+4);
        if ((p=strstr (s,"PACKAGE"))) s=fmt ("%.*s%s%s",(int)(p-s),s,pkg,p+7);
        h->notes.v[i]=s;
    }
}

/* The noninteractive fallback is local. Do not launch mail tools or make
   network requests to discover a translator or a language team. */
static void
default_translator (Message *h)
{
    time_t now=time (NULL);
    struct tm *tm=localtime (&now);
    char stamp[64];
    if (tm && strftime (stamp,sizeof stamp,"%Y-%m-%d %H:%M%z",tm))
        set_field (h,"PO-Revision-Date",stamp);
    struct passwd *pw=getpwuid (getuid ());
    const char *user=pw?pw->pw_name:"";
    if (pw && pw->pw_gecos && *pw->pw_gecos)
        user=part (pw->pw_gecos,strcspn (pw->pw_gecos,","));
    set_field (h,"Last-Translator",fmt ("%s <EMAIL@ADDRESS>",user));
    const char *base=part (opt.lang,strcspn (opt.lang,"_@"));
    set_field (h,"Language-Team",language_name (base));
    if (!isatty (STDIN_FILENO))
        fputs ("msginit: no terminal available, using a placeholder email address.\n",stderr);
}

static Messages
initialize (Messages a)
{
    Message *h=header_of (a);
    int created=!h, init=command=='i', english=!init || !strncmp (opt.lang,"en",2);
    if (!h) {
        h=grow (NULL,sizeof *h);
        *h=(Message){.id="",.po_input=1,.origin=file};
        PUSH (h->translations,"");
        PUSH (a,h);
        memmove (a.v+1,a.v,(a.n-1)*sizeof *a.v);
        a.v[0]=h;
    }
    const char *cs=encoding_of (h);
    int extended_input=nonascii (a);
    int legacy=cs && strcasecmp (cs,"UTF-8") && !EQ (cs,"CHARSET");
    if (init && legacy && extended_input)
        error_out (0,"%s: The file contains non-ASCII characters but the present charset \"%s\" is not UTF-8.",file,cs);
    if (!init && created && (opt.layout || (!opt.syntax && extended_input))) {
        a.n--;
        a.v++;
    }
    if (init || !opt.layout) mark (h,0);
    if (init) {
        if (!field_value (h,"Project-Id-Version")) set_field (h,"Project-Id-Version","PACKAGE VERSION");
        title (h,opt.lang);
        if (opt.automatic) {
            set_field (h,"PO-Revision-Date",field_value (h,"POT-Creation-Date"));
            set_field (h,"Last-Translator","Automatically generated");
            set_field (h,"Language-Team","none");
        } else default_translator (h);
    }
    set_field (h,"Language",opt.lang);
    if (init) set_field (h,"MIME-Version","1.0");
    if (init && (!cs || EQ (cs,"CHARSET") || legacy)) {
        int utf8=(EQ (opt.lang,"C") || EQ (opt.lang,"en_US"))
            && (strcasestr (opt.locale,".utf8") || strcasestr (opt.locale,".utf-8"));
        set_field (h,"Content-Type",fmt ("text/plain; charset=%s",utf8?"UTF-8":"ASCII"));
    } else if (!init && (created || cs) && !(legacy && extended_input)) {
        set_field (h,"Content-Type",fmt ("text/plain; charset=%s",opt.syntax || extended_input?"UTF-8":"ASCII"));
    }
    if (init || created) set_field (h,"Content-Transfer-Encoding","8bit");
    if (init) set_field (h,"Plural-Forms",plural_rule (opt.lang));
    int count=plural_count (h);
    for (int i=0;i<a.n;i++) {
        Message *m=a.v[i];
        if (m==h || translated (m)) continue;
        if (init && m->plural) {
            while (m->translations.n<count) PUSH (m->translations,"");
            m->translations.n=count;
        }
        if (english) for (int j=0;j<m->translations.n;j++) m->translations.v[j]=j?m->plural:m->id;
    }
    return a;
}
