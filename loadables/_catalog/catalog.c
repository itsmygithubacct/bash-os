/* SPDX-License-Identifier: MIT */
/* Catalog transformations. Storage and command globals belong to a single
   bos_run_apart child, including all input strings referenced by messages. */
#include <config.h>
#include <ctype.h>
#include <errno.h>
#include <fnmatch.h>
#include <iconv.h>
#include <limits.h>
#include <locale.h>
#include <pwd.h>
#include <regex.h>
#include <stdarg.h>
#include <stdint.h>
#include <time.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "finish-output.h"
#include "po-command.h"
#include "options.h"

static const char *po_program, *usage, *description, *file;
static WORD_LIST *words;
static bos_getopt args;
static char command;
static FILE *out;
static int errors, last_line, exit_status;
#include "po-storage.h"

enum { CATALOG, PROP, TABLE, STRINGS, OUTPUT_ERROR };
static struct {
    const char *prefix, *suffix, *style, *input, *output, *code, *lang, *locale,
        *only, *ignore, *backup, *ending, **dirs, *resource, *directory;
    int syntax, ndirs, location, layout, width, nowrap, strict, escape, indent,
        sort, byfile, force, omit, html, color, lower, upper, first, translated,
        untranslated, nofuzzy, onlyfuzzy, noold, onlyold, setfuzzy, clearfuzzy,
        setold, clearold, previous, clearprev, empty, omitheader, noapprox,
        usefuzzy, useempty, update, compiling, quiet, verbose, keep, newline,
        invert, automatic, mode, multi;
    Strings files, compendia, locations, domains;
} opt = {.width=79, .location=2, .upper=INT_MAX};
#include "po-message.h"

static void __attribute__((noreturn,format(printf,2,3)))
error_out (int hint, const char *message, ...)
{
    va_list ap;
    fprintf (stderr,"%s: ",po_program);
    va_start (ap,message);
    vfprintf (stderr,message,ap);
    va_end (ap);
    fputc ('\n',stderr);
    if (hint==1) bos_try_help (po_program);
    _exit (1);
}

static void
summary (void)
{
    if (errors) error_out (0,"found %d fatal error%s",errors,errors==1?"":"s");
}

static void
diagnose (int line, const char *message, ...)
{
    va_list ap;
    fprintf (stderr,"%s:%d: ",file,line);
    va_start (ap,message);
    vfprintf (stderr,message,ap);
    va_end (ap);
    fputc ('\n',stderr);
    if (++errors>=20) error_out (0,"too many errors, aborting");
}

static int header_entry (Message *m) { return !m->ctx && !*m->id; }
static int translated (Message *m) { return m->translations.n && *m->translations.v[0] != 0; }
static int fuzzy (Message *m);
static void
mark (Message *m, int value)
{
    Strings flags={0};
    if (value) PUSH (flags,"fuzzy");
    for (int i=0;i<m->flags.n;i++)
        if (!EQ (m->flags.v[i],"fuzzy")) PUSH (flags,m->flags.v[i]);
    m->flags=flags;
}

typedef struct {
    char *id, *ctx, *plural, *str;
    size_t len;
    int first, line, count, indexed, fuzzy, obsolete;
} PoEntry;
static Message annotations;
static char *charset (char *);
static void charset_warning (const char *);
static const char *domain;
static Strings domain_order;
static void po_domain (char *s, int line) { (void)line; domain=s; }
static int
po_continuation (char *p)
{
    return !strncmp (p,"#~ \"",4) || !strncmp (p,"#~ msgstr[",10);
}

static int
po_annotation (PoEntry *m, char **p)
{
    char *s=*p+1;
    if (*s=='~' && !opt.syntax) {
        m->obsolete=1;
        if (*++s!='|') {
            *p=s+strspn (s," \t");
            return 0;
        }
    }
    if (*s==',' || *s==':') po_comment (&annotations,s);
    else if (*s=='|') {
        s=trim (s+1);
        Strings *prev=&annotations.previous;
        if (*s=='"' && prev->n) {
            const char *old=prev->v[prev->n-1];
            size_t n=strlen (old);
            if (n && old[n-1]=='"') prev->v[prev->n-1]=fmt ("%.*s%s",(int)n-1,old,s+1);
        } else PUSH (*prev,s);
    } else {
        int extracted=*s=='.';
        s+=extracted;
        if (*s==' ') s++;
        if (extracted) PUSH (annotations.comments,s);
        else PUSH (annotations.notes,s);
    }
    return 1;
}

static void
record (PoEntry *raw)
{
    if (!raw->ctx && !*raw->id && !raw->obsolete && !opt.syntax) {
        char *cs=charset (raw->str);
        size_t n=strlen (file);
        if (!cs || !EQ (cs,"CHARSET") || n<4 || !EQ (file+n-4,".pot")) charset_warning (cs);
    }
    Message *m=lookup (domain,raw->ctx,raw->id);
    if (m->origin) {
        if ((command!='r' && command!='d') || header_entry (m)) {
            diagnose (raw->first,"duplicate message definition...");
            fprintf (stderr,"%s:%d: ...this is the location of the first definition\n",file,m->po_line);
        }
        m=grow (NULL,sizeof *m);
        *m=(Message){0};
    }
    annotations.next=m->next;
    *m=annotations;
    annotations=(Message){0};
    m->ctx=raw->ctx; m->id=raw->id; m->plural=raw->plural;
    m->origin=file; m->label=file; m->domain=domain;
    unique (&domain_order,domain);
    m->line=raw->first; m->po_line=raw->line; m->po_input=1;
    m->obsolete=raw->obsolete;
    char *p=raw->str, *end=p+raw->len;
    for (int i=0;i<raw->count;i++) {
        PUSH (m->translations,p<=end?p:"");
        if (p<=end) p+=strlen (p)+1;
    }
    mark (m,raw->fuzzy || fuzzy (m));
    PUSH (catalog,m);
}

/* The compiler's byte buffer supports embedded NULs between plural forms. */
#define byte buffer_byte
#define fail error_out
#include "po-buffer.h"
#include "po-charset.h"
#include "po-read.h"
#undef fail
#undef byte
static char *readfile (const char *path, int search) { return read_file (path,search); }
#include "po-write.h"
static int fuzzy (Message *m) { return has_flag (m,"fuzzy"); }

static Messages
read_catalog (const char *name)
{
    char *data=read_file (name,1);
    catalog=(Messages){0};
    annotations=(Message){0};
    domain="messages";
    memset (index_by_id,0,sizeof index_by_id);
    last_line=0;
    char *q=data;
    for (char *p=data;*p;p++) {
        if (*p=='\r' && p[1]=='\n') continue;
        if (!opt.syntax && *p=='\\' && p[1]=='\n') { p++; continue; }
        *q++=*p;
    }
    *q=0;
    if (opt.syntax==STRINGS) parse_strings (data);
    else if (opt.syntax) parse_properties (data);
    else parse_po (data);
    summary ();
    return catalog;
}

static Message *
header_of (Messages a)
{
    for (int i=0;i<a.n;i++) if (header_entry (a.v[i])) return a.v[i];
    return NULL;
}

static int
same_key (Message *m, Message *n)
{
    return EQ (m->domain,n->domain) && EQ (m->id,n->id) && (m->ctx ? n->ctx && EQ (m->ctx,n->ctx) : !n->ctx);
}

static Message *
find_message (Messages a, Message *key)
{
    for (int i=0;i<a.n;i++) if (same_key (a.v[i],key)) return a.v[i];
    return NULL;
}

static void
previous (Message *m, Message *old)
{
    m->previous=(Strings){0};
    const char *fields[]={old->ctx,old->id,old->plural};
    const char *names[]={"msgctxt","msgid","msgid_plural"};
    for (int i=0;i<3;i++) if (fields[i]) {
        Buf b={0};
        for (const char *s=fields[i];*s;s++) escaped (&b,*s);
        PUSH (m->previous,fmt ("%s \"%s\"",names[i],STR (b)));
    }
}

static Messages
attributes (Messages a)
{
    Messages only={0}, ignore={0}, result={0};
    if (opt.only) only=read_catalog (opt.only);
    if (opt.ignore) ignore=read_catalog (opt.ignore);
    for (int i=0;i<a.n;i++) {
        Message *m=a.v[i];
        int f=fuzzy (m), h=header_entry (m);
        if (!h && ((opt.translated && !translated (m)) || (opt.untranslated && translated (m))
            || (opt.nofuzzy && f) || (opt.onlyfuzzy && !f)
            || (opt.noold && m->obsolete) || (opt.onlyold && !m->obsolete))) continue;
        if ((!opt.only || find_message (only,m)) && !find_message (ignore,m)) {
            if (opt.setfuzzy && !opt.clearfuzzy && !f && translated (m)) {
                mark (m,1);
                if (opt.previous && !h) previous (m,m);
            }
            if (opt.clearfuzzy && f) {
                mark (m,0);
                if (opt.empty && !m->obsolete) for (int j=0;j<m->translations.n;j++) m->translations.v[j]="";
            }
            if (opt.clearprev) m->previous.n=0;
            if (opt.setold && !h) m->obsolete=1;
            if (opt.clearold) m->obsolete=0;
        }
        PUSH (result,m);
    }
    return result;
}
#include "headers.h"
#include "combine.h"
#include "binary.h"

typedef struct {
    Strings patterns;
    regex_t *compiled;
    int fixed, extended, insensitive;
} Matcher;
static Matcher matches[5], *matcher;
static const char *fields[]={"msgctxt","msgid","msgstr","comment","extracted-comment"};

static int
grep_option (const char *key, const char *arg, int c)
{
    for (int i=0;i<5;i++) if (EQ (key,fields[i])) { matcher=&matches[i]; return 1; }
    if (EQ (key,"location")) PUSH (opt.locations,arg);
    else if (EQ (key,"domain")) PUSH (opt.domains,arg);
    else if (EQ (key,"invert-match")) opt.invert=1;
    else if (IN (c,"EFeif")) {
        if (!matcher) error_out (1,"option '%c' cannot be used before 'J' or 'K' or 'T' or 'C' or 'X' has been specified",c);
        if (c=='E') matcher->extended=1;
        if (c=='F') matcher->fixed=1;
        if (c=='i') matcher->insensitive=1;
        if (c=='e' || c=='f') {
            char *data=c=='f'?read_file (arg,0):part (arg,strlen (arg)), *p;
            while ((p=strsep (&data,"\n"))) if (*p || data || c=='e') PUSH (matcher->patterns,p);
        }
    } else return 0;
    return 1;
}

static int
match_text (Matcher *g, const char *s)
{
    if (!s || !g->patterns.n) return 0;
    if (!g->fixed && !g->compiled) {
        g->compiled=grow (NULL,g->patterns.n*sizeof *g->compiled);
        for (int i=0;i<g->patterns.n;i++) {
            int rc=regcomp (&g->compiled[i],g->patterns.v[i],REG_NOSUB|REG_NEWLINE|
                (g->extended?REG_EXTENDED:0));
            if (rc) {
                char message[256];
                regerror (rc,&g->compiled[i],message,sizeof message);
                error_out (0,"%s",message);
            }
        }
    }
    for (int i=0;i<g->patterns.n;i++) {
        const char *p=g->patterns.v[i];
        if (!g->fixed) { if (!regexec (&g->compiled[i],s,0,NULL,0)) return 1; }
        else if (g->insensitive?strcasestr (s,p):strstr (s,p)) return 1;
    }
    return 0;
}

static int
selected (Message *m)
{
    if (match_text (matches,m->ctx) || match_text (matches+1,m->id) || match_text (matches+1,m->plural)) return 1;
    Strings lists[]={m->translations,m->notes,m->comments};
    for (int i=0;i<3;i++) for (int j=0;j<lists[i].n;j++)
        if (match_text (matches+2+i,lists[i].v[j])) return 1;
    for (int i=0;i<opt.locations.n;i++) for (int j=0;j<m->refs.n;j++)
        if (!fnmatch (opt.locations.v[i],m->refs.v[j].name,0)) return 1;
    for (int i=0;i<opt.domains.n;i++) if (EQ (opt.domains.v[i],m->domain)) return 1;
    return 0;
}

static const char *
locale_code (void)
{
    const char *s=getenv ("LC_ALL");
    if (!s || !*s) s=getenv ("LC_CTYPE");
    if (!s || !*s) s=getenv ("LANG");
    return !s || !*s || EQ (s,"C") || EQ (s,"POSIX")?"ANSI_X3.4-1968":"UTF-8";
}

static void
locale_warning (Messages a)
{
    const char *cs=encoding_of (header_of (a)), *loc=locale_code ();
    int width=strlen (po_program)+11;
    if (cs && strcasecmp (cs,loc) && strcasecmp (cs,"ASCII")) {
        const char *code=EQ (loc,"ANSI_X3.4-1968")?"ASCII":loc;
        fprintf (stderr,"%s: warning: Locale charset \"%s\" is different from\n"
            "%*sinput file charset \"%s\".\n"
            "%*sOutput of '%s' might be incorrect.\n"
            "%*sPossible workarounds are:\n"
            "%*s- Set LC_ALL to a locale with encoding %s.\n"
            "%*s- Convert the translation catalog to %s using 'msgconv',\n"
            "%*s  then apply '%s',\n"
            "%*s  then convert back to %s using 'msgconv'.\n",po_program,loc,width,"",cs,
            width,"",po_program,width,"",width,"",cs,width,"",code,width,"",po_program,width,"",cs);
        if (!EQ (code,"UTF-8") && strcasecmp (cs,"UTF-8"))
            fprintf (stderr,"%*s- Set LC_ALL to a locale with encoding UTF-8,\n"
                "%*s  convert the translation catalog to UTF-8 using 'msgconv',\n"
                "%*s  then apply '%s',\n"
                "%*s  then convert back to %s using 'msgconv'.\n",
                width,"",width,"",width,"",po_program,width,"",cs);
    }
}

static Messages
grep_catalog (Messages a)
{
    Messages result={0};
    for (int i=0;i<5;i++) if (matches[i].patterns.n) { locale_warning (a); break; }
    for (int i=0;i<a.n;i++) if (header_entry (a.v[i]) || selected (a.v[i])!=opt.invert) PUSH (result,a.v[i]);
    return result;
}
#include "parse.h"

static void
prepare_init (void)
{
    if (!opt.input) {
        DIR *dir=opendir (".");
        if (!dir) error_out (0,"%s",strerror (errno));
        struct dirent *e;
        while ((e=readdir (dir))) {
            size_t n=strlen (e->d_name);
            if (n<4 || !EQ (e->d_name+n-4,".pot")) continue;
            if (opt.input) error_out (1,"Found more than one .pot file.\n         Please specify the input .pot file through the --input option.");
            opt.input=part (e->d_name,n);
        }
        closedir (dir);
        if (!opt.input) error_out (1,"Found no .pot file in the current directory.\n         Please specify the input .pot file through the --input option.");
    }
    int explicit_locale=opt.locale!=NULL;
    if (!opt.locale) {
        /* Resolve LC_ALL, LC_MESSAGES and LANG in libc's precedence
           order. An unavailable locale falls back to the C locale. */
        const char *active=setlocale (LC_MESSAGES,"");
        if (active) opt.locale=part (active,strlen (active));
    }
    if (!opt.locale || !*opt.locale || (!explicit_locale && (EQ (opt.locale,"POSIX") || EQ (opt.locale,"C"))))
        error_out (0,"You are in a language indifferent environment.  Please set\n"
            "         your LANG environment variable, as described in\n"
            "         <https://www.gnu.org/software/gettext/manual/html_node/Setting-the-POSIX-Locale.html>.\n"
            "         This is necessary so you can test your translations.");
    opt.lang=language (opt.locale);
    if (!opt.output) {
        opt.output=fmt ("%s.po",opt.lang);
        if (!access (opt.output,F_OK))
            error_out (0,"Output file %s already exists.\n"
                       "         Please specify the locale through the --locale option or\n"
                       "         the output .po file through the --output-file option.",opt.output);
    }
}

static void
replace_catalog (const char *path, char *text, size_t size)
{
    struct stat st;
    if (stat (path,&st)) error_out (0,"error while opening '%s' for reading: %s",path,strerror (errno));
    if (!S_ISREG (st.st_mode)) error_out (0,"cannot update '%s'",path);
    if (st.st_size==(off_t)size && !memcmp (read_file (path,0),text,size)) return;
    int kind=bos_backup_kind (po_program,opt.backup);
    if (kind<0) _exit (1);
    const char *suffix=opt.ending?opt.ending:getenv ("SIMPLE_BACKUP_SUFFIX");
    if (!suffix || !*suffix) suffix="~";
    if (strchr (suffix,'/')) error_out (0,"invalid backup suffix");
    char *backup=kind==BOS_BACKUP_NONE?NULL:bos_backup_name (path,kind,suffix);
    char *tmp=fmt ("%s.XXXXXX",path);
    int fd=mkstemp (tmp);
    if (fd<0) error_out (0,"cannot create output file \"%s\": %s",path,strerror (errno));
    FILE *f=fdopen (fd,"w");
    if (!f || fwrite (text,1,size,f)!=size || fchmod (fd,st.st_mode&0777) || fclose (f)
        || (backup && rename (path,backup))) {
        int err=errno;
        unlink (tmp);
        error_out (0,"cannot update '%s': %s",path,strerror (err));
    }
    if (rename (tmp,path)) {
        int err=errno;
        if (backup) rename (backup,path);
        unlink (tmp);
        error_out (0,"cannot update '%s': %s",path,strerror (err));
    }
}

static void
normalize_flags (Message *m)
{
    Strings flags={0};
    if (fuzzy (m) && translated (m)) PUSH (flags,"fuzzy");
    for (int i=0;po_formats[i] && m->flags.n;i++) {
        size_t len=strlen (po_formats[i]);
        for (int j=0;j<m->flags.n;j++) {
            const char *s=m->flags.v[j];
            if (!strncmp (s,"possible-",9)) s+=9;
            const char *name=!strncmp (s,"no-",3)?s+3:s;
            if (!strncmp (name,po_formats[i],len) && EQ (name+len,"-format")) unique (&flags,s);
        }
    }
    if (!m->obsolete) for (int j=1;j<m->flags.n;j++)
        if (EQ (m->flags.v[j-1],"range:") && strstr (m->flags.v[j],".."))
            PUSH (flags,fmt ("range: %s",m->flags.v[j]));
    if (has_flag (m,"no-wrap")) PUSH (flags,"no-wrap");
    m->flags=flags;
}

static void
write_catalog (Messages a)
{
    int entries=0;
    for (int i=0;i<a.n;i++) {
        Message *m=a.v[i];
        if (!header_entry (m) && (!m->obsolete || translated (m))) entries++;
        if (opt.byfile && m->refs.n>1) qsort (m->refs.v,m->refs.n,sizeof (Ref),ref_compare);
        if (opt.layout && (m->ctx || m->plural))
            fail ("%s:%d: message catalog has %s translations, but the output format does not support them.%s",
                  m->origin,m->po_line,m->ctx?"context dependent":"plural form",
                  !m->ctx && opt.layout==PROP?" Try generating a Java class using \"msgfmt --java\", instead of a properties file.":"");
    }
    if (!entries && !opt.force && !opt.compiling && !opt.update) return;
    const char *cs=encoding_of (header_of (a));
    if (opt.syntax || (cs && !strcasecmp (cs,"UTF-8"))) setlocale (LC_CTYPE,"C.UTF-8");
    if (opt.layout) convert (a,"UTF-8");
    else if (!opt.syntax && (!cs || EQ (cs,"ASCII")) && command!='u') {
        if (opt.omitheader && !opt.escape && nonascii (a)) exit_status=1;
        for (int i=0;i<a.n;i++) a.v[i]->po_charset=-1;
    }
    if (opt.lang && header_of (a)) set_field (header_of (a),"Language",opt.lang);
    if ((opt.sort || opt.byfile) && a.n>1) qsort (a.v,a.n,sizeof *a.v,message_compare);
    char *text=NULL;
    size_t size=0;
    if (opt.update) out=open_memstream (&text,&size);
    else if (!opt.output || EQ (opt.output,"-")) out=stdout;
    else out=fopen (opt.output,"w");
    if (!out) error_out (0,"cannot create output file \"%s\": %s",opt.output?opt.output:"-",strerror (errno));
    start_style ();
    if (opt.layout==TABLE && nonascii (a)) fputs ("\357\273\277",out);
    for (int i=1;i<domain_order.n;i++) if (EQ (domain_order.v[i],"messages")) {
        memmove (domain_order.v+1,domain_order.v,i*sizeof *domain_order.v);
        domain_order.v[0]="messages";
        break;
    }
    int written=0;
    if (!domain_order.n) PUSH (domain_order,"messages");
    for (int d=0;d<domain_order.n;d++) {
        if (d || !EQ (domain_order.v[d],"messages")) {
            if (written++) fputc ('\n',out);
            fputs ("domain ",out); quoted (domain_order.v[d]); fputc ('\n',out);
        }
        for (int pass=0;pass<2;pass++) for (int i=0;i<a.n;i++) {
            Message *m=a.v[i];
            if (m->domain ? !EQ (m->domain,domain_order.v[d]) : d!=0) continue;
            if (m->obsolete!=pass || (pass && (!translated (m) || opt.layout==PROP))) continue;
            if (written++) {
                if (opt.strict && !opt.layout) fputc ('#',out);
                fputs (opt.html?"<br/>":"\n",out);
            }
            normalize_flags (m);
            write_entry (m);
        }
    }
    if (opt.html) fputs ("</body>\n</html>\n",out);
    if (fflush (out) || ferror (out) || (out!=stdout && fclose (out))) error_out (0,"write error: %s",strerror (errno));
    if (opt.update) replace_catalog (args.operands[0],text,size);
}

#include "filters.h"

static void
run_catalog (int argc, char **argv)
{
    (void)argv;
    parse_options (argc);
    Messages result={0};
    if (command=='t') { latin_stream (); return; }
    if (command=='i') prepare_init ();
    if (command=='u') {
        if (opt.mode==4) result=read_tcl ();
        else for (int i=0;i<opt.files.n;i++) read_binary (&result,opt.files.v[i]);
    } else if (IN (command,"bdr")) {
        Messages all={0};
        if (command=='r') PUSH (opt.files,opt.input?opt.input:"-");
        Messages *inputs=grow (NULL,sizeof *inputs*(opt.files.n+1));
        const char *target=opt.code;
        int mixed=0;
        for (int i=0;i<opt.files.n;i++) {
            inputs[i]=read_catalog (opt.files.v[i]);
            const char *cs=encoding_of (header_of (inputs[i]));
            if (opt.code || !cs || EQ (cs,"CHARSET") || !strcasecmp (cs,"ASCII")) continue;
            if (!target) target=cs;
            else if (strcasecmp (cs,target)) mixed=1;
        }
        if (mixed) {
            fprintf (stderr,"%s: warning: Input files contain messages in different encodings, UTF-8 among others.\n"
                     "%*sConverting the output to UTF-8.\n",po_program,(int)strlen (po_program)+11,"");
            target="UTF-8";
        }
        for (int i=0;i<opt.files.n;i++) {
            Messages a=inputs[i];
            const char *project=field_value (header_of (a),"Project-Id-Version");
            const char *source=opt.files.v[i];
            const char *label=project?fmt ("%s (%s)",source,project):source;
            if (!opt.syntax && !encoding_of (header_of (a)) && nonascii (a))
                error_out (0,"input file '%s' doesn't contain a header entry with a charset specification",source);
            if (target && (opt.code || (a.n && encoding_of (header_of (a))))) convert (a,target);
            for (int j=0;j<a.n;j++) { a.v[j]->label=label; PUSH (all,a.v[j]); }
        }
        result=combine (all);
    } else if (IN (command,"cm")) {
        Messages defs=read_catalog (args.operands[0]);
        Messages refs=read_catalog (args.operands[1]);
        result=process_domains (defs,refs);
        if (command=='c') return;
    } else {
        result=read_catalog (opt.input?opt.input:"-");
        switch (command) {
        case 'a': result=attributes (result); break;
        case 'i': case 'e': result=initialize (result); break;
        case 'g': result=grep_catalog (result); break;
        case 'v': convert (result,opt.code?opt.code:locale_code ()); break;
        case 'x': case 'f': filter_catalog (result); if (command=='f') return;
        }
    }
    write_catalog (result);
    if (exit_status) _exit (exit_status);
    if (command=='i') fprintf (stderr,"%sCreated %s.\n",opt.automatic?"":"\n",opt.output);
}

int
bos_catalog_command (WORD_LIST *list, const char *name, const char *syntax, const char *doc)
{
    static const char *names[]={"msgattrib","msgcat","msgcmp","msgcomm","msgconv","msgen",
        "msgexec","msgfilter","msggrep","msginit","msgmerge","msgunfmt","msguniq","recode-sr-latin"};
    for (size_t i=0;i<sizeof names/sizeof *names;i++) if (EQ (name,names[i])) command="abcdvefxgimurt"[i];
    words=list; po_program=name; usage=syntax; description=doc;
    int status=bos_run_apart_output (list,run_catalog);
    words=NULL;
    return status;
}
