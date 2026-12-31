/* SPDX-License-Identifier: MIT */
#include <config.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#include <unistd.h>
#include <sys/stat.h>
#include "loadables.h"
#include "finish-output.h"
#include "run-apart.h"
#include "gnu-longopt.h"

#include "zone-calendar.h"
#include <stdarg.h>
#include <limits.h>
#include <fcntl.h>

typedef int64_t Stamp;
enum { FOREVER = 1000000, MAX_CHANGE = 100000 };
typedef struct { char *file; int line; } Source;
typedef struct { int month, day, weekday, direction, clock, basis; } Date;
typedef struct Rule {
    char *name, *letters;
    int from, to, save, dst;
    Date date;
    Source at;
    struct Rule *next;
} Rule;
typedef struct Era {
    char *name, *rules, *format;
    int offset, year;
    Date until;
    Source at;
    struct Era *next;
} Era;
typedef struct Alias {
    char *target, *name;
    Source at;
    struct Alias *next;
} Alias;
typedef struct { Stamp time; int correction, rolling; } Leap;
static Rule *rules, **rule_end = &rules;
static Era *eras, **era_end = &eras;
static Alias *zone_links, *local_link;
static Leap leaps[1024];
static int nleaps, verbose, fat, errors;
static size_t input_bytes;
static Stamp low = INT64_MIN, high = INT64_MAX, expand = INT64_MIN, expires = INT64_MAX;
static Source loc;
static const char *directory = "/usr/share/zoneinfo";
static WORD_LIST *args;

static void report(int warning, const char *fmt, ...)
{
    if (warning==1 && !verbose) return;
    if (warning) fputs("warning: ", stderr);
    else errors++;
    fprintf(stderr, "\"%s\", line %d: ", loc.file, loc.line);
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
}

static void *alloc_zero(size_t size)
{
    void *p = calloc(1, size);
    if (!p) _exit(1);
    return p;
}

static int prefix(const char *s, const char *word)
{
    return *s && !strncasecmp(s, word, strlen(s));
}

static int number(char *s, int min, int max, const char *what)
{
    char *end;
    long v = strtol(s, &end, 10);
    if (*end || end == s || v < min || v > max) {
        report(0, "invalid %s", what);
        return min;
    }
    return v;
}

static int clock_value(char *s, int *basis, int *dst, const char *what)
{
    int sign = *s == '-' ? -1 : 1;
    if (*s == '+' || *s == '-') s++;
    long t = 0;
    for (int unit = 3600; unit && *s; unit /= 60) {
        char *end;
        if (!isdigit((unsigned char)*s)) goto bad;
        long v = strtol(s, &end, 10);
        if (v > (unit == 3600 ? 100000 : unit == 60 ? 59 : 60)) goto bad;
        t += v*unit;
        s = end;
        if (*s != ':') break;
        if (unit == 1 || !*++s) goto bad;
    }
    if (*s == '.') {
        report(1, "fractional seconds rejected by pre-2018 versions of zic");
        s++;
        size_t n = strspn(s, "0123456789");
        if (!n) goto bad;
        if (*s > '5' || (*s == '5' && (t%2 || strspn(s+1,"0") < n-1))) t++;
        s += n;
    }
    if (*s && s[1]) goto bad;
    if (basis) {
        if (*s && !strchr("ugzswUGZSW", *s)) goto bad;
        *basis = !*s || tolower(*s)=='w' ? 0 : tolower(*s)=='s' ? 1 : 2;
        if (t > ZR_DAY) report(1, "values over 24 hours not handled by pre-2007 versions of zic");
    } else if (dst) {
        if (*s && !strchr("dsDS", *s)) goto bad;
        *dst = *s ? tolower(*s)=='d' : t != 0;
    } else if (*s) goto bad;
    return sign*t;
bad:
    report(0, "invalid %s", what);
    return 0;
}

static Date date_fields(char **v, int n)
{
    static const char *months[] = {"January","February","March","April","May","June",
        "July","August","September","October","November","December"};
    static const char *days[] = {"Sunday","Monday","Tuesday","Wednesday","Thursday","Friday","Saturday"};
    Date d = {1,1,0,0,0,0};
    if (n > 0) {
        int m = 0;
        for (int i=0; i<12; i++) if (prefix(v[0], months[i])) m = m ? -1 : i+1;
        if (m < 1) report(0, "invalid month name");
        else d.month = m;
    }
    if (n > 2) d.clock = clock_value(v[2], &d.basis, NULL, "time of day");
    if (n > 1) {
        char *s = v[1];
        if (!strncasecmp(s,"last",4)) {
            s += 4;
            d.direction = -1;
            d.day = 0;
        } else if (strpbrk(s,"<>")) {
            char *p = strpbrk(s,"<>");
            d.direction = *p == '<' ? -1 : 1;
            *p++ = 0;
            if (*p == '=') p++;
            d.day = number(p,1,31,"day of month");
        } else d.day = number(s,1,31,"day of month");
        if (d.direction) {
            if (!strcasecmp(s,"Su") || !strcasecmp(s,"Sa"))
                report(1,"\"%s\" is ambiguous in pre-2017c zic",s);
            int w = -1;
            for (int i=0;i<7;i++) if (prefix(s,days[i])) w = w == -1 ? i : -2;
            if (w < 0) report(0,"invalid weekday name");
            else d.weekday = w;
        }
    }

    return d;
}

typedef struct { Source zone, rule; Stamp day; } MonthWarning;
static MonthWarning *warnings;
static int nwarn;
static Source zone_source, previous_rule;
static Stamp civil(int y, Date d)
{
    Stamp first = zr_days(y,d.month);
    Stamp next = d.month == 12 ? zr_days(y+1,1) : zr_days(y,d.month+1);
    Stamp day = d.day ? first+d.day-1 : next-1;
    if (day >= next && !(d.direction < 0 && d.month == 2 && d.day == 29))
        report(0,"invalid day of month");
    if (d.direction) {
        while ((day%7+11)%7 != d.weekday) day += d.direction;
        if (day < first || day >= next) {
            if (verbose && nwarn<MAX_CHANGE) {
                if (!warnings) warnings=alloc_zero(MAX_CHANGE*sizeof *warnings);
                warnings[nwarn++]=(MonthWarning){zone_source,loc,day};
            }
        }
    }
    return day*ZR_DAY + d.clock;
}

static void check_name(char *s)
{
    if (!*s || !strcmp(s,"-")) { report(0,"empty file name"); return; }
    if (*s == '/') report(0,"file name '%s' begins with '/'",s);
    else if (!*s || s[strlen(s)-1]=='/') report(0,"file name '%s' ends with '/'",s);
    for (char *p=s; *p; p++) {
        if (!isalpha((unsigned char)*p) && !strchr("/_-",*p))
            report(1,"file name '%s' contains byte '%c'",s,*p);
        if (p != s && p[-1]!='/') continue;
        size_t len = strcspn(p,"/");
        if (!len) report(0,"file name '%s' contains empty component",s);
        if ((len == 1 && *p=='.') || (len == 2 && !strncmp(p,"..",2)))
            report(0,"file name '%s' contains '%.*s' component",s,(int)len,p);
    }
}

static void add_zone_link(char *target, char *name)
{
    Alias **p=&zone_links;
    while (*p && strcmp((*p)->name,name)<0) p=&(*p)->next;
    if (*p && !strcmp((*p)->name,name)) *p=(*p)->next;
    Alias *a=alloc_zero(sizeof *a);
    *a=(Alias){target,name,loc,*p};
    *p=a;
}

static int parse(char **v, int n, int cont, int leap)
{
    if (leap) {
        int expiry = prefix(*v,"Expires");
        if (!expiry && !prefix(*v,"Leap")) { report(0,"input line of unknown type"); return 0; }
        if (n != (expiry ? 5 : 7)) {
            report(0,"wrong number of fields on %s line",expiry ? "Expires" : "Leap");
            return 0;
        }
        Date d = date_fields(v+2,3);
        Stamp t = civil(number(v[1],-99999,99999,"year"),d);
        if (t<0) report(0,"leap second precedes Epoch");
        if (expiry) expires = t;
        else if (nleaps == 1024) report(0,"too many leap seconds");
        else {
            int c = nleaps ? leaps[nleaps-1].correction : 0;
            if (strcmp(v[5],"+") && strcmp(v[5],"-")) report(0,"invalid CORRECTION field on Leap line");
            if (!prefix(v[6],"Rolling") && !prefix(v[6],"Stationary")) report(0,"invalid Rolling/Stationary field on Leap line");
            leaps[nleaps++] = (Leap){t+c,c+(*v[5]=='+' ? 1 : -1),prefix(v[6],"Rolling")};
        }
    } else if (!cont && prefix(*v,"Rule")) {
        if (n != 10) { report(0,"wrong number of fields on Rule line"); return 0; }
        Rule *r = alloc_zero(sizeof *r);
        r->at = loc;
        r->name = v[1];
        r->from = prefix(v[2],"minimum") ? -9999 : number(v[2],-99999,99999,"starting year");
        r->to = prefix(v[3],"only") ? r->from : prefix(v[3],"maximum") ? FOREVER :
            number(v[3],-99999,99999,"ending year");
        if (r->from > r->to) report(0,"starting year greater than ending year");
        if (strcmp(v[4],"-")) report(0,"year type \"%s\" is unsupported; use \"-\" instead",v[4]);
        r->date = date_fields(v+5,3);
        r->save = clock_value(v[8],NULL,&r->dst,"saved time");
        r->letters = strcmp(v[9],"-") ? v[9] : "";
        *rule_end = r;
        rule_end = &r->next;
    } else if (!cont && prefix(*v,"Link")) {
        if (n != 3) report(0,"wrong number of fields on Link line");
        else if (!strcmp(v[1],"-") || !*v[1]) report(0,"blank TARGET field on Link line");
        else if (!strcmp(v[1],v[2])) report(0,"link %s targets itself",v[1]);
        else { check_name(v[2]); add_zone_link(v[1],v[2]); }
    } else if (cont || prefix(*v,"Zone")) {
        if (n < (cont?3:5) || n > (cont?7:9)) {
            report(0,"wrong number of fields on %s line",cont?"Zone continuation":"Zone");
            return 0;
        }
        Era *e = alloc_zero(sizeof *e);
        e->at = loc;
        if (!cont) {
            e->name = v[1];
            check_name(e->name);
            for (Era *old=eras; old; old=old->next)
                if (old->name && !strcmp(e->name,old->name))
                    report(0,"duplicate zone name %s (file \"%s\", line %d)",e->name,old->at.file,old->at.line);
            v += 2;
            n -= 2;
        }
        e->offset = clock_value(v[0],NULL,NULL,"UT offset");
        e->rules = v[1];
        e->format = v[2];
        char *p = strchr(v[2],'%');
        if (p && (!p[1] || !strchr("sz",p[1]) || strchr(p+2,'%') || strchr(v[2],'/')))
            report(0,"invalid abbreviation format");

        e->year = n > 3 ? number(v[3],-99999,99999,"year") : FOREVER;
        e->until = date_fields(v+4,n-4);
        if (e->year!=FOREVER && e->until.day>28) {
            int month=e->until.month;
            int length=month==12 ? 31 : zr_days(e->year,month+1)-zr_days(e->year,month);
            if (e->until.day>length && !(month==2 && e->until.day==29 && e->until.direction<0))
                report(0,"invalid day of month");
        }
        if (p && p[1]=='z') report(1,"format '%%z' not handled by pre-2015 versions of zic");
        *era_end = e;
        era_end = &e->next;
        return n > 3;
    } else report(0,"input line of unknown type");
    return 0;
}

static void read_input(char *name, int leap)
{
    FILE *f = !strcmp(name,"-") ? stdin : fopen(name,"r");
    if (!f) { fprintf(stderr,"zic: Can't open %s: %s\n",name,strerror(errno)); _exit(1); }
    loc = (Source){f == stdin ? "standard input" : name,0};
    char buf[16386];
    int cont = 0;
    while (fgets(buf,sizeof buf,f)) {
        loc.line++;
        input_bytes+=strlen(buf);
        if (input_bytes>64*1024*1024) { report(0,"input too large"); _exit(1); }
        if (!strchr(buf,'\n') && !feof(f)) { report(0,"line too long"); _exit(1); }
        char *v[12], *p = savestring(buf);
        int n = 0;
        while (n < 12) {
            p += strspn(p," \t\r\n");
            if (!*p || *p=='#') break;
            char *q = v[n++] = p;
            int quote = 0;
            while (*p && (quote || (!isspace((unsigned char)*p) && *p!='#'))) {
                if (*p=='"') quote ^= 1;
                else *q++ = *p;
                p++;
            }
            if (quote) { report(0,"Odd number of quotation marks"); _exit(1); }
            int end = !*p || *p=='#';
            *q = 0;
            if (end) break;
            p++;
        }
        if (n) {
            int before=errors;
            cont = parse(v,n,cont,leap) && before==errors;
        }
    }
    if (cont) loc.line++;
    if (cont) report(0,"expected continuation line not found");
    if (ferror(f)) report(0,"read error");
    if (f != stdin) fclose(f);
}

/* Types are interned in rule order. The type in effect on entry to an
   era is filled in after its transitions have been calculated. */
typedef struct { int offset, dst, basis; char name[128]; } Kind;
typedef struct { Stamp time; int kind; } Change;
typedef struct { Stamp local; Rule *rule; } Event;
static Kind kinds[256];
static int nk, nc, initial, version;
static Change *changes;
static Event *events;
static char footer[512];

static void abbreviation(char *out, Era *e, int save, int dst, char *letters)
{
    char *fmt=e->format, *slash=strchr(fmt,'/'), *p=strchr(fmt,'%');
    if (slash) {
        if (dst) strcpy(out,slash+1);
        else { memcpy(out,fmt,slash-fmt); out[slash-fmt]=0; }
    } else if (p) {
        char digits[32];
        if (p[1]=='z') {
            int off = e->offset+save, t=abs(off);
            snprintf(digits,sizeof digits,"%c%02d%02d%02d",off<0?'-':'+',t/3600,t/60%60,t%60);
            if (t < 360000 && !(t%60)) digits[t%3600 ? 5 : 3] = 0;
            letters = digits;
        }
        snprintf(out,128,"%.*s%s%s",(int)(p-fmt),fmt,letters,p+2);
    } else strcpy(out,fmt);
}

static int kind(Era *e, int save, int dst, int basis, char *letters)
{
    Kind k = {e->offset+save,dst,fat ? basis : 0,""};
    abbreviation(k.name,e,save,dst,letters);
    for (int i=0;i<nk;i++)
        if (k.offset==kinds[i].offset && dst==kinds[i].dst && k.basis==kinds[i].basis &&
            !strcmp(k.name,kinds[i].name)) return i;
    if (nk >= 254) { report(0,"too many local time types"); _exit(1); }
    size_t len = strlen(k.name);
    if (strspn(k.name,"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+-") < len)
        report(2,"time zone abbreviation differs from POSIX standard (%s)",k.name);
    else if (len>6) report(2,"time zone abbreviation has too many characters (%s)",k.name);
    else if (len<3 && !errors) report(1,"time zone abbreviation has fewer than 3 characters (%s)",k.name);
    kinds[nk] = k;
    return nk++;
}

static void append_clock(char *p, int t)
{
    int a = abs(t);
    p += sprintf(p,"%s%d",t<0?"-":"",a/3600);
    if (a%3600) p += sprintf(p,":%02d",a/60%60);
    if (a%60) sprintf(p,":%02d",a%60);
}

static void append_zone(Era *e, int save, int dst, char *letters, int offset)
{
    char name[128];
    abbreviation(name,e,save,dst,letters);
    sprintf(footer+strlen(footer),strspn(name,"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")==strlen(name)
            ? "%s" : "<%s>",name);
    if (offset != INT_MAX) append_clock(footer+strlen(footer),-offset);
}

static void append_date(Date d, int base, int prev)
{
    int t=d.clock + (d.basis==2 ? base : 0) + (d.basis ? prev : 0);
    char *p=footer+strlen(footer);
    if (!d.direction) {
        int day = zr_days(2001,d.month)-zr_days(2001,1)+d.day;
        sprintf(p,",J%d",day);
    } else {
        int week=5, wd=d.weekday;
        if (d.day) {
            int start=d.day-(d.direction<0 ? 6 : 0);
            int shift=(start-1+70)%7;
            if (shift>3) shift-=7;
            if (shift) version='3';
            week=(start-shift-1)/7+1;
            wd=(wd-shift+7)%7;
            t += shift*ZR_DAY;
        }
        sprintf(p,",M%d.%d.%d",d.month,week,wd);
    }
    if (t<0 || t>ZR_DAY) version='3';
    if (t!=7200) {
        strcat(footer,"/");
        append_clock(footer+strlen(footer),t);
    }
}

static int compare_events(const void *a,const void *b)
{
    const Event *x=a,*y=b;
    return (x->local>y->local)-(x->local<y->local);
}

static Stamp utc(Stamp t, int basis, int base, int save)
{
    return t - (basis==2 ? 0 : base) - (basis ? 0 : save);
}

static void push(Stamp time,int index)
{
    if (nc == MAX_CHANGE) { report(0,"too many transitions"); _exit(1); }
    changes[nc++] = (Change){time,index};
}

static int compare_warning(const void *a, const void *b)
{
    const MonthWarning *x=a, *y=b;
    if (x->zone.line!=y->zone.line) return x->zone.line-y->zone.line;
    return (x->day>y->day)-(x->day<y->day);
}

static void compile(Era *first)
{
    Stamp start = INT64_MIN;
    int basis = 0, keep=-1;
    Source prior_source=loc, prior_rule=previous_rule;
    nwarn=0;
    nk = nc = 0;
    version = '2';
    *footer = 0;
    if (low!=INT64_MIN || high!=INT64_MAX) kinds[nk++] = (Kind){0,0,0,"-00"};
    for (Era *e=first; e && (e==first || !e->name); e=e->next) {
        loc=e->at;
        previous_rule=(Source){0};
        if (strlen(e->format)>100) { report(0,"time zone abbreviation too long"); return; }
        int last=e->year==FOREVER;
        Stamp end = last ? INT64_MAX : civil(e->year,e->until);
        int maxyear = last ? 2037 : e->year+1;
        Rule *annual[2]={0}, *standard=NULL;
        int named=0;
        for (Rule *r=rules;r;r=r->next) if (!strcmp(r->name,e->rules)) {
            named=1;
            if (!r->dst && !standard) standard=r;
            if (r->to==FOREVER) annual[r->dst]=r;
            int y = r->to==FOREVER ? r->from : r->to;
            if (last && maxyear<y) maxyear=y;
        }
        int recurring = last && annual[0] && annual[1];
        if (last && start!=INT64_MIN && zr_year(start)>maxyear) maxyear=zr_year(start)+1;
        Stamp cutoff = high!=INT64_MAX ? high : expand;
        if (low>cutoff) cutoff=low;
        if (recurring && cutoff>0 && zr_year(cutoff)>maxyear) {
            if (zr_year(cutoff)>100000) { report(0,"too many transitions"); return; }
            maxyear=zr_year(cutoff);
        }
        zone_source=e->at;
        int ne=0;
        if (named) for (Rule *r=rules;r;r=r->next) if (!strcmp(r->name,e->rules)) {
            loc=r->at;
            for (int y=r->from; y<=r->to && y<=maxyear; y++) {
                if (ne==MAX_CHANGE) { report(0,"too many transitions"); return; }
                events[ne++] = (Event){civil(y,r->date),r};
            }
        }
        loc=e->at;
        qsort(events,ne,sizeof *events,compare_events);
        int save=0, dst=0;
        char *letters=standard ? standard->letters : "";
        if (!named) {
            save=clock_value(e->rules,NULL,&dst,"saved time");
            if (strstr(e->format,"%s")) report(0,"%%s in ruleless zone");
        }
        int entry=nc, have=0, entry_save=save, entry_dst=dst;
        char *entry_letters=letters;
        if (start!=INT64_MIN) push(start,-1);
        int permanent = ne;
        if (recurring) while (permanent && events[permanent-1].rule->to==FOREVER) permanent--;
        int final_seen = start!=INT64_MIN && !permanent;
        for (int i=0;i<ne;i++) {
            Rule *r=events[i].rule;
            Stamp t=utc(events[i].local,r->date.basis,e->offset,save);
            if (!last && t>=utc(end,e->until.basis,e->offset,save)) break;
            save=r->save; dst=r->dst; letters=r->letters;
            if (t<start) {
                entry_save=save; entry_dst=dst; entry_letters=letters;
                if (i+1>=permanent) final_seen=1;

                continue;
            }

            if (recurring && !fat && final_seen && keep<0) keep=nc-1;
            /* Once all remaining rules repeat, the POSIX footer suffices
               unless the caller asked for redundant transitions. */
            if (recurring && !fat && final_seen && t>start && t>=cutoff) break;
            if (recurring && i>=permanent) final_seen=1;
            int k=kind(e,save,dst,r->date.basis,letters);
            if (previous_rule.file && r->at.line>previous_rule.line) previous_rule=r->at;
            if (t==start) { changes[entry].kind=k; previous_rule=r->at; }
            else push(t,k);
            if (!have && !dst && start==INT64_MIN) {
                entry_letters=letters;
                basis=r->date.basis;
                have=1;
            }
        }
        int k=kind(e,entry_save,entry_dst,basis,entry_letters);
        if (start==INT64_MIN) initial=k;
        else if (changes[entry].kind<0) changes[entry].kind=k;
        if (last && high==INT64_MAX) {
            if (recurring) {
                Rule *s=annual[0], *d=annual[1];
                append_zone(e,s->save,0,s->letters,e->offset+s->save);
                append_zone(e,d->save,1,d->letters,d->save==s->save+3600 ? INT_MAX : e->offset+d->save);
                append_date(d->date,e->offset,s->save);
                append_date(s->date,e->offset,d->save);
            } else if (!dst) append_zone(e,save,0,letters,e->offset+save);
            else {
                if (save<0) append_zone(e,save,1,letters,e->offset);
                else {
                    strcpy(footer,"XXX");
                    append_clock(footer+3,-e->offset-2*save);
                }
                append_zone(e,save,1,letters,e->offset+save);
                strcat(footer,",0/0,J365/");
                append_clock(footer+strlen(footer),ZR_DAY-abs(save));
            }
        }
        if (!last) {
            Stamp next=utc(end,e->until.basis,e->offset,save);
            if (next<=start) report(0,"Zone continuation line end time is not after end time of previous line");
            basis=e->until.basis;
            start=next;
        }
    }
    Source end_source=loc;
    loc=prior_source;
    char *suffix="";
    if (prior_rule.file && asprintf(&suffix," (rule from \"%s\", line %d)",prior_rule.file,prior_rule.line)<0) _exit(1);
    if (!*footer) report(1,"no proleptic TZ string for zone %s%s",first->name,suffix);
    else if (version=='3' || strstr(footer,"/24"))
        report(1,"%s: pre-%s clients may mishandle distant timestamps%s",first->name,version=='3'?"2013":"1994",suffix);
    if (nwarn) qsort(warnings,nwarn,sizeof *warnings,compare_warning);
    for (int i=0;i<nwarn;i++) {
        loc=warnings[i].zone;
        Source r=warnings[i].rule;
        report(1,"rule goes past start/end of month; will not work with pre-2004 versions of zic (rule from \"%s\", line %d)",r.file,r.line);
    }
    loc=end_source;
    if (expires!=INT64_MAX) {
        version='4';
        report(1,"%s: pre-2021b clients may mishandle leap second expiry",first->name);
    }
    /* Merge changes whose wall times overlap at an era boundary. */
    int count=0;
    for (int i=0;i<nc;i++) {
        Change c=changes[i];
        if (count) {
            Change *prev=&changes[count-1];
            Kind before=kinds[count>1 ? changes[count-2].kind : initial];
            Kind a=kinds[prev->kind], b=kinds[c.kind];
            if (c.time+a.offset<=prev->time+before.offset) {
                prev->kind=c.kind;
                continue;
            }
            if (a.offset==b.offset && a.dst==b.dst && !strcmp(a.name,b.name) &&
                (fat || (i!=keep && i+1<nc) || !strchr(footer,','))) continue;
        }
        for (int j=nleaps-1;j>=0;j--)
            if (c.time>=leaps[j].time-(j ? leaps[j-1].correction : 0)) { c.time+=leaps[j].correction; break; }
        changes[count++]=c;
    }
    nc=count;
}

static void big(FILE *f, uint64_t x, int bytes)
{
    while (bytes--) putc((unsigned char)(x>>(8*bytes)),f);
}

static void block(FILE *f, int width)
{
    int stub = !fat && width==4;
    Stamp min = width==4 ? INT32_MIN : INT64_MIN, max = width==4 ? INT32_MAX : INT64_MAX;
    Stamp from = low>min ? low : min;
    int prior = initial, first=0, last=0;
    while (first<nc && changes[first].time<from) prior=changes[first++].kind;
    last=first;
    while (last<nc && changes[last].time<=max && changes[last].time<high) last++;
    int head = ((low>=min && low!=INT64_MIN) || first) && from<=max && from<high &&
        (first==last || changes[first].time!=from);
    int tail = high!=INT64_MAX && high<=max && high>=min;
    int base = (low>=min && low!=INT64_MIN) || high<=min ? 0 : initial;
    if (low<min && low!=INT64_MIN)
        for (int i=0;i<first && changes[i].time<low;i++) base=changes[i].kind;
    int used[256]={0}, map[256]={0}, order[256], index[256]={0};
    int count=0, chars=0, std=0, ut=0;
    char names[32768];
    if (stub) {
        first=last=head=tail=0;
        kinds[255]=(Kind){0};
        base=255;
    }
    used[base]=1;
    if (head) used[prior]=1;
    if (tail) used[0]=1;
    for (int i=first;i<last;i++) used[changes[i].kind]=1;
    for (int i=0;i<256;i++) if (used[i]) {
        Kind k=kinds[i];
        map[i]=count; order[count++]=i;
        if (k.basis) std=1;
        if (k.basis==2) ut=1;
        int pos=0;
        while (pos<chars && strcmp(names+pos,k.name)) pos++;
        if (pos==chars) {
            strcpy(names+chars,k.name);
            chars+=strlen(k.name)+1;
        }
        if (pos>255) { report(0,"too many characters in time zone abbreviations"); _exit(1); }
        index[i]=pos;
    }
    /* The default type is exchanged with the first record. The flag
       vectors and abbreviation pool retain their original order. */
    int flags[256];
    memcpy(flags,order,count*sizeof *order);
    int zero=order[0];
    order[map[base]]=zero;
    order[0]=base;
    map[zero]=map[base];
    map[base]=0;
    if (fat) {
        for (int d=1;d>=0;d--) {
            int final=-1, recent=-1;
            for (int j=0;j<count;j++) if (kinds[flags[j]].dst==d) final=flags[j];
            for (int j=first;j<last;j++) if (kinds[changes[j].kind].dst==d) recent=changes[j].kind;
            if (recent>=0 && count<256 &&
                (kinds[final].offset!=kinds[recent].offset || (base!=zero && low==INT64_MIN && high==INT64_MAX))) {
                order[count]=flags[count]=recent;
                count++;
            }
        }
    }
    int nl=0;
    if (!stub) for (int i=0;i<nleaps;i++)
        if (leaps[i].time>=from && leaps[i].time<=max && leaps[i].time<high) nl++;
    fwrite("TZif",1,4,f);
    putc(version,f);
    for (int i=0;i<15;i++) putc(0,f);
    big(f,ut*count,4); big(f,std*count,4); big(f,nl,4);
    big(f,last-first+head+tail,4); big(f,count,4); big(f,chars,4);
    if (head) big(f,from,width);
    for (int i=first;i<last;i++) big(f,changes[i].time,width);
    if (tail) big(f,high,width);
    if (head) putc(map[prior],f);
    for (int i=first;i<last;i++) putc(map[changes[i].kind],f);
    if (tail) putc(map[0],f);
    for (int i=0;i<count;i++) {
        int j=order[i];
        big(f,kinds[j].offset,4);
        putc(kinds[j].dst,f); putc(index[j],f);
    }
    fwrite(names,1,chars,f);
    if (!stub) for (int i=0;i<nleaps;i++) {
        Stamp t=leaps[i].time;
        if (t<from || t>max || t>=high) continue;
        if (leaps[i].rolling) {
            int j=0;
            while (j<nc && changes[j].time<=t) j++;
            t-=kinds[j ? changes[j-1].kind : initial].offset;
        }
        big(f,t,width); big(f,leaps[i].correction,4);
    }
    if (std) for (int i=0;i<count;i++) putc(kinds[flags[i]].basis>0,f);
    if (ut) for (int i=0;i<count;i++) putc(kinds[flags[i]].basis==2,f);
}

static char *path_for(const char *name, int parents)
{
    char *s;
    if (*name=='/') s=savestring(name);
    else if (asprintf(&s,"%s/%s",directory,name)<0) _exit(1);
    if (parents) for (char *p=s+1; *p; p++) if (*p=='/') {
        *p=0;
        if (mkdir(s,0755) && errno!=EEXIST) {
            fprintf(stderr,"zic: Can't create directory %s: %s\n",s,strerror(errno));
            _exit(1);
        }
        *p='/';
    }
    return s;
}

static void write_zone(char *name)
{
    char *path=path_for(name,1), *temp;
    if (asprintf(&temp,"%s.XXXXXX",path)<0) _exit(1);
    int fd=mkstemp(temp);
    FILE *f=fd<0 ? NULL : fdopen(fd,"wb");
    if (f) {
        mode_t mask=umask(0);
        umask(mask);
        fchmod(fd,0644 & ~mask);
        block(f,4); block(f,8);
        fprintf(f,"\n%s\n",footer);
        if (!ferror(f) && !fclose(f) && !rename(temp,path)) return;
    }
    int err=errno;
    if (fd>=0) unlink(temp);
    fprintf(stderr,"zic: Can't create %s: %s\n",path,strerror(err));
    _exit(1);
}

static int create_link(const char *src, const char *tmp, Alias *a, const char *path)
{
    struct stat st;
    if (a==local_link && !lstat(path,&st) && S_ISLNK(st.st_mode)) {
        if (stat(src,&st)) return -1;
        const char *value=src;
        if (!strchr(a->name,'/')) value=a->target;
        else if (*src!='/' && *path!='/') {
            value=realpath(src,NULL);
            if (!value) return -1;
        }
        return symlink(value,tmp);
    }
    if (!link(src,tmp)) return 0;
    if (errno!=EXDEV) return -1;
    char *absolute=realpath(src,NULL);
    return absolute ? symlink(absolute,tmp) : -1;
}

static void make_links(void)
{
    for (Alias *a=zone_links;a;a=a->next) {
        loc=a->at;
        char *name=a->name, *target=a->target;
        int hops=0;
        for (;;) {
            Alias *next=zone_links;
            while (next && strcmp(next->name,target)) next=next->next;
            if (!next) break;
            if (++hops==1) report(1,"link %s targeting link %s%s",name,target,
                strcmp(name,target)<0 ? " mishandled by pre-2023 zic" : "");
            if (next==a || hops>1000) {
                report(0,"\"Link %s %s\" is part of a link cycle",a->target,name);
                return;
            }
            target=next->target;
        }
        char *path=path_for(name,strcmp(target,"-")!=0);
        if (!strcmp(target,"-")) {
            if (unlink(path) && errno!=ENOENT) report(0,"cannot remove link");
            continue;
        }
        char *src=path_for(target,0), *tmp;
        if (asprintf(&tmp,"%s.XXXXXX",path)<0) _exit(1);
        int fd=mkstemp(tmp);
        if (fd>=0) { close(fd); unlink(tmp); }
        if (fd<0 || create_link(src,tmp,a,path) || rename(tmp,path)) {
            fprintf(stderr,"zic: Can't link %s/%s to %s/%s: %s\n",directory,target,directory,name,strerror(errno));
            if (fd>=0) unlink(tmp);
            errors++;
        } else unlink(tmp);
    }
}

static void usage(FILE *f)
{
    fprintf(f,"zic: usage is zic [ --version ] [ --help ] [ -v ] \\\n"
        "\t[ -b {slim|fat} ] [ -d directory ] [ -l localtime ] [ -L leapseconds ] \\\n"
        "\t[ -p posixrules ] [ -r '[@lo][/@hi]' ] [ -R '@hi' ] \\\n"
        "\t[ -t localtime-link ] \\\n\t[ filename ... ]\n");
}

static int timestamp(const char **p, Stamp *value)
{
    if (**p!='@') return 0;
    char *end;
    errno=0;
    *value=strtoll(++*p,&end,10);
    if (errno || end==*p) return 0;
    *p=end;
    return 1;
}

static void run(int argc, char **argv)
{
    bos_pipe_as_given();
    for (int i=1;i<argc;i++) {
        if (!strcmp(argv[i],"--help")) { usage(stdout); _exit(bos_finish_output(0)); }
        if (!strcmp(argv[i],"--version")) { puts("zic (Debian GLIBC 2.41-12+deb13u6) 2.41"); _exit(bos_finish_output(0)); }
    }
    bos_getopt g;
    bos_getopt_init(&g,"zic","b:d:l:L:p:r:R:st:vy:",NULL,args);
    g.no_hint=g.short_only=1;
    char *opts[256]={0};
    int c;
    while ((c=bos_getopt_next(&g))!=-1) {
        if (c=='v') { verbose=1; continue; }
        if (c=='s'||c=='y') { fprintf(stderr,"warning: -%c ignored\n",c); continue; }
        if (c=='?' || c<0 || c>255) { usage(stderr); _exit(1); }
        const char *s=g.optarg;
        if (c=='b') {
            if (strcmp(s,"slim") && strcmp(s,"fat")) {
                fprintf(stderr,"invalid option: -b '%s'\n",s); _exit(1);
            }
            if (opts[c] && strcmp(opts[c],s)) { fputs("incompatible -b options\n",stderr); _exit(1); }
            fat=!strcmp(s,"fat");
        } else if (opts[c]) {
            fprintf(stderr,"zic: More than one -%c option specified\n",c); _exit(1);
        }
        opts[c]=(char *)s;
        if (c=='d') directory=s;
        if (c=='r') {
            int ok=*s!=0;
            if (*s=='@') ok=timestamp(&s,&low);
            if (*s=='/') { s++; ok=ok && timestamp(&s,&high); }
            if (!ok || *s || low>=high) {
                fprintf(stderr,"zic: invalid time range: %s\n",g.optarg); _exit(1);
            }
        }
        if (c=='R' && (!timestamp(&s,&expand) || *s)) {
            fprintf(stderr,"zic: invalid time: %s\n",g.optarg); _exit(1);
        }
    }
    changes=alloc_zero(MAX_CHANGE*sizeof *changes);
    events=alloc_zero(MAX_CHANGE*sizeof *events);
    if (expand>high) { fputs("zic: -R time exceeds -r cutoff\n",stderr); _exit(1); }
    if (g.noperands && opts['L']) read_input(opts['L'],1);
    if (nleaps>1) {
        loc.line++;
        for (int i=1;i<nleaps;i++)
            if (leaps[i].time-leaps[i-1].time<28*ZR_DAY-1)
                report(0,"Leap seconds too close together");
    }
    if (expires!=INT64_MAX && nleaps<1024) {
        int correction=nleaps ? leaps[nleaps-1].correction : 0;
        leaps[nleaps++]=(Leap){expires+correction,correction,0};
    }
    for (int i=0;i<g.noperands;i++) read_input(g.operands[i],0);
    if (errors) _exit(1);
    struct stat st;
    errno=0;
    if ((eras || zone_links || opts['l'] || opts['p']) &&
        ((!stat(directory,&st) && !S_ISDIR(st.st_mode)) || errno==ENOTDIR)) {
        fprintf(stderr,"zic: Can't chdir to %s: Not a directory\n",directory);
        _exit(1);
    }
    for (Era *e=eras;e;e=e->next) loc=e->at;
    for (Era *e=eras;e;e=e->next) if (e->name) {
        compile(e);
        if (!errors) write_zone(e->name);
    }
    if (errors) _exit(1);
    if (opts['l']) {
        char *name=opts['t'] ? opts['t'] : "/etc/localtime";
        add_zone_link(opts['l'],name);
        local_link=zone_links;
        while (local_link && strcmp(local_link->name,name)) local_link=local_link->next;
    }
    if (opts['p']) add_zone_link(opts['p'],"posixrules");
    make_links();
    if (errors) _exit(1);
}

int zic_builtin(WORD_LIST *list)
{
    args = list;
    int result = bos_run_apart(list, run);
    args = NULL;
    return result;
}
char *zic_doc[] = {"zic [OPTION...] [FILE...]", NULL};
struct builtin zic_struct = {
    "zic", zic_builtin, BUILTIN_ENABLED, zic_doc, "zic [OPTION...] [FILE...]", 0
};
