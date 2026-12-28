/* SPDX-License-Identifier: MIT */
/* dialog.c — dialog(1) / whiptail(1) widget surface for bash-os
 *
 * --- LICENSE ---
 * MIT License
 *
 * Copyright (c) 2026 bash_linux contributors
 *
 * Permission is hereby granted, free of charge, to any person obtaining
 * a copy of this software and associated documentation files (the
 * "Software"), to deal in the Software without restriction, including
 * without limitation the rights to use, copy, modify, merge, publish,
 * distribute, sublicense, and/or sell copies of the Software. See the
 * full MIT text for the standard disclaimer.
 *
 * When statically linked into GNU Bash the combined binary is governed
 * by GPL-3+ (bash's license); MIT is GPL-3+-compatible.
 */

#include <config.h>

#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <ctype.h>
#include <limits.h>
#include <termios.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <poll.h>
#include <signal.h>

#include "loadables.h"
#include "run-apart.h"
#include "_bl_key_bl_key.h"
#include <stdarg.h>
#include <time.h>
#include <strings.h>
#include <dirent.h>

#define EQ(a,b) (strcmp((a),(b)) == 0)
#define TEXT_LIMIT 1048576
#define VERSION_LINE "Version: 1.3-20250116\n"
enum { OKAY, CANCEL, HELP_BUTTON, EXTRA, ITEM_HELP, TIMED, ERROR_RESULT, ESCAPE };
enum kind {
    NONE, MSG, YES, INFO, INPUT, PASSWORD, TEXT, MENU, CHECK, RADIO, GAUGE,
    INPUTMENU, TREE, BUILD, FORM, MIXEDFORM, PASSFORM, CALENDAR, TIMEBOX,
    RANGE, PAUSEBOX, EDIT, FSELECT, DSELECT, TAIL, TAILBG, MIXEDGAUGE,
    PROGRAM, PROGRESS, PRG
};
static const char *const names[] = {
    "", "msgbox","yesno","infobox","inputbox","passwordbox","textbox",
    "menu","checklist","radiolist","gauge","inputmenu","treeview","buildlist",
    "form","mixedform","passwordform","calendar","timebox","rangebox","pause",
    "editbox","fselect","dselect","tailbox","tailboxbg","mixedgauge",
    "programbox","progressbox","prgbox"
};

/* Options are indexed by spelling. Whiptail permits interspersed options,
   dialog starts a new set of common options after each box. */
enum option_id {
    TITLE, BACK, DEFNO, DEFAULT_ITEM, NOCANCEL, NOTAGS, NOITEM, SEPARATE,
    FD, YESLABEL, NOLABEL, OKLABEL, CANLABEL, CLEAR, FULL, TOPLEFT, SCROLL,
    STDOUT_OPT, STDERR_OPT, INFD, SHADOW_OFF, ASCII, NOLINES, BEGIN, TIMEOUT,
    SLEEP, PRINTSIZE, DEFAULT_BUTTON, NOOK, EXTRA_BTN, EXTRA_LABEL,
    HELP_BTN, HELP_LABEL, HELP_STATUS, HELP_TAGS, ITEMHELP, LASTKEY,
    INSECURE, MAXINPUT, OUTSEP, WSEP, QUOTED, SINGLE, VISIT, NOHOT, REORDER,
    DATEFMT, TIMEFMT, WEEK, EXITLABEL, HLINE, HFILE, BEEP, AFTER, ERASE,
    TRIM, COLORS, TABLEN, TABCORRECT, CRWRAP, NOEXPAND, NOCOLLAPSE,
    ASPECT, COLUMN, IGNORE_OPT, KEEP, KEEP_TITE, NOMOUSE, CURSOR_OFF,
    NOKILL, SIZEERR, COLORMODE, TRACE, COUNT_OPT
};
static const char *const options[] = {
    "title","backtitle","defaultno","default-item","nocancel","notags","noitem",
    "separate-output","output-fd","yes-button","no-button","ok-button",
    "cancel-button","clear","fullbuttons","topleft","scrolltext",
    "stdout","stderr","input-fd","no-shadow","ascii-lines","no-lines","begin",
    "timeout","sleep","print-size","default-button","no-ok","extra-button",
    "extra-label","help-button","help-label","help-status","help-tags","item-help",
    "last-key","insecure","max-input","output-separator","separate-widget",
    "quoted","single-quoted","visit-items","no-hot-list","reorder","date-format",
    "time-format","week-start","exit-label","hline","hfile","beep","beep-after",
    "erase-on-exit","trim","colors","tab-len","tab-correct","cr-wrap",
    "no-nl-expand","no-collapse","aspect","column-separator","ignore",
    "keep-window","keep-tite","no-mouse","cursor-off-label","no-kill",
    "size-err","color-mode","trace"
};
static const char *const switch_aliases[] = {
    [NOCANCEL]="no-cancel",[NOTAGS]="no-tags",[NOITEM]="no-items",
    [YESLABEL]="yes-label",[NOLABEL]="no-label",[OKLABEL]="ok-label",
    [CANLABEL]="cancel-label"
};
static const char *option_name(int i, int wt)
{
    if (wt) return i <= SCROLL ? options[i] : NULL;
    if (i >= FULL && i <= SCROLL) return i == SCROLL ? "scrollbar" : NULL;
    return i <= CANLABEL && switch_aliases[i] ? switch_aliases[i] : options[i];
}
static int numeric(int i)
{
    return i==FD || i==INFD || i==TIMEOUT || i==SLEEP || i==MAXINPUT ||
        i==TABLEN || i==ASPECT || i==COLORMODE || i==BEGIN;
}
static int takes_value(int i)
{
    return numeric(i) || i==TITLE || i==BACK || i==DEFAULT_ITEM ||
        (i>=YESLABEL && i<=CANLABEL) || i==DEFAULT_BUTTON || i==EXTRA_LABEL ||
        i==HELP_LABEL || i==OUTSEP || i==WSEP || (i>=DATEFMT && i<=HFILE) ||
        i==COLUMN || i==TRACE;
}

typedef struct {
    char *tag, *item, *help, *value;
    int on, depth, type, y,x,iy,ix,len,limit;
} Row;
typedef struct {
    enum kind kind;
    char *prompt, *value;
    const char *path;
    int h,w,y,x, list_h, count, current, offset, cursor, focus, nbuttons;
    int buttons[4], button, last, min,max,number, field;
    const char *labels[4];
    Row *row;
    struct tm date;
    int list, form, edit, file, multi;
} Box;
static const char *opt[COUNT_OPT];
static int tty=-1;
static int wt, line_mode, in, out, screen, rows, cols, begin_x, printed;
static struct termios saved;
static int raw, active;
static volatile sig_atomic_t stopped, resized;
static const char *fallback(int i,const char *s) { return opt[i]?opt[i]:s; }
static int clamp(int v,int lo,int hi) { return v<lo?lo:v>hi?hi:v; }
static int number(const char *s,int *v)
{
    char *end;
    errno=0;
    long n=strtol(s,&end,0);
    if (end==s || *end || errno || n<INT_MIN || n>INT_MAX) return 0;
    *v=(int)n;
    return 1;
}
static int val(const char *s)
{
    int v=0;
    if (s) number(s,&v);
    return v;
}
static void restore(void)
{
    if (raw) tcsetattr(in,TCSANOW,&saved);
    raw=0;
    if (active) {
        dprintf(screen,"\033[0m\033[?25h\033[?1l\033>");
        if (opt[CLEAR] || opt[ERASE]) dprintf(screen,"\033[2J\033[H");
        if (wt || opt[KEEP_TITE]) dprintf(screen,"\033[?1049l");
        else dprintf(screen,"\033[%d;1H",rows);
        active=0;
    }
}
static void finish(int result) __attribute__((noreturn));
static void finish(int result)
{
    static const char *const vars[]={"DIALOG_OK","DIALOG_CANCEL","DIALOG_HELP",
        "DIALOG_EXTRA","DIALOG_ITEM_HELP","DIALOG_TIMEOUT","DIALOG_ERROR","DIALOG_ESC"};
    restore();
    int code=result==ITEM_HELP?2:result>=TIMED?255:result;
    if (!wt) {
        if (result==ITEM_HELP && !getenv(vars[ITEM_HELP])) result=HELP_BUTTON;
        if (result==TIMED) {
            if (!getenv(vars[TIMED])) result=ESCAPE;
            else dprintf(2,"\ntimeout\n");
        }
        const char *v=getenv(vars[result]);
        if (v) number(v,&code);
    }
    _exit(code);
}
static void failure(const char *fmt,...) __attribute__((noreturn));
static void failure(const char *fmt,...)
{
    restore();
    va_list ap;
    va_start(ap,fmt);
    dprintf(2,"\n");
    vdprintf(2,fmt,ap);
    va_end(ap);
    dprintf(2,".\nUse --help to list options.\n\n\n");
    finish(ERROR_RESULT);
}
static void *space(size_t n,size_t size)
{
    void *p=calloc(n?n:1,size);
    if (!p) failure("Out of memory");
    return p;
}
static char *copy_text(const char *s,size_t len)
{
    char *p=space(len+1,1);
    memcpy(p,s,strnlen(s,len));
    return p;
}
static void usage(int fd) __attribute__((noreturn));
static void usage(int fd)
{
    if (!wt) dprintf(fd,"cdialog (ComeOn Dialog!) version 1.3-20250116\n"
        "Usage: dialog <options> { --and-widget <options> }\n"
        "Choose a box and supply a prompt, height and width. Zero selects automatic sizing.\n"
        "  --create-rc FILE  --print-version  --print-size  --print-maxsize\n"
        "  --print-text-only TEXT H W  --print-text-size TEXT H W\n");
    dprintf(fd,"Box options: \n");
    for (int i=1;i<=(wt?GAUGE:PRG);i++) {
        const char *args="";
        switch(i) {
        case INPUT: case PASSWORD: args=" [INITIAL]";break;
        case CHECK: case RADIO: case BUILD: args=" ROWS TAG ITEM STATUS ...";break;
        case MENU: case INPUTMENU: args=" ROWS TAG ITEM ...";break;
        case TREE: args=" ROWS TAG ITEM STATUS DEPTH ...";break;
        case FORM: case PASSFORM: case MIXEDFORM: args=" ROWS LABEL Y X VALUE Y X WIDTH LIMIT ...";break;
        case GAUGE: args=" [PERCENT]";break;
        case MIXEDGAUGE: args=" PERCENT TAG STATE ...";break;
        case PAUSEBOX: args=" SECONDS";break;
        case RANGE: args=" MIN MAX [VALUE]";break;
        case TIMEBOX: args=" [HOUR MINUTE SECOND]";break;
        case CALENDAR: args=" [DAY MONTH YEAR]";break;
        }
        dprintf(fd,"  --%-14s %s HEIGHT WIDTH%s\n",names[i],
            i==TEXT || i==EDIT || i==TAIL || i==TAILBG?"FILE":i==PRG?"[TEXT] COMMAND":"TEXT",args);
    }
    dprintf(fd,"Options:\n");
    for (int i=0;i<COUNT_OPT;i++) {
        const char *name=option_name(i,wt);
        if (name) dprintf(fd,"  --%s%s\n",name,i==BEGIN?" Y X":numeric(i)?" N":takes_value(i)?" VALUE":"");
    }
    dprintf(fd,wt?"  --fb  -h, --help  -v, --version\n\n":"  --help  --version\n");
    finish(fd==2?ERROR_RESULT:OKAY);
}

static void dimensions(void)
{
    struct winsize ws={0};
    if (ioctl(screen,TIOCGWINSZ,&ws)<0) ioctl(in,TIOCGWINSZ,&ws);
    rows=val(getenv("LINES"));
    cols=val(getenv("COLUMNS"));
    if (rows<=0) rows=ws.ws_row?ws.ws_row:24;
    if (cols<=0) cols=ws.ws_col?ws.ws_col:80;
    rows=clamp(rows,1,512);
    cols=clamp(cols,1,1024);
}
static void terminal(void)
{
    const char *term=getenv("TERM");
    if (line_mode) return;
    if (!term || !*term || EQ(term,"unknown") || EQ(term,"invalid") || EQ(term,"bogus") ||
        (wt && EQ(term,"dumb"))) {
        if (!wt) dprintf(2,"Error opening terminal: %s.\n",term && *term?term:"unknown");
        else if (!term) dprintf(2,"TERM environment variable needs set.\n");
        else if (EQ(term,"dumb")) dprintf(2,"Your terminal lacks the ability to clear the screen or position the cursor.\n\n");
        else dprintf(2,"Failed to open terminal.%s: unknown terminal type\n",term);
        _exit(1);
    }
}
static int widget(const char *arg)
{
    if (strncmp(arg,"--",2)) return NONE;
    for (int i=1;i<=PRG;i++)
        if (EQ(arg+2,names[i]) && (!wt || i<=GAUGE ||
            (line_mode && (i==MIXEDFORM || i==PAUSEBOX)))) return i;
    return NONE;
}
static void bad_option(const char *arg,const char *why)
{
    dprintf(2,"%s: %s\n",arg,why);
    _exit(1);
}
static void set_fd(int input,int fd)
{
    int flags=fcntl(fd,F_GETFL);
    if (fd==tty || flags<0 || (flags&O_ACCMODE)==(input?O_WRONLY:O_RDONLY)) {
        if (wt) dprintf(2,"Cannot open output-fd\n: Bad file descriptor\n");
        else dprintf(2,"\nCannot open %s-fd\n\n",input?"input":"output");
        finish(ERROR_RESULT);
    }
    if (input) in=fd;
    else out=fd;
}
static int button_id(const char *s)
{
    if (!strcasecmp(s,"yes") || !strcasecmp(s,"ok")) return OKAY;
    if (!strcasecmp(s,"no") || !strcasecmp(s,"cancel")) return CANCEL;
    if (!strcasecmp(s,"help")) return HELP_BUTTON;
    if (!strcasecmp(s,"extra")) return EXTRA;
    failure("Button name \"%s\" unknown",s);
}
static int parse_option(int n,char **a)
{
    const char *arg=*a;
    if (EQ(arg,"--help") || (wt && EQ(arg,"-h"))) usage(1);
    if (EQ(arg,"--version") || (wt && EQ(arg,"-v"))) {
        dprintf(1,wt?"whiptail (newt): 0.52.25\n":VERSION_LINE);
        finish(OKAY);
    }
    if (strncmp(arg,"--",2)) return 0;
    const char *key=arg+2,*eq=wt?strchr(key,'='):NULL;
    size_t len=eq?(size_t)(eq-key):strlen(key);
    int i;
    for (i=0;i<COUNT_OPT;i++) {
        const char *name=option_name(i,wt);
        if (name && strlen(name)==len && !strncmp(key,name,len)) break;
        if (!wt && i<=NOITEM && EQ(key,options[i])) break;
        if (!wt && i==WEEK && EQ(key,"iso-week")) { opt[WEEK]="1"; return 1; }
        if (!wt && i==OUTSEP && EQ(key,"separator")) break;
        if (wt && i==FULL && EQ(key,"fb")) break;
        if (wt && line_mode && i==STDOUT_OPT && EQ(key,"stdout")) break;
    }
    if (i==COUNT_OPT) return 0;
    const char *v="1";
    int used=1,num=0;
    if (takes_value(i)) {
        if (eq) v=eq+1;
        else if (n>1) v=a[used++];
        else if (wt) bad_option(arg,"missing argument");
        else failure("Expected a %s-parameter for %s",numeric(i)?"numeric":"string",arg);
        if (numeric(i) && !number(v,&num)) {
            if (wt) bad_option(v,"invalid numeric value");
            failure("Expected a numeric-parameter for %s",arg);
        }
    }
    if (i==BEGIN) {
        if (n<3 || !number(a[2],&begin_x)) failure("Expected a numeric-parameter for %s",a[1]);
        used++;
    }
    if (i==DEFAULT_BUTTON) button_id(v);
    if (i==STDOUT_OPT) out=1;
    if (i==STDERR_OPT) out=2;
    if (!wt && (i==FD || i==INFD)) set_fd(i==INFD,num);
    opt[i]=v;
    return used;
}
/* DIALOGOPTS uses double quotes and backslash escapes, without expansion. */
static int split_args(char *s,char **a,int cap)
{
    int n=0;
    char *dst=s;
    while (*s) {
        while (isspace((unsigned char)*s)) s++;
        if (!*s) break;
        if (n==cap) failure("Too many arguments");
        a[n++]=dst;
        int quote=0;
        while (*s && (quote || !isspace((unsigned char)*s))) {
            if (*s=='"') { quote=!quote; s++; continue; }
            if (*s=='\\' && s[1]) s++;
            *dst++=*s++;
        }
        if (*s) s++;
        *dst++=0;
    }
    return n;
}
static int token(char **a,int i,int kind)
{
    int v;
    if (!number(a[i],&v)) {
        if (wt) usage(2);
        failure("Expected a number for token %d of --%s",i+1,names[kind]);
    }
    return v;
}
static void count_error(int k,int n,int limit,int too_many)
{
    if (wt) usage(2);
    /* Debian's diagnostic truncates the switch at the operand limit. */
    failure("Expected %s 20 tokens for --%.*s, have %d",too_many?"no more than":"at least",
        k==FORM || k==MIXEDFORM || k==PASSFORM?10:limit-2,names[k],n);
}
static void buttons(Box *b)
{
    int yes=b->kind==YES, exit_button=b->kind==TEXT || b->kind==TAIL;
    int single=exit_button || b->kind==MSG || b->kind==PROGRAM || b->kind==PRG;
    b->labels[OKAY]=yes?fallback(YESLABEL,"Yes"):exit_button?fallback(EXITLABEL,"Exit"):fallback(OKLABEL,wt?"Ok":"OK");
    b->labels[CANCEL]=yes?fallback(NOLABEL,"No"):fallback(CANLABEL,"Cancel");
    b->labels[HELP_BUTTON]=fallback(HELP_LABEL,"Help");
    b->labels[EXTRA]=fallback(EXTRA_LABEL,b->kind==INPUTMENU?"Rename":"Extra");
    if (!opt[NOOK]) b->buttons[b->nbuttons++]=OKAY;
    if (opt[EXTRA_BTN] || b->kind==INPUTMENU) b->buttons[b->nbuttons++]=EXTRA;
    if (!single && (!opt[NOCANCEL] || yes)) b->buttons[b->nbuttons++]=CANCEL;
    if (opt[HELP_BTN]) b->buttons[b->nbuttons++]=HELP_BUTTON;
    int def=opt[DEFAULT_BUTTON]?button_id(opt[DEFAULT_BUTTON]):opt[DEFNO]?CANCEL:OKAY;
    for (int i=0;i<b->nbuttons;i++) if (b->buttons[i]==def) b->button=i;
    b->focus=b->edit || b->form || (b->list && (wt || opt[VISIT]));
    if (b->button && !opt[VISIT]) b->focus=0;
}
static void init_rows(Box *b,int n,char **args)
{
    int k=b->kind, radio=k==RADIO || k==TREE, state=b->multi || radio;
    int width=b->form?8+(k==MIXEDFORM):1+!opt[NOITEM]+state+(k==TREE);
    if (opt[ITEMHELP]) width++;
    if (n%width) {
        if (wt) usage(2);
        if (n>width) failure("Expected %d arguments, found extra %d",width,n%width);
        failure("Expected %d arguments, found only %d",width,n%width);
    }
    b->count=n/width;
    if (!b->count) usage(2);
    b->row=space(b->count,sizeof(Row));
    int selected=-1;
    size_t allocated=0;
    for (int j=0;j<b->count;j++,args+=width) {
        Row *r=b->row+j;
        r->tag=args[0];
        if (opt[ITEMHELP]) r->help=args[width-1];
        if (b->form) {
            r->y=clamp(val(args[1]),1,4096)-1;
            r->x=clamp(val(args[2]),1,4096)-1;
            r->iy=clamp(val(args[4]),1,4096)-1;
            r->ix=clamp(val(args[5]),1,4096)-1;
            r->len=clamp(val(args[6]),-32768,32768);
            r->limit=clamp(val(args[7]),0,32768);
            if (!r->limit) r->limit=abs(r->len);
            r->type=k==MIXEDFORM?val(args[8]):k==PASSFORM;
            if (r->len<=0) r->type|=2;
            size_t capacity=(r->type&2)?strlen(args[3]):(size_t)r->limit;
            allocated+=capacity+1;
            if (allocated>8*TEXT_LIMIT) failure("Form too large");
            r->value=copy_text(args[3],capacity);
            if (selected<0 && !(r->type&2)) b->current=selected=j;
        } else {
            int i=1;
            r->item=opt[NOITEM]?"":args[i++];
            if (state && !strcasecmp(args[i++],"on")) {
                if (radio && wt && selected>=0) b->row[selected].on=0;
                if (!radio || selected<0 || wt) {
                    r->on=1;
                    selected=j;
                }
            }
            if (k==TREE) r->depth=clamp(val(args[i]),0,64);
            if (opt[DEFAULT_ITEM] && EQ(opt[DEFAULT_ITEM],r->tag)) b->current=j;
        }
    }

    if (k==BUILD && !opt[DEFAULT_ITEM])
        for (int i=0;i<b->count;i++) if (!b->row[i].on) { b->current=i; break; }
}

static void box_file_error(const char *name)
{
    if (wt) dprintf(2,"%s: %s\n",name,strerror(errno));
    else dprintf(2,"\nCan't open input file %s\n",name);
    if (line_mode) _exit(2);
    finish(ERROR_RESULT);
}
static char *read_text(FILE *f)
{
    char *s=space(TEXT_LIMIT+1,1);
    size_t n=fread(s,1,TEXT_LIMIT,f);
    s[n]=0;
    return s;
}
static void init_box(Box *b,int k,int n,char **a)
{
    b->kind=k;
    b->list=k==MENU || k==INPUTMENU || k==CHECK || k==RADIO || k==TREE || k==BUILD;
    b->multi=k==CHECK || k==BUILD;
    b->form=k==FORM || k==MIXEDFORM || k==PASSFORM;
    b->edit=k==INPUT || k==PASSWORD || k==FSELECT || k==DSELECT || k==EDIT;
    b->file=k==TEXT || k==TAIL || k==TAILBG || k==EDIT;
    int lo=3,hi=3;
    if (b->list || b->form) { lo=5+(k==CHECK || k==RADIO || k==BUILD || k==TREE); hi=INT_MAX; }
    if (k==INPUT || k==PASSWORD || k==GAUGE || k==PRG) hi=4;
    if (k==RANGE) { lo=4; hi=6; }
    if (k==TREE || k==BUILD) lo=3;
    if (b->form) lo=12+(k==MIXEDFORM);
    if (k==CALENDAR || k==TIMEBOX) hi=6;
    if (k==PAUSEBOX) lo=hi=4;
    if (k==MIXEDGAUGE) { lo=4; hi=INT_MAX; }
    if (k==PROGRAM || k==PROGRESS) lo=2;
    if (wt && b->list) lo=4;
    if (wt && b->file && n>=1 && access(a[0],R_OK)) box_file_error(a[0]);
    if (!wt) terminal();
    if (n<lo) count_error(k,n,lo,0);
    if (!wt && n>hi) count_error(k,n,hi,1);
    if (!wt && opt[SEPARATE] && !b->multi && k!=TREE)
        failure("Unexpected widget with --separate-output --%s",names[k]);
    int pos=k==PRG?n-2:n==2?0:1;
    b->prompt=pos && !(k==PRG && n==3)?a[0]:"";
    b->h=token(a,pos,k);
    b->w=token(a,pos+1,k);
    if (wt) terminal();
    if ((k==TREE || k==BUILD) && n<=4) b->list=0;
    if (b->list || b->form) {
        b->list_h=clamp(token(a,3,k),0,512);
        init_rows(b,n-4,a+4);
    }
    if (b->file) {
        b->path=a[0];
        FILE *f=fopen(a[0],"r");
        if (!f) box_file_error(a[0]);
        b->value=read_text(f);
        fclose(f);
        b->prompt="";
    } else if (b->edit) {
        const char *init=k==INPUT || k==PASSWORD?(n>3?a[3]:""):a[0];
        int max=opt[MAXINPUT]?clamp(val(opt[MAXINPUT]),1,32768):32768;
        b->value=copy_text(init,max);
        b->cursor=strlen(b->value);
        if (k==FSELECT || k==DSELECT) b->prompt="";
    } else if (k==RANGE) {
        b->min=token(a,3,k);
        b->max=n>4?token(a,4,k):100;
        if (b->max<b->min) b->max=b->min;
        b->number=clamp(n>5?token(a,5,k):b->min,b->min,b->max);
    } else if (k==CALENDAR || k==TIMEBOX) {
        time_t now=time(NULL);
        localtime_r(&now,&b->date);
        int *part[]={&b->date.tm_mday,&b->date.tm_mon,&b->date.tm_year,
                     &b->date.tm_hour,&b->date.tm_min,&b->date.tm_sec};
        int low[]={1,1,1,0,0,0},high[]={31,12,9999,23,59,59},base[]={0,1,1900,0,0,0};
        for (int j=3;j<n;j++) {
            int i=k==TIMEBOX?j:j-3,v=token(a,j,k);
            if (v>=low[i] && v<=high[i]) *part[i]=v-base[i];
        }
        b->date.tm_isdst=-1;
        mktime(&b->date);
    } else if (k==GAUGE || k==PAUSEBOX || k==MIXEDGAUGE) {
        b->number=n>3?token(a,3,k):0;
        b->max=k==PAUSEBOX?b->number:100;
        if (k==MIXEDGAUGE) {
            b->count=(n-4)/2;
            b->row=space(b->count,sizeof(Row));
            for (int i=0;i<b->count;i++) {
                b->row[i].tag=a[4+2*i];
                b->row[i].item=a[5+2*i];
            }
        }
    } else if (k==PRG || k==PROGRAM || k==PROGRESS) {
        FILE *f=k==PRG?popen(a[n-3],"r"):fdopen(dup(STDIN_FILENO),"r");
        if (!f) failure("Cannot open input");
        b->value=read_text(f);
        if (k==PRG) pclose(f); else fclose(f);
        b->file=1;
    }
    buttons(b);
}
static void free_box(Box *b)
{
    if (b->form) for (int i=0;i<b->count;i++) free(b->row[i].value);
    free(b->row);
    free(b->value);
}

/* Store styles as ANSI foreground, background and intensity. */
enum style { ROOT, WINDOW, BORDER, SHADE, HEADING, ACTIVE, KEY, HOT, LABEL,
             HOTSEL, ENTRY, BANNER, CHECKMARK, ITEM_HINT, BODY_TEXT, STYLE_COUNT };
typedef struct {int fg,bg,bold;} Style;
static Style palette[STYLE_COUNT]={
    {6,4,1},{0,7,0},{7,7,1},{0,0,1},{4,7,1},{7,4,1},{3,4,1},
    {1,7,0},{0,7,1},{1,4,1},{0,7,0},{6,4,1},{0,7,0},{7,0,0},{0,7,0}
};
static const char *const color_names[]={"BLACK","RED","GREEN","YELLOW","BLUE","MAGENTA","CYAN","WHITE"};
static const char *const roles[]={"screen","dialog","border","shadow","title","button_active",
    "button_label_active","button_key_inactive","button_label_inactive","tag_key_selected",
    "inputbox","screen","check","itemhelp","dialog"};
static int color_index(const char *s,int old)
{
    for (int i=0;i<8;i++) if (!strcasecmp(s,color_names[i])) return i;
    if (EQ(s,"lightgray")) return 7;
    if (EQ(s,"brown")) return 3;
    if (EQ(s,"gray") || EQ(s,"grey")) return 0;
    return old;
}
static int monochrome;
static void colors(void)
{
    if (wt) {
        const char *const role[]={"root","window","border","shadow","title","actbutton",
            "actlistbox","compactbutton","button","actcheckbox","entry","roottext","checkbox","helpline","textbox"};
        Style defaults[]={{7,4,1},{0,7,0},{0,7,0},{7,0,1},{1,7,0},{7,1,0},
            {7,1,0},{0,7,0},{0,7,0},{7,1,0},{7,4,0},{7,4,0},{7,4,0},{0,7,0},{0,7,0}};
        memcpy(palette,defaults,sizeof(defaults));
        const char *env=getenv("NEWT_COLORS");
        if (!env) return;
        char *buf=copy_text(env,strlen(env)),*save=NULL;
        for (char *p=strtok_r(buf," \t\r\n;",&save);p;p=strtok_r(NULL," \t\r\n;",&save)) {
            char *fg=strchr(p,'=');
            if (!fg) continue;
            *fg++=0;
            char *bg=strchr(fg,',');
            if (!bg) continue;
            *bg++=0;
            for (int i=0;i<STYLE_COUNT;i++) if (EQ(p,role[i])) {
                int bright=!strncmp(fg,"bright",6);
                palette[i]=(Style){color_index(fg+(bright?6:0),palette[i].fg),
                    color_index(bg,palette[i].bg),bright || EQ(fg,"white") || EQ(fg,"yellow")};
            }
        }
        free(buf);
        return;
    }
    const char *rc=getenv("DIALOGRC"),*home=getenv("HOME");
    FILE *f=rc?fopen(rc,"r"):NULL;
    char path[PATH_MAX];
    if (!f && home && snprintf(path,sizeof(path),"%s/.dialogrc",home)<(int)sizeof(path)) {
        rc=path;
        f=fopen(path,"r");
    }
    if (!f) return;
    char line[4096],key[80],v[256],fg[40],bg[40],bold[8];
    int lineno=0;
    while (fgets(line,sizeof(line),f)) {
        lineno++;
        char *start=line+strspn(line," \t\r\n");
        if (!*start || *start=='#' || !strncmp(start,"bindkey ",8)) continue;
        const char *err=NULL;
        if (sscanf(start,"%79[a-zA-Z_0-9] = %255[^\n]",key,v)!=2) err="syntax error";
        else {
            size_t length=strlen(v);
            while (length && isspace((unsigned char)v[length-1])) v[--length]=0;
            if (EQ(key,"use_shadow") || EQ(key,"use_colors") || EQ(key,"visit_items") || EQ(key,"use_scrollbar")) {
                int on=!strcasecmp(v,"on");
                if (!on && strcasecmp(v,"off")) err="expected boolean value";
                else if (EQ(key,"use_shadow") && !on) opt[SHADOW_OFF]="1";
                else if (EQ(key,"use_colors") && !on) monochrome=1;
                else if (EQ(key,"visit_items") && on) opt[VISIT]="1";
                else if (EQ(key,"use_scrollbar") && on) opt[SCROLL]="1";
            } else if (EQ(key,"aspect") || EQ(key,"tab_len")) {
                int id=EQ(key,"aspect")?ASPECT:TABLEN;
                if (!opt[id] && val(v)>0) opt[id]=copy_text(v,length);
            } else if (EQ(key,"separate_widget")) {
                if (length<2 || *v!='"' || v[length-1]!='"') err="expected string value";
                else if (length>2 && !opt[WSEP]) opt[WSEP]=copy_text(v+1,length-2);
            } else if (strstr(key,"_color")) {
                for (int i=0;i<STYLE_COUNT;i++) {
                    char name[80];
                    snprintf(name,sizeof(name),"%s_color",roles[i]);
                    if (!EQ(key,name)) continue;
                    if (sscanf(v,"( %39[a-zA-Z] , %39[a-zA-Z] , %7[a-zA-Z]",fg,bg,bold)==3)
                        palette[i]=(Style){color_index(fg,7),color_index(bg,0),!strcasecmp(bold,"on")};
                    else {
                        for (int j=0;j<STYLE_COUNT;j++) {
                            snprintf(name,sizeof(name),"%s_color",roles[j]);
                            if (EQ(v,name)) palette[i]=palette[j];
                        }
                    }
                }
            } else err="unknown variable";
        }
        if (err) {
            const char *source=rc;
            if (rc==path) {
                start[strcspn(start," =\t\r\n")]=0;
                source=start;
            }
            dprintf(2,"%s:%d: %s\n\ninit_dialog: dlg_parse_rc\n",source,lineno,err);
            finish(ERROR_RESULT);
        }
    }
    fclose(f);
}
static void create_rc(const char *path)
{
    FILE *f=fopen(path,"w");
    if (!f) {
        dprintf(2,"\nError opening file for writing in dlg_create_rc().\n");
        finish(ERROR_RESULT);
    }
    fprintf(f,"# Dialog settings\n# Color tuples specify foreground, background and bold.\n\n"
        "aspect = %d\nseparate_widget = \"%s\"\ntab_len = %d\nvisit_items = %s\n"
        "use_scrollbar = %s\nuse_shadow = %s\nuse_colors = %s\n",
        val(opt[ASPECT]),fallback(WSEP,""),val(opt[TABLEN]),opt[VISIT]?"ON":"OFF",
        opt[SCROLL]?"ON":"OFF",opt[SHADOW_OFF]?"OFF":"ON",monochrome?"OFF":"ON");
    for (int i=0;i<STYLE_COUNT;i++) if (i!=BANNER && i!=BODY_TEXT) {
        Style s=palette[i];
        fprintf(f,"%s_color = ",roles[i]);
        if (i!=WINDOW && i!=ROOT && !memcmp(&s,&palette[WINDOW],sizeof(s))) fprintf(f,"dialog_color\n");
        else fprintf(f,"(%s,%s,%s)\n",color_names[s.fg],color_names[s.bg],s.bold?"ON":"OFF");
    }
    fputs("button_inactive_color = dialog_color\nbutton_key_active_color = button_active_color\n"
          "inputbox_border_color = dialog_color\nsearchbox_color = dialog_color\n"
          "searchbox_title_color = title_color\nsearchbox_border_color = border_color\n"
          "position_indicator_color = title_color\nmenubox_color = dialog_color\n"
          "menubox_border_color = border_color\nitem_color = dialog_color\n"
          "item_selected_color = button_active_color\ntag_color = title_color\n"
          "tag_selected_color = button_label_active_color\ntag_key_color = button_key_inactive_color\n"
          "check_selected_color = button_active_color\nuarrow_color = (GREEN,WHITE,ON)\n"
          "darrow_color = uarrow_color\n"
          "form_active_text_color = button_active_color\nform_text_color = (WHITE,CYAN,ON)\n"
          "form_item_readonly_color = (CYAN,WHITE,ON)\ngauge_color = title_color\n"
          "border2_color = dialog_color\ninputbox_border2_color = dialog_color\n"
          "searchbox_border2_color = dialog_color\nmenubox_border2_color = dialog_color\n",f);
    if (fclose(f)) finish(ERROR_RESULT);
}
/* Coordinates in the drawing routines are relative to the box origin. */
static FILE *display;
static void paint(int index)
{
    if (monochrome) { fputs(index==ACTIVE?"\033[7m":"\033[0m",display); return; }
    Style s=palette[index];
    if (wt && s.bold) fprintf(display,"\033[0;%dm\033[%dm",40+s.bg,90+s.fg);
    else fprintf(display,"\033[0;%d;%d;%dm",s.bold,30+s.fg,40+s.bg);
}
static void move_to(int y,int x)
{
    fprintf(display,"\033[%d;%dH",clamp(y+1,1,rows),clamp(x+1,1,cols));
}
static void put_at(Box *b,int y,int x,int style,const char *s,int width)
{
    int right=b->w-x;
    if (width<right) right=width;
    if (x<0 || y<0 || y>=b->h || right<=0) return;
    move_to(b->y+y,b->x+x);
    paint(style);
    for (int i=0;i<right && s[i] && s[i]!='\n';i++) {
        unsigned char ch=s[i];
        fputc(ch<32 || ch==127?' ':ch,display);
    }
}
static void fill(Box *b,int y,int x,int style,const char *ch,int width)
{
    if (y<0 || y>=b->h || x<0 || x>=b->w) return;
    paint(style);
    move_to(b->y+y,b->x+x);
    for (int i=0;i<width && i<b->w-x;i++) fputs(ch,display);
}
static void frame(Box *b,int y,int x,int h,int w,int inside,int divider)
{
    if (h<2 || w<2) return;
    int light=inside?WINDOW:BORDER,dark=inside?BORDER:WINDOW;
    if (wt) light=dark=BORDER;
    int ascii=opt[ASCII]!=NULL;
    const char *hor=ascii?"-":"─",*ver=ascii?"|":"│";
    if (opt[NOLINES]) return;
    fill(b,y,x,light,ascii?"+":"┌",1);
    fill(b,y,x+1,light,hor,w-2);
    fill(b,y,x+w-1,dark,ascii?"+":"┐",1);
    for (int i=1;i<h-1;i++) {
        fill(b,y+i,x,light,ver,1);
        fill(b,y+i,x+w-1,dark,ver,1);
    }
    if (divider && h>=4) {
        fill(b,y+h-3,x,light,ascii?"+":"├",1);
        fill(b,y+h-3,x+1,light,hor,w-2);
        fill(b,y+h-3,x+w-1,dark,ascii?"+":"┤",1);
    }
    fill(b,y+h-1,x,light,ascii?"+":"└",1);
    fill(b,y+h-1,x+1,dark,hor,w-2);
    fill(b,y+h-1,x+w-1,dark,ascii?"+":"┘",1);
}
static void prompt_line(Box *b,int y,const char *s,int len)
{
    if (!opt[COLORS]) {
        if (wt) fill(b,y,2,BODY_TEXT," ",b->w-4);
        put_at(b,y,2,BODY_TEXT,s,len);
        return;
    }
    move_to(b->y+y,b->x+2);
    paint(WINDOW);
    for (int i=0;i<len;i++) {
        unsigned char ch=s[i];
        if (ch=='\\' && i+2<len && s[i+1]=='Z') {
            int code=s[i+2],attr=code=='b'?1:code=='B'?22:code=='u'?4:
                code=='U'?24:code=='r'?7:code=='R'?27:0;
            if (code>='0' && code<='7') attr=30+code-'0';
            if (code=='n') paint(WINDOW);
            if (attr) fprintf(display,"\033[%dm",attr);
            i+=2;
        } else fputc(ch<32 || ch==127?' ':ch,display);
    }
}
static int wrap(Box *b,const char *s,int y,int width,int limit)
{
    int line=0;
    width=clamp(width,1,1024);
    while (*s && line<limit) {
        int len=0,split=0,visible=0;
        while (s[len] && s[len]!='\n' && visible<width) {
            if (opt[COLORS] && s[len]=='\\' && s[len+1]=='Z' && s[len+2]) {
                len+=3;
                continue;
            }
            visible++;
            if (s[len]==' ') split=len;
            len++;
        }
        if (visible==width && s[len] && !isspace((unsigned char)s[len]) && split) len=split;
        if (b) prompt_line(b,y+line,s,len);
        s+=len;
        while (*s==' ') s++;
        if (*s=='\n') s++;
        line++;
    }
    return line?line:1;
}
static void layout(Box *b,int height,int width)
{
    int k=b->kind,shadow=!wt && !opt[SHADOW_OFF];
    int maxh=clamp(rows-shadow,1,rows),maxw=clamp(cols-2*shadow,1,cols);
    int len=strlen(b->prompt),title=strlen(fallback(TITLE,""));
    int w=b->list || b->edit || b->form?30:k==YES?29:16;
    if (wt) w=(k==MSG || k==INFO)?13:21;
    if (k==CALENDAR) w=40;
    if (k==TIMEBOX || k==RANGE || k==PAUSEBOX) w=20;
    if (b->file || k==DSELECT || k==FSELECT) w=50;
    int desired=0;
    if (wt) desired=len+8;
    else {
        int ratio=clamp(val(fallback(ASPECT,"9")),1,100);
        while (desired<maxw && (long long)desired*desired<(long long)ratio*len) desired++;
        desired+=3;
    }
    if (w<desired) w=desired;
    if (w<title+8) w=title+8;
    b->w=clamp(width<0?maxw:width?width:w,1,maxw);
    int lines=wrap(NULL,b->prompt,0,b->w-4,rows);
    int h=lines+(wt?6:4);
    if (!wt && !width && len>9 && len<=12) h++;
    if (k==INFO) h=lines+(wt?4:2);
    if (b->edit) h=lines+7;
    if (b->list || b->form) h=lines+(b->list_h?b->list_h:b->count)+(wt || b->form?6:8);
    if (wt && k==MENU) h++;
    if (k==TIMEBOX) h=lines+9;
    if (k==CALENDAR) h=lines+18;
    if (k==RANGE) h=lines+8;
    if (k==PAUSEBOX) h=lines+6;
    if (k==GAUGE || k==MIXEDGAUGE) h=lines+6+b->count;
    if (b->file) h=16;
    if (k==FSELECT || k==DSELECT) h=17;
    if (!wt && width>0 && !height && k!=INPUT && k!=PASSWORD) h--;
    if (wt && opt[FULL]) h+=2;
    if (k==TIMEBOX && height>0) height=clamp(height,1,rows)+7;
    if ((k==FSELECT || k==DSELECT) && height>0) height=clamp(height,1,rows)+10;
    b->h=clamp(height<0?maxh:height?height:h,1,maxh);
    if (k==CALENDAR && height) b->h+=16;
    b->x=(maxw-b->w+(k==CALENDAR))/2;
    b->y=(maxh-b->h)/2;
    if (opt[BEGIN] || opt[TOPLEFT]) {
        b->y=clamp(val(opt[BEGIN]),0,maxh-b->h);
        b->x=clamp(begin_x,0,maxw-b->w);
    }
}
static void draw_buttons(Box *b)
{
    int n=b->nbuttons,k=b->kind;
    if (!n) return;
    int len=k==YES?5:6,total=0;
    for (int i=0;i<n;i++) {
        int l=strlen(b->labels[b->buttons[i]]);
        if (l>len) len=l;
        total+=l+2;
    }
    int gap=(b->w-n*(len+2))/(2*n+1);
    int x=n==1?(b->w-len-2)/2:n==2 && k==YES?(b->w-2*(len+2)-gap)/2:2*gap;
    int y=b->h-2-wt-(wt && opt[FULL]);
    if (wt) {
        gap=(b->w-5)/3;
        x=(b->w-total-(n-1)*gap-(k==YES))/2-(n==1);
    }
    for (int i=0;i<n;i++) {
        const char *s=b->labels[b->buttons[i]];
        int l=strlen(s),w=wt?l:len,pad=(w-l)/2,selected=i==b->button && (!wt || !b->focus);
        int color=selected?ACTIVE:wt?HOT:WINDOW;
        x=clamp(x,1,b->w);
        if (wt && opt[FULL]) {
            frame(b,y-1,x-1,3,w+4,0,0);
            fill(b,y,x,color," ",w+2);
        } else {
            fill(b,y,x,color,"<",1);
            fill(b,y,x+w+1,color,">",1);
        }
        int label=wt?color:selected?KEY:LABEL;
        fill(b,y,x+1,label," ",w);
        put_at(b,y,x+1+pad,label,s,l);
        if (!wt && !b->list && l) put_at(b,y,x+1+pad,selected?ACTIVE:HOT,s,1);
        x+=w+2+gap;
    }
}
static void draw_rows(Box *b,int top)
{
    int h=b->h-top-3;
    if (b->kind==BUILD) {
        int width=(b->w-4)/2,used[2]={0,0};
        for (int side=0;side<2;side++) frame(b,top,2+side*(width+1),h,width,1,0);
        for (int i=0;i<b->count;i++) {
            Row *r=b->row+i;
            int side=r->on,y=top+1+used[side]++;
            if (y<top+h-1) put_at(b,y,5+side*(width+1),i==b->current?ACTIVE:WINDOW,
                opt[NOITEM]?r->tag:r->item,width-4);
        }
        return;
    }
    if (b->form && b->list_h && h>b->list_h+2) h=b->list_h+2;
    if (b->kind==TREE) frame(b,top,1,h,b->w-2,1,0);
    else if (!wt) frame(b,top,2,h,b->w-4,1,0);
    int visible=clamp(h-(wt?0:2),1,rows);
    if (b->current<b->offset) b->offset=b->current;
    if (b->current>=b->offset+visible) b->offset=b->current-visible+1;
    int tw=0,iw=0,check=b->multi || b->kind==RADIO || b->kind==TREE;
    if (b->list) for (int i=0;i<b->count;i++) {
        int t=strlen(b->row[i].tag),w=strlen(b->row[i].item);
        if (t>tw && !opt[NOTAGS] && b->kind!=TREE) tw=t;
        if (w>iw) iw=w;
    }
    if (!wt && !b->form) {
        for (int i=top+1;i<top+h-1;i++) fill(b,i,3,BORDER," ",b->w-6);
    }
    int sep=tw && iw?(wt && !check?1:2):0;
    int left=(b->w-tw-iw-sep-4*check)/2;
    if (left<4) left=4;
    if (wt && check) {
        left=3;
        for (int i=0;i<b->list_h && i<visible;i++)
            fill(b,top+1+i,left,CHECKMARK," ",tw+sep+iw+4);
    }
    for (int i=b->offset;i<b->count && i<b->offset+visible;i++) {
        Row *r=b->row+i;
        int selected=i==b->current, y=top+1+i-b->offset,x=left+2*r->depth;
        if (b->form) {
            put_at(b,top+1+r->y-b->offset,3+r->x,WINDOW,r->tag,b->w-6-r->x);
            int style=selected && b->focus?ACTIVE:ENTRY;
            int w=clamp(r->len?abs(r->len):(int)strlen(r->value),0,b->w);
            y=top+1+r->iy-b->offset;
            fill(b,y,3+r->ix,style," ",w);
            if (!(r->type&1)) put_at(b,y,3+r->ix,style,r->value,w);
            else if (opt[INSECURE]) fill(b,y,3+r->ix,style,"*",clamp(strlen(r->value),0,w));
            continue;
        }
        if (b->kind==INPUTMENU) {
            y=top+2+3*(i-b->offset);
            if (y>=top+h-1) break;
            put_at(b,y,3,selected?HOTSEL:HOT,r->tag,tw);
            frame(b,y-1,5+tw,3,b->w-tw-9,1,0);
            put_at(b,y,6+tw,WINDOW,r->item,b->w-tw-11);
            continue;
        }
        if (!wt) fill(b,y,3,WINDOW," ",b->w-6);
        if (b->kind==TREE) {
            x=left-2;
            for (int j=0;j<r->depth;j++) fill(b,y,x+4+j*3,WINDOW,"│",1);
            put_at(b,y,x,selected?ACTIVE:WINDOW,r->on?"(*)":"( )",3);
            put_at(b,y,x+4+3*r->depth,selected?ACTIVE:WINDOW,r->item,b->w-x-6-3*r->depth);
            continue;
        }
        int style=selected?ACTIVE:WINDOW;
        if (wt) style=check?CHECKMARK:selected && b->focus?KEY:WINDOW;
        if (wt) fill(b,y,x,style," ",tw+sep+iw+4*check);
        if (check) {
            int radio=!b->multi;
            put_at(b,y,x,style,radio?(r->on?"(*)":"( )"):(r->on?"[*]":"[ ]"),3);
            if (wt && selected) put_at(b,y,x+1,HOTSEL,r->on?"*":" ",1);
            x+=4;
        }
        if (tw) {
            put_at(b,y,x,style,r->tag,b->w-x-3);
            if (!wt && !opt[NOHOT]) put_at(b,y,x,selected?HOTSEL:HOT,r->tag,1);
        }
        put_at(b,y,x+tw+sep,style,r->item,b->w-x-tw-sep-3);
    }
    if (opt[SCROLL] && b->count>visible) {
        int pos=(long long)b->current*(visible-1)/(b->count-1);
        fill(b,top+1+pos,b->w-3,ACTIVE," ",1);
    }
    if (opt[ITEMHELP] && b->row[b->current].help) {
        Box full={.h=rows,.w=cols};
        fill(&full,rows-1,0,ITEM_HINT," ",cols);
        put_at(&full,rows-1,1,ITEM_HINT,b->row[b->current].help,cols-2);
    }
}
static void draw_date(Box *b,int top)
{
    char buf[96];
    if (b->kind==TIMEBOX) {
        int v[]={b->date.tm_hour,b->date.tm_min,b->date.tm_sec};
        for (int i=0;i<3;i++) {
            int x=(b->w-16)/2+5*i;
            frame(b,top+1,x,3,4,1,0);
            snprintf(buf,sizeof(buf),"%02d",v[i]);
            put_at(b,top+2,x+1,b->field==i && b->focus?ACTIVE:WINDOW,buf,2);
            if (i<2) put_at(b,top+2,x+4,WINDOW,":",1);
        }
        return;
    }
    int x=(b->w-34)/2;
    put_at(b,top+1,x,WINDOW,"Month            Year",34);
    for (int i=0;i<2;i++) {
        frame(b,top+2,x+17*i,3,17,1,0);
        strftime(buf,sizeof(buf),i?"%Y":"%B",&b->date);
        put_at(b,top+3,x+1+17*i,WINDOW,buf,15);
    }
    frame(b,top+5,x,11,34,1,0);
    struct tm day=b->date;
    day.tm_mday=1;
    mktime(&day);
    int start=clamp(val(opt[WEEK]),0,6),j=(day.tm_wday+7-start)%7;
    const char *days[]={"Sun","Mon","Tue","Wed","Thu","Fri","Sat"};
    for (int i=0;i<7;i++) put_at(b,top+6,x+5+4*i,HEADING,days[(i+start)%7],3);
    while (day.tm_mon==b->date.tm_mon && j<42) {
        snprintf(buf,sizeof(buf),"%3d",day.tm_mday);
        put_at(b,top+7+j/7,x+5+4*(j%7),day.tm_mday==b->date.tm_mday?ACTIVE:WINDOW,buf,3);
        day.tm_mday++;
        mktime(&day);
        j++;
    }
}
static int last_page(Box *b)
{
    int lines=0;
    for (char *s=b->value;*s;s++) if (*s=='\n' || !s[1]) lines++;
    return clamp(lines-b->h+4,0,lines);
}
static void draw_file(Box *b,int top)
{
    int y=*b->prompt?top:1;
    if (b->kind==TAIL || b->kind==TAILBG) b->offset=last_page(b);
    if (b->kind==EDIT) {
        int line=0;
        for (int i=0;i<b->cursor;i++) if (b->value[i]=='\n') line++;
        if (line<b->offset) b->offset=line;
        if (line>=b->offset+b->h-4) b->offset=clamp(line-b->h+5,0,line);
    }
    const char *p=b->value;
    for (int i=0;i<b->offset && p;i++) {
        p=strchr(p,'\n');
        if (p) p++;
    }
    while (p && *p && y<b->h-3) {
        int n=strcspn(p,"\n");
        if (b->field<n) put_at(b,y,2,WINDOW,p+b->field,b->w-4);
        y++;
        p=p[n]?p+n+1:NULL;
    }
    if (opt[SCROLL] && b->h>=6) {
        int last=last_page(b);
        int pos=last?(int)((long long)b->offset*(b->h-5)/last):0;
        fill(b,1+pos,b->w-2,ACTIVE," ",1);
    }
}
static void draw(Box *b)
{
    int k=b->kind;
    Box full={.h=rows,.w=cols};
    paint(ROOT);
    fputs("\033[H\033[2J",display);
    for (int i=0;i<rows;i++) {
        move_to(i,0);
        fputs("\033[K",display);
    }
    if (opt[BACK]) {
        put_at(&full,0,!wt,BANNER,opt[BACK],cols-1);
        if (!wt) fill(&full,1,1,ROOT,opt[ASCII]?"-":"─",cols-2);
    }
    if (!opt[SHADOW_OFF]) for (int i=1;i<=b->h;i++)
        fill(&full,b->y+i,b->x+(wt?1:2),SHADE," ",b->w);
    for (int i=0;i<b->h;i++) fill(b,i,0,WINDOW," ",b->w);
    int actions=k!=INFO && k!=GAUGE && k!=MIXEDGAUGE && k!=PROGRESS && k!=TAILBG;
    frame(b,0,0,b->h,b->w,0,actions && !wt);
    if (opt[TITLE]) {
        int len=strlen(opt[TITLE]),x=clamp((b->w-len)/2-!wt,1,b->w);
        if (wt) {
            fill(b,0,x-2,BORDER,"┤",1);
            fill(b,0,x-1,WINDOW," ",1);
            fill(b,0,x+len,WINDOW," ",1);
            fill(b,0,x+len+1,BORDER,"├",1);
        }
        put_at(b,0,x,HEADING,opt[TITLE],b->w-x-1);
    }
    int start=1+(wt && !b->list && !b->edit && !b->file);
    int top=k==MIXEDGAUGE?2:start+wrap(b,b->prompt,start,b->w-4,b->h-start-(actions?3:1));
    if (b->list || b->form) draw_rows(b,top);
    else if (b->file) draw_file(b,top);
    else if (b->edit) {
        if (k==FSELECT || k==DSELECT) {
            top=b->h-6;
            int width=(b->w-4)/(k==DSELECT?1:2);
            put_at(b,1,2,HEADING,"Directories",width);
            frame(b,2,2,top-2,width,1,0);
            if (k==FSELECT) {
                put_at(b,1,2+width,HEADING,"Files",width);
                frame(b,2,2+width,top-2,width,1,0);
            }
            char path[PATH_MAX];
            snprintf(path,sizeof(path),"%s",b->value);
            char *slash=strrchr(path,'/');
            if (slash) slash[1]=0;
            DIR *d=opendir(slash?path:".");
            if (d) {
                struct dirent *ent;
                int y[2]={3,3};
                while ((ent=readdir(d))) {
                    int side=ent->d_type!=DT_DIR;
                    if (k==DSELECT && side) continue;
                    if (y[side]<top-1) put_at(b,y[side]++,3+side*width,WINDOW,ent->d_name,width-2);
                }
                closedir(d);
            }
        }
        int w=clamp(b->w-(wt?4:6),1,cols),x=wt?2:3;
        int skip=clamp(b->cursor-w+1,0,b->cursor);
        if (wt) fill(b,top+1,x,ENTRY,"_",w);
        else frame(b,top,2,3,b->w-4,1,0);
        if (!wt && k==PASSWORD && !opt[INSECURE]) fill(b,top+1,x,BORDER," ",w);
        if (k!=PASSWORD) put_at(b,top+1,x,ENTRY,b->value+skip,w);
        else if (wt || opt[INSECURE]) fill(b,top+1,x,ENTRY,"*",clamp(strlen(b->value+skip),0,w));
    } else if (k==TIMEBOX || k==CALENDAR) draw_date(b,top);
    else if (k==RANGE || k==GAUGE || k==MIXEDGAUGE || k==PAUSEBOX) {
        int margin=k==RANGE?4:3;
        int y=b->h-(actions?6:4),w=clamp(b->w-2*margin-2,1,cols);
        if (k==MIXEDGAUGE) put_at(b,y-1,2,WINDOW,b->prompt,b->w-4);
        for (int i=0;i<b->count && top+i<y;i++) {
            put_at(b,top+i,2,WINDOW,b->row[i].tag,b->w-16);
            const char *state=b->row[i].item;
            const char *states[]={"Succeeded","Failed","Passed","Completed","Checked","Done","Skipped","In Progress","","N/A"};
            int code;
            if (number(state,&code) && code>=0 && code<10) state=states[code];
            char label[32];
            snprintf(label,sizeof(label),"[ %-10.10s ]",state);
            put_at(b,top+i,b->w-16,HEADING,label,14);
        }
        frame(b,y,margin,3,w+2,1,0);
        if (k==MIXEDGAUGE) put_at(b,y,5,HEADING,"Overall Progress",w-2);
        long long range=(long long)b->max-b->min;
        int filled=range>0?((long long)clamp(b->number,b->min,b->max)-b->min)*w/range:0;
        fill(b,y+1,margin+1,ACTIVE," ",filled);
        char value[32];
        snprintf(value,sizeof(value),"%d%s",b->number,k==GAUGE || k==MIXEDGAUGE?"%":"");
        put_at(b,y+1,(b->w-(int)strlen(value))/2,filled>w/2?ACTIVE:WINDOW,value,w);
    }
    if (actions) draw_buttons(b);
    if (opt[HLINE]) put_at(b,b->h-1,clamp((b->w-(int)strlen(opt[HLINE]))/2,1,b->w),HEADING,opt[HLINE],b->w-4);
    if (k==EDIT && b->focus) {
        int x=0,y=1-b->offset;
        for (int i=0;i<b->cursor;i++) {
            if (b->value[i]=='\n') { x=0; y++; }
            else x++;
        }
        move_to(b->y+y,b->x+2+clamp(x,0,b->w-5));
        fputs("\033[?25h",display);
    } else if (b->edit && b->focus) {
        int pos=k==PASSWORD && !wt && !opt[INSECURE]?0:b->cursor;
        move_to(b->y+top+1,b->x+clamp((wt?2:3)+pos,1,b->w-3));
        fputs("\033[?25h",display);
    } else fputs("\033[?25l",display);
    fflush(display);
}

static void on_signal(int sig)
{
    if (sig==SIGWINCH) resized=1;
    else stopped=sig;
}
static void start_screen(void)
{
    if (active) return;
    struct sigaction sa={0};
    sa.sa_handler=on_signal;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGWINCH,&sa,NULL);
    sigaction(SIGTERM,&sa,NULL);
    sigaction(SIGINT,&sa,NULL);
    sigaction(SIGHUP,&sa,NULL);
    display=fdopen(dup(screen),"w");
    if (!display) finish(ERROR_RESULT);
    if (wt || opt[KEEP_TITE]) fputs("\033[?1049h",display);
    fputs("\033[?1h\033=",display);
    active=1;
    if (tcgetattr(in,&saved)==0) {
        struct termios t=saved;
        t.c_lflag &= ~(ECHO|ICANON|IEXTEN|ISIG);
        t.c_iflag &= ~(IXON|ICRNL);
        t.c_cc[VMIN]=1;
        t.c_cc[VTIME]=0;
        raw=tcsetattr(in,TCSANOW,&t)==0;
    }
    bl_key_reset();
}
static int read_key(int ms)
{
    struct pollfd p={.fd=in,.events=POLLIN};
    if (stopped || resized) return -1;
    int rc=poll(&p,1,ms);
    if (rc<0) return errno==EINTR?-1:BL_KEY_ESC;
    if (!rc) return -2;
    if (!(p.revents&POLLIN)) return BL_KEY_ESC;
    /* With keypad mode enabled, xterm advertises SS3 arrows to curses.
       Newt accepts both SS3 and CSI. */
    if (!wt && raw) {
        unsigned char ch;
        if (read(in,&ch,1)!=1) return -1;
        if (ch==27) {
            if (poll(&p,1,150)<=0 || read(in,&ch,1)!=1) return BL_KEY_ESC;
            if (ch!='O' && ch!='[') return BL_KEY_ESC;
            int ss3=ch=='O';
            if (poll(&p,1,100)<=0 || read(in,&ch,1)!=1) return BL_KEY_ESC;
            if (ss3) {
                switch (ch) {
                case 'A': return BL_KEY_UP;
                case 'B': return BL_KEY_DOWN;
                case 'C': return BL_KEY_RIGHT;
                case 'D': return BL_KEY_LEFT;
                case 'H': return BL_KEY_HOME;
                case 'F': return BL_KEY_END;
                case 'P': return BL_KEY_F1;
                }
            } else if (ch>='1' && ch<='6') {
                int index=ch-'1';
                int keys[]={BL_KEY_HOME,BL_KEY_INS,BL_KEY_DEL,BL_KEY_END,BL_KEY_PGUP,BL_KEY_PGDN};
                if (poll(&p,1,100)>0 && read(in,&ch,1)==1 && ch=='~') return keys[index];
            }
            return BL_KEY_ESC;
        }
        bl_pushback(ch);
    }
    int key=bl_read_key(in);
    return key==BL_KEY_NONE?BL_KEY_ESC:key;
}
static void edit_key(char *buf,int *cursor,int max,int key)
{
    int len=strlen(buf),pos=clamp(*cursor,0,len);
    if (!wt && key==BL_KEY_DEL && pos==len) key=BL_KEY_BS;
    if (key==BL_KEY_LEFT && pos) pos--;
    else if (key==BL_KEY_RIGHT && pos<len) pos++;
    else if (key==BL_KEY_HOME || (wt && key==1)) pos=0;
    else if (key==BL_KEY_END || (wt && key==5)) pos=len;
    else if (key==21) { pos=0; buf[0]=0; }
    else if (key==BL_KEY_BS && pos) {
        memmove(buf+pos-1,buf+pos,len-pos+1);
        pos--;
    } else if (key==BL_KEY_DEL && pos<len) memmove(buf+pos,buf+pos+1,len-pos);
    else if (key>=32 && key<256 && len<max) {
        memmove(buf+pos+1,buf+pos,len-pos+1);
        buf[pos++]=key;
    }
    *cursor=pos;
}
static void toggle(Box *b)
{
    Row *r=b->row+b->current;
    if (b->multi) {
        r->on=!r->on;
        if (b->kind==BUILD && opt[REORDER] && r->on) {
            Row moved=*r;
            memmove(r,r+1,(b->count-b->current-1)*sizeof(*r));
            b->row[b->count-1]=moved;
        }
    }
    else if (b->kind==RADIO || b->kind==TREE) {
        for (int i=0;i<b->count;i++) b->row[i].on=0;
        r->on=1;
    }
}
static void navigate(Box *b,int key)
{
    int index=b->current;
    if (key==BL_KEY_UP || key=='-') index--;
    else if (key==BL_KEY_DOWN || key=='+') index++;
    else if (key==BL_KEY_HOME) index=0;
    else if (key==BL_KEY_END) index=b->count-1;
    else if (key==BL_KEY_PGUP) index-=b->h>7?b->h-7:1;
    else if (key==BL_KEY_PGDN) index+=b->h>7?b->h-7:1;
    else if (!wt && key>='1' && key<='9' && key-'1'<b->count) index=key-'1';
    else if (key>0 && key<256 && !opt[NOHOT]) {
        for (int j=1;j<=b->count;j++) {
            int i=(index+j)%b->count;
            const char *tag=opt[NOTAGS]?b->row[i].item:b->row[i].tag;
            if (tolower((unsigned char)*tag)==tolower(key)) { index=i; break; }
        }
    }
    if (b->form) {
        int step=index<b->current?-1:1;
        while (index>=0 && index<b->count && (b->row[index].type&2)) index+=step;
        if (index<0 || index>=b->count) return;
        b->cursor=0;
    }
    b->current=clamp(index,0,b->count-1);
}

/* Keep the documented shell extension for a stream of complete answers.
   A PTY and --input-fd both use the key-driven path instead. */
static int answer_line(char *buf,int max)
{
    int len=0;
    char c;
    while (read(in,&c,1)==1) {
        if (c=='\n') break;
        if (len<max && c!='\r') buf[len++]=c;
    }
    buf[len]=0;
    return len;
}
static int line_answer(Box *b)
{
    char answer[32769];
    if (b->form) {
        for (int i=0;i<b->count;i++) {
            Row *r=b->row+i;
            if (!(r->type&2)) answer_line(r->value,r->limit);
        }
    } else if (b->list) {
        do {
            if (!answer_line(answer,32768)) break;
            if (b->kind==INPUTMENU && !strncmp(answer,"RENAMED ",8)) {
                char *name=answer+8,*item=strchr(name,' ');
                if (!item) return ERROR_RESULT;
                *item++=0;
                for (int i=0;i<b->count;i++) if (EQ(name,b->row[i].tag)) {
                    b->current=i;
                    b->value=copy_text(item,strlen(item));
                    b->row[i].item=b->value;
                    return EXTRA;
                }
                return ERROR_RESULT;
            }
            for (int i=0;i<b->count;i++) if (EQ(answer,b->row[i].tag)) {
                b->current=i;
                if (b->multi) b->row[i].on=1;
                else toggle(b);
                break;
            }
        } while (b->multi);
    } else if (b->edit) answer_line(b->value,clamp(val(fallback(MAXINPUT,"32768")),1,32768));
    else if (b->kind==YES) {
        if (answer_line(answer,32768)) return tolower((unsigned char)*answer)=='y'?OKAY:CANCEL;
        return opt[DEFNO]?CANCEL:OKAY;
    } else if (b->kind==MSG || b->kind==TEXT) answer_line(answer,32768);
    return OKAY;
}
static int gauge(Box *b)
{
    FILE *f=fdopen(dup(STDIN_FILENO),"r");
    if (!f) return ERROR_RESULT;
    char line[4096],message[8192]="";
    int state=0;
    while (!stopped && fgets(line,sizeof(line),f)) {
        line[strcspn(line,"\r\n")]=0;
        if (EQ(line,"XXX")) {
            if (!state) { state=1; message[0]=0; continue; }
            state=0;
            b->prompt=message;
        } else if (state==2) {
            size_t used=strlen(message);
            snprintf(message+used,sizeof(message)-used,"%s%s",used?"\n":"",line);
            continue;
        } else {
            line[strcspn(line,"%")]=0;
            if (!number(line,&b->number)) continue;
            if (state==1) { state=2; continue; }
        }
        if (active) draw(b);
    }
    fclose(f);
    b->prompt="";
    return stopped?ESCAPE:OKAY;
}
static void change_date(Box *b,int key)
{
    int delta=key==BL_KEY_UP || key==BL_KEY_LEFT || key=='-'?-1:
              key==BL_KEY_DOWN || key==BL_KEY_RIGHT || key=='+'?1:0;
    if (!delta) return;
    if (b->kind==TIMEBOX) {
        int *parts[]={&b->date.tm_hour,&b->date.tm_min,&b->date.tm_sec};
        int *part=parts[b->field],limit=b->field?60:24;
        *part=(*part+limit+delta)%limit;
    } else {
        if (b->field==0) b->date.tm_mon+=delta;
        if (b->field==1) b->date.tm_year+=delta;
        if (b->field==2) b->date.tm_mday+=delta*(key==BL_KEY_UP || key==BL_KEY_DOWN?7:1);
        b->date.tm_isdst=-1;
        mktime(&b->date);
    }
}
static void move_edit_cursor(Box *b,int key)
{
    char *s=b->value,*pos=s+b->cursor,*start=pos,*end=pos;
    while (start>s && start[-1]!='\n') start--;
    while (*end && *end!='\n') end++;
    int col=pos-start;
    if (key==BL_KEY_HOME) b->cursor=start-s;
    else if (key==BL_KEY_END) b->cursor=end-s;
    else if (key==BL_KEY_UP && start>s) {
        end=--start;
        while (start>s && start[-1]!='\n') start--;
        b->cursor=start-s+clamp(col,0,end-start);
    } else if (key==BL_KEY_DOWN && *end && end[1]) {
        start=++end;
        while (*end && *end!='\n') end++;
        b->cursor=start-s+clamp(col,0,end-start);
    }
}
static int interact(Box *b)
{
    int kind=b->kind,h=b->h,w=b->w;
    dimensions();
    layout(b,h,w);
    if (opt[PRINTSIZE]) dprintf(out,"Size: %d, %d\n",b->h,b->w);
    if (b->y<0 || b->x<0) {
        dprintf(2,"\nCan't make new window at (%d,%d), size (%d,%d).\n\n",b->y,b->x,b->h,b->w);
        return ERROR_RESULT;
    }
    if (line_mode && kind==PAUSEBOX) {
        if (b->number>0) sleep(b->number);
        return OKAY;
    }
    if (line_mode && kind!=GAUGE) return line_answer(b);
    if (!line_mode) {
        start_screen();
        if (opt[BEEP]) fputc('\a',display);
        draw(b);
    }
    if (kind==GAUGE) return gauge(b);
    if (kind==INFO || kind==MIXEDGAUGE || kind==PROGRESS || kind==TAILBG) return OKAY;
    int timeout=clamp(val(opt[TIMEOUT]),0,INT_MAX/1000);
    int wait=kind==PAUSEBOX?1000:kind==TAIL?300:timeout?timeout*1000:-1;
    for (;;) {
        if (stopped) return ESCAPE;
        if (resized) {
            resized=0;
            dimensions();
            layout(b,h,w);
        }
        int key=read_key(wait);
        if (key==-2) {
            if (kind==PAUSEBOX) {
                if (b->number<=1) return OKAY;
                b->number--;
            } else if (kind==TAIL) {
                FILE *f=fopen(b->path,"r");
                if (f) {
                    free(b->value);
                    b->value=read_text(f);
                    fclose(f);
                }
            } else return TIMED;
        }
        if (key<0) { draw(b); continue; }
        b->last=key==BL_KEY_RET?10:key;
        if (key==BL_KEY_ESC || key==3) return ESCAPE;
        int edit=b->focus && (b->edit || b->form);
        if (kind==TEXT || kind==TAIL) {
            if (key=='h' || key==BL_KEY_LEFT) b->field=clamp(b->field-1,0,TEXT_LIMIT);
            if (key=='l' || key==BL_KEY_RIGHT) b->field=clamp(b->field+1,0,TEXT_LIMIT);
            if (key=='0') b->field=0;
            if (key=='j') key=BL_KEY_DOWN;
            if (key=='k') key=BL_KEY_UP;
            if (key=='B' || key=='b') key=BL_KEY_PGUP;
            if (key=='N' || key=='n' || key==' ') key=BL_KEY_PGDN;
        }
        if (kind==TAIL && key==BL_KEY_TAB) { b->focus=!b->focus; continue; }
        if (kind==TAIL && b->focus && key==BL_KEY_RET) { restore(); _exit(254); }
        if (kind==EDIT && !edit && (key==BL_KEY_UP || key==BL_KEY_DOWN)) {
            int next=b->button+(key==BL_KEY_UP?-1:1);
            if (next<0 || next>=b->nbuttons) b->focus=1;
            else b->button=next;
            draw(b);
            continue;
        }
        if (kind==EDIT && edit && key==BL_KEY_RET) {
            int len=strlen(b->value);
            if (len<TEXT_LIMIT) {
                char *pos=b->value+b->cursor++;
                memmove(pos+1,pos,len-b->cursor+2);
                *pos='\n';
            }
            draw(b);
            continue;
        }
        if (key==BL_KEY_F1 && opt[HFILE]) {
            FILE *f=fopen(opt[HFILE],"r");
            if (f) {
                Box help={.kind=TEXT,.file=1,.prompt="",.value=read_text(f),.h=b->h,.w=b->w};
                fclose(f);
                buttons(&help);
                const char *path=opt[HFILE];
                opt[HFILE]=NULL;
                interact(&help);
                opt[HFILE]=path;
                free_box(&help);
                draw(b);
            }
            continue;
        }
        if (b->form && key==14) key=BL_KEY_DOWN;
        if (b->form && key==16) key=BL_KEY_UP;
        if (key==BL_KEY_RET || (key==' ' && !edit && (!b->list || (wt && !b->focus)))) {
            int rc=b->focus || !b->nbuttons?OKAY:b->buttons[b->button];
            if (kind==INPUTMENU && rc==EXTRA) {
                Row *r=b->row+b->current;
                b->value=copy_text(r->item,32768);
                b->cursor=0;
                for (;;) {
                    r->item=b->value;
                    draw(b);
                    key=read_key(wait);
                    if (key==BL_KEY_RET) break;
                    if (key==BL_KEY_ESC || key<0) return ESCAPE;
                    if (key==BL_KEY_TAB && strlen(b->value)<32768) {
                        edit_key(b->value,&b->cursor,32768,' ');
                        b->value[b->cursor-1]='\t';
                    } else edit_key(b->value,&b->cursor,32768,key);
                }
            }
            return rc;
        }
        if (kind==RANGE && b->focus && key!=BL_KEY_TAB) {
            int digits=1;
            for (int i=b->max;i>=10;i/=10) digits++;
            if (key==BL_KEY_LEFT && b->field>0) b->field--;
            if (key==BL_KEY_RIGHT && b->field<digits-1) b->field++;
            long long step=1;
            for (int i=b->field+1;i<digits;i++) step*=10;
            long long num=b->number;
            if (key==BL_KEY_UP || key=='-') num-=step;
            if (key==BL_KEY_DOWN || key=='+') num+=step;
            if (key>='0' && key<='9') num+=(key-'0'-num/step%10)*step;
            b->number=num<b->min?b->min:num>b->max?b->max:(int)num;
        } else if ((kind==CALENDAR || kind==TIMEBOX) && b->focus) {
            if (key==BL_KEY_TAB) {
                if (++b->field==3) { b->field=0; b->focus=0; }
            } else change_date(b,key);
        } else if (kind==CALENDAR && (key==BL_KEY_UP || key=='-')) {
            b->focus=1;
            b->field=2;
        } else if (kind==CALENDAR && (key==BL_KEY_DOWN || key=='+')) {
            if (b->nbuttons) b->button=(b->button+1)%b->nbuttons;
        } else if (key==BL_KEY_TAB || (!edit && (key==BL_KEY_RIGHT || key==BL_KEY_LEFT)) ||
            (wt && !b->list && (key==BL_KEY_UP || key==BL_KEY_DOWN))) {
            int reverse=key==BL_KEY_LEFT || key==BL_KEY_UP;
            if (b->focus) {
                b->focus=0;
                b->button=reverse && b->nbuttons && !(wt && b->list)?b->nbuttons-1:0;
            }
            else if (b->nbuttons) {
                b->button+=reverse?-1:1;
                if (b->button<0 || b->button>=b->nbuttons) {
                    b->button=reverse?b->nbuttons-1:0;
                    b->focus=b->edit || b->form || (b->list && (wt || opt[VISIT])) ||
                        (key==BL_KEY_TAB && (kind==CALENDAR || kind==TIMEBOX || kind==RANGE));
                }
            }
        } else if (b->form && (key==BL_KEY_DOWN || key==BL_KEY_UP)) {
            b->focus=1;
            navigate(b,key);
        } else if (edit) {
            if (b->form) {
                Row *r=b->row+b->current;
                if (!(r->type&2)) edit_key(r->value,&b->cursor,r->limit,key);
            } else if (kind==EDIT && (key==BL_KEY_HOME || key==BL_KEY_END ||
                       key==BL_KEY_UP || key==BL_KEY_DOWN)) move_edit_cursor(b,key);
            else edit_key(b->value,&b->cursor,kind==EDIT?TEXT_LIMIT:clamp(val(fallback(MAXINPUT,"32768")),1,32768),key);
        } else if (b->list) {
            if (key==' ') toggle(b);
            else navigate(b,key);
        } else if (kind==RANGE) {
            int delta=key==BL_KEY_UP || key=='-'?-1:key==BL_KEY_DOWN || key=='+'?1:0;
            if (key==BL_KEY_HOME) b->number=b->min;
            if (key==BL_KEY_END) b->number=b->max;
            if ((delta>0 && b->number<b->max) || (delta<0 && b->number>b->min)) b->number+=delta;
        } else if (b->file) {
            if (key=='q' || key=='Q') return OKAY;
            int delta=key==BL_KEY_PGDN?b->h-4:key==BL_KEY_PGUP?4-b->h:
                key==BL_KEY_DOWN?1:key==BL_KEY_UP?-1:0;
            b->offset=clamp(b->offset+delta,0,last_page(b));
            if (key==BL_KEY_END) b->offset=last_page(b);
            if (key==BL_KEY_HOME) b->offset=0;
        } else if (!wt && key<256) {
            for (int i=0;i<b->nbuttons;i++) {
                int id=b->buttons[i];
                if (tolower(key)==tolower((unsigned char)b->labels[id][0])) return id;
            }
        }
        draw(b);
    }
}

static void quoted(const char *s,int always)
{
    char quote=opt[SINGLE]?'\'':'"';
    const char *special="\\$;&|*?[]()<>#~^{}`";
    if (always) { dprintf(out,"\"%s\"",s); return; }
    if (*s && !strpbrk(s," \t\r\n") && !strpbrk(s,special) && !strchr(s,quote)) {
        dprintf(out,"%s",s);
        return;
    }
    size_t n=strlen(s);
    char *buf=space(2*n+3,1),*dst=buf;
    *dst++=quote;
    for (;*s;s++) {
        if (*s==quote || *s=='\\' || (!opt[SINGLE] && strchr(special,*s))) *dst++='\\';
        *dst++=*s;
    }
    *dst++=quote;
    dprintf(out,"%s",buf);
    free(buf);
}
static void result(Box *b,int rc)
{
    int k=b->kind,help=rc==HELP_BUTTON || rc==ITEM_HELP;
    if (rc==CANCEL || rc>=TIMED) return;
    int value=b->list || b->form || b->edit || k==TIMEBOX || k==CALENDAR || k==RANGE;
    if (value && printed++) dprintf(out,"%s",fallback(WSEP,"\t"));
    if (b->list) {
        Row *r=b->row+b->current;
        int any=0;
        if (help) {
            const char *s=r->help && !opt[HELP_TAGS]?r->help:r->tag;
            dprintf(out,"HELP ");
            if (opt[HELP_STATUS] || opt[QUOTED]) quoted(s,0);
            else dprintf(out,"%s",s);
            if (!opt[HELP_STATUS]) return;
            any=1;
        }
        if (k==MENU || k==INPUTMENU) {
            if (k==INPUTMENU && rc==EXTRA) dprintf(out,"RENAMED %s %s",r->tag,r->item);
            else if (!help) {
                const char *s=line_mode && opt[NOTAGS]?r->item:r->tag;
                if (opt[QUOTED]) quoted(s,0); else dprintf(out,"%s",s);
            }
        } else for (int i=0;i<b->count;i++) if (b->row[i].on) {
            const char *s=b->row[i].tag;
            if (opt[SEPARATE] && b->multi) dprintf(out,"%s%s",s,fallback(OUTSEP,"\n"));
            else {
                if (any || opt[OUTSEP]) dprintf(out,"%s",fallback(OUTSEP," "));
                if (b->multi || opt[QUOTED]) quoted(s,wt);
                else dprintf(out,"%s",s);
            }
            any=1;
        }
    } else if (b->form) {
        for (int i=0;i<b->count;i++) if (b->row[i].len>0)
            dprintf(out,"%s%s",b->row[i].value,fallback(OUTSEP,"\n"));
    } else if (k==EDIT) {
        const char *p=b->value;
        while (*p) {
            const char *end=strchr(p,'\n');
            int n=end?end-p:(int)strlen(p);
            dprintf(out,"%.*s%s",n,p,fallback(OUTSEP,"\n"));
            if (!end) break;
            p=end+1;
        }
    } else if (b->edit) dprintf(out,"%s",b->value);
    else if (k==RANGE) dprintf(out,"%d",b->number);
    else if (k==CALENDAR || k==TIMEBOX) {
        char buf[4096];
        const char *fmt=k==CALENDAR?fallback(DATEFMT,"%d/%m/%Y"):fallback(TIMEFMT,"%H:%M:%S");
        if (strftime(buf,sizeof(buf),fmt,&b->date)) dprintf(out,"%s",buf);
    }
    if (opt[LASTKEY]) dprintf(out,"%s%d ",value?" ":"",b->last);
    if (line_mode && value && !b->form && !opt[SEPARATE]) dprintf(out,"\n");
}

static char *prepare_prompt(const char *src)
{
    size_t len=strlen(src),cap=len+1;
    int tabs=clamp(val(fallback(TABLEN,"8")),1,64);
    if (opt[TABCORRECT]) {
        for (const char *p=src;*p;p++) if (*p=='\t') cap+=tabs;
    }
    if (cap>8*TEXT_LIMIT) failure("Text too large");
    char *buf=space(cap,1),*dst=buf,*line=buf;
    for (const char *p=src;*p;p++) {
        char c=*p;
        if (c=='\\' && p[1]=='n' && !opt[NOEXPAND]) {
            p++;
            c='\n';
        } else if (c=='\n' && opt[TRIM]) c=' ';
        if (c=='\t' && opt[TABCORRECT]) {
            int n=tabs-(dst-line)%tabs;
            while (n--) *dst++=' ';
            continue;
        }
        if (c=='\t') c=' ';
        if (c==' ' && !wt && !opt[NOCOLLAPSE] &&
            ((dst==line && opt[TRIM]) || (dst>line && dst[-1]==' '))) continue;
        *dst++=c;
        if (c=='\n') line=dst;
    }
    return buf;
}
static int run_box(int k,int n,char **a)
{
    Box b={0};
    init_box(&b,k,n,a);
    char *prompt=prepare_prompt(b.prompt);
    b.prompt=prompt;
    int rc=interact(&b);
    if (opt[AFTER]) dprintf(screen,"\a");
    if (val(opt[SLEEP])>0) sleep(val(opt[SLEEP]));
    if (rc==HELP_BUTTON && opt[ITEMHELP] && b.list) rc=ITEM_HELP;
    result(&b,rc);
    free(prompt);
    free_box(&b);
    return rc;
}
static void whiptail_main(int n,char **a)
{
    int literal=0,k=NONE,count=0;
    for (int i=0;i<n;) {
        if (!literal && EQ(a[i],"--")) { literal=1; i++; continue; }
        if (!literal && a[i][0]=='-' && a[i][1]) {
            int kind=widget(a[i]);
            if (kind) {
                if (k) usage(2);
                k=kind;
                i++;
                continue;
            }
            int used=parse_option(n-i,a+i);
            if (!used) bad_option(a[i],"unknown option");
            i+=used;
        } else a[count++]=a[i++];
    }
    if (opt[FD]) set_fd(0,val(opt[FD]));
    if (!k) usage(2);
    colors();
    finish(run_box(k,count,a));
}
/* A text query measures the wrapped lines, then repeats the layout with
   the adjusted width. Text-only output includes both passes. */
static int text_pass(const char *s,int width,int only,int *widest)
{
    int count=0;
    *widest=0;
    while (*s && count<rows) {
        int len=0,last=0;
        while (len<width && s[len] && s[len]!='\n') {
            if (s[len]==' ') last=len;
            len++;
        }
        if (last && len==width && s[len] && !isspace((unsigned char)s[len])) len=last;
        if (only) dprintf(out,"%.*s\n",len,s);
        if (*widest<len) *widest=len;
        count++;
        s+=len;
        while (*s==' ') s++;
        if (*s=='\n') s++;
    }
    return count?count:1;
}
static void print_text(int only,char **a)
{
    struct winsize ws={0};
    if (ioctl(in,TIOCGWINSZ,&ws)<0 || !ws.ws_col) {
        if (!only) dprintf(out,"1 2\n");
        return;
    }
    char *s=prepare_prompt(a[0]);
    int width=val(a[2]),widest=0;
    if (width<=0) {
        for (const char *p=s;*p;) {
            while (*p==' ') p++;
            int n=strcspn(p," ");
            if (n>widest) widest=n;
            p+=n;
        }
        width=widest;
    }
    int usable=clamp(width,5,cols)-4;
    if (usable<1) usable=1;
    int lines=text_pass(s,usable,only,&widest);
    if (lines>usable && usable<=cols-4) usable+=2;
    lines=text_pass(s,usable,only,&widest);
    if (!only) dprintf(out,"%d %d\n",lines,widest+2);
    free(s);
}
static int box_boundary(const char *s)
{
    if (strncmp(s,"--",2)) return 0;
    if (widget(s) || EQ(s,"--and-widget") || EQ(s,"--help") || EQ(s,"--version") ||
        !strncmp(s,"--print-",8) || EQ(s,"--separator")) return 1;
    for (int i=0;i<COUNT_OPT;i++) {
        const char *name=option_name(i,0);
        if ((name && EQ(name,s+2)) || (i<=NOITEM && EQ(options[i],s+2))) return 1;
    }
    return 0;
}

/* Expand dialog argument files once. Bound both the total byte count and
   the number of words, including those already on the command line. */
static void argument_files(int *count,char ***args)
{
    char **a=*args,**expanded=NULL;
    int used=0,files=0;
    for (int i=0;i<*count;i++) {
        if (EQ(a[i],"--file") && i+1<*count) {
            if (++files>8) failure("Too many argument files");
            if (!expanded) {
                expanded=space(*count+8193,sizeof(char *));
                memcpy(expanded,a,i*sizeof(char *));
                used=i;
            }
            const char *path=a[++i];
            FILE *f=fopen(path,"r");
            if (!f) {
                dprintf(2,"\nCannot open --file %s\n",path);
                finish(ERROR_RESULT);
            }
            char *contents=read_text(f);
            fclose(f);
            used+=split_args(contents,expanded+used,8192+i-used);
        } else if (expanded) expanded[used++]=a[i];
    }
    if (expanded) { *args=expanded; *count=used; }
}
static void dialog_main(int argc,char **argv)
{
    wt=EQ(argv[0],"whiptail");
    int n=argc-1;
    char **a=argv+1;
    in=0; out=2; screen=1;
    struct stat st={0};
    tty=open("/dev/tty",O_RDWR|O_NOCTTY|O_CLOEXEC);
    line_mode=tty<0 && !isatty(in) && !fstat(in,&st) && (S_ISFIFO(st.st_mode) || S_ISREG(st.st_mode));
    /* The pipe extension also allows a zero-second pause without input. */
    if (wt && tty<0 && n && EQ(a[0],"--pause")) line_mode=1;
    if (tty>=0 && !isatty(screen)) screen=tty;
    /* A pipe feeds progress widgets. Navigation and confirmation still
       come from the controlling terminal unless --input-fd overrides it. */
    if (tty>=0 && !isatty(in)) in=tty;
    if (line_mode && S_ISFIFO(st.st_mode)) {
        struct pollfd pipe_input={.fd=in,.events=POLLIN};
        if (poll(&pipe_input,1,0)>0 && !(pipe_input.revents&POLLIN)) line_mode=0;
    }
    if (wt) whiptail_main(n,a);
    argument_files(&n,&a);
    while (n && (EQ(*a,"--stdout") || EQ(*a,"--stderr") || EQ(*a,"--output-fd") || EQ(*a,"--input-fd")) && n>1) {
        int used=parse_option(n,a);
        a+=used;
        n-=used;
    }
    for (int i=0;i<n;i++) {
        if (EQ(a[i],"--") && i+1<n) { i++; continue; }
        if (EQ(a[i],"--version") || EQ(a[i],"--help")) parse_option(1,a+i);
    }
    if (!n || (n==1 && !EQ(*a,"--version") && !EQ(*a,"--print-version") &&
        !EQ(*a,"--print-maxsize") && !EQ(*a,"--clear"))) usage(1);
    const char *env=getenv("DIALOGOPTS");
    char *defaults[512];
    int nd=env?split_args(copy_text(env,strlen(env)),defaults,512):0;
    const char *base[COUNT_OPT]={0};
    for (int i=0;i<nd;) {
        int used=parse_option(nd-i,defaults+i);
        if (!used) failure("Unknown option %s",defaults[i]);
        i+=used;
    }
    memcpy(base,opt,sizeof(base));
    int rc=OKAY,first=1;
    while (n) {
        if (!first) {
            const char *sep=opt[WSEP],*back=opt[BACK];
            memcpy(opt,base,sizeof(opt));
            opt[WSEP]=sep;
            opt[BACK]=back;
        }
        int versions=0,maxsize=0,only=0,before_text=0;
        char *text_data[3]={0}, **text_args=NULL;
        while (n && !widget(*a)) {
            int used=1;
            if (EQ(*a,"--print-version")) versions++;
            else if (EQ(*a,"--print-maxsize")) maxsize=1;
            else if (EQ(*a,"--print-text-size") || EQ(*a,"--print-text-only")) {
                if (n<2) failure("Expected a string-parameter for %s",*a);
                only=EQ(*a,"--print-text-only");
                text_args=text_data;
                before_text=versions;
                text_data[0]=a[1];
                used=2;
                while (used<n && used<4) {
                    int value;
                    if (!number(a[used],&value)) failure("Expected a number for token %d of dialog",used+1);
                    text_data[used-1]=a[used];
                    used++;
                }
            } else if (EQ(*a,"--create-rc") && n>=2) {
                colors();
                create_rc(a[1]);
                finish(OKAY);
            } else {
                used=parse_option(n,a);
                if (!used) {
                    if (opt[IGNORE_OPT]) used=1;
                    else break;
                }
            }
            a+=used;
            n-=used;
        }
        if (opt[INFD]) line_mode=0;
        if (opt[TRACE]) {
            FILE *trace=fopen(opt[TRACE],"a");
            if (trace) {
                fprintf(trace,"dialog 1.3-20250116 %s\n",n?*a:"");
                fclose(trace);
            }
        }
        if (getenv("DIALOG_TTY") && EQ(getenv("DIALOG_TTY"),"1") && !isatty(1)) out=1;
        dimensions();
        for (int i=0;i<before_text;i++) dprintf(out,VERSION_LINE);
        if (maxsize) {
            int alone=argc==2 || opt[STDOUT_OPT] || opt[STDERR_OPT] || opt[FD];
            if (alone) terminal();
            dprintf(out,"MaxSize: %d, %d\n",alone?rows:0,alone?cols:0);
        }
        if (text_args) print_text(only,text_args);
        for (int i=before_text;i<versions;i++) dprintf(out,VERSION_LINE);
        if (!n) {
            if (!first) failure("Expected a box option");
            if (opt[CLEAR]) {
                terminal();
                const char *term=getenv("TERM");
                if (term && EQ(term,"dumb")) dprintf(screen,"%*s\r",rows*cols,"");
                else dprintf(screen,"\033[H\033[2J");
            }
            break;
        }
        int kind=widget(*a);
        if (!kind) { terminal(); failure("Unknown option %s",*a); }
        if (first) colors();
        int end=1;
        while (end<n && !box_boundary(a[end])) {
            if (EQ(a[end],"--") && end+1<n) {
                memmove(a+end,a+end+1,(n-end-1)*sizeof(*a));
                n--;
            }
            end++;
        }
        rc=run_box(kind,end-1,a+1);
        first=0;
        a+=end;
        n-=end;
        if (rc>=TIMED || stopped) break;
        if (n && EQ(*a,"--and-widget")) {
            a++; n--;
        } else if (rc!=OKAY) break;
    }
    finish(rc);
}
int dialog_builtin(WORD_LIST *list) { return bos_run_apart(list,dialog_main); }
int whiptail_builtin(WORD_LIST *list) { return bos_run_apart(list,dialog_main); }

char * const dialog_doc[] = {
    "dialog / whiptail widget surface for bash-os TUI scripts.",
    "",
    "Widgets:",
    "    --yesno      TEXT HEIGHT WIDTH",
    "    --msgbox     TEXT HEIGHT WIDTH",
    "    --infobox    TEXT HEIGHT WIDTH",
    "    --inputbox   TEXT HEIGHT WIDTH [INIT]",
    "    --passwordbox TEXT HEIGHT WIDTH [INIT]",
    "    --menu       TEXT HEIGHT WIDTH MENU_H TAG ITEM [TAG ITEM ...]",
    "    --inputmenu  TEXT HEIGHT WIDTH MENU_H TAG ITEM [TAG ITEM ...]",
    "    --checklist  TEXT HEIGHT WIDTH MENU_H TAG ITEM STATUS [...]",
    "    --radiolist  TEXT HEIGHT WIDTH MENU_H TAG ITEM STATUS [...]",
    "    --treeview   TEXT HEIGHT WIDTH MENU_H TAG ITEM STATUS DEPTH [...]",
    "    --form       TEXT HEIGHT WIDTH FORM_H LABEL Y X ITEM Y X FLEN ILEN [...]",
    "    --mixedform  TEXT HEIGHT WIDTH FORM_H LABEL Y X ITEM Y X FLEN ILEN ITYPE [...]",
    "    --gauge      TEXT HEIGHT WIDTH [INIT_PCT]",
    "    --pause      TEXT HEIGHT WIDTH SECONDS",
    "    --textbox    FILE HEIGHT WIDTH",
    "    --tailbox    FILE HEIGHT WIDTH",
    "    --calendar TEXT HEIGHT WIDTH [DAY MONTH YEAR]",
    "    --timebox TEXT HEIGHT WIDTH [HOUR MINUTE SECOND]",
    "    --rangebox TEXT HEIGHT WIDTH MIN MAX [VALUE]",
    "    --buildlist TEXT HEIGHT WIDTH ROWS TAG ITEM STATUS [...]",
    "    --passwordform TEXT HEIGHT WIDTH ROWS LABEL Y X VALUE Y X WIDTH LIMIT [...]",
    "    --dselect, --fselect, --editbox, --tailboxbg PATH HEIGHT WIDTH",
    "    --mixedgauge TEXT HEIGHT WIDTH PERCENT [LABEL STATE ...]",
    "    --progressbox, --programbox [TEXT] HEIGHT WIDTH",
    "    --prgbox [TEXT] COMMAND HEIGHT WIDTH",
    "",
    "Leading flags (before the widget):",
    "    --title TEXT       window title",
    "    --backtitle TEXT   background banner",
    "    --no-cancel        suppress Cancel button on input widgets",
    "    --defaultno        yes/no default is No",
    "    --separate-output  checklist output: one tag per line",
    "    --stdout           write result strings to stdout",
    "    --output-fd N      write result strings to fd N",
    "    --ok-label TEXT    relabel OK buttons",
    "    --cancel-label TEXT relabel Cancel buttons",
    "    --yes-label TEXT   relabel Yes buttons",
    "    --no-label TEXT    relabel No buttons",
    "    --default-item TAG default menu/checklist item",
    "    --default-button NAME default button: ok, cancel, yes, no, extra",
    "    --notags           hide tags on screen",
    "",
    "Exit: 0=OK/Yes, 1=No/Cancel, 255=ESC. Result strings go to stderr",
    "by default (dialog convention), stdout under --stdout, or fd N under",
    "--output-fd N. When no /dev/tty is available, runs in non-",
    "interactive mode: widgets consume input tokens from stdin and emit",
    "results without rendering. For --mixedform, the supported",
    "ITYPE values are 0 normal, 1 hidden/password, 2 readonly. --form",
    "is the editable type-0 subset of --mixedform. --textbox/--tailbox",
    "display file content read-only.",
    (char *) NULL
};

char * const whiptail_doc[] = {
    "whiptail-compatible alias for dialog. See `help dialog`.",
    (char *) NULL
};

struct builtin dialog_struct = {
    "dialog",
    dialog_builtin,
    BUILTIN_ENABLED,
    (char **) dialog_doc,
    "dialog [--title T] --WIDGET TEXT HEIGHT WIDTH [WIDGET ARGS ...]",
    0
};

struct builtin whiptail_struct = {
    "whiptail",
    whiptail_builtin,
    BUILTIN_ENABLED,
    (char **) whiptail_doc,
    "whiptail [--title T] --WIDGET TEXT HEIGHT WIDTH [WIDGET ARGS ...]",
    0
};
