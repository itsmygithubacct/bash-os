/* SPDX-License-Identifier: MIT */
/* Telnet client. All session state belongs to the bos_run_apart child. */
#include <config.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <termios.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <errno.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "run-apart.h"
#include "stdout-block.h"

enum { TN_SE=240, TN_NOP, TN_DM, TN_BRK, TN_IP, TN_AO, TN_AYT, TN_EC, TN_EL, TN_GA, TN_SB, TN_WILL, TN_WONT, TN_DO, TN_DONT, TN_IAC };
enum { TN_BINARY, TN_TECHO, TN_SGA=3, TN_STATUS=5, TN_TM, TN_LOGOUT=18, TN_TTYPE=24, TN_NAWS=31,
       TN_TSPEED, TN_LFLOW, TN_LINEMODE, TN_XDISP, TN_OLDENV, TN_AUTH, TN_ENCRYPT, TN_NEWENV };
static const char *const optnames[] = {
    "BINARY","ECHO","RCP","SUPPRESS GO AHEAD","NAME","STATUS","TIMING MARK",
    "RCTE","NAOL","NAOP","NAOCRD","NAOHTS","NAOHTD","NAOFFD","NAOVTS","NAOVTD",
    "NAOLFD","EXTEND ASCII","LOGOUT","BYTE MACRO","DATA ENTRY TERMINAL","SUPDUP",
    "SUPDUP OUTPUT","SEND LOCATION","TERMINAL TYPE","END OF RECORD","TACACS UID",
    "OUTPUT MARKING","TTYLOC","3270 REGIME","X.3 PAD","NAWS","TSPEED","LFLOW",
    "LINEMODE","XDISPLOC","OLD-ENVIRON","AUTHENTICATION","ENCRYPT","NEW-ENVIRON",NULL
};
enum { TN_FLUSH, TN_SYNCH, TN_LOGIN, TN_ADEBUG, TN_AUTOENC, TN_AUTODEC, TN_VERBOSE, TN_EDEBUG, TN_SKIPRC,
       TN_BIN, TN_INBIN, TN_OUTBIN, TN_CRLF, TN_CRMOD, TN_LOCAL, TN_DEBUGGING, TN_NETDATA, TN_PRETTY, TN_OPTIONS, TN_TERMDATA, TN_FLAGS };
static const char *const flags[] = {
    "autoflush","autosynch","autologin","authdebug","autoencrypt","autodecrypt",
    "verbose_encrypt","encdebug","skiprc","binary","inbinary","outbinary","crlf",
    "crmod","localchars","debug","netdata","prettydump","options","termdata",NULL
};
static const char *const actions[TN_FLAGS] = {
    [TN_FLUSH]="flush output when sending interrupt characters",
    [TN_SYNCH]="send interrupt characters in urgent mode",
    [TN_LOGIN]="send login name and/or authentication information",
    [TN_SKIPRC]="skip reading of ~/.telnetrc file",
    [TN_CRMOD]="map carriage return on output", [TN_LOCAL]="recognize certain control characters",
    [TN_DEBUGGING]="turn on socket level debugging",
    [TN_NETDATA]="print hexadecimal representation of network traffic",
    [TN_PRETTY]="print user readable output for \"netdata\"",
    [TN_OPTIONS]="show option processing", [TN_TERMDATA]="print hexadecimal representation of terminal traffic"
};
enum { TN_LECHO, TN_ESCAPE, TN_RLOGIN, TN_TRACE, TN_DISCARD, TN_INTR, TN_QUITKEY, TN_EOFKEY, TN_ERASEKEY,
       TN_KILLKEY, TN_LNEXT, TN_SUSP, TN_REPRINT, TN_WERASE, TN_STARTKEY, TN_STOPKEY, TN_FORW1, TN_FORW2, TN_AYTKEY, TN_KEYS };
static const char *const keys[] = {
    "echo","escape","rlogin","tracefile","flushoutput","interrupt","quit","eof","erase",
    "kill","lnext","susp","reprint","worderase","start","stop","forw1","forw2","ayt",NULL
};
static const int ccindex[] = { VDISCARD,VINTR,VQUIT,VEOF,VERASE,VKILL,VLNEXT,VSUSP,
                               VREPRINT,VWERASE,VSTART,VSTOP,VEOL,VEOL2 };
static unsigned char key[TN_KEYS] = { [TN_LECHO]=5, [TN_ESCAPE]=29, [TN_AYTKEY]=20 };
static int flag[TN_FLAGS] = { [TN_FLUSH]=1,[TN_LOCAL]=1 };
static int sock=-1, family, tty, binary, failed, linemode, auth_off, krb_off;
static int flow=-1, restart=-1, local_edit, discarding;
static const char *source, *peer;
static struct termios saved;
static FILE *tn_trace;
static char *tracepath;
static volatile sig_atomic_t interrupted, resized;
static void caught(int sig)
{
    if (sig==SIGWINCH) resized=1;
    else interrupted=sig;
}

static int find_name(const char *name, const char *const *table)
{
    int found=-1;
    size_t len=strlen(name);
    for (int i=0; table[i]; i++)
        if (!strncasecmp(table[i],name,len)) {
            if (!table[i][len]) return i;
            found=found==-1 ? i : -2;
        }
    return found;
}

static int control(const char *s)
{
    if (*s!='^') return (unsigned char)*s;
    return s[1]=='?' ? 127 : s[1]&31;
}

static const char *repr(int c)
{
    static char buf[8];
    if (!c) return "off";
    if (c>=128) snprintf(buf,sizeof buf,"\\%03o",c);
    else if (c==127) return "^?";
    else if (c<32) snprintf(buf,sizeof buf,"^%c",c+64);
    else snprintf(buf,sizeof buf,"%c",c);
    return buf;
}

static void set_trace(const char *path)
{
    if (tn_trace!=stdout) fclose(tn_trace);
    free(tracepath);
    tracepath=NULL;
    tn_trace=stdout;
    if (path && strcmp(path,"-")) {
        tn_trace=fopen(path,"w");
        if (tn_trace) tracepath=savestring(path);
        else {
            fprintf(stderr,"Cannot open %s.\n",path);
            tn_trace=stdout;
        }
    }
}

static const char *trace_eol(void)
{
    return tn_trace==stdout?"\r\n":"\n";
}
static void dump(char dir, const unsigned char *data, size_t n)
{
    for (size_t i=0; i<n; i++) {
        if (!(i%32)) fprintf(tn_trace,"%c 0x%zx\t",dir,i);
        if (flag[TN_PRETTY]) fputc(data[i]==TN_IAC?'*':' ',tn_trace);
        fprintf(tn_trace,"%02x",data[i]);
        if (i%32==31 || i+1==n) fputs(trace_eol(),tn_trace);
    }
    fflush(tn_trace);
}

/* Telnet environment is private. Only explicitly exported entries are
   included in an unqualified SEND. Never disclose arbitrary inherited
   variables in response to a peer's request. */
struct telnet_var {
    struct telnet_var *next;
    char *name, *value;
    int exported;
};
static struct telnet_var *variables;
static struct telnet_var **lookup(const char *name)
{
    struct telnet_var **v=&variables;
    while (*v && strcmp((*v)->name,name)) v=&(*v)->next;
    return v;
}

static void define(const char *name,const char *value,int exported)
{
    struct telnet_var **at=lookup(name), *v=*at;
    if (v) {
        *at=v->next;
        free(v->value);
    } else {
        v=xmalloc(sizeof *v);
        v->name=savestring(name);
    }
    v->next=variables;
    v->value=savestring(value);
    v->exported=exported;
    variables=v;
}

static void environment(void)
{
    extern char **environ;
    for (char **p=environ; *p; p++) {
        char *eq=strchr(*p,'=');
        if (!eq) continue;
        char *name=strndup(*p,eq-*p);
        if (!name) break;
        define(name,eq+1,!strcmp(name,"DISPLAY") || !strcmp(name,"PRINTER"));
        free(name);
    }
}

/* Separate directions keep simultaneous WILL and DO independent. */
struct direction {
    unsigned char want[256], active[256];
    unsigned pending[256];
};
static struct direction us, him;
static unsigned char output[16384];
static size_t queued;

static void flush_net(void)
{
    size_t off=0;
    if (queued && flag[TN_NETDATA]) dump('>',output,queued);
    while (sock>=0 && off<queued && !failed && !interrupted) {
        ssize_t n=send(sock,output+off,queued-off,MSG_NOSIGNAL);
        if (n>0) off+=n;
        else if (n==0 || errno!=EINTR) failed=1;
    }
    queued=0;
}

static void emit(int c)
{
    if (sock<0) return;
    if (queued==sizeof output) flush_net();
    output[queued++]=c;
}
static void data_byte(int c)
{
    emit(c);
    if (c==TN_IAC) emit(c);
}
static void sub(int opt)
{
    emit(TN_IAC); emit(TN_SB); emit(opt);
}
static void end_sub(void)
{
    emit(TN_IAC); emit(TN_SE);
}
static void log_opt(const char *way,int verb,int opt)
{
    static const char *const verbs[]={"WILL","WONT","DO","DONT"};
    if (!flag[TN_OPTIONS]) return;
    fprintf(tn_trace,"%s %s ",way,verbs[verb-TN_WILL]);
    if (opt<=TN_NEWENV) fputs(optnames[opt],tn_trace);
    else fprintf(tn_trace,"%d",opt);
    fputs(trace_eol(),tn_trace);
    fflush(tn_trace);
}
static void offer(int verb,int opt)
{
    log_opt("SENT",verb,opt);
    emit(TN_IAC); emit(verb); emit(opt);
}
static void request(int verb,int opt)
{
    struct direction *d=verb>=TN_DO ? &him : &us;
    int on=verb==TN_DO || verb==TN_WILL;
    if (d->want[opt]==on) return;
    d->want[opt]=on;
    d->pending[opt]++;
    offer(verb,opt);
}

static void window_size(void)
{
    struct winsize w;
    resized=0;
    if (!us.active[TN_NAWS] || ioctl(0,TIOCGWINSZ,&w)<0) return;
    sub(TN_NAWS);
    data_byte(w.ws_col>>8); data_byte(w.ws_col&255);
    data_byte(w.ws_row>>8); data_byte(w.ws_row&255);
    end_sub();
}

static void terminal(int online)
{
    if (online)
        local_edit=us.want[TN_LINEMODE] ? (linemode&1) : !him.want[TN_SGA];
    if (!tty) return;
    struct termios t=saved;
    if (online) {
        for (int i=TN_DISCARD;i<=TN_FORW2;i++) t.c_cc[ccindex[i-TN_DISCARD]]=key[i];
        if (flow==0) t.c_iflag &= ~IXON;
        else if (flow==1) t.c_iflag |= IXON;
        if (restart==0) t.c_iflag &= ~IXANY;
        else if (restart==1) t.c_iflag |= IXANY;
        t.c_lflag &= ~ISIG;
        if (local_edit) {
            t.c_lflag |= ICANON;
            t.c_cc[VEOL]=key[TN_ESCAPE];
            t.c_cc[VEOL2]=key[TN_INTR];
        } else t.c_lflag &= ~(ICANON|IEXTEN);
        if (him.want[TN_TECHO]) t.c_lflag &= ~ECHO;
        t.c_cc[VMIN]=1;
        t.c_cc[VTIME]=0;
        if (us.want[TN_BINARY] || him.want[TN_SGA]) t.c_iflag &= ~(ICRNL|INLCR|ISTRIP);
        if (him.want[TN_BINARY] || him.want[TN_TECHO]) t.c_oflag &= ~OPOST;
    }
    tcsetattr(0,TCSANOW,&t);
}

static const int slckey[]={-1,-1,-1,TN_INTR,TN_DISCARD,TN_AYTKEY,-1,TN_QUITKEY,TN_EOFKEY,TN_SUSP,
                               TN_ERASEKEY,TN_KILLKEY,TN_WERASE,TN_REPRINT,TN_LNEXT,TN_STARTKEY,TN_STOPKEY,TN_FORW1,TN_FORW2};
static unsigned char slc_level[19], slc_value[19];

static int slc_flags(int i)
{
    return i==3 || i==7 ? 0x62 : i==9 ? 0x42 : 2;
}
static void slc_values(void)
{
    memset(slc_level,0,sizeof slc_level);
    memset(slc_value,0,sizeof slc_value);
    sub(TN_LINEMODE); emit(3);
    emit(1); emit(0); emit(0);
    for (int i=3;i<=18;i++) if (slckey[i]>=0) {
        int k=i==5?0:key[slckey[i]];
        slc_level[i]=k?2:0;
        slc_value[i]=k;
        emit(i); emit(k?slc_flags(i):0); data_byte(k);
    }
    end_sub();
}

/* SLC consists of function, level/flags and value triples. Skip
   repeated values and never let the peer change the command escape. */
static void slc_receive(const unsigned char *s,size_t n)
{
    int started=0;
    for (size_t pos=0;pos+2<n;pos+=3) {
        int i=s[pos], level=s[pos+1]&3, value=s[pos+2];
        int reply=0;
        if (!i) continue;
        if (i>18 || i==2 || i==6) {
            if (!level) continue;
            value=0;
        } else {
            if (level==slc_level[i] && value==slc_value[i]) continue;
            if (level==3) {
                reply=slc_flags(i);
                value=slc_value[i];
            } else {
                reply=s[pos+1]|128;
                slc_level[i]=level;
                slc_value[i]=value;
                if (slckey[i]>=0) key[slckey[i]]=level?value:0;
            }
        }
        if (!started) { sub(TN_LINEMODE); emit(3); started=1; }
        data_byte(i); data_byte(reply); data_byte(value);
    }
    if (started) { end_sub(); terminal(1); }
}

static void negotiate(int verb,int opt)
{
    int remote=verb<TN_DO, on=verb==TN_DO || verb==TN_WILL;
    struct direction *d=remote?&him:&us;
    int yes=remote?TN_DO:TN_WILL, no=remote?TN_DONT:TN_WONT;
    int allowed=remote ? (opt==TN_BINARY || opt==TN_TECHO || opt==TN_SGA || opt==TN_STATUS ||
                          opt==TN_AUTH || opt==TN_ENCRYPT)
                       : (opt==TN_BINARY || opt==TN_SGA || opt==TN_TM || opt==TN_TTYPE || opt==TN_NAWS ||
                          opt==TN_TSPEED || opt==TN_LFLOW || opt==TN_LINEMODE || opt==TN_NEWENV ||
                          opt==TN_ENCRYPT ||
                          (opt==TN_XDISP && getenv("DISPLAY")) || (opt==TN_AUTH && flag[TN_LOGIN]));
    log_opt("RCVD",verb,opt);
    if (remote && opt==TN_TM) { discarding=0; return; }
    int solicited=d->pending[opt]!=0;
    if (solicited) {
        d->pending[opt]--;
        if (d->pending[opt] && on==d->active[opt]) d->pending[opt]--;
        if (d->pending[opt]) return;
    } else if (on!=d->active[opt]) {
        if (on && !allowed) { offer(no,opt); return; }
        if (on && !remote && opt==TN_LINEMODE) request(TN_DO,TN_SGA);
        offer(on?yes:no,opt);
    } else return;
    d->want[opt]=d->active[opt]=on;
    if (on && !remote) {
        if (opt==TN_NAWS) window_size();
        if (opt==TN_TM) d->want[opt]=d->active[opt]=0;
        if (opt==TN_LINEMODE) {
            slc_values();
            if (solicited) offer(TN_DO,TN_SGA);
        }
        if (opt==TN_NEWENV) request(TN_WONT,TN_OLDENV);
    }
    if (on && remote && opt==TN_ENCRYPT) {
        /* Empty list of supported encryption types. */
        sub(TN_ENCRYPT); emit(1); end_sub();
    }
    if (opt==TN_LINEMODE || opt==TN_LFLOW || opt==TN_TECHO || opt==TN_BINARY ||
        (opt==TN_SGA && !us.want[TN_LINEMODE])) terminal(1);
}

static void env_string(const char *s)
{
    for (const unsigned char *p=(const unsigned char *)s; *p; p++) {
        if (*p<=3) emit(2);
        data_byte(*p);
    }
}
static int var_type(const char *name)
{
    static const char *const standard[]={"USER","DISPLAY","PRINTER","SYSTEMTYPE","JOB","ACCT",NULL};
    for (int i=0;standard[i];i++) if (!strcmp(standard[i],name)) return 0;
    return 3;
}
static void env_selection(int type,const char *name,int manual)
{
    if (*name) {
        struct telnet_var *v=*lookup(name);
        emit(type); env_string(name);
        if (v && (manual || v->exported)) { emit(1); env_string(v->value); }
        return;
    }
    for (struct telnet_var *v=variables;v;v=v->next) {
        if (!v->exported || (type>=0 && var_type(v->name)!=type)) continue;
        emit(var_type(v->name)); env_string(v->name); emit(1); env_string(v->value);
    }
}
static void env_request(unsigned char *s,size_t n)
{
    sub(s[0]); emit(0);
    if (n==2) env_selection(-1,"",0);
    for (size_t i=2;i<n;) {
        int type=s[i++];
        if (type!=0 && type!=3) break;
        char name[4096];
        size_t used=0;
        while (i<n && s[i]!=0 && s[i]!=3) {
            if (s[i]==2 && i+1<n) i++;
            name[used++]=s[i++];
        }
        name[used]=0;
        env_selection(type,name,0);
    }
    end_sub();
}
static unsigned baud(speed_t speed)
{
    static const unsigned rates[]={0,50,75,110,134,150,200,300,600,1200,1800,2400,4800,9600,19200,38400};
    if (speed<sizeof rates/sizeof *rates) return rates[speed];
    if (speed==B57600) return 57600;
    if (speed==B115200) return 115200;
    if (speed==B230400) return 230400;
    return 0;
}
static void suboption(unsigned char *s,size_t n)
{
    if (n<2 || !us.want[s[0]]) return;
    if (s[0]==TN_LFLOW) {
        if (s[1]<2) flow=s[1];
        else if (s[1]<4) restart=s[1]==2;
        terminal(1);
        return;
    }
    if (s[0]==TN_LINEMODE) {
        if (s[1]==3) slc_receive(s+2,n-2);
        else if (s[1]==1 && n>=3 && !(s[2]&4) && linemode!=(s[2]&27)) {
            linemode=s[2]&27;
            terminal(1);
            sub(TN_LINEMODE); emit(1); emit(linemode|4); end_sub();
        } else if (s[1]==TN_DO && n>=3) {
            sub(TN_LINEMODE); emit(TN_WONT); data_byte(s[2]); end_sub();
        }
        return;
    }
    if (s[1]!=1) return;
    if (s[0]==TN_NEWENV || s[0]==TN_OLDENV) {
        env_request(s,n);
        return;
    }
    if (s[0]==TN_AUTH) {
        sub(TN_AUTH); emit(0); emit(0); emit(0); end_sub();
        return;
    }
    char speeds[32];
    const char *value=NULL;
    if (s[0]==TN_TTYPE) {
        value=getenv("TERM");
        if (!value || !*value || strlen(value)>40) value="UNKNOWN";
    } else if (s[0]==TN_TSPEED) {
        snprintf(speeds,sizeof speeds,"%u,%u",baud(cfgetospeed(&saved)),baud(cfgetispeed(&saved)));
        value=speeds;
    }
    else if (s[0]==TN_XDISP) value=getenv("DISPLAY");
    if (!value) return;
    if (flag[TN_OPTIONS] && s[0]==TN_TTYPE) {
        fprintf(tn_trace,"RCVD IAC SB TERMINAL-TYPE SEND%sSENT IAC SB TERMINAL-TYPE IS \"",trace_eol());
        for (const char *p=value;*p;p++) fputc(toupper((unsigned char)*p),tn_trace);
        fprintf(tn_trace,"\"%s",trace_eol());
    }
    sub(s[0]); emit(0);
    for (;*value;value++) {
        int c=(unsigned char)*value;
        data_byte(s[0]==TN_TTYPE?toupper(c):c);
    }
    end_sub();
}

/* Keep partial IAC, CR and SB sequences across socket reads. Discard
   oversized subnegotiations through their terminating IAC SE. */
static void received_byte(int c)
{
    if (!discarding) putchar(c);
}
static void receive_data(unsigned char *buf,size_t len)
{
    static enum { TN_TEXT, TN_COMMAND, TN_OPTION, TN_SUBDATA, TN_SUBCMD, TN_AFTER_CR } state;
    static int verb;
    static unsigned char sb[4096];
    static size_t used;
    if (!buf) { state=TN_TEXT; return; }
    if (flag[TN_NETDATA]) dump('<',buf,len);
    for (size_t i=0;i<len;i++) {
        int c=buf[i];
        switch (state) {
        case TN_AFTER_CR:
            state=TN_TEXT;
            if (!c) break;
            /* fall through */
        case TN_TEXT:
            if (c==TN_IAC) state=TN_COMMAND;
            else if (c=='\r' && !him.want[TN_BINARY]) {
                if (i+1<len && buf[i+1]=='\n') {
                    if (him.want[TN_TECHO]) received_byte('\r');
                    received_byte('\n');
                    i++;
                } else {
                    received_byte('\r');
                    if (flag[TN_CRMOD]) received_byte('\n');
                    state=TN_AFTER_CR;
                }
            } else received_byte(c);
            break;
        case TN_COMMAND:
            state=TN_TEXT;
            if (c==TN_IAC) received_byte(c);
            else if (c>=TN_WILL && c<=TN_DONT) { verb=c; state=TN_OPTION; }
            else if (c==TN_SB) { used=0; state=TN_SUBDATA; }
            break;
        case TN_OPTION:
            negotiate(verb,c); state=TN_TEXT; break;
        case TN_SUBCMD:
            if (c==TN_SE) {
                if (used<sizeof sb) suboption(sb,used);
                state=TN_TEXT;
                break;
            }
            state=TN_SUBDATA;
            if (used<sizeof sb) sb[used++]=c;
            break;
        case TN_SUBDATA:
            if (c==TN_IAC) state=TN_SUBCMD;
            else if (used<sizeof sb) sb[used++]=c;
            break;
        }
    }
    if (fflush(stdout)==EOF) failed=1;
}

static void show_key(int i)
{
    printf("%-16s",keys[i]);
    if (i==TN_TRACE) printf("\"%s\"\n",tracepath?tracepath:"(standard output)");
    else printf("[%s]\n",repr(key[i]));
}
static void show_flag(int i)
{
    if (actions[i]) printf("%s %s.\n",flag[i]?"will":"won't",actions[i]);
}
static void display(int n,char **v)
{
    if (!n) {
        for (int i=0;i<TN_FLAGS;i++) show_flag(i);
        putchar('\n');
        for (int i=0;i<TN_KEYS;i++) show_key(i);
    }
    for (int i=0;i<n;i++) {
        int f=find_name(v[i],flags), k=find_name(v[i],keys);
        if (f==-2 || k==-2 || (f<0 && k<0 && strcmp(v[i],"?"))) {
            printf("?%s argument '%s'.\n",f==-2||k==-2?"Ambiguous":"Unknown",v[i]);
            return;
        }
        if (f>=0) show_flag(f);
        if (k>=0) show_key(k);
    }
    for (int i=0;i<256;i++) {
        char number[16];
        snprintf(number,sizeof number,"%d",i);
        const char *name=i<=TN_NEWENV?optnames[i]:number;
        if (him.pending[i]) printf("resp DO_DONT %s: %u\nwant %-4s %s\n",name,him.pending[i],him.want[i]?"DO":"DONT",name);
        if (us.pending[i]) printf("resp WILL_WONT %s: %u\nwant %-4s %s\n",name,us.pending[i],us.want[i]?"WILL":"WONT",name);
    }
}
static void tn_change_flag(int f,int value)
{
    if (f>=TN_BIN && f<=TN_OUTBIN) {
        int current=f==TN_OUTBIN ? us.want[TN_BINARY] : him.want[TN_BINARY];
        if (f==TN_BIN && him.want[TN_BINARY]!=us.want[TN_BINARY]) current=-1;
        if (value<0) value=current!=1;
        const char *direction=f==TN_BIN?"with remote host":f==TN_INBIN?"on input":"on output";
        printf("%s %s mode %s.\n",current!=value?"Negotiating":value?"Already operating in":"Already in",
               value?"binary":"network ascii",direction);
        if (f!=TN_OUTBIN) request(value?TN_DO:TN_DONT,TN_BINARY);
        if (f!=TN_INBIN) request(value?TN_WILL:TN_WONT,TN_BINARY);
        return;
    }
    if (value<0) value=!flag[f];
    flag[f]=value;
    if (actions[f]) printf("%s %s.\n",value?"Will":"Won't",actions[f]);
    else if (f==TN_CRLF) printf("Will send carriage returns as telnet <CR><%s>.\n",value?"LF":"NUL");
    else if (f==TN_VERBOSE) printf("Encryption is %sverbose\r\n",value?"":"not ");
    else {
        const char *what=f==TN_ADEBUG?"auth debugging":f==TN_EDEBUG?"Encryption debugging":
            f==TN_AUTOENC?"Automatic encryption of output is":"Automatic decryption of input is";
        printf("%s %s%s\n",what,value?"enabled":"disabled",f==TN_ADEBUG?"":"\r");
    }
    if (f==TN_DEBUGGING && sock>=0 && setsockopt(sock,SOL_SOCKET,SO_DEBUG,&value,sizeof value)<0)
        perror("setsockopt (SO_DEBUG)");
}
static void list_names(const char *const *names)
{
    for (int i=0;names[i];i++) printf("%s%s",i?"  ":"",names[i]);
    putchar('\n');
}
static void bad_arg(const char *cmd,const char *arg,int match)
{
    fprintf(stderr,"'%s': %s argument ('%s ?' for help).\n",arg,match==-2?"ambiguous":"unknown",cmd);
}
static void need_arg(const char *cmd)
{
    fprintf(stderr,"Need an argument to '%s' command.  '%s ?' for help.\n",cmd,cmd);
}
static int help_arg(const char *s)
{
    return !strcmp(s,"?") || !strcasecmp(s,"help");
}
static int settings(const char *cmd,int n,char **v)
{
    int set=!strcmp(cmd,"set"), toggle=!strcmp(cmd,"toggle");
    if (!n && !set) { need_arg(cmd); return 0; }
    if (n && help_arg(*v)) {
        if (!toggle) list_names(keys);
        list_names(flags);
        return 0;
    }
    if (set && (!n || n>2)) goto format;
    for (int i=0;i<n;i++) {
        int k=toggle?-1:find_name(v[i],keys), f=find_name(v[i],flags);
        if (set && n!=2 && k!=-1) goto format;
        if (k>=0) {
            if (k==TN_TRACE) {
                set_trace(set?v[1]:NULL);
                printf("tracefile %sset to \"%s\".\n",set?"":"re",tracepath?tracepath:"(standard output)");
            } else {
                key[k]=!set || !strcmp(v[1],"off") ? 0 : control(v[1]);
                printf("%s character is '%s'.\n",keys[k],repr(key[k]));
            }
        } else if (k==-2 || f<0) {
            bad_arg(cmd,v[i],k==-2?k:f);
            return 0;
        } else {
            int value=toggle?-1:set;
            if (set && n==2) {
                if (!strcmp(v[1],"off")) value=f>=TN_BIN && f<=TN_OUTBIN;
                else if (strcmp(v[1],"on")) {
                    puts("Format is 'set togglename [on|off]'\n'set ?' for help.");
                    return 0;
                }
            }
            tn_change_flag(f,value);
        }
        if (set) break;
    }
    return 1;
format:
    puts("Format is 'set Name Value'\n'set ?' for help.");
    return 0;
}

static int connected(void)
{
    if (sock>=0) return 1;
    puts("?Need to be connected first.");
    return 0;
}
static int group_command(const char *cmd,int n,char **v)
{
    static const char *const envcmd[]={"define","undefine","export","unexport","send","list",NULL};
    static const char *const authcmd[]={"status","disable","enable",NULL};
    static const char *const enccmd[]={"enable","disable","type","start","stop","input","-input","output","-output","status",NULL};
    static const char *const slccmd[]={"export","import","check",NULL};
    const char *const *names=!strcmp(cmd,"slc")?slccmd:!strcmp(cmd,"auth")?authcmd:
        !strcmp(cmd,"encrypt")?enccmd:envcmd;
    if (!n || (names==slccmd && n!=1)) { need_arg(cmd); return 0; }
    if (help_arg(*v)) { list_names(names); return 0; }
    int i=find_name(*v,names);
    if (i<0) { bad_arg(cmd,*v,i); return 0; }
    if (names==slccmd) {
        if (us.active[TN_LINEMODE]) {
            if (!i) slc_values();
            else { sub(TN_LINEMODE); emit(3); emit(0); emit(i==1?3:2); emit(0); end_sub(); }
        }
        printf("Special characters are %s values\n",!i?"local":i==1?"remote default":"remote");
        return 1;
    }
    int min=names==envcmd?(!i?2:i!=5):names==authcmd?i!=0:i<3;
    int max=names==enccmd?(i<2?2:i<5?1:0):min;
    if (n-1<min || n-1>max) {
        const char *only=names==enccmd && n-1<min?"":"only ";
        if (min==max) fprintf(stderr,"Need %s%d argument%s",only,min,min==1?"":"s");
        else fprintf(stderr,"Need %s%d-%d arguments",only,min,max);
        fprintf(stderr," to '%s %s' command.  '%s ?' for help.\n",cmd,names[i],cmd);
        return 0;
    }
    if (names==authcmd) {
        if (!i) printf("Authentication %s\nKERBEROS_V5: %s\n",auth_off?"disabled":"enabled",krb_off?"disabled":"enabled");
        else if (help_arg(v[1])) puts("NULL  KERBEROS_V5");
        else if (!strcasecmp(v[1],"NULL")) auth_off=krb_off=i==1;
        else if (!strcasecmp(v[1],"KERBEROS_V5")) krb_off=i==1;
        else printf("%s: invalid authentication type\n",v[1]);
    } else if (names==enccmd) {
        if (i==1 || i==2) {
            if (help_arg(v[1])) printf("No encryption types available.\n");
            else printf("%s: invalid encryption type\n",v[1]);
            return 0;
        }
        if (i!=9 && !connected()) return 0;
    } else if (i==5) {
        for (struct telnet_var *p=variables;p;p=p->next)
            printf("%c %-20s %s\n",p->exported?'*':' ',p->name,p->value);
    } else if (!i) define(v[1],v[2],1);
    else {
        struct telnet_var **at=lookup(v[1]), *p=*at;
        if (i==4) {
            if (!us.active[TN_NEWENV] && !us.active[TN_OLDENV])
                fprintf(stderr,"Cannot send '%s': Telnet ENVIRON option not enabled\n",v[1]);
            else {
                sub(us.active[TN_NEWENV]?TN_NEWENV:TN_OLDENV); emit(2);
                env_selection(var_type(v[1]),v[1],1);
                end_sub();
            }
        } else if (p && i==1) {
            *at=p->next;
            free(p->name); free(p->value); free(p);
        } else if (p) p->exported=i==2;
    }
    return 1;
}

static int mode_command(int n,char **v)
{
    static const char *const modes[]={"character","line","isig","-isig","edit","-edit",
                                      "softtabs","-softtabs","litecho","-litecho",NULL};
    if (n!=1) { puts("'mode' command requires an argument\n'mode ?' for help."); return 0; }
    if (help_arg(*v)) { list_names(modes); return 0; }
    int m=find_name(*v,modes);
    if (m<0) {
        fprintf(stderr,"%s mode '%s' ('mode ?' for help).\n",m==-2?"Ambiguous":"Unknown",*v);
        return 0;
    }
    if (!connected()) { puts("'mode ?' for help."); return 0; }
    if (m<2) {
        request(m?TN_DONT:TN_DO,TN_SGA);
        request(m?TN_WILL:TN_WONT,TN_LINEMODE);
        request(m?TN_DONT:TN_DO,TN_TECHO);
    } else if (us.active[TN_LINEMODE]) {
        int bits[]={2,1,8,16}, bit=bits[m/2-1];
        sub(TN_LINEMODE); emit(1); emit(m%2?linemode&~bit:linemode|bit); end_sub();
    } else { puts("?Need to have LINEMODE option enabled first."); return 0; }
    return 1;
}

static int send_command(int n,char **v)
{
    static const char *const names[]={"ao","ayt","brk","ec","el","escape","ga","ip","nop",
        "eor","abort","susp","eof","synch","getstatus","break","interrupt","intp","intr",
        "do","dont","will","wont",NULL};
    static const int codes[]={TN_AO,TN_AYT,TN_BRK,TN_EC,TN_EL,0,TN_GA,TN_IP,TN_NOP,239,238,237,236,TN_DM,TN_SB,TN_BRK,TN_IP,TN_IP,TN_IP,TN_DO,TN_DONT,TN_WILL,TN_WONT};
    if (!n) { puts("need at least one argument for 'send' command\n'send ?' for help"); return 0; }
    /* Validate the whole command before queueing any bytes. */
    for (int pass=0;pass<2;pass++) {
        for (int i=0;i<n;i++) {
            if (help_arg(v[i])) { list_names(names); return 0; }
            int j=find_name(v[i],names);
            if (j<0) {
                printf("%s send argument '%s'\n'send ?' for help.\n",j==-2?"Ambiguous":"Unknown",v[i]);
                return 0;
            }
            int code=codes[j];
            if (code>=TN_WILL) {
                if (++i==n) {
                    fprintf(stderr,"Need 1 argument to 'send %s' command.  'send %s ?' for help.\n",names[j],names[j]);
                    return 0;
                }
                if (help_arg(v[i])) { list_names(optnames); return 0; }
                char *end;
                long opt=strtol(v[i],&end,10);
                int numeric=*v[i] && !*end;
                if (!numeric) opt=find_name(v[i],optnames);
                if (opt<0 || opt>255) {
                    fprintf(stderr,"'%s': %s ('send %s ?' for help).\n",v[i],
                        numeric?"bad value":opt==-2?"ambiguous argument":"unknown argument",names[j]);
                    return 0;
                }
                if (pass) {
                    if (!connected()) return 0;
                    request(code,opt);
                }
            } else if (pass) {
                if (!connected()) { puts("'send ?' for help"); return 0; }
                if (!code) data_byte(key[TN_ESCAPE]);
                else if (code==TN_SB) {
                    if (him.active[TN_STATUS]) { sub(TN_STATUS); emit(1); end_sub(); }
                    else { puts("Remote side does not support STATUS option"); return 0; }
                } else {
                    static const char *const labels[]={"EOF","SUSP","ABORT","EOR","SE","NOP","DM",
                        "BRK","IP","AO","AYT","EC","EL","GA"};
                    if (flag[TN_OPTIONS]) fprintf(tn_trace,"SENT IAC %s%s",labels[code-236],trace_eol());
                    emit(TN_IAC); emit(code);
                }
            }
        }
    }
    return 1;
}

enum result { TN_MORE, TN_RESUME, TN_CLOSE_SESSION, TN_FINISH };
static int open_session(int,char **);
static int split(char *s,char **words)
{
    int n=0;
    char *p=s;
    while (*s) {
        while (isspace((unsigned char)*s)) s++;
        if (!*s) break;
        if (n==128) return -1;
        words[n++]=p;
        int quote=0;
        while (*s) {
            int c=*s++;
            if (quote) {
                if (c==quote) { quote=0; continue; }
            } else if (c=='"' || c=='\'') { quote=c; continue; }
            else if (isspace((unsigned char)c)) break;
            else if (c=='\\' && *s) c=*s++;
            *p++=c;
        }
        *p++=0;
    }
    words[n]=NULL;
    return n;
}

/* Avoid stdio read-ahead across the transition from command to data mode. */
static int read_line(char *line,size_t cap)
{
    size_t n=0;
    while (!interrupted) {
        char c;
        ssize_t r=read(0,&c,1);
        if (r<0 && errno==EINTR) continue;
        if (r<=0 && !n) return 0;
        if (r<=0 || c=='\n') break;
        if (n<cap-1) line[n++]=c;
        else n=cap;
    }
    if (n==cap) { puts("?Line too long"); n=0; }
    line[n]=0;
    return !interrupted;
}
static void status_line(int full)
{
    if (sock<0) puts("No connection.");
    else {
        printf("Connected to %s.\n",peer);
        if (full) {
            if (us.want[TN_LINEMODE]) {
                puts("Operating with LINEMODE option");
                printf("%s line editing\n",linemode&1?"Local":"No");
                printf("%s catching of signals\n",linemode&2?"Local":"No");
                puts("Special characters are local values");
            } else if (him.want[TN_SGA]) puts("Operating in single character mode\nCatching signals locally");
            else puts("Operating in obsolete linemode");
            printf("%s character echo\n",him.want[TN_TECHO]?"Remote":"Local");
            if (us.want[TN_LFLOW])
                printf("%s flow control\n",us.active[TN_LFLOW] && flow!=0?"Local":"No");
        }
    }
    printf("Escape character is '%s'.\n",repr(key[TN_ESCAPE]));
}
static void subshell(char *s)
{
    const char *shell=getenv("SHELL");
    if (!shell || !*shell) shell="/bin/sh";
    fflush(stdout);
    pid_t p=fork();
    if (!p) {
        if (sock>=0) close(sock);
        if (*s) execl(shell,shell,"-c",s,(char *)NULL);
        else execl(shell,shell,(char *)NULL);
        perror(shell);
        _exit(127);
    }
    if (p<0) perror("fork");
    else while (waitpid(p,NULL,0)<0 && errno==EINTR) {}
}
static int command(char *line)
{
    static const char *const cmds[]={"close","logout","display","mode","open","quit","send",
        "set","unset","status","toggle","slc","auth","encrypt","z","!","environ","?",
        "help","escape","crmod",NULL};
    static const char *const help[]={
        "disconnect","request logout","inspect settings","select line or character input",
        "open a connection","leave the client","issue protocol commands","assign a setting",
        "clear settings","inspect the connection","switch flags","manage special keys",
        "inspect authentication","inspect encryption","pause the client","run a local shell",
        "edit Telnet environment","list commands","list commands","choose escape key","map CR"
    };
    char *words[129], **v=words+1;
    while (isspace((unsigned char)*line)) line++;
    if (*line=='!') { subshell(line+1); return TN_RESUME; }
    int n=split(line,words);
    if (!n) return TN_RESUME;
    int c=n<0?-1:!strcasecmp(*words,"c")?0:find_name(*words,cmds);
    if (c<0) { puts(c==-2?"?Ambiguous command":"?Invalid command"); return TN_MORE; }
    n--;
    switch (c) {
    case 0: return connected()?TN_CLOSE_SESSION:TN_MORE;
    case 1: if (!connected()) return TN_MORE;
            request(TN_DO,TN_LOGOUT); break;
    case 2: display(n,v); break;
    case 3: return mode_command(n,v);
    case 4: return open_session(n,v);
    case 5: return TN_FINISH;
    case 6: return send_command(n,v);
    case 7: case 8: case 10: return settings(cmds[c],n,v);
    case 9: status_line(1); break;
    case 11: case 12: case 13: case 16: return group_command(cmds[c],n,v);
    case 14: raise(SIGTSTP); break;
    case 17: case 18:
        if (!n) {
            puts("Use a unique prefix to select a command.\n");
            for (int i=0;i<18;i++) printf("%-8s\t%s\n",cmds[i],help[i]);
        }
        for (int i=0;i<n;i++) {
            int j=find_name(v[i],cmds);
            if (j<0) printf("?%s help command %s\n",j==-2?"Ambiguous":"Invalid",v[i]);
            else puts(help[j]);
        }
        return TN_MORE;
    case 19: {
        char buf[128];
        puts("Deprecated usage - please use 'set escape' in the future.");
        printf("new escape character: "); fflush(stdout);
        if (read_line(buf,sizeof buf)) key[TN_ESCAPE]=control(buf);
        printf("Escape character is '%s'.\n",repr(key[TN_ESCAPE]));
        break;
    }
    case 20:
        puts("Deprecated usage - please use 'toggle crmod' in the future.");
        tn_change_flag(TN_CRMOD,-1);
        break;
    }
    return TN_RESUME;
}

static int prompt(const unsigned char *initial,size_t len)
{
    char line[4096];
    do {
        if (!len || !key[TN_RLOGIN]) printf("telnet> ");
        if (tty && fflush(stdout)==EOF) return TN_FINISH;
        if (len && len<sizeof line && memchr(initial,'\n',len)) {
            size_t n=(const unsigned char *)memchr(initial,'\n',len)-initial;
            memcpy(line,initial,n); line[n]=0;
            if (!key[TN_RLOGIN]) puts(line);
            len=0;
        } else if (!read_line(line,sizeof line)) {
            putchar('\n');
            return TN_FINISH;
        }
        int result=command(line);
        flag[TN_LOCAL]=1;
        if (result==TN_FINISH || (sock>=0 && result!=TN_MORE)) return result;
    } while (!interrupted);
    return TN_FINISH;
}

static void startup_file(const char *host)
{
    const char *home=getenv("HOME");
    if (!home || flag[TN_SKIPRC]) return;
    char path[4096], line[4096];
    if (snprintf(path,sizeof path,"%s/.telnetrc",home)>=(int)sizeof path) return;
    FILE *f=fopen(path,"r");
    if (!f) return;
    int match=0;
    while (fgets(line,sizeof line,f)) {
        if (!strchr(line,'\n') && !feof(f)) break;
        char *s=line;
        if (*s=='#') continue;
        if (!isspace((unsigned char)*s)) {
            s+=strcspn(line," \t\n");
            if (*s) *s++=0;
            match=!strcasecmp(line,host) || !strcasecmp(line,"DEFAULT");
        }
        while (isspace((unsigned char)*s)) s++;
        if (match && *s && *s!='#' && command(s)>=TN_CLOSE_SESSION) { failed=1; break; }
    }
    fclose(f);
}

static void initial_options(void)
{
    if (flag[TN_LOGIN]) request(TN_WILL,TN_AUTH);
    request(TN_DO,TN_ENCRYPT); request(TN_WILL,TN_ENCRYPT);
    request(TN_DO,TN_SGA); request(TN_WILL,TN_TTYPE); request(TN_WILL,TN_NAWS);
    request(TN_WILL,TN_TSPEED); request(TN_WILL,TN_LFLOW); request(TN_WILL,TN_LINEMODE);
    if (getenv("DISPLAY")) request(TN_WILL,TN_XDISP);
    request(TN_WILL,TN_NEWENV); request(TN_DO,TN_STATUS);
    if (binary&1) request(TN_DO,TN_BINARY);
    if (binary&2) request(TN_WILL,TN_BINARY);
}

static int session(void)
{
    unsigned char buf[4096];
    int bol=1, tilde=0, result=TN_FINISH;
    receive_data(NULL,0);
    fflush(stdout);
    while (!failed && !interrupted) {
        if (resized) window_size();
        flush_net();
        if (failed) break;
        struct pollfd fds[]={{sock,POLLIN,0},{0,POLLIN,0}};
        if (poll(fds,2,-1)<0) {
            if (errno==EINTR) continue;
            break;
        }
        if (fds[0].revents) {
            ssize_t r=recv(sock,buf,sizeof buf,0);
            if (r<0 && errno==EINTR) continue;
            if (r<=0) break;
            receive_data(buf,r);
            flush_net();
        }
        if (!fds[1].revents) continue;
        ssize_t r=read(0,buf,sizeof buf);
        if (r<0 && errno==EINTR) continue;
        if (r<=0) break;
        if (flag[TN_TERMDATA]) dump('>',buf,r);
        for (ssize_t i=0;i<r;i++) {
            int c=buf[i], escape=key[TN_ESCAPE] && c==key[TN_ESCAPE];
            if (key[TN_RLOGIN]) {
                if (tilde) {
                    tilde=0;
                    if (c=='.' || (c && c==key[TN_EOFKEY])) { putchar('\n'); goto local_close; }
                    if (!escape && c!=key[TN_RLOGIN]) data_byte(key[TN_RLOGIN]);
                } else {
                    if (bol && c==key[TN_RLOGIN]) { tilde=1; continue; }
                    escape=0;
                }
            }
            if (escape) {
                if (i+1<r && buf[i+1]==c) { data_byte(c); i++; continue; }
                terminal(0);
                putchar('\n');
                result=prompt(buf+i+1,r-i-1);
                if (result>=TN_CLOSE_SESSION) goto local_close;
                result=TN_FINISH;
                fflush(stdout);
                terminal(1);
                bol=1;
                break;
            }
            bol=c=='\n' || c=='\r';
            if (flag[TN_LOCAL] && (c==key[TN_INTR] || c==key[TN_QUITKEY] || c==key[TN_DISCARD])) {
                emit(TN_IAC); emit(c==key[TN_INTR]?TN_IP:c==key[TN_QUITKEY]?TN_BRK:TN_AO);
                if (flag[TN_FLUSH]) { discarding=1; offer(TN_DO,TN_TM); }
            } else if (c=='\r' && !us.want[TN_BINARY]) {
                emit('\r'); emit(flag[TN_CRLF]?'\n':0);
            } else {
                if (c=='\n' && !us.want[TN_BINARY] && local_edit) emit('\r');
                data_byte(c);
            }
        }
    }
    terminal(0);
    if (!interrupted) fprintf(stderr,"Connection closed by foreign host.\n");
    return TN_FINISH;
local_close:
    terminal(0);
    puts("Connection closed.");
    return result;
}

static int dial(const char *host,const char *port,const char *addr,int af)
{
    struct addrinfo hints={.ai_family=af,.ai_socktype=SOCK_STREAM}, *local=NULL, *dest=NULL;
    int err;
    if (addr && (err=getaddrinfo(addr,NULL,&hints,&local))) {
        printf("Could not resolve %s: %s\n",addr,gai_strerror(err));
        return -1;
    }
    err=getaddrinfo(host,port,&hints,&dest);
    if (err) printf("Server lookup failure:  %s:%s, %s\n",host,port,gai_strerror(err));
    int fd=-1;
    for (struct addrinfo *p=dest;p && !interrupted;p=p->ai_next) {
        char address[128];
        if (getnameinfo(p->ai_addr,p->ai_addrlen,address,sizeof address,NULL,0,NI_NUMERICHOST)) continue;
        printf("Trying %s...\n",address);
        fd=socket(p->ai_family,SOCK_STREAM|SOCK_CLOEXEC,0);
        if (fd<0) { perror("telnet: socket"); continue; }
        if (flag[TN_DEBUGGING] && setsockopt(fd,SOL_SOCKET,SO_DEBUG,&flag[TN_DEBUGGING],sizeof(int))<0)
            perror("setsockopt (SO_DEBUG)");
        if (local && bind(fd,local->ai_addr,local->ai_addrlen)<0) {
            perror("telnet: bind"); close(fd); fd=-1; break;
        }
        if (!connect(fd,p->ai_addr,p->ai_addrlen)) break;
        perror(p->ai_next?"Connection failed":"telnet: Unable to connect to remote host");
        close(fd); fd=-1;
    }
    if (dest) freeaddrinfo(dest);
    if (local) freeaddrinfo(local);
    return fd;
}

static int connect_to(const char *host,const char *port,const char *addr,int af,const char *user)
{
    int standard=!port || *port=='-';
    if (!port) port="telnet";
    else if (*port=='-') port++;
    char *end;
    long number=strtol(port,&end,10);
    if (isdigit((unsigned char)*port)) {
        if (*end) { printf("Invalid port name '%s'.\n",port); return TN_MORE; }
        if (number<=0 || number>65535) { printf("Port number %s is out of range.\n",port); return TN_MORE; }
    }
    sock=dial(host,port,addr,af);
    if (sock<0) return TN_MORE;
    peer=host;
    if (!user && flag[TN_LOGIN]) {
        struct passwd *pw=getpwuid(getuid());
        if (pw) user=pw->pw_name;
    }
    if (user) define("USER",user,1);
    flow=restart=-1;
    failed=linemode=discarding=0;
    startup_file(host);
    status_line(0);
    /* The first offers do not change local editing until the peer
       negotiates a mode or the user returns from command mode. */
    terminal(1);
    if (standard) initial_options();
    int result=session();
    close(sock);
    sock=-1; peer=NULL; queued=0;
    memset(&us,0,sizeof us);
    memset(&him,0,sizeof him);
    return result;
}
static int open_session(int n,char **v)
{
    char buf[4096], *words[129];
    int af=family;
    const char *addr=source,*user=NULL;
    if (sock>=0) { printf("?Already connected to %s\n",peer); return TN_MORE; }
    if (!n) {
        printf("(to) "); fflush(stdout);
        if (!read_line(buf,sizeof buf)) {
            puts("?Name of host was not understood.\nusage: open  [-4] [-6] [-l user] [-b addr] [-a] host-name [port]");
            return TN_MORE;
        }
        n=split(buf,words); v=words;
    }
    while (n>0 && **v=='-') {
        if (!strcmp(*v,"-4")) af=AF_INET;
        else if (!strcmp(*v,"-6")) af=AF_INET6;
        else if (!strcmp(*v,"-a")) flag[TN_LOGIN]=1;
        else if (!strcmp(*v,"-l") || !strcmp(*v,"-b")) {
            if (n<2) goto usage;
            if ((*v)[1]=='l') { user=v[1]; flag[TN_LOGIN]=1; }
            else addr=v[1];
            v++; n--;
        } else break;
        v++; n--;
    }
    if (n>=1 && n<=2 && **v && !help_arg(*v) && (n==1 || (*v[1] && !help_arg(v[1])))) return connect_to(*v,n==2?v[1]:NULL,addr,af,user);
usage:
    puts("usage: open [-4] [-6] [-l user] [-b addr] [-a] host-name [port]");
    return TN_MORE;
}

static void finish(int status)
{
    fflush(stdout);
    if (tn_trace!=stdout) fclose(tn_trace);
    _exit(status);
}
static void telnet_main(int argc,char **argv)
{
    static const struct bos_longopt opts[]={
        {"ipv4",0,'4'},{"ipv6",0,'6'},{"binary",0,'8'},{"bind",1,'b'},
        {"login",0,'a'},{"no-rc",0,'c'},{"debug",0,'d'},{"escape",1,'e'},
        {"no-escape",0,'E'},{"no-login",0,'K'},{"user",1,'l'},{"binary-output",0,'L'},
        {"trace",1,'n'},{"rlogin",0,'r'},{"encrypt",0,'x'},{"disable-auth",1,'X'},
        {"realm",1,'k'},{"help",0,BOS_OPT_HELP},{"usage",0,BOS_OPT_FIRST},
        {"version",0,'V'},{NULL,0,0}
    };
    (void)argc;
    bos_stdout_block("telnet");
    tn_trace=stdout;
    tty=tcgetattr(0,&saved)==0;
    if (tty) {
        for (int i=TN_DISCARD;i<=TN_FORW2;i++) key[i]=saved.c_cc[ccindex[i-TN_DISCARD]];
        flag[TN_FLUSH]=!(saved.c_lflag&NOFLSH);
    }
    const char *user=NULL;
    int c, login=-1;
    bos_getopt g;
    bos_getopt_init(&g,"telnet","468ab:cde:EKl:Ln:rxk:X:?V",opts,strvec_to_word_list(argv+1,1,0));
    g.no_hint=1;
    while ((c=bos_getopt_next(&g))!=-1) {
        switch (c) {
        case '4': family=AF_INET; break;
        case '6': family=AF_INET6; break;
        case '8': binary=3; break;
        case 'L': binary|=2; break;
        case 'a': login=1; break;
        case 'K': login=0; break;
        case 'b': source=g.optarg; break;
        case 'c': flag[TN_SKIPRC]=1; break;
        case 'd': flag[TN_DEBUGGING]=1; break;
        case 'e': {
            int k=key[TN_RLOGIN]?TN_RLOGIN:TN_ESCAPE;
            key[k]=control(g.optarg);
            printf("Telnet %sescape character is '%s'.\n",k==TN_RLOGIN?"rlogin ":"",repr(key[k]));
            break;
        }
        case 'E': key[TN_RLOGIN]=key[TN_ESCAPE]=0; break;
        case 'l': user=g.optarg; login=1; break;
        case 'n': set_trace(g.optarg); break;
        case 'r': key[TN_RLOGIN]='~'; break;
        case 'x': flag[TN_AUTOENC]=flag[TN_AUTODEC]=1; break;
        case 'k': break;
        case 'X': if (!strcasecmp(g.optarg,"KERBEROS_V5")) krb_off=1; break;
        case 'V': puts("telnet (bash-os) 2.6"); finish(0); break;
        case BOS_OPT_ERROR:
            if (!g.cluster || g.cluster[-1]!='?' || g.word[1]=='-') {
                fputs("Try 'telnet --help' or 'telnet --usage' for more information.\n",stderr);
                finish(64);
            }
            /* fall through */
        case BOS_OPT_HELP: case BOS_OPT_FIRST:
            puts("Usage: telnet [OPTION...] [HOST [PORT]]\n"
                 "With no host, enter commands at the telnet> prompt. Type ? for a list.\n"
                 "  -4 --ipv4, -6 --ipv6          select address family\n"
                 "  -8 --binary, -L --binary-output   request binary in both directions or outbound\n"
                 "  -a --login, -l --user=USER, -K --no-login   control USER export\n"
                 "  -b --bind=ADDRESS             choose a source address\n"
                 "  -c --no-rc                    ignore .telnetrc\n"
                 "  -d --debug, -n --trace=FILE   socket debugging and trace destination\n"
                 "  -e --escape=CHAR, -E --no-escape   change or disable the command key\n"
                 "  -r --rlogin                   recognize ~ at the start of a line\n"
                 "  -x --encrypt, -k --realm=REALM, -X --disable-auth=ATYPE\n"
                 "                                compatibility options only, no secure transport\n"
                 "  -? --help, --usage, -V --version");
            finish(0);
        }
    }
    if (g.noperands>2) { fputs("telnet: too many arguments\n",stderr); finish(1); }
    for (int i=0;i<g.noperands;i++)
        if (!*g.operands[i] || help_arg(g.operands[i]) ||
            (!i && (!strcmp(g.operands[i],"-4") || !strcmp(g.operands[i],"-6")))) {
            puts("usage: telnet [-4] [-6] [-l user] [-b addr] [-a] host-name [port]");
            finish(1);
        }
    flag[TN_LOGIN]=login<0?key[TN_RLOGIN]!=0:login;
    struct sigaction sa={.sa_handler=caught};
    sigemptyset(&sa.sa_mask);
    sigaction(SIGWINCH,&sa,NULL);
    sigaction(SIGINT,&sa,NULL);
    sigaction(SIGTERM,&sa,NULL);
    sigaction(SIGHUP,&sa,NULL);
    sigaction(SIGQUIT,&sa,NULL);
    environment();
    int status=0;
    if (g.noperands)
        status=connect_to(g.operands[0],g.operands[1],source,family,user)==TN_MORE;
    else prompt(NULL,0);
    finish(interrupted?128+interrupted:status);
}

int telnet_builtin(WORD_LIST *list)
{
    return bos_run_apart(list,telnet_main);
}
char *telnet_doc[]={
    "Connect to a TCP service or enter Telnet command mode.",
    "Use Ctrl-] to enter commands during a session. Traffic is unencrypted.",
    NULL
};
struct builtin telnet_struct={
    "telnet",telnet_builtin,BUILTIN_ENABLED,telnet_doc,"telnet [OPTION...] [HOST [PORT]]",0
};
