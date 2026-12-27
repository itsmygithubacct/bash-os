/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE 1
#include <config.h>
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <glob.h>
#include <limits.h>
#include <netdb.h>
#include <pwd.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#include <signal.h>
#include <sys/time.h>
#include "loadables.h"
#include "run-apart.h"

#define CAP 16383
#define EQ(a,b) (strcmp((a),(b)) == 0)
#define COUNT(a) (sizeof(a)/sizeof(*(a)))

/* All session state lives in the process provided by bos_run_apart. */
static FILE *control, *out;
static struct sockaddr_storage peer, local;
static char values[9][CAP]={"anonymous@","","","","","more","ftp> ","",""};
static char hostname[CAP], response[CAP], line[CAP], *port="ftp", *output, *source, *netrc;
static int family, reload, anon, autologin=1, retry, timeout_sec, resume, logged, binary,
    wire_binary, passive=2, debug, mark=1024, hash, snd, rcv, restok, features;
static char trans_in[CAP],trans_out[CAP],map_in[CAP],map_out[CAP];
static struct ftp_macro { char name[9]; size_t begin,end; } macros[16];
static int macro_count;
static char macro_data[4096];
static size_t macro_used;
static long long restart, transferred;
static double started;
static int initialized, no_epsv, fetching, has_mdtm, has_size, has_mlst, has_tvfs;
static const char *type_names[]={"ascii","binary","tenex","ebcdic"};
static const char *type_codes[]={"A","I","L 8","E"};
static int rate[2], increment[]={1024,1024};
static int verbose, progress, prompt=1, globbing=1, bell, ftp_trace, cr=1, mapcase,
    sendport=1, sunique, runique, preserve=1, editing, epsv4=1, epsv6=1;
static struct {
    char *name, *label;
    int *flag;
} switches[]={
    {"verbose","Verbose mode",&verbose}, {"bell","Bell mode",&bell},
    {"trace","Packet tracing",&ftp_trace}, {"glob","Globbing",&globbing},
    {"prompt","Interactive mode",&prompt}, {"cr","Carriage Return stripping",&cr},
    {"case","Case mapping",&mapcase}, {"sendport","Use of PORT/LPRT cmds",&sendport},
    {"sunique","Store unique",&sunique}, {"runique","Receive unique",&runique},
    {"progress","Progress bar",&progress}, {"preserve","Preserve modification times",&preserve},
    {"edit","Editing mode",&editing}, {"epsv4","EPSV/EPRT on IPv4",&epsv4},
    {"epsv6","EPSV/EPRT on IPv6",&epsv6}
};
static void finish(int code)
{
    fflush(NULL);
    _exit(code);
}
static void warnftp(const char *fmt,...)
{
    va_list ap;
    va_start(ap,fmt);
    fputs("ftp: ",stderr);
    vfprintf(stderr,fmt,ap);
    va_end(ap);
    fputc('\n',stderr);
}
static void usage(int help)
{
    int rate_error=help<0;
    help=help>0;
    fputs(
        "usage: ftp [-46AadefginpRtVv] [-N NETRC] [-o OUTPUT] [-P PORT] [-q QUITTIME]\n"
        "           [-r RETRY] [-s SRCADDR] [-T DIR,MAX[,INC]] [-x XFERSIZE]\n"
        "           [[USER@]HOST [PORT]]\n"
        "           [[USER@]HOST:[PATH][/]]\n"
        "           [file:///PATH]\n"
        "           [ftp://[USER[:PASSWORD]@]HOST[:PORT]/PATH[/][;type=TYPE]]\n"
        "           [http://[USER[:PASSWORD]@]HOST[:PORT]/PATH]\n"
        "           [https://[USER[:PASSWORD]@]HOST[:PORT]/PATH]\n"
        "           ...\n"
        "       ftp -u URL FILE ...\n"
        "       ftp -?\n"
        ,help?stdout:stderr);
    if (help) puts(
        "  -4, -6        Select the IP family\n"
        "  -A, -p        Require active or passive FTP\n"
        "  -a, -n        Log in anonymously or skip login\n"
        "  -d, -t        Debug commands or trace packets\n"
        "  -e, -g, -i    Turn off editing, globbing or confirmation\n"
        "  -f            Request fresh content from proxies\n"
        "  -N NETRC      Read login details from NETRC\n"
        "  -o OUTPUT     Write downloads here (use - for stdout)\n"
        "  -P PORT       Connect to this service\n"
        "  -q QUITTIME   Limit idle time in seconds\n"
        "  -R            Continue interrupted downloads\n"
        "  -r RETRY      Wait this many seconds between attempts\n"
        "  -s SRCADDR    Bind to this address\n"
        "  -T DIR,MAX[,INC]  Limit transfer speed\n"
        "  -u URL        Send files to URL\n"
        "  -V, -v        Hide or show server messages and statistics\n"
        "  -x XFERSIZE   Adjust socket buffers\n"
        "  -?            Show options");
    if (rate_error) puts("usage: -T (all|get|put),maximum-bytes[,increment-bytes]]");
    finish(!help);
}
static const char *on(int b) { return b?"on":"off"; }
static int number(const char *s,int units)
{
    char *end;
    long n=strtol(s,&end,10);
    if (s==end || n<0 || n>INT_MAX) return -1;
    if (*end && units && !end[1]) {
        if (*end=='b' || *end=='B') return n;
        const char *sizes="kmg", *p=strchr(sizes,tolower((unsigned char)*end));
        if (!p || n>(INT_MAX>>(10*(p-sizes+1)))) return -1;
        return n<<(10*(p-sizes+1));
    }
    return *end?-1:(int)n;
}
static void limits(int i)
{
    fprintf(out,"%s transfer rate throttle: %s; maximum: %d; increment %d.\n",
            i?"Put":"Get",on(rate[i]),rate[i],increment[i]);
}
static int setrate(char *dir,char *max,char *inc,int show)
{
    int n=max?number(max,1):0, step=inc?number(inc,1):1024;
    if (!dir || (strcasecmp(dir,"all") && strcasecmp(dir,"get") && strcasecmp(dir,"put")) || n<0 || step<=0) return 0;
    for (int i=0;i<2;i++) {
        if (!strcasecmp(dir,i?"get":"put")) continue;
        if (max) { rate[i]=n; increment[i]=step; }
        if (show) limits(i);
    }
    return 1;
}
static void buffers(void)
{
    fprintf(out,"Socket buffer sizes: send %d, receive %d.\n",snd,rcv);
}
static void pass_status(void)
{
    fprintf(out,"Passive mode: %s; fallback to active mode: %s.\n",on(passive),on(passive==2));
}
static void status(void)
{
    if (control) fprintf(out,"Connected %s %s.\n",logged?"and logged into":"to",hostname);
    else fputs("Not connected.\n",out);
    fputs("No proxy connection.\nGate ftp: off, server (none), port ftpgate.\n",out);
    pass_status();
    fprintf(out,"Mode: %s; Type: %s; Form: %s; Structure: %s.\n",
        initialized?"stream":"",initialized?type_names[binary]:"",initialized?"non-print":"",initialized?"file":"");
    fprintf(out,"Verbose: %s; Bell: %s; Prompting: %s; Globbing: %s.\n"
        "Store unique: %s; Receive unique: %s.\nPreserve modification times: %s.\n"
        "Case: %s; CR stripping: %s.\n",
        on(verbose),on(bell),on(prompt),on(globbing),on(sunique),on(runique),
        on(preserve),on(mapcase),on(cr));
    if (*trans_in) fprintf(out,"Ntrans: (in) %s (out) %s\n",trans_in,trans_out);
    else fputs("Ntrans: off.\n",out);
    if (*map_in) fprintf(out,"Nmap: (in) %s (out) %s\n",map_in,map_out);
    else fputs("Nmap: off.\n",out);
    fprintf(out,"Hash mark printing: %s; Mark count: %d; Progress bar: %s.\n",on(hash),mark,on(progress));
    limits(0); limits(1); buffers();
    fprintf(out,"Use of PORT cmds: %s.\nUse of EPSV/EPRT cmds for IPv4: %s.\n"
        "Use of EPSV/EPRT cmds for IPv6: %s.\nCommand line editing: %s.\n",
        on(sendport),on(epsv4),on(epsv6),on(editing));
    if (macro_count) {
        fputs("Macros:\n",out);
        for (int i=0;i<macro_count;i++) fprintf(out,"\t%s\n",macros[i].name);
    }
    fputs("Version: tnftp 20230507\n",out);
}

/* Consume the rest of an overlong line so it cannot become a second command. */
static int read_line(FILE *f,char *buf)
{
    int c, bad=0;
    size_t n=0;
    while ((c=getc(f))!=EOF && c!='\n') {
        if (!c || n==CAP-1) bad=1;
        else buf[n++]=c;
    }
    if (n && buf[n-1]=='\r') n--;
    buf[n]=0;
    return bad?-1:(c!=EOF || n);
}
static void drop(void)
{
    if (control) fclose(control);
    control=NULL;
    macro_count=macro_used=0;
    logged=wire_binary=restok=features=no_epsv=0;
    restart=0;
}
enum { QUIET, NORMAL, ALWAYS };
static int reply(int show)
{
    int code=0;
    while (control) {
        if (read_line(control,response)!=1) {
            fputs("421 Service not available, remote server has closed connection.\n",out);
            drop();
            break;
        }
        int cur=0;
        if (strspn(response,"0123456789")==3) cur=atoi(response);
        if (!code) code=cur;
        if (show==ALWAYS || (show==NORMAL && verbose))
            fprintf(out,"%s\n",response);
        else if (show==NORMAL && code>=500)
            fprintf(out,"%s\n",strlen(response)>4?response+4:"");
        if (code==211) {
            if (!strncasecmp(response," REST STREAM",12)) restok=1;
            if (!strncasecmp(response," SIZE",5)) has_size=1;
            if (!strncasecmp(response," MDTM",5)) has_mdtm=1;
            if (!strncasecmp(response," MLST",5)) has_mlst=1;
            if (!strncasecmp(response," TVFS",5)) has_tvfs=1;
        }
        if (cur==code && (!code || response[3]!='-')) {
            if (code==421) drop();
            return code;
        }
    }
    return 0;
}
static int request(int show,const char *fmt,...)
{
    char buf[CAP];
    va_list ap;
    va_start(ap,fmt);
    int n=vsnprintf(buf,sizeof(buf)-2,fmt,ap);
    va_end(ap);
    if (!control || n<0 || n>=CAP-2 || strpbrk(buf,"\r\n")) return 0;
    if (debug) fprintf(out,"---> %s\n",!strncasecmp(buf,"PASS ",5)?"PASS XXXX":buf);
    memcpy(buf+n,"\r\n",2);
    for (int pos=0;pos<n+2;) {
        ssize_t len=send(fileno(control),buf+pos,n+2-pos,MSG_NOSIGNAL);
        if (len<=0) { drop(); return 0; }
        pos+=len;
    }
    return reply(show);
}
static void disconnect(void)
{
    if (control) request(NORMAL,"QUIT");
    drop();
}
static socklen_t address_len(struct sockaddr_storage *addr)
{
    return addr->ss_family==AF_INET?sizeof(struct sockaddr_in):sizeof(struct sockaddr_in6);
}
static void set_port(struct sockaddr_storage *addr,int p)
{
    if (addr->ss_family==AF_INET) ((struct sockaddr_in *)addr)->sin_port=htons(p);
    else ((struct sockaddr_in6 *)addr)->sin6_port=htons(p);
}
static void configure(int fd)
{
    if (timeout_sec) {
        struct timeval tv={timeout_sec,0};
        setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof(tv));
        setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&tv,sizeof(tv));
    }
    if (snd) setsockopt(fd,SOL_SOCKET,SO_SNDBUF,&snd,sizeof(snd));
    if (rcv) setsockopt(fd,SOL_SOCKET,SO_RCVBUF,&rcv,sizeof(rcv));
}
static int dial(char *host,char *service)
{
    struct addrinfo hint={.ai_family=family,.ai_socktype=SOCK_STREAM}, *list;
    int error=getaddrinfo(host,service,&hint,&list),fd=-1;
    if (error) {
        warnftp("Can't lookup `%s:%s': %s",host,service,gai_strerror(error));
        return -1;
    }
    for (struct addrinfo *p=list;p;p=p->ai_next) {
        fd=socket(p->ai_family,SOCK_STREAM,0);
        if (fd<0) continue;
        configure(fd);
        socklen_t len=sizeof(int);
        if (!snd) getsockopt(fd,SOL_SOCKET,SO_SNDBUF,&snd,&len);
        if (!rcv) getsockopt(fd,SOL_SOCKET,SO_RCVBUF,&rcv,&len);
        if (debug) fprintf(out,"setupsockbufsize: rcvbuf_size determined as %d\n"
                               "setupsockbufsize: sndbuf_size determined as %d\n",rcv,snd);
        if (source) {
            struct addrinfo *src;
            hint.ai_family=p->ai_family;
            if (getaddrinfo(source,NULL,&hint,&src)) { close(fd); fd=-1; continue; }
            int rc=bind(fd,src->ai_addr,src->ai_addrlen);
            freeaddrinfo(src);
            if (rc) { warnftp("bind: %s",strerror(errno)); close(fd); fd=-1; continue; }
        }
        if (!connect(fd,p->ai_addr,p->ai_addrlen)) {
            memcpy(&peer,p->ai_addr,p->ai_addrlen);
            len=sizeof(local);
            getsockname(fd,(struct sockaddr *)&local,&len);
            break;
        }
        int err=errno;
        char ip[128]="",num[16]="";
        getnameinfo(p->ai_addr,p->ai_addrlen,ip,sizeof(ip),num,sizeof(num),NI_NUMERICHOST|NI_NUMERICSERV);
        warnftp("Can't connect to `%s:%s': %s",ip,num,strerror(err));
        close(fd); fd=-1;
    }
    freeaddrinfo(list);
    if (fd<0) warnftp("Can't connect to `%s:%s'",host,service);
    return fd;
}
/* If interrupted while reading a password, restore echo before delivering
   the signal with the disposition inherited by the FTP process. */
static volatile sig_atomic_t interrupted;
static void interrupt_password(int sig) { interrupted=sig; }
static char *ask(const char *msg,int secret)
{
    static char answer[CAP];
    struct termios saved,t;
    static const int signals[]={SIGINT,SIGQUIT,SIGTERM,SIGHUP};
    struct sigaction old[COUNT(signals)],action={0};
    int tty=secret && !tcgetattr(0,&saved);
    fputs(msg,out);
    fflush(out);
    if (tty) {
        interrupted=0;
        action.sa_handler=interrupt_password;
        sigemptyset(&action.sa_mask);
        for (size_t i=0;i<COUNT(signals);i++) {
            sigaction(signals[i],NULL,&old[i]);
            if (old[i].sa_handler!=SIG_IGN) sigaction(signals[i],&action,NULL);
        }
        t=saved;
        t.c_lflag &= ~ECHO;
        tcsetattr(0,TCSANOW,&t);
    }
    int ok=tty && interrupted?0:read_line(stdin,answer);
    if (tty) {
        tcsetattr(0,TCSANOW,&saved);
        for (size_t i=0;i<COUNT(signals);i++) sigaction(signals[i],&old[i],NULL);
        if (interrupted) raise(interrupted);
        fputc('\n',out);
    }
    return ok==1?answer:NULL;
}
static int login_user(char *user,char *pass,char *acct)
{
    if (!user) return 0;
    int code=request(NORMAL,"USER %s",user);
    if (code/100==3) {
        if (!pass) pass=ask("Password: ",1);
        if (!pass) return 0;
        code=request(NORMAL,"PASS %s",pass);
    }
    if (code/100==3) {
        if (!acct) acct=ask("Account: ",1);
        if (!acct) return 0;
        code=request(NORMAL,"ACCT %s",acct);
        acct=NULL;
    }
    if (code/100!=2) {
        if (fetching) warnftp("Login failed");
        else fputs("Login failed.\n",out);
        return 0;
    }
    if (acct) request(NORMAL,"ACCT %s",acct);
    logged=1;
    if (request(QUIET,"SYST")==215) {
        char system[128];
        if (sscanf(response+4,"%127s",system)==1) {
            if (verbose) fprintf(out,"Remote system type is %s.\n",system);
            if (EQ(system,"UNIX")) {
                binary=1;
                if (verbose) fputs("Using binary mode to transfer files.\n",out);
            }
        }
    }
    restok=has_size=has_mdtm=has_mlst=has_tvfs=0;
    features=request(QUIET,"FEAT")==211;
    if (debug) fprintf(out,"features[FEAT_FEAT] = %d\nfeatures[FEAT_MDTM] = %d\n"
        "features[FEAT_MLST] = %d\nfeatures[FEAT_REST_STREAM] = %d\n"
        "features[FEAT_SIZE] = %d\nfeatures[FEAT_TVFS] = %d\n",
        features,has_mdtm,has_mlst,restok,has_size,has_tvfs);
    return control!=NULL;
}
static void credentials(char **user,char **pass)
{
    static char name[256],password[256];
    char path[CAP],key[256],val[256];
    if (!netrc) {
        char *home=getenv("HOME");
        if (!home || snprintf(path,sizeof(path),"%s/.netrc",home)>=CAP) return;
    }
    FILE *f=fopen(netrc?netrc:path,"r");
    if (!f) return;
    int active=0;
    struct stat st;
    int private=!fstat(fileno(f),&st) && !(st.st_mode&077);
    while (fscanf(f,"%255s",key)==1) {
        if (key[0]=='#') { int c; while ((c=getc(f))!='\n' && c!=EOF) {} continue; }
        if (EQ(key,"macdef")) {
            char skip[CAP];
            while (read_line(f,skip)==1 && *skip) {}
            continue;
        }
        if (EQ(key,"default")) { if (active) break; active=1; continue; }
        if (fscanf(f,"%255s",val)!=1) break;
        if (EQ(key,"machine")) {
            if (active) break;
            active=!strcasecmp(hostname,val);
        } else if (active && EQ(key,"login")) {
            if (*user && !EQ(*user,val)) { active=0; *pass=NULL; }
            else { strcpy(name,val); *user=name; }
        } else if (active && private && EQ(key,"password")) {
            strcpy(password,val); *pass=password;
        }
    }
    fclose(f);
}
static int open_host(char *host,char *service,char *user,char *pass,int fetch)
{
    if (control) {
        fprintf(out,"Already connected to %s, use close first.\n",hostname);
        return 0;
    }
    if (strlen(host)>=sizeof(hostname)) return 0;
    strcpy(hostname,host);
    int fd;
    while ((fd=dial(host,service))<0) {
        if (!retry) return 0;
        sleep(retry);
    }
    control=fdopen(fd,"r");
    if (!control) { close(fd); return 0; }
    if (verbose) fprintf(out,"Connected to %s.\n",host);
    int code=reply(NORMAL);
    if (code/100==1) code=reply(NORMAL);
    if (code/100!=2) { drop(); return 0; }
    initialized=1; binary=0; fetching=fetch;
    if (!autologin && !fetch && !user) return 1;
    if (!pass && !anon && (!fetch || user)) credentials(&user,&pass);
    if (!user && (anon || fetch)) { user="anonymous"; pass=values[0]; }
    if (!user) {
        struct passwd *pw=getpwuid(getuid());
        char msg[CAP];
        snprintf(msg,sizeof(msg),"Name (%.4000s:%.256s): ",host,pw?pw->pw_name:"");
        user=ask(msg,0);
        if (!user) { fputs("\nEOF received; login aborted.\n",out); return 0; }
        if (!*user && pw) user=pw->pw_name;
    }
    return login_user(user,pass,NULL);
}

/* Use the control peer's address even when PASV supplies another address. */
static int data_socket(int *listener)
{
    struct sockaddr_storage addr=local;
    int v4=addr.ss_family==AF_INET, ext=v4?epsv4:epsv6;
    *listener=0;
    set_port(&addr,0);
    int fd=socket(addr.ss_family,SOCK_STREAM,0);
    if (fd<0) return -1;
    configure(fd);
    if (bind(fd,(struct sockaddr *)&addr,address_len(&addr))) goto fail;
    if (passive) {
        int p=0;
        if (ext && !no_epsv && request(verbose?NORMAL:QUIET,"EPSV")==229) {
            char *start=strchr(response,'(');
            if (start && strlen(start)>5 && start[1]==start[2] && start[2]==start[3]) {
                char *end;
                long val=strtol(start+4,&end,10);
                if (*end==start[1] && val>0 && val<=65535) p=val;
            }
        }
        if (!p && ext) no_epsv=1;
        if (!p && v4 && request(NORMAL,"PASV")==227) {
            unsigned a,b;
            char *start=strchr(response,'(');
            if (start && sscanf(start,"(%*3u,%*3u,%*3u,%*3u,%3u,%3u",&a,&b)==2 && a<256 && b<256)
                p=a*256+b;
        }
        if (p) {
            struct sockaddr_storage dst=peer;
            set_port(&dst,p);
            if (!connect(fd,(struct sockaddr *)&dst,address_len(&dst))) return fd;
            warnftp("Can't connect to data port: %s",strerror(errno));
            goto fail;
        }
        if (passive==1 || !control) goto fail;
    }
    socklen_t len=sizeof(addr);
    if (listen(fd,1) || getsockname(fd,(struct sockaddr *)&addr,&len)) goto fail;
    char ip[128],num[16];
    if (getnameinfo((struct sockaddr *)&addr,len,ip,sizeof(ip),num,sizeof(num),
                    NI_NUMERICHOST|NI_NUMERICSERV)) goto fail;
    if (!ext || request(NORMAL,"EPRT |%d|%s|%s|",v4?1:2,ip,num)/100!=2) {
        if (!v4) goto fail;
        for (char *q=ip;*q;q++) if (*q=='.') *q=',';
        int p=atoi(num);
        if (request(NORMAL,"PORT %s,%d,%d",ip,p/256,p%256)/100!=2) goto fail;
    }
    *listener=1;
    return fd;
fail:
    close(fd);
    return -1;
}
static int accept_peer(int fd)
{
    struct sockaddr_storage src;
    socklen_t len=sizeof(src);
    int sock=accept(fd,(struct sockaddr *)&src,&len);
    close(fd);
    if (sock<0) return -1;
    set_port(&src,0);
    struct sockaddr_storage dst=peer;
    set_port(&dst,0);
    if (len!=address_len(&dst) || memcmp(&src,&dst,len)) { close(sock); return -1; }
    configure(sock);
    return sock;
}
static double now(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC,&t);
    return t.tv_sec+t.tv_nsec*1e-9;
}
static int write_all(int fd,const char *buf,size_t n)
{
    while (n) {
        ssize_t len=write(fd,buf,n);
        if (len<=0) return 0;
        n-=len; buf+=len;
    }
    return 1;
}
static void statistics(const char *action)
{
    if (!verbose || !transferred) return;
    double elapsed=now()-started;
    fprintf(out,"%lld bytes %s in %02d:%02d (%.2f KiB/s)\n",transferred,action,
            (int)elapsed/60,(int)elapsed%60,transferred/1024.0/(elapsed>0?elapsed:1e-6));
}
static int pump(int in,int dest,int upload,int ascii,int listing)
{
    char buf[16384],converted[32769];
    int pending=0,bare=0;
    size_t limit=rate[upload];
    long long total=0;
    started=now();
    for (;;) {
        ssize_t len=read(in,buf,limit && limit<sizeof(buf)?limit:sizeof(buf));
        if (len<0) goto fail;
        if (!len) break;
        size_t n=0;
        if (ascii) {
            for (int i=0;i<len;i++) {
                char c=buf[i];
                if (upload && c=='\n') converted[n++]='\r';
                if (!upload) {
                    if (pending && (c!='\n' || !cr)) converted[n++]='\r';
                    if (!pending && c=='\n') bare++;
                    pending=c=='\r';
                    if (pending) continue;
                }
                converted[n++]=c;
            }
        }
        if (!write_all(dest,ascii?converted:buf,ascii?n:(size_t)len)) goto fail;
        long long prev=total;
        total+=upload && ascii?(ssize_t)n:len;
        if (hash && !listing)
            for (long long j=prev/mark;j<total/mark;j++) fputc('#',out);
        if (limit) {
            double wait=(double)total/limit-(now()-started);
            if (wait>0) {
                struct timespec ts={(time_t)wait,(long)((wait-(time_t)wait)*1e9)};
                nanosleep(&ts,NULL);
            }
        }
    }
    if (pending && !write_all(dest,"\r",1)) goto fail;
    if (hash && !listing) fputs(total<mark?"#\n":"\n",out);
    if (bare && !listing) fprintf(out,"WARNING! %d bare linefeeds received in ASCII mode.\nFile may not have transferred correctly.\n",bare);
    transferred=total;
    return 1;
fail:
    warnftp("%s",strerror(errno));
    return 0;
}
static time_t modified(char *name,int show)
{
    struct tm tm={0};
    if (request(show,"MDTM %s",name)!=213 || !strptime(response+4,"%Y%m%d%H%M%S",&tm))
        return -1;
    return timegm(&tm);
}
static int settype(int bin,int force)
{
    if (!force && wire_binary==bin) return 1;
    if (request(force?NORMAL:QUIET,"TYPE %s",type_codes[bin])/100!=2) return 0;
    wire_binary=bin;
    return 1;
}
static int transfer(const char *op,char *remote,char *path,int listing)
{
    int upload=!listing && !EQ(op,"RETR"), standard=EQ(path,"-");
    int file=standard?(upload?0:1):-1,ok=0,listener=0,fd=-1;
    long long offset=restart;
    restart=0;
    if (verbose && !listing) {
        if (!standard) fprintf(out,"local: %s ",path);
        fprintf(out,"remote: %s\n",remote);
    }
    if (upload && !standard) {
        file=open(path,O_RDONLY);
        if (file<0) goto file_error;
        if (offset && lseek(file,offset,SEEK_SET)<0) goto file_error;
    }
    if (!settype(listing?0:binary,0)) goto done;
    if (!listing && !upload && (!features || has_size)) request(QUIET,"SIZE %s",remote);
    if ((fd=data_socket(&listener))<0) goto done;
    if (offset && request(NORMAL,"REST %lld",offset)/100!=3) goto done;
    if (request(NORMAL,"%s%s%s",op,*remote?" ":"",remote)/100!=1) goto done;
    if (listener && (fd=accept_peer(fd))<0) { drop(); goto done; }
    if (!standard && !upload) {
        if (runique && !listing && !offset) {
            char unique[CAP];
            file=open(path,O_WRONLY|O_CREAT|O_EXCL,0666);
            for (int k=1;file<0 && errno==EEXIST && k<=99;k++) {
                if (snprintf(unique,sizeof(unique),"%s.%d",path,k)>=CAP) break;
                file=open(unique,O_WRONLY|O_CREAT|O_EXCL,0666);
                if (file>=0) fprintf(out,"local: %s\n",unique);
            }
        } else file=open(path,O_WRONLY|O_CREAT|(offset?0:O_TRUNC),0666);
        if (file<0 || (offset && lseek(file,offset,SEEK_SET)<0)) {
            warnftp("Can't open `%s': %s",path,strerror(errno));
        }
    }
    if (file>=0) ok=pump(upload?file:fd,upload?fd:file,upload,listing||!binary,listing);
    close(fd); fd=-1;
    if (reply(NORMAL)/100!=2) ok=0;
    if (ok && !listing) statistics(upload?"sent":"received");
    if (ok && !listing && !standard && !upload && preserve && (!features || has_mdtm)) {
        time_t stamp=modified(remote,QUIET);
        if (stamp!=-1) {
            struct timespec times[2]={{0,UTIME_NOW},{stamp,0}};
            futimens(file,times);
        }
    }
    goto done;
file_error:
    warnftp("Can't open `%s': %s",path,strerror(errno));
done:
    if (fd>=0) close(fd);
    if (!standard && file>=0) close(file);
    if (bell) fputc('\a',out);
    return ok;
}
static char *basename_of(char *s)
{
    char *p=strrchr(s,'/');
    return p?p+1:s;
}
/* Apply case conversion and translation before expanding the numbered
   components of an nmap template. Never derive a path from a server listing. */
static char *mapped(char *name,int receive)
{
    static char translated[CAP],result[CAP];
    char *base=name, *dst=translated;
    int lower=receive && mapcase;
    for (unsigned char *p=(unsigned char *)base;*p;p++)
        if (islower(*p)) lower=0;
    size_t outlen=strlen(trans_out);
    for (;*base && dst<translated+CAP-1;base++) {
        unsigned char c=*base;
        if (lower) c=tolower(c);
        char *p=strchr(trans_in,c);
        if (!p) *dst++=c;
        else if ((size_t)(p-trans_in)<outlen) *dst++=trans_out[p-trans_in];
    }
    *dst=0;
    if (!*map_in) return translated;
    char *parts[10]={translated},*p=translated;
    size_t sizes[10]={strlen(translated)};
    for (char *q=map_in;*q && *p;q++) {
        if (*q=='$' && q[1]>='1' && q[1]<='9') {
            int k=*++q-'0';
            parts[k]=p;
            while (*p && *p!=q[1]) p++;
            sizes[k]=p-parts[k];
        } else if (*p++!=*q) return translated;
    }
    dst=result;
    for (char *q=map_out;*q;q++) {
        if (*q=='$' && isdigit((unsigned char)q[1])) {
            int k=*++q-'0';
            if (sizes[k]>=(size_t)(result+CAP-dst)) return translated;
            if (parts[k]) memcpy(dst,parts[k],sizes[k]);
            dst+=sizes[k];
        } else {
            if (dst==result+CAP-1) return translated;
            *dst++=*q;
        }
    }
    *dst=0;
    return *result?result:translated;
}
static int confirm(const char *cmd,char *file,int *all)
{
    if (!prompt || *all) return 1;
    for (;;) {
        fprintf(out,"%s %s [anpqy?]? ",cmd,file);
        char *answer=ask("",0);
        if (!answer) return -1;
        switch (tolower((unsigned char)*answer)) {
        case 'n': return 0;
        case 'a': *all=1; return 1;
        case 'p': prompt=0; puts("Interactive mode: off."); return 1;
        case 'q': return -1;
        case '?':
            printf("  confirmation options:\n"
                "\ta  accept all remaining files for %s\n"
                "\tn  skip this file\n\tp  disable interactive prompting\n"
                "\tq  cancel %s\n\ty  accept this file\n\t?  show choices\n",cmd,cmd);
            break;
        default: return 1;
        }
    }
}
static void multiple(const char *cmd,int count,char **args)
{
    int all=0,stop=0;
    int put=EQ(cmd,"mput")||EQ(cmd,"msend");
    for (int i=0;i<count && !stop && control;i++) {
        glob_t g={0};
        char **files=args+i;
        size_t n=1;
        FILE *list=NULL;
        char name[CAP];
        if (put && globbing) {
            if (glob(args[i],GLOB_NOCHECK,NULL,&g)) { globfree(&g); continue; }
            files=g.gl_pathv;
            n=g.gl_pathc;
        } else if (!put && globbing) {
            list=tmpfile();
            if (!list) continue;
            char path[64];
            snprintf(path,sizeof(path),"/proc/self/fd/%d",fileno(list));
            if (!transfer("NLST",args[i],path,1)) { fclose(list); continue; }
            rewind(list);
        }
        for (size_t j=0;control && (list?read_line(list,name)==1:j<n);j++) {
            char *f=list?name:files[j];
            if (!*f || (list && (strchr(f,'/') || EQ(f,".") || EQ(f,"..")))) continue;
            int choice=confirm(cmd,f,&all);
            if (choice<0) { stop=1; break; }
            if (!choice) continue;
            if (EQ(cmd,"mdelete")) request(NORMAL,"DELE %s",f);
            else if (put) transfer(sunique?"STOU":"STOR",mapped(f,0),f,0);
            else {
                char *dest=mapped(f,1);
                if (!*dest || strchr(dest,'/') || EQ(dest,".") || EQ(dest,"..")) continue;
                struct stat st;
                if (EQ(cmd,"mreget") && !stat(dest,&st)) restart=st.st_size;
                transfer("RETR",f,dest,0);
            }
        }
        if (list) fclose(list);
        globfree(&g);
    }
}
static const struct command_info {
    const char *name, *syntax, *description;
} commands[]={
    {"!","[command [args]]","Start a local shell"},
    {"$","macro_name [args]","Run a named macro"},
    {"account","[password]","Supply an account for login"},
    {"append","local-file [remote-file]","Add local data to a remote file"},
    {"ascii","","Convert text line endings"},
    {"bell","[ on | off ]","Ring after a transfer"},
    {"binary","","Transfer bytes unchanged"},
    {"bye","","End this session"},
    {"case","[ on | off ]","Convert uppercase names when downloading"},
    {"cd","remote-directory","Select a directory on the server"},
    {"cdup","","Move to the parent directory on the server"},
    {"chmod","mode remote-file","Change remote permissions"},
    {"close","","End the current connection"},
    {"cr","[ on | off ]","Remove carriage returns from incoming text"},
    {"debug","[ on | off | debuglevel ]","Show protocol diagnostics"},
    {"delete","remote-file","Remove a remote file"},
    {"dir","[remote-path [local-file]]","List remote names and details"},
    {"disconnect","","End the current connection"},
    {"edit","[ on | off ]","Switch command line editing on or off"},
    {"epsv","[ on | off ]","Configure extended data commands"},
    {"epsv4","[ on | off ]","Configure extended IPv4 data commands"},
    {"epsv6","[ on | off ]","Configure extended IPv6 data commands"},
    {"exit","","End this session"},
    {"features","","Show extensions advertised by the server"},
    {"fget","localfile","Read download names from a file"},
    {"form","format","Select the data format"},
    {"ftp","host-name [port]","Connect to an FTP server"},
    {"gate","[ on | off | gateserver [port] ]","Configure gateway access"},
    {"get","remote-file [local-file]","Download a file"},
    {"glob","[ on | off ]","Expand patterns in names"},
    {"hash","[ on | off | bytecount ]","Indicate transfer progress with hash marks"},
    {"help","[command ...]","Describe commands"},
    {"idle","[seconds]","Request a server idle timeout"},
    {"image","","Transfer bytes unchanged"},
    {"lcd","[local-directory]","Select a local directory"},
    {"less","remote-file","Read a file from the server"},
    {"lpage","local-file","Read a local file with a pager"},
    {"lpwd","","Show the local directory"},
    {"ls","[remote-path [local-file]]","List remote names and details"},
    {"macdef","macro_name","Define a command macro"},
    {"mdelete","[remote-files]","Remove files matching a pattern"},
    {"mdir","remote-files local-file","List details for several paths"},
    {"mget","remote-files","Download several files"},
    {"mkdir","directory-name","Create a remote directory"},
    {"mls","remote-files local-file","List names for several paths"},
    {"mlsd","[remote-path [local-file]]","List remote entries with machine-readable details"},
    {"mlst","[remote-path]","Ask for facts about a remote path"},
    {"mode","mode-name","Select the transfer mode"},
    {"modtime","remote-file","Show the remote timestamp"},
    {"more","remote-file","Read a file from the server"},
    {"mput","local-files","Upload several files"},
    {"mreget","remote-files","Resume multiple downloads"},
    {"msend","local-files","Upload several files"},
    {"newer","remote-file [local-file]","Download if the remote copy is newer"},
    {"nlist","[remote-path [local-file]]","List names on the server"},
    {"nmap","[mapin mapout]","Rewrite transferred file names"},
    {"ntrans","[inchars [outchars]]","Translate characters in file names"},
    {"open","host-name [port]","Connect to an FTP server"},
    {"page","remote-file","Read a file from the server"},
    {"passive","[ on | off | auto ]","Configure passive data connections"},
    {"pdir","[remote-path]","Page through a remote listing"},
    {"pls","[remote-path]","Page through a remote listing"},
    {"pmlsd","[remote-path]","Page through a machine-readable listing"},
    {"preserve","[ on | off ]","Keep remote timestamps"},
    {"progress","[ on | off ]","Display progress during transfers"},
    {"prompt","[ on | off ]","Ask before each transfer in a group"},
    {"proxy","command","Issue a command on the other connection"},
    {"put","local-file [remote-file]","Upload a file"},
    {"pwd","","Show the remote directory"},
    {"quit","","End this session"},
    {"quote","line-to-send","Issue an FTP protocol command"},
    {"rate","(all|get|put) [maximum-bytes [increment-bytes]]","Configure transfer speed limits"},
    {"rcvbuf","size","Choose the receive buffer size"},
    {"recv","remote-file [local-file]","Download a file"},
    {"reget","remote-file [local-file]","Resume a download"},
    {"remopts","command [options]","Request protocol options"},
    {"rename","from-name to-name","Change a remote file name"},
    {"reset","","Discard pending responses"},
    {"restart","[restart-point]","Specify a transfer offset"},
    {"rhelp","","Request help from the server"},
    {"rmdir","directory-name","Remove a remote directory"},
    {"rstatus","[remote-file]","Request the server status"},
    {"runique","[ on | off ]","Avoid replacing downloaded files"},
    {"send","local-file [remote-file]","Upload a file"},
    {"sendport","[ on | off ]","Configure active data negotiation"},
    {"set","[option value]","Assign a client option"},
    {"site","line-to-send","Issue a server-specific request"},
    {"size","remote-file","Show the remote file length"},
    {"sndbuf","size","Choose the send buffer size"},
    {"status","","Show current session settings"},
    {"struct","struct-mode","Select the file structure"},
    {"sunique","[ on | off ]","Request unique upload names"},
    {"system","","Ask the server for its operating system"},
    {"tenex","","Select eight-bit local byte mode"},
    {"throttle","(all|get|put) [maximum-bytes [increment-bytes]]","Configure transfer speed limits"},
    {"trace","[ on | off ]","Switch packet tracing on or off"},
    {"type","[ ascii | binary | image | ebcdic | tenex ]","Show or change the transfer type"},
    {"umask","[umask]","Query or change the remote file creation mask"},
    {"unset","option","Clear a client option"},
    {"usage","[command ...]","Show command syntax"},
    {"user","username [password [account]]","Supply login details"},
    {"verbose","[ on | off ]","Display protocol replies"},
    {"xferbuf","size","Choose the send and receive buffer sizes"},
    {"?","[command ...]","Describe commands"},
};
static const struct command_info *lookup(const char *s)
{
    static const struct command_info ambiguous={"","",""};
    const struct command_info *match=NULL;
    for (size_t i=0;i<COUNT(commands);i++) {
        if (EQ(s,commands[i].name)) return &commands[i];
        if (!strncmp(s,commands[i].name,strlen(s))) match=match?&ambiguous:&commands[i];
    }
    return match;
}
static void command_usage(const struct command_info *entry)
{
    printf("usage: %s%s%s\n",entry->name,*entry->syntax?" ":"",entry->syntax);
}
static void help(const char *cmd,int n,char **args)
{
    if (!n) {
        if (EQ(cmd,"usage")) { puts("usage: usage [command ...]"); return; }
        puts("Commands may be abbreviated.  Commands are:\n");
        for (int i=0;i<21;i++) {
            for (size_t j=i;j<COUNT(commands);j+=21) {
                fputs(commands[j].name,stdout);
                if (j+21<COUNT(commands)) fputs(strlen(commands[j].name)<8?"\t\t":"\t",stdout);
            }
            puts("");
        }
    }
    for (int i=0;i<n;i++) {
        const struct command_info *entry=lookup(args[i]);
        if (!entry || !*entry->name) {
            printf("?%s %s command `%s'\n",entry?"Ambiguous":"Invalid",cmd,args[i]);
        } else if (EQ(cmd,"usage")) {
            command_usage(entry);
            if (EQ(entry->name,"epsv")) command_usage(entry);
        } else printf("%-11s\t%s\n",entry->name,entry->description);
    }
}
static int toggle(const char *cmd,int n,char *arg)
{
    int val=!arg?-1:!strcasecmp(arg,"on")?1:!strcasecmp(arg,"off")?0:-2;
    for (size_t i=0;i<COUNT(switches);i++) {
        int both=EQ(cmd,"epsv") && (switches[i].flag==&epsv4 || switches[i].flag==&epsv6);
        if (!both && !EQ(cmd,switches[i].name)) continue;
        if (val==-2 || n>1) printf("usage: %s [ on | off ]\n",cmd);
        else {
            int *flag=switches[i].flag;
            *flag=val<0?!*flag:val;
            if (flag==&progress && progress) hash=0;
            if (verbose || (flag!=&epsv4 && flag!=&epsv6))
                printf("%s %s.\n",switches[i].label,on(*flag));
        }
        if (!both || switches[i].flag==&epsv6) return 1;
    }
    if (EQ(cmd,"passive")) {
        if (arg && EQ(arg,"auto")) val=2;
        if (val==-2 || n>1) puts("usage: passive [ on | off | auto ]");
        else { passive=val==-1?(passive?0:2):val; pass_status(); }
    } else if (EQ(cmd,"debug")) {
        if (val==-2) val=number(arg,0);
        if (n>1) puts("usage: debug [ on | off | debuglevel ]");
        else if (arg && val<0) printf("%s: bad debugging value.\n",arg);
        else { debug=val==-1?!debug:val; printf("Debugging %s (debug=%d).\n",on(debug),debug); }
    } else if (EQ(cmd,"hash")) {
        if (n>1) puts("usage: hash [ on | off | bytecount ]");
        else if (val==-2 && number(arg,1)<=0) printf("mark: bad bytecount value `%s'.\n",arg);
        else {
            if (val==-2) { mark=number(arg,1); val=1; }
            hash=val==-1?!hash:val;
            if (hash) { progress=0; printf("Hash mark printing on (%d bytes/hash mark).\n",mark); }
            else puts("Hash mark printing off.");
        }
    } else return 0;
    return 1;
}
static int split(char *s,char **args,int max)
{
    int n=0;
    char *dst=s;
    while (*s) {
        while (isspace((unsigned char)*s)) s++;
        if (!*s) break;
        if (n==max) return -1;
        args[n++]=dst;
        int quote=0;
        while (*s) {
            char c=*s++;
            if (c=='"') quote=!quote;
            else if (!quote && isspace((unsigned char)c)) break;
            else if (!quote && c=='\\' && *s) *dst++=*s++;
            else *dst++=c;
        }
        *dst++=0;
    }
    for (int i=n;i<=max;i++) args[i]=NULL;
    return n;
}
static void open_args(const char *cmd,int n,char **v)
{
    if (!n) {
        char *answer=ask("(to) ",0);
        if (!answer) return;
        n=split(answer,v,3);
    }
    if (n<1 || n>2) { printf("usage: %s host-name [port]\n",cmd); return; }
    char *host=v[0],*user=NULL,*at=strrchr(host,'@');
    if (at) { user=host; *at=0; host=at+1; }
    open_host(host,n==2?v[1]:port,user,NULL,0);
}
static const char *keys[]={"anonpass","ftp_proxy","http_proxy","https_proxy","no_proxy","pager","prompt","rprompt","sslnoverify"};

static void options(const char *cmd,int n,char **v)
{
    int set=EQ(cmd,"set");
    if (!n && set) {
        for (int i=0;i<9;i++) printf("%-12s\t%s\n",keys[i],values[i]);
    } else if (n!=(set?2:1)) puts(set?"usage: set [option value]":"usage: unset option");
    else {
        for (int i=0;i<9;i++) if (EQ(keys[i],v[0])) {
            strcpy(values[i],set?v[1]:"");
            if (set && verbose) printf("Setting `%s' to `%s'.\n",v[0],v[1]);
            else if (!set) printf("Unsetting `%s'.\n",v[0]);
            return;
        }
        printf("No such option `%s'.\n",v[0]);
    }
}
static void remote_command(const char *cmd,int n,char **v)
{
    char *a=v[0],*b=v[1],*c=v[2];
    if (EQ(cmd,"close") || EQ(cmd,"disconnect")) { disconnect(); return; }
    if (!n) {
        const char *msg=NULL;
        if (EQ(cmd,"user")) msg="(username) ";
        if (EQ(cmd,"get")||EQ(cmd,"recv")||EQ(cmd,"size")||EQ(cmd,"modtime")||EQ(cmd,"delete")) msg="(remote-file) ";
        if (EQ(cmd,"put")||EQ(cmd,"send")||EQ(cmd,"append")) msg="(local-file) ";
        if (EQ(cmd,"cd")) msg="(remote-directory) ";
        if (EQ(cmd,"quote")||EQ(cmd,"site")) msg="(command line to send) ";
        if (msg) {
            char *answer=ask(msg,0);
            if (!answer || (n=split(answer,v,126))<1) return;
            a=v[0]; b=v[1]; c=v[2];
        }
    }
    if (EQ(cmd,"user")) login_user(a,b,c);
    else if (EQ(cmd,"pwd")) {
        int code=request(QUIET,"PWD");
        if (code==500 || code==502) code=request(QUIET,"XPWD");
        char *p=strchr(response,'"'),*end=p?strrchr(p+1,'"'):NULL;
        if (code==257 && end) {
            *end=0;
            if (debug) printf("updateremotecwd: got `%s'\n",p+1);
            printf("Remote directory: %s\n",p+1);
        }
        else if (code) puts("Unable to determine remote directory");
    } else if (EQ(cmd,"features")) {
        if (logged && !features) puts("FEAT is not supported by the remote server.");
        else request(ALWAYS,"FEAT");
    }
    else if (EQ(cmd,"system")) request(ALWAYS,"SYST");
    else if (EQ(cmd,"cdup")) request(NORMAL,"CDUP");
    else if (EQ(cmd,"quote")||EQ(cmd,"site")) {
        char buf[CAP]="";
        if (EQ(cmd,"site")) strcpy(buf,"SITE ");
        for (int i=0;i<n;i++) {
            if (strlen(buf)+strlen(v[i])+2>=CAP) return;
            if (i) strcat(buf," ");
            strcat(buf,v[i]);
        }
        int code=request(NORMAL,"%s",buf);
        while (code/100==1) code=reply(NORMAL);
    } else if (EQ(cmd,"type") && !a) printf("Using %s mode to transfer files.\n",type_names[binary]);
    else if (EQ(cmd,"type")||EQ(cmd,"ascii")||EQ(cmd,"binary")||EQ(cmd,"image")||EQ(cmd,"tenex")) {
        const char *kind=EQ(cmd,"type")?a:cmd;
        int bin=EQ(kind,"ascii")?0:EQ(kind,"binary")||EQ(kind,"image")?1:EQ(kind,"tenex")?2:EQ(kind,"ebcdic")?3:-1;
        if (bin<0) printf("%s: unknown mode.\n",kind);
        else if (settype(bin,1)) binary=bin;
    } else if (EQ(cmd,"size") && a) {
        if (features && !has_size) puts("SIZE is not supported by remote server.");
        else if (request(QUIET,"SIZE %s",a)==213) printf("%s\t%s\n",a,response+4);
        else if (control) puts(response);
    } else if (EQ(cmd,"modtime") && a) {
        if (features && !has_mdtm) { puts("MDTM is not supported by remote server."); return; }
        time_t stamp=modified(a,QUIET);
        struct tm t;
        char date[100];
        if (stamp!=-1 && gmtime_r(&stamp,&t)) {
            strftime(date,sizeof(date),"%a, %d %b %Y %H:%M:%S +0000",&t);
            printf("%s\t%s\n",a,date);
        } else if (control) puts(response);
    } else if (EQ(cmd,"rename")) {
        if (!b) puts("usage: rename from-name to-name");
        else if (request(NORMAL,"RNFR %s",a)/100==3) request(NORMAL,"RNTO %s",b);
    } else if (EQ(cmd,"chmod")) {
        if (b) request(NORMAL,"SITE CHMOD %s %s",a,b);
        else puts("usage: chmod mode remote-file");
    } else if (EQ(cmd,"restart")) {
        if (features && !restok) puts("Restart is not supported by the remote server.");
        else if (!a && !restart) puts("No restart point defined.");
        else if (!a) printf("Restarting at %lld for next get, put or append\n",restart);
        else if (number(a,0)<0) puts("usage: restart [restart-point]");
        else { restart=number(a,0); printf("Restarting at %lld for next get, put or append\n",restart); }
    } else if ((EQ(cmd,"mlsd") || EQ(cmd,"pmlsd") || EQ(cmd,"mlst")) && features && !has_mlst) {
        printf("%s is not supported by the remote server.\n",EQ(cmd,"mlst")?"MLST":"MLSD");
    } else if (EQ(cmd,"remopts")) {
        if (!a) puts("usage: remopts command [options]");
        else request(ALWAYS,"OPTS %s%s%s",a,b?" ":"",b?b:"");
    } else if (EQ(cmd,"ls")||EQ(cmd,"dir")||EQ(cmd,"nlist")||EQ(cmd,"mlsd")||EQ(cmd,"pdir")||EQ(cmd,"pls")) {
        int all=0;
        if (b && !EQ(b,"-") && confirm("output to local-file:",b,&all)!=1) return;
        transfer(EQ(cmd,"nlist")?"NLST":EQ(cmd,"mlsd")?"MLSD":"LIST",a?a:"",b?b:"-",1);
    } else if (EQ(cmd,"fget") && a) {
        FILE *list=fopen(a,"r");
        if (!list) warnftp("Can't open `%s': %s",a,strerror(errno));
        else {
            char name[CAP];
            while (control && read_line(list,name)==1)
                if (*name) transfer("RETR",name,mapped(name,1),0);
            fclose(list);
        }
    } else if (EQ(cmd,"mget")||EQ(cmd,"mput")||EQ(cmd,"mdelete")||EQ(cmd,"msend")||EQ(cmd,"mreget")) {
        multiple(cmd,n,v);
    } else if (a && (EQ(cmd,"get")||EQ(cmd,"recv")||EQ(cmd,"reget")||EQ(cmd,"newer")||EQ(cmd,"more")||EQ(cmd,"page")||EQ(cmd,"less"))) {
        if (!b) b=(EQ(cmd,"more")||EQ(cmd,"page")||EQ(cmd,"less"))?"-":mapped(a,1);
        struct stat st;
        if (EQ(cmd,"reget") && !stat(b,&st)) restart=st.st_size;
        if (EQ(cmd,"newer") && !stat(b,&st) && modified(a,QUIET)<=st.st_mtime) return;
        transfer("RETR",a,b,0);
    } else if (a && (EQ(cmd,"put")||EQ(cmd,"append")||EQ(cmd,"send"))) {
        transfer(EQ(cmd,"append")?"APPE":sunique?"STOU":"STOR",b?b:mapped(a,0),a,0);
    } else {
        static const char *simple[][2]={
            {"cd","CWD"},{"delete","DELE"},{"mkdir","MKD"},{"rmdir","RMD"},
            {"idle","SITE IDLE"},{"umask","SITE UMASK"},{"rstatus","STAT"},
            {"rhelp","HELP"},{"account","ACCT"},{"mlst","MLST"}
        };
        for (size_t i=0;i<COUNT(simple);i++) if (EQ(cmd,simple[i][0])) {
            int force=EQ(cmd,"rhelp") || EQ(cmd,"mlst") || EQ(cmd,"idle") || EQ(cmd,"umask");
            request(force?ALWAYS:NORMAL,"%s%s%s",simple[i][1],a?" ":"",a?a:"");
            return;
        }
        if (EQ(cmd,"mode")) puts(a?"We only support stream mode, sorry.":"usage: mode mode-name");
        else if (EQ(cmd,"form")) puts(a?"We only support non-print format, sorry.":"usage: form format");
        else if (EQ(cmd,"struct")) puts(a?"We only support file structure, sorry.":"usage: struct struct-mode");
        else puts("?Invalid command.");
    }
}
static void define_macro(char *name)
{
    if (!name) name=ask("(macro name) ",0);
    if (!name) { puts("\nEOF received; operation aborted."); return; }
    if (macro_count==16) { puts("Limit of 16 macros have already been defined."); return; }
    puts("Enter macro line by line, terminating it with a null line.");
    char buf[CAP];
    size_t start=macro_used;
    int ok,overflow=0;
    while ((ok=read_line(stdin,buf))!=0) {
        if (ok>0 && !*buf) break;
        size_t len=strlen(buf)+1;
        if (ok<0 || macro_used+len>sizeof(macro_data)) overflow=1;
        else {
            memcpy(macro_data+macro_used,buf,len);
            macro_used+=len;
        }
    }
    if (!ok || overflow) {
        macro_used=start;
        puts(!ok?"macdef: end of file encountered.":"Macro not defined - buffer exceeded.");
        return;
    }
    struct ftp_macro *m=&macros[macro_count++];
    snprintf(m->name,sizeof(m->name),"%.8s",name);
    m->begin=start; m->end=macro_used;
}
static int macro_budget;
static int interpret(char *input,int depth);
static int expand_macro(char *name,int n,char **args,int depth)
{
    if (!name) {
        name=ask("(macro name) ",0);
        if (!name) { puts("\nEOF received; operation aborted."); return 1; }
        args[0]=name; n=1;
    }
    if (depth>=16) { puts("Macro nesting too deep."); return 1; }
    int index=0;
    while (index<macro_count && strcmp(name,macros[index].name)) index++;
    if (index==macro_count) { printf("'%s' macro not found.\n",name); return 1; }
    struct ftp_macro m=macros[index];
    int loop=0;
    for (int i=1;i==1 || (loop && i<n);i++) {
        for (size_t j=m.begin;j<m.end && index<macro_count;) {
            if (!macro_budget) return 1;
            macro_budget--;
            char buf[CAP],*dst=buf,*src=macro_data+j;
            j+=strlen(src)+1;
            while (*src) {
                if (*src=='$' && (isdigit((unsigned char)src[1]) || src[1]=='i')) {
                    long k;
                    src++;
                    if (*src=='i') { loop=1; k=i; src++; }
                    else k=strtol(src,&src,10);
                    if (k<n) {
                        size_t len=strlen(args[k]);
                        if (len>=(size_t)(buf+CAP-dst)) goto too_long;
                        memcpy(dst,args[k],len);
                        dst+=len;
                    }
                } else {
                    if (dst==buf+CAP-1) goto too_long;
                    if (*src=='\\' && src[1]) src++;
                    *dst++=*src++;
                }
            }
            *dst=0;
            if (verbose) puts(buf);
            if (!interpret(buf,depth+1)) return 0;
        }
    }
    return 1;
too_long:
    puts("Line too long.");
    return 1;
}
/* Only an explicit local ! command enters a shell. Server replies and file
   names are never evaluated as commands. */
static void local_shell(char *input)
{
    while (isspace((unsigned char)*input)) input++;
    const char *shell=getenv("SHELL");
    if (!shell || !*shell) shell="/bin/sh";
    bos_child_wait guard;
    if (bos_child_wait_begin(&guard)<0) return;
    pid_t pid=fork();
    if (!pid) {
        bos_child_wait_child(&guard);
        if (control) close(fileno(control));
        if (*input) execl(shell,shell,"-c",input,(char *)NULL);
        else execl(shell,shell,(char *)NULL);
        warnftp("%s: %s",shell,strerror(errno));
        _exit(1);
    }
    int status;
    if (pid>0) bos_wait_program(pid,&status);
    else warnftp("fork: %s",strerror(errno));
    bos_child_wait_end(&guard);
}
static int interpret(char *input,int depth)
{
    char *args[129];
    while (isspace((unsigned char)*input)) input++;
    int n;
    if (*input=='!') { local_shell(input+1); return 1; }
    if (*input=='$') {
        args[0]="$";
        n=split(input+1,args+1,127);
        if (n>=0) n++;
    } else n=split(input,args,128);
    if (n<0) { puts("?Invalid command."); return 1; }
    if (!n) return 1;
    const struct command_info *entry=lookup(args[0]);
    const char *cmd=entry?entry->name:NULL;
    if (!cmd || !*cmd) { puts(cmd?"?Ambiguous command.":"?Invalid command."); return 1; }
    n--;
    char **v=args+1,*a=v[0];
    if (EQ(cmd,"bye")||EQ(cmd,"quit")||EQ(cmd,"exit")) return 0;
    if (EQ(cmd,"macdef")) { define_macro(a); return 1; }
    if (EQ(cmd,"$")) return expand_macro(a,n,v,depth);
    if (toggle(cmd,n,a)) return 1;
    if (EQ(cmd,"help")||EQ(cmd,"?")||EQ(cmd,"usage")) help(cmd,n,v);
    else if (EQ(cmd,"status")) status();
    else if (EQ(cmd,"set")||EQ(cmd,"unset")) options(cmd,n,v);
    else if (EQ(cmd,"open")||EQ(cmd,"ftp")) open_args(cmd,n,v);
    else if (EQ(cmd,"lcd")||EQ(cmd,"lpwd")) {
        int change=EQ(cmd,"lcd");
        if (n>change) { puts(change?"usage: lcd [local-directory]":"usage: lpwd"); return 1; }
        if (!a || EQ(a,"~")) a=getenv("HOME");
        if (change && a && chdir(a)) warnftp("Can't chdir `%s': %s",a,strerror(errno));
        else {
            char cwd[CAP];
            if (getcwd(cwd,sizeof(cwd))) printf("Local directory%s: %s\n",change?" now":"",cwd);
        }
    } else if (EQ(cmd,"xferbuf")||EQ(cmd,"rcvbuf")||EQ(cmd,"sndbuf")) {
        int size=n==1?number(a,1):0;
        if (size<=0) printf("usage: %s size\n",cmd);
        else {
            if (!EQ(cmd,"rcvbuf")) snd=size;
            if (!EQ(cmd,"sndbuf")) rcv=size;
            buffers();
        }
    } else if (EQ(cmd,"rate")||EQ(cmd,"throttle")) {
        if (n>3 || !setrate(a,v[1],v[2],1)) printf("usage: %s (all|get|put) [maximum-bytes [increment-bytes]]\n",cmd);
    } else if (EQ(cmd,"gate")) puts("Disabling gate-ftp mode - no gate-ftp server defined.");
    else if (EQ(cmd,"nmap")||EQ(cmd,"ntrans")) {
        int map=EQ(cmd,"nmap");
        char *b=v[1];
        if (map && n==1) b=ask("(mapout) ",0);
        if ((map && n==1 && !b) || n>2) { command_usage(entry); return 1; }
        strcpy(map?map_in:trans_in,a?a:"");
        strcpy(map?map_out:trans_out,b?b:"");
        if (!n) printf("N%s off.\n",cmd+1);
    }
    else if (!control) puts("Not connected.");
    else remote_command(cmd,n,v);
    return 1;
}
static void session(void)
{
    out=stdout; fetching=0;
    for (;;) {
        if (isatty(0)) fputs(values[6],stdout);
        int ok=read_line(stdin,line);
        if (!ok) break;
        if (ok<0) { puts("Sorry, input line is too long."); continue; }
        macro_budget=4096;
        if (!interpret(line,0)) break;
    }
    disconnect();
}
static int decode(char *s)
{
    char *dst=s;
    while (*s) {
        unsigned char c=*s++;
        if (c=='%' && isxdigit((unsigned char)s[0]) && isxdigit((unsigned char)s[1])) {
            char digits[]={s[0],s[1],0};
            c=strtol(digits,NULL,16);
            s+=2;
        }
        if (!c || c=='\r' || c=='\n') return 0;
        *dst++=c;
    }
    *dst=0;
    return 1;
}
static int local_copy(char *path,char *dest)
{
    int in=open(path,O_RDONLY);
    if (in<0) { warnftp("Can't open `%s': %s",path,strerror(errno)); return 0; }
    int fd=EQ(dest,"-")?1:open(dest,O_WRONLY|O_CREAT,0666);
    struct stat a,b;
    int ok=0;
    if (fd<0) warnftp("Can't open `%s': %s",dest,strerror(errno));
    else if (!fstat(in,&a) && !fstat(fd,&b)) {
        if (a.st_dev==b.st_dev && a.st_ino==b.st_ino) warnftp("Identical input and output files");
        else {
            if (fd!=1 && S_ISREG(b.st_mode)) {
                if (resume) { lseek(in,b.st_size,SEEK_SET); lseek(fd,b.st_size,SEEK_SET); }
                else if (ftruncate(fd,0)) goto done;
            }
            if (verbose) fprintf(out,"Copying %s\n",path);
            ok=pump(in,fd,0,0,0);
            if (ok) statistics("copied");
        }
    }
done:
    if (fd>=0 && fd!=1) close(fd);
    close(in);
    return ok;
}
/* Reuse the built-in HTTP/TLS transport, always with pre-split arguments. */
static int web_fetch(char *url,char *dest)
{
    extern char **environ;
    char *args[24]={"curl","-q","-fsL","-o",dest,"-w","%{stderr}%{http_code} %{size_download}"};
    int n=7;
    if (family) args[n++]=family==AF_INET?"-4":"-6";
    if (source) { args[n++]="--interface"; args[n++]=source; }
    if (resume) { args[n++]="-C"; args[n++]="-"; }
    if (reload) { args[n++]="-H"; args[n++]="Cache-Control: no-cache"; }
    args[n++]="--"; args[n++]=url; args[n]=NULL;
    if (verbose && !strchr(url,'@')) fprintf(out,"Requesting %s\n",url);
    int channel[2];
    if (pipe(channel)) return 0;
    bos_child_wait guard;
    if (bos_child_wait_begin(&guard)<0) {
        close(channel[0]); close(channel[1]); return 0;
    }
    started=now();
    pid_t pid=fork();
    if (!pid) {
        bos_child_wait_child(&guard);
        close(channel[0]);
        if (dup2(channel[1],2)<0) _exit(1);
        if (channel[1]!=2) close(channel[1]);
        bos_run_builtin("curl",args,environ);
        _exit(1);
    }
    close(channel[1]);
    char info[128]={0},buf[256];
    size_t used=0;
    ssize_t len;
    while ((len=read(channel[0],buf,sizeof(buf)))>0) {
        size_t take=sizeof(info)-1-used;
        if (take>(size_t)len) take=len;
        memcpy(info+used,buf,take);
        used+=take;
    }
    close(channel[0]);
    int status=1<<8;
    if (pid>0) bos_wait_program(pid,&status);
    bos_child_wait_end(&guard);
    int code=0;
    transferred=0;
    sscanf(info,"%3d %18lld",&code,&transferred);
    if (WIFEXITED(status) && !WEXITSTATUS(status)) {
        statistics("retrieved");
        return 1;
    }
    static const struct { int code; const char *reason; } errors[]={
        {400,"Bad Request"},{401,"Unauthorized"},{403,"Forbidden"},{404,"Not Found"},
        {500,"Internal Server Error"},{502,"Bad Gateway"},{503,"Service Unavailable"}
    };
    for (size_t i=0;i<COUNT(errors);i++) if (code==errors[i].code) {
        warnftp("Error retrieving file `%d %s'",code,errors[i].reason);
        return 0;
    }
    if (code) warnftp("Error retrieving file `%d'",code);
    else warnftp("Error retrieving file");
    return 0;
}
static int fetch_url(char *url,int uploads,char **files)
{
    char text[CAP];
    if (strlen(url)>=sizeof(text)) goto invalid;
    strcpy(text,url);
    char *host=text,*path,*user=NULL,*pass=NULL,*service=port;
    int classic=!strstr(text,"://"),bin=1;
    if (!strncasecmp(text,"file://",7) || !strncasecmp(text,"http://",7) || !strncasecmp(text,"https://",8)) {
        host=strstr(text,"://")+3;
        path=strchr(host,'/');
        if (!*host || *host=='/') { warnftp("ftp_strdup: called with NULL argument"); return 0; }
        int file=!strncasecmp(text,"file:",5);
        if (file && (strncasecmp(host,"localhost",9) || (host[9] && host[9]!='/'))) {
            warnftp("No support for non local file URL `%s'",url); return 0;
        }
        if (path && file && !decode(path)) goto invalid;
        char *dest=output?output:path?basename_of(path):"";
        if (!*dest || EQ(dest,".") || EQ(dest,"..")) {
            warnftp("No file after directory (you must specify an output file) `%s'",url); return 0;
        }
        if (uploads) goto invalid;
        return file?local_copy(path?path:"/",dest):web_fetch(url,dest);
    }
    if (classic) {
        path=strchr(host,':');
        if (!path) goto invalid;
        *path++=0;
    } else {
        if (strncasecmp(host,"ftp://",6)) goto invalid;
        host+=6;
        path=strchr(host,'/');
        if (path) *path++=0;
        else path=host+strlen(host);
        char *suffix=strrchr(path,';');
        if (suffix && !strncasecmp(suffix,";type=",6)) {
            if (!strcasecmp(suffix+6,"a")) bin=0;
            else if (strcasecmp(suffix+6,"i")) {
                warnftp("Invalid suffix `%s' in URL `%s'",suffix,url); return 0;
            }
            *suffix=0;
        }
    }
    char *at=strrchr(host,'@');
    if (at) {
        user=host; *at=0; host=at+1;
        pass=strchr(user,':');
        if (pass) *pass++=0;
        if (!decode(user) || (pass && !decode(pass))) goto invalid;
    }
    char *colon;
    if (*host=='[') {
        char *end=strchr(++host,']');
        if (!end || (end[1] && end[1]!=':')) goto invalid;
        *end=0; colon=end[1]?end+1:NULL;
    } else colon=strchr(host,':');
    if (colon) {
        *colon=0; service=colon+1;
        int p=number(service,0);
        if (p<1 || p>65535) {
            warnftp("Unknown port `%s' in URL `%s'",service,url);
            goto invalid;
        }
    }
    if (!*host) goto invalid;
    if (!open_host(host,service,user,pass,1)) {
        warnftp("Can't connect or login to host `%s:%s'",host,classic?"?":service);
        disconnect(); return 0;
    }
    int ok=0;
    binary=bin;
    if (!settype(bin,1)) goto done;
    char *slash;
    while ((slash=strchr(path,'/'))) {
        *slash=0;
        if (!decode(path) || request(NORMAL,"CWD %s",*path?path:"/")/100!=2) goto done;
        path=slash+1;
    }
    if (!decode(path)) goto done;
    if (uploads) {
        for (int i=0;i<uploads;i++)
            if (!transfer("STOR",*path?path:basename_of(files[i]),files[i],0)) goto done;
        drop();
        ok=1;
    } else if (!*path) { session(); return 1; }
    else {
        char *dest=output?output:basename_of(path);
        if (!*dest || EQ(dest,".") || EQ(dest,"..")) goto done;
        struct stat st;
        if (resume && !stat(dest,&st)) restart=st.st_size;
        ok=transfer("RETR",path,dest,0);
    }
done:
    disconnect();
    return ok;
invalid:
    warnftp("Invalid URL `%s'",url);
    return 0;
}
static void ftp_main(int argc,char **argv)
{
    bos_pipe_as_given();
    setvbuf(stdout,NULL,_IONBF,0);
    setvbuf(stdin,NULL,_IONBF,0);
    out=stdout;
    int dumb=!getenv("TERM") || EQ(getenv("TERM"),"dumb");
    verbose=isatty(1);
    progress=verbose && !dumb;
    editing=isatty(0) && !dumb;
    char *upload=NULL;
    int i=1;
    for (;i<argc && argv[i][0]=='-' && argv[i][1];i++) {
        if (EQ(argv[i],"--")) { i++; break; }
        for (char *p=argv[i]+1;*p;p++) {
            char opt=*p,*arg=NULL;
            if (strchr("NoPqrsTux",opt)) {
                if (p[1]) { arg=p+1; p+=strlen(arg); }
                else if (++i<argc) arg=argv[i];
                else { warnftp("-%c: missing argument",opt); usage(0); }
            }
            switch (opt) {
            case '?': usage(1); return;
            case '4': family=AF_INET; break;
            case '6': family=AF_INET6; break;
            case 'A': passive=0; break;
            case 'p': passive=1; break;
            case 'a': anon=1; break;
            case 'd': debug++; break;
            case 'e': editing=0; break;
            case 'f': reload=1; break;
            case 'g': globbing=0; break;
            case 'i': prompt=0; break;
            case 'n': autologin=0; break;
            case 't': ftp_trace=1; break;
            case 'v': case 'V': verbose=progress=opt=='v'; break;
            case 'N': netrc=arg; break;
            case 'o': output=arg; break;
            case 'P': port=arg; break;
            case 'R': resume=1; break;
            case 'u': upload=arg; break;
            case 'q': case 'r': case 'x': {
                int n;
                if (opt=='x') n=number(arg,1);
                else {
                    /* tnftp converts the parsed time to int before checking it. */
                    char *end;
                    n=(int)strtol(arg,&end,10);
                    if (*end) n=-1;
                }
                if (n<=0) {
                    warnftp("Bad %s value: %s",opt=='q'?"quit":opt=='r'?"retry":"xferbuf",arg);
                    finish(1);
                }
                if (opt=='q') timeout_sec=n;
                else if (opt=='r') retry=n;
                else snd=rcv=n;
                break;
            }
            case 's': {
                struct addrinfo *res,hint={.ai_family=family,.ai_socktype=SOCK_STREAM};
                int err=getaddrinfo(arg,NULL,&hint,&res);
                if (err) { warnftp("Can't lookup `%s': %s",arg,gai_strerror(err)); finish(1); }
                freeaddrinfo(res);
                source=arg;
                break;
            }
            case 'T': {
                char *dir=strsep(&arg,","),*max=strsep(&arg,",");
                if (!max || !setrate(dir,max,arg,verbose)) {
                    usage(-1);
                }
                break;
            }
            default: warnftp("-%c: unknown option",opt); usage(0);
            }
        }
    }
    if (output && EQ(output,"-")) out=stderr;
    if (upload) {
        if (i==argc) usage(0);
        finish(!fetch_url(upload,argc-i,argv+i));
    }
    if (i<argc && (strstr(argv[i],"://") || (strchr(argv[i],':') && !strstr(argv[i],"::")))) {
        int first=i;
        for (;i<argc;i++) {
            if (!fetch_url(argv[i],0,NULL)) finish(i-first+1);
            if (output && !EQ(output,"-")) output=NULL;
        }
        return;
    }
    if (i<argc) open_args("ftp",argc-i,argv+i);
    session();
}

int ftp_builtin(WORD_LIST *list) { return bos_run_apart(list,ftp_main); }
char *ftp_doc[]={"Transfer files over FTP or fetch URLs.", NULL};
struct builtin ftp_struct={"ftp",ftp_builtin,BUILTIN_ENABLED,ftp_doc,"ftp [options] [host [port] | URL ...]",0};
