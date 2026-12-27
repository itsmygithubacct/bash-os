/* SPDX-License-Identifier: MIT */
/* socat - relay data between two independently opened addresses. */
#include <config.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netdb.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stddef.h>
#include <strings.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <syslog.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#define MBEDTLS_ALLOW_PRIVATE_ACCESS 1
#include "_bashldap_tls.h"
#include "_mbedtls_crypto.h"
#include "_mbedtls_pk.h"
#include "_mbedtls_net_sockets.h"
#include "loadables.h"
#include "run-apart.h"

#define EQ(a,b) (!strcasecmp((a),(b)))
enum { RD=1, WR=2, RW=3 };
typedef struct {
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_x509_crt ca,cert;
    mbedtls_pk_context key;
} TLS;

typedef struct {
    int r,w,lines,escape,ignore,once,pty,shut,datagram,null_eof;
    unsigned long long limit;
    TLS *tls;
} End;

typedef struct {
    int flags,mode,mode_set,unlink_first,unlink_end,seek,whence,lock;
    off_t offset;
    int raw,echo,icanon,isig,opost,icrnl,onlcr,waitslave;
    int pipes,pty,setsid,ctty,err,fdin,fdout,nofork;
    int reuse,reuseport,broadcast,keepalive,nodelay,v6only,backlog;
    int sourceport,timeout,retry,interval,forking,maxchild,verify;
    char *bind,*link,*path,*cafile,*cn,*cert,*key;
} Options;

static struct {
    int level, micro, host, verbose,hex,stats,experimental,group,sloppy,syslog_mode;
    int family,buf,idle,close_ms,dump[2],log;
    char *name;
} cfg = {.level=1,.family=AF_INET,.buf=8192,.close_ms=500,.dump={-1,-1},.log=2,.name="socat"};

/* Only the process which created a directory entry may clean it up. */
static struct { char *path; dev_t dev; ino_t ino; } paths[12];
static struct { int fd; struct termios old; } terms[8];
static pid_t children[4];
static int np,nt,nchild;
static volatile sig_atomic_t caught;

static void on_signal(int sig) { caught=sig; }

static void remember(char *path)
{
    struct stat st;
    if (np<12 && !lstat(path,&st)) {
        paths[np].path=path;
        paths[np].dev=st.st_dev;
        paths[np++].ino=st.st_ino;
    }
}

static void finish(int rc) __attribute__((noreturn));
static void finish(int rc)
{
    while (nt) {
        --nt;
        tcsetattr(terms[nt].fd,TCSANOW,&terms[nt].old);
    }
    while (np) {
        struct stat st;
        --np;
        if (!lstat(paths[np].path,&st) && st.st_dev==paths[np].dev &&
            st.st_ino==paths[np].ino) unlink(paths[np].path);
    }
    for (int i=0;i<nchild;i++)
        if (waitpid(children[i],NULL,WNOHANG)==0) kill(children[i],SIGTERM);
    _exit(caught ? 128+caught : rc);
}

static void stamp(char *s,int dump)
{
    struct timeval tv;
    struct tm tm;
    gettimeofday(&tv,NULL);
    localtime_r(&tv.tv_sec,&tm);
    size_t n=strftime(s,48,"%Y/%m/%d %H:%M:%S",&tm);
    if (dump || cfg.micro) snprintf(s+n,16,dump?".%09ld":".%06ld",(long)tv.tv_usec);
}

static void message(int level,const char *fmt,...) __attribute__((format(printf,2,3)));
static void message(int level,const char *fmt,...)
{
    if (level>cfg.level) return;
    char ts[64],host[256]="",body[2048];
    stamp(ts,0);
    if (cfg.host) gethostname(host,sizeof host-1);
    va_list ap;
    va_start(ap,fmt);
    vsnprintf(body,sizeof body,fmt,ap);
    va_end(ap);
    if (cfg.syslog_mode==1) {
        syslog(level==0?LOG_ERR:level==1?LOG_WARNING:level==2?LOG_NOTICE:
               level==3?LOG_INFO:LOG_DEBUG,"%s",body);
        return;
    }
    dprintf(cfg.log,"%s %s%s%s[%ld] %c %s\n",ts,host,cfg.host?" ":"",cfg.name,
            (long)getpid(),"EWNID"[level],body);
}
#define fail(...) do { message(0,__VA_ARGS__); finish(1); } while(0)
#define syserr(op) fail("%s: %s",op,strerror(errno))
static void check_signal(void)
{
    if (caught) { message(1,"exiting on signal %d",caught); finish(1); }
}

static long long number(const char *key,const char *val,int base)
{
    char *end;
    errno=0;
    long long v=strtoll(val,&end,base);
    if (end==val || *end || errno)
        fail("parseopts(): %s of option \"%s%s%s\"",end==val?"missing numerical value":
            "trailing garbage in numerical arg",key,*key=='-'?"":"=",*key=='-'?"":val);
    return v;
}
static int milliseconds(const char *key,const char *val)
{
    char *end;
    double v=strtod(val,&end);
    if (end==val || *end || !(v>=0 && v<=INT_MAX/1000))
        fail("parseopts(): %s of option \"%s\"",end==val?"missing numerical value":"trailing garbage in numerical arg",key);
    return (int)(v*1000);
}

/* Split only at the current quoting level. Keep escapes for later passes. */
static char *split(char **rest,const char *sep)
{
    char *start=*rest,quote=0;
    int depth=0;
    if (!start) return NULL;
    for (char *p=start;*p;p++) {
        if (*p=='\\' && p[1]) { p++; continue; }
        if (quote) { if (*p==quote) quote=0; continue; }
        if (*p=='\'' || *p=='"') { quote=*p; continue; }
        if (strchr("[({",*p)) depth++;
        if (depth && strchr("])}",*p)) depth--;
        if (!depth && !strncmp(p,sep,strlen(sep))) {
            *p=0; *rest=p+strlen(sep); return start;
        }
    }
    *rest=NULL;
    return start;
}
static char *decode(char *s)
{
    char *out=s,quote=0;
    for (char *p=s;*p;p++) {
        if (*p=='\\' && p[1]) {
            p++;
            const char *esc="nrtfb",*q=strchr(esc,*p);
            *out++=q?"\n\r\t\f\b"[q-esc]:*p;
        } else if (quote && *p==quote) quote=0;
        else if (!quote && (*p=='\'' || *p=='"')) quote=*p;
        else *out++=*p;
    }
    *out=0;
    return s;
}

enum Kind { STD,FD,FILEOPEN,GENERIC,CREATE,FIFO,PAIR,PTY,EXEC,SYSTEM,SC_SHELL,
            UNIXSOCK,ABSTRACT,TCP,UDP,SSL,ACCEPT };
enum Action { CONNECT,LISTEN,RECV,FROM,SEND,CLIENT };
typedef struct {
    enum Kind kind;
    enum Action act;
    int family,access,ipv4_only;
    char *arg,*port,*name;
    Options opt;
    End *end;
} Address;

static void lockfile(char *,int);

static char *option_value(char *k,char *v,char *rest)
{
    if (!v) fail("option \"%s%s%s\": value required",k,rest?",":"",rest?rest:"");
    return v;
}

static void options(Address *a,char *s)
{
    End *e=a->end;
    Options *o=&a->opt;
    *o=(Options){.mode=0666,.unlink_end=-1,.echo=-1,.icanon=-1,.isig=-1,
        .opost=-1,.icrnl=-1,.onlcr=-1,.fdout=1,.backlog=5,.v6only=-1,
        .interval=1000,.verify=1};
    int proc=a->kind>=EXEC && a->kind<=SC_SHELL;
    int descriptor=a->kind==STD || a->kind==FD;
    int named=a->kind==PTY || a->kind==FILEOPEN || a->kind==GENERIC ||
              a->kind==FIFO || a->kind==UNIXSOCK || a->kind==CREATE;
    int sock=descriptor || proc || a->kind==PAIR || a->kind==GENERIC || a->kind>=UNIXSOCK;
    int inet=descriptor || a->kind>=TCP;
    int terminal=descriptor || proc || a->kind==PTY || a->kind==FILEOPEN || a->kind==GENERIC;
    const char *unused=NULL;
    char *lockpath=NULL;
    int waitlock=0;
    char *k;
    while ((k=split(&s,","))) {
        if (!*k) continue;
        char *v=strchr(k,'=');
        if (v) { *v++=0; decode(v); }
#define IS(name) EQ(k,name)
#define NUM (v?number(k,v,0):1)
#define STR option_value(k,v,s)
#define BOOL (NUM!=0)
#define GROUP(test) do { if (cfg.group==0 && !(test)) fail("parseopts_table(): option \"%s\" not supported with this address type",k); } while (0)
        if (IS("null-eof")) GROUP(sock);
        if (IS("openpty") || IS("ptmx") || IS("link") || IS("wait-slave"))
            GROUP(proc || a->kind==PTY);
        if (IS("unlink-early") || IS("unlink") || IS("unlink-close")) GROUP(named);
        if (IS("raw") || IS("rawer") || IS("cfmakeraw") || IS("echo") || IS("icanon") ||
            IS("isig") || IS("opost") || IS("icrnl") || IS("onlcr") || IS("ctty")) GROUP(terminal);
        if (IS("cr") || IS("crlf") || IS("crnl")) {
            if (v) fail("no value permitted for option \"%s\"",IS("cr")?"cr":"crnl");
            e->lines=IS("cr")?1:2;
        } else if (IS("readbytes") || IS("bytes")) e->limit=NUM;
        else if (IS("ignoreeof")) e->ignore=BOOL;
        else if (IS("escape")) e->escape=NUM;
        else if (IS("null-eof")) e->null_eof=BOOL;
        else if (IS("shut-null")) e->shut=3;
        else if (IS("shut-none")) e->shut=1;
        else if (IS("shut-close")) e->shut=2;
        else if (IS("shut-down") || IS("end-close") ||
                 IS("cloexec") || IS("openpty") || IS("ptmx")) continue;
        else if (IS("mode") || IS("perm")) { o->mode=number(k,STR,8)&07777; o->mode_set=1; }
        else if (IS("umask")) umask(number(k,STR,8)&0777);
        else if (IS("unlink-early") || IS("unlink")) o->unlink_first=BOOL;
        else if (IS("unlink-close")) o->unlink_end=BOOL;
        else if (IS("seek") || IS("seek-end") || IS("seek-cur")) {
            GROUP(descriptor || a->kind==FILEOPEN || a->kind==GENERIC || a->kind==CREATE);
            o->seek=1; o->offset=NUM;
            o->whence=IS("seek-end")?SEEK_END:IS("seek-cur")?SEEK_CUR:SEEK_SET;
        } else if (IS("lock") || IS("flock") || IS("flock-ex-nb")) o->lock=LOCK_EX|LOCK_NB;
        else if (IS("flock-ex")) o->lock=LOCK_EX;
        else if (IS("waitlock") || IS("lockfile")) {
            lockpath=STR;
            waitlock=IS("waitlock");
        }
        else if (IS("rdonly") || IS("wronly") || IS("rdwr")) {
            GROUP(a->kind==FILEOPEN || a->kind==GENERIC || a->kind==FIFO);
            a->access=IS("rdonly")?RD:IS("wronly")?WR:RW;
        } else if (IS("creat") || IS("create") || IS("excl") || IS("trunc") ||
                   IS("append") || IS("nonblock") || IS("nofollow") || IS("sync") ||
                   IS("dsync") || IS("noctty") || IS("noatime") || IS("directory")) {
            GROUP(IS("noatime") || IS("nonblock") || IS("append") || a->kind==FILEOPEN || a->kind==GENERIC || a->kind==FIFO);
            int flag=IS("excl")?O_EXCL:IS("trunc")?O_TRUNC:IS("append")?O_APPEND:
                IS("nonblock")?O_NONBLOCK:IS("nofollow")?O_NOFOLLOW:IS("sync")?O_SYNC:
                IS("dsync")?O_DSYNC:IS("noctty")?O_NOCTTY:IS("noatime")?O_NOATIME:
                IS("directory")?O_DIRECTORY:O_CREAT;
            if (BOOL) o->flags|=flag;
            else o->flags&=~flag;
        } else if (IS("raw") || IS("rawer") || IS("cfmakeraw")) o->raw=IS("raw")?1:2;
        else if (IS("echo")) o->echo=BOOL;
        else if (IS("icanon")) o->icanon=BOOL;
        else if (IS("isig")) o->isig=BOOL;
        else if (IS("opost")) o->opost=BOOL;
        else if (IS("icrnl")) o->icrnl=BOOL;
        else if (IS("onlcr")) o->onlcr=BOOL;
        else if (IS("link")) o->link=STR;
        else if (IS("wait-slave")) o->waitslave=BOOL;
        else if (IS("pty") || IS("pipes") || IS("setsid") || IS("ctty") ||
                 IS("stderr") || IS("fdin") || IS("fdout") || IS("path") || IS("nofork")) {
            GROUP(proc || IS("setsid") || IS("ctty"));
            if (IS("nofork")) o->nofork=BOOL;
            if (IS("pty")) o->pty=BOOL;
            if (IS("pipes")) o->pipes=BOOL;
            if (IS("setsid")) o->setsid=BOOL;
            if (IS("ctty")) o->ctty=BOOL;
            if (IS("stderr")) o->err=BOOL;
            if (IS("fdin")) o->fdin=NUM;
            if (IS("fdout")) o->fdout=NUM;
            if (IS("path")) o->path=STR;
        } else if (IS("fork") || IS("max-children")) {
            GROUP(a->act==LISTEN || a->act==FROM || a->kind==ACCEPT || a->kind==TCP || a->kind==SSL);
            if (IS("fork")) o->forking=BOOL;
            else o->maxchild=NUM;
        } else if (IS("retry") || IS("forever") || IS("interval")) {
            GROUP(a->kind>=UNIXSOCK && a->kind!=UDP);
            if (IS("interval")) o->interval=milliseconds(k,STR);
            else o->retry=IS("forever")?(BOOL?-1:0):NUM;
        } else if (IS("verify")) { GROUP(a->kind==SSL); o->verify=BOOL; }
        else if (IS("cert")) { GROUP(a->kind==SSL); o->cert=STR; }
        else if (IS("key")) { GROUP(a->kind==SSL); o->key=STR; }
        else if (IS("cafile")) { GROUP(a->kind==SSL); o->cafile=STR; }
        else if (IS("commonname") || IS("snihost")) { GROUP(a->kind==SSL); o->cn=STR; }
        else {
            if (IS("sourceport") || IS("sp")) GROUP(inet);
            if (IS("nodelay") || IS("tcp-nodelay")) GROUP(inet && a->kind!=UDP);
            if (IS("ipv6only") || IS("ipv6-v6only")) GROUP(inet && !a->ipv4_only);
            if (IS("backlog")) GROUP(a->act==LISTEN);
            if (IS("bind") || IS("pf") || IS("connect-timeout")) GROUP(sock);
            if (IS("bind")) o->bind=STR;
            else if (IS("sourceport") || IS("sp")) o->sourceport=NUM;
            else if (IS("reuseaddr") || IS("so-reuseaddr")) o->reuse=BOOL;
            else if (IS("reuseport") || IS("so-reuseport")) o->reuseport=BOOL;
            else if (IS("broadcast") || IS("so-broadcast")) o->broadcast=BOOL;
            else if (IS("keepalive") || IS("so-keepalive")) o->keepalive=BOOL;
            else if (IS("nodelay") || IS("tcp-nodelay")) o->nodelay=BOOL;
            else if (IS("ipv6only") || IS("ipv6-v6only")) o->v6only=BOOL;
            else if (IS("backlog")) o->backlog=NUM;
            else if (IS("connect-timeout")) o->timeout=milliseconds(k,STR);
            else if (IS("pf")) a->family=EQ(STR,"ip6") || EQ(STR,"inet6")?AF_INET6:AF_INET;
            else if (cfg.sloppy) { message(0,"parseopts_table(): unknown option \"%s\"",k); continue; }
            else fail("parseopts_table(): unknown option \"%s\"",k);
            GROUP(sock);
            if (a->kind<UNIXSOCK && !cfg.group)
                unused=IS("reuseaddr")?"so-reuseaddr":k;
        }
#undef GROUP
#undef STR
#undef NUM
#undef BOOL
#undef IS
    }
    if (lockpath) lockfile(lockpath,waitlock);
    if (unused) {
        if (EQ(unused,"bind")) fail("applyopt_spec(opt:bind): INTERNAL option not implemented");
        message(1,"showleft(): option \"%s\" not inquired",unused);
        fail("INTERNAL: 1 option(s) remained unused");
    }
}

static Address parse(char *s,int access,End *e)
{
    Address a={.access=access,.end=e,.family=cfg.family};
    char *head=split(&s,","),*name=split(&head,":");
    a.name=name;
    int need=0,n=0;
    char *usage=NULL;
    if (EQ(name,"-") || EQ(name,"stdio") || EQ(name,"stdin") || EQ(name,"stdout") || EQ(name,"stderr")) {
        a.kind=STD;
        a.arg=name;
    } else if (isdigit((unsigned char)*name) && !head) {
        a.kind=FD; a.arg=name;
    } else if (strchr(name,'/') && !head) {
        a.kind=GENERIC; a.arg=decode(name);
    } else if (EQ(name,"fd") || EQ(name,"accept-fd")) {
        a.kind=EQ(name,"fd")?FD:ACCEPT; need=1;
        if (a.kind==ACCEPT) usage="<fdnum>";
    } else if (EQ(name,"socketpair")) a.kind=PAIR;
    else if (EQ(name,"pty")) a.kind=PTY;
    else {
        need=1; usage="<filename>";
        if (EQ(name,"open") || EQ(name,"file")) a.kind=FILEOPEN;
        else if (EQ(name,"create") || EQ(name,"creat")) a.kind=CREATE;
        else if (EQ(name,"gopen")) a.kind=GENERIC;
        else if (EQ(name,"pipe") || EQ(name,"fifo") || EQ(name,"echo")) {
            a.kind=FIFO; need=head!=NULL;
        } else if (EQ(name,"exec") || EQ(name,"system") || EQ(name,"shell")) {
            a.kind=EQ(name,"exec")?EXEC:EQ(name,"system")?SYSTEM:SC_SHELL;
            usage=a.kind==EXEC?"<command-line>":"<shell-command>";
        } else {
            const char *p=name;
            if (!strncasecmp(p,"tcp",3)) { a.kind=TCP; p+=3; }
            else if (!strncasecmp(p,"udp",3)) { a.kind=UDP; p+=3; }
            else if (!strncasecmp(p,"unix",4)) { a.kind=UNIXSOCK; p+=4; }
            else if (!strncasecmp(p,"abstract",8)) { a.kind=ABSTRACT; p+=8; }
            else if (!strncasecmp(p,"openssl",7)) { a.kind=SSL; p+=7; }
            else if (!strncasecmp(p,"ssl",3)) { a.kind=SSL; p+=3; }
            else goto unknown;
            if (a.kind>=TCP && (*p=='4' || *p=='6')) {
                a.ipv4_only=*p++=='4';
                a.family=a.ipv4_only?AF_INET:AF_INET6;
            }
            if (EQ(p,"-listen") || EQ(p,"-l")) a.act=LISTEN;
            else if (EQ(p,"-connect") || EQ(p,"-c")) a.act=CONNECT;
            else if (!*p) a.act=a.kind<TCP?CLIENT:CONNECT;
            else if (a.kind==TCP || a.kind==SSL) goto unknown;
            else if (EQ(p,"-recv")) a.act=RECV;
            else if (EQ(p,"-recvfrom")) a.act=FROM;
            else if (EQ(p,"-sendto") || EQ(p,"-datagram")) a.act=SEND;
            else if (EQ(p,"-client")) a.act=CLIENT;
            else goto unknown;
            if (a.kind>=TCP) {
                need=a.act==CONNECT || a.act==SEND?2:1;
                usage=need==2?"<host>:<port>":"<port>";
            }
        }
    }
    while (head) {
        char *word=decode(split(&head,":"));
        if (!n) a.arg=word;
        if (n==1) a.port=word;
        n++;
    }
    if (need!=n && a.kind==PTY)
        fail("%s: wrong number of parameters (%d instead of 0): usage: %s",name,n,name);
    /* The TCP listener diagnostic counts the implicit host parameter. */
    int expected=a.kind==TCP && a.act==LISTEN?2:need;
    if (need!=n) fail("%s: wrong number of parameters (%d instead of %d)%s%s%s%s",name,n,expected,
        usage?": usage: ":"",usage?name:"",usage?":":"",usage?usage:"");
    options(&a,s);
    return a;
unknown:
    if (cfg.sloppy) { message(0,"unknown device/address \"%s\"",name); finish(255); }
    fail("unknown device/address \"%s\"",name);
}

static char *unbracket(char *s)
{
    if (s && *s=='[' && s[strlen(s)-1]==']') {
        s[strlen(s)-1]=0;
        return s+1;
    }
    return s;
}

typedef struct { struct sockaddr_storage sa; socklen_t len; } SocketName;
#define SA(n) ((struct sockaddr *)&(n).sa)

static SocketName resolve(int family,int type,char *host,char *port)
{
    SocketName n={0};
    if (family==AF_UNIX) {
        struct sockaddr_un *u=(void *)&n.sa;
        u->sun_family=AF_UNIX;
        if (strlen(host)>=sizeof u->sun_path) fail("socket address too long");
        strcpy(u->sun_path,host);
        n.len=offsetof(struct sockaddr_un,sun_path)+strlen(host)+1;
    } else {
        struct addrinfo hints={.ai_family=family,.ai_socktype=type,.ai_flags=AI_PASSIVE},*res;
        int rc=getaddrinfo(host && *host?host:NULL,port,&hints,&res);
        if (rc) fail("getaddrinfo(\"%s\", \"%s\"): %s",host?host:"",port,gai_strerror(rc));
        n.len=res->ai_addrlen;
        memcpy(&n.sa,res->ai_addr,n.len);
        freeaddrinfo(res);
    }
    return n;
}

static void export_socket(int fd,int peer)
{
    SocketName n={.len=sizeof n.sa};
    char host[NI_MAXHOST],port[NI_MAXSERV];
    if ((peer?getpeername(fd,SA(n),&n.len):getsockname(fd,SA(n),&n.len))<0) return;
    if (getnameinfo(SA(n),n.len,host,sizeof host,port,sizeof port,NI_NUMERICHOST|NI_NUMERICSERV)) return;
    setenv(peer?"SOCAT_PEERADDR":"SOCAT_SOCKADDR",host,1);
    setenv(peer?"SOCAT_PEERPORT":"SOCAT_SOCKPORT",port,1);
}

static int accept_stream(int fd,Options *o)
{
    int count=0;
    for (;;) {
        check_signal();
        if (o->forking) {
            while (count>0) {
                int wait=o->maxchild>0 && count>=o->maxchild;
                if (waitpid(-1,NULL,wait?0:WNOHANG)<=0) break;
                count--;
            }
            check_signal();
        }
        /* Reap completed sessions even when the listener is otherwise idle. */
        if (o->forking && count) {
            struct pollfd watch={fd,POLLIN,0};
            int ready=poll(&watch,1,250);
            if (!ready || (ready<0 && errno==EINTR)) continue;
            if (ready<0) syserr("poll");
        }
        int conn=accept4(fd,NULL,NULL,SOCK_CLOEXEC);
        if (conn<0) { if (errno==EINTR) continue; syserr("accept"); }
        if (!o->forking) { close(fd); return conn; }
        pid_t pid=fork();
        if (pid<0) syserr("fork");
        if (!pid) {
            np=nt=nchild=0;
            char id[32];
            snprintf(id,sizeof id,"%ld",(long)getpid());
            setenv("SOCAT_PID",id,1);
            close(fd);
            return conn;
        }
        count++;
        close(conn);
    }
}

static int dial(int fd,SocketName *n,int timeout)
{
    if (!timeout) return connect(fd,SA(*n),n->len);
    int old=fcntl(fd,F_GETFL);
    if (fcntl(fd,F_SETFL,old|O_NONBLOCK)<0) return -1;
    int rc=connect(fd,SA(*n),n->len);
    if (rc<0 && errno==EINPROGRESS) {
        struct pollfd p={fd,POLLOUT,0};
        rc=poll(&p,1,timeout);
        if (!rc) { errno=ETIMEDOUT; rc=-1; }
        else if (rc>0) {
            int err=0;
            socklen_t len=sizeof err;
            rc=getsockopt(fd,SOL_SOCKET,SO_ERROR,&err,&len);
            if (err) { errno=err; rc=-1; }
        }
    }
    int saved=errno;
    fcntl(fd,F_SETFL,old);
    errno=saved;
    return rc;
}

/* Use the shared client trust-store policy. Listeners and clients with a
   local identity need their own certificate and private key configuration. */
static int tls_send(void *arg,const unsigned char *p,size_t n)
{
    ssize_t rc=send((int)(intptr_t)arg,p,n,MSG_NOSIGNAL);
    return rc<0?MBEDTLS_ERR_NET_SEND_FAILED:(int)rc;
}
static int tls_recv(void *arg,unsigned char *p,size_t n)
{
    ssize_t rc=recv((int)(intptr_t)arg,p,n,0);
    return rc<0?MBEDTLS_ERR_NET_RECV_FAILED:(int)rc;
}
static TLS *start_tls(int fd,Options *o,int server,char *host)
{
    TLS *t=calloc(1,sizeof *t);
    if (!t) syserr("calloc");
    mbedtls_ssl_init(&t->ssl);
    mbedtls_ssl_config_init(&t->conf);
    mbedtls_x509_crt_init(&t->ca);
    const char *name=o->cn?o->cn:host;
    if (!server && !o->cert && !o->key) {
        if (bc_tls_handshake(fd,name,o->cafile,!o->verify,&t->ssl,&t->conf,&t->ca))
            fail("TLS handshake failed");
        return t;
    }
    if (!o->cert) fail("missing TLS certificate");
    if (psa_crypto_init()!=PSA_SUCCESS) fail("TLS initialization failed");
    mbedtls_pk_init(&t->key);
    mbedtls_x509_crt_init(&t->cert);
    if (mbedtls_x509_crt_parse_file(&t->cert,o->cert) ||
        mbedtls_pk_parse_keyfile(&t->key,o->key?o->key:o->cert,NULL))
        fail("cannot load TLS certificate or key");
    if (mbedtls_ssl_config_defaults(&t->conf,server?MBEDTLS_SSL_IS_SERVER:MBEDTLS_SSL_IS_CLIENT,
        MBEDTLS_SSL_TRANSPORT_STREAM,MBEDTLS_SSL_PRESET_DEFAULT) ||
        mbedtls_ssl_conf_own_cert(&t->conf,&t->cert,&t->key))
        fail("invalid TLS configuration");
    if (o->verify) {
        const char *ca=o->cafile?o->cafile:"/etc/ssl/certs/ca-certificates.crt";
        if (mbedtls_x509_crt_parse_file(&t->ca,ca)<0) fail("cannot load trust anchors");
        mbedtls_ssl_conf_ca_chain(&t->conf,&t->ca,NULL);
    }
    mbedtls_ssl_conf_authmode(&t->conf,o->verify?MBEDTLS_SSL_VERIFY_REQUIRED:MBEDTLS_SSL_VERIFY_NONE);
    if (mbedtls_ssl_setup(&t->ssl,&t->conf) ||
        (!server && mbedtls_ssl_set_hostname(&t->ssl,name))) fail("TLS setup failed");
    mbedtls_ssl_set_bio(&t->ssl,(void *)(intptr_t)fd,tls_send,tls_recv,NULL);
    int rc=mbedtls_ssl_handshake(&t->ssl);
    if (rc) fail("TLS handshake failed (%d)",rc);
    return t;
}

static int network(Address *a)
{
    Options *o=&a->opt;
    int local=a->kind<TCP, server=a->act==LISTEN || a->act==FROM || a->act==RECV;
    int dgram=a->kind==UDP || a->act==FROM || a->act==SEND || a->act==RECV;
    if (a->act==RECV && a->access!=RD)
        message(1,"address is opened in %s mode but only supports read-only",a->access==WR?"write-only":"read-write");
    if (local && server && o->bind) {
        if (a->act==LISTEN)
            fail("%s-LISTEN:%s: binds implicitly, bind option not allowed",
                 a->kind==ABSTRACT?"ABSTRACT":"UNIX",a->arg);
        fail("applyopt_spec(opt:bind): INTERNAL option not implemented");
    }
    if (a->kind==SSL && server && !o->cert) fail("missing TLS certificate");
    if (o->forking && dgram) fail("fork is unavailable for datagram addresses");
    int family=local?AF_UNIX:a->family;
    char *host=local?a->arg:server?o->bind:unbracket(a->arg);
    if (!local && host && strchr(host,':')) family=AF_INET6;
    char *port=server?a->arg:a->port;
    SocketName dest=resolve(family,dgram?SOCK_DGRAM:SOCK_STREAM,local?host:unbracket(host),port);
    family=dest.sa.ss_family;
    if (a->kind==ABSTRACT) {
        struct sockaddr_un *u=(void *)&dest.sa;
        memmove(u->sun_path+1,u->sun_path,strlen(host));
        u->sun_path[0]=0;
    }
    if (local && server && a->kind!=ABSTRACT && o->unlink_first) unlink(host);
    if (local && !o->retry && a->act==CLIENT && a->kind!=ABSTRACT && access(host,F_OK))
        fail("UNIX-CLIENT: %s: %s",host,strerror(errno));
    int fd;
    for (;;) {
        check_signal();
        fd=socket(family,(dgram?SOCK_DGRAM:SOCK_STREAM)|SOCK_CLOEXEC,0);
        if (fd<0) syserr("socket");
#define SET(level,key,field) do { if (o->field && setsockopt(fd,level,key,&o->field,sizeof(int))) syserr(#key); } while (0)
        SET(SOL_SOCKET,SO_REUSEADDR,reuse);
        SET(SOL_SOCKET,SO_REUSEPORT,reuseport);
        SET(SOL_SOCKET,SO_KEEPALIVE,keepalive);
        SET(SOL_SOCKET,SO_BROADCAST,broadcast);
        SET(IPPROTO_TCP,TCP_NODELAY,nodelay);
#undef SET
        if (family==AF_INET6 && o->v6only>=0 &&
            setsockopt(fd,IPPROTO_IPV6,IPV6_V6ONLY,&o->v6only,sizeof(int))) syserr("IPV6_V6ONLY");
        if (server) {
            if (bind(fd,SA(dest),dest.len)==0) break;
        } else {
            if (o->bind || o->sourceport) {
                char service[32],*addr=o->bind?strdup(o->bind):NULL,*part=addr,*storage=addr;
                snprintf(service,sizeof service,"%d",o->sourceport);
                if (addr && !local) addr=unbracket(split(&part,":"));
                if (local && !addr) fail("missing local socket path");
                SocketName src=resolve(family,dgram?SOCK_DGRAM:SOCK_STREAM,addr,part && !local?part:service);
                if (bind(fd,SA(src),src.len)) syserr("bind");
                free(storage);
            }
            if (!dial(fd,&dest,o->timeout)) break;
            if (errno==EPROTOTYPE && a->act==CLIENT && !dgram) {
                close(fd); dgram=1; continue;
            }
        }
        int err=errno;
        close(fd);
        check_signal();
        if (!o->retry) {
            if (local && !server) fail("connect(, AF=1 \"%s\", %u): %s",host,(unsigned)dest.len,strerror(err));
            if (!server) {
                char ip[NI_MAXHOST],service[NI_MAXSERV];
                if (!getnameinfo(SA(dest),dest.len,ip,sizeof ip,service,sizeof service,
                                 NI_NUMERICHOST|NI_NUMERICSERV))
                    message(1,"connect(%d, AF=%d %s:%s, %u): %s",fd,family,ip,service,
                            (unsigned)dest.len,strerror(err));
                fail("%s:%s:%s: %s",a->name,host,port,strerror(err));
            }
            fail("bind: %s",strerror(err));
        }
        if (o->retry>0) o->retry--;
        poll(NULL,0,o->interval);
    }
    if (server) {
        if (local && a->kind!=ABSTRACT) {
            if (o->unlink_end!=0) remember(host);
            if (o->mode_set && chmod(host,o->mode)) syserr("chmod");
        }
        if (!dgram) {
            if (listen(fd,o->backlog)) syserr("listen");
            message(2,"listening on %s",local?host:port);
            fd=accept_stream(fd,o);
        } else if (a->act!=RECV) {
            SocketName peer={.len=sizeof peer.sa};
            char byte;
            if (recvfrom(fd,&byte,1,MSG_PEEK,SA(peer),&peer.len)<0) syserr("recvfrom");
            if (peer.len && connect(fd,SA(peer),peer.len)) syserr("connect");
            a->end->once=a->act==FROM;
        }
    }
    a->end->datagram=dgram;
    if (!local) { export_socket(fd,0); export_socket(fd,1); }
    if (a->kind==SSL) a->end->tls=start_tls(fd,o,server,host);
    return fd;
}

static void terminal(int fd,Options *o,int save)
{
    struct termios t;
    if (!o->raw && o->echo<0 && o->icanon<0 && o->isig<0 &&
        o->opost<0 && o->icrnl<0 && o->onlcr<0) return;
    if (tcgetattr(fd,&t)) fail("tcgetattr(%d, %p): %s",fd,(void *)&t,strerror(errno));
    if (save && nt<8) {
        terms[nt].fd=fd;
        terms[nt++].old=t;
    }
    if (o->raw) {
        int echo=t.c_lflag&ECHO;
        cfmakeraw(&t);
        if (o->raw==1) t.c_lflag|=echo;
    }
#define BIT(field,bit,value) if ((value)>=0) t.field=(t.field&~(bit))|((value)?(bit):0)
    BIT(c_lflag,ECHO,o->echo);
    BIT(c_lflag,ICANON,o->icanon);
    BIT(c_lflag,ISIG,o->isig);
    BIT(c_oflag,OPOST,o->opost);
    BIT(c_iflag,ICRNL,o->icrnl);
    BIT(c_oflag,ONLCR,o->onlcr);
#undef BIT
    if (tcsetattr(fd,TCSANOW,&t)) syserr("tcsetattr");
}

static int makepty(Options *o,int *slave)
{
    int fd=posix_openpt(O_RDWR|O_NOCTTY|O_CLOEXEC);
    if (fd<0 || grantpt(fd) || unlockpt(fd)) syserr("openpty");
    char *name=ptsname(fd);
    if (!name) syserr("ptsname");
    *slave=open(name,O_RDWR|O_NOCTTY|O_CLOEXEC);
    if (*slave<0) syserr("open slave");
    terminal(*slave,o,0);
    if (o->mode_set && fchmod(*slave,o->mode)) syserr("fchmod");
    if (o->link) {
        struct stat st;
        if (!lstat(o->link,&st) && S_ISLNK(st.st_mode)) unlink(o->link);
        if (symlink(name,o->link)) syserr("symlink");
        if (o->unlink_end!=0) remember(o->link);
    }
    message(2,"PTY is %s",name);
    return fd;
}

static void program(Address *a)
{
    End *e=a->end;
    Options *o=&a->opt;
    int in,out,p[2],q[2];
    if (o->fdin<0 || o->fdout<0 || o->fdin>INT_MAX-2 || o->fdout>INT_MAX-2)
        fail("invalid child file descriptor");
    if (a->kind==SC_SHELL && !getenv("SHELL")) fail("SHELL variable undefined");
    if (o->pty) {
        e->w=e->r=makepty(o,&in);
        out=in;
        e->pty=1;
    } else if (o->pipes) {
        if (pipe2(p,O_CLOEXEC) || pipe2(q,O_CLOEXEC)) syserr("pipe");
        in=p[0]; e->w=p[1]; e->r=q[0]; out=q[1];
    } else {
        if (socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,p)) syserr("socketpair");
        e->r=e->w=p[0]; in=out=p[1];
    }
    pid_t parent=getpid(),pid=fork();
    if (pid<0) syserr("fork");
    if (!pid) {
        np=nt=nchild=0;
        signal(SIGINT,SIG_DFL); signal(SIGTERM,SIG_DFL); signal(SIGHUP,SIG_DFL);
        bos_pipe_as_given();
        if (prctl(PR_SET_PDEATHSIG,SIGTERM)<0 || getppid()!=parent) _exit(1);
        if (o->setsid && setsid()<0) syserr("setsid");
        if (o->ctty && ioctl(in,TIOCSCTTY,0)) syserr("TIOCSCTTY");
        if (o->path) setenv("PATH",o->path,1);
        /* Avoid overwriting the other pipe when fdin/fdout are explicit. */
        if (a->access==RW && o->fdin==out && in!=out) {
            out=fcntl(out,F_DUPFD_CLOEXEC,3);
            if (out<0) syserr("fcntl");
        }
        if ((a->access&WR) && dup2(in,o->fdin)<0) syserr("dup2");
        if ((a->access&RD) && dup2(out,o->fdout)<0) syserr("dup2");
        if ((a->access&WR) && fcntl(o->fdin,F_SETFD,0)<0) syserr("fcntl");
        if ((a->access&RD) && fcntl(o->fdout,F_SETFD,0)<0) syserr("fcntl");
        if (o->err && dup2(o->fdout,2)<0) syserr("dup2");
        if (a->kind==EXEC) {
            char **args=calloc(strlen(a->arg)+2,sizeof *args),*rest=a->arg,*arg;
            if (!args) syserr("calloc");
            int n=0;
            while ((arg=split(&rest," "))) if (*arg) args[n++]=decode(arg);
            if (!n) fail("empty command");
            char *path=args[0],*base=strrchr(path,'/');
            if (base) args[0]=base+1;
            execvp(path,args);
            fail("execvp(\"%s\", \"%s\"): %s",path,args[0],strerror(errno));
        }
        const char *shell=a->kind==SYSTEM?"/bin/sh":getenv("SHELL");
        execl(shell,shell,"-c",a->arg,(char *)NULL);
        syserr("exec");
    }
    children[nchild++]=pid;
    close(in);
    if (in!=out) close(out);
    if (a->access==RD && e->w!=e->r) { close(e->w); e->w=e->r; }
    if (a->access==WR && e->r!=e->w) { close(e->r); e->r=e->w; }
}

static int file_address(Address *a)
{
    char *path=a->arg;
    Options *o=&a->opt;
    struct stat st;
    if (o->unlink_first && unlink(path) && errno!=ENOENT) syserr("unlink");
    int exists=stat(path,&st)==0;
    int flags=o->flags|(a->access==RD?O_RDONLY:a->access==WR?O_WRONLY:O_RDWR);
    if (a->kind==CREATE) flags=O_CREAT|O_TRUNC|O_WRONLY;
    if (a->kind==GENERIC) {
        if (exists && S_ISSOCK(st.st_mode)) {
            a->kind=UNIXSOCK; a->act=CLIENT;
            return network(a);
        }
        flags|=exists?O_APPEND:O_CREAT;
    }
    if (a->kind==FIFO && !exists) {
        if (mkfifo(path,o->mode)) syserr("mkfifo");
        if (o->unlink_end!=0) remember(path);
    }
    if (a->kind==FIFO && exists && S_ISFIFO(st.st_mode) && o->unlink_end!=0)
        remember(path);
    int fd=open(path,flags|O_CLOEXEC,o->mode);
    if (fd<0) {
        message(0,"open(\"%s\", 0%o, 0%o): %s",path,flags,o->mode,strerror(errno));
        finish(cfg.sloppy?255:1);
    }
    if (o->unlink_end==1 && a->kind!=FIFO) remember(path);
    if (o->lock && flock(fd,o->lock)) syserr("flock");
    return fd;
}

static void open_end(End *e,char *s,int access,int side)
{
    *e=(End){.r=-1,.w=-1,.escape=-1};
    Address a=parse(s,access,e);
    Options *o=&a.opt;
    int fd=-1,p[2];
    switch (a.kind) {
    case STD:
        if (EQ(a.arg,"stdio") || EQ(a.arg,"-")) {
            e->r=access==WR?1:0;
            e->w=access==RD?0:1;
            message(2,"%s",access==RD?"using stdin for reading":access==WR?
                    "using stdout for writing":"reading from and writing to stdio");
        } else {
            fd=EQ(a.arg,"stdin")?0:EQ(a.arg,"stdout")?1:2;
            if (access!=(fd?WR:RD))
                message(1,"address is opened in %s mode but only supports %s",
                    access==RW?"read-write":access==WR?"write-only":"read-only",fd?"write-only":"read-only");
            message(2,"using %s for %s",fd==0?"stdin":fd==1?"stdout":"stderr",fd?"writing":"reading");
            if (access!=RW) e->r=e->w=fd;
            else if (fd) e->w=fd; else e->r=fd;
            fd=-1;
        }
        break;
    case FD: case ACCEPT: {
        char *end;
        long v=strtol(a.arg,&end,0);
        if (*end || end==a.arg || v<0 || v>INT_MAX) fail("error in FD number \"%s\"",a.arg);
        fd=(int)v;
        if (fcntl(fd,F_GETFD)<0) fail("fcntl(%d, F_SETFD, FD_CLOEXEC): %s",fd,strerror(errno));
        if (a.kind==ACCEPT) fd=accept_stream(fd,o);
        else message(2,"using file descriptor %d for %s",fd,access==RD?"reading":
                     access==WR?"writing":"reading and writing");
        break;
    }
    case PAIR: case FIFO:
        if (a.arg) fd=file_address(&a);
        else {
            if (a.kind==PAIR ? socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,p) : pipe2(p,O_CLOEXEC))
                syserr("pipe");
            e->r=p[0]; e->w=p[1];
            message(2,"writing to and reading from unnamed %s",a.kind==PAIR?"socketpair":"pipe");
        }
        break;
    case FILEOPEN: case CREATE: case GENERIC:
        fd=file_address(&a);
        break;
    case EXEC: case SYSTEM: case SC_SHELL:
        if (!side && o->nofork) fail("option nofork is not allowed here");
        program(&a); return;
    case PTY: {
        int slave;
        fd=makepty(o,&slave); e->pty=1;
        close(slave);
        if (o->waitslave) {
            struct pollfd watch={fd,POLLIN,0};
            while (poll(&watch,1,0)>0 && (watch.revents&POLLHUP)) {
                check_signal();
                poll(NULL,0,10);
            }
        }
        break;
    }
    default: fd=network(&a);
    }
    if (fd>=0) e->r=e->w=fd;
    fd=e->r>=0?e->r:e->w;
    if (o->seek && lseek(fd,o->offset,o->whence)<0)
        fail("lseek64(%d, %lld, %d): %s",fd,(long long)o->offset,o->whence,strerror(errno));
    if (a.kind!=PTY) terminal(fd,o,1);
    if (a.kind==FD && fd>2 && fcntl(fd,F_SETFD,FD_CLOEXEC)<0) syserr("fcntl");
}

typedef struct {
    End *src,*dst;
    unsigned char *buf,*data;
    size_t pos,len;
    int done,last;
    long long pause;
    unsigned long long bytes,packets;
} Flow;

static long long millis(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC,&ts);
    return (long long)ts.tv_sec*1000+ts.tv_nsec/1000000;
}

static void dump(Flow *f,int i)
{
    unsigned char *s=f->data;
    size_t n=f->len;
    if (cfg.dump[i]>=0) {
        size_t off=0;
        while (off<n) {
            ssize_t w=write(cfg.dump[i],s+off,n-off);
            if (w<=0) syserr("write dump");
            off+=w;
        }
    }
    if (!cfg.verbose && !cfg.hex) return;
    char ts[64];
    stamp(ts,1);
    fprintf(stderr,"%c %s  length=%zu from=%llu to=%llu\n",i?'<':'>',ts,n,f->bytes,f->bytes+n-1);
    if (cfg.hex) {
        for (size_t j=0;j<n;) {
            size_t start=j;
            do {
                fprintf(stderr," %02x",s[j++]);
            } while (j<n && j-start<16 && (!cfg.verbose || s[j-1]!='\n'));
            if (cfg.verbose) {
                fprintf(stderr,"%*s",(int)(50-3*(j-start)),"");
                for (;start<j;start++) fputc(isprint(s[start])?s[start]:'.',stderr);
            }
            fputc('\n',stderr);
        }
        if (cfg.verbose) fputs("--\n",stderr);
    } else {
        for (size_t j=0;j<n;j++) {
            unsigned char c=s[j];
            if (c=='\r') fputs("\\r",stderr);
            else if (c=='\\') fputs("\\\\",stderr);
            else if (c=='\a') fputs("\\a",stderr);
            else if (c=='\b') fputs("\\b",stderr);
            else if (c=='\f') fputs("\\f",stderr);
            else if (c=='\v') fputs("\\v",stderr);
            else fputc(c=='\n' || c=='\t' || isprint(c)?c:'.',stderr);
        }
    }
}

static void convert(Flow *f,size_t n)
{
    int from=f->src->lines,to=f->dst->lines;
    f->pos=f->len=0;
    for (size_t j=0;j<n;j++) {
        unsigned char c=f->buf[j];
        if (c==f->src->escape) { f->last=1; break; }
        if (from!=to) {
            if (from==2 && c=='\r') continue;
            if (from==1?c=='\r':c=='\n') {
                if (to==2) f->data[f->len++]='\r';
                c=to==1?'\r':'\n';
            }
        }
        f->data[f->len++]=c;
    }
}

/* One queued block per direction. A blocked writer must not prevent the
   opposite stream from being drained, including after a half-close. */
static void relay(Flow f[2])
{
    long long activity=millis(),closing=0;
    for (int i=0;i<2;i++) {
        if (!f[i].src || f[i].src->r<0 || f[i].dst->w<0) { f[i].done=1; continue; }
        f[i].buf=malloc((size_t)cfg.buf*3+1);
        if (!f[i].buf) syserr("malloc");
        f[i].data=f[i].buf+cfg.buf;
    }
    for (;;) {
        check_signal();
        long long now=millis(),wait=cfg.idle?activity+cfg.idle-now:INT_MAX;
        if (closing && closing-now<wait) wait=closing-now;
        if (wait<=0) break;
        struct pollfd p[2]={{-1,0,0},{-1,0,0}};
        int pending[2]={0};
        for (int i=0;i<2;i++) {
            Flow *x=&f[i];
            if (x->done) continue;
            if (x->pos<x->len) {
                p[i].fd=x->dst->w; p[i].events=POLLOUT;
            } else if (x->last) {
                End *d=x->dst;
                message(2,"socket %d (fd %d) is at EOF",i+1,x->src->r);
                if (!d->shut && d->tls) mbedtls_ssl_close_notify(&d->tls->ssl);
                if (d->shut==3) send(d->w,"",0,MSG_NOSIGNAL);
                else if (d->shut!=1 && d->w>=0 && !d->datagram) {
                    if (d->r!=d->w || d->shut==2) {
                        if (d->w>2) close(d->w);
                        d->w=-1;
                    } else shutdown(d->w,SHUT_WR);
                }
                x->done=1;
                closing=now+cfg.close_ms;
            } else if (x->pause>now) {
                if (x->pause-now<wait) wait=x->pause-now;
            } else {
                p[i].fd=x->src->r; p[i].events=POLLIN;
                if (x->src->tls && mbedtls_ssl_check_pending(&x->src->tls->ssl))
                    pending[i]=1;
            }
        }
        if (f[0].done && f[1].done) break;
        if (closing && closing-now<wait) wait=closing-now;
        if (pending[0] || pending[1]) wait=0;
        if (poll(p,2,wait==INT_MAX?-1:(int)wait)<0) {
            if (errno==EINTR) continue;
            syserr("poll");
        }
        for (int i=0;i<2;i++) {
            if (!p[i].revents && !pending[i]) continue;
            Flow *x=&f[i];
            End *s=x->src,*d=x->dst;
            if (p[i].events==POLLOUT) {
                size_t size=x->len-x->pos;
                if (size>4096 && !d->tls && !d->datagram) {
                    struct stat st;
                    if (!fstat(d->w,&st) && S_ISFIFO(st.st_mode)) size=4096;
                }
                if (!d->tls && !d->datagram && size>16384) size=16384;
                ssize_t n=d->tls?mbedtls_ssl_write(&d->tls->ssl,x->data+x->pos,size):
                    send(d->w,x->data+x->pos,size,MSG_DONTWAIT|MSG_NOSIGNAL);
                if (!d->tls && n<0 && errno==ENOTSOCK)
                    n=write(d->w,x->data+x->pos,size);
                if (n<0 && !d->tls && (errno==EINTR || errno==EAGAIN)) continue;
                if (n<=0) fail("write(%d, %p, %zu): %s",d->w,(void *)x->data,size,
                               d->tls?"TLS write failed":strerror(errno));
                x->pos+=n;
                activity=millis();
                continue;
            }
            size_t size=cfg.buf;
            if (s->limit && s->limit<size) size=s->limit;
            ssize_t n=s->tls?mbedtls_ssl_read(&s->tls->ssl,x->buf,size):read(s->r,x->buf,size);
            if (s->tls && n==MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) n=0;
            if (n<0 && !s->tls && s->pty && errno==EIO) n=0;
            if (n<0 && !s->tls && (errno==EINTR || errno==EAGAIN)) continue;
            if (n<0) fail("read(%d, %p, %zu): %s",s->r,(void *)x->buf,size,
                          s->tls?"TLS read failed":strerror(errno));
            if (!n) {
                if (s->datagram && !s->null_eof && !s->once && size) continue;
                if (s->ignore) x->pause=millis()+100;
                else x->last=1;
            } else {
                if (s->limit && !(s->limit-=n)) x->last=1;
                if (s->once) x->last=1;
                convert(x,n);
                if (x->len) {
                    dump(x,i);
                    x->packets++; x->bytes+=x->len;
                }
                activity=millis();
            }
        }
    }
    if (cfg.stats) {
        message(1,"statistics are experimental");
        int saved_level=cfg.level;
        cfg.level=3;
        for (int i=0;i<2;i++) if (f[i].src)
            message(3,"STATISTICS: %s: %llu packets(s), %llu byte(s)",
                i?"right to left":"left to right",f[i].packets,f[i].bytes);
        cfg.level=saved_level;
    }
}

static void usage(int depth)
{
    puts("Usage:\nsocat [options] <bi-address> <bi-address>\n"
         "Relay bytes in both directions. Use READ!!WRITE for separate endpoints.\n"
         "  -u / -U       copy only to the right / left\n"
         "  -b SIZE       bytes per read (default 8192)\n"
         "  -T SEC        stop after inactivity\n"
         "  -t SEC        allow time for replies after EOF (default 0.5)\n"
         "  -0 -4 -6      select automatic, IPv4 or IPv6 addressing\n"
         "  -d[ddd]       raise the log level, or set it with -d0 through -d4\n"
         "  -lf FILE -ls -ly -lm  select file, stderr, syslog or mixed logging\n"
         "  -lp NAME -lu -lh   customize log name, precision and host display\n"
         "  -v -x         show transferred text or hexadecimal bytes\n"
         "  -r FILE -R FILE    capture data going right or left\n"
         "  -L FILE -W FILE    acquire a lock immediately or wait for it\n"
         "  -D -s -g      show descriptors, tolerate errors, relax option checks\n"
         "  --statistics --experimental   report packet and byte counts\n"
         "  -V -h -hh -hhh -?  version or increasingly detailed help\n"
         "Addresses accept comma-separated options after the parameters.\n"
         "  - STDIO STDIN STDOUT STDERR FD:N ACCEPT-FD:N\n"
         "  OPEN:PATH CREATE:PATH GOPEN:PATH PIPE[:PATH] SOCKETPAIR PTY\n"
         "  EXEC:COMMAND SYSTEM:COMMAND SHELL:COMMAND\n"
         "  TCP[-CONNECT]:HOST:PORT TCP-LISTEN:PORT OPENSSL:HOST:PORT OPENSSL-LISTEN:PORT\n"
         "  UDP:HOST:PORT UDP-SENDTO:HOST:PORT UDP-LISTEN:PORT UDP-RECV:PORT UDP-RECVFROM:PORT\n"
         "  UNIX-CONNECT:PATH UNIX-LISTEN:PATH UNIX-CLIENT:PATH UNIX-SENDTO:PATH\n"
         "  UNIX-RECV:PATH UNIX-RECVFROM:PATH (also ABSTRACT in place of UNIX)");
    if (depth>1) puts("Common options\n  readbytes=COUNT escape=BYTE ignoreeof cr crlf raw rawer echo=0\n"
                      "  creat append trunc excl mode=OCTAL seek=OFFSET unlink-close\n"
                      "  bind=ADDRESS reuseaddr fork retry=N interval=SEC connect-timeout=SEC\n"
                      "  link=PATH wait-slave pty pipes stderr setsid ctty");
    if (depth>2) puts("Additional options\n  shut-none shut-close seek-end seek-cur nonblock rdonly wronly rdwr\n"
                      "  path fdin fdout icrnl onlcr icanon isig opost sourceport pf max-children\n"
                      "  nodelay keepalive broadcast reuseport backlog ipv6only verify cafile commonname cert key");
}

static int output_file(char *name,int flags)
{
    int fd=open(name,O_WRONLY|O_CREAT|O_CLOEXEC|flags,0666);
    if (fd<0) fail("open(\"%s\"): %s",name,strerror(errno));
    return fd;
}

static void lockfile(char *path,int wait)
{
    int fd;
    while ((fd=open(path,O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC,0644))<0) {
        if (!wait || errno!=EEXIST) fail("cannot lock file \"%s\": %s",path,strerror(errno));
        poll(NULL,0,100);
        check_signal();
    }
    remember(path);
    dprintf(fd,"%ld\n",(long)getpid());
    close(fd);
}

static void inspect_fd(int fd)
{
    struct stat st;
    if (fd<0 || fstat(fd,&st)) return;
    const char *type=S_ISREG(st.st_mode)?"file":S_ISFIFO(st.st_mode)?"pipe":
        S_ISSOCK(st.st_mode)?"socket":S_ISCHR(st.st_mode)?"chrdev":
        S_ISDIR(st.st_mode)?"dir":S_ISBLK(st.st_mode)?"blkdev":"unknown";
    char at[32],mt[32],ct[32];
    ctime_r(&st.st_atime,at);
    ctime_r(&st.st_mtime,mt);
    ctime_r(&st.st_ctime,ct);
    int flags=fcntl(fd,F_GETFL);
    dprintf(2,"%4d: %s\t%u,%u\t%llu\t0%o\t%lu\t%u\t%u\t%u,%u\t%lld\t%ld\t%lld"
            "\t%.24s\t%.24s\t%.24s\t%d\tx%06x\t%d\t%d",fd,type,
            major(st.st_dev),minor(st.st_dev),(unsigned long long)st.st_ino,
            (unsigned)st.st_mode,(unsigned long)st.st_nlink,st.st_uid,st.st_gid,
            major(st.st_rdev),minor(st.st_rdev),(long long)st.st_size,(long)st.st_blksize,
            (long long)st.st_blocks,at,mt,ct,fcntl(fd,F_GETFD),flags,fcntl(fd,F_GETOWN),fcntl(fd,F_GETSIG));
    if (S_ISFIFO(st.st_mode)) dprintf(2,"\tF_GETPIPE_SZ=%d",fcntl(fd,F_GETPIPE_SZ));
    struct pollfd p={fd,POLLIN|POLLOUT,0};
    if (poll(&p,1,0)>0) {
        dprintf(2,"\tpoll: %s%s",p.revents&POLLIN?"IN,":"",p.revents&POLLOUT?"OUT,":"");
        int n;
        if ((p.revents&POLLIN) && !ioctl(fd,FIONREAD,&n)) dprintf(2,"; FIONREAD=%d",n);
    }
    dprintf(2,"\n");
}

static void socat_main(int argc,char **argv)
{
    int dir=0,inspect=0,i;
    struct sigaction sa={.sa_handler=on_signal};
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT,&sa,NULL); sigaction(SIGTERM,&sa,NULL); sigaction(SIGHUP,&sa,NULL);
    for (i=1;i<argc;i++) {
        char *arg=argv[i];
        if (*arg!='-' || !arg[1] || arg[1]==',' || arg[1]=='!' || arg[1]==':') break;
        if (!strcmp(arg,"--statistics")) { cfg.stats=1; continue; }
        if (!strcmp(arg,"--experimental")) { cfg.experimental=1; continue; }
        char c=arg[1],*val=arg+2,key[4]={'-',c,0,0};
        if (c=='V') {
            puts("socat version 1.8.0.3 (bash-os)\nfeatures:");
            const char *features[]={"HELP","STATS","STDIO","FDNUM","FILE","CREAT","GOPEN",
                "TERMIOS","PIPE","SOCKETPAIR","UNIX","ABSTRACT_UNIXSOCKET","IP4","IP6",
                "TCP","UDP","LISTEN","SYSTEM","SHELL","EXEC","PTY","RETRY","MBEDTLS",NULL};
            for (int j=0;features[j];j++) printf("  #define WITH_%s 1\n",features[j]);
            fflush(stdout); finish(0);
        }
        if (c=='h' || c=='?') { usage(strlen(arg)-1); fflush(stdout); finish(0); }
        if (c=='d') {
            if (*val && !val[1] && *val>='0' && *val<='4') cfg.level=*val-'0';
            else if (strspn(val,"d")==strlen(val)) {
                cfg.level+=strlen(arg)-1;
                if (cfg.level>4) cfg.level=4;
            } else { usage(1); fflush(stdout); finish(0); }
            continue;
        }
        if (c=='l') {
            if (*val=='s') { cfg.log=2; cfg.syslog_mode=0; continue; }
            if (*val=='y' || *val=='m') {
                int facility=LOG_DAEMON;
                const char *name=val+1;
                if (EQ(name,"user")) facility=LOG_USER;
                else if (EQ(name,"auth")) facility=LOG_AUTH;
                else if (!strncasecmp(name,"local",5) && name[5]>='0' && name[5]<='7' && !name[6])
                    facility=LOG_LOCAL0+8*(name[5]-'0');
                else if (*name && !EQ(name,"daemon")) fail("unknown syslog facility \"%s\"",name);
                openlog(cfg.name,LOG_PID,facility);
                cfg.syslog_mode=*val=='y'?1:2;
                continue;
            }
            if (*val=='u') { cfg.micro=1; continue; }
            if (*val=='h') { cfg.host=1; continue; }
            if (*val!='f' && *val!='p') fail("unknown log option \"%s\"; use option \"-h\" for help",arg);
            key[2]=*val++;
        }
        if (strchr("bTtrRlLWS",c)) {
            if (!*val) {
                if (++i==argc) fail("option %s requires an argument; use option \"-h\" for help",key);
                val=argv[i];
            }
            switch (c) {
            case 'b': {
                unsigned long long n=number(key,val,0);
                if (n>LLONG_MAX) fail("buffer size option (-b) to big - %llu (max is %lld)",n,LLONG_MAX);
                if (n>64*1024*1024) fail("buffer size too large");
                cfg.buf=n; break;
            }
            case 'T': cfg.idle=milliseconds(key,val); break;
            case 't': cfg.close_ms=milliseconds(key,val); break;
            case 'l': if (key[2]=='p') cfg.name=val; else cfg.log=output_file(val,O_APPEND); break;
            case 'r': case 'R': cfg.dump[c=='R']=output_file(val,O_TRUNC); break;
            case 'L': case 'W': lockfile(val,c=='W'); break;
            case 'S': (void)number(key,val,0); break;
            }
            continue;
        }
        if (!strchr("uUvxDgs046",c)) fail("unknown option \"%s\"; use option \"-h\" for help",arg);
        if (*val) {
            dprintf(2,"Do not merge single character options, i.e. use \"-%c -%c\" instead of \"-%c%c\"\n",c,*val,c,*val);
            finish(1);
        }
        switch (c) {
        case 'u': case 'U':
            if (dir && dir!=c) fail("-U and -u must not be combined");
            dir=c; break;
        case 'v': cfg.verbose=1; break;
        case 'x': cfg.hex=1; break;
        case 'g': cfg.group=1; break;
        case 's': cfg.sloppy=1; break;
        case 'D': inspect=1; break;
        default: cfg.family=c=='6'?AF_INET6:c=='4'?AF_INET:AF_UNSPEC;
        }
    }
    if (argc-i!=2) fail("exactly 2 addresses required (there are %d); use option \"-h\" for help",argc-i);
    char pid[32];
    snprintf(pid,sizeof pid,"%ld",(long)getpid());
    setenv("SOCAT_PID",pid,1); setenv("SOCAT_PPID",pid,1);
    End ends[2][2],*reader[2],*writer[2];
    for (int j=0;j<2;j++) {
        int mode=!dir?RW:(dir=='U')==j?RD:WR;
        char *right=strdup(argv[i+j]);
        if (!right) syserr("strdup");
        char *left=split(&right,"!!");
        reader[j]=writer[j]=&ends[j][0];
        if (right && mode==RW) {
            writer[j]=&ends[j][1];
            open_end(reader[j],left,RD,j);
            open_end(writer[j],right,WR,j);
        } else {
            if (right) message(1,"unidirectional open of dual address");
            open_end(reader[j],right && mode==WR?right:left,mode,j);
        }
    }
    if (inspect) {
        dprintf(2,"  FD  type\tdevice\tinode\tmode\tlinks\tuid\tgid\trdev\tsize\tblksize\tblocks"
                "\tatime\t\t\t\tmtime\t\t\t\tctime\t\t\t\tcloexec\tflags\tsigown\tsigio\n");
        for (int j=0;j<2;j++) {
            inspect_fd(reader[j]->r);
            if (reader[j]->r!=writer[j]->w) inspect_fd(writer[j]->w);
        }
    }
    message(2,"starting data transfer loop with FDs [%d,%d] and [%d,%d]",
            reader[0]->r,writer[0]->w,reader[1]->r,writer[1]->w);
    Flow f[2]={{.src=dir=='U'?NULL:reader[0],.dst=writer[1]},
               {.src=dir=='u'?NULL:reader[1],.dst=writer[0]}};
    if (f[0].src && f[1].src && reader[0]->r==reader[1]->r && writer[0]->w==writer[1]->w)
        f[1].src=NULL;
    if (cfg.syslog_mode==2) cfg.syslog_mode=1;
    relay(f);
    int rc=0;
    long long deadline=millis()+cfg.close_ms;
    for (int j=0;j<nchild;j++) {
        int status;
        pid_t result;
        while ((result=waitpid(children[j],&status,WNOHANG))==0 && millis()<deadline) {
            check_signal();
            poll(NULL,0,5);
        }
        if (result>0 && WIFEXITED(status) && WEXITSTATUS(status)) {
            message(1,"waitpid(): child %ld exited with status %d",(long)result,WEXITSTATUS(status));
            rc=1;
        }
    }
    message(2,"exiting with status %d",rc);
    finish(rc);
}

int socat_builtin(WORD_LIST *list) { return bos_run_apart(list,socat_main); }
char *socat_doc[]={"Transfer data between two addresses. Use -h for syntax and supported types.",NULL};
struct builtin socat_struct={"socat",socat_builtin,BUILTIN_ENABLED,socat_doc,
                              "socat [options] <bi-address> <bi-address>",0};
