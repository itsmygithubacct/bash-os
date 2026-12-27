/* SPDX-License-Identifier: MIT */
#include <poll.h>
#include <fcntl.h>

/* Serbian letters are two-byte UTF-8 sequences. Adjacent capitals affect
   the second letter of each uppercase digraph. */
static int
capital (const unsigned char *p)
{
    return (*p>='A' && *p<='Z') || (p[0]==0xd0 && p[1]>=0x80 && p[1]<0xb0);
}

static const char *
latin (const char *s)
{
    static const char *letters="АБВГДЂЕЖЗИЈКЛЉМНЊОПРСТЋУФХЦЧЏШабвгдђежзијклљмнњопрстћуфхцчџш";
    static const char *values[]={
        "A","B","V","G","D","Đ","E","Ž","Z","I","J","K","L","Lj","M","N","Nj","O","P","R","S","T","Ć","U","F","H","C","Č","Dž","Š",
        "a","b","v","g","d","đ","e","ž","z","i","j","k","l","lj","m","n","nj","o","p","r","s","t","ć","u","f","h","c","č","dž","š"};
    Buffer result={0};
    int upper=0;
    for (const unsigned char *p=(const unsigned char *)s;*p;) {
        int cap=capital (p);
        if ((*p==0xd0 || *p==0xd1) && p[1]) {
            int i=0;
            while (letters[2*i] && memcmp (letters+2*i,p,2)) i++;
            if (letters[2*i]) {
                const char *v=values[i];
                if (upper || capital (p+2)) {
                    if (i==13) v="LJ";
                    if (i==16) v="NJ";
                    if (i==28) v="DŽ";
                }
                add (&result,v); p+=2; upper=cap; continue;
            }
        }
        buffer_byte (&result,*p++);
        upper=cap;
    }
    return result.s?result.s:"";
}

static void
latin_stream (void)
{
    char *data=read_file ("-",0);
    const char *code=locale_code ();
    if (extended (data) && !EQ (code,"UTF-8"))
        error_out (0,"input is not valid in \"%s\" encoding: %s",code,strerror (EILSEQ));
    iconv_t cd=iconv_open ("UTF-8","UTF-8");
    char *s=data, buf[4096];
    size_t left=strlen (s);
    while (left && cd!=(iconv_t)-1) {
        size_t room=sizeof buf;
        char *q=buf;
        if (iconv (cd,&s,&left,&q,&room)==(size_t)-1 && errno!=E2BIG)
            error_out (0,"input is not valid in \"%s\" encoding: %s",code,strerror (errno));
    }
    if (cd!=(iconv_t)-1) iconv_close (cd);
    fputs (latin (data),stdout);
}

static void
environment (const char *key, const char *value)
{
    char name[64];
    snprintf (name,sizeof name,"%s_%s",command=='x'?"MSGFILTER":"MSGEXEC",key);
    if (value) setenv (name,value,1);
    else unsetenv (name);
}

static int
subprocess (Message *m, int index)
{
    int input[2], output[2], report[2], capture=command=='x';
    const char *s=translation (m,index), *name=args.operands[0];
    if (opt.newline) s=fmt ("%s\n",s);
    if (pipe (input) || (capture && pipe (output)) || pipe (report)
        || fcntl (report[1],F_SETFD,FD_CLOEXEC)<0) error_out (0,"%s",strerror (errno));
    pid_t pid=fork ();
    if (pid<0) error_out (0,"%s",strerror (errno));
    if (!pid) {
        signal (SIGPIPE,SIG_DFL);
        close (report[0]); close (input[1]);
        if (dup2 (input[0],0)<0) _exit (127);
        if (input[0]!=0) close (input[0]);
        if (capture) {
            close (output[0]);
            if (dup2 (output[1],1)<0) _exit (127);
            if (output[1]!=1) close (output[1]);
        }
        extern char **environ;
        environment ("MSGCTXT",m->ctx);
        environment ("MSGID",m->id);
        environment ("MSGID_PLURAL",m->plural);
        environment ("PLURAL_FORM",m->plural?fmt ("%d",index):NULL);
        environment ("LOCATION",fmt ("%s:%d",m->origin,m->po_line));
        bos_exec_program (name,args.operands,environ,0);
        int err=errno;
        if (err==ENOENT && !strchr (name,'/') && bos_program_builtin (name)) {
            close (report[1]);
            bos_run_builtin (name,args.operands,environ);
            _exit (127);
        }
        ssize_t sent=write (report[1],&err,sizeof err);
        (void)sent;
        _exit (127);
    }
    close (report[1]); close (input[0]);
    if (capture) close (output[1]);
    int err=0;
    ssize_t got;
    do got=read (report[0],&err,sizeof err); while (got<0 && errno==EINTR);
    close (report[0]);
    /* Drain stdout while feeding stdin. A filter can write more than the
       pipe capacity before consuming its first byte. */
    size_t left=strlen (s);
    Buffer result={0};
    struct pollfd io[]={{input[1],POLLOUT,0},{capture?output[0]:-1,POLLIN,0}};
    if (!left) { close (input[1]); io[0].fd=-1; }
    while (io[0].fd>=0 || io[1].fd>=0) {
        if (poll (io,2,-1)<0) {
            if (errno==EINTR) continue;
            error_out (0,"%s",strerror (errno));
        }
        if (io[0].revents) {
            ssize_t n=write (io[0].fd,s,left>4096?4096:left);
            if (n>0) { s+=n; left-=n; }
            if (!left || (n<0 && errno!=EINTR)) { close (io[0].fd); io[0].fd=-1; }
        }
        if (io[1].revents) {
            char buf[8192];
            ssize_t n=read (io[1].fd,buf,sizeof buf);
            if (n>0) append (&result,buf,n);
            else if (!n || errno!=EINTR) { close (io[1].fd); io[1].fd=-1; }
        }
    }
    int status;
    while (waitpid (pid,&status,0)<0) if (errno!=EINTR) error_out (0,"%s",strerror (errno));
    if (got>0) error_out (0,"%s subprocess failed: %s",name,strerror (err));
    int rc=WIFEXITED (status)?WEXITSTATUS (status):128+WTERMSIG (status);
    if (capture) {
        if (rc) error_out (0,"%s subprocess terminated with exit code %d",name,rc);
        if (opt.newline && result.n && result.s[result.n-1]=='\n') result.s[--result.n]=0;
        m->translations.v[index]=result.s?result.s:"";
    }
    return rc;
}

static const char *
replace_quotes (const char *s, int bold)
{
    Buffer b={0};
    while (*s) {
        const char *end=NULL;
        if (*s=='"' || *s=='`') {
            end=strchr (s+1,*s=='"'?'"':'\'');
            if (end && *s=='`' && memchr (s+1,'`',end-s-1)) end=NULL;
        }
        if (!end) { buffer_byte (&b,*s++); continue; }
        add (&b,*s=='"'?"“":"‘");
        if (bold) add (&b,"\033[1m");
        append (&b,s+1,end-s-1);
        if (bold) add (&b,"\033[0m");
        add (&b,*s=='"'?"”":"’");
        s=end+1;
    }
    return b.s?b.s:"";
}

static void
filter_catalog (Messages a)
{
    int status=0;
    const char *name=args.operands[0];
    int quoting=command=='x' && (EQ (name,"quot") || EQ (name,"boldquot"));
    if (command=='x' && !quoting && !EQ (name,"recode-sr-latin")) locale_warning (a);
    if (command=='x' || !EQ (name,"0")) signal (SIGPIPE,SIG_IGN);
    for (int i=0;i<a.n;i++) {
        Message *m=a.v[i];
        if (opt.keep && header_entry (m)) continue;
        for (int j=0;j<m->translations.n;j++) {
            const char *s=translation (m,j);
            if (command=='f' && EQ (name,"0")) { fputs (s,stdout); fputc (0,stdout); }
            else if (quoting) m->translations.v[j]=replace_quotes (s,EQ (name,"boldquot"));
            else if (command=='x' && EQ (name,"recode-sr-latin")) m->translations.v[j]=latin (s);
            else {
                int rc=subprocess (m,j);
                if (rc>status) status=rc;
            }
        }
    }
    bos_pipe_as_given ();
    if (status) _exit (status);
}
