/* SPDX-License-Identifier: MIT */
/* Root's su with its real account, environment, session and credential code.
 * Only syscall/device/account file boundaries are replaced. What an ordinary
 * user's su does is tested by su-service.py. */
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>
#include "_monocypher_monocypher-ed25519.h"

#define CHECK(x) do { if (!(x)) { fprintf(stderr,"FAIL %s:%d: %s\n",__FILE__,__LINE__,#x); abort(); } } while (0)
volatile sig_atomic_t terminating_signal;
static pid_t owner;
static int owned, fail, login_expected, keep_expected, real_exec;
static int stage, authfd=-1, quiet, range_fallback;
static int *events;
enum { MINT, CONSUME, GROUPS, GID, UID, EXEC, TOKEN_WIPE, EVENT_COUNT };
static uid_t target_uid=4242, seen_uid;
static gid_t target_gid=4343, seen_gid;
static const char *shell="/bin/sh", *command="exit 37";
/* Option checks: expected exec, groups and /etc/shells for su options. */
static const char *exp_argv[6], *exp_shell, *exp_kept;
static int use_exp, exp_ngroups=-1;
static gid_t want_gid, exp_groups[8];
#define WANT_GID (want_gid?want_gid:target_gid)
static char workdir[PATH_MAX], initial_dir[PATH_MAX];
static FILE *fixture_fopen(const char *path,const char *mode) {
  char text[2048];
  if (!strcmp(path,"/fixture/passwd"))
    snprintf(text,sizeof text,"fixture:x:%u:%u:Fixture:%s:%s\nweb.adm:x:4545:4646:Dotted:/nonexistent:/bin/sh\n",target_uid,target_gid,workdir,shell);
  else if (!strcmp(path,"/etc/group"))
    snprintf(text,sizeof text,"extra:x:%u:fixture\nprimary:x:%u:fixture\ngrpa:x:5555:\ngrpb:x:6666:\n",owned?target_gid:4444,target_gid);
  else if (!strcmp(path,"/fixture/login.defs"))
    strcpy(text,"ENV_PATH PATH=/fixture/bin\nUSERGROUPS_ENAB yes\n");
  else if (!strcmp(path,"/etc/environment"))
    strcpy(text,"# comment\nexport SYSTEM=\"a b\"  # more\nnot a setting\n");
  else if (!strcmp(path,"/etc/default/locale")){errno=ENOENT;return NULL;}
  else return fopen(path,mode);
  if(fail==20){errno=EACCES;return NULL;}
  FILE *f=tmpfile();CHECK(f);CHECK(fputs(text,f)>=0);rewind(f);return f;
}
static uid_t fixture_getuid(void) { return 0; }
static uid_t fixture_geteuid(void) { return fail==9?1000:0; }
static int fixture_setgroups(size_t n,const gid_t *g) {
  CHECK(getpid()!=owner);CHECK(stage++==0);CHECK(events[CONSUME]);events[GROUPS]++;
  if(exp_ngroups>=0){CHECK(n==(size_t)exp_ngroups);for(size_t i=0;i<n;i++)CHECK(g[i]==exp_groups[i]);}
  else CHECK(n==2 && g[0]==(owned?target_gid:4444) && g[1]==target_gid);
  if(fail==3){errno=EPERM;return -1;}return 0;
}
static int fixture_setresgid(gid_t r,gid_t e,gid_t s) {
  CHECK(stage++==1);events[GID]++;CHECK(r==WANT_GID && r==e && e==s);
  if(fail==4){errno=EPERM;return -1;}seen_gid=r;return owned?setresgid(r,e,s):0;
}
static int fixture_setresuid(uid_t r,uid_t e,uid_t s) {
  CHECK(stage++==2);events[UID]++;CHECK(r==target_uid && r==e && e==s);
  if(fail==5){errno=EPERM;return -1;}seen_uid=r;return owned?setresuid(r,e,s):0;
}
static int fixture_getresuid(uid_t *r,uid_t *e,uid_t *s) { *r=*e=*s=seen_uid+(fail==6);return 0; }
static int fixture_getresgid(gid_t *r,gid_t *e,gid_t *s) { *r=*e=*s=seen_gid;return 0; }
#define fopen fixture_fopen
#define geteuid fixture_geteuid
#define setgroups fixture_setgroups
#define setresgid fixture_setresgid
#define setresuid fixture_setresuid
#define getresuid fixture_getresuid
#define getresgid fixture_getresgid
#include "common/bashcred_privdrop.h"
#undef geteuid
#undef setgroups
#undef setresgid
#undef setresuid
#undef getresuid
#undef getresgid
#include "../loadables/_bashauth/passwd_lookup.c"
#undef fopen

static int fixture_open(const char *path,int flags,...) {
  if (!strcmp(path,"/dev/bashos-auth")) {
    CHECK(flags==(O_RDWR|O_CLOEXEC));
    if(fail==1){errno=ENOENT;return -1;}
    authfd=open("/dev/null",flags);return authfd;
  }
  return open(path,flags,0600);
}
static int fixture_close(int fd) {
  if(fd==authfd)authfd=-1;
  return close(fd);
}
#include "../loadables/_bashauth/pwverify.c"
#include "../loadables/_bashauth/cred_exec.c"
static int fixture_ioctl(int fd,unsigned long op,...);
static int fixture_execve(const char *p,char *const *argv,char *const *env);
static void fixture_explicit_bzero(void *p,size_t n);
static long fixture_syscall(long n,...) {
  CHECK(n==SYS_close_range);   /* the only one outside the service */
  if(range_fallback){errno=ENOSYS;return -1;}
  return syscall(n,3U,~0U,0U);
}
static pid_t fixture_fork(void) { if(fail==12){errno=EAGAIN;return -1;}return fork(); }
static pid_t fixture_waitpid(pid_t p,int *status,int flags) {
  if(fail==13){fail=0;errno=EINTR;return -1;}return waitpid(p,status,flags);
}
static struct dirent *fixture_readdir(DIR *d) {
  if(fail==14 && getpid()!=owner){errno=EIO;return NULL;}
  return readdir(d);
}
#define getuid fixture_getuid
#define fopen fixture_fopen
#define open fixture_open
#define close fixture_close
#define ioctl fixture_ioctl
#define execve fixture_execve
#define syscall fixture_syscall
#define fork fixture_fork
#define waitpid fixture_waitpid
#define readdir fixture_readdir
#define explicit_bzero fixture_explicit_bzero
#include SU_SOURCE
#undef explicit_bzero
#undef getuid
#undef fopen
#undef open
#undef close
#undef ioctl
#undef execve
#undef syscall
#undef fork
#undef waitpid
#undef readdir

static void fixture_explicit_bzero(void *p,size_t n) {
  const struct bsu_auth_token_req *r=p;
  int token=n==sizeof *r && r->purpose==BSU_AUTH_TOKEN_SU && !strcmp(r->user,"fixture");
  explicit_bzero(p,n);
  for(size_t i=0;i<n;i++)CHECK(((unsigned char *)p)[i]==0);
  if(token)events[TOKEN_WIPE]++;
}
static int fixture_ioctl(int fd,unsigned long op,...) {
  va_list ap;va_start(ap,op);struct bsu_auth_token_req *r=va_arg(ap,void *);va_end(ap);
  if(op!=BSU_AUTH_IOC_MINT_TOKEN && op!=BSU_AUTH_IOC_CONSUME_TOKEN)return ioctl(fd,op,r);
  CHECK(fd==authfd && (fcntl(fd,F_GETFD)&FD_CLOEXEC));
  CHECK(r->uid==target_uid && r->gid==target_gid && r->purpose==2);
  CHECK(!strcmp(r->user,"fixture") && r->flags==0 && r->reserved==0);
  if(op==BSU_AUTH_IOC_MINT_TOKEN) {
    events[MINT]++;CHECK(r->expires_sec==5);
    for(int i=0;i<32;i++)CHECK(!r->token[i]);
    if(fail==2){errno=EACCES;return -1;}
    memset(r->token,0xa7,32);return 0;
  }
  CHECK(op==BSU_AUTH_IOC_CONSUME_TOKEN);events[CONSUME]++;CHECK(r->expires_sec==0);
  for(int i=0;i<32;i++)CHECK(r->token[i]==0xa7);
  if(fail==7){errno=EACCES;return -1;}return 0;
}
static const char *envvalue(char *const *env,const char *key) {
  size_t n=strlen(key);for(;*env;env++)if(!strncmp(*env,key,n)&&(*env)[n]=='=')return *env+n+1;return NULL;
}
static int fixture_execve(const char *p,char *const *argv,char *const *env) {
  events[EXEC]++;CHECK(stage==3 && seen_uid==target_uid && seen_gid==WANT_GID);
  CHECK(authfd==-1);
  CHECK(!strcmp(p,exp_shell));
  int n=0;for(;exp_argv[n];n++)CHECK(argv[n] && !strcmp(argv[n],exp_argv[n]));CHECK(!argv[n]);
  CHECK(!strcmp(envvalue(env,"HOME"),keep_expected?"/callers/home":workdir));
  CHECK(!strcmp(envvalue(env,"USER"),keep_expected?"caller":"fixture"));
  CHECK(!strcmp(envvalue(env,"LOGNAME"),keep_expected?"caller":"fixture"));
  if(!keep_expected)CHECK(!strcmp(envvalue(env,"SHELL"),exp_shell));
  CHECK(!strcmp(envvalue(env,"PATH"),login_expected?"/fixture/bin":"/callers/path"));
  CHECK(!strcmp(envvalue(env,"TERM"),"fixture-term"));
  CHECK(!strcmp(envvalue(env,"MAIL"),"/var/mail/fixture"));
  CHECK(!strcmp(envvalue(env,"SYSTEM"),"a b"));
  CHECK(!!envvalue(env,"SAFE")==!login_expected);
  if(exp_kept)CHECK(!strcmp(envvalue(env,exp_kept),"kept-too"));
  /* What ld.so drops for a setuid program always goes; startup files only
     when the target is root, whom the fixture account is not. */
  CHECK(!envvalue(env,"LD_PRELOAD") && !envvalue(env,"TMPDIR"));
  CHECK(!!envvalue(env,"BASH_ENV")==!login_expected);
  char cwd[PATH_MAX];CHECK(getcwd(cwd,sizeof cwd));CHECK(!strcmp(cwd,login_expected?workdir:initial_dir));
  for(int fd=3;fd<=511;fd++)CHECK(fcntl(fd,F_GETFD)==-1 && errno==EBADF);
  sigset_t mask;CHECK(sigprocmask(SIG_SETMASK,NULL,&mask)==0);
  for(int sig=1;sig<NSIG;sig++)CHECK(!sigismember(&mask,sig));
  struct sigaction sa;CHECK(sigaction(SIGPIPE,NULL,&sa)==0 && sa.sa_handler==SIG_DFL);
  if(real_exec)return execve(p,argv,env);
  _exit(37);
}
void builtin_error(const char *fmt,...) {
  if(quiet)return;va_list ap;va_start(ap,fmt);vfprintf(stderr,fmt,ap);va_end(ap);fputc('\n',stderr);
}
void builtin_warning(const char *fmt,...) { (void)fmt; }
int interactive_shell, job_control;
char *the_printed_command_except_trap;
struct builtin *current_builtin;
void restore_original_signals(void) { abort(); }  /* for runuser only */
pid_t make_child(char *name,int flags) { (void)name;(void)flags;abort(); }
int stop_pipeline(int async,void *c) { (void)async;(void)c;abort(); }
int wait_for(pid_t p,int flags) { (void)p;(void)flags;abort(); }
static int dispatch(int n,char **args) {
  WORD_LIST list[8];WORD_DESC words[8];CHECK(n<=8);
  for(int i=0;i<n;i++){words[i].word=args[i];list[i].word=&words[i];list[i].next=i+1<n?&list[i+1]:NULL;}
  return su_builtin(n?list:NULL);
}
static void expect(const char *sh,const char *a0,const char *a1,const char *a2,const char *a3) {
  exp_shell=sh;exp_argv[0]=a0;exp_argv[1]=a1;exp_argv[2]=a2;exp_argv[3]=a3;exp_argv[4]=NULL;
}
/* One command, in a session of its own, or the shell itself. */
static int call(void) {
  char *args[8];int n=0;static char zero[300];
  const char *base=strrchr(shell,'/');
  snprintf(zero,sizeof zero,"%s%s",login_expected?"-":"",base?base+1:shell);
  expect(shell,zero,command?"-c":NULL,command,NULL);
  if(login_expected)args[n++]="--login";
  if(keep_expected)args[n++]="-m";
  if(command){args[n++]="-c";args[n++]=(char *)command;}
  args[n++]="fixture";return dispatch(n,args);
}
static int fd_count(void) { DIR *d=opendir("/proc/self/fd");CHECK(d);int n=0;while(readdir(d))n++;closedir(d);return n; }
static void reset(void) {
  exp_ngroups=-1;want_gid=0;exp_kept=NULL;memset(exp_argv,0,sizeof exp_argv);
  memset(events,0,EVENT_COUNT*sizeof *events);stage=0;fail=0;owned=0;real_exec=0;login_expected=0;keep_expected=0;
  command="exit 37";shell="/bin/sh";
}
static int quiet_dispatch(int n,char **args) {
  fflush(stdout);int saved=dup(1),null=open("/dev/null",O_WRONLY);CHECK(saved>=0 && null>=0);
  dup2(null,1);close(null);quiet=1;int rc=dispatch(n,args);fflush(stdout);quiet=0;dup2(saved,1);close(saved);return rc;
}
/* Runs su with stderr captured; expects status 1 and exactly MSG then
   util-linux's "Try" line. */
static void usage_err(const char *msg,int n,char **args) {
  FILE *t=tmpfile();CHECK(t);fflush(stderr);int saved=dup(2);CHECK(saved>=0 && dup2(fileno(t),2)==2);
  int rc=dispatch(n,args);fflush(stderr);dup2(saved,2);close(saved);
  char got[512]={0};rewind(t);size_t len=fread(got,1,sizeof got-1,t);fclose(t);got[len]=0;
  char want[512];snprintf(want,sizeof want,"%s\nTry 'su --help' for more information.\n",msg);
  if(rc!=1 || strcmp(got,want))fprintf(stderr,"su %s: rc=%d stderr=[%s]\n",args[0],rc,got);
  CHECK(rc==1);CHECK(!strcmp(got,want));
}
#define ARGS(...) ((char *[]){__VA_ARGS__})
#define NARGS(...) (int)(sizeof((char *[]){__VA_ARGS__})/sizeof(char *))
#define SU(...) dispatch(NARGS(__VA_ARGS__),ARGS(__VA_ARGS__))
/* util-linux 2.41 su options (r95-q-002): parsing, then the effect on the
   transition the fixture observes. The token is checked unchanged by
   fixture_ioctl on every successful run. */
static void option_checks(void) {
  /* --help after every option form prints usage and exits 0. */
  const char *forms[][2]={{"-m",0},{"-p",0},{"--preserve-environment",0},{"-f",0},{"--fast",0},
    {"-s","/bin/sh"},{"--shell=/bin/sh",0},{"-g","grpa"},{"--group=grpa",0},{"-G","grpa"},{"--supp-group=grpa",0},
    {"-P",0},{"--pty",0},{"-T",0},{"--no-pty",0},{"-w","PATH"},{"--whitelist-environment=PATH",0},
    {"--session-command=true",0},{"--command=true",0},{"--pres",0},{"-mfc","true"}};
  for(size_t i=0;i<sizeof forms/sizeof forms[0];i++) {
    reset();char *a[3]={(char *)forms[i][0],(char *)forms[i][1],"--help"};
    CHECK(forms[i][1]?quiet_dispatch(3,a)==0:quiet_dispatch(2,(char *[]){a[0],"--help"})==0);
    CHECK(!events[EXEC]);
  }
  CHECK(quiet_dispatch(1,ARGS("-V"))==0);
  /* Malformed option use is a usage error before anything else: getopt_long
     wording, the "Try" line and status 1, as util-linux su (r96-a2-005). */
  reset();
  usage_err("option '--s' is ambiguous; possibilities: '--session-command' '--shell' '--supp-group'",2,ARGS("--s","fixture"));
  usage_err("option '--s=x' is ambiguous; possibilities: '--session-command' '--shell' '--supp-group'",2,ARGS("--s=x","fixture"));
  usage_err("option '--p' is ambiguous; possibilities: '--preserve-environment' '--pty'",1,ARGS("--p"));
  usage_err("option requires an argument -- 's'",1,ARGS("-s"));
  usage_err("option requires an argument -- 'c'",1,ARGS("-c"));
  usage_err("option '--shell' requires an argument",1,ARGS("--shell"));
  usage_err("option '--shell' requires an argument",1,ARGS("--sh"));
  usage_err("option '--command' requires an argument",1,ARGS("--c"));
  usage_err("option '--fast' doesn't allow an argument",2,ARGS("--fast=x","fixture"));
  usage_err("option '--preserve-environment' doesn't allow an argument",1,ARGS("--pres=1"));
  usage_err("invalid option -- 'x'",2,ARGS("-x","fixture"));
  usage_err("invalid option -- 'x'",2,ARGS("-mx","fixture"));
  usage_err("unrecognized option '--nope'",2,ARGS("--nope","fixture"));
  usage_err("unrecognized option '--bogus=1'",1,ARGS("--bogus=1"));
  CHECK(!events[EXEC]);
  /* -s, -f, --command= and --session-command shape the exec, and the words
     after the user name are the shell's. */
  reset();login_expected=1;expect("/bin/alt","-alt","-f","-c","exit 37");
  CHECK(SU("-","-s","/bin/alt","-f","--command=exit 37","fixture")==37);CHECK(events[EXEC]==1 && events[CONSUME]==1);
  reset();expect("/bin/sh","sh","-c","exit 37",NULL);
  CHECK(SU("fixture","--session-command","exit 37")==37);CHECK(events[EXEC]==1);
  reset();expect("/bin/sh","sh","-c","exit 37",NULL);
  CHECK(SU("-P","fixture","-c","exit 37")==37);CHECK(events[EXEC]==1);
  reset();login_expected=1;expect("/bin/sh","-sh","-f",NULL,NULL);
  CHECK(SU("-f","-","fixture")==37);CHECK(events[EXEC]==1);
  reset();expect("/bin/sh","sh","-x","file",NULL);
  CHECK(SU("--","fixture","-x","file")==37);CHECK(events[EXEC]==1);
  /* -m/-p uses $SHELL; --login wins over -m. */
  reset();keep_expected=1;expect("/bin/alt","alt","-c","exit 37",NULL);
  CHECK(SU("--shell=/bin/alt","-mc","exit 37","fixture")==37);CHECK(events[EXEC]==1);
  setenv("SHELL","/bin/envsh",1);
  reset();keep_expected=1;expect("/bin/envsh","envsh",NULL,NULL,NULL);
  CHECK(SU("-p","fixture")==37);CHECK(events[EXEC]==1);
  reset();login_expected=1;expect("/bin/sh","-sh",NULL,NULL,NULL);
  CHECK(SU("-m","-l","fixture")==37);CHECK(events[EXEC]==1);
  unsetenv("SHELL");
  /* -w keeps the listed names, but none that the loader would drop. */
  setenv("WLVAR","kept-too",1);
  reset();login_expected=1;exp_kept="WLVAR";expect("/bin/sh","-sh",NULL,NULL,NULL);
  CHECK(SU("-l","-w","WLVAR,LD_PRELOAD,HOME","fixture")==37);CHECK(events[EXEC]==1);
  reset();login_expected=1;exp_kept="WLVAR";expect("/bin/sh","-sh",NULL,NULL,NULL);
  CHECK(SU("-l","-w","TMPDIR","--whitelist-environment=WLVAR","fixture")==37);CHECK(events[EXEC]==1);
  unsetenv("WLVAR");
  /* -g/-G replace the supplementary list; -g, else the first -G, is the
     primary group. The authentication token still names the target. */
  reset();expect("/bin/sh","sh",NULL,NULL,NULL);
  want_gid=5555;exp_ngroups=2;exp_groups[0]=5555;exp_groups[1]=6666;
  CHECK(SU("-g","grpa","--supp-group=grpb","fixture")==37);CHECK(events[GROUPS]==1 && events[MINT]==1);
  reset();expect("/bin/sh","sh",NULL,NULL,NULL);
  want_gid=6666;exp_ngroups=2;exp_groups[0]=6666;exp_groups[1]=5555;
  CHECK(SU("-G","grpb","-Ggrpa","fixture")==37);CHECK(events[GROUPS]==1);
  reset();expect("/bin/sh","sh",NULL,NULL,NULL);
  want_gid=6666;exp_ngroups=1;exp_groups[0]=6666;
  CHECK(SU("--group","grpb","fixture")==37);CHECK(events[GROUPS]==1);
  reset();quiet=1;CHECK(SU("-g","nosuch","fixture")==1);quiet=0;CHECK(!events[MINT] && !events[EXEC]);
  printf("sol-su: util-linux su options (-m/-p -f -s -g/-G -P -T -w --command= --session-command) passed\n");
}
static void run_checks(void) {
  uid_t caller_uid=getuid();
  int before=fd_count();
  int fd=open("/dev/null",O_RDONLY);CHECK(fd>=3);CHECK(dup2(fd,511)==511);
  signal(SIGPIPE,SIG_IGN);sigset_t blocked,old;sigemptyset(&blocked);sigaddset(&blocked,SIGWINCH);CHECK(!sigprocmask(SIG_BLOCK,&blocked,&old));
  for(int i=0;i<6;i++){reset();login_expected=i%2;keep_expected=i==2;range_fallback=i==3;
    if(i>=4)command=NULL;
    CHECK(call()==37);CHECK(events[MINT]==1 && events[CONSUME]==1 && events[EXEC]==1);
    CHECK(events[TOKEN_WIPE]==2);
    CHECK(fcntl(511,F_GETFD)>=0);CHECK(getuid()==caller_uid);
    sigset_t now;CHECK(!sigprocmask(SIG_SETMASK,NULL,&now));CHECK(sigismember(&now,SIGWINCH) && !sigismember(&now,SIGINT));
  }
  range_fallback=0;CHECK(!sigprocmask(SIG_SETMASK,&old,NULL));signal(SIGPIPE,SIG_DFL);close(511);close(fd);
  reset();fail=14;range_fallback=1;
  fd=open("/dev/null",O_RDONLY);CHECK(fd>=3);
  CHECK(call()==1);CHECK(!events[EXEC]);CHECK(fcntl(fd,F_GETFD)>=0);
  close(fd);CHECK(fd_count()==before);
  range_fallback=0;
  /* A failure at each step, with and without a session of its own: nothing
     runs. 1, 2 and 7 are the authority's, 3 to 6 and 9 the transition's. */
  for(int f=1;f<=13;f++) for(int shells=0;shells<2;shells++) {
    if(f==8 || f==10 || f==11 || (f==13 && !shells))continue;
    reset();fail=f;if(shells)command=NULL;
    int rc=call();CHECK(rc==(f==13?37:1));
    if(f!=13)CHECK(!events[EXEC]);
    if(f==1 || f==2 || f==7)CHECK(!events[GROUPS]);
    if(f==2)CHECK(events[TOKEN_WIPE]==1);
    if(f==7)CHECK(events[TOKEN_WIPE]==2);
    CHECK(fd_count()==before);
  }
  quiet=1;char *bad[]={"../bad"};reset();CHECK(dispatch(1,bad)==1);bad[0]="missing";CHECK(dispatch(1,bad)==1);
  /* Account names follow the system rule useradd applies (r95-q-004). */
  const char *good_names[]={"web.adm","fixture","Web.Adm","_svc","1st","a-b","a.b-c_d","host$","12$","...","0.1",
    "abcdefghijklmnopqrstuvwxyz012345",NULL};
  for(int i=0;good_names[i];i++){if(!bashos_valid_user_name(good_names[i]))fprintf(stderr,"rejected %s\n",good_names[i]);CHECK(bashos_valid_user_name(good_names[i]));}
  const char *bad_names[]={"",".","..","1234","0","-x","-","a/b","/","a:b","a b"," a","a\tb","a\nb","a\x01","a\x7f","\xc3\xa9",
    "$","a$b","a$$","abcdefghijklmnopqrstuvwxyz0123456","a+b","a@b","a,b",NULL};
  for(int i=0;bad_names[i];i++){if(bashos_valid_user_name(bad_names[i]))fprintf(stderr,"accepted %s\n",bad_names[i]);CHECK(!bashos_valid_user_name(bad_names[i]));}
  CHECK(!bashos_valid_user_name(NULL));
  {bashos_auth_user au;CHECK(bashos_lookup_user("web.adm",&au)==0);CHECK(!strcmp(au.name,"web.adm") && au.uid==4545 && au.gid==4646);}
  bad[0]="nosuch.dot";CHECK(dispatch(1,bad)==1);bad[0]="..";CHECK(dispatch(1,bad)==1);bad[0]="1234";CHECK(dispatch(1,bad)==1);
  reset();fail=20;CHECK(call()==1);quiet=0;
  reset();owned=real_exec=1;target_uid=getuid();target_gid=getgid();
  CHECK(call()==37);command="kill -TERM $$";CHECK(call()==143);command="exit 0";CHECK(call()==0);
  shell="/missing/sol-su-shell";CHECK(call()==127);shell="/dev/null";CHECK(call()==126);
  CHECK(fd_count()==before);
  target_uid=4242;target_gid=4343;
  printf("sol-su: production authority, denial, transition, environment, argv, status and cleanup fixtures passed\n");
  option_checks();CHECK(fd_count()==before);
}
int main(int argc,char **argv) {
  owner=getpid();events=mmap(NULL,EVENT_COUNT*sizeof *events,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);CHECK(events!=MAP_FAILED);
  CHECK(getcwd(initial_dir,sizeof initial_dir));
  snprintf(workdir,sizeof workdir,"%s/su-XXXXXX",getenv("SOL_SU_TMPDIR")?getenv("SOL_SU_TMPDIR"):"/tmp");CHECK(mkdtemp(workdir));
  setenv("PHCLIB_PASSWD","/fixture/passwd",1);setenv("LOGIN_DEFS","/fixture/login.defs",1);
  setenv("PATH","/callers/path",1);setenv("TERM","fixture-term",1);setenv("SAFE","kept",1);setenv("BASH_ENV","evil",1);
  setenv("HOME","/callers/home",1);setenv("USER","caller",1);setenv("LOGNAME","caller",1);unsetenv("SHELL");
  setenv("LD_PRELOAD","evil",1);setenv("TMPDIR","evil",1);unsetenv("GROUP_FILE");unsetenv("SHELLS_FILE");
  reset();
  if(argc==4 && !strcmp(argv[1],"--work")) {
    int n=atoi(argv[3]);CHECK(n>0);quiet=1;CHECK(!strcmp(argv[2],"child"));
    for(int i=0;i<n;i++) {
      reset();owned=real_exec=1;target_uid=getuid();target_gid=getgid();
      CHECK(call()==37);CHECK(events[EXEC]==1 && events[MINT]==1 && events[CONSUME]==1);
    }
    printf("validated %s %d\n",argv[2],n);
  } else { CHECK(argc==1);run_checks(); }
  CHECK(rmdir(workdir)==0);return 0;
}
