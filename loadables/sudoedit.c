/* SPDX-License-Identifier: MIT */
/* The authority owns all privileged transitions. Local editing is only for
   an existing root caller, with no set-id or user-controlled policy route. */
#include <config.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "run-apart.h"
#include "authority-route.h"
#include <pwd.h>
#include <grp.h>

static const char *program="sudoedit";
#include "sudo-edit-files.h"

extern int bashdoas_dispatch(int,WORD_LIST *);
static WORD_LIST *edit_args;
static const char usage_line[]=
    "usage: sudoedit -h | -V\n"
    "usage: sudoedit [-ABkNnS] [-r role] [-t type] [-C num] [-D directory]\n"
    "                [-g group] [-h host] [-p prompt] [-R directory] [-T timeout]\n"
    "                [-u user] file ...";

typedef struct {
    char *path,*temp,*base;
    int parent,exists;
    struct stat target,before;
} EditFile;

/* In an already-root command process, switch only for the open operations.
   Temporary files and the editor always belong to the invoking user. */
static struct {
    uid_t uid;
    gid_t gid;
    int count;
    gid_t *groups;
    int caller_count;
    gid_t *caller_groups;
} target;

static int
select_target(const struct passwd *pw,const struct group *gr)
{
    target.uid=pw?pw->pw_uid:0;
    target.gid=gr?gr->gr_gid:pw?pw->pw_gid:getgid();
    if (!target.uid && target.gid==getgid()) return 0;
    target.caller_count=getgroups(0,NULL);
    if (target.caller_count<0) return -1;
    target.caller_groups=calloc((size_t)target.caller_count+1,sizeof(gid_t));
    if (!target.caller_groups || getgroups(target.caller_count,target.caller_groups)<0) return -1;
    if (!pw) {
        target.groups=target.caller_groups;
        target.count=target.caller_count;
    } else {
        target.count=16;
        target.groups=calloc(target.count,sizeof(gid_t));
        if (!target.groups) return -1;
        if (getgrouplist(pw->pw_name,pw->pw_gid,target.groups,&target.count)<0) {
            if (target.count<=0 || target.count>65536) return -1;
            free(target.groups);
            target.groups=calloc(target.count,sizeof(gid_t));
            if (!target.groups || getgrouplist(pw->pw_name,pw->pw_gid,target.groups,&target.count)<0) return -1;
        }
    }
    return 0;
}

static void
as_target(void)
{
    if (target.groups && (setgroups(target.count,target.groups)<0 ||
        setegid(target.gid)<0 || seteuid(target.uid)<0)) {
        fprintf(stderr,"sudoedit: unable to select target credentials: %s\n",strerror(errno));
        _exit(1);
    }
}

static void
as_caller(void)
{
    int saved=errno;
    if (target.groups && (seteuid(0)<0 || setegid(getgid())<0 ||
        setgroups(target.caller_count,target.caller_groups)<0)) _exit(1);
    errno=saved;
}

static int
prepare_copy(EditFile *file,char *path)
{
    char *absolute=NULL;
    if (*path!='/') {
        char *cwd=getcwd(NULL,0);
        if (!cwd || asprintf(&absolute,"%s/%s",cwd[1]?cwd:"",path)<0) return -1;
        free(cwd);
        path=absolute;
    }
    file->path=path;
    char *dir=strdup(path);
    if (!dir) return -1;
    char *slash=strrchr(dir,'/');
    file->base=slash+1;
    *slash=0;
    as_target();
    file->parent=open(*dir?dir:"/",O_DIRECTORY|O_PATH|O_CLOEXEC);
    int src=-1,t=-1;
    if (file->parent>=0) src=openat(file->parent,file->base,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
    as_caller();
    if (file->parent<0 || (src<0 && errno!=ENOENT)) goto error;
    if (src>=0) {
        file->exists=1;
        if (fstat(src,&file->target)<0) goto error;
        if (!S_ISREG(file->target.st_mode)) {
            fprintf(stderr,"sudoedit: %s: not a regular file\n",path);
            close(src);
            return -1;
        }
    }
    if (!*file->base || asprintf(&file->temp,"/var/tmp/%s.XXXXXXXX",file->base)<0) goto error;
    t=mkostemp(file->temp,O_CLOEXEC);
    if (t<0 || (src>=0 && copy_file_data(src,t)<0)) goto error;
    if (src>=0) (void)!date_copy(t,&file->target);
    if (fstat(t,&file->before)<0) goto error;
    if (src>=0) close(src);
    if (close(t)<0) { unlink(file->temp); return -1; }
    return 0;
error:
    fprintf(stderr,"sudoedit: %s: %s\n",path,errno==ELOOP?"editing symbolic links is not permitted":strerror(errno));
    if (src>=0) close(src);
    if (t>=0) { close(t); unlink(file->temp); }
    return -1;
}

static int
install_copy(EditFile *file)
{
    struct stat edited,current;
    int in=open(file->temp,O_RDONLY|O_NONBLOCK|O_CLOEXEC|O_NOFOLLOW);
    if (in<0 || fstat(in,&edited)<0 || !S_ISREG(edited.st_mode) || edited.st_uid!=getuid() ||
        edited.st_nlink!=1 || (edited.st_mode&077)!=0 || edited.st_size>64*1024*1024) {
        fprintf(stderr,"sudoedit: %s: unsafe temporary file\n",file->temp);
        return 1;
    }
    if (unedited(&file->before,&edited)) {
        fprintf(stderr,"sudoedit: %s unchanged\n",file->path);
        close(in);
        unlink(file->temp);
        return 0;
    }
    int flags=O_WRONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK;
    if (!file->exists) flags|=O_CREAT|O_EXCL;
    as_target();
    int out=openat(file->parent,file->base,flags,0644);
    as_caller();
    if (out<0 || fstat(out,&current)<0) goto error;
    if (!S_ISREG(current.st_mode) || (file->exists &&
        (current.st_dev!=file->target.st_dev || current.st_ino!=file->target.st_ino ||
         !unedited(&current,&file->target)))) {
        errno=ESTALE;
        goto error;
    }
    if (copy_file_data(in,out)<0 || ftruncate(out,edited.st_size)<0 || fsync(out)<0 || close(out)<0) goto error;
    close(in);
    unlink(file->temp);
    return 0;
error:
    fprintf(stderr,"sudoedit: %s: %s\nsudoedit: contents of edit session left in %s\n",
            file->path,strerror(errno),file->temp);
    return 1;
}
/* The kernel independently pins and verifies every requested object.
   Reject paths the invoking user can redirect before asking for access. */
static int
check_user_path(const char *path)
{
    char *copy=strdup(path);
    if (!copy) return -1;
    char *slash=strrchr(copy,'/');
    if (slash) *slash=0;
    const char *parent=slash?(*copy?copy:"/"):".";
    struct stat st;
    int rc=-1;
    if (lstat(path,&st)==0 && S_ISLNK(st.st_mode))
        fprintf(stderr,"sudoedit: %s: editing symbolic links is not permitted\n",path);
    else if (access(parent,W_OK)==0)
        fprintf(stderr,"sudoedit: %s: editing files in a writable directory is not permitted\n",path);
    else rc=0;
    free(copy);
    return rc;
}

static void
edit_main(int argc,char **argv)
{
    (void)argc; (void)argv;
    static const struct bos_longopt opts[]={
        {"askpass",0,'A'},{"bell",0,'B'},{"close-from",1,'C'},{"chdir",1,'D'},
        {"group",1,'g'},{"help",0,'h'},{"host",1,'H'},{"reset-timestamp",0,'k'},
        {"no-update",0,'N'},{"non-interactive",0,'n'},{"prompt",1,'p'},{"chroot",1,'R'},
        {"role",1,'r'},{"stdin",0,'S'},{"command-timeout",1,'T'},{"type",1,'t'},
        {"user",1,'u'},{"version",0,'V'},{NULL,0,0}
    };
    bos_getopt g;
    bos_getopt_init(&g,program,"ABC:D:g:hkNnp:R:r:ST:t:u:V",opts,edit_args);
    g.no_hint=g.posix=1;
    int c,noninteractive=0;
    const char *user=NULL,*group=NULL;
    while ((c=bos_getopt_next(&g))!=-1) switch(c) {
        case 'V':
            puts("Sudo version 1.9.16p2\nSudoers policy plugin version 1.9.16p2\n"
                 "Sudoers file grammar version 50\nSudoers I/O plugin version 1.9.16p2\n"
                 "Sudoers audit plugin version 1.9.16p2");
            return;
        case 'h':
            puts("sudoedit - edit private copies of protected files\n");
            puts(usage_line);
            puts("\n-n, --non-interactive   Disable prompts\n-u, --user=USER   Select target user\n"
                 "-g, --group=GROUP   Select target group\n-h, --help   Show options\n-V, --version   Show versions");
            return;
        case 'n': noninteractive=1; break;
        case 'u': user=g.optarg; break;
        case 'g': group=g.optarg; break;
        case 'A': case 'B': case 'k': case 'N': case 'p': case 'S': break;
        default: goto usage;
    }
    if (!g.noperands) goto usage;
    if (getuid()!=geteuid() || getgid()!=getegid()) _exit(1);
    if (getuid()!=0) {
        if (!bashos_route_present(BASHOS_ROUTE_PRIVCMD_NODE)) {
            fprintf(stderr,"sudoedit: %s\n",noninteractive?"a password is required":"no privilege authority available");
            _exit(1);
        }
        WORD_DESC edit={.word="-e"};
        WORD_LIST head={.word=&edit,.next=edit_args};
        for (int i=0;i<g.noperands;i++)
            if (check_user_path(g.operands[i])<0) _exit(1);
        WORD_DESC route={.word="--authority-v2"};
        WORD_LIST request={.word=&route,.next=&head};
        _exit(bashdoas_dispatch(1,&request));
    }
    struct passwd *pw=NULL;
    if (user && user[0]=='#' && user[1] && !user[1+strspn(user+1,"0123456789")]) {
        unsigned long n=strtoul(user+1,NULL,10);
        if (n<(uid_t)-1) pw=getpwuid((uid_t)n);
    } else if (user) pw=getpwnam(user);
    struct group *gr=group?getgrnam(group):NULL;
    if ((user && !pw) || (group && !gr)) {
        fprintf(stderr,"sudoedit: unknown %s %s\nsudoedit: error initializing audit plugin sudoers_audit\n",
                user&&!pw?"user":"group",user&&!pw?user:group);
        _exit(1);
    }
    if (select_target(pw,gr)<0) {
        fprintf(stderr,"sudoedit: unable to determine target groups\n");
        _exit(1);
    }
    if (g.noperands>256) goto usage;
    EditFile *files=calloc(g.noperands,sizeof *files);
    char **temps=calloc(g.noperands,sizeof *temps);
    if (!files || !temps) _exit(1);
    int n=0;
    for (int i=0;i<g.noperands;i++) {
        if (prepare_copy(&files[n],g.operands[i])==0) {
            temps[n]=files[n].temp;
            n++;
        } else memset(&files[n],0,sizeof *files);
    }
    if (!n) _exit(1);
    int rc=invoke_editor(temps,n);
    if (rc==127 || rc>=128) {
        for (int i=0;i<n;i++) unlink(files[i].temp);
        _exit(rc==127?1:rc);
    }
    for (int i=0;i<n;i++)
        if (install_copy(&files[i])) rc=1;
    _exit(rc);
usage:
    fprintf(stderr,"%s\n",usage_line);
    _exit(1);
}

int sudoedit_builtin(WORD_LIST *list) { edit_args=list; return bos_run_apart(list,edit_main); }
char *sudoedit_doc[]={"Edit protected files through private temporary copies.",NULL};
struct builtin sudoedit_struct={"sudoedit",sudoedit_builtin,BUILTIN_ENABLED,sudoedit_doc,"sudoedit [options] file ...",0};
