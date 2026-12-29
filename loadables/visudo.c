/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"
#include "sudoers-json.h"
#include "sudo-edit-files.h"
#include "visudo-check.h"

static const char usage_line[]="usage: visudo [-chqsV] [[-f] sudoers ]";
static int owner,perms,noincludes;

static void
check_modes(const char *path)
{
    struct stat st;
    int bad=0;
    if (stat(path,&st)<0) {
        if (!quiet) fprintf(stderr,"visudo: %s: %s\n",path,strerror(errno));
        pol.errors++;
        return;
    }
    if (owner && (st.st_uid || st.st_gid)) {
        if (!quiet) fprintf(stderr,"%s: wrong owner (uid, gid) should be (0, 0)\n",path);
        bad++;
    }
    if (perms && (st.st_mode&07777)!=0440) {
        if (!quiet) fprintf(stderr,"%s: bad permissions, should be mode 0440\n",path);
        bad++;
    }
    if (!quiet && !bad) printf("%s: parsed OK\n",path);
    pol.errors+=bad;
}

static int
ask_again(void)
{
    char answer[128];
    for (;;) {
        printf("What now? ");
        fflush(stdout);
        if (!fgets(answer,sizeof answer,stdin)) return 'x';
        if (answer[0] && strchr("exQ",answer[0])) return answer[0];
        puts("Options are:\n  (e)dit sudoers file again\n  e(x)it without saving changes to sudoers file\n"
             "  (Q)uit and save changes to sudoers file (DANGER!)\n");
    }
}

/* Keep the locks on the original inodes through validation of the whole
   policy. An editor may replace its own temporary file on save. */
typedef struct {
    const char *path;
    char *tmp;
    int fd,created,fresh,changed;
    struct stat old,before,after;
} Stage;
static Stage stages[256];
static int nstages;
static volatile sig_atomic_t interrupted;

static void
note_signal(int sig)
{
    interrupted=sig;
}

static const char *
staged_name(const char *path)
{
    for (int i=0;i<nstages;i++) if (same(stages[i].path,path)) return stages[i].tmp;
    return path;
}

static int
stage_file(const char *path,int primary)
{
    if (nstages==256) return -1;
    Stage *s=&stages[nstages];
    s->path=path;
    s->tmp=format_text("%s.tmp",path);
    s->fd=open(path,O_RDWR|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
    s->fresh=primary && s->fd<0 && errno==ENOENT;
    if (s->fresh) s->fd=open(path,O_RDWR|O_CREAT|O_EXCL|O_CLOEXEC,0600);
    if (s->fd<0) {
        fprintf(stderr,"visudo: %s: %s\n",path,strerror(errno));
        return -1;
    }
    nstages++;
    if (fstat(s->fd,&s->old)<0 || !S_ISREG(s->old.st_mode)) {
        fprintf(stderr,"visudo: %s: not a regular file\n",path);
        return -1;
    }
    struct flock lock={.l_type=F_WRLCK,.l_whence=SEEK_SET};
    if (fcntl(s->fd,F_SETLK,&lock)<0) {
        fprintf(stderr,"visudo: %s busy, try again later\n",path);
        return -1;
    }
    int t=open(s->tmp,O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC,0600);
    if (t<0) goto error;
    s->created=1;
    if (copy_file_data(s->fd,t)<0 || date_copy(t,&s->old)<0 ||
        fstat(t,&s->before)<0 || close(t)<0) goto error;
    return 0;
error:
    fprintf(stderr,"visudo: %s: %s\n",s->tmp,strerror(errno));
    return -1;
}

static int
run_editor(Stage *s)
{
    char *args[]={"--",s->tmp};
    int status=invoke_editor(args,2);
    if (status==127 || status>=128 || interrupted) return -1;
    if (lstat(s->tmp,&s->after)<0 || !S_ISREG(s->after.st_mode) ||
        s->after.st_nlink!=1 || s->after.st_uid!=geteuid()) {
        fprintf(stderr,"visudo: unsafe temporary file %s\n",s->tmp);
        return -1;
    }
    s->changed=!unedited(&s->before,&s->after);
    if (!s->changed) fprintf(stderr,"visudo: %s unchanged\n",s->tmp);
    if (!s->after.st_size && s->old.st_size) {
        fprintf(stderr,"visudo: zero length temporary file (%s), %s unchanged\n",s->tmp,s->path);
        return 1;
    }
    return 0;
}

static int
same_inode(const struct stat *a,const struct stat *b)
{
    return a->st_dev==b->st_dev && a->st_ino==b->st_ino;
}

static int
install_stage(Stage *s)
{
    struct stat now;
    if (lstat(s->path,&now)<0 || !same_inode(&now,&s->old) || !unedited(&now,&s->old)) {
        fprintf(stderr,"visudo: %s changed during edit\n",s->path);
        return -1;
    }
    if (!s->changed) {
        if ((!s->fresh && owner && fchown(s->fd,0,0)<0) ||
            (!s->fresh && perms && fchmod(s->fd,0440)<0)) goto error;
        return 0;
    }
    int t=open(s->tmp,O_RDONLY|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC);
    if (t<0 || fstat(t,&now)<0 || !same_inode(&now,&s->after) || !unedited(&now,&s->after) ||
        now.st_nlink!=1 || !S_ISREG(now.st_mode)) {
        fprintf(stderr,"visudo: %s changed during edit\n",s->tmp);
        return -1;
    }
    if (fchown(t,owner?0:s->old.st_uid,owner?0:s->old.st_gid)<0 ||
        fchmod(t,perms?0440:s->fresh?0640:s->old.st_mode&0777)<0 ||
        fsync(t)<0 || close(t)<0 || rename(s->tmp,s->path)<0) goto error;
    s->fresh=s->created=0;
    return 0;
error:
    fprintf(stderr,"visudo: %s: %s\n",s->path,strerror(errno));
    return -1;
}

static int
edit_policy(const char *path)
{
    int rc=1;
    struct sigaction sa={.sa_handler=note_signal};
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT,&sa,NULL);
    sigaction(SIGHUP,&sa,NULL);
    sigaction(SIGTERM,&sa,NULL);
    if (stage_file(path,1)<0) goto done;
    policy_source=staged_name;
    validate_policy(path,NULL);
    if (!noincludes) {
        for (int i=1;i<pol.nfiles;i++) {
            const char *file=pol.files[i];
            if (pol.from_dir[i] || staged_name(file)!=file) continue;
            if (stage_file(file,0)<0) goto done;
        }
    }
    int retry=-1;
    for (;;) {
        for (int i=0;i<nstages;i++) {
            if (retry>=0 && retry!=i) continue;
            if (i && retry<0) {
                printf("press return to edit %s: ",stages[i].path);
                if (isatty(STDIN_FILENO)) fflush(stdout);
                char buf[128];
                if (!fgets(buf,sizeof buf,stdin) && interrupted) goto done;
            }
            if (interrupted) goto done;
            int status=run_editor(&stages[i]);
            if (status) { if (status>0) rc=0; goto done; }
        }
        memset(&pol,0,sizeof pol);
        validate_policy(path,NULL);
        if (!pol.errors) break;
        int choice=ask_again();
        if (choice=='x') { rc=0; goto done; }
        if (choice=='Q') break;
        retry=0;
        if (pol.error_file) for (int i=1;i<nstages;i++)
            if (same(stages[i].path,pol.error_file)) retry=i;
    }
    for (int i=0;i<nstages;i++)
        if (interrupted || install_stage(&stages[i])<0) goto done;
    rc=0;
done:
    for (int i=0;i<nstages;i++) {
        Stage *s=&stages[i];
        if (s->created) unlink(s->tmp);
        struct stat now;
        if (s->fresh && !lstat(s->path,&now) && same_inode(&now,&s->old)) unlink(s->path);
        close(s->fd);
    }
    return interrupted?128+interrupted:rc;
}

static void
visudo_main(int argc,char **argv)
{
    (void)argc; (void)argv;
    static const struct bos_longopt opts[]={
        {"check",0,'c'},{"file",1,'f'},{"help",0,'h'},{"no-includes",0,'I'},
        {"owner",0,'O'},{"perms",0,'P'},{"quiet",0,'q'},{"strict",0,'s'},
        {"version",0,'V'},{"export",1,'x'},{NULL,0,0}
    };
    bos_getopt g;
    program="visudo";
    bos_getopt_init(&g,program,"cf:hIOPqsVx:",opts,policy_args);
    g.no_hint=1;
    int opt,check=0;
    const char *file=NULL,*output=NULL;
    while ((opt=bos_getopt_next(&g))!=-1) switch (opt) {
        case 'c': check=1; break;
        case 'f': file=g.optarg; break;
        case 'I': noincludes=1; break;
        case 'O': owner=1; break;
        case 'P': perms=1; break;
        case 'q': quiet=1; break;
        case 's': strict=1; break;
        case 'V': puts("visudo version 1.9.16p2\nvisudo grammar version 50"); finish(0); break;
        case 'x': output=g.optarg; break;
        case 'h':
            puts("visudo - validate or edit sudoers policy\n");
            puts(usage_line);
            puts("\n-c, --check   Validate without editing\n-f, --file=PATH   Select policy\n"
                 "-I, --no-includes   Edit only the main file\n-O, --owner   Require root ownership\n"
                 "-P, --perms   Require mode 0440\n-q, --quiet   Omit diagnostics\n"
                 "-s, --strict   Reject unresolved aliases\n-x, --export=FILE   Write JSON\n"
                 "-h, --help   Show options\n-V, --version   Show versions");
            finish(0); break;
        default: goto usage;
    }
    if (g.noperands>1) goto usage;
    if (g.noperands && !file) file=g.operands[0];
    if (!file) { file="/etc/sudoers"; owner=perms=1; }
    checking=!output;
    if (!check && !output) finish(edit_policy(file));
    if (output) fprintf(stderr,"visudo: the -x option will be removed in a future release\n"
                              "visudo: please consider using the cvtsudoers utility instead\n");
    int pipe_input=same(file,"-");
    if (checking) validate_policy(pipe_input?"stdin":file,pipe_input?stdin:NULL);
    else read_policy(pipe_input?"stdin":file,pipe_input?stdin:NULL,0);
    if (pol.errors) finish(1);
    if (output) {
        if (!same(output,"-") && !freopen(output,"w",stdout)) {
            fprintf(stderr,"visudo: unable to open %s: %s\n",output,strerror(errno));
            _exit(1);
        }
        write_json();
    } else {
        for (int i=0;i<pol.nfiles;i++) {
            int seen=0;
            for (int j=0;j<i;j++) if (same(pol.files[i],pol.files[j])) seen=1;
            if (seen) continue;
            if (!i && pipe_input) { if (!quiet) puts("stdin: parsed OK"); }
            else check_modes(pol.files[i]);
        }
    }
    finish(pol.errors!=0);
usage:
    fprintf(stderr,"%s\n",usage_line);
    finish(1);
}

int
visudo_builtin(WORD_LIST *list)
{
    policy_args=list;
    int rc=bos_run_apart(list,visudo_main);
    policy_args=NULL;
    return rc;
}
char *visudo_doc[]={"Check or safely edit a sudoers file.",NULL};
struct builtin visudo_struct={"visudo",visudo_builtin,BUILTIN_ENABLED,visudo_doc,"visudo [-chIOPqsV] [[-f] sudoers]",0};
