/* SPDX-License-Identifier: MIT */
#include "sudo-editor.h"
#include <fcntl.h>
#include <sys/stat.h>

static int
invoke_editor(char **paths,int count)
{
    char *words,**args=bda_sudoedit_editor_argv(paths,count,&words,"/usr/bin/editor",program);
    if (!args) return 127;
    bos_child_wait guard;
    pid_t pid=bos_child_fork(&guard);
    if (!pid) {
        signal(SIGINT,SIG_DFL);
        signal(SIGQUIT,SIG_DFL);
        execvp(args[0],args);
        fprintf(stderr,"%s: %s: %s\n",program,args[0],strerror(errno));
        _exit(127);
    }
    int result=pid<0?1:bos_child_status(&guard,pid);
    free(words);
    free(args);
    return result;
}

static int
copy_file_data(int src,int dst)
{
    char buffer[16384];
    ssize_t n;
    size_t total=0;
    while ((n=read(src,buffer,sizeof buffer))>0) {
        total+=n;
        if (total>64*1024*1024) { errno=EFBIG; return -1; }
        for (ssize_t i=0;i<n;) {
            ssize_t w=write(dst,buffer+i,n-i);
            if (w<=0) return -1;
            i+=w;
        }
    }
    return n<0?-1:0;
}

/* Give the copy FD a time just before that of its original OLD: no write
   gets it, not even one within the same tick of the clock. */
static int
date_copy(int fd,const struct stat *old)
{
    struct timespec t[2]={old->st_atim,old->st_mtim};
    if (t[1].tv_nsec>0) t[1].tv_nsec--;
    else { t[1].tv_sec--; t[1].tv_nsec=999999999; }
    return futimens(fd,t);
}

static int
unedited(struct stat *a,struct stat *b)
{
    return a->st_size==b->st_size && a->st_mtim.tv_sec==b->st_mtim.tv_sec &&
           a->st_mtim.tv_nsec==b->st_mtim.tv_nsec;
}
