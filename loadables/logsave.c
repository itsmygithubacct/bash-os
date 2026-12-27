/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"
#include "ext-cli.h"
#include <sys/wait.h>
static FILE *logfile;
static int verbose;

static void
stamp (int end)
{
    time_t now = time (NULL);
    for (int i = 0; i <= verbose; i++)
    {
        FILE *out = i ? stdout : logfile;
        fprintf (out,end ? "\n%s----------------\n" : "%s\n",ctime (&now));
        fflush (out);
    }
}

static void
run (int argc, char **argv)
{
    bos_getopt g;
    int c, append = 0, skip = 0;
    ext_options (&g,argc,argv,"asv");
    g.posix = 1;
    while ((c = bos_getopt_next (&g)) != -1)
    {
        if (c == 'a') append = 1;
        if (c == 's') skip = 1;
        if (c == 'v') verbose = 1;
    }
    if (g.noperands < 2) { fputs ("Usage: logsave [-asv] logfile program\n",stderr); _exit (1); }
    char **args = g.operands+1;
    int input = !strcmp (args[0],"-");
    logfile = fopen (g.operands[0],append ? "a" : "w");
    if (!logfile) { perror (g.operands[0]); _exit (1); }
    fcntl (fileno (logfile),F_SETFD,FD_CLOEXEC);
    for (int i = 0; i <= verbose; i++)
    {
        FILE *out = i ? stdout : logfile;
        fputs ("Log of ",out);
        if (input) fputs ("stdin",out);
        else for (int j = 0; args[j]; j++) fprintf (out,"%s ",args[j]);
        putc ('\n',out);
    }
    stamp (0);
    int fd = 0;
    pid_t child = 0;
    if (!input)
    {
        int p[2];
        if (pipe (p) || (child = fork ()) < 0) { perror ("logsave"); _exit (1); }
        if (!child)
        {
            close (p[0]);
            dup2 (p[1],1);
            dup2 (p[1],2);
            if (p[1] > 2) close (p[1]);
            bos_exec_program (args[0],args,NULL,1);
            perror (args[0]);
            _exit (1);
        }
        close (p[1]);
        fd = p[0];
    }
    int hidden = 0, code = 0;
    char buf[8192];
    for (;;)
    {
        ssize_t len = read (fd,buf,sizeof buf);
        if (len < 0 && errno == EINTR) continue;
        if (len <= 0) { if (len < 0) code = 1; break; }
        fwrite (buf,1,len,stdout);
        fflush (stdout);
        for (ssize_t i = 0; i < len; i++)
            if (skip && (buf[i] == 1 || buf[i] == 2)) hidden = buf[i] == 1;
            else if (!hidden) putc (buf[i],logfile);
        fflush (logfile);
    }
    if (child)
    {
        int status;
        while (waitpid (child,&status,0) < 0) if (errno != EINTR) _exit (1);
        code = WIFEXITED (status) ? WEXITSTATUS (status) : 128+WTERMSIG (status);
        if (code)
            for (int i = 0; i < 2; i++)
                fprintf (i ? stdout : logfile,"%s exited with status code %d\n",args[0],code);
    }
    stamp (1);
    if (ferror (logfile) || fclose (logfile)) code = 1;
    ext_done (code);
}

int logsave_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, run);
}
char *logsave_doc[] = { "Run a command and copy its output to a dated log. Use - for standard input.", NULL };
struct builtin logsave_struct = {
    "logsave", logsave_builtin, BUILTIN_ENABLED, logsave_doc,
    "logsave [-asv] logfile program [args...]", 0
};
