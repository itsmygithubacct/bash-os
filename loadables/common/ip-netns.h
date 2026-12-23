/* SPDX-License-Identifier: MIT */
/* ip netns: named network namespaces, which are files under /run/netns. */
#ifndef BASHOS_IP_NETNS_H
#define BASHOS_IP_NETNS_H

#include <linux/net_namespace.h>
#include <sched.h>
#include <signal.h>
#include <sys/mount.h>
#include <sys/statvfs.h>
#include <sys/wait.h>

#include "child-wait.h"

#define IN_DIR "/run/netns"

static const char *
in_path (const char *name)
{
    return ip_text (IN_DIR "/%s", name);
}

static int
in_open (const char *name, int say)
{
    int fd = open (in_path (name), O_RDONLY | O_CLOEXEC);
    if (fd < 0 && say)
        fflush (stdout), fprintf (stderr, "Cannot open network namespace \"%s\": %s\n", name, strerror (errno));
    return fd;
}

enum { IN_TARGET_NSID = 4, IN_CURRENT_NSID = 5 };       /* of linux/net_namespace.h; older ones lack them */

/* The number of the namespace FD for this one, or -1. */
static int
in_id (int fd)
{
    struct ip_request r;
    struct ip_answer a;
    ip_attrs tb[NETNSA_MAX + 1];
    ip_request_of (&r, RTM_GETNSID, 0, sizeof (struct rtgenmsg));
    ip_add_u32 (&r, NETNSA_FD, (uint32_t) fd);
    if (ip_ask (&r, &a, 1) < 0 || !a.first || !ip_message_attrs (&a.first->h, sizeof (struct rtgenmsg), tb, NETNSA_MAX) || !tb[NETNSA_NSID])
        return -1;
    return (int) ip_value (tb[NETNSA_NSID]);
}

/* The number of the namespace with the name or the file WORD. One that has none
   gets one. -1 if there is no such namespace. */
static int
in_need_id (const char *word)
{
    int fd = strchr (word, '/') ? open (word, O_RDONLY | O_CLOEXEC) : in_open (word, 0);
    int id = fd < 0 ? -1 : in_id (fd);
    if (fd >= 0 && id < 0) {
        struct ip_request r;
        ip_request_of (&r, RTM_NEWNSID, 0, sizeof (struct rtgenmsg));
        ip_add_u32 (&r, NETNSA_NSID, UINT32_MAX);
        ip_add_u32 (&r, NETNSA_FD, (uint32_t) fd);
        if (ip_ask (&r, NULL, 1) == 0)
            id = in_id (fd);
    }
    if (fd >= 0)
        close (fd);
    return id;
}

/* Run WHAT in a process of its own and wait for it: its status, or 128 and
   the signal. A mistake there jumps to a place of the child, which ends it;
   it must never come back into the script. */
static int
in_fork (int (*what) (void *), void *data)
{
    bos_child_wait guard;
    int status = 0, error = 0;
    fflush (stdout);
    fflush (stderr);
    if (bos_child_wait_begin (&guard) < 0)
        ip_fail (1, "SIGCHLD: %s", strerror (errno));
    pid_t pid = fork (), got = -1;
    if (!pid) {
        int stopped = setjmp (ip.stop);
        if (!stopped) {
            bos_child_wait_child (&guard);
            signal (SIGCHLD, SIG_DFL);
            /* The socket belongs to the namespace, and to the parent. */
            ip.fd = -1;
            stopped = what (data) + 1;
        }
        fflush (stdout);
        fflush (stderr);
        _exit (stopped - 1);
    }
    if (pid > 0)
        while ((got = waitpid (pid, &status, 0)) < 0 && errno == EINTR)
            ;
    error = errno;
    bos_child_wait_end (&guard);
    if (got < 0)
        ip_fail (1, "%s: %s", pid < 0 ? "fork" : "wait", strerror (error));
    return WIFEXITED (status) ? WEXITSTATUS (status) : 128 + WTERMSIG (status);
}

struct in_there { int fd, end; const char *word; };

static int
in_ask_there (void *data)
{
    const struct in_there *t = data;
    int id = setns (t->fd, CLONE_NEWNET) == 0 ? in_need_id (t->word) : -1;
    return write (t->end, &id, sizeof id) != sizeof id;
}

/* The same as the namespace in the file THERE sees it. */
static int
in_id_there (const char *there, const char *word)
{
    int ends[2], id = -1, fd = open (there, O_RDONLY | O_CLOEXEC);
    if (fd < 0 || pipe2 (ends, O_CLOEXEC) < 0)
        return fd < 0 ? -1 : (close (fd), -1);
    struct in_there t = { fd, ends[1], word };
    int status = in_fork (in_ask_there, &t);
    close (fd);
    close (ends[1]);
    if (status || read (ends[0], &id, sizeof id) != sizeof id)
        id = -1;
    close (ends[0]);
    return id;
}

/* Call SEE for every name; a value other than 0 ends that. */
static int
in_each (int (*see) (const char *, void *), void *data)
{
    DIR *d = opendir (IN_DIR);
    int rc = 0;
    for (struct dirent *e; d && !rc && (e = readdir (d));)
        if (strcmp (e->d_name, ".") && strcmp (e->d_name, ".."))
            rc = see (ip_copy (e->d_name), data);
    if (d)
        closedir (d);
    return rc;
}

struct in_search { int id; const char *name; struct stat st; int all; };

static int
in_match_id (const char *name, void *data)
{
    struct in_search *s = data;
    int fd = in_open (name, 0);
    if (fd < 0)
        return 0;
    int found = in_id (fd) == s->id;
    close (fd);
    if (found)
        s->name = name;
    return found;
}

/* The name for the number of a namespace, or NULL. */
static const char *
ip_netns_name (int id)
{
    struct in_search s = { .id = id };
    in_each (in_match_id, &s);
    return s.name;
}

static int
in_show_one (const char *name, void *data)
{
    int fd = in_open (name, 0), id = fd < 0 ? -1 : in_id (fd);
    (void) data;
    if (fd >= 0)
        close (fd);
    ip_open (NULL, '{');
    ip_put ("name", "%s", name);
    if (id >= 0)
        ip_put_u ("id", " (id: %llu)", (unsigned) id);
    ip_only ("\n");
    ip_close ();
    return 0;
}

/* All numbers of namespaces, or one. With target-nsid they are those that the
   other namespace uses, and beside them stand the ones of this. */
static int
in_list_ids (void)
{
    struct ip_request r;
    struct ip_answer ids;
    long long of[2] = { -1, -1 };
    while (ip.w) {
        static const char *const names[] = { "target-nsid", "nsid" };
        const char *word = ip_need ();
        int k = ip_same (word, names[1]);
        if (!k && strcmp (word, names[0]))
            return -2;
        if (of[k] >= 0)
            ip_second (names[k], word);
        word = ip_need ();
        char *end;
        errno = 0;
        of[k] = strtoll (word, &end, 0);
        if (end == word || *end || errno || of[k] > INT_MAX || of[k] < INT_MIN)
            ip_bad (word, ip_text ("\"%s\" value is invalid", names[k]));
        if (of[k] < 0)
            ip_bad (word, ip_text ("\"%s\" value should be >= 0", names[k]));
    }
    ip_request_of (&r, RTM_GETNSID, of[1] < 0 ? NLM_F_DUMP : 0, sizeof (struct rtgenmsg));
    if (of[0] >= 0)
        ip_add_u32 (&r, IN_TARGET_NSID, (uint32_t) of[0]);
    if (of[1] >= 0)
        ip_add_u32 (&r, NETNSA_NSID, (uint32_t) of[1]);
    if (ip_ask (&r, &ids, 0) < 0) {
        if (of[1] >= 0)
            return 2;
        fflush (stdout);
        fputs ("Dump terminated\n", stderr);
        return 1;
    }
    ip_begin ();
    for (struct ip_message *a = ids.first; a; a = a->next) {
        ip_attrs tb[IN_CURRENT_NSID + 1];
        if (!ip_message_attrs (&a->h, sizeof (struct rtgenmsg), tb, IN_CURRENT_NSID) || !tb[NETNSA_NSID])
            continue;
        int id = (int) ip_value (tb[NETNSA_NSID]);
        ip_open (NULL, '{');
        if (id >= 0)
            ip_put_u ("nsid", "nsid %llu ", (unsigned) id);
        else
            ip_only ("nsid unassigned ");
        if (tb[IN_CURRENT_NSID]) {
            id = (int) ip_value (tb[IN_CURRENT_NSID]);
            if (id >= 0)
                ip_put_u ("current-nsid", "current-nsid %llu ", (unsigned) id);
            else
                ip_only ("current-nsid unassigned ");
        }
        const char *name = id < 0 ? NULL : ip_netns_name (id);
        if (name)
            ip_put ("name", "(iproute2 netns name: %s)", name);
        ip_only ("\n");
        ip_close ();
    }
    ip_end ();
    return 0;
}

/* Go into the namespace NAME for good, with /sys and the files of
   /etc/netns/NAME as they are there. 0, or -1 after a message. */
static int
in_enter (const char *name)
{
    int fd = in_open (name, 1);
    if (fd < 0)
        return -1;
    if (setns (fd, CLONE_NEWNET) < 0) {
        fprintf (stderr, "setting the network namespace \"%s\" failed: %s\n", name, strerror (errno));
        close (fd);
        return -1;
    }
    close (fd);
    if (ip.fd >= 0)
        close (ip.fd);
    ip.fd = -1;
    if (unshare (CLONE_NEWNS) < 0) {
        fprintf (stderr, "unshare failed: %s\n", strerror (errno));
        return -1;
    }
    if (mount ("", "/", "none", MS_SLAVE | MS_REC, NULL)) {
        fprintf (stderr, "\"mount --make-rslave /\" failed: %s\n", strerror (errno));
        return -1;
    }
    /* The new one must not allow more than the old one did. */
    struct statvfs was;
    unsigned long flags = !statvfs ("/sys", &was) && was.f_flag & ST_RDONLY ? MS_RDONLY : 0;
    umount2 ("/sys", MNT_DETACH);
    if (mount (name, "/sys", "sysfs", flags, NULL) < 0) {
        fprintf (stderr, "mount of /sys failed: %s\n", strerror (errno));
        return -1;
    }
    const char *dir = ip_text ("/etc/netns/%s", name);
    DIR *d = opendir (dir);
    for (struct dirent *e; d && (e = readdir (d));)
        if (strcmp (e->d_name, ".") && strcmp (e->d_name, "..")) {
            const char *from = ip_text ("%s/%s", dir, e->d_name), *to = ip_text ("/etc/%s", e->d_name);
            if (mount (from, to, "none", MS_BIND, NULL) < 0)
                fprintf (stderr, "Bind %s -> %s failed: %s\n", from, to, strerror (errno));
        }
    if (d)
        closedir (d);
    return 0;
}

/* The words that are left as a program. Returns only when that fails. */
static int
in_exec (void)
{
    extern char **environ;
    int n = 0;
    for (WORD_LIST *w = ip.w; w; w = w->next)
        n++;
    char **argv = ip_alloc ((size_t) (n + 1) * sizeof *argv);
    n = 0;
    for (WORD_LIST *w = ip.w; w; w = w->next)
        argv[n++] = w->word->word;
    fflush (stdout);
    signal (SIGPIPE, SIG_DFL);
    bos_exec_program (argv[0], argv, environ, 1);
    fprintf (stderr, "exec of \"%s\" failed: %s\n", argv[0], strerror (errno));
    return 1;
}

/* For in_run, which has a number for those that need one. */
static int
in_run_enter (const char *name, unsigned number)
{
    (void) number;
    return in_enter (name);
}

struct in_program { int (*enter) (const char *, unsigned); const char *name; unsigned number; };

static int
in_run_program (void *data)
{
    const struct in_program *p = data;
    return p->enter (p->name, p->number) < 0 ? 255 : in_exec ();
}

/* Run it after ENTER. It takes the place of a process that is only for this
   command, so that the shell sees what becomes of the program itself: one that
   handles ^C goes on, and its status counts. */
static int
in_run (int (*enter) (const char *, unsigned), const char *name, unsigned number)
{
    struct in_program p = { enter, name, number };
    return ip.apart ? in_run_program (&p) : in_fork (in_run_program, &p);
}

static int
in_run_one (const char *name, void *data)
{
    (void) data;
    printf ("\nnetns: %s\n", name);
    in_fork (in_run_program, &(struct in_program) { in_run_enter, name, 0 });
    return 0;
}

static const char *
in_name (void)
{
    if (!ip.w)
        ip_fail (1, "No netns name specified");
    return ip_need ();
}

static int
in_bad_name (const char *name)
{
    return !*name || strlen (name) > NAME_MAX || strchr (name, '/') || !strcmp (name, ".") || !strcmp (name, "..");
}

/* Bind the namespace in the file FROM, or a new one, to PATH. */
struct in_new { const char *name, *path, *from; };

static int
in_bind (void *data)
{
    const struct in_new *n = data;
    const char *from = n->from ? n->from : "/proc/self/ns/net", *what = NULL;
    if (!n->from && unshare (CLONE_NEWNET) < 0)
        what = ip_text ("Failed to create a new network namespace \"%s\"", n->name);
    else if (mount (from, n->path, "none", MS_BIND, NULL) < 0)
        what = ip_text ("Bind %s -> %s failed", from, n->path);
    if (what)
        ip_fail (1, "%s: %s", what, strerror (errno));
    return 0;
}

/* A new namespace, or that of the process PID, under a name. */
static int
in_add (int attach)
{
    const char *name = NULL, *from = NULL;
    if (attach) {
        unsigned long long pid;
        if (ip.w) {
            name = ip_need ();
            if (!ip.w)
                name = NULL;
        }
        if (!name)
            ip_fail (1, "No netns name and PID specified");
        const char *word = ip_need ();
        if (ip_number (word, INT_MAX, &pid) < 0 || !pid)
            ip_fail (1, "Invalid PID: %s", word);
        from = ip_text ("/proc/%llu/ns/net", pid);
    } else
        name = in_name ();
    if (in_bad_name (name))
        ip_fail (255, "Invalid netns name \"%s\"", name);
    const char *path = in_path (name);
    if (mkdir (IN_DIR, 0755) < 0 && errno != EEXIST)
        ip_fail (1, "mkdir %s failed: %s", IN_DIR, strerror (errno));
    /* So that a namespace deleted in one mount namespace goes in all. */
    for (int made = 0; mount ("", IN_DIR, "none", MS_SHARED | MS_REC, NULL); made = 1) {
        if (errno != EINVAL || made)
            ip_fail (1, "mount --make-shared %s failed: %s", IN_DIR, strerror (errno));
        if (mount (IN_DIR, IN_DIR, "none", MS_BIND | MS_REC, NULL))
            ip_fail (1, "mount --bind %s %s failed: %s", IN_DIR, IN_DIR, strerror (errno));
    }
    int fd = open (path, O_RDONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0);
    if (fd < 0)
        ip_fail (1, "Cannot create namespace file \"%s\": %s", path, strerror (errno));
    close (fd);
    /* Only a child goes into the new one: this may be the shell, or a batch
       with more lines for the old one. */
    struct in_new n = { name, path, from };
    int status = in_fork (in_bind, &n);
    if (status) {
        umount2 (path, MNT_DETACH);
        unlink (path);
    }
    return status;
}

static int
in_delete (const char *name, void *data)
{
    const char *path = in_path (name);
    (void) data;
    if (in_bad_name (name))
        ip_fail (255, "Invalid netns name \"%s\"", name);
    umount2 (path, MNT_DETACH);
    if (unlink (path) < 0) {
        fflush (stdout);
        fprintf (stderr, "Cannot remove namespace file \"%s\": %s\n", path, strerror (errno));
        return 1;
    }
    return 0;
}

static int
in_match_file (const char *name, void *data)
{
    struct in_search *s = data;
    struct stat st;
    if (stat (in_path (name), &st) == 0 && st.st_dev == s->st.st_dev && st.st_ino == s->st.st_ino) {
        printf ("%s\n", name);
        s->all++;
    }
    return 0;
}

static int
in_identify (void)
{
    struct in_search s = { 0 };
    const char *pid = "self", *path;
    unsigned long long v;
    if (ip.w) {
        pid = ip_need ();
        if (ip.w)
            ip_fail (1, "extra arguments specified");
        if (ip_number (pid, INT_MAX, &v) < 0)
            ip_fail (1, "Specified string '%s' is not a pid", pid);
    }
    path = ip_text ("/proc/%s/ns/net", pid);
    if (stat (path, &s.st) < 0)
        ip_fail (1, "Cannot open network namespace: %s", strerror (errno));
    in_each (in_match_file, &s);
    if (!s.all)
        puts ("");
    return 0;
}

static int
in_pids (void)
{
    struct stat want, st;
    const char *name = in_name ();
    if (ip.w)
        ip_fail (1, "extra arguments specified");
    if (in_bad_name (name))
        ip_fail (255, "Invalid netns name \"%s\"", name);
    if (stat (in_path (name), &want) < 0)
        ip_fail (1, "Cannot open network namespace: %s", strerror (errno));
    DIR *d = opendir ("/proc");
    if (!d)
        ip_fail (1, "Open of /proc failed: %s", strerror (errno));
    for (struct dirent *e; (e = readdir (d));)
        if (isdigit ((unsigned char) *e->d_name) && stat (ip_text ("/proc/%s/ns/net", e->d_name), &st) == 0
            && st.st_dev == want.st_dev && st.st_ino == want.st_ino)
            puts (e->d_name);
    closedir (d);
    return 0;
}

static int
in_set (void)
{
    const char *name = in_name (), *word;
    unsigned long long id = UINT32_MAX;
    struct ip_request r;
    if (!ip.w)
        ip_fail (1, "No nsid specified");
    word = ip_need ();
    if (in_bad_name (name))
        ip_fail (255, "Invalid netns name \"%s\"", name);
    if (strcmp (word, "auto") && (ip_number (word, UINT32_MAX, &id) < 0 || id > INT_MAX))
        ip_bad (word, "Invalid \"netnsid\" value");
    int fd = in_open (name, 1);
    if (fd < 0)
        return 1;
    ip_request_of (&r, RTM_NEWNSID, 0, sizeof (struct rtgenmsg));
    ip_add_u32 (&r, NETNSA_FD, (uint32_t) fd);
    ip_add_u32 (&r, NETNSA_NSID, (uint32_t) id);
    int rc = ip_ask (&r, NULL, 0);
    close (fd);
    return rc < 0 ? 2 : 0;
}

static const char in_usage[] =
    "Usage: ip netns [ list ]\n"
    "       ip netns add NAME\n"
    "       ip netns attach NAME PID\n"
    "       ip netns set NAME { auto | ID }\n"
    "       ip [ -all ] netns delete [ NAME ]\n"
    "       ip netns identify [ PID ]\n"
    "       ip netns pids NAME\n"
    "       ip [ -all ] netns exec [ NAME ] COMMAND ...\n"
    "       ip netns list-id [ target-nsid NUMBER ] [ nsid NUMBER ]\n";

static int
in_netns (void)
{
    const char *word = ip.w ? ip_full (ip_need (), "list show lst list-id help add =set set delete identify pids exec monitor attach") : "list";
    if (ip_same (word, "list") || ip_same (word, "show") || ip_same (word, "lst")) {
        ip_begin ();
        in_each (in_show_one, NULL);
        ip_end ();
        return 0;
    }
    if (ip_same (word, "list-id"))
        return in_list_ids ();
    if (ip_same (word, "help"))
        return -2;
    if (ip_same (word, "add"))
        return in_add (0);
    if (ip_same (word, "attach"))
        return in_add (1);
    if (ip_same (word, "set"))
        return in_set ();
    if (ip_same (word, "delete")) {
        if (ip.all)
            return in_each (in_delete, NULL);
        return in_delete (in_name (), NULL);
    }
    if (ip_same (word, "identify"))
        return in_identify ();
    if (ip_same (word, "pids"))
        return in_pids ();
    if (ip_same (word, "exec")) {
        const char *name = NULL;
        if (!ip.all)
            name = in_name ();
        if (!ip.w)
            ip_fail (1, "No command specified");
        if (name && in_bad_name (name))
            ip_fail (255, "Invalid netns name \"%s\"", name);
        if (ip.all) {
            in_each (in_run_one, NULL);
            return 0;
        }
        return in_run (in_run_enter, name, 0);
    }
    if (ip_same (word, "monitor"))
        ip_fail (1, "ip netns: monitor is not supported here.");
    ip_fail (255, "Command \"%s\" is unknown, try \"ip netns help\".", word);
}

#endif
