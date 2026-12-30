/* SPDX-License-Identifier: MIT */
/* common/git/git-credential-cache.h: the helper `cache`, which keeps names and
 * passwords in the memory of a process of its own for a while.
 *
 * It listens at a socket in a folder nobody else may enter. A request is lines
 * of NAME=VALUE, action= and timeout= first, up to the end of what is sent; the
 * answer to `get` is lines as well. That is what Git's own does, and either can
 * talk to the other. The process ends when it has nothing left to keep. A lock
 * on the folder keeps one from ending, or a second from starting, just while
 * another is being called.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#ifndef BASH_OS_GIT_CREDENTIAL_CACHE_H
#define BASH_OS_GIT_CREDENTIAL_CACHE_H

#include <poll.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/un.h>

struct git_cache_entry {
    struct git_credential cred;
    long long until;
    struct git_cache_entry *next;
};

static long long
git_cache_now (void)
{
    struct timespec now;
    clock_gettime (CLOCK_BOOTTIME, &now);
    return now.tv_sec * 1000LL + now.tv_nsec / 1000000;
}

static void
git_cache_wipe (char *text)
{
    if (text) explicit_bzero (text, strlen (text));
}

/* Drop what WANT is for, or with no WANT what is too old. */
static void
git_cache_drop (struct git_cache_entry **all, const struct git_credential *want, int password)
{
    long long now = git_cache_now ();
    for (struct git_cache_entry **at = all; *at; ) {
        struct git_cache_entry *it = *at;
        if (want ? !git_credential_fits (want, &it->cred, password) : it->until > now) {
            at = &it->next;
            continue;
        }
        *at = it->next;
        git_cache_wipe (it->cred.password);
        git_cache_wipe (it->cred.refresh);
        git_credential_clear (&it->cred);
        free (it);
    }
}

/* All that comes from FD up to its end, no more than LIMIT. */
static char *
git_cache_read (int fd, size_t limit)
{
    size_t n = 0, room = 4096;
    char *text = xmalloc (room);
    for (;;) {
        ssize_t got = read (fd, text + n, room - n - 1);
        if (got < 0 && errno == EINTR) continue;
        if (got < 0 || n + (size_t) got > limit) {
            text[n] = '\0';
            git_cache_wipe (text);
            free (text);
            return NULL;
        }
        if (!got) break;
        n += (size_t) got;
        if (room - n < 2) {
            /* Not realloc, which leaves a copy behind. */
            char *more = xmalloc (room * 2);
            memcpy (more, text, n);
            explicit_bzero (text, n);
            free (text);
            text = more;
            room *= 2;
        }
    }
    text[n] = '\0';
    return text;
}

static int
git_cache_send (int fd, const char *text)
{
    for (size_t left = strlen (text); left; ) {
        ssize_t put = send (fd, text, left, MSG_NOSIGNAL);
        if (put < 0 && errno == EINTR) continue;
        if (put <= 0) return -1;
        text += put;
        left -= (size_t) put;
    }
    return 0;
}

static int git_credential_take (struct git_credential *cred, char *text);

/* Answer one caller. Returns 1 when it wants this to end. */
static int
git_cache_answer (int fd, struct git_cache_entry **all)
{
    struct ucred who;
    socklen_t size = sizeof who;
    struct timeval wait = { 5, 0 };
    setsockopt (fd, SOL_SOCKET, SO_RCVTIMEO, &wait, sizeof wait);
    setsockopt (fd, SOL_SOCKET, SO_SNDTIMEO, &wait, sizeof wait);
    if (getsockopt (fd, SOL_SOCKET, SO_PEERCRED, &who, &size) < 0 || who.uid != geteuid ())
        return 0;
    char *text = git_cache_read (fd, 1 << 20), *rest = text;
    if (!text) return 0;
    char action[16] = "";
    long timeout = 900;
    while (!strncmp (rest, "action=", 7) || !strncmp (rest, "timeout=", 8)) {
        size_t len = strcspn (rest, "\n");
        if (*rest == 'a') snprintf (action, sizeof action, "%.*s", (int) len - 7, rest + 7);
        else timeout = strtol (rest + 8, NULL, 10);
        rest += len + (rest[len] == '\n');
    }
    struct git_credential cred;
    memset (&cred, 0, sizeof cred);
    size_t len = strlen (rest);
    int good = git_credential_take (&cred, rest) == 0;
    explicit_bzero (rest, len);
    free (text);
    if (good && !strcmp (action, "get")) {
        for (struct git_cache_entry *it = *all; it; it = it->next) {
            if (!git_credential_fits (&cred, &it->cred, 0)) continue;
            const char *const parts[] = {
                "username=", it->cred.username, "\npassword=", it->cred.password,
                it->cred.expiry ? "\npassword_expiry_utc=" : "",
                it->cred.expiry ? it->cred.expiry : "",
                it->cred.refresh ? "\noauth_refresh_token=" : "",
                it->cred.refresh ? it->cred.refresh : "", "\n"
            };
            for (size_t i = 0; i < sizeof parts / sizeof *parts; i++)
                if (git_cache_send (fd, parts[i]) < 0) break;
            break;
        }
    } else if (good && !strcmp (action, "erase"))
        git_cache_drop (all, &cred, 1);
    else if (good && !strcmp (action, "store") && cred.protocol && (cred.host || cred.path) &&
             cred.username && cred.password && timeout > 0) {
        git_cache_drop (all, &cred, 0);
        struct git_cache_entry *it = xmalloc (sizeof *it);
        it->cred = cred;
        it->until = git_cache_now () + timeout * 1000LL;
        it->next = NULL;
        while (*all) all = &(*all)->next;
        *all = it;
        memset (&cred, 0, sizeof cred);
    }
    git_cache_wipe (cred.password);
    git_credential_clear (&cred);
    return !strcmp (action, "exit");
}

/* Take the socket away, when it is this process's still. */
static void
git_cache_gone (int dir, const char *name, const struct stat *mine)
{
    struct stat st;
    if (fstatat (dir, name, &st, AT_SYMLINK_NOFOLLOW) == 0 && st.st_ino == mine->st_ino &&
        st.st_dev == mine->st_dev)
        unlinkat (dir, name, 0);
}

static void
git_cache_serve (int listening, int dir, const char *name)
{
    struct git_cache_entry *all = NULL;
    struct stat mine;
    if (fstatat (dir, name, &mine, AT_SYMLINK_NOFOLLOW) < 0) return;
    long long until = git_cache_now () + 30000;     /* for the first caller */
    for (;;) {
        git_cache_drop (&all, NULL, 0);
        long long now = git_cache_now (), next = all ? all->until : until;
        for (struct git_cache_entry *it = all; it; it = it->next)
            if (it->until < next) next = it->until;
        struct pollfd ready = { listening, POLLIN, 0 };
        if (next <= now) {
            flock (dir, LOCK_EX);
            if (poll (&ready, 1, 0) <= 0) {
                git_cache_gone (dir, name, &mine);
                return;
            }
            flock (dir, LOCK_UN);
        } else {
            long long wait = next - now + 1;
            if (poll (&ready, 1, wait > 3600000 ? 3600000 : (int) wait) <= 0) continue;
        }
        int fd = accept4 (listening, NULL, NULL, SOCK_CLOEXEC);
        if (fd < 0) continue;
        int end = git_cache_answer (fd, &all);
        if (end) git_cache_gone (dir, name, &mine);
        close (fd);
        if (end) return;
        until = 0;
    }
}

static int
git_cache_connect (int dir, const char *name)
{
    struct sockaddr_un at = { .sun_family = AF_UNIX };
    /* By way of the open folder: a path to it may be longer than fits. */
    if (snprintf (at.sun_path, sizeof at.sun_path, "/proc/self/fd/%d/%s", dir, name) >=
        (int) sizeof at.sun_path) {
        errno = ENAMETOOLONG;
        return -1;
    }
    int fd = socket (AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd >= 0 && connect (fd, (struct sockaddr *) &at, sizeof at) < 0) {
        int why = errno;
        close (fd);
        errno = why;
        return -1;
    }
    return fd;
}

/* Start the process at the socket NAME in the folder DIR. */
static int
git_cache_start (int dir, const char *name)
{
    struct sockaddr_un at = { .sun_family = AF_UNIX };
    struct stat st;
    if (snprintf (at.sun_path, sizeof at.sun_path, "/proc/self/fd/%d/%s", dir, name) >=
        (int) sizeof at.sun_path) {
        errno = ENAMETOOLONG;
        return -1;
    }
    if (fstatat (dir, name, &st, AT_SYMLINK_NOFOLLOW) == 0) {
        if (!S_ISSOCK (st.st_mode)) { errno = EEXIST; return -1; }
        unlinkat (dir, name, 0);
    }
    int fd = socket (AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    mode_t before = umask (077);
    int bad = bind (fd, (struct sockaddr *) &at, sizeof at) < 0 || listen (fd, 64) < 0;
    int why = errno;
    umask (before);
    /* Opened anew: a lock belongs to what was opened, not to who holds it. */
    int own = bad ? -1 : openat (dir, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    pid_t child = own < 0 ? -1 : fork ();
    if (!child) {
        setsid ();
        if (fork ()) _exit (0);
        for (int sig = 1; sig < 32; sig++) signal (sig, SIG_DFL);
        signal (SIGPIPE, SIG_IGN);
        prctl (PR_SET_DUMPABLE, 0);
        prctl (PR_SET_NAME, "git-credential-");
        /* Whoever waits for the end of a pipe is not to wait for this. */
        int null = open ("/dev/null", O_RDWR | O_CLOEXEC);
        for (int i = 0; i < 3; i++) if (null != i) dup2 (null, i);
        long most = sysconf (_SC_OPEN_MAX);
        if (most < 0 || most > 65536) most = 65536;
        for (int i = 3; i < most; i++) if (i != fd && i != own) close (i);
        if (chdir ("/") == 0) git_cache_serve (fd, own, name);
        _exit (0);
    }
    if (child > 0) while (waitpid (child, NULL, 0) < 0 && errno == EINTR) ;
    if (own >= 0) close (own);
    close (fd);
    if (child < 0) { errno = why; return -1; }
    return 0;
}

/* Where the socket is when nothing says so. */
static char *
git_cache_default (void)
{
    const char *value = getenv ("HOME");
    char *home = value ? savestring (value) : NULL, *made = NULL;
    struct stat st;
    if (home && asprintf (&made, "%s/.git-credential-cache", home) > 0 &&
        stat (made, &st) == 0 && S_ISDIR (st.st_mode)) {
        free (made);
        if (asprintf (&made, "%s/.git-credential-cache/socket", home) < 0) made = NULL;
        free (home);
        return made;
    }
    free (made);
    made = NULL;
    value = getenv ("XDG_CACHE_HOME");
    if (value && *value) {
        if (asprintf (&made, "%s/git/credential/socket", value) < 0) made = NULL;
    } else if (home && asprintf (&made, "%s/.cache/git/credential/socket", home) < 0)
        made = NULL;
    free (home);
    return made;
}

/* The helper `cache`, told to do OP for what TEXT describes. Returns the
   answer, for the caller to free, NULL where there is none; with FAILED set
   when it could not be started. */
static char *
git_credential_cache (const struct git_credential_options *opts, const char *op,
                      const char *text, int *failed)
{
    int store = !strcmp (op, "store"), fd = -1, dir = -1;
    char *path = opts->socket ? savestring (opts->socket) : git_cache_default ();
    char *slash = path ? strrchr (path, '/') : NULL, *answer = NULL;
    if (!path) return NULL;
    if (store && *path != '/') {
        git_fatal ("the socket of the credential cache needs an absolute path: %s", path);
        *failed = 1;
        free (path);
        return NULL;
    }
    const char *name = slash ? slash + 1 : path;
    if (slash) *slash = '\0';
    const char *folder = !slash ? "." : *path ? path : "/";
    if (store) {
        for (char *p = path + 1; *path && (p = strchr (p, '/')); *p++ = '/') {
            *p = '\0';
            mkdir (path, 0777);
        }
        mkdir (folder, 0700);
    }
    dir = open (folder, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    struct stat st;
    if (dir >= 0) {
        flock (dir, LOCK_SH);
        fd = git_cache_connect (dir, name);
    }
    if (fd < 0 && store) {
        if (dir >= 0 && fstat (dir, &st) == 0 && ((st.st_mode & 077) || st.st_uid != geteuid ())) {
            git_fatal ("other users can get into the folder of the credential cache, and at the "
                       "passwords in it.\nClose it to them: chmod 0700 %s", folder);
            *failed = 1;
        } else {
            if (dir >= 0) {
                flock (dir, LOCK_EX);
                fd = git_cache_connect (dir, name);
                if (fd < 0 && git_cache_start (dir, name) == 0) fd = git_cache_connect (dir, name);
            }
            if (fd < 0) {
                git_fatal ("cannot start the credential cache at %s/%s: %s", folder, name,
                           strerror (errno));
                *failed = 1;
            }
        }
    }
    if (dir >= 0) close (dir);
    if (fd >= 0) {
        struct timeval wait = { 10, 0 };
        setsockopt (fd, SOL_SOCKET, SO_RCVTIMEO, &wait, sizeof wait);
        setsockopt (fd, SOL_SOCKET, SO_SNDTIMEO, &wait, sizeof wait);
        char first[64];
        snprintf (first, sizeof first, "action=%.15s\ntimeout=%ld\n", op, opts->timeout);
        if (git_cache_send (fd, first) == 0 && git_cache_send (fd, text) == 0 &&
            shutdown (fd, SHUT_WR) == 0)
            answer = git_cache_read (fd, 1 << 20);
        close (fd);
    }
    free (path);
    return answer;
}

#endif
