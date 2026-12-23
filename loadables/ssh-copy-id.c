/* SPDX-License-Identifier: MIT */
/* ssh-copy-id - let a public key of this user log in on another host.
 *
 * Takes the options of the ssh-copy-id of OpenSSH 10.0, which is a script.
 * Written for bash-os from the manual and what the command was seen to do;
 * ssh, sftp and ssh-add do the work, as they do there.
 *
 * The build and config/build-packages.py write the table entry, whose name
 * in C would need a hyphen.
 */
#include <config.h>

#include <fcntl.h>
#include <glob.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <stdarg.h>
#include <signal.h>
#include <unistd.h>

#include "loadables.h"
#include "run-apart.h"
#include "command-run.h"

/* The script names itself by its path. */
#define CI_NAME "/usr/bin/ssh-copy-id"
#define CI_TARGET ".ssh/authorized_keys"
#define CI_LIMIT (4u << 20)

struct ci_text { char *p; size_t n; };

static struct {
    char **options;                     /* for ssh: -p PORT -o ... */
    int options_n;
    const char *port, *host, *target;
    char *source, *private;             /* the public key and its other half */
    int by_file, dry, forced, sftp;
    char *folder;
    volatile sig_atomic_t signal;
} ci;

static void
ci_note_signal (int number)
{
    ci.signal = number;
}

static char * __attribute__ ((format (printf, 1, 2)))
ci_fmt (const char *format, ...)
{
    char *text = NULL;
    va_list args;
    va_start (args, format);
    if (vasprintf (&text, format, args) < 0)
        _exit (1);
    va_end (args);
    return text;
}

static void __attribute__ ((format (printf, 1, 2)))
ci_say (const char *format, ...)
{
    va_list args;
    fflush (stdout);
    va_start (args, format);
    vfprintf (stderr, format, args);
    va_end (args);
    fflush (stderr);
}

static void __attribute__ ((noreturn))
ci_usage (void)
{
    ci_say ("Usage: " CI_NAME " [-h|-?|-f|-n|-s|-x] [-i [identity_file]] [-t target_path] [-F ssh_config] [[-o ssh_option] ...] [-p port] [user@]hostname\n"
            "\t-f: force mode -- copy keys without trying to check if they are already installed\n"
            "\t-n: dry run    -- no keys are actually copied\n"
            "\t-s: use sftp   -- use sftp instead of executing remote-commands. Can be useful if the remote only allows sftp\n"
            "\t-x: debug      -- enables -x in this shell, for debugging\n"
            "\t-h|-?: print this help\n");
    _exit (1);
}

static void
ci_clean (void)
{
    static const char *const files[] = { "popids_tmp_id", "popids_tmp_id.pub", "authorized_keys", "master-conn" };
    if (!ci.folder)
        return;
    for (size_t i = 0; i < sizeof files / sizeof *files; i++) {
        char *path = ci_fmt ("%s/%s", ci.folder, files[i]);
        unlink (path);
        free (path);
    }
    rmdir (ci.folder);
    ci.folder = NULL;
}

static void __attribute__ ((noreturn))
ci_leave (int status)
{
    ci_clean ();
    fflush (stdout);
    _exit (status);
}

/* ---- running ssh, sftp and ssh-add ---- */

/* INPUT is what the program reads, or nothing. TAKE says which of 1, its
   output, and 2, its messages, come back in OUT; NULL is for no output. */
static int
ci_run (char **argv, const char *input, int take, struct ci_text *out, int quiet)
{
    int in[2] = { -1, -1 }, back[2] = { -1, -1 }, status;
    if ((input && pipe (in)) || (out && pipe (back))) {
        ci_say ("%s: %s\n", CI_NAME, strerror (errno));
        ci_leave (1);
    }
    pid_t writer = 0, pid = fork ();
    if (!pid) {
        int null = open ("/dev/null", O_RDWR);
        dup2 (input ? in[0] : null, 0);
        if (quiet) {
            dup2 (null, 1);
            dup2 (null, 2);
        }
        if (take & 1)
            dup2 (back[1], 1);
        if (take & 2)
            dup2 (back[1], 2);
        for (int i = 0; i < 2; i++) {
            if (in[i] > 2)
                close (in[i]);
            if (back[i] > 2)
                close (back[i]);
        }
        if (null > 2)
            close (null);
        static const int numbers[] = { SIGINT, SIGTERM, SIGQUIT, SIGHUP, SIGPIPE };
        for (int i = 0; i < 5; i++)
            signal (numbers[i], SIG_DFL);
        if (bos_path_builtin (argv[0]))
            bos_run_builtin (argv[0], argv, NULL);
        execvp (argv[0], argv);
        fprintf (stderr, "%s: %s: %s\n", CI_NAME, argv[0], errno == ENOENT ? "not found" : strerror (errno));
        _exit (errno == ENOENT ? 127 : 126);
    }
    if (pid < 0) {
        ci_say ("%s: %s\n", CI_NAME, strerror (errno));
        ci_leave (1);
    }
    if (input && !(writer = fork ())) {
        /* A process of its own, so that neither side waits for the other. */
        bos_pipe_as_given ();
        close (in[0]);
        for (int i = 0; i < 2; i++)
            if (back[i] >= 0)
                close (back[i]);
        for (size_t n = strlen (input); n;) {
            ssize_t done = write (in[1], input, n);
            if (done <= 0)
                break;
            input += done;
            n -= done;
        }
        _exit (0);
    }
    if (input) {
        close (in[0]);
        close (in[1]);
    }
    if (out) {
        size_t room = 0;
        out->p = NULL;
        out->n = 0;
        close (back[1]);
        for (;;) {
            char some[4096];
            ssize_t got = read (back[0], some, sizeof some);
            if (got < 0 && errno == EINTR && !ci.signal)
                continue;
            if (got <= 0)
                break;
            if (out->n + got > CI_LIMIT)
                continue;
            if (out->n + got >= room && !(out->p = realloc (out->p, room = (out->n + got) * 2 + 1)))
                _exit (1);
            memcpy (out->p + out->n, some, got);
            out->n += got;
        }
        close (back[0]);
        if (!out->p && !(out->p = malloc (1)))
            _exit (1);
        out->p[out->n] = '\0';
    }
    while (bos_waitpid (pid, &status, 0) < 0)
        if (errno != EINTR || ci.signal) {
            kill (pid, SIGTERM);
            break;
        }
    if (writer > 0)
        while (bos_waitpid (writer, NULL, 0) < 0 && errno == EINTR)
            continue;
    if (ci.signal)
        ci_leave (128 + ci.signal);
    return WIFEXITED (status) ? WEXITSTATUS (status) : 128 + WTERMSIG (status);
}

/* ssh -a -x, the words of FIRST, those of the user, the host, and COMMAND. */
static int
ci_ssh (const char *const *first, const char *command, const char *input, int take, struct ci_text *out)
{
    char *argv[ci.options_n + 24];
    int n = 0;
    argv[n++] = "ssh";
    argv[n++] = "-a";
    argv[n++] = "-x";
    while (*first)
        argv[n++] = (char *) *first++;
    if (ci.port) {
        argv[n++] = "-p";
        argv[n++] = (char *) ci.port;
    }
    for (int i = 0; i < ci.options_n; i++)
        argv[n++] = ci.options[i];
    argv[n++] = (char *) ci.host;
    if (command)
        argv[n++] = (char *) command;
    argv[n] = NULL;
    return ci_run (argv, input, take, out, 0);
}

/* ---- the keys ---- */

static void
ci_strip (struct ci_text *t)
{
    while (t->n && t->p[t->n - 1] == '\n')
        t->p[--t->n] = '\0';
}

static int
ci_read (const char *path, struct ci_text *t)
{
    FILE *f = fopen (path, "re");
    struct stat st;
    t->p = NULL;
    t->n = 0;
    if (!f || fstat (fileno (f), &st) || S_ISDIR (st.st_mode)) {
        ci_say ("cat: %s: %s\n", path, f ? strerror (EISDIR) : strerror (errno));
        if (f)
            fclose (f);
        return 0;
    }
    if (!(t->p = malloc (CI_LIMIT + 1)))
        _exit (1);
    t->n = fread (t->p, 1, CI_LIMIT, f);
    t->p[t->n] = '\0';
    fclose (f);
    /* A text of a shell has no such byte. */
    size_t kept = 0;
    for (size_t i = 0; i < t->n; i++)
        if (t->p[i])
            t->p[kept++] = t->p[i];
    t->p[t->n = kept] = '\0';
    return 1;
}

static int
ci_ends_in (const char *text, const char *end)
{
    size_t n = strlen (text), m = strlen (end);
    return n >= m && !strcmp (text + n - m, end);
}

/* The newest ~/.ssh/id*.pub that is no certificate, or NULL. */
static char *
ci_usual_file (void)
{
    const char *home = getenv ("HOME");
    char *pattern, *best = NULL;
    struct timespec when = { 0 };
    glob_t found;
    size_t n = 0;
    home = home ? home : "";
    /* The home is a name, not a pattern. */
    if (!(pattern = malloc (2 * strlen (home) + 32)))
        _exit (1);
    for (const char *p = home; *p; p++) {
        if (strchr ("*?[]\\", *p))
            pattern[n++] = '\\';
        pattern[n++] = *p;
    }
    strcpy (pattern + n, "/.ssh/id*.pub");
    if (!glob (pattern, 0, NULL, &found)) {
        for (size_t i = 0; i < found.gl_pathc; i++) {
            struct stat st;
            if (ci_ends_in (found.gl_pathv[i], "-cert.pub") || stat (found.gl_pathv[i], &st))
                continue;
            if (!best || st.st_mtim.tv_sec > when.tv_sec || (st.st_mtim.tv_sec == when.tv_sec && st.st_mtim.tv_nsec > when.tv_nsec)) {
                free (best);
                best = ci_fmt ("%s", found.gl_pathv[i]);
                when = st.st_mtim;
            }
        }
        globfree (&found);
    }
    free (pattern);
    return best;
}

static void
ci_use_file (const char *path)
{
    if (!path || !*path) {
        ci_say ("%s: ERROR: no ID file found\n", CI_NAME);
        _exit (1);
    }
    ci.source = ci_ends_in (path, ".pub") ? ci_fmt ("%s", path) : ci_fmt ("%s.pub", path);
    if (!ci.forced) {
        /* With a folder, so that ssh does not take the name for its own. */
        ci.private = ci_fmt ("%s%.*s", strchr (ci.source, '/') ? "" : "./", (int) strlen (ci.source) - 4, ci.source);
    }
    const char *missing = eaccess (ci.source, R_OK) ? ci.source : ci.private && eaccess (ci.private, R_OK) ? ci.private : NULL;
    if (missing) {
        ci_say ("\n%s: ERROR: failed to open ID file '%s': No such file\n", CI_NAME, missing);
        if (missing == ci.private)
            ci_say ("\t(to install the contents of '%s' anyway, look at the -f option)\n", ci.source);
        _exit (1);
    }
}

static int
ci_lines (const char *text)
{
    int n = *text != '\0';
    for (; *text; text++)
        n += *text == '\n';
    return n;
}

/* Try to log in with each key. Those that the host refuses are left. */
static char *
ci_filter (const struct ci_text *keys)
{
    char *left = calloc (1, keys->n + 2), *end = left, *scratch = ci_fmt ("%s/popids_tmp_id", ci.folder);
    if (!left)
        _exit (1);
    ci_say ("%s: INFO: attempting to log in with the new key(s), to filter out any that are already installed\n", CI_NAME);
    for (const char *p = keys->p; *p;) {
        size_t n = strcspn (p, "\n");
        struct ci_text answer;
        const char *identity = ci.private;
        if (!identity) {
            /* The private half is in the agent; ssh finds it by the public. */
            for (int i = 0; i < 2; i++) {
                char *path = ci_fmt ("%s%s", scratch, i ? ".pub" : "");
                FILE *f = fopen (path, "we");
                if (f) {
                    fprintf (f, "%.*s\n", (int) n, p);
                    fclose (f);
                    chmod (path, 0600);
                }
                free (path);
            }
            identity = scratch;
        }
        const char *const first[] = { "-i", identity, "-o", "ControlPath=none", "-o", "LogLevel=INFO", "-o", "PreferredAuthentications=publickey",
                                      "-o", "IdentitiesOnly=yes", NULL };
        if (ci_ssh (first, "exit", NULL, 3, &answer)) {
            if (!strstr (answer.p, "Permission denied")) {
                /* No use to go on: the host is not there, or the like. */
                ci_strip (&answer);
                ci_say ("\n%s: ", CI_NAME);
                for (const char *q = answer.p;; q++) {
                    size_t m = strcspn (q, "\n");
                    ci_say ("ERROR: %.*s\n", (int) m, q);
                    q += m;
                    if (!*q)
                        break;
                }
                ci_say ("\n");
                ci_leave (1);
            }
            memcpy (end, p, n);
            end += n;
            *end++ = '\n';
        }
        free (answer.p);
        p += n + (p[n] == '\n');
    }
    free (scratch);
    if (end > left)
        end[-1] = '\0';
    if (!*left) {
        ci_say ("\n%s: WARNING: All keys were skipped because they already exist on the remote system.\n"
                "\t\t(if you think this is a mistake, you may want to use -f option)\n\n", CI_NAME);
        ci_leave (0);
    }
    ci_say ("%s: INFO: %d key(s) remain to be installed -- if you are prompted now it is to install the new keys\n", CI_NAME, ci_lines (left));
    return left;
}

/* ---- installing ---- */

/* TEXT with a backslash before each of WHICH. */
static char *
ci_escape (const char *text, const char *which)
{
    char *out = malloc (2 * strlen (text) + 1), *to = out;
    if (!out)
        _exit (1);
    for (; *text; text++) {
        if (strchr (which, *text))
            *to++ = '\\';
        *to++ = *text;
    }
    *to = '\0';
    return out;
}

/* TEXT as one word of a shell. */
static char *
ci_quote (const char *text)
{
    char *out = malloc (4 * strlen (text) + 3), *to = out;
    if (!out)
        _exit (1);
    *to++ = '\'';
    for (; *text; text++)
        if (*text == '\'')
            to = stpcpy (to, "'\\''");
        else
            *to++ = *text;
    strcpy (to, "'");
    return out;
}

static int
ci_install (const char *keys)
{
    static const char *const none[] = { NULL };
    /* The other side's sh sets the name, so that $HOME is possible in it. */
    char *name = ci_escape (ci.target ? ci.target : CI_TARGET, "\"");
    char *script = ci_fmt ("cd; umask 077; file=\"%s\"; %s"
                           "folder=$(dirname \"$file\"); mkdir -p \"$folder\" || exit 1; "
                           "if [ -s \"$file\" ] && [ -n \"$(tail -c 1 \"$file\")\" ]; then echo >> \"$file\" || exit 1; fi; "
                           "cat >> \"$file\" || exit 1; "
                           "if command -v restorecon > /dev/null 2>&1; then restorecon -F \"$folder\" \"$file\"; fi",
                           name, ci.target ? "" : "if [ -f /etc/openwrt_release ] && [ \"$(id -u)\" = 0 ]; then "
                                                  "file=/etc/dropbear/authorized_keys; fi; ");
    char *word = ci_quote (script), *command = ci_fmt ("exec sh -c %s", word), *input = ci_fmt ("%s\n", keys);
    int status = ci_ssh (none, command, input, 0, NULL);
    free (input);
    free (command);
    free (word);
    free (script);
    free (name);
    return status;
}

static int
ci_install_sftp (const char *keys)
{
    char *socket = ci_fmt ("%s/master-conn", ci.folder), *local = ci_fmt ("%s/authorized_keys", ci.folder);
    char *option = ci_fmt ("ControlPath='%s'", socket), *here = ci_escape (local, "\"\\");
    const char *target = ci.target ? ci.target : CI_TARGET, *slash = strrchr (target, '/');
    char *there = ci_escape (target, "\"\\");
    char *up = slash ? ci_fmt ("%.*s", slash == target ? 1 : (int) (slash - target), target) : ci_fmt ("."), *folder = ci_escape (up, "\"\\");
    const char *const master[] = { "-f", "-N", "-M", "-S", socket, NULL };
    char *sftp[] = { "sftp", "-b", "-", "-o", option, "ignored", NULL };
    char *end[] = { "ssh", "-a", "-x", "-S", socket, "-O", "exit", "ignored", NULL };
    /* One connection for all, so that a password is asked for once. */
    int status = ci_ssh (master, NULL, NULL, 0, NULL);
    if (!status) {
        char *batch = ci_fmt ("-get \"%s\" \"%s\"\n", there, here);
        status = ci_run (sftp, batch, 0, NULL, 0);
        free (batch);
        if (!status) {
            struct stat st;
            char last = '\n';
            int fd = open (local, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
            if (fd >= 0 && !fstat (fd, &st) && st.st_size && pread (fd, &last, 1, st.st_size - 1) != 1)
                status = 1;
            char *more = ci_fmt ("%s%s\n", last == '\n' ? "" : "\n", keys);
            size_t n = strlen (more);
            if (fd < 0 || status || lseek (fd, 0, SEEK_END) < 0 || write (fd, more, n) != (ssize_t) n || close (fd)) {
                ci_say ("%s: ERROR: %s: %s\n", CI_NAME, local, strerror (errno));
                status = 1;
            }
            free (more);
        }
        if (!status) {
            batch = ci_fmt ("-mkdir \"%s\"\nchmod 700 \"%s\"\nput \"%s\" \"%s\"\nchmod 600 \"%s\"\n", folder, folder, here, there, there);
            /* The folder of a path without one is the home: its mode stays. */
            if (!slash || slash == target) {
                free (batch);
                batch = ci_fmt ("put \"%s\" \"%s\"\nchmod 600 \"%s\"\n", here, there, there);
            }
            status = ci_run (sftp, batch, 0, NULL, 0);
            free (batch);
        }
        ci_run (end, NULL, 0, NULL, 1);
    }
    free (socket);
    free (local);
    free (option);
    free (here);
    free (there);
    free (up);
    free (folder);
    return status;
}

static void
ci_tell_done (int count)
{
    printf ("\nNumber of key(s) added: %d\n\nNow try logging into the machine, with: \"%s", count, ci.sftp ? "sftp" : "ssh");
    if (ci.by_file)
        printf (" -i%s%s", ci.private ? " " : "", ci.private ? ci.private : "");
    if (ci.port)
        printf (" %s %s", ci.sftp ? "-P" : "-p", ci.port);
    for (int i = 0; i + 1 < ci.options_n; i += 2) {
        char *word = ci_quote (ci.options[i + 1]);
        printf (" %s %s", ci.options[i], word);
        free (word);
    }
    char *word = ci_quote (ci.host);
    printf (" %s\"\nand check to make sure that only the key(s) you wanted were added.\n\n", word);
    free (word);
}

/* ---- options ---- */

static void
ci_twice (void)
{
    ci_say ("\n%s: ERROR: -i option must not be specified more than once\n\n", CI_NAME);
    ci_usage ();
}

/* Whether a file is a key, rather than the name of a host. */
static int
ci_is_key (const char *path)
{
    static const char *const kinds[] = { "ssh-", "ecdsa-sha2-", "sk-ssh-", "sk-ecdsa-" };
    FILE *f = fopen (path, "re");
    char *line = NULL;
    size_t room = 0;
    int found = 0;
    while (f && !found && getline (&line, &room, f) > 0) {
        found = !strncmp (line, "-----BEGIN OPENSSH ", 19);
        for (size_t i = 0; i < sizeof kinds / sizeof *kinds && *line != '#'; i++) {
            const char *p = strstr (line, kinds[i]), *space = p ? strchr (p, ' ') : NULL;
            found |= space && !strncmp (space, " AAAA", 5);
        }
    }
    free (line);
    if (f)
        fclose (f);
    return found;
}

/* The file of -i, when the next word can be one. Returns how many words it
   takes. */
static int
ci_identity (char **next, int left)
{
    ci.by_file = 1;
    if (left && next[0][0] != '-') {
        const char *name = next[0];
        if (left > 1) {
            char *usual = *name ? NULL : ci_usual_file ();
            ci_use_file (*name ? name : usual);
            free (usual);
            return 1;
        }
        if (ci_is_key (name)) {
            ci_say ("\n%s: ERROR: Missing hostname. Use \"-i -- %s\" if you really mean to use this as the hostname\n\n", CI_NAME, name);
            ci_usage ();
        }
    }
    char *usual = ci_usual_file ();
    ci_use_file (usual);
    free (usual);
    return 0;
}

static void
ci_main (int argc, char **argv)
{
    int at = 1;
    memset (&ci, 0, sizeof ci);
    if (!(ci.options = calloc (argc * 2 + 2, sizeof *ci.options)))
        _exit (1);
    for (; at < argc && argv[at][0] == '-' && argv[at][1]; at++) {
        if (!strcmp (argv[at], "--")) {
            at++;
            break;
        }
        for (const char *p = argv[at] + 1; *p; p++) {
            const char *arg = NULL;
            if (!strchr ("ipoFtfnsxh?", *p)) {
                ci_say ("Illegal option -%c\n", *p);
                ci_usage ();
            }
            if (strchr ("poFt", *p)) {
                arg = p[1] ? p + 1 : at + 1 < argc ? argv[++at] : NULL;
                if (!arg) {
                    ci_say ("No arg for -%c option\n", *p);
                    ci_usage ();
                }
            }
            switch (*p) {
            case 'i':
                if (ci.by_file)
                    ci_twice ();
                /* Words behind this one belong to it only when it ends here. */
                int took = ci_identity (argv + at + 1, argc - at - 1);
                if (took) {
                    /* Keep the letters that are left in this word. */
                    argv[at + 1] = argv[at];
                    p = argv[at + 1] + (p - argv[at]);
                    at++;
                }
                break;
            case 'p': ci.port = arg; break;
            case 'o':
            case 'F':
                ci.options[ci.options_n++] = *p == 'o' ? "-o" : "-F";
                ci.options[ci.options_n++] = (char *) arg;
                break;
            case 't': ci.target = arg; break;
            case 'f': ci.forced = 1; break;
            case 'n': ci.dry = 1; break;
            case 's': ci.sftp = 1; break;
            case 'x': break;
            default: ci_usage ();
            }
            if (arg)
                break;
        }
    }
    if (at == argc)
        ci_usage ();
    if (argc - at > 1) {
        ci_say ("%s: ERROR: Too many arguments.  Expecting a target hostname, got: \n\n", CI_NAME);
        ci_usage ();
    }
    ci.host = argv[at];

    struct sigaction note = { .sa_handler = ci_note_signal };
    static const int numbers[] = { SIGINT, SIGTERM, SIGQUIT, SIGHUP };
    for (int i = 0; i < 4; i++)
        sigaction (numbers[i], &note, NULL);

    struct ci_text keys = { 0 };
    int from_agent = 0;
    if (!ci.source) {
        char *list[] = { "ssh-add", "-L", NULL };
        from_agent = !ci_run (list, NULL, 1, &keys, 1);
        ci_strip (&keys);
        from_agent = from_agent && keys.n;
        if (!from_agent) {
            free (keys.p);
            keys = (struct ci_text) { 0 };
            char *usual = ci_usual_file ();
            if (usual)
                ci_use_file (usual);
            free (usual);
        }
    }
    if (from_agent)
        ci_say ("%s: INFO: Source of key(s) to be installed: ssh-add -L\n", CI_NAME);
    else {
        ci_say ("%s: INFO: Source of key(s) to be installed: %s%s%s\n", CI_NAME, ci.source ? "\"" : "", ci.source ? ci.source : "", ci.source ? "\"" : "");
        if (ci.source)
            ci_read (ci.source, &keys);
        ci_strip (&keys);
    }
    if (!keys.n) {
        ci_say ("%s: ERROR: No identities found\n", CI_NAME);
        _exit (1);
    }

    const char *home = getenv ("HOME");
    home = home ? home : "";
    ci.folder = ci_fmt ("%s/.ssh/ssh-copy-id.XXXXXXXXXX", home);
    if (!mkdtemp (ci.folder)) {
        ci_say ("mktemp: failed to create directory via template '%s/.ssh/ssh-copy-id.XXXXXXXXXX': %s\n"
                "%s: ERROR: failed to create required temporary directory under ~/.ssh (HOME=\"%s\")\n", home, strerror (errno), CI_NAME, home);
        _exit (1);
    }

    /* A look at the name of the server, without logging in. */
    static const char *const probe[] = { "-v", "-o", "PreferredAuthentications=,", "-o", "ControlPath=none", NULL };
    struct ci_text said;
    ci_ssh (probe, NULL, NULL, 3, &said);
    const char *version = strstr (said.p, "remote software version ");
    int netscreen = version && !strncmp (version + 24, "NetScreen", 9);
    free (said.p);

    char *left = ci.forced ? keys.p : ci_filter (&keys);
    int count = ci_lines (left), status;
    if (ci.dry) {
        printf ("=-=-=-=-=-=-=-=\nWould have added the following key(s):\n\n%s\n=-=-=-=-=-=-=-=\n", left);
        status = 0;
    } else if (netscreen) {
        /* It takes DSA keys only, which ssh has no more. */
        for (int i = 1; i <= count; i++)
            ci_say ("%s: WARNING: Non-dsa key (#%d) skipped (NetScreen only supports DSA keys)\n", CI_NAME, i);
        status = 1;
    } else {
        status = (ci.sftp ? ci_install_sftp : ci_install) (left) != 0;
        if (!status)
            ci_tell_done (count);
    }
    if (fflush (stdout) || ferror (stdout)) {
        ci_say ("ssh-copy-id: write error: %s\n", strerror (errno));
        status = 1;
    }
    ci_leave (status);
}

int
ssh_copy_id_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, ci_main);
}

char *ssh_copy_id_doc[] = {
    "Let a public key of yours log in on another host.",
    "",
    "Adds the keys that the ssh-agent holds, or else the newest ~/.ssh/id*.pub,",
    "to ~/.ssh/authorized_keys of the user on HOST. Keys that can already log in",
    "are left out. ssh asks for a password where one is needed.",
    "",
    "  -f         do not try the keys first",
    "  -i [FILE]  the key of this file, or without FILE the newest one",
    "  -n         only show what would be added",
    "  -p PORT, -F CONFIG, -o OPTION",
    "             given to ssh",
    "  -s         use sftp, for a host that runs no commands",
    "  -t PATH    another file on the host",
    "  -x         accepted, and of no effect here",
    "",
    "Exit Status:",
    "0, also when no key was missing, or 1 after an error.",
    (char *) NULL
};
