/* SPDX-License-Identifier: MIT */
/* lesspipe and lessfile show what is in an archive, a compressed file or a
   package, for LESSOPEN and LESSCLOSE of less. Written from the manual pages
   lesspipe(1) and less(1) and from what the commands were seen to do.

   What to do with a file is a rule in a table; lp_rule_run () carries it out. */
#include <config.h>
#include "loadables.h"
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include "child-wait.h"
#include "command-run.h"

extern char **export_env;

/* A rule is a list of steps with ';' between them:
     words            a program and its arguments; @ is the file
     words > words    the output of the first is the input of the second
     words / words    the first of these programs that there is
     "text            a line of text, in which @ is the file as well */
struct lp_rule {
    const char *ends;                   /* of names, in small letters, # is a digit */
    const char *steps;
    const char *package;                /* who has the program, when it is said */
    char when;                          /* a look at the content comes first, see lp_content () */
    char silent;                        /* nothing is said of a missing program */
};

#define LP_ISO "isoinfo -d -i @ ; \" ; isoinfo -f -i @"

/* The first rule that fits is taken, so .tar.gz comes before .gz. */
static const struct lp_rule lp_rules[] = {
    { ".tar.gz .tgz .tar.z .tar.dz", "tar tzvf @ --force-local", .silent = 1 },
    { ".tar.bz2", "bunzip2 -dc @ > tar tvvf -" },
    { ".tar.lz .tlz", "lzip -dc @ / lunzip -dc @ > tar tvvf -" },
    { ".tar.xz .txz", "xz -dc @ > tar tfvv -" },
    { ".tar.lzma", "lzma -dc @ > tar tfvv -" },
    { ".tar.zst .tzst", "zstd -qdc @ > tar tfvv -" },
    { ".tar", "tar tvf @ --force-local", .silent = 1 },
    { ".gz .z .dz", "gzip -dc @", .silent = 1 },
    { ".bz", "bunzip -c @" },
    { ".bz2", "bunzip2 -dc @" },
    { ".lz", "lzip -dc @ / lunzip -dc @" },
    { ".xz", "xz -dc @" },
    { ".lzma", "lzma -dc @" },
    { ".zst", "zstd -qdc @" },
    { ".a", "ar tv @" },
    { ".deb .udeb .ddeb", "\"@: ; dpkg --info @ / dpkg-deb --info @ ; \" ; \"*** Contents: ; dpkg-deb --contents @", .silent = 1 },
    { ".rpm", "\"@: ; rpm -q -i -p @ ; \" ; \"*** Contents: ; rpm -q -l -p @" },
    { ".zip .jar .war .ear .xpi", "unzip -v @ / miniunzip -l @ / miniunz -l @" },
    { ".egg", "unzip -p @ EGG-INFO/PKG-INFO ; \" ; unzip -v @" },
    { ".whl", "unzip -p @ *.dist-info/METADATA ; unzip -v @" },
    { ".7z", "7za l @ / 7zr l @" },
    { ".rar .r##", "rar v @ / unrar v @" },
    { ".arj", "unarj l @" },
    { ".lha .lzh", "lha v @" },
    { ".zoo", "zoo v @ / unzoo -l @" },
    { ".iso", LP_ISO, .package = "genisoimage" },
    { ".raw .bin", LP_ISO, .package = "genisoimage", .when = 'i' },
    { ".pdf", "pdftotext -layout @ -" },
    { ".doc", "catdoc @", .when = 'd' },
    { ".gif .jpeg .jpg .pcd .png .tga .tiff .tif", "identify @", .package = "imagemagick or graphicsmagick" }
};

struct lp_job {
    const char *command;                /* lesspipe or lessfile */
    const char *name;                   /* the file as it was given */
    char *file;                         /* the same, never like an option */
    int out;                            /* where it is shown */
    int over;                           /* a signal, or nobody reads any more */
    bos_child_wait wait;
    const struct sigaction *held;       /* what the signals did before, for lessfile */
};

/* ---- signals ---- */

/* While lessfile fills its file, a signal that ends it is kept until the file
   is removed. */
static const int lp_ends[] = { SIGINT, SIGTERM, SIGHUP };
enum { LP_ENDS = sizeof lp_ends / sizeof *lp_ends };
static volatile sig_atomic_t lp_signal;

static void
lp_note (int sig)
{
    lp_signal = sig;
}

static void
lp_hold (struct sigaction before[LP_ENDS])
{
    struct sigaction note = { .sa_handler = lp_note };
    lp_signal = 0;
    for (int i = 0; i < LP_ENDS; i++)
        if (!sigaction (lp_ends[i], NULL, &before[i]) && before[i].sa_handler != SIG_IGN)
            sigaction (lp_ends[i], &note, NULL);
}

static void
lp_release (const struct sigaction before[LP_ENDS])
{
    for (int i = 0; i < LP_ENDS; i++)
        sigaction (lp_ends[i], &before[i], NULL);
    if (lp_signal)
        raise (lp_signal);
}

/* ---- output ---- */

static void
lp_write (struct lp_job *j, const char *p, size_t n)
{
    struct sigaction ignore = { .sa_handler = SIG_IGN }, before;
    sigaction (SIGPIPE, &ignore, &before);
    while (n && !j->over) {
        ssize_t k = write (j->out, p, n);
        if (k < 0 && errno == EINTR && !interrupt_state && !lp_signal && !bos_program_is_dead ())
            continue;
        if (k <= 0)
            j->over = 1;
        else {
            p += k;
            n -= (size_t) k;
        }
    }
    sigaction (SIGPIPE, &before, NULL);
}

/* ---- programs ---- */

static int
lp_have (const char *program)
{
    if (bos_program_builtin (program) && builtin_address_internal ((char *) program, 0))
        return 1;
    char *path = find_user_command (program);
    int found = path && access (path, X_OK) == 0;
    free (path);
    return found;
}

/* Start ARGV with the input IN and the output OUT; REST is a descriptor that
   only the parent needs, or -1. What a program complains of is not shown. */
static pid_t
lp_start (struct lp_job *j, char **argv, int in, int out, int rest)
{
    fflush (stdout);
    fflush (stderr);
    pid_t pid = fork ();
    if (pid)
        return pid;
    if (j->held)
        for (int i = 0; i < LP_ENDS; i++)
            sigaction (lp_ends[i], &j->held[i], NULL);
    bos_child_wait_child (&j->wait);
    bos_prepare_child ();
    signal (SIGPIPE, SIG_DFL);
    int none = open ("/dev/null", O_RDWR);
    dup2 (in < 0 ? none : in, 0);
    dup2 (out, 1);
    dup2 (none, 2);
    if (rest > 2)
        close (rest);
    if (in > 2)
        close (in);
    if (out > 2)
        close (out);
    if (none > 2)
        close (none);
    bos_run_program (argv[0], argv, NULL);
    bos_exec_program (argv[0], argv, export_env, 1);
    _exit (127);
}

/* The status of a program, or -1 when it could not be started. */
static int
lp_wait (struct lp_job *j, pid_t pid)
{
    int status = 0;
    if (pid < 0)
        return -1;
    while (waitpid (pid, &status, 0) < 0) {
        if (errno != EINTR)
            return -1;
        if (lp_signal || bos_program_is_dead ()) {
            kill (pid, lp_signal ? lp_signal : SIGTERM);
            j->over = 1;
        }
    }
    if (WIFSIGNALED (status) && (WTERMSIG (status) == SIGPIPE || WTERMSIG (status) == SIGINT))
        j->over = 1;
    return status;
}

/* ---- rules ---- */

/* Cut the next part off *REST, up to the word that is the character BY. */
static char *
lp_part (char **rest, char by)
{
    char *part = *rest, mark[4] = { ' ', by, ' ', 0 }, *end;
    if (!part)
        return NULL;
    end = strstr (part, mark);
    *rest = end ? end + 3 : NULL;
    if (end)
        *end = 0;
    return part;
}

enum { LP_WORDS = 12 };

/* The first program of TEXT that there is, in ARGV. Without one the name of
   the first is given back, and NULL if all is well. */
static const char *
lp_choose (struct lp_job *j, char *text, char *argv[LP_WORDS + 1])
{
    char *missing = NULL;
    for (char *one; (one = lp_part (&text, '/'));) {
        int n = 0;
        for (char *w = strtok (one, " "); w && n < LP_WORDS; w = strtok (NULL, " "))
            argv[n++] = strcmp (w, "@") ? w : j->file;
        argv[n] = NULL;
        if (lp_have (argv[0]))
            return NULL;
        if (!missing)
            missing = argv[0];
    }
    return missing;
}

static void
lp_text (struct lp_job *j, const char *text)
{
    for (; *text; text++)
        if (*text == '@')
            lp_write (j, j->name, strlen (j->name));
        else
            lp_write (j, text, 1);
    lp_write (j, "\n", 1);
}

static void
lp_missing (struct lp_job *j, const struct lp_rule *r, const char *program)
{
    char line[256];
    if (r->silent)
        return;
    snprintf (line, sizeof line, "%s: to show this kind of file, the program %s is needed.\n", j->command, program);
    lp_write (j, line, strlen (line));
    if (r->package) {
        snprintf (line, sizeof line, "%s: It comes with the package %s.\n", j->command, r->package);
        lp_write (j, line, strlen (line));
    }
}

static void
lp_rule_run (struct lp_job *j, const struct lp_rule *r)
{
    char *text = savestring (r->steps), *rest = text, *step;
    while (!j->over && (step = lp_part (&rest, ';'))) {
        if (*step == '"') {
            lp_text (j, step + 1);
            continue;
        }
        char *first[LP_WORDS + 1], *second[LP_WORDS + 1], *into = step;
        const char *missing;
        int ends[2];
        step = lp_part (&into, '>');
        if ((missing = lp_choose (j, step, first)) || (into && (missing = lp_choose (j, into, second)))) {
            lp_missing (j, r, missing);
            if (r->silent)
                continue;
            break;
        }
        if (!into)
            lp_wait (j, lp_start (j, first, -1, j->out, -1));
        else if (!pipe (ends)) {
            pid_t a = lp_start (j, first, -1, ends[1], ends[0]);
            close (ends[1]);
            pid_t b = lp_start (j, second, ends[0], j->out, -1);
            close (ends[0]);
            lp_wait (j, b);
            int over = j->over;         /* the first may well end early */
            lp_wait (j, a);
            j->over = over;
        }
        if (interrupt_state || lp_signal || bos_program_is_dead ())
            j->over = 1;
    }
    free (text);
}

/* Does NAME end like one of the words of ENDS? */
static int
lp_fits (const char *name, const char *ends)
{
    size_t n = strlen (name);
    while (*ends) {
        size_t k = strcspn (ends, " "), i = 0;
        if (n >= k) {
            const char *tail = name + n - k;
            while (i < k && (ends[i] == '#' ? isdigit ((unsigned char) tail[i])
                                            : tolower ((unsigned char) tail[i]) == ends[i]))
                i++;
            if (i == k)
                return 1;
        }
        ends += k + (ends[k] == ' ');
    }
    return 0;
}

/* Is the content of FD what the rule is for? Without catdoc a .doc file that
   is plain text is shown here. */
static int
lp_content (struct lp_job *j, int fd, char when)
{
    unsigned char text[16384];
    ssize_t n;
    if (when == 'i')                    /* the first descriptor of ISO 9660 is at sector 16 */
        return pread (fd, text, 6, 16 * 2048) == 6 && !memcmp (text + 1, "CD001", 5);
    if (when != 'd' || lp_have ("catdoc"))
        return 1;
    n = pread (fd, text, sizeof text, 0);
    if (n <= 0 || (n > 4 && !memcmp (text, "{\\rtf", 5)))
        return 1;
    for (ssize_t i = 0; i < n; i++)
        if (text[i] < 32 && !strchr ("\a\b\t\n\v\f\r\033", text[i] ? text[i] : 1))
            return 1;
    while (!j->over && (n = read (fd, text, sizeof text)) > 0)
        lp_write (j, (char *) text, (size_t) n);
    return 0;
}

/* ~/.lessfilter shows the file itself when its status is 0. */
static int
lp_filter (struct lp_job *j)
{
    struct stat st;
    const char *home = getenv ("HOME");
    char *filter;
    int done = 0;
    if (!home || !*home || stat (j->name, &st))
        return 0;
    filter = xmalloc (strlen (home) + sizeof "/.lessfilter");
    strcpy (stpcpy (filter, home), "/.lessfilter");
    if (!stat (filter, &st) && S_ISREG (st.st_mode) && !access (filter, X_OK)) {
        char *argv[] = { filter, (char *) j->name, NULL };
        done = lp_wait (j, lp_start (j, argv, 0, j->out, -1)) == 0;
    }
    free (filter);
    return done;
}

static void
lp_show (struct lp_job *j)
{
    struct stat st;
    if (bos_child_wait_begin (&j->wait) < 0)
        return;
    int done = lp_filter (j) || j->over;
    if (!done && lseek (j->out, 0, SEEK_CUR) >= 0 && !strcmp (j->command, "lessfile") && ftruncate (j->out, 0) == 0)
        lseek (j->out, 0, SEEK_SET);    /* what a filter wrote that did not take the file */
    for (size_t i = 0; !done && i < sizeof lp_rules / sizeof *lp_rules; i++)
        if (lp_fits (j->name, lp_rules[i].ends)) {
            int fd = open (j->file, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
            if (fd >= 0 && !fstat (fd, &st) && S_ISREG (st.st_mode) && lp_content (j, fd, lp_rules[i].when))
                lp_rule_run (j, &lp_rules[i]);
            if (fd >= 0)
                close (fd);
            done = 1;
        }
    bos_child_wait_end (&j->wait);
}

/* ---- the commands ---- */

/* The commands for the shell of the user that tell less of this one. */
static int
lp_variables (const char *command)
{
    const char *shell = getenv ("SHELL");
    size_t n = shell ? strlen (shell) : 0;
    int csh = n >= 3 && !strcmp (shell + n - 3, "csh"), piped = !strcmp (command, "lesspipe");
    char *path = find_user_command (command);
    const char *self = path && *path == '/' ? path : command;
    const char *set = csh ? "setenv %s \"%s%s %s\";\n" : "export %s=\"%s%s %s\";\n";
    printf (set, "LESSOPEN", piped ? "| " : "", self, "%s");
    printf (set, "LESSCLOSE", "", self, "%s %s");
    free (path);
    return sh_chkwrite (EXECUTION_SUCCESS);
}

/* Only a file that lessfile has made is removed: a mistake in LESSCLOSE, or
   the name that less gives for an empty output, costs nobody a file. */
static void
lp_remove (const char *path)
{
    const char *slash = strrchr (path, '/'), *base = slash ? slash + 1 : path;
    struct stat st;
    if (strncmp (base, "lessf", 5) || strlen (base) != 11 || strspn (base + 5, "abcdefghijklmnopqrstuvwxyz"
            "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") != 6 || lstat (path, &st) || !S_ISREG (st.st_mode))
        return;
    unlink (path);
}

static int
lp_into_file (struct lp_job *j)
{
    const char *folder = getenv ("TMPDIR");
    struct stat st;
    if (!folder || !*folder)
        folder = "/tmp";
    char *path = xmalloc (strlen (folder) + sizeof "/lessfXXXXXX");
    strcpy (stpcpy (path, folder), "/lessfXXXXXX");
    struct sigaction before[LP_ENDS];
    lp_hold (before);
    j->held = before;
    if ((j->out = mkostemp (path, O_CLOEXEC)) < 0) {
        int why = errno;
        lp_release (before);
        builtin_error ("cannot make a file in %s: %s", folder, strerror (why));
        free (path);
        return EXECUTION_FAILURE;
    }
    lp_show (j);
    int rc = EXECUTION_SUCCESS, some = !fstat (j->out, &st) && st.st_size > 0;
    if (close (j->out) < 0)
        some = 0;
    if (some && !interrupt_state && !lp_signal) {
        printf ("%s\n", path);
        rc = sh_chkwrite (rc);
    }
    if (!some || interrupt_state || lp_signal || rc != EXECUTION_SUCCESS)
        unlink (path);
    free (path);
    lp_release (before);
    return rc;
}

int
bashos_lesspipe (WORD_LIST *list, const char *command)
{
    struct lp_job j = { .command = command, .out = 1 };
    int n = 0, rc = EXECUTION_SUCCESS;
    for (WORD_LIST *l = list; l; l = l->next)
        n++;
    if (n > 2) {
        printf ("usage: %s [FILE [SHOWN]]\n", command);
        return sh_chkwrite (EXECUTION_SUCCESS);
    }
    if (n == 0)
        return lp_variables (command);
    if (n == 2) {
        if (!strcmp (command, "lessfile"))
            lp_remove (list->next->word->word);
        return EXECUTION_SUCCESS;
    }
    j.name = list->word->word;
    if (!*j.name)
        return EXECUTION_SUCCESS;
    j.file = xmalloc (strlen (j.name) + 3);
    strcpy (stpcpy (j.file, *j.name == '-' ? "./" : ""), j.name);
    maybe_make_export_env ();
    fflush (stdout);
    if (strcmp (command, "lessfile"))
        lp_show (&j);
    else
        rc = lp_into_file (&j);
    free (j.file);
    QUIT;
    return rc;
}

int
lesspipe_builtin (WORD_LIST *list)
{
    CHECK_HELPOPT (list);
    return bashos_lesspipe (list, "lesspipe");
}

char *lesspipe_doc[] = {
    "Show what is in an archive or a compressed file, for less.",
    "",
    "Without arguments, print the commands that make less use lesspipe; a",
    "login script can have the line  eval \"$(lesspipe)\".",
    "",
    "With FILE, write to standard output what less is to show: the list of an",
    "archive or a package, or the content of a compressed file. The end of the",
    "name decides. For any other file nothing is written, and less shows the",
    "file itself. An executable ~/.lessfilter is asked first; with the status",
    "0 its output is what is shown.",
    "",
    "With FILE and SHOWN, as less calls it for LESSCLOSE, do nothing.",
    "",
    "Exit status: 0.",
    (char *) NULL
};

struct builtin lesspipe_struct = {
    "lesspipe", lesspipe_builtin, BUILTIN_ENABLED, lesspipe_doc, "lesspipe [FILE [SHOWN]]", 0
};
