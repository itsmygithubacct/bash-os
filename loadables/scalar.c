/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"
#include "git-service.h"
#include "run-apart.h"
#include "_git_config.h"
#include <sys/utsname.h>
#include <sys/stat.h>
#include <dirent.h>
#include <time.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>

extern int git_empty_directory (const char *);
extern int bos_git_diagnostic_zip (FILE *, const char *, const char *, const char *);

static int
scalar_usage_to (const char *cmd, FILE *out)
{
    if (!cmd)
        fputs ("usage: scalar [-C <directory>] [-c <key>=<value>] <command> [<options>]\n\n"
               "Commands:\n\tclone\n\tlist\n\tregister\n\tunregister\n\trun\n\treconfigure\n"
               "\tdelete\n\thelp\n\tversion\n\tdiagnose\n\n", out);
    else if (!strcmp (cmd, "clone"))
        fputs ("usage: scalar clone [--single-branch] [--branch <main-branch>] [--full-clone]\n"
               "       \t[--[no-]src] [--[no-]tags] <url> [<enlistment>]\n\n"
               "    -b, --branch <branch>  choose the initial branch\n"
               "    --[no-]full-clone      populate the entire tree\n"
               "    --[no-]single-branch   limit the branches fetched\n"
               "    --[no-]src             put the checkout under src\n"
               "    --[no-]tags            fetch tags with branches\n\n", out);
    else if (!strcmp (cmd, "run"))
        fputs ("usage: scalar run <task> [<enlistment>]\n       Tasks:\n       \tconfig\n"
               "       \tcommit-graph\n       \tfetch\n       \tloose-objects\n       \tpack-files\n       \n\n", out);
    else if (!strcmp (cmd, "version"))
        fputs ("usage: scalar verbose [-v | --verbose] [--build-options]\n\n"
               "    -v, --verbose       show the Git version\n"
               "    --build-options     describe the build\n\n", out);
    else if (!strcmp (cmd, "reconfigure"))
        fputs ("usage: scalar reconfigure [--all | <enlistment>]\n\n"
               "    -a, --all           apply settings to every enlistment\n\n", out);
    else if (!strcmp (cmd, "help")) fputs ("usage: scalar help\n\n", out);
    else fprintf (out, "usage: scalar %s %s\n\n", cmd,
                  !strcmp (cmd, "delete") ? "<enlistment>" : "[<enlistment>]");
    return 129;
}

static int
scalar_usage (const char *cmd)
{
    return scalar_usage_to (cmd, stderr);
}

/* Run the builtin in a fresh child. Git keeps per-invocation configuration
   and lock state, and some Scalar tasks need several invocations. */
static int
scalar_git (const char **args)
{
    fflush (stdout);
    pid_t child = fork ();
    if (child < 0) return 1;
    if (!child) {
        WORD_LIST *words = NULL;
        for (int i = 0; args[i]; i++) words = make_word_list (make_word (args[i]), words);
        _exit (git_builtin (REVERSE_LIST (words, WORD_LIST *)));
    }
    int status;
    return bos_wait_program (child, &status) < 0 || !WIFEXITED (status) ? 1 : WEXITSTATUS (status);
}

/* Both the user and repository files are updated by Git's lockfile writer. */
static int
scalar_register (const char *path, int remove)
{
    char file[PATH_MAX];
    if (bgit_config_global_file (file, sizeof file)) return 1;
    bgit_config cfg = { 0 };
    if (bgit_config_read_file (&cfg, file, 1) < 0) return 1;
    int found = 0;
    for (size_t i = 0; i < cfg.n; i++)
        if (!strcmp (cfg.entries[i].key, "scalar.repo") && cfg.entries[i].value &&
            !strcmp (cfg.entries[i].value, path)) found = 1;
    bgit_config_release (&cfg);
    if (found) puts (path);
    if (found != remove) return 0;
    struct bgit_config_change change = {
        .key = "scalar.repo", .how = remove ? BGIT_CONFIG_UNSET_ALL : BGIT_CONFIG_ADD,
        .values = &path, .n_values = remove ? 0 : 1, .fixed = 1, .pattern = remove ? path : NULL
    };
    return bgit_config_change_file (file, &change) != 0;
}

static int
scalar_configure (const bgit_repo *repo, int force)
{
    static const char *const defaults[][2] = {
        {"core.fscache","true"}, {"core.multiPackIndex","true"}, {"core.preloadIndex","true"},
        {"core.untrackedCache","true"}, {"core.autoCRLF","false"}, {"core.safeCRLF","false"},
        {"am.keepCR","true"}, {"credential.https://dev.azure.com.useHttpPath","true"},
        {"credential.validate","false"}, {"gc.auto","0"}, {"gui.gcWarning","false"},
        {"index.skipHash","false"}, {"index.threads","true"}, {"index.version","4"},
        {"merge.stat","false"}, {"merge.renames","true"}, {"pack.useBitmaps","false"},
        {"pack.useSparse","true"}, {"receive.autoGC","false"}, {"feature.manyFiles","false"},
        {"feature.experimental","false"}, {"fetch.unpackLimit","1"}, {"fetch.writeCommitGraph","false"},
        {"fetch.showForcedUpdates","false"}, {"status.aheadBehind","false"},
        {"commitGraph.generationVersion","1"}, {"log.excludeDecoration","refs/prefetch/*"}
    };
    char file[PATH_MAX];
    bgit_config cfg = { 0 };
    if (bgit_config_repo_file (repo, file, sizeof file) ||
        bgit_config_load (&cfg, repo, NULL, 0)) return 1;
    int failed = 0;
    for (size_t i = 0; i < sizeof defaults / sizeof *defaults && !failed; i++) {
        const char *key = defaults[i][0];
        if (!force && bgit_config_get (&cfg, key)) continue;
        struct bgit_config_change change = {
            .key = key, .how = BGIT_CONFIG_SET_ALL, .values = &defaults[i][1], .n_values = 1
        };
        failed = bgit_config_change_file (file, &change) != 0;
    }
    bgit_config_release (&cfg);
    return failed;
}

static int
scalar_list (int apply)
{
    bgit_config cfg = { 0 };
    if (bgit_config_load (&cfg, NULL, NULL, 0)) return 1;
    int failed = 0;
    for (size_t i = 0; i < cfg.n; i++) {
        const char *path = cfg.entries[i].value;
        if (strcmp (cfg.entries[i].key, "scalar.repo") || !path) continue;
        if (!apply) puts (path);
        else {
            bgit_repo repo;
            if (bgit_repo_open (path, &repo) == 0) {
                failed |= scalar_configure (&repo, 1);
                bgit_repo_release (&repo);
            } else if (access (path, F_OK) && errno == ENOENT) {
                failed |= scalar_register (path, 1);
                fprintf (stderr, "warning: removed stale scalar.repo '%s'\n", path);
            } else failed = 1;
        }
    }
    bgit_config_release (&cfg);
    return failed;
}

static int
scalar_diagnose (const bgit_repo *repo, const char *enlistment)
{
    char dir[PATH_MAX], file[PATH_MAX], stamp[40], summary[8192], packs[128], loose[128];
    time_t now = time (NULL);
    strftime (stamp, sizeof stamp, "%Y%m%d_%H%M%S", localtime (&now));
    if (snprintf (dir, sizeof dir, "%s/.scalarDiagnostics", enlistment) >= (int) sizeof dir ||
        (mkdir (dir, 0777) && errno != EEXIST) ||
        snprintf (file, sizeof file, "%s/git-diagnostics-%s.zip", dir, stamp) >= (int) sizeof file) return 1;
    FILE *out = fopen (file, "wx");
    if (!out) return 1;
    unsigned counts[2] = { 0 };
    for (unsigned i = 0; i <= 256; i++) {
        char path[PATH_MAX], part[8];
        if (i < 256) snprintf (part, sizeof part, "%02x", i);
        else strcpy (part, "pack");
        if (snprintf (path, sizeof path, "%s/objects/%s", repo->common_dir, part) >= (int) sizeof path) continue;
        DIR *d = opendir (path);
        if (!d) continue;
        struct dirent *entry;
        while ((entry = readdir (d)))
            if (i < 256 ? strlen (entry->d_name) == 38 : strstr (entry->d_name, ".pack") != NULL)
                counts[i == 256]++;
        closedir (d);
    }
    snprintf (summary, sizeof summary, "git version 2.47.3\nRepository root: %s\n", repo->work_tree);
    snprintf (packs, sizeof packs, "Pack files: %u\n", counts[1]);
    snprintf (loose, sizeof loose, "Loose objects: %u\n", counts[0]);
    fprintf (stderr, "Collecting diagnostic info\n\n%s", summary);
    int failed = bos_git_diagnostic_zip (out, summary, packs, loose);
    if (fclose (out) || failed) return 1;
    fprintf (stderr, "\nDiagnostics complete.\nAll of the gathered info is captured in '%s'\n", file);
    return 0;
}

/* A maintenance fetch populates a separate namespace. It must leave both
   FETCH_HEAD and the user's remote-tracking branches alone. */
static int
scalar_prefetch (const bgit_repo *repo)
{
    bgit_config cfg = { 0 };
    if (bgit_config_load (&cfg, repo, NULL, 0)) return 1;
    int failed = 0;
    for (size_t i = 0; i < cfg.n; i++) {
        const char *key = cfg.entries[i].key, *spec = cfg.entries[i].value;
        size_t len = strlen (key);
        if (!spec || len <= 13 || strncmp (key, "remote.", 7) || strcmp (key + len - 6, ".fetch"))
            continue;
        const char *colon = strchr (spec, ':');
        if (!colon || strncmp (colon + 1, "refs/", 5) || !strncmp (spec + (*spec == '+'), "refs/tags/", 10))
            continue;
        char *name = strndup (key + 7, len - 13), *dest = NULL;
        if (!name || *name == '-' || *spec == '-' || colon - spec > 4096 ||
            asprintf (&dest, "%.*s:refs/prefetch/%s", (int) (colon - spec), spec, colon + 6) < 0)
            failed = 1;
        else if (scalar_git ((const char *[]) {
            "fetch", "--quiet", "--no-write-fetch-head", "--no-tags",
            "--no-recurse-submodules", "--refmap=", name, dest, NULL })) failed = 1;
        free (dest);
        free (name);
    }
    bgit_config_release (&cfg);
    return failed;
}

static int
scalar_run (int argc, char **argv)
{
    const char *settings[128];
    int nsettings = 0, i = 1;
    while (i + 1 < argc && (!strcmp (argv[i], "-C") || !strcmp (argv[i], "-c"))) {
        if (argv[i][1] == 'C') {
            if (*argv[i + 1] && chdir (argv[i + 1])) {
                fprintf (stderr, "fatal: could not change to '%s': %s\n", argv[i + 1], strerror (errno));
                return 128;
            }
        } else {
            if (nsettings == 128) return scalar_usage (NULL);
            settings[nsettings++] = argv[i + 1];
        }
        i += 2;
    }
    if (i == argc) return scalar_usage (NULL);
    const char *cmd = argv[i++];
    if (!strcmp (cmd, "list")) {
        if (i == argc) return scalar_list (0);
        fputs ("fatal: `scalar list` does not take arguments\n", stderr);
        return 128;
    }
    int clone = !strcmp (cmd, "clone"), version = !strcmp (cmd, "version");
    int run = !strcmp (cmd, "run"), reconfigure = !strcmp (cmd, "reconfigure");
    int remove = !strcmp (cmd, "unregister"), deleting = !strcmp (cmd, "delete");
    int diagnose = !strcmp (cmd, "diagnose");
    if (!strcmp (cmd, "help")) {
        if (i != argc) return scalar_usage (cmd);
        return scalar_git ((const char *[]) { "help", "scalar", NULL });
    }
    if (!clone && !version && !run && !reconfigure && !remove && !deleting && !diagnose &&
        strcmp (cmd, "register")) return scalar_usage (NULL);
    const char *path = NULL, *source = NULL, *branch = NULL, *task = NULL;
    int src = 1, full = 0, single = 0, tags = 1, all = 0, build = 0, end = 0;
    for (; i < argc; i++) {
        const char *w = argv[i];
        if (!end && !strcmp (w, "--")) { end = 1; continue; }
        if (!end && *w == '-' && w[1]) {
            int neg = !strncmp (w, "--no-", 5);
            const char *opt = neg ? w + 5 : w + 2;
            if (!strcmp (w, "-h") || !strcmp (w, "--help")) return scalar_usage_to (cmd, stdout);
            if (clone && (!strcmp (w, "-b") || !strcmp (w, "--branch")) && i + 1 < argc)
                branch = argv[++i];
            else if (clone && !strncmp (w, "--branch=", 9)) branch = w + 9;
            else if (clone && !strncmp (w, "-b", 2) && w[2]) branch = w + 2;
            else if (clone && w[1] == '-' && !strcmp (opt, "full-clone")) full = !neg;
            else if (clone && w[1] == '-' && !strcmp (opt, "single-branch")) single = !neg;
            else if (clone && w[1] == '-' && !strcmp (opt, "src")) src = !neg;
            else if (clone && w[1] == '-' && !strcmp (opt, "tags")) tags = !neg;
            else if (version && (!strcmp (w, "-v") || !strcmp (opt, "verbose"))) continue;
            else if (version && !strcmp (opt, "build-options")) build = !neg;
            else if (reconfigure && (!strcmp (w, "-a") || !strcmp (opt, "all"))) all = !neg;
            else {
                if (w[1] == '-') fprintf (stderr, "error: unknown option `%s'\n", w + 2);
                else fprintf (stderr, "error: unknown switch `%c'\n", w[1]);
                return scalar_usage (cmd);
            }
        } else if (clone && !source) source = w;
        else if (run && !task) task = w;
        else if (!path) path = w;
        else return scalar_usage (cmd);
    }
    if (version) {
        if (path) return scalar_usage (cmd);
        fputs ("git version 2.47.3\n", stderr);
        if (build) {
            struct utsname u = { 0 };
            uname (&u);
            fprintf (stderr, "cpu: %s\nno commit associated with this build\nsizeof-long: %zu\n"
                    "sizeof-size_t: %zu\nshell-path: /bin/sh\n", u.machine, sizeof (long), sizeof (size_t));
        }
        fputc ('\n', stderr);
        return 0;
    }
    if (deleting && !path) return scalar_usage (cmd);
    if (all) return path ? scalar_usage (cmd) : scalar_list (1);
    if (run && (!task || (strcmp (task, "all") && strcmp (task, "config") &&
        strcmp (task, "commit-graph") && strcmp (task, "fetch") &&
        strcmp (task, "loose-objects") && strcmp (task, "pack-files")))) {
        if (task) fprintf (stderr, "error: no such task: '%s'\n", task);
        return scalar_usage (cmd);
    }
    char target[PATH_MAX], here[PATH_MAX], absolute[PATH_MAX], nested[PATH_MAX];
    if (!getcwd (here, sizeof here)) return 128;
    if (clone) {
        if (!source) {
            fputs ("fatal: You must specify a repository to clone.\n\n", stderr);
            return scalar_usage (cmd);
        }
        char *base = strdup (source);
        if (!base) return 128;
        if (!path) {
            size_t len = strlen (base);
            while (len && base[len - 1] == '/') base[--len] = 0;
            if (len >= 4 && !strcmp (base + len - 4, ".git")) base[len - 4] = 0;
            path = strrchr (base, '/');
            path = path ? path + 1 : base;
            if (!*path || !strcmp (path, ".") || !strcmp (path, "..")) return 128;
        }
        if (snprintf (target, sizeof target, "%s%s", path, src ? "/src" : "") >= (int) sizeof target) return 128;
        const char *args[270];
        int j = 0;
        for (int k = 0; k < nsettings; k++) { args[j++] = "-c"; args[j++] = settings[k]; }
        args[j++] = "clone";
        args[j++] = "--filter=blob:none";
        if (!full) args[j++] = "--sparse";
        if (single) args[j++] = "--single-branch";
        if (!tags) args[j++] = "--no-tags";
        if (branch) { args[j++] = "-b"; args[j++] = branch; }
        args[j++] = "--"; args[j++] = source; args[j++] = target; args[j] = NULL;
        if (scalar_git (args)) return 1;
        path = target;
    }
    if (!path) path = ".";
    if (!realpath (path, absolute)) {
        int why = errno;
        if (snprintf (absolute, sizeof absolute, "%s%s%s", *path == '/' ? "" : here,
                      *path == '/' ? "" : "/", path) >= (int) sizeof absolute) return 128;
        if (remove && why == ENOENT) return scalar_register (absolute, 1);
        fprintf (stderr, "fatal: '%s' does not exist\n", absolute);
        return 128;
    }
    bgit_repo repo;
    int child = snprintf (nested, sizeof nested, "%s/src", absolute) < (int) sizeof nested &&
                !bgit_repo_open (nested, &repo);
    if (!child && bgit_repo_open (absolute, &repo) &&
        (deleting || bgit_repo_discover (absolute, &repo))) {
        fputs ("fatal: not a git repository (or any of the parent directories): .git\n", stderr);
        return 128;
    }
    if (!repo.work_tree || repo.bare) return 128;
    const char *root = repo.work_tree;
    if (deleting) {
        size_t n = strlen (absolute);
        struct stat st;
        if (!strcmp (absolute, "/") || (!strncmp (here, absolute, n) && (!here[n] || here[n] == '/'))) {
            fputs ("error: refusing to delete current working directory\n", stderr);
            return 1;
        }
        if (lstat (path, &st) || !S_ISDIR (st.st_mode) || strcmp (root, child ? nested : absolute)) return 1;
        if (scalar_register (root, 1)) return 1;
        return git_empty_directory (absolute) || rmdir (absolute);
    }
    if (remove) return scalar_register (root, 1);
    if (diagnose) return scalar_diagnose (&repo, absolute);
    if (reconfigure) return scalar_configure (&repo, 1);
    if (!task || !strcmp (task, "config") || !strcmp (task, "all")) {
        if (scalar_register (root, 0) || scalar_configure (&repo, 0)) return 1;
        if (!task || !strcmp (task, "config")) return 0;
    }
    if (chdir (root)) return 1;
    if ((!strcmp (task, "fetch") || !strcmp (task, "all")) &&
        scalar_prefetch (&repo)) return 1;
    if ((!strcmp (task, "commit-graph") || !strcmp (task, "all")) &&
        scalar_git ((const char *[]) { "commit-graph", "write", "--reachable", NULL })) return 1;
    if (strcmp (task, "fetch") && strcmp (task, "commit-graph"))
        return scalar_git ((const char *[]) { "repack", "-q", NULL });
    return 0;
}

static void
scalar_main (int argc, char **argv)
{
    int rc = scalar_run (argc, argv);
    if (fflush (stdout)) rc = 1;
    _exit (rc);
}

int
scalar_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, scalar_main);
}

char *scalar_doc[] = {
    "Manage Git enlistments for large working trees.",
    NULL
};

struct builtin scalar_struct = {
    "scalar", scalar_builtin, BUILTIN_ENABLED, scalar_doc,
    "scalar [-C DIR] [-c SETTING] COMMAND [ARG...]", 0
};
