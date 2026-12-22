/* SPDX-License-Identifier: MIT */
/* kmod: the loaded kernel modules and the device nodes that modules want, as
   kmod 34 shows them (list, static-nodes). Written from the manual page,
   tmpfiles.d(5) and observed behaviour. bashkmod loads and unloads modules.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#include <config.h>

#include "loadables.h"

#include <sys/stat.h>
#include <sys/utsname.h>

#include "bos-gnu-help.h"
#include "gnu-longopt.h"
#include "kmod-loaded.h"
#include "run-apart.h"

static void km_end (int) __attribute__ ((noreturn));
static void
km_end (int status)
{
    fflush (stdout);
    fflush (stderr);
    _exit (status);
}

/* Diagnostics of getopt under NAME, the name of the subcommand. */
static void
km_call_us (const char *name)
{
    static char both[80];

    snprintf (both, sizeof both, "%s=%s", name, name);
    if (find_variable ("BASHOS_SHIM_COMMAND"))
        bind_variable ("BASHOS_SHIM_COMMAND", both, 0);
    this_command_name = (char *) name;
}

static void
km_version (void)
{
    puts ("kmod version 34.2\n+ZSTD +XZ -ZLIB +OPENSSL");
}

static void
km_help (void)
{
    this_command_name = "kmod";
    if (!bos_gnu_help ("kmod"))
        builtin_usage ();
}

/* ---- list ---- */

static void
km_list (WORD_LIST *words)
{
    static const struct bos_longopt longs[] = {
        { "syslog", BOS_NO_ARG, 's' }, { "verbose", BOS_NO_ARG, 'v' }, { "version", BOS_NO_ARG, 'V' },
        { "help", BOS_NO_ARG, 'h' }, { NULL, 0, 0 }
    };
    bos_getopt g;
    int c;

    km_call_us ("list");
    bos_getopt_init (&g, "list", "svVh", longs, words);
    g.no_hint = 1;
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c)
        {
        case 's':
            kl_to_log = 1;
            openlog ("kmod", LOG_CONS, LOG_DAEMON);
            break;
        case 'v':
            break;
        case 'V':
            km_version ();
            km_end (0);
        case 'h':
            puts ("Usage:\n\tkmod list [options]\nShow the kernel modules that are loaded.\n\n"
                  "Options:\n"
                  "\t-s, --syslog      send errors to the system log\n"
                  "\t-v, --verbose     say more\n"
                  "\t-V, --version     show the version\n"
                  "\t-h, --help        show this help");
            km_end (0);
        default:
            km_end (1);
        }
    km_call_us ("kmod");
    if (g.noperands)
    {
        kl_error ("too many arguments provided.");
        km_end (1);
    }
    km_end (kl_list ());
}

/* ---- static-nodes ---- */

enum { KM_HUMAN, KM_TMPFILES, KM_DEVNAME };

static void
km_nodes_help (void)
{
    puts ("Usage:\n\tkmod static-nodes [options]\n\n"
          "Show the device nodes in modules.devname of the running kernel: opening one\n"
          "of them loads its module.\n\n"
          "Options:\n"
          "\t-f, --format=FORMAT  human, tmpfiles or devname (see below)\n"
          "\t-o, --output=FILE    write into FILE; its folder is made too\n"
          "\t-h, --help           show this help\n\n"
          "Formats:\n"
          "\thuman        some lines for a reader, when no format is given\n"
          "\ttmpfiles     lines for systemd-tmpfiles, see tmpfiles.d(5)\n"
          "\tdevname      the lines as modules.devname has them");
}

/* Make the folders above PATH. */
static int
km_make_parents (const char *path)
{
    char *copy = savestring (path), *slash = strrchr (copy, '/');
    int wrong = 0;

    if (slash && slash != copy)
    {
        *slash = '\0';
        for (char *p = copy + 1; wrong == 0; p++)
            if (*p == '/' || *p == '\0')
            {
                char was = *p;
                struct stat st;

                *p = '\0';
                if (mkdir (copy, 0755) < 0
                    && !(errno == EEXIST && stat (copy, &st) == 0 && S_ISDIR (st.st_mode)))
                    wrong = errno == EEXIST ? ENOTDIR : errno;
                *p = was;
                if (was == '\0')
                    break;
            }
    }
    free (copy);
    return wrong;
}

static void
km_nodes (WORD_LIST *words)
{
    static const struct bos_longopt longs[] = {
        { "output", BOS_REQ_ARG, 'o' }, { "format", BOS_REQ_ARG, 'f' }, { "help", BOS_NO_ARG, 'h' },
        { NULL, 0, 0 }
    };
    static const char *const formats[] = { "human", "tmpfiles", "devname" };
    const char *output = NULL;
    char path[600], line[4096], module[4096], node[4096], kind;
    struct utsname u;
    bos_getopt g;
    int c, format = KM_HUMAN;
    unsigned major, minor;
    FILE *in, *out = stdout;

    km_call_us ("static-nodes");
    bos_getopt_init (&g, "static-nodes", "o:f:h", longs, words);
    g.no_hint = 1;
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c)
        {
        case 'o':
            output = g.optarg;
            break;
        case 'f':
            for (format = 0; format < 3 && strcmp (formats[format], g.optarg) != 0;)
                format++;
            if (format == 3)
            {
                fprintf (stderr, "Unknown format: '%s'.\n", g.optarg);
                km_nodes_help ();
                km_end (1);
            }
            break;
        case 'h':
            km_nodes_help ();
            km_end (0);
        default:
            km_end (1);
        }

    uname (&u);
    snprintf (path, sizeof path, "/lib/modules/%s/modules.devname", u.release);
    in = fopen (path, "re");
    if (in == NULL)
    {
        if (errno == ENOENT)
        {
            fprintf (stderr, "Warning: %s not found - ignoring\n", path);
            km_end (0);
        }
        fprintf (stderr, "Error: could not open %s - %s\n", path, strerror (errno));
        km_end (1);
    }
    if (output)
    {
        int wrong = km_make_parents (output);

        if (wrong)
        {
            fprintf (stderr, "Error: could not create parent directory for %s - %s.\n", output,
                     strerror (wrong));
            km_end (1);
        }
        out = fopen (output, "we");
        if (out == NULL)
        {
            fprintf (stderr, "Error: could not create %s - %s\n", output, strerror (errno));
            km_end (1);
        }
    }
    while (fgets (line, sizeof line, in))
    {
        if (line[0] == '#')
            continue;
        if (sscanf (line, "%4095s %4095s %c%u:%u", module, node, &kind, &major, &minor) != 5
            || (kind != 'c' && kind != 'b'))
        {
            fflush (out);
            fprintf (stderr, "Error: invalid devname entry: %s", line);
            km_end (1);
        }
        if (format == KM_DEVNAME)
            fprintf (out, "%s %s %c%u:%u\n", module, node, kind, major, minor);
        else if (format == KM_TMPFILES)
        {
            const char *slash = strrchr (node, '/');

            if (slash)
                fprintf (out, "d /dev/%.*s 0755 - - -\n", (int) (slash - node), node);
            fprintf (out, "%c! /dev/%s 0600 - - - %u:%u\n", kind, node, major, minor);
        }
        else
            fprintf (out, "Module: %s\n\tDevice node: /dev/%s\n\t\tType: %s device\n"
                     "\t\tMajor: %u\n\t\tMinor: %u\n", module, node,
                     kind == 'c' ? "character" : "block", major, minor);
    }
    fclose (in);
    if (out != stdout)
        fclose (out);
    km_end (0);
}

static void
km_main (int argc, char **argv)
{
    static const struct bos_longopt longs[] = {
        { "help", BOS_NO_ARG, 'h' }, { "version", BOS_NO_ARG, 'V' }, { NULL, 0, 0 }
    };
    WORD_LIST *words = NULL;
    bos_getopt g;
    int c;
    const char *command;

    signal (SIGPIPE, SIG_DFL);
    for (int i = argc - 1; i > 0; i--)
        words = make_word_list (make_word (argv[i]), words);
    bos_getopt_init (&g, "kmod", "hV", longs, words);
    g.no_hint = 1;
    g.posix = 1;                /* what follows the command is for it */
    while ((c = bos_getopt_next (&g)) != -1 || g.noperands == 0)
        switch (c)
        {
        case 'h':
            km_help ();
            km_end (0);
        case 'V':
            km_version ();
            km_end (0);
        case -1:
            fputs ("missing command\n", stderr);
            km_help ();
            km_end (1);
        default:
            km_end (1);
        }
    command = g.operands[0];
    while (words && words->word->word != command)
        words = words->next;
    words = words ? words->next : NULL;
    if (strcmp (command, "list") == 0)
        km_list (words);
    if (strcmp (command, "static-nodes") == 0)
        km_nodes (words);
    if (strcmp (command, "help") != 0)
        fprintf (stderr, "invalid command '%s'\n", command);
    km_help ();
    km_end (strcmp (command, "help") != 0);
}

int
kmod_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, km_main);
}

char *kmod_doc[] = {
    "Show what is known about kernel modules.",
    "",
    "Commands:",
    "  list                    the loaded modules, as lsmod shows them",
    "  static-nodes            the device nodes whose opening loads a module",
    "    -f, --format=FORMAT   human, tmpfiles (for systemd-tmpfiles) or devname",
    "    -o, --output=FILE     write into FILE",
    "  help                    show this help",
    "",
    "Options:",
    "  -V, --version           show the version",
    "  -h, --help              show this help",
    "",
    "The commands lsmod, modinfo and depmod are builtins of their own. To load or",
    "unload a module, see `help bashkmod'.",
    "",
    "Exit Status:",
    "0, or 1 after an error or a wrong use.",
    (char *) NULL
};

struct builtin kmod_struct = {
    "kmod", kmod_builtin, BUILTIN_ENABLED, kmod_doc, "kmod [-hV] COMMAND [OPTION]...", 0
};
