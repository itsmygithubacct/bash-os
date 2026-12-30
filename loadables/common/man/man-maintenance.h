/* SPDX-License-Identifier: MIT */
/* Built with man.c to share the page reader, formatter and index support. */
static struct {
    int cat, man, filters, whatis, recode, inplace, quiet, debug;
    int create, test, no_stray, no_purge, user;
    int dirs, pages, strays, purged;
    const char *filename, *suffix, *encoding;
} mm;

#include "man/man-gdbm.h"
#include "man/man-description.h"
#include "man/man-cache.h"

static int
mm_recode (const char *path)
{
    struct rf_text t = { 0 };
    if (strcmp (path, "-")) t = mlex_input (path);
    if (!t.s) {
        fprintf (stderr, "man-recode: can't open %s\n", path);
        return 1;
    }
    char *cookie = NULL;
    size_t size = 0;
    const char *from = mlex_encoding (&t, &cookie, &size);
    if (mm.debug) fprintf (stderr, "trying encoding %s -> %s//IGNORE\n", from, mm.encoding);
    if (cookie) {
        struct rf_text updated = { 0 };
        rf_put (&updated, t.s, cookie - t.s);
        rf_puts (&updated, mm.encoding);
        rf_put (&updated, cookie + size, t.n - (cookie - t.s) - size);
        free (t.s);
        t = updated;
    }
    t = mlex_convert (t, from, mm.encoding);
    char *dest = mc_format ("%.*s%s", (int) (mlex_extension (path) - path), path, mm.suffix ? mm.suffix : "");
    char *tmp = mc_format ("%s.XXXXXX", dest);
    struct stat st;
    mode_t mode = mm.inplace && !stat (path, &st) ? st.st_mode & 0777 : 0644;
    int fd = mkstemp (tmp), failed = 1;
    if (fd >= 0) {
        FILE *out = fdopen (fd, "wb");
        if (out) {
            failed = fwrite (t.s, 1, t.n, out) != t.n || fchmod (fd, mode);
            if (fclose (out)) failed = 1;
            if (!failed) failed = rename (tmp, dest);
        } else close (fd);
        if (failed) unlink (tmp);
        else if (mm.inplace && strcmp (dest, path)) failed = unlink (path);
    }
    if (failed) fprintf (stderr, "man-recode: can't open %s\n", dest);
    free (tmp); free (dest); free (t.s);
    return !!failed;
}

enum { MM_USAGE = BOS_OPT_FIRST, MM_INPLACE, MM_SUFFIX };
#define MM_COMMON {"help", 0, BOS_OPT_HELP}, {"usage", 0, MM_USAGE}, {"version", 0, 'V'}, {NULL, 0, 0}
static const struct mm_command {
    const char *name, *shorts, *args, *usage, *help;
    struct bos_longopt opts[16];
} mm_commands[] = {
    { "accessdb", "dh?V", " [MAN DATABASE]",
      "[-d?V] [--debug] [--help] [--usage] [--version] [MAN DATABASE]",
      "Read /var/cache/man/index.db when no file is given.\n",
      { {"debug", 0, 'd'}, MM_COMMON } },
    { "catman", "C:dM:h?V", " [SECTION...]",
      "[-d?V] [-C FILE] [-M PATH] [--config-file=FILE] [--debug]\n"
      "            [--manpath=PATH] [--help] [--usage] [--version] [SECTION...]",
      "  -C, --config-file=FILE   read settings from FILE\n"
      "  -M, --manpath=PATH       search these manual trees\n",
      { {"config-file", 1, 'C'}, {"debug", 0, 'd'}, {"manpath", 1, 'M'}, MM_COMMON } },
    { "lexgrog", "dcmfwE:h?V", " FILE...",
      "[-dcmfw?V] [-E ENCODING] [--debug] [--cat] [--man] [--filters]\n"
      "            [--whatis] [--encoding=ENCODING] [--help] [--usage] [--version]\n"
      "            FILE...",
      "  -c, --cat                read formatted pages\n"
      "  -m, --man                read roff input (default)\n"
      "  -f, --filters            list required preprocessors\n"
      "  -w, --whatis             print names and descriptions\n"
      "  -E, --encoding=ENCODING  encode the result as ENCODING\n",
      { {"debug", 0, 'd'}, {"cat", 0, 'c'}, {"man", 0, 'm'}, {"filters", 0, 'f'},
        {"whatis", 0, 'w'}, {"encoding", 1, 'E'}, MM_COMMON } },
    { "man-recode", "dqt:h?V", "\n            -t CODE {--suffix SUFFIX | --in-place} FILENAME...",
      "[-dq?V] [-t CODE] [--debug] [--in-place] [--quiet]\n"
      "            [--suffix=SUFFIX] [--to-code=CODE] [--help] [--usage] [--version]\n"
      "            -t CODE {--suffix SUFFIX | --in-place} FILENAME...",
      "      --in-place           replace each original page\n"
      "  -q, --quiet              suppress conversion diagnostics\n"
      "      --suffix=SUFFIX      add SUFFIX to each uncompressed name\n"
      "  -t, --to-code=CODE       write text in CODE\n",
      { {"debug", 0, 'd'}, {"in-place", 0, MM_INPLACE}, {"quiet", 0, 'q'},
        {"suffix", 1, MM_SUFFIX}, {"to-code", 1, 't'}, MM_COMMON } },
    { "mandb", "cC:df:pqstuh?V", " [MANPATH]",
      "[-cdpqstu?V] [-C FILE] [-f FILENAME] [--create]\n"
      "            [--config-file=FILE] [--debug] [--filename=FILENAME] [--no-purge]\n"
      "            [--quiet] [--no-straycats] [--test] [--user-db] [--help] [--usage]\n"
      "            [--version] [MANPATH]",
      "  -c, --create             rebuild indexes\n"
      "  -C, --config-file=FILE   read settings from FILE\n"
      "  -f, --filename=FILENAME  refresh one page\n"
      "  -p, --no-purge           retain missing pages\n"
      "  -q, --quiet              suppress progress reports\n"
      "  -s, --no-straycats       skip formatted pages\n"
      "  -t, --test               diagnose pages without writing\n"
      "  -u, --user-db            limit updates to user trees\n",
      { {"create", 0, 'c'}, {"config-file", 1, 'C'}, {"debug", 0, 'd'}, {"filename", 1, 'f'},
        {"no-straycats", 0, 's'}, {"no-purge", 0, 'p'}, {"quiet", 0, 'q'}, {"test", 0, 't'},
        {"user-db", 0, 'u'}, MM_COMMON } }
};
#undef MM_COMMON

static int
mm_run (void)
{
    const struct mm_command *cmd = mm_commands;
    while (strcmp (cmd->name, mi.me)) cmd++;
    int lex = !strcmp (mi.me, "lexgrog"), dump = !strcmp (mi.me, "accessdb");
    int catman = !strcmp (mi.me, "catman");
    mm.recode = !strcmp (mi.me, "man-recode");
    bos_getopt g;
    bos_getopt_init (&g, mi.me, cmd->shorts, cmd->opts, mi_words);
    g.no_hint = 1;
    int c;
    while ((c = bos_getopt_next (&g)) != -1) {
        if (c == '?' && g.optopt == '?') c = BOS_OPT_HELP;
        switch (c) {
        case 'h': case BOS_OPT_HELP:
            printf ("Usage: %s [OPTION...]%s\n\n%s", mi.me, cmd->args, cmd->help);
            puts ("  -d, --debug              trace processing\n"
                  "  -?, --help               display these options\n"
                  "      --usage              show command syntax\n"
                  "  -V, --version            display the version");
            return 0;
        case MM_USAGE: printf ("Usage: %s %s\n", mi.me, cmd->usage); return 0;
        case 'V': printf ("%s 2.13.1\n", mi.me); return 0;
        case 'C': mi.config = (char *) g.optarg; break;
        case 'M': mi.manpath = (char *) g.optarg; break;
        case 'c': if (lex) mm.cat = 1; else mm.create = mm.no_purge = 1; break;
        case 'm': mm.man = 1; break;
        case 'w': mm.whatis = 1; break;
        case 'f':
            if (lex) mm.filters = 1;
            else { mm.filename = g.optarg; mm.no_stray = mm.no_purge = 1; }
            break;
        case 'd': mm.debug = 1; break;
        case 'q': mm.quiet = 1; break;
        case 's': mm.no_stray = 1; break;
        case 'u': mm.user = 1; break;
        case 'p': mm.no_purge = 1; break;
        case 't':
            if (!mm.recode) { mm.test = mm.quiet = mm.create = mm.no_stray = 1; break; }
            /* fall through */
        case 'E': mm.encoding = g.optarg; break;
        case MM_INPLACE: mm.inplace = 1; break;
        case MM_SUFFIX: mm.suffix = g.optarg; break;
        default: mi_hint (); return 1;
        }
    }
    int n = g.noperands;
    char **args = g.operands;
    if ((lex || mm.recode) ? !n : !catman && n > 1) {
        fprintf (stderr, "Usage: %s [OPTION...]%s\n", mi.me, cmd->args);
        mi_hint ();
        return 1;
    }
    const char *error = NULL;
    if (mm.cat && mm.man) error = "-m -c: incompatible options";
    if (mm.recode) {
        if (!mm.encoding) error = "must specify an output encoding";
        else if (!mm.inplace && !mm.suffix) error = "must use either --suffix or --in-place";
        else if (mm.inplace && mm.suffix) error = "--suffix and --in-place are mutually exclusive";
    }
    if (error) {
        fprintf (stderr, "%s: %s\n", mi.me, error);
        mi_hint ();
        return 1;
    }
    if (dump) return mg_dump (n ? args[0] : "/var/cache/man/index.db");
    if (lex) return mlex_lex (n, args);
    if (mm.recode) {
        for (int i = 0; i < n; i++) if (mm_recode (args[i])) return 1;
        return 0;
    }
    if (catman) {
        char *sections = NULL;
        for (int i = 0; i < n; i++)
            if (!strchr (args[i], ':')) mi_append (&sections, args[i], strlen (args[i]));
        if (n && !sections) sections = "";
        if (!sections) sections = (char *) bos_exported ("MANSECT");
        return mc_run (mi.manpath, 1, sections ? sections : BM_SECTIONS);
    }
    if (mm.debug)
        fprintf (stderr, "ruid=%u, euid=%u\nrgid=%u, egid=%u\n",
                 (unsigned) getuid (), (unsigned) geteuid (), (unsigned) getgid (), (unsigned) getegid ());
    return mc_run (n ? args[0] : NULL, 0, NULL);
}

static void
mm_main (int argc, char **argv)
{
    (void) argc;
    (void) argv;
    _exit (bos_finish_output (mm_run ()));
}

int
bm_maintenance (WORD_LIST *list, const char *name)
{
    memset (&mi, 0, sizeof mi);
    memset (&mm, 0, sizeof mm);
    mi.me = name;
    mi_words = list;
    return bos_run_apart_output (list, mm_main);
}
