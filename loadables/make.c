/* SPDX-License-Identifier: MIT */
/* make — bring files up to date by the rules of a makefile. Written for
   bash-os from the make manual, POSIX and the observed behaviour of GNU make
   4.4.1; no code is copied from it.

   The work is done in a child process: its memory goes with it, and
   a makefile that was remade is read afresh by a new child. The text side is
   in make-expand.h, the makefiles in make-read.h, the work in make-run.h. */
#include <config.h>
#include <sys/types.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <glob.h>
#include <limits.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "loadables.h"
#include "finish-output.h"
#include "order.h"
#include "child-wait.h"
#include "command-run.h"
#include "gnu-longopt.h"
#include "bos-gnu-help.h"
#include "shim-prog-name.h"

extern char **environ;

/* What a run remembers lies together, so that a make that a recipe runs in
   a fork of this very shell can start from a clean copy. */
#define MK_STATE static __attribute__ ((section ("mk_state")))
extern char __start_mk_state[] __attribute__ ((visibility ("hidden")));
extern char __stop_mk_state[] __attribute__ ((visibility ("hidden")));

struct mk_dep;
static void mk_shuffle_deps (struct mk_dep **deps);
static int mk_command_is_bourne (void);
static void mk_flags_changed (void);
MK_STATE int mk_lost;           /* output of a command could not be passed on */
static int mk_mute;             /* standard output was closed from the start */

#include "make/make-expand.h"
#include "make/make-read.h"
#include "make/make-run.h"

/* ---- what is there without a makefile ---- */

static const char *const mk_usual_vars[][2] = {
    { "AR", "ar" },
    { "ARFLAGS", "-rv" },
    { "AS", "as" },
    { "CC", "cc" },
    { "CHECKOUT,v", "+$(if $(wildcard $@),,$(CO) $(COFLAGS) $< $@)" },
    { "CO", "co" },
    { "COFLAGS", "" },
    { "COMPILE.C", "$(COMPILE.cc)" },
    { "COMPILE.F", "$(FC) $(FFLAGS) $(CPPFLAGS) $(TARGET_ARCH) -c" },
    { "COMPILE.S", "$(CC) $(ASFLAGS) $(CPPFLAGS) $(TARGET_MACH) -c" },
    { "COMPILE.c", "$(CC) $(CFLAGS) $(CPPFLAGS) $(TARGET_ARCH) -c" },
    { "COMPILE.cc", "$(CXX) $(CXXFLAGS) $(CPPFLAGS) $(TARGET_ARCH) -c" },
    { "COMPILE.cpp", "$(COMPILE.cc)" },
    { "COMPILE.def", "$(M2C) $(M2FLAGS) $(DEFFLAGS) $(TARGET_ARCH)" },
    { "COMPILE.f", "$(FC) $(FFLAGS) $(TARGET_ARCH) -c" },
    { "COMPILE.m", "$(OBJC) $(OBJCFLAGS) $(CPPFLAGS) $(TARGET_ARCH) -c" },
    { "COMPILE.mod", "$(M2C) $(M2FLAGS) $(MODFLAGS) $(TARGET_ARCH)" },
    { "COMPILE.p", "$(PC) $(PFLAGS) $(CPPFLAGS) $(TARGET_ARCH) -c" },
    { "COMPILE.r", "$(FC) $(FFLAGS) $(RFLAGS) $(TARGET_ARCH) -c" },
    { "COMPILE.s", "$(AS) $(ASFLAGS) $(TARGET_MACH)" },
    { "CPP", "$(CC) -E" },
    { "CTANGLE", "ctangle" },
    { "CWEAVE", "cweave" },
    { "CXX", "g++" },
    { "F77", "$(FC)" },
    { "F77FLAGS", "$(FFLAGS)" },
    { "FC", "f77" },
    { "GET", "get" },
    { "LD", "ld" },
    { "LEX", "lex" },
    { "LEX.l", "$(LEX) $(LFLAGS) -t" },
    { "LEX.m", "$(LEX) $(LFLAGS) -t" },
    { "LINK.C", "$(LINK.cc)" },
    { "LINK.F", "$(FC) $(FFLAGS) $(CPPFLAGS) $(LDFLAGS) $(TARGET_ARCH)" },
    { "LINK.S", "$(CC) $(ASFLAGS) $(CPPFLAGS) $(LDFLAGS) $(TARGET_MACH)" },
    { "LINK.c", "$(CC) $(CFLAGS) $(CPPFLAGS) $(LDFLAGS) $(TARGET_ARCH)" },
    { "LINK.cc", "$(CXX) $(CXXFLAGS) $(CPPFLAGS) $(LDFLAGS) $(TARGET_ARCH)" },
    { "LINK.cpp", "$(LINK.cc)" },
    { "LINK.f", "$(FC) $(FFLAGS) $(LDFLAGS) $(TARGET_ARCH)" },
    { "LINK.m", "$(OBJC) $(OBJCFLAGS) $(CPPFLAGS) $(LDFLAGS) $(TARGET_ARCH)" },
    { "LINK.o", "$(CC) $(LDFLAGS) $(TARGET_ARCH)" },
    { "LINK.p", "$(PC) $(PFLAGS) $(CPPFLAGS) $(LDFLAGS) $(TARGET_ARCH)" },
    { "LINK.r", "$(FC) $(FFLAGS) $(RFLAGS) $(LDFLAGS) $(TARGET_ARCH)" },
    { "LINK.s", "$(CC) $(ASFLAGS) $(LDFLAGS) $(TARGET_MACH)" },
    { "LINT", "lint" },
    { "LINT.c", "$(LINT) $(LINTFLAGS) $(CPPFLAGS) $(TARGET_ARCH)" },
    { "M2C", "m2c" },
    { "MAKEINFO", "makeinfo" },
    { "OBJC", "cc" },
    { "OUTPUT_OPTION", "-o $@" },
    { "PC", "pc" },
    { "PREPROCESS.F", "$(FC) $(FFLAGS) $(CPPFLAGS) $(TARGET_ARCH) -F" },
    { "PREPROCESS.S", "$(CPP) $(CPPFLAGS)" },
    { "PREPROCESS.r", "$(FC) $(FFLAGS) $(RFLAGS) $(TARGET_ARCH) -F" },
    { "RM", "rm -f" },
    { "TANGLE", "tangle" },
    { "TEX", "tex" },
    { "TEXI2DVI", "texi2dvi" },
    { "WEAVE", "weave" },
    { "YACC", "yacc" },
    { "YACC.m", "$(YACC) $(YFLAGS)" },
    { "YACC.y", "$(YACC) $(YFLAGS)" },
};
static const char mk_usual_suffixes[] =
    ".out .a .ln .o .c .cc .C .cpp .p .f .F .m .r .y .l .ym .yl .s .S .mod .sym .def .h .info .dvi .tex .texinfo .texi .txinfo .w .ch .web .sh .elc .el";
static const char *const mk_usual_suffix_rules[][2] = {
    { ".o", "$(LINK.o) $^ $(LOADLIBES) $(LDLIBS) -o $@" },
    { ".c", "$(LINK.c) $^ $(LOADLIBES) $(LDLIBS) -o $@" },
    { ".c.ln", "$(LINT.c) -C$* $<" },
    { ".c.o", "$(COMPILE.c) $(OUTPUT_OPTION) $<" },
    { ".cc", "$(LINK.cc) $^ $(LOADLIBES) $(LDLIBS) -o $@" },
    { ".cc.o", "$(COMPILE.cc) $(OUTPUT_OPTION) $<" },
    { ".C", "$(LINK.C) $^ $(LOADLIBES) $(LDLIBS) -o $@" },
    { ".C.o", "$(COMPILE.C) $(OUTPUT_OPTION) $<" },
    { ".cpp", "$(LINK.cpp) $^ $(LOADLIBES) $(LDLIBS) -o $@" },
    { ".cpp.o", "$(COMPILE.cpp) $(OUTPUT_OPTION) $<" },
    { ".p", "$(LINK.p) $^ $(LOADLIBES) $(LDLIBS) -o $@" },
    { ".p.o", "$(COMPILE.p) $(OUTPUT_OPTION) $<" },
    { ".f", "$(LINK.f) $^ $(LOADLIBES) $(LDLIBS) -o $@" },
    { ".f.o", "$(COMPILE.f) $(OUTPUT_OPTION) $<" },
    { ".F", "$(LINK.F) $^ $(LOADLIBES) $(LDLIBS) -o $@" },
    { ".F.o", "$(COMPILE.F) $(OUTPUT_OPTION) $<" },
    { ".F.f", "$(PREPROCESS.F) $(OUTPUT_OPTION) $<" },
    { ".m", "$(LINK.m) $^ $(LOADLIBES) $(LDLIBS) -o $@" },
    { ".m.o", "$(COMPILE.m) $(OUTPUT_OPTION) $<" },
    { ".r", "$(LINK.r) $^ $(LOADLIBES) $(LDLIBS) -o $@" },
    { ".r.o", "$(COMPILE.r) $(OUTPUT_OPTION) $<" },
    { ".r.f", "$(PREPROCESS.r) $(OUTPUT_OPTION) $<" },
    { ".y.ln", "$(YACC.y) $< \n $(LINT.c) -C$* y.tab.c \n $(RM) y.tab.c" },
    { ".y.c", "$(YACC.y) $< \n mv -f y.tab.c $@" },
    { ".l.ln", "@$(RM) $*.c\n $(LEX.l) $< > $*.c\n$(LINT.c) -i $*.c -o $@\n $(RM) $*.c" },
    { ".l.c", "@$(RM) $@ \n $(LEX.l) $< > $@" },
    { ".l.r", "$(LEX.l) $< > $@ \n mv -f lex.yy.r $@" },
    { ".ym.m", "$(YACC.m) $< \n mv -f y.tab.c $@" },
    { ".s", "$(LINK.s) $^ $(LOADLIBES) $(LDLIBS) -o $@" },
    { ".s.o", "$(COMPILE.s) -o $@ $<" },
    { ".S", "$(LINK.S) $^ $(LOADLIBES) $(LDLIBS) -o $@" },
    { ".S.o", "$(COMPILE.S) -o $@ $<" },
    { ".S.s", "$(PREPROCESS.S) $< > $@" },
    { ".mod", "$(COMPILE.mod) -o $@ -e $@ $^" },
    { ".mod.o", "$(COMPILE.mod) -o $@ $<" },
    { ".def.sym", "$(COMPILE.def) -o $@ $<" },
    { ".tex.dvi", "$(TEX) $<" },
    { ".texinfo.info", "$(MAKEINFO) $(MAKEINFO_FLAGS) $< -o $@" },
    { ".texinfo.dvi", "$(TEXI2DVI) $(TEXI2DVI_FLAGS) $<" },
    { ".texi.info", "$(MAKEINFO) $(MAKEINFO_FLAGS) $< -o $@" },
    { ".texi.dvi", "$(TEXI2DVI) $(TEXI2DVI_FLAGS) $<" },
    { ".txinfo.info", "$(MAKEINFO) $(MAKEINFO_FLAGS) $< -o $@" },
    { ".txinfo.dvi", "$(TEXI2DVI) $(TEXI2DVI_FLAGS) $<" },
    { ".w.c", "$(CTANGLE) $< - $@" },
    { ".w.tex", "$(CWEAVE) $< - $@" },
    { ".web.p", "$(TANGLE) $<" },
    { ".web.tex", "$(WEAVE) $<" },
    { ".sh", "cat $< >$@ \n chmod a+x $@" },
    { ".lm.m", "@$(RM) $@ \n $(LEX.m) $< > $@" },
};
static const char *const mk_usual_patterns[][2] = {
    { "(%): %", "$(AR) $(ARFLAGS) $@ $<" },
    { "%.out: %", "@rm -f $@ \n cp $< $@" },
    { "%.c: %.w %.ch", "$(CTANGLE) $^ $@" },
    { "%.tex: %.w %.ch", "$(CWEAVE) $^ $@" },
    { "%:: %,v", "$(CHECKOUT,v)" },
    { "%:: RCS/%,v", "$(CHECKOUT,v)" },
    { "%:: RCS/%", "$(CHECKOUT,v)" },
    { "%:: s.%", "$(GET) $(GFLAGS) $(SCCS_OUTPUT_OPTION) $<" },
    { "%:: SCCS/s.%", "$(GET) $(GFLAGS) $(SCCS_OUTPUT_OPTION) $<" },
};

/* The parts of the automatic variables: $(@D) and the like. */
static void
mk_set_usual_vars (void)
{
    static const char letters[] = "@%*<^+?";
    for (const char *p = letters; *p; p++) {
        char name[3] = { *p, 'D', '\0' };
        mk_set (name, mk_format ("$(patsubst %%/,%%,$(dir $%c))", *p), MK_AUTOMATIC, 1);
        name[1] = 'F';
        mk_set (name, mk_format ("$(notdir $%c)", *p), MK_AUTOMATIC, 1);
    }
    if (!mk.no_vars)
        for (size_t i = 0; i < sizeof mk_usual_vars / sizeof *mk_usual_vars; i++)
            mk_set (mk_usual_vars[i][0], mk_usual_vars[i][1], MK_DEFAULT, 1);
}

static void
mk_set_usual_suffixes (void)
{
    struct mk_file *f = mk_file (".SUFFIXES");
    f->is_target = 1;
    f->builtin = 1;
    const char *text = mk.no_rules ? "" : mk_usual_suffixes;
    f->deps = mk_read_deps (text);
    mk_set ("SUFFIXES", text, MK_DEFAULT, 0);
}

static void
mk_set_usual_rules (void)
{
    struct mk_loc nowhere = { NULL, 0 };
    if (!mk.no_rules)
        for (size_t i = 0; i < sizeof mk_usual_suffix_rules / sizeof *mk_usual_suffix_rules; i++) {
            struct mk_file *f = mk_file (mk_usual_suffix_rules[i][0]);
            if (f->recipe || (f->is_target && f->explicit))
                continue;
            f->recipe = mk_new_recipe (mk_usual_suffix_rules[i][1], nowhere);
            f->recipe->builtin = 1;
            f->builtin = 1;
        }
    mk_convert_suffixes ();
    if (!mk.no_rules)
        for (size_t i = 0; i < sizeof mk_usual_patterns / sizeof *mk_usual_patterns; i++) {
            const char *rule = mk_usual_patterns[i][0], *colon = strchr (rule, ':');
            char **target = xmalloc (sizeof *target);
            target[0] = mk_dup (rule, colon - rule);
            struct mk_recipe *recipe = mk_new_recipe (mk_usual_patterns[i][1], nowhere);
            recipe->builtin = 1;
            mk_add_pattern (target, 1, mk_read_deps (colon + 1 + (colon[1] == ':')), recipe, colon[1] == ':', 0);
        }
}

/* ---- options ---- */

enum { MK_LONG = 0x200, MK_O_DEBUG, MK_O_EVAL, MK_O_STYLE, MK_O_AUTH, MK_O_NODIR, MK_O_NOSILENT, MK_O_SHUFFLE,
       MK_O_TRACE, MK_O_UNDEFINED };

static const struct bos_longopt mk_long_options[] = {
    { "always-make", BOS_NO_ARG, 'B' }, { "assume-new", BOS_REQ_ARG, 'W' }, { "assume-old", BOS_REQ_ARG, 'o' },
    { "check-symlink-times", BOS_NO_ARG, 'L' }, { "debug", BOS_OPT_ARG, MK_O_DEBUG },
    { "directory", BOS_REQ_ARG, 'C' }, { "dry-run", BOS_NO_ARG, 'n' },
    { "environment-overrides", BOS_NO_ARG, 'e' }, { "eval", BOS_REQ_ARG, 'E' }, { "file", BOS_REQ_ARG, 'f' },
    { "help", BOS_NO_ARG, 'h' }, { "ignore-errors", BOS_NO_ARG, 'i' }, { "include-dir", BOS_REQ_ARG, 'I' },
    { "jobs", BOS_OPT_ARG, 'j' }, { "jobserver-auth", BOS_REQ_ARG, MK_O_AUTH },
    { "jobserver-fds", BOS_REQ_ARG, MK_O_AUTH }, { "jobserver-style", BOS_REQ_ARG, MK_O_STYLE },
    { "just-print", BOS_NO_ARG, 'n' }, { "keep-going", BOS_NO_ARG, 'k' }, { "load-average", BOS_OPT_ARG, 'l' },
    { "makefile", BOS_REQ_ARG, 'f' }, { "max-load", BOS_OPT_ARG, 'l' }, { "new-file", BOS_REQ_ARG, 'W' },
    { "no-builtin-rules", BOS_NO_ARG, 'r' }, { "no-builtin-variables", BOS_NO_ARG, 'R' },
    { "no-keep-going", BOS_NO_ARG, 'S' }, { "no-print-directory", BOS_NO_ARG, MK_O_NODIR },
    { "no-silent", BOS_NO_ARG, MK_O_NOSILENT }, { "old-file", BOS_REQ_ARG, 'o' },
    { "output-sync", BOS_OPT_ARG, 'O' }, { "print-data-base", BOS_NO_ARG, 'p' },
    { "print-directory", BOS_NO_ARG, 'w' }, { "question", BOS_NO_ARG, 'q' }, { "quiet", BOS_NO_ARG, 's' },
    { "recon", BOS_NO_ARG, 'n' }, { "shuffle", BOS_OPT_ARG, MK_O_SHUFFLE }, { "silent", BOS_NO_ARG, 's' },
    { "stop", BOS_NO_ARG, 'S' }, { "touch", BOS_NO_ARG, 't' }, { "trace", BOS_NO_ARG, MK_O_TRACE },
    { "version", BOS_NO_ARG, 'v' }, { "warn-undefined-variables", BOS_NO_ARG, MK_O_UNDEFINED },
    { "what-if", BOS_REQ_ARG, 'W' }, { NULL, 0, 0 }
};

MK_STATE struct mk_names mk_opt_files, mk_opt_dirs, mk_opt_evals, mk_opt_old, mk_opt_new, mk_opt_changes;
MK_STATE struct mk_names mk_opt_goals, mk_opt_vars, mk_opt_values, mk_opt_debug;
MK_STATE char *mk_auth, *mk_opt_shuffle, *mk_opt_sync;
MK_STATE int mk_stop_given, mk_show_help, mk_show_version;

/* A usage error: exit 2. */
static void __attribute__ ((noreturn))
mk_usage (void)
{
    fflush (stdout);
    fprintf (stderr, "Usage: %s [options] [target] ...\nTry '%s --help' for more information.\n", mk.prog, mk.prog);
    mk.entered = 0;
    mk_exit (2);
}

/* Several values of one option count once each in MAKEFLAGS. */
static void
mk_add_once (struct mk_names *names, const char *value)
{
    for (int i = 0; i < names->n; i++)
        if (!strcmp (names->v[i], value))
            return;
    mk_add_name (names, savestring (value));
}

static void
mk_debug_levels (const char *text)
{
    mk_add_once (&mk_opt_debug, text);
    for (const char *p = text; *p; p += strcspn (p, ", "), p += strspn (p, ", ")) {
        static const struct { char letter; int bits; } levels[] = {
            { 'a', ~0 }, { 'b', MK_DEBUG_BASIC }, { 'v', MK_DEBUG_BASIC | MK_DEBUG_VERBOSE },
            { 'i', MK_DEBUG_BASIC | MK_DEBUG_IMPLICIT }, { 'j', MK_DEBUG_JOBS },
            { 'm', MK_DEBUG_BASIC | MK_DEBUG_MAKEFILES }, { 'n', 0 }, { 'p', MK_DEBUG_PRINT },
            { 'w', MK_DEBUG_WHY }
        };
        size_t i = 0;
        while (i < sizeof levels / sizeof *levels && levels[i].letter != tolower ((unsigned char) *p))
            i++;
        if (i == sizeof levels / sizeof *levels)
            mk_fatal (NULL, "unknown debug level specification '%s'", text);
        mk.debug = levels[i].bits ? mk.debug | levels[i].bits : 0;
    }
}

static void
mk_set_sync (const char *type)
{
    static const char *const types[] = { "none", "line", "target", "recurse" };
    for (int i = 0; i < 4; i++)
        if (!strcmp (types[i], type)) {
            mk.sync = i;
            mk_opt_sync = savestring (type);
            return;
        }
    mk_fatal (NULL, "unknown output-sync type '%s'", type);
}

static void
mk_set_shuffle (const char *how)
{
    mk_opt_shuffle = savestring (how);
    char *end;
    if (!strcmp (how, "none"))
        mk.shuffle = 0, mk_opt_shuffle = NULL;
    else if (!strcmp (how, "reverse"))
        mk.shuffle = 1;
    else if (!strcmp (how, "random")) {
        mk.shuffle = 2;
        mk.shuffle_seed = (unsigned) time (NULL) ^ (unsigned) getpid ();
        mk_opt_shuffle = mk_format ("%u", mk.shuffle_seed);
    } else {
        mk.shuffle = 2;
        mk.shuffle_seed = strtoul (how, &end, 10);
        if (*end || !*how)
            mk_fatal (NULL, "invalid shuffle mode: Invalid value: '%s'", how);
    }
}

static void
mk_shuffle_deps (struct mk_dep **deps)
{
    int n = 0;
    for (struct mk_dep *d = *deps; d; d = d->next, n++)
        if (d->wait)
            return;
    struct mk_dep **all = xmalloc ((n + 1) * sizeof *all);
    n = 0;
    for (struct mk_dep *d = *deps; d; d = d->next)
        all[n++] = d;
    for (int i = n - 1; i > 0; i--) {
        int k = mk.shuffle == 1 ? n - 1 - i : (int) (rand_r (&mk.shuffle_seed) % (i + 1));
        if (mk.shuffle == 1 && k >= i)
            break;
        struct mk_dep *swap = all[i];
        all[i] = all[k];
        all[k] = swap;
    }
    for (int i = 0; i < n; i++)
        all[i]->next = i + 1 < n ? all[i + 1] : NULL;
    *deps = n ? all[0] : NULL;
}

static void mk_apply_command_line (struct mk_define *def);

/* Take the options in WORDS; FROM_ENV for those of $(MAKEFLAGS), where what
   is not known is passed over. */
static void
mk_read_options (char **words, int n, int from_env)
{
    WORD_LIST *list = NULL;
    for (int i = n; i--;)
        list = make_word_list (make_word (words[i]), list);
    bos_getopt g;
    bos_getopt_init (&g, mk.prog, "bBC:dE:ef:hiI:j::kl::Lmno:O::pqrRsStvwW:", mk_long_options, list);
    g.no_hint = 1;
    g.silent = from_env;
    g.posix = 0;
    int option;
    while ((option = bos_getopt_next (&g)) != -1) {
        const char *arg = g.optarg;
        if (arg && !*arg && option != 'E' && option < MK_LONG) {
            fprintf (stderr, "%s: the '-%c' option requires a non-empty string argument\n", mk_name (), option);
            mk_usage ();
        }
        /* -j and -l may have their number in the next word. */
        if ((option == 'j' || option == 'l') && !arg && g.next && isdigit ((unsigned char) *g.next->word->word)) {
            arg = g.next->word->word;
            g.next = g.next->next;
        }
        switch (option) {
        case BOS_OPT_ERROR:
            if (from_env)
                break;
            mk_usage ();
        case 'b':
        case 'm':
            break;
        case 'B': mk.always = 1; break;
        case 'C': if (!from_env) mk_add_name (&mk_opt_dirs, savestring (arg)); break;
        case 'd': mk.debug = ~0; mk.print_db |= 2; break;
        case MK_O_DEBUG: mk_debug_levels (arg ? arg : "basic"); break;
        case 'e': mk.env_wins = 1; break;
        case 'E': mk_add_name (&mk_opt_evals, savestring (arg)); break;
        case 'f': if (!from_env) mk_add_name (&mk_opt_files, savestring (arg)); break;
        case 'h': mk_show_help = 1; break;
        case 'i': mk.ignore_errors = 1; break;
        case 'I':
            if (!strcmp (arg, "-"))
                mk_n_include_dirs = 0;
            else
                mk_add_once (&mk_opt_changes, mk_format ("-I%s", arg));
            break;
        case 'j': {
            char *end = NULL;
            long jobs = arg ? strtol (arg, &end, 10) : 0;
            if (arg && (jobs < 1 || *end || jobs > INT_MAX)) {
                if (from_env)
                    break;
                fprintf (stderr, "%s: the '-j' option requires a positive integer argument\n", mk_name ());
                mk_usage ();
            }
            mk.jobs = (int) jobs;
            mk.jobs_given = from_env ? 1 : 2;
            break;
        }
        case 'k': mk.keep_going = 1; mk_stop_given = 0; break;
        case 'S': mk.keep_going = 0; mk_stop_given = 1; break;
        case 'l': mk.load = arg ? atof (arg) : 0; break;
        case 'L': mk.check_links = 1; break;
        case 'n': mk.just_print = 1; break;
        case 'o': mk_add_name (&mk_opt_old, savestring (arg)); break;
        case 'O': mk_set_sync (arg ? arg : "target"); break;
        case 'p': mk.print_db |= 1; break;
        case 'q': mk.question = 1; break;
        case 'r': mk.no_rules = 1; break;
        case 'R': mk.no_vars = 1; break;
        case 's': mk.silent = 1; mk.silent_given = 1; break;
        case MK_O_NOSILENT: mk.silent = 0; mk.silent_given = -1; break;
        case 't': mk.touch = 1; break;
        case 'v': mk_show_version = 1; break;
        case 'w': mk.print_dir = 1; mk.print_dir_given = 1; break;
        case MK_O_NODIR: mk.print_dir = 0; mk.print_dir_given = -1; break;
        case 'W': mk_add_name (&mk_opt_new, savestring (arg)); break;
        case MK_O_STYLE: mk.style = savestring (arg); break;
        case MK_O_AUTH: mk_auth = savestring (arg); break;
        case MK_O_SHUFFLE: mk_set_shuffle (arg ? arg : "random"); break;
        case MK_O_TRACE: mk.trace = 1; break;
        case MK_O_UNDEFINED: mk.warn_undefined = 1; break;
        }
    }
    for (int i = 0; i < g.noperands; i++) {
        char *word = g.operands[i];
        struct mk_define def;
        memset (&def, 0, sizeof def);
        if (mk_assignment (word, &def)) {
            mk_apply_command_line (&def);
        } else if (from_env)
            continue;
        else if (*word)
            mk_add_name (&mk_opt_goals, mk_command_line_file (word));
    }
}

/* The words of $(MAKEFLAGS): a backslash quotes. */
static void
mk_read_flags (const char *text)
{
    struct mk_names words = { 0 };
    const char *p = text;
    while (*(p = mk_skip (p))) {
        struct mk_text word = { 0 };
        for (; *p && !MK_SPACE (*p); p++) {
            if (*p == '\\' && p[1])
                p++;
            else if (*p == '$' && p[1] == '$')
                p++;
            mk_putc (&word, *p);
        }
        mk_add_name (&words, mk_text_done (&word));
    }
    if (!words.n)
        return;
    /* The first word may be letters without their dash. */
    if (words.v[0][0] != '-' && !strchr (words.v[0], '='))
        words.v[0] = mk_format ("-%s", words.v[0]);
    mk_read_options (words.v, words.n, 1);
}

/* The options as MAKEFLAGS tells them; with FOR_CHILD also where the makes
   below find their job slots. */
static char *
mk_option_words (int for_child, int with_evals)
{
    struct mk_text out = { 0 };
    static const struct { char letter; const int *on; } letters[] = {
        { 'B', &mk.always }, { 'd', NULL }, { 'e', &mk.env_wins }, { 'i', &mk.ignore_errors },
        { 'k', &mk.keep_going }, { 'L', &mk.check_links }, { 'n', &mk.just_print }, { 'p', NULL },
        { 'q', &mk.question }, { 'r', &mk.no_rules }, { 'R', &mk.no_vars }, { 's', &mk.silent },
        { 'S', &mk_stop_given }, { 't', &mk.touch }, { 'w', NULL }
    };
    for (size_t i = 0; i < sizeof letters / sizeof *letters; i++) {
        char c = letters[i].letter;
        if (letters[i].on ? *letters[i].on
            : c == 'd' ? mk.print_db & 2 : c == 'p' ? mk.print_db & 1 : mk.print_dir_given > 0)
            mk_putc (&out, c);
    }
    for (int i = 0; i < mk_opt_changes.n; i++)
        mk_puts (&out, mk_format (" %s", mk_opt_changes.v[i]));
    if (mk.jobs_given)
        mk_puts (&out, mk.jobs ? mk_format (" -j%d", mk.jobs) : " -j");
    if (for_child && mk_slots.auth)
        mk_puts (&out, mk_format (" --jobserver-auth=%s", mk_slots.auth));
    if (mk.load > 0)
        mk_puts (&out, mk_format (" -l%g", mk.load));
    if (mk_opt_sync)
        mk_puts (&out, mk_format (" -O%s", mk_opt_sync));
    for (int i = 0; i < mk_opt_debug.n; i++)
        mk_puts (&out, mk_format (" --debug=%s", mk_opt_debug.v[i]));
    if (mk.trace)
        mk_puts (&out, " --trace");
    if (mk.print_dir_given < 0)
        mk_puts (&out, " --no-print-directory");
    if (mk.warn_undefined)
        mk_puts (&out, " --warn-undefined-variables");
    if (mk.silent_given < 0)
        mk_puts (&out, " --no-silent");
    if (mk_opt_shuffle)
        mk_puts (&out, mk_format (" --shuffle=%s", mk_opt_shuffle));
    for (int i = 0; with_evals && i < mk_opt_evals.n; i++) {
        mk_puts (&out, " --eval=");
        for (const char *p = mk_opt_evals.v[i]; *p; p++) {
            if (strchr (" \t\\", *p))
                mk_putc (&out, '\\');
            if (*p == '$')
                mk_putc (&out, '$');
            mk_putc (&out, *p);
        }
    }
    return mk_text_done (&out);
}

static char *
mk_flags_value (int for_child)
{
    char *words = mk_option_words (for_child, 1), *vars = mk_get ("MAKEOVERRIDES");
    return *vars ? mk_format ("%s -- %s", words, vars) : words;
}

/* Tell the makefile about the options, in MAKEFLAGS and MFLAGS. */
static void
mk_publish_flags (int for_child)
{
    char *words = mk_option_words (for_child, 0), *full = mk_flags_value (for_child);
    enum mk_origin origin = mk.env_wins ? MK_ENV_WINS : MK_FILE;
    struct mk_var *v = mk_set_in (&mk_globals, "MAKEFLAGS", 9, full, origin, 0);
    v->export = v->export == MK_EXPORT_NO ? MK_EXPORT_NO : MK_EXPORT_YES;
    v = mk_set_in (&mk_globals, "MFLAGS", 6,
                   !*words ? "" : *words == ' ' ? mk_skip (words) : mk_format ("-%s", words), origin, 0);
    v->export = MK_EXPORT_YES;
}

/* A makefile has changed MAKEFLAGS: the options in it count from here. */
static void
mk_flags_changed (void)
{
    MK_STATE int inside;
    if (inside++)
        return;
    int jobs = mk.jobs, given = mk.jobs_given;
    char *value = mk_get ("MAKEFLAGS"), *vars = strstr (value, " -- ");
    if (vars)
        *vars = '\0';
    mk_read_flags (value);
    if (mk_slots.auth)                  /* the slots are dealt out already */
        mk.jobs = jobs, mk.jobs_given = given;
    if (mk.no_vars)
        mk.no_rules = 1;
    mk_publish_flags (0);
    inside--;
}

static void
mk_apply_command_line (struct mk_define *def)
{
    char *name = mk_trim (mk_expand (def->name));
    if (!*name)
        mk_fatal (NULL, "empty variable name");
    mk_define_in (&mk_globals, name, def->value, def->flavor, MK_COMMAND);
    mk_add_once (&mk_opt_vars, name);
}

/* MAKEOVERRIDES: the variables of the command line, quoted so that they can
   be read back, the last one first. */
static void
mk_publish_vars (void)
{
    for (int i = 0; i < mk_opt_vars.n; i++) {
        struct mk_var *v = mk_var (mk_opt_vars.v[i]);
        mk_add_name (&mk_opt_values, savestring (v ? v->value : ""));
    }
    struct mk_text all = { 0 };
    for (int i = mk_opt_vars.n; i--;) {
        struct mk_var *v = mk_var (mk_opt_vars.v[i]);
        if (!v)
            continue;
        if (all.n)
            mk_putc (&all, ' ');
        for (const char *p = mk_format ("%s%s%s", v->name, v->recursive ? "=" : ":=", v->value); *p; p++) {
            if (strchr (" \t\n\\", *p))
                mk_putc (&all, '\\');
            if (*p == '$')
                mk_putc (&all, '$');
            mk_putc (&all, *p);
        }
    }
    if (!all.n)
        return;
    mk_set ("-*-command-variables-*-", all.p, MK_AUTOMATIC, 0);
    mk_set ("MAKEOVERRIDES", "${-*-command-variables-*-}", MK_ENV, 1)->export = MK_EXPORT_NO;
}

static int
mk_command_is_bourne (void)
{
    char *shell = mk_trim (mk_get ("SHELL")), *base = strrchr (shell, '/');
    base = base ? base + 1 : shell;
    static const char *const names[] = { "sh", "bash", "dash", "ksh", "rksh", "zsh", "ash", NULL };
    if (!*base)
        return 1;
    for (int i = 0; names[i]; i++)
        if (!strcmp (names[i], base))
            return 1;
    return 0;
}

/* ---- the data base of -p ---- */

static void
mk_print_recipe (const struct mk_recipe *r)
{
    if (!r)
        return;
    if (r->at.file)
        printf ("#  recipe to execute (from '%s', line %lu):\n", r->at.file, r->at.line);
    else
        puts ("#  recipe to execute (built-in):");
    const char *p = r->text;
    while (*p) {
        size_t n = strcspn (p, "\n");
        printf ("%c%.*s\n", mk.recipe_prefix, (int) n, p);
        p += n + (p[n] == '\n');
    }
}

static void
mk_print_var (const struct mk_var *v)
{
    static const char *const origins[] = { "default", "environment", "makefile", "environment under -e",
                                           "command line", "'override' directive", "automatic" };
    printf ("# %s%s", origins[v->origin], v->private ? " private" : "");
    if (v->at.file)
        printf (" (from '%s', line %lu)", v->at.file, v->at.line);
    putchar ('\n');
    if (v->recursive && strchr (v->value, '\n'))
        printf ("define %s\n%s\nendef\n", v->name, v->value);
    else
        printf ("%s %s %s\n", v->name, v->recursive ? v->append ? "+=" : "=" : ":=", v->value);
}

static void
mk_print_dep_names (const struct mk_dep *deps)
{
    int bar = 0;
    for (const struct mk_dep *d = deps; d; d = d->next) {
        if (d->order_only && !bar++)
            fputs (" |", stdout);
        printf (" %s", d->name);
    }
    putchar ('\n');
}

static void
mk_print_database (void)
{
    char when[64];
    time_t now = time (NULL);
    strftime (when, sizeof when, "%a %b %e %H:%M:%S %Y", localtime (&now));
    printf ("\n# Make data base, printed on %s\n\n# Variables\n\n", when);
    for (size_t i = 0; i < mk_globals.vars.n_slots; i++)
        for (struct mk_entry *e = mk_globals.vars.slots[i]; e; e = e->next)
            if (e->value)
                mk_print_var (e->value);
    puts ("\n# Implicit Rules");
    for (struct mk_pattern *r = mk_patterns; r; r = r->next) {
        putchar ('\n');
        for (int i = 0; i < r->n; i++)
            printf ("%s%s", i ? " " : "", r->targets[i]);
        printf ("%s", r->terminal ? "::" : ":");
        mk_print_dep_names (r->deps);
        mk_print_recipe (r->recipe);
    }
    puts ("\n# Files");
    for (size_t i = 0; i < mk_n_files; i++) {
        struct mk_file *f = mk_file_list[i];
        putchar ('\n');
        if (!f->is_target)
            puts ("# Not a target:");
        printf ("%s%s", f->name, f->double_colon ? "::" : ":");
        mk_print_dep_names (f->deps);
        if (f->phony)
            puts ("#  Phony target (prerequisite of .PHONY).");
        if (f->precious)
            puts ("#  Precious file (prerequisite of .PRECIOUS).");
        if (f->intermediate)
            puts ("#  File is an intermediate prerequisite.");
        if (f->builtin)
            puts ("#  Builtin rule");
        mk_print_recipe (f->recipe);
    }
    strftime (when, sizeof when, "%a %b %e %H:%M:%S %Y", localtime (&now));
    printf ("\n# Finished Make data base on %s\n\n", when);
}

/* ---- the run ---- */

/* What a child has to tell the builtin that started it: to start over, since
   a makefile was remade, and the makefile that came on standard input. */
MK_STATE struct mk_shared { int again; int input_kept; } *mk_shared;
MK_STATE int mk_input = -1;

static void
mk_say_dir (int enter)
{
    char *here = getcwd (NULL, 0);
    printf ("%s: %s directory '%s'\n", mk_name (), enter ? "Entering" : "Leaving", here ? here : ".");
    fflush (stdout);
}

static void
mk_exit (int status)
{
    MK_STATE int leaving;
    if (!leaving++) {
        if (!mk.dying && mk.pid == getpid ()) {
            /* What still runs may finish. */
            while (mk_n_jobs)
                mk_reap (1);
            mk_remove_between (0);
        } else if (mk.pid == getpid ())
            mk_remove_between (1);
        if (mk.pid == getpid ()) {
            if (mk.print_db & 1 && !mk.dying && !mk_shared->again)
                mk_print_database ();
            if (mk.skewed)
                mk_warn (NULL, "warning:  Clock skew detected.  Your build may be incomplete.");
            mk_close_slots ();
            if (mk.entered)
                mk_say_dir (0);
        }
    }
    int bad = fflush (stdout) == EOF || ferror (stdout) || mk_lost;
    if (bad && mk.pid == getpid () && !mk_mute) {
        fprintf (stderr, "%s: write error: stdout\n", mk_name ());
        status = 1;
    }
    fflush (stderr);
    if (mk.dying) {
        signal (mk.dying, SIG_DFL);
        sigset_t all;
        sigemptyset (&all);
        sigprocmask (SIG_SETMASK, &all, NULL);
        raise (mk.dying);
    }
    _exit (status);
}

static void
mk_print_version (void)
{
    printf ("GNU Make 4.4.1\nBuilt for %s\nThis is the bash-os built-in make; see make --help.\n",
            mk_get ("MAKE_HOST"));
}

static const char *
mk_variable_names (void)
{
    struct mk_text out = { 0 };
    for (size_t i = 0; i < mk_globals.vars.n_slots; i++)
        for (struct mk_entry *e = mk_globals.vars.slots[i]; e; e = e->next)
            if (e->value)
                mk_add_unique (&out, NULL, e->name);
    return mk_text_done (&out);
}

static void
mk_start_variables (void)
{
    struct mk_var *v;
    mk_set (".VARIABLES", "", MK_DEFAULT, 0)->special = mk_variable_names;
    mk_set ("MAKE_VERSION", "4.4.1", MK_DEFAULT, 0);
#if defined (__x86_64__)
    mk_set ("MAKE_HOST", "x86_64-pc-linux-gnu", MK_DEFAULT, 0);
#elif defined (__aarch64__)
    mk_set ("MAKE_HOST", "aarch64-unknown-linux-gnu", MK_DEFAULT, 0);
#else
    mk_set ("MAKE_HOST", "unknown-linux-gnu", MK_DEFAULT, 0);
#endif
    mk_set (".FEATURES", "target-specific order-only second-expansion else-if shortest-stem undefine oneshell "
            "nocomment grouped-target extra-prereqs notintermediate shell-export archives jobserver "
            "jobserver-fifo output-sync check-symlink", MK_DEFAULT, 0);
    mk_set (".LIBPATTERNS", "lib%.so lib%.a", MK_DEFAULT, 1);
    mk_set (".SHELLFLAGS", "-c", MK_DEFAULT, 0);
    mk_set (".RECIPEPREFIX", "", MK_DEFAULT, 0);
    mk_set (".LOADED", "", MK_DEFAULT, 0);
    mk_set ("SHELL", "/bin/sh", MK_DEFAULT, 0);
    mk_set ("MAKE_COMMAND", mk.prog, MK_DEFAULT, 0);
    mk_set ("MAKE", "$(MAKE_COMMAND)", MK_DEFAULT, 1);
    mk_set (".DEFAULT_GOAL", "", MK_FILE, 0);
    mk_set ("MAKEFILE_LIST", "", MK_FILE, 0);
    for (char **e = environ; *e; e++) {
        char *eq = strchr (*e, '=');
        if (!eq)
            continue;
        size_t n = eq - *e;
        if (n == 5 && !strncmp (*e, "SHELL", 5)) {
            mk_env_shell = savestring (eq + 1);
            continue;
        }
        if ((n == 9 && !strncmp (*e, "MAKELEVEL", 9)) || (n == 9 && !strncmp (*e, "MAKEFLAGS", 9)) ||
            (n == 6 && !strncmp (*e, "MFLAGS", 6)) || (n == 13 && !strncmp (*e, "MAKE_RESTARTS", 13)) ||
            (n == 13 && !strncmp (*e, "MAKEOVERRIDES", 13)))
            continue;
        mk_set_in (&mk_globals, *e, n, eq + 1, MK_ENV, 1)->export = MK_EXPORT_YES;
    }
    v = mk_set ("MAKELEVEL", mk_format ("%d", mk.level), MK_ENV, 0);
    v->export = MK_EXPORT_YES;
}

/* The makefile on standard input is kept for a child that starts over. */
static char *
mk_input_makefile (void)
{
    if (!mk_shared->input_kept) {
        size_t len;
        char *text = mk_slurp (STDIN_FILENO, &len);
        for (size_t done = 0; text && done < len;) {
            ssize_t n = write (mk_input, text + done, len - done);
            if (n <= 0)
                mk_fatal (NULL, "fwrite (temporary file)");
            done += n;
        }
        mk_shared->input_kept = 1;
    }
    return mk_format ("/proc/self/fd/%d", mk_input);
}

/* Read all makefiles there are to read. */
static void
mk_read_all (void)
{
    struct mk_loc nowhere = { NULL, 0 };
    char *before = mk_get ("MAKEFILES");
    if (*before) {
        size_t n;
        char **names = mk_split (before, &n);
        mk_goals_from_here = 0;
        for (size_t i = 0; i < n; i++)
            mk_read_makefile (names[i], 1, 1, nowhere)->from_line = 0;
        mk_goals_from_here = 1;
        mk_set (".DEFAULT_GOAL", "", MK_FILE, 0);
    }
    for (int i = 0; i < mk_opt_evals.n; i++)
        mk_eval_text (mk_opt_evals.v[i]);
    if (mk_opt_files.n) {
        for (int i = 0; i < mk_opt_files.n; i++)
            if (!strcmp (mk_opt_files.v[i], "-")) {
                struct mk_makefile *m = mk_read_makefile (mk_input_makefile (), 0, 0, nowhere);
                m->from_line = -1;
            } else
                mk_read_makefile (mk_opt_files.v[i], 0, 0, nowhere);
        return;
    }
    static const char *const usual[] = { "GNUmakefile", "makefile", "Makefile" };
    for (int i = 0; i < 3; i++)
        if (access (usual[i], F_OK) == 0) {
            mk_read_makefile ((char *) usual[i], 0, 0, nowhere);
            return;
        }
    /* None is there, but there may be a rule that makes one. */
    for (int i = 0; i < 3; i++) {
        struct mk_makefile *m = xmalloc (sizeof *m);
        memset (m, 0, sizeof *m);
        m->name = (char *) usual[i];
        m->may_lack = m->missing = 1;
        *mk_last_makefile = m;
        mk_last_makefile = &m->next;
    }
}

/* Remake the makefiles themselves; 1 when one of them changed. */
static int
mk_remake_makefiles (void)
{
    struct mk_goal *goals = NULL, **last = &goals;
    int n = 0;
    for (struct mk_makefile *m = mk_makefiles; m; m = m->next) {
        if (m->from_line < 0 || !strncmp (m->name, "/proc/self/fd/", 14))
            continue;
        struct mk_file *f = mk_file (m->name);
        /* A `::' rule without prerequisites would run for ever. */
        int endless = 0;
        for (struct mk_file *one = f; one; one = one->next_colon)
            endless |= one->double_colon && one->recipe && !one->deps;
        if (endless || f->phony)
            continue;
        m->time = mk_file_time (f);
        f->quiet_absent = m->may_lack;
        struct mk_goal *g = xmalloc (sizeof *g);
        memset (g, 0, sizeof *g);
        g->name = m->name;
        g->file = f;
        g->makefile = m;
        *last = g;
        last = &g->next;
        n++;
    }
    if (!n)
        return 0;
    int always = mk.always, print = mk.just_print, question = mk.question, touch = mk.touch;
    mk.just_print = mk.question = mk.touch = 0;
    if (mk.restarts)
        mk.always = 0;
    mk_bring_goals (goals, 1);
    mk.just_print = print, mk.question = question, mk.touch = touch;
    mk.always = always;
    int again = 0, bad = 0;
    for (struct mk_goal *g = goals; g; g = g->next) {
        struct mk_makefile *m = g->makefile;
        struct mk_file *f = mk_real (g->file)->head;
        mk_time now = mk_stat_time (mk_shown (f));
        if (f->status == MK_OK && f->ran && now != m->time) {
            again = 1;
            continue;
        }
        if (!m->may_lack && f->status != MK_OK) {
            if (mk.keep_going)
                mk_warn (m->at.file ? &m->at : NULL, "Failed to remake makefile '%s'.", m->name);
            bad = 1;
        }
    }
    if (again)
        return 1;
    if (bad)
        mk_exit (2);
    return 0;
}

static const char *mk_called = "make";

static void __attribute__ ((noreturn))
mk_run (WORD_LIST *list, int restarts)
{
    /* What the shell exports, also for this one command, may not be in environ
       yet. */
    maybe_make_export_env ();
    if (export_env)
        environ = export_env;
    const char *shown = bos_shim_prog_name (mk_called);
    if (strrchr (shown, '/'))
        shown = strrchr (shown, '/') + 1;
    mk.prog = shown;
    mk.pid = getpid ();
    mk.jobs = 1;
    mk.recipe_prefix = '\t';
    mk.restarts = restarts;
    const char *level = getenv ("MAKELEVEL");
    mk.level = level ? atoi (level) : 0;
    if (mk.level < 0)
        mk.level = 0;
    mk_start_variables ();
    mk_catch_signals (1);

    const char *more[] = { getenv ("GNUMAKEFLAGS"), getenv ("MAKEFLAGS") };
    for (int i = 0; i < 2; i++)
        if (more[i])
            mk_read_flags (more[i]);
    mk_set ("GNUMAKEFLAGS", "", MK_FILE, 0);
    int n = 0, inherited = mk.jobs;
    for (WORD_LIST *l = list; l; l = l->next)
        n++;
    char **words = xmalloc ((n + 1) * sizeof *words);
    n = 0;
    for (WORD_LIST *l = list; l; l = l->next)
        words[n++] = l->word->word;
    mk.start_dir = getcwd (NULL, 0);
    mk_set ("CURDIR", mk.start_dir ? mk.start_dir : "", MK_FILE, 0);
    mk_read_options (words, n, 0);
    if (mk_show_help) {
        fflush (stdout);
        bos_gnu_help (mk_called);
        mk_exit (0);
    }
    if (mk_show_version) {
        mk_print_version ();
        mk_exit (0);
    }
    if (mk.env_wins)
        mk_var ("MAKELEVEL")->origin = MK_ENV_WINS;
    if (mk.no_vars)
        mk.no_rules = 1;
    /* The job slots: those of the make above, or our own. */
    if (mk_auth) {
        if (mk.jobs_given == 2) {
            mk_warn (NULL, "warning: -j%d forced in submake: resetting jobserver mode.", mk.jobs);
            mk_auth = NULL;
        } else if (mk_join_slots (mk_auth) < 0) {
            mk_warn (NULL, "warning: jobserver unavailable: using -j1.  Add '+' to parent make rule.");
            mk.jobs = 1;
            mk.jobs_given = 1;
        }
    } else if (inherited != 1 && mk.jobs_given == 1) {
        mk.jobs = 1;                    /* the number alone gives no slots */
        mk.jobs_given = 0;
    }
    if (mk.print_dir_given == 0 && !mk.silent && (mk_opt_dirs.n || mk.level > 0))
        mk.print_dir = 1;
    for (int i = 0; i < mk_opt_dirs.n; i++) {
        char *home = mk_tilde (mk_opt_dirs.v[i]);
        if (chdir (home ? home : mk_opt_dirs.v[i]) < 0) {
            int err = errno;
            if (mk.print_dir) {
                mk.entered = 1;
                mk_say_dir (1);
            }
            mk_fatal (NULL, "%s: %s", mk_opt_dirs.v[i], strerror (err));
        }
    }
    mk.start_dir = getcwd (NULL, 0);
    if (mk_opt_dirs.n) {
        struct mk_var *v = mk_var ("CURDIR");
        if (v->origin == MK_FILE)
            v->value = mk.start_dir;
    }
    if (mk.debug & ~(MK_DEBUG_WHY | MK_DEBUG_PRINT))
        mk_print_version ();
    if (mk.print_dir) {
        mk.entered = 1;
        mk_say_dir (1);
    }
    for (int i = 0; i < mk_opt_changes.n; i++) {
        char *dir = mk_opt_changes.v[i] + 2, *home = mk_tilde (dir);
        mk_include_dirs = xrealloc (mk_include_dirs, (mk_n_include_dirs + 8) * sizeof *mk_include_dirs);
        mk_include_dirs[mk_n_include_dirs++] = home ? home : dir;
    }
    static const char *const usual[] = { "/usr/gnu/include", "/usr/local/include", "/usr/include" };
    struct mk_text dirs = { 0 };
    mk_include_dirs = xrealloc (mk_include_dirs, (mk_n_include_dirs + 8) * sizeof *mk_include_dirs);
    for (int i = 0; i < 3; i++) {
        struct stat st;
        if (stat (usual[i], &st) == 0 && S_ISDIR (st.st_mode))
            mk_include_dirs[mk_n_include_dirs++] = (char *) usual[i];
    }
    for (int i = 0; i < mk_n_include_dirs; i++)
        mk_add_unique (&dirs, NULL, mk_include_dirs[i]);
    mk_set (".INCLUDE_DIRS", mk_text_done (&dirs), MK_DEFAULT, 0);

    mk_publish_vars ();
    mk_publish_flags (0);
    mk_set_usual_vars ();
    if (restarts)
        mk_set ("MAKE_RESTARTS", mk_format ("%d", restarts), MK_ENV, 0)->export = MK_EXPORT_NO;
    struct mk_text goals = { 0 };
    for (int i = 0; i < mk_opt_goals.n; i++)
        mk_add_unique (&goals, NULL, mk_opt_goals.v[i]);
    if (goals.n)
        mk_set ("MAKECMDGOALS", goals.p, MK_AUTOMATIC, 0);
    mk_set_usual_suffixes ();

    mk_debug (MK_DEBUG_BASIC, "Reading makefiles...\n");
    mk_read_all ();
    /* What the makefile took away of the command line comes back. */
    for (int i = 0; i < mk_opt_vars.n; i++)
        if (!mk_var (mk_opt_vars.v[i]))
            mk_set (mk_opt_vars.v[i], mk_opt_values.v[i], MK_ENV, 1);
    if (mk.no_rules) {
        struct mk_file *f = mk_known (".SUFFIXES");
        if (f->builtin)
            f->deps = NULL;
    }
    if (mk.no_vars)
        for (size_t i = 0; i < sizeof mk_usual_vars / sizeof *mk_usual_vars; i++) {
            struct mk_var *v = mk_var (mk_usual_vars[i][0]);
            if (v && v->origin == MK_DEFAULT && !strcmp (v->value, mk_usual_vars[i][1]))
                mk_undefine (&mk_globals, v->name, MK_DEFAULT);
        }
    if (mk.style && strcmp (mk.style, "fifo") && strcmp (mk.style, "pipe"))
        mk_fatal (NULL, "unknown jobserver auth style '%s'", mk.style);
    mk_open_slots ();
    mk_publish_flags (1);
    mk_set_usual_rules ();
    mk_settle_special ();
    for (int i = 0; i < mk_opt_old.n; i++) {
        struct mk_file *f = mk_file (mk_command_line_file (mk_opt_old.v[i]));
        f->time = MK_ANCIENT;
        f->done = 1;
        f->stage = MK_FINISHED;
    }
    for (int i = 0; i < mk_opt_new.n && restarts; i++)
        mk_file (mk_command_line_file (mk_opt_new.v[i]))->time = MK_NOW;

    mk_debug (MK_DEBUG_BASIC, "Updating makefiles....\n");
    if (mk_remake_makefiles ()) {
        mk_shared->again = 1;
        mk_exit (0);
    }
    for (int i = 0; i < mk_opt_new.n; i++)
        mk_file (mk_command_line_file (mk_opt_new.v[i]))->time = MK_NOW;

    if (!mk_opt_goals.n) {
        char *goal = mk_get (".DEFAULT_GOAL");
        struct mk_names names = { 0 };
        if (*goal && mk_known (goal))  /* one name, blanks and all */
            mk_add_name (&names, savestring (goal));
        else
            names = mk_file_names (goal, 1);
        if (names.n > 1)
            mk_fatal (NULL, ".DEFAULT_GOAL contains more than one target");
        if (!names.n) {
            int read = 0;
            for (struct mk_makefile *m = mk_makefiles; m; m = m->next)
                read |= !m->missing;
            mk_fatal (NULL, read ? "No targets" : "No targets specified and no makefile found");
        }
        mk_opt_goals = names;
    }
    struct mk_goal *all = NULL, **last = &all;
    for (int i = 0; i < mk_opt_goals.n; i++) {
        struct mk_goal *g = xmalloc (sizeof *g);
        memset (g, 0, sizeof *g);
        g->name = mk_opt_goals.v[i];
        g->file = mk_file (g->name);
        g->file->parent = NULL;
        *last = g;
        last = &g->next;
    }
    mk_depth = 0;
    mk_debug (MK_DEBUG_BASIC, "Updating goal targets....\n");
    int status = mk_bring_goals (all, 0);
    mk_exit (status == MK_OK ? 0 : status == MK_NEEDED ? 1 : 2);
}

static int
mk_builtin (WORD_LIST *list)
{
    static char *clean;
    size_t state = __stop_mk_state - __start_mk_state;
    if (clean)
        memcpy (__start_mk_state, clean, state);
    else
        clean = memcpy (xmalloc (state), __start_mk_state, state);
    fflush (stdout);
    fflush (stderr);
    bos_child_wait guard;
    if (bos_child_wait_begin (&guard) < 0) {
        builtin_error ("cannot guard SIGCHLD: %s", strerror (errno));
        return 2;
    }
    mk_shared = mmap (NULL, sizeof *mk_shared, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    int status = 0, restarts = 0;
    struct sigaction quit;
    if (mk_shared == MAP_FAILED) {
        builtin_error ("mmap: %s", strerror (errno));
        bos_child_wait_end (&guard);
        return 2;
    }
    mk_mute = fcntl (STDOUT_FILENO, F_GETFD) < 0;
    int held[3], n_held = bos_hold_closed (held);
    mk_input = memfd_create ("makefile", MFD_CLOEXEC);
    /* Where this is a process of its own, ^\ would end it before the one below
       it has cleaned up and said how it went. */
    sigaction (SIGQUIT, NULL, &quit);
    if (quit.sa_handler == SIG_DFL && &bashos_util_child && bashos_util_child)
        signal (SIGQUIT, bos_note_quit);
    do {
        mk_shared->again = 0;
        pid_t pid = fork ();
        if (pid == 0) {
            sigaction (SIGQUIT, &quit, NULL);
            bos_child_wait_child (&guard);
            bos_prepare_child ();
            mk_run (list, restarts);
        }
        if (pid < 0) {
            builtin_error ("fork: %s", strerror (errno));
            status = 2 << 8;
            break;
        }
        while (bos_waitpid (pid, &status, 0) < 0)
            if (errno != EINTR) {
                status = 2 << 8;
                break;
            }
        restarts++;
    } while (mk_shared->again && WIFEXITED (status));
    sigaction (SIGQUIT, &quit, NULL);
    close (mk_input);
    bos_release_closed (held, n_held);
    munmap (mk_shared, sizeof *mk_shared);
    bos_child_wait_end (&guard);
    return WIFSIGNALED (status) ? 128 + WTERMSIG (status) : WEXITSTATUS (status);
}

int
make_builtin (WORD_LIST *list)
{
    mk_called = "make";
    return mk_builtin (list);
}

/* make under the name gmake, see gmake.c. */
int
bashos_make_as (WORD_LIST *list, const char *name)
{
    mk_called = name;
    return mk_builtin (list);
}

char *make_doc[] = {
    "Bring files up to date by the rules of a makefile.",
    "",
    "A rule names a target, what it is made from and the commands that make it.",
    "make runs the commands of every target that is missing or older than what it",
    "is made from. Without a TARGET it makes the first one in the makefile, which",
    "is GNUmakefile, makefile or Makefile. NAME=VALUE sets a variable.",
    "",
    "What to do:",
    "  -f FILE                read this makefile; - is standard input",
    "  -C DIR                 go to DIR first",
    "  -I DIR                 look for included makefiles in DIR too",
    "  -E, --eval=TEXT        read TEXT as part of the makefile",
    "  -n                     print the commands without running them",
    "  -q                     only say by the status whether there is work to do",
    "  -t                     set the time of targets instead of making them",
    "  -B                     make everything, whatever the times say",
    "  -o FILE, -W FILE       take FILE to be very old, or just changed",
    "  -L                     let the time of a link count",
    "",
    "How to run it:",
    "  -j [N]                 run N commands at once, or any number",
    "  -l [N]                 start no more commands while the load is above N",
    "  -O[TYPE]               keep the output of each target together; TYPE is",
    "                         none, line, target or recurse",
    "  -k, -S                 go on with other targets after an error, or stop",
    "  -i                     take no notice of errors",
    "  -e                     let the environment win over the makefile",
    "  -r, -R                 without the built-in rules, and variables",
    "  --shuffle[=HOW]        change the order of prerequisites: a number, random,",
    "                         reverse or none",
    "  --jobserver-style=HOW  hand out job slots by a fifo or a pipe",
    "",
    "What to say:",
    "  -s, --no-silent        do not show the commands, or do",
    "  -w, --no-print-directory  name the directory, or do not",
    "  -p                     print all rules and variables",
    "  --trace                say why each target is made",
    "  -d, --debug[=FLAGS]    tell what is considered: a, b, v, i, j, m, w or n",
    "  --warn-undefined-variables",
    "  -v                     print the version",
    "",
    "MAKEFLAGS in the environment holds options, and MAKEFILES makefiles to read",
    "first. Extensions (load) and Guile are not supported.",
    "",
    "Exit Status:",
    "0 when all is up to date, 1 when -q found something to do, 2 after an error.",
    (char *) NULL
};

struct builtin make_struct = {
    "make", make_builtin, BUILTIN_ENABLED, make_doc,
    "make [OPTION]... [TARGET]...", 0
};
