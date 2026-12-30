/* SPDX-License-Identifier: MIT */
/* roff-mdoc.h — the macros of mdoc(7) for roff.h, as its manual describes them.
 *
 * A line of macros is read word by word into one piece of roff text: what is
 * opened is closed at the end of the line, in front of the punctuation there,
 * or by a macro of its own on a later line.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#ifndef BASH_OS_ROFF_MDOC_H
#define BASH_OS_ROFF_MDOC_H

#include <sys/utsname.h>

#include "man/roff.h"

#define MD_INDENT (7 * RF_EM)
#define MD_STEP (6 * RF_EM)
#define MD_DEEP 64

enum md_macro {
    MD_NONE,
    /* A word in a font. */
    MD_FL, MD_CM, MD_AR, MD_IC, MD_EM, MD_SY, MD_LI, MD_PA, MD_EV, MD_DV, MD_VA, MD_VT, MD_ER, MD_CD, MD_AD, MD_MS,
    MD_TN, MD_FA, MD_FT, MD_NO, MD_AN, MD_MT, MD_LB, MD_NM, MD_XR, MD_FN, MD_SX, MD_IN, MD_ST, MD_LK,
    MD_AT, MD_BX, MD_BSX, MD_FX, MD_NX, MD_OX, MD_DX, MD_UX,
    /* What holds others, to the end of the line. */
    MD_OP, MD_AQ, MD_BQ, MD_BRQ, MD_PQ, MD_DQ, MD_SQ, MD_QL, MD_QQ, MD_EN,
    /* The same, up to a macro that ends it. */
    MD_OO, MD_AO, MD_BO, MD_BRO, MD_PO, MD_DO, MD_SO, MD_QO, MD_EO, MD_XO, MD_FO,
    MD_OC, MD_AC, MD_BC, MD_BRC, MD_PC, MD_DC, MD_SC, MD_QC, MD_EC, MD_XC, MD_FC,
    /* Between words. */
    MD_NS, MD_PF, MD_AP, MD_TA, MD_UD, MD_BT, MD_ES, MD_FR,
    MD_CALLED,                  /* those above may stand inside of a line */
    MD_DD, MD_DT, MD_OS, MD_SH, MD_SS, MD_PP, MD_ND, MD_BL, MD_EL, MD_IT, MD_BD, MD_ED, MD_DL, MD_D1, MD_BF, MD_EF,
    MD_BK, MD_EK, MD_SM, MD_FD, MD_EX, MD_RV, MD_RS, MD_RE, MD_REF, MD_TG, MD_HF,
};

enum { ML_TAG, ML_BULLET, ML_DASH, ML_ENUM, ML_ITEM, ML_INSET, ML_DIAG, ML_HANG, ML_OHANG, ML_COLUMN };

/* A list or display that is open, and what it found. */
struct md_block {
    int display, kind, at, body, width, compact, count, first, no_width;
    int indent, fill, adjust, font, tab_every, n_tabs, tabs[64];
    char tab_kind[64];
};

struct mdoc_state {
    char *title, *section, *arch, *date, *os, *name;
    int begun, headed;
    int part;                   /* the section we are in, one of MP_ below */
    int declared;               /* what stood last in a synopsis */
    struct md_block block[MD_DEEP];
    int n_block;
    struct { int what; char close[24]; int font; } open[MD_DEEP];
    int n_open;
    int tag;                    /* the words of a tag are being read */
    int length;
    int tag_fill;
    int glue;                   /* the next word goes on with the one before */
    int closed_up;              /* .Sm off */
    int keep;                   /* .Bk */
    int args;                   /* of .Fo, so far; -1 without one */
    int nosplit, authors;       /* .An */
    int reference, n_ref;       /* .Rs */
    struct { char kind; char *text; } ref[64];
    int bf_font[8], n_bf;
    char es[2][24];
    int fo_indent;
};
enum { MP_OTHER, MP_NAME, MP_SYNOPSIS, MP_SEE, MP_AUTHORS, MP_LIBRARY };

struct md_out { struct rf_text t; int any, glue, first_glue, ns; int loose, plain; };        /* loose: a word may end at its dashes; plain: roman is the font around it */

static const struct { const char *name; int what; } md_names[] = {
    { "Fl", MD_FL }, { "Cm", MD_CM }, { "Ar", MD_AR }, { "Ic", MD_IC }, { "Em", MD_EM }, { "Sy", MD_SY }, { "Li", MD_LI },
    { "Pa", MD_PA }, { "Ev", MD_EV }, { "Dv", MD_DV }, { "Va", MD_VA }, { "Vt", MD_VT }, { "Er", MD_ER }, { "Cd", MD_CD },
    { "Ad", MD_AD }, { "Ms", MD_MS }, { "Tn", MD_TN }, { "Fa", MD_FA }, { "Ft", MD_FT }, { "No", MD_NO }, { "An", MD_AN },
    { "Mt", MD_MT }, { "Lb", MD_LB }, { "Nm", MD_NM }, { "Xr", MD_XR }, { "Fn", MD_FN }, { "Sx", MD_SX }, { "In", MD_IN },
    { "St", MD_ST }, { "Lk", MD_LK }, { "At", MD_AT }, { "Bx", MD_BX }, { "Bsx", MD_BSX }, { "Fx", MD_FX }, { "Nx", MD_NX },
    { "Ox", MD_OX }, { "Dx", MD_DX }, { "Ux", MD_UX },
    { "Op", MD_OP }, { "Aq", MD_AQ }, { "Bq", MD_BQ }, { "Brq", MD_BRQ }, { "Pq", MD_PQ }, { "Dq", MD_DQ }, { "Sq", MD_SQ },
    { "Ql", MD_QL }, { "Qq", MD_QQ }, { "En", MD_EN },
    { "Oo", MD_OO }, { "Ao", MD_AO }, { "Bo", MD_BO }, { "Bro", MD_BRO }, { "Po", MD_PO }, { "Do", MD_DO }, { "So", MD_SO },
    { "Qo", MD_QO }, { "Eo", MD_EO }, { "Xo", MD_XO }, { "Fo", MD_FO },
    { "Oc", MD_OC }, { "Ac", MD_AC }, { "Bc", MD_BC }, { "Brc", MD_BRC }, { "Pc", MD_PC }, { "Dc", MD_DC }, { "Sc", MD_SC },
    { "Qc", MD_QC }, { "Ec", MD_EC }, { "Xc", MD_XC }, { "Fc", MD_FC },
    { "Ns", MD_NS }, { "Pf", MD_PF }, { "Ap", MD_AP }, { "Ta", MD_TA }, { "Ud", MD_UD }, { "Bt", MD_BT }, { "Es", MD_ES },
    { "Fr", MD_FR }, { "Ot", MD_FT },
    { "Dd", MD_DD }, { "Dt", MD_DT }, { "Os", MD_OS }, { "Sh", MD_SH }, { "Ss", MD_SS }, { "Pp", MD_PP }, { "Lp", MD_PP },
    { "Nd", MD_ND }, { "Bl", MD_BL }, { "El", MD_EL }, { "It", MD_IT }, { "Bd", MD_BD }, { "Ed", MD_ED }, { "Dl", MD_DL },
    { "D1", MD_D1 }, { "Bf", MD_BF }, { "Ef", MD_EF }, { "Bk", MD_BK }, { "Ek", MD_EK }, { "Sm", MD_SM }, { "Fd", MD_FD },
    { "Ex", MD_EX }, { "Rv", MD_RV }, { "Rs", MD_RS }, { "Re", MD_RE }, { "Tg", MD_TG }, { "Hf", MD_HF },
    { "%A", MD_REF }, { "%B", MD_REF }, { "%C", MD_REF }, { "%D", MD_REF }, { "%I", MD_REF }, { "%J", MD_REF },
    { "%N", MD_REF }, { "%O", MD_REF }, { "%P", MD_REF }, { "%Q", MD_REF }, { "%R", MD_REF }, { "%T", MD_REF },
    { "%U", MD_REF }, { "%V", MD_REF },
};

static void md_act (struct roff *r, const struct rf_def *def);

/* ---- the page ---------------------------------------------------------------- */

static const char *
md_manual_of (const char *section, const char *name)
{
    static const struct { const char *id, *name; } volumes[] = {
        { "USD", "User's Supplementary Documents" }, { "PSD", "Programmer's Supplementary Documents" },
        { "AMD", "Ancestral Manual Documents" }, { "SMM", "System Manager's Manual" }, { "URM", "User's Reference Manual" },
        { "PRM", "Programmer's Manual" }, { "KM", "Kernel Manual" }, { "IND", "Manual Master Index" },
        { "LOCAL", "Local Manual" }, { "CON", "Contributed Software Manual" },
    };
    static const char *const names[] = { "General Commands Manual", "System Calls Manual", "Library Functions Manual",
        "Kernel Interfaces Manual", "File Formats Manual", "Games Manual", "Miscellaneous Information Manual",
        "System Manager's Manual", "Kernel Developer's Manual" };
    for (size_t i = 0; i < sizeof volumes / sizeof *volumes; i++) if (!strcmp (volumes[i].id, name)) return volumes[i].name;
    return *section >= '1' && *section <= '9' && !section[1] ? names[*section - '1'] : *section ? "LOCAL" : "";
}

static void
md_head_text (struct mdoc_state *m, struct rf_text *side, struct rf_text *middle)
{
    rf_puts (side, "\\fI");
    rf_puts (side, m->title && *m->title ? m->title : "UNTITLED");
    rf_puts (side, "\\fR");
    if (m->section && *m->section) { rf_puts (side, "("); rf_puts (side, m->section); rf_puts (side, ")"); }
    /* The third word of .Dt is a machine or a volume; others say nothing. */
    static const char machines[] = " acorn26 acorn32 algor alpha amd64 amiga amigappc arc arm arm26 arm32 armish atari aviion beagle "
        "bebox cats cesfic cobalt dreamcast emips evbarm evbmips evbppc evbsh3 ews4800mips hp300 hp700 hpcarm hpcmips hpcsh "
        "hppa hppa64 i386 ia64 ibmnws iyonix landisk loongson luna68k luna88k mac68k macppc mips mips64 mipsco mmeye mvme68k "
        "mvme88k mvmeppc netwinder news68k newsmips next68k ofppc palm pc532 playstation2 pmax pmppc powerpc prep rs6000 sandpoint "
        "sbmips sgi sgimips sh3 shark socppc solbourne sparc sparc64 sun2 sun3 tahoe usermode vax x68k x86_64 xen zaurus ";
    char name[64];
    const char *section = m->section ? m->section : "", *arch = m->arch ? m->arch : "", *manual = md_manual_of (section, arch);
    snprintf (name, sizeof name, " %s ", arch);
    if (*arch && strstr (machines, name)) { rf_puts (middle, arch); rf_puts (middle, "\\ "); }
    else if (*section && !section[1] && !*md_manual_of ("", arch)) rf_puts (middle, "\\ ");
    rf_puts (middle, manual);
}

static void
md_header (struct roff *r)
{
    struct mdoc_state *m = r->mdoc;
    struct rf_text side = { NULL, 0, 0 }, middle = { NULL, 0, 0 };
    if (m->headed) return;
    m->headed = 1;
    if (!m->os) { struct rf_row row = { NULL, 0 }; r->no_space = 0; rf_row_out (r, &row); r->no_space = 1; return; }
    int font = r->env->font, last = r->env->last_font, keep = r->no_space;
    md_head_text (m, &side, &middle);
    r->env->font = RF_R;
    rf_title (r, side.s, middle.s, side.s, r->env->title_length);
    r->env->font = font;
    r->env->last_font = last;
    r->no_space = 0;
    rf_blank_rows (r, 1);
    r->no_space = keep;
    free (side.s);
    free (middle.s);
}

static void
md_footer (struct roff *r)
{
    struct mdoc_state *m = r->mdoc;
    if (!m->begun) return;
    rf_break (r);
    md_header (r);
    struct rf_text side = { NULL, 0, 0 }, middle = { NULL, 0, 0 };
    md_head_text (m, &side, &middle);
    r->env->font = r->env->last_font = RF_R;
    r->no_space = 0;
    rf_blank_rows (r, 1);
    rf_title (r, m->os ? m->os : "", m->date ? m->date : "", side.s, r->env->title_length);
    free (side.s);
    free (middle.s);
}

static void
md_forget (struct mdoc_state *m)
{
    free (m->title); free (m->section); free (m->arch); free (m->date); free (m->os); free (m->name);
    for (int i = 0; i < m->n_ref; i++) free (m->ref[i].text);
    memset (m, 0, sizeof *m);
}

static void
md_begin (struct roff *r)
{
    struct mdoc_state *m = r->mdoc;
    if (m->begun) return;
    m->begun = 1;
    r->env->indent = 0;
    r->first = md_header;
    r->no_space = 1;
}

/* ---- words --------------------------------------------------------------------- */

static int
md_is (const char *word)
{
    for (size_t i = 0; i < sizeof md_names / sizeof *md_names; i++) if (!strcmp (md_names[i].name, word)) return md_names[i].what;
    return MD_NONE;
}

/* A macro that may stand inside of a line, unless the page has its own by the name. */
static int
md_called (struct roff *r, const char *word)
{
    if (!isupper ((unsigned char) *word) || strlen (word) > 3) return MD_NONE;
    int what = md_is (word);
    if (what >= MD_CALLED) return MD_NONE;
    const struct rf_def *def = what ? rf_lookup (r, word) : NULL;
    return def && def->act == md_act ? def->arg : MD_NONE;
}

static int
md_closes (const char *word)
{
    return *word && !word[1] && strchr (".,;:?!)]", *word) != NULL;
}

static int
md_opens (const char *word)
{
    return *word && !word[1] && strchr ("([", *word) != NULL;
}

static void
md_gap (struct mdoc_state *m, struct md_out *o)
{
    if (!o->any) { if (o->glue) o->first_glue = 1; }
    else if (!o->glue && !m->closed_up) rf_puts (&o->t, m->keep ? "\\~" : " ");
    o->any = 1;
    o->glue = o->ns = 0;
}

static const char *const md_fonts[] = { "\\fR", "\\fB", "\\fI", "\\f(BI" };

/* Add WORD in FONT, or in the one around it when that is below 0; with FIXED its blanks stay blanks. */
static void
md_word (struct roff *r, struct md_out *o, const char *word, int font, int fixed)
{
    struct mdoc_state *m = r->mdoc;
    /* The words of macros are not hyphenated. */
    int glued = o->glue || (o->any && m->closed_up);
    md_gap (m, o);
    if (!glued) rf_puts (&o->t, o->loose ? "\\%\\%" : "\\%");
    if (o->plain && font == RF_R) font = -1;
    if (font >= 0) rf_puts (&o->t, md_fonts[font]);
    for (const char *p = word; *p; p++) {
        if (*p == '\\' && p[1]) { rf_put (&o->t, p++, 2); continue; }
        if (*p == ' ') rf_puts (&o->t, fixed == 1 ? "\\ " : fixed || m->keep ? "\\~" : p[1] != ' ' ? " \\%\\%" : " ");
        else rf_put (&o->t, p, 1);
    }
    if (font >= 0) rf_puts (&o->t, md_fonts[r->env->font & 3]);
    /* A stop inside of what a macro was given ends no sentence. */
    size_t len = strlen (word);
    if (len > 1 && strchr (".?!)]\"'*", word[len - 1])) rf_puts (&o->t, "\\&");
}

/* Punctuation: 1 when it was some. */
static int
md_mark (struct roff *r, struct md_out *o, const char *word)
{
    if (md_closes (word)) { o->glue = 1; md_word (r, o, word, RF_R, 0); return 1; }
    if (md_opens (word)) { md_word (r, o, word, RF_R, 0); o->glue = 1; return 1; }
    if (!strcmp (word, "|")) { md_word (r, o, word, RF_R, 0); return 1; }
    return 0;
}

static void
md_push_open (struct mdoc_state *m, int what, const char *close)
{
    if (m->n_open >= MD_DEEP) return;
    m->open[m->n_open].what = what;
    snprintf (m->open[m->n_open++].close, sizeof m->open[0].close, "%s", close);
}

static void
md_close_top (struct roff *r, struct md_out *o)
{
    struct mdoc_state *m = r->mdoc;
    const char *close = m->open[--m->n_open].close;
    if (!*close) return;
    /* What .Ns says at the end is for behind this. */
    int after = o->ns;
    o->glue = 1;
    md_word (r, o, close, RF_R, 0);
    o->glue = o->ns = after;
}

/* What the words since the last line's end need: room or none in front, then
   themselves, as part of the line that is being made. */
static void
md_emit (struct roff *r, struct md_out *o)
{
    struct mdoc_state *m = r->mdoc;
    struct rf_env *e = r->env;
    if (!o->any) { if (o->glue) e->joined = 1; free (o->t.s); return; }
    if (o->first_glue) e->joined = 1;
    if (!e->joined && e->line.n && e->fill && e->line.at[e->line.n - 1].kind != RF_SPACE) {
        rf_add (r, RF_SPACE, 0, RF_EM * (e->space + (rf_sentence_end (&e->line) ? e->sentence : 0)) / 12)->brk = 1;
    }
    if (!e->joined) e->start = -rf_width (&e->line, 0, e->line.n);
    e->joined = 0;
    r->unhyphened = 1;
    rf_text_string (r, o->t.s);
    r->unhyphened = 0;
    e = r->env;
    e->joined = o->glue || m->closed_up;
    if (!m->tag) rf_text_done (r);
    free (o->t.s);
}

/* ---- names of systems ------------------------------------------------------------ */

static const char *
md_unix (const char *id)
{
    static const struct { const char *id, *name; } names[] = {
        { "32v", "Version 32V AT&T UNIX" }, { "v1", "Version 1 AT&T UNIX" }, { "v2", "Version 2 AT&T UNIX" },
        { "v3", "Version 3 AT&T UNIX" }, { "v4", "Version 4 AT&T UNIX" }, { "v5", "Version 5 AT&T UNIX" },
        { "v6", "Version 6 AT&T UNIX" }, { "v7", "Version 7 AT&T UNIX" }, { "V", "AT&T System V UNIX" },
        { "V.1", "AT&T System V Release 1 UNIX" }, { "V.2", "AT&T System V Release 2 UNIX" },
        { "V.3", "AT&T System V Release 3 UNIX" }, { "V.4", "AT&T System V Release 4 UNIX" },
        { "III", "AT&T System III UNIX" },
    };
    for (size_t i = 0; i < sizeof names / sizeof *names; i++) if (!strcmp (names[i].id, id)) return names[i].name;
    return NULL;
}

static const char *
md_standard (const char *id)
{
    static const struct { const char *id, *name; } names[] = {
        { "-ansiC", "ANSI X3.159-1989 (\\[lq]ANSI C89\\[rq])" }, { "-ansiC-89", "ANSI X3.159-1989 (\\[lq]ANSI C89\\[rq])" },
        { "-isoC", "ISO/IEC 9899:1990 (\\[lq]ISO C90\\[rq])" }, { "-isoC-90", "ISO/IEC 9899:1990 (\\[lq]ISO C90\\[rq])" },
        { "-isoC-99", "ISO/IEC 9899:1999 (\\[lq]ISO C99\\[rq])" }, { "-isoC-2011", "ISO/IEC 9899:2011 (\\[lq]ISO C11\\[rq])" },
        { "-p1003.1", "IEEE Std 1003.1 (\\[lq]POSIX.1\\[rq])" }, { "-p1003.1-88", "IEEE Std 1003.1-1988 (\\[lq]POSIX.1\\[rq])" },
        { "-p1003.1-90", "IEEE Std 1003.1-1990 (\\[lq]POSIX.1\\[rq])" }, { "-p1003.1-96", "ISO/IEC 9945-1:1996 (\\[lq]POSIX.1\\[rq])" },
        { "-p1003.1-2001", "IEEE Std 1003.1-2001 (\\[lq]POSIX.1\\[rq])" }, { "-p1003.1-2004", "IEEE Std 1003.1-2004 (\\[lq]POSIX.1\\[rq])" },
        { "-p1003.1-2008", "IEEE Std 1003.1-2008 (\\[lq]POSIX.1\\[rq])" }, { "-p1003.2", "IEEE Std 1003.2 (\\[lq]POSIX.2\\[rq])" },
        { "-p1003.2-92", "IEEE Std 1003.2-1992 (\\[lq]POSIX.2\\[rq])" }, { "-susv1", "Version 1 of the Single UNIX Specification (\\[lq]SUSv1\\[rq])" },
        { "-susv2", "Version 2 of the Single UNIX Specification (\\[lq]SUSv2\\[rq])" },
        { "-susv3", "Version 3 of the Single UNIX Specification (\\[lq]SUSv3\\[rq])" },
        { "-susv4", "Version 4 of the Single UNIX Specification (\\[lq]SUSv4\\[rq])" },
        { "-xpg4", "X/Open Portability Guide Issue 4 (\\[lq]XPG4\\[rq])" }, { "-svid4", "System V Interface Definition, Fourth Edition (\\[lq]SVID4\\[rq])" },
        { "-ieee754", "IEEE Std 754-1985" },
    };
    for (size_t i = 0; i < sizeof names / sizeof *names; i++) if (!strcmp (names[i].id, id)) return names[i].name;
    return NULL;
}

static const char *
md_library (const char *id)
{
    static const struct { const char *id, *name; } names[] = {
        { "libc", "Standard C\\~Library (libc, \\-lc)" }, { "libm", "Math Library (libm, \\-lm)" },
        { "libpthread", "POSIX Threads Library (libpthread, \\-lpthread)" }, { "librt", "POSIX Real-time Library (librt, \\-lrt)" },
        { "libutil", "System Utilities Library (libutil, \\-lutil)" }, { "libcrypt", "Crypt Library (libcrypt, \\-lcrypt)" },
        { "libcurses", "Curses Library (libcurses, \\-lcurses)" }, { "libedit", "Command Line Editor Library (libedit, \\-ledit)" },
        { "libz", "Compression Library (libz, \\-lz)" }, { "libkvm", "Kernel Data Access Library (libkvm, \\-lkvm)" },
        { "libmagic", "Magic Number Recognition Library (libmagic, \\-lmagic)" },
    };
    for (size_t i = 0; i < sizeof names / sizeof *names; i++) if (!strcmp (names[i].id, id)) return names[i].name;
    return NULL;
}

/* ---- in a synopsis ------------------------------------------------------------------ */

/* A declaration of KIND begins: on a line of its own, apart from what is not with it. */
static void
md_declare (struct roff *r, int kind)
{
    struct mdoc_state *m = r->mdoc;
    int was = m->declared;
    rf_break (r);
    if (was && !(was == kind && (kind == MD_IN || kind == MD_FD)) && !(was == MD_FT && kind == MD_FN)) rf_blank_rows (r, 1);
    m->declared = kind;
}

static int
md_section_name (struct mdoc_state *m)
{
    return m->part == MP_SYNOPSIS && !m->n_block;
}

/* ---- one line ------------------------------------------------------------------------- */

static int
md_font_of (int what)
{
    switch (what) {
    case MD_FL: case MD_CM: case MD_IC: case MD_SY: case MD_CD: case MD_MS: case MD_NM: return RF_B;
    case MD_AR: case MD_EM: case MD_PA: case MD_VA: case MD_VT: case MD_FA: case MD_FT: case MD_MT: return RF_I;
    default: return RF_R;
    }
}

static const char *const *
md_pair (int what)
{
    static const char *const pairs[][2] = { { "[", "]" }, { "\\[la]", "\\[ra]" }, { "[", "]" }, { "{", "}" }, { "(", ")" },
        { "\\[lq]", "\\[rq]" }, { "\\[oq]", "\\[cq]" }, { "\\[oq]", "\\[cq]" }, { "\\[dq]", "\\[dq]" } };
    static const int of[] = { MD_OO, MD_AO, MD_BO, MD_BRO, MD_PO, MD_DO, MD_SO, -1, MD_QO };
    if (what >= MD_OP && what <= MD_QQ) return pairs[what - MD_OP];
    for (size_t i = 0; i < sizeof of / sizeof *of; i++) if (of[i] == what) return pairs[i];
    return NULL;
}

/* The words A[0..N) of a line that begins with macro WHAT. */
static void
md_line (struct roff *r, struct md_out *o, int what, char **a, int n)
{
    struct mdoc_state *m = r->mdoc;
    int i = 0, end = n, base = m->n_open, first = 1;
    /* Punctuation at the end stands behind all that this line closes. */
    while (end > 0 && md_closes (a[end - 1])) end--;
    if (what == MD_NONE) what = MD_NO;
    while (what) {
        int next = MD_NONE, given = 0, last = i >= end;
        const char *const *pair = md_pair (what);
        int starts = first;
        first = 0;
        switch (what) {
        case MD_NM: {
            int own = i < end && !md_called (r, a[i]) && !md_closes (a[i]) && !md_opens (a[i]);
            if (own && !m->name && *a[i]) m->name = rf_dup (a[i]);
            const char *name = own ? a[i++] : m->name ? m->name : "";
            md_word (r, o, name, m->part == MP_NAME ? RF_R : RF_B, 0);
            given = 1;
            break;
        }
        case MD_XR:
            if (i < end) md_word (r, o, a[i++], RF_I, 0);
            if (i < end && !md_called (r, a[i]) && !md_closes (a[i]) && !md_opens (a[i])) {
                struct rf_text s = { NULL, 0, 0 };
                rf_puts (&s, "("); rf_puts (&s, a[i++]); rf_puts (&s, ")");
                o->glue = 1;
                md_word (r, o, s.s, RF_R, 0);
                free (s.s);
            }
            what = MD_NO;
            break;
        case MD_FN: {
            int many = 0, synopsis = md_section_name (m);
            if (i < end) md_word (r, o, a[i++], RF_B, 0);
            o->glue = 1;
            md_word (r, o, "(", RF_R, 0);
            for (; i < end && !md_called (r, a[i]) && !md_closes (a[i]); many++) {
                if (many) { o->glue = 1; md_word (r, o, ",", RF_R, 0); } else o->glue = 1;
                md_word (r, o, a[i++], RF_I, synopsis ? 2 : 0);
            }
            o->glue = 1;
            md_word (r, o, ")", RF_R, 0);
            if (synopsis) { o->glue = 1; md_word (r, o, ";", RF_R, 0); }
            what = MD_NO;
            break;
        }
        case MD_IN:
            if (i < end) {
                struct rf_text s = { NULL, 0, 0 };
                if (md_section_name (m)) rf_puts (&s, "#include\\~");
                rf_puts (&s, "<"); rf_puts (&s, a[i++]); rf_puts (&s, ">");
                md_word (r, o, s.s, md_section_name (m) ? RF_B : RF_R, 0);
                free (s.s);
            }
            what = MD_NO;
            break;
        case MD_ST: {
            const char *s = i < end ? md_standard (a[i++]) : NULL;
            if (s) md_word (r, o, s, -1, 0);
            what = MD_NO;
            break;
        }
        case MD_LB: {
            const char *s = i < end ? md_library (a[i]) : NULL;
            if (s) md_word (r, o, s, -1, 0);
            else if (i < end) {
                struct rf_text u = { NULL, 0, 0 };
                rf_puts (&u, "library \\[lq]"); rf_puts (&u, a[i]); rf_puts (&u, "\\[rq]");
                md_word (r, o, u.s, -1, 0);
                free (u.s);
            }
            i += i < end;
            what = MD_NO;
            break;
        }
        case MD_LK: {
            const char *url = i < end ? a[i++] : "";
            if (i < end) {
                while (i < end) md_word (r, o, a[i++], RF_I, 0);
                o->glue = 1;
                md_word (r, o, ":", RF_R, 0);
            }
            md_word (r, o, url, RF_B, 0);
            what = MD_NO;
            break;
        }
        case MD_AT: {
            const char *s = i < end ? md_unix (a[i]) : NULL;
            if (s) i++;
            md_word (r, o, s ? s : "AT&T UNIX", -1, 0);
            what = MD_NO;
            break;
        }
        case MD_BX: case MD_BSX: case MD_FX: case MD_NX: case MD_OX: case MD_DX: case MD_UX: {
            static const char *const names[] = { "BSD", "BSD/OS", "FreeBSD", "NetBSD", "OpenBSD", "DragonFly", "Unix" };
            struct rf_text s = { NULL, 0, 0 };
            int version = what != MD_UX && i < end && !md_called (r, a[i]) && !md_closes (a[i]);
            if (what == MD_BX) {
                if (version && strcmp (a[i], "-alpha") && strcmp (a[i], "-beta")) rf_puts (&s, a[i++]);
                rf_puts (&s, "BSD");
                if (version && i < end && !md_called (r, a[i]) && !md_closes (a[i])) {
                    char big[2] = { (char) toupper ((unsigned char) *a[i]), 0 };
                    rf_puts (&s, "-"); rf_puts (&s, big); rf_puts (&s, a[i++] + (*big != 0));
                }
            } else {
                rf_puts (&s, names[what - MD_BX]);
                if (version) { rf_puts (&s, "\\~"); rf_puts (&s, a[i++]); }
            }
            md_word (r, o, s.s, -1, 0);
            free (s.s);
            what = MD_NO;
            break;
        }
        case MD_SX:
            md_word (r, o, "\\[lq]", RF_R, 0);
            o->glue = 1;
            md_push_open (m, MD_SX, "\\[rq]");
            break;
        case MD_EN: case MD_EO: case MD_ES:
            if (what == MD_ES) {
                for (int k = 0; k < 2; k++) snprintf (m->es[k], sizeof m->es[k], "%s", i < end ? a[i++] : "");
                if (i >= end) break;
            }
            if (what == MD_EO) {
                if (i < end && !md_called (r, a[i])) { md_word (r, o, a[i++], RF_R, 0); o->glue = 1; }
                md_push_open (m, MD_EO, "");
            } else { md_word (r, o, m->es[0], RF_R, 0); o->glue = 1; md_push_open (m, MD_EN, m->es[1]); }
            what = MD_NO;
            break;
        case MD_XO: md_push_open (m, MD_XO, ""); what = MD_NO; break;
        case MD_FO:
            if (i < end) md_word (r, o, a[i++], RF_B, 0);
            o->glue = 1;
            md_word (r, o, "(", RF_R, 0);
            o->glue = 1;
            m->args = 0;
            what = MD_NO;
            break;
        case MD_FC:
            m->args = -1;
            o->glue = 1;
            md_word (r, o, ")", RF_R, 0);
            if (md_section_name (m)) { o->glue = 1; md_word (r, o, ";", RF_R, 0); }
            what = MD_NO;
            break;
        case MD_OC: case MD_AC: case MD_BC: case MD_BRC: case MD_PC: case MD_DC: case MD_SC: case MD_QC: case MD_EC: case MD_XC: {
            int with = what - MD_OC + MD_OO, k = m->n_open;
            while (k > 0 && m->open[k - 1].what != with) k--;
            if (k) {
                while (m->n_open > k) md_close_top (r, o);
                md_close_top (r, o);
            }
            if (base > m->n_open) base = m->n_open;
            if (what == MD_EC && i < end && !md_called (r, a[i])) { o->glue = 1; md_word (r, o, a[i++], RF_R, 0); }
            what = MD_NO;
            break;
        }
        case MD_NS: if (o->any || !starts) o->glue = o->ns = 1; what = MD_NO; break;
        case MD_PF: if (i < end) md_word (r, o, a[i++], RF_R, 0); o->glue = 1; what = MD_NO; break;
        case MD_AP: o->glue = 1; md_word (r, o, "'", RF_R, 0); o->glue = 1; what = MD_NO; break;
        case MD_TA:
            if (o->any) o->glue = 1;
            md_word (r, o, "\t", RF_R, 0);
            o->glue = 1;
            what = MD_NO;
            break;
        case MD_UD: md_word (r, o, "currently under development.", RF_R, 0); what = MD_NO; break;
        case MD_BT: md_word (r, o, "is currently in beta test.", RF_R, 0); what = MD_NO; break;
        case MD_FR: what = MD_NO; break;
        default:
            if (!pair) break;
            while (i < end && md_opens (a[i])) md_mark (r, o, a[i++]);
            {
                int mail = what == MD_AQ && ((i < end && md_called (r, a[i]) == MD_MT) || m->authors == 1) && m->authors;
                md_word (r, o, mail ? "<" : pair[0], RF_R, 0);
                o->glue = 1;
                md_push_open (m, what, mail ? ">" : pair[1]);
                if (what == MD_OP && md_section_name (m)) m->keep = 1;
            }
            what = MD_NO;
            break;
        }

        /* Its words, up to the next macro. */
        int font = md_font_of (what);
        int fixed = what == MD_FA && md_section_name (m);
        for (; i < end; i++) {
            next = md_called (r, a[i]);
            if (next) { i++; break; }
            if (what == MD_FA && m->args >= 0) {
                if (m->args++) { o->glue = 1; md_word (r, o, ",", RF_R, 0); }
                md_word (r, o, a[i], RF_I, fixed);
                given = 1;
                continue;
            }
            if (what == MD_SX) { md_word (r, o, a[i], -1, 0); given = 1; continue; }
            if (!given && (md_closes (a[i]) || !strcmp (a[i], "|"))) {
                if (what == MD_AR) { md_word (r, o, "file\\~...", RF_I, 0); given = 1; }
                else if (what == MD_FL) { md_word (r, o, "\\-", RF_B, 0); given = 1; }
            }
            if (what == MD_NO && md_opens (a[i]) && 0) continue;
            if (md_mark (r, o, a[i])) continue;
            given = 1;
            if (what == MD_FL) {
                struct rf_text s = { NULL, 0, 0 };
                rf_puts (&s, "\\-");
                rf_puts (&s, a[i]);
                md_word (r, o, s.s, RF_B, 0);
                free (s.s);
            } else md_word (r, o, a[i], what == MD_NO ? RF_R : font, fixed);
        }
        if (!given && (last || next || i >= end)) {
            if (what == MD_AR) md_word (r, o, "file\\~...", RF_I, 0);
            else if (what == MD_PA || what == MD_MT) md_word (r, o, "\\[ti]", RF_I, 0);
            else if (what == MD_FL) { md_word (r, o, "\\-", RF_B, 0); if (next) o->glue = 1; }
        }
        what = next;
    }
    while (m->n_open > base && m->open[m->n_open - 1].what < MD_OO) md_close_top (r, o);
    /* .Xo holds only a tag open. */
    if (!m->tag && m->n_open > base && m->open[m->n_open - 1].what == MD_XO) {
        m->n_open--;
        while (m->n_open > base && m->open[m->n_open - 1].what < MD_OO) md_close_top (r, o);
        md_push_open (m, MD_XO, "");
    }
    /* One of an earlier line, whose end was inside of something that is closed now. */
    while (m->n_open && m->open[m->n_open - 1].what < MD_OO) md_close_top (r, o);
    for (; i < n; i++) if (!md_mark (r, o, a[i])) md_word (r, o, a[i], RF_R, 0);
}

/* ---- lists and displays ------------------------------------------------------------------ */

/* A width or offset as it is given: a number, a word for one, or a text as wide. */
static int
md_measure (struct roff *r, const char *s, int offset)
{
    if (*s == '.' && isupper ((unsigned char) s[1])) {
        /* A line of macros, as wide as it comes out. */
        struct mdoc_state *m = r->mdoc;
        struct md_out o;
        char *copy = rf_dup (s + 1), *a[32], *save = NULL;
        int n = 0, part = m->part;
        for (char *w = strtok_r (copy, " ", &save); w && n < 32; w = strtok_r (NULL, " ", &save)) a[n++] = w;
        memset (&o, 0, sizeof o);
        rf_puts (&o.t, "");
        m->part = MP_OTHER;
        int what = n ? md_called (r, a[0]) : 0;
        md_line (r, &o, what, a + (what != 0), n - (what != 0));
        m->part = part;
        int w = rf_string_width (r, o.t.s);
        free (o.t.s);
        free (copy);
        return w;
    }
    static const struct { const char *name; int n; } widths[] = {
        { "Ds", 6 }, { "Fl", 10 }, { "Ar", 12 }, { "Cm", 10 }, { "Dl", 6 }, { "Dv", 12 }, { "Em", 10 }, { "Er", 17 }, { "Ev", 15 },
        { "Fa", 12 }, { "Fn", 16 }, { "Ic", 10 }, { "Li", 16 }, { "Nm", 10 }, { "Op", 14 }, { "Ql", 16 }, { "Pa", 32 }, { "Pf", 12 },
        { "Sx", 16 }, { "Sy", 6 }, { "Tn", 10 }, { "Va", 12 }, { "Vt", 12 }, { "Xr", 10 }, { "Ad", 12 }, { "An", 12 },
    };
    int v;
    char *end;
    if (!strcmp (s, "indent")) return MD_STEP;
    if (!strcmp (s, "indent-two")) return 2 * MD_STEP;
    if (offset && !strcmp (s, "left")) return 0;
    if (offset && !strcmp (s, "center")) return rf_even ((r->env->length - r->env->indent) / 4, RF_EM);
    if (offset && !strcmp (s, "right")) return rf_even ((r->env->length - r->env->indent) / 2, RF_EM);
    end = (char *) s;
    while (isdigit ((unsigned char) *end) || *end == '.') end++;
    if (end != s && (!*end || (!end[1] && strchr ("icpPmnuvM", *end)))) {
        /* A number alone is one of units. */
        if (rf_number_of (r, s, 'u', &v)) return rf_even (v, RF_EM);
    }
    for (size_t i = 0; i < sizeof widths / sizeof *widths; i++) if (!strcmp (widths[i].name, s)) return widths[i].n * RF_EM;
    return rf_string_width (r, s);
}

static struct md_block *
md_block_push (struct roff *r, int display)
{
    struct mdoc_state *m = r->mdoc;
    struct rf_env *e = r->env;
    if (m->n_block >= MD_DEEP) return NULL;
    struct md_block *b = &m->block[m->n_block++];
    memset (b, 0, sizeof *b);
    b->display = display;
    b->indent = b->at = e->indent;
    b->fill = e->fill;
    b->adjust = e->adjust;
    b->font = e->font;
    b->tab_every = e->tab_every;
    b->n_tabs = e->n_tabs;
    memcpy (b->tabs, e->tabs, sizeof b->tabs);
    memcpy (b->tab_kind, e->tab_kind, sizeof b->tab_kind);
    b->first = 1;
    return b;
}

static void
md_block_pop (struct roff *r)
{
    struct mdoc_state *m = r->mdoc;
    struct rf_env *e = r->env;
    if (!m->n_block) return;
    struct md_block *b = &m->block[--m->n_block];
    e->indent = b->indent;
    e->fill = b->fill;
    e->adjust = b->adjust;
    e->font = e->last_font = b->font;
    e->tab_every = b->tab_every;
    e->n_tabs = b->n_tabs;
    memcpy (e->tabs, b->tabs, sizeof b->tabs);
    memcpy (e->tab_kind, b->tab_kind, sizeof b->tab_kind);
}

static void
md_list_begin (struct roff *r, char **a, int n)
{
    static const struct { const char *name; int kind, width; } kinds[] = {
        { "-tag", ML_TAG, 6 }, { "-bullet", ML_BULLET, 2 }, { "-dash", ML_DASH, 2 }, { "-hyphen", ML_DASH, 2 }, { "-enum", ML_ENUM, 3 },
        { "-item", ML_ITEM, 0 }, { "-inset", ML_INSET, 0 }, { "-diag", ML_DIAG, 0 }, { "-hang", ML_HANG, 6 },
        { "-ohang", ML_OHANG, 0 }, { "-column", ML_COLUMN, 0 },
    };
    struct mdoc_state *m = r->mdoc;
    int offset = 0, width = -1, columns[60], n_columns = 0;
    rf_break (r);
    struct md_block *b = md_block_push (r, 0);
    if (!b) return;
    b->kind = ML_ITEM;
    int standard = 0;
    for (int i = 0; i < n; i++) {
        int k = 0, known = 0;
        for (; k < (int) (sizeof kinds / sizeof *kinds); k++) if (!strcmp (kinds[k].name, a[i])) { b->kind = kinds[k].kind; standard = kinds[k].width; known = 1; }
        if (known) continue;
        if (!strcmp (a[i], "-compact")) b->compact = 1;
        else if (!strcmp (a[i], "-offset")) { if (i + 1 < n) offset = md_measure (r, a[++i], 1); }
        else if (!strcmp (a[i], "-width")) { if (i + 1 < n) width = md_measure (r, a[++i], 0); }
        else if (b->kind == ML_COLUMN && n_columns < 60) columns[n_columns++] = rf_string_width (r, a[i]);
    }
    b->no_width = width < 0;
    if (width < 0) width = standard * RF_EM;
    b->at = b->indent + offset;
    b->width = width;
    b->body = b->at;
    if (b->kind <= ML_ENUM || b->kind == ML_HANG) b->body += width + (b->kind == ML_HANG ? RF_EM * 2 : RF_EM * 2);
    if (b->kind == ML_COLUMN) {
        int between = (n_columns < 5 ? 4 : n_columns == 5 ? 3 : 1) * RF_EM, x = 0;
        r->env->n_tabs = 0;
        r->env->tab_every = 0;
        for (int i = 0; i < n_columns; i++) {
            x += columns[i] + between;
            r->env->tabs[i] = x;
            r->env->tab_kind[i] = 'L';
            r->env->n_tabs++;
        }
        b->body = b->at + x;
        if (!b->compact) rf_blank_rows (r, 1);
        r->no_space = 0;
    }
    (void) m;
}

/* The tag of an item is complete. */
static void
md_tag_done (struct roff *r)
{
    struct mdoc_state *m = r->mdoc;
    struct rf_env *e = r->env;
    struct md_block *b = &m->block[m->n_block - 1];
    m->tag = 0;
    e->joined = 0;
    e->length = m->length;
    e->fill = b->fill;
    while (e->line.n && e->line.at[e->line.n - 1].kind == RF_SPACE) e->line.n--;
    int w = rf_width (&e->line, 0, e->line.n);
    e->font = e->last_font = RF_R;
    if (b->kind == ML_INSET || b->kind == ML_DIAG) {
        if (!w) return;
        rf_freeze (e);
        rf_add (r, RF_MOVE, 1, b->kind == ML_DIAG ? 2 * RF_EM : RF_EM);
        e->joined = 2;
        return;
    }
    if (b->kind == ML_OHANG) { rf_break (r); return; }
    e->once = b->at;
    e->has_once = 1;
    if (w <= b->width) {
        rf_freeze (e);
        rf_add (r, RF_MOVE, 1, b->body - b->at - w);
        e->start = 0;
        e->joined = 2;
    } else if (b->kind >= ML_BULLET) {
        rf_freeze (e);
        rf_add (r, RF_MOVE, 1, RF_EM);
        e->joined = 2;
    } else {
        int fill = e->fill;
        e->fill = 1;
        e->indent = b->body;
        rf_break (r);
        e->fill = fill;
        e->adjust = b->adjust;
    }
    e->indent = b->body;
}

static void
md_item (struct roff *r, char **a, int n)
{
    struct mdoc_state *m = r->mdoc;
    struct rf_env *e = r->env;
    rf_break (r);
    if (!m->n_block) return;
    while (m->n_block > 1 && m->block[m->n_block - 1].display) md_block_pop (r);
    struct md_block *b = &m->block[m->n_block - 1];
    if (b->display) return;
    e->font = e->last_font = RF_R;
    e->fill = b->fill;
    e->adjust = b->adjust;
    m->n_open = 0;
    if (!b->compact && b->kind != ML_COLUMN) rf_blank_rows (r, 1);
    b->count++;
    e->indent = b->at;
    struct md_out o;
    memset (&o, 0, sizeof o);
    switch (b->kind) {
    case ML_COLUMN:
        e->indent = b->body;
        e->once = b->at;
        e->has_once = 1;
        e->adjust = b->adjust;
        rf_puts (&o.t, "");
        if (n) md_line (r, &o, md_called (r, a[0]), a + (md_called (r, a[0]) != 0), n - (md_called (r, a[0]) != 0));
        md_emit (r, &o);
        return;
    case ML_ITEM: return;
    case ML_BULLET: case ML_DASH: case ML_ENUM: {
        char mark[32];
        if (b->kind == ML_ENUM) snprintf (mark, sizeof mark, "%d.", b->count);
        else snprintf (mark, sizeof mark, "%s", b->kind == ML_BULLET ? "\\fB\\[bu]\\fR" : "\\fB\\-\\fR");
        m->length = e->length;
        e->length = 1 << 27;
        rf_text_string (r, mark);
        md_tag_done (r);
        return;
    }
    default: break;
    }
    m->tag = 1;
    m->length = e->length;
    e->length = 1 << 27;
    e->fill = 1;
    if (b->kind == ML_DIAG) e->font = RF_B;
    rf_puts (&o.t, "");
    int what = n ? md_called (r, a[0]) : 0;
    md_line (r, &o, what, a + (what != 0), n - (what != 0));
    md_emit (r, &o);
    if (!m->n_open) md_tag_done (r);
}

static void
md_display (struct roff *r, char **a, int n)
{
    struct rf_env *e = r->env;
    int kind = 'r', compact = 0, offset = 0;
    for (int i = 0; i < n; i++) {
        if (!strcmp (a[i], "-literal")) kind = 'l';
        else if (!strcmp (a[i], "-ragged")) kind = 'r';
        else if (!strcmp (a[i], "-filled")) kind = 'f';
        else if (!strcmp (a[i], "-unfilled")) kind = 'u';
        else if (!strcmp (a[i], "-centered")) kind = 'c';
        else if (!strcmp (a[i], "-compact")) compact = 1;
        else if (!strcmp (a[i], "-offset")) { if (i + 1 < n) offset = md_measure (r, a[++i], 1); }
        else if (!strcmp (a[i], "-file")) i++;
    }
    rf_break (r);
    if (!compact) rf_blank_rows (r, 1);
    struct md_block *b = md_block_push (r, 1);
    if (!b) return;
    e->indent += offset;
    b->body = b->at = e->indent;
    e->fill = kind != 'l' && kind != 'u';
    if (kind == 'r') e->adjust = 'l';
    else if (kind == 'f') e->adjust = 'b';
    else if (kind == 'c') { e->adjust = 'c'; }
    if (kind == 'l') { e->n_tabs = 0; e->tab_every = 8 * RF_EM; }
}

/* ---- references ------------------------------------------------------------------------------ */

static void
md_reference_done (struct roff *r)
{
    static const char order[] = "ATBIJRNVUPQCDO";
    struct mdoc_state *m = r->mdoc;
    struct md_out o;
    memset (&o, 0, sizeof o);
    o.loose = 1;
    rf_puts (&o.t, "");
    int any = 0, authors = 0, seen = 0, article = 0;
    for (int i = 0; i < m->n_ref; i++) article |= m->ref[i].kind == 'J' || m->ref[i].kind == 'B';
    for (int i = 0; i < m->n_ref; i++) authors += m->ref[i].kind == 'A';
    for (const char *k = order; *k; k++)
        for (int i = 0; i < m->n_ref; i++) {
            if (m->ref[i].kind != *k) continue;
            const char *s = m->ref[i].text;
            if (*k == 'A' && seen++) {
                if (authors > 2) { o.glue = 1; md_word (r, &o, ",", RF_R, 0); }
                if (seen == authors) md_word (r, &o, "and", RF_R, 0);
            } else if (any) { o.glue = 1; md_word (r, &o, ",", RF_R, 0); }
            any = 1;
            int title = *k == 'T' && article;
            if (title) { md_word (r, &o, "\\[lq]", RF_R, 0); o.glue = 1; }
            md_word (r, &o, s, *k == 'B' || (*k == 'T' && !article) || *k == 'I' || *k == 'J' ? RF_I : RF_R, 0);
            if (title) { o.glue = 1; md_word (r, &o, "\\[rq]", RF_R, 0); }
        }
    if (any) { o.glue = 1; md_word (r, &o, ".", RF_R, 0); md_emit (r, &o); } else free (o.t.s);
    for (int i = 0; i < m->n_ref; i++) free (m->ref[i].text);
    m->n_ref = 0;
    m->reference = 0;
}

static char *
md_joined (char **a, int n)
{
    struct rf_text t = { NULL, 0, 0 };
    rf_put (&t, "", 0);
    for (int i = 0; i < n; i++) {
        if (i && !md_closes (a[i])) rf_puts (&t, " ");
        rf_puts (&t, a[i]);
    }
    return t.s;
}

/* ---- the macros -------------------------------------------------------------------------------- */

static void
md_heading (struct roff *r, char **a, int n, int sub)
{
    static const struct { const char *name; int part; } parts[] = { { "NAME", MP_NAME }, { "SYNOPSIS", MP_SYNOPSIS },
        { "SEE ALSO", MP_SEE }, { "AUTHORS", MP_AUTHORS }, { "LIBRARY", MP_LIBRARY } };
    struct mdoc_state *m = r->mdoc;
    struct rf_env *e = r->env;
    rf_break (r);
    if (!sub) {
        while (m->n_block) md_block_pop (r);
        char *name = md_joined (a, n);
        m->part = MP_OTHER;
        for (size_t i = 0; i < sizeof parts / sizeof *parts; i++) if (!strcmp (parts[i].name, name)) m->part = parts[i].part;
        free (name);
        m->n_open = 0;
        m->nosplit = 0;
        m->args = -1;
    }
    m->declared = 0;
    m->keep = 0;
    m->authors = 0;
    e->fill = 1;
    e->adjust = 'b';
    rf_blank_rows (r, 1);
    e->indent = sub ? 3 * RF_EM : 0;
    e->font = e->last_font = RF_B;
    struct md_out o;
    memset (&o, 0, sizeof o);
    o.loose = 1;
    rf_puts (&o.t, "");
    for (int i = 0; i < n; ) {
        int what = md_called (r, a[i]);
        if (!what) { if (!md_mark (r, &o, a[i])) md_word (r, &o, a[i], -1, 0); i++; continue; }
        md_line (r, &o, what, a + i + 1, n - i - 1);
        break;
    }
    int part = m->part;
    m->part = MP_OTHER;
    md_emit (r, &o);
    m->part = part;
    rf_break (r);
    e->font = e->last_font = RF_R;
    e->indent = MD_INDENT;
    r->no_space = 1;
}

static void
md_text_of (struct roff *r, const char *s)
{
    struct md_out o;
    memset (&o, 0, sizeof o);
    rf_puts (&o.t, "");
    md_word (r, &o, s, -1, 0);
    md_emit (r, &o);
}

/* .Ex and .Rv with -std. */
static void
md_standard_text (struct roff *r, char **a, int n, int rv)
{
    struct mdoc_state *m = r->mdoc;
    struct rf_text t = { NULL, 0, 0 };
    if (!n || strcmp (a[0], "-std")) return;
    a++, n--;
    rf_puts (&t, "\\&The ");
    int many = n > 1;
    if (!n) { rf_puts (&t, "\\fB"); rf_puts (&t, m->name ? m->name : ""); rf_puts (&t, rv ? "\\fR()" : "\\fR"); }
    for (int i = 0; i < n; i++) {
        if (i) rf_puts (&t, n > 2 ? i == n - 1 ? ", and " : ", " : " and ");
        rf_puts (&t, "\\fB"); rf_puts (&t, a[i]); rf_puts (&t, rv ? "\\fR()" : "\\fR");
    }
    if (rv) {
        rf_puts (&t, many ? " functions return " : " function returns ");
        rf_puts (&t, "the value\\~0 if successful; otherwise the value\\~\\-1 is returned and the global variable "
                     "\\fIerrno\\fR is set to indicate the error.");
    } else {
        rf_puts (&t, many ? " utilities exit " : " utility exits ");
        rf_puts (&t, "0 on success, and\\~>0 if an error occurs.");
    }
    rf_break (r);
    struct md_out o = { .t = t, .any = 1 };
    md_emit (r, &o);
}

static void
md_act (struct roff *r, const struct rf_def *def)
{
    struct mdoc_state *m = r->mdoc;
    struct rf_env *e = r->env;
    int n, what = def->arg;
    char **a = rf_args (r, &n);
    struct md_out o;
    if (what > MD_CALLED && what != MD_REF) switch (what) {
    case MD_DD:
        md_begin (r);
        free (m->date);
        m->date = md_joined (a, n);
        if (!strncmp (m->date, "$Mdocdate: ", 11)) {
            char *end = strstr (m->date + 11, " $");
            if (end) *end = '\0';
            memmove (m->date, m->date + 11, strlen (m->date + 11) + 1);
            /* Month day year, without the comma. */
            char *year = strrchr (m->date, ' ');
            if (year && year > m->date && year[-1] != ',') {
                struct rf_text t = { NULL, 0, 0 };
                rf_put (&t, m->date, (size_t) (year - m->date));
                rf_puts (&t, ",");
                rf_puts (&t, year);
                free (m->date);
                m->date = t.s;
            }
        }
        break;
    case MD_DT:
        md_begin (r);
        free (m->title); free (m->section); free (m->arch);
        m->title = rf_dup (n > 0 ? a[0] : "");
        m->section = rf_dup (n > 1 ? a[1] : "");
        m->arch = rf_dup (n > 2 ? a[2] : "");
        break;
    case MD_OS:
        md_begin (r);
        free (m->os);
        m->os = n ? md_joined (a, n) : rf_dup ("Debian");
        break;
    case MD_SH: md_heading (r, a, n, 0); break;
    case MD_SS: md_heading (r, a, n, 1); break;
    case MD_PP: {
        int joined = m->tag;
        if (joined) md_tag_done (r);
        rf_break (r);
        rf_blank_rows (r, 1);
        m->declared = 0;
        break;
    }
    case MD_ND:
        memset (&o, 0, sizeof o);
        rf_puts (&o.t, "");
        md_word (r, &o, "\\[em]", RF_R, 0);
        for (int i = 0; i < n; ) {
            int in = md_called (r, a[i]);
            if (in) { md_line (r, &o, in, a + i + 1, n - i - 1); break; }
            if (!md_mark (r, &o, a[i])) md_word (r, &o, a[i], RF_R, 0);
            i++;
        }
        md_emit (r, &o);
        break;
    case MD_BL: md_list_begin (r, a, n); break;
    case MD_EL: case MD_ED: {
        rf_break (r);
        int k = m->n_block;
        while (k > 0 && m->block[k - 1].display != (what == MD_ED)) k--;
        if (k) while (m->n_block >= k) md_block_pop (r);
        e->has_once = 0;
        break;
    }
    case MD_IT: md_item (r, a, n); break;
    case MD_BD: md_display (r, a, n); break;
    case MD_DL: case MD_D1: {
        rf_break (r);
        int indent = e->indent, fill = e->fill;
        e->indent += MD_STEP;
        memset (&o, 0, sizeof o);
        rf_puts (&o.t, "");
        int in = n ? md_called (r, a[0]) : 0, font = e->font;
        if (what == MD_DL) { e->font = RF_B; o.plain = 1; }
        md_line (r, &o, in, a + (in != 0), n - (in != 0));
        md_emit (r, &o);
        rf_break (r);
        e->font = e->last_font = font;
        e->indent = indent;
        e->fill = fill;
        break;
    }
    case MD_BF: {
        if (m->n_bf < 8) m->bf_font[m->n_bf++] = e->font;
        const char *f = n ? a[0] : "";
        e->font = !strcmp (f, "-emphasis") || !strcmp (f, "Em") ? RF_I : !strcmp (f, "-symbolic") || !strcmp (f, "Sy") ? RF_B : RF_R;
        break;
    }
    case MD_EF: e->font = e->last_font = m->n_bf ? m->bf_font[--m->n_bf] : RF_R; break;
    case MD_BK: m->keep = 1; break;
    case MD_EK: m->keep = 0; break;
    case MD_SM: {
        int off = n ? !strcmp (a[0], "off") : !m->closed_up;
        if (m->closed_up && !off && e->joined == 1) e->joined = 0;
        m->closed_up = off;
        break;
    }
    case MD_FD: {
        if (md_section_name (m)) md_declare (r, MD_FD);
        char *s = md_joined (a, n);
        struct rf_text t = { NULL, 0, 0 };
        rf_puts (&t, "\\&\\fB"); rf_puts (&t, s); rf_puts (&t, "\\fR");
        free (s);
        struct md_out fd = { .t = t, .any = 1 };
        md_emit (r, &fd);
        if (md_section_name (m)) rf_break (r);
        break;
    }
    case MD_EX: md_standard_text (r, a, n, 0); break;
    case MD_RV: md_standard_text (r, a, n, 1); break;
    case MD_RS:
        if (m->part == MP_SEE) { rf_break (r); rf_blank_rows (r, 1); }
        m->reference = 1;
        break;
    case MD_RE: md_reference_done (r); break;
    default: break;
    }
    else if (what == MD_REF) {
        /* The name of the macro says which part it is; rf_args has read past it. */
    } else {
        int synopsis = md_section_name (m) && !m->tag, after = 0, indent = e->indent;
        memset (&o, 0, sizeof o);
        rf_puts (&o.t, "");
        if (synopsis && what == MD_NM) {
            rf_break (r);
            /* The first name says how far the lines behind any of them go in. */
            const char *name = m->name ? m->name : n && !md_called (r, a[0]) ? a[0] : "";
            e->indent = MD_INDENT + rf_string_width (r, name) + RF_EM;
            e->once = MD_INDENT;
            e->has_once = 1;
        } else if (synopsis && (what == MD_FT || what == MD_VT || what == MD_FN || what == MD_FO || what == MD_IN)) {
            if (what != MD_IN || m->declared) md_declare (r, what == MD_FO ? MD_FN : what);
            m->declared = what == MD_FO ? MD_FN : what;
            after = what != MD_FO;
            if (what == MD_FN || what == MD_FO) { m->fo_indent = indent; e->indent = MD_INDENT + 4 * RF_EM; e->once = MD_INDENT; e->has_once = 1; }
        } else if (what == MD_AN) {
            if (n && (!strcmp (a[0], "-nosplit") || !strcmp (a[0], "-split"))) {
                m->nosplit = a[0][1] == 'n';
                free (o.t.s);
                rf_args_free (a, n);
                return;
            }
            if (m->part == MP_AUTHORS && !m->nosplit && m->authors) rf_break (r);
            m->authors = 1;
        } else if (what == MD_LB && m->part == MP_LIBRARY) after = 1;
        int keep = m->keep;
        md_line (r, &o, what, a, n);
        m->keep = keep;
        md_emit (r, &o);
        if (m->tag && !m->n_open) md_tag_done (r);
        if (what == MD_FC && synopsis) after = 1;
        if (after) {
            rf_break (r);
            if (what == MD_FN || what == MD_FC) e->indent = what == MD_FC ? m->fo_indent : indent;
        }
        if (m->part != MP_AUTHORS) m->authors = 0;
    }
    rf_args_free (a, n);
}

/* .%A and its like, by name. */
static void
md_ref (struct roff *r, const struct rf_def *def)
{
    struct mdoc_state *m = r->mdoc;
    int n;
    char **a = rf_args (r, &n);
    if (m->reference && m->n_ref < 64) {
        m->ref[m->n_ref].kind = (char) def->arg;
        m->ref[m->n_ref++].text = md_joined (a, n);
    } else { char *s = md_joined (a, n); md_text_of (r, s); free (s); }
    rf_args_free (a, n);
}

/* The page is one of mdoc: its macros take the place of those of man. */
static void
md_start (struct roff *r, const struct rf_def *def)
{
    struct mdoc_state *m = r->mdoc;
    static const char *const strings[][2] = { { "Ba", "|" }, { "Ne", "\\[!=]" }, { "Ge", "\\[>=]" }, { "Le", "\\[<=]" }, { "Gt", ">" },
        { "Lt", "<" }, { "Pm", "\\[+-]" }, { "If", "\\[if]" }, { "Pi", "\\[*p]" }, { "Na", "NaN" }, { "Am", "&" }, { "Lq", "\\[lq]" },
        { "Rq", "\\[rq]" }, { "Aa", "\\[aa]" }, { "Ga", "\\[ga]" }, { "q", "\\[dq]" }, { "lp", "(" }, { "rp", ")" },
        { "<=", "\\[<=]" }, { ">=", "\\[>=]" }, { "Px", "POSIX" }, { "Ai", "ANSI" } };
    m->args = -1;
    for (size_t i = 0; i < sizeof md_names / sizeof *md_names; i++)
        if (md_names[i].what == MD_REF) rf_command (r, md_names[i].name, md_ref, md_names[i].name[1]);
        else rf_command (r, md_names[i].name, md_act, md_names[i].what);
    for (size_t i = 0; i < sizeof strings / sizeof *strings; i++) rf_define (r, strings[i][0], strings[i][1], strlen (strings[i][1]));
    r->env->hy = 4;
    r->tab_blanks = 1;
    struct rf_def now = *def;
    now.act = md_act;
    md_act (r, &now);
}

static void
md_setup (struct roff *r, struct mdoc_state *m)
{
    r->mdoc = m;
    rf_command (r, "Dd", md_start, MD_DD);
    rf_command (r, "Dt", md_start, MD_DT);
}

#endif
