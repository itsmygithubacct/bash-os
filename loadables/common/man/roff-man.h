/* SPDX-License-Identifier: MIT */
/* roff-man.h — the macros of man(7) for roff.h, as groff_man(7) describes them.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#ifndef BASH_OS_ROFF_MAN_H
#define BASH_OS_ROFF_MAN_H

#include "man/roff.h"

#define MN_INDENT (7 * RF_EM)
#define MN_DEEP 64

struct man_state {
    char *title, *section, *date, *source, *manual;
    int margin;                 /* where paragraphs begin */
    int tag;                    /* how far the last .TP or .IP went in */
    int gap;                    /* rows between paragraphs, .PD */
    int below;                  /* where text goes when the margin is negative */
    char brackets[2][16];       /* around an address */
    struct { int margin, tag; } up[MN_DEEP];
    int n_up;
    int length, fill;           /* put aside while a tag is read */
    int was_fill, was_font;     /* before .EX */
    int in_example;
    char *link;                 /* .UR, .MT */
    struct rf_env *link_env, *link_was;         /* its text is set by itself */
    struct rf_line link_cells;
    int synopsis;               /* .SY: the indentation before */
    int in_synopsis, synopsis_adjust;
};

enum {
    MN_TH, MN_SH, MN_SS, MN_PP, MN_TP, MN_TQ, MN_IP, MN_HP, MN_RS, MN_RE, MN_EX, MN_EE, MN_UR, MN_UE, MN_MR, MN_SY,
    MN_YS, MN_OP, MN_PD, MN_DT, MN_B, MN_I, MN_SM, MN_SB, MN_AT, MN_UC, MN_TWO, MN_URL, MN_MTO, MN_LINKSTYLE,
};

/* The margin counts exactly, what is set there does not. */
static int
mn_at (const struct man_state *m, int more)
{
    return (m->margin < 0 ? m->below : rf_even (m->margin, RF_EM)) + more;
}

/* The page may say in AD what .TH and tags go back to. */
static int
mn_adjust (struct roff *r)
{
    const struct rf_def *def = rf_lookup (r, "AD");
    return def && def->text && strchr ("lcr", *def->text) && *def->text ? *def->text : 'b';
}

/* Give TEXT back to be read as a line. */
static void
mn_line (struct roff *r, struct rf_text *t)
{
    rf_puts (t, "\n");
    rf_push (r, t->s, t->n);
}

static struct rf_text
mn_begin (void)
{
    struct rf_text t = { NULL, 0, 0 };
    rf_puts (&t, "\\&");
    return t;
}

static void
mn_reset (struct roff *r)
{
    r->env->font = r->env->last_font = RF_R;
}

/* How many characters the first N bytes show. */
static int
mn_seen (const char *text, size_t n)
{
    int seen = 0;
    for (size_t i = 0; i < n && text[i]; ) {
        if (text[i] == '\\' && text[i + 1]) { seen += text[i + 1] != '&'; i += 2; continue; }
        seen++;
        for (i++; ((unsigned char) text[i] & 0xC0) == 0x80; ) i++;
    }
    return seen;
}

/* TEXT cut in the middle to what fits beside the MIDDLE one, with the section. */
static void
mn_name (struct roff *r, struct rf_text *t, const char *text, const char *section, const char *middle)
{
    int m = rf_string_width (r, middle), room = (r->env->title_length - m - RF_EM) / 2 / RF_EM;
    /* An escaped character counts as one. */
    size_t n = 0, bytes = strlen (text), *at = xmalloc ((bytes + 1) * sizeof *at);
    int plain = 1, empty = 0;
    for (size_t i = 0; i < bytes; ) {
        empty += text[i] == '\\' && text[i + 1] == '&';
        at[n++] = i;
        if (text[i] == '\\') { if (!text[i + 1] || strchr ("([f*sh", text[i + 1])) plain = 0; i += text[i + 1] ? 2 : 1; }
        else for (i++; ((unsigned char) text[i] & 0xC0) == 0x80; ) i++;
    }
    at[n] = bytes;
    room -= rf_string_width (r, section) / RF_EM + 2;
    if (room < 0) room = 0;
    rf_puts (t, "\\fI");
    if (!plain || n - (size_t) empty <= (size_t) room || n < 4) rf_puts (t, text);
    else {
        size_t half = n / 2, d = 0;
        while (half - d > 2 && half + d < n - 1 && mn_seen (text, at[half - d]) + mn_seen (text + at[half + d], bytes) + 3 > room) d++;
        rf_put (t, text, at[half - d]);
        rf_puts (t, "...");
        rf_puts (t, text + at[half + d]);
    }
    free (at);
    rf_puts (t, "\\fR(");
    rf_puts (t, section);
    rf_puts (t, ")");
}

/* TEXT, cut at its end to what fits beside MIDDLE. */
static void
mn_side (struct roff *r, struct rf_text *t, const char *text, const char *middle)
{
    int room = (r->env->title_length - rf_string_width (r, middle)) / 2 / RF_EM;
    if (rf_string_width (r, text) / RF_EM <= room || room < 4 || strchr (text, '\\')) { rf_puts (t, text); return; }
    size_t n = 0;
    for (int seen = 0; text[n]; n++) if (((unsigned char) text[n] & 0xC0) != 0x80 && seen++ == room - 3) break;
    rf_put (t, text, n);
    rf_puts (t, "...");
}

static void
mn_footer (struct roff *r)
{
    struct man_state *m = r->man;
    if (!m || !m->title) return;
    rf_break (r);
    struct rf_text t = { NULL, 0, 0 }, side = { NULL, 0, 0 };
    mn_reset (r);
    mn_name (r, &t, m->title, m->section, m->manual);
    mn_side (r, &side, m->source, m->date);
    r->no_space = 0;
    rf_blank_rows (r, 1);
    rf_title (r, side.s, m->date, t.s, r->env->title_length);
    free (side.s);
    free (t.s);
}

static void
mn_forget (struct man_state *m)
{
    free (m->title); free (m->section); free (m->date); free (m->source); free (m->manual);
    m->title = m->section = m->date = m->source = m->manual = NULL;
}

static const char *
mn_manual_of (const char *section)
{
    static const char *const names[] = { "General Commands Manual", "System Calls Manual", "Library Functions Manual",
        "Kernel Interfaces Manual", "File Formats Manual", "Games Manual", "Miscellaneous Information Manual",
        "System Manager's Manual", "Kernel Developer's Manual" };
    return *section >= '1' && *section <= '9' && !section[1] ? names[*section - '1'] : "";
}

static void mn_act (struct roff *r, const struct rf_def *def);

static void
mn_th (struct roff *r, char **a, int n)
{
    struct man_state *m = r->man;
    if (m->title) { mn_footer (r); r->no_space = 0; rf_blank_rows (r, 1); }
    mn_forget (m);
    m->title = rf_dup (n > 0 ? a[0] : "");
    m->section = rf_dup (n > 1 ? a[1] : "");
    m->date = rf_dup (n > 2 ? a[2] : "");
    m->source = rf_dup (n > 3 ? a[3] : "");
    m->manual = rf_dup (n > 4 ? a[4] : mn_manual_of (m->section));
    r->env->last_adjust = 'b';
    r->env->adjust = mn_adjust (r);
    rf_command (r, "EX", mn_act, MN_EX);
    rf_command (r, "EE", mn_act, MN_EE);
    r->env->hy = 4;
    r->env->fill = 1;
    m->margin = MN_INDENT;
    m->tag = MN_INDENT;
    m->gap = 1;
    m->n_up = 0;
    r->env->indent = 0;
    struct rf_text t = { NULL, 0, 0 };
    mn_name (r, &t, m->title, m->section, m->manual);
    rf_title (r, t.s, m->manual, t.s, r->env->title_length);
    free (t.s);
    r->no_space = 0;
    rf_blank_rows (r, 1);
    r->no_space = 1;
}

/* The end of a tag's line, or what .IP was given. */
static void
mn_tag_done (struct roff *r)
{
    struct man_state *m = r->man;
    struct rf_env *e = r->env;
    e->length = m->length;
    e->fill = m->fill;
    while (e->line.n && e->line.at[e->line.n - 1].kind == RF_SPACE) e->line.n--;
    int before = e->has_once ? e->once - mn_at (m, 0) : 0, w = rf_width (&e->line, 0, e->line.n) + before;
    int fits = w + RF_EM <= m->tag;
    if (fits) rf_freeze (e);
    if (fits) {
        rf_add (r, RF_MOVE, 1, m->tag - w);
        e->once = mn_at (m, 0) + before;
        e->has_once = 1;
        e->start = 0;
        e->joined = 2;
    } else {
        int fill = e->fill;
        e->fill = 1;
        e->adjust = 'l';
        rf_break (r);
        e->fill = fill;
    }
    e->adjust = mn_adjust (r);
    e->indent = mn_at (m, m->tag);
}

static void
mn_tag_begin (struct roff *r)
{
    struct man_state *m = r->man;
    struct rf_env *e = r->env;
    e->indent = mn_at (m, 0);
    m->length = e->length;
    m->fill = e->fill;
    e->length = 1 << 27;
    e->fill = 1;
}

static void
mn_gap (struct roff *r)
{
    struct man_state *m = r->man;
    if (r->trap == mn_tag_done) { r->trap = NULL; r->env->length = m->length; r->env->fill = m->fill; }
    rf_break (r);
    rf_blank_rows (r, m->gap);
}

static void
mn_heading_done (struct roff *r)
{
    struct man_state *m = r->man;
    /* What is slanted in a heading is bold as well. */
    for (size_t i = 0; i < r->env->line.n; i++) if (r->env->line.at[i].font == RF_I) r->env->line.at[i].font = RF_BI;
    rf_break (r);
    r->env->indent = mn_at (m, 0);
    r->env->length = m->length;
    r->env->fill = 1;
    mn_reset (r);
    r->no_space = 1;
}

static void
mn_heading (struct roff *r, char **a, int n, int indent)
{
    struct man_state *m = r->man;
    /* A tag that never got its line. */
    if (r->trap) { r->trap = NULL; r->env->length = m->length; }
    rf_break (r);
    m->margin = MN_INDENT;
    m->tag = MN_INDENT;
    m->n_up = 0;
    mn_reset (r);
    r->env->fill = 1;
    rf_blank_rows (r, m->gap);
    r->env->indent = m->margin;
    r->env->once = indent;
    r->env->has_once = 1;
    r->env->font = r->env->last_font = RF_B;
    m->length = r->env->length;
    if (!n) { r->trap = mn_heading_done; r->trap_lines = 1; return; }
    for (int i = 0; i < n; i++) {
        if (i) rf_add (r, RF_SPACE, 0, RF_EM)->brk = 1;
        rf_text_string (r, a[i]);
    }
    mn_heading_done (r);
}

static void
mn_one_font_done (struct roff *r)
{
    mn_reset (r);
}

/* .UE and .ME: text there was, or the address stands for itself. */
static void
mn_link_end (struct roff *r, char **a, int n)
{
    struct man_state *m = r->man;
    struct rf_text t = { NULL, 0, 0 };
    if (!m->link) return;
    struct rf_line text = { NULL, 0, 0 };
    if (m->link_env) {
        rf_break (r);
        text = m->link_cells;
        int font = r->env->font, last = r->env->last_font;
        r->env = m->link_was;
        r->env->from_right = m->link_env->from_right;
        r->env->font = font;
        r->env->last_font = last;
        free (m->link_env->line.at);
        free (m->link_env);
        m->link_env = NULL;
        memset (&m->link_cells, 0, sizeof m->link_cells);
    }
    struct rf_env *e = r->env;
    if (!e->joined && e->line.n && e->fill && e->line.at[e->line.n - 1].kind != RF_SPACE)
        rf_add (r, RF_SPACE, 0, RF_EM * (e->space + (rf_sentence_end (&e->line) ? e->sentence : 0)) / 12)->brk = 1;
    for (size_t i = 0; i < text.n; i++) *rf_add (r, 0, 0, 0) = text.at[i];
    rf_puts (&t, "\\&");
    if (!text.n) rf_puts (&t, m->link);
    free (text.at);
    if (n) rf_puts (&t, a[0]);
    free (m->link);
    m->link = NULL;
    /* What is given goes on with the word before. */
    r->env->joined = 1;
    mn_line (r, &t);
}

/* .URL and .MTO, of the macros for the web: the address, or a name and it. */
static void
mn_address (struct roff *r, char **a, int n, int mail)
{
    struct man_state *m = r->man;
    struct rf_text t = { NULL, 0, 0 };
    if (!n) return;
    rf_puts (&t, "\\&");
    if (n > 1 && *a[1]) { rf_puts (&t, a[1]); rf_puts (&t, " "); }
    int bare = mail && !(n > 1 && *a[1]);
    if (mail) rf_puts (&t, "\\%");
    if (!bare) rf_puts (&t, m->brackets[0]);
    if (!mail) rf_puts (&t, "\\%");
    for (const char *p = a[0]; *p; p++) { rf_put (&t, p, 1); if (*p == '/' && p[1] != '/' && !mail) rf_puts (&t, "\\:"); }
    if (!bare) rf_puts (&t, m->brackets[1]);
    if (n > 2) rf_puts (&t, a[2]);
    /* Lines are not stretched while it is set. */
    int adjust = r->env->adjust;
    char back[32];
    snprintf (back, sizeof back, "\n.ad %c\n", adjust);
    r->env->adjust = 'l';
    rf_puts (&t, back);
    rf_push (r, t.s, t.n);
}

static void
mn_act (struct roff *r, const struct rf_def *def)
{
    struct man_state *m = r->man;
    struct rf_env *e;
    int n, v;
    int what = def->arg & 255;
    char **a = rf_args (r, &n);
    e = r->env;
    int indent = e->indent;
    struct rf_text t;
    switch (what) {
    case MN_TH: mn_th (r, a, n); break;
    case MN_SH: mn_heading (r, a, n, 0); break;
    case MN_SS: mn_heading (r, a, n, 3 * RF_EM); break;
    case MN_PP:
        mn_gap (r);
        m->tag = MN_INDENT;
        e->indent = mn_at (m, 0);
        mn_reset (r);
        break;
    case MN_TP: case MN_TQ:
        if (r->trap == mn_tag_done) { r->trap = NULL; mn_tag_done (r); }
        if (what == MN_TP) { mn_gap (r); if (n && rf_number_of (r, a[0], 'n', &v)) m->tag = rf_even (v, RF_EM); }
        else rf_break (r);
        mn_reset (r);
        mn_tag_begin (r);
        r->trap = mn_tag_done;
        r->trap_lines = 1;
        break;
    case MN_IP:
        mn_gap (r);
        if (n > 1 && rf_number_of (r, a[1], 'n', &v)) m->tag = rf_even (v, RF_EM);
        mn_reset (r);
        if (n && *a[0]) {
            mn_tag_begin (r);
            rf_text_string (r, a[0]);
            mn_tag_done (r);
            mn_reset (r);
        } else e->indent = mn_at (m, m->tag);
        break;
    case MN_HP:
        r->no_space = 0;
        mn_gap (r);
        if (n && rf_number_of (r, a[0], 'n', &v)) m->tag = rf_even (v, RF_EM);
        mn_reset (r);
        e->indent = mn_at (m, m->tag);
        e->once = mn_at (m, 0);
        e->has_once = 1;
        break;
    case MN_RS:
        rf_break (r);
        v = m->tag;
        if (n) rf_number_of (r, a[0], 'n', &v);
        if (m->n_up < MN_DEEP) {
            m->up[m->n_up].margin = m->margin;
            m->up[m->n_up++].tag = m->tag;
        }
        m->margin += v;
        /* A number below 0 is one to subtract. */
        if (m->margin < 0) m->below = e->indent + m->margin > 0 ? rf_even (e->indent + m->margin, RF_EM) : 0;
        m->tag = MN_INDENT;
        e->indent = mn_at (m, 0);
        break;
    case MN_RE:
        rf_break (r);
        v = n && atoi (a[0]) > 0 ? atoi (a[0]) - 1 : m->n_up - 1;
        if (v >= 0 && v < m->n_up) {
            m->n_up = v;
            m->margin = m->up[v].margin;
            m->tag = m->up[v].tag;
        }
        e->indent = mn_at (m, 0);
        break;
    case MN_EX:
        rf_break (r);
        if (!m->in_example) { m->was_fill = e->fill; m->was_font = e->font; }
        m->in_example = 1;
        e->fill = 0;
        break;
    case MN_EE:
        rf_break (r);
        if (m->in_example) { e->fill = m->was_fill; e->font = m->was_font; }
        m->in_example = 0;
        break;
    case MN_UR:
        free (m->link);
        m->link = rf_dup (n ? a[0] : "");
        if (m->link_env) break;
        m->link_was = e;
        m->link_env = rf_env_copy (e);
        m->link_env->length = e->length - e->indent;
        m->link_env->indent = 0;
        m->link_env->adjust = 'b';
        m->link_env->fill = 1;
        m->link_env->center = m->link_env->right = 0;
        m->link_env->joined = 0;
        m->link_env->capture = &m->link_cells;
        r->env = m->link_env;
        break;
    case MN_UE: mn_link_end (r, a, n); break;
    case MN_URL: mn_address (r, a, n, 0); break;
    case MN_MTO: mn_address (r, a, n, 1); break;
    case MN_LINKSTYLE:
        if (n > 3) {
            snprintf (m->brackets[0], sizeof m->brackets[0], "%s", a[2]);
            snprintf (m->brackets[1], sizeof m->brackets[1], "%s", a[3]);
        }
        break;
    case MN_MR:
        t = mn_begin ();
        rf_puts (&t, "\\fI"); if (n) rf_puts (&t, a[0]);
        rf_puts (&t, "\\fR"); if (n > 1) { rf_puts (&t, "("); rf_puts (&t, a[1]); rf_puts (&t, ")"); }
        if (n > 2) rf_puts (&t, a[2]);
        mn_line (r, &t);
        break;
    case MN_SY: {
        rf_break (r);
        int again = m->in_synopsis;
        if (!m->in_synopsis) { rf_blank_rows (r, m->gap); m->synopsis = e->indent; }
        m->in_synopsis = 1;
        e->indent = m->synopsis;
        struct rf_text name = { NULL, 0, 0 };
        rf_puts (&name, "\\fB"); if (n) rf_puts (&name, a[0]);
        rf_puts (&name, "\\fR"); if (n > 1) rf_puts (&name, a[1]);
        e->once = e->indent;
        e->has_once = 1;
        if (!again) m->synopsis_adjust = e->adjust;
        e->adjust = 'l';
        rf_text_string (r, name.s);
        free (name.s);
        e->indent += rf_width (&e->line, 0, e->line.n) + (n > 1 && *a[1] ? 0 : RF_EM);
        if (n > 1 && *a[1]) rf_add (r, RF_MOVE, 1, 0);
        break;
    }
    case MN_YS:
        rf_break (r);
        e->indent = m->synopsis;
        e->adjust = m->synopsis_adjust;
        m->in_synopsis = 0;
        break;
    case MN_OP:
        t = mn_begin ();
        rf_puts (&t, "[\\fB"); if (n) rf_puts (&t, a[0]); rf_puts (&t, "\\fR");
        if (n > 1) { rf_puts (&t, "\\ \\fI"); rf_puts (&t, a[1]); rf_puts (&t, "\\fR"); }
        rf_puts (&t, "]");
        mn_line (r, &t);
        break;
    case MN_PD:
        m->gap = 1;
        if (n && rf_number_of (r, a[0], 'v', &v)) m->gap = v < 0 ? 0 : (v + RF_VEE / 2 - 1) / RF_VEE;
        break;
    case MN_B: case MN_I: case MN_SM: case MN_SB: {
        static const char *const fonts[] = { "\\fB", "\\fI", "", "\\fB" };
        const char *font = fonts[what - MN_B];
        if (!n) {
            if (*font) { e->font = font[2] == 'B' ? RF_B : RF_I; r->trap2 = mn_one_font_done; r->trap2_lines = 1; }
            break;
        }
        t = mn_begin ();
        rf_puts (&t, font);
        for (int i = 0; i < n; i++) { if (i) rf_puts (&t, " "); rf_puts (&t, a[i]); }
        if (*font) rf_puts (&t, "\\fR");
        mn_line (r, &t);
        break;
    }
    case MN_TWO:
        if (!n) break;
        t = mn_begin ();
        for (int i = 0; i < n; i++) {
            char font[4] = { '\\', 'f', (char) (def->arg >> (i % 2 ? 16 : 8) & 255), 0 };
            rf_puts (&t, font);
            if (i && font[2] == 'I') rf_puts (&t, "\\,");
            rf_puts (&t, a[i]);
        }
        rf_puts (&t, "\\fR");
        mn_line (r, &t);
        break;
    case MN_AT:
        free (m->source);
        m->source = rf_dup (!n || !strcmp (a[0], "3") ? "7th Edition" : !strcmp (a[0], "4") ? "System III"
                            : strcmp (a[0], "5") ? "7th Edition" : n > 1 ? "System V Release 2" : "System V");
        break;
    case MN_UC:
        free (m->source);
        m->source = rf_dup (!n || !strcmp (a[0], "3") ? "3rd Berkeley Distribution" : !strcmp (a[0], "4")
                            ? "4th Berkeley Distribution" : !strcmp (a[0], "5") ? "4.2 Berkeley Distribution"
                            : !strcmp (a[0], "6") ? "4.3 Berkeley Distribution" : !strcmp (a[0], "7")
                            ? "4.4 Berkeley Distribution" : "3rd Berkeley Distribution");
        break;
    default: break;
    }
    rf_args_free (a, n);
    rf_set (r, "an-margin", m->margin);
    rf_set (r, "an-prevailing-indent", m->tag);
    if (r->env == e && (what == MN_PP || what == MN_HP || what == MN_RS || what == MN_RE)) rf_set (r, " in", indent);
    else if (what == MN_TP || what == MN_IP || what == MN_SH || what == MN_SS) rf_set (r, " in", what > MN_SS ? 0 : e->indent);
}

static void
mn_web (struct roff *r)
{
    /* Two names for one thing stay that: the later one, for both. */
    struct rf_def *url = rf_lookup (r, "URL");
    int same = url && url == rf_lookup (r, "MTO");
    rf_command (r, "URL", mn_act, same ? MN_MTO : MN_URL);
    rf_command (r, "MTO", mn_act, MN_MTO);
    rf_command (r, "LINKSTYLE", mn_act, MN_LINKSTYLE);
}

static void
mn_setup (struct roff *r, struct man_state *m)
{
    static const struct { const char *name; int what; } names[] = {
        { "TH", MN_TH }, { "SH", MN_SH }, { "SS", MN_SS }, { "PP", MN_PP }, { "LP", MN_PP }, { "P", MN_PP },
        { "TP", MN_TP }, { "TQ", MN_TQ }, { "IP", MN_IP }, { "HP", MN_HP }, { "RS", MN_RS }, { "RE", MN_RE },
        { "EX", MN_EX }, { "EE", MN_EE }, { "UR", MN_UR }, { "UE", MN_UE }, { "MT", MN_UR }, { "ME", MN_UE },
        { "MR", MN_MR }, { "SY", MN_SY }, { "YS", MN_YS }, { "OP", MN_OP }, { "PD", MN_PD }, { "DT", MN_DT },
        { "B", MN_B }, { "I", MN_I }, { "SM", MN_SM }, { "SB", MN_SB }, { "AT", MN_AT }, { "UC", MN_UC },
        { "BI", MN_TWO | 'B' << 8 | 'I' << 16 }, { "BR", MN_TWO | 'B' << 8 | 'R' << 16 },
        { "IB", MN_TWO | 'I' << 8 | 'B' << 16 }, { "IR", MN_TWO | 'I' << 8 | 'R' << 16 },
        { "RB", MN_TWO | 'R' << 8 | 'B' << 16 }, { "RI", MN_TWO | 'R' << 8 | 'I' << 16 },
    };
    memset (m, 0, sizeof *m);
    m->margin = m->tag = MN_INDENT;
    m->gap = 1;
    r->man = m;
    r->web = mn_web;
    strcpy (m->brackets[0], "\\[la]");
    strcpy (m->brackets[1], "\\[ra]");
    rf_set (r, "IN", MN_INDENT);
    rf_set (r, "SN", 3 * RF_EM);
    rf_set (r, "LL", r->env->length);
    rf_set (r, "LT", r->env->length);
    rf_set (r, "an-margin", MN_INDENT);
    rf_set (r, "an-prevailing-indent", MN_INDENT);
    for (size_t i = 0; i < sizeof names / sizeof *names; i++) rf_command (r, names[i].name, mn_act, names[i].what);
    rf_define (r, "R", "\\[rg]", 5);
    rf_define (r, "S", "", 0);
    rf_define (r, "Tm", "\\[tm]", 5);
    rf_define (r, "lq", "\\[lq]", 5);
    rf_define (r, "rq", "\\[rq]", 5);
}

#endif
