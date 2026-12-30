/* SPDX-License-Identifier: MIT */
/* roff-page.h — a manual page from its source to its text, with roff.h.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#ifndef BASH_OS_ROFF_PAGE_H
#define BASH_OS_ROFF_PAGE_H

#include "man/roff.h"
#include "man/roff-man.h"
#include "man/roff-mdoc.h"
#include "man/roff-table.h"

static int rf_page_no_hyphens, rf_page_no_adjust;       /* whatever the page says */

/* Is all of it UTF-8? */
static int
rf_is_utf8 (const char *s, size_t n)
{
    for (size_t i = 0; i < n; ) {
        unsigned char c = (unsigned char) s[i++];
        int more = c < 0x80 ? 0 : c >= 0xC2 && c < 0xE0 ? 1 : c >= 0xE0 && c < 0xF0 ? 2 : c >= 0xF0 && c < 0xF5 ? 3 : -1;
        if (more < 0) return 0;
        for (; more; more--) if (i >= n || ((unsigned char) s[i++] & 0xC0) != 0x80) return 0;
    }
    return 1;
}

/* Read IN and write the page to OUT, in lines of COLUMNS. PLAIN leaves out bold
   and underlined. OPEN finds what .so names. Returns 0, or -1. */
static int
rf_page (FILE *in, FILE *out, int ascii, int plain, int columns, const char *name, FILE *(*open) (const char *, int))
{
    struct rf_text t = { NULL, 0, 0 };
    char part[8192];
    size_t got;
    rf_put (&t, "", 0);
    while (t.n < (64u << 20) && (got = fread (part, 1, sizeof part, in)) > 0) rf_put (&t, part, got);
    if (!rf_is_utf8 (t.s, t.n)) {
        /* Latin 1, as old pages are. */
        struct rf_text u = { NULL, 0, 0 };
        rf_put (&u, "", 0);
        for (size_t i = 0; i < t.n; i++) rf_putc (&u, (unsigned char) t.s[i]);
        free (t.s);
        t = u;
    }
    for (size_t i = 0; i < t.n; i++) if (t.s[i] == '\r' && t.s[i + 1] == '\n') { memmove (t.s + i, t.s + i + 1, t.n - i); t.n--; }
    struct roff *r = xmalloc (sizeof *r);
    struct man_state man;
    struct mdoc_state mdoc;
    memset (&mdoc, 0, sizeof mdoc);
    rf_start (r, out, ascii, plain, columns);
    r->env->length = r->env->title_length = columns * RF_EM;
    r->page_name = name;
    r->no_hyphens = rf_page_no_hyphens;
    r->no_adjust = rf_page_no_adjust;
    r->open = open;
    mn_setup (r, &man);
    md_setup (r, &mdoc);
    rf_push (r, t.s, t.n);
    r->in[0].file = 1;
    while (r->depth && !r->ended) rf_run (r, 0);
    int gone = r->ended;
    r->ended = 0;
    rf_break (r);
    if (*r->end_macro) { struct rf_text e = { NULL, 0, 0 }; rf_puts (&e, "."); rf_puts (&e, r->end_macro); rf_puts (&e, "\n"); rf_run_text (r, e.s); free (e.s); rf_break (r); }
    while (r->div) { struct rf_def *d = rf_div_end (r); d->refs = 1; rf_def_drop (d); }
    (void) gone;
    r->env = &r->main_env;
    mn_footer (r);
    md_footer (r);
    mn_forget (&man);
    free (man.link);
    md_forget (&mdoc);
    rf_finish (r);
    free (r);
    return ferror (out) ? -1 : 0;
}

#endif
