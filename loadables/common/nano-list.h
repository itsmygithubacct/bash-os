/* SPDX-License-Identifier: MIT */
/* The two other windows of nano: its help, and the list to choose a file
   from. */
#ifndef BASHOS_NANO_LIST_H
#define BASHOS_NANO_LIST_H

/* Plain letters do something where nothing can be typed. */
static int
nl_function (int menu, struct nr_event *e)
{
    int id = nr_function (menu, e);
    if (e->code == NR_CLICK) return nr_click_button == 64 ? ND_UP : nr_click_button == 65 ? ND_DOWN : 0;
    if (id == ND_ENTER && menu == NM_HELP) return 0;
    if (id) return id;
    if (e->code == 3) return ND_EXIT;
    if (e->code == 8 || e->code == 127) return ND_PAGEUP;
    if (e->code == NK_HOME || e->code == (NK_HOME | NK_CTRL)) return menu == NM_HELP ? ND_FIRSTLINE : ND_FIRSTFILE;
    if (e->code == NK_END || e->code == (NK_END | NK_CTRL)) return menu == NM_HELP ? ND_LASTLINE : ND_LASTFILE;
    if (menu == NM_BROWSER && e->code == 20) return ND_EXIT;
    if (e->code != NR_TEXT || e->n != 1) return 0;
    switch (tolower ((unsigned char) e->text[0])) {
    case 'b': case '-': return ND_PAGEUP;
    case ' ': return ND_PAGEDOWN;
    case 'w': case '/': return ND_SEARCH;
    case 'n': return ND_NEXT;
    case 'e': case 'q': case 'x': return ND_EXIT;
    case 's': return menu == NM_BROWSER ? ND_ENTER : 0;
    case 'g': return menu == NM_BROWSER ? ND_GOTODIR : 0;
    case '?': return menu == NM_BROWSER ? ND_HELP : 0;
    }
    return 0;
}

static void
nl_unbound (const struct nr_event *e)
{
    if (e->code == NR_TEXT) nq_alert ("Unbound key: %.*s", e->n, e->text);
    else if (e->code == (9 | NK_ALT)) nq_alert ("Unbound key");
    else if (e->code >= 0 || e->code == NR_UNKNOWN) nr_unbound (e->code);
}

/* ---- help ---- */

static const struct { int menu; const char *title, *text; } nl_helps[] = {
    { NM_MAIN, "Main nano help text",
      "The first row tells which file is edited and whether it has changes that are not saved. The text follows. The third row "
      "from the bottom has messages and questions, and the last two rows show the keys that are used most.\n\n"
      "In the names of keys, '^' stands for Ctrl and 'M-' for Alt. Where there is no Alt key, press Esc and then the other key; "
      "press Esc twice in place of Ctrl. Esc twice and three digits, from 000 to 255, types the byte with that number.\n\n"
      "These keys work in the main window; another key for the same is in parentheses:" },
    { NM_SEARCH, "Search Command Help Text",
      "Type what to look for and press Enter. The cursor goes to the next place that has it; after the last line the search goes "
      "on at the first one. What was searched last stands in brackets, and Enter alone searches it again.\n\n"
      "These keys work while you type:" },
    { NM_WITH, "=== Replacement ===",
      "Type what is to stand in place of each match and press Enter. When a regular expression was searched, \\1 to \\9 stand for "
      "what its parts in parentheses have matched.\n\nThese keys work while you type:" },
    { NM_GOTO, "Go To Line Help Text",
      "Type the number of a line and press Enter. A column can follow after a comma. Numbers below zero count from the end.\n\n"
      "These keys work while you type:" },
    { NM_INSERT, "Insert File Help Text",
      "Type the name of the file to be read. Its text goes to where the cursor is, or into a buffer of its own. Tab completes a "
      "name.\n\nThese keys work while you type:" },
    { NM_WRITE, "Write File Help Text",
      "Type the name that the text is to be saved under, and press Enter. When part of the text is marked, only that part is "
      "written. Tab completes a name.\n\nThese keys work while you type:" },
    { NM_EXECUTE, "Execute Command Help Text",
      "Type a command for the shell. What it prints goes to where the cursor is, or into a buffer of its own. A command that "
      "starts with | gets the text, or its marked part, and what it prints takes the place of that.\n\n"
      "These keys work while you type:" },
    { NM_BROWSER, "File Browser Help Text",
      "Choose a file with the arrow keys and take it with Enter or S. Enter opens a folder; the entry with two dots is the "
      "folder above. Q leaves the list.\n\nThese keys work in the list:" },
    { NM_FINDFILE, "Browser Search Command Help Text",
      "Type a part of the name to look for and press Enter.\n\nThese keys work while you type:" },
    { NM_GOTODIR, "Browser Go To Directory Help Text",
      "Type the name of the folder to go to. Tab completes a name.\n\nThese keys work while you type:" },
    { NM_SPELL, "Spell Check Help Text",
      "Each word that the spell checker does not know can be changed here, wherever it stands. Enter goes on to the next "
      "one.\n\nThese keys work while you type:" },
    { 0, NULL, NULL }
};

/* Add TEXT with lines of at most WIDTH characters, a blank before each. */
static void
nl_fill (bn_strbuf *out, const char *text, size_t width)
{
    while (*text) {
        size_t n = 0, last = 0;
        while (text[n] && text[n] != '\n' && n <= width) { if (text[n] == ' ') last = n; n++; }
        if (n > width && last) n = last;
        if (n) bn_sb_add (out, " ", 1);
        bn_sb_add (out, text, n);
        bn_sb_add (out, "\n", 1);
        text += n;
        if (*text == ' ' || *text == '\n') text++;
    }
}

/* What some functions do in the list of files. */
static const char *
nl_words (int id, const char *usual)
{
    switch (id) {
    case ND_EXIT: return "Leave the list";
    case ND_REFRESH: return "Read the folder again";
    case ND_LEFT: return "To the file before";
    case ND_RIGHT: return "To the file after";
    case ND_UP: return "To the file above";
    case ND_DOWN: return "To the file below";
    }
    return usual;
}

static void
nl_help_keys (bn_strbuf *out, int menu, int id)
{
    const struct nc_function *f = nc_function_of (id);
    const struct nc_bind *a = nc_key_of (menu, id, NULL), *b = a ? nc_key_of (menu, id, a) : NULL;
    char first[40] = "", second[40] = "", line[200];
    if (!f || (!a && menu != NM_MAIN)) return;
    if (a) snprintf (first, sizeof first, "%s", nc_key_text (a->text));
    if (b) snprintf (second, sizeof second, "(%s)", nc_key_text (b->text));
    long w = nv_text_width (first), v = nv_text_width (second);
    snprintf (line, sizeof line, "%s%*s%s%*s%s\n", first, (int) (w < 7 ? 7 - w : 1), "", second, (int) (v < 10 ? 10 - v : 1), "", menu == NM_BROWSER ? nl_words (id, f->help) : f->help);
    bn_sb_add (out, line, strlen (line));
}

/* Functions of the main window with an empty line after them. */
static int
nl_gap (int id)
{
    static const int last[] = { ND_INSERT, ND_PASTE, ND_GOTO, ND_REDO, ND_COPY, ND_BRACKET, ND_NEXT, ND_END, ND_SCROLLDOWN, ND_ENDPARA,
        ND_BOTTOMROW, ND_LASTLINE, ND_NEXTBUF, ND_ENTER, ND_DELETE, ND_CUTREST, ND_VERBATIM, ND_COMPLETE, ND_RUNMACRO, ND_ZAP,
        ND_NEXTANCHOR, ND_SUSPEND, ND_CYCLE, ND_SAVE, ND_F_NOCOLOR };
    for (size_t i = 0; i < sizeof last / sizeof last[0]; i++) if (last[i] == id) return 1;
    return 0;
}

static void
ne_help (int menu)
{
    size_t which = 0;
    bn_strbuf out = { 0 }, answer = nq_answer;
    size_t cursor = nq_cursor, width = bn_cols < 26 ? 24 : bn_cols > 74 ? 72 : (size_t) bn_cols - 2;
    int back = nc_on[NF_BACKWARDS], many = nv_many, view = nc_on[NF_VIEW], menu_was = nv_menu, center = nv_center, soft = bn_softwrap;
    void (*list) (bn_outbuf *) = nv_list;
    const char *title = nv_title;
    if (menu == NM_REPLACE) menu = NM_SEARCH;
    while (nl_helps[which].menu && nl_helps[which].menu != menu) which++;
    if (!nl_helps[which].menu) return;
    bn_sb_add (&out, "\n", 1);
    nl_fill (&out, nl_helps[which].text, width);
    bn_sb_add (&out, "\n", 1);
    for (const struct nc_label *l = nc_labels (menu); l->text; l++) {
        nl_help_keys (&out, menu, l->id);
        if (menu == NM_MAIN && nl_gap (l->id)) bn_sb_add (&out, "\n", 1);
    }
    if (menu == NM_MAIN) {
        bn_sb_add (&out, "\n", 1);
        for (int id = ND_F_ZERO; id <= ND_F_MOUSE; id++) nl_help_keys (&out, menu, id);
    } else if (menu & NM_PROMPTS) {
        static const int editing[] = { ND_LEFT, ND_RIGHT, ND_PREVWORD, ND_NEXTWORD, ND_HOME, ND_END, ND_BACKSPACE, ND_DELETE, ND_CUT,
            ND_PASTE, ND_VERBATIM };
        bn_sb_add (&out, "\n", 1);
        for (size_t i = 0; i < sizeof editing / sizeof editing[0]; i++) nl_help_keys (&out, menu, editing[i]);
    }
    if (out.failed || nb_new () < 0) { free (out.v); return; }
    memset (&nq_answer, 0, sizeof nq_answer);
    nb_set_text (out.v, out.n);
    free (out.v);
    nv_title = nl_helps[which].title;
    nv_menu = NM_HELP;
    nv_list = NULL;
    nv_ask.menu = 0;
    bn_softwrap = 0;
    nc_on[NF_VIEW] = 1;
    nq_clear ();
    for (;;) {
        struct nr_event e;
        bn_render ();
        nr_next (&e);
        if (e.code == NR_NONE) { if (bn_term_signal) break; continue; }
        if (e.code == NR_END) break;
        nq_clear ();
        nv_spot_lo = nv_spot_hi = 0;
        int id = nl_function (NM_HELP, &e);
        if (id == ND_EXIT) break;
        long last = (long) bn_b.n_lines - 1;
        nv_layout ();
        switch (id) {
        case ND_UP: if (bn_view_top) bn_view_top--; bn_cy = bn_view_top; bn_cx = 0; break;
        case ND_DOWN: if (bn_view_top + nv.rows <= last) bn_view_top++; bn_cy = bn_view_top; bn_cx = 0; break;
        case ND_PAGEUP: case ND_PAGEDOWN: ne_page (id == ND_PAGEDOWN); break;
        case ND_FIRSTLINE: bn_cy = bn_cx = 0; break;
        case ND_LASTLINE: bn_cy = last; bn_cx = 0; break;
        case ND_SEARCH: case ND_SEARCHBACK: ne_search (id == ND_SEARCHBACK, 0); nv_menu = NM_HELP; break;
        case ND_NEXT: case ND_PREVIOUS: ne_again (id == ND_PREVIOUS); break;
        case ND_REFRESH: bn_write ("\033[2J"); break;
        default: if (id >= ND_F_ZERO && id <= ND_F_MOUSE) ne_flip (id); else nl_unbound (&e);
        }
    }
    nq_clear ();
    nv_spot_lo = nv_spot_hi = 0;
    nb_free_text ();
    int at = bn_buffer;
    memmove (nb_all + at, nb_all + at + 1, (size_t) (bn_nbuffers - at - 1) * sizeof *nb_all);
    bn_nbuffers--;
    nb_fetch (at - 1);
    free (nq_answer.v);
    nq_answer = answer;
    nq_cursor = cursor;
    nv_title = title;
    nv_menu = menu_was;
    nv_list = list;
    nv_many = many;
    nv_center = center;
    bn_softwrap = soft;
    nc_on[NF_VIEW] = (unsigned char) view;
    nc_on[NF_BACKWARDS] = (unsigned char) back;
}

/* ---- the list of files ---- */

struct nl_file { char *name; char info[16]; int dir; };
static struct {
    struct nl_file *v;
    long n, at;
    int width, columns;
    char *folder;               /* with a slash at its end */
} nl;

static void
nl_clear (void)
{
    for (long i = 0; i < nl.n; i++) free (nl.v[i].name);
    free (nl.v);
    nl.v = NULL;
    nl.n = nl.at = 0;
}

static int
nl_compare (const void *a, const void *b)
{
    const struct nl_file *x = a, *y = b;
    if (!strcmp (x->name, "..") || !strcmp (y->name, "..")) return !strcmp (y->name, "..") - !strcmp (x->name, "..");
    if (x->dir != y->dir) return y->dir - x->dir;
    int c = strcasecmp (x->name, y->name);
    return c ? c : strcmp (x->name, y->name);
}

/* Read the folder NAME; -1 after a message when that cannot be done. */
static int
nl_read (const char *name)
{
    char *whole = realpath (name, NULL), *folder = NULL;
    DIR *dir = whole ? opendir (whole) : NULL;
    struct dirent *d;
    int longest = 0;
    if (!dir || asprintf (&folder, "%s%s", whole, whole[1] ? "/" : "") < 0) {
        nq_alert ("Cannot open directory: %s", strerror (errno));
        if (dir) closedir (dir);
        free (whole);
        return -1;
    }
    if (nb_outside (folder)) {
        nq_alert ("Can't go outside of %s", nc.operatingdir);
        closedir (dir);
        free (whole);
        free (folder);
        return -1;
    }
    nl_clear ();
    free (nl.folder);
    nl.folder = folder;
    while ((d = readdir (dir))) {
        struct stat st, link;
        struct nl_file *v;
        if (!strcmp (d->d_name, ".")) continue;
        if (!(v = realloc (nl.v, (size_t) (nl.n + 1) * sizeof *v))) break;
        nl.v = v;
        v += nl.n;
        memset (v, 0, sizeof *v);
        if (!(v->name = strdup (d->d_name))) break;
        nl.n++;
        int bad = fstatat (dirfd (dir), d->d_name, &st, 0), linked = fstatat (dirfd (dir), d->d_name, &link, AT_SYMLINK_NOFOLLOW) == 0 && S_ISLNK (link.st_mode);
        v->dir = !bad && S_ISDIR (st.st_mode);
        if (!strcmp (v->name, "..")) strcpy (v->info, "(parent dir)");
        else if (v->dir) strcpy (v->info, "(dir)");
        else if (bad || linked) strcpy (v->info, "--");
        else {
            unsigned long long size = (unsigned long long) st.st_size;
            char unit = ' ';
            if (size >= 1ull << 30) { unit = 'G'; size >>= 30; }
            else if (size >= 1ull << 20) { unit = 'M'; size >>= 20; }
            else if (size >= 1ull << 10) { unit = 'K'; size >>= 10; }
            if (size > 9999) strcpy (v->info, "(huge)");
            else snprintf (v->info, sizeof v->info, "%4u %cB", (unsigned) size, unit);
        }
        int w = (int) nv_text_width (v->name);
        if (w > longest) longest = w;
    }
    closedir (dir);
    free (whole);
    if (nl.n) qsort (nl.v, (size_t) nl.n, sizeof *nl.v, nl_compare);
    nl.width = longest + 10 < 15 ? 15 : longest + 10;
    return 0;
}

static void
nl_measure (void)
{
    nv_layout ();
    int width = nl.width > bn_cols ? bn_cols : nl.width;
    nl.columns = (bn_cols + 2) / (width + 2);
    if (nl.columns < 1) nl.columns = 1;
}

/* Text cut to ROOM columns: the start gives way to "...". */
static void
nl_put_tail (bn_outbuf *out, int row, long col, const char *text, long room)
{
    long width = nv_text_width (text);
    if (width > room && room > 3) {
        nv_put (out, row, col, "...", room);
        text += bn_byte_of_col (text, width - room + 3);
        col += 3;
        room -= 3;
    }
    nv_put (out, row, col, text, room);
}

static void
nl_draw (bn_outbuf *out)
{
    nl_measure ();
    int width = nl.width > bn_cols ? bn_cols : nl.width;
    long page = (long) nl.columns * nv.rows, from = nl.at / page * page, shown = nv_text_width (nl.folder);
    if (nv.title) nv_blank_row (out, 0, nv_attr (NC_TITLE));
    if (!nv.title) ;
    else if (shown + 5 <= bn_cols) {
        long at = (bn_cols - shown - 5) / 2;
        nv_put (out, 0, at, "DIR: ", 5);
        nv_put (out, 0, at + 5, nl.folder, shown);
    } else nl_put_tail (out, 0, 0, nl.folder, bn_cols);
    nv_paint (out, NULL);
    for (int i = 0; i < nv.rows; i++) bn_out_fmt (out, "\033[%d;1H\033[K", nv.title + i + 1);
    for (long i = from; i < nl.n && i < from + page; i++) {
        const struct nl_file *f = &nl.v[i];
        int row = nv.title + (int) ((i - from) / nl.columns);
        long col = (i - from) % nl.columns * (width + 2), info = (long) strlen (f->info);
        if (i == nl.at) {
            bn_out_fmt (out, "\033[%d;%ldH", row + 1, col + 1);
            nv_paint (out, nv_attr (NC_SELECTED));
            bn_out_fmt (out, "%*s", width, "");
        }
        nl_put_tail (out, row, col, f->name, width - info - 1);
        nv_put (out, row, col + width - info, f->info, info);
        if (i == nl.at) nv_paint (out, NULL);
    }
}

/* Go to the next name that has PATTERN in it. */
static void
nl_find (const char *pattern, int back)
{
    int wrapped = 0;
    for (long i = 1, at = nl.at; i <= nl.n; i++) {
        at += back ? -1 : 1;
        if (at < 0) { at = nl.n - 1; wrapped = 1; }
        if (at >= nl.n) { at = 0; wrapped = 1; }
        if (!strcasestr (nl.v[at].name, pattern)) continue;
        nq_clear ();
        if (at == nl.at) bn_set_status ("This is the only occurrence");
        else if (wrapped) bn_set_status ("Search Wrapped");
        nl.at = at;
        return;
    }
    ne_not_found (pattern);
}

static void
nl_search (int back)
{
    int id;
    char was[200] = "";
    if (ne_pattern && *ne_pattern) snprintf (was, sizeof was, " [%.*s%s]", (int) bn_byte_of_col (ne_pattern, bn_cols / 3), ne_pattern,
                                             nv_text_width (ne_pattern) > bn_cols / 3 ? "..." : "");
    nq_set ("");
    while ((id = nq_ask (NM_FINDFILE, &nq_searched, "Search%s%s", back ? " [Backwards]" : "", was)) == ND_HELP) ne_help (NM_FINDFILE);
    if (id == ND_FIRSTFILE) { nl.at = 0; return; }
    if (id == ND_LASTFILE) { nl.at = nl.n - 1; return; }
    if (id != ND_ENTER || (!*nq_text () && !*was)) { bn_set_status ("Cancelled"); return; }
    if (*nq_text ()) {
        nc_keep (&ne_pattern, nq_text ());
        nq_remember (&nq_searched, ne_pattern);
        nb_history_changed = 1;
    }
    nl_find (ne_pattern, back);
}

static char *
nl_choose (const char *start)
{
    char *folder = NULL, *chosen = NULL, *was;
    struct stat st;
    int menu = nv_menu;
    size_t n = strlen (start);
    if (start[0] == '~' && start[1] == '/' && nc_env ("HOME")) { if (asprintf (&folder, "%s%s", nc_env ("HOME"), start + 1) < 0) folder = NULL; }
    else folder = strdup (n ? start : ".");
    if (folder && (stat (folder, &st) < 0 || !S_ISDIR (st.st_mode))) {
        char *slash = strrchr (folder, '/');
        if (slash) slash[slash == folder] = 0;
        if (!slash || stat (folder, &st) < 0 || !S_ISDIR (st.st_mode)) { free (folder); folder = strdup ("."); }
    }
    nv_ask.menu = 0;
    nq_clear ();
    if (!folder || nl_read (folder) < 0) { free (folder); return NULL; }
    free (folder);
    nv_menu = NM_BROWSER;
    nv_list = nl_draw;
    for (;;) {
        struct nr_event e;
        bn_render ();
        nr_next (&e);
        if (e.code == NR_NONE) { if (bn_term_signal) break; continue; }
        if (e.code == NR_END) break;
        nq_clear ();
        nl_measure ();
        long page = (long) nl.columns * nv.rows, last = nl.n - 1, top = nl.at / page * page;
        int id = nl_function (NM_BROWSER, &e);
        if (e.code == (NK_LEFT | NK_CTRL)) { nl.at -= nl.at % nl.columns; continue; }
        if (e.code == (NK_RIGHT | NK_CTRL)) { nl.at += nl.columns - 1 - nl.at % nl.columns; if (nl.at > last) nl.at = last; continue; }
        if (e.code == (NK_UP | NK_CTRL)) { nl.at = top + nl.at % nl.columns; continue; }
        if (e.code == (NK_DOWN | NK_CTRL)) {
            nl.at = top + page - nl.columns + nl.at % nl.columns;
            while (nl.at > last) nl.at -= nl.columns;
            continue;
        }
        if (id == ND_EXIT) break;
        if (id == ND_ENTER) {
            const struct nl_file *f = &nl.v[nl.at];
            char *name;
            if (!strcmp (f->name, "..") && !nl.folder[1]) { nq_alert ("Can't move up a directory"); continue; }
            if (asprintf (&name, "%s%s", nl.folder, f->name) < 0) break;
            if (!f->dir) {
                if (nb_outside (name)) { nq_alert ("Can't go outside of %s", nc.operatingdir); free (name); continue; }
                chosen = name;
                break;
            }
            /* The folder that was left is the one chosen in the list above. */
            was = !strcmp (f->name, "..") ? strdup (nl.folder) : NULL;
            if (nl_read (name) == 0 && was) {
                was[strlen (was) - 1] = 0;
                char *base = strrchr (was, '/');
                for (long i = 0; base && i < nl.n; i++) if (!strcmp (nl.v[i].name, base + 1)) nl.at = i;
            }
            free (was);
            free (name);
            continue;
        }
        switch (id) {
        case ND_LEFT: if (nl.at) nl.at--; break;
        case ND_RIGHT: if (nl.at < last) nl.at++; break;
        case ND_UP: if (nl.at >= nl.columns) nl.at -= nl.columns; break;
        case ND_DOWN: if (nl.at + nl.columns <= last) nl.at += nl.columns; break;
        case ND_PAGEUP: nl.at = nl.at < page ? nl.at % nl.columns : nl.at - page; break;
        case ND_PAGEDOWN: for (int i = 0; i < nv.rows && nl.at + nl.columns <= last; i++) nl.at += nl.columns; break;
        case ND_FIRSTFILE: nl.at = 0; break;
        case ND_LASTFILE: nl.at = last; break;
        case ND_HELP: ne_help (NM_BROWSER); break;
        case ND_F_NOHELP: nc_on[NF_NOHELP] ^= 1; break;
        case ND_SEARCH: case ND_SEARCHBACK: nl_search (id == ND_SEARCHBACK); break;
        case ND_NEXT: case ND_PREVIOUS:
            if (ne_pattern && *ne_pattern) nl_find (ne_pattern, id == ND_PREVIOUS);
            else nq_alert ("No current search pattern");
            break;
        case ND_REFRESH: {
            char *name = strdup (nl.v[nl.at].name);
            bn_write ("\033[2J");
            was = strdup (nl.folder);
            if (was && nl_read (was) == 0) for (long i = 0; name && i < nl.n; i++) if (!strcmp (nl.v[i].name, name)) nl.at = i;
            free (was);
            free (name);
            break;
        }
        case ND_GOTODIR: {
            int answer;
            nq_set ("");
            while ((answer = nq_ask (NM_GOTODIR, &nq_none, "Go To Directory")) == ND_HELP) ne_help (NM_GOTODIR);
            if (answer != ND_ENTER || !*nq_text ()) { bn_set_status ("Cancelled"); break; }
            const char *text = nq_text ();
            char *name = NULL;
            if (text[0] == '~' && (!text[1] || text[1] == '/') && nc_env ("HOME")) { if (asprintf (&name, "%s%s", nc_env ("HOME"), text + 1) < 0) name = NULL; }
            else if (asprintf (&name, "%s%s", text[0] == '/' ? "" : nl.folder, text) < 0) name = NULL;
            if (name && nl_read (name) < 0) {
                /* A file of this folder is at least gone to. */
                size_t n = strlen (nl.folder);
                for (long i = 0; !strncmp (name, nl.folder, n) && i < nl.n; i++) if (!strcmp (nl.v[i].name, name + n)) nl.at = i;
            }
            free (name);
            break;
        }
        default: if (id >= ND_F_ZERO && id <= ND_F_MOUSE) ne_flip (id); else nl_unbound (&e);
        }
    }
    nl_clear ();
    free (nl.folder);
    nl.folder = NULL;
    nv_list = NULL;
    nv_menu = menu;
    return chosen;
}
#endif
