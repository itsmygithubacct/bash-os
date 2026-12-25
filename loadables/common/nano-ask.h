/* SPDX-License-Identifier: MIT */
/* What the user of nano types: keys, macros, and the answers to questions. */
#ifndef BASHOS_NANO_ASK_H
#define BASHOS_NANO_ASK_H

/* ---- keys ---- */

enum { NR_TEXT = -1, NR_NONE = -2, NR_END = -3, NR_PASTE = -4, NR_CLICK = -5, NR_UNKNOWN = -6 };
struct nr_event { int code, n; char text[16]; };

#define NR_MACRO_MAX 1000
static struct nr_event nr_macro[NR_MACRO_MAX];
static int nr_nmacro;
static struct nr_event *nr_queue;       /* events to come before the keyboard's */
static size_t nr_queued, nr_queue_at;
static bn_strbuf nr_pasted;
static int nr_click_row, nr_click_col, nr_click_button;
static int nr_escapes, nr_digits, nr_byte;
static int nr_alone;            /* nothing came at once after the last Escape */

static void
nr_enqueue (const struct nr_event *events, size_t n)
{
    size_t left = nr_queued - nr_queue_at;
    if (left + n > 100000) return;
    struct nr_event *v = malloc ((left + n + 1) * sizeof *v);
    if (!v) return;
    memcpy (v, events, n * sizeof *v);
    if (left) memcpy (v + n, nr_queue + nr_queue_at, left * sizeof *v);
    free (nr_queue);
    nr_queue = v;
    nr_queued = left + n;
    nr_queue_at = 0;
}

/* The key that an escape sequence stands for; 0 for none that is known.
   DOUBLED is set when one more Escape came before it. */
static int
nr_sequence (const char *buf, int n, int doubled)
{
    static const struct { int number, key; } tilde[] = { { 1, NK_HOME }, { 2, NK_INS }, { 3, NK_DEL }, { 4, NK_END },
        { 5, NK_PGUP }, { 6, NK_PGDN }, { 7, NK_HOME }, { 8, NK_END }, { 11, NK_F + 1 }, { 12, NK_F + 2 }, { 13, NK_F + 3 },
        { 14, NK_F + 4 }, { 15, NK_F + 5 }, { 17, NK_F + 6 }, { 18, NK_F + 7 }, { 19, NK_F + 8 }, { 20, NK_F + 9 },
        { 21, NK_F + 10 }, { 23, NK_F + 11 }, { 24, NK_F + 12 }, { 25, NK_F + 13 },
        { 26, NK_F + 14 }, { 28, NK_F + 15 }, { 29, NK_F + 16 }, { 31, NK_F + 17 }, { 32, NK_F + 18 }, { 33, NK_F + 19 },
        { 34, NK_F + 20 }, { 200, -200 }, { 201, -201 } };
    static const int arrows[] = { NK_UP, NK_DOWN, NK_RIGHT, NK_LEFT }, far[] = { NK_PGUP, NK_PGDN, NK_END, NK_HOME };
    char last = buf[n - 1];
    int a = 0, b = 1, bits = 0, key = 0, end = 0;
    if (n < 3) return 0;
    if (buf[1] == '[' && buf[2] == '[') return n == 4 && last >= 'A' && last <= 'E' ? NK_F + 1 + last - 'A' : 0;
    if (buf[1] == '[' && buf[2] == '<') {
        if (sscanf (buf + 3, "%d;%d;%d", &nr_click_button, &nr_click_col, &nr_click_row) != 3 || last != 'M') return 0;
        return NR_CLICK;
    }
    if (n > 3 && (sscanf (buf + 2, "%d%n;%d%n", &a, &end, &b, &end) < 1 || end != n - 3)) return 0;
    if (b < 1 || b > 8) return 0;
    if (b > 1) bits = ((b - 1) & 1 ? NK_SHIFT : 0) | ((b - 1) & 2 ? NK_ALT : 0) | ((b - 1) & 4 ? NK_CTRL : 0);
    if (buf[1] == 'O') {
        if (last >= 'A' && last <= 'D') return arrows[last - 'A'] | (a ? NK_CTRL : 0);
        if (last >= 'a' && last <= 'd') return arrows[last - 'a'] | NK_CTRL;
        if (last >= 'P' && last <= 'Y') return NK_F + 1 + last - 'P';
        switch (last) {
        case 'H': case 'w': return NK_HOME;
        case 'F': case 'q': return NK_END;
        case 'M': return 13;
        case 's': return NK_PGDN;
        case 'y': return NK_PGUP;
        }
        return 0;
    }
    if (last >= 'A' && last <= 'D') {
        if (n == 3 && doubled) return last == 'A' ? NK_HOME : last == 'B' ? NK_END : arrows[last - 'A'] | NK_CTRL;
        if (n > 3 && (a != 1 || b == 1)) return 0;
        return b == 4 ? far[last - 'A'] : arrows[last - 'A'] | bits;
    }
    if (last == 'H' || last == 'F') return (n > 3 && a != 1) || b == 4 ? 0 : (last == 'H' ? NK_HOME : NK_END) | bits;
    if (last == '~' || last == '^' || last == '$' || last == '@') {
        for (size_t i = 0; i < sizeof tilde / sizeof tilde[0]; i++) if (tilde[i].number == a) key = tilde[i].key;
        if (last == '@' && n == 3) return NK_INS;
        if (last != '~') bits = last == '^' ? NK_CTRL : last == '$' ? NK_SHIFT : NK_CTRL | NK_SHIFT;
        if (last != '~' && a == 1) return 0;
        if (key == NK_DEL && bits & NK_SHIFT) return bits & NK_ALT ? 0 : 127;
        if (bits && (key == NK_HOME || key == NK_END) && last == '~') return 0;
        /* Shift with a function key is a function key of its own. */
        if (key > NK_F && b == 2 && key <= NK_F + 12) return key + 12;
        if (key > NK_F && bits) return 0;
        return key < 0 || !key ? key : key | bits;
    }
    if (n > 3) return a == 1 && b == 2 && last >= 'P' && last <= 'S' ? NK_F + 13 + last - 'P' : 0;
    switch (last) {
    case 'a': return doubled ? NK_HOME | NK_CTRL : NK_UP | NK_SHIFT;
    case 'b': return doubled ? NK_END | NK_CTRL : NK_DOWN | NK_SHIFT;
    case 'c': return doubled ? NK_HOME : NK_RIGHT | NK_SHIFT;
    case 'd': return doubled ? NK_END : NK_LEFT | NK_SHIFT;
    case 'G': case 'T': case 'U': return NK_PGDN;
    case 'S': case 'V': return NK_PGUP;
    case 'L': return NK_INS;
    case 'M': case 'N': case 'O': case 'P': case 'Q': case 'R': return NK_F + 1 + last - 'M';
    case 'W': case 'X': return NK_F + 11 + last - 'W';
    case 'Y': return NK_END;
    case 'Z': return 9 | NK_SHIFT;
    }
    return 0;
}

/* Read all of what is pasted, up to the end of it. */
static void
nr_read_paste (void)
{
    char buf[16];
    int n;
    nr_pasted.n = 0;
    while ((n = bn_read_key (buf, sizeof buf)) > 0) {
        if (n > 2 && buf[0] == 27 && nr_sequence (buf, n, 0) == -201) break;
        if (n == 1 && buf[0] == '\r') buf[0] = '\n';
        bn_sb_add (&nr_pasted, buf, (size_t) n);
    }
}

/* The next key. An Escape by itself makes the key after it a Meta key, two
   make it a control key, or start three digits that are the number of a byte. */
static void
nr_next (struct nr_event *e)
{
    char buf[32];
    memset (e, 0, sizeof *e);
    if (nr_queue_at < nr_queued) { *e = nr_queue[nr_queue_at++]; return; }
    for (;;) {
        int n = bn_read_key (buf, 31);
        if (n < 0) { e->code = NR_END; return; }
        if (!n) { e->code = NR_NONE; return; }
        buf[n] = 0;
        int escapes = nr_escapes, c = (unsigned char) buf[0], alone = nr_alone;
        if (n == 1 && c == 27) {
            /* A third one starts anew when a key comes at once, or is the end of it. */
            nr_alone = bn_unread != 27;
            nr_escapes = escapes < 2 ? escapes + 1 : !nr_alone;
            nr_digits = nr_byte = 0;
            continue;
        }
        nr_alone = 0;
        struct pollfd more = { STDIN_FILENO, POLLIN, 0 };
        if (n == 1 && escapes && (c == '[' || c == 'O') && !bn_keyq && poll (&more, 1, 0) > 0) {
            /* The Escape came some time before the rest of its sequence. */
            buf[0] = 27;
            buf[1] = (char) c;
            n = bn_frame_rest (buf, 31);
            buf[n] = 0;
            c = 27;
            escapes--;
        }
        if (c == 27 && n > 1) {
            /* This Escape counts too. */
            escapes = escapes == 1 ? 2 : 1;
            if (n == 2) {
                c = (unsigned char) buf[1];
                if (alone && escapes == 2 && !(c >= '0' && c <= '2')) escapes = 1;
                nr_digits = nr_byte = 0;
                n = 1;
            }
        }
        if (n == 1 && escapes == 2 && isdigit (c) && (nr_digits || c <= '2')) {
            nr_byte = nr_byte * 10 + c - '0';
            nr_escapes = 2;
            if (++nr_digits < 3) continue;
            nr_escapes = nr_digits = 0;
            e->code = NR_TEXT;
            e->text[0] = (char) nr_byte;
            e->n = 1;
            if (nr_byte < 256) return;
            continue;
        }
        nr_escapes = nr_digits = nr_byte = 0;
        if (c == 27 && n > 2 && (buf[1] == '[' || buf[1] == 'O')) {
            e->code = nr_sequence (buf, n, escapes == 2);
            if (e->code == -200) { nr_read_paste (); e->code = NR_PASTE; }
            else if (e->code == -201) { memset (e, 0, sizeof *e); continue; }
            else if (!e->code) e->code = NR_UNKNOWN;
            return;
        }
        if (c == 27) { e->code = NR_TEXT; e->n = n - 1; memcpy (e->text, buf + 1, (size_t) n - 1); return; }
        if (alone && c == 13) escapes = 0;
        if (n == 1 && escapes == 1) { e->code = (isalpha (c) ? tolower (c) : c) | NK_ALT; return; }
        if (n == 1 && escapes == 2) {
            c = c == ' ' ? '@' : c == '/' ? '_' : toupper (c);
            if (c >= '@' && c <= '_') { e->code = c - '@'; return; }
        }
        if (n == 1 && (c < 32 || c == 127)) { e->code = nc_on[NF_REBIND] && (c == 8 || c == 127) ? c == 8 ? 127 : NK_DEL : c; return; }
        e->code = NR_TEXT;
        e->n = n;
        memcpy (e->text, buf, (size_t) n);
        return;
    }
}

/* What the key does in MENU. A key without a function of its own may be a
   plain one with a modifier that makes no difference there. */
static int
nr_function (int menu, const struct nr_event *e)
{
    if (e->code < 0) return 0;
    int id = nc_lookup (menu, e->code);
    if (id) return id;
    /* The rows of keys can be hidden at any question and in the list of files. */
    if (menu & (NM_PROMPTS | NM_BROWSER) && nc_lookup (NM_MAIN, e->code) == ND_F_NOHELP) return ND_F_NOHELP;
    if (e->code & NK_SHIFT) return nc_lookup (menu, e->code & ~NK_SHIFT);
    if (e->code == 8) return nc_lookup (menu, 127);
    return 0;
}

/* The name of a key as a message tells it. */
static const char *
nr_key_name (int code)
{
    static char out[32];
    int key = code & ~(NK_ALT | NK_CTRL | NK_SHIFT);
    const char *meta = code & NK_ALT ? "M-" : "";
    if (key > NK_F) snprintf (out, sizeof out, "%s%sF%d", code & NK_CTRL ? "^" : "", meta, key - NK_F);
    else if (key >= NK_SPECIAL || key == 127) {
        const char *name = "";
        for (int i = 0; nc_key_names[i].name; i++) if (nc_key_names[i].key == key) name = nc_key_names[i].name;
        snprintf (out, sizeof out, "%s%s%s%s", code & NK_SHIFT ? "Sh-" : "", meta, code & NK_CTRL ? "^" : "", name);
    } else if (key < 32) snprintf (out, sizeof out, "%s^%c", meta, key + '@');
    else snprintf (out, sizeof out, "%s%c", meta, toupper (key));
    return out;
}

/* The keys of the keypad and the arrows send sequences of their own while
   the editor has the terminal. */
#define NR_KEYPAD_ON "\033[?1h\033="
#define NR_KEYPAD_OFF "\033[?1l\033>"

/* ---- messages ---- */

/* A message of trouble, which plain messages do not push away. */
static void
nq_alert (const char *format, ...)
{
    va_list ap;
    char text[sizeof bn_status];
    va_start (ap, format);
    vsnprintf (text, sizeof text, format, ap);
    va_end (ap);
    if (bn_status_error == 1 && bn_status[0]) { bn_status_more = 1; return; }
    bn_set_status ("%s", text);
    bn_status_error = 1;
}

static void
nq_clear (void)
{
    bn_status[0] = 0;
    bn_status_until = 0;
    bn_status_error = bn_status_low = bn_status_more = 0;
}

static void
nr_unbound (int code)
{
    if (code == NR_UNKNOWN) { nq_alert ("Unknown sequence"); bn_status_until = 1; return; }
    int key = code & ~(NK_ALT | NK_CTRL | NK_SHIFT), named = code && key != 27 && code != (13 | NK_ALT);
    if (key >= NK_SPECIAL && key < NK_F) nq_alert ("Unbound key");
    else nq_alert ("%s key: %s", named ? "Unbound" : "Unbindable", nr_key_name (code));
    bn_status_until = 1;
}

/* ---- answers ---- */

struct nq_history { char **v; int n; };
static struct nq_history nq_searched, nq_replaced, nq_executed, nq_none;

static int ne_keep_cut;                 /* the next cut adds to what is cut */
static bn_strbuf nq_answer;
static int nq_fixed;            /* the name of the file to write may not be changed */
static size_t nq_cursor;

static void
nq_set (const char *text)
{
    nq_answer.n = 0;
    bn_sb_add (&nq_answer, "", 0);
    bn_sb_add (&nq_answer, text, strlen (text));
    if (nq_answer.v) nq_answer.v[nq_answer.n] = 0;
    nq_cursor = nq_answer.n;
}

static const char *
nq_text (void)
{
    return nq_answer.v && nq_answer.n ? nq_answer.v : "";
}

static void
nq_splice (size_t from, size_t to, const char *text, size_t n)
{
    size_t tail = nq_answer.n - to;
    char *rest = malloc (tail + 1);
    if (!rest) return;
    if (tail) memcpy (rest, nq_answer.v + to, tail);
    nq_answer.n = from;
    bn_sb_add (&nq_answer, text, n);
    bn_sb_add (&nq_answer, rest, tail);
    if (nq_answer.v) nq_answer.v[nq_answer.n] = 0;
    free (rest);
    nq_cursor = from + n;
}

static void
nq_remember (struct nq_history *h, const char *text)
{
    if (!*text) return;
    for (int i = 0; i < h->n; i++)
        if (!strcmp (h->v[i], text)) {
            char *same = h->v[i];
            memmove (h->v + i, h->v + i + 1, (size_t) (h->n - i - 1) * sizeof *h->v);
            h->v[h->n - 1] = same;
            return;
        }
    if (h->n == 100) { free (h->v[0]); memmove (h->v, h->v + 1, 99 * sizeof *h->v); h->n--; }
    char **v = realloc (h->v, (size_t) (h->n + 1) * sizeof *v);
    if (!v) return;
    h->v = v;
    if ((v[h->n] = strdup (text))) h->n++;
}

static int
nq_compare (const void *a, const void *b)
{
    return strcmp (*(char *const *) a, *(char *const *) b);
}

/* Complete the name of a file; several names that fit are listed. */
static void
nq_complete_name (void)
{
    char *text = strndup (nq_text (), nq_cursor), *open_name = NULL, **names = NULL;
    size_t n = 0, longest = 0;
    if (!text) return;
    char *slash = strrchr (text, '/');
    const char *start = slash ? slash + 1 : text;
    size_t typed = strlen (start);
    char *folder = slash ? strndup (text, (size_t) (slash - text) + 1) : strdup ("./");
    if (folder && folder[0] == '~' && folder[1] == '/' && nc_env ("HOME") && asprintf (&open_name, "%s%s", nc_env ("HOME"), folder + 1) < 0) open_name = NULL;
    DIR *dir = folder ? opendir (open_name ? open_name : folder) : NULL;
    struct dirent *d;
    while (dir && (d = readdir (dir))) {
        if (!strcmp (d->d_name, ".") || !strcmp (d->d_name, "..") || strncmp (d->d_name, start, typed)) continue;
        char **v = realloc (names, (n + 1) * sizeof *v);
        if (!v) break;
        names = v;
        if (!(names[n] = strdup (d->d_name))) break;
        n++;
    }
    if (n) {
        size_t common = strlen (names[0]);
        for (size_t i = 1; i < n; i++) { size_t k = 0; while (k < common && names[i][k] == names[0][k]) k++; common = k; }
        while (common > typed && ((unsigned char) names[0][common] & 0xc0) == 0x80) common--;
        nq_splice (nq_cursor, nq_cursor, names[0] + typed, common - typed);
        struct stat st;
        char *whole = NULL;
        if (n == 1 && asprintf (&whole, "%s%s", open_name ? open_name : folder, names[0]) >= 0) {
            if (stat (whole, &st) == 0 && S_ISDIR (st.st_mode)) nq_splice (nq_cursor, nq_cursor, "/", 1);
            free (whole);
        }
        if (n > 1) {
            bn_strbuf list = { 0 };
            qsort (names, n, sizeof *names, nq_compare);
            for (size_t i = 0; i < n; i++) { size_t w = (size_t) nv_text_width (names[i]); if (w > longest) longest = w; }
            size_t columns = (size_t) bn_cols / (longest + 2);
            if (!columns) columns = 1;
            long rows = nv.status - nv.title - 2;
            for (size_t i = 0; i < n; i++) {
                if ((long) (i / columns) >= rows - 1 && n > columns * (size_t) rows) { bn_sb_add (&list, "(more)", 6); break; }
                bn_sb_add (&list, names[i], strlen (names[i]));
                if (i % columns == columns - 1 || i + 1 == n) bn_sb_add (&list, "\n", 1);
                else for (size_t w = (size_t) nv_text_width (names[i]); w < longest + 2; w++) bn_sb_add (&list, " ", 1);
            }
            bn_sb_add (&list, " \n", 2);
            free (bn_suggestions);
            bn_suggestions = list.v;
        }
    }
    if (dir) closedir (dir);
    for (size_t i = 0; i < n; i++) free (names[i]);
    free (names); free (folder); free (open_name); free (text);
}

static int
nq_word_char (const char *s, size_t n)
{
    (void) n;
    return isalnum ((unsigned char) *s) || (unsigned char) *s >= 0x80;
}

/* Take an answer on the row for messages. The question is kept by the caller,
   who sets the answer to start with. Returns ND_ENTER, ND_CANCEL, or another
   function of the menu that the caller is to carry out. */
static int
nq_ask (int menu, struct nq_history *history, const char *format, ...)
{
    char question[256], *mine = NULL;
    int place = history->n, id = 0;
    va_list ap;
    va_start (ap, format);
    vsnprintf (question, sizeof question, format, ap);
    va_end (ap);
    if (nq_cursor > nq_answer.n) nq_cursor = nq_answer.n;
    nq_clear ();
    while (!id) {
        struct nr_event e;
        nv_ask.menu = menu;
        nv_ask.text = question;
        nv_ask.answer = nq_text ();
        nv_ask.cursor = nq_cursor;
        bn_render ();
        nr_next (&e);
        if (e.code == NR_NONE) { if (bn_term_signal) id = ND_CANCEL; continue; }
        if (e.code == NR_END) { id = ND_CANCEL; continue; }
        free (bn_suggestions);
        bn_suggestions = NULL;
        if (nr_recording && nr_nmacro < NR_MACRO_MAX) nr_macro[nr_nmacro++] = e;
        if (nq_fixed && menu == NM_WRITE) {
            int what = e.code == NR_TEXT || e.code == NR_PASTE ? 0 : nr_function (menu, &e);
            if (what != ND_ENTER && what != ND_CANCEL && what != ND_HELP) continue;
            id = what;
            continue;
        }
        if (e.code == NR_PASTE) {
            size_t n = nr_pasted.v ? strcspn (nr_pasted.v, "\n") : 0;
            if (n > nr_pasted.n) n = nr_pasted.n;
            nq_splice (nq_cursor, nq_cursor, nr_pasted.v ? nr_pasted.v : "", n);
            continue;
        }
        if (e.code == NR_TEXT) { nq_splice (nq_cursor, nq_cursor, e.text, (size_t) e.n); continue; }
        const char *s = nq_text ();
        size_t n = nq_answer.n, at = nq_cursor;
        int what = nr_function (menu, &e);
        switch (what) {
        case ND_NONE: bn_write ("\a"); break;
        case ND_F_NOHELP: nc_on[NF_NOHELP] ^= 1; break;
        case ND_LEFT: nq_cursor = (size_t) bn_grapheme_prev (s, n, (long) at); break;
        case ND_RIGHT: nq_cursor = (size_t) bn_grapheme_next (s, n, (long) at); break;
        case ND_HOME: nq_cursor = 0; break;
        case ND_END: nq_cursor = n; break;
        case ND_PREVWORD:
            while (at && !nq_word_char (s + at - 1, 1)) at--;
            while (at && nq_word_char (s + at - 1, 1)) at--;
            nq_cursor = at;
            break;
        case ND_NEXTWORD:
            while (at < n && nq_word_char (s + at, 1)) at++;
            while (at < n && !nq_word_char (s + at, 1)) at++;
            nq_cursor = at;
            break;
        case ND_BACKSPACE:
            if (at) nq_splice ((size_t) bn_grapheme_prev (s, n, (long) at), at, "", 0);
            break;
        case ND_DELETE: if (at < n) nq_splice (at, (size_t) bn_grapheme_next (s, n, (long) at), "", 0); break;
        case ND_CUT: nq_splice (at < n ? at : 0, n, "", 0); break;
        case ND_COPY: {
            char *copy = strdup (s);
            if (copy && *copy) { bn_clip_take (copy, n); ne_keep_cut = 0; } else free (copy);
            nq_cursor = 0;
            break;
        }
        case ND_PASTE:
            if (bn_clip) { size_t k = 0; while (k < bn_clip_len && bn_clip[k] != '\n') k++; nq_splice (at, at, bn_clip, k); }
            break;
        case ND_VERBATIM: {
            char raw[16];
            int k = bn_read_key (raw, sizeof raw);
            if (k > 0 && raw[0] != '\n') nq_splice (at, at, raw, (size_t) k);
            break;
        }
        case ND_TAB: if (menu & (NM_WRITE | NM_INSERT | NM_GOTODIR)) nq_complete_name (); break;
        case ND_OLDER: case ND_NEWER:
            if (what == ND_OLDER ? !place : place >= history->n) break;
            if (place == history->n) { free (mine); mine = strdup (nq_text ()); }
            place += what == ND_OLDER ? -1 : 1;
            nq_set (place < history->n ? history->v[place] : mine ? mine : "");
            break;
        case ND_F_MOUSE: nc_on[NF_MOUSE] ^= 1; break;
        default: id = what;
        }
    }
    nv_ask.menu = 0;
    free (mine);
    free (bn_suggestions);
    bn_suggestions = NULL;
    return id;
}

/* 'Y', 'N', 'A' when ALL is an answer too, or 0 for Cancel. */
static int
nq_yes_no (int all, const char *format, ...)
{
    char question[512];
    int answer = -1;
    va_list ap;
    va_start (ap, format);
    vsnprintf (question, sizeof question, format, ap);
    va_end (ap);
    nq_clear ();
    while (answer < 0) {
        struct nr_event e;
        nv_ask.menu = NM_YESNO;
        nv_ask.text = question;
        nv_ask.all = all;
        bn_render ();
        nr_next (&e);
        if (e.code == NR_NONE && !bn_term_signal) continue;
        if (e.code == NR_NONE || e.code == NR_END || nr_function (NM_YESNO, &e) == ND_CANCEL) { answer = 0; break; }
        if (nr_recording && nr_nmacro < NR_MACRO_MAX) nr_macro[nr_nmacro++] = e;
        int c = e.code == NR_TEXT ? toupper ((unsigned char) e.text[0]) : e.code < 32 && e.code > 0 ? e.code + '@' : 0;
        if (c == 'Y' || c == 'N' || (c == 'A' && all)) answer = c;
        else bn_write ("\a");
    }
    nv_ask.menu = 0;
    return answer;
}
#endif
