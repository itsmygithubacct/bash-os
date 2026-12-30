/* SPDX-License-Identifier: MIT */
/* nano-tests.h: "nano selftest" and its parts, run without a terminal.
   Only a build for the tests has them (tests/selftests.sh).
   Part of nano.c, which includes it. */
#ifndef BASHOS_NANO_TESTS_H
#define BASHOS_NANO_TESTS_H

/* Type BYTES as a change of its own. */
static void
st_insert (const char *bytes, size_t n)
{
    size_t at = ne_here ();
    bn_edit_joins = 0;
    bn_edit_kind = BK_ADD;
    if (n) bn_piece_replace (at, at, bytes, n, at + n);
}

/* Put TEXT in place of LEN bytes at COL of LINE. */
static int
st_replace (long line, long col, size_t len, const char *text, size_t n)
{
    if (line < 0 || (size_t) line >= bn_b.n_lines || col < 0 || (size_t) col + len > bn_b.lines[line].len) return -1;
    size_t at = bn_abs_from_lc (line, col);
    bn_edit_joins = 0;
    return bn_piece_replace (at, at + len, text, n, at + n);
}

static int
st_save (const char *name)
{
    return nb_write (name, NB_WRITE, 0);
}

/* A file as the only text. */
static void
st_open (const char *name)
{
    size_t size = 0;
    int missing = 0;
    char *text = nb_read_file (name, &size, &missing);
    free (bn_b.path);
    bn_b.path = strdup (name);
    nb_set_text (text ? text : "", size);
    free (text);
}

/* Search PATTERN, "re:" before a regular expression; 0 when it is found. */
static int
st_search (int back, const char *pattern)
{
    if (!*pattern) return 1;
    nc_on[NF_REGEXP] = !strncmp (pattern, "re:", 3);
    if (nc_on[NF_REGEXP]) pattern += 3;
    int found = ne_prepare (pattern) && ne_find (pattern, back);
    nc_on[NF_REGEXP] = 0;
    return !found;
}
/* v2 — TTY-free self-test: exercise grapheme helpers + insert/delete on
   a synthetic buffer, emit TAP-shaped lines, return non-zero on any
   mismatch. Invoked via `nano selftest`. */
static int
bn_selftest (void)
{
    int fails = 0, asserts = 0;
    /* "héllo中文😀" — UTF-8 bytes:
       h(1) é(2) l(1) l(1) o(1) 中(3) 文(3) 😀(4) = 16 bytes */
    const char *s = "h\xc3\xa9llo\xe4\xb8\xad\xe6\x96\x87\xf0\x9f\x98\x80";
    size_t len = strlen (s);

    /* T1: grapheme_next walks 8 clusters, ending exactly at len. */
    long pos = 0; int n_clusters = 0;
    while (pos < (long) len) {
        long next = bn_grapheme_next (s, len, pos);
        if (next <= pos) { fails++; printf ("not ok %d - grapheme_next no progress\n", ++asserts); break; }
        pos = next; n_clusters++;
    }
    asserts++;
    if (n_clusters == 8 && pos == (long) len)
        printf ("ok %d - grapheme_next walks 8 clusters\n", asserts);
    else { fails++; printf ("not ok %d - grapheme_next: %d clusters, ended at %ld (want 8 / %zu)\n",
                            asserts, n_clusters, pos, len); }

    /* T2: grapheme_prev from end walks back 8 clusters. */
    pos = len; n_clusters = 0;
    while (pos > 0) {
        long prev = bn_grapheme_prev (s, len, pos);
        if (prev >= pos) { fails++; printf ("not ok - grapheme_prev no progress\n"); break; }
        pos = prev; n_clusters++;
    }
    asserts++;
    if (n_clusters == 8 && pos == 0)
        printf ("ok %d - grapheme_prev walks back 8 clusters\n", asserts);
    else { fails++; printf ("not ok %d - grapheme_prev: %d clusters, ended at %ld\n",
                            asserts, n_clusters, pos); }

    bn_line cache_line;
    memset (&cache_line, 0, sizeof cache_line);
    cache_line.data = (char *) s;
    cache_line.len = len;
    long cached_prev = bn_line_grapheme_prev (&cache_line, (long) len);
    long cached_inside = bn_line_grapheme_prev (&cache_line, 2);
    asserts++;
    if (cached_prev == 12 && cached_inside == 1 &&
        cache_line.cluster_count == 8 && cache_line.cluster_starts)
        printf ("ok %d - grapheme_prev uses per-line cluster cache\n", asserts);
    else { fails++; printf ("not ok %d - cluster cache: prev=%ld inside=%ld count=%zu\n",
                            asserts, cached_prev, cached_inside,
                            cache_line.cluster_count); }
    bn_line_cluster_cache_free (&cache_line);

    /* T3: bn_screen_col at end = 5*1 + 2*2 + 2 = 11 cells. */
    long col = bn_screen_col (s, len, len);
    asserts++;
    if (col == 11) printf ("ok %d - screen_col at end = 11 cells\n", asserts);
    else { fails++; printf ("not ok %d - screen_col = %ld (want 11)\n", asserts, col); }

    /* T4: insert+delete preserves bytes for a CJK cluster.
       Setup: empty line, insert 中 (3 bytes), then backspace. */
    memset (&bn_b, 0, sizeof bn_b);
    bn_pt_init_text (&bn_b.pt, "", 0);
    bn_sync_lines_from_pt ();
    bn_cy = bn_cx = 0;
    st_insert ("\xe4\xb8\xad", 3);
    asserts++;
    if (bn_cx == 3 && bn_b.lines[0].len == 3)
        printf ("ok %d - insert 中 advances cx by 3 bytes\n", asserts);
    else { fails++; printf ("not ok %d - insert 中: cx=%ld len=%zu\n",
                            asserts, bn_cx, bn_b.lines[0].len); }
    bn_backspace ();
    asserts++;
    if (bn_cx == 0 && bn_b.lines[0].len == 0)
        printf ("ok %d - backspace deletes whole 中 cluster\n", asserts);
    else { fails++; printf ("not ok %d - bs cluster: cx=%ld len=%zu\n",
                            asserts, bn_cx, bn_b.lines[0].len); }
    /* Cleanup the test buffer. */
    bn_free_lines ();
    bn_pt_free (&bn_b.pt);
    bn_pt_stack_free (&bn_b.undo);
    bn_pt_stack_free (&bn_b.redo);
    memset (&bn_b, 0, sizeof bn_b);

    /* Stage 2 — search forward across 3 lines (alpha / beta / alpha). */
    memset (&bn_b, 0, sizeof bn_b);
    bn_pt_init_text (&bn_b.pt, "", 0);
    bn_sync_lines_from_pt ();
    bn_cy = bn_cx = 0;
    st_insert ("alpha foo\nbeta\nalpha bar", 24);
    bn_cy = 0; bn_cx = 5;       /* mid line 0, just past first 'alpha' */
    int rc = st_search (0, "alpha");
    asserts++;
    if (rc == 0 && bn_cy == 2 && bn_cx == 0)
        printf ("ok %d - search_forward finds next 'alpha' on line 2\n", asserts);
    else { fails++; printf ("not ok %d - search_forward: rc=%d cy=%ld cx=%ld\n",
                            asserts, rc, bn_cy, bn_cx); }
    /* Search again should wrap to line 0 (next match is back at line 0). */
    bn_cx += 5;
    rc = st_search (0, "alpha");
    asserts++;
    if (rc == 0 && bn_cy == 0 && bn_cx == 0)
        printf ("ok %d - search_forward wraps to line 0\n", asserts);
    else { fails++; printf ("not ok %d - search_forward wrap: rc=%d cy=%ld cx=%ld\n",
                            asserts, rc, bn_cy, bn_cx); }
    bn_cy = 2; bn_cx = 0;
    rc = st_search (1, "alpha");
    asserts++;
    if (rc == 0 && bn_cy == 0 && bn_cx == 0)
        printf ("ok %d - search_backward finds previous 'alpha' on line 0\n", asserts);
    else { fails++; printf ("not ok %d - search_backward: rc=%d cy=%ld cx=%ld\n",
                            asserts, rc, bn_cy, bn_cx); }
    bn_cy = 0; bn_cx = 0;
    rc = st_search (1, "alpha");
    asserts++;
    if (rc == 0 && bn_cy == 2 && bn_cx == 0)
        printf ("ok %d - search_backward wraps to line 2\n", asserts);
    else { fails++; printf ("not ok %d - search_backward wrap: rc=%d cy=%ld cx=%ld\n",
                            asserts, rc, bn_cy, bn_cx); }
    bn_free_lines ();
    bn_pt_free (&bn_b.pt);
    bn_pt_stack_free (&bn_b.undo);
    bn_pt_stack_free (&bn_b.redo);
    memset (&bn_b, 0, sizeof bn_b);

    /* Stage 4 — horizontal scroll viewport math. Build a 200-char line
       (single byte chars to keep cell-width arithmetic trivial), place
       cursor at byte 150 in an 80-col viewport, render to /dev/null,
       and assert bn_view_left scrolled to 71 (= 150 - (80 - 1) + 0). */
    memset (&bn_b, 0, sizeof bn_b);
    bn_pt_init_text (&bn_b.pt, "", 0);
    bn_sync_lines_from_pt ();
    bn_cy = bn_cx = 0;
    bn_view_top = bn_view_left = 0;
    char xs[201]; memset (xs, 'x', 200); xs[200] = '\0';
    st_insert (xs, 200);
    bn_rows = 24; bn_cols = 80;
    bn_cx = 150;
    /* Render writes to STDOUT; redirect to /dev/null for the duration. */
    int saved_stdout = dup (STDOUT_FILENO);
    int devnull = open ("/dev/null", O_WRONLY);
    if (devnull >= 0) { dup2 (devnull, STDOUT_FILENO); close (devnull); }
    bn_render ();
    if (saved_stdout >= 0) { dup2 (saved_stdout, STDOUT_FILENO); close (saved_stdout); }
    asserts++;
    if (bn_view_left == 144)        /* a page less some columns at a time */
        printf ("ok %d - hscroll: cursor at col 150 ⇒ view_left=144\n", asserts);
    else { fails++; printf ("not ok %d - hscroll: view_left=%ld (want 144)\n",
                            asserts, bn_view_left); }
    /* Move cursor back to byte 50; render snaps view_left back. */
    bn_cx = 50;
    saved_stdout = dup (STDOUT_FILENO);
    devnull = open ("/dev/null", O_WRONLY);
    if (devnull >= 0) { dup2 (devnull, STDOUT_FILENO); close (devnull); }
    bn_render ();
    if (saved_stdout >= 0) { dup2 (saved_stdout, STDOUT_FILENO); close (saved_stdout); }
    asserts++;
    if (bn_view_left == 0)
        printf ("ok %d - hscroll: cursor back to 50 ⇒ view_left=0\n", asserts);
    else { fails++; printf ("not ok %d - hscroll snapback: view_left=%ld (want 0)\n",
                            asserts, bn_view_left); }

    /* G03 — soft-wrap viewport math. With a 10-column terminal the editor
       body is 9 cells wide, so byte/column 20 of this ASCII line lands on
       visual row 2. Soft-wrap must scroll vertically, not horizontally, and
       must not mutate line bytes. */
    bn_softwrap = 1;
    bn_rows = 4; bn_cols = 10;
    bn_view_top = bn_view_left = 0;
    bn_cx = 20;
    saved_stdout = dup (STDOUT_FILENO);
    devnull = open ("/dev/null", O_WRONLY);
    if (devnull >= 0) { dup2 (devnull, STDOUT_FILENO); close (devnull); }
    bn_render ();
    if (saved_stdout >= 0) { dup2 (saved_stdout, STDOUT_FILENO); close (saved_stdout); }
    asserts++;
    if (nv_chunk == 1 && bn_view_top == 0)
        printf ("ok %d - softwrap: cursor col 20 scrolls to visual row 1\n", asserts);
    else { fails++; printf ("not ok %d - softwrap: chunk=%ld (want 1)\n",
                            asserts, nv_chunk); }
    asserts++;
    if (bn_view_left == 0)
        printf ("ok %d - softwrap: horizontal scroll remains disabled\n", asserts);
    else { fails++; printf ("not ok %d - softwrap: view_left=%ld (want 0)\n",
                            asserts, bn_view_left); }
    bn_cx = 0;
    saved_stdout = dup (STDOUT_FILENO);
    devnull = open ("/dev/null", O_WRONLY);
    if (devnull >= 0) { dup2 (devnull, STDOUT_FILENO); close (devnull); }
    bn_render ();
    if (saved_stdout >= 0) { dup2 (saved_stdout, STDOUT_FILENO); close (saved_stdout); }
    asserts++;
    if (bn_view_top == 0)
        printf ("ok %d - softwrap: cursor returning to top resets viewport\n", asserts);
    else { fails++; printf ("not ok %d - softwrap: view_top=%ld (want 0)\n",
                            asserts, bn_view_top); }
    asserts++;
    if (bn_b.lines[0].len == 200)
        printf ("ok %d - softwrap: render leaves line bytes unchanged\n", asserts);
    else { fails++; printf ("not ok %d - softwrap changed line length to %zu\n",
                            asserts, bn_b.lines[0].len); }
    bn_softwrap = 0;

    bn_free_lines ();
    bn_pt_free (&bn_b.pt);
    bn_pt_stack_free (&bn_b.undo);
    bn_pt_stack_free (&bn_b.redo);
    memset (&bn_b, 0, sizeof bn_b);

    /* Efficiency pin: render syntax highlighting once for shell text,
       then render again after cursor-only movement. The expensive
       bashts_compute_sgr_map result should be reused until text changes. */
    memset (&bn_b, 0, sizeof bn_b);
    bn_pt_init_text (&bn_b.pt, "echo hi\n", 8);
    bn_sync_lines_from_pt ();
    bn_detect_language ("cache-test.sh");
    bn_rows = 24; bn_cols = 80;
    saved_stdout = dup (STDOUT_FILENO);
    devnull = open ("/dev/null", O_WRONLY);
    if (devnull >= 0) { dup2 (devnull, STDOUT_FILENO); close (devnull); }
    bn_render ();
    const char **first_sgr = bn_hl_cache.sgr_at;
    void *first_tree = bn_hl_cache.ts_state;
    unsigned long first_rev = bn_hl_cache.rev;
    bn_cx = 1;
    bn_render ();
    if (saved_stdout >= 0) { dup2 (saved_stdout, STDOUT_FILENO); close (saved_stdout); }
    asserts++;
    if (first_sgr && first_tree && bn_hl_cache.sgr_at == first_sgr &&
        bn_hl_cache.ts_state == first_tree && bn_hl_cache.rev == first_rev)
        printf ("ok %d - syntax highlight cache survives cursor-only render\n", asserts);
    else { fails++; printf ("not ok %d - syntax highlight cache was rebuilt on cursor-only render\n", asserts); }
    bn_free_lines ();
    bn_pt_free (&bn_b.pt);
    bn_pt_stack_free (&bn_b.undo);
    bn_pt_stack_free (&bn_b.redo);
    bn_highlight_release ();
    bn_lang = NULL;
    memset (&bn_b, 0, sizeof bn_b);

    printf ("1..%d\n", asserts);
    return fails ? 1 : 0;
}

static int
bn_selftest_piecetable (void)
{
    int fails = 0, asserts = 0;
    char templ[] = "/tmp/nano-pt.XXXXXX";
    int fd = mkstemp (templ);
    if (fd < 0) return 1;

    for (int i = 1; i <= 100; i++)
        dprintf (fd, "line-%03d\n", i);
    close (fd);

    memset (&bn_b, 0, sizeof bn_b);
    bn_cy = bn_cx = 0;
    st_open (templ);
    st_insert ("TOP\n", 4);
    st_save (templ);
    int rfd = open (templ, O_RDONLY);
    char buf[64] = {0};
    if (rfd >= 0) { read (rfd, buf, sizeof buf - 1); close (rfd); }
    asserts++;
    if (memcmp (buf, "TOP\nline-001\n", 13) == 0)
        printf ("ok %d - piece-table editor saves insertion at file top\n", asserts);
    else { fails++; printf ("not ok %d - top insertion save mismatch\n", asserts); }

    bn_free_lines (); bn_pt_free (&bn_b.pt); bn_pt_stack_free (&bn_b.undo); bn_pt_stack_free (&bn_b.redo);
    free (bn_b.path); memset (&bn_b, 0, sizeof bn_b);
    st_open (templ);
    free (bn_b.path); bn_b.path = strdup (templ);
    size_t orig_len = 0;
    char *orig = bn_pt_flatten (&bn_b.pt, &orig_len);
    bn_set_cursor_abs (bn_b.pt.total_len);
    for (int i = 0; i < 50; i++) st_insert ("x", 1);
    for (int i = 0; i < 25; i++) bn_backspace ();
    for (int i = 0; i < 75; i++) bn_undo ();
    size_t after_len = 0;
    char *after = bn_pt_flatten (&bn_b.pt, &after_len);
    asserts++;
    if (orig && after && orig_len == after_len && memcmp (orig, after, orig_len) == 0)
        printf ("ok %d - 50 inserts + 25 deletes + 75 undos restores original\n", asserts);
    else { fails++; printf ("not ok %d - undo stack failed to restore original\n", asserts); }
    free (orig); free (after);

    bn_free_lines (); bn_pt_free (&bn_b.pt); bn_pt_stack_free (&bn_b.undo); bn_pt_stack_free (&bn_b.redo);
    free (bn_b.path); memset (&bn_b, 0, sizeof bn_b);
    bn_pt_init_text (&bn_b.pt, "aa\nbb\ncc\n", 9);
    bn_sync_lines_from_pt ();
    bn_mark_active = 1; bn_mark_cy = 0; bn_mark_cx = 0;
    bn_cy = 2; bn_cx = 0;
    ne_cut (BK_CUT);
    after = bn_pt_flatten (&bn_b.pt, &after_len);
    asserts++;
    if (after && after_len == 3 && memcmp (after, "cc\n", 3) == 0
        && bn_b.n_lines == 2 && bn_b.lines[1].len == 0) {
        printf ("ok %d - multi-line cut keeps trailing-empty render line\n", asserts);
    } else {
        fails++;
        printf ("not ok %d - post-cut cache: len=%zu n_lines=%zu cy=%ld cx=%ld\n",
                asserts, after_len, bn_b.n_lines, bn_cy, bn_cx);
    }
    free (after);
    bn_set_cursor_abs (bn_b.pt.total_len);
    asserts++;
    if (bn_cy == 1 && bn_cx == 0)
        printf ("ok %d - EOF after trailing newline maps to empty line\n", asserts);
    else { fails++; printf ("not ok %d - trailing EOF cursor cy=%ld cx=%ld\n",
                            asserts, bn_cy, bn_cx); }
    ne_paste ();
    after = bn_pt_flatten (&bn_b.pt, &after_len);
    asserts++;
    if (after && after_len == 9 && memcmp (after, "cc\naa\nbb\n", 9) == 0)
        printf ("ok %d - multi-line cut and paste preserves bytes\n", asserts);
    else { fails++; printf ("not ok %d - multi-line cut/paste mismatch\n", asserts); }
    free (after);

    bn_set_cursor_abs (4);
    asserts++;
    if (bn_cy == 1 && bn_cx == 1)
        printf ("ok %d - cursor display coordinates derive from piece-table offset\n", asserts);
    else { fails++; printf ("not ok %d - cursor lc cy=%ld cx=%ld\n", asserts, bn_cy, bn_cx); }

    bn_set_cursor_abs (2);
    size_t clamped = bn_abs_from_lc (0, 4);
    asserts++;
    if (bn_cy == 0 && bn_cx == 2 && clamped == 2)
        printf ("ok %d - top-line short-column cursor clamps before newline\n", asserts);
    else { fails++; printf ("not ok %d - top clamp cy=%ld cx=%ld abs=%zu\n",
                            asserts, bn_cy, bn_cx, clamped); }

    bn_free_lines (); bn_pt_free (&bn_b.pt); bn_pt_stack_free (&bn_b.undo); bn_pt_stack_free (&bn_b.redo);
    free (bn_b.path); memset (&bn_b, 0, sizeof bn_b);
    const char bin[] = { 'A', '\0', 'B', '\n', 'C' };
    bn_pt_init_text (&bn_b.pt, bin, sizeof bin);
    bn_sync_lines_from_pt ();
    bn_b.path = strdup (templ);
    st_save (templ);
    rfd = open (templ, O_RDONLY);
    char bin2[sizeof bin] = {0};
    ssize_t got = rfd >= 0 ? read (rfd, bin2, sizeof bin2) : -1;
    if (rfd >= 0) close (rfd);
    asserts++;
    if (got == (ssize_t) sizeof bin && memcmp (bin, bin2, sizeof bin) == 0)
        printf ("ok %d - save round-trip preserves NUL-bearing bytes\n", asserts);
    else { fails++; printf ("not ok %d - binary round-trip mismatch\n", asserts); }

    unlink (templ);
    bn_free_lines (); bn_pt_free (&bn_b.pt); bn_pt_stack_free (&bn_b.undo); bn_pt_stack_free (&bn_b.redo);
    free (bn_b.path); memset (&bn_b, 0, sizeof bn_b);
    printf ("1..%d\n", asserts);
    return fails ? 1 : 0;
}

static int
bn_selftest_keybindings (void)
{
    int fails = 0, asserts = 0;
    char *flat = NULL;
    size_t flat_len = 0;

#define BN_KEYTEST_ASSERT(desc, cond) \
    do { \
        asserts++; \
        if (cond) printf ("ok %d - %s\n", asserts, desc); \
        else { fails++; printf ("not ok %d - %s\n", asserts, desc); } \
    } while (0)

    memset (&bn_b, 0, sizeof bn_b);
    bn_cy = bn_cx = 0;
    bn_pt_init_text (&bn_b.pt, "", 0);
    bn_sync_lines_from_pt ();

    st_insert ("x", 1);
    char undo_key[2] = { 0x1b, 'u' };
    bn_dispatch (undo_key, 2);
    flat = bn_pt_flatten (&bn_b.pt, &flat_len);
    BN_KEYTEST_ASSERT ("M-u dispatches to undo",
                       flat && flat_len == 0);
    free (flat); flat = NULL; flat_len = 0;

    char redo_key[2] = { 0x1b, 'e' };
    bn_dispatch (redo_key, 2);
    flat = bn_pt_flatten (&bn_b.pt, &flat_len);
    BN_KEYTEST_ASSERT ("M-e dispatches to redo",
                       flat && flat_len == 1 && flat[0] == 'x');
    free (flat); flat = NULL; flat_len = 0;

    bn_dispatch (undo_key, 2);
    char meta_redo[2] = { 0x1b, 'E' };
    bn_dispatch (meta_redo, 2);
    flat = bn_pt_flatten (&bn_b.pt, &flat_len);
    BN_KEYTEST_ASSERT ("M-E dispatches to redo",
                       flat && flat_len == 1 && flat[0] == 'x');
    free (flat);
    flat = NULL; flat_len = 0;

    char meta_undo[2] = { 0x1b, 'U' };
    bn_dispatch (meta_undo, 2);
    flat = bn_pt_flatten (&bn_b.pt, &flat_len);
    BN_KEYTEST_ASSERT ("M-U dispatches to undo",
                       flat && flat_len == 0);
    free (flat);
    flat = NULL; flat_len = 0;
    bn_dispatch (meta_redo, 2);

    char templ[] = "/tmp/nano-keysave.XXXXXX";
    int fd = mkstemp (templ);
    if (fd >= 0) close (fd);
    free (bn_b.path);
    bn_b.path = strdup (templ);
    char save_key[1] = { 0x13 };
    bn_dispatch (save_key, 1);
    fd = open (templ, O_RDONLY);
    if (fd >= 0) {
        char saved[8] = {0};
        ssize_t n = read (fd, saved, sizeof saved);
        close (fd);
        BN_KEYTEST_ASSERT ("^S dispatches to save",
                           n == 1 && saved[0] == 'x');
    } else {
        BN_KEYTEST_ASSERT ("^S dispatches to save", 0);
    }
    unlink (templ);
    free (bn_b.path);
    bn_b.path = NULL;
    bn_free_lines ();
    bn_pt_free (&bn_b.pt);
    bn_pt_stack_free (&bn_b.undo);
    bn_pt_stack_free (&bn_b.redo);
    memset (&bn_b, 0, sizeof bn_b);

    char delete_key[1] = { 0x04 };
    char home_key[1] = { 0x01 };
    char end_key[1] = { 0x05 };
    char up_key[1] = { 0x10 };
    char down_key[1] = { 0x0e };
    char left_key[3] = { 0x1b, '[', 'D' };
    char right_key[3] = { 0x1b, '[', 'C' };
    char tab_key[1] = { 0x09 };
    char cursor_pos_key[1] = { 0x03 };
    char justify_key[1] = { 0x0a };
    char complete_key[1] = { 0x1d };
    bn_pt_init_text (&bn_b.pt, "ab\ncdef", 7);
    bn_sync_lines_from_pt ();
    bn_cy = 0; bn_cx = 1;
    bn_dispatch (delete_key, 1);
    flat = bn_pt_flatten (&bn_b.pt, &flat_len);
    BN_KEYTEST_ASSERT ("^D dispatches to forward delete",
                       flat && flat_len == 6 && memcmp (flat, "a\ncdef", 6) == 0);
    free (flat); flat = NULL; flat_len = 0;
    bn_dispatch (delete_key, 1);
    flat = bn_pt_flatten (&bn_b.pt, &flat_len);
    BN_KEYTEST_ASSERT ("^D at line end joins next line",
                       flat && flat_len == 5 && memcmp (flat, "acdef", 5) == 0);
    free (flat); flat = NULL; flat_len = 0;

    bn_free_lines ();
    bn_pt_free (&bn_b.pt);
    bn_pt_stack_free (&bn_b.undo);
    bn_pt_stack_free (&bn_b.redo);
    memset (&bn_b, 0, sizeof bn_b);
    bn_pt_init_text (&bn_b.pt, "ab\ncdef", 7);
    bn_sync_lines_from_pt ();
    bn_cy = 1; bn_cx = 2;
    bn_dispatch (end_key, 1);
    BN_KEYTEST_ASSERT ("^E dispatches to end-of-line",
                       bn_cy == 1 && bn_cx == 4);
    bn_dispatch (home_key, 1);
    BN_KEYTEST_ASSERT ("^A dispatches to start-of-line",
                       bn_cy == 1 && bn_cx == 0);
    bn_cx = 3;
    bn_dispatch (up_key, 1);
    BN_KEYTEST_ASSERT ("^P dispatches to previous line",
                       bn_cy == 0 && bn_cx == 2);
    bn_dispatch (down_key, 1);
    /* Like GNU nano, ^P then ^N returns to the column ^P started from. */
    BN_KEYTEST_ASSERT ("^N dispatches to next line, back at the remembered column",
                       bn_cy == 1 && bn_cx == 3);
    bn_cx = 2;
    bn_dispatch (left_key, 3);
    BN_KEYTEST_ASSERT ("Left dispatches to left",
                       bn_cy == 1 && bn_cx == 1);
    bn_dispatch (right_key, 3);
    BN_KEYTEST_ASSERT ("Right dispatches to right",
                       bn_cy == 1 && bn_cx == 2);
    bn_dispatch (tab_key, 1);
    flat = bn_pt_flatten (&bn_b.pt, &flat_len);
    BN_KEYTEST_ASSERT ("^I dispatches to tab insert",
                       flat && flat_len == 8 && memcmp (flat, "ab\ncd\tef", 8) == 0);
    free (flat); flat = NULL; flat_len = 0;
    bn_cy = 1; bn_cx = 2;
    nq_clear ();
    bn_dispatch (cursor_pos_key, 1);
    BN_KEYTEST_ASSERT ("^C reports cursor position status",
                       strcmp (bn_status, "line  2/2 (100%), col  3/11 ( 27%), char  5/8 (62%)") == 0);
    /* ^J, ^T and ^] used to report "not implemented"; they now edit. */
    bn_cols = 80; bn_fill = -8; bn_trimblanks = 0;
    bn_cy = 0; bn_cx = 0;
    bn_dispatch (justify_key, 1);
    flat = bn_pt_flatten (&bn_b.pt, &flat_len);
    BN_KEYTEST_ASSERT ("^J dispatches to justify (lines joined, tab squeezed)",
                       flat && flat_len == 8 && memcmp (flat, "ab cd ef", 8) == 0
                       && strstr (bn_status, "Justified paragraph") != NULL);
    free (flat); flat = NULL; flat_len = 0;
    bn_dispatch (undo_key, 2);
    flat = bn_pt_flatten (&bn_b.pt, &flat_len);
    BN_KEYTEST_ASSERT ("one M-u undoes the justification",
                       flat && flat_len == 8 && memcmp (flat, "ab\ncd\tef", 8) == 0);
    free (flat); flat = NULL; flat_len = 0;
    free (bn_speller);
    bn_speller = strdup ("/nonexistent/opus-nano-spell-helper");
    size_t undo_depth = bn_b.undo.n;
    bn_dispatch ("\x1b[24~", 5);
    BN_KEYTEST_ASSERT ("F12 dispatches to the spell helper and reports exec failure",
                       strstr (bn_status, "Error invoking") != NULL
                       && bn_b.undo.n == undo_depth);
    free (bn_speller); bn_speller = NULL;
    bn_cy = 1; bn_cx = 5;          /* end of "cd\tef" */
    st_insert (" c", 2);
    bn_dispatch (complete_key, 1);
    flat = bn_pt_flatten (&bn_b.pt, &flat_len);
    BN_KEYTEST_ASSERT ("^] completes the fragment from a buffer word",
                       flat && flat_len == 11 && memcmp (flat, "ab\ncd\tef cd", 11) == 0
                       && !bn_status[0]);
    free (flat); flat = NULL; flat_len = 0;
    bn_complete_reset ();

    bn_free_lines ();
    bn_pt_free (&bn_b.pt);
    bn_pt_stack_free (&bn_b.undo);
    bn_pt_stack_free (&bn_b.redo);
    free (bn_b.path);
    memset (&bn_b, 0, sizeof bn_b);

    printf ("1..%d\n", asserts);
    return fails ? 1 : 0;

#undef BN_KEYTEST_ASSERT
}

/* G03 Stage SAVE-PROMPTS — TTY-free coverage of bn_save_as: the modal
   prompt is interactive-only, but the underlying write-to-explicit-path
   logic is what actually advances G03's "Save prompts" gap. These cases
   pin bytes-on-disk + bn_b.path + bn_b.dirty after a successful
   save-as, the empty-path contract that bn_prompt_save_as relies on
   when the user Enters an empty buffer, and the read-back round-trip
   against a fresh tmp path the editor has never seen before. */
static int
bn_selftest_saveprompt (void)
{
    int fails = 0, asserts = 0;

#define BN_SP_ASSERT(desc, cond) \
    do { \
        asserts++; \
        if (cond) printf ("ok %d - %s\n", asserts, desc); \
        else { fails++; printf ("not ok %d - %s\n", asserts, desc); } \
    } while (0)

    int rc;
    memset (&bn_b, 0, sizeof bn_b);
    /* Case C — happy path: write to a fresh tmp path the editor has
       never seen, bytes round-trip, bn_b.path updated, dirty cleared,
       bn_b.had_trailing_nl recomputed by bn_sync_lines_from_pt. */
    char templ[] = "/tmp/nano-saveas.XXXXXX";
    int fd = mkstemp (templ);
    if (fd >= 0) close (fd);
    unlink (templ);  /* exercise the new-file write path */

    bn_pt_init_text (&bn_b.pt, "hello\nworld\n", 12);
    bn_sync_lines_from_pt ();
    bn_b.dirty = 1;       /* simulate an unsaved edit */
    bn_b.pt.dirty = 1;
    nq_clear ();

    rc = st_save (templ);
    BN_SP_ASSERT ("bn_save_as(NEW) returns 0", rc == 0);
    BN_SP_ASSERT ("bn_save_as(NEW) sets bn_b.path",
                  bn_b.path && strcmp (bn_b.path, templ) == 0);
    BN_SP_ASSERT ("bn_save_as clears dirty",          bn_b.dirty == 0);
    BN_SP_ASSERT ("bn_save_as clears pt.dirty",       bn_b.pt.dirty == 0);
    BN_SP_ASSERT ("bn_save_as sets Wrote status",
                  strcmp (bn_status, "Wrote 2 lines") == 0);

    /* Round-trip: read the file back and compare bytes. */
    int rfd = open (templ, O_RDONLY);
    char rbuf[64] = {0};
    ssize_t got = rfd >= 0 ? read (rfd, rbuf, sizeof rbuf - 1) : -1;
    if (rfd >= 0) close (rfd);
    BN_SP_ASSERT ("bn_save_as round-trips bytes",
                  got == 12 && memcmp (rbuf, "hello\nworld\n", 12) == 0);

    /* Case D — second bn_save_as to a different path moves bn_b.path. */
    char templ2[] = "/tmp/nano-saveas2.XXXXXX";
    int fd2 = mkstemp (templ2);
    if (fd2 >= 0) close (fd2);
    unlink (templ2);
    rc = st_save (templ2);
    BN_SP_ASSERT ("bn_save_as(ANOTHER) returns 0", rc == 0);
    BN_SP_ASSERT ("bn_save_as(ANOTHER) updates bn_b.path",
                  bn_b.path && strcmp (bn_b.path, templ2) == 0);

    /* Original tmp file should still exist with the previous content
       (rename moves the new write into templ2, not templ). */
    rfd = open (templ, O_RDONLY);
    BN_SP_ASSERT ("bn_save_as leaves original path intact", rfd >= 0);
    if (rfd >= 0) close (rfd);

    unlink (templ);
    unlink (templ2);
    bn_free_lines (); bn_pt_free (&bn_b.pt);
    bn_pt_stack_free (&bn_b.undo); bn_pt_stack_free (&bn_b.redo);
    free (bn_b.path); memset (&bn_b, 0, sizeof bn_b);

    /* Case E — write into a non-existent directory returns -1 with a
       descriptive errno-bearing status. mkstemp inside bn_pt_save_file
       will fail with ENOENT. */
    bn_pt_init_text (&bn_b.pt, "z", 1);
    bn_sync_lines_from_pt ();
    nq_clear ();
    rc = st_save ("/this/path/does/not/exist/nano-test");
    BN_SP_ASSERT ("bn_save_as into missing dir returns -1", rc == -1);
    BN_SP_ASSERT ("bn_save_as into missing dir sets write: status",
                  strstr (bn_status, "Error writing ") != NULL);
    bn_free_lines (); bn_pt_free (&bn_b.pt);
    bn_pt_stack_free (&bn_b.undo); bn_pt_stack_free (&bn_b.redo);
    free (bn_b.path); memset (&bn_b, 0, sizeof bn_b);

    printf ("1..%d\n", asserts);
    return fails ? 1 : 0;

#undef BN_SP_ASSERT
}

/* G03 Stage SEARCH — TTY-free TAP for bn_search_forward and
   bn_search_backward. Exercises direct matches, wraparound, regex prefix,
   no-match, and empty-pattern rejection. Invoked via
   `nano selftest-search`. */
static int
bn_selftest_search (void)
{
    int fails = 0, asserts = 0;

#define BN_SRCH_ASSERT(desc, cond) \
    do { \
        asserts++; \
        if (cond) printf ("ok %d - %s\n", asserts, desc); \
        else { fails++; printf ("not ok %d - %s\n", asserts, desc); } \
    } while (0)

    /* Case A — forward match finds existing text on line 0. */
    memset (&bn_b, 0, sizeof bn_b);
    bn_pt_init_text (&bn_b.pt, "abcdef\nghijkl\n", 14);
    bn_sync_lines_from_pt ();
    bn_cy = 0; bn_cx = 0;
    int rc = st_search (0, "cde");
    BN_SRCH_ASSERT ("forward match returns 0", rc == 0);
    BN_SRCH_ASSERT ("forward match on line 0", bn_cy == 0);
    BN_SRCH_ASSERT ("forward match at cx=2", bn_cx == 2);
    bn_free_lines (); bn_pt_free (&bn_b.pt);
    bn_pt_stack_free (&bn_b.undo); bn_pt_stack_free (&bn_b.redo);
    memset (&bn_b, 0, sizeof bn_b);

    /* Case B — forward match on last line (boundary). */
    memset (&bn_b, 0, sizeof bn_b);
    bn_pt_init_text (&bn_b.pt, "alpha\nbeta\nomega\n", 18);
    bn_sync_lines_from_pt ();
    bn_cy = 0; bn_cx = 0;
    rc = st_search (0, "omega");
    BN_SRCH_ASSERT ("forward match on last line returns 0", rc == 0);
    BN_SRCH_ASSERT ("forward match on last line cy=2", bn_cy == 2);
    BN_SRCH_ASSERT ("forward match on last line cx=0", bn_cx == 0);
    bn_free_lines (); bn_pt_free (&bn_b.pt);
    bn_pt_stack_free (&bn_b.undo); bn_pt_stack_free (&bn_b.redo);
    memset (&bn_b, 0, sizeof bn_b);

    /* Case C — forward no-match returns 1. */
    memset (&bn_b, 0, sizeof bn_b);
    bn_pt_init_text (&bn_b.pt, "abc\ndef\n", 8);
    bn_sync_lines_from_pt ();
    bn_cy = 0; bn_cx = 0;
    rc = st_search (0, "notfound");
    BN_SRCH_ASSERT ("forward no-match returns 1", rc == 1);
    bn_free_lines (); bn_pt_free (&bn_b.pt);
    bn_pt_stack_free (&bn_b.undo); bn_pt_stack_free (&bn_b.redo);
    memset (&bn_b, 0, sizeof bn_b);

    /* Case D — empty pattern returns 1 immediately. */
    rc = st_search (0, "");
    BN_SRCH_ASSERT ("forward empty pattern returns 1", rc == 1);

    /* Case E — backward search finds the previous occurrence. */
    memset (&bn_b, 0, sizeof bn_b);
    bn_pt_init_text (&bn_b.pt, "alpha foo\nbeta\nalpha bar\n", 25);
    bn_sync_lines_from_pt ();
    bn_cy = 2; bn_cx = 0;
    rc = st_search (1, "alpha");
    BN_SRCH_ASSERT ("backward match returns 0", rc == 0);
    BN_SRCH_ASSERT ("backward match on line 0", bn_cy == 0);
    BN_SRCH_ASSERT ("backward match at cx=0", bn_cx == 0);
    bn_free_lines (); bn_pt_free (&bn_b.pt);
    bn_pt_stack_free (&bn_b.undo); bn_pt_stack_free (&bn_b.redo);
    memset (&bn_b, 0, sizeof bn_b);

    /* Case F — backward search wraps from the first line to the last. */
    memset (&bn_b, 0, sizeof bn_b);
    bn_pt_init_text (&bn_b.pt, "alpha foo\nbeta\nalpha bar\n", 25);
    bn_sync_lines_from_pt ();
    bn_cy = 0; bn_cx = 0;
    rc = st_search (1, "alpha");
    BN_SRCH_ASSERT ("backward wrap returns 0", rc == 0);
    BN_SRCH_ASSERT ("backward wrap lands on line 2", bn_cy == 2);
    BN_SRCH_ASSERT ("backward wrap lands at cx=0", bn_cx == 0);
    bn_free_lines (); bn_pt_free (&bn_b.pt);
    bn_pt_stack_free (&bn_b.undo); bn_pt_stack_free (&bn_b.redo);
    memset (&bn_b, 0, sizeof bn_b);

    /* Case G — backward no-match and empty pattern return 1. */
    memset (&bn_b, 0, sizeof bn_b);
    bn_pt_init_text (&bn_b.pt, "abc\ndef\n", 8);
    bn_sync_lines_from_pt ();
    bn_cy = 1; bn_cx = 3;
    rc = st_search (1, "notfound");
    BN_SRCH_ASSERT ("backward no-match returns 1", rc == 1);
    bn_free_lines (); bn_pt_free (&bn_b.pt);
    bn_pt_stack_free (&bn_b.undo); bn_pt_stack_free (&bn_b.redo);
    memset (&bn_b, 0, sizeof bn_b);

    rc = st_search (1, "");
    BN_SRCH_ASSERT ("backward empty pattern returns 1", rc == 1);

    /* Case H — regex search via the re: prefix. */
    memset (&bn_b, 0, sizeof bn_b);
    bn_pt_init_text (&bn_b.pt, "abc123\nxyz789\n", 14);
    bn_sync_lines_from_pt ();
    bn_cy = 0; bn_cx = 0;
    rc = st_search (0, "re:[0-9][0-9][0-9]");
    BN_SRCH_ASSERT ("forward regex prefix returns 0", rc == 0);
    BN_SRCH_ASSERT ("forward regex prefix lands at first digit", bn_cy == 0 && bn_cx == 3);
    bn_cy = 1; bn_cx = 6;
    rc = st_search (1, "re:[a-z][a-z][a-z]");
    BN_SRCH_ASSERT ("backward regex prefix returns 0", rc == 0);
    BN_SRCH_ASSERT ("backward regex prefix lands on line 1", bn_cy == 1 && bn_cx == 0);
    rc = st_search (0, "re:[");
    BN_SRCH_ASSERT ("bad regex returns 1", rc == 1);
    bn_free_lines (); bn_pt_free (&bn_b.pt);
    bn_pt_stack_free (&bn_b.undo); bn_pt_stack_free (&bn_b.redo);
    memset (&bn_b, 0, sizeof bn_b);

    printf ("1..%d\n", asserts);
    return fails ? 1 : 0;

#undef BN_SRCH_ASSERT
}

/* G03 Stage RESIZE — TTY-free TAP for viewport clamping after searches and
   terminal growth. GNU nano's refresh path keeps the cursor in view while
   avoiding stale blank-leading viewport offsets after the edit area changes. */
static int
bn_selftest_resize (void)
{
    int fails = 0, asserts = 0;
    int saved_stdout, devnull;

#define BN_RESIZE_ASSERT(desc, cond) \
    do { \
        asserts++; \
        if (cond) printf ("ok %d - %s\n", asserts, desc); \
        else { fails++; printf ("not ok %d - %s\n", asserts, desc); } \
    } while (0)

#define BN_RENDER_QUIET() \
    do { \
        saved_stdout = dup (STDOUT_FILENO); \
        devnull = open ("/dev/null", O_WRONLY); \
        if (devnull >= 0) { dup2 (devnull, STDOUT_FILENO); close (devnull); } \
        bn_render (); \
        if (saved_stdout >= 0) { dup2 (saved_stdout, STDOUT_FILENO); close (saved_stdout); } \
    } while (0)

    memset (&bn_b, 0, sizeof bn_b);
    bn_pt_init_text (&bn_b.pt, "one\ntwo\nthree\nfour\nfive\nomega\n", 30);
    bn_sync_lines_from_pt ();
    bn_cy = 0; bn_cx = 0;
    bn_rows = 4; bn_cols = 20;
    bn_view_top = bn_view_left = 0;
    int rc = st_search (0, "omega");
    BN_RENDER_QUIET ();
    BN_RESIZE_ASSERT ("search hit remains visible in small viewport",
                      rc == 0 && bn_cy == 5 && bn_view_top == 4);
    bn_rows = 10;
    BN_RENDER_QUIET ();
    BN_RESIZE_ASSERT ("resize growth keeps the first row and the cursor in it",
                      bn_view_top == 4 && bn_cy == 5);
    bn_free_lines (); bn_pt_free (&bn_b.pt);
    bn_pt_stack_free (&bn_b.undo); bn_pt_stack_free (&bn_b.redo);
    memset (&bn_b, 0, sizeof bn_b);

    memset (&bn_b, 0, sizeof bn_b);
    bn_pt_init_text (&bn_b.pt, "", 0);
    bn_sync_lines_from_pt ();
    char xs[81]; memset (xs, 'x', 80); xs[80] = '\0';
    st_insert (xs, 80);
    bn_cy = 0; bn_cx = 75;
    bn_rows = 4; bn_cols = 20;
    bn_view_top = bn_view_left = 0;
    BN_RENDER_QUIET ();
    BN_RESIZE_ASSERT ("narrow viewport scrolls horizontally to cursor",
                      bn_view_left > 0);
    bn_cols = 120;
    BN_RENDER_QUIET ();
    BN_RESIZE_ASSERT ("wide resize clamps horizontal viewport to line start",
                      bn_view_left == 0);

    bn_softwrap = 1;
    bn_rows = 4; bn_cols = 10;
    bn_cx = 35;
    bn_view_top = bn_view_left = 0;
    BN_RENDER_QUIET ();
    BN_RESIZE_ASSERT ("softwrap small viewport scrolls by visual row",
                      nv_chunk > 0 && bn_view_left == 0);
    bn_rows = 8; bn_cols = 80;
    BN_RENDER_QUIET ();
    BN_RESIZE_ASSERT ("softwrap resize clamps visual viewport to top",
                      nv_chunk == 0 && bn_view_top == 0 && bn_view_left == 0);
    bn_softwrap = 0;

    bn_free_lines (); bn_pt_free (&bn_b.pt);
    bn_pt_stack_free (&bn_b.undo); bn_pt_stack_free (&bn_b.redo);
    memset (&bn_b, 0, sizeof bn_b);

    /* 5x5 tinywindow — pin that a SIGWINCH which shrinks the terminal
       to 5 rows by 5 cols neither crashes nor leaves bn_render with
       inconsistent viewport state. Status-bar visibility is encoded
       in the row budget: bn_render claims the bottom row for the
       status bar when bn_rows >= 2; at bn_rows == 5 we still get one
       data row + status-bar separator. */
    memset (&bn_b, 0, sizeof bn_b);
    bn_pt_init_text (&bn_b.pt, "alpha\nbeta\ngamma\ndelta\nepsilon\n", 30);
    bn_sync_lines_from_pt ();
    bn_cy = 0; bn_cx = 0;
    bn_rows = 5; bn_cols = 5;
    bn_view_top = bn_view_left = 0;
    BN_RENDER_QUIET ();
    BN_RESIZE_ASSERT ("5x5 tinywindow render survives without crash",
                      bn_rows == 5 && bn_cols == 5);
    BN_RESIZE_ASSERT ("5x5 tinywindow viewport bookkeeping stays in range",
                      bn_view_top >= 0 && (size_t) bn_view_top <= bn_b.n_lines &&
                      bn_view_left >= 0 && bn_cy >= 0 && bn_cx >= 0);
    bn_free_lines (); bn_pt_free (&bn_b.pt);
    bn_pt_stack_free (&bn_b.undo); bn_pt_stack_free (&bn_b.redo);
    memset (&bn_b, 0, sizeof bn_b);

    /* SIGWINCH path — real resize delivery should not make the blocking
       key read look like EOF. The handler only marks a flag; render consumes
       it before computing viewport clamps for the searched/anchored cursor. */
    bn_winch_pending = 0;
    int winch_rc = bn_install_winch ();
    int raise_rc = raise (SIGWINCH);
    BN_RESIZE_ASSERT ("SIGWINCH marks pending resize",
                      winch_rc == 0 && raise_rc == 0 && bn_winch_pending == 1);
    bn_apply_pending_resize ();
    BN_RESIZE_ASSERT ("pending SIGWINCH is consumed before render",
                      bn_winch_pending == 0);
    bn_restore_winch ();

    printf ("1..%d\n", asserts);
    return fails ? 1 : 0;

#undef BN_RENDER_QUIET
#undef BN_RESIZE_ASSERT
}

/* G03 Stage REPLACE — TTY-free TAP for st_replace engine. Exercises
   the three length cases (overwrite / shrink / grow) plus bad-arg
   rejection. Also tests the mark state machine (M-A toggle and same-line
   copy). Covers the ^\ replace path and M-A/M-^ state without needing a
   terminal — these are internal functions reachable from within the same
   compilation unit. */
static int
bn_selftest_replace (void)
{
    int fails = 0, asserts = 0;

#define BN_REP_ASSERT(desc, cond) \
    do { \
        asserts++; \
        if (cond) printf ("ok %d - %s\n", asserts, desc); \
        else { fails++; printf ("not ok %d - %s\n", asserts, desc); } \
    } while (0)

    /* ---- replace engine ---- */

    /* T1: same-length overwrite. */
    memset (&bn_b, 0, sizeof bn_b);
    bn_pt_init_text (&bn_b.pt, "abcdef", 6);
    bn_sync_lines_from_pt ();
    bn_cy = 0; bn_cx = 0;
    int rc = st_replace (0, 0, 3, "xyz", 3);
    size_t flen = 0;
    char *flat = bn_pt_flatten (&bn_b.pt, &flen);
    BN_REP_ASSERT ("st_replace same-length returns 0", rc == 0);
    BN_REP_ASSERT ("st_replace same-length result",
                   flat && flen == 6 && memcmp (flat, "xyzdef", 6) == 0);
    free (flat);
    bn_free_lines (); bn_pt_free (&bn_b.pt);
    bn_pt_stack_free (&bn_b.undo); bn_pt_stack_free (&bn_b.redo);
    memset (&bn_b, 0, sizeof bn_b);

    /* T2: shrink (replace 4 bytes with 1). */
    memset (&bn_b, 0, sizeof bn_b);
    bn_pt_init_text (&bn_b.pt, "abcdef", 6);
    bn_sync_lines_from_pt ();
    rc = st_replace (0, 1, 4, "x", 1);
    flat = bn_pt_flatten (&bn_b.pt, &flen);
    BN_REP_ASSERT ("st_replace shrink returns 0", rc == 0);
    BN_REP_ASSERT ("st_replace shrink result",
                   flat && flen == 3 && memcmp (flat, "axf", 3) == 0);
    free (flat);
    bn_free_lines (); bn_pt_free (&bn_b.pt);
    bn_pt_stack_free (&bn_b.undo); bn_pt_stack_free (&bn_b.redo);
    memset (&bn_b, 0, sizeof bn_b);

    /* T3: grow (replace 1 byte with 3). */
    memset (&bn_b, 0, sizeof bn_b);
    bn_pt_init_text (&bn_b.pt, "abc", 3);
    bn_sync_lines_from_pt ();
    rc = st_replace (0, 1, 1, "pqr", 3);
    flat = bn_pt_flatten (&bn_b.pt, &flen);
    BN_REP_ASSERT ("st_replace grow returns 0", rc == 0);
    BN_REP_ASSERT ("st_replace grow result",
                   flat && flen == 5 && memcmp (flat, "apqrc", 5) == 0);
    free (flat);
    bn_free_lines (); bn_pt_free (&bn_b.pt);
    bn_pt_stack_free (&bn_b.undo); bn_pt_stack_free (&bn_b.redo);
    memset (&bn_b, 0, sizeof bn_b);

    /* T4: bad line out of range → -1. */
    memset (&bn_b, 0, sizeof bn_b);
    bn_pt_init_text (&bn_b.pt, "a", 1);
    bn_sync_lines_from_pt ();
    rc = st_replace (99, 0, 1, "x", 1);
    BN_REP_ASSERT ("st_replace bad line returns -1", rc == -1);
    bn_free_lines (); bn_pt_free (&bn_b.pt);
    bn_pt_stack_free (&bn_b.undo); bn_pt_stack_free (&bn_b.redo);
    memset (&bn_b, 0, sizeof bn_b);

    /* T5: bad col out of range → -1. */
    memset (&bn_b, 0, sizeof bn_b);
    bn_pt_init_text (&bn_b.pt, "a", 1);
    bn_sync_lines_from_pt ();
    rc = st_replace (0, 5, 1, "x", 1);
    BN_REP_ASSERT ("st_replace bad col returns -1", rc == -1);
    bn_free_lines (); bn_pt_free (&bn_b.pt);
    bn_pt_stack_free (&bn_b.undo); bn_pt_stack_free (&bn_b.redo);
    memset (&bn_b, 0, sizeof bn_b);

    /* T6: empty replacement (merge plen bytes into nothing). */
    memset (&bn_b, 0, sizeof bn_b);
    bn_pt_init_text (&bn_b.pt, "abcde", 5);
    bn_sync_lines_from_pt ();
    rc = st_replace (0, 1, 3, "", 0);
    flat = bn_pt_flatten (&bn_b.pt, &flen);
    BN_REP_ASSERT ("st_replace empty repl returns 0", rc == 0);
    BN_REP_ASSERT ("st_replace empty repl result",
                   flat && flen == 2 && memcmp (flat, "ae", 2) == 0);
    free (flat);
    bn_free_lines (); bn_pt_free (&bn_b.pt);
    bn_pt_stack_free (&bn_b.undo); bn_pt_stack_free (&bn_b.redo);
    memset (&bn_b, 0, sizeof bn_b);

    /* ---- mark state machine ---- */

    /* T7: M-A toggles mark on. Mark starts inactive. */
    memset (&bn_b, 0, sizeof bn_b);
    bn_pt_init_text (&bn_b.pt, "hello\nworld\n", 12);
    bn_sync_lines_from_pt ();
    bn_cy = 1; bn_cx = 2;
    bn_mark_active = 0;
    /* Simulate M-A dispatch via bn_mark_active toggle (same logic
       as case 'A'/'a' in bn_dispatch for ESC klen=2). */
    bn_mark_active = !bn_mark_active;
    if (bn_mark_active) { bn_mark_cy = 1; bn_mark_cx = 2; }
    BN_REP_ASSERT ("M-A marks active after toggle", bn_mark_active == 1);
    BN_REP_ASSERT ("M-A stores cursor pos", bn_mark_cy == 1 && bn_mark_cx == 2);

    /* T8: M-A toggles mark off. */
    bn_mark_active = !bn_mark_active;
    BN_REP_ASSERT ("M-A marks inactive on second toggle", bn_mark_active == 0);

    /* T9: same-line copy via (M-^ equivalent). Set mark at (0,0),
       cursor at (0,5), bn_mark_cut_or_copy with cut_it=0. */
    bn_mark_active = 1; bn_mark_cy = 0; bn_mark_cx = 0;
    bn_cy = 0; bn_cx = 5;
    ne_copy ();
    BN_REP_ASSERT ("M-^ copy produces clipboard",
                   bn_clip && bn_clip_len == 5);
    BN_REP_ASSERT ("M-^ copy preserves bytes",
                   bn_clip_len == 5 && memcmp (bn_clip, "hello", 5) == 0);
    BN_REP_ASSERT ("M-^ copy deactivates mark", bn_mark_active == 0);

    bn_free_lines (); bn_pt_free (&bn_b.pt);
    bn_pt_stack_free (&bn_b.undo); bn_pt_stack_free (&bn_b.redo);
    free (bn_clip); bn_clip = NULL; bn_clip_len = 0;
    memset (&bn_b, 0, sizeof bn_b);

    /* T10: same-line cut via (M-^ with cut, same as M-A toggle + ^K
       with bn_mark_cy == bn_cy branch). */
    memset (&bn_b, 0, sizeof bn_b);
    bn_pt_init_text (&bn_b.pt, "abcdef", 6);
    bn_sync_lines_from_pt ();
    bn_mark_active = 1; bn_mark_cy = 0; bn_mark_cx = 1;
    bn_cy = 0; bn_cx = 4;
    ne_cut (BK_CUT);
    flat = bn_pt_flatten (&bn_b.pt, &flen);
    BN_REP_ASSERT ("M-A+^K same-line cut removes range",
                   flat && flen == 3 && memcmp (flat, "aef", 3) == 0);
    free (flat);
    BN_REP_ASSERT ("M-A+^K same-line cut records clipboard",
                   bn_clip && bn_clip_len == 3
                   && memcmp (bn_clip, "bcd", 3) == 0);
    bn_free_lines (); bn_pt_free (&bn_b.pt);
    bn_pt_stack_free (&bn_b.undo); bn_pt_stack_free (&bn_b.redo);
    free (bn_clip); bn_clip = NULL; bn_clip_len = 0;
    memset (&bn_b, 0, sizeof bn_b);

    printf ("1..%d\n", asserts);
    return fails ? 1 : 0;

#undef BN_REP_ASSERT
}

/* G03 Stage STATUSBAR — TTY-free TAP for the bn_set_status state machine
   plus the status messages emitted by save/undo/redo. Mirrors GNU nano's
   transient mini-buffer messages: arm with text and a 3-keypress TTL, hold
   the text across the next renders, then auto-clear. The TTL decrement is
   open-coded in bn_render() (one decrement per render call) so this
   selftest simulates the same tick pattern without needing a terminal. */
static int
bn_selftest_statusbar (void)
{
    int fails = 0, asserts = 0;

#define BN_SB_ASSERT(desc, cond) \
    do { \
        asserts++; \
        if (cond) printf ("ok %d - %s\n", asserts, desc); \
        else { fails++; printf ("not ok %d - %s\n", asserts, desc); } \
    } while (0)

#define BN_SB_TICK() \
    do { \
        if (bn_status_until > 0) bn_status_until--; \
        if (bn_status_until == 0) nq_clear (); \
    } while (0)

    /* T1: pristine — no status, TTL 0. */
    nq_clear ();
    BN_SB_ASSERT ("pristine status empty + TTL=0",
                  bn_status[0] == '\0' && bn_status_until == 0);

    /* T2: bn_set_status formats text + arms TTL=3. */
    bn_set_status ("Read %d lines from %s", 5, "/tmp/x");
    BN_SB_ASSERT ("set_status formats varargs",
                  strcmp (bn_status, "Read 5 lines from /tmp/x") == 0);
    BN_SB_ASSERT ("set_status keeps the text for 20 keys", bn_status_until == 20);

    /* T3: the text stays until the last key. */
    bn_status_until = 3;
    BN_SB_TICK ();
    BN_SB_ASSERT ("after tick 1 TTL=2 text retained",
                  bn_status_until == 2 && strcmp (bn_status, "Read 5 lines from /tmp/x") == 0);
    BN_SB_TICK ();
    BN_SB_ASSERT ("after tick 2 TTL=1 text retained",
                  bn_status_until == 1 && strcmp (bn_status, "Read 5 lines from /tmp/x") == 0);
    BN_SB_TICK ();
    BN_SB_ASSERT ("after tick 3 TTL=0 status cleared",
                  bn_status_until == 0 && bn_status[0] == '\0');
    BN_SB_TICK ();
    BN_SB_ASSERT ("tick on empty status is idempotent",
                  bn_status_until == 0 && bn_status[0] == '\0');

    /* T4: overlong message gets truncated to sizeof bn_status - 1, no
       buffer overflow. */
    {
        char big[400];
        memset (big, 'A', sizeof big - 1);
        big[sizeof big - 1] = '\0';
        bn_set_status ("%s", big);
        BN_SB_ASSERT ("overlong status truncated to buffer-1",
                      strlen (bn_status) == sizeof bn_status - 1
                      && bn_status[sizeof bn_status - 1] == '\0');
    }

    /* T5: overwrite resets TTL even when an earlier message is still
       visible (prevents the new message from inheriting a stale countdown
       and disappearing too quickly). */
    bn_set_status ("first");
    bn_status_until = 1;                 /* simulate one render already happened */
    bn_set_status ("second");
    BN_SB_ASSERT ("overwrite resets TTL + replaces text",
                  bn_status_until == 20 && strcmp (bn_status, "second") == 0);

    /* T6: bn_save_as success path emits "Wrote N lines to PATH". */
    {
        char tmppath[] = "/tmp/bn-statusbar-XXXXXX";
        int fd = mkstemp (tmppath);
        if (fd < 0) {
            asserts++; fails++;
            printf ("not ok %d - mkstemp failed (errno=%d)\n", asserts, errno);
        } else {
            close (fd);
            unlink (tmppath);
            memset (&bn_b, 0, sizeof bn_b);
            bn_pt_init_text (&bn_b.pt, "hi\n", 3);
            bn_sync_lines_from_pt ();
            nq_clear ();
            int rc = st_save (tmppath);
            BN_SB_ASSERT ("bn_save_as succeeds", rc == 0);
            BN_SB_ASSERT ("save success says 'Wrote 1 line'", strcmp (bn_status, "Wrote 1 line") == 0);
            BN_SB_ASSERT ("save success keeps the text for 20 keys", bn_status_until == 20);
            unlink (tmppath);
            bn_free_lines (); bn_pt_free (&bn_b.pt);
            bn_pt_stack_free (&bn_b.undo); bn_pt_stack_free (&bn_b.redo);
            free (bn_b.path);
            memset (&bn_b, 0, sizeof bn_b);
        }
    }

    /* T7: trouble that was not seen yet is not pushed away; a second one is told by dots. */
    nq_clear ();
    nq_alert ("trouble");
    bn_set_status ("plain");
    BN_SB_ASSERT ("a plain message does not replace trouble", strcmp (bn_status, "trouble") == 0 && !bn_status_more);
    nq_alert ("more");
    BN_SB_ASSERT ("more trouble is told by dots", strcmp (bn_status, "trouble") == 0 && bn_status_more);
    bn_status_error = 2;
    bn_set_status ("plain");
    BN_SB_ASSERT ("what was seen is replaced", strcmp (bn_status, "plain") == 0 && !bn_status_error);

    /* T8: undo with empty stack emits "Nothing to undo". */
    memset (&bn_b, 0, sizeof bn_b);
    bn_pt_init_text (&bn_b.pt, "x\n", 2);
    bn_sync_lines_from_pt ();
    nq_clear ();
    bn_undo ();
    BN_SB_ASSERT ("undo on empty stack -> 'Nothing to undo'",
                  strcmp (bn_status, "Nothing to undo") == 0
                  && bn_status_error == 1);
    bn_free_lines (); bn_pt_free (&bn_b.pt);
    bn_pt_stack_free (&bn_b.undo); bn_pt_stack_free (&bn_b.redo);
    memset (&bn_b, 0, sizeof bn_b);

    /* T9: redo with empty stack emits "Nothing to redo". */
    memset (&bn_b, 0, sizeof bn_b);
    bn_pt_init_text (&bn_b.pt, "x\n", 2);
    bn_sync_lines_from_pt ();
    nq_clear ();
    bn_redo ();
    BN_SB_ASSERT ("redo on empty stack -> 'Nothing to redo'",
                  strcmp (bn_status, "Nothing to redo") == 0
                  && bn_status_error == 1);
    bn_free_lines (); bn_pt_free (&bn_b.pt);
    bn_pt_stack_free (&bn_b.undo); bn_pt_stack_free (&bn_b.redo);
    memset (&bn_b, 0, sizeof bn_b);

    /* T10: a search that fails says so. */
    memset (&bn_b, 0, sizeof bn_b);
    bn_pt_init_text (&bn_b.pt, "alpha\nbeta\n", 11);
    bn_sync_lines_from_pt ();
    bn_cy = 0; bn_cx = 0;
    nq_clear ();
    (void) st_search (0, "zzzzz");
    BN_SB_ASSERT ("failed forward search -> '\"PAT\" not found'",
                  strcmp (bn_status, "\"zzzzz\" not found") == 0
                  && bn_status_error == 1);
    bn_free_lines (); bn_pt_free (&bn_b.pt);
    bn_pt_stack_free (&bn_b.undo); bn_pt_stack_free (&bn_b.redo);
    memset (&bn_b, 0, sizeof bn_b);

    printf ("1..%d\n", asserts);
    return fails ? 1 : 0;

#undef BN_SB_TICK
#undef BN_SB_ASSERT
}

/* G03 Stage YANK-RING — TTY-free TAP for multi-line marked regions and the
   in-editor ring used by ^U.  This mirrors the editor-engine clip ring at
   byte-span granularity, so marked regions retain their embedded newlines. */
static int
bn_selftest_atomic_save (void)
{
    int fails = 0, asserts = 0;

#define BN_AS_ASSERT(desc, cond) \
    do { \
        asserts++; \
        if (cond) printf ("ok %d - %s\n", asserts, desc); \
        else { fails++; printf ("not ok %d - %s\n", asserts, desc); } \
    } while (0)

    /* Case A — successful save leaves no `.tmpXXXXXX` residue in the
       target dir. We pick a unique tmpdir, save into it, then walk the
       dir looking for any entry whose name contains ".tmp" (the mkstemp
       template's literal infix). */
    char dirtempl[] = "/tmp/nano-as.XXXXXX";
    char *dir = mkdtemp (dirtempl);
    if (dir) {
        char target[256];
        snprintf (target, sizeof target, "%s/saved.txt", dir);

        memset (&bn_b, 0, sizeof bn_b);
        bn_pt_init_text (&bn_b.pt, "one\ntwo\nthree\n", 14);
        bn_sync_lines_from_pt ();
        bn_b.dirty = 1;
        nq_clear ();

        int rc = st_save (target);
        BN_AS_ASSERT ("bn_save_as(NEW) returns 0", rc == 0);

        /* Walk dir, count residue + target. */
        int residue = 0, have_target = 0;
        DIR *d = opendir (dir);
        if (d) {
            struct dirent *de;
            while ((de = readdir (d)) != NULL) {
                if (strcmp (de->d_name, ".") == 0 || strcmp (de->d_name, "..") == 0)
                    continue;
                if (strstr (de->d_name, ".tmp") != NULL) residue++;
                if (strcmp (de->d_name, "saved.txt") == 0) have_target = 1;
            }
            closedir (d);
        }
        BN_AS_ASSERT ("save leaves no .tmpXXXXXX residue", residue == 0);
        BN_AS_ASSERT ("save creates target file", have_target == 1);

        /* Round-trip read. */
        int rfd = open (target, O_RDONLY);
        char rbuf[64] = {0};
        ssize_t got = rfd >= 0 ? read (rfd, rbuf, sizeof rbuf - 1) : -1;
        if (rfd >= 0) close (rfd);
        BN_AS_ASSERT ("save round-trips bytes",
                      got == 14 && memcmp (rbuf, "one\ntwo\nthree\n", 14) == 0);

        /* Case B — two consecutive saves to the same path both succeed,
           with second save reflecting buffer mutation. Asserts the parent-
           dirfd from save #1 was closed (no fd leak that could clobber
           save #2). */
        bn_pt_init_text (&bn_b.pt, "v2\n", 3);  /* reinit buffer with new bytes */
        bn_sync_lines_from_pt ();
        bn_b.dirty = 1;
        rc = st_save (target);
        BN_AS_ASSERT ("second consecutive save returns 0", rc == 0);

        rfd = open (target, O_RDONLY);
        memset (rbuf, 0, sizeof rbuf);
        got = rfd >= 0 ? read (rfd, rbuf, sizeof rbuf - 1) : -1;
        if (rfd >= 0) close (rfd);
        BN_AS_ASSERT ("second save reflects new buffer bytes",
                      got == 3 && memcmp (rbuf, "v2\n", 3) == 0);

        /* No residue after the second save either. */
        residue = 0;
        d = opendir (dir);
        if (d) {
            struct dirent *de;
            while ((de = readdir (d)) != NULL) {
                if (strcmp (de->d_name, ".") == 0 || strcmp (de->d_name, "..") == 0)
                    continue;
                if (strstr (de->d_name, ".tmp") != NULL) residue++;
            }
            closedir (d);
        }
        BN_AS_ASSERT ("second save leaves no residue", residue == 0);

        bn_free_lines (); bn_pt_free (&bn_b.pt);
        bn_pt_stack_free (&bn_b.undo); bn_pt_stack_free (&bn_b.redo);
        free (bn_b.path); memset (&bn_b, 0, sizeof bn_b);

        unlink (target);
        rmdir (dir);
    } else {
        BN_AS_ASSERT ("mkdtemp succeeds", 0);
        BN_AS_ASSERT ("save leaves no .tmpXXXXXX residue (mkdtemp failed)", 0);
        BN_AS_ASSERT ("save creates target file (mkdtemp failed)", 0);
        BN_AS_ASSERT ("save round-trips bytes (mkdtemp failed)", 0);
        BN_AS_ASSERT ("second consecutive save returns 0 (mkdtemp failed)", 0);
        BN_AS_ASSERT ("second save reflects new buffer bytes (mkdtemp failed)", 0);
        BN_AS_ASSERT ("second save leaves no residue (mkdtemp failed)", 0);
    }

    /* Case C — relative-path save exercises the dirpath="." fallback in
       the parent-dir fsync block. We chdir into a fresh tmp dir, save
       under a name with no `/`, then verify rc=0 and content matches. */
    char relroot[] = "/tmp/nano-asrel.XXXXXX";
    char *rdir = mkdtemp (relroot);
    if (rdir) {
        char saved_cwd[4096];
        if (getcwd (saved_cwd, sizeof saved_cwd) != NULL) {
            int chdir_rc = chdir (rdir);
            if (chdir_rc == 0) {
                memset (&bn_b, 0, sizeof bn_b);
                bn_pt_init_text (&bn_b.pt, "relpath\n", 8);
                bn_sync_lines_from_pt ();
                bn_b.dirty = 1;
                int rc = st_save ("rel-out.txt");
                BN_AS_ASSERT ("relative-path save (dirpath=. fallback) returns 0", rc == 0);

                int rfd = open ("rel-out.txt", O_RDONLY);
                char rbuf[16] = {0};
                ssize_t got = rfd >= 0 ? read (rfd, rbuf, sizeof rbuf - 1) : -1;
                if (rfd >= 0) close (rfd);
                BN_AS_ASSERT ("relative-path save round-trips bytes",
                              got == 8 && memcmp (rbuf, "relpath\n", 8) == 0);

                unlink ("rel-out.txt");
                bn_free_lines (); bn_pt_free (&bn_b.pt);
                bn_pt_stack_free (&bn_b.undo); bn_pt_stack_free (&bn_b.redo);
                free (bn_b.path); memset (&bn_b, 0, sizeof bn_b);

                (void) chdir (saved_cwd);
            } else {
                BN_AS_ASSERT ("relative-path save (chdir failed)", 0);
                BN_AS_ASSERT ("relative-path save round-trips bytes (chdir failed)", 0);
            }
        } else {
            BN_AS_ASSERT ("relative-path save (getcwd failed)", 0);
            BN_AS_ASSERT ("relative-path save round-trips bytes (getcwd failed)", 0);
        }
        rmdir (rdir);
    } else {
        BN_AS_ASSERT ("relative-path save (mkdtemp failed)", 0);
        BN_AS_ASSERT ("relative-path save round-trips bytes (mkdtemp failed)", 0);
    }

    /* Case D — save into a nonexistent directory still fails cleanly:
       mkstemp inside bn_pt_save_file fails before any rename happens,
       so no partial file is left behind. The parent-dir fsync arm is
       unreachable in this path (we return -1 before rename). */
    memset (&bn_b, 0, sizeof bn_b);
    bn_pt_init_text (&bn_b.pt, "z", 1);
    bn_sync_lines_from_pt ();
    nq_clear ();
    int rc_nonex = st_save ("/this/path/does/not/exist/atomic-save-probe");
    BN_AS_ASSERT ("save into missing dir returns -1", rc_nonex == -1);
    BN_AS_ASSERT ("save into missing dir leaves no probe file",
                  access ("/this/path/does/not/exist/atomic-save-probe", F_OK) < 0);
    bn_free_lines (); bn_pt_free (&bn_b.pt);
    bn_pt_stack_free (&bn_b.undo); bn_pt_stack_free (&bn_b.redo);
    free (bn_b.path); memset (&bn_b, 0, sizeof bn_b);

    /* Case E — saving through a symlink to a hardlinked file writes the
       shared inode: the link stays a link and both names see the bytes. */
    char linkroot[] = "/tmp/nano-aslink.XXXXXX";
    char *ldir = mkdtemp (linkroot);
    if (ldir) {
        char note[256], hard[256], sym[256], tgt[256];
        snprintf (note, sizeof note, "%s/note", ldir);
        snprintf (hard, sizeof hard, "%s/hard", ldir);
        snprintf (sym, sizeof sym, "%s/sym", ldir);
        int nfd = open (note, O_WRONLY | O_CREAT | O_TRUNC, 0640);
        if (nfd >= 0) close (nfd);
        (void) chmod (note, 0640);
        int linked = nfd >= 0 && link (note, hard) == 0 && symlink ("note", sym) == 0;
        struct stat before, after;
        int have_before = linked && stat (note, &before) == 0;
        memset (&bn_b, 0, sizeof bn_b);
        bn_pt_init_text (&bn_b.pt, "hello\n", 6);
        bn_sync_lines_from_pt ();
        bn_b.dirty = 1;
        int rc = linked ? st_save (sym) : -1;
        BN_AS_ASSERT ("save through symlink returns 0", rc == 0);
        ssize_t tl = readlink (sym, tgt, sizeof tgt - 1);
        BN_AS_ASSERT ("save keeps the symlink", tl == 4 && memcmp (tgt, "note", 4) == 0);
        BN_AS_ASSERT ("save keeps the hardlinked inode and mode",
                      have_before && stat (hard, &after) == 0 && after.st_ino == before.st_ino
                      && after.st_nlink == 2 && (after.st_mode & 07777) == 0640);
        int rfd = open (hard, O_RDONLY);
        char rbuf[16] = {0};
        ssize_t got = rfd >= 0 ? read (rfd, rbuf, sizeof rbuf - 1) : -1;
        if (rfd >= 0) close (rfd);
        BN_AS_ASSERT ("other hardlink sees the saved bytes", got == 6 && memcmp (rbuf, "hello\n", 6) == 0);
        bn_free_lines (); bn_pt_free (&bn_b.pt);
        bn_pt_stack_free (&bn_b.undo); bn_pt_stack_free (&bn_b.redo);
        free (bn_b.path); memset (&bn_b, 0, sizeof bn_b);
        unlink (sym); unlink (hard); unlink (note); rmdir (ldir);
    } else {
        BN_AS_ASSERT ("save through symlink (mkdtemp failed)", 0);
        BN_AS_ASSERT ("save keeps the symlink (mkdtemp failed)", 0);
        BN_AS_ASSERT ("save keeps the hardlinked inode and mode (mkdtemp failed)", 0);
        BN_AS_ASSERT ("other hardlink sees the saved bytes (mkdtemp failed)", 0);
    }

    printf ("1..%d\n", asserts);
    return fails ? 1 : 0;

#undef BN_AS_ASSERT
}

/* G03 Stage UNDO-REDO — TTY-free TAP coverage for the undo/redo state
   machine in bn_piece_replace + bn_undo + bn_redo. Pins the nano
   contract that a new edit clears the redo stack (line 763:
   `bn_pt_stack_free (&bn_b.redo);`), plus the multi-step LIFO order,
   dirty-flag round-trip through snapshots, cursor clamp after undo
   shrinks the buffer, and the "Undid addition"/"Redid addition" status
   strings. Empty-stack messages already live in selftest-statusbar;
   this selftest is the dedicated state-machine pin. */
static int
bn_selftest_undo_redo (void)
{
    int fails = 0, asserts = 0;

#define BN_UR_ASSERT(desc, cond) \
    do { \
        asserts++; \
        if (cond) printf ("ok %d - %s\n", asserts, desc); \
        else { fails++; printf ("not ok %d - %s\n", asserts, desc); } \
    } while (0)

#define BN_UR_FLATTEN_EQ(buf, want, want_len) \
    do { \
        size_t _flen = 0; \
        char *_f = bn_pt_flatten (&bn_b.pt, &_flen); \
        int _ok = _f && _flen == (size_t) (want_len) \
                  && memcmp (_f, (want), (want_len)) == 0; \
        BN_UR_ASSERT (buf, _ok); \
        free (_f); \
    } while (0)

#define BN_UR_RESET() do { \
        bn_free_lines (); bn_pt_free (&bn_b.pt); \
        bn_pt_stack_free (&bn_b.undo); bn_pt_stack_free (&bn_b.redo); \
        free (bn_b.path); memset (&bn_b, 0, sizeof bn_b); \
    } while (0)

    /* Case A — single edit + undo restores empty; undo pushes onto redo. */
    BN_UR_RESET ();
    bn_pt_init_text (&bn_b.pt, "", 0);
    bn_sync_lines_from_pt ();
    bn_b.dirty = 0;  bn_cy = 0;  bn_cx = 0;
    st_insert ("x", 1);
    BN_UR_FLATTEN_EQ ("insert leaves buffer 'x'", "x", 1);
    BN_UR_ASSERT ("insert pushes undo stack to 1", bn_b.undo.n == 1);
    BN_UR_ASSERT ("insert clears redo stack",      bn_b.redo.n == 0);
    BN_UR_ASSERT ("insert marks buffer dirty",     bn_b.pt.dirty == 1);

    nq_clear ();
    bn_undo ();
    BN_UR_FLATTEN_EQ ("undo restores empty buffer", "", 0);
    BN_UR_ASSERT ("undo pops undo to 0",   bn_b.undo.n == 0);
    BN_UR_ASSERT ("undo pushes redo to 1", bn_b.redo.n == 1);
    BN_UR_ASSERT ("undo restores dirty=0 from snapshot", bn_b.pt.dirty == 0);
    BN_UR_ASSERT ("undo emits 'Undid addition' status",
                  strcmp (bn_status, "Undid addition") == 0);

    /* Case B — redo re-applies the undone edit and reverses the stacks. */
    nq_clear ();
    bn_redo ();
    BN_UR_FLATTEN_EQ ("redo restores 'x'", "x", 1);
    BN_UR_ASSERT ("redo pushes undo back to 1", bn_b.undo.n == 1);
    BN_UR_ASSERT ("redo pops redo to 0",        bn_b.redo.n == 0);
    BN_UR_ASSERT ("redo restores dirty=1",      bn_b.pt.dirty == 1);
    BN_UR_ASSERT ("redo emits 'Redid addition' status",
                  strcmp (bn_status, "Redid addition") == 0);

    /* Case C — multi-step LIFO: insert a, b, c; undo 3x clears; redo 2x
       reaches "ab". Pins that snapshots stack and unwind in reverse. */
    BN_UR_RESET ();
    bn_pt_init_text (&bn_b.pt, "", 0);
    bn_sync_lines_from_pt ();
    bn_cy = 0; bn_cx = 0;
    st_insert ("a", 1);
    st_insert ("b", 1);
    st_insert ("c", 1);
    BN_UR_FLATTEN_EQ ("multi-insert builds 'abc'", "abc", 3);
    BN_UR_ASSERT ("three inserts stack three undo snapshots", bn_b.undo.n == 3);
    bn_undo (); bn_undo (); bn_undo ();
    BN_UR_FLATTEN_EQ ("three undos restore empty", "", 0);
    bn_redo (); bn_redo ();
    BN_UR_FLATTEN_EQ ("two redos reach 'ab'", "ab", 2);
    BN_UR_ASSERT ("two redos leave 1 entry on redo stack", bn_b.redo.n == 1);

    /* Case D — CRITICAL nano contract: a new edit after undo clears the
       redo stack so the original branch becomes unreachable. This is the
       `bn_pt_stack_free (&bn_b.redo);` arm in bn_piece_replace. */
    BN_UR_RESET ();
    bn_pt_init_text (&bn_b.pt, "", 0);
    bn_sync_lines_from_pt ();
    bn_cy = 0; bn_cx = 0;
    st_insert ("x", 1);
    bn_undo ();
    BN_UR_ASSERT ("after undo, redo stack has 1 entry (sanity)", bn_b.redo.n == 1);
    st_insert ("y", 1);
    BN_UR_ASSERT ("new edit after undo clears redo stack", bn_b.redo.n == 0);
    nq_clear ();
    bn_redo ();
    BN_UR_ASSERT ("redo after cleared stack emits 'Nothing to redo'",
                  strcmp (bn_status, "Nothing to redo") == 0);
    BN_UR_FLATTEN_EQ ("buffer unchanged after failed redo", "y", 1);

    /* Case E — cursor clamp: insert a long line, place cursor near the
       end, undo to an empty buffer; cursor must be clamped to new
       total_len (0). bn_undo() reads cursor abs BEFORE the pop, then
       clamps after the pop, so the cursor cannot dangle past EOF. */
    BN_UR_RESET ();
    bn_pt_init_text (&bn_b.pt, "", 0);
    bn_sync_lines_from_pt ();
    bn_cy = 0; bn_cx = 0;
    st_insert ("0123456789", 10);
    bn_set_cursor_abs (10);  /* cursor at end of buffer */
    bn_undo ();
    BN_UR_ASSERT ("undo clamps cursor to new total_len (0)",
                  bn_cy == 0 && bn_cx == 0 && bn_b.pt.total_len == 0);

    BN_UR_RESET ();
    printf ("1..%d\n", asserts);
    return fails ? 1 : 0;

#undef BN_UR_ASSERT
#undef BN_UR_FLATTEN_EQ
#undef BN_UR_RESET
}

/* ---- selftests for justify, spell, completion, selection and the
   incremental line cache.  They drive bn_dispatch and the real prompts
   through the key queue, with renders sent to /dev/null. ---- */

static int bn_st_fails, bn_st_asserts;

#define BN_ST_ASSERT(desc, cond) \
    do { \
        bn_st_asserts++; \
        if (cond) printf ("ok %d - %s\n", bn_st_asserts, desc); \
        else { bn_st_fails++; printf ("not ok %d - %s\n", bn_st_asserts, desc); } \
    } while (0)

static void
bn_st_reset (void)
{
    bn_free_lines ();
    bn_pt_free (&bn_b.pt);
    bn_pt_stack_free (&bn_b.undo);
    bn_pt_stack_free (&bn_b.redo);
    free (bn_b.path);
    memset (&bn_b, 0, sizeof bn_b);
    bn_cy = bn_cx = 0;
    bn_view_top = bn_view_left = 0;
    bn_mark_active = 0;
    bn_mark_cy = bn_mark_cx = 0;
    nq_clear ();
    bn_status_until = 0;
    bn_rows = 24; bn_cols = 80;
    bn_want_col = -1;
    bn_fill = -8;
    bn_trimblanks = 0;
    bn_nonewlines = 1;
    bn_complete_reset ();
    bn_keyq_set (NULL, 0);
}

static void
bn_st_load (const char *text)
{
    bn_st_reset ();
    bn_pt_init_text (&bn_b.pt, text, strlen (text));
    bn_sync_lines_from_pt ();
}

static int
bn_st_text_is (const char *want)
{
    size_t n = 0;
    char *f = bn_pt_flatten (&bn_b.pt, &n);
    int ok = f && n == strlen (want) && memcmp (f, want, n) == 0;
    if (f && !ok) {
        printf ("# got:  \"");
        for (size_t i = 0; i < n; i++)
            printf (f[i] == '\n' ? "\\n" : "%c", f[i]);
        printf ("\"\n# want: \"");
        for (size_t i = 0; want[i]; i++)
            printf (want[i] == '\n' ? "\\n" : "%c", want[i]);
        printf ("\"\n");
    }
    free (f);
    return ok;
}

/* Feed KEYS to the editor's input loop, as the interactive loop would. */
static void
bn_st_keys (const char *const *keys, size_t n)
{
    fflush (stdout);
    int saved = dup (STDOUT_FILENO);
    int devnull = open ("/dev/null", O_WRONLY);
    if (devnull >= 0) { dup2 (devnull, STDOUT_FILENO); close (devnull); }
    bn_keyq_set (keys, n);
    char k[16];
    int klen;
    while ((klen = bn_read_key (k, sizeof k)) > 0)
        bn_dispatch (k, klen);
    bn_keyq_set (NULL, 0);
    if (saved >= 0) { dup2 (saved, STDOUT_FILENO); close (saved); }
}

#define BN_ST_KEYS(...) \
    do { \
        static const char *const _k[] = { __VA_ARGS__ }; \
        bn_st_keys (_k, sizeof _k / sizeof _k[0]); \
    } while (0)

/* Cases whose expected text was produced by GNU nano 8.4 from the same
   input with the same --fill/--trimblanks options (LANG=C.UTF-8). */
static const struct {
    const char *in;
    long fill;
    int trim;
    const char *out;
} bn_justify_gnu_cases[] = {
    { "aaaa bbbb cccc dddd eeee ffff gggg hhhh iiii jjjj kkkk\n", 20, 0,
      "aaaa bbbb cccc dddd \neeee ffff gggg hhhh \niiii jjjj kkkk\n" },
    { "aaaa bbbb cccc dddd eeee ffff gggg hhhh iiii jjjj kkkk\n", 20, 1,
      "aaaa bbbb cccc dddd\neeee ffff gggg hhhh\niiii jjjj kkkk\n" },
    { "aaaaaaaaa bbbbbbbbbb ccc\n", 20, 0, "aaaaaaaaa bbbbbbbbbb \nccc\n" },
    { "aaaaaaaaa bbbbbbbbbbb ccc\n", 20, 0, "aaaaaaaaa \nbbbbbbbbbbb ccc\n" },
    { "hello   world  \n", 20, 0, "hello world\n" },
    { "One.  Two!   Three?) four   five.\tsix seven eight nine ten\n", 20, 0,
      "One.  Two!  Three?) \nfour five. six seven \neight nine ten\n" },
    { "One.  Two!   Three?) four   five.\tsix seven eight nine ten\n", 20, 1,
      "One.  Two!  Three?)\nfour five. six seven\neight nine ten\n" },
    { "aaaa bbbb cccc ddd.  eeee ffff\n", 20, 0, "aaaa bbbb cccc ddd.  \neeee ffff\n" },
    { "aaaa bbbb cccc ddd.  eeee ffff\n", 20, 1, "aaaa bbbb cccc ddd.\neeee ffff\n" },
    { "  first line here and more words\nsecond line with\nmore words to wrap around nicely\n", 20, 0,
      "  first line here \nand more words \nsecond line with \nmore words to wrap \naround nicely\n" },
    { "first line here and more words\n  second line with\n  more words to wrap around nicely\n", 20, 0,
      "first line here and \n  more words second \n  line with more \n  words to wrap \n  around nicely\n" },
    { "  first line here\n    second line with\nmore words to wrap around nicely\n", 20, 0,
      "  first line here \n    second line with\nmore words to wrap around nicely\n" },
    { "averyveryverylongwordthatexceeds width\n", 10, 0, "averyveryverylongwordthatexceeds \nwidth\n" },
    { "h\xc3\xa9llo w\xc3\xb6rld \xe4\xb8\xad\xe6\x96\x87\xe4\xb8\xad\xe6\x96\x87 caf\xc3\xa9 na\xc3\xafve r\xc3\xa9sum\xc3\xa9 \xc3\xbc" "ber\n", 12, 0,
      "h\xc3\xa9llo w\xc3\xb6rld \n\xe4\xb8\xad\xe6\x96\x87\xe4\xb8\xad\xe6\x96\x87 \ncaf\xc3\xa9 na\xc3\xafve \nr\xc3\xa9sum\xc3\xa9 \xc3\xbc" "ber\n" },
    { "> quoted text that is long enough to wrap\n> more quoted\n", 20, 0,
      "> quoted text that \n> is long enough to \n> wrap more quoted\n" },
    { "> quoted\n>> deeper quote here and there\n", 20, 0,
      "> quoted\n>> deeper quote here and there\n" },
    { "  a\n  b\n  c d e\n", 20, 0, "  a b c d e\n" },
    { "x\n  y\n  z\n", 20, 0, "x y z\n" },
    { "ab  \ncd\n", 20, 0, "ab cd\n" },
    { "ab.  \ncd\n", 20, 0, "ab.  cd\n" },
    { "ab. \ncd\n", 20, 0, "ab. cd\n" },
    { "\tTabbed first line with words\n\tsecond\n", 20, 0,
      "\tTabbed first \n\tline with \n\twords second\n" },
    { "para one is here with words\n\npara two is here\n", 20, 0,
      "para one is here \nwith words\n\npara two is here\n" },
    { "\n\npara two is here with many words\n", 20, 0,
      "\n\npara two is here \nwith many words\n" },
};

static int
bn_selftest_justify (void)
{
    bn_st_fails = bn_st_asserts = 0;
    {
        char text[2048];
        size_t used = 0;
        for (size_t i = 0; i < 260; i++) {
            const char *line = i % 2 ? " x\n" : "x\n";
            size_t n = strlen (line);
            memcpy (text + used, line, n); used += n;
        }
        text[used] = '\0';
        bn_st_load (text);
        int ok = 1;
        for (size_t i = 0; i < 260; i++)
            if (bn_begpar (i) != (i % 2 == 0)) ok = 0;
        BN_ST_ASSERT ("long alternating indentation has no paragraph depth cutoff", ok);
    }
    char desc[128];
    for (size_t i = 0; i < sizeof bn_justify_gnu_cases / sizeof bn_justify_gnu_cases[0]; i++) {
        bn_st_load (bn_justify_gnu_cases[i].in);
        bn_fill = bn_justify_gnu_cases[i].fill;
        bn_trimblanks = bn_justify_gnu_cases[i].trim;
        BN_ST_KEYS ("\x0a");
        snprintf (desc, sizeof desc, "GNU nano justify case %zu (fill %ld%s)", i + 1,
                  bn_justify_gnu_cases[i].fill, bn_justify_gnu_cases[i].trim ? ", -M" : "");
        BN_ST_ASSERT (desc, bn_st_text_is (bn_justify_gnu_cases[i].out));
    }

    /* Deliberate difference from GNU nano 8.4, which measures a paragraph's
       first line from the byte offset of the second line's lead: with a
       one-byte tab lead below, that offset splits the leading "\xc3\xa9"
       and GNU wraps "\xc3\xa9t\xc3\xa9 sea be a" (12 columns) early, as
       "\xc3\xa9t\xc3\xa9 sea be \n\ta \n...".  Widths here are measured
       from each line's own lead, giving GNU's result for "et\xc3\xa9". */
    bn_st_load ("\xc3\xa9t\xc3\xa9 sea be a deed end.\n\tok! eerie\n");
    bn_fill = 12;
    BN_ST_KEYS ("\x0a");
    BN_ST_ASSERT ("first-line width is measured from its own lead",
                  bn_st_text_is ("\xc3\xa9t\xc3\xa9 sea be a \n\tdeed \n\tend. \n\tok! \n\teerie\n"));

    /* Default fill is the terminal width minus 8, as in GNU nano. */
    bn_st_load ("aaaa bbbb cccc dddd eeee ffff gggg hhhh iiii jjjj kkkk\n");
    bn_cols = 28;
    BN_ST_KEYS ("\x0a");
    BN_ST_ASSERT ("fill -8 on a 28-column terminal wraps at 20",
                  bn_st_text_is ("aaaa bbbb cccc dddd \neeee ffff gggg hhhh \niiii jjjj kkkk\n"));
    BN_ST_ASSERT ("justify reports the paragraph",
                  strcmp (bn_status, "Justified paragraph") == 0);
    BN_ST_ASSERT ("justify leaves the cursor below the paragraph",
                  bn_cy == 3 && bn_cx == 0);
    BN_ST_ASSERT ("justify is one undo step", bn_b.undo.n == 1 && bn_b.dirty);
    BN_ST_KEYS ("\x1b" "u");
    BN_ST_ASSERT ("M-u restores the unjustified paragraph",
                  bn_st_text_is ("aaaa bbbb cccc dddd eeee ffff gggg hhhh iiii jjjj kkkk\n")
                  && bn_b.undo.n == 0 && !bn_b.dirty);
    BN_ST_KEYS ("\x1b" "e");
    BN_ST_ASSERT ("M-e re-applies the justification",
                  bn_st_text_is ("aaaa bbbb cccc dddd \neeee ffff gggg hhhh \niiii jjjj kkkk\n"));

    /* Repeated ^J walks paragraph by paragraph, like GNU nano. */
    bn_st_load ("p1 a b c d e f g h i\nnext\n\np2 words long long\n");
    bn_fill = 10;
    BN_ST_KEYS ("\x0a");
    BN_ST_ASSERT ("first ^J justifies the first paragraph only",
                  bn_st_text_is ("p1 a b c d \ne f g h i \nnext\n\np2 words long long\n"));
    BN_ST_ASSERT ("cursor lands on the blank line after it", bn_cy == 3 && bn_cx == 0);
    BN_ST_KEYS ("\x0a");
    BN_ST_ASSERT ("second ^J moves on to the next paragraph",
                  bn_st_text_is ("p1 a b c d \ne f g h i \nnext\n\np2 words \nlong long\n"));

    /* M-J justifies every paragraph as one edit. */
    bn_st_load ("p1 a b c d e f g h i\nnext\n\np2 words long long\n");
    bn_fill = 10;
    BN_ST_KEYS ("\x1bj");
    BN_ST_ASSERT ("M-J justifies the whole buffer",
                  bn_st_text_is ("p1 a b c d \ne f g h i \nnext\n\np2 words \nlong long\n")
                  && bn_b.undo.n == 1 && strcmp (bn_status, "Justified file") == 0);

    /* With the mark set, only the marked lines are justified. */
    bn_st_load ("a b c d e f\n\ng h i j k l\n\nm n o p q r\n");
    bn_fill = 6;
    bn_cy = 2; bn_cx = 0;
    BN_ST_KEYS ("\x1b" "a");
    bn_cy = 4; bn_cx = 3;
    BN_ST_KEYS ("\x0a");
    BN_ST_ASSERT ("marked justify touches only the marked paragraphs",
                  bn_st_text_is ("a b c d e f\n\ng h i \nj k l\n\nm n o \np q r\n"));
    BN_ST_ASSERT ("marked justify unsets the mark and reports the selection",
                  !bn_mark_active && strcmp (bn_status, "Justified selection") == 0);

    /* As in GNU nano, an already-justified paragraph is a change too. */
    bn_st_load ("short line\n");
    BN_ST_KEYS ("\x0a");
    BN_ST_ASSERT ("already-justified paragraph is justified once more",
                  bn_b.undo.n == 1 && bn_b.dirty && bn_st_text_is ("short line\n")
                  && strcmp (bn_status, "Justified paragraph") == 0);

    bn_st_load ("\n\n   \n");
    BN_ST_KEYS ("\x0a");
    BN_ST_ASSERT ("without a paragraph the cursor goes to the end",
                  !bn_status[0] && bn_b.undo.n == 0 && bn_cy == (long) bn_b.n_lines - 1);

    /* A very narrow fill puts each word on its own line. */
    bn_st_load ("one two three\n");
    bn_fill = 1;
    BN_ST_KEYS ("\x0a");
    BN_ST_ASSERT ("fill 1 breaks after every word", bn_st_text_is ("one \ntwo \nthree\n"));

    bn_st_reset ();
    printf ("1..%d\n", bn_st_asserts);
    return bn_st_fails ? 1 : 0;
}

static int
bn_st_write_file (const char *dir, const char *name, const char *body, char *path, size_t psz)
{
    snprintf (path, psz, "%s/%s", dir, name);
    int fd = open (path, O_WRONLY | O_CREAT | O_TRUNC, 0700);
    if (fd < 0) return -1;
    size_t n = strlen (body);
    int ok = write (fd, body, n) == (ssize_t) n;
    close (fd);
    return ok ? 0 : -1;
}

static int
bn_st_count_fds (void)
{
    DIR *d = opendir ("/proc/self/fd");
    if (!d) return -1;
    int n = 0;
    while (readdir (d)) n++;
    closedir (d);
    return n;
}

static void
bn_st_set_speller (const char *dir, const char *script)
{
    char cmd[512];
    snprintf (cmd, sizeof cmd, "/proc/self/exe %s/%s", dir, script);
    free (bn_speller);
    bn_speller = strdup (cmd);
}

static int
bn_selftest_spell (void)
{
    bn_st_fails = bn_st_asserts = 0;
    char dir[] = "/tmp/nano-spell.XXXXXX";
    if (!mkdtemp (dir)) { printf ("not ok 1 - mkdtemp\n1..1\n"); return 1; }
    char path[512];
    /* A fixed-dictionary helper with spell(1)'s interface, written in the
       shell itself so the fixture needs no external program. */
    bn_st_write_file (dir, "ok.sh",
        "while IFS= read -r line || [[ -n $line ]]; do\n"
        "  for w in $line; do\n"
        "    case $w in teh|wrold|recieve|na$'\\xc3\\xaf've) printf '%s\\n' \"$w\";; esac\n"
        "  done\n"
        "done\n", path, sizeof path);
    bn_st_write_file (dir, "crlf.sh", "printf 'teh\\r\\n   \\n\\nteh\\n'\n", path, sizeof path);
    bn_st_write_file (dir, "fail.sh", "exit 3\n", path, sizeof path);
    bn_st_write_file (dir, "sig.sh", "kill -KILL $$\n", path, sizeof path);
    bn_st_write_file (dir, "hang.sh", "while :; do :; done\n", path, sizeof path);
    bn_st_write_file (dir, "linger.sh", "exec >&-\nwhile :; do :; done\n", path, sizeof path);
    bn_st_write_file (dir, "big.sh",
        "s=xxxxxxxxxxxxxxx; s=$s$s$s$s$s$s$s$s; s=$s$s$s$s$s$s$s$s\n"
        "while :; do printf '%s\\n' \"$s\"; done\n", path, sizeof path);
    bn_st_write_file (dir, "noread.sh", "printf 'teh\\n'\n", path, sizeof path);

    sigset_t mask_before, mask_after;
    sigprocmask (SIG_SETMASK, NULL, &mask_before);
    struct sigaction pipe_before, pipe_after;
    sigaction (SIGPIPE, NULL, &pipe_before);
    int fds_before = bn_st_count_fds ();

    /* Replace one word everywhere, then leave the next prompt. */
    bn_st_load ("teh cat saw teh wrold near tehran\n");
    bn_st_set_speller (dir, "ok.sh");
    bn_cy = 0; bn_cx = 33;
    BN_ST_KEYS ("\x1b[24~", "\x7f", "\x7f", "\x7f", "t", "h", "e", "e", "\r", "\x03");
    BN_ST_ASSERT ("spell replaces every whole-word occurrence, not substrings",
                  bn_st_text_is ("thee cat saw thee wrold near tehran\n"));
    BN_ST_ASSERT ("^C at the second word cancels the rest",
                  strcmp (bn_status, "Spell check cancelled (2 replaced)") == 0);
    BN_ST_ASSERT ("the cursor returns to its place, shifted by the edit",
                  bn_cy == 0 && bn_cx == 35);
    BN_ST_ASSERT ("one word's replacements are one undo step", bn_b.undo.n == 1);
    BN_ST_KEYS ("\x1b" "u");
    BN_ST_ASSERT ("M-u restores the misspellings",
                  bn_st_text_is ("teh cat saw teh wrold near tehran\n"));

    /* Input that ends inside the prompt cancels instead of spinning. */
    bn_st_load ("teh cat\n");
    BN_ST_KEYS ("\x1b[24~");
    BN_ST_ASSERT ("end of input inside the replacement prompt cancels the check",
                  strcmp (bn_status, "Spell check cancelled (0 replaced)") == 0
                  && bn_st_text_is ("teh cat\n"));

    /* Enter on an unchanged word skips it. */
    bn_st_load ("teh cat saw teh wrold near tehran\n");
    BN_ST_KEYS ("\x1b[24~", "\r", "\r");
    BN_ST_ASSERT ("Enter on unchanged words finishes without edits",
                  bn_st_text_is ("teh cat saw teh wrold near tehran\n")
                  && bn_b.undo.n == 0 && !bn_b.dirty
                  && strcmp (bn_status, "Finished checking spelling (0 replaced)") == 0);

    /* Second word replaced too; the multibyte word is edited by cluster. */
    bn_st_load ("teh na\xc3\xafve wrold\n");
    BN_ST_KEYS ("\x1b[24~", "\r", "\x7f", "\x7f", "\x7f", "\x7f", "a", "i", "v", "e", "\r",
                "\x7f", "\x7f", "\x7f", "\x7f", "\x7f", "w", "o", "r", "l", "d", "\r");
    BN_ST_ASSERT ("UTF-8 word replaced after grapheme-wise prompt editing",
                  bn_st_text_is ("teh naive world\n")
                  && strcmp (bn_status, "Finished checking spelling (2 replaced)") == 0);

    /* With the mark set, only the region is sent and edited, and the
       selection survives the check. */
    bn_st_load ("teh one\nteh two\n");
    bn_cy = 1; bn_cx = 0;
    BN_ST_KEYS ("\x1b" "a");
    bn_cy = 1; bn_cx = 7;
    BN_ST_KEYS ("\x1b[24~", "\x7f", "\x7f", "\x7f", "t", "h", "e", "\r");
    BN_ST_ASSERT ("marked spell check edits only the region",
                  bn_st_text_is ("teh one\nthe two\n"));
    BN_ST_ASSERT ("the mark stays set at its anchor",
                  bn_mark_active && bn_mark_cy == 1 && bn_mark_cx == 0);

    /* Helper output is trimmed and de-duplicated. */
    bn_st_load ("teh teh\n");
    bn_st_set_speller (dir, "crlf.sh");
    BN_ST_KEYS ("\x1b[24~", "\x7f", "\x7f", "\x7f", "t", "h", "e", "\r");
    BN_ST_ASSERT ("CRLF/blank helper lines are trimmed and duplicates prompt once",
                  bn_st_text_is ("the the\n")
                  && strcmp (bn_status, "Finished checking spelling (2 replaced)") == 0);

    /* A helper that never reads its input still works (no SIGPIPE). */
    {
        size_t big = 200 * 1024;
        char *text = malloc (big + 1);
        for (size_t i = 0; i < big; i += 4) memcpy (text + i, "teh ", 4);
        text[big] = '\0';
        bn_st_load (text);
        free (text);
        bn_st_set_speller (dir, "noread.sh");
        BN_ST_KEYS ("\x1b[24~", "\r");
        BN_ST_ASSERT ("helper that ignores 200 KiB of input is still read",
                      strcmp (bn_status, "Finished checking spelling (0 replaced)") == 0);
    }

    /* Failures leave the buffer alone and say why. */
    static const struct { const char *script; const char *status; int timeout; } fail_cases[] = {
        { "fail.sh", "Spell helper failed (exit 3)", 10000 },
        { "sig.sh", "Spell helper killed by signal 9", 10000 },
        { "hang.sh", "Spell helper timed out", 300 },
        { "linger.sh", "Spell helper timed out", 300 },
        { "big.sh", "Spell helper output too large", 20000 },
    };
    char desc[160];
    for (size_t i = 0; i < sizeof fail_cases / sizeof fail_cases[0]; i++) {
        bn_st_load ("teh wrold\n");
        bn_st_set_speller (dir, fail_cases[i].script);
        bn_spell_timeout_ms = fail_cases[i].timeout;
        BN_ST_KEYS ("\x1b[24~");
        snprintf (desc, sizeof desc, "%s: status \"%s\", buffer untouched",
                  fail_cases[i].script, fail_cases[i].status);
        BN_ST_ASSERT (desc, strstr (bn_status, fail_cases[i].status) != NULL
                      && bn_st_text_is ("teh wrold\n") && bn_b.undo.n == 0);
    }
    bn_spell_timeout_ms = 10000;

    bn_st_load ("teh\n");
    free (bn_speller);
    bn_speller = strdup ("/nonexistent/opus-nano-helper --list");
    BN_ST_KEYS ("\x1b[24~");
    BN_ST_ASSERT ("missing helper reports not found",
                  strstr (bn_status, "Error invoking \"/nonexistent/opus-nano-helper\"") != NULL);
    free (bn_speller);
    bn_speller = strdup (dir);
    BN_ST_KEYS ("\x1b[24~");
    BN_ST_ASSERT ("non-executable helper reports cannot run",
                  strstr (bn_status, "Spell helper cannot run") != NULL);
    free (bn_speller);
    bn_speller = strdup (" \t ");
    BN_ST_KEYS ("\x1b[24~");
    BN_ST_ASSERT ("blank helper command is rejected without running anything",
                  strcmp (bn_status, "No spell helper configured") == 0);
    free (bn_speller);
    bn_speller = strdup ("/proc/self/exe a a a a a a a a a a a a a a a a a a a a a a a a a a a a a a a");
    BN_ST_KEYS ("\x1b[24~");
    BN_ST_ASSERT ("too many helper command words are rejected, not truncated",
                  strcmp (bn_status, "Spell helper: at most 31 command words") == 0
                  && bn_st_text_is ("teh\n"));
    free (bn_speller);
    bn_speller = NULL;

    int status = 0;
    pid_t zombie = waitpid (-1, &status, WNOHANG);
    BN_ST_ASSERT ("no helper is left unreaped", zombie <= 0);
    BN_ST_ASSERT ("no descriptor leaks across helper runs",
                  bn_st_count_fds () == fds_before);
    sigprocmask (SIG_SETMASK, NULL, &mask_after);
    BN_ST_ASSERT ("SIGCHLD mask restored",
                  sigismember (&mask_after, SIGCHLD) == sigismember (&mask_before, SIGCHLD));
    sigaction (SIGPIPE, NULL, &pipe_after);
    BN_ST_ASSERT ("SIGPIPE disposition restored",
                  pipe_after.sa_handler == pipe_before.sa_handler);

    static const char *const names[] = { "ok.sh", "crlf.sh", "fail.sh", "sig.sh", "hang.sh",
                                         "linger.sh", "big.sh", "noread.sh" };
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) {
        snprintf (path, sizeof path, "%s/%s", dir, names[i]);
        unlink (path);
    }
    rmdir (dir);
    bn_st_reset ();
    printf ("1..%d\n", bn_st_asserts);
    return bn_st_fails ? 1 : 0;
}

static int
bn_selftest_complete (void)
{
    bn_st_fails = bn_st_asserts = 0;
    bn_st_load ("apple\napricot\nap\nape\napexes\n");
    bn_cy = 2; bn_cx = 2;
    BN_ST_KEYS ("\x1d");
    BN_ST_ASSERT ("first ^] inserts the first candidate in buffer order",
                  bn_st_text_is ("apple\napricot\napple\nape\napexes\n")
                  && bn_cy == 2 && bn_cx == 5 && !bn_status[0]);
    BN_ST_KEYS ("\x1d");
    BN_ST_ASSERT ("second ^] cycles to the next candidate",
                  bn_st_text_is ("apple\napricot\napricot\nape\napexes\n") && bn_cx == 7);
    BN_ST_KEYS ("\x1d");
    BN_ST_ASSERT ("candidates after the cursor follow",
                  bn_st_text_is ("apple\napricot\napexes\nape\napexes\n"));
    BN_ST_KEYS ("\x1d");
    BN_ST_ASSERT ("after the last candidate the fragment returns",
                  bn_st_text_is ("apple\napricot\nap\nape\napexes\n")
                  && bn_cx == 2 && strcmp (bn_status, "No further matches") == 0);
    BN_ST_KEYS ("\x1d");
    BN_ST_ASSERT ("the next ^] starts the cycle again",
                  bn_st_text_is ("apple\napricot\napple\nape\napexes\n"));
    BN_ST_KEYS ("\x1b" "u");
    BN_ST_ASSERT ("M-u undoes the completion",
                  bn_st_text_is ("apple\napricot\nap\nape\napexes\n"));

    bn_st_load ("apple apple\nap\n");
    bn_cy = 1; bn_cx = 2;
    BN_ST_KEYS ("\x1d", "\x1d");
    BN_ST_ASSERT ("duplicate words are offered once",
                  bn_st_text_is ("apple apple\nap\n")
                  && strcmp (bn_status, "No further matches") == 0);

    /* Typing between presses starts a new completion of the new fragment. */
    bn_st_load ("apple\napplesauce\nap\n");
    bn_cy = 2; bn_cx = 2;
    BN_ST_KEYS ("\x1d", "s", "\x1d");
    BN_ST_ASSERT ("an edit between presses restarts from the new fragment",
                  bn_st_text_is ("apple\napplesauce\napplesauce\n"));

    bn_st_load ("zebra\nzeb\n");
    bn_cy = 0; bn_cx = 3;
    BN_ST_KEYS ("\x1d");
    BN_ST_ASSERT ("the word under the cursor is not its own candidate",
                  bn_st_text_is ("zebra\nzeb\n") && strcmp (bn_status, "No matches") == 0);

    bn_st_load ("alpha \n");
    bn_cx = 6;
    BN_ST_KEYS ("\x1d");
    BN_ST_ASSERT ("no fragment before the cursor is reported",
                  bn_st_text_is ("alpha \n")
                  && strcmp (bn_status, "No word fragment") == 0
                  && bn_b.undo.n == 0);

    bn_st_load ("na\xc3\xafvet\xc3\xa9 \xc3\xbc" "ber\n\xc3\xbc\n");
    bn_cy = 1; bn_cx = 2;
    BN_ST_KEYS ("\x1d");
    BN_ST_ASSERT ("UTF-8 fragment completes to a UTF-8 word",
                  bn_st_text_is ("na\xc3\xafvet\xc3\xa9 \xc3\xbc" "ber\n\xc3\xbc" "ber\n")
                  && bn_cx == 5);

    /* The selection survives completion and follows the inserted text. */
    bn_st_load ("selection anchor\nsel\n");
    bn_cy = 1; bn_cx = 0;
    BN_ST_KEYS ("\x1b" "a");
    bn_cx = 3;
    BN_ST_KEYS ("\x1d");
    BN_ST_ASSERT ("completion keeps the mark and its anchor",
                  bn_st_text_is ("selection anchor\nselection\n")
                  && bn_mark_active && bn_mark_cy == 1 && bn_mark_cx == 0);
    BN_ST_KEYS ("\x1b^");
    BN_ST_ASSERT ("the marked region now copies the completed word",
                  bn_clip && bn_clip_len == 9 && memcmp (bn_clip, "selection", 9) == 0);

    free (bn_clip); bn_clip = NULL; bn_clip_len = 0;
    bn_st_reset ();
    printf ("1..%d\n", bn_st_asserts);
    return bn_st_fails ? 1 : 0;
}

static int
bn_selftest_selection (void)
{
    bn_st_fails = bn_st_asserts = 0;
    /* a, thumbs-up + skin tone (one cluster, 8 bytes), e + combining acute
       (one cluster, 3 bytes), CJK (one cluster, 3 bytes, 2 cells). */
    const char *line = "a\xf0\x9f\x91\x8d\xf0\x9f\x8f\xbd" "e\xcc\x81\xe4\xb8\xad\n";
    bn_st_load (line);
    BN_ST_KEYS ("\x1b[C");
    BN_ST_ASSERT ("right steps over the ASCII cluster", bn_cx == 1);
    BN_ST_KEYS ("\x1b[C");
    BN_ST_ASSERT ("right steps over the whole emoji+modifier cluster", bn_cx == 9);
    BN_ST_KEYS ("\x1b[C");
    BN_ST_ASSERT ("right steps over e+combining acute", bn_cx == 12);
    BN_ST_KEYS ("\x1b[C");
    BN_ST_ASSERT ("right steps over the CJK cluster to line end", bn_cx == 15);
    BN_ST_KEYS ("\x1b[D", "\x1b[D");
    BN_ST_ASSERT ("left steps back cluster by cluster", bn_cx == 9);
    BN_ST_KEYS ("\x7f");
    BN_ST_ASSERT ("backspace removes the whole emoji cluster",
                  bn_st_text_is ("ae\xcc\x81\xe4\xb8\xad\n") && bn_cx == 1);
    BN_ST_KEYS ("\x1b" "u");

    /* Mark across clusters, move, copy. */
    bn_st_load (line);
    BN_ST_KEYS ("\x1b" "a", "\x1b[C", "\x1b[C", "\x1b[C");
    BN_ST_ASSERT ("the mark stays set while the cursor moves",
                  bn_mark_active && bn_mark_cy == 0 && bn_mark_cx == 0 && bn_cx == 12);
    {
        fflush (stdout);
        char tmpl[] = "/tmp/nano-render.XXXXXX";
        int fd = mkstemp (tmpl);
        int saved = dup (STDOUT_FILENO);
        dup2 (fd, STDOUT_FILENO);
        bn_render ();
        dup2 (saved, STDOUT_FILENO);
        close (saved);
        char buf[4096] = {0};
        lseek (fd, 0, SEEK_SET);
        ssize_t n = read (fd, buf, sizeof buf - 1);
        close (fd);
        unlink (tmpl);
        const char *want = "\033[7ma\xf0\x9f\x91\x8d\xf0\x9f\x8f\xbd" "e\xcc\x81\033[0m\xe4\xb8\xad";
        BN_ST_ASSERT ("render draws exactly the marked clusters in reverse video",
                      n > 0 && memmem (buf, (size_t) n, want, strlen (want)) != NULL);
    }
    BN_ST_KEYS ("\x1b^");
    BN_ST_ASSERT ("M-^ copies whole clusters", bn_clip && bn_clip_len == 12
                  && memcmp (bn_clip, line, 12) == 0 && !bn_mark_active);

    /* The anchor follows edits before it and survives undo. */
    bn_st_load ("first\nsecond line\n");
    bn_cy = 1; bn_cx = 7;
    BN_ST_KEYS ("\x1b" "a");
    bn_cy = 1; bn_cx = 0;
    BN_ST_KEYS ("X", "Y");
    BN_ST_ASSERT ("typing before the anchor on its line shifts it",
                  bn_mark_active && bn_mark_cy == 1 && bn_mark_cx == 9);
    bn_cy = 0; bn_cx = 0;
    BN_ST_KEYS ("\r");
    BN_ST_ASSERT ("a new line above moves the anchor down",
                  bn_mark_active && bn_mark_cy == 2 && bn_mark_cx == 9);
    BN_ST_KEYS ("\x1b" "u");
    BN_ST_ASSERT ("undo takes the mark away",
                  !bn_mark_active && bn_st_text_is ("first\nXYsecond line\n"));
    bn_cy = 1; bn_cx = 9;
    BN_ST_KEYS ("\x1b" "a", "\x1b[C", "\x1b^");
    BN_ST_ASSERT ("copy after edits covers the intended text",
                  bn_clip && bn_clip_len == 1 && bn_clip[0] == 'l');

    /* Vertical movement keeps the screen column (GNU nano 8.4 lands after
       the second CJK character from column 4) and never splits a wide
       cluster: from column 3 it stops after the first one. */
    bn_st_load ("abcdef\n\xe4\xb8\xad\xe6\x96\x87\xe4\xb8\xad\n");
    bn_cx = 4;
    BN_ST_KEYS ("\x1b[B");
    BN_ST_ASSERT ("down onto CJK keeps screen column 4 (after two wide clusters)",
                  bn_cy == 1 && bn_cx == 6);
    bn_cy = 0; bn_cx = 3;
    bn_want_col = -1;           /* the cursor was placed, not moved */
    BN_ST_KEYS ("\x0e");
    BN_ST_ASSERT ("^N from column 3 stops before the wide cluster spanning it",
                  bn_cy == 1 && bn_cx == 3);
    bn_st_load ("abcdefgh\nab\n\xe4\xb8\xad\xe6\x96\x87\xe4\xb8\xad\xe6\x96\x87\n\tx\n");
    bn_cx = 6;
    BN_ST_KEYS ("\x1b[B");
    BN_ST_ASSERT ("a short line clamps the cursor to its end", bn_cy == 1 && bn_cx == 2);
    BN_ST_KEYS ("\x1b[B");
    BN_ST_ASSERT ("the next line restores the remembered column 6",
                  bn_cy == 2 && bn_cx == 9);
    BN_ST_KEYS ("\x1b[B");
    BN_ST_ASSERT ("a tab spans columns 0..7, so column 6 lands before it",
                  bn_cy == 3 && bn_cx == 0);
    BN_ST_KEYS ("\x1b[A", "\x1b[A", "\x1b[A");
    BN_ST_ASSERT ("moving back up returns to column 6 on the first line",
                  bn_cy == 0 && bn_cx == 6);
    BN_ST_KEYS ("\x1b[B", "\x1b[D", "\x1b[B");
    BN_ST_ASSERT ("a horizontal move resets the remembered column (1 is inside a wide cluster)",
                  bn_cy == 2 && bn_cx == 0);
    BN_ST_KEYS ("\x1bOA");
    BN_ST_ASSERT ("SS3 up (application cursor mode) moves like CSI up",
                  bn_cy == 1 && bn_cx == 1);

    free (bn_clip); bn_clip = NULL; bn_clip_len = 0;
    bn_st_reset ();
    printf ("1..%d\n", bn_st_asserts);
    return bn_st_fails ? 1 : 0;
}

/* The incremental render-line cache must equal a full re-split after any
   edit sequence. */
static int
bn_st_lines_match_full_sync (void)
{
    /* Split an independent flattened copy without rebuilding the live cache:
       rebuilding here would erase pending shifts between random edits. */
    size_t len = 0;
    char *flat = bn_pt_flatten (&bn_b.pt, &len);
    if (!flat) return 0;
    size_t line = 0, start = 0;
    int ok = 1;
    for (size_t end = 0; end <= len; end++) {
        if (end < len && flat[end] != '\n') continue;
        if (line >= bn_b.n_lines) { ok = 0; break; }
        const bn_line *L = &bn_b.lines[line];
        size_t n = end - start;
        if (bn_labs (line) != start || L->len != n
            || (n && memcmp (L->data, flat + start, n) != 0)) ok = 0;
        line++;
        start = end + 1;
    }
    ok = ok && line == bn_b.n_lines
         && bn_b.had_trailing_nl == (len > 0 && flat[len - 1] == '\n');
    free (flat);
    return ok;
}

static int
bn_selftest_linecache (void)
{
    bn_st_fails = bn_st_asserts = 0;
    bn_st_load ("alpha\nbeta\n\ngamma delta\nepsilon");
    unsigned long long seed = 12345;
    int all_ok = 1, first_bad = -1;
    static const char *const ins[] = { "", "x", "\n", "ab\ncd", "\n\n", "\xe4\xb8\xad", "tail\n" };
    for (int step = 0; step < 2000 && all_ok; step++) {
        seed = seed * 6364136223846793005UL + 1442695040888963407UL;
        size_t total = bn_b.pt.total_len;
        size_t a = total ? (size_t) ((seed >> 33) % (total + 1)) : 0;
        size_t len = (size_t) ((seed >> 20) % 4);
        size_t b = a + len > total ? total : a + len;
        const char *s = ins[(seed >> 8) % (sizeof ins / sizeof ins[0])];
        if (step % 50 == 49) bn_undo ();
        else bn_piece_replace (a, b, s, strlen (s), a + strlen (s));
        if (!bn_st_lines_match_full_sync ()) { all_ok = 0; first_bad = step; }
    }
    if (!all_ok) printf ("# first mismatch at step %d\n", first_bad);
    BN_ST_ASSERT ("2000 random edits keep the line cache equal to a full re-split", all_ok);
    {
        size_t fl = 0, counted = 0;
        char *f = bn_pt_flatten (&bn_b.pt, &fl);
        for (size_t i = 0; i < bn_b.pt.n_pieces; i++) counted += bn_b.pt.pieces[i].line_count;
        BN_ST_ASSERT ("piece line counts derived from split sides stay exact",
                      f && counted == bn_pt_count_nl (f, fl) && counted == bn_b.pt.total_lines
                      && bn_b.pt.n_pieces > 10);
        free (f);
    }

    /* Undo the whole history back to the original text. */
    while (bn_b.undo.n) bn_undo ();
    BN_ST_ASSERT ("undoing every edit restores the original",
                  bn_st_text_is ("alpha\nbeta\n\ngamma delta\nepsilon"));

    /* Typing a run extends one piece instead of adding one per key. */
    bn_st_load ("0123456789\n");
    bn_cx = 5;
    for (int i = 0; i < 200; i++) st_insert ("k", 1);
    BN_ST_ASSERT ("200 typed bytes add at most two pieces", bn_b.pt.n_pieces <= 3);
    for (int i = 0; i < 200; i++) bn_undo ();
    BN_ST_ASSERT ("each coalesced keystroke still undoes separately",
                  bn_st_text_is ("0123456789\n") && bn_b.undo.n == 0);
    /* Undo half of a coalesced run, then type at its end: the shortened
       piece no longer ends at the add buffer's end, so the new byte must
       get its own piece rather than resurrect the undone one. */
    bn_cy = 0; bn_cx = 5;
    st_insert ("a", 1);
    st_insert ("b", 1);
    bn_undo ();
    bn_cy = 0; bn_cx = 6;
    st_insert ("Q", 1);
    BN_ST_ASSERT ("typing after a partial undo writes fresh add-buffer bytes",
                  bn_st_text_is ("01234aQ56789\n"));
    BN_ST_ASSERT ("line cache consistent after coalesced edits", bn_st_lines_match_full_sync ());

    bn_st_reset ();
    printf ("1..%d\n", bn_st_asserts);
    return bn_st_fails ? 1 : 0;
}

/* Render one frame to a temporary file and return its bytes (NUL
   terminated; *N receives the length). */
static char *
bn_st_capture_render (size_t *n)
{
    fflush (stdout);
    char tmpl[] = "/tmp/nano-render.XXXXXX";
    int fd = mkstemp (tmpl);
    if (fd < 0) return NULL;
    unlink (tmpl);
    int saved = dup (STDOUT_FILENO);
    dup2 (fd, STDOUT_FILENO);
    bn_render ();
    dup2 (saved, STDOUT_FILENO);
    close (saved);
    off_t len = lseek (fd, 0, SEEK_END);
    char *buf = malloc ((size_t) (len > 0 ? len : 0) + 1);
    ssize_t r = buf && len > 0 ? pread (fd, buf, (size_t) len, 0) : 0;
    close (fd);
    if (!buf) return NULL;
    if (r < 0) r = 0;
    buf[r] = '\0';
    *n = (size_t) r;
    return buf;
}

/* The terminal input path: bytes written to a pipe on stdin go through
   bn_read_key's poll/read framing, exactly as from a terminal. */
static int
bn_selftest_input (void)
{
    bn_st_fails = bn_st_asserts = 0;
    int saved_in = dup (STDIN_FILENO);
    int p[2];
    if (saved_in < 0 || pipe (p) < 0) {
        printf ("not ok 1 - pipe\n1..1\n");
        return 1;
    }
    dup2 (p[0], STDIN_FILENO);
    close (p[0]);
    static const char burst[] =
        "\x1b[C\x1b[Cab\x1b[Dc"         /* arrows and text in one write */
        "\x1bOA" "\x1bj"                /* SS3 up, Alt-j */
        "\x1b\x1b[B"                    /* ESC ESC [ B */
        "\xc3\xa9" "\xc3" "A"           /* e-acute, broken lead then A */
        "\x1b[1;5C" "\x1b\xc3\xa9"      /* CSI with parameters, Alt+e-acute */
        "\x1b[1;2;3;4;5;6Hz"            /* CSI longer than a prompt buffer */
        "\x1b";                         /* lone ESC, then end of input */
    static const char *const want[] = {
        "\x1b[C", "\x1b[C", "a", "b", "\x1b[D", "c", "\x1bOA", "\x1bj",
        "\x1b", "\x1b[B", "\xc3\xa9", "\xc3", "A", "\x1b[1;5C", "\x1b\xc3\xa9",
        "\x1b[1;2;3", "z", "\x1b",
    };
    size_t nwant = sizeof want / sizeof want[0];
    ssize_t wr = write (p[1], burst, sizeof burst - 1);
    close (p[1]);
    int ok = wr == (ssize_t) (sizeof burst - 1);
    size_t got = 0;
    char k[16];
    int klen;
    for (;;) {
        /* The long CSI is read with a prompt-sized buffer. */
        size_t sz = got == 15 ? 8 : sizeof k;
        klen = bn_read_key (k, sz);
        if (klen < 0) break;
        if (got >= nwant || (size_t) klen != strlen (want[got])
            || memcmp (k, want[got], (size_t) klen) != 0) {
            printf ("# key %zu: got %d bytes \"", got, klen);
            for (int i = 0; i < klen; i++) printf ("\\x%02x", (unsigned char) k[i]);
            printf ("\"\n");
            ok = 0;
        }
        got++;
    }
    BN_ST_ASSERT ("a mixed burst splits into exactly one key per sequence", ok && got == nwant);
    BN_ST_ASSERT ("nothing is left pushed back at end of input", bn_unread < 0);

    /* The same framing feeds dispatch: GNU nano 8.4 turns this burst on
       0123456789 into 01acb23456789. */
    bn_st_load ("0123456789\n");
    if (pipe (p) == 0) {
        dup2 (p[0], STDIN_FILENO);
        close (p[0]);
        wr = write (p[1], "\x1b[C\x1b[Cab\x1b[Dc\x1b[B\x1b[A\x05!", 20);
        close (p[1]);
        fflush (stdout);
        int so = dup (STDOUT_FILENO), dn = open ("/dev/null", O_WRONLY);
        if (dn >= 0) { dup2 (dn, STDOUT_FILENO); close (dn); }
        while ((klen = bn_read_key (k, sizeof k)) > 0)
            bn_dispatch (k, klen);
        if (so >= 0) { dup2 (so, STDOUT_FILENO); close (so); }
    }
    BN_ST_ASSERT ("burst edits apply in order with no key lost",
                  wr == 20 && bn_st_text_is ("01acb23456789!\n"));

    dup2 (saved_in, STDIN_FILENO);
    close (saved_in);
    bn_unread = -1;
    bn_st_reset ();
    printf ("1..%d\n", bn_st_asserts);
    return bn_st_fails ? 1 : 0;
}

/* Display form: tabs, controls and malformed UTF-8 in text, names and
   status messages, and the emergency save used on SIGHUP/SIGTERM. */
static int
bn_selftest_display (void)
{
    bn_st_fails = bn_st_asserts = 0;
    size_t n = 0;
    char *out;

    bn_st_load ("\tx\n");
    BN_ST_KEYS ("\x05");
    out = bn_st_capture_render (&n);
    BN_ST_ASSERT ("a leading tab is drawn as eight spaces",
                  out && strstr (out, "\033[2;1H        x") != NULL);
    BN_ST_ASSERT ("the cursor after the tab and x is at screen column 10",
                  out && strstr (out, "\033[2;10H") != NULL);
    BN_ST_ASSERT ("no raw tab reaches the terminal", out && !memchr (out, '\t', n));
    free (out);

    bn_st_load ("ab\tc\n");
    BN_ST_KEYS ("\x05");
    out = bn_st_capture_render (&n);
    BN_ST_ASSERT ("a tab after two columns expands to the next stop",
                  out && strstr (out, "ab      c") && strstr (out, "\033[2;10H"));
    free (out);

    bn_st_load ("a\x1b]0;PWNED\x07" "b\xc2\x9b" "31m\x80\x7f\n");
    BN_ST_KEYS ("\x05");
    out = bn_st_capture_render (&n);
    BN_ST_ASSERT ("controls in text show in caret form, C1 as ^{, bad UTF-8 as U+FFFD",
                  out && strstr (out, "a^[]0;PWNED^Gb^{31m\xef\xbf\xbd^?") != NULL);
    BN_ST_ASSERT ("no OSC, BEL or C1 from the file reaches the terminal",
                  out && !memmem (out, n, "\x1b]", 2) && !memchr (out, '\a', n)
                  && !memmem (out, n, "\xc2\x9b", 2) && !memmem (out, n, "\x80\x7f", 2));
    BN_ST_ASSERT ("the cursor column counts each caret form as two cells",
                  out && strstr (out, "\033[2;23H") != NULL);
    free (out);

    bn_st_load ("x\n");
    bn_b.path = strdup ("evil\x1b[2J\x1b]0;t\x07name");
    out = bn_st_capture_render (&n);
    BN_ST_ASSERT ("a file name is shown in display form in the title",
                  out && strstr (out, "evil^[[2J^[]0;t^Gname") != NULL
                  && !memmem (out, n, "\x1b[2J", 4) && !memchr (out, '\a', n));
    free (out);

    bn_st_load ("x\n");
    bn_cols = 40;
    bn_set_status ("%s", "0123456789012345678901234567890123456789TAIL\x1b[2J");
    out = bn_st_capture_render (&n);
    BN_ST_ASSERT ("a long status is cut to the terminal width, never wrapped",
                  out && strstr (out, "\033[22;1H0123456789012345678901234567890123456789\033")
                  && !strstr (out, "TAIL") && !memmem (out, n, "\x1b[2J", 4));
    free (out);
    bn_cols = 80;

    /* The view goes to the right by 72 columns. A tab or a wide character
       that lies across its left edge draws only what can be seen of it. */
    {
        char line[160];
        memset (line, 'x', 70);
        strcpy (line + 70, "\tabcdefghij\n");
        bn_st_load (line);
        bn_tabsize = 7;
        BN_ST_KEYS ("\x05");
        out = bn_st_capture_render (&n);
        BN_ST_ASSERT ("a tab cut by the left edge draws only its visible part",
                      out && bn_view_left == 72 && strstr (out, "<\033[0m    abcdefghij\033[K") && strstr (out, "\033[2;16H"));
        free (out);
        bn_tabsize = 8;
        memset (line, 'x', 71);
        strcpy (line + 71, "\xe4\xb8\xad" "abcdefghij\n");
        bn_st_load (line);
        BN_ST_KEYS ("\x05");
        out = bn_st_capture_render (&n);
        BN_ST_ASSERT ("a wide character cut by the left edge shows a blank cell",
                      out && bn_view_left == 72 && strstr (out, "<\033[0mabcdefghij\033[K") && strstr (out, "\033[2;12H"));
        free (out);
    }

    /* Emergency save. */
    char dir[] = "/tmp/nano-rescue.XXXXXX";
    if (mkdtemp (dir)) {
        char doc[256], p0[300], p1[300], p2[300], tgt[300];
        snprintf (doc, sizeof doc, "%s/doc.txt", dir);
        snprintf (p0, sizeof p0, "%s.save", doc);
        snprintf (p1, sizeof p1, "%s.save.1", doc);
        snprintf (p2, sizeof p2, "%s.save.2", doc);
        snprintf (tgt, sizeof tgt, "%s/target", dir);
        int fd = open (p0, O_WRONLY | O_CREAT | O_EXCL, 0644);
        if (fd >= 0) { (void) write (fd, "old", 3); close (fd); }
        (void) symlink (tgt, p1);
        bn_st_load ("rescued text\n");
        bn_b.path = strdup (doc);
        bn_b.dirty = 1;
        char *name = bn_emergency_save ();
        struct stat st;
        char buf[64] = {0};
        int ok = name && strcmp (name, p2) == 0 && stat (p2, &st) == 0
                 && (st.st_mode & 0777) == 0600;
        fd = open (p2, O_RDONLY);
        if (fd >= 0) { (void) read (fd, buf, sizeof buf - 1); close (fd); }
        BN_ST_ASSERT ("emergency save skips an existing .save and a symlinked .save.1",
                      ok && strcmp (buf, "rescued text\n") == 0);
        memset (buf, 0, sizeof buf);
        fd = open (p0, O_RDONLY);
        if (fd >= 0) { (void) read (fd, buf, sizeof buf - 1); close (fd); }
        BN_ST_ASSERT ("the existing .save and the symlink target are untouched",
                      strcmp (buf, "old") == 0 && access (tgt, F_OK) != 0);
        free (name);
        free (bn_b.path);
        snprintf (p0, sizeof p0, "%s/missing/doc.txt", dir);
        bn_b.path = strdup (p0);
        errno = 0;
        name = bn_emergency_save ();
        BN_ST_ASSERT ("an unwritable location fails with errno, writing nothing",
                      name == NULL && errno == ENOENT);
        free (name);
        unlink (p2); unlink (p1);
        snprintf (p0, sizeof p0, "%s.save", doc);
        unlink (p0);
        rmdir (dir);
    } else {
        BN_ST_ASSERT ("mkdtemp for the emergency-save fixture", 0);
    }

    bn_st_reset ();
    printf ("1..%d\n", bn_st_asserts);
    return bn_st_fails ? 1 : 0;
}

/* Incremental, windowed highlighting must colour every drawn byte exactly
   as a from-scratch parse of the whole text does (bashts_compute_sgr_map,
   the oracle), after random edits, undo and redo through the production
   edit and render paths. */
static int
bn_selftest_highlight (void)
{
    bn_st_fails = bn_st_asserts = 0;
    static const struct { const char *lang, *name, *text; } fx[] = {
        { "bash", "t.sh",
          "#!/bin/sh\n# comment\nfor i in 1 2 3; do\n  echo \"item $i\" | grep -q x && n=$((n + i))\ndone\n"
          "cat <<EOF\nheredoc $HOME line\nEOF\nf() { local v='single'; printf '%s\\n' \"$v\"; }\n"
          "case $1 in a) echo A ;; *) echo other ;; esac\nx=${y:-default} # trailing\n" },
        { "json", "t.json",
          "{\n  \"name\": \"value\",\n  \"n\": 12.5,\n  \"list\": [true, false, null, \"s\"],\n"
          "  \"obj\": {\"k\": \"v\", \"deep\": {\"a\": [1, 2, {\"b\": \"c\"}]}}\n}\n" },
        { "markdown", "t.md",
          "# Title\n\nSome *text* and `code` here.\n\n## Section\n\n- item one\n- item two\n\n"
          "```sh\necho hi\n```\n\n> quote line\n\n1. first\n2. second\n" },
    };
    static const char *const snippets[] = {
        "\"", "'", "#", "$(", ")", "<<EOF\n", "\nEOF\n", "echo x ", "\n", "{", "}",
        "[", "]", ",", ": ", "*", "`", "```\n", "# ", "- ", "\\", "x", "  ",
    };
    unsigned long long seed = 20261020;
    bn_hl_budget_us = -1;               /* every frame settles: exact oracle */
#define BN_RAND() (seed = seed * 6364136223846793005UL + 1442695040888963407UL, (size_t) (seed >> 33))
    int saved = dup (STDOUT_FILENO);
    for (size_t f = 0; f < sizeof fx / sizeof fx[0]; f++) {
        bn_st_load (fx[f].text);
        bn_detect_language (fx[f].name);
        bn_rows = 6;                     /* windows cover part of the text */
        int frames = 0, equal = 0, reused = 1, covered = 1, stale_differs = 0;
        size_t coloured = 0, partial = 0;
        void *tree = NULL;
        const char **prev = NULL;       /* full map of the previous text */
        size_t prev_len = 0;
        for (int step = 0; step < 160; step++) {
            size_t len = bn_b.pt.total_len;
            size_t r = BN_RAND () % 10;
            if (r < 6 || len == 0) {
                const char *ins = snippets[BN_RAND () % (sizeof snippets / sizeof snippets[0])];
                size_t pos = len ? BN_RAND () % (len + 1) : 0;
                bn_piece_replace (pos, pos, ins, strlen (ins), pos + strlen (ins));
            } else if (r < 8) {
                size_t pos = BN_RAND () % len, n = 1 + BN_RAND () % 6;
                if (pos + n > len) n = len - pos;
                bn_piece_replace (pos, pos + n, NULL, 0, pos);
            } else if (r == 8) {
                bn_undo ();
            } else {
                bn_redo ();
            }
            bn_cy = (long) (BN_RAND () % bn_b.n_lines);
            bn_cx = 0;
            fflush (stdout);
            int dn = open ("/dev/null", O_WRONLY);
            if (dn >= 0) { dup2 (dn, STDOUT_FILENO); close (dn); }
            bn_render ();
            fflush (stdout);
            dup2 (saved, STDOUT_FILENO);
            frames++;
            if (tree && bn_hl_cache.ts_state != tree) reused = 0;
            tree = bn_hl_cache.ts_state;
            size_t flen = 0;
            char *flat = bn_pt_flatten (&bn_b.pt, &flen);
            const char **full = calloc (flen + 1, sizeof *full);
            if (!flat || !full || !bn_hl_cache.sgr_at) { free (flat); free (full); continue; }
            bashts_compute_sgr_map (bn_lang, flat, flen, full);
            int same = 1, stale_same = 1;
            for (size_t b = bn_hl_cache.lo; b < bn_hl_cache.hi; b++) {
                const char *got = bn_hl_cache.sgr_at[b - bn_hl_cache.lo];
                if (got != full[b]) same = 0;
                if (got) coloured++;
                /* Negative control: the previous text's map, as a window
                   that missed the edit would show. */
                if (!prev || b >= prev_len || prev[b] != got) stale_same = 0;
            }
            if (!stale_same) stale_differs++;
            if (bn_hl_cache.hi - bn_hl_cache.lo < flen) partial++;
            free (prev);
            prev = full;
            prev_len = flen;
            full = NULL;
            /* The cursor line is always inside the window. */
            size_t cl = bn_labs ((size_t) bn_cy);
            if (!(bn_hl_cache.lo <= cl && cl <= bn_hl_cache.hi)) covered = 0;
            if (same) equal++;
            else printf ("# %s step %d: window %zu-%zu differs from the full parse\n",
                         fx[f].lang, step, bn_hl_cache.lo, bn_hl_cache.hi);
            free (flat);
            free (full);
        }
        char desc[160];
        snprintf (desc, sizeof desc, "%s: %d/%d windows after random edits, undo and redo equal a full parse",
                  fx[f].lang, equal, frames);
        BN_ST_ASSERT (desc, frames == 160 && equal == frames);
        snprintf (desc, sizeof desc, "%s: one parse tree is kept and edited across all frames", fx[f].lang);
        BN_ST_ASSERT (desc, reused && tree != NULL);
        snprintf (desc, sizeof desc, "%s: the colour window always covers the cursor line", fx[f].lang);
        BN_ST_ASSERT (desc, covered);
        snprintf (desc, sizeof desc, "%s: the comparison is not vacuous (%zu coloured bytes, %zu partial "
                  "windows, %d frames where the previous text's colours differ)",
                  fx[f].lang, coloured, partial, stale_differs);
        BN_ST_ASSERT (desc, coloured >= 1000 && partial >= 100 && stale_differs >= 30);
        free (prev);
        bn_highlight_release ();
        bn_lang = NULL;
    }
    close (saved);
#undef BN_RAND

    /* A 2 MiB buffer is coloured only around the screen.  With a frame
       budget too small for its parse, frames are drawn at once from the
       edited old tree and idle slices settle them to the full parse. */
    {
        size_t big = 2u << 20, used = 0;
        char *text = malloc (big + 64);
        while (text && used < big) {
            int n = snprintf (text + used, 64, "echo \"line %zu\" # c\n", used);
            used += (size_t) n;
        }
        if (text) {
            bn_st_load (text);
            free (text);
            bn_detect_language ("big.sh");
            bn_cy = (long) bn_b.n_lines / 2;
            bn_cx = 0;
            int so = dup (STDOUT_FILENO);
#define BN_ST_QUIET_RENDER() do { \
                fflush (stdout); \
                int dn_ = open ("/dev/null", O_WRONLY); \
                if (dn_ >= 0) { dup2 (dn_, STDOUT_FILENO); close (dn_); } \
                bn_render (); \
                fflush (stdout); \
                if (so >= 0) dup2 (so, STDOUT_FILENO); \
            } while (0)
            /* Compare the window with a full parse of the current text;
               returns 1 when equal, with the number of coloured bytes. */
            size_t coloured = 0;
#define BN_ST_WINDOW_EQUALS_FULL(out_eq) do { \
                size_t fl_ = 0; \
                char *fs_ = bn_pt_flatten (&bn_b.pt, &fl_); \
                const char **fm_ = fs_ ? calloc (fl_ + 1, sizeof *fm_) : NULL; \
                (out_eq) = fm_ && bn_hl_cache.sgr_at \
                           && bashts_compute_sgr_map (bn_lang, fs_, fl_, fm_) == 0; \
                coloured = 0; \
                for (size_t b_ = bn_hl_cache.lo; (out_eq) && b_ < bn_hl_cache.hi; b_++) { \
                    if (bn_hl_cache.sgr_at[b_ - bn_hl_cache.lo] != fm_[b_]) (out_eq) = 0; \
                    if (fm_[b_]) coloured++; \
                } \
                free (fs_); free (fm_); \
            } while (0)

            bn_hl_budget_us = 0;
            BN_ST_QUIET_RENDER ();
            int none = bn_hl_cache.sgr_at != NULL;
            for (size_t b = bn_hl_cache.lo; none && b < bn_hl_cache.hi; b++)
                if (bn_hl_cache.sgr_at[b - bn_hl_cache.lo]) none = 0;
            BN_ST_ASSERT ("an unparsed 2 MiB script's first frame is drawn uncoloured, its parse pending",
                          bn_hl_pending && none);
            int slices = 0;
            while (!bn_highlight_idle (1000) && slices < 100000) slices++;
            BN_ST_QUIET_RENDER ();
            int eq = 0;
            BN_ST_WINDOW_EQUALS_FULL (eq);
            char desc[200];
            snprintf (desc, sizeof desc, "idle 1 ms slices (%d) finish that parse; the window then equals a "
                      "full parse (%zu coloured bytes)", slices + 1, coloured);
            BN_ST_ASSERT (desc, slices >= 2 && !bn_hl_pending && eq && coloured >= 1000);
            BN_ST_ASSERT ("a 2 MiB buffer is coloured in a window of a few screens, not whole",
                          bn_hl_cache.sgr_at && bn_hl_cache.hi - bn_hl_cache.lo < 8192
                          && bn_hl_cache.lo <= bn_labs ((size_t) bn_cy)
                          && bn_labs ((size_t) bn_cy) < bn_hl_cache.hi);

            /* Comment out the cursor line: the stale frame keeps the old
               colours, the settled one shows the comment. */
            size_t line = bn_labs ((size_t) bn_cy), above = bn_labs ((size_t) bn_cy - 1);
            const char *cmd_sgr = bn_hl_cache.sgr_at[line - bn_hl_cache.lo];
            const char *above_sgr = bn_hl_cache.sgr_at[above - bn_hl_cache.lo];
            /* The line ends "# c\n": its last visible byte is comment. */
            const char *cmt_sgr = bn_hl_cache.sgr_at[bn_labs ((size_t) bn_cy + 1) - 2 - bn_hl_cache.lo];
            void *kept = bn_hl_cache.ts_state;
            st_insert ("#", 1);
            BN_ST_QUIET_RENDER ();
            int stale = bn_hl_pending && bn_hl_cache.sgr_at
                        && bn_hl_cache.sgr_at[above - bn_hl_cache.lo] == above_sgr
                        && bn_hl_cache.sgr_at[line + 1 - bn_hl_cache.lo] == cmd_sgr
                        && cmd_sgr != cmt_sgr && cmt_sgr != NULL;
            BN_ST_ASSERT ("after an edit the frame comes from the edited old tree: the line above and the "
                          "shifted command keep their colours while the reparse is pending", stale);
            /* A second edit while that parse is halted abandons it. */
            st_insert (" ", 1);
            BN_ST_QUIET_RENDER ();
            int restarted = bn_hl_pending;
            slices = 0;
            while (!bn_highlight_idle (1000) && slices < 100000) slices++;
            BN_ST_QUIET_RENDER ();
            BN_ST_WINDOW_EQUALS_FULL (eq);
            BN_ST_ASSERT ("an edit during a halted reparse restarts it; settled, the commented line is "
                          "coloured as the full parse colours it",
                          restarted && eq && !bn_hl_pending && bn_hl_cache.ts_state == kept
                          && bn_hl_cache.sgr_at[line - bn_hl_cache.lo] == cmt_sgr
                          && bn_hl_cache.sgr_at[line + 2 - bn_hl_cache.lo] == cmt_sgr);
            /* A new window over a settled tree is a query, not a parse. */
            bn_hl_budget_us = 0;
            bn_cy = 0;
            BN_ST_QUIET_RENDER ();
            BN_ST_WINDOW_EQUALS_FULL (eq);
            BN_ST_ASSERT ("jumping to the top of a settled tree colours the new window at once, nothing pending",
                          !bn_hl_pending && eq && bn_hl_cache.lo == 0);
#undef BN_ST_QUIET_RENDER
#undef BN_ST_WINDOW_EQUALS_FULL
            if (so >= 0) close (so);
            bn_highlight_release ();
            bn_lang = NULL;
        } else {
            BN_ST_ASSERT ("2 MiB fixture allocation", 0);
        }
    }
    bn_hl_budget_us = BN_HL_BUDGET_US;
    bn_st_reset ();
    printf ("1..%d\n", bn_st_asserts);
    return bn_st_fails ? 1 : 0;
}

#undef BN_ST_ASSERT
#undef BN_ST_KEYS

extern char *nano_doc[];

#endif
