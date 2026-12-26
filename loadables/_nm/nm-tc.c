/* SPDX-License-Identifier: MIT */
/* Queueing disciplines and filters: "[handle H:] KIND NAME VALUE ...", and
   where they hang: root, or a handle like 1: or 1:2. See nm-conn.h. */
#include <stdlib.h>
#include <string.h>
#include "nm-conn.h"

int nm_tc_parent (const char *text, int filter, struct nm_buf *out);
int nm_tc_text (const char *text, int filter, struct nm_buf *out);

/* MAJOR:[MINOR] in hexadecimal; -1 when it is none. */
static int
tc_handle (const char *s, unsigned *major, unsigned *minor)
{
    unsigned v[2] = { 0, 0 };
    int at = 0;
    size_t digits = 0;

    for (; *s; s++) {
        const char *hex = "0123456789abcdef", *d;
        if (*s == ':') { if (at++ || !digits) return -1; continue; }
        if (!(d = strchr (hex, *s >= 'A' && *s <= 'F' ? *s + 32 : *s))) return -1;
        if ((v[at] = v[at] * 16 + (d - hex)) > 0xffff) return -1;
        digits++;
    }
    if (!digits || !v[0]) return -1;
    *major = v[0]; *minor = v[1];
    return 0;
}

/* The place in its one spelling; "ingress" and "clsact" name a kind as well. */
int
nm_tc_parent (const char *text, int filter, struct nm_buf *out)
{
    unsigned major, minor;

    if (!strcmp (text, "root")) nm_buf_puts (out, "root");
    else if (!filter && (!strcmp (text, "ingress") || !strcmp (text, "clsact"))) { nm_buf_puts (out, "ffff:fff1"); return 1; }
    else if (tc_handle (text, &major, &minor) < 0) return -1;
    else if (major == 0xffff && minor == 0xffff) nm_buf_puts (out, "root");
    else if (minor) nm_buf_printf (out, "%x:%x", major, minor);
    else nm_buf_printf (out, "%x:", major);
    return 0;
}

/* n 32 bits, N 64 bits, s 32 bits with a sign, b stands alone, w a word. Sorted by name. */
struct tc_word { const char *kind, *name; char type; };
static const struct tc_word tc_qdisc[] = {
    { "fq_codel", "ce_threshold", 'n' }, { "fq_codel", "ecn", 'b' }, { "fq_codel", "flows", 'n' }, { "fq_codel", "interval", 'n' }, { "fq_codel", "limit", 'n' },
    { "fq_codel", "memory_limit", 'n' }, { "fq_codel", "quantum", 'n' }, { "fq_codel", "target", 'n' },
    { "sfq", "depth", 'n' }, { "sfq", "divisor", 'n' }, { "sfq", "flows", 'n' }, { "sfq", "limit", 'n' }, { "sfq", "perturb", 's' }, { "sfq", "quantum", 'n' },
    { "tbf", "burst", 'n' }, { "tbf", "latency", 'n' }, { "tbf", "limit", 'n' }, { "tbf", "rate", 'N' } };
static const struct tc_word tc_action[] = {
    { "mirred", "dev", 'w' }, { "mirred", "egress", 'b' }, { "mirred", "ingress", 'b' }, { "mirred", "mirror", 'b' }, { "mirred", "redirect", 'b' },
    { "simple", "sdata", 'w' } };

/* The words from *SAVE on, as the KIND takes them. 1 when it is not known. */
static int
tc_words (const struct tc_word *list, size_t n, const char *kind, char **save, struct nm_buf *out)
{
    char *value[32] = { NULL }, *w;
    int64_t v;
    size_t i;
    int known = 0;

    for (i = 0; i < n; i++) if (!strcmp (list[i].kind, kind)) known = 1;
    if (!known) return 1;
    while ((w = strsep (save, " "))) {
        for (i = 0; i < n && (strcmp (list[i].kind, kind) || strcmp (list[i].name, w)); i++) ;
        if (i == n || value[i]) return -1;
        if (list[i].type == 'b') { value[i] = w; continue; }
        if (!(value[i] = strsep (save, " "))) return -1;
        if (list[i].type == 'w') continue;
        if (list[i].type == 's' && *value[i] == '-') { if (nm_parse_dec (value[i] + 1, (uint64_t) INT32_MAX + 1, &v) < 0) return -1; }
        else if (list[i].type == 'N') {
            if (!*value[i] || value[i][strspn (value[i], "0123456789")] || (strlen (value[i]) > 19 && (strlen (value[i]) > 20 || strcmp (value[i], "18446744073709551615") > 0))) return -1;
        } else if (nm_parse_dec (value[i], list[i].type == 's' ? INT32_MAX : UINT32_MAX, &v) < 0) return -1;
    }
    for (i = 0; i < n; i++) {
        if (!value[i]) continue;
        if (list[i].type == 'b') nm_buf_printf (out, list == tc_qdisc ? " %s true" : " %s", list[i].name);
        else {
            const char *t = value[i];
            if (list[i].type != 'w') { if (*t == '-') t++; while (*t == '0' && t[1]) t++; }
            nm_buf_printf (out, " %s %s%s", list[i].name, list[i].type != 'w' && *value[i] == '-' ? "-" : "", t);
        }
    }
    return 0;
}

int
nm_tc_text (const char *text, int filter, struct nm_buf *out)
{
    char *copy = strdup (text), *save, *w, *end;
    unsigned major, minor;
    int rc = -1;

    if (!copy) abort ();
    for (w = end = copy; *w; w++) {
        if (*w == '\\' && *++w != '\\' && (!*w || *w == ' ')) goto done;      /* no word has a space */
        *end++ = *w;
    }
    *end = 0;
    for (save = copy; *save == ' '; save++) ;
    for (end = save + strlen (save); end > save && end[-1] == ' '; ) *--end = 0;
    if (!(w = strsep (&save, " ")) || !*w) goto done;
    if (!strcmp (w, "handle")) {
        if (!(w = strsep (&save, " ")) || tc_handle (w, &major, &minor) < 0 || minor) goto done;
        nm_buf_printf (out, "handle %x: ", major);
        if (!(w = strsep (&save, " ")) || !*w) goto done;
    }
    if (!strcmp (w, "parent")) goto done;
    nm_buf_puts (out, w);
    if (!filter) { if (tc_words (tc_qdisc, sizeof tc_qdisc / sizeof tc_qdisc[0], w, &save, out) < 0) goto done; }
    else if (save) {
        if (!(w = strsep (&save, " ")) || strcmp (w, "action") || !(w = strsep (&save, " ")) || !*w) goto done;
        nm_buf_printf (out, " action %s", w);
        if (save && tc_words (tc_action, sizeof tc_action / sizeof tc_action[0], w, &save, out)) goto done;
    }
    rc = 0;
done:
    free (copy);
    return rc;
}
