/* SPDX-License-Identifier: MIT */
/* The JSON text of teams and their ports: taken apart into the properties that
   stand for parts of it, checked, and put together again. See nm-conn.h. */
#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include "nm-conn.h"

int nm_team_open (struct nm_conn *c, const char *section);
int nm_team_check (struct nm_conn *c, char *err, size_t errsize);
int nm_team_watcher (const char *text, struct nm_buf *out, char *err, size_t errsize);
int nm_json_object (const char *text);

/* --- JSON -------------------------------------------------------------- */

/* TYPE is one of { [ " i (whole number) and w (another word or number). */
struct js { char type, *name, *text; struct js *kid; size_t n; };

static void
js_free (struct js *j)
{
    for (size_t i = 0; i < j->n; i++) js_free (&j->kid[i]);
    free (j->kid); free (j->name); free (j->text);
}

static const char *js_space (const char *s) { return s + strspn (s, " \t\r\n"); }

static int
js_hex (const char *s, unsigned *v)
{
    *v = 0;
    for (int i = 0; i < 4; i++) {
        if (!isxdigit ((unsigned char) s[i])) return -1;
        *v = *v * 16 + (isdigit ((unsigned char) s[i]) ? s[i] - '0' : tolower ((unsigned char) s[i]) - 'a' + 10);
    }
    return 0;
}

static const char *
js_string (const char *s, char **text)
{
    struct nm_buf b = { 0 };
    unsigned v, w;
    const char *in = "\"\\/bfnrt", *out = "\"\\/\b\f\n\r\t", *at;
    char u[4];

    nm_buf_add (&b, "", 0);
    for (s++; *s != '"'; s++) {
        if ((unsigned char) *s < 0x20) goto bad;
        if (*s != '\\') { nm_buf_add (&b, s, 1); continue; }
        s++;
        if (*s && (at = strchr (in, *s))) { nm_buf_add (&b, out + (at - in), 1); continue; }
        if (*s != 'u' || js_hex (s + 1, &v)) goto bad;
        s += 4;
        if (v >= 0xd800 && v < 0xdc00) {
            if (s[1] != '\\' || s[2] != 'u' || js_hex (s + 3, &w) || w < 0xdc00 || w > 0xdfff) goto bad;
            v = 0x10000 + ((v - 0xd800) << 10) + (w - 0xdc00);
            s += 6;
        } else if (!v || (v >= 0xdc00 && v < 0xe000)) goto bad;
        if (v < 0x80) { u[0] = v; nm_buf_add (&b, u, 1); }
        else if (v < 0x800) { u[0] = 0xc0 | v >> 6; u[1] = 0x80 | (v & 63); nm_buf_add (&b, u, 2); }
        else if (v < 0x10000) { u[0] = 0xe0 | v >> 12; u[1] = 0x80 | (v >> 6 & 63); u[2] = 0x80 | (v & 63); nm_buf_add (&b, u, 3); }
        else { u[0] = 0xf0 | v >> 18; u[1] = 0x80 | (v >> 12 & 63); u[2] = 0x80 | (v >> 6 & 63); u[3] = 0x80 | (v & 63); nm_buf_add (&b, u, 4); }
    }
    *text = b.s;
    return s + 1;
bad:
    free (b.s);
    return NULL;
}

/* One value; what is left after it, or NULL. */
static const char *
js_value (const char *s, struct js *j, int depth)
{
    memset (j, 0, sizeof *j);
    s = js_space (s);
    if (*s == '"') { j->type = '"'; return js_string (s, &j->text); }
    if (*s == '{' || *s == '[') {
        char end = *s == '{' ? '}' : ']';
        j->type = *s;
        if (depth > 60) return NULL;
        s = js_space (s + 1);
        if (*s == end) return s + 1;
        for (;;) {
            struct js kid;
            char *name = NULL;
            if (end == '}') {
                s = js_space (s);
                if (*s != '"' || !(s = js_string (s, &name))) return NULL;
                s = js_space (s);
                if (*s != ':') { free (name); return NULL; }
                s++;
            }
            s = js_value (s, &kid, depth + 1);
            kid.name = name;
            if (!(j->kid = realloc (j->kid, (j->n + 1) * sizeof *j->kid))) abort ();
            j->kid[j->n++] = kid;
            if (!s) return NULL;
            s = js_space (s);
            if (*s == end) return s + 1;
            if (*s++ != ',') return NULL;
        }
    }
    {
        size_t k = *s == '-', from;
        if (isdigit ((unsigned char) s[k])) {
            from = k;
            while (isdigit ((unsigned char) s[k])) k++;
            if (s[from] == '0' && k > from + 1) return NULL;
            j->type = 'i';
            if (s[k] == '.') { j->type = 'w'; if (!isdigit ((unsigned char) s[++k])) return NULL; while (isdigit ((unsigned char) s[k])) k++; }
            if (s[k] == 'e' || s[k] == 'E') { j->type = 'w'; k++; if (s[k] == '+' || s[k] == '-') k++; if (!isdigit ((unsigned char) s[k])) return NULL; while (isdigit ((unsigned char) s[k])) k++; }
        } else if (!strncmp (s, "true", 4) || !strncmp (s, "null", 4)) { j->type = 'w'; k = 4; }
        else if (!strncmp (s, "false", 5)) { j->type = 'w'; k = 5; }
        else return NULL;
        if (!(j->text = strndup (s, k))) abort ();
        return s + k;
    }
}

/* The last value of a name in an object. */
static const struct js *
js_get (const struct js *j, const char *name)
{
    for (size_t i = j && j->type == '{' ? j->n : 0; i-- > 0; ) if (!strcmp (j->kid[i].name, name)) return &j->kid[i];
    return NULL;
}

static int
js_object (const char *text, struct js *j)
{
    const char *end = js_value (text, j, 0);
    if (end && !*js_space (end) && j->type == '{') return 0;
    js_free (j);
    return -1;
}

int
nm_json_object (const char *text)
{
    struct js j;
    if (js_object (text, &j)) return 0;
    js_free (&j);
    return 1;
}

static void
js_quote (struct nm_buf *b, const char *s)
{
    nm_buf_puts (b, "\"");
    for (; *s; s++) {
        if (*s == '"' || *s == '\\') nm_buf_puts (b, "\\");
        if ((unsigned char) *s < 0x20) nm_buf_printf (b, "\\u%04x", *s); else nm_buf_add (b, s, 1);
    }
    nm_buf_puts (b, "\"");
}

/* --- the parts --------------------------------------------------------- */

/* Their order is that of the text. OF are the runners a property is for. */
static const struct { const char *prop, *group, *under, *name; const char *of; } part[] = {
    { "queue-id", NULL, NULL, "queue_id", NULL }, { "prio", NULL, NULL, "prio", NULL }, { "sticky", NULL, NULL, "sticky", NULL },
    { "lacp-prio", NULL, NULL, "lacp_prio", NULL }, { "lacp-key", NULL, NULL, "lacp_key", NULL },
    { "runner", "runner", NULL, "name", NULL }, { "runner-hwaddr-policy", "runner", NULL, "hwaddr_policy", "activebackup" },
    { "runner-tx-hash", "runner", NULL, "tx_hash", "loadbalance,lacp" },
    { "runner-tx-balancer", "runner", "tx_balancer", "name", "loadbalance,lacp" }, { "runner-tx-balancer-interval", "runner", "tx_balancer", "balancing_interval", "loadbalance,lacp" },
    { "runner-active", "runner", NULL, "active", "lacp" }, { "runner-fast-rate", "runner", NULL, "fast_rate", "lacp" },
    { "runner-sys-prio", "runner", NULL, "sys_prio", "lacp" }, { "runner-min-ports", "runner", NULL, "min_ports", "lacp" },
    { "runner-agg-select-policy", "runner", NULL, "agg_select_policy", "lacp" },
    { "notify-peers-count", "notify_peers", NULL, "count", NULL }, { "notify-peers-interval", "notify_peers", NULL, "interval", NULL },
    { "mcast-rejoin-count", "mcast_rejoin", NULL, "count", NULL }, { "mcast-rejoin-interval", "mcast_rejoin", NULL, "interval", NULL } };
#define PARTS (sizeof part / sizeof part[0])

/* Of a link watcher, in the order of the text. */
static const struct { const char *name, *key; char kind; int64_t usual, min, max; const char *of; } watch[] = {
    { "name", "name", 'w', -9, 0, 0, "ethtool,arp_ping,nsna_ping" }, { "delay-up", "delay_up", 'n', 0, 0, INT32_MAX, "ethtool" }, { "delay-down", "delay_down", 'n', 0, 0, INT32_MAX, "ethtool" },
    { "interval", "interval", 'n', 0, 0, INT32_MAX, "arp_ping,nsna_ping" }, { "init-wait", "init_wait", 'n', 0, 0, INT32_MAX, "arp_ping,nsna_ping" }, { "missed-max", "missed_max", 'n', 3, 0, INT32_MAX, "arp_ping,nsna_ping" },
    { "source-host", "source_host", 'w', -9, 0, 0, "arp_ping" }, { "target-host", "target_host", 'w', -9, 0, 0, "arp_ping,nsna_ping" },
    { "validate-active", "validate_active", 'b', 0, 0, 1, "arp_ping" }, { "validate-inactive", "validate_inactive", 'b', 0, 0, 1, "arp_ping" },
    { "vlanid", "vlanid", 'n', -1, -1, 4094, "arp_ping" }, { "send-always", "send_always", 'b', 0, 0, 1, "arp_ping" } };
#define WATCH (sizeof watch / sizeof watch[0])
enum { NAME = 0, SOURCE = 6, TARGET = 7 };

/* The words of a watcher in their order, or an error. STRICT refuses what does
   not go with its kind; without it that is left out. */
static int
tm_watcher (const char *value[WATCH], int strict, struct nm_buf *out, char *err, size_t errsize)
{
    int64_t v;

#define NO(...) do { snprintf (err, errsize, __VA_ARGS__); return -1; } while (0)
    if (!value[NAME]) NO ("a link watcher needs a 'name'");
    if (!nm_word_in (watch[NAME].of, value[NAME])) NO ("'%s' is no link watcher", value[NAME]);
    for (size_t i = 1; i < WATCH; i++) if (value[i] && !nm_word_in (watch[i].of, value[NAME])) { if (strict) NO ("'%s' does not go with '%s'", watch[i].name, value[NAME]); value[i] = NULL; }
    if (strcmp (value[NAME], "ethtool") && !value[TARGET]) NO ("'%s' needs a 'target-host'", value[NAME]);
    if (!strcmp (value[NAME], "arp_ping") && !value[SOURCE]) NO ("'arp_ping' needs a 'source-host'");
    for (int i = SOURCE; i <= TARGET; i++) if (value[i] && value[i][strcspn (value[i], " \t\r\n\\\"',")] && (strict ? strpbrk (value[i], "\\\"' \t") != NULL : 1)) NO ("'%s' cannot be a host", value[i]);
    nm_buf_printf (out, "name=%s", value[NAME]);
    for (size_t i = 1; i < WATCH; i++) {
        if (!value[i]) continue;
        if (watch[i].kind == 'w') { nm_buf_printf (out, " %s=%s", watch[i].name, value[i]); continue; }
        if (watch[i].kind == 'b') { if (nm_word_in ("yes,true,1,on", value[i])) nm_buf_printf (out, " %s=true", watch[i].name); else if (!nm_word_in ("no,false,0,off", value[i])) NO ("'%s' has to be yes or no", watch[i].name); continue; }
        int neg = *value[i] == '-';
        if (nm_parse_dec (value[i] + neg, INT32_MAX, &v)) NO ("'%s' has to be a number", watch[i].name);
        if (neg) v = -v;
        if (v < watch[i].min || v > watch[i].max) NO ("'%s' is not from %lld to %lld", watch[i].name, (long long) watch[i].min, (long long) watch[i].max);
        if (v != watch[i].usual) nm_buf_printf (out, " %s=%lld", watch[i].name, (long long) v);
    }
    return 0;
}

/* "name=ethtool delay-up=5" as a command line has it. */
int
nm_team_watcher (const char *text, struct nm_buf *out, char *err, size_t errsize)
{
    const char *value[WATCH] = { NULL };
    char *copy = strdup (text), *save = NULL;
    size_t i;
    int rc = -1;

    if (!copy) abort ();
    for (char *w = strtok_r (copy, " \t", &save); w; w = strtok_r (NULL, " \t", &save)) {
        char *eq = strchr (w, '=');
        if (!eq) { snprintf (err, errsize, "'%s' has no '='", w); goto done; }
        *eq++ = 0;
        for (i = 0; i < WATCH && strcmp (watch[i].name, w); i++) ;
        if (i == WATCH) { snprintf (err, errsize, "a link watcher has no '%s'", w); goto done; }
        if (value[i]) { snprintf (err, errsize, "'%s' stands twice", w); goto done; }
        value[i] = eq;
    }
    rc = tm_watcher (value, 1, out, err, errsize);
done:
    free (copy);
    return rc;
}

/* Puts the parts of the text of SECTION into its properties and drops the text.
   -1 when it is no JSON object. */
int
nm_team_open (struct nm_conn *c, const char *section)
{
    struct nm_setting *s = nm_setting_get (c, section);
    struct nm_value *config = nm_value_get (c, section, "config"), *v;
    const struct nm_prop *p;
    const struct js *at, *one;
    struct js j;
    char junk[8];

    if (!config || !config->n) return 0;
    if (js_object (config->item[0], &j)) return -1;
    nm_value_clear (s, config->prop);
    for (size_t i = 0; i < PARTS; i++) {
        if (!(p = nm_prop_named (s->section, part[i].prop)) || (!part[i].group && !strcmp (section, "team"))) continue;
        at = part[i].group ? js_get (&j, part[i].group) : &j;
        if (part[i].under) at = js_get (at, part[i].under);
        if (!(at = js_get (at, part[i].name))) continue;
        nm_value_clear (s, p);
        if (p->kind == NM_TLIST) {
            if (at->type != '[') continue;
            v = nm_value_make (s, p);
            for (size_t k = 0; k < at->n; k++) if (at->kid[k].type == '"') nm_value_push (v, at->kid[k].text, NULL);
        } else if (p->kind == NM_TINT) {
            int64_t x;
            int neg;
            if (at->type != 'i') continue;
            neg = *at->text == '-';
            if (nm_parse_dec (at->text + neg, (uint64_t) INT32_MAX + neg, &x)) continue;
            nm_value_set (s, p, at->text);
        } else if (p->kind == NM_TBOOL) { if (at->type == 'w' && nm_word_in ("true,false", at->text)) nm_value_set (s, p, at->text); }
        else if (at->type == '"') nm_value_set (s, p, at->text);
    }
    if ((at = js_get (&j, "link_watch")) && (at->type == '{' || at->type == '[')) {
        v = nm_value_make (s, nm_prop_named (s->section, "link-watchers"));
        for (size_t k = 0; k < (at->type == '[' ? at->n : 1); k++) {
            const char *value[WATCH] = { NULL };
            struct nm_buf b = { 0 };
            const struct js *w = at->type == '[' ? &at->kid[k] : at;
            for (size_t i = 0; i < WATCH; i++)
                if ((one = js_get (w, watch[i].key)) && one->type == (watch[i].kind == 'w' ? '"' : watch[i].kind == 'n' ? 'i' : 'w')) value[i] = one->text;
            if (!tm_watcher (value, 0, &b, junk, sizeof junk)) nm_value_push (v, b.s, NULL);
            free (b.s);
        }
        if (at->type == '{' && !v->n) nm_value_clear (s, v->prop);
    }
    js_free (&j);
    return 0;
}

static struct nm_value *
tm_set (const struct nm_conn *c, const char *section, size_t i)
{
    struct nm_value *v = nm_value_get (c, section, part[i].prop);
    return v && (v->n || v->prop->kind == NM_TLIST) ? v : NULL;
}

static void
tm_write_watchers (struct nm_buf *b, const struct nm_value *v)
{
    if (v->n != 1) nm_buf_puts (b, "[ ");
    for (size_t k = 0; k < v->n; k++) {
        const char *s = v->item[k];
        nm_buf_puts (b, k ? ", { " : "{ ");
        for (int first = 1; *s; first = 0) {
            size_t n = strcspn (s, "="), len = strcspn (s, " "), i;
            char *text = strndup (s + n + 1, len - n - 1);
            if (!text) abort ();
            for (i = 0; strlen (watch[i].name) != n || strncmp (watch[i].name, s, n); i++) ;
            nm_buf_printf (b, "%s\"%s\": ", first ? "" : ", ", watch[i].key);
            if (watch[i].kind == 'w') js_quote (b, text); else nm_buf_puts (b, text);
            free (text);
            s += len; if (*s) s++;
        }
        nm_buf_puts (b, " }");
    }
    if (v->n != 1) nm_buf_puts (b, v->n ? " ]" : "]");
}

static void
tm_write (struct nm_conn *c, const char *section)
{
    struct nm_buf b = { 0 };
    struct nm_value *v, *w = nm_value_get (c, section, "link-watchers");
    const char *group = NULL, *under = NULL;
    int usual = !w || !w->n;

    /* what only says the usual says nothing */
    for (size_t i = 0; usual && i < PARTS; i++)
        if ((v = tm_set (c, section, i)) && !(!strcmp (part[i].prop, "prio") && !strcmp (v->item[0], "0")) && !(!strcmp (part[i].prop, "sticky") && !strcmp (v->item[0], "false"))) usual = 0;
    if (usual) return;

    for (size_t i = 0; i < PARTS; i++) {
        if ((!part[i].group) == !strcmp (section, "team") || !(v = tm_set (c, section, i))) continue;
        if (under && (!part[i].under || group != part[i].group)) { nm_buf_puts (&b, " }"); under = NULL; }
        if (group && (!part[i].group || strcmp (group, part[i].group))) { nm_buf_puts (&b, " }"); group = NULL; }
        nm_buf_puts (&b, b.n ? ", " : "{ ");
        if (part[i].group && !group) { group = part[i].group; nm_buf_printf (&b, "\"%s\": { ", group); }
        if (part[i].under && !under) { under = part[i].under; nm_buf_printf (&b, "\"%s\": { ", under); }
        nm_buf_printf (&b, "\"%s\": ", part[i].name);
        if (v->prop->kind == NM_TSTR) js_quote (&b, v->item[0]);
        else if (v->prop->kind != NM_TLIST) nm_buf_puts (&b, v->item[0]);
        else if (!v->n) nm_buf_puts (&b, "null");
        else {
            nm_buf_puts (&b, "[ ");
            for (size_t k = 0; k < v->n; k++) { if (k) nm_buf_puts (&b, ", "); js_quote (&b, v->item[k]); }
            nm_buf_puts (&b, " ]");
        }
    }
    if (under) nm_buf_puts (&b, " }");
    if (group) nm_buf_puts (&b, " }");
    if (w && (w->n || b.n)) { nm_buf_puts (&b, b.n ? ", " : "{ "); nm_buf_puts (&b, "\"link_watch\": "); tm_write_watchers (&b, w); }
    if (b.n) { nm_buf_puts (&b, " }"); nm_put (c, section, "config", b.s); }
    free (b.s);
}

int
nm_team_check (struct nm_conn *c, char *err, size_t errsize)
{
    static const char *const sections[] = { "team", "team-port" };

    for (int k = 0; k < 2; k++) {
        const char *s = sections[k], *text = nm_text (c, s, "config"), *runner = nm_text (c, s, "runner");
        struct nm_value *v;
        int open = 0;
        if (!nm_setting_get (c, s)) continue;
        for (size_t i = 0; i < PARTS; i++) {
            if ((!part[i].group) == !k || !(v = tm_set (c, s, i))) continue;
            open = 1;
            for (size_t n = 0; n < v->n; n++)
                if ((v->prop->kind == NM_TSTR || v->prop->kind == NM_TLIST) && !nm_word_in (v->prop->names, v->item[n])) NO ("%s.%s: '%s' is unknown", s, part[i].prop, v->item[n]);
            if (part[i].of && !(runner && nm_word_in (part[i].of, runner))) NO ("%s.%s: is for the runners %s only", s, part[i].prop, part[i].of);
            if (v->prop->kind == NM_TINT && strcmp (part[i].prop, "prio") && strtoll (v->item[0], NULL, 10) < !strcmp (part[i].prop, "runner-min-ports")) NO ("%s.%s: %s is too small", s, part[i].prop, v->item[0]);
            if (v->prop->kind == NM_TINT && nm_word_in ("lacp-prio,lacp-key,runner-sys-prio", part[i].prop) && strtoll (v->item[0], NULL, 10) > 65536) NO ("%s.%s: %s is too big", s, part[i].prop, v->item[0]);
        }
        if (k && (tm_set (c, s, 1) || tm_set (c, s, 2)) && (tm_set (c, s, 3) || tm_set (c, s, 4))) NO ("team-port: what is for the runner lacp does not go with what is for activebackup");
        if (text && !nm_json_object (text)) NO ("%s.config: is no JSON object", s);
        if (!text && (open || nm_value_get (c, s, "link-watchers"))) tm_write (c, s);
    }
    return 0;
#undef NO
}
