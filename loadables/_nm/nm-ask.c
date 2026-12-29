/* SPDX-License-Identifier: MIT */
/* nmcli as a secret agent: the service asks it for the passwords of what is
   being activated, and it takes them from a file or asks for them. Written from
   the public D-Bus interface org.freedesktop.NetworkManager.SecretAgent and from
   what nmcli 1.52 does. */
#define _GNU_SOURCE
#include "nm-cli.h"
#include "nm-variant.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <termios.h>
#include <unistd.h>

#define NI_FACE NK_NAME ".SecretAgent"
#define NI_FILE_MAX (1 << 20)
#define NI_WIFI "802-11-wireless"
#define NI_SAFE "802-11-wireless-security"
#define NI_PEER "peers."
#define NI_PSK ".preshared-key"

/* One thing to be asked for. OPEN: it can be seen while it is typed, and START is there already. */
struct ni_want { char label[96], prop[160]; int open; const char *start; char *text; };
struct ni_question { const char *section; char title[512]; struct ni_want want[16]; size_t n; };

/* --- the file ------------------------------------------------------------------- */

/* Takes the \ out of S as C has them: \n, \t, \101 ... */
static void
ni_unescape (char *s)
{
    static const char from[] = "bfnrtv", to[] = "\b\f\n\r\t\v";
    char *o = s;

    while (*s) {
        const char *p;
        if (*s != '\\' || !s[1]) { *o++ = *s++; continue; }
        s++;
        if (*s >= '0' && *s <= '7') {
            int v = 0;
            for (int i = 0; i < 3 && *s >= '0' && *s <= '7'; i++) v = v * 8 + *s++ - '0';
            if (v & 0xff) *o++ = (char) v;
        } else if ((p = strchr (from, *s))) { *o++ = to[p - from]; s++; }
        else *o++ = *s++;
    }
    *o = 0;
}

static char *
ni_trim (char *s)
{
    size_t n;
    s += strspn (s, " \t\r");
    for (n = strlen (s); n && strchr (" \t\r", s[n - 1]); ) s[--n] = 0;
    return s;
}

static int
ni_take_line (struct ne *x, char *line, const char *file, int number)
{
    char *name = ni_trim (line), *value, *dot;
    const struct nm_section *s;
    char full[256];

    if (!*name || *name == '#') return 0;
    if (!(value = strpbrk (name, ":="))) { nc_error ("%s, line %d: there is no : after SETTING.PROPERTY", file, number); return -1; }
    *value++ = 0;
    value = ni_trim (value);
    name = ni_trim (name);
    if (!(dot = strchr (name, '.'))) { nc_error ("%s, line %d: this is no SETTING.PROPERTY", file, number); return -1; }
    *dot++ = 0;
    if (!(s = nm_section_named (name))) { nc_error ("%s, line %d: '%s' is no setting of a connection", file, number, name); return -1; }
    if (!strcmp (s->name, "vpn") && !strncmp (dot, "secret.", 7)) snprintf (full, sizeof full, "vpn.secrets.%s", dot + 7);
    else snprintf (full, sizeof full, "%s.%s", s->name, dot);
    ni_unescape (value);
    if (!nb_utf8_ok (value, strlen (value))) { nc_error ("%s, line %d: the password is not UTF-8", file, number); return -1; }
    x->given.name = realloc (x->given.name, (x->given.n + 1) * sizeof *x->given.name);
    x->given.value = realloc (x->given.value, (x->given.n + 1) * sizeof *x->given.value);
    if (!x->given.name || !x->given.value) abort ();
    x->given.name[x->given.n] = strdup (full);
    if (!(x->given.value[x->given.n++] = strdup (value)) || !x->given.name[x->given.n - 1]) abort ();
    return 0;
}

int
ni_read (struct ne *x, const char *file)
{
    int fd = open (file, O_RDONLY | O_CLOEXEC | O_NOCTTY), number = 0, bad = 0;
    struct stat st;
    char *text;
    size_t n = 0;
    ssize_t got = 0;

    if (fd < 0 || fstat (fd, &st)) { nc_error ("%s: %s", file, strerror (errno)); if (fd >= 0) close (fd); return -1; }
    if (S_ISDIR (st.st_mode)) { nc_error ("%s: this is a directory", file); close (fd); return -1; }
    if (!(text = malloc (NI_FILE_MAX + 1))) abort ();
    while (n < NI_FILE_MAX && ((got = read (fd, text + n, NI_FILE_MAX - n)) > 0 || (got < 0 && errno == EINTR && !nc_interrupted ()))) if (got > 0) n += got;
    if (got < 0) { nc_error ("%s: %s", file, strerror (errno)); bad = -1; }
    else if (n == NI_FILE_MAX || memchr (text, 0, n)) { nc_error ("%s: this is no file with passwords", file); bad = -1; }
    close (fd);
    text[n] = 0;
    for (char *line = text, *next; line && !bad; line = next) {
        if ((next = strchr (line, '\n'))) *next++ = 0;
        bad = ni_take_line (x, line, file, ++number);
    }
    explicit_bzero (text, n);
    free (text);
    return bad;
}

/* --- typing ------------------------------------------------------------------------ */

static void
ni_show (const char *s, size_t n, int open)
{
    char one[8];
    const char *dot = nt_plain_signs () ? "*" : "•";

    for (size_t i = 0; i < n; ) {
        size_t k = 1;
        while (i + k < n && (s[i + k] & 0xc0) == 0x80 && k < 6) k++;
        if (open) { snprintf (one, sizeof one, "%.*s", (int) k, s + i); nt_say ((unsigned char) *one < ' ' || *one == 127 ? "?" : one); }
        else fputs (dot, stdout);
        i += k;
    }
}

/* The last sign of the line goes. */
static void
ni_back (struct nm_buf *b)
{
    if (!b->n) return;
    while (b->n && (b->s[b->n - 1] & 0xc0) == 0x80) b->n--;
    if (b->n) b->n--;
    b->s[b->n] = 0;
    fputs ("\b \b", stdout);
}

/* Whether the service still waits for the answer. */
static int
ni_in_vain (const struct ne *x)
{
    return x->cancelled || !x->n->k->owner || x->state == 4 ||
        (x->checkpoint && (strcmp (x->n->k->owner, x->checkpoint_owner) ||
                           !nk_find (x->n->k, x->checkpoint)));
}

char *
ni_line (struct ne *x, const char *prompt, const char *start, int open)
{
    struct termios was, now;
    struct nm_buf b = { 0 };
    int tty = isatty (0) && !tcgetattr (0, &was), end = 0, fine = 0;

    nm_buf_puts (&b, start ? start : "");
    if (tty) {
        now = was;
        now.c_lflag &= ~(ICANON | ECHO);
        now.c_cc[VMIN] = 1; now.c_cc[VTIME] = 0;
        tcsetattr (0, TCSADRAIN, &now);
    }
    nt_say (prompt);
    ni_show (b.s, b.n, open);
    while (!end) {
        struct pollfd p[2] = { { 0, POLLIN, 0 }, { x->n->k ? x->n->k->bus->fd : -1, POLLIN, 0 } };
        size_t had = b.n;
        char c;
        ssize_t got;
        fflush (stdout);
        if (poll (p, 2, -1) < 0) { if (errno == EINTR && !nc_interrupted ()) continue; break; }
        if (p[1].revents) { nk_handle (x->n->k); if (x->n->k->bus->dead || ni_in_vain (x)) break; }
        if (!p[0].revents) continue;
        got = read (0, &c, 1);
        if (got < 0 && errno == EINTR && !nc_interrupted ()) continue;
        if (got <= 0) { fine = b.n > (start ? strlen (start) : 0); break; }
        if (c == '\n' || (tty && c == '\r')) { fine = end = 1; continue; }
        if (tty && c == was.c_cc[VEOF]) { if (b.n) continue; break; }
        if (tty && (c == was.c_cc[VERASE] || c == '\b' || c == 127)) { ni_back (&b); continue; }
        if (tty && c == was.c_cc[VKILL]) { while (b.n) ni_back (&b); continue; }
        if ((x->checkpoint || x->question) && !c) break;
        /* TAB is an editing key, even with a redirected question. Do
           not turn a complete type into an invalid one by appending it. */
        if (x->question && open && c == '\t') continue;
        if (!c || b.n > 4096 || (tty && (unsigned char) c < ' ')) continue;
        nm_buf_add (&b, &c, 1);
        /* a sign of several bytes is shown when the last one is there */
        while (had && (b.s[had] & 0xc0) == 0x80) had--;
        if ((c & 0x80) == 0 || b.n - had == ((b.s[had] & 0xf8) == 0xf0 ? 4u : (b.s[had] & 0xf0) == 0xe0 ? 3u : 2u)) ni_show (b.s + had, b.n - had, open);
    }
    if (fine || tty || (!x->checkpoint && !x->question)) putchar ('\n');
    fflush (stdout);
    if (tty) tcsetattr (0, TCSADRAIN, &was);
    if (fine) return b.s ? b.s : strdup ("");
    if (b.s) explicit_bzero (b.s, b.n);
    free (b.s);
    return NULL;
}

/* Keep answers for the duration of the command. Some requests name
   several objects on one line. Never interpret the line as shell input. */
int
ni_words (struct nc *n, char ***word, const char *prompt, enum ni_input split)
{
    struct ne x;
    char *line, *save, *token;
    size_t count = 0;

    if (!n->ask || **word) return 0;
    ne_begin (&x, n);
    x.question = 1;
    line = ni_line (&x, prompt, NULL, 1);
    ne_free (&x);
    if (!line) return -1;
    free (n->answer); free (n->words);
    n->answer = line;
    if (!(n->words = calloc (strlen (line) + 2, sizeof *n->words))) abort ();
    if (split == NI_LINE) {
        if (*line) n->words[0] = line;
    } else {
        for (token = strtok_r (line, " \t", &save); token; token = strtok_r (NULL, " \t", &save)) {
            size_t len = strlen (token);
            if (split == NI_NAMES && len > 1 && token[0] == '"' && token[len-1] == '"') {
                token[len-1] = 0;
                token++;
            }
            n->words[count++] = token;
        }
    }
    *word = n->words;
    return 0;
}

/* --- what is asked ------------------------------------------------------------------- */

static void __attribute__ ((format (printf, 5, 6)))
ni_add (struct ni_question *q, const char *label, int open, const char *start, const char *prop, ...)
{
    struct ni_want *w = &q->want[q->n];
    va_list ap;

    if (q->n == sizeof q->want / sizeof *q->want) return;
    va_start (ap, prop);
    vsnprintf (w->prop, sizeof w->prop, prop, ap);
    va_end (ap);
    snprintf (w->label, sizeof w->label, "%s", label);
    w->open = open;
    w->start = start;
    q->n++;
}

static void
ni_8021x (struct ni_question *q, const struct nm_conn *c)
{
    struct nm_value *eap = nm_value_get (c, "802-1x", "eap");
    int tls = eap && eap->n && !strcmp (eap->item[0], "tls");

    if (!eap || !eap->n || !nm_word_in ("tls,md5,leap,pwd,peap,ttls,fast", eap->item[0])) return;
    ni_add (q, tls ? "Identity" : "Username", 1, nm_text (c, "802-1x", "identity"), "identity");
    if (tls) ni_add (q, "Private key password", 0, NULL, "private-key-password");
    else ni_add (q, "Password", 0, NULL, "password");
}

static void
ni_wifi (struct ni_question *q, const struct nm_conn *c)
{
    const char *how = nm_text (c, NI_SAFE, "key-mgmt"), *ssid = nm_text (c, NI_WIFI, "ssid");
    struct nm_buf name = { 0 };

    if (ssid) nm_show_ssid (ssid, &name);
    snprintf (q->title, sizeof q->title, "Passwords or encryption keys are required to access the wireless network '%s'.", name.s ? name.s : "");
    free (name.s);
    if (!how) return;
    if (!strcmp (q->section, NI_SAFE)) {
        if (nm_word_in ("wpa-psk,sae", how)) ni_add (q, "Password", 0, NULL, "psk");
        else if (!strcmp (how, "none")) ni_add (q, "Key", 0, NULL, "wep-key%d", (int) nm_number (c, NI_SAFE, "wep-tx-keyidx") & 3);
    } else if (!strcmp (q->section, "802-1x") && !strncmp (how, "wpa-eap", 7)) ni_8021x (q, c);
}

static void
ni_wireguard (struct ni_question *q, char **hint, size_t hints)
{
    for (size_t i = 0; i < hints; i++) {
        size_t n = strlen (hint[i]), a = sizeof NI_PEER - 1, z = sizeof NI_PSK - 1;
        char label[96];
        if (n <= a + z || strncmp (hint[i], NI_PEER, a) || strcmp (hint[i] + n - z, NI_PSK)) continue;
        snprintf (label, sizeof label, "Preshared-key for %.*s", (int) (n - a - z), hint[i] + a);
        ni_add (q, label, 0, NULL, "%.150s", hint[i]);
    }
    if (!q->n) ni_add (q, "WireGuard private-key", 0, NULL, "private-key");
}

/* What to ask about SECTION of C. Nothing: this cannot be asked for. */
static void
ni_about (struct ni_question *q, const struct nm_conn *c, char **hint, size_t hints)
{
    const char *type = nm_text (c, "connection", "type"), *id = nm_text (c, "connection", "id"), *section = q->section;
    int pin = 0;

    if (!type) return;
    if (!id) id = "";
    if (!strcmp (type, NI_WIFI)) ni_wifi (q, c);
    else if (!strcmp (type, "802-3-ethernet") && !strcmp (section, "802-1x")) {
        snprintf (q->title, sizeof q->title, "Secrets are required to access the wired network '%s'", id);
        ni_8021x (q, c);
    } else if (!strcmp (type, "macsec")) {
        snprintf (q->title, sizeof q->title, "Secrets are required to access the MACsec network '%s'", id);
        if (!strcmp (section, "macsec")) ni_add (q, "MKA CAK", 0, NULL, "mka-cak");
        else if (!strcmp (section, "802-1x")) ni_8021x (q, c);
    } else if (!strcmp (type, "pppoe") && !strcmp (section, "pppoe")) {
        snprintf (q->title, sizeof q->title, "Secrets are required for the DSL connection '%s'", id);
        ni_add (q, "Username", 1, nm_text (c, "pppoe", "username"), "username");
        ni_add (q, "Service", 1, nm_text (c, "pppoe", "service"), "service");
        ni_add (q, "Password", 0, NULL, "password");
    } else if (nm_word_in ("gsm,cdma,bluetooth", type) && nm_word_in ("gsm,cdma", section)) {
        for (size_t i = 0; i < hints; i++) pin |= !strcmp (hint[i], "pin") && *section == 'g';
        if (pin) snprintf (q->title, sizeof q->title, "PIN code is needed for the mobile broadband device");
        else snprintf (q->title, sizeof q->title, "A password is required to connect to '%s'.", id);
        ni_add (q, pin ? "PIN" : "Password", 0, NULL, pin ? "pin" : "password");
    } else if (!strcmp (type, "wireguard") && !strcmp (section, "wireguard")) {
        snprintf (q->title, sizeof q->title, "Secrets are required to connect WireGuard VPN '%s'", id);
        ni_wireguard (q, hint, hints);
    } else if (!strcmp (type, "vpn") && !strcmp (section, "vpn")) {
        static const char message[] = "x-vpn-message:";
        snprintf (q->title, sizeof q->title, "A password is required to connect to '%s'.", id);
        for (size_t i = 0; i < hints; i++) {
            if (!strncmp (hint[i], message, sizeof message - 1)) snprintf (q->title, sizeof q->title, "%.500s", hint[i] + sizeof message - 1);
            else if (*hint[i] && strncmp (hint[i], "x-", 2)) ni_add (q, hint[i], 0, NULL, "secrets.%.140s", hint[i]);
        }
        if (!q->n) ni_add (q, "Password", 0, NULL, "secrets.password");
    }
}

/* Gets every text of Q: 0, or -1 when one is missing. */
static int
ni_texts (struct ne *x, struct ni_question *q)
{
    for (size_t i = 0; i < q->n; i++) {
        struct ni_want *w = &q->want[i];
        char full[256], prompt[400];
        snprintf (full, sizeof full, "%s.%s", q->section, w->prop);
        for (size_t k = 0; k < x->given.n; k++) if (!strcmp (x->given.name[k], full)) { free (w->text); w->text = strdup (x->given.value[k]); }
        if (w->text) continue;
        ne_back (x->n);
        nt_say (q->title);
        putchar ('\n');
        if (!x->n->ask) { nc_error ("%s is needed: neither does a passwd-file have it nor is there --ask", full); return -1; }
        if (!strncmp (w->prop, NI_PEER, sizeof NI_PEER - 1)) snprintf (prompt, sizeof prompt, "%s: ", w->label);
        else snprintf (prompt, sizeof prompt, "%s (%s): ", w->label, full);
        if ((w->text = ni_line (x, prompt, w->start, w->open))) continue;
        if (!ni_in_vain (x)) { x->stopped = 1; nc_error ("no answer was given"); }
        return -1;
    }
    return 0;
}

/* Writes the answer, a{sa{sv}}. */
static void
ni_write (const struct ni_question *q, struct nb_out *o)
{
    size_t all = nb_array (o, '{'), section, inner = 0, one;
    int peers = !strncmp (q->want[0].prop, NI_PEER, sizeof NI_PEER - 1), vpn = !strcmp (q->section, "vpn");

    nb_align (o, 8);
    nb_text (o, q->section);
    section = nb_array (o, '{');
    if (peers) { nv_entry (o, "peers", "aa{sv}"); inner = nb_array (o, 'a'); }
    if (vpn) { nv_entry (o, "secrets", "a{ss}"); inner = nb_array (o, '{'); }
    for (size_t i = 0; i < q->n; i++) {
        const struct ni_want *w = &q->want[i];
        if (peers) {
            char key[160];
            snprintf (key, sizeof key, "%.*s", (int) (strlen (w->prop) - (sizeof NI_PEER - 1) - (sizeof NI_PSK - 1)), w->prop + sizeof NI_PEER - 1);
            one = nb_array (o, '{');
            nv_entry (o, "public-key", "s"); nb_text (o, key);
            nv_entry (o, "preshared-key", "s"); nb_text (o, w->text);
            nb_end (o, one);
        } else if (vpn) { nb_align (o, 8); nb_text (o, w->prop + 8); nb_text (o, w->text); }
        else { nv_entry (o, w->prop, "s"); nb_text (o, w->text); }
    }
    if (peers || vpn) nb_end (o, inner);
    nb_end (o, section);
    nb_end (o, all);
}

static struct nb_msg *
ni_secrets (struct ne *x, struct nb_msg *call)
{
    struct nb_in in = nb_read (call);
    struct ni_question q = { 0 };
    struct nk_obj *active = nk_find (x->n->k, x->active);
    const char *kind, *path, *wanted = active ? nk_text (active, "Connection.Active", "Connection") : "";
    char err[256] = "", *hint[32];
    size_t hints = 0, end;
    struct nm_conn *c = nv_get (&in, 1, &kind, err, sizeof err);
    struct nb_msg *m;
    uint32_t flags;

    if (!c) return nb_refuse (call, NI_FACE ".InvalidConnection", err);
    path = nb_get_text (&in);
    q.section = nb_get_text (&in);
    for (end = nb_get_array (&in, 's'); in.at < end && !in.bad; ) { const char *h = nb_get_text (&in); if (hints < 32) hint[hints++] = (char *) h; }
    flags = nb_get_u32 (&in);
    if (in.bad || !flags) m = nb_refuse (call, NI_FACE ".NoSecrets", "no passwords are kept here");
    else if (*wanted && strcmp (wanted, path)) m = nb_refuse (call, NI_FACE ".Failed", "this is another connection than the one being activated");
    else {
        ni_about (&q, c, hint, hints);
        if (!q.n) m = nb_refuse (call, NI_FACE ".Failed", "nmcli cannot ask for this");
        else if (ni_texts (x, &q)) m = nb_refuse (call, NI_FACE ".AgentCanceled", "nobody gave the password");
        else {
            m = nb_answer (call);
            nb_set (&m->sig, "a{sa{sv}}");
            ni_write (&q, &m->body);
        }
    }
    for (size_t i = 0; i < q.n; i++) if (q.want[i].text) { explicit_bzero (q.want[i].text, strlen (q.want[i].text)); free (q.want[i].text); }
    nm_conn_free (c);
    return m;
}

void
ni_answer (struct ne *x, struct nb_msg *call)
{
    struct nb_msg *m = NULL;

    x->cancelled = 0;
    if (call->interface && !strcmp (call->interface, NI_FACE) && call->member) {
        if (!strcmp (call->member, "GetSecrets") && call->sig && !strcmp (call->sig, "a{sa{sv}}osasu")) m = ni_secrets (x, call);
        /* nothing is kept here, so there is nothing to do for these */
        else if (nm_word_in ("CancelGetSecrets,SaveSecrets,DeleteSecrets", call->member)) m = nb_answer (call);
    }
    if (!m) m = nb_refuse (call, "org.freedesktop.DBus.Error.UnknownMethod", "there is no such method");
    if (!x->stopped && !(call->flags & NB_NO_REPLY)) { nb_send (x->n->k->bus, m); nb_flush (x->n->k->bus); }
    nb_free (m);
    nb_free (call);
}
