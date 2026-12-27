/* SPDX-License-Identifier: MIT */
/* getent: show entries of the system's databases. Written for bash-os from
   the manual page, the formats of the files and the observed behaviour of
   the getent of glibc 2.41. Users, groups and shadow entries come from the C
   library; the other databases are read here, because not every C library
   has all of them. */
#include <config.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <grp.h>
#include <ifaddrs.h>
#include <netdb.h>
#include <net/if.h>
#include <netinet/in.h>
#include <pwd.h>
#include <shadow.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"
#include "bos-gnu-help.h"
#include "utility-signal.h"

#ifndef AI_IDN
#  define AI_IDN 0
#endif

enum { GE_OK, GE_WRONG, GE_MISSING, GE_NO_LIST, GE_USAGE = 64 };

static struct {
    int files, net;                     /* where this database is looked up */
    int all_families, no_idn;
} ge;

/* ---- lines of the files ---- */

struct ge_file { FILE *stream; char *line; size_t room; };

static int
ge_open (struct ge_file *f, const char *name)
{
    memset (f, 0, sizeof *f);
    f->stream = ge.files ? fopen (name, "re") : NULL;
    return f->stream != NULL;
}

static void
ge_close (struct ge_file *f)
{
    if (f->stream)
        fclose (f->stream);
    free (f->line);
    f->stream = NULL;
    f->line = NULL;
}

/* The next line without its end and, unless PLAIN, without a comment. */
static char *
ge_line (struct ge_file *f, int plain)
{
    ssize_t n;
    if (interrupt_state || bos_program_is_dead () || (n = getline (&f->line, &f->room, f->stream)) < 0)
        return NULL;
    if (n && f->line[n - 1] == '\n')
        f->line[n - 1] = '\0';
    if (!plain)
        f->line[strcspn (f->line, "#")] = '\0';
    return f->line;
}

/* The next word at *P, or NULL. */
static char *
ge_word (char **p)
{
    char *word = *p + strspn (*p, " \t\r\f\v");
    if (!*word)
        return NULL;
    *p = word + strcspn (word, " \t\r\f\v");
    if (**p)
        *(*p)++ = '\0';
    return word;
}

/* Whether NAME is one of the blank separated words of TEXT. */
static int
ge_among (const char *text, const char *name, int fold)
{
    size_t n = strlen (name);
    while (*(text += strspn (text, " \t\r\f\v"))) {
        size_t m = strcspn (text, " \t\r\f\v");
        if (m == n && !(fold ? strncasecmp (text, name, n) : strncmp (text, name, n)))
            return 1;
        text += m;
    }
    return 0;
}

/* Print the words of TEXT, each after a blank. */
static void
ge_words (const char *text)
{
    while (*(text += strspn (text, " \t\r\f\v"))) {
        int m = (int) strcspn (text, " \t\r\f\v");
        printf (" %.*s", m, text);
        text += m;
    }
}

/* A whole decimal number from 0 to MOST, or -1. */
static long
ge_number (const char *text, long most)
{
    char *end;
    if (!isdigit ((unsigned char) *text))
        return -1;
    errno = 0;
    long n = strtol (text, &end, 10);
    return errno || *end || n > most ? -1 : n;
}

/* ---- where to look ---- */

/* Read the services in CONFIG, as in nsswitch.conf. */
static void
ge_sources (const char *config)
{
    int last = 0;                       /* 1 files, 2 the network, 3 unknown */
    ge.files = ge.net = 0;
    while (*(config += strspn (config, " \t"))) {
        if (*config == '[') {
            size_t n = strcspn (config, "]");
            char *rule = substring (config, 0, (int) n);
            int stop = (last == 1 && strcasestr (rule, "NOTFOUND=return"))
                       || (last == 3 && strcasestr (rule, "UNAVAIL=return"));
            free (rule);
            if (stop)
                return;
            config += n + (config[n] != 0);
            continue;
        }
        size_t n = strcspn (config, " \t[");
#define IS(name) (n == strlen (name) && !strncmp (config, name, n))
        if (IS ("files") || IS ("compat")) {
            ge.files = 1;
            last = 1;
        } else if (IS ("dns") || IS ("resolve") || IS ("myhostname") || !strncmp (config, "mdns", 4)) {
            ge.net = 1;
            last = 2;
        } else
            last = 3;
#undef IS
        config += n;
    }
}

static void
ge_configure (const char *database, const char *chosen)
{
    struct ge_file f;
    if (chosen) {
        ge_sources (chosen);
        return;
    }
    ge.files = ge.net = 1;
    if (!ge_open (&f, "/etc/nsswitch.conf"))
        return;
    size_t n = strlen (database);
    for (char *line; (line = ge_line (&f, 0));) {
        line += strspn (line, " \t");
        if (!strncmp (line, database, n) && line[n + strspn (line + n, " \t")] == ':')
            ge_sources (strchr (line, ':') + 1);
    }
    ge_close (&f);
}

/* ---- users and groups ---- */

static void
ge_passwd_line (const struct passwd *p)
{
#define TEXT(s) ((s) ? (s) : "")
    printf ("%s:%s:%lu:%lu:%s:%s:%s\n", p->pw_name, TEXT (p->pw_passwd), (unsigned long) p->pw_uid,
            (unsigned long) p->pw_gid, TEXT (p->pw_gecos), TEXT (p->pw_dir), TEXT (p->pw_shell));
}

static void
ge_group_line (const struct group *g)
{
    printf ("%s:%s:%lu:", g->gr_name, TEXT (g->gr_passwd), (unsigned long) g->gr_gid);
    for (char **m = g->gr_mem; m && *m; m++)
        printf ("%s%s", m == g->gr_mem ? "" : ",", *m);
    putchar ('\n');
}

static void
ge_shadow_line (const struct spwd *s)
{
    const long numbers[] = { s->sp_lstchg, s->sp_min, s->sp_max, s->sp_warn, s->sp_inact, s->sp_expire };
    printf ("%s:%s", s->sp_namp, TEXT (s->sp_pwdp));
    for (int i = 0; i < 6; i++)
        if (numbers[i] == -1)
            putchar (':');
        else
            printf (":%ld", numbers[i]);
    if (s->sp_flag == (unsigned long) -1 || !s->sp_flag)
        puts (":");
    else
        printf (":%lu\n", s->sp_flag);
}

/* Whether KEY is a whole number, as strtoul reads one. */
static int
ge_id (const char *key, unsigned long *id)
{
    char *end;
    errno = 0;
    *id = strtoul (key, &end, 10);
    return *key && !*end && errno != EINVAL;
}

static int
ge_passwd (const char *key)
{
    struct passwd *p;
    unsigned long id;
    if (!ge.files)
        return !key;
    if (!key) {
        setpwent ();
        while (!interrupt_state && (p = getpwent ()))
            ge_passwd_line (p);
        endpwent ();
        return 1;
    }
    p = ge_id (key, &id) ? getpwuid ((uid_t) id) : getpwnam (key);
    if (p)
        ge_passwd_line (p);
    return p != NULL;
}

static int
ge_group (const char *key)
{
    struct group *g;
    unsigned long id;
    if (!ge.files)
        return !key;
    if (!key) {
        setgrent ();
        while (!interrupt_state && (g = getgrent ()))
            ge_group_line (g);
        endgrent ();
        return 1;
    }
    g = ge_id (key, &id) ? getgrgid ((gid_t) id) : getgrnam (key);
    if (g)
        ge_group_line (g);
    return g != NULL;
}

static int
ge_shadow (const char *key)
{
    struct spwd *s;
    if (!ge.files)
        return !key;
    if (!key) {
        setspent ();
        while (!interrupt_state && (s = getspent ()))
            ge_shadow_line (s);
        endspent ();
        return 1;
    }
    s = getspnam (key);
    if (s)
        ge_shadow_line (s);
    return s != NULL;
}

static int
ge_gshadow (const char *key)
{
    struct ge_file f;
    int found = !key;
    if (!ge_open (&f, "/etc/gshadow"))
        return found;
    for (char *line; (line = ge_line (&f, 1));) {
        char *part[4];
        line += strspn (line, " \t");
        if (!*line || *line == '#')
            continue;
        for (int i = 0; i < 4; i++)
            part[i] = line ? strsep (&line, ":") : "";
        if (key && strcmp (part[0], key))
            continue;
        printf ("%s:%s:%s:%s\n", part[0], part[1], part[2], part[3]);
        if (key) {
            found = 1;
            break;
        }
    }
    ge_close (&f);
    return found;
}

static int
ge_initgroups (const char *key)
{
    struct group *g;
    printf ("%-21s", key);
    if (ge.files) {
        setgrent ();
        while (!interrupt_state && (g = getgrent ()))
            for (char **m = g->gr_mem; m && *m; m++)
                if (!strcmp (*m, key)) {
                    printf (" %ld", (long) g->gr_gid);
                    break;
                }
        endgrent ();
    }
    putchar ('\n');
    return 1;
}

/* ---- names with a number: services, protocols, rpc ---- */

static int
ge_services (const char *key)
{
    struct ge_file f;
    char *copy = key ? savestring (key) : NULL, *protocol = NULL;
    int found = !key;
    long number = -1;
    if (copy && (protocol = strchr (copy, '/')))
        *protocol++ = '\0';
    if (copy)
        number = ge_number (copy, 65535);
    if (ge_open (&f, "/etc/services")) {
        for (char *line; (line = ge_line (&f, 0));) {
            char *name = ge_word (&line), *port = name ? ge_word (&line) : NULL, *end;
            if (!port || !isdigit ((unsigned char) *port))
                continue;
            unsigned long n = strtoul (port, &end, 10);
            if (*end && *end != '/')
                continue;
            end += strspn (end, "/");
            n &= 65535;
            if (copy && (number >= 0 ? (unsigned long) number != n : strcmp (name, copy) && !ge_among (line, copy, 0)))
                continue;
            if (protocol && strcmp (protocol, end))
                continue;
            printf ("%-21s %lu/%s", name, n, end);
            ge_words (line);
            putchar ('\n');
            if (copy) {
                found = 1;
                break;
            }
        }
        ge_close (&f);
    }
    free (copy);
    return found;
}

/* Lines of NAME NUMBER [ALIAS]... in FILE. */
static int
ge_numbered (const char *file, const char *key, int width, const char *between)
{
    struct ge_file f;
    int found = !key, by_number = key && isdigit ((unsigned char) *key);
    long number = by_number ? atol (key) : 0;
    if (!ge_open (&f, file))
        return found;
    for (char *line; (line = ge_line (&f, 0));) {
        char *name = ge_word (&line), *value = name ? ge_word (&line) : NULL, *end;
        if (!value)
            continue;
        long n = strtol (value, &end, 10);
        if (end == value || *end)
            continue;
        if (key && (by_number ? n != number : strcmp (name, key) && !ge_among (line, key, 0)))
            continue;
        printf ("%-*s %ld", width, name, n);
        if (line[strspn (line, " \t")])
            fputs (between, stdout);
        ge_words (line);
        putchar ('\n');
        if (key) {
            found = 1;
            break;
        }
    }
    ge_close (&f);
    return found;
}

static int
ge_protocols (const char *key)
{
    return ge_numbered ("/etc/protocols", key, 21, "");
}

static int
ge_rpc (const char *key)
{
    return ge_numbered ("/etc/rpc", key, 15, " ");
}

/* ---- networks, ethers, aliases ---- */

/* The number of a network of up to four parts, moved to the left. */
static uint32_t
ge_network (const char *text)
{
    uint32_t net = 0;
    for (int parts = 0; parts < 4; parts++) {
        char *end;
        if (!isdigit ((unsigned char) *text))
            return INADDR_NONE;
        unsigned long n = strtoul (text, &end, 0);
        if (n > 255 || (*end && *end != '.'))
            return INADDR_NONE;
        net = net << 8 | (uint32_t) n;
        text = end + 1;
        if (!*end) {
            while (net && !(net >> 24))
                net <<= 8;
            return net;
        }
        if (!*text)
            break;
    }
    return INADDR_NONE;
}

static int
ge_networks (const char *key)
{
    struct ge_file f;
    int found = !key, by_number = key && isdigit ((unsigned char) *key);
    uint32_t wanted = 0;
    if (by_number)
        wanted = ntohl (inet_addr (key));
    if (!ge_open (&f, "/etc/networks"))
        return found;
    for (char *line; (line = ge_line (&f, 0));) {
        char *name = ge_word (&line), *number = name ? ge_word (&line) : NULL;
        if (!name)
            continue;
        uint32_t net = ge_network (number ? number : "");
        if (key && (by_number ? net != wanted : strcasecmp (name, key) && !ge_among (line, key, 1)))
            continue;
        struct in_addr a = { .s_addr = htonl (net) };
        printf ("%-21s %s", name, inet_ntoa (a));
        ge_words (line);
        putchar ('\n');
        if (key) {
            found = 1;
            break;
        }
    }
    ge_close (&f);
    return found;
}

static int
ge_ether (const char *text, unsigned char out[6])
{
    for (int i = 0; i < 6; i++) {
        int n = 0, digits = 0;
        for (; isxdigit ((unsigned char) *text) && digits < 2; text++, digits++)
            n = n * 16 + (isdigit ((unsigned char) *text) ? *text - '0' : tolower ((unsigned char) *text) - 'a' + 10);
        if (!digits || *text != (i < 5 ? ':' : '\0'))
            return 0;
        out[i] = (unsigned char) n;
        text++;
    }
    return 1;
}

static int
ge_ethers (const char *key)
{
    struct ge_file f;
    unsigned char wanted[6], a[6];
    int found = 0, by_address = ge_ether (key, wanted);
    if (!ge_open (&f, "/etc/ethers"))
        return 0;
    for (char *line; !found && (line = ge_line (&f, 0));) {
        char *address = ge_word (&line), *name = address ? ge_word (&line) : NULL;
        if (name && ge_ether (address, a) && (by_address ? !memcmp (a, wanted, 6) : !strcmp (name, key))) {
            printf ("%x:%x:%x:%x:%x:%x %s\n", a[0], a[1], a[2], a[3], a[4], a[5], name);
            found = 1;
        }
    }
    ge_close (&f);
    return found;
}

struct ge_text { char *data; size_t length, room; };

static void
ge_append (struct ge_text *t, const char *data, size_t n)
{
    if (t->length + n + 1 > t->room)
        t->data = xrealloc (t->data, t->room = (t->length + n) * 2 + 64);
    memcpy (t->data + t->length, data, n);
    t->length += n;
    t->data[t->length] = '\0';
}

/* Put the comma separated members of TEXT into LIST; the count grows. */
static void
ge_members (struct ge_text *list, char *text, int *count, int depth)
{
    static const char include[] = ":include:";
    text[strcspn (text, "#")] = '\0';
    for (char *member; (member = strsep (&text, ","));) {
        struct ge_file f;
        member += strspn (member, " \t\r\f\v");
        if (!*member)
            continue;
        if (!strncmp (member, include, sizeof include - 1)) {
            if (depth || !ge_open (&f, member + sizeof include - 1))
                continue;
            for (char *line; (line = ge_line (&f, 0));)
                ge_members (list, line, count, 1);
            ge_close (&f);
            continue;
        }
        if ((*count)++)
            ge_append (list, ", ", 2);
        ge_append (list, member, strlen (member));
    }
}

/* Print the alias entry in ENTRY when KEY, if any, names it. */
static int
ge_alias (char *entry, const char *key)
{
    struct ge_text members = { NULL, 0, 0 };
    char *colon = strchr (entry, ':');
    int count = 0;
    if (!colon || colon == entry)
        return 0;
    *colon = '\0';
    if (key && strcasecmp (entry, key))
        return 0;
    ge_members (&members, colon + 1, &count, 0);
    if (count) {
        strcpy (colon, ":");
        printf ("%-15s %s\n", entry, members.data);
    }
    free (members.data);
    return count > 0;
}

static int
ge_aliases (const char *key)
{
    struct ge_file f;
    struct ge_text entry = { NULL, 0, 0 };
    int found = !key, done = 0;
    if (!ge_open (&f, "/etc/aliases"))
        return found;
    while (!done) {
        char *line = ge_line (&f, 1);
        if (line && *line == '#')
            continue;
        /* A line that begins with a blank goes on with the entry. */
        if (line && isspace ((unsigned char) *line) && line[strspn (line, " \t\r\f\v")] && entry.length) {
            entry.data[entry.length = strcspn (entry.data, "#")] = '\0';
            if (entry.length && entry.data[entry.length - 1] != ',')
                ge_append (&entry, ",", 1);
            ge_append (&entry, line, strlen (line));
            continue;
        }
        if (entry.length && ge_alias (entry.data, key) && key) {
            found = 1;
            done = 1;
        }
        entry.length = 0;
        if (line)
            ge_append (&entry, line, strlen (line));
        else
            done = 1;
    }
    free (entry.data);
    ge_close (&f);
    return found;
}

/* ---- netgroups ---- */

struct ge_netgroup {
    const char **match;                 /* host, user and domain to find, or NULL to print */
    int matched;
    STRINGLIST *seen;
};

static STRINGLIST *
ge_note (STRINGLIST *names, const char *name)
{
    if (names->list_len + 2 > names->list_size)
        names = strlist_resize (names, names->list_size + 32);
    names->list[names->list_len++] = savestring (name);
    names->list[names->list_len] = NULL;
    return names;
}

static int
ge_part_is (const char *part, const char *wanted, int fold)
{
    return !*part || !(fold ? strcasecmp (part, wanted) : strcmp (part, wanted));
}

/* Go through the triples of group NAME, then those of the groups in it. */
static int
ge_netgroup_walk (struct ge_netgroup *w, const char *name)
{
    struct ge_file f;
    struct ge_text entry = { NULL, 0, 0 };
    STRINGLIST *inner = strlist_create (0);
    int found = 0, more = 0;
    w->seen = ge_note (w->seen, name);
    if (!ge_open (&f, "/etc/netgroup")) {
        strlist_dispose (inner);
        return 0;
    }
    for (char *line; !found && (line = ge_line (&f, 1));) {
        size_t n = strlen (line);
        if (!more)
            entry.length = 0;
        more = n && line[n - 1] == '\\';
        ge_append (&entry, line, n - (size_t) more);
        if (more)
            continue;
        char *rest = entry.data, *first = ge_word (&rest);
        if (!first || *first == '#' || strcmp (first, name))
            continue;
        found = 1;
        while (*(rest += strspn (rest, " \t")) && !w->matched) {
            if (*rest != '(') {
                inner = ge_note (inner, ge_word (&rest));
                continue;
            }
            char *part[3], *end = strchr (rest, ')');
            if (!end)
                break;
            *end = '\0';
            rest++;
            int k = 0;
            for (; k < 3 && rest; k++) {
                part[k] = strsep (&rest, ",");
                part[k] += strspn (part[k], " \t");
                part[k][strcspn (part[k], " \t")] = '\0';
            }
            rest = end + 1;
            if (k < 3)
                continue;
            if (!w->match)
                printf (" (%s,%s,%s)", *part[0] ? part[0] : " ", part[1], part[2]);
            else
                w->matched = ge_part_is (part[0], w->match[0], 1) && ge_part_is (part[1], w->match[1], 0)
                             && ge_part_is (part[2], w->match[2], 1);
        }
    }
    ge_close (&f);
    free (entry.data);
    for (int i = inner->list_len; i-- > 0 && !w->matched;) {
        int seen = 0;
        for (int k = 0; k < w->seen->list_len && !seen; k++)
            seen = !strcmp (w->seen->list[k], inner->list[i]);
        if (!seen)
            ge_netgroup_walk (w, inner->list[i]);
    }
    strlist_dispose (inner);
    return found;
}

static int
ge_netgroup_exists (const char *name)
{
    struct ge_file f;
    int found = 0, more = 0;
    if (!ge_open (&f, "/etc/netgroup"))
        return 0;
    for (char *line; !found && (line = ge_line (&f, 1));) {
        size_t n = strlen (line);
        int goes_on = n && line[n - 1] == '\\';
        if (!more) {
            if (goes_on)
                line[n - 1] = '\0';
            char *first = ge_word (&line);
            found = first && !strcmp (first, name);
        }
        more = goes_on;
    }
    ge_close (&f);
    return found;
}

static int
ge_netgroup (char **keys, int n)
{
    struct ge_netgroup w = { NULL, 0, strlist_create (0) };
    int rc = GE_OK;
    if (n == 4) {
        w.match = (const char **) keys + 1;
        ge_netgroup_walk (&w, keys[0]);
        printf ("%-21s (%s,%s,%s) = %d\n", keys[0], keys[1], keys[2], keys[3], w.matched);
    } else if (n == 1 && !ge_netgroup_exists (keys[0]))
        rc = GE_MISSING;
    else if (n == 1) {
        printf ("%-21s", keys[0]);
        ge_netgroup_walk (&w, keys[0]);
        putchar ('\n');
    }
    strlist_dispose (w.seen);
    return rc;
}

/* ---- hosts ---- */

struct ge_address { int family; unsigned char bytes[16]; uint32_t scope; int rank; };

struct ge_host {
    struct ge_address *address;
    int count;
    char *name;                         /* of the first line */
    struct ge_text aliases;             /* each after a blank */
};

static void
ge_host_free (struct ge_host *h)
{
    free (h->address);
    free (h->name);
    free (h->aliases.data);
    memset (h, 0, sizeof *h);
}

static void
ge_host_add (struct ge_host *h, const struct ge_address *a)
{
    h->address = xrealloc (h->address, (size_t) (h->count + 1) * sizeof *h->address);
    h->address[h->count++] = *a;
}

/* Make A an address of FAMILY as the files service does; 0 when it is none. */
static int
ge_as_family (struct ge_address *a, int family)
{
    static const unsigned char mapped[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
    static const unsigned char loop[16] = { [15] = 1 };
    if (family == AF_UNSPEC || a->family == family)
        return 1;
    if (family == AF_INET6)
        return 0;
    if (!memcmp (a->bytes, mapped, 12))
        memmove (a->bytes, a->bytes + 12, 4);
    else if (!memcmp (a->bytes, loop, 16))
        memcpy (a->bytes, "\177\0\0\1", 4);
    else
        return 0;
    a->family = AF_INET;
    return 1;
}

static void
ge_map (struct ge_address *a)
{
    unsigned char out[16] = { [10] = 0xff, [11] = 0xff };
    memcpy (out + 12, a->bytes, 4);
    memcpy (a->bytes, out, 16);
    a->family = AF_INET6;
}

static size_t
ge_size (int family)
{
    return family == AF_INET ? 4 : 16;
}

static void
ge_show_address (const struct ge_address *a, char *out, size_t size)
{
    inet_ntop (a->family, a->bytes, out, (socklen_t) size);
}

static void
ge_host_print (const struct ge_host *h)
{
    char text[INET6_ADDRSTRLEN];
    for (int i = 0; i < h->count; i++) {
        ge_show_address (&h->address[i], text, sizeof text);
        printf ("%-15s %s%s\n", text, h->name, h->aliases.data ? h->aliases.data : "");
    }
}

/* Look in /etc/hosts for NAME, for the address of WANTED, or, with neither,
   print all lines. */
static int
ge_hosts_file (struct ge_host *h, const char *name, const struct ge_address *wanted, int family)
{
    struct ge_file f;
    if (!ge_open (&f, "/etc/hosts"))
        return 0;
    for (char *line; (line = ge_line (&f, 0));) {
        struct ge_address a = { .family = AF_INET };
        char *address = ge_word (&line);
        if (!address)
            continue;
        if (inet_pton (AF_INET, address, a.bytes) != 1) {
            a.family = AF_INET6;
            if (inet_pton (AF_INET6, address, a.bytes) != 1)
                continue;
        }
        if (!ge_as_family (&a, family))
            continue;
        char *main_name = ge_word (&line);
        if (!main_name)
            main_name = "";
        if (name && strcasecmp (main_name, name) && !ge_among (line, name, 1))
            continue;
        if (wanted && memcmp (a.bytes, wanted->bytes, ge_size (family)))
            continue;
        ge_host_add (h, &a);
        for (char *alias; (alias = ge_word (&line));) {
            ge_append (&h->aliases, " ", 1);
            ge_append (&h->aliases, alias, strlen (alias));
        }
        if (!h->name)
            h->name = savestring (main_name);
        else if (strcmp (h->name, main_name)) {
            ge_append (&h->aliases, " ", 1);
            ge_append (&h->aliases, main_name, strlen (main_name));
        }
        if (wanted)
            break;
        if (!name) {
            ge_host_print (h);
            ge_host_free (h);
        }
    }
    ge_close (&f);
    return h->count > 0;
}

/* Take what the C library found. */
static int
ge_take_host (struct ge_host *h, const struct hostent *e)
{
    if (!e)
        return 0;
    h->name = savestring (e->h_name);
    for (char **p = e->h_aliases; p && *p; p++)
        if (strcmp (*p, e->h_name)) {
            ge_append (&h->aliases, " ", 1);
            ge_append (&h->aliases, *p, strlen (*p));
        }
    for (char **p = e->h_addr_list; p && *p; p++) {
        struct ge_address a = { .family = e->h_addrtype };
        memcpy (a.bytes, *p, ge_size (e->h_addrtype));
        ge_host_add (h, &a);
    }
    return h->count > 0;
}

static int
ge_hosts (const char *key)
{
    struct ge_host h = { 0 };
    struct ge_address a = { .family = AF_INET6 };
    int found = 0;
    if (!key) {
        ge_hosts_file (&h, NULL, NULL, AF_INET);
        ge_host_free (&h);
        return 1;
    }
    if (inet_pton (AF_INET6, key, a.bytes) == 1 || (a.family = AF_INET, inet_pton (AF_INET, key, a.bytes) == 1))
        found = ge_hosts_file (&h, NULL, &a, a.family)
                || (ge.net && ge_take_host (&h, gethostbyaddr (a.bytes, (socklen_t) ge_size (a.family), a.family)));
    else if (isdigit ((unsigned char) *key) && !key[strspn (key, "0123456789.")] && key[strlen (key) - 1] != '.') {
        struct in_addr v4;
        if (inet_aton (key, &v4)) {
            memcpy (a.bytes, &v4, 4);
            ge_host_add (&h, &a);
            h.name = savestring (key);
            found = 1;
        }
    } else
        for (int i = 0; i < 2 && !found && !interrupt_state; i++) {
            int family = i ? AF_INET : AF_INET6;
            found = ge_hosts_file (&h, key, NULL, family)
                    || (ge.net && *key && ge_take_host (&h, gethostbyname2 (key, family)));
        }
    if (found)
        ge_host_print (&h);
    ge_host_free (&h);
    return found;
}

/* The place of an address in the usual order of RFC 6724. */
static int
ge_rank (const struct ge_address *a)
{
    struct sockaddr_storage to;
    int fd, rank;
    memset (&to, 0, sizeof to);
    to.ss_family = (sa_family_t) a->family;
    if (a->family == AF_INET) {
        ((struct sockaddr_in *) &to)->sin_port = htons (53);
        memcpy (&((struct sockaddr_in *) &to)->sin_addr, a->bytes, 4);
        rank = 10;
    } else {
        const struct in6_addr *v6 = (const struct in6_addr *) a->bytes;
        struct in6_addr copy;
        memcpy (&copy, v6, sizeof copy);
        ((struct sockaddr_in6 *) &to)->sin6_port = htons (53);
        ((struct sockaddr_in6 *) &to)->sin6_addr = copy;
        rank = IN6_IS_ADDR_LOOPBACK (&copy) ? 50 : IN6_IS_ADDR_V4MAPPED (&copy) ? 10
               : a->bytes[0] == 0x20 && a->bytes[1] == 2 ? 30 : IN6_IS_ADDR_V4COMPAT (&copy) ? 20 : 40;
    }
    fd = socket (a->family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd >= 0) {
        if (!connect (fd, (struct sockaddr *) &to,
                      a->family == AF_INET ? sizeof (struct sockaddr_in) : sizeof (struct sockaddr_in6)))
            rank += 100;
        close (fd);
    }
    return rank;
}

/* Which families the machine has an address of, other than its own loop. */
static void
ge_families (int *v4, int *v6)
{
    struct ifaddrs *all;
    *v4 = *v6 = 0;
    if (getifaddrs (&all)) {
        *v4 = *v6 = 1;
        return;
    }
    for (struct ifaddrs *i = all; i; i = i->ifa_next)
        if (i->ifa_addr && i->ifa_addr->sa_family == AF_INET)
            *v4 |= ((struct sockaddr_in *) i->ifa_addr)->sin_addr.s_addr != htonl (INADDR_LOOPBACK);
        else if (i->ifa_addr && i->ifa_addr->sa_family == AF_INET6)
            *v6 |= !IN6_IS_ADDR_LOOPBACK (&((struct sockaddr_in6 *) i->ifa_addr)->sin6_addr);
    freeifaddrs (all);
}

static int
ge_take_info (struct ge_host *h, const char *key, int family, int flags)
{
    struct addrinfo hints = { .ai_family = family, .ai_socktype = SOCK_STREAM, .ai_flags = flags }, *all;
    if (getaddrinfo (key, NULL, &hints, &all))
        return 0;
    for (struct addrinfo *i = all; i; i = i->ai_next) {
        struct ge_address a = { .family = i->ai_family };
        if (i->ai_family == AF_INET)
            memcpy (a.bytes, &((struct sockaddr_in *) i->ai_addr)->sin_addr, 4);
        else if (i->ai_family == AF_INET6) {
            memcpy (a.bytes, &((struct sockaddr_in6 *) i->ai_addr)->sin6_addr, 16);
            a.scope = ((struct sockaddr_in6 *) i->ai_addr)->sin6_scope_id;
        } else
            continue;
        ge_host_add (h, &a);
    }
    if (all->ai_canonname)
        h->name = savestring (all->ai_canonname);
    freeaddrinfo (all);
    return h->count > 0;
}

/* KEY as an address in numbers: 1 found, 0 not of FAMILY, -1 no address. */
static int
ge_literal (struct ge_host *h, const char *key, int family)
{
    struct in_addr v4;
    if (*key && !strpbrk (key, " \t") && inet_aton (key, &v4)) {
        struct ge_address a = { .family = AF_INET };
        memcpy (a.bytes, &v4, 4);
        if (family == AF_INET6)
            ge_map (&a);
        ge_host_add (h, &a);
    } else if (!strchr (key, ':') || !ge_take_info (h, key, AF_INET6, AI_NUMERICHOST))
        return -1;
    else if (family == AF_INET && (h->address[0].bytes[15] == 1 && IN6_IS_ADDR_LOOPBACK ((struct in6_addr *) h->address[0].bytes)
                                   || !ge_as_family (&h->address[0], AF_INET)))
        return 0;
    free (h->name);
    h->name = savestring (key);
    return 1;
}

static int
ge_ahosts_in (const char *key, int family)
{
    struct ge_host h = { 0 };
    int found, flags = AI_CANONNAME | AI_V4MAPPED;
    if (!ge.all_families) {
        int v4, v6;
        ge_families (&v4, &v6);
        if ((family == AF_INET && !v4) || (family == AF_INET6 && !v6))
            return 0;
        if (family == AF_UNSPEC && v4 != v6)
            family = v4 ? AF_INET : AF_INET6;
        flags |= AI_ADDRCONFIG;
    }
    if (!ge.no_idn)
        flags |= AI_IDN;
    found = ge_literal (&h, key, family);
    if (found < 0) {
        found = ge_hosts_file (&h, key, NULL, family);
        /* An IPv4 address that the file has in the form of IPv6 is not used
           when only IPv6 is wanted. */
        if (family == AF_INET6 && found && IN6_IS_ADDR_V4MAPPED ((struct in6_addr *) h.address[0].bytes)) {
            ge_host_free (&h);
            return 0;
        }
        if (!found && family == AF_INET6 && ge_hosts_file (&h, key, NULL, AF_INET)) {
            found = 1;
            for (int i = 0; i < h.count; i++)
                ge_map (&h.address[i]);
        }
        if (found) {
            for (int i = 0; i < h.count; i++)
                h.address[i].rank = ge_rank (&h.address[i]);
            for (int i = 1; i < h.count; i++) {
                struct ge_address a = h.address[i];
                int k = i;
                for (; k && h.address[k - 1].rank < a.rank; k--)
                    h.address[k] = h.address[k - 1];
                h.address[k] = a;
            }
        } else if (ge.net && *key)
            found = ge_take_info (&h, key, family, flags);
    }
    for (int i = 0; found > 0 && i < h.count; i++) {
        static const char *const kinds[] = { "STREAM", "DGRAM", "RAW" };
        char text[INET6_ADDRSTRLEN + 24];
        ge_show_address (&h.address[i], text, INET6_ADDRSTRLEN);
        if (h.address[i].scope) {
            int n = (int) strlen (text);
            snprintf (text + n, sizeof text - (size_t) n, "%%%-*u", n < 12 ? 12 - n : 0, h.address[i].scope);
        }
        for (int k = 0; k < 3; k++)
            printf (h.address[i].scope ? "%s %-6s %s\n" : "%-15s %-6s %s\n", text, kinds[k],
                    i || k ? "" : h.name ? h.name : key);
    }
    ge_host_free (&h);
    return found > 0;
}

static int
ge_ahosts (const char *key)
{
    return key ? ge_ahosts_in (key, AF_UNSPEC) : ge_hosts (NULL);
}

static int
ge_ahostsv4 (const char *key)
{
    return key ? ge_ahosts_in (key, AF_INET) : ge_hosts (NULL);
}

static int
ge_ahostsv6 (const char *key)
{
    return key ? ge_ahosts_in (key, AF_INET6) : ge_hosts (NULL);
}

/* ---- the command ---- */

static const struct {
    const char *name, *config;          /* CONFIG is the line in nsswitch.conf */
    int (*show) (const char *key);      /* one entry, or all for NULL; 0 when there is none */
    int no_list;
} ge_databases[] = {
    { "ahosts", "hosts", ge_ahosts, 0 }, { "ahostsv4", "hosts", ge_ahostsv4, 0 },
    { "ahostsv6", "hosts", ge_ahostsv6, 0 }, { "aliases", "aliases", ge_aliases, 0 },
    { "ethers", "ethers", ge_ethers, 1 }, { "group", "group", ge_group, 0 }, { "gshadow", "gshadow", ge_gshadow, 0 },
    { "hosts", "hosts", ge_hosts, 0 }, { "initgroups", "group", ge_initgroups, 1 },
    { "netgroup", "netgroup", NULL, 1 }, { "networks", "networks", ge_networks, 0 },
    { "passwd", "passwd", ge_passwd, 0 }, { "protocols", "protocols", ge_protocols, 0 }, { "rpc", "rpc", ge_rpc, 0 },
    { "services", "services", ge_services, 0 }, { "shadow", "shadow", ge_shadow, 0 }
};
#define GE_COUNT (sizeof ge_databases / sizeof *ge_databases)

static const struct bos_longopt ge_options[] = {
    { "service", BOS_REQ_ARG, 's' }, { "no-idn", BOS_NO_ARG, 'i' }, { "no-addrconfig", BOS_NO_ARG, 'A' },
    { "help", BOS_NO_ARG, 'h' }, { "usage", BOS_NO_ARG, 'u' }, { "version", BOS_NO_ARG, 'V' }, { NULL, 0, 0 }
};

static int
ge_known (const char *name, size_t n)
{
    for (size_t i = 0; i < GE_COUNT; i++)
        if (strlen (ge_databases[i].name) == n && !strncmp (ge_databases[i].name, name, n))
            return (int) i;
    return -1;
}

int
getent_builtin (WORD_LIST *list)
{
    const char *prog = bos_shim_prog_name ("getent"), *chosen[GE_COUNT] = { NULL };
    FILE *hint_to = stderr;
    int option, rc = GE_USAGE;
    bos_getopt g;
    memset (&ge, 0, sizeof ge);
    bos_getopt_init (&g, prog, "s:iA?V", ge_options, list);
    g.no_hint = 1;
    while ((option = bos_getopt_next (&g)) != -1) {
        const char *colon;
        if (option == '?' && !(g.word && g.word[1] != '-' && g.optopt == '?'))
            goto hint;
        switch (option) {
        case 'A': ge.all_families = 1; break;
        case 'i': ge.no_idn = 1; break;
        case 's':
            colon = strchr (g.optarg, ':');
            if (!colon)
                for (size_t i = 0; i < GE_COUNT; i++)
                    chosen[i] = g.optarg;
            else {
                int at = ge_known (g.optarg, (size_t) (colon - g.optarg));
                if (at < 0) {
                    builtin_error ("Unknown database name");
                    rc = GE_WRONG;
                    goto done;
                }
                for (size_t i = 0; i < GE_COUNT; i++)
                    if (!strcmp (ge_databases[i].config, ge_databases[at].config))
                        chosen[i] = colon + 1;
            }
            break;
        case 'V':
            puts ("getent (bash-os) 2.41");
            rc = GE_OK;
            goto done;
        case 'u':
            printf ("Usage: %s [-Ai?V] [-s CONFIG] [--no-addrconfig] [--no-idn] [--service=CONFIG]\n"
                    "            [--help] [--usage] [--version] database [key ...]\n", prog);
            rc = GE_OK;
            goto done;
        default:
            if (!bos_gnu_help ("getent"))
                builtin_help ();
            rc = GE_OK;
            goto done;
        }
    }
    if (!g.noperands) {
        builtin_error ("wrong number of arguments");
        rc = GE_WRONG;
        hint_to = stdout;
        goto hint;
    }
    char **keys = g.operands + 1;
    int n = g.noperands - 1, at = ge_known (g.operands[0], strlen (g.operands[0]));
    if (at < 0) {
        fprintf (stderr, "Unknown database: %s\n", g.operands[0]);
        rc = GE_WRONG;
        hint_to = stdout;
        goto hint;
    }
    if (!n && ge_databases[at].no_list) {
        fprintf (stderr, "Enumeration not supported on %s\n", ge_databases[at].name);
        rc = GE_NO_LIST;
        goto done;
    }
    ge_configure (ge_databases[at].config, chosen[at]);
    rc = GE_OK;
    if (!ge_databases[at].show)
        rc = ge_netgroup (keys, n);
    else if (!n)
        ge_databases[at].show (NULL);
    for (int i = 0; ge_databases[at].show && i < n && !interrupt_state; i++)
        if (!ge_databases[at].show (keys[i]))
            rc = GE_MISSING;
    goto done;
hint:
    fflush (stdout);
    fprintf (hint_to, "Try `%s --help' or `%s --usage' for more information.\n", prog, prog);
done:
    bos_getopt_free (&g);
    fflush (stdout);
    clearerr (stdout);
    QUIT;
    return rc;
}

char *getent_doc[] = {
    "Show entries of the system's databases.",
    "",
    "With KEYs the entry of each is printed, otherwise all entries. The databases:",
    "  passwd group shadow gshadow    accounts; a KEY is a name or a number",
    "  initgroups                     the groups that list a user",
    "  hosts                          names and addresses of machines",
    "  ahosts ahostsv4 ahostsv6       the addresses of a name as programs get them",
    "  services protocols rpc         names and numbers; services also PORT/PROTOCOL",
    "  networks ethers aliases        networks, hardware addresses and mail aliases",
    "  netgroup                       a net group; GROUP HOST USER DOMAIN tests one",
    "",
    "Options:",
    "  -s, --service=CONFIG   look in these places, such as files or dns; with",
    "                         DATABASE: before it only for that database",
    "  -A, --no-addrconfig    with ahosts: also addresses this machine cannot use",
    "  -i, --no-idn           do not encode international names",
    "  -?, --help             show this help",
    "      --usage            show the options in short",
    "  -V, --version          show the version",
    "",
    "Exit Status:",
    "0 when all were found, 1 for a wrong database, 2 when a KEY was not found, 3",
    "when a database cannot be listed, 64 for a wrong option.",
    (char *) NULL
};

struct builtin getent_struct = {
    "getent", getent_builtin, BUILTIN_ENABLED, getent_doc,
    "getent [OPTION]... DATABASE [KEY]...", 0
};
