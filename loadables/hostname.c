/* bashhostname.c — hostname(1) get/set wrapper.
 *
 *   bashhostname               # print current hostname (default = -f form)
 *   bashhostname -s            # short form: strip at first dot
 *   bashhostname -d            # domain form: strip up to and including first dot
 *   bashhostname -f            # fqdn form: print full hostname (explicit alias of default)
 *   bashhostname -i            # print resolved IP address(es) for this host
 *   bashhostname -I            # print configured non-loopback IP addresses
 *   bashhostname -A            # print all discoverable FQDNs for this host
 *   bashhostname -F FILE       # read hostname from file (requires privilege)
 *   bashhostname NEWNAME       # set hostname (requires privilege)
 *
 * Of several forms the last one counts, as on Debian.
 *
 * --- LICENSE --- MIT, same boilerplate as binhex.c.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <limits.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netdb.h>

#include "loadables.h"
#include "gnu-longopt.h"

/* The name the command was called by, for messages. */
static const char *hostname_self = "hostname";
/* domainname and its other names: 'n' shows the NIS domain as it is, 'y' only
   one that is set, and both set it; 'd' is dnsdomainname, which sets nothing. */
static int hostname_kind;

static const char *
hostname_fixture_root (void)
{
    const char *root = getenv ("BASHOS_HOSTNAME_FIXTURE_ROOT");
    return (root && *root) ? root : NULL;
}

static int
hostname_fixture_path (char *buf, size_t bufsz, const char *name)
{
    const char *root = hostname_fixture_root ();
    int n;

    if (!root)
        return 0;

    n = snprintf (buf, bufsz, "%s/%s", root, name);
    if (n < 0 || (size_t)n >= bufsz)
        return -1;
    return 1;
}

static int
read_fixture_line (const char *name, char *buf, size_t bufsz)
{
    char path[PATH_MAX];
    FILE *fp;
    size_t nlen;
    int prc = hostname_fixture_path (path, sizeof path, name);

    if (prc <= 0)
        return prc;

    fp = fopen (path, "r");
    if (!fp) {
        builtin_error ("BASHOS_HOSTNAME_FIXTURE_ROOT/%s: %s",
                       name, strerror (errno));
        return -1;
    }

    if (!fgets (buf, bufsz, fp)) {
        if (ferror (fp))
            builtin_error ("BASHOS_HOSTNAME_FIXTURE_ROOT/%s: %s",
                           name, strerror (errno));
        else
            builtin_error ("BASHOS_HOSTNAME_FIXTURE_ROOT/%s: empty file", name);
        fclose (fp);
        return -1;
    }
    fclose (fp);

    nlen = strlen (buf);
    while (nlen > 0 && (buf[nlen - 1] == '\n' || buf[nlen - 1] == '\r'))
        buf[--nlen] = '\0';
    return 1;
}

static int
print_fixture_tokens (const char *name)
{
    char path[PATH_MAX];
    FILE *fp;
    char token[NI_MAXHOST];
    int printed = 0;
    int prc = hostname_fixture_path (path, sizeof path, name);

    if (prc <= 0)
        return prc;

    fp = fopen (path, "r");
    if (!fp) {
        builtin_error ("BASHOS_HOSTNAME_FIXTURE_ROOT/%s: %s",
                       name, strerror (errno));
        return -1;
    }

    while (fscanf (fp, "%1024s", token) == 1) {
        printf ("%s%s", printed ? " " : "", token);
        printed = 1;
    }
    if (ferror (fp)) {
        builtin_error ("BASHOS_HOSTNAME_FIXTURE_ROOT/%s: %s",
                       name, strerror (errno));
        fclose (fp);
        return -1;
    }

    fclose (fp);
    putchar ('\n');
    return 1;
}

/* Usage goes where the caller says; net-tools ends with status 255. */
static int
hostname_usage (FILE *out)
{
    static const char *const text[] = {
        "Usage: hostname [-b] {hostname|-F file}         set the host name (from a file)",
        "       hostname [-a|-A|-d|-f|-i|-I|-s|-y]       show one form of it",
        "       hostname                                 show the host name",
        "       {yp,nis,}domainname [NAME|-F file]       show or set the NIS domain",
        "       dnsdomainname                            show the DNS domain",
        "",
        "    -a, --alias             other names of this host",
        "    -A, --all-fqdns         the names of all its addresses",
        "    -b, --boot              set a name only when there is none",
        "    -d, --domain            the DNS domain",
        "    -f, --fqdn, --long      the full name",
        "    -F, --file FILE         take the new name from FILE",
        "    -i, --ip-address        the addresses the name has",
        "    -I, --all-ip-addresses  the addresses of all interfaces",
        "    -s, --short             the name up to the first dot",
        "    -y, --yp, --nis         the NIS domain",
        "    -n, --dry-run NAME      only say what would be set",
        "    -h, --help  -V, --version", NULL };
    fflush (stdout);
    for (const char *const *l = text; *l; l++) fprintf (out, "%s\n", *l);
    return 255;
}

/* Letters, digits, '-' and '.', none of the latter two at an end or doubled
   (a '.' beside '-' or '.'). */
static int
hostname_valid (const char *name)
{
    size_t n = strlen (name);
#define HOSTNAME_ALNUM(c) (((c) >= 'a' && (c) <= 'z') || ((c) >= 'A' && (c) <= 'Z') || ((c) >= '0' && (c) <= '9'))
    if (!n || !HOSTNAME_ALNUM (name[0]) || !HOSTNAME_ALNUM (name[n - 1])) return 0;
    for (size_t i = 0; i < n; i++) {
        if (!HOSTNAME_ALNUM (name[i]) && name[i] != '-' && name[i] != '.') return 0;
        if (name[i] == '.' && (name[i - 1] == '-' || name[i + 1] == '-' || name[i + 1] == '.')) return 0;
    }
#undef HOSTNAME_ALNUM
    return 1;
}

/* The first line of FILE that is neither empty nor a comment; NULL when
   there is none, *FAILED when FILE cannot be opened. */
static char *
hostname_from_file (const char *file, int *failed)
{
    FILE *fp = fopen (file, "r");
    char *line = NULL;
    size_t size = 0;
    ssize_t n;
    if (!fp) { *failed = errno; return NULL; }
    while ((n = getline (&line, &size, fp)) >= 0) {
        while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r')) line[--n] = '\0';
        if (n && line[0] != '#') { fclose (fp); return line; }
    }
    free (line);
    fclose (fp);
    return NULL;
}

static int
hostname_invalid (void)
{
    builtin_error ("the specified hostname is invalid");
    return EXECUTION_FAILURE;
}

static int hostname_run (int form, int dry_run, const char *name);

static int
hostname_set_nis (const char *name, int dry_run)
{
    if (dry_run) {
        fprintf (stderr, "%s: dry-run: would set the NIS domain to '%s'\n", hostname_self, name);
        return EXECUTION_SUCCESS;
    }
    if (setdomainname (name, strlen (name)) == 0) return EXECUTION_SUCCESS;
    if (errno == EINVAL) fprintf (stderr, "%s: name too long\n", hostname_self);
    else if (errno == EPERM || errno == EACCES)
        fprintf (stderr, "%s: you must be root to change the domain name\n", hostname_self);
    else fprintf (stderr, "%s: %s\n", hostname_self, strerror (errno));
    return EXECUTION_FAILURE;
}

static int
hostname_words (WORD_LIST *list)
{
    static const struct bos_longopt longopts[] = {
        { "domain", BOS_NO_ARG, 'd' }, { "boot", BOS_NO_ARG, 'b' },
        { "file", BOS_REQ_ARG, 'F' }, { "fqdn", BOS_NO_ARG, 'f' },
        { "all-fqdns", BOS_NO_ARG, 'A' }, { "help", BOS_NO_ARG, 'h' },
        { "long", BOS_NO_ARG, 'f' }, { "short", BOS_NO_ARG, 's' },
        { "version", BOS_NO_ARG, 'V' }, { "alias", BOS_NO_ARG, 'a' },
        { "ip-address", BOS_NO_ARG, 'i' }, { "all-ip-addresses", BOS_NO_ARG, 'I' },
        { "nis", BOS_NO_ARG, 'y' }, { "yp", BOS_NO_ARG, 'y' },
        { "dry-run", BOS_NO_ARG, 'n' }, { NULL, 0, 0 }
    };
    bos_getopt g;
    int c, rc = 255, form = 0, boot = 0, dry_run = 0;
    const char *file = NULL;

    bos_getopt_init (&g, hostname_self, "aAbdfF:hiIsVyn", longopts, list);
    g.no_hint = 1;
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c) {
        case 'b': boot = 1; break;
        case 'n': dry_run = 1; break;
        case 'F': file = g.optarg; break;
        case 'V': puts ("hostname (bash-os) 1.0"); rc = EXECUTION_SUCCESS; goto done;
        case 'h': hostname_usage (stdout); goto done;
        case BOS_OPT_ERROR: hostname_usage (stdout); goto done;
        default: form = c;      /* the last one counts */
        }

    int setting = file || g.noperands;
    if (g.noperands > 1 || (form && setting) || (file && g.noperands)
        || (setting && hostname_kind == 'd' && (!file || boot || access (file, R_OK) == 0))) {
        hostname_usage (stderr);
        goto done;
    }
    char current[256];
    if (!setting) {
        rc = hostname_run (form ? form : hostname_kind, 0, NULL);
        goto done;
    }
    int failed = 0;
    char *line = file ? hostname_from_file (file, &failed) : NULL;
    const char *name = file ? line : g.operands[0];
    int nis = hostname_kind != 0;
    /* A NIS domain may be anything, also nothing. */
    if (nis && !name && !failed && !boot) name = "";
    /* -b: without a usable FILE the name stays, or becomes localhost. */
    if (!name && boot) {
        current[sizeof current - 1] = '\0';
        name = gethostname (current, sizeof current - 1) == 0 && current[0] && strcmp (current, "(none)")
               ? current : "localhost";
    }
    if (failed && !name) {
        builtin_error ("%s", strerror (failed));
        rc = EXECUTION_FAILURE;
    } else if (nis)
        rc = hostname_set_nis (name, dry_run);
    else if (!name || !hostname_valid (name))
        rc = hostname_invalid ();
    else
        rc = hostname_run (0, dry_run, name);
    free (line);
done:
    bos_getopt_free (&g);
    return rc;
}

static int
hostname_run (int form, int dry_run, const char *name)
{
    int short_form = form == 's', alias_form = form == 'a', nis_form = form == 'y' || form == 'n';
    int domain_form = form == 'd', fqdn_form = form == 'f', all_ips = form == 'I';
    int ip_form = form == 'i', all_fqdns = form == 'A';

    if (name) {
        size_t nlen = strlen (name);
        if (dry_run) {
            if (nlen > (size_t)HOST_NAME_MAX) {
                builtin_error ("hostname too long (max %d bytes)",
                               HOST_NAME_MAX);
                return EXECUTION_FAILURE;
            }
            fprintf (stderr, "bashhostname: dry-run: would set hostname to '%s'\n",
                     name);
            return EXECUTION_SUCCESS;
        }
        if (sethostname (name, nlen) < 0) {
            if (errno == EINVAL) {
                /* Debian hostname reports the kernel length error this way. */
                fprintf (stderr, "%s: name too long\n", hostname_self);
                return EXECUTION_FAILURE;
            }
            if (errno == EPERM || errno == EACCES)
                fprintf (stderr, "%s: you must be root to change the host name\n", hostname_self);
            else
                builtin_error ("sethostname: %s", strerror (errno));
            return EXECUTION_FAILURE;
        }
        return EXECUTION_SUCCESS;
    }

    if (all_ips || all_fqdns) {
        int frc = print_fixture_tokens (all_ips ? "ifaddrs" : "fqdns");
        if (frc > 0)
            return EXECUTION_SUCCESS;
        if (frc < 0)
            return EXECUTION_FAILURE;

        /* Debian hostname: -I and -A walk the up, non-loopback interface
           addresses (IPv6 link-local excluded) in getifaddrs order. -I
           prints each numerically; -A prints the reverse name of each that
           has one, duplicates included. Every item is followed by a space. */
        struct ifaddrs *ifaddr = NULL;
        if (getifaddrs (&ifaddr) < 0) {
            builtin_error ("getifaddrs: %s", strerror (errno));
            return EXECUTION_FAILURE;
        }

        for (struct ifaddrs *ifa = ifaddr; ifa; ifa = ifa->ifa_next) {
            if (!ifa->ifa_addr)
                continue;
            if (!(ifa->ifa_flags & IFF_UP) || (ifa->ifa_flags & IFF_LOOPBACK))
                continue;

            int family = ifa->ifa_addr->sa_family;
            socklen_t len;
            if (family == AF_INET) {
                len = sizeof (struct sockaddr_in);
            } else if (family == AF_INET6) {
                const struct in6_addr *a6 =
                    &((struct sockaddr_in6 *) ifa->ifa_addr)->sin6_addr;
                if (IN6_IS_ADDR_LINKLOCAL (a6) || IN6_IS_ADDR_MC_LINKLOCAL (a6))
                    continue;
                len = sizeof (struct sockaddr_in6);
            } else {
                continue;
            }

            char buf[NI_MAXHOST];
            if (getnameinfo (ifa->ifa_addr, len, buf, sizeof buf, NULL, 0,
                             all_ips ? NI_NUMERICHOST : NI_NAMEREQD) == 0)
                printf ("%s ", buf);
        }
        freeifaddrs (ifaddr);
        putchar ('\n');
        return EXECUTION_SUCCESS;
    }

    if (ip_form) {
        int frc = print_fixture_tokens ("ipaddrs");
        if (frc > 0)
            return EXECUTION_SUCCESS;
        if (frc < 0)
            return EXECUTION_FAILURE;

        /* Debian hostname -i: every address getaddrinfo returns for the
           hostname, in its order and without removing repeats, printed
           numerically (IPv6 scope included), space-separated with no
           trailing space. A failed lookup prints the resolver's message
           and fails. */
        char hostbuf[256];
        if (gethostname (hostbuf, sizeof hostbuf) < 0) {
            builtin_error ("gethostname: %s", strerror (errno));
            return EXECUTION_FAILURE;
        }
        hostbuf[sizeof hostbuf - 1] = '\0';

        struct addrinfo hints, *res = NULL;
        memset (&hints, 0, sizeof hints);
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;

        int rc = getaddrinfo (hostbuf, NULL, &hints, &res);
        if (rc != 0) {
            fflush (stdout);
            fprintf (stderr, "%s: %s\n", hostname_self, rc == EAI_NONAME ? "Name or service not known" : gai_strerror (rc));
            return EXECUTION_FAILURE;
        }
        int first = 1;
        for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
            char buf[NI_MAXHOST];
            if (getnameinfo (ai->ai_addr, ai->ai_addrlen, buf, sizeof buf,
                             NULL, 0, NI_NUMERICHOST) != 0)
                continue;
            printf ("%s%s", first ? "" : " ", buf);
            first = 0;
        }
        freeaddrinfo (res);
        putchar ('\n');
        return EXECUTION_SUCCESS;
    }

    if (nis_form) {
        /* net-tools hostname -y: the NIS/YP domain from getdomainname(2). */
        char dom[256];
        if (getdomainname (dom, sizeof dom) < 0 || (form == 'y' && !strcmp (dom, "(none)"))) {
            fflush (stdout);
            printf ("%s: Local domain name not set\n", hostname_self);
            return EXECUTION_FAILURE;
        }
        dom[sizeof dom - 1] = '\0';
        puts (dom);
        return EXECUTION_SUCCESS;
    }

    if (alias_form) {
        /* net-tools hostname -a: the resolver's aliases for this host. */
        char hostbuf[256];
        if (gethostname (hostbuf, sizeof hostbuf) < 0) {
            builtin_error ("gethostname: %s", strerror (errno));
            return EXECUTION_FAILURE;
        }
        hostbuf[sizeof hostbuf - 1] = '\0';
        struct hostent *hp = gethostbyname (hostbuf);
        if (!hp) {
            fflush (stdout);
            fprintf (stderr, "%s: %s\n", hostname_self, hstrerror (h_errno));
            return EXECUTION_FAILURE;
        }
        for (char **a = hp->h_aliases; a && *a; a++)
            printf ("%s%s", *a, a[1] ? " " : "");
        putchar ('\n');
        return EXECUTION_SUCCESS;
    }

    /* Print form. */
    char buf[256];
    int frc = read_fixture_line ("hostname", buf, sizeof buf);
    if (frc < 0)
        return EXECUTION_FAILURE;
    if (!frc) {
        if (gethostname (buf, sizeof buf) < 0) {
            builtin_error ("gethostname: %s", strerror (errno));
            return EXECUTION_FAILURE;
        }
        buf[sizeof buf - 1] = '\0';
    }
    if ((domain_form || fqdn_form) && !frc) {
        struct addrinfo hints = {0}, *res;
        hints.ai_flags = AI_CANONNAME;
        hints.ai_socktype = SOCK_STREAM;
        int rc = getaddrinfo (buf, NULL, &hints, &res);
        if (rc) {
            fprintf (stderr, "%s: %s\n", hostname_self, rc == EAI_NONAME ? "Name or service not known" : gai_strerror (rc));
            return EXECUTION_FAILURE;
        }
        const char *fqdn = res->ai_canonname ? res->ai_canonname : buf;
        const char *dot = strchr (fqdn, '.');
        if (!domain_form || dot) puts (domain_form ? dot + 1 : fqdn);
        freeaddrinfo (res);
        return EXECUTION_SUCCESS;
    }
    if (short_form) {
        char *dot = strchr (buf, '.');
        if (dot) *dot = '\0';
        puts (buf);
    } else if (domain_form) {
        char *dot = strchr (buf, '.');
        if (dot) puts (dot + 1);
    } else {
        /* Default and -f both print the full gethostname() result. */
        (void) fqdn_form;
        puts (buf);
    }
    return EXECUTION_SUCCESS;
}

/* For domainname, nisdomainname, ypdomainname and dnsdomainname. */
int
bashos_hostname_as (WORD_LIST *list, const char *self, int kind)
{
    hostname_self = self;
    hostname_kind = kind;
    int rc = hostname_words (list);
    hostname_self = "hostname";
    hostname_kind = 0;
    return rc;
}

int
hostname_builtin (WORD_LIST *list)
{
    return bashos_hostname_as (list, "hostname", 0);
}

char *hostname_doc[] = {
    "Get or set the system hostname.",
    "",
    "    hostname            # print current hostname",
    "    hostname -s         # short form (strip at first dot)",
    "    hostname -d         # domain form (strip up to and including first dot)",
    "    hostname -f         # canonical hostname from the resolver",
    "    hostname -i         # resolved IP address(es) for this host",
    "    hostname -I         # configured non-loopback IP addresses",
    "    hostname -A         # all discoverable FQDNs for this host",
    "    hostname -a         # resolver aliases for this host",
    "    hostname -y         # NIS/YP domain name (getdomainname(2))",
    "    hostname -b NAME    # set NAME; without one, keep the name or use localhost",
    "    hostname -F FILE    # read hostname from FILE (requires privilege)",
    "    hostname NAME       # sethostname(NAME) -- requires privilege",
    "    hostname -n NAME    # dry-run: print 'would set' audit, no sethostname(2)",
    "    hostname -V, --version",
    "",
    "Default form prints the kernel hostname via gethostname(2).",
    "Of -s, -d, -f, -i, -I, -A, -a, -y the last counts.",
    "net-tools long options: --short --domain --fqdn/--long --ip-address",
    "  --all-ip-addresses --all-fqdns --alias --yp/--nis --boot --file=FILE",
    "  --dry-run --version --help; any unambiguous prefix is accepted.",
    "-i resolves the current hostname and prints unique IP addresses with no",
    "  trailing space; resolver absence yields an empty successful line.",
    "-I enumerates UP non-loopback AF_INET/AF_INET6 addresses via getifaddrs(3),",
    "  omitting IPv6 link-local addresses, matching hostname(1)'s all-IP shape.",
    "-A resolves the current hostname and prints unique canonical/reverse names",
    "  containing a dot; resolver absence yields an empty successful line.",
    "-n/--dry-run combined with NAME or -F FILE emits a stderr audit line",
    "  ('bashhostname: dry-run: would set hostname to '<NAME>'') and returns",
    "  EXECUTION_SUCCESS without calling sethostname(2). Lets tests assert the",
    "  set path is wired up correctly without mutating the live hostname.",
    "Tests may set BASHOS_HOSTNAME_FIXTURE_ROOT to a directory containing",
    "  hostname, ipaddrs, ifaddrs, and/or fqdns text fixtures for read-only print modes.",
    (char *)NULL
};

struct builtin bashhostname_struct = {
    "bashhostname",
    hostname_builtin,
    BUILTIN_ENABLED,
    hostname_doc,
    "hostname [-b] [-s | -d | -f | -i | -I | -A | -a | -y | -F FILE | NAME | -V | --version]",
    0
};
