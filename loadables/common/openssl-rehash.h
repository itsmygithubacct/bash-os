/* SPDX-License-Identifier: MIT */
/* The commands rehash and info of the openssl builtin. rehash gives the
   certificates and revocation lists of a folder the links by which they are
   found: HASH.0 and HASH.r0. */
#ifndef OPENSSL_REHASH_H
#define OPENSSL_REHASH_H

enum { OH_COMPAT = 10, OH_OLD, OH_KEEP, OH_VERBOSE, OH_SHORT, OH_BUCKETS = 257 };

static const struct os_option oh_options[] = {
    { "h", OH_SHORT, 0, NULL }, { "compat", OH_COMPAT, 0, "Links with the new and with the old hash" },
    { "old", OH_OLD, 0, "Links with the old hash" }, { "n", OH_KEEP, 0, "Leave links that are not needed" },
    { "v", OH_VERBOSE, 0, "Tell what is done" }, { NULL, 0, 0, NULL }
};

/* A file for one link, or a link that was there already: then SUM is not
   known. */
struct oh_entry { unsigned long hash; int is_list, number, needed, group; uint8_t sum[20]; char *file; };
struct oh_folder { struct oh_entry *e; int n, groups, keep, verbose, bad; const char *name, *slash; };

/* The group of entries with the same hash and kind, or a new one. */
static int
oh_group (struct oh_folder *d, unsigned long hash, int is_list)
{
    for (int i = 0; i < d->n; i++)
        if (d->e[i].hash == hash && d->e[i].is_list == is_list)
            return d->e[i].group;
    return d->groups++;
}

static struct oh_entry *
oh_new (struct oh_folder *d, unsigned long hash, int is_list, const char *file)
{
    int group = oh_group (d, hash, is_list);
    d->e = xrealloc (d->e, (d->n + 1) * sizeof *d->e);
    struct oh_entry *e = &d->e[d->n++];
    *e = (struct oh_entry) { .hash = hash, .is_list = is_list, .number = -1, .group = group, .file = savestring (file) };
    return e;
}

/* Add a file, or with a NUMBER a link to one. */
static void
oh_add (struct oh_folder *d, unsigned long hash, int is_list, const char *file, const uint8_t *sum, int number)
{
    struct oh_entry *old = NULL;
    for (int i = 0; i < d->n; i++) {
        struct oh_entry *e = &d->e[i];
        if (e->hash != hash || e->is_list != is_list)
            continue;
        if (sum && e->needed && !memcmp (e->sum, sum, sizeof e->sum)) {
            fprintf (stderr, "%s: warning: skipping duplicate %s in %s\n", os_prog, is_list ? "CRL" : "certificate", file);
            return;
        }
        if (!strcmp (e->file, file) && !old)
            old = e;
    }
    if (!old)
        old = oh_new (d, hash, is_list, file);
    if (old->number < 0)
        old->number = number;
    if (sum) {
        old->needed = 1;
        memcpy (old->sum, sum, sizeof old->sum);
    }
}

/* Is NAME such a link? */
static int
oh_link_name (const char *name, unsigned long *hash, int *is_list, int *number)
{
    if (strspn (name, "0123456789abcdefABCDEF") != 8 || name[8] != '.')
        return 0;
    *hash = strtoul (name, NULL, 16);
    name += 9;
    *is_list = *name == 'r' || *name == 'R';
    name += *is_list;
    size_t n = strlen (name);
    if (!n || n > 6 || strspn (name, "0123456789") != n)
        return 0;
    *number = atoi (name);
    return 1;
}

static int
oh_compare (const void *a, const void *b)
{
    return strcmp (*(char *const *) a, *(char *const *) b);
}

static void
oh_read_file (struct oh_folder *d, const char *path, const char *name, int hashes)
{
    struct ok_buf all = { 0 };
    struct ox_cert cert;
    struct ol_crl list;
    int have_cert = 0, have_list = 0, count = 0, seen = 0;
    FILE *f = fopen (path, "rb");
    if (!f) {
        fprintf (stderr, "%s: error: skipping %s, cannot open file\n", os_prog, name);
        d->bad++;
        return;
    }
    int failed = ok_read_all (f, &all) < 0, damaged = 0;
    fclose (f);
    const char *at = (char *) all.p, *end = at + all.n;
    struct ok_block block;
    int found;
    /* A key belongs to the certificate or list next to it. */
    while (!failed && all.n && (found = ok_next_pem (&at, end, &block)) != 0) {
        size_t n = strlen (block.label);
        damaged |= found < 0;
        int kind = found < 0 ? 0 : ox_is_cert_label (block.label) ? 1 : !strcmp (block.label, "X509 CRL") ? 2
                   : n >= 11 && !strcmp (block.label + n - 11, "PRIVATE KEY") ? 4 : 0;
        if (kind) {
            if (!count || seen & kind) {
                count++;
                seen = 0;
            }
            seen |= kind;
            if (kind == 1 && !have_cert) {
                have_cert = !ox_cert_parse (&cert, block.der.p, block.der.n, 1);
                damaged |= !have_cert;
            } else if (kind == 2 && !have_list) {
                have_list = !ol_parse (&list, block.der.p, block.der.n);
                damaged |= !have_list;
            }
        }
        ok_free (&block.der);
    }
    if (damaged)
        ;                               /* nothing is said, as in OpenSSL */
    else if (failed || count != 1)
        fprintf (stderr, "%s: warning: skipping %s, it does not contain exactly one certificate or CRL\n", os_prog, name);
    else if (have_cert || have_list) {
        uint8_t sum[64];
        struct ok_der whole = have_cert ? (struct ok_der) { cert.der.p, cert.der.n } : (struct ok_der) { list.der.p, list.der.n };
        ox_digest ("sha1", whole, sum);
        for (int old = 0; old < 2; old++)
            if (hashes & 1 << old)
                oh_add (d, have_cert ? ox_name_hash (cert.subject, cert.subject_all, old) : ox_name_hash (list.issuer, list.issuer_all, old),
                        !have_cert, name, sum, -1);
    }
    else
        d->bad++;                       /* only a key */
    if (have_cert)
        ox_free (&cert);
    if (have_list)
        ol_free (&list);
    ok_free (&all);
}

static void
oh_write_group (struct oh_folder *d, int dir, int group)
{
    int needed = 0;
    char name[40];
    for (int i = 0; i < d->n; i++)
        needed += d->e[i].group == group && d->e[i].needed;
    /* A link whose number is small enough stays, also one that leads nowhere;
       the others get the numbers that are free. */
    char *used = xmalloc (d->n + 1);
    memset (used, 0, d->n + 1);
    for (int i = 0; i < d->n; i++)
        if (d->e[i].group == group && d->e[i].number >= 0 && d->e[i].number < needed)
            used[d->e[i].number] = 1;
    for (int i = 0, next = 0; i < d->n; i++) {
        struct oh_entry *e = &d->e[i];
        if (e->group != group)
            continue;
        const char *form = e->is_list ? "%08lx.r%d" : "%08lx.%d";
        int stays = e->number >= 0 && e->number < needed;
        if (stays || e->needed) {
            int number = e->number;
            if (!stays) {
                while (used[next])
                    next++;
                used[number = next] = 1;
            }
            snprintf (name, sizeof name, form, e->hash, number);
            if (d->verbose)
                fprintf (os_out, "link %s -> %s\n", e->file, name);
            if (stays)
                continue;
            if (unlinkat (dir, name, 0) < 0 && errno != ENOENT) {
                fprintf (stderr, "%s: Can't unlink %s%s%s, %s\n", os_prog, d->name, d->slash, name, strerror (errno));
                d->bad++;
            }
            if (symlinkat (e->file, dir, name) < 0) {
                fprintf (stderr, "%s: Can't symlink %s, %s\n", os_prog, e->file, strerror (errno));
                d->bad++;
            }
            continue;                   /* a link it had with a higher number stays */
        }
        if (d->keep || e->number < 0 || (e->number <= d->n && used[e->number]))
            continue;
        snprintf (name, sizeof name, form, e->hash, e->number);
        if (d->verbose)
            fprintf (os_out, "unlink %s\n", name);
        if (unlinkat (dir, name, 0) < 0 && errno != ENOENT) {
            fprintf (stderr, "%s: Can't unlink %s%s%s, %s\n", os_prog, d->name, d->slash, name, strerror (errno));
            d->bad++;
        }
    }
    free (used);
}

/* Returns how many files or folders had something wrong. */
static int
oh_folder (const char *name, int hashes, int keep, int verbose)
{
    size_t end = strlen (name);
    struct oh_folder d = { .keep = keep, .verbose = verbose, .name = name, .slash = end && name[end - 1] == '/' ? "" : "/" };
    char **names = NULL;
    int n = 0;
    if (access (name, W_OK)) {
        fprintf (stderr, "Skipping %s, can't write\n", name);
        return 1;
    }
    if (verbose)
        fprintf (os_out, "Doing %s\n", name);
    DIR *dir = opendir (name);
    if (!dir)
        return 0;                       /* nothing is said, as in OpenSSL */
    for (struct dirent *e; (e = readdir (dir));) {
        names = xrealloc (names, (n + 1) * sizeof *names);
        names[n++] = savestring (e->d_name);
    }
    if (n)
        qsort (names, n, sizeof *names, oh_compare);
    for (int i = 0; i < n; i++) {
        struct stat st;
        unsigned long hash;
        int is_list, number;
        if (!fstatat (dirfd (dir), names[i], &st, AT_SYMLINK_NOFOLLOW) && S_ISLNK (st.st_mode) &&
            oh_link_name (names[i], &hash, &is_list, &number)) {
            char target[PATH_MAX];
            ssize_t size = readlinkat (dirfd (dir), names[i], target, sizeof target - 1);
            if (size >= 0) {
                target[size] = '\0';
                oh_add (&d, hash, is_list, target, NULL, number);
            }
            free (names[i]);
            continue;
        }
        static const char *const kinds[] = { "pem", "crt", "cer", "crl" };
        const char *dot = strrchr (names[i], '.');
        int wanted = 0;
        for (int j = 0; j < 4 && dot; j++)
            wanted |= !strcasecmp (dot + 1, kinds[j]);
        if (wanted) {
            char *path = xmalloc (end + strlen (names[i]) + 2);
            sprintf (path, "%s%s%s", name, d.slash, names[i]);
            oh_read_file (&d, path, names[i], hashes);
            free (path);
        }
        free (names[i]);
    }
    free (names);
    /* In the order of OpenSSL, whose table has so many places. */
    for (int place = 0; place < OH_BUCKETS; place++)
        for (int group = d.groups - 1; group >= 0; group--)
            for (int i = 0; i < d.n; i++)
                if (d.e[i].group == group) {
                    if ((int) ((d.e[i].hash + d.e[i].is_list) % OH_BUCKETS) == place)
                        oh_write_group (&d, dirfd (dir), group);
                    break;
                }
    closedir (dir);
    for (int i = 0; i < d.n; i++)
        free (d.e[i].file);
    free (d.e);
    return d.bad;
}

static int
os_rehash (void)
{
    int option, hashes = 1, keep = 0, verbose = 0, bad = 0;
    while ((option = os_next (oh_options, 0)) != OS_END)
        switch (option) {
        case OS_WRONG: return 0;         /* as in OpenSSL */
        case OS_HELP:
        case OH_SHORT: return os_help (oh_options, "[folder...]", "Make the links by which certificates in a folder are found.");
        case OH_COMPAT: hashes = 3; break;
        case OH_OLD: hashes = 2; break;
        case OH_KEEP: keep = 1; break;
        case OH_VERBOSE: verbose = 1; break;
        default: break;
        }
    os_out = stdout;
    if (os_opt.at < os_opt.argc)
        while (os_opt.at < os_opt.argc)
            bad += oh_folder (os_opt.argv[os_opt.at++], hashes, keep, verbose);
    else {
        const char *given = getenv ("SSL_CERT_DIR");
        char *all = savestring (given ? given : "/usr/lib/ssl/certs"), *rest = all, *one;
        while ((one = strsep (&rest, ":")))
            if (*one)
                bad += oh_folder (one, hashes, keep, verbose);
        free (all);
    }
    return bad > 255 ? 255 : bad;
}

static const struct os_option oh_info_options[] = {
    { "configdir", 10, 0, "Folder of the settings" }, { "modulesdir", 11, 0, "Folder of modules, of which there are none" },
    { "dsoext", 12, 0, "End of the names of modules" }, { "dirnamesep", 13, 0, "What stands between a folder and a file" },
    { "listsep", 14, 0, "What stands between the parts of a list" }, { "seeds", 15, 0, "Where random numbers come from" },
    { "cpusettings", 16, 0, "Settings for the processor" }, { "windowscontext", 17, 0, NULL }, { "enginesdir", 18, 0, NULL }, { NULL, 0, 0, NULL }
};

static int
os_info (void)
{
    static const char *const texts[] = { "/usr/lib/ssl", OS_LIBRARIES "/ossl-modules", ".so", "/", ":", "os-specific", "N/A", "Undefined", OS_LIBRARIES "/engines-3" };
    int option, which = 0;
    while ((option = os_next (oh_info_options, 0)) != OS_END)
        switch (option) {
        case OS_WRONG: return 1;
        case OS_HELP: return os_help (oh_info_options, "", "Show one setting of this program.");
        default:
            if (which) {
                fprintf (stderr, "%s: Only one item allowed\n", os_prog);
                return os_usage ();
            }
            which = option;
        }
    if (os_no_extra ())
        return 1;
    if (!which) {
        fprintf (stderr, "%s: No items chosen\n", os_prog);
        return os_usage ();
    }
    puts (texts[which - 10]);
    return 0;
}

#endif
