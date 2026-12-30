/* SPDX-License-Identifier: MIT */
/* Batch files for protocol 30 and later. Save just sender data, without
   multiplex headers or the filter exchange. */
#ifndef BASHOS_RSYNC_BATCH_H
#define BASHOS_RSYNC_BATCH_H

static void
rs_record (const void *p, size_t n)
{
    if (fwrite (p, 1, n, rs_batch) != n) {
        rs_msg (M_ERROR, "rsync: batch write failed: %s\n", strerror (errno));
        rs_exit (RX_FILEIO, "batch.c(271)");
    }
}

static void
rs_batch_quote (FILE *fp, const char *arg)
{
    fputc ('\'', fp);
    for (; *arg; arg++)
        if (*arg == '\'')
            fputs ("'\\''", fp);
        else
            fputc (*arg, fp);
    fputc ('\'', fp);
}

static int
rs_batch_fd (const char *path, int mode)
{
    int fd = mode ? open (path, O_CREAT | O_WRONLY | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, mode)
                  : !strcmp (path, "-") ? dup (0) : open (path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        int e = errno;
        rs_msg (M_ERROR, "rsync: [%s] Batch file \"%s\" open error: %s (%d)\n",
                rs_whoami (), rs_full (path), strerror (e), e);
        if (mode == 0700)
            rs_exit (RX_FILESELECT, "batch.c(257)");
        rs_exit (RX_FILEIO, "batch.c(271)");
    }
    return fd;
}

/* Preserve the user's option order. Quote each value separately, including
   the default destination, which the script's first argument overrides. */
static void
rs_batch_open (const char *dest)
{
    char *script = rs_fmt ("%s.sh", o.write_batch);
    FILE *fp = fdopen (rs_batch_fd (script, 0700), "w");
    if (!fp)
        rs_exit (RX_FILEIO, "batch.c(257)");
    fputs ("'rsync'", fp);
    rs_buf rules = { 0 };
    if (rs_filter_words.n)
        for (const rs_rule *rule = rs_filters.first; rule; rule = rule->next) {
            rs_buf line = rs_rule_text (rule);
            /* A newline in a pattern must never end a here document. */
            if (o.from0 || strchr (line.d, '\n')) {
                fputs (" --filter=", fp);
                rs_batch_quote (fp, line.d);
            } else {
                rs_adds (&rules, line.d);
                rs_adds (&rules, "\n");
            }
            free (line.d);
        }
    if (rules.n)
        fputs (" --filter='._-'", fp);
    int named = 0;
    for (int i = 0; i < o.batch_args.n; i++) {
        const char *arg = o.batch_args.v[i];
        if (!arg) {
            if (!named++) {
                fputs (" --read-batch=", fp);
                rs_batch_quote (fp, o.write_batch);
            }
            continue;
        }
        const char *eq = strchr (arg, '=');
        size_t n = eq ? (size_t) (eq - arg) : strlen (arg);
        fputc (' ', fp);
        if (eq && !strncmp (arg, "--", 2) && strspn (arg, "-abcdefghijklmnopqrstuvwxyz0123456789") == n) {
            fwrite (arg, 1, n + 1, fp);
            arg = eq + 1;
        }
        rs_batch_quote (fp, arg);
    }
    fputs (" ${1:-", fp);
    rs_batch_quote (fp, dest);
    if (rules.n) {
        fputs ("} <<'#E#'\n", fp);
        fwrite (rules.d, 1, rules.n, fp);
        fputs ("#E#\n", fp);
        free (rules.d);
    } else
        fputs ("}\n", fp);
    if (ferror (fp) || fclose (fp))
        rs_exit (RX_FILEIO, "batch.c(257)");
    rs_batch = fdopen (rs_batch_fd (o.write_batch, 0600), "wb");
    if (!rs_batch)
        rs_exit (RX_FILEIO, "batch.c(271)");
}

/* Bitmap in the first little-endian word. Permissions and timestamps
   are replay choices, whereas these options affect the stream layout. */
static int *const rs_batch_bits[] = {
    &o.recurse, &o.owner, &o.group, &o.links, &o.devices, &o.hard_links,
    &o.checksum, &o.dirs, &o.compress, NULL, &o.acls, &o.xattrs, &o.inplace
};

static void
rs_batch_header (unsigned flags)
{
    unsigned char b[20];
    unsigned bits = (o.recurse ? 128 : 0) | (o.iconv ? 512 : 0);
    for (size_t i = 0; i < sizeof rs_batch_bits / sizeof *rs_batch_bits; i++)
        if (rs_batch_bits[i] && *rs_batch_bits[i])
            bits |= 1u << i;
    bits |= o.append == 2 ? 0x4000 : o.append ? 0x2000 : 0;
    bos_put_le32 (b, bits);
    bos_put_le32 (b + 4, (uint32_t) rs_proto);
    size_t n = 8 + rs_var_put (b + 8, flags, 1, 4);
    bos_put_le32 (b + n, rs_seed);
    rs_record (b, n + 4);
}

static void
rs_batch_read (void)
{
    static const char *const names[] = {
        "recurse (-r)", "owner (-o)", "group (-g)", "links (-l)", "devices",
        "hard-links (-H)", "checksum (-c)", "dirs (-d)", "compress (-z)", NULL,
        "acls (-A)", "xattrs (-X)", "inplace"
    };
    io.in = rs_batch_fd (o.read_batch, 0);
    unsigned bits = rs_r32 ();
    rs_proto = (int) rs_r32 ();
    if (rs_proto < RS_PROTOCOL_MIN || rs_proto > RS_PROTOCOL || (o.protocol && o.protocol < rs_proto))
        rs_exit (RX_PROTOCOL, "compat.c(625)");
    if (!!(bits & 512) != !!o.iconv) {
        rs_msg (M_ERROR, "%s specify the --iconv option to use this batch file.\n", o.iconv ? "Do not" : "Please");
        rs_exit (RX_SYNTAX, "batch.c(141)");
    }
    int pieces = o.recurse && o.inc_recurse && !o.prune && !o.delay_updates
                 && o.del != DEL_BEFORE && o.del != DEL_AFTER;
    if (o.recurse)
        o.dirs = 1;
    for (size_t i = 0; i < sizeof rs_batch_bits / sizeof *rs_batch_bits; i++) {
        int v = (bits >> i) & 1;
        if (rs_batch_bits[i] && !!*rs_batch_bits[i] != v) {
            if (o.verbose)
                rs_msg (M_INFO, "%s the --%s option to match the batchfile.\n", v ? "Setting" : "Clearing", names[i]);
            *rs_batch_bits[i] = v;
        }
    }
    int append = bits & 0x4000 ? 2 : bits & 0x2000 ? 1 : 0;
    if (o.verbose && append != o.append)
        rs_msg (M_INFO, "%s the --append%s option to match the batchfile.\n",
                append ? "Setting" : "Clearing", (append ? append : o.append) == 2 ? "-verify" : "");
    o.append = append;
    if (o.inplace && o.partial_dir)
        rs_usage_error ("--inplace cannot be used with --partial-dir");
    unsigned flags = rs_rvar ();
    rs_set_flags (flags);
    if (rs_inc && !pieces) {
        rs_msg (M_ERROR, "Incompatible options specified for inc-recursive batch file.\n");
        rs_exit (RX_SYNTAX, "compat.c(785)");
    }
    rs_text_inc = rs_inc;
    rs_seed = rs_r32 ();
    o.sum_file = o.sum_flist = CS_MD5;
    rs_zip = o.compress ? ZC_ZLIB : ZC_NONE;
    o.remove_source = 0;
}

#endif
