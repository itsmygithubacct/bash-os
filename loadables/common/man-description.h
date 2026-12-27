/* SPDX-License-Identifier: MIT */
/* Source and formatted NAME sections, shared by lexgrog and mandb. */
struct mlex_names {
    char *name[256], *description[256];
    int n, link, blocks, heading, unresolved;
    char *block[256];
    char filters[8];
};

static char *
mlex_strip (char *s)
{
    while (isspace ((unsigned char) *s)) s++;
    size_t n = strlen (s);
    while (n && isspace ((unsigned char) s[n - 1])) s[--n] = 0;
    return s;
}

static void
mlex_split (struct mlex_names *d, char *line)
{
    if (!line) return;
    char *sep = strstr (line, " -");
    if (!sep) return;
    *sep++ = 0;
    while (*sep == '-') sep++;
    if (!isspace ((unsigned char) *sep)) return;
    char *text = mlex_strip (sep);
    if (!*text) return;
    for (char *part; line && d->n < 256;) {
        part = mlex_strip (strsep (&line, ","));
        if (!*part || strpbrk (part, " \t") || strlen (part) > 1024) continue;
        d->name[d->n] = part;
        d->description[d->n++] = text;
    }
}

/* Remove font changes and overstriking, keeping punctuation significant
   to the name list. */
static void
mlex_line (struct rf_text *line, const char *s, int macro)
{
    int space = line->n != 0 && (line->s[line->n - 1] == '-' || strncmp (s, "\\f", 2));
    while (*s) {
        char c = *s++;
        if (c == '\b') {
            if (line->n) line->s[--line->n] = 0;
            continue;
        }
        if (c == '"' && macro) continue;
        if (c == '\\' && !*s) break;
        if (c == '\\' && *s) {
            c = *s++;
            if (c == '"') break;
            if (c == '&' || c == '%' || c == 'c' || c == '/') continue;
            if (c == '-' && !strncmp (s, "\\-", 2) && space && !strstr (line->s, " -")) {
                rf_puts (line, " - ");
                s += 2;
                space = 0;
            }
            if (c == 'f' && !strncmp (s, "\\*[", 3)) s += 3;
            else if (c == 'f' || c == 's') {
                if (*s == '[') { s += strcspn (s, "]"); if (*s) s++; }
                else if (*s == '(') s += strnlen (s, 3);
                else if (c == 's') s += strspn (s, "+-0123456789");
                else if (*s) s++;
                continue;
            }
            if (c == '*') {
                if (*s == '(' || *s == '[') c = *s++;
                else { if (*s) s++; continue; }
            }
            if (c == '(' || c == '[') {
                size_t n = c == '(' ? strnlen (s, 2) : strcspn (s, "]");
                int dash = n == 2 && (!strncmp (s, "en", 2) || !strncmp (s, "em", 2) ||
                                       !strncmp (s, "hy", 2) || !strncmp (s, "mi", 2));
                int apostrophe = n == 2 && !strncasecmp (s, "aq", 2);
                const char *quote = n == 2 && !strncmp (s, "lq", 2) ? "“" :
                                    n == 2 && !strncmp (s, "rq", 2) ? "”" : NULL;
                int cpp = n == 2 && !strncmp (s, "C+", 2);
                uint32_t glyph = 0;
                if (!dash && !apostrophe && !cpp && !quote && n && n < 16) {
                    char key[16];
                    memcpy (key, s, n);
                    key[n] = 0;
                    glyph = rf_named (key);
                }
                s += n;
                if (c == '[' && *s) s++;
                if (cpp || quote || glyph) {
                    if (space) rf_puts (line, " ");
                    if (glyph) rf_putc (line, glyph);
                    else rf_puts (line, cpp ? "C++" : quote);
                    space = 0;
                    continue;
                }
                if (!dash && !apostrophe) continue;
                c = dash ? '-' : 39;
            }
            if (c == '~') c = ' ';
            if (c == 'e') c = '\\';
        }
        if (isspace ((unsigned char) c)) { space = line->n != 0; continue; }
        if (space && c != ',') rf_puts (line, " ");
        space = 0;
        rf_put (line, &c, 1);
    }
}

/* NAME headings seen in the translated manual trees. */
static int
mlex_heading (char *title)
{
    static const char *const names[] = {
        "NAME", "Name", "NAAM", "BEZEICHNUNG", "NOME", "NOM", "NOMBRE",
        "NAMN", "NUME", "名前", "НАЗВА", "NAZWA", "名称", "이름", "НАЗИВ",
        "НАЗВАНИЕ", "NAVN", "AD", "NAMA", "IME", "ІМʼЯ", "İSİM", "名稱",
        "ИМЯ", "NÉV", "JMÉNO", "名 稱", "NIMI", NULL
    };
    size_t n = strlen (title);
    if (n >= 2 && *title == '"' && title[n - 1] == '"') {
        title[n - 1] = 0;
        title++;
    }
    for (int i = 0; names[i]; i++)
        if (!strcmp (title, names[i])) return 1;
    return 0;
}

static char *
mlex_parse (struct mlex_names *d, char *source, int cat)
{
    struct rf_text line = { 0 };
    int active = 0, lineno = 0, tbl = 0, eqn = 0, pic = 0, grap = 0, refer = 0;
    for (char *s; source && (s = strsep (&source, "\n"));) {
        if (line.n > 65536) break;
        lineno++;
        if (active > 0 && (!strncmp (s, ".TS", 3) || !strncmp (s, ".EQ", 3) ||
                           !strncmp (s, ".PS", 3))) {
            active = -1;
            continue;
        }
        if (!strncmp (s, ".TS", 3)) tbl = 1;
        if (!strncmp (s, ".EQ", 3)) eqn = 1;
        if (!strncmp (s, ".PS", 3)) pic = 1;
        if (!strncmp (s, ".G1", 3)) grap = 1;
        if (!strncmp (s, ".R1", 3) || !strncmp (s, ".[", 2)) refer = 1;
        if (active < 0) continue;
        if (cat) {
            char *p = s;
            for (char *q = s; *q; q++) {
                if (*q == '\b') { if (p > s) p--; }
                else *p++ = *q;
            }
            *p = 0;
            /* A blank line ends the description, even if the next
               nonblank line is a right-aligned footer. Require that
               following line so a truncated cat page still fails. */
            if (!active) {
                if (lineno > 1 && mlex_heading (mlex_strip (s))) active = 1;
            } else if (!s[strspn (s, " \t\r")]) {
                if (line.n) active = 2;
            } else if (active == 2) active = -1;
            else if (isspace ((unsigned char) *s)) mlex_line (&line, s, 0);
            else if (line.n) break;
            continue;
        }
        if (!strncasecmp (s, ".SH", 3) && isspace ((unsigned char) s[3])) {
            char *title = mlex_strip (s + 3);
            if (active) active = -1;
            else if (mlex_heading (title)) active = d->heading = 1;
            else if (!strncmp (title, "NAME", 4) || !strncmp (title, "Name", 4)) d->heading = 1;
            continue;
        }
        if (!active || !strncmp (s, ".\\\"", 3) || !strncmp (s, "'\\\"", 3)) continue;
        if ((!*s && line.n) || !strncmp (s, ".SS", 3) || !strcmp (s, ".sp")) { if (line.n) active = -1; continue; }
        if (*s == 39 && line.n) { active = -1; continue; }
        if (*s != '.') mlex_line (&line, s, 0);
        else if (!strcmp (s, ".br") || !strcmp (s, ".P") || !strcmp (s, ".PP") || !strcmp (s, ".LP")) {
            int before = d->n;
            mlex_split (d, line.s);
            if (d->n != before) d->block[d->blocks++] = line.s;
            else free (line.s);
            line = (struct rf_text) { 0 };
        } else {
            char *args = s + strcspn (s, " \t");
            if (*args) *args++ = 0;
            if (!strcmp (s, ".Dq")) {
                rf_puts (&line, " \"");
                rf_puts (&line, args);
                rf_puts (&line, "\"");
                continue;
            }
            if (!strcmp (s, ".Nd")) mlex_line (&line, "-", 0);
            else if (strcmp (s, ".Nm") && strcmp (s, ".Tn") && (!s[1] || strspn (s + 1, "BIR") != strlen (s + 1))) {
                if (line.n) active = -1;
                continue;
            }
            mlex_line (&line, args, strcmp (s, ".Nd") != 0);
        }
    }
    if (cat && active != -1) { free (line.s); return NULL; }
    /* mandb retains complete names even when the description is
       missing. lexgrog only emits records with a description. */
    const char *separator = line.s ? strstr (line.s, " -") : NULL;
    if (!d->n && d->heading && line.s && !strcmp (mi.me, "mandb") && (!separator || !separator[2])) {
        char *rest = line.s;
        while (rest && d->n < 256) {
            char *part = mlex_strip (strsep (&rest, ","));
            if (!*part || strpbrk (part, " \t") || strlen (part) > 1024) break;
            d->name[d->n] = part;
            d->description[d->n++] = "";
        }
    } else mlex_split (d, line.s);
    snprintf (d->filters, sizeof d->filters, "%s%s%s%s%s", tbl ? "t" : "", eqn ? "e" : "",
              pic ? "p" : "", grap ? "g" : "", refer ? "r" : "");
    if (!*d->filters) strcpy (d->filters, "-");
    return line.s;
}

static const char *
mlex_extension (const char *path)
{
    const char *dot = strrchr (path, '.');
    if (dot && (!strcmp (dot, ".gz") || !strcmp (dot, ".xz") || !strcmp (dot, ".bz2") ||
                !strcmp (dot, ".lzma") || !strcmp (dot, ".zst") || !strcmp (dot, ".Z"))) return dot;
    return path + strlen (path);
}

/* Small command selections may contain only zlib. Use the other codecs
   when linked by the compression builtins in the selected profile. */
#if __has_include(<bzlib.h>)
#include <bzlib.h>
#pragma weak BZ2_bzDecompressInit
#pragma weak BZ2_bzDecompress
#pragma weak BZ2_bzDecompressEnd
#endif
#if __has_include(<lzma.h>)
#include <lzma.h>
#pragma weak lzma_stream_decoder
#pragma weak lzma_alone_decoder
#pragma weak lzma_code
#pragma weak lzma_end
#endif
#if __has_include(<zstd.h>)
#include <zstd.h>
#pragma weak ZSTD_decompress
#pragma weak ZSTD_isError
#endif

static struct rf_text
mlex_input (const char *path)
{
    struct rf_text t = bm_read (path, strcmp (path, "-") ? 2 : 0);
    if (!t.s) return t;
    int bz = t.n >= 3 && !memcmp (t.s, "BZh", 3);
    int xz = t.n >= 6 && !memcmp (t.s, "\3757zXZ\0", 6);
    int alone = t.n >= 13 && !strcmp (mlex_extension (path), ".lzma");
    int zstd = t.n >= 4 && !memcmp (t.s, "(\265/\375", 4);
    if (!bz && !xz && !alone && !zstd) return t;
    struct rf_text out = { 0 };
    int ok = 0;
    char buf[16384];
#if __has_include(<bzlib.h>)
    if (bz && BZ2_bzDecompressInit && BZ2_bzDecompress && BZ2_bzDecompressEnd) {
        bz_stream z = { 0 };
        z.next_in = t.s;
        z.avail_in = t.n;
        if (BZ2_bzDecompressInit (&z, 0, 0) == BZ_OK) {
            while (out.n < BM_MOST) {
                z.next_out = buf;
                z.avail_out = sizeof buf;
                int rc = BZ2_bzDecompress (&z);
                rf_put (&out, buf, sizeof buf - z.avail_out);
                ok = rc == BZ_STREAM_END;
                if (rc != BZ_OK || z.avail_out == sizeof buf) break;
            }
            BZ2_bzDecompressEnd (&z);
        }
    }
#endif
#if __has_include(<lzma.h>)
    if ((xz || alone) && lzma_code && lzma_end &&
        (xz ? lzma_stream_decoder != NULL : lzma_alone_decoder != NULL)) {
        lzma_stream z = LZMA_STREAM_INIT;
        z.next_in = (const uint8_t *) t.s;
        z.avail_in = t.n;
        lzma_ret rc = xz ? lzma_stream_decoder (&z, BM_MOST, LZMA_CONCATENATED) :
                           lzma_alone_decoder (&z, BM_MOST);
        while (rc == LZMA_OK && out.n < BM_MOST) {
            z.next_out = (uint8_t *) buf;
            z.avail_out = sizeof buf;
            rc = lzma_code (&z, LZMA_FINISH);
            rf_put (&out, buf, sizeof buf - z.avail_out);
        }
        ok = rc == LZMA_STREAM_END;
        lzma_end (&z);
    }
#endif
#if __has_include(<zstd.h>)
    if (zstd && ZSTD_decompress && ZSTD_isError) {
        for (size_t n = 65536; n <= BM_MOST; n *= 2) {
            out.s = xrealloc (out.s, n + 1);
            size_t bytes = ZSTD_decompress (out.s, n, t.s, t.n);
            if (!ZSTD_isError (bytes)) {
                out.s[out.n = bytes] = 0;
                ok = 1;
                break;
            }
        }
    }
#endif
    free (t.s);
    if (ok) return out;
    free (out.s);
    errno = EINVAL;
    return (struct rf_text) { 0 };
}

/* An explicit first-line coding cookie overrides the directory default. */
static const char *
mlex_encoding (struct rf_text *t, char **cookie, size_t *length)
{
    const char *fallback = "ISO-8859-1";
    char *p = strstr (t->s, "coding:");
    if (p && p < t->s + strcspn (t->s, "\n") && (*t->s == '.' || *t->s == '\'')) {
        p += 7;
        p += strspn (p, " \t");
        size_t n = strspn (p, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.");
        if (n && n < 128) {
            *cookie = p;
            *length = n;
            fallback = mi_copy (p, n);
        }
    }
    if (mm.recode && !strcasecmp (fallback, mm.encoding)) return fallback;
    return rf_is_utf8 (t->s, t->n) ? "UTF-8" : fallback;
}

static struct rf_text
mlex_convert (struct rf_text t, const char *from, const char *to)
{
    if (!strcasecmp (from, to)) return t;
    iconv_t conv = iconv_open (to, from);
    struct rf_text out = { 0 };
    rf_put (&out, "", 0);
    if (conv == (iconv_t) -1) {
        if (mm.recode)
            for (int i = 0; i < 2; i++)
                fprintf (stderr, "man-recode: iconv_open (\"%s//IGNORE\", \"%s\"): %s\n", to, "UTF-8", strerror (errno));
    } else {
        char *src = t.s;
        size_t left = t.n;
        while (left && out.n < BM_MOST * 4u) {
            char buf[8192], *dst = buf;
            size_t room = sizeof buf;
            if (iconv (conv, &src, &left, &dst, &room) == (size_t) -1 && errno != E2BIG) {
                if (!left) break;
                src++; left--;
            }
            rf_put (&out, buf, dst - buf);
        }
        iconv_close (conv);
    }
    free (t.s);
    return out;
}

static char *
mlex_read (struct mlex_names *d, const char *path, int cat)
{
    char next[PATH_MAX];
    struct rf_text t;
    const char *current = path;
    for (int depth = 0; ; depth++) {
        if (depth == 12) {
            d->unresolved = 1;
            if (!mm.quiet || mm.test) fprintf (stderr, "%s: %s is self referencing\n", mi.me, path);
            return NULL;
        }
        t = mlex_input (current);
        if (!t.s) {
            int error = errno;
            if (!depth && error != EINVAL && (!mm.quiet || mm.test)) {
                fflush (stdout);
                fprintf (stderr, "%s: can't open %s: %s\n", mi.me, path, strerror (error));
            }
            return NULL;
        }
        if (cat || strncmp (t.s, ".so ", 4)) break;
        char *name = mlex_strip (t.s + 4);
        name[strcspn (name, " \t\n")] = 0;
        d->link = 1;
        bm.page = current;
        char target[PATH_MAX];
        int found = bm_include_path (name, target, sizeof target);
        if (!found) d->unresolved = 1;
        if (!found && (!mm.quiet || mm.test)) fprintf (stderr, "%s: can't resolve %s\n", mi.me, name);
        free (t.s);
        if (!found) return NULL;
        strcpy (next, target);
        current = next;
    }
    char *cookie = NULL;
    size_t n = 0;
    const char *encoding = mlex_encoding (&t, &cookie, &n);
    if (mm.debug) fprintf (stderr, "trying encoding %s -> UTF-8//IGNORE\n", encoding);
    t = mlex_convert (t, encoding, "UTF-8");
    char *storage = mlex_parse (d, t.s, cat);
    free (t.s);
    return storage;
}

static int
mlex_lex (int argc, char **argv)
{
    int status = 0;
    if (mm.debug)
        fprintf (stderr, "ruid=%u, euid=%u\nrgid=%u, egid=%u\n",
                 (unsigned) getuid (), (unsigned) geteuid (), (unsigned) getgid (), (unsigned) getegid ());
    const char *code = mm.encoding ? mm.encoding : nl_langinfo (CODESET);
    mi.utf8 = !strcasecmp (code, "UTF-8");
    mi.convert = iconv_open (code, "UTF-8");
    for (int i = 0; i < argc; i++) {
        struct mlex_names d = { 0 };
        char *storage = mlex_read (&d, argv[i], mm.cat);
        if (!d.n) {
            printf ("%s: parse failed\n", argv[i]);
            status = 2;
        }
        for (int j = 0; j < d.n; j++) {
            if (mm.debug) fprintf (stderr, "record = '%s - %s'\n", d.name[j], d.description[j]);
            fputs (argv[i], stdout);
            if (mm.filters) printf (" (%s)", d.filters);
            if (!mm.filters || mm.whatis) {
                fputs (": \"", stdout);
                mi_print (d.name[j], strlen (d.name[j]));
                fputs (" - ", stdout);
                mi_print (d.description[j], strlen (d.description[j]));
                putchar ('"');
            }
            putchar ('\n');
        }
        free (storage);
        for (int j = 0; j < d.blocks; j++) free (d.block[j]);
    }
    return status;
}
