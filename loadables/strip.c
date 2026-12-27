/* SPDX-License-Identifier: MIT */
/* strip, from the binutils 2.44 manual and experiments with Debian ELF files. */
#include <config.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "run-apart.h"
#include "strip-elf.h"
#include <fnmatch.h>
#include <time.h>

enum { ALL = 's', DEBUG_ONLY = 'g', DWO = BOS_OPT_FIRST, UNNEEDED, DEBUG_FILE,
       KEEP_FILE, KEEP_SEC_SYM, KEEP_SEC, NO_RELOC, BARE, NO_MERGE, INFO };
static const struct bos_longopt st_options[] = {
    {"format",1,'F'}, {"input-format",1,'I'}, {"output-file",1,'o'}, {"output-format",1,'O'},
    {"input-target",1,'I'}, {"output-target",1,'O'}, {"target",1,'F'},
    {"preserve-dates",0,'p'}, {"enable-deterministic-archives",0,'D'},
    {"disable-deterministic-archives",0,'U'}, {"remove-section",1,'R'},
    {"remove-relocations",1,NO_RELOC}, {"strip-section-headers",0,BARE},
    {"strip-all",0,ALL}, {"strip-debug",0,DEBUG_ONLY}, {"strip-dwo",0,DWO},
    {"only-keep-debug",0,DEBUG_FILE},
    {"merge-notes",0,'M'}, {"no-merge-notes",0,NO_MERGE},
    {"strip-symbol",1,'N'}, {"strip-unneeded",0,UNNEEDED},
    {"keep-section-symbols",0,KEEP_SEC_SYM}, {"keep-file-symbols",0,KEEP_FILE},
    {"keep-section",1,KEEP_SEC}, {"keep-symbol",1,'K'},
    {"wildcard",0,'w'}, {"discard-all",0,'x'}, {"discard-locals",0,'X'},
    {"verbose",0,'v'}, {"version",0,'V'}, {"help",0,'h'}, {"info",0,INFO}, {NULL,0,0}
};
struct st_rule { int kind; const char *name; };
static struct {
    int mode, discard, files, sections, bare, wild, dates, verbose, nondeterministic;
    const char *input, *output, *dest;
    struct st_rule *rules;
    int nr;
} st;

static int
st_match (int kind, const char *name)
{
    int glob = st.wild || (kind != 'N' && kind != 'K'), yes = 0;
    for (int i = 0; i < st.nr; i++) {
        if (st.rules[i].kind != kind) continue;
        const char *pat = st.rules[i].name;
        if (!glob) {
            if (!strcmp (pat, name)) return 1;
        } else if (!fnmatch (pat + (*pat == '!'), name, 0)) {
            if (*pat == '!') return 0;
            yes = 1;
        }
    }
    return yes;
}

static int
st_debug (const char *s)
{
    return !strncmp (s, ".debug", 6) || !strncmp (s, ".zdebug", 7) ||
           !strncmp (s, ".stab", 5) || !strncmp (s, ".gnu.linkonce.wi.", 17) ||
           !strcmp (s, ".gdb_index") || !strcmp (s, ".line");
}

static void
st_select (struct ew_object *e)
{
    struct er_file *f = &e->f;
    for (unsigned i = 1; i < f->count; i++) {
        struct er_section *s = f->sections+i;
        struct ew_part *p = e->part+i;
        if (i == e->names || i == e->sym || i == e->str || p->reloc) continue;
        const char *name = s->name;
        size_t len = strlen (name);
        if (st.mode == ALL || st.mode == DEBUG_ONLY || st.mode == UNNEEDED || st.discard == 'x')
            p->drop = st_debug (name);
        if (st.mode == DWO && len >= 4 && !strcmp (name+len-4, ".dwo")) p->drop = 1;
        if (st_match ('R', name)) p->drop = 1;
        if (st_match (KEEP_SEC, name)) p->drop = 0;
        if (st.mode == DEBUG_FILE && (s->flags & SHF_ALLOC) && s->type != SHT_NOTE)
            p->nobits = 1;
        if (s->type == SHT_GROUP && st.mode == ALL) p->drop = 1;
        if (st.mode == ALL) s->flags &= ~(uint64_t)SHF_GROUP;
    }
    for (unsigned i = 1; i < f->count; i++) {
        struct er_section *s = f->sections+i;
        if (e->part[i].reloc)
            e->part[i].drop = e->part[s->info].drop || st_match ('R', s->name) || st_match (NO_RELOC, f->sections[s->info].name);
    }
}

/* Record dependencies first. In strip-all mode a relocation survives
   only when the symbol it names was explicitly retained. */
struct st_symbol { unsigned index, needed; };
static int
st_relocs (struct ew_object *e, struct st_symbol *map, size_t count, int emit)
{
    struct er_file *f = &e->f;
    unsigned w = e->w, shift = w == 8 ? 32 : 8;
    for (unsigned i = 1; i < f->count; i++) {
        struct er_section *s = f->sections+i;
        struct ew_part *p = e->part+i;
        if (p->drop) continue;
        if (s->type == SHT_GROUP) {
            if (s->flags & SHF_INFO_LINK) return 0;
            if (s->info >= count || s->size < 4 || s->size % 4) return 0;
            if (!emit) map[s->info].needed = 1;
            else {
                s->info = map[s->info].index;
                if (!ew_append (&p->bytes, f->data+s->offset, 4)) return 0;
                for (size_t j = 4; j < s->size; j += 4) {
                    uint64_t k = er_number (f, s->offset+j, 4);
                    if (k >= f->count) return 0;
                    if (e->part[k].drop) continue;
                    if (!ew_grow (&p->bytes, p->bytes.len+4)) return 0;
                    ew_put (e, p->bytes.p+p->bytes.len-4, e->part[k].index, 4);
                }
            }
        }
        if (!p->reloc || s->link != e->sym) continue;
        unsigned step = (s->type == SHT_RELA ? 3 : 2)*w;
        if (s->size % step) return 0;
        for (size_t j = 0; j < s->size; j += step) {
            uint64_t info = er_number (f, s->offset+j+w, w);
            unsigned k = info >> shift;
            if (k >= count) return 0;
            if (!emit) map[k].needed = 1;
            else if (map[k].index || (!k && st.mode != ALL)) {
                size_t at = p->bytes.len;
                if (!ew_append (&p->bytes, f->data+s->offset+j, step)) return 0;
                ew_put (e, p->bytes.p+at+w, ((uint64_t)map[k].index << shift) |
                        (info & ((1ULL << shift)-1)), w);
            }
        }
        if (emit && !p->bytes.len) p->drop = 1;
    }
    return 1;
}

static int
st_symbols (struct ew_object *e, const char *dest)
{
    struct er_file *f = &e->f;
    if (!e->sym) return 1;
    struct er_section *s = f->sections + e->sym;
    size_t step = 8+2*e->w, n = s->size / step;
    unsigned sh = f->wide ? 6 : 14, used = 1, local = 1;
    if (!n || n > EW_LIMIT/64 || s->size % step) return 0;
    struct st_symbol *map = calloc (n, sizeof *map);
    struct ew_name *names = calloc (n, sizeof *names);
    struct ew_buf *b = &e->part[e->sym].bytes;
    int ok = 0;
    if (!map || !names || !st_relocs (e, map, n, 0) || !ew_grow (b, step)) goto done;
    names[0].s = "";
    for (unsigned i = 1; i < n; i++) {
        size_t at = s->offset + i*step;
        unsigned k = er_number (f, at+sh, 2);
        unsigned info = f->data[at+sh-2], type = ELF64_ST_TYPE (info);
        int global = ELF64_ST_BIND (info) != STB_LOCAL;
        const char *raw = er_string (f, e->str, er_number (f, at, 4));
        if (k >= f->count && k < SHN_LORESERVE) goto done;
        const char *name = type == STT_SECTION && k < f->count ? f->sections[k].name : raw;
        int need = map[i].needed && st.mode != ALL;
        int keep = st.mode != ALL;
        if (st.mode == UNNEEDED) keep = global && k != SHN_UNDEF && f->type == ET_REL;
        if (type == STT_FILE) {
            if (st.mode == DEBUG_ONLY) keep = 0;
            if (st.files) keep = 1;
        } else if (!global) {
            if (st.discard == 'x' || (st.discard == 'X' && !strncmp (name, ".L", 2))) keep = 0;
            if (type == STT_SECTION && st.mode == DEBUG_ONLY && st_debug (name)) keep = 0;
            if (type == STT_SECTION && st.sections && st.mode != ALL) keep = 1;
        }
        if (need) keep = 1;
        if (st_match ('N', name)) {
            if (need) {
                fprintf (stderr, "strip: not stripping symbol `%s' because it is named in a relocation\n", name);
                goto done;
            }
            keep = 0;
        }
        if (st_match ('K', name)) keep = 1;
        if (k < f->count && e->part[k].drop) {
            if (need) {
                fprintf (stderr, "strip: %s: symbol `%s' required but not present\nstrip: %s: no symbols\n", dest, name, dest);
                goto done;
            }
            keep = 0;
        }
        if (!keep) continue;
        map[i].index = used;
        names[used++].s = raw;
        if (!global) local++;
        if (!ew_append (b, f->data+at, step)) goto done;
    }
    if (used == 1) e->part[e->sym].drop = e->part[e->str].drop = 1;
    s->info = local;
    if (!ew_strings (names, used, &e->part[e->str].bytes)) goto done;
    unsigned idx = 0;
    for (unsigned i = 1; i < f->count; i++)
        if (!e->part[i].drop) e->part[i].index = ++idx;
    if (!st_relocs (e, map, n, 1)) goto done;
    idx = 0;
    for (unsigned i = 1; i < f->count; i++)
        if (!e->part[i].drop) e->part[i].index = ++idx;
    for (unsigned i = 1; i < used; i++) {
        ew_byte *entry = b->p+i*step;
        unsigned k = f->swapped ? entry[sh]*256+entry[sh+1] : entry[sh]+entry[sh+1]*256;
        if (k < f->count) ew_put (e, entry+sh, e->part[k].index, 2);
        ew_put (e, entry, names[i].pos, 4);
    }
    ok = 1;
done:
    free (map);
    free (names);
    return ok;
}

static const char *
st_format (const struct er_file *f)
{
    if (!f->swapped && f->machine == EM_X86_64) return f->wide ? "elf64-x86-64" : "elf32-x86-64";
    if (!f->swapped && f->machine == EM_386) return "elf32-i386";
    if (f->wide) return f->swapped ? "elf64-big" : "elf64-little";
    return f->swapped ? "elf32-big" : "elf32-little";
}

static int
st_object (const ew_byte *data, size_t size, const char *path, const char *dest, struct ew_buf *out)
{
    struct ew_object e = {0};
    int ok = ew_open (&e, data, size);
    const char *fmt = st.input ? st.input : st_format (&e.f);
    const char *target = st.output ? st.output : fmt;
    const char *generic = e.f.wide ? (e.f.swapped ? "elf64-big" : "elf64-little")
                                   : (e.f.swapped ? "elf32-big" : "elf32-little");
    if (!ok && size >= 64 && !memcmp (data, ELFMAG, 4) && !e.shoff && !e.f.count &&
        (e.f.type == ET_EXEC || e.f.type == ET_DYN) &&
        !er_number (&e.f, e.f.wide ? 40 : 32, e.f.wide ? 8 : 4))
        fprintf (stderr, "strip: error: the input file '%s' has no sections\n", path);
    else if (!ok) fprintf (stderr, "strip: %s: file format not recognized\n", path);
    else if ((!e.f.swapped && (!strcmp (target, "elf64-big") || !strcmp (target, "elf32-big"))) ||
             (e.f.swapped && !strcmp (target, "elf64-little"))) {
        fprintf (stderr, "strip: unable to change endianness of '%s'\n", path);
        ok = 0;
    } else if (strcmp (target, generic) && strcmp (target, st_format (&e.f)) && strcmp (target, "binary")) {
        fprintf (stderr, "strip: %s: invalid bfd target\n", dest);
        ok = 0;
    } else {
        if (st.verbose) printf ("copy from `%s' [%s] to `%s' [%s]\n", path, fmt, dest, target);
        st_select (&e);
        ok = st_symbols (&e, dest) && ew_write (&e, out, st.bare, !strcmp (target, "binary"), st.mode == DEBUG_FILE);
        if (ok && !strcmp (target, generic)) ew_put (&e, out->p+18, EM_NONE, 2);
    }
    ew_close (&e);
    return ok;
}

static int
st_archive (struct er_map *m, const char *dest, struct ew_buf *out);

static int
st_binary (struct er_map *m, const char *dest, struct ew_buf *out)
{
    const char *target = st.output ? st.output : "binary";
    if (!strcmp (target, "binary")) {
        if (st.verbose) printf ("copy from `%s' [binary] to `%s' [binary]\n", m->path, dest);
        if (st.mode == DEBUG_FILE || (st_match ('R', ".data") && !st_match (KEEP_SEC, ".data"))) return 1;
        return ew_append (out, m->data, m->size);
    }
    unsigned machine = EM_NONE;
    if (!strcmp (target, "elf64-x86-64") || !strcmp (target, "elf32-x86-64")) machine = EM_X86_64;
    else if (!strcmp (target, "elf32-i386")) machine = EM_386;
    else if (strcmp (target, "elf64-little") && strcmp (target, "elf32-little") &&
             strcmp (target, "elf64-big") && strcmp (target, "elf32-big")) {
        fprintf (stderr, "strip: %s: invalid bfd target\n", dest);
        return 0;
    }
    struct ew_buf img = {0};
    if (!ew_binary (m, target, machine, &img)) return 0;
    int ok = st_object (img.p, img.len, m->path, dest, out);
    free (img.p);
    return ok;
}

static int
st_write (int fd, const struct ew_buf *out)
{
    size_t done = 0;
    while (done < out->len) {
        ssize_t n = write (fd, out->p+done, out->len-done);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return 0;
        done += n;
    }
    return 1;
}

/* Stage the entire rewrite before touching an existing file. Copy back
   through an open descriptor to preserve hard links and symlinks. */
static int
st_file (const char *path)
{
    struct stat sb, original;
    struct er_map m;
    struct ew_buf out = {0};
    int fd = -1, ok = 0;
    const char *dest = st.dest ? st.dest : path;
    int exists = !stat (dest, &sb);
    if (stat (path, &original) < 0 || !S_ISREG (original.st_mode)) {
        if (er_map ("strip", path, &m)) er_unmap (&m);
        return 0;
    }
    if (!original.st_size) return 0;
    if (!er_map ("strip", path, &m)) return 0;
    if (!m.data || m.size > EW_LIMIT) {
        fprintf (stderr, "strip: %s: file too big\n", path);
        goto end;
    }
    if (exists && !S_ISREG (sb.st_mode)) {
        errno = S_ISDIR (sb.st_mode) ? EISDIR : EINVAL;
        goto error;
    }
    if (st.dest && (!exists || original.st_dev != sb.st_dev || original.st_ino != sb.st_ino))
        exists = 0;
    char *tmp = strdup (dest);
    if (!tmp) goto end;
    char *base = strrchr (tmp, '/');
    if (base) base[1] = 0;
    else tmp[0] = 0;
    char *stage = realloc (tmp, strlen (tmp)+9);
    if (!stage) { free (tmp); goto end; }
    strcat (stage, "stXXXXXX");
    fd = mkstemp (stage);
    if (fd < 0) { free (stage); goto error; }
    const char *shown = st.dest ? dest : stage;
    if (st.input && strcmp (st.input, "binary") && strcmp (st.input, "elf64-x86-64") &&
        strcmp (st.input, "elf32-i386") && strcmp (st.input, "elf32-x86-64") &&
        strcmp (st.input, "elf64-little") && strcmp (st.input, "elf32-little") &&
        strcmp (st.input, "elf32-big") && strcmp (st.input, "elf64-big"))
        fprintf (stderr, "strip: %s: invalid bfd target\n", path);
    else if (st.input && !strcmp (st.input, "binary")) ok = st_binary (&m, shown, &out);
    else if (er_is_archive (&m)) ok = st_archive (&m, shown, &out);
    else ok = st_object (m.data, m.size, path, shown, &out);
    er_unmap (&m);
    if (ok) {
        ok = st_write (fd, &out);
        if (ok && !exists) {
            mode_t mask = umask (0);
            umask (mask);
            ok = !fchmod (fd, original.st_mode & 0777 & ~mask);
        }
        if (close (fd)) ok = 0;
        fd = -1;
        if (ok && !exists) ok = !rename (stage, dest);
        else if (ok) {
            fd = open (dest, O_WRONLY|O_NONBLOCK|O_CLOEXEC);
            struct stat check;
            if (fd < 0 || fstat (fd, &check) || check.st_dev != sb.st_dev || check.st_ino != sb.st_ino) ok = 0;
            if (ok) ok = st_write (fd, &out) && !ftruncate (fd, out.len);
            if (fd >= 0 && close (fd)) ok = 0;
            fd = -1;
        }
        if (!ok) fprintf (stderr, "strip: %s: %s\n", dest, strerror (errno));
        else if (st.dates) {
            struct timespec times[] = {original.st_atim, original.st_mtim};
            if (utimensat (AT_FDCWD, dest, times, 0))
                fprintf (stderr, "strip: %s: %s\n", dest, strerror (errno));
        }
    }
    if (!ok || exists) unlink (stage);
    free (stage);
    goto end;
error:
    fprintf (stderr, "strip: %s: %s\n", dest, strerror (errno));
end:
    if (fd >= 0) close (fd);
    er_unmap (&m);
    free (out.p);
    return ok;
}

static void
st_help (FILE *stream)
{
    fputs ("Usage: strip <option(s)> in-file(s)\n"
           "Remove symbols or sections from object files and archives.\n"
           "  -o FILE   Write a separate result for a single input\n"
           "  -s        Drop all ordinary symbols (default)\n"
           "  -g -S -d  Remove debugging data\n"
           "  -N NAME   Delete a symbol      -K NAME   Retain a symbol\n"
           "  -R NAME   Delete a section     -w        Match symbol patterns\n"
           "  -x        Drop locals          -X        Drop temporary locals\n"
           "  -p        Preserve timestamps  -v        Show each conversion\n"
           "Additional options and long spellings:\n", stream);
    for (const struct bos_longopt *o = st_options; o->name; o++) {
        if (o->val < 256) fprintf (stream, "  -%c ", o->val);
        else fputs ("     ", stream);
        fprintf (stream, "--%s%s\n", o->name, o->has_arg ? "=NAME" : "");
    }
}

/* Response files have quoting and backslash escapes, but no shell
   expansions. Bound nested expansion independently of the file size. */
struct st_args { WORD_LIST *words; size_t bytes; unsigned count; };

static void
st_argument (struct st_args *args, const char *arg, unsigned depth)
{
    if (depth > 32 || args->count++ >= 131072) {
        fputs ("strip: too many arguments\n", stderr);
        _exit (1);
    }
    struct stat sb;
    if (*arg == '@' && !stat (arg+1, &sb)) {
        if (S_ISDIR (sb.st_mode)) {
            fputs ("strip: error: @-file refers to a directory\n", stderr);
            _exit (1);
        }
        if (S_ISREG (sb.st_mode)) {
            if (sb.st_size < 0 || sb.st_size > 16*1024*1024 - args->bytes) {
                fputs ("strip: response file too large\n", stderr);
                _exit (1);
            }
            FILE *fp = fopen (arg+1, "r");
            if (fp) {
                args->bytes += sb.st_size;
                char *buf = malloc (sb.st_size+1);
                if (!buf) _exit (1);
                size_t n = fread (buf, 1, sb.st_size, fp);
                fclose (fp);
                buf[n] = 0;
                char *src = buf;
                while (*src) {
                    src += strspn (src, " \t\v\r\n\f");
                    if (!*src) break;
                    char *word = src, *dst = src;
                    int quote = 0;
                    while (*src) {
                        int c = (unsigned char)*src++;
                        if (!quote && strchr (" \t\v\r\n\f", c)) break;
                        if (c == '\\' && *src) *dst++ = *src++;
                        else if (quote == c) quote = 0;
                        else if (!quote && (c == '\'' || c == '"')) quote = c;
                        else *dst++ = c;
                    }
                    *dst = 0;
                    st_argument (args, word, depth+1);
                }
                free (buf);
                return;
            }
        }
    }
    args->words = make_word_list (make_word (arg), args->words);
}

static void
st_main (int argc, char **argv)
{
    bos_pipe_as_given ();
    bos_getopt g;
    struct st_args args = {0};
    for (int i = 1; i < argc; i++) st_argument (&args, argv[i], 0);
    st.rules = calloc (args.count+1, sizeof *st.rules);
    if (!st.rules) _exit (1);
    bos_getopt_init (&g, "strip", "I:O:F:pDUR:sSgdMN:K:wxXvVhHo:", st_options, REVERSE_LIST (args.words, WORD_LIST *));
    g.no_hint = 1;
    int c, status = 0, named = 0;
    while ((c = bos_getopt_next (&g)) != -1) {
        switch (c) {
        case 'I': st.input = g.optarg; break;
        case 'O': st.output = g.optarg; break;
        case 'F': st.input = st.output = g.optarg; break;
        case 'o': st.dest = g.optarg; break;
        case 'D': case 'U': st.nondeterministic = c == 'U'; break;
        case 'p': st.dates = 1; break;
        case 'v': st.verbose = 1; break;
        case 'w': st.wild = 1; break;
        case 'M': case NO_MERGE: break;
        case KEEP_FILE: st.files = 1; break;
        case KEEP_SEC_SYM: st.sections = 1; break;
        case BARE: st.bare = 1; break;
        case 'x': case 'X': st.discard = c; break;
        case 'S': case 'd': st.mode = DEBUG_ONLY; break;
        case ALL: case DEBUG_ONLY: case DWO: case UNNEEDED: case DEBUG_FILE: st.mode = c; break;
        case 'N': case 'K': case KEEP_SEC: case 'R': case NO_RELOC:
            if (c == 'N') named = 1;
            st.rules[st.nr++] = (struct st_rule){c, g.optarg};
            break;
        case 'H': case 'h': st_help (stdout); return;
        case 'V': puts ("strip (bash-os)"); return;
        case INFO: puts ("elf64-x86-64 elf32-i386 elf32-x86-64 elf64-little elf64-big elf32-little elf32-big binary"); return;
        default: goto usage;
        }
    }
    if (!g.noperands || (st.dest && g.noperands != 1)) goto usage;
    if (st.bare || (!st.mode && !st.discard && !named)) st.mode = ALL;
    for (int i = 0; i < g.noperands; i++)
        if (!st_file (g.operands[i])) status = 1;
    if (fflush (stdout)) status = 1;
    _exit (status);
usage:
    st_help (stderr);
    _exit (1);
}

int strip_builtin (WORD_LIST *list) { return bos_run_apart (list, st_main); }
char *strip_doc[] = {"Remove symbols and sections from ELF files and archives.", NULL};
struct builtin strip_struct = {
    "strip", strip_builtin, BUILTIN_ENABLED, strip_doc, "strip [OPTION]... [-o OUTPUT] FILE...", 0
};

static int
st_archive (struct er_map *m, const char *dest, struct ew_buf *out)
{
    struct ew_buf members = {0}, offsets = {0}, names = {0};
    struct er_member in;
    size_t next = 0;
    int ok = 0, index = 0;
    struct ew_object big = {0};
    big.f.swapped = 1;
    if (st.output && !strcmp (st.output, "binary")) {
        fprintf (stderr, "strip: %s: invalid operation\n", dest);
        return 0;
    }
    if (m->thin) {
        fprintf (stderr, "strip: %s: sorry: copying thin archives is not currently supported: invalid operation\n", m->path);
        return 0;
    }
    while (er_member (m, &next, &in)) {
        const char *head = (const char *)m->data + in.at;
        if (in.kind == '/' || in.kind == 'S') { index = 1; continue; }
        if (in.kind == 'N') {
            if (next > m->size || !ew_append (&members, head, next-in.at)) goto done;
            continue;
        }
        char field[11], header[61];
        memcpy (field, head+48, 10);
        field[10] = 0;
        if (strtoull (field, NULL, 10) != in.size || head[59] != '\n') goto done;
        char path[8192];
        snprintf (path, sizeof path, "%s(%s)", m->path, in.name);
        struct ew_buf obj = {0};
        if (in.size < 4 || memcmp (in.data, ELFMAG, 4)) {
            fprintf (stderr, "strip: %s: Unable to recognise the format of file: file format not recognized\n", path);
            if (!ew_append (&obj, in.data, in.size)) goto done;
        } else if (!st_object (in.data, in.size, path, dest, &obj)) {
            free (obj.p);
            goto done;
        }
        uint32_t member = members.len;
        if (index && obj.len && st.mode != ALL) {
            struct ew_object e = {0};
            if (ew_open (&e, obj.p, obj.len) && e.sym) {
                struct er_section *s = e.f.sections+e.sym;
                unsigned step = 8+2*e.w, sh = e.f.wide ? 6 : 14;
                for (size_t j = step; j+step <= s->size; j += step) {
                    size_t at = s->offset+j;
                    if (!ELF64_ST_BIND (obj.p[at+sh-2]) || !er_number (&e.f, at+sh, 2)) continue;
                    const char *name = er_string (&e.f, e.str, er_number (&e.f, at, 4));
                    if (!ew_append (&names, name, strlen (name)+1) || !ew_append (&offsets, &member, 4)) {
                        ew_close (&e);
                        free (obj.p);
                        goto done;
                    }
                }
            }
            ew_close (&e);
        }
        long when = st.nondeterministic ? time (NULL) : 0;
        unsigned uid = st.nondeterministic ? getuid () : 0, gid = st.nondeterministic ? getgid () : 0;
        int len = snprintf (header, sizeof header, "%-16.16s%-12ld%-6u%-6u%-8o%-10zu`\n",
                            head, when, uid, gid, st.nondeterministic ? 0100644 : 0644, obj.len);
        int copied = len == 60 && ew_append (&members, header, 60) && ew_append (&members, obj.p, obj.len)
                     && (!(obj.len & 1) || ew_append (&members, "\n", 1));
        free (obj.p);
        if (!copied) goto done;
    }
    if ((next ? next : 8) != m->size || !ew_append (out, m->data, 8)) goto done;
    if (offsets.len) {
        if ((names.len & 1) && !ew_append (&names, "", 1)) goto done;
        char header[61];
        size_t size = 4+offsets.len+names.len;
        snprintf (header, sizeof header, "%-16s%-12ld%-6d%-6d%-8d%-10zu`\n", "/",
                  st.nondeterministic ? (long)time (NULL) : 0L, 0, 0, 0, size);
        if (!ew_append (out, header, 60) || !ew_grow (out, 72+offsets.len)) goto done;
        ew_put (&big, out->p+68, offsets.len/4, 4);
        for (size_t j = 0; j < offsets.len; j += 4) {
            uint32_t off;
            memcpy (&off, offsets.p+j, 4);
            ew_put (&big, out->p+72+j, 68+size+off, 4);
        }
        if (!ew_append (out, names.p, names.len)) goto done;
    }
    ok = ew_append (out, members.p, members.len);
done:
    free (members.p);
    free (names.p);
    free (offsets.p);
    return ok;
}
