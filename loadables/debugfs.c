/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"
#include "ext-cli.h"
#include "ext-fill.h"
#include "ext-validate.h"
#include "ext-show.h"
#include "ext-hash.h"
#include "ext-mounted.h"
#include "ext-frag.h"
#include "ext-undo.h"
#include "ext-image.h"
#include <ctype.h>
#include <inttypes.h>

static struct xf fs = {.fd = -1}, data_fs = {.fd = -1};
static const char *data_source;
static const struct xf *
data_device (void)
{
    return data_fs.fd >= 0 ? &data_fs : &fs;
}
static struct xw writer;
static uint32_t cwd, root;
static char *device, *undo;
static int writable, changed, image_mode, catastrophic;
static const char *cmd;

static unsigned char *
inode_get (uint32_t n)
{
    unsigned char *p = xf_alloc (fs.inode_size);
    if (!n || n > fs.inodes || xf_inode (&fs, n, p))
    {
        free (p);
        return NULL;
    }
    return p;
}

/* Iterate only whole records. A hit leaves the containing block available
   for editing, including the predecessor that can absorb a removed entry. */
struct entry
{
    unsigned char *buf, *p, *prev;
    uint64_t block, logical;
    unsigned offset, len;
    uint32_t ino;
    char name[256];
};

typedef int visit (struct entry *, void *);

static int
directory (uint32_t n, visit *fn, void *arg)
{
    unsigned char *ip = inode_get (n);
    struct entry e = {0};
    int result = -1;
    if (!ip || !S_ISDIR (xf_g16 (ip)) || xg_length (ip) / fs.bs > fs.blocks)
        goto end;
    e.buf = xf_alloc (fs.bs);
    for (; e.logical < xg_length (ip) / fs.bs; e.logical++)
    {
        e.block = xf_file_block (data_device (), ip, e.logical);
        if (!e.block || xf_read (data_device (), e.block, e.buf))
            goto end;
        e.prev = NULL;
        for (e.offset = 0; e.offset + 8 <= xw_dir_room (&fs); e.offset += e.len)
        {
            e.p = e.buf + e.offset;
            e.len = xf_g16 (e.p + 4);
            if (!e.len && fs.bs == 65536) e.len = fs.bs;
            if (e.len < 8 || e.len % 4 || e.len > fs.bs - e.offset || e.p[6] > e.len - 8)
                goto end;
            e.ino = xf_g32 (e.p);
            memcpy (e.name, e.p + 8, e.p[6]);
            e.name[e.p[6]] = 0;
            if ((result = fn (&e, arg)))
                goto end;
            e.prev = e.p;
        }
    }
    result = 0;
end:
    free (e.buf);
    free (ip);
    return result;
}

struct lookup { const char *name; uint32_t n; int report; };

static int
find_name (struct entry *e, void *arg)
{
    struct lookup *l = arg;
    if (!e->ino || strcmp (l->name, e->name)) return 0;
    l->n = e->ino;
    if (l->report)
        printf ("Entry found at logical block %" PRIu64 ", phys %" PRIu64 ", offset %u\noffset %u\n",
                e->logical, e->block, e->offset, e->offset);
    return 1;
}

static uint32_t
resolve (const char *path, int quiet)
{
    uint32_t n = *path == '/' ? root : cwd;
    if (*path == '<')
    {
        char *end;
        uint64_t v = strtoull (path + 1, &end, 0);
        n = !strcmp (end, ">") && v <= fs.inodes ? v : 0;
    }
    else
    {
        char *copy = savestring (path), *save;
        for (char *part = strtok_r (copy, "/", &save); part && n; part = strtok_r (NULL, "/", &save))
        {
            if (n == root && !strcmp (part, "..")) continue;
            struct lookup l = {part, 0, 0};
            directory (n, find_name, &l);
            n = l.n <= fs.inodes ? l.n : 0;
        }
        free (copy);
    }
    if (!n && !quiet)
        fprintf (stderr, "%s: File not found by ext2_lookup \n", path);
    return n;
}

struct component { uint32_t child; char name[256]; };
static int
child_name (struct entry *e, void *arg)
{
    struct component *c = arg;
    if (e->ino != c->child || !strcmp (e->name, ".") || !strcmp (e->name, "..")) return 0;
    strcpy (c->name, e->name);
    return 1;
}

static void
pathname (uint32_t n, char *out, size_t room)
{
    char temp[4096] = "";
    for (unsigned i = 0; n != 2 && i < 128; i++)
    {
        struct lookup parent = {"..", 0, 0};
        struct component c = {n, ""};
        if (directory (n, find_name, &parent) != 1 ||
            directory (parent.n, child_name, &c) != 1 ||
            strlen (temp) + strlen (c.name) + 2 > sizeof temp) break;
        size_t k = strlen (c.name) + 1;
        memmove (temp + k, temp, strlen (temp) + 1);
        temp[0] = '/';
        memcpy (temp + 1, c.name, k - 1);
        n = parent.n;
    }
    snprintf (out, room, "%s", *temp ? temp : "/");
}

static unsigned
owner (unsigned char *ip, int group)
{
    return xf_g16 (ip + (group ? 24 : 2)) | xf_g16 (ip + 120 + group * 2) << 16;
}

struct listing { int pretty, longform, checksum, deleted, col; };

static int
list_record (struct entry *e, void *arg, int deleted, int tail)
{
    struct listing *l = arg;
    if (!l->pretty && !l->longform)
    {
        char line[320];
        int len;
        if (tail) len = snprintf (line,sizeof line," 0  (dirblock checksum: 0x%08x)   ",xf_g32 (e->p+8));
        else len = snprintf (line, sizeof line, deleted ? "<%u> (%u) %s   " : " %u  (%u) %s   ", e->ino, e->len, e->name);
        if (l->col && l->col + len >= 80) { putchar ('\n'); l->col = 0; }
        fputs (line, stdout);
        l->col += len;
        return 0;
    }
    if (tail && !l->pretty)
    {
        printf ("      0       0 (dirblock checksum: 0x%08x)\n",xf_g32 (e->p+8));
        return 0;
    }
    if (deleted) e->ino = 0;
    unsigned char *ip = inode_get (e->ino);
    if (!ip) ip = xf_alloc (fs.inode_size);
    unsigned mode = xf_g16 (ip), uid = owner (ip, 0), gid = owner (ip, 1);
    if (l->pretty)
    {
        printf ("/%u/%06o/%u/%u/%s/", e->ino, mode, uid, gid, e->name);
        if (!S_ISDIR (mode)) printf ("%" PRIu64, xg_length (ip));
        puts ("/");
    }
    else
    {
        char date[64] = "";
        time_t t = xf_g32 (ip+16);
        if (t) strftime (date, sizeof date, "%e-%b-%Y %H:%M", localtime (&t));
        printf (deleted ? "<%6u> %6o (%u) %6u %6u %7" PRIu64 " %17s %s\n" : "%7u  %6o (%u) %6u %6u %7" PRIu64 " %17s %s\n",
                e->ino, mode, e->p[7], uid, gid, xg_length (ip), date, e->name);
    }
    free (ip);
    return 0;
}

static int
list_entry (struct entry *e, void *arg)
{
    struct listing *l = arg;
    list_record (e,arg,0,0);
    if (l->deleted)
    {
        unsigned pos = (11+e->p[6]) & ~3;
        while (pos+8 <= e->len)
        {
            struct entry d = *e;
            d.p += pos;
            d.ino = xf_g32 (d.p);
            d.len = xf_g16 (d.p+4);
            if (!d.ino || d.ino > fs.inodes || !d.p[6] || d.len < 8u+d.p[6] ||
                d.len > e->len-pos || d.len%4) break;
            memcpy (d.name,d.p+8,d.p[6]);
            d.name[d.p[6]] = 0;
            list_record (&d,arg,1,0);
            pos += d.len;
        }
    }
    if (l->checksum && fs.ro_compat & FR_CSUM && e->offset+e->len == fs.bs-12)
    {
        struct entry tail = {.p = e->buf+fs.bs-12};
        list_record (&tail,arg,0,1);
    }
    return 0;
}

static void
hexdump (const unsigned char *p, unsigned size)
{
    int repeat = 0;
    for (unsigned i = 0; i < size; i += 16)
    {
        if (i && i + 16 <= size && !memcmp (p + i, p + i - 16, 16))
        {
            if (!repeat) puts ("*");
            repeat = 1;
            continue;
        }
        repeat = 0;
        printf ("%04o  ", i);
        for (unsigned j = 0; j < 16; j++)
        {
            if (i + j < size) printf ("%02x", p[i+j]); else printf ("  ");
            if (j % 2) putchar (' ');
        }
        putchar (' ');
        for (unsigned j = i; j < size && j < i + 16; j++)
            putchar (isprint (p[j]) ? p[j] : '.');
        putchar ('\n');
    }
    putchar ('\n');
}

/* Preserve the extent length encoding until it is time to read the
   contents. Exactly 32768 is a full initialized extent. */
static uint32_t
run_length (struct xw_run r)
{
    return r.count > 32768 ? r.count - 32768 : r.count;
}

static void
add_range (struct xw_runs *runs, uint32_t logical, uint64_t at, uint32_t count, int unwritten)
{
    if (!count) return;
    if (unwritten && runs->n)
    {
        struct xw_run *prev = &runs->run[runs->n - 1];
        uint32_t had = run_length (*prev);
        if (prev->count > 32768 && had + count < 32768 &&
            (uint64_t) prev->logical + had == logical && prev->at + had == at)
        {
            prev->count += count;
            return;
        }
    }
    xw_add_run (runs, logical, at, count + (unwritten ? 32768 : 0));
}

struct mapping
{
    struct xw_runs runs, maps;
    uint64_t total, search, next;
    int print, found, edit;
};
static int
map_visit (void *arg, int kind, uint64_t at, uint64_t logical, uint32_t count, unsigned char *buf)
{
    struct mapping *m = arg;
    (void) buf;
    if (at >= fs.blocks || count > fs.blocks - at || m->total > fs.blocks - count) return EIO;
    if (m->edit)
    {
        if (!at || !count) return EUCLEAN;
        if (kind == XG_MAP)
            xw_add_run (&m->maps, 0, at, 1);
        else
        {
            if (logical < m->next || logical + count > UINT32_MAX) return EUCLEAN;
            m->next = logical + count;
        }
    }
    m->total += count;
    if (m->search >= at && m->search - at < count) m->found = 1;
    if (m->print)
        for (uint32_t j = 0; j < count; j++) printf ("%" PRIu64 " ", at + j);
    if (kind != XG_MAP && logical <= UINT32_MAX)
        add_range (&m->runs, logical, at, count, kind == XG_UNWRITTEN);
    return 0;
}

static void
show_map (unsigned char *ip, const char *name, int style)
{
    struct mapping m = {.print = style == 1};
    xg_walk_kind (data_device (), ip, map_visit, &m, XG_UNWRITTEN);
    int extent = xf_g32 (ip + 32) & 0x80000;
    if (style == 2 && !extent)
        fprintf (stderr,"%s: does not uses extent block maps\n",name);
    else if (style == 1) putchar ('\n');
    else if (style >= 3)
        printf ("%s: %zu contiguous extents%s\n", name, m.runs.n, S_ISDIR (xf_g16 (ip)) ? " (dir)" : "");
    else
    {
        puts (style == 2 ? "Level Entries       Logical      Physical Length Flags" : extent ? "EXTENTS:" : "BLOCKS:");
        for (size_t i = 0; i < m.runs.n; i++)
        {
            struct xw_run r = m.runs.run[i];
            int reserved = r.count > 32768;
            const char *flag = reserved ? "[u]" : "";
            r.count = run_length (r);
            unsigned last = r.logical + r.count - 1;
            if (style == 2)
                printf (" 0/ 0 %3zu/%3zu %5u - %5u %5" PRIu64 " - %5" PRIu64 " %6u %s\n",
                        i+1, m.runs.n, r.logical, last, r.at, r.at+r.count-1, r.count, reserved ? "Uninit" : "");
            else
            {
                if (i) fputs (", ", stdout);
                if (r.count == 1) printf ("(%u%s):%" PRIu64, r.logical, flag, r.at);
                else printf ("(%u-%u%s):%" PRIu64 "-%" PRIu64, r.logical, last, flag, r.at, r.at+r.count-1);
            }
        }
        if (style == 0)
        {
            if (m.runs.n) putchar ('\n');
            if (!extent && m.total) printf ("TOTAL: %" PRIu64 "\n", m.total);
            if (!extent) putchar ('\n');
        }
    }
    if (style == 3) putchar ('\n');
    free (m.runs.run);
}

struct tree_walk { const char *path; unsigned depth; int recursive, dirfd; };

/* Never follow symlinks in the destination when extracting untrusted
   directory entries. Each level owns an open directory descriptor. */
static void contents_to (unsigned char *, FILE *);
static int
walk_child (struct entry *e, void *arg)
{
    struct tree_walk *w = arg;
    if (!e->ino || !*e->name || !strcmp (e->name,".") || !strcmp (e->name,"..") ||
        strchr (e->name,'/') || strlen (e->name) != e->p[6]) return 0;
    unsigned char *ip = inode_get (e->ino);
    if (!ip) return 0;
    char path[4096];
    int fd = -1;
    unsigned mode = xf_g16 (ip);
    if (snprintf (path,sizeof path,"%s/%s",w->path,e->name) >= (int)sizeof path) goto end;
    if (w->dirfd < 0) show_map (ip,path,4);
    else if (S_ISDIR (mode))
    {
        if (mkdirat (w->dirfd,e->name,0700) && errno != EEXIST) goto error;
        fd = openat (w->dirfd,e->name,O_DIRECTORY|O_NOFOLLOW|O_RDONLY|O_CLOEXEC);
        if (fd < 0) goto error;
    }
    else if (S_ISREG (mode))
    {
        int out = openat (w->dirfd,e->name,O_WRONLY|O_NOFOLLOW|O_CREAT|O_EXCL|O_CLOEXEC,0600);
        if (out < 0) goto error;
        FILE *fp = fdopen (out,"wb");
        if (!fp) { close (out); goto error; }
        contents_to (ip,fp);
        fchmod (out,mode & 0777);
        fclose (fp);
    }
    else if (S_ISLNK (mode) && xg_length (ip) < 60)
    {
        char target[61] = {0};
        memcpy (target,ip+40,xg_length (ip));
        if (symlinkat (target,w->dirfd,e->name)) goto error;
    }
    if (S_ISDIR (mode) && w->recursive && w->depth < 64)
    {
        struct tree_walk child = {path,w->depth+1,1,fd};
        directory (e->ino,walk_child,&child);
        if (fd >= 0) fchmod (fd,mode & 0777);
    }
    goto end;
error:
    fprintf (stderr,"%s: %s while writing %s\n",cmd,strerror (errno),path);
end:
    if (fd >= 0) close (fd);
    free (ip);
    return 0;
}

/* In-inode attributes. Keep the original values alive until the replacement
   area has been packed and checked for space. */
static void
attributes (uint32_t n, unsigned char *ip, const char *key, const char *value, int edit, int format)
{
    static const char *prefix[] = {"", "user.", "system.posix_acl_access", "system.posix_acl_default",
                                    "trusted.", "", "security.", "system."};
    unsigned start = fs.inode_size > 128 ? 132 + xf_g16 (ip + 128) : 0;
    if (start < 136 || start >= fs.inode_size) return;
    unsigned char *base = ip + start;
    size_t size = fs.inode_size - start, count = 0;
    struct xa *a = xf_alloc ((size/16 + 1) * sizeof *a);
    int found = 0, header = 0;
    if (xf_g32 (base-4) == 0xea020000)
        for (size_t pos = 0; pos + 16 <= size && xf_g32 (base + pos);)
        {
            unsigned char *p = base + pos;
            unsigned off = xf_g16 (p+2), len = xf_g32 (p+8);
            if (pos + 16 + p[0] > size || off > size || len > size-off || xf_g32 (p+4) || p[1] >= 8) goto end;
            char name[320];
            snprintf (name, sizeof name, "%s%.*s", prefix[p[1]], p[0], (char *) p+16);
            pos += (19 + p[0]) & ~3;
            if (key && !strcmp (key, name)) found = 1;
            if (edit)
            {
                if (!strcmp (key, name)) continue;
                a[count++] = (struct xa){p[1], strndup ((char *)p+16, p[0]), base+off, len};
                continue;
            }
            if (key && strcmp (key, name)) continue;
            if (!key && !header++) puts ("Extended attributes:");
            if (format != 'V') printf ("%s%s (%u) = ", key ? "" : "  ", name, len);
            if (format == 'x')
                for (unsigned i = 0; i < len; i++) printf ("%02x ", base[off+i]);
            else
            {
                if (format != 'V') putchar ('"');
                fwrite (base+off, 1, len, stdout);
                if (format != 'V') putchar ('"');
            }
            if (format != 'V') putchar ('\n');
            if (key) putchar ('\n');
        }
    if (edit)
    {
        if (value)
        {
            int k;
            for (k = 1; k < 8; k++)
                if (*prefix[k] && !strncmp (key, prefix[k], strlen (prefix[k]))) break;
            if (k == 8 || strlen (key) > 255) goto end;
            a[count++] = (struct xa){k, savestring (key+strlen (prefix[k])), (unsigned char *) value, strlen (value)};
        }
        unsigned char *area = xf_alloc (size);
        char *done = xf_alloc (count);
        if (xa_place (a, count, done, area, size, area, 0) == count)
        {
            xf_p32 (base-4, count ? 0xea020000 : 0);
            memcpy (base, area, size);
            xw_put_inode (&writer, n, ip);
            changed = 1;
        }
        else fprintf (stderr, "%s: Insufficient space to store extended attribute data\n", cmd);
        free (area);
        free (done);
    }
    else if (key && !found) fprintf (stderr, "%s: Extended attribute key not found while getting extended attribute\n", cmd);
end:
    for (size_t i = 0; i < count; i++) free ((void *) a[i].name);
    free (a);
}

static void
inode_stat (uint32_t n, unsigned char *ip)
{
    unsigned mode = xf_g16 (ip), extra = fs.inode_size > 128 ? xf_g16 (ip+128) : 0;
    const char *type = S_ISDIR (mode) ? "directory" : S_ISREG (mode) ? "regular" :
        S_ISLNK (mode) ? "symlink" : S_ISFIFO (mode) ? "FIFO" : S_ISBLK (mode) ? "block special" :
        S_ISCHR (mode) ? "character special" : S_ISSOCK (mode) ? "socket" : "bad type";
    printf ("Inode: %u   Type: %s    Mode:  %04o   Flags: 0x%x\nGeneration: %u    Version: 0x",
            n, type, mode & 07777, xf_g32 (ip+32), xf_g32 (ip+100));
    if (extra >= 28) printf ("%08x:", xf_g32 (ip+152));
    printf ("%08x\nUser: %5u   Group: %5u   ", xf_g32 (ip+36), owner (ip,0), owner (ip,1));
    if (extra >= 32) printf ("Project: %5u   ", xf_g32 (ip+156));
    printf ("Size: %" PRIu64 "\nFile ACL: %u\nLinks: %u   Blockcount: %u\nFragment:  Address: %u    Number: 0    Size: 0\n",
            xg_length (ip), xf_g32 (ip+104), xf_g16 (ip+26), xf_g32 (ip+28), xf_g32 (ip+112));
    static const char *labels[] = {"ctime", "atime", "mtime", "crtime", "dtime"};
    static const int offsets[] = {12,8,16,144,20}, hi[] = {132,140,136,148,0};
    for (int i = 0; i < 5; i++)
    {
        if ((i == 3 && extra < 20) || (i == 4 && !xf_g32 (ip+20))) continue;
        uint32_t low = xf_g32 (ip+offsets[i]);
        time_t t = (int32_t) low;
        printf ("%*s: 0x%08x", extra >= 20 ? 6 : 5, labels[i], low);
        if (hi[i] && extra >= (unsigned) hi[i]-124)
        {
            unsigned high = xf_g32 (ip+hi[i]);
            printf (":%08x", high);
            t += (uint64_t) (high & 3) << 32;
        }
        if (i == 4 && extra >= 20) fputs (":(00000000)",stdout);
        printf (" -- %s", ctime (&t));
    }
    if (fs.inode_size > 128) printf ("Size of extra inode fields: %u\n", extra);
    attributes (n, ip, NULL, NULL, 0, 0);
    if (fs.ro_compat & FR_CSUM)
        printf ("Inode checksum: 0x%08x\n", xf_g16 (ip+124) | (extra >= 4 ? xf_g16 (ip+130)<<16 : 0));
    if (S_ISLNK (mode) && xg_length (ip) < 60)
        printf ("Fast link dest: \"%.*s\"\n", (int) xg_length (ip), (char *)ip+40);
    else if (S_ISBLK (mode) || S_ISCHR (mode))
    {
        uint32_t dev = xf_g32 (ip+40) ? xf_g32 (ip+40) : xf_g32 (ip+44);
        unsigned ma = (dev>>8)&4095, mi = (dev&255) | ((dev>>12)&~255u);
        printf ("Device major/minor number: %02u:%02u (hex %02x:%02x)\n",ma,mi,ma,mi);
    }
    else show_map (ip, NULL, 0);
}

static void
contents_to (unsigned char *ip, FILE *out)
{
    uint64_t size = xg_length (ip);
    unsigned char *buf = xf_alloc (fs.bs);
    if (S_ISLNK (xf_g16 (ip)) && size < 60)
        fprintf (stderr,"%s: Attempt to read block from filesystem resulted in short read while reading ext2 file\n",cmd);
    else if (size / fs.bs <= fs.blocks)
        for (uint64_t i = 0; size; i++)
        {
            int reserved;
            uint64_t at = xf_file_block_info (data_device (), ip, i, &reserved);
            size_t bytes = size < fs.bs ? size : fs.bs;
            if (!at || reserved) memset (buf, 0, fs.bs);
            else if (xf_read (data_device (), at, buf)) break;
            if (fwrite (buf, 1, bytes, out) != bytes) break;
            size -= bytes;
        }
    free (buf);
}

static void
contents (unsigned char *ip, const char *dest, int preserve)
{
    FILE *out = dest ? fopen (dest, "wb") : stdout;
    if (!out) { fprintf (stderr, "%s: %s while opening %s\n", cmd, strerror (errno), dest); return; }
    contents_to (ip,out);
    if (dest)
    {
        if (preserve)
        {
            struct timespec times[2] = {{xf_g32 (ip+8),0},{xf_g32 (ip+16),0}};
            fflush (out);
            fchmod (fileno (out), xf_g16 (ip) & 0777);
            futimens (fileno (out), times);
        }
        fclose (out);
    }
}

struct edit { uint32_t parent, child; unsigned char *ip; const char *name; int remove, type; };

static int
edit_entry (struct entry *e, void *arg)
{
    struct edit *a = arg;
    if (a->remove)
    {
        if (e->ino != a->child || strcmp (e->name, a->name)) return 0;
        if (e->prev) xf_p16 (e->prev+4, xf_g16 (e->prev+4) + e->len);
        else xf_p32 (e->p, 0);
    }
    else
    {
        unsigned keep = e->ino ? (11 + e->p[6]) & ~3 : 0;
        if (e->len < keep + ((11 + strlen (a->name)) & ~(size_t)3)) return 0;
        if (keep) xf_p16 (e->p+4, keep);
        xw_entry (&fs, e->p+keep, a->child, e->len-keep, a->name, a->type);
    }
    xw_dir_csum (&fs, a->parent, a->ip, e->buf);
    xw_block (&writer, e->block, e->buf);
    return 1;
}

static int
nonempty (struct entry *e, void *arg)
{
    (void) arg;
    return e->ino && strcmp (e->name, ".") && strcmp (e->name, "..");
}

#define IS(s) (!strcmp (cmd, (s)))
static void
modify_dir (char *path, const char *source, uint32_t node)
{
    char *slash = strrchr (path, '/');
    struct edit a = {.parent = cwd, .name = slash ? slash+1 : path,
                     .remove = IS ("rm") || IS ("rmdir") || IS ("unlink")};
    if (!*a.name || strlen (a.name) > 255 || !strcmp (a.name, ".") || !strcmp (a.name, "..")) return;
    if (slash)
    {
        *slash = 0;
        a.parent = slash == path ? root : resolve (path, 1);
        if (!a.parent) fprintf (stderr,"%s: File not found by ext2_lookup while looking up \"%s\"\n%s: File not found by ext2_lookup \n",path,path,cmd);
        *slash = '/';
    }
    if (!a.parent) return;
    a.ip = inode_get (a.parent);
    unsigned char *ip = NULL;
    int dir = IS ("mkdir") || IS ("rmdir"), link = IS ("ln") || IS ("link");
    if (!a.ip || !S_ISDIR (xf_g16 (a.ip)) || (xf_g32 (a.ip+32) & (0x10000000|0x1000)))
    {
        fprintf (stderr, "%s: unsupported parent directory\n", cmd);
        goto end;
    }
    struct lookup l = {a.name, 0, 0};
    if (directory (a.parent, find_name, &l) < 0) goto end;
    if (a.remove)
    {
        a.child = l.n;
        ip = inode_get (a.child);
        if (!ip) { fprintf (stderr, "%s: File not found by ext2_lookup while trying to resolve filename\n", cmd); goto end; }
        if (!IS ("unlink") && (!!S_ISDIR (xf_g16 (ip))) != dir)
        { fprintf (stderr, "%s: file is %sa directory\n", cmd, dir ? "not " : ""); goto end; }
        if (dir && directory (a.child, nonempty, NULL))
        { fprintf (stderr, "rmdir: directory not empty\n"); goto end; }
        if (xf_g32 (ip+104) && !IS ("unlink")) { fprintf (stderr, "%s: external attributes in use\n", cmd); goto end; }
    }
    else if (l.n)
    {
        if (dir) fprintf (stderr, "ext2fs_mkdir: Ext2 directory already exists while creating directory \"%s\"\n", path);
        fprintf (stderr, "%s: Ext2 %s already exists \n", cmd, dir ? "directory" : "file");
        goto end;
    }
    else if (link)
    {
        a.child = resolve (source, 0);
        ip = inode_get (a.child);
        if (!ip) goto end;
        a.type = S_ISDIR (xf_g16 (ip)) ? 2 : S_ISLNK (xf_g16 (ip)) ? 7 : 1;
    }
    else
    {
        struct stat st = {0};
        if (IS ("write") && (lstat (source, &st) || !S_ISREG (st.st_mode)))
        {
            const char *why = strerror (st.st_mode ? EINVAL : errno);
            fprintf (stderr, "do_write_internal: %s while opening \"%s\" to copy\nwrite: %s \n", why, source, why);
            goto end;
        }
        a.child = xw_take_inode (&writer);
        if (!a.child) goto end;
        a.type = dir ? 2 : IS ("symlink") ? 7 : IS ("mknod") ?
            (*source == 'p' ? 5 : *source == 'c' ? 3 : 4) : 1;
        ip = xw_new_inode (&writer, dir ? 040755 : a.type == 7 ? 0120777 : 0100000 | (st.st_mode & 07777), dir ? 2 : 1);
        xw_mark_inode (&writer, a.child, 1, dir);
        if (dir)
        {
            struct xd d;
            xd_new (&writer, &d, a.child, a.parent, ip);
            xd_close (&writer, &d, 0);
            ip = NULL;
        }
        else
        {
            if (IS ("mknod"))
            {
                printf ("Allocated inode: %u\n",a.child);
                xf_p16 (ip,a.type == 5 ? S_IFIFO : a.type == 3 ? S_IFCHR : S_IFBLK);
                xf_p32 (ip+(node > 65535 ? 44 : 40),node);
            }
            else if (a.type == 7 && strlen (source) < 60)
            {
                strcpy ((char *) ip+40, source);
                xw_set_size (ip, strlen (source));
            }
            else
            {
                struct xp p;
                xp_begin (&p, &writer, a.child, ip);
                if (a.type == 7)
                {
                    size_t len = strlen (source);
                    if (len >= fs.bs) writer.error = ENAMETOOLONG;
                    else
                    {
                        unsigned char *buf = xf_alloc (fs.bs);
                        memcpy (buf, source, len);
                        uint64_t at = xp_block (&p, 0);
                        if (at) xw_block (&writer, at, buf);
                        free (buf);
                    }
                    xp_end (&p, len, 0);
                }
                else
                {
                    printf ("Allocated inode: %u\n", a.child);
                    int err = xt_contents (&writer, &p, source, st.st_size);
                    if (err) writer.error = err;
                    xp_end (&p, st.st_size, 0);
                }
            }
            xw_put_inode (&writer, a.child, ip);
        }
    }
    if (directory (a.parent, edit_entry, &a) != 1) { writer.error = ENOSPC; goto end; }
    if (dir)
    {
        xf_p16 (a.ip+26, xf_g16 (a.ip+26) + (a.remove ? -1 : 1));
        xw_put_inode (&writer, a.parent, a.ip);
    }
    if (a.remove && !IS ("unlink"))
    {
        unsigned links = xf_g16 (ip+26);
        links = dir || !links ? 0 : links-1;
        xf_p16 (ip+26, links);
        if (!links)
        {
            xf_p32 (ip+20, writer.now);
            if (xg_give_back (&writer, ip)) writer.error = EIO;
            xw_mark_inode (&writer, a.child, 0, dir);
            putchar ('\n');
        }
        xw_put_inode (&writer, a.child, ip);
    }
    changed = 1;
end:
    free (a.ip);
    free (ip);
}

/* A deleted inode can only be reattached safely while all its blocks
   are still free. Changes remain buffered until the directory edit succeeds. */
static int
reclaim (void *arg, int kind, uint64_t at, uint64_t logical, uint32_t count, unsigned char *buf)
{
    (void)arg; (void)kind; (void)logical; (void)buf;
    if (!at || at >= fs.blocks || count > fs.blocks-at) return EUCLEAN;
    for (uint32_t i = 0; i < count; i++)
    {
        if (xw_used (&writer,at+i)) return EBUSY;
        xw_mark (&writer,at+i,1);
    }
    return writer.error;
}

static void
recover (const char *source, char *dest)
{
    uint32_t n = resolve (source,0);
    unsigned char *ip = inode_get (n);
    if (!ip) return;
    if (xf_bit (xw_inode_map (&writer,(n-1)/fs.group_inodes),(n-1)%fs.group_inodes) ||
        !xf_g32 (ip+20) || xf_g32 (ip+104) || !S_ISREG (xf_g16 (ip)))
    {
        fprintf (stderr,"%s: inode %u is not a deleted regular file\n",cmd,n);
        free (ip);
        return;
    }
    if (dest)
    {
        const char *saved = cmd;
        cmd = "ln";
        modify_dir (dest,source,0);
        cmd = saved;
        if (resolve (dest,1) != n || writer.error) { free (ip); return; }
    }
    int err = xg_walk (&fs,ip,reclaim,NULL);
    if (err) writer.error = err;
    else
    {
        xf_p32 (ip+20,0);
        xf_p16 (ip+26,1);
        xw_mark_inode (&writer,n,1,0);
        xw_put_inode (&writer,n,ip);
        changed = 1;
    }
    free (ip);
}

struct field { const char *name; int offset, width; };
static const struct field inode_fields[] = {
    {"mode",0,2},{"uid",2,2},{"gid",24,2},{"size",4,4},{"atime",8,4},{"ctime",12,4},
    {"mtime",16,4},{"dtime",20,4},{"links_count",26,2},{"blocks",28,4},{"flags",32,4},
    {"version",36,4},{"generation",100,4},{"file_acl",104,4},{"size_hi",108,4},
    {"uid_hi",120,2},{"gid_hi",122,2},{"extra_isize",128,2},{"crtime",144,4},{"projid",156,4},{0}
};
static const struct field super_fields[] = {
    {"inodes_count",0,4},{"blocks_count",4,4},{"r_blocks_count",8,4},{"free_blocks_count",12,4},
    {"free_inodes_count",16,4},{"mtime",44,4},{"wtime",48,4},{"mnt_count",52,2},{"max_mnt_count",54,2},
    {"state",58,2},{"errors",60,2},{"lastcheck",64,4},{"checkinterval",68,4},{"def_resuid",80,2},
    {"def_resgid",82,2},{"volume_name",120,16},{"last_mounted",136,64},{"last_orphan",232,4},
    {"default_mount_opts",256,4},{"mkfs_time",264,4},{"flags",352,4},{"error_count",404,4},{0}
};

static void
set_field (uint32_t n, unsigned char *ip, const char *key, const char *s)
{
    const struct field *f = n ? inode_fields : super_fields;
    if (key[0] == (n ? 'i' : 's') && key[1] == '_') key += 2;
    while (f->name && strcmp (key, f->name)) f++;
    if (!f->name || (n && f->offset + f->width > (int)fs.inode_size))
    { fprintf (stderr, "%s: invalid field specifier: %s\n", cmd, key); return; }
    unsigned char *p = ip + f->offset;
    if (f->width > 4)
    {
        memset (p, 0, f->width);
        memcpy (p, s, strnlen (s, f->width));
    }
    else
    {
        char *end;
        if (*s == '@') s++;
        uint64_t v = strtoull (s, &end, 0);
        if (!strcmp (s,"now")) v = writer.now;
        else if (!*s || *end) { fprintf (stderr, "%s: Couldn't parse '%s' for field %s.\n", cmd,s,key); return; }
        if (f->width == 2) xf_p16 (p, v); else xf_p32 (p, v);
        if (n && f->offset == 4) xw_set_size (ip, v);
        if (n && (f->offset == 2 || f->offset == 24)) xf_p16 (ip+(f->offset == 2 ? 120 : 122), v>>16);
    }
    if (n) xw_put_inode (&writer, n, ip);
    changed = 1;
}

static void
stats (int header)
{
    uint64_t dirs = 0;
    xs_super (&fs, stdout);
    for (unsigned g = 0; g < fs.groups; g++) dirs += xf_gd_count (&fs,g,GD_DIRS);
    printf ("Directories:              %" PRIu64 "\n", dirs);
    if (!header)
        for (unsigned g = 0; g < fs.groups; g++)
        {
            printf (" Group %2u: block bitmap at %" PRIu64 ", inode bitmap at %" PRIu64 ", inode table at %" PRIu64 "\n",
                    g, xf_gd_block (&fs,g,0), xf_gd_block (&fs,g,4), xf_gd_block (&fs,g,8));
            printf ("           %u free blocks, %u free inodes, %u used directories",
                    xf_gd_count (&fs,g,12), xf_gd_count (&fs,g,14), xf_gd_count (&fs,g,16));
            if (xw_lazy (&fs))
            {
                unsigned flags = xf_g16 (xf_gd (&fs,g)+GD_FLAGS);
                printf (", %u unused inodes\n           [",xf_gd_count (&fs,g,GD_UNUSED));
                if (flags & GF_INODE_UNINIT) fputs ("Inode not init, ",stdout);
                if (flags & GF_BLOCK_UNINIT) fputs ("Block not init, ",stdout);
                printf ("Checksum 0x%04x]",xf_g16 (xf_gd (&fs,g)+GD_CSUM));
            }
            putchar ('\n');
        }
}

struct check { int argc; char **argv; char path[4096]; };
static int
ncheck (struct entry *e, void *arg)
{
    struct check *q = arg;
    if (!e->ino || !strcmp (e->name,".") || !strcmp (e->name,"..")) return 0;
    for (int i = 1; i < q->argc; i++)
        if (strtoul (q->argv[i],NULL,0) == e->ino)
            printf ("%u\t%s/%s\n", e->ino, q->path, e->name);
    return 0;
}

static void
scan (int ac, char **av)
{
    struct check q = {ac,av,""};
    unsigned deleted = 0;
    int names = IS ("ncheck"), blocks = IS ("icheck");
    puts (names ? "Inode\tPathname" : blocks ? "Block\tInode number" : " Inode  Owner  Mode    Size      Blocks   Time deleted");
    uint32_t *results = xf_alloc (ac * sizeof *results);
    for (uint32_t n = 1; n && n <= fs.inodes; n++)
    {
        if ((names || blocks) && !xf_bit (xw_inode_map (&writer,(n-1)/fs.group_inodes),(n-1)%fs.group_inodes)) continue;
        unsigned char *ip = inode_get (n);
        if (!ip) break;
        if (names && S_ISDIR (xf_g16 (ip)))
        {
            pathname (n, q.path, sizeof q.path);
            directory (n, ncheck, &q);
        }
        else if (blocks)
        {
            for (int i = 1; i < ac; i++)
            {
                struct mapping m = {.search = strtoull (av[i],NULL,0)};
                xg_walk (data_device (), ip, map_visit, &m);
                if (m.found) results[i] = n;
                free (m.runs.run);
            }
        }
        else if (!names && xf_g32 (ip+20) && xf_g32 (ip+28))
        {
            time_t t = xf_g32 (ip+20);
            unsigned total = xf_g32 (ip+28)/(fs.bs/512), avail = 0;
            for (uint64_t i = 0; i < total && i < fs.blocks; i++)
                if (!xw_used (&writer, xf_file_block (data_device (),ip,i))) avail++;
            if (avail)
            {
                printf ("%6u %6u %6o %6" PRIu64 " %6u/%6u %s", n, owner (ip,0),xf_g16 (ip),xg_length (ip),avail,total,ctime (&t));
                deleted++;
            }
        }
        free (ip);
    }
    if (blocks)
        for (int i = 1; i < ac; i++)
        {
            printf ("%s\t",av[i]);
            if (results[i]) printf ("%u\n",results[i]); else puts ("<block not found>");
        }
    if (!blocks && !names) printf ("%u deleted inodes found.\n", deleted);
    free (results);
}

/* A range edit can free both data and blocks of the old map. Check
   ownership before the first edit and again on the staged result. */
static int ranges;
static int
check_allocation (void)
{
    struct xw_bits files, claimed;
    const char *why;
    int err = xv_look_at (&fs, &files, &claimed, &why, NULL);
    xw_bits_free (&files);
    xw_bits_free (&claimed);
    if (err && why) fprintf (stderr, "debugfs: %s\n", why);
    return err < 0 ? EIO : err;
}

/* Restrict these operations to ordinary files. Do not move system
   inodes, external attributes or data that need special accounting. */
static int
editable (uint32_t n, const unsigned char *ip)
{
    if (!ip || n < 11 || n < xf_g32 (fs.sb + SB_FIRST_INODE) ||
        n == xf_g32 (fs.sb + SB_JOURNAL_INODE) || n == xf_g32 (fs.sb + SB_ORPHAN_FILE) ||
        !S_ISREG (xf_g16 (ip)) || !xf_g16 (ip + 26) || xf_g32 (ip + 20) ||
        (xf_g32 (ip + 32) & ~(uint32_t) (0x80000 | 0x80 | 0x40 | 0x8)) ||
        (fs.ro_compat & (FR_QUOTA | FR_ORPHANS | 0x4000 | 0x1000)) ||
        (fs.incompat & FI_RECOVER) || fs.unchecked || xv_attributes_at (&fs, ip) ||
        !xf_bit (xw_inode_map (&writer, (n-1)/fs.group_inodes), (n-1)%fs.group_inodes) ||
        !xf_inode_whole (&fs, n, ip))
        return 0;
    if (fs.inode_size > 128)
    {
        unsigned off = 128 + xf_g16 (ip + 128);
        if (off > fs.inode_size || !xf_is_zero (ip + off, fs.inode_size - off)) return 0;
    }
    return 1;
}

static void
install_map (uint32_t n, unsigned char *ip, const struct xw_runs *data, uint64_t goal)
{
    uint64_t blocks = 0;
    for (size_t i = 0; i < data->n; i++)
        blocks += run_length (data->run[i]);
    if (xf_g32 (ip + 32) & 0x80000)
        blocks += xw_map_extents (&writer, n, ip, data, goal);
    else
    {
        struct xw_map map;
        memset (ip + 40, 0, 60);
        xw_map_begin (&map, &writer, ip, goal);
        for (size_t i = 0; i < data->n && !writer.error; i++)
        {
            struct xw_run r = data->run[i];
            for (unsigned j = 0; j < r.count && !writer.error; j++)
                xw_map_put (&map, (uint64_t) r.logical + j, r.at + j);
        }
        xw_map_end (&map);
        blocks += map.mapped;
    }
    if (blocks * (fs.bs / 512) > ((fs.ro_compat & FR_HUGE_FILE) ? 0xffffffffffffULL : UINT32_MAX))
        writer.error = EFBIG;
    if (!writer.error)
    {
        xw_set_blocks (&fs, ip, blocks);
        xw_put_inode (&writer, n, ip);
        changed = 1;
    }
}

/* Fill a gap or make a private copy of a run. Old-style maps cannot
   mark blocks as uninitialized, so write zeros to every new block. */
static void
new_blocks (struct xw_runs *data, uint64_t *goal, uint64_t first, uint64_t end,
            uint64_t source, int unwritten)
{
    unsigned char *buf = unwritten ? NULL : xf_alloc (fs.bs);
    for (uint64_t i = first; i < end && !writer.error; i++)
    {
        uint64_t block = xw_take (&writer, *goal);
        if (!block || writer.error) break;
        if (buf)
        {
            if (source && xf_read (&fs, source++, buf)) { writer.error = EIO; break; }
            xw_block (&writer, block, buf);
        }
        add_range (data, i, block, 1, unwritten);
        *goal = block + 1;
    }
    free (buf);
}

/* Both ends are inclusive. Copying a raw inode with pointers to the
   same blocks would leave two owners. Give the copy its own storage. */
static void
edit_runs (uint32_t n, unsigned char *ip, unsigned char *dest, uint64_t first, uint64_t last, int allocate)
{
    struct mapping m = { .edit = 1 };
    struct xw_runs data = {0};
    int extents = (xf_g32 (ip + 32) & 0x80000) != 0;
    uint64_t here = first, goal = fs.first;
    int change = 0;
    if (!ranges)
    {
        if (changed) writer.error = xw_write_groups (&writer);
        if (!writer.error) writer.error = check_allocation ();
        if (writer.error) return;
        ranges = 1;
    }
    int err = xg_walk_kind (&fs, ip, map_visit, &m, XG_UNWRITTEN);
    if (err || m.total * (fs.bs / 512) != (xf_g32 (ip + 28) | (uint64_t) xf_g16 (ip + 116) << 32))
    {
        writer.error = err ? err : EUCLEAN;
        goto done;
    }
    if (dest)
    {
        uint32_t links = xf_g16 (dest + 26);
        memcpy (dest, ip, fs.inode_size);
        xf_p16 (dest + 26, links);
    }
    else if (allocate)
    {
        if (last >= UINT32_MAX || (!extents && (!xg_length (ip) || last > (xg_length (ip) - 1) / fs.bs)))
            goto full;
        uint64_t need = last - first + 1;
        for (size_t i = 0; i < m.runs.n; i++)
        {
            struct xw_run r = m.runs.run[i];
            uint64_t end = (uint64_t) r.logical + run_length (r);
            if (end > first && r.logical <= last)
                need -= (end < last + 1 ? end : last + 1) - (r.logical > first ? r.logical : first);
        }
        if (!need) goto done;
        if (need > xw_free_blocks (&fs)) goto full;
    }
    for (size_t i = 0; i < m.runs.n && !writer.error; i++)
    {
        struct xw_run r = m.runs.run[i];
        uint64_t start = r.logical, end = start + run_length (r);
        int reserved = r.count > 32768;
        if (dest)
        {
            new_blocks (&data, &goal, start, end, r.at, reserved);
            continue;
        }
        if (allocate && here < start && here <= last)
        {
            new_blocks (&data, &goal, here, start < last + 1 ? start : last + 1, 0, extents);
            change = 1;
        }
        if (!allocate && end > first && start <= last)
        {
            uint64_t lo = first > start ? first : start, hi = last >= end - 1 ? end : last + 1;
            add_range (&data, start, r.at, lo - start, reserved);
            xw_mark_run (&writer, r.at + lo - start, hi - lo, 0);
            add_range (&data, hi, r.at + hi - start, end - hi, reserved);
            change = 1;
        }
        else
            add_range (&data, start, r.at, end - start, reserved);
        if (here < end) here = end;
        goal = r.at + end - start;
    }
    if (allocate && here <= last)
    {
        new_blocks (&data, &goal, here, last + 1, 0, extents);
        change = 1;
    }
    if (!writer.error && (dest || change))
    {
        for (size_t i = 0; !dest && i < m.maps.n; i++)
            xw_mark_run (&writer, m.maps.run[i].at, m.maps.run[i].count, 0);
        install_map (n, dest ? dest : ip, &data, goal);
    }
    goto done;
full:
    fprintf (stderr, "fallocate: Could not allocate block in ext2 filesystem while fallocating inode %u from %" PRIu64 " to %" PRIu64 "\n\n",
             n, first, last);
done:
    free (m.runs.run);
    free (m.maps.run);
    free (data.run);
}

static void
range_request (int ac, char **av)
{
    int copy = IS ("copy_inode"), allocate = IS ("fallocate");
    uint64_t blocks[2] = {0, UINT64_MAX};
    if (ac < 3 || ac > (copy ? 3 : 4))
    {
        fprintf (stderr, "%s: Usage: %s %s\n", av[0], av[0],
                 copy ? "<source file> <dest file>" : "<file> start_blk [end_blk]");
        return;
    }
    uint32_t n = resolve (av[1], 0), to = 0;
    if (!n) return;
    if (copy)
    {
        to = resolve (av[2], 0);
        if (!to || to == n) return;
    }
    else
    {
        for (int i = 2; i < ac; i++)
        {
            char *end;
            errno = 0;
            blocks[i-2] = strtoull (av[i], &end, 0);
            if (errno || end == av[i] || *end)
            {
                fprintf (stderr, "%s: Bad logical block - %s\n", av[0], av[i]);
                return;
            }
        }
        if (blocks[0] > blocks[1])
        {
            if (!allocate)
                fprintf (stderr, "%s: Invalid argument while truncating inode %u from %" PRIu64 " to %" PRIu64 "\n\n",
                         av[0], n, blocks[0], blocks[1]);
            else if (blocks[0] != blocks[1] + 1)
                fprintf (stderr, "fallocate: Could not allocate block in ext2 filesystem while fallocating inode %u from %" PRIu64 " to %" PRIu64 "\n\n",
                         n, blocks[0], blocks[1]);
            return;
        }
    }
    unsigned char *ip = inode_get (n), *dest = to ? inode_get (to) : NULL;
    if (!editable (n, ip) || (copy && (!editable (to, dest) || xg_length (dest) ||
        xf_g32 (dest + 28) || xf_g16 (dest + 116) || xf_g16 (dest + 26) != 1)))
        fprintf (stderr, "%s: %s\n", av[0], strerror (EOPNOTSUPP));
    else
        edit_runs (copy ? to : n, ip, dest, blocks[0], blocks[1], allocate);
    free (ip);
    free (dest);
}

static void
close_fs (void)
{
    int err = writer.error;
    if (fs.fd < 0) return;
    if (writable && changed && !err)
    {
        xf_p32 (fs.sb+SB_WTIME, writer.now);
        err = xw_write_groups (&writer);
        if (!err && ranges) err = check_allocation ();
        if (!err) err = xw_write_supers (&writer);
        if (!err && undo) err = undo_save (fs.fd, undo, 0);
        if (!err) err = xh_reserve (fs.fd);
        if (!err) err = xh_release (fs.fd);
    }
    if (err)
    {
        fprintf (stderr, "debugfs: %s while closing filesystem\n", strerror (err));
        ext_done (1);
    }
    xh_drop ();
    xw_free (&writer);
    xf_close (&fs);
    if (data_fs.fd >= 0) xf_close (&data_fs);
    data_source = NULL;
    free (device);
    free (undo);
    device = undo = NULL;
    ranges = changed = writable = catastrophic = 0;
}

static void
open_fs (const char *path, int how, uint64_t sb, uint32_t bs, int image, const char *z)
{
    if (fs.fd >= 0) { fprintf (stderr, "open: Filesystem already open\n"); return; }
    if (sb && !bs)
    { fprintf (stderr, "%s: if you specify the superblock, you must also specify the block size\n", path); return; }
    int checksum = 0;
    const char *why = image ? image_open (&fs,path) : xf_open (&fs,path,how,sb,bs,&checksum);
    if (why && checksum && !(how & XF_WRITE))
    {
        puts ("Checksum errors in superblock!  Retrying...");
        why = xf_open (&fs,path,how|XF_NO_CSUM,sb,bs,NULL);
    }
    why = ext_open_error (why);
    if (!why && bs && bs != fs.bs)
    { xf_close (&fs); why = "Filesystem has unexpected block size"; }
    if (!why && image && data_source)
    {
        data_fs = fs;
        data_fs.gdt = NULL;
        data_fs.fd = open (data_source,O_RDONLY|O_CLOEXEC);
        if (data_fs.fd < 0) { why = strerror (errno); xf_close (&fs); }
    }
    if (!why && (how & XF_WRITE) && (image || fs.ratio != 1 || fs.sb[SB_LOG_FLEX] >= 32 || fs.incompat & FI_MMP))
    { xf_close (&fs); why = "Unsupported feature(s)"; }
    if (!why && (how & XF_WRITE))
    {
        struct stat st;
        if (fstat (fs.fd,&st) || (S_ISREG (st.st_mode) && fs.blocks > (uint64_t)st.st_size/fs.bs) ||
            xm_use (path,NULL,0) & (XM_MOUNTED|XM_BUSY|XM_SWAP))
            why = "Device or resource busy";
        for (unsigned g = 0; !why && g < fs.groups; g++)
        {
            uint64_t table = xf_gd_block (&fs,g,GD_TABLE);
            if (!table || table >= fs.blocks || fs.table_blocks > fs.blocks-table ||
                !xf_gd_block (&fs,g,GD_BLOCK_MAP) || xf_gd_block (&fs,g,GD_BLOCK_MAP) >= fs.blocks ||
                !xf_gd_block (&fs,g,GD_INODE_MAP) || xf_gd_block (&fs,g,GD_INODE_MAP) >= fs.blocks)
                why = "Corrupt block group descriptor";
        }
        if (why) xf_close (&fs);
    }
    if (why) { fprintf (stderr, "debugfs: %s while trying to open %s\n",why,path); return; }
    device = savestring (path);
    image_mode = image;
    writable = how & XF_WRITE;
    cwd = root = 2;
    xw_init (&writer, &fs);
    writer.first = 1;
    if (writable)
    {
        xh_begin (fs.bs);
        if (z)
        {
            undo = savestring (z);
            printf ("Overwriting existing filesystem; this can be undone using the command:\n    e2undo %s %s\n\n",z,path);
        }
    }
}

static void
journal_info (int details)
{
    unsigned n = xf_g32 (fs.sb+SB_JOURNAL_INODE);
    if (!n || !(fs.compat & FC_HAS_JOURNAL))
    { fputs ("logdump: filesystem has no journal\n",stderr); return; }
    unsigned char *ip = inode_get (n), *buf = xf_alloc (fs.bs);
    uint64_t head = ip ? xf_file_block (data_device (),ip,0) : 0;
    if (!head || xf_read (data_device (),head,buf) || xf_b32 (buf) != 0xc03b3998)
        fputs ("logdump: cannot read journal superblock\n",stderr);
    else
    {
        if (details) { xs_journal (&fs,cmd); putchar ('\n'); }
        printf ("Journal starts at block %u, transaction %u\n",xf_b32 (buf+28),xf_b32 (buf+24));
    }
    free (ip);
    free (buf);
}

/* Resolve a block argument in the filesystem or within a file. */
static void
block_request (int ac, char **av, int zap)
{
    uint64_t offset = 0, length = fs.bs, bit = UINT64_MAX, pattern = 0;
    const char *path = NULL;
    if (ac < 2) return;
    for (int i = 1; i < ac-1; i++)
    {
        const char *opt = av[i];
        if (!strcmp (opt,"-x")) continue;
        if (++i >= ac-1) return;
        char *end;
        if (!strcmp (opt,"-f")) { path = av[i]; continue; }
        uint64_t v = strtoull (av[i],&end,0);
        if (*end || !*av[i]) return;
        if (!strcmp (opt,"-o")) offset = v;
        else if (!strcmp (opt,"-l")) length = v;
        else if (!strcmp (opt,"-p")) pattern = v;
        else if (!strcmp (opt,"-b")) bit = v;
        else return;
    }
    char *end;
    uint64_t at = strtoull (av[ac-1],&end,0);
    if (*end || !*av[ac-1]) return;
    if (path)
    {
        unsigned char *ip = inode_get (resolve (path,0));
        if (!ip) return;
        at = xf_file_block (data_device (),ip,at);
        free (ip);
        if (!at) return;
    }
    if (at >= fs.blocks || offset > fs.bs || length > fs.bs-offset ||
        (bit != UINT64_MAX && bit >= fs.bs*8)) return;
    unsigned char *buf = xf_alloc (fs.bs);
    if (xf_read (data_device (),at,buf)) fprintf (stderr,"%s: cannot read block\n",cmd);
    else if (!zap) hexdump (buf,fs.bs);
    else
    {
        if (bit != UINT64_MAX) buf[bit/8] ^= 1u << (bit%8);
        else memset (buf+offset,pattern,length);
        xw_block (&writer,at,buf);
        changed = 1;
    }
    free (buf);
}

/* Expand a linear directory whose block map still fits in the inode. */
static void
grow_dir (uint32_t n)
{
    unsigned char *ip = inode_get (n);
    if (!ip) return;
    unsigned flags = xf_g32 (ip+32);
    uint64_t count = xg_length (ip)/fs.bs;
    if (!S_ISDIR (xf_g16 (ip)) || (flags & (0x1000|0x10000000)) || xf_g32 (ip+104) ||
        !count || count >= fs.blocks || count > 65536 || xg_length (ip)%fs.bs ||
        (flags & 0x80000 ? xf_g16 (ip+46) != 0 : count >= 12))
    { fprintf (stderr,"expand_dir: unsupported directory map\n"); free (ip); return; }
    struct xw_runs runs = {0};
    uint64_t goal = 0;
    for (uint32_t i = 0; i < count; i++)
    {
        uint64_t b = xf_file_block (&fs,ip,i);
        if (!b) { writer.error = EUCLEAN; goto end; }
        if (flags & 0x80000) xw_add_run (&runs,i,b,1);
        goal = b+1;
    }
    uint64_t block = xw_take (&writer,goal);
    if (!block) goto end;
    unsigned char *empty = xf_alloc (fs.bs);
    xf_p16 (empty+4,xw_dir_room (&fs));
    xw_dir_csum (&fs,n,ip,empty);
    xw_block (&writer,block,empty);
    free (empty);
    uint64_t extra = 0;
    if (flags & 0x80000)
    {
        xw_add_run (&runs,count,block,1);
        extra = xw_map_extents (&writer,n,ip,&runs,block+1);
    }
    else xf_p32 (ip+40+4*count,block);
    xw_set_size (ip,(count+1)*fs.bs);
    xw_set_blocks (&fs,ip,count+1+extra);
    xw_put_inode (&writer,n,ip);
    changed = 1;
end:
    free (runs.run);
    free (ip);
}

static int
request (int ac, char **av)
{
    if (!ac || *av[0] == '#') return 0;
    static const struct { const char *alias, *name; } aliases[] = {
        {"open_filesys","open"}, {"close_filesys","close"}, {"e2freefrag","freefrag"},
        {"change_root_directory","chroot"}, {"change_working_directory","cd"},
        {"show_inode_info","stat"}, {"ex","dump_extents"}, {"print_working_directory","pwd"},
        {"undelete","undel"}, {"expand","expand_dir"}, {"dump_inode","dump"}, {"htree","htree_dump"},
        {"truncate","punch"},
        {"hash","dx_hash"}, {"zap","zap_block"}, {"bd","block_dump"}, {"lq","list_quota"},
        {"gq","get_quota"}, {"id","inode_dump"}, {"orphan","orphan_inodes"}, {"lr","help"},
        {NULL,NULL}
    };
    cmd = av[0];
    for (int k = 0; aliases[k].alias; k++)
        if (!strcmp (cmd,aliases[k].alias)) { cmd = aliases[k].name; break; }
    if (IS ("q") || IS ("quit") || IS ("exit")) return -1;
    if (IS ("help") || IS ("?") || IS ("list_requests"))
    {
        puts ("Available debugfs requests:\nopen close params stats feature pwd cd chroot ls stat imap blocks bmap\ncat dump dirsearch testb testi ffb ffi ncheck icheck lsdel freefrag\nwrite mkdir symlink ln unlink rm rmdir punch truncate fallocate copy_inode sif ssv ea_list ea_get ea_set ea_rm quit");
        return 0;
    }
    if (IS ("open") && ac > 1)
    {
        int how = 0, img = 0;
        unsigned bs = 0;
        uint64_t sb = 0;
        const char *z = NULL;
        if (fs.fd >= 0) { fputs ("open: Filesystem already open\n",stderr); return 0; }
        for (int k = 1; k < ac-1; k++)
        {
            if (!strcmp (av[k],"-w")) how |= XF_WRITE;
            else if (!strcmp (av[k],"-i")) img = 1;
            else if (!strcmp (av[k],"-n")) how |= XF_NO_CSUM;
            else if (!strcmp (av[k],"-c")) catastrophic = 1;
            else if (!strcmp (av[k],"-f")) how |= XF_FORCE;
            else if (!strcmp (av[k],"-D")) continue;
            else if (k+1 < ac-1 && !strcmp (av[k],"-b")) bs = strtoul (av[++k],NULL,0);
            else if (k+1 < ac-1 && !strcmp (av[k],"-s")) sb = strtoul (av[++k],NULL,0);
            else if (k+1 < ac-1 && !strcmp (av[k],"-z")) z = av[++k];
            else if (k+1 < ac-1 && !strcmp (av[k],"-d")) data_source = av[++k];
            else return 0;
        }
        if (sb && bs && sb > INT64_MAX/bs) return 0;
        open_fs (av[ac-1],catastrophic ? how & ~XF_WRITE : how,sb,bs,img,z);
        data_source = NULL;
        return 0;
    }
    if (IS ("params") || IS ("show_debugfs_params"))
    {
        if (device) printf ("Open mode: %s\n", (writable || catastrophic == 2) ? "read-write" : "read-only");
        printf ("Filesystem in use: %s\n", device ? device : "--none--");
        return 0;
    }
    if (IS ("lcd") && ac == 2) { if (chdir (av[1])) perror ("lcd"); return 0; }
    if (IS ("supported_features"))
    {
        puts ("Supported features: dir_prealloc imagic_inodes has_journal ext_attr resize_inode dir_index sparse_super2 fast_commit stable_inodes orphan_file filetype needs_recovery journal_dev meta_bg extent 64bit mmp flex_bg ea_inode metadata_csum_seed large_dir inline_data encrypt casefold sparse_super large_file huge_file uninit_bg dir_nlink extra_isize quota bigalloc metadata_csum read-only project shared_blocks verity orphan_present\n journal_incompat_revoke journal_64bit journal_async_commit journal_checksum_v2 journal_checksum_v3 FEATURE_I5");
        return 0;
    }
    if (IS ("dx_hash") && ac >= 2)
    {
        const unsigned char *name = (unsigned char *)av[ac-1];
        int kind = device ? fs.sb[SB_HASH] : 0;
        if (ac >= 4 && !strcmp (av[1],"-h"))
            kind = !strcmp (av[2],"half_md4") ? 1 : !strcmp (av[2],"tea") ? 2 : atoi (av[2]);
        uint32_t major = xn_hash (fs.sb,name,strlen ((const char *)name),kind,0), minor = 0;
        if (kind == 1 || kind == 2)
        {
            uint32_t sum[] = {0x67452301,0xefcdab89,0x98badcfe,0x10325476}, words[8];
            if (!xf_is_zero (fs.sb+SB_HASH_SEED,16))
                for (int i = 0; i < 4; i++) sum[i] = xf_g32 (fs.sb+SB_HASH_SEED+4*i);
            size_t len = strlen ((const char *)name), step = kind == 1 ? 32 : 16;
            for (size_t pos = 0; pos < len; pos += step)
            {
                xn_words (name+pos,len-pos,0,words,step/4);
                if (kind == 1) xn_md4 (sum,words); else xn_tea (sum,words);
            }
            minor = sum[kind == 1 ? 2 : 1];
        }
        printf ("Hash of %s is 0x%x (minor 0x%x)\n",name,major,minor);
        return 0;
    }
    if (fs.fd < 0 && !device && !IS ("ls") && !IS ("stat") && !IS ("stats") &&
        !IS ("pwd") && !IS ("close") && !IS ("cat") && !IS ("blocks") && !IS ("imap") &&
        !IS ("mkdir") && !IS ("write") && !IS ("rm") && !IS ("feature") && !IS ("cd"))
    { fprintf (stderr,"debugfs: Command not found %s\n",cmd); return 1; }
    if (fs.fd < 0) { fprintf (stderr, "%s: Filesystem not open\n", cmd); return 0; }
    if (IS ("close")) { close_fs (); return 0; }
    if (IS ("dirsearch") && ac != 3) { fputs ("Usage: dirsearch dir filename\n",stderr); return 0; }
    if (IS ("testb") && ac > 1 && strtoull (av[1],NULL,0) < fs.first)
    { fprintf (stderr,"testb: Invalid block number %s\n",av[1]); return 0; }
    int sif = IS ("sif") || IS ("set_inode_field"), ssv = IS ("ssv") || IS ("set_super_value");
    int create = IS ("mkdir") || IS ("rm") || IS ("rmdir") || IS ("unlink");
    int two = IS ("write") || IS ("symlink") || IS ("ln") || IS ("link");
    int mark = IS ("setb") || IS ("freeb") || IS ("seti") || IS ("freei");
    if (catastrophic && (IS ("testi") || IS ("testb") || mark))
    { fprintf (stderr,"%s: Filesystem bitmaps not loaded\n",cmd); return 0; }
    if (catastrophic && (IS ("ffi") || IS ("find_free_inode")))
    { fputs ("ext2fs_new_inode: Inode bitmap not loaded \n",stderr); return 0; }
    if (catastrophic && (IS ("ffb") || IS ("find_free_block")))
    {
        fputs ("Free blocks found: ",stdout);
        fflush (stdout);
        fputs ("ext2fs_new_block: Block bitmap not loaded \n",stderr);
        return 0;
    }
    int range = IS ("punch") || IS ("fallocate") || IS ("copy_inode");
    if (!writable && (range || create || two || sif || ssv || mark || IS ("undel") || IS ("zap_block") || IS ("expand_dir") || IS ("mknod") || IS ("ea_set") || IS ("ea_rm") || IS ("clri")))
    { fprintf (stderr, "%s: Filesystem opened read/only\n",range ? av[0] : cmd); return 0; }
    if (range) range_request (ac, av);
    else if ((create && ac == 2) || (two && ac == 3))
        modify_dir (IS ("symlink") ? av[1] : av[ac-1], two ? av[IS ("symlink") ? 2 : 1] : NULL,0);
    else if (IS ("mknod") && ac == 3 && !strcmp (av[2],"p")) modify_dir (av[1],av[2],0);
    else if (IS ("mknod") && ac == 5 && (!strcmp (av[2],"b") || !strcmp (av[2],"c")))
    {
        char *end1, *end2;
        uint64_t ma = strtoull (av[3],&end1,0), mi = strtoull (av[4],&end2,0);
        if (!*end1 && !*end2 && ma < 4096 && mi < (1u<<20))
            modify_dir (av[1],av[2],(ma<<8) | (mi&255) | ((mi&~255u)<<12));
    }
    else if (IS ("undel") && (ac == 2 || ac == 3)) recover (av[1],ac == 3 ? av[2] : NULL);
    else if (IS ("expand_dir") && ac == 2) grow_dir (resolve (av[1],0));
    else if (IS ("logdump")) journal_info (ac > 1 && strchr (av[1],'S'));
    else if (ssv && ac == 3) set_field (0,fs.sb,av[1],av[2]);
    else if (IS ("set_current_time") && ac == 2)
    {
        struct tm tm = {0};
        if (!strcmp (av[1],"now")) writer.now = time (NULL);
        else if (*av[1] == '@') writer.now = strtoll (av[1]+1,NULL,0);
        else if (strptime (av[1],"%Y%m%d%H%M%S",&tm)) writer.now = mktime (&tm);
        char *when = ctime (&writer.now);
        if (when) printf ("Setting current time to %s\n",when);
    }
    else if (IS ("dump_mmp"))
    {
        if (fs.incompat & FI_MMP) xs_mmp (&fs,cmd,device);
        else fputs ("dump_mmp: MMP: not active on this filesystem.\n",stderr);
    }
    else if (IS ("orphan_inodes"))
    {
        if (!xf_g32 (fs.sb+SB_LAST_ORPHAN)) puts ("Orphan inode list empty");
        if (fs.compat & FC_ORPHAN_FILE) printf ("Dumping orphan file inode %u:\n",xf_g32 (fs.sb+SB_ORPHAN_FILE));
    }
    else if ((IS ("get_quota") || IS ("list_quota")) && !(fs.ro_compat & FR_QUOTA))
        fprintf (stderr,"%s: quota feature not enabled\n",cmd);
    else if (IS ("htree_dump") && ac == 2)
    {
        unsigned char *ip = inode_get (resolve (av[1],0));
        if (ip && !S_ISDIR (xf_g16 (ip))) fprintf (stderr, "%s: Not a directory\n", av[0]);
        else if (ip && !(xf_g32 (ip+32)&0x1000)) fprintf (stderr, "%s: Not a hash-indexed directory\n", av[0]);
        free (ip);
    }
    else if (IS ("stats") || IS ("show_super_stats")) stats (ac > 1 && !strcmp (av[1],"-h"));
    else if (IS ("feature") || IS ("features"))
    {
        fputs ("Filesystem features:", stdout);
        xf_show_names (stdout,fs.compat,xf_compat_names,"FEATURE_C");
        xf_show_names (stdout,fs.incompat,xf_incompat_names,"FEATURE_I");
        xf_show_names (stdout,fs.ro_compat,xf_ro_names,"FEATURE_R");
        putchar ('\n');
    }
    else if (IS ("dump_unused"))
    {
        unsigned char *buf = xf_alloc (fs.bs);
        for (uint64_t b = fs.first; b < fs.blocks; b++)
            if (!xw_used (&writer,b))
            {
                if (writer.error || xf_read (data_device (),b,buf)) break;
                if (xf_is_zero (buf,fs.bs)) continue;
                printf ("\nUnused block %" PRIu64 " contains non-zero data:\n\n",b);
                if (fwrite (buf,1,fs.bs,stdout) != fs.bs) break;
            }
        free (buf);
    }
    else if (IS ("freefrag")) ext_frag (&fs,device,ac == 3 ? strtoull (av[2],NULL,0) : 0);
    else if (IS ("pwd"))
    {
        char path[4096];
        pathname (cwd,path,sizeof path);
        printf ("[pwd]   INODE: %6u  PATH: %s\n",cwd,path);
        pathname (root,path,sizeof path);
        printf ("[root]  INODE: %6u  PATH: %s\n",root,path);
    }
    else if (IS ("ls") || IS ("list_directory"))
    {
        struct listing l = {0};
        uint32_t n = cwd;
        for (int i = 1; i < ac; i++)
            if (*av[i] == '-')
            {
                l.pretty |= !!strchr (av[i],'p');
                l.longform |= !!strchr (av[i],'l');
                l.checksum |= !!strchr (av[i],'c');
                l.deleted |= !!strchr (av[i],'d');
                const char *bad = av[i]+1+strspn (av[i]+1,"cdlpr");
                if (*bad)
                {
                    fprintf (stderr,"ls: invalid option -- '%c'\nUsage: ls [-c] [-d] [-l] [-p] [-r] file\n",*bad);
                    return 0;
                }
            }
            else n = resolve (av[i],0);
        if (n)
        {
            if (image_mode && data_fs.fd < 0)
            {
                fputs ("Attempt to read block from filesystem resulted in short read \n",stderr);
                putchar ('\n');
                return 0;
            }
            int r = directory (n,list_entry,&l);
            putchar ('\n');
            if (r < 0) fprintf (stderr,"%s: Ext2 inode is not a directory \n",av[ac-1]);
        }
    }
    else if (IS ("lsdel") || IS ("list_deleted_inodes") || IS ("icheck") || IS ("ncheck")) scan (ac,av);
    else if (IS ("ffi") || IS ("find_free_inode")) printf ("Free inode found: %u\n",xw_take_inode (&writer));
    else if (IS ("ffb") || IS ("find_free_block"))
    {
        uint64_t count = ac > 1 ? strtoull (av[1],NULL,0) : 1;
        fputs ("Free blocks found: ",stdout);
        for (uint64_t i = ac > 2 ? strtoull (av[2],NULL,0) : fs.first; count && i < fs.blocks; i++)
            if (!xw_used (&writer,i)) { printf ("%" PRIu64 " ", i); count--; }
        putchar ('\n');
    }
    else if (ac >= 2 && (IS ("testb") || IS ("testi") || mark))
    {
        int ino = cmd[strlen (cmd)-1] == 'i';
        uint64_t start = ino ? resolve (av[1],0) : strtoull (av[1],NULL,0);
        uint64_t count = ac > 2 ? strtoull (av[2],NULL,0) : 1;
        for (uint64_t i = start; count && (ino ? i && i <= fs.inodes : i < fs.blocks); i++,count--)
        {
            if (mark)
            {
                if (ino) xw_mark_inode (&writer,i,*cmd == 's',0);
                else xw_mark (&writer,i,*cmd == 's');
                changed = 1;
            }
            else if (ino) printf ("Inode %" PRIu64 " is %s\n",i,xf_bit (xw_inode_map (&writer,(i-1)/fs.group_inodes),(i-1)%fs.group_inodes) ? "marked in use" : "not in use");
            else printf ("Block %" PRIu64 " %s\n",i,xw_used (&writer,i) ? "marked in use" : "not in use");
        }
    }
    else if (IS ("bdump") || IS ("block_dump") || IS ("zap_block")) block_request (ac,av,IS ("zap_block"));
    else if (IS ("rdump") && ac >= 3)
    {
        const char *dest = av[ac-1];
        int fd = open (dest, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        if (fd < 0)
        {
            if (errno == ENOTDIR) fprintf (stderr, "rdump: %s is not a directory\n", dest);
            else fprintf (stderr, "rdump: %s while statting %s\n", strerror (errno), dest);
            return 0;
        }
        struct tree_walk w = {av[ac-1],0,1,fd};
        for (int j = 1; j < ac-1; j++)
        {
            uint32_t n = resolve (av[j],0);
            const char *base = strrchr (av[j],'/');
            base = base ? base+1 : av[j];
            if (!n) continue;
            if (!*base || !strcmp (base,".")) directory (n,walk_child,&w);
            else if (strlen (base) < 256)
            {
                unsigned char data[8] = {0};
                struct entry e = {.ino=n,.p=data};
                strcpy (e.name,base);
                data[6] = strlen (base);
                walk_child (&e,&w);
            }
        }
        close (fd);
    }
    else if (IS ("stat") || IS ("cd") || IS ("chroot") || IS ("imap") || IS ("blocks") ||
             IS ("cat") || IS ("dump") || IS ("bmap") || IS ("dirsearch") || IS ("filefrag") ||
             IS ("dump_extents") || IS ("extents") || IS ("idump") || IS ("inode_dump") ||
             IS ("ea_list") || IS ("ea_get") || IS ("ea_set") || IS ("ea_rm") || IS ("clri") || sif)
    {
        int i = 1;
        while (i < ac && *av[i] == '-') i++;
        int need = sif || IS ("ea_set") ? 3 : IS ("dump") || IS ("bmap") || IS ("dirsearch") || IS ("ea_get") || IS ("ea_rm") ? 2 : 1;
        if (ac-i < need || (IS ("stat") && ac != 2)) { fprintf (stderr,"%s: Usage: %s <file>\n",cmd,cmd); return 0; }
        uint32_t n = resolve (av[i],0);
        unsigned char *ip = inode_get (n);
        if (!ip) return 0;
        if (IS ("stat")) inode_stat (n,ip);
        else if (IS ("cd") || IS ("chroot"))
        {
            if (!S_ISDIR (xf_g16 (ip))) fprintf (stderr,"%s: Ext2 inode is not a directory \n",av[i]);
            else if (IS ("cd")) cwd = n;
            else root = n;
        }
        else if (IS ("imap"))
        {
            unsigned g = (n-1)/fs.group_inodes;
            uint64_t off = (uint64_t)((n-1)%fs.group_inodes)*fs.inode_size;
            printf ("Inode %u is part of block group %u\n\tlocated at block %" PRIu64 ", offset 0x%04x\n",n,g,
                    xf_gd_block (&fs,g,GD_TABLE)+off/fs.bs,(unsigned)(off%fs.bs));
        }
        else if (IS ("cat") || IS ("dump")) contents (ip,IS ("cat") ? NULL : av[i+1],i>1);
        else if (IS ("dirsearch")) { struct lookup l = {av[i+1],0,1}; directory (n,find_name,&l); }
        else if (IS ("bmap"))
        {
            int reserved;
            uint64_t at = xf_file_block_info (data_device (), ip, strtoull (av[i+1],NULL,0), &reserved);
            printf ("%" PRIu64 "%s\n", at, reserved ? " (uninit)" : "");
        }
        else if (IS ("idump") || IS ("inode_dump")) hexdump (ip,fs.inode_size);
        else if (sif) set_field (n,ip,av[i+1],av[i+2]);
        else if (IS ("clri")) { memset (ip,0,fs.inode_size); xw_put_inode (&writer,n,ip); changed = 1; }
        else if (!strncmp (cmd,"ea_",3)) attributes (n,ip,need > 1 ? av[i+1] : NULL,need == 3 ? av[i+2] : NULL,
                                                    IS ("ea_set") || IS ("ea_rm"), i > 1 ? av[1][1] : 0);
        else if (IS ("filefrag") && S_ISDIR (xf_g16 (ip)) && (i == 1 || !strchr (av[1],'d')))
        {
            struct tree_walk w = {av[i],0,i>1 && strchr (av[1],'r'),-1};
            directory (n,walk_child,&w);
            putchar ('\n');
        }
        else show_map (ip,av[i],IS ("blocks") ? 1 : IS ("filefrag") ? 3 : 2);
        free (ip);
    }
    else { fprintf (stderr,"debugfs: Command not found %s\n",cmd); return 1; }
    return 0;
}

static int
parse_line (char *line)
{
    char *av[256], *p = line;
    int ac = 0;
    while (*p)
    {
        while (isspace ((unsigned char)*p)) p++;
        if (!*p) break;
        if (ac == 255) return 1;
        char *out = av[ac++] = p;
        int quote = 0;
        while (*p && (quote || !isspace ((unsigned char)*p)))
        {
            if (*p == '"') { quote = !quote; p++; }
            else *out++ = *p++;
        }
        if (*p) p++;
        *out = 0;
    }
    av[ac] = NULL;
    return request (ac,av);
}

static void
run (int argc, char **argv)
{
    bos_getopt g;
    int c, how = 0, image = 0, cat = 0;
    uint64_t sb = 0;
    uint32_t bs = 0;
    const char *one = NULL, *file = NULL, *z = NULL;
    fputs ("debugfs " XF_VERSION "\n",stderr);
    ext_options (&g,argc,argv,"b:s:f:R:d:inDVwz:c");
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c)
        {
        case 'b': case 's': {
            char *end;
            uint64_t v = strtoull (g.optarg,&end,0);
            if (*end || v > UINT32_MAX)
            { fprintf (stderr,"debugfs: Bad %s - %s\n", c == 'b' ? "block size" : "superblock block number",g.optarg); _exit (1); }
            if (c == 'b') bs = v; else sb = v;
            break;
        }
        case 'w': how |= XF_WRITE; break;
        case 'n': how |= XF_NO_CSUM; break;
        case 'c': cat = 1; break;
        case 'i': image = 1; break;
        case 'D': break;
        case 'd': data_source = g.optarg; break;
        case 'z': z = g.optarg; break;
        case 'R': one = g.optarg; break;
        case 'f': file = g.optarg; break;
        case 'V': fputs ("\tUsing EXT2FS Library version 1.47.2\n",stderr); return;
        default:
            fputs ("debugfs: Usage: debugfs [-b blocksize] [-s superblock] [-f cmd_file] [-R request] [-d data_source_device] [-i] [-n] [-D] [-V] [[-w] [-z undo_file] [-c]] [device]\n",stderr);
            _exit (1);
        }
    catastrophic = cat ? (how & XF_WRITE ? 2 : 1) : 0;
    if (g.noperands && data_source && !image)
        fprintf (stderr,"%s: The -d option is only valid when reading an e2image file\n",g.operands[0]);
    else if (g.noperands) open_fs (g.operands[0],cat ? how & ~XF_WRITE : how,sb,bs,image,z);
    int status = 0;
    if (one) status = parse_line (savestring (one)) > 0;
    else
    {
        FILE *in = !file || !strcmp (file,"-") ? stdin : fopen (file,"r");
        if (!in) { perror (file); _exit (1); }
        char line[65536];
        for (;;)
        {
            if (!file) { fputs ("debugfs:  ",stdout); fflush (stdout); }
            if (!fgets (line,sizeof line,in)) break;
            if (!strchr (line,'\n') && !feof (in)) { status = 1; break; }
            if (file) fputs ("debugfs: ",stdout);
            if (file || !isatty (fileno (in))) fputs (line,stdout);
            fflush (stdout);
            int r = parse_line (line);
            fflush (stdout);
            if (r < 0) break;
            if (file) status += r;
            if (writer.error) break;
        }
    }
    close_fs ();
    ext_done (status);
}

int debugfs_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, run);
}
char *debugfs_doc[] = {
    "Inspect ext filesystems or edit them with -w. Read commands with -f or run one with -R.",
    "punch FILE FIRST [LAST] (also truncate) removes blocks without changing the file size.",
    "fallocate FILE FIRST LAST fills holes. Both endpoints count, starting at block zero.",
    "copy_inode SOURCE DEST needs an empty regular file and makes an independent copy.",
    NULL
};
struct builtin debugfs_struct = {
    "debugfs", debugfs_builtin, BUILTIN_ENABLED, debugfs_doc,
    "debugfs [-wcinDV] [-b size] [-s super] [-R request] [-f file] [device]", 0
};
