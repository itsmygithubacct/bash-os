/* SPDX-License-Identifier: MIT */
/* ls, and what dir and vdir call. Bash OS has an earlier version of this file.
 *
 * Written from general knowledge of ls and from what ls of Debian prints, and compared with the
 * coreutils manual afterwards. */
#include <config.h>

#include "own.h"

#include <dirent.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <grp.h>
#include <langinfo.h>
#include <linux/limits.h> /* XATTR_LIST_MAX */
#include <pwd.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/xattr.h>
#include <time.h>
#include <wchar.h>

#include "block-size.h"
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wshadow"
#pragma GCC diagnostic ignored "-Wformat-truncation"
#include "date-format.h"
#pragma GCC diagnostic pop
#include "digit-group.h"
#include "file-mode-string.h"
#include "gnu-quotearg.h"
#include "shim-prog-name.h"

typedef enum { ONE, LONG, DOWN, ACROSS, COMMAS } Layout;
typedef enum { BY_NAME, BY_NOTHING, BY_SIZE, BY_TIME, BY_VERSION, BY_EXTENSION, BY_WIDTH } Order;
typedef enum { MODIFIED, ACCESSED, CHANGED, BORN } Clock;
typedef enum { NO_MARK, SLASH, FILE_TYPE, CLASSIFY } Marks;
typedef enum { LINK_UNSET, LINK_STAYS, LINK_TO_DIR, LINK_OPERAND, LINK_ALWAYS } Links;

/* In the order of their names in LS_COLORS */
typedef enum {
    HUE_BLOCK_DEVICE, HUE_CAPABILITY, HUE_CHARACTER_DEVICE, HUE_CLEAR_LINE, HUE_FOLDER, HUE_DOOR, HUE_CODE_END, HUE_PROGRAM,
    HUE_PLAIN_FILE, HUE_CODE_START, HUE_SYMLINK, HUE_MANY_NAMES, HUE_NO_TARGET, HUE_OTHER_TEXT, HUE_BROKEN_LINK, HUE_OPEN_FOLDER,
    HUE_PIPE, HUE_CODE_STOP, HUE_NOTHING, HUE_AS_GROUP, HUE_SOCKET, HUE_KEEPS_FILES, HUE_AS_OWNER, HUE_OPEN_KEEPS_FILES, HUES
} Hue;

typedef struct { char *text; size_t length; } Value; /* It can have null bytes. TEXT is NULL if there is none. */

typedef struct Suffix {
    struct Suffix *next; /* the one before it in LS_COLORS */
    Value name, value;
    bool exact; /* another one differs only in its letters' case */
} Suffix;

typedef struct {
    char *name, *shown, *target, *context;
    size_t cut;       /* for -v: where the suffix of NAME starts */
    char *key;        /* of NAME for strcmp, only while they are sorted */
    size_t width;     /* of SHOWN. -1 stays what it is, and takes one away from what is added. */
    struct stat st;   /* st_mode has only the type unless KNOWN */
    struct timespec when;
    mode_t target_mode;
    bool known, timed, quoted, target_known, acl, labelled, is_dir;
} File;

typedef struct { File *list; size_t count, room; } Files;
typedef struct { size_t inode, blocks, links, owner, group, author, context, major, minor, size, time; } Widths;

typedef struct Dir {
    struct Dir *next;
    char *name;
    bool operand;
} Dir;

typedef struct Place { struct Place *outer; dev_t dev; ino_t ino; Dir *until; } Place;
typedef struct { unsigned id; char *name; } Account; /* NAME is NULL if it has none */
typedef struct { Account *list; size_t count, room; } Accounts; /* sorted by ID */
typedef struct Pattern { struct Pattern *next; const char *text; } Pattern;

typedef struct {
    Layout layout;
    Order order;
    Clock clock;
    Marks marks;
    Links links;
    int style; /* BL_Q_... */
    bool all, almost, backups, reverse, dirs_first, as_files, recursive, numeric, no_owner, no_group, author, context;
    bool inode, blocks, hidden_marks, zero, dired, colors, hyperlinks;
    struct bos_block_size unit, file_unit; /* for blocks, and for the sizes */
    long width, tab;
    char *old_time, *new_time; /* formats */
    char *months[12]; /* all as wide as the widest, or none */
    char *dated[2][12]; /* the formats with the months in them, as they are needed */
    Pattern *ignored, *hidden;
    Value color[HUES], end; /* and what ends a color */
    Suffix *suffixes;
    bool link_as_target;

    Files files;
    Widths widths;
    Dir *dirs;
    Place *places;
    Accounts users, groups;
    struct timespec now;
    char *host;
    char *real; /* the folder being shown, for hyperlinks */
    bl_buf out, dired_names, dired_dirs;
    size_t written, uncounted; /* bytes, and those of them that only color */
    size_t line;               /* where a line of -l starts, or its part after the owners */
    bool any_quoted, any_color, shown_before;
    int status;
} Ls;

/* --- output -------------------------------------------------------------- */

static void put(Ls *ls, const char *text, size_t n)
{
    bl_buf_add(&ls->out, text, n);
    if (ls->out.n > 32768) {
        fwrite(ls->out.p, 1, ls->out.n, stdout);
        ls->written += ls->out.n;
        ls->out.n = 0;
    }
}

static void puts_(Ls *ls, const char *text) { put(ls, text, strlen(text)); }
static void put1(Ls *ls, char c) { put(ls, &c, 1); }
static void end_line(Ls *ls) { put1(ls, ls->zero ? '\0' : '\n'); }

static void blanks(Ls *ls, size_t n)
{
    while (n--)
        put1(ls, ' ');
}

/* N in digits, and how many they are */
static size_t decimal(char *out, uint64_t n)
{
    char digits[24], *p = digits + sizeof digits;
    do
        *--p = (char)('0' + n % 10);
    while (n /= 10);
    size_t length = (size_t)(digits + sizeof digits - p);
    memcpy(out, p, length);
    out[length] = '\0';
    return length;
}

static size_t digits_of(uint64_t n)
{
    size_t length = 1;
    while (n /= 10)
        length++;
    return length;
}

/* TEXT, which has a WIDTH, in a field. */
static void field(Ls *ls, const char *text, size_t width, size_t room, bool right)
{
    size_t rest = room > width ? room - width : 0;
    blanks(ls, right ? rest : 0);
    puts_(ls, text);
    blanks(ls, right ? 0 : rest);
}

static void flush(Ls *ls)
{
    if (ls->out.n)
        fwrite(ls->out.p, 1, ls->out.n, stdout);
    ls->written += ls->out.n;
    ls->out.n = 0;
    fflush(stdout);
}

/* A message about a file. One given as an operand makes for a worse status. */
static void wrong(Ls *ls, bool operand, const char *what, const char *name)
{
    int error = errno;
    char *quoted = bos_quoteaf(name);
    flush(ls);
    builtin_error("%s %s: %s", what, quoted ? quoted : name, strerror(error));
    free(quoted);
    if (operand)
        ls->status = 2;
    else if (!ls->status)
        ls->status = 1;
}

/* In UTF-8, a text with something in it that does not print has a width of -1. */
static ssize_t width_or_not(const char *text)
{
    size_t left = strlen(text), n;
    ssize_t width = 0;
    if (MB_CUR_MAX == 1) {
        for (; *text; text++)
            width += isprint((unsigned char)*text) != 0;
        return width;
    }
    mbstate_t state = { 0 };
    for (; left; text += n, left -= n) {
        if ((unsigned char)*text < 0x80) {
            if (!isprint((unsigned char)*text))
                return -1;
            width++;
            n = 1;
            continue;
        }
        wchar_t c;
        n = mbrtowc(&c, text, left, &state);
        int w = n == (size_t)-1 || n == (size_t)-2 ? -1 : wcwidth(c);
        if (w < 0)
            return -1;
        width += w;
    }
    return width;
}

static size_t text_width(const char *text)
{
    ssize_t width = width_or_not(text);
    return width > 0 ? (size_t)width : 0;
}

/* Question marks for what does not print. */
static void hide_controls(char *text)
{
    size_t left = strlen(text), n;
    char *to = text;
    mbstate_t state = { 0 };
    for (; left; text += n, left -= n) {
        int prints;
        n = bos_quote_next(text, left, &state, &prints);
        if (prints)
            memmove(to, text, n), to += n;
        else
            *to++ = '?';
    }
    *to = '\0';
}

/* --- colors -------------------------------------------------------------- */

static const char color_names[] = "bdcacdcldidoecexfilclnmhminoorowpircrssgsostsutw";
static const char *const usual_colors[HUES] = {
    [HUE_CODE_START] = "\033[", [HUE_CODE_STOP] = "m", [HUE_NOTHING] = "0", [HUE_FOLDER] = "01;34", [HUE_SYMLINK] = "01;36", [HUE_PIPE] = "33",
    [HUE_SOCKET] = "01;35", [HUE_BLOCK_DEVICE] = "01;33", [HUE_CHARACTER_DEVICE] = "01;33", [HUE_PROGRAM] = "01;32", [HUE_DOOR] = "01;35",
    [HUE_AS_OWNER] = "37;41", [HUE_AS_GROUP] = "30;43", [HUE_KEEPS_FILES] = "37;44", [HUE_OPEN_FOLDER] = "34;42", [HUE_OPEN_KEEPS_FILES] = "30;42",
    [HUE_CLEAR_LINE] = "\033[K",
};

/* One value of LS_COLORS, up to the END character, with its escapes replaced. False if it is wrong. */
static bool color_value(const char **at, char end, Value *value)
{
    const char *s = *at;
    char *to = value->text = xmalloc(strlen(s) + 1);
    while (*s && *s != ':' && !(end && *s == end)) {
        if (*s == '^') {
            char c = *++s;
            if (c == '?')
                *to++ = 127; /* and the ? stays, in Debian too */
            else if (c >= '@' && c <= '~')
                *to++ = (char)(c & 31), s++;
            else
                goto bad;
        } else if (*s != '\\') {
            *to++ = *s++;
        } else {
            static const char from[] = "abefnrtv?_", made[] = "\a\b\033\f\n\r\t\v\177 ";
            char c = *++s;
            const char *letter = c ? strchr(from, c) : NULL;
            unsigned code = 0;
            if (!c)
                goto bad;
            if (c >= '0' && c <= '7') {
                while (*s >= '0' && *s <= '7')
                    code = code * 8 + (unsigned)(*s++ - '0');
                *to++ = (char)code;
            } else if (c == 'x' || c == 'X') {
                while (isxdigit((unsigned char)*++s))
                    code = code * 16 + (unsigned)(isdigit((unsigned char)*s) ? *s - '0' : (*s | 32) - 'a' + 10);
                *to++ = (char)code;
            } else {
                *to++ = letter ? made[letter - from] : c;
                s++;
            }
        }
    }
    *to = '\0';
    value->length = (size_t)(to - value->text);
    *at = s;
    return true;
bad:
    free(value->text);
    value->text = NULL;
    return false;
}

static bool is_text(const Value *value, const char *text)
{
    return value->text && value->length == strlen(text) && !memcmp(value->text, text, value->length);
}

static bool same_value(const Value *a, const Value *b)
{
    return a->length == b->length && !memcmp(a->text, b->text, a->length);
}

static void forget_suffix(Suffix *s)
{
    free(s->name.text);
    free(s->value.text);
    free(s);
}

static bool read_colors(Ls *ls, const char *s)
{
    while (*s) {
        if (*s == ':') {
            s++;
            continue;
        }
        if (*s == '*') {
            s++;
            Suffix *one = xmalloc(sizeof *one);
            *one = (Suffix){ .next = ls->suffixes };
            if (!color_value(&s, '=', &one->name) || *s != '=' || (s++, !color_value(&s, '\0', &one->value))) {
                forget_suffix(one);
                return false;
            }
            ls->suffixes = one;
            continue;
        }
        if (!s[1] || s[2] != '=')
            return false;
        int i = 0;
        while (i < HUES && strncmp(color_names + 2 * i, s, 2))
            i++;
        char name[] = { s[0], s[1], '\0' };
        Value value;
        s += 3;
        if (i == HUES || !color_value(&s, '\0', &value)) { /* Debian says this about a wrong value too. */
            builtin_error("unrecognized prefix: %s", bos_q(name));
            return false;
        }
        free(ls->color[i].text);
        ls->color[i] = value;
    }
    return true;
}

/* The case of a suffix matters if an earlier entry has it in another case, with another color.
 * An earlier one with the same case does not count, and neither does one with the same color
 * or any that comes before that. */
static void compare_suffixes(Ls *ls)
{
    for (Suffix *a = ls->suffixes, *b; a; a = a->next) {
        bool done = false;
        for (Suffix **at = &a->next; (b = *at);) {
            if (a->name.length != b->name.length || strcasecmp(a->name.text, b->name.text)) {
                at = &b->next;
                continue;
            }
            bool same = same_value(&a->name, &b->name);
            done |= !same && same_value(&a->value, &b->value);
            if (same || done) {
                *at = b->next;
                forget_suffix(b);
            } else {
                a->exact = b->exact = true;
                at = &b->next;
            }
        }
    }
}

/* Without LS_COLORS, terminals that dircolors does not know get no colors. */
static bool known_terminal(void)
{
    static const char *const known[] = {
        "Eterm", "ansi", "*color*", "con[0-9]*x[0-9]*", "cons25", "console", "cygwin", "*direct*", "dtterm", "gnome",
        "hurd", "jfbterm", "konsole", "kterm", "linux", "linux-c", "mlterm", "putty", "rxvt*", "screen*", "st", "terminator",
        "tmux*", "vt100", "vt220", "xterm*",
    };
    const char *term = getenv("TERM"), *color = getenv("COLORTERM");
    if (color && *color)
        return true;
    for (size_t i = 0; term && i < sizeof known / sizeof *known; i++)
        if (!fnmatch(known[i], term, 0))
            return true;
    return false;
}

static bool has_color(const Ls *ls, Hue c)
{
    const Value *value = &ls->color[c];
    return value->length && !is_text(value, "0") && !is_text(value, "00");
}

/* Also one that has_color takes for none, such as 0 */
static const Value *given_color(const Ls *ls, Hue hue)
{
    return ls->color[hue].text ? &ls->color[hue] : NULL;
}

static bool any_color(const Ls *ls, const Hue *hues, size_t count)
{
    while (count)
        if (has_color(ls, hues[--count]))
            return true;
    return false;
}

/* Whether colors are a reason to look at what a link leads to. If not, the target has no color,
 * and with ln=target the link has none either. The rule is from what ls of Debian prints with each of 512
 * combinations of colors that are on and off: a color for broken links does it, if the layout has
 * a place for that color, and that of programs where links get the color of their target. */
static bool colors_need_target(const Ls *ls)
{
    static const Hue broken[] = { HUE_BROKEN_LINK, HUE_NO_TARGET };
    return any_color(ls, broken, ls->layout == LONG ? 2 : 1) || (has_color(ls, HUE_PROGRAM) && ls->link_as_target);
}

/* "ec", or else the color "rs" between the usual codes */
static void prepare_end(Ls *ls)
{
    static const Hue whole[] = { HUE_CODE_END }, made[] = { HUE_CODE_START, HUE_NOTHING, HUE_CODE_STOP };
    bool given = ls->color[HUE_CODE_END].text;
    const Hue *hues = given ? whole : made;
    for (int i = 0; i < (given ? 1 : 3); i++) {
        const Value *part = &ls->color[hues[i]];
        ls->end.text = xrealloc(ls->end.text, ls->end.length + part->length + 1);
        memcpy(ls->end.text + ls->end.length, part->text ? part->text : "", part->length);
        ls->end.length += part->length;
    }
}

static void start_colors(Ls *ls)
{
    const char *given = getenv("LS_COLORS");
    if (!given || !*given) {
        if (!known_terminal()) {
            ls->colors = false;
            return;
        }
        given = "";
    }
    for (int i = 0; i < HUES; i++)
        if (usual_colors[i])
            ls->color[i] = (Value){ savestring(usual_colors[i]), strlen(usual_colors[i]) };
    if (!read_colors(ls, given)) {
        builtin_error("unparsable value for LS_COLORS environment variable");
        ls->colors = false;
        return;
    }
    ls->link_as_target = is_text(&ls->color[HUE_SYMLINK], "target");
    prepare_end(ls);
    compare_suffixes(ls);
}

static void put_value(Ls *ls, const Value *value)
{
    if (value->text)
        put(ls, value->text, value->length);
}

/* For --dired the codes of a color are not there. */
static void put_code(Ls *ls, const Value *value)
{
    put_value(ls, value);
    ls->uncounted += value->length;
}

static void end_color(Ls *ls) { put_code(ls, &ls->end); }

/* The first one of all comes after the end of a color, as the terminal can have one from before. */
static void put_color(Ls *ls, const Value *value)
{
    if (!ls->any_color)
        end_color(ls);
    ls->any_color = true;
    const Value *parts[] = { &ls->color[HUE_CODE_START], value, &ls->color[HUE_CODE_STOP] };
    for (int i = 0; i < 3; i++)
        put_code(ls, parts[i]);
}

static void normal_color(Ls *ls)
{
    if (ls->colors && has_color(ls, HUE_OTHER_TEXT))
        put_color(ls, &ls->color[HUE_OTHER_TEXT]);
}

static const Value *suffix_color(const Ls *ls, const char *name)
{
    size_t n = strlen(name);
    for (const Suffix *s = ls->suffixes; s; s = s->next)
        if (s->name.length <= n && !(s->exact ? strcmp : strcasecmp)(name + n - s->name.length, s->name.text))
            return &s->value;
    return NULL;
}

static bool can_do_more(const char *path)
{
    return getxattr(path, "security.capability", NULL, 0) > 0;
}

/* What a file is called in LS_COLORS. MODE has only the type if the file is not KNOWN. */
static Hue hue_of(const Ls *ls, const char *path, mode_t mode, nlink_t links, bool known)
{
    static const struct { mode_t type; Hue hue; } kinds[] = {
        { S_IFBLK, HUE_BLOCK_DEVICE }, { S_IFCHR, HUE_CHARACTER_DEVICE }, { S_IFDIR, HUE_FOLDER }, { S_IFIFO, HUE_PIPE },
        { S_IFLNK, HUE_SYMLINK }, { S_IFREG, HUE_PLAIN_FILE }, { S_IFSOCK, HUE_SOCKET },
    };
    /* What a file can be besides. The first one counts that is so and has a color. */
    static const Hue ranks[] = {
        HUE_AS_OWNER, HUE_AS_GROUP, HUE_CAPABILITY, HUE_PROGRAM, HUE_MANY_NAMES, HUE_OPEN_KEEPS_FILES, HUE_OPEN_FOLDER, HUE_KEEPS_FILES,
    };
    bool is[HUES] = { false };
    if (S_ISREG(mode) && known) {
        is[HUE_AS_OWNER] = mode & S_ISUID;
        is[HUE_AS_GROUP] = mode & S_ISGID;
        is[HUE_CAPABILITY] = has_color(ls, HUE_CAPABILITY) && can_do_more(path);
        is[HUE_PROGRAM] = mode & 0111;
        is[HUE_MANY_NAMES] = links > 1;
    } else if (S_ISDIR(mode)) {
        is[HUE_OPEN_FOLDER] = mode & S_IWOTH;
        is[HUE_KEEPS_FILES] = mode & S_ISVTX;
        is[HUE_OPEN_KEEPS_FILES] = is[HUE_OPEN_FOLDER] && is[HUE_KEEPS_FILES];
    }
    for (size_t i = 0; i < sizeof ranks / sizeof *ranks; i++)
        if (is[ranks[i]] && has_color(ls, ranks[i]))
            return ranks[i];
    for (size_t i = 0; i < sizeof kinds / sizeof *kinds; i++)
        if (kinds[i].type == (mode & S_IFMT))
            return kinds[i].hue;
    return HUE_BROKEN_LINK;
}

/* The color of a file with this name and mode, or NULL. PATH is where it is. */
static const Value *mode_color(const Ls *ls, const char *name, const char *path, mode_t mode, nlink_t links, bool known)
{
    Hue hue = hue_of(ls, path, mode, links, known);
    const Value *by_suffix = hue == HUE_PLAIN_FILE ? suffix_color(ls, name) : NULL;
    return by_suffix ? by_suffix : given_color(ls, hue);
}

/* --- names --------------------------------------------------------------- */

static char *join(const char *folder, const char *name)
{
    size_t n = strlen(folder);
    char *path = xmalloc(n + strlen(name) + 2);
    memcpy(path, folder, n);
    if (n && folder[n - 1] != '/')
        path[n++] = '/';
    strcpy(path + n, name);
    return path;
}

/* As messages and links name it: the name alone in the folder that ls was started in. */
static char *path_of(const char *folder, const char *name)
{
    return !folder || !strcmp(folder, ".") || *name == '/' ? savestring(name) : join(folder, name);
}

/* Characters that the marks after a name, or the colon after the name of a folder, make special */
static const unsigned char *special(const Ls *ls, unsigned char map[32], bool folder)
{
    memset(map, 0, 32);
    if (folder) {
        BL_QMAP_SET(map, ':');
        return map;
    }
    if (ls->style == BL_Q_ESCAPE)
        BL_QMAP_SET(map, ' ');
    if (ls->marks > SLASH)
        for (const char *s = ls->marks == CLASSIFY ? "@|=>" : "*@|=>"; *s; s++)
            BL_QMAP_SET(map, *s); /* ls has no backslash for the * of -F */
    return map;
}

/* NAME as it is shown. QUOTED, if not NULL, tells whether it got quotes or escapes. */
static char *shown_name(const Ls *ls, const char *name, bool folder, bool *quoted)
{
    unsigned char map[32];
    bl_buf b = { 0 };
    bl_quotearg_append(&b, name, ls->style, special(ls, map, folder));
    if (quoted)
        *quoted = strlen(b.p) != strlen(name);
    if (ls->hidden_marks)
        hide_controls(b.p);
    return b.p;
}

/* The name of a user or group, or NULL. Each is asked for once. */
static const char *account_name(Accounts *known, unsigned id, bool group)
{
    size_t low = 0, high = known->count;
    while (low < high) {
        size_t middle = low + (high - low) / 2;
        if (known->list[middle].id < id)
            low = middle + 1;
        else
            high = middle;
    }
    if (low == known->count || known->list[low].id != id) {
        if (known->count == known->room)
            known->list = xreallocarray(known->list, known->room = known->room * 2 + 8, sizeof *known->list);
        Account *place = &known->list[low];
        memmove(place + 1, place, (known->count++ - low) * sizeof *place);
        *place = (Account){ .id = id };
        const struct group *g = group ? getgrgid(id) : NULL;
        const struct passwd *p = group ? NULL : getpwuid(id);
        if (g && *g->gr_name)
            place->name = savestring(g->gr_name);
        if (p && *p->pw_name)
            place->name = savestring(p->pw_name);
    }
    return known->list[low].name;
}

static void forget_accounts(Accounts *known)
{
    while (known->count)
        free(known->list[--known->count].name);
    free(known->list);
}

/* --- sorting ------------------------------------------------------------- */

/* The end without its suffixes: (\.[A-Za-z~][A-Za-z0-9~]*)* */
static const char *without_suffix(const char *name)
{
    const char *cut = NULL;
    for (const char *s = name; *s;) {
        if (*s == '.' && (isalpha((unsigned char)s[1]) || s[1] == '~')) {
            if (!cut)
                cut = s;
            for (s += 2; isalnum((unsigned char)*s) || *s == '~'; s++)
                ;
        } else {
            cut = NULL;
            s++;
        }
    }
    return cut ? cut : name + strlen(name);
}

/* "Version-sort ordering rules" in the manual: a name is a text without digits, a number, a text
 * and so on, and each of them can be empty. */
static const char *part_end(const char *s, const char *end, bool number)
{
    while (s < end && (isdigit((unsigned char)*s) != 0) == number)
        s++;
    return s;
}

/* A ~ is before the end, and letters are before all else. */
static int text_rank(const char *s, const char *end)
{
    return s == end ? 1 : *s == '~' ? 0 : isalpha((unsigned char)*s) ? 2 : 3;
}

static int compare_texts(const char *a, const char *a_end, const char *b, const char *b_end)
{
    for (;; a++, b++) {
        int x = text_rank(a, a_end), y = text_rank(b, b_end);
        if (x == y && a == a_end)
            return 0;
        if (x == y)
            x = (unsigned char)*a, y = (unsigned char)*b;
        if (x != y)
            return x < y ? -1 : 1;
    }
}

/* They can have any length. Without the zeros in front, the longer one is larger. */
static int compare_numbers(const char *a, const char *a_end, const char *b, const char *b_end)
{
    a += strspn(a, "0");
    b += strspn(b, "0");
    if (a_end - a != b_end - b)
        return a_end - a < b_end - b ? -1 : 1;
    return memcmp(a, b, (size_t)(a_end - a));
}

static int compare_parts(const char *a, const char *a_end, const char *b, const char *b_end)
{
    int result = 0;
    for (bool number = false; !result && (a < a_end || b < b_end); number = !number) {
        const char *a_next = part_end(a, a_end, number), *b_next = part_end(b, b_end, number);
        result = (number ? compare_numbers : compare_texts)(a, a_next, b, b_next);
        a = a_next;
        b = b_next;
    }
    return result;
}

/* "Special priority in GNU Coreutils version sort" in the manual */
static int name_rank(const char *name)
{
    return !*name ? 0 : !strcmp(name, ".") ? 1 : !strcmp(name, "..") ? 2 : *name == '.' ? 3 : 4;
}

/* First without the suffixes, which start at A_CUT and B_CUT, and then with them */
static int compare_versions(const char *a, const char *a_cut, const char *b, const char *b_cut)
{
    int result = name_rank(a) - name_rank(b);
    result = result ? result : compare_parts(a, a_cut, b, b_cut);
    return result ? result : compare_parts(a, a + strlen(a), b, b + strlen(b));
}

static const Ls *sorting; /* for qsort, which has no room for it */

static int compare_names(const char *a, const char *b)
{
    int result = strcoll(a, b);
    return result ? result : strcmp(a, b);
}

/* Whether names line up behind the quotes of others */
static bool aligns(const Ls *ls)
{
    return ls->any_quoted && (ls->style == BL_Q_SHELL || ls->style == BL_Q_SHELL_ESCAPE || ls->style == BL_Q_C_MAYBE)
        && (ls->layout == LONG || ((ls->layout == DOWN || ls->layout == ACROSS) && ls->width));
}

static bool pads(const Ls *ls, const File *f) { return aligns(ls) && !f->quoted; }

static int compare_files(const void *one, const void *two)
{
    const File *a = *(File *const *)one, *b = *(File *const *)two;
    int result = 0;
    if (sorting->dirs_first && a->is_dir != b->is_dir)
        return a->is_dir ? -1 : 1;
    switch (sorting->order) {
    case BY_SIZE: result = (a->st.st_size < b->st.st_size) - (a->st.st_size > b->st.st_size); break;
    case BY_TIME:
        result = a->when.tv_sec != b->when.tv_sec ? (a->when.tv_sec < b->when.tv_sec ? 1 : -1)
            : (a->when.tv_nsec < b->when.tv_nsec) - (a->when.tv_nsec > b->when.tv_nsec);
        break;
    case BY_VERSION:
        result = compare_versions(a->name, a->name + a->cut, b->name, b->name + b->cut);
        result = result ? result : strcmp(a->name, b->name);
        break;
    case BY_EXTENSION: {
        const char *x = strrchr(a->name, '.'), *y = strrchr(b->name, '.');
        result = compare_names(x ? x : "", y ? y : "");
        break;
    }
    case BY_WIDTH: {
        ssize_t x = (ssize_t)a->width + pads(sorting, a), y = (ssize_t)b->width + pads(sorting, b);
        result = (x > y) - (x < y);
        break;
    }
    default: break;
    }
    if (!result && a->key)
        result = strcmp(a->key, b->key);
    result = result ? result : compare_names(a->name, b->name);
    return sorting->reverse ? -result : result;
}

static char *sort_key(const char *name)
{
    char room[1024], *key;
    size_t length = strxfrm(room, name, sizeof room);
    if (length < sizeof room)
        return savestring(room);
    key = xmalloc(length + 1);
    strxfrm(key, name, length + 1);
    return key;
}

static void sort_files(Ls *ls)
{
    Files *files = &ls->files;
    if (ls->order == BY_NOTHING || files->count < 2)
        return;
    File **order = xmalloc(files->count * sizeof *order), *list = xmalloc(files->room * sizeof *list);
    for (size_t i = 0; i < files->count; i++) {
        File *f = order[i] = &files->list[i];
        const char *name = f->name + (*f->name == '.');
        f->cut = ls->order == BY_VERSION ? (size_t)(without_suffix(name) - f->name) : 0;
        f->key = ls->order == BY_VERSION || ls->order == BY_TIME ? NULL : sort_key(f->name);
    }
    sorting = ls;
    qsort(order, files->count, sizeof *order, compare_files);
    /* That was fast, but in the C library strcoll does not always agree with strxfrm. Few places
     * are different, so now each file goes in front of those that strcoll has after it. */
    for (size_t i = 0; i < files->count; i++) {
        free(order[i]->key);
        order[i]->key = NULL;
    }
    for (size_t i = 1; i < files->count; i++) {
        File *f = order[i];
        size_t to = i;
        for (; to && compare_files(&order[to - 1], &f) > 0; to--)
            order[to] = order[to - 1];
        order[to] = f;
    }
    for (size_t i = 0; i < files->count; i++)
        list[i] = *order[i];
    free(order);
    free(files->list);
    files->list = list;
}

/* --- finding out about a file --------------------------------------------- */

static bool wants_details(const Ls *ls)
{
    return ls->layout == LONG || ls->order == BY_SIZE || ls->order == BY_TIME || ls->blocks || ls->context || ls->inode
        || ls->hyperlinks;
}

/* Whether the type that a folder has for each name is not enough. */
static bool wants_stat(const Ls *ls, mode_t type)
{
    static const Hue of_files[] = { HUE_AS_GROUP, HUE_AS_OWNER, HUE_CAPABILITY, HUE_MANY_NAMES, HUE_PROGRAM };
    static const Hue of_folders[] = { HUE_KEEPS_FILES, HUE_OPEN_FOLDER, HUE_OPEN_KEEPS_FILES };
    if (wants_details(ls))
        return true;
    bool type_shows = ls->recursive || ls->dirs_first || ls->marks || ls->colors;
    switch (type) {
    case 0:
        return type_shows;
    case S_IFLNK:
        return type_shows && ls->links == LINK_ALWAYS;
    case S_IFDIR:
        return ls->colors && any_color(ls, of_folders, sizeof of_folders / sizeof *of_folders);
    case S_IFREG:
        return ls->marks == CLASSIFY || (ls->colors && any_color(ls, of_files, sizeof of_files / sizeof *of_files));
    default:
        return false;
    }
}

static struct timespec birth(int folder, const char *name, int flags)
{
    struct timespec when = { .tv_sec = -1, .tv_nsec = -1 };
#ifdef STATX_BTIME
    struct statx sx;
    if (!statx(folder, name, flags, STATX_BTIME, &sx) && sx.stx_mask & STATX_BTIME)
        when = (struct timespec){ .tv_sec = sx.stx_btime.tv_sec, .tv_nsec = sx.stx_btime.tv_nsec };
#else
    (void)folder, (void)name, (void)flags;
#endif
    return when;
}

static char *read_target(int folder, const char *name, off_t size)
{
    size_t room = size > 0 && size < PATH_MAX ? (size_t)size + 1 : 256;
    for (;;) {
        char *text = xmalloc(room);
        ssize_t n = readlinkat(folder, name, text, room);
        if (n >= 0 && (size_t)n < room) {
            text[n] = '\0';
            return text;
        }
        free(text);
        if (n < 0)
            return NULL;
        room *= 2;
    }
}

/* Whether there is an access list, and the security context. */
static void read_attributes(const Ls *ls, File *f, const char *path, bool follow)
{
    char list[XATTR_LIST_MAX]; /* no file has more, xattr(7) */
    size_t room = 1024; /* The kernel takes as much memory as it is told, which costs time. */
    ssize_t n = follow ? listxattr(path, list, room) : llistxattr(path, list, room);
    if (n < 0 && errno == ERANGE)
        n = follow ? listxattr(path, list, sizeof list) : llistxattr(path, list, sizeof list);
    for (char *s = list; n > 0 && s < list + n; s += strlen(s) + 1) {
        f->acl |= !strcmp(s, "system.posix_acl_access") || !strcmp(s, "system.posix_acl_default");
        f->labelled |= !strcmp(s, "security.selinux");
    }
    if (!ls->context)
        return;
    n = follow ? getxattr(path, "security.selinux", list, sizeof list - 1) : lgetxattr(path, "security.selinux", list, sizeof list - 1);
    list[n > 0 ? n : 0] = '\0';
    f->context = savestring(n > 0 ? list : "?");
}

static File *new_file(Ls *ls, const char *name, mode_t type, ino_t inode)
{
    if (ls->files.count == ls->files.room) {
        ls->files.room = ls->files.room ? ls->files.room * 2 : 64;
        ls->files.list = xreallocarray(ls->files.list, ls->files.room, sizeof *ls->files.list);
    }
    File *f = &ls->files.list[ls->files.count++];
    memset(f, 0, sizeof *f);
    f->name = savestring(name);
    f->st.st_mode = type;
    f->st.st_ino = inode;
    return f;
}

static void forget_files(Ls *ls)
{
    for (size_t i = 0; i < ls->files.count; i++) {
        File *f = &ls->files.list[i];
        free(f->name);
        free(f->shown);
        free(f->target);
        free(f->context);
    }
    ls->files.count = 0;
}

/* An operand or a name in FOLDER, which is open as FD. False if there is no such operand. */
static bool add_file(Ls *ls, int fd, const char *folder, const char *name, mode_t type, ino_t inode)
{
    File *f = new_file(ls, name, type, inode);
    bool operand = !folder;
    char *path = NULL;
    if (operand || wants_stat(ls, type)) {
        bool follow = ls->links == LINK_ALWAYS || (operand && ls->links == LINK_OPERAND);
        struct stat st;
        int failed = -1;
        if (operand && ls->links == LINK_TO_DIR) {
            /* Only a link to a folder is followed here. */
            failed = stat(name, &st);
            follow = !failed && S_ISDIR(st.st_mode);
        }
        if (!follow || ls->links != LINK_TO_DIR)
            failed = fstatat(fd, name, &st, follow ? 0 : AT_SYMLINK_NOFOLLOW);
        path = path_of(folder, name);
        if (failed) {
            wrong(ls, operand, "cannot access", path);
            f->st.st_ino = 0;
            if (operand) {
                free(path);
                free(f->name);
                ls->files.count--;
                return false;
            }
        } else {
            f->st = st;
            f->known = true;
            f->timed = true;
            f->when = ls->clock == ACCESSED ? st.st_atim : ls->clock == CHANGED ? st.st_ctim : st.st_mtim;
            if (ls->clock == BORN) {
                f->when = birth(fd, name, follow ? 0 : AT_SYMLINK_NOFOLLOW);
                f->timed = f->when.tv_nsec >= 0;
            }
            if (ls->layout == LONG || ls->context)
                read_attributes(ls, f, path, follow);
        }
    }
    f->is_dir = S_ISDIR(f->st.st_mode);
    if (S_ISLNK(f->st.st_mode) && (ls->layout == LONG || ls->dirs_first || ls->colors)) {
        struct stat st;
        if (ls->layout == LONG && f->known) {
            f->target = read_target(fd, name, f->st.st_size);
            if (!f->target)
                wrong(ls, operand, "cannot read symbolic link", path);
        }
        bool matters = (ls->marks > SLASH && ls->layout == LONG) || (ls->colors && colors_need_target(ls));
        if ((ls->dirs_first || matters) && !fstatat(fd, name, &st, 0)) {
            f->is_dir = S_ISDIR(st.st_mode) && ls->dirs_first;
            f->target_known = true;
            f->target_mode = st.st_mode;
            /* A link that has the color of its target can still have the one for more than one name. */
            if (!f->known && ls->colors && ls->link_as_target && has_color(ls, HUE_MANY_NAMES)
                && !fstatat(fd, name, &st, AT_SYMLINK_NOFOLLOW))
                f->st.st_nlink = st.st_nlink;
        }
    }
    f->shown = shown_name(ls, name, false, &f->quoted);
    f->width = (size_t)width_or_not(f->shown);
    ls->any_quoted |= f->quoted;
    free(path);
    return true;
}

/* --- numbers and times ---------------------------------------------------- */

/* As -h shows it: rounded up, with one decimal below 10 */
static void human(char *out, size_t room, uint64_t bytes, uint64_t base)
{
    static const char units[] = "KMGTPE";
    int power = -1;
    uint64_t unit = 1;
    while (power < 5 && bytes / unit >= base)
        unit *= base, power++;
    if (power < 0) {
        snprintf(out, room, "%" PRIu64, bytes);
        return;
    }
    uint64_t whole = bytes / unit, rest = bytes % unit;
    if (whole < 10) {
        uint64_t tenths = whole * 10 + (rest * 10 + unit - 1) / unit; /* UNIT is 2^60 at most, so 64 bits do */
        if (tenths < 100) {
            struct lconv *local = localeconv();
            snprintf(out, room, "%d%s%d%c", (int)(tenths / 10), local && *local->decimal_point ? local->decimal_point : ".",
                     (int)(tenths % 10), base == 1000 && !power ? 'k' : units[power]);
            return;
        }
        whole = 10;
        rest = 0;
    }
    whole += rest != 0;
    if (whole == base && power < 5) {
        snprintf(out, room, "1%s0%c", localeconv()->decimal_point, units[power + 1]);
        return;
    }
    snprintf(out, room, "%d%c", (int)whole, base == 1000 && !power ? 'k' : units[power]);
}

static void amount(char *out, size_t room, uint64_t bytes, const struct bos_block_size *unit)
{
    if (unit->human) {
        human(out, room, bytes, (uint64_t)unit->human);
        return;
    }
    size_t n = decimal(out, unit->size == 1 ? bytes : bytes / unit->size + (bytes % unit->size != 0));
    if (unit->group)
        bos_group_digits(out, room);
    if (*unit->unit)
        strncat(out, unit->unit, room - (unit->group ? strlen(out) : n) - 1);
}

static void blocks_text(const Ls *ls, const File *f, char *out, size_t room)
{
    if (f->known)
        amount(out, room, (uint64_t)f->st.st_blocks * 512, &ls->unit);
    else
        snprintf(out, room, "?");
}

/* The names of months get blanks up to the widest, so that the columns are straight, but not
 * if one has a % in it. That goes for the first %b of a format alone. */
static void read_months(Ls *ls)
{
    size_t widest = 0;
    for (int i = 0; i < 12; i++) {
        const char *name = nl_langinfo((nl_item)(ABMON_1 + i));
        size_t n = text_width(name);
        if (strchr(name, '%'))
            return;
        widest = n > widest ? n : widest;
    }
    for (int i = 0; i < 12; i++) {
        bl_buf b = { 0 };
        bl_buf_str(&b, nl_langinfo((nl_item)(ABMON_1 + i)));
        for (size_t n = text_width(b.p); n < widest; n++)
            bl_buf_str(&b, " ");
        ls->months[i] = b.p;
    }
}

static char *with_month(const char *format, const char *month)
{
    for (const char *s = format; *s; s++) {
        if (*s != '%' || !s[1] || *++s != 'b')
            continue;
        bl_buf b = { 0 };
        bl_buf_add(&b, format, (size_t)(s - 1 - format));
        bl_buf_str(&b, month);
        bl_buf_str(&b, s + 1);
        return b.p;
    }
    return savestring(format);
}

static char *time_text(Ls *ls, struct timespec when)
{
    struct tm tm;
    if (!localtime_r(&when.tv_sec, &tm)) {
        char number[32];
        snprintf(number, sizeof number, "%jd", (intmax_t)when.tv_sec);
        return savestring(number);
    }
    /* Half a year of the Gregorian calendar, of 365.2425 days */
    time_t limit = ls->now.tv_sec - 31556952 / 2;
    bool recent = (when.tv_sec > limit || (when.tv_sec == limit && when.tv_nsec > ls->now.tv_nsec))
        && (when.tv_sec < ls->now.tv_sec || (when.tv_sec == ls->now.tv_sec && when.tv_nsec <= ls->now.tv_nsec));
    const char *format = recent ? ls->new_time : ls->old_time;
    if (ls->months[0]) {
        char **dated = &ls->dated[recent][tm.tm_mon];
        if (!*dated)
            *dated = with_month(format, ls->months[tm.tm_mon]);
        format = *dated;
    }
    char *text = bos_date_format(format, &tm, when.tv_sec, when.tv_nsec, tm.tm_gmtoff, tm.tm_zone);
    return text ? text : savestring("");
}

/* --- one entry ------------------------------------------------------------ */


static void wider(size_t *width, size_t n) { *width = n > *width ? n : *width; }

static void hyperlink(Ls *ls, const char *path)
{
    static const char hex[] = "0123456789abcdef";
    puts_(ls, "\033]8;;file://");
    for (const char *part = ls->host, *next = path; part; part = next, next = NULL)
        for (const char *s = part; *s; s++) {
            if (isalnum((unsigned char)*s) || strchr("-._~", *s) || (*s == '/' && part == path)) {
                put1(ls, *s);
            } else {
                char code[] = { '%', hex[(unsigned char)*s >> 4], hex[*s & 15] };
                put(ls, code, 3);
            }
        }
    puts_(ls, "\a");
}

typedef enum { NAME, HEADING, TARGET } Role;

/* SHOWN is a name as it is to be printed. LINK is where a hyperlink leads, or NULL. PAD: other names
 * have quotes and this one has none. A target counts a blank for that, but does not get it. */
static void put_name(Ls *ls, const char *shown, const Value *color, const char *link, bool pad, Role role, size_t column)
{
    size_t width = pad + strlen(shown); /* ls counts bytes here */
    bool normal = ls->colors && role != HEADING && has_color(ls, HUE_OTHER_TEXT);
    bl_buf *dired = !ls->dired ? NULL : role == HEADING ? &ls->dired_dirs : role == TARGET ? NULL : &ls->dired_names;
    if (pad && role != TARGET)
        put1(ls, ' ');
    if (color && normal)
        put_color(ls, &(Value){ 0 });
    if (color)
        put_color(ls, color);
    if (link) {
        /* The quotes stay outside of it. */
        bool outside = aligns(ls) && !pad && strchr("'\"", *shown);
        if (outside)
            put1(ls, *shown);
        hyperlink(ls, link);
        put(ls, shown + outside, strlen(shown) - 2 * outside);
        puts_(ls, "\033]8;;\a");
        if (outside)
            put1(ls, shown[strlen(shown) - 1]);
    } else {
        char numbers[64];
        size_t start = ls->written + ls->out.n - ls->uncounted;
        puts_(ls, shown);
        if (dired) {
            snprintf(numbers, sizeof numbers, " %zu %zu", start, start + strlen(shown));
            bl_buf_str(dired, numbers);
        }
    }
    if (color || normal) {
        end_color(ls);
        if (ls->width && width && column / (size_t)ls->width != (column + width - 1) / (size_t)ls->width)
            put_value(ls, &ls->color[HUE_CLEAR_LINE]), ls->uncounted += ls->color[HUE_CLEAR_LINE].length;
    }
}

static char mark_of(const Ls *ls, mode_t mode, bool known)
{
    if (!ls->marks)
        return 0;
    if (S_ISDIR(mode))
        return '/';
    if (ls->marks == SLASH)
        return 0;
    if (S_ISREG(mode))
        return ls->marks == CLASSIFY && known && mode & (S_IXUSR | S_IXGRP | S_IXOTH) ? '*' : 0;
    return S_ISLNK(mode) ? '@' : S_ISFIFO(mode) ? '|' : S_ISSOCK(mode) ? '=' : 0;
}

/* Where PATH is without links, even if there is nothing. NULL if the links do not end: Linux
 * follows no more than 40 in all, see path_resolution(7). */
static char *real_path(const char *path)
{
    enum { MOST_LINKS = 40 };
    char *done = realpath(path, NULL), *text = NULL;
    if (done)
        return done;
    done = *path == '/' ? savestring("/") : getcwd(NULL, 0);
    const char *rest = text = savestring(path);
    for (int links = 0; done && *(rest += strspn(rest, "/"));) {
        size_t length = strcspn(rest, "/");
        char *name = substring(rest, 0, (int)length);
        rest += length;
        if (!strcmp(name, "..")) {
            char *slash = strrchr(done, '/');
            slash[slash == done] = '\0';
        } else if (strcmp(name, ".")) {
            char *next = join(done, name), *target = read_target(AT_FDCWD, next, 0);
            if (!target) {
                free(done);
                done = next;
            } else if (links++ == MOST_LINKS) {
                free(done);
                free(next);
                done = NULL;
            } else {
                char *longer = xmalloc(strlen(target) + strlen(rest) + 1);
                strcpy(stpcpy(longer, target), rest);
                free(text);
                rest = text = longer;
                if (*target == '/')
                    strcpy(done, "/");
                free(next);
            }
            free(target);
        }
        free(name);
    }
    free(text);
    return done;
}

/* The name with its color and mark. COLUMN is where it starts. */
static void put_file(Ls *ls, const char *folder, const File *f, size_t column)
{
    char *path = path_of(folder, f->name);
    const Value *color = NULL;
    if (ls->colors) {
        bool link = S_ISLNK(f->st.st_mode);
        if (link && !f->target_known && has_color(ls, HUE_BROKEN_LINK))
            color = &ls->color[HUE_BROKEN_LINK];
        else if (link && ls->link_as_target && f->target_known)
            color = mode_color(ls, f->name, path, f->target_mode, f->st.st_nlink, true);
        else if (link && ls->link_as_target)
            color = given_color(ls, HUE_BROKEN_LINK);
        else if (f->st.st_mode)
            color = mode_color(ls, f->name, path, f->st.st_mode, f->st.st_nlink, f->known);
    }
    char *link = ls->hyperlinks ? real_path(path) : NULL;
    put_name(ls, f->shown, color, link, pads(ls, f), NAME, column);
    if (f->target) {
        bool quoted;
        char *shown = shown_name(ls, f->target, false, &quoted);
        puts_(ls, " -> ");
        color = NULL;
        if (ls->colors && f->target_known) {
            char *slash = strrchr(path, '/'), *place = NULL;
            if (*f->target != '/' && slash) {
                char *start = substring(path, 0, (int)(slash - path) + 1);
                place = join(start, f->target);
                free(start);
            }
            /* The number of names is that of the link, also for the target. */
            color = mode_color(ls, f->target, place ? place : f->target, f->target_mode, f->st.st_nlink, true);
            free(place);
        } else if (ls->colors) {
            color = given_color(ls, has_color(ls, HUE_NO_TARGET) ? HUE_NO_TARGET : HUE_BROKEN_LINK);
        }
        put_name(ls, shown, color, link, aligns(ls) && !quoted, TARGET, column + pads(ls, f) + strlen(f->shown) + 4);
        free(shown);
        char mark = f->target_known ? mark_of(ls, f->target_mode, true) : 0;
        if (mark)
            put1(ls, mark);
    } else if (ls->layout != LONG || !S_ISLNK(f->st.st_mode)) {
        char mark = mark_of(ls, f->st.st_mode, f->known);
        if (mark)
            put1(ls, mark);
    }
    free(link);
    free(path);
}

/* The inode, the blocks and the context, each with a blank behind it */
static void put_head(Ls *ls, const File *f)
{
    char text[400];
    if (ls->inode) {
        if (f->st.st_ino)
            decimal(text, f->st.st_ino);
        else
            strcpy(text, "?");
        field(ls, text, strlen(text), ls->widths.inode, true);
        put1(ls, ' ');
    }
    if (ls->blocks) {
        blocks_text(ls, f, text, sizeof text);
        field(ls, text, text_width(text), ls->widths.blocks, true);
        put1(ls, ' ');
    }
    if (ls->context && ls->layout != LONG) {
        const char *context = f->context ? f->context : "?";
        field(ls, context, strlen(context), ls->widths.context, true);
        put1(ls, ' ');
    }
}

static size_t head_width(const Ls *ls, const File *f)
{
    char text[400];
    size_t n = 0;
    if (ls->layout != COMMAS)
        return (ls->inode ? 1 + ls->widths.inode : 0) + (ls->blocks ? 1 + ls->widths.blocks : 0) + (ls->context ? 1 + ls->widths.context : 0);
    if (ls->inode)
        n += 1 + (f->st.st_ino ? digits_of(f->st.st_ino) : 1);
    if (ls->blocks) {
        blocks_text(ls, f, text, sizeof text);
        n += 1 + text_width(text);
    }
    if (ls->context)
        n += 1 + (f->context ? strlen(f->context) : 1);
    return n;
}
static size_t file_width(const Ls *ls, const File *f)
{
    return head_width(ls, f) + pads(ls, f) + f->width + (mark_of(ls, f->st.st_mode, f->known) != 0);
}

/* --- layouts -------------------------------------------------------------- */

static size_t position(const Ls *ls) { return ls->written + ls->out.n - ls->uncounted; }

/* NULL if the number is to be shown. */
static const char *owner_name(Ls *ls, const File *f, bool group)
{
    if (!f->known)
        return "?";
    if (ls->numeric)
        return NULL;
    return group ? account_name(&ls->groups, f->st.st_gid, true) : account_name(&ls->users, f->st.st_uid, false);
}

/* A number, or a name at the left side */
static void put_owner(Ls *ls, const File *f, bool group, size_t width)
{
    char number[24];
    const char *name = owner_name(ls, f, group);
    if (name) {
        field(ls, name, text_width(name), width, false);
    } else {
        decimal(number, group ? f->st.st_gid : f->st.st_uid);
        field(ls, number, strlen(number), width, true);
    }
    put1(ls, ' ');
    ls->line = position(ls);
}

static size_t owner_width(Ls *ls, const File *f, bool group)
{
    const char *name = owner_name(ls, f, group);
    return name ? text_width(name) : digits_of(group ? f->st.st_gid : f->st.st_uid);
}

static bool is_device(const File *f) { return f->known && (S_ISCHR(f->st.st_mode) || S_ISBLK(f->st.st_mode)); }

static void size_text(const Ls *ls, const File *f, char *out, size_t room)
{
    if (f->known)
        amount(out, room, (uint64_t)f->st.st_size, &ls->file_unit);
    else
        snprintf(out, room, "?");
}

static void measure(Ls *ls)
{
    char text[400];
    memset(&ls->widths, 0, sizeof ls->widths);
    if (ls->layout == COMMAS)
        return; /* there are no columns */
    for (size_t i = 0; i < ls->files.count; i++) {
        const File *f = &ls->files.list[i];
        if (!f->known && ls->layout != LONG)
            continue; /* a ? takes no room in a column */
        if (ls->inode)
            wider(&ls->widths.inode, f->st.st_ino ? digits_of(f->st.st_ino) : 1);
        if (ls->blocks) {
            blocks_text(ls, f, text, sizeof text);
            wider(&ls->widths.blocks, text_width(text));
        }
        if (ls->context)
            wider(&ls->widths.context, f->context ? strlen(f->context) : 1);
        if (ls->layout != LONG)
            continue;
        wider(&ls->widths.links, f->known ? digits_of(f->st.st_nlink) : 1);
        if (!ls->no_owner)
            wider(&ls->widths.owner, owner_width(ls, f, false));
        if (!ls->no_group)
            wider(&ls->widths.group, owner_width(ls, f, true));
        if (ls->author)
            wider(&ls->widths.author, owner_width(ls, f, false));
        if (is_device(f)) {
            wider(&ls->widths.major, (size_t)snprintf(NULL, 0, "%u", major(f->st.st_rdev)));
            wider(&ls->widths.minor, (size_t)snprintf(NULL, 0, "%u", minor(f->st.st_rdev)));
            wider(&ls->widths.size, ls->widths.major + 2 + ls->widths.minor);
        } else {
            size_text(ls, f, text, sizeof text);
            wider(&ls->widths.size, text_width(text));
        }
    }
    if (ls->layout == LONG) {
        char *when = time_text(ls, (struct timespec){ 0 });
        ls->widths.time = text_width(when);
        for (const char *p = when; *p && MB_CUR_MAX == 1; p++)
            if (!isprint((unsigned char)*p))
                ls->widths.time = 0; /* for a name in such a locale the other characters count */
        free(when);
    }
}

static void put_long(Ls *ls, const char *folder, const File *f, bool any_acl)
{
    char text[400], mode[12];
    normal_color(ls);
    if (ls->dired)
        puts_(ls, "  ");
    ls->line = position(ls);
    put_head(ls, f);
    bos_file_mode_string(f->st.st_mode, mode);
    if (!f->known)
        memset(mode + 1, '?', 9);
    puts_(ls, mode);
    if (any_acl)
        put1(ls, !f->known ? '?' : f->acl ? '+' : f->labelled ? '.' : ' ');
    put1(ls, ' ');
    if (f->known)
        decimal(text, f->st.st_nlink);
    else
        strcpy(text, "?");
    field(ls, text, strlen(text), ls->widths.links, true);
    put1(ls, ' ');
    if (!ls->no_owner)
        put_owner(ls, f, false, ls->widths.owner);
    if (!ls->no_group)
        put_owner(ls, f, true, ls->widths.group);
    if (ls->author)
        put_owner(ls, f, false, ls->widths.author);
    if (ls->context) {
        const char *context = f->context ? f->context : "?";
        field(ls, context, strlen(context), ls->widths.context, false);
        put1(ls, ' ');
        ls->line = position(ls);
    }
    if (is_device(f)) {
        size_t rest = ls->widths.size - (ls->widths.major + 2 + ls->widths.minor);
        snprintf(text, sizeof text, "%*u, %*u", (int)(ls->widths.major + rest), major(f->st.st_rdev), (int)ls->widths.minor, minor(f->st.st_rdev));
        puts_(ls, text);
    } else {
        size_text(ls, f, text, sizeof text);
        field(ls, text, text_width(text), ls->widths.size, true);
    }
    put1(ls, ' ');
    if (f->known && f->timed) {
        char *when = time_text(ls, f->when);
        puts_(ls, when);
        free(when);
    } else {
        field(ls, "?", 1, ls->widths.time, true);
    }
    put1(ls, ' ');
    put_file(ls, folder, f, position(ls) - ls->line);
    end_line(ls);
}

/* Goes on to the column GOAL with as many tabs as there are stops on the way, and blanks for the rest.
 * The last tab is a blank instead if it would be no wider than one. */
static void fill(Ls *ls, size_t column, size_t goal)
{
    size_t tab = (size_t)ls->tab;
    if (column >= goal)
        return;
    size_t tabs = tab ? goal / tab - column / tab : 0;
    if (tabs == 1 ? goal - goal % tab == column + 1 : tab == 1)
        tabs--;
    size_t reached = tabs ? (column / tab + tabs) * tab : column;
    while (tabs--)
        put1(ls, '\t');
    blanks(ls, goal - reached);
}

/* The most columns that fit. ROOM gets how wide each is. */
static size_t choose_columns(const Ls *ls, const size_t *widths, size_t **room)
{
    size_t count = ls->files.count, limit = (size_t)ls->width, columns = (limit + 2) / 3;
    columns = columns > count ? count : columns ? columns : 1;
    size_t *now = *room = xmalloc(columns * sizeof *now);
    for (;; columns--) {
        size_t rows = (count + columns - 1) / columns, line = columns * 3, i = 0;
        for (size_t c = 0; c < columns; c++)
            now[c] = 3;
        bool fits = true; /* unless a column gets wider and then the line is too long */
        for (; i < count && fits; i++) {
            size_t c = ls->layout == DOWN ? i / rows : i % columns, width = widths[i] + (c == columns - 1 ? 0 : 2);
            if (width > now[c]) {
                line += width - now[c];
                now[c] = width;
                fits = line < limit || columns == 1;
            }
        }
        if (fits)
            return columns;
    }
}

static void put_columns(Ls *ls, const char *folder)
{
    size_t count = ls->files.count, *widths = xmalloc(count * sizeof *widths), *room;
    for (size_t i = 0; i < count; i++)
        widths[i] = file_width(ls, &ls->files.list[i]);
    size_t columns = choose_columns(ls, widths, &room), rows = (count + columns - 1) / columns;
    for (size_t row = 0; row < rows; row++) {
        size_t start = 0;
        for (size_t c = 0; c < columns; c++) {
            size_t i = ls->layout == DOWN ? c * rows + row : row * columns + c;
            size_t next = ls->layout == DOWN ? i + rows : i + 1;
            if (i >= count)
                break;
            const File *f = &ls->files.list[i];
            normal_color(ls);
            put_head(ls, f);
            put_file(ls, folder, f, start);
            if (next < count && c + 1 < columns)
                fill(ls, start + widths[i], start + room[c]);
            start += room[c];
        }
        end_line(ls);
    }
    free(widths);
    free(room);
}

/* The file with which the line after that of FIRST starts. Two more characters are between names. */
static size_t next_line(const Ls *ls, size_t first)
{
    size_t i = first + 1, used = file_width(ls, &ls->files.list[first]);
    if (!ls->width)
        return ls->files.count;
    if (used == (size_t)-1)
        return i; /* Nothing follows a first name without a width. */
    for (; i < ls->files.count; i++) {
        used += 2 + file_width(ls, &ls->files.list[i]);
        if (used >= (size_t)ls->width)
            break;
    }
    return i;
}

/* One after the other, with MARK behind each but the last */
static void put_row(Ls *ls, const char *folder, char mark)
{
    for (size_t i = 0, stop; i < ls->files.count; i = stop) {
        stop = next_line(ls, i);
        for (size_t at = i, column = 0; at < stop; at++) {
            const File *f = &ls->files.list[at];
            normal_color(ls);
            put_head(ls, f);
            put_file(ls, folder, f, column);
            column += file_width(ls, f) + 2;
            if (at + 1 < ls->files.count)
                put1(ls, mark);
            if (at + 1 < stop)
                put1(ls, ' ');
        }
        if (stop < ls->files.count)
            put1(ls, ls->zero ? '\0' : '\n');
    }
    end_line(ls);
}

static void put_files(Ls *ls, const char *folder)
{
    if (!ls->files.count)
        return;
    if (ls->layout == COMMAS) {
        put_row(ls, folder, ',');
    } else if (ls->layout == DOWN || ls->layout == ACROSS) {
        if (ls->width)
            put_columns(ls, folder);
        else
            put_row(ls, folder, ' ');
    } else {
        bool any_acl = false;
        for (size_t i = 0; i < ls->files.count; i++)
            any_acl |= ls->files.list[i].acl || ls->files.list[i].labelled;
        for (size_t i = 0; i < ls->files.count; i++) {
            const File *f = &ls->files.list[i];
            if (ls->layout == LONG) {
                put_long(ls, folder, f, any_acl);
                continue;
            }
            normal_color(ls);
            put_head(ls, f);
            put_file(ls, folder, f, 0);
            end_line(ls);
        }
    }
}

/* --- folders -------------------------------------------------------------- */

static bool matches(const Pattern *p, const char *name)
{
    for (; p; p = p->next)
        if (!fnmatch(p->text, name, FNM_PERIOD))
            return true;
    return false;
}

static bool left_out(const Ls *ls, const char *name)
{
    size_t n = strlen(name);
    if (!ls->all && !ls->almost && (*name == '.' || matches(ls->hidden, name)))
        return true;
    if (!ls->all && (!strcmp(name, ".") || !strcmp(name, "..")))
        return true;
    return (ls->backups && n && name[n - 1] == '~') || matches(ls->ignored, name);
}

static mode_t type_of(const struct dirent *entry)
{
#ifdef DT_DIR
    switch (entry->d_type) {
    case DT_DIR: return S_IFDIR;
    case DT_REG: return S_IFREG;
    case DT_LNK: return S_IFLNK;
    case DT_FIFO: return S_IFIFO;
    case DT_SOCK: return S_IFSOCK;
    case DT_CHR: return S_IFCHR;
    case DT_BLK: return S_IFBLK;
    }
#endif
    (void)entry;
    return 0;
}

/* The folders among the files that are now in the list, in front of those that wait. */
static void queue_folders(Ls *ls, const char *folder)
{
    Dir **at = &ls->dirs;
    for (size_t i = 0; i < ls->files.count; i++) {
        const File *f = &ls->files.list[i];
        if (!S_ISDIR(f->st.st_mode) || (folder && (!strcmp(f->name, ".") || !strcmp(f->name, ".."))))
            continue;
        Dir *d = xmalloc(sizeof *d);
        *d = (Dir){ .next = *at, .name = folder ? join(folder, f->name) : savestring(f->name), .operand = !folder };
        *at = d;
        at = &d->next;
    }
}

static void put_heading(Ls *ls, const char *name)
{
    if (ls->shown_before)
        put1(ls, '\n');
    ls->shown_before = true;
    if (ls->dired)
        puts_(ls, "  ");
    char *shown = shown_name(ls, name, true, NULL), *link = ls->hyperlinks && ls->real ? ls->real : NULL;
    bool quoted = ls->any_quoted;
    ls->any_quoted = false;
    put_name(ls, shown, NULL, link, false, HEADING, 0);
    ls->any_quoted = quoted;
    free(shown);
    puts_(ls, ":\n");
}

/* With -L a folder can be in itself. */
static bool been_there(Ls *ls, const Dir *d, int fd)
{
    struct stat st;
    if (fstat(fd, &st) < 0) {
        wrong(ls, d->operand, "cannot access", d->name);
        return true;
    }
    while (ls->places && ls->places->until == d) {
        Place *done = ls->places;
        ls->places = done->outer;
        free(done);
    }
    for (Place *p = ls->places; p; p = p->outer)
        if (p->dev == st.st_dev && p->ino == st.st_ino) {
            flush(ls);
            builtin_error("%s: not listing already-listed directory", bos_qf(d->name));
            ls->status = 2;
            return true;
        }
    Place *p = xmalloc(sizeof *p);
    *p = (Place){ .outer = ls->places, .dev = st.st_dev, .ino = st.st_ino, .until = d->next };
    ls->places = p;
    return false;
}

static void put_total(Ls *ls)
{
    char text[400];
    uint64_t sum = 0;
    for (size_t i = 0; i < ls->files.count; i++)
        sum += ls->files.list[i].known ? (uint64_t)ls->files.list[i].st.st_blocks * 512 : 0;
    amount(text, sizeof text, sum, &ls->unit);
    if (ls->dired)
        puts_(ls, "  ");
    puts_(ls, "total ");
    puts_(ls, text);
    end_line(ls);
}

static void show_folder(Ls *ls, const Dir *d, bool heading)
{
    DIR *folder = opendir(d->name);
    if (!folder) {
        wrong(ls, d->operand, "cannot open directory", d->name);
        return;
    }
    int fd = dirfd(folder);
    if (ls->recursive && been_there(ls, d, fd)) {
        closedir(folder);
        return;
    }
    free(ls->real);
    ls->real = ls->hyperlinks ? realpath(d->name, NULL) : NULL;
    clock_gettime(CLOCK_REALTIME, &ls->now);
    ls->any_quoted = false;
    if (heading)
        put_heading(ls, d->name);
    /* Without an order or a total, names need not wait for each other. */
    bool at_once = ls->order == BY_NOTHING && ls->layout == ONE && !ls->blocks && !ls->recursive;
    if (at_once)
        memset(&ls->widths, 0, sizeof ls->widths);
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(folder);
        if (!entry) {
            if (errno)
                wrong(ls, d->operand, "cannot open directory", d->name);
            break;
        }
        if (interrupt_state)
            break;
        if (left_out(ls, entry->d_name))
            continue;
        add_file(ls, fd, d->name, entry->d_name, type_of(entry), entry->d_ino);
        if (at_once) {
            put_files(ls, d->name);
            forget_files(ls);
        }
    }
    closedir(folder);
    sort_files(ls);
    measure(ls);
    if (ls->layout == LONG || ls->blocks)
        put_total(ls);
    put_files(ls, d->name);
    if (ls->recursive)
        queue_folders(ls, d->name);
    forget_files(ls);
}

static void show_operands(Ls *ls, char *const *names, int count)
{
    clock_gettime(CLOCK_REALTIME, &ls->now);
    if (!count) {
        if (ls->as_files) {
            add_file(ls, AT_FDCWD, NULL, ".", 0, 0);
        } else {
            Dir *d = xmalloc(sizeof *d);
            *d = (Dir){ .name = savestring("."), .operand = true };
            ls->dirs = d;
        }
    }
    for (int i = 0; i < count; i++)
        add_file(ls, AT_FDCWD, NULL, names[i], 0, 0);
    sort_files(ls);
    measure(ls);
    if (!ls->as_files) {
        queue_folders(ls, NULL);
        size_t kept = 0;
        for (size_t i = 0; i < ls->files.count; i++) {
            File *f = &ls->files.list[i];
            if (S_ISDIR(f->st.st_mode)) {
                free(f->name);
                free(f->shown);
                free(f->target);
                free(f->context);
            } else {
                ls->files.list[kept++] = *f;
            }
        }
        ls->files.count = kept;
    }
    ls->shown_before = ls->files.count > 0;
    put_files(ls, NULL);
    forget_files(ls);
}

/* --- options --------------------------------------------------------------- */

/* One that is too large is 0, which is no limit, and leaves its mark in errno. */
static bool number_option(const char *text, long *value)
{
    char *end;
    errno = 0;
    unsigned long long n = strtoull(text, &end, 0);
    if (end == text || *end || strchr(text, '-') || (errno && errno != ERANGE))
        return false;
    errno = errno ? errno : n > INT64_MAX ? EOVERFLOW : 0;
    *value = errno ? 0 : n > LONG_MAX ? LONG_MAX : (long)n; /* a long can have 32 bits */
    return true;
}

static bool time_formats(Ls *ls, const char *style, const char *name)
{
    static const char *const names[] = { "full-iso", "long-iso", "iso", "locale", NULL };
    if (!strncmp(style, "posix-", 6)) {
        const char *locale = setlocale(LC_TIME, NULL);
        if (locale && strcmp(locale, "C") && strcmp(locale, "POSIX"))
            style += 6;
        else
            style = "locale";
    }
    if (*style == '+') {
        const char *line = strchr(style, '\n');
        if (line && strchr(line + 1, '\n')) {
            builtin_error("invalid time style format %s", bos_q(style + 1));
            return false;
        }
        ls->old_time = line ? substring(style, 1, (int)(line - style)) : savestring(style + 1);
        ls->new_time = savestring(line ? line + 1 : style + 1);
        return true;
    }
    int unclear = 0, kind = bos_argmatch_find(style, names, NULL, &unclear);
    if (kind < 0) {
        builtin_error("%s argument %s for %s", unclear ? "ambiguous" : "invalid", bos_q(style), bos_q("time style"));
        fputs("Valid arguments are:\n  - [posix-]full-iso\n  - [posix-]long-iso\n  - [posix-]iso\n  - [posix-]locale\n"
              "  - +FORMAT (e.g., +%H:%M) for a 'date'-style format\n", stderr);
        bos_try_help(name);
        return false;
    }
    static const char *const formats[][2] = {
        { "%Y-%m-%d %H:%M:%S.%N %z", "%Y-%m-%d %H:%M:%S.%N %z" }, { "%Y-%m-%d %H:%M", "%Y-%m-%d %H:%M" },
        { "%Y-%m-%d ", "%m-%d %H:%M" }, { "%b %e  %Y", "%b %e %H:%M" },
    };
    ls->old_time = savestring(formats[kind][0]);
    ls->new_time = savestring(formats[kind][1]);
    return true;
}

static void block_units(Ls *ls, const char *option)
{
    ls->unit = (struct bos_block_size){ .size = getenv("POSIXLY_CORRECT") ? 512 : 1024 };
    ls->file_unit = (struct bos_block_size){ .size = 1 };
    const char *common = getenv("LS_BLOCK_SIZE");
    common = common ? common : getenv("BLOCK_SIZE");
    struct bos_block_size found = { 0 };
    if (option || common) {
        if (!bos_parse_block_size(option ? option : common, &found))
            ls->unit = ls->file_unit = found;
    } else if (getenv("BLOCKSIZE") && !bos_parse_block_size(getenv("BLOCKSIZE"), &found)) {
        ls->unit = found;
    }
}

static long line_width(void)
{
    struct winsize size;
    if (!ioctl(STDOUT_FILENO, TIOCGWINSZ, &size) && size.ws_col)
        return size.ws_col;
    const char *given = getenv("COLUMNS");
    long width;
    if (given && *given) {
        if (number_option(given, &width))
            return width;
        builtin_error("ignoring invalid width in environment variable COLUMNS: %s", bos_q(given));
    }
    return 80;
}

static void add_pattern(Pattern **list, const char *text)
{
    Pattern *p = xmalloc(sizeof *p);
    *p = (Pattern){ .next = *list, .text = text };
    *list = p;
}

typedef struct {
    int layout, order, clock, style, colors, hyperlinks, controls; /* -1: not given */
    long width, tab;
    bool kibibytes;
    const char *time_style, *block_size;
} Given;

/* The value of one of the options that have WORDS, or -1 after a message */
static int word(const char *prog, const char *option, const char *arg, const char *const *names, const int *values)
{
    return bos_argmatch(prog, option, arg, names, values);
}

/* WHEN of --color, --hyperlink and --classify: 1, 0, or whether standard output is a terminal */
static int when_word(const char *prog, const char *option, const char *arg)
{
    static const char *const names[] = { "always", "yes", "force", "never", "no", "none", "auto", "tty", "if-tty", NULL };
    static const int values[] = { 1, 1, 1, 0, 0, 0, 2, 2, 2 };
    int value = arg ? word(prog, option, arg, names, values) : 1;
    return value == 2 ? isatty(STDOUT_FILENO) : value;
}

static const char *const style_names[] = {
    "literal", "shell", "shell-always", "shell-escape", "shell-escape-always", "c", "c-maybe", "escape", "locale", "clocale", NULL
};

enum {
    AUTHOR = BOS_OPT_FIRST, BLOCK_SIZE, COLOR, DEREF_TO_DIR, FILE_TYPES, FORMAT, FULL_TIME, DIRS_FIRST, HIDE, HYPERLINK, MARKS,
    STYLE, SHOW_CONTROLS, SI, SORT, TIME, TIME_STYLE, ZERO
};

static const struct bos_longopt options[] = {
    { "all", BOS_NO_ARG, 'a' }, { "almost-all", BOS_NO_ARG, 'A' }, { "author", BOS_NO_ARG, AUTHOR },
    { "block-size", BOS_REQ_ARG, BLOCK_SIZE }, { "classify", BOS_OPT_ARG, 'F' }, { "color", BOS_OPT_ARG, COLOR },
    { "context", BOS_NO_ARG, 'Z' }, { "directory", BOS_NO_ARG, 'd' }, { "dired", BOS_NO_ARG, 'D' },
    { "dereference-command-line", BOS_NO_ARG, 'H' }, { "dereference-command-line-symlink-to-dir", BOS_NO_ARG, DEREF_TO_DIR },
    { "dereference", BOS_NO_ARG, 'L' }, { "escape", BOS_NO_ARG, 'b' }, { "full-time", BOS_NO_ARG, FULL_TIME },
    { "file-type", BOS_NO_ARG, FILE_TYPES }, { "format", BOS_REQ_ARG, FORMAT },
    { "group-directories-first", BOS_NO_ARG, DIRS_FIRST }, { "human-readable", BOS_NO_ARG, 'h' },
    { "hide-control-chars", BOS_NO_ARG, 'q' }, { "hide", BOS_REQ_ARG, HIDE }, { "hyperlink", BOS_OPT_ARG, HYPERLINK },
    { "inode", BOS_NO_ARG, 'i' }, { "ignore-backups", BOS_NO_ARG, 'B' }, { "ignore", BOS_REQ_ARG, 'I' },
    { "indicator-style", BOS_REQ_ARG, MARKS }, { "kibibytes", BOS_NO_ARG, 'k' }, { "literal", BOS_NO_ARG, 'N' },
    { "numeric-uid-gid", BOS_NO_ARG, 'n' }, { "no-group", BOS_NO_ARG, 'G' }, { "quote-name", BOS_NO_ARG, 'Q' },
    { "quoting-style", BOS_REQ_ARG, STYLE }, { "reverse", BOS_NO_ARG, 'r' }, { "recursive", BOS_NO_ARG, 'R' },
    { "size", BOS_NO_ARG, 's' }, { "si", BOS_NO_ARG, SI }, { "show-control-chars", BOS_NO_ARG, SHOW_CONTROLS },
    { "sort", BOS_REQ_ARG, SORT }, { "tabsize", BOS_REQ_ARG, 'T' }, { "time", BOS_REQ_ARG, TIME },
    { "time-style", BOS_REQ_ARG, TIME_STYLE }, { "width", BOS_REQ_ARG, 'w' }, { "zero", BOS_NO_ARG, ZERO }, OWN_LONGOPTS
};

/* One option. A status other than -1 ends ls. */
static int take_option(Ls *ls, Given *given, const char *prog, int option, const char *arg)
{
    static const char *const layout_names[] = {
        "verbose", "long", "commas", "horizontal", "across", "vertical", "single-column", NULL
    };
    static const int layouts[] = { LONG, LONG, COMMAS, ACROSS, ACROSS, DOWN, ONE };
    static const char *const order_names[] = { "none", "size", "time", "version", "extension", "name", "width", NULL };
    static const int orders[] = { BY_NOTHING, BY_SIZE, BY_TIME, BY_VERSION, BY_EXTENSION, BY_NAME, BY_WIDTH };
    static const char *const clock_names[] = {
        "atime", "access", "use", "ctime", "status", "mtime", "modification", "birth", "creation", NULL
    };
    static const int clocks[] = { ACCESSED, ACCESSED, ACCESSED, CHANGED, CHANGED, MODIFIED, MODIFIED, BORN, BORN };
    static const char *const mark_names[] = { "none", "slash", "file-type", "classify", NULL };
    int value = 0;
    switch (option) {
    case 'a': ls->all = true; break;
    case 'A': ls->almost = true, ls->all = false; break;
    case 'b': given->style = BL_Q_ESCAPE; break;
    case 'B': ls->backups = true; break;
    case 'c': given->clock = CHANGED; break;
    case 'C': given->layout = DOWN; break;
    case 'd': ls->as_files = true; break;
    case 'D': given->layout = LONG, ls->dired = true, given->hyperlinks = 0; break;
    case 'f': ls->all = true, given->order = BY_NOTHING; break;
    case 'F':
        if ((value = when_word(prog, "--classify", arg)) > 0)
            ls->marks = CLASSIFY;
        break;
    case 'g': given->layout = LONG, ls->no_owner = true; break;
    case 'G': ls->no_group = true; break;
    case 'h': given->block_size = "human-readable"; break;
    case 'H': ls->links = LINK_OPERAND; break;
    case 'i': ls->inode = true; break;
    case 'I': add_pattern(&ls->ignored, arg); break;
    case 'k': given->kibibytes = true; break;
    case 'l': given->layout = LONG; break;
    case 'L': ls->links = LINK_ALWAYS; break;
    case 'm': given->layout = COMMAS; break;
    case 'n': given->layout = LONG, ls->numeric = true; break;
    case 'N': given->style = BL_Q_LITERAL; break;
    case 'o': given->layout = LONG, ls->no_group = true; break;
    case 'p': ls->marks = SLASH; break;
    case 'q': given->controls = 1; break;
    case 'Q': given->style = BL_Q_C; break;
    case 'r': ls->reverse = true; break;
    case 'R': ls->recursive = true; break;
    case 's': ls->blocks = true; break;
    case 'S': given->order = BY_SIZE; break;
    case 't': given->order = BY_TIME; break;
    case 'T':
        if (!number_option(arg, &given->tab)) {
            builtin_error("invalid tab size: %s", bos_q(arg));
            return 2;
        }
        if (errno) {
            builtin_error("invalid tab size: %s: %s", bos_q(arg), strerror(EOVERFLOW));
            return 2;
        }
        break;
    case 'u': given->clock = ACCESSED; break;
    case 'U': given->order = BY_NOTHING; break;
    case 'v': given->order = BY_VERSION; break;
    case 'w':
        if (!number_option(arg, &given->width)) {
            builtin_error("invalid line width: %s", bos_q(arg));
            return 2;
        }
        break;
    case 'x': given->layout = ACROSS; break;
    case 'X': given->order = BY_EXTENSION; break;
    case 'Z': ls->context = true; break;
    case '1': given->layout = given->layout == LONG ? LONG : ONE; break;
    case AUTHOR: ls->author = true; break;
    case BLOCK_SIZE: {
        struct bos_block_size unit;
        if (bos_block_size_arg(arg, "--block-size", &unit))
            return 2;
        given->block_size = arg;
        break;
    }
    case COLOR: value = given->colors = when_word(prog, "--color", arg); break;
    case DEREF_TO_DIR: ls->links = LINK_TO_DIR; break;
    case FILE_TYPES: ls->marks = FILE_TYPE; break;
    case FORMAT: value = given->layout = word(prog, "--format", arg, layout_names, layouts); break;
    case FULL_TIME: given->layout = LONG, given->time_style = "full-iso"; break;
    case DIRS_FIRST: ls->dirs_first = true; break;
    case HIDE: add_pattern(&ls->hidden, arg); break;
    case HYPERLINK: value = given->hyperlinks = when_word(prog, "--hyperlink", arg); break;
    case MARKS:
        value = word(prog, "--indicator-style", arg, mark_names, NULL);
        ls->marks = value < 0 ? NO_MARK : (Marks)value;
        break;
    case STYLE: value = given->style = word(prog, "--quoting-style", arg, style_names, NULL); break;
    case SHOW_CONTROLS: given->controls = 0; break;
    case SI: given->block_size = "si"; break;
    case SORT: value = given->order = word(prog, "--sort", arg, order_names, orders); break;
    case TIME: value = given->clock = word(prog, "--time", arg, clock_names, clocks); break;
    case TIME_STYLE: given->time_style = arg; break;
    case ZERO:
        ls->zero = true;
        given->colors = 0;
        given->controls = 0;
        given->layout = given->layout == LONG ? LONG : ONE;
        given->style = BL_Q_LITERAL;
        break;
    default: return -2;
    }
    return value < 0 ? 1 : -1;
}

/* Its name in "Try 'ls --help'". AS is 'l' for ls, 'd' for dir and 'v' for vdir. */
static const char *called(int as)
{
    return bos_shim_prog_name(as == 'd' ? "dir" : as == 'v' ? "vdir" : "ls");
}

/* What the options leave open. A status other than -1 ends ls. */
static int settle(Ls *ls, const Given *given, int as)
{
    bool terminal = as == 'l' && isatty(STDOUT_FILENO);
    ls->layout = given->layout >= 0 ? (Layout)given->layout : as == 'v' ? LONG : as == 'd' || terminal ? DOWN : ONE;
    ls->style = given->style;
    const char *style = getenv("QUOTING_STYLE");
    if (ls->style < 0 && style) {
        for (int i = 0; style_names[i]; i++)
            if (!strcmp(style, style_names[i]))
                ls->style = i;
        if (ls->style < 0)
            builtin_error("ignoring invalid value of environment variable QUOTING_STYLE: %s", bos_q(style));
    }
    if (ls->style < 0)
        ls->style = as != 'l' ? BL_Q_ESCAPE : terminal ? BL_Q_SHELL_ESCAPE : BL_Q_LITERAL;
    ls->hidden_marks = given->controls >= 0 ? given->controls : terminal;
    ls->clock = given->clock >= 0 ? (Clock)given->clock : MODIFIED;
    ls->order = given->order >= 0 ? (Order)given->order : given->clock >= 0 && ls->layout != LONG ? BY_TIME : BY_NAME;
    ls->colors = given->colors > 0;
    ls->hyperlinks = given->hyperlinks > 0;
    ls->tab = 8;
    const char *tab = getenv("TABSIZE");
    if (ls->layout == DOWN || ls->layout == ACROSS || ls->layout == COMMAS || ls->colors) {
        ls->width = given->width >= 0 ? given->width : line_width();
        if (given->tab < 0 && tab && (!number_option(tab, &ls->tab) || errno == ERANGE)) {
            builtin_error("ignoring invalid tab size in environment variable TABSIZE: %s", bos_q(tab));
            ls->tab = 8;
        }
    }
    ls->tab = given->tab >= 0 ? given->tab : ls->tab;
    ls->dired = ls->dired && ls->layout == LONG && !ls->hyperlinks;
    if (ls->zero && ls->dired) {
        builtin_error("--dired and --zero are incompatible");
        return 2;
    }
    block_units(ls, given->block_size ? given->block_size : NULL);
    if (given->kibibytes && !given->block_size)
        ls->unit = (struct bos_block_size){ .size = 1024 };
    if (ls->links == LINK_UNSET)
        ls->links = ls->as_files || ls->marks == CLASSIFY || ls->layout == LONG ? LINK_STAYS : LINK_TO_DIR;
    if (ls->layout == LONG) {
        const char *times = given->time_style ? given->time_style : getenv("TIME_STYLE");
        if (!time_formats(ls, times ? times : "locale", called(as)))
            return 2;
        read_months(ls);
    }
    if (ls->colors)
        start_colors(ls);
    if (ls->colors)
        ls->tab = 0; /* a tab after a color would not have it */
    if (ls->hyperlinks) {
        char host[256] = "";
        gethostname(host, sizeof host - 1);
        ls->host = savestring(host);
    }
    return -1;
}

static void put_offsets(Ls *ls, const char *title, const bl_buf *offsets)
{
    if (!offsets->n)
        return;
    puts_(ls, title);
    puts_(ls, offsets->p);
    end_line(ls);
}

static void forget(Ls *ls)
{
    forget_files(ls);
    free(ls->files.list);
    for (Dir *d; (d = ls->dirs); free(d)) {
        ls->dirs = d->next;
        free(d->name);
    }
    for (Place *p; (p = ls->places); free(p))
        ls->places = p->outer;
    forget_accounts(&ls->users);
    forget_accounts(&ls->groups);
    for (Pattern *p; (p = ls->ignored); free(p))
        ls->ignored = p->next;
    for (Pattern *p; (p = ls->hidden); free(p))
        ls->hidden = p->next;
    for (Suffix *s; (s = ls->suffixes); free(s)) {
        ls->suffixes = s->next;
        free(s->name.text);
        free(s->value.text);
    }
    for (int i = 0; i < HUES; i++)
        free(ls->color[i].text);
    free(ls->end.text);
    for (int i = 0; i < 12; i++)
        free(ls->months[i]), free(ls->dated[0][i]), free(ls->dated[1][i]);
    free(ls->old_time);
    free(ls->new_time);
    free(ls->host);
    free(ls->real);
    free(ls->out.p);
    free(ls->dired_names.p);
    free(ls->dired_dirs.p);
}

static int list_files(WORD_LIST *words, int as)
{
    Ls ls = { 0 };
    Given given = { -1, -1, -1, -1, -1, -1, -1, -1, -1, false, NULL, NULL };
    bos_getopt g;
    int option, status = -1;
    bos_getopt_init(&g, called(as), "abcdfghiklmnopqrstuvw:xABCDFGHI:LNQRST:UXZ1", options, words);
    while (status == -1 && (option = bos_getopt_next(&g)) != -1) {
        status = take_option(&ls, &given, g.prog, option, g.optarg);
        if (status == -2) {
            forget(&ls);
            status = own_other(&g, option, OWN_VERSION, 2);
            return sh_chkwrite(-1) == -1 ? status : 2;
        }
    }
    if (status == -1)
        status = settle(&ls, &given, as);
    if (status == -1) {
        show_operands(&ls, g.operands, g.noperands);
        bool heading = g.noperands > 1 || ls.recursive;
        while (ls.dirs && !interrupt_state) {
            Dir *d = ls.dirs;
            ls.dirs = d->next;
            show_folder(&ls, d, heading);
            free(d->name);
            free(d);
        }
        /* Those of LS_COLORS can have another meaning than that of a terminal. */
        if (ls.any_color && !(is_text(&ls.color[HUE_CODE_START], "\033[") && is_text(&ls.color[HUE_CODE_STOP], "m"))) {
            put_value(&ls, &ls.color[HUE_CODE_START]);
            put_value(&ls, &ls.color[HUE_CODE_STOP]);
        }
        if (ls.dired) {
            put_offsets(&ls, "//DIRED//", &ls.dired_names);
            put_offsets(&ls, "//SUBDIRED//", &ls.dired_dirs);
            puts_(&ls, "//DIRED-OPTIONS// --quoting-style=");
            puts_(&ls, style_names[ls.style]);
            end_line(&ls);
        }
        flush(&ls);
        status = sh_chkwrite(-1) == -1 ? ls.status : 2;
    }
    forget(&ls);
    bos_getopt_free(&g);
    QUIT;
    return status;
}

/* For dir.c and vdir.c of Bash OS */
int bashos_ls_as_dir(WORD_LIST *list, int longer);
int bashos_ls_as_dir(WORD_LIST *list, int longer) { return list_files(list, longer ? 'v' : 'd'); }

int ls_builtin(WORD_LIST *list);
int ls_builtin(WORD_LIST *list) { return list_files(list, 'l'); }

char *ls_doc[] = {
    "Show the files of folders, or files by their names.",
    "",
    "Without a FILE it is the folder one is in. Names are sorted unless an option says",
    "otherwise. On a terminal they are in columns, elsewhere each has a line.",
    "",
    "Which files:",
    "  -a, --all                    also names that begin with a dot",
    "  -A, --almost-all             the same without . and ..",
    "  -B, --ignore-backups         none that end with ~",
    "      --hide=PATTERN           none that match, unless there is -a or -A",
    "  -I, --ignore=PATTERN         none that match",
    "  -d, --directory              folders themselves and not what is in them",
    "  -R, --recursive              also all folders in the folders",
    "  -H, --dereference-command-line",
    "                               follow links given as FILE",
    "      --dereference-command-line-symlink-to-dir",
    "                               only those to folders, which is the default without -d, -F, -l",
    "  -L, --dereference            follow all links",
    "",
    "Order:",
    "      --sort=WORD              none (-U), size (-S), time (-t), version (-v),",
    "                               extension (-X), width or name",
    "  -r, --reverse                the other way round",
    "      --group-directories-first",
    "                               folders before files, but not with -U",
    "  -f                           as they come, all of them: -a -U",
    "",
    "Layout:",
    "      --format=WORD            long or verbose (-l), commas (-m), across or horizontal",
    "                               (-x), vertical (-C), single-column (-1)",
    "  -w, --width=COLS             how wide lines are, 0 for no limit",
    "  -T, --tabsize=COLS           where tabs are, 0 for none",
    "      --zero                   end each line with a null byte",
    "  -D, --dired                  say where the names are, for the dired of Emacs",
    "",
    "What to show:",
    "  -i, --inode                  the number of the inode",
    "  -s, --size                   the space on the disk, in blocks",
    "  -Z, --context                the security context",
    "  -g, -o, -G, --no-group       with -l: no owner (-g), no group (-o, -G)",
    "  -n, --numeric-uid-gid        with -l: numbers of the owner and group",
    "      --author                 with -l: the author, who is the owner",
    "  -h, --human-readable         sizes as 1K 234M 2G; --si counts in powers of 1000",
    "      --block-size=SIZE        the unit of sizes, such as K, MB, 512",
    "  -k, --kibibytes              blocks of 1024 bytes in spite of the environment",
    "  -c, -u, --time=WORD          the time of: status or ctime (-c), access, atime or use",
    "                               (-u), birth or creation, modification or mtime. It is",
    "                               shown with -l, and sorted by without -l or with -t.",
    "      --time-style=STYLE       full-iso, long-iso, iso, locale or +FORMAT as in date;",
    "                               also TIME_STYLE",
    "      --full-time              -l --time-style=full-iso",
    "",
    "Names:",
    "  -F, --classify[=WHEN]        with a mark: * program, / folder, @ link, | pipe, = socket",
    "      --file-type              the same without *",
    "  -p                           only /",
    "      --indicator-style=WORD   none, slash, file-type or classify",
    "      --color[=WHEN]           in colors, by LS_COLORS (see dircolors)",
    "      --hyperlink[=WHEN]       as links for the terminal",
    "  -N, --literal; -b, --escape; -Q, --quote-name",
    "                               as they are; with escapes as in C; in double quotes",
    "      --quoting-style=WORD     literal, locale, shell, shell-always, shell-escape,",
    "                               shell-escape-always, c, c-maybe, clocale or escape;",
    "                               also QUOTING_STYLE",
    "  -q, --hide-control-chars     ? for what does not print",
    "      --show-control-chars     as it is, which is the default but on a terminal",
    "",
    "      --help                   show this help",
    "      --version                show the version",
    "",
    "WHEN is always, auto for only on a terminal, or never. Without =WHEN it is always.",
    "",
    "Exit status: 0, 1 if something in a folder could not be read, 2 if a FILE could not be",
    "or an option is wrong.",
    NULL
};

struct builtin ls_struct = { "ls", ls_builtin, BUILTIN_ENABLED, ls_doc, "ls [OPTION]... [FILE]...", 0 };
