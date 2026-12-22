/* SPDX-License-Identifier: MIT */
/* vi-maps.h: :map, :abbreviate and their relatives.
 *
 * They only matter for the keys of :normal and of key files. A mapping is
 * replaced in the keys that are still to come, so everything that reads keys
 * works as if the result had been typed.
 */
#ifndef BOS_VI_MAPS_H
#define BOS_VI_MAPS_H

enum { VM_N = 1, VM_X = 2, VM_S = 4, VM_O = 8, VM_I = 16, VM_C = 32,
       VM_ALL = VM_N | VM_X | VM_S | VM_O };

/* A key without a character: this byte, its name, and the byte again. */
#define VM_SPECIAL '\377'

typedef struct vm_map {
    char *lhs, *rhs;
    size_t ln, rn;
    int modes, abbr, nore;
    int expr;                   /* <expr>: the value of an expression */
} vm_map;

/* The commands: 'm' defines, 'r' too but without mapping the result again,
   'u' removes, 'c' removes all. */
static const struct { const char *name; int min, modes, what, abbr; } vm_names[] = {
    { "map", 3, VM_ALL, 'm', 0 }, { "mapclear", 4, VM_ALL, 'c', 0 },
    { "noremap", 2, VM_ALL, 'r', 0 }, { "unmap", 3, VM_ALL, 'u', 0 },
    { "nmap", 2, VM_N, 'm', 0 }, { "nnoremap", 2, VM_N, 'r', 0 },
    { "nunmap", 3, VM_N, 'u', 0 }, { "nmapclear", 5, VM_N, 'c', 0 },
    { "vmap", 2, VM_X | VM_S, 'm', 0 }, { "vnoremap", 2, VM_X | VM_S, 'r', 0 },
    { "vunmap", 2, VM_X | VM_S, 'u', 0 }, { "vmapclear", 5, VM_X | VM_S, 'c', 0 },
    { "xmap", 2, VM_X, 'm', 0 }, { "xnoremap", 2, VM_X, 'r', 0 },
    { "xunmap", 2, VM_X, 'u', 0 }, { "xmapclear", 5, VM_X, 'c', 0 },
    { "smap", 4, VM_S, 'm', 0 }, { "snoremap", 4, VM_S, 'r', 0 },
    { "sunmap", 4, VM_S, 'u', 0 }, { "smapclear", 5, VM_S, 'c', 0 },
    { "omap", 2, VM_O, 'm', 0 }, { "onoremap", 3, VM_O, 'r', 0 },
    { "ounmap", 2, VM_O, 'u', 0 }, { "omapclear", 5, VM_O, 'c', 0 },
    { "imap", 2, VM_I, 'm', 0 }, { "inoremap", 3, VM_I, 'r', 0 },
    { "iunmap", 2, VM_I, 'u', 0 }, { "imapclear", 5, VM_I, 'c', 0 },
    { "cmap", 2, VM_C, 'm', 0 }, { "cnoremap", 3, VM_C, 'r', 0 },
    { "cunmap", 2, VM_C, 'u', 0 }, { "cmapclear", 5, VM_C, 'c', 0 },
    { "abbreviate", 2, VM_I | VM_C, 'm', 1 }, { "noreabbrev", 5, VM_I | VM_C, 'r', 1 },
    { "unabbreviate", 3, VM_I | VM_C, 'u', 1 }, { "abclear", 3, VM_I | VM_C, 'c', 1 },
    { "iabbrev", 2, VM_I, 'm', 1 }, { "inoreabbrev", 6, VM_I, 'r', 1 },
    { "iunabbrev", 4, VM_I, 'u', 1 }, { "iabclear", 4, VM_I, 'c', 1 },
    { "cabbrev", 2, VM_C, 'm', 1 }, { "cnoreabbrev", 6, VM_C, 'r', 1 },
    { "cunabbrev", 4, VM_C, 'u', 1 }, { "cabclear", 4, VM_C, 'c', 1 },
};
#define VM_NAMES (sizeof vm_names / sizeof vm_names[0])

/* Which of them the name S of K letters is, or -1. */
static int
vm_command (const char *s, size_t k)
{
    for (size_t i = 0; i < VM_NAMES; i++)
        if (k >= (size_t) vm_names[i].min && k <= strlen (vm_names[i].name)
            && !strncmp (vm_names[i].name, s, k)) return (int) i;
    return -1;
}

static void
vm_free (size_t i)
{
    free (ve->maps[i].lhs);
    free (ve->maps[i].rhs);
    memmove (ve->maps + i, ve->maps + i + 1, (ve->nmaps - i - 1) * sizeof *ve->maps);
    ve->nmaps--;
}

/* Turn <CR>, <C-X> and the like of S into keys. */
static char *
vm_keys (const char *s, size_t n, size_t *out)
{
    static const struct { const char *name; const char *keys; } names[] = {
        { "CR", "\r" }, { "Return", "\r" }, { "Enter", "\r" }, { "NL", "\n" },
        { "NewLine", "\n" }, { "LineFeed", "\n" }, { "LF", "\n" }, { "Esc", "\033" },
        { "Tab", "\t" }, { "Space", " " }, { "BS", "\b" }, { "BackSpace", "\b" },
        { "Del", "\177" }, { "lt", "<" }, { "Bslash", "\\" }, { "Bar", "|" },
        { "Leader", "\\" }, { "LocalLeader", "\\" }, { "Nop", "" }
    };
    ve_buf b = { NULL, 0, 0 };
    int angle = !ve_cpo ('<');
    ve_buf_add (&b, "", 0);
    for (size_t i = 0; i < n; ) {
        if (s[i] == 0x16 && i + 1 < n) { ve_buf_add (&b, s + i + 1, 1); i += 2; continue; }
        const char *e = angle && s[i] == '<' ? memchr (s + i, '>', n - i) : NULL;
        if (!e || e == s + i + 1) { ve_buf_add (&b, s + i++, 1); continue; }
        const char *w = s + i + 1;
        size_t len = (size_t) (e - w), k;
        for (k = 0; k < sizeof names / sizeof names[0]; k++)
            if (strlen (names[k].name) == len && !strncasecmp (names[k].name, w, len)) break;
        if (k < sizeof names / sizeof names[0]) {
            ve_buf_add (&b, names[k].keys, strlen (names[k].keys));
            i += len + 2;
            continue;
        }
        if (len == 3 && (*w == 'C' || *w == 'c') && w[1] == '-'
            && (isalpha ((unsigned char) w[2]) || strchr ("[\\]^_", w[2]))) {
            char c = (char) (toupper ((unsigned char) w[2]) & 0x1f);
            ve_buf_add (&b, &c, 1);
            i += len + 2;
            continue;
        }
        /* Another name of letters, digits and -: a key that no text has. */
        for (k = 0; k < len && (isalnum ((unsigned char) w[k]) || w[k] == '-'); k++) ;
        if (k == len && isupper ((unsigned char) *w)) {
            char x = VM_SPECIAL;
            ve_buf_add (&b, &x, 1);
            ve_buf_add (&b, w, len);
            ve_buf_add (&b, &x, 1);
            i += len + 2;
            continue;
        }
        ve_buf_add (&b, s + i++, 1);
    }
    *out = b.n;
    return b.s;
}

/* Cut ARG where the next command begins. */
static void
vm_cut (ve_cmd *c)
{
    char *w = c->arg;
    int back = !ve_cpo ('b');
    for (char *p = c->arg; *p; p++) {
        if (*p == 0x16 && p[1]) { if (p[1] != '|') *w++ = *p; *w++ = *++p; continue; }
        if (back && *p == '\\' && p[1] == '|') { *w++ = *++p; continue; }
        if (*p == '|' || *p == '\n') { c->next = p + 1; break; }
        *w++ = *p;
    }
    *w = '\0';
}

static int
vm_define (ve_cmd *c)
{
    size_t k = 0;
    while (isalpha ((unsigned char) c->cmd[k])) k++;
    int i = vm_command (c->cmd, k);
    vm_cut (c);
    if (i < 0) return -1;
    int modes = vm_names[i].modes, what = vm_names[i].what, abbr = vm_names[i].abbr;
    if (c->bang) modes = VM_I | VM_C;
    if (what == 'c') {
        if (*ve_skipwhite (c->arg) && strncmp (ve_skipwhite (c->arg), "<buffer>", 8)) return ve_error ("E474: Invalid argument");
        for (size_t j = ve->nmaps; j-- > 0; )
            if (ve->maps[j].abbr == abbr && !(ve->maps[j].modes &= ~modes)) vm_free (j);
        return 0;
    }
    char *p = ve_skipwhite (c->arg);
    int unique = 0, expr = 0;
    for (;;) {
        static const char *const words[] = { "<buffer>", "<silent>", "<nowait>", "<special>",
                                             "<script>", "<unique>", "<expr>" };
        size_t j;
        for (j = 0; j < sizeof words / sizeof words[0]; j++)
            if (!strncmp (p, words[j], strlen (words[j]))) break;
        if (j == sizeof words / sizeof words[0]) break;
        if (j == 5) unique = 1;
        if (j == 6) expr = 1;
        p = ve_skipwhite (p + strlen (words[j]));
    }
    char *e = p;
    while (*e && *e != ' ' && *e != '\t') { if (*e == 0x16 && e[1]) e++; e++; }
    char *r = ve_skipwhite (e);
    if (what == 'u') while (*e) e++;
    if (what != 'u' && !*r) return 0;           /* a list, for the screen */
    if (e == p) return ve_error ("E474: Invalid argument");
    if (ve->tostatus) return ve_unsupported ("mappings and abbreviations on the screen");
    size_t ln, rn;
    char *lhs = vm_keys (p, (size_t) (e - p), &ln);
    if (what == 'u') {
        int hit = 0;
        for (size_t j = ve->nmaps; j-- > 0; ) {
            vm_map *m = &ve->maps[j];
            if (m->abbr != abbr || m->ln != ln || memcmp (m->lhs, lhs, ln) || !(m->modes & modes)) continue;
            hit = 1;
            if (!(m->modes &= ~modes)) vm_free (j);
        }
        free (lhs);
        return hit ? 0 : ve_error (abbr ? "E24: No such abbreviation" : "E31: No such mapping");
    }
    if (abbr) {
        /* Its characters are of one kind, but for the last or the first ones. */
        int last = 0, first = -1, turns = 0;
        for (size_t j = 0; j < ln; ) {
            uint32_t ch;
            j += (size_t) vr_decode (ve->utf8, lhs + j, ln - j, &ch);
            int w = vr_iskeyword (ve->utf8, 1, ch);
            if (first < 0) first = w;
            else if (w != last) turns++;
            last = w;
        }
        if (last && (turns > 1 || (turns && first))) {
            free (lhs);
            return ve_error ("E474: Invalid argument");
        }
    }
    char *rhs = vm_keys (r, strlen (r), &rn);
    if (!abbr && !strcasecmp (r, "<Nop>")) rn = 0;
    for (size_t j = ve->nmaps; j-- > 0; ) {
        vm_map *m = &ve->maps[j];
        if (m->abbr != abbr || m->ln != ln || memcmp (m->lhs, lhs, ln) || !(m->modes & modes)) continue;
        if (unique) {
            free (lhs);
            free (rhs);
            return ve_error (abbr ? "E226: Abbreviation already exists for %s"
                                  : "E227: Mapping already exists for %s", p);
        }
        if (!(m->modes &= ~modes)) vm_free (j);
    }
    ve->maps = xrealloc (ve->maps, (ve->nmaps + 1) * sizeof *ve->maps);
    vm_map m = { lhs, rhs, ln, rn, modes, abbr, what == 'r', expr };
    ve->maps[ve->nmaps++] = m;
    return 0;
}

#endif
