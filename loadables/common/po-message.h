/* SPDX-License-Identifier: MIT */
static const char *const po_formats[] = {
        "c", "objc", "sh", "python", "python-brace", "java", "java-printf",
        "javascript", "csharp", "php", "perl", "perl-brace", "lua", "awk",
        "qt", "qt-plural", "kde", "kde-kuit", "boost", "ruby", "lisp",
        "elisp", "librep", "scheme", "smalltalk", "tcl", "ycp", "gcc-internal", NULL
    };

typedef struct { const char *name; int line; } Ref;
typedef struct Message Message;
struct Message {
    const char *id, *ctx, *plural, *origin;
    int line, excluded, po_input, po_line, po_charset;
    Strings notes, comments, flags, translations, previous;
    struct { Ref *v; int n, cap; } refs;
    int obsolete, used, occurrences, conflicts;
    const char *label, *domain;
    Message *next;
};

typedef struct { Message **v; int n, cap; } Messages;
static Messages catalog;
static Message *index_by_id[16384];

static Message **
message_bucket (const char *domain, const char *ctx, const char *id)
{
    unsigned h = 0;
    for (const char *s = domain; s && *s; s++) h = h * 33 + (unsigned char)*s;
    for (const char *s = ctx; s && *s; s++) h = h * 33 + (unsigned char)*s;
    for (const char *s = id; *s; s++) h = h * 33 + (unsigned char)*s;
    return &index_by_id[h % 16384];
}

static Message *
lookup (const char *domain, const char *ctx, const char *id)
{
    Message **bucket = message_bucket (domain, ctx, id);
    for (Message *m = *bucket; m; m = m->next)
        if ((!domain || (m->domain && EQ (m->domain, domain))) && EQ (m->id, id) && (ctx ? m->ctx && EQ (ctx, m->ctx) : !m->ctx))
            return m;
    Message *m = grow (NULL, sizeof *m);
    *m = (Message){.domain = domain, .ctx = ctx, .id = id, .next = *bucket};
    *bucket = m;
    return m;
}

static void
reference (Message *m, const char *name, int line)
{
    if (!opt.location && !opt.byfile) return;
    if (opt.location == 1 && opt.layout != TABLE) line = -1;
    for (int i = m->refs.n; i--;)
        if (m->refs.v[i].line == line && EQ (m->refs.v[i].name, name)) return;
    Ref r = {name, line};
    PUSH (m->refs, r);
}

static void
po_comment (Message *m, char *s)
{
    if (*s == '.') PUSH (m->comments, trim (s+1));
    else if (*s == '|') PUSH (m->previous, trim (s+1));
    else if (*s == ':' || *s == ',') {
        int flag = *s++ == ',';
        char *item;
        while ((item = strsep (&s, flag ? ", " : " \t"))) {
            if (!*item) continue;
            if (flag) unique (&m->flags, item);
            else {
                char *p = strrchr (item, ':');
                int line = -1;
                if (p && isdigit ((unsigned char)p[1])) { *p++ = 0; line = strtol (p, NULL, 10); }
                reference (m, item, line);
            }
        }
    } else PUSH (m->notes, trim (s));
}
