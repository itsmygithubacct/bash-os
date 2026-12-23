/* SPDX-License-Identifier: MIT */
/* git-refs.h - lists of refs: the formats and orders of `git for-each-ref`,
   `git branch` and `git tag`, and what those commands do to a ref.

   Included by git.c behind the helpers for commits, dates, trailers, colours,
   columns, worktrees and upstreams, which this code builds on. */

#ifndef BASH_OS_GIT_REF_LISTS_H
#define BASH_OS_GIT_REF_LISTS_H

/* ---- fields ------------------------------------------------------------- */

enum git_ref_field {
    REF_NAME, REF_TYPE, REF_SIZE, REF_DELTA, REF_ID, REF_TREE, REF_PARENT,
    REF_PARENTS, REF_TARGET, REF_TARGET_TYPE, REF_TAG, REF_WHO, REF_WHO_NAME,
    REF_WHO_EMAIL, REF_WHO_DATE, REF_SUBJECT, REF_BODY, REF_TRAILERS,
    REF_CONTENTS, REF_RAW, REF_UPSTREAM, REF_PUSH, REF_SYMREF, REF_FLAG,
    REF_HEAD, REF_COLOR, REF_WORKTREE, REF_ALIGN, REF_END, REF_IF, REF_THEN,
    REF_ELSE, REF_REST, REF_APART, REF_DESCRIBE, REF_NONE
};

/* What takes a word behind the colon: 'n' nothing, 'i' anything, which it
   passes over, and else a reader of its own. */
static const struct {
    const char *name;
    enum git_ref_field field;
    char takes, number;                 /* is it compared as a number? */
    const char *who;
} git_ref_fields[] = {
    { "refname", REF_NAME, 'r', 0, NULL },
    { "objecttype", REF_TYPE, 'n', 0, NULL },
    { "objectsize", REF_SIZE, 's', 1, NULL },
    { "objectname", REF_ID, 'o', 0, NULL },
    { "tree", REF_TREE, 'o', 0, NULL },
    { "parent", REF_PARENT, 'o', 0, NULL },
    { "numparent", REF_PARENTS, 'i', 1, NULL },
    { "object", REF_TARGET, 'i', 0, NULL },
    { "type", REF_TARGET_TYPE, 'i', 0, NULL },
    { "tag", REF_TAG, 'i', 0, NULL },
    { "author", REF_WHO, 'i', 0, "author" },
    { "authorname", REF_WHO_NAME, 'w', 0, "author" },
    { "authoremail", REF_WHO_EMAIL, 'e', 0, "author" },
    { "authordate", REF_WHO_DATE, 'd', 1, "author" },
    { "committer", REF_WHO, 'i', 0, "committer" },
    { "committername", REF_WHO_NAME, 'w', 0, "committer" },
    { "committeremail", REF_WHO_EMAIL, 'e', 0, "committer" },
    { "committerdate", REF_WHO_DATE, 'd', 1, "committer" },
    { "tagger", REF_WHO, 'i', 0, "tagger" },
    { "taggername", REF_WHO_NAME, 'w', 0, "tagger" },
    { "taggeremail", REF_WHO_EMAIL, 'e', 0, "tagger" },
    { "taggerdate", REF_WHO_DATE, 'd', 1, "tagger" },
    { "creator", REF_WHO, 'i', 0, "" },
    { "creatordate", REF_WHO_DATE, 'd', 1, "" },
    { "subject", REF_SUBJECT, 'j', 0, NULL },
    { "body", REF_BODY, 'n', 0, NULL },
    { "trailers", REF_TRAILERS, 't', 0, NULL },
    { "contents", REF_CONTENTS, 'c', 0, NULL },
    { "raw", REF_RAW, 'z', 0, NULL },
    { "upstream", REF_UPSTREAM, 'u', 0, NULL },
    { "push", REF_PUSH, 'u', 0, NULL },
    { "symref", REF_SYMREF, 'r', 0, NULL },
    { "flag", REF_FLAG, 'i', 0, NULL },
    { "HEAD", REF_HEAD, 'n', 0, NULL },
    { "color", REF_COLOR, 'p', 0, NULL },
    { "worktreepath", REF_WORKTREE, 'i', 0, NULL },
    { "align", REF_ALIGN, 'a', 0, NULL },
    { "end", REF_END, 'i', 0, NULL },
    { "if", REF_IF, 'f', 0, NULL },
    { "then", REF_THEN, 'i', 0, NULL },
    { "else", REF_ELSE, 'i', 0, NULL },
    { "rest", REF_REST, 'x', 0, NULL },
    { "ahead-behind", REF_APART, 'b', 0, NULL },
    { "describe", REF_DESCRIBE, 'g', 0, NULL },
    { "deltabase", REF_DELTA, 'n', 0, NULL },
    { "signature", REF_NONE, 'x', 0, NULL },
    { "is-base", REF_NONE, 'x', 0, NULL },
};

struct git_ref_atom {
    enum git_ref_field field;
    int deref;                          /* of what a tag stands for */
    int number;
    const char *who;
    char *arg;                          /* behind the colon, or NULL */
    /* 'f'ull, 's'hort, 'l'strip, 'r'strip; for an upstream 't'rack, '<'
       trackshort, remote 'n'ame and remote re'f' too. */
    char form;
    int count, bare;                    /* lstrip=, lines=; nobracket */
    char side;                          /* of an align */
    int trim, local;                    /* of an email */
    struct git_date_format date;
    struct git_trailer_format trailers;
    char id[41];                        /* of ahead-behind: */
};

/* An object a listing asks about, read once. */
struct git_ref_object {
    int state;                          /* 1 read, -1 not there */
    enum bgit_type type;
    char *data;
    size_t len;
};

struct git_ref_value { char *s; long long n; };

struct git_ref_item {
    char *name, *symref, *shown;        /* SHOWN stands in for the name */
    char id[41], peeled[41];
    struct git_ref_object own, target;
    struct git_ref_value *keys;
};

struct git_ref_ids { char (*ids)[41]; int n; };

struct git_refs {
    git_context *ctx;
    const char *kind;                   /* the settings: "branch", "tag" */
    const char *format;
    struct { char *text; size_t len; struct git_ref_atom *atom; } *pieces;
    int n_pieces, color_open;
    const char *quote;                  /* shell, perl, python, tcl */
    int omit_empty, ignore_case, color, settings;
    const char **sorts;
    int n_sorts, n_keys;
    struct { struct git_ref_atom atom; int reverse, version; } *keys;
    struct git_ref_ids points, merged, not_merged, contains, not_contains;
    char *head;                         /* the branch that is checked out */
    struct git_worktree *trees;
    size_t n_trees;
    struct git_ref_item *items;
    size_t n;
    int unsure;                         /* whether a ref belongs in the listing */
    struct bgit_reach *reaches;         /* what the walks for the options above found */
};

/* The "short", "lstrip=" and "rstrip=" a name may be asked for with:
   1, 0 for another word, or -1 with the complaint made. */
static int
git_ref_form (struct git_ref_atom *atom, const char *name, const char *arg)
{
    if (!strcmp (arg, "short")) { atom->form = 's'; return 1; }
    const char *value = !strncmp (arg, "lstrip=", 7) || !strncmp (arg, "rstrip=", 7)
                        ? arg + 7 : !strncmp (arg, "strip=", 6) ? arg + 6 : NULL;
    if (!value) return 0;
    char *end;
    long count = strtol (value, &end, 10);
    if (!*value || *end || count != (int) count) {
        git_fatal ("Integer value expected %s:%s", name, arg);
        return -1;
    }
    atom->form = *arg == 'r' ? 'r' : 'l';
    atom->count = (int) count;
    return 1;
}

/* The words of an align: a width, a side, in any order. */
static int
git_ref_align (struct git_ref_atom *atom)
{
    int width = -1;
    atom->side = 'l';
    for (const char *at = atom->arg; at && *at; ) {
        size_t len = strcspn (at, ",");
        char word[64], *end;
        snprintf (word, sizeof word, "%.*s", (int) len, at);
        const char *value = !strncmp (word, "position=", 9) ? word + 9 : word;
        if (!strcmp (value, "left") || !strcmp (value, "right") ||
            !strcmp (value, "middle"))
            atom->side = *value;
        else {
            value = !strncmp (word, "width=", 6) ? word + 6 : word;
            long n = strtol (value, &end, 10);
            if (!isdigit ((unsigned char) *value) || *end || n > INT_MAX)
                return git_fatal ("unrecognized %%(align) argument: %s", word);
            width = (int) n;
        }
        at += len + (at[len] == ',');
    }
    if (width < 0) return git_fatal ("positive width expected with the %%(align) atom");
    atom->count = width;
    return 0;
}

/* The options of %(trailers), or what is wrong with them. */
static int
git_ref_trailers (struct git_ref_atom *atom, const char *arg)
{
    if (git_trailer_options (arg, arg + strlen (arg), &atom->trailers)) return 0;
    for (const char *at = arg; *at; ) {
        size_t len = strcspn (at, ","), name = strcspn (at, "=,");
        if (!strncmp (at, "key", name) && name == 3 && at[name] != '=')
            return git_fatal ("expected %%(trailers:key=<value>)");
        struct git_trailer_format one;
        if (!git_trailer_options (at, at + len, &one))
            return git_fatal ("unknown %%(trailers) argument: %.*s",
                              (int) (at[name] == '=' && name == len ? name : len), at);
        at += len + (at[len] == ',');
    }
    return git_fatal ("unknown %%(trailers) argument: %s", arg);
}

/* Read the field between "%(" and ")". 0, or the status of a complaint. */
static int
git_ref_atom_read (struct git_refs *refs, const char *text, size_t len,
                   struct git_ref_atom *atom)
{
    memset (atom, 0, sizeof *atom);
    atom->form = 'f';
    char whole[256];
    snprintf (whole, sizeof whole, "%.*s", (int) len, text);
    if (len && *text == '*') { atom->deref = 1; text++; len--; }
    if (!len) return git_fatal ("malformed field name: %s", whole);
    size_t size = 0;
    while (size < len && text[size] != ':') size++;
    size_t i, all = sizeof git_ref_fields / sizeof *git_ref_fields;
    for (i = 0; i < all; i++)
        if (strlen (git_ref_fields[i].name) == size &&
            !strncmp (git_ref_fields[i].name, text, size))
            break;
    if (i == all) return git_fatal ("unknown field name: %s", whole);
    const char *name = git_ref_fields[i].name, *arg = NULL;
    atom->field = git_ref_fields[i].field;
    atom->number = git_ref_fields[i].number;
    atom->who = git_ref_fields[i].who;
    if (size + 1 < len) {
        atom->arg = xmalloc (len - size);
        memcpy (atom->arg, text + size + 1, len - size - 1);
        atom->arg[len - size - 1] = '\0';
        arg = atom->arg;
    }
    int form;
    switch (git_ref_fields[i].takes) {
    case 'i':
        return 0;
    case 'n':
        return arg ? git_fatal ("%%(%s) does not take arguments", name) : 0;
    case 'x':
        if (atom->field == REF_REST)
            return git_fatal ("this command reject atom %%(rest)");
        return git_fatal ("this build's git has no %%(%s) yet", name);
    case 'r':
        if (!arg) return 0;
        form = git_ref_form (atom, name, arg);
        if (form < 0) return GIT_EXIT_FATAL;
        if (form) return 0;
        break;
    case 's':
        if (!arg) return 0;
        if (!strcmp (arg, "disk")) { atom->form = 'd'; return 0; }
        break;
    case 'o':
        if (!arg) return 0;
        if (!strcmp (arg, "short")) { atom->form = 's'; atom->count = GIT_ABBREV; return 0; }
        if (!strncmp (arg, "short=", 6)) {
            char *end;
            long n = strtol (arg + 6, &end, 10);
            if (!isdigit ((unsigned char) arg[6]) || *end || n < 1 || n > INT_MAX)
                return git_fatal ("positive value expected '%s' in %%(%s)",
                                  arg + 6, whole);
            atom->form = 's';
            atom->count = n > 40 ? 40 : (int) n;
            return 0;
        }
        break;
    case 'w': case 'e':
        for (const char *at = arg; at && *at; ) {
            size_t n = strcspn (at, ",");
            if (n == 7 && !strncmp (at, "mailmap", 7)) {
                char file[4200];
                snprintf (file, sizeof file, "%s/.mailmap",
                          refs->ctx->repo.work_tree ? refs->ctx->repo.work_tree : ".");
                if (access (file, F_OK) == 0 ||
                    bgit_config_get (&refs->ctx->cfg, "mailmap.file") ||
                    bgit_config_get (&refs->ctx->cfg, "mailmap.blob"))
                    return git_fatal ("this build's git does not read a mailmap yet");
            } else if (atom->field == REF_WHO_EMAIL && n == 4 && !strncmp (at, "trim", 4))
                atom->trim = 1;
            else if (atom->field == REF_WHO_EMAIL && n == 9 && !strncmp (at, "localpart", 9))
                atom->local = 1;
            else return git_fatal ("unrecognized %%(%s) argument: %s", name, at);
            at += n + (at[n] == ',');
        }
        return 0;
    case 'd':
        git_date_format_init (&atom->date);
        if (!arg) return 0;
        /* A date in a form that is asked for is put in order as text. */
        atom->number = 0;
        return git_date_format_read (&atom->date, arg);
    case 'j':
        if (!arg) return 0;
        if (!strcmp (arg, "sanitize")) { atom->form = 's'; return 0; }
        break;
    case 't':
        return arg ? git_ref_trailers (atom, arg) : 0;
    case 'c':
        if (!arg) return 0;
        if (!strcmp (arg, "subject")) atom->field = REF_SUBJECT;
        else if (!strcmp (arg, "body")) atom->form = 'b';
        else if (!strcmp (arg, "size")) atom->form = 'z', atom->number = 1;
        else if (!strcmp (arg, "signature")) atom->form = 'g';
        else if (!strncmp (arg, "lines=", 6)) {
            char *end;
            long n = strtol (arg + 6, &end, 10);
            if (!isdigit ((unsigned char) arg[6]) || *end || n > INT_MAX)
                return git_fatal ("positive value expected contents:%s", arg);
            atom->form = 'n';
            atom->count = (int) n;
        } else if (!strcmp (arg, "trailers")) atom->field = REF_TRAILERS;
        else if (!strncmp (arg, "trailers:", 9)) {
            atom->field = REF_TRAILERS;
            return git_ref_trailers (atom, arg + 9);
        } else break;
        return 0;
    case 'z':
        if (!arg) return 0;
        if (!strcmp (arg, "size")) { atom->form = 'z'; atom->number = 1; return 0; }
        break;
    case 'u':
        if (!arg) return 0;
        form = git_ref_form (atom, name, arg);
        if (form < 0) return GIT_EXIT_FATAL;
        if (form) return 0;
        for (const char *at = arg; *at; ) {
            size_t n = strcspn (at, ",");
#define IS(word) (n == strlen (word) && !strncmp (at, word, n))
            if (IS ("track")) atom->form = 't';
            else if (IS ("trackshort")) atom->form = '<';
            else if (IS ("nobracket")) atom->bare = 1;
            else if (IS ("remotename")) atom->form = 'n';
            else if (IS ("remoteref")) atom->form = 'm';
            else return git_fatal ("unrecognized %%(%s) argument: %s", name, arg);
#undef IS
            at += n + (at[n] == ',');
        }
        return 0;
    case 'p': {
        if (!arg) return git_fatal ("expected format: %%(color:<color>)");
        struct git_text escape = { NULL, 0, 0 };
        if (git_color_read (arg, strlen (arg), &escape) < 0) {
            free (escape.s);
            fflush (stdout);
            fprintf (stderr, "error: invalid color value: %s\n", arg);
            return git_fatal ("unrecognized color: %%(color:%s)", arg);
        }
        refs->color_open = strcmp (arg, "reset") != 0;
        free (atom->arg);
        atom->arg = escape.s ? escape.s : savestring ("");
        return 0;
    }
    case 'a':
        if (!arg) return git_fatal ("expected format: %%(align:<width>,<position>)");
        return git_ref_align (atom);
    case 'f':
        if (!arg) return 0;
        if (!strncmp (arg, "equals=", 7)) { atom->side = '='; atom->count = 7; }
        else if (!strncmp (arg, "notequals=", 10)) { atom->side = '!'; atom->count = 10; }
        else break;
        return 0;
    case 'b': {
        if (!arg) return git_fatal ("expected format: %%(ahead-behind:<committish>)");
        char id[41];
        if (git_resolve (refs->ctx, arg, id, NULL) < 0 ||
            bgit_peel_to_type (&refs->ctx->odb, id, BGIT_COMMIT, atom->id) < 0)
            return git_fatal ("failed to find '%s'", arg);
        return 0;
    }
    case 'g':
        for (const char *at = arg; at && *at; ) {
            size_t n = strcspn (at, ",");
            if (!(n == 4 && !strncmp (at, "tags", 4)) && strncmp (at, "abbrev=", 7) &&
                strncmp (at, "match=", 6))
                return git_fatal ("unrecognized %%(describe) argument: %s", at);
            at += n + (at[n] == ',');
        }
        return 0;
    }
    return git_fatal ("unrecognized %%(%s) argument: %s", name, arg);
}

/* Take the format apart. 0, a status, or -1 for one that is not closed. */
static int
git_ref_format_read (struct git_refs *refs, const char *format)
{
    size_t len = strlen (format);
    refs->pieces = xmalloc ((len + 2) * sizeof *refs->pieces);
    struct git_text plain = { NULL, 0, 0 };
    for (const char *p = format; ; p++) {
        int hex = p[0] == '%' && isxdigit ((unsigned char) p[1]) &&
                  isxdigit ((unsigned char) p[2]);
        if (*p && !(*p == '%' && p[1] == '(')) {
            char c = *p;
            if (hex) {
                char pair[3] = { p[1], p[2], 0 };
                c = (char) strtol (pair, NULL, 16);
                p += 2;
            } else if (c == '%' && p[1] == '%') p++;
            git_text_add (&plain, &c, 1);
            continue;
        }
        if (plain.n) {
            refs->pieces[refs->n_pieces].text = plain.s;
            refs->pieces[refs->n_pieces].len = plain.n;
            refs->pieces[refs->n_pieces++].atom = NULL;
            memset (&plain, 0, sizeof plain);
        }
        if (!*p) return 0;
        const char *close = strchr (p, ')');
        if (!close) {
            fflush (stdout);
            fprintf (stderr, "error: malformed format string %s\n", p);
            return -1;
        }
        struct git_ref_atom *atom = xmalloc (sizeof *atom);
        int trouble = git_ref_atom_read (refs, p + 2, (size_t) (close - p - 2), atom);
        refs->pieces[refs->n_pieces].text = NULL;
        refs->pieces[refs->n_pieces++].atom = atom;
        if (trouble) return trouble;
        p = close;
    }
}

/* ---- what the fields hold ----------------------------------------------- */

static struct git_ref_object *
git_ref_object (struct git_refs *refs, struct git_ref_item *item, int deref)
{
    struct git_ref_object *object = deref ? &item->target : &item->own;
    if (object->state) return object->state > 0 ? object : NULL;
    const char *id = item->id;
    if (deref) {
        struct git_ref_object *own = git_ref_object (refs, item, 0);
        object->state = -1;
        if (!own || own->type != BGIT_TAG) return NULL;
        /* A tag of a tag goes on to what that one stands for. */
        memcpy (item->peeled, item->id, 41);
        for (int step = 0; step < 16; step++) {
            char next[41];
            if (bgit_peel_to_type (&refs->ctx->odb, item->peeled, BGIT_UNKNOWN, next) < 0 ||
                !strcmp (next, item->peeled))
                break;
            memcpy (item->peeled, next, 41);
        }
        id = item->peeled;
    }
    unsigned char *data = NULL;
    object->state = bgit_odb_read (&refs->ctx->odb, id, &object->type, &data,
                                   &object->len) == 0 ? 1 : -1;
    if (object->state < 0) return NULL;
    /* Read as text from here on, so with an end. */
    object->data = realloc (data, object->len + 1);
    if (!object->data) { free (data); object->state = -1; return NULL; }
    object->data[object->len] = '\0';
    return object;
}

/* The header line NAME of a commit or tag: its value and length. */
static const char *
git_ref_header (const struct git_ref_object *object, const char *name, int number,
                size_t *len)
{
    size_t size = strlen (name);
    if (object->type != BGIT_COMMIT && object->type != BGIT_TAG) return NULL;
    for (const char *line = object->data; *line && *line != '\n'; ) {
        size_t span = strcspn (line, "\n");
        if (!strncmp (line, name, size) && line[size] == ' ' && !number--) {
            *len = span - size - 1;
            return line + size + 1;
        }
        line += span + (line[span] == '\n');
    }
    return NULL;
}

/* The parts of a message: where the subject, the body and a signature begin. */
static void
git_ref_message (const struct git_ref_object *object, const char **subject,
                 size_t *subject_len, const char **body, const char **signature)
{
    static const char *const marks[] = { "-----BEGIN PGP SIGNATURE-----",
        "-----BEGIN PGP MESSAGE-----", "-----BEGIN SIGNED MESSAGE-----",
        "-----BEGIN SSH SIGNATURE-----" };
    const char *at = strstr (object->data, "\n\n"), *end = object->data + strlen (object->data);
    at = at ? at + 2 : end;
    while (*at == '\n') at++;
    *signature = end;
    for (const char *line = at; *line; ) {
        for (size_t i = 0; i < sizeof marks / sizeof *marks; i++)
            if (!strncmp (line, marks[i], strlen (marks[i]))) *signature = line;
        line += strcspn (line, "\n");
        if (*line) line++;
    }
    *subject = at;
    const char *stop = strstr (at, "\n\n");
    if (!stop || stop > *signature) stop = *signature;
    *body = stop;
    while (stop > at && stop[-1] == '\n') stop--;
    *subject_len = (size_t) (stop - at);
    while (**body == '\n') (*body)++;
}

/* NAME as FORM asks for it. */
static void
git_ref_name_put (git_context *ctx, const struct git_ref_atom *atom,
                  const char *name, struct git_text *out)
{
    if (atom->form == 's') { git_text_put (out, git_ref_unique (ctx, name)); return; }
    if (atom->form != 'l' && atom->form != 'r') { git_text_put (out, name); return; }
    int parts = 1, drop = atom->count;
    for (const char *at = name; *at; at++) parts += *at == '/';
    if (drop < 0) drop = parts + drop > 0 ? parts + drop : 0;
    if (drop >= parts) return;
    const char *from = name, *to = name + strlen (name);
    if (atom->form == 'l')
        while (drop--) from = strchr (from, '/') + 1;
    else
        while (drop--) do to--; while (*to != '/');
    git_text_add (out, from, (size_t) (to - from));
}

/* How far COMMIT and BASE are apart: 0, or -1. */
static int
git_ref_apart (git_context *ctx, const char *commit, const char *base,
               long *ahead, long *behind)
{
    const char *one[1] = { commit }, *other[1] = { base };
    char (*ids)[41] = NULL;
    size_t n = 0;
    *ahead = *behind = 0;
    if (!strcmp (commit, base)) return 0;
    if (git_collect_commits (ctx, one, 1, other, 1, 0, -1, &ids, &n) < 0) return -1;
    free (ids);
    *ahead = (long) n;
    ids = NULL;
    n = 0;
    if (git_collect_commits (ctx, other, 1, one, 1, 0, -1, &ids, &n) < 0) return -1;
    free (ids);
    *behind = (long) n;
    return 0;
}

/* "ahead 1, behind 2" of a branch and what it follows; "gone" when that is
   not there, and nothing when they are the same. */
static void
git_ref_track (git_context *ctx, const char *id, const char *upstream, int brief,
               struct git_text *out)
{
    char want[41], commit[41];
    long ahead = 0, behind = 0;
    if (bgit_ref_resolve (&ctx->repo, upstream, want, NULL) != 0) {
        if (!brief) git_text_put (out, "gone");
        return;
    }
    if (bgit_peel_to_type (&ctx->odb, id, BGIT_COMMIT, commit) < 0 ||
        git_ref_apart (ctx, commit, want, &ahead, &behind) < 0)
        return;
    if (brief) {
        git_text_put (out, ahead && behind ? "<>" : ahead ? ">" : behind ? "<" : "=");
        return;
    }
    if (ahead) git_text_printf (out, "ahead %ld%s", ahead, behind ? ", " : "");
    if (behind) git_text_printf (out, "behind %ld", behind);
}

static void
git_ref_follows (struct git_refs *refs, struct git_ref_item *item,
                 const struct git_ref_atom *atom, struct git_text *out)
{
    git_context *ctx = refs->ctx;
    char ref[4200], key[4200];
    int push = atom->field == REF_PUSH;
    if (strncmp (item->name, "refs/heads/", 11)) return;
    const char *branch = item->name + 11;
    if (atom->form == 'n' || atom->form == 'm') {
        const char *value = NULL;
        if (push && atom->form == 'n') {
            snprintf (key, sizeof key, "branch.%s.pushRemote", branch);
            value = bgit_config_get (&ctx->cfg, key);
            if (!value) value = bgit_config_get (&ctx->cfg, "remote.pushDefault");
        }
        snprintf (key, sizeof key, "branch.%s.%s", branch,
                  atom->form == 'n' ? "remote" : "merge");
        if (!value) value = bgit_config_get (&ctx->cfg, key);
        if (value) git_text_put (out, value);
        return;
    }
    if (git_upstream_ref (ctx, branch, push, ref, sizeof ref) <= 0) return;
    if (atom->form == 't' || atom->form == '<') {
        struct git_text apart = { NULL, 0, 0 };
        git_ref_track (ctx, item->id, ref, atom->form == '<', &apart);
        if (apart.n && atom->form == 't' && !atom->bare)
            git_text_printf (out, "[%s]", apart.s);
        else if (apart.n) git_text_put (out, apart.s);
        free (apart.s);
        return;
    }
    git_ref_name_put (ctx, atom, ref, out);
}

static int git_cmd_describe (git_context *ctx, WORD_LIST *args);

/* What `git describe` calls the commit; nothing where it has no name. */
static void
git_ref_describe (struct git_refs *refs, const char *id, const char *options,
                  struct git_text *out)
{
    char commit[41], option[512];
    if (bgit_peel_to_type (&refs->ctx->odb, id, BGIT_COMMIT, commit) < 0) return;
    WORD_LIST *words = make_word_list (make_word (commit), NULL);
    for (const char *at = options; at && *at; ) {
        size_t n = strcspn (at, ",");
        snprintf (option, sizeof option, "--%.*s", (int) n, at);
        words = make_word_list (make_word (option), words);
        at += n + (at[n] == ',');
    }
    FILE *held = tmpfile ();
    int complaints = dup (2), nowhere = open ("/dev/null", O_WRONLY | O_CLOEXEC);
    if (held && complaints >= 0 && nowhere >= 0 && git_capture_start () == 0) {
        dup2 (nowhere, 2);
        int status = git_cmd_describe (refs->ctx, words);
        dup2 (complaints, 2);
        git_capture_end (held, 0);
        rewind (held);
        for (int c; !status && (c = getc (held)) != EOF && c != '\n'; ) {
            char one = (char) c;
            git_text_add (out, &one, 1);
        }
    }
    if (held) fclose (held);
    if (complaints >= 0) close (complaints);
    if (nowhere >= 0) close (nowhere);
    dispose_words (words);
}

/* Write what ATOM stands for in ITEM, and as a number where it is one.
   0, or the status of an object that is not there. */
static int
git_ref_value (struct git_refs *refs, struct git_ref_item *item,
               const struct git_ref_atom *atom, struct git_text *out,
               long long *number)
{
    git_context *ctx = refs->ctx;
    long long n = 0;
    switch (atom->field) {
    case REF_NAME:
        if (atom->deref) return 0;
        if (item->shown) git_text_put (out, item->shown);
        else git_ref_name_put (ctx, atom, item->name, out);
        return 0;
    case REF_SYMREF:
        if (item->symref) git_ref_name_put (ctx, atom, item->symref, out);
        return 0;
    case REF_FLAG: {
        char path[4200];
        struct stat st;
        int packed = bgit_ref_path (&ctx->repo, item->name, path, sizeof path) == 0 &&
                     lstat (path, &st) != 0;
        git_text_put (out, item->symref ? "symref" : packed ? "packed" : "");
        return 0;
    }
    case REF_HEAD:
        git_text_put (out, item->shown || (refs->head && !strcmp (refs->head, item->name))
                           ? "*" : " ");
        return 0;
    case REF_WORKTREE:
        for (size_t i = 0; i < refs->n_trees; i++)
            if (!strcmp (refs->trees[i].branch, item->name)) {
                git_text_put (out, refs->trees[i].path);
                break;
            }
        return 0;
    case REF_COLOR:
        if (git_painting) git_text_put (out, atom->arg);
        return 0;
    case REF_UPSTREAM: case REF_PUSH:
        git_ref_follows (refs, item, atom, out);
        return 0;
    case REF_APART: {
        char commit[41];
        long ahead, behind;
        enum bgit_type type;
        if (bgit_peel_to_type (&ctx->odb, item->id, BGIT_COMMIT, commit) < 0) {
            fflush (stdout);
            if (bgit_object_type (&ctx->odb, item->id, &type) == 0)
                fprintf (stderr, "error: object %s is a %s, not a commit\n", item->id,
                         bgit_type_name (type));
        } else if (!number && git_ref_apart (ctx, commit, atom->id, &ahead, &behind) == 0)
            git_text_printf (out, "%ld %ld", ahead, behind);
        return 0;
    }
    case REF_DESCRIBE:
        git_ref_describe (refs, item->id, atom->arg, out);
        return 0;
    case REF_ID:
        if (!atom->deref) {
            char id[41];
            if (atom->form == 's') git_abbrev (ctx, item->id, atom->count, id, sizeof id);
            else memcpy (id, item->id, 41);
            git_text_put (out, id);
            return 0;
        }
        break;
    default:
        break;
    }

    struct git_ref_object *object = git_ref_object (refs, item, atom->deref);
    if (object && (atom->field == REF_DELTA || atom->form == 'd')) {
        /* What only a file of its own can tell without a look into a pack. */
        const char *of = atom->deref ? item->peeled : item->id;
        struct stat st;
        char path[4200];
        for (size_t i = 0; i < ctx->odb.n_object_dirs; i++) {
            snprintf (path, sizeof path, "%s/%.2s/%s", ctx->odb.object_dirs[i], of, of + 2);
            if (stat (path, &st) < 0) continue;
            n = (long long) st.st_size;
            if (atom->form == 'd') git_text_printf (out, "%lld", n);
            else git_text_fill (out, '0', 40);
            if (number) *number = n;
            return 0;
        }
        return git_fatal ("this build's git has no %%(%s) of an object in a pack yet",
                          atom->form == 'd' ? "objectsize:disk" : "deltabase");
    }
    if (!object) {
        if (atom->deref && item->own.state > 0 && !*item->peeled) return 0;
        return git_fatal ("missing object %s for %s",
                          atom->deref && *item->peeled ? item->peeled : item->id,
                          item->name);
    }
    const char *value = NULL, *id = atom->deref ? item->peeled : item->id;
    size_t len = 0;
    int talks = object->type == BGIT_COMMIT || object->type == BGIT_TAG;
    switch (atom->field) {
    case REF_TYPE:
        git_text_put (out, bgit_type_name (object->type));
        break;
    case REF_SIZE:
        n = (long long) object->len;
        git_text_printf (out, "%lld", n);
        break;
    case REF_ID: case REF_TREE: case REF_PARENT:
        if (atom->field != REF_ID && object->type != BGIT_COMMIT) break;
        for (int i = 0; ; i++) {
            char full[41], shown[41];
            if (atom->field != REF_ID) {
                id = git_ref_header (object, atom->field == REF_TREE ? "tree" : "parent",
                                     i, &len);
                if (!id || len != 40) break;
            }
            snprintf (full, sizeof full, "%.40s", id);
            if (atom->form == 's') git_abbrev (ctx, full, atom->count, shown, sizeof shown);
            else memcpy (shown, full, 41);
            git_text_printf (out, "%s%s", i ? " " : "", shown);
            if (atom->field != REF_PARENT) break;
        }
        break;
    case REF_PARENTS:
        if (object->type != BGIT_COMMIT) break;
        while (git_ref_header (object, "parent", (int) n, &len)) n++;
        git_text_printf (out, "%lld", n);
        break;
    case REF_TARGET: case REF_TARGET_TYPE: case REF_TAG:
        if (object->type != BGIT_TAG) break;
        value = git_ref_header (object, atom->field == REF_TARGET ? "object" :
                                atom->field == REF_TAG ? "tag" : "type", 0, &len);
        if (value) git_text_add (out, value, len);
        break;
    case REF_WHO: case REF_WHO_NAME: case REF_WHO_EMAIL: case REF_WHO_DATE: {
        if (!talks) break;
        const char *who = *atom->who ? atom->who
                          : object->type == BGIT_TAG ? "tagger" : "committer";
        if ((object->type == BGIT_TAG) != !strcmp (who, "tagger")) break;
        value = git_ref_header (object, who, 0, &len);
        if (!value) break;
        if (atom->field == REF_WHO) { git_text_add (out, value, len); break; }
        const char *open = memchr (value, '<', len);
        const char *close = open ? memchr (open, '>', len - (size_t) (open - value)) : NULL;
        if (!close) break;
        if (atom->field == REF_WHO_NAME) {
            while (open > value && open[-1] == ' ') open--;
            git_text_add (out, value, (size_t) (open - value));
        } else if (atom->field == REF_WHO_EMAIL) {
            if (atom->trim || atom->local) open++; else close++;
            const char *at = atom->local ? memchr (open, '@', (size_t) (close - open)) : NULL;
            if (at) close = at;
            git_text_add (out, open, (size_t) (close - open));
        } else {
            char raw[64], shown[1024];
            const char *when = close + 1;
            while (*when == ' ') when++;
            snprintf (raw, sizeof raw, "%.*s", (int) (value + len - when), when);
            if (!isdigit ((unsigned char) *raw) && *raw != '-') break;
            n = atoll (raw);
            git_format_date_as (raw, &atom->date, shown, sizeof shown);
            git_text_put (out, shown);
        }
        break;
    }
    case REF_RAW:
        if (atom->form == 'z') {
            n = (long long) object->len;
            git_text_printf (out, "%lld", n);
        } else git_text_add (out, object->data, object->len);
        break;
    case REF_SUBJECT: case REF_BODY: case REF_CONTENTS: case REF_TRAILERS: {
        if (!talks) break;
        const char *subject, *body, *signature;
        git_ref_message (object, &subject, &len, &body, &signature);
        if (atom->field == REF_SUBJECT) {
            struct git_text line = { NULL, 0, 0 };
            git_text_add (&line, "", 0);
            for (size_t i = 0; i < len; i++) {
                if (subject[i] == '\r' && i + 1 < len && subject[i + 1] == '\n') continue;
                git_text_add (&line, subject[i] == '\n' ? " " : subject + i, 1);
            }
            if (atom->form == 's') {
                char *name = xmalloc (line.n + 1);
                git_patch_name (line.s, name, line.n + 1);
                git_text_put (out, name);
                free (name);
            } else git_text_add (out, line.s, line.n);
            free (line.s);
        } else if (atom->field == REF_TRAILERS) {
            char *text = savestring (subject);
            text[signature - subject] = '\0';
            git_trailers (text, &atom->trailers, out);
            free (text);
        } else if (atom->field == REF_BODY) git_text_put (out, body);
        else if (atom->form == 'b')
            git_text_add (out, body, body < signature ? (size_t) (signature - body) : 0);
        else if (atom->form == 'z') {
            n = (long long) strlen (subject);
            git_text_printf (out, "%lld", n);
        } else if (atom->form == 'g') git_text_put (out, signature);
        else if (atom->form == 'n') {
            for (int i = 0; i < atom->count && subject < signature; i++) {
                size_t span = strcspn (subject, "\n");
                git_text_put (out, i ? "\n    " : "");
                git_text_add (out, subject, span);
                subject += span;
                if (!*subject++) break;
            }
        } else git_text_put (out, subject);
        break;
    }
    default:
        break;
    }
    if (number) *number = n;
    return 0;
}

/* ---- one line of the listing -------------------------------------------- */

/* TEXT as a word of the language asked for. */
static void
git_ref_quoted (const char *how, const char *text, size_t len, struct git_text *out)
{
    if (!how) { git_text_add (out, text, len); return; }
    git_text_put (out, *how == 't' ? "\"" : "'");
    for (size_t i = 0; i < len; i++) {
        char c = text[i];
        const char *special = *how == 's' ? "'!" : *how == 't' ? "[]{}$\\\"" : "'\\";
        if (*how == 's' && strchr (special, c) && c) git_text_printf (out, "'\\%c'", c);
        else if (*how != 's' && strchr (special, c) && c) git_text_printf (out, "\\%c", c);
        else if ((*how == 't' || !strcmp (how, "python")) && c == '\n')
            git_text_put (out, "\\n");
        else if (*how == 't' && c && strchr ("\f\r\t\v", c))
            git_text_printf (out, "\\%c", c == '\f' ? 'f' : c == '\r' ? 'r'
                                          : c == '\t' ? 't' : 'v');
        else git_text_add (out, &c, 1);
    }
    git_text_put (out, *how == 't' ? "\"" : "'");
}

/* An align or an if that has begun, and what has been written inside it. */
struct git_ref_frame {
    const struct git_ref_atom *atom;
    struct git_text out, kept;
    int then, otherwise, holds;
};

static int
git_ref_line (struct git_refs *refs, struct git_ref_item *item, struct git_text *line)
{
    int deep = 0, trouble = 0;
    struct git_ref_frame *frames = xmalloc ((size_t) (refs->n_pieces + 1) * sizeof *frames);
    memset (frames, 0, sizeof *frames);
    for (int i = 0; i < refs->n_pieces && !trouble; i++) {
        const struct git_ref_atom *atom = refs->pieces[i].atom;
        struct git_ref_frame *in = &frames[deep];
        int choosing = deep && in->atom->field == REF_IF;
        if (!atom) {
            git_text_add (&in->out, refs->pieces[i].text, refs->pieces[i].len);
            continue;
        }
        if (atom->field == REF_ALIGN || atom->field == REF_IF) {
            in = &frames[++deep];
            memset (in, 0, sizeof *in);
            in->atom = atom;
        } else if (atom->field == REF_THEN) {
            if (!choosing)
                trouble = git_fatal ("format: %%(then) atom used without a %%(if) atom");
            else if (in->then)
                trouble = git_fatal ("format: %%(then) atom used more than once");
            else if (in->otherwise)
                trouble = git_fatal ("format: %%(then) atom used after %%(else)");
            if (trouble) break;
            in->then = 1;
            const char *said = in->out.s ? in->out.s : "", *wanted = in->atom->arg;
            if (in->atom->side)
                in->holds = !strcmp (said, wanted + in->atom->count) ==
                            (in->atom->side == '=');
            else in->holds = said[strspn (said, " \t\n\r\f\v")] != '\0';
            in->out.n = 0;
        } else if (atom->field == REF_ELSE) {
            if (!choosing)
                trouble = git_fatal ("format: %%(else) atom used without a %%(if) atom");
            else if (!in->then)
                trouble = git_fatal ("format: %%(else) atom used without a %%(then) atom");
            else if (in->otherwise)
                trouble = git_fatal ("format: %%(else) atom used more than once");
            if (trouble) break;
            in->otherwise = 1;
            in->kept = in->out;
            memset (&in->out, 0, sizeof in->out);
        } else if (atom->field == REF_END) {
            if (!deep)
                trouble = git_fatal ("format: %%(end) atom used without corresponding atom");
            else if (choosing && !in->then)
                trouble = git_fatal ("format: %%(if) atom used without a %%(then) atom");
            if (trouble) break;
            struct git_text result = { NULL, 0, 0 };
            if (choosing) {
                struct git_text *chosen = in->otherwise && in->holds ? &in->kept : &in->out;
                if ((in->holds || in->otherwise) && chosen->n)
                    git_text_add (&result, chosen->s, chosen->n);
            } else {
                int gap = in->atom->count - git_text_width (in->out.s ? in->out.s : "",
                                                            in->out.n);
                if (gap < 0) gap = 0;
                int before = in->atom->side == 'l' ? 0
                             : in->atom->side == 'r' ? gap : gap / 2;
                git_text_fill (&result, ' ', (size_t) before);
                if (in->out.n) git_text_add (&result, in->out.s, in->out.n);
                git_text_fill (&result, ' ', (size_t) (gap - before));
            }
            free (in->out.s);
            free (in->kept.s);
            deep--;
            git_ref_quoted (deep ? NULL : refs->quote, result.s ? result.s : "", result.n,
                            &frames[deep].out);
            free (result.s);
        } else {
            struct git_text value = { NULL, 0, 0 };
            trouble = git_ref_value (refs, item, atom, &value, NULL);
            if (!trouble)
                git_ref_quoted (deep ? NULL : refs->quote, value.s ? value.s : "",
                                value.n, &in->out);
            free (value.s);
        }
    }
    if (!trouble && deep) trouble = git_fatal ("format: %%(end) atom missing");
    if (!trouble && refs->color_open && git_painting)
        git_ref_quoted (refs->quote, "\033[m", 3, &frames[0].out);
    for (int i = 1; i <= deep; i++) { free (frames[i].out.s); free (frames[i].kept.s); }
    *line = frames[0].out;
    free (frames);
    return trouble;
}

/* ---- which refs --------------------------------------------------------- */

/* Put the commit NAME of option WHICH down in LIST. 0, or a status. */
static int
git_ref_want (struct git_refs *refs, const char *which, const char *name,
              struct git_ref_ids *list)
{
    char id[41];
    list->ids = xrealloc (list->ids, (size_t) (list->n + 1) * sizeof *list->ids);
    int merged = strstr (which, "merged") != NULL;
    fflush (stdout);
    if (git_resolve (refs->ctx, name, id, NULL) < 0) {
        if (merged) return git_fatal ("malformed object name %s", name);
        fprintf (stderr, "error: malformed object name %s%s%s\n",
                 list == &refs->points ? "'" : "", name, list == &refs->points ? "'" : "");
        return GIT_EXIT_USAGE;
    }
    if (list == &refs->points) memcpy (list->ids[list->n++], id, 41);
    else if (bgit_peel_to_type (&refs->ctx->odb, id, BGIT_COMMIT, list->ids[list->n]) < 0) {
        enum bgit_type type;
        unsigned char *data = NULL;
        size_t len;
        if (bgit_odb_read (&refs->ctx->odb, id, &type, &data, &len) == 0)
            fprintf (stderr, "error: object %s is a %s, not a commit\n", id,
                     bgit_type_name (type));
        free (data);
        if (merged) fprintf (stderr, "error: option `%s' must point to a commit\n", which);
        else fprintf (stderr, "error: no such commit %s\n", name);
        return GIT_EXIT_USAGE;
    } else list->n++;
    return 0;
}

/* An option every listing takes: 1 when W is one, 0 when not; *STATUS is that
   of a mistake in it. */
static int
git_refs_option (struct git_refs *refs, const char *w, int *status)
{
    static const char *const commits[] = { "--points-at=", "--merged=", "--no-merged=",
                                           "--contains=", "--no-contains=" };
    struct git_ref_ids *const lists[] = { &refs->points, &refs->merged, &refs->not_merged,
                                          &refs->contains, &refs->not_contains };
    for (int i = 0; i < 5; i++)
        if (!strncmp (w, commits[i], strlen (commits[i]))) {
            char which[16];
            snprintf (which, sizeof which, "%.*s", (int) strlen (commits[i]) - 3,
                      commits[i] + 2);
            *status = git_ref_want (refs, which, w + strlen (commits[i]), lists[i]);
            return 1;
        }
    if (!strcmp (w, "--no-points-at")) refs->points.n = 0;
    else if (!strncmp (w, "--format=", 9)) refs->format = w + 9;
    else if (!strcmp (w, "--no-format")) refs->format = NULL;
    else if (!strncmp (w, "--sort=", 7)) refs->sorts[refs->n_sorts++] = w + 7;
    else if (!strcmp (w, "--no-sort")) refs->n_sorts = refs->settings = 0;
    else if (!strcmp (w, "--omit-empty")) refs->omit_empty = 1;
    else if (!strcmp (w, "--no-omit-empty")) refs->omit_empty = 0;
    else if (!strcmp (w, "--ignore-case")) refs->ignore_case = 1;
    else if (!strcmp (w, "--no-ignore-case")) refs->ignore_case = 0;
    else if (!strcmp (w, "--no-color")) refs->color = 0;
    else if (!strcmp (w, "--color")) refs->color = 1;
    else if (!strncmp (w, "--color=", 8)) {
        refs->color = git_color_when (w + 8);
        if (refs->color < 0) {
            fflush (stdout);
            fprintf (stderr, "error: option `color' expects \"always\", \"auto\", "
                             "or \"never\"\n");
            *status = GIT_EXIT_USAGE;
        }
    } else return 0;
    return 1;
}

static void
git_refs_say_broken (const char *name)
{
    fflush (stdout);
    fprintf (stderr, "warning: ignoring broken ref %s\n", name);
}

static void
git_refs_start (struct git_refs *refs, git_context *ctx, const char *kind, int words)
{
    memset (refs, 0, sizeof *refs);
    refs->ctx = ctx;
    refs->kind = kind;
    refs->color = -1;
    refs->settings = 1;
    bgit_refs_broken = git_refs_say_broken;
    refs->sorts = xmalloc ((size_t) (words + 1) * sizeof *refs->sorts);
}

static void
git_ref_atom_free (struct git_ref_atom *atom)
{
    if (atom) free (atom->arg);
}

static void
git_ref_item_free (struct git_refs *refs, struct git_ref_item *item)
{
    for (int k = 0; item->keys && k < refs->n_keys; k++) free (item->keys[k].s);
    free (item->keys);
    free (item->name);
    free (item->symref);
    free (item->shown);
    free (item->own.data);
    free (item->target.data);
}

static void
git_refs_release (struct git_refs *refs)
{
    for (size_t i = 0; i < refs->n; i++) git_ref_item_free (refs, &refs->items[i]);
    for (int i = 0; i < refs->n_pieces; i++) {
        free (refs->pieces[i].text);
        git_ref_atom_free (refs->pieces[i].atom);
        free (refs->pieces[i].atom);
    }
    for (int i = 0; i < refs->n_keys; i++) git_ref_atom_free (&refs->keys[i].atom);
    free (refs->pieces);
    free (refs->keys);
    free (refs->sorts);
    free (refs->items);
    free (refs->points.ids);
    free (refs->merged.ids);
    free (refs->not_merged.ids);
    free (refs->contains.ids);
    free (refs->not_contains.ids);
    bgit_reach_free (&refs->reaches);
    free (refs->head);
    free (refs->trees);
    bgit_refs_broken = NULL;
}

/* Does NEW contain OLD? When that cannot be told there is no listing. */
static int
git_ref_contains (struct git_refs *refs, const char *new, const char *old)
{
    int found = bgit_reach_ask (&refs->reaches, &refs->ctx->odb, old, new, 0, 1);
    if (found < 0) refs->unsure = 1;
    return found > 0;
}

/* Is COMMIT merged into TIP? Past a commit that is gone nothing is, as in git,
   and that is said; a damaged one leaves no listing. */
static int
git_ref_merged (struct git_refs *refs, const char *commit, const char *tip)
{
    int found = bgit_reach_ask (&refs->reaches, &refs->ctx->odb, commit, tip, 1, 0);
    if (found < 0 && bgit_odb_stored (&refs->ctx->odb, refs->ctx->odb.lost)) refs->unsure = 1;
    return found > 0;
}

/* Does the ref that holds ID pass the options that narrow the listing? */
static int
git_ref_passes (struct git_refs *refs, const char *id)
{
    git_context *ctx = refs->ctx;
    char commit[41];
    int found = !refs->points.n;
    char at[41];
    memcpy (at, id, 41);
    /* A tag also points at what it is a tag of. */
    while (!found) {
        for (int i = 0; i < refs->points.n && !found; i++)
            found = !strcmp (at, refs->points.ids[i]);
        if (found) break;
        struct git_ref_object object = { 0 };
        unsigned char *data = NULL;
        size_t len = 0;
        const char *next = NULL;
        if (bgit_odb_read (&ctx->odb, at, &object.type, &data, &object.len) < 0) return 0;
        if (object.type == BGIT_TAG && (object.data = realloc (data, object.len + 1))) {
            data = (unsigned char *) object.data;
            object.data[object.len] = '\0';
            next = git_ref_header (&object, "object", 0, &len);
        }
        if (next && len == 40) memcpy (at, next, 40);
        else next = NULL;
        free (data);
        if (!next) return 0;
    }
    if (!refs->merged.n && !refs->not_merged.n && !refs->contains.n && !refs->not_contains.n)
        return 1;
    if (bgit_peel_to_type (&ctx->odb, id, BGIT_COMMIT, commit) < 0) return 0;
    found = !refs->contains.n;
    for (int i = 0; i < refs->contains.n && !found; i++)
        found = git_ref_contains (refs, commit, refs->contains.ids[i]);
    for (int i = 0; i < refs->not_contains.n && found; i++)
        found = !git_ref_contains (refs, commit, refs->not_contains.ids[i]);
    if (!found) return 0;
    found = !refs->merged.n;
    for (int i = 0; i < refs->merged.n && !found; i++)
        found = git_ref_merged (refs, commit, refs->merged.ids[i]);
    for (int i = 0; i < refs->not_merged.n && found; i++)
        found = !git_ref_merged (refs, commit, refs->not_merged.ids[i]);
    return found;
}

/* Take a ref into the listing. */
static void
git_refs_add (struct git_refs *refs, const char *name, const char *id)
{
    if (!(refs->n & 63))
        refs->items = xrealloc (refs->items, (refs->n + 64) * sizeof *refs->items);
    struct git_ref_item *item = &refs->items[refs->n++];
    memset (item, 0, sizeof *item);
    item->name = savestring (name);
    memcpy (item->id, id, 41);
    char *target = NULL;
    if (bgit_symref_read (&refs->ctx->repo, name, &target) == 0 && target)
        item->symref = target;
    else free (target);
}

/* Is NAME what one of the patterns says? A pattern of a branch or a tag is
   held against the name behind refs/heads/ and the like, and one of
   for-each-ref against all of it or as a directory. */
static int
git_ref_named (const char *name, const char *const *patterns, int n, int whole,
               int ignore_case)
{
    if (!whole) {
        static const char *const strip[] = { "refs/heads/", "refs/tags/", "refs/remotes/" };
        for (int i = 0; i < 3; i++)
            if (!strncmp (name, strip[i], strlen (strip[i]))) {
                name += strlen (strip[i]);
                break;
            }
    }
    for (int i = 0; i < n; i++) {
        size_t len = strlen (patterns[i]);
        if (!whole) {
            if (bgit_glob (patterns[i], name, ignore_case)) return 1;
            continue;
        }
        if (!(ignore_case ? strncasecmp (name, patterns[i], len)
                          : strncmp (name, patterns[i], len)) &&
            (!name[len] || name[len] == '/' || (len && name[len - 1] == '/')))
            return 1;
        if (!strpbrk (patterns[i], "*?[\\")) continue;
        char *pattern = savestring (patterns[i]), *held = savestring (name);
        for (char *c = pattern; ignore_case && *c; c++) *c = (char) tolower ((unsigned char) *c);
        for (char *c = held; ignore_case && *c; c++) *c = (char) tolower ((unsigned char) *c);
        int fits = bgit_wild (pattern, held);
        free (pattern);
        free (held);
        if (fits) return 1;
    }
    return 0;
}

/* ---- in which order ----------------------------------------------------- */

static struct git_refs *git_refs_sorted;
static const char **git_version_suffixes;
static size_t git_n_version_suffixes;

/* Which versionsort.suffix NAME has where it begins to differ from another,
   which is at AT: the one that starts first, and of those the longest. */
static int
git_version_suffix (const char *name, size_t at)
{
    int found = -1;
    size_t first = at + 1, longest = 0;
    for (size_t i = 0; i < git_n_version_suffixes; i++) {
        size_t len = strlen (git_version_suffixes[i]);
        for (size_t from = at > len ? at - len : 0; from <= at && from <= first; from++) {
            if (strncmp (name + from, git_version_suffixes[i], len)) continue;
            if (from < first || len > longest) {
                found = (int) i;
                first = from;
                longest = len;
            }
            break;
        }
    }
    return found;
}

static int
git_version_order (const char *a, const char *b)
{
    size_t at = 0;
    while (a[at] && a[at] == b[at]) at++;
    if (a[at] == b[at]) return 0;
    if (git_n_version_suffixes) {
        int one = git_version_suffix (a, at), other = git_version_suffix (b, at);
        if (one != other) return one < 0 ? 1 : other < 0 ? -1 : one - other;
    }
    return git_version_cmp (a, b);
}

static int
git_ref_item_cmp (const void *pa, const void *pb)
{
    const struct git_ref_item *a = pa, *b = pb;
    struct git_refs *refs = git_refs_sorted;
    /* Where HEAD is on no branch, that comes before the branches. */
    if (!a->shown != !b->shown) return a->shown ? -1 : 1;
    for (int k = refs->n_keys - 1; k >= 0; k--) {
        const struct git_ref_value *x = &a->keys[k], *y = &b->keys[k];
        int order = refs->keys[k].atom.number ? (x->n > y->n) - (x->n < y->n)
                    : refs->keys[k].version ? git_version_order (x->s, y->s)
                    : refs->ignore_case ? strcasecmp (x->s, y->s) : strcmp (x->s, y->s);
        if (order) return refs->keys[k].reverse ? -order : order;
    }
    return refs->ignore_case && strcasecmp (a->name, b->name)
           ? strcasecmp (a->name, b->name) : strcmp (a->name, b->name);
}

/* The keys of the settings and then those of the command line: the last one
   counts most. 0, or the status of one that is no field. */
static int
git_ref_keys_read (struct git_refs *refs)
{
    const char **set = NULL;
    size_t n_set = 0;
    char key[64];
    snprintf (key, sizeof key, "%s.sort", refs->kind);
    if (refs->settings && *refs->kind)
        n_set = bgit_config_get_all (&refs->ctx->cfg, key, &set);
    int all = (int) n_set + refs->n_sorts, open = refs->color_open;
    refs->keys = xmalloc ((size_t) (all + 1) * sizeof *refs->keys);
    for (int i = 0; i < all; i++) {
        const char *w = i < (int) n_set ? set[i] : refs->sorts[i - (int) n_set];
        refs->keys[i].reverse = *w == '-';
        if (*w == '-') w++;
        refs->keys[i].version = !strncmp (w, "version:", 8) || !strncmp (w, "v:", 2);
        if (refs->keys[i].version) w = strchr (w, ':') + 1;
        refs->n_keys = i + 1;
        int trouble = git_ref_atom_read (refs, w, strlen (w), &refs->keys[i].atom);
        if (trouble) return trouble;
    }
    refs->color_open = open;
    return 0;
}

static int
git_refs_sort (struct git_refs *refs)
{
    if (refs->unsure) return GIT_EXIT_FATAL;
    for (size_t i = 0; i < refs->n; i++) {
        struct git_ref_item *item = &refs->items[i];
        item->keys = xmalloc ((size_t) (refs->n_keys + 1) * sizeof *item->keys);
        memset (item->keys, 0, (size_t) (refs->n_keys + 1) * sizeof *item->keys);
        for (int k = 0; k < refs->n_keys; k++) {
            struct git_text value = { NULL, 0, 0 };
            int trouble = git_ref_value (refs, item, &refs->keys[k].atom, &value,
                                         &item->keys[k].n);
            item->keys[k].s = value.s ? value.s : savestring ("");
            if (trouble) return trouble;
        }
    }
    git_version_suffixes = NULL;
    git_n_version_suffixes = bgit_config_get_all (&refs->ctx->cfg, "versionsort.suffix",
                                                  &git_version_suffixes);
    git_refs_sorted = refs;
    if (refs->n) qsort (refs->items, refs->n, sizeof *refs->items, git_ref_item_cmp);
    return 0;
}

/* Read the keys, the format when there is one, and which branch is where.
   0, a status, or -1 for a format that does not close. */
static int
git_refs_ready (struct git_refs *refs)
{
    int trouble = git_ref_keys_read (refs);
    if (!trouble && refs->format) trouble = git_ref_format_read (refs, refs->format);
    if (trouble) return trouble;
    if (bgit_symref_read (&refs->ctx->repo, "HEAD", &refs->head) != 0) refs->head = NULL;
    if (git_worktrees (refs->ctx, &refs->trees, &refs->n_trees) < 0) refs->n_trees = 0;
    return 0;
}

/* Write the listing as the format says, in columns if they are asked for. */
static int
git_refs_print (struct git_refs *refs, const struct git_columns *columns, int padding,
                long limit)
{
    char **lines = xmalloc ((refs->n + 1) * sizeof *lines);
    int n = 0, trouble = 0;
    long shown = 0;
    for (size_t i = 0; i < refs->n && !trouble && (!limit || shown < limit); i++) {
        struct git_text line = { NULL, 0, 0 };
        trouble = git_ref_line (refs, &refs->items[i], &line);
        shown++;
        if (trouble || (refs->omit_empty && !line.n)) { free (line.s); continue; }
        if (columns && columns->on) {
            lines[n++] = line.s ? line.s : savestring ("");
            continue;
        }
        if (line.n) fwrite (line.s, 1, line.n, stdout);
        putchar ('\n');
        free (line.s);
    }
    if (n) git_columns_print (columns, lines, n, "", padding, -1);
    while (n) free (lines[--n]);
    free (lines);
    return trouble;
}

/* ---- for-each-ref ------------------------------------------------------- */

/* A file beside HEAD that is a ref too, by its name. */
static int
git_ref_is_root (const char *name)
{
    static const char *const others[] = { "HEAD", "AUTO_MERGE", "BISECT_EXPECTED_REV",
        "NOTES_MERGE_PARTIAL", "NOTES_MERGE_REF", "MERGE_AUTOSTASH" };
    for (size_t i = 0; i < sizeof others / sizeof *others; i++)
        if (!strcmp (name, others[i])) return 1;
    size_t len = strlen (name);
    return strspn (name, "ABCDEFGHIJKLMNOPQRSTUVWXYZ_-") == len && len > 5 &&
           !strcmp (name + len - 5, "_HEAD") && strcmp (name, "FETCH_HEAD") &&
           strcmp (name, "MERGE_HEAD");
}

static int
git_cmd_for_each_ref (git_context *ctx, WORD_LIST *args)
{
    const char *usage = "git for-each-ref [--format=<format>] [--sort=<key>]... "
                        "[--count=<n>] [--omit-empty] [--color[=<when>]] [--ignore-case] "
                        "[(-s | --shell) | (-p | --perl) | --python | --tcl] "
                        "[--points-at=<object>] [--[no-]merged[=<commit>]] "
                        "[--[no-]contains[=<commit>]] [--exclude=<pattern>]... "
                        "[--include-root-refs] [--stdin | <pattern>...]";
    int words = git_words (args), n = 0, n_out = 0, status = 0, no_more = 0;
    const char *patterns[words + 1], *out[words + 1];
    int from_stdin = 0, roots = 0, styles = 0;
    long limit = 0;
    if (git_context_open (ctx) != 0) return GIT_EXIT_FATAL;
    struct git_refs refs;
    git_refs_start (&refs, ctx, "", words);
    for (WORD_LIST *p = args; p && !status; p = p->next) {
        const char *w = p->word->word;
        if (no_more || w[0] != '-' || !w[1]) patterns[n++] = w;
        else if (!strcmp (w, "--")) no_more = 1;
        else if (git_refs_option (&refs, w, &status)) ;
        else if (!strncmp (w, "--count=", 8)) {
            char *end;
            limit = strtol (w + 8, &end, 10);
            fflush (stdout);
            if (!w[8] || *end) {
                fprintf (stderr, "error: option `count' expects a numerical value\n");
                status = GIT_EXIT_USAGE;
            } else if (limit < 0) {
                fprintf (stderr, "error: invalid --count argument: `%ld'\n", limit);
                status = git_usage (usage);
            }
        }
        else if (!strcmp (w, "--no-count")) limit = 0;
        else if (!strcmp (w, "-s") || !strcmp (w, "--shell")) styles |= 1, refs.quote = "shell";
        else if (!strcmp (w, "-p") || !strcmp (w, "--perl")) styles |= 2, refs.quote = "perl";
        else if (!strcmp (w, "--python")) styles |= 4, refs.quote = "python";
        else if (!strcmp (w, "--tcl")) styles |= 8, refs.quote = "tcl";
        else if (!strncmp (w, "--exclude=", 10)) out[n_out++] = w + 10;
        else if (!strcmp (w, "--stdin")) from_stdin = 1;
        else if (!strcmp (w, "--include-root-refs")) roots = 1;
        else status = git_usage (usage);
    }
    if (!status && (styles & (styles - 1))) {
        fflush (stdout);
        fprintf (stderr, "error: more than one quoting style?\n");
        status = git_usage (usage);
    }
    if (!status && from_stdin && n)
        status = git_fatal ("unknown arguments supplied with --stdin");
    const char **wanted = patterns, **lines = NULL;
    char *text = NULL;
    if (!status && from_stdin) {
        struct git_text input = { NULL, 0, 0 };
        char buffer[4096];
        ssize_t got;
        git_text_add (&input, "", 0);
        while ((got = read (0, buffer, sizeof buffer)) > 0 || (got < 0 && errno == EINTR))
            if (got > 0) git_text_add (&input, buffer, (size_t) got);
        text = input.s;
        size_t count = 1;
        for (const char *c = text; *c; c++) count += *c == '\n';
        wanted = lines = xmalloc (count * sizeof *lines);
        for (char *line = text; *line; ) {
            size_t len = strcspn (line, "\n");
            char *next = line + len + (line[len] == '\n');
            line[len] = '\0';
            if (len) lines[n++] = line;
            line = next;
        }
    }
    if (!refs.format) refs.format = "%(objectname) %(objecttype)\t%(refname)";
    if (!status) status = git_refs_ready (&refs);
    if (status < 0) status = git_usage (usage);
    /* With no terminal and nothing said there is no colour, whatever the
       settings are. */
    if (!status) git_paint_start (ctx, "for-each-ref", refs.color < 0 ? 2 : refs.color);

    bgit_ref *all = NULL;
    size_t count = 0;
    if (!status && bgit_refs_list (&ctx->repo, "", &all, &count) < 0)
        status = git_fatal ("cannot read refs");
    if (!status && roots) {
        DIR *dir = opendir (ctx->repo.git_dir);
        struct dirent *entry;
        char id[41];
        while (dir && (entry = bgit_readdir (dir)))
            if (git_ref_is_root (entry->d_name) &&
                bgit_ref_resolve (&ctx->repo, entry->d_name, id, NULL) == 0 &&
                (!n || git_ref_named (entry->d_name, wanted, n, 1, refs.ignore_case)) &&
                git_ref_passes (&refs, id))
                git_refs_add (&refs, entry->d_name, id);
        if (dir) closedir (dir);
    }
    for (size_t i = 0; i < count && !status; i++)
        if ((!n || git_ref_named (all[i].name, wanted, n, 1, refs.ignore_case)) &&
            !git_ref_named (all[i].name, out, n_out, 1, refs.ignore_case) &&
            git_ref_passes (&refs, all[i].sha))
            git_refs_add (&refs, all[i].name, all[i].sha);
    if (!status) status = git_refs_sort (&refs);
    if (!status) status = git_refs_print (&refs, NULL, 0, limit);
    bgit_refs_free (all, count);
    free (lines);
    free (text);
    git_refs_release (&refs);
    return status;
}

/* ---- what a branch follows ---------------------------------------------- */

/* How a new branch is set up: as the settings say, not at all, to follow
   where it starts, or to follow what that follows. */
enum { GIT_TRACK_SETTING = -1, GIT_TRACK_NOT, GIT_TRACK_DIRECT, GIT_TRACK_INHERIT };

struct git_track {
    int on, rebase;
    char remote[1024], merge[4096], shown[4200];
};

/* The way --track[=HOW] names: a status where it names none. */
static int
git_track_option (const char *w, int *track)
{
    if (!strcmp (w, "--no-track")) *track = GIT_TRACK_NOT;
    else if (!w[7] || !strcmp (w + 8, "direct")) *track = GIT_TRACK_DIRECT;
    else if (!strcmp (w + 8, "inherit")) *track = GIT_TRACK_INHERIT;
    else {
        fflush (stdout);
        fprintf (stderr, "error: option `--track' expects \"direct\" or \"inherit\"\n");
        return GIT_EXIT_USAGE;
    }
    return 0;
}

/* The remote whose fetches end up in REF, and what that is called there.
   Returns how many remotes there are; *NAMES gets a hint line for each. */
static int
git_track_remote (git_context *ctx, const char *ref, char *remote, size_t remote_size,
                  char *merge, size_t merge_size, struct git_text *names)
{
    int found = 0;
    for (size_t i = 0; i < ctx->cfg.n; i++) {
        const char *key = ctx->cfg.entries[i].key, *spec = ctx->cfg.entries[i].value;
        size_t len = strlen (key);
        if (strncmp (key, "remote.", 7) || len < 14 || strcmp (key + len - 6, ".fetch") ||
            !spec)
            continue;
        if (*spec == '+') spec++;
        const char *colon = strchr (spec, ':');
        if (!colon) continue;
        const char *from_star = memchr (spec, '*', (size_t) (colon - spec));
        const char *to = colon + 1, *to_star = strchr (to, '*');
        char source[4096], name[1024];
        if (from_star && to_star) {
            size_t before = (size_t) (to_star - to), after = strlen (to_star + 1);
            size_t whole = strlen (ref);
            if (whole < before + after || strncmp (ref, to, before) ||
                strcmp (ref + whole - after, to_star + 1))
                continue;
            snprintf (source, sizeof source, "%.*s%.*s%.*s", (int) (from_star - spec), spec,
                      (int) (whole - before - after), ref + before,
                      (int) (colon - from_star - 1), from_star + 1);
        } else if (from_star || to_star || strcmp (ref, to)) continue;
        else snprintf (source, sizeof source, "%.*s", (int) (colon - spec), spec);
        snprintf (name, sizeof name, "%.*s", (int) (len - 13), key + 7);
        if (found && !strcmp (name, remote)) continue;
        git_text_printf (names, "hint:   %s\n", name);
        if (found++) continue;
        snprintf (remote, remote_size, "%s", name);
        snprintf (merge, merge_size, "%s", source);
    }
    return found;
}

/* What BRANCH, started from the ref REF, is to follow. START is how that was
   written. 0, or a status. */
static int
git_track_find (git_context *ctx, const char *branch, const char *start,
                const char *ref, int how, struct git_track *track)
{
    memset (track, 0, sizeof *track);
    int asked = how == GIT_TRACK_DIRECT, always = 0, simple = 0;
    if (how == GIT_TRACK_SETTING) {
        const char *set = bgit_config_get (&ctx->cfg, "branch.autoSetupMerge");
        if (set && !strcmp (set, "always")) always = 1;
        else if (set && !strcmp (set, "simple")) simple = 1;
        else if (set && !strcmp (set, "inherit")) how = GIT_TRACK_INHERIT;
        else if (!bgit_config_bool (&ctx->cfg, "branch.autoSetupMerge", 1)) return 0;
    }
    if (how == GIT_TRACK_NOT) return 0;
    if (!ref || strncmp (ref, "refs/", 5)) {
        return asked ? git_fatal ("cannot set up tracking information; starting point "
                                  "'%s' is not a branch", start) : 0;
    }
    int local = !strncmp (ref, "refs/heads/", 11);
    if (how == GIT_TRACK_INHERIT) {
        char key[4200];
        if (!local && strncmp (ref, "refs/remotes/", 13)) return 0;
        const char *from = local ? ref + 11 : ref;
        snprintf (key, sizeof key, "branch.%s.remote", from);
        const char *remote = bgit_config_get (&ctx->cfg, key);
        snprintf (key, sizeof key, "branch.%s.merge", from);
        const char *merge = bgit_config_get (&ctx->cfg, key);
        if (!remote || !merge) {
            fflush (stdout);
            fprintf (stderr, "warning: asked to inherit tracking from '%s', but no %s\n",
                     from, remote ? "merge configuration is set" : "remote is set");
            return 0;
        }
        snprintf (track->remote, sizeof track->remote, "%s", remote);
        snprintf (track->merge, sizeof track->merge, "%s", merge);
    } else {
        struct git_text names = { NULL, 0, 0 };
        int found = git_track_remote (ctx, ref, track->remote, sizeof track->remote,
                                      track->merge, sizeof track->merge, &names);
        if (found > 1) {
            int trouble = git_fatal ("not tracking: ambiguous information for ref '%s'", ref);
            fprintf (stderr,
                     "hint: There are multiple remotes whose fetch refspecs map to the "
                     "remote\nhint: tracking ref '%s':\n%shint:\n"
                     "hint: This is typically a configuration error.\nhint:\n"
                     "hint: To support setting up tracking branches, ensure that\n"
                     "hint: different remotes' fetch refspecs map into different\n"
                     "hint: tracking namespaces.\n", ref, names.s);
            free (names.s);
            return trouble;
        }
        free (names.s);
        if (!found && local && (asked || always)) {
            strcpy (track->remote, ".");
            snprintf (track->merge, sizeof track->merge, "%s", ref);
        } else if (!found)
            return asked ? git_fatal ("cannot set up tracking information; starting point "
                                      "'%s' is not a branch", start) : 0;
        if (simple && (strncmp (track->merge, "refs/heads/", 11) ||
                       strcmp (track->merge + 11, branch)))
            return 0;
    }
    int here = !strcmp (track->remote, ".");
    if (here && !strncmp (track->merge, "refs/heads/", 11) &&
        !strcmp (track->merge + 11, branch)) {
        fflush (stdout);
        fprintf (stderr, "warning: not setting branch '%s' as its own upstream\n", branch);
        return 0;
    }
    track->on = 1;
    const char *merge = !strncmp (track->merge, "refs/heads/", 11) ? track->merge + 11
                                                                   : track->merge;
    /* What is taken over is told with its remote, also when that is here. */
    if (here && how != GIT_TRACK_INHERIT) snprintf (track->shown, sizeof track->shown, "%s", merge);
    else snprintf (track->shown, sizeof track->shown, "%s/%s", track->remote, merge);
    const char *rebase = bgit_config_get (&ctx->cfg, "branch.autoSetupRebase");
    track->rebase = rebase && (!strcmp (rebase, "always") ||
                               !strcmp (rebase, here ? "local" : "remote"));
    return 0;
}

/* Write down what BRANCH follows. */
static int
git_track_store (git_context *ctx, const char *branch, const struct git_track *track)
{
    char key[4200];
    if (!track->on) return 0;
    snprintf (key, sizeof key, "branch.%s.remote", branch);
    if (git_config_write (ctx, key, track->remote) < 0) return GIT_EXIT_FATAL;
    snprintf (key, sizeof key, "branch.%s.merge", branch);
    if (git_config_write (ctx, key, track->merge) < 0) return GIT_EXIT_FATAL;
    snprintf (key, sizeof key, "branch.%s.rebase", branch);
    if (track->rebase && git_config_write (ctx, key, "true") < 0) return GIT_EXIT_FATAL;
    return 0;
}

static void
git_track_say (const char *branch, const struct git_track *track)
{
    if (track->on)
        printf ("branch '%s' set up to track '%s'%s.\n", branch, track->shown,
                track->rebase ? " by rebasing" : "");
}

static int
git_track_missing (git_context *ctx, const char *upstream)
{
    int status = git_fatal ("the requested upstream branch '%s' does not exist", upstream);
    if (bgit_config_bool (&ctx->cfg, "advice.setUpstreamFailure", 1))
        fprintf (stderr,
                 "hint:\n"
                 "hint: If you are planning on basing your work on an upstream\n"
                 "hint: branch that already exists at the remote, you may need to\n"
                 "hint: run \"git fetch\" to retrieve it.\n"
                 "hint:\n"
                 "hint: If you are planning to push out a new local branch that\n"
                 "hint: will track its remote counterpart, you may want to use\n"
                 "hint: \"git push -u\" to set the upstream config as you push.\n"
                 "hint: Disable this message with \"git config "
                 "advice.setUpstreamFailure false\"\n");
    return status;
}

static int
git_branch_name_ok (const char *name)
{
    char ref[4200];
    snprintf (ref, sizeof ref, "refs/heads/%s", name);
    return *name && *name != '-' && strcmp (name, "HEAD") && bgit_ref_name_ok (ref);
}

/* The ref START names when it is nothing but a name: "main~1" is not one. */
static char *
git_track_start (const char *start, char *ref)
{
    const char *at = strstr (start, "@{");
    size_t count;
    long long when;
    char inside[256];
    snprintf (inside, sizeof inside, "%.*s", at ? (int) strcspn (at + 2, "}") : 0, at ? at + 2 : "");
    if (!strpbrk (start, "^~:") && !(at && git_reflog_asks (inside, &count, &when))) return ref;
    free (ref);
    return NULL;
}

/* The name a branch gets that is to follow START, "origin/x" or longer:
   1, or 0 when that tells none. */
static int
git_track_name (git_context *ctx, const char *start, char *out, size_t size)
{
    (void) ctx;
    if (!strncmp (start, "refs/", 5)) start += 5;
    if (!strncmp (start, "remotes/", 8)) start += 8;
    const char *slash = strchr (start, '/');
    if (!slash || !slash[1]) return 0;
    snprintf (out, size, "%s", slash + 1);
    return 1;
}

/* The branch NAME as one remote has it, for a branch not made here yet: 1
   and that name in START, 0 where no remote has it, -1 when several do and
   the complaint is made. */
static int
git_checkout_guess (git_context *ctx, const char *name, char *start, size_t size)
{
    int found = 0;
    const char *first = bgit_config_get (&ctx->cfg, "checkout.defaultRemote");
    char full[4200], ref[4200], id[41], seen[4200] = "";
    snprintf (full, sizeof full, "refs/heads/%s", name);
    if (!git_branch_name_ok (name)) return 0;
    for (size_t i = 0; i < ctx->cfg.n; i++) {
        const char *key = ctx->cfg.entries[i].key;
        size_t len = strlen (key);
        char remote[1024];
        if (strncmp (key, "remote.", 7) || len < 14 || strcmp (key + len - 6, ".fetch"))
            continue;
        snprintf (remote, sizeof remote, "%.*s", (int) (len - 13), key + 7);
        if (!git_tracking_ref (ctx, remote, full, ref, sizeof ref) ||
            bgit_ref_resolve (&ctx->repo, ref, id, NULL) != 0 || !strcmp (seen, ref))
            continue;
        snprintf (seen, sizeof seen, "%s", ref);
        int wanted = first && !strcmp (first, remote);
        if (!found++ || wanted)
            snprintf (start, size, "%s", !strncmp (ref, "refs/remotes/", 13) ? ref + 13 : ref);
        if (wanted) return 1;
    }
    if (found < 2) return found;
    fflush (stdout);
    if (bgit_config_bool (&ctx->cfg, "advice.checkoutAmbiguousRemoteBranchName", 1))
        fprintf (stderr,
                 "hint: If you meant to check out a remote tracking branch on, e.g. 'origin',\n"
                 "hint: you can do so by fully qualifying the name with the --track option:\n"
                 "hint:\n"
                 "hint:     git checkout --track origin/<name>\n"
                 "hint:\n"
                 "hint: If you'd like to always have checkouts of an ambiguous <name> prefer\n"
                 "hint: one remote, e.g. the 'origin' remote, consider setting\n"
                 "hint: checkout.defaultRemote=origin in your config.\n");
    git_fatal ("'%s' matched multiple (%d) remote tracking branches", name, found);
    return -1;
}

/* ---- branch ------------------------------------------------------------- */

static int
git_branch_misnamed (git_context *ctx, const char *name)
{
    int status = git_fatal ("'%s' is not a valid branch name", name);
    if (bgit_config_bool (&ctx->cfg, "advice.refSyntax", 1))
        fprintf (stderr, "hint: See `man git check-ref-format`\n"
                         "hint: Disable this message with \"git config "
                         "advice.refSyntax false\"\n");
    return status;
}

/* The working tree that has REF checked out, or comes back to it after a
   rebase or a bisect; NULL when none does. With OTHERS this one is not asked. */
static const char *
git_branch_user (git_context *ctx, const char *ref, int others)
{
    struct git_worktree *trees = NULL;
    size_t n = 0;
    const char *found = NULL;
    static char path[4096];
    if (git_worktrees (ctx, &trees, &n) < 0) return NULL;
    /* A bare repository has a HEAD, but no files that belong to it. */
    for (size_t i = bgit_config_bool (&ctx->cfg, "core.bare", 0) != 0; i < n && !found; i++)
        if (others && !strcmp (*trees[i].admin ? trees[i].admin : ctx->repo.common_dir,
                               ctx->repo.git_dir))
            continue;
        else if (!strcmp (trees[i].branch, ref) || !strcmp (trees[i].busy, ref)) {
            snprintf (path, sizeof path, "%s", trees[i].path);
            found = path;
        }
    free (trees);
    return found;
}

/* A branch another working tree is on is not for this one as well. */
static int
git_branch_held (git_context *ctx, const char *name)
{
    char ref[4200], *here = NULL;
    snprintf (ref, sizeof ref, "refs/heads/%s", name);
    int same = bgit_symref_read (&ctx->repo, "HEAD", &here) == 0 && here &&
               !strcmp (here, ref);
    free (here);
    const char *user = same ? NULL : git_branch_user (ctx, ref, 1);
    return user ? git_fatal ("'%s' is already used by worktree at '%s'", name, user) : 0;
}

/* The file of REF is there and holds no id: what it had is not to be lost by
   writing over it. */
static int
git_branch_broken (const char *ref)
{
    return git_fatal ("cannot lock ref '%s': unable to resolve reference '%s': "
                      "reference broken", ref, ref);
}

/* Make the branch NAME at START, or where HEAD is, and go to it. */
static int
git_checkout_new (git_context *ctx, struct git_state *state, const char *name,
                  const char *start, int again, int force, int quiet, int track,
                  int switching)
{
    char ref[4200], id[41], commit[41], message[4300];
    snprintf (ref, sizeof ref, "refs/heads/%s", name);
    if (!git_branch_name_ok (name)) return git_branch_misnamed (ctx, name);
    int found = bgit_ref_read (&ctx->repo, ref, id), there = found == 0;
    if (found < 0 && strcmp (ref, bgit_ref_mend)) return git_branch_broken (ref);
    if (there && !again) return git_fatal ("a branch named '%s' already exists", name);
    if (there) {
        int held = git_branch_held (ctx, name);
        if (held) return held;
    }
    const char *from = start ? start : "HEAD";
    char *full = NULL;
    if (git_resolve (ctx, from, id, &full) < 0) {
        free (full);
        if (switching) return git_fatal ("invalid reference: %s", from);
        return git_fatal ("'%s' is not a commit and a branch '%s' cannot be created from it",
                          from, name);
    }
    if (bgit_peel_to_type (&ctx->odb, id, BGIT_COMMIT, commit) < 0) {
        free (full);
        return git_fatal ("unable to read tree (%s)", id);
    }
    struct git_track follows;
    full = git_track_start (from, full);
    int status = git_track_find (ctx, name, from, full, track, &follows);
    free (full);
    if (status) return status;
    snprintf (message, sizeof message, "branch: %s %s", there ? "Reset to" : "Created from",
              from);
    /* From where HEAD is there is nothing to move, and a merge that is not
       concluded goes on over there. git checkout looks
       at it all the same with -q or -B. */
    if (!start && !force && state->have_head && (switching || (!again && !quiet))) {
        char was[128];
        if (bgit_ref_update (&ctx->repo, ref, commit, NULL, message) < 0) return GIT_EXIT_FATAL;
        git_head_label (state, was, sizeof was);
        snprintf (message, sizeof message, "checkout: moving from %s to %s", was, name);
        if (*git_action_given) snprintf (message, sizeof message, "%s", git_action_given);
        if (git_head_attach (ctx, ref, commit, commit, message) < 0)
            return git_fatal ("unable to update HEAD");
        fflush (stdout);
        if (!quiet)
            fprintf (stderr, there ? "Switched to and reset branch '%s'\n"
                                   : "Switched to a new branch '%s'\n", name);
        git_operation_over (ctx, quiet);
    } else {
        const struct git_new_branch made = { commit, message };
        git_convert_goal (ctx, from, commit);
        git_switch_makes = &made;
        status = git_switch_to_saying (ctx, state, name, 0, force,
                                       quiet ? GIT_SAY_QUIET
                                             : GIT_SAY_MOVE | GIT_SAY_NEW |
                                               (there ? GIT_SAY_RESET : 0));
    }
    git_switch_makes = NULL;
    if (status) return status;
    status = git_track_store (ctx, name, &follows);
    if (!status && !quiet) git_track_say (name, &follows);
    return status;
}

/* The settings of branch NAME: gone, or, with TO, under another name, which
   leaves the first ones there for a COPY. */
static void
git_branch_settings (git_context *ctx, const char *name, const char *to, int copy)
{
    char path[4096], section[4200], other[4200];
    bgit_config_repo_file (&ctx->repo, path, sizeof path);
    snprintf (section, sizeof section, "branch.%s", name);
    snprintf (other, sizeof other, "branch.%s", to ? to : "");
    if (to) bgit_config_move_section_file (path, section, other, copy);
    else bgit_config_remove_section_file (path, section);
}

/* Whether a branch, or with REMOTE a remote-tracking one, can go. Unless
   forced, one that neither the branch it follows nor HEAD has all the commits
   of stays. GONE gets its ref, SHOWN what is told of it. 0, or -1 once the
   reason has been given; -2 if the history is not whole enough to tell. */
static int
git_branch_leaves (git_context *ctx, struct git_state *state, const char *name,
                   int remote, int force, bgit_ref *gone, char **shown)
{
    const char *kind = remote ? "remote-tracking branch" : "branch";
    char ref[4200], id[41];
    snprintf (ref, sizeof ref, "refs/%s/%s", remote ? "remotes" : "heads", name);
    fflush (stdout);
    const char *user = remote ? NULL : git_branch_user (ctx, ref, 0);
    if (user) {
        fprintf (stderr, "error: cannot delete branch '%s' used by worktree "
                         "at '%s'\n", name, user);
        return -1;
    }
    char *target = NULL;
    if (bgit_symref_read (&ctx->repo, ref, &target) != 0) target = NULL;
    if (target) force = 1;
    else if (bgit_ref_read (&ctx->repo, ref, id) != 0) {
        fprintf (stderr, "error: %s '%s' not found\n", kind, name);
        return -1;
    }
    unsigned char raw[20];
    if (!remote && !force && (bgit_hex_to_sha (id, raw) < 0 || !bgit_commit_get (&ctx->odb, raw))) {
        /* What it holds cannot be known, so neither who else has it. */
        fprintf (stderr, "error: couldn't look up commit object for '%s'\n", ref);
        return bgit_odb_stored (&ctx->odb, id) ? -2 : -1;
    }
    if (!remote && !force) {
        char upstream[4200] = "", want[41];
        long ahead, behind;
        int follows = git_status_upstream (ctx, state, name, upstream,
                                           sizeof upstream, &ahead, &behind) == 1;
        char full[4200] = "";
        if (!follows || git_upstream_ref (ctx, name, 0, full, sizeof full) <= 0 ||
            bgit_ref_resolve (&ctx->repo, full, want, NULL) != 0)
            memcpy (want, state->have_head ? state->head : "", state->have_head ? 41 : 1);
        /* Without a commit in HEAD nothing is merged into it. */
        int merged = !*want ? 0 : bgit_is_ancestor_whole (&ctx->odb, id, want);
        int in_head = merged < 0 ? -1 : !state->have_head ? 0 :
                      bgit_is_ancestor_whole (&ctx->odb, id, state->head);
        if (merged < 0 || in_head < 0) return -2;
        if (merged && !in_head)
            fprintf (stderr, "warning: deleting branch '%s' that has been "
                             "merged to\n         '%s', but not "
                             "yet merged to HEAD\n", name, follows ? full : ref);
        else if (!merged && in_head)
            fprintf (stderr, "warning: not deleting branch '%s' that is not "
                             "yet merged to\n         '%s', even "
                             "though it is merged to HEAD\n", name, follows ? full : ref);
        if (!merged) {
            fprintf (stderr, "error: the branch '%s' is not fully merged\n", name);
            if (bgit_config_bool (&ctx->cfg, "advice.forcedeletebranch", 1))
                fprintf (stderr, "hint: If you are sure you want to delete it, "
                                 "run 'git branch -D %s'\nhint: Disable this "
                                 "message with \"git config "
                                 "advice.forceDeleteBranch false\"\n", name);
            return -1;
        }
    }
    /* Of one that names another only the name goes, not the branch. */
    if (!target) {
        target = xmalloc (41);
        git_abbrev (ctx, id, GIT_ABBREV, target, 41);
        memcpy (gone->sha, id, 41);
    } else if (bgit_ref_resolve (&ctx->repo, ref, gone->sha, NULL) != 0) *gone->sha = '\0';
    gone->name = savestring (ref);
    *shown = target;
    return 0;
}

/* Delete the branches NAMES. One that cannot go does not stop the others; those
   that can go together or stay together. Returns the status. */
static int
git_branches_delete (git_context *ctx, struct git_state *state, const char *const *names, int n,
                     int remote, int force, int quiet)
{
    bgit_ref *gone = xmalloc ((n + 1) * sizeof *gone);
    char **shown = xmalloc ((n + 1) * sizeof *shown);
    const char **named = xmalloc ((n + 1) * sizeof *named);
    size_t n_gone = 0;
    int status = 0;
    for (int i = 0; i < n && status != GIT_EXIT_FATAL; i++) {
        int rc = git_branch_leaves (ctx, state, names[i], remote, force, &gone[n_gone], &shown[n_gone]);
        if (rc < 0) status = rc == -2 ? GIT_EXIT_FATAL : 1;
        else named[n_gone++] = names[i];
    }
    int rc = status == GIT_EXIT_FATAL ? -1 : bgit_refs_delete (&ctx->repo, gone, n_gone, BGIT_DELETE_SAME);
    if (rc < 0 && status != GIT_EXIT_FATAL) status = rc == -2 ? GIT_EXIT_FATAL : 1;
    for (size_t i = 0; i < n_gone; i++) {
        if (!rc && !remote) git_branch_settings (ctx, named[i], NULL, 0);
        if (!rc && !quiet)
            printf ("Deleted %s %s (was %s).\n", remote ? "remote-tracking branch" : "branch", named[i],
                    shown[i]);
        free (gone[i].name);
        free (shown[i]);
    }
    free (gone);
    free (shown);
    free (named);
    return status;
}

/* The folders REF was in, where nothing else is in them any more. */
static void
git_ref_sweep (git_context *ctx, const char *place, const char *ref)
{
    char path[8400];
    const char *kind = strchr (ref + 5, '/');       /* behind refs/heads */
    if (!kind) return;                              /* refs/stash or the like */
    snprintf (path, sizeof path, "%s/%s%s", ctx->repo.common_dir, place, ref);
    size_t keep = strlen (path) - strlen (kind);
    for (char *slash; (slash = strrchr (path, '/')) && slash > path + keep; ) {
        *slash = '\0';
        if (rmdir (path) < 0) break;
    }
}

/* The log on its way from one name to another, as git calls it. */
#define GIT_LOG_AWAY "refs/.tmp-renamed-log"

/* Say why the log FROM cannot go to TO, both as below logs/. */
static int
git_log_stays (const char *from, const char *to)
{
    int why = errno;
    fflush (stdout);
    fprintf (stderr, "error: unable to move logfile logs/%s to logs/%s: %s\n", from, to, strerror (why));
    return -1;
}

/* Give OLD_REF, which holds ID, the name NEW_REF, or COPY it, with its log and
   MESSAGE at the end of that. THERE: one of the new name gives way. When it
   cannot be done the old one stays: -1. */
static int
git_ref_move (git_context *ctx, const char *old_ref, const char *new_ref, const char *id,
              int copy, int there, const char *message)
{
    char was[8400], away[8400], to[8400], held[41] = "";
    unsigned char *log = NULL;
    size_t log_len = 0, old_len = strlen (old_ref), new_len = strlen (new_ref);
    if (bgit_ref_read (&ctx->repo, new_ref, held) < 0) {
        git_branch_broken (new_ref);
        return -1;
    }
    snprintf (was, sizeof was, "%s/logs/%s", ctx->repo.common_dir, old_ref);
    snprintf (away, sizeof away, "%s/logs/" GIT_LOG_AWAY, ctx->repo.common_dir);
    snprintf (to, sizeof to, "%s/logs/%s", ctx->repo.common_dir, new_ref);
    /* The log is moved, not written again: there is no moment without it. */
    struct stat st;
    int logged = lstat (was, &st) == 0;
    if (logged && S_ISLNK (st.st_mode)) {
        fflush (stdout);
        fprintf (stderr, "error: reflog for %s is a symlink\n", old_ref);
        return -1;
    }
    if (copy) {
        if (logged && bgit_slurp_file (was, &log, &log_len) < 0) return -1;
    } else if (logged && rename (was, away) < 0) return git_log_stays (old_ref, GIT_LOG_AWAY);
    /* Only where one name is a folder of the other the old one has to go
       first. */
    int inside = (old_len < new_len && new_ref[old_len] == '/' && !strncmp (old_ref, new_ref, old_len)) ||
                 (new_len < old_len && old_ref[new_len] == '/' && !strncmp (old_ref, new_ref, new_len));
    int failed;
    if (copy) failed = bgit_ref_set (&ctx->repo, new_ref, id, NULL) < 0;
    else if (inside) {
        failed = bgit_ref_delete (&ctx->repo, old_ref, NULL, NULL) < 0;
        if (!failed) {
            git_ref_sweep (ctx, "", old_ref);
            git_ref_sweep (ctx, "logs/", old_ref);
            failed = bgit_ref_set (&ctx->repo, new_ref, id, NULL) < 0;
            /* What cannot have the new name keeps the old one. */
            if (failed) bgit_ref_set (&ctx->repo, old_ref, id, NULL);
        }
    } else {
        failed = bgit_ref_set (&ctx->repo, new_ref, id, NULL) < 0;
        if (!failed && bgit_ref_delete (&ctx->repo, old_ref, NULL, NULL) < 0) {
            failed = 1;
            if (there) bgit_ref_set (&ctx->repo, new_ref, held, NULL);
            else {
                /* Just written, so it is a file, whoever holds packed-refs. */
                char path[4096];
                if (bgit_ref_path (&ctx->repo, new_ref, path, sizeof path) == 0) unlink (path);
                git_ref_sweep (ctx, "", new_ref);
            }
        }
        if (!failed) {
            git_ref_sweep (ctx, "", old_ref);
            git_ref_sweep (ctx, "logs/", old_ref);
        }
    }
    if (failed) {
        if (!copy && logged && (bgit_mkdir_parents (was) < 0 || rename (away, was) < 0))
            git_log_stays (GIT_LOG_AWAY, old_ref);
        free (log);
        return -1;
    }
    /* The log is the one of the branch that takes the name. */
    if (copy) {
        if (log && (bgit_mkdir_parents (to) < 0 ||
                    bgit_reflog_replace (&ctx->repo, new_ref, (char *) log, log_len) < 0)) {
            free (log);
            return -1;
        }
        free (log);
    } else if (logged) {
        bgit_ref_clear_place (to);
        if (bgit_mkdir_parents (to) < 0 || rename (away, to) < 0) git_log_stays (GIT_LOG_AWAY, new_ref);
    }
    if (!logged && there) unlink (to);
    bgit_reflog_append (&ctx->repo, new_ref, id, id, message);
    return 0;
}

/* Give a branch another name, or make a second one of it, with its log and
   its settings. */
static int
git_branch_move (git_context *ctx, struct git_state *state, const char *from,
                 const char *to, int force, int copy)
{
    char old_ref[4096], new_ref[4096], id[41], existing[41];
    snprintf (old_ref, sizeof old_ref, "refs/heads/%s", from);
    snprintf (new_ref, sizeof new_ref, "refs/heads/%s", to);
    int here = state->branch && !strcmp (state->branch, old_ref);
    int born = bgit_ref_resolve (&ctx->repo, old_ref, id, NULL) == 0;
    if (!born && here && copy)
        return git_fatal ("no commit on branch '%s' yet", from);
    if (!born && !here) return git_fatal ("no branch named '%s'", from);
    if (!git_branch_name_ok (to)) return git_branch_misnamed (ctx, to);
    int same = !strcmp (old_ref, new_ref);
    int found = same ? 1 : bgit_ref_read (&ctx->repo, new_ref, existing), there = found == 0;
    if (found < 0) return git_branch_broken (new_ref);
    if (there && !force) return git_fatal ("a branch named '%s' already exists", to);
    const char *user = there ? git_branch_user (ctx, new_ref, 0) : NULL;
    if (user)
        return git_fatal ("cannot force update the branch '%s' used by worktree at '%s'",
                          to, user);
    if (same) return 0;
    /* A rebase or a bisect would come back to a branch that is gone. */
    struct git_worktree *busy = NULL;
    size_t n_busy = 0;
    int trouble = 0;
    if (git_worktrees (ctx, &busy, &n_busy) == 0) {
        for (size_t i = 0; i < n_busy && !trouble; i++)
            if (!strcmp (busy[i].busy, old_ref))
                trouble = git_fatal ("branch %s is being %s at %s", old_ref,
                                     busy[i].bisecting ? "bisected" : "rebased",
                                     busy[i].path);
        free (busy);
    }
    if (trouble) return trouble;
    char *target = NULL;
    int symbolic = bgit_symref_read (&ctx->repo, old_ref, &target) == 0;
    free (target);
    if (symbolic) {
        fflush (stdout);
        fprintf (stderr, "error: refname %s is a symbolic ref, %s it is not supported\n",
                 old_ref, copy ? "copying" : "renaming");
        return git_fatal ("branch %s failed", copy ? "copy" : "rename");
    }
    char message[8400];
    snprintf (message, sizeof message, "Branch: %s %s to %s",
              copy ? "copied" : "renamed", old_ref, new_ref);
    if (born) {
        if (git_ref_move (ctx, old_ref, new_ref, id, copy, there, message) < 0)
            return git_fatal ("branch %s failed", copy ? "copy" : "rename");
    }
    git_branch_settings (ctx, from, to, copy);
    if (copy) return 0;
    if (here) {
        if (bgit_symref_write (&ctx->repo, "HEAD", new_ref, NULL) < 0) return GIT_EXIT_FATAL;
        if (born) {
            bgit_reflog_append (&ctx->repo, "HEAD", id, NULL, message);
            bgit_reflog_append (&ctx->repo, "HEAD", NULL, id, message);
        }
    }
    /* Every other working tree that is on it goes along. */
    int behind = 0;
    struct git_worktree *trees = NULL;
    size_t n = 0;
    if (git_worktrees (ctx, &trees, &n) < 0) return 0;
    for (size_t i = 0; i < n; i++) {
        char path[4200];
        if (strcmp (trees[i].branch, old_ref)) continue;
        snprintf (path, sizeof path, "%s/HEAD",
                  *trees[i].admin ? trees[i].admin : ctx->repo.common_dir);
        char line[4200], lock_path[4300];
        int len = snprintf (line, sizeof line, "ref: %s\n", new_ref);
        bgit_lock lock;
        if (bgit_lock_try (&lock, path, 100) < 0) {
            int why = errno;
            snprintf (lock_path, sizeof lock_path, "%s.lock", path);
            bgit_lock_complain ("error: cannot lock ref 'HEAD': ", lock_path, why);
        } else if (bgit_lock_write (&lock, line, (size_t) len) < 0 ||
                   bgit_lock_commit_part (&lock, BGIT_SYNC_REF) < 0)
            bgit_lock_rollback (&lock);
        else continue;
        fprintf (stderr, "error: HEAD of working tree %s is not updated\n", trees[i].path);
        behind = 1;
    }
    free (trees);
    return behind ? git_fatal ("branch %s to %s, but HEAD is not updated", copy ? "copied" : "renamed", to) : 0;
}

/* Make the branch NAME at START, or where HEAD is. */
static int
git_branch_make (git_context *ctx, struct git_state *state, const char *name,
                 const char *start, int force, int track, int quiet)
{
    char ref[4096], id[41], commit[41], message[4300];
    snprintf (ref, sizeof ref, "refs/heads/%s", name);
    if (!git_branch_name_ok (name)) return git_branch_misnamed (ctx, name);
    int found = bgit_ref_read (&ctx->repo, ref, id), there = found == 0;
    if (found < 0) return git_branch_broken (ref);
    if (there && !force) return git_fatal ("a branch named '%s' already exists", name);
    const char *user = there ? git_branch_user (ctx, ref, 0) : NULL;
    if (user)
        return git_fatal ("cannot force update the branch '%s' used by worktree at '%s'",
                          name, user);
    /* The log tells the start as it was written; with none given, the branch
       HEAD is on, or HEAD itself where it is on none. */
    if (!start)
        start = state->branch && !strncmp (state->branch, "refs/heads/", 11)
                ? state->branch + 11 : "HEAD";
    char *from = NULL;
    if (git_resolve (ctx, start, id, &from) < 0) {
        free (from);
        return track > 0 ? git_track_missing (ctx, start)
                         : git_fatal ("not a valid object name: '%s'", start);
    }
    int status = 0;
    struct git_track follows;
    from = git_track_start (start, from);
    if (bgit_peel_to_type (&ctx->odb, id, BGIT_COMMIT, commit) < 0)
        status = git_fatal ("not a valid branch point: '%s'", start);
    else status = git_track_find (ctx, name, start, from, track, &follows);
    free (from);
    if (status) return status;
    snprintf (message, sizeof message, "branch: %s %s",
              there ? "Reset to" : "Created from", start);
    if (bgit_ref_update (&ctx->repo, ref, commit, NULL, message) < 0) return GIT_EXIT_FATAL;
    status = git_track_store (ctx, name, &follows);
    if (!status && !quiet) git_track_say (name, &follows);
    return status;
}

/* Have the user write what a branch is for, which format-patch and others
   take from the settings. */
static int
git_branch_describe (git_context *ctx, struct git_state *state, const char *name)
{
    char ref[4200], id[41], key[4200], path[4096];
    snprintf (ref, sizeof ref, "refs/heads/%s", name);
    if (bgit_ref_resolve (&ctx->repo, ref, id, NULL) != 0) {
        fflush (stdout);
        if (state->branch && !strcmp (state->branch, ref))
            fprintf (stderr, "error: no commit on branch '%s' yet\n", name);
        else fprintf (stderr, "error: no branch named '%s'\n", name);
        return 1;
    }
    snprintf (key, sizeof key, "branch.%s.description", name);
    const char *now = bgit_config_get (&ctx->cfg, key);
    snprintf (path, sizeof path, "%s/EDIT_DESCRIPTION", ctx->repo.git_dir);
    FILE *file = fopen (path, "w");
    if (!file) return git_fatal ("could not write '%s'", path);
    size_t len = now ? strlen (now) : 0;
    fprintf (file, "%s%s# Please edit the description for the branch\n#   %s\n"
                   "# Lines starting with '#' will be stripped.\n",
             now ? now : "", len && now[len - 1] == '\n' ? "" : "\n", name);
    unsigned char *text = NULL;
    if (fclose (file) || git_edit_file (ctx, path, 0) < 0) return 1;
    if (bgit_slurp_file (path, &text, &len) < 0) return GIT_EXIT_FATAL;
    char *clean = git_message_room ((char *) text, len);
    if (!clean) return GIT_EXIT_FATAL;
    len = git_message_clean (clean, len, 1);
    int failed = 0;
    if (len) failed = git_config_write (ctx, key, clean) < 0;
    else if (now) {
        bgit_config_repo_file (&ctx->repo, path, sizeof path);
        failed = bgit_config_unset_file (path, key) < 0;
    }
    free (clean);
    return failed ? GIT_EXIT_FATAL : 0;
}

/* What stands in the listing for a HEAD on no branch. */
static void
git_branch_nowhere (git_context *ctx, struct git_state *state, char *out, size_t size)
{
    static const char *const places[] = { "rebase-merge", "rebase-apply" };
    char path[4200], name[4096];
    for (int i = 0; i < 2; i++) {
        snprintf (path, sizeof path, "%s/%s/head-name", ctx->repo.git_dir, places[i]);
        FILE *file = bgit_fopen (path, "r");
        if (!file) continue;
        int got = bgit_fgets (name, sizeof name, file) != NULL;
        fclose (file);
        if (!got) continue;
        name[strcspn (name, "\n")] = '\0';
        if (!strncmp (name, "refs/heads/", 11))
            snprintf (out, size, "(no branch, rebasing %s)", name + 11);
        else {
            /* The rest is what it was detached at. */
            git_detached_from (ctx, state->head, name, sizeof name);
            const char *at = strncmp (name, "HEAD detached ", 14) ? NULL
                             : strchr (name + 14, ' ');
            snprintf (out, size, "(no branch, rebasing detached HEAD %s)", at ? at + 1 : "");
        }
        return;
    }
    snprintf (path, sizeof path, "%s/BISECT_START", ctx->repo.git_dir);
    FILE *file = bgit_fopen (path, "r");
    if (file) {
        int got = bgit_fgets (name, sizeof name, file) != NULL;
        fclose (file);
        name[got ? strcspn (name, "\n") : 0] = '\0';
        if (strlen (name) == 40 && strspn (name, "0123456789abcdef") == 40) {
            char id[41];
            snprintf (id, sizeof id, "%s", name);
            git_abbrev (ctx, id, GIT_ABBREV, name, sizeof name);
        }
        snprintf (out, size, "(no branch, bisect started on %s)", name);
        return;
    }
    git_detached_from (ctx, state->head, name, sizeof name);
    if (strncmp (name, "HEAD detached ", 14)) snprintf (out, size, "(no branch)");
    else snprintf (out, size, "(%s)", name);
}

/* The name a branch goes by in the listing. */
static void
git_branch_shown (const struct git_ref_item *item, int only_remotes, struct git_text *out)
{
    const char *name = item->name;
    if (item->shown) git_text_put (out, item->shown);
    else if (!strncmp (name, "refs/remotes/", 13))
        git_text_put (out, name + (only_remotes ? 13 : 5));
    else git_text_put (out, name + 11);
}

/* One line of `git branch`, with what -v and -vv add to the name. */
static char *
git_branch_line (struct git_refs *refs, struct git_ref_item *item, int only_remotes,
                 int verbose, int width, int abbrev)
{
    git_context *ctx = refs->ctx;
    struct git_text out = { NULL, 0, 0 }, name = { NULL, 0, 0 };
    int remote = !strncmp (item->name, "refs/remotes/", 13);
    int here = item->shown || (refs->head && !strcmp (refs->head, item->name));
    const char *path = NULL;
    for (size_t i = 0; i < refs->n_trees && !here && !remote; i++)
        if (!strcmp (refs->trees[i].branch, item->name)) path = refs->trees[i].path;
    enum git_paint paint = here ? PAINT_CURRENT : path ? PAINT_WORKTREE
                           : remote ? PAINT_REMOTE : PAINT_LOCAL;
    /* The colour ends behind every name, also where there is none. */
    const char *end = git_painting ? "\033[m" : "";
    git_branch_shown (item, only_remotes, &name);
    git_text_printf (&out, "%s %s%s", here ? "*" : path ? "+" : " ", git_paint (paint), name.s);
    if (verbose) git_text_fill (&out, ' ', (size_t) (width - git_shown_width (name.s)));
    git_text_put (&out, end);
    if (item->symref && (remote || !verbose))
        git_text_printf (&out, " -> %s", git_ref_unique (ctx, item->symref));
    else if (verbose) {
        char id[41], upstream[4200];
        git_abbrev (ctx, item->id, abbrev ? abbrev : 40, id, sizeof id);
        git_text_printf (&out, " %s ", id);
        if (verbose > 1 && path)
            git_text_printf (&out, "(%s%s%s) ", git_paint (PAINT_WORKTREE), path, end);
        if (!remote && !item->shown &&
            git_upstream_ref (ctx, item->name + 11, 0, upstream, sizeof upstream) > 0) {
            struct git_text apart = { NULL, 0, 0 };
            git_ref_track (ctx, item->id, upstream, 0, &apart);
            if (verbose > 1)
                git_text_printf (&out, "[%s%s%s%s%s] ", git_paint (PAINT_UPSTREAM),
                                 git_ref_unique (ctx, upstream), end, apart.n ? ": " : "",
                                 apart.n ? apart.s : "");
            else if (apart.n) git_text_printf (&out, "[%s] ", apart.s);
            free (apart.s);
        }
        struct git_ref_atom subject = { .field = REF_SUBJECT, .form = 'f' };
        git_ref_value (refs, item, &subject, &out, NULL);
    }
    free (name.s);
    return out.s;
}

static int
git_branch_list (struct git_refs *refs, struct git_state *state, const char *const *names,
                 int n_names, int remotes, int verbose, int abbrev,
                 const struct git_columns *columns)
{
    git_context *ctx = refs->ctx;
    int status = git_refs_ready (refs);
    if (status) return status;
    status = git_paint_start (ctx, "branch", refs->color);
    if (status) return status;
    if (remotes != 2 && !state->branch && state->have_head &&
        (!n_names || git_ref_named ("HEAD", names, n_names, 0, refs->ignore_case)) &&
        git_ref_passes (refs, state->head)) {
        char shown[4300];
        git_branch_nowhere (ctx, state, shown, sizeof shown);
        git_refs_add (refs, "HEAD", state->head);
        refs->items[refs->n - 1].shown = savestring (shown);
    }
    for (int part = remotes == 2; part <= (remotes != 0); part++) {
        bgit_ref *all = NULL;
        size_t n = 0;
        if (bgit_refs_list (&ctx->repo, part ? "refs/remotes/" : "refs/heads/", &all, &n) < 0)
            return git_fatal ("cannot read refs");
        for (size_t i = 0; i < n; i++) {
            char commit[41];
            if ((!n_names || git_ref_named (all[i].name, names, n_names, 0,
                                            refs->ignore_case)) &&
                git_ref_passes (refs, all[i].sha) &&
                (!verbose || bgit_peel_to_type (&ctx->odb, all[i].sha, BGIT_COMMIT,
                                                commit) == 0))
                git_refs_add (refs, all[i].name, all[i].sha);
        }
        bgit_refs_free (all, n);
    }
    status = git_refs_sort (refs);
    if (status) return status;
    if (refs->format) return git_refs_print (refs, columns, 1, 0);

    int width = 0, count = 0;
    char **lines = xmalloc ((refs->n + 1) * sizeof *lines);
    for (size_t i = 0; i < refs->n && verbose; i++) {
        struct git_text name = { NULL, 0, 0 };
        git_branch_shown (&refs->items[i], remotes == 2, &name);
        int cells = git_shown_width (name.s);
        if (cells > width) width = cells;
        free (name.s);
    }
    for (size_t i = 0; i < refs->n; i++) {
        char *line = git_branch_line (refs, &refs->items[i], remotes == 2, verbose, width,
                                      abbrev);
        if (columns->on) { lines[count++] = line; continue; }
        puts (line);
        free (line);
    }
    if (count) git_columns_print (columns, lines, count, "", 1, -1);
    while (count) free (lines[--count]);
    free (lines);
    return 0;
}

static int
git_cmd_branch (git_context *ctx, WORD_LIST *args)
{
    const char *usage = "git branch [-a | -r] [-l] [-v | -vv] [--sort=<key>]... "
                        "[--format=<format>] [--column[=<how>]] [--color[=<when>]] "
                        "[--abbrev=<n>] [-i] [--omit-empty] [--points-at=<object>] "
                        "[--[no-]merged[=<commit>]] [--[no-]contains[=<commit>]] "
                        "[<pattern>...] "
                        "| [-f] [-q] [-t | --track[=(direct|inherit)] | --no-track] "
                        "<name> [<start>] "
                        "| (-u <upstream> | --unset-upstream) [<name>] "
                        "| (-m | -M | -c | -C) [<old>] <new> "
                        "| [-r] (-d | -D) <name>... | --edit-description [<name>] "
                        "| --show-current";
    bgit_ref_says = "fatal: ";
    int words = git_words (args), n = 0, status = 0, no_more = 0;
    const char *names[words + 2], *upstream = NULL;
    names[0] = names[1] = NULL;
    int verbose = 0, list = 0, quiet = 0, force = 0, remotes = 0, abbrev = GIT_ABBREV;
    int delete = 0, move = 0, copy = 0, show = 0, unset = 0, describe = 0;
    int track = GIT_TRACK_SETTING, submodules = 0, logged = 0;
    struct git_columns columns = { -1, 0, 0 };
    if (git_context_open (ctx) != 0) return GIT_EXIT_FATAL;
    struct git_refs refs;
    git_refs_start (&refs, ctx, "branch", words);
    for (WORD_LIST *p = args; p && !status; p = p->next) {
        const char *w = p->word->word;
#define IS(shorter, longer) ((*shorter && !strcmp (w, shorter)) || !strcmp (w, longer))
        if (no_more || w[0] != '-' || !w[1]) names[n++] = w;
        else if (!strcmp (w, "--")) no_more = 1;
        else if (IS ("-v", "--verbose")) verbose++;
        else if (IS ("", "--no-verbose")) verbose = 0;
        else if (IS ("-l", "--list")) list = 1;
        else if (IS ("", "--no-list")) list = 0;
        else if (IS ("", "--show-current")) show = 1;
        else if (IS ("", "--no-show-current")) show = 0;
        else if (IS ("-a", "--all")) remotes = 1;
        else if (IS ("-r", "--remotes")) remotes = 2;
        else if (IS ("", "--no-all") || IS ("", "--no-remotes")) remotes = 0;
        else if (IS ("-d", "--delete")) delete = 1;
        else if (!strcmp (w, "-D")) delete = force = 1;
        else if (IS ("", "--no-delete")) delete = 0;
        else if (IS ("-m", "--move")) move = 1;
        else if (!strcmp (w, "-M")) move = force = 1;
        else if (IS ("", "--no-move")) move = 0;
        else if (IS ("-c", "--copy")) copy = 1;
        else if (!strcmp (w, "-C")) copy = force = 1;
        else if (IS ("", "--no-copy")) copy = 0;
        else if (IS ("-f", "--force")) force = 1;
        else if (IS ("", "--no-force")) force = 0;
        else if (IS ("-q", "--quiet")) quiet = 1;
        else if (IS ("", "--no-quiet")) quiet = 0;
        else if (!strcmp (w, "-i")) refs.ignore_case = 1;
        else if (IS ("-t", "--track") || !strcmp (w, "--no-track") ||
                 !strncmp (w, "--track=", 8))
            status = git_track_option (w[1] == 't' ? "--track" : w, &track);
        else if (!strncmp (w, "-t", 2)) {
            char value[64];
            snprintf (value, sizeof value, "--track=%s", w + 2);
            status = git_track_option (value, &track);
        }
        else if (!strcmp (w, "-u") && p->next) upstream = (p = p->next)->word->word;
        else if (!strncmp (w, "--set-upstream-to=", 18)) upstream = w + 18;
        else if (IS ("", "--no-set-upstream-to")) upstream = NULL;
        else if (IS ("", "--set-upstream"))
            status = git_fatal ("the '--set-upstream' option is no longer supported. "
                                "Please use '--track' or '--set-upstream-to' instead");
        else if (IS ("", "--unset-upstream")) unset = 1;
        else if (IS ("", "--no-unset-upstream")) unset = 0;
        else if (IS ("", "--edit-description")) describe = 1;
        else if (IS ("", "--no-edit-description")) describe = 0;
        else if (IS ("", "--create-reflog")) logged = 1;
        else if (IS ("", "--no-create-reflog")) logged = 0;
        else if (IS ("", "--recurse-submodules")) submodules = 1;
        else if (IS ("", "--no-recurse-submodules")) submodules = 0;
        else if (IS ("", "--abbrev")) abbrev = GIT_ABBREV;
        else if (IS ("", "--no-abbrev")) abbrev = 0;
        else if (!strncmp (w, "--abbrev=", 9)) {
            char *end;
            long digits = strtol (w + 9, &end, 10);
            if (!w[9] || *end) {
                fflush (stdout);
                fprintf (stderr, "error: option `abbrev' expects a numerical value\n");
                status = GIT_EXIT_USAGE;
            }
            abbrev = digits > 40 || digits < 0 ? 40 : (int) digits;
        }
        else if (IS ("", "--column")) status = git_columns_read (&columns, "", 0);
        else if (IS ("", "--no-column")) columns.on = 0;
        else if (!strncmp (w, "--column=", 9)) status = git_columns_read (&columns, w + 9, 0);
        else if (!git_refs_option (&refs, w, &status)) status = git_usage (usage);
#undef IS
    }
    struct git_state state;
    memset (&state, 0, sizeof state);
    int loaded = 0;
    if (status) goto done;
    if (!n && !delete && !move && !copy && !describe && !upstream && !show && !unset) list = 1;
    if (refs.contains.n || refs.not_contains.n || refs.merged.n || refs.not_merged.n ||
        refs.points.n)
        list = 1;
    if (delete + move + copy + (upstream != NULL) + show + list + describe + unset > 1) {
        status = git_usage (usage);
        goto done;
    }
    if (submodules) {
        status = bgit_config_bool (&ctx->cfg, "submodule.propagateBranches", 0)
                 ? git_fatal ("this build's git does not take a branch into submodules yet")
                 : git_fatal ("branch with --recurse-submodules can only be used if "
                              "submodule.propagateBranches is enabled");
        goto done;
    }
    if (columns.on > 0 && verbose) {
        status = git_fatal ("options '--column' and '--verbose' cannot be used together");
        goto done;
    }
    if (git_state_load (ctx, &state) < 0) { status = GIT_EXIT_FATAL; goto done; }
    loaded = 1;
    const char *here = state.branch && !strncmp (state.branch, "refs/heads/", 11)
                       ? state.branch + 11 : NULL;
    if (!list && remotes != 2)
        for (int i = 0; i < n; i++)
            /* Where a new branch starts can be any revision. */
            if (i == 0 || delete || move || copy) names[i] = git_branch_called (ctx, names[i]);
    if (list) {
        if (verbose) columns.on = 0;
        else status = git_columns_settle (ctx, &columns, "column.branch");
        if (!status)
            status = git_branch_list (&refs, &state, names, n, remotes, verbose, abbrev,
                                      &columns);
        if (status < 0) status = git_usage (usage);
    } else if (show) {
        if (here) puts (here);
    } else if (delete) {
        if (!n) status = git_fatal ("branch name required");
        else status = git_branches_delete (ctx, &state, names, n, remotes == 2, force, quiet);
    } else if (describe) {
        if (n > 1) status = git_fatal ("cannot edit description of more than one branch");
        else if (!n && !here) status = git_fatal ("cannot give description to detached HEAD");
        else status = git_branch_describe (ctx, &state, n ? names[0] : here);
    } else if (move || copy) {
        if (!n) status = git_fatal ("branch name required");
        else if (n > 2)
            status = git_fatal (copy ? "too many branches for a copy operation"
                                     : "too many arguments for a rename operation");
        else if (n == 1 && !here)
            status = git_fatal ("cannot %s the current branch while not on any",
                                copy ? "copy" : "rename");
        else status = git_branch_move (ctx, &state, n == 2 ? names[0] : here, names[n - 1],
                                       force, copy);
    } else if (upstream || unset) {
        const char *name = n ? names[0] : here;
        char ref[4200], key[4200], id[41];
        if (n > 1)
            status = git_fatal (unset ? "too many arguments to unset upstream"
                                      : "too many arguments to set new upstream");
        else if (!name && unset)
            status = git_fatal ("could not unset upstream of HEAD when it does not point to "
                                "any branch");
        else if (!name)
            status = git_fatal ("could not set upstream of HEAD to %s when it does not point "
                                "to any branch", upstream);
        if (status) goto done;
        snprintf (ref, sizeof ref, "refs/heads/%s", name);
        if (unset) {
            char path[4096];
            snprintf (key, sizeof key, "branch.%s.merge", name);
            if (!bgit_config_get (&ctx->cfg, key)) {
                status = git_fatal ("branch '%s' has no upstream information", name);
                goto done;
            }
            bgit_config_repo_file (&ctx->repo, path, sizeof path);
            bgit_config_unset_file (path, key);
            snprintf (key, sizeof key, "branch.%s.remote", name);
            bgit_config_unset_file (path, key);
        } else if (bgit_ref_resolve (&ctx->repo, ref, id, NULL) != 0) {
            status = here && !strcmp (here, name)
                     ? git_fatal ("no commit on branch '%s' yet", name)
                     : git_fatal ("branch '%s' does not exist", name);
        } else {
            struct git_track follows;
            char *from = NULL;
            if (git_resolve (ctx, upstream, id, &from) < 0)
                status = git_track_missing (ctx, upstream);
            else if (!(from = git_track_start (upstream, from)))
                status = git_fatal ("cannot set up tracking information; starting point "
                                    "'%s' is not a branch", upstream);
            else status = git_track_find (ctx, name, upstream, from, GIT_TRACK_DIRECT,
                                          &follows);
            free (from);
            if (!status) status = git_track_store (ctx, name, &follows);
            if (!status && !quiet) git_track_say (name, &follows);
        }
    } else if (remotes)
        status = git_fatal ("the -a, and -r, options to 'git branch' do not take a branch "
                            "name.\nDid you mean to use: -a|-r --list <pattern>?");
    else if (n > 2) status = git_usage (usage);
    else {
        if (logged) bgit_logs_wanted = 2;       /* whatever the settings say */
        status = git_branch_make (ctx, &state, names[0], n > 1 ? names[1] : NULL, force,
                                  track, quiet);
    }
done:
    if (loaded) git_state_release (&state);
    git_refs_release (&refs);
    return status;
}

/* ---- tag ---------------------------------------------------------------- */

/* What a new tag is to say. MESSAGE is what the command line gave, or NULL
   for the editor to ask. Returns the text, or NULL with *STATUS set. */
static char *
git_tag_message (git_context *ctx, const char *name, char *message, const char *old,
                 int edit, const char *cleanup, const char *const *trailers,
                 int n_trailers, int *status)
{
    int given = message != NULL;
    int strip = !cleanup || !strcmp (cleanup, "strip") ? 1
                : !strcmp (cleanup, "whitespace") ? 0 : 2;
    size_t len = message ? strlen (message) : 0;
    char *text = git_message_room (message ? message : savestring (""), len);
    if (n_trailers && len && text && text[len - 1] != '\n') strcpy (text + len++, "\n");
    for (int i = 0; i < n_trailers && text; i++)
        text = git_message_trailer (text, &len, trailers[i]);
    *status = GIT_EXIT_FATAL;
    if (!text) return NULL;
    if (!given || edit) {
        char path[4096];
        snprintf (path, sizeof path, "%s/TAG_EDITMSG", ctx->repo.git_dir);
        FILE *file = fopen (path, "w");
        if (!file) {
            free (text);
            *status = git_fatal ("could not create file '%s': %s", path, strerror (errno));
            return NULL;
        }
        fprintf (file, "%s%s", text, len && text[len - 1] != '\n' ? "\n" : "");
        /* A tag that is made anew starts from what the old one said. */
        if (!given && old) fputs (old, file);
        else if (!given)
            fprintf (file, "\n#\n# Write a message for tag:\n#   %s\n"
                           "# Lines starting with '#' will be %s\n", name,
                     strip == 1 ? "ignored."
                     : "kept; you may remove them yourself if you want to.");
        fclose (file);
        free (text);
        if (git_edit_file (ctx, path, 0) < 0) {
            fprintf (stderr, "Please supply the message using either -m or -F option.\n");
            *status = 1;
            return NULL;
        }
        unsigned char *read = NULL;
        if (bgit_slurp_file (path, &read, &len) < 0) return NULL;
        text = git_message_room ((char *) read, len);
        if (!text) return NULL;
        text[len] = '\0';
        unlink (path);
    }
    if (strip != 2) len = git_message_clean (text, len, strip);
    if (!given && !len) {
        free (text);
        *status = git_fatal ("no tag message?");
        return NULL;
    }
    *status = 0;
    return text;
}

static int
git_tag_list (struct git_refs *refs, const char *const *names, int n_names, int lines,
              const struct git_columns *columns)
{
    git_context *ctx = refs->ctx;
    char format[96];
    if (!refs->format && lines > 0) {
        snprintf (format, sizeof format, "%%(align:15)%%(refname:lstrip=2)%%(end) "
                                         "%%(contents:lines=%d)", lines);
        refs->format = format;
    }
    if (!refs->format) refs->format = "%(refname:lstrip=2)";
    int status = git_refs_ready (refs);
    if (!status) status = git_paint_start (ctx, "ui", refs->color);
    if (status) return status;
    bgit_ref *all = NULL;
    size_t n = 0;
    if (bgit_refs_list (&ctx->repo, "refs/tags/", &all, &n) < 0)
        return git_fatal ("cannot read refs");
    for (size_t i = 0; i < n; i++)
        if ((!n_names || git_ref_named (all[i].name, names, n_names, 0,
                                        refs->ignore_case)) &&
            git_ref_passes (refs, all[i].sha))
            git_refs_add (refs, all[i].name, all[i].sha);
    bgit_refs_free (all, n);
    status = git_refs_sort (refs);
    return status ? status : git_refs_print (refs, columns, 2, 0);
}

/* Look at the signatures of NAMES, and write what was signed, or what FORMAT
   makes of the tags that hold. */
static int
git_tag_verify (struct git_refs *refs, const char *const *names, int n)
{
    git_context *ctx = refs->ctx;
    int worst = refs->format ? git_refs_ready (refs) : 0;
    if (worst) return worst;
    for (int i = 0; i < n; i++) {
        char ref[4200], id[41];
        enum bgit_type type;
        unsigned char *data = NULL;
        size_t len = 0, payload_len = 0;
        snprintf (ref, sizeof ref, "refs/tags/%s", names[i]);
        if (bgit_ref_read (&ctx->repo, ref, id) != 0 ||
            bgit_odb_read (&ctx->odb, id, &type, &data, &len) < 0) {
            fflush (stdout);
            fprintf (stderr, "error: tag '%s' not found.\n", names[i]);
            worst = 1;
            continue;
        }
        if (type != BGIT_TAG) {
            fflush (stdout);
            fprintf (stderr, "error: %s: cannot verify a non-tag object of type %s.\n",
                     names[i], bgit_type_name (type));
            free (data);
            worst = 1;
            continue;
        }
        char *payload = NULL;
        if (!memmem (data, len, "\n-----BEGIN ", 12)) {
            if (!refs->format) fwrite (data, 1, len, stdout);
            fflush (stdout);
            fprintf (stderr, "error: no signature found\n");
            worst = 1;
        } else if (git_verify_signature (ctx, stderr, data, len, type,
                                         refs->format ? NULL : &payload, &payload_len))
            worst = 1;
        else if (refs->format) {
            struct git_text line = { NULL, 0, 0 };
            git_refs_add (refs, ref, id);
            int trouble = git_ref_line (refs, &refs->items[refs->n - 1], &line);
            if (trouble) worst = trouble;
            else printf ("%s\n", line.s ? line.s : "");
            free (line.s);
        }
        if (payload) fwrite (payload, 1, payload_len, stdout);
        free (payload);
        free (data);
    }
    return worst;
}

static int
git_tag_delete (git_context *ctx, const char *const *names, int n)
{
    int status = 0;
    bgit_ref *gone = xmalloc ((n + 1) * sizeof *gone);
    size_t n_gone = 0;
    for (int i = 0; i < n; i++) {
        char ref[4200];
        snprintf (ref, sizeof ref, "refs/tags/%s", names[i]);
        if (!*names[i] || bgit_ref_read (&ctx->repo, ref, gone[n_gone].sha) != 0) {
            fflush (stdout);
            fprintf (stderr, "error: tag '%s' not found.\n", names[i]);
            status = 1;
            continue;
        }
        gone[n_gone++].name = savestring (ref);
    }
    int rc = bgit_refs_delete (&ctx->repo, gone, n_gone, 0);
    if (rc < 0) status = rc == -2 ? GIT_EXIT_FATAL : 1;
    for (size_t i = 0; i < n_gone; i++) {
        char shown[41];
        git_abbrev (ctx, gone[i].sha, GIT_ABBREV, shown, sizeof shown);
        if (!rc) printf ("Deleted tag '%s' (was %s)\n", gone[i].name + strlen ("refs/tags/"), shown);
        free (gone[i].name);
    }
    free (gone);
    return status;
}

/* What the log of a tag says it was made of. */
static void
git_tag_logged (git_context *ctx, const char *id, char *out, size_t size)
{
    char shown[41], when[64], subject[4096];
    enum bgit_type type = BGIT_UNKNOWN;
    struct git_commit commit;
    git_abbrev (ctx, id, GIT_ABBREV, shown, sizeof shown);
    if (bgit_object_type (&ctx->odb, id, &type) == 0 && type == BGIT_COMMIT &&
        git_commit_read (ctx, id, &commit) == 0) {
        git_subject (&commit, subject, sizeof subject);
        git_format_date_mode (commit.committer_date, GIT_DATE_SHORT, when, sizeof when);
        snprintf (out, size, "tag: tagging %s (%s, %s)", shown, subject, when);
        git_commit_release (&commit);
    } else
        snprintf (out, size, "tag: tagging %s (%s)", shown,
                  type == BGIT_TREE ? "tree object" : type == BGIT_BLOB ? "blob object"
                                                                        : "other tag object");
}

static int
git_cmd_tag (git_context *ctx, WORD_LIST *args)
{
    const char *usage = "git tag [-a | -s | -u <key>] [-f] [-e] [-m <text> | -F <file>] "
                        "[--trailer=<name>[(=|:)<value>]]... [--cleanup=<mode>] "
                        "[--create-reflog] <name> [<object>] "
                        "| -d <name>... | -v [--format=<format>] <name>... "
                        "| [-l] [-n[<lines>]] [--sort=<key>]... [--format=<format>] "
                        "[--column[=<how>]] [--color[=<when>]] [-i] [--omit-empty] "
                        "[--points-at=<object>] [--[no-]merged[=<commit>]] "
                        "[--[no-]contains[=<commit>]] [<pattern>...]";
    int words = git_words (args), n = 0, status = 0, no_more = 0;
    const char *names[words + 2], *trailers[words + 1], *signing_key = NULL;
    const char *cleanup = NULL, *file = NULL;
    names[0] = names[1] = NULL;
    int annotate = 0, sign = 0, force = 0, edit = 0, lines = -1, logged = 0, mode = 0;
    int n_trailers = 0;
    struct git_text said = { NULL, 0, 0 };
    char *text = NULL;
    struct git_columns columns = { -1, 0, 0 };
    if (git_context_open (ctx) != 0) return GIT_EXIT_FATAL;
    struct git_refs refs;
    git_refs_start (&refs, ctx, "tag", words);
    for (WORD_LIST *p = args; p && !status; p = p->next) {
        const char *w = p->word->word, *value;
#define IS(shorter, longer) ((*shorter && !strcmp (w, shorter)) || !strcmp (w, longer))
        if (no_more || w[0] != '-' || !w[1]) names[n++] = w;
        else if (!strcmp (w, "--")) no_more = 1;
        else if (IS ("-l", "--list") || IS ("-d", "--delete") || IS ("-v", "--verify")) {
            int now = w[1] == '-' ? w[2] : w[1];
            if (mode && mode != now) {
                fflush (stdout);
                fprintf (stderr, "error: options '-%c' and '-%c' cannot be used together\n",
                         now, mode);
                status = GIT_EXIT_USAGE;
            }
            mode = now;
        }
        else if (IS ("", "--no-list")) mode = 0;
        else if (!strncmp (w, "-n", 2)) {
            char *end;
            long count = strtol (w + 2, &end, 10);
            lines = w[2] ? (int) count : 1;
            if (*end) {
                fflush (stdout);
                fprintf (stderr, "error: switch `n' expects a numerical value\n");
                status = GIT_EXIT_USAGE;
            }
        }
        else if (IS ("-a", "--annotate")) annotate = 1;
        else if (IS ("", "--no-annotate")) annotate = 0;
        else if (IS ("-s", "--sign")) sign = annotate = 1;
        else if (IS ("", "--no-sign")) sign = -1;
        else if ((value = git_option_value (&p, "-u", "--local-user"))) {
            signing_key = value;
            sign = annotate = 1;
        }
        else if ((value = git_option_value (&p, "-m", "--message"))) {
            if (said.s) git_text_put (&said, "\n\n");
            git_text_put (&said, value);
        }
        else if ((value = git_option_value (&p, "-F", "--file"))) file = value;
        else if ((value = git_option_value (&p, NULL, "--cleanup"))) cleanup = value;
        else if ((value = git_option_value (&p, NULL, "--trailer"))) trailers[n_trailers++] = value;
        else if (IS ("-e", "--edit")) edit = 1;
        else if (IS ("", "--no-edit")) edit = 0;
        else if (IS ("-f", "--force")) force = 1;
        else if (IS ("", "--no-force")) force = 0;
        else if (IS ("", "--create-reflog")) logged = 1;
        else if (IS ("", "--no-create-reflog")) logged = 0;
        else if (!strcmp (w, "-i")) refs.ignore_case = 1;
        else if (IS ("", "--column")) status = git_columns_read (&columns, "", 0);
        else if (IS ("", "--no-column")) columns.on = 0;
        else if (!strncmp (w, "--column=", 9)) status = git_columns_read (&columns, w + 9, 0);
        else if (!git_refs_option (&refs, w, &status)) status = git_usage (usage);
#undef IS
    }
    if (status) goto done;
    int making = annotate || said.s || file || edit || cleanup || n_trailers;
    const char *narrowed = lines >= 0 ? "-n" : refs.contains.n ? "--contains"
                           : refs.not_contains.n ? "--no-contains"
                           : refs.points.n ? "--points-at" : refs.merged.n ? "--merged"
                           : refs.not_merged.n ? "--no-merged" : NULL;
    if (!mode && (n ? narrowed != NULL : !making)) mode = 'l';
    if ((making || force) && mode) { status = git_usage (usage); goto done; }
    if (mode == 'l') {
        if (lines >= 0 && columns.on > 0)
            status = git_fatal ("options '--column' and '-n' cannot be used together");
        else if (lines >= 0) columns.on = 0;
        else status = git_columns_settle (ctx, &columns, "column.tag");
        if (!status) status = git_tag_list (&refs, names, n, lines, &columns);
        if (status < 0) status = git_usage (usage);
        goto done;
    }
    if (narrowed)
        status = git_fatal ("the '%s' option is only allowed in list mode", narrowed);
    else if (mode == 'd') status = git_tag_delete (ctx, names, n);
    else if (mode == 'v') status = git_tag_verify (&refs, names, n);
    else if (said.s && file)
        status = git_fatal ("options '-F' and '-m' cannot be used together");
    else if (!n) status = git_usage (usage);
    else if (n > 2) status = git_fatal ("too many arguments");
    if (status || mode) goto done;

    if (cleanup && strcmp (cleanup, "strip") && strcmp (cleanup, "whitespace") &&
        strcmp (cleanup, "verbatim")) {
        status = git_fatal ("Invalid cleanup mode %s", cleanup);
        goto done;
    }
    if (file) {
        unsigned char *data = NULL;
        size_t len = 0;
        char chunk[4096];
        ssize_t got;
        git_text_add (&said, "", 0);
        if (!strcmp (file, "-")) {
            while ((got = read (0, chunk, sizeof chunk)) > 0 || (got < 0 && errno == EINTR))
                if (got > 0) git_text_add (&said, chunk, (size_t) got);
        } else if (access (file, R_OK) == 0 && bgit_slurp_file (file, &data, &len) == 0 && data)
            git_text_add (&said, (const char *) data, len);
        else {
            status = git_fatal ("could not open or read '%s': %s", file, strerror (errno));
            goto done;
        }
        free (data);
    }
    char ref[4200], existing[41], id[41], shown[41], message[4300];
    const char *name = names[0], *target = names[1] ? names[1] : "HEAD";
    snprintf (ref, sizeof ref, "refs/tags/%s", name);
    if (git_resolve (ctx, target, id, NULL) < 0) {
        status = git_fatal ("Failed to resolve '%s' as a valid ref.", target);
        goto done;
    }
    if (!*name || *name == '-' || !bgit_ref_name_ok (ref)) {
        status = git_fatal ("'%s' is not a valid tag name.", name);
        goto done;
    }
    int replaced = bgit_ref_read (&ctx->repo, ref, existing) == 0;
    if (replaced && !force) {
        status = git_fatal ("tag '%s' already exists", name);
        goto done;
    }
    git_tag_logged (ctx, id, message, sizeof message);
    if (!sign && making) sign = bgit_config_bool (&ctx->cfg, "tag.gpgSign", 0);
    else if (!sign && bgit_config_bool (&ctx->cfg, "tag.gpgSign", 0)) sign = making = 1;
    if (making) {
        char tagger[GIT_WHO_SIZE];
        enum bgit_type type;
        if (bgit_object_type (&ctx->odb, id, &type) < 0) {
            status = git_fatal ("bad object type.");
            goto done;
        }
        if (type == BGIT_TAG && bgit_config_bool (&ctx->cfg, "advice.nestedTag", 1)) {
            fflush (stdout);
            fprintf (stderr,
                     "hint: You have created a nested tag. The object referred to by your new "
                     "tag is\nhint: already a tag. If you meant to tag the object that it "
                     "points to, use:\nhint:\nhint: \tgit tag -f %s %s^{}\n"
                     "hint: Disable this message with \"git config advice.nestedTag false\"\n",
                     name, target);
        }
        if ((status = git_identity (ctx, 1, tagger, sizeof tagger))) goto done;
        char *old = NULL;
        enum bgit_type was;
        if (replaced && !said.s && bgit_object_type (&ctx->odb, existing, &was) == 0 &&
            was == BGIT_TAG)
            old = git_tag_note (ctx, existing);
        char *held = said.s;
        memset (&said, 0, sizeof said);
        text = git_tag_message (ctx, name, held, old, edit, cleanup, trailers, n_trailers,
                                &status);
        free (old);
        if (!text) goto done;
        struct git_text body = { NULL, 0, 0 };
        git_text_printf (&body, "object %s\ntype %s\ntag %s\ntagger %s\n\n", id,
                         bgit_type_name (type), name, tagger);
        git_text_put (&body, text);
        if (sign > 0) {
            /* The signature goes behind the message and is over all of it. */
            char *armour = NULL;
            if (git_sign_object (ctx, signing_key, tagger, (const unsigned char *) body.s,
                                 body.n, &armour) < 0) {
                snprintf (message, sizeof message, "%s/TAG_EDITMSG", ctx->repo.git_dir);
                FILE *kept = fopen (message, "w");
                if (kept) { fputs (text, kept); fclose (kept); }
                fprintf (stderr, "error: unable to sign the tag\n"
                                 "The tag message has been left in %s\n", message);
                free (body.s);
                status = GIT_EXIT_FATAL;
                goto done;
            }
            git_text_put (&body, armour);
            free (armour);
        }
        int wrote = bgit_write_object (ctx->odb.object_dirs[0], "tag",
                                       (const unsigned char *) body.s, body.n, 1, id);
        free (body.s);
        if (wrote < 0) { status = GIT_EXIT_FATAL; goto done; }
    }
    if (logged) {
        char path[8400];
        snprintf (path, sizeof path, "%s/logs/%s", ctx->repo.common_dir, ref);
        FILE *log = bgit_mkdir_parents (path) < 0 ? NULL : fopen (path, "a");
        if (log) bgit_share (path);
        if (log) fclose (log);
    }
    if (bgit_ref_update (&ctx->repo, ref, id, NULL, message) < 0) status = GIT_EXIT_FATAL;
    else if (replaced && strcmp (existing, id)) {
        git_abbrev (ctx, existing, GIT_ABBREV, shown, sizeof shown);
        printf ("Updated tag '%s' (was %s)\n", name, shown);
    }
done:
    free (said.s);
    free (text);
    git_refs_release (&refs);
    return status;
}

#endif
