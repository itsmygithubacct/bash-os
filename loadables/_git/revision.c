/* SPDX-License-Identifier: MIT */
/* _git/revision.c — revision syntax. See revision.h.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#include "loadables.h"

#include "idset.h"
#include "lock.h"
#include "odb.h"
#include "refs.h"
#include "repo.h"
#include "revision.h"
#include "tree.h"

/* The commits that have been read, found by their ids. */
struct bgit_commit_table {
    bgit_commit_facts *held;
    size_t n, cap;
    size_t *slots;                   /* which one, plus one; 0 when empty */
    size_t n_slots;
    bgit_idset ends;                 /* where a shallow history ends */
    int ends_read;
    bgit_idset found;                /* the ends as the file had them */
};

static size_t
bgit_commit_slot (const struct bgit_commit_table *table,
                  const unsigned char sha[20])
{
    size_t slot;
    memcpy (&slot, sha, sizeof slot);
    slot &= table->n_slots - 1;
    while (table->slots[slot] &&
           memcmp (table->held[table->slots[slot] - 1].id, sha, 20))
        slot = (slot + 1) & (table->n_slots - 1);
    return slot;
}

void
bgit_commits_forget (bgit_odb *odb)
{
    if (!odb->commits) return;
    for (size_t i = 0; i < odb->commits->n; i++)
        free (odb->commits->held[i].parents);
    free (odb->commits->held);
    free (odb->commits->slots);
    bgit_idset_release (&odb->commits->ends);
    bgit_idset_release (&odb->commits->found);
    free (odb->commits);
    odb->commits = NULL;
}

/* Room for one more, with the slots at least twice what is held. */
static int
bgit_commits_room (struct bgit_commit_table *table)
{
    if (table->n == table->cap) {
        size_t next = table->cap ? table->cap * 2 : 64;
        bgit_commit_facts *grown = realloc (table->held, next * sizeof *grown);
        if (!grown) return -1;
        table->held = grown;
        table->cap = next;
    }
    if (table->n_slots >= (table->n + 1) * 2) return 0;
    size_t want = table->n_slots ? table->n_slots * 2 : 256;
    size_t *slots = calloc (want, sizeof *slots);
    if (!slots) return -1;
    free (table->slots);
    table->slots = slots;
    table->n_slots = want;
    for (size_t i = 0; i < table->n; i++)
        slots[bgit_commit_slot (table, table->held[i].id)] = i + 1;
    return 0;
}

/* Read the header of a commit. Returns 0, or -1 for one that is damaged. */
static int
bgit_commit_read_facts (const char *data, size_t len, bgit_commit_facts *facts)
{
    const char *p = data, *end = data + len;
    char hex[41];
    int dated = 0, cap = 0;
    hex[40] = '\0';
    if (len > 45 && !memcmp (data, "tree ", 5)) {
        memcpy (hex, data + 5, 40);
        facts->has_tree = bgit_hex_to_sha (hex, facts->tree) == 0;
    }
    while (p < end) {
        const char *nl = memchr (p, '\n', (size_t) (end - p));
        size_t line = nl ? (size_t) (nl - p) : (size_t) (end - p);
        if (!line) break;                       /* the header ends */
        if (line > 7 && !memcmp (p, "parent ", 7)) {
            if (line < 47) return -1;
            memcpy (hex, p + 7, 40);
            if (facts->n_parents == cap) {
                int next = cap ? cap * 2 : 1;
                void *grown = realloc (facts->parents,
                                       (size_t) next * sizeof *facts->parents);
                if (!grown) return -1;
                facts->parents = grown;
                cap = next;
            }
            if (bgit_hex_to_sha (hex, facts->parents[facts->n_parents]) < 0)
                return -1;
            facts->n_parents++;
        } else if (!dated && line > 10 && !memcmp (p, "committer ", 10)) {
            /* "committer Name <email> <seconds> <zone>" */
            const char *gt = memchr (p, '>', line);
            char when[32];
            dated = 1;
            if (gt) {
                size_t rest = line - (size_t) (gt + 1 - p);
                if (rest >= sizeof when) rest = sizeof when - 1;
                memcpy (when, gt + 1, rest);
                when[rest] = '\0';
                facts->date = strtoll (when, NULL, 10);
            }
        }
        if (!nl) break;
        p = nl + 1;
    }
    return 0;
}

/* The ids in the file "shallow" at PATH, or none without such a file. */
static int
bgit_ends_read (const char *path, bgit_idset *out)
{
    char line[256];
    unsigned char id[20];
    FILE *file = bgit_fopen (path, "re");
    int rc = 0;
    if (!file) return errno == ENOENT ? 0 : -1;
    while (!rc && bgit_fgets (line, sizeof line, file)) {
        line[strcspn (line, "\r\n")] = '\0';
        if (bgit_hex_to_sha (line, id) == 0) rc = bgit_idset_add (out, id, NULL) < 0 ? -1 : 0;
    }
    if (ferror (file)) rc = -1;
    fclose (file);
    return rc;
}

static int
bgit_ends_copy (bgit_idset *out, const bgit_idset *from)
{
    int rc = 0;
    memset (out, 0, sizeof *out);
    for (size_t i = 0; !rc && i < from->n; i++)
        rc = bgit_idset_add (out, from->ids[i], NULL) < 0 ? -1 : 0;
    if (rc) bgit_idset_release (out);
    return rc;
}

/* The table of the store, with the commits a shallow history ends with: they
   stand in the file "shallow". NULL without memory. */
static struct bgit_commit_table *
bgit_commits_of (bgit_odb *odb)
{
    if (!odb->commits) odb->commits = calloc (1, sizeof *odb->commits);
    struct bgit_commit_table *table = odb->commits;
    if (!table || table->ends_read || !odb->shallow) return table;
    if (bgit_ends_read (odb->shallow, &table->ends) < 0 ||
        bgit_ends_copy (&table->found, &table->ends) < 0)
        return NULL;
    table->ends_read = 1;
    return table;
}

int
bgit_commit_ends (bgit_odb *odb, const char *sha)
{
    unsigned char id[20];
    struct bgit_commit_table *table = bgit_commits_of (odb);
    return table && bgit_hex_to_sha (sha, id) == 0 &&
           bgit_idset_find (&table->ends, id) >= 0;
}

const bgit_idset *
bgit_odb_ends (bgit_odb *odb)
{
    static const bgit_idset none;
    struct bgit_commit_table *table = bgit_commits_of (odb);
    return table ? &table->ends : &none;
}

int
bgit_odb_ends_set (bgit_odb *odb, const bgit_idset *ends)
{
    bgit_idset now, found;
    struct bgit_commit_table *table = bgit_commits_of (odb);
    if (!table || bgit_ends_copy (&now, ends) < 0) return -1;
    if (bgit_ends_copy (&found, &table->found) < 0) {
        bgit_idset_release (&now);
        return -1;
    }
    /* What was read of a commit goes by where the history ended then. */
    bgit_commits_forget (odb);
    if (!(odb->commits = calloc (1, sizeof *odb->commits))) {
        bgit_idset_release (&now);
        bgit_idset_release (&found);
        return -1;
    }
    odb->commits->ends = now;
    odb->commits->found = found;
    odb->commits->ends_read = 1;
    return 0;
}

/* Has another command changed the file since it was read here? What it wrote
   would be lost, and with it where its part of the history ends. */
static int
bgit_ends_moved (const char *path, const bgit_idset *found)
{
    bgit_idset now;
    memset (&now, 0, sizeof now);
    int moved = bgit_ends_read (path, &now) < 0 || now.n != found->n;
    for (size_t i = 0; !moved && i < now.n; i++) moved = bgit_idset_find (found, now.ids[i]) < 0;
    bgit_idset_release (&now);
    return moved;
}

int
bgit_odb_ends_write (bgit_odb *odb)
{
    const char *path = odb->shallow;
    bgit_lock lock;
    const bgit_idset *ends = bgit_odb_ends (odb);
    if (!path || !odb->commits || bgit_lock_acquire (&lock, path) < 0) return -1;
    if (bgit_ends_moved (path, &odb->commits->found)) {
        bgit_lock_rollback (&lock);
        fflush (stdout);
        fprintf (stderr, "fatal: shallow file has changed since we read it\n");
        return -1;
    }
    int rc = 0;
    for (size_t i = 0; !rc && i < ends->n; i++) {
        char line[42];
        bgit_sha_to_hex (ends->ids[i], line);
        line[40] = '\n';
        rc = bgit_lock_write (&lock, line, 41);
    }
    /* A list with nobody on it is no list: a whole history has none. */
    if (!rc && !ends->n && unlink (path) < 0 && errno != ENOENT) rc = -1;
    int why = errno;
    if (rc || !ends->n) bgit_lock_rollback (&lock);
    else if ((rc = bgit_lock_commit (&lock)) < 0) why = errno;
    if (rc) fprintf (stderr, "error: could not write '%s': %s\n", path, strerror (why));
    else {
        bgit_idset_release (&odb->commits->found);
        rc = bgit_ends_copy (&odb->commits->found, &odb->commits->ends);
    }
    return rc;
}

const bgit_commit_facts *
bgit_commit_get (bgit_odb *odb, const unsigned char sha[20])
{
    struct bgit_commit_table *table = bgit_commits_of (odb);
    if (!table) return NULL;
    if (table->n_slots) {
        size_t held = table->slots[bgit_commit_slot (table, sha)];
        if (held) return &table->held[held - 1];
    }
    char hex[41];
    enum bgit_type type;
    unsigned char *data = NULL;
    size_t len = 0;
    bgit_sha_to_hex (sha, hex);
    if (bgit_odb_read (odb, hex, &type, &data, &len) < 0) return NULL;
    bgit_commit_facts facts;
    memset (&facts, 0, sizeof facts);
    memcpy (facts.id, sha, 20);
    int bad = type != BGIT_COMMIT ||
              bgit_commit_read_facts ((const char *) data, len, &facts) < 0 ||
              bgit_commits_room (table) < 0;
    free (data);
    if (bad) {
        free (facts.parents);
        return NULL;
    }
    if (bgit_idset_find (&table->ends, sha) >= 0) facts.n_parents = 0;
    table->held[table->n] = facts;
    table->slots[bgit_commit_slot (table, sha)] = ++table->n;
    return &table->held[table->n - 1];
}

int
bgit_commit_parents (bgit_odb *odb, const char *sha, char parents[][41], int max)
{
    unsigned char raw[20];
    const bgit_commit_facts *facts =
        bgit_hex_to_sha (sha, raw) < 0 ? NULL : bgit_commit_get (odb, raw);
    if (!facts) return -1;
    if (facts->n_parents > BGIT_MAX_PARENTS) {
        /* A part of its parents would be a history with holes in it. */
        builtin_error ("commit %s has more than %d parents", sha, BGIT_MAX_PARENTS);
        return -1;
    }
    int n = facts->n_parents < max ? facts->n_parents : max;
    for (int i = 0; i < n; i++)
        bgit_sha_to_hex (facts->parents[i], parents[i]);
    return n;
}

int
bgit_commit_tree (bgit_odb *odb, const char *sha, char out[41])
{
    unsigned char raw[20];
    const bgit_commit_facts *facts =
        bgit_hex_to_sha (sha, raw) < 0 ? NULL : bgit_commit_get (odb, raw);
    if (!facts || !facts->has_tree) return -1;
    bgit_sha_to_hex (facts->tree, out);
    return 0;
}

/* The object a tag points at. */
static int
bgit_tag_target (bgit_odb *odb, const char *sha, char out[41],
                 enum bgit_type *target_type)
{
    enum bgit_type type;
    unsigned char *data = NULL;
    size_t len = 0;
    if (bgit_odb_read (odb, sha, &type, &data, &len) < 0) return -1;
    if (type != BGIT_TAG) { free (data); return -1; }
    int rc = -1;
    const char *p = (const char *) data;
    const char *end = p + len;
    char object[41] = "";
    char kind[32] = "";
    while (p < end) {
        const char *nl = memchr (p, '\n', (size_t) (end - p));
        size_t line = nl ? (size_t) (nl - p) : (size_t) (end - p);
        if (!line) break;
        if (line > 7 && !memcmp (p, "object ", 7) && line - 7 >= 40) {
            memcpy (object, p + 7, 40);
            object[40] = '\0';
        } else if (line > 5 && !memcmp (p, "type ", 5)) {
            size_t take = line - 5 < sizeof kind - 1 ? line - 5 : sizeof kind - 1;
            memcpy (kind, p + 5, take);
            kind[take] = '\0';
        }
        if (!nl) break;
        p = nl + 1;
    }
    free (data);
    if (object[0]) {
        memcpy (out, object, 41);
        if (target_type) {
            *target_type = !strcmp (kind, "commit") ? BGIT_COMMIT
                         : !strcmp (kind, "tree") ? BGIT_TREE
                         : !strcmp (kind, "blob") ? BGIT_BLOB
                         : !strcmp (kind, "tag") ? BGIT_TAG : BGIT_UNKNOWN;
        }
        rc = 0;
    }
    return rc;
}

int
bgit_object_type (bgit_odb *odb, const char *sha, enum bgit_type *type)
{
    unsigned char *data = NULL;
    size_t len = 0;
    if (bgit_odb_read (odb, sha, type, &data, &len) < 0) return -1;
    free (data);
    return 0;
}

int
bgit_peel_to_type (bgit_odb *odb, const char *sha, enum bgit_type want,
                   char out[41])
{
    char current[41];
    memcpy (current, sha, 41);
    for (int step = 0; step < 16; step++) {
        enum bgit_type type;
        if (bgit_object_type (odb, current, &type) < 0) return -1;
        if (want == BGIT_UNKNOWN) {
            /* ^{} peels a tag once, and leaves anything else alone. */
            if (type != BGIT_TAG) { memcpy (out, current, 41); return 0; }
            char target[41];
            if (bgit_tag_target (odb, current, target, NULL) < 0) return -1;
            memcpy (out, target, 41);
            return 0;
        }
        if (type == want) { memcpy (out, current, 41); return 0; }
        if (type == BGIT_TAG) {
            char target[41];
            if (bgit_tag_target (odb, current, target, NULL) < 0) return -1;
            memcpy (current, target, 41);
            continue;
        }
        if (type == BGIT_COMMIT && want == BGIT_TREE) {
            char tree[41];
            if (bgit_commit_tree (odb, current, tree) < 0) return -1;
            memcpy (out, tree, 41);
            return 0;
        }
        return -1;
    }
    return -1;
}

/* The base of an expression: an id, an abbreviation, or a ref, looked for
   under the prefixes git searches. */
static int
bgit_rev_base (const bgit_repo *repo, bgit_odb *odb, const char *name,
               char out[41], char **symref)
{
    if (!*name) return -1;
    if (symref) { free (*symref); *symref = NULL; }
    char full[41];
    if (bgit_ref_resolve (repo, name, full, symref) == 0) {
        memcpy (out, full, 41);
        if (symref && !*symref && strchr (name, '/')) *symref = strdup (name);
        return 0;
    }
    if (symref && *symref) { free (*symref); *symref = NULL; }
    /* FETCH_HEAD is a list rather than a ref — an id, what a merge should
       make of it, and where it came from, a line for each — and naming it
       means the first of them, which is what git reads too. */
    if (!strchr (name, '/') && repo->git_dir) {
        char path[4096];
        if (snprintf (path, sizeof path, "%s/%s", repo->git_dir, name) <
            (int) sizeof path) {
            FILE *file = bgit_fopen (path, "r");
            char line[4096];
            if (file) {
                int got = bgit_fgets (line, sizeof line, file) != NULL &&
                          strlen (line) > 40 &&
                          (line[40] == ' ' || line[40] == '\t');
                for (int i = 0; got && i < 40; i++)
                    if (!isxdigit ((unsigned char) line[i])) got = 0;
                fclose (file);
                if (got) {
                    memcpy (out, line, 40);
                    out[40] = '\0';
                    if (symref) *symref = strdup (name);
                    return 0;
                }
            }
        }
    }
    static const char *const prefixes[] = {
        "refs/", "refs/tags/", "refs/heads/", "refs/remotes/", "refs/remotes/", NULL
    };
    for (int i = 0; prefixes[i]; i++) {
        char candidate[4096], *target = NULL;
        /* A remote's own name is the branch its HEAD is on. */
        if (snprintf (candidate, sizeof candidate, "%s%s%s", prefixes[i], name,
                      i == 4 ? "/HEAD" : "") >= (int) sizeof candidate)
            continue;
        if (bgit_ref_resolve (repo, candidate, out, &target) == 0) {
            if (symref) *symref = target ? target : strdup (candidate);
            else free (target);
            return 0;
        }
        free (target);
    }
    if (bgit_all_hex (name) && strlen (name) >= 4 && strlen (name) <= 40) {
        int was_quiet = odb->quiet;
        odb->quiet = 1;
        int rc = bgit_odb_resolve (odb, name, out);
        odb->quiet = was_quiet;
        if (rc == 0) return 0;
    }
    return -1;
}

/* The value a ref had N changes ago, from its reflog. */
static int
bgit_rev_reflog (const bgit_repo *repo, const char *refname, long n,
                 char out[41])
{
    char **lines = NULL;
    size_t count = 0;
    int none = bgit_reflog_lines (repo, refname, &lines, &count);
    if (none > 0) {
        /* no log of its own: that of the ref it stands for */
        char *on = NULL;
        if (bgit_symref_read (repo, refname, &on) == 0 && on)
            none = bgit_reflog_lines (repo, on, &lines, &count);
        free (on);
    }
    if (none || !count) return -1;
    int rc = -1;
    /* Entries are oldest first: "<old> <new> <ident>\t<message>". @{0} is
       what the ref holds now, @{n} what it held n changes ago. */
    if (n == 0) {
        if (strlen (lines[count - 1]) >= 81) {
            memcpy (out, lines[count - 1] + 41, 40);
            out[40] = '\0';
            rc = 0;
        }
    } else if ((size_t) n <= count) {
        const char *line = lines[count - (size_t) n];
        /* Before the first entry there was nothing. */
        if (strlen (line) >= 40 && strspn (line, "0") < 40) {
            memcpy (out, line, 40);
            out[40] = '\0';
            rc = 0;
        }
    }
    for (size_t i = 0; i < count; i++) free (lines[i]);
    free (lines);
    return rc;
}

int
bgit_rev_parse (const bgit_repo *repo, bgit_odb *odb, const char *spec,
                char out[41], char **symref)
{
    if (symref) *symref = NULL;
    if (!spec || !*spec) return -1;

    /* `<rev>:<path>` names what a path held in that revision. A leading
       colon would name the index instead, which is not read here. */
    const char *colon = strchr (spec, ':');
    if (colon == spec) return -1;
    if (colon) {
        char rev[4096];
        size_t len = (size_t) (colon - spec);
        if (len >= sizeof rev) return -1;
        memcpy (rev, spec, len);
        rev[len] = '\0';
        char id[41], tree[41];
        if (bgit_rev_parse (repo, odb, rev, id, NULL) < 0 ||
            bgit_peel_to_type (odb, id, BGIT_TREE, tree) < 0)
            return -1;
        if (!colon[1]) { memcpy (out, tree, 41); return 0; }
        return bgit_tree_find (odb, tree, colon + 1, out, NULL);
    }

    /* Split the base from its suffixes. Ref names cannot hold ^ or ~, and a
       @{ only starts a suffix, so the first of those ends the base. */
    size_t base_len = strlen (spec);
    for (size_t i = 0; spec[i]; i++) {
        if (spec[i] == '^' || spec[i] == '~' ||
            (spec[i] == '@' && spec[i + 1] == '{')) {
            base_len = i;
            break;
        }
    }
    if (!base_len) return -1;
    char base[4096];
    if (base_len >= sizeof base) return -1;
    memcpy (base, spec, base_len);
    base[base_len] = '\0';

    char current[41];
    char *base_ref = NULL;
    if (bgit_rev_base (repo, odb, base, current, &base_ref) < 0) {
        free (base_ref);
        return -1;
    }

    const char *p = spec + base_len;
    while (*p) {
        if (*p == '@' && p[1] == '{') {
            const char *close = strchr (p, '}');
            if (!close || !base_ref) { free (base_ref); return -1; }
            char inside[64];
            size_t len = (size_t) (close - p - 2);
            if (len >= sizeof inside) { free (base_ref); return -1; }
            memcpy (inside, p + 2, len);
            inside[len] = '\0';
            char *end = NULL;
            long n = strtol (inside, &end, 10);
            if (!end || *end || n < 0) { free (base_ref); return -1; }
            /* HEAD has a log of its own, which also knows of the moves from
               one branch to another. */
            const char *log = strcmp (base, "HEAD") ? base_ref : "HEAD";
            if (bgit_rev_reflog (repo, log, n, current) < 0) {
                free (base_ref);
                return -1;
            }
            p = close + 1;
            continue;
        }
        if (*p == '~') {
            p++;
            long n = 1;
            if (isdigit ((unsigned char) *p)) {
                char *end = NULL;
                n = strtol (p, &end, 10);
                p = end;
            }
            for (long step = 0; step < n; step++) {
                char peeled[41];
                if (bgit_peel_to_type (odb, current, BGIT_COMMIT, peeled) < 0) {
                    free (base_ref); return -1;
                }
                char parents[BGIT_MAX_PARENTS][41];
                int count = bgit_commit_parents (odb, peeled, parents,
                                                 BGIT_MAX_PARENTS);
                if (count < 1) { free (base_ref); return -1; }
                memcpy (current, parents[0], 41);
            }
            continue;
        }
        if (*p == '^') {
            p++;
            if (*p == '{') {
                const char *close = strchr (p, '}');
                if (!close) { free (base_ref); return -1; }
                char inside[32];
                size_t len = (size_t) (close - p - 1);
                if (len >= sizeof inside) { free (base_ref); return -1; }
                memcpy (inside, p + 1, len);
                inside[len] = '\0';
                enum bgit_type want = BGIT_UNKNOWN;
                if (!*inside) want = BGIT_UNKNOWN;                 /* ^{} */
                else if (!strcmp (inside, "commit")) want = BGIT_COMMIT;
                else if (!strcmp (inside, "tree")) want = BGIT_TREE;
                else if (!strcmp (inside, "blob")) want = BGIT_BLOB;
                else if (!strcmp (inside, "tag")) want = BGIT_TAG;
                else { free (base_ref); return -1; }
                char peeled[41];
                if (bgit_peel_to_type (odb, current, want, peeled) < 0) {
                    free (base_ref); return -1;
                }
                memcpy (current, peeled, 41);
                p = close + 1;
                continue;
            }
            long n = 1;
            if (isdigit ((unsigned char) *p)) {
                char *end = NULL;
                n = strtol (p, &end, 10);
                p = end;
            }
            char peeled[41];
            if (bgit_peel_to_type (odb, current, BGIT_COMMIT, peeled) < 0) {
                free (base_ref); return -1;
            }
            if (n == 0) {   /* ^0 is the commit itself */
                memcpy (current, peeled, 41);
                continue;
            }
            char parents[BGIT_MAX_PARENTS][41];
            int count = bgit_commit_parents (odb, peeled, parents,
                                             BGIT_MAX_PARENTS);
            if (count < n) { free (base_ref); return -1; }
            memcpy (current, parents[n - 1], 41);
            continue;
        }
        free (base_ref);
        return -1;
    }
    memcpy (out, current, 41);
    if (symref) *symref = base_ref;
    else free (base_ref);
    return 0;
}
