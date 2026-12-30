/* SPDX-License-Identifier: MIT */
/* git-blame-ignore.h — the lines of a commit that blame looks past.

   Such a commit did not write its lines, it changed others. Which ones is told
   by how much two lines are alike: how many pairs of neighbouring characters
   they share. The surest pair of lines is settled first; the lines before it
   can then only be from before the other, those behind it from behind.

   Included by git-blame.h. */

#ifndef BASH_OS_GIT_BLAME_IGNORE_H
#define BASH_OS_GIT_BLAME_IGNORE_H

/* What a line was before the commit: line LINE THERE, or a line of its own. */
struct git_blame_like { int there; long line; };

#define GIT_BLAME_REACH 10              /* so far from its place a line is looked for */
#define GIT_BLAME_ENOUGH 10             /* pairs that make a line anywhere the same */

static int
git_blame_pair_order (const void *a, const void *b)
{
    return (int) ((const struct git_blame_pair *) a)->pair -
           (int) ((const struct git_blame_pair *) b)->pair;
}

/* Letters of both kinds are one, and so is all white space; its pairs do not
   count. The end of the line is white space. */
static void
git_blame_print_line (struct git_blame_print *print, const char *line, size_t len)
{
    unsigned char before = 0;
    size_t n = 0;
    print->v = xmalloc ((len + 1) * sizeof *print->v);
    for (size_t i = 0; i <= len; i++) {
        unsigned char c = i < len ? (unsigned char) line[i] : 0;
        if (c == ' ' || (c >= '\t' && c <= '\r')) c = 0;
        else if (c >= 'A' && c <= 'Z') c |= 32;
        if (before || c) {
            print->v[n].pair = (unsigned short) (before << 8 | c);
            print->v[n++].count = 1;
        }
        before = c;
    }
    qsort (print->v, n, sizeof *print->v, git_blame_pair_order);
    print->n = 0;
    for (size_t i = 0; i < n; i++)
        if (print->n && print->v[print->n - 1].pair == print->v[i].pair) print->v[print->n - 1].count++;
        else print->v[print->n++] = print->v[i];
}

static struct git_blame_print *
git_blame_prints (struct git_blame_origin *one)
{
    if (!one->prints) {
        one->prints = xmalloc ((one->file.n + 1) * sizeof *one->prints);
        for (size_t i = 0; i < one->file.n; i++)
            git_blame_print_line (&one->prints[i], one->file.lines[i], one->file.lengths[i]);
        one->n_prints = one->file.n;
    }
    return one->prints;
}

static void
git_blame_prints_drop (struct git_blame_origin *one)
{
    for (size_t i = 0; one->prints && i < one->n_prints; i++) free (one->prints[i].v);
    free (one->prints);
    one->prints = NULL;
}

/* How many pairs both have; with TAKE they are taken out of A. */
static int
git_blame_shared (struct git_blame_print *a, const struct git_blame_print *b, int take)
{
    int shared = 0;
    for (size_t i = 0, k = 0; i < a->n && k < b->n; ) {
        if (a->v[i].pair < b->v[k].pair) i++;
        else if (a->v[i].pair > b->v[k].pair) k++;
        else {
            int both = a->v[i].count < b->v[k].count ? a->v[i].count : b->v[k].count;
            shared += both;
            if (take) a->v[i].count -= both;
            i++;
            k++;
        }
    }
    return shared;
}

/* N_OLD lines that became N_NEW. All lines are numbered from the first of them. */
struct git_blame_match {
    struct git_blame_print *old, *new;
    long n_old, n_new, reach;           /* how far to look among the old ones */
    long reach_new;                     /* and which new ones that concerns */
    int *alike;                         /* by new line and way from its place, or -1 */
    struct git_blame_choice { int sure; long best, second; } *choice;
};
enum { GIT_BLAME_UNASKED = -1, GIT_BLAME_NOTHING = -2 };

/* Where among the old lines the new line I would be. */
static long
git_blame_place (const struct git_blame_match *m, long i)
{
    return (i * 2 + 1) * m->n_old / (m->n_new * 2);
}

/* The two old lines from A0 up to A1 that new line I is most like, and how
   sure that is. */
static void
git_blame_choose (struct git_blame_match *m, long a0, long a1, long i)
{
    struct git_blame_choice *choice = &m->choice[i];
    long place = git_blame_place (m, i), from = place - m->reach, to = place + m->reach + 1;
    int best = 0, second = 0;
    if (choice->sure != GIT_BLAME_UNASKED) return;
    if (from < a0) from = a0;
    if (to > a1) to = a1;
    choice->best = choice->second = a0;
    for (long a = from; a < to; a++) {
        int *alike = &m->alike[i * (2 * m->reach + 1) + a - place + m->reach];
        if (*alike < 0) {
            long away = a < place ? place - a : a - place;
            /* Of two that are as good the nearer one. */
            *alike = git_blame_shared (&m->old[a], &m->new[i], 0) * (int) (1000 - away);
        }
        if (*alike > best) {
            second = best;
            choice->second = choice->best;
            best = *alike;
            choice->best = a;
        } else if (*alike > second) {
            second = *alike;
            choice->second = a;
        }
    }
    choice->sure = best ? best * 2 - second : GIT_BLAME_NOTHING;
    if (!best) choice->best = -1;
}

/* Old lines A0 to A1 and new ones B0 to B1. */
static void
git_blame_settle (struct git_blame_match *m, long a0, long a1, long b0, long b1)
{
    while (b0 < b1) {
        long sure = -1;
        int most = -1;
        for (long i = b0; i < b1; i++) {
            git_blame_choose (m, a0, a1, i);
            if (m->choice[i].sure > most) { most = m->choice[i].sure; sure = i; }
        }
        if (sure < 0) return;
        long a = m->choice[sure].best;
        /* What the two share no other line can have from there. */
        git_blame_shared (&m->old[a], &m->new[sure], 1);
        long from = sure - m->reach_new, to = sure + m->reach_new + 1;
        if (from < b0) from = b0;
        if (to > b1) to = b1;
        for (long i = from; i < to; i++) {
            long away = a - git_blame_place (m, i);
            if (away >= -m->reach && away <= m->reach)
                m->alike[i * (2 * m->reach + 1) + away + m->reach] = -1;
            struct git_blame_choice *choice = &m->choice[i];
            if (i == sure || choice->sure < 0) continue;
            if (i < sure ? choice->best >= a || choice->second >= a
                         : choice->best <= a || choice->second <= a) {
                choice->sure = GIT_BLAME_UNASKED;
                choice->best = -1;
            }
        }
        git_blame_settle (m, a0, a + 1, b0, sure);
        a0 = a;
        b0 = sure + 1;
    }
}

/* For the N_NEW lines of ONE from START on, which take the place of the N_OLD
   ones from WAS on in BEFORE. */
static struct git_blame_like *
git_blame_alike (struct git_blame_origin *before, long was, long n_old,
                 struct git_blame_origin *one, long start, long n_new)
{
    struct git_blame_like *like = xmalloc ((size_t) (n_new + 1) * sizeof *like);
    struct git_blame_match m;
    memset (&m, 0, sizeof m);
    struct git_blame_print *old = git_blame_prints (before), *new = git_blame_prints (one);
    m.old = old + was;
    m.new = new + start;
    m.n_old = n_old;
    m.n_new = n_new;
    if (n_old > 0 && n_new > 0) {
        m.reach = GIT_BLAME_REACH < n_old ? GIT_BLAME_REACH : n_old - 1;
        m.reach_new = ((2 * m.reach + 1) * n_new - 1) / n_old;
        if (m.reach_new >= n_new) m.reach_new = n_new - 1;
        size_t n = (size_t) n_new * (size_t) (2 * m.reach + 1);
        m.alike = xmalloc (n * sizeof *m.alike);
        for (size_t i = 0; i < n; i++) m.alike[i] = -1;
        m.choice = xmalloc ((size_t) n_new * sizeof *m.choice);
        for (long i = 0; i < n_new; i++)
            m.choice[i] = (struct git_blame_choice) { GIT_BLAME_UNASKED, -1, -1 };
        git_blame_settle (&m, 0, n_old, 0, n_new);
    }
    for (long i = 0; i < n_new; i++) {
        long at = m.choice && m.choice[i].best >= 0 ? was + m.choice[i].best : -1;
        int most = GIT_BLAME_ENOUGH;
        /* Or else any line of the file. */
        if (at < 0)
            for (long a = 0; a < (long) before->file.n; a++) {
                int alike = git_blame_shared (&old[a], &new[start + i], 0);
                if (alike < most) continue;
                if (alike == most && at >= 0 && labs (at - (start + i)) < labs (a - (start + i)))
                    continue;
                most = alike;
                at = a;
            }
        like[i].there = at >= 0;
        like[i].line = at >= 0 ? at : start + i;
    }
    free (m.alike);
    free (m.choice);
    return like;
}

#endif /* BASH_OS_GIT_BLAME_IGNORE_H */
