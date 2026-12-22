/* SPDX-License-Identifier: MIT */
/* Is a certificate of a chain on a revocation list? RFC 5280, section 6.3, for
   openssl verify: which list speaks for a certificate, lists of other issuers,
   lists for some reasons only, and lists of changes. */
#ifndef OPENSSL_REVOKED_H
#define OPENSSL_REVOKED_H

/* What the extensions of a list say. */
struct oy_facts {
    int bad, critical;                  /* a wrong extension; a critical one that is not known */
    int has_scope, has_point, users, authorities, attributes, indirect, fresh, some;
    unsigned reasons;                   /* those that the list knows */
    struct ok_der point, authority, scope, number, base;
    int has_authority, has_number, has_base;
    struct ox_authority issuer;
};

enum { OY_ALL_REASONS = 0x807f };

/* How well a list fits, from the most to the least important. */
enum { OY_KNOWN = 0x100, OY_SCOPE = 0x80, OY_TIME = 0x40, OY_NAME = 0x20, OY_USABLE = 0x1e0, OY_DIRECT = 0x18, OY_SAME_PATH = 0x08,
       OY_ISSUER = 0x04, OY_CHANGES_TIME = 0x02 };

struct oy_choice {
    const struct ol_crl *list, *changes;
    struct oy_facts facts;
    int score;
    unsigned reasons;
    const struct ox_cert *issuer;
};

static unsigned
oy_reason_bits (struct ok_der bits)
{
    return ox_good_bits (bits) ? (bits.n > 1 ? bits.p[1] : 0) | (bits.n > 2 ? bits.p[2] << 8 : 0) : 0;
}

/* The number of critical extensions of an entry that are not known. */
static int
oy_entry_critical (const struct ol_revoked *e)
{
    for (int i = 0; i < e->n_ext; i++)
        if (e->ext[i].critical && strcmp (e->ext[i].number, "2.5.29.29"))
            return 1;
    return 0;
}

static void
oy_look (const struct ol_crl *c, struct oy_facts *f)
{
    memset (f, 0, sizeof *f);
    f->reasons = OY_ALL_REASONS;
    for (int i = 0; i < c->n_ext; i++) {
        const struct ox_ext *e = &c->ext[i];
        struct ok_der in = e->value, body, x;
        if (!strcmp (e->number, "2.5.29.28")) {
            f->has_scope = 1;
            f->scope = e->value;
            int only = 0;
            if (ok_take (&in, OK_SEQUENCE, &body) < 0 || in.n) {
                f->bad = 1;
                continue;
            }
            while (body.n) {
                int tag = ok_next (&body, &x, NULL);
                int yes = x.n == 1 && x.p[0];
                if (tag == 0xa0) {
                    f->has_point = 1;
                    f->point = x;
                } else if (tag == 0x81)
                    only += f->users = yes;
                else if (tag == 0x82)
                    only += f->authorities = yes;
                else if (tag == 0x83) {
                    f->some = 1;
                    f->reasons = oy_reason_bits (x) & OY_ALL_REASONS;
                } else if (tag == 0x84)
                    f->indirect = yes;
                else if (tag == 0x85)
                    only += f->attributes = yes;
                else {
                    f->bad = 1;
                    break;
                }
            }
            f->bad |= only > 1 || !(f->has_point || f->some || f->indirect || only) || ox_do_scope (e->value, 0, 0) < 0;
        } else if (!strcmp (e->number, "2.5.29.35")) {
            f->has_authority = 1;
            f->authority = e->value;
            if (ox_authority (in, &f->issuer) < 0)
                f->bad = 1;
        } else if (!strcmp (e->number, "2.5.29.20")) {
            f->has_number = !ok_take (&in, OK_INTEGER, &f->number) && ox_good_integer (f->number);
            f->bad |= !f->has_number;
        } else if (!strcmp (e->number, "2.5.29.27")) {
            f->has_base = !ok_take (&in, OK_INTEGER, &f->base) && ox_good_integer (f->base);
            f->bad |= !f->has_base;
        } else {
            f->fresh |= !strcmp (e->number, "2.5.29.46");
            f->critical |= e->critical;
        }
    }
    f->bad |= f->has_base && !f->has_number;
    for (int i = 0; i < c->n_revoked && !f->critical; i++)
        f->critical = oy_entry_critical (&c->revoked[i]);
}

static int
oy_same (struct ok_der a, struct ok_der b)
{
    return a.n == b.n && (!a.n || !memcmp (a.p, b.p, a.n));
}

/* Compare numbers that are not negative. */
static int
oy_compare (struct ok_der a, struct ok_der b)
{
    return a.n != b.n ? (a.n > b.n) - (a.n < b.n) : a.n ? memcmp (a.p, b.p, a.n) : 0;
}

/* Do two DistributionPointNames have a name in common? The issuers are for
   names that are only the end of one. */
static int
oy_same_point (struct ok_der a, struct ok_der a_issuer, struct ok_der b, struct ok_der b_issuer)
{
    struct ok_buf whole[2] = { { 0 }, { 0 } };
    struct ok_der lists[2] = { { NULL, 0 }, { NULL, 0 } }, in[2] = { a, b }, issuers[2] = { a_issuer, b_issuer }, body;
    int is_end[2], found = 0;
    for (int i = 0; i < 2; i++) {
        int tag = ok_next (&in[i], &body, NULL);
        is_end[i] = tag == 0xa1;
        if (tag == 0xa0)
            lists[i] = body;
        else if (tag == 0xa1) {
            ok_put (&whole[i], issuers[i].p, issuers[i].n);
            ok_put_tlv (&whole[i], OA_SET, body.p, body.n);
        } else
            goto out;
    }
    if (is_end[0] && is_end[1])
        found = ox_same_name ((struct ok_der) { whole[0].p, whole[0].n }, (struct ok_der) { whole[1].p, whole[1].n });
    else if (is_end[0] || is_end[1]) {
        struct ok_der list = lists[is_end[0]], name, seq;
        const struct ok_buf *end = &whole[is_end[1]];
        while (list.n && !found)
            if (ok_next (&list, &name, NULL) == 0xa4 && !ok_take (&name, OK_SEQUENCE, &seq))
                found = ox_same_name (seq, (struct ok_der) { end->p, end->n });
    } else
        for (struct ok_der x = lists[0]; x.n && !found;) {
            struct ok_der one, other, seq[2];
            int tag = ok_next (&x, &one, NULL);
            for (struct ok_der y = lists[1]; y.n && !found;)
                if (ok_next (&y, &other, NULL) == tag) {
                    struct ok_der p = one, q = other;
                    found = tag == 0xa4 ? !ok_take (&p, OK_SEQUENCE, &seq[0]) && !ok_take (&q, OK_SEQUENCE, &seq[1]) && ox_same_name (seq[0], seq[1])
                        : oy_same (one, other);
                }
        }
out:
    ok_free (&whole[0]);
    ok_free (&whole[1]);
    return found;
}

/* Is the certificate one that the list speaks for? REASONS gets the ones that
   it covers for it. */
static int
oy_in_scope (const struct ox_cert *c, const struct ov_facts *of_c, const struct ol_crl *list, const struct oy_facts *f, int named,
             unsigned *reasons)
{
    if (f->attributes || (of_c->has_basic && of_c->ca ? f->users : f->authorities))
        return 0;
    *reasons = f->reasons;
    const struct ox_ext *e = ox_find_ext (c, "2.5.29.31");
    struct ok_der in, points = { NULL, 0 };
    if (e) {
        in = e->value;
        if (ok_take (&in, OK_SEQUENCE, &points) < 0)
            points.n = 0;
    }
    while (points.n) {
        struct ok_der one, x, name = { NULL, 0 }, issuers = { NULL, 0 }, seq;
        unsigned some = OY_ALL_REASONS;
        if (ok_take (&points, OK_SEQUENCE, &one) < 0)
            break;
        while (one.n) {
            int tag = ok_next (&one, &x, NULL);
            if (tag == 0xa0)
                name = x;
            else if (tag == 0x81)
                some = oy_reason_bits (x) & OY_ALL_REASONS;
            else if (tag == 0xa2)
                issuers = x;
            else
                break;
        }
        int fits = !issuers.p ? named : 0;
        while (issuers.n && !fits)
            if (ok_next (&issuers, &x, NULL) == 0xa4 && !ok_take (&x, OK_SEQUENCE, &seq))
                fits = ox_same_name (seq, list->issuer);
        if (fits && (!f->has_point || !name.p || oy_same_point (name, c->issuer, f->point, list->issuer))) {
            *reasons &= some;
            return 1;
        }
    }
    return !f->has_point && named;
}

/* 0 when a list is good for now, else what is wrong with its times. */
static int
oy_time_error (const struct ol_crl *c, const struct ov_rules *r)
{
    return r->no_time ? 0 : ov_seconds (&c->last) > r->now ? 11 : c->has_next && ov_seconds (&c->next) <= r->now ? 12 : 0;
}

/* Could X have signed the list? */
static int
oy_signer_fits (const struct oy_facts *f, const struct ox_cert *x)
{
    struct ov_facts of_x;
    struct ov_facts of_list = { .authority = f->issuer };
    struct ox_cert plain = *x;
    ov_look (x, &of_x);
    plain.has_key = 0;                  /* the kind of key does not count */
    return ov_authority_fits (x, &of_list, &plain, &of_x);
}

/* Who signed the list: the issuer in the chain, one above it, or, with
   -extended_crl, another certificate. Returns that part of the score. */
static int
oy_find_signer (const struct ov_chain *chain, int at, const struct ox_list *between, const struct ov_rules *r, const struct ol_crl *list,
                const struct oy_facts *f, int named, const struct ox_cert **signer)
{
    int next = at + 1 < chain->n ? at + 1 : at;
    if (named && oy_signer_fits (f, chain->c[next])) {
        *signer = chain->c[next];
        return OY_ISSUER | OY_DIRECT;
    }
    for (next++; next < chain->n; next++)
        if (ox_same_name (chain->c[next]->subject, list->issuer) && oy_signer_fits (f, chain->c[next])) {
            *signer = chain->c[next];
            return OY_ISSUER | OY_SAME_PATH;
        }
    for (int i = 0; r->crl_extended && between && i < between->n; i++)
        if (ox_same_name (between->c[i].subject, list->issuer) && oy_signer_fits (f, &between->c[i])) {
            *signer = &between->c[i];
            return OY_ISSUER;
        }
    return 0;
}

static int
oy_score (const struct ov_chain *chain, int at, const struct ox_list *between, const struct ov_rules *r, const struct ol_crl *list,
          const struct oy_facts *f, unsigned before, unsigned *reasons, const struct ox_cert **signer)
{
    int score = 0;
    if (f->bad)
        return 0;
    if (!r->crl_extended ? f->some || f->indirect : f->some && !(f->reasons & ~before))
        return 0;
    if (f->has_base)
        return 0;
    int named = ox_same_name (chain->c[at]->issuer, list->issuer);
    if (named)
        score |= OY_NAME;
    else if (!f->indirect)
        return 0;
    if (!f->critical)
        score |= OY_KNOWN;
    if (!oy_time_error (list, r))
        score |= OY_TIME;
    int from = oy_find_signer (chain, at, between, r, list, f, named, signer);
    if (!from)
        return 0;
    score |= from;
    if (oy_in_scope (chain->c[at], &chain->f[at], list, f, named, reasons)) {
        if (!(*reasons & ~before))
            return 0;
        *reasons |= before;
        score |= OY_SCOPE;
    } else
        *reasons = before;
    return score;
}

/* Does CHANGES tell what is new since LIST? */
static int
oy_changes_fit (const struct ol_crl *changes, const struct oy_facts *n, const struct ol_crl *list, const struct oy_facts *f)
{
    return n->has_base && f->has_number && ox_same_name (changes->issuer, list->issuer) && n->has_authority == f->has_authority &&
           oy_same (n->authority, f->authority) && n->has_scope == f->has_scope && oy_same (n->scope, f->scope) &&
           oy_compare (n->base, f->number) <= 0 && oy_compare (n->number, f->number) > 0;
}

/* Take a list from L if it is better than the choice so far. */
static void
oy_choose (const struct ov_chain *chain, int at, const struct ox_list *between, const struct ov_rules *r, const struct ol_list *l,
           unsigned before, struct oy_choice *best)
{
    int found = 0;
    for (int i = 0; i < l->n; i++) {
        struct oy_facts f;
        unsigned reasons = before;
        const struct ox_cert *signer = NULL;
        oy_look (&l->c[i], &f);
        int score = oy_score (chain, at, between, r, &l->c[i], &f, before, &reasons, &signer);
        if (!score || score < best->score ||
            (score == best->score && best->list && ov_seconds (&l->c[i].last) <= ov_seconds (&best->list->last)))
            continue;
        *best = (struct oy_choice) { &l->c[i], NULL, f, score, reasons, signer };
        found = 1;
    }
    if (!found || !r->crl_changes || !(best->facts.fresh || ox_find_ext (chain->c[at], "2.5.29.46")))
        return;
    for (int i = 0; i < l->n; i++) {
        struct oy_facts f;
        oy_look (&l->c[i], &f);
        if (!oy_changes_fit (&l->c[i], &f, best->list, &best->facts))
            continue;
        best->changes = &l->c[i];
        if (!oy_time_error (&l->c[i], r)) {
            best->score |= OY_CHANGES_TIME;
            return;
        }
    }
}

static int ov_verify (struct ov_chain *chain, struct ox_cert *c, struct ov_store *s, const struct ox_list *between, const struct ov_rules *r);

/* A signer outside the chain has to have a chain to the same top. */
static int
oy_signer_trusted (const struct ov_chain *chain, const struct ox_cert *signer, struct ov_store *s, const struct ox_list *between,
                   const struct ov_rules *r)
{
    struct ov_rules inner = *r;
    struct ov_chain *other = xmalloc (sizeof *other);
    if (r->inside) {
        free (other);
        return 0;
    }
    inner.inside = 1;
    inner.crl = r->crl_all;
    memset (other, 0, sizeof *other);
    other->found.c = xmalloc ((OV_MOST + 4) * sizeof *other->found.c);
    ov_verify (other, (struct ox_cert *) signer, s, between, &inner);
    int good = !other->stopped &&
               oy_same ((struct ok_der) { other->c[other->n - 1]->der.p, other->c[other->n - 1]->der.n },
                        (struct ok_der) { chain->c[chain->n - 1]->der.p, chain->c[chain->n - 1]->der.n });
    ox_list_free (&other->found);
    free (other);
    return good;
}

/* Check the list itself. Returns 0 to stop. */
static int
oy_check_list (struct ov_chain *chain, int at, struct ov_store *s, const struct ox_list *between, const struct ov_rules *r,
               const struct ol_crl *list, const struct oy_facts *f, const struct oy_choice *best)
{
    const struct ox_cert *signer = best->issuer;
    struct ov_facts of_signer;
    int error;
    if (!signer && !ov_error (chain, r, at, 33))
        return 0;
    if (!signer)
        return 1;
    ov_look (signer, &of_signer);
    if (!f->has_base) {
        if (of_signer.has_usage && !(of_signer.usage & OV_USE_CRL) && !ov_error (chain, r, at, 35))
            return 0;
        if (!(best->score & OY_SCOPE) && !ov_error (chain, r, at, 44))
            return 0;
        if (!(best->score & OY_SAME_PATH) && !oy_signer_trusted (chain, signer, s, between, r) && !ov_error (chain, r, at, 54))
            return 0;
        if (f->bad && !ov_error (chain, r, at, 41))
            return 0;
    }
    /* An old list of changes is used without a word, as OpenSSL does. */
    if (!(best->score & OY_TIME) && (error = oy_time_error (list, r)) && !ov_error (chain, r, at, error))
        return 0;
    if (!signer->has_key)
        return ov_error (chain, r, at, 6);
    struct ox_cert held = { .algorithm = list->algorithm, .tbs = list->tbs, .signature = list->signature };
    return ov_signed_by (&held, (struct ok_key *) &signer->key) || ov_error (chain, r, at, 8);
}

/* Look the certificate up. Returns 0 to stop, 2 when it was taken off again. */
static int
oy_look_up (struct ov_chain *chain, int at, const struct ov_rules *r, const struct ol_crl *list, const struct oy_facts *f)
{
    const struct ox_cert *c = chain->c[at];
    struct ok_der issuer = list->issuer;
    if (!r->ignore_critical && f->critical && !ov_error (chain, r, at, 36))
        return 0;
    for (int i = 0; i < list->n_revoked; i++) {
        const struct ol_revoked *e = &list->revoked[i];
        int reason = -1;
        for (int j = 0; j < e->n_ext; j++) {
            struct ok_der in = e->ext[j].value, body, x, seq;
            if (!strcmp (e->ext[j].number, "2.5.29.29") && f->indirect && !ok_take (&in, OK_SEQUENCE, &body)) {
                while (body.n)
                    if (ok_next (&body, &x, NULL) == 0xa4 && !ok_take (&x, OK_SEQUENCE, &seq)) {
                        issuer = seq;   /* also for the entries that follow */
                        break;
                    }
            } else if (!strcmp (e->ext[j].number, "2.5.29.21") && !ok_take (&in, OA_ENUMERATED, &body) && body.n == 1)
                reason = body.p[0];
        }
        if (oy_same (e->serial, c->serial) && ox_same_name (issuer, c->issuer))
            return reason == 8 ? 2 : ov_error (chain, r, at, 23);
    }
    return 1;
}

/* The lists of the store for the certificate: from its files, and from the
   folders by the hash of the name. */
static void
oy_fetch (struct ov_store *s, struct ok_der issuer, struct ol_list *l)
{
    char path[4200];
    for (int i = 0; i < s->n_files; i++) {
        FILE *f = fopen (s->files[i], "rb");
        if (f) {
            ol_read (f, OF_PEM, INT_MAX, l);
            fclose (f);
        }
    }
    unsigned long hash = ox_name_hash (issuer, issuer, 0);
    for (int i = 0; i < s->n_folders; i++)
        for (int n = 0; n < 100; n++) {
            snprintf (path, sizeof path, "%s/%08lx.r%d", s->folders[i], hash, n);
            FILE *f = fopen (path, "rb");
            if (!f)
                break;
            ol_read (f, OF_PEM, INT_MAX, l);
            fclose (f);
        }
}

/* With -crl_download OpenSSL would now fetch a list. This does not, so the
   check fails, and the reason is told. */
static void
oy_no_download (const struct ox_cert *c)
{
    const struct ox_ext *e = ox_find_ext (c, "2.5.29.31");
    struct ok_der in, points, one, name, list, x;
    if (!e)
        return;
    in = e->value;
    if (ok_take (&in, OK_SEQUENCE, &points) < 0)
        return;
    while (points.n && !ok_take (&points, OK_SEQUENCE, &one))
        if (one.n && one.p[0] == 0xa0 && !ok_take (&one, 0xa0, &name) && ok_next (&name, &list, NULL) == 0xa0)
            while (list.n)
                if (ok_next (&list, &x, NULL) == 0x86 && x.n > 7 && !strncasecmp ((const char *) x.p, "http", 4)) {
                    fprintf (stderr, "%s: revocation lists are not downloaded: ", os_prog);
                    for (size_t i = 0; i < x.n; i++)
                        fputc (x.p[i] > 32 && x.p[i] < 127 ? x.p[i] : '?', stderr);
                    fputc ('\n', stderr);
                }
}

/* Check one certificate of the chain. Returns 0 to stop. */
static int
oy_check_one (struct ov_chain *chain, int at, struct ov_store *s, const struct ox_list *between, const struct ov_rules *r)
{
    unsigned reasons = 0;
    int go_on = 1;
    struct ol_list stored = { 0 };
    oy_fetch (s, chain->c[at]->issuer, &stored);
    while (go_on && reasons != OY_ALL_REASONS) {
        struct oy_choice best = { 0 };
        unsigned before = reasons;
        int off = 1;
        if (r->crls)
            oy_choose (chain, at, between, r, r->crls, reasons, &best);
        if (best.score < OY_USABLE)
            oy_choose (chain, at, between, r, &stored, reasons, &best);
        if (!best.list) {
            if (r->crl_download)
                oy_no_download (chain->c[at]);
            go_on = ov_error (chain, r, at, 3);
            break;
        }
        go_on = oy_check_list (chain, at, s, between, r, best.list, &best.facts, &best);
        if (go_on && best.changes) {
            struct oy_facts f;
            oy_look (best.changes, &f);
            go_on = oy_check_list (chain, at, s, between, r, best.changes, &f, &best) &&
                    (off = oy_look_up (chain, at, r, best.changes, &f)) != 0;
        }
        if (go_on && off != 2)
            go_on = oy_look_up (chain, at, r, best.list, &best.facts) != 0;
        reasons = best.reasons;
        if (go_on && reasons == before) {
            go_on = ov_error (chain, r, at, 3);
            break;
        }
    }
    ol_list_free (&stored);
    return go_on;
}

/* Returns 0 to stop. */
static int
oy_check (struct ov_chain *chain, struct ov_store *s, const struct ox_list *between, const struct ov_rules *r)
{
    int n = r->crl_all ? chain->n : r->inside ? 0 : 1;
    for (int i = 0; r->crl && i < n; i++)
        /* Nobody but the owner could take a certificate at the top back. */
        if (!(i == chain->n - 1 && ov_self_signed (chain->c[i], &chain->f[i])) && !oy_check_one (chain, i, s, between, r))
            return 0;
    return 1;
}

#endif
