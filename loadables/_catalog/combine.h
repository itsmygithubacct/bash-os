/* SPDX-License-Identifier: MIT */
static int
equal_strings (Strings a, Strings b)
{
    if (a.n!=b.n) return 0;
    for (int i=0;i<a.n;i++) if (!EQ (a.v[i],b.v[i])) return 0;
    return 1;
}

static const char *separator (Message *m) { return fmt ("#-#-#-#-#  %s  #-#-#-#-#",m->label); }

static Strings
combine_notes (Message *a, Message *b, Strings x, Strings y)
{
    if (equal_strings (x,y)) return x;
    Strings r={0};
    if (x.n && strncmp (x.v[0],"#-#-#-#-#",9)) PUSH (r,separator (a));
    for (int i=0;i<x.n;i++) PUSH (r,x.v[i]);
    if (y.n) PUSH (r,separator (b));
    for (int i=0;i<y.n;i++) PUSH (r,y.v[i]);
    return r;
}

static int
quality (Message *m)
{
    return translated (m) && !fuzzy (m) && !m->obsolete;
}

static Messages
combine (Messages all)
{
    Messages groups={0}, result={0};
    memset (index_by_id,0,sizeof index_by_id);
    for (int i=0;i<all.n;i++) {
        Message *n=all.v[i], *m=lookup (n->domain,n->ctx,n->id);
        int comm=command=='d';
        if (m->occurrences && !!m->plural!=!!n->plural) {
            fprintf (stderr,"%s: msgid '%s' is used %s plural and %s plural.\n",
                     po_program,m->id,m->plural?"with":"without",m->plural?"without":"with");
            exit_status=1;
        }
        if (!m->occurrences || (!comm && !m->used && quality (n))) {
            Message *chain=m->next;
            if (!m->occurrences) PUSH (groups,m);
            *m=*n; m->next=chain; m->occurrences=1; m->used=quality (n);
            continue;
        }
        if (!comm && m->used && !quality (n)) continue;
        m->occurrences++;
        if (opt.first) continue;
        if (!n->obsolete) m->obsolete=0;
        for (int j=0;j<n->refs.n;j++) reference (m,n->refs.v[j].name,n->refs.v[j].line);
        if (comm) {
            if (!m->comments.n) m->comments=n->comments;
            if (!m->notes.n) m->notes=n->notes;
            continue;
        }
        m->notes=combine_notes (m,n,m->notes,n->notes);
        m->comments=combine_notes (m,n,m->comments,n->comments);
        m->previous.n=0;
        if (!equal_strings (m->translations,n->translations)) {
            for (int j=0;j<m->translations.n;j++) {
                const char *s=translation (m,j);
                if (!m->conflicts) s=fmt ("%s\n%s",separator (m),s);
                m->translations.v[j]=fmt ("%s%s%s\n%s",s,*s && s[strlen (s)-1]=='\n'?"":"\n",
                                          separator (n),translation (n,j));
            }
            m->conflicts++;
            mark (m,1);
        }
    }
    for (int i=0;i<groups.n;i++) {
        Message *m=groups.v[i];
        if (header_entry (m)) {
            if (opt.omitheader) continue;
        } else if (m->occurrences<=opt.lower || m->occurrences>=opt.upper) continue;
        if (command=='d' && m->occurrences>1) m->obsolete=0;
        PUSH (result,m);
    }
    return result;
}

/* Insertions and deletions give a score of twice the common subsequence
   length divided by the combined length. Bound the quadratic search. */
static Message *
approximate (Messages defs, Message *key)
{
    if (opt.noapprox || opt.compiling || header_entry (key)) return NULL;
    size_t n=strlen (key->id);
    if (!n || n>4096) return NULL;
    int row[4097];
    double best=0.6;
    Message *match=NULL;
    size_t budget=16000000;
    for (int i=0;i<defs.n;i++) {
        Message *m=defs.v[i];
        if (!translated (m) || header_entry (m) || !EQ (m->domain,key->domain)) continue;
        size_t len=strlen (m->id);
        if (2*(n<len?n:len)<=best*(n+len) || len>budget/n) continue;
        /* Longer keys need at least one shared four-byte sequence. */
        if (n>=4) {
            int shared=0;
            for (size_t j=0;j+4<=len;j++) {
                if (memmem (key->id,n,m->id+j,4)) { shared=1; break; }
            }
            if (!shared) continue;
        }
        budget-=n*len;
        memset (row,0,(n+1)*sizeof *row);
        for (size_t j=0;j<len;j++) {
            int prev=0;
            for (size_t k=1;k<=n;k++) {
                int v=row[k];
                if (m->id[j]==key->id[k-1]) row[k]=prev+1;
                else if (row[k-1]>row[k]) row[k]=row[k-1];
                prev=v;
            }
        }
        double score=2.0*row[n]/(n+len);
        if (score>best) { best=score; match=m; }
    }
    return match;
}

/* Rebuild once after the last input read. Reverse insertion preserves
   preference for the definition file over compendia. */
static void
index_definitions (Messages defs)
{
    memset (index_by_id,0,sizeof index_by_id);
    for (int i=defs.n;i--;) {
        Message *m=defs.v[i];
        Message **bucket=message_bucket (m->domain,m->ctx,m->id);
        m->next=*bucket;
        *bucket=m;
    }
}

static Message *
definition (Message *key)
{
    Message **bucket=message_bucket (key->domain,key->ctx,key->id);
    for (Message *m=*bucket;m;m=m->next) if (same_key (m,key)) return m;
    return NULL;
}

static void
compare_catalogs (Messages defs, Messages refs)
{
    index_definitions (defs);
    for (int i=0;i<refs.n;i++) {
        Message *r=refs.v[i], *m=definition (r);
        if (!m) {
            m=approximate (defs,r);
            fprintf (stderr,"%s:%d: this message is used but not defined",r->origin,r->po_line);
            if (!m) fprintf (stderr," in %s\n",args.operands[0]);
            else {
                fprintf (stderr,"...\n%s:%d: ...but this definition is similar\n",m->origin,m->po_line);
                m->used=1;
            }
        } else if (!translated (m) && !opt.useempty)
            fprintf (stderr,"%s:%d: this message is untranslated\n",m->origin,m->po_line);
        else if (fuzzy (m) && !opt.usefuzzy && !header_entry (m))
            fprintf (stderr,"%s:%d: this message needs to be reviewed by the translator\n",m->origin,m->po_line);
        else { m->used=1; continue; }
        errors++;
    }

}

static Messages
merge_catalogs (Messages defs, Messages refs)
{
    Messages result={0};
    Message *h=header_of (defs), *rh=header_of (refs);
    const char *source=encoding_of (h), *target=encoding_of (rh);
    if (target && !strcasecmp (target,"UTF-8") && source && strcasecmp (source,target))
        convert (defs,target);
    int merged=0, changed=0, missing=0, obsolete=0, original=defs.n;
    for (int i=0;i<opt.compendia.n;i++) {
        Messages a=read_catalog (opt.compendia.v[i]);
        for (int j=0;j<a.n;j++) PUSH (defs,a.v[j]);
    }
    if (h) {
        set_field (h,"POT-Creation-Date",field_value (rh,"POT-Creation-Date"));
        set_field (h,"Report-Msgid-Bugs-To",field_value (rh,"Report-Msgid-Bugs-To"));
        set_field (h,"Language",opt.lang);
        order_header (h);
        h->used=1;
        PUSH (result,h);
        merged++;
    }
    int count=plural_count (h);
    index_definitions (defs);
    for (int i=0;i<refs.n;i++) {
        Message *r=refs.v[i];
        if (header_entry (r)) continue;
        Message *m=definition (r);
        int approx=0;
        if (!m) { m=approximate (defs,r); approx=m!=NULL; }
        if (m) {
            if (approx) changed++; else merged++;
            m->used=1;
            r->origin=m->origin; r->po_line=m->po_line;
            r->notes=m->notes;
            r->translations=m->translations;
            r->previous=(Strings){0};
            int review=approx || fuzzy (m) || (!!m->plural!=!!r->plural)
                || (m->plural && r->plural && !EQ (m->plural,r->plural));
            mark (r,review);
            if (review && opt.previous && translated (m)) {
                if (m->previous.n) r->previous=m->previous;
                else if (!fuzzy (m)) previous (r,m);
            }
            if (!r->plural) r->translations.n=1;
        } else {
            missing++;
            r->obsolete=0;
            if (!fuzzy (r)) r->previous.n=0;
        }
        if (r->plural && (!m || !m->plural || !translated (r))) {
            Strings forms={0};
            for (int j=0;j<count;j++) PUSH (forms,translation (r,0));
            r->translations=forms;
        }
        if (opt.compiling && (fuzzy (r) || !translated (r))) continue;
        PUSH (result,r);
    }
    for (int i=0;i<original;i++) {
        Message *m=defs.v[i];
        if (m->used) continue;
        obsolete++;
        if (opt.compiling || !translated (m)) continue;
        m->obsolete=1;
        m->comments.n=m->refs.n=0;
        PUSH (result,m);
    }
    if (opt.compiling) for (int i=0;i<result.n;i++) {
        Message *m=result.v[i];
        m->notes.n=m->comments.n=m->refs.n=m->previous.n=0;
    }
    if (!opt.quiet && !opt.compiling) {
        const char *threads=getenv ("OMP_NUM_THREADS");
        /* Each worker reports its start, then every ten messages.
           Fuzzy matches also produce one mark each. Parallel scheduling
           makes the exact number of marks variable for large catalogs. */
        long workers=threads?strtol (threads,NULL,10):sysconf (_SC_NPROCESSORS_ONLN);
        int total=merged+changed+missing-!!h;
        if (workers<1) workers=1;
        if (workers>total+1) workers=total+1;
        int dots=workers+changed+(total+1-workers)/10;
        for (int i=0;i<dots;i++) fputc ('.',stderr);
        if (opt.verbose) fprintf (stderr,"\nRead 1 old + 1 reference, merged %d, fuzzied %d, missing %d, obsolete %d.\n",
                                  merged,changed,missing,obsolete);
        else fputs (" done.\n",stderr);
    }
    return result;
}

/* A single template may apply independently to every definition domain.
   Copy the template entries because a merge replaces their translations. */
static Messages
domain_messages (Messages input, const char *name, int repeat)
{
    Messages a={0};
    for (int i=0;i<input.n;i++) {
        Message *m=input.v[i];
        if (command=='c' && m->obsolete) continue;
        if (!EQ (m->domain,repeat?"messages":name)) continue;
        if (repeat) {
            Message *copy=grow (NULL,sizeof *copy);
            *copy=*m;
            copy->domain=name;
            m=copy;
        }
        PUSH (a,m);
    }
    return a;
}

static Messages
process_domains (Messages defs, Messages refs)
{
    Messages result={0};
    if (opt.multi) {
        domain_order=(Strings){0};
        for (int i=0;i<defs.n;i++) unique (&domain_order,defs.v[i]->domain);
    }
    if (!domain_order.n) PUSH (domain_order,"messages");
    Strings domains=domain_order;
    for (int i=0;i<domains.n;i++) {
        const char *name=domains.v[i];
        Messages a=domain_messages (defs,name,0);
        Messages b=domain_messages (refs,name,opt.multi);
        if (command=='c') compare_catalogs (a,b);
        else {
            Messages merged=merge_catalogs (a,b);
            for (int j=0;j<merged.n;j++) PUSH (result,merged.v[j]);
        }
    }
    if (command=='c') {
        for (int i=0;i<defs.n;i++) {
            Message *m=defs.v[i];
            if (!m->used && !m->obsolete) fprintf (stderr,"%s:%d: warning: this message is not used\n",m->origin,m->po_line);
        }
    }
    domain_order=domains;
    summary ();
    return result;
}
