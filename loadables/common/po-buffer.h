/* SPDX-License-Identifier: MIT */
#define LIMIT (256u * 1024 * 1024)
static void *
resize (void *p, size_t n)
{
    if (n>LIMIT || !(p=realloc (p,n?n:1))) fail (0,"memory exhausted");
    return p;
}

typedef struct { char *s; size_t n, cap; } Buffer;
static void
reserve (Buffer *b, size_t n)
{
    if (n>=LIMIT || b->n>=LIMIT-n) fail (0,"memory exhausted");
    if (b->n+n+1>b->cap) {
        b->cap = (b->n+n+1)*2;
        if (b->cap<32) b->cap=32;
        if (b->cap>LIMIT) b->cap=LIMIT;
        b->s=resize (b->s,b->cap);
    }
}

static void
append (Buffer *b, const void *s, size_t n)
{
    reserve (b,n);
    if (n) memcpy (b->s+b->n,s,n);
    b->s[b->n+=n]=0;
}
static void add (Buffer *b, const char *s) { append (b,s,strlen(s)); }
static void byte (Buffer *b, char c) { append (b,&c,1); }
static char *
join (const char *a, const char *b, const char *c)
{
    Buffer z={0};
    add (&z,a); add (&z,b); add (&z,c);
    return z.s;
}
