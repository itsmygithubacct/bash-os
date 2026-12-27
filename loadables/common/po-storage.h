/* SPDX-License-Identifier: MIT */
/* All catalog and lexer storage belongs to the short-lived extraction
   process. Bound even cumulative growth, including intermediate strings. */
static size_t allocated;

static void __attribute__((noreturn, format(printf,1,2)))
fail (const char *format, ...)
{
    va_list ap;
    fflush (stdout);
    va_start (ap, format);
    vfprintf (stderr, format, ap);
    va_end (ap);
    fputc ('\n', stderr);
    _exit (1);
}

static void *
grow (void *p, size_t n)
{
    if (n > 256 * 1024 * 1024 - allocated || !(p = realloc (p, n)))
        fail ("%s: memory exhausted", po_program);
    allocated += n;
    return p;
}

#define PUSH(a, item) do { \
    if ((a).n == (a).cap) { \
        (a).cap = (a).cap ? (a).cap * 2 : 4; \
        (a).v = grow ((a).v, (a).cap * sizeof *(a).v); \
    } \
    (a).v[(a).n++] = (item); \
} while (0)

typedef struct { char *v; int n, cap; } Buf;
typedef struct { const char **v; int n, cap; } Strings;
#define STR(b) ((b).v ? (b).v : "")
#define EQ(a,b) (strcmp ((a), (b)) == 0)
#define IN(s,set) ((s) && strchr ((set), (s)) != NULL)

static void
byte (Buf *b, int ch)
{
    PUSH (*b, ch);
    PUSH (*b, 0);
    b->n--;
}

static char *
part (const char *p, size_t n)
{
    char *s = grow (NULL, n + 1);
    memcpy (s, p, n);
    s[n] = 0;
    return s;
}

static char *
fmt (const char *f, ...) __attribute__((format(printf,1,2)));

static char *
fmt (const char *f, ...)
{
    va_list ap;
    va_start (ap, f);
    int n = vsnprintf (NULL, 0, f, ap);
    va_end (ap);
    if (n < 0) fail ("%s: string too long", po_program);
    char *s = grow (NULL, (size_t)n + 1);
    va_start (ap, f);
    vsnprintf (s, (size_t)n + 1, f, ap);
    va_end (ap);
    return s;
}

static char *
trim (char *s)
{
    while (isspace ((unsigned char)*s)) s++;
    size_t n = strlen (s);
    while (n && isspace ((unsigned char)s[n-1])) s[--n] = 0;
    return s;
}

static void
unique (Strings *a, const char *s)
{
    for (int i = 0; i < a->n; i++)
        if (EQ (a->v[i], s)) return;
    PUSH (*a, s);
}

static int
extended (const char *s)
{
    for (; *s; s++) if ((unsigned char)*s >= 128) return 1;
    return 0;
}
