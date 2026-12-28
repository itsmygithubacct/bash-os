/* SPDX-License-Identifier: MIT */
/* Return zero for invalid or truncated sequences in a terminated string. */
static int
po_utf8_length (const char *s)
{
    const unsigned char *p=(const unsigned char *)s;
    unsigned c=*p;
    if (c<128) return 1;
    if (c<194 || c>244) return 0;
    if ((c==224 && p[1]<160) || (c==237 && p[1]>159)
        || (c==240 && p[1]<144) || (c==244 && p[1]>143)) return 0;
    int n=c<224 ? 2 : c<240 ? 3 : 4;
    for (int i=1;i<n;i++) if ((p[i]&192)!=128) return 0;
    return n;
}
