/* SPDX-License-Identifier: MIT */
static char *
charset (char *header)
{
    char *p=strstr (header,"charset=");
    if (!p) return NULL;
    p+=8;
    size_t n=strcspn (p," \t\r\n;");
    char *s=resize (NULL,n+1);
    memcpy (s,p,n); s[n]=0;
    return s;
}

static int
known_encoding (const char *cs)
{
    /* iconv accepts aliases that are not portable PO charset names. */
    static const char *names[]={
        "ASCII","US-ASCII","UTF-8","KOI8-R","KOI8-U","KOI8-T","CP850","CP866","CP874",
        "CP932","CP949","CP950","CP1250","CP1251","CP1252","CP1253","CP1254","CP1255",
        "CP1256","CP1257","GB2312","EUC-JP","EUC-KR","EUC-TW","BIG5",
        "BIG5-HKSCS","GBK","GB18030","SHIFT_JIS","TIS-620","VISCII","GEORGIAN-PS",NULL
    };
    int valid=!strncasecmp(cs,"ISO-8859-",9) || !strncasecmp(cs,"ISO_8859-",9);
    if (valid) {
        const char *part=cs+9;
        valid=(*part>='1' && *part<='9' && !part[1])
              || (*part=='1' && part[1]>='3' && part[1]<='5' && !part[2]);
    }
    for (int i=0;!valid && names[i];i++) valid=!strcasecmp(cs,names[i]);
    if (!valid || strchr (cs,'/')) return 0;
    iconv_t cd=iconv_open ("UTF-8",cs);
    if (cd==(iconv_t)-1) return 0;
    iconv_close (cd);
    return 1;
}

static void
charset_warning (const char *cs)
{
    if (!cs)
        fprintf (stderr,"%s: warning: Charset missing in header.\n%*sMessage conversion to user's charset will not work.\n",
                 file,(int)strlen(file)+11,"");
    else if (!known_encoding (cs))
        fprintf (stderr,"%s: warning: Charset \"%s\" is not a portable encoding name.\n%*sMessage conversion to user's charset might not work.\n",
                 file,cs,(int)strlen(file)+11,"");
}
