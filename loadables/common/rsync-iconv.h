/* SPDX-License-Identifier: MIT */
/* Each endpoint uses its own filesystem encoding. The file list and link
   targets travel in UTF-8, including the prefix shared by successive names. */
#ifndef BASHOS_RSYNC_ICONV_H
#define BASHOS_RSYNC_ICONV_H

#include <iconv.h>
#include <langinfo.h>

static iconv_t rs_to_utf8, rs_from_utf8;

static void
rs_charset (void)
{
    if (!o.iconv)
        return;
    const char *comma = strchr (o.iconv, ',');
    const char *cs = !comma ? o.iconv : o.server ? comma + 1 : rs_fmt ("%.*s", (int) (comma - o.iconv), o.iconv);
    if (!*cs || !strcmp (cs, "."))
        cs = nl_langinfo (CODESET);
    rs_to_utf8 = iconv_open ("UTF-8", cs);
    rs_from_utf8 = iconv_open (cs, "UTF-8");
    if (rs_to_utf8 == (iconv_t) -1 || rs_from_utf8 == (iconv_t) -1) {
        rs_msg (M_ERROR, "iconv_open(\"UTF-8\", \"%s\") failed\n", cs);
        rs_exit (RX_UNSUPPORTED, "rsync.c(134)");
    }
    if (o.verbose > 1 && !o.server)
        rs_msg (M_INFO, "[%s] charset: %s\n", rs_whoami (), cs);
}

static int
rs_convert (iconv_t cd, const char *src, char *dst, const char *what)
{
    size_t in = strlen (src), space = PATH_MAX - 2;
    char *p = (char *) src, *q = dst;
    iconv (cd, NULL, NULL, NULL, NULL);
    if (iconv (cd, &p, &in, &q, &space) != (size_t) -1
        && iconv (cd, NULL, NULL, &q, &space) != (size_t) -1) {
        *q = 0;
        if (q != dst && !memchr (dst, 0, (size_t) (q - dst)))
            return 1;
        errno = EILSEQ;
    }
    rs_msg (M_ERROR_XFER, "[%s] cannot convert %s: %s (%s)\n", rs_whoami (), what, src, strerror (errno));
    rs_io_error |= IOERR_GENERAL;
    return 0;
}
#endif
