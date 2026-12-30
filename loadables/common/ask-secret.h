/* SPDX-License-Identifier: MIT */
/* ask-secret.h: ask for a password, as getpass(3) does. */
#ifndef BASHOS_ASK_SECRET_H
#define BASHOS_ASK_SECRET_H

#include <stdio.h>
#include <stdlib.h>
#include <termios.h>
#include <unistd.h>

/* One line after PROMPT, without its end, to be freed; NULL when the input ends
   before it. The terminal does not show it and takes ^C for a letter. Without a
   terminal the line comes from standard input, the prompt goes to standard error. */
static char *
bos_ask_secret (const char *prompt)
{
    struct termios before, quiet;
    FILE *tty = fopen ("/dev/tty", "r+e"), *in = tty ? tty : stdin, *out = tty ? tty : stderr;
    int quieted = !tcgetattr (fileno (in), &before), c;
    size_t n = 0, room = 256;
    char *line = xmalloc (room);
    if (quieted) {
        quiet = before;
        quiet.c_lflag &= ~(tcflag_t) (ECHO | ISIG);
        quieted = !tcsetattr (fileno (in), TCSAFLUSH, &quiet);
    }
    if (tty)
        setvbuf (tty, NULL, _IONBF, 0);     /* no second copy of what is typed */
    /* Asked once nothing typed is shown or thrown away any more. */
    fputs (prompt, out);
    fflush (out);
    while ((c = getc (in)) != EOF && c != '\n') {
        if (n + 1 == room)
            line = xrealloc (line, room *= 2);
        line[n++] = c;
    }
    line[n] = '\0';
    if (quieted) {
        if (c != EOF)
            fputc ('\n', out);
        tcsetattr (fileno (in), TCSAFLUSH, &before);
    }
    if (tty)
        fclose (tty);
    if (!n && c == EOF) {
        free (line);
        return NULL;
    }
    return line;
}
#endif
