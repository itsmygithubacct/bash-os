/* The harness is not a shell: only the question whether output was lost. */
#include <errno.h>
#include <stdio.h>
static int bos_output_error(void) {
    errno = 0;
    if (!fflush(stdout) && !ferror(stdout)) return 0;
    return errno ? errno : EIO;
}
