/* git-refs-new.h: many new refs at once, as a clone makes them.

   Written for bash-os from observed behaviour and the manual. MIT. */

/* What the tag SHA stands for, into OUT, which stays as it is for another object;
   -1 when one is not there. */
static int
git_ref_stands_for (void *data, const char *sha, char out[41])
{
    git_context *ctx = data;
    char at[41];
    memcpy (at, sha, 41);
    for (;;) {
        enum bgit_type type;
        unsigned char *text = NULL;
        size_t len = 0;
        if (!bgit_odb_has (&ctx->odb, at) ||
            bgit_odb_read (&ctx->odb, at, &type, &text, &len) < 0) return -1;
        if (type != BGIT_TAG) { free (text); break; }
        int ok = len > 48 && !memcmp (text, "object ", 7) && text[47] == '\n';
        if (ok) memcpy (at, text + 7, 40);
        free (text);
        if (!ok) return -1;
    }
    if (strcmp (at, sha)) memcpy (out, at, 41);
    return 0;
}

/* They go into packed-refs, in place of a file for each. */
static int
git_refs_new (git_context *ctx, const bgit_ref *refs, size_t n)
{
    return bgit_refs_new (&ctx->repo, refs, n, git_ref_stands_for, ctx);
}
