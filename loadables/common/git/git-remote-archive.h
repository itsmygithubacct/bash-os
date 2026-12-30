/* SPDX-License-Identifier: MIT */
/* Upload-archive uses an ACK followed by a multiplexed byte stream.
   Keep the archiver isolated so even fatal diagnostics travel on band 2. */
#include <poll.h>

static int
git_archive_ref (git_context *ctx, const char *name, char id[41])
{
    if (bgit_config_bool (&ctx->cfg, "uploadarchive.allowunreachable", 0))
        return git_resolve (ctx, name, id, NULL);
    size_t n = strcspn (name, ":");
    if (!n || n > 4095) return -1;
    char ref[4096], full[4200], tip[41];
    memcpy (ref, name, n);
    ref[n] = 0;
    for (int i = 0; i < GIT_REF_PLACES; i++) {
        snprintf (full, sizeof full, git_ref_places[i], ref);
        if (strcmp (full, "HEAD") && (strncmp (full, "refs/", 5) || !bgit_ref_name_ok (full)))
            continue;
        if (bgit_ref_resolve (&ctx->repo, full, tip, NULL) != 0) continue;
        if (!name[n]) { memcpy (id, tip, 41); return 0; }
        char tree[4200];
        if (snprintf (tree, sizeof tree, "%s%s", tip, name + n) >= (int) sizeof tree) return -1;
        return git_resolve (ctx, tree, id, NULL);
    }
    return -1;
}

static int
git_archive_request (git_context *ctx, WORD_LIST *args)
{
    if (!args || args->next) return git_usage ("git upload-archive <repository>");
    const char *dir = args->word->word;
    if (git_open_far (dir, &ctx->repo, &ctx->odb) < 0)
        return *bgit_repo_refused ? git_fatal ("%s", bgit_repo_refused)
            : git_fatal ("'%s' does not appear to be a git repository", dir);
    ctx->open = 1;
    if (bgit_config_load (&ctx->cfg, &ctx->repo, git_overrides, git_n_overrides) < 0)
        return GIT_EXIT_FATAL;
    bgit_pkt_reader reader;
    bgit_pkt_from_fd (&reader, 0);
    WORD_LIST *words = NULL;
    size_t total = 0;
    for (int count = 0; ; count++) {
        const unsigned char *data;
        int n = bgit_pkt_read (&reader, &data);
        if (n == BGIT_PKT_FLUSH) break;
        if (n < 0) return git_service_read_error (&reader, n, 0);
        if (n < 9 || memcmp (data, "argument ", 9) || memchr (data, 0, n))
            return git_fatal ("'argument' token or flush expected");
        if (count >= 64 || (total += n) > 1024 * 1024)
            return git_fatal ("too many options");
        if (data[n - 1] == '\n') n--;
        char *arg = strndup ((const char *) data + 9, n - 9);
        if (!arg) return GIT_EXIT_FATAL;
        words = make_word_list (make_word (arg), words);
        free (arg);
    }
    bgit_pkt_release (&reader);
    return git_archive_local (ctx, REVERSE_LIST (words, WORD_LIST *), 1);
}

static int
git_cmd_upload_archive (git_context *ctx, WORD_LIST *args)
{
    if (args && !args->next && !strcmp (args->word->word, "-h")) {
        puts ("usage: git upload-archive <repository>");
        return GIT_EXIT_USAGE;
    }
    int out[2], err[2];
    if (pipe (out) || pipe (err)) return git_fatal ("cannot open archive pipes");
    pid_t pid = fork ();
    if (pid < 0) return git_fatal ("cannot start archiver");
    if (!pid) {
        close (out[0]); close (err[0]);
        if (dup2 (out[1], 1) < 0 || dup2 (err[1], 2) < 0) _exit (128);
        close (out[1]); close (err[1]);
        int rc = git_archive_request (ctx, args);
        if (fflush (stdout)) rc = 128;
        fflush (stderr);
        _exit (rc);
    }
    close (out[1]); close (err[1]);
    struct pollfd fds[] = { {out[0], POLLIN, 0}, {err[0], POLLIN, 0} };
    int bad = bgit_pkt_writef (1, "ACK\n") || bgit_pkt_flush (1);
    while (!bad && (fds[0].fd >= 0 || fds[1].fd >= 0)) {
        if (poll (fds, 2, -1) < 0) {
            if (errno == EINTR) continue;
            bad = 1;
            break;
        }
        for (int i = 1; i >= 0; i--) if (fds[i].revents) {
            char data[16384];
            ssize_t n = read (fds[i].fd, data, sizeof data);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) {
                close (fds[i].fd);
                fds[i].fd = -1;
                if (n < 0) bad = 1;
            } else if (bgit_pkt_write_band (1, i + 1, data, n)) bad = 1;
        }
    }
    if (bad) kill (pid, SIGTERM);
    int status;
    if (bos_wait_program (pid, &status) < 0 || bad) return GIT_EXIT_FATAL;
    if (status) {
        const char *error = "git upload-archive: archiver died with error";
        bgit_pkt_write_band (1, 3, error, strlen (error));
        return git_fatal ("sent error to the client: %s", error);
    }
    return bgit_pkt_flush (1) ? GIT_EXIT_FATAL : 0;
}

static int
git_cmd_archive (git_context *ctx, WORD_LIST *args)
{
    const char *remote = NULL, *program = NULL, *output = NULL;
    WORD_LIST *pass = NULL;
    int format = 0, end = 0;
    for (WORD_LIST *p = args; p; p = p->next) {
        const char *w = p->word->word, *value;
        if (!end && (value = git_option_value (&p, NULL, "--remote"))) remote = value;
        else if (!end && (value = git_option_value (&p, NULL, "--exec"))) program = value;
        else if (!end && (value = git_option_value (&p, "-o", "--output"))) output = value;
        else if (!end && !strncmp (w, "-o", 2) && w[2]) output = w + 2;
        else {
            if (!end && (!strncmp (w, "--format=", 9) || !strcmp (w, "--format"))) format = 1;
            if (!strcmp (w, "--")) end = 1;
            pass = make_word_list (p->word, pass);
        }
    }
    if (!remote) return git_archive_local (ctx, args, 0);
    bgit_repo here;
    if (!bgit_repo_discover (".", &here)) {
        bgit_repo_release (&here);
        if (git_context_open (ctx)) return GIT_EXIT_FATAL;
        const char *url = git_remote_url (ctx, remote);
        if (url) remote = url;
    } else if (bgit_config_load (&ctx->cfg, NULL, git_overrides, git_n_overrides) < 0)
        return GIT_EXIT_FATAL;
    if (git_url_is_http (remote)) return git_fatal ("operation not supported by protocol");
    int fd = output ? open (output, O_CREAT | O_TRUNC | O_WRONLY, 0666) : 1;
    if (fd < 0) return git_fatal ("could not open '%s' for writing: %s", output, strerror (errno));
    git_conn conn;
    if (git_conn_open (&conn, ctx, remote, program, "git-upload-archive") < 0) return GIT_EXIT_FATAL;
    int bad = 0;
    if (output && !format) {
        const char *command;
        int kind = git_archive_format (&ctx->cfg, NULL, output, &command);
        if (kind == 'z' || kind == 'g')
            bad = bgit_pkt_writef (conn.to_far, "argument --format=%s\n", kind == 'z' ? "zip" : "tar.gz");
    }
    pass = REVERSE_LIST (pass, WORD_LIST *);
    for (; pass && !bad; pass = pass->next) {
        char *line;
        int n = asprintf (&line, "argument %s\n", pass->word->word);
        if (n < 0) { bad = 1; break; }
        bad = bgit_pkt_write (conn.to_far, line, n);
        free (line);
    }
    const unsigned char *data;
    if (bad || bgit_pkt_flush (conn.to_far) || bgit_pkt_read (&conn.reader, &data) != 4 ||
        memcmp (data, "ACK\n", 4) || bgit_pkt_read (&conn.reader, &data) != BGIT_PKT_FLUSH)
        bad = git_fatal ("the remote end hung up unexpectedly");
    while (!bad) {
        int n = bgit_pkt_read (&conn.reader, &data);
        if (n == BGIT_PKT_FLUSH) break;
        if (n < 1 || data[0] < 1 || data[0] > 3) { bad = 1; break; }
        if (data[0] == 1) bad = bgit_pkt_write_raw (fd, data + 1, n - 1) != 0;
        else {
            fprintf (stderr, "remote: %.*s", n - 1, data + 1);
            if (data[n - 1] != '\n') fputc ('\n', stderr);
            if (data[0] == 3) bad = 1;
        }
    }
    if (output && close (fd)) bad = 1;
    if (git_conn_close (&conn) && !bad) bad = 1;
    return bad;
}
