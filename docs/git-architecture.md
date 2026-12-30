# How the git builtin is built

[git.md](git.md) says what `git` does. This page says how its sources fit
together, who writes what in a repository, and what is left when a command is
killed or the disk is full. What every loadable has in common is in
[anatomy-of-a-loadable.md](anatomy-of-a-loadable.md).

## Three layers

| Where | What it holds | May it print or end the process? |
|---|---|---|
| `loadables/_git/*.c` | formats and rules: objects, packs, refs, index, configuration, ignore rules, diff, merge, checkout, protocol | reports errors, leaves the exit status to the caller; names begin with `bgit_` |
| `loadables/git.c` | the commands, their options, git's messages and statuses, the table `git_commands[]`, and `git_builtin` | yes: it runs in a child |
| `loadables/common/git/*.h` | parts of `git.c` in files of their own, mostly one for a command or a topic | as `git.c` |

`_git/` is a library. The build compiles each `.c` in it by itself and
flattens the names, so that `_git/refs.h` is `_git_refs.h` to `git.c`
(`config/stage-helpers.py`). The builtins `obj`, `index` and `pack` use it too,
without a child, so nothing in it may take for granted that the process ends.

The headers in `common/git/` are not a library. Each is included once, in the
middle of `git.c`, uses the `static` functions above that line and cannot be
compiled alone. Where the `#include` stands matters: a function further down
has to be declared first. They keep `git.c` from growing without giving its
functions names that the whole shell would see.

To add a command: write `git_cmd_NAME (git_context *, WORD_LIST *)`, in a header
of its own if it is long, and add a row to `git_commands[]`. If it may write the
index, add it to `writers[]` in `git_run`, or set `git_index_locks` once the
options are read.

## One call

`git_builtin` forks. The child sets up its signals and the release of locks at
exit, and `git_run` reads the options in front of the command, finds the
command and calls it with a `git_context`: the repository, its configuration
and its object store. The child ends with git's status, and the shell gets that,
or 128 and the number of the signal. Memory and the current folder go with the
child.

## Who writes what

| What | Written by | How | Lock |
|---|---|---|---|
| loose object | `bgit_write_loose_at` | `tmp_obj_*`, synced, renamed | none: the name is the content |
| pack and `.idx` | `git_pack_put` | temporary names, synced, the pack renamed first | none |
| commit graph | `git_cmd_commit_graph` | the lock holds the new graph, synced per `core.fsync` and renamed | `objects/info/commit-graph.lock` |
| index | `git_index_store`, `bgit_index_write` | `index.tmp*`, synced, renamed | `index.lock` |
| ref | `bgit_ref_update`, `bgit_ref_set` | the lock file is the new file, synced, renamed | `REF.lock`; for the current branch `HEAD.lock` before it |
| `HEAD` | `bgit_symref_write`, `git_head_detach` | the same | `HEAD.lock` |
| `packed-refs` | `bgit_refs_new`, `bgit_refs_pack`, `bgit_refs_delete` | the same | `packed-refs.lock` |
| reflog, a new entry | `bgit_reflog_append` | added at the end, taken back if it does not fit, not synced | that of the ref, but for the entry a checkout adds for `HEAD` |
| reflog, an entry taken out (`stash drop`) or a copy (`branch -c`) | `bgit_reflog_replace` | the lock file is the new log, synced, renamed | that of the log itself, `logs/REF.lock`; `stash drop` holds the ref's as well |
| reflog of a renamed branch | `git_ref_move` | moved by way of `logs/refs/.tmp-renamed-log`, never written again | none of its own |
| configuration | `_git/config.c` | the lock file is the new file, synced, renamed | `config.lock` |
| `MERGE_HEAD`, `ORIG_HEAD` and the like | `git_write_state_file` | `NAME.new`, renamed, not synced | none of its own |
| state of a rebase or of `am` | `git_rebase_write`, `git_am_state_put` | `new` in `rebase-merge` or `rebase-apply`, renamed, not synced | none of its own |
| files of the working tree | `bgit_checkout_write` | the old one is removed, the new one written in its place, not synced | `index.lock` is held |
| the same, by `apply`, `am` and the choices of `-p` | `git_apply_write` | all new files first, as `.apply-*` beside their places, then renamed; synced for `-p` only | `index.lock` where the index changes too |

New code should go through these functions and not open such a file itself.

`bgit_loose_hold` puts off the naming of objects, and `bgit_loose_settle` syncs
all that wait and then names them. `bgit_lock_commit`, `bgit_index_write` and
`bgit_reflog_append` settle first by themselves. That is what keeps the order
right: nothing gets its name before the objects it points to have theirs.

## Order

- **commit**: objects, entries in the reflogs of `HEAD` and the branch, the
  branch, the index. Ended after the branch and before the index, the commit is
  made and the index is the one from before.
- **switch**: files, index, the entry in the reflog, `HEAD`. All that would be
  lost and every object that is needed is looked for before the first file is
  touched.
- **merge with a conflict**: `ORIG_HEAD`, files, index, `MERGE_HEAD`,
  `MERGE_MODE`, `MERGE_MSG`.
- **deleting a branch**: its lock and that of `packed-refs`, the line in
  `packed-refs`, the file, its reflog.
- **repack and gc**: the list of old packs, then what is in use, the new pack
  with its index and folder synced, and only then are old packs and loose copies
  deleted. A pack that came or changed meanwhile stays.
- **fast-import** writes objects as they arrive. It records the original value
  of each ref and checks it again under lock through the same transaction
  as `update-ref --stdin`. A stream rejected before publication can leave
  new objects without a ref. With `--export-marks` the marks file is locked
  before the refs and published after them. A failed marks rename can
  therefore leave the refs ahead of the marks file.

Two locks are taken in one order: `HEAD.lock`, the ref's, `packed-refs.lock`.
A command that needs several takes them in that order too, or two of them can
each wait for the other.

## Waiting

`index.lock` and `config.lock` are not waited for: the command says who may
hold them and ends. A ref is tried for 100 ms (`core.filesRefLockTimeout`),
`packed-refs` for a second (`core.packedRefsTimeout`). `status` and `diff` write
the times of unchanged files into the index only if its lock is free, and say
nothing if it is not. While an editor or a hook runs the index is given free,
and compared with the one that was read before it is written; `commit -a` and
`commit PATH` keep the lock.

## After an end in the middle

**HUP, INT, QUIT, TERM, PIPE, XCPU**: a handler removes the locks that are held,
and `clone` what it has made.

**SIGKILL**: a lock file stays, and the next command names it. Files called
`tmp_obj_*`, `tmp_pack_*`, `index.tmp*`, `NAME.new` or `.apply-*` can stay; nothing
reads them, and those in the working tree can be deleted by hand.
Refs, objects and the index are each the old one or the new one.

**The power fails**: what the table calls synced is there. The folder is synced
in a repack only, so elsewhere a rename can be undone: the ref is then the old
one, which is sound. A reflog can lack its last entries, and a file such as
`MERGE_HEAD` can be empty.

**The disk is full**: a file that is written under another name first is not
touched, and the command ends with an error. A `MERGE_HEAD` that cannot be
written is left empty if at all possible, for with none the next commit would
have one parent.

Not covered by any of this are **files of the working tree**, but for those that
`apply`, `am` and `-p` write. They are written in place after the old one is
gone, so a command that is killed can leave one missing or cut short. What was
committed or staged is in the store, and `git status` shows the difference.

`tests/git-power-cut.py` checks the commands in its list `CASES`: the power goes
at every rename and every new entry of a reflog, and each command is killed
thirty times. Debian's git has to find the repository sound each time, with every
stash that was there.
A command that writes in a new way belongs into that list.
