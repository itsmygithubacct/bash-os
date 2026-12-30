# rsync

`loadables/rsync.c` copies files and folders on this machine, over a remote
shell in both directions, and as a client of an rsync daemon. It is also the
program that the other end of a remote shell starts (`rsync --server`). It
speaks protocols 30, 31 and 32, so the other side may be another rsync. The
only program it starts is the remote shell.

## Parts

| File in `loadables/common/rsync/` | What it does |
| --- | --- |
| `rsync-base.h` | names, statuses, options as data, small helpers |
| `rsync-options.h` | the option table, `--help`, `--info`, the arguments for the server |
| `rsync-batch.h` | saved transfers, replay options and the companion script |
| `rsync-iconv.h` | filenames and link targets in each endpoint’s encoding |
| `rsync-io.h` | buffered input and output, frames, messages, numbers on the wire |
| `rsync-hash.h`, `../xxh3-digest.h` | the rolling sum, MD4, MD5, SHA-1, XXH64, XXH3 and XXH128 |
| `rsync-filter.h` | include and exclude rules, merge files, `-C` |
| `rsync-flist.h` | the list of files: made, sent, received, sorted, in pieces |
| `rsync-attrs.h` | times, modes, owners, ACLs, extended attributes |
| `rsync-token.h` | file data, plain or with zlib, zlibx, zstd or lz4 |
| `rsync-send.h` | the sender: finds known blocks and sends the rest |
| `rsync-disk.h` | folders, temporary files, backups, deletions |
| `rsync-receive.h` | the receiver: puts files together and checks them |
| `rsync-generate.h` | the generator: decides what is needed |
| `rsync-report.h` | item lines, `--out-format`, logs, progress, statistics |
| `rsync-daemon.h` | the greeting and the password of a daemon |
| `rsync-main.h` | places, processes, the way out |

A transfer has three processes: the sender, the generator and the receiver.
A local copy uses the same code: the client starts a server of its own over a
pair of sockets. All of it runs in a child of the shell, unless the builtin is
the only thing the shell process has to do.

Batch files contain sender data without the message frames. The writer uses
MD5 and, with `-z`, zlib. On replay the generator passes the indexes it needs
to the receiver over a socket. The receiver consumes the saved data in order
and skips files that are already up to date. The generated script accepts
a replacement destination as its first argument.

With `--iconv=LOCAL,REMOTE` each side converts between its filesystem encoding
and UTF-8. Both use the file list in transmission order for indexes, since
sorting the converted names can put them in a different order.

## What the other side may not do

Names in a received list are refused if they are absolute, hold `..`, a zero
byte, an empty part or a `.` part, or if they were not asked for. Nothing is
written through a link in the destination, except with `-K` or
`--no-implied-dirs` for a link to a folder that is inside the destination too;
absolute links and links that go up and come back count as outside, as in
rsync 3.5.0. Such a folder keeps its own rights and time. Sizes, counts and indexes are checked before they are used, and the sum
of each file is compared before the file takes its place.

## Not supported

The builtin reports an error for `--daemon`, `--fake-super`,
`--copy-as`, `--write-devices`, `--copy-devices`, `--early-input` and
protocols before 30. `--native`, `--rsync-protocol` and `--delete-confirm` of
earlier versions are accepted and do nothing; `--delta` means
`--no-whole-file`.

## When `--remove-source-files` loses files

A source that is also the destination is kept in a local copy. In two cases
that is not noticed, by rsync 3.5.0 neither, and the only copy goes:

- through a remote shell to the same folder on the same machine;
- with `--compare-dest=FOLDER` when FOLDER is the source itself: nothing has to
  be copied, so the files count as arrived.

## Where it differs from rsync 3.5.0

- The sum of the sizes on the wire (`File list size`, bytes sent and received)
  can differ by some bytes. The timing of requests and acknowledgements
  affects how many four-byte frame headers the transfer needs.
- `--compare-dest` with `-H` works; the reference waits for ever when a group
  of links is only in the other folder.
- A pull of names with `..` (`h:../a`) is accepted; the reference refuses its
  own request.
- `--help`, `--version` and messages about unsupported options have their own
  words, and some code locations at the end of error lines differ.
- A file is never written through a link in the destination; the reference
  does so with `--ignore-existing` when a link stands where a folder goes.
- `--remove-source-files` keeps a symbolic link that is its own destination;
  the reference removes it. When `--delay-updates` cannot make a backup, that is
  said and the status is 23; the reference ends with 0.
- With `-K`, `--delete` and `--backup` the reference moves files out of a folder
  outside the destination into the backup folder; here they stay.
- `--temp-dir=..` works; the reference refuses it.
- Names in error messages of the other side are shown as they are; the
  reference writes the bytes of names that are not ASCII as `\#303\#251`.
- `-vv` says why names are left out, and `--debug` has output for `del`,
  `deltasum`, `filter` and `flist`; the texts of `-vvv` and the memory
  numbers of `--info=stats3` are not shown.
- A folder of the destination without the right to write is not opened for the
  copy a second time: the reference gives it its mode back after the first
  part of the list, so files that come later can fail there.
- After an error deep in the source, `--delete-during` often keeps old files in
  folders where the reference has deleted them already: here the error is known
  earlier. Both say so and end with 23.
- A folder that comes without the right to enter it gets its mode; the
  reference can leave it with that right for the owner (0740 for 0640).
- `-m` with a source that is given twice drops empty folders all the same;
  the reference keeps those that came twice.
- The remark that default ACLs of a place cannot be read is not shown.
- The order of lines from different processes (deletions, `./`) can differ,
  as it does between two runs of the reference.

## Checks

- `tests/loadable-parity/regressions/rsync.json`: the builtin beside the
  reference, with a shell script as the remote shell.
- `tests/rsync-batch.py` cross-reads saved transfers and checks name conversion
  locally and over pipes for protocols 30 through 32.
- `tests/rsync-pairs.py`: 40 sets of options, push and pull, with the reference
  as client, as server, and not at all.
- `tests/opus-rsync-check.py`: shapes of the destination, repeated calls in one
  shell, failures and an interrupted copy.
- `tests/rsync-damage.py`: damaged streams for each role, recorded and live;
  with `tests/opus-rsync-so.sh OUT.so asan` also under the sanitizers.
