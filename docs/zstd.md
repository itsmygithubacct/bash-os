# zstd behavior and performance

`zstd` compresses or decompresses files with libzstd. Default level is 3;
`-1`..`-19` select the level. `-d` decompresses, `-c` writes stdout, `-` is
stdin to stdout, `--rm` removes the source after success, and `-f` overwrites
an existing target. The target takes the source's mode and mtime. With no file
operand, both commands read stdin. `zstdcat` defaults to `zstd -dcf`: it passes
ordinary uncompressed input through. Incomplete recognized frames fail.
`zstd -dc` remains strict. Reading from a terminal requires `-f` or
`--force`, even with `zstdcat`. Compression to a terminal also needs
explicit `-c` or `-f`. See [provenance](PROVENANCE.md).

`zstd -d`, `-t`, `zstdcat` and `zstdgrep` recognize Zstandard, gzip, XZ,
LZMA and LZ4 by their headers. A stream can switch formats at every frame.
For example, `cat notes.gz notes.xz | zstd -dc` prints both texts in order.
`--format=zstd`, `--format=gzip`, `--format=xz`, `--format=lzma` and
`--format=lz4` select the encoder and its filename suffix. Decoding still
identifies each frame from the input when this option is present.

Unless `-o` names a destination, decoding removes `.zst`, `.zstd`, `.gz`,
`.xz`, `.lzma` or `.lz4` from the name. The shorter archive suffixes
`.tzst`, `.tgz`, `.txz` and `.tlz4` become `.tar`. An unknown suffix
needs `-o` or `-c`. Use `--output-dir-flat DIR` to put results in an
existing directory using just the last component of each input path.
`--output-dir-mirror DIR` recreates the hierarchy below DIR, including
the directories in an absolute path. It refuses parent steps (`..`)
and symlinks in the subdirectories it would create.

With `--filelist FILE` or `--filelist=FILE`, inputs named in FILE follow
all explicit operands. Each line supplies one literal filename. In a list,
`-` is a filename. On the command line, it selects standard input before
`--` and names a file after it. `zstdgrep` passes operands as literal
filenames. To search stdin, omit the file operand. In that mode the exit
status comes from grep, including its error status when `-f FILE` is the
only source of patterns and grep also receives an empty filename.
`--label=NAME` overrides the input label even when searching several files.

When replacing a regular file, decoding normally skips long runs of zeros.
Creating a new file or writing to stdout turns off automatic sparse writes
for that destination and the remaining files. Use `--sparse` to force them or
`--no-sparse` for a densely allocated result. `--sparse` also enables
seeking on stdout, which needs a seekable destination.

Short options can follow a numeric argument in the same word. For
example, `-M128MiBdc` selects the window limit, decompression and stdout.

Compression uses workers with `-T#` when libzstd has them, 64 at most.
`--adapt` changes the level as jobs finish and `--rsyncable` makes blocks that
change little between similar inputs. The libzstd of a static build may have no
workers. Then one thread does the work and a message says so. `--patch-from=FILE`
takes a file of up to 128 MiB, a dictionary has 32 MiB at most.

`--train`, `--train-cover`, `--train-fastcover` and `--train-legacy` make a
dictionary from sample files. They use 128 MiB of samples with fastcover and
32 MiB with the others. `-b` measures files, or generated data without a file,
up to 128 MiB together. `--max` is not supported.

The decoder runs in one thread. It accepts `-T#`, `--threads=#`,
`--single-thread` and scheduling options such as `--no-asyncio`. Explicit
counts above one produce the same decompression warning as the CLI. The
streaming implementation does not start a worker pool. In test mode,
`-vv` reports the CLI worker setting from `ZSTD_NBTHREADS` or the number
of online CPUs. A command-line thread option takes precedence.

Use `-v` to see per-input results, including warnings about input retention
with `--rm -c` and the loss of filenames with several inputs on stdout.
`-vv` adds the thread count, stream choices and automatic sparse decisions.

Decoding shows progress on a terminal at the normal display level or
higher. `--progress` also shows it when stderr is redirected and `--no-progress`
disables the updates. `-qq` remains silent even with `--progress`.

`--trace FILE` appends CSV statistics for completed native Zstandard frames.
It writes a header when creating the file. Skippable frames and the other
codecs produce no rows. Durations and throughput measure this run.

A bare `-p` prompts after processing and reads one byte from stdin, if
available. A number immediately after `-p` suppresses that request.

Testing checks the same frames and discards the decoded bytes. Among
`-d`, `-z`, `-l` and `-t`, the last operation wins, even inside a single
short option group.
`--no-check` ignores the Zstandard content checksum. Other formats keep
their normal integrity checks. On a damaged
stream, stdout can contain an already decoded prefix. A named destination
stays in place if decoding a single file fails.

```sh
./build.sh --include zstd,zstdcat --name zstd
out/bash-zstd -c 'PATH=; zstd -c -' < input > input.zst
out/bash-zstd -c 'PATH=; zstd -d -c -' < input.zst
```

Output uses a 128 KiB buffer. Decoding reads up to one libzstd input block
at a time. The default Zstandard window limit is 128 MiB. XZ and LZMA allow
a 128 MiB dictionary plus decoder overhead. Larger explicit memory limits
also raise that bound. A single input is published to a regular file only
after successful decoding or encoding. When combining several inputs with
`-o`, a failure on one input can leave a partial result.
`BASHOS_ZSTD_LIB` can override the linked library. An unavailable
override fails without affecting the shell.

## Compatibility

`tests/zstd-check.sh` holds the builtin to the host's `zstd(1)`: round trips
(including empty and NUL inputs), GNU reading our frames and us reading GNU's,
keep/`--rm`/`-f`/`-c`/`-o`/`-`, mode and mtime, truncated and bad-magic
inputs, missing files, suffix errors, a missing-library override, and rejected
levels. On the catalog binary that suite is **24/24**. `tests/zstd-host.c`
covers the buffer paths under ASan/UBSan. Those counts are historical. The
isolated fixtures in `tests/loadable-parity/regressions/zstd*.json` cover
default stdin, forced pass-through, frame boundaries, output-option ordering
and preservation of source and destination files after errors.

Compressed frames have the same bytes as those of zstd 1.5.7 with the same
options, also with several workers. With `--adapt` they depend on the time that
the jobs take. The measurements below are of an older version, whose frames were
one byte shorter. Debian BusyBox 1.35/1.37 has no `zstd` applet.

## Measurements, 2026-09-10

This is a follow-up to the [catalog snapshot](loadables-status.md), not a
replacement of it. The binary is the catalog full build: SHA-256
`9b2c69c9b8dc1c8cb437904afeacc51919fc4db31fc676d0c41137a2c8caad73`, Bash
5.3.15, the same `out/bash` as the 49-case table, pinned to CPU 11. `zstd.c`
has changed since that snapshot; these measurements describe the older binary.
Host: Intel Core i7-9850H, Linux 6.12.96,
x86-64, host libzstd and `zstd(1)` 1.5.7. The [measurement
summary](data/zstd-benchmarks.json) records fixture hashes, frame sizes,
pass counts, sample lists and timing ranges.

Seven samples followed output validation and warm-up. Each workload
interleaved the builtin and `/usr/bin/zstd`, rotating and reversing order.
A shared lock serialized this with other timed runs. Both implementations
ran from the same bash-os shell with startup files disabled, `LC_ALL=C`,
`TZ=UTC` and an empty `PATH`. GNU is an absolute path; timings include one
shell startup, the loop, redirections and GNU's fork/exec. Output went to
`/dev/null`.

Other work was active (load 6.5–6.7, SMT sibling ~42–59% busy). That is
recorded, not used as a skip. Compare implementations inside this run: they
shared the CPU and the contention. A speed ratio is not published for
incorrect output; every side here had JSON `status=ok` and
`validation_passes == passes`. Builtin and GNU ranges do not overlap on any
case.

Catalogue fixtures: `text` is 423,000 bytes of ASCII words, seed `20260908`;
`blob` is 1 MiB repeating 0–255. Compress uses `zstd -c -` at default level 3.
Decompress uses `zstd -d -c -` on a GNU-produced frame of that fixture.
Pass counts are calibrated toward a ~75 ms batch.

All times are **median milliseconds per batch**. Ratio is builtin ÷ GNU;
below 1.00 is faster than GNU.

| Case | Input | Calls | Builtin ms | GNU ms | Ratio | GNU / builtin |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| compress-text | 423,000 | 33 | 49.486 (45.782–61.160) | 151.354 (147.747–181.635) | **0.33×** | 3.06× |
| compress-blob | 1,048,576 | 41 | 45.168 (40.380–56.876) | 169.623 (160.489–179.675) | **0.27×** | 3.76× |
| decompress-text | 77,237 frame | 45 | 39.639 (29.729–47.259) | 156.202 (126.429–178.563) | **0.25×** | 3.94× |
| decompress-blob | 364 frame | 62 | 20.964 (16.254–28.480) | 181.932 (155.597–187.980) | **0.12×** | 8.68× |

`compress-text` is the algorithm cell: 423 KB at level 3, **3.06×** ahead of
`zstd(1)` on this calling pattern. `decompress-blob` is mostly avoided forks
(62 launches of a 364-byte frame) and is not a decompression-throughput
claim. Builtin frames were 77,236 and 363 bytes; GNU's were one byte larger;
both decoded to the original.

BusyBox is omitted: no applet. `zstdcat` was not timed separately in this
historical snapshot.

The same compress-text workload on an aarch64 Cortex-A72 and on an Intel
Core i7-10700F, each against that host's `zstd(1)`, also finished ahead of
GNU (about 0.37× and 0.36×). Those binaries and absolute times are not this
snapshot.

To reproduce:

```sh
lock=/tmp/bash-os-loadable-bench.lock
flock "$lock" python3 bench/zstd.py --binary out/bash --runs 7 --cpu 11 \
  --output /tmp/zstd.json
```

Inspect every JSON result's `status`. Raw sample logs belong outside Git.
These numbers do not establish static, RISC-V, other levels, named-file
(non-stdout) paths or cold-cache performance.

## Remaining work

The current streaming implementation needs new performance measurements.
Level, long-file and named-file cases remain unmeasured. No selected-case
performance gap against `zstd(1)` appeared in the historical run above.
