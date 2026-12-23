# sv lifecycle and logging completion

This work covers the native supervisor's lifecycle and log paths with private
service, runtime and log directories. No host service is started or signalled.
The focused build selects `sv` alone: the credential implementation is a header
included by `sv.c`; no companion loadable is required for these cases. Namespace,
privilege-drop, socket/path activation and notify protocol qualification remain
outside this logging/lifecycle test scope. There are no shared helper changes.

`tests/sol-sv-check.py BINARY` exercises binary and long records, unterminated
records, a nonseekable FIFO log, repeated invocations with an empty PATH,
stdout failure and recovery, FD balance, rotation at service-log open, exit and
signal policies, restart limits, finish arguments, oneshot idempotence, explicit
restart, disabled-service boot and reverse dependency shutdown/finish order. Capture producers write independent byte-count and
SHA-256 receipts after completing output. Tests also force failed log opens,
`/dev/full` write failures, a TERM handler writing beyond pipe capacity, and a
TERM-ignoring owned child. The harness adopts and reaps its supervisors and cleans
up only its own descendants.

Build `tests/sol-sv-build-fixtures.sh OUTPUT [ORIGINAL_SV_C]` through the build gate
to produce the short-write/EINTR shim and the ASan/UBSan runtime loadable. Set
`SV_TEST_WRITE_SHIM=OUTPUT/write-shim.so` for injection, or set
`BASH_ENV=OUTPUT/asan-env.sh`, preload the library named in
`OUTPUT/asan-library.txt`, and set `ASAN_OPTIONS=detect_leaks=0:abort_on_error=1`
and `UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1` for sanitizer checks.

The optional original-source argument also builds two small executables that
call the production timestamp framing function directly. Link-time section
collection discards unrelated loadable entrypoints. This measures framing and
copy/write costs separately from supervised-child scheduling; every output is
validated against the input after removing syntactically checked timestamp
prefixes. The copy control writes the identical input without timestamping.

`bench/sol-sv.py --binary BINARY --output REPORT --profile` runs through the bench
gate. It includes one warm-up and seven samples, records inherited CPU affinity,
source/binary/fixture hashes and versions, and checks every status and output.
The `sv-log` fixture and its 29 passes match the existing catalog case: 2,800,000
input bytes and the last 200 lines / 14,000 output bytes per call, compared with
GNU tail in the same shell. Timestamp capture cases are self measurements, with
no external supervisor ratio. `--framing-before OLD --framing-after NEW` selects
the isolated production framing comparison and copy control instead.

Size is checked when a service instance starts and all the time while it runs.
A timestamped log is written by the supervisor, which turns it over at the end of
a line (or in the middle of one when the file has twice the size). Without
timestamps the service itself holds the file open: the supervisor copies the
whole blocks at its beginning to `NAME.1` and takes them out of the file with
`FALLOC_FL_COLLAPSE_RANGE`, so nothing is lost while the service goes on adding
to the end; `NAME.1` may end within a line that goes on in the log. Where the
file system cannot do that (tmpfs), the rest is copied too and the file is
emptied; a line written in the instant between the two would be missing. When a
service writes faster than that, the copy ends 4 MiB behind the size that the log
had, and what is written after it until the file is emptied is lost. Only one
process at a time turns a log over (`log-lock` in the state folder). At the
start of an instance the log is renamed when no other instance writes to it,
else it is copied like that. A
readiness check, a notice and the finish hook only add to the log. What a service
with `# restart: never` leaves in the background has no supervisor, so its log is
not turned over. Files can exceed the threshold by what is written between two
looks, ten a second. Timestamping adds one UTC prefix per LF-delimited record, preserves
NULs and arbitrary payload bytes, and adds no terminating newline. A new service
instance begins a fresh timestamped record.

The implementation batches timestamped records into a 16 KiB output buffer,
handles short writes and `EINTR`, and uses a bounded pipe drain with readiness
polling. After a failed write to a timestamped log the supervisor
goes on draining, tries again with the next chunk and then notes in the log how
many bytes are missing at most. `once` fails; an asynchronous supervisor restarts
the service by its policy, and publishes `log-failed errno=...` when the log still
fails and there is no restart. Log open failures prevent service launch. Shutdown drains
while waiting for TERM, escalates to KILL after the `# stop-timeout:` of the service (90 seconds without one), and removes PID
state after reaping. Restart waits for the previous supervisor and finish hook
instead of relying on a one-second sleep.

Stream-tail records now carry byte lengths instead of using fixed 512-byte C
strings. Regular logs retain the reverse-read implementation already present in
the starting source. Empty regular logs use that path too. `-n 0` emits nothing;
malformed, negative and overflowing counts and unknown options fail with status
2. Names `.` and `..` are rejected.

Without timestamping, the service writes directly to its log and its exit status
reports its own write failures. Timestamped capture instead drains the service
pipe even after a sink error, so the child can finish writing its receipt while
`sv` separately reports log failure. Finish hooks retain their direct-output
contract; their exit status does not replace the service exit status.

Fresh starts publish `starting` before checking readiness and oneshot completion,
so a restart cannot consume the previous instance's `down`/`oneshot-ok` state.
Timestamped readiness-probe output and readiness after restart are covered by a
private executable check script.

Finish hooks now use the same explicit environment builder as run scripts. The
Bash executable's exec interposition discarded libc-only `SV_NAME` when the old
finish path called `execl`; the dependency-order oracle exposed two blank
finish names. The fix preserves both the service name and the exit-status
argument. Failed intermediate runs remain in the task's evidence directory.

`bench/sol-sv-paired.py --before OLD --after NEW --output REPORT` interleaves
both builds and GNU tail in one gated measurement. Capture variants launch the
same fixed service script/interpreter and reset both log and receipt before each
sample. This controls drift between separate build rounds. Both bench drivers
require at least seven samples and validate the warm-up too. The isolated copy
control emits fewer bytes than timestamp framing; it is a cost control, not an
equivalent-output reference. These file tests include no `fsync` or disk-durability
measurement.


While a readiness probe runs, the supervisor drains both the service and
probe log pipes. A probe can therefore depend on startup work that follows
service output larger than pipe capacity. `tests/astra-sv-readiness.py BINARY`
checks that dependency and the complete captured bytes in private directories.
