# netstat

`loadables/netstat.c` agrees with the `netstat` of net-tools 2.10 in Debian 13:
the sockets, `-r`, `-i`, `-g`, `-M` and `-s`, with `-n`, `-N`, `-W`, `-e`, `-ee`,
`-o`, `-p`, `-l`, `-a`, `-c`, `-v`, `-4`, `-6` and the long names. It reads only
the tables of `/proc/net` and needs no other command of bash-os. The routes are
shown by the code of `route` (`common/net-routes.h`), the interfaces by that of
`ifconfig` (`common/net-interfaces.h`).

As in Debian, a table that the kernel does not have is an error only when it is
asked for by name, and rows that make no sense are reported and left out. Not
taken over are the garbage that Debian prints for SCTP over IPv6, and the
address families that Linux no longer has (AX.25, NET/ROM, IPX and so on): they
are named as not supported. A failed write gives status 1, and the next call in
the same shell works.

```sh
bash tests/sol-netstat-build-fixtures.sh "$EVIDENCE"
python3 tests/sol-netstat-behavior.py --binary out/bash \
  --shim "$EVIDENCE/shim.so" --output "$EVIDENCE/correctness.json"
NET_REFERENCE=DIR python3 tests/net-tools-smoke.py out/bash
```

`tests/net-tools-smoke.py` runs the same options with Debian's program (found in
`DIR` when it is not installed) on sockets, routes and interfaces of a private
namespace.

## Independent fixtures

The correctness script creates its own IPv4/IPv6 loopback TCP listeners and
connections, bound and connected UDP sockets, and private pathname Unix
listeners/connections. Host output is selected only by exact owned endpoint
pairs and the creator's PID/FD. Other host records never establish coverage or
become expected output. TCP listen backlog and empty queues are asserted. `--live-only` runs these
checks without a shim; `--no-live` confines a run to deterministic fixtures.

The preload shim supplies `/proc` files of the test to the production code. It
does not replace any reader, option parser, filter, process search or display.
Its private folder has known inode-to-PID/FD pairs and one directory that may
not be read. Malformed rows, missing tables, repeated calls and descriptors that
stay open have separate assertions. Every case gets a pass/fail result; the
program exits nonzero if any case fails.

The ASan/UBSan build compiles the same source into a shared loadable and
loads its `bashnetstat` entry into the selected Bash. A shell function supplies
the public `netstat` name. Set `BASH_ENV` to the generated `sanitize-env.sh`,
preload the recorded ASan runtime, set `ASAN_OPTIONS=detect_leaks=0:abort_on_error=1`
and `UBSAN_OPTIONS=halt_on_error=1`, then run the same Python suite. Bash's own
lifetime allocations are outside this targeted sanitizer scope; the
descriptors are checked separately in the persistent shell.

## Measurement method

The benchmark has an independent complete-output oracle for a seven-record
snapshot (TCP, TCP6, UDP and Unix) and a 10,000-record connected IPv4
proc table. The large table selects exactly those 10,000 rows, with no host rows,
no endpoint wildcards and no unverified count-only acceptance. Each batch uses
ten invocations in one shell with an empty PATH. Every invocation must succeed;
the entire repeated output is compared byte for byte after each batch.

One validated warmup precedes seven samples. The report records the fixed CPU
affinity, fixture hashes, exact options, reset rules, compiler/Bash/Python/kernel
versions, source and binary hashes, output hashes, work counts and all samples.
These are syscall-fixture wall times including shell startup and captured
output. There is no external ratio, live-host throughput claim or speedup claim.
Failed correctness cases are not benchmarked.
