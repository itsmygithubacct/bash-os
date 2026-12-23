# Historical deferral review

The migration review is complete. The original 600 scenarios are preserved in the
[obligation ledger](../tests/parity-vm/deferrals.json), together with their
reviewed requirements, evidence links and specific remaining gaps. The
[execution review](data/parity-0.1.3-deferrals.json) reconciles those links against
saved static and dynamic VM runs of the frozen candidates. The
[release qualification](parity-vm.md#013-release-qualification) in the VM guide
records how the same topics resolve on the 0.1.3 release binaries.

Subsequent [ordinary-fixture topic resolution](parity-vm.md#follow-up-topic-resolution)
resolves 574 of those topics on each release binary. The current ledger includes
the ported fixture definitions; the frozen migration and release records below
retain their original evidence and counts.

The review covers 578 of the 600 topics on both frozen builds: static 300 PASS / 278 FAIL;
dynamic 301 PASS / 277 FAIL. The other 22 retain unresolved requirements: 21 have partial
coverage and 1 has none. These are topic counts, not additional behavioral test results. Every unresolved requirement in them, 34 in all, is a
[concrete limit](#concrete-limits) that no available fixture can exercise.

The syslog review adds bounded three-record FIFO observations for startup, SIGHUP and periodic replay on both builds. Sender attribution is inferred from pinned serial source and isolated networking; HUP was queued while the daemon was stopped.

The broker review includes bounded default and 250 ms idle observations. Nominal durations fall within the measured brackets; strict nominal lower bounds and a 60,000 ms idle wait were not measured. Both builds also preserved four distinct blocks across partial writes.

The SQLite review recorded a locking failure on both builds: the second candidate writer began while the first held its transaction. That case opened the database the default way, which is lock-free; it now opens with `--locking` and sees the contention. The explicit no-locking case passed. These observations do not establish concurrent-commit behavior or a numeric candidate SQLite error code.

The scrub review adds seeded history pruning, explicit dropped counts, exact prompt-command restoration and private-history observations on both builds. Earlier reached failures remain visible. PTY writes establish delivered input; exact application read syscalls were not traced.

The DNS review adds the missing response-rate-limit slip observation. Received truncated replies and server counters support the bounded result; packet ingress and ordering were not independently traced. Earlier zone-selection, TSIG and DoH failures remain visible.

The mlock invalid-input review verifies nonzero status and stderr for all six cases on both builds. Existing invalid-input evidence remains, and this does not establish the separate all-operation requirements.

The watch error review records early exit on both builds before the interactive prompt and key handling. The candidate failures retain the ptrace timing qualification; the reference waits and exits after a key. [Detailed scope](watch-terminal-error-evidence.md) explains the bounded acceptance.

The top review records missing sort prompts on both builds, with later sort input unreached. Delay input and three FIFO redraw samples passed. The redraw interpretation is source-bound; timeout cleanup does not establish a natural-exit or terminal-restoration failure. Paired frozen `--once` captures add partial observations of load, displayed process count and memory/swap fields; uptime, aggregate CPU, broader task counts, `-b`/`--batch`, sorting, PID ties and row caps remain unverified.

The namespace review completes mount operations using native controls, recorded mount options and file effects inside a mapped user namespace. Bind-remount flags are source-bound. Future PID/time observations and the repeated PID request add partial unshare coverage; its other gaps remain.

The LPR and LSOF review completes three topics. Cancellation passes with signal observations bounded to six monitored syscall forms during the filtered process lifetime. Explicit file and stdin submissions retain exact backend arguments and bytes; bare-form submission failures remain. LSOF adds exclusion of a visible witness owned by another UID. Earlier submission and filtering failures remain FAIL on both builds.

The clock review includes synthetic returns injected at compiled callsites;
these observations do not establish what the kernel, vDSO or libc returned.
The future-fraction case expected `-0.100000000` and failed on both builds,
which printed `-1.900000000`. The `now-clock-error` case is a supporting
control and is not counted as requirement evidence.

The hwclock effects review records positive and negative drift correction and fractional remainder handling on both builds using a synthetic RTC. It also adds partial system-to-RTC and failure-path evidence. System time is bracketed; RTC and clock effects are synthetic. Injected close EIO skips the real close and does not establish descriptor cleanup after a real close failure.

The hwclock calendar review verifies raw display and UTC conversion for fixed synthetic RTC inputs on both builds. Malformed adjtime inputs were rejected before RTC open; valid LOCAL, mode-line whitespace and missing-file defaults remain partial. The RTC and clock replies are synthetic and do not establish physical RTC or system-clock changes.

The SU review adds absent-device fail-closed and injected fork/wait error observations on both builds. The no-exec observer acknowledges a non-dumpability request without applying it; the owned-child reap establishes collection, not a successful child operation. Earlier SU evidence remains.

The namespace review adds six separate native controls supporting the existing unshare inode comparison; no simultaneous six-namespace invocation is claimed. Unsupported-namespace EINVAL remains unobserved.

The UCLAMP follow-up adds builtin dispatch, owned-task queries and bounded three-TID preflight observations on both builds. The static all-tasks poweroff request remains 255 under its exact lifecycle disposition; its SSH failure cause is unobserved. Earlier setter gaps and failures remain.

The strace summary review checks both `-c` and `--summary` against a fixed x86_64 syscall sequence. Direct execution and a separate native ptrace observer verify the tracee before each case. Both frozen builds suppress per-call records and report one call for each of four syscalls, with one `openat` error. Timing columns are not compared, and these observations do not validate later source repairs.

The strace execution review records two failures on both frozen builds: an exec event splits a syscall record across physical lines, and `write` displays its buffer address instead of quoted data. Exit-status propagation, output-file routing, preserved stdout and named/numeric syscall filters pass. Every trace event is accounted for; semantic assembly supports those independent properties while the original physical-line failure stays visible.

The strace child-follow review checks one owned fork in both modes on each frozen build. With `-f`, tagged child calls are present; without it, the complete trace contains parent records only. Direct and native controls establish each invocation, and the raw audit verifies unique result attribution, child exit before reaping, ECHILD on a second wait and parent status 42. Physical-line failures remain separate observations; no GNU output or general signal-delivery parity is claimed.

The ncdu boundary review checks both `-x` and unrestricted traversal in a private user and mount namespace. Both builds count only local allocated blocks with `-x` and include the nested filesystem without it. Independent file accounting, GNU du and per-invocation metadata and traversal controls qualify the observations. Raw inotify records observe successful opens/accesses on two watched directories in the quiescent guest; they do not attribute events to a PID or observe failed opens and arbitrary metadata probes.

The killall5 dry-run review checks read-only target selection in a confined synthetic proc tree on both builds. The seven cases cover session and self exclusion, empty command lines, omit lists, malformed or disappearing entries and exit statuses. A live supervisor witness binds the nonleader caller to its actual session. Signal-denial controls protect the fixture; they do not establish signal-delivery behavior or a complete syscall trace. The disappearance case exercises one bounded schedule.

The SFTP navigation review adds complete native BASHSSH1 request and response frames for the selected-directory listing, checked against a tree-backed OpenSSH control on both builds. Escaped paths pass; quoted cd sends a malformed command and still fails. The quoted case never reaches the intended listing. Earlier session evidence remains, while binary upload/download gaps are unchanged. These local fixture transports do not establish SSH authentication, encryption or path confinement. The BASHSSH1 protocol has since been taken out of `sftp`, and the cases for it with it; `suites/sftp-over-ssh.json` has the same steps over ssh, with a login by key and a server that sees only its own folder.

The Bash I/O network review exercises address and route operations inside a mapped network namespace, with independent native controls, complete marked ioctl traces and before/after snapshots. The route cases pass. A malformed mask is rejected only after the address ioctl succeeds and changes the interface, so the original validation-before-ioctl requirement fails on both builds. The historical note describing partial mutation is retained alongside that literal requirement; it does not turn the failure into a pass. Earlier setup errors remain unqualified.

The strace attachment review observes both existing threads attached before release on each build, followed by a worker held in a candidate-owned tracing stop for more than four seconds. The later stall remains FAIL and does not negate the earlier attachment observation. Fixture completion after killing the tracer does not prove natural exit under tracing. Raw case failure labels also appear on their linked requirements; the assertions distinguish the observed phases.

The PTY broker history review preserves the exact successful raw-history case and its pinned helpers. Both builds return the fixed raw bytes, deliver only subsequent output to a late attachment, and report matching attached/gap offsets. Other lifecycle cases remain unresolved: a possible descriptor collision prevents attributing an observer receive failure to the product, and the cleanup observations do not establish descendant reaping before builtin return.

Paired frozen PTY captures add partial attribution for child exit/cleanup and role/handle scope. They preserve 31 fixed output bytes before the exit event, native and candidate status 37, and a later `running=0` status. Cleanup shows only the later absence of one owned child after a successful terminate call. One observe attachment receives the fixed 32,813-byte stream at contiguous offsets. Descendant reaping before return, broader child cleanup, controller permissions, observer limits, detach, stale handles and cross-process scope remain unverified; both topics remain unresolved.

The process-record review adds seven paired observations for malformed stat records, a PID disappearing after enumeration, empty lists, counter rollback, guest accounting and new/reused PIDs. All pass their bounded predicates. Malformed status and cmdline behavior remains untested, so the original topic stays partial. The native guard descriptor and group-anchor cleanup are source-bound; offline parser checks reconstruct the pinned inputs from source rather than claiming those bytes were retained by the guest.

The password-prompt review adds synthetic set-success and confirmation-mismatch observations, including unchanged account files on rejection and exact terminal restoration after natural exit. Earlier EOF/EIO evidence remains. Echo during successful or mismatched reads and Ctrl-C restoration are still unqualified. The change-prompt case has a synthetic-input substring collision with the prompt itself; its raw failure is retained without attributing it to the product, and that case is excluded from the published runnable subset.

The DHCP server review adds offline subnet selection by giaddr, verbatim option 82 echo, persisted commit leases and commit-hook behavior. Failing or missing hooks preserve the complete ACK reply. Both builds omit the label-length byte in PXE menu suboption 9, which remains FAIL. Negative-vendor next-server gating, live serve exchanges, DECLINE/RELEASE, relay delivery and proxy sockets remain unresolved; these partial topics are not counted as full migrations.

The network, service and mount review completes 33 topics on both builds. `ip` address, link, route, rule, neighbour, query and batch changes are compared with iproute2 in a mapped network namespace. `bashmount` mount, bind, remount and unmount flags are compared with util-linux, with the mount and umount2 arguments recorded by a seccomp notifier. DHCP, DHCPv6 and DHCP server exchanges are decoded by independent RFC codecs from frames exchanged with local peers. `top` batch output is checked against a private proc tree encoded from proc(5). Fourteen topics pass: the DHCP discover/offer/request/ack and release flows, DHCPv6 solicit, the DHCP server decline/release/hook and serve exchanges, both DHCPv6 server topics, `ip` address and link changes, all three `bashmount` topics, the rngseed save transaction and the `top` proc-record lifecycle. Nineteen record reached failures on both builds, including `ip` batch quoting and failing-line diagnostics, DHCP inform and renew, the PXE menu suboption, live firewall state and the `top` batch header. The frozen builds have no `uv` builtin, so its five topics fail against the documented interface; the jq, Perl and Python wrapper topics also fail. All failures remain FAIL.

The second review completes 77 more topics on both builds, 38 passing and 39 failing, with no result differing between builds. Root-only requirements (credential drops, real setuid transitions, kernel modules, the system clock) ran as `privilege: root` fixtures in disposable guests on a rented host; everything else ran unprivileged or in mapped user namespaces. Passing topics include all five `ping` topics, the `sv` service lifecycle, readiness, activation and privilege topics, `pkill` default, regex and signal-name selection, `killall` controlled delivery, `ptybroker` child exit and handle scope, the `doas`, `sudo`, `su`, `cred` and `nice` root credential paths, and `netids`. Failing topics include the ACME client lifecycle, which the frozen builds do not implement and which was run against a local RFC 8555 mock, `wg` kernel apply and show, `fail2ban` ban state and reload, `bashkmod` module transitions, the `git` remote protocol and signing workflows, `sshd` authentication and configuration policy, `rsync` daemon protocol, `sftp` binary transfer, `nano` spell helper and `nano2` piece tables, `tput`, `vi`, `whiptail` and `slabtop` terminal behavior, and DNS DoT/DoH and transfer polling. Requirements whose observable needs the `/dev/bashos-auth` kernel authority remain unresolved: no implementation of that authority is available to exercise.

The third review completes 9 more topics on both builds, 4 passing and 5 failing, with no result differing between builds. Passing topics are `cluster` argument validation (a seccomp user-notification log shows no network system call for malformed ping targets), `expect` secret delivery without crypto support, `ns unshare` refusals from a multithreaded caller, and the root `cron` system-user drop. Failing topics are `fw` set persistence against kernel ipset and nftables state on an extended guest image, `ss` rendering of synthetic proc tables, `wg show` of a device after a real handshake between namespaces, `claude update` package selection and reload, and `passwd` prompts, where Ctrl-C leaves terminal echo disabled. Requirements whose observable is produced by the `/dev/bashos-auth` kernel authority (in `auth`, `sudo`, `su`, `doas`, `login`, `passwd` and `sshd`) and the SELinux transition in `ns` are recorded with that limit as their gap: no implementation of the authority, and no SELinux-enabled guest kernel, is available to exercise.

The fourth review completes 48 more topics, 25 passing and 23 failing on the static build; `fdisk` kernel partition re-reading failed on the static build only, which the fifth review traced to a fixture race, and no other result differs between builds. Block-device topics (`blkid`, `fdisk`, `fsck`, `mkfs`, `lsblk`, `fstrim`, `lsattr`, `dmsetup` udev handling, `fincore` cache states) ran as `privilege: root` fixtures on loop and device-mapper devices in rented disposable guests. Process-selection topics (`pgrep`, `pidof`, `pkill`, `killall`, `killall5`) and `screen` sessions signal only processes the case creates. Fault paths without a reference implementation use seccomp user notification to inject errors (`close` failures in `blockdev` and `mkfs`, allocation failures in `clip`, `ESRCH` in `killall5`), and `termpixel_pong` runs against a virtual clock answered through the same mechanism, compared frame by frame with an independent model. An extended guest image adds `dialog`, GNU `sharutils`, `kitty` with a software renderer, ipset, nftables and WireGuard tools as references. Failing topics include the `audit` netlink client, `bashkmod` module transitions, `dns` DNSSEC validation, `more` and `dialog` interactive keys, `uudecode` invalid input, `write` delivery, and several `pgrep` and `killall` option and output forms. Requirements that need an AVX2-masked guest CPU, physical terminal hardware, a kernel with utilization clamping or SELinux, NUL bytes in a shell word, or the `/dev/bashos-auth` kernel authority are recorded with that limit as their gap.

The fifth review completes the migration. Five more topics carry complete evidence. `dmsetup` error reporting and response-buffer growth on device-mapper devices, a live `screen` remote attach through a fixture-owned loopback SSH peer, and the `w` uptime header compared with procps `w` fail on both builds. `gpu` shader rendering, canvas retention, compile errors and DMA-BUF frame handoff run in a guest image with Debian's generic kernel, the vgem driver and Mesa's software GLES runtime; they pass on the dynamic build, and the static build refuses native GPU contexts by design. A guest image that boots with SELinux as the active security module (permissive, with the stock policy loaded) completes `ns` LSM transitions: an on-exec request moves the child into a policy-allowed domain on both builds, and as root a runtime-loaded test domain confines the child once enforcement is switched on around the check. Two earlier build differences were fixture timing faults. The `fdisk` partition-table cases now wait for udev between steps, and the `cluster` heartbeat observer records a roster change after reading it; both topics pass on both builds in three repeats each. Every remaining requirement is listed under [Concrete limits](#concrete-limits) with its reason.

A historical case becomes `MIGRATED` only when every requirement has an explicit
assertion and valid execution evidence on both builds. Its replacement cases
remain ordinary behavioral results. `MIGRATED` is an index entry, never another
passing test. A demonstrated candidate failure can retire an unexecuted
scenario; the failure stays visible. An invalid reference, missing execution,
skip, changed fixture or partially covered requirement cannot retire it.

The remaining entries distinguish missing fixture work from concrete limits.
Examples include unimplemented protocol peers, privileged block-device setup,
optional builtins absent from these builds, and NUL input that a shell-word-only
interface cannot represent. A private PTY, loopback socket or owned child process
is already available; needing one is no longer a reason by itself to defer work.

Each ledger entry retains its original purpose and reason, so changing the
description cannot silently narrow a compound scenario. Current reasons replace
historical claims about unavailable VMs or permission to use isolated fixtures.
Coverage labels describe asserted requirements, not the presence of a `covers`
annotation or a related smoke check.


## Concrete limits

34 requirements in 22 topics cannot be exercised by any available fixture: mapped user namespaces, seccomp user notification, time namespaces, root fixtures in disposable guests, an extended guest image, a generic-kernel image with the vgem driver and Mesa, an SELinux-booted image, and independent models were all considered first. Each requirement keeps its reason as its gap in the ledger, and [the limit list](data/parity-0.1.3-limits.json) repeats them. These topics stay unresolved; a limit is not a passing or failing result.

- **The observable is produced by the `/dev/bashos-auth` kernel authority, which no available kernel implements** (27): `auth/authority-policy-audit-and-child-flow` r3, r4, r5; `auth/device-abi-and-fd-lifecycle` r4; `auth/pty-sealed-secret-lifecycle` r3, r4; `auth/synthetic-login-and-token-mint` r2, r4; `doas/authority_policy_and_verification` r4; `login/credential-transition-deferred` r2; `login/interactive-auth-session-deferred` r6; `passwd/password_hash_updates` r5; `passwd/password_verification_lockout` r5; `sshd/authentication-authorization` r7; `su/credential-transition` r1, r2, r3; `su/private-account-lookup` r1; `sudo/authority-command-authorization` r1, r2, r3, r4; `sudo/sudoedit-safe-copyback` r1, r2, r4; `sudo/timestamp-validation-flows` r1, r2. In 0.1.4 the production `-v2` modules implement the authority: the eighteen rows of these that were still open in the 0.1.4 ledger are exercised by `qualification-authority-v2.json` and the passwd kernel-secret cases in root guests that load the modules themselves ([authority routes](authority-routes.md)).
- **The guest kernel lacks the feature** (1): `uclampset/defer_system_files` r5.
- **Physical hardware is required** (1): `tput/hardware-init-reset` r4.
- **The code path cannot be reached in the released x86-64 builds** (3): `bashpoll/signalfd-ownership` r5; `vec/simd-cross-cpu-backends` r4; `wgetch/escape-timing` r4.
- **The interface cannot carry the input or state** (2): `dmesg/live-ring-buffer` r3; `utf8/unicode17-exhaustive-grapheme-reference` r3.

Validate the ledger without executing a candidate:

```sh
python3 tests/parity-vm/deferrals.py
```

Reconcile it with private raw evidence:

```sh
python3 tests/parity-vm/deferrals.py --evidence evidence-config.json \
  --output deferral-results.json
```

The configuration names the static and dynamic binaries and the exact run,
group and case selections to use. Repeated attempts replace earlier records;
ambiguous duplicate selections are rejected. Reconciliation checks candidate
and payload hashes, completed VM provenance, guest identity, absence of shared
host mounts, the network canary and overlay disposal. The report records hashes
of the summary, provenance, payload and raw evidence for every selected run.

Fixture definitions are compared with the definitions saved in each payload.
Shared fixture helpers declare `helpers_sha256`; their contents are checked both
in the checkout and in archived payloads. Normative references pin their evaluator
and data files. Old passing evidence cannot qualify a changed definition.

Keep raw archives, transport credentials and guest disks outside the checkout.
The public review contains references and hashes, not those private artifacts.
