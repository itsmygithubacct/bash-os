# How su is tested

`su` has two routes. A user without root's rights reaches the service
`su --serve`; [password-service.md](password-service.md) describes it. Root
needs no service: `su` starts the program from a child of its own, after the
kernel authority has agreed.

| Test | What it covers |
| --- | --- |
| `tests/su-service.py` | Both sides of the service with real account files, passwords, uids and pseudo-terminals in a user namespace: who may become whom, what the program gets, signals, terminal, limits, requests that a client should not send |
| `tests/passwd-service-sanitize.sh out/bash su` | The same on a build for AddressSanitizer and UBSan |
| `tests/sol-su-check.py --fixture` | Root's route on a fixture: the production source with account files, `/dev/bashos-auth` and the credential calls replaced |
| `tests/sol-su-check.py --shell` | The builtin in a native shell: options, names, help, repeated calls |

The fixture checks the fields of the token requests and that they are wiped,
the order of `setgroups`, `setresgid` and `setresuid`, that nothing runs when
one of these steps fails, the arguments, environment, directory, signals and
descriptors of the program, and its exit status.

```sh
python3 tests/sol-su-build.py OUTPUT/fixture
python3 tests/sol-su-build.py OUTPUT/sanitize --sanitize
python3 tests/sol-su-check.py --fixture OUTPUT/fixture/fixture --shell out/bash
ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 UBSAN_OPTIONS=halt_on_error=1 \
  python3 tests/sol-su-check.py --fixture OUTPUT/sanitize/fixture
python3 bench/sol-su.py --binary OUTPUT/fixture/fixture --runs 7 --passes 32 --output OUTPUT/timings.json
```

Not covered: the live kernel authority. `/dev/bashos-auth` exists only in an
image, and the second version of its interface (`/dev/bashos-auth-v2`) is
tested by [authority-routes.md](authority-routes.md).
