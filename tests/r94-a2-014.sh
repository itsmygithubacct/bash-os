#!/bin/bash
# r94-a2-014: patch's questions ("File to patch:", "Skip this patch? [y]",
# "Assume -R? [n]", "Apply anyway? [n]") read the reply from the terminal,
# as GNU patch 2.8 does, because standard input is usually the patch. They
# used to read nothing: the defaults were printed and the patch skipped.
# With no terminal (or messages not going to one, outside --posix) the
# defaults are taken as before; -t and -f never ask. Expected values are
# GNU patch 2.8 results. Each case runs in a pty and answers a prompt only
# once its text has appeared.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C TZ=UTC0
command -v python3 >/dev/null || { echo 'SKIP: python3 is required'; exit 0; }
if ! "$bash" --noprofile --norc -c 'enable patch 2>/dev/null; [[ $(type -t patch) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no patch builtin'; exit 0
fi
d=$(mktemp -d /tmp/r94-a2-014.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
python3 -I - "$bash" "$d" <<'PY'
import os, pty, select, subprocess, sys, time

bash, d = sys.argv[1], sys.argv[2]
w = os.path.join(d, 'w')
passed = failed = 0

def ok(cond, label, detail=''):
    global passed, failed
    if cond:
        passed += 1; print('  PASS  ' + label)
    else:
        failed += 1; print('  FAIL  %s %s' % (label, detail))

def setup():
    subprocess.run(['rm', '-rf', w], check=True)
    os.mkdir(w)
    def put(name, text):
        with open(os.path.join(w, name), 'w') as f: f.write(text)
    put('o.txt', '1\n2\n3\n')
    put('p.diff', '--- a/zz.txt\n+++ b/zz.txt\n@@ -1,3 +1,3 @@\n-1\n+one\n 2\n 3\n')
    put('r.txt', 'one\n2\n3\n')     # r.diff already applied
    put('r.diff', '--- r.txt\n+++ r.txt\n@@ -1,3 +1,3 @@\n-1\n+one\n 2\n 3\n')
    put('ex.txt', 'x\n')
    put('c.diff', '--- /dev/null\n+++ ex.txt\n@@ -0,0 +1 @@\n+x\n')

def read(name):
    try:
        with open(os.path.join(w, name)) as f: return f.read()
    except OSError: return None

def run(script, steps=()):
    """Run SCRIPT under the built bash in a pty in W; for each (WAIT, SEND)
    wait until WAIT has appeared in the output, then type SEND."""
    pid, fd = pty.fork()
    if pid == 0:
        os.chdir(w)
        os.execv(bash, [bash, '--noprofile', '--norc', '-c', script])
    buf = b''
    def pump(until=None, limit=10.0):
        nonlocal buf
        end = time.time() + limit
        while time.time() < end:
            if until is not None and until in buf.decode('utf-8', 'replace'): return True
            r, _, _ = select.select([fd], [], [], 0.05)
            if r:
                try: chunk = os.read(fd, 65536)
                except OSError: return until is None
                if not chunk: return until is None
                buf += chunk
        return False
    for wait, send in steps:
        if not pump(wait): break
        time.sleep(0.2)          # the reader is blocked in read(2) by now
        os.write(fd, send.encode())
    pump(None, 15.0)
    _, st = os.waitpid(pid, 0)
    os.close(fd)
    return buf.decode('utf-8', 'replace').replace('\r\n', '\n'), os.waitstatus_to_exitcode(st)

P = 'builtin patch '

# The case from the finding: the reply names the file.
setup()
out, _ = run(P + '-p1 < p.diff; echo rc=$?', [('File to patch: ', 'o.txt\n')])
ok('File to patch: o.txt\npatching file o.txt\nrc=0' in out and read('o.txt') == 'one\n2\n3\n',
   'File to patch: takes the name from the terminal', repr(out[-200:]))

# A missing name, n to skipping, then a good name; GNU keeps the line as typed.
setup()
out, _ = run(P + '-p1 < p.diff; echo rc=$?', [('File to patch: ', 'nope\n'), ('Skip this patch? [y] ', 'n\n'),
                                         ('File to patch: ', 'o.txt\n')])
ok('nope: No such file or directory' in out and 'patching file o.txt\nrc=0' in out and read('o.txt') == 'one\n2\n3\n',
   'a missing name is reported and the question asked again', repr(out[-300:]))
setup()
out, _ = run(P + '-p1 < p.diff; echo rc=$?', [('File to patch: ', ' o.txt\n'), ('Skip this patch? [y] ', '\n')])
ok(' o.txt: No such file or directory' in out and 'Skipping patch.\n1 out of 1 hunk ignored\nrc=1' in out
   and read('o.txt') == '1\n2\n3\n', 'the reply is not trimmed; an empty reply skips', repr(out[-300:]))

# End of file at the terminal.
setup()
out, _ = run(P + '-p1 < p.diff; echo rc=$?', [('File to patch: ', '\x04'), ('Skip this patch? [y] ', 'y\n')])
ok('File to patch: EOF\nSkip this patch? [y] y\nSkipping patch.' in out and 'rc=1' in out, 'EOF at the terminal', repr(out[-300:]))

# Assume -R? y reverses the patch (a backup is made: the forward try failed).
setup()
out, _ = run(P + 'r.txt < r.diff; echo rc=$?', [('Assume -R? [n] ', 'y\n')])
ok('Reversed (or previously applied) patch detected!  Assume -R? [n] y\nrc=0' in out
   and read('r.txt') == '1\n2\n3\n' and read('r.txt.orig') == 'one\n2\n3\n', 'Assume -R? y', repr(out[-300:]))
# No, then Apply anyway? y: the hunk fails and goes to the .rej.
setup()
out, _ = run(P + 'r.txt < r.diff; echo rc=$?', [('Assume -R? [n] ', '\n'), ('Apply anyway? [n] ', 'y\n')])
ok('Apply anyway? [n] y\nHunk #1 FAILED at 1.\n1 out of 1 hunk FAILED -- saving rejects to file r.txt.rej\nrc=1' in out
   and read('r.txt') == 'one\n2\n3\n' and read('r.txt.rej') is not None, 'Apply anyway? y', repr(out[-300:]))
# No and no: skipped.
setup()
out, _ = run(P + 'r.txt < r.diff; echo rc=$?', [('Assume -R? [n] ', 'n\n'), ('Apply anyway? [n] ', 'n\n')])
ok('Apply anyway? [n] n\nSkipping patch.\n1 out of 1 hunk ignored -- saving rejects to file r.txt.rej\nrc=1' in out
   and read('r.txt') == 'one\n2\n3\n' and read('r.txt.orig') is None, 'Assume -R? n, Apply anyway? n', repr(out[-300:]))
# The questions are shown and asked under -s too.
setup()
out, _ = run(P + '-s r.txt < r.diff; echo rc=$?', [('Assume -R? [n] ', 'y\n')])
ok(out.endswith('Reversed (or previously applied) patch detected!  Assume -R? [n] y\nrc=0\n') and read('r.txt') == '1\n2\n3\n',
   '-s still asks', repr(out[-300:]))
# A creation of a file that exists: y removes it.
setup()
out, _ = run(P + '< c.diff; echo rc=$?', [('Assume -R? [n] ', 'y\n')])
ok('which already exists!  Assume -R? [n] y\npatching file ex.txt\nrc=0' in out and read('ex.txt') is None,
   'would create ... Assume -R? y', repr(out[-300:]))

# Messages not going to the terminal: no question is read, defaults apply.
setup()
out, _ = run(P + '-p1 < p.diff > log; echo rc=$?')
ok(out == 'rc=1\n' and read('log').endswith('File to patch: \nSkip this patch? [y] \nSkipping patch.\n1 out of 1 hunk ignored\n'),
   'stdout not a terminal: defaults', repr(out) + repr(read('log')))
# ... except with --posix, which reads the terminal anyway.
setup()
out, _ = run(P + '--posix -p1 < p.diff > log; echo rc=$?', [('', 'o.txt\n')])
ok('rc=0' in out and read('o.txt') == 'one\n2\n3\n' and read('log').endswith('File to patch: patching file o.txt\n'),
   '--posix reads the terminal', repr(out) + repr(read('log')))

# Batch modes never ask, even with a terminal.
setup()
out, _ = run(P + '-t r.txt < r.diff; echo rc=$?')
ok(out == 'patching file r.txt\nReversed (or previously applied) patch detected!  Assuming -R.\nrc=0\n', '-t assumes -R', repr(out))
setup()
out, _ = run(P + '-f -p1 < p.diff; echo rc=$?')
ok(out.endswith('No file to patch.  Skipping patch.\n1 out of 1 hunk ignored\nrc=1\n'), '-f does not ask', repr(out))
setup()
out, _ = run(P + '-N r.txt < r.diff; echo rc=$?')
ok('patch detected!  Skipping patch.\n' in out and 'Assume' not in out and 'rc=1' in out, '-N does not ask', repr(out))

# No terminal at all: unchanged transcripts.
setup()
def plain(args, stdin):
    with open(os.path.join(w, stdin)) as f:
        p = subprocess.run([bash, '--noprofile', '--norc', '-c', P + args], stdin=f, cwd=w,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True, timeout=30)
    return p.stdout.decode(), p.returncode
out, rc = plain('-p1', 'p.diff')
ok(rc == 1 and out.endswith('File to patch: \nSkip this patch? [y] \nSkipping patch.\n1 out of 1 hunk ignored\n'),
   'no terminal: File to patch defaults', repr(out))
out, rc = plain('r.txt', 'r.diff')
ok(rc == 1 and out.endswith('Assume -R? [n] \nApply anyway? [n] \nSkipping patch.\n'
                            '1 out of 1 hunk ignored -- saving rejects to file r.txt.rej\n'),
   'no terminal: Assume -R defaults', repr(out))

print('r94-a2-014: %d passed, %d failed' % (passed, failed))
sys.exit(1 if failed else 0)
PY
