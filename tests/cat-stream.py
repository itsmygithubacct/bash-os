"""Check that cat delivers each short read while its input is still open."""
import os
import select
import subprocess
import sys

def check(shell, options, expected):
    with subprocess.Popen([shell, "-c", 'exec 2>&1; cat "$@"', "test", *options],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
        try:
            proc.stdin.write(b"one|two")
            proc.stdin.flush()
            ready = select.select([proc.stdout], [], [], 2)[0]
            actual = os.read(proc.stdout.fileno(), 4096) if ready else b""
        finally:
            proc.stdin.close()
        rest = proc.stdout.read()
        rc = proc.wait()
        print(options, "before EOF", actual, "after EOF", rest, "status", rc)
        return actual == expected and not rest and rc == 0

if __name__ == "__main__":
    sys.exit(not all([check(sys.argv[1], args, expected) for args, expected in [
        ([], b"one|two"), (["-u"], b"one|two"), (["-n"], b"     1\tone|two")]]))
