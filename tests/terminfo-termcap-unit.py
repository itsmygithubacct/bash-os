#!/usr/bin/env python3
"""r97-a2-001: unit checks for lib/termcap reading compiled terminfo.

Usage: terminfo-termcap-unit.py BUILD-TREE

Compiles BUILD-TREE/lib/termcap/termcap.c and tparam.c (as patched by
patches/terminfo-termcap.patch) with a small driver, under ASan and
UBSan when the compiler supports them, so the checks reach the patched
code whichever termcap library the shell itself links. It checks:

- a string readline outputs that starts with a digit, '.' or '*' reaches
  the terminal intact through tgetstr and tputs (tputs reads such a
  prefix as padding), while key strings and the pad character are left
  as they are;
- an empty, truncated or corrupt entry earlier in the search path is
  skipped and a later valid one is used (the hex layout too);
- terminfo files are opened with O_NONBLOCK, O_NOCTTY and O_CLOEXEC;
- an unknown TERM searches each terminfo directory once, with TERMCAP
  unset, naming a missing file, or naming a file without the entry;
- a TERMCAP entry or file still wins over terminfo;
- mutated entries load without sanitizer reports or tgetstr overruns.
"""
import importlib.util
import os
from pathlib import Path
import random
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('wrap', HERE/'readline-terminfo-wrap.py')
wrap = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wrap)
compiled_entry = wrap.compiled_entry

DRIVER = r'''
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int tgetent (char *, char *);
char *tgetstr (char *, char **);
int tputs (char *, int, int (*) (int));
char *tgoto (char *, int, int);
extern char *BC, *UP;

static FILE *log_file;

/* termcap.c is compiled with -Dopen=ti_test_open. */
int
ti_test_open (const char *path, int flags, ...)
{
  va_list ap;
  int mode, want = O_NONBLOCK | O_NOCTTY | O_CLOEXEC;

  va_start (ap, flags);
  mode = va_arg (ap, int);
  va_end (ap);
  if (log_file)
    fprintf (log_file, "open %d %s\n", (flags & want) == want, path);
  return open (path, flags, mode);
}

static int
out (int c)
{
  printf ("%02x", c & 0xff);
  return c;
}

int
main (int argc, char **argv)
{
  char *tb = malloc (4080), *sb = malloc (2032), *p = sb;
  int i, r;

  if (argc > 2 && strcmp (argv[1], "fuzz") == 0)
    {
      static char *caps[] = { "@7", "BD", "BE", "DC", "E3", "IC", "PE", "PS",
        "ce", "cl", "cr", "dc", "ei", "ho", "ic", "im", "kD", "kH", "kI", "kN",
        "kP", "kd", "ke", "kh", "kl", "kr", "ks", "ku", "le", "mm", "mo", "nd",
        "pc", "se", "so", "up", "vb", "vs", "ve" };
      int n = atoi (argv[2]), ok = 0;
      for (i = 0; i < n; i++)
	{
	  char name[32], *bp = (i & 1) ? tb : NULL;
	  size_t j;
	  snprintf (name, sizeof name, "f%d", i);
	  if (tgetent (bp, name) != 1)
	    continue;
	  ok++;
	  p = sb;
	  for (j = 0; j < sizeof caps / sizeof caps[0]; j++)
	    tgetstr (caps[j], &p);
	  if (p - sb > 2032)
	    printf ("OVERRUN %s %ld\n", name, (long) (p - sb));
	}
      printf ("loaded %d\n", ok);
      return 0;
    }

  log_file = stderr;
  r = tgetent (tb, argv[1]);
  printf ("ret %d\n", r);
  if (r != 1)
    return 0;
  BC = "\b";
  UP = "";
  for (i = 2; i < argc; i++)
    {
      char *s = tgetstr (argv[i], &p), *q;
      printf ("%s ", argv[i]);
      if (s == NULL)
	{
	  printf ("none\n");
	  continue;
	}
      for (q = s; *q; q++)
	printf ("%02x", *q & 0xff);
      printf (" ");
      if (argv[i][0] == 'D' || argv[i][0] == 'I')
	s = tgoto (s, 3, 3);
      tputs (s, 1, out);
      printf ("\n");
    }
  return 0;
}
'''

passed = failed = 0


def check(label, ok, detail=''):
    global passed, failed
    if ok:
        passed += 1
    else:
        failed += 1
        print(f'FAIL {label}: {detail}')


def build(tree, work):
    cc = os.environ.get('CC', 'cc')
    src = Path(tree)/'lib/termcap'
    if not (src/'termcap.c').is_file():
        sys.exit(f'terminfo-termcap-unit: no {src}/termcap.c')
    (work/'driver.c').write_text(DRIVER)
    base = [cc, '-std=gnu99', '-g', '-O1', '-U_FORTIFY_SOURCE',
            '-DSTDC_HEADERS', '-include', 'unistd.h', '-DHAVE_STDLIB_H', '-DHAVE_STRING_H', '-DHAVE_UNISTD_H', f'-I{src}']
    sources = [['-Dopen=ti_test_open', str(src/'termcap.c')], [str(src/'tparam.c')],
               [str(work/'driver.c')]]
    for san in (['-fsanitize=address,undefined', '-fno-omit-frame-pointer'], []):
        objs = []
        try:
            for i, s in enumerate(sources):
                obj = work/f'o{i}.o'
                subprocess.run(base + san + ['-c', '-o', str(obj)] + s, check=True,
                               capture_output=True, text=True)
                objs.append(str(obj))
            subprocess.run([cc] + san + ['-o', str(work/'driver')] + objs, check=True,
                           capture_output=True, text=True)
        except subprocess.CalledProcessError as e:
            if san:
                continue
            sys.exit(f'terminfo-termcap-unit: build failed:\n{e.stderr}')
        if not san:
            print('note: compiler has no ASan/UBSan, checks run unsanitized')
        return work/'driver'


def run(driver, env, *args):
    full = {'PATH': '/usr/bin:/bin', 'ASAN_OPTIONS': 'detect_leaks=0:abort_on_error=0',
            'UBSAN_OPTIONS': 'halt_on_error=1:print_stacktrace=1'}
    full.update(env)
    r = subprocess.run([str(driver)] + list(args), capture_output=True, env=full, timeout=60)
    text = r.stdout.decode('latin-1')
    err = r.stderr.decode('latin-1')
    opens = [line.split(' ', 2)[1:] for line in err.splitlines() if line.startswith('open ')]
    sanitizer = r.returncode != 0 or 'runtime error' in err or 'Sanitizer' in err
    caps = {}
    ret = None
    for line in text.splitlines():
        parts = line.split(' ')
        if parts[0] == 'ret':
            ret = int(parts[1])
        elif len(parts) == 3:
            caps[parts[0]] = (bytes.fromhex(parts[1]), bytes.fromhex(parts[2]))
        elif len(parts) == 2 and parts[1] == 'none':
            caps[parts[0]] = None
    return ret, caps, opens, (err if sanitizer else ''), text


def main():
    if len(sys.argv) != 2:
        sys.exit('usage: terminfo-termcap-unit.py BUILD-TREE')
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        driver = build(sys.argv[1], work)
        root = work/'ti'
        first, home, corrupt, good = (root/'first', root/'userhome', root/'corrupt', root/'good')
        for d in (first/'t', home/'.terminfo/t', corrupt/'t', good/'74'):
            d.mkdir(parents=True)

        # term(5) string positions: cr=2 clear=5 el=6 cub1=14 cuf1=17 cuu1=19
        # kcub1=79 rmkx=88 smso=35 pad=104 dch=105.
        digit = compiled_entry('tdig|leading padding characters', {1, 4}, {0: 80, 2: 24}, {
            2: b'5\r', 14: b'*\b', 17: b'.\x1b[C', 5: b'$<5>7\x1b[H', 6: b'\x1b[K',
            19: b'\x1b[A', 35: b'0', 79: b'5D', 88: b'9\x1b[?1l', 104: b'5',
            105: b'5%p1%dP'}, wide=True, extended=[('E3', b'3\x1b[3J'), ('PS', b'2~')])
        (first/'t/tdig').write_bytes(digit)
        valid = compiled_entry('tskip|valid entry after broken ones', {1, 4}, {0: 80, 2: 24},
                               {2: b'\r', 14: b'\x1b[Dgood', 19: b'\x1b[A'})
        (first/'t/tskip').write_bytes(b'')
        (home/'.terminfo/t/tskip').write_bytes(valid[:11])
        (corrupt/'t/tskip').write_bytes(b'\x1a\x02' + valid[2:])
        (good/'74/tskip').write_bytes(valid)

        base = {'TERMINFO': str(first), 'HOME': str(home),
                'TERMINFO_DIRS': f'{corrupt}:{good}', 'TERM': 'tdig'}

        # 1. Leading digit, '.' and '*' reach the terminal.
        caps = ['cr', 'le', 'nd', 'cl', 'so', 'ke', 'E3', 'DC', 'kl', 'pc', 'PS', 'ce']
        ret, got, opens, san, text = run(driver, base, 'tdig', *caps)
        check('tdig loads', ret == 1 and not san, san or text)
        want_out = {'cr': b'5\r', 'le': b'*\b', 'nd': b'.\x1b[C', 'cl': b'7\x1b[H',
                    'so': b'0', 'ke': b'9\x1b[?1l', 'E3': b'3\x1b[3J', 'DC': b'53P',
                    'ce': b'\x1b[K'}
        for cap, want in want_out.items():
            v = got.get(cap)
            check(f'tputs of {cap} outputs {want!r}', v is not None and v[1] == want, v)
        for cap, want in (('kl', b'5D'), ('pc', b'5'), ('PS', b'2~')):
            v = got.get(cap)
            check(f'{cap} is not given a padding prefix', v is not None and v[0] == want, v)

        # 2. Broken entries earlier in the path are skipped.
        ret, got, opens, san, text = run(driver, dict(base, TERM='tskip'), 'tskip', 'le')
        check('empty, truncated and corrupt entries are skipped', ret == 1 and not san
              and got.get('le') and got['le'][0] == b'\x1b[Dgood', san or text)
        searched = [p for _, p in opens if p.startswith(str(root))]
        check('the skipped entries were read', any('/first/t/tskip' in p for p in searched)
              and any('/userhome/.terminfo/t/tskip' in p for p in searched)
              and any('/corrupt/t/tskip' in p for p in searched), searched)

        # 3. Open flags.
        bad = [p for ok, p in opens if p.startswith(str(root)) and ok != '1']
        check('terminfo opens use O_NONBLOCK|O_NOCTTY|O_CLOEXEC', searched and not bad, bad)

        # 4. An unknown TERM searches each directory once (2 layouts x 4 dirs).
        tcfile = work/'termcap'
        tcfile.write_text('tdig|termcap file entry:cr=X:\n')
        for label, env in (('TERMCAP unset', {}),
                           ('TERMCAP names a missing file', {'TERMCAP': '/nonexistent/termcap'}),
                           ('TERMCAP file without the entry', {'TERMCAP': str(tcfile)})):
            ret, got, opens, san, text = run(driver, dict(base, TERM='tnone', **env), 'tnone')
            searched = [p for _, p in opens if p.startswith(str(root))]
            check(f'unknown TERM, {label}: fails', ret in (0, -1) and not san, san or text)
            check(f'unknown TERM, {label}: each directory searched once',
                  len(searched) == 8 and len(set(searched)) == 8, searched)

        # 5. TERMCAP precedence.
        ret, got, opens, san, text = run(driver, dict(base, TERMCAP=str(tcfile)), 'tdig', 'cr')
        check('a TERMCAP file entry wins', ret == 1 and got.get('cr') and got['cr'][0] == b'X',
              text)
        ret, got, opens, san, text = run(driver, dict(base, TERMCAP='tdig:cr=Y:'), 'tdig', 'cr')
        check('an inline TERMCAP entry wins', ret == 1 and got.get('cr') and got['cr'][0] == b'Y',
              text)
        ret, got, opens, san, text = run(driver, dict(base, TERMCAP='/nonexistent/termcap'),
                                         'tdig', 'cr')
        check('a missing TERMCAP file falls back to terminfo',
              ret == 1 and got.get('cr') and got['cr'][1] == b'5\r', text)

        # 6. Mutated entries.
        fz = work/'fz'
        (fz/'f').mkdir(parents=True)
        rng = random.Random(97)
        seeds = [digit, valid, compiled_entry('tbig|long strings', {1, 4}, {0: 80},
                                              {i: b'\x1b[' + b'9' * 200 for i in range(0, 110, 3)},
                                              extended=[('E3', b'\x1b[3J' * 60), ('BE', b'x')])]
        for i in range(600):
            b = bytearray(rng.choice(seeds))
            m = rng.randrange(5)
            if m == 0:
                b = b[:rng.randrange(len(b) + 1)]
            elif m == 1:
                for _ in range(rng.randrange(1, 8)):
                    b[rng.randrange(len(b))] = rng.randrange(256)
            elif m == 2:
                o = rng.choice([2, 4, 6, 8, 10])
                b[o:o + 2] = struct.pack('<h', rng.choice([-1, 0, 1, 32767, -32768,
                                                          rng.randrange(-32768, 32768)]))
            elif m == 3:
                o = rng.randrange(12, len(b) - 1)
                b[o:o + 2] = struct.pack('<h', rng.choice([-2, 32767, rng.randrange(-32768, 32768)]))
            else:
                b += bytes(rng.randrange(256) for _ in range(rng.randrange(64)))
            (fz/'f'/f'f{i}').write_bytes(bytes(b))
        ret, got, opens, san, text = run(driver, {'TERMINFO': str(fz), 'HOME': '/nonexistent'},
                                         'fuzz', '600')
        check('600 mutated entries: no sanitizer report or overrun',
              not san and 'OVERRUN' not in text and 'loaded' in text, san or text)
        shutil.rmtree(fz)

    print(f'terminfo-termcap-unit: {passed} passed, {failed} failed')
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
