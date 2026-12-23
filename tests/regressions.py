#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Exercise builtin behavior in a real bash-os process, using only temporary files."""

import os
from pathlib import Path
import pty
import resource
import subprocess
import sys
import tempfile
import unittest


BINARY = str(Path(sys.argv.pop(1) if len(sys.argv) > 1 else "out/bash").resolve())


class BuiltinTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="bash-os-regression-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def shell(self, script, *args, **kwargs):
        kwargs.setdefault("stdin", None if "input" in kwargs else subprocess.DEVNULL)
        return subprocess.run(
            [BINARY, "--noprofile", "--norc", "-c", script, "regression", *args],
            cwd=self.root,
            env={**os.environ, "PATH": "", "LC_ALL": "C"},
            capture_output=True,
            text=True,
            timeout=10,
            **kwargs,
        )


class CopyTests(BuiltinTest):
    def test_readonly_directories_are_populated_before_final_permissions(self):
        source = self.root / "source"
        source.mkdir()
        nested = source / "nested"
        nested.mkdir()
        (nested / "file").write_text("copied contents\n")
        nested.chmod(0o500)
        source.chmod(0o555)
        for option in ("-R", "-Rp", "-a"):
            for mask in (0o022, 0o077, 0o777):
                with self.subTest(option=option, mask=oct(mask)):
                    target = self.root / f"copy-{option}-{mask:o}"
                    result = self.shell('umask "$1"; cp "$2" source "$3"',
                                        f"{mask:03o}", option, str(target))
                    self.assertEqual(result.returncode, 0, result.stderr)
                    expected = 0o555 & ~mask if option == "-R" else 0o555
                    self.assertEqual(target.stat().st_mode & 0o777, expected)
                    # Restore access for inspection and temporary-file cleanup.
                    target.chmod(0o700)
                    child = target / "nested"
                    expected = 0o500 & ~mask if option == "-R" else 0o500
                    self.assertEqual(child.stat().st_mode & 0o777, expected)
                    child.chmod(0o700)
                    (child / "file").chmod(0o600)
                    self.assertEqual((child / "file").read_text(), "copied contents\n")

    def test_failed_recursive_copy_restores_directory_permissions(self):
        source = self.root / "source"
        source.mkdir()
        # An unreadable member makes the copy fail part-way. (A FIFO used to,
        # but cp -R now recreates FIFOs as GNU cp does.)
        unreadable = source / "unreadable"
        unreadable.write_text("secret\n")
        unreadable.chmod(0o000)
        source.chmod(0o555)
        result = self.shell('umask 022; cp -R source target')
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual((self.root / "target").stat().st_mode & 0o777, 0o555)

    def test_recursive_copy_keeps_existing_directory_permissions(self):
        source = self.root / "source"
        source.mkdir()
        (source / "file").write_text("contents\n")
        source.chmod(0o555)
        target = self.root / "target" / "source"
        target.mkdir(parents=True)
        target.chmod(0o700)
        result = self.shell('cp -R source target')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(target.stat().st_mode & 0o777, 0o700)
        self.assertEqual((target / "file").read_text(), "contents\n")

    def test_same_file_aliases_preserve_source(self):
        source = self.root / "source"
        source.write_text("keep this data\n")
        (self.root / "hardlink").hardlink_to(source)
        (self.root / "symlink").symlink_to("source")
        (self.root / "indirect").symlink_to("hardlink")
        for target in ("source", "hardlink", "symlink", "indirect"):
            with self.subTest(target=target):
                result = self.shell('cp source "$1"', target)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("same file", result.stderr)
                self.assertEqual(source.read_text(), "keep this data\n")

    def test_overwrite_truncates_and_follows_other_destination(self):
        (self.root / "source").write_text("new\n")
        target = self.root / "target"
        (self.root / "alias").symlink_to("target")
        for destination in ("target", "alias"):
            with self.subTest(destination=destination):
                target.write_text("long old contents\n")
                result = self.shell('cp source "$1"', destination)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(target.read_text(), "new\n")
                self.assertTrue((self.root / "alias").is_symlink())

    def test_force_rejects_destination_symlink_to_source(self):
        source = self.root / "source"
        source.write_text("keep this data\n")
        alias = self.root / "alias"
        alias.symlink_to("source")
        result = self.shell("cp -f source alias")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("same file", result.stderr)
        self.assertEqual(source.read_text(), "keep this data\n")
        self.assertEqual(alias.read_text(), source.read_text())
        self.assertTrue(alias.is_symlink())

    def test_force_follows_other_destination_symlink(self):
        (self.root / "source").write_text("replacement\n")
        target = self.root / "target"
        target.write_text("old contents\n")
        alias = self.root / "alias"
        alias.symlink_to("target")
        result = self.shell("cp -f source alias")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(target.read_text(), "replacement\n")
        self.assertTrue(alias.is_symlink())


class CrossDeviceMoveTests(BuiltinTest):
    def setUp(self):
        super().setUp()
        for candidate in ("/dev/shm", "/tmp"):
            try:
                directory = tempfile.TemporaryDirectory(prefix="bash-os-move-", dir=candidate)
            except OSError:
                continue
            target = Path(directory.name)
            if target.stat().st_dev != self.root.stat().st_dev:
                self.addCleanup(directory.cleanup)
                self.destination = target
                break
            directory.cleanup()
        else:
            self.skipTest("no writable second filesystem for cross-device moves")

    def test_nonempty_destination_is_rejected_without_changing_either_tree(self):
        source = self.root / "source"
        source.mkdir()
        (source / "same").write_text("source\n")
        (source / "new").write_text("new\n")
        target = self.destination / "source"
        target.mkdir()
        (target / "same").write_text("destination\n")
        (target / "keep").write_text("keep\n")
        for option in ("--", "-f"):
            with self.subTest(option=option):
                result = self.shell('mv "$1" source "$2"', option, str(self.destination))
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(sorted(p.name for p in source.iterdir()), ["new", "same"])
                self.assertEqual(sorted(p.name for p in target.iterdir()), ["keep", "same"])
                self.assertEqual((source / "same").read_text(), "source\n")
                self.assertEqual((source / "new").read_text(), "new\n")
                self.assertEqual((target / "same").read_text(), "destination\n")
                self.assertEqual((target / "keep").read_text(), "keep\n")

    def test_directory_moves_to_missing_or_empty_destination(self):
        for existing in (False, True):
            with self.subTest(existing=existing):
                source = self.root / f"source-{existing}"
                source.mkdir()
                (source / "nested").mkdir()
                (source / "nested" / "file").write_text("contents\n")
                target = self.destination / source.name
                if existing:
                    target.mkdir()
                result = self.shell('mv "$1" "$2"', str(source), str(self.destination))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertFalse(source.exists())
                self.assertEqual((target / "nested" / "file").read_text(), "contents\n")


class NohupTests(BuiltinTest):
    def test_parent_signal_trap_survives(self):
        for command in ("/bin/true", "missing-command"):
            with self.subTest(command=command):
                result = self.shell(
                    "trap 'printf handled' HUP; nohup \"$1\"; "
                    "kill -HUP $$; printf ':after\\n'",
                    command,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, "handled:after\n")

    def test_parent_terminal_survives(self):
        for command in ("/bin/true", "missing-command"):
            with self.subTest(command=command):
                master, slave = pty.openpty()
                try:
                    result = subprocess.run(
                        [BINARY, "--noprofile", "--norc", "-c",
                         'nohup "$1"; [[ -t 0 && -t 1 && -t 2 ]] || exit 1; '
                         "printf 'after\\n'", "regression", command],
                        cwd=self.root, stdin=slave, stdout=slave, stderr=slave,
                        timeout=10,
                    )
                    self.assertEqual(result.returncode, 0)
                    self.assertNotIn("after", (self.root / "nohup.out").read_text())
                finally:
                    os.close(slave)
                    os.close(master)

    def test_child_ignores_hangup_and_preserves_exit_status(self):
        result = self.shell('nohup "$1" -c \'kill -HUP $$; exit 23\'', BINARY)
        self.assertEqual(result.returncode, 23, result.stderr)


class SoleChildExecTests(BuiltinTest):
    """Guest compatibility pass 2 (G26): in `WRAPPER CMD &` the wrapper is the
    whole job of the child bash forks, so env, nice and nohup run CMD in that
    process (GNU execs it) and $! is CMD; timeout stays as the supervisor
    and forwards a TERM it receives. Commands after a wrapper inside a group,
    subshell, eval or function must still run."""

    def test_bang_is_the_command_and_kill_reaches_it(self):
        for wrapper in ("env", "nice", "nohup", "timeout 30"):
            with self.subTest(wrapper=wrapper):
                result = self.shell(
                    wrapper + ' /bin/sleep 30 >/dev/null 2>&1 & p=$!; '
                    'for i in 1 2 3 4 5 6 7 8 9 10; do read -rt 0.1 <> <(:) || :; '
                    '[[ $(</proc/$p/comm) == sleep ]] && break; done; '
                    'printf "%s " "$(</proc/$p/comm)"; kill $p; wait $p; printf "%s\\n" "$?"')
                self.assertEqual(result.returncode, 0, result.stderr)
                # timeout stays as the parent, named after the utility.
                comm = "timeout" if wrapper.startswith("timeout") else "sleep"
                self.assertEqual(result.stdout, comm + " 143\n")

    def test_timeout_forwards_term_to_the_command(self):
        result = self.shell(
            'timeout 30 /bin/sh -c \'echo $$ > pid; exec /bin/sleep 30\' & p=$!; '
            'for i in {1..50}; do '
            '[[ -s pid ]] && break; read -rt 0.1 <> <(:) || :; done; '
            'c=$(<pid); kill $p; wait $p; s=$?; read -rt 0.3 <> <(:) || :; '
            '[[ -e /proc/$c ]] && echo left-running; echo "status=$s"')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "status=143\n")

    def test_statuses_and_following_commands(self):
        result = self.shell(
            "{ env /bin/true; echo group-after; } & wait\n"
            "( nice /bin/true; echo paren-after ) & wait\n"
            "eval 'env /bin/true; echo eval-after' & wait\n"
            "env \"$1\" -c 'nice /bin/true; echo nested-after' & wait\n"
            "f() { nohup /bin/true 2>/dev/null; echo func-after; }; f & wait\n"
            "env printf 'pipe-ok\\n' | { read -r l; echo \"$l\"; }\n"
            "env false & wait $!; echo env-false=$?\n"
            "nice /bin/sh -c 'exit 3' & wait $!; echo nice-3=$?\n"
            "env missing-command 2>/dev/null & wait $!; echo env-missing=$?\n"
            "timeout 0.2 /bin/sleep 5 & wait $!; echo timeout-expired=$?\n"
            "env /bin/true; echo fg-env=$?\n", BINARY)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout,
                         "group-after\nparen-after\neval-after\nnested-after\n"
                         "func-after\npipe-ok\nenv-false=1\nnice-3=3\n"
                         "env-missing=127\ntimeout-expired=124\nfg-env=0\n")


class WrapperTests(BuiltinTest):
    wrappers = ("env", "nice -n 0", "nohup")

    def test_literal_arguments_without_path(self):
        args = ("", "two words", "*", "$(touch injected)", "`touch injected`",
                "a; touch injected", "a'b\"c", "two\nlines")
        for wrapper in self.wrappers:
            with self.subTest(wrapper=wrapper):
                result = self.shell(wrapper + ' printf "%s\\n" "$@"', *args)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, "\n".join(args) + "\n")
                self.assertFalse((self.root / "injected").exists())

    def test_builtin_statuses_and_missing_commands(self):
        for wrapper in self.wrappers:
            for command, status in (("true", 0), ("false", 1), ('"$1" -c "exit 23"', 23),
                                    ("exit 23", 127), ("missing-command", 127), ("/bin/false", 1)):
                with self.subTest(wrapper=wrapper, command=command):
                    result = self.shell(wrapper + " " + command, BINARY)
                    self.assertEqual(result.returncode, status, result.stderr)

    def test_disabled_builtin_and_explicit_external_path(self):
        executable = self.root / "printf"
        executable.write_text(f"#!{BINARY}\nprintf 'external\\n'\n")
        executable.chmod(0o755)
        for wrapper in self.wrappers:
            for script, expected in (
                ('PATH=.; printf() { echo shadow; }; ' + wrapper + ' printf builtin', "external\n"),
                ('PATH=subdir; printf() { echo shadow; }; ' + wrapper + ' printf builtin', "builtin"),
                ('PATH=.; enable -n printf; ' + wrapper + ' printf', "external\n"),
                (wrapper + ' ./printf', "external\n"),
                ('enable -n printf; ' + wrapper + ' printf', "external\n"),
            ):
                with self.subTest(wrapper=wrapper, script=script):
                    result = self.shell(script)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stdout, expected)
            result = self.shell('enable -n true; ' + wrapper + ' true')
            self.assertEqual(result.returncode, 127, result.stderr)

    def test_child_state_does_not_escape(self):
        for wrapper in self.wrappers:
            with self.subTest(wrapper=wrapper):
                result = self.shell(
                    "trap 'printf exit-trap' EXIT; " + wrapper + " \"$1\" -c 'exit 23'; "
                    "printf 'status=%s:after:' \"$?\"", BINARY
                )
                self.assertEqual(result.stdout, "status=23:after:exit-trap")
                result = self.shell(
                    'f() { for i in 1; do ' + wrapper +
                    ' return 7; printf "after:%s" "$?"; done; }; f'
                )
                # return is the shell's own; the wrappers run programs.
                self.assertEqual(result.stdout, "after:127")
                self.assertIn("No such file or directory", result.stderr)

    def test_nested_shell_execution_and_signal_options(self):
        for wrapper in self.wrappers:
            with self.subTest(wrapper=wrapper):
                result = self.shell(
                    wrapper + " \"$1\" -c 'printf one; (printf two); printf three'; "
                    "printf after", BINARY
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, "onetwothreeafter")
        result = self.shell(
            'env --ignore-signal=HUP nice -n 0 "$1" -c '
            "'kill -HUP $$; printf ignored'", BINARY,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "ignored")

    def test_external_children_receive_new_exports(self):
        for wrapper in self.wrappers:
            with self.subTest(wrapper=wrapper):
                result = self.shell(
                    'export NAME=updated; ' + wrapper +
                    ' "$1" -c \'printf "%s" "$NAME"\'', BINARY,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, "updated")

    def test_wrapper_preserves_parent_job_status(self):
        for wrapper in self.wrappers:
            with self.subTest(wrapper=wrapper):
                result = self.shell(
                    '(sleep 0.05; exit 19) & background=$!; ' + wrapper +
                    ' true; wait "$background"; printf "status=%s" "$?"'
                )
                self.assertEqual(result.stdout, "status=19")

    def test_modified_environment_and_parent_attributes(self):
        result = self.shell(
            'readonly NAME=parent; export NAME; '
            'env -i NAME=child printenv NAME; printf "%s\\n" "$NAME"'
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "child\nparent\n")
        result = self.shell('f() { local NAME=local; env NAME=child printenv NAME; }; f')
        self.assertEqual(result.stdout, "child\n")
        result = self.shell('export NAME=parent; env -u NAME printenv NAME')
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(result.stdout, "")

    def test_clean_and_nested_environment(self):
        for script, expected in (
            ("env -i env", ""),
            ("env -i NAME=child env", "NAME=child\n"),
            ("env -i 'odd-name=literal $value' env", "odd-name=literal $value\n"),
            ("env -i NAME=child nice -n 0 printenv NAME", "child\n"),
            ("env -i NAME=child nohup env", "NAME=child\n"),
            ("env -a alternate printf ok", "ok"),
        ):
            with self.subTest(script=script):
                result = self.shell(script)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, expected)

    def test_child_directory_and_priority(self):
        (self.root / "subdir").mkdir()
        result = self.shell('env -C subdir pwd; pwd')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, f"{self.root}/subdir\n{self.root}\n")
        result = self.shell('nice; nice -n 1 nice; nice')
        self.assertEqual(result.returncode, 0, result.stderr)
        before, child, after = map(int, result.stdout.split())
        self.assertEqual(after, before)
        self.assertEqual(child, min(before + 1, 19))

    def test_xargs_serial_and_parallel(self):
        args = ["a b", "*", "$(touch injected)", "", "last"]
        for parallel in (1, 2):
            with self.subTest(parallel=parallel):
                result = self.shell(
                    'xargs -0 -n 1 -P "$1" printf "%s\\n"', str(parallel),
                    input="\0".join(args) + "\0",
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(sorted(result.stdout.splitlines()), sorted(args))
                self.assertFalse((self.root / "injected").exists())
        for command, data, status in ((["false"], "", 123), (["exit"], "255\0", 127),
                                      ([BINARY, "-c", 'exit "$0"'], "255\0", 124),
                                      (["missing-command"], "", 127)):
            with self.subTest(command=command):
                result = self.shell('xargs -0 "$@"', *command, input=data)
                self.assertEqual(result.returncode, status, result.stderr)

    def test_find_exec_modes(self):
        (self.root / "files").mkdir()
        for name in ("one", "two words"):
            (self.root / "files" / name).touch()
        for ending in (";", "+"):
            with self.subTest(ending=ending):
                result = self.shell(
                    'find files -type f -exec printf "%s\\n" "{}" "$1"', ending
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(sorted(result.stdout.splitlines()),
                                 ["files/one", "files/two words"])
        result = self.shell('PATH=/usr/bin find files -type f -execdir pwd ";"')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, f"{self.root}/files\n" * 2)


class TempEnvTests(BuiltinTest):
    """bash hands a builtin one buffer for a variable set for a single command
    (VAR=x cmd) and frees it when the next one is asked for, so a builtin that
    reads two of them at once used to be left holding freed memory."""

    def test_man_reads_manpath_beside_the_quiet_flag(self):
        pages = self.root / "man"
        (pages / "man1").mkdir(parents=True)
        (pages / "man1" / "probe.1").write_text(".TH PROBE 1\n")
        (pages / "whatis").write_text("probe (1) - a page to find\n")
        result = self.shell(
            f'MANPATH={pages} BASHMAN_STALE_QUIET=1 whatis probe')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "probe (1) - a page to find\n")

    def test_mail_reads_both_alias_paths(self):
        aliases = self.root / "aliases-file-with-a-long-name"
        aliases.write_text("postmaster: root\nprobe: someone\n")
        database = self.root / "db"
        result = self.shell(
            f'BASHMAIL_ALIASES={aliases} BASHMAIL_ALIASES_DB={database} '
            'mail newaliases')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(database.exists())

    def test_sv_keeps_the_run_directory_it_was_given(self):
        run = self.root / "a-run-directory-with-a-long-name"
        logs = self.root / "lg"
        result = self.shell(f'BASHSV_RUNDIR={run} BASHSV_LOGDIR={logs} sv status')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(run.is_dir())
        self.assertTrue(logs.is_dir())


class PagerTests(BuiltinTest):
    def test_redirected_write_failure_is_reported(self):
        if not os.access("/dev/full", os.W_OK):
            self.skipTest("no /dev/full")
        (self.root / "a").write_text("line\n")
        # Bash line-buffers stdout, so with several files the header write
        # fails first and later fwrite/fflush calls can still report success.
        for command in ("more a", "more a a", "less a", "less a a"):
            with self.subTest(command=command):
                result = self.shell(
                    f'{command} > /dev/full; echo "status=$?" >&2; {command} > out')
                self.assertIn("write error", result.stderr)
                self.assertIn("status=1", result.stderr)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertGreater((self.root / "out").stat().st_size, 0)


class StandaloneCommandTests(BuiltinTest):
    """G88: a builtin that stands in for an external command (the names in
    config/standalone-commands.list) reports errors as that program does,
    "NAME: message", in a script, bash -c, sh -c and an interactive shell.
    Bash's own builtins, the bash-os shell extensions and the shell's own
    errors (a failed redirection) keep "SCRIPT: line N: "."""

    MESSAGES = {
        "rm nosuch": "rm: cannot remove 'nosuch': No such file or directory\n",
        "cat nosuch": "cat: nosuch: No such file or directory\n",
        "ls nosuch": "ls: cannot access 'nosuch': No such file or directory\n",
        "mkdir nosuch/a": "mkdir: cannot create directory 'nosuch/a': No such file or directory\n",
        "rmdir nosuch": "rmdir: failed to remove 'nosuch': No such file or directory\n",
    }

    def test_script_file_and_dash_c(self):
        for command, message in self.MESSAGES.items():
            with self.subTest(command=command):
                (self.root / "s.sh").write_text("\n" + command + "\n")
                result = subprocess.run(
                    [BINARY, "--noprofile", "--norc", "s.sh"], cwd=self.root,
                    env={**os.environ, "PATH": "", "LC_ALL": "C"},
                    capture_output=True, text=True, timeout=10)
                self.assertEqual(result.stderr, message)
                self.assertEqual(self.shell(command).stderr, message)
                # Called through `builtin', `command' or a function of the name.
                self.assertEqual(self.shell("builtin " + command).stderr, message)
                self.assertEqual(self.shell("command " + command).stderr, message)
                name = command.split()[0]
                result = self.shell(f'{name}() {{ builtin {name} "$@"; }}; {command}')
                self.assertEqual(result.stderr, message)

    def test_posix_mode_and_interactive(self):
        result = self.shell('set -o posix; rm nosuch')
        self.assertEqual(result.stderr, self.MESSAGES["rm nosuch"])
        result = subprocess.run(
            [BINARY, "--noprofile", "--norc", "-i"], input="rm nosuch\ncd nosuch\n",
            cwd=self.root, env={**os.environ, "PATH": "", "LC_ALL": "C", "PS1": ""},
            capture_output=True, text=True, timeout=10)
        lines = [line for line in result.stderr.splitlines() if "No such" in line]
        self.assertEqual(lines, ["rm: cannot remove 'nosuch': No such file or directory",
                                 os.path.basename(BINARY) + ": cd: nosuch: No such file or directory"])

    def test_others_keep_bash_messages(self):
        # Bash's own builtins.
        result = self.shell('cd nosuch')
        self.assertEqual(result.stderr,
                         "regression: line 1: cd: nosuch: No such file or directory\n")
        result = self.shell('kill -s NOSUCH 1')
        self.assertTrue(result.stderr.startswith("regression: line 1: kill: "), result.stderr)
        # A bash-os shell extension that is not an external command.
        result = self.shell('fdflags -s +x 99')
        self.assertTrue(result.stderr.startswith("regression: line 1: fdflags: "), result.stderr)
        # The shell's own error while it sets up a standalone builtin.
        result = self.shell('cat < nosuch')
        self.assertEqual(result.stderr,
                         "regression: line 1: nosuch: No such file or directory\n")
        # A builtin a standalone one runs names itself, in its own form.
        result = self.shell('env rm nosuch; xargs cd <<< nosuch')
        self.assertEqual(result.stderr.splitlines()[0],
                         "rm: cannot remove 'nosuch': No such file or directory")


class ShimCommandTests(BuiltinTest):
    """G73/G85: the bashy-box /bin shim sets BASHOS_SHIM_COMMAND=BUILTIN=NAME
    (unexported) and runs `builtin BUILTIN'. The shell then words diagnostics
    as the standalone NAME would, so the shim inherits fd 2 instead of
    capturing and rewriting it, and test/[ follow coreutils test."""

    def test_diagnostics_name_the_command(self):
        result = self.shell('BASHOS_SHIM_COMMAND=cat=kat; cat nosuch')
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr, "kat: nosuch: No such file or directory\n")
        # Another builtin run on the command's behalf keeps its own name.
        result = self.shell('BASHOS_SHIM_COMMAND=cat=kat; printf %d x')
        self.assertEqual(result.stderr, "printf: x: invalid number\n")
        # error_prolog: shell-level messages drop the script name and line.
        result = self.shell('BASHOS_SHIM_COMMAND=cat=kat; cat < nosuch')
        self.assertEqual(result.stderr, "kat: nosuch: No such file or directory\n")
        # coreutils' Try line names the command as invoked (G90).
        result = self.shell('BASHOS_SHIM_COMMAND=cut=kut; cut')
        self.assertEqual(result.stderr,
                         "kut: you must specify a list of bytes, characters, or fields\n"
                         "Try 'kut --help' for more information.\n")
        # Pass 8 (G120): a usage line whose synopsis starts with the
        # builtin's own name names the command as invoked, as the bashy-box
        # alias builtins (bashsort, bashjoin, ...) need.
        result = self.shell('BASHOS_SHIM_COMMAND=lsof=klsof; lsof -Y')
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr,
                         "klsof: illegal option character: Y\nklsof: usage: klsof\n")
        # Without the shim the synopsis is printed unchanged.
        self.assertEqual(self.shell('lsof -Y').stderr,
                         "lsof: illegal option character: Y\nlsof: usage: lsof\n")

    def test_xxd_script_output_failure_exits_3(self):
        # r85-a3-006: xxd(1) exits 3 for problems with the output file. The
        # xxd command script runs as BASHOS_SHIM_COMMAND=xxd=xxd; a failed
        # write fails it with 3 (other command scripts keep 1), whether the
        # write was printf's or binhex's.
        if not os.access("/dev/full", os.W_OK):
            self.skipTest("no /dev/full")
        full = "No space left on device"
        cases = [
            ("exec >/dev/full; BASHOS_SHIM_COMMAND=xxd=xxd; printf 'x\\n'; exit 0",
             3, f"xxd: write error: {full}\n"),
            ("exec >&-; BASHOS_SHIM_COMMAND=xxd=xxd; printf 'x\\n'; exit 0",
             3, "xxd: write error: Bad file descriptor\n"),
            ("exec >/dev/full; BASHOS_SHIM_COMMAND=xxd=xxd; binhex -d <<<616263; exit 0",
             3, f"xxd: write error: {full}\n"),
            ("exec >/dev/full; BASHOS_SHIM_COMMAND=xxd=xxd; "
             "printf 616263 | binhex -d || exit 3; exit 0",
             3, f"xxd: write error: {full}\n"),
            ("exec >/dev/full; BASHOS_SHIM_COMMAND=cat=kat; printf 'x\\n'; exit 0",
             1, f"kat: write error: {full}\n"),
        ]
        for script, status, stderr in cases:
            with self.subTest(script=script):
                result = self.shell(script)
                self.assertEqual((result.returncode, result.stderr), (status, stderr))
        # Outside a command script binhex reports the write error and fails.
        result = self.shell("binhex -d <<<61 >/dev/full; echo status=$? >&2")
        self.assertEqual(result.stderr,
                         f"regression: line 1: binhex: write error: {full}\nstatus=1\n")

    def test_ordinary_scripts_keep_bash_messages(self):
        # cat stands in for /usr/bin/cat, so it says "cat:" (G88); the shim
        # name kat is never used without the unexported variable.
        expected = "cat: nosuch: No such file or directory\n"
        self.assertEqual(self.shell('cat nosuch').stderr, expected)
        # An exported value (from the environment) is ignored.
        result = subprocess.run(
            [BINARY, "--noprofile", "--norc", "-c", "cat nosuch", "regression"],
            cwd=self.root, capture_output=True, text=True, timeout=10,
            env={**os.environ, "PATH": "", "LC_ALL": "C",
                 "BASHOS_SHIM_COMMAND": "cat=kat"})
        self.assertEqual(result.stderr, expected)
        result = self.shell('export BASHOS_SHIM_COMMAND=cat=kat; cat nosuch')
        self.assertEqual(result.stderr, expected)
        # Bash's own builtins keep the script name and line number.
        result = self.shell('export BASHOS_SHIM_COMMAND=cd=kd; cd nosuch')
        self.assertEqual(result.stderr,
                         "regression: line 1: cd: nosuch: No such file or directory\n")
        # The builtin test keeps bash's rules.
        result = self.shell('test 99999999999999999999 -gt 1')
        self.assertEqual(result.returncode, 2)
        self.assertIn("integer expected", result.stderr)
        self.assertEqual(self.shell('[ --help ]; [ --help ] && test --help').returncode, 0)

    def test_test_follows_coreutils(self):
        cases = [
            (["99999999999999999999", "-gt", "1"], 0, ""),
            (["-99999999999999999999", "-lt", "-9"], 0, ""),
            (["18446744073709551617", "-ne", "18446744073709551616"], 0, ""),
            (["+5", "-eq", " 05 "], 0, ""),
            (["-0", "-eq", "+0"], 0, ""),
            (["-l", "abc", "-eq", "3"], 0, ""),
            (["3", "-eq", "-l", "abc"], 0, ""),
            (["--help"], 0, ""),
            (["--version"], 0, ""),
            (["0x10", "-eq", "16"], 2, "test: invalid integer '0x10'\n"),
            (["-v", "PATH"], 2, "test: '-v': unary operator expected\n"),
            (["-a", "."], 2, "test: '-a': unary operator expected\n"),
            (["-t", "x"], 2, "test: invalid integer 'x'\n"),
            (["a", "b"], 2, "test: missing argument after 'b'\n"),
            (["a", "b", "c", "d"], 2, "test: extra argument 'b'\n"),
            (["-l", "a", "-nt", "b"], 2, "test: -nt does not accept -l\n"),
        ]
        gnu = "/usr/bin/test" if os.access("/usr/bin/test", os.X_OK) else None
        for argv, status, stderr in cases:
            with self.subTest(argv=argv):
                result = self.shell('BASHOS_SHIM_COMMAND=test=test; test "$@"', *argv)
                self.assertEqual((result.returncode, result.stdout, result.stderr),
                                 (status, "", stderr))
                if gnu:
                    ref = subprocess.run([gnu, *argv], capture_output=True, text=True,
                                         env={**os.environ, "LC_ALL": "C"}, timeout=10)
                    self.assertEqual(ref.returncode, status, ref.stderr)
                    self.assertEqual(ref.stderr.replace(gnu, "test"), stderr)
                result = self.shell('BASHOS_SHIM_COMMAND=[=[; [ "$@" ]', *argv)
                self.assertEqual((result.returncode, result.stderr),
                                 (status, stderr.replace("test:", "[:")))

    def test_bracket_help_and_version(self):
        result = self.shell('BASHOS_SHIM_COMMAND=[=[; [ --help')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(result.stdout.startswith("Usage: test EXPRESSION\n"))
        self.assertIn("INTEGER can also be written -l STRING", result.stdout)
        result = self.shell('BASHOS_SHIM_COMMAND=[=[; [ --version')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(result.stdout.startswith("[ (bash-os) "))
        for script in ('[', '[ 1', '[ --help x'):
            with self.subTest(script=script):
                result = self.shell('BASHOS_SHIM_COMMAND=[=[; ' + script)
                self.assertEqual((result.returncode, result.stdout, result.stderr),
                                 (2, "", "[: missing ']'\n"))


class BinhexRangeTests(BuiltinTest):
    """r92-a3-003: xxd -s/-l on files of 2 GiB and more. binhex positions
    the input with 64-bit offsets and streams it, so only the asked bytes
    are read; a sparse 3 GiB file and a 256 MiB address-space limit show
    that nothing reads the whole file."""

    def limited(self, script):
        def limit():
            resource.setrlimit(resource.RLIMIT_AS, (256 * 1024**2, 256 * 1024**2))
        return self.shell(script, preexec_fn=limit)

    def test_offsets_past_4_gib_in_a_sparse_file(self):
        big = self.root / "big"
        try:
            with open(big, "wb") as handle:
                handle.truncate(3 * 1024**3)
                handle.seek(0, os.SEEK_END)
                handle.write(b"TAIL")
        except OSError as error:
            self.skipTest(f"no sparse 3 GiB file here: {error}")
        cases = [
            ("binhex -s 3221225472 big", "5441494c"),
            ("binhex -s -4 big", "5441494c"),
            ("binhex -s -6 -n 3 big", "000054"),
            ("binhex -n 4 big", "00000000"),
            ("binhex -s 3221225470 -n 4 < big", "00005441"),
            ("{ binhex -s 3221225000 -n 0; binhex -s +471 -n 3; } < big", "005441"),
            ("binhex -v st -s -4 -n 0 big; echo $st", "3221225472\n"),
            ("binhex -v st -s 3221225476 big; echo $st", "3221225476\n"),
            ("binhex -s 9999999999 big; echo $?", "0\n"),
        ]
        for script, expected in cases:
            with self.subTest(script=script):
                result = self.limited(script)
                self.assertEqual((result.returncode, result.stdout, result.stderr),
                                 (0, expected, ""))

    def test_pipes_are_read_through_and_bad_ranges_fail(self):
        (self.root / "small").write_bytes(b"ABCDEFGH")
        cases = [
            ("printf ABCDEF | binhex -s 2 -n 2", 0, "4344", ""),
            ("printf ABCDEF | binhex -s +4", 0, "4546", ""),
            ("binhex -s 1 -n 2 small; binhex -s -2 small", 0, "42434748", ""),
            ("binhex -n 0 small", 0, "", ""),
            ("printf AB | binhex -s 5", 3, "",
             "regression: line 1: binhex: cannot seek: end of input before offset 5\n"),
            # The strerror text differs between C libraries (ESPIPE).
            ("printf AB | binhex -s -1", 3, "", "regression: line 1: binhex: cannot seek: "),
            ("binhex -s -9 small", 3, "", "regression: line 1: binhex: cannot seek: "),
            ("binhex -s 1x small", 2, "", "regression: line 1: binhex: 1x: invalid offset\n"),
            ("binhex -n +1 small", 2, "", "regression: line 1: binhex: +1: invalid byte count\n"),
            ("binhex -s 99999999999999999999 small", 2, "",
             "regression: line 1: binhex: 99999999999999999999: invalid offset\n"),
        ]
        for script, status, stdout, stderr in cases:
            with self.subTest(script=script):
                result = self.limited(script)
                self.assertEqual((result.returncode, result.stdout), (status, stdout))
                if stderr.endswith(": "):
                    self.assertTrue(result.stderr.startswith(stderr), result.stderr)
                    self.assertEqual(result.stderr.count("\n"), 1, result.stderr)
                else:
                    self.assertEqual(result.stderr, stderr)
        result = self.limited("binhex -d -s 1 small")
        self.assertEqual(result.returncode, 2)
        self.assertIn("-s, -n and -v apply only to encoding", result.stderr)


if __name__ == "__main__":
    unittest.main()
