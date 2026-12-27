# SPDX-License-Identifier: MIT
"""Emit a comparison script for the disposable Debian reference container.

Run from the worktree with
    python3 tests/xgettext-corpus.py > tmp/corpus
    both tmp/corpus
The generated sources are input data only. Quoted here-documents keep
the surrounding shell from evaluating any embedded substitutions.
"""

import random

FORMATS = (
    "%s", "%d", "%1$s", "%05.2f", "%zu", "100%%", "%q", "%*.*s",
    "%2$d %1$s", "%(user)s", "%r", "%c", "{x}", "{0}", "{} {a}",
    "{n:03d}", "{x!r}", "{user.name}", "{arr[0]}", "{x:.2f}",
    "{{escaped}}", "{}", "{x:{w}}", "%1", "%1%", "$var", "${name}",
)
ESCAPES = r"""\a \b \f \n \r \t \v \\ \" \' \? \x41 \101 \u00e9 \U00000041 \z \e""".split()
EXTENSIONS = ("c", "cpp", "sh", "py", "po", "desktop", "ui")


def source(rng, ext, i):
    a = f"m{i} " + rng.choice(FORMATS)
    b = f"b{i} " + FORMATS[(i // len(EXTENSIONS)) % len(FORMATS)]
    escapes = " ".join(rng.sample(ESCAPES, 4))
    note = rng.choice(["TRANSLATORS: example", "note", "two words"])
    options = "-c -k_"
    if ext in ("c", "cpp"):
        text = rng.choice([f"/* {note} */\n", f"// {note}\n", f"/* {note} */ ", ""])
        text += rng.choice([
            f'_("{a}" /* join */ " more");', f'#define MSG _("{a}")',
            f'_(/* inside */ "{a}");', f'printf(_("{a}"), x);',
            f'_("{a}\\\n end");', f'gette\\\nxt("{a}");', f'_("{a}") /* tail */;',
        ])
        text += f'\n_("{escapes}");\n' + rng.choice([
            f'ngettext("{b}","many %d",n);', f'pgettext("ctx","{b}");',
            f'_("{b}"); // {note}', f'_("{b}"\\\n"line");',
        ])
        if ext == "cpp":
            text += '\n_(R"tag(raw "quoted" \\n\ntext)tag");'
            options += rng.choice([" --qt", " --boost", " --kde", ""])
    elif ext == "py":
        text = rng.choice([f"# {note}\n", ""])
        text += rng.choice([
            f'_("{a}")', f'_(r"{a}")', f'_("{a}" "more")',
            f'_(\n # {note}\n "{a}")', f'_("{a}" + "x")',
        ])
        text += f'\n_("{b}")\n_("{escapes}")\n' + rng.choice([
            '_(f"dynamic {x}")', '_(f"fixed {{value}}")',
            '_(r"""triple\nline\\n""")', '_("""broken\nline""")',
            '_("one\\\ntwo")', '_(f"nested {fn(\'hi\')}")', '_(b"bytes")',
        ])
    elif ext == "sh":
        text = f"# {note}\n" + rng.choice([
            f'echo "`gettext \\"{a}\\"`"', f'echo "$(gettext \'{a}\')"',
            f"gettext '{a}' # {note}", f'echo $(echo "$(gettext \'{a}\')")',
            f'echo `gettext "{a}"`', f'gettext "{a}"\\\n"more"',
        ])
        text += "\n" + rng.choice([
            f"cat <<END\ngettext '{b}'\nEND", f"gettext '{b}'",
            f"eval_gettext '{b}'", f"cat <<'END'\n$(gettext '{b}')\nEND",
        ])
        single = escapes.replace(r"\'", r"\101")
        text += "\n" + rng.choice([
            f"gettext -e '{single}'", f'gettext "{escapes}"',
            f"gettext $'{single}'", f"gettext '{single}'",
        ])
    elif ext == "po":
        text = f"# {note}\n#. extra\n#: orig.c:2\n"
        text += rng.choice(["#, fuzzy\n", 'msgctxt "menu"\n', ""])
        text += f'msgid "{a}"\nmsgstr "translated"\n\nmsgid ""\n"{b}"\n" more"\n'
        text += rng.choice(['msgstr ""', 'msgid_plural "others"\nmsgstr[0] ""\nmsgstr[1] ""'])
    elif ext == "desktop":
        text = f"[Desktop Entry]\n# {note}\nName={a}\nName[fr]=test\nComment={b}\n"
        text += rng.choice([
            "Keywords=one;two;", "GenericName=Other", "Exec=app %U",
            "Comment[fr]=bonjour", "X-GNOME-FullName=Full", "Name[de]=other",
        ])
        text += "\n[Desktop Action Print]\nName=Print"
    else:
        attr = rng.choice(['context="button"', 'comments="hint"', ""])
        text = (
            f'<interface>\n<!-- {note} -->\n<object class="GtkLabel" id="test">\n'
            f'<property name="label" translatable="yes" {attr}>{a} &amp; more</property>\n'
            f'<property name="title" translatable="yes">{b}</property>\n'
            '</object>\n</interface>'
        )
    return text, options


def main():
    rng = random.Random(420197)
    print("ulimit -v 4000000 -t 60; export LC_ALL=C.UTF-8; exec 2>&1")
    for i in range(300):
        ext = EXTENSIONS[i % len(EXTENSIONS)]
        name = f"s{i}.{ext}"
        text, options = source(rng, ext, i)
        print(f"echo '@@ {name}'")
        print(f"cat >{name} <<'INPUT'\n{text}\nINPUT")
        print(f"xgettext --omit-header -o- {options} {name}")
        print("echo rc=$?")


if __name__ == "__main__":
    main()
