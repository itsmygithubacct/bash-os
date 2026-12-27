# git

bash-os is growing a `git` builtin. It is not a wrapper: the formats are
implemented in C under `loadables/_git/`, and the builtin is the command
surface over them. This page tracks what it does today, and how that is
checked. How the sources fit together, and who writes what under which lock, is
in [git-architecture.md](git-architecture.md).

Nothing here is copied or translated from git, which is GPL-2.0. The
formats and the protocol come from their published descriptions.

## What exists today

The everyday commands, history editing, remotes over a path, ssh and HTTP,
submodules, worktrees, signing with ssh keys, and the plumbing beneath them.
What is missing is named beside each command below and once more under
[Still to come](#still-to-come).

```
git add          [-i | -p] [-A | --no-all | -u] [-n] [-v] [-f] [-N] [--chmod=(+|-)x]
                 [--refresh] [--renormalize] [--ignore-errors]
                 [--ignore-missing] [--pathspec-from-file=<file>
                 [--pathspec-file-nul]] [--] [<pathspec>...]
git commit       [-a | -i | -o] [-m <message> | -F <file> | -t <file> |
                 (-C | -c) <commit> | --fixup=[(amend|reword):]<commit>]
                 [--squash=<commit>] [--amend] [--reset-author]
                 [--author=<author>] [--date=<date>] [-s]
                 [--trailer=<name>[(=|:)<value>]] [--cleanup=<mode>]
                 [-e | --no-edit] [-v] [-q] [-n] [--[no-]status] [-u<mode>]
                 [--dry-run] [--short | --long | --porcelain] [-z]
                 [--allow-empty] [--allow-empty-message]
                 [--no-post-rewrite] [-S[<key>]]
                 [--pathspec-from-file=<file> [--pathspec-file-nul]]
                 [--] [<path>...]
git status       [-s | --short | --long | --porcelain[=<version>]] [-b]
                 [--show-stash] [--[no-]ahead-behind] [-v]... [-u[<mode>]]
                 [--ignored[=<mode>]] [--ignore-submodules[=<when>]]
                 [--no-renames | --find-renames[=<n>]] [--column[=<options>]]
                 [-z] [--] [<path>...]
git diff         [-p] [--binary] [--raw] [--word-diff[=plain|porcelain|none]]
                 [--stat[=<width>[,<name>[,<count>]]]] [--numstat]
                 [--shortstat] [--summary]
                 [--name-only] [--name-status] [-s] [-U<n>] [--cached]
                 [-R] [--no-prefix] [--src-prefix=<text>]
                 [--dst-prefix=<text>] [--line-prefix=<text>]
                 [--default-prefix]
                 [--color[=<when>] | --no-color] [--color-words[=<regex>]]
                 [--word-diff-regex=<regex>] [--ws-error-highlight=<kinds>]
                 [-a | --text] [--binary] [--full-index] [-M[<n>]] [-C[<n>]]
                 [--find-copies-harder] [-l<n>] [-D | --irreversible-delete]
                 [--compact-summary] [--dirstat[=<how>]] [-X[<how>]]
                 [--cumulative] [--patch-with-stat] [--patch-with-raw]
                 [-B[<n>][/<m>]] [-O<orderfile>] [--anchored=<text>]
                 [--color-moved[=<mode>]] [--color-moved-ws=<mode>,...]
                 [--rotate-to=<file> | --skip-to=<file>]
                 [-c | --cc] [--base | --ours | --theirs] [--merge-base]
                 [-w] [-b] [--ignore-space-at-eol]
                 [--ignore-cr-at-eol] [--ignore-blank-lines] [-W]
                 [--inter-hunk-context=<n>] [--ignore-submodules[=<when>]]
                 [--check] [--exit-code] [--quiet] [-z]
                 [--relative[=<path>] | --no-relative]
                 [--stat-width=<n>] [--stat-name-width=<n>]
                 [--stat-graph-width=<n>] [--stat-count=<n>]
                 [<commit>... | <commit>..<commit> | <commit>...<commit>]
                 [-- <path>...]
git diff         [<option>...] --no-index <path> <path>
git log          [--oneline] [--format=<format>] [-p] [--stat] [-<n>]
                 [-n <number>] [--skip=<n>] [--reverse] [--first-parent]
                 [--date=<format>] [--decorate[=short|full|auto|no]]
                 [--clear-decorations]
                 [--show-signature] [--grep=<pattern>] [--author=<pattern>]
                 [--committer=<pattern>] [-i] [-E] [-F] [--invert-grep]
                 [--all-match] [--merges | --no-merges]
                 [--min-parents=<n>] [--max-parents=<n>]
                 [--since=<date>] [--until=<date>] [-S<string>]
                 [-G<pattern>] [--pickaxe-regex] [--follow]
                 [--inter-hunk-context=<n>] [--graph] [--source]
                 [--topo-order | --date-order | --author-date-order]
                 [--all] [--branches[=<pattern>]] [--tags[=<pattern>]]
                 [--remotes[=<pattern>]] [--glob=<pattern>]
                 [--exclude=<pattern>] [--not] [--boundary] [--parents]
                 [--left-right] [--left-only | --right-only]
                 [--cherry-pick | --cherry-mark | --cherry]
                 [--children] [--ancestry-path[=<commit>]]
                 [--full-history] [--sparse] [-g | --walk-reflogs]
                 [--reflog]
                 [-L (<start>,<end> | :<funcname>):<file>]...
                 [--no-walk[=(sorted | unsorted)]]
                 [<revision>...] [[--] <path>...]
git show         [-p | -s | --stat] [--oneline] [--format=<format>]
                 [--date=<format>] [--decorate[=short|full|auto|no]]
                 [--clear-decorations]
                 [--show-signature] [--inter-hunk-context=<n>] [--exit-code]
                 [<options of git log>] [<object> | <range>]... [[--] <path>...]
git am           [-q] [-3 | --3way | --no-3way] [-s] [--empty=(stop|drop|keep)]
                 [-k | --keep-non-patch] [-c] [-m] [--keep-cr] [-p<n>]
                 [--quoted-cr=<action>] [--patch-format=<format>]
                 [--committer-date-is-author-date] [--ignore-date] [--no-verify]
                 [--whitespace=<action>] [-C<n>] [--ignore-whitespace] [--reject]
                 [--directory=<folder>] [--include=<pattern>] [--exclude=<pattern>]
                 [<mbox>...]
git am           --continue | --skip | --abort | --quit | --retry | --allow-empty
                 | --show-current-patch
git format-patch [--stdout | -o <dir> | --output=<file>] [-<n>] [-n | -N] [-k]
                 [-s] [-v <n>] [--start-number=<n>] [--numbered-files]
                 [--cover-letter] [--cover-from-description=<mode>]
                 [--description-file=<file>] [--subject-prefix=<prefix>] [--rfc[=<word>]]
                 [--to=<who>] [--cc=<who>] [--from[=<who>]] [--add-header=<line>]
                 [--thread[=<style>]] [--in-reply-to=<id>] [--attach | --inline]
                 [--base=<commit>] [--signature=<text>] [--signature-file=<file>]
                 [--suffix=<end>] [--filename-max-length=<n>] [--zero-commit]
                 [--ignore-if-in-upstream] [--notes[=<ref>]] [--root] [--no-stat]
                 [--no-binary]
                 [<diff option>...] [<since> | <range>...] [--] [<path>...]
git blame        [-s] [-e] [-t] [-f] [-n] [-l] [-b] [-c] [-w] [--root]
                 [--date=<format>] [--abbrev=<n>] [-p | --line-porcelain | --incremental]
                 [-M[<score>]] [-C[<score>]] [-L (<start>[,<end>] | :<funcname>)]
                 [--reverse] [--first-parent] [--since=<date>] [-S <file>]
                 [--ignore-rev <rev>] [--ignore-revs-file <file>] [--contents <file>]
                 [--color-lines] [--color-by-age] [--minimal] [--score-debug]
                 [--show-stats] [--no-textconv] [<rev> | <rev>..<rev>] [--] <file>
git annotate     [-l] [-L <start>[,<end>]] [<rev>] [--] <file>
git whatchanged  [<log options>]
git count-objects [-v] [-H]
git fsck         [--unreachable] [--[no-]dangling] [--root] [--tags]
                 [--no-reflogs] [--connectivity-only] [<object>...]
git prune        [-n | --dry-run] [-v] [--expire <time>] [<head>...]
git repack       [-a] [-d] [-q] [-l] [-f] [--window=<n>] [--depth=<n>]
git gc           [-q] [--auto] [--aggressive] [--prune=<date> | --no-prune]
git pack-refs    [--all] [--no-prune] [--auto] [--include <pattern>]...
                 [--exclude <pattern>]...
git archive      [--format=<format>] [--prefix=<prefix>] [-o <file>] [-<level>] [-l]
                 [--worktree-attributes]
                 <tree-ish> [<path>...]
git bundle       (create <file> (--all | <rev>... | <since>..<tip>)
                 | verify <file> | list-heads <file> | unbundle <file>)
git bisect       (start [--term-new=<t>] [--term-old=<t>] [--no-checkout] [--first-parent]
                        [<bad> [<good>...]] [--] [<path>...]
                 | bad [<rev>] | good [<rev>...] | skip [(<rev> | <range>)...] | next
                 | terms [--term-good | --term-bad] | log | replay <file> | run <cmd>...
                 | (visualize | view) [<log option>...] | reset [<commit>])
git notes        [--ref <ref>] (list [<object>] | add [-f] [-m <msg>]
                 [-F <file>] [<object>] | append [-m <msg>] [<object>] |
                 copy [-f] <from> <to> | show [<object>] |
                 remove [--ignore-missing] [<object>...] | prune [-n] |
                 get-ref)
git apply        [--check] [--stat] [--numstat] [--summary] [-z] [--apply] [-v | -q]
                 [-R] [-p<n>] [--directory=<folder>] [--include=<pattern>]
                 [--exclude=<pattern>] [--index | --cached | -N]
                 [-3 [--ours | --theirs | --union] | --reject] [-C<n>]
                 [--whitespace=<action>] [--ignore-whitespace] [--no-add]
                 [--unidiff-zero] [--inaccurate-eof] [--recount] [--allow-overlap]
                 [--allow-empty] [<patch>...]
git grep         [-i] [-w] [-v] [-E | -G | -F | -P] [-n] [--column] [-o] [-h | -H] [--full-name]
                 [-l | -L | -c | -q] [-z] [-A <n>] [-B <n>] [-C <n>] [-<n>] [-p] [-W] [-m <n>]
                 [--heading] [--break] [--color[=<when>]] [-O[<pager>]] [-a | -I] [--textconv]
                 [--cached | --untracked | --no-index] [--[no-]exclude-standard]
                 [--recurse-submodules] [--max-depth <n>] [-r] [-f <file>] [--all-match]
                 [-e] <pattern> [--and | --or | --not | ( | ) | -e <pattern>...]
                 [<revision>...] [[--] <path>...]
git range-diff   [-p | -s | --stat | --shortstat | --name-only]
                 [--creation-factor=<percent>] [--[no-]dual-color]
                 [--left-only | --right-only] [--[no-]notes[=<ref>]]
                 (<old base>..<old tip> <new base>..<new tip> |
                 <old tip>...<new tip> | <base> <old tip> <new tip>)
                 [[--] <path>...]
git shortlog     [-n] [-s] [-e] [-c] [-<number>] [--skip=<n>] [--no-merges]
                 [--group=(author | committer)] [--first-parent] [--all]
                 [<revision range>] [-- <path>...]
git name-rev     [--name-only] [--tags] [--refs=<pattern>] [--all]
                 [--annotate-stdin] [<commit>...]
git describe     [--tags] [--long] [--always] [--abbrev=<n>] [--exact-match]
                 [--match <pattern>] [--candidates=<n>] [--dirty[=<mark>]]
                 [<commit-ish>...]
git branch       [-v | -vv] [-a | -r] [--show-current] [--color[=<when>]]
                 [--column[=<how>]] [--abbrev=<n>] [-i] [--sort=<key>]
                 [--format=<format>] [--merged [<commit>]]
                 [--no-merged [<commit>]] [--contains [<commit>]]
                 [--no-contains [<commit>]] [--points-at <object>]
                 [--list [<pattern>...]]
                 | [-f] [-t | --track[=(direct | inherit)] | --no-track]
                 <name> [<start>] | (-d | -D) [-r] <name>...
                 | (-m | -M | -c | -C) [<old>] <new>
                 | (-u <upstream> | --unset-upstream) [<name>]
                 | --edit-description [<name>]
git switch       [-q] [-f | -m | --conflict=<style>] [-t | --track[=<how>] | --no-track] [--no-guess]
                 [--ignore-other-worktrees] <branch> | -d <commit>
                 | (-c | -C) <new> [<start>] | --orphan <new>
git checkout     [-q] [-f | -m | --conflict=<style>] [-t | --track[=<how>] | --no-track] [--no-guess]
                 [--ignore-other-worktrees] [--detach] [<branch>]
                 | (-b | -B) <new> [<start>] | --orphan <new> [<start>]
                 | [<tree-ish>] [--] <path>...
                 | (--ours | --theirs | -m | --conflict=<style> | -f) [--] <path>...
git restore      [--staged] [--worktree] [--source=<tree>] [--] <path>...
                 | (--ours | --theirs | -m | --conflict=<style>
                    | --ignore-unmerged) [--] <path>...
git reset        [-q] [--soft | --mixed | --hard | --merge | --keep]
                 [<commit>] [--] [<path>...]
git rm           [--cached] [-r] [-f] [-q] [--] <path>...
git mv           [-v] [-f] [-k] [-n] [--sparse] <source>... <destination>
git clean        [-d] [-f] [-i] [-n] [-q] [-e <pattern>] [-x | -X] [--]
                 [<path>...]
git merge-base   [--all] <commit> <commit>... | --is-ancestor <a> <b>
                 | --fork-point <ref> [<commit>]
                 | (--independent | --octopus) <commit>...
git merge-file   [-p] [-q] [--object-id] [--diff3 | --zdiff3] [--ours | --theirs | --union]
                 [--marker-size=<n>] [--diff-algorithm=<name>] [-L <label>]...
                 <current> <base> <other>
git merge        [-n | --stat] [--log[=<n>]] [--no-commit] [--squash]
                 [--no-ff | --ff-only] [-e | --no-edit] [-s <strategy>]
                 [-X (ours | theirs)] [--allow-unrelated-histories]
                 [--signoff] [--[no-]autostash] [-q] [-m <message>] [-F <file>]
                 [--into-name <branch>] [<commit>]
                 | --abort | --continue | --quit
git check-attr   [--cached] [--source=<tree-ish>] [-a | --all | <attr>...]
                 [--] <path>... | --stdin [-z]
git cherry       [-v] [--abbrev[=<n>]] [<upstream> [<head> [<limit>]]]
git cherry-pick  [-n] [-x] [-s] [-e | --no-edit] [--ff] [-m <parent>]
                 [-X <option>] [--allow-empty] [--allow-empty-message]
                 [--empty=(drop | keep | stop)] [--keep-redundant-commits]
                 <commit>... | --continue | --skip | --abort | --quit
git diff-tree    [-r] [-m] [-v] [-s] [--root] [--stdin] [--no-commit-id]
                 [--pretty[=<format>]] [<diff-option>...] <tree-ish>
                 [<tree-ish>] [<path>...]
git diff-index   [-m] [--cached] [<diff-option>...] <tree-ish> [<path>...]
git diff-files   [-q] [<diff-option>...] [<path>...]
git patch-id     [--stable | --unstable | --verbatim]
git help         [-a] [-m] [<command>]
git version      [--build-options]
git submodule    [-q] [status [--cached] [--recursive] [<path>...]]
                 | init [<path>...]
                 | update [--init [--filter=<spec>]] [--recursive] [--remote]
                   [-N | --no-fetch] [-f] [--checkout | --merge | --rebase]
                   [--[no-]recommend-shallow] [--depth <n>] [-j <n>]
                   [--reference <repository>] [--dissociate]
                   [--[no-]single-branch] [<path>...]
                 | add [-b <branch>] [-f] [--name <name>] [--depth <n>]
                   [--reference <repository>] <url> [<path>]
                 | deinit [-f] (--all | <path>...)
                 | foreach [--recursive] <command> [<argument>...]
                 | sync [--recursive] [<path>...]
                 | summary [--cached | --files] [-n <n>] [<commit>] [<path>...]
                 | set-url <path> <url>
                 | set-branch (-b <branch> | -d) <path>
                 | absorbgitdirs [<path>...]
git stash        [push] [-k] [-S] [-u | -a] [-q] [-m <message>]
                 [--pathspec-from-file=<file> [--pathspec-file-nul]]
                 [--] [<path>...]
                 | save [-k] [-S] [-u | -a] [-q] [<message>] | list
                 | show [-u | --only-untracked] [<diff option>...] [<stash>]
                 | (pop | apply) [--index] [-q] [<stash>]
                 | drop [-q] [<stash>] | clear | branch <name> [<stash>]
                 | create [<message>] | store [-m <message>] [-q] <commit>
git rebase       [-i] [-r | --rebase-merges[=(no-)rebase-cousins]]
                 [--[no-]autosquash] [--update-refs]
                 [--[no-]reapply-cherry-picks]
                 [--onto <newbase> | --keep-base] [--[no-]fork-point] [-f]
                 [--[no-]autostash] [--empty=(drop | keep | stop)]
                 [--[no-]keep-empty] [--stat | -n | -v] [-x <command>]
                 [-X <option>] [--root | <upstream>] [<branch>] | --continue | --abort
                 | --skip | --quit | --edit-todo | --show-current-patch
git worktree     add [-f] [-q] [-d | --detach] [--[no-]checkout]
                 [--lock [--reason <text>]] [--orphan] [(-b | -B) <branch>]
                 [--[no-]track] [--[no-]guess-remote] <path> [<commit>] |
                 list [-v | --porcelain [-z]] | lock [--reason <text>] <path> |
                 unlock <path> | move [-f] <path> <new-path> |
                 remove [-f] <path> | prune [-n] [-v] [--expire <time>] |
                 repair [<path>...]
git remote       [-v] | show [-n] <name> | prune [-n] <name>
                 | add [-t <branch>] [-m <branch>] [-f] [--[no-]tags]
                   [--mirror[=(fetch | push)]] <name> <url>
                 | rename <old> <new> | remove <name>
                 | set-url [--push] <name> <url> [<old>]
                 | set-url [--push] (--add | --delete) <name> <url>
                 | get-url [--push] [--all] <name>
                 | set-head <name> (-a | -d | <branch>)
                 | set-branches [--add] <name> <branch>...
                 | update [-p] [<name> | <group>]...
git clone        [-q] [-v] [-l|--[no-]local] [--no-hardlinks]
                 [-s|--shared] [--reference[-if-able]=<repository>]
                 [--dissociate] [--separate-git-dir=<path>]
                 [--template=<directory>] [--bare] [--mirror]
                 [-c <key>=<value>] [--recurse-submodules[=<path>]]
                 [--[no-]shallow-submodules] [--[no-]remote-submodules]
                 [-j <n>] [-u|--upload-pack <command>] [--filter=<spec>]
                 [--sparse] [--[no-]reject-shallow]
                 [-n|--no-checkout] [-b|--branch <name>] [-o|--origin <name>]
                 [--[no-]single-branch] [--no-tags] [--depth <n>]
                 [--shallow-since=<date>] [--shallow-exclude=<ref>]
                 (<path> | <url>) [<directory>]
git fetch        [-q] [-v] [-p|--prune] [-P|--prune-tags]
                 [-t|--tags | -n|--no-tags] [-f|--force]
                 [-a|--append] [-u|--update-head-ok] [--dry-run] [--atomic]
                 [--porcelain] [--set-upstream] [--refmap=<refspec>]
                 [--no-write-fetch-head] [--all | --multiple <name>...]
                 [--depth <n>] [--deepen <n>] [--unshallow]
                 [--shallow-since=<date>] [--shallow-exclude=<ref>]
                 [--update-shallow] [--upload-pack=<command>]
                 [--filter=<spec>] [--no-filter] [--refetch]
                 [<remote> | <path> [<refspec>... | tag <tag>]]
git pull         [-q] [-v] [--ff | --ff-only | --no-ff]
                 [--rebase[=VALUE] | --no-rebase] [--[no-]autostash]
                 [--dry-run] [--all] [--set-upstream] [--[no-]commit] [--squash]
                 [-n | --stat] [--log[=<n>]] [-s <strategy>] [-X <option>]
                 [--allow-unrelated-histories]
                 [--depth <n> and the others of git fetch]
                 [<remote> | <path> [<refspec>...]]
git push         [-q] [-v] [-n|--dry-run] [-f|--force] [-d|--delete]
                 [--tags] [--all] [-u|--set-upstream] [--no-verify]
                 [--force-with-lease[=<ref>[:<expect>]]] [--force-if-includes]
                 [--receive-pack=<command>] [--atomic] [--mirror] [--prune]
                 [--follow-tags] [--porcelain] [-o <option>] [--repo=<remote>]
                 [<remote> | <path> [<refspec>...]]
git ls-remote    [--heads] [--tags] [--symref] [--upload-pack=<command>]
                 [<repository>]
git revert       [-e | --no-edit] [-n] [-s] [-m <parent>] [-X <option>]
                 [--reference] <commit>... | --continue | --skip | --abort
                 | --quit
git tag          [-a] [-s] [-u <key>] [-m <message> | -F <file>] [-e] [-f]
                 [--trailer <trailer>] [--cleanup=<mode>] [--create-reflog]
                 <name> [<object>] | -d <name>... | -v <name>...
                 | [-l] [-n[<num>]] [-i] [--column[=<how>]] [--color[=<when>]]
                 [--sort=<key>] [--format=<format>] [--contains [<commit>]]
                 [--no-contains [<commit>]] [--merged [<commit>]]
                 [--no-merged [<commit>]] [--points-at <object>]
                 [<pattern>...]
git init         [-q] [--bare] [-b <branch>] [--shared[=<permissions>]]
                 [--separate-git-dir <path>]
                 [<directory>]
git rev-parse    [--git-dir] [--git-common-dir] [--absolute-git-dir]
                 [--git-path <path>] [--show-toplevel] [--show-prefix]
                 [--show-cdup] [--path-format=(absolute | relative)]
                 [--is-inside-git-dir] [--is-inside-work-tree]
                 [--is-bare-repository] [--is-shallow-repository]
                 [--abbrev-ref[=(strict | loose)]] [--short[=N]]
                 [--symbolic] [--symbolic-full-name] [--not]
                 [--all] [--branches[=<pattern>]] [--tags[=<pattern>]]
                 [--remotes[=<pattern>]] [--glob=<pattern>]
                 [--exclude=<pattern>] [--since=<date>] [--until=<date>]
                 [--revs-only] [--no-revs] [--flags] [--no-flags]
                 [--default <rev>] [--sq] [--verify] [-q] <rev>...
git rev-parse    --sq-quote [<word>...]
git cat-file     (-t | -s | -e | -p | <type>) <object>
git cat-file     (--textconv | --filters) [--path=<path>] <object>
git cat-file     (--batch | --batch-check) [--batch-all-objects] [--unordered]
git hash-object  [-t <type>] [-w] [--stdin | --stdin-paths] [<file>...]
git update-ref   [-m <reason>] [--no-deref] [--create-reflog]
                 (-d <ref> [<old>] | <ref> <new> [<old>] | --stdin [-z])
git symbolic-ref [-m <reason>] [-q] [--short] <name> [<ref>]
git show-ref     [--head] [--heads] [--tags] [-q] [--verify] [<pattern>...]
git for-each-ref [--count=<n>] [--format=<format>] [--sort=<key>]
                 [--shell | --perl | --python | --tcl] [--color[=<when>]]
                 [--merged[=<commit>]] [--no-merged[=<commit>]]
                 [--contains[=<commit>]] [--no-contains[=<commit>]]
                 [--points-at=<object>] [--exclude=<pattern>]
                 [--ignore-case] [--omit-empty] [--include-root-refs]
                 [--stdin | <pattern>...]
git reflog       [show] [<log-options>] [<ref>] | list | exists <ref>
                 | delete [--rewrite] [--updateref] [-n] [--verbose] <ref>@{<n>}...
                 | expire [--expire=<time>] [--expire-unreachable=<time>]
                   [--rewrite] [--updateref] [-n] [--verbose] [--all | <ref>...]
git config       [<file>] [-z] [--name-only] [--show-origin] [--show-scope]
                 [--show-names] [--[no-]includes] [<type>] [--default <value>]
                 (--list | --get <key> [<pattern>] | --get-all <key> [<pattern>]
                  | --get-regexp <pattern> [<pattern>]
                  | --get-urlmatch <name> <url>
                  | --get-color <key> [<default>] | --get-colorbool <key> [<tty>])
git config       [<file>] [<type>] [--fixed-value] [--comment <text>]
                 (<key> [<value> [<pattern>]] | --add <key> <value>
                  | --replace-all <key> <value> [<pattern>]
                  | --unset <key> [<pattern>] | --unset-all <key> [<pattern>]
                  | --rename-section <old> <new> | --remove-section <name>
                  | --edit)
git config       (list | get | set | unset | rename-section | remove-section
                  | edit) [<file>] [<options>] [<words>]
                 <file> is --system, --global, --local, --worktree, --file <file>
                 or --blob <blob>; <type> is --type=<type>, --bool, --int,
                 --bool-or-int, --bool-or-str or --path
git update-index [--add] [--remove] [--replace] [--refresh] [-q]
                 [--really-refresh] [--unmerged] [--ignore-missing]
                 [--force-remove] [--chmod=(+|-)x] [--verbose]
                 [--[no-]assume-unchanged] [--[no-]skip-worktree]
                 [--cacheinfo <mode>,<object>,<path>]
                 [--index-version <n>] [--show-index-version]
                 [--[no-]split-index] [--[no-|force-|test-]untracked-cache]
                 [--[no-]fsmonitor] [--force-write-index]
                 [--index-info] [-g | --again] [--stdin [-z]] [--] [<file>...]
git sparse-checkout (init | list | set | add | reapply | disable | check-rules)
                 [--[no-]cone] [--skip-checks] [--stdin] [<path>...]
git checkout-index [-u] [-q] [-a] [-f] [-n] [--prefix=<string>] [--temp]
                 [--stage=(<number> | all)] [--ignore-skip-worktree-bits]
                 [-z] [--stdin] [--] [<file>...]
git ls-files     [-c] [-d] [-m] [-o] [-i] [-u] [-k] [-t] [-v] [-f] [-s] [-z]
                 [--eol] [--directory] [--no-empty-directory] [--deduplicate]
                 [-x <pattern>] [-X <file>] [--exclude-per-directory=<file>]
                 [--exclude-standard] [--error-unmatch] [--with-tree=<tree>]
                 [--resolve-undo] [--full-name] [--abbrev[=<n>]]
                 [--format=<format>] [--] [<file>...]
git write-tree
git read-tree    <tree-ish>
git commit-tree  <tree> [(-p <parent>)...] [(-m <message>)...] [-F <file>]
git ls-tree      [-d] [-r] [-t] [-l] [-z] [--name-only] [--abbrev[=<n>]]
                 [--full-name] <tree-ish> [<path>...]
git rev-list     [--count] [-n <number>] [--skip=<n>] [--objects]
                 [--parents] [--all] [--first-parent]
                 [--grep=<pattern>] [--author=<pattern>] [--merges]
                 [--no-merges] [--since=<date>] [--until=<date>]
                 [--topo-order | --date-order | --author-date-order]
                 [--reverse] [--boundary] [--left-right] [--left-only]
                 [--right-only] [--cherry-pick | --cherry-mark | --cherry]
                 [--children] [--ancestry-path[=<commit>]]
                 [--missing=<action>] [--exclude-promisor-objects]
                 [--filter=<spec>] [--no-filter] [--filter-print-omitted]
                 [--filter-provided-objects]
                 [--full-history] [--no-walk] [--timestamp]
                 [--abbrev-commit] [--quiet] [--branches] [--tags]
                 [--remotes] <commit>... [[--] <path>...]
git var          (GIT_AUTHOR_IDENT | GIT_COMMITTER_IDENT)
git check-ignore [-q | -v [-n]] [--no-index] ([-z] --stdin | <pathname>...)
git credential   (fill | approve | reject)
git credential-cache [--timeout <seconds>] [--socket <path>]
                 (get | store | erase | exit)
git credential-store [--file <path>] (get | store | erase)
git pack-objects [-q] <base-name> < <object-list>
git index-pack   [-v] [-o <index-file>] <pack-file>
git unpack-objects [-q] < <pack-file>
git verify-pack  [-v] [-s] <idx-file>
git verify-commit [-v | --verbose] [--raw] <commit>...
git verify-tag   [-v | --verbose] [--raw] <tag>...
git upload-pack  [--stateless-rpc] [--advertise-refs] <directory>
git receive-pack <directory>
```

Revisions take git's suffixes: `^` and `^<n>` for a parent, `~<n>` for n
first-parent steps, `^{}` and `^{<type>}` to peel, `@{<n>}` for a ref's nth
previous value, read from its reflog, and `<rev>:<path>` for what a path
held in that revision. `HEAD@{<n>}` is read from HEAD's own log, which knows of
changes of branch, `@{<n>}` from that of the branch. `<ref>@{<date>}` is what the
ref was at that time, in any form `--since` takes.

An id is shortened to seven digits, or more where the packs hold many objects,
or as many as `core.abbrev` says, and always as far as it takes to tell it from
the others. A shallow history, one that `.git/shallow` cuts off, ends there for
every command, and `--decorate` calls such a commit `grafted`.

`log` and `rev-list` take ranges: `A..B` for what B has and A does not,
`A...B` for what only one of them has, `^A` and `--not` to leave out, and
`A^@`, `A^!` and `A^-<n>` for a commit's parents. `--all`, `--branches`,
`--tags`, `--remotes` and `--glob` stand for refs, and `--exclude` before one of
them takes some away. `--left-right` says with `<` and `>` which side of
`A...B` a commit is on, `--boundary` adds the commits a range ends at with
`-`, and `--source` names the ref a commit was reached from.

The newest commit comes first unless `--topo-order`, `--date-order` or
`--author-date-order` keeps every parent behind all of its children. `log
--graph` does so too, and draws the lines git draws, in the colours of
`log.graphColors`: merges of any number of parents, `o` for a boundary and
`...` where a commit was passed over. With a path, a merge that has all of it
from one parent is followed there alone; `--full-history` follows every parent,
and with `--parents` or `--graph` each commit is shown with its nearest parents
that are shown. `log -g` goes through the log of a ref in place of a history.

For `A...B`, `--cherry-pick` leaves out the commits that change the same on both
sides, `--cherry-mark` shows them with `=`, and `--cherry` is that for the right
side without merges. `--children` names after each commit the shown ones that
stand on it, and `--ancestry-path` keeps to the commits between the two ends of a
range, or to those a given commit is related to.

`log -L <start>,<end>:<file>` follows lines through the history and shows what
each commit changed about them. An end can be a number, `+<n>`, `-<n>` or a
`/<pattern>/`, and `:<funcname>:<file>` is a whole definition. The lines are
followed through renames, and through the one side of a merge that has them all.
`show -L` prints the lines as they stand in one commit.

Not there: `--simplify-merges`, `--simplify-by-decoration`, `--show-pulls`,
`--decorate-refs` and `--stdin`. `rev-list --objects` keeps to the options it
had. Five things differ from Debian's Git on purpose: commits whose dates run
backwards never make a range show what it should leave out, `--left-only` and
`--right-only` also hold for two histories that share nothing, beside a graph
every line of a combined diff and of `-L` is set in, `log -L` shows every one of several
ranges a first commit brought, where Debian's shows the first one, and
`--ancestry-path=<commit>` finds the ancestors of a commit whatever the dates say.

A patch is git's: the same hunks, in the same places, down to which of
several equally short descriptions of a change gets written — how that is
arrived at is further down. Hunk headers carry the enclosing definition,
two changes closer than twice the context become one hunk, and a file that
does not end in a newline says so. `-U<n>` and `--unified=<n>` set how many
lines of context a hunk carries, three by default, and ask for the patch as
git does — so `git diff -U0 --stat` gives the summary and the patch both.
`--stat` scales its graph the way git does, to the width of the screen or
eighty columns, less what `--graph` takes. `--output=<file>` writes all of it
into a file, the messages of `git log` and `git show` as well.

A submodule that changed is shown as the two ids it stood at. With
`--submodule=log`, or `diff.submodule=log`, it is the subjects of the commits
between them, and with `--submodule=diff` the patch its own repository gives,
with what is changed there and not committed. Where its folder is empty the
repository kept under `.git/modules` answers; Debian's says `(diff failed)` there.

`--raw` writes a line for each file instead of a patch — the two modes,
the two ids as far as they are abbreviated, and what happened to it, as
`:100644 100644 <old> <new> M<tab><path>`. `git log --raw` shows that
under each commit, and `git whatchanged` is that under an older name, with
the one difference git keeps for it: a commit with nothing to show is not
shown at all. Recent git will not run `whatchanged` until it is told the
command is still in use, so `--i-still-use-this` is accepted here too and
changes nothing. A commit that changed nothing has no diff and no blank
line set aside for one, whichever form is asked for.

`git blame` with no revision named blames the file in the working tree, as
git does: a line no commit holds is written against an id of nothing but
zeros, with `Not Committed Yet` where the author would be and the present
moment for its date. The path has to be one git has heard of — in `HEAD` or
in the index — and there has to be a file there; the two complaints come in
that order, as git's do. Name a revision and the working tree is left out
of it; it may stand before the file or behind it.

`git annotate` is `git blame -c`: the same work in the older layout, where
the parts are set apart by tabs, the author and the date each take ten
columns and overrun them rather than be cut short, and a boundary commit's
id is written whole rather than marked with a caret.

`--word-diff` takes a hunk word by word rather than line by line: what
was taken out in `[-brackets-]`, what was put in `{+braces+}`, and the
rest as it stands. `plain` is that written out, `porcelain` says the same
one run to a line — `-`, `+` or a space in front, and a `~` where a line
ends — and `none` turns it off again. A word is any run of what is not
whitespace, and the space between words comes out with the side it
belongs to, which is how git writes it.

The patch is git's, not merely a patch. The whole of git's line diff is
here: Myers' algorithm in its linear-space form; the reduction that goes
before it, which sets aside the lines the two files share at top and
bottom and then every line no line of the other file matches, or that too
many of them match to mean anything; the two heuristics that give up on an
exact answer when one costs too much, one taking a path that has run a
long way clear of the middle once a long enough run of matching lines has
been seen, the other taking whatever has reached furthest at a ceiling on
cost; the sliding of each run of changes as far as the file allows; and the
indent heuristic that then picks where it reads best. Each of these
changes what comes out, and leaving any one of them out shows.

Two further pieces of git's behaviour come with them. A diff asked to show
no context at all first sets aside whatever long tail the two versions
already share, in whole blocks of a thousand bytes and back to a line
boundary — which is why `-U0` can describe a change differently from `-U3`,
in git and here alike. And a diff of words is taken one run of changed
lines at a time, with the lines between them written out as they stand, so
a word can never drift across a line nothing happened to; indentation gets
no say there, having nothing to say about words.

Measured over the last two hundred commits of this project's own history,
`git diff`, `git diff -U0`, `git diff -U8`, `git diff --word-diff` and
`git diff --word-diff=porcelain` are byte for byte what git writes, in
every one of the thousand comparisons, and so are `-W` and
`--ignore-blank-lines`. Over sixty commits the same holds for `-w`, `-b`,
`--ignore-space-at-eol` and `--ignore-cr-at-eol`, alone and with `--stat`,
`-U0` and `--word-diff`: four hundred and eighty of four hundred and eighty.
Over thirty commits, four hundred and fifty of four hundred and fifty
comparisons of the twelve ways these can be asked for together. So are `git blame` and `git blame -w` over fifty-eight of its
files, `--stat`, `--numstat` and `--shortstat` over twenty-five commits, and
`log -G` and `log -S` over seven patterns.

Whitespace can be overlooked, in each of git's four degrees: `-w` (or
`--ignore-all-space`) pays it no attention at all, `-b`
(`--ignore-space-change`) only to how much of it there is inside a line,
`--ignore-space-at-eol` only to what trails one, and `--ignore-cr-at-eol` to
a single carriage return before the end of a line that has an end of its own.
Name several and the widest wins, as in git. What gets compared is each line
with its whitespace taken out, but what a hunk shows is the lines themselves,
and indentation is read off those — so a run of changes still slides to where
it reads best in the file as written. A line that matches only because
whitespace was overlooked is shown as the new side has it, git's choice.
`git blame -w` follows a line back past a change of spacing; it is the only
one of the four git's blame takes.

Overlooking enough can leave a path with nothing to say, and then git says
nothing about it: no `diff --git` line, no place in `--stat`, `--numstat` or
`--shortstat`, and no count in their summary — though `--name-only` and
`--raw` still list it, which is also git. A path that was added, deleted,
renamed or given a new mode always has its header, empty diff or not.

`-W` (`--function-context`) reaches each hunk out to the whole definition the
change sits in: back to the line that opens it, past blank lines and other
definitions above, and forward to the line that opens the next one. Where
that leaves two changes in the same definition they become one hunk, however
far apart they are. Unlike a width of context it does not ask for the patch
itself, so `git diff -W --stat` is still only a stat.

`--ignore-blank-lines` passes over a run of changed lines that is nothing but
blank ones, when it stands at least a hunk's context away from a change that
is not; one among changes that count is still shown. What is passed over is
not in the stat either, and where a file's whole diff is blank lines nothing
is said about it at all. With whitespace already overlooked, a line of
nothing but spaces counts as blank too, which is git's rule.

`--check` says what a change brings in that it should not: whitespace at the
end of an added line, a space before a tab in its indent, a new blank line at
the end of the file, and any line that looks like a conflict marker left
behind. Each is reported where git reports it — `<path>:<line>: <what>.`, the
line itself under it, and the blank line at the end of a file reported once
where the run of them begins. It stands in place of every other output, and
the status is 2 when it found anything, from `git diff`, `git log` and
`git show` alike.

`--exit-code` says in the status whether anything changed, 1 for yes and 0
for no, and `--quiet` is that with nothing printed. Where whitespace is being
overlooked, a change that turns out to say nothing counts as no change, as it
does in git. `-s` forgets every output form asked for before it, and at most
one of `--name-only`, `--name-status`, `--check` and `-s` may be given.

`--inter-hunk-context=<n>` joins two hunks when no more than that many
unchanged lines remain between the context they already show. The value may
also be the next word, and `diff.interHunkContext` supplies it when the command
line does not. An explicit zero turns a configured value off. It reaches
`diff`, `log` and `show`, and does not itself ask for a patch.

`--minimal` searches every Myers edit box for the shortest edit path, even
when the default search would stop early. `--diff-algorithm=minimal` asks for
the same search; `--diff-algorithm=myers` and `=default` restore the default
search. `diff.algorithm=minimal` supplies the choice when the command line
does not. It reaches patches and stats from `diff`, `log` and `show`.
`--patience` anchors the diff on lines that occur once on each side, then uses
Myers in the gaps. `--histogram` prefers common runs with less frequent lines
and falls back to Myers when it finds no useful run. Both also accept
`--diff-algorithm=<name>` and `diff.algorithm=<name>`, and reach patches and
stats from `diff`, `log` and `show`. The command-line choice overrides the
configured one.

`git check-attr` reports attributes for paths without changing the files.
It reads `.gitattributes` from the working tree, falling back to the index
when a file is missing; `--cached` uses the index alone and `--source` reads
a named tree. Rules in deeper directories and `.git/info/attributes` take
precedence, attribute by attribute. It also reads `core.attributesFile`,
expands the built-in `binary` and named macros, and accepts paths on standard
input with newline or NUL framing. `--all` prints only attributes with a
value, and `-z` makes each output field NUL-delimited.

What the attributes ask for is done wherever a file goes into the repository
or comes out of it. Line ends follow `text` and `eol`, or `core.autocrlf` and
`core.eol` without them, and `core.safecrlf` warns or refuses. `ident` keeps
`$Id$` up to date, and `working-tree-encoding` stores a file as UTF-8 that lies
in the folder as something else: UTF-16 and UTF-32 are built in, other names are
those the C library knows. `filter` runs `filter.<name>.clean` and `.smudge`,
or one `filter.<name>.process` for all the files of a command; a filter that
fails stops the command when `filter.<name>.required` is set, and leaves the
file as it is otherwise. A process is not offered to delay its answers.

A commit message is stored in `i18n.commitEncoding`, whose name goes into the
commit unless it is UTF-8, and is shown in `--encoding=`, in
`i18n.logOutputEncoding`, or in the same.

`git help` with nothing named prints what `git --help` prints: this build's
commands, which are not git's and are not grouped as git groups them. Named
a command, it opens the manual page for it, `git-<command>`, as git does — and
anything that is not a command it looks for as one of git's guides,
`git<name>`, or by its own name if that begins with `git`. `git <command> --help`
and `git --help <command>` open the same page. For an alias it says what that
stands for. The page comes from whatever this build's `man` can find and show. `git help -a`
prints the same list as `git help`; `-g`, `-c` and the other lists of git are not
there.

A merge leaves `AUTO_MERGE` behind as in git, a ref standing for the tree the
merge arrived at by itself, for `git diff AUTO_MERGE` to show what was done about
the conflicts since. Unlike git's, `gc` keeps what it names. Everything else a
command leaves behind to say it is under way — `MERGE_HEAD`, `MERGE_MSG`,
`MERGE_MODE`, `SQUASH_MSG`, `CHERRY_PICK_HEAD`, `REVERT_HEAD`, the bisect
files, `REBASE_HEAD` and the rebase directories — is written and cleared
where git writes and clears it, and the parity harness compares them after
every scenario.

Global options: `-C <path>`, `-c <key>=<value>`, `--git-dir=<path>`,
`--work-tree=<path>`, `--no-pager` (accepted, nothing paginates),
`--version`, `--help` and `--list-cmds`, which prints the commands this
build has.

A command this build does not have is looked for as the program
`git-<command>` in `PATH`, and then as the setting `alias.<command>`: other
words for a git command, or behind a `!` a line for the shell, which runs at
the top of the working tree with `GIT_PREFIX` saying where it was called. An
alias cannot replace a command of git. Similar names are not suggested when
nothing is found.

The repository is looked for from the current folder upwards, up to the folders
in `GIT_CEILING_DIRECTORIES`, whose links are followed unless an empty name
stands before them. File systems are crossed on the way.

Configuration is read in git's order — `GIT_CONFIG_SYSTEM` or
`/etc/gitconfig` unless `GIT_CONFIG_NOSYSTEM` says yes, then `GIT_CONFIG_GLOBAL` or `~/.config/git/config` and
`~/.gitconfig`, then the repository's, then `GIT_CONFIG_COUNT` and
`GIT_CONFIG_PARAMETERS`, then `-c` — with git's
syntax: subsections, a valueless key meaning true, comments, continued
lines, quoted values with escapes, and `include.path`. A section and a
variable are matched without regard to case, and the subsection between
them exactly, as git matches them. Writing keeps the
rest of the file as it is, and the name's case as you typed it. The
identity in a reflog entry comes from `GIT_COMMITTER_*` or `user.name` and
`user.email`. With neither set, this build writes `bash-os
<bash-os@localhost>` where git guesses a name from the password file and
an address from the hostname: the guess is what git does, and not putting
the machine's name into a commit is what this does instead.

`GIT_AUTHOR_DATE` and `GIT_COMMITTER_DATE` are read the way git reads them,
which is to say only where they name a moment exactly: the raw form git
writes itself, `@<seconds>` with an optional zone, and a date and a time
written with `-`, `.` or `/` between the parts, with or without a `T`, with
the month by name or by number, and with a zone or without one — in which
case the zone is this machine's. Where the two numbers after the year
cannot both be months, the larger is the day, as git reads them. A day with
no time of it, and anything said in relation to now, is refused in git's
words: `fatal: invalid date format: <what was said>`.

Reads cover loose objects, every pack, and the alternates named by
`objects/info/alternates` or `GIT_ALTERNATE_OBJECT_DIRECTORIES`. A
repository can be a worktree, a linked worktree (a `.git` file), or bare.
Ref changes are made under a `.lock` file and append a reflog entry first;
when that cannot be written, the ref does not move. So git reads what bash-os writes and the other way round.

An option this build does not have is refused, never silently ignored: with
129 and the usage, or with 128 and a message that names it. The exceptions
are options of `gc` and `repack` that only say how to pack, such as
`--aggressive`, `--window=`, `--write-bitmap-index` or `--max-pack-size=`: they
are taken and change nothing. `clone --filter=` warns and fetches everything. A
command it does not have ends with 1, as git's does.

`git config` reads and writes the files git reads and writes, with its options
(`--get`, `--unset`) and with its verbs (`get`, `set`). `--type` reads a value
as `bool`, `int`, `bool-or-int`, `bool-or-str`, `path`, `expiry-date` or
`color`, and writes the first four in one form. A pattern picks among several
values: an extended regular expression, turned round by a `!` before it, or
the text itself with `--fixed-value`. `--show-origin` and `--show-scope` say
where a value stands. A change leaves comments and all other lines as they are,
and nothing is written into a file that cannot be read as settings.

A file may name others with `include.path`, or with `includeIf.<condition>.path`,
where the condition is `gitdir:`, `gitdir/i:`, `onbranch:` or
`hasconfig:remote.*.url:`. `--worktree` keeps settings for one working tree
where `extensions.worktreeConfig` is on.

A file that is damaged stops every command with the line and the name of the
file, as git does. Two things still work then, unlike in git: `git --version`,
and `git config` with a file named, so that the damage can be repaired. A comment
behind a heading stays there when the section is renamed.

`git branch` and `git tag` list what they have, and the same four tests
narrow either listing: `--merged` and `--no-merged` for what a commit
reaches, `--contains` for what reaches a commit, and `--points-at` for
what stands on one — a tag being weighed by what it peels to. `git branch
-v` adds the id, the subject and how far the branch has got from what it
follows; `-vv` names that branch as well. `git tag -n[<num>]` writes what
the tag says beside it — the annotation for an annotated tag, and the
commit's own message for a light one — a line at a time, the first beside
the name and the rest indented.

`git am` reads such mail back: each message's patch is applied and
committed with the author and date it carried, and `Applying: <subject>`
says which one is going on. A patch that will not go on stops it with
git's words and leaves what it was doing under `rebase-apply`, so
`--continue` takes it up once the paths have been settled by hand,
`--skip` passes over it, and `--abort` puts the branch back where it was,
unless commits of your own were made meanwhile. `--quit` ends it and leaves
everything as it is, `--allow-empty` records a mail without a patch, as
`--empty=keep` does from the start, and `--show-current-patch` shows the one
it stopped at. Names and subjects may be encoded words, headers may be folded
or stand at the top of the text, and the text may be quoted-printable or
base64, in another encoding, or in several parts. What `-3` does with a patch
that does not fit is described with the merges below.

`git format-patch` writes each commit out as mail, the way a patch is
sent: the magic `From <id> Mon Sep 17 00:00:00 2001` line, who wrote it
and when, the subject numbered `[PATCH n/m]`, the body, then `---`, the
stat, the summary and the patch, and a trailer naming what made it. That
last line is this build's own version rather than git's, which is the one
thing about the output that is deliberately not the same. Without
`--stdout` each patch is a file named for its subject, and `-o` says
where to put them. A merge is passed over: it is neither written nor
counted.

With `--cover-letter` there is a letter before the others with the names of the
commits and an overview of all their changes, for you to fill in; it begins with
the description of the branch where there is one. `--thread` ties the letters
together, `--from` sends them in your name and keeps the author in the text, and
`--base` says what they were made for. The `format.*` settings of git are kept
to. `--interdiff`, `--range-diff`, `--graph` and `-B` are not there, and are
refused.

`git range-diff` compares two versions of a series of commits, say before and
after a rebase: `=` stands between two that are the same, `!` between two that
differ, with the difference of their patches below, and `<` or `>` marks one
that is only in the old or the new series. Commits belong together so that the
differences between them are the least in all; with a higher
`--creation-factor` less similar ones are taken for a pair. Git misses the
least now and then when the old series is the longer one, and pairs others.
Of the forms of output `-p`, `-s`, `--stat`, `--shortstat` and `--name-only`
are there.

`git diff -R` shows a change as it would be to undo — the two sides swap,
and so do the letters in front of the paths — and `--no-prefix` leaves
those letters off.

`--color` shows a patch, a stat or a commit's header in git's colours, `auto`
only on a terminal, and the `color.diff.<slot>` and `color.decorate.<slot>`
settings change them. Space at the end of a new line, or before a tab, stands
out as `--ws-error-highlight` says. `--color-words` and `--word-diff=color`
mark words. `-a` reads every file as text, but not in a patch against several
versions, as of a conflict or a merge; `--binary` writes a patch that `git
apply` can put a binary file back with, and `-C` finds copies as well as
renames, with `--find-copies-harder` among all files. `--compact-summary` puts
new, gone and mode changes into the stat, and `--dirstat` gives each folder its
share of the change.

`-B` shows a file that was rewritten as such, all its old lines and then all its
new ones, and lets `-M` and `-C` find what became of its old contents: `-B<n>/<m>`
says how much of it has to change for that, and how much has to be gone for it to
be shown so. `--diff-filter=B` finds such files. `-O<file>`, or `diff.orderFile`,
names a file with a pattern on each line that says in which order the files come;
`--rotate-to` begins with one file, and `--skip-to` leaves out those before it. A
log goes on with the next one where a commit does not have it. `--anchored=<text>`
keeps a line that begins with the text and is there once in its place.

`--color-moved` gives lines that were only moved, also into another file, colours of
their own: `plain` all of them, `blocks` only blocks with twenty letters and digits
or more, `zebra`, the usual, two colours where blocks touch, and `dimmed-zebra`
makes what is inside of a block faint. `--color-moved-ws` says which white space
does not matter: `ignore-space-at-eol`, `ignore-space-change`, `ignore-all-space`,
or `allow-indentation-change` for a block that is indented further as a whole.
`diff.colorMoved`, `diff.colorMovedWS` and `color.diff.oldMoved`, `newMoved`,
`oldMovedAlternative`, `oldMovedDimmed` and so on set both.

`git diff` during a merge with conflicts shows the files that are not merged
against both sides at once, dense (`--cc`) or whole (`-c`), or against one side
with `--base`, `--ours` and `--theirs`. `git show` does the same for a merge,
and `git log` when asked: `-c`, `--cc`, `-m`, `--dd` and `--diff-merges=` with
every way but `remerge`. `git diff` also takes `A..B`, `A...B`, `A^!`,
`--merge-base`, two blobs, and one commit against several. `git diff --cc` with
one commit shows a file of the working tree against the index and that commit.

Not there: `--output-indicator-*` and a blob against a file. They are refused, not
passed over. A few things come out otherwise than in git: `--binary` can choose other
steps for the same change, and `git apply` makes the same file of it; `--check` also
names a file that is one blank line and nothing else; with `--relative` a file that was
renamed or copied from outside of the folder can be shown as a new one where git
compares it with what was there; and `--exit-code` with only `--summary` or `--dirstat`
says 1 for a change, where git 2.47.3 says 0.

The attribute `diff` of a file says how it is compared. `-diff`, which is also
part of `binary`, makes a binary file of it, `diff` one of text, and `diff=NAME`
follows the settings of `diff.NAME`: `textconv`, a command that writes a version
as text; `command`, one that writes the whole change; `xfuncname` or `funcname`,
the lines that head a hunk; `wordRegex`, `binary`, `algorithm` and
`trustExitCode`. `GIT_EXTERNAL_DIFF` and `diff.external` name a command for all
files. `git diff` uses both kinds of command, `log`, `show`, `commit -v`, `blame`, `-S` and `-G` only `textconv`, and `diff-tree`, `diff-index`,
`diff-files`, `stash show`, `format-patch`, `cat-file` and `grep` neither. What a
command makes is for reading: a patch from it cannot be applied. A command gets the
file as it stands in the working tree, with its line ends and through `smudge`. With `--textconv`,
`--no-textconv`, `--ext-diff` and `--no-ext-diff` it is said for one time.
The patterns that Git has of its own for languages, as in `diff=python`, are not
there; such a file has the usual heads, unless `diff.python.xfuncname` is set.
`diff.NAME.cachetextconv` changes nothing: what was made is not kept.

`git log --reflog` begins at every commit that a reflog names, also those no
branch has any more. What the reflog says was done is the text of
`GIT_REFLOG_ACTION`, where a script has set it.

`git reflog` is `git log -g --abbrev-commit --pretty=oneline` and takes the
options of `git log`; in a format `%gd` is the entry's name and `%gs` what it
says. `git count-objects` counts what the store
holds: the loose objects and what they take up on disk, and with `-v` the
packs beside them.

`git fsck` reads every object the store has, loose and packed, checks that
each one is named by what it holds, and then walks out from the refs, the
index and the reflogs to see what is reached. An object nothing points at
is `dangling`; with `--unreachable`, everything the walk did not arrive at
is listed, whether something points at it or not, and `--no-dangling`
leaves both out. A link it cannot follow is reported as git reports it,
`broken link from` one object `to` another, and the object at the far end
is `missing`. `--root` names every commit with no parent, `--tags` names
what each annotated tag points at, `--no-reflogs` stops the reflogs
counting as heads, and `--connectivity-only` follows the links without
reading what the objects hold. Named objects replace the heads it would
otherwise start from. The exit status is git's: 1 for something wrong with
an object, 2 for something that could not be reached, and both together
for both.

`git cat-file --batch-all-objects` reads from the same listing: with
`--batch-check` it names every object the store holds, in id order, with
its type and size, and with `--batch` it prints each one's contents after
that. `--unordered` is accepted and changes nothing, since the listing is
in order either way.

`git prune` takes away what that walk does not reach: every loose object
in this repository's own object directory, the temporary files a write
left behind, and the fanout directories that end up empty. `--expire`
keeps anything newer than the time given, `-n` says what would go without
taking it, and `-v` says it while taking it. Heads named on the command
line are walked instead of the refs, the index and the reflogs. Objects
inside a pack are not touched, and neither is an alternate's store.

`git repack` puts what those same heads reach into one pack. `-a` packs
everything reachable, and without it only what no pack holds yet — which
prints `Nothing new to pack.` when there is nothing. `-d` takes away what
the new pack makes redundant: with `-a` the packs it replaces, and either
way the loose copies of anything a pack now holds, along with the fanout
directories that empty out. A pack with a `.keep` file beside it stays,
and so does everything in it. `-q`, `-l`, `-f`, `--window` and `--depth`
are accepted and change nothing: this build packs from scratch every time,
in one thread. Repacking a clone of this project — 5,818 objects — gives
the same pack contents as git, object for object, in about five seconds
against git's three, and the pack comes out about one percent larger
because the delta search settles sooner. What is unreachable and loose is
left alone; `git prune` is what takes that away.

The format is `tar`, `tgz`, `tar.gz` or `zip`, or one that
`tar.<name>.command` sets; without `--format` the ending of the `-o` file
chooses it. A zip archive has to stay below 4 GiB.

`git archive` writes a commit's tree out as a tar: ustar headers, every
file owned by root and dated by the commit, the mode 0664 or 0775 by its
executable bit, symbolic links as links, and the commit's own id in a pax
header the archive carries. A path too long for a header is split across
the prefix field where there is a slash to split it at, and otherwise goes
into an extended header of its own, as git does it; so does the target of
a link longer than 100 bytes. `--prefix=` puts a
string in front of every name, and a directory entry of its own ahead of
them when it ends in a slash; paths named after the tree-ish limit what
goes in, and in a subfolder only that folder does, with names from there;
`-o` writes to a file rather than to the output. What `export-ignore` marks
stays out and `$Format:...$` is written out where `export-subst` asks for it,
by the `.gitattributes` of the archived tree, or of the working tree with
`--worktree-attributes`, and by `info/attributes`. Checked against
git byte for byte, over this project's own tree and over one made to have
the awkward names in it.

`--list` names the formats there are, with those of the user's. A command of
theirs runs in the top folder and gets the tar archive on its input.

`git remote show <name>` says what is known about a remote: where it is,
which branch its HEAD is on, which of its branches are tracked here and
which are new or stale, which of ours follow one of its, and what a push
would do to each — up to date, fast-forwardable, or with the local out of
date. `-n` answers from what is already here without asking the far end,
and says so where it would otherwise have looked. `git remote prune`
takes away the tracking refs whose branches over there are gone, and with
`-n` says which it would take. `git remote rename` moves the settings, the
tracking refs and their logs to the new name, and what other settings say of the
old one; the old refs go when all is there under the new name.

`git push --atomic` moves every ref or none. The receiving end looks at all of
them and asks its hooks first, then writes them; where one cannot be written,
those before it go back to what they were. Somebody who reads in between can see
some of them moved. `--mirror` makes the far end's refs those of this repository
and deletes the others; `--prune` does so for what the refspecs with a star
stand for. `--follow-tags`, or `push.followTags`, sends the annotated tags of the
commits that are pushed. `-o`, or `push.pushOption`, hands words to the hooks of
a far end that takes them; `git receive-pack` here does not. No push is signed.

`git reflog delete` and `git reflog expire` take entries out of a reflog. The ref
is locked meanwhile, so that no entry added at that time is lost.

`git checkout` and `git switch` say what they did, as git says it: the
branch they landed on, or that HEAD was already there, or that the branch
was made on the way; where HEAD was when it was on nothing but a commit;
and, for a checkout that detached without being asked to, the paragraph
git puts in front of that. Landing on a branch that follows another adds
how the two stand — up to date, ahead, behind, or diverged — read through
the remote's own fetch refspec, so a branch whose remote maps nothing says
nothing. `-q` leaves all of it out. A lone `-` is the branch HEAD was on
before this one, which is also what `@{-1}` names anywhere a revision
goes, read back out of HEAD's own log. `branch`, `checkout` and `switch` take
`@{-1}` for the name of that branch as well, so that `git branch -D @{-1}`
deletes it.

With `-m`, or `--conflict=<style>`, both go to the other branch also when it
has other versions of files that are changed here: what is changed is merged
into them, and a conflict is marked with the name of the branch and `local`.
Changes that are staged are refused. While the files are written the changes
are in the list of stashes, where they stay if that fails; `git stash pop`
brings them back. Two things are kept that Git gives up: a file deleted here
and changed there is a conflict, and where one side has a link and the other a
file, both are there, the file under the name `FILE~BRANCH`.

Where a word can be a revision or a file and there is both, git does not
guess: it asks for a `--`, before the files or behind the revisions. After
the first file there are only files.

`git bundle` puts the refs and the objects behind them into one file, to
be carried somewhere there is no network: the header names what it holds
and what it takes for granted, and the rest of the file is a pack.
`create --all` takes every ref and HEAD, named revisions take those, and
`<since>..<tip>` takes what is new since that commit and records the
commit itself as a prerequisite. `verify` says what a bundle holds and
what it needs, `list-heads` lists the refs, and `unbundle` puts the
objects into the repository and prints the refs for the caller to make,
which is where git leaves it too.

`git clone <path>` of a folder on this machine gives the new repository the
packs and loose objects of the old one as they are, by hard link where the
file system allows it and as copies elsewhere. Before that every pack is held
against its checksum, every loose object against its name, and everything the
branches and tags reach has to be there; when something is not right the far
end is asked over the protocol, which finds what can still be read or says
what cannot. What has arrived is looked at once more, since a `gc` over there
can move objects meanwhile. git itself does not look. A `file://` address and `--no-local`
always go over the protocol. A clone goes into a new folder or an empty one
and nowhere else, and one that fails takes away what it began.

A clone ended by a signal takes away what it has made, and a folder that was
there before stays, emptied. What is mounted somewhere inside is left alone;
git deletes the files in it.

`git clone <file>` clones straight from a bundle: the refs come out of the
header, the objects out of the pack, and what is made is a clone like any
other — tracking refs, the branch the bundle's HEAD was on, that branch
checked out, and the bundle's own path as the remote. A bundle that takes
something for granted cannot start a clone, since a clone starts with
nothing, and neither it nor `unbundle` will use one whose prerequisites
are missing.

A bundle written here is read by git — verified, listed and cloned from —
and one written by git is read here. What is not the same is the file: the
pack inside it is this build's own, and slightly larger. One other corner
differs: where two branches sit on the bundle's HEAD commit, a bare clone
may take a different one of them than git does.

`git bisect` halves a history to find where it went wrong. The verdicts
are refs — `refs/bisect/bad`, one `refs/bisect/good-<id>` for each good
commit, and `refs/bisect/skip-<id>` for one that could not be tested — so
a bisection survives anything that happens between two runs, and the
transcript `git bisect log` prints is what `git bisect replay` reads back.
`--term-new`/`--term-old` (or `--term-bad`/`--term-good`) give the two
ends words of one's own, which the refs and the transcript then use.
`reset` puts HEAD back where `start` found it.

With paths after `--` only the commits that change them count. `--first-parent`
stays on the first parent of each merge, and `--no-checkout` leaves the files
alone and keeps the commit to test in `BISECT_HEAD`. `visualize` is always
`git log`, never `gitk`. The output of `run` is not kept in a `BISECT_RUN` file.

A good commit need not be behind the bad one. Where it is not, the commit the
two part from is tested first: if that one is good the search goes on between it
and the bad one, and if it is bad the fault was repaired on the other branch,
which is said with status 3. Asked once, unless a verdict is given on another
commit than the one that was put out.

Which commit is offered next is git's own choice: the one that halves
what is left best, counted as how many of the remaining commits each one
reaches. Of two alike the older is taken. That count is worked out parents
first, taking a parent's count and adding one where a commit has a single
parent still in play, and walking only where two lines of history meet.
Once a commit was skipped git picks one at random from the better ones;
here it is always the best that is left, so the order may differ, not the
result. Where only skipped commits are left, all of them are named.

`git bisect run <cmd>` tests each commit by running a command: zero says
good, 125 says the commit cannot be tested and is skipped, anything else
up to 127 says bad, and from 128 on the test itself is taken for broken and
the run ends. A first 126 or 127 is tried on a good commit too, since a
command that cannot be run says nothing. git hands the words to the system; here they go through this
shell, so that a builtin can be the test, which in a tree with nothing
else in it is the only kind of command there is.

`git notes` keeps text beside a commit without changing it: a blob per
annotated object, in a tree under `refs/notes/commits`, with a commit on
that ref for every change and the message git gives it. `add` refuses to
write over a note that is there unless `-f` says to, `append` puts a blank
line between what was there and what is new, `copy` takes one note to
another object, `remove` takes it away, and `prune` drops the notes whose
objects are gone. `--ref` or `GIT_NOTES_REF` or `core.notesRef` names a
different notes ref, and a short name is taken to be under `refs/notes/`.
There is no editor here, so `add` and `append` need `-m` or `-F`.

`git log` and `git show` put a note under the message of the commit it is
about, indented the same way, with the ref named in the heading when it is
not the usual one; `--no-notes` leaves them out and `--notes=<ref>` reads
another ref. `%N` in a format is the note's text.

Notes are kept at the size git keeps them at while a tree is small: the
path is the annotated object's whole id. git spreads those names into
directories once a notes tree grows large, and reads either layout; a
repository with thousands of notes written here would therefore hold a
larger tree than git would have written, though git reads it and says the
same things about it.

`git gc` is the three of those in git's order. The reflogs go first —
entries older than ninety days, and thirty for one the ref can no longer
be walked back to, with the stash's left alone however old it is, and
what `gc.<pattern>.reflogExpire` says for the refs it fits — then the
refs are put into `packed-refs`, unless `gc.packRefs` says not to, then
everything reachable is packed and the loose copies taken away, then what
is unreachable and older than two weeks, and last the administrative
directory of a worktree that has been gone three months. `--prune=<date>`
moves that middle cutoff, `--no-prune` leaves the unreachable objects
where they are, and `--auto` does nothing at all until there are as many
loose objects or packs as git's own thresholds name. `--aggressive` is
accepted and changes nothing.

Where gc leaves the store is not where git leaves it. git puts recent
unreachable objects into a cruft pack; here they stay loose until they
are old enough for prune to take them. git also writes a commit-graph, a
reverse index and, in a bare repository, a bitmap. Here `gc` writes none of
them. Use `git commit-graph write --reachable` for a graph. What the repository
holds afterwards is the same either way, which is what the parity
scenario compares.

In use is what any worktree needs, also one that is locked or gone from its
place: its HEAD, index, reflogs and own refs, and the commits a rebase, a
bisect, ORIG_HEAD, FETCH_HEAD or MERGE_HEAD names. git does not count the
last four. When any of it, a ref or an object cannot be read, `gc`, `prune`
and `repack -a -d` stop with 128 and delete nothing.

What a head is, `fsck` takes from git: the refs, HEAD, the index, and the
reflogs. Two of the index's extensions count as well — the sides of a
conflict that was resolved, and the trees it has already worked out for
what it holds — so a repository shared with real git is read the way git
reads it. The `git` here writes neither extension, so an
object held only by one of them can appear here where git left it.

Two things about `fsck` are not git's. The order is one: git lists
unreachable objects in the order of its own object table, which is not
reproduced here, so a comparison has to sort. The other is how much of an
object is checked — the id it is stored under, whether it parses at all,
and whether a commit says who wrote it, rather than git's whole catalogue
of stricter rules about names, dates and modes.

`git log --follow <file>` carries the history past the commit that
renamed it: the path it asks about changes as the walk goes back, and
that commit reads as the rename it is rather than as a file appearing
from nowhere. A merge is passed by there, as git passes it by — a rename
cannot be followed through two parents at once. A word that is not a
revision but names a file is taken for a path, which is how
`git log <file>` works at all.

`git blame` holds each line of a file against the commits that could have
changed it, newest first: a line the commit before had in the same shape
passes to it, and one it did not is that commit's. Every parent of a
merge is asked, so a line that came in from the side is the side's and
not the merge's, and a file that was called something else is followed
back through the rename, with the old name in a column of its own.
`-s` leaves out the author and the date, `-l` writes the whole id, and
`-L` narrows it to a range of lines, given by numbers, by a count (`3,+5`)
or by a pattern (`/^main/,+9`), and may be given more than once.

With `-M` lines that were moved within the file stay with the commit that wrote
them, and with `-C` lines from other files that the same commit changed; `-C -C`
looks in every file where the commit made this one, `-C -C -C` always. A number
behind the letter is how many letters and digits there have to be, more than 20
for `-M` and more than 40 for `-C` when none is given. `--ignore-rev` and
`--ignore-revs-file`, or `blame.ignoreRevsFile`, name commits to look past, such
as one that only set the indentation anew: a line of theirs goes to the line
before that it is most like, marked with `?` or, where there is none, `*` when
`blame.markIgnoredLines` and `blame.markUnblamableLines` are set. `A..B` and
`--since` stop at an older commit, which then has a `^`, and `--reverse A..B`
tells for each line of `A` the last commit that still has it. The file is given
with `--contents` when it is not the one in the working tree; that file, those of
`--ignore-revs-file` and of `-S` are named from the top of the working tree, as Git
takes them.

`-p` and `--incremental` are for programs. The latter writes each piece down when
it is found, and does so in Git's order: over 12,000 calls with random histories,
with merges, renames, moved and copied lines, and with these options in all
mixtures, gave what Git 2.47.3 gives, byte for byte.

`blame` calls people by the names in `.mailmap`, `mailmap.file` and `mailmap.blob`.
`log` and `shortlog` do not yet.

A patch comes from outside, so what it names is checked before anything
is written: a path that climbs above the worktree, one that starts at the
root of the filesystem, and one that leads into `.git` are each refused
with git's `invalid path`, and nothing is read or written for them.
Tree and index entries also reject empty, dot, parent, and `.git` path
components. Checkout and patch application walk parent directories through
directory descriptors and refuse symlink parents. Checkout and restore may
replace a symlink at the final path without touching its target; patch
application refuses a symlink at that path. Worktree paths exceeding the
4095-byte full-path limit are rejected before patch results are written.
A patch line is kept whole, however long it is: a path or a hunk line is
not cut down to fit a fixed buffer.

`git apply` takes a patch back the way it came: the hunks are matched
against the files, moving up or down where a line has shifted, and a hunk
with no leading context has to match the start of the file, one with no
trailing context its end — which is git's rule, and why a patch made
against a file's first lines is refused where one made against its middle
is not. Nothing is written until every file's hunks have been placed, so
`--check` is the same run without the writing, and a patch that fails
anywhere leaves everything alone. `--stat`, `--numstat` and `--summary`
say what a patch would do, `-R` turns it around, `-p<n>` says how much of
each path to drop (`rename from` and `rename to` have already lost the
`a/` and `b/` prefix, so they drop one fewer component), and `--index`
and `--cached` carry it into the index
as well, or into the index alone. A binary file comes from the data in the
patch, or from the repository if it has what the patch names. A patch with
damaged data is refused as a whole; Git leaves out the file and what follows
it, and says so on standard error alone.

In a subfolder, the names of a plain patch begin there, or at the top if they
lead to the folder that way; what a patch has for other folders is left out
without a word. Outside a repository the files are those that are there, and
`--index` and `--cached` are refused. A mode in a patch counts as `100644`,
`100755`, `120000` or `160000`, and a file does not become a link or a link a
file but by a patch that deletes the one and makes the other. The commit of a
submodule is changed in the index, and its folder is made or, if it is empty,
taken away; a line that names no commit is a corrupt patch. A name that would be
a file and a folder at once is refused before anything is written, also by
`--check`. Taking back a deletion with `-R` brings the file's mode back too,
where Git 2.47 makes every such file an ordinary one.

Patches of other programs are read too: names with a time behind them,
`f.orig` beside `f`, and `/dev/null` or the first second of 1970 for no file
at all. Hunks may come in any order but not touch the same lines, a file may
come twice, and two files may change names with each other. A hunk that is
cut off, or that has more or fewer lines than it says, is a corrupt patch;
`--unidiff-zero` allows hunks without context and `--allow-empty` a patch
with nothing in it. `--recount` counts the lines anew, for a patch that was
edited by hand; `--allow-overlap` lets hunks touch the same lines; `-C<n>` is
content with fewer lines of context that fit.

`--directory=` puts a folder before every name, and `--include=` and
`--exclude=` choose files by pattern, the first that fits deciding. `-3` merges
a file by way of the version that the patch was made for, when the repository
has it, and leaves a conflict where both changed the same; `--ours`, `--theirs`
and `--union` settle one. `--reject` writes the hunks that fit and puts the
others into `<file>.rej`; the index then stays as it was. Without it a patch
goes in whole or not at all: everything new is first written beside its place,
in files named `.apply-` and a number, and takes its place by a rename, so a
full disk or a folder without permission changes nothing. After a `kill -9` such
a file can be left over. Several patches in one command count as one, where Git
writes those before the one that fails.

`--whitespace=` says what happens to mistakes of whitespace in added lines:
`warn` (as without it), `nowarn`, `fix`, `error` or `error-all`;
`apply.whitespace` has the same words. `core.whitespace` and the attribute
`whitespace` say what a mistake is, and `git diff --check` goes by them too.
`--ignore-whitespace` and `apply.ignoreWhitespace` find lines that differ in
whitespace only.

In a few places this is not what Git 2.47 does: `apply -N` in a repository notes the new
files and leaves the rest of the index alone, which Git empties; a merge of two
links leaves ours and a conflict, not a link to a text with markers;
`--inaccurate-eof` does not join lines in the middle of a file; and a name that
leads out of the folder ends with 128 before anything is looked at.

`git grep` searches what the repository tracks, and nothing else: the
files in the working tree by default, the index with `--cached`, or the
trees and files named on the command line, which are written in front of the paths.
`--untracked` adds the files the repository does not know and does not ignore, and
`--no-index` takes every file below the folder, also outside a repository.
`--recurse-submodules` goes into the submodules, `--max-depth` not further down than
it says below each path. A file marked `--assume-unchanged` is searched as the index
has it, one marked `--skip-worktree` only with `--cached`.

`-i`, `-w`, `-v` and the kind of pattern decide what counts as a match: `-G` basic,
`-E` extended, `-F` plain text, `-P` as in Perl. Several patterns fit a line when
one of them does; `--and`, `--not` and brackets ask for more, and with `--all-match`
a file has to hold every one of them somewhere. `-l`, `-L`, `-c` and `-q` answer
about files; for lines there are numbers and columns (`-n`, `--column`), only the
matches (`-o`), the lines around (`-A`, `-B`, `-C`), the heading of the function a
line is in (`-p`), and the whole function (`-W`), each heading being what `git diff`
shows, with `diff=NAME` of the attributes. `--heading` and `--break` set the files
apart, and the colours follow `color.grep` and its slots. `-O` opens the files in a
pager. `grep.lineNumber`, `grep.column`, `grep.patternType`, `grep.extendedRegexp`,
`grep.fullName` and `grep.fallbackToNoIndex` are heeded. The number of threads is
accepted and makes no difference.

A file with a NUL near its start, or with the attribute `-diff`, is binary, and then
git says only that it matches; `-a` takes all for text, `-I` passes over what is
binary. Each run of text between the NUL bytes is searched on its own, so an anchored
pattern holds to the line it is in. In three things this git differs from Debian's on
purpose: it says that a binary file matches also with `-A` and `--break`, where
Debian's says nothing; the column of a second match in a line is the one it is in; and
paths of a submodule in a tree are written from where the command was run.

`git shortlog` gathers the commits by who wrote them: every subject under
its author, oldest first, or just the counts with `-s`, ordered by name
or by count with `-n`, and with the address as well under `-e`. Named a
range it walks the history itself; named nothing, with something feeding
it, it reads git's own log from there, which is how it is usually
reached — `git log | git shortlog -sn`.

Short ids are as long as git makes them: `core.abbrev` digits, or, left to
itself, a length that grows with the number of packed objects, seven at
least, and more where that names two objects.

`git describe` calls a commit by the nearest tag behind it, how far back
that tag is and the commit's own short id — `<tag>-<n>-g<id>`, or the tag
alone when it names the commit. Only annotated tags count unless `--tags`
says otherwise, `--long` always writes the three parts, `--abbrev=0`
writes the name alone, `--always` falls back to the id, `--exact-match`
takes nothing but a tag on the commit itself, `--match` narrows which tags
count, `--candidates=<n>` how many are weighed, and `--dirty[=<mark>]`
says when the working tree has moved on. Where two tags name one commit,
git keeps the annotated one, the later of two annotated ones, and the
first read of two light ones; this does the same, and with `--all` — where
any ref may name a commit, not only a tag — a tag is kept over a branch.

`git describe --contains` asks the other question: not which tag is behind
a commit but which name reaches it, as `<tag>~<n>` or `<tag>~<n>^<m>` when
the way there crosses a merge. That is what `git name-rev` works out, and
it is here too: every ref is walked down from, each commit taking the best
name offered it — a tag over anything else, an older tag over a newer,
and between two of a kind the nearer one, which is git's own order. A
commit no ref reaches is `undefined`, and `describe --contains` refuses
it. `--name-only` leaves the given name off the line, `--tags` keeps to
tags and writes them without the `tags/`, `--refs=<pattern>` narrows which
refs may name anything, `--all` names every commit in the store, and
`--annotate-stdin` writes a stream through with every id in it named.

Which of the commits found are shown is git's own set of filters, and
`git rev-list` takes them too: `--grep=`, `--author=` and `--committer=`
are basic regular expressions over the message and over "Name <email>",
with `-E` for the wider ones, `-F` for a pattern that stands for itself,
`-i` to ignore case, `--invert-grep` and `--all-match`; `--merges`,
`--no-merges`, `--min-parents=` and `--max-parents=` count parents; and
`--since=` and `--until=` take a date. A date is read the way git reads
one — `@<seconds>`, a day or a moment written out, relative forms such as
`3.days.ago`, `last friday` or `noon yesterday`, and mixtures — and what it
leaves unsaid is filled in from the present moment, so a bare day means that
day at this time of it. A month back is the same day of the month before. Text
without any date in it is taken for the present moment, as git does.

Two of the filters read the commit's own diff rather than the commit:
`-S<string>` keeps the commits that changed how often the string appears
in a file, and `-G<pattern>` those that added or took away a line the
pattern matches; either may be written with its argument beside it or after
it. A pattern is read the extended way, as git reads one, and
`--pickaxe-regex` makes `-S` read its string as a pattern too; `-i` covers
both. What is then shown of a commit are the files that the search has found;
`--pickaxe-all` shows all of the commit, and `--full-diff` does the same where
paths have chosen it. A merge answers to neither search, as it does not for git:
the diff git shows for one is empty unless it is asked for another, with `-m`,
`-c`, `--cc`, `--diff-merges=` or `--first-parent`.

`git show` takes all of these options too. It shows what it is given one after
another and does not walk, unless there is a range among it: `git show A..B`
shows each commit of the range. With paths it shows only commits that changed
them, and of those only the changes there. `--exit-code` makes the status of
either command 1 when something was changed, and `git show` ends with the first
object of that kind.

`--skip=<n>` passes over the first few commits that would have been shown —
in the order the walk found them, before `--reverse` turns them round and
before a limit counts them, which is git's order. `--all` starts from every
ref there is, however many that is.

A subject is the message down to its first blank line, with the breaks
inside it written as single spaces and the whitespace at each line's end
dropped, and the body is what follows that blank line: `%s`, `%b` and the
one-line form all read them that way. `%B` is the message whole, subject and
body alike, exactly as it was written.

`git branch --list` takes as many patterns as are given and shows the
branches whose names match any of them, matching the name as git does —
without the `refs/heads/` or `refs/remotes/` in front. `git tag --sort=<key>`,
`git branch --sort=<key>` and `git for-each-ref --sort=<key>` put a listing in
order by any field a format may name, or by `version:refname` (`v:refname`),
a leading `-` turning the comparison round, the last key given mattering most,
and the name settling whatever the keys leave undecided. The version order is
the one git uses, where a run of digits counts as a number and a run with a
leading zero as a fraction; `versionsort.suffix` is followed. `branch.sort`
and `tag.sort` set the order where no key is given.

`--format` takes the same fields in all three commands: the name of the ref
and its parts, the object with its id, type and size, the headers of a commit
or a tag, the people and dates in it, the subject, body and trailers, the
upstream and the push target with `:track` and `:trackshort`,
`%(ahead-behind:<commit>)`, `%(HEAD)`, `%(worktreepath)` and `%(color:...)`, a `*` in front
asking for what a tag stands on; `%(align:...)` and `%(if)`, `%(then)`,
`%(else)`, `%(end)` arrange them. Not there yet, and refused by name:
`%(signature)`, `%(is-base:...)`, `:mailmap`, and `%(deltabase)` and
`%(objectsize:disk)` of an object that is in a pack.

A branch follows another one as git arranges it: a start that is a remote's
branch is followed, `-t` asks for it with any branch, `--track=inherit` takes
over what the start follows, and `branch.autoSetupMerge` and
`branch.autoSetupRebase` are read. Renaming, copying and deleting a branch
does the same with its settings. `git checkout x` and `git switch x`, where
no branch `x` is and one remote has it, make it and let it follow; with
several remotes `checkout.defaultRemote` decides, or nothing is done.

A path is written the way git writes one. Where a name holds a byte that
would not read back as itself — a control character, a quote, a backslash,
or, unless `core.quotePath` says otherwise, anything outside ASCII — the
whole name is put in double quotes with the offending bytes escaped, as C
would escape them and octal for the rest. The short status and `--porcelain`
put a name with a space in it in quotes as well, so that their columns can be
told apart; the second version of the porcelain, the long status, `ls-files`
and `ls-tree` do not. A `diff --git` line and the `---` and `+++` lines that
follow it quote the prefix and the name together, as one name, and a name
with a space in it is followed there by a tab. With `-z` — which `status`,
`ls-files`, `ls-tree` and the name forms of `diff` all take, and which asks
`status` for the porcelain where nothing else has — a record ends in NUL and
a name stands exactly as it is, there being nothing it could be confused
with; a rename then names the new path first and the old second, where the
arrow would otherwise be.

An ignore rule that excludes a directory excludes everything under it,
and nothing below can be brought back: `git check-ignore -v` names that
rule for a path inside such a directory, as git names it. A directory
whose content is ignored to the last file is itself what
`git status --ignored` reports, while an ignored file inside an untracked
directory is named on its own — and a `.gitignore` deeper down is read as
the walk reaches it.

A stat is drawn to whatever `--stat=<width>[,<name-width>[,<count>]]` asks
for, or the same in `--stat-width=`, `--stat-name-width=`,
`--stat-graph-width=` and `--stat-count=`: a name too long for its column
is cut from the left at a directory boundary and written with a leading
`...`, and the files past `<count>` are one `...` line of their own, with
the summary underneath still counting them all.

`git ls-files` answers with what the index holds, and with `-m`, `-d` and
`-o` what has changed, gone, or was never taken in — the last of those
listed one file at a time, or one directory at a time with `--directory`,
and filtered through the ignore rules only when `--exclude-standard` says
to. `-i` narrows any of them to what those rules cover, and is refused
without `-o` or `-c` to narrow, as git refuses it. `-t` puts git's letter
in front of each line — `H` held, `C` changed, `R` removed, `?` untracked,
`M` unmerged — and `-s` writes the index's own record of the path, which
is also what `-u` writes for each side of a path a merge did not settle.

`git ls-tree` reads one level at a time, going below only where `-r` says
to or where a path named on the command line leads. A path written with a
trailing slash names what is inside that tree rather than the tree itself,
`-d` keeps the trees alone, `-l` adds each blob's size, and `--abbrev=<n>`
shortens the ids.

An ignore rule decides what `git add` takes in, and has nothing to say
about what is in already: a tracked path is staged however the rules read,
which is what git does, and `-f` takes in an ignored one. `git reset`
takes a path where a revision would go — `git reset <file>` is how a
staged change is put back — lists what it left between the index and the
files under "Unstaged changes after reset:", and says where a `--hard`
landed. Before the first commit HEAD stands for the empty tree, so a reset
then empties the index rather than complaining that HEAD is not a
revision.

`git log` writes a date the way `--date=` asks for it: `default`, `raw`,
`iso`, `iso-strict`, `short`, `unix`, `rfc`, `relative`, `human`, and a
`format:` pattern of the caller's own, each of them also with a `-local`
suffix that reads the time off the clock in front of the reader instead of
the one the commit recorded. `%ad` and `%cd` follow that option, while
`%at`, `%ai`, `%aI`, `%as` and `%ar` each name a mode of their own.

`human` leaves off whatever the reader can work out for himself: a date
from today is said as a distance, one from the last few days keeps its
weekday and time, one from this year adds the month and day, and an older
one is the month, the day and the year with no time at all. The zone is
shown only where the date is not, and only when it is not the reader's
own. Near or far is counted in days on the calendar, not in seconds, so
the same commit reads differently either side of the reader's midnight —
which is git's own arithmetic, checked against it across five zones.

Branches, tags, remote branches and the stash are shown beside a commit; other
refs, those of a bisection among them, only with `--clear-decorations` or
`log.initialDecorationSet=all`.

The names that point at a commit go where git puts them: `--decorate`
after the id, `--decorate=full` with every ref written out whole, and with
neither option a terminal is decorated and a pipe is not, which is what
`auto` means. `%d` and `%D` carry the names whatever `--decorate` says,
since a format that asks for them has asked already. What HEAD stands on
comes first, as `HEAD -> <branch>`, and the rest follow in git's own
order.

`git merge` fast-forwards when it can, merges three ways when it cannot,
and says what it did in git's words — `Already up to date.`, `Updating
a..b` and `Fast-forward`, or `Merge made by the 'ort' strategy.` followed
by a stat. Nothing is written until every change is known to be safe, so a
merge that would overwrite an untracked file or a local change is refused
with the working tree as it was. A merge that does not settle leaves the
conflict markers in the working tree, the three sides in the index as
stages 1, 2 and 3, and `MERGE_HEAD` behind; `git status` then reports the
unmerged paths, `git add` settles one, `git commit` concludes the merge
with two parents, and `git merge --abort` puts everything back.

A file that one side renamed keeps what the other side did to it, and a file
added to a directory that the other side moved is put in the new place as a
conflict for the user to look at. A file on one side and a directory, or a
link, of the same name on the other are parted: the file is left beside it as
`NAME~HEAD` or `NAME~BRANCH`. The same goes for `cherry-pick`, `revert`,
`rebase` and `stash pop`. `ort` (or `recursive`) and `ours` are the
strategies there are; merging several commits at once is refused, as is
signing.

A merge that ends in a conflict in a file with changes that are not staged is refused
before anything is touched, also where git would leave the file as it is, as for one
that the other side deleted: `--abort` writes such a file anew, and the changes
would be gone.

With `--autostash`, or `merge.autoStash` and `rebase.autoStash` in the
configuration, `merge`, `rebase` and `pull` put changes that are not committed
aside before they begin and bring them back when they are through, also after
`--abort`. Where the changes do not fit any more they stay in the stash, and
that is said. They are on the disk before a file is touched, and `git gc` keeps
them. An untracked file that stands in the place of a tracked one, or a folder with
such files, is in no stash: the command then ends with 128 and touches nothing.
Unlike git's it does so for ignored files as well. After `merge --squash` or
`--no-commit` the changes come back with the commit.

`git am -3` (or `am.threeWay`) merges a letter whose patch does not fit: the
files it was made for are looked up by the ids in the patch, which have to be in
the repository, and what the patch did to them is merged into HEAD. Conflicts are
left as those of a merge are.

`git diff --binary` and `git format-patch` give the bytes of a file that is not
text, whole or as what changed in it, whichever is shorter. `git apply` checks
that the file is the one the patch was made for, and that what comes out is what
the patch promises.

`git diff --no-index` compares two files, two folders, or a file with the one of
its name in a folder, whether a repository knows them or not; `-` is standard
input. `git diff` does the same without the option outside of a repository, and
where one of two paths lies outside of it. The status is 1 when they differ.

`git update-index --assume-unchanged` has a file passed over when changes are
looked for, `--skip-worktree` has it left alone altogether; a command that would
have to write over a changed one stops and says so. `git commit <file>` and
`git checkout -- <file>` go by the name they are given, so they do look at a file
marked the first way; one marked the second way counts as not there for them.
`--again` takes in those files anew whose index entry is not that of HEAD.

`git checkout-index` writes files as the index has them, to their places or with
`--prefix` to others, or with `--temp` to new files whose names it prints. It writes
over a file only with `-f`. A folder with files in it stays then too, where git
deletes it.

A command that would write files looks first whether every object it needs is
here. When one is not, it names the file and the object, ends with 128, and has
changed nothing.

`git cherry-pick` and `git revert` are the same operation with the sides
swapped: both take what one commit changed against its parent and merge it
into HEAD, one forwards and one backwards. A pick keeps the original
author and message; a revert writes `Revert "<subject>"` and says which
commit it undoes. Either can conflict, and then leaves `CHERRY_PICK_HEAD`
or `REVERT_HEAD` behind for `--continue` or `--abort`, with `git status`
saying which is under way. A commit puts all of that away afterwards, as
git's does — the merge it concluded, and the pick or revert whose change it
carries.

An `--abort` that was cut short can be given again, also that of a merge: a file
that has its old contents already is not in the way. The first one notes in
`.git/ABORTING` what it is about to undo, just before it changes the first file;
the next one goes by it only when nothing was staged and `HEAD` was not moved
since. Without that note `--abort` is as strict as Git's, but for two things: a file
that git does not know and that holds just what is to be written, or the beginning
of it, is not in the way of `rebase --abort` and `--skip`; and an `am -3 --abort`
that was refused leaves the conflict in the index, where Git's has cleared it. Where a file was only half
written it is named; `git restore` it and give `--abort` again. A state file in
`.git` that is a symbolic link is replaced; what it leads to is left alone.

Several commits, or a range, are taken in turn, and what is left of them is
kept in `.git/sequencer` in git's own form, so that `--continue`, `--skip`,
`--quit` and `--abort` go on from there. A file of bash-os, `begun`, names the
commit that is being taken: when the command is killed before that commit is
made, `--continue` and `--skip` make it, where git goes on with the next one.
`-x` adds a line that says where a
pick came from and `-s` a sign-off, after whatever trailers the message has.
A change that is already there stops the pick unless `--allow-empty`,
`--keep-redundant-commits` or `--empty=` says what to do with it.

`git log`, `git show` and `git reflog` take `--pretty=` and `--format=` with
the named formats, `format:` and `tformat:` strings and the `pretty.<name>`
of the configuration. `format:` puts a line end between entries and
`tformat:` after each one. `--diff-filter=` keeps the kinds of change its
letters name, or leaves out those in small letters.

`git diff-tree`, `git diff-index` and `git diff-files` are the comparisons
`git diff` makes, told with the modes and ids in full for a script to read.
`diff-tree` does not go into directories without `-r`. All three take `-c` and
`--cc` for merges.

`git cherry` says which of one branch's commits another already has, by the
name of the change rather than the name of the commit: a patch id, which is
what the change comes to once it is hashed without regard for where in the
file it landed or what stood around it. A commit whose patch is over there
already is marked `-`, the rest `+`, oldest first; `-v` adds the subject and
`--abbrev=<n>` shortens the id, which is written whole by default. Named
nothing, it asks the branch this one follows, and says so where there is
none.

`git patch-id` reads patches from standard input and writes each patch id
beside the commit id carried by the stream, or forty zeroes when there is no
id. Its default, `--unstable`, preserves the historical result and depends
on file order. `--stable` gives the same result when files are reordered;
`--verbatim` also keeps whitespace that the other forms discard. The
`patchid.stable` and `patchid.verbatim` settings choose those forms when no
option does.

That is what a rebase leaves out as well: a commit whose patch the upstream
already has is passed over with `warning: skipped previously applied commit
<id>`, and the hint that names `--reapply-cherry-picks` — which brings them
back, to be dropped one at a time instead as each turns out to do nothing.
`advice.skippedCherryPicks` turns the hint off.

With no `-m` and no `-F`, the message is written in an editor, which is
`GIT_EDITOR`, then `core.editor`, then `VISUAL`, then `EDITOR`, and `vi`
when nothing names one; `:` does nothing, as it does for git. What the
editor is given is git's own template — the two lines about what will be
ignored, who wrote it when that is not who is committing it, the date
when a commit is being amended, and the status underneath, every line
behind a `#` — and what comes back is the message with those lines taken
out. An empty message is `Aborting commit due to empty commit message.`
and nothing committed. `-e` opens the editor over what `-m` said; a
merge starts from `MERGE_MSG`, and `--no-edit` takes it as it stands.
`git tag -a` is written the same way, over git's note, and an empty one
is `fatal: no tag message?`.

`git stash` keeps its stack where git keeps it: in `refs/stash`'s own
reflog, which is why `stash@{2}` is just a revision. A stash is two
commits — one for the index as it stood, one for the working tree, whose
parents are where HEAD was and that index commit — and they come out with
the same ids git's do. Applying one is a three-way merge against where it
was taken, so it can conflict like any other, and a pop that conflicts
keeps the entry and says so.

`-u` takes what is not tracked yet along with the rest. Those files
become a third commit with no parent of its own — `untracked files on
<branch>: …` — standing as the stash's third parent, which is how git
marks that it has them; they then leave the working tree, and a
directory left empty goes with them. An ignored file is one of them only
with `-a`, and a repository of its own never is. Popping puts them back where nothing stands in their way, and
where something does it says `<path> already exists, no checkout`,
leaves that file alone and keeps the entry. Even a pop whose tracked
half is refused puts the untracked half back and says where it stands,
which is what git does.

With paths only those are saved and taken back to HEAD. `-S` takes what is
staged and leaves the rest, `-k` leaves what is staged in place, and
`--index` brings back what was staged as staged. `git stash branch` starts a
branch where the stash was taken and pops it there. `-p` asks for each
change whether it is to be put aside. `git stash drop` writes the new list
beside the old one and changes its name then: killed, or on a full disk, it
leaves the old one as it was. `list` takes the options of `git log`.

`git clean` takes a directory without tracked files as one where all in it
goes, and else what may go, file by file: ignored files stay without `-x`, and
so does a repository of its own without a second `-f`. `-i` asks what
is to go. Where
git removes a whole ignored directory although only a part of it was named
(`git clean -fX build/part`), only that part goes here.

A repository that holds another one is read the way git reads it. The
index entry for a submodule is a commit id, not a file: what the
repository over there has checked out is what the entry is held against,
the directory itself is never read, and nothing inside it is this
repository's business — not as untracked files, and not when `git add`
names the path, which stages the commit that submodule has now. `status`
says which kind of change it is, as git does: `M` for a commit that
moved, `m` for content of its own that changed, `?` for nothing but
untracked files in it; the long form spells the same out after the name
— `(new commits, modified content, untracked content)` — and
`--porcelain=v2` carries git's `S<c><m><u>` field. A `diff` shows a
submodule the way git shows one, as the `Subproject commit` line
changing. A submodule that was never cloned has nothing to say, which is
also git's answer. `checkout` and `restore` of a path that is a submodule set
the commit in the index and leave its folder as it is.

Where two sides moved a submodule, `merge`, `cherry-pick`, `revert`, `rebase`
and `stash pop` look into its repository: the commit that contains the other is
taken, and anything else is a conflict with a hint of what to do. Nothing is
changed in the submodule; `git submodule update` brings it to the new commit.

`rm` and `mv` take a submodule as they take a file, and keep its three parts
together: the index, its section in `.gitmodules`, and the paths by which the
folder and its git directory find each other. Both stop when `.gitmodules`
has changes that are not staged. The git directory stays in `.git/modules`.
A file of yours in the place of a submodule is in no commit. Only a command that
throws changes away takes it: `reset --hard`, `checkout -f`, `switch
--discard-changes`, and `restore` or `checkout` of that path. Any other keeps it
where the submodule stays, or stops before it changes anything where something
else is to go there; Git overwrites the file when the submodule changes. `stash`
takes such a file along when there is something else to stash.

A submodule gives way to a file when nothing is lost with its folder: it is at
the commit the index has, without changes or files of its own, and its
repository is in `.git/modules`, where it stays. Otherwise the command stops
before it writes anything, also `checkout -f` and `reset --hard`; Git removes
the folder with all that is in it. That holds for the submodules inside it too,
for files marked with `update-index --assume-unchanged` or `--skip-worktree`,
for a repository or a worktree of another one anywhere in the folder, and for a
file that is to go where a folder above the submodule is.

**Ignored files count for nothing, as in `git rm`: they go with the folder.** Take
what you want to keep out of it first.

Where a submodule becomes a folder with files of the outer repository, those
files are written into it when the submodule has no changes and no files or
commits of its own; the rest of what it had checked out stays there as files that
nobody added. Otherwise the command stops before it writes anything. Git writes
over a changed file there with `-f` and `--hard`.

A file is not moved into the folder of a submodule; Git does that and drops
the submodule from the index.

Reading the files of a submodule runs the filters its settings name, so only
`status`, `diff`, `describe --dirty`, `commit` and `submodule deinit` do that.
`reset`, `checkout`, `stash`, `ls-files -m`, `add` and `update-index` look at
the commit it has checked out and no further. `--ignore-submodules=<when>`,
`submodule.<name>.ignore` in the settings or in `.gitmodules`, and
`diff.ignoreSubmodules`, in this order, leave out its untracked files
(`untracked`, what `diff` does by itself), look only at its commit (`dirty`) or
leave it out altogether (`all`). `diff.ignoreSubmodules` holds for
`status` and `diff` only, not for `diff-files`, `diff-index` and `describe`.

`git rebase -i` writes the list of what it is about to replay, hands it
to the sequence editor — `GIT_SEQUENCE_EDITOR`, then `sequence.editor`,
then the ordinary editor — and does what comes back. The list is git's,
down to the note under it, and the commands are `pick`, `reword`,
`edit`, `squash`, `fixup`, `exec`, `break` and `drop`, in full or by
their first letter. A line struck out drops that commit; lines moved
about are replayed in the order they are in; a list with nothing left in
it is `error: nothing to do` and the branch is untouched. `reword` and
`squash` ask for the message in the editor, over git's note about what
is being combined and where the rebase stands. `edit` stops with git's
words about amending, and `git rebase --continue` then folds whatever
was staged into that commit, asking for the message as git asks. `exec`
runs its line through this build's own shell — a machine with no other
one can still rebase — and a failure stops the rebase with git's
warning.

A commit that already stands where it would land is moved to rather than
replayed, as git does: the run of them at the start is stepped over in
one go, which is why a rebase that changes nothing says nothing at all,
and each one after that is a `rebase: fast-forward` in the log.

A plain rebase replays what one branch did, and a merge did none of it:
the merges are left out and what they brought in is replayed on its own,
in the order git replays it — by date, then set so that nothing stands
before a commit it descends from.

`git rebase -r`, or `--rebase-merges`, keeps them instead. It writes a
list of another shape: `label onto` for the commit the rebase lands on,
then a section for each branch that was merged in — a `# Branch <name>`
comment, a `reset` to where it grew from, its commits, and a `label`
naming its tip — and then the branch being rebased, whose merges are
`merge -C <commit> <label>` lines. The names come from the merge
messages, as git's do: `Merge branch 'side'` gives `side`, a pull
request gives what stands after `from`, anything else gives the whole
subject, with everything that is not a letter or a digit turned into a
dash and a number added when two would be called the same. A commit two
branches grew from is labelled `branch-point`. A branch that grew from
further back than this rebase itself keeps where it was, unless
`--rebase-merges=rebase-cousins` says to move it onto the new base too.
The labels are refs under `refs/rewritten` while the rebase runs, and go
when it finishes or is called off.

`--update-refs`, or `rebase.updateRefs`, carries the other branches
along: every branch standing on a commit about to be replayed gets an
`update-ref` line after that commit's pick, and each one is moved to
where its commit ended up. The moves happen when the whole rebase is
done, not as it goes, so a rebase that stopped and was taken up again
still knows about them — they are written down in
`.git/rebase-merge/update-refs`, three lines to a branch, the way git
writes them. Each branch moved says `rewritten during rebase` in its
reflog, and at the end the rebase lists what it moved.

The three commands can also be written by hand in any `-i` list. `label`
names where HEAD stands, `reset` comes back to a name or a commit, and
`merge` merges a label in — reusing the message and author of the merge
it is replaying, moving to that merge when nothing about it has changed,
and otherwise held against the base the two sides share, made up from
several where there are several. A merge that does not settle stops the
rebase with `Could not apply`, leaves `MERGE_HEAD` behind, and
`git rebase --continue` then asks for the message and makes the merge
commit, exactly as git does. A merge of more than two commits cannot be made
again that way: such a list is refused before anything is changed.

`git submodule` covers what a checkout needs and what putting one
together needs. `status` says
where each one stands: a minus for one with nothing checked out, a plus
for one whose commit is not what the index records, and after the path
what `describe` would call that commit — `heads/main`, or
`heads/main-2-g1234567` when it is not a ref's own tip. `init` resolves
the url `.gitmodules` gives — a relative one against `remote.origin.url`,
or against this repository when it has none, which git warns about and
so does this — and writes it into this repository's configuration, where
`update` reads it. `update` fetches what is missing, puts its git
directory where git puts one (`.git/modules/<name>`, with a `.git` file
in the submodule naming it) and moves it to the commit the index
records; `--init` does the registering on the way. A second `update`
with nothing to do says nothing, as git's does. The url may be a path or
an address this build can reach; the nested commands run as this build's
own git, in a child of their own.

`add` takes a repository in: it clones it where it is to live, puts its
git directory under `.git/modules`, writes the name, path and url into
`.gitmodules` — the url as it was given, relative and all — says here
where that really points, and stages both the file and the gitlink.
`deinit` is the other way round: the working tree of the submodule is
emptied and this repository forgets where it came from, while what is
under `.git/modules` stays, so a later `update` puts it back without
fetching anything. A submodule with changes of its own is not let go of
without `-f`, in git's words. Where the repository of the submodule, or of one
that it has itself, lies in the folder, it is moved under `.git/modules`
first, as `absorbgitdirs` does by itself and `rm` does too. When that cannot
be done, since that place is taken, on another device or not writable, or the
repository has worktrees or borrows objects by a relative path, the command
stops before anything is removed. Another repository somewhere in the folder,
also one that is ignored, stops it as well without `-f`; Git deletes that one.
`foreach` runs a command in each submodule
that is there, with `$name`, `$sm_path`, `$displaypath`, `$sha1` and
`$toplevel` set as git sets them, saying `Entering '<path>'` first unless
told to be quiet, and stopping at the first command that fails. A command in
one word is shell text; one in several words is run with the others as its
arguments, as they are, and without those variables.

Where the commit the index records is not in the submodule yet, `update`
fetches it. `--remote` goes to what the branch at the far end has now,
`--merge` and `--rebase` bring your own commits along, and
`submodule.<name>.update` may say so for good. A command there (`!command`) is
run only from your own configuration; a `.gitmodules` with one is refused.
`--recursive` goes on into the submodules of submodules. With
`submodule.active`, or `submodule.<name>.active`, only some of them are
looked after. `-j` is accepted, and they are fetched one after the other.

`git clone --reference` and `--shared` read objects from another repository
on this machine, whose folder is written to `objects/info/alternates`. Such a
clone needs that repository: what is deleted and pruned there is gone here,
as with git. `--dissociate` copies everything and then lets go of it, but
only after each object has been found here. `--filter` makes a partial clone,
see [Partial clones](#partial-clones). `--sparse`
takes only the files at the top, and `git sparse-checkout add` more. `--server-option` is not sent, and a warning
says so.

`git add -u` with a path that nothing in the index is of is an error, and stages
nothing. `git stage` is `git add`.

`git add` stages a directory that holds a repository of its own as the
commit it stands at — a gitlink — and says what git says about adding an
embedded repository, unless `--no-warn-embedded-repo` says not to, which
is what `submodule add` passes. A gitlink is not an object of this
repository, so `rev-list --objects` leaves it out, as git's does.

`git rev-list --objects` writes the commits first and then the tags, trees and
files, each once and with the path it was found at; it also takes a tree or a
file by itself (`HEAD:docs`), and with paths names only what lies under them.
`--objects`, `--parents` and paths together are refused.

`git rebase` replays what a branch has that its upstream does not, one
commit at a time, each replay being the same three-way merge a cherry-pick
makes. HEAD is detached for the replay and the branch only moves at the
end, which is why aborting leaves the branch exactly where it was. A
replay that stops writes the state into `.git/rebase-merge` under git's own
names, so `git status` reports the commands done and remaining the way git
reports them, and `--continue`, `--skip` and `--abort` pick it up.

Without an upstream the branch goes onto the one it follows. What that one
had at some time, going by its reflog, is then not replayed, although it may
have been taken out since; `--fork-point` asks for this with a named branch,
`git merge-base --fork-point` shows the commit, and `git pull --rebase` does
the same. `--onto` names another place to go to, also as `A...B` for where two
branches parted, `--keep-base` stays where the branch began, and `--root`
replays all of it. `--autostash` puts changes away first and brings them back
at the end; if they do not fit any more they stay in the list of stashes.
`-X` hands an option to the merges, also to those after `--continue`.
`--autosquash`, or `rebase.autoSquash` with `-i`, puts each commit whose
subject begins with `fixup! `, `squash! ` or `amend! ` behind the one that it
names, by its subject, its id or how its subject begins; `git commit
--fixup` and `--squash` make such commits. In the list, `fixup -C` takes the
message of that commit, and `fixup -c` opens it in the editor. The commands
of `-x` run behind each commit with all that was melded into it. A `fixup` or
`squash` that takes back all that its commit did stops the rebase: `git commit
--allow-empty` keeps the commit without changes, `git reset HEAD^` drops it.
`--rebase-merges` together with `--root` ends with a message.

`--apply`, `--whitespace=`, `-C<n>` or `rebase.backend=apply` replay by patches
instead, as `git am -3` does with letters, with the state in
`.git/rebase-apply` as Git has it: either can go on where the other stopped.
`--whitespace=fix` goes over all commits even if the branch stands where it
should. `--signoff`, `--committer-date-is-author-date` and `--reset-author-date`
go with it, and hold after a stop too, where Git forgets the last two. Where the
branch was is written down before anything moves, so that `--abort` brings
everything back after a `kill -9` as well.

`git worktree` adds a second checkout of the same repository: a `.git`
file pointing at an administrative directory under `worktrees/`, with its
own HEAD, index and logs, and refs and objects shared through `commondir`.
The repository layer already read that arrangement — it is how a linked
worktree is found — so the command mostly writes what the reader expects,
including the two reflog entries git leaves in a new worktree's HEAD. A
branch checked out in another worktree is marked with a `+` by
`git branch`, and using it twice is refused.

Renames are found the way git finds them: a deletion and an addition are
one rename when the content is the same, or close enough. "Close enough"
is git's own measure — both files are cut into chunks, each ending at a
newline or after 64 bytes, and the score is the source's bytes that
survive in chunks the destination also has, against the larger file. Half
is the threshold, and the same number out of a hundred is the `similarity
index` a patch shows. Over a hundred and twenty randomly edited renames
the score matches git's every time. `git diff`, `git log`, `git show` and
`git status` all report renames, `--no-renames` turns it off, and a
comparison that ends at the working tree looks for them too — what is
there has been hashed but not written down, so the files themselves are
read to weigh a pairing. A path renamed in the index and edited since is
`RM`, as git writes it.

Clone, fetch and pull go over the protocol, the way git goes over it even
when both repositories are directories on this machine: `upload-pack` is
started at the far end, `ls-refs` says what it has, and `fetch` asks for
what is missing here — naming what is already here, so a second fetch
carries only what the first one did not. A fetch takes the refspecs it
was given or the one the remote is configured with, `--prune` to drop
what the far end no longer has, and `--tags` for every tag; the tags that
point at what it fetched come with it either way, which is what
`include-tag` asks for. What came over is written into `FETCH_HEAD`,
with the one the branch follows marked for merging and the rest not.

`git fetch origin A:B` writes the branch B here, and what this repository
keeps of the remote's A as well. A branch that is checked out somewhere is
not written, one that would lose commits needs `+` or `-f`, and so does a
tag that is here already. Nothing moves before all that came is known to be
complete: a missing object ends the fetch, the push or the bundle.

The remote can be a path or a URL rather than a name, and then there is
nowhere for what it brings to land: there are no remote-tracking refs for
something that is not a remote, so it goes into `FETCH_HEAD` and nowhere
else — whatever the far end has checked out when nothing was asked for,
and otherwise the branches and tags named, each one left for a merge to
take. Naming `FETCH_HEAD` afterwards means the first line of it, which is
how git reads it too, so `git merge FETCH_HEAD` and `git log FETCH_HEAD`
say what they say in git. No tag comes along uninvited that way, which is
also git's rule.

`git pull` is a fetch and then one of two things: a merge, or — with
`--rebase`, or `pull.rebase` — this branch replayed on what came over.
It passes on what it was given, so `git pull <path> <branch>` fetches
that branch from there and joins it. What a merge joins is what the fetch
wrote down, which is why the merge says where it came from —
`Merge branch 'main' of ../far` — and what a replay goes onto is the
branch this one follows, when there is one.
`--ff-only` refuses anything but a fast-forward, in git's words, and
`pull.ff = only` says the same thing standing. What comes back is a packfile,
kept the way git keeps one: exploded into loose objects when it holds
fewer than a hundred, written into `objects/pack` beside a generated
index when it holds more.

A push is the same conversation the other way round, in the protocol git
still uses for it: `git receive-pack` sends out the refs this repository
has and what it can do, the pushing end sends the change it wants and a
pack, and the report says what became of it. Both halves are here, so
this build pushes into git and git pushes into this build. The far end
refuses a branch it has checked out, one whose old id is not what the
pusher thought, and one whose objects did not arrive, each in git's
words; a push that would lose commits is the pushing end's to refuse,
and the far end allows one unless `receive.denyNonFastForwards` says
otherwise, which is git's rule; what it says for itself goes down the
second side-band channel, which is what puts `remote:` in front of every
line of it. A pack whose deltas lean on objects it does not
carry — which is what git sends when the far end already has them — is
completed from what is here, so a second push of a large file that
changed in one place carries the change and not the file.

A push says what it wants as refspecs: `<branch>` for the obvious thing,
`<src>:<dst>` to land it under another name, `+<src>:<dst>` or `--force`
to move a ref that would otherwise lose commits, and `:<dst>` — or
`--delete <dst>` — to unmake one. `--tags` adds every tag this
repository has, `-u` makes the branch follow where it was pushed, and
`--dry-run` says what all of that would do without doing any of it.

A short name on the far side of a refspec is the ref the far end has by it,
branch or tag; when it has none, the new ref is of the kind the near side is.
A tag that is there is not replaced without force. Without a refspec,
`remote.<name>.push`, then `push.default` and the upstream say what goes, and
`branch.<name>.pushRemote` and `remote.pushDefault` say where. A branch or
tag named without `:<dst>` goes where a matching `remote.<name>.push` sends
it, or with `push.default=upstream` to its upstream, and else to its own name.
`--force-with-lease` replaces a ref only if the far end still has it as it
was last seen here, or as `<expect>` says. The `pre-push` hook is run.

At the far end `receive.denyDeletes`, `receive.denyDeleteCurrent`,
`receive.denyCurrentBranch` and `receive.denyNonFastForwards` are followed,
the last but one for linked worktrees too; `updateInstead` is refused, and so is
the push that would need it. `transfer.hideRefs`, `receive.hideRefs` and
`uploadpack.hideRefs` keep refs from the other side, and a push cannot change
a hidden one; `receive.maxInputSize` limits a push.

A remote may have several `url` or `pushurl` values: a push goes to each of
them, a fetch asks the first. `url.<base>.insteadOf` and `pushInsteadOf`
rewrite an address everywhere, the longest match first.

The pushing end refuses two things before it sends anything, the way git
does, and tells them apart the way git does: a tip it has never seen
wants fetching first, and one it has seen but not built on would lose
commits. A push may only move a branch forward, and is refused into a branch the far end has checked out,
with git's words for both. It takes a path or a URL as readily as the name
of a remote, and records a tracking ref only for the one that has a name to
record it under.

A clone takes the branch it was asked for with `-b`, leaves the working
tree alone with `--no-checkout`, and calls the remote what `--origin`
says rather than `origin`. A branch the far end has not got is refused
in git's words, before anything is written.

A bare clone is a different thing from a checkout without a working tree:
it is where the branches live, so git writes them as branches rather than
as tracking refs, keeps no fetch refspec, and points HEAD at the branch
the far end's HEAD named. This build does the same, and says so the way
git says it — `Cloning into bare repository '<name>'...`.

Packfiles can be made, indexed, checked and taken apart again.
`git pack-objects` reads the ids to pack from its input — `git rev-list
--objects --all` names them — and writes `<base>-<sha>.pack` beside its
`.idx`. An object that is nearly the same as one already written goes in
as the difference between them rather than whole. Which objects those
are is a matter of order: like with like, then by the path each was
found at hashed the way git hashes it, then the larger first, and within
all that the order the history was walked in — so one revision of a file
or a tree sits next to the one before it. Each object is then held
against the ten written before it, and the smallest difference wins, so
long as it is under half the object and the chain it joins is under
fifty long. A pack written here names a delta's base by how far back it
is; a pack sent over the wire names it by id, which needs nothing agreed
between the two ends. `git index-pack` builds
an index from a pack alone, which means resolving every delta in it, both
the kind that names its base by offset and the kind that names it by id.
An index is a function of its pack, so the two implementations must write
the same index bytes for the same pack even though they would never pack
alike, and that is what the test asks for. `git verify-pack` reads the
pack through its index and checks it end to end, and `git unpack-objects`
writes a pack's objects back out loose.

Every transport here holds a conversation rather than reading another
repository's files. For a path the far end is started — this build's own
`git upload-pack`, or whatever `--upload-pack` names — and protocol v2
goes over the pipe between them; for an `http://` or `https://` address
the same packets go in the body of a request, which is what git calls
smart HTTP. Either way the shape is git's: the server offers what it can
do, the client asks for one command at a time, and everything is framed
in pkt-lines, four hexadecimal digits of length and then that many bytes,
with the three lengths that carry no payload meaning the end of a
section, a divide inside one, and the end of a response.

An advertisement over HTTP may open by naming the service before it says
what the far end can do, with a flush between the two; git's own backend
leaves that line out and the large forges put it in, so both are read.

`ls-refs` answers with the refs asked for, carrying what HEAD points at
and what a tag points at. `fetch` answers with a packfile down the first
side-band channel, holding everything the wants reach that the haves do
not; a client that says `done` gets the pack straight away, and one still
negotiating is told which of its haves are here and that this end is
ready.

Over HTTP a conversation is a request at a time: the refs come from a
`GET` of `info/refs`, and each command after that is a `POST` whose body
is the packets that would have gone down the pipe. `curl` does the
talking — the builtin when this build has it, and the command otherwise,
which is how `pkg` fetches — so TLS, and everything else about reaching
a host, is settled in one place. What comes back is read from memory
rather than from a descriptor, which the pkt-line reader does either way.
A far end that asks for a name and secret is answered from the address, by
the helpers of `credential.helper`, by a program that asks, or at the
terminal, in this order. None goes with the first request, only once that
came back without an answer, which is when git asks too.

- `store` keeps them in a file, and `cache` in the memory of a process of its
  own, for 15 minutes or `--timeout=<seconds>`. Any other helper is a program:
  `!command` is a line for the shell, a path is that program, and a name stands
  for `git-credential-<name>` beside git's own programs or in `PATH`. It is told
  `get`, and afterwards `store` for what was accepted or `erase` for what was
  refused, and reads and writes lines of `name=value` as git's helpers do
  (gitcredentials(7)). It is not offered `authtype`, so it answers with a name
  and a password.
- `GIT_ASKPASS`, `core.askPass` or `SSH_ASKPASS`, the first of them that is
  set, is a program that gets the question as its argument.
- The terminal is asked last, whatever standard input is, and does not show the
  password. `GIT_TERMINAL_PROMPT=0` and `credential.interactive=false` turn the
  questions off; then it says so and ends with 128.

`credential.<address>.*`, `username`, `useHttpPath`, `sanitizePrompt` and
`protectProtocol` are read. `git credential fill`, `approve` and `reject`,
`git credential-store` and `git credential-cache` do the same for scripts;
`git credential-cache exit` forgets all at once.

A redirect is followed on the first request and no other, which is what
git means by `http.followRedirects = initial`; `true` and `false` are taken too: what follows goes to the
address it ended up at, and a name and password are asked and sent for that one.

These settings of `http.*` are read: `sslVerify`, `sslCAInfo`, `sslCAPath`,
`sslCert`, `sslKey`, `sslVersion`, `proxy` (and `remote.<name>.proxy`),
`extraHeader`, `userAgent`, `cookieFile`, `saveCookies`, `lowSpeedLimit`,
`lowSpeedTime` and `followRedirects`, with the variables that go before them,
such as `GIT_SSL_CAINFO`. As `http.<address>.<name>` one is for what lies below
that address, compared as git does it; `git config --get-urlmatch http.<name>
<address>` shows which one counts.

**A setting for one address is never used for another**, and here this goes
further than git: where a server sends on to another one, the request to that one
has what the settings say of its own address, while git keeps to those of the
first, an `sslVerify = false`, a client certificate and a header with a token among
them. An `Authorization` or `Cookie` in an `http.extraHeader` for all addresses is
left out there too; a header of any other name, such as `X-Token`, is sent on, as
by git: one that is a secret belongs in `http.<address>.extraHeader`.

A server that asks for a login gets the one `~/.netrc` has for its host, before
any helper is asked; with a name in the address only the password of that name
will do. With `http.cookieFile` set, even to nothing, cookies a server sets are
kept for the other requests of the same command, and with `http.saveCookies` in
that file. A proxy too gets a login only once it asks for one.

`pinnedPubkey` and `sslCipherList` cannot be done here, so that a request they are
for is refused. A key with a password is not opened, a proxy is not spoken to by
https, and one that wants a login gets it as `Basic`. `.curlrc` is not read.

`core.sharedRepository` and `git init --shared` give the files of the repository the
modes git gives them, for others of the group or for all.

Both ends stand on their own. git's client clones and fetches through
this build's `upload-pack` and gets the history it would get from git's;
this build's client fetches from either server and gets the same; it
clones, fetches and pushes over HTTP against git's own `http-backend`;
and the packets themselves match git's, request for request.

Over ssh the same conversation runs through a command on another
machine: `ssh://[user@]host[:port]/path` and the scp-style
`[user@]host:path` both name one, and what runs there is
`git-upload-pack '<path>'` or `git-receive-pack '<path>'`, the path
quoted for the far end's shell. Where those have another name or place,
`--upload-pack` and `--receive-pack` give it for one command, and
`remote.<name>.uploadpack` and `remote.<name>.receivepack` for good. Which ssh is used is `GIT_SSH_COMMAND`,
then `core.sshCommand`, and with neither this build's own — `ssh run`,
which needs no PATH and no other program on the machine. A command that
is named is treated as git treats one: this build tells one ssh from
another by what it is called, the one called `ssh` is given
`-o SendEnv=GIT_PROTOCOL` so the far end learns which protocol version
is meant and `-p` for a port, and anything else is handed the host and
the command and nothing besides — asking such a command for a port is
refused in git's words. The builtin is told the same things in its own
terms: `--setenv GIT_PROTOCOL=version=2` and `-p`. A bracketed address —
`[2001:db8::1]:repo.git` — keeps its own colons, and a path that begins
with `~` is left for the far end's shell to expand.

`ssh run [user@]host <command>` is what carries it: one command on
another machine with this process's own input and output on it, and the
remote command's own status at the end. That is what a protocol needs
and what `ssh exec` — which hands over a file and collects two blobs —
cannot do. With no `-i`, the keys everybody keeps under `~/.ssh` are
tried in ssh's order. The `sshd` builtin hosts the same conversation
from the other side: a command it runs has the channel on its streams
rather than being run to completion and reported afterwards, so it can
answer a client that is waiting to hear before it speaks again.

Both ends work over it: this build clones, fetches and pushes through
git's `git-upload-pack` and `git-receive-pack`, and git clones and
pushes through this build's. A fetch asks for protocol version 2, which
the far end learns from `GIT_PROTOCOL`. An sshd passes that on only with
`AcceptEnv GIT_PROTOCOL` in its configuration, and Debian's does not
have it; the far end then answers in version 0, as does an HTTP server
that knows no other, and the fetch goes on in that. All there is to
notice is that every ref is listed, however few are wanted.
`protocol.version` 0 or 1 asks for the older ones from the start, and
`git upload-pack` here serves all three. In version 0 this build says all
it has at once and asks for the plain acknowledgment, one line, so
neither end can wait for the other to read.

With nothing else on the machine the whole of it is this build: the
`git` builtin reaching out, the `ssh` builtin carrying it, the `sshd`
builtin hosting it, and a far end at the other end. The test does
exactly that, over the loopback address.

A clone or fetch need not bring the whole history. `--depth <n>` brings so
many commits down from each branch, `--shallow-since=<date>` those not older
than the date, and `--shallow-exclude=<ref>` those the ref does not reach. The
commits such a history ends with are listed in `.git/shallow`, and every
command takes them for the first ones. Later on, `git fetch --deepen <n>`
goes further down from there, `--depth <n>` counts anew from the branches,
and `--unshallow` brings what is missing. All of this works both ways: this
build asks for it, and answers another git that does.

With any of these a clone takes one branch, that of the far end's HEAD or
the one `-b` names, and the tags that point into what it brings;
`--no-single-branch` takes them all. `-b` also takes the name of a tag, which
leaves HEAD detached there. A clone from a path brings everything and says
so; `file://` before the path makes it ask for less.

A shallow repository can be cloned: the copy ends where it does. A fetch from
one leaves out, with a warning, what would cut the history short here;
`--update-shallow` accepts it. A bundle whose history is cut short cannot be
cloned or fetched from, a push into a shallow repository is refused when the
receiving end misses something.

A commit or a tag can be signed with an ssh key, which is what
`gpg.format = ssh` asks for: `user.signingKey` names the private key,
`-S` or `commit.gpgsign` signs a commit, and `-s` or `tag.gpgSign` signs
a tag. The signature is OpenSSH's SSHSIG over the object as it would be
without one, armoured and written where git writes it — a `gpgsig`
header in a commit, after the message in a tag. git reads both back and
says `Good "git" signature`, which is what the test asks it to do.

For OpenPGP signing, git invokes `gpg.openpgp.program` (or `gpg.program`,
then `gpg`) with the unsigned object on standard input. The signer must
provide an armored signature and a `SIG_CREATED` status record. The signing
key comes from `-S`, `user.signingKey`, or the committer identity.

The reading goes the other way too. `git verify-commit` and `git
verify-tag` take a signature back out of the object — a `gpgsig` header
in a commit, the block after the message in a tag — check it against
what the object says without it, and name the key by the SHA-256
fingerprint `ssh-keygen -l` would print for it. Whether that key is
anybody is a separate question, and `gpg.ssh.allowedSignersFile`
answers it: a key that stands in that file is reported as `Good "git"
signature for <principal>`, and one that does not is still a good
signature but matches no principal, which leaves with 1. A configured
`gpg.ssh.revocationFile` that is an empty regular file revokes nothing.
A missing, unreadable, or non-empty file stays fail-closed: verification
stops with `Cannot verify SSH signature with a configured revocation
file.` Debian Git warns and still verifies when that file is missing.
That difference is deliberate; OpenSSH revocation-list formats are not
parsed. `-v` prints
what was signed, and `--show-signature` sets the same lines under the
commit line in `log` and `show`. An unsigned commit is not a bad one:
git says nothing about it and leaves with 1, and so does this.

Where git leans on `ssh-keygen` for the check it also passes on what
`ssh-keygen` said about a file it could not read; this build says only
`No principal matched.` Every other line is git's, word for word, and
the test holds the two outputs against each other.

Only unencrypted ed25519 keys are signed with: one that wants a
passphrase has nowhere here to ask for it, and says so rather than
leaving something that will not verify. A signature of another kind —
an OpenPGP one, which git would hand to `gpg` — is not checked here and
says so rather than passing or failing it.

Two branches that have already merged each other have more than one
merge base, and neither on its own is what the next merge should be held
against. They are merged into a base of this build's own making —
conflicts and all, which is what git's `ort` puts in its own — and the
merge is then held against that. A commit that comes out of a
criss-cross is git's, id for id. Where there are more than two bases
they are folded in one at a time, each fold standing as a commit so the
next base has something to be held against.

A merge into a branch that is not `master` or `main` says so in its
subject — `Merge branch 'side' into topic` — which is git's rule, and
`-e` writes the message in the editor over what the merge would have
said by itself.

The three-way merge of lines behind `merge`, `cherry-pick`, `revert`,
`rebase`, `stash pop`, `am -3` and `merge-file` is git's: what one side
changed alone is taken, what both changed the same way is taken once, and
the rest is a conflict. The two sides of a conflict are compared with each
other, so that what they agree on is settled outside the markers, and
conflicts with three or fewer settled lines between them become one, because
those lines cost no more than the markers would. `merge-file` also joins
conflicts between which no line has a letter or a digit. In some fifty
thousand random small files with many equal lines the result was the same as
git's each time, with every option of `merge-file`.

`merge.conflictStyle` may be `merge`, `diff3` or `zdiff3`; the last two show
the base as well, with git's name for it. `-X` of `merge` and `cherry-pick`
takes `ours`, `theirs`, the four `ignore-...` options for whitespace, and the
names of the diff algorithms, which change nothing, as in git 2.47: trees are
merged by the histogram. The options about renames, `subtree` and
`renormalize` are not there.

The attributes of a file say how it is merged, here and in `cherry-pick`,
`revert`, `rebase`, `am -3` and `stash pop`. `-merge`, `merge=binary` and
`binary` keep ours and leave a conflict; `merge=union` takes the lines of both
sides; `merge=NAME` runs the command of `merge.NAME.driver`, with `%O`, `%A` and
`%B` for the files of the base, ours and theirs, `%L` for the size of a marker,
`%P` for the path and `%S`, `%X` and `%Y` for the names of the three. What the
command leaves in `%A` is the result: with status 0 it is settled, up to 128 a
conflict, and above that, or where a signal ended it, there is no merge at all.
A base that is made out of several is merged by `merge.NAME.recursive`, if there
is one. `merge.default` names the way for files without the attribute, and
`conflict-marker-size` is how many signs a marker of a conflict has.

Run from a directory inside the working tree, every command works from
there. A path written on the command line is read from where the command
was run, and a path printed comes back relative to it — `git status`
names a changed file above the current directory with the `../` in
front, as git does. `git rev-parse --show-prefix` says where in the tree
the command is and `--show-toplevel` where the working tree starts. The
listings show what is under the current directory and nothing above it:
`ls-files`, `ls-tree`, `grep`, `status` and `status --short` all cut
back to it, and `--full-name` asks for the whole path from the top
instead. A diff names its paths from the top of the tree, which is also
git's rule, and `--relative` cuts them back to the current directory —
`--relative=<dir>` to another one — leaving out whatever lies outside.

`git reset <path>` and `git restore --staged <path>` put the index back
to what the commit holds, and a path the commit does not hold leaves the
index altogether: that is how a file that was only just added is taken
back out. A pathspec that names nothing is quietly nothing to reset,
where `restore` and `checkout -- <path>` say `error: pathspec '<path>'
did not match any file(s) known to git` and leave with 1.

## Whose repository it is

A repository's settings and attributes name programs, so git works only in a
repository of its own user: the working tree, the `.git` in it and, where
`.git` is a file, the folder it names have to belong to the effective user.
For root, a repository of the user in `SUDO_UID` will do too. Any other is
refused with status 128 before a setting of it is read, in git's words;
aliases, `config`, `hash-object` and `var` behave there as outside a
repository. `safe.directory` in the settings of the system or the user, with
`-c` or in the environment allows it: a folder, a folder and all below it
(`DIR/*`), `*`, or an empty value, which forgets the ones before. What the
repository says for itself does not count. `upload-pack` and `receive-pack`,
and so clone, fetch, push and `ls-remote` of a path, look at the git
directory, and neither `-c` nor settings in the environment reach them. A
repository that `GIT_DIR` or `--git-dir` names is taken as it is, and so are
the submodules of the one that is worked in. A symbolic link of the user's own
to a git directory counts as the user's, as in git, also for `clone` and
`submodule add`.

`safe.bareRepository=explicit` refuses a bare repository that is not named
that way.

## Changes that are not committed

A command that moves the branch — `checkout`, `switch`, a fast-forward,
`pull`, `cherry-pick` onto its own parent, `reset --keep` — compares three
things for every path: the commit it leaves, the index, and the commit it
goes to. Where the two commits agree, whatever was staged or edited is
carried over; where they differ, a path that was touched stops the whole
move, before anything is written, and every such path is named, untracked
files and directories with untracked files in them each under their own
heading. An ignored file gives way. `merge` wants an index without staged
changes unless it only moves forward, `rebase` wants no changes at all, and
`am` refuses staged ones. `merge --abort`, `am --abort` and `reset --merge`
put back what the merge or the patch touched and leave the rest as it was
edited. What is staged goes with `reset --merge`, as in Git; when the
index was not brought up to date after the repository was copied, Git may stop
first with "not uptodate", where this one looks at the contents and goes on.
`reset` ends a merge, a cherry-pick or a revert that was under way,
and `ORIG_HEAD` says where the branch was before a merge, a rebase or a
reset.

### Choosing by hand

`add`, `commit`, `reset`, `checkout`, `restore` and `stash` with `-p` show the
changes one hunk after the other and ask about each. The letters, the questions,
the help, the list behind `g` and the search behind `/` are those of Debian's git
2.47, as is the file an editor gets for `e`. What was chosen of a file is done in
one step when the last question about that file is answered. `add`, `reset`,
`checkout` and `restore` hold no lock while a question is open; `commit` and
`stash` do, as their new index is made from the answers, and it becomes the index
only with the commit.

No line is to be lost by this. The new version of a file is written beside it and
takes its place in one step, here and with every `git apply`, where Debian's git
takes the old file away first: a command that is killed in between leaves the file
as it was, and perhaps a `.apply-NUMBER` beside it, which can be deleted. A
hunk that no longer fits, because the file or the index was changed
since, is not applied, nor is anything else of that file, and it is said. An
edited hunk that does not fit is refused at once, and can be edited again.
`stash -p` has made the stash before it touches a file.

A few things differ:

- A hunk that was split and then edited is checked together with the hunks chosen
  so far. Debian's git checks it together with all the others and refuses it nearly
  always; the same goes for the parts of a split hunk at the very end of a file,
  which it can fail to apply.
- Where `checkout -p`, `restore -p` or `stash -p` bring back a file that was deleted,
  it is a symbolic link or executable again if it was one. Debian's git makes a plain
  file of it.
- For an odd edit the number in `corrupt patch at line N` can be another one.

`add -i` and `commit --interactive` have the menu of Debian's git, with its lists,
numbers, ranges and beginnings of names. What is chosen there is handed on by its
name; Debian's git takes the name as a pattern, so that choosing a file called `*`
means every file. An answer such as `1a` is a name here, or nothing; for Debian's
git it means everything from the first one on. A file in whose place there is now
a directory is staged as deleted by `update`, where Debian's git refuses.

`clean -i` lists what would go and asks: all of it, less what patterns name, what
numbers choose, or one after the other. Only what was chosen goes. What was added
to the index while a question was open stays, and is named. When the input ends in
the middle of a pattern, that is the end; Debian's git repeats the last pattern for
ever.

### The forms of the index

An index is read and written in each form that Git gives it: version 2, 3 or 4,
split into `index` and a `sharedindex.*` with most of the entries, and without a
checksum. A file keeps the form it has, and `index.version`,
`GIT_INDEX_VERSION`, `core.splitIndex`, `splitIndex.maxPercentChange`,
`splitIndex.sharedIndexExpire`, `index.skipHash` and `feature.manyFiles` say
what a new one gets, as do `git update-index --index-version` and
`--split-index`. A shared index that nobody has used for two weeks, or for as
long as the setting says, is deleted when a new one is written.

The untracked cache is there for the other Git only. It is kept as an empty one,
which that Git fills again. What a file system monitor has noted is dropped, and
no monitor is asked.

Two things differ, since Git loses the index there. With both `core.splitIndex`
and `index.skipHash` or `feature.manyFiles`, Git names each shared index by a
checksum of zeros, so that one replaces the other; here a shared index always
has its checksum. And a shared index that the index of the repository
still names is not deleted, also with `splitIndex.sharedIndexExpire=now`.

An index whose checksum is wrong is refused, where Git reads it and only
`git fsck` complains. So a damaged index is not written again as a sound one.

### Partial clones

`git clone --filter=<spec>` and `git fetch --filter=<spec>` leave out part of
the objects: `blob:none` all files, `blob:limit=<n>[kmg]` those of that size or
larger, `tree:<depth>` what lies deeper, `object:type=<type>` the other types,
and `combine:<spec>+<spec>` what any of them leaves out. `sparse:oid=<blob>` is
known but refused. The remote is noted as `remote.<name>.promisor`, with
the filter for later fetches in `remote.<name>.partialclonefilter`. A server
that has no filters sends everything, with a warning.

What is missing is fetched when a command needs it, all files of a checkout, a
diff or a merge in one request. When that fails, the command stops with "could
not fetch ... from promisor remote" and status 128. `GIT_NO_LAZY_FETCH=1` turns
it off. A repository that another one is cloned or fetched from does not fetch
what it lacks itself, since its settings can name a program to run.

A pack from such a remote is kept with a `.promisor` file beside it. `git gc`,
`prune`, `repack` and `fsck` accept that what such a pack names is not there,
and never put its objects into another kind of pack.

`git upload-pack` applies filters where `uploadpack.allowFilter` is set;
`uploadpackfilter.allow`, `uploadpackfilter.<filter>.allow` and
`uploadpackfilter.tree.maxDepth` say which ones. The other end asks for single
objects later, which the older protocol, version 0, only permits with
`uploadpack.allowAnySHA1InWant`.

### What cannot be read

A file of the repository counts as missing only when the system says that it is
not there. When a branch, `HEAD`, `packed-refs`, a reflog, the index or the
configuration is there but cannot be read, the command stops with 128 and
writes nothing. git goes on in some of these cases: with a branch file it may
not read, its `reset --hard` empties the working tree.

A ref is written or deleted only in `refs/` or under a name of capital letters
and `_` beside `HEAD`, such as `ORIG_HEAD`, whatever command does it and also
where a symbolic ref leads there. So `git update-ref config HEAD` is refused. git
refuses to write over `config`, `index` and `packed-refs` too, but makes
`.git/main` with `git update-ref main HEAD` and writes over `logs/HEAD`. A name
that begins with `main-worktree/` or `worktrees/` is refused as well: run the
command in that working tree.

When the file of the current branch is empty or holds something else than an
id, as after a power failure, `git reset --soft COMMIT` writes it again and leaves
the index and the files as they are; so does `git update-ref refs/heads/BRANCH
COMMIT`. git refuses both. `status`, `diff`, `add` and `commit` stop and name the
commit that the reflog of the branch has last. `log`, `show` and `tag` stop
without naming it. `checkout`, `switch` and `reset` also go to another commit or
branch that they name. As nobody can say then what you have changed, `checkout`
and `switch` take every file that is different there for changed, and stop unless
`-f` is given. `branch -M` and `-C` do not write over a damaged branch either; git
does when its file is empty, and its reflog is lost.

When a file with ignore rules cannot be read, `add` of new files, `clean`
without `-x` and `stash -u` refuse, as nobody can say which files are ignored.
git only warns, and takes ignored files as well. `status` warns and goes on here
too.

A file of the working tree that cannot be reached is not a deleted one. `add`,
`commit -a` and `status` name it and leave its entry as it is, `stash` refuses.

## Hooks

`git commit` runs `pre-commit`, `prepare-commit-msg`, `commit-msg`,
`post-commit` and, for `--amend`, `post-rewrite`, from the hooks directory
or from `core.hooksPath`, at the top of the working tree and with
`GIT_INDEX_FILE` naming the index the commit is made of; `-n` leaves out the
first and the third. A hook that is not executable is passed over with a
hint.

`git merge` runs `pre-merge-commit`, `prepare-commit-msg`, `commit-msg` and
`post-merge`; `git cherry-pick` and `git revert` run `prepare-commit-msg`
and `post-commit`; `git am` runs `applypatch-msg`, `pre-applypatch` and
`post-applypatch`. `--no-verify` of `merge` and `am` leaves out those that
may refuse, except `prepare-commit-msg`. `git push` runs `pre-push`, and
`git receive-pack` its own.

`git rebase`, and `git pull --rebase`, run `pre-rebase` with what the branch
is put on, and with the branch when it was named, before anything moves; a
refusal ends the rebase and `--no-verify` leaves the hook out. Then come
`post-checkout` for the start, the hooks of each commit, and at the end
`post-rewrite rebase`, which reads the old and the new name of every commit.
A commit that is taken over runs `prepare-commit-msg` and `post-commit`, one
that `reword` asks for also `pre-commit` and `commit-msg`. When one of them
refuses, the rebase stops there and `git rebase --continue` goes on. A commit
that needs nothing but a step forward runs none. A run of `squash` and
`fixup` asks for its message once, at its end.

`git checkout`, `switch`, `restore`, `worktree add` and `clone` run
`post-checkout` when they are done, with the commit `HEAD` was at, the one it
is at, and 1, or 0 where only files were taken. So do `git bisect`,
`stash branch` and `submodule` for the checkouts they make. The hook cannot
undo anything, but the command leaves with an error when it does.

A hook may change the index or make commits. What it stages during `commit`,
`cherry-pick`, `revert` and `rebase` is in the next commit that is made after it;
`merge` leaves it staged, out of the merge commit, and `am` passes over it. A
rebase stops when a hook has made a commit with other content, or has moved the
branch that is rebased, and says so; `git rebase --abort` brings the branch, the
index and the files back to where they were before, whatever stopped the rebase,
also when it was killed. A commit that a hook made on the branch meanwhile is
then in the reflog alone, as with Git. A file that nobody added is not written
over: then `--abort` names it and stops, and works once it is out of the way.

`git rebase --continue` goes on after a rebase that was killed, too. A command
leaves the list only when its commit is made, so one that was under way is done
again. When the list of what is left to do is missing, or empty while commands are
open, `--continue` and `--skip` say so and stop; Git takes an empty one for a
rebase that is done, and the commits that were left are not in the branch. A list
that was made shorter by hand is followed, with a warning.
Changes put aside by `--autostash` are named in the state until all of it goes at
once; if they are in the files already they are not put back a second time.

A hook gets the settings of `-c`, and `GIT_DIR` where the repository is not
the `.git` folder it is started beside.

The hooks `reference-transaction`, `post-index-change`, `fsmonitor-watchman` and
`push-to-checkout` are not run.

## Pathspecs

A path on the command line may be a pattern, where `*` also stands for `/`,
and may begin with git's magic: `:(top)` or `:/`, `:(exclude)`, `:!` or `:^`,
`:(icase)`, `:(literal)` and `:(glob)`, several of them in one pair of
parentheses. `:(attr:...)` is refused by name.

Only what was typed is a pattern: the folder the command runs in is taken by
its name, also in one called `[id]`, and also with `:(icase)`.

## Statuses and messages

git's: 0, 1, 128 for a fatal error, 129 for a usage error. Messages go to
stderr in git's wording, with no bash-os prefix, so a script written for
git sees what it expects.

Text from a repository is read whole or refused, never cut: lines of ignore
files, configurations and reflogs have any length, and so have quoted paths
in a patch. A commit may have 1024 parents and an author's name or address
4095 bytes; with more, a command that would make another commit out of it
ends with 128. A line of a rebase's todo list holds 4095 bytes.

## Which addresses may be used

A repository is named by a path, `file://`, `ssh://`, `[user@]host:path`,
`http://` or `https://`. In a `file://` address `%XX` stands for a byte, and
what is between the slashes in front of the path is not looked at. Each kind
may be allowed or not, as in Git: `GIT_ALLOW_PROTOCOL` lists the kinds, and
without it `protocol.<kind>.allow` and then `protocol.allow` say `always`,
`never` or `user`. `user` is for addresses the user gives and not for those
of a submodule, and it is what a path and `file://` are when nothing is set:
a repository from elsewhere could otherwise have another one on this disk
copied. `git -c protocol.file.allow=always submodule update` allows it once.

## Each call runs in a child

`git` forks, and the command runs in the child. git reports a fatal
problem at any depth and stops; in a child that is simply an exit, so
nothing has to unwind the shell. `-C` can change directory without moving
the caller, and the memory a history walk needs is returned at exit. Held
lock files are released when the command returns or a signal ends it; only
SIGKILL leaves one behind. The cost is one fork per call.

## Locks

A command that may write the index holds `index.lock` from before it reads
the index until it is done, and gives it up while an editor or another
program runs, except in `git commit -a` or with paths, whose editor and
hooks find the coming index in `GIT_INDEX_FILE`. An index that changed in
that time is not written over: the command stops. Refs are read and
written under their own lock, `HEAD` under `HEAD.lock` too where the branch
is the current one, and a deletion holds `packed-refs.lock` as well. Another
program gets a tenth of a second to give a ref free, and a second for
`packed-refs`. Where git waits for nothing, this does not either.

No name of a ref leads out of the repository: one with an empty part, `.` or
`..` stands for nothing, wherever it comes from. `clone` and `fetch` say
`Ignoring funny ref` and go on with the others. A ref that another one points
to by such a name is neither changed nor deleted, and `gc` and `pack-refs`
leave files alone that lie behind a link inside `refs/`; git goes through both.

`obj`, `index` and `pack` stay in-process, for shell loops that call them
many times.

## What is on the disk

As Git does without a setting, a new pack and its index are on the disk
before they get their names, and a repack deletes nothing before that.
Loose objects, refs and the index are written under another name and then
renamed, but not waited for: a program that ends at any moment leaves
nothing half written, a computer that loses its power can lose what was
written in the last seconds. `core.fsync=committed` has loose objects and
refs on the disk as well, `core.fsync=all` also the index;
`core.fsyncMethod=writeout-only` and `core.fsyncObjectFiles` are read,
`core.fsyncMethod=batch` waits once for all the objects of an `add`. `ORIG_HEAD`,
`AUTO_MERGE`, `CHERRY_PICK_HEAD`, `REVERT_HEAD` and `REBASE_HEAD` count as
refs. As in git, no setting waits for the logs, for a `HEAD` that names a
branch, for the refs of a bisection, for what `rebase --autostash` notes, or
for the index that `commit -a` and `commit PATH` write. Also with
`core.fsync=all` a power cut can therefore leave one of these files empty: the
index (remove `.git/index`, then `git reset`), the list of the stashes after a
`stash drop`, or `HEAD` after a change of the branch or a rebase (write
`ref: refs/heads/NAME` into it). The commits are still there. The repository that
receives a push follows its own setting. A small pack that a clone or a fetch
takes apart follows the setting for loose objects; in a clone it is flushed.
`obj`, `index` and `pack` have what they write on the disk in any case.

## How it is checked

`tests/git-parity.py` runs a scenario — a plain shell script of git
commands in `tests/git/` — twice in fresh directories: once with bash-os
(its own builtins, empty `PATH`) and once with real git. Both sides get
the same pinned environment, so object ids are reproducible.

It compares the run (exit status, stdout, stderr without `hint:` advice),
then the repository, read by real git in both trees: refs, HEAD, the
index, `status --porcelain=v2`, the stash, the whole history with its
identities and dates, the working tree's files with modes and digests, and
`fsck --strict`.

The reference git is whatever the machine has, and CI's is newer than this
laptop's. Where git has changed its own wording between those versions —
the line a stopped rebase ends with, the shape of a todo entry — the
comparison leaves that line out and says why, rather than pinning bash-os
to one machine's git.

A scenario names the commands it needs in a `# requires:` line, and whole
features — patch output, say — in a `# requires-feature:` line, checked
against `git --list-features`. A scenario is skipped while anything it
needs is missing, so scenarios for commands to come can sit in the tree and
start running as soon as their commands land.

`tests/git-odb.py` checks the object store directly against `git
cat-file`: loose objects, packed ones after `git gc`, abbreviations,
`--batch-check`, a linked worktree, a bare clone, alternates, `GIT_DIR`,
and that what `obj` writes git can read.

`tests/git-integrity.py` supplies malformed object headers, packs with
inconsistent sizes or overflowing delta integers, and unsafe tree and index
paths. It checks that checkout and patch application cannot alter fixture
files outside the worktree through parent components or symlinks. It also
checks repository discovery, preservation of another writer's locks, and
isolation of directory and environment changes in local subprocesses.

`tests/git-sanitize.sh` builds the builtin and its helpers with ASan and
UBSan and runs a scenario shaped to reach the edges of the code that walks
memory built from file content: a four-hundred-line file changed in six
places, a file with no trailing newline, a binary file, a path that has to
be quoted, and every command that reads the working tree.

`tests/git-packs.py` checks the pack commands against a pack real git
made: git repacks a history into one pack, and bash-os must index it to
git's index byte for byte, list it the way `verify-pack -v` lists it —
depth and base id and all — and unpack it into the same objects. The
other direction is checked too, deltas included: git must index, verify
and unpack what `git pack-objects` writes here, and its index of it must
be the one this build wrote.

`tests/git-proto.py` crosses the two implementations over the wire: git
clones and fetches through this build's upload-pack, this build fetches
through git's, git pushes into this build's receive-pack and this build
pushes into git's — a new branch, a fast-forward, a delete, a push with
nothing to say, a push that would otherwise be thin, and the three that
must be refused — the packets themselves are read off the connection and
compared with the ones git sends for the same request, and the pack a
`have` produces is counted to show the far end sends only what is
missing. A scenario cannot reach any of that, since both of its runs
speak to their own far end.

`tests/git-http.py` runs git's `http-backend` behind a small server on
the loopback address and does the lot over it: listing refs, cloning,
fetching what the far end has gained, pushing back, a history too big to
explode arriving as a pack, an address with no repository behind it, and
a far end that wants a name and secret — without one, with the right one
and with the wrong one. Nothing outside the machine is contacted.

`tests/git-ssh.py` ends by running a clone, a fetch and a push over the
`ssh` builtin to the `sshd` builtin on the loopback address, with a key
it makes for the occasion — no stand-in anywhere, and a live stream in
both directions. Before that it runs the transport with a stand-in named
`ssh`: it
takes the arguments git's ssh takes, writes down the line it was given,
and runs the command here rather than there. Each shape of address is
handed to both implementations and the two lines are held against each
other, word for word; then a clone, a fetch and a push go through it to
git's far end, and a clone and a push come back the other way through
this build's. Nothing outside the machine is contacted, and no server is
needed.

`tests/git-signing.py` signs a commit and a tag with a key `ssh-keygen`
made, and hands them to git's own `verify-commit` and `verify-tag` with
the key in an allowed-signers file: a signature is worth what somebody
else makes of it. It also checks that a key nobody vouches for is
refused, and that what this build cannot sign with — no key named, a
format it has not got, a key behind a passphrase — is said rather than
half-done. Then back the other way: what git signed is checked here, and
this build's `verify-commit`, `verify-tag` and `log --show-signature`
are held against git's own output — the good signature, the key's
fingerprint as `ssh-keygen -l` prints it, a message changed under its
signature, a key nobody vouches for, an unsigned commit, and a name that
is the wrong kind of object or nothing at all.

`bench/git-scale.py` builds a repository of a few thousand files and a
few thousand commits and runs each command through both implementations.
On four thousand files and twenty thousand commits this build's `log
--oneline` is 1.2 times git's time, `rev-list --count` 1.1, `diff` 2.3,
`status` and `add` about 3, and the peak memory is git's to the megabyte.
A clone over the protocol writes a pack within a megabyte of git's — 12
against 11 — in 1.35 times git's time, most of which is the window of
ten that finds the deltas.

Against a real forge rather than a repository on this machine: cloning
this project from GitHub over HTTPS takes 3.4 seconds where git takes
1.8, for the same ten-megabyte pack, and `fsck --strict` is clean. The
difference is not the work but the order of it — git indexes the pack as
it arrives, where this build reads the whole answer and then indexes it,
which costs the half second indexing takes. Indexing that pack, with
delta chains twenty-nine deep, is 0.56 seconds against git's 0.45 and
writes git's index byte for byte; checking the tree out afterwards is
0.19.

`tests/git-refs.py` checks refs from both sides: git packs its refs away
with `pack-refs`, and bash-os still resolves, lists and deletes them;
what bash-os writes — refs, a deleted packed ref, reflog entries, a
symbolic ref — git reads back, and `fsck --strict` stays clean. It also
holds a `.lock` file and checks that the update is refused with git's
message and changes nothing.

## Plumbing for scripts and moving history

`git column` reads lines from stdin. It understands row, column, plain and
dense layouts, width, padding, indent, line separator, raw modes and the
`column.ui` and `column.<command>` settings. `stripspace` cleans messages,
strips comments or adds comment prefixes. `interpret-trailers` reads files
or stdin and supports `--parse`, `--only-input`, `--only-trailers`, `--unfold`
and adding trailers. It has no in-place editing or configured trailer
commands. `check-mailmap` accepts contacts and stdin, with optional extra
mailmap files or blobs.

`check-ref-format` checks branch names, refspec patterns and one-level names
and can normalize slashes. `refs verify` visits loose names, including
`--verbose`. It does not check object connectivity. `refs migrate` diagnoses
the current format and refuses reftable. `init-db` uses the init command.
`hook run` accepts arguments after `--`, `--ignore-missing` and `--to-stdin`.

`mktree` reads ordinary or NUL-terminated ls-tree records and supports
`--batch` and `--missing`. It rejects duplicate and unsafe names.
`unpack-file` writes one blob to a private temporary file.
`get-tar-commit-id` reads the initial tar blocks. `show-index` reads
v1 and v2 pack indexes including large offsets.

`commit-graph write` selects packed commits by default, all refs with
`--reachable`, or object IDs with `--stdin-commits`. It writes a single
SHA-1 graph under a lock. `verify` rebuilds that layout and compares it
with the file. Split chains, Bloom filters, extra edges for octopus merges
and date overflow chunks are outside this implementation. Git can still
read the commits without using the graph.

`merge-tree` merges two tips into a tree object. `replay` takes one linear
range with `--onto` or `--advance`, and can include contained branches with
`--contained`. Its output proposes ref updates. Neither command updates a
ref, the index or checked-out files. Replay stops at conflicts and refuses
root and merge commits. The old three-tree form of merge-tree is absent.

`fast-export` accepts one revision or range, `--all`, `--branches` or
`--tags`. It emits blob and commit marks, ordinary annotated tags, file
changes and resets, with options for original IDs, full trees, progress,
marks files, omitting data and the done feature. `fast-import` reads
counted and delimited data, marks, inline files, M, D, deleteall, from,
merge, resets, commits and annotated tags. It writes loose objects and
checks all requested ref updates under lock at the end. A rejected stream
can leave unreachable objects. Imports do not support deleting refs,
checkpointing, renaming or copying with R or C, non-raw dates, or the
default statistics report. Neither direction implements all stream
features or signed tag handling.

`difftool` uses the external diff runner for `-x` and configured tool
commands. Automatic GUI selection and directory comparisons are absent.
`bugreport` creates a new text report with system and enabled-hook details
and opens the editor. Its questions and build details are specific to this
implementation. Diagnostic archives are absent.

## Still to come

What this build says no to is named where the command is described. The ones
met most often:

- the patterns for languages of the attribute `diff`, as in `diff=python`
- `core.ignoreCase` in the rules of `.gitignore`: `*.key` does not keep `A.KEY`
  out, whatever the setting is
- `add -e`; `-p` and `-i` are there
- `checkout --recurse-submodules`
- `checkout -m <path>` for a conflict that is already resolved: it says `Updated 0
  paths from the index`, where git brings the conflict back
- `rebase` with `--signoff` or the options for dates, but by patches
  (`--apply`), and `--rebase-merges` together with `--root`
- `pull --rebase=interactive`
- `merge` of several commits at once, or with `-S`
- `apply --unsafe-paths` and `--build-fake-ancestor`
- `log` with `--simplify-merges`, `--decorate-refs=`, `--remerge-diff`,
  `--stdin` or `--use-mailmap`
- in front of the command: `-P`, `--bare`, `--exec-path`, `--namespace=`,
  `--config-env=`, `--no-optional-locks`, `--no-replace-objects`,
  `--attr-source=`, `--literal-pathspecs` and the others like it
- `archive --remote=`, `--add-file`, `--mtime`, and a zip archive of 4 GiB or more
- two files with dots between them: `diff REV:a..REV:b` is a "bad object"; write
  `diff REV:a REV:b`
- `grep --untracked` inside `.git` or in a bare repository finds nothing
- `blame -S <file>` does not end when the file makes a commit its own ancestor;
  Git mostly does not either
- `rev-list --filter=sparse:oid=`, and with `--filter=object:type=` some of the
  objects that `--filter-print-omitted` is to list

The command sections of Debian Git 2.47.3 `git help -a` included 58 names
that were absent from this build. This count excludes the two sections on
interfaces, formats and protocols. The following 18 now have entries in
the dispatcher. See the plumbing section above for their scope.

`bugreport`, `check-mailmap`, `check-ref-format`, `column`, `commit-graph`,
`difftool`, `fast-export`, `fast-import`, `get-tar-commit-id`, `hook`,
`interpret-trailers`, `merge-tree`, `mktree`, `refs`, `replay`, `show-index`,
`stripspace`, `unpack-file`.

The remaining 40 names in those command sections are

`archimport`, `citool`, `cvsexportcommit`, `cvsimport`, `cvsserver`, `daemon`,
`diagnose`, `fetch-pack`, `filter-branch`, `fmt-merge-msg`, `for-each-repo`,
`gitk`, `gitweb`, `gui`, `http-backend`, `imap-send`, `instaweb`, `mailinfo`,
`mailsplit`, `maintenance`, `merge-index`, `merge-one-file`, `mergetool`,
`mktag`, `multi-pack-index`, `p4`, `pack-redundant`, `prune-packed`,
`quiltimport`, `replace`, `request-pull`, `rerere`, `scalar`, `send-email`,
`send-pack`, `sh-i18n`, `sh-setup`, `show-branch`, `svn`,
`update-server-info`.

The historical alias `init-db` is also available, though absent from this list.
This comparison is of names listed in the manual. Some commands there
require separate packages. Other commands outside that list, such as
`upload-archive` and the transport helper `remote-https`, are also absent.

Three things git writes beside a pack are not written here: the reverse
index (`.rev`), a bitmap index, and the cruft pack git puts recent
unreachable objects into. But for the
cruft pack they hold nothing that is not in the packs, and git makes them again
when it wants them.

`git sparse-checkout set <folder>...` has only those folders in the working
tree, with the files of the folders above them; `add` takes more in, `disable`
brings everything back, and `--no-cone` takes patterns as in `.gitignore`
instead. The setting is for one worktree, in `config.worktree`. A file with
changes is not taken away, one of yours that stands in the way is not written
over, and a warning names both. A submodule that is checked out stays. A sparse
index, which has one entry for a whole folder that is left out, is read, but
never written: `--sparse-index` is noted, and Git makes the index sparse again
the next time it writes it. Where `core.sparseCheckout` is set, the patterns of
`info/sparse-checkout` say which files are in the working tree; the others
are in the index only, marked skip-worktree, and every command that writes
files leaves them out, but for one with a conflict.
`git add`, `git rm` and `git mv` leave such paths alone and say so, with
status 1; they take them with `--sparse`. With it `git mv` also writes the file
when it moves into the sparse checkout, and takes it away when it moves out,
unless it has changes. A file that was marked by
hand with `git update-index --skip-worktree` stays marked, and an edit in it
stops a move that would overwrite it.

What is left out was left out on purpose. A repository whose objects are
named by SHA-256 is refused rather than half read. `git://` is not spoken
at all, and neither is dumb HTTP. Reftable is outside what
this port set out to do. An OpenPGP
signature is made by the program `gpg` where there is one, but not checked.
