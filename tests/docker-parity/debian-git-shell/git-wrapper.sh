#!/bin/bash
# Stands in front of the image git so Debian's shell tools can start.
# --exec-path and sh-i18n--envsubst are answered here.
# On Debian every other command is /usr/bin/git.
# On the candidate, commands the builtin does not implement are answered
# here, and the rest are the builtin. Object ids stay on that builtin.
exec_path=/work/git-exec

if [ "${1-}" = "--exec-path" ] && [ "$#" -eq 1 ]; then
    printf '%s\n' "$exec_path"
    exit 0
fi

names_in() {
    printf '%s\n' "$1" \
        | grep -oE '\$(\{[A-Za-z_][A-Za-z0-9_]*\}|[A-Za-z_][A-Za-z0-9_]*)' \
        | sed -e 's/^\$//' -e 's/^{//' -e 's/}$//' \
        | awk '{ print length($0), $0 }' \
        | sort -k1,1nr -k2,2 -u \
        | awk '{ print $2 }' || true
}

if [ "${1-}" = "sh-i18n--envsubst" ]; then
    shift
    if [ "${1-}" = "--variables" ]; then
        shift
        names_in "$*"
        exit 0
    fi
    # The caller passes the text on stdin. The argument is the same text.
    text=$(cat)
    names=$(names_in "$text")
    for name in $names; do
        eval "value=\${$name-}"
        text=${text//\$\{$name\}/$value}
        text=${text//\$$name/$value}
    done
    printf '%s' "$text"
    exit 0
fi

# BASH_ENV may define a git function. The builtin is still available.
enable git 2>/dev/null || true
if ! builtin git --version >/dev/null 2>&1; then
    exec /usr/bin/git "$@"
fi

shell_quote() {
    local s=$1
    s=${s//\'/\'\\\'\'}
    printf "'%s'" "$s"
}

empty_tree=4b825dc642cb6eb9a060e54bf8d69288fbee4904

peel_tree() {
    builtin git rev-parse --verify "$1^{tree}"
}

load_tree_map() {
    local tree=$1 prefix=$2 meta path mode sha
    while IFS=$'\t' read -r meta path; do
        [ -n "${path}" ] || continue
        set -- $meta
        mode=$1
        sha=$3
        printf '%s\t%s\t%s\t%s\n' "$prefix" "$path" "$mode" "$sha"
    done < <(builtin git ls-tree -r "$tree")
}

write_blob() {
    local path=$1 mode=$2 sha=$3 dir
    dir=$(dirname -- "$path")
    if [ "$dir" != . ]; then
        mkdir -p -- "$dir"
    fi
    builtin git cat-file blob "$sha" > "$path" || return $?
    if [ "$mode" = 100755 ]; then
        chmod a+x -- "$path"
    fi
}

sync_worktree() {
    local tree=$1 path meta mode sha
    local -A keep=()
    local -a old=()
    mapfile -t old < <(builtin git ls-files)
    builtin git read-tree "$tree" || return $?
    while IFS=$'\t' read -r meta path; do
        [ -n "${path}" ] || continue
        set -- $meta
        mode=$1
        sha=$3
        keep["$path"]=1
        write_blob "$path" "$mode" "$sha" || return $?
    done < <(builtin git ls-tree -r "$tree")
    for path in "${old[@]}"; do
        [ -n "$path" ] || continue
        if [ -z "${keep[$path]+x}" ]; then
            rm -f -- "$path"
        fi
    done
}

compat_read_tree() {
    shift
    local update=0 merge=0
    local -a trees=()
    while [ $# -gt 0 ]; do
        case $1 in
            -u) update=1; shift ;;
            -i) shift ;;
            -m) merge=1; shift ;;
            --aggressive|--trivial) shift ;;
            --) shift; break ;;
            -*)
                printf '%s\n' "git read-tree: unknown option $1" >&2
                exit 129
                ;;
            *) trees+=("$1"); shift ;;
        esac
    done
    if [ "$merge" = 0 ]; then
        builtin git read-tree "$@" "${trees[@]}"
        exit $?
    fi
    if [ "${#trees[@]}" -eq 1 ]; then
        local tree
        tree=$(peel_tree "${trees[0]}") || exit $?
        if [ "$update" = 1 ]; then
            sync_worktree "$tree"
            exit $?
        fi
        builtin git read-tree "$tree"
        exit $?
    fi
    if [ "${#trees[@]}" -eq 2 ]; then
        local new
        new=$(peel_tree "${trees[1]}") || exit $?
        if [ "$update" = 1 ]; then
            sync_worktree "$new"
            exit $?
        fi
        builtin git read-tree "$new"
        exit $?
    fi
    if [ "${#trees[@]}" -ne 3 ]; then
        printf '%s\n' "git read-tree: expected 1, 2, or 3 trees" >&2
        exit 129
    fi
    local base ours theirs
    base=$(peel_tree "${trees[0]}") || exit $?
    ours=$(peel_tree "${trees[1]}") || exit $?
    theirs=$(peel_tree "${trees[2]}") || exit $?
    builtin git read-tree "$ours" || exit $?
    declare -A bmode=() bsha=() omode=() osha=() tmode=() tsha=() all=()
    local kind path mode sha
    while IFS=$'\t' read -r kind path mode sha; do
        case $kind in
            b) bmode["$path"]=$mode; bsha["$path"]=$sha; all["$path"]=1 ;;
            o) omode["$path"]=$mode; osha["$path"]=$sha; all["$path"]=1 ;;
            t) tmode["$path"]=$mode; tsha["$path"]=$sha; all["$path"]=1 ;;
        esac
    done < <(
        load_tree_map "$base" b
        load_tree_map "$ours" o
        load_tree_map "$theirs" t
    )
    local bm bs om os tm ts result rmode
    while IFS= read -r path; do
        [ -n "$path" ] || continue
        bm=${bmode[$path]-}
        bs=${bsha[$path]-}
        om=${omode[$path]-}
        os=${osha[$path]-}
        tm=${tmode[$path]-}
        ts=${tsha[$path]-}
        if [ "$os" = "$ts" ] && [ "$om" = "$tm" ]; then
            result=$os
            rmode=$om
        elif [ "$os" = "$bs" ] && [ "$om" = "$bm" ]; then
            result=$ts
            rmode=$tm
        elif [ "$ts" = "$bs" ] && [ "$tm" = "$bm" ]; then
            result=$os
            rmode=$om
        else
            printf '%s\n' "error: merge conflict on $path" >&2
            exit 1
        fi
        if [ -z "$result" ]; then
            if [ -n "$os" ]; then
                builtin git update-index --remove -- "$path" || exit $?
                if [ "$update" = 1 ]; then
                    rm -f -- "$path"
                fi
            fi
        elif [ "$result" != "$os" ] || [ "$rmode" != "$om" ]; then
            builtin git update-index --add --cacheinfo "$rmode,$result,$path" || exit $?
            if [ "$update" = 1 ]; then
                write_blob "$path" "$rmode" "$result" || exit $?
            fi
        fi
    done < <(printf '%s\n' "${!all[@]}" | sort)
    exit 0
}

compat_update_index() {
    shift
    local refresh=0 quiet=0
    local -a rest=()
    while [ $# -gt 0 ]; do
        case $1 in
            -q) quiet=1; shift ;;
            --ignore-submodules|--ignore-submodules=*) shift ;;
            --refresh) refresh=1; shift ;;
            --) rest+=("$@"); break ;;
            *) rest+=("$1"); shift ;;
        esac
    done
    if [ "$refresh" = 1 ] && [ "${#rest[@]}" -eq 0 ]; then
        if [ "$quiet" = 0 ]; then
            local name dirty=0
            while IFS= read -r name; do
                [ -n "$name" ] || continue
                printf '%s: needs update\n' "$name"
                dirty=1
            done < <(builtin git diff --name-only)
            [ "$dirty" = 1 ] && exit 1
        fi
        exit 0
    fi
    builtin git update-index "${rest[@]}"
    exit $?
}

diff_name_status() {
    local cached=$1 commit=$2
    if [ "$commit" = "$empty_tree" ]; then
        local mode sha stage path
        while read -r mode sha stage path; do
            [ -n "${path}" ] || continue
            printf 'A\t%s\n' "$path"
        done < <(builtin git ls-files -s)
        return 0
    fi
    local errf rc
    errf=$(mktemp)
    if [ "$cached" = 1 ]; then
        builtin git diff --cached --name-status "$commit" 2>"$errf"
    else
        builtin git diff --name-status "$commit" 2>"$errf"
    fi
    rc=$?
    if [ "$rc" != 0 ]; then
        cat "$errf" >&2
        rm -f "$errf"
        return "$rc"
    fi
    rm -f "$errf"
}

emit_status() {
    local filter=$1 z=$2 name_only=$3 name_status=$4
    local status path
    while IFS=$'\t' read -r status path; do
        [ -n "$status" ] || continue
        if [ -n "$filter" ]; then
            case $filter in
                *"$status"*) ;;
                *) continue ;;
            esac
        fi
        if [ "$z" = 1 ]; then
            printf '%s\0' "$path"
        elif [ "$name_status" = 1 ]; then
            printf '%s\t%s\n' "$status" "$path"
        else
            printf '%s\n' "$path"
        fi
    done
}

check_whitespace() {
    local commit=$1
    local mode sha stage path line n bad=0
    while read -r mode sha stage path; do
        [ -n "${path}" ] || continue
        n=0
        while IFS= read -r line || [ -n "$line" ]; do
            n=$((n + 1))
            if [ "$line" != "${line% }" ] || [ "$line" != "${line%$'\t'}" ]; then
                printf '%s:%s: trailing whitespace.\n' "$path" "$n"
                printf '+%s\n' "$line"
                bad=1
            fi
        done < <(builtin git cat-file blob "$sha")
    done < <(builtin git ls-files -s)
    [ "$bad" = 0 ]
}

compat_diff_index() {
    shift
    local cached=0 quiet=0 name_only=0 name_status=0 check=0
    local exit_code=0 z=0 filter= commit=
    local -a paths=()
    while [ $# -gt 0 ]; do
        case $1 in
            --cached) cached=1; shift ;;
            --quiet) quiet=1; exit_code=1; shift ;;
            --name-only) name_only=1; shift ;;
            --name-status) name_status=1; shift ;;
            --check) check=1; shift ;;
            --exit-code) exit_code=1; shift ;;
            --ignore-submodules|--ignore-submodules=*) shift ;;
            --diff-filter=*) filter=${1#--diff-filter=}; shift ;;
            --diff-filter) filter=$2; shift 2 ;;
            -z) z=1; shift ;;
            -r) shift ;;
            --) shift; paths+=("$@"); break ;;
            -*)
                printf '%s\n' "git diff-index: unknown option $1" >&2
                exit 129
                ;;
            *)
                if [ -z "$commit" ]; then
                    commit=$1
                else
                    paths+=("$1")
                fi
                shift
                ;;
        esac
    done
    if [ -z "$commit" ]; then
        printf '%s\n' "git diff-index: a tree is required" >&2
        exit 129
    fi
    if [ -n "$filter" ] || [ "$z" = 1 ] || [ "$commit" = "$empty_tree" ]; then
        local status
        status=$(diff_name_status "$cached" "$commit") || exit $?
        if [ "$quiet" = 1 ]; then
            [ -z "$status" ]
            exit $?
        fi
        if [ "$check" = 1 ] && [ "$commit" = "$empty_tree" ]; then
            check_whitespace "$commit"
            exit $?
        fi
        if [ "$check" = 1 ]; then
            if [ "$cached" = 1 ]; then
                builtin git diff --check --cached "$commit" -- "${paths[@]}"
            else
                builtin git diff --check "$commit" -- "${paths[@]}"
            fi
            exit $?
        fi
        printf '%s\n' "$status" | emit_status "$filter" "$z" "$name_only" "$name_status"
        exit $?
    fi
    local -a args=(diff)
    [ "$cached" = 1 ] && args+=(--cached)
    [ "$quiet" = 1 ] && args+=(--quiet)
    [ "$name_only" = 1 ] && args+=(--name-only)
    [ "$name_status" = 1 ] && args+=(--name-status)
    [ "$check" = 1 ] && args+=(--check)
    [ "$exit_code" = 1 ] && args+=(--exit-code)
    args+=("$commit")
    if [ "${#paths[@]}" -gt 0 ]; then
        args+=(-- "${paths[@]}")
    fi
    builtin git "${args[@]}"
    exit $?
}

compat_diff_files() {
    shift
    local -a args=(diff)
    while [ $# -gt 0 ]; do
        case $1 in
            --ignore-submodules|--ignore-submodules=*) shift ;;
            *) args+=("$1"); shift ;;
        esac
    done
    builtin git "${args[@]}"
    exit $?
}

compat_ls_remote() {
    shift
    if [ "${1-}" = "--get-url" ]; then
        shift
        local name=${1:-origin}
        local url
        url=$(builtin git config --get "remote.$name.url" 2>/dev/null) || true
        if [ -n "$url" ]; then
            printf '%s\n' "$url"
        else
            printf '%s\n' "$name"
        fi
        exit 0
    fi
    builtin git ls-remote "$@"
    exit $?
}

parse_ident() {
    local line=$1
    ident_tz=${line##* }
    line=${line% *}
    ident_ts=${line##* }
    line=${line% *}
    ident_email=${line##*<}
    ident_email=${ident_email%>}
    ident_name=${line% <*}
}

rfc2822_date() {
    local ts=$1 tz=$2 sign hh mm off local_ts
    sign=${tz:0:1}
    hh=${tz:1:2}
    mm=${tz:3:2}
    off=$((10#$hh * 3600 + 10#$mm * 60))
    if [ "$sign" = - ]; then
        off=$((-off))
    fi
    local_ts=$((ts + off))
    LC_ALL=C TZ=UTC date -d "@$local_ts" "+%a, %-d %b %Y %H:%M:%S $tz"
}

iso_date() {
    LC_ALL=C TZ=UTC date -d "@$1" "+%Y-%m-%dT%H:%M:%SZ"
}

render_format() {
    local fmt=$1 out=
    while [ -n "$fmt" ]; do
        case $fmt in
            %n*) out+=$'\n'; fmt=${fmt:2} ;;
            %an*) out+=$an; fmt=${fmt:3} ;;
            %ae*) out+=$ae; fmt=${fmt:3} ;;
            %aD*) out+=$aD; fmt=${fmt:3} ;;
            %aI*) out+=$aI; fmt=${fmt:3} ;;
            %cn*) out+=$cn; fmt=${fmt:3} ;;
            %ce*) out+=$ce; fmt=${fmt:3} ;;
            %cD*) out+=$cD; fmt=${fmt:3} ;;
            %cI*) out+=$cI; fmt=${fmt:3} ;;
            %%*) out+=%; fmt=${fmt:2} ;;
            %H*) out+=$H; fmt=${fmt:2} ;;
            %h*) out+=$h; fmt=${fmt:2} ;;
            %B*) out+=$Bbody; fmt=${fmt:2} ;;
            %b*) out+=$bbody; fmt=${fmt:2} ;;
            %s*) out+=$subject; fmt=${fmt:2} ;;
            %*) out+=${fmt:0:2}; fmt=${fmt:2} ;;
            *) out+=${fmt:0:1}; fmt=${fmt:1} ;;
        esac
    done
    printf '%s' "$out"
}

load_pretty() {
    local commit=$1 line in_body=0 body= author_line= committer_line=
    H=$commit
    h=$(builtin git rev-parse --short "$commit") || return $?
    while IFS= read -r line; do
        if [ "$in_body" = 0 ]; then
            if [ -z "$line" ]; then
                in_body=1
                continue
            fi
            case $line in
                "author "*) author_line=${line#author } ;;
                "committer "*) committer_line=${line#committer } ;;
            esac
        else
            body+=$line$'\n'
        fi
    done < <(builtin git cat-file -p "$commit")
    parse_ident "$author_line"
    an=$ident_name
    ae=$ident_email
    aD=$(rfc2822_date "$ident_ts" "$ident_tz")
    aI=$(iso_date "$ident_ts")
    parse_ident "$committer_line"
    cn=$ident_name
    ce=$ident_email
    cD=$(rfc2822_date "$ident_ts" "$ident_tz")
    cI=$(iso_date "$ident_ts")
    Bbody=$body
    subject=${body%%$'\n'*}
    local rest=${body#*$'\n'}
    if [ "$rest" = "$body" ]; then
        bbody=
    elif [ "${rest:0:1}" = $'\n' ]; then
        bbody=${rest:1}
    else
        bbody=$rest
    fi
}

compat_log() {
    local format= kind= limit= grep_pat=
    local -a revs=()
    local custom=0
    shift
    local -a orig=("$@")
    while [ $# -gt 0 ]; do
        case $1 in
            --pretty=format:*)
                format=${1#--pretty=format:}
                kind=format
                custom=1
                shift
                ;;
            --pretty=tformat:*)
                format=${1#--pretty=tformat:}
                kind=tformat
                custom=1
                shift
                ;;
            --format=*)
                format=${1#--format:}
                kind=tformat
                case $format in
                    *%aD*|*%cD*) custom=1 ;;
                esac
                shift
                ;;
            --no-show-signature) shift ;;
            -1) limit=1; shift ;;
            -n) limit=$2; shift 2 ;;
            --grep=*) grep_pat=${1#--grep=}; shift ;;
            --grep) grep_pat=$2; shift 2 ;;
            --) shift; revs+=("$@"); break ;;
            -*)
                builtin git log "${orig[@]}"
                exit $?
                ;;
            *) revs+=("$1"); shift ;;
        esac
    done
    if [ "$custom" = 0 ]; then
        builtin git log "${orig[@]}"
        exit $?
    fi
    local -a list=(rev-list)
    [ -n "$limit" ] && list+=(-n "$limit")
    [ -n "$grep_pat" ] && list+=("--grep=$grep_pat")
    if [ "${#revs[@]}" -eq 0 ]; then
        revs=(HEAD)
    fi
    local commits commit rendered first=1 prev=
    commits=$(builtin git "${list[@]}" "${revs[@]}") || exit $?
    while IFS= read -r commit; do
        [ -n "$commit" ] || continue
        load_pretty "$commit" || exit $?
        rendered=$(render_format "$format")
        if [ "$kind" = tformat ]; then
            printf '%s' "$rendered"
            case $rendered in
                *$'\n') ;;
                *) printf '\n' ;;
            esac
        else
            if [ "$first" = 0 ]; then
                case $prev in
                    *$'\n') ;;
                    *) printf '\n' ;;
                esac
            fi
            printf '%s' "$rendered"
            prev=$rendered
            first=0
        fi
    done <<< "$commits"
    exit 0
}

compat_rev_list() {
    shift
    local reverse=0 use_stdin=0 default= extra=0
    local -a native=() revs=()
    while [ $# -gt 0 ]; do
        case $1 in
            --reverse) reverse=1; extra=1; shift ;;
            --stdin) use_stdin=1; extra=1; shift ;;
            --topo-order|--simplify-merges) extra=1; shift ;;
            --default) default=$2; extra=1; shift 2 ;;
            --parents|--count|--objects|--first-parent|--merges|--no-merges)
                native+=("$1"); shift ;;
            --grep=*|--author=*|--since=*|--skip=*|--max-count=*)
                native+=("$1"); shift ;;
            -n|--skip|--max-count)
                native+=("$1" "$2"); shift 2 ;;
            --) shift; revs+=("$@"); break ;;
            -*)
                printf '%s\n' "git rev-list: unknown option $1" >&2
                exit 129
                ;;
            *) revs+=("$1"); shift ;;
        esac
    done
    if [ "$extra" = 0 ]; then
        builtin git rev-list "${native[@]}" "${revs[@]}"
        exit $?
    fi
    if [ "$use_stdin" = 1 ]; then
        local line
        while IFS= read -r line; do
            [ -n "$line" ] || continue
            revs+=("$line")
        done
    fi
    if [ "${#revs[@]}" -eq 0 ] && [ -n "$default" ]; then
        revs+=("$default")
    fi
    local out
    out=$(builtin git rev-list "${native[@]}" "${revs[@]}") || exit $?
    if [ -z "$out" ]; then
        exit 0
    fi
    if [ "$reverse" = 0 ]; then
        printf '%s\n' "$out"
        exit 0
    fi
    local -a lines=()
    local line i
    mapfile -t lines <<< "$out"
    for ((i=${#lines[@]}-1; i>=0; i--)); do
        [ -n "${lines[$i]}" ] || continue
        printf '%s\n' "${lines[$i]}"
    done
    exit 0
}

cleanup_subject() {
    local sub=$1
    while true; do
        case $sub in
            ' '*) sub=${sub# } ;;
            $'\t'*) sub=${sub#$'\t'} ;;
            [Rr][Ee]:*)
                sub=${sub#*:}
                sub=${sub# }
                ;;
            \[*\ *)
                sub=${sub#\[}
                sub=${sub#*\]}
                sub=${sub# }
                ;;
            *) break ;;
        esac
    done
    printf '%s' "$sub"
}

compat_mailinfo() {
    shift
    while [ $# -gt 2 ]; do
        case $1 in
            -b|-k|-m|-u) shift ;;
            *) break ;;
        esac
    done
    local msgfile=$1 patchfile=$2
    local line phase=headers from= subject= date=
    local body= patch= saw_patch=0
    while IFS= read -r line || [ -n "$line" ]; do
        case $phase in
            headers)
                case $line in
                    '') phase=body ;;
                    "From: "*) from=${line#From: } ;;
                    "Subject: "*) subject=${line#Subject: } ;;
                    "Date: "*) date=${line#Date: } ;;
                esac
                ;;
            body)
                case $line in
                    ---|diff\ --git*|Index:*)
                        phase=patch
                        saw_patch=1
                        patch+=$line$'\n'
                        ;;
                    *) body+=$line$'\n' ;;
                esac
                ;;
            patch)
                patch+=$line$'\n'
                ;;
        esac
    done
    if [ "$saw_patch" = 0 ]; then
        printf '%s\n' "git mailinfo: no patch in input" >&2
        exit 1
    fi
    local name email
    from=${from# }
    name=${from% <*}
    email=${from##*<}
    email=${email%>}
    subject=$(cleanup_subject "$subject")
    # A blank line before the diff is the separator, not the message.
    while true; do
        case $body in
            *$'\n') body=${body%$'\n'} ;;
            *) break ;;
        esac
    done
    if [ -n "$body" ]; then
        printf '%s\n' "$body" > "$msgfile"
    else
        : > "$msgfile"
    fi
    printf '%s' "$patch" > "$patchfile"
    printf 'Author: %s\nEmail: %s\nSubject: %s\nDate: %s\n\n' \
        "$name" "$email" "$subject" "$date"
    exit 0
}

compat_diff() {
    shift
    local -a args=()
    local left right
    while [ $# -gt 0 ]; do
        case $1 in
            --)
                args+=("$@")
                break
                ;;
            *...*)
                args+=("$1")
                shift
                ;;
            *..*)
                left=${1%%..*}
                right=${1#*..}
                if [ "$left..$right" = "$1" ] \
                    && builtin git rev-parse --verify -q "$left" >/dev/null 2>&1 \
                    && builtin git rev-parse --verify -q "$right" >/dev/null 2>&1
                then
                    args+=("$left" "$right")
                else
                    args+=("$1")
                fi
                shift
                ;;
            *)
                args+=("$1")
                shift
                ;;
        esac
    done
    builtin git diff "${args[@]}"
    exit $?
}

compat_shortlog() {
    shift
    local -a orig=("$@") flags=() revs=() excludes=()
    while [ $# -gt 0 ]; do
        case $1 in
            ^*) excludes+=("${1#^}"); shift ;;
            -*) flags+=("$1"); shift ;;
            *) revs+=("$1"); shift ;;
        esac
    done
    # The builtin accepts one range, not a separate exclusion.
    if [ "${#excludes[@]}" -eq 1 ] && [ "${#revs[@]}" -eq 1 ]; then
        builtin git shortlog "${flags[@]}" "${excludes[0]}..${revs[0]}"
        exit $?
    fi
    builtin git shortlog "${orig[@]}"
    exit $?
}

compat_apply() {
    shift
    local -a args=()
    while [ $# -gt 0 ]; do
        case $1 in
            -C) shift 2 ;;
            -C*) shift ;;
            *) args+=("$1"); shift ;;
        esac
    done
    builtin git apply "${args[@]}"
    exit $?
}

parseopt_help() {
    local usage=$1
    printf '%s\n' 'cat <<\EOF'
    printf 'usage: %s\n\n' "$usage"
    local i s l flags text opt
    for i in "${!po_long[@]}"; do
        s=${po_short[$i]}
        l=${po_long[$i]}
        if [ -n "$s" ] && [ -n "$l" ]; then
            opt="-$s, --[no-]$l"
        elif [ -n "$l" ]; then
            opt="--[no-]$l"
        else
            opt="-$s"
        fi
        if [ "${po_arg[$i]}" = 1 ]; then
            opt="$opt ..."
        fi
        printf '    %s    %s\n' "$opt" "${po_help[$i]}"
    done
    printf '\n%s\n' 'EOF'
    exit 129
}

compat_parseopt() {
    local stuck=0
    shift
    while [ $# -gt 0 ]; do
        case $1 in
            --stuck-long) stuck=1; shift ;;
            --keep-dashdash|--stop-at-non-option) shift ;;
            --) shift; break ;;
            *) break ;;
        esac
    done
    local spec line phase=usage usage= token helptext has s l
    po_short=()
    po_long=()
    po_arg=()
    po_help=()
    while IFS= read -r line || [ -n "$line" ]; do
        if [ "$phase" = usage ]; then
            if [ "$line" = -- ]; then
                phase=opts
                continue
            fi
            if [ -z "$usage" ]; then
                usage=$line
            else
                usage=$usage$'\n'$line
            fi
            continue
        fi
        case $line in
            ''|' '*|$'\t'*) continue ;;
        esac
        token=${line%%[[:space:]]*}
        helptext=${line#"$token"}
        helptext=${helptext#"${helptext%%[![:space:]]*}"}
        has=0
        while [ -n "$token" ]; do
            case ${token: -1} in
                =) has=1; token=${token%?} ;;
                '!'|'?'|'*') token=${token%?} ;;
                *) break ;;
            esac
        done
        case $token in
            *,*)
                s=${token%%,*}
                l=${token#*,}
                ;;
            ?)
                s=$token
                l=
                ;;
            *)
                s=
                l=$token
                ;;
        esac
        po_short+=("$s")
        po_long+=("$l")
        po_arg+=("$has")
        po_help+=("$helptext")
    done
    local -a out=() positionals=()
    local arg name val i found
    while [ $# -gt 0 ]; do
        arg=$1
        case $arg in
            --)
                shift
                positionals+=("$@")
                break
                ;;
            -h|--help)
                parseopt_help "$usage"
                ;;
            --*)
                name=${arg#--}
                val=
                case $name in
                    *=*) val=${name#*=}; name=${name%%=*} ;;
                esac
                found=
                for i in "${!po_long[@]}"; do
                    if [ "${po_long[$i]}" = "$name" ]; then
                        found=$i
                        break
                    fi
                done
                if [ -z "$found" ]; then
                    printf '%s\n' "error: unknown option \`$arg'" >&2
                    exit 129
                fi
                if [ "${po_arg[$found]}" = 1 ] && [ -z "$val" ] && [ "${arg#*=}" = "$arg" ]; then
                    shift
                    val=${1-}
                fi
                if [ -n "${po_short[$found]}" ]; then
                    out+=("-${po_short[$found]}")
                else
                    out+=("--$name")
                fi
                if [ "${po_arg[$found]}" = 1 ]; then
                    out+=("$val")
                fi
                shift
                ;;
            -*)
                name=${arg#-}
                found=
                local short=${name:0:1} rest=${name:1}
                for i in "${!po_short[@]}"; do
                    if [ "${po_short[$i]}" = "$short" ]; then
                        found=$i
                        break
                    fi
                done
                if [ -z "$found" ]; then
                    printf '%s\n' "error: unknown option \`-$short'" >&2
                    exit 129
                fi
                out+=("-$short")
                if [ "${po_arg[$found]}" = 1 ]; then
                    if [ -n "$rest" ]; then
                        out+=("$rest")
                    else
                        shift
                        out+=("${1-}")
                    fi
                fi
                shift
                ;;
            *)
                positionals+=("$arg")
                shift
                ;;
        esac
    done
    out+=("--")
    out+=("${positionals[@]}")
    printf 'set --'
    local word
    for word in "${out[@]}"; do
        printf ' %s' "$(shell_quote "$word")"
    done
    printf '\n'
    exit 0
}

compat_rev_parse() {
    shift
    local -a args=("$@")
    local a
    for a in "${args[@]}"; do
        if [ "$a" = --parseopt ]; then
            compat_parseopt "${args[@]}"
            exit $?
        fi
    done
    if [ "${#args[@]}" -eq 1 ] && [ "${args[0]}" = --show-cdup ]; then
        local top cwd rel
        top=$(builtin git rev-parse --show-toplevel) || exit $?
        cwd=$(pwd -P)
        if [ "$cwd" = "$top" ]; then
            printf '\n'
            exit 0
        fi
        rel=${cwd#"$top"/}
        local up= prefix=
        up=$rel
        while [ -n "$up" ]; do
            prefix+=../
            case $up in
                */*) up=${up#*/} ;;
                *) break ;;
            esac
        done
        printf '%s\n' "$prefix"
        exit 0
    fi
    if [ "${#args[@]}" -eq 2 ] && [ "${args[0]}" = --git-path ]; then
        local dir
        dir=$(builtin git rev-parse --git-dir) || exit $?
        case ${args[1]} in
            /*) printf '%s\n' "${args[1]}" ;;
            *) printf '%s\n' "$dir/${args[1]}" ;;
        esac
        exit 0
    fi
    local filter=0
    for a in "${args[@]}"; do
        case $a in
            --no-flags|--revs-only|--no-revs|--sq|--default) filter=1 ;;
        esac
    done
    if [ "$filter" = 0 ]; then
        builtin git rev-parse "${args[@]}"
        exit $?
    fi
    local no_flags=0 revs_only=0 no_revs=0 sq=0 symbolic=0 default=
    local -a positionals=()
    while [ $# -gt 0 ]; do
        case $1 in
            --no-flags) no_flags=1; shift ;;
            --revs-only) revs_only=1; shift ;;
            --no-revs) no_revs=1; shift ;;
            --sq) sq=1; shift ;;
            --symbolic-full-name) symbolic=1; shift ;;
            --default) default=$2; shift 2 ;;
            --verify|-q|--quiet) shift ;;
            --) shift; positionals+=("$@"); break ;;
            -*)
                if [ "$no_flags" = 0 ] && [ "$revs_only" = 0 ]; then
                    positionals+=("$1")
                fi
                shift
                ;;
            *) positionals+=("$1"); shift ;;
        esac
    done
    local -a words=()
    local arg is_rev sym sha saw_rev=0
    for arg in "${positionals[@]}"; do
        if builtin git rev-parse --verify -q "$arg" >/dev/null 2>&1; then
            is_rev=1
            saw_rev=1
        else
            is_rev=0
        fi
        if [ "$is_rev" = 1 ]; then
            if [ "$no_revs" = 1 ]; then
                continue
            fi
            if [ "$symbolic" = 1 ]; then
                sym=$(builtin git rev-parse --symbolic-full-name "$arg" 2>/dev/null) || sym=
                if [ -n "$sym" ]; then
                    words+=("$sym")
                else
                    sha=$(builtin git rev-parse --verify "$arg") || exit $?
                    words+=("$sha")
                fi
            else
                sha=$(builtin git rev-parse --verify "$arg") || exit $?
                words+=("$sha")
            fi
        else
            if [ "$revs_only" = 1 ]; then
                continue
            fi
            words+=("$arg")
        fi
    done
    if [ "$saw_rev" = 0 ] && [ -n "$default" ] && [ "$no_revs" = 0 ]; then
        if [ "$symbolic" = 1 ]; then
            sym=$(builtin git rev-parse --symbolic-full-name "$default" 2>/dev/null) || sym=
            if [ -n "$sym" ]; then
                words+=("$sym")
            fi
        else
            sha=$(builtin git rev-parse --verify "$default") || exit $?
            words+=("$sha")
        fi
    fi
    if [ "${#words[@]}" -eq 0 ]; then
        exit 0
    fi
    if [ "$sq" = 1 ]; then
        local out= word
        for word in "${words[@]}"; do
            out+=" $(shell_quote "$word")"
        done
        printf '%s\n' "${out# }"
        exit 0
    fi
    printf '%s\n' "${words[@]}"
    exit 0
}

case ${1-} in
    rev-parse) compat_rev_parse "$@" ;;
    rev-list) compat_rev_list "$@" ;;
    update-index) compat_update_index "$@" ;;
    diff-index) compat_diff_index "$@" ;;
    diff) compat_diff "$@" ;;
    diff-files) compat_diff_files "$@" ;;
    read-tree) compat_read_tree "$@" ;;
    mailinfo) compat_mailinfo "$@" ;;
    apply) compat_apply "$@" ;;
    log) compat_log "$@" ;;
    shortlog) compat_shortlog "$@" ;;
    ls-remote) compat_ls_remote "$@" ;;
    *) builtin git "$@" ;;
esac
exit $?
