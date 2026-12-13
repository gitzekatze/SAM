#!/bin/sh
# Upgrade test: what an older SAM saved, as this SAM handles it.
#
#   tests/upgrade/run.sh [OLD_REF] WORKDIR     (OLD_REF defaults to v0.1.0)
#   tests/upgrade/run.sh --self-test           (checks how the mode is chosen)
#
# Builds this checkout's sam-jail first (into CARGO_TARGET_DIR when that is
# set, as cargo does, else target/), so the test never checks an older
# build left there. Builds the older version from git into WORKDIR, uses it
# to create two sandboxed apps, custom permissions, a preset and a setting,
# then checks them with this checkout's build in one of two modes. The mode
# comes from the two source trees, never from what this SAM does: the
# format the older version writes (`CURRENT` in crates/sam-core/src/format.rs
# at OLD_REF; 0 where that file is missing, as in v0.1.0) against the oldest
# app record format this checkout reads (`OLDEST_READ` in its own
# format.rs). A number that cannot be read stops the test with an error.
#
# - Break mode, when the older format is below the oldest one read (from
#   v0.1.0): this SAM reads none of the older app records and leaves each
#   byte for byte as it was; `sam-jail list` names each; `sam-jail run` and
#   the menu launcher (`sam-jail-run --app-id`) stop with the reason for an
#   old app and start nothing (a stand-in Bubblewrap notes any call). The
#   preset is still read, with the two values SAM 0.1.0 wrote that this SAM
#   reads in its own words: the network mode `filtered` as no network, and
#   raw Bubblewrap arguments under `extra_backend_args` as the raw-argument
#   setting. The setting is kept. Each AppImage added again makes a new app
#   that passes the sandbox check and starts, and the old records are still
#   byte for byte as they were after that.
# - Continuity mode otherwise: both apps are read with their custom
#   permissions, the preset and the setting are there, no app asks for a
#   review, and each app passes the sandbox check and starts.
#
# Prints one line per check and "RESULT pass" or "RESULT fail". Needs bwrap,
# cargo, git and python3; uses only WORKDIR (and its own SAM_* folders) for
# data. It runs only in a container of its own or in an account without a
# desktop session, and anywhere else it stops before anything else
# (tests/not-on-a-desktop.sh); so does --self-test.
set -eu
here=$(cd "$(dirname "$0")/../.." && pwd)
. "$here/tests/not-on-a-desktop.sh" || exit 2

# Where SAM keeps its format numbers, in every source tree.
format_file=crates/sam-core/src/format.rs

# Prints N from the one line `pub const NAME: u32 = N;` of standard input,
# N a whole number of at most 9 digits. Fails without a word when there is
# no such line, or more than one. Only the shell itself reads the text
# (`case` patterns and parameter expansion), no other program.
format_number() { # NAME
    fn_n=
    while IFS= read -r fn_line || [ -n "$fn_line" ]; do
        case $fn_line in
            "pub const $1: u32 = "*";")
                [ -z "$fn_n" ] || return 1
                fn_n=${fn_line#"pub const $1: u32 = "}
                fn_n=${fn_n%";"}
                case $fn_n in '' | *[!0-9]* | ??????????*) return 1 ;; esac
                ;;
        esac
    done
    [ -n "$fn_n" ] && printf '%s\n' "$fn_n"
}

# The mode for the older version at the git ref REF of CHECKOUT, checked by
# the source tree TREE: prints "break" when the older version's format is
# below the oldest app record format TREE reads, else "continuity", each
# followed by the two numbers. Stops with an error that names the number
# it could not read.
upgrade_mode() { # REF CHECKOUT TREE
    um_listed=$(git -C "$2" ls-tree --name-only "$1" -- "$format_file") || {
        echo "the upgrade test cannot read the tree of $1 in $2" >&2
        return 1
    }
    if [ -z "$um_listed" ]; then
        um_old=0
    elif um_text=$(git -C "$2" show "$1:$format_file") &&
        um_old=$(printf '%s\n' "$um_text" | format_number CURRENT); then
        :
    else
        echo "the upgrade test cannot read CURRENT in $format_file of $1" >&2
        return 1
    fi
    um_new=$(format_number OLDEST_READ <"$3/$format_file") || {
        echo "the upgrade test cannot read OLDEST_READ in $3/$format_file" >&2
        return 1
    }
    if [ "$um_old" -lt "$um_new" ]; then
        echo "break $um_old $um_new"
    else
        echo "continuity $um_old $um_new"
    fi
}

# The self-test of the mode's choice: older versions are tags of a sample
# git repository; the newer trees are this checkout and sample folders.
# git runs without the settings of the person running it.
st_tag() { # NAME [FORMAT.RS TEXT]: that format.rs (none without a text), committed and tagged
    if [ $# -ge 2 ]; then
        printf '%s\n' "$2" >"$st/repo/$format_file"
    else
        rm -f "$st/repo/$format_file"
    fi
    git -C "$st/repo" add -A
    git -C "$st/repo" commit -q -m "$1"
    git -C "$st/repo" tag "$1"
}
st_tree() { # NAME [FORMAT.RS TEXT]: a source tree with that format.rs (none without a text)
    mkdir -p "$st/$1/crates/sam-core/src"
    if [ $# -ge 2 ]; then printf '%s\n' "$2" >"$st/$1/$format_file"; fi
}
st_case() { # WHAT REF TREE WANT: WANT is break, continuity, or "error WORD" (an error naming WORD)
    if st_out=$(upgrade_mode "$2" "$st/repo" "$3" 2>&1); then
        st_got=${st_out%% *}
    else
        st_got="error ($st_out)"
    fi
    case $4 in
        error\ *)
            case $st_got in "error ("*"${4#error }"*) st_ok=yes ;; *) st_ok=no ;; esac
            ;;
        *)
            if [ "$st_got" = "$4" ]; then st_ok=yes; else st_ok=no; fi
            ;;
    esac
    if [ "$st_ok" = yes ]; then
        echo "ok   $1"
    else
        echo "FAIL $1: expected $4, got $st_got"
        st_fail=1
    fi
}
self_test() {
    st=$(mktemp -d "${TMPDIR:-/tmp}/sam-upgrade-self-test.XXXXXX")
    trap 'rm -rf "$st"' EXIT
    export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 \
        GIT_AUTHOR_NAME=SAM GIT_AUTHOR_EMAIL=sam@example.invalid \
        GIT_COMMITTER_NAME=SAM GIT_COMMITTER_EMAIL=sam@example.invalid
    git -c init.defaultBranch=main init -q "$st/repo"
    mkdir -p "$st/repo/crates/sam-core/src"
    echo "A sample tree." >"$st/repo/README.md"
    st_tag like-v0.1.0
    st_tag format-1 'pub const CURRENT: u32 = 1;'
    st_tag format-2 '/// The format this SAM writes.
pub const CURRENT: u32 = 2;
pub const OLDEST_READ: u32 = 2;'
    st_tag format-3 'pub const CURRENT: u32 = 3;
pub const OLDEST_READ: u32 = 2;'
    st_tag unreadable 'pub const CURRENT: u32 = two;'
    st_tag twice 'pub const CURRENT: u32 = 2;
pub const CURRENT: u32 = 3;'
    st_tree reads-2 'pub const CURRENT: u32 = 2;
pub const OLDEST_READ: u32 = 2;'
    st_tree reads-3 'pub const CURRENT: u32 = 3;
pub const OLDEST_READ: u32 = 3;'
    st_tree no-oldest-read 'pub const CURRENT: u32 = 1;'
    st_tree no-format-file
    st_fail=0
    st_case "a version without format.rs, as v0.1.0, against this checkout: break mode" like-v0.1.0 "$here" break
    st_case "format 1 against this checkout: break mode" format-1 "$here" break
    st_case "format 2 against a later tree that reads format 2: continuity mode" format-2 "$st/reads-2" continuity
    st_case "format 3 against a later tree that writes 3 and reads 2: continuity mode" format-3 "$st/reads-2" continuity
    st_case "format 2 against a tree that reads only format 3: break mode" format-2 "$st/reads-3" break
    st_case "format 3 against a tree that reads format 3: continuity mode" format-3 "$st/reads-3" continuity
    st_case "a CURRENT that is no number stops with an error" unreadable "$st/reads-2" "error CURRENT"
    st_case "CURRENT named twice stops with an error" twice "$st/reads-2" "error CURRENT"
    st_case "a tree without OLDEST_READ stops with an error" format-2 "$st/no-oldest-read" "error OLDEST_READ"
    st_case "a tree without format.rs stops with an error" format-2 "$st/no-format-file" "error OLDEST_READ"
    st_case "a ref git does not know stops with an error" no-such-tag "$st/reads-2" "error no-such-tag"
    if [ $st_fail = 0 ]; then echo "RESULT pass"; else echo "RESULT fail"; fi
    exit $st_fail
}

if [ "${1:-}" = --self-test ]; then
    self_test
fi
if [ $# -ge 2 ]; then ref=$1; shift; else ref=v0.1.0; fi
work=$(mkdir -p "${1:?usage: run.sh [OLD_REF] WORKDIR}" && cd "$1" && pwd)
# This checkout's sam-jail, built now: a build left in the build folder
# may come from another commit. A relative CARGO_TARGET_DIR counts from
# the checkout, where cargo runs here.
echo "== building this SAM"
(cd "$here" && cargo build -q --locked -p sam-jail-cli)
target=${CARGO_TARGET_DIR:-target}
case $target in /*) ;; *) target="$here/$target" ;; esac
new="$target/debug/sam-jail"
[ -x "$new" ] || { echo "the build left no $new"; exit 2; }

echo "== building SAM $ref"
rm -rf "$work/old" "$work/data" "$work/apps" "$work/saved" "$work/spy"
mkdir -p "$work/old" "$work/apps" "$work/tmp"
git -C "$here" archive "$ref" | tar -x -C "$work/old"
CARGO_TARGET_DIR="$work/target-old" cargo build -q --locked -p sam-jail-cli --manifest-path "$work/old/Cargo.toml"
old="$work/target-old/debug/sam-jail"

# The mode, from the two source trees. It is chosen once both builds are
# done: the build test (crates/sam-jail-cli/tests/automation.rs) runs this
# script in a checkout without format.rs and expects both builds.
choice=$(upgrade_mode "$ref" "$here" "$here") || exit 2
read -r mode old_format oldest_read <<EOF
$choice
EOF
echo "== $mode mode: SAM $ref writes format $old_format; this SAM reads app records from format $oldest_read on"

export SAM_CONFIG_DIR="$work/data/config" SAM_DATA_DIR="$work/data/data" SAM_APPLICATIONS_DIR="$work/data/apps" TMPDIR="$work/tmp"
# Nothing of the person running it: own home and runtime folder (short,
# for socket paths; never the real one), no desktop session, one language.
rt="$work/run"
[ -d "/run/user/$(id -u)" ] && [ -w "/run/user/$(id -u)" ] && rt="/run/user/$(id -u)/samupgrade-$$"
mkdir -p "$work/home" "$rt" && chmod 700 "$rt"
export HOME="$work/home" XDG_CONFIG_HOME="$work/home/.config" XDG_DATA_HOME="$work/home/.local/share" XDG_RUNTIME_DIR="$rt" LANG=C.UTF-8
unset WAYLAND_DISPLAY DISPLAY DBUS_SESSION_BUS_ADDRESS SSH_AUTH_SOCK LC_ALL LANGUAGE

echo "== creating data with SAM $ref"
"$old" dev make-fixture --name Writer "$work/apps/Writer-1.0-x86_64.AppImage" >/dev/null
"$old" dev make-fixture --name Player "$work/apps/Player-1.0-x86_64.AppImage" >/dev/null
"$old" add "$work/apps/Writer-1.0-x86_64.AppImage" --no-launcher --accept >/dev/null
"$old" add "$work/apps/Player-1.0-x86_64.AppImage" --no-launcher --accept >/dev/null
id_of() { "$1" --json list | python3 -c "import json,sys; d=json.loads(sys.stdin.read().splitlines()[-1])['data']; print([a['id'] for a in d if a.get('name','').startswith('$2') or '$2'.lower() in a['id']][0])"; }
writer=$(id_of "$old" Writer)
player=$(id_of "$old" Player)
if [ "$mode" = break ]; then
    # Break mode starts from SAM 0.1.0, which still wrote the network mode
    # `filtered` and raw Bubblewrap arguments as `extra_backend_args`: the
    # preset saved below holds both, as this SAM must still read them.
    "$old" set "$writer" network.mode filtered >/dev/null
    "$old" set "$writer" advanced.extra_backend_args '["--unshare-net"]' >/dev/null
else
    "$old" set "$writer" network.mode full >/dev/null
fi
"$old" set "$writer" filesystem.documents rw >/dev/null
"$old" preset save "$writer" "Writer setup" >/dev/null
"$old" config set general.theme dark >/dev/null
# The app records the older version saved, read before this SAM runs, and
# a copy of each as it was.
mkdir -p "$work/saved"
records=0
for f in "$SAM_DATA_DIR"/apps/*.json; do
    if [ -f "$f" ]; then
        records=$((records + 1))
        cp -p "$f" "$work/saved/"
    fi
done

echo "== checking with this SAM ($mode mode)"
fail=0
check() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: expected '$3', got '$2'"; fail=1; fi; }
data() { "$new" --json "$@" 2>/dev/null | tail -n1 | python3 -c "import json,sys; v=json.loads(sys.stdin.read()); print(json.dumps(v.get('data')) if v.get('ok') else 'ERROR: '+v.get('error',''))"; }
verdict() { "$new" --json verify "$1" 2>/dev/null | tail -n1 | python3 -c "import json,sys; v=json.loads(sys.stdin.read()); r=(v.get('data') or {}).get('record') or {}; print('pass' if v.get('ok') and r.get('passed', 0) > 0 and not r.get('failed') else 'fail')" || echo fail; }
starts() { if "$new" run "$1" >"$work/tmp/run-$1.log" 2>&1; then echo yes; else echo no; fi; }
check "SAM $ref saved two app records" "$records" 2
check "the setting is kept" "$(data config get general.theme)" '"dark"'
if [ "$mode" = break ]; then
    runner="$target/debug/sam-jail-run"
    [ -x "$runner" ] || { echo "the build left no $runner"; exit 2; }
    older="was saved by an older version of SAM, which this version no longer reads"
    # "yes" when each old record is byte for byte as the older version saved it.
    unchanged() { python3 -c "import pathlib,sys; s,d=map(pathlib.Path,sys.argv[1:]); fs=sorted(s.glob('*.json')); print('yes' if fs and all((d/f.name).is_file() and (d/f.name).read_bytes()==f.read_bytes() for f in fs) else 'no')" "$work/saved" "$SAM_DATA_DIR/apps" || echo no; }
    "$new" --json list >"$work/tmp/list.out" 2>"$work/tmp/list.err" || true
    check "no app record of SAM $ref is read" "$(tail -n1 "$work/tmp/list.out" | python3 -c "import json,sys; print(len(json.loads(sys.stdin.read())['data']))" || echo ERROR)" 0
    listed=$(cat "$work/tmp/list.err")
    for id in "$writer" "$player"; do
        case $listed in *"/$id.json $older"*) named=yes ;; *) named=no ;; esac
        check "sam-jail list names $id.json as saved by an older version" "$named" yes
    done
    # Starts of an old app, with a stand-in Bubblewrap that notes every
    # call (and fails), so nothing could run even if SAM tried. SAM trusts
    # it only because a developer build reads SAM_TRUST_TOOLS_IN.
    mkdir -p "$work/spy"
    printf '#!/bin/sh\necho "$*" >> "%s"\nexit 1\n' "$work/bwrap-calls" >"$work/spy/bwrap"
    printf '#!/bin/sh\necho "$*" >> "%s"\n' "$work/notices" >"$work/spy/notify-send"
    chmod 755 "$work/spy/bwrap" "$work/spy/notify-send"
    # "yes" when COMMAND fails, names the old record ID's file with the
    # reason, and reaches no Bubblewrap.
    refused() { # ID LOG COMMAND...
        r_id=$1 r_log=$2
        shift 2
        rm -f "$work/bwrap-calls"
        if SAM_TRUST_TOOLS_IN="$work/spy" PATH="$work/spy:$PATH" "$@" >"$r_log" 2>&1; then
            echo "no, it started (see $r_log)"
            return
        fi
        case $(cat "$r_log") in
            *"/$r_id.json $older"*) ;;
            *) echo "no, another error (see $r_log)"; return ;;
        esac
        if [ -e "$work/bwrap-calls" ]; then echo "no, Bubblewrap was called"; else echo yes; fi
    }
    for id in "$writer" "$player"; do
        check "sam-jail run $id stops with the reason and starts nothing" "$(refused "$id" "$work/tmp/refused-run-$id.log" "$new" run "$id")" yes
        check "sam-jail-run --app-id $id stops with the reason and starts nothing" "$(refused "$id" "$work/tmp/refused-menu-$id.log" "$runner" --app-id "$id")" yes
    done
    check "each record of SAM $ref is byte for byte as it was" "$(unchanged)" yes
    # What the older version's preset leads to here: network "filtered" is
    # read as no network, the raw arguments as the raw-argument setting.
    check "SAM $ref's preset is read: network 'filtered' as none, documents read and write, extra_backend_args as the raw-argument setting" \
        "$(data preset show "Writer setup" | python3 -c "import json,sys; p=json.loads(sys.stdin.read())['permissions']; print(p['network']['mode'], p['filesystem']['documents'], ' '.join(p['advanced'].get('extra_bwrap_args', [])) or 'no raw arguments')" || echo ERROR)" \
        "none rw --unshare-net"
    again=
    for name in Writer Player; do
        added=$("$new" --json add "$work/apps/$name-1.0-x86_64.AppImage" --no-launcher --accept 2>"$work/tmp/add-$name.log" | tail -n1 | python3 -c "import json,sys; v=json.loads(sys.stdin.read()); print(v['data']['app']['id'] if v.get('ok') else '')" || true)
        case " $writer $player " in
            *" $added "*) new_app="no, '$added'" ;;
            *) if [ -n "$added" ]; then new_app=yes; else new_app="no app (see $work/tmp/add-$name.log)"; fi ;;
        esac
        check "$name added again is a new app" "$new_app" yes
        if [ "$new_app" = yes ]; then
            again="$again $added"
            check "$added passes the sandbox check" "$(verdict "$added")" pass
            check "$added starts" "$(starts "$added")" yes
        fi
    done
    # shellcheck disable=SC2086 # the IDs are words without spaces
    check "this SAM lists the two apps added again and no other" "$(data list | python3 -c "import json,sys; ids=sorted(a['id'] for a in json.loads(sys.stdin.read())); print('yes' if len(ids)==2 and ids==sorted(sys.argv[1:]) else ids)" $again || echo ERROR)" yes
    check "each record of SAM $ref is still byte for byte as it was" "$(unchanged)" yes
else
    marked() { "$new" --json info "$1" 2>/dev/null | tail -n1 | python3 -c "import json,sys; v=json.loads(sys.stdin.read()); print(str(bool(((v.get('data') or {}).get('entry') or {}).get('changed_outside'))).lower() if v.get('ok') else 'ERROR')" || echo ERROR; }
    check "both apps are listed" "$(data list | python3 -c "import json,sys; print(len(json.loads(sys.stdin.read())))")" 2
    check "custom network setting kept" "$(data get "$writer" network.mode)" '"full"'
    check "custom folder access kept" "$(data get "$writer" filesystem.documents)" '"rw"'
    check "the preset is there" "$(data preset list | python3 -c "import json,sys; print(any(p.get('name')=='Writer setup' for p in json.loads(sys.stdin.read())))")" True
    for app in $("$new" --json list | tail -n1 | python3 -c "import json,sys; print(' '.join(a['id'] for a in json.loads(sys.stdin.read())['data']))"); do
        check "$app asks for no review" "$(marked "$app")" false
        check "$app passes the sandbox check" "$(verdict "$app")" pass
        check "$app starts" "$(starts "$app")" yes
    done
fi
if [ $fail = 0 ]; then echo "RESULT pass"; else echo "RESULT fail"; fi
exit $fail
