#!/bin/sh
# Upgrade test: what an older SAM saved, as this SAM handles it.
#
#   tests/upgrade/run.sh [OLD_REF] WORKDIR     (OLD_REF defaults to v0.1.0)
#   tests/upgrade/run.sh --self-test [PART]    (checks how the mode is chosen,
#       PART mode, the checks with the stand-in Bubblewrap, PART stand-in,
#       and the yes the older version is given, PART yes; all three without
#       PART)
#
# Builds this checkout's sam-jail first (into CARGO_TARGET_DIR when that is
# set, as cargo does, else target/), so the test never checks an older
# build left there. Builds the older version from git into WORKDIR, uses it
# to create two sandboxed apps, custom permissions, a preset and a setting,
# then checks them with this checkout's build in one of two modes. The mode
# comes from the two source trees, never from what this SAM does: the
# format the older version writes its app records in (`RECORD` in
# crates/sam-core/src/format.rs at OLD_REF; `CURRENT` there where it names
# no `RECORD`, as before app records got a number of their own; 0 where that
# file is missing, as in v0.1.0) against the oldest app record format this
# checkout reads (`OLDEST_READ` in its own format.rs). A number that cannot
# be read stops the test with an error.
#
# - Break mode, when the older format is below the oldest one read (from
#   v0.1.0): this SAM reads none of the older app records and leaves each
#   byte for byte as it was; `sam-jail list` names each; `sam-jail run` and
#   the menu launcher (`sam-jail-run --app-id`) stop with the reason for an
#   old app and start nothing, and the menu launcher's notice names it too.
#   These starts run with a stand-in Bubblewrap that notes any call. A
#   sandbox check of an AppImage file must reach it first, or the test
#   stops with an error: otherwise "starts nothing" would prove nothing.
#   No refusal counts before such a control passed. The preset is still
#   read, with the two values SAM 0.1.0 wrote that this SAM reads in its own
#   words: the network mode `filtered` as no network, and raw Bubblewrap
#   arguments under `extra_backend_args` as the raw-argument setting. The
#   setting is kept. Each AppImage added again makes a new app that passes
#   the sandbox check and starts, both with the system's Bubblewrap. Its ID
#   begins with the old app's ID. Both ways of starting each new app must
#   then reach the stand-in, and both ways of starting the old app still
#   stop with the reason and start neither app. The old records are still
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

# Succeeds when a line of standard input begins `pub const NAME: u32 = `,
# whatever follows, so a number that is there but cannot be read is an
# error of format_number, never taken for a missing one. Only the shell
# itself reads the text.
names_number() { # NAME
    while IFS= read -r nn_line || [ -n "$nn_line" ]; do
        case $nn_line in "pub const $1: u32 = "*) return 0 ;; esac
    done
    return 1
}

# The mode for the older version at the git ref REF of CHECKOUT, checked by
# the source tree TREE: prints "break" when the format the older version
# writes its app records in is below the oldest app record format TREE
# reads, else "continuity", each followed by the two numbers. That format
# is `RECORD`, or `CURRENT` in a version that names no `RECORD`. Stops with
# an error that names the number it could not read.
upgrade_mode() { # REF CHECKOUT TREE
    um_listed=$(git -C "$2" ls-tree --name-only "$1" -- "$format_file") || {
        echo "the upgrade test cannot read the tree of $1 in $2" >&2
        return 1
    }
    um_name=CURRENT
    if [ -z "$um_listed" ]; then
        um_old=0
    elif um_text=$(git -C "$2" show "$1:$format_file") && {
        if printf '%s\n' "$um_text" | names_number RECORD; then um_name=RECORD; fi
        um_old=$(printf '%s\n' "$um_text" | format_number "$um_name")
    }; then
        :
    else
        echo "the upgrade test cannot read $um_name in $format_file of $1" >&2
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

# The yes the older version PROGRAM takes for a change that adds access:
# prints --yes when the help of its `set` names that option, else nothing.
# A SAM that asks before such a change (since the one rule for asking)
# refuses it on the command line without --yes; SAM 0.1.0 does not know
# the option. The changes the test makes are its own, so it gives the yes
# wherever the older version takes one. A longer option that only begins
# with --yes does not count.
yes_for() { # PROGRAM
    if "$1" set --help 2>/dev/null | grep -q -E -e '(^|[^[:alnum:]_-])--yes([^[:alnum:]_-]|$)'; then
        echo --yes
    fi
}

# The reason SAM gives for an app record an older SAM saved, after the
# record's path.
older="was saved by an older version of SAM, which this version no longer reads"

# A stand-in Bubblewrap in DIR/spy that notes every call in DIR/bwrap-calls
# (and fails, so nothing could run even if SAM went on), and a stand-in
# notify-send that notes every notice in DIR/notices. SAM takes them only
# because a developer build reads SAM_TRUST_TOOLS_IN. No refusal counts
# until a control has shown the stand-in a call (spy_shown).
spy_make() { # DIR
    spy="$1/spy" spy_calls="$1/bwrap-calls" spy_notices="$1/notices" spy_shown=no
    mkdir -p "$spy"
    printf '#!/bin/sh\necho "$*" >> "%s"\nexit 1\n' "$spy_calls" >"$spy/bwrap"
    printf '#!/bin/sh\necho "$*" >> "%s"\n' "$spy_notices" >"$spy/notify-send"
    chmod 755 "$spy/bwrap" "$spy/notify-send"
}
# Runs COMMAND with the stand-ins trusted and first on PATH, its output in
# LOG, after forgetting earlier calls and notices; fails when COMMAND does.
spy_run() { # LOG COMMAND...
    sr_log=$1
    shift
    rm -f "$spy_calls" "$spy_notices"
    SAM_TRUST_TOOLS_IN="$spy" PATH="$spy:$PATH" "$@" >"$sr_log" 2>&1
}
# The positive control: COMMAND, run as spy_run runs it, must reach the
# stand-in Bubblewrap. Prints an ok line when it did, and refusals count
# from then on. Otherwise it fails with an error naming the stand-in: SAM
# took another Bubblewrap or none, so the stand-in noting no call would
# prove nothing. Called in the script's own shell, never in $(...), so
# that spy_shown stays set.
spy_control() { # WHAT LOG COMMAND...
    sc_what=$1
    shift
    spy_shown=no
    spy_run "$@" || true
    if [ -e "$spy_calls" ]; then
        spy_shown=yes
        echo "ok   the stand-in Bubblewrap notes a call from $sc_what"
    else
        echo "the stand-in Bubblewrap $spy/bwrap noted no call from $sc_what (see $1): SAM did not take it, so it cannot show that an old app starts nothing" >&2
        return 1
    fi
}
# "yes" when a control has shown the stand-in a call and COMMAND, run as
# spy_run runs it, fails, names the old record ID's file with the reason,
# and reaches no Bubblewrap.
refused() { # ID LOG COMMAND...
    if [ "$spy_shown" != yes ]; then
        echo "no, the stand-in Bubblewrap $spy/bwrap was never shown to see a call"
        return
    fi
    r_id=$1
    shift
    if spy_run "$@"; then
        echo "no, it started (see $1)"
        return
    fi
    case $(cat "$1") in
        *"/$r_id.json $older"*) ;;
        *) echo "no, another error (see $1)"; return ;;
    esac
    if [ -e "$spy_calls" ]; then echo "no, Bubblewrap was called"; else echo yes; fi
}
# "yes" when the last command's notice names the old record ID's file with
# the reason: a start from the menu has no terminal to print it in.
noticed() { # ID
    case $(cat "$spy_notices" 2>/dev/null) in
        *"/$1.json $older"*) echo yes ;;
        *) echo "no (see $spy_notices)" ;;
    esac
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
st_judge() { # WHAT GOT WANT: WANT is "error WORD" (an error naming WORD), or GOT itself or its start before a space
    case $3 in
        error\ *)
            case $2 in "error ("*"${3#error }"*) st_ok=yes ;; *) st_ok=no ;; esac
            ;;
        *)
            case $2 in "$3" | "$3 "*) st_ok=yes ;; *) st_ok=no ;; esac
            ;;
    esac
    if [ "$st_ok" = yes ]; then
        echo "ok   $1"
    else
        echo "FAIL $1: expected $3, got $2"
        st_fail=1
    fi
}
st_case() { # WHAT REF TREE WANT: WANT is break, continuity, or "error WORD" (an error naming WORD)
    if st_out=$(upgrade_mode "$2" "$st/repo" "$3" 2>&1); then
        st_got=${st_out%% *}
    else
        st_got="error ($st_out)"
    fi
    st_judge "$1" "$st_got" "$4"
}
st_prog() { # NAME BODY: a program of the stand-in part's, in $st/bin
    printf '#!/bin/sh\n%s\n' "$2" >"$st/bin/$1"
    chmod 755 "$st/bin/$1"
}
self_test_stand_in() {
    # The programs stand in for SAM; the one Bubblewrap they may reach is
    # the stand-in, first on PATH.
    spy_make "$st"
    mkdir -p "$st/bin"
    st_prog reaches-bubblewrap 'bwrap --unshare-all true'
    st_prog takes-another-bubblewrap 'exit 1'
    st_prog refuses "echo \"sam-jail: /data/apps/\$1.json $older. SAM leaves it untouched.\" >&2; exit 1"
    st_prog refuses-after-a-start "bwrap --unshare-all true; echo \"sam-jail: /data/apps/\$1.json $older.\" >&2; exit 1"
    st_prog starts 'exit 0'
    st_prog fails-otherwise 'echo "sam-jail: no app has this ID" >&2; exit 1'
    # Before any control, as when break mode no longer called it, no
    # refusal counts.
    st_judge "stand-in: a refusal before any control does not count" \
        "$(refused app-1 "$st/refused.log" "$st/bin/refuses" app-1)" "no, the stand-in Bubblewrap $st/spy/bwrap was never shown to see a call"
    # The controls run in this shell, as in break mode, so that a passing
    # one lets the refusals below count.
    if spy_control "a program that does not" "$st/control.log" "$st/bin/takes-another-bubblewrap" >"$st/control.out" 2>&1; then st_got=pass; else st_got="error ($(cat "$st/control.out"))"; fi
    st_judge "stand-in: the control stops with an error naming the stand-in for a program that never reaches it" "$st_got" "error stand-in Bubblewrap $st/spy/bwrap noted no call"
    if spy_control "a program that reaches it" "$st/control.log" "$st/bin/reaches-bubblewrap" >"$st/control.out" 2>&1; then st_got=pass; else st_got="error ($(cat "$st/control.out"))"; fi
    st_judge "stand-in: the control passes for a program that reaches the stand-in Bubblewrap" "$st_got" pass
    st_judge "stand-in: a refusal that names the old record and reaches no Bubblewrap counts" \
        "$(refused app-1 "$st/refused.log" "$st/bin/refuses" app-1)" yes
    st_judge "stand-in: a refusal that reaches Bubblewrap does not count" \
        "$(refused app-1 "$st/refused.log" "$st/bin/refuses-after-a-start" app-1)" "no, Bubblewrap was called"
    st_judge "stand-in: a start does not count as a refusal" \
        "$(refused app-1 "$st/refused.log" "$st/bin/starts" app-1)" "no, it started"
    st_judge "stand-in: another error does not count as a refusal" \
        "$(refused app-1 "$st/refused.log" "$st/bin/fails-otherwise" app-1)" "no, another error"
    st_judge "stand-in: a refusal naming another record does not count" \
        "$(refused app-1 "$st/refused.log" "$st/bin/refuses" app-2)" "no, another error"
}
st_yes() { # WHAT PROGRAM WANT: WANT is --yes, or "no yes" when yes_for prints nothing
    st_got=$(yes_for "$2")
    st_judge "$1" "${st_got:-no yes}" "$3"
}
self_test_yes() {
    # The programs stand in for older versions of SAM and answer only
    # `set --help`, as the data creation asks them.
    mkdir -p "$st/bin"
    st_prog takes-yes "[ \"\$1 \$2\" = 'set --help' ] || exit 2
printf '%s\\n' 'Usage: sam-jail set [OPTIONS] <APP> <KEY> <VALUE>' '      --yes   Make a change that adds access' '  -h, --help  Print help'"
    st_prog knows-no-yes "[ \"\$1 \$2\" = 'set --help' ] || exit 2
printf '%s\\n' 'Usage: sam-jail set <APP> <KEY> <VALUE>' '  -h, --help  Print help'"
    st_prog takes-a-longer-option "[ \"\$1 \$2\" = 'set --help' ] || exit 2
printf '%s\\n' 'Usage: sam-jail set [OPTIONS] <APP> <KEY> <VALUE>' '      --yes-to-all  Make every change' '  -h, --help  Print help'"
    st_prog has-no-set 'echo "error: unrecognized subcommand" >&2; exit 2'
    st_yes "yes: an older SAM whose set takes --yes, as every SAM since the one rule for asking, is given it" "$st/bin/takes-yes" --yes
    st_yes "yes: an older SAM whose set does not know --yes, as SAM 0.1.0, is given none" "$st/bin/knows-no-yes" "no yes"
    st_yes "yes: an option that only begins with --yes does not count" "$st/bin/takes-a-longer-option" "no yes"
    st_yes "yes: an older SAM whose set gives no help is given none" "$st/bin/has-no-set" "no yes"
}
self_test() { # [PART]: mode, stand-in, yes, or all of them without PART
    case ${1:-all} in
        mode | stand-in | yes | all) ;;
        *) echo "the self-test has no part $1 (mode, stand-in, yes)" >&2; exit 2 ;;
    esac
    st=$(mktemp -d "${TMPDIR:-/tmp}/sam-upgrade-self-test.XXXXXX")
    trap 'rm -rf "$st"' EXIT
    st_fail=0
    case ${1:-all} in mode | all) self_test_mode ;; esac
    case ${1:-all} in stand-in | all) self_test_stand_in ;; esac
    case ${1:-all} in yes | all) self_test_yes ;; esac
    if [ $st_fail = 0 ]; then echo "RESULT pass"; else echo "RESULT fail"; fi
    exit $st_fail
}
self_test_mode() {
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
    st_tag record-3 '/// The format of the settings file and the presets this SAM writes.
pub const CURRENT: u32 = 2;
/// The format of the app records this SAM writes.
pub const RECORD: u32 = 3;
pub const OLDEST_READ: u32 = 2;'
    st_tag record-unreadable 'pub const CURRENT: u32 = 3;
pub const RECORD: u32 = three;
pub const OLDEST_READ: u32 = 2;'
    st_tree reads-2 'pub const CURRENT: u32 = 2;
pub const OLDEST_READ: u32 = 2;'
    st_tree reads-3 'pub const CURRENT: u32 = 3;
pub const OLDEST_READ: u32 = 3;'
    st_tree no-oldest-read 'pub const CURRENT: u32 = 1;'
    st_tree no-format-file
    st_case "mode: a version without format.rs, as v0.1.0, against this checkout: break mode" like-v0.1.0 "$here" break
    st_case "mode: format 1 against this checkout: break mode" format-1 "$here" break
    st_case "mode: format 2 against a later tree that reads format 2: continuity mode" format-2 "$st/reads-2" continuity
    st_case "mode: format 3 against a later tree that writes 3 and reads 2: continuity mode" format-3 "$st/reads-2" continuity
    st_case "mode: format 2 against a tree that reads only format 3: break mode" format-2 "$st/reads-3" break
    st_case "mode: format 3 against a tree that reads format 3: continuity mode" format-3 "$st/reads-3" continuity
    st_case "mode: a CURRENT that is no number stops with an error" unreadable "$st/reads-2" "error CURRENT"
    st_case "mode: CURRENT named twice stops with an error" twice "$st/reads-2" "error CURRENT"
    st_case "mode: app records of format 3 (RECORD) beside settings of format 2 against a tree that reads only format 3: continuity mode" record-3 "$st/reads-3" continuity
    st_case "mode: a RECORD that is no number stops with an error, never falls back to CURRENT" record-unreadable "$st/reads-2" "error RECORD"
    st_case "mode: a tree without OLDEST_READ stops with an error" format-2 "$st/no-oldest-read" "error OLDEST_READ"
    st_case "mode: a tree without format.rs stops with an error" format-2 "$st/no-format-file" "error OLDEST_READ"
    st_case "mode: a ref git does not know stops with an error" no-such-tag "$st/reads-2" "error no-such-tag"
}

if [ "${1:-}" = --self-test ]; then
    self_test "${2:-}"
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
echo "== $mode mode: SAM $ref writes app records in format $old_format; this SAM reads them from format $oldest_read on"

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
# The changes below add access: the older version gets the yes it takes.
yes=$(yes_for "$old")
if [ "$mode" = break ]; then
    # Break mode starts from SAM 0.1.0, which still wrote the network mode
    # `filtered` and raw Bubblewrap arguments as `extra_backend_args`: the
    # preset saved below holds both, as this SAM must still read them.
    "$old" set "$writer" network.mode filtered >/dev/null
    "$old" set "$writer" advanced.extra_backend_args '["--unshare-net"]' >/dev/null
else
    "$old" set "$writer" network.mode full ${yes:+"$yes"} >/dev/null
fi
"$old" set "$writer" filesystem.documents rw ${yes:+"$yes"} >/dev/null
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
    # "yes" when each old record is byte for byte as the older version saved it.
    unchanged() { python3 -c "import pathlib,sys; s,d=map(pathlib.Path,sys.argv[1:]); fs=sorted(s.glob('*.json')); print('yes' if fs and all((d/f.name).is_file() and (d/f.name).read_bytes()==f.read_bytes() for f in fs) else 'no')" "$work/saved" "$SAM_DATA_DIR/apps" || echo no; }
    "$new" --json list >"$work/tmp/list.out" 2>"$work/tmp/list.err" || true
    check "no app record of SAM $ref is read" "$(tail -n1 "$work/tmp/list.out" | python3 -c "import json,sys; print(len(json.loads(sys.stdin.read())['data']))" || echo ERROR)" 0
    listed=$(cat "$work/tmp/list.err")
    for id in "$writer" "$player"; do
        case $listed in *"/$id.json $older"*) named=yes ;; *) named=no ;; esac
        check "sam-jail list names $id.json as saved by an older version" "$named" yes
    done
    # Starts of an old app, with the stand-in Bubblewrap (spy_make). First
    # the positive control: a sandbox check of an AppImage file (nothing is
    # unpacked or stored) starts a sandbox, so it must reach the stand-in.
    spy_make "$work"
    spy_control "sam-jail verify of an AppImage file" "$work/tmp/control-verify.log" "$new" verify "$work/apps/Writer-1.0-x86_64.AppImage" || exit 2
    # Both ways of starting each old app: stopped with the reason, nothing
    # started. ROUND names when.
    refusals() { # ROUND
        for id in "$writer" "$player"; do
            check "sam-jail run $id stops with the reason and starts nothing$1" "$(refused "$id" "$work/tmp/refused-run-$id.log" "$new" run "$id")" yes
            check "sam-jail-run --app-id $id stops with the reason and starts nothing$1" "$(refused "$id" "$work/tmp/refused-menu-$id.log" "$runner" --app-id "$id")" yes
            check "the menu launcher's notice names $id.json with the reason$1" "$(noticed "$id")" yes
        done
    }
    refusals ""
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
    # Now an app this SAM reads has an ID that begins with each old ID
    # (the ID is lengthened while the old one is taken), so an old ID could
    # match it. Both ways of starting the new apps reach the stand-in, and
    # both ways of starting the old ones still stop and start neither app.
    # The new apps' check and start above used the system's Bubblewrap; the
    # refusals below count only after these controls pass again.
    spy_shown=no
    for id in "$writer" "$player"; do
        prefixed="no, none of:$again"
        for app in $again; do
            case $app in "$id"?*) prefixed=yes ;; esac
        done
        check "an app added again has an ID that begins with $id" "$prefixed" yes
    done
    for app in $again; do
        spy_control "sam-jail run $app" "$work/tmp/control-run-$app.log" "$new" run "$app" || exit 2
        spy_control "sam-jail-run --app-id $app" "$work/tmp/control-menu-$app.log" "$runner" --app-id "$app" || exit 2
    done
    refusals " while an app added again has an ID that begins with it"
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
