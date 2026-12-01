#!/bin/sh
# The release key's guard, shared by scripts/new-version.sh,
# scripts/release.sh and scripts/sign-release.sh (owner decision R129 of
# 2026-11-30: the release key is unlocked only for each signature).
#
#   . scripts/release-guard.sh   (the script defines die() first)
#
# GnuPG's agent keeps a passphrase it was given for a while (10 minutes
# after the last use by default), and while it does, any program of your
# user can sign with the key without being asked. Installed SAMs trust the
# release key for their own updates, so the release scripts make the agent
# forget its passphrase as soon as they know the key, before the first
# program that reads your settings or reaches origin or GitHub (git, gh)
# other than GnuPG's own programs (which the forget needs, and which read
# GnuPG's settings: the stated limit below), and before any build code
# runs, again after the upgrade program, right
# before and right after each of the two signing moments (the tag, and the
# sealing of the AppImages), and whenever they stop. They count the key as
# forgotten only when the agent itself says so for every keygrip of the
# key.
#
# The scripts never read, store or pass the passphrase: GnuPG asks for it
# through its own prompt (pinentry). They use no passphrase option, no
# loopback prompt and no preset passphrase, change neither the agent's
# settings nor the keys, and run no signer in the background.
#
# It also holds the change check (release_changes_check): the signed tag
# vouches only for the release's own changes, never for a file that build
# code changed while the release was built and tested.
#
# Every build on this computer runs as you, so build code can change what
# lives in your home. The release scripts take every program they run by
# name from the system's folders, as files only root can change, never
# from PATH, at every step (release_lock_path, key_find_tools); only cargo,
# make's build of the source tarballs (make dist, with the programs
# scripts/make-release.sh takes from PATH) and of the unsigned AppImage
# that RUNTIME asks for, and the test and upgrade programs you name, run
# with your PATH. The programs these checked programs start in turn are not
# checked one by one: those they start by name (git's ssh, makepkg's
# helpers) come from the locked PATH, and git's own helpers (in
# /usr/lib/git-core) and GnuPG's agent and passphrase prompt come from the
# system's folders, which only root can change, where git and GnuPG
# themselves start them. They run from a copy of their own scripts, the tag
# vouches only for the release commit the change check approved, and the
# sealing signs only files GitHub's release build of that tag made (the
# AppImages, which it seals, the source and crate tarballs, the SBOM and
# the rest), and the checksum files it writes from them (SHA256SUMS from
# the tarballs, each AppImage's .sha256 and .zsync from the sealed
# AppImage). So files that build code changes in the checkout cannot end
# up signed, and nothing from the checkout or from PATH runs while the key
# is unlocked, as long as nothing on the following list acts against the
# release. What still comes from your home is the stated limit, which no
# script can close:
#   - cargo and the Rust toolchain on your PATH, with their caches and
#     settings, which build the release and the signing tool;
#   - the checkout, make's builds of the source tarballs and of the
#     unsigned AppImage that RUNTIME asks for, and the test and upgrade
#     programs you name, which run with your PATH;
#   - the shell that starts the release (and the one that runs the printed
#     by-hand command), with its environment;
#   - the settings, sign-ins and caches of the programs the release runs:
#     git, ssh (for an ssh remote), GnuPG with its passphrase prompt, gh and
#     makepkg;
#   - programs left running as you.

# The system's folders these programs are taken from, and the owners they
# may have: root only, so no program of yours can change them.
key_system_dirs="/usr/bin /bin /usr/local/bin"
key_system_owners="0"

# Whether the file or folder PATH is owned by one of key_system_owners and
# no one else may write it (by group or others); a folder others may write
# passes only with the sticky bit and root as its owner (/tmp, say), where
# no one can replace another's entry.
key_path_owned() {
    kp_meta=$(stat -c '%u %A' -- "$1" 2>/dev/null) || return 1
    kp_uid=${kp_meta%% *}
    kp_mode=${kp_meta#* }
    kp_ok=
    for kp_owner in $key_system_owners; do
        [ "$kp_uid" != "$kp_owner" ] || kp_ok=1
    done
    [ -n "$kp_ok" ] || return 1
    # A sticky folder of root's: no one can replace another's entry.
    case $kp_mode in d????????t) [ "$kp_uid" != 0 ] || return 0 ;; esac
    case $kp_mode in ?????w???? | ????????w?) return 1 ;; esac
}

# key_walk PATH: where the absolute path PATH leads, walked from / one name
# at a time, as the kernel does: each link is followed by itself, its
# target walked the same way (40 links at most, as Linux allows, so a loop
# fails), every folder walked through, the folder each link lies in
# included, and the end itself must pass key_path_owned, and each link
# must belong to one of key_system_owners. Whoever could repoint a link of
# the chain, or change a folder on the way, is then one of them: a chain
# whose middle link lies in a folder of yours fails, although its first
# link and its end are root's. Prints the path it leads to; fails on
# anything else.
key_walk() {
    case $1 in /*) ;; *) return 1 ;; esac
    kw_at=/ kw_todo=$1 kw_links=0
    key_path_owned / || return 1
    while :; do
        while :; do
            case $kw_todo in /*) kw_todo=${kw_todo#/} ;; *) break ;; esac
        done
        [ -n "$kw_todo" ] || break
        kw_name=${kw_todo%%/*}
        case $kw_todo in */*) kw_todo=${kw_todo#*/} ;; *) kw_todo= ;; esac
        case $kw_name in
            .) continue ;;
            ..)
                kw_at=${kw_at%/*}
                [ -n "$kw_at" ] || kw_at=/
                continue ;;
        esac
        kw_next=${kw_at%/}/$kw_name
        if [ -L "$kw_next" ]; then
            # The link lies in kw_at, which passed, and it must be an
            # owner's own: in a sticky folder (/tmp) its owner could still
            # replace it. Its target is walked next, from / or from kw_at.
            kw_uid=$(stat -c %u -- "$kw_next") || return 1
            kw_ok=
            for kw_owner in $key_system_owners; do
                [ "$kw_uid" != "$kw_owner" ] || kw_ok=1
            done
            [ -n "$kw_ok" ] || return 1
            kw_links=$((kw_links + 1))
            [ "$kw_links" -le 40 ] || return 1
            kw_to=$(readlink -- "$kw_next") && [ -n "$kw_to" ] || return 1
            case $kw_to in /*) kw_at=/ ;; esac
            kw_todo=$kw_to${kw_todo:+/$kw_todo}
            continue
        fi
        key_path_owned "$kw_next" || return 1
        kw_at=$kw_next
    done
    printf '%s\n' "$kw_at"
}

# key_tool_trusted FILE: FILE is a program only key_system_owners can
# change: every folder on the way to it, every link of the chain it leads
# through with the folder that link lies in, and the file it leads to
# (key_walk).
key_tool_trusted() {
    [ -x "$1" ] || return 1
    kt_real=$(key_walk "$1") && [ -f "$kt_real" ] && [ -x "$kt_real" ]
}

# key_dir_trusted DIR: DIR leads, through folders and links only
# key_system_owners can change, to a folder only they can change
# (key_walk).
key_dir_trusted() {
    kd_p=$(key_walk "$1") && [ -d "$kd_p" ]
}

# release_lock_path [TOOL...]: from here on every program the calling
# script runs by name comes from the system's folders, never from the PATH
# it was started with. PATH becomes the folders of key_system_dirs that
# only root can change, before any program runs (the programs this check
# uses come from there too). The PATH the release started with stays in
# SAM_RELEASE_USER_PATH for cargo alone (release_user_tool), for make's
# builds (make dist, with the programs scripts/make-release.sh takes from
# PATH, and make appimage) and for the test and upgrade programs you name,
# which run with it while the key is locked: the stated limit. /bin/sh and
# each TOOL must be programs only root can change; otherwise it stops with
# the program's name.
release_lock_path() {
    SAM_RELEASE_USER_PATH=${SAM_RELEASE_USER_PATH:-$PATH}
    export SAM_RELEASE_USER_PATH
    rl_path=
    for rl_dir in $key_system_dirs; do
        rl_path=${rl_path:+$rl_path:}$rl_dir
    done
    PATH=$rl_path
    rl_path=
    for rl_dir in $key_system_dirs; do
        ! key_dir_trusted "$rl_dir" || rl_path=${rl_path:+$rl_path:}$rl_dir
    done
    PATH=$rl_path
    export PATH
    [ -n "$PATH" ] || {
        echo "none of $key_system_dirs is a folder only root can change" >&2
        return 1
    }
    for rl_tool in /bin/sh "$@"; do
        release_need "$rl_tool" >/dev/null || return 1
    done
}

# release_need NAME: the path of the program NAME on the locked PATH, when
# it is a program only root can change; otherwise it says so and fails.
release_need() {
    rn_found=$(command -v -- "$1") && key_tool_trusted "$rn_found" || {
        echo "$1 was not found in $key_system_dirs as a program only root can change: install it from your distribution (the release scripts take no program they run by name from PATH but cargo)" >&2
        return 1
    }
    printf '%s\n' "$rn_found"
}

# release_user_tool NAME: the first program NAME on the PATH the release
# started with (SAM_RELEASE_USER_PATH). For cargo alone, which builds with
# the toolchain of your home: the stated limit.
release_user_tool() {
    ru_rest=${SAM_RELEASE_USER_PATH:-}:
    while [ -n "$ru_rest" ]; do
        ru_dir=${ru_rest%%:*}
        ru_rest=${ru_rest#*:}
        case $ru_dir in /*) ;; *) continue ;; esac
        if [ -f "$ru_dir/$1" ] && [ -x "$ru_dir/$1" ]; then
            printf '%s\n' "$ru_dir/$1"
            return 0
        fi
    done
    echo "$1 was not found on your PATH" >&2
    return 1
}

# The programs the release scripts run by name, each a program only root
# can change in the system's folders (release_lock_path), and the scripts
# they run while PATH is locked too (scripts/check-release-build.sh runs
# env; scripts/changes.py is held to the rule below); gh is added by the
# scripts that use it, make, makepkg and appstreamcli are checked where
# they run (release_need), and GnuPG's programs by key_check_tools when a
# key is used. A program missing here would run unchecked from a checked
# folder.
# A test (every_program_the_release_scripts_run_by_name_is_checked_as_a_file)
# holds these six scripts and scripts/changes.py to two exact rules and to
# a list of words and forms, as a check against mistakes in these scripts,
# not a proof. The two rules: no backquote anywhere in these files,
# comments included (one plain search of each file's text, before anything
# else); and the rule named "changes.py may run only git": after each
# subprocess.NAME( in it (spaces before and after the parenthesis allowed)
# the text starts with ["git",, and the file never holds the word
# executable. The test reads the six scripts as shell (commands and
# pipelines, $(...), ${...}, $((...)), unquoted here-documents, trap texts,
# the names handed to key_traps, and awk's and python3's program texts)
# and fails on a name run that is none of the programs checked this way
# (release_tools; gh, which the scripts that use it add; make, makepkg and
# appstreamcli, which release_need checks where they run; GnuPG's
# programs, which key_check_tools checks) nor a function of the scripts,
# on a command word from a variable other than the checked ones, on a file
# a shell reads in or runs, or python3 runs, other than these scripts and
# changes.py, and on these words and forms, for example (the full list
# is in the_release_shell_reader_reads_and_refuses_each_listed_form):
# eval, xargs, a shell's -c or -s, a shell named without a script file,
# awk's or sed's -f; an awk program text holding system, getline or a |
# other than ||; a python3 -c text holding os.system, os.exec, os.spawn,
# os.posix_spawn, os.popen, subprocess, pty, "from os import" or "import os
# as"; an awk or python3 program text holding a $ outside single quotes,
# escaped or not. In changes.py it also refuses the same words but
# subprocess, "from subprocess import", "import subprocess as",
# shell=True, and any other use of the word subprocess than the line
# "import subprocess" and subprocess.NAME( calls. The signing tool's code
# is searched for the programs it looks up by name (gpg and gpgv). A name
# run in a form the test neither reads nor refuses, and what sed's own
# scripts do, are not seen.
# shellcheck disable=SC2034 # used by the scripts that source this file.
release_tools="sh git awk sed grep head tail sort cut tr sha256sum mktemp rm mkdir mv cp cat chmod ls date sleep seq timeout env stat readlink tty python3"

# Finds GnuPG's programs and git, awk and sha256sum in key_system_dirs, as
# files only root can change, and sets GPG, GPG_CONNECT_AGENT, GPGCONF,
# GIT, AWK and SHA256SUM to them; never takes one from PATH. For the start
# of each script, before it builds anything.
key_find_tools() {
    for kt_name in gpg gpg-connect-agent gpgconf git awk sha256sum; do
        kt_found=
        for kt_dir in $key_system_dirs; do
            if key_tool_trusted "$kt_dir/$kt_name"; then
                kt_found=$kt_dir/$kt_name
                break
            fi
        done
        [ -n "$kt_found" ] || {
            echo "$kt_name was not found in $key_system_dirs as a program only root can change; the release scripts never take GnuPG's programs, git, awk or sha256sum from PATH" >&2
            return 1
        }
        # shellcheck disable=SC2034 # GIT and SHA256SUM serve the scripts that source this file.
        case $kt_name in
            gpg) GPG=$kt_found ;;
            gpg-connect-agent) GPG_CONNECT_AGENT=$kt_found ;;
            gpgconf) GPGCONF=$kt_found ;;
            git) GIT=$kt_found ;;
            awk) AWK=$kt_found ;;
            sha256sum) SHA256SUM=$kt_found ;;
        esac
    done
}

# The keygrips of the secret key KEY, one per line: the names under which
# the agent keeps the key's passphrase, one for the main key and one for
# each subkey (the 'grp' records of GnuPG's colon listing). Fails unless
# there is at least one and each is 40 upper-case hexadecimal digits.
key_grips() {
    kg_list=$("$GPG" --batch --with-colons --with-keygrip --list-secret-keys -- "$1" 2>/dev/null) || return 1
    kg_grips=$(printf '%s\n' "$kg_list" | "$AWK" -F: '$1 == "grp" { print $10 }')
    [ -n "$kg_grips" ] || return 1
    for kg in $kg_grips; do
        case $kg in *[!0123456789ABCDEF]*) return 1 ;; esac
        [ "${#kg}" -eq 40 ] || return 1
    done
    printf '%s\n' "$kg_grips"
}

# The agent's own word on the keygrip GRIP: the 7th word of its one KEYINFO
# line for that very keygrip ("-": it holds no passphrase for it; "1": it
# does). Any other answer fails: an error, no such line or more than one, a
# line for another keygrip or with too few words, no closing OK, a failed
# call or no gpg-connect-agent. The agent's answer to CLEAR_PASSPHRASE says
# nothing (it is OK even when nothing was cached), so only this counts.
key_cached_word() {
    kc_answer=$("$GPG_CONNECT_AGENT" "KEYINFO $1" /bye 2>/dev/null) || return 1
    printf '%s\n' "$kc_answer" | "$AWK" -v grip="$1" '
        $1 == "ERR" { bad = 1 }
        $1 == "OK" { ok = 1 }
        $1 == "S" && $2 == "KEYINFO" {
            n++
            if ($3 == grip && NF >= 7) word = $7; else bad = 1
        }
        END { if (bad || !ok || n != 1 || word == "") exit 1; print word }'
}

# Whether the agent says for each keygrip given that it holds no
# passphrase for it.
key_forgotten() {
    for kf in "$@"; do
        [ "$(key_cached_word "$kf")" = - ] || return 1
    done
}

# Makes the agent forget the passphrase of the secret key KEY and checks
# that it did. The agent caches a passphrase it asked for itself in its
# "normal" mode, under the keygrip; CLEAR_PASSPHRASE --mode=normal removes
# exactly that entry, and the agent's KEYINFO answer must then say "-" for
# every keygrip of the key. If it does not, 'gpgconf --reload gpg-agent'
# makes the agent drop every cached passphrase, and the answer must say so
# then. Otherwise this fails, and the caller stops before anything else
# happens. The agent also unlocks a key with a passphrase it holds for
# another key when both keys share it, and says "-" for the key all the
# same (checked with GnuPG 2.4.4): so the release key's passphrase must be
# used for no other key (docs/handbook/care.md).
key_forget() {
    kf_grips=$(key_grips "$1") || {
        echo "GnuPG names no keygrip of the key $1 in the form SAM checks (gpg --with-keygrip --list-secret-keys), so its agent cannot be told to forget the key" >&2
        return 1
    }
    for kf_grip in $kf_grips; do
        "$GPG_CONNECT_AGENT" "CLEAR_PASSPHRASE --mode=normal $kf_grip" /bye >/dev/null 2>&1 || :
    done
    # shellcheck disable=SC2086 # one keygrip per word, checked above.
    key_forgotten $kf_grips && return 0
    "$GPGCONF" --reload gpg-agent >/dev/null 2>&1 || :
    # shellcheck disable=SC2086 # one keygrip per word, checked above.
    key_forgotten $kf_grips && return 0
    echo "GnuPG's agent does not answer that it forgot the passphrase of the key $1 (KEYINFO of each keygrip), also not after gpgconf --reload gpg-agent" >&2
    return 1
}

# For the traps: forgets like key_forget, never fails, and says so when the
# agent does not confirm it. Does nothing without a key (an unsigned test
# release).
key_forget_quiet() {
    [ -n "${1:-}" ] || return 0
    key_forget "$1" 2>/dev/null && return 0
    echo "warning: GnuPG's agent may still hold the release key's passphrase; end the agent to be sure: gpgconf --kill gpg-agent" >&2
    return 0
}

# Whether the release key KEY can be guarded on this computer: the agent's
# tools are installed, GnuPG names the key's keygrips, and the agent lets no
# passphrase prompt keep the passphrase in a password manager. A copy kept
# there ("Save in password manager") answers the agent without asking, and
# the agent's KEYINFO answer cannot see it, so "forgotten" would mean
# nothing; 'no-allow-external-cache' in gpg-agent.conf takes the box away.
# Only the file is read (gpgconf --list-options, which starts no agent and
# changes nothing): a running agent cannot be asked for this setting
# (GnuPG 2.4.4's GETINFO has no such question, checked) and takes it up
# only when it starts or reloads, so the message says to reload it. For the
# checks a script runs before anything else, so the dry run reports what is
# missing. GnuPG's programs by name, as the signing tool runs gpg and gpgv
# (crates/sam-detect/src/signature.rs), must be programs only root can
# change too (release_need, on the locked PATH): a gpg that the group may
# write, first in one of the system's folders, would otherwise run there
# while key_find_tools took the next one.
key_check_tools() {
    key_find_tools || return 1
    for kn_name in gpg gpg-connect-agent gpgconf gpgv; do
        release_need "$kn_name" >/dev/null || return 1
    done
    key_grips "$1" >/dev/null || {
        echo "GnuPG names no keygrip of the key $1 in the form SAM checks (gpg --with-keygrip --list-secret-keys), so its agent cannot be told to forget the key" >&2
        return 1
    }
    kt_cache=$("$GPGCONF" --list-options gpg-agent 2>/dev/null | "$AWK" -F: '$1 == "no-allow-external-cache" { print $10 }')
    [ "$kt_cache" = 1 ] || {
        echo "GnuPG's passphrase prompt may keep the passphrase in a password manager (\"Save in password manager\"), where the release scripts can neither see nor forget it: add the line no-allow-external-cache to ~/.gnupg/gpg-agent.conf, then run gpgconf --reload gpg-agent so the running agent takes it up (only the file can be checked; docs/handbook/care.md)" >&2
        return 1
    }
}

# checked_clone REPO TAG COMMIT DEST: a fresh copy, in the new folder DEST,
# of the commit COMMIT that the tag TAG of the repository REPO points to,
# and nothing else. It goes through git's own transfer (--no-local), which
# names every object by its content, so an object build code planted in
# REPO's .git cannot pass for another; without any git settings, hooks or
# attributes of this computer or of REPO; and only when the copy's commit
# is COMMIT. The release's signing script and its signing tool come from
# such a copy, never from the checkout build code ran in.
checked_clone() {
    cc_head=$(GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_ATTR_NOSYSTEM=1 \
        git -c core.hooksPath=/dev/null -c core.attributesFile=/dev/null \
        clone -q --no-local --depth 1 --branch "$2" -- "file://$1" "$4" \
        && GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 git -C "$4" rev-parse --verify HEAD) || return 1
    [ "$cc_head" = "$3" ] || {
        echo "the copy of the tag $2 holds the commit $cc_head, not the checked release commit $3" >&2
        return 1
    }
}

# release_scripts_copy REPO COMMIT: a copy of the scripts/ folder of the
# commit COMMIT of the repository REPO (read from the commit, never the
# working tree) in a new folder, whose name it prints. The release scripts
# run their later steps from such a copy, taken before any build code runs,
# so build code cannot change what the shell reads next.
release_scripts_copy() {
    rs_dir=$(mktemp -d "${TMPDIR:-/tmp}/sam-scripts.XXXXXX") && mkdir "$rs_dir/scripts" || return 1
    rs_list=$(rc_git -C "$1" ls-tree "$2" scripts/ | awk '$2 == "blob" { print $4 }')
    [ -n "$rs_list" ] || return 1
    for rs in $rs_list; do
        rc_git -C "$1" cat-file blob "$2:$rs" > "$rs_dir/$rs" || return 1
    done
    printf '%s\n' "$rs_dir"
}

# The fingerprint of such a copy: its files' SHA-256 checksums, in order.
release_scripts_sum() {
    (cd "$1/scripts" && sha256sum -- *)
}

# key_traps KEY [AT_EXIT]: the agent forgets KEY whenever the calling
# script ends, and a closed terminal (HUP), Ctrl-C (INT), Ctrl-\ (QUIT) or
# TERM ends it with 129, 130, 131 or 143 after forgetting, so it never goes
# on after them. AT_EXIT names a function of the caller to run at the end
# as well. dash, the sh of Debian and Ubuntu, runs no EXIT trap when an
# untrapped signal ends it, hence the signal traps.
key_traps() {
    key_trap_key=$1
    key_trap_then=${2:-:}
    trap 'key_forget_quiet "$key_trap_key"; $key_trap_then' EXIT
    trap 'key_forget_quiet "$key_trap_key"; exit 129' HUP
    trap 'key_forget_quiet "$key_trap_key"; exit 130' INT
    trap 'key_forget_quiet "$key_trap_key"; exit 131' QUIT
    trap 'key_forget_quiet "$key_trap_key"; exit 143' TERM
}

# GnuPG's prompt in a terminal: a signing tool that pipes gpg's input
# (sam-jail's sign-appimage does) leaves the agent no terminal to ask on
# unless GPG_TTY names it (gpg-agent(1)).
key_prompt_terminal() {
    if [ -t 0 ]; then
        GPG_TTY=$(tty)
        export GPG_TTY
    fi
}

# release_who: git's user name and email as the Fedora spec's changelog line
# names them ("Name <email>"), escaped for the replacement text of sed's s
# command, where \, / and & mean something. Fails, saying why, when
# user.email is not set or either holds a line break, which would end sed's
# command there and start another (GNU sed's 'e' runs a command).
# new-version.sh and release.sh ask it before they change anything.
release_who() {
    rw_who="$(git config user.name) <$(git config user.email)>" || {
        echo "git's user.email is not set (git config user.email)" >&2
        return 1
    }
    case $rw_who in
        *"
"*)
            echo "git's user.name or user.email holds a line break, which the Fedora spec's changelog line cannot hold" >&2
            return 1 ;;
    esac
    printf '%s\n' "$rw_who" | sed -e 's|[\\/&]|\\&|g'
}

# git, reading only commits, with nothing outside the repository's objects
# changing what it shows: no replaced objects, no attributes file of this
# computer, quoted unusual paths, and pathspecs taken literally.
rc_git() {
    git --no-replace-objects --literal-pathspecs -c core.attributesFile=/dev/null -c core.quotePath=true "$@"
}

# rc_diff A B PATH [OPTIONS]: the difference between the commits A and B
# (of PATH alone unless it is empty), without rename detection, external
# diff programs, text conversions or hidden submodules, every file shown as
# text; the options go to git diff. The commits come before '--', so git
# never reads them as paths.
rc_diff() {
    rc_a=$1 rc_b=$2 rc_p=$3
    shift 3
    set -- --no-renames --no-ext-diff --no-textconv --text --no-color \
        --ignore-submodules=none --no-relative --src-prefix=a/ --dst-prefix=b/ \
        "$@" "$rc_a" "$rc_b" --
    if [ -n "$rc_p" ]; then
        rc_git diff "$@" "$rc_p"
    else
        rc_git diff "$@"
    fi
}

# Checks the changed lines of PATH from commit A to B (git diff -U0)
# against RULE. OLD and NEW are the versions; the Fedora spec's rule also
# needs the line of %changelog in B. Fails, naming what breaks the rule.
#   version  one line: version = "OLD" to version = "NEW" (Cargo.toml)
#   lock     only such version line pairs (Cargo.lock)
#   text     any change of text (CHANGELOG.md)
#   metainfo one added line <release version="NEW" date="YYYY-MM-DD"/>
#   fedora   the Version and Release lines, and the three lines release.sh
#            adds right after %changelog
#   pkgver   the pkgver and pkgrel lines (PKGBUILD in the release commit)
#   man      the .TH line, naming its own page, and the version line vOLD
#            to vNEW (data/man/*.1)
#   sums     only the checksum lines of sha256sums=(...) (PKGBUILD in the
#            PKGBUILD commit)
#   srcinfo  lines that differ only in the version, the release number or
#            a checksum (.SRCINFO)
rc_lines() {
    rl_path=$1 rl_rule=$2
    rl_cl=0
    if [ "$rl_rule" = fedora ]; then
        rl_cl=$(rc_git cat-file blob "$rc_r:$rl_path" | awk '$0 == "%changelog" { print NR; exit }')
        [ -n "$rl_cl" ] || { echo "$rl_path: no %changelog line in the release commit" >&2; return 1; }
    fi
    rl_page=${rl_path##*/}
    rl_page=${rl_page%.1}
    rl_diff=$(rc_diff "$3" "$4" "$rl_path" -U0) || { echo "$rl_path: its difference could not be read" >&2; return 1; }
    rl_why=$(printf '%s\n' "$rl_diff" | awk -v rule="$rl_rule" -v old="$rc_old" -v new="$rc_new" -v cl="$rl_cl" -v page="$rl_page" '
        function hex64(s) { return length(s) == 64 && s !~ /[^0123456789abcdef]/ }
        function swap(s,   out, i) {
            out = ""
            while ((i = index(s, old)) > 0) { out = out substr(s, 1, i - 1) new; s = substr(s, i + length(old)) }
            return out s
        }
        function th(s,   w) { split(s, w, " "); return s ~ /^\.TH / && w[2] == page && w[3] == "1" && s !~ /\\/ }
        /^@@ / { split($3, h, ","); pos = substr(h[1], 2) + 0; hunk = 1; next }
        !hunk { next }
        /^-/ { r[++nr] = substr($0, 2); next }
        /^\+/ { a[++na] = substr($0, 2); at[na] = pos++; next }
        { why = "an unexpected line in the difference: " $0 }
        END {
            if (why != "") { print why; exit }
            ov = "version = \"" old "\""; nv = "version = \"" new "\""
            if (rule == "version") {
                if (nr != 1 || na != 1 || r[1] != ov || a[1] != nv) why = "more than its version line changed"
            } else if (rule == "lock") {
                if (nr != na) why = "lines were added or removed"
                for (i = 1; i <= nr; i++) if (r[i] != ov || a[i] != nv) why = "a line other than a version line changed: " a[i]
            } else if (rule == "metainfo") {
                s = a[1]; sub(/^ */, "", s); pre = "<release version=\"" new "\" date=\""
                if (nr != 0 || na != 1 || substr(s, 1, length(pre)) != pre || substr(s, length(pre) + 1) !~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]"\/>$/)
                    why = "more than one <release> line for " new " was added"
            } else if (rule == "fedora") {
                for (i = 1; i <= nr; i++) {
                    if (r[i] ~ /^Version: /) rv++; else if (r[i] ~ /^Release: /) rr++
                    else why = "a line other than Version or Release was removed: " r[i]
                }
                for (i = 1; i <= na; i++) {
                    if (a[i] == "Version:        " new) av++
                    else if (a[i] == "Release:        1%{?dist}") ar++
                    else if (at[i] == cl + 1 && a[i] ~ /^\* / && a[i] !~ /%/ && substr(a[i], length(a[i]) - length(new) - 4) == " - " new "-1") { }
                    else if (at[i] == cl + 2 && a[i] == "- SAM " new ", see CHANGELOG.md.") { }
                    else if (at[i] == cl + 3 && a[i] == "") { }
                    else why = "a line other than the version, the release or the changelog entry was added: " a[i]
                }
                if (rv != av || rr != ar || av > 1 || ar > 1) why = "its Version or Release lines do not pair up"
            } else if (rule == "pkgver") {
                for (i = 1; i <= nr; i++) {
                    if (r[i] ~ /^pkgver=/) rv++; else if (r[i] ~ /^pkgrel=/) rr++
                    else why = "a line other than pkgver or pkgrel was removed: " r[i]
                }
                for (i = 1; i <= na; i++) {
                    if (a[i] == "pkgver=" new) av++; else if (a[i] == "pkgrel=1") ar++
                    else why = "a line other than pkgver or pkgrel was added: " a[i]
                }
                if (rv != av || rr != ar || av > 1 || ar > 1) why = "its pkgver or pkgrel lines do not pair up"
            } else if (rule == "man") {
                if (nr != na) why = "lines were added or removed"
                for (i = 1; i <= nr; i++) {
                    if (r[i] ~ /^\.TH / && th(a[i])) t++
                    else if (r[i] != "v" old || a[i] != "v" new) why = "a line other than its .TH line or its version changed: " a[i]
                }
                if (t > 1) why = "more than one .TH line changed"
            } else if (rule == "sums") {
                if (nr != na || nr == 0) why = "lines were added or removed"
                for (i = 1; i <= nr; i++) {
                    if (r[i] !~ /^sha256sums=\(\047[0123456789abcdef]*\047$/ && r[i] !~ /^ +\047[0123456789abcdef]*\047\)?$/) why = "a line other than a checksum was removed: " r[i]
                    s = a[i]; if (s ~ /^sha256sums=\(\047/) sub(/^sha256sums=\(\047/, "", s); else sub(/^ +\047/, "", s); sub(/\047\)?$/, "", s)
                    if (!hex64(s) || (a[i] !~ /^sha256sums=\(\047/ && a[i] !~ /^ +\047/)) why = "a line other than a checksum was added: " a[i]
                }
            } else if (rule == "srcinfo") {
                if (nr != na) why = "lines were added or removed"
                for (i = 1; i <= nr; i++) {
                    if (r[i] ~ /^\tsha256sums = /) {
                        if (a[i] !~ /^\tsha256sums = / || !hex64(substr(a[i], 15))) why = "a checksum line became something else: " a[i]
                    } else {
                        s = swap(r[i]); if (s ~ /^\tpkgrel = /) s = "\tpkgrel = 1"
                        if (a[i] != s) why = "a line changed beyond the version and the checksums: " a[i]
                    }
                }
            } else if (rule != "text") why = "no rule " rule
            if (why != "") print why
        }') || { echo "$rl_path: its difference could not be checked" >&2; return 1; }
    [ -z "$rl_why" ] || { echo "$rl_path: $rl_why" >&2; return 1; }
}

# release_changes_check BASE TIP: the signed tag vouches only for the
# release's own changes. release.sh runs dependency build code (cargo, the
# test program, make) in the checkout as you; a file that code changed must
# never reach the tagged commit. So the commits from BASE to TIP are read,
# never the working tree: TIP must be the PKGBUILD commit, whose only parent
# is the release commit, whose only parent is BASE, and nothing else.
# Against BASE, the release commit may only change Cargo.toml (its version
# line), Cargo.lock (version lines), CHANGELOG.md, the metainfo file (one
# <release> line added), the Fedora spec (Version, Release and the new
# changelog entry), PKGBUILD (pkgver and pkgrel) and the man pages in
# data/man (their .TH line and version line), each a plain file before and
# after, and delete notes in changes/ (never changes/README.md). The
# PKGBUILD commit may only change the checksum lines of PKGBUILD and the
# version, release and checksum lines of .SRCINFO. No other path, no added
# file, no mode change, no link. Names the first file that breaks a rule and
# fails.
release_changes_check() {
    rc_base=$(rc_git rev-parse -q --verify "$1^{commit}") || { echo "the change check: $1 is not a commit" >&2; return 1; }
    rc_tip=$(rc_git rev-parse -q --verify "$2^{commit}") || { echo "the change check: $2 is not a commit" >&2; return 1; }
    rc_r=$(rc_git rev-parse -q --verify "$rc_tip^1^{commit}") || { echo "the change check: the branch holds no release commit" >&2; return 1; }
    rc_want=$(printf '%s %s\n%s %s' "$rc_tip" "$rc_r" "$rc_r" "$rc_base")
    [ "$(rc_git rev-list --topo-order --parents "$rc_base..$rc_tip")" = "$rc_want" ] || {
        echo "the change check: the branch holds other commits than the release commit on $rc_base and the PKGBUILD commit on it:" >&2
        rc_git rev-list --topo-order --parents "$rc_base..$rc_tip" >&2 || :
        return 1
    }
    rc_old=$(rc_git cat-file blob "$rc_base:Cargo.toml" | sed -n 's/^version = "\(.*\)"/\1/p' | head -n1)
    rc_new=$(rc_git cat-file blob "$rc_r:Cargo.toml" | sed -n 's/^version = "\(.*\)"/\1/p' | head -n1)
    for rc_v in "$rc_old" "$rc_new"; do
        printf '%s\n' "$rc_v" | grep -Eqx '[0-9]+\.[0-9]+\.[0-9]+' || { echo "the change check: Cargo.toml: '$rc_v' is not a version" >&2; return 1; }
    done
    [ "$rc_old" != "$rc_new" ] || { echo "the change check: Cargo.toml: the release commit keeps the version $rc_old" >&2; return 1; }
    rc_commit "$rc_base" "$rc_r" release || return 1
    rc_commit "$rc_r" "$rc_tip" pkgbuild
}

# The paths one commit changes against its parent, each by its rule:
# '--raw' names each path's old and new mode and what happened to it.
rc_commit() {
    rc_from=$1 rc_to=$2 rc_which=$3
    rc_raw=$(rc_diff "$rc_from" "$rc_to" '' --raw --abbrev=40) || { echo "the change check: the commits could not be compared" >&2; return 1; }
    [ -n "$rc_raw" ] || { echo "the change check: the $rc_which commit changes nothing" >&2; return 1; }
    rc_tab=$(printf '\t')
    rc_bad=
    while IFS= read -r rc_line; do
        rc_meta=${rc_line%%"$rc_tab"*}
        rc_path=${rc_line#*"$rc_tab"}
        # shellcheck disable=SC2086 # the five fields of git's raw line.
        set -- $rc_meta
        rc_modes="$1 $2" rc_state=$5
        rc_rule=
        # A case pattern's * also matches /: deeper paths are refused first.
        case "$rc_which:$rc_path" in
            *:*/*/*/* | release:changes/*/*) ;;
            release:Cargo.toml) rc_rule='version' ;;
            release:Cargo.lock) rc_rule='lock' ;;
            release:CHANGELOG.md) rc_rule='text' ;;
            release:data/io.github.gitzekatze.SAM.metainfo.xml) rc_rule='metainfo' ;;
            release:packaging/fedora/sam-jail.spec) rc_rule='fedora' ;;
            release:packaging/arch/PKGBUILD) rc_rule='pkgver' ;;
            release:data/man/*.1) rc_rule='man' ;;
            release:changes/README.md) ;;
            release:changes/*.md) rc_rule='delete' ;;
            pkgbuild:packaging/arch/PKGBUILD) rc_rule='sums' ;;
            pkgbuild:packaging/arch/.SRCINFO) rc_rule='srcinfo' ;;
        esac
        if [ "$rc_rule" = delete ]; then
            [ "$rc_state" = D ] && [ "$rc_modes" = ":100644 000000" ] && continue
            rc_bad="$rc_path: a note in changes/ may only be deleted (it is $rc_state, modes $rc_modes)"
        elif [ -z "$rc_rule" ]; then
            rc_bad="$rc_path: the $rc_which commit may not change it"
        elif [ "$rc_state" != M ] || [ "$rc_modes" != ":100644 100644" ]; then
            rc_bad="$rc_path: it may only change as a plain file (it is $rc_state, modes $rc_modes)"
        else
            rc_lines "$rc_path" "$rc_rule" "$rc_from" "$rc_to" && continue
            rc_bad="$rc_path: see the line above"
        fi
        break
    done <<EOF
$rc_raw
EOF
    [ -z "$rc_bad" ] || { echo "the change check: $rc_bad" >&2; return 1; }
}
