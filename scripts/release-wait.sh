#!/bin/sh
# The waits of scripts/new-version.sh, each with a deadline: nothing there
# waits forever. When GitHub keeps failing to answer, or a run hangs, the
# release stops with the address to look at instead.
#
#   . scripts/release-wait.sh   (new-version.sh defines die() first)
#
# SAM_RELEASE_WAIT_SECONDS: the longest any one wait may take (default 120
# minutes; the release build takes about 45). Every gh call names SAM's
# repository with its host (--repo github.com/gitzekatze/SAM), so neither
# the checkout's remotes nor gh's default host choose it.

wait_limit=${SAM_RELEASE_WAIT_SECONDS:-7200}

# Waits for a GitHub Actions run and shows that it is still going: a
# spinner with the minutes and the jobs done, updated in place (a line every
# 5 minutes when the output is not a terminal). Returns 0 when the run
# succeeded, 1 when it failed, 2 when it did not finish within the limit.
wait_for_run() {
    run=$1 what=$2
    start=$(date +%s) i=0 info="starting"
    while :; do
        state=$(gh run view "$run" --repo github.com/gitzekatze/SAM --json status,conclusion,jobs \
            --jq '[.status, (if (.conclusion // "") == "" then "-" else .conclusion end), ([.jobs[]|select(.status=="completed")]|length), (.jobs|length)] | map(tostring) | join(" ")' 2>/dev/null || echo "unknown")
        # shellcheck disable=SC2086 # the state is split into its words on purpose.
        set -- $state
        status=${1:-unknown} conclusion=${2:-} done_jobs=${3:-0} all_jobs=${4:-0}
        if [ "$status" = completed ]; then
            [ -t 1 ] && printf '\r\033[K'
            mins=$(( ($(date +%s) - start) / 60 ))
            if [ "$conclusion" = success ]; then
                echo "✓ $what: finished after $mins min."
                return 0
            fi
            echo "✗ $what: $conclusion after $mins min."
            return 1
        fi
        [ "$all_jobs" -gt 0 ] && info="$done_jobs of $all_jobs jobs done" || info="starting"
        # Show the spinner for 30 seconds, then ask GitHub again.
        for _ in $(seq 30); do
            elapsed=$(( $(date +%s) - start ))
            mins=$(( elapsed / 60 ))
            if [ "$elapsed" -ge "$wait_limit" ]; then
                [ -t 1 ] && printf '\r\033[K'
                echo "✗ $what: not finished after $mins min."
                return 2
            fi
            if [ -t 1 ]; then
                i=$(( (i + 1) % 10 ))
                case $i in 0) f=⠋ ;; 1) f=⠙ ;; 2) f=⠹ ;; 3) f=⠸ ;; 4) f=⠼ ;; 5) f=⠴ ;; 6) f=⠦ ;; 7) f=⠧ ;; 8) f=⠇ ;; *) f=⠏ ;; esac
                printf '\r\033[K%s %s: %s min, %s' "$f" "$what" "$mins" "$info"
            elif [ $(( elapsed % 300 )) -lt 1 ]; then
                echo "  still running: $mins min, $info"
            fi
            sleep 1
        done
    done
}

# The release build of a tag: stops the release unless it succeeded within
# the limit, with the run's address.
wait_for_release_build() {
    run=$1
    st=0
    wait_for_run "$run" "GitHub is building and testing" || st=$?
    [ "$st" -eq 0 ] && return 0
    url=$(gh run view "$run" --repo github.com/gitzekatze/SAM --json url --jq .url 2>/dev/null) || url="run $run in the Actions tab"
    [ "$st" -eq 2 ] && die "GitHub's release build did not finish within $(( wait_limit / 60 )) minutes: nothing was published. Look at $url and tell Claude"
    die "GitHub's release build failed: nothing was published. Look at $url and tell Claude"
}

# The pull request's checks: stops the release unless they passed within
# the limit, with the pull request's address.
wait_for_checks() {
    branch=$1 new=$2
    st=0
    timeout "$wait_limit" gh pr checks "$branch" --repo github.com/gitzekatze/SAM --watch --fail-fast --interval 60 >/dev/null 2>&1 || st=$?
    [ "$st" -eq 0 ] && return 0
    url=$(gh pr view "$branch" --repo github.com/gitzekatze/SAM --json url --jq .url 2>/dev/null) || url="the pull request 'Release $new'"
    [ "$st" -eq 124 ] && die "the checks of the pull request 'Release $new' did not finish within $(( wait_limit / 60 )) minutes ($url); the draft release is ready but main does not have the release yet. Tell Claude"
    die "the checks of the pull request 'Release $new' failed ($url); the draft release is ready but main does not have the release yet. Tell Claude"
}
