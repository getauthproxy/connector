#!/usr/bin/env bash
# Usage: ci-require-macos-installer.sh <tag or commit>
# Exits 0 once CI's macOS installer check has passed on that commit, waiting for a CI run still under way.
# Skipped or cancelled is not passed: GitHub cancels a job that got no macOS machine in time, and skips what needs it.
# Needs `gh` with a token that reads Actions, and GITHUB_REPOSITORY.
set -euo pipefail

job='installer (macos-15)'
minutes="${WAIT_MINUTES:-60}"
repo="${GITHUB_REPOSITORY:?}"
ref="$1"
sha=''
for _ in 1 2 3; do
  if sha="$(gh api "repos/$repo/commits/$ref" --jq .sha)"; then break; fi
  sha=''
  sleep 10
done
[ -n "$sha" ] || { echo "::error::Can't find the commit of $ref."; exit 1; }

refuse() {
  echo "::error title=Not published::\"$job\" has not passed on $sha ($1). Nothing was published. Run the CI workflow on $ref (https://github.com/$repo/actions/workflows/ci.yml, Run workflow; last run: ${url:-none}) until that job passes, then this run's failed jobs, within 7 days."
  exit 1
}

for ((i = 0; ; i++)); do
  # A failed call is not an answer: ask again until the time is up.
  if runs="$(gh api "repos/$repo/actions/workflows/ci.yml/runs?head_sha=$sha&per_page=50" \
    --jq '.workflow_runs[] | select(.event != "pull_request") | [.id, .status, .html_url] | @tsv')"; then
    seen=0 open=0 state='no CI run yet'
    while IFS=$'\t' read -r id status link; do
      [ -n "$id" ] || continue
      seen=1 url="$link"
      [ "$status" = completed ] || open=1
      # Every attempt counts: it has to pass once.
      if ! results="$(gh api --paginate "repos/$repo/actions/runs/$id/jobs?filter=all&per_page=100" \
        --jq ".jobs[] | select(.name == \"$job\") | .conclusion // .status")"; then
        open=1
        continue
      fi
      if grep -qx success <<<"$results"; then
        echo "\"$job\" passed on $sha: $link"
        exit 0
      fi
      state="${results:-not started}"
      state="${state//$'\n'/, }"
    done <<<"$runs"
    if [ "$seen" = 1 ] && [ "$open" = 0 ]; then refuse "$state"; fi
  else
    state='GitHub did not answer'
  fi
  [ "$i" -lt "$minutes" ] || refuse "$state, after $minutes minutes"
  echo "Waiting for \"$job\" on $sha: $state"
  sleep 60
done
