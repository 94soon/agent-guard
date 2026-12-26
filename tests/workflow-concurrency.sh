#!/bin/sh
# A workflow_dispatch run (the release gate dispatches CI at the release SHA)
# must never share a cancellable concurrency group; only PR and main-push runs
# may be replaced by a newer run.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
fail() { printf 'not ok - %s\n' "$1"; exit 1; }
checked=0
for wf in "$ROOT"/.github/workflows/*.yml; do
  checked=$((checked + 1))
  name=$(basename "$wf")
  block=$(awk '/^concurrency:/ { on = 1; next } on && /^[^ ]/ { exit } on' "$wf")
  [ -n "$block" ] || continue
  group=$(printf '%s\n' "$block" | sed -n 's/^  group: //p')
  cancel=$(printf '%s\n' "$block" | sed -n 's/^  cancel-in-progress: //p')
  [ -n "$group" ] && [ -n "$cancel" ] || fail "$name: concurrency needs group and cancel-in-progress"
  case "$cancel" in
    false) continue ;;
    true)
      # Safe for this file only: a group of one event and head commit cancels
      # nothing but an earlier measurement of that commit.
      case "$name $group" in 'pr-ci-time.yml '*workflow_run.event*workflow_run.head_sha*) continue ;; esac
      fail "$name: cancel-in-progress is unconditional" ;;
  esac
  # Every event the cancel expression names must be a replaceable one.
  events=$(printf '%s\n' "$cancel" | grep -o "github[.]event_name == '[a-z_]*'" | sed "s/.*== '//; s/'//")
  [ -n "$events" ] || fail "$name: cancel-in-progress expression names no event"
  if printf '%s\n' "$events" | grep -Evxq 'pull_request|push'; then
    fail "$name: cancel-in-progress covers a non-PR, non-push event"
  fi
  # A manual run keeps a unique group.
  if grep -q '^  workflow_dispatch:' "$wf"; then
    case "$group" in *github.run_id*) ;; *) fail "$name: group lacks the github.run_id fallback for manual runs" ;; esac
  fi
  case "$group" in
    *github.ref*)
      case "$group" in *"github.event_name == 'push' && github.ref"*) ;; *) fail "$name: github.ref in group is not guarded by the push event" ;; esac
      case "$group" in *github.event_name*) ;; *) fail "$name: group must include the event name" ;; esac ;;
  esac
done
[ "$checked" -ge 10 ] || fail "only $checked workflows checked"

# CI runs its macOS legs on main only for a release merge, and a push of any
# kind must replace superseded pushes.
wf="$ROOT/.github/workflows/ci.yml"
grep -Fq "github.event_name == 'push' && github.ref" "$wf" || fail "ci.yml: main push runs are not grouped by ref"
grep -Fq 'cancel-in-progress: ${{ github.event_name == '"'pull_request'"' || github.event_name == '"'push'"' }}' "$wf" || fail "ci.yml: main push runs do not cancel superseded runs"
# Native platforms never runs on a push, and only a newer run of the same pull
# request supersedes one: scheduled and dispatched runs have their own groups.
native="$ROOT/.github/workflows/native-platforms.yml"
has_push() { awk '/^on:$/ { on = 1; next } on && /^[a-z]/ { exit } on' "$1" | grep -q '^  push:'; }
if has_push "$native"; then fail 'native-platforms.yml: a push can start a native build'; fi
grep -Fxq '  cancel-in-progress: ${{ github.event_name == '"'pull_request'"' }}' "$native" \
  || fail 'native-platforms.yml: only pull request runs are superseded'
# Must fail: the same check on a copy with a push trigger.
mutant=$(mktemp)
awk '{ print } /^on:$/ { print "  push:" }' "$native" > "$mutant"
has_push "$mutant" || fail 'control: a push trigger is not seen'
rm -f "$mutant"
printf 'ok - dispatch runs never share a cancellable group (%s workflows)\n' "$checked"

# Main pushes of the mutation check share one group and never cancel a running
# run; schedule and dispatch keep a group per run. The whole block is compared:
# a key such as `queue: max` would keep every waiting run.
mutation_block="  group: \${{ github.workflow }}-\${{ github.event.pull_request.number || (github.event_name == 'push' && github.ref) || github.run_id }}
  cancel-in-progress: \${{ github.event_name == 'pull_request' }}"
mutation_queues() {
  [ "$(awk '/^concurrency:/ { on = 1; next } on && /^(#|$)/ { next } on && /^[^ ]/ { exit } on' "$1")" = "$mutation_block" ]
}
mutation="$ROOT/.github/workflows/mutation-check.yml"
mutation_queues "$mutation" || fail 'mutation-check.yml: main pushes queue, other events keep their own group'
# Must fail: a per-run push group, a cancelled push run, an unguarded ref, a
# queue that keeps every waiting run.
mutant=$(mktemp)
for change in "s/(github.event_name == 'push' && github.ref) || //" \
  "s/cancel-in-progress: .*/cancel-in-progress: \${{ github.event_name == 'pull_request' || github.event_name == 'push' }}/" \
  "s/(github.event_name == 'push' \&\& github.ref)/github.ref/" \
  's/^  cancel-in-progress: .*/&\
  queue: max/'; do
  sed "$change" "$mutation" > "$mutant"
  if mutation_queues "$mutant"; then fail "control: not seen: $change"; fi
done
rm -f "$mutant"
printf 'ok - main mutation runs queue in one group\n'

# The runners are shared with other repositories: the long matrices of a
# release verification hold at most these many runners at a time.
job_block() { awk -v job="  $2:" '$0 == job { on = 1; next } on && /^  [a-z][a-z0-9-]*:$/ { exit } on' "$ROOT/.github/workflows/$1"; }
job_block mutation-check.yml mutation-check | grep -Fxq '      max-parallel: 6' || fail 'mutation groups run six at a time'
job_block ci.yml test-shard-macos | grep -Fxq '      max-parallel: 4' || fail 'macOS legs run four at a time'
job_block ci.yml test-shard | grep -Fxq '        os: [ubuntu-latest]' || fail 'the uncapped shard job is Linux only'
# Native platform artifacts runs its macOS jobs one after another, except the
# three hook core parts: the hook core build waits for the platform and
# installation matrices, and still runs when they were skipped on a reused
# release tree; the parts wait for the build.
hook=$(job_block native-platforms.yml hook-core-build)
printf '%s\n' "$hook" | grep -Fxq '    needs: [scope, platform, installation]' \
  && printf '%s\n' "$hook" | grep -Fxq '    if: ${{ !cancelled() && needs.scope.outputs.run == '"'true'"' }}' \
  || fail 'the native hook core waits for the other macOS jobs and is never skipped by them'
parts=$(job_block native-platforms.yml hook-core-part)
printf '%s\n' "$parts" | grep -Fxq '    needs: [scope, hook-core-build]' \
  && printf '%s\n' "$parts" | grep -Fxq '        part: [1, 2, 3]' \
  || fail 'only the three hook core parts run beside each other'
printf 'ok - long matrices hold a bounded share of the shared runners\n'
