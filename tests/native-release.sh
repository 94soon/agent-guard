#!/bin/sh
# Release selection must reject stale, failed or corrupted workflow evidence.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
case_dir=$(mktemp -d)
trap 'rm -rf "$case_dir"' 0
mkdir -p "$case_dir/bin" "$case_dir/artifacts"
export NATIVE_RELEASE_TEST_DIR="$case_dir"
sha=0123456789012345678901234567890123456789
platforms='Darwin-arm64 Darwin-x86_64 Linux-x86_64 Linux-aarch64 Linux-armv7l Linux-armv6l Linux-i686'
cat > "$case_dir/bin/gh" <<'GH'
#!/bin/sh
case "$1" in
  api) cat "$NATIVE_RELEASE_TEST_DIR/runs.json" ;;
  run)
    name= destination=
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --name) shift; name=$1 ;;
        --dir) shift; destination=$1 ;;
      esac
      shift
    done
    mkdir -p "$destination"
    cp -R "$NATIVE_RELEASE_TEST_DIR/artifacts/$name/." "$destination/"
    ;;
  *) exit 2 ;;
esac
GH
chmod 755 "$case_dir/bin/gh"
export PATH="$case_dir/bin:$PATH"
prepare="$ROOT/scripts/prepare-native-release.sh"
# Every run below is the first run of the recorded API response with the
# named fields replaced.
runs_fixture="$ROOT/tests/fixtures/github-api/actions-runs.json"
write_run() { # $1 head sha, $2 conclusion
  jq --arg sha "$1" --arg conclusion "$2" \
    '{workflow_runs:[.workflow_runs[0] | .id=1 | .head_sha=$sha | .conclusion=$conclusion]}' "$runs_fixture" > "$case_dir/runs.json"
}
write_run "$sha" success
# $1 platform: the artifact of its build job, with a stand-in program.
write_program() {
  dir="$case_dir/artifacts/program-$1"
  name="agent-guard-hook-$1"
  mkdir -p "$dir"
  printf '#!/bin/sh\nexit 3\n' > "$dir/$name"
  (cd "$dir" && shasum -a 256 "$name" > "$name.sha256")
  printf '%s\nstand-in system\n' "$sha" > "$dir/$name.build.txt"
}
reports="$case_dir/artifacts/hook-differential"
mkdir "$reports"
write_reports() {
  for report in native-hook-differential native-hook-policy-pack; do
    printf '{"complete":true,"differences":0,"case_count":3}\n' > "$reports/$report.json"
  done
}
for platform in $platforms; do write_program "$platform"; done
write_reports

sh "$prepare" "$sha" "$case_dir/good"
test "$(find "$case_dir/good" -type f | wc -l | tr -d ' ')" = 15
for platform in $platforms; do
  (cd "$case_dir/good" && shasum -a 256 -c "agent-guard-hook-$platform.sha256" >/dev/null)
  test -x "$case_dir/good/agent-guard-hook-$platform"
  jq -e --arg name "agent-guard-hook-$platform" --arg sum "$(awk '{ print $1 }' "$case_dir/good/agent-guard-hook-$platform.sha256")" \
    '.programs[$name] == $sum and (.programs | length) == 7' "$case_dir/good/native-validation.json" >/dev/null
done
printf 'ok - the programs of one successful run are selected with their checksums\n'
run_row() { jq -c --arg sha "$sha" --argjson id "$1" --arg status "$2" --arg conclusion "$3" \
  '.workflow_runs[0] | .id=$id | .head_sha=$sha | .status=$status | .conclusion=(if $conclusion == "" then null else $conclusion end)' "$runs_fixture"; }
{ run_row 1 completed success; run_row 2 queued ''; } | jq -s '{workflow_runs:.}' > "$case_dir/runs.json"
sh "$prepare" "$sha" "$case_dir/unfinished-newer" > /dev/null
printf 'ok - a newer unfinished run does not hide the earlier successful run\n'
reject() {
  if sh "$prepare" "$sha" "$case_dir/reject-$1" > "$case_dir/out" 2> "$case_dir/err"; then
    echo "release gate accepted $1" >&2; exit 1
  fi
  printf 'ok - release rejects %s\n' "$1"
}
# The workflow has no push trigger: the release verification run at the exact
# merge commit is a dispatch on main, the candidate's is one on its release
# branch. Any other branch or event is not the qualification.
dispatch_run() { # $1 event, $2 branch, $3 conclusion
  jq --arg sha "$sha" --arg event "$1" --arg branch "$2" --arg conclusion "$3" \
    '{workflow_runs:[.workflow_runs[0] | .id=1 | .head_sha=$sha | .event=$event | .head_branch=$branch | .conclusion=$conclusion]}' \
    "$runs_fixture" > "$case_dir/runs.json"
}
dispatch_run workflow_dispatch main success
sh "$prepare" "$sha" "$case_dir/dispatch-main" > /dev/null
dispatch_run workflow_dispatch release/v1.2.3 success
sh "$prepare" "$sha" "$case_dir/dispatch-release" > /dev/null
printf 'ok - a dispatch on main or on a release branch qualifies the source\n'
reject_run() { # $1 event, $2 branch, $3 conclusion, $4 name
  dispatch_run "$1" "$2" "$3"
  reject "$4"
}
reject_run workflow_dispatch feature/x success dispatch-on-another-branch
reject_run workflow_dispatch main failure failed-dispatch-on-main
reject_run pull_request main success pull-request-run
reject_run schedule main success scheduled-run
write_run "$sha" failure
reject failed-workflow
{ run_row 1 completed success; run_row 2 completed failure; } | jq -s '{workflow_runs:.}' > "$case_dir/runs.json"
reject failed-newest-run
write_run 1123456789012345678901234567890123456789 success
reject wrong-workflow-commit
write_run "$sha" success

target="$case_dir/artifacts/program-Linux-x86_64"
name=agent-guard-hook-Linux-x86_64
printf 'wrong\n' > "$target/$name.build.txt"
reject wrong-build-commit
write_program Linux-x86_64
printf 'x' >> "$target/$name"
reject checksum-mismatch
write_program Linux-x86_64
(cd "$target" && cp "$name" other && shasum -a 256 other > "$name.sha256" && rm other)
reject checksum-of-another-name
write_program Linux-x86_64
mv "$target" "$case_dir/aside"
reject missing-program
grep -Fq 'no program for checked source SHA: Linux-x86_64' "$case_dir/err"
mv "$case_dir/aside" "$target"

# A run whose core was not reviewed against the CLI writes no reports.
mv "$reports" "$case_dir/aside"
reject hook-core-not-compared
grep -Fq 'no hook differential' "$case_dir/err"
mv "$case_dir/aside" "$reports"
printf '{"complete":true,"differences":1,"case_count":3}\n' > "$reports/native-hook-differential.json"
reject hook-differential-difference
grep -Fq 'differential did not pass: native-hook-differential.json' "$case_dir/err"
printf '{"complete":false,"differences":0,"case_count":3}\n' > "$reports/native-hook-differential.json"
reject hook-differential-incomplete
printf '{"complete":true,"differences":0,"case_count":0}\n' > "$reports/native-hook-differential.json"
reject hook-differential-without-cases
write_reports
rm "$reports/native-hook-policy-pack.json"
reject missing-policy-pack-report
write_reports
# Control: with every stand-in restored the same artifacts are accepted again,
# so each rejection above came from its one change.
sh "$prepare" "$sha" "$case_dir/good-again"
printf 'ok - restored artifacts are selected again\n'
