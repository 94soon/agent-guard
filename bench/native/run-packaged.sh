#!/bin/sh
# run-packaged.sh OUT: compare this checkout, with the program built into its
# libexec, with the public v3.7.0 release and the gitleaks it needs, under
# enforced cgroup limits. OUT is a new absolute directory for the evidence.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd -P)
cd "$ROOT"
out=${1:?new absolute results directory required}
case "$out" in /*) ;; *) exit 2 ;; esac
[ ! -e "$out" ] || { echo 'refusing to overwrite measurement evidence' >&2; exit 2; }
mkdir -p "$out"
case_dir=$(mktemp -d)
trap 'rm -rf "$case_dir"' 0
# fetch NAME SHA256 URL: download and unpack one archive into $case_dir/NAME.
fetch() {
  mkdir "$case_dir/$1"
  curl -fsSL "$3" -o "$case_dir/$1.tar.gz"
  printf '%s  %s\n' "$2" "$case_dir/$1.tar.gz" | sha256sum -c - >> "$out/checksums.txt"
  tar -xzf "$case_dir/$1.tar.gz" -C "$case_dir/$1"
  chmod -R a+rX "$case_dir/$1"
}
fetch public d6ff2d398643f789d0259c782f7760504836f4495471dba613e3abc46dc2bf3d \
  https://github.com/94soon/agent-guard/releases/download/v3.7.0/agent-guard-3.7.0.tar.gz
fetch scanner 551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb \
  https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz
image=agent-guard-packaged-qualification
docker build --secret id=proxy_ca,src=/etc/ssl/certs/ca-certificates.crt \
  -f bench/native/Dockerfile -t "$image" . > "$out/build.log" 2>&1 || {
    status=$?
    cat "$out/build.log" >&2
    exit "$status"
  }
docker image inspect "$image" --format '{{.Id}}' > "$out/image-id.txt"
docker info --format '{{json .}}' > "$out/docker-info.json"
run() {
  docker run --rm --init --network=none --cpus=2 --memory=1g --memory-swap=1g \
    -v "$ROOT:/repo:ro" -v "$case_dir/public:/public:ro" -v "$case_dir/scanner:/scanner:ro" \
    "$image" "$@"
}
limits=$(run sh -c 'cat /sys/fs/cgroup/cpu.max /sys/fs/cgroup/memory.max /sys/fs/cgroup/memory.swap.max')
[ "$(docker info --format '{{.CgroupDriver}}')" != none ] \
  && [ "$limits" = "200000 100000
1073741824
0" ] || { echo 'required 2 CPU / 1 GiB / no-swap cgroup limits are not enforced' >&2; exit 2; }
printf '%s\n' "$limits" > "$out/enforced-limits.txt"
run sh -c 'uname -a; jq --version; /scanner/gitleaks version; sha256sum plugins/agent-guard/bin/agent-guard plugins/agent-guard/libexec/agent-guard-hook-Linux-x86_64 /scanner/gitleaks; dpkg-query -W dash gawk libc6; date -u' > "$out/environment.txt"
run cat /proc/cpuinfo > "$out/cpuinfo.txt"
# measure RUNS CASE...: the release against this checkout.
measure() {
  runs=$1
  shift
  for name do
    set -- "$@" --case "$name"
    shift
  done
  run agent-guard-devtools masking-latency --baseline /public/bin/agent-guard --scanner /scanner/gitleaks \
    --binary /repo/plugins/agent-guard/bin/agent-guard --runs "$runs" "$@"
}
# small-clean and dense-controls are PostToolUse output: a common small one and
# a large one (40,000 "a" + U+001F pairs, about 280 KB as JSON input).
public_cases='exec-clean exec-multiline exec-long-quoted-secret pre-unknown-tool small-clean dense-controls'
public_names=$(printf '%s\n' $public_cases | jq -R . | jq -sc .)
report="$out/cli-public-default.json"
# shellcheck disable=SC2086 # one word for each case
measure 9 $public_cases > "$report" 2> "$out/cli-public-default.log" || exit 2
gate() {
  jq -e --argjson names "$public_names" --argjson complete_only "$1" -f bench/native/public-default-gate.jq "$report"
}
# Only a complete, verified measurement may become a threshold warning.
gate true > /dev/null || exit 2
verdict=passed
if ! gate false > "$out/public-default-gate.txt"; then
  # Predeclared confirmation (see bench/native/confirm.jq): a screened regression
  # stands only if 21 fresh pairs repeat it.
  screened=$(jq -n --argjson screened '[]' -f bench/native/confirm.jq "$report" < /dev/null \
    | jq -c '[.confirmed[] | {host, name}]')
  # shellcheck disable=SC2046 # one word for each case
  measure 21 $(printf '%s' "$screened" | jq -r '.[].name') \
    > "$out/public-default-confirm.json" 2> "$out/public-default-confirm.log"
  jq -n --argjson screened "$screened" -f bench/native/confirm.jq \
    "$out/public-default-confirm.json" < /dev/null > "$out/public-default-confirmation.json"
  jq -e '.complete' "$out/public-default-confirmation.json" > /dev/null || exit 2
  jq -e '.passed' "$out/public-default-confirmation.json" > /dev/null || verdict=threshold_exceeded
fi
printf '%s\n' "$verdict" > "$out/verdict.txt"
[ "$verdict" = passed ]
