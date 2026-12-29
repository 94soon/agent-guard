#!/bin/sh
# Exercise the real packaged runner through a synthetic Docker build failure.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
case_dir=$(mktemp -d)
trap 'rm -rf "$case_dir"' 0
mkdir -p "$case_dir/bin"
for tool in git tar sha256sum; do
  printf '#!/bin/sh\nexit 0\n' > "$case_dir/bin/$tool"
done
cp "$ROOT/tests/helpers/fake-curl" "$case_dir/bin/curl"
mkdir "$case_dir/rules"
printf 'match *-o *\n' > "$case_dir/rules/download.rule"
export FAKE_RESPONSES="$case_dir/rules"
cat > "$case_dir/bin/docker" <<'MOCK'
#!/bin/sh
printf '%s\n' "$PERFORMANCE_FIXTURE_ERROR" >&2
exit 42
MOCK
chmod 755 "$case_dir/bin/"*
for cause in 'package mirror unavailable' 'Dockerfile COPY missing source'; do
  export PERFORMANCE_FIXTURE_ERROR="$cause"
  out="$case_dir/$(printf '%s' "$cause" | tr ' ' '-')"
  status=0
  PATH="$case_dir/bin:$PATH" sh "$ROOT/bench/native/run-packaged.sh" /synthetic/scanner synthetic-base "$out" \
    > "$case_dir/stdout" 2> "$case_dir/stderr" || status=$?
  [ "$status" -eq 42 ] || { echo 'build error exit status was lost' >&2; exit 1; }
  grep -Fxq "$cause" "$case_dir/stderr" || { echo 'Docker build stderr was buried' >&2; exit 1; }
done
printf 'ok - distinct Docker build failures preserve stderr and exit status\n'
