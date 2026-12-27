#!/bin/sh
# Repository rules that are checked instead of written down: translations
# match their reviewed source, documents stay in their language and place,
# links resolve, the old repository path stays retired, and the prompts the
# plugin ships quote messages the code still prints. Each rule is then broken
# once in a throwaway copy of the tree, and the run fails unless that break is
# reported, so a check that stopped matching cannot pass quietly.
set -u
export LC_ALL=C

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)

# Bases with a .ko.md and a .ja.md translation. A new translation is added here.
TRANSLATED='README docs/installation docs/verification'

# Split so that this file is not itself a hit of the old-path check.
OLD_REPO_PATH=$(printf '%s/%s' JeongJaeSoon agent-guard)

# prompt file | code file or directory | message the prompt tells an agent to
# expect. The message must stay in both, so a renamed message fails here
# instead of leaving the prompt describing output that no longer exists.
PROMPT_MESSAGES='plugins/agent-guard/skills/setup-agent-guard/SKILL.md|plugins/agent-guard/bin|host hook protection: unverified
plugins/agent-guard/skills/setup-agent-guard/SKILL.md|plugins/agent-guard/bin|gitleaks version isolation requires setsid or perl
plugins/agent-guard/skills/setup-agent-guard/SKILL.md|plugins/agent-guard/bin|install a gitleaks process-isolation helper:
plugins/agent-guard/skills/setup-agent-guard/SKILL.md|plugins/agent-guard/bin|agent-guard live probe
plugins/agent-guard/commands/verify.md|plugins/agent-guard/bin|scan-working-tree
plugins/agent-guard/commands/verify.md|plugins/agent-guard/bin|required command not found
plugins/agent-guard/commands/verify.md|plugins/agent-guard/bin|gitleaks config not found
plugins/agent-guard/commands/verify.md|plugins/agent-guard/bin|working tree added lines
plugins/agent-guard/commands/verify.md|plugins/agent-guard/bin|untracked files
plugins/agent-guard/commands/checksum.md|plugins/agent-guard/scripts/gitleaks-checksum.sh|failed to fetch
plugins/agent-guard/commands/checksum.md|plugins/agent-guard/scripts/gitleaks-checksum.sh|missing one or more required entries
plugins/agent-guard/commands/checksum.md|plugins/agent-guard/scripts/gitleaks-checksum.sh|curl is required
plugins/agent-guard/commands/checksum.md|plugins/agent-guard/scripts/gitleaks-checksum.sh|expected [VERSION] as digits.digits.digits'

CASE=$(mktemp -d "${TMPDIR:-/tmp}/ag-repo-rules.XXXXXX") || exit 1
[ -n "$CASE" ] || exit 1
trap 'rm -rf "$CASE"' EXIT INT TERM

code_blocks() {
  awk '/^[[:space:]]*```/ { inside = !inside; print; next } inside { print }' "$1"
}

check_translations() {
  d=$1 bad=0
  for base in $TRANSLATED; do
    name=${base##*/}
    blob=$(cd "$d" && git hash-object -- "$base.md") || { echo "translation: cannot hash $base.md"; bad=1; continue; }
    grep -Fxq "English · [한국어]($name.ko.md) · [日本語]($name.ja.md)" "$d/$base.md" \
      || { echo "language-nav: $base.md"; bad=1; }
    code_blocks "$d/$base.md" >"$CASE/source-blocks"
    for lang in ko ja; do
      t=$base.$lang.md
      [ -f "$d/$t" ] || { echo "translation: $t is missing"; bad=1; continue; }
      [ "$(sed -n 1p "$d/$t")" = "<!-- translated-from: $base.md; source-blob: $blob -->" ] \
        || { echo "translation: $t does not name the current $base.md (review it, then set source-blob to: git hash-object $base.md)"; bad=1; }
      case $lang in
        ko) nav="[English]($name.md) · 한국어 · [日本語]($name.ja.md)" ;;
        ja) nav="[English]($name.md) · [한국어]($name.ko.md) · 日本語" ;;
      esac
      grep -Fxq "$nav" "$d/$t" || { echo "language-nav: $t"; bad=1; }
      code_blocks "$d/$t" >"$CASE/translated-blocks"
      cmp -s "$CASE/source-blocks" "$CASE/translated-blocks" \
        || { echo "code-block: $t differs from $base.md"; bad=1; }
    done
  done
  for t in $(git -C "$d" ls-files '*.ko.md' '*.ja.md'); do
    base=${t%.*.md}
    case " $TRANSLATED " in *" $base "*) ;; *) echo "translation: $t is not in TRANSLATED of tests/repo-rules.sh"; bad=1 ;; esac
  done
  return "$bad"
}

check_english() {
  d=$1 bad=0
  for f in README.md $(git -C "$d" ls-files 'docs/*.md'); do
    case $f in *.ko.md|*.ja.md) continue ;; esac
    hits=$(perl -CSD -ne 'print "$.\n" if /[\x{AC00}-\x{D7A3}\x{3040}-\x{30FF}\x{4E00}-\x{9FFF}]/ && !/\]\([^)]*\.(ko|ja)\.md(#[^)]*)?\)/' "$d/$f") \
      || { echo "english-only: cannot read $f"; bad=1; continue; }
    [ -z "$hits" ] || { echo "english-only: $f line $(printf '%s' "$hits" | tr '\n' ' ')"; bad=1; }
  done
  return "$bad"
}

anchors_of() {
  awk '
    /^[[:space:]]*```/ { fence = !fence; next }
    fence { next }
    /^#+[[:space:]]/ {
      h = $0; sub(/^#+[[:space:]]+/, "", h); h = tolower(h)
      out = ""
      n = split(h, ch, "")
      for (i = 1; i <= n; i++) {
        c = ch[i]
        if (c ~ /[a-z0-9_-]/ || c > "\177") out = out c
        else if (c == " ") out = out "-"
      }
      if (seen[out]++) print out "-" (seen[out] - 1); else print out
    }
    { line = $0; while (match(line, /id="[^"]+"/)) { print substr(line, RSTART + 4, RLENGTH - 5); line = substr(line, RSTART + RLENGTH) } }
  ' "$1"
}

check_links() {
  d=$1 bad=0
  for f in $(git -C "$d" ls-files '*.md'); do
    [ "$f" != CHANGELOG.md ] || continue
    dir=$(dirname -- "$f")
    grep -oE '\]\([^)[:space:]]+\)' "$d/$f" | sed -E 's/^\]\(//; s/\)$//' >"$CASE/links" || :
    while IFS= read -r link; do
      case $link in http://*|https://*|mailto:*) continue ;; esac
      path=${link%%#*}
      if [ -z "$path" ]; then target=$f; else target=$dir/$path; fi
      [ -e "$d/$target" ] || { echo "link: $f -> $link"; bad=1; continue; }
      case $link in *'#'*) ;; *) continue ;; esac
      case $target in *.md) ;; *) continue ;; esac
      anchors_of "$d/$target" | grep -Fxq -- "${link#*#}" || { echo "anchor: $f -> $link"; bad=1; }
    done <"$CASE/links"
  done
  return "$bad"
}

check_doc_layout() {
  d=$1 bad=0
  for f in $(git -C "$d" ls-files '*.md'); do
    case $f in
      AGENTS.md|CHANGELOG.md|CONTRIBUTING.md|PRIVACY.md|SECURITY.md|SUPPORT.md|THIRD_PARTY_NOTICES.md) ;;
      README.md|README.ko.md|README.ja.md) ;;
      docs/README.md|docs/configuration.md|docs/gitleaks-helper.md|docs/integrations.md|docs/operations.md|docs/release.md) ;;
      docs/installation.md|docs/installation.ko.md|docs/installation.ja.md) ;;
      docs/verification.md|docs/verification.ko.md|docs/verification.ja.md) ;;
      plugins/agent-guard/PRIVACY.md|plugins/agent-guard/README.md|plugins/agent-guard/SECURITY.md) ;;
      plugins/agent-guard/SUPPORT.md|plugins/agent-guard/THIRD_PARTY_NOTICES.md) ;;
      plugins/agent-guard/skills/*/SKILL.md|plugins/agent-guard/codex-skills/*/SKILL.md|plugins/agent-guard/commands/*.md) ;;
      *) echo "doc-layout: $f (update an existing guide, or allow a new one in check_doc_layout of tests/repo-rules.sh; reports and plan notes go to bench/local/, a release asset or a CI artifact)"; bad=1 ;;
    esac
  done
  for f in $(git -C "$d" ls-files bench/local bench/results); do
    echo "doc-layout: $f (measurement output is not committed)"; bad=1
  done
  return "$bad"
}

check_old_repo_path() {
  d=$1 bad=0
  for f in $(git -C "$d" grep -lF -- "$OLD_REPO_PATH"); do
    case $f in
      CHANGELOG.md|tests/fixtures/handback-bot-mail.json) ;;
      plugins/agent-guard/bin/agent-guard)
        git -C "$d" grep -hF -- "$OLD_REPO_PATH" "$f" | grep -vq '^AG_LEGACY_REPO=' \
          && { echo "old-repo-path: $f outside the AG_LEGACY_REPO line"; bad=1 ;}
        ;;
      *) echo "old-repo-path: $f"; bad=1 ;;
    esac
  done
  return "$bad"
}

config_table() {
  awk -v h="$2" '$0 == h { on = 1; next } on && /^#/ { exit } on && /^\| `/ { split($0, c, "`"); print c[2] }' "$1/docs/configuration.md"
}

check_compat_switches() {
  d=$1 bad=0
  switches=$(config_table "$d" '### Compatibility and hardening switches')
  [ -n "$switches" ] || { echo 'compat-switch: no switch table found in docs/configuration.md'; return 1; }
  config_table "$d" '### Unrecognized values' >"$CASE/unrecognized"
  for switch in $switches; do
    grep -Fxq -- "$switch" "$CASE/unrecognized" || { echo "compat-switch: $switch has no Unrecognized values row"; bad=1; }
  done
  return "$bad"
}

check_levels() {
  d=$1 bad=0
  [ -s "$d/tests/levels.tsv" ] || { echo 'levels: tests/levels.tsv is missing'; return 1; }
  sed 1d "$d/tests/levels.tsv" | cut -f1 | sort -u >"$CASE/listed"
  for f in "$d"/tests/*.sh; do
    name=${f##*/}
    [ "$name" = run.sh ] || grep -Fxq -- "$name" "$CASE/listed" \
      || { echo "levels: tests/$name has no line in tests/levels.tsv"; bad=1; }
  done
  while IFS= read -r name; do
    [ -f "$d/tests/$name" ] || { echo "levels: $name has no file in tests/"; bad=1; }
  done <"$CASE/listed"
  problems=$(awk -F'\t' '
    NR == 1 { next }
    seen[$1]++ { print "levels: " $1 " has more than one line"; next }
    $2 !~ /^(unit|integration|e2e|meta)$/ { print "levels: " $1 " has unknown level " $2 }
    $3 !~ /^[0-9]+$/ { print "levels: " $1 " has budget " $3 " that is not a whole number of seconds" }
  ' "$d/tests/levels.tsv")
  [ -z "$problems" ] || { printf '%s\n' "$problems"; bad=1; }
  return "$bad"
}

# The Bash check's shell code is what the Rust core ports, and the golden
# tables of tests/fixtures/bash-fn are made from it; SOURCES holds the
# checksums they were made from. A change to that code carries the tables
# (macOS: sh tests/bash-fn-golden.sh --update, then bash-parity.yml compares
# them with the shell code), and the Rust port where one exists.
check_bash_parity() {
  d=$1
  sh "$d/tests/helpers/bash-parity-sources.sh" "$d" >"$CASE/parity" 2>&1 || { echo 'bash-parity: cannot list the Bash check sources'; cat "$CASE/parity"; return 1; }
  cmp -s "$CASE/parity" "$d/tests/fixtures/bash-fn/SOURCES" \
    || { echo 'bash-parity: the Bash check shell code changed since tests/fixtures/bash-fn was made; on macOS run sh tests/bash-fn-golden.sh --update and commit the tables'; return 1; }
}

# release.sh excuses a failure in these steps when a runner was missing, so a
# person reads a new, renamed or changed one, and any other step that takes the
# name of one.
STEP_TEXTS=tests/fixtures/collecting-steps.txt
check_collecting_steps() {
  d=$1 bad=0
  (cd "$d" && awk -f scripts/collecting-steps.awk .github/workflows/*.yml) | sort >"$CASE/steps"
  sed -n 's/^   - //p' "$d/docs/release.md" | diff - "$CASE/steps" >"$CASE/steps-diff" || {
    echo 'collecting-steps: docs/release.md (<) and the workflows (>) name different steps'
    cat "$CASE/steps-diff"
    bad=1
  }
  (cd "$d" && awk -v bodies=1 -f scripts/collecting-steps.awk .github/workflows/*.yml) | diff "$d/$STEP_TEXTS" - >"$CASE/steps-diff" || {
    echo "collecting-steps: the steps read before (<) and those of the workflows now (>) differ. If each can fail only because of another job's result, run: awk -v bodies=1 -f scripts/collecting-steps.awk .github/workflows/*.yml >$STEP_TEXTS"
    cat "$CASE/steps-diff"
    bad=1
  }
  return "$bad"
}

check_prompt_messages() {
  d=$1 bad=0
  printf '%s\n' "$PROMPT_MESSAGES" >"$CASE/messages"
  while IFS='|' read -r prompt code message; do
    grep -Fq -- "$message" "$d/$prompt" || { echo "prompt-message: $prompt no longer quotes: $message"; bad=1; }
    grep -rFq -- "$message" "$d/$code" || { echo "prompt-message: $code no longer has: $message"; bad=1; }
  done <"$CASE/messages"
  return "$bad"
}

# The release PR writes the exact version of the GitHub Action guidance and the
# CLI's VERSION together (scripts/bump-release-version.sh).
check_action_version() {
  d=$1 bad=0
  want=@v$(sed -n 's/^VERSION=//p' "$d/plugins/agent-guard/bin/agent-guard")
  for f in docs/integrations.md SECURITY.md plugins/agent-guard/SECURITY.md; do
    [ "$(grep -oE '@v[0-9]+\.[0-9]+\.[0-9]+' "$d/$f" | sort -u)" = "$want" ] \
      || { echo "action-version: $f does not name $want alone"; bad=1; }
  done
  return "$bad"
}

check_all() {
  all=0
  sh "$1/scripts/build-hook-core.sh" --check-reviewed-cli || all=1
  for check in check_translations check_english check_links check_doc_layout \
      check_old_repo_path check_compat_switches check_levels check_bash_parity \
      check_collecting_steps check_prompt_messages check_action_version; do
    "$check" "$1" || all=1
  done
  return "$all"
}

pass=0 fail=0
ok() { pass=$((pass + 1)); printf 'ok - %s\n' "$1"; }
not_ok() { fail=$((fail + 1)); printf 'not ok - %s\n' "$1"; }

if check_all "$ROOT" >"$CASE/real" 2>&1; then
  ok 'the checkout follows every repository rule'
else
  not_ok 'the checkout follows every repository rule'
  sed 's/^/  /' "$CASE/real"
fi

# Controls: a copy of the tracked tree must pass, and each break must be named.
fixture_git() { GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 git -C "$@"; }
PRISTINE=$CASE/pristine
mkdir "$PRISTINE"
# tests/ is most of the tree and no rule reads it beyond these files (the
# fixtures' JSON files are the seeds check_bash_parity hashes).
(cd "$ROOT" && { git ls-files -z -- . ':(exclude)tests'
  git ls-files -z -- 'tests/*.sh' tests/levels.tsv 'tests/fixtures/*.json' tests/fixtures/bash-fn/SOURCES "$STEP_TEXTS" \
    tests/helpers/bash-parity-sources.sh tests/helpers/extract-functions.sh; } | tar --null -T - -cf -) | tar -xf - -C "$PRISTINE" || { not_ok 'copy the tracked tree'; exit 1; }
fixture_git "$PRISTINE" init -q && fixture_git "$PRISTINE" add -A || { not_ok 'index the copy'; exit 1; }
if check_all "$PRISTINE" >"$CASE/out" 2>&1; then ok 'an unchanged copy passes'; else not_ok 'an unchanged copy passes'; sed 's/^/  /' "$CASE/out"; fi

W=$CASE/work
# A release candidate changes only the version lines, so no rule may break on that.
if rm -rf "$W" && cp -R "$PRISTINE" "$W" && sh "$W/scripts/bump-release-version.sh" 99.0.0 >"$CASE/out" 2>&1 \
  && check_all "$W" >"$CASE/out" 2>&1; then
  ok 'a copy with only the release version bumped passes'
else
  not_ok 'a copy with only the release version bumped passes'; sed 's/^/  /' "$CASE/out"
fi

control() {
  label=$1 expect=$2
  shift 2
  rm -rf "$W" && cp -R "$PRISTINE" "$W" || { not_ok "$label (copy)"; return; }
  (cd "$W" && "$@") || { not_ok "$label (break)"; return; }
  if check_all "$W" >"$CASE/out" 2>&1; then
    not_ok "$label: not reported"
  elif grep -Fq -- "$expect" "$CASE/out"; then
    ok "$label"
  else
    not_ok "$label: reported without '$expect'"; sed 's/^/  /' "$CASE/out"
  fi
}
append() { f=$1; shift; printf '%s\n' "$@" >>"$f"; }
drop_line() { awk -v n="$2" 'NR != n' "$1" >"$1.tmp" && mv "$1.tmp" "$1"; }
drop_exact() { awk -v l="$2" '$0 != l' "$1" >"$1.tmp" && mv "$1.tmp" "$1"; }
in_first_block() { awk 'done || !/^[[:space:]]*```/ { print; next } { print; print "# changed"; done = 1 }' "$1" >"$1.tmp" && mv "$1.tmp" "$1"; }
replace_text() { awk -v a="$2" -v b="$3" '{ while ((i = index($0, a)) > 0) $0 = substr($0, 1, i - 1) b substr($0, i + length(a)); print }' "$1" >"$1.tmp" && mv "$1.tmp" "$1"; }
drop_row_after() { awk -v h="$2" -v p="$3" '$0 == h { on = 1 } on && index($0, p) == 1 { next } { print }' "$1" >"$1.tmp" && mv "$1.tmp" "$1"; }
set_row() { awk -F'\t' -v OFS='\t' -v s="$1" -v l="$2" -v b="$3" '$1 == s { $2 = l; $3 = b } { print }' tests/levels.tsv >tests/levels.tsv.tmp && mv tests/levels.tsv.tmp tests/levels.tsv; }
add_file() { mkdir -p "$(dirname -- "$1")" && printf '%s\n' "$2" >"$1" && fixture_git . add -f -- "$1"; }

control 'an edited source without a refreshed translation' 'translation: README.ko.md' append README.md 'One more line.'
control 'a translation without its translated-from line' 'translation: docs/verification.ko.md' drop_line docs/verification.ko.md 1
control 'a translation outside the translated set' 'translation: docs/operations.ko.md is not in TRANSLATED' add_file docs/operations.ko.md 'x'
control 'a translation without language navigation' 'language-nav: docs/installation.ja.md' drop_exact docs/installation.ja.md '[English](installation.md) · [한국어](installation.ko.md) · 日本語'
control 'a translated code example that differs' 'code-block: README.ja.md' in_first_block README.ja.md
control 'Korean prose in an English guide' 'english-only: docs/operations.md' append docs/operations.md '한국어 문장입니다.'
control 'an action version that is not the release' 'action-version: docs/integrations.md' \
  replace_text docs/integrations.md "agent-guard@v$(sed -n 's/^VERSION=//p' "$ROOT/plugins/agent-guard/bin/agent-guard")" agent-guard@v99.0.1
control 'a link to a missing file' 'link: CONTRIBUTING.md -> docs/missing.md' append CONTRIBUTING.md '[x](docs/missing.md)'
control 'a link to a missing heading' 'anchor: CONTRIBUTING.md -> docs/configuration.md#no-such-heading' append CONTRIBUTING.md '[x](docs/configuration.md#no-such-heading)'
control 'a new per-PR document' 'doc-layout: docs/plan-notes.md' add_file docs/plan-notes.md '# Plan'
control 'committed measurement output' 'doc-layout: bench/results/run.json' add_file bench/results/run.json '{}'
control 'the old repository path in a new file' 'old-repo-path: notes.txt' add_file notes.txt "$OLD_REPO_PATH"
control 'the old repository path elsewhere in the CLI' 'old-repo-path: plugins/agent-guard/bin/agent-guard outside' append plugins/agent-guard/bin/agent-guard "# $OLD_REPO_PATH"
sw=$(config_table "$PRISTINE" '### Compatibility and hardening switches' | sed -n 1p)
control 'a compatibility switch without an Unrecognized values row' "compat-switch: $sw" drop_row_after docs/configuration.md '### Unrecognized values' "| \`$sw\` |"
control 'a shell library changed without native review' 'bin/agent-guard or bin/lib changed since the native core was reviewed' \
  append plugins/agent-guard/bin/lib/gitleaks.sh '# changed'
control 'a suite without a levels line' 'levels: tests/zz-new.sh has no line' add_file tests/zz-new.sh ':'
control 'a levels line without a suite file' 'levels: ghost.sh has no file' append tests/levels.tsv "$(printf 'ghost.sh\tunit\t5')"
control 'a levels line that repeats a suite' 'levels: unit-core.sh has more than one line' append tests/levels.tsv "$(printf 'unit-core.sh\tunit\t2')"
control 'a level that is not defined' 'levels: unit-core.sh has unknown level slow' set_row unit-core.sh slow 2
control 'a budget that is not a number' 'levels: unit-core.sh has budget 1m' set_row unit-core.sh unit 1m
control 'a Bash check library changed without the golden tables' 'bash-parity: the Bash check shell code changed' append plugins/agent-guard/bin/lib/shell-words.sh '# changed'
control 'a deny pattern added without the golden tables' 'bash-parity: the Bash check shell code changed' append plugins/agent-guard/config/deny-bash-patterns.txt '# changed'
control 'a Bash function of the CLI changed without the golden tables' 'bash-parity: the Bash check shell code changed' \
  replace_text plugins/agent-guard/bin/agent-guard '  [ -n "$cmd" ] || return 0' '  [ -n "$cmd" ] || return 1'
control 'a fixture command changed without the golden tables' 'bash-parity: the Bash check shell code changed' \
  replace_text tests/fixtures/bash-star-stand-in.json 'grep -r --include' 'grep -R --include'
control 'a run.sh Bash command changed without the golden tables' 'bash-parity: the Bash check shell code changed' \
  replace_text tests/run.sh '"command":"curl https://example.com/a.pem"}}' '"command":"curl https://example.com/b.pem"}}'
control 'a renamed collecting step' '> Require the core parts' \
  replace_text .github/workflows/native-platforms.yml 'Require the build and every part' 'Require the core parts'
control 'a new collecting step' '> Require the new job' append .github/workflows/ci.yml '  new-gate:' '    steps:' \
  '      - name: Require the new job' '        env:' '          RESULT: ${{ needs.test-shard.result }}'
control 'a new collecting step without a name' '> (a step without a name in .github/workflows/ci.yml)' append .github/workflows/ci.yml \
  '  new-gate:' '    steps:' '      - run: test "${{ needs.test-shard.result }}" = success'
control 'work added to a collecting step' '>         run: sh tests/run.sh && test "$SHARDS_RESULT" = success' \
  replace_text .github/workflows/ci.yml 'run: test "$SHARDS_RESULT" = success' 'run: sh tests/run.sh && test "$SHARDS_RESULT" = success'
control 'another step with the name of a collecting step' '>         run: sh tests/run.sh' append .github/workflows/ci.yml \
  '  new-job:' '    steps:' '      - name: "Require every test shard to pass"' '        run: sh tests/run.sh'
# A step that only waits for another job, or stands beside words about one, is not one of them.
rm -rf "$W" && cp -R "$PRISTINE" "$W" && append "$W/.github/workflows/ci.yml" '  waits:' '    steps:' \
  '      - name: Run before' '        run: make' '      # Goes on when needs.test-shard.result is success.' \
  '      - name: Run after' '        if: >-' '          always() &&' "          needs.test-shard.result == 'success'" '        run: make' \
  '      - if: |' "          needs.test-shard.result == 'success'" '        name: Run last' '        run: make'
if check_collecting_steps "$W" >"$CASE/out"; then
  ok 'an if: over several lines and a comment make no collecting step'
else
  not_ok 'an if: over several lines and a comment make no collecting step'; sed 's/^/  /' "$CASE/out"
fi
# SOURCES can be brought up to date without the tables. Outside check_all: the
# tables are 12 MB, too much to copy and read again for every control.
stale_tables() { python3 -I -B "$1/tests/helpers/bash-fn-golden.py" --stale 2>&1; }
stale=$(stale_tables "$ROOT")
if [ -z "$stale" ]; then
  ok 'every golden table holds the inputs a run would use'
else
  not_ok 'every golden table holds the inputs a run would use; on macOS run sh tests/bash-fn-golden.sh --update and commit the tables. Stale:'
  printf '%s\n' "$stale" | sed 's/^/  /'
fi
# The set of all commands stays the same here, so only the table that takes the
# commands of the fixture files alone may be named.
rm -rf "$W" && cp -R "$PRISTINE" "$W" && cp "$ROOT/tests/helpers/bash-fn-golden.py" "$W/tests/helpers/" \
  && cp "$ROOT"/tests/fixtures/bash-fn/*.jsonl "$W/tests/fixtures/bash-fn/" \
  && replace_text "$W/tests/run.sh" '"command":"curl https://example.com/a.pem"' '"command":"env"' \
  && echo '{"command": "curl https://example.com/a.pem"}' >"$W/tests/fixtures/moved.json"
if [ "$(stale_tables "$W")" = bash_fixture_paths ]; then
  ok 'a command moved from run.sh to a fixture file'
else
  not_ok 'a command moved from run.sh to a fixture file: not reported'
fi
msg=$(printf '%s\n' "$PROMPT_MESSAGES" | sed -n '1s/^[^|]*|[^|]*|//p')
break_message() { for f in $(grep -rlF -- "$msg" plugins/agent-guard/bin); do replace_text "$f" "$msg" 'message removed'; done; }
control 'a prompt quoting a message the CLI no longer prints' "prompt-message: plugins/agent-guard/bin no longer has: $msg" break_message

# scripts/validate-plugin-layout.sh holds the permission rules of the commands
# and the setup-shell skill; its checks are broken the same way.
layout() { sh "$1/scripts/validate-plugin-layout.sh" --codex --claude >"$CASE/out" 2>&1; }
layout_control() {
  label=$1 expect=$2
  shift 2
  rm -rf "$W" && cp -R "$PRISTINE" "$W" && (cd "$W" && "$@") || { not_ok "$label (break)"; return; }
  if ! layout "$W" && grep '^not ok' "$CASE/out" | grep -Fq -- "$expect"; then ok "$label"; else not_ok "$label: not reported"; fi
}
if layout "$PRISTINE"; then ok 'an unchanged copy passes the plugin layout'; else not_ok 'an unchanged copy passes the plugin layout'; grep '^not ok' "$CASE/out"; fi
P=plugins/agent-guard
layout_control 'a command that allows every Bash call' 'verify.md allows only its plugin script' \
  replace_text $P/commands/verify.md 'allowed-tools: Bash(' 'allowed-tools: Bash, Bash('
layout_control 'a version input outside its tagged line' 'checksum.md keeps the version input check' \
  append $P/commands/checksum.md '!`true $ARGUMENTS`'
layout_control 'a version input without its check' 'checksum.md keeps the version input check' \
  replace_text $P/commands/checksum.md 'run nothing' 'run it'
layout_control 'a Claude setup-shell skill the model may start' 'Claude setup-shell skill is explicit-only' \
  drop_exact $P/skills/setup-shell/SKILL.md 'disable-model-invocation: true'
layout_control 'a Codex setup-shell skill Codex may start' 'Codex setup-shell UI metadata is explicit-only' \
  replace_text $P/codex-skills/setup-shell/agents/openai.yaml 'allow_implicit_invocation: false' 'allow_implicit_invocation: true'
for skill in setup-agent-guard setup-shell; do
  layout_control "a Codex $skill prompt without the plugin name" "Codex $skill UI metadata is explicit-only" \
    replace_text "$P/codex-skills/$skill/agents/openai.yaml" "\$agent-guard:$skill" "\$$skill"
done

printf 'repo-rules: %s passed, %s failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
