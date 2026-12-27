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
PROMPT_MESSAGES='plugins/agent-guard/commands/verify.md|plugins/agent-guard/bin/agent-guard|there is no program
plugins/agent-guard/commands/verify.md|crates/cli/src|scan-working-tree
plugins/agent-guard/commands/verify.md|crates/cli/src|file:rule:line
plugins/agent-guard/skills/setup-agent-guard/SKILL.md|crates/guard/src/block.rs|protected_file
plugins/agent-guard/skills/setup-agent-guard/SKILL.md|crates/guard/src/block.rs|check_failed
plugins/agent-guard/skills/setup-agent-guard/SKILL.md|crates/cli/src|smoke-test
plugins/agent-guard/skills/setup-shell/SKILL.md|crates/cli/src|--no-command-wrapping'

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
      docs/README.md|docs/configuration.md|docs/integrations.md|docs/operations.md|docs/release.md) ;;
      docs/installation.md|docs/installation.ko.md|docs/installation.ja.md) ;;
      docs/verification.md|docs/verification.ko.md|docs/verification.ja.md) ;;
      plugins/agent-guard/PRIVACY.md|plugins/agent-guard/README.md|plugins/agent-guard/SECURITY.md) ;;
      plugins/agent-guard/SUPPORT.md|plugins/agent-guard/THIRD_PARTY_NOTICES.md) ;;
      plugins/agent-guard/skills/*/SKILL.md|plugins/agent-guard/codex-skills/*/SKILL.md|plugins/agent-guard/commands/*.md) ;;
      *) echo "doc-layout: $f (update an existing guide, or allow a new one in check_doc_layout of tests/repo-rules.sh; reports, measurements and plan notes are not committed)"; bad=1 ;;
    esac
  done
  return "$bad"
}

check_old_repo_path() {
  d=$1 bad=0
  for f in $(git -C "$d" grep -lF -- "$OLD_REPO_PATH" ':!CHANGELOG.md'); do
    echo "old-repo-path: $f"; bad=1
  done
  return "$bad"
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
# plugin's version together (scripts/bump-release-version.sh).
version_of() { sed -n 's/^  "version": "\(.*\)",$/\1/p' "$1/plugins/agent-guard/.claude-plugin/plugin.json"; }
check_action_version() {
  d=$1 bad=0
  want=@v$(version_of "$d")
  for f in docs/integrations.md SECURITY.md plugins/agent-guard/SECURITY.md; do
    [ "$(grep -oE '@v[0-9]+\.[0-9]+\.[0-9]+' "$d/$f" | sort -u)" = "$want" ] \
      || { echo "action-version: $f does not name $want alone"; bad=1; }
  done
  return "$bad"
}

check_all() {
  all=0
  for check in check_translations check_english check_links check_doc_layout \
      check_old_repo_path check_collecting_steps check_prompt_messages check_action_version; do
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
(cd "$ROOT" && git ls-files -z | tar --null -T - -cf -) | tar -xf - -C "$PRISTINE" || { not_ok 'copy the tracked tree'; exit 1; }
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
add_file() { mkdir -p "$(dirname -- "$1")" && printf '%s\n' "$2" >"$1" && fixture_git . add -f -- "$1"; }

control 'an edited source without a refreshed translation' 'translation: README.ko.md' append README.md 'One more line.'
control 'a translation without its translated-from line' 'translation: docs/verification.ko.md' drop_line docs/verification.ko.md 1
control 'a translation outside the translated set' 'translation: docs/operations.ko.md is not in TRANSLATED' add_file docs/operations.ko.md 'x'
control 'a translation without language navigation' 'language-nav: docs/installation.ja.md' drop_exact docs/installation.ja.md '[English](installation.md) · [한국어](installation.ko.md) · 日本語'
control 'a translated code example that differs' 'code-block: README.ja.md' in_first_block README.ja.md
control 'Korean prose in an English guide' 'english-only: docs/operations.md' append docs/operations.md '한국어 문장입니다.'
control 'an action version that is not the release' 'action-version: docs/integrations.md' \
  replace_text docs/integrations.md "agent-guard@v$(version_of "$ROOT")" agent-guard@v99.0.1
control 'a link to a missing file' 'link: CONTRIBUTING.md -> docs/missing.md' append CONTRIBUTING.md '[x](docs/missing.md)'
control 'a link to a missing heading' 'anchor: CONTRIBUTING.md -> docs/configuration.md#no-such-heading' append CONTRIBUTING.md '[x](docs/configuration.md#no-such-heading)'
control 'a new per-PR document' 'doc-layout: docs/plan-notes.md' add_file docs/plan-notes.md '# Plan'
control 'the old repository path in a new file' 'old-repo-path: notes.txt' add_file notes.txt "$OLD_REPO_PATH"
control 'a renamed collecting step' '> Require the programs' \
  replace_text .github/workflows/native-platforms.yml 'Require the program of every platform' 'Require the programs'
control 'a new collecting step' '> Require the new job' append .github/workflows/ci.yml '  new-gate:' '    steps:' \
  '      - name: Require the new job' '        env:' '          RESULT: ${{ needs.test.result }}'
control 'a new collecting step without a name' '> (a step without a name in .github/workflows/ci.yml)' append .github/workflows/ci.yml \
  '  new-gate:' '    steps:' '      - run: test "${{ needs.test.result }}" = success'
control 'work added to a collecting step' '>         run: make test && test "$RESULTS"' \
  replace_text .github/workflows/ci.yml 'run: test "$RESULTS"' 'run: make test && test "$RESULTS"'
control 'another step with the name of a collecting step' '>         run: make test' append .github/workflows/ci.yml \
  '  new-job:' '    steps:' '      - name: "Require the tests to pass"' '        run: make test'
# A step that only waits for another job, or stands beside words about one, is not one of them.
rm -rf "$W" && cp -R "$PRISTINE" "$W" && append "$W/.github/workflows/ci.yml" '  waits:' '    steps:' \
  '      - name: Run before' '        run: make' '      # Goes on when needs.test.result is success.' \
  '      - name: Run after' '        if: >-' '          always() &&' "          needs.test.result == 'success'" '        run: make' \
  '      - if: |' "          needs.test.result == 'success'" '        name: Run last' '        run: make'
if check_collecting_steps "$W" >"$CASE/out"; then
  ok 'an if: over several lines and a comment make no collecting step'
else
  not_ok 'an if: over several lines and a comment make no collecting step'; sed 's/^/  /' "$CASE/out"
fi
control 'a prompt quoting a message the program no longer prints' 'prompt-message: plugins/agent-guard/bin/agent-guard no longer has: there is no program' \
  replace_text plugins/agent-guard/bin/agent-guard 'there is no program' 'message removed'

# scripts/validate-plugin-layout.sh holds the permission rules of the commands
# and the setup-shell skill; its checks are broken the same way.
layout() { sh "$1/scripts/validate-plugin-layout.sh" >"$CASE/out" 2>&1; }
layout_control() {
  label=$1 expect=$2
  shift 2
  rm -rf "$W" && cp -R "$PRISTINE" "$W" && (cd "$W" && "$@") || { not_ok "$label (break)"; return; }
  if ! layout "$W" && grep '^not ok' "$CASE/out" | grep -Fq -- "$expect"; then ok "$label"; else not_ok "$label: not reported"; fi
}
if layout "$PRISTINE"; then ok 'an unchanged copy passes the plugin layout'; else not_ok 'an unchanged copy passes the plugin layout'; grep '^not ok' "$CASE/out"; fi
P=plugins/agent-guard
layout_control 'a command that allows every Bash call' "verify.md may run only the plugin's program" \
  replace_text $P/commands/verify.md 'allowed-tools: Bash(' 'allowed-tools: Bash, Bash('
layout_control 'a command that takes what the user types' 'verify.md takes no arguments' \
  append $P/commands/verify.md '!`true $ARGUMENTS`'
layout_control 'a Claude setup-shell skill the model may start' 'only the user starts the Claude skill setup-shell' \
  drop_exact $P/skills/setup-shell/SKILL.md 'disable-model-invocation: true'
layout_control 'a Codex setup-shell skill Codex may start' 'only the user starts the Codex skill setup-shell' \
  replace_text $P/codex-skills/setup-shell/agents/openai.yaml 'allow_implicit_invocation: false' 'allow_implicit_invocation: true'
for skill in setup-agent-guard setup-shell; do
  layout_control "a Codex $skill prompt without the plugin name" "only the user starts the Codex skill $skill" \
    replace_text "$P/codex-skills/$skill/agents/openai.yaml" "\$agent-guard:$skill" "\$$skill"
done

printf 'repo-rules: %s passed, %s failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
