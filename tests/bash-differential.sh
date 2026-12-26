#!/bin/sh
# bash-differential.sh DEVTOOLS SCANNER JQ OUT STRIDE GENERATED ORACLE_COUNT:
# with a built native hook core in plugins/agent-guard/libexec, a Bash
# PreToolUse call through the launcher with AGENT_GUARD_NATIVE_HOOKS=ab ends as
# the CLI alone ends it: exit status, standard output (the deny JSON too) and
# error byte for byte, the audit events and the state files the call leaves.
# The calls are the Bash commands of tests/fixtures and tests/run.sh (every
# STRIDE-th), GENERATED variations of them and the rows that also run in
# Codex's shape (bash_corpus.py). Then ORACLE_COUNT generated commands go
# through bash_oracle.py, which compares output only and runs in parallel. A
# pull request runs a sample, the daily run all of them.
# DEVTOOLS is agent-guard-devtools, SCANNER the pinned gitleaks and JQ the
# reference jq, all absolute; results go to the existing directory OUT.
# bash-parity.yml runs it. macOS arm64 only.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
devtools=${1:?agent-guard-devtools required}
scanner=${2:?gitleaks required}
jq=${3:?jq required}
out=${4:?output directory required}
stride=${5:?stride required}
generated=${6:?generated count required}
oracle=${7:?oracle count required}
cd "$ROOT"
sh tests/helpers/native-plugin-copy.sh "$out/plugin"
python3 -I native/hook-core/bash_corpus.py "$out/bash-corpus.json" "$stride" "$generated"
# The CLI needs over 20 seconds of CPU for a 120 KB body.
"$devtools" cli-differential --timeout 180 \
  --baseline "$out/plugin/bin/agent-guard" --candidate "$out/plugin/bin/agent-guard" \
  --scanner "$scanner" --entry manifest --candidate-native --native-allow Bash \
  --corpus "$out/bash-corpus.json" --out "$out/bash-differential.json"
"$jq" -e '.complete == true and .differences == 0' "$out/bash-differential.json" >/dev/null
"$jq" -c '{cases: (.cases | length), native, native_expected}' "$out/bash-differential.json"
# The control: the same call with a deny rule taken out of the candidate's copy
# is one the comparison must report, on that case alone.
cp -R "$out/plugin" "$out/weakened"
awk 'index($0, "printenv") == 0' plugins/agent-guard/config/deny-bash-patterns.txt >"$out/weakened/config/deny-bash-patterns.txt"
cmp -s plugins/agent-guard/config/deny-bash-patterns.txt "$out/weakened/config/deny-bash-patterns.txt" \
  && { echo '::error::the control could not remove the printenv rule'; exit 1; }
printf '[{"name": "weakened-rule", "steps": [{"args": ["hook-pre-tool"], "input": {"hook_event_name": "PreToolUse", "session_id": "parity", "cwd": "{{REPO}}", "tool_name": "Bash", "tool_input": {"command": "printenv"}}}]}]\n' \
  >"$out/weakened-corpus.json"
if "$devtools" cli-differential \
  --baseline "$out/plugin/bin/agent-guard" --candidate "$out/weakened/bin/agent-guard" \
  --scanner "$scanner" --entry manifest --candidate-native --native-allow Bash \
  --corpus "$out/weakened-corpus.json" --out "$out/weakened-differential.json" 2>/dev/null; then
  echo '::error::the control found no difference: a weakened deny rule is no longer reported'
  exit 1
fi
"$jq" -e '.different_cases == ["weakened-rule"]' "$out/weakened-differential.json" >/dev/null
# Two more controls, each a candidate copy that differs from the baseline in one
# byte: one character of the message a block ends with, and one value of an
# audit record. Each must be reported on its own case, and on that case alone.
one_byte_control() {
  name=$1 file=$2 from=$3 to=$4
  cp -R "$out/plugin" "$out/$name"
  awk -v from="$from" -v to="$to" '{ i = index($0, from); if (i) $0 = substr($0, 1, i - 1) to substr($0, i + length(from)); print }' \
    "$out/plugin/$file" >"$out/$name/$file"
  [ "$(wc -c <"$out/plugin/$file")" -eq "$(wc -c <"$out/$name/$file")" ] \
    && [ "$(cmp -l "$out/plugin/$file" "$out/$name/$file" | wc -l | tr -d ' ')" -eq 1 ] \
    || { echo "::error::the $name control could not change exactly one byte of $file"; exit 1; }
  printf '[{"name": "%s", "steps": [{"args": ["hook-pre-tool"], "input": {"hook_event_name": "PreToolUse", "session_id": "parity", "cwd": "{{REPO}}", "tool_name": "Bash", "tool_input": {"command": "printenv"}}}]}]\n' \
    "$name" >"$out/$name-corpus.json"
  if "$devtools" cli-differential \
    --baseline "$out/plugin/bin/agent-guard" --candidate "$out/$name/bin/agent-guard" \
    --scanner "$scanner" --entry manifest --candidate-native --native-allow Bash \
    --corpus "$out/$name-corpus.json" --out "$out/$name-differential.json" 2>/dev/null; then
    echo "::error::the $name control found no difference: a one-byte change is no longer reported"
    exit 1
  fi
  "$jq" -e --arg name "$name" '.different_cases == [$name]' "$out/$name-differential.json" >/dev/null \
    || { echo "::error::the $name control was not reported on its own case alone"; exit 1; }
}
one_byte_control message-char bin/agent-guard 'or sends a secret value' 'or sends a secret valuf'
one_byte_control audit-field bin/agent-guard 'started pending null 0 null' 'started pendinh null 0 null'
# The oracle's own controls, each with a stand-in core in a copy of the plugin:
# one that ends with 2 and output the CLI does not give, whatever it traces,
# must be a violation on every command; one that defers in silence on none.
# The first must fail every workdir case, the second each one the core has to
# answer: all but those it has to leave to the CLI.
# The oracle's exit status says nothing here: a stand-in answers nothing.
oracle_control() {
  name=$1 reason=$2 output=$3 status=$4 expected=$5
  cp -R "$out/plugin" "$out/$name"
  printf '#!/bin/sh\n[ -z "${AGENT_GUARD_NATIVE_TRACE:-}" ] || echo "defer %s" >"$AGENT_GUARD_NATIVE_TRACE"\nprintf %%s "%s"\nexit %s\n' \
    "$reason" "$output" "$status" >"$out/$name/libexec/agent-guard-hook"
  python3 -I native/hook-core/bash_oracle.py "$out/$name" "$scanner" "$jq" 8 >"$out/bash-$name.json" 2>"$out/bash-$name.err" || :
  "$jq" -e --argjson expected "$expected" '.commands == 8 and (.violations | length) == $expected
    and (.workdirs | .cases > .left_to_cli and .left_to_cli > 0
      and (.wrong | length) == .cases - (if $expected == 0 then .left_to_cli else 0 end))' \
    "$out/bash-$name.json" >/dev/null \
    || { echo "::error::the $name control did not report $expected violations and the workdir cases it gets wrong"; exit 1; }
  # The job log names the first ones, without what either side printed.
  grep -q "^bash_oracle: $expected of 8 commands" "$out/bash-$name.err" \
    && [ "$(grep -c '^{"command": ' "$out/bash-$name.err")" -eq "$((expected < 5 ? expected : 5))" ] \
    && ! grep -Eq '"std(out|err)"' "$out/bash-$name.err" \
    || { echo "::error::the $name control's differing commands are not in the log"; exit 1; }
}
oracle_control oracle-must-fail bash-x '{}' 2 8
oracle_control oracle-must-pass foo '' 3 0
# Three differences the oracle allows and counts. The CLI passes and the core
# blocks: it says it could not read the command, and every shell says its syntax
# is wrong. Neither the other direction, nor a command one shell reads, nor
# another reason will do. And both block: the CLI under closed as it cannot tell
# what runs, the core for a protected path. No other reason of either will do,
# nor a call one of them passes. The third: one side lacks the place of the
# match, as its grep died, or both do and the CLI reports the signal, and a
# repeat ends alike with no signal. A block of one side alone or another reason
# fails without a repeat, and a place that is always missing, or a signal that
# is always reported, fails after the last.
python3 -I - "$ROOT/native/hook-core" <<'EOF'
import sys
sys.path.insert(0, sys.argv[1])
import bash_parity
passes, blocks = (0, b"", b""), (2, b"", b"agent-guard: blocked" + bash_parity.UNREAD)
for command, cli, core, allowed in [
    ("if echo a; then echo b", passes, blocks, True),
    ("echo 'a", passes, blocks, True),
    ("echo a", passes, blocks, False),
    ("cat <<EOF\na", passes, blocks, False),
    ("for i (1 2) echo $i", passes, blocks, False),  # zsh
    ("function f-g { echo a; }", passes, blocks, False),  # bash and zsh
    ("echo 'a", blocks, passes, False),
    ("echo 'a", blocks, blocks, False),
    ("echo 'a", passes, (2, b"", b"agent-guard: blocked"), False),
    ("echo 'a", passes, passes, False),
]:
    if bash_parity.unread(command, cli, core) != allowed:
        sys.exit("::error::bash_parity.unread answers wrong for %r, CLI %d, core %d" % (command, cli[0], core[0]))
closed = b" Blocking because AGENT_GUARD_INFRA_FAILURE_MODE=closed.\n"
cannot_tell = (2, b"", b"agent-guard: a git commit or push could not be resolved safely (x); run it alone;" + closed)
path = (2, b"", b"agent-guard: blocked\nagent-guard: reason=bash_protected_path_text_match; x\n")
other = (2, b"", b"agent-guard: blocked risky shell command by deny pattern\n")
for cli, core, allowed in [
    (cannot_tell, path, True),
    (cannot_tell, passes, False),
    (passes, path, False),
    (other, path, False),
    ((2, b"", b"agent-guard: gitleaks is missing;" + closed), path, False),
    ((2, b"", cannot_tell[2].replace(b"=closed", b"=open")), path, False),
    ((2, b"", cannot_tell[2] + b"agent-guard: more\n"), path, False),
    (cannot_tell, other, False),
    (cannot_tell, (2, b"", b""), False),
    (cannot_tell, (2, b"{}", path[2]), False),
    (path, cannot_tell, False),
]:
    if bash_parity.blocked_first(cli, core) != allowed:
        sys.exit("::error::bash_parity.blocked_first answers wrong for CLI %r, core %r" % (cli, core))
place = b" at word 1 of the command (counted over the full command text; operators such as && and ; count as words)"
text = b"agent-guard: blocked\n%sagent-guard: matched line 1%s\nagent-guard: more\n"
whole, lost = (2, b"", text % (b"", place)), (2, b"", text % (b"", b""))
crashed = (2, b"", text % (b"Segmentation fault: 11\n", b""))
reason = (2, b"", lost[2].replace(b"line 1", b"line 2"))
alike, limit = (whole, whole), bash_parity.PLACE_RETRIES
for name, cli, core, later, allowed, asked in [
    ("the core's place lost once", whole, lost, [alike], True, 1),
    ("the CLI's place lost once", crashed, whole, [alike], True, 1),
    ("a place lost until the last repeat", whole, lost, [(crashed, whole)] * (limit - 1) + [alike], True, limit),
    ("both places lost once", crashed, lost, [alike], True, 1),
    ("both places lost in a repeat", whole, lost, [(crashed, lost), alike], True, 2),
    ("a place always lost on one side", whole, lost, [(whole, lost)] * limit + [alike], False, limit),
    ("both places always lost", crashed, lost, [(crashed, lost)] * limit + [alike], False, limit),
    ("a signal always reported by both", crashed, crashed, [(crashed, crashed)] * limit + [alike], False, limit),
    ("no place, no signal, another text", lost, (2, b"", lost[2] + b"agent-guard: x\n"), [alike], False, 0),
    ("no place, a signal, another reason", crashed, reason, [alike], False, 0),
    ("no place, a signal from the core alone", lost, crashed, [alike], False, 0),
    ("only the CLI blocks", whole, passes, [alike], False, 0),
    ("only the core blocks", passes, lost, [alike], False, 0),
    ("another reason", whole, reason, [alike], False, 0),
    ("another output", whole, (2, b"{}", lost[2]), [alike], False, 0),
    ("another place", whole, (2, b"", whole[2].replace(b"word 1", b"word 2")), [alike], False, 0),
    ("only the core blocks in a repeat", whole, lost, [(passes, whole), alike], False, 1),
    ("another reason in a repeat", whole, lost, [(whole, reason), alike], False, 1),
]:
    left = list(later)
    if bash_parity.place_lost(cli, core, lambda: left.pop(0)) != allowed or len(later) - len(left) != asked:
        sys.exit("::error::bash_parity.place_lost answers wrong, or repeats another number of times, for %s" % name)
bash_parity.SHELLS += ("/bin/no-such-shell",)
try:
    bash_parity.unread("echo 'a", passes, blocks)
except FileNotFoundError:
    sys.exit(0)
sys.exit("::error::bash_parity.unread went on without one of its shells")
EOF
python3 -I native/hook-core/bash_oracle.py "$out/plugin" "$scanner" "$jq" "$oracle" "${ORACLE_INDEX:-0}" "${ORACLE_PARTS:-1}" >"$out/bash-oracle.json"
"$jq" -c 'del(.violations)' "$out/bash-oracle.json"
