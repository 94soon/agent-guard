#!/bin/sh
# bash-differential.sh DEVTOOLS SCANNER JQ OUT STRIDE GENERATED ORACLE_COUNT:
# with a built native hook core in plugins/agent-guard/libexec, a Bash
# PreToolUse call through the launcher with AGENT_GUARD_NATIVE_HOOKS=on ends as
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
"$devtools" cli-differential \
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
python3 -I native/hook-core/bash_oracle.py "$out/plugin" "$scanner" "$jq" "$oracle" >"$out/bash-oracle.json"
"$jq" -c 'del(.violations)' "$out/bash-oracle.json"
