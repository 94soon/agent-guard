#!/bin/sh
set -eu
: "${RUNNER_TEMP:?}" "${GITHUB_STEP_SUMMARY:?}" "${TEST_JOB_STARTED:?}" "${TEST_JOB_TIMEOUT_MINUTES:?}"
elapsed=$(( $(date +%s) - TEST_JOB_STARTED ))
limit=$((TEST_JOB_TIMEOUT_MINUTES * 60))
{
  printf '### Test job time budget\n\nElapsed: %s seconds; limit: %s seconds.\n\n' "$elapsed" "$limit"
  if [ "$((elapsed * 100))" -gt "$((limit * 80))" ]; then
    printf '**Warning: this job used more than 80%% of its time limit.**\n\n'
  fi
  printf '### Suites (slowest first)\n\n| Seconds | Exit | Suite |\n| ---: | ---: | --- |\n'
  for file in "$RUNNER_TEMP"/test-partition-*.suites.tsv; do
    [ -f "$file" ] || continue
    partition=${file##*/test-partition-}
    partition=${partition%%.*}
    awk -F '\t' -v partition="$partition" '{ print $1 "\t" $2 "\tPartition " partition ": " $3 }' "$file"
  done | LC_ALL=C sort -k1,1nr | awk -F '\t' '{ printf "| %s | %s | %s |\n", $1, $2, $3 }'
  printf '\n'
  for file in "$RUNNER_TEMP"/test-partition-*.suites.tsv; do
    [ -f "$file" ] || continue
    partition=${file##*/test-partition-}
    partition=${partition%%.*}
    total=unknown
    [ ! -f "$RUNNER_TEMP/test-partition-$partition.seconds" ] || total=$(cat "$RUNNER_TEMP/test-partition-$partition.seconds")
    awk -F '\t' -v partition="$partition" -v total="$total" '{ sum += $1 } END { printf "Partition %s: %s seconds in total, %d in timed suites\n", partition, total, sum }' "$file"
  done
} | tee -a "$GITHUB_STEP_SUMMARY"

# Time budgets: a suite over its budget_seconds in tests/levels.tsv or without
# a line there, and the suites of one level in this job together over the
# level's job budget (CONTRIBUTING.md, "Test levels"). Warnings only for now.
levels=${AGENT_GUARD_TEST_LEVELS:-$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd -P)/tests/levels.tsv}
[ -r "$levels" ] || { echo "::error::cannot read $levels" >&2; exit 1; }
over=$(cat /dev/null "$RUNNER_TEMP"/test-partition-*.suites.tsv 2>/dev/null | awk -F '\t' -v levels="$levels" '
  BEGIN {
    while ((getline line < levels) > 0) {
      split(line, f, "\t")
      if (f[1] != "suite") { level[f[1]] = f[2]; budget[f[1]] = f[3] }
    }
    order = "unit integration e2e"; cap["unit"] = 180; cap["integration"] = 480; cap["e2e"] = 300
  }
  NF < 3 { next }
  !($3 in level) { printf "%s\t-\t%s\tno line in tests/levels.tsv\n", $3, $1; next }
  { sum[level[$3]] += $1 }
  $1 > budget[$3] + 0 { printf "%s\t%s\t%s\t%s\n", $3, level[$3], $1, budget[$3] }
  END {
    n = split(order, names, " ")
    for (i = 1; i <= n; i++) if (sum[names[i]] > cap[names[i]]) printf "all %s suites of this job\t%s\t%s\t%s\n", names[i], names[i], sum[names[i]], cap[names[i]]
  }')
[ -n "$over" ] || exit 0
{
  printf '### Over the time budget\n\n**Warning: %s over budget.**\n\n| Suite | Level | Seconds | Budget |\n| --- | --- | ---: | --- |\n' "$(printf '%s\n' "$over" | wc -l | tr -d ' ')"
  printf '%s\n' "$over" | awk -F '\t' '{ printf "| %s | %s | %s | %s |\n", $1, $2, $3, $4 }'
  printf '\n'
} | tee -a "$GITHUB_STEP_SUMMARY"
printf '%s\n' "$over" | awk -F '\t' '{ printf "::warning::%s (%s) took %s seconds; budget %s\n", $1, $2, $3, $4 }'
