# shellcheck shell=sh
# Sourced by the fork crash suites (tests/*-signal.sh), after they set CASE
# and HOME. AGENT_GUARD_TEST_FORK_SWEEP picks the forked children a sweep
# kills: all (the default, main and releases) every one, sample (pull
# requests) the first, the last and every fourth. A killed process changes a
# decision at a site that forks several processes in a row, so the indices it
# breaks come in runs: a copy whose Bash command check takes a killed process
# for "nothing found" fails for 16 of 180 forks in runs of two to four, and
# every fourth index meets one (tests/gate-producer-signal.sh keeps that copy
# as a control).
fork_sweep_mode=${AGENT_GUARD_TEST_FORK_SWEEP:-all}
case $fork_sweep_mode in
  all) fork_sweep_step=1 ;;
  sample) fork_sweep_step=4 ;;
  *)
    printf 'not ok - AGENT_GUARD_TEST_FORK_SWEEP is all or sample, not %s\n' "$fork_sweep_mode"
    exit 1
    ;;
esac
fork_sweep_jobs=$(getconf _NPROCESSORS_ONLN 2>/dev/null) && [ "$fork_sweep_jobs" -ge 1 ] 2>/dev/null \
  || fork_sweep_jobs=2

# $1 the last index, $2 the step (the mode's by default): the indices a sweep
# tries, in order, on one line.
fork_sweep_ns() {
  awk -v last="$1" -v step="${2:-$fork_sweep_step}" 'BEGIN {
    for (n = 1; n <= last; n += step) printf "%s%d", (n > 1 ? " " : ""), n
    if (last > 1 && (last - 1) % step) printf " %d", last
    print ""
  }'
}

# $1 a directory under CASE: makes it afresh with a copy of HOME as $1/home.
# The hook looks at each directory above its settings file, one forked
# process each, so the calls a sweep compares all keep HOME in such a copy.
fork_sweep_worker() {
  rm -rf "$1" && mkdir "$1" && cp -R "$HOME" "$1/home"
}

# $1 the last index, $2 a function. Runs "$2 N" for each index the sweep
# tries, as many at once as there are processors, each with W naming a worker
# directory of its own (fork_sweep_worker). Prints what the calls printed, in
# index order.
fork_sweep_each() {
  fse_i=0
  for fse_n in $(fork_sweep_ns "$1"); do
    fse_i=$((fse_i + 1))
    W=$CASE/sweep$fse_i
    fork_sweep_worker "$W" || { printf ' %s:no-worker-directory' "$fse_n"; continue; }
    "$2" "$fse_n" >"$W/result" 2>&1 &
    [ $((fse_i % fork_sweep_jobs)) -ne 0 ] || wait
  done
  wait
  fse_j=1
  while [ "$fse_j" -le "$fse_i" ]; do
    cat "$CASE/sweep$fse_j/result" 2>/dev/null
    rm -rf "$CASE/sweep$fse_j"
    fse_j=$((fse_j + 1))
  done
}

# $1 label, $2 the last index, $3 the failing indices as " N:what" words.
# Sample mode names the indices it tried; a failing sweep of every index names
# its first failure and whether the sample would have met one.
fork_sweep_note() {
  if [ "$fork_sweep_mode" = sample ]; then
    printf '# %s: sample of %s forks tried %s\n' "$1" "$2" "$(fork_sweep_ns "$2")"
    return
  fi
  [ -n "$3" ] || return 0
  fsn_sample=$(fork_sweep_ns "$2" 4)
  fsn_met=misses
  for fsn_word in $3; do
    case " $fsn_sample " in *" ${fsn_word%%:*} "*) fsn_met=meets ;; esac
  done
  fsn_first=${3# }
  printf '# %s: first failing fork %s; the sample (%s) %s a failing fork\n' \
    "$1" "${fsn_first%%:*}" "$fsn_sample" "$fsn_met"
}
