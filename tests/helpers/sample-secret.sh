#!/bin/sh
# Prints a made-up secret for a test, so that no file has to hold one.
#
#   sh tests/helpers/sample-secret.sh KIND [SEED]
#
# KIND github-token  a value that is found wherever it stands
#      value         a value that only the text around it gives away
#
# The same SEED makes the same value. Without SEED it takes
# AGENT_GUARD_TEST_SEED, or a new one, and names it on standard error: run a
# failed test again with that variable to get its values back.
set -eu

kind=$1
seed=${2:-${AGENT_GUARD_TEST_SEED:-}}
if [ -z "$seed" ]; then
  seed=$(od -An -N3 -tu4 /dev/urandom | tr -d ' ')
fi
[ -n "${2:-}" ] || printf 'sample-secret: made with seed %s\n' "$seed" >&2

case $kind in
  github-token) start=ghp_ length=36 ;;
  value) start='' length=24 ;;
  *) printf 'sample-secret: unknown kind %s\n' "$kind" >&2; exit 2 ;;
esac

awk -v seed="$seed" -v start="$start" -v length_="$length" 'BEGIN {
  letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
  # The generator of Park and Miller, which every awk computes exactly.
  state = seed % 2147483646 + 1
  for (i = 0; i < 10; i++) state = state * 16807 % 2147483647
  for (i = 0; i < length_; i++) {
    state = state * 16807 % 2147483647
    # Every fourth character is a digit: a value of letters alone can be a word.
    if (i % 4 == 3) start = start int(state / 128) % 10
    else start = start substr(letters, int(state / 128) % 52 + 1, 1)
  }
  print start
}'
