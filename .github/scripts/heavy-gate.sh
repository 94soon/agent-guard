#!/usr/bin/env sh
# Gate decision of a heavy workflow, read from the environment:
#   SCOPE_RESULT  result of the scope job
#   RUN           the scope's run output (true|false)
#   RESULTS       space separated results of the heavy jobs
# Passes when every heavy job succeeded (run=true) or was skipped (run=false).
# A skipped job alone looks the same as one skipped by a failure before it, so
# a failed scope, or any other result, fails the gate.
set -eu
if [ "$SCOPE_RESULT" != success ]; then
  echo "::error::scope finished with: $SCOPE_RESULT" >&2
  exit 1
fi
want=skipped
[ "$RUN" != true ] || want=success
for result in $RESULTS; do
  if [ "$result" != "$want" ]; then
    echo "::error::expected $want for every job (run=$RUN), got: $RESULTS" >&2
    exit 1
  fi
done
