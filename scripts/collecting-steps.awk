# collecting-steps.awk WORKFLOW...: print the name of every workflow step that
# reads the result of another job (needs.<job>.result). release.sh takes a
# failure there as the consequence of that job, not as a failure of its own.
#
# It relies on the indentation the workflows share: steps at 6 columns, their
# keys at 8. An `if:` does not count: a step or a job that only waits for
# another job can still fail by itself.

FNR == 1 || /^ ? ? ? ? ?[^ ]/ { name = "" }
/^      - / { name = "(a step without a name in " FILENAME ")" }
/^      (- |  )name: / { name = $0; sub(/^      (- |  )name: /, "", name) }
/needs\.[^ ]*\.result/ && !/^ *(- )?if: / && name != "" && !seen[name]++ { print name }
