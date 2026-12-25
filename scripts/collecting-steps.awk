# collecting-steps.awk WORKFLOW...: print the name of every workflow step that
# reads the result of another job (needs.<job>.result). release.sh takes a
# failure there as the consequence of that job, not as a failure of its own.
# With -v bodies=1, print the file and text of every step with such a name.
#
# It relies on the indentation the workflows share: steps at 6 columns, their
# keys at 8. An `if:` does not count: a step or a job that only waits for
# another job can still fail by itself.

FILENAME != file { file = FILENAME; step = 0 }
/^ *(#|$)/ { next }
/^ ? ? ? ? ?[^ ]/ { step = 0 }
/^      - / { step = ++count; name[step] = "(a step without a name in " FILENAME ")"; text[step] = FILENAME "\n" }
step && /^      (- |  )name: / {
  name[step] = $0
  sub(/^      (- |  )name: ["']?/, "", name[step])
  sub(/["']? *$/, "", name[step])
}
step { text[step] = text[step] $0 "\n" }
# The value of an `if:` goes on over the lines indented deeper than its key.
{ match($0, /^ *(- )?/); column = RLENGTH }
/^ *(- )?if:( |$)/ { if_column = column; next }
if_column && column > if_column { next }
{ if_column = 0 }
step && /needs\.[^ ]*\.result/ { reads[step] = 1 }
END {
  for (i = 1; i <= count; i++) if (i in reads) collecting[name[i]] = 1
  for (i = 1; i <= count; i++) {
    if (!(name[i] in collecting)) continue
    if (bodies) printf "%s", text[i]
    else if (!seen[name[i]]++) print name[i]
  }
}
