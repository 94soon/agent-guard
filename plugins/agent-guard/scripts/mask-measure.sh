# shellcheck shell=sh
# Counts what tool-output masking hides (AGENT_GUARD_MASK_MEASURE=on in the
# personal settings file). bin/agent-guard sources this file only then, in a
# background process the hook does not wait for, so nothing here can change
# the output, the exit status, the audit record or the hook's time.
#
# masking.jsonl in the private state directory gets one line per checked output
# and one per masked value. A line holds the fixed words and range names below,
# counts and the time: never a value, a key name, a path, output text, a
# command, a digest or an exact length.
MASK_MEASURE_FILE=masking.jsonl
MASK_MEASURE_MAX_BYTES=16777216
# The largest outputs take about two seconds on an idle machine.
MASK_MEASURE_SECONDS=20

# Input: the output before masking; the output with each secret replaced by a
# numbered marker; the secret list; the output before and after the PII pass
# and before and after the pack pass (null for a pass that masked nothing);
# then the detector's stages and records, which name the family of a secret.
# shellcheck disable=SC2016 # jq variables
MASK_MEASURE_JQ='
def after_key:
  # core and qualifier are secretish_env_values'"'"'s (tests/mask-measure.sh
  # compares them). Up to one word may stand between the key and the value: a
  # scheme (`Bearer`), a type, or a value masked before this one.
  "password|passwd|passphrase|db[_-]?pass(word)?|secret|secret[_-]?key|token|refresh[_-]?token|auth[_-]?token|session[_-]?key|api[_-]?key|access[_-]?key|private[_-]?key|signing[_-]?key|encryption[_-]?key|credential|client[_-]?secret|bearer|webhook" as $core
  | "([_-](id|ids|value|val|hash|b64|base64|hex|enc|encrypted|encoded|raw|str|string|pem|cert|json|prod|production|dev|development|staging|stage|test|local|old|new|current|primary|secondary|backup|main|default|[0-9]+))*" as $qualifier
  | test("(" + $core + "|[_-](pat|pwd))" + $qualifier
         + "[\"\u0027`\\\\\\])]*[ \t]*[:=]+>?[ \t]*([^ \t,;]{1,40}[ \t]+)?(=[ \t]*)?(\\[REDACTED\\][ \t]*)*[^ \t,;]{0,40}$"; "i");
def line_tail: .[-160:] | split("\n") | last // "";
# Each marker of the string: which of the $count secrets, and whether a key
# stands before it. Text of the output that only looks like a marker stays text.
def marked_places($count):
  split("[\uE000") as $parts
  | foreach range(0; $parts | length) as $k ({before: ""};
      ($parts[$k] | split("\uE001]")) as $p
      | if $k > 0 and ($p[0] | . != null and test("^[0-9]{1,9}$") and tonumber < $count) then
          {id: ($p[0] | tonumber), key: (.before | after_key),
           before: (.before + "[REDACTED]" + ($p[1:] | join("\uE001]")) | line_tail)}
        else {before: (.before + $parts[$k] | line_tail)} end;
      select(has("id")) | {id, key});
# Each span of $pre that a pass replaced to make $post. A value runs to the
# text that follows its placeholder; without such text its shape is unknown.
def replaced_places($pre; $post):
  "\\[(REDACTED|PII:[A-Z_]+)\\]" as $re
  | [$post | match($re; "g") | .string] as $holders
  | [$post | splits($re)] as $texts
  | foreach range(0; $holders | length) as $k
      ({rest: $pre[($texts[0] | length):], before: ($texts[0] | line_tail)};
       .rest as $rest | $holders[$k] as $holder | $texts[$k + 1] as $text
       | (if $rest | startswith($holder) then $holder
          elif $text != "" then
            ($rest | split($text)) | if .[0] == "" then $text + (.[1] // "") else .[0] end
          elif $k == ($holders | length) - 1 then $rest
          else null end) as $value
       | {value: $value, masked: ($value != $holder), key: (.before | after_key),
          rest: $rest[(($value // "") + $text | length):],
          before: (.before + $holder + $text | line_tail)};
       select(.masked) | {value, key});
def pass_places($pre; $post; $family):
  [$pre | .. | strings] as $a | [$post | .. | strings] as $b
  | range(0; $a | length) | select($a[.] != $b[.])
  | replaced_places($a[.]; $b[.]) + {family: $family};
def length_range:
  length | if . < 4 then "1-3" elif . < 8 then "4-7" elif . < 16 then "8-15"
           elif . < 32 then "16-31" elif . < 64 then "32-63" else "64+" end;
def classes:
  [if test("[a-z]") then "lower" else empty end, if test("[A-Z]") then "upper" else empty end,
   if test("[0-9]") then "digit" else empty end, if test("[!-/:-@\\[-`{-~]") then "symbol" else empty end,
   if test("[ \t\r\n]") then "space" else empty end, if test("[^\\x00-\\x7f]") then "other" else empty end]
  | join("+");
# A word needs vowels: five consonants in a row look random. An identifier is
# made of parts of three letters or more on average, split at case changes and
# joiners, with at most three digits at the end of a part.
def look:
  test("[bcdfghjklmnpqrstvwxz]{5}|[A-Za-z]{17}"; "i") as $random
  | if test("[ \t\r\n]") then "phrase"
    elif test("^[0-9.,:/_+-]+$") then "number"
    elif $random then "random"
    elif test("^[a-z]+$") then "word"
    elif test("^[$@]?[A-Za-z_]+[0-9]{0,3}([._:/-]+[A-Za-z]+[0-9]{0,3})*_*$") then
      [match("[A-Z]+(?![a-z])|[A-Z]?[a-z]+"; "g") | .length]
      | if length > 0 and (add / length) >= 3 then "identifier" else "random" end
    elif length >= 8 and test("[A-Za-z]") and test("[0-9]") then "random"
    else "other" end;
def shape:
  if . == null or . == "" then {length: "unknown", classes: "unknown", look: "unknown"}
  else {length: length_range, classes: classes, look: look} end;
def share($re): (map(select(test($re))) | length) / length;
# Guesses the kind of text from the tool, the name of the file read and the
# longest string of the output.
def text_kind:
  ([objects | (.file.filePath?, .filePath?) | strings][0] // "" | ascii_downcase | split("/") | last // "") as $name
  | ([.. | strings] | max_by(length) // "") as $text
  | [$text[0:65536] | split("\n")[] | .[0:300] | sub("^ *[0-9]+(\t|\u2192)"; "") | select(test("[^ \t\r]"))][0:400] as $lines
  | if $tool == "Grep" or $tool == "Glob" then "search"
    elif $lines == [] then "unknown"
    elif $name | test("^\\.env|\\.(env|ini|toml|ya?ml|properties|conf|cfg)$") then "env"
    elif $name | test("\\.(json|jsonl|ndjson|ipynb)$") then "json"
    elif $name | test("\\.(md|mdx|rst|adoc)$") then "prose"
    elif $name | test("\\.log$") then "log"
    elif $name | test("\\.(diff|patch)$") then "diff"
    elif $name | test("\\.([cm]?[jt]sx?|py|rb|go|rs|java|kts?|swift|[ch]|cc|cpp|hpp|cs|php|sh|bash|zsh|awk|jq|sql|lua|pl|scala|s?css|html|vue|svelte|tf|proto|gradle)$") then "source"
    elif any($lines[]; test("^(diff --git |@@ -[0-9]+(,[0-9]+)? \\+[0-9])")) then "diff"
    elif ($lines | share("^[ \t]*[{\\[].*[}\\]],?\r?$")) >= 0.8
         or ($lines[0] | test("^[ \t]*[{\\[][ \t\r]*$")) and ($lines | share("^[ \t]*(\"|[{}\\[\\]]|[-0-9])")) >= 0.8 then "json"
    # Before search results: `10:00:01` reads as a path and a line number too.
    elif ($lines | share("^[\\[(]?([0-9]{4}[-/][0-9]{2}[-/][0-9]{2}[T ])?[0-9]{2}:[0-9]{2}:[0-9]{2}|^[\\[(]?(TRACE|DEBUG|INFO|NOTICE|WARN|WARNING|ERROR|FATAL)\\b")) >= 0.4 then "log"
    elif ($lines | share("^[^ \t:]+:[0-9]+[:-]")) >= 0.6 then "search"
    elif ($lines | share("^[ \t]*(export )?[A-Za-z_][A-Za-z0-9_.-]*(=|: )[^=]*$")) >= 0.6
         and ($lines | share("[;{(,]\r?$")) < 0.2 then "env"
    elif ($lines | share("[;{}(),]\r?$|^[ \t]*(//|/\\*|\\*|#|import |from |def |class |function |const |let |var |return\\b|if |for |fn |pub |use |package |func |end$|fi$|done$|esac$)")) >= 0.3 then "source"
    elif ($lines | share("[^ 0-9=/]+( +[^ 0-9=/]+){4}")) >= 0.5 then "prose"
    else "unknown" end;
[inputs] as $d
| {time: now | floor, host: $host, tool: $tool, text: ($d[0] | text_kind)} as $base
| $d[2] as $secrets
| [$d[7:][] | select(type == "object" and has("stage"))] as $stages
| [$d[7:][] | select(type != "object" or (has("stage") | not)) | if type == "object" then .literal else . end] as $records
| (if $why != "" or $whole == "1" then []
   else
     ([if $d[1] == null then empty else $d[1] | .. | strings | marked_places($secrets | length) end]
      | group_by(.id)
      | map($secrets[.[0].id] as $s
            | (if ($s | type) == "string" then $s else $s.literal end) as $literal
            | {value: (if ($s | type) == "object" and $s.contextual == true
                       then $literal[($s.replacement | split("[REDACTED]")[0] | length):] else $literal end),
               family: ([range(0; $records | length) as $i | select($records[$i] == $literal)
                         | first($stages[] | select($i < .upto)) | .stage] | unique | join("+")
                        | if . == "" then "unknown" else . end),
               places: length, without_key: (map(select(.key | not)) | length)}))
     + ([(if $d[3] == null then empty else pass_places($d[3]; $d[4]; "pii") end),
         (if $d[5] == null then empty else pass_places($d[5]; $d[6]; "policy-pack") end)]
        | group_by([.family, .value])
        | map({value: .[0].value, family: .[0].family, places: length,
               without_key: (map(select(.key | not)) | length)}))
   end) as $values
| (if $why != "" or $whole == "1" then ["whole", (if $why == "" then "error" else $why end)]
   elif $values != [] then ["values", null]
   # The redactor masks every string past its own work limit.
   elif $secrets != [] then ["whole", "work"]
   elif $changed == "1" then ["other", null]
   else ["none", null] end) as [$masked, $reason]
| ({schema: 1, record: "output"} + $base + {masked: $masked, why: $reason}),
  ($values[] | {schema: 1, record: "value"} + $base + {family} + (.value | shape) + {places, without_key})
'

# Reads the variables redact_tool_output_response leaves: resp, out, secrets,
# the did_ flags, WHOLE_MASK_REASON and the mm_ copies.
mask_measure_record() {
  mm_dir=$(audit_directory create) || return 0
  case ${tool:-} in
    mcp__*) mm_tool=mcp ;;
    Write|Edit|MultiEdit|NotebookEdit|Bash|PowerShell|apply_patch|Read|NotebookRead|Grep|Glob|WebFetch|WebSearch|Agent|Task|Skill|Monitor|LSP|ListMcpResourcesTool|ReadMcpResourceTool|REPL|Eval|Poll)
      mm_tool=$tool ;;
    *) mm_tool=other ;;
  esac
  case "${AGENT_GUARD_HOOK_HOST:-}" in codex) mm_host=codex ;; *) mm_host=claude ;; esac
  mm_marked=null
  case "$conservative_done:$secrets" in
    1:*) secrets='[]' ;;
    0:'[]') ;;
    *)
      # The same redactor with a marker for each secret, so every place counts
      # as it was replaced, whether the Rust core or jq did it.
      mm_specs=$(printf '%s' "$secrets" | jq -c 'to_entries | map(
        "[\uE000\(.key)\uE001]" as $mark
        | .value | if type == "string" then {literal: ., replacement: $mark}
                   else .replacement |= (split("[REDACTED]") | join($mark)) end)') \
        && mm_marked=$(redact_tool_response_json "$resp" "$mm_specs") || return 0
      ;;
  esac
  mm_pack_out=null
  if [ "$did_pack" -eq 1 ]; then mm_pack_out=$out; else mm_pack_in=null; fi
  mm_changed=0
  [ "$out" = "$resp" ] || mm_changed=1
  mm_lines=$(printf '%s\n' "$resp" "$mm_marked" "$secrets" "$mm_pii_in" "$mm_pii_out" \
      "$mm_pack_in" "$mm_pack_out" "$mm_records" \
    | jq -ncr --arg tool "$mm_tool" --arg host "$mm_host" \
        --arg why "${WHOLE_MASK_REASON:-}" --arg whole "$conservative_done" --arg changed "$mm_changed" \
        "$MASK_MEASURE_JQ") || return 0
  # A shell writes up to 1 KiB in one call, which is what keeps the lines of
  # two hooks apart; a line here is under 300 bytes.
  AG_STATE_LOG_MAX_BYTES=$MASK_MEASURE_MAX_BYTES
  mm_batch=
  while IFS= read -r mm_line; do
    if [ $((${#mm_batch} + ${#mm_line})) -gt 1000 ]; then
      state_log_append "$mm_dir/$MASK_MEASURE_FILE" "$mm_batch" || return 0
      mm_batch=
    fi
    mm_batch="$mm_batch${mm_batch:+
}$mm_line"
  done <<EOF
$mm_lines
EOF
  state_log_append "$mm_dir/$MASK_MEASURE_FILE" "$mm_batch" || :
}

# Runs mask_measure_record, and at the time limit kills it with every process
# below it. Without ps only the shell that runs it is killed.
mask_measure_limited() {
  mask_measure_record &
  mm_job=$!
  (
    mm_sleep=
    trap '[ -z "$mm_sleep" ] || kill -TERM "$mm_sleep" 2>/dev/null; exit 0' TERM
    sleep "$MASK_MEASURE_SECONDS" &
    mm_sleep=$!
    wait "$mm_sleep" 2>/dev/null || exit 0
    # shellcheck disable=SC2046 # one argument per process
    kill -KILL $(ps -A -o pid= -o ppid= | awk -v job="$mm_job" '
      { below[$2] = below[$2] " " $1 }
      END {
        list[n = 1] = job
        for (i = 1; i <= n; i++) {
          print list[i]
          count = split(below[list[i]], found, " ")
          for (k = 1; k <= count; k++) list[++n] = found[k]
        }
      }')
  ) &
  mm_dog=$!
  wait "$mm_job"
  kill -TERM "$mm_dog"
  wait "$mm_dog"
}

# Input: the record's lines. A line that is not whole is left out.
# shellcheck disable=SC2016 # jq variables
MASK_MEASURE_SUMMARY_JQ='
def percent($n; $of): if $of == 0 then "-" else "\($n * 1000 / $of | round / 10)%" end;
def total(f): map(f) | add // 0;
def row: "| " + (map(tostring) | join(" | ")) + " |";
def table($title; $head; $rows): "", "### " + $title, "", ($head | row), ($head | map("---") | row), ($rows[] | row);
[inputs | fromjson? | select(type == "object" and .schema == 1)] as $all
| [$all[] | select(.record == "output")] as $outputs
| [$all[] | select(.record == "value")] as $values
| [$values[] | select(.family | split("+") | index("key-name"))] as $key
# The rows of a table over outputs, with the values of the same group.
| def rates(f):
    [$outputs | group_by(f) | sort_by(-length)[]
     | (.[0] | f) as $name | [$values[] | select(f == $name)] as $v
     | map(select(.masked == "values")) as $some | map(select(.masked == "whole")) as $whole
     | [$name, length, ($some | length), percent($some | length; length), ($whole | length),
        percent($whole | length; length), ($v | length), ($v | total(.places))]];
  def counts(f):
    [group_by(f) | sort_by(-length)[]
     | [(.[0] | f)[], length, total(.places), total(.without_key), percent(total(.without_key); total(.places))]];
  if $outputs == [] then "No records. AGENT_GUARD_MASK_MEASURE=on in ~/.config/agent-guard/settings turns them on."
  else
    ["checked outputs", "with masked values", "rate", "masked whole", "rate", "masked values", "places"] as $rate_head
    | ["values", "places", "places without a key name", "share"] as $count_head
    | "Checked outputs: \($outputs | length), \($all | map(.time) | min | todate) to \($all | map(.time) | max | todate)",
      table("Kind of text"; ["text"] + $rate_head; rates(.text)),
      table("Tool"; ["tool"] + $rate_head; rates(.tool)),
      table("Rule family"; ["family"] + $count_head; $values | counts([.family])),
      table("Values found by a key name"; ["text", "look"] + $count_head; $key | counts([.text, .look])),
      table("Shape of the values"; ["look", "characters", "length"] + $count_head; $values | counts([.look, .classes, .length])),
      table("Places one value replaced"; ["places", "values", "found by a key name"];
        [["1", 1, 1], ["2-4", 2, 4], ["5-9", 5, 9], ["10-49", 10, 49], ["50+", 50, infinite]]
        | map(. as [$name, $low, $high]
              | [$name] + ([$values, $key] | map(map(select(.places >= $low and .places <= $high)) | length)))),
      table("Outputs masked whole"; ["why", "outputs"];
        $outputs | map(select(.masked == "whole")) | group_by(.why) | sort_by(-length) | map([.[0].why, length]))
  end
'

mask_measure_summary() {
  # Without a file jq would read the terminal.
  set -- /dev/null
  if mm_dir=$(audit_directory); then
    for mm_file in "$mm_dir/$MASK_MEASURE_FILE.1" "$mm_dir/$MASK_MEASURE_FILE"; do
      [ ! -f "$mm_file" ] || set -- "$@" "$mm_file"
    done
  fi
  jq -nRr "$MASK_MEASURE_SUMMARY_JQ" "$@"
}

