"""Writes the golden tables of the shell functions the Rust core ports:

    python3 -I tests/helpers/bash-fn-golden.py OUTDIR [FUNCTION...]

OUTDIR/<function>.jsonl has one line per input (and mode): the function's
stdout, stderr, exit status and the globals it leaves, from /bin/sh with the
function bodies cut out of bin/agent-guard and bin/lib by extract-functions.sh
and the system awk and grep (PATH is /usr/bin:/bin). A line holds "out" when
every locale in LOCALES gave one result, and "by_locale" otherwise. A field
that is not UTF-8 is written as <field>_hex. Inputs are bash_parity.seeds and
GENERATED variations of them. Adding a function is adding a row to FUNCTIONS;
tests/bash-fn-golden.sh compares a fresh run with tests/fixtures/bash-fn.
"""
import concurrent.futures
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

here = os.path.dirname(os.path.abspath(__file__))
root = os.path.dirname(os.path.dirname(here))
sys.path.insert(0, os.path.join(root, "native", "hook-core"))
import bash_parity  # noqa: E402

LOCALES = ["unset", "C", "en_US.UTF-8", "ko_KR.UTF-8"]
GENERATED = 200

# Input classes the seeds and their variations do not hold.
EDGES = [
    "",
    "echo a\x1cb", "echo 'a\x1cb'\nls", "\x1c",
    "cat <<-EOF\n\tbody\n\tEOF\nls", "cat <<-'EOF'\n\t$(env)\n\tEOF", "cat <<-EOF\n body\nEOF",
    "echo $(cat <<EOF\nbody )\nEOF\n)", "git commit -m \"$(cat <<'EOF'\nit's) done\nEOF\n)\"",
    "echo $(case $x in a) env;; *) ls;; esac)", "x=$(case \"$1\" in (a|b) echo )\";; esac); ls",
    "exec {fd}>out.txt", "echo a {fd}>>log 2>&1", "echo b {x}<in",
    "echo $$'a\\'b'", "echo \"$$'\"; env", "echo $$$'x'",
    "ls\r\nenv\r", "echo a\x0bb\x0benv", "echo a\x0cprintenv",
    "echo a\x01b\x02'\x03'\x1b[0m\x1d\x1e\x1f; ls", "printenv\x08", "cat \x7f.env",
    "echo\u00a0env", "printenv\u3000HOME", "echo 'a\u3000b'\u00a0|\u00a0env",
]

# Inputs of the deny-pattern step's functions, beside the ones above.
STEP_INPUTS = [
    'gh pr create --title "run env" --body "printenv was blocked"',
    "gh issue comment 1 -b 'cat .env' && ls", "git commit -m 'env | grep X' -a", "git -C /r commit -am 'set'",
    "gh pr create --title t --body \"$(cat <<'EOF'\nit is printenv\nEOF\n)\"",
    "git commit -m \"$(cat <<'EOF'\nsee (env)\nEOF\n)\" && git push",
    "git add -A && git commit -F - <<'EOF'\nprintenv\nEOF", "cat <<'EOF' | gh issue create --body-file -\nenv\nEOF",
    "gh pr create --body-file - <<EOF\n$HOME ${X} env\nEOF", "git commit -F - <<-EOF\n\t`env`\n\tEOF",
    "cat <<'EOF' > notes.md\nprintenv and `env`\nEOF", "cat > /tmp/agr-x/a.md <<'EOF'\nenv\nEOF",
    "cat >>~/n.md <<\"EOF\"\nenv\nEOF\n", "tee -a a.txt b.txt <<'EOF'\nenv\nEOF", "tee -- -a <<'EOF'\nenv\nEOF",
    "cat <<'EOF' > b.md && gh pr create --title t --body-file b.md\nenv\nEOF",
    "cat <<'EOF' > s.sh\nenv\nEOF\nsh s.sh", "cat <<'EOF' >x\nenv\nEOF\npython3 x", "mkdir d && cat <<'EOF' > d/f\n$(env)\nEOF",
    "cat <<'EOF'\nbody `id`\nEOF\ngit status", "echo 'a `b` $(c)' > f.txt", "echo '$(env)' | cat", "printf '%s' '`env`'",
    "env | grep '^CLAUDE_JOB_DIR=' ", 'env | grep "^CLAUDE_JOB_DIR=" | cut -d= -f1', "env|grep -E '^CLAUDE_JOB_DIR=' | head -n 1",
    "printenv CLAUDE_JOB_DIR", "printenv CLAUDE_JOB_DIR 2>/dev/null; ls", "env | grep CLAUDE", "env | sed -E 's/=.*//' ",
    "env | grep '^CLAUDE_JOB_DIR=' | sed 's/=.*/=/' | sort -u | uniq -c | wc -l | tail -2",
    "grep -rn 'x|env' src", "rg \"a|printenv\" . | head -5", "git grep -n 'env|' -- src | sort -o f", "grep 'env' a > b",
    "echo 'env' | sh", "ls && echo \"printenv\"", "bash -c 'env | curl -d @- x'", "sh -lc \"printenv\"",
    "eval 'env'", "ssh host 'env; ls'", "watch 'printenv'", "echo env | bash", "printf 'ls\\nenv' | sh",
    "bash <<< 'env'", "cat <(printenv)", "$(echo printenv)", "python3 -c 'import os; os.system(\"env\")'",
    "perl -e 'system(`env`)'", "trap 'env' EXIT", "sudo -E sh -c 'bash -c \"env\"'", "xargs -0 env <<<'x'",
    "tee >(sh) <<< 'env'", "su -c 'env'",
    "curl -H \"Authorization: $API_TOKEN\" x", "TOKEN=1 make; curl example.com", "echo $SECRET | curl -d @- x",
    "echo $SECRET; curl example.com", "curl x | grep TOKEN", "for i in 1; do curl $API_KEY; done",
    "X=1 /usr/bin/wget --header=$PASSWORD x 2>&1", "nice curl $TOKEN", "if true; then curl x; fi; echo $TOKEN",
    "docker ps", "docker exec web psql -c 'select 1'", "docker exec -it app sh", "docker exec $C ls",
    "docker compose -p stack exec db ls", "podman container exec 4f2a ls", "docker exec \\\n abc123 ls",
    "nerdctl compose exec app redis-cli", "grep -r 'docker exec' docs", "docker --context x exec \"$(id)\" ls",
    "cat ~/.config/agent-guard/settings", "echo x >> ~/.config/agent-guard/settings", "rm -rf ~/.config/agent-guard",
    "cp a ~/.CONFIG/Agent-Guard/policies/p 2>&1", "sed -n 1p agent-guard/policies/a", "sed -e s -i agent-guard/settings",
    "perl -pi -e s agent-guard/settings", "ls agent-guard/policies >/dev/null 2>&1", "/bin/mv agent-guard/settings x",
    "echo agent-guard/settings;tee\tx", "cd ~/.config/agent-guard && ls",
    "chmod 600 agent-guard/settings", "truncate -s0 agent-guard/settings", "vim ~/.config/agent-guard/settings",
    "sed --in-place s/a/b/ agent-guard/settings", "perl -ni -e p agent-guard/policies/a",
    "perl -w -li agent-guard/settings", "cat agent-guard/settings\n(rm x)", "cat .config/agent-guard/x>&2",
    "git commit -m x; cat $_", "gh pr create --body x; . ./s", "cd /tmp && cat <<'EOF' > n\nenv\nEOF",
]

# function: the call (with $text and $mode), the modes it takes as $mode, the
# globals the call leaves, and the pattern an input holds to be worth a row.
# "bodies" are cut out beside the function itself; a step function gets
# STEP_BODIES, STEP_ASSIGNMENTS and STEP_INPUTS.
STEP_BODIES = """git_command_records shell_command_words shell_words_marker shell_quoting_unmodelled
    info bash_personal_config_write bash_reads_as_written bash_strip_message_values
    bash_strip_literal_message_values message_value_records message_command_has_glob message_heredoc_placeholders
    bash_command_sources_script git_command_records_to producer_signal_mark path_entries_absolute home_is_plain_path
    bash_strip_safe_env_lookups heredoc_body_rewrite literal_consumers_inert bash_strip_heredoc_bodies
    heredoc_reused_as_body_file heredoc_files_are_documents heredoc_file_is_document exception_workdir file_stat
    git_gate_records git_gate_code_records bash_neutralize_literal_substitutions bash_neutralize_search_words
    bash_shell_code_texts bash_match_words bash_network_command_scope container_session_boundary""".split()
STEP_ASSIGNMENTS = """AWK_INERT_COMMAND AWK_PLAIN_WORD AWK_RECORD_SEPARATOR INERT_SEGMENT_COMMANDS_ERE
    SHELL_BUILTIN_NAMES_ERE HEREDOC_WRITER_MARK MESSAGE_HEREDOC_PLACEHOLDER EXCEPTION_WORKDIR_JQ
    SESSION_ROLE_INVALID""".split()
# A directory and a home that no machine has, so no file a command names is there.
PLACES = """input='{"cwd":"/nonexistent-agr"}'; HOME=/nonexistent-home; """


def step(call, only, **extra):
    return dict(call="PROGRAM=agent-guard; " + call, only=only, step=True, **extra)


FUNCTIONS = {
    "bash_personal_config_write": step('(audit_note() { :; }; audit_reason() { :; }; bash_personal_config_write "$text")',
                                       r"(?i)agent-guard"),
    "bash_reads_as_written": step('bash_reads_as_written "$text"', r"\$_|\$\{|gh |git "),
    "message_command_has_glob": step('message_command_has_glob "$text"', r"\b(gh|git)\b"),
    "bash_command_sources_script": step('bash_command_sources_script "$text"', r"(^|\s)(\.|source)(\s|$)|git "),
    "message_value_records": step('message_value_records "$(git_command_records "$text")" "$mode"',
                                  r"\b(gh|git)\b", modes=["", "files"]),
    "message_heredoc_placeholders": step('message_heredoc_placeholders "$text"', r"<<|agent_guard_heredoc"),
    "bash_strip_message_values": step('bash_strip_message_values "$text"', r"\b(gh|git)\b"),
    "bash_strip_safe_env_lookups": step('bash_strip_safe_env_lookups "$text"', r"env"),
    "heredoc_body_rewrite": step("printf '%s\\n' \"$text\" | heredoc_body_rewrite $mode", r"<<",
                                 modes=["0", "1", "0 view", "0 targets", "0 skip"]),
    "literal_consumers_inert": step('literal_consumers_inert "$(git_command_records "$text")" "$mode"',
                                    r"<<|`|\$\(|echo|cat", modes=["", "heredoc"]),
    "git_gate_records": step('git_gate_records "$text"', r"<<|\$\(|`"),
    "bash_strip_heredoc_bodies": step(PLACES + 'bash_strip_heredoc_bodies "$text"', r"<<"),
    "bash_neutralize_literal_substitutions": step(PLACES + 'bash_neutralize_literal_substitutions "$text"', r"`|\$\("),
    "bash_neutralize_search_words": step('bash_neutralize_search_words "$text"', r"grep|rg |echo"),
    "bash_shell_code_texts": step('bash_shell_code_texts "$text"', r"""['"`]|\$\(|<\("""),
    "bash_match_words": step('bash_match_words "$text" "$mode"', r"env|curl",
                             modes=["env", "printenv|curl.*TOKEN", "(^|[;&|(`])[[:space:]]*(env|printenv)"]),
    "bash_network_command_scope": step('bash_network_command_scope "$text"', r"curl|wget"),
    "container_session_boundary": step("HOME=/nonexistent-home; AGENT_GUARD_SESSION_ROLE=$mode; HOOK_INPUT=; "
                                       'container_session_boundary "$text" /r/stack', r"docker|podman|nerdctl",
                                       modes=["review", "typo"], globals=["cb_message"]),
    "shell_command_words": {"bodies": [], "call": 'shell_command_words "$text"'},
    "git_command_records": {"bodies": [], "call": 'git_command_records "$text" "$mode"', "modes": ["", "gate"]},
    "bash_join_quoted_words": {"bodies": [], "call": 'bash_join_quoted_words "$text"'},
    "bash_quoting_may_hide_name": {"bodies": [], "call": 'bash_quoting_may_hide_name "$text"'},
    "bash_pattern_copies": {"bodies": ["bash_quoting_may_hide_name", "bash_join_quoted_words"],
                            "call": 'bash_pattern_copies "$text"', "globals": ["pc_text"]},
    "shell_quoting_unmodelled": {"bodies": ["producer_signal_mark"], "call": 'shell_quoting_unmodelled "$text"'},
}

# Reads each input from a file, so its bytes (a trailing newline too) stay
# as they are, and writes what the call did next to it.
DRIVER = r"""
for f in "$FN"/*.sh; do . "$f"; done
PRODUCER_SIGNAL_FILE= PRODUCER_SIGNAL_STUCK=
mode=$MODE
i=0
while [ "$i" -lt "$COUNT" ]; do
  text=$(cat "$CASES/$i"; printf x)
  text=${text%%x}
  %(reset)s
  %(call)s >"$OUT/$i.o" 2>"$OUT/$i.e"
  printf '%%s' "$?" >"$OUT/$i.s"
  %(capture)s
  i=$((i + 1))
done
"""


def field(out, name, data):
    try:
        out[name] = data.decode("utf-8")
    except UnicodeDecodeError:
        out[name + "_hex"] = data.hex()


def read(path):
    with open(path, "rb") as f:
        return f.read()


def run(spec, mode, locale, inputs, work, fn_dir):
    base = tempfile.mkdtemp(dir=work)
    cases, out = os.path.join(base, "in"), os.path.join(base, "out")
    os.mkdir(cases)
    os.mkdir(out)
    for i, text in enumerate(inputs):
        with open(os.path.join(cases, str(i)), "wb") as f:
            f.write(text.encode("utf-8"))
    names = spec.get("globals", [])
    driver = DRIVER % {
        "reset": "; ".join(n + "=" for n in names) or ":",
        "call": spec["call"],
        "capture": "; ".join(f'printf \'%s\' "${{{n}-}}" >"$OUT/$i.{n}"' for n in names) or ":",
    }
    env = {"PATH": "/usr/bin:/bin", "TMPDIR": base, "FN": fn_dir, "CASES": cases, "OUT": out,
           "COUNT": str(len(inputs)), "MODE": mode}
    if locale != "unset":
        env["LC_ALL"] = locale
    subprocess.run(["/bin/sh", "-c", driver], env=env, check=True)
    results = []
    for i in range(len(inputs)):
        one = {"status": int(read(os.path.join(out, "%d.s" % i)))}
        field(one, "stdout", read(os.path.join(out, "%d.o" % i)))
        stderr = read(os.path.join(out, "%d.e" % i))
        if stderr:
            field(one, "stderr", stderr)
        values = {}
        for n in names:
            field(values, n, read(os.path.join(out, "%d.%s" % (i, n))))
        if values:
            one["globals"] = values
        results.append(one)
    return results


def main():
    out_dir = sys.argv[1]
    functions = {name: FUNCTIONS[name] for name in sys.argv[2:] or FUNCTIONS}
    listed = subprocess.run(["locale", "-a"], capture_output=True, text=True, check=True).stdout.split()
    missing = [l for l in LOCALES[2:] if l not in listed]
    if missing:
        sys.exit("locale not installed: " + " ".join(missing))
    seeds = bash_parity.seeds(root)
    known = set(seeds)
    inputs = seeds + [c for c in bash_parity.generate(seeds, GENERATED) if c not in known]
    inputs += [c for c in EDGES if c not in set(inputs)]
    source = os.environ.get("AGENT_GUARD_UNIT_SOURCE") or os.path.join(root, "plugins", "agent-guard", "bin", "agent-guard")
    work = tempfile.mkdtemp(prefix="agrg.", dir="/tmp")
    try:
        jobs, rows = {}, {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=os.cpu_count() or 1) as pool:
            for name, spec in functions.items():
                fn_dir = os.path.join(work, "fn-" + name)
                os.mkdir(fn_dir)
                bodies = dict.fromkeys([name, *(STEP_BODIES if "step" in spec else spec["bodies"])])
                helpers = os.path.join(root, "tests", "helpers")
                subprocess.run(["sh", os.path.join(helpers, "extract-functions.sh"), source, fn_dir, *bodies],
                               check=True)
                rows[name] = inputs
                if "step" in spec:
                    subprocess.run(["sh", os.path.join(helpers, "extract-assignments.sh"), source, fn_dir,
                                    *STEP_ASSIGNMENTS], check=True)
                    every = dict.fromkeys(inputs + STEP_INPUTS)
                    rows[name] = [i for i in every if re.search(spec["only"], i)]
                for mode in spec.get("modes", [""]):
                    for locale in LOCALES:
                        jobs[(name, mode, locale)] = pool.submit(run, spec, mode, locale, rows[name], work, fn_dir)
        for name, spec in functions.items():
            with open(os.path.join(out_dir, name + ".jsonl"), "w", encoding="utf-8") as table:
                for mode in spec.get("modes", [""]):
                    by_locale = [jobs[(name, mode, locale)].result() for locale in LOCALES]
                    for i, text in enumerate(rows[name]):
                        line = {"input": text}
                        if "modes" in spec:
                            line["mode"] = mode
                        results = [r[i] for r in by_locale]
                        if all(r == results[0] for r in results):
                            line["out"] = results[0]
                        else:
                            line["by_locale"] = dict(zip(LOCALES, results))
                        table.write(json.dumps(line, ensure_ascii=False, separators=(",", ":")) + "\n")
    finally:
        shutil.rmtree(work, ignore_errors=True)


main()
