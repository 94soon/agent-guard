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

# function: the bodies to cut out, the call (with $text and $mode), the modes
# it takes as $mode and the globals the call leaves.
FUNCTIONS = {
    "shell_command_words": {"bodies": [], "call": 'shell_command_words "$text"'},
    "git_command_records": {"bodies": [], "call": 'git_command_records "$text" "$mode"', "modes": ["", "gate"]},
    "bash_join_quoted_words": {"bodies": [], "call": 'bash_join_quoted_words "$text"'},
    "bash_quoting_may_hide_name": {"bodies": [], "call": 'bash_quoting_may_hide_name "$text"'},
    "bash_pattern_copies": {"bodies": ["bash_quoting_may_hide_name", "bash_join_quoted_words"],
                            "call": 'bash_pattern_copies "$text"', "globals": ["pc_text"]},
    "shell_quoting_unmodelled": {"bodies": ["producer_signal_mark"], "call": 'shell_quoting_unmodelled "$text"'},
    # Its input is a deny list, its output the cache file the store leaves.
    "deny_path_cache_store": {
        "bodies": ["deny_path_cache_complete", "producer_signal_seen", "deny_path_command_regex_set",
                   "deny_path_regex_fragment", "deny_path_shell_expanded_fragment", "deny_entry_chars",
                   "deny_entry_next_char", "deny_entry_char_is_alnum", "text_is_printable_ascii",
                   "deny_rules_by_character", "deny_path_spanning_component_alternatives",
                   "deny_path_pin_char_pattern", "deny_path_sx_concat", "deny_path_sx_prefixes",
                   "deny_path_sx_suffixes", "deny_path_char_hex_pattern", "deny_path_shell_expansion_char_pattern"],
        "call": ('{ printf %s "$text" >"$TMPDIR/list"; DENY_READ_PATHS=$TMPDIR/list dpc_file=$TMPDIR/cache AG_STATE_DIR=; '
                 'rm -f "$dpc_file"; deny_path_cache_store "$mode" && cat "$dpc_file"; }'),
        "modes": ["literal", "shell-expanded"],
        "inputs": lambda: deny_lists(),
    },
    # Against the bundled list, with the regex cache a run directory holds.
    "bash_matches_deny_path_mode": {
        "bodies": ["deny_path_cache_rules_out", "deny_path_cache_file", "deny_path_cache_store",
                   "deny_path_cache_complete", "deny_path_sx_reads_as_literal", "deny_path_command_regex",
                   "bash_shell_expanded_match_is_pinned", "deny_path_entry_pin_regex", "producer_signal_mark",
                   "producer_signal_seen", "text_pipe", "deny_path_command_regex_set",
                   "deny_path_regex_fragment", "deny_path_shell_expanded_fragment", "deny_entry_chars",
                   "deny_entry_next_char", "deny_entry_char_is_alnum", "text_is_printable_ascii",
                   "deny_rules_by_character", "deny_path_spanning_component_alternatives",
                   "deny_path_pin_char_pattern", "deny_path_sx_concat", "deny_path_sx_prefixes",
                   "deny_path_sx_suffixes", "deny_path_char_hex_pattern", "deny_path_shell_expansion_char_pattern"],
        "setup": ('DENY_READ_PATHS=$BUNDLED AG_STATE_DIR= AGENT_GUARD_RUNDIR=$TMPDIR GREP_TEXT_FILE= '
                  'DENY_PATH_CACHE_ID= DENY_PATH_RUNDIR_CACHE=on DENY_PATH_SX_LITERAL_LIST='),
        "call": 'bash_matches_deny_path_mode "$text" "$mode"',
        "modes": ["literal", "shell-expanded"],
        "globals": ["deny_path_report", "deny_path_regex"],
        "inputs": lambda: match_texts(),
    },
    "bash_command_sources_script": {
        "bodies": ["git_command_records", "git_command_records_to", "producer_signal_mark"],
        "call": 'bash_command_sources_script "$text"',
        "inputs": lambda: cwd_texts(),
    },
    "bash_command_may_rebase_relative_paths": {
        "bodies": ["git_command_records", "git_command_records_to", "producer_signal_mark",
                   "bash_command_sources_script", "cwd_inert_argument", "bash_cwd_change"],
        "call": 'bash_command_may_rebase_relative_paths "$text" "$mode"',
        "modes": ["", "echo"],
        "inputs": lambda: cwd_texts(),
    },
    "bash_command_rebase_target": {
        "bodies": ["git_command_records", "git_command_records_to", "producer_signal_mark",
                   "bash_command_sources_script", "cwd_inert_argument", "bash_cwd_change",
                   "bash_command_may_rebase_relative_paths"],
        "call": 'bash_command_rebase_target "$text" "$mode"',
        "modes": ["", "echo"],
        "inputs": lambda: cwd_texts(),
    },
    # Against the bundled list, in an empty directory with HOME unset.
    "candidate_matches_deny": {
        "bodies": ["candidate_deny_verdict", "deny_match_counts_characters", "text_is_printable_ascii",
                   "deny_wildcard_rules_match", "deny_rules_by_character", "candidate_parent_matches_deny",
                   "candidate_matches_raw_deny", "candidate_has_default_env_exception", "candidate_is_allowed",
                   "candidate_is_env_source_module", "deny_pattern_allows_env_exception"],
        "setup": "DENY_READ_PATHS=$BUNDLED DENY_READ_PATHS_CUSTOM=0 DENY_SCAN_FAILED=0",
        "call": 'candidate_matches_deny "$text"',
        "inputs": lambda: deny_names(),
    },
    "bash_strip_allowed_tokens": {
        "bodies": ["git_command_records", "git_command_records_to", "producer_signal_mark",
                   "shell_command_words", "shell_command_words_to", "shell_words_marker", "shell_words_append",
                   "shell_words_print", "bash_command_sources_script", "cwd_inert_argument", "bash_cwd_change",
                   "bash_command_may_rebase_relative_paths", "bash_command_rebase_target",
                   "env_exception_literal_shell_token", "env_exception_pathspec_token",
                   "bash_env_exception_path_is_safe", "normalize_path", "resolve_path", "candidate_matches_deny",
                   "candidate_deny_verdict", "deny_match_counts_characters", "text_is_printable_ascii",
                   "deny_wildcard_rules_match", "deny_rules_by_character", "candidate_parent_matches_deny",
                   "candidate_matches_raw_deny", "candidate_has_default_env_exception", "candidate_is_allowed",
                   "candidate_is_env_source_module", "deny_pattern_allows_env_exception"],
        "setup": "DENY_READ_PATHS=$BUNDLED DENY_READ_PATHS_CUSTOM=0 DENY_SCAN_FAILED=0",
        "call": 'bash_strip_allowed_tokens "$text"',
        "inputs": lambda: cwd_texts() + token_texts(),
    },
}


# Names on both sides of every template, source-module and deny-list rule.
def deny_names():
    stems = [".env", "env", ".envrc", "envrc", "app.env", "app.envrc", ".flaskenv", ".dev.vars", "example",
             ".env.local", "env.d", "config.env", "x", "", "id", ".env.a"]
    markers = ["example", "sample", "template", "dist", "tpl", "tmpl", "default", "local"]
    names = [s + j + m for s in stems for j in ".-_" for m in markers]
    names += [p + s for p in ["example", "sample", "template", ".example", ".sample", ".template", "a"]
              for s in [".env", ".envrc", ".env.local"]]
    names += [s + "." + e for s in stems + ["env.server", "a.env.b.c", "env.a.b", ".env.spec"]
              for e in ["ts", "py", "swift", "kts", "json", "tsx.bak"]]
    with open(os.path.join(root, "plugins", "agent-guard", "config", "deny-read-paths.txt"), encoding="utf-8") as f:
        rules = [line for line in f.read().split("\n") if line and not line.startswith("#")]
    names += [r.replace("*", fill) for r in rules for fill in ["", "a", ".example", "x/y"]]
    dirs = ["", "/", "a/", "/a/", "a.env/", ".ssh/", "local.env/sub/", "//", "é/"]
    some = [".env", ".env.example", "sample.env", "env.ts", "config", "credentials", "id_rsa", "é.pem", "a.pem"]
    return list(dict.fromkeys(names + [d + n for d in dirs for n in some]))


# One command for each way a token can, or cannot, be read as a literal name.
def token_texts():
    names = [".env.example", "./.env.sample", "~/.env.example", "'~/.env.example'", "~u/.env.example",
             "a~/.env.example", "'.env.example'", "\".env.example\"", "'.env.ex''ample'", ".env.\"example\"",
             "\"$d/.env.example\"", "'$d/.env.example'", "\\.env.example", "*.env.example", ".env.exampl?",
             "[.]env.example", "{a,.env.example}", "$(x).env.example", "file://.env.example",
             "file:///r/.env.example", "' .env.example'", "'a;.env.example'", "a|.env.example",
             "':(glob).env.example'", "\":(literal).env.example\"", "':(literal)a/env.ts'", "':(top).env.example'",
             "':(glob)*.env.example'", ":(glob).env.example", "':!.env.example'", "env.d.ts", ".env",
             "a.env/.env.example", ".ssh/config.example", "--file=.env.example", "''", "'"]
    shapes = ["cat %s", "cat %s .env", "cd ./s && cat %s", "cd $d && cat %s", "cat /a/%s && cd s",
              "git -C /r diff -- %s", "cat\n%s\n", "cat %s\nls", "%s", "cat 'a\nb' %s"]
    return [shape % name for shape in shapes for name in names]


def seeds_and_variations():
    seeds = bash_parity.seeds(root)
    known = set(seeds)
    return seeds + [c for c in bash_parity.generate(seeds, GENERATED) if c not in known]


# One text for each way a command names, or hides, a change of directory.
def cwd_texts():
    changes = [
        "cd /a", "cd ./a", "cd a", "cd ..", "cd /a/../b", "cd ./a/..", "cd -P /a", "cd ~", "cd ~/a", "cd =a",
        "cd +1", "cd a*", "cd {a,b}", "cd >log /a", "cd", "cd ;", "pushd /a", "popd", "chroot /a sh",
        "/usr/bin/cd /a", "env -C /a ls", "env -C/a ls", "env --chdir=/a ls", "env --chdir /a ls",
        "tar -C /a -x", "git -C /a log", "git -C/a log", "git commit -C HEAD", "make -C /a",
        "ninja -C /a", "cmake -C /a", "sudo -D /a ls", "sudo -D/a ls", "sudo -C 3 ls", "ls -C", "grep -C 3 x",
        "find . -execdir ls ;", "x -execdir=y", "x --directory=/a", "x --directory /a", "git a/-C b",
        "sudo a/-D b", "env a/--chdir=/a", "a/-execdir", "eval 'cd /a'", "sh -c \"cd /a && ls\"",
        "echo 'cd /a'", "'a b'", "'cd\r/a'", ". ./s.sh", "source s", "A=1 . s", "command . s",
        "builtin source s", "eval . s", "time . s", "! . s", "ls . s", "ls; . s", "ls | source s",
        "1A=1 . s", "(. s)", "echo $HOME", "echo \"$a b\"", "printf %s $x", "echo $(cd /a)",
        "echo ${x@P}", "echo $[1]", "echo `cd`", "echo a$", "ls $x", "'echo' $x", "ls; echo $x",
        "ls & echo $x", "echo \\& $x", "echo a/'&' $x", "cat \"$f\"", "cd \"$d\"", "cd $d", "cd /a && cd /b", "cd /a; git -C /b log",
    ]
    return seeds_and_variations() + changes + ["ls && " + c for c in changes] + [c + " && cat x" for c in changes]


# Every sixteenth seed (each loop over the entries costs a process per entry) and
# one text for each shape the two modes and the pin check read apart.
def match_texts():
    return bash_parity.seeds(root)[::16] + [
        "ls -la", "cat .env", "cat config/.env.local", "cat .e[n]v", "cat .e?v", "cat .e*", "cat ~/.n*",
        "cat .*v", "cat $'.e\\x6ev'", "grep '(.*?)' x", "sed 's/\\.[^.]*$//' x", "cat *.p8", "cat key.p?",
        "cat *", "cat .?*", "cat id_[r]sa", "cat ~/.ssh/i*", "cat .aws/cred*", "ls *.json", "cat a.pem",
        "cat ?????.pem", "cat .[e]nv", "cat /proc/1/environ", "cat /proc/*/envi*", "cat .npm?c",
        "cat [.]env", "div[id*=\"x\"]", "cat .env é", "cat .e\u00a0v", "cat é/.env", "echo a\\ b .np*",
        "cat x\t.env\r", "cat .\\x65nv", "cat .e[n\n]v",
    ]


# The bundled deny list, and lists with the shapes it does not hold.
def deny_lists():
    with open(os.path.join(root, "plugins", "agent-guard", "config", "deny-read-paths.txt"), encoding="utf-8") as f:
        bundled = f.read()
    entries = [
        "*", "**", "a", ".a", "a/b", "/a", "a/", "a//b", ".", "..", "-", "_", "0", "9z", "A.B", "~/x",
        ".?env", "id_[a-z]", "a{1,2}b", "x+y", "a^b$c", "p(q)r", "s|t", "back\\slash", "has space", "j]k[",
        ".*", "*.", "a*b*c", ".x*/y*.z", "*/*", "/*/", "d/.e/f*", "--/..", "@%,=:", "#kept/out", "...a...",
        "ab/*.cd", "*ab", "ab*", ".ab/cd.ef/gh", "é.pem", "키*", "tab\tentry",
    ]
    return [bundled, "", "# only a comment\n\n", "no-newline", "# c\n\nfirst\n#x\nlast\n",
            "\n".join(entries) + "\n"] + [e + "\n" for e in entries]

# Reads each input from a file, so its bytes (a trailing newline too) stay
# as they are, and writes what the call did next to it.
DRIVER = r"""
for f in "$FN"/*.sh; do . "$f"; done
PRODUCER_SIGNAL_FILE= PRODUCER_SIGNAL_STUCK=
%(setup)s
i=0
while [ "$i" -lt "$COUNT" ]; do
  text=$(cat "$CASES/$i"; printf x)
  text=${text%%x}
  mode=$MODE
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
        "setup": spec.get("setup", ":"),
        "capture": "; ".join(f'printf \'%s\' "${{{n}-}}" >"$OUT/$i.{n}"' for n in names) or ":",
    }
    env = {"PATH": "/usr/bin:/bin", "TMPDIR": base, "FN": fn_dir, "CASES": cases, "OUT": out,
           "COUNT": str(len(inputs)), "MODE": mode,
           "BUNDLED": os.path.join(root, "plugins", "agent-guard", "config", "deny-read-paths.txt")}
    if locale != "unset":
        env["LC_ALL"] = locale
    # An empty directory: a function that looks a relative name up finds none.
    subprocess.run(["/bin/sh", "-c", driver], env=env, check=True, cwd=base)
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
    source = os.environ.get("AGENT_GUARD_UNIT_SOURCE") or os.path.join(root, "plugins", "agent-guard", "bin", "agent-guard")
    work = tempfile.mkdtemp(prefix="agrg.", dir="/tmp")
    try:
        jobs = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=os.cpu_count() or 1) as pool:
            for name, spec in functions.items():
                fn_dir = os.path.join(work, "fn-" + name)
                os.mkdir(fn_dir)
                subprocess.run(["sh", os.path.join(root, "tests", "helpers", "extract-functions.sh"), source, fn_dir,
                                name, *spec["bodies"]], check=True)
                spec["run_inputs"] = spec["inputs"]() if "inputs" in spec else inputs
                for mode in spec.get("modes", [""]):
                    for locale in LOCALES:
                        jobs[(name, mode, locale)] = pool.submit(run, spec, mode, locale, spec["run_inputs"], work, fn_dir)
        for name, spec in functions.items():
            with open(os.path.join(out_dir, name + ".jsonl"), "w", encoding="utf-8") as table:
                for mode in spec.get("modes", [""]):
                    by_locale = [jobs[(name, mode, locale)].result() for locale in LOCALES]
                    for i, text in enumerate(spec["run_inputs"]):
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
