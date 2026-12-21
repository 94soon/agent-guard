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
        jobs = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=os.cpu_count() or 1) as pool:
            for name, spec in functions.items():
                fn_dir = os.path.join(work, "fn-" + name)
                os.mkdir(fn_dir)
                subprocess.run(["sh", os.path.join(root, "tests", "helpers", "extract-functions.sh"), source, fn_dir,
                                name, *spec["bodies"]], check=True)
                for mode in spec.get("modes", [""]):
                    for locale in LOCALES:
                        jobs[(name, mode, locale)] = pool.submit(run, spec, mode, locale, inputs, work, fn_dir)
        for name, spec in functions.items():
            with open(os.path.join(out_dir, name + ".jsonl"), "w", encoding="utf-8") as table:
                for mode in spec.get("modes", [""]):
                    by_locale = [jobs[(name, mode, locale)].result() for locale in LOCALES]
                    for i, text in enumerate(inputs):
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
