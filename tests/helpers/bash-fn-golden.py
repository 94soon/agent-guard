"""Writes the golden tables of the shell functions the Rust core ports:

    python3 -I tests/helpers/bash-fn-golden.py OUTDIR [FUNCTION...]

OUTDIR/<function>.jsonl has one line per input (and mode): the function's
stdout, stderr, exit status and the globals it leaves, from /bin/sh with the
function bodies cut out of bin/agent-guard and bin/lib by extract-functions.sh
and the system awk and grep (PATH is /usr/bin:/bin). A line holds "out" when
every locale in LOCALES gave one result, and "by_locale" otherwise. A field
that is not UTF-8 is written as <field>_hex. Inputs are bash_parity.seeds and
GENERATED variations of them, or the row's own. Adding a function is adding a row to FUNCTIONS;
tests/bash-fn-golden.sh compares a fresh run with tests/fixtures/bash-fn.
"""
import concurrent.futures
import json
import os
import random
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

# The secret terms and qualifiers of secretish_env_values, and near misses.
TERMS = ["password", "passwd", "passphrase", "dbpass", "db_pass", "dbpassword", "db__pass", "secret", "secretkey",
         "secret_key", "token", "refresh_token", "sessionkey", "session_key", "apikey", "api_key", "api__key",
         "accesskey", "access_key", "privatekey", "private_key", "signingkey", "signing_key", "encryptionkey",
         "encryption_key", "credential", "client_secret", "bearer", "webhook", "_pat", "_pwd", "pat", "pwd",
         "key", "pass", "passwor", "secre", "toke", "path", "policy"]
QUALIFIERS = ("id ids value val hash b64 base64 hex enc encrypted encoded raw str string pem cert json prod "
              "production dev development staging stage test local old new current primary secondary backup main "
              "default 2 007 x name policy path url 1a idx values").split()


def env_names(seeds):
    rng = random.Random(3313)
    names = [p + t + s for t in TERMS for p, s in (("", ""), ("MY_", ""), ("x", ""), ("", "s"), ("", "_"))]
    names += [rng.choice(TERMS) + "_" + q for q in QUALIFIERS]
    for _ in range(1200):
        name = rng.choice(["", "", "A_", "_", "x", "2", "self_", "existingSecret_", "snapshotToken_",
                           "next_page_", "agent_guard_printenv_probe_"]) + rng.choice(TERMS)
        for _ in range(rng.randrange(4)):
            name += rng.choice(["_", "_", "_", "__", ""]) + rng.choice(QUALIFIERS)
        names.append(name.upper() if rng.randrange(2) else name)
    names += ["", "-x", "TOKEN-ID", "a.token", "$TOKEN", "TOKEN=1", "HOME TOKEN", "HOME PATH", "1TOKEN API_KEY"]
    return list(dict.fromkeys(names))


# Commands that write, or only name, the values of variables.
def writes(seeds):
    rng = random.Random(497)
    names = ["TOKEN", "API_KEY", "DB_PASSWORD_HASH", "HOME", "x", "1", "MY_SECRET", "GH_PAT", "note"]
    values = ["$N", "${N}", "\"$N\"", "\"x${N:-y}\"", "${N:+y}", "${N+y}", "${#N}", "${!N}", "'$N'", "\\$N", "$'$N'",
              "\"\\$N\"", "$$N", "$(echo $N)", "\"$(echo \"$N\")\"", "`echo $N`", "$((N+1))", "a=$N", "$@", "${}"]
    redirects = ["> f", ">> f", ">f", ">| f", "1> f", "&> f", "&>> f", "2> f", "3> f", ">&2", "2>&1", ">&3", ">& f",
                 ">&-", "> /dev/null", "2>/dev/null", "> /dev/stderr", "> /dev/tty", "> /dev/fd/2", "> \"a b\"",
                 ">/dev/null >f", "2>f >&2", "12>f >&12", "< f", "<<< $N", "> >(cat)", "> $N", "",
                 "01> f", "01>>f", "002>f >&02", "00> f", "| tee f", "| tee -a a b", "| tee", "| tee /dev/stderr",
                 "| tee -- -x", "| tee -a -- --out", "| tee -- -- f", "| \\tee f", "| \"tee\" f", "| t'e'e f",
                 "| /usr/bin/\"tee\" f", "| env \"tee\" f","| sudo tee \"a b\"", "| env tee 2>f", "| tee < f", "| tee <<< $N", "| tee >/dev/null \\\n f",
                 "| tee -a \\\n/dev/null", "| tee >(cat) f"]
    joins = ["; ", " | ", " |\n", " || ", " && ", " & ", "\n", " |& ", " # c\n", " \\\n"]
    wraps = ["{}", "( {} )", "{{ {}; }}", "if true; then {}; fi", "for i in 1; do {}; done", "while read l; do {}; done",
             "until false; do {}; done", "case x in x) {};; esac", "select i in a; do {}; done", "bash -c '{}'",
             "sh -c \"{}\"", "bash -ec '{}'", "zsh -lc \"{}", "eval '{}'", "eval \"{}\"", "ssh host '{}'",
             "trap \"{}\" EXIT", "watch '{}'", "su -c '{}' u", "sudo eval '{}'", "A=1 ssh h \"{}\"", "echo \"$({})\"",
             "T=$({})", "T=`{}`", "! {}", "test -n \"$({})\"", "[ -n x ] && {}", "[[ -n x ]] && {}", "/bin/bash -c '{}'",
             "cat <<EOF\n$({})\nEOF", "'eval' '{}'", "find . -exec sh -c '{}' \\;"]
    heredocs = ["cat <<EOF{r}\n{v}\nEOF", "cat <<'EOF'{r}\n{v}\nEOF", "cat <<\"EOF\"{r}\n{v}\nEOF",
                "cat <<\\EOF{r}\n{v}\nEOF", "cat <<-EOF{r}\n\t{v}\n\tEOF", "cat <<EOF{r}\n{v}", "cat << EOF{r}\n{v}\nEOF\necho",
                "cat <<A{r}; cat <<B\n{v}\nA\n{v}\nB"]

    def command():
        value = rng.choice(values).replace("N", rng.choice(names))
        redirect = rng.choice(redirects).replace("N", rng.choice(names))
        kind = rng.randrange(6)
        if kind == 0:
            return rng.choice(heredocs).format(r=" " + redirect, v=value)
        if kind == 1:
            return redirect + " echo " + value
        return rng.choice(["echo ", "printf %s ", "cat ", "test ", ""]) + value + " " + redirect

    out = []
    for _ in range(900):
        text = command()
        for _ in range(rng.randrange(3)):
            text += rng.choice(joins) + command()
        for _ in range(rng.choice([0, 0, 1, 1, 2])):
            text = rng.choice(wraps).format(text) + rng.choice(["", " " + rng.choice(redirects).replace("N", "x")])
        out.append(text)
    # Fragments in any order, for the states no grammar reaches.
    pieces = ["'", "\"", "\\", "`", "$", "(", ")", "{", "}", " ", " ", "\n", ";", "|", "&", ">", "<", "<<", "<<<", "#",
              "$(", "${", "-c", "-", "=", "sh ", "eval ", "ssh ", "if ", "fi", "case ", "esac", "test ", "EOF",
              "TOKEN", "2", "x", "/dev/null", "한"]
    out += ["".join(rng.choice(pieces) for _ in range(rng.randrange(2, 24))) for _ in range(700)]
    pieces += ["tee ", "| tee ", "0", "-a ", "--", "env ", "\\\n"]
    out += ["echo $TOKEN " + "".join(rng.choice(pieces) for _ in range(rng.randrange(2, 16))) for _ in range(500)]
    # Many names at once: the block lists them in awk's array order.
    for count in (2, 5, 12, 60, 110, 450):
        out.append("echo " + " ".join("$TOKEN_%d" % rng.randrange(10 * count) for _ in range(count)) + " > f")
    return list(dict.fromkeys(seeds + out))


# function: the bodies to cut out, the call (with $text and $mode), the modes
# it takes as $mode and the globals the call leaves. "inputs" replaces the
# seed inputs (it is given them). "cut" makes the function from the lines of
# check_bash_command between two markers.
SECRET_WRITE_BODIES = ["bash_shell_program_texts", "bash_file_write_env_names", "env_names_include_secretish",
                       "frame_plaintext_leaf", "secretish_env_values", "shell_words_marker", "shell_command_words",
                       "producer_signal_mark", "info"]
FUNCTIONS = {
    "shell_command_words": {"bodies": [], "call": 'shell_command_words "$text"'},
    "git_command_records": {"bodies": [], "call": 'git_command_records "$text" "$mode"', "modes": ["", "gate"]},
    "bash_join_quoted_words": {"bodies": [], "call": 'bash_join_quoted_words "$text"'},
    "bash_quoting_may_hide_name": {"bodies": [], "call": 'bash_quoting_may_hide_name "$text"'},
    "bash_pattern_copies": {"bodies": ["bash_quoting_may_hide_name", "bash_join_quoted_words"],
                            "call": 'bash_pattern_copies "$text"', "globals": ["pc_text"]},
    "shell_quoting_unmodelled": {"bodies": ["producer_signal_mark"], "call": 'shell_quoting_unmodelled "$text"'},
    "env_names_include_secretish": {"bodies": ["frame_plaintext_leaf", "secretish_env_values"],
                                    "call": "env_names_include_secretish $text", "inputs": env_names},
    "bash_shell_program_texts": {"bodies": ["shell_words_marker", "shell_command_words", "producer_signal_mark"],
                                 "call": 'bash_shell_program_texts "$text"', "inputs": writes},
    "bash_file_write_env_names": {"bodies": [], "call": 'bash_file_write_env_names "$text"', "inputs": writes},
    "secret_write_step": {"bodies": SECRET_WRITE_BODIES,
                          "cut": ("  sw_texts=$raw_cmd\n", "  # Run the deny-path check"),
                          "call": "raw_cmd=$text; PROGRAM=agent-guard; AGENT_GUARD_HOOK_HOST=$mode; (secret_write_step)",
                          "modes": ["claude", "codex"], "inputs": writes},
}


def extract(source, fn_dir, name, spec):
    names = ["check_bash_command" if "cut" in spec else name, *spec["bodies"]]
    subprocess.run(["sh", os.path.join(root, "tests", "helpers", "extract-functions.sh"), source, fn_dir, *names],
                   check=True)
    if "cut" not in spec:
        return
    whole = os.path.join(fn_dir, "check_bash_command.sh")
    with open(whole, encoding="utf-8") as f:
        text = f.read()
    os.remove(whole)
    start, end = (text.index(marker) for marker in spec["cut"])
    with open(os.path.join(fn_dir, name + ".sh"), "w", encoding="utf-8") as f:
        f.write("%s() {\n%s}\n" % (name, text[start:end]))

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
    own = {name: spec["inputs"](inputs) if "inputs" in spec else inputs for name, spec in functions.items()}
    source = os.environ.get("AGENT_GUARD_UNIT_SOURCE") or os.path.join(root, "plugins", "agent-guard", "bin", "agent-guard")
    work = tempfile.mkdtemp(prefix="agrg.", dir="/tmp")
    try:
        jobs = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=os.cpu_count() or 1) as pool:
            for name, spec in functions.items():
                fn_dir = os.path.join(work, "fn-" + name)
                os.mkdir(fn_dir)
                extract(source, fn_dir, name, spec)
                for mode in spec.get("modes", [""]):
                    for locale in LOCALES:
                        jobs[(name, mode, locale)] = pool.submit(run, spec, mode, locale, own[name], work, fn_dir)
        for name, spec in functions.items():
            with open(os.path.join(out_dir, name + ".jsonl"), "w", encoding="utf-8") as table:
                for mode in spec.get("modes", [""]):
                    by_locale = [jobs[(name, mode, locale)].result() for locale in LOCALES]
                    for i, text in enumerate(own[name]):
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
