"""Writes the golden tables of the shell functions the Rust core ports:

    python3 -I tests/helpers/bash-fn-golden.py --list | OUTDIR [FUNCTION...]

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
                 ">/dev/null >f", "2>f >&2", "12>f >&12", "< f", "<<< $N", "> >(cat)", "> $N", ""]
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

# The git gate's functions call each other, so they take the whole libraries.
# RECORDS splits the gate records of $text into "$@", one field a record.
# The CLI runs them under dash on macOS, which reads a `case` pattern as
# bytes; bash /bin/sh reads it by the locale.
GATE = {"shell": "/bin/dash", "libs":["git-gate.sh", "shell-words.sh", "bash-paths.sh", "data-shell-names.sh"],
        "bodies": ["producer_signal_mark", "producer_signal_seen", "text_pipe"],
        "assignments": ["AWK_RECORD_SEPARATOR", "DEFAULT_WORD_MARK"],
        # A git whose command lists do not change with the runner's.
        "path": os.path.join(here, "golden-git") + ":/usr/bin:/bin"}
RECORDS = """set -f; r=$(git_gate_records "$text"); IFS='
'; set -- $r; unset IFS; """
WRAPPERS = "env sudo doas nice time xargs timeout stdbuf ionice flock chroot nsenter caffeinate exec command"
PREDICATES = """for w; do v=${w#?}; b=
for p in git_option_takes_value git_stops_at_option git_runs_past_option is_assignment_token is_git_config_env_name \
  mentions_git_config_env mentions_git_target_env is_git_gate_wrapper git_gate_wrapper_operands git_gate_inert_head \
  git_gate_doc_head git_gate_text_head git_gate_code_runner git_word_file_name git_config_skips_hooks git_env_skips_hooks; do
  if "$p" "$v"; then b=${b}1; else b=${b}0; fi
done
if git_redirect_word "$w"; then b=$b$git_redir_bare; else b=$b-; fi
printf '%s %s\\n' "$b" "$(git_reason_word "$v")"
done"""
WRAPPER_OPTIONS = """for w; do v=${w#?}; case $v in -*) ;; *) continue ;; esac
for name in %s; do
  if wrapper_option_takes_value "$name" "$v"; then t=1; else t=0; fi
  printf '%%s %%s %%s\\n' "$t" "$wrapper_value_option" "$wrapper_value_glued"
done; done""" % WRAPPERS
# The functions that read the records of a command, one call for all of them,
# so the records are made once. git_arg_record is is_git_commit_or_push's; with
# no variable to read, it leaves the record.
RECORD_READERS = """git_arg_record() { git_arg=$1; }; git_child_code=0 git_args_set=' '
printf 'stage\\n'; git_commit_stage_records "$@"
if git_add_is_forced "$@"; then printf 'add 1\\n'; else printf 'add 0\\n'; fi
for sub in commit push; do for s in 0 1; do git_hooks_off=0 git_split_hooks=0 git_spec=$s git_split_c=$s
git_words_skip_hooks "$sub" "$@"; printf 'skip %s%s\\n' "$git_hooks_off" "$git_split_hooks"; done; done
[ $# -eq 0 ] || shift
for p in git_unknown_head_args_safe git_config_sets_hooks; do if "$p" "$@"; then printf 1; else printf 0; fi; done
git_redirects_ahead "$@"; printf ' %s\\n' "$git_redir_n"
shell_cd_home=/h shell_cd_home_known=1 shell_cd_cdpath=0
o=$(shell_cd_target "$@"); printf 'cd %s %s\\n' "$?" "$o"
for name in sh eval; do o=$(shell_command_code "$name" "$@"); printf '%s %s %s\\n' "$name" "$?" "$o"; done
for name in su script watch; do if git_gate_sh_runner_code "$name" "$@"; then printf '%s 0 %s\\n' "$name" "$gsc_code"; else printf '%s 1\\n' "$name"; fi; done"""
def env_commands(seeds):
    """Commands the gate reads HOME, CDPATH or GIT_DIR for."""
    written = ["cd ~ && git commit -m x", "cd ~/repo; git push", "cd repo && git commit -m x", "cd ./repo && git push",
               "cd /tmp && git commit -m x", "sudo git commit -m x", "doas git push", "env -i git commit -m x",
               "env -u GIT_DIR git push", "git commit -m x", "D=~/r; git -C $D commit -m x",
               "D=$HOME/r; git -C $D push", "D=${HOME}/r && $D commit", "HOME=/o; cd ~ && git commit -m x",
               "(cd sub) && git commit -m x", "cd sub || git push"]
    return written + [s for s in seeds if re.search(r"\b(cd|pushd|sudo|doas|env)\b|~|HOME", s) and s not in written]


GATE_FUNCTIONS = {
    "is_git_hook_bypass": {"call": 'is_git_hook_bypass "$text"'},
    # is_git_commit_or_push under the variables of the hook's own environment
    # that it reads; the table of that name has HOME=/h and no other.
    "git_gate_env": {"call": 'case $MODE in gitdir) export GIT_DIR=/x ;; cdpath) export CDPATH=/y ;; '
                             'nohome) unset HOME ;; relhome) HOME=h ;; esac; is_git_commit_or_push "$text" /',
                     "modes": ["gitdir", "cdpath", "nohome", "relhome"], "inputs": env_commands},
    "git_gate_records": {"call": 'gate_child_code=; git_gate_records "$text"; printf \'child\\n\'; '
                                 'gate_child_code=1; git_gate_records "$text"'},
    # The walk reads them only for a command that holds a `$`.
    "git_gate_command_vars": {"call": 'case $text in *\'$\'*) git_gate_command_vars "$text" '
                                      '"$(git_gate_records "$text")" | LC_ALL=C sort ;; esac'},
    "is_git_commit_or_push": {"call": 'is_git_commit_or_push "$text" /'},
    "git_gate_fallback_scan": {"call": RECORDS + 'cmd=$text git_fb_found=0 git_fb_flag=0 git_skip_state=; '
                               'git_gate_fallback_scan 0 "$@"; printf \'%s %s\' "$git_fb_found" "$git_fb_flag"'},
    "default_word_mark": {"call": 'default_word_mark "$text"'},
    "git_option_takes_value": {"call": RECORDS + WRAPPER_OPTIONS + "\n" + PREDICATES},
    "git_commit_stage_records": {"call": RECORDS + RECORD_READERS},
    "git_alias_lookup": {"call": 'git_alias_lookup ZZ / "" "-c\nalias.zz=${text%%\n*}" ""'},
}
FUNCTIONS.update({name: {**GATE, **spec} for name, spec in GATE_FUNCTIONS.items()})


def extract(source, fn_dir, name, spec):
    libs = spec.get("libs", [])
    for lib in libs:
        shutil.copy(os.path.join(os.path.dirname(source), "lib", lib), fn_dir)
    # A function of a library comes with it.
    own = [] if libs else ["check_bash_command" if "cut" in spec else name]
    subprocess.run(["sh", os.path.join(root, "tests", "helpers", "extract-functions.sh"), source, fn_dir,
                    *own, *spec["bodies"]], check=True)
    if "assignments" in spec:
        subprocess.run(["sh", os.path.join(root, "tests", "helpers", "extract-assignments.sh"), source,
                        fn_dir, *spec["assignments"]], check=True)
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
  { %(call)s; } >"$OUT/$i.o" 2>"$OUT/$i.e"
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
    # HOME is a fixed name that holds nothing: git reads no user configuration.
    env = {"PATH": spec.get("path", "/usr/bin:/bin"), "TMPDIR": base, "FN": fn_dir, "CASES": cases, "OUT": out,
           "COUNT": str(len(inputs)), "MODE": mode, "HOME": "/h", "PROGRAM": "agent-guard"}
    if locale != "unset":
        env["LC_ALL"] = locale
    subprocess.run([spec.get("shell", "/bin/sh"), "-c", driver], env=env, check=True)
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
    if sys.argv[1:] == ["--list"]:
        print(*sorted(FUNCTIONS), sep="\n")
        return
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
