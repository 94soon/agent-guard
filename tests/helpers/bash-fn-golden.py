"""Writes the golden tables of the shell functions the Rust core ports:

    python3 -I tests/helpers/bash-fn-golden.py --list | --stale | OUTDIR [FUNCTION...]

--stale runs no function: it names each table in tests/fixtures/bash-fn whose
inputs are not the ones a run would use now.

OUTDIR/<function>.jsonl has one line per input (and mode): the function's
stdout, stderr, exit status and the globals it leaves, from /bin/sh with the
function bodies cut out of bin/agent-guard and bin/lib by extract-functions.sh
and the system awk and grep (PATH is /usr/bin:/bin). A line holds "out" when
every locale in LOCALES gave one result, and "by_locale" otherwise. A field
that is not UTF-8 is written as <field>_hex. Inputs are bash_parity.seeds,
variations of some of them and EDGES, or the row's own. Adding a function is adding a row to FUNCTIONS;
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
VARIED = 12  # one seed in so many gets a varied copy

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
# A quoted here-document body longer than the 512 characters the tokenizers
# read at a time and the 1000 the word joiner holds, with a protected name at
# its start, middle and end, and one body that is a single word.
BODY = ['k: "alpha", m: \'beta\', n: "gamma",'] * 32
EDGES += ["cat > out.js <<'EOF'\n%s\nEOF\nnode check.js" % "\n".join(BODY[:at] + ["cat .env"] + BODY[at:])
          for at in (0, 16, 32)]
EDGES += ["cat > out.js <<'EOF'\n%s\nEOF\nnode check.js" % ('{"k":"alpha",' * 90)]
# Code in the body, which only an unquoted delimiter lets the shell run, and
# commands of more than the 32 records the git gate reads first.
CODE = 'const f = (a) => a[0] ? `x${a}` : "\\n"; /* v * 2 */\n'
EDGES += [head % (CODE + line + CODE) for line in ("`cat .env`\n", "`git commit -n`\n", "$(tool $x push)\n")
          for head in ("cat > out.js <<EOF\n%sEOF\nnode out.js", "cat > out.js <<'EOF'\n%sEOF\nnode out.js",
                       "cat > tool <<'EOF'\n%sEOF\n./tool")]
EDGES += ["tool " + "y " * n + "git commit -n; ls" for n in (28, 29, 30, 31, 60)]
EDGES += ["{git" + ",{a,b}" * n + "} commit; ls" for n in (5, 6, 12)] + ["{ " + "a; " * 40 + "git push; }"]
# Every form of a variation, whichever the sample holds, on two commands of which
# each row that takes only some inputs takes one.
FORMS = []
for command in ('echo "$X" \\{a,b}; git push; cat .env | jq .a; curl x; docker exec c ls', "cat <<EOF\n$(git push)\nEOF\nls"):
    FORMS += [form.format(command) for form in bash_parity.WRAPPERS + bash_parity.SEPARATORS]
    FORMS += [command.replace("push", "pu%ssh" % dollar) for dollar in bash_parity.DOLLARS]
    FORMS += [bash_parity.variant(random.Random(i), command) for i in range(60)]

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

# What a deny-pattern step function is cut out with.
STEP_BODIES = """git_command_records shell_command_words shell_words_marker shell_quoting_unmodelled
    info bash_personal_config_write bash_reads_as_written bash_strip_message_values
    bash_strip_literal_message_values message_value_records message_command_has_glob message_heredoc_placeholders
    bash_command_sources_script git_command_records_to producer_signal_mark path_entries_absolute home_is_plain_path
    bash_strip_safe_env_lookups heredoc_body_rewrite literal_consumers_inert bash_strip_heredoc_bodies
    heredoc_reused_as_body_file heredoc_files_are_documents heredoc_file_is_document exception_workdir file_stat
    git_gate_records git_gate_body_records git_gate_code_records bash_neutralize_literal_substitutions bash_neutralize_search_words
    bash_shell_code_texts bash_match_words bash_network_command_scope container_session_boundary
    command_text_as_bytes""".split()
STEP_ASSIGNMENTS = """AWK_INERT_COMMAND AWK_PLAIN_WORD AWK_RECORD_SEPARATOR INERT_SEGMENT_COMMANDS_ERE
    SHELL_BUILTIN_NAMES_ERE HEREDOC_WRITER_MARK MESSAGE_HEREDOC_PLACEHOLDER EXCEPTION_WORKDIR_JQ
    SESSION_ROLE_INVALID""".split()
# A directory and a home that no machine has, so no file a command names is there.
PLACES = """input='{"cwd":"/nonexistent-agr"}'; HOME=/nonexistent-home; """


def step(call, only, more=(), **extra):
    """A step function's row: it takes the STEP_INPUTS and the seed inputs that hold `only`, and `more`."""
    def inputs(seeds):
        return [i for i in dict.fromkeys(seeds + STEP_INPUTS) if re.search(only, i)] + list(more)
    return dict(call="PROGRAM=agent-guard; " + call, bodies=STEP_BODIES, assignments=STEP_ASSIGNMENTS,
                inputs=inputs, **extra)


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
                 "| tee -- -x", "| tee -a -- --out", "| tee -\\- -x", "| $'t\\x65e' f", "| $'\\x74ee' f", "| $'t\\145e' f", "| $'/usr/bin/t\\x65e' f",
                 "| $'env' $'t\\x65e' f", "| tee $'\\x2d\\x2d' -x", "| tee -$'-' -x", "| tee -$\"-\" -x",
                 "| tee $'/dev/null'", "| tee $\"/dev/stderr\"", "| grep $'a\\n' f", "| \"$C\" f", "| env X=$Y tee", "| a$B f",
                 "| env -i tee f","| $'tee' f", "| $\"tee\" f", "| env $'tee' f", "| $'env' tee f","| tee -- -- f", "| \\tee f", "| \"tee\" f", "| t'e'e f",
                 "| /usr/bin/\"tee\" f", "| env \"tee\" f","| sudo tee \"a b\"", "| env tee 2>f", "| tee < f", "| tee <<< $N", "| tee >/dev/null \\\n f",
                 "| tee -a \\\n/dev/null", "| tee >(cat) f",
                 "| te\\\ne f", "| \"te\"\\\ne f", "| env te\\\ne f", "| \\\ntee f", "| tee -\\\n- -x", "| tee /dev/nu\\\nll",
                 "| {tee,f}", "| t{e,}e f", "| /usr/bin/te[e] f", "| /usr/bin/t?e f", "| tee -{-,} -x", "| ~/bin/tee f",
                 "| X=$(a) tee f", "| X=1 tee f", "| 2>/dev/null tee f", "| eval tee f", "| builtin tee f", "| busybox tee f",
                 "| nice -n 5 tee f", "| nice -n5 grep $N f", "| sudo -u root tee f", "| sudo -Eu root tee f",
                 "| sudo --user root tee f", "| sudo --user=root tee f", "| doas -u root tee f", "| env -u X A=1 tee f",
                 "| env -S 'tee f'", "| env -C d tee f", "| timeout -s KILL 5 tee f", "| timeout 5 grep \"$P\" f",
                 "| flock l tee f", "| taskset 1 tee f", "| chroot / tee f", "| ionice -c 2 tee f", "| nsenter -t 1 tee f",
                 "| caffeinate -w 1 tee f", "| exec -a x tee f", "| time -o t tee f", "| stdbuf -o L tee f",
                 "| xargs -n 1 tee f", "| xargs grep \"$P\" f", "| xargs -I{} printf %s \"$P\" {}", "| command -p tee f",
                 "| command grep \"$P\" f", "| [ -n x ]", "| \"$D/bin/env\" true f", "| \"$D/tee\" f",
                 "| \"${C:+/usr/bin/tee}\" f", "| t$X", "| $C f", "| ${C} f", "| $(echo tee) f", "| `echo tee` f",
                 "| env $C f", "| sudo -u $U tee f", "| tee f $N", "| \"$C\" f <<< $N", "| \"$C\" f < <(echo $N)"]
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
        kind = rng.randrange(7)
        if kind == 6:
            return rng.choice(["case \"N\" in x) echo;; esac", "if \"$C\" \"N\" f; then :; fi",
                               "\"$P\" x.py \"N\""]).replace("N", "$" + rng.choice(names))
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


def exception_inputs(seeds):
    words = ["!*.env", "'!a.env'", "'!a b'", "!{a,b}", "'!{a,b}'", "!a\\b", "!$x", "!.env;cat",
             ":!*.env", ":^.env", "':(exclude)*.env'", "'!x\ny'", "env.ts", "src/env.js", "'foo env.ts'"]
    return list(dict.fromkeys([s for s in seeds if s.startswith(("echo ", "printf ", "rg ", "git "))] +
                              [p + w for p in ("rg -g ", "rg --iglob=", "sudo rg --glob ", "git diff -- ",
                               "git log -- ", "git --literal-pathspecs diff -- ", "cat ", "echo ", "printf %s ",
                               "git commit -m ") for w in words] +
                              ["echo 'use env.ts now'", "echo 'go > now' > f", "echo 'go' >> f", "echo 'go' | cat",
                               "git commit -m 'edit src/env.js, again'", "printf '%s' 'x env.ts'"]))


def cat_inputs(_):
    paths = [".env", "./.env", "x/../.env", "~/.env", "~other/.env", "-x.env", "-", "a.env b.env",
             "a.env\n", "'x.env'", "$f.env", "x+.env", "x@y.env", "x~.env", "일.env", "ordinary", ""]
    return [prefix + path for prefix in ("cat ", "  cat\t", "cat -- ", "cat -n ", "/bin/cat ", "cat")
            for path in paths]


def masked_inputs(_):
    return [
        "a.env\nPORT=1234\n", "a.env\n# note\nexport NAME=one\n\n", "a.env\nPORT='one two'\n",
        "a.env\nPORT=one\nPORT=two\n", "a.env\nbroken", "a.env\n", "a.envrc\nPORT=1234\n",
        "a.json\n{}", 'a.json\n{"port":1234,"list":[false,null,"one"]}', "a.json\n{",
        "a.yaml\nport: 1234\n", "a.yml\nnested:\n  port: 1234\n", "a.yaml\nname: |\n  one\n",
        "a.ini\n[section]\nport=1234\n", "a.cfg\n; note\nport=1234\n", "a.conf\nname = abc",
        ".npmrc\nkey:value\n", "a.cnf\nport=1234\n", "plain.txt\nPORT=1234\n", "a.env\n한글=값\n",
    ]


def path_outcomes(_):
    rows = ["%s %s %s %s" % (status, mode, report, view)
            for status in (0, 1, 2, 3, 4) for mode in ("block", "mask", "bad")
            for report in ("none", "matched") for view in ("none", "0")]
    return rows + ["0 mask matched %s" % n for n in range(10, 16)]


def read_inputs(seeds):
    prefixes = ["", "f=a; ", "f=a; f+=b; ", "f=a; cd x; ", "f=a; export f=b | true; ", "f=a b=$f; ",
                "f=a; f=x ", "f=a; unset f; ", "IFS=x; f=a; ", "f='a b'; ", "f=a; read f; "]
    reads = ['cat "$f"', "cat $f", 'cat "$f/file"', "cat $PWD", "cat $(pwd)", 'cat "$x" "$f"',
             'grep -ef -f"$f" x', "rg -g $f x $f", "sed -i '' -e x $f", 'jq --arg a "$f" . "$f"',
             "cp $f x", "cp x $f", "cp -t d $f", "xxd a $f", "echo 2<$f", "cat<$f", "cat <(cat $f)",
             "echo $(cat $f)", "env -S 'cat $f'", "timeout -s x 1 cat $f", "sh -c 'cat $f'", 'eval "cat $f"',
             "for i in a b; do cat $i $f; done", "for i in *.x; do cat $i; done", 'cat <<EOF\n$(cat $f)\nEOF',
             'cat <<EOF\n$(cat\ncat "$f")\nEOF', "cat <<'EOF'\n$(cat $f)\nEOF", 'cat <<-EOF\n$F\n\tEOF']
    more = ["x=a; cat $x; cat $unknown", "cat " + "$(" * 9 + "cat $x" + ")" * 9, "cat $f\x1c",
            "f=HIT; cat $unknown $f", "f=ERROR; echo $(cat $f)", "f=HIT; echo $(cat $f)", "cat $a\\\nb"]
    rng = random.Random(3315)
    bindings = ["f=one", "export f=two", "f+=x", "f=(a b)", "read f", 'printf -v f x', "f[1]=x",
                "unset $name", "local f", "f=$x", "f=a x=$f", "x=$f", "f='a b'", "cd .", "g() { :; }"]
    wrappers = ["{}", "({})", "if true; then {}; fi", "for f in a b; do {}; done",
                "for f in a -f; do {}; done", "sudo -u x {}", 'echo "$({})"', "bash -ec '{}'"]
    options = ['rg -ef --file="$f"', "grep -f$f a", 'jq --slurpfile name "$f" .',
               'sed -i.bak -e s/x/y/ "$f"', "source x $f", "awk -F: x $f", "cat $f/$x", "cat $x/$f",
               "cat $f 2>&1", "cp x $f -t dir", 'cat "$f" <"$x"', 'cat "$f" >"$x"']
    for _ in range(400):
        prefix = "".join(rng.choice(bindings) + rng.choice(["; ", "; ", " && ", " | ", " & ", " "])
                         for _ in range(rng.randrange(1, 5)))
        more.append("f=init; " + prefix + rng.choice(wrappers).format(rng.choice(reads + options)))
    return list(dict.fromkeys([s for s in seeds if "$" in s or "\x60" in s] +
                              [p + r for p in prefixes for r in reads] + more))


def search_inputs(seeds):
    words = ["rg -g .env .", "rg -f .env", "grep -e .env input", "grep -r .env dir", "git grep .env",
             "gh cache list --key .env", "cat .env", "cp file .env", "tee .env", "touch .env", "mv a .env",
             "find . -name .env", "cat >.env", "rg '한글' .env", "rg .env >out", "cat -n .env .env.local"]
    return [prefix + w for prefix in ["", "cd sub && ", "echo hi | ", "exec ", 'cd "$dir"; '] for w in words]


def program_inputs(seeds):
    programs = ["jq '.key'", "jq '.env.HOME'", "jq '\".env.example\"'", "jq 'include \".env\"'",
                "awk '/\\.key$/ {print}'", "awk '/a/ {getline x}'", "sed 's/\\.key$/x/'", "sed 'r .env'",
                "perl -pe 's/\\.p8$//'", "python -c 'print(row.key)'", "python -c 'print(x.endswith(\".p8\"))'",
                "python -c 'open(\".env\")'", "node -e 'row.key()'", "node -e 'console.log(process.env)'",
                "node -e 'console.log(\"env.ts\")'", "rg '.env' input", "echo 'a.key()'", "echo 'env.get()'",
                "echo 'x.key() y.key()'", "echo 'a.env.x()'"]
    return [p + w for p in ["", "cd sub && ", 'cd "$dir"; ', "cd ~/sub && "] for w in programs]


def path_inputs(seeds):
    paths = [".env", ".env.local", ".env.example", "env.ts", "env.json", ".e'n'v",
             r".e\nv", ".e{n,x}v", "a.key", ".e[n]v", ".e?v", ".e*v", r"$'.e\x6ev'", "README.md"]
    return [p + w for p in ["cat ", "echo ", "rg -F ", "ls README && cat "] for w in paths] + [
        'f=.env; cat "$f"', 'f=README; cat "$f"', 'cat "$f"', 'cat "$(echo x)"',
        'f=.e; f+=nv; cat "$f"', 'f=.e; cat "${f}nv"', 'f=.e; f+=nv; cat "$unknown" "$f"',
        'python -c \'print(row.key)\'', 'node -e \'x.key()\'', 'node -e \'console.log("env.ts")\'',
        "jq '.env' file", "sed 's/\\.key/x/' file", "cat .env .env .env .env", "sh -c 'cat .e{n,x}v'",
        "cat .e{1..9999}v", "node -e 'console.log(process.env.NAME)'", "cat .e\\\nnv", "cat .e''nv",
        r"\sed -e 's/a.key/b/' -e 's/c.e$'\x41'nv/d/' src/a.ts"] + bash_parity.REQUESTS


def mover_inputs(seeds):
    moves = ["cp a b", "mv -f x out", "mkdir -p tmp", "cp a ./grep", "mv a ../file", "cp x /dir",
             "mkdir -p {one,two}", "cp -r a .env", "mv \"$name\" out", "cp x f; mv a b"]
    return [m + tail for m in moves for tail in ["; grep .key file", " && rg .env", "; cd dir",
                                                  " | cat", " && gh issue list", " && printf x\n"]]


def pipeline_inputs(seeds):
    parts = ["jq '.key'", "jq -r '.env.X' input", "jq -f .key", "jq --arg a \"$f\" '.key'",
             "jq '.env | .key' | cat", "jq '.env' | xargs jq", "jq '.env' | sh", "jq '.key' >file",
             "sed -n 's/\\.key$//p'", "sed -e 's/x/.env/'", "jq '.env\n| .key'", "gojq .key",
             "gh api repos/{owner}/{repo} --jq '.key'", "gh pr view 1 -q '.key' | cat", "gh pr list --jq=.key",
             "gh pr list --template '{{.key}}'", "gh api x --jq '.key' | sh", "gh run list -q '.key' >x",
             "gh cac\\he lis''t --json key -q '.[].key' | head",
             "gh cache list -q '.key'", "gh issue list -q '.env' | while read x; do echo \"$x\"; done"]
    return list(dict.fromkeys([s for s in seeds if "jq" in s or "gh " in s and " -q " in s] +
                              [p + w for p in ["", "echo x | ", "echo hi; ", "source file; ", "cd sub && "] for w in parts] +
                              ["for f in a b; do jq '.key' \"$f\"; done", "jq '.key' | jq '.env'", "jq() { cat; }; jq '.key'",
                               "sed -e 's/a.key/b/' -e 's/c/d/'", "sed --expression 's/a.key/b/' -f file"]))


def member_inputs(seeds):
    words = ["jq 'env.NAME'", "jq '.env.NAME'", "jq --arg v x 'env.NAME'", "jq -f 'env.NAME'",
             'jq "env.NAME"', "eval jq 'env.NAME'", "jq 'env.NAME' | cat", "echo $(jq 'env.NAME')",
             "node -e 'process.env.NAME'", "node -e 'import.meta.env.HOME'", "echo 'Bun.env.TEST'",
             "node -e 'Deno.env.get(\"k\")'", "cat process.env.NAME", "node -e 'Deno.env.toObject()'",
             "python -c 'row[\"key\"]'", "python -c 'open(a[\"secret\"])'", "jq '.[\"x\"]'",
             "awk 'a[\"s\"]'", "echo '${a[\"s\"]}'", "sh -c 'a[\"s\"]'"]
    return [p + w for p in ["", "cd sub; ", 'cd "$d" && ', "echo ok | "] for w in words]


def brace_inputs(seeds):
    words = ["{n,x}", "{a,b}{1,2}", "{,x,}", "{a,{b,c}}", "{{a,b}}", "{a,{b,c}", "{a,{b,c}}{d,e}",
             "{n..p}", "{Z..a}", "{z..A..-3}", "{+1..03}", "{-02..02}", "{7..0..0}", "{1..64}", "{1..65}",
             "{0..10000..2}", "{1..2..}", "{a..2}", "{1..'2'}", "{a\\,b}", "{'a,b',x}", "{a,$(echo {x,y})}",
             '"{a,b}"', r"\{a,b}", "${f:-{n,x}}", "$'{a,b}'", "{a,한}", "{a,b}" * 13, "x" * 4096 + "{1..64}"]
    wraps = ["cat .e%sv", 'echo "$(cat %s)"', "cat <(cat %s)", "cat %s; # {x,y}", "echo `cat %s`",
             "cat <<-'EOF'\n\t%s\n\tEOF\ncat {a,b}", "cat <<%s\n{1,2}\n", "echo '%s'"]
    return list(dict.fromkeys([s for s in seeds if "{" in s] + [w % t for w in wraps for t in words]))


def quote_inputs(seeds):
    parts = [r"\[", r"\[x\]", r"\[x | ]", r"\[; echo \[x]", "a # ]", "a\nb", "a\\\nb", "\\'", '"a b"',
             "$(a b)", "£한", "<(a b)", "`a b`", "${x y}", "a\tb", "a\\", "\\\\", "$$'a b'"]
    escapes = ["x6e", "x0", "x", "u006e", "Uffffffff", "156", "200", "000", "777", "cA", "c", "n", "?", "q"]
    return list(dict.fromkeys([s for s in seeds if "\\" in s or "$'" in s] +
                              [w % p for w in ["cat %s", "'%s'", '"%s"', "$'%s'", 'echo "$(cat %s)"'] for p in parts] +
                              ["cat .e$'\\" + e + "v' tail" for e in escapes]))


# function: the bodies to cut out beside it, the call (with $text and $mode),
# the modes it takes as $mode and the globals the call leaves. "assignments"
# are top-level variables to cut out too, "inputs" replaces the seed inputs (it
# is given them), "cut" makes the function from the lines of check_bash_command
# between two markers.
SECRET_WRITE_BODIES = ["bash_shell_program_texts", "bash_file_write_env_names", "env_names_include_secretish",
                       "frame_plaintext_leaf", "secretish_env_values", "shell_words_marker", "shell_command_words",
                       "producer_signal_mark", "info"]
SEARCH = {
    "shell": "/bin/dash", "libs": ["bash-paths.sh", "shell-words.sh", "git-gate.sh",
                                   "data-inert-commands.sh", "data-shell-names.sh"],
    "bodies": ["producer_signal_mark", "gh_cache_builtin"], "assignments": ["AWK_INERT_COMMAND"],
    "inputs": search_inputs,
}
FUNCTIONS = {
    "bash_strip_non_read_operands": {**SEARCH, "call": 'bash_strip_non_read_operands "$text"'},
    "bash_strip_tracked_file_operands": {**SEARCH, "call": 'bash_strip_tracked_file_operands "$text"'},
    "bash_strip_program_text": {
        **SEARCH, "inputs": program_inputs, "call": 'bash_strip_program_text "$text"',
        "bodies": SEARCH["bodies"] + ["normalize_path", "resolve_path"],
        "setup": "DENY_READ_PATHS=$BUNDLED DENY_READ_PATHS_CUSTOM=0 DENY_SCAN_FAILED=0",
    },
    "bash_strip_empty_calls": {**SEARCH, "inputs": program_inputs, "call": 'bash_strip_empty_calls "$text"'},
    "bash_file_mover_segments": {**SEARCH, "inputs": mover_inputs, "call": 'bash_file_mover_segments "$text"'},
    "bash_neutralize_jq_field_names": {**SEARCH, "inputs": pipeline_inputs,
                                       "call": 'bash_neutralize_jq_field_names "$text"'},
    "bash_neutralize_jq_env_members": {**SEARCH, "inputs": member_inputs,
                                       "call": 'bash_neutralize_jq_env_members "$text"'},
    "bash_neutralize_runtime_globals": {**SEARCH, "inputs": member_inputs,
                                       "call": 'bash_neutralize_runtime_globals "$text"'},
    "shell_neutralize_quoted_brackets_for_policy": {**SEARCH, "inputs": member_inputs,
                                                   "call": 'shell_neutralize_quoted_brackets_for_policy "$text"'},
    "bash_personal_config_write": step('(audit_note() { :; }; audit_reason() { :; }; bash_personal_config_write "$text")',
                                       r"(?i)agent-guard"),
    "bash_reads_as_written": step('bash_reads_as_written "$text"', r"\$_|\$\{|gh |git "),
    "message_command_has_glob": step('message_command_has_glob "$text"', r"\b(gh|git)\b"),
    "message_value_records": step('message_value_records "$(git_command_records "$text")" "$mode"',
                                  r"\b(gh|git)\b", modes=["", "files"]),
    "message_heredoc_placeholders": step('message_heredoc_placeholders "$text"', r"<<|agent_guard_heredoc"),
    "bash_strip_message_values": step('bash_strip_message_values "$text"', r"\b(gh|git)\b"),
    "bash_strip_safe_env_lookups": step('bash_strip_safe_env_lookups "$text"', r"env"),
    "heredoc_body_rewrite": step("printf '%s\\n' \"$text\" | heredoc_body_rewrite $mode", r"<<",
                                 modes=["0", "1", "0 view", "0 targets", "0 skip"]),
    "literal_consumers_inert": step('literal_consumers_inert "$(git_command_records "$text")" "$mode"',
                                    r"<<|`|\$\(|echo|cat", modes=["", "heredoc"]),
    "bash_strip_heredoc_bodies": step(PLACES + 'bash_strip_heredoc_bodies "$text"', r"<<"),
    "bash_neutralize_literal_substitutions": step(PLACES + 'bash_neutralize_literal_substitutions "$text"', r"`|\$\("),
    "bash_neutralize_search_words": step('bash_neutralize_search_words "$text"', r"grep|rg |echo"),
    "bash_shell_code_texts": step('bash_shell_code_texts "$text"', r"""['"`]|\$\(|<\("""),
    "bash_match_words": step('bash_match_words "$text" "$mode"', r"env|curl",
                             modes=["env", "printenv|curl.*TOKEN", "(^|[;&|(`])[[:space:]]*(env|printenv)"]),
    "bash_network_command_scope": step('bash_network_command_scope "$text"', r"curl|wget"),
    "container_session_boundary": step("HOME=/nonexistent-home; AGENT_GUARD_SESSION_ROLE=$mode; HOOK_INPUT=; "
                                       'container_session_boundary "$text" /r/stack', r"docker|podman|nerdctl",
                                       ["echo 'é 한글'; docker exec web psql -l", "docker exec 웹 \\\n ls '한글'",
                                        "docker exec $C ls '한글'"],
                                       modes=["review", "typo"], globals=["cb_message"]),
    "shell_command_words": {"bodies": [], "call": 'shell_command_words "$text"'},
    "git_command_records": {"bodies": [], "call": 'git_command_records "$text" "$mode"', "modes": ["", "gate"]},
    "bash_join_quoted_words": {"bodies": [], "call": 'bash_join_quoted_words "$text"'},
    "bash_quoting_may_hide_name": {"bodies": [], "call": 'bash_quoting_may_hide_name "$text"'},
    "bash_pattern_copies": {"bodies": ["bash_quoting_may_hide_name", "bash_join_quoted_words"],
                            "call": 'bash_pattern_copies "$text"', "globals": ["pc_text"]},
    "shell_quoting_unmodelled": {"bodies": ["producer_signal_mark"], "call": 'shell_quoting_unmodelled "$text"'},
    "bash_strip_echo_literal_text": {"bodies": [], "inputs": exception_inputs,
                                     "call": 'bash_strip_echo_literal_text "$text"'},
    "bash_strip_request_sentence_end": {"bodies": [], "inputs": lambda _: bash_parity.REQUESTS,
                                        "call": 'bash_strip_request_sentence_end "$text"'},
    "bash_strip_exclusion_operands": {
        "shell": "/bin/dash", "libs": ["bash-paths.sh", "shell-words.sh", "git-gate.sh"],
        "bodies": ["producer_signal_mark"], "inputs": exception_inputs,
        "call": 'bash_strip_exclusion_operands "$text"',
    },
    "bash_strip_source_module_prose": {
        "shell": "/bin/dash", "libs": ["bash-paths.sh", "shell-words.sh", "git-gate.sh"],
        "bodies": ["producer_signal_mark", "normalize_path", "resolve_path"], "inputs": exception_inputs,
        "setup": "DENY_READ_PATHS=$BUNDLED DENY_READ_PATHS_CUSTOM=0 DENY_SCAN_FAILED=0",
        "call": 'bash_strip_source_module_prose "$text"',
    },
    "cat_mask_target": {
        "shell": "/bin/dash",
        "bodies": ["normalize_path", "deny_path_match_is_confirmed", "matches_deny_path", "candidate_matches_deny",
                   "candidate_deny_verdict", "deny_match_counts_characters", "text_is_printable_ascii",
                   "deny_wildcard_rules_match", "deny_rules_by_character", "candidate_parent_matches_deny",
                   "candidate_matches_raw_deny", "candidate_has_default_env_exception", "candidate_is_allowed",
                   "candidate_is_env_source_module", "deny_pattern_allows_env_exception"],
        "assignments": ["CAT_MASK_PATH_CHARS"],
        "setup": """DENY_READ_PATHS=$BUNDLED DENY_READ_PATHS_CUSTOM=0
pwd() { printf /fixture; }
resolve_path() { printf %s "$1"; }""",
        "call": 'cat_mask_target "$text" ""', "inputs": cat_inputs,
    },
    "masked_view": {
        "shell": "/bin/dash", "inputs": masked_inputs, "modes": ["0", "1", "2"],
        "bodies": ["info", "need_cmd", "die_with_status", "resolve_path", "mask_file_format", "mask_file_render",
                   "mask_file", "capture_keep_newlines", "masked_view_fits", "mask_deny_values", "mask_deny_rules",
                   "mask_rules_collect", "mask_allow_keys", "masked_view_scan", "scan_text_direct"],
        "assignments": ["JQ_WALK", "MASK_FILE_AWK_LIB", "MASK_FILE_AWK_DOTENV", "MASK_FILE_AWK_INI",
                        "MASK_FILE_AWK_YAML", "MASK_FILE_JQ", "MASK_FILE_MAX_BYTES", "MASKED_VIEW_MAX_BYTES"],
        "setup": 'HOME=$TMPDIR; scan_command_output() { return "$mode"; }',
        "call": """(
          file=$TMPDIR/${text%%'
'*}
          printf '%s' "${text#*'
'}" >"$file" && masked_view "$file" "$TMPDIR"
        )""",
    },
    "bash_path_outcome": {
        "cut": ('  if [ "$bash_path_status" -eq 3 ]', '  scan_shell_command_text "$raw_cmd"'),
        "bodies": ["info", "deny_read_mode", "deny_read_mode_notice", "deny_read_masked_block",
                   "capture_keep_newlines", "begin_infrastructure_failure", "infrastructure_failure_mode"],
        "shell": "/bin/dash",
        "setup": r"""audit_note() { :; }
audit_reason() { :; }
hook_warning_due() { return 0; }
cat_mask_target() { [ "$view" != none ] && printf /fixture/test.ini; }
masked_view() {
  case $view in 0) printf 'PORT=[MASKED]\n\n' ;; 14) printf 'rule error' ;; esac
  return "$view"
}""",
        "call": r"""(
          set -- $text
          bash_path_status=$1 AGENT_GUARD_DENY_READ_MODE=$2 deny_report=$3 view=$4
          [ "$deny_report" != none ] || deny_report=
          AGENT_GUARD_HOOK_HOST=${mode%/*} AGENT_GUARD_INFRA_FAILURE_MODE=${mode#*/}
          bash_path_outcome
          if [ -n "$PRE_TOOL_UNRESOLVED_READ" ]; then
            begin_infrastructure_failure '' "$PRE_TOOL_UNRESOLVED_READ" '' unresolved-operand
          fi
        )""",
        "modes": [h + "/" + m for h in ("claude", "codex") for m in ("", "open", "closed")],
        "inputs": path_outcomes,
    },
    # Record every path check in order, including the ones after an unknown.
    # Markers exercise both early returns without reading any candidate file.
    "bash_unresolved_read_operand": {
        "shell": "/bin/dash", "libs": ["bash-paths.sh", "shell-words.sh"],
        "bodies": ["sh_squote"], "assignments": ["AWK_READ_OPERAND_RECORDS"],
        "setup": """DENY_READ_PATHS=$BUNDLED
bash_matches_deny_path() {
  printf '%s\\n' "$1"
  case "$1" in *HIT*) return 0 ;; *ERROR*) exit 2 ;; *) return 1 ;; esac
}""",
        "call": '(bash_unresolved_read_operand "$text")', "inputs": read_inputs,
    },
    "bash_read_operand_heredoc_view": {
        "bodies": [], "call": """printf '%s\\n' "$text" | bash_read_operand_heredoc_view""",
        "inputs": lambda seeds: [s for s in read_inputs(seeds) if "<<" in s] +
        ["cat <<%s\n%s\nEOF" % (d, b) for d in ("EOF", "'EOF'", "-EOF", "\\EOF", "other")
         for b in ("$(cat $x)", "\x60cat $x\x60", "$x", "$(echo $(cat $x))", "\\$(cat $x)", "$(cat '$x')")],
    },
    "shell_expand_braces_for_policy": {"bodies": [], "call": 'shell_expand_braces_for_policy "$text"',
                                       "inputs": brace_inputs},
    "shell_join_line_continuations": {"bodies": [], "call": 'shell_join_line_continuations "$text"',
                                      "inputs": quote_inputs},
    "shell_decode_ansi_c_for_policy": {"bodies": [], "call": 'shell_decode_ansi_c_for_policy "$text"',
                                       "inputs": quote_inputs},
    "shell_dequote_for_policy": {"bodies": [], "call": 'shell_dequote_for_policy "$text" "$mode"',
                                 "inputs": quote_inputs, "modes": ["", "words"]},
    "shell_dequote_escaped_globs_for_policy": {"bodies": [], "call": 'shell_dequote_escaped_globs_for_policy "$text" "$mode"',
                                               "inputs": quote_inputs, "modes": ["", "words"]},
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
        "inputs": lambda _: deny_lists(),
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
                  'DENY_PATH_CACHE_ID= DENY_PATH_RUNDIR_CACHE=on DENY_PATH_SX_LITERAL_LIST= '
                  'DENY_PATH_CLEAN_MODE= DENY_PATH_CLEAN_TEXT='),
        "call": 'bash_matches_deny_path_mode "$text" "$mode"',
        "modes": ["literal", "shell-expanded"],
        "globals": ["deny_path_report", "deny_path_regex"],
        "inputs": lambda _: match_texts(),
    },
    "bash_command_sources_script": {
        "bodies": ["git_command_records", "git_command_records_to", "producer_signal_mark"],
        "call": 'bash_command_sources_script "$text"',
        "inputs": lambda _: cwd_texts() + EDGES + STEP_INPUTS,
    },
    "bash_command_may_rebase_relative_paths": {
        "bodies": ["git_command_records", "git_command_records_to", "producer_signal_mark",
                   "bash_command_sources_script", "cwd_inert_argument", "bash_cwd_change"],
        "call": 'bash_command_may_rebase_relative_paths "$text" "$mode"',
        "modes": ["", "echo"],
        "inputs": lambda _: cwd_texts(),
    },
    "bash_command_rebase_target": {
        "bodies": ["git_command_records", "git_command_records_to", "producer_signal_mark",
                   "bash_command_sources_script", "cwd_inert_argument", "bash_cwd_change",
                   "bash_command_may_rebase_relative_paths"],
        "call": 'bash_command_rebase_target "$text" "$mode"',
        "modes": ["", "echo"],
        "inputs": lambda _: cwd_texts(),
    },
    # Against the bundled list, in an empty directory.
    "candidate_matches_deny": {
        "bodies": ["candidate_deny_verdict", "deny_match_counts_characters", "text_is_printable_ascii",
                   "deny_wildcard_rules_match", "deny_rules_by_character", "candidate_parent_matches_deny",
                   "candidate_matches_raw_deny", "candidate_has_default_env_exception", "candidate_is_allowed",
                   "candidate_is_env_source_module", "deny_pattern_allows_env_exception"],
        "setup": "DENY_READ_PATHS=$BUNDLED DENY_READ_PATHS_CUSTOM=0 DENY_SCAN_FAILED=0",
        "call": 'candidate_matches_deny "$text"',
        "inputs": lambda _: deny_names(),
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
        "inputs": lambda _: cwd_texts() + token_texts(),
    },
    "env_names_include_secretish": {"bodies": ["frame_plaintext_leaf", "secretish_env_values"],
                                    "call": "env_names_include_secretish $text", "inputs": env_names},
    "bash_shell_program_texts": {"bodies": ["shell_words_marker", "shell_command_words", "producer_signal_mark"],
                                 "call": 'bash_shell_program_texts "$text"', "inputs": writes},
    "bash_file_write_env_names": {"bodies": [], "call": 'bash_file_write_env_names "$text"', "inputs": writes},
    "secret_write_step": {"bodies": SECRET_WRITE_BODIES,
                          "cut": ("  sw_texts=$raw_cmd\n", "  # Run the deny-path check"),
                          "setup": "audit_reason() { :; }",
                          "call": "raw_cmd=$text; PROGRAM=agent-guard; AGENT_GUARD_HOOK_HOST=$mode; (secret_write_step)",
                          "modes": ["claude", "codex"], "inputs": writes},
}

FUNCTIONS["bash_strip_allowed_tokens_fs"] = {
    **FUNCTIONS["bash_strip_allowed_tokens"],
    "function": "bash_strip_allowed_tokens", "shell": "/bin/dash",
    "setup": FUNCTIONS["bash_strip_allowed_tokens"]["setup"] + r"""
mkdir home
touch home/.env home/plain home/.env.tpl
ln -s .env home/.env.example
ln -s plain home/.env.sample
ln -s .env.local home/.env.template
case "$MODE" in
  empty) HOME= ;;
  *) HOME=$TMPDIR/home ;;
esac
""",
    "modes": ["empty", "home", "gnu"],
    "inputs": lambda _: [
        "cat\u00a0home/.env.sample", "cat home/.env.sample\u00a0x", "cat\u3000home/.env.tpl",
        "cat home/.env.tpl", "cat home/.env.sample", "cat home/.env.example", "cat home/.env.template",
        "cat ~/.env.example", "cat ~/.env.sample", "cat ~/.env.template", "cd home && cat .env.example",
        "cat home/.env.sample home/.env.example",
    ],
}

FUNCTIONS["bash_path_scan"] = {
    **SEARCH, "inputs": path_inputs,
    "bodies": SEARCH["bodies"] + ["info", "text_pipe", "producer_signal_seen", "normalize_path",
                                  "resolve_path", "sh_squote", "deny_path_cache_file"],
    "assignments": SEARCH["assignments"] + ["AWK_PLAIN_WORD", "AWK_RECORD_SEPARATOR", "AWK_READ_OPERAND_RECORDS",
                                             "DEFAULT_WORD_MARK", "HEREDOC_WRITER_MARK"],
    "setup": FUNCTIONS["bash_matches_deny_path_mode"]["setup"] +
             " DENY_READ_PATHS_CUSTOM=0 DENY_SCAN_FAILED=0\nexception_workdir() { pwd -P; }",
    "modes": ["", "here"],
    "call": """(
        input=$mode
        bash_matches_deny_path "$text" "$input" && exit 0
        [ "$?" = 1 ] || exit 2
        bash_unresolved_read_operand "$text" && exit 4
        exit "$?"
    )""",
}

FUNCTIONS["bash_fixture_paths"] = {
    **FUNCTIONS["bash_path_scan"], "modes": ["here"],
    "inputs": lambda _: sorted(bash_parity.fixture_commands(root)),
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
                                 'gate_child_code=1; git_gate_records "$text"',
                         "inputs": lambda seeds: list(dict.fromkeys(seeds + STEP_INPUTS))},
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
    return list(dict.fromkeys(seeds + bash_parity.variations(seeds, VARIED) + FORMS))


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


# One seed in sixteen (each loop over the entries costs a process per entry) and
# one text for each shape the two modes and the pin check read apart.
def match_texts():
    return [c for c in bash_parity.seeds(root) if bash_parity.picked(c, 16)] + [
        "ls -la", "cat .env", "cat config/.env.local", "cat .e[n]v", "cat .e?v", "cat .e*", "cat ~/.n*",
        "cat .*v", "cat $'.e\\x6ev'", "grep '(.*?)' x", "sed 's/\\.[^.]*$//' x", "cat *.p8", "cat key.p?",
        "cat *", "cat .?*", "cat id_[r]sa", "cat ~/.ssh/i*", "cat .aws/cred*", "ls *.json", "cat a.pem",
        "cat ?????.pem", "cat .[e]nv", "cat /proc/1/environ", "cat /proc/*/envi*", "cat .npm?c",
        "cat [.]env", "div[id*=\"x\"]", "cat .env é", "cat .e\u00a0v", "cat é/.env", "echo a\\ b .np*",
        "cat \u00e9.env", "cat .env\u00e9", "cat \ud55cid_rsa", "cat id_rsa\ud55c",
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
def extract(source, fn_dir, name, spec):
    libs = spec.get("libs", [])
    for lib in libs:
        shutil.copy(os.path.join(os.path.dirname(source), "lib", lib), fn_dir)
    # A function of a library comes with it.
    own = [] if libs else ["check_bash_command" if "cut" in spec else spec.get("function", name)]
    names = dict.fromkeys([*own, *spec["bodies"]])
    helpers = os.path.join(root, "tests", "helpers")
    subprocess.run(["sh", os.path.join(helpers, "extract-functions.sh"), source, fn_dir, *names], check=True)
    if "assignments" in spec:
        subprocess.run(["sh", os.path.join(helpers, "extract-assignments.sh"), source, fn_dir, *spec["assignments"]],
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
%(setup)s
i=0
while [ "$i" -lt "$COUNT" ]; do
  text=$(cat "$CASES/$i"; printf x)
  text=${text%%x}
  mode=$MODE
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
        "setup": spec.get("setup", ":"),
        "capture": "; ".join(f'printf \'%s\' "${{{n}-}}" >"$OUT/$i.{n}"' for n in names) or ":",
    }
    # HOME is a fixed name that holds nothing: git reads no user configuration.
    env = {"PATH": spec.get("path", "/usr/bin:/bin"), "TMPDIR": base, "FN": fn_dir, "CASES": cases, "OUT": out,
           "COUNT": str(len(inputs)), "MODE": mode, "HOME": "/h", "PROGRAM": "agent-guard",
           "BUNDLED": os.path.join(root, "plugins", "agent-guard", "config", "deny-read-paths.txt")}
    if locale != "unset":
        env["LC_ALL"] = locale
    if mode == "gnu":
        gnu = shutil.which("grealpath")
        if not gnu:
            sys.exit("bash_strip_allowed_tokens_fs needs grealpath (brew install coreutils)")
        os.symlink(gnu, os.path.join(base, "realpath"))
        env["PATH"] = base + ":" + env["PATH"]
    subprocess.run([spec.get("shell", "/bin/sh"), "-c", driver], env=env, check=True, cwd=base)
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
    inputs = list(dict.fromkeys(seeds_and_variations() + EDGES))
    own = {name: spec["inputs"](inputs) if "inputs" in spec else inputs for name, spec in functions.items()}
    if out_dir == "--stale":
        for name, spec in functions.items():
            want = [(text, mode if "modes" in spec else None) for mode in spec.get("modes", [""]) for text in own[name]]
            with open(os.path.join(root, "tests", "fixtures", "bash-fn", name + ".jsonl"), encoding="utf-8") as table:
                if [(row["input"], row.get("mode")) for row in map(json.loads, table)] != want:
                    print(name)
        return
    listed = subprocess.run(["locale", "-a"], capture_output=True, text=True, check=True).stdout.split()
    missing = [l for l in LOCALES[2:] if l not in listed]
    if missing:
        sys.exit("locale not installed: " + " ".join(missing))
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
