"""What the Bash parity tools share: the commands they start from, the
variations of them (a fixed seed, so a run is reproducible), the hook input
and a sandbox to run it in. A tool imports it with sys.path.insert, since
python3 -I leaves the script's directory off the path.

Commands come from: the "command" values in tests/fixtures/*.json, the Bash
payloads written as single-quoted JSON in tests/run.sh, a path for each
deny-read-paths rule, a command each deny-bash-patterns rule matches, and a
few plain commands.
"""
import glob
import json
import os
import random
import re
import subprocess
import tempfile

try:
    from re import _constants as C, _parser as parser
except ImportError:
    import sre_constants as C
    import sre_parse as parser

SEED = 20261216


def commands_in(value, out):
    if isinstance(value, dict):
        for key, item in value.items():
            if key == "command" and isinstance(item, str):
                out.add(item)
            else:
                commands_in(item, out)
    elif isinstance(value, list):
        for item in value:
            commands_in(item, out)


def fixture_commands(root):
    out = set()
    for name in sorted(glob.glob(os.path.join(root, "tests", "fixtures", "*.json"))):
        try:
            commands_in(json.load(open(name, encoding="utf-8")), out)
        except (ValueError, UnicodeDecodeError):
            continue
    return out


def run_sh_commands(root):
    """The command of each single-quoted JSON word in run.sh that is a Bash hook input."""
    out = set()
    text = open(os.path.join(root, "tests", "run.sh"), encoding="utf-8").read()
    for word in re.findall(r"'((?:[^']|'\\'')*)'", text):
        if '"Bash"' in word:
            try:
                command = json.loads(word.replace("'\\''", "'"))["tool_input"]["command"]
            except (ValueError, KeyError, TypeError):
                continue
            if isinstance(command, str):
                out.add(command)
    return out


POSIX_CLASSES = {"[:space:]": " ", "[:alnum:]": "a", "[:alpha:]": "a", "[:digit:]": "1", "[:upper:]": "A", "[:lower:]": "a"}


def sample(pattern):
    """A string the parsed pattern matches, taking the first branch and the fewest repeats."""
    out = ""
    for op, arg in pattern:
        if op == C.LITERAL:
            out += chr(arg)
        elif op == C.NOT_LITERAL:
            out += "b" if arg == ord("a") else "a"
        elif op == C.ANY:
            out += "a"
        elif op == C.IN:
            kind, value = arg[0]
            out += "a" if kind == C.NEGATE else chr(value) if kind == C.LITERAL else chr(value[0]) if kind == C.RANGE else " "
        elif op == C.SUBPATTERN:
            out += sample(arg[3])
        elif op == C.BRANCH:
            out += sample(arg[1][0])
        elif op in (C.MAX_REPEAT, C.MIN_REPEAT):
            out += sample(arg[2]) * arg[0]
        elif op != C.AT:
            raise ValueError(op)
    return out


def rule_commands(deny_read, deny_bash):
    out = set()
    for rule in open(deny_read, encoding="utf-8").read().split("\n"):
        if rule and not rule.startswith("#"):
            name = rule.replace("*", "x").replace("?", "a")
            out.update(["cat " + name, "ls -l " + name, "wc -c < " + name, "grep -n x " + name])
    for rule in open(deny_bash, encoding="utf-8").read().split("\n"):
        if rule and not rule.startswith("#"):
            text = rule
            for name, plain in POSIX_CLASSES.items():
                text = text.replace(name, plain)
            try:
                command = sample(parser.parse(text))
            except (ValueError, re.error):
                continue
            # Only what the rule matches is a command for it.
            if subprocess.run(["/usr/bin/grep", "-E", "-q", "-e", rule], input=command.encode()).returncode == 0:
                out.add(command)
    return out


# Commands the core can answer once the CLI has scanned them.
PLAIN = ["ls -la", "git status --short", "git log --oneline -3", "wc -l README.md", "echo done",
         "cat README.md", "head -5 src/lib.js"]


# Words the git gate reads as unresolved whether or not git is named, and their
# near misses: a shell or eval after xargs, a { after a shell or eval, and the
# string of env -S, also with a brace, a redirection or a quoted blank beside it.
UNRESOLVED = [
    "ls | xargs sh x.sh", "xargs -n1 /bin/bash", "ls | xargs eval x", "ls | xargs sudo sh x.sh", "sudo xargs bash -c x",
    "ls | xargs ls", "ls | xargs python3 x.py",
    "eval { go BUILD; }", "eval x{y", "sh -c x { y; }", "bash { x; }",
    "env -S x!y ls", "env -iS x!y ls", "/usr/bin/env -S x!y ls", "sudo env -S x!y ls", "env --split-string x!y ls",
    "env -S 'x y' ls", "env FOO=1 make", "env -i FOO=1 make", "env -u FOO SOME=1 make",
    "env{} -S x!y ls", "env} -S x!y ls", "x{env -S x!y ls", "env {-S x!y ls", "env {}-S x!y ls", "env -S{a,b} ls",
    "env {-S,x!y} ls", "env -S {git,push}", "xargs -I{}env -S x!y ls", "ls | xargs -I{} env -S 'x!y {}'",
    "env -<S x!y ls", "env ->S x!y ls", "env >out -S x!y ls", "env -S x!y ls 2>&1", "env -S 'git push' >out",
    "env '-i S' x!y ls", "env -i\\ S x!y ls", "env '- S' x!y ls", "env '-S x!y' ls", "env \"-S git push\"",
    "env -S'git commit -m x'", "env --split-string='git push'", "env -S 'git\\_push'", "env -S \"git $X\"",
]


# Request text for claude or codex: where `env.` ends a sentence, and the
# nearest commands in which it, or another protected name, still counts.
REQUESTS = [
    'claude -p "Compare it with the env. Then stop."', "claude --print 'Compare it with the env.' --model haiku",
    'codex exec "Compare it with the env."', "codex exec 'Compare it with the env.\nThen stop.'",
    "codex exec 'the env. env. and the env.\tNow'", "claude -p < request.txt", "codex exec - < request.txt",
    'claude -p "Compare it with .env"', 'claude -p "Compare it with .env.local now"', "codex exec 'Read server.key'",
    'claude -p "Compare the env. with .env"', 'claude -p "env."', 'claude -p "-x env."', 'claude -p "the x.env. Now"',
    'claude -p "the env.x now"', 'claude -p "the env., now"', 'claude -p "the \\env. now"',
    'claude -p "the $X env. now"', 'claude -p "the $(cat env.) now"', 'claude -p "the `cat env.` env. now"',
    'claude -p "the env." > env.', 'claude -p "the env." < env.', 'claude -p "the env." | cat env.',
    'claude -p "the env."; cat env.', 'claude -p "the env." && cat env.', 'claude -p "the env." & cat env.',
    'claude -p "the env."\ncat env.', 'claude -p "the env." env.', 'claude -p "the env."env.',
    "claude -p 'the env.' 'the env.'", 'claude -p "the env.', "claude -p the env.", "claude --settings ' env.' x",
    "claude -p --settings ' env.' x", "codex exec -C ' env.' x", "codex exec resume ' env.'",
    'ls && claude -p "the env."', 'X=1 claude -p "the env."', 'cat "the env."', "cat env.",
]


def seeds(root):
    config = os.path.join(root, "plugins", "agent-guard", "config")
    found = fixture_commands(root) | run_sh_commands(root)
    found |= rule_commands(os.path.join(config, "deny-read-paths.txt"), os.path.join(config, "deny-bash-patterns.txt"))
    found |= set(PLAIN)
    found |= {"printenv", "env", "set", "export",
              # Quoting that the word readers do not follow.
              "echo $'a\\'b' c", "echo \"${X:-'}\"", "echo \"${X:-\\\"}\"", "echo \"${X:-`:`}\"", "echo \"${X:-${Y}}\"",
              "echo $'x' \"${A}\" ${B}", "cat <<EOF\n$(date)\nEOF", "echo $((1 + 2)) $$ ${#X}"}
    found |= set(UNRESOLVED)
    # A quoted word after each word that leaves the next one in command position.
    found |= {w + " \"env\" -x" for w in ("sudo", "command", "builtin", "exec", "nohup", "nice", "time", "!", "{", "then", "do", "else", "elif", "FOO=1")}
    return sorted(s for s in found if s and "\0" not in s and "{{" not in s and len(s) < 2000)


# Letters a case or compatibility fold can turn into ASCII, and some that none
# can: the core must leave the first kind to the CLI.
NEIGHBOURS = {"k": ["K", "ĸ"], "s": ["ſ", "ｓ"], "i": ["ı", "İ"],
              "e": ["ｅ", "е"], "a": ["а", "ａ"], "n": ["ո"], "t": ["ᴛ"]}
WRAPPERS = ["({})", "{{ {}; }}", "env {}", "command {}", "nice {}", "xargs {}", "time {}",
            "sh -c '{}'", "bash -c \"{}\"", "eval {}", "! {}", "if {}; then :; fi", "{} &",
            "cat <<'EOF'\n{}\nEOF", "cat <<EOF\n{}\nEOF", "echo \"$({})\"", "`{}`", "X=1 {}"]
SEPARATORS = ["ls; {}", "ls && {}", "ls || {}", "ls | {}", "{}\nls", "ls \\\n{}", "{} # x",
              "echo a\n{}", "true &&\n{}"]
DOLLARS = ["$X", "${X}", "$(:)", "$'\\x41'", "$$", "\"$X\""]


def variant(rng, command):
    words = command.split(" ")
    i = rng.randrange(len(words))
    w = words[i]
    k = rng.randrange(len(w) + 1)
    kind = rng.randrange(10)
    if kind == 0:
        words[i] = w[:k] + rng.choice(["''", '""']) + w[k:]
    elif kind == 1:
        q = rng.choice(["'", '"'])
        words[i] = w[:k] + q + w[k:] + q
    elif kind == 2:
        words[i] = w[:k] + "\\" + w[k:]
    elif kind == 3:
        words[i] = rng.choice(["\"'{}'\"", "'\"{}\"'", "\"\\\"{}\\\"\""]).format(w)
    elif kind == 4:
        letters = [j for j, c in enumerate(w) if c.lower() in NEIGHBOURS]
        if letters:
            j = rng.choice(letters)
            words[i] = w[:j] + rng.choice(NEIGHBOURS[w[j].lower()]) + w[j + 1:]
        else:
            words[i] = w[:k] + rng.choice(["한", "漢", "カ", "—", "é"]) + w[k:]
    elif kind == 5:
        return rng.choice(WRAPPERS).format(command)
    elif kind == 6:
        return rng.choice(SEPARATORS).format(command)
    elif kind == 7:
        words[i] = w.upper()
    elif kind == 8:
        words[i] = w[:k] + rng.choice(DOLLARS) + w[k:]
    else:
        words.insert(i, rng.choice(["--", "-n", "x", "./", "~/"]))
    return " ".join(words)


def picked(command, one_in):
    """Whether COMMAND is in a sample of about one in ONE_IN. Its text alone decides."""
    return random.Random(command).randrange(one_in) == 0


def variations(seed_commands, one_in):
    """A copy of about one in ONE_IN commands with one to three variations
    applied. Each hangs on its own command alone, so a table made from them
    keeps its other rows when a command is added."""
    out = []
    for command in seed_commands:
        if picked(command, one_in):
            rng = random.Random("vary " + command)
            for _ in range(rng.randrange(1, 4)):
                command = variant(rng, command)
            out.append(command)
    return out


def generate(seed_commands, count, seed=SEED):
    """COUNT distinct commands: a seed with up to three variations applied.
    One more seed changes them all, so no committed table is made from them."""
    rng = random.Random(seed)
    out = []
    seen = set()
    while len(out) < count:
        command = rng.choice(seed_commands)
        for _ in range(rng.randrange(4)):
            command = variant(rng, command)
        command = command.rstrip("\n")
        if command and "{{" not in command and command not in seen:
            seen.add(command)
            out.append(command)
    return out


# The shell engine makes these checks on the text of a command, the core on its tree.
TREE_REASONS = re.compile(rb"reason=(bash_protected_path_text_match|bash_protected_path_unresolved_operand|"
                          rb"bash_personal_config_write);")


def reviewed(cli, core):
    """Whether the core may end a call in another way than the CLI, each given as (status, standard
    output, standard error): it may pass what the CLI blocks for one of these reasons, block it in
    other words, or block what the CLI passes with a notice that it cannot tell. tests/verdict and the
    core's own tests say which commands those are. A folder search the CLI passes may run without the
    protected files, or block (tests/helpers/folder-search.py)."""
    if cli[0] == 0 and (core[0] == 0 and b'"updatedInput":' in core[1]
                        or core[0] == 2 and core[2].startswith(b"agent-guard: blocked folder search ")):
        return True
    if cli[0] == 2 and core[0] in (0, 2):
        return bool(TREE_REASONS.search(cli[2])) and (core[0] == 0 or core[2].startswith(b"agent-guard: "))
    notice = b"continuing because AGENT_GUARD_INFRA_FAILURE_MODE=open"
    return cli[0] == 0 and core[0] == 2 and notice in cli[2] and bool(TREE_REASONS.search(core[2]))


UNREAD = b"\nagent-guard: the guard could not read this command to its end, "
SHELLS = ("/bin/bash", "/bin/dash", "/bin/zsh")


def unread(command, cli, core):
    """Whether the core blocks, because it could not read it, a command the CLI passes and no shell runs:
    each of SHELLS, asked with -n, which runs nothing, says its syntax is wrong. One that is missing
    raises, for the others alone do not answer."""
    if cli[0] != 0 or core[0] != 2 or UNREAD not in core[2]:
        return False
    checks = [subprocess.run([shell, "-n", "-c", command], stdin=subprocess.DEVNULL, capture_output=True,
                             env={"PATH": "/usr/bin:/bin"}, timeout=10) for shell in SHELLS]
    return all(check.returncode > 0 and check.stderr for check in checks)


UNRESOLVED_BLOCK = re.compile(rb"could not be resolved safely [^\n]* Blocking because "
                              rb"AGENT_GUARD_INFRA_FAILURE_MODE=closed\.\n\Z")


def blocked_first(cli, core):
    """Whether both block, the CLI under closed because it cannot tell what runs and the core for one of
    TREE_REASONS: what reviewed lets the core block where the default mode has the CLI give a notice."""
    return (cli[0] == core[0] == 2 and cli[1] == core[1] and bool(UNRESOLVED_BLOCK.search(cli[2]))
            and bool(TREE_REASONS.search(core[2])))


PLACE = re.compile(rb" at words? [0-9]+(?:, [0-9]+)* of the command \(counted over the full command text; "
                   rb"operators such as && and ; count as words\)")
CRASH = re.compile(rb"^Segmentation fault: 11\n", re.M)
PLACE_RETRIES = 5


def place_lost(cli, core, again):
    """Whether both block with the same message, but for the place of the match, which one of them lacks, or
    both: macOS grep dies by signal 11 now and then, on either side. Only the CLI's shell reports the signal,
    so it must have when both lack the place. AGAIN asks both once more and returns (cli, core). They must end
    alike, no signal reported, within PLACE_RETRIES, and every difference until then must be this one."""
    for retries in range(PLACE_RETRIES + 1):
        if retries:
            cli, core = again()
            if cli == core and not CRASH.search(cli[2]):
                return True
        plain = [PLACE.sub(b"", CRASH.sub(b"", side[2])) for side in (cli, core)]
        placed = [bool(PLACE.search(side[2])) for side in (cli, core)]
        if not (cli[0] == core[0] == 2 and cli[1] == core[1] and plain[0] == plain[1]
                and (placed[0] != placed[1] or not any(placed) and CRASH.search(cli[2]))):
            return False
    return False


def payload(command, cwd):
    return json.dumps({"session_id": "oracle", "hook_event_name": "PreToolUse", "tool_name": "Bash",
                       "tool_input": {"command": command}, "cwd": cwd},
                      ensure_ascii=False, separators=(",", ":")).encode()


def sandbox(base, scanner, jq):
    """Make the directories of one worker under BASE (a short /tmp path: the
    gitleaks helper's socket path must stay under 103 bytes) and a git
    repository to run in. Returns the environment and the working directory."""
    base = os.path.realpath(base)
    for d in ("h", "s/agent-guard", "t", "w"):
        os.makedirs(os.path.join(base, d), mode=0o700, exist_ok=True)
    os.chmod(os.path.join(base, "s"), 0o700)
    work = os.path.join(base, "w")
    env = {"PATH": ":".join([os.path.dirname(scanner), os.path.dirname(jq), "/usr/bin", "/bin", "/usr/sbin", "/sbin"]),
           "HOME": os.path.join(base, "h"), "XDG_STATE_HOME": os.path.join(base, "s"),
           "TMPDIR": os.path.join(base, "t"), "AGENT_GUARD_HOOK_HOST": "claude"}
    # The mode an infrastructure failure ends in (closed, or the default): the
    # caller's to choose, so a run compares both.
    if "AGENT_GUARD_INFRA_FAILURE_MODE" in os.environ:
        env["AGENT_GUARD_INFRA_FAILURE_MODE"] = os.environ["AGENT_GUARD_INFRA_FAILURE_MODE"]
    git = ["git", "-c", "user.name=oracle", "-c", "user.email=oracle@example.invalid"]
    os.makedirs(os.path.join(work, "src"))
    open(os.path.join(work, "README.md"), "w").write("# demo\n")
    open(os.path.join(work, "src", "lib.js"), "w").write("export const x = 1;\n")
    for args in (["init", "-q"], ["add", "."], ["commit", "-q", "-m", "init"]):
        subprocess.run(git + args, cwd=work, env=env, check=True)
    return env, work


def workdir_cases(base, env):
    """Make directories under BASE and return (cwd, command, status, to_cli): calls
    whose answer hangs on where the workdir is and what is in it, with the exit
    status the launcher must give (0 allow, 2 block) and whether the core must leave
    the call to the CLI. generate() varies only the command."""
    base = os.path.join(os.path.realpath(base), "d")
    repo, other, plain, named, folder = (os.path.join(base, d) for d in ("repo", "other", "plain", "named", "folder"))
    git = ["git", "-c", "user.name=oracle", "-c", "user.email=oracle@example.invalid"]

    def write(directory, name, text="demo\n"):
        path = os.path.join(directory, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)

    for directory, names in ((repo, ("a/demo.pem", "changed.pem", "staged.pem", ".ssh/id_demo")),
                             (other, ("demo.pem", "changed.pem"))):
        for name in names:
            write(directory, name)
        for args in (["init", "-q"], ["add", "."], ["commit", "-q", "-m", "init"]):
            subprocess.run(git + args, cwd=directory, env=env, check=True)
        write(directory, "changed.pem", "changed\n")
        write(directory, "new.pem")
    write(repo, "staged.pem", "changed\n")
    subprocess.run(git + ["add", "staged.pem"], cwd=repo, env=env, check=True)
    write(plain, "demo.pem")
    for directory in (repo, named, folder):
        write(directory, "README.md")
    write(named, ".env")
    os.makedirs(os.path.join(folder, ".env"))
    for name, target in (("to-repo", repo), ("to-a", os.path.join(repo, "a")), ("to-other", other), ("to-plain", plain),
                         ("repo/other", other), ("repo/plain", plain), ("repo/link.pem", "a/demo.pem")):
        os.symlink(target, os.path.join(base, name))
    os.mkdir(os.path.join(repo, "closed"), 0)
    linked, linked_other = os.path.join(base, "to-repo"), os.path.join(base, "to-other")
    cases = [
        # A committed, unchanged file of the repository the workdir leads into.
        (repo, "cat a/demo.pem", 0), (linked, "cat a/demo.pem", 0), (linked, "cat ./a/demo.pem", 0),
        (linked, "cat %s/a/demo.pem" % repo, 0), (os.path.join(base, "to-a"), "cat demo.pem", 0),
        (linked_other, "cat demo.pem", 0),
        # One that is changed, staged or new, a link, or in a protected directory.
        (linked, "cat changed.pem", 2), (linked, "cat staged.pem", 2), (linked, "cat new.pem", 2),
        (linked, "cat a/demo.pem new.pem", 2), (linked, "cat link.pem", 2), (linked, "cat .ssh/id_demo", 2),
        (linked_other, "cat changed.pem", 2),
        # A link out of the workdir's repository, or a path written through a link.
        (linked, "cat other/demo.pem", 2), (linked, "cat plain/demo.pem", 2), (linked, "cat %s/demo.pem" % other, 2),
        (linked, "cd other && cat demo.pem", 2), (linked, "cat %s/a/demo.pem" % linked, 2),
        (linked_other, "cat %s/a/demo.pem" % repo, 2), (os.path.join(base, "to-plain"), "cat demo.pem", 2),
        # The repository by name, where cd -P goes elsewhere or fails: past a link
        # to a directory, a file, a link to a file and a closed directory.
        (repo + "/plain/..", "cat a/demo.pem", 2), (repo + "/changed.pem/..", "cat a/demo.pem", 2),
        (repo + "/link.pem/..", "cat a/demo.pem", 2), (linked + "/changed.pem/..", "cat a/demo.pem", 2),
        (repo + "/closed/..", "cat a/demo.pem", 2),
        (repo + "/a/..", "cat a/demo.pem", 0), (repo + "/a/..", "cat changed.pem", 2),
        # A program is text, also beside a directory .env, where the CLI blocks it.
        (named, "awk '/.env/' README.md", 0), (folder, "awk '/.env/' README.md", 0),
        (named, "cat .env", 2), (named, "cat .env/", 2), (named, "awk '/.env/' .env", 2),
        (named, "awk '/.env/' README.md .env", 2),
    ]
    # The core leaves a workdir with a `..` part to the CLI. It enters one the
    # command names as cd does: README.md/.. is unresolved, a notice or, under
    # closed, a block, which the CLI makes.
    closed = env.get("AGENT_GUARD_INFRA_FAILURE_MODE") == "closed"
    return ([(cwd, command, status, ".." in cwd.split("/")) for cwd, command, status in cases]
            + [(repo, "git -C README.md/.. unknowncmd", 2 if closed else 0, closed)])


def make_base():
    return tempfile.mkdtemp(prefix="agor.", dir="/tmp")
