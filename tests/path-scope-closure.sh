#!/bin/sh
# A heavy workflow must not skip a pull request that changes a file its jobs
# read. For each workflow heavy-scope.sh knows, and each with its own
# on.pull_request.paths, this collects the tracked files named by the run:
# lines of the jobs the filter can skip, follows the .sh, .py, .rs and .toml
# files among them (a Cargo.toml brings its crate's .rs files), and requires
# the filter to select every one. A `# unlisted: WORKFLOW REGEX reason` line in
# heavy-scope.sh exempts the files the regex matches that the filter does not
# select; they are not followed. A `# data:` line with the same fields keeps the
# files the regex matches required but does not follow them.
#
# Limit: only paths written out as text are seen. A path built at run time
# ("$ROOT/tests/$name", a glob, Path::join of parts, a directory walk) is not
# followed; list such files in heavy-scope.sh by hand. The content of the
# extension-less bin/agent-guard is not followed either.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
exec python3 -I - "$ROOT" <<'EOF'
import functools, posixpath, re, subprocess, sys, tempfile

ROOT = sys.argv[1]
SCRIPT = ROOT + '/.github/scripts/heavy-scope.sh'
TRACKED = set(subprocess.check_output(['git', '-C', ROOT, 'ls-files', '-z'], text=True).split('\0')) - {''}


def read(path):
    with open(posixpath.join(ROOT, path), errors='replace') as f:
        return f.read().splitlines()


def named(line, bases):
    """Tracked files a line names, relative to the root or to one of bases."""
    for token in re.findall(r'[\w.+/-]+', re.sub(r'\$\{?\w+\}?', ' ', line)):
        # head/ is where some workflows check the repository out.
        token = token.lstrip('/').removeprefix('head/').rstrip('.')
        for base in bases:
            path = posixpath.normpath(posixpath.join(base, token))
            if path in TRACKED:
                yield path


def run_lines(workflow):
    """(line number, text) of every run: line in a job the filter can skip."""
    jobs, job, block = {}, None, None
    for number, line in enumerate(read(workflow), 1):
        indent = len(line) - len(line.lstrip())
        if block is not None and (not line.strip() or indent > block):
            if not line.lstrip().startswith('#'):
                jobs[job][1].append((number, line))
            continue
        block = None
        if match := re.match(r'  ([\w-]+):\s*$', line):
            job = match[1]
            jobs[job] = [job != 'scope', []]
        elif job and line == '    if: always()':
            jobs[job][0] = False  # the gate runs on every pull request
        elif job and (match := re.match(r'([ -]*)run:\s*(.*)', line)):
            if match[2].startswith(('|', '>')):
                block = len(match[1])
            else:
                jobs[job][1].append((number, match[2]))
    return [item for skippable, lines in jobs.values() if skippable for item in lines]


# heavy-scope.sh names that select one step of a workflow, not a workflow.
STEPS = {'gitleaks-rules': ('.github/workflows/ci.yml', 'Real gitleaks rule suites (Linux)')}


def step_lines(workflow, step):
    """(line number, text) of the run: line or block of one named step."""
    lines, on, block = [], False, None
    for number, line in enumerate(read(workflow), 1):
        if re.match(r'\s*- name: ', line):
            on, block = line.split('- name: ', 1)[1] == step, None
        elif on and block is not None and (not line.strip() or len(line) - len(line.lstrip()) > block):
            lines.append((number, line))
        elif on and (match := re.match(r'(\s*)run:\s*(.*)', line)):
            if match[2].startswith(('|', '>')):
                block = len(match[1])
            else:
                lines.append((number, match[2]))
    return lines


def own_paths(workflow):
    """Regex for on.pull_request.paths, or None when the workflow has none."""
    text = '\n'.join(read(workflow))
    match = re.search(r'^  pull_request:\n(?:    .*\n)*?    paths:\n((?:      [-#].*\n)+)', text, re.M)
    if not match:
        return None
    globs = [g.strip().strip('\'"') for g in re.findall(r'^      - (.*)', match[1], re.M)]
    return '|'.join(re.escape(g).replace(r'\*\*', '.*').replace(r'\*', '[^/]*') for g in globs)


@functools.cache
def heavy_scope(script, name, path):
    out = subprocess.check_output(['sh', script, name, 'pull_request'], input=path + '\n', text=True)
    return out == 'run=true\n'


def check(script):
    errors, unlisted, data = [], {}, {}
    with open(script) as f:
        text = f.read()
    for kind, name, regex in re.findall(r'^# (unlisted|data): (\S+) (\S+) \S', text, re.M):
        {'unlisted': unlisted, 'data': data}[kind].setdefault(name, []).append(regex)
        if not any(re.fullmatch(regex, p) for p in TRACKED):
            errors.append(f'{kind} {name} {regex} matches no tracked file')
    known = re.findall(r'^  ([\w-]+)\)$', text, re.M)
    workflows = {name: functools.partial(heavy_scope, script, name) for name in known}
    for path in sorted(TRACKED):
        if path.startswith('.github/workflows/') and (regex := own_paths(path)):
            workflows[posixpath.basename(path).removesuffix('.yml')] = re.compile(regex).fullmatch

    for name, selects in workflows.items():
        if name in STEPS:
            workflow = STEPS[name][0]
            lines = step_lines(*STEPS[name])
            if not lines:
                errors.append(f'{name}: no run line in the step {STEPS[name][1]!r} of {workflow}')
        else:
            workflow = f'.github/workflows/{name}.yml'
            lines = run_lines(workflow)
        queue = [(p, workflow, n) for n, line in lines for p in named(line, [''])]
        seen, missing = set(), {}
        for path, reader, number in queue:  # grows while it is walked
            selected = selects(path)
            if not selected:
                if any(re.fullmatch(r, path) for r in unlisted.get(name, [])):
                    continue
                missing.setdefault((path, reader), number)
            if path in seen:
                continue
            seen.add(path)
            if posixpath.basename(path) == 'Cargo.toml':
                crate = posixpath.dirname(path) + '/'
                queue += [(p, path, 1) for p in sorted(TRACKED) if p.startswith(crate) and p.endswith('.rs')]
            if not path.endswith(('.sh', '.py', '.rs', '.toml')) or any(re.fullmatch(r, path) for r in data.get(name, [])):
                continue
            here = posixpath.dirname(path)
            bases = ['', here]
            if path.endswith('.rs'):  # concat!(env!("CARGO_MANIFEST_DIR"), "/..")
                bases.append(here.rsplit('/src', 1)[0])
            comment = '//' if path.endswith('.rs') else '#'
            for n, line in enumerate(read(path), 1):
                if not line.lstrip().startswith(comment):
                    queue += [(p, path, n) for p in named(line, bases)]
        errors += [f'{name} does not run for {p}, read by {r}:{n}' for (p, r), n in missing.items()]
    return errors


errors = check(SCRIPT)
if errors:
    sys.exit('\n'.join('not ok - ' + e for e in errors))

# Each rule broken once in a copy of heavy-scope.sh, so a check that stopped
# matching cannot pass quietly.
with open(SCRIPT) as f:
    original = f.read()
for old, new, expected in [
    (r'|mock-gitleaks)|\.github/workflows/(native-redaction|ci)', r')|\.github/workflows/(native-redaction|ci)',
     r'native-redaction does not run for tests/fixtures/mock-gitleaks, read by tests/\S+:\d+'),
    ('(deny-read-paths|', '(', r'deny-read-paths\.txt, read by native/hook-core/src/main\.rs:\d+'),
    ('secret-probe-shapes\\.tsv|mock-gitleaks)', 'secret-probe-shapes\\.tsv)',
     r'gitleaks-rules does not run for tests/fixtures/mock-gitleaks, read by tests/\S+:\d+'),
    ('\nset -eu\n', '\n# unlisted: legacy-tools no/such/file gone\nset -eu\n', r'no/such/file matches no tracked file'),
]:
    assert old in original, f'control no longer applies: {old}'
    with tempfile.NamedTemporaryFile('w', suffix='.sh') as copy:
        copy.write(original.replace(old, new, 1))
        copy.flush()
        found = check(copy.name)
    if not any(re.search(expected, e) for e in found):
        sys.exit(f'not ok - control not reported: {expected}: {found}')
print('ok - every path-filtered workflow runs for the files its jobs read')
EOF
