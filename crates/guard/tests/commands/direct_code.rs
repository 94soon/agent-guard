//! A name in a program is no file only if nothing but the interpreter gets the
//! program. Each pair is an ordinary command and its neighbour, and each
//! neighbour is there for one condition of `code_text/direct.rs`.

use crate::reads::each_pair;

#[test]
fn a_program_comes_from_a_word_a_document_or_one_plain_command() {
    each_pair(
        "direct-in",
        &[
            (
                "node <<'E'\nf(row.key)\nE",
                "{ node; sh; } <<'E'\ncat tls.key\nE",
            ),
            (
                "node - <<'E'\nf(row.key)\nE",
                "node - 3<<'E' <<'F'\ncat tls.key\nE\nf(\"sh <&3\")\nF",
            ),
            (
                "cat <<'E' | node\nf(row.key)\nE",
                "cat <<'E' | tee a | node; sh a\ncat tls.key\nE",
            ),
            (
                "cat - <<'E' | node\nf(row.key)\nE",
                "cat <<'E' > a | node; sh a\ncat tls.key\nE",
            ),
            (
                "cat <<'E' | python3 -\nprint(row.key)\nE",
                "{ cat <<'E' >&2 | node; } 2>&1 | sh\ncat tls.key\nE",
            ),
            (
                "echo 'f(row.key)' | node",
                "{ echo 'cat tls.key' >&3 | node; } 3>&1 | sh",
            ),
            ("echo 'f(row.key)' | node; ls", "echo 'cat tls.key' |& node"),
            (
                "printf '%s' 'f(row.key)' | node",
                "printf -v x 'cat tls.key' | node; sh -c \"$x\"",
            ),
            (
                "echo a; cat <<'E' | node\nf(row.key)\nE",
                "echo a | cat - <<'E' | node\ncat tls.key\nE",
            ),
            (
                "cat <<'E' | node; ls | sh\nf(row.key)\nE",
                "cat - <<'E' | sh | node\ncat tls.key\nE",
            ),
            (
                "node <<< 'f(row.key)'",
                "cat b.txt - <<< 'f(row.key)' | node",
            ),
            (
                "cat 0<<'E' | node\nf(row.key)\nE",
                "cat - 3<<'E' <<'F' | node\ncat tls.key\nE\nf()\nF",
            ),
            (
                "cat <<'E' | node -\nf(row.key)\nE",
                "sudo cat <<'E' | node -\nf(row.key)\nE",
            ),
            (
                "python3 -c \"$(cat <<'E'\nprint(row.key)\nE\n)\"",
                "python3 -c \"$(cat <<'E' | tee a\ncat tls.key\nE\n)\"; sh a",
            ),
            (
                "python3 -c \"$(echo 'print(row.key)')\"",
                "python3 -c \"$(echo 'cat tls.key' >&2)\" 2>&1 | sh",
            ),
            (
                "python3 -c 'print(1)' <<'E'\na\nE",
                "python3 -c 'exec(input()); f(\"sh\")' <<'E'\nx.y\ncat tls.key\nE",
            ),
            (
                "node -e 'f(row.key)'",
                "x='cat tls.key'; node -e \"$x\"; sh -c \"$x\"",
            ),
        ],
    );
}

#[test]
fn a_program_is_code_for_an_interpreter_that_does_nothing_else() {
    each_pair(
        "direct-interpreter",
        &[
            (
                "node - <<'E'\nf(row.key)\nE",
                "node() { sh; }; node <<'E'\ncat tls.key\nE",
            ),
            (
                "node <<'E'; cp a b\nf(row.key)\nE",
                "cp /bin/sh node; ./node <<'E'\ncat tls.key\nE",
            ),
            (
                "node -e 'f(row.key)'; echo a",
                "node -e 'x tls.key'; cat $_",
            ),
            (
                "node -e 'f(row.key)'; echo \"$HOME\"",
                "node -e 'cat tls.key'; $x node",
            ),
            (
                "node -e 'f(row.key)'; ls",
                "node() { node -e 'cat tls.key'; }; node 2>&1 | sh",
            ),
            ("node -p 'f(row.key)'", "node eval -e 'cat tls.key'"),
            (
                "bun run - <<'E'\nf(row.key)\nE",
                "node run - <<'E'\ncat tls.key\nE",
            ),
            (
                "deno run -A - <<'E'\nf(row.key)\nE",
                "deno run run - <<'E'\ncat tls.key\nE",
            ),
            ("deno eval -p 'f(row.key)'", "deno run eval 'cat tls.key'"),
            (
                "sh -c 'node -'; node <<'E'\nf(row.key)\nE",
                "eval 'node; sh' <<'E'\ncat tls.key\nE",
            ),
            (
                "python3 - a <<'E'\nprint(row.key)\nE",
                "python3 b.py shell <<'E'\ncat tls.key\nE",
            ),
            (
                "python3 -c 'print(row.key)' a -i",
                "python3 b.py shell -c 'cat tls.key'",
            ),
            (
                "python3 -Bu -c 'print(row.key)'",
                "python3 -i -c 'print(row.key)' | sh",
            ),
            (
                "node --no-warnings -e 'f(row.key)'",
                "node -i <<'E' | sh\ncat tls.key\nE",
            ),
            (
                "NODE_ENV=test node - <<'E'\nf(row.key)\nE",
                "NODE_OPTIONS='-r ./b.js' node - <<'E'\ncat tls.key\nE",
            ),
            (
                "env A=1 node <<'E'\nf(row.key)\nE",
                "xargs node <<'E'\ntls.key\nE",
            ),
            (
                "node -e 'f(row.key)' a > a.txt",
                "node -e 'f(row.key)' -i <<'E' | sh\ncat b\nE",
            ),
            (
                "node -e 'f(row.key)' -- a -b",
                "node -e 'f(row.key)' -i > b; sh b",
            ),
            (
                "python3 -v -c 'print(row.key)'",
                "python3 -v -c 'print(row.key)' 2> b; sh b",
            ),
            (
                "deno run - <<'E'\nf(row.key)\nE",
                "deno <<'E' | sh\ncat tls.key\nE",
            ),
            ("deno eval 'f(row.key)'", "bun exec -e 'cat tls.key'"),
            (
                "docker run --rm node:20 node -e 'f(row.key)'",
                "docker run --name c node:20 node -e 'f(row.key)'; docker logs c 2>&1 | sh",
            ),
            (
                "timeout 5 node -e 'f(row.key)'",
                "nohup node -e 'f(row.key)'; sh nohup.out",
            ),
            (
                "sh -c \"node -e 'f(row.key)'\"",
                "nohup sh -c \"node -e 'f(row.key)'\"; sh nohup.out",
            ),
            (
                "bash -c \"node -e 'f(row.key)'\" 2>&1 | tail -5",
                "ssh h \"node -e 'f(row.key)' 2>&1 | tail -5\"",
            ),
        ],
    );
}

#[test]
fn the_errors_of_an_interpreter_go_to_the_screen() {
    let pairs = [
        ("CODE", "CODE 2> b; sh b"),
        ("CODE > out.json", "CODE > b 2>&1; sh b"),
        ("CODE > /dev/null 2>&1", "CODE &> b; sh b"),
        ("CODE 2>/dev/null", "CODE >/dev/null 2>&1 | sh"),
        ("CODE 2>/dev/null | jq .", "CODE 2>&1 2>/dev/null | sh"),
        ("CODE >&2", "{ CODE 2>&3; } 3>&1 | sh"),
        ("CODE | jq .", "CODE |& sh"),
        ("CODE 2>&1 | tail -5", "CODE 2>&1 | sh"),
        (
            "CODE 2>&1 | grep x | head -5",
            "CODE 2>&1 | grep -o x | xargs cat",
        ),
        ("CODE 2>&1 | jq . | cat", "CODE 2>&1 | head | sh"),
        ("CODE 2>&1 | wc -l", "CODE 2>&1 | tee b; sh b"),
        ("CODE 2>&1 | sort -u", "CODE 2>&1 | sort -ob; sh b"),
        ("CODE 2>&1 | less -R", "CODE 2>&1 | less '+!sh b'"),
        ("CODE |& egrep x", "CODE |& egrep x > b; sh b"),
        ("CODE 2>&1 | head -5", "CODE 2>&1 | sudo head -5"),
        ("CODE 2>&1 | grep y", "CODE 2>&1 | grep $x"),
        (
            "CODE 2>&1 | cat; ls | sh",
            "CODE 2>&1 | { head; sh; } | cat",
        ),
        ("CODE 2>&1 | head >&2", "CODE 2>&1 | head 2> b >&2; sh b"),
        ("{ CODE; ls; } > a.txt", "{ CODE; ls; } 2>&1 | sh"),
        ("(CODE) 2>&1 | tail -5", "(CODE) 2> b; sh b"),
        ("if CODE; then ls; fi", "f() { CODE; }; f 2>&1 | sh"),
        ("x=$(CODE); echo \"$x\"", "x=$(CODE 2>&1); sh -c \"$x\""),
        ("echo \"$(CODE)\" > a.txt", "echo \"$(CODE)\" 2> b; sh b"),
        ("diff <(CODE) a.txt", "bash <(CODE 2>&1)"),
        (
            "for x in $(CODE); do ls $x; done",
            "for x in $(CODE 2>&1); do sh -c $x; done",
        ),
        ("export A=1; CODE", "export BASH_XTRACEFD=1; CODE"),
        ("ls 2> b; CODE", "exec 2> b; CODE; sh b"),
        ("command ls; CODE", "exec ls 2> b; CODE; sh b"),
        ("CODE; ls 2> b", "$x 2> b; CODE; sh b"),
        ("for x in a b; do CODE; done", "eval \"$x\"; CODE; sh b"),
        (
            "CODE; cat < a.txt",
            "coproc CODE 2>&1; sh <&\"${COPROC[0]}\"",
        ),
    ];
    let filled = |text: &str| text.replace("CODE", "python3 -c 'print(row.key)'");
    let pairs = pairs.map(|(ordinary, other)| (filled(ordinary), filled(other)));
    let pairs: Vec<_> = pairs
        .iter()
        .map(|(ordinary, other)| (ordinary.as_str(), other.as_str()))
        .collect();
    each_pair("direct-out", &pairs);
}
