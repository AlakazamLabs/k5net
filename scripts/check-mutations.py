#!/usr/bin/env python3
"""Every mutation of every mutation script still matches the code it is aimed at.

A mutation script is a file named mutate.sh or mutate-….sh, wherever it is in the
repository (most are in scripts/; some sit beside the tests they are for).

A mutation script changes one place in the code and shows that a test fails for it. When
the code moves on, the text a mutation looks for is no longer there, the script stops at
it, and nothing says so until someone runs that script again. This check reads the
scripts and the code, applies nothing and runs no test, and fails for each mutation
whose text is not found exactly once, with the script's name and the mutation's.

It can only do that if every script declares its mutations in one shape:

    mutate "the name" FILE 'the text there now' 'the text put in its place' [more]

  - one command, alone on its line or lines, not inside a function, a loop or a
    condition, and not after `&&`, `||` or `|`;
  - its first word is `mutate`, or `mutate_` and a suffix for a script that needs two
    kinds;
  - FILE is a path from the top of the repository, wherever the script is. It may use
    variables that the script sets earlier by a plain assignment on its own line
    (S=crates/k5-p/src);
  - the two texts are single-quoted. A quote mark inside one is written '"'"';
  - a mutation that changes more than one place goes on with `+ FILE 'old' 'new'`, as
    often as it needs;
  - whatever else the script's own function takes (which tests to run, say) comes
    after, and this check does not read it.

And a script changes the code nowhere else: outside a function whose name is `mutate` or
begins `mutate_`, it runs no python3, perl, patch, ed, `sed -i` or `git apply`. A script
that is not in this shape fails the check too, by name: a mutation this check cannot see
is one it cannot keep.

And its verdicts are the shared helper's: it sources scripts/lib/mutations.sh
(`. scripts/lib/mutations.sh`, a command of its own outside any function) before its
first mutation, and its last command is `mutation_finish`, which prints the one summary
line and exits 1 for a mutation that survived, was not applied or had a run with no test
that ran. A script that keeps its own count can exit 0 with a survivor, as 33 did.

Usage: python3 scripts/check-mutations.py [--root DIR] [scripts/mutate-x.sh ...]
With no script named, every mutate.sh and mutate-….sh under the root, but for what is
under a directory named target, node_modules or worktrees, or one whose name begins
with a dot; none found is a failure.
       python3 scripts/check-mutations.py --self-test
The check on scripts made for it: one that is in the shape and applies, and one for each
way of failing, which must fail for that reason. And the helper itself, run with bash on
scripts that use it with made-up logs: its summary line and its exit for each verdict.
"""

import os
import re
import shutil
import subprocess
import sys
import tempfile

EDITORS = {"python3", "python", "perl", "patch", "ed"}
SCRIPT = re.compile(r"^mutate(-.*)?\.sh$")
NOT_SEARCHED = {"target", "node_modules", "worktrees"}
MUTATE = re.compile(r"^mutate(_\w+)?$")
ASSIGN = re.compile(r"^([A-Za-z_]\w*)=(.*)$", re.S)
VARIABLE = re.compile(r"\$(\w+)|\$\{(\w+)\}")
HEREDOC = re.compile(r"<<-?\s*(['\"]?)(\w+)\1")
HELPER = "scripts/lib/mutations.sh"
FINISH = "mutation_finish"


class Shape(Exception):
    """A script, or one command of it, is not in the shape this check reads."""


class Word:
    """One word of a command: its pieces, each unquoted (u), single-quoted (s) or
    double-quoted (d)."""

    def __init__(self, at):
        self.at = at  # where the word begins in the script
        self.end = at  # and where it ends
        self.pieces = []

    def add(self, kind, text):
        self.pieces.append((kind, text))

    def bare(self):
        """The word's text if it is wholly unquoted, else None."""
        if all(kind == "u" for kind, _ in self.pieces):
            return "".join(text for _, text in self.pieces)
        return None

    def raw(self):
        return "".join(text for _, text in self.pieces)


def commands(text):
    """The commands of a shell script, in order: (line, [Word, ...]). A command ends at
    a newline or a `;` outside quotes. Comments and here-documents are left out."""
    out = []
    words, word, start = [], None, None
    pending = []  # here-document end marks owed at the next newline
    line = 1
    i, n = 0, len(text)

    def end_word():
        nonlocal word
        if word is not None:
            word.end = i
            words.append(word)
            word = None

    def end_command():
        nonlocal words, start
        end_word()
        if words:
            out.append((start, words))
        words, start = [], None

    while i < n:
        c = text[i]
        if c == "\n":
            end_command()
            line += 1
            i += 1
            for mark in pending:
                # The here-document: up to the line that is its mark alone.
                while True:
                    if i >= n:
                        raise Shape(f"line {line}: a here-document without its end ({mark})")
                    eol = text.find("\n", i)
                    eol = n if eol < 0 else eol
                    body = text[i:eol]
                    i = min(eol + 1, n)
                    line += 1
                    if body.strip("\t") == mark:
                        break
            pending = []
            continue
        if c in " \t":
            end_word()
            i += 1
            continue
        if c == ";":
            end_command()
            i += 1
            continue
        if c == "#" and word is None:
            while i < n and text[i] != "\n":
                i += 1
            continue
        if c == "\\" and i + 1 < n and text[i + 1] == "\n":
            line += 1
            i += 2
            continue
        if word is None:
            word = Word(i)
            if start is None:
                start = line
        if c == "'":
            j = text.find("'", i + 1)
            if j < 0:
                raise Shape(f"line {line}: a single quote that is never closed")
            word.add("s", text[i + 1 : j])
            line += text.count("\n", i, j)
            i = j + 1
            continue
        if c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            if j >= n:
                raise Shape(f"line {line}: a double quote that is never closed")
            word.add("d", text[i + 1 : j])
            line += text.count("\n", i, j)
            i = j + 1
            continue
        if c == "<" and text.startswith("<<", i) and not text.startswith("<<<", i):
            m = HEREDOC.match(text, i)
            if m:
                pending.append(m.group(2))
                word.add("u", m.group(0))
                i = m.end()
                continue
        if c == "$" and text.startswith("$(", i):
            # A command substitution: one piece, to its closing parenthesis.
            depth, j = 0, i + 1
            while j < n:
                if text[j] == "(":
                    depth += 1
                elif text[j] == ")":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            word.add("u", text[i : j + 1])
            line += text.count("\n", i, j)
            i = j + 1
            continue
        j = i
        while j < n and text[j] not in " \t\n;'\"" and not (text[j] == "\\" and text[j + 1 : j + 2] == "\n"):
            if text[j] == "$" and text.startswith("$(", j):
                break
            if text[j] == "<" and text.startswith("<<", j) and j > i:
                break
            j += 1
        if j == i:
            j = i + 1
        word.add("u", text[i:j])
        i = j
    end_command()
    return out


def expand(word, env, what):
    """A word with its variables put in. Single-quoted pieces are taken as they are."""
    out = []
    for kind, text in word.pieces:
        if kind == "s":
            out.append(text)
            continue
        if "$(" in text or "`" in text:
            raise Shape(f"{what} is made by a command: {word.raw()!r}")

        def value(m):
            name = m.group(1) or m.group(2)
            if env.get(name) is None:
                raise Shape(f"{what} uses ${name}, which no plain assignment above it sets")
            return env[name]

        out.append(VARIABLE.sub(value, text))
        if "$" in VARIABLE.sub("", text):
            raise Shape(f"{what} has an expansion this check does not read: {word.raw()!r}")
    return "".join(out)


def literal(word, what):
    """A text of a mutation: single-quoted, with at most a double-quoted piece that
    holds nothing the shell would change."""
    out = []
    for kind, text in word.pieces:
        if kind == "u" or (kind == "d" and re.search(r"[$`\\]", text)):
            raise Shape(f"{what} is not single-quoted throughout")
        out.append(text)
    return "".join(out)


def mutations(path):
    """The mutations a script declares: (line, name, [(file, old, new), ...])."""
    with open(path, encoding="utf-8") as f:
        text = f.read()
    found = []
    env = {}
    depth = 0
    function = None
    sourced = None  # the line of the helper's source command
    last = None  # the first word of the last command outside any function
    for line, words in commands(text):
        bare = [w.bare() for w in words]
        first = bare[0]
        if depth == 0 and not (first is not None and first.endswith("()")):
            last = first
            if first in (".", "source") and len(words) == 2 and words[1].raw() == HELPER:
                sourced = line
        opening = None
        if depth == 0 and first is not None and first.endswith("()") and len(first) > 2:
            opening = first[:-2]
        was = depth
        depth += sum(1 for b in bare if b == "{") - sum(1 for b in bare if b == "}")
        if depth < 0:
            raise Shape(f"line {line}: a closing brace without its opening one")
        if opening is not None:
            function = opening if depth > 0 else None
            inside = opening
        else:
            inside = function if was > 0 else None
        if depth == 0 and was > 0:
            function = None
        in_function = was > 0 or opening is not None

        edits = [b for b in bare if b in EDITORS]
        if "sed" in bare and any(b is not None and b.startswith("-i") for b in bare):
            edits.append("sed -i")
        if "git" in bare and "apply" in bare:
            edits.append("git apply")
        if edits and not (inside is not None and MUTATE.match(inside)):
            where = f"in the function {inside}" if inside else "outside any function"
            raise Shape(
                f"line {line}: {edits[0]} {where}: the code is changed only by a function "
                "named mutate or mutate_…, from a mutation in the shared shape"
            )

        calls = [k for k, b in enumerate(bare) if b is not None and MUTATE.match(b)]
        if not in_function and not calls:
            # Plain assignments, for the paths.
            parts = [ASSIGN.match(w.raw()) for w in words]
            if all(parts):
                for w, m in zip(words, parts):
                    name = m.group(1)
                    try:
                        whole = expand(w, env, name)
                        env[name] = whole[len(name) + 1 :]
                    except Shape:
                        env[name] = None
            continue
        if not calls:
            continue
        if in_function:
            if opening is not None and MUTATE.match(opening):
                continue
            raise Shape(f"line {line}: a mutation is called inside a function or a brace group")
        if calls != [0]:
            raise Shape(f"line {line}: a mutation that is not a command of its own")
        if sourced is None:
            raise Shape(f"line {line}: a mutation before the script sources {HELPER}")

        args = words[1:]
        if len(args) < 4:
            raise Shape(f"line {line}: a mutation takes a name, a file and two texts")
        name = args[0].raw()
        what = f"line {line}: the mutation {name!r}:"
        places = []
        at = 1
        while True:
            if len(args) < at + 3:
                raise Shape(f"{what} after `+` come a file and two texts")
            file = expand(args[at], env, f"{what} its file")
            old = literal(args[at + 1], f"{what} the text looked for")
            new = literal(args[at + 2], f"{what} the text put in")
            places.append((file, old, new))
            at += 3
            if len(args) > at and args[at].bare() == "+":
                at += 1
                continue
            break
        found.append((line, name, places))
    if depth != 0:
        raise Shape("a brace that is never closed")
    if not found:
        raise Shape("no mutation in the shared shape")
    if last != FINISH:
        raise Shape(
            f"its last command is not {FINISH}: the script's exit is not the helper's "
            "verdict on every mutation"
        )
    return found


CODE = """fn first() {
    let a = 1;
}
fn second() {
    let b = 2;
    let b = 2;
}
fn third<'a>(x: &'a str) {}
"""

HEAD = """set -o pipefail
. scripts/lib/mutations.sh
S=crates/x/src
F=$S/lib.rs
mutate() { # name file old new
  python3 scripts/mutate-apply.py "${@:2}" || { echo "MUTATION NOT APPLIED: $1"; exit 9; }
  cargo test || { echo failed; }
}
"""

# Each case: what the script says after HEAD, and the words its one line of the report
# must hold ("ok" for the script that is as it should be).
CASES = [
    (
        "ok",
        """mutate "one place" "$F" '    let a = 1;' '    let a = 0;'
mutate "a path with a variable in it" $S/lib.rs 'fn first() {
    let a = 1;' 'fn first() {
    let a = 3;' some_test --exact
mutate "two places" "$F" '    let a = 1;' '    let a = 0;' + crates/x/src/lib.rs 'fn second()' 'fn other()'
mutate "a quote mark" "$F" 'fn third<'"'"'a>' 'fn third<'"'"'b>'
""",
        "ok  ",
    ),
    ("gone", """mutate "gone" "$F" '    let a = 7;' '    let a = 0;'\n""", "found 0 times"),
    ("twice", """mutate "twice" "$F" '    let b = 2;' '    let b = 0;'\n""", "found 2 times"),
    (
        "second-place",
        """mutate "its second place is gone" "$F" '    let a = 1;' '    let a = 0;' + "$F" 'fn fourth()' 'fn x()'\n""",
        "found 0 times",
    ),
    ("no-file", """mutate "no file" $S/main.rs '    let a = 1;' '    let a = 0;'\n""", "is not there"),
    ("same", """mutate "nothing changes" "$F" '    let a = 1;' '    let a = 1;'\n""", "puts back the text"),
    (
        "file-first",
        """mutate "$F" "the file first" '    let a = 1;' '    let a = 0;'\nmutate "$F" "again" '    let a = 1;' '    let a = 2;'\n""",
        "not one of its 2 mutations names a file",
    ),
    ("three-words", """mutate "no file named" '    let a = 1;' '    let a = 0;'\n""", "NOT IN THE SHAPE"),
    (
        "inline",
        """python3 - "$F" <<'PY'
p="crates/x/src/lib.rs"; s=open(p).read(); open(p,"w").write(s.replace("let a = 1;","let a = 0;"))
PY
mutate "one place" "$F" '    let a = 1;' '    let a = 0;'
""",
        "python3 outside any function",
    ),
    (
        "other-function",
        """change() {
  python3 scripts/mutate-apply.py "$F" "$1" "$2"
}
mutate "one place" "$F" '    let a = 1;' '    let a = 0;'
""",
        "python3 in the function change",
    ),
    (
        "wrapped",
        """both() {
  mutate "$1" "$F" "$2" "$3"
}
both "one place" '    let a = 1;' '    let a = 0;'
""",
        "inside a function",
    ),
    ("in-a-loop", """for n in 1 2; do mutate "one place" "$F" '    let a = 1;' '    let a = 0;'; done\n""", "not a command of its own"),
    ("unset", """mutate "a variable never set" "$G" '    let a = 1;' '    let a = 0;'\n""", "uses $G"),
    ("made", """T=$(mktemp)\nmutate "a file made by a command" "$T" '    let a = 1;' '    let a = 0;'\n""", "uses $T"),
    ("double", """mutate "a text the shell would change" "$F" "    let a = $ONE;" '    let a = 0;'\n""", "not single-quoted"),
    ("bare", """mutate "a text without quotes" "$F" first second\n""", "not single-quoted"),
    ("none", """echo "no mutation here"\n""", "no mutation in the shared shape"),
    ("sed", """sed -i.bak 's/1/0/' "$F"\nmutate "one place" "$F" '    let a = 1;' '    let a = 0;'\n""", "sed -i outside"),
    # The helper: not sourced, sourced after a mutation, and not the last word.
    ("unsourced", """mutate "one place" "$F" '    let a = 1;' '    let a = 0;'\n""", "before the script sources"),
    (
        "sourced-late",
        """mutate "one place" "$F" '    let a = 1;' '    let a = 0;'\n. scripts/lib/mutations.sh\n""",
        "before the script sources",
    ),
    ("unfinished", """mutate "one place" "$F" '    let a = 1;' '    let a = 0;'\n""", "last command is not mutation_finish"),
    (
        "own-exit",
        """mutate "one place" "$F" '    let a = 1;' '    let a = 0;'\nmutation_finish\nexit "${BAD:-0}"\n""",
        "last command is not mutation_finish",
    ),
]
# What a case's script is: the head without the helper's line for "unsourced" and
# "sourced-late", and no mutation_finish after the body for "unfinished" and "own-exit".
TAIL = "mutation_finish\n"


def script_of(name, body):
    head = HEAD
    if name in ("unsourced", "sourced-late"):
        head = HEAD.replace(". scripts/lib/mutations.sh\n", "")
    return head + body + ("" if name in ("unfinished", "own-exit") else TAIL)


# The helper run by bash: what each script does, the exit it must have and the counts of
# its summary line (applied, caught, survived, not applied, with no test that ran;
# unmutated runs, unmutated failed). ran.log ran a test, none.log ran none, step.log is a
# run that is no cargo test, whose monitor names a property.
APPLY = """mutation_apply m "$F" '    let a = 1;' '    let a = 0;'"""
HELPER_CASES = [
    ("every verdict good", f"mutation_unmutated u 0 ran.log\n{APPLY} && mutation_verdict m 101 ran.log", 0, (1, 1, 0, 0, 0, 1, 0)),
    ("a survivor", f"mutation_unmutated u 0 ran.log\n{APPLY} && mutation_verdict m 0 ran.log", 1, (1, 0, 1, 0, 0, 1, 0)),
    (
        "not applied, and the next one goes on",
        "mutation_unmutated u 0 ran.log\n"
        """mutation_apply gone "$F" '    let a = 7;' '    let a = 0;' && mutation_verdict gone 101 ran.log\n"""
        f"{APPLY} && mutation_verdict m 101 ran.log",
        1,
        (1, 1, 0, 1, 0, 1, 0),
    ),
    ("a failure with no test that ran", f"mutation_unmutated u 0 ran.log\n{APPLY} && mutation_verdict m 101 none.log", 1, (1, 0, 0, 0, 1, 1, 0)),
    ("a log that is not there", f"mutation_unmutated u 0 ran.log\n{APPLY} && mutation_verdict m 101 gone.log", 1, (1, 0, 0, 0, 1, 1, 0)),
    ("the unmutated run fails", f"mutation_unmutated u 101 ran.log\n{APPLY} && mutation_verdict m 101 ran.log", 1, (1, 1, 0, 0, 0, 1, 1)),
    ("the unmutated run ran no test", f"mutation_unmutated u 0 none.log\n{APPLY} && mutation_verdict m 101 ran.log", 1, (1, 1, 0, 0, 0, 1, 1)),
    ("no unmutated run", f"{APPLY} && mutation_verdict m 101 ran.log", 1, (1, 1, 0, 0, 0, 0, 0)),
    ("no mutation applied", "mutation_unmutated u 0 ran.log", 1, (0, 0, 0, 0, 0, 1, 0)),
    (
        "one of two runs catches it",
        f"mutation_unmutated u 0 ran.log\n{APPLY}\nmutation_begin m\nmutation_saw 0 ran.log\nmutation_saw 101 ran.log\nmutation_end",
        0,
        (1, 1, 0, 0, 0, 1, 0),
    ),
    (
        "every run must catch it, and one does not",
        f"mutation_unmutated u 0 ran.log\n{APPLY}\nmutation_begin m every\nmutation_saw 0 ran.log\nmutation_saw 101 ran.log\nmutation_end",
        1,
        (1, 0, 1, 0, 0, 1, 0),
    ),
    (
        "every run must catch it, and each does",
        f"mutation_unmutated u 0 ran.log\n{APPLY}\nmutation_begin m every\nmutation_saw 101 ran.log\nmutation_saw 124 ran.log\nmutation_end",
        0,
        (1, 1, 0, 0, 0, 1, 0),
    ),
    (
        "one of two runs ran no test",
        f"mutation_unmutated u 0 ran.log\n{APPLY}\nmutation_begin m\nmutation_saw 101 ran.log\nmutation_saw 101 none.log\nmutation_end",
        1,
        (1, 0, 0, 0, 1, 1, 0),
    ),
    ("no run at all", f"mutation_unmutated u 0 ran.log\n{APPLY}\nmutation_begin m\nmutation_end", 1, (1, 0, 0, 0, 1, 1, 0)),
    (
        "a status other than the one wanted",
        f"mutation_unmutated u 0 step.log 0 'PA[0-9]:'\n{APPLY} && mutation_verdict m 101 step.log 1 'PA[0-9]:'",
        1,
        (1, 0, 1, 0, 0, 1, 0),
    ),
    (
        "the status wanted, from a run that is no cargo test",
        f"mutation_unmutated u 0 step.log 0 'PA[0-9]:'\n{APPLY} && mutation_verdict m 1 step.log 1 'PA[0-9]:'",
        0,
        (1, 1, 0, 0, 0, 1, 0),
    ),
    (
        "that run without the line it must have",
        f"mutation_unmutated u 0 step.log 0 'PA[0-9]:'\n{APPLY} && mutation_verdict m 1 ran.log 1 'PA[0-9]:'",
        1,
        (1, 0, 0, 0, 1, 1, 0),
    ),
]


def summary(counts):
    a, c, s, n, t, r, f = counts
    return (
        f"== mutations: {a} applied, {c} caught, {s} survived, {n} not applied, {t} with no "
        f"test that ran; unmutated: {r} runs, {f} failed"
    )


def helper_test():
    """Runs the helper with bash on HELPER_CASES, each with `set -u` too. Returns the
    number that went wrong."""
    here = os.path.dirname(os.path.abspath(__file__))
    wrong = 0
    with tempfile.TemporaryDirectory() as root:
        os.makedirs(os.path.join(root, "scripts", "lib"))
        os.makedirs(os.path.join(root, "crates", "x", "src"))
        shutil.copy(os.path.join(here, "lib", "mutations.sh"), os.path.join(root, "scripts", "lib"))
        shutil.copy(os.path.join(here, "mutate-apply.py"), os.path.join(root, "scripts"))
        logs = {
            "ran.log": "running 1 test\ntest a ... ok\n",
            "none.log": "running 0 tests\n",
            "step.log": "FAILURE PA2: a request let go\n",
        }
        for name, text in logs.items():
            with open(os.path.join(root, name), "w", encoding="utf-8") as f:
                f.write(text)
        for strict in ("", "u"):
            for name, body, want_exit, counts in HELPER_CASES:
                with open(os.path.join(root, "crates", "x", "src", "lib.rs"), "w", encoding="utf-8") as f:
                    f.write(CODE)
                script = os.path.join(root, "case.sh")
                with open(script, "w", encoding="utf-8") as f:
                    f.write(f"set -{strict}o pipefail\n. {HELPER}\nF=crates/x/src/lib.rs\n{body}\n{FINISH}\necho AFTER THE FINISH\n")
                run = subprocess.run(["bash", script], cwd=root, capture_output=True, text=True)
                lines = run.stdout.splitlines()
                last = [l for l in lines if l.startswith("== mutations:")]
                good = (
                    run.returncode == want_exit
                    and last == [summary(counts)]
                    and lines[-1] == summary(counts)
                    # mutate-apply.py's own line for a text not found is the one allowed.
                    and not [l for l in run.stderr.splitlines() if " matches in " not in l]
                )
                if not good:
                    wrong += 1
                    print(f"WRONG  helper, set -{strict}o: {name}: exit {run.returncode}, {last}, stderr {run.stderr.strip()!r}")
                else:
                    print(f"as expected  helper, set -{strict}o: {name}: exit {run.returncode}")
    print(f"== helper self-test: {2 * len(HELPER_CASES)} cases, {wrong} wrong")
    return wrong


def self_test():
    """Runs the check on the cases above. Returns the number that went wrong."""
    wrong = 0
    with tempfile.TemporaryDirectory() as root:
        os.makedirs(os.path.join(root, "crates", "x", "src"))
        os.makedirs(os.path.join(root, "scripts"))
        with open(os.path.join(root, "crates", "x", "src", "lib.rs"), "w", encoding="utf-8") as f:
            f.write(CODE)
        for name, body, want in CASES:
            path = os.path.join(root, "scripts", f"mutate-{name}.sh")
            with open(path, "w", encoding="utf-8") as f:
                f.write(script_of(name, body))
            lines = []
            status = check(root, [path], lines.append)
            report = lines[:-1]
            good = (
                len(report) == 1
                and want in report[0]
                and (status == 0) == (name == "ok")
                and (name != "ok" or report[0].endswith(": 4 mutations"))
            )
            if not good:
                wrong += 1
            print(f"{'as expected' if good else 'WRONG'}  {name}: {' / '.join(report)}")
        # With no script at all.
        for name, _, _ in CASES:
            os.remove(os.path.join(root, "scripts", f"mutate-{name}.sh"))
        lines = []
        if check(root, [], lines.append) != 1 or lines != ["no mutation script found"]:
            wrong += 1
            print(f"WRONG  no script at all: {lines}")
        else:
            print("as expected  no script at all: " + lines[0])
        # And the scripts are found wherever they are, but not in what a build leaves.
        for place in ("crates/x/tests", "crates/x/tests/vectors", "target/debug", ".hidden"):
            os.makedirs(os.path.join(root, place), exist_ok=True)
        for place in ("crates/x/tests/mutate-deep.sh", "crates/x/tests/vectors/mutate.sh"):
            with open(os.path.join(root, place), "w", encoding="utf-8") as f:
                f.write(script_of(*CASES[0][:2]))
        for place in ("target/debug/mutate-left.sh", ".hidden/mutate.sh", "crates/x/tests/mutated.sh"):
            with open(os.path.join(root, place), "w", encoding="utf-8") as f:
                f.write(script_of(*CASES[1][:2]))
        lines = []
        want = [
            "ok  crates/x/tests/mutate-deep.sh: 4 mutations",
            "ok  crates/x/tests/vectors/mutate.sh: 4 mutations",
            "== mutation patterns: 2 scripts, 8 mutations read, 0 failures",
        ]
        if check(root, [], lines.append) != 0 or [l.replace(os.sep, "/") for l in lines] != want:
            wrong += 1
            print(f"WRONG  found wherever they are: {lines}")
        else:
            print("as expected  found wherever they are: " + " / ".join(lines[:2]))
    print(f"== self-test: {len(CASES) + 2} cases, {wrong} wrong")
    return wrong


def main(argv):
    if argv == ["--self-test"]:
        wrong = self_test() + helper_test()
        return 1 if wrong else 0
    root = "."
    if argv[:1] == ["--root"]:
        root, argv = argv[1], argv[2:]
    return check(root, argv, print)


def scripts_under(root):
    """Every mutation script in the tree, by its path."""
    found = []
    for directory, inner, files in os.walk(root):
        inner[:] = [d for d in inner if d not in NOT_SEARCHED and not d.startswith(".")]
        found += [os.path.join(directory, f) for f in files if SCRIPT.match(f)]
    return sorted(found)


def check(root, scripts, say):
    """The check itself: one line for each script that is right, one for each failure,
    and the count last. Returns the exit status."""
    scripts = scripts or scripts_under(root)
    if not scripts:
        say("no mutation script found")
        return 1
    failures = 0
    total = 0
    for script in scripts:
        shown = os.path.relpath(script, root)
        try:
            found = mutations(script)
        except Shape as why:
            failures += 1
            say(f"NOT IN THE SHAPE  {shown}: {why}")
            continue
        bad = 0
        named = [file for _, _, places in found for file, _, _ in places]
        if len(found) > 1 and not any(os.path.isfile(os.path.join(root, f)) for f in named):
            failures += 1
            say(
                f"NOT IN THE SHAPE  {shown}: not one of its {len(found)} mutations names a "
                f"file that is there (the first: {named[0]!r}); the words come as name, "
                "file, text, text, and the file is a path from the top of the repository"
            )
            continue
        total += len(found)
        for line, name, places in found:
            for file, old, new in places:
                why = None
                target = os.path.join(root, file)
                if not os.path.isfile(target):
                    why = f"its file {file} is not there"
                elif not old:
                    why = "the text it looks for is empty"
                elif old == new:
                    why = "it puts back the text it looks for"
                else:
                    with open(target, encoding="utf-8") as f:
                        count = f.read().count(old)
                    if count != 1:
                        why = f"its text is found {count} times in {file}, not once"
                if why:
                    bad += 1
                    say(f"NO LONGER APPLIES  {shown}: line {line}: {name!r}: {why}")
        failures += bad
        if not bad:
            say(f"ok  {shown}: {len(found)} mutations")
    say(f"== mutation patterns: {len(scripts)} scripts, {total} mutations read, {failures} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
