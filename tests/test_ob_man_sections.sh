#!/bin/bash
# test_ob_man_sections.sh
#
# Keeps every man page reference in step with what the build and the packages
# actually install.
#
# The authority is man_pages in doc/conf.py: the man builder derives the file
# name from that tuple, so the section there is the one a reader finds when
# they type `man <section> <name>`. A reference written with another section
# sends them to a page no installed system has, and nothing else notices --
# Sphinx resolves :doc: targets by document, not by the "(8)" in the label,
# so the wrong number renders as ordinary prose. That is how ob-builder was
# cited with section 8 while man_pages and every package install it as
# ob-builder.1.
#
# Three directions, because each can rot alone: the section declared must be
# the one the packaging installs, every reference must name a page that
# exists, and every reference must carry the declared section.

set -uo pipefail

TESTS_RUN=0
TESTS_PASSED=0
TESTS_FAILED=0

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
CONF="$ROOT_DIR/doc/conf.py"

pass() { TESTS_PASSED=$((TESTS_PASSED + 1)); echo "  PASS: $1"; }
fail() { TESTS_FAILED=$((TESTS_FAILED + 1)); echo "  FAIL: $1${2:+ - $2}"; }
run_test() {
    TESTS_RUN=$((TESTS_RUN + 1))
    if ! declare -F "$1" >/dev/null; then
        fail "$1 is listed as a test but is not defined"
        return
    fi
    "$@"
}

[ -f "$CONF" ] || { echo "SKIP: $CONF not found"; exit 0; }
command -v python3 >/dev/null || { echo "SKIP: python3 is required"; exit 0; }

echo "=== man page sections: declared, installed, cited ==="

# One pass over the tree: the declared map comes from doc/conf.py, the
# installed one from the packaging manifests (and from the generated files when
# a build tree is present), the citations from every tracked file. Each finding
# is printed as "<kind><TAB><message>" so the tests below only assert on
# emptiness and quote what the pass found.
findings=$(python3 - "$ROOT_DIR" <<'PY'
import ast, io, os, re, subprocess, sys

root = sys.argv[1]


def conf_value(name):
    src = io.open(os.path.join(root, "doc/conf.py"), encoding="utf-8").read()
    start = src.index(name + " = ")
    rest = src[start + len(name) + 3:]
    opener = rest[0]
    closer = "]" if opener == "[" else "}"
    depth = 0
    for i, ch in enumerate(rest):
        if ch == opener:
            depth += 1
        elif ch == closer:
            depth -= 1
            if depth == 0:
                return ast.literal_eval(rest[: i + 1].replace("man_author", '"A"'))
    raise SystemExit("%s is not a literal" % name)


pages = {name: section
         for _doc, name, _desc, _auth, section in conf_value("man_pages")}
for name, aliases in conf_value("man_name_aliases").items():
    for alias in aliases:
        pages[alias] = pages[name]

out = []

# What the packages install: usr/share/man/man<N>/<name>.<N>
installed = {}
for entry in os.listdir(os.path.join(root, "debian")):
    if not entry.endswith(".install"):
        continue
    path = os.path.join(root, "debian", entry)
    for line in io.open(path, encoding="utf-8"):
        m = re.match(r"usr/share/man/man([1-9])/([a-z0-9._-]+)\.\1$", line.strip())
        if m:
            installed.setdefault(m.group(2), set()).add(int(m.group(1)))

for name, section in sorted(pages.items()):
    sections = installed.get(name)
    if not sections:
        out.append("installed\t%s(%d) is declared but no package installs it"
                   % (name, section))
    elif section not in sections:
        out.append("installed\t%s is declared as (%d) but installed as man%s"
                   % (name, section, ", man".join(str(s) for s in sorted(sections))))
for name in sorted(set(installed) - set(pages)):
    out.append("installed\t%s is installed but not declared in man_pages" % name)

# What the man target generated, when a build tree is there.
man_dir = os.path.join(root, "build", "man")
if os.path.isdir(man_dir):
    generated = {f.rsplit(".", 1)[0]: int(f.rsplit(".", 1)[1])
                 for f in os.listdir(man_dir) if re.match(r".*\.[1-9]$", f)}
    for name, section in sorted(pages.items()):
        if name in generated and generated[name] != section:
            out.append("installed\t%s is declared as (%d) but built as .%d"
                       % (name, section, generated[name]))

# What the tree cites: name(section), for our pages only.
cited = re.compile(r"(?<![\w./-])(ob-[a-z0-9-]+|openbastion\.conf)\(([1-9])\)")
try:
    files = subprocess.run(["git", "-C", root, "ls-files"],
                           capture_output=True, text=True, check=True).stdout.split()
except (OSError, subprocess.CalledProcessError):
    files = []
    for base, dirs, names in os.walk(root):
        dirs[:] = [d for d in dirs if d not in
                   (".git", "build", ".venv", "node_modules", "tmp")]
        for name in names:
            files.append(os.path.relpath(os.path.join(base, name), root))

for rel in files:
    path = os.path.join(root, rel)
    try:
        if os.path.getsize(path) > 2_000_000:
            continue
        with open(path, "rb") as fh:
            if b"\0" in fh.read(4096):
                continue
        text = io.open(path, encoding="utf-8").read()
    except (OSError, UnicodeDecodeError):
        continue
    for lineno, line in enumerate(text.splitlines(), 1):
        for name, section in cited.findall(line):
            if name not in pages:
                out.append("unknown\t%s:%d cites %s(%s), which is not a page"
                           % (rel, lineno, name, section))
            elif pages[name] != int(section):
                out.append("section\t%s:%d cites %s(%s), declared %s(%d)"
                           % (rel, lineno, name, section, name, pages[name]))

print("\n".join(out))
PY
)

finding() {
    printf '%s\n' "$findings" | awk -F'\t' -v kind="$1" '$1 == kind { print $2 }'
}

test_declared_sections_are_installed() {
    local bad
    bad=$(finding installed)
    if [ -z "$bad" ]; then
        pass "every page is installed at the section doc/conf.py declares"
    else
        fail "every page is installed at the section doc/conf.py declares" \
             "$(printf '%s' "$bad" | head -5)"
    fi
}

test_references_name_a_real_page() {
    local bad
    bad=$(finding unknown)
    if [ -z "$bad" ]; then
        pass "every man page reference names a page the build generates"
    else
        fail "every man page reference names a page the build generates" \
             "$(printf '%s' "$bad" | head -5)"
    fi
}

test_references_use_the_declared_section() {
    local bad
    bad=$(finding section)
    if [ -z "$bad" ]; then
        pass "every man page reference carries the declared section"
    else
        fail "every man page reference carries the declared section" \
             "$(printf '%s' "$bad" | head -5)"
    fi
}

run_test test_declared_sections_are_installed
run_test test_references_name_a_real_page
run_test test_references_use_the_declared_section

echo
echo "Tests run: $TESTS_RUN, passed: $TESTS_PASSED, failed: $TESTS_FAILED"
[ "$TESTS_FAILED" -eq 0 ]
