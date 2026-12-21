#!/bin/bash
# test_ob_doc_links.sh
#
# Fails when a documentation link points at a file that is not there.
#
# sphinx-build -W catches one kind: a :doc: (or :ref:) role whose target does
# not resolve. It says nothing about the other three, and this tree writes all
# of them:
#
#   - a relative hyperlink, Markdown `](path)` or ReST `label <path>`_. The
#     build treats it as an ordinary external link and never looks at the file
#     behind it, so SECURITY.md pointed at the deleted study pages through a
#     branch and the doc job stayed green;
#   - a literal path in a code span or a C comment, which is how the PAM module
#     and the mutation catalogue kept citing a chapter that no longer existed;
#   - a :doc: target, which the build does check -- repeated here because this
#     suite also has to hold when it runs without Sphinx, and because a failure
#     that names the file and line is worth more than a warning line.
#
# CHANGELOG.md and UPGRADE-NOTES.md are exempt from the literal-path check
# only: they are released history, so the 0.7.0 section keeps citing the paths
# that release shipped. Their Markdown links are still checked.

set -uo pipefail

TESTS_RUN=0
TESTS_PASSED=0
TESTS_FAILED=0

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"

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

[ -d "$ROOT_DIR/doc" ] || { echo "SKIP: $ROOT_DIR/doc not found"; exit 0; }
command -v python3 >/dev/null || { echo "SKIP: python3 is required"; exit 0; }

echo "=== documentation links resolve ==="

# One pass, one finding per line: "<kind><TAB><file>:<line> <target>".
findings=$(python3 - "$ROOT_DIR" <<'PY'
import io, os, re, subprocess, sys

root = sys.argv[1]
os.chdir(root)

try:
    files = subprocess.run(["git", "ls-files"], capture_output=True,
                           text=True, check=True).stdout.split()
except (OSError, subprocess.CalledProcessError):
    files = []
    for base, dirs, names in os.walk("."):
        dirs[:] = [d for d in dirs if d not in (".git", "build", ".venv", "node_modules")]
        for name in names:
            files.append(os.path.relpath(os.path.join(base, name)))

# Released history: its citations describe the tree as it shipped.
HISTORY = {"CHANGELOG.md", "UPGRADE-NOTES.md"}

markdown_link = re.compile(r"\]\(([^)\s]+)")
rest_link = re.compile(r"`[^`<]*<([^`>]+)>`_")
doc_role = re.compile(r":doc:`[^`<]*<([^`>]+)>`")
literal_path = re.compile(r"(?<![\w/.-])((?:[\w.-]+/)*[\w.-]+\.rst)")

out = []


def is_remote(target):
    return target.startswith(("http://", "https://", "mailto:", "#", "ftp://"))


def local_file_resolves(target, source):
    path = target.split("#")[0]
    if not re.search(r"\.(rst|md|txt|html|png|svg|jpg|jpeg|gif)$", path):
        return True  # not a file reference, nothing to resolve
    return any(os.path.exists(candidate) for candidate in
               (os.path.normpath(os.path.join(os.path.dirname(source), path)),
                os.path.normpath(path)))


def doc_target_resolves(target, source):
    """Resolve a :doc: target the way Sphinx does: from the source directory
    when relative, from doc/ when it starts with a slash."""
    path = target.split("#")[0]
    if path.startswith("/"):
        docname = os.path.normpath(path.lstrip("/"))
    else:
        docname = os.path.normpath(os.path.join(
            os.path.dirname(os.path.relpath(source, "doc")), path))
    return any(os.path.exists(os.path.join("doc", candidate)) for candidate in
               (docname + ".rst", docname + ".md",
                os.path.join(docname, "index.rst"), os.path.join(docname, "README.md")))


for source in files:
    try:
        if os.path.getsize(source) > 2_000_000:
            continue
        with open(source, "rb") as fh:
            if b"\0" in fh.read(4096):
                continue
        text = io.open(source, encoding="utf-8").read()
    except (OSError, UnicodeDecodeError):
        continue
    markup = source.endswith((".rst", ".md"))
    for lineno, line in enumerate(text.splitlines(), 1):
        where = "%s:%d" % (source, lineno)
        if markup:
            for target in markdown_link.findall(line):
                if not is_remote(target) and not local_file_resolves(target, source):
                    out.append("link\t%s %s" % (where, target))
            for target in rest_link.findall(line):
                if not is_remote(target) and not local_file_resolves(target, source):
                    out.append("link\t%s %s" % (where, target))
            for target in doc_role.findall(line):
                if not doc_target_resolves(target, source):
                    out.append("doctarget\t%s %s" % (where, target))
        if source in HISTORY:
            continue
        for target in literal_path.findall(line):
            # Only a path into doc/ counts as a citation; a bare file name in a
            # template, or a module called docutils.parsers.rst, is not one.
            # The tests spell the root as ROOT_DIR/, so strip it before
            # resolving.
            path = re.sub(r"^\$?ROOT_DIR/", "", target)
            if not path.startswith("doc/") and "/doc/" not in "/" + path:
                continue
            if not any(os.path.exists(candidate) for candidate in
                       (os.path.normpath(os.path.join(os.path.dirname(source), path)),
                        os.path.normpath(path))):
                out.append("literal\t%s %s" % (where, target))

print("\n".join(out))
PY
)

finding() {
    printf '%s\n' "$findings" | awk -F'\t' -v kind="$1" '$1 == kind { print $2 }'
}

test_relative_links_resolve() {
    local bad
    bad=$(finding link)
    if [ -z "$bad" ]; then
        pass "every relative documentation link resolves"
    else
        fail "every relative documentation link resolves" \
             "$(printf '%s' "$bad" | head -5)"
    fi
}

test_doc_targets_resolve() {
    local bad
    bad=$(finding doctarget)
    if [ -z "$bad" ]; then
        pass "every :doc: target resolves"
    else
        fail "every :doc: target resolves" "$(printf '%s' "$bad" | head -5)"
    fi
}

test_cited_paths_exist() {
    local bad
    bad=$(finding literal)
    if [ -z "$bad" ]; then
        pass "every chapter a page or a comment cites exists"
    else
        fail "every chapter a page or a comment cites exists" \
             "$(printf '%s' "$bad" | head -5)"
    fi
}

run_test test_relative_links_resolve
run_test test_doc_targets_resolve
run_test test_cited_paths_exist

echo
echo "Tests run: $TESTS_RUN, passed: $TESTS_PASSED, failed: $TESTS_FAILED"
[ "$TESTS_FAILED" -eq 0 ]
