#!/bin/bash
# test_ob_doc_no_external_assets.sh
#
# Fails when a generated page makes the reader's browser fetch something from
# another host: a <script src>, a stylesheet <link href>, an <img src>, an
# <iframe src>, a <source src>, an <object data>. Those are the attributes a
# browser loads by itself, silently, on every visit. A plain <a href> is a link
# the reader may follow, and is not what this looks at.
#
# The property is that the manual runs and loads what it ships. It is invisible
# in the sources: sphinxcontrib-mermaid 1.0.0 put module scripts pointing at
# cdn.jsdelivr.net into every page that held a diagram, svg output included, so
# a reader executed a library the figures do not need. The figures are stored
# SVGs now (doc/diagrams/, rendered by scripts/render-mermaid-diagrams), and
# this test is what notices when a dependency, a theme or a pasted snippet
# starts fetching from another host again. Both documentation jobs run it:
# CI's on a plain build, the release's on the tree it publishes.
#
# Usage: tests/test_ob_doc_no_external_assets.sh [html-dir]
#
# With no argument the tree CI's documentation job leaves at build/doc/html is
# inspected; without it the script builds doc/ into a temporary directory, so
# the suite runs this without a prior build. An argument that does not exist is
# a failure, not a skip: a typo in a workflow would otherwise check nothing.

set -uo pipefail

TESTS_RUN=0
TESTS_PASSED=0
TESTS_FAILED=0

ok() { TESTS_PASSED=$((TESTS_PASSED + 1)); echo "  ok   $1"; }
fail() { TESTS_FAILED=$((TESTS_FAILED + 1)); echo "  FAIL: $1${2:+ - $2}"; }

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
TREE="${1:-}"
TMPDIR_BUILD=""
trap '[ -n "$TMPDIR_BUILD" ] && rm -rf "$TMPDIR_BUILD"' EXIT

echo "=== no page loads an asset from another host ==="
echo

if [ -n "$TREE" ]; then
    if [ ! -d "$TREE" ]; then
        fail "the HTML tree given on the command line exists" "$TREE"
        echo
        echo "Tests run: $TESTS_RUN, passed: $TESTS_PASSED, failed: $TESTS_FAILED"
        exit 1
    fi
elif [ -d "$ROOT_DIR/build/doc/html" ]; then
    TREE="$ROOT_DIR/build/doc/html"
elif command -v sphinx-build >/dev/null 2>&1; then
    TMPDIR_BUILD="$(mktemp -d)"
    TREE="$TMPDIR_BUILD/html"
    echo "  ..   no build/doc/html; building doc/ into $TREE"
    if ! sphinx-build -q -b html "$ROOT_DIR/doc" "$TREE" >"$TMPDIR_BUILD/build.log" 2>&1; then
        fail "doc/ builds" "$(tail -3 "$TMPDIR_BUILD/build.log")"
        echo
        echo "Tests run: $TESTS_RUN, passed: $TESTS_PASSED, failed: $TESTS_FAILED"
        exit 1
    fi
else
    echo "  SKIP: no build/doc/html and no sphinx-build to produce one"
    echo
    echo "Tests run: $TESTS_RUN, passed: $TESTS_PASSED, failed: $TESTS_FAILED"
    exit 0
fi

echo "  ..   tree: $TREE"

# One python pass over the tree: walking HTML with grep would miss attributes
# spread over lines, and would have to be repeated for each kind of tag.
out=$(python3 - "$TREE" <<'PY'
import os
import re
import sys

FETCH = {
    "script": "src",
    "img": "src",
    "iframe": "src",
    "source": "src",
    "object": "data",
    "link": "href",
}
TAG = re.compile(r"<(script|img|iframe|source|object|link)\b([^>]*)>", re.I | re.S)
ATTR = re.compile(r'([a-zA-Z_:.-]+)\s*=\s*"([^"]*)"')
# rel values a browser fetches without being asked to.
FETCHING_REL = ("stylesheet", "preload", "icon", "apple-touch-icon", "manifest")
EXTERNAL = re.compile(r"^(?:https?:)?//", re.I)

root = sys.argv[1]
bad = []
for dirpath, _dirs, files in os.walk(root):
    for name in files:
        if not name.endswith(".html"):
            continue
        path = os.path.join(dirpath, name)
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        rel_name = os.path.relpath(path, root)
        for tag in TAG.finditer(text):
            kind = tag.group(1).lower()
            attrs = {k.lower(): v for k, v in ATTR.findall(tag.group(2))}
            if kind == "link":
                rel = attrs.get("rel", "").lower()
                if not any(r in rel for r in FETCHING_REL):
                    continue
            url = attrs.get(FETCH[kind], "")
            if url and EXTERNAL.match(url):
                bad.append("%s: <%s %s=%r>" % (rel_name, kind, FETCH[kind], url))

for line in bad[:20]:
    print(line)
print("COUNT %d" % len(bad))
PY
)

count=$(printf '%s\n' "$out" | sed -n 's/^COUNT //p')
TESTS_RUN=$((TESTS_RUN + 1))
if [ "${count:-1}" -gt 0 ]; then
    fail "every page loads only what the tree ships" \
         "$(printf '%s\n' "$out" | grep -v '^COUNT ' | head -5 | tr '\n' ' ')"
else
    ok "every page loads only what the tree ships"
fi

echo
echo "Tests run: $TESTS_RUN, passed: $TESTS_PASSED, failed: $TESTS_FAILED"
[ "$TESTS_FAILED" -eq 0 ]
