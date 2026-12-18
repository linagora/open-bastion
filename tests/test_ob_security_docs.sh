#!/bin/bash
# test_ob_security_docs.sh
#
# Keeps the "Conditions of employment" list in step with what quotes it.
#
# The CE ids are now carried by artefacts an operator receives rather than by a
# page they may never open: the checklist ob-builder writes next to each
# artefact, the text the setup scripts print, and their own messages. A row
# renamed, renumbered or dropped in doc/security.rst leaves those artefacts
# pointing at a condition that no longer exists, and nothing notices -- Sphinx
# fails on a :ref: that does not resolve, not on a string in a Markdown
# template, and the scripts' messages are only read by an operator at the worst
# possible moment.
#
# Two directions are checked, because either half can rot alone: every id an
# artefact quotes must exist in the guide, and the guide's own list must stay
# complete -- numbered without a gap, three columns per row, no cell left to
# fill in later.

set -uo pipefail

TESTS_RUN=0
TESTS_PASSED=0
TESTS_FAILED=0

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
DOC="$ROOT_DIR/doc/security.rst"
INDEX="$ROOT_DIR/doc/index.rst"

# Everything that quotes a CE id to a reader.
CITERS=(
    "admin-builder/templates/PORTAL-CHECKLIST.md.in"
    "share/ob-portal-prerequisites.txt"
    "scripts/ob-bastion-setup"
    "scripts/ob-desktop-setup"
    "scripts/ob-post-upgrade"
)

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

[ -f "$DOC" ] || { echo "SKIP: doc/security.rst not found"; exit 0; }

echo "=== conditions of employment: the guide and what quotes it ==="

# The rows of the table, in document order.
doc_ids() {
    grep -oE '^   \* - CE[0-9]{2}$' "$DOC" | awk '{print $NF}'
}

test_section_exists() {
    if grep -qx '\.\. _conditions-of-employment:' "$DOC" \
       && grep -qx 'Conditions of employment' "$DOC"; then
        pass "the guide carries a Conditions of employment section, with its anchor"
    else
        fail "the guide carries a Conditions of employment section, with its anchor" \
             "$DOC has no '.. _conditions-of-employment:' target"
    fi
}

test_rows_numbered_without_gap() {
    local ids n missing=""
    ids=$(doc_ids)
    n=$(printf '%s\n' "$ids" | grep -c .)
    if [ "$n" -eq 0 ]; then
        fail "the conditions are numbered CE01..CEnn without a gap" "no CE row found"
        return
    fi
    while read -r want; do
        printf '%s\n' "$ids" | grep -qx "$want" || missing="$missing $want"
    done < <(seq -f 'CE%02g' 1 "$n")
    if [ -z "$missing" ]; then
        pass "the conditions are numbered CE01..CE$n without a gap"
    else
        fail "the conditions are numbered CE01..CEnn without a gap" \
             "absent:$missing (the list has $n rows)"
    fi
}

test_rows_are_complete() {
    # Every row: the id, the condition, and how to verify it. A row missing a
    # cell still renders, and reads as a condition nobody has to satisfy.
    local bad
    bad=$(awk '
        /^   \* - CE[0-9][0-9]$/ {
            if (row != "" && cells != 3) printf "%s(%d) ", row, cells
            row = $NF; cells = 1; next
        }
        row != "" && /^     - / { cells++ }
        END { if (row != "" && cells != 3) printf "%s(%d) ", row, cells }
    ' "$DOC")
    if [ -z "$bad" ]; then
        pass "every condition has its check and what stays unprotected"
    else
        fail "every condition has its check and what stays unprotected" \
             "row(cells): $bad"
    fi
}

test_no_cell_left_to_fill_in() {
    local empty
    empty=$(awk '
        /^   \* - CE[0-9][0-9]$/ { row = $NF; next }
        row != "" && /^     - *$/ { printf "%s: empty cell ", row }
        row != "" && /^     - .*(TODO|\xc3\x80 COMPL\xc3\x89TER|TBD)/ { printf "%s: placeholder ", row }
    ' "$DOC")
    if [ -z "$empty" ]; then
        pass "no condition is left as a placeholder"
    else
        fail "no condition is left as a placeholder" "$empty"
    fi
}

test_quoted_ids_exist() {
    local f missing="" ids id
    ids=$(doc_ids)
    for f in "${CITERS[@]}"; do
        while read -r id; do
            [ -n "$id" ] || continue
            printf '%s\n' "$ids" | grep -qx "$id" || missing="$missing $f:$id"
        done < <(grep -oE 'CE[0-9]{2}' "$ROOT_DIR/$f" 2>/dev/null | sort -u)
    done
    if [ -z "$missing" ]; then
        pass "every CE id the artefacts quote is a row of the guide"
    else
        fail "every CE id the artefacts quote is a row of the guide" \
             "unknown:$missing"
    fi
}

test_checklist_resolves_its_ids() {
    local t="$ROOT_DIR/admin-builder/templates/PORTAL-CHECKLIST.md.in"
    if grep -q 'Conditions of employment' "$t"; then
        pass "the generated checklist says where its CE ids are explained"
    else
        fail "the generated checklist says where its CE ids are explained" \
             "$t quotes CE ids without naming the section"
    fi
}

test_guide_links_to_the_section() {
    if grep -q 'conditions-of-employment' "$INDEX"; then
        pass "the guide index links to the conditions of employment"
    else
        fail "the guide index links to the conditions of employment" \
             "$INDEX has no :ref: to the section"
    fi
}

run_test test_section_exists
run_test test_rows_numbered_without_gap
run_test test_rows_are_complete
run_test test_no_cell_left_to_fill_in
run_test test_quoted_ids_exist
run_test test_checklist_resolves_its_ids
run_test test_guide_links_to_the_section

echo
echo "Tests run: $TESTS_RUN, passed: $TESTS_PASSED, failed: $TESTS_FAILED"
[ "$TESTS_FAILED" -eq 0 ]
