#!/bin/bash
# test_ob_b64.sh
#
# The one base64 decoder, str_b64_decode() (#480, #481), against its named
# cases and the two decoders it replaced.
#
# The unit suite is tests/test_b64.c (ctest test_b64). The mutation runner
# only runs shell suites, so this one compiles test_b64.c against the CURRENT
# sources itself -- a mutant of src/str_utils.c or src/ssh_key_policy.c is
# then what gets tested, never a binary built before it -- and runs it.
#
# When the compiler can, it builds with AddressSanitizer and UBSan: a decoder
# whose length rules were loosened reads and writes past its buffers, and the
# sanitizers turn that into a failure even where the verdicts still agree.

set -uo pipefail

TESTS_RUN=0
TESTS_PASSED=0
TESTS_FAILED=0

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"

pass() { TESTS_PASSED=$((TESTS_PASSED + 1)); echo "  PASS: $1"; }
fail() { TESTS_FAILED=$((TESTS_FAILED + 1)); echo "  FAIL: $1${2:+ - $2}"; }

if ! command -v cc >/dev/null 2>&1 && ! command -v gcc >/dev/null 2>&1; then
    echo "SKIP: no C compiler"
    exit 0
fi
CC_BIN=$(command -v cc || command -v gcc)

# Beside the build tree when there is one, as test_ob_ssh_key_blob.sh does.
SCRATCH_BASE="${OB_BUILD_DIR:-$ROOT_DIR/build}"
[ -d "$SCRATCH_BASE" ] || SCRATCH_BASE="${TMPDIR:-/tmp}"
SCRATCH=$(mktemp -d "$SCRATCH_BASE/ob-b64.XXXXXX") \
    || { echo "  FAIL: cannot create a scratch directory"; exit 1; }
trap 'rm -rf "$SCRATCH"' EXIT INT TERM

echo "=== str_b64_decode(): both grammars, and the decoders it replaced ==="

crypto=$(pkg-config --cflags --libs libcrypto 2>/dev/null || echo -lcrypto)
CFLAGS="-std=c11 -D_GNU_SOURCE -DSSH_KEY_POLICY_TEST -O1 -g -Wall -Wextra -Werror"
SRCS=("$ROOT_DIR/tests/test_b64.c" "$ROOT_DIR/src/str_utils.c"
      "$ROOT_DIR/src/ssh_key_policy.c")

# The sanitizers only if they both build AND run here (some containers lack
# the runtime, or forbid what ASan needs).
SAN="-fsanitize=address,undefined -fno-sanitize-recover=all"
printf 'int main(void){return 0;}\n' > "$SCRATCH/probe.c"
# shellcheck disable=SC2086 # flag lists
if "$CC_BIN" $SAN -o "$SCRATCH/probe" "$SCRATCH/probe.c" >/dev/null 2>&1 \
        && "$SCRATCH/probe" >/dev/null 2>&1; then
    how="with ASan+UBSan"
else
    SAN=""
    how="without sanitizers (not available here)"
fi

TESTS_RUN=$((TESTS_RUN + 1))
# shellcheck disable=SC2086 # flag lists
if "$CC_BIN" $CFLAGS $SAN -I"$ROOT_DIR/include" -o "$SCRATCH/test_b64" \
        "${SRCS[@]}" $crypto >"$SCRATCH/cc.log" 2>&1; then
    pass "test_b64 builds against the current sources, $how"
else
    fail "test_b64 builds against the current sources" "$(head -20 "$SCRATCH/cc.log")"
    echo
    echo "Tests run: $TESTS_RUN, passed: $TESTS_PASSED, failed: $TESTS_FAILED"
    exit 1
fi

TESTS_RUN=$((TESTS_RUN + 1))
if out=$(ASAN_OPTIONS=detect_leaks=1 "$SCRATCH/test_b64" 2>&1); then
    pass "named cases, bound and differential: $(tail -1 <<<"$out")"
else
    fail "test_b64" "$(grep -E 'FAIL|ERROR|runtime error|checks' <<<"$out" | head -20)"
fi

echo
echo "Tests run: $TESTS_RUN, passed: $TESTS_PASSED, failed: $TESTS_FAILED"
[ "$TESTS_FAILED" -eq 0 ]
