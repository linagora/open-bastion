#!/bin/bash
# test_ob_builder_issuer.sh
#
# ob-builder compares portal_url with the issuer the portal announces (#505).
# Hosts expect it as `iss` of signed answers, and LLNG >= 2.24 checks client
# assertion audiences against it: a mismatch is always reported, and stops the
# build when some artefact would check signatures.

# Variables set here are read by the eval'd ob-builder.
# shellcheck disable=SC2034

set -u

TESTS_PASSED=0
TESTS_FAILED=0

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILDER="$REPO_ROOT/admin-builder/ob-builder"
export OB_BUILDER_LIB_DIR="$REPO_ROOT/admin-builder/lib"
export OB_BUILDER_SHARE="$REPO_ROOT/admin-builder"

TEST_TMPDIR=$(mktemp -d)
trap 'rm -rf "$TEST_TMPDIR"' EXIT

test_pass() { echo -e "${GREEN}✓${NC} $1"; ((TESTS_PASSED++)); return 0; }
test_fail() {
    echo -e "${RED}✗${NC} $1"
    [ -n "${2:-}" ] && echo -e "  ${YELLOW}Details:${NC} $2"
    ((TESTS_FAILED++))
    return 0
}

FAKE_KEYRING="$TEST_TMPDIR/keyring.gpg"
printf 'not-a-real-keyring\n' > "$FAKE_KEYRING"

# $1: portal_url, $2: response_signing.
write_config() {
    cat > "$TEST_TMPDIR/build.yml" <<YML
deployment_slug: demo
scenario: token-only
portal_url: $1
client_id: pam-access
client_secret_mode: prompt
server_group: default
target_role: "bastion,backend"
response_signing: $2
auto_enroll_setup: yes
allowed_bastions: ""
roles:
  backend:
    client_id: ob-backends
YML
}

# Run "$@" in a subshell holding ob-builder's functions, the portal stubbed:
# it announces $ISSUER; FAIL_JWKS lists the client_ids without a usable JWKS.
# REAL_DISCOVERY=1 keeps the real sso_validate_url, over a stubbed curl.
# STRICT=1 keeps the script's `set -euo pipefail`.
with_builder() {
    (
        if [ "${STRICT:-0}" = 1 ]; then
            eval "$(sed -e '/^main "\$@"$/d' "$BUILDER")"
        else
            eval "$(sed -e 's/^set -euo pipefail$//' -e '/^main "\$@"$/d' "$BUILDER")"
        fi
        BUILD_DATE="2026-01-01T00:00:00Z"
        export OB_BUILDER_NON_INTERACTIVE=1
        if [ "${REAL_DISCOVERY:-0}" = 1 ]; then
            curl() {
                printf '{"issuer":"%s","token_endpoint":"%soauth2/token","device_authorization_endpoint":"x"}\n' \
                    "$ISSUER" "$ISSUER"
            }
        else
            sso_validate_url() { SSO_ISSUER="${ISSUER:-}"; }
        fi
        sso_fetch_ca() {
            printf 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeFakeFakeFakeFakeFakeFakeFakeFakeFake ca\n' > "$2"
            SSO_CA_FINGERPRINT="SHA256:fake"
        }
        sso_fetch_krl() { : > "$2"; }
        sso_fetch_jwks() {
            case " ${FAIL_JWKS:-} " in *" $3 "*) return 1 ;; esac
            printf '{"keys":[{"crv":"Ed25519","kid":"k-%s","kty":"OKP","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}\n' "$3" > "$2"
        }
        "$@"
    )
}

# build PORTAL_URL MODE: sets RC and LOG.
build() {
    local d="$TEST_TMPDIR/out"
    rm -rf "$d"; mkdir -p "$d/shell"
    write_config "$1" "$2"
    LOG="$TEST_TMPDIR/build.log"
    RC=0
    with_builder main --config "$TEST_TMPDIR/build.yml" --repo-keyring "$FAKE_KEYRING" \
        --output-shell "$d/shell" --output-ansible "$d/tree" >"$LOG" 2>&1 || RC=$?
}

warned() { grep -q 'announces issuer' "$LOG"; }
stopped() { grep -q 'refuse every signed answer' "$LOG"; }
built() { [ -e "$TEST_TMPDIR/out/tree/roles/open-bastion-backend/defaults/main.yml" ]; }
detail() { echo "rc=$RC $(grep -E 'WARN|ERROR' "$LOG" | tail -6)"; }

U=https://sso.example.com

test_matching_issuer() {
    local bad="" pair portal iss
    for pair in "$U|$U" "$U|$U/" "$U/|$U" "$U/|$U///" "$U///|$U/"; do
        portal=${pair%|*}; iss=${pair#*|}
        ISSUER=$iss build "$portal" required
        { [ "$RC" = 0 ] && built && ! warned; } || bad="$bad [$portal|$iss $(detail)]"
    done
    [ -z "$bad" ] && test_pass "same issuer, trailing slashes aside: silent" \
                  || test_fail "a matching issuer is reported" "$bad"
}

test_mismatch_stops() {
    local mode bad="" iss=https://auth.example.com
    for mode in prefer required; do
        ISSUER=$iss build "$U" "$mode"
        { [ "$RC" != 0 ] && stopped && ! built \
          && grep -q "portal_url is $U but the portal announces issuer $iss" "$LOG" \
          && grep -q 'oidcServiceMetaDataIssuer' "$LOG" \
          && grep -q -- '--response-signing off' "$LOG"; } || bad="$bad $mode: $(detail)"
    done
    [ -z "$bad" ] && test_pass "mismatch under prefer and required: the build stops, naming both values" \
                  || test_fail "a mismatch with signed answers builds" "$bad"
}

test_mismatch_exact() {
    local bad="" iss
    for iss in http://sso.example.com "$U:443" https://SSO.example.com "$U/auth"; do
        ISSUER=$iss build "$U" prefer
        { [ "$RC" != 0 ] && stopped; } || bad="$bad [$iss $(detail)]"
    done
    [ -z "$bad" ] && test_pass "scheme, :443, case and path differences are mismatches" \
                  || test_fail "a different issuer passes as the same" "$bad"
}

test_mismatch_signing_off() {
    ISSUER=https://auth.example.com build "$U" off
    if [ "$RC" = 0 ] && built && warned && grep -q 'invalid_client' "$LOG" && ! stopped; then
        test_pass "mismatch under off: builds, with the warning"
    else
        test_fail "mismatch under off" "$(detail)"
    fi
}

test_mismatch_no_jwks() {
    ISSUER=https://auth.example.com FAIL_JWKS="pam-access ob-backends" build "$U" prefer
    if [ "$RC" = 0 ] && built && warned && ! stopped; then
        test_pass "mismatch without any usable JWKS: builds, with the warning"
    else
        test_fail "mismatch without JWKS" "$(detail)"
    fi
}

test_mismatch_one_jwks() {
    local bad="" cid
    for cid in pam-access ob-backends; do
        ISSUER=https://auth.example.com FAIL_JWKS=$cid build "$U" prefer
        { [ "$RC" != 0 ] && stopped; } || bad="$bad [without $cid: $(detail)]"
    done
    [ -z "$bad" ] && test_pass "mismatch with a JWKS for one of two relying parties: stops" \
                  || test_fail "one signed role does not stop the build" "$bad"
}

# The issuer as the real discovery parser leaves it.
test_real_discovery() {
    local bad=""
    REAL_DISCOVERY=1 ISSUER="$U/" build "$U" prefer
    { [ "$RC" = 0 ] && built && ! warned; } || bad="$bad same: $(detail)"
    REAL_DISCOVERY=1 ISSUER=https://auth.example.com/ build "$U" prefer
    { [ "$RC" != 0 ] && stopped && grep -q 'issuer https://auth.example.com/' "$LOG"; } \
        || bad="$bad other: $(detail)"
    [ -z "$bad" ] && test_pass "discovery document: its issuer is the one compared" \
                  || test_fail "the discovered issuer is not checked" "$bad"
}

# set -e is live in the real script: every path that must return does.
test_strict_mode() {
    local bad="" case_ name mode iss out rc
    for case_ in "empty|prefer|" "same|prefer|$U/" "off|off|https://a" "nojwks|prefer|https://a" "die|prefer|https://a"; do
        IFS='|' read -r name mode iss <<<"$case_"
        # No `|| rc=$?` here: it would switch errexit off inside the subshell.
        out=$(STRICT=1 ISSUER=$iss with_builder eval '
            WORK_DIR='"$TEST_TMPDIR"'/strict; rm -rf "$WORK_DIR"; mkdir -p "$WORK_DIR"
            PORTAL_URL='"$U"'; CLIENT_ID=pam-access; TARGET_ROLES=(bastion)
            RESPONSE_SIGNING='"$mode"'; SSO_ISSUER=$ISSUER
            [ '"$name"' = nojwks ] || echo x > "$WORK_DIR/jwks.json"
            check_sso_issuer
            echo survived' 2>&1)
        rc=$?
        if [ "$name" = die ]; then
            { [ "$rc" != 0 ] && grep -q 'refuse every signed answer' <<<"$out"; } || bad="$bad $name:rc=$rc"
        else
            grep -qx survived <<<"$out" || bad="$bad $name:rc=$rc"
        fi
    done
    [ -z "$bad" ] && test_pass "set -euo pipefail: only the mismatch with a JWKS exits" \
                  || test_fail "check_sso_issuer trips set -e" "$bad"
}

test_matching_issuer
test_mismatch_stops
test_mismatch_exact
test_mismatch_signing_off
test_mismatch_no_jwks
test_mismatch_one_jwks
test_real_discovery
test_strict_mode

echo ""
echo "=========================================="
echo "Test Summary"
echo "=========================================="
echo -e "${GREEN}Passed:${NC} $TESTS_PASSED"
echo -e "${RED}Failed:${NC} $TESTS_FAILED"
echo "Total:  $((TESTS_PASSED + TESTS_FAILED))"
echo ""

if [ $TESTS_FAILED -eq 0 ]; then
    echo -e "${GREEN}All tests passed!${NC}"
    exit 0
else
    echo -e "${RED}Some tests failed.${NC}"
    exit 1
fi
