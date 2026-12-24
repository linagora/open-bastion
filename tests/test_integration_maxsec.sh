#!/bin/bash
#
# test_integration_maxsec.sh - Integration tests for docker-demo-maxsec (Mode E)
#
# Tests the full PAM module with a real LLNG server including:
# - Docker compose build and startup
# - LLNG authentication via llng CLI
# - Token introspection of a user access token (device grant), with a JWT
#   client assertion
# - SSH connection with certificate authentication
# - Mode E specific security tests (KRL, unsigned key rejection, sudo PAM, etc.)
#
# Usage:
#   ./tests/test_integration_maxsec.sh [--keep] [--verbose]
#
# Options:
#   --keep     Don't tear down containers after test
#   --verbose  Show verbose output
#
# Requirements:
#   - docker and docker compose
#   - llng CLI tool (from simple-oidc-client)
#   - jq
#   - curl
#

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Test counters
TESTS_RUN=0
TESTS_PASSED=0
TESTS_FAILED=0

# Options
KEEP_CONTAINERS=0
VERBOSE=0

# Parse arguments
while [[ $# -gt 0 ]]; do
    case "$1" in
        --keep)
            KEEP_CONTAINERS=1
            shift
            ;;
        --verbose|-v)
            VERBOSE=1
            shift
            ;;
        *)
            echo "Unknown option: $1"
            exit 1
            ;;
    esac
done

# Paths
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
DOCKER_DIR="$PROJECT_DIR/docker-demo-maxsec"
COOKIE_FILE="/tmp/llng-test-cookies"
TEST_KEY="/tmp/test_integration_key"
SVC_KEY="/tmp/test_integration_svc_key"

# Test configuration
# No ":80": the introspection test signs assertions addressed to this URL, and
# LLNG >= 2.24 compares it as text with its own `portal`.
PORTAL_URL="http://localhost"
TEST_USER="dwho"
TEST_PASSWORD="dwho"
CLIENT_ID="pam-access"
CLIENT_SECRET="pamsecret"

# Service account used for the SSH-key-only scenario. Intentionally a user
# unknown to LLNG: a local account the operator creates, plus
# service-accounts.conf and the matching .pub key on the bastion. SVC_UID is
# the useradd one; the conf still carries an obsolete, different uid.
SVC_ACCOUNT="ansible-ci"
SVC_UID=5000
SVC_GID=5000
SVC_STALE_UID=5999

log() {
    echo -e "${GREEN}[TEST]${NC} $*"
}

log_warn() {
    echo -e "${YELLOW}[WARN]${NC} $*"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $*"
}

log_verbose() {
    if [[ $VERBOSE -eq 1 ]]; then
        echo -e "[DEBUG] $*"
    fi
}

pass() {
    TESTS_PASSED=$((TESTS_PASSED + 1))
    echo -e "${GREEN}[PASS]${NC} $1"
}

fail() {
    TESTS_FAILED=$((TESTS_FAILED + 1))
    echo -e "${RED}[FAIL]${NC} $1"
    if [[ -n "$2" ]]; then
        echo "       Details: $2"
    fi
}

cleanup() {
    log "Cleaning up..."
    rm -f "$COOKIE_FILE" "${TEST_KEY}" "${TEST_KEY}.pub" "${TEST_KEY}-cert.pub" \
          "${SVC_KEY}" "${SVC_KEY}.pub" 2>/dev/null || true

    if [[ $KEEP_CONTAINERS -eq 0 ]]; then
        log "Stopping containers..."
        cd "$DOCKER_DIR" && docker compose down --volumes --remove-orphans 2>/dev/null || true
    else
        log_warn "Keeping containers running (--keep specified)"
    fi
}

trap cleanup EXIT

check_requirements() {
    log "Checking requirements..."

    local missing=0

    if ! command -v docker &>/dev/null; then
        log_error "docker not found"
        missing=1
    fi

    if ! command -v docker compose &>/dev/null && ! docker compose version &>/dev/null; then
        log_error "docker compose not found"
        missing=1
    fi

    if ! command -v llng &>/dev/null; then
        log_error "llng CLI not found (install from simple-oidc-client)"
        missing=1
    fi

    if ! command -v jq &>/dev/null; then
        log_error "jq not found"
        missing=1
    fi

    if ! command -v curl &>/dev/null; then
        log_error "curl not found"
        missing=1
    fi

    if [[ $missing -eq 1 ]]; then
        exit 1
    fi

    log "All requirements satisfied"
}

start_containers() {
    log "Building and starting docker-demo-maxsec..."
    cd "$DOCKER_DIR"

    # Stop any conflicting containers first
    log "Stopping any conflicting containers..."
    cd "$PROJECT_DIR/docker-demo-token" && docker compose down --volumes --remove-orphans 2>/dev/null || true
    cd "$PROJECT_DIR/docker-demo-cert" && docker compose down --volumes --remove-orphans 2>/dev/null || true
    cd "$PROJECT_DIR/docker-demo-maxsec" && docker compose down --volumes --remove-orphans 2>/dev/null || true
    cd "$DOCKER_DIR"

    # Build images
    log_verbose "Building images..."
    if [[ $VERBOSE -eq 1 ]]; then
        docker compose build
    else
        docker compose build --quiet
    fi

    # Start containers
    log_verbose "Starting containers..."
    docker compose up -d

    # Wait for SSO to be healthy
    log "Waiting for SSO to be healthy..."
    local max_wait=120
    local waited=0
    while [[ $waited -lt $max_wait ]]; do
        if curl -sf "$PORTAL_URL/" >/dev/null 2>&1; then
            log "SSO is healthy after ${waited}s"
            return 0
        fi
        sleep 2
        ((waited+=2))
        log_verbose "Waiting... ${waited}s"
    done

    log_error "SSO did not become healthy within ${max_wait}s"
    docker compose logs sso
    return 1
}

wait_for_bastion() {
    log "Waiting for bastion enrollment..."
    local max_wait=60
    local waited=0
    while [[ $waited -lt $max_wait ]]; do
        # Check if bastion has enrolled (token file exists)
        if docker exec ob-maxsec-bastion test -f /etc/open-bastion/server_token.json 2>/dev/null; then
            log "Bastion enrolled after ${waited}s"
            return 0
        fi
        sleep 2
        ((waited+=2))
        log_verbose "Waiting for bastion enrollment... ${waited}s"
    done

    log_error "Bastion did not enroll within ${max_wait}s"
    docker logs ob-maxsec-bastion
    return 1
}

wait_for_backend() {
    log "Waiting for backend enrollment..."
    local max_wait=60
    local waited=0
    while [[ $waited -lt $max_wait ]]; do
        # Check if backend has enrolled (token file exists)
        if docker exec ob-maxsec-backend test -f /etc/open-bastion/server_token.json 2>/dev/null; then
            log "Backend enrolled after ${waited}s"
            return 0
        fi
        sleep 2
        ((waited+=2))
        log_verbose "Waiting for backend enrollment... ${waited}s"
    done

    log_error "Backend did not enroll within ${max_wait}s"
    docker logs ob-maxsec-backend
    return 1
}

# =============================================================================
# Test Cases
# =============================================================================

# Send a /pam/* call signed with the bastion's request_signing_secret. The
# portal runs pamAccessRequestSigningMode = required (#262), so an unsigned
# call is refused. ob-sign-request reads the secret inside the container and
# prints the three headers; the body must reach curl byte for byte.
# Usage: pam_curl PATH BODY [curl options...]
pam_curl() {
    local path="$1" body="$2"
    shift 2
    local -a hdrs=()
    local line
    while IFS= read -r line; do
        [[ -n "$line" ]] && hdrs+=(-H "$line")
    done < <(printf '%s' "$body" |
        docker exec -i ob-maxsec-bastion ob-sign-request --method POST --path "$path")
    curl "$@" -X POST "$PORTAL_URL$path" "${hdrs[@]}" \
        -H "Content-Type: application/json" --data-binary "$body"
}

test_llng_authentication() {
    TESTS_RUN=$((TESTS_RUN + 1))
    log "Testing LLNG authentication via llng CLI..."

    # Get session cookie using llng client
    rm -f "$COOKIE_FILE"
    local output
    output=$(llng --llng-url "$PORTAL_URL" \
                  --login "$TEST_USER" \
                  --password "$TEST_PASSWORD" \
                  --cookie-jar "$COOKIE_FILE" \
                  llng_cookie 2>&1) || true

    log_verbose "llng output: $output"

    # Check if cookie was obtained
    if [[ -f "$COOKIE_FILE" ]] && grep -q "lemonldap" "$COOKIE_FILE"; then
        pass "LLNG authentication successful"
        return 0
    else
        fail "LLNG authentication failed" "$output"
        return 1
    fi
}

test_sso_session_valid() {
    TESTS_RUN=$((TESTS_RUN + 1))
    log "Testing SSO session validity..."

    # Use /mysession/?whoami to get the authenticated user's uid
    local response
    response=$(curl -sf -b "$COOKIE_FILE" "$PORTAL_URL/mysession/?whoami" 2>&1) || true

    log_verbose "Session response: $response"

    if echo "$response" | grep -q "$TEST_USER"; then
        pass "SSO session is valid for user $TEST_USER"
        return 0
    else
        fail "SSO session invalid or user mismatch" "$response"
        return 1
    fi
}

test_ssh_ca_endpoint() {
    TESTS_RUN=$((TESTS_RUN + 1))
    log "Testing SSH CA public key endpoint..."

    local ca_key
    ca_key=$(curl -sf "$PORTAL_URL/ssh/ca" 2>&1) || true

    log_verbose "CA key: $ca_key"

    if echo "$ca_key" | grep -q "^ssh-ed25519\|^ssh-rsa"; then
        pass "SSH CA endpoint returns valid public key"
        return 0
    else
        fail "SSH CA endpoint did not return valid key" "$ca_key"
        return 1
    fi
}

test_ssh_certificate_signing() {
    TESTS_RUN=$((TESTS_RUN + 1))
    log "Testing SSH certificate signing..."

    # Generate a test key
    rm -f "${TEST_KEY}" "${TEST_KEY}.pub" "${TEST_KEY}-cert.pub"
    ssh-keygen -t ed25519 -f "${TEST_KEY}" -N "" -q

    local pub_key
    pub_key=$(cat "${TEST_KEY}.pub")

    # Request certificate
    local response
    response=$(curl -sf -X POST "$PORTAL_URL/ssh/sign" \
        -b "$COOKIE_FILE" \
        -H "Content-Type: application/json" \
        -d "{\"public_key\":\"$pub_key\",\"server_group\":\"bastion\"}" 2>&1) || true

    log_verbose "Sign response: $response"

    # Extract certificate
    local cert
    cert=$(echo "$response" | jq -r '.certificate // empty')

    if [[ -n "$cert" ]] && echo "$cert" | grep -q "ssh-ed25519-cert"; then
        echo "$cert" > "${TEST_KEY}-cert.pub"
        pass "SSH certificate obtained"

        # Verify certificate contents
        log_verbose "Certificate details:"
        ssh-keygen -L -f "${TEST_KEY}-cert.pub" 2>&1 | head -20 || true
        return 0
    else
        fail "Failed to get SSH certificate" "$response"
        return 1
    fi
}

# This demo runs the current pam-access generation: the one with /pam/whoami,
# the request-signature check (_checkCaller) and pamAccessRequireFingerprint
# (#262). docker-demo-cert stays pinned on the
# old one to cover ob-bastion-id's fallback, so check which one runs here
# rather than assume it: the assertions below would otherwise prove nothing.
test_portal_new_generation() {
    TESTS_RUN=$((TESTS_RUN + 1))
    log "Checking that the portal runs the current pam-access generation..."

    local counts
    counts=$(docker exec ob-maxsec-sso sh -c '
        f=$(find /usr/share/perl5 /usr/local/share/perl -name PamAccess.pm 2>/dev/null | head -1)
        [ -n "$f" ] || exit 1
        printf "%s %s %s\n" "$(grep -c "/pam/whoami\|whoami =>" "$f")" \
            "$(grep -c "sub _checkCaller\b" "$f")" \
            "$(grep -c "pamAccessRequireFingerprint" "$f")"' 2>&1) || {
        fail "PamAccess.pm not found in the portal image" "$counts"
        return 1
    }
    local whoami caller fp
    read -r whoami caller fp <<<"$counts"
    if [[ "$whoami" -gt 0 && "$caller" -gt 0 && "$fp" -gt 0 ]]; then
        pass "Portal pam-access has /pam/whoami, _checkCaller and pamAccessRequireFingerprint"
        return 0
    fi
    fail "Portal pam-access predates the generation this suite tests" \
        "whoami=$whoami _checkCaller=$caller requireFingerprint=$fp"
    return 1
}

# pamAccessRequestSigningMode = required: an unsigned call, or one whose body
# differs from what was signed, is refused with 403 before anything else.
test_request_signing_enforced() {
    TESTS_RUN=$((TESTS_RUN + 1))
    log "Testing that the portal refuses unsigned /pam/* calls..."

    local server_token
    server_token=$(docker exec ob-maxsec-bastion cat /etc/open-bastion/server_token.json 2>/dev/null | jq -r '.access_token // empty') || true
    if [[ -z "$server_token" ]]; then
        fail "Could not get server token from bastion"
        return 1
    fi

    local body="{\"user\":\"$TEST_USER\",\"server_group\":\"bastion\"}"
    local code
    code=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$PORTAL_URL/pam/authorize" \
        -H "Authorization: Bearer $server_token" \
        -H "Content-Type: application/json" --data-binary "$body")
    if [[ "$code" != "403" ]]; then
        fail "unsigned /pam/authorize: expected 403, got $code"
        return 1
    fi

    # Headers signed for one body, sent with another.
    local -a hdrs=()
    local line
    while IFS= read -r line; do
        [[ -n "$line" ]] && hdrs+=(-H "$line")
    done < <(printf '%s' "$body" |
        docker exec -i ob-maxsec-bastion ob-sign-request --method POST --path /pam/authorize)
    if [[ ${#hdrs[@]} -ne 6 ]]; then
        fail "ob-sign-request did not print three headers on the bastion" "${hdrs[*]}"
        return 1
    fi
    code=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$PORTAL_URL/pam/authorize" \
        "${hdrs[@]}" -H "Authorization: Bearer $server_token" \
        -H "Content-Type: application/json" \
        --data-binary "{\"user\":\"rtyler\",\"server_group\":\"bastion\"}")
    if [[ "$code" != "403" ]]; then
        fail "/pam/authorize with a signature over another body: expected 403, got $code"
        return 1
    fi

    pass "Unsigned and mis-signed /pam/authorize calls are refused (403)"
    return 0
}

test_pam_authorize_endpoint() {
    TESTS_RUN=$((TESTS_RUN + 1))
    log "Testing PAM authorize endpoint (signed)..."

    # Get server token from bastion
    local server_token
    server_token=$(docker exec ob-maxsec-bastion cat /etc/open-bastion/server_token.json 2>/dev/null | jq -r '.access_token // empty') || true

    if [[ -z "$server_token" ]]; then
        fail "Could not get server token from bastion"
        return 1
    fi

    log_verbose "Server token: ${server_token:0:20}..."

    # Call PAM authorize endpoint
    local response
    response=$(pam_curl /pam/authorize "{\"user\":\"$TEST_USER\",\"server_group\":\"bastion\"}" \
        -sf -H "Authorization: Bearer $server_token" 2>&1) || true

    log_verbose "PAM authorize response: $response"

    if echo "$response" | jq -e '.authorized == true' >/dev/null 2>&1; then
        pass "PAM authorize endpoint works (signed request)"
        return 0
    else
        fail "PAM authorize endpoint failed" "$response"
        return 1
    fi
}

test_pam_authorize_fingerprint_binding() {
    TESTS_RUN=$((TESTS_RUN + 1))
    log "Testing /pam/authorize SSH fingerprint binding (PamAccess >= 0.1.16)..."

    if [[ ! -f "${TEST_KEY}.pub" ]]; then
        log_warn "No key available, skipping fingerprint binding test"
        pass "Fingerprint binding test skipped (no key)"
        return 0
    fi

    # LLNG SSHCA stores the SHA256 fingerprint of the user's *unsigned*
    # public key in the persistent session. ssh-keygen -l -E sha256 -f pub
    # computes the same value.
    local fingerprint
    fingerprint=$(ssh-keygen -l -E sha256 -f "${TEST_KEY}.pub" 2>/dev/null | awk '{print $2}')
    if [[ -z "$fingerprint" || "$fingerprint" != SHA256:* ]]; then
        fail "Could not compute SHA256 fingerprint of ${TEST_KEY}.pub"
        return 1
    fi
    log_verbose "Computed fingerprint: $fingerprint"

    local server_token
    server_token=$(docker exec ob-maxsec-bastion cat /etc/open-bastion/server_token.json 2>/dev/null | jq -r '.access_token // empty') || true
    if [[ -z "$server_token" ]]; then
        fail "Could not get server token from bastion"
        return 1
    fi

    local body_tmp http_code response
    body_tmp=$(mktemp)

    # 1. Matching fingerprint must be accepted (HTTP 200 + authorized:true)
    http_code=$(pam_curl /pam/authorize "{\"user\":\"$TEST_USER\",\"server_group\":\"bastion\",\"fingerprint\":\"$fingerprint\"}" \
        -s -o "$body_tmp" -w '%{http_code}' -H "Authorization: Bearer $server_token")
    response=$(cat "$body_tmp")
    log_verbose "authorize(match) HTTP=$http_code body=$response"
    if [[ "$http_code" != "200" ]]; then
        rm -f "$body_tmp"
        fail "authorize(match) expected HTTP 200, got $http_code" "$response"
        return 1
    fi
    if ! echo "$response" | jq -e 'type == "object" and .authorized == true' >/dev/null 2>&1; then
        rm -f "$body_tmp"
        fail "authorize(match) expected authorized:true" "$response"
        return 1
    fi

    # 2. Well-formed but unknown fingerprint must be refused
    #    (HTTP 200 + authorized:false explicitly)
    local bogus="SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    http_code=$(pam_curl /pam/authorize "{\"user\":\"$TEST_USER\",\"server_group\":\"bastion\",\"fingerprint\":\"$bogus\"}" \
        -s -o "$body_tmp" -w '%{http_code}' -H "Authorization: Bearer $server_token")
    response=$(cat "$body_tmp")
    log_verbose "authorize(unknown) HTTP=$http_code body=$response"
    if [[ "$http_code" != "200" ]]; then
        rm -f "$body_tmp"
        fail "authorize(unknown) expected HTTP 200, got $http_code" "$response"
        return 1
    fi
    if ! echo "$response" | jq -e 'type == "object" and .authorized == false' >/dev/null 2>&1; then
        rm -f "$body_tmp"
        fail "authorize(unknown) expected authorized:false (not a jq parse failure)" "$response"
        return 1
    fi

    # 3. Malformed fingerprint must be rejected with HTTP 400
    http_code=$(pam_curl /pam/authorize "{\"user\":\"$TEST_USER\",\"server_group\":\"bastion\",\"fingerprint\":\"not-a-fingerprint\"}" \
        -s -o "$body_tmp" -w '%{http_code}' -H "Authorization: Bearer $server_token")
    response=$(cat "$body_tmp")
    log_verbose "authorize(malformed) HTTP=$http_code body=$response"
    if [[ "$http_code" != "400" ]]; then
        rm -f "$body_tmp"
        fail "authorize(malformed) expected HTTP 400, got $http_code" "$response"
        return 1
    fi

    rm -f "$body_tmp"
    pass "/pam/authorize fingerprint binding works (match / unknown / malformed)"
    return 0
}

test_pam_authorize_rejects_revoked_cert() {
    TESTS_RUN=$((TESTS_RUN + 1))
    log "Testing /pam/authorize rejects a cert revoked via /ssh/myrevoke..."

    if [[ ! -f "${TEST_KEY}.pub" ]]; then
        pass "Revocation test skipped (no key)"
        return 0
    fi

    local fingerprint
    fingerprint=$(ssh-keygen -l -E sha256 -f "${TEST_KEY}.pub" 2>/dev/null | awk '{print $2}')
    if [[ -z "$fingerprint" ]]; then
        fail "Could not compute fingerprint for revocation test"
        return 1
    fi

    # Find the serial attached to this fingerprint in the user's cert list
    local list
    list=$(curl -sf "$PORTAL_URL/ssh/mycerts" -b "$COOKIE_FILE" 2>&1) || true
    log_verbose "mycerts: $list"
    local serial
    serial=$(echo "$list" | jq -r --arg fp "$fingerprint" \
        '(.certificates // []) | .[] | select(.fingerprint == $fp) | .serial' 2>/dev/null | head -n1)
    if [[ -z "$serial" || "$serial" == "null" ]]; then
        fail "Could not find serial for test cert in /ssh/mycerts" "$list"
        return 1
    fi
    log_verbose "Revoking serial $serial"

    # Self-revoke via /ssh/myrevoke (introduced in SSHCA >= 0.1.16)
    local revoke_resp
    revoke_resp=$(curl -s -X POST "$PORTAL_URL/ssh/myrevoke" \
        -b "$COOKIE_FILE" \
        -H "Content-Type: application/json" \
        -d "{\"serial\":\"$serial\"}" 2>&1) || true
    log_verbose "myrevoke: $revoke_resp"

    # Now /pam/authorize with the revoked cert's fingerprint must fail,
    # WITHOUT requiring the local KRL to be refreshed.
    local server_token
    server_token=$(docker exec ob-maxsec-bastion cat /etc/open-bastion/server_token.json 2>/dev/null | jq -r '.access_token // empty') || true
    if [[ -z "$server_token" ]]; then
        fail "Could not get server token from bastion"
        return 1
    fi

    local body_tmp http_code response
    body_tmp=$(mktemp)
    http_code=$(pam_curl /pam/authorize "{\"user\":\"$TEST_USER\",\"server_group\":\"bastion\",\"fingerprint\":\"$fingerprint\"}" \
        -s -o "$body_tmp" -w '%{http_code}' -H "Authorization: Bearer $server_token")
    response=$(cat "$body_tmp")
    rm -f "$body_tmp"
    log_verbose "authorize(revoked) HTTP=$http_code body=$response"

    # Require a real JSON response (not a 5xx / non-JSON error) and
    # authorized:false explicitly — a jq parse failure should NOT let
    # the test pass silently.
    if [[ "$http_code" != "200" ]]; then
        fail "authorize(revoked) expected HTTP 200, got $http_code" "$response"
        return 1
    fi
    if ! echo "$response" | jq -e 'type == "object" and has("authorized")' >/dev/null 2>&1; then
        fail "authorize(revoked) did not return a valid JSON object" "$response"
        return 1
    fi
    if ! echo "$response" | jq -e '.authorized == false' >/dev/null 2>&1; then
        fail "authorize should reject a cert revoked on LLNG side" "$response"
        return 1
    fi

    pass "/pam/authorize rejects cert revoked via /ssh/myrevoke (no KRL refresh needed)"
    return 0
}

# End-to-end validation: attempt a real SSH connection with the cert that
# was just revoked on the LLNG side via /ssh/myrevoke. The local KRL on
# the bastion is NOT refreshed in between (the demo's ob-krl-refresh loop runs
# every 30 minutes, far longer than this suite), so sshd accepts the cert at
# the pubkey layer. pam_openbastion.so then forwards
# the SHA256 fingerprint to /pam/authorize (PAM `account` phase), LLNG
# refuses, and the client gets a permission denial.
#
# This test proves the binding works bout-en-bout (module C + LLNG).
test_ssh_connection_refused_after_revocation() {
    TESTS_RUN=$((TESTS_RUN + 1))
    log "Testing SSH connection is refused end-to-end after LLNG-side revocation..."

    if [[ ! -f "${TEST_KEY}-cert.pub" ]]; then
        log_warn "No certificate available, skipping e2e revocation SSH test"
        pass "SSH e2e revocation test skipped (no certificate)"
        return 0
    fi

    local output
    output=$(ssh -i "${TEST_KEY}" \
                 -o IdentitiesOnly=yes \
                 -o StrictHostKeyChecking=no \
                 -o UserKnownHostsFile=/dev/null \
                 -o BatchMode=yes \
                 -o ConnectTimeout=10 \
                 -p 2222 \
                 "${TEST_USER}@localhost" \
                 "echo SHOULD_NEVER_PRINT" 2>&1) || true

    log_verbose "SSH(revoked) output: $output"

    if echo "$output" | grep -q "SHOULD_NEVER_PRINT"; then
        fail "SSH with LLNG-revoked cert succeeded (expected denial)" "$output"
        return 1
    fi

    if ! echo "$output" | grep -qE "Permission denied|Connection closed|Authentication failed"; then
        fail "SSH with revoked cert did not fail with a permission-denial" "$output"
        return 1
    fi

    # Best-effort: confirm pam_openbastion.so denied at account phase via
    # the fingerprint binding rather than sshd's KRL (which has not been
    # refreshed in the demo).
    local bastion_log
    bastion_log=$(docker exec ob-maxsec-bastion sh -c '
        for f in /var/log/auth.log /var/log/syslog /var/log/messages; do
            [ -r "$f" ] && tail -n 200 "$f"
        done
    ' 2>/dev/null) || true
    if echo "$bastion_log" | grep -qE "PAM_AUTHZ_SSH_FP_REJECTED|SSH fingerprint not recognized"; then
        log_verbose "Bastion confirmed /pam/authorize fingerprint rejection in logs"
    else
        log_warn "Could not find PAM_AUTHZ_SSH_FP_REJECTED in bastion logs (sshd KRL may have refused first, or logs not persisted)"
    fi

    pass "SSH with LLNG-revoked cert refused end-to-end (no KRL refresh needed)"
    return 0
}

# Print a client_secret_jwt assertion (RFC 7523) for pam-access, addressed to
# $1. ob-client-jwt, the helper ob-enroll signs its token requests with, runs
# in the bastion; the secret goes over stdin, never on a command line.
client_assertion_for() {
    printf '%s' "$CLIENT_SECRET" \
        | docker exec -i ob-maxsec-bastion ob-client-jwt --client-id "$CLIENT_ID" --audience "$1"
}

# Token introspection (RFC 7662), as pam_openbastion does it when a user's
# password is an OAuth2 access token: the portal must answer "active": true
# for a live user token, to a client authenticated with a JWT assertion.
#
# The token is dwho's, obtained the way ob-enroll gets one: a device
# authorization grant on pam-access, approved here with the SSO session
# test_llng_authentication opened, then exchanged with a client assertion.
# It is tied to that SSO session, so the portal can introspect it.
#
# Two tokens that look closer to hand do not work, and must not be
# "fixed" back in:
# - the llng CLI's `access_token` is the authorization-code flow, which
#   pam-access (a device-authorization client with no redirect URI) cannot
#   complete;
# - the bastion's server_token.json: once ob-heartbeat has run, its access
#   token is minted by the portal's /pam/heartbeat with no SSO or offline
#   session behind it, and /oauth2/introspect answers {"active":false} for
#   it (it says "Count not find session tied to Access Token").
#
# Every step that does not produce what it should now fails the test.
test_token_introspection() {
    TESTS_RUN=$((TESTS_RUN + 1))
    log "Testing token introspection (with JWT client assertion)..."

    if [[ ! -f "$COOKIE_FILE" ]] || ! grep -q "lemonldap" "$COOKIE_FILE"; then
        fail "No SSO session in $COOKIE_FILE to approve the device grant with"
        return 1
    fi

    # 1. Device authorization request, authenticated with a client assertion
    #    addressed to the token endpoint, as ob-enroll does (#384)
    local token_endpoint="$PORTAL_URL/oauth2/token"
    local assertion device_resp device_code user_code
    if ! assertion=$(client_assertion_for "$token_endpoint" 2>&1); then
        fail "ob-client-jwt did not produce a client assertion" "$assertion"
        return 1
    fi
    device_resp=$(curl -s -X POST "$PORTAL_URL/oauth2/device" \
        --data-urlencode "client_id=$CLIENT_ID" \
        --data-urlencode "client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer" \
        --data-urlencode "client_assertion=$assertion" \
        --data-urlencode "scope=openid" 2>&1) || true
    device_code=$(echo "$device_resp" | jq -r '.device_code // empty' 2>/dev/null) || true
    user_code=$(echo "$device_resp" | jq -r '.user_code // empty' 2>/dev/null | tr -d '-') || true

    if [[ -z "$device_code" ]] || [[ -z "$user_code" ]]; then
        fail "Device authorization request failed" "$device_resp"
        return 1
    fi

    # 2. Approval by dwho, through the portal's /device form
    local form_token
    form_token=$(curl -s -b "$COOKIE_FILE" "$PORTAL_URL/device?user_code=$user_code" \
        | grep -oP 'name="token" value="\K[^"]+' | head -1) || true

    if [[ -z "$form_token" ]]; then
        fail "No form token on the portal's /device page for user code $user_code"
        return 1
    fi

    curl -s -o /dev/null -b "$COOKIE_FILE" -X POST "$PORTAL_URL/device" \
        -d "user_code=$user_code" \
        -d "action=approve" \
        -d "token=$form_token" || true

    # 3. Device code exchange, authenticated with a client assertion
    local token_resp access_token="" error
    for _ in 1 2 3 4 5; do
        if ! assertion=$(client_assertion_for "$token_endpoint" 2>&1); then
            fail "ob-client-jwt did not produce a client assertion" "$assertion"
            return 1
        fi
        token_resp=$(curl -s -X POST "$token_endpoint" \
            --data-urlencode "grant_type=urn:ietf:params:oauth:grant-type:device_code" \
            --data-urlencode "device_code=$device_code" \
            --data-urlencode "client_id=$CLIENT_ID" \
            --data-urlencode "client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer" \
            --data-urlencode "client_assertion=$assertion" 2>&1) || true
        access_token=$(echo "$token_resp" | jq -r '.access_token // empty' 2>/dev/null) || true
        [[ -n "$access_token" ]] && break
        error=$(echo "$token_resp" | jq -r '.error // empty' 2>/dev/null) || true
        [[ "$error" == "authorization_pending" || "$error" == "slow_down" ]] || break
        sleep 2
    done

    if [[ -z "$access_token" ]]; then
        fail "Device code exchange returned no access token" "$token_resp"
        return 1
    fi

    log_verbose "Access token: ${access_token:0:20}..."

    # 4. Introspection, authenticated with a client assertion
    local introspection_endpoint="$PORTAL_URL/oauth2/introspect"
    if ! assertion=$(client_assertion_for "$introspection_endpoint" 2>&1); then
        fail "ob-client-jwt did not produce a client assertion" "$assertion"
        return 1
    fi

    local response
    response=$(curl -s -X POST "$introspection_endpoint" \
        --data-urlencode "token=$access_token" \
        --data-urlencode "client_id=$CLIENT_ID" \
        --data-urlencode "client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer" \
        --data-urlencode "client_assertion=$assertion" 2>&1) || true

    log_verbose "Introspection response: $response"

    if echo "$response" | jq -e --arg user "$TEST_USER" '.active == true and .sub == $user' >/dev/null 2>&1; then
        pass "Token introspection works (token active)"
    else
        fail "Introspection of $TEST_USER's access token did not answer active" "$response"
        return 1
    fi

    # 5. The same request with the secret itself (client_secret_post) must be
    #    refused: the portal enforces client_secret_jwt for pam-access
    #    (oidcRPMetaDataOptionsAuthMethod, #384). LLNG answers a client
    #    refused without an Authorization header with 400 invalid_client.
    #    The token is live (step 4), so anything else means the secret was
    #    accepted.
    TESTS_RUN=$((TESTS_RUN + 1))
    local code body
    response=$(curl -s -w '\n%{http_code}' -X POST "$introspection_endpoint" \
        --data-urlencode "token=$access_token" \
        --data-urlencode "client_id=$CLIENT_ID" \
        --data-urlencode "client_secret=$CLIENT_SECRET" 2>&1) || true
    code=$(tail -n1 <<<"$response")
    body=$(sed '$d' <<<"$response")
    if [[ "$code" =~ ^40[01]$ ]] \
        && jq -e '.error == "invalid_client"' >/dev/null 2>&1 <<<"$body"; then
        pass "client_secret_post is refused on the pam-access client"
        return 0
    else
        fail "client_secret_post is refused on the pam-access client" "HTTP $code: $body"
        return 1
    fi
}

test_ssh_connection_bastion() {
    TESTS_RUN=$((TESTS_RUN + 1))
    log "Testing SSH connection to bastion..."

    # Ensure we have a certificate
    if [[ ! -f "${TEST_KEY}-cert.pub" ]]; then
        log_warn "No certificate available, skipping SSH test"
        pass "SSH connection test skipped (no certificate)"
        return 0
    fi

    # Try SSH connection
    local output
    output=$(ssh -i "${TEST_KEY}" \
                 -o IdentitiesOnly=yes \
                 -o StrictHostKeyChecking=no \
                 -o UserKnownHostsFile=/dev/null \
                 -o ConnectTimeout=10 \
                 -p 2222 \
                 "${TEST_USER}@localhost" \
                 "echo 'SSH_SUCCESS' && whoami" 2>&1) || true

    log_verbose "SSH output: $output"

    if echo "$output" | grep -q "SSH_SUCCESS"; then
        pass "SSH connection to bastion successful"
        return 0
    else
        fail "SSH connection to bastion failed" "$output"
        return 1
    fi
}


# The demo advertises `ob-ssh backend` as its point: a hop certificate minted
# on the bastion, for the connecting user, and accepted by the backend. Every
# other test here reads configuration, which is why #282 went unnoticed --
# /run/open-bastion/cert.sock did not exist in the container (no systemd, so
# no ob-cert.socket) and the hop had been broken for releases while this suite
# stayed green.
#
# It also pins the security property the socket carries. The daemon takes the
# certificate's user from the connection's SO_PEERCRED and ignores anything
# the caller sends, so a stand-in that relayed the connection through a pipe
# of its own would hand it root's credentials instead. Landing on the backend
# as $TEST_USER is what proves the identity survived the hop.
test_bastion_to_backend_hop() {
    TESTS_RUN=$((TESTS_RUN + 1))
    log "Testing ob-ssh hop from bastion to backend..."

    if [[ ! -f "${TEST_KEY}-cert.pub" ]]; then
        log_warn "No certificate available, skipping hop test"
        pass "bastion->backend hop test skipped (no certificate)"
        return 0
    fi

    local output
    output=$(ssh -i "${TEST_KEY}" \
                 -o IdentitiesOnly=yes \
                 -o StrictHostKeyChecking=no \
                 -o UserKnownHostsFile=/dev/null \
                 -o ConnectTimeout=10 \
                 -p 2222 \
                 "${TEST_USER}@localhost" \
                 'ob-ssh backend "echo HOP_OK=\$(hostname) AS=\$(whoami)"' 2>&1) || true

    log_verbose "hop output: $output"

    if ! echo "$output" | grep -q "HOP_OK="; then
        fail "ob-ssh backend did not reach the backend" "$output"
        return 1
    fi
    if ! echo "$output" | grep -q "AS=${TEST_USER}"; then
        fail "the hop landed as the wrong user (SO_PEERCRED identity lost)" "$output"
        return 1
    fi

    pass "ob-ssh minted a hop certificate and reached the backend as ${TEST_USER}"
    return 0
}

# The stand-in for ob-cert.socket must expose the same socket the package's
# systemd unit does: same path, and a mode that lets an unprivileged user
# connect. Checked separately from the hop so a missing socket is reported as
# a missing socket rather than as a failed SSH.
# ob-bastion-id asks POST /pam/whoami and falls back to the legacy
# /pam/bastion-token probe only on a portal without it (#262). This portal has
# it: the primary path must be the one taken. docker-demo-cert covers the
# fallback.
test_ob_bastion_id_whoami() {
    TESTS_RUN=$((TESTS_RUN + 1))
    log "Testing ob-bastion-id against /pam/whoami..."

    # The log goes to stderr, the id alone to stdout.
    local out id rc=0
    out=$(docker exec ob-maxsec-bastion ob-bastion-id 2>&1 >/dev/null) || rc=$?
    log_verbose "ob-bastion-id: $out"
    if [[ $rc -ne 0 ]]; then
        fail "ob-bastion-id exited $rc" "$out"
        return 1
    fi
    id=$(docker exec ob-maxsec-bastion ob-bastion-id --quiet 2>/dev/null) || true
    if ! grep -q 'Asking .*/pam/whoami' <<<"$out"; then
        fail "ob-bastion-id did not ask /pam/whoami" "$out"
        return 1
    fi
    if grep -q 'falling back' <<<"$out"; then
        fail "ob-bastion-id fell back to the legacy probe on a portal with /pam/whoami" "$out"
        return 1
    fi
    if [[ ! "$id" =~ ^[A-Za-z0-9._:@-]+$ ]]; then
        fail "ob-bastion-id printed no usable id" "$out"
        return 1
    fi
    pass "ob-bastion-id took /pam/whoami (signed) and returned $id"
    return 0
}

test_cert_socket_present() {
    TESTS_RUN=$((TESTS_RUN + 1))
    log "Testing the bastion cert socket exists..."

    local mode
    mode=$(docker exec ob-maxsec-bastion stat -c '%A' /run/open-bastion/cert.sock 2>&1) || true

    if [[ "$mode" != s* ]]; then
        fail "/run/open-bastion/cert.sock is not a socket on the bastion" "$mode"
        return 1
    fi
    case "$mode" in
        *rw*rw*rw*) pass "cert.sock is present and world-connectable (SocketMode=0666)" ;;
        *) fail "cert.sock is not connectable by an unprivileged user" "$mode" ; return 1 ;;
    esac
    return 0
}

# The stand-in also serves /run/open-bastion/rec.sock, mirroring
# systemd/ob-record.socket (SocketMode=0666, Accept=yes,
# /usr/sbin/ob-record-sink). These demos ship with recording off, but
# docker-demo-cert/README.md documents turning it on via
# ForceCommand /usr/sbin/ob-session-recorder, and ob-session-recorder is
# fail-closed when the sink is unreachable: with no socket, "enable
# recording" silently becomes "no one can log in". Checked the same way as
# cert.sock, independently of whether recording is actually enabled here.
test_rec_socket_present() {
    TESTS_RUN=$((TESTS_RUN + 1))
    log "Testing the bastion recording socket exists..."

    local mode
    mode=$(docker exec ob-maxsec-bastion stat -c '%A' /run/open-bastion/rec.sock 2>&1) || true

    if [[ "$mode" != s* ]]; then
        fail "/run/open-bastion/rec.sock is not a socket on the bastion" "$mode"
        return 1
    fi
    case "$mode" in
        *rw*rw*rw*) pass "rec.sock is present and world-connectable (SocketMode=0666)" ;;
        *) fail "rec.sock is not connectable by an unprivileged user" "$mode" ; return 1 ;;
    esac
    return 0
}

# ob-heartbeat.timer refreshes a real host's enrolment token; these
# containers have no systemd, so docker-demo-common/ob-demo-heartbeat stands
# in with a loop calling ob-heartbeat every 300s. Without it the access
# token written at enrolment is never refreshed, and NSS
# (nss/libnss_openbastion.c) only re-reads a token ob-heartbeat has rotated
# -- so a long-running demo silently stops resolving LLNG users once that
# token expires and every login fails. First assertion pins the loop is
# actually running; second calls ob-heartbeat once and requires the access
# token to actually change, so a stand-in that started but never refreshed
# anything wouldn't pass.
test_heartbeat_stand_in() {
    TESTS_RUN=$((TESTS_RUN + 1))
    log "Testing the ob-heartbeat stand-in refreshes the enrolment token..."

    if ! docker exec ob-maxsec-bastion pgrep -f ob-demo-heartbeat >/dev/null 2>&1; then
        fail "ob-demo-heartbeat loop is not running on the bastion"
        return 1
    fi

    local refresh_token
    refresh_token=$(docker exec ob-maxsec-bastion cat /etc/open-bastion/server_token.json 2>/dev/null | jq -r '.refresh_token // empty') || true

    if [[ -z "$refresh_token" ]]; then
        fail "demo enrolment returned no refresh_token, nothing can keep NSS alive"
        return 1
    fi

    local token_before token_after
    token_before=$(docker exec ob-maxsec-bastion cat /etc/open-bastion/server_token.json 2>/dev/null | jq -r '.access_token // empty') || true
    docker exec ob-maxsec-bastion ob-heartbeat >/dev/null 2>&1 || true
    token_after=$(docker exec ob-maxsec-bastion cat /etc/open-bastion/server_token.json 2>/dev/null | jq -r '.access_token // empty') || true

    log_verbose "access_token before=$token_before after=$token_after"

    if [[ -z "$token_after" ]]; then
        fail "ob-heartbeat left the access token empty" "before=$token_before after=$token_after"
        return 1
    fi

    if [[ "$token_before" == "$token_after" ]]; then
        fail "ob-heartbeat did not rotate the access token" "before=$token_before after=$token_after"
        return 1
    fi

    pass "ob-demo-heartbeat loop is running and ob-heartbeat rotates the access token"
    return 0
}

test_nss_user_resolution() {
    TESTS_RUN=$((TESTS_RUN + 1))
    log "Testing NSS user resolution..."

    # Check if bastion can resolve user via NSS
    local output
    output=$(docker exec ob-maxsec-bastion getent passwd "$TEST_USER" 2>&1) || true

    log_verbose "NSS output: $output"

    if echo "$output" | grep -q "^${TEST_USER}:"; then
        pass "NSS user resolution works"
        return 0
    else
        fail "NSS user resolution failed" "$output"
        return 1
    fi
}

test_pam_cache() {
    TESTS_RUN=$((TESTS_RUN + 1))
    log "Testing PAM authorization cache..."

    # Check if cache directory exists and has entries
    local cache_files
    cache_files=$(docker exec ob-maxsec-bastion ls -la /var/cache/open-bastion/ 2>&1) || true

    log_verbose "Cache files: $cache_files"

    # Cache may be empty if no PAM auth happened yet, that's OK
    if docker exec ob-maxsec-bastion test -d /var/cache/open-bastion; then
        pass "PAM cache directory exists"
        return 0
    else
        fail "PAM cache directory does not exist" "$cache_files"
        return 1
    fi
}

# =============================================================================
# Mode E Security Test Cases
# =============================================================================

test_unsigned_key_rejected() {
    TESTS_RUN=$((TESTS_RUN + 1))
    log "Testing that unsigned SSH keys are rejected..."

    local unsigned_key="/tmp/test_unsigned_key"
    rm -f "$unsigned_key" "${unsigned_key}.pub"
    ssh-keygen -t ed25519 -f "$unsigned_key" -N "" -q

    local output
    output=$(ssh -i "$unsigned_key" \
                 -o IdentitiesOnly=yes \
                 -o StrictHostKeyChecking=no \
                 -o UserKnownHostsFile=/dev/null \
                 -o BatchMode=yes \
                 -o ConnectTimeout=10 \
                 -p 2222 \
                 "${TEST_USER}@localhost" \
                 "echo FAIL" 2>&1) || true

    rm -f "$unsigned_key" "${unsigned_key}.pub"

    if echo "$output" | grep -q "Permission denied"; then
        pass "Unsigned SSH key correctly rejected"
        return 0
    else
        fail "Unsigned SSH key was NOT rejected" "$output"
        return 1
    fi
}

test_authorized_keys_disabled() {
    TESTS_RUN=$((TESTS_RUN + 1))
    log "Testing AuthorizedKeysFile is disabled..."

    local bastion_conf backend_conf
    bastion_conf=$(docker exec ob-maxsec-bastion grep "AuthorizedKeysFile" /etc/ssh/sshd_config.d/00-open-bastion-bastion.conf 2>&1) || true
    backend_conf=$(docker exec ob-maxsec-backend grep "AuthorizedKeysFile" /etc/ssh/sshd_config.d/00-open-bastion-backend.conf 2>&1) || true

    if echo "$bastion_conf" | grep -q "none" && echo "$backend_conf" | grep -q "none"; then
        pass "AuthorizedKeysFile none on both bastion and backend"
        return 0
    else
        fail "AuthorizedKeysFile not properly disabled" "bastion: $bastion_conf, backend: $backend_conf"
        return 1
    fi
}

test_krl_configured() {
    TESTS_RUN=$((TESTS_RUN + 1))
    log "Testing KRL (RevokedKeys) is configured..."

    local bastion_krl backend_krl
    bastion_krl=$(docker exec ob-maxsec-bastion grep "RevokedKeys" /etc/ssh/sshd_config.d/00-open-bastion-bastion.conf 2>&1) || true
    backend_krl=$(docker exec ob-maxsec-backend grep "RevokedKeys" /etc/ssh/sshd_config.d/00-open-bastion-backend.conf 2>&1) || true

    if echo "$bastion_krl" | grep -q "revoked_keys" && echo "$backend_krl" | grep -q "revoked_keys"; then
        pass "RevokedKeys configured on both bastion and backend"
        return 0
    else
        fail "RevokedKeys not properly configured" "bastion: $bastion_krl, backend: $backend_krl"
        return 1
    fi
}

test_krl_file_valid() {
    TESTS_RUN=$((TESTS_RUN + 1))
    log "Testing KRL file is valid (empty or binary, not HTML)..."

    local bastion_size backend_size
    bastion_size=$(docker exec ob-maxsec-bastion wc -c < /etc/ssh/revoked_keys 2>&1) || true
    backend_size=$(docker exec ob-maxsec-backend wc -c < /etc/ssh/revoked_keys 2>&1) || true

    # Check that files are NOT HTML (empty file is valid for sshd)
    local bastion_head backend_head
    bastion_head=$(docker exec ob-maxsec-bastion head -c 10 /etc/ssh/revoked_keys 2>&1) || true
    backend_head=$(docker exec ob-maxsec-backend head -c 10 /etc/ssh/revoked_keys 2>&1) || true

    if echo "$bastion_head" | grep -q "DOCTYPE\|<html"; then
        fail "Bastion KRL file contains HTML" "$bastion_head"
        return 1
    fi
    if echo "$backend_head" | grep -q "DOCTYPE\|<html"; then
        fail "Backend KRL file contains HTML" "$backend_head"
        return 1
    fi

    pass "KRL files are valid (bastion: ${bastion_size}B, backend: ${backend_size}B)"
    return 0
}

# ob-krl-refresh.timer keeps a real Mode E host's revocation list current; it
# replaced the /etc/cron.d/open-bastion-krl job of 0.6 (#281). These containers
# have no systemd, so docker-demo-common/ob-demo-krl-refresh stands in with a
# loop running ob-krl-refresh every 30 minutes. Checked: the loop runs on both
# containers, and one run of the packaged program either installs a list that
# is a KRL or -- when the portal has none to serve -- leaves the current one
# byte-for-byte as it was. Never HTML, never half a file.
test_krl_refresh_stand_in() {
    TESTS_RUN=$((TESTS_RUN + 1))
    log "Testing the KRL refresh stand-in and ob-krl-refresh..."

    local c before after rc head
    for c in ob-maxsec-bastion ob-maxsec-backend; do
        if ! docker exec "$c" pgrep -f ob-demo-krl-refresh >/dev/null 2>&1; then
            fail "ob-demo-krl-refresh loop is not running on $c"
            return 1
        fi
        if docker exec "$c" test -e /etc/cron.d/open-bastion-krl; then
            fail "$c still has the 0.6 KRL cron job"
            return 1
        fi
        before=$(docker exec "$c" md5sum /etc/ssh/revoked_keys 2>&1) || true
        rc=0
        docker exec "$c" ob-krl-refresh >/dev/null 2>&1 || rc=$?
        after=$(docker exec "$c" md5sum /etc/ssh/revoked_keys 2>&1) || true
        head=$(docker exec "$c" head -c 6 /etc/ssh/revoked_keys 2>/dev/null) || true
        log_verbose "$c: ob-krl-refresh rc=$rc head=$head"
        case "$rc" in
            0)  # Success means the list now on disk is the portal's KRL
                # (replaced, or already identical).
                if [[ "$head" != "SSHKRL" ]]; then
                    fail "$c: ob-krl-refresh succeeded but the list is not a KRL" "$head"
                    return 1
                fi ;;
            2|3)
                if [[ "$before" != "$after" ]]; then
                    fail "$c: a failed refresh (rc=$rc) changed the current list"
                    return 1
                fi ;;
            *)  fail "$c: ob-krl-refresh failed unexpectedly (rc=$rc)"
                return 1 ;;
        esac
    done

    pass "ob-demo-krl-refresh runs on both servers; ob-krl-refresh never installs a non-KRL"
    return 0
}

test_sudo_pam_config() {
    TESTS_RUN=$((TESTS_RUN + 1))
    log "Testing sudo PAM requires LLNG token (Mode E)..."

    local sudo_pam sudo_i_pam
    sudo_pam=$(docker exec ob-maxsec-backend cat /etc/pam.d/sudo 2>&1) || true
    # `sudo -i` uses the separate "sudo-i" PAM service; it must carry the same
    # open-bastion stack, otherwise `sudo -i` falls back to pam_unix and breaks
    # for NSS-only SSO users (regression guard for the sudo-i fix).
    sudo_i_pam=$(docker exec ob-maxsec-backend cat /etc/pam.d/sudo-i 2>&1) || true

    local has_openbastion has_deny no_nopasswd has_openbastion_i has_deny_i
    has_openbastion=$(echo "$sudo_pam" | grep -c "pam_openbastion" || true)
    has_deny=$(echo "$sudo_pam" | grep -c "pam_deny" || true)
    has_openbastion_i=$(echo "$sudo_i_pam" | grep -c "pam_openbastion" || true)
    # Mode E rejects Unix-password fallback via pam_deny; sudo -i must enforce it
    # too, otherwise a stray fallback method could slip through (Copilot #141).
    has_deny_i=$(echo "$sudo_i_pam" | grep -c "pam_deny" || true)
    no_nopasswd=$(docker exec ob-maxsec-backend grep -c "NOPASSWD" /etc/sudoers 2>&1) || true

    if [[ "$has_openbastion" -ge 1 ]] && [[ "$has_deny" -ge 1 ]] && \
       [[ "$has_openbastion_i" -ge 1 ]] && [[ "$has_deny_i" -ge 1 ]] && [[ "$no_nopasswd" -eq 0 ]]; then
        pass "sudo and sudo -i PAM correctly require LLNG token (no NOPASSWD, no fallback)"
        return 0
    else
        fail "sudo PAM not properly configured for Mode E" \
             "openbastion=$has_openbastion, deny=$has_deny, sudo-i(openbastion=$has_openbastion_i, deny=$has_deny_i), nopasswd=$no_nopasswd"
        return 1
    fi
}

test_password_auth_disabled() {
    TESTS_RUN=$((TESTS_RUN + 1))
    log "Testing password authentication is disabled..."

    local bastion_pw backend_pw
    bastion_pw=$(docker exec ob-maxsec-bastion grep "^PasswordAuthentication" /etc/ssh/sshd_config.d/00-open-bastion-bastion.conf 2>&1) || true
    backend_pw=$(docker exec ob-maxsec-backend grep "^PasswordAuthentication" /etc/ssh/sshd_config.d/00-open-bastion-backend.conf 2>&1) || true

    if echo "$bastion_pw" | grep -q "no" && echo "$backend_pw" | grep -q "no"; then
        pass "PasswordAuthentication disabled on both servers"
        return 0
    else
        fail "PasswordAuthentication not disabled" "bastion: $bastion_pw, backend: $backend_pw"
        return 1
    fi
}

# =============================================================================
# Service-account test cases
# =============================================================================
#
# Scenario: an ansible-style service account is registered ONLY locally on
# the bastion (service-accounts.conf + .pub). LLNG does NOT know this user.
# We then verify (#353):
#   1. NSS does not serve it out of service-accounts.conf, and a login before
#      the operator's useradd is refused and creates nothing.
#   2. Once created with useradd, SSH with the plain (non-SSO-signed) key is
#      accepted thanks to AuthorizedKeysCommand, as the account useradd made.
#   3. The session leaves its groups alone (open-bastion-sudo included).
#   4. Open Bastion grants it no sudo: the Mode E stack, pam_openbastion
#      alone, refuses `sudo` and `sudo -i` even with an operator NOPASSWD rule
#      and the obsolete sudo_allowed/sudo_nopasswd keys in its section, until
#      the operator adapts the stack.

svc_ssh() {
    ssh -i "${SVC_KEY}" \
        -o IdentitiesOnly=yes \
        -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null \
        -o BatchMode=yes \
        -o ConnectTimeout=10 \
        -p 2222 \
        "${SVC_ACCOUNT}@localhost" "$@"
}

svc_provision_on_bastion() {
    local pubkey
    pubkey=$(cat "${SVC_KEY}.pub")

    # service-accounts.conf: must be root:root 0600 (pam_openbastion enforces this).
    # The section keeps the keys of a pre-#353 file: ignored, never fatal.
    # NOTE: use `docker exec -i sh -c` and a heredoc so special chars in the key
    # don't break the shell; pubkey comes from our own file so it's trusted.
    docker exec -i ob-maxsec-bastion sh -c "cat > /etc/open-bastion/service-accounts.conf" <<EOF
[${SVC_ACCOUNT}]
key_fingerprint = $(ssh-keygen -l -E sha256 -f "${SVC_KEY}.pub" | awk '{print $2}')
sudo_allowed = true
sudo_nopasswd = true
gecos = CI service account
shell = /bin/bash
home = /home/${SVC_ACCOUNT}
uid = ${SVC_STALE_UID}
gid = ${SVC_STALE_UID}
EOF
    docker exec ob-maxsec-bastion chown root:root /etc/open-bastion/service-accounts.conf
    docker exec ob-maxsec-bastion chmod 600 /etc/open-bastion/service-accounts.conf

    # Public key file consumed by ob-service-account-keys (AuthorizedKeysCommand).
    docker exec -i ob-maxsec-bastion sh -c \
        "cat > /etc/open-bastion/service-accounts.d/${SVC_ACCOUNT}.pub" <<< "$pubkey"
    docker exec ob-maxsec-bastion chown root:root \
        "/etc/open-bastion/service-accounts.d/${SVC_ACCOUNT}.pub"
    docker exec ob-maxsec-bastion chmod 644 \
        "/etc/open-bastion/service-accounts.d/${SVC_ACCOUNT}.pub"

    # The operator's sudoers NOPASSWD rule. The maxsec image appends
    # `%open-bastion-sudo ALL=(ALL:ALL) ALL` to /etc/sudoers AFTER the
    # `@includedir /etc/sudoers.d` directive, and sudoers is last-match-wins,
    # so the rule goes at the very end of /etc/sudoers. It is what would let
    # the account sudo with an adapted stack; the Mode E stack must still
    # refuse (test_service_account_sudo).
    #
    # visudo -c validates the result; if it fails we abort to avoid
    # leaving a broken sudoers on a production-lookalike host.
    docker exec ob-maxsec-bastion sh -c "
        set -e
        grep -qE '^${SVC_ACCOUNT}[[:space:]]+ALL=.*NOPASSWD' /etc/sudoers || \
            printf '%s\n' '${SVC_ACCOUNT} ALL=(ALL:ALL) NOPASSWD: ALL' >> /etc/sudoers
        visudo -c >/dev/null
    "
}

test_service_account_provision() {
    TESTS_RUN=$((TESTS_RUN + 1))
    log "Registering service account ${SVC_ACCOUNT} on the bastion..."

    # Fresh key: plain ed25519, NOT signed by the LLNG SSH CA.
    rm -f "${SVC_KEY}" "${SVC_KEY}.pub"
    if ! ssh-keygen -t ed25519 -f "${SVC_KEY}" -N "" -q; then
        fail "Failed to generate service account SSH key"
        return 1
    fi

    if ! svc_provision_on_bastion; then
        fail "Failed to register service account on bastion"
        return 1
    fi

    # The NSS module used to synthesise the account out of the 0600 conf for
    # whoever could read it -- root included. It must not any more.
    local pwent
    if pwent=$(docker exec ob-maxsec-bastion getent passwd "${SVC_ACCOUNT}" 2>/dev/null); then
        fail "NSS resolves ${SVC_ACCOUNT} from service-accounts.conf" "$pwent"
        return 1
    fi

    # The AuthorizedKeysCommand must now return our public key for this user.
    local cmd_output
    cmd_output=$(docker exec ob-maxsec-bastion \
        /usr/sbin/ob-service-account-keys "${SVC_ACCOUNT}" 2>/dev/null || true)
    if [[ -z "$cmd_output" ]]; then
        fail "ob-service-account-keys returned no key for ${SVC_ACCOUNT}"
        return 1
    fi
    if ! grep -q "ssh-ed25519" <<< "$cmd_output"; then
        fail "ob-service-account-keys output is not an ed25519 key" "$cmd_output"
        return 1
    fi

    pass "Service account ${SVC_ACCOUNT} registered (key + conf), not served by NSS"
    return 0
}

test_service_account_not_created() {
    TESTS_RUN=$((TESTS_RUN + 1))
    log "Checking that Open Bastion does not create ${SVC_ACCOUNT}..."

    local output rc=0
    output=$(svc_ssh "echo SHOULD_NEVER_PRINT" 2>&1) || rc=$?
    log_verbose "SSH(svc, no account) rc=$rc output: $output"
    if grep -q "SHOULD_NEVER_PRINT" <<< "$output"; then
        fail "${SVC_ACCOUNT} logged in without a Unix account" "$output"
        return 1
    fi
    # /etc/passwd directly: the question is "was a local account written?".
    if docker exec ob-maxsec-bastion grep -q "^${SVC_ACCOUNT}:" /etc/passwd 2>/dev/null; then
        fail "A login attempt created ${SVC_ACCOUNT} in /etc/passwd"
        return 1
    fi

    pass "Without useradd, ${SVC_ACCOUNT} is refused and nothing is created"
    return 0
}

# What the operator does (doc/service-accounts.rst). This bastion does not
# record sessions, hence bash; a recording host gives /usr/sbin/ob-login-shell.
# The open-bastion-sudo membership stands for one an older release left: the
# session must leave it as it is.
svc_create_account() {
    docker exec ob-maxsec-bastion sh -c "
        set -e
        groupadd -g ${SVC_GID} ${SVC_ACCOUNT}
        useradd -u ${SVC_UID} -g ${SVC_GID} --create-home \
            --shell /bin/bash ${SVC_ACCOUNT}
        gpasswd -a ${SVC_ACCOUNT} open-bastion-sudo >/dev/null
    "
}

test_service_account_ssh_login() {
    TESTS_RUN=$((TESTS_RUN + 1))
    log "Creating ${SVC_ACCOUNT} with useradd, then SSH login (plain key)..."

    if [[ ! -f "${SVC_KEY}" ]]; then
        fail "Service account key missing; provisioning step must run first"
        return 1
    fi
    if ! svc_create_account; then
        fail "useradd of ${SVC_ACCOUNT} failed"
        return 1
    fi

    local output rc=0
    output=$(svc_ssh "whoami && id -u && id -g" 2>&1) || rc=$?
    log_verbose "SSH(svc) rc=$rc output: $output"

    if [[ $rc -ne 0 ]]; then
        fail "SSH login as ${SVC_ACCOUNT} failed" "$output"
        return 1
    fi

    if ! grep -qx "${SVC_ACCOUNT}" <<< "$output"; then
        fail "SSH session did not report ${SVC_ACCOUNT} as whoami" "$output"
        return 1
    fi
    if ! grep -qx "${SVC_UID}" <<< "$output"; then
        fail "SSH session reported wrong uid (expected the useradd one, ${SVC_UID}, not ${SVC_STALE_UID})" "$output"
        return 1
    fi
    if ! grep -qx "${SVC_GID}" <<< "$output"; then
        fail "SSH session reported wrong gid (expected ${SVC_GID})" "$output"
        return 1
    fi

    pass "Service account ${SVC_ACCOUNT} logged in as the account useradd made (uid=${SVC_UID})"
    return 0
}

test_service_account_groups_untouched() {
    TESTS_RUN=$((TESTS_RUN + 1))
    log "Checking that the session left ${SVC_ACCOUNT}'s groups alone..."

    # Before #353 the session phase synced open-bastion-sudo from
    # LLNG_SUDO_ALLOWED; with no sudo right granted by Open Bastion any more,
    # running that sync for a service account would remove it.
    local members
    members=$(docker exec ob-maxsec-bastion getent group open-bastion-sudo | cut -d: -f4)
    if ! tr ',' '\n' <<< "$members" | grep -qx "${SVC_ACCOUNT}"; then
        fail "${SVC_ACCOUNT} was removed from open-bastion-sudo by the session" "$members"
        return 1
    fi

    pass "open-bastion-sudo membership of ${SVC_ACCOUNT} left as the operator set it"
    return 0
}

test_service_account_sudo() {
    TESTS_RUN=$((TESTS_RUN + 1))
    log "Testing that Mode E grants ${SVC_ACCOUNT} no sudo..."

    if [[ ! -f "${SVC_KEY}" ]]; then
        fail "Service account key missing; earlier step must have run"
        return 1
    fi

    # The account has a NOPASSWD rule, is in open-bastion-sudo, and its
    # section still says sudo_allowed/sudo_nopasswd. pam_openbastion returns
    # PAM_IGNORE for it under sudo, and the Mode E stack has nothing else, so
    # both forms are refused.
    #
    # `sudo -i` runs under the separate PAM service "sudo-i", which
    # pam_openbastion canonicalizes to "sudo" (#152). Were that lost, sudo -i
    # would take the non-sudo service-account path and be ALLOWED: asserting
    # that both are refused keeps the canonicalization covered.
    local form output rc
    for form in "sudo -n id -u" "sudo -n -i id -u"; do
        rc=0
        output=$(svc_ssh "$form" 2>&1) || rc=$?
        log_verbose "SSH(svc+$form) rc=$rc output: $output"
        if [[ $rc -eq 0 ]] || grep -qx "0" <<< "$output"; then
            fail "'$form' succeeded for ${SVC_ACCOUNT} under the Mode E stack" "$output"
            return 1
        fi
    done

    pass "sudo and sudo -i refused for ${SVC_ACCOUNT}: Open Bastion grants none (#353, #152)"
    return 0
}

test_service_account_bad_key_rejected() {
    TESTS_RUN=$((TESTS_RUN + 1))
    log "Testing that a different ed25519 key is rejected for ${SVC_ACCOUNT}..."

    local bad_key="/tmp/test_integration_svc_bad"
    rm -f "$bad_key" "${bad_key}.pub"
    ssh-keygen -t ed25519 -f "$bad_key" -N "" -q

    local output rc=0
    output=$(ssh -i "$bad_key" \
                 -o IdentitiesOnly=yes \
                 -o StrictHostKeyChecking=no \
                 -o UserKnownHostsFile=/dev/null \
                 -o BatchMode=yes \
                 -o ConnectTimeout=10 \
                 -p 2222 \
                 "${SVC_ACCOUNT}@localhost" \
                 "echo SHOULD_NEVER_PRINT" 2>&1) || rc=$?
    rm -f "$bad_key" "${bad_key}.pub"
    log_verbose "SSH(bad key) rc=$rc output: $output"

    if grep -q "SHOULD_NEVER_PRINT" <<< "$output"; then
        fail "An unrelated key was accepted for ${SVC_ACCOUNT}" "$output"
        return 1
    fi
    if ! grep -qE "Permission denied|Connection closed|Authentication failed" <<< "$output"; then
        fail "SSH with wrong key did not fail with a permission denial" "$output"
        return 1
    fi

    pass "A non-registered SSH key is rejected for ${SVC_ACCOUNT}"
    return 0
}

# =============================================================================
# Main
# =============================================================================

main() {
    echo "=============================================="
    echo "  LLNG PAM Module Integration Tests (Mode E)"
    echo "=============================================="
    echo ""

    check_requirements

    echo ""
    echo "=== Phase 1: Setup ==="
    start_containers
    wait_for_bastion
    wait_for_backend

    echo ""
    echo "=== Phase 2: Authentication Tests ==="
    test_llng_authentication
    test_sso_session_valid

    echo ""
    echo "=== Phase 3: SSH Certificate Tests ==="
    test_portal_new_generation
    test_request_signing_enforced
    test_ssh_ca_endpoint
    test_ssh_certificate_signing

    echo ""
    echo "=== Phase 4: PAM Module Tests ==="
    test_pam_authorize_endpoint
    test_pam_authorize_fingerprint_binding
    test_token_introspection
    test_nss_user_resolution
    test_pam_cache

    echo ""
    echo "=== Phase 5: End-to-End Tests ==="
    test_ssh_connection_bastion
    test_ob_bastion_id_whoami
    test_cert_socket_present
    test_rec_socket_present
    test_heartbeat_stand_in
    test_bastion_to_backend_hop

    echo ""
    echo "=== Phase 6: Mode E Security Tests ==="
    test_unsigned_key_rejected
    test_authorized_keys_disabled
    test_krl_configured
    test_krl_file_valid
    test_krl_refresh_stand_in
    test_sudo_pam_config
    test_password_auth_disabled

    echo ""
    echo "=== Phase 7: Service-account SSH key + sudo ==="
    # Must run before the revocation phase (which invalidates the cert used
    # earlier) but has no ordering dependency with Phase 6: the service
    # account uses a distinct username unknown to LLNG.
    test_service_account_provision
    test_service_account_not_created
    test_service_account_ssh_login
    test_service_account_groups_untouched
    test_service_account_sudo
    test_service_account_bad_key_rejected

    echo ""
    echo "=== Phase 8: Cert revocation via fingerprint binding ==="
    # MUST run last: /ssh/myrevoke invalidates the test cert and would
    # break any subsequent test that relies on a valid certificate.
    test_pam_authorize_rejects_revoked_cert
    test_ssh_connection_refused_after_revocation

    echo ""
    echo "=============================================="
    echo "  Test Results"
    echo "=============================================="
    echo ""
    echo "  Tests run:    $TESTS_RUN"
    echo -e "  ${GREEN}Passed:       $TESTS_PASSED${NC}"
    if [[ $TESTS_FAILED -gt 0 ]]; then
        echo -e "  ${RED}Failed:       $TESTS_FAILED${NC}"
    else
        echo "  Failed:       $TESTS_FAILED"
    fi
    echo ""

    if [[ $TESTS_FAILED -gt 0 ]]; then
        echo -e "${RED}Some tests failed!${NC}"
        exit 1
    else
        echo -e "${GREEN}All tests passed!${NC}"
        exit 0
    fi
}

main "$@"
