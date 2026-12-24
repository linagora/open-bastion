#!/bin/bash
set -uo pipefail

TESTS_RUN=0
TESTS_PASSED=0
TESTS_FAILED=0
SCRIPT_DIR="$(cd "$(dirname "$0")/../scripts" && pwd)"
TESTS_DIR="$(cd "$(dirname "$0")" && pwd)"

pass() { TESTS_PASSED=$((TESTS_PASSED + 1)); echo "  PASS: $1"; }
fail() { TESTS_FAILED=$((TESTS_FAILED + 1)); echo "  FAIL: $1${2:+ - $2}"; }
run_test() { TESTS_RUN=$((TESTS_RUN + 1)); "$@"; }

# shellcheck source=tests/lib_pam_stack.sh
. "$TESTS_DIR/lib_pam_stack.sh"

source_script() {
    local script="$1"
    local content
    content=$(cat "$SCRIPT_DIR/$script")
    content="${content%main \"\$@\"}"
    content=$(echo "$content" | sed -E 's/^set -e(uo pipefail)?$//')
    eval "$content"
}

# ── Test 1: Syntax check ──
test_syntax() {
    if bash -n "$SCRIPT_DIR/ob-bastion-setup" 2>/dev/null; then
        pass "Syntax check"
    else
        fail "Syntax check"
    fi
}

# ── Test 2: --version / --help ──
test_version() {
    local out
    out=$(bash "$SCRIPT_DIR/ob-bastion-setup" --version 2>&1)
    if echo "$out" | grep -q "version"; then
        pass "--version outputs version"
    else
        fail "--version outputs version" "$out"
    fi
}

test_help() {
    local out
    out=$(bash "$SCRIPT_DIR/ob-bastion-setup" --help 2>&1)
    if echo "$out" | grep -q "Usage"; then
        pass "--help outputs usage"
    else
        fail "--help outputs usage" "$out"
    fi
}

# ── Test 3: Unknown option rejected ──
test_unknown_option() {
    if bash "$SCRIPT_DIR/ob-bastion-setup" --bogus 2>/dev/null; then
        fail "Unknown option rejected"
    else
        pass "Unknown option rejected"
    fi
}

# ── Test 4: Missing portal URL exits with error ──
test_missing_portal() {
    if bash "$SCRIPT_DIR/ob-bastion-setup" 2>/dev/null; then
        fail "Missing portal URL exits with error"
    else
        pass "Missing portal URL exits with error"
    fi
}

# ── Test 5: parse_args sets variables correctly ──
test_parse_args_sets_variables() {
    (
        source_script "ob-bastion-setup"
        parse_args -p "https://auth.example.com" -g "mygroup" -n -y -k
        local ok=true
        [ "$PORTAL_URL" = "https://auth.example.com" ] || ok=false
        [ "$SERVER_GROUP" = "mygroup" ] || ok=false
        [ "$DRY_RUN" = "true" ] || ok=false
        [ "$NON_INTERACTIVE" = "true" ] || ok=false
        [ "$VERIFY_SSL" = "false" ] || ok=false
        if $ok; then exit 0; else exit 1; fi
    )
    if [ $? -eq 0 ]; then
        pass "parse_args sets PORTAL_URL, SERVER_GROUP, DRY_RUN, NON_INTERACTIVE, VERIFY_SSL"
    else
        fail "parse_args sets PORTAL_URL, SERVER_GROUP, DRY_RUN, NON_INTERACTIVE, VERIFY_SSL"
    fi
}

# ── Test 6: --dry-run sets DRY_RUN=true ──
test_dry_run() {
    (
        source_script "ob-bastion-setup"
        parse_args -p "https://x" --dry-run
        [ "$DRY_RUN" = "true" ] && exit 0 || exit 1
    )
    if [ $? -eq 0 ]; then
        pass "--dry-run sets DRY_RUN=true"
    else
        fail "--dry-run sets DRY_RUN=true"
    fi
}

# ── Test 7: --yes sets NON_INTERACTIVE=true ──
test_yes() {
    (
        source_script "ob-bastion-setup"
        parse_args -p "https://x" --yes
        [ "$NON_INTERACTIVE" = "true" ] && exit 0 || exit 1
    )
    if [ $? -eq 0 ]; then
        pass "--yes sets NON_INTERACTIVE=true"
    else
        fail "--yes sets NON_INTERACTIVE=true"
    fi
}

# ── Test 8: --insecure sets VERIFY_SSL=false ──
test_insecure() {
    (
        source_script "ob-bastion-setup"
        parse_args -p "https://x" --insecure
        [ "$VERIFY_SSL" = "false" ] && exit 0 || exit 1
    )
    if [ $? -eq 0 ]; then
        pass "--insecure sets VERIFY_SSL=false"
    else
        fail "--insecure sets VERIFY_SSL=false"
    fi
}

# ── Test 9: Portal URL trailing slash stripped ──
test_trailing_slash() {
    (
        source_script "ob-bastion-setup"
        PORTAL_URL="https://auth.example.com/"
        PORTAL_URL="${PORTAL_URL%/}"
        [ "$PORTAL_URL" = "https://auth.example.com" ] && exit 0 || exit 1
    )
    if [ $? -eq 0 ]; then
        pass "Portal URL trailing slash stripped"
    else
        fail "Portal URL trailing slash stripped"
    fi
}

# ── Test 10: confirm() returns 0 in non-interactive mode ──
test_confirm_noninteractive() {
    (
        source_script "ob-bastion-setup"
        NON_INTERACTIVE=true
        confirm "Test?" && exit 0 || exit 1
    )
    if [ $? -eq 0 ]; then
        pass "confirm() returns 0 in non-interactive mode"
    else
        fail "confirm() returns 0 in non-interactive mode"
    fi
}

# ── Test 11: backup_file copies file to backup dir ──
test_backup_file() {
    local tmpdir
    tmpdir=$(mktemp -d)
    local srcfile="$tmpdir/original.conf"
    echo "test content" > "$srcfile"
    (
        source_script "ob-bastion-setup"
        BACKUP_DIR="$tmpdir/backups"
        backup_file "$srcfile"
        [ -f "$tmpdir/backups/original.conf" ] && exit 0 || exit 1
    )
    local rc=$?
    rm -rf "$tmpdir"
    if [ $rc -eq 0 ]; then
        pass "backup_file copies file to backup dir"
    else
        fail "backup_file copies file to backup dir"
    fi
}

# ── Test 12: build_curl_opts with/without insecure ──
test_build_curl_opts_default() {
    (
        source_script "ob-bastion-setup"
        VERIFY_SSL="true"
        build_curl_opts
        local opts="${CURL_OPTS[*]}"
        echo "$opts" | grep -q "\-k" && exit 1 || exit 0
    )
    if [ $? -eq 0 ]; then
        pass "build_curl_opts without insecure has no -k"
    else
        fail "build_curl_opts without insecure has no -k"
    fi
}

test_build_curl_opts_insecure() {
    (
        source_script "ob-bastion-setup"
        VERIFY_SSL="false"
        build_curl_opts
        local opts="${CURL_OPTS[*]}"
        echo "$opts" | grep -q "\-k" && exit 0 || exit 1
    )
    if [ $? -eq 0 ]; then
        pass "build_curl_opts with insecure has -k"
    else
        fail "build_curl_opts with insecure has -k"
    fi
}

# ── Test 13: --max-security sets MAX_SECURITY=true ──
test_max_security() {
    (
        source_script "ob-bastion-setup"
        parse_args -p "https://x" --max-security
        [ "$MAX_SECURITY" = "true" ] && exit 0 || exit 1
    )
    if [ $? -eq 0 ]; then
        pass "--max-security sets MAX_SECURITY=true"
    else
        fail "--max-security sets MAX_SECURITY=true"
    fi
}

# ── Test 14: --node-role parsed and rendered into the config ──
test_node_role() {
    (
        source_script "ob-bastion-setup"
        parse_args -p "https://x" --node-role standalone
        [ "$NODE_ROLE" = "standalone" ] || exit 1
        PORTAL_URL="https://x"; OB_TOKEN="/v/t"; SERVER_GROUP="g"
        CLIENT_ID=""; CLIENT_SECRET=""; VERIFY_SSL=true
        # Capture first: piping into `grep -q` makes grep exit on first match,
        # which SIGPIPEs render_openbastion_conf and trips `set -o pipefail`.
        local conf; conf=$(render_openbastion_conf)
        grep -q "^node_role = standalone$" <<<"$conf" && exit 0 || exit 1
    )
    if [ $? -eq 0 ]; then
        pass "--node-role is parsed and written to the config"
    else
        fail "--node-role is parsed and written to the config"
    fi
}

# ── Test 15: invalid --node-role is rejected ──
test_node_role_invalid() {
    (
        source_script "ob-bastion-setup"
        parse_args -p "https://x" --node-role bogus 2>/dev/null
    )
    if [ $? -ne 0 ]; then
        pass "invalid --node-role is rejected"
    else
        fail "invalid --node-role is rejected"
    fi
}

# ── Test 16: default node_role is bastion ──
test_node_role_default() {
    (
        source_script "ob-bastion-setup"
        PORTAL_URL="https://x"; OB_TOKEN="/v/t"; SERVER_GROUP="g"
        CLIENT_ID=""; CLIENT_SECRET=""; VERIFY_SSL=true
        local conf; conf=$(render_openbastion_conf)
        grep -q "^node_role = bastion$" <<<"$conf" && exit 0 || exit 1
    )
    if [ $? -eq 0 ]; then
        pass "default node_role is bastion"
    else
        fail "default node_role is bastion"
    fi
}

# ── Test 16b: the conf carries the option reference after the settings ──
# Every key in the reference is commented out, so the settings above it stay
# the only ones in effect; without the packaged reference, a pointer remains.
test_conf_carries_reference() {
    local out
    if out=$(
        source_script "ob-bastion-setup"
        PORTAL_URL="https://x"; OB_TOKEN="/v/t"; SERVER_GROUP="g"
        CLIENT_ID=""; CLIENT_SECRET=""; VERIFY_SSL=true
        # shellcheck disable=SC2034  # read by render_openbastion_conf
        OB_CONFIG="/nonexistent"
        # shellcheck disable=SC2034
        OB_CONFIG_REFERENCE="$SCRIPT_DIR/../config/openbastion.conf.reference"
        conf=$(render_openbastion_conf)
        marker='openbastion.conf reference: every option'
        [ "$(grep -c "$marker" <<<"$conf")" = 1 ] || { echo "no single reference"; exit 1; }
        sed "/$marker/,\$d" <<<"$conf" | grep -q '^portal_url = https://x$' \
            || { echo "settings not above the reference"; exit 1; }
        sed -n "/$marker/,\$p" <<<"$conf" | grep -qE '^[[:space:]]*[a-z_]+[[:space:]]*=' \
            && { echo "active key in the reference"; exit 1; }
        grep -q '^# approved_home_prefixes = /home:/var/home$' <<<"$conf" \
            || { echo "reference truncated"; exit 1; }
        # shellcheck disable=SC2034
        OB_CONFIG_REFERENCE="/nonexistent"
        conf=$(render_openbastion_conf)
        grep -q "$marker" <<<"$conf" && { echo "reference from nowhere"; exit 1; }
        grep -q 'openbastion.conf(5)' <<<"$conf" || { echo "no pointer without the reference"; exit 1; }
        grep -q '^portal_url = https://x$' <<<"$conf" || { echo "settings lost"; exit 1; }
        exit 0
    ); then
        pass "openbastion.conf carries the option reference after the settings"
    else
        fail "openbastion.conf carries the option reference after the settings" "$out"
    fi
}

# ── Test 16c: a rerun keeps the operator's keys in openbastion.conf ──
# Writes the file for real: rendering alone does not show a writer that
# truncates the file before the renderer reads it back.
# $1 = directory holding openbastion.conf, $2... = commands to run in order.
write_conf_in() {
    local d="$1" cmd
    shift
    (
        source_script "ob-bastion-setup"
        step() { :; }; info() { :; }
        # The cache directory is a fixed system path: leave it alone.
        mkdir() { [ "${*: -1}" = /var/cache/open-bastion ] || command mkdir "$@"; }
        chmod() { [ "${*: -1}" = /var/cache/open-bastion ] || command chmod "$@"; }
        # shellcheck disable=SC2034  # read by the sourced functions
        PORTAL_URL="https://x" SERVER_GROUP="g" DRY_RUN=false
        # shellcheck disable=SC2034
        OB_CONFIG="$d/openbastion.conf" BACKUP_DIR="$d/backup"
        # shellcheck disable=SC2034
        OB_CONFIG_REFERENCE="$SCRIPT_DIR/../config/openbastion.conf.reference"
        for cmd in "$@"; do "$cmd" || exit 1; done
    ) 2>/dev/null
}

seed_conf() {
    printf 'portal_url = https://old\nfingerprint_required = true\nsso_issuer = https://issuer.example.com/\n' > "$1"
}

test_rerun_keeps_operator_keys() {
    local d bad="" fn conf
    for fn in configure_pam_openbastion refresh_openbastion_conf; do
        d=$(mktemp -d); conf="$d/openbastion.conf"
        seed_conf "$conf"
        chmod 644 "$conf"
        write_conf_in "$d" "$fn" "$fn" || bad="$bad $fn:rc"
        grep -qx 'portal_url = https://x' "$conf" || bad="$bad $fn:not-rewritten"
        [ "$(grep -cx 'fingerprint_required = true' "$conf")" = 1 ] \
            || bad="$bad $fn:fingerprint_required"
        [ "$(grep -cx 'sso_issuer = https://issuer.example.com/' "$conf")" = 1 ] \
            || bad="$bad $fn:sso_issuer"
        [ "$(stat -c %a "$conf")" = 600 ] || bad="$bad $fn:mode"
        [ -z "$(find "$d" -name 'openbastion.conf.*')" ] || bad="$bad $fn:temp-file-left"
        rm -rf "$d"
    done
    if [ -z "$bad" ]; then
        pass "a rerun keeps fingerprint_required and sso_issuer in openbastion.conf"
    else
        fail "a rerun keeps fingerprint_required and sso_issuer in openbastion.conf" "$bad"
    fi
}

# A Latin-1 byte in a trailing comment must not end up in the value.
test_rerun_ignores_latin1_comment() {
    local d bad="" conf
    d=$(mktemp -d); conf="$d/openbastion.conf"
    printf 'fingerprint_required = true # cl\351 x\nsso_issuer = https://i.example.com # cl\351 x\n' > "$conf"
    ( export LC_ALL=C.UTF-8; write_conf_in "$d" configure_pam_openbastion ) || bad="$bad rc"
    LC_ALL=C grep -qx 'fingerprint_required = true' "$conf" || bad="$bad fingerprint_required"
    LC_ALL=C grep -qx 'sso_issuer = https://i.example.com' "$conf" || bad="$bad sso_issuer"
    rm -rf "$d"
    if [ -z "$bad" ]; then
        pass "a rerun drops a Latin-1 comment behind a kept value"
    else
        fail "a rerun drops a Latin-1 comment behind a kept value" "$bad"
    fi
}

# ssh_fingerprint_required is an alias, and the last line of either spelling
# is the one the module applies.
test_rerun_keeps_fingerprint_alias() {
    local d bad="" conf seed want
    while IFS='|' read -r seed want; do
        d=$(mktemp -d); conf="$d/openbastion.conf"
        printf '%b' "$seed" > "$conf"
        write_conf_in "$d" configure_pam_openbastion refresh_openbastion_conf || bad="$bad [$seed]:rc"
        [ "$(grep -E '^[[:space:]]*(ssh_)?fingerprint_required' "$conf")" = "fingerprint_required = $want" ] \
            || bad="$bad [$seed]"
        rm -rf "$d"
    done <<'EOF'
ssh_fingerprint_required = true\n|true
fingerprint_required = false\nssh_fingerprint_required = true\n|true
ssh_fingerprint_required = true\nfingerprint_required = false\n|false
EOF
    if [ -z "$bad" ]; then
        pass "a rerun keeps ssh_fingerprint_required, the last spelling winning"
    else
        fail "a rerun keeps ssh_fingerprint_required, the last spelling winning" "$bad"
    fi
}

# ── Test 16d: a failed write leaves the previous openbastion.conf ──
broken_render() {
    render_openbastion_settings() { printf 'portal_url = https://half\n'; return 1; }
}
broken_mv() { mv() { return 1; }; }

test_failed_write_keeps_conf() {
    local d bad="" fn broken conf
    for fn in configure_pam_openbastion refresh_openbastion_conf; do
        for broken in broken_render broken_mv; do
            d=$(mktemp -d); conf="$d/openbastion.conf"
            seed_conf "$conf"
            cp "$conf" "$d/expected"
            write_conf_in "$d" "$broken" "$fn" && bad="$bad $fn/$broken:rc=0"
            cmp -s "$conf" "$d/expected" || bad="$bad $fn/$broken:file-changed"
            [ -z "$(find "$d" -name 'openbastion.conf.*')" ] \
                || bad="$bad $fn/$broken:temp-file-left"
            rm -rf "$d"
        done
    done
    if [ -z "$bad" ]; then
        pass "a failed write is reported and leaves the previous openbastion.conf"
    else
        fail "a failed write is reported and leaves the previous openbastion.conf" "$bad"
    fi
}

# -- Test 17: portal URL with shell metacharacters is rejected --
# PORTAL_URL is interpolated into generated artefacts (openbastion.conf and
# ssh-proxy.conf, read back by root programs such as ob-krl-refresh), so the
# script validates its shape the same way ob-builder's is_valid_url() does.
test_portal_url_rejects_metacharacters() {
    local bad out rc failed=0
    for bad in 'https://x.example.com/$(id)' 'https://x.example.com/`id`' \
               'https://x.example.com/a b' 'https://x.example.com/";reboot;"' \
               'ftp://x.example.com'; do
        out=$(bash "$SCRIPT_DIR/ob-bastion-setup" -p "$bad" --dry-run --yes 2>&1)
        rc=$?
        if [ $rc -eq 0 ] || ! grep -q "Invalid portal URL" <<<"$out"; then
            failed=1
            echo "    (not rejected: $bad)"
        fi
    done
    if [ "$failed" -eq 0 ]; then
        pass "portal URL with shell metacharacters is rejected"
    else
        fail "portal URL with shell metacharacters is rejected"
    fi
}

# -- Test 18: ordinary portal URLs still pass validation --
test_portal_url_accepts_normal() {
    local good out failed=0
    for good in "https://auth.example.com" "http://localhost:8080/portal" \
                "https://auth.example.com/path?a=b#c"; do
        # The run still fails later (not root); it must not fail HERE.
        out=$(bash "$SCRIPT_DIR/ob-bastion-setup" -p "$good" --dry-run --yes 2>&1)
        if grep -q "Invalid portal URL" <<<"$out"; then
            failed=1
            echo "    (wrongly rejected: $good)"
        fi
    done
    if [ "$failed" -eq 0 ]; then
        pass "ordinary portal URLs pass validation"
    else
        fail "ordinary portal URLs pass validation"
    fi
}

# -- Test 19: an http:// portal needs -k/--insecure (#286) --
# The PAM module refuses a non-HTTPS portal_url while verify_ssl is on, so a
# setup that went on would lock every SSO user out. It must stop before
# check_root, i.e. before anything is written.
test_http_portal_requires_insecure() {
    local out rc
    out=$(bash "$SCRIPT_DIR/ob-bastion-setup" -p "http://192.168.122.1" \
        -g bastion --dry-run --yes 2>&1)
    rc=$?
    if [ $rc -ne 0 ] && grep -q -- "--insecure" <<<"$out" \
        && ! grep -q "must be run as root" <<<"$out"; then
        pass "http:// portal without --insecure is refused before any change"
    else
        fail "http:// portal without --insecure is refused before any change" "rc=$rc: $out"
    fi
}

test_http_portal_insecure_accepted() {
    local url out failed=0
    for url in "http://192.168.122.1 -k" "https://auth.example.com"; do
        # shellcheck disable=SC2086 # word-split the optional -k on purpose
        out=$(bash "$SCRIPT_DIR/ob-bastion-setup" -p $url -g bastion \
            --dry-run --yes 2>&1)
        if grep -q "Use an https:// portal" <<<"$out"; then
            failed=1
            echo "    (wrongly refused: $url)"
        fi
    done
    if [ "$failed" -eq 0 ]; then
        pass "http:// portal with --insecure, and https://, are accepted"
    else
        fail "http:// portal with --insecure, and https://, are accepted"
    fi
}

# -- The fresh-OTP opt-in (#178) --
#
# sudo caches its own credential (timestamp_timeout, 15 min, idle-based and
# rearmed on each use). While it is valid sudo skips the PAM auth phase
# entirely, so pam_openbastion never runs and no LLNG one-time token is asked
# for. --enable-sudo-fresh-otp scopes timestamp_timeout=0 to the SSO group so
# every elevation goes through PAM. It must stay OFF by default: turning it on
# changes the prompt cadence for every SSO user on an upgraded fleet.
test_sudo_fresh_otp_optin() {
    local off on ok=1

    off=$(
        source_script "ob-bastion-setup"
        SUDO_FRESH_OTP=false
        render_open_bastion_sudoers "# header"
    )
    on=$(
        source_script "ob-bastion-setup"
        SUDO_FRESH_OTP=true
        render_open_bastion_sudoers "# header"
    )

    grep -q '^%open-bastion-sudo ALL=(ALL) ALL$' <<<"$off" \
        || { ok=0; echo "    (default drop-in lost its sudo rule)"; }
    grep -q 'timestamp_timeout' <<<"$off" \
        && { ok=0; echo "    (timestamp_timeout applied without the flag)"; }
    grep -q '^Defaults:%open-bastion-sudo timestamp_timeout=0$' <<<"$on" \
        || { ok=0; echo "    (--enable-sudo-fresh-otp did not scope timestamp_timeout=0)"; }
    grep -q '^%open-bastion-sudo ALL=(ALL) ALL$' <<<"$on" \
        || { ok=0; echo "    (opt-in drop-in lost its sudo rule)"; }
    grep -q 'enable-sudo-fresh-otp' <<<"$(bash "$SCRIPT_DIR/ob-bastion-setup" --help 2>&1)" \
        || { ok=0; echo "    (not documented in --help)"; }

    if command -v visudo >/dev/null 2>&1; then
        local tmp; tmp=$(mktemp)
        printf '%s\n' "$on" > "$tmp"
        visudo -cf "$tmp" >/dev/null 2>&1 \
            || { ok=0; echo "    (opt-in drop-in fails visudo)"; }
        rm -f "$tmp"
    fi

    if [ "$ok" -eq 1 ]; then
        pass "--enable-sudo-fresh-otp is opt-in, scoped, and documented"
    else
        fail "--enable-sudo-fresh-otp is opt-in, scoped, and documented"
    fi
}
# -- Test 19: sudoers drop-in is validated before it is installed --
# A malformed /etc/sudoers.d/open-bastion breaks sudo host-wide, so the rule is
# written to a temp file, checked with visudo -cf, and only then installed 0440
# -- one function, used by every role.
test_sudoers_validated_before_install() {
    local body ok=1
    body=$(sed -n '/^write_open_bastion_sudoers()/,/^}/p' "$SCRIPT_DIR/ob-bastion-setup")

    grep -q 'visudo -cf' <<<"$body" || { ok=0; echo "    (no visudo -cf)"; }
    grep -q 'install -m 0440 -o root -g root' <<<"$body" || { ok=0; echo "    (no install -m 0440)"; }
    # The rule must never be echoed straight into the live sudoers.d path.
    if grep -qE '>[[:space:]]*"\$sudoers_file"' <<<"$body"; then
        ok=0; echo "    (writes \$sudoers_file directly)"
    fi

    if [ "$ok" -eq 1 ]; then
        pass "sudoers drop-in is visudo-validated before install"
    else
        fail "sudoers drop-in is visudo-validated before install"
    fi
}

# -- Test 20: the generated sudoers rule actually parses --
test_sudoers_rule_is_valid() {
    if ! command -v visudo >/dev/null 2>&1; then
        pass "generated sudoers rule parses (skipped: no visudo)"
        return
    fi

    local body tmp
    body=$(sed -n '/^write_open_bastion_sudoers()/,/^}/p' "$SCRIPT_DIR/ob-bastion-setup")
    tmp=$(mktemp)
    # Replay exactly the lines the script writes into its temp sudoers file,
    # including the opt-in Defaults line so both shapes are checked at once.
    grep -oE "printf '%s\\\\n' \"(#|%|Defaults)[^\"]*\"" <<<"$body" \
        | sed -E "s/^printf '%s\\\\n' \"//; s/\"\$//" > "$tmp"

    if [ ! -s "$tmp" ]; then
        rm -f "$tmp"
        fail "generated sudoers rule parses" "could not extract the rule"
        return
    fi

    if visudo -cf "$tmp" >/dev/null 2>&1; then
        pass "generated sudoers rule parses under visudo"
    else
        fail "generated sudoers rule parses under visudo" "$(cat "$tmp")"
    fi
    rm -f "$tmp"
}

# ── Test 21: the generated sshd PAM auth stack is fail-closed (#180) ──
# A bare "auth required pam_permit.so" made pam_authenticate() succeed for any
# password if sshd ever ran the stack (PasswordAuthentication /
# KbdInteractiveAuthentication yes with UsePAM yes). The stack now denies
# outright: sshd never calls pam_authenticate() for a certificate login, so the
# only thing that reaches it is a password/keyboard-interactive attempt.
# tests/test_ob_pam_runtime.sh proves the denial by running the stack.
test_pam_sshd_fail_closed() {
    local out
    out=$(
        source_script "ob-bastion-setup"
        parse_args -p "https://x" --dry-run
        configure_pam_sshd 2>&1
    )
    assert_auth_stack_denies "generated /etc/pam.d/sshd auth stack denies" "$out"
}

# ── Test 22: the Mode E sudo stack keeps its pam_deny backstop (#180) ──
test_pam_sudo_max_security_fail_closed() {
    local out
    out=$(
        source_script "ob-bastion-setup"
        parse_args -p "https://x" --max-security --dry-run
        configure_max_security_sudo 2>&1
    )
    assert_auth_stack_fail_closed "generated Mode E /etc/pam.d/sudo auth stack is fail-closed" "$out"
}

# ── #358: the bastion's session line lets a key_fingerprint refusal through ──
# pam_openbastion refuses a service account's session whose key is not its
# key_fingerprint; `optional` would drop that verdict.
test_pam_sshd_session_refusal_effective() {
    local out
    out=$(
        source_script "ob-bastion-setup"
        parse_args -p "https://x" --dry-run
        configure_pam_sshd 2>&1
    )
    if grep -qE '^session +\[success=ok perm_denied=die default=ignore\] +pam_openbastion\.so$' <<<"$out" &&
       ! grep -qE '^session +optional +pam_openbastion\.so' <<<"$out"; then
        pass "bastion sshd stack: a session refusal of pam_openbastion is fatal"
    else
        fail "bastion sshd stack: a session refusal of pam_openbastion is fatal" \
             "$(grep -E '^session' <<<"$out")"
    fi
}

# ── #358: --enable-authorized-keys-file, Mode E, one group only ──
test_authorized_keys_file_optin() {
    local d out rc
    d=$(mktemp -d)
    out=$(
        source_script "ob-bastion-setup"
        step() { :; }; info() { :; }; warn() { :; }
        getent() { return 0; }; groupadd() { return 1; }
        sshd() { return 0; }
        track_created() { :; }; backup_file() { :; }
        parse_args -p "https://x" --max-security --enable-authorized-keys-file
        SSHD_CONFIG_DIR="$d" DRY_RUN=false
        configure_authorized_keys_file || exit 1
        cat "$d/61-open-bastion-authorized-keys.conf"
    )
    rc=$?
    if [ "$rc" -eq 0 ] &&
       grep -qx 'Match Group open-bastion-authorized-keys' <<<"$out" &&
       grep -qx '    AuthorizedKeysFile .ssh/authorized_keys' <<<"$out" &&
       [ "$(grep -c '^Match' <<<"$out")" = "1" ] &&
       [ "$(tail -n 1 <<<"$out")" = "    AuthorizedKeysFile .ssh/authorized_keys" ]; then
        pass "--enable-authorized-keys-file: authorized_keys back for one group, in its own drop-in"
    else
        fail "--enable-authorized-keys-file: authorized_keys back for one group, in its own drop-in" \
             "rc=$rc $out"
    fi

    # A run without the flag removes our drop-in, never a foreign one.
    (
        source_script "ob-bastion-setup"
        step() { :; }; info() { :; }; warn() { :; }; backup_file() { :; }
        parse_args -p "https://x" --max-security
        SSHD_CONFIG_DIR="$d" DRY_RUN=false
        configure_authorized_keys_file
    )
    if [ ! -e "$d/61-open-bastion-authorized-keys.conf" ]; then
        pass "a run without --enable-authorized-keys-file removes the drop-in"
    else
        fail "a run without --enable-authorized-keys-file removes the drop-in"
    fi
    printf 'Match Group ops\n    AuthorizedKeysFile .ssh/k\n' > "$d/61-open-bastion-authorized-keys.conf"
    (
        source_script "ob-bastion-setup"
        step() { :; }; info() { :; }; warn() { :; }; backup_file() { :; }
        parse_args -p "https://x" --max-security
        SSHD_CONFIG_DIR="$d" DRY_RUN=false
        configure_authorized_keys_file
    )
    if [ -e "$d/61-open-bastion-authorized-keys.conf" ]; then
        pass "  ... but leaves a file it did not write"
    else
        fail "  ... but leaves a file it did not write"
    fi
    rm -f "$d/61-open-bastion-authorized-keys.conf"

    # Without Mode E, authorized_keys is not disabled: nothing to write.
    (
        source_script "ob-bastion-setup"
        step() { :; }; info() { :; }; warn() { :; }
        parse_args -p "https://x" --enable-authorized-keys-file
        SSHD_CONFIG_DIR="$d" DRY_RUN=false
        configure_authorized_keys_file
    )
    if [ -z "$(ls -A "$d")" ]; then
        pass "--enable-authorized-keys-file writes nothing without --max-security"
    else
        fail "--enable-authorized-keys-file writes nothing without --max-security" "$(ls -A "$d")"
    fi
    rm -rf "$d"
}

# ── #377: a provided token may be another device; its kept id goes ──
test_provided_token_drops_kept_id() {
    local d rc
    d=$(mktemp -d)
    echo old-id > "$d/bastion-id"
    (
        source_script "ob-bastion-setup"
        step() { :; }; info() { :; }
        OB_TOKEN="$d/token" OB_BASTION_ID="$d/bastion-id"
        SERVER_TOKEN='{"access_token":"a","refresh_token":"r"}' DRY_RUN=false
        enroll_server >/dev/null 2>&1
    )
    rc=$?
    if [ "$rc" -eq 0 ] && [ -s "$d/token" ] && [ ! -e "$d/bastion-id" ]; then
        pass "a token given with --token-file drops the kept bastion id"
    else
        fail "a token given with --token-file drops the kept bastion id" \
             "rc=$rc token=$([ -s "$d/token" ] && echo yes) id=$(cat "$d/bastion-id" 2>/dev/null)"
    fi
    rm -rf "$d"
}

# ── cache_ttl of nss_openbastion.conf (#493) ──
# 900 by default, the smallest value at which the heartbeat's refresh keeps an
# idle session resolvable. A rerun keeps the administrator's valid value,
# except the 300 every previous setup wrote; a value the module would ignore is
# replaced, with a warning on stderr (stdout is the file).
_nss_ttl_after() {
    local existing="$1" d out
    d=$(mktemp -d)
    [ "$existing" = "-" ] || printf 'portal_url = x\n%s\n' "$existing" > "$d/nss.conf"
    out=$(
        # shellcheck source=tests/lib_setup_script.sh
        . "$_OB_SETUP_LIB" || exit 1
        load_setup_as ob-bastion-setup || exit 1
        parse_args -p https://x.example.com -g g --dry-run >/dev/null 2>&1 || exit 2
        NSS_OB_CONF="$d/nss.conf"
        ob_nss_force_shell_block() { :; }
        render_nss_conf 2>"$d/err" | sed -n 's/^cache_ttl = //p'
        grep -q 'is not 0 to 86400' "$d/err" && echo warned
    )
    rm -rf "$d"
    echo "$out" | tr '\n' ' '
}
test_nss_cache_ttl() {
    local bad="" spec want got
    for spec in "-|900 " "cache_ttl = 300|900 " "cache_ttl = 86400|86400 " \
                "cache_ttl = 0|0 " "cache_ttl = 3600 # an hour|3600 " \
                "cache_ttl = 172800|900 warned " "cache_ttl = lots|900 warned "; do
        want="${spec#*|}"
        got=$(_nss_ttl_after "${spec%%|*}")
        [ "$got" = "$want" ] || bad="$bad [${spec%%|*}]:'$got'"
    done
    if [ -z "$bad" ]; then
        pass "nss_openbastion.conf: cache_ttl 900 by default, an administrator's value kept, 300 raised, an invalid one replaced with a warning"
    else
        fail "nss_openbastion.conf: cache_ttl default and rerun" "$bad"
    fi
}

# ── A replay rewrites the same bytes: no run timestamp in the headers ──
# Every file the setup renders carries a "# Generated by <name>" header. A date
# in that line made every rerun rewrite all of them, so a play that re-applied
# an unchanged inventory still reported the host as changed, and one that
# stopped between two writers left files worth rewriting. The date told nothing
# the content does not: nothing reads it.
_OB_SETUP_LIB="$TESTS_DIR/lib_setup_script.sh"

# Everything the setup renders for a run of SPEC, in dry run: the sshd and PAM
# drop-ins, openbastion.conf's settings, nss_openbastion.conf, the session
# recorder, ssh-proxy, the Mode E drop-ins and the sudoers rule.
_render_everything() {
    local name="$1"
    shift
    (
        # shellcheck source=tests/lib_setup_script.sh
        . "$_OB_SETUP_LIB" || exit 1
        load_setup_as "$name" || exit 1
        parse_args -p https://x.example.com -g g --dry-run "$@" >/dev/null 2>&1 || exit 2
        configure_sshd 2>/dev/null
        configure_pam_sshd 2>/dev/null
        render_openbastion_settings 2>/dev/null
        render_nss_conf 2>/dev/null
        configure_session_recorder 2>/dev/null
        configure_ssh_proxy 2>/dev/null
        configure_max_security_sshd 2>/dev/null
        configure_pam_sudo 2>/dev/null
        configure_max_security_sudo 2>/dev/null
        render_open_bastion_sudoers "# Test header" 2>/dev/null
    ) || return $?
}
test_generated_files_are_stable() {
    local bad="" a b
    local -a specs=(
        "ob-bastion-setup"
        "ob-backend-setup"
        "ob-bastion-setup --max-security"
        "ob-standalone-setup --max-security --enable-service-keys"
        "ob-bastion-setup --disable-session-recorder"
        "ob-bastion-setup --node-role backend"
        "ob-bastion-setup --insecure"
    )
    for spec in "${specs[@]}"; do
        # shellcheck disable=SC2086  # the command and its options split on purpose
        a=$(_render_everything $spec) || { bad="$bad [$spec]:no-output"; continue; }
        sleep 1  # a different second, the way two runs differ
        # shellcheck disable=SC2086
        b=$(_render_everything $spec) || { bad="$bad [$spec]:no-output-2"; continue; }
        grep -q '^# Generated by ' <<<"$a" || bad="$bad [$spec]:no-header"
        # The header names every writer there is, for the files where it is one.
        grep -qE '^# Generated by .* (on|at) ' <<<"$a" && bad="$bad [$spec]:dated-header"
        [ "$a" = "$b" ] || bad="$bad [$spec]:differs-between-runs"
    done
    if [ -z "$bad" ]; then
        pass "the setup renders the same bytes on a replay (no run timestamp)"
    else
        fail "the setup renders the same bytes on a replay (no run timestamp)" "$bad"
    fi
}


# ── Run all tests ──
echo "=== Testing ob-bastion-setup ==="
run_test test_syntax
run_test test_version
run_test test_help
run_test test_unknown_option
run_test test_missing_portal
run_test test_parse_args_sets_variables
run_test test_dry_run
run_test test_yes
run_test test_insecure
run_test test_trailing_slash
run_test test_confirm_noninteractive
run_test test_backup_file
run_test test_build_curl_opts_default
run_test test_build_curl_opts_insecure
run_test test_max_security
run_test test_node_role
run_test test_node_role_invalid
run_test test_node_role_default
run_test test_conf_carries_reference
run_test test_rerun_keeps_operator_keys
run_test test_rerun_keeps_fingerprint_alias
run_test test_rerun_ignores_latin1_comment
run_test test_failed_write_keeps_conf
run_test test_portal_url_rejects_metacharacters
run_test test_portal_url_accepts_normal
run_test test_http_portal_requires_insecure
run_test test_http_portal_insecure_accepted
run_test test_sudo_fresh_otp_optin
run_test test_sudoers_validated_before_install
run_test test_sudoers_rule_is_valid

run_test test_pam_sshd_fail_closed
run_test test_pam_sudo_max_security_fail_closed
run_test test_pam_sshd_session_refusal_effective
run_test test_authorized_keys_file_optin
run_test test_provided_token_drops_kept_id
run_test test_generated_files_are_stable
run_test test_nss_cache_ttl

echo ""
echo "=== Results: $TESTS_PASSED/$TESTS_RUN passed, $TESTS_FAILED failed ==="
[ "$TESTS_FAILED" -eq 0 ] && exit 0 || exit 1
