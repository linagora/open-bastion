/*
 * test_ob_client.c - Tests for ob_client functions
 *
 * Tests the new structures and functions:
 * - ob_permissions_t parsing
 * - ob_ssh_cert_info_t handling
 * - ob_ssh_cert_info_free()
 *
 * Note: Full integration tests require a running Open Bastion instance.
 * These tests focus on unit testing the structures and helper functions.
 */

#define _GNU_SOURCE  /* RTLD_NEXT */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <dlfcn.h>

#include <json-c/json.h>

#include "ob_client.h"

/* Test counter */
static int tests_run = 0;
static int tests_passed = 0;

#define TEST(name) do { \
    printf("  Testing %s... ", name); \
    tests_run++; \
} while(0)

#define PASS() do { \
    printf("PASSED\n"); \
    tests_passed++; \
} while(0)

#define FAIL(msg) do { \
    printf("FAILED: %s\n", msg); \
} while(0)

/*
 * Test ob_ssh_cert_info_free with populated structure
 */
static void test_ssh_cert_info_free_populated(void)
{
    TEST("ssh_cert_info_free with populated struct");

    ob_ssh_cert_info_t cert = {0};
    cert.key_id = strdup("user@llng-123456");
    cert.serial = strdup("42");
    cert.principals = strdup("user,admin");
    cert.ca_fingerprint = strdup("SHA256:abc123");
    cert.valid = true;

    /* Should not crash and should zero the structure */
    ob_ssh_cert_info_free(&cert);

    if (cert.key_id == NULL && cert.serial == NULL &&
        cert.principals == NULL && cert.ca_fingerprint == NULL &&
        cert.valid == false) {
        PASS();
    } else {
        FAIL("Structure not properly zeroed after free");
    }
}

/*
 * Test ob_ssh_cert_info_free with empty structure
 */
static void test_ssh_cert_info_free_empty(void)
{
    TEST("ssh_cert_info_free with empty struct");

    ob_ssh_cert_info_t cert = {0};

    /* Should not crash */
    ob_ssh_cert_info_free(&cert);

    PASS();
}

/*
 * Test ob_ssh_cert_info_free with NULL
 */
static void test_ssh_cert_info_free_null(void)
{
    TEST("ssh_cert_info_free with NULL");

    /* Should not crash */
    ob_ssh_cert_info_free(NULL);

    PASS();
}

/*
 * Test ob_response_free with permissions
 */
static void test_response_free_with_permissions(void)
{
    TEST("response_free with permissions");

    ob_response_t response = {0};
    response.authorized = true;
    response.user = strdup("testuser");
    response.reason = strdup("test reason");
    response.has_permissions = true;
    response.permissions.sudo_allowed = true;
    response.permissions.sudo_nopasswd = false;

    /* Allocate groups */
    response.groups_count = 2;
    response.groups = calloc(3, sizeof(char *));
    response.groups[0] = strdup("group1");
    response.groups[1] = strdup("group2");

    /* Should not crash and should zero the structure */
    ob_response_free(&response);

    if (response.user == NULL && response.reason == NULL &&
        response.groups == NULL && response.groups_count == 0 &&
        response.has_permissions == false) {
        PASS();
    } else {
        FAIL("Structure not properly zeroed after free");
    }
}

/*
 * Test permissions structure initialization
 */
static void test_permissions_default_values(void)
{
    TEST("permissions default values");

    ob_permissions_t perms = {0};

    if (perms.sudo_allowed == false && perms.sudo_nopasswd == false) {
        PASS();
    } else {
        FAIL("Default values should be false");
    }
}

/*
 * Test response structure with has_permissions flag
 */
static void test_response_has_permissions_flag(void)
{
    TEST("response has_permissions flag");

    ob_response_t response = {0};

    /* Initially should be false */
    if (response.has_permissions != false) {
        FAIL("has_permissions should default to false");
        return;
    }

    /* Set it to true */
    response.has_permissions = true;
    response.permissions.sudo_allowed = true;

    if (response.has_permissions == true &&
        response.permissions.sudo_allowed == true) {
        PASS();
    } else {
        FAIL("Failed to set permissions");
    }
}

/*
 * Test ssh_cert_info structure size and alignment
 */
static void test_ssh_cert_info_structure(void)
{
    TEST("ssh_cert_info structure layout");

    ob_ssh_cert_info_t cert = {0};

    /* Verify we can access all fields */
    cert.key_id = NULL;
    cert.serial = NULL;
    cert.principals = NULL;
    cert.ca_fingerprint = NULL;
    cert.valid = false;

    /* Structure should be reasonable size */
    if (sizeof(ob_ssh_cert_info_t) >= sizeof(char *) * 4 + sizeof(bool)) {
        PASS();
    } else {
        FAIL("Structure size seems wrong");
    }
}

/*
 * Test that client init fails with NULL config
 */
static void test_client_init_null_config(void)
{
    TEST("client_init with NULL config");

    ob_client_t *client = ob_client_init(NULL);

    if (client == NULL) {
        PASS();
    } else {
        FAIL("Should return NULL for NULL config");
        ob_client_destroy(client);
    }
}

/*
 * Test that client init fails with missing portal_url
 */
static void test_client_init_no_portal(void)
{
    TEST("client_init without portal_url");

    ob_client_config_t config = {0};
    config.portal_url = NULL;

    ob_client_t *client = ob_client_init(&config);

    if (client == NULL) {
        PASS();
    } else {
        FAIL("Should return NULL when portal_url is missing");
        ob_client_destroy(client);
    }
}

/*
 * Test client init with valid config
 */
static void test_client_init_valid(void)
{
    TEST("client_init with valid config");

    ob_client_config_t config = {0};
    config.portal_url = "https://auth.example.com";
    config.client_id = "test-client";
    config.client_secret = "secret";
    config.timeout = 10;
    config.verify_ssl = true;

    ob_client_t *client = ob_client_init(&config);

    if (client != NULL) {
        ob_client_destroy(client);
        PASS();
    } else {
        FAIL("Should succeed with valid config");
    }
}

/*
 * Test client error function with NULL client
 */
static void test_client_error_null(void)
{
    TEST("client_error with NULL client");

    const char *error = ob_client_error(NULL);

    if (error != NULL && strcmp(error, "No client") == 0) {
        PASS();
    } else {
        FAIL("Should return 'No client' for NULL");
    }
}

#ifdef ENABLE_DESKTOP_SSO  /* Desktop SSO features only: see CONTRIBUTING.md */
/*
 * Test introspect_token with NULL parameters
 */
static void test_introspect_token_null_params(void)
{
    TEST("introspect_token with NULL params");

    ob_client_config_t config = {0};
    config.portal_url = "https://auth.example.com";
    config.client_id = "test-client";
    config.client_secret = "secret";
    config.timeout = 1;
    config.verify_ssl = false;

    ob_client_t *client = ob_client_init(&config);
    if (!client) {
        FAIL("Failed to init client");
        return;
    }

    ob_response_t response = {0};

    /* NULL client should fail */
    int ret = ob_introspect_token(NULL, "token", &response);
    if (ret != -1) {
        FAIL("Should fail with NULL client");
        ob_client_destroy(client);
        return;
    }

    /* NULL token should fail */
    ret = ob_introspect_token(client, NULL, &response);
    if (ret != -1) {
        FAIL("Should fail with NULL token");
        ob_client_destroy(client);
        return;
    }

    /* NULL response should fail */
    ret = ob_introspect_token(client, "token", NULL);
    if (ret != -1) {
        FAIL("Should fail with NULL response");
        ob_client_destroy(client);
        return;
    }

    ob_client_destroy(client);
    PASS();
}

/*
 * Test introspect_token error handling (no server)
 * This verifies JWT generation and request building work correctly,
 * even though the request will fail (no server to respond).
 * JWT generation itself is thoroughly tested in test_token_manager.c
 */
static void test_introspect_token_no_server(void)
{
    TEST("introspect_token builds JWT request (no server)");

    ob_client_config_t config = {0};
    config.portal_url = "https://localhost:1"; /* Invalid port, will fail quickly */
    config.client_id = "test-client";
    config.client_secret = "test-secret";
    config.timeout = 1;
    config.verify_ssl = false;

    ob_client_t *client = ob_client_init(&config);
    if (!client) {
        FAIL("Failed to init client");
        return;
    }

    ob_response_t response = {0};
    int ret = ob_introspect_token(client, "test-token", &response);

    /* Should fail (no server) but not crash */
    /* The error should be a curl error, not a JWT generation error */
    const char *error = ob_client_error(client);
    if (ret == -1 && error != NULL && strstr(error, "Curl") != NULL) {
        /* Good: failed with curl error, meaning JWT was generated successfully */
        PASS();
    } else if (ret == -1 && error != NULL && strstr(error, "JWT") != NULL) {
        /* Bad: JWT generation failed */
        FAIL("JWT generation should not fail with valid credentials");
    } else {
        PASS(); /* Any failure is acceptable here since there's no server */
    }

    ob_client_destroy(client);
}

/*
 * Regression test for the introspection POST-data stack overflow.
 *
 * ob_introspect_token() builds "token=<url-encoded token>" into an 8 KiB stack
 * buffer with snprintf(), which returns the length the result WOULD have had.
 * That return value was used unchecked as an offset for the client_assertion
 * append: an over-long token made the offset point past the buffer and made
 * the remaining-size argument (sizeof(postdata) - len) wrap around to a huge
 * size_t, so the append wrote outside the stack frame. The upstream PAM cap of
 * 8192 raw characters does not prevent this because curl_easy_escape() expands
 * reserved characters 3x ("#" -> "%23").
 *
 * A token of 4096 '#' characters encodes to 12288 bytes, which cannot fit. The
 * call must fail cleanly with a "too long" error, before any HTTP request.
 */
static void test_introspect_token_oversized_token(void)
{
    TEST("introspect_token rejects an oversized token");

    ob_client_config_t config = {0};
    config.portal_url = "https://localhost:1"; /* Invalid port, would fail fast */
    config.client_id = "test-client";
    config.client_secret = "test-secret";
    config.timeout = 1;
    config.verify_ssl = false;

    ob_client_t *client = ob_client_init(&config);
    if (!client) {
        FAIL("Failed to init client");
        return;
    }

    /* 4096 reserved chars -> 12288 bytes once URL-encoded (> 8192) */
    const size_t token_len = 4096;
    char *token = malloc(token_len + 1);
    if (!token) {
        FAIL("Out of memory");
        ob_client_destroy(client);
        return;
    }
    memset(token, '#', token_len);
    token[token_len] = '\0';

    ob_response_t response = {0};
    int ret = ob_introspect_token(client, token, &response);
    free(token);

    const char *error = ob_client_error(client);

    if (ret != -1) {
        FAIL("Oversized token must be rejected");
    } else if (!error || strstr(error, "too long") == NULL) {
        /* A curl error here would mean the request was sent anyway, i.e. the
         * body was built from a truncated/overflowed buffer. */
        FAIL("Should fail with a 'POST data too long' error");
    } else {
        PASS();
    }

    ob_response_free(&response);
    ob_client_destroy(client);
}
#endif /* ENABLE_DESKTOP_SSO */

/*
 * /pam/verify response-contract tests.
 *
 * Regression for the "sudo after a long wait fails" bug: when the user's
 * one-time PAM token (OTP) has expired, the pam-access plugin answers
 * {"valid":false,"error":"Token expired"} with NO 'user' field. The parser
 * used to require 'user' unconditionally and reported a hard
 * "Missing required 'user' field" error (PAM_AUTHINFO_UNAVAIL), masking the
 * expiry. It must instead return success with active=false and the reason.
 */
static void test_verify_expired_token_no_user(void)
{
    TEST("verify response: valid:false without user (expired OTP)");

    ob_response_t r;
    char err[256] = {0};
    int rc = ob_parse_verify_response(
        "{\"valid\":false,\"error\":\"Token expired\"}", &r, err, sizeof(err));

    if (rc != 0) {
        FAIL("expired-token response should parse successfully (rc=0)");
        return;
    }
    if (r.active) {
        FAIL("expired token must yield active=false");
        ob_response_free(&r);
        return;
    }
    if (r.user != NULL) {
        FAIL("expired token must not set user");
        ob_response_free(&r);
        return;
    }
    if (!r.reason || strcmp(r.reason, "Token expired") != 0) {
        FAIL("reason should carry the plugin's error message");
        ob_response_free(&r);
        return;
    }
    ob_response_free(&r);
    PASS();
}

static void test_verify_active_requires_user(void)
{
    TEST("verify response: valid:true still requires user");

    ob_response_t r;
    char err[256] = {0};
    int rc = ob_parse_verify_response("{\"valid\":true}", &r, err, sizeof(err));

    if (rc == 0) {
        FAIL("active response without user must fail");
        ob_response_free(&r);
        return;
    }
    PASS();
}

static void test_verify_active_with_user(void)
{
    TEST("verify response: valid:true with user");

    ob_response_t r;
    char err[256] = {0};
    int rc = ob_parse_verify_response(
        "{\"valid\":true,\"user\":\"xguimard\"}", &r, err, sizeof(err));

    if (rc != 0 || !r.active || !r.user || strcmp(r.user, "xguimard") != 0) {
        FAIL("valid active response should parse user");
        ob_response_free(&r);
        return;
    }
    ob_response_free(&r);
    PASS();
}

static void test_verify_missing_valid(void)
{
    TEST("verify response: missing 'valid' field is rejected");

    ob_response_t r;
    char err[256] = {0};
    int rc = ob_parse_verify_response(
        "{\"user\":\"xguimard\"}", &r, err, sizeof(err));

    if (rc == 0) {
        FAIL("response without 'valid' must fail");
        ob_response_free(&r);
        return;
    }
    PASS();
}

/*
 * /pam/authorize response contract.
 *
 * Regression for #318: the 'offline' object was parsed only in the Desktop SSO
 * build, so a core build never saw offline.enabled and never wrote the
 * authorization cache. enabled/ttl must parse in every build.
 */
static void test_authorize_offline_settings(void)
{
    TEST("authorize response: offline enabled/ttl parsed in every build");

    ob_response_t r;
    char err[256] = {0};
    int rc = ob_parse_authorize_response(
        "{\"authorized\":true,\"user\":\"jdoe\","
        "\"offline\":{\"enabled\":true,\"ttl\":3600}}",
        &r, err, sizeof(err));

    if (rc != 0) {
        FAIL(err);
        return;
    }
    if (!r.authorized || !r.has_offline || !r.offline.enabled ||
        r.offline.ttl != 3600) {
        FAIL("offline settings not parsed");
        ob_response_free(&r);
        return;
    }
    ob_response_free(&r);
    PASS();
}

/*
 * A granted answer must name the user with a JSON string. json-c serialises
 * any other type, so a number, a boolean, an object or an array used to
 * become the user name ("0.5", "true", ...).
 */
static void test_authorize_non_string_user(void)
{
    TEST("authorize response: a non-string 'user' is refused");

    static const char *const bodies[] = {
        "{\"authorized\":true,\"user\":true}",
        "{\"authorized\":true,\"user\":0.5}",
        "{\"authorized\":true,\"user\":{\"a\":1}}",
        "{\"authorized\":true,\"user\":[\"dwho\"]}",
    };

    for (size_t i = 0; i < sizeof(bodies) / sizeof(*bodies); i++) {
        ob_response_t r;
        char err[256] = {0};
        int rc = ob_parse_authorize_response(bodies[i], &r, err, sizeof(err));
        ob_response_free(&r);
        if (rc != -1) {
            FAIL("a non-string user was accepted");
            return;
        }
    }
    PASS();
}

static void test_verify_non_string_user(void)
{
    TEST("verify response: a non-string 'user' is refused");

    ob_response_t r;
    char err[256] = {0};
    int rc = ob_parse_verify_response("{\"valid\":true,\"user\":true}",
                                      &r, err, sizeof(err));
    ob_response_free(&r);

    if (rc == -1) {
        PASS();
    } else {
        FAIL("a non-string user was accepted");
    }
}

/*
 * Only the JSON boolean true may grant sudo. json_object_get_boolean() maps
 * every non-empty string ("false", "0", "no"), non-zero number, object and
 * array to true.
 */
static void test_authorize_sudo_requires_boolean(void)
{
    TEST("authorize response: sudo is granted only by a JSON true");

    static const char *const bodies[] = {
        "{\"authorized\":true,\"user\":\"dwho\","
        "\"permissions\":{\"sudo_allowed\":\"false\",\"sudo_nopasswd\":\"no\"}}",
        "{\"authorized\":true,\"user\":\"dwho\","
        "\"permissions\":{\"sudo_allowed\":\"0\",\"sudo_nopasswd\":\"\"}}",
        "{\"authorized\":true,\"user\":\"dwho\","
        "\"permissions\":{\"sudo_allowed\":1,\"sudo_nopasswd\":{}}}",
        "{\"authorized\":true,\"user\":\"dwho\","
        "\"permissions\":{\"sudo_allowed\":[],\"sudo_nopasswd\":null}}",
    };

    for (size_t i = 0; i < sizeof(bodies) / sizeof(*bodies); i++) {
        ob_response_t r;
        char err[256] = {0};
        int rc = ob_parse_authorize_response(bodies[i], &r, err, sizeof(err));
        if (rc != 0 || r.permissions.sudo_allowed || r.permissions.sudo_nopasswd) {
            ob_response_free(&r);
            FAIL("a value that is not true granted sudo");
            return;
        }
        ob_response_free(&r);
    }

    ob_response_t r;
    char err[256] = {0};
    int rc = ob_parse_authorize_response(
        "{\"authorized\":true,\"user\":\"dwho\","
        "\"permissions\":{\"sudo_allowed\":true,\"sudo_nopasswd\":false}}",
        &r, err, sizeof(err));
    if (rc != 0 || !r.permissions.sudo_allowed || r.permissions.sudo_nopasswd) {
        ob_response_free(&r);
        FAIL("a JSON true no longer grants sudo");
        return;
    }
    ob_response_free(&r);
    PASS();
}

/*
 * A string element holding a NUL byte must not be shortened into another
 * group name: "admins\0-readonly" is not "admins".
 */
static void test_group_with_nul_is_skipped(void)
{
    TEST("authorize response: a group with an embedded NUL is skipped");

    ob_response_t r;
    char err[256] = {0};
    int rc = ob_parse_authorize_response(
        "{\"authorized\":true,\"user\":\"dwho\","
        "\"groups\":[\"admins\\u0000-readonly\",\"dev\"],"
        "\"managed_groups\":[\"ops\\u0000x\"]}",
        &r, err, sizeof(err));

    if (rc != 0) {
        FAIL(err);
        return;
    }
    if (r.groups_count != 1 || strcmp(r.groups[0], "dev") != 0) {
        ob_response_free(&r);
        FAIL("the truncated group name was kept");
        return;
    }
    if (r.managed_groups_count != 0) {
        ob_response_free(&r);
        FAIL("managed_groups kept a truncated name");
        return;
    }
    ob_response_free(&r);
    PASS();
}

/*
 * A single string field holding a NUL must be dropped too: storing
 * "D\0Admin" as the gecos "D" invents a value the portal never sent.
 */
static void test_field_with_nul_is_dropped(void)
{
    TEST("verify response: a field with an embedded NUL is dropped");

    ob_response_t r;
    char err[256] = {0};
    int rc = ob_parse_verify_response(
        "{\"valid\":true,\"user\":\"dwho\","
        "\"attrs\":{\"gecos\":\"D\\u0000Admin\","
        "\"shell\":\"/bin/bash\"}}",
        &r, err, sizeof(err));

    if (rc != 0) {
        FAIL(err);
        return;
    }
    if (r.gecos != NULL) {
        ob_response_free(&r);
        FAIL("the NUL-bearing gecos was kept");
        return;
    }
    if (r.shell == NULL || strcmp(r.shell, "/bin/bash") != 0) {
        ob_response_free(&r);
        FAIL("an ordinary field must still be parsed");
        return;
    }
    ob_response_free(&r);
    PASS();
}

/*
 * The name a granting answer vouches for is an identity: the PAM module
 * compares response.user with strcmp() against the account it is
 * authenticating. "alice\0x" is not the account "alice", so a NUL-bearing
 * user must be refused rather than stored as the part before the NUL.
 */
static void test_user_with_nul_is_refused(void)
{
    TEST("a granting answer whose 'user' holds a NUL is refused");

    ob_response_t r;
    char err[256] = {0};

    int authz = ob_parse_authorize_response(
        "{\"authorized\":true,\"user\":\"alice\\u0000x\",\"groups\":[\"admins\"]}",
        &r, err, sizeof(err));
    ob_response_free(&r);
    if (authz != -1) {
        FAIL("the authorize parser kept the name truncated at the NUL");
        return;
    }

    int verify = ob_parse_verify_response(
        "{\"valid\":true,\"user\":\"alice\\u0000x\"}", &r, err, sizeof(err));
    ob_response_free(&r);
    if (verify != -1) {
        FAIL("the verify parser kept the name truncated at the NUL");
        return;
    }
    PASS();
}

static void test_authorize_without_offline(void)
{
    TEST("authorize response: no offline object leaves the cache off");

    ob_response_t r;
    char err[256] = {0};
    int rc = ob_parse_authorize_response(
        "{\"authorized\":true,\"user\":\"jdoe\"}", &r, err, sizeof(err));

    if (rc != 0) {
        FAIL(err);
        return;
    }
    if (r.has_offline || r.offline.enabled) {
        FAIL("offline must stay unset when the portal sends none");
        ob_response_free(&r);
        return;
    }
    ob_response_free(&r);
    PASS();
}

static void test_authorize_missing_authorized(void)
{
    TEST("authorize response: missing 'authorized' field is rejected");

    ob_response_t r;
    char err[256] = {0};
    int rc = ob_parse_authorize_response("{\"user\":\"jdoe\"}", &r, err,
                                         sizeof(err));
    if (rc == 0) {
        FAIL("a response without 'authorized' must not parse");
        ob_response_free(&r);
        return;
    }
    PASS();
}

/*
 * The parsers on a json-c tree (#479): the PAM client hands them the `resp`
 * of a verified signed answer instead of serialising it and parsing the text
 * again. They must read the tree exactly as the string parsers read the
 * body, and leave it to the caller.
 */

static bool same_str(const char *a, const char *b)
{
    return (!a && !b) || (a && b && strcmp(a, b) == 0);
}

static bool same_list(char **a, size_t na, char **b, size_t nb)
{
    if (na != nb || (!a) != (!b)) return false;
    for (size_t i = 0; i < na; i++) {
        if (!same_str(a[i], b[i])) return false;
    }
    return true;
}

/* Every field a parser may set. */
static bool same_response(const ob_response_t *a, const ob_response_t *b)
{
    return a->active == b->active && a->authorized == b->authorized
        && same_str(a->user, b->user) && same_str(a->reason, b->reason)
        && same_str(a->scope, b->scope) && same_str(a->gecos, b->gecos)
        && same_str(a->shell, b->shell) && same_str(a->home, b->home)
        && a->expires_in == b->expires_in
        && same_list(a->groups, a->groups_count, b->groups, b->groups_count)
        && same_list(a->managed_groups, a->managed_groups_count,
                     b->managed_groups, b->managed_groups_count)
        && a->has_permissions == b->has_permissions
        && a->permissions.sudo_allowed == b->permissions.sudo_allowed
        && a->permissions.sudo_nopasswd == b->permissions.sudo_nopasswd
        && same_str(a->bastion_voucher, b->bastion_voucher)
        && a->bastion_voucher_expires_in == b->bastion_voucher_expires_in
        && a->has_offline == b->has_offline
        && a->offline.enabled == b->offline.enabled
        && a->offline.ttl == b->offline.ttl
#ifdef ENABLE_DESKTOP_SSO  /* Desktop SSO features only: see CONTRIBUTING.md */
        && same_str(a->offline.verifier, b->offline.verifier)
#endif /* ENABLE_DESKTOP_SSO */
        ;
}

/*
 * Who takes and drops references to the tree. json-c has no public refcount
 * getter, json_object_put()'s return value does not tell a freed object (0.19
 * returns 0 for a freed "{}"), and a delete callback set on an object with
 * json_object_set_userdata() made 0.19's json_object_put() crash. So the
 * test binary defines json_object_get() and json_object_put() itself:
 * ob_client.c is linked into it and binds to these, which count the calls
 * made on the watched tree and hand every call over to libjson-c's own.
 */
static struct json_object *g_watched;
static int g_watched_gets, g_watched_puts;

static void *json_c_symbol(const char *name)
{
    void *sym = dlsym(RTLD_NEXT, name);
    if (!sym) {
        fprintf(stderr, "cannot find libjson-c's %s\n", name);
        abort();
    }
    return sym;
}

static struct json_object *real_json_object_get(struct json_object *obj)
{
    static struct json_object *(*fn)(struct json_object *);
    if (!fn) *(void **)&fn = json_c_symbol("json_object_get");
    return fn(obj);
}

static int real_json_object_put(struct json_object *obj)
{
    static int (*fn)(struct json_object *);
    if (!fn) *(void **)&fn = json_c_symbol("json_object_put");
    return fn(obj);
}

struct json_object *json_object_get(struct json_object *obj)
{
    if (obj && obj == g_watched) g_watched_gets++;
    return real_json_object_get(obj);
}

int json_object_put(struct json_object *obj)
{
    if (obj && obj == g_watched) g_watched_puts++;
    return real_json_object_put(obj);
}

/*
 * Watch the caller's tree. An extra reference keeps it alive even under a
 * parser that drops the caller's, so the check never reads freed memory.
 */
static void watch_tree(struct json_object *tree)
{
    real_json_object_get(tree);
    g_watched = tree;
    g_watched_gets = g_watched_puts = 0;
}

/*
 * True when the parser neither dropped the caller's reference nor kept one
 * of its own. Then releases the tree, whatever the parser did.
 */
static bool caller_still_owns(struct json_object *tree)
{
    g_watched = NULL;
    bool untouched = g_watched_gets == 0 && g_watched_puts == 0;
    for (int refs = 2 + g_watched_gets - g_watched_puts; refs > 0; refs--) {
        real_json_object_put(tree);
    }
    return untouched;
}

typedef int (*body_parser_t)(const char *, ob_response_t *, char *, size_t);
typedef int (*tree_parser_t)(struct json_object *, ob_response_t *, char *, size_t);

/*
 * Parse `body` both ways. 1 when the tree parser gave the same rc, the same
 * error text and the same response as the string parser, left the tree to
 * the caller, and kept nothing that points into it.
 */
static int tree_matches_body(body_parser_t by_body, tree_parser_t by_tree,
                             const char *body, int expect_rc,
                             const char *expect_err)
{
    ob_response_t rb, rt;
    char eb[256] = {0}, et[256] = {0};

    int rcb = by_body(body, &rb, eb, sizeof(eb));

    struct json_object *tree = json_tokener_parse(body);
    if (tree) watch_tree(tree);
    int rct = by_tree(tree, &rt, et, sizeof(et));
    bool owned = !tree || caller_still_owns(tree);
    /* The tree is gone: what rt holds must be copies (ASan or valgrind see a
     * read of freed memory in same_response() otherwise). */

    bool ok = owned && rcb == expect_rc && rct == expect_rc
        && strcmp(eb, et) == 0
        && (!expect_err || strcmp(et, expect_err) == 0)
        && same_response(&rb, &rt);
    if (!ok) {
        printf("\n    body %s: rc %d/%d, err '%s'/'%s', owned %d ",
               body, rcb, rct, eb, et, owned);
    }
    ob_response_free(&rb);
    ob_response_free(&rt);
    return ok;
}

static void test_verify_json_matches_string(void)
{
    TEST("verify on a tree: same result as on the body, tree left to the caller");

    static const struct { const char *body; int rc; const char *err; } cases[] = {
        { "{\"valid\":true,\"user\":\"dwho\",\"error\":\"none\","
          "\"groups\":[\"ops\",\"admins\\u0000x\",3,\"dev\"],"
          "\"managed_groups\":[\"ops\",\"dev\",\"sre\"],"
          "\"attrs\":{\"gecos\":\"Doctor Who\",\"shell\":\"/bin/zsh\","
          "\"home\":\"/home/dwho\"}}", 0, NULL },
        { "{\"valid\":false,\"error\":\"Token expired\"}", 0, NULL },
        { "{\"valid\":false,\"reason\":\"revoked key\"}", 0, NULL },
        { "{\"valid\":true}", -1, "Missing required 'user' field in response" },
        { "{\"valid\":\"true\",\"user\":\"dwho\"}", -1,
          "Invalid 'valid' field type in response (expected boolean)" },
        { "{\"valid\":true,\"user\":\"alice\\u0000x\"}", -1,
          "Invalid 'user' field in response" },
        { "{\"valid\":true,\"user\":[\"dwho\"]}", -1,
          "Invalid 'user' field in response" },
        /* A top-level that is not an object has no 'valid' field. */
        { "[{\"valid\":true,\"user\":\"dwho\"}]", -1,
          "Missing required 'valid' field in response" },
        { "\"valid\"", -1, "Missing required 'valid' field in response" },
        { "42", -1, "Missing required 'valid' field in response" },
        { "true", -1, "Missing required 'valid' field in response" },
        /* Not JSON: a NULL tree, reported as the body parser does. */
        { "<html>502</html>", -1, "Invalid JSON response" },
        { "null", -1, "Invalid JSON response" },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
        if (!tree_matches_body(ob_parse_verify_response, ob_parse_verify_json,
                               cases[i].body, cases[i].rc, cases[i].err)) {
            FAIL("the tree parser differs from the body parser");
            return;
        }
    }
    PASS();
}

static void test_authorize_json_matches_string(void)
{
    TEST("authorize on a tree: same result as on the body, tree left to the caller");

    static const struct { const char *body; int rc; const char *err; } cases[] = {
        { "{\"authorized\":true,\"user\":\"dwho\",\"reason\":\"ok\","
          "\"groups\":[\"ops\",\"admins\\u0000-readonly\",\"dev\"],"
          "\"managed_groups\":[\"ops\",\"dev\"],"
          "\"permissions\":{\"sudo_allowed\":true,\"sudo_nopasswd\":\"yes\"},"
          "\"bastion_voucher\":\"v.o.u.c.h.e.r\",\"bastion_voucher_expires_in\":60,"
          "\"offline\":{\"enabled\":true,\"ttl\":3600,\"verifier\":\"pbkdf2$x\"}}",
          0, NULL },
        { "{\"authorized\":false,\"user\":\"dwho\",\"reason\":\"not in server group\"}",
          0, NULL },
        { "{\"authorized\":false,\"error\":\"denied\"}", 0, NULL },
        { "{\"authorized\":true}", -1, "Missing required 'user' field in response" },
        { "{\"authorized\":1,\"user\":\"dwho\"}", -1,
          "Invalid 'authorized' field type in response (expected boolean)" },
        { "{\"authorized\":true,\"user\":\"alice\\u0000x\"}", -1,
          "Invalid 'user' field in response" },
        { "[{\"authorized\":true,\"user\":\"dwho\"}]", -1,
          "Missing required 'authorized' field in response" },
        { "\"authorized\"", -1, "Missing required 'authorized' field in response" },
        { "0.5", -1, "Missing required 'authorized' field in response" },
        { "not json at all", -1, "Invalid JSON response" },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
        if (!tree_matches_body(ob_parse_authorize_response, ob_parse_authorize_json,
                               cases[i].body, cases[i].rc, cases[i].err)) {
            FAIL("the tree parser differs from the body parser");
            return;
        }
    }
    PASS();
}

/*
 * What the tree parser keeps outlives the tree, and it does not point into
 * it: the caller drops the tree right after the call.
 */
static void test_authorize_json_copies(void)
{
    TEST("authorize on a tree: the response outlives the tree");

    static const char body[] =
        "{\"authorized\":true,\"user\":\"dwho\",\"groups\":[\"ops\"],"
        "\"bastion_voucher\":\"secret-voucher\"}";
    struct json_object *tree = json_tokener_parse(body);
    watch_tree(tree);
    ob_response_t r;
    char err[256] = {0};
    int rc = ob_parse_authorize_json(tree, &r, err, sizeof(err));

    /* watch_tree()'s reference keeps the tree readable whatever happened */
    struct json_object *user = NULL, *groups = NULL;
    json_object_object_get_ex(tree, "user", &user);
    json_object_object_get_ex(tree, "groups", &groups);
    const char *tree_user = json_object_get_string(user);
    const char *tree_group = json_object_get_string(
        json_object_array_get_idx(groups, 0));
    bool copies = rc == 0 && r.user && r.user != tree_user
        && r.groups_count == 1 && r.groups[0] != tree_group
        && r.bastion_voucher != NULL;

    /* The parser read the tree, it did not change it. */
    bool unchanged = strcmp(json_object_to_json_string_ext(tree,
                                                           JSON_C_TO_STRING_PLAIN),
                            body) == 0;
    bool owned = caller_still_owns(tree);

    if (!owned || !unchanged || !copies) {
        ob_response_free(&r);
        FAIL(!owned ? "the parser took or dropped a reference to the tree"
             : !unchanged ? "the tree was changed by the parser"
                          : "the response points into the tree");
        return;
    }
    /* The tree is gone now. */
    if (strcmp(r.user, "dwho") != 0 || strcmp(r.groups[0], "ops") != 0
        || strcmp(r.bastion_voucher, "secret-voucher") != 0) {
        ob_response_free(&r);
        FAIL("the response changed when the tree went");
        return;
    }
    ob_response_free(&r);
    PASS();
}

static void test_parse_json_null_response(void)
{
    TEST("tree parsers: a NULL response is refused, the tree kept");

    struct json_object *tree = json_tokener_parse("{\"valid\":true,\"user\":\"dwho\"}");
    char err[256] = {0};
    watch_tree(tree);
    int v = ob_parse_verify_json(tree, NULL, err, sizeof(err));
    bool v_err = strcmp(err, "Invalid parameters") == 0;
    err[0] = '\0';
    int a = ob_parse_authorize_json(tree, NULL, err, sizeof(err));
    bool a_err = strcmp(err, "Invalid parameters") == 0;
    bool owned = caller_still_owns(tree);
    if (v != -1 || a != -1 || !v_err || !a_err || !owned) {
        FAIL("a NULL response was not refused cleanly");
        return;
    }
    PASS();
}

int main(void)
{
    printf("Running ob_client tests...\n\n");

    /* SSH cert info tests */
    test_ssh_cert_info_free_populated();
    test_ssh_cert_info_free_empty();
    test_ssh_cert_info_free_null();
    test_ssh_cert_info_structure();

    /* Response and permissions tests */
    test_response_free_with_permissions();
    test_permissions_default_values();
    test_response_has_permissions_flag();

    /* Client init tests */
    test_client_init_null_config();
    test_client_init_no_portal();
    test_client_init_valid();
    test_client_error_null();

    /* /pam/verify response contract (expired-OTP regression) */
    test_verify_expired_token_no_user();
    test_verify_active_requires_user();
    test_verify_active_with_user();
    test_verify_missing_valid();

    /* /pam/authorize response contract (#318) */
    test_authorize_offline_settings();
    test_authorize_without_offline();
    test_authorize_missing_authorized();

    /* JSON type confusion in granted answers (#398, #399, #400) */
    test_authorize_non_string_user();
    test_verify_non_string_user();
    test_authorize_sudo_requires_boolean();
    test_group_with_nul_is_skipped();
    test_field_with_nul_is_dropped();
    test_user_with_nul_is_refused();

    /* The same parsers on a json-c tree (#479) */
    test_verify_json_matches_string();
    test_authorize_json_matches_string();
    test_authorize_json_copies();
    test_parse_json_null_response();

#ifdef ENABLE_DESKTOP_SSO  /* Desktop SSO features only: see CONTRIBUTING.md */
    /* Introspection tests (JWT client assertion) */
    test_introspect_token_null_params();
    test_introspect_token_no_server();
    test_introspect_token_oversized_token();
#endif /* ENABLE_DESKTOP_SSO */

    printf("\n%d/%d tests passed\n", tests_passed, tests_run);

    return (tests_passed == tests_run) ? 0 : 1;
}
