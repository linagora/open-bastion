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
#include "ob_response_test.h"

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

/*
 * Who takes and drops references to the tree. json-c has no public refcount
 * getter, json_object_put()'s return value does not tell a freed object (0.19
 * returns 0 for a freed "{}"), and a delete callback set on an object with
 * json_object_set_userdata() made 0.19's json_object_put() crash. So the
 * test binary defines json_object_get() and json_object_put() itself:
 * ob_client.c is linked into it and binds to these, which count the calls
 * made on the watched tree and forward every call to libjson-c's own, found
 * with dlsym(RTLD_NEXT).
 *
 * That needs a shared libjson-c. The definitions are weak, so a static one
 * links and wins; the probe in ownership_probe() then sees that the calls do
 * not come through here, or dlsym() finds nothing, and the ownership
 * assertions are skipped (reported as SKIP) while every other assertion of
 * the file still runs. Nothing aborts: with no libjson-c to forward to, the
 * wrappers leak instead of freeing.
 *
 * json_tokener_parse() must run outside the watched window, and so must
 * anything else that is not the parser under test: libjson-c's own calls
 * are counted too when they reach the wrappers, and a window left open could
 * match a new object allocated at a freed tree's address. parse_unwatched()
 * checks that the window is closed.
 */
extern __typeof__(json_object_get) json_object_get __attribute__((weak));
extern __typeof__(json_object_put) json_object_put __attribute__((weak));

static struct json_object *g_watched;
static int g_watched_gets, g_watched_puts;
static struct json_object *(*g_real_get)(struct json_object *);
static int (*g_real_put)(struct json_object *);
static bool g_resolved;
static bool g_counting;       /* the ownership assertions are live */
static int g_window_errors;   /* a parse ran inside the watched window */

static void resolve_json_c(void)
{
    if (g_resolved) return;
    g_resolved = true;
    *(void **)&g_real_get = dlsym(RTLD_NEXT, "json_object_get");
    *(void **)&g_real_put = dlsym(RTLD_NEXT, "json_object_put");
    /* Both or neither: a put that frees after a get that did not count
     * would free a tree still in use. */
    if (!g_real_get || !g_real_put) {
        g_real_get = NULL;
        g_real_put = NULL;
    }
}

struct json_object *json_object_get(struct json_object *obj)
{
    resolve_json_c();
    if (obj && obj == g_watched) g_watched_gets++;
    return g_real_get ? g_real_get(obj) : obj;
}

int json_object_put(struct json_object *obj)
{
    resolve_json_c();
    if (obj && obj == g_watched) g_watched_puts++;
    return g_real_put ? g_real_put(obj) : 0;
}

/* Whether the calls of this binary reach the wrappers above. */
static void ownership_probe(void)
{
    resolve_json_c();
    struct json_object *probe = json_tokener_parse("[]");
    g_watched = probe;
    g_watched_gets = g_watched_puts = 0;
    json_object_get(probe);
    json_object_put(probe);
    bool seen = g_watched_gets == 1 && g_watched_puts == 1;
    g_watched = NULL;
    json_object_put(probe);

    g_counting = probe && seen && g_real_get && g_real_put;
    if (!g_counting) {
        printf("  SKIP: tree ownership assertions: json_object_get/put cannot "
               "be interposed here (static or locally bound libjson-c)\n");
    }
}

/* json_tokener_parse(), with the watched window closed. */
static struct json_object *parse_unwatched(const char *body)
{
    if (g_watched) g_window_errors++;
    return json_tokener_parse(body);
}

/*
 * Watch the caller's tree. The extra reference, taken before the window
 * opens, keeps it alive even under a parser that drops the caller's, so the
 * check never reads freed memory.
 */
static void watch_tree(struct json_object *tree)
{
    if (g_watched) g_window_errors++;
    json_object_get(tree);
    g_watched = tree;
    g_watched_gets = g_watched_puts = 0;
}

/*
 * Close the window. True when the parser neither dropped the caller's
 * reference nor kept one of its own, or when that cannot be told (SKIP).
 */
static bool close_window(void)
{
    g_watched = NULL;
    return (g_watched_gets == 0 && g_watched_puts == 0) || !g_counting;
}

/* Drop every reference left on a watched tree, whatever the parser did. */
static void release_tree(struct json_object *tree)
{
    for (int refs = 2 + g_watched_gets - g_watched_puts; refs > 0; refs--) {
        json_object_put(tree);
    }
}

static bool caller_still_owns(struct json_object *tree)
{
    bool owned = close_window();
    release_tree(tree);
    return owned;
}

typedef int (*body_parser_t)(const char *, ob_response_t *, char *, size_t);
typedef int (*tree_parser_t)(const struct json_object *, ob_response_t *,
                             char *, size_t);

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

    struct json_object *tree = parse_unwatched(body);
    if (tree) watch_tree(tree);
    int rct = by_tree(tree, &rt, et, sizeof(et));
    bool owned = !tree || caller_still_owns(tree);
    /* The tree is gone: what rt holds must be copies (ASan or valgrind see a
     * read of freed memory in ob_test_same_response() otherwise). */

    bool ok = owned && g_window_errors == 0
        && rcb == expect_rc && rct == expect_rc
        && strcmp(eb, et) == 0
        && (!expect_err || strcmp(et, expect_err) == 0)
        && ob_test_same_response(&rb, &rt);
    if (!ok) {
        printf("\n    body %s: rc %d/%d, err '%s'/'%s', owned %d ",
               body, rcb, rct, eb, et, owned);
    }
    ob_response_free(&rb);
    ob_response_free(&rt);
    return ok;
}

static void test_verify_tree_matches_string(void)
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
        if (!tree_matches_body(ob_parse_verify_response, ob_parse_verify_tree,
                               cases[i].body, cases[i].rc, cases[i].err)) {
            FAIL("the tree parser differs from the body parser");
            return;
        }
    }
    PASS();
}

static void test_authorize_tree_matches_string(void)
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
        if (!tree_matches_body(ob_parse_authorize_response, ob_parse_authorize_tree,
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
static void test_authorize_tree_copies(void)
{
    TEST("authorize on a tree: the response outlives the tree");

    static const char body[] =
        "{\"authorized\":true,\"user\":\"dwho\",\"groups\":[\"ops\"],"
        "\"bastion_voucher\":\"secret-voucher\"}";
    struct json_object *tree = parse_unwatched(body);
    watch_tree(tree);
    ob_response_t r;
    char err[256] = {0};
    int rc = ob_parse_authorize_tree(tree, &r, err, sizeof(err));
    bool owned = close_window() && g_window_errors == 0;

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
    release_tree(tree);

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

static void test_parse_tree_null_response(void)
{
    TEST("tree parsers: a NULL response is refused, the tree kept");

    struct json_object *tree = parse_unwatched("{\"valid\":true,\"user\":\"dwho\"}");
    char err[256] = {0};
    watch_tree(tree);
    int v = ob_parse_verify_tree(tree, NULL, err, sizeof(err));
    bool v_err = strcmp(err, "Invalid parameters") == 0;
    err[0] = '\0';
    int a = ob_parse_authorize_tree(tree, NULL, err, sizeof(err));
    bool a_err = strcmp(err, "Invalid parameters") == 0;
    bool owned = caller_still_owns(tree) && g_window_errors == 0;
    if (v != -1 || a != -1 || !v_err || !a_err || !owned) {
        FAIL("a NULL response was not refused cleanly");
        return;
    }
    PASS();
}

/*
 * err may be NULL for a caller that only wants the return code: every
 * refusal path must then write nothing, whatever errlen says. A crash here is
 * the failure.
 */
static void test_parsers_accept_null_err(void)
{
    TEST("parsers: err = NULL on every refusal path");

    static const char *const verify_refused[] = {
        "not json",                                 /* NULL tree */
        "null",                                     /* NULL tree */
        "[]",                                       /* not an object */
        "{}",                                       /* missing 'valid' */
        "{\"valid\":\"yes\",\"user\":\"dwho\"}",    /* wrong type */
        "{\"valid\":true}",                         /* missing 'user' */
        "{\"valid\":true,\"user\":7}",              /* invalid user */
        "{\"valid\":true,\"user\":\"alice\\u0000x\"}",
    };
    static const char *const authorize_refused[] = {
        "not json",
        "null",
        "42",
        "{\"user\":\"dwho\"}",                      /* missing 'authorized' */
        "{\"authorized\":1,\"user\":\"dwho\"}",     /* wrong type */
        "{\"authorized\":true}",                    /* missing 'user' */
        "{\"authorized\":true,\"user\":[\"dwho\"]}",
        "{\"authorized\":true,\"user\":\"alice\\u0000x\"}",
    };
    ob_response_t r;
    const size_t big = 256;   /* would be written past if err were used */

    for (size_t i = 0; i < sizeof(verify_refused) / sizeof(*verify_refused); i++) {
        struct json_object *tree = parse_unwatched(verify_refused[i]);
        int t = ob_parse_verify_tree(tree, &r, NULL, big);
        ob_response_free(&r);
        json_object_put(tree);
        int s = ob_parse_verify_response(verify_refused[i], &r, NULL, big);
        ob_response_free(&r);
        if (t != -1 || s != -1) {
            printf("\n    verify %s: %d/%d ", verify_refused[i], t, s);
            FAIL("a verify refusal did not return -1");
            return;
        }
    }
    for (size_t i = 0; i < sizeof(authorize_refused) / sizeof(*authorize_refused); i++) {
        struct json_object *tree = parse_unwatched(authorize_refused[i]);
        int t = ob_parse_authorize_tree(tree, &r, NULL, big);
        ob_response_free(&r);
        json_object_put(tree);
        int s = ob_parse_authorize_response(authorize_refused[i], &r, NULL, big);
        ob_response_free(&r);
        if (t != -1 || s != -1) {
            printf("\n    authorize %s: %d/%d ", authorize_refused[i], t, s);
            FAIL("an authorize refusal did not return -1");
            return;
        }
    }

    /* NULL tree, NULL body, NULL response. */
    struct json_object *tree = parse_unwatched("{\"valid\":true,\"user\":\"dwho\"}");
    int nulls[] = {
        ob_parse_verify_tree(NULL, &r, NULL, big),
        ob_parse_authorize_tree(NULL, &r, NULL, big),
        ob_parse_verify_response(NULL, &r, NULL, big),
        ob_parse_authorize_response(NULL, &r, NULL, big),
        ob_parse_verify_tree(tree, NULL, NULL, big),
        ob_parse_authorize_tree(tree, NULL, NULL, big),
        ob_parse_verify_response("{}", NULL, NULL, big),
        ob_parse_authorize_response("{}", NULL, NULL, big),
    };
    for (size_t i = 0; i < sizeof(nulls) / sizeof(*nulls); i++) {
        if (nulls[i] != -1) {
            json_object_put(tree);
            FAIL("a NULL argument was not refused");
            return;
        }
    }

    /* And a granted answer still parses without an error buffer. */
    int ok = ob_parse_verify_tree(tree, &r, NULL, 0);
    bool granted = ok == 0 && r.active && r.user && strcmp(r.user, "dwho") == 0;
    ob_response_free(&r);
    json_object_put(tree);
    if (!granted) {
        FAIL("a valid answer failed with err = NULL");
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
    ownership_probe();
    test_verify_tree_matches_string();
    test_authorize_tree_matches_string();
    test_authorize_tree_copies();
    test_parse_tree_null_response();
    test_parsers_accept_null_err();

#ifdef ENABLE_DESKTOP_SSO  /* Desktop SSO features only: see CONTRIBUTING.md */
    /* Introspection tests (JWT client assertion) */
    test_introspect_token_null_params();
    test_introspect_token_no_server();
    test_introspect_token_oversized_token();
#endif /* ENABLE_DESKTOP_SSO */

    printf("\n%d/%d tests passed\n", tests_passed, tests_run);

    return (tests_passed == tests_run) ? 0 : 1;
}
