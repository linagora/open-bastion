/*
 * ob_client.c - HTTP client for Open Bastion PAM module
 *
 * Copyright (C) 2025 Linagora
 * License: AGPL-3.0
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <syslog.h>
#include <pthread.h>
#include <curl/curl.h>
#include <json-c/json.h>
#include "ob_client.h"
#include "ob_jws.h"
#include "ob_sign.h"
#include "jwt_utils.h"
#include "str_utils.h"

/* Security: Maximum user groups to prevent DoS via memory exhaustion */
#define MAX_USER_GROUPS 256

/* Use shared JSON strdup utility */
#define safe_json_strdup str_json_strdup

/* Forward declaration for curl option setup (defined further below) */
static void setup_curl(ob_client_t *client);

/* Forward declaration for internal authorize function */
static int ob_authorize_user_internal(ob_client_t *client,
                                         const char *user,
                                         const char *host,
                                         const char *service,
                                         const ob_ssh_cert_info_t *ssh_cert,
                                         ob_response_t *response);

/* Thread-safe curl initialization */
static pthread_once_t curl_init_once = PTHREAD_ONCE_INIT;
static void curl_global_init_once(void)
{
    curl_global_init(CURL_GLOBAL_DEFAULT);
}

/* Client structure */
struct ob_client {
    CURL *curl;
    char *portal_url;
    char *client_id;
    char *client_secret;
    char *server_token;
    char *server_group;
    char error[256];
    long last_http_code;   /* HTTP status of the most recent /pam request */
    int timeout;
    bool verify_ssl;
    char *ca_cert;
    char *signing_secret;  /* Optional HMAC secret for request signing */
    /* Prepared HMAC (#482); NULL: one-shot HMAC() */
    ob_sign_ctx_t *sign_ctx;
    char *cert_pin;        /* Certificate pin for CURLOPT_PINNEDPUBLICKEY */
    ob_response_signing_t response_signing;
    char *sso_issuer;              /* expected `iss` of a signed answer */
    ob_jws_keyset_t *sso_keys;     /* NULL: the JWKS could not be loaded */
    char sso_keys_error[256];
};

/*
 * One /pam/ request and what its answer must be bound to (see ob_jws.h).
 * The same nonce serves the request signature and the signed answer.
 */
typedef struct {
    const char *path;          /* "/pam/verify" */
    const char *endpoint;      /* "verify", the `endpoint` claim */
    const char *body;          /* request body, as sent */
    bool ask_signed;           /* Accept and X-Nonce were sent */
    char nonce[OB_SIGN_NONCE_SIZE];
} pam_call_t;

/* Buffer for curl responses with exponential growth */
typedef struct {
    char *data;
    size_t size;
    size_t capacity;
} response_buffer_t;

/* Signed answers, defined with the /pam/ requests further below */
static int pam_call_headers(ob_client_t *client, pam_call_t *call,
                            struct curl_slist **headers);
static int pam_call_answer(ob_client_t *client, const pam_call_t *call,
                           response_buffer_t *buf, long *http_code,
                           struct json_object **json, bool *anonymous);
static int refuse_anonymous_grant(ob_client_t *client, const char *path);

#define INITIAL_BUFFER_SIZE 4096

/*
 * Security: Maximum response size to prevent DoS via memory exhaustion
 * 256 KB should be more than enough for any legitimate LLNG API response
 * (typical responses are under 10 KB)
 */
#define MAX_RESPONSE_SIZE (256 * 1024)

/* Curl write callback with exponential buffer growth */
static size_t write_callback(void *contents, size_t size, size_t nmemb, void *userp)
{
    response_buffer_t *buf = (response_buffer_t *)userp;

    /* Security: Check for integer overflow in size calculation */
    if (nmemb > 0 && size > SIZE_MAX / nmemb) {
        return 0;  /* Overflow - abort transfer */
    }
    size_t realsize = size * nmemb;

    /* Security: Check maximum response size limit (fixes #48) */
    if (buf->size + realsize > MAX_RESPONSE_SIZE) {
        /* Response too large - return 0 to abort transfer */
        return 0;
    }

    /* Check if we need to grow the buffer */
    size_t needed = buf->size + realsize + 1;
    if (needed > buf->capacity) {
        /* Grow by 1.5x or to needed size, whichever is larger */
        size_t new_capacity = buf->capacity + (buf->capacity >> 1);
        if (new_capacity < needed) {
            new_capacity = needed;
        }
        /* Cap capacity at max response size */
        if (new_capacity > MAX_RESPONSE_SIZE + 1) {
            new_capacity = MAX_RESPONSE_SIZE + 1;
        }
        char *ptr = realloc(buf->data, new_capacity);
        if (!ptr) {
            return 0;
        }
        buf->data = ptr;
        buf->capacity = new_capacity;
    }

    memcpy(&(buf->data[buf->size]), contents, realsize);
    buf->size += realsize;
    buf->data[buf->size] = '\0';

    return realsize;
}

/* Initialize response buffer */
static void init_buffer(response_buffer_t *buf)
{
    buf->data = malloc(INITIAL_BUFFER_SIZE);
    buf->size = 0;
    buf->capacity = INITIAL_BUFFER_SIZE;
    if (buf->data) {
        buf->data[0] = '\0';
    }
}

/* Free response buffer */
static void free_buffer(response_buffer_t *buf)
{
    free(buf->data);
    buf->data = NULL;
    buf->size = 0;
    buf->capacity = 0;
}

/* Helper to duplicate string or NULL */
static char *strdup_or_null(const char *s)
{
    return s ? strdup(s) : NULL;
}

/*
 * Add request signing headers if signing_secret is configured.
 * Adds X-Timestamp, X-Nonce, and X-Signature-256 headers.
 *
 * The nonce provides replay protection - server should reject
 * requests with previously seen nonces within a time window. It is covered
 * by the signature (see ob_sign_compute) so it cannot be swapped
 * for a fresh value on a replayed request. It is the caller's, because a
 * signed answer must echo the very nonce the request was signed with.
 *
 * A secret that is configured but yields no signature is a hard failure, not
 * a reason to fall back to an unsigned request: the portal reads a partially
 * signed request as malformed and refuses it in every mode, and an operator
 * who set the secret asked for the call to be signed.
 */
static int add_signing_headers(struct curl_slist **headers,
                               const ob_sign_ctx_t *sign_ctx,
                               const char *signing_secret,
                               const char *nonce,
                               const char *method,
                               const char *path,
                               const char *body)
{
    /*
     * Empty counts as absent, exactly as ob_sign_load_secret() treats it.
     * config_load() strdup's whatever follows the '=', so a degenerate
     * `request_signing_secret =` reaches here as "" rather than NULL. HMAC
     * with a zero-length key is well defined and worthless -- anyone can
     * compute it -- so signing with it would ship a request that merely looks
     * signed, and would disagree with the shell and daemon callers on the same
     * host, which send that config unsigned. Unsigned is the honest answer: a
     * portal in `required` refuses it visibly.
     */
    if (!signing_secret || !*signing_secret) {
        return 0;
    }

    long timestamp = (long)time(NULL);

    /* Generate signature over timestamp.nonce.method.path.body (#188) */
    char signature[OB_SIGN_SIGNATURE_SIZE];
    ob_sign_compute_ctx(sign_ctx, signing_secret, timestamp, nonce, method,
                        path, body, signature, sizeof(signature));

    if (!nonce || !*nonce || !*signature) {
        syslog(LOG_ERR, "open-bastion: cannot sign %s %s "
                        "(request_signing_secret is set but signing failed)",
               method, path);
        return -1;
    }

    char ts_header[64];
    snprintf(ts_header, sizeof(ts_header), "X-Timestamp: %ld", timestamp);

    char nonce_header[128];
    snprintf(nonce_header, sizeof(nonce_header), "X-Nonce: %s", nonce);

    char sig_header[128];
    snprintf(sig_header, sizeof(sig_header), "X-Signature-256: sha256=%s", signature);

    /*
     * Append all three or none. curl_slist_append returns NULL on allocation
     * failure and does NOT free the list it was given, so each step keeps the
     * caller's list intact and reachable; a half-applied header set would go
     * out as a partially signed request, which the portal refuses as
     * malformed in every mode -- including 'off'.
     */
    struct curl_slist *tmp = curl_slist_append(*headers, ts_header);
    if (!tmp) return -1;
    *headers = tmp;

    tmp = curl_slist_append(*headers, nonce_header);
    if (!tmp) return -1;
    *headers = tmp;

    tmp = curl_slist_append(*headers, sig_header);
    if (!tmp) return -1;
    *headers = tmp;

    return 0;
}

ob_client_t *ob_client_init(const ob_client_config_t *config)
{
    if (!config || !config->portal_url) {
        return NULL;
    }

    ob_client_t *client = calloc(1, sizeof(ob_client_t));
    if (!client) {
        return NULL;
    }

    /* Thread-safe curl initialization */
    pthread_once(&curl_init_once, curl_global_init_once);

    client->curl = curl_easy_init();
    if (!client->curl) {
        free(client);
        return NULL;
    }

    client->portal_url = strdup(config->portal_url);
    client->client_id = strdup_or_null(config->client_id);
    client->client_secret = strdup_or_null(config->client_secret);
    client->server_token = strdup_or_null(config->server_token);
    client->server_group = strdup_or_null(config->server_group);
    client->timeout = config->timeout > 0 ? config->timeout : 10;
    client->verify_ssl = config->verify_ssl;
    client->ca_cert = strdup_or_null(config->ca_cert);
    client->signing_secret = strdup_or_null(config->signing_secret);
    /*
     * Fetched once for the client's lifetime and freed in ob_client_destroy()
     * (#482). NULL is not a failure: signing then takes the one-shot path,
     * which produces the same signature.
     */
    if (client->signing_secret && *client->signing_secret) {
        client->sign_ctx = ob_sign_ctx_new();
    }

    /* Security: Validate certificate pin format before use (fixes #47) */
    if (config->cert_pin) {
        if (!str_cert_pin_valid(config->cert_pin)) {
            snprintf(client->error, sizeof(client->error),
                     "Invalid certificate pin format. Expected sha256//base64 or file path");
            ob_client_destroy(client);
            return NULL;
        }
        client->cert_pin = strdup(config->cert_pin);
    }

    client->response_signing = config->response_signing;
    if (client->response_signing != OB_RESPONSE_SIGNING_OFF) {
        if (config->sso_issuer && *config->sso_issuer) {
            client->sso_issuer = strdup(config->sso_issuer);
        } else {
            /* portal_url is used as "%s/pam/...", so it may end with '/' */
            size_t len = strlen(config->portal_url);
            while (len > 0 && config->portal_url[len - 1] == '/') len--;
            client->sso_issuer = strndup(config->portal_url, len);
        }
        if (!client->sso_issuer) {
            ob_client_destroy(client);
            return NULL;
        }

        /*
         * Not fatal here: a client that cannot be created fails every
         * request at once, offline cache included. Each request reports it
         * instead, and with `prefer` simply does not ask for signed answers.
         */
        client->sso_keys = ob_jws_keyset_load(config->sso_jwks_file,
                                              client->sso_keys_error,
                                              sizeof(client->sso_keys_error));
        if (!client->sso_keys) {
            if (client->response_signing == OB_RESPONSE_SIGNING_REQUIRED) {
                syslog(LOG_ERR, "open-bastion: response_signing = required but "
                       "no usable JWKS (%s): every portal answer will be refused",
                       client->sso_keys_error);
            } else {
                syslog(LOG_WARNING, "open-bastion: response_signing = prefer but "
                       "no usable JWKS (%s): asking for unsigned answers",
                       client->sso_keys_error);
            }
        }
    }

    return client;
}

/* Secure free: zero memory before freeing */
static void secure_free(char *ptr)
{
    if (ptr) {
        explicit_bzero(ptr, strlen(ptr));
        free(ptr);
    }
}

void ob_client_destroy(ob_client_t *client)
{
    if (!client) return;

    if (client->curl) {
        curl_easy_cleanup(client->curl);
    }
    free(client->portal_url);
    free(client->client_id);
    /* Securely erase secrets before freeing */
    secure_free(client->client_secret);
    secure_free(client->server_token);
    secure_free(client->signing_secret);
    ob_sign_ctx_free(client->sign_ctx);
    free(client->server_group);
    free(client->ca_cert);
    free(client->cert_pin);
    free(client->sso_issuer);
    ob_jws_keyset_free(client->sso_keys);
    explicit_bzero(client->error, sizeof(client->error));
    free(client);
}

long ob_client_last_http_code(ob_client_t *client)
{
    return client ? client->last_http_code : 0;
}

const char *ob_client_get_server_token(ob_client_t *client)
{
    return client ? client->server_token : NULL;
}

void ob_client_set_server_token(ob_client_t *client, const char *token)
{
    if (!client) return;
    secure_free(client->server_token);
    client->server_token = strdup_or_null(token);
}

/*
 * Refresh the server access token via /pam/heartbeat, mirroring the
 * ob-heartbeat timer. We deliberately do NOT use the OIDC /oauth2/token refresh
 * grant: for the bastion's synthetic device identity that grant fails (it
 * re-resolves the user in the UserDB) and would drop the per-device bastion_id,
 * breaking voucher binding. The portal authenticates the call by the
 * refresh_token in the body (no Bearer) and mints a fresh access token that
 * keeps the device id. Only the access token changes; the refresh_token is
 * untouched. Returns 0 and sets *new_access_token (caller frees) on success.
 */
int ob_client_refresh_via_heartbeat(ob_client_t *client,
                                    const char *refresh_token,
                                    const char *hostname,
                                    char **new_access_token,
                                    int *expires_in)
{
    if (!client || !refresh_token || !new_access_token) {
        if (client) snprintf(client->error, sizeof(client->error),
                             "Invalid parameters");
        return -1;
    }
    *new_access_token = NULL;
    if (expires_in) *expires_in = 0;

    setup_curl(client);

    char url[1024];
    snprintf(url, sizeof(url), "%s/pam/heartbeat", client->portal_url);

    struct json_object *req_json = json_object_new_object();
    json_object_object_add(req_json, "refresh_token",
                           json_object_new_string(refresh_token));
    if (hostname && *hostname) {
        json_object_object_add(req_json, "hostname",
                               json_object_new_string(hostname));
    }
    if (client->server_group) {
        json_object_object_add(req_json, "server_group",
                               json_object_new_string(client->server_group));
    }
    const char *req_body = json_object_to_json_string(req_json);

    /*
     * /pam/heartbeat authenticates via the refresh_token in the body, like the
     * shell ob-heartbeat -- no Authorization header. It is signed all the same
     * (#247): the portal checks the signature in _checkCaller, before it looks
     * at any caller identity, so `required` covers this endpoint exactly like
     * the five that do carry a Bearer token. There is one portal-wide
     * pamAccessRequestSigningSecret, so the secret here is the same
     * request_signing_secret as everywhere else -- the signature proves fleet
     * membership, it does not name a caller.
     *
     * Leaving it unsigned is what makes `required` undeployable: every host
     * renews its access token here, so flipping the switch breaks nothing
     * visible and takes the whole fleet down hours later, at once.
     */
    struct curl_slist *headers = NULL;
    headers = curl_slist_append(headers, "Content-Type: application/json");
    pam_call_t call = { .path = "/pam/heartbeat", .endpoint = "heartbeat",
                        .body = req_body };
    if (pam_call_headers(client, &call, &headers) != 0) {
        json_object_put(req_json);
        curl_slist_free_all(headers);
        return -1;
    }

    response_buffer_t buf;
    init_buffer(&buf);

    client->last_http_code = 0;
    curl_easy_setopt(client->curl, CURLOPT_URL, url);
    curl_easy_setopt(client->curl, CURLOPT_POSTFIELDS, req_body);
    curl_easy_setopt(client->curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(client->curl, CURLOPT_WRITEDATA, &buf);

    CURLcode res = curl_easy_perform(client->curl);

    curl_slist_free_all(headers);

    if (res != CURLE_OK) {
        snprintf(client->error, sizeof(client->error),
                 "Curl error: %s", curl_easy_strerror(res));
        json_object_put(req_json);
        free_buffer(&buf);
        return -1;
    }

    long http_code;
    curl_easy_getinfo(client->curl, CURLINFO_RESPONSE_CODE, &http_code);

    struct json_object *json;
    bool anonymous;
    int arc = pam_call_answer(client, &call, &buf, &http_code, &json, &anonymous);
    json_object_put(req_json);
    free_buffer(&buf);
    if (arc != 0) {
        return -1;
    }
    client->last_http_code = http_code;

    if (http_code != 200) {
        snprintf(client->error, sizeof(client->error),
                 "Heartbeat refresh failed: HTTP %ld", http_code);
        json_object_put(json);
        return -1;
    }

    if (!json) {
        snprintf(client->error, sizeof(client->error),
                 "Invalid JSON in heartbeat response");
        return -1;
    }

    struct json_object *val;
    if (!json_object_object_get_ex(json, "access_token", &val)
        || !json_object_is_type(val, json_type_string)) {
        snprintf(client->error, sizeof(client->error),
                 "Heartbeat response missing access_token");
        json_object_put(json);
        return -1;
    }
    if (anonymous) {
        json_object_put(json);
        return refuse_anonymous_grant(client, call.path);
    }
    /* Same rule as the userinfo fields: a token the portal sent with an
     * embedded NUL is a truncation of one, not the token it issued. */
    *new_access_token = safe_json_strdup(val);
    if (!*new_access_token) {
        snprintf(client->error, sizeof(client->error),
                 "Invalid access_token in heartbeat response");
        json_object_put(json);
        return -1;
    }

    if (expires_in && json_object_object_get_ex(json, "expires_in", &val)) {
        *expires_in = json_object_get_int(val);
    }

    json_object_put(json);
    return (*new_access_token) ? 0 : -1;
}

const char *ob_client_error(ob_client_t *client)
{
    return client ? client->error : "No client";
}

/* Setup curl common options */
static void setup_curl(ob_client_t *client)
{
    curl_easy_reset(client->curl);
    curl_easy_setopt(client->curl, CURLOPT_TIMEOUT, (long)client->timeout);
    curl_easy_setopt(client->curl, CURLOPT_WRITEFUNCTION, write_callback);
    /*
     * Security/robustness: never let libcurl arm SIGALRM + siglongjmp for the
     * name-resolution timeout. We are loaded into other people's processes
     * (sshd, sudo, and notably the multi-threaded LightDM greeter), where
     * hijacking a signal handler and longjmp-ing out of the resolver is
     * undefined behaviour. The NSS module already sets this; keep them aligned.
     */
    curl_easy_setopt(client->curl, CURLOPT_NOSIGNAL, 1L);

    if (!client->verify_ssl) {
        curl_easy_setopt(client->curl, CURLOPT_SSL_VERIFYPEER, 0L);
        curl_easy_setopt(client->curl, CURLOPT_SSL_VERIFYHOST, 0L);
        /* Log warning only once per process to avoid log spam */
        static int ssl_warning_logged = 0;
        if (!ssl_warning_logged) {
            ssl_warning_logged = 1;
            syslog(LOG_WARNING, "open-bastion: SSL verification disabled - "
                   "vulnerable to MITM attacks");
        }
    }

    if (client->ca_cert) {
        curl_easy_setopt(client->curl, CURLOPT_CAINFO, client->ca_cert);
    }

    curl_easy_setopt(client->curl, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_3);

    /* Certificate pinning if configured */
    if (client->cert_pin) {
        /*
         * CURLOPT_PINNEDPUBLICKEY accepts formats:
         * - sha256//base64hash (recommended)
         * - Path to DER or PEM file
         * Multiple pins can be separated by ';'
         */
        curl_easy_setopt(client->curl, CURLOPT_PINNEDPUBLICKEY, client->cert_pin);
    }

    /* Performance: Enable TCP keep-alive for connection reuse */
    curl_easy_setopt(client->curl, CURLOPT_TCP_KEEPALIVE, 1L);
    curl_easy_setopt(client->curl, CURLOPT_TCP_KEEPIDLE, 120L);
    curl_easy_setopt(client->curl, CURLOPT_TCP_KEEPINTVL, 60L);

    /* Performance: Accept compressed responses */
    curl_easy_setopt(client->curl, CURLOPT_ACCEPT_ENCODING, "gzip, deflate");
}

/*
 * Headers that depend on the security settings: the request signature, and
 * the request for a signed answer. Returns -1, with client->error set, when
 * the request must not be sent.
 */
static int pam_call_headers(ob_client_t *client, pam_call_t *call,
                            struct curl_slist **headers)
{
    bool hmac = client->signing_secret && *client->signing_secret;

    call->ask_signed = false;
    call->nonce[0] = '\0';

    if (client->response_signing != OB_RESPONSE_SIGNING_OFF) {
        if (client->sso_keys) {
            call->ask_signed = true;
        } else if (client->response_signing == OB_RESPONSE_SIGNING_REQUIRED) {
            snprintf(client->error, sizeof(client->error),
                     "response_signing = required but no usable JWKS (%.180s)",
                     client->sso_keys_error);
            return -1;
        }
    }

    if (call->ask_signed || hmac) {
        ob_sign_generate_nonce(call->nonce, sizeof(call->nonce));
    }

    if (add_signing_headers(headers, client->sign_ctx, client->signing_secret,
                            call->nonce, "POST", call->path,
                            call->body) != 0) {
        snprintf(client->error, sizeof(client->error),
                 "Failed to sign the %s request", call->path);
        return -1;
    }

    if (call->ask_signed) {
        if (!call->nonce[0]) {
            snprintf(client->error, sizeof(client->error),
                     "Cannot generate a nonce for the %s request", call->path);
            return -1;
        }
        struct curl_slist *tmp = curl_slist_append(*headers,
                                                   "Accept: " OB_JWS_MEDIA_TYPE);
        if (!tmp) return -1;
        *headers = tmp;
        /* add_signing_headers already sent it when the request is signed */
        if (!hmac) {
            char nonce_header[128];
            snprintf(nonce_header, sizeof(nonce_header), "X-Nonce: %s", call->nonce);
            tmp = curl_slist_append(*headers, nonce_header);
            if (!tmp) return -1;
            *headers = tmp;
        }
    }
    return 0;
}

/*
 * Open the portal's answer once curl_easy_perform() has succeeded: verify a
 * signed one, apply response_signing to a plain one.
 *
 * On success, *json is the answer as a parsed tree, a reference the caller
 * drops with json_object_put(), *http_code its status -- the signed one for a
 * signed answer -- and *anonymous tells that a signed answer carries no `aud`,
 * so it must grant nothing. A signed answer hands over the `resp` tree the
 * verifier already built, so it is never serialised and parsed again (#479).
 * A plain answer is parsed here, once. *json is NULL when it is not JSON:
 * that is not a refusal here, since the caller looks at the status first and
 * reports the invalid JSON only where it reads the answer.
 *
 * -1 is a refusal: the answer is missing or cannot be trusted. client->error
 * says why and last_http_code stays 0, so such an answer triggers no token
 * refresh and must not be confused with an unreachable portal.
 */
static int pam_call_answer(ob_client_t *client, const pam_call_t *call,
                           response_buffer_t *buf, long *http_code,
                           struct json_object **json, bool *anonymous)
{
    char *ctype = NULL;
    *json = NULL;
    *anonymous = false;
    curl_easy_getinfo(client->curl, CURLINFO_CONTENT_TYPE, &ctype);

    if (!ob_jws_is_media_type(ctype)) {
        if (client->response_signing == OB_RESPONSE_SIGNING_REQUIRED) {
            syslog(LOG_ERR, "open-bastion: unsigned answer to %s (HTTP %ld) "
                   "refused: response_signing = required", call->path, *http_code);
            snprintf(client->error, sizeof(client->error),
                     "Unsigned answer to %s refused (response_signing = required)",
                     call->path);
            return -1;
        }
        if (client->response_signing == OB_RESPONSE_SIGNING_PREFER) {
            syslog(LOG_WARNING, "open-bastion: unsigned answer to %s accepted "
                   "(response_signing = prefer%s)", call->path,
                   call->ask_signed ? "" : ", no usable JWKS");
        }
        *json = json_tokener_parse(buf->data ? buf->data : "");
        return 0;
    }

    if (!call->ask_signed) {
        snprintf(client->error, sizeof(client->error),
                 "Signed answer to %s that was not asked for", call->path);
        return -1;
    }

    size_t len = buf->data ? buf->size : 0;
    while (len > 0 && (buf->data[len - 1] == '\n' || buf->data[len - 1] == '\r'
                       || buf->data[len - 1] == ' ')) {
        len--;
    }

    ob_jws_expect_t expect = {
        .issuer = client->sso_issuer,
        .audience = client->client_id,
        .endpoint = call->endpoint,
        .nonce = call->nonce,
        .body = call->body,
        .body_len = call->body ? strlen(call->body) : 0,
        .now = time(NULL),
        .skew = OB_JWS_DEFAULT_SKEW,
    };
    ob_jws_answer_t answer;
    char why[200];
    if (ob_jws_verify_answer(client->sso_keys, buf->data ? buf->data : "", len,
                             &expect, &answer, why, sizeof(why)) != 0) {
        syslog(LOG_ERR, "open-bastion: signed answer to %s rejected: %s",
               call->path, why);
        snprintf(client->error, sizeof(client->error),
                 "Signed answer to %s rejected: %s", call->path, why);
        return -1;
    }
    if (answer.http_status != *http_code) {
        syslog(LOG_ERR, "open-bastion: signed answer to %s rejected: HTTP %ld "
               "but signed for %ld", call->path, *http_code, answer.http_status);
        snprintf(client->error, sizeof(client->error),
                 "Signed answer to %s rejected: HTTP status mismatch", call->path);
        ob_jws_answer_free(&answer);
        return -1;
    }

    /* The verifier guarantees that resp is an object. Take a reference of
     * our own: ob_jws_answer_free() drops the verifier's. */
    *json = json_object_get(answer.resp);
    *anonymous = !answer.has_aud;
    ob_jws_answer_free(&answer);
    return 0;
}

/*
 * A granting answer must name this client. Refused like an answer that does
 * not verify: last_http_code goes back to 0 so no token refresh is attempted,
 * and the caller treats the verdict as authoritative.
 */
static int refuse_anonymous_grant(ob_client_t *client, const char *path)
{
    client->last_http_code = 0;
    syslog(LOG_ERR, "open-bastion: signed answer to %s grants access but "
           "carries no aud: refused", path);
    snprintf(client->error, sizeof(client->error),
             "Signed answer to %s grants access without aud", path);
    return -1;
}

/*
 * True only when the portal itself could not be reached: resolution, connect
 * or transfer failed, or the HTTP/2, HTTP/3 or proxy layer could not carry
 * the request.
 *
 * The list is an allow-list because every other curl failure is either a
 * verdict on the answer or a local misconfiguration, and the offline cache
 * must not turn one into a grant. That covers a certificate chain or pin that
 * does not verify, a failed issuer check, an unreadable ca_cert, a client
 * certificate or cipher problem, a malformed or oversized answer, and any
 * code this client cannot interpret.
 *
 * CURLE_SSL_CONNECT_ERROR is the ambiguous case: curl reports a failed
 * handshake as this code, which here can also mean a local mismatch such as
 * the forced TLS 1.3 against a TLS 1.2-only portal. It cannot be told apart
 * from a cut connection, so it stays a cache-eligible outage. Only a local TLS
 * problem reported outside the handshake is guaranteed to be a refusal.
 */
static bool ob_curl_error_allows_offline_cache(CURLcode res)
{
    switch (res) {
    case CURLE_COULDNT_RESOLVE_PROXY:
    case CURLE_COULDNT_RESOLVE_HOST:
    case CURLE_COULDNT_CONNECT:
    case CURLE_PARTIAL_FILE:
    case CURLE_HTTP2:
    case CURLE_OPERATION_TIMEDOUT:
    case CURLE_SSL_CONNECT_ERROR:
    case CURLE_GOT_NOTHING:
    case CURLE_SEND_ERROR:
    case CURLE_RECV_ERROR:
    case CURLE_NO_CONNECTION_AVAILABLE:
    case CURLE_HTTP2_STREAM:
    case CURLE_HTTP3:
    case CURLE_QUIC_CONNECT_ERROR:
    case CURLE_PROXY:
        return true;
    default:
        return false;
    }
}

int ob_verify_token(ob_client_t *client,
                      const char *user_token,
                      const char *fingerprint,
                      ob_response_t *response)
{
    if (!client || !user_token || !response) {
        if (client) snprintf(client->error, sizeof(client->error), "Invalid parameters");
        return -1;
    }

    if (!client->server_token) {
        snprintf(client->error, sizeof(client->error),
                 "No server token configured. Server must be enrolled first.");
        return -1;
    }

    memset(response, 0, sizeof(*response));
    setup_curl(client);

    /* Build URL */
    char url[1024];
    snprintf(url, sizeof(url), "%s/pam/verify", client->portal_url);
    client->last_http_code = 0;

    /* Build JSON request body */
    struct json_object *req_json = json_object_new_object();
    json_object_object_add(req_json, "token", json_object_new_string(user_token));

    /*
     * Bind the token to a specific SSH key when the user authenticated
     * via a signed SSH certificate. LLNG will match this fingerprint
     * against the entries stored in the user's persistent session and
     * reject the verification if the key is unknown, revoked or expired.
     */
    if (fingerprint && *fingerprint) {
        json_object_object_add(req_json, "fingerprint",
                               json_object_new_string(fingerprint));
    }

    const char *req_body = json_object_to_json_string(req_json);

    /* Build headers with Bearer token (server authentication) */
    struct curl_slist *headers = NULL;
    char auth_header[4200];
    snprintf(auth_header, sizeof(auth_header), "Authorization: Bearer %s",
             client->server_token);
    headers = curl_slist_append(headers, auth_header);
    headers = curl_slist_append(headers, "Content-Type: application/json");

    pam_call_t call = { .path = "/pam/verify", .endpoint = "verify",
                        .body = req_body };
    if (pam_call_headers(client, &call, &headers) != 0) {
        json_object_put(req_json);
        curl_slist_free_all(headers);
        explicit_bzero(auth_header, sizeof(auth_header));
        return -1;
    }

    response_buffer_t buf;
    init_buffer(&buf);

    curl_easy_setopt(client->curl, CURLOPT_URL, url);
    curl_easy_setopt(client->curl, CURLOPT_POSTFIELDS, req_body);
    curl_easy_setopt(client->curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(client->curl, CURLOPT_WRITEDATA, &buf);

    CURLcode res = curl_easy_perform(client->curl);

    curl_slist_free_all(headers);
    explicit_bzero(auth_header, sizeof(auth_header));

    if (res != CURLE_OK) {
        snprintf(client->error, sizeof(client->error),
                 "Curl error: %s", curl_easy_strerror(res));
        json_object_put(req_json);
        free_buffer(&buf);
        return -1;
    }

    long http_code;
    curl_easy_getinfo(client->curl, CURLINFO_RESPONSE_CODE, &http_code);

    struct json_object *json;
    bool anonymous;
    int arc = pam_call_answer(client, &call, &buf, &http_code, &json, &anonymous);
    json_object_put(req_json);
    free_buffer(&buf);
    if (arc != 0) {
        return -1;
    }
    client->last_http_code = http_code;

    if (http_code == 401) {
        snprintf(client->error, sizeof(client->error),
                 "Server token invalid or expired. Re-enrollment required.");
        json_object_put(json);
        return -1;
    }

    if (http_code == 403) {
        snprintf(client->error, sizeof(client->error),
                 "Server not enrolled. Run enrollment first.");
        json_object_put(json);
        return -1;
    }

    if (http_code != 200) {
        snprintf(client->error, sizeof(client->error),
                 "HTTP error: %ld", http_code);
        json_object_put(json);
        return -1;
    }

    /* Read the answer (extracted for unit testing the response contract).
     * A NULL tree, a plain answer that is not JSON, is reported there. */
    int prc = ob_parse_verify_tree(json, response,
                                   client->error, sizeof(client->error));
    json_object_put(json);
    if (prc == 0 && anonymous && response->active) {
        ob_response_free(response);
        return refuse_anonymous_grant(client, call.path);
    }
    return prc;
}

int ob_parse_verify_response(const char *body, ob_response_t *response,
                             char *err, size_t errlen)
{
    if (!err) errlen = 0;  /* snprintf(NULL, 0, ...) writes nothing */
    if (!body || !response) {
        snprintf(err, errlen, "Invalid parameters");
        return -1;
    }

    struct json_object *json = json_tokener_parse(body);
    int rc = ob_parse_verify_tree(json, response, err, errlen);
    json_object_put(json);
    return rc;
}

/*
 * The tree stays the caller's: everything kept in *response is a copy, so
 * the caller may drop the tree as soon as this returns.
 */
int ob_parse_verify_tree(const struct json_object *json,
                         ob_response_t *response, char *err, size_t errlen)
{
    if (!err) errlen = 0;  /* snprintf(NULL, 0, ...) writes nothing */
    if (!response) {
        snprintf(err, errlen, "Invalid parameters");
        return -1;
    }
    memset(response, 0, sizeof(*response));

    if (!json) {
        snprintf(err, errlen, "Invalid JSON response");
        return -1;
    }

    struct json_object *val;

    /* Security: Validate required fields are present and have correct type */
    if (!json_object_object_get_ex(json, "valid", &val)) {
        snprintf(err, errlen, "Missing required 'valid' field in response");
        return -1;
    }
    if (!json_object_is_type(val, json_type_boolean)) {
        snprintf(err, errlen,
                 "Invalid 'valid' field type in response (expected boolean)");
        return -1;
    }
    response->active = json_object_get_boolean(val);

    /*
     * A negative verdict (valid:false) legitimately carries no 'user' field:
     * the pam-access plugin answers {"valid":false,"error":"..."} for an
     * expired/invalid/wrong-type token (and revoked-fingerprint rejections).
     * Treat that as a successful call with an inactive token — surface the
     * reason and let the caller report a clean auth failure. Requiring 'user'
     * here turned an expired OTP into a hard "Missing required 'user' field"
     * error (PAM_AUTHINFO_UNAVAIL), masking the real cause and skipping the
     * proper not-active handling (rate limiting, CrowdSec, clear logging).
     */
    if (!response->active) {
        if (json_object_object_get_ex(json, "error", &val) ||
            json_object_object_get_ex(json, "reason", &val)) {
            response->reason = safe_json_strdup(val);
        }
        return 0;
    }

    if (!json_object_object_get_ex(json, "user", &val)) {
        snprintf(err, errlen, "Missing required 'user' field in response");
        return -1;
    }
    /*
     * safe_json_strdup() is this module's rule for a single JSON string: NULL
     * for a non-string, and for one holding an embedded NUL -- json-c decodes
     * \u0000 and keeps the decoded length, so strdup() would store only the
     * part before it, a name the portal never vouched for. The PAM module
     * compares response.user with strcmp(), which would then accept the
     * shorter account name.
     */
    response->user = safe_json_strdup(val);
    if (!response->user) {
        snprintf(err, errlen, "Invalid 'user' field in response");
        return -1;
    }

    if (json_object_object_get_ex(json, "error", &val)) {
        response->reason = safe_json_strdup(val);
    }

    if (json_object_object_get_ex(json, "groups", &val)) {
        response->groups = str_json_parse_string_array(val, MAX_USER_GROUPS,
                                                        &response->groups_count);
    }

    /* Parse managed_groups - pool of groups LLNG manages for this server */
    if (json_object_object_get_ex(json, "managed_groups", &val)) {
        response->managed_groups = str_json_parse_string_array(val, MAX_USER_GROUPS,
                                                                &response->managed_groups_count);
    }

    /* User attributes for account creation (from attrs object) */
    struct json_object *attrs_obj;
    if (json_object_object_get_ex(json, "attrs", &attrs_obj)) {
        if (json_object_is_type(attrs_obj, json_type_object)) {
            if (json_object_object_get_ex(attrs_obj, "gecos", &val)) {
                response->gecos = safe_json_strdup(val);
            }
            if (json_object_object_get_ex(attrs_obj, "shell", &val)) {
                response->shell = safe_json_strdup(val);
            }
            if (json_object_object_get_ex(attrs_obj, "home", &val)) {
                response->home = safe_json_strdup(val);
            }
        }
    }

    return 0;
}

#ifdef ENABLE_DESKTOP_SSO  /* Desktop SSO features only: see CONTRIBUTING.md */
int ob_introspect_token(ob_client_t *client,
                          const char *token,
                          ob_response_t *response)
{
    if (!client || !token || !response) {
        if (client) snprintf(client->error, sizeof(client->error), "Invalid parameters");
        return -1;
    }

    memset(response, 0, sizeof(*response));
    setup_curl(client);

    /* Build URL */
    char url[1024];
    snprintf(url, sizeof(url), "%s/oauth2/introspect", client->portal_url);

    /* Build POST data with JWT client assertion (RFC 7523) */
    char *escaped_token = curl_easy_escape(client->curl, token, 0);
    if (!escaped_token) {
        snprintf(client->error, sizeof(client->error),
                 "Failed to URL-encode token for introspection");
        return -1;
    }

    char postdata[8192];
    int len = snprintf(postdata, sizeof(postdata), "token=%s", escaped_token);
    curl_free(escaped_token);

    /*
     * snprintf() returns the length the result WOULD have had, not the number
     * of bytes written. A token whose URL-encoded form does not fit therefore
     * yields len >= sizeof(postdata): using it as an offset would point past
     * the end of the buffer and make "sizeof(postdata) - len" wrap around to a
     * huge size_t, so the append below would write outside the stack frame.
     * Reject the request before that can happen.
     */
    if (len < 0 || (size_t)len >= sizeof(postdata)) {
        explicit_bzero(postdata, sizeof(postdata));
        snprintf(client->error, sizeof(client->error),
                 "POST data too long for introspection");
        return -1;
    }

    /* Add JWT client assertion for authentication */
    struct curl_slist *headers = NULL;
    if (client->client_id && client->client_secret) {
        char *client_jwt = generate_client_jwt(client->client_id,
                                                client->client_secret,
                                                url);
        if (!client_jwt) {
            explicit_bzero(postdata, sizeof(postdata));
            snprintf(client->error, sizeof(client->error),
                     "Failed to generate JWT for introspection");
            return -1;
        }

        char *encoded_jwt = curl_easy_escape(client->curl, client_jwt, 0);
        /* Security: wipe JWT before freeing */
        explicit_bzero(client_jwt, strlen(client_jwt));
        free(client_jwt);

        if (!encoded_jwt) {
            explicit_bzero(postdata, sizeof(postdata));
            snprintf(client->error, sizeof(client->error),
                     "Failed to URL-encode JWT for introspection");
            return -1;
        }

        /* len is bounded by the check above, so this offset stays in range */
        int written = snprintf(postdata + len, sizeof(postdata) - len,
            "&client_id=%s"
            "&client_assertion_type=urn%%3Aietf%%3Aparams%%3Aoauth%%3A"
            "client-assertion-type%%3Ajwt-bearer"
            "&client_assertion=%s", client->client_id, encoded_jwt);
        curl_free(encoded_jwt);

        /* Check for truncation (snprintf() itself stayed inside the buffer) */
        if (written < 0 || (size_t)written >= sizeof(postdata) - len) {
            explicit_bzero(postdata, sizeof(postdata));
            snprintf(client->error, sizeof(client->error),
                     "POST data too long for introspection");
            return -1;
        }
        len += written;
    }
    headers = curl_slist_append(headers, "Content-Type: application/x-www-form-urlencoded");

    response_buffer_t buf;
    init_buffer(&buf);

    curl_easy_setopt(client->curl, CURLOPT_URL, url);
    curl_easy_setopt(client->curl, CURLOPT_POSTFIELDS, postdata);
    curl_easy_setopt(client->curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(client->curl, CURLOPT_WRITEDATA, &buf);

    CURLcode res = curl_easy_perform(client->curl);
    curl_slist_free_all(headers);

    /* Security: wipe postdata containing JWT client assertion */
    explicit_bzero(postdata, sizeof(postdata));

    if (res != CURLE_OK) {
        snprintf(client->error, sizeof(client->error),
                 "Curl error: %s", curl_easy_strerror(res));
        free_buffer(&buf);
        return -1;
    }

    long http_code;
    curl_easy_getinfo(client->curl, CURLINFO_RESPONSE_CODE, &http_code);
    client->last_http_code = http_code;

    if (http_code != 200) {
        snprintf(client->error, sizeof(client->error),
                 "HTTP error: %ld", http_code);
        free_buffer(&buf);
        return -1;
    }

    /* Parse JSON response */
    struct json_object *json = json_tokener_parse(buf.data);
    free_buffer(&buf);

    if (!json) {
        snprintf(client->error, sizeof(client->error), "Invalid JSON response");
        return -1;
    }

    struct json_object *val;

    if (json_object_object_get_ex(json, "active", &val)) {
        response->active = json_object_is_type(val, json_type_boolean) &&
                           json_object_get_boolean(val);
    }

    if (json_object_object_get_ex(json, "sub", &val)) {
        response->user = safe_json_strdup(val);
    }

    if (json_object_object_get_ex(json, "scope", &val)) {
        response->scope = safe_json_strdup(val);
    }

    if (json_object_object_get_ex(json, "exp", &val)) {
        /* Calculate expires_in from exp timestamp */
        time_t exp = (time_t)json_object_get_int64(val);
        time_t now = time(NULL);
        response->expires_in = (int)(exp - now);
        if (response->expires_in < 0) response->expires_in = 0;
    }

    json_object_put(json);
    return 0;
}
#endif /* ENABLE_DESKTOP_SSO */

int ob_authorize_user(ob_client_t *client,
                        const char *user,
                        const char *host,
                        const char *service,
                        ob_response_t *response)
{
    /* Delegate to internal function without SSH certificate info */
    return ob_authorize_user_internal(client, user, host, service, NULL, response);
}

/*
 * Internal helper for authorize with optional SSH cert info
 */
static int ob_authorize_user_internal(ob_client_t *client,
                                         const char *user,
                                         const char *host,
                                         const char *service,
                                         const ob_ssh_cert_info_t *ssh_cert,
                                         ob_response_t *response)
{
    if (!client || !user || !response) {
        if (client) snprintf(client->error, sizeof(client->error), "Invalid parameters");
        return -1;
    }

    if (!client->server_token) {
        snprintf(client->error, sizeof(client->error),
                 "No server token configured. Server must be enrolled first.");
        return -1;
    }

    memset(response, 0, sizeof(*response));
    setup_curl(client);

    /* Build URL */
    char url[1024];
    snprintf(url, sizeof(url), "%s/pam/authorize", client->portal_url);
    client->last_http_code = 0;

    /* Build JSON request body */
    struct json_object *req_json = json_object_new_object();
    json_object_object_add(req_json, "user", json_object_new_string(user));
    if (host) {
        json_object_object_add(req_json, "host", json_object_new_string(host));
    }
    if (service) {
        json_object_object_add(req_json, "service", json_object_new_string(service));
    }
    if (client->server_group) {
        json_object_object_add(req_json, "server_group",
                               json_object_new_string(client->server_group));
    }

    /* Add SSH certificate info if provided */
    if (ssh_cert && ssh_cert->valid) {
        struct json_object *cert_json = json_object_new_object();
        if (ssh_cert->key_id) {
            json_object_object_add(cert_json, "key_id",
                                   json_object_new_string(ssh_cert->key_id));
        }
        if (ssh_cert->serial) {
            json_object_object_add(cert_json, "serial",
                                   json_object_new_string(ssh_cert->serial));
        }
        if (ssh_cert->principals) {
            json_object_object_add(cert_json, "principals",
                                   json_object_new_string(ssh_cert->principals));
        }
        if (ssh_cert->ca_fingerprint) {
            json_object_object_add(cert_json, "ca_fingerprint",
                                   json_object_new_string(ssh_cert->ca_fingerprint));
        }
        json_object_object_add(req_json, "ssh_cert", cert_json);
    }

    /*
     * Optional top-level SSH fingerprint binding: LLNG cross-checks the
     * fingerprint against the user's persistent session and rejects
     * /pam/authorize if the cert is unknown, revoked or expired.
     */
    if (ssh_cert && ssh_cert->key_fingerprint && *ssh_cert->key_fingerprint) {
        json_object_object_add(req_json, "fingerprint",
                               json_object_new_string(ssh_cert->key_fingerprint));
    }

    const char *req_body = json_object_to_json_string(req_json);

    /* Build headers with Bearer token */
    struct curl_slist *headers = NULL;
    char auth_header[4200];
    snprintf(auth_header, sizeof(auth_header), "Authorization: Bearer %s",
             client->server_token);
    headers = curl_slist_append(headers, auth_header);
    headers = curl_slist_append(headers, "Content-Type: application/json");

    pam_call_t call = { .path = "/pam/authorize", .endpoint = "authorize",
                        .body = req_body };
    if (pam_call_headers(client, &call, &headers) != 0) {
        json_object_put(req_json);
        curl_slist_free_all(headers);
        explicit_bzero(auth_header, sizeof(auth_header));
        return -1;
    }

    response_buffer_t buf;
    init_buffer(&buf);

    curl_easy_setopt(client->curl, CURLOPT_URL, url);
    curl_easy_setopt(client->curl, CURLOPT_POSTFIELDS, req_body);
    curl_easy_setopt(client->curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(client->curl, CURLOPT_WRITEDATA, &buf);

    CURLcode res = curl_easy_perform(client->curl);

    curl_slist_free_all(headers);
    explicit_bzero(auth_header, sizeof(auth_header));

    if (res != CURLE_OK) {
        snprintf(client->error, sizeof(client->error),
                 "Curl error: %s", curl_easy_strerror(res));
        json_object_put(req_json);
        free_buffer(&buf);
        return ob_curl_error_allows_offline_cache(res) ? OB_ERR_UNREACHABLE
                                                       : OB_ERR_REFUSED;
    }

    long http_code;
    curl_easy_getinfo(client->curl, CURLINFO_RESPONSE_CODE, &http_code);

    struct json_object *json;
    bool anonymous;
    int arc = pam_call_answer(client, &call, &buf, &http_code, &json, &anonymous);
    json_object_put(req_json);
    free_buffer(&buf);
    if (arc != 0) {
        return OB_ERR_REFUSED;
    }
    client->last_http_code = http_code;

    if (http_code == 401) {
        snprintf(client->error, sizeof(client->error),
                 "Server token invalid or expired. Re-enrollment required.");
        json_object_put(json);
        return OB_ERR_REFUSED;
    }

    if (http_code == 403) {
        snprintf(client->error, sizeof(client->error),
                 "Server not enrolled. Run enrollment first.");
        json_object_put(json);
        return OB_ERR_REFUSED;
    }

    /*
     * A gateway that cannot reach the portal is an outage, not a verdict on
     * this user: only these statuses may fall back to the offline cache.
     */
    if (http_code == 502 || http_code == 503 || http_code == 504) {
        snprintf(client->error, sizeof(client->error),
                 "Portal unreachable through an intermediary: HTTP %ld", http_code);
        json_object_put(json);
        return OB_ERR_UNREACHABLE;
    }

    if (http_code != 200) {
        snprintf(client->error, sizeof(client->error),
                 "HTTP error: %ld", http_code);
        json_object_put(json);
        return OB_ERR_REFUSED;
    }

    /* As for /pam/verify: a NULL tree is reported as invalid JSON there. */
    int prc = ob_parse_authorize_tree(json, response,
                                      client->error, sizeof(client->error));
    json_object_put(json);
    if (prc == 0 && anonymous && response->authorized) {
        ob_response_free(response);
        return refuse_anonymous_grant(client, call.path);
    }
    return prc;
}

int ob_parse_authorize_response(const char *body, ob_response_t *response,
                                char *err, size_t errlen)
{
    if (!err) errlen = 0;  /* snprintf(NULL, 0, ...) writes nothing */
    if (!body || !response) {
        snprintf(err, errlen, "Invalid parameters");
        return -1;
    }

    struct json_object *json = json_tokener_parse(body);
    int rc = ob_parse_authorize_tree(json, response, err, errlen);
    json_object_put(json);
    return rc;
}

/* As ob_parse_verify_tree(), the tree stays the caller's. */
int ob_parse_authorize_tree(const struct json_object *json,
                            ob_response_t *response, char *err, size_t errlen)
{
    if (!err) errlen = 0;  /* snprintf(NULL, 0, ...) writes nothing */
    if (!response) {
        snprintf(err, errlen, "Invalid parameters");
        return -1;
    }
    memset(response, 0, sizeof(*response));

    if (!json) {
        snprintf(err, errlen, "Invalid JSON response");
        return -1;
    }

    struct json_object *val;

    /* Security: Validate required fields are present and have correct type */
    if (!json_object_object_get_ex(json, "authorized", &val)) {
        snprintf(err, errlen,
                 "Missing required 'authorized' field in response");
        return -1;
    }
    if (!json_object_is_type(val, json_type_boolean)) {
        snprintf(err, errlen,
                 "Invalid 'authorized' field type in response (expected boolean)");
        return -1;
    }
    response->authorized = json_object_get_boolean(val);

    /*
     * A negative verdict (authorized:false) is a valid answer, not a server
     * error. Mirror the /pam/verify handling fixed in #177: surface the reason
     * and return success so the caller reports a clean AUTHZ_DENIED /
     * PAM_PERM_DENIED instead of SERVER_ERROR / PAM_AUTHINFO_UNAVAIL (which
     * would also wrongly trigger the offline-cache fallback path).
     * The pam-access plugin does always send 'user' on a denial today, so this
     * only hardens the contract; it stays fail-closed either way.
     */
    if (!response->authorized) {
        if (json_object_object_get_ex(json, "user", &val)) {
            response->user = safe_json_strdup(val);
        }
        if (json_object_object_get_ex(json, "reason", &val) ||
            json_object_object_get_ex(json, "error", &val)) {
            response->reason = safe_json_strdup(val);
        }
        return 0;
    }

    if (!json_object_object_get_ex(json, "user", &val)) {
        snprintf(err, errlen,
                 "Missing required 'user' field in response");
        return -1;
    }
    /* Same rule as the verify parser: a 'user' the portal sent with an
     * embedded NUL is not a name, it is a truncation of one. */
    response->user = safe_json_strdup(val);
    if (!response->user) {
        snprintf(err, errlen,
                 "Invalid 'user' field in response");
        return -1;
    }

    if (json_object_object_get_ex(json, "reason", &val)) {
        response->reason = safe_json_strdup(val);
    }

    if (json_object_object_get_ex(json, "groups", &val)) {
        response->groups = str_json_parse_string_array(val, MAX_USER_GROUPS,
                                                        &response->groups_count);
    }

    /* Parse managed_groups - pool of groups LLNG manages for this server */
    if (json_object_object_get_ex(json, "managed_groups", &val)) {
        response->managed_groups = str_json_parse_string_array(val, MAX_USER_GROUPS,
                                                                &response->managed_groups_count);
    }

    /* Parse permissions object */
    struct json_object *perms_obj;
    if (json_object_object_get_ex(json, "permissions", &perms_obj)) {
        if (json_object_is_type(perms_obj, json_type_object)) {
            response->has_permissions = true;
            if (json_object_object_get_ex(perms_obj, "sudo_allowed", &val)) {
                response->permissions.sudo_allowed =
                    json_object_is_type(val, json_type_boolean) &&
                    json_object_get_boolean(val);
            }
            if (json_object_object_get_ex(perms_obj, "sudo_nopasswd", &val)) {
                response->permissions.sudo_nopasswd =
                    json_object_is_type(val, json_type_boolean) &&
                    json_object_get_boolean(val);
            }
        }
    }

    /* Parse bastion vouching fields (present only when the caller is a bastion).
     * The voucher proves THIS user connected to THIS bastion; the bastion later
     * presents it to /pam/bastion-cert. */
    if (json_object_object_get_ex(json, "bastion_voucher", &val)) {
        response->bastion_voucher = safe_json_strdup(val);
    }
    if (json_object_object_get_ex(json, "bastion_voucher_expires_in", &val)) {
        response->bastion_voucher_expires_in = json_object_get_int(val);
    }

    /*
     * Parse offline settings object. enabled/ttl drive the authorization
     * cache, which every build writes; only the credential verifier is
     * Desktop SSO.
     */
    struct json_object *offline_obj;
    if (json_object_object_get_ex(json, "offline", &offline_obj)) {
        if (json_object_is_type(offline_obj, json_type_object)) {
            response->has_offline = true;
            if (json_object_object_get_ex(offline_obj, "enabled", &val)) {
                response->offline.enabled =
                    json_object_is_type(val, json_type_boolean) &&
                    json_object_get_boolean(val);
            }
            if (json_object_object_get_ex(offline_obj, "ttl", &val)) {
                response->offline.ttl = json_object_get_int(val);
            }
#ifdef ENABLE_DESKTOP_SSO  /* Desktop SSO features only: see CONTRIBUTING.md */
            if (json_object_object_get_ex(offline_obj, "verifier", &val)) {
                const char *v = json_object_get_string(val);
                if (v) response->offline.verifier = strdup(v);
            }
#endif /* ENABLE_DESKTOP_SSO */
        }
    }

    return 0;
}

int ob_authorize_user_with_cert(ob_client_t *client,
                                   const char *user,
                                   const char *host,
                                   const char *service,
                                   const ob_ssh_cert_info_t *ssh_cert,
                                   ob_response_t *response)
{
    return ob_authorize_user_internal(client, user, host, service, ssh_cert, response);
}

void ob_ssh_cert_info_free(ob_ssh_cert_info_t *cert_info)
{
    if (!cert_info) return;
    free(cert_info->key_id);
    free(cert_info->serial);
    free(cert_info->principals);
    free(cert_info->ca_fingerprint);
    free(cert_info->key_fingerprint);
    memset(cert_info, 0, sizeof(*cert_info));
}

void ob_response_init(ob_response_t *response)
{
    if (!response) return;
    memset(response, 0, sizeof(*response));
}

void ob_response_free(ob_response_t *response)
{
    if (!response) return;

    free(response->user);
    free(response->reason);
    free(response->scope);
    free(response->gecos);
    free(response->shell);
    free(response->home);

    /* Voucher is a bearer secret; scrub before freeing. */
    if (response->bastion_voucher) {
        explicit_bzero(response->bastion_voucher, strlen(response->bastion_voucher));
        free(response->bastion_voucher);
    }

    if (response->groups) {
        for (size_t i = 0; i < response->groups_count; i++) {
            free(response->groups[i]);
        }
        free(response->groups);
    }

    if (response->managed_groups) {
        for (size_t i = 0; i < response->managed_groups_count; i++) {
            free(response->managed_groups[i]);
        }
        free(response->managed_groups);
    }

#ifdef ENABLE_DESKTOP_SSO  /* Desktop SSO features only: see CONTRIBUTING.md */
    /* Free offline verifier (contains sensitive data) */
    if (response->offline.verifier) {
        explicit_bzero(response->offline.verifier, strlen(response->offline.verifier));
        free(response->offline.verifier);
    }
#endif /* ENABLE_DESKTOP_SSO */

    memset(response, 0, sizeof(*response));
}
