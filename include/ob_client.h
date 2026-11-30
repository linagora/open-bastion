/*
 * ob_client.h - HTTP client for Open Bastion PAM module
 *
 * Copyright (C) 2025 Linagora
 * License: AGPL-3.0
 */

#ifndef OB_CLIENT_H
#define OB_CLIENT_H

#include <stdbool.h>
#include <stddef.h>

/*
 * Return codes of ob_authorize_user() and ob_authorize_user_with_cert().
 *
 * OB_ERR_REFUSED: the portal answered, or its answer cannot be trusted (bad
 * signature, wrong audience, a TLS certificate, issuer or pin that does not
 * verify, an unusable local CA or client certificate, no answer where one is
 * required). The verdict is authoritative: callers must not fall back to a
 * cache.
 *
 * OB_ERR_UNREACHABLE: the portal itself could not be reached (a name that does
 * not resolve, a refused connection or timeout, a transfer interrupted by the
 * network, a TLS handshake that never completed, or a gateway that could not
 * reach the portal). Only this code may fall back to the offline authorization
 * cache.
 */
#define OB_ERR_REFUSED      (-1)
#define OB_ERR_UNREACHABLE  (-2)

/* Permissions structure from /pam/authorize response */
typedef struct {
    bool sudo_allowed;      /* User is allowed to use sudo */
    bool sudo_nopasswd;     /* Sudo without password (future use) */
} ob_permissions_t;

/* Offline settings from /pam/authorize response */
typedef struct {
    bool enabled;           /* Offline mode allowed for this user */
    int ttl;                /* Cache TTL in seconds (0 = no caching) */
#ifdef ENABLE_DESKTOP_SSO  /* Desktop SSO features only: see CONTRIBUTING.md */
    char *verifier;         /* Pre-computed Argon2id verifier for offline auth */
#endif /* ENABLE_DESKTOP_SSO */
} ob_offline_settings_t;

/* SSH certificate info extracted from environment */
typedef struct {
    char *key_id;           /* Certificate key ID */
    char *serial;           /* Certificate serial number */
    char *principals;       /* Comma-separated principals */
    char *ca_fingerprint;   /* CA key fingerprint */
    char *key_fingerprint;  /* SHA256 fingerprint of the user SSH key used
                               for auth. Sent as "fingerprint" to LLNG so it
                               can cross-check it against the user's
                               persistent session (_sshCerts). */
    bool valid;             /* Certificate was validated */
} ob_ssh_cert_info_t;

/* Response structure from server */
typedef struct {
    bool authorized;
    char *user;
    char **groups;
    size_t groups_count;
    char **managed_groups;      /* Pool of groups managed by LLNG for this server */
    size_t managed_groups_count;
    char *reason;
    int expires_in;
    bool active;  /* For introspection */
    char *scope;

    /* User attributes for account creation (from /pam/verify) */
    char *gecos;      /* Full name / GECOS field */
    char *shell;      /* Login shell */
    char *home;       /* Home directory */

    /* Permissions from /pam/authorize */
    ob_permissions_t permissions;
    bool has_permissions;   /* True if permissions object was present */

    /* Bastion vouching (/pam/authorize on a bastion): a reusable, per-(bastion,
     * user) capability the bastion later presents to /pam/bastion-cert to get
     * a short-lived cert for this user. NULL when the caller is not a bastion. */
    char *bastion_voucher;
    int bastion_voucher_expires_in;

    /* Offline settings from /pam/authorize */
    ob_offline_settings_t offline;
    bool has_offline;       /* True if offline object was present */
} ob_response_t;

/* Client configuration */
typedef struct {
    char *portal_url;
    char *client_id;
    char *client_secret;
    char *server_token;
    char *server_group;
    int timeout;
    bool verify_ssl;
    char *ca_cert;
    char *signing_secret;  /* Optional HMAC secret for request signing */
    char *cert_pin;        /* Certificate pin (sha256//base64 format, optional) */
    int response_signing;  /* ob_response_signing_t, see ob_jws.h */
    char *sso_jwks_file;   /* JWKS the signed answers are checked against */
    char *sso_issuer;      /* Expected issuer; NULL means portal_url */
} ob_client_config_t;

/* Client handle */
typedef struct ob_client ob_client_t;

/*
 * Initialize a new client
 * Returns NULL on failure
 */
ob_client_t *ob_client_init(const ob_client_config_t *config);

/*
 * Destroy client and free resources
 */
void ob_client_destroy(ob_client_t *client);

/*
 * Verify and consume a one-time PAM user token via /pam/verify
 * The token is destroyed after successful verification (single-use).
 * Requires server_token to be set in config.
 *
 * If fingerprint is non-NULL and non-empty (typically the SSH SHA256
 * fingerprint of the client key used for signed-key authentication),
 * it is sent to the portal so LLNG can verify the key is registered,
 * not revoked and not expired in the user's persistent session. This
 * binds the PAM token to a specific SSH key even if the local sshd
 * KRL is stale or not checked.
 *
 * Returns 0 on success, -1 on error
 */
int ob_verify_token(ob_client_t *client,
                    const char *user_token,
                    const char *fingerprint,
                    ob_response_t *response);

/*
 * Parse a /pam/verify response body into *response.
 *
 * Exposed (non-static) for unit testing the response contract; not part of the
 * stable client API. *response is reset on entry. Returns 0 for a well-formed
 * response — response->active reflects the verdict, and response->user is set
 * only when active is true (a valid:false verdict legitimately omits 'user' and
 * yields response->reason from the 'error'/'reason' field). Returns -1 on a
 * malformed response, writing a message into err[0..errlen). err may be NULL
 * (errlen is then ignored) for a caller that only wants the return code.
 */
int ob_parse_verify_response(const char *body, ob_response_t *response,
                             char *err, size_t errlen);

/*
 * Parse a /pam/authorize response body into *response.
 *
 * Exposed (non-static) for unit testing the response contract; not part of the
 * stable client API. *response is reset on entry. Returns 0 for a well-formed
 * response — response->authorized reflects the verdict — and -1 on a malformed
 * one, writing a message into err[0..errlen). err may be NULL, as for
 * ob_parse_verify_response().
 */
int ob_parse_authorize_response(const char *body, ob_response_t *response,
                                char *err, size_t errlen);

/*
 * The same two parsers, on an answer already parsed into a json-c tree: the
 * `resp` of a verified signed answer, which is not serialised and parsed
 * again (#479). ob_parse_verify_response() and ob_parse_authorize_response()
 * are these, after a json_tokener_parse() of the body.
 *
 * The tree is read, never changed nor taken over: the caller still owns its
 * reference and drops it with json_object_put(). Everything kept in
 * *response is a copy, so the tree may go as soon as the call returns. A
 * NULL tree, what json_tokener_parse() gives for a body that is not JSON, is
 * reported as "Invalid JSON response"; a tree that is not an object lacks
 * the required field, and is refused as such. Same return values as the
 * string parsers; err may be NULL here too.
 */
struct json_object;
int ob_parse_verify_tree(const struct json_object *json,
                         ob_response_t *response, char *err, size_t errlen);
int ob_parse_authorize_tree(const struct json_object *json,
                            ob_response_t *response, char *err, size_t errlen);

#ifdef ENABLE_DESKTOP_SSO  /* Desktop SSO features only: see CONTRIBUTING.md */
/*
 * Introspect an access token via /oauth2/introspect
 * DEPRECATED for user tokens - use ob_verify_token instead.
 * Still useful for server token introspection.
 * Returns 0 on success, -1 on error
 */
int ob_introspect_token(ob_client_t *client,
                        const char *token,
                        ob_response_t *response);
#endif /* ENABLE_DESKTOP_SSO */

/*
 * Check user authorization via /pam/authorize
 * Returns 0 on success, OB_ERR_REFUSED on an authoritative refusal, an
 * untrusted answer, an untrusted TLS endpoint or a local TLS misconfiguration,
 * OB_ERR_UNREACHABLE when the portal could not be reached.
 */
int ob_authorize_user(ob_client_t *client,
                      const char *user,
                      const char *host,
                      const char *service,
                      ob_response_t *response);

/*
 * Check user authorization with SSH certificate info via /pam/authorize
 * Same as ob_authorize_user but includes SSH certificate details
 * Returns the same codes as ob_authorize_user().
 */
int ob_authorize_user_with_cert(ob_client_t *client,
                                const char *user,
                                const char *host,
                                const char *service,
                                const ob_ssh_cert_info_t *ssh_cert,
                                ob_response_t *response);

/*
 * Free SSH certificate info structure contents
 */
void ob_ssh_cert_info_free(ob_ssh_cert_info_t *cert_info);

/*
 * Initialize response structure to safe defaults (all zeros)
 */
void ob_response_init(ob_response_t *response);

/*
 * Free response structure contents
 */
void ob_response_free(ob_response_t *response);

/*
 * Get last error message
 */
const char *ob_client_error(ob_client_t *client);

/*
 * HTTP status of the most recent /pam endpoint request (0 if none, or on a transport
 * error). Lets callers tell "server token expired" (401) apart from other
 * failures so they can refresh the server token and retry.
 */
long ob_client_last_http_code(ob_client_t *client);

/*
 * Current server access token (the Bearer used for /pam/verify and
 * /pam/authorize), or NULL. Borrowed pointer; do not free.
 */
const char *ob_client_get_server_token(ob_client_t *client);

/*
 * Replace the server access token (e.g. after an on-demand refresh).
 */
void ob_client_set_server_token(ob_client_t *client, const char *token);

/*
 * Refresh the server access token via /pam/heartbeat (NOT the OIDC
 * /oauth2/token grant, which fails for the synthetic device identity and would
 * drop the per-device bastion_id). Posts {refresh_token, hostname,
 * server_group}; on success returns 0 and sets *new_access_token (caller frees)
 * plus *expires_in (seconds). Leaves the refresh_token untouched.
 * Returns -1 on error.
 */
int ob_client_refresh_via_heartbeat(ob_client_t *client,
                                    const char *refresh_token,
                                    const char *hostname,
                                    char **new_access_token,
                                    int *expires_in);

#endif /* OB_CLIENT_H */
