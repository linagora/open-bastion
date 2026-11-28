/*
 * ob_sign.c - Request signing for the LLNG /pam/<endpoint> endpoints
 *
 * Copyright (C) 2025 Linagora
 * License: AGPL-3.0
 *
 * The wire format and why this is shared code are documented in ob_sign.h.
 * The two generators below were the PAM client's private helpers until #247
 * needed them in ob-cert-daemon and in ob-sign-request as well.
 */

#include <stdio.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <time.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <sys/stat.h>
#include <sys/types.h>

#include <openssl/core_names.h>
#include <openssl/hmac.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/rand.h>

#include "ob_sign.h"
#include "str_utils.h"

/* Stack buffer size for HMAC signature message building */
#define SIGNATURE_STACK_BUFFER_SIZE 512

/* Same line limit as config.c, so both readers agree on what fits. */
#define OB_SIGN_CONF_LINE 1024

void ob_sign_generate_nonce(char *nonce, size_t size)
{
    if (!nonce || size < OB_SIGN_NONCE_SIZE) {
        if (nonce && size > 0) nonce[0] = '\0';
        return;
    }

    /* Get timestamp in milliseconds */
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    long long timestamp_ms = (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;

    /* Generate UUID v4 using OpenSSL RAND_bytes (CSPRNG) */
    unsigned char uuid[16];
    if (RAND_bytes(uuid, sizeof(uuid)) != 1) {
        /* RAND_bytes failed - this is a critical error, but use timestamp as fallback */
        snprintf(nonce, size, "%lld", timestamp_ms);
        return;
    }

    /* Set version (4) and variant bits */
    uuid[6] = (uuid[6] & 0x0F) | 0x40;
    uuid[8] = (uuid[8] & 0x3F) | 0x80;

    snprintf(nonce, size,
             "%lld-%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
             timestamp_ms,
             uuid[0], uuid[1], uuid[2], uuid[3],
             uuid[4], uuid[5],
             uuid[6], uuid[7],
             uuid[8], uuid[9],
             uuid[10], uuid[11], uuid[12], uuid[13], uuid[14], uuid[15]);
}

/*
 * The HMAC template (#482). HMAC() is EVP_Q_mac() under OpenSSL 3: every call
 * fetches the HMAC implementation and SHA-256 from the provider store (taking
 * its lock), builds a MAC context, parses the digest parameter, then frees it
 * all -- about a quarter of the cost of a signature. The template holds the
 * fetched MAC with digest=SHA256 already set and no key; a signature dup's it,
 * which copies the prepared state without fetching or parsing anything.
 *
 * Same algorithm, library context and properties as HMAC(EVP_sha256(), ...):
 * the default libctx (NULL), no property query, digest "SHA256".
 *
 * Its lifetime is the owner's, never the process's. A process-wide object
 * released by a library destructor would be released after OPENSSL_cleanup()
 * has run from atexit() -- ld.so runs the destructors of the shared objects,
 * the PAM and NSS modules among them, after the atexit handlers -- that is,
 * into a libcrypto already torn down. An object owned by an ob_client_t is
 * released by ob_client_destroy(), while its caller is still running.
 */
struct ob_sign_ctx {
    EVP_MAC_CTX *tpl;   /* HMAC, digest=SHA256, no key; never initialised */
};

/*
 * One HMAC through a copy of `tpl`, into `out` (EVP_MAX_MD_SIZE bytes).
 * Returns the length written, 0 on failure (`out` is then wiped).
 */
static unsigned int tpl_mac(const EVP_MAC_CTX *tpl,
                            const unsigned char *key, size_t key_len,
                            const unsigned char *msg, size_t msg_len,
                            unsigned char *out)
{
    EVP_MAC_CTX *c = EVP_MAC_CTX_dup(tpl);
    if (!c) {
        explicit_bzero(out, EVP_MAX_MD_SIZE);
        return 0;
    }

    size_t n = 0;
    int ok = EVP_MAC_init(c, key, key_len, NULL) == 1
             && EVP_MAC_update(c, msg, msg_len) == 1
             && EVP_MAC_final(c, out, &n, EVP_MAX_MD_SIZE) == 1;
    /* The keyed state is cleansed by the provider's free. */
    EVP_MAC_CTX_free(c);
    if (ok && n > 0) return (unsigned int)n;
    explicit_bzero(out, EVP_MAX_MD_SIZE);
    return 0;
}

/*
 * Whether a copy of `tpl` computes HMAC-SHA256 exactly as HMAC() does, on a
 * fixed vector. A provider whose dup lost the digest parameter, or produced a
 * copy that cannot be keyed, would otherwise send every signature down the
 * per-call fallback without anything saying so.
 */
static bool tpl_matches_one_shot(const EVP_MAC_CTX *tpl)
{
    static const unsigned char key[] = "ob_sign_ctx probe key";
    static const unsigned char msg[] = "1700000000.nonce.POST./pam/probe.{}";
    unsigned char via[EVP_MAX_MD_SIZE], one[EVP_MAX_MD_SIZE];
    unsigned int one_len = 0;

    unsigned int via_len = tpl_mac(tpl, key, sizeof(key) - 1,
                                   msg, sizeof(msg) - 1, via);
    bool same = via_len == 32
                && HMAC(EVP_sha256(), key, (int)(sizeof(key) - 1),
                        msg, sizeof(msg) - 1, one, &one_len) != NULL
                && one_len == via_len
                && memcmp(one, via, via_len) == 0;
    explicit_bzero(via, sizeof(via));
    explicit_bzero(one, sizeof(one));
    return same;
}

ob_sign_ctx_t *ob_sign_ctx_new(void)
{
    ob_sign_ctx_t *ctx = calloc(1, sizeof(*ctx));
    if (!ctx) return NULL;

    EVP_MAC *mac = EVP_MAC_fetch(NULL, "HMAC", NULL);
    if (!mac) {
        free(ctx);
        return NULL;
    }
    /* The context holds its own reference to the MAC. */
    ctx->tpl = EVP_MAC_CTX_new(mac);
    EVP_MAC_free(mac);
    if (!ctx->tpl) {
        free(ctx);
        return NULL;
    }

    char digest[] = "SHA256";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, digest, 0),
        OSSL_PARAM_construct_end()
    };
    /*
     * Probe once with a full MAC, compared with HMAC(): a template that does
     * not sign exactly as the one-shot path makes this return NULL -- and its
     * owner take the one-shot path, knowingly -- instead of failing over to
     * it on every signature. The per-call fallback in ob_sign_hmac() is then
     * only a safety net.
     */
    if (EVP_MAC_CTX_set_params(ctx->tpl, params) != 1
        || !tpl_matches_one_shot(ctx->tpl)) {
        EVP_MAC_CTX_free(ctx->tpl);
        free(ctx);
        return NULL;
    }

    return ctx;
}

void ob_sign_ctx_free(ob_sign_ctx_t *ctx)
{
    if (!ctx) return;
    EVP_MAC_CTX_free(ctx->tpl);
    free(ctx);
}

/*
 * HMAC-SHA256 of `message` under `secret` into `out` (EVP_MAX_MD_SIZE bytes).
 * Returns the length written, 0 on failure.
 *
 * Thread safety: the template is only ever read. EVP_MAC_CTX_dup() takes it as
 * const, and each signature then keys and feeds its own copy; openssl-threads(7)
 * treats such read-only use of a shared object as safe. The current owner does
 * not even rely on that: an ob_client_t also holds a CURL easy handle, which
 * must not be used by two threads at once, so one client -- and its template --
 * serves one thread at a time. The NSS module (nscd's threads) keeps no
 * long-lived client and passes no template.
 */
static unsigned int ob_sign_hmac(const ob_sign_ctx_t *ctx, const char *secret,
                                 const unsigned char *message, size_t msg_len,
                                 unsigned char *out)
{
    size_t key_len = strlen(secret);

    if (ctx && ctx->tpl) {
        unsigned int n = tpl_mac(ctx->tpl, (const unsigned char *)secret,
                                 key_len, message, msg_len, out);
        if (n > 0) return n;
        /* Fall back: the one-shot call computes the very same bytes. */
    }

    unsigned int n = 0;
    if (!HMAC(EVP_sha256(), secret, (int)key_len, message, msg_len, out, &n)) {
        return 0;
    }
    return n;
}

/*
 * Security (#188): the nonce MUST be part of the signed message. It is sent
 * in its own X-Nonce header for the server's replay window; if it were left
 * out of the HMAC an attacker could replay a captured request with a fresh
 * nonce and the signature would still verify, defeating replay protection.
 */
void ob_sign_compute(const char *secret,
                     long timestamp,
                     const char *nonce,
                     const char *method,
                     const char *path,
                     const char *body,
                     char *signature,
                     size_t sig_size)
{
    ob_sign_compute_ctx(NULL, secret, timestamp, nonce, method, path, body,
                        signature, sig_size);
}

void ob_sign_compute_ctx(const ob_sign_ctx_t *ctx,
                         const char *secret,
                         long timestamp,
                         const char *nonce,
                         const char *method,
                         const char *path,
                         const char *body,
                         char *signature,
                         size_t sig_size)
{
    /*
     * `!*secret` as well as `!secret`: an empty key is not a secret. HMAC over
     * a zero-length key is well defined and forgeable by anyone, so the single
     * rule across this file is "empty counts as absent" -- the same answer
     * ob_sign_load_secret() gives for `request_signing_secret =`.
     */
    if (!secret || !*secret || !nonce || !*nonce || !method || !path
        || !signature || sig_size < OB_SIGN_SIGNATURE_SIZE) {
        if (signature && sig_size > 0) signature[0] = '\0';
        return;
    }

    /* Build message: timestamp.nonce.method.path.body
     * Use stack allocation for typical message sizes to avoid malloc overhead.
     * Typical: timestamp(~10) + nonce(~55) + method(~4) + path(~50) + body(~200)
     * < SIGNATURE_STACK_BUFFER_SIZE
     */
    char ts_str[32];
    int ts_len = snprintf(ts_str, sizeof(ts_str), "%ld", timestamp);
    /* Cannot happen (a long is at most 20 characters): its length is used
     * below as a copy size, so it is checked rather than assumed. */
    if (ts_len <= 0 || (size_t)ts_len >= sizeof(ts_str)) {
        signature[0] = '\0';
        return;
    }

    /*
     * Joined with memcpy (#483): the lengths are needed for the buffer size
     * anyway, and a second trip through the printf engine cost more than the
     * copy. The bytes are the ones "%s.%s.%s.%s.%s" produced -- the portal
     * recomputes exactly this string.
     */
    const char *parts[5] = { ts_str, nonce, method, path, body ? body : "" };
    size_t lens[5] = { (size_t)ts_len, strlen(nonce), strlen(method),
                       strlen(path), body ? strlen(body) : 0 };
    size_t msg_len = lens[0] + 1 + lens[1] + 1 + lens[2] + 1 +
                     lens[3] + 1 + lens[4];

    /* Use stack buffer for small messages, heap for large ones */
    char stack_message[SIGNATURE_STACK_BUFFER_SIZE];
    char *message;
    bool heap_allocated = false;

    if (msg_len < sizeof(stack_message)) {
        message = stack_message;
    } else {
        message = malloc(msg_len + 1);
        if (!message) {
            signature[0] = '\0';
            return;
        }
        heap_allocated = true;
    }

    char *p = message;
    for (size_t i = 0; i < 5; i++) {
        if (i) *p++ = '.';
        memcpy(p, parts[i], lens[i]);
        p += lens[i];
    }
    *p = '\0';

    /* Generate HMAC-SHA256 */
    unsigned char hmac[EVP_MAX_MD_SIZE];
    unsigned int hmac_len = ob_sign_hmac(ctx, secret, (unsigned char *)message,
                                         msg_len, hmac);

    /* Clear message buffer */
    explicit_bzero(message, msg_len + 1);
    if (heap_allocated) {
        free(message);
    }

    /* Convert to hex string; a failed HMAC (length 0) leaves it empty */
    if (hmac_len > 0 && hmac_len * 2 + 1 <= sig_size) {
        str_bytes_to_hex(hmac, hmac_len, signature);
    } else {
        signature[0] = '\0';
    }

    /* Clear HMAC buffer, on every path */
    explicit_bzero(hmac, sizeof(hmac));
}

/* Trim leading and trailing whitespace in place; returns the new start. */
static char *ob_sign_trim(char *s)
{
    while (*s && isspace((unsigned char)*s)) s++;
    size_t n = strlen(s);
    while (n > 0 && isspace((unsigned char)s[n - 1])) s[--n] = '\0';
    return s;
}

/*
 * Strip one layer of matching quotes, mirroring strip_quotes() in config.c:
 * the opening quote must be the first character, and the value ends at the
 * LAST occurrence of that same quote.
 */
static char *ob_sign_strip_quotes(char *value)
{
    if (*value != '"' && *value != '\'') {
        return value;
    }
    char quote = *value;
    value++;
    char *end = strrchr(value, quote);
    if (end) *end = '\0';
    return value;
}

/*
 * Refuse a config file that a non-owner could have written, on the opened fd
 * so the answer cannot be swapped underneath us. Accepting an euid-owned file
 * as well as a root-owned one is what lets the test suite exercise this
 * without root; in production every caller is root and the two coincide.
 */
static int ob_sign_check_fd(int fd)
{
    struct stat st;

    if (fstat(fd, &st) != 0) return -1;
    if (!S_ISREG(st.st_mode)) return -1;
    if (st.st_uid != 0 && st.st_uid != geteuid()) return -1;
    if (st.st_mode & (S_IRGRP | S_IWGRP | S_IROTH | S_IWOTH)) return -1;

    return 0;
}

/* Free a loaded value, wiping it first: the signing secret goes through here. */
static void ob_sign_drop(char **value)
{
    if (*value) {
        explicit_bzero(*value, strlen(*value));
        free(*value);
        *value = NULL;
    }
}

int ob_sign_load_settings(const char *conf_path, char **secret, char **cert_pin)
{
    if (!conf_path || (!secret && !cert_pin)) return -1;
    if (secret) *secret = NULL;
    if (cert_pin) *cert_pin = NULL;

    int fd = open(conf_path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) return -1;

    if (ob_sign_check_fd(fd) != 0) {
        close(fd);
        return -1;
    }

    FILE *f = fdopen(fd, "r");
    if (!f) {
        close(fd);
        return -1;
    }

    char line[OB_SIGN_CONF_LINE];
    int rc = 0;

    while (fgets(line, sizeof(line), f)) {
        /*
         * A line that filled the buffer without a newline was truncated. For
         * any other key that is someone else's problem, but truncating one of
         * THESE values yields a wrong secret -- a signature the portal refuses
         * -- or a wrong pin -- a portal this host refuses. Either failure
         * looks like a portal problem and is not. Refuse to guess.
         */
        bool complete = (strchr(line, '\n') != NULL) || feof(f);

        char *eq = strchr(line, '=');
        if (!eq) continue;
        *eq = '\0';

        char *key = ob_sign_trim(line);
        if (*key == '#' || *key == ';') continue;

        char **out = NULL;
        if (secret && strcmp(key, "request_signing_secret") == 0) {
            out = secret;
        } else if (cert_pin && strcmp(key, "cert_pin") == 0) {
            out = cert_pin;
        } else {
            continue;
        }

        if (!complete) {
            rc = -1;
            break;
        }

        /*
         * No inline-comment stripping: '#' is an ordinary character in a
         * generated secret, and config.c exempts these exact keys for the
         * same reason (key_holds_opaque_secret).
         */
        char *value = ob_sign_strip_quotes(ob_sign_trim(eq + 1));

        /* Last assignment wins, as in config.c; empty counts as absent. */
        ob_sign_drop(out);
        if (*value) {
            *out = strdup(value);
            if (!*out) {
                rc = -1;
                break;
            }
        }
    }

    explicit_bzero(line, sizeof(line));
    fclose(f);

    if (rc != 0) {
        if (secret) ob_sign_drop(secret);
        if (cert_pin) ob_sign_drop(cert_pin);
    }

    return rc;
}

int ob_sign_load_secret(const char *conf_path, char **secret)
{
    if (!secret) return -1;
    if (ob_sign_load_settings(conf_path, secret, NULL) != 0) return -1;
    return *secret ? 0 : 1;
}
