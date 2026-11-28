/*
 * test_b64.c - str_b64_decode(), the one base64 decoder (#480, #481)
 *
 * It decodes attacker-supplied data: the SSH key blob sshd hands over in %k
 * and every segment of the portal's signed answers and JWKS. Replacing the two
 * decoders it took over from must not have changed by one byte what either of
 * them accepts, so besides the named cases this file carries verbatim copies
 * of both former decoders and compares them with the new one, on the same
 * inputs, over a few hundred thousand generated ones (fixed seed): same
 * verdict, same bytes. The SSH half is also compared end to end, through the
 * real ssh_key_blob_fingerprint().
 *
 * Copyright (C) 2026 Linagora
 * License: AGPL-3.0
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/evp.h>

#include "ssh_key_policy.h"
#include "str_utils.h"

static int tests_run = 0;
static int tests_failed = 0;

#define CHECK(cond, ...) do {                                    \
    tests_run++;                                                 \
    if (!(cond)) {                                               \
        tests_failed++;                                          \
        printf("  FAIL (%s:%d): ", __FILE__, __LINE__);          \
        printf(__VA_ARGS__);                                     \
        printf("\n");                                            \
    }                                                            \
} while (0)

/* ══ The former decoders, copied verbatim from 45ac38d ════════════════════
 *
 * Only renamed. Do not "fix" them: they are the reference the new decoder
 * must agree with.
 *
 * TODO (2026-11-28, #480/#481): once str_b64_decode() has shipped in a
 * release, i.e. after the next one (0.8.x), delete these two copies and the
 * comparisons built on them (test_exhaustive(), test_differential(), the
 * old-decoder half of test_ssh_bound()). Their job is to prove this one
 * change; left in the tree indefinitely, they read as two more base64
 * decoders an audit has to rule out. The named cases stay.
 */

/* src/ssh_key_policy.c:435-492 */
static int old_b64_value(char c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static unsigned char *old_ssh_b64_decode(const char *s, size_t *out_len)
{
    if (!s || !out_len) return NULL;

    size_t len = strlen(s);
    if (len == 0 || len > SSH_KEY_BLOB_B64_MAX || (len % 4) != 0) return NULL;

    /* Padding: at most two '=', only at the very end */
    size_t pad = 0;
    while (pad < 2 && len > pad && s[len - 1 - pad] == '=') pad++;
    for (size_t i = 0; i < len - pad; i++) {
        if (old_b64_value(s[i]) < 0) return NULL;
    }

    size_t out_cap = (len / 4) * 3;
    unsigned char *out = malloc(out_cap ? out_cap : 1);
    if (!out) return NULL;

    size_t o = 0;
    for (size_t i = 0; i + 3 < len; i += 4) {
        int v0 = old_b64_value(s[i]);
        int v1 = old_b64_value(s[i + 1]);
        int v2 = s[i + 2] == '=' ? 0 : old_b64_value(s[i + 2]);
        int v3 = s[i + 3] == '=' ? 0 : old_b64_value(s[i + 3]);
        if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) {
            free(out);
            return NULL;
        }
        unsigned int triple = ((unsigned int)v0 << 18) | ((unsigned int)v1 << 12) |
                              ((unsigned int)v2 << 6)  | (unsigned int)v3;
        out[o++] = (unsigned char)((triple >> 16) & 0xFF);
        out[o++] = (unsigned char)((triple >> 8) & 0xFF);
        out[o++] = (unsigned char)(triple & 0xFF);
    }
    if (o < pad) {
        free(out);
        return NULL;
    }
    o -= pad;

    *out_len = o;
    return out;
}

/* src/ob_jws.c:87-137 */
static int old_b64url_value(unsigned char c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-') return 62;
    if (c == '_') return 63;
    return -1;
}

static unsigned char *old_b64url_decode(const char *in, size_t inlen, size_t *outlen)
{
    if (inlen % 4 == 1) {
        return NULL;
    }
    size_t cap = inlen / 4 * 3 + 3;
    unsigned char *out = malloc(cap + 1);
    if (!out) {
        return NULL;
    }

    unsigned int acc = 0;
    int bits = 0;
    size_t o = 0;
    for (size_t i = 0; i < inlen; i++) {
        int v = old_b64url_value((unsigned char)in[i]);
        if (v < 0) {
            free(out);
            return NULL;
        }
        acc = (acc << 6) | (unsigned int)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out[o++] = (unsigned char)(acc >> bits);
            acc &= (1u << bits) - 1;
        }
    }
    if (acc != 0) {
        free(out);
        return NULL;
    }
    out[o] = '\0';
    *outlen = o;
    return out;
}

/* ══ The new callers' paths ═══════════════════════════════════════════════
 *
 * ob_jws.c's b64url_decode() is exactly the shared decoder in
 * STR_B64_URL_UNPADDED mode, so the url comparisons call str_b64_decode().
 *
 * ssh_key_policy.c's blob_b64_decode() adds the blob's own guards (C string,
 * not empty, at most SSH_KEY_BLOB_B64_MAX). It is static in the modules; this
 * target builds ssh_key_policy.c with SSH_KEY_POLICY_TEST, which exposes it,
 * so what is compared below is the real wrapper, not a copy of its guards.
 * The end-to-end comparison through ssh_key_blob_fingerprint() then checks
 * that the public entry points do go through it.
 */
unsigned char *blob_b64_decode(const char *s, size_t *out_len);

/* ══ Encoders, for the generators ═════════════════════════════════════════ */

static const char STD_ALPHA[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static const char URL_ALPHA[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/* Canonical encoding of RAW; returns its length. OUT needs 4*ceil(n/3)+1. */
static size_t encode(const unsigned char *raw, size_t n, bool url, char *out)
{
    const char *al = url ? URL_ALPHA : STD_ALPHA;
    size_t o = 0, i = 0;
    for (; i + 3 <= n; i += 3) {
        unsigned v = (unsigned)raw[i] << 16 | (unsigned)raw[i + 1] << 8 | raw[i + 2];
        out[o++] = al[v >> 18 & 63];
        out[o++] = al[v >> 12 & 63];
        out[o++] = al[v >> 6 & 63];
        out[o++] = al[v & 63];
    }
    if (n - i == 1) {
        unsigned v = (unsigned)raw[i] << 16;
        out[o++] = al[v >> 18 & 63];
        out[o++] = al[v >> 12 & 63];
        if (!url) { out[o++] = '='; out[o++] = '='; }
    } else if (n - i == 2) {
        unsigned v = (unsigned)raw[i] << 16 | (unsigned)raw[i + 1] << 8;
        out[o++] = al[v >> 18 & 63];
        out[o++] = al[v >> 12 & 63];
        out[o++] = al[v >> 6 & 63];
        if (!url) out[o++] = '=';
    }
    out[o] = '\0';
    return o;
}

/* ══ Named cases ══════════════════════════════════════════════════════════ */

typedef struct {
    str_b64_mode_t mode;
    const char *in;
    size_t inlen;     /* explicit, so a case can hold a NUL */
    const char *out;  /* NULL: refused */
    size_t outlen;
    const char *why;
} b64_case_t;

#define S(lit) lit, sizeof(lit) - 1
#define OK(lit) lit, sizeof(lit) - 1
#define NO NULL, 0

static const b64_case_t CASES[] = {
    /* RFC 4648 section 10 vectors */
    { STR_B64_STD_PADDED, S(""),         OK(""),       "RFC 4648: empty" },
    { STR_B64_STD_PADDED, S("Zg=="),     OK("f"),      "RFC 4648: f" },
    { STR_B64_STD_PADDED, S("Zm8="),     OK("fo"),     "RFC 4648: fo" },
    { STR_B64_STD_PADDED, S("Zm9v"),     OK("foo"),    "RFC 4648: foo" },
    { STR_B64_STD_PADDED, S("Zm9vYg=="), OK("foob"),   "RFC 4648: foob" },
    { STR_B64_STD_PADDED, S("Zm9vYmE="), OK("fooba"),  "RFC 4648: fooba" },
    { STR_B64_STD_PADDED, S("Zm9vYmFy"), OK("foobar"), "RFC 4648: foobar" },
    { STR_B64_URL_UNPADDED, S(""),        OK(""),       "RFC 4648: empty" },
    { STR_B64_URL_UNPADDED, S("Zg"),      OK("f"),      "RFC 4648: f" },
    { STR_B64_URL_UNPADDED, S("Zm8"),     OK("fo"),     "RFC 4648: fo" },
    { STR_B64_URL_UNPADDED, S("Zm9v"),    OK("foo"),    "RFC 4648: foo" },
    { STR_B64_URL_UNPADDED, S("Zm9vYg"),  OK("foob"),   "RFC 4648: foob" },
    { STR_B64_URL_UNPADDED, S("Zm9vYmE"), OK("fooba"),  "RFC 4648: fooba" },
    { STR_B64_URL_UNPADDED, S("Zm9vYmFy"), OK("foobar"), "RFC 4648: foobar" },

    /* Padded: the length */
    { STR_B64_STD_PADDED, S("Z"),        NO, "length 4n+1" },
    { STR_B64_STD_PADDED, S("Zg"),       NO, "length 4n+2: padding is required" },
    { STR_B64_STD_PADDED, S("Zm8"),      NO, "length 4n+3: padding is required" },
    { STR_B64_STD_PADDED, S("Zg="),      NO, "length 4n+3, incomplete padding" },
    { STR_B64_STD_PADDED, S("Zm9vY"),    NO, "length 4n+1 after a full group" },
    { STR_B64_STD_PADDED, S("Zm9vYg="),  NO, "one '=' short" },
    { STR_B64_STD_PADDED, S("Zm9vYg==="), NO, "one '=' too many" },
    /* Padded: where '=' may be */
    { STR_B64_STD_PADDED, S("===="),     NO, "only padding" },
    { STR_B64_STD_PADDED, S("Z==="),     NO, "three '='" },
    { STR_B64_STD_PADDED, S("Zm9v===="), NO, "a whole group of '='" },
    { STR_B64_STD_PADDED, S("Zm=v"),     NO, "'=' at len-2 without '=' at len-1" },
    { STR_B64_STD_PADDED, S("Z=9v"),     NO, "'=' at len-3" },
    { STR_B64_STD_PADDED, S("=m9v"),     NO, "'=' at len-4" },
    { STR_B64_STD_PADDED, S("=g=="),     NO, "'=' before a two-'=' padding" },
    { STR_B64_STD_PADDED, S("Z=8="),     NO, "'=' inside a one-'=' last group" },
    { STR_B64_STD_PADDED, S("Zg==Zm9v"), NO, "padding in the middle" },
    { STR_B64_STD_PADDED, S("Zm8=Zm8="), NO, "padding in the middle, again at the end" },
    { STR_B64_STD_PADDED, S("Zm9vZ===") , NO, "three '=' after a full group" },
    /* Padded: the alphabet */
    { STR_B64_STD_PADDED, S("+/+/"),     OK("\xfb\xff\xbf"), "'+' and '/' are standard" },
    { STR_B64_STD_PADDED, S("-_-_"),     NO, "'-' and '_' are base64url" },
    { STR_B64_STD_PADDED, S("Zm9-"),     NO, "a '-' in a padded blob" },
    { STR_B64_STD_PADDED, S("Zm_="),     NO, "a '_' before the padding" },
    { STR_B64_STD_PADDED, S("Zm9 "),     NO, "a space" },
    { STR_B64_STD_PADDED, S("Zm9v\nZm9v"), NO, "a newline" },
    { STR_B64_STD_PADDED, S("Zm9vZm9\n"), NO, "a trailing newline" },
    { STR_B64_STD_PADDED, S("Zm9\t"),    NO, "a tab" },
    { STR_B64_STD_PADDED, S("Zm9\r"),    NO, "a CR" },
    { STR_B64_STD_PADDED, S("Zm\0v"),    NO, "an embedded NUL" },
    { STR_B64_STD_PADDED, S("Zm9v\0\0\0\0"), NO, "a NUL group" },
    { STR_B64_STD_PADDED, S("Zm9\x80"),  NO, "a byte 0x80" },
    { STR_B64_STD_PADDED, S("\xffm9v"),  NO, "a byte 0xFF" },
    { STR_B64_STD_PADDED, S("Zm9v\xc3\xa9=="), NO, "UTF-8 before the padding" },
    { STR_B64_STD_PADDED, S("Zm9v\xc1"   "a=="), NO, "a byte 0xC1 (Latin-1 A)" },
    { STR_B64_STD_PADDED, S("Zm.v"),     NO, "a '.'" },
    /* Padded: the unused bits are NOT checked, as before */
    { STR_B64_STD_PADDED, S("Zh=="),     OK("f"),  "non-zero trailing bits (1 byte) accepted" },
    { STR_B64_STD_PADDED, S("Zv=="),     OK("f"),  "non-zero trailing bits (all 4) accepted" },
    { STR_B64_STD_PADDED, S("Zm9="),     OK("fo"), "non-zero trailing bits (2 bytes) accepted" },
    { STR_B64_STD_PADDED, S("Zm9vYh=="), OK("foob"), "non-zero trailing bits after a full group" },

    /* Unpadded url: the length and the padding */
    { STR_B64_URL_UNPADDED, S("Z"),        NO, "length 4n+1" },
    { STR_B64_URL_UNPADDED, S("Zm9vY"),    NO, "length 4n+1 after a full group" },
    { STR_B64_URL_UNPADDED, S("="),        NO, "a lone '='" },
    { STR_B64_URL_UNPADDED, S("Zg=="),     NO, "padding is refused" },
    { STR_B64_URL_UNPADDED, S("Zm8="),     NO, "a single '=' is refused" },
    { STR_B64_URL_UNPADDED, S("Zg="),      NO, "'=' as a data character" },
    { STR_B64_URL_UNPADDED, S("===="),     NO, "only padding" },
    { STR_B64_URL_UNPADDED, S("Zm=v"),     NO, "'=' in the middle" },
    /* Unpadded url: the alphabet */
    { STR_B64_URL_UNPADDED, S("-_-_"),     OK("\xfb\xff\xbf"), "'-' and '_' are base64url" },
    { STR_B64_URL_UNPADDED, S("+/+/"),     NO, "'+' and '/' are standard" },
    { STR_B64_URL_UNPADDED, S("Zm9+"),     NO, "a '+'" },
    { STR_B64_URL_UNPADDED, S("Zm/"),      NO, "a '/' in the tail" },
    { STR_B64_URL_UNPADDED, S("Zm9v Yg"),  NO, "a space" },
    { STR_B64_URL_UNPADDED, S("Zm9v\n"),   NO, "a newline (makes 4n+1)" },
    { STR_B64_URL_UNPADDED, S("Zm9vZg\n"), NO, "a trailing newline" },
    { STR_B64_URL_UNPADDED, S("Zm\0v"),    NO, "an embedded NUL" },
    { STR_B64_URL_UNPADDED, S("Zg\0"),     NO, "a NUL in the tail" },
    { STR_B64_URL_UNPADDED, S("\x80\x80"), NO, "bytes 0x80" },
    { STR_B64_URL_UNPADDED, S("Zm9v\xff\xff\xff"), NO, "bytes 0xFF in the tail" },
    { STR_B64_URL_UNPADDED, S("Zm.v"),     NO, "a '.'" },
    /* Unpadded url: the unused bits must be zero */
    { STR_B64_URL_UNPADDED, S("Zh"),       NO, "non-zero trailing bits (1 byte) refused" },
    { STR_B64_URL_UNPADDED, S("Zv"),       NO, "all 4 trailing bits set refused" },
    { STR_B64_URL_UNPADDED, S("Zm9"),      NO, "non-zero trailing bits (2 bytes) refused" },
    { STR_B64_URL_UNPADDED, S("Zm-"),      NO, "trailing bits set by '-' refused" },
    { STR_B64_URL_UNPADDED, S("Zm9vYh"),   NO, "non-zero trailing bits after a full group" },
    { STR_B64_URL_UNPADDED, S("AA"),       OK("\0"), "a NUL byte decodes (counted, then terminated)" },
    { STR_B64_URL_UNPADDED, S("AAA"),      OK("\0\0"), "two NUL bytes decode" },
    { STR_B64_URL_UNPADDED, S("_w"),       OK("\xff"), "0xFF" },
    { STR_B64_URL_UNPADDED, S("__8"),      OK("\xff\xff"), "0xFFFF" },
};

static void test_cases(void)
{
    printf("Named cases:\n");
    for (size_t i = 0; i < sizeof(CASES) / sizeof(CASES[0]); i++) {
        const b64_case_t *c = &CASES[i];
        const char *m = c->mode == STR_B64_STD_PADDED ? "std" : "url";
        size_t outlen = (size_t)-1;
        unsigned char *out = str_b64_decode(c->in, c->inlen, c->mode, &outlen);
        if (c->out) {
            CHECK(out != NULL, "[%s] %s: refused", m, c->why);
            if (out) {
                CHECK(outlen == c->outlen && memcmp(out, c->out, outlen) == 0,
                      "[%s] %s: wrong bytes (%zu)", m, c->why, outlen);
                CHECK(out[outlen] == '\0', "[%s] %s: not NUL-terminated", m, c->why);
            }
        } else {
            CHECK(out == NULL, "[%s] %s: accepted", m, c->why);
            CHECK(outlen == (size_t)-1, "[%s] %s: *outlen written on failure", m, c->why);
        }
        free(out);
    }
    printf("  %zu cases\n", sizeof(CASES) / sizeof(CASES[0]));
}

static void test_arguments(void)
{
    printf("Arguments:\n");
    size_t n = 0;
    unsigned char *p;
    CHECK(str_b64_decode(NULL, 0, STR_B64_URL_UNPADDED, &n) == NULL, "NULL input refused");
    CHECK(str_b64_decode("Zm9v", 4, STR_B64_URL_UNPADDED, NULL) == NULL, "NULL outlen refused");
    CHECK(str_b64_decode("Zm9v", 4, (str_b64_mode_t)42, &n) == NULL, "unknown mode refused");
    /* Only inlen bytes are read: the rest may be anything */
    p = str_b64_decode("Zm9v!!!!", 4, STR_B64_URL_UNPADDED, &n);
    CHECK(p && n == 3 && memcmp(p, "foo", 4) == 0, "bytes past inlen are not read (url)");
    free(p);
    p = str_b64_decode("Zm8=!", 4, STR_B64_STD_PADDED, &n);
    CHECK(p && n == 2 && memcmp(p, "fo", 3) == 0, "bytes past inlen are not read (std)");
    free(p);
    /* A '=' just past inlen does not make the input padded */
    CHECK(str_b64_decode("Zm9vYg==", 6, STR_B64_STD_PADDED, &n) == NULL,
          "the padding must lie within inlen");
    /*
     * The length rules hold even when the bytes past inlen would complete a
     * group: a decoder that let a partial group through would read them (and
     * write past its buffer) instead of meeting a NUL that refuses it.
     */
    for (size_t len = 1; len < 8; len++) {
        if (len % 4 == 0) continue;
        CHECK(str_b64_decode("Zm9vYmFy", len, STR_B64_STD_PADDED, &n) == NULL,
              "std: a %zu-character prefix of valid base64 is refused", len);
    }
    CHECK(str_b64_decode("Zm9vYmFy", 1, STR_B64_URL_UNPADDED, &n) == NULL
          && str_b64_decode("Zm9vYmFy", 5, STR_B64_URL_UNPADDED, &n) == NULL,
          "url: a 4n+1 prefix of valid base64url is refused");
    /* The SSH wrapper's own guards */
    CHECK(blob_b64_decode(NULL, &n) == NULL, "ssh: NULL blob refused");
    CHECK(blob_b64_decode("Zm9v", NULL) == NULL, "ssh: NULL out_len refused");
    CHECK(blob_b64_decode("", &n) == NULL, "ssh: empty blob refused");
    p = blob_b64_decode("Zm9v\0Zm9v", &n);
    CHECK(p && n == 3 && memcmp(p, "foo", 3) == 0, "ssh: the blob ends at its first NUL");
    free(p);
}

/* ══ The bound of an SSH blob ═════════════════════════════════════════════ */

/* "\0\0\0\7ssh-rsa" followed by filler: enough for the fingerprint path. */
static size_t make_blob(unsigned char *raw, size_t n)
{
    static const unsigned char prefix[] = { 0, 0, 0, 7, 's', 's', 'h', '-', 'r', 's', 'a' };
    for (size_t i = 0; i < n; i++) raw[i] = (unsigned char)(i * 131u + 7u);
    memcpy(raw, prefix, n < sizeof(prefix) ? n : sizeof(prefix));
    return n;
}

static bool fingerprint(const char *b64, char *type, size_t tsz, char *fp, size_t fsz)
{
    return ssh_key_blob_fingerprint(b64, "SHA256", type, tsz, fp, fsz);
}

static void test_ssh_bound(void)
{
    printf("SSH_KEY_BLOB_B64_MAX:\n");
    size_t rawmax = SSH_KEY_BLOB_B64_MAX / 4 * 3 + 3;
    unsigned char *raw = malloc(rawmax);
    char *b64 = malloc(SSH_KEY_BLOB_B64_MAX + 16);
    char type[64], fp[128];
    if (!raw || !b64) {
        CHECK(0, "out of memory");
        free(raw);
        free(b64);
        return;
    }
    /* Every raw size whose encoding is within 8 characters of the bound */
    for (size_t n = (SSH_KEY_BLOB_B64_MAX - 8) / 4 * 3; n <= rawmax; n++) {
        make_blob(raw, n);
        size_t len = encode(raw, n, false, b64);
        bool want = len <= SSH_KEY_BLOB_B64_MAX;
        size_t ol = 0, nl = 0;
        unsigned char *o = old_ssh_b64_decode(b64, &ol);
        unsigned char *d = blob_b64_decode(b64, &nl);
        CHECK((o != NULL) == want && (d != NULL) == want,
              "a %zu-character blob is %s", len, want ? "decoded" : "refused");
        CHECK(!o || (d && ol == nl && memcmp(o, d, ol) == 0),
              "a %zu-character blob decodes as before", len);
        CHECK(fingerprint(b64, type, sizeof(type), fp, sizeof(fp)) == want
              && (!want || strcmp(type, "ssh-rsa") == 0),
              "ssh_key_blob_fingerprint() %s a %zu-character blob",
              want ? "takes" : "refuses", len);
        free(o);
        free(d);
    }
    /* The shared decoder itself has no bound: the caller owns it */
    make_blob(raw, rawmax);
    size_t len = encode(raw, rawmax, false, b64);
    size_t nl = 0;
    unsigned char *d = str_b64_decode(b64, len, STR_B64_STD_PADDED, &nl);
    CHECK(len > SSH_KEY_BLOB_B64_MAX && d && nl == rawmax && memcmp(d, raw, nl) == 0,
          "str_b64_decode() decodes past SSH_KEY_BLOB_B64_MAX");
    free(d);
    free(raw);
    free(b64);
}

/* ══ Differential: old decoders against the new one ═══════════════════════ */

static uint64_t rng = 0x480481u;

static uint64_t rnd(void) /* splitmix64 */
{
    uint64_t z = (rng += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static size_t below(size_t n) { return (size_t)(rnd() % n); }

/* Characters that matter at the edges of both grammars */
static const char NASTY[] = "+/-_= \t\r\n.\\%*~:;,\x80\xc3\xa9\xff\x7f\x01";

static unsigned char pool_char(void)
{
    switch (below(8)) {
    case 0: return (unsigned char)NASTY[below(sizeof(NASTY) - 1)];
    case 1: return '=';
    case 2: return below(4) ? (unsigned char)"+/-_"[below(4)] : 0;
    default: return (unsigned char)STD_ALPHA[below(62)];
    }
}

#define GEN_MAX 128

/* One input into BUF (room for GEN_MAX + 1); returns its length. */
static size_t generate(char *buf)
{
    unsigned char raw[GEN_MAX];
    size_t len = 0;
    int kind = (int)below(7);

    switch (kind) {
    case 0: /* characters from the pool */
        len = below(25);
        for (size_t i = 0; i < len; i++) buf[i] = (char)pool_char();
        break;
    case 1: /* any bytes */
        len = below(25);
        for (size_t i = 0; i < len; i++) buf[i] = (char)below(256);
        break;
    default: { /* a valid encoding, then damaged */
        size_t n = below(40);
        for (size_t i = 0; i < n; i++) raw[i] = (unsigned char)below(256);
        if (n >= 5 && below(2)) { /* an SSH string first, for the fingerprint */
            size_t sl = 1 + below(n - 4);
            raw[0] = raw[1] = raw[2] = 0;
            raw[3] = (unsigned char)sl;
        }
        bool url = kind == 3 || (kind >= 4 && below(2));
        len = encode(raw, n, url, buf);
        if (kind == 4 && len > 0) {
            /* set the unused low bits of the last data character */
            size_t last = len;
            while (last > 0 && buf[last - 1] == '=') last--;
            if (last > 0) {
                const char *al = url ? URL_ALPHA : STD_ALPHA;
                int v = (int)(strchr(al, buf[last - 1]) - al);
                buf[last - 1] = al[(v & ~3) | (int)below(4)];
                if (below(2)) buf[last - 1] = al[(v & ~15) | (int)below(16)];
            }
        }
        int muts = kind == 6 ? (int)below(4) : (int)below(2);
        for (int m = 0; m < muts; m++) {
            size_t p = len ? below(len) : 0;
            switch (below(7)) {
            case 0: if (len) buf[p] = (char)pool_char(); break;
            case 1: if (len < GEN_MAX) { memmove(buf + p + 1, buf + p, len - p); buf[p] = (char)pool_char(); len++; } break;
            case 2: if (len) { memmove(buf + p, buf + p + 1, len - p - 1); len--; } break;
            case 3: if (len < GEN_MAX) buf[len++] = '='; break;
            case 4: if (len) len--; break;
            case 5: if (len) buf[p] = '='; break;
            case 6: /* the other alphabet's extra characters */
                for (size_t i = 0; i < len; i++) {
                    switch (buf[i]) {
                    case '+': buf[i] = '-'; break;
                    case '/': buf[i] = '_'; break;
                    case '-': buf[i] = '+'; break;
                    case '_': buf[i] = '/'; break;
                    default: break;
                    }
                }
                break;
            }
        }
        break;
    }
    }
    buf[len] = '\0';
    return len;
}

typedef struct {
    unsigned long accepted, refused;
} tally_t;

static bool same(const unsigned char *a, size_t al, const unsigned char *b, size_t bl)
{
    return (a == NULL) == (b == NULL) && (!a || (al == bl && memcmp(a, b, al) == 0));
}

static void report_once(int *budget, const char *what, const char *buf, size_t len)
{
    if ((*budget)-- <= 0) return;
    printf("    %s on input (%zu):", what, len);
    for (size_t i = 0; i < len; i++) printf(" %02x", (unsigned char)buf[i]);
    printf("\n");
}

#define ITERATIONS 400000UL

static void test_differential(void)
{
    printf("Differential, %lu generated inputs per decoder:\n", ITERATIONS);
    char buf[GEN_MAX + 1];
    char canon[GEN_MAX * 2];
    tally_t url = { 0, 0 }, ssh = { 0, 0 }, fpr = { 0, 0 };
    unsigned long url_bad = 0, std_bad = 0, nul_bad = 0, term_bad = 0, fp_bad = 0;
    int budget = 10;

    for (unsigned long it = 0; it < ITERATIONS; it++) {
        size_t len = generate(buf);

        /* ob_jws.c: (pointer, length), embedded NULs included */
        size_t ol = 0, nl = 0;
        unsigned char *o = old_b64url_decode(buf, len, &ol);
        unsigned char *d = str_b64_decode(buf, len, STR_B64_URL_UNPADDED, &nl);
        if (!same(o, ol, d, nl)) {
            url_bad++;
            report_once(&budget, "url: verdicts or bytes differ", buf, len);
        }
        if (d && d[nl] != '\0') term_bad++;
        if (d) url.accepted++; else url.refused++;
        free(o);
        free(d);

        /* ssh_key_policy.c: a C string, so the blob ends at its first NUL */
        o = old_ssh_b64_decode(buf, &ol);
        d = blob_b64_decode(buf, &nl);
        if (!same(o, ol, d, nl)) {
            std_bad++;
            report_once(&budget, "std: verdicts or bytes differ", buf, len);
        }
        if (d && d[nl] != '\0') term_bad++;
        if (d) ssh.accepted++; else ssh.refused++;
        free(d);

        /* The shared decoder over the whole buffer refuses any NUL in it */
        if (memchr(buf, '\0', len)) {
            d = str_b64_decode(buf, len, STR_B64_STD_PADDED, &nl);
            if (d) {
                nul_bad++;
                report_once(&budget, "std: an embedded NUL accepted", buf, len);
            }
            free(d);
        }

        /*
         * End to end through the real ssh_key_policy.c: the blob must be
         * fingerprinted exactly as its canonical re-encoding of what the old
         * decoder made of it -- or refused when the old decoder refused it.
         */
        char t1[64], f1[128], t2[64], f2[128];
        bool got = fingerprint(buf, t1, sizeof(t1), f1, sizeof(f1));
        bool want = false;
        if (o) {
            encode(o, ol, false, canon);
            want = fingerprint(canon, t2, sizeof(t2), f2, sizeof(f2));
        }
        if (got != want || (got && (strcmp(t1, t2) != 0 || strcmp(f1, f2) != 0))) {
            fp_bad++;
            report_once(&budget, "ssh_key_blob_fingerprint() differs", buf, len);
        }
        if (got) fpr.accepted++; else fpr.refused++;
        free(o);
    }

    CHECK(url_bad == 0, "url: %lu inputs where old and new differ", url_bad);
    CHECK(std_bad == 0, "std: %lu inputs where old and new differ", std_bad);
    CHECK(nul_bad == 0, "std: %lu inputs with a NUL accepted", nul_bad);
    CHECK(term_bad == 0, "%lu outputs not NUL-terminated", term_bad);
    CHECK(fp_bad == 0, "ssh_key_blob_fingerprint(): %lu inputs differ", fp_bad);
    printf("  url (ob_jws.c):          %lu accepted, %lu refused\n", url.accepted, url.refused);
    printf("  std (ssh_key_policy.c):  %lu accepted, %lu refused\n", ssh.accepted, ssh.refused);
    printf("  ssh_key_blob_fingerprint: %lu accepted, %lu refused\n", fpr.accepted, fpr.refused);
    /* A generator that only ever produced one verdict would prove nothing */
    CHECK(url.accepted > ITERATIONS / 10 && url.refused > ITERATIONS / 10,
          "url: both verdicts are well represented");
    CHECK(ssh.accepted > ITERATIONS / 10 && ssh.refused > ITERATIONS / 10,
          "std: both verdicts are well represented");
    CHECK(fpr.accepted > ITERATIONS / 50, "fingerprint: enough blobs get through");
}

/*
 * Every input of up to 5 characters over a reduced alphabet that holds each
 * class (data with and without low bits set, '=', both alphabets' extra
 * characters, whitespace, NUL, high bytes), then every second group after a
 * valid first one: all padding positions and tails, exhaustively.
 */
static void test_exhaustive(void)
{
    static const char ALPHA[] = "AQZgv+/-_= \0\x80\xff";
    const size_t na = sizeof(ALPHA) - 1;
    unsigned long n = 0, bad = 0;
    char buf[9];
    int budget = 10;

    printf("Exhaustive, up to 5 characters over %zu symbols, then 4 after \"Zm9v\":\n", na);
    for (size_t len = 0; len <= 5; len++) {
        size_t total = 1;
        for (size_t i = 0; i < len; i++) total *= na;
        for (size_t k = 0; k < total; k++) {
            size_t v = k;
            for (size_t i = 0; i < len; i++) { buf[i] = ALPHA[v % na]; v /= na; }
            buf[len] = '\0';
            size_t ol = 0, nl = 0;
            unsigned char *o = old_b64url_decode(buf, len, &ol);
            unsigned char *d = str_b64_decode(buf, len, STR_B64_URL_UNPADDED, &nl);
            if (!same(o, ol, d, nl)) { bad++; report_once(&budget, "url differs", buf, len); }
            free(o);
            free(d);
            o = old_ssh_b64_decode(buf, &ol);
            d = blob_b64_decode(buf, &nl);
            if (!same(o, ol, d, nl)) { bad++; report_once(&budget, "std differs", buf, len); }
            free(o);
            free(d);
            n++;
        }
    }
    /* And the padding positions in a second group, after a valid first one */
    for (size_t k = 0; k < na * na * na * na; k++) {
        size_t v = k;
        memcpy(buf, "Zm9v", 4);
        for (size_t i = 4; i < 8; i++) { buf[i] = ALPHA[v % na]; v /= na; }
        buf[8] = '\0';
        size_t ol = 0, nl = 0;
        unsigned char *o = old_b64url_decode(buf, 8, &ol);
        unsigned char *d = str_b64_decode(buf, 8, STR_B64_URL_UNPADDED, &nl);
        if (!same(o, ol, d, nl)) { bad++; report_once(&budget, "url differs", buf, 8); }
        free(o);
        free(d);
        o = old_ssh_b64_decode(buf, &ol);
        d = blob_b64_decode(buf, &nl);
        if (!same(o, ol, d, nl)) { bad++; report_once(&budget, "std differs", buf, 8); }
        free(o);
        free(d);
        n++;
    }
    printf("  %lu inputs\n", n);
    CHECK(bad == 0, "%lu exhaustive inputs where old and new differ", bad);
}

int main(void)
{
    test_cases();
    test_arguments();
    test_ssh_bound();
    test_exhaustive();
    test_differential();

    printf("\n%d checks, %d failed\n", tests_run, tests_failed);
    return tests_failed ? 1 : 0;
}
