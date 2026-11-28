/*
 * str_utils.c - String utility functions for Open Bastion
 *
 * Copyright (C) 2025 Linagora
 * License: AGPL-3.0
 */

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

#include "str_utils.h"

char *str_trim(char *str)
{
    if (!str) return NULL;

    /* Trim leading whitespace */
    while (isspace((unsigned char)*str)) str++;

    if (*str == '\0') return str;

    /* Trim trailing whitespace */
    char *end = str + strlen(str) - 1;
    while (end > str && isspace((unsigned char)*end)) end--;
    end[1] = '\0';

    return str;
}

bool str_parse_bool_strict(const char *value, bool *out)
{
    if (!value || !out) return false;

    if (strcmp(value, "true") == 0 ||
        strcmp(value, "yes") == 0 ||
        strcmp(value, "1") == 0 ||
        strcmp(value, "on") == 0) {
        *out = true;
        return true;
    }

    if (strcmp(value, "false") == 0 ||
        strcmp(value, "no") == 0 ||
        strcmp(value, "0") == 0 ||
        strcmp(value, "off") == 0) {
        *out = false;
        return true;
    }

    /* Unrecognised (empty string, "TRUE", "tru", ...): not a boolean. */
    return false;
}

bool str_parse_bool(const char *value)
{
    bool result = false;

    /* Legacy lenient behaviour: anything unrecognised is false. */
    (void)str_parse_bool_strict(value, &result);

    return result;
}

/*
 * Base64 decoding tables. Each entry holds the character's value PLUS ONE, so
 * the zero every unlisted entry gets means "not in the alphabet": a lookup
 * minus one is -1 for any byte outside it, '=' and NUL included. Designated
 * initialisers only, no GNU range, so any C99 compiler builds it.
 */
#define B64_COMMON_ALPHABET                                                   \
    ['A'] = 1,  ['B'] = 2,  ['C'] = 3,  ['D'] = 4,  ['E'] = 5,  ['F'] = 6,    \
    ['G'] = 7,  ['H'] = 8,  ['I'] = 9,  ['J'] = 10, ['K'] = 11, ['L'] = 12,   \
    ['M'] = 13, ['N'] = 14, ['O'] = 15, ['P'] = 16, ['Q'] = 17, ['R'] = 18,   \
    ['S'] = 19, ['T'] = 20, ['U'] = 21, ['V'] = 22, ['W'] = 23, ['X'] = 24,   \
    ['Y'] = 25, ['Z'] = 26, ['a'] = 27, ['b'] = 28, ['c'] = 29, ['d'] = 30,   \
    ['e'] = 31, ['f'] = 32, ['g'] = 33, ['h'] = 34, ['i'] = 35, ['j'] = 36,   \
    ['k'] = 37, ['l'] = 38, ['m'] = 39, ['n'] = 40, ['o'] = 41, ['p'] = 42,   \
    ['q'] = 43, ['r'] = 44, ['s'] = 45, ['t'] = 46, ['u'] = 47, ['v'] = 48,   \
    ['w'] = 49, ['x'] = 50, ['y'] = 51, ['z'] = 52, ['0'] = 53, ['1'] = 54,   \
    ['2'] = 55, ['3'] = 56, ['4'] = 57, ['5'] = 58, ['6'] = 59, ['7'] = 60,   \
    ['8'] = 61, ['9'] = 62

static const unsigned char b64_std_table[256] = {
    B64_COMMON_ALPHABET, ['+'] = 63, ['/'] = 64,
};

static const unsigned char b64_url_table[256] = {
    B64_COMMON_ALPHABET, ['-'] = 63, ['_'] = 64,
};

#undef B64_COMMON_ALPHABET

unsigned char *str_b64_decode(const char *in, size_t inlen, str_b64_mode_t mode,
                              size_t *outlen)
{
    if (!in || !outlen) return NULL;

    const unsigned char *s = (const unsigned char *)in;
    const unsigned char *t =
        mode == STR_B64_URL_UNPADDED ? b64_url_table : b64_std_table;
    size_t body; /* characters decoded as full 4-character groups */
    size_t tail; /* data characters of the last, partial group: 0, 2 or 3 */

    switch (mode) {
    case STR_B64_STD_PADDED:
        if (inlen % 4 != 0) return NULL;
        /*
         * One '=' as the last character, or two as the last two, make the
         * last group a partial one of 3 or 2 data characters. Those padding
         * characters are never looked up; any other '=' (in the body, before
         * the last two, a third or fourth one) goes through the table and is
         * refused there.
         *
         * `inlen >= 4` is what keeps s[inlen - 2] and the 4-character slot
         * of the last group (body = inlen - 4) inside the buffer. The % 4
         * return above implies it, but the guard must not depend on that:
         * relaxing the length rule later would otherwise read before `in`.
         */
        body = inlen;
        tail = 0;
        if (inlen >= 4 && s[inlen - 1] == '=') {
            tail = s[inlen - 2] == '=' ? 2 : 3;
            body = inlen - 4;
        }
        break;
    case STR_B64_URL_UNPADDED:
        tail = inlen % 4;
        if (tail == 1) return NULL;
        body = inlen - tail;
        break;
    default:
        return NULL;
    }

    unsigned char *out = malloc(body / 4 * 3 + (tail ? tail - 1 : 0) + 1);
    if (!out) return NULL;

    size_t i = 0, o = 0;
    for (; i < body; i += 4) {
        int a = t[s[i]] - 1;
        int b = t[s[i + 1]] - 1;
        int c = t[s[i + 2]] - 1;
        int d = t[s[i + 3]] - 1;
        if ((a | b | c | d) < 0) goto bad;
        out[o++] = (unsigned char)((a << 2) | (b >> 4));
        out[o++] = (unsigned char)(((b << 4) | (c >> 2)) & 0xff);
        out[o++] = (unsigned char)(((c << 6) | d) & 0xff);
    }

    if (tail) {
        int a = t[s[i]] - 1;
        int b = t[s[i + 1]] - 1;
        int c = tail == 3 ? t[s[i + 2]] - 1 : 0;
        if ((a | b | c) < 0) goto bad;
        /* The bits past the last whole byte: the low 4 of b, or 2 of c */
        if (mode == STR_B64_URL_UNPADDED
            && (tail == 2 ? (b & 0x0f) : (c & 0x03)) != 0) {
            goto bad;
        }
        out[o++] = (unsigned char)((a << 2) | (b >> 4));
        if (tail == 3) {
            out[o++] = (unsigned char)(((b << 4) | (c >> 2)) & 0xff);
        }
    }

    out[o] = '\0';
    *outlen = o;
    return out;

bad:
    free(out);
    return NULL;
}

/*
 * Security: Validate certificate pin format (fixes #47)
 * Valid formats:
 * - sha256//base64hash (44 chars of base64 after sha256//)
 * - Path to DER or PEM file (starts with / or .)
 * Multiple pins can be separated by ';'
 * Returns 1 if valid, 0 if invalid
 *
 * Here rather than in ob_client.c because every portal client checks it: the
 * PAM module (config.c and ob_client.c), the NSS module and ob-cert-daemon
 * (#332).
 */
int str_cert_pin_valid(const char *pin)
{
    if (!pin || !*pin) {
        return 0;
    }

    /* Work on a copy to handle multiple pins */
    char *pin_copy = strdup(pin);
    if (!pin_copy) {
        return 0;
    }

    int valid = 1;
    char *saveptr = NULL;
    char *token = strtok_r(pin_copy, ";", &saveptr);

    while (token && valid) {
        /* Skip leading whitespace */
        while (*token == ' ') token++;

        /* Strip trailing whitespace */
        size_t token_len = strlen(token);
        while (token_len > 0 && token[token_len - 1] == ' ') {
            token[token_len - 1] = '\0';
            token_len--;
        }

        if (strncmp(token, "sha256//", 8) == 0) {
            /* SHA256 hash format: "sha256//" followed by base64 of 32 bytes
             * Standard base64 encoding of 32 bytes is 44 characters (with padding);
             * we also accept 43-character encodings when the trailing padding is omitted.
             */
            const char *hash = token + 8;
            size_t len = strlen(hash);
            /* Accept standard base64 length for 32 bytes (44 chars) and the
             * no-padding variant (43 chars). Only the standard base64 alphabet
             * (+ and /, not - or _) is allowed by the character check below.
             */
            if (len < 43 || len > 44) {
                valid = 0;
            } else {
                /* Validate base64 characters */
                for (size_t i = 0; i < len && valid; i++) {
                    char c = hash[i];
                    if (!((c >= 'A' && c <= 'Z') ||
                          (c >= 'a' && c <= 'z') ||
                          (c >= '0' && c <= '9') ||
                          c == '+' || c == '/' || c == '=')) {
                        valid = 0;
                    }
                }
            }
        } else if (token[0] == '/' || token[0] == '.') {
            /* File path - check if it looks like a valid path */
            /* Basic check: not empty after prefix, no control characters */
            if (strlen(token) < 2) {
                valid = 0;
            } else {
                for (const char *p = token; *p && valid; p++) {
                    if ((unsigned char)*p < 32) {
                        valid = 0;
                    }
                }
            }
        } else {
            /* Unknown format */
            valid = 0;
        }

        token = strtok_r(NULL, ";", &saveptr);
    }

    free(pin_copy);
    return valid;
}

bool ob_valid_username(const char *name)
{
    if (!name || !((name[0] >= 'a' && name[0] <= 'z') || name[0] == '_')) {
        return false;
    }
    for (size_t i = 1; name[i]; i++) {
        char c = name[i];
        if (i == OB_USERNAME_MAX) {
            return false;
        }
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
              c == '_' || c == '.' || c == '-')) {
            return false;
        }
    }
    return true;
}
