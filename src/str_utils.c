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
