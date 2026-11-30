/*
 * str_utils.h - String utility functions for Open Bastion
 *
 * Copyright (C) 2025 Linagora
 * License: AGPL-3.0
 */

#ifndef STR_UTILS_H
#define STR_UTILS_H

#include <stdbool.h>

/*
 * Trim leading and trailing whitespace from string in-place.
 * Returns pointer to trimmed string (may be offset from input).
 * Returns NULL if input is NULL.
 */
char *str_trim(char *str);

/*
 * Parse boolean value from string, distinguishing "recognised false" from
 * "unparseable" (issue #183).
 *
 * Recognised true:  "true", "yes", "1", "on"
 * Recognised false: "false", "no", "0", "off"
 *
 * On a recognised value, stores the result in *out and returns true.
 * On NULL, an empty string or any unrecognised value (typos such as "TRUE"
 * or "tru"), leaves *out untouched and returns false so the caller can treat
 * it as a hard configuration error instead of silently defaulting to false.
 *
 * Security: silently mapping an unrecognised value to false is fail-open for
 * keys such as verify_ssl. Callers handling security-relevant settings MUST
 * use this function rather than str_parse_bool().
 */
bool str_parse_bool_strict(const char *value, bool *out);

/*
 * Parse boolean value from string (lenient, legacy behaviour).
 * Returns true for: "true", "yes", "1", "on"
 * Returns false for: "false", "no", "0", "off", NULL, and any other value
 *
 * Prefer str_parse_bool_strict() whenever an unrecognised value must not be
 * silently treated as false.
 */
bool str_parse_bool(const char *value);

/*
 * True when a JSON string holds an embedded NUL. json-c decodes \u0000 into
 * the buffer and keeps the decoded length, while every C-string consumer --
 * strlen(), strcmp(), strdup() -- stops there, so the value read back is
 * shorter than the one the sender wrote. Callers that compare, store or
 * record such a value must refuse it rather than act on the truncated form.
 */
#ifdef JSON_C_VERSION
static inline bool str_json_has_embedded_nul(struct json_object *obj)
{
    if (!obj || !json_object_is_type(obj, json_type_string)) {
        return false;
    }
    const char *str = json_object_get_string(obj);
    return str && strlen(str) != (size_t)json_object_get_string_len(obj);
}

/*
 * Safely extract a string from a json-c object and duplicate it.
 * Returns NULL if the object is NULL, is not a JSON string, or holds an
 * embedded NUL. Caller must free the returned string.
 *
 * Note: Requires json-c to be included before using this function. obj is
 * not const: json_object_get_string() takes a non-const object (it may cache
 * a serialisation), and a cast would hide that.
 */
static inline char *str_json_strdup(struct json_object *obj)
{
    /* json_object_get_string() only returns NULL for a JSON null: it
     * serialises numbers, booleans, objects and arrays instead. A caller
     * expecting a string must never receive "0.5" or "true" as one. */
    if (!obj || !json_object_is_type(obj, json_type_string)) {
        return NULL;
    }

    const char *str = json_object_get_string(obj);
    if (!str) {
        return NULL;
    }
    /* json-c keeps an embedded NUL; strdup() would store only the part before
     * it, a value the portal never sent. */
    if (str_json_has_embedded_nul(obj)) {
        return NULL;
    }
    return strdup(str);
}

/*
 * Parse a JSON array of strings into a dynamically allocated string array.
 * Only string elements are copied; non-strings are skipped.
 * Returns the array on success (caller must free each element and the array),
 * NULL on failure or empty array.
 * Sets *out_count to the number of valid strings copied.
 */
static inline char **str_json_parse_string_array(const struct json_object *arr,
                                                  size_t max_count,
                                                  size_t *out_count)
{
    *out_count = 0;

    if (!arr || !json_object_is_type(arr, json_type_array)) {
        return NULL;
    }

    size_t count = json_object_array_length(arr);
    if (count > max_count) {
        count = max_count;
    }
    if (count == 0) {
        return NULL;
    }

    char **result = calloc(count + 1, sizeof(char *));
    if (!result) {
        return NULL;
    }

    size_t valid_count = 0;
    for (size_t i = 0; i < count; i++) {
        struct json_object *elem = json_object_array_get_idx(arr, i);
        /* Only accept string elements, skip non-strings. A string holding a
         * NUL byte is refused too: strdup() would silently shorten it, so
         * "admins\0-readonly" would become the group "admins". */
        if (elem && json_object_is_type(elem, json_type_string) &&
            !str_json_has_embedded_nul(elem)) {
            const char *str = json_object_get_string(elem);
            if (str) {
                result[valid_count] = strdup(str);
                if (result[valid_count]) {
                    valid_count++;
                }
            }
        }
    }

    if (valid_count == 0) {
        free(result);
        return NULL;
    }

    *out_count = valid_count;
    return result;
}
#endif

/*
 * Convert bytes to hex string using lookup table.
 * out must have space for at least (len * 2 + 1) bytes.
 */
static inline void str_bytes_to_hex(const unsigned char *bytes, size_t len,
                                     char *out)
{
    static const char hex_table[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2]     = hex_table[bytes[i] >> 4];
        out[i * 2 + 1] = hex_table[bytes[i] & 0x0f];
    }
    out[len * 2] = '\0';
}

/*
 * Base64url decode (RFC 4648 section 5).
 * input: base64url-encoded string
 * input_len: length of input (0 = use strlen)
 * out_len: output parameter for decoded length
 * Returns malloc'd buffer on success, NULL on failure.
 * Caller must free the returned buffer.
 */
unsigned char *str_base64url_decode(const char *input, size_t input_len, size_t *out_len);

/*
 * Whether `pin` is something CURLOPT_PINNEDPUBLICKEY can enforce:
 * "sha256//<base64 of 32 bytes>" or the path of a DER/PEM public key, several
 * separated by ';'. Returns 1 if valid, 0 otherwise. Every portal client
 * refuses to run with an invalid pin rather than run unpinned (#47, #332).
 */
int str_cert_pin_valid(const char *pin);

/*
 * The one user-name grammar of Open Bastion: ^[a-z_][a-z0-9_.-]{0,31}$.
 * Every component that writes, resolves or stores a user name uses this
 * function (the shell scripts carry the same regular expression, kept in step
 * by tests/test_ob_username_grammar.sh).
 *
 * The leading [a-z_] keeps "." and ".." out, and '/' is never accepted, so a
 * valid name is a safe single path component. Bytes are compared as ASCII,
 * independent of the locale of the calling process.
 */
#define OB_USERNAME_MAX 32
bool ob_valid_username(const char *name);

#endif /* STR_UTILS_H */
