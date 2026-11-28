/*
 * ob_response_test.h - Compare two ob_response_t field by field.
 *
 * Shared by the tests that check that two ways of reading a portal answer
 * give the same response (#479): the string parser against the tree parser,
 * and a signed answer through the client against the string parser on its
 * text. One copy, so the two cannot drift into checking different fields.
 *
 * Every field of ob_response_t (include/ob_client.h) is compared. A field
 * added there must be added here too.
 *
 * Copyright (C) 2026 Linagora
 * License: AGPL-3.0
 */

#ifndef OB_RESPONSE_TEST_H
#define OB_RESPONSE_TEST_H

#include <stdbool.h>
#include <stddef.h>
#include <string.h>

#include "ob_client.h"

static inline bool ob_test_same_str(const char *a, const char *b)
{
    return (!a && !b) || (a && b && strcmp(a, b) == 0);
}

/* Same strings in the same order; an empty list is NULL on both sides. */
static inline bool ob_test_same_list(char *const *a, size_t na,
                                     char *const *b, size_t nb)
{
    if (na != nb || (!a) != (!b)) return false;
    for (size_t i = 0; i < na; i++) {
        if (!ob_test_same_str(a[i], b[i])) return false;
    }
    return true;
}

static inline bool ob_test_same_response(const ob_response_t *a,
                                         const ob_response_t *b)
{
    return a->authorized == b->authorized
        && ob_test_same_str(a->user, b->user)
        && ob_test_same_list(a->groups, a->groups_count,
                             b->groups, b->groups_count)
        && ob_test_same_list(a->managed_groups, a->managed_groups_count,
                             b->managed_groups, b->managed_groups_count)
        && ob_test_same_str(a->reason, b->reason)
        && a->expires_in == b->expires_in
        && a->active == b->active
        && ob_test_same_str(a->scope, b->scope)
        && ob_test_same_str(a->gecos, b->gecos)
        && ob_test_same_str(a->shell, b->shell)
        && ob_test_same_str(a->home, b->home)
        && a->permissions.sudo_allowed == b->permissions.sudo_allowed
        && a->permissions.sudo_nopasswd == b->permissions.sudo_nopasswd
        && a->has_permissions == b->has_permissions
        && ob_test_same_str(a->bastion_voucher, b->bastion_voucher)
        && a->bastion_voucher_expires_in == b->bastion_voucher_expires_in
        && a->offline.enabled == b->offline.enabled
        && a->offline.ttl == b->offline.ttl
#ifdef ENABLE_DESKTOP_SSO  /* Desktop SSO features only: see CONTRIBUTING.md */
        && ob_test_same_str(a->offline.verifier, b->offline.verifier)
#endif /* ENABLE_DESKTOP_SSO */
        && a->has_offline == b->has_offline;
}

#endif /* OB_RESPONSE_TEST_H */
