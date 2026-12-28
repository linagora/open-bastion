# OIDC Device Authorization - RFC 8628

This plugin implements [RFC 8628 - OAuth 2.0 Device Authorization Grant](https://www.rfc-editor.org/rfc/rfc8628)
for LemonLDAP::NG.

## Features

- **Device code endpoint** (`/oauth2/device`): issues device and user codes
- **User verification page** (`/device`): portal page for users to enter the
  device code and approve/deny
- **Device code grant type** on the token endpoint
  (`urn:ietf:params:oauth:grant-type:device_code`)
- **PKCE support** for additional security
- **Configurable** expiration, polling interval, user code length and
  invalid-code lockout

## Requirements

- LemonLDAP::NG >= 2.24.0
- OIDC issuer must be enabled

## Installation

With `lemonldap-ng-store` _(LLNG >= 2.25.0)_ or [linagora-lemonldap-ng-store](../../README.md#installation-with-debian-packages):

```bash
sudo lemonldap-ng-store install oidc-device-authorization
```

Manually: copy `lib/` and `portal-templates/` into the appropriate directories,
copy `manager-overrides/` into `/etc/lemonldap-ng/manager-overrides.d/`,
add `::Plugins::OIDCDeviceAuthorization` to `customPlugins`, and run
`llng-build-manager-files`.

## Configuration

### OIDC Service Settings

In the Manager under **OpenID Connect Service** > **Device Authorization**:

| Parameter                                       | Default | Range   | Description                                                      |
| ----------------------------------------------- | ------- | ------- | ---------------------------------------------------------------- |
| `oidcServiceDeviceAuthorizationExpiration`      | `600`   | 60-3600 | Device code TTL (seconds)                                        |
| `oidcServiceDeviceAuthorizationPollingInterval` | `5`     | 1-60    | Min polling interval (seconds)                                   |
| `oidcServiceDeviceAuthorizationUserCodeLength`  | `8`     | 8-20    | User code length                                                 |
| `oidcServiceDeviceAuthorizationMaxFailures`     | `5`     | 0-100   | Invalid codes a session may submit before lockout (0 = disabled) |
| `oidcServiceDeviceAuthorizationLockoutDelay`    | `300`   | 30-3600 | How long that lockout lasts (seconds)                            |

The user code length has a floor of 8 for a reason: over the 20-character
alphabet of RFC 8628 section 6.1 that is ~34 bits of entropy, above the 20 bits
the RFC asks for. A code of 5 characters would leave 3.2 M candidates,
brute-forceable inside the code TTL.

The lockout is per SSO session and independent of CrowdSec: after
`MaxFailures` invalid codes, that session cannot submit any code — valid ones
included — for `LockoutDelay` seconds. Only the end of that window clears the
counter; a valid code, or one already used, does not restore the budget in
between. CrowdSec, when configured, still gets an alert per invalid code
(`llng/device-auth-bruteforce` scenario) and adds IP-level protection.

### Per-RP Settings

| Parameter                                       | Default | Description                                   |
| ----------------------------------------------- | ------- | --------------------------------------------- |
| `oidcRPMetaDataOptionsAllowDeviceAuthorization` | `0`     | Enable Device Authorization Grant for this RP |

## Who may approve an enrollment

`oidcRPMetaDataOptionsAllowDeviceAuthorization` is a **boolOrExpr**, not a
plain flag, and the difference matters:

- `0` — the RP cannot use the device grant at all.
- `1` — the grant is enabled **and any authenticated user may approve (or deny)
  an enrollment for this RP**. There is no further check: whoever holds an SSO
  session and a pending user code becomes the identity behind the enrolled
  device.
- _an expression_ — the grant is enabled and the expression is evaluated,
  against the approving user's session, on every approve and deny.

**Enrolling a device is granting it an identity, so the expression form is the
recommended configuration.** For example, restricting approval to a group:

```
oidcRPMetaDataOptionsAllowDeviceAuthorization = $groups =~ /\bdeviceadmins\b/
```

### The OIDC service rule

The global activation rule of the OIDC service (`issuerDBOpenIDConnectRule`)
is evaluated on the approving user too: on every approve and deny, and again
before tokens are issued. A refusal leaves the code pending; at token time the
device gets `access_denied` and the device code is consumed. As for the access
rule below, `$ip` and `$ENV{...}` describe the device at that point.

### The RP access rule

The RP's own access rule (`oidcRPMetaDataOptionsRule`) is also evaluated on
the approving user, whatever the setting above: on every approve and deny, and
again before tokens are issued. It sees `$_oidc_grant_type` = `device_code`.
When it refuses the user on the verification page, the code stays pending. When
it refuses at token time, the device gets `access_denied` and the device code
is consumed.

At token time the rule reads the approver's stored SSO session, but the request
comes from the device: `$ip`, `$ENV{...}` and `inSubnet()` describe the device,
not the approver's browser.

### The required authentication level

The RP's required authentication level (`oidcRPMetaDataOptionsAuthnLevel`, or
`defaultAuthnLevel`) applies to the approver too, when approving (denying does
not require it) and again before tokens are issued. When the session is below
it, the code stays pending and, if `upgradeSession` is enabled, the user is sent
to the session upgrade page, then back to the prefilled form to submit it again.
Otherwise the approval is refused. At token time, the device gets
`access_denied` and the device code is consumed. As for the access rule, an
expression that uses `$ip` or `$ENV{...}` describes the device at that point.

### The verification form

The form token is valid once, and only in the SSO session that displayed
`/device`. A client that submits the form itself must fetch the page first with
the same session cookie, and send `action=approve` or `action=deny`: there is no
default.

### Restricting the verification page itself

The expression above governs the decision. You can also keep unauthorized
users away from the `/device` page entirely, with a `locationRules` entry on
the **portal's own virtual host** — the portal runs itself through the handler,
so its vhost rules apply to portal paths:

```
Virtual Hosts > auth.example.com > Access rules
    ^/device   ->   $groups =~ /\bdeviceadmins\b/
    default    ->   accept
```

> **The rule must not be anchored at the end.** Access rules are matched
> against `REQUEST_URI`, **query string included**, so `^/device$` would not
> match `/device?user_code=ABCD-EFGH` — the very URL RFC 8628's
> `verification_uri_complete` sends users to. Write `^/device`.

A `locationRules` entry alone is a coarse gate (it hides the page); the
per-RP expression is the one evaluated at decision time, for every RP. Use
both.

## Refresh tokens

With the `offline_access` scope and `oidcRPMetaDataOptionsAllowOffline`, the
device gets an offline refresh token. It lasts
`oidcRPMetaDataOptionsOfflineSessionExpiration`, else
`oidcServiceOfflineSessionExpiration`, whatever becomes of the approver's SSO
session. Otherwise, `oidcRPMetaDataOptionsRefreshToken` gives an online refresh
token, which ends with that session.

`oidcRPMetaDataOptionsRule` is not evaluated again when an offline refresh token
is used, as with the authorization code flow: a user who loses access to the
relying party, but still exists, keeps the offline access until the token
expires.

Plugins can add data to the refresh token, or refuse it, with the
`oidcGenerateRefreshToken` hook. If one refuses it, the device gets
`server_error` and no token, and has to be approved again.

## Logging and audit

The plugin never logs a user code that can still be approved, and never stores
one in cleartext. The
lookup record is addressed by `hmac_sha256_hex(user_code, key)` — keyed with
the portal secret, because a bare digest of an 8-character code over a
20-character alphabet is invertible in seconds by anyone who can list session
ids. The same index is what the debug and info lines carry.

With no `key` configured the index degrades to the bare digest, and the plugin
warns once that it has.

The audit log (`ISSUER_OIDC_DEVICE_AUTH_*`) records the submitted code on
approve and deny, which is what ties an enrollment to the admin who authorized
it and where the code is already spent. The records emitted while a code is
still live — `INITIATED`, `INVALID_CODE`, `SERVICE_DENIED`, `RULE_DENIED`,
`RP_RULE_DENIED`, `LEVEL_REQUIRED`, `LEVEL_DENIED`, and `TOKEN_GRANTED` where only
the device code is known — carry `user_code_hash`, the index, instead.

`LEVEL_REQUIRED` means that the user was sent to the session upgrade, the code
staying pending; `LEVEL_DENIED` that the approval or the token exchange was
refused because the level was too low.

## See Also

- [RFC 8628 - OAuth 2.0 Device Authorization Grant](https://www.rfc-editor.org/rfc/rfc8628)
- [oidc-device-organization plugin](../oidc-device-organization/README.md): tokens that
  identify the enrolled device rather than the approving admin
