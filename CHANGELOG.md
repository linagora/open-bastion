# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- The HTML documentation is published with the Pages site, at
  <https://linagora.github.io/open-bastion/doc/>, next to the package
  repository. The pages are built from the tagged commit, so a backport
  tag republishes that branch's manual under the same URL, as it
  republishes the packages. No page loads a script from a third-party CDN.

### Changed

- The LemonLDAP::NG plugins require LemonLDAP::NG 2.24.0 or later: 2.23 is not
  an LTS release.

### Fixed

- `libnss_openbastion` reloads the server token, and asks the portal again,
  only when the answer is a trusted 401 (the portal says the credential is no
  longer accepted) and the reloaded token differs from the one sent. A portal
  outage no longer waits two `timeout` per lookup, and a 5xx or an answer that
  did not verify is not retried with a stale credential (#447).
- The quick start and the Docker demos that follow the latest portal image
  enrol again with LemonLDAP::NG 2.24, which refuses a client assertion whose
  audience is neither the issuer nor an endpoint under the issuer or the
  portal URL. Their portal now declares the issuer the hosts use.
- The offline refresh token of a device approved by a user lasts
  `oidcServiceOfflineSessionExpiration`, or the value set on the relying
  party, as with the authorization code flow. It expired with the SSO session
  of the approver, and the device had to be approved again (#516). See
  UPGRADE-NOTES.
- Refresh tokens issued by the device authorization grant go through the
  `oidcGenerateRefreshToken` hook and write the `ISSUER_OIDC_REFRESH_TOKEN`
  audit record, as in the other flows. If the token cannot be created, the
  device gets `server_error` instead of a response without it (#518). See
  UPGRADE-NOTES.

### Security

- **Breaking:** The device authorization grant now evaluates the relying
  party's access rule (`oidcRPMetaDataOptionsRule`) on the approver, at
  approval and before tokens are issued, and requires the RP's authentication
  level (`oidcRPMetaDataOptionsAuthnLevel`) from them, offering a session
  upgrade. Neither was checked at all. See UPGRADE-NOTES.
- **Breaking:** The device authorization grant ignored the global activation
  rule of the OIDC service (`issuerDBOpenIDConnectRule`): a user it refused
  could approve a device and get tokens through it. The approver must now
  satisfy it, at approval and before tokens are issued (#507). See
  UPGRADE-NOTES.
- The `oidc-device-authorization` plugin wrote a `user_code` that could still be
  approved, in cleartext, in the `ISSUER_OIDC_DEVICE_AUTH_RULE_DENIED` audit
  record. It now carries `user_code_hash`. The CrowdSec alert for an invalid
  code quoted what was submitted, possibly a valid code with a typo; it no
  longer does.
- The device verification form (`POST /device`) accepted any one-time token of
  the portal, including one from the anonymous login form, and approved when no
  action was given. A page the attacker controls could make a logged-in user
  approve a device. The token is now bound to the SSO session that displayed
  the form, and the action must be explicit (GHSA-p2hr-w993-4p9r). See
  UPGRADE-NOTES.

## [0.8.0] - 2026-12-21

### Added

- "Conditions of employment" in *Security features* (`doc/security.rst`):
  CE01–CE22, how to verify each on the target and what stays unprotected
  without it. The setup scripts, `ob-portal-prerequisites.txt` and
  `ob-builder`'s per-deployment `PORTAL-CHECKLIST-<role>.md` point there.
- `ob-bastion-setup --enable-authorized-keys-file`: under maximum security,
  `~/.ssh/authorized_keys` comes back for the members of the
  `open-bastion-authorized-keys` group only, through a `Match Group` drop-in,
  so service accounts can keep their keys there. A session key that is not
  the account's `key_fingerprint` is still refused (#358). `ob-builder`
  offers it for a `max-security` bastion or standalone
  (`enable_authorized_keys_file`, off by default, refused with any other
  scenario) and passes it to the setup from the shell installer and the
  Ansible role.
- Test runs can produce JUnit reports for certification:
  `tests/run-tests-junit.sh` writes `ctest.xml` for the C tests and
  `shell-tests.xml` for the `tests/test_ob_*.sh` suites, both naming the
  commit and carrying the time of the run. CI uploads them on every run, and
  each release attaches them to the GitHub release next to the packages,
  with `MANIFEST.txt` and `SHA256SUMS` pinning the complete set of published
  artifacts (#428).
- ob-builder: a role can enrol with another relying party than `client_id`,
  through a `roles:` block in the config (its `client_id`, and its
  `embedded_client_secret` with `client_secret_mode: embedded`) or, with
  several roles, the questionnaire. One JWKS is fetched per relying party, and
  each installer and Ansible role carries its own role's, so bastions and
  backends on two RPs no longer need `response_signing = off` (#371).
- ob-builder: `ob_sso_jwks_fetch: true` makes the generated Ansible role fetch
  the JWKS of each host's `ob_client_id` from the controller at play time,
  instead of deploying the build-time one: no rebuild after a portal key
  rotation, and a per-group `ob_client_id` gets its own keys.
  `ob_sso_jwks_fetch_sha256` pins it; an `http://` URL or a private key is
  refused. The role now checks every JWKS with
  `ob-verify-response check-jwks --anchor` before it replaces the host's
  (#371).
- Each release now ships a CycloneDX SBOM per `.deb` and per distribution
  (bookworm, trixie, noble), next to the packages, to feed a vulnerability
  scanner such as grype. It lists what the package pulls in once installed,
  and is produced by `docker-sbom/generate-sbom.sh`. `open-bastion-desktop`
  has none, its greeter `lightdm-webkit2-greeter` being in none of those
  archives, and neither has the debug symbols package. The release's `.deb`
  files are now suffixed with their distribution's codename
  (`open-bastion_0.7.0_amd64-bookworm.deb`), as all three were uploaded under
  the same name (#277).
- The HTML documentation now carries the documentation of the four LLNG
  plugins (`pam-access`, `ssh-ca`, `oidc-device-authorization`,
  `oidc-device-organization`): a new "LLNG plugins" reference renders the
  `README.md` of each from `llng/plugins/`, through myst-parser, and the
  administrator guide links to it. `python3-myst-parser` is a new
  build-dependency of the Debian packages; the man pages still build without
  it (#388).
- ob-builder: under maximum security, the generated Ansible role can play
  a host again after the run that deployed it. `ansible_become_token_cmd` names a
  command the controller runs each time `sudo` asks for a password,
  typically `llng --llng-server sso.example.com pam_token`, and `sudo` gets
  the token it prints (become method `ob_sudo_sso`, shipped with the role):
  each elevation goes through the SSO under the name of the person running
  the play, who must be `ansible_user`, as the scenario intends. Such a host
  is not enrolled again. The role's `openbastion.conf` now names the server
  token file itself, so `sudo` keeps working on a locked host played again,
  instead of losing it until the setup puts it back. Without the option it
  is still skipped with a warning (#377).
- ssh-ca, pam-access: the SSH CA administration page shows when and on which
  host each certificate was last used, and filters and sorts on it: never
  used, used in the last hour, day or 30 days, or idle for longer. pam-access
  records the use when `/pam/authorize` or `/pam/verify` matches the
  certificate's fingerprint, at most once per certificate every
  `pamAccessSshCertUseInterval` seconds (300; 0 turns it off). Re-signing a
  key keeps the replaced certificate, with the status `superseded`, instead
  of deleting it; `sshCaCertHistoryMax` (50 per user) and
  `sshCaCertHistoryRetention` (30 days after expiry) bound that history
  (#455).
- ssh-ca, pam-access: the SSH CA private key can stay in OpenBao. With
  `sshCaSigner = openbao`, `/ssh/sign` and the `/pam/bastion-cert` hops are
  signed by the SSH secrets engine of OpenBao (AppRole authentication,
  `sshCaOpenBao*` parameters), and only the CA public key stays pinned in
  `sshCaKeyRef`. LLNG still sets the principals, the validity and
  `source-address`, and checks every certificate OpenBao returns against the
  request: signing CA, certified key, principals, key ID, critical options,
  extensions, validity and serial. A misconfigured role cannot produce a
  broader certificate. OpenBao chooses the serial: it is recorded in decimal
  and revoked through the KRL as before, and the `/ssh/sign` key ID ends with
  a random nonce instead of the serial. There is no fallback to a local key:
  when OpenBao is unavailable, `/ssh/sign` answers 503 and
  `/pam/bastion-cert` 500. `sshCaOpenBaoUrl` must be `https://` unless
  `sshCaOpenBaoAllowHttp` is set (test benches), and the plugin warns when
  `sshCaOpenBaoSecretIdFile` is readable by group or others.
  `sshCaSigner = local`, the default, is unchanged (#476).

### Changed

- NSS: the default `cache_ttl` of `nss_openbastion.conf` is 900 seconds
  instead of 300, in the module and in what the setup writes. `ob-heartbeat`
  refreshes the entries of the session users every five minutes, once past
  half their TTL; at 300, a record could still expire between two runs and
  leave an idle session unresolvable. A rerun of the setup keeps a valid
  value the administrator chose, raises the 300 every previous setup wrote,
  and replaces a value outside 0 to 86400 with a warning (#493).

- ssh-ca, pam-access: the `serial` field of the `/ssh/sign` and
  `/pam/bastion-cert` responses is a decimal string with both signers. It was
  a JSON number with the local signer, and local serials (about 1.8e18)
  already exceed what a client that parses numbers as doubles, such as
  JavaScript, holds exactly (#476).
- User names may contain a dot (`john.doe`). The PAM module and the NSS module
  refused them while `ob-cert-daemon` and the session recorder accepted them,
  so such a user got a certificate but could not log in. Every component now
  applies the same grammar, `^[a-z_][a-z0-9_.-]{0,31}$`; see the
  [security reference](doc/references/security-reference.rst) (#449).
- `ob-post-upgrade` adds the missing `%t %k` to the `AuthorizedPrincipalsCommand`
  line of a pre-0.7.0 sshd drop-in and reloads sshd, instead of refusing.
- The files `ob-bastion-setup` generates (`openbastion.conf`, the PAM stacks,
  the sshd drop-ins, `nss_openbastion.conf`, `ssh-proxy.conf`, the session
  recorder configuration, the sudoers rule) no longer carry the date of the run
  that wrote them. A rerun that changes nothing now leaves them identical
  instead of rewriting all of them, so a replay no longer alters a host's
  configuration. Ansible recaps still count the setup task as changed, since it
  runs on every play to apply a package upgrade.
- ob-builder: under maximum security, a locked host played again keeps the
  `openbastion.conf` its setup wrote. The role deploys its staging
  configuration only to the run that also runs the setup; a play that stopped
  in between (dropped connection, Ctrl-C, a token that ran out) used to leave
  the host with a configuration under which certificate logins failed, and
  nothing left on it could become root to repair it (#377).
- Request signing is cheaper. The PAM module's portal client prepares its
  HMAC-SHA256 once, when it is created, instead of having OpenSSL look the
  algorithm up again on every `/pam/` call. Signatures and fingerprints are
  unchanged, byte for byte (#482, #483).
- SSH key blobs and the portal's signed answers are decoded faster; nothing
  changes for users (#480, #481).

### Removed

- The French EBIOS Risk Manager security study (`doc/security/`, twelve pages)
  and its consistency check (`tests/test_ob_ebios_matrices.sh`,
  `tests/ebios_matrix_check.py`). The risk analysis is maintained outside this
  repository; the conditions of employment an operator needs are in *Security
  features*, and the design documentation the study duplicated was already in
  `doc/references/`. The `open-bastion-doc` package no longer ships those
  pages.

### Fixed

- NSS: a user could log in but stay unresolvable by uid for up to
  `cache_ttl`. `ob-login-shell` refused them with `cannot resolve your
  account`, and an outgoing `ssh` said `No user exists for uid`. A root
  process that had started before `cache_ttl` was raised deleted the
  per-uid cache entry while the per-name one stayed valid, and nothing put
  it back. A root lookup by name now restores it, with the write time of
  the per-name entry. The two entries of one portal answer carry the same
  write time. A numeric value of `nss_openbastion.conf` outside its range,
  such as `cache_ttl = 172800`, is now reported in syslog instead of being
  silently ignored. A store writes the per-name entry first and a drop
  removes the per-uid one first, so that a drop racing with a store of the
  same user cannot leave the per-name entry alone. Other races are repaired
  by the next root lookup by name (#493).
- `ob-heartbeat` keeps the users of the open sessions resolvable: after each
  heartbeat it looks each of them up as root, with `OB_NSS_REFRESH_AHEAD=1`.
  The NSS module then asks the portal again for a record past half of its
  `cache_ttl`, so an idle session no longer loses its identity when its
  cache entry expires. If the portal does not answer, the record is still
  served. If the portal no longer knows the name, the record is dropped.
  `ob-heartbeat.service` may now write `/var/cache/nss_llng`. These lookups
  do not depend on `report_sessions` and cover every session user
  (`max_reported_sessions` only bounds the report). They stop after 60
  seconds (`OB_HEARTBEAT_NSS_BUDGET`), in random order, with a warning that
  counts the users not looked up. They also run after a failed heartbeat,
  without `OB_NSS_REFRESH_AHEAD`; the exit status stays the heartbeat's
  (#493).
- Documentation: `lemonldap-ng-store` and the default `Autoloader` come with
  LemonLDAP::NG 2.25, not 2.24, which only brings fixes over 2.23. The
  plugin READMEs, the installation guide and the quick start now say 2.25.0.
- oidc-device-authorization, oidc-device-organization: the tests pass with
  LemonLDAP::NG 2.24, whose form tokens are now `<time>_<hexadecimal>`.
- ssh-ca: on LemonLDAP::NG 2.23, a JSON answer holding a non-ASCII value,
  such as a principal or key ID built from `José`, was sent as Latin-1 under
  `charset=utf-8`, and a character above U+00FF made the answer fail. Every
  ssh-ca JSON answer now goes through a helper that sends the strings as
  UTF-8 bytes when the core does not encode them itself (#490).
- `ob-bastion-setup`, `ob-uninstall`, `ob-post-upgrade`: a `cmd | grep -q`
  test under `pipefail` could answer "no" when the line was there, because
  `grep -q` stops reading at the first match and the command upstream may
  then die of `SIGPIPE`. The setup could leave `atd` unmasked or keep the
  ssh-proxy configuration, the uninstaller keep its own timer drop-ins, and
  the upgrade check report a fixed `AuthorizedPrincipalsCommand` as wrong.
  These tests now read from a process substitution (ShellCheck SC2337).
- pam-access, ssh-ca: the portal buttons that copy the PAM token and the SSH
  certificate did nothing when the portal was served over plain HTTP. They
  now work there too (#451).
- pam-access: a malformed request to `/pam/authorize`, `/pam/verify`,
  `/pam/userinfo`, `/pam/bastion-cert` or `/pam/heartbeat` answered 500
  instead of 400, which let an unauthenticated client fill the portal error
  log. A body that is not a JSON object, a `refresh_token`, `token` or `user`
  that is not a string, and a credential or login holding a character outside
  printable ASCII — a session key the store hashes as bytes — are now refused
  with a 400. The other string fields are read as strings too, so a reference
  can no longer be stored in the heartbeat session or read as an
  authorization refusal (#438, #440, #441).
- ssh-ca, pam-access: `/ssh/sign` answered 500 for a truncated or off-curve
  public key, and `/pam/bastion-cert` never applied the SSH key policy, so a
  malformed or weak key reached the signing fork and also answered 500. Both
  endpoints now refuse a structurally invalid key with a 400, and
  `/pam/bastion-cert` enforces `sshCaAllowedKeyTypes` and `sshCaMinKeyBits`
  as `/ssh/sign` does (#434, #436, #439).
- nss: a caller whose buffer was too small for the entry — any program that
  resolves a name with fewer bytes than the entry needs — was told
  `NSS_STATUS_UNAVAIL`/`EAGAIN` instead of `TRYAGAIN`/`ERANGE`, so it never
  grew its buffer, and each such lookup cost two HTTPS round trips to the
  portal and a token reload. On the on-disk cache path `getpwuid_r` answered
  `NOTFOUND` — an authoritative "no such user" — for an account that exists.
  The requirement is now the entry's own length instead of a padded estimate,
  and a short buffer is reported as `ERANGE` on every path (#430).
- ssh-ca: `/ssh/certs` with an offset past the end no longer dies in
  `splice`, `/ssh/revoke` refuses a `session_id` or `serial` that is a JSON
  array or object instead of dying on the session id type constraint, a
  broker revocation whose `serial` is a JSON boolean no longer revokes
  serial 1, and a KRL carrying a section type OpenSSH does not define is
  refused instead of served to hosts that would then fail closed on every
  key (#432, #433, #435, #437).
- ob-client: a granting answer whose `user` string held an embedded NUL was
  accepted with the name truncated at it, so an answer naming `alice\0x`
  authorised the account `alice` and the audit log recorded the shorter name.
  Both parsers now apply the rule the module already used for the group and
  attribute fields — a JSON string whose decoded length differs from its
  C-string length is refused. The same rule now guards the user name in the
  authentication and offline caches, the heartbeat `access_token`, and the
  session header fields the recorder copies into a record (#431).
- The JSON answers read from the portal, the CrowdSec API and the token file
  no longer accept a string field holding an embedded NUL: such a value was
  read as the part before it, so a truncated `access_token` was sent as a
  credential, and a `client_ip`, `fingerprint`, `aud`, `use` or `key_ops`
  value could satisfy the `strcmp()` binding, audience or key-use check it
  does not match (#431).
- ob-client: a JSON string holding an embedded NUL was read as the part before
  it wherever an answer from the portal, the CrowdSec API or the token file
  becomes a C string. A granting answer naming `alice\0x` authorised the
  account `alice` — the PAM module compares `user` with `strcmp()` — and the
  audit log recorded the shorter name; a truncated `access_token`, `client_ip`
  or `fingerprint` was used or stored as the credential or binding it only
  prefix-matches; an `aud`, `use` or `key_ops` value satisfied the check it
  does not match. Such a field is now refused when its decoded length differs
  from its C-string length — the rule the module already applied to the group
  and attribute fields — in both parsers, the authentication and offline
  caches, the heartbeat and recorder fields, the token manager, the CrowdSec
  and certificate-daemon tokens, and the JWS claims (#431).
- pam: a token file whose `access_token` or `refresh_token` is a JSON `null`
  made `token_manager_load_file()` call `strdup(NULL)` and die — in the `sshd`
  PAM child and in `sudo`, so every SSO login and every elevation on that host
  failed until the file was corrected. A member that is not a JSON string is
  now read as absent, and the same check guards the portal's token,
  introspection and CrowdSec answers (#391).
- ob-builder: a later run of a maximum-security role put the KRL fetched at
  build time back over `/etc/ssh/revoked_keys`, which `ob-krl-refresh` keeps
  current, so certificates revoked since the build were accepted again until
  the next refresh. The role now deploys its KRL only where the host has none
  that parses; `ob_krl_force: true` restores the old behaviour (#380).
- The NSS module now reads `approved_shells` and `approved_home_prefixes`
  from `nss_openbastion.conf`, and accepts `home_base` there as the alias of
  `default_home_base` instead of ignoring it. With a list set in
  `openbastion.conf` only, the PAM module accepted the portal's home while
  `getpwnam()` answered `default_home_base/<user>`, so the session and the
  resolved account disagreed on `$HOME` (#404). `ob-bastion-setup` keeps both
  keys when it rewrites the file.
- `ob-bastion-setup` rewrote `nss_openbastion.conf` in place, truncating it
  before reading it back, so `sso_issuer` never survived a rerun. It now
  renders to a temporary file and moves it into place.
- ob-builder: the generated Ansible roles failed on every host with service
  accounts ("Conditional expressions must be strings"): two unquoted `when:`
  entries holding `: ` were read as YAML mappings (#364).
- ob-builder: every run of the generated Ansible role put the build-time JWKS
  back over the one ob-heartbeat had rotated since, so that once the portal
  dropped its old key, hosts under `response_signing = required` refused every
  SSO login. The role now keeps a JWKS the host loads while the host still
  enrols as `ob_client_id`; `ob_sso_jwks_force: true` restores the old
  behaviour (#371).
- ob-builder: the generated backend role could not collect the id of a
  maximum-security bastion deployed by another `ansible-playbook` run (the
  per-role playbooks run one by one, or any later run): `ob-bastion-id` needs
  root, and that bastion's `sudo` only takes SSO tokens. A bastion now keeps
  its id in `/var/lib/open-bastion/bastion-id` (0644), which
  `ob-bastion-id --cached` prints without root and the role reads without
  `become`. `ob-bastion-id` writes it on each lookup as root, `ob-heartbeat`
  on a bastion that has none; `ob-enroll` and `ob-bastion-setup --token-file`
  remove it when the host's token changes, and `ob-uninstall` with the token
  (#377).
- Integration tests: the token introspection test of both Docker suites never
  ran. It asked the llng CLI for a token through the authorization-code flow,
  which the `pam-access` client, having no redirect URI, cannot complete, and
  counted "skipped" as a pass. It now gets a token for `dwho` through a
  device authorization grant, as `ob-enroll` does, introspects it with a
  `client_secret_jwt` assertion, and fails unless the portal answers it
  active. CI pins the llng CLI revision the tests are written against (#382).
- The configuration key that makes the portal enforce `client_secret_jwt` is
  `oidcRPMetaDataOptionsAuthMethod`: the demos and the documentation named one
  LemonLDAP::NG does not read, so `client_secret_jwt` was not enforced.
  `ob-enroll` now authenticates to `/oauth2/device` with a client assertion, as
  it already did to `/oauth2/token` (#384).
- `crowdsec_whitelist` accepted a malformed CIDR prefix (`10.0.0.1/`,
  `::1/-0`, `10.0.0.0/4294967296`) as `/0`, so one bad entry whitelisted every
  IPv4 or IPv6 client and CrowdSec no longer refused banned addresses at the
  PAM level. A prefix must now be one to three digits, at most 32 or 128;
  anything else is skipped with an "invalid entry" warning (#390).
- On a host with no `/etc/machine-id` (a container, a chroot), the cache
  instance ID fallback closed the same file twice when `.instance_id` could not
  be renamed into place and the file found there held fewer than 32 characters:
  undefined behaviour, and a PAM module that could abort in the middle of a
  login (#445).
- `ob-record-sink` crashed on a header without a `format` field when memory was
  exhausted, because its default `script` format was an unchecked `strdup`.
  The default is now a literal, so the session is recorded as `script` like
  any other (#462).

### Security

- Documentation: enable LemonLDAP::NG's `hashedSessionStore` on the portal
  (ANSSI OpenID Connect guide, R21 and R25). Without it, the session store
  holds every enrolled host's refresh token under its own value, so reading
  the store (a database account, a backup) is enough to act as any host on
  `/pam/*`. The [security reference](doc/references/security-reference.rst)
  gives the conversion to run first on an existing deployment, or enrolled
  hosts lose their token; the homologation file gains measure MT54 and
  condition of use CE22 under R-P1, and the `PORTAL-CHECKLIST-<role>.md`
  that `ob-builder` writes gains the setting and the conversion as item 7.
- A service account's `key_fingerprint` was never checked on a plain-key
  login, the normal case: OpenSSH names no plain key to PAM during the
  account phase, so any key `sshd` accepted for the account opened the
  session, one the account added to its own `authorized_keys` included. It
  is now checked twice: at login, every key of the served
  `service-accounts.d/<name>.pub` must have it; when the session opens, the
  key actually used (`SSH_AUTH_INFO_0`) must have it, whatever served it.
  The bastion and standalone `sshd` stack now ends with
  `session [success=ok perm_denied=die default=ignore] pam_openbastion.so`,
  as `optional` would drop that refusal. `fingerprint_required = true` no
  longer refuses a service account's plain-key login. See
  [service accounts](doc/service-accounts.rst) (#358).
- ssh-ca: `sshca-rebuild-krl` read only the pre-upgrade `_sshCerts` array.
  Since certificates moved to one session key each, a rebuild left out every
  serial revoked after that change, and every serial superseded by a
  re-signature, so those certificates became valid again on the node. It now
  reads the per-key records and the superseded ones (#455).
- The PAM and NSS modules and `ob-verify-response` refuse a JWKS where any key
  holds private key material (`d`, or the RSA CRT members), as the
  `ob-builder` and setup filters already did. Such a JWKS discloses the
  portal's signing key; it was loaded before, and `ob-heartbeat` could rotate
  it in.
- The PAM module fell back to the offline authorization cache on any failed
  `/pam/authorize`, including a refusal or an untrusted answer, and a denial
  left the entry in place: a user revoked in the portal kept logging in, with
  their cached `sudo` right, until the entry expired. Only a transport
  failure (or a `502`/`503`/`504`) may use the cache now, never a TLS
  certificate or `cert_pin` that does not verify: an online denial deletes the
  entry, and the `sudo` account phase sends the session fingerprint so
  `pamAccessRequireFingerprint` no longer forces a cache read. See
  [offline mode](doc/offline-mode/index.rst).
- A local TLS misconfiguration was treated as a portal outage: an unreadable
  `ca_cert`, a client certificate or cipher problem, and `curl`'s issuer-check
  failure let the account phase answer `/pam/authorize` from the offline cache.
  Only errors that mean the portal itself could not be reached now use the
  cache; every other `curl` failure denies (#453).
- A portal answering `"home":"/home"` or `"home":"/home/"` passed the home
  validation of both the PAM and the NSS module. With `create_user` enabled,
  the user's first login then made them the owner of the base directory
  (`/home` or `/var/home`), which holds every other user's home. A home equal
  to an approved prefix, with or without a trailing slash, is now refused by
  both modules, which fall back to `create_user_home_base/<user>`.
- The SSH key policy took the size of an ECDSA key or certificate from its type
  name without checking the curve the blob carries, so a blob naming
  `nistp521` under `ecdsa-sha2-nistp384` was accepted and graded as a P-384
  key. The PAM module and the LLNG `ssh-ca` plugin now refuse an ECDSA blob
  whose curve, or whose public point, does not match its type (#401).
- Portal answers are read with their JSON types instead of json-c's
  serialisation: a non-string `user` (number, boolean, object or array) is
  refused, `sudo_allowed`, `sudo_nopasswd` and `offline.enabled` are granted
  only by the boolean `true` (a string such as `"false"` used to grant sudo),
  and a `groups` or `managed_groups` entry holding a NUL byte is skipped
  instead of being shortened to its prefix (#398, #399, #400). The same
  string-only copy also covers the authorization and offline caches.
- `create_user` no longer takes over a home directory that already exists and
  belongs to somebody else. It used to `chown` such a directory to the new
  user, recursively, so any pre-existing root-owned directory under an approved
  prefix (`/home/shared`, for instance) became theirs. The user is now given
  `create_user_home_base/<user>` instead, and creation is refused when that is
  the same path. A home the module creates itself is still handed over, and a
  pre-existing home already owned by the user is left untouched (#403).
- The NSS module refuses a looked-up name outside `[a-z_][a-z0-9_-]*` before
  calling the portal, and checks the `default_home_base/<name>` fallback it
  builds, so `pw_dir` can no longer carry bytes its own validator rejects
  (#397).
- The PAM and NSS path validators now apply the same 1024-byte limit (a long
  home or shell was refused by PAM and accepted by NSS), and the NSS module
  no longer truncates an accepted home at 255 bytes (#394).
- The NSS on-disk cache refuses a record with an empty user name at write
  time, instead of writing one its reader always treats as corrupt (#395),
  and treats a negative or far-future timestamp as corrupt rather than
  overflowing the age computation or serving the record for centuries
  (#396).
- `openbastion.conf` refuses a physical line longer than 1023 bytes instead of
  parsing its tail as a new `key = value` line, which could set a key from the
  middle of a long value while `ob_sign` refused the same file (#393).
- `ob-cert-daemon` refuses a request line containing a NUL byte instead of
  accepting the shorter string that precedes it (#392).
- A home directory created by `create_user` is now assembled in a private
  sibling directory and moved into place with one `rename()` once it is
  complete and owned by the account. It no longer appears under its final name
  root-owned and half-populated while the skeleton is copied and `chown`ed. A
  non-empty directory that appears at the home path meanwhile is refused
  rather than adopted. A `create_user_home_base` of `/` is refused, since the
  home cannot be staged beside a parent the root does not have (#414).
- The LLNG `oidc-device-authorization` plugin cleared the invalid `user_code`
  budget of a session whenever a submitted code resolved, including a code
  already used and a fresh one a public RP hands out through `/oauth2/device`:
  the lockout never bounded guessing from that session. The budget now only
  resets when its window elapses (#459).
- The LLNG `ssh-ca` plugin passed principal and key identity values from the
  session to `ssh-keygen` without rejecting control characters. A NUL
  truncated the argument at `exec`, so an attribute `root\0x` signed a
  certificate for `root` while the answer, `/ssh/mycerts` and the audit trail
  named the untruncated value. Such a value is now refused with a 400 (#461).
- The LLNG `pam-access` plugin keyed a bastion voucher on `user` + `:` +
  `bastion_id`, so a user `dwho` on a bastion `x:pam` and a user `dwho:x` on a
  bastion `pam` shared one record and `/pam/bastion-cert` accepted the other
  pair's voucher. The id now length-prefixes the user, and a record whose
  stored pair differs is ignored. Upgrade every portal node together: a
  session open during the upgrade gets `voucher_expired` until the user
  reconnects, or `voucher_mismatch` if a newer connection rotated its voucher
  meanwhile (#460).
- The backend `sudo` stack written outside Mode E passed every account of
  `/etc/passwd` through `pam_localuser`, and with `create_user` an SSO user is
  one after their first login: their `sudo` skipped the live `sudo_allowed`
  check, and a right revoked in the portal kept working until their next SSH
  login removed them from `open-bastion-sudo`. A member of `open-bastion-sudo`
  now gets the verdict of `pam_openbastion` first, and only a service account,
  which the module leaves to `sudoers`, falls back to `pam_localuser`. A local
  admin outside that group keeps Unix `sudo`. Re-run `ob-backend-setup` on
  existing backends (#359).

## [0.7.0] _(2026-10-20)_

Read [UPGRADE-NOTES.md](UPGRADE-NOTES.md) before deploying: every host needs
`ob-post-upgrade`, and its sshd PAM stack, `cache.key`, `cert_pin` and service
accounts must be checked. The #263 fix, released as 0.6.3, is included.

> **Known issue.** The on-disk NSS cache is untested under SELinux `enforcing`
> and may never populate there; see
> [doc/offline-mode/index.rst](doc/offline-mode/index.rst).

### Added

- Signed portal answers (`response_signing = off|prefer|required`): the PAM and
  NSS modules and the scripts can require answers signed with the portal's JWKS,
  which the setup, ob-builder and Ansible install and heartbeats rotate; needs
  lemonldap-ng-plugins#101 (#339). See UPGRADE-NOTES B6, C5.
- `ob-uninstall`(8) un-configures a bastion, backend or standalone host before
  the package is removed.
- `ob-post-upgrade`(8) finishes a package upgrade. See UPGRADE-NOTES A1.
- `ob-client-jwt`(8), `ob-sign-request`(8) and `ob-verify-response`(8):
  enrolment assertion, request signing and answer verification for shell
  callers.
- `ob-krl-refresh`(8) refreshes the Mode E KRL from a timer, every 30 minutes by
  default (`--krl-refresh-interval`), and keeps the current list on error.
- `--enable-sudo-fresh-otp` makes every `sudo` of SSO users re-authenticate
  (opt-in, #178).
- The postinst warns when a mode-c host's sshd still accepts passwords (#180).
- `min_gid` / `max_gid` bound server-supplied GIDs (they were checked against
  the UID range); GID 0 and `nogroup` are always refused.
- `ob-builder --save-config FILE` saves the questionnaire's answers as a YAML
  for `--config`; the config gains `insecure`, `sign_with` and multi-role
  `target_role` (#311).
- Documentation: HTML in the new `open-bastion-doc` package, complete EBIOS RM
  study (#212–#218), portal-outage matrix (#165), portal `locationRules` for
  both plugin generations (#195).

### Changed

- **Breaking:** Service accounts are local accounts the operator creates; Open
  Bastion no longer creates them or manages their sudo, and the setup, installer
  and Ansible role only warn when one is missing (#353). See UPGRADE-NOTES A11,
  C6.
- **Breaking:** `ob-backend-setup` and `ob-standalone-setup` are symlinks to
  `ob-bastion-setup`, and `--node-role` now configures, and can switch, the
  host's role (#288). See UPGRADE-NOTES A4.
- `ob-backend-setup --allowed-bastions IDS` without `--portal` only updates the
  allowlist of a configured backend (#323).
- `ob-cache-admin` and the Desktop SSO man pages move to the
  `open-bastion-desktop` package (#317).
- `ob-bastion-id` uses `POST /pam/whoami`, with a fallback for older portals;
  the device id is unchanged; exit 2 means failed, 3 no identity (#246). See
  UPGRADE-NOTES B1.
- A request-signing failure fails the request instead of sending it unsigned,
  except in `ob-session-monitor` (#247).
- Generated `openbastion.conf` files list every option from
  `/usr/share/open-bastion/openbastion.conf.reference`, which replaces
  `openbastion.conf.example` (#310). See UPGRADE-NOTES A8.
- Unknown keys in `openbastion.conf` are logged (key only) and still ignored
  (#229).
- NSS cache: changes are visible at once and nothing is served stale, so lookups
  fail about `cache_ttl` (300 s) into a portal outage; only root refills it, and
  unknown users are cached in memory only.
- The KRL refresh and the audit-trace rotation run from systemd timers instead
  of cron; `ob-post-upgrade` migrates them (#281). See UPGRADE-NOTES A5.
- **Breaking:** `ob-builder --output-shell` takes a directory, where it writes
  each role's installer, `.sig` and `PORTAL-CHECKLIST-<role>.md` (#319). See
  UPGRADE-NOTES C1.
- **Breaking:** The Ansible output is one tree per run with a `site.yml`, and a
  role only configures the hosts whose `ob_role` names it (#338). See
  UPGRADE-NOTES C2, C3.
- **Breaking:** `allowed_bastions: null`, or a bare key, makes the Ansible role
  collect the backend allowlist from the bastions; write `""` for any bastion
  (#338). See UPGRADE-NOTES C4.
- `ob-builder` warns when `auto_enroll_setup: prompt` is built into an Ansible
  output (#338).
- `SECURITY.md` is a reporting policy only; the security description is in
  [doc/references/security-reference.rst](doc/references/security-reference.rst)
  (#276).

### Removed

- **Breaking:** Service-account `uid`, `gid`, `shell`, `home`, `gecos` and sudo
  settings are ignored with a warning, and the NSS module no longer reads
  `service-accounts.conf` (#353). See UPGRADE-NOTES A11.
- **Breaking:** `ob-builder --bundle`: list the roles in `target_role` instead
  (#338). See UPGRADE-NOTES C2.
- `ob-ssh-cert`, which could not work; sign keys on the portal's `/ssh` page
  (#316).
- `secret_store` (#225): `secrets_encrypted` never worked; secrets are protected
  by file permissions only.
- The token cache, `client_context` and `secrets_use_keyring` settings, never
  wired in; their keys are ignored as unknown.
- The `nscd` dependency; existing installations are left alone.

### Fixed

- The Ansible role completes a maximum-security deployment instead of failing
  with "Missing sudo password" (#361).
- A service account can log in on a recording host (#353).
- A recorded session exits with its command's status again (#355).
- The generated Ansible role passes `--enable-service-keys` to the setup, so
  service accounts can log in, and `site.yml` plays the roles in deployment
  order (#338).
- The shell installer deploys every service account's key and no longer deletes
  one on a second run; rebuild older installers (#334).
- `ob-session-monitor` sends the access token, not the whole token file, so its
  `/pam/userinfo` calls succeed (#342).
- The ob-builder allowed-bastions question points at
  `/etc/open-bastion/allowed_bastions` (#333).
- Builds without Desktop SSO write the authorization cache (#318) and recognise
  the Desktop SSO settings (#321); the packages were not affected.
- `ob-enroll -C FILE` reads `FILE`; an unreadable file is an error (#314).
- NSS-only SSO users can start `user@.service`, and the SSH fingerprint is
  deposited again on every login (#296).
- `ob-bastion-setup` refuses an `http://` portal without `-k/--insecure` (#286).
- Setup script (#288): accurate audit-trace summary, no `openbastion` left in
  `nsswitch.conf` after a backend rollback, Mode E backends get the sudo group
  and rule, `--no-sudo --max-security` is refused, a failed `allowed_bastions`
  write aborts, clearer errors.
- The bastion principals helper denies when called by a backend's sshd instead
  of admitting an unrecorded certificate (#288).
- `ssh_key_policy_enabled` is enforced, fail-closed, on OpenSSH >= 9.8 (#181).
- A rejected `/pam/verify` token fails with `PAM_AUTH_ERR` instead of falling
  through to `pam_unix`.
- A missing `.key` spool drop is logged at DEBUG, not as a missing binding.
- `ob-bastion-id` error messages and exit codes are cleaner, and the lab
  deployment scripts stop when it fails (#246).
- `ob-builder --config` with `yq` reads an unquoted `false` (`self_delete`,
  `service_keys`, `auto_enroll_setup` now apply), and an unusable `sign_with`
  key stops the build early.
- The CMake build writes the `open-bastion-builder` RPM next to the `.deb`
  (#322).

### Security

- **Breaking:** The PAM and NSS modules and `ob-cert-daemon` now sign their
  requests and enforce `cert_pin`; an invalid pin is refused (#332). See
  UPGRADE-NOTES A10, B3.
- **Breaking:** Every connection to the portal requires TLS 1.3;
  `min_tls_version` is no longer a setting (#330). See UPGRADE-NOTES A9.
- **Breaking:** Session recording can no longer be bypassed: only genuine scp,
  rsync and sftp commands skip it (rsync `--secluded-args` fails), and
  `max_duration` now ends sessions, after 8 hours on a bastion set up by
  `ob-bastion-setup` (#287). See UPGRADE-NOTES A6.
- The recorder ignores the user's environment (`PATH`, `OB_*`), escapes what it
  logs, and refuses a session whose recording the sink did not acknowledge or
  whose command is too long (#287). See UPGRADE-NOTES A6.
- Recording status is reliable (a killed recording is `aborted`, a silent one is
  no longer finalized after 30 s); a recording lasts at most 7 days, and a
  user's 17th concurrent recorded session is refused (#287).
- **Breaking:** On a recording host, SSO users log in through
  `ob-login-shell`(8); the portal's per-user shell and `Match` exemptions no
  longer apply there (#293). See UPGRADE-NOTES A7.
- `pamAccessServerGroups`, `pamAccessAllowedRps` and a non-empty
  `allowed_bastions` are required for production (R-P1); the setup prints them
  and ob-builder writes a `PORTAL-CHECKLIST.md` (#268). See UPGRADE-NOTES B0.
- The fingerprint spool no longer trusts `nobody`: drops go through
  `ob-fp-submit`(8) to the root `ob-fp-daemon`(8) (#249). See UPGRADE-NOTES A1.
- Certificate-mode sshd PAM stacks use `pam_deny.so` for `auth`; existing stacks
  are not rewritten (#180). See UPGRADE-NOTES A2.
- A missing SSH fingerprint drop is logged at WARN, and opt-in
  `fingerprint_required = true` refuses the login, service accounts included
  (#192).
- Every `/pam/` caller signs its requests, the signature covers the nonce
  (#188), `request_signing_secret` is no longer truncated at `#`, and secrets no
  longer appear on `openssl` command lines (#247, #256). See UPGRADE-NOTES B3.
- `ob-session-monitor` ends a session only when the portal answers "not found"
  (#257).
- `ob-ssh`, `ob-scp` and `ob-sftp` always go through `ob-cert-daemon`, and
  `StrictHostKeyChecking` in `SSH_OPTIONS` overrides the default (#202).
- An empty `allowed_bastions` is flagged by the backend setup and
  `ob-ssh-principals`; glob characters in it are no longer expanded (#182).
- Mistyped booleans (`verify_ssl = TRUE`) keep the safe default and are logged;
  the PAM module refuses the configuration (#183).
- `cache.key` must not be group- or world-readable and is opened non-blocking.
  See UPGRADE-NOTES A3.
- `ob-builder` validates `apt_url`, `apt_suite` and `apt_component` (#190), and
  artefacts embedding the client secret are no longer world-readable (#203).

## [0.6.3] - 2026-09-21

Maintenance release on the 0.6.x line: the fix for #263 — a service account
could not log in — and nothing else. Cut from 0.6.2, so none of the breaking
changes queued for 0.7.0 are in it.

**Upgrading:** the SSH layer is opt-in. On a host with service accounts, re-run
`ob-bastion-setup` or `ob-backend-setup` with `--enable-service-keys` and deploy
each account's public key; a bundle built by `ob-builder` does both.

### Added

- **`--enable-service-keys`** on `ob-bastion-setup` and `ob-backend-setup`.
  Writes the sshd drop-in — `AuthorizedKeysCommand` pointing at
  `ob-service-account-keys`, `AuthorizedKeysCommandUser nobody`,
  `ExposeAuthInfo yes` — and creates `service-accounts.d`. It refuses rather
  than overriding an `AuthorizedKeysCommand` that is already configured,
  validates the result with `sshd -t` and rolls back if sshd rejects it.
  `fingerprint_required` stays a separate decision — it applies to every SSH
  login — so the flag reports whether it is set rather than setting it, and
  `render_openbastion_conf` no longer drops the key on the next run.
- **`ob-builder` deploys the service-account key.** A `service_accounts:` entry
  takes `public_key` or `public_key_file`; the bundle — shell installer and
  Ansible role alike — writes `/etc/open-bastion/service-accounts.d/<name>.pub`,
  derives `key_fingerprint` from the key (supplying both cross-checks them, and
  a mismatch stops the build), passes `--enable-service-keys` to the setup it
  runs, and removes the key when the account leaves the configuration.

### Fixed

- **`ob-service-account-keys` is now shipped**, at
  `/usr/sbin/ob-service-account-keys` and with the `service-accounts.d`
  directory it reads. The helper was installed by none of the three packaging
  paths — not CMake, not the `.deb`, not the RPM — so there was no copy on a
  host to point `AuthorizedKeysCommand` at, and everyone who needed one
  installed their own under `/usr/local`.
- **`doc/service-accounts.rst` no longer implies the SSH layer is optional.**
  `service-accounts.conf` alone never sufficed: without an authorized key sshd
  refuses at the protocol layer and `pam_openbastion` never runs, so the
  fingerprint check it describes is a re-validation, not an authorisation — and
  for a plain public key it usually does not run at all, leaving an orphan
  `.pub` accepted, unless `ExposeAuthInfo yes` and `fingerprint_required = true`
  are both set.

## [0.6.2] - 2026-06-25

Hotfix for 0.6.1: the Debian package failed to install/upgrade.

### Fixed

- **0.6.1 package configuration no longer aborts in `postinst`.** A comment in
  the `open-bastion` postinst contained the literal debhelper substitution
  token. debhelper substitutes that token wherever it appears — including inside
  the comment — so the trailing words of the comment ended up on their own line
  and were executed as a command (`so: not found`, exit 127). Every 0.6.1
  install/upgrade therefore failed at `configure`, leaving the package
  half-configured. The comment no longer contains the token; the assembled
  postinst is syntax-checked. Upgrading to 0.6.2 completes configuration and
  repairs a host left half-configured by 0.6.1 (`apt -f install` /
  `dpkg --configure -a` also recover once 0.6.2 is available).

## [0.6.1] - 2026-06-25

Maintenance release: fixes a long-running-process crash in the NSS module and
keeps already-configured bastions working across plain package upgrades.

### Fixed

- **The NSS module no longer crashes a long-lived caching consumer (e.g.
  `nscd`).** `cache_find()` / `cache_find_by_uid()` freed an expired in-memory
  cache entry's password buffer but left the pointer dangling; once the cache
  reached capacity, the LRU eviction in `cache_add()` freed it a second time,
  aborting the host process with a glibc `double free or corruption` (SIGABRT).

- **`apt upgrade` no longer breaks an already-configured bastion.** The
  socket-activated bastion helpers — `ob-cert.socket` (hop-certificate minting
  for `ob-ssh`/`ob-scp`) and `ob-record.socket` (the session-recording sink) —
  ship `--no-enable`/`--no-start`, since the package can't know a host's role;
  `ob-bastion-setup` is what enables them. A plain package upgrade therefore left
  them inactive, and because recording is fail-closed every login was then
  refused (`recording sink unreachable; access refused`). The `postinst` now
  re-asserts both sockets on `configure`, idempotently, **only** when the host is
  already a bastion (the `ob-bastion-setup` sshd drop-in is present) and only
  enables `ob-record.socket` when session recording is on. Backends and
  unconfigured hosts are untouched. Re-running `ob-bastion-setup` remains the
  documented recovery and is no longer required merely to survive an upgrade.

## [0.6.0] - 2026-06-22

New bastion file-transfer and remote-command paths, declarative service accounts,
and automatic session-recording retention. `ob-ssh` gains one-shot backend
commands, `ob-sftp` joins `ob-ssh`/`ob-scp`, `ob-builder` can bake in
SSH-key-only service accounts, and `ob-session-prune` bounds the recordings
store. Includes a `-c CIPHER` passthrough fix for `ob-scp`/`ob-sftp` and a
progressive-discovery documentation reorganization.

### Added

- **`ob-ssh` can run a one-shot command on the backend.** A trailing command is
  now forwarded to the backend (`ob-ssh backend uptime`) and run
  non-interactively — no pty, output captured verbatim, like `ssh host cmd` —
  instead of being mis-read as a port (`Bad port '...'`). New `-p`/`--port`,
  `-l`/`--login` and `-o` (ssh option passthrough) flags, plus `--` to end
  option parsing; the legacy positional `[port]` still works. Works in both
  direct and `ForceCommand` modes. From a workstation whose `ssh_config` sets
  `RemoteCommand ob-ssh ...`, override it to append the command:
  `ssh -o RemoteCommand="ob-ssh 10.0.0.5 ls -la" backend1` (ssh forbids
  combining a command-line command with a configured `RemoteCommand`).
- **`ob-sftp` bastion file-transfer connector.** The `sftp` counterpart of
  `ob-ssh` / `ob-scp`: run on a bastion, it mints a short-lived,
  LLNG-signed certificate (via the shared `ob-cert-lib.sh`) and opens an
  interactive or batch SFTP session to a backend — no user SSH key on the
  bastion and no agent forwarding. Connects to a single endpoint
  (`[user@]backend[:path]`); options after the connector's own flags pass
  straight through to `sftp(1)`. See `ob-sftp(1)`.
- **`ob-builder` can declare service accounts.** The builder now collects
  SSH-key-only local accounts (ansible, backup, CI/CD, …) — interactively or via
  a `service_accounts:` list in the `--config` YAML — validates each entry
  (name, `SHA256:`/`MD5:` fingerprint, absolute shell/home) at build time, and
  bakes them into both outputs: the shell installer writes
  `/etc/open-bastion/service-accounts.conf` (`0600 root:root`) and the Ansible
  role carries them as `ob_service_accounts_content` (overridable per
  host/group). `service_accounts_file` is set in the generated
  `openbastion.conf`. No PAM-module change — `src/service_account.c` already
  parses that file. See `doc/service-accounts.rst` and `ob-builder(1)`.
  Validated end-to-end on a Mode E VM (`local-test/deploy-shell.sh`). ob-builder
  warns when an account would be unusable on the target: a `home`/`shell` outside
  the approved lists (silently dropped by the PAM module) or a missing fixed
  `uid`/`gid` (NSS cannot resolve it for sshd's pre-auth lookup, so it is
  unreachable over SSH unless it already exists locally). `doc/service-accounts.rst`
  documents these requirements (including not reusing a system username).
- **Session-recording retention (`ob-session-prune`).** A new daily timer
  (`ob-session-prune.timer`, enabled at install) bounds the recordings store,
  which matters because recording is fail-closed — a full disk refuses new
  logins. It compresses closed recording payloads older than
  `recording_compress_after_days` (default 1; typescripts compress ~10–20×,
  the `.json` index is left readable) and deletes recordings older than
  `recording_retention_days` (default 365; `0` keeps them forever). Expiry is
  logged at `notice` level since it drops audit evidence. Runs as root from a
  sandboxed oneshot service and only writes under
  `/var/lib/open-bastion/sessions`, preserving the tamper-evident layout. See
  `doc/ssh-session-recording.rst` and `ob-session-prune(8)`.

### Fixed

- **`ob-scp` / `ob-sftp` no longer shadow `scp`/`sftp`'s own `-c CIPHER`.** Their
  config option is now long-only (`--config`); a short `-c` used to be consumed
  as the config path, so `ob-scp -c aes256-gcm@openssh.com …` never reached
  `scp`. Other options (`-p`, `-P PORT`, `-r`, `-b FILE`, `-l`, …) already passed
  through and still do; use `--` to end ob-\* option parsing explicitly.

### Documentation

- Docs reorganized for progressive discovery.
- Service-account security model documented.
- Backend access guidance corrected.
- Retention guidance.

## [0.5.1] - 2026-06-17

Server-token resilience and session-visibility fixes: bastions no longer silently
lose their bastion voucher (and sudo) overnight, and SSH sessions are visible to
`who`/`w`/`loginctl` again.

> **Upgrade note.** After upgrading, **re-run `ob-bastion-setup` /
> `ob-backend-setup`** (or `ob-standalone-setup`) so the regenerated
> `/etc/pam.d/sshd` registers sessions with `systemd-logind` and the heartbeat
> timer is armed. On an already-enrolled host you are not re-running, just arm
> the timer once: `systemctl enable --now ob-heartbeat.timer`.

### Fixed

- **`ob-heartbeat.timer` is now armed at enrollment.** The timer ships with
  `ConditionPathExists=/var/lib/open-bastion/token`, but the package's
  install-time `systemctl start` runs _before_ enrollment writes that token, so
  the condition was false and the timer was silently skipped — it only armed on
  the next reboot (an ordering race: hosts enrolled before the package was
  (re)configured were fine, the usual "install then enroll" order was not).
  Until then the short-lived server token expired with nothing to refresh it,
  and `pam_openbastion` fell back to its offline cache: a bastion login still
  succeeded but minted **no bastion voucher** (`ob-ssh` failed with
  `LLNG_BASTION_VOUCHER is unset`) and `sudo` locked out (`server token invalid
or expired`). `ob-enroll`, `ob-bastion-setup` and `ob-backend-setup` now
  `systemctl enable --now ob-heartbeat.timer` once the token is in place.
- **Cert-hop SSH sessions are visible to `who` / `w` / `loginctl` again (#150).**
  The generated `/etc/pam.d/sshd` omitted `pam_systemd`, so sessions were never
  registered with `systemd-logind` and were invisible to session tooling — and
  to `ob-heartbeat`'s connected-users report, which reads `loginctl`/`who`.
  `who am i` was empty and `sudo su` surfaced only `root`. Both setups now add
  `session optional pam_systemd.so` to the sshd session stack, emitted only when
  the module is installed (mirroring how distros tie the line to
  `libpam-systemd`).

### Changed

- **The server access token is now refreshed on demand.** On a `401` from
  `/pam/verify` or `/pam/authorize` (expired server token), `pam_openbastion`
  refreshes the token via `/pam/heartbeat` — which preserves the per-device
  `bastion_id`, unlike the OIDC `/oauth2/token` grant — persists it, and retries
  once **before** any offline fallback. A fresh login is therefore self-healing
  even if the heartbeat timer lapsed, instead of silently degrading to an
  unvouched offline session.

## [0.5.0] - 2026-06-16

Tamper-evident session recording — a non-root user can no longer delete or alter
its own session recordings — plus `sudo -i` and backend `sudo` fixes.

> **Upgrade note (session recording).** Recording now streams to a root,
> socket-activated sink (`ob-record-sink`) instead of being written by the user.
> After upgrade, **re-run `ob-bastion-setup`** (or `ob-standalone-setup`) so it
> enables `ob-record.socket`, sets `/var/lib/open-bastion/sessions` to
> `root:ob-sessions 0750`, and migrates any legacy per-user dirs to root
> ownership. Recording is **fail-closed** when enabled: if `ob-record.socket` is
> not active, recorded logins are refused. `ForceCommand` now points directly at
> `ob-session-recorder` (the setgid `ob-session-recorder-wrapper` is removed).

### Added

- **Tamper-evident session recording (#151).** Sessions are now streamed to a
  root, systemd socket-activated sink (`ob-record-sink`) instead of being written
  by the user-side recorder. The sink derives the recorded user from the
  connection's `SO_PEERCRED` (kernel-verified) and writes the recording +
  metadata **root-owned** under `/var/lib/open-bastion/sessions/<user>/`
  (`root:ob-sessions 0750`, files `0640`). The recorded user is not in
  `ob-sessions`, so it can no longer list, read, delete or truncate any
  recording — including its own. The recorder reaches the sink through the new
  unprivileged `ob-record-connect` connector (a POSIX shell cannot open an
  `AF_UNIX` socket). Recording is **fail-closed**: if the sink is unreachable the
  session is refused rather than falling back to a user-deletable file.
  Because the recorder runs on the bastion, a user who is root on a backend does
  not escape recording. New units `ob-record.socket` / `ob-record@.service`.
  Drops R-S18 to P=1 (see `doc/security/99-risk-reduce.rst`).

### Changed

- **The setgid `ob-session-recorder-wrapper` is removed.** It created the
  user-owned per-user recording directory that made recordings deletable; with
  the root sink it is obsolete. `ForceCommand` now points directly at
  `ob-session-recorder`, and `/var/lib/open-bastion/sessions` is
  `root:ob-sessions 0750` (was `3771` setgid+sticky). `ob-bastion-setup` enables
  `ob-record.socket` and migrates any legacy user-owned per-user dirs to root
  ownership.

### Fixed

- **`sudo -i` is authorized again on bastions (#152).** `sudo -i` runs under the
  PAM service name `sudo-i`; `pam_openbastion` forwarded it verbatim to LLNG,
  whose pam-access plugin only knows `ssh`/`sshd`/`sudo` and default-denied the
  rest — so `sudo -i` failed at PAM account management while `sudo`/`sudo su`
  worked. The module now canonicalizes `sudo-i` to `sudo` (self-contained in the
  bastion; no plugin change required).
- **Backend `sudo` works for SSO users (#154).** `ob-backend-setup` configured
  the PAM side of sudo but never created the `open-bastion-sudo` group nor the
  `/etc/sudoers.d/open-bastion` rule, so an LLNG-authorized user still got "not
  in the sudoers file". It now provisions both (mirroring `ob-bastion-setup`,
  `visudo`-validated).
- **Debian package ships the socket-activation template units.** `dh_installsystemd`
  does not auto-install named `@.service` templates, so `ob-cert@.service` and
  `ob-record@.service` were missing from the `.deb` — the sockets could not spawn
  an instance ("Connection refused"). Both templates are now installed. (This was
  a latent gap for `ob-cert@.service` too.)
- **RPM GPG signature check (#99).** Release RPMs are signed with the native EL
  `rpm` so the signature verifies.

## [0.4.1] - 2026-06-16

Decouples bastion hop-certificate minting from the interactive `sudo` policy,
which was breaking `ob-ssh`/`ob-scp` in max-security (Mode E).

> Requires the matching `pam-access` LemonLDAP::NG plugin update: `/pam/bastion-cert`
> and `/pam/bastion-token` no longer require the caller's server group to be a
> configured bastion group. The `(bastion_id, user)` voucher is the sole control
> (it is minted by `/pam/authorize` only for a host in `pamAccessBastionGroups`),
> so a single project-wide OIDC `client_id` works with finer-grained PAM groups
> inside the project.

### Changed

- **Bastion cert minting no longer goes through `sudo`.** The old
  `ob-bastion-cert-helper` + NOPASSWD sudoers bridge is replaced by
  `ob-cert-daemon`, a socket-activated service (runs as root) reached through the
  new unprivileged `ob-cert-request` client. The daemon derives the
  certificate's user from the connection's `SO_PEERCRED` (kernel-verified, never
  from the request), so a caller can still only mint a certificate for itself,
  and the root-only server token never leaves the daemon. This decouples machine
  certificate minting from the interactive sudo policy — in Mode E the sudo PAM
  stack required an LLNG token, which broke `ob-ssh`/`ob-scp` hops. No sudo, no
  setuid. `ob-bastion-setup` now enables `ob-cert.socket` instead of installing a
  sudoers drop-in (and removes the obsolete one on upgrade). Request inputs are
  bounded and a connection timeout prevents a stalled peer from pinning a
  per-connection process.

## [0.4.0] - 2026-06-16

Completes the certificate-based bastion→backend hop: `ob-ssh` and `ob-scp` now
work end to end on OpenSSH 9.8+ (Debian 13, etc.), and the session recorder no
longer hides command exit codes.

> Requires the matching `pam-access` LemonLDAP::NG plugin: the cert
> `source-address` pin is now opt-in (`pamAccessBastionCertPinSourceAddress`,
> off by default), and each ephemeral hop certificate's fingerprint is
> registered so the backend's `/pam/authorize` fingerprint binding accepts it.

### Fixed

- **`ob-ssh` / `ob-scp` bastion→backend hop works end to end.** The per-session
  `LLNG_BASTION_VOUCHER` and the onward ephemeral certificate never reached the
  backend on OpenSSH >= 9.8: each connection runs as **two** processes named
  `sshd-session` (the privileged monitor and an unprivileged child), and the
  SSH-fingerprint spool writer (`ob-ssh-principals`) and the `pam_openbastion`
  reader keyed the spool on different PIDs, so the fingerprint was never
  recovered and the hop fell back to a no-cert authorize. The bastion helper,
  the backend helper and `pam_openbastion` now all converge on the **outermost
  contiguous `sshd-session`** (the monitor), with an `sshd` fallback for pre-9.8
  OpenSSH (RHEL/Rocky 9). `/run/open-bastion` is created `0711` (traversable by
  the `nobody` principals helper, not listable) so the spool can actually be
  written.
- **`ob-session-recorder` no longer hides command failures.** As the bastion
  `ForceCommand` it wrapped commands in `script(1)` without `-e`, so any
  non-interactive command through a bastion (`ob-ssh` / `ob-scp` hops, scripted
  `ssh`, CI jobs) reported success even when it failed, and the recorded session
  status was always `completed`. It now uses `script -e` (util-linux >= 2.31:
  Debian 11+, RHEL/Rocky 8+) so the child's exit status propagates; older
  `script` falls back to the previous behaviour.

### Security

- The SSH-fingerprint spool parent `/run/open-bastion` is `0711` (traverse-only,
  not world-listable) on both bastion and backend, and the `ob-enroll`
  device-state file is `0600` (it now lives in the traversable
  `/run/open-bastion`, so it is locked down by its own mode).

## [0.3.2] - 2026-06-16

Bug-fix release: Mode E privilege escalation now behaves as documented —
`sudo` and `sudo -i` require a fresh LLNG token — plus an `ob-builder` Mode E
deploy fix surfaced while validating the above on a full VM lab.

### Fixed

- **Mode E `sudo` requires the LLNG token again (no longer passwordless).** On a
  bastion the PAM module runs in `authorize_only` mode (the SSH certificate has
  already authenticated the user for sshd), but that setting also applied to the
  `sudo` PAM stack, where there is no prior certificate auth — so `sudo`
  silently succeeded without ever asking for a token, defeating the Mode E
  guarantee. `pam_openbastion` now always enforces the token for the `sudo` /
  `sudo-i` PAM services regardless of `authorize_only`. Fixed in the module, so
  it covers bastion, backend and standalone in every mode.
- **`sudo -i` works for SSO users.** `sudo` 1.9 uses a separate `sudo-i` PAM
  service that `ob-bastion-setup` / `ob-backend-setup` never configured, so
  `sudo -i` fell back to the distro default (`pam_unix`) and failed for NSS-only
  SSO users with _"account validation failure, is your account locked?"_. Every
  function that writes `/etc/pam.d/sudo` now also writes `/etc/pam.d/sudo-i`
  with the same stack.
- **`ob-builder` Mode E roles always ship the KRL file.** A Mode E Ansible role
  failed to deploy with _"Could not find open-bastion-krl"_ whenever the
  portal's KRL was still empty (a fresh portal with no revocations): the role's
  mandatory _Deploy KRL_ task referenced `files/open-bastion-krl`, but the
  emitter only wrote it when the fetched KRL was non-empty. It now always ships
  the file (an empty KRL is valid; the refresh cron fills it later).

### Added

- **`ob-standalone-setup`** — a symlink to `ob-bastion-setup` installed for
  clarity. Invoked under that name it defaults `--node-role` to `standalone`; an
  explicit `--node-role` still overrides it.

### Documentation

- Documented the full **`pam-access` OIDC Relying Party** setup in
  `doc/deployment/llng-configuration.rst`: the required options
  (`AllowDeviceAuthorization`, `DeviceOwnership = organization`,
  **`AllowOffline = 1`**), the `offline_access` scope, and the
  offline-refresh-token gotcha (needs `oidc-device-organization` >= 0.3.3, or
  the device flow returns a non-renewable token and enrollment fails in
  Mode E). Referenced as a prerequisite from all three quick-starts (Docker,
  Ansible, shell).

## [0.3.1] - 2026-06-15

Maintenance release: `ob-heartbeat` now reports fleet visibility data
("who is connected", client version, node role) to the SSO, plus
robustness fixes for enrollment and the `ob-builder` Ansible artefacts
surfaced while deploying a Mode E bastion.

### Added

- **`ob-heartbeat` reports the connected users** ("who is connected on this
  machine") to the SSO in each beat: a `sessions` array of
  `{user, from, tty, since}`, collected via `loginctl` (with a `who(1)`/utmp
  fallback when systemd-logind is unavailable). Two new config keys:
  `report_sessions` (default `true`; the list is privacy-sensitive and can be
  disabled) and `max_reported_sessions` (default 200, caps the payload). The
  pam-access plugin stores it per machine as `_pamSessions` / `_pamSessionCount`
  (requires the matching LLNG plugin).
- **`ob-heartbeat` reports the open-bastion client version and the node role**
  (`node_role`: `bastion` | `standalone` | `backend`). `ob-bastion-setup` /
  `ob-backend-setup` gained `--node-role` (validated, written to
  `openbastion.conf`), and the shell installer forwards the builder's target
  role so standalone hosts are recorded correctly. Stored server-side as
  `_pamVersion` / `_pamNodeRole`.
- **Ansible quick-start for the shell installer** and documentation of the SSH
  connection variables (`ansible_host` / `ansible_user` /
  `ansible_ssh_private_key_file` / `ansible_become`, plus the
  `IdentitiesOnly=yes` tip) in the example inventory.

### Fixed

- **`ob-enroll` now fails when `offline_access` was requested but no
  `refresh_token` is issued.** It removes the unrenewable token and exits
  non-zero with actionable guidance, instead of saving a token that would let
  NSS/SSO work for ~1 h and then break (`ob-*-setup` only choked later, and the
  dead token was reused on the next run). A refresh-less token is still accepted
  when `offline_access` was not requested.
- **`ob-builder`: dropped a duplicate `ob_verify_ssl` key** in the generated
  Ansible defaults, which triggered Ansible's "duplicate mapping key" warning on
  every run.
- **Ansible role: the `Restart sshd` handler runs only when `ob_auto_setup` is
  false** (`| bool`-cast so `--extra-vars` string overrides behave). With
  `ob_auto_setup: true`, `ob-*-setup` already restarts sshd, and Mode E locks
  `sudo` behind an LLNG token — so a `become` handler flushed afterwards failed
  with "Missing sudo password" on an otherwise-successful deploy.
- **`ob-heartbeat`: hardened session collection** — validate
  `max_reported_sessions` (fall back to 200 on a non-integer), fall back to
  `who(1)` when `loginctl` exists but `list-sessions` fails (containers/chroots
  without logind), and fix the man page OPTIONS to match the script.

## [0.3.0] - 2026-06-13

Headline: **certificate-based bastion→backend vouching** replaces the
previous `LLNG_BASTION_JWT` / `SendEnv` mechanism, which was structurally
broken (a `SendEnv`/`AcceptEnv` variable only ever reaches the eventual child
process environment, never the PAM environment `pam_getenv` reads, so a backend
with `bastion_jwt_required=true` rejected every session). The bastion now
vouches for each hop by obtaining a short-lived, LLNG-signed SSH user
certificate; backends validate it natively. Also bundles the token-lifecycle,
NSS, sshd-lockdown and session-recorder fixes, and makes the `ob-builder`
artefacts (Ansible role and shell installer) deploy fully unattended.

### Added

- **Certificate-based bastion→backend vouching.** `ob-ssh` (on the bastion)
  generates an ephemeral keypair in tmpfs and asks LLNG to sign it
  (`POST /pam/bastion-cert`, authorised by the bastion's device-grant server
  token plus a per-`(bastion_id, user)` voucher proving the user actually
  connected to _this_ bastion). The resulting ~120 s user certificate carries
  `principal = user`, a `bastion=<id>;user=<u>;target=<host>` key-id and a
  `source-address` critical option. The backend's sshd validates it against the
  LLNG CA (`TrustedUserCAKeys`) and refuses it off-bastion (source-address),
  while an `AuthorizedPrincipalsCommand` enforces the `allowed_bastions`
  allowlist from the cert key-id. No agent forwarding and no user key on the
  bastion are required. See `doc/references/bastion-architecture.rst` and
  `doc/references/bastion-cert-vouching.rst`.
- **`ob-scp`**: bastion file-copy counterpart of `ob-ssh`. Copies files
  bastion→backend, backend→bastion, or backend↔backend using a short-lived
  vouched certificate. All transfers are forced through the bastion (`scp -3`)
  so the connection's source address matches the certificate's pinned address
  (a direct backend-to-backend transfer would be rejected). All remote
  endpoints must share the same remote user (one vouched certificate = one
  principal).
- **Ansible quick-start guide** (`doc/deployment/ansible-deployment.rst`): generate the
  bastion + backend roles with `ob-builder`, declare hosts and their IPs in an
  inventory, and apply with `ansible-playbook` (including unattended
  device-code auto-approval via an LLNG cookie). Linked from the main README,
  which now points at the two quick-starts (Docker try-it and Ansible fleet)
  instead of inlining a third.

### Changed

- **`ob-ssh-proxy` renamed to `ob-ssh`.** The bastion-to-backend connector is
  now `ob-ssh`; the certificate-minting logic it shares with the new `ob-scp`
  was factored into a sourced library, `ob-cert-lib.sh` (installed under
  `/usr/lib/open-bastion/`).
- **Server token relocated from `/etc/open-bastion/token` to
  `/var/lib/open-bastion/token`.** The token is runtime state (refreshed every
  few minutes by `ob-heartbeat`), not configuration, so per the FHS it belongs
  under `/var/lib`. This also lets the `ob-heartbeat.service` sandbox keep
  `/etc` fully read-only (`ProtectSystem=strict`) instead of having to leave
  `/etc/open-bastion` writable. Upgrades migrate automatically: the Debian
  `postinst` / RPM `%post` move an existing token and repoint
  `server_token_file` / `SERVER_TOKEN_FILE` in the deployed config files. The
  path remains configurable via `server_token_file`.
- **`ob-heartbeat` renews the access token from the offline refresh token.**
  The server is enrolled with an `offline_access` grant; the timer (every
  5 min, below the access-token lifetime) refreshes the short-lived access
  token so NSS resolution and authorization keep working — previously the
  access token could lapse (e.g. overnight) and `getent passwd` went empty.
- **`ob-builder` artefacts deploy fully unattended.** The generated Ansible role
  and self-extracting shell installer now run `ob-{bastion,backend}-setup`
  non-interactively end to end: they pass `--client-id` and `--yes` (setup
  otherwise aborted on a "Missing --client-id" / a `[y/N]` prompt), pass
  `--insecure` when `verify_ssl` is false (an http test portal was otherwise
  rejected), the shell installer forwards `--allowed-bastions`, and the Ansible
  role gained `ob_approve_base_url` / `ob_approve_host` overrides for
  controller-side device-code approval in split-horizon / NAT topologies.
  `ob-builder` also fails fast when neither `--output-shell` nor
  `--output-ansible` is given, and validates `allowed_bastions` against a safe
  character set before embedding it.

### Removed

- **The bastion-JWT transport and its verification subsystem.** The
  `bastion_jwt_*` configuration keys and the `AcceptEnv LLNG_BASTION_JWT` sshd
  directive are gone, along with the in-module JWT verifier (and its JWKS / JTI
  caches). They are replaced by the certificate vouching above; the
  "accept only this bastion" policy is now `ob-backend-setup --allowed-bastions`
  writing `/etc/open-bastion/allowed_bastions`. Existing configs still load
  (the removed keys are silently ignored). The unrelated `client_secret_jwt`
  OIDC client-assertion authentication is unaffected.

### Fixed

- **`ob-ssh` interactive sessions: double echo, and Ctrl-C / a failing command
  tearing down the connection.** The connector relied on ssh's TTY
  auto-detection when re-originating to the backend, which is fragile across a
  bastion-pty → backend-pty hop and could leave the bastion-side terminal in
  cooked mode (input echoed twice) and deliver signals to the connector instead
  of the remote shell. `ob-ssh` now controls TTY allocation explicitly: `-tt`
  when stdin is a terminal (so the bastion-side tty goes raw — single echo, and
  Ctrl-C / failures act on the remote shell), `-T` otherwise.
- **NSS module kept serving a stale access token after rotation.**
  `libnss_openbastion` loaded the server token once per process and never
  re-read it, so once `ob-heartbeat` rotated the token the cached value
  expired and the portal answered `401`. That was treated as
  "user not found", poisoning the (nscd) negative cache and breaking
  `getent passwd` / SSH logins roughly once per access-token lifetime until
  the resolver was restarted. The module now reloads the token when its mtime
  changes and distinguishes an authoritative "not found" from a transient
  error (HTTP ≠ 200 / curl failure): transient errors trigger a reload+retry
  and return `EAGAIN` / `NSS_STATUS_UNAVAIL` instead of being cached as a miss.
- **sshd hardening drop-in could be silently overridden by cloud-init.** Cloud
  images ship `/etc/ssh/sshd_config.d/50-cloud-init.conf` with
  `PasswordAuthentication yes`, and sshd keeps the _first_ value seen while
  `Include` expands the drop-in directory alphabetically. The open-bastion
  drop-in was written as `50-open-bastion-{bastion,backend}.conf`, which sorts
  _after_ `50-cloud-init.conf`, so password authentication stayed enabled on
  freshly provisioned bastions and backends. `ob-bastion-setup` /
  `ob-backend-setup` now write `00-open-bastion-{bastion,backend}.conf` (and
  remove the legacy `50-` file on rerun) so the cert-only lockdown wins.
- **Session recording aborted the session on a fresh install.** The per-user
  recording lives under `/var/lib/open-bastion/sessions/`, but the recorder runs
  as the connecting user (its `ob-sessions` gid is dropped before exec) and
  could not traverse into its own subdir. The Debian `postinst` / RPM `%post`
  now create `/var/lib/open-bastion` as `711` and `sessions/` as `3771`
  (setgid + sticky + o+x, no o+r) so the de-privileged recorder can traverse
  without being able to list other users' sessions.
- **`ob-heartbeat` could not rewrite the access token** under its own sandbox
  (the path was effectively read-only), so token renewal silently failed.
- **`ob-bastion-id` hit a 403** fetching the bastion identity; it now uses the
  probe mode of `/pam/bastion-token`.

### Security

- Refreshed threat model for the cert-vouching + heartbeat model
  (`doc/security/`). "Only this bastion" is enforced defence-in-depth, both by
  the certificate `source-address` critical option (sshd-native) and the
  `bastion_id` allowlist parsed from the cert key-id by `pam_openbastion`.

## [0.2.3] - 2026-05-23

Tooling release: ships a new admin builder for fleet deployments
(`open-bastion-builder`), a small helper to discover bastion identities
(`ob-bastion-id`), and an Ansible role with opt-in device-code
auto-approval. The PAM/NSS modules themselves are unchanged on the
wire — only operator-side ergonomics and packaging.

### Added

- **`open-bastion-builder`** (new admin-side package): interactive Bash
  CLI `ob-builder` that asks a short questionnaire (security scenario,
  SSO URL, OIDC client_id / client_secret policy, server group, target
  role, optional bastion whitelist, optional Ansible auto-approve) and
  emits either a self-extracting shell installer or an Ansible role
  (or both). The generated artefact configures the open-bastion package
  on target servers against an LLNG SSO without ad-hoc per-host
  scripts. Ships its own `.deb` / `.rpm`, distributed separately from
  the runtime package so the builder is only installed on admin
  workstations. See `admin-builder/README.md`.

- **`ob-bastion-id`**: small utility that runs on an enrolled bastion,
  requests a JWT from LLNG's `/pam/bastion-token`, decodes it and
  prints the `bastion_id` claim.

- **Ansible auto-approval of the OIDC Device Authorization Grant**:
  the generated Ansible role can drive LLNG's `/device` endpoint with
  a session cookie obtained ahead of time via the `llng` CLI from
  `simple-oidc-client`, automating the per-host browser approval that
  required by RFC 8628. Opt-in at build time; the cookie is asked for via
  `vars_prompt` at every play run and is never persisted.

- **`ob-enroll`**: new `OB_ENROLL_STATE_FILE` env var. When set,
  `ob-enroll` writes `{user_code, verification_uri, portal_url,
interval}` to that file as soon as LLNG returns the device-grant
  initiation, then continues polling. External orchestrators
  (notably the new Ansible auto-approve flow) can read this file
  to drive the approval while `ob-enroll` is still polling. The
  file is removed on successful enrolment.

### Changed

- **Docker demo images** (`docker-demo-{cert,token,maxsec,token-svc}/`):
  all 10 build Dockerfiles now use `cmake -DCMAKE_INSTALL_PREFIX=/usr
... && make install` instead of per-Dockerfile allowlists of
  `cp ../scripts/ob-X` lines. New ob-\* scripts added to `CMakeLists.txt`
  automatically land in the demo containers; no per-Dockerfile
  maintenance needed.

- **Debian packaging**: `debian/{config,templates,postinst,postrm}`
  renamed to `debian/open-bastion.{config,templates,postinst,postrm}`
  to disambiguate now that three binary packages are produced
  (`open-bastion`, `open-bastion-desktop`, `open-bastion-builder`).
  `debian/*.install` files dropped the redundant `debian/tmp/` prefix.

### Fixed

- **`ob-enroll`** no longer overrides the bash positional `set -e` due
  to `[ ... ] && X` chains at the end of `_load_config_yq`,
  `_load_config_awk`, `run_outputs_for_role` and `main` — these
  silently exited the process when their trailing test was false.
  All four functions now end with an explicit `return 0`.

- **`open-bastion-builder` (security)**: embedded client_secret is now
  stored base64-encoded in the generated shell installer so that a
  secret containing shell meta-characters (`$`, `` ` ``, `"`, `\`) can
  no longer break out of the bash literal and achieve command
  execution as root at install time. Tightened `is_valid_url` for the
  same reason. Conf-file substitution at install time switched from
  `sed` (which used `|` as a delimiter without escaping) to bash
  native `${var//pattern/repl}`.

- **`make install`** ships `config/openbastion.conf.example`,
  `config/service-accounts.conf.example`, the hardening / audit
  templates under `/usr/share/open-bastion/`, `README.md`, and the
  man pages, instead of leaving them out of the install set.

## [0.2.2] - 2026-05-21

Robustness release for the setup scripts and the session recorder. The
previous setup could brick a fresh bastion in several non-obvious ways
(failed enrollment + applied SSH/PAM lockdown, silently broken NSS,
PAM module rejecting its own generated config) and the ForceCommand
recorder broke scp / sftp / rsync. None of this changes the on-wire
protocol with LemonLDAP::NG — only the install path and the recorder
behaviour are affected.

### Fixed

- **`ob-bastion-setup`**: no longer locks down SSH/PAM before server
  enrollment has succeeded. Added a pre-flight check on
  `POST /oauth2/device` and reorganised `main()` into three phases:
  inert preparation → portal pre-flight + enrollment → SSH/PAM
  lockdown. In `--max-security`, enrollment failure is now FATAL and
  the script aborts before touching `/etc/ssh/sshd_config*`,
  `/etc/pam.d/sshd`, `/etc/pam.d/sudo`, etc. Inert files written
  during phase 1 are rolled back from `BACKUP_DIR` (or removed if
  no backup existed), so a failed run leaves the system unchanged.

- **`ob-bastion-setup`** (NSS): `configure_nss` no longer silently
  no-ops when `/etc/nsswitch.conf` ships with `passwd:` / `group:`
  commented out or missing. The new `nss_configure_db` helper handles
  three cases (already configured, active line present, missing/
  commented) and refuses to proceed if the resulting line still
  doesn't include `openbastion`. Without this fix, `getent passwd`
  returned nothing for LLNG-managed users and SSH cert auth failed
  with `Invalid user xxx` even though the certificate was valid.

- **`ob-bastion-setup`** (PAM config): `/etc/open-bastion/openbastion.conf`
  is now generated with `authorize_only = true` by default. Without
  this flag, `pam_openbastion`'s `config_validate()` requires both
  `client_id` and `client_secret` for OIDC token introspection —
  which the bastion never receives, since the user authenticates
  with an SSH certificate. Symptom of the old behaviour: PAM
  account step failed with `pam_openbastion: Invalid configuration`
  immediately after a successful certificate authentication.

- **`ob-enroll`**: dropped `curl -f` from `build_curl_opts()` so that
  HTTP 4xx responses surface the portal's actual error body. The
  script already checks `http_code != 200` manually; with `-f` curl
  exited non-zero before the body was read and the user was told
  `Failed to contact portal` regardless of whether the portal was
  unreachable or simply rejecting the request (unknown `client_id`,
  missing scope, Device Authorization Grant disabled, etc.). The
  error messages now include the JSON response and a list of common
  causes.

- **`ob-session-recorder`** (scp / sftp / rsync): the `ForceCommand`
  recorder used to wrap every command in `script` / `asciinema` /
  `ttyrec`, which spawns a PTY. File-transfer protocols exchange a
  binary stream over raw stdio and the PTY's `NL` → `CR+NL`
  translation corrupted it (clients hung or aborted with
  `Connection closed`). The new `is_file_transfer()` detects
  `scp -t/-f`, `sftp-server`, `internal-sftp` and `rsync --server`
  and `exec`s those commands directly via the user's shell. Metadata
  is still written (`format = "transfer"`); only the PTY recording
  is skipped.

- **`ob-session-recorder`** (channel hang): the background session
  timeout (`(sleep N; kill -ALRM $$) &`) inherited stdin/stdout/stderr
  from sshd. sshd waits for every process holding the channel FDs to
  release them before closing the channel, so even after a clean
  `scp` finished the client appeared to hang for up to
  `MAX_SESSION_DURATION` (8 h by default). The subshell now redirects
  its FDs to `/dev/null`, and a `TERM`/`HUP` trap kills the `sleep`
  grandchild on cleanup so we no longer leak an 8-hour sleep per
  session.

### Added

- **`ob-bastion-setup`**: `-c` / `--client-id`, `-S` /
  `--client-secret-file FILE` (use `-` for stdin) and support for the
  `OB_CLIENT_SECRET` environment variable. Secrets passed via file
  or env stay out of `/proc/<pid>/cmdline`. The credentials are
  forwarded to `ob-enroll` via env so they never appear on its
  command line either.

- **`ob-bastion-setup`**: interactive retry on enrollment failure.
  On `invalid_client` or similar, the script asks the user whether
  to provide / update credentials and tries again (up to 3 attempts)
  without restarting the whole setup. Credentials that succeed are
  persisted in `/etc/open-bastion/openbastion.conf` so future
  re-enrollments via `ob-enroll` alone keep working.

- **`ob-bastion-setup`**: interactive prompts for `--server-group`
  and `--client-id` when they are omitted on the CLI. The silent
  `SERVER_GROUP="bastion"` default has been removed. In `--yes`
  (non-interactive) mode both options must now be passed
  explicitly — the script errors out otherwise instead of using
  a default that probably does not match the LLNG configuration.

- **`ob-bastion-setup`** (summary): the post-run banner now reports
  enrollment outcome (`✓ Server enrolled`, `✓ Token installed`,
  `✗ Server enrollment FAILED`) and switches to
  `Bastion Configuration INCOMPLETE` with an `ACTION REQUIRED` block
  when enrollment did not succeed and the user chose to proceed
  anyway.

## [0.2.1] - 2026-05-20

Maintenance release that completes the `llng-pam-module` →
`open-bastion` rebranding in the setup scripts, docs and Docker
demos, and patches a regression in the upstream LemonLDAP::NG
portal image used by the demos. No behavioural change in the PAM
or NSS modules.

### Fixed

- **`ob-bastion-setup` / `ob-backend-setup`**: stop looking for the
  defunct `/usr/sbin/llng-pam-enroll` (renamed to `ob-enroll`); a
  fresh setup no longer prints `[WARN] Server not enrolled. Run
llng-pam-enroll manually after installation.` after a successful
  enrollment.

- **`ob-bastion-setup`**: give /var/lib/open-bastion/sessions mode 3771
  ob-bastion-setup posed mode 1770 (drwxrwx--T) on the sessions
  parent. The ob-session-recorder-wrapper setgid binary creates the
  per-user subdir while it holds effective gid ob-sessions, then
  drops back to the user's gid and execs the recorder script. With
  the parent at 1770 the connecting user (not a member of ob-sessions)
  has no traverse right on the parent, so the script cannot stat
  its own subdir and logs "User sessions directory ... does not
  exist and could not be created", leaving sessions unrecorded.

- Sweep the remaining `llng-*` leftovers across scripts, docs,
  configs and Docker demos so paths, modules, units, packages and
  internal identifiers match the names actually installed by the
  Debian / RPM packages:
  - binaries: `llng-pam-{enroll,heartbeat}`,
    `llng-{ssh-cert,session-recorder,principals}` → `ob-*`
  - modules: `pam_llng.so` → `pam_openbastion.so`,
    `libnss_llng.so` → `libnss_openbastion.so`
  - paths: `/etc/security/pam_llng.*` → `/etc/open-bastion/*`,
    `/var/{cache,log,lib}/pam_llng` → `.../open-bastion`
  - sshd: `/etc/ssh/llng_ca.pub` → `/etc/ssh/open-bastion_ca.pub`,
    dropins → `50-open-bastion-{bastion,backend}.conf`
  - systemd: `pam-llng-heartbeat.timer` → `ob-heartbeat.timer`
  - apt package: `libpam-llng` → `open-bastion`
  - bash/env vars: `PAM_LLNG_*`, `LLNG_RECORDER_*` renamed
    consistently
  - Tests updated to match (`test_ob_session_recorder.sh`,
    `test_integration_maxsec.sh`).
  - Legitimate references to the LemonLDAP::NG SSO portal and to
    the external `llng` CLI client are preserved.

- **CI**: bump GitHub Actions to versions running on Node.js 24
  (#115).

### Upgrade notes

- If you were driving `ob-session-recorder` via the `LLNG_*`
  environment variables (`LLNG_RECORDER_CONFIG`,
  `LLNG_SESSIONS_DIR`, `LLNG_RECORDER_FORMAT`, `LLNG_MAX_SESSION`),
  rename them to their `OB_*` counterparts.

## [0.2.0] - 2026-04-30

This release groups three independent opt-in features (service
accounts, session-containment hardening, syscall-level audit trace)
and a security-analysis update. None of them changes existing
behaviour: a v0.1.5 deployment upgrades to v0.2.0 with no flag set
and runs identically. (Note: v0.1.6 was prepared internally but
never published; its contents are folded into v0.2.0.)

### Added

- **Service accounts (machine accounts)** — local Unix accounts
  declared in `/etc/open-bastion/service-accounts.conf`
  (`0600 root:root`) that LemonLDAP::NG never sees, for CI agents
  and headless tooling.
  - `pam_openbastion` materialises the Unix user on first login
    (`create_user = true`), with forced uid/gid and auto-created
    primary group.
  - `libnss_openbastion` resolves service accounts so `sshd`'s
    pre-auth `getpwnam()` succeeds; path configurable via
    `service_accounts_file =` in `nss_openbastion.conf`.
  - Mode E support via `scripts/ob-service-account-keys`
    (`AuthorizedKeysCommand` helper) so plain (non-SSO-signed) keys
    can authenticate registered service accounts without breaking
    the `AuthorizedKeysFile none` guarantee.
  - New `docker-demo-token-svc/` variant (coexists with
    `docker-demo-token`) and integration tests
    (`tests/test_integration_token_svc.sh` + Phase 7 in
    `tests/test_integration_maxsec.sh`).

- **Session-containment hardening** (`ob-bastion-setup
--enable-hardening`, opt-in, off by default) — closes the known
  SSH evasion channels (`setsid`+`nohup` orphans, deferred
  `at`/`cron` jobs, `systemd-run --user` timers) without any new
  setuid binary.
  - `KillUserProcesses=yes` deployed via
    `/etc/systemd/logind.conf.d/open-bastion.conf` (SIGHUP-applied,
    non-disruptive — does not kill the admin's own session).
  - `/etc/at.allow` empty + `systemctl mask atd` disable `at(1)` for
    non-root users; `/etc/cron.allow` root-only disables `crontab(1)`
    for non-root users (cron itself stays up because Mode E uses
    `/etc/cron.d/open-bastion-krl`).
  - Pre-flight refusal if any non-root user has `Linger=yes`, which
    would let them schedule jobs via `systemd-run --user
--on-active=…` (operator must `loginctl disable-linger <user>`
    before re-running).
  - `nproc` cap (256, `@ob-service` group exempt) as defense in depth
    against fork-bomb-style runaway processes.
  - Templates ship under `/usr/share/open-bastion/hardening/` (read
    only; deployment artefacts in `/etc/` are written by
    `ob-bastion-setup`, not by dpkg/rpm).
  - New `doc/hardening.rst` and `tests/test_ob_bastion_setup_hardening.sh`
    (20 tests).

- **Primary audit trace via auditd** (`ob-bastion-setup
--enable-audit-trace`, opt-in, off by default) — syscall-level,
  tamper-evident audit independent of the pty session recording.
  - `/etc/audit/rules.d/open-bastion.rules`: `-S execve -S execveat`
    (both — `execveat` alone bypasses an `execve`-only rule),
    `-S connect`, watches on `/etc/passwd`, `/etc/shadow`,
    `/etc/group`, `/etc/sudoers` (and `.d`), `/etc/ssh/sshd_config`
    (and `.d`), `/var/lib/open-bastion/sessions/`, `/etc/open-bastion/`.
  - `/etc/cron.daily/open-bastion-audit-rotate` — daily SIGUSR1 to
    auditd; combined with `num_logs=7` gives ~1 week local
    retention.
  - `/etc/audit/auditd.conf` is **intentionally not modified** (it
    is a single admin-tunable file owned by the `audit` package; we
    use the drop-in mechanism `rules.d/` and document the
    recommended retention values for the admin to apply manually).
  - Warns and skips (does not refuse) if `auditd` is not installed
    so the rest of `ob-bastion-setup` continues normally.
  - `auditd` is declared as `Recommends:` (Debian) /
    `Recommends:` (RPM) — never installed silently.
  - New `doc/audit.rst` and `tests/test_ob_bastion_setup_audit.sh`
    (11 tests).

### Changed

- **Security analysis updated** (`doc/security/02-ssh-connection.rst`,
  `doc/security/99-risk-reduce.rst`):
  - **R-S18 corrected** — the previous claim that the setgid wrapper
    - sticky bit prevented users from deleting their own recordings
      was inaccurate: the per-user subdirectory is
      `2770 user:ob-sessions`, so the user is owner and can `rm` their
      own files. Score revised from `(P=1, I=1)` to `(P=2, I=1)` —
      syslog `auth.info` (start/end) and the new auditd watch on
      `/var/lib/open-bastion/sessions/` preserve the timeline and
      record any unlink even if the file is deleted. The wrapper still
      provides cross-user isolation (which is what it was always
      really doing).
  - **R-S19 (new)** — session-containment evasion via `setsid`/`nohup`.
    Initial `(P=3, I=3)`; residual `(P=1, I=1)` with hardening +
    audit trace activated.
  - **R-S20 (new)** — deferred action via `at`/`cron`/`systemd-run
--user --on-active=…`. Initial `(P=2, I=3)`; residual `(P=1, I=2)`
    with hardening (limit: pre-existing crontabs in
    `/var/spool/cron/crontabs/` are not purged on activation).
  - **R-S21 (new)** — action not captured by the pty (`execveat`,
    UDP `sendto`, `io_uring`, TIOCSTI, ptrace, intra-session
    `LD_PRELOAD`). Initial `(P=2, I=3)`; residual `(P=1, I=2)` with
    audit trace (limit: UDP `sendto`/`sendmsg` not traced by
    default — opt-in extension documented).
  - New section "Pistes d'amélioration — Containment et Traçabilité"
    in `99-risk-reduce.md` with concrete next-steps (privileged
    session collector, `audisp-syslog` forwarding, MAC profiles,
    cryptographic recording signatures, etc.).

### Security

- `libnss_openbastion`: enforce strict `0600 root:root` on
  `service-accounts.conf` (mirrors `pam_openbastion`).
- Service-account entries are not persisted to the on-disk NSS cache
  to avoid exposing local-only metadata.
- Hardening pre-flight is a **security gate**: the linger check
  fails the step (`return 1`, no `/etc/` writes) even under `--yes`,
  so an operator cannot accidentally bypass it in batch mode.

### Upgrade notes

- All three new features are **opt-in**:
  - Service accounts: leave `service_accounts_file` unset in
    `openbastion.conf` / `nss_openbastion.conf`.
  - Hardening: do not pass `--enable-hardening` to `ob-bastion-setup`.
  - Audit trace: do not pass `--enable-audit-trace`.

  A v0.1.5 deployment upgraded to v0.2.0 with no flag set behaves
  exactly like v0.1.5.

- On a dedicated bastion host, the recommended invocation is now
  `ob-bastion-setup --portal … --enable-hardening --enable-audit-trace`.
  Both flags can be combined with `--max-security` (Mode E).

- The hardening step refuses to run if any non-root user has
  `Linger=yes`. If you have legitimate lingering services, disable
  linger (`loginctl disable-linger <user>`) before re-running, or
  leave `--enable-hardening` off.

- `auditd` is a `Recommends:` not `Depends:` — it is **not**
  pulled in automatically by `apt install --no-install-recommends`.
  Operators who want the audit trace must `apt install auditd`
  explicitly.

- `v0.1.6` was prepared internally (CHANGELOG entry + commit
  `c591109`) but **never tagged or published**. Its contents are
  folded into v0.2.0; no v0.1.6 → v0.2.0 upgrade path exists.

## [0.1.5] - 2026-04-20

### Security

- **SSH key fingerprint binding on `/pam/authorize` and `/pam/verify`**
  (requires LemonLDAP::NG **PamAccess ≥ 0.1.16** and **SSHCA ≥ 0.1.16**).
  `pam_openbastion` now forwards the SHA256 fingerprint of the SSH key
  used to open the session in the JSON body of both endpoints. LLNG
  cross-checks it against the user's persistent session (`_sshCerts`)
  and rejects the call if the certificate is unknown, revoked, or
  expired — independently of the local `sshd` KRL. This closes a gap
  where a certificate revoked on the portal could still open a session
  (or escalate via sudo) until the KRL propagated, or at all if
  `RevokedKeys` was missing from `sshd_config`.
- **Out-of-band fingerprint channel** for modern OpenSSH (≥ 9.x), which
  does not propagate `SSH_USER_AUTH` to the PAM environment during
  `pam_acct_mgmt`:
  - New helper `/usr/local/sbin/ob-ssh-principals`, wired as
    `AuthorizedPrincipalsCommand %u %f` by `ob-bastion-setup` and
    `ob-backend-setup`. It drops the fingerprint to
    `/run/open-bastion/ssh-fp/<sshd-session-pid>.fp` atomically
    (`mktemp` + `mv`).
  - `pam_openbastion` walks `/proc` up to the `sshd-session` ancestor
    and reads the matching file, with strict validation: directory not
    group/world-writable, file regular, owner == spool directory owner,
    mode `0600`, `nlink == 1`, content matches `SHA256:<base64>`, size
    ≤ 512 B. Fall back to parsing `SSH_USER_AUTH` if a custom-patched
    sshd does expose it.
  - Spool directory deployed as `0700 nobody:nogroup` (the
    `AuthorizedPrincipalsCommandUser`); hardened `systemd-tmpfiles`
    drop-in (`/etc/tmpfiles.d/open-bastion-ssh-fp.conf`) recreates it
    at boot so `/run` wipes do not silently disable the binding.
- **Strict SHA256 filter.** `pam_openbastion` refuses to forward a
  fingerprint that is not in the `SHA256:<base64>` form expected by
  LLNG (so an `sshd` configured with `FingerprintHash md5` cannot
  trigger systematic HTTP 400 from the portal). Non-SHA256 values are
  discarded and the call falls back to the pre-binding behaviour.

### Added

- `ob_client`: new top-level `fingerprint` field in `/pam/authorize`
  and `/pam/verify` request bodies when available. `ob_verify_token()`
  grows an optional `fingerprint` parameter.
- `ob_ssh_cert_info_t`: new `key_fingerprint` field populated from the
  spool or, as a fallback, from `SSH_USER_AUTH`.
- Integration tests (`tests/test_integration_{docker,maxsec}.sh`):
  three new cases — fingerprint accepted/unknown/malformed on
  `/pam/authorize`, rejection of a certificate revoked via
  `/ssh/myrevoke` without KRL refresh, and an end-to-end SSH attempt
  with that revoked certificate that must be refused at the PAM
  `account` phase.

### Upgrade notes

- Re-run `ob-bastion-setup` or `ob-backend-setup` on every bastion /
  backend: they now install `/usr/local/sbin/ob-ssh-principals`, the
  `/run/open-bastion/ssh-fp` spool, and the `systemd-tmpfiles`
  drop-in. The `AuthorizedPrincipalsCommand` line in
  `sshd_config.d/50-llng-bastion.conf` is updated to pass `%u %f`.
- Bastions running against a LemonLDAP::NG portal without PamAccess
  0.1.16 remain fully functional: the portal ignores the `fingerprint`
  field (backward-compatible). The extra security layer activates as
  soon as the portal is upgraded.
- `ExposeAuthInfo yes` is **no longer required** for the fingerprint
  binding (the helper + spool are self-sufficient); it remains useful
  for session auditing.

## [0.1.4] - 2026-04-18

### Security

- **Session recorder wrapper** (`ob-session-recorder-wrapper`): full rewrite
  with defense-in-depth against privilege escalation
  - Explicitly drop elevated gid via `setregid()` before `exec` (fixes a
    vector where the `ob-sessions` gid would leak into the recorder
    script's saved gid and child processes)
  - Switch to directory-based privilege separation: the wrapper creates
    `$SESSIONS_DIR/$USER` with mode `2770` (setgid) so files inside
    inherit the `ob-sessions` group without the script needing elevated
    gid
  - Sanitize environment before `exec`: strip `LD_PRELOAD`,
    `LD_LIBRARY_PATH`, `LD_AUDIT`, `BASH_ENV`, `ENV`, `SHELLOPTS`,
    `BASHOPTS`, `CDPATH`, `GCONV_PATH`, `HOSTALIASES`, `LOCALDOMAIN`,
    `LOCPATH`, `MALLOC_TRACE`, `NIS_PATH`, `NLSPATH`, `RESOLV_HOST_CONF`,
    `RES_OPTIONS`, `TMPDIR`; force `PATH=/usr/sbin:/usr/bin:/sbin:/bin`
  - Validate username against `^[a-z_][a-z0-9_.-]*$` before use in
    path construction (prevents path traversal)
  - Resolve username from the real uid via `getpwuid()` instead of a
    user-controllable env variable
  - Fix TOCTOU races in session directory creation by using
    `fstat`/`fchown`/`fchmod` on an opened fd (CodeQL)
- **`scripts/ob-session-recorder`**: derive `SESSION_USER` from `id -un`
  instead of `$USER`; validate with the same regex
- **NSS module** (`libnss_openbastion`):
  - Config file and token file now opened with `O_NOFOLLOW` and verified
    via `fstat`: must be owned by root, must be a regular file, must
    not be group/world-writable; token file must not be
    group/world-readable
  - Add integer overflow check and 256 KB response cap in
    `write_callback`
  - Emit syslog diagnostics for every previously-silent rejection path
- **Defense-in-depth sudo**:
  - New system group `open-bastion-sudo` created automatically by
    `debian/postinst` and the RPM pre-install scriptlet
  - `pam_openbastion` session hook syncs membership on every login:
    `sudo_allowed=true` → add user to the group, `false` → remove
  - `nscd` group cache invalidated after a membership change so `sudo`
    sees the update immediately
  - `ob-bastion-setup` writes `/etc/sudoers.d/open-bastion` as
    `%open-bastion-sudo ALL=(ALL) ALL` for new installs (does not
    overwrite an existing file)

### Fixed

- **NSS configuration path**: `libnss_openbastion` now reads its config
  from `/etc/open-bastion/nss_openbastion.conf` — where CMake installs
  it and where `ob-bastion-setup`/`ob-backend-setup` have always
  written. The module was hard-coded to `/etc/nss_llng.conf` (leftover
  from the `llng-pam-module` → `open-bastion` rename), so NSS never
  found its config and silently refused to resolve users. Docker demos
  masked this with a `useradd -m` fallback that created local accounts
  whenever NSS failed; the fallback is removed and demos now fail fast
  on real NSS breakage
- `ob-bastion-setup` / `ob-backend-setup`: update internal variable and
  write config to the new NSS path

### Added

- **`quick-start/`** directory: minimal 2-container demo (LLNG portal +
  single SSH server) using `yadd/lemonldap-ng-portal` directly,
  relying on the plugin autoloader (no `customPlugins` edit needed).
  README documents installing the four Open-Bastion plugins
  (`pam-access`, `ssh-ca`, `oidc-device-authorization`,
  `oidc-device-organization`) on an existing LemonLDAP::NG via
  `lemonldap-ng-store` or Debian packages
- `docker-demo-cert/README.md`: hands-on enrollment walkthrough fully
  refreshed (container names, config paths, script names) after the
  `llng-*` → `open-bastion`/`ob-*` rename

### Upgrade notes

- **NSS config path**: if you deployed v0.1.3 and ran
  `ob-bastion-setup` or `ob-backend-setup`, you have an orphaned
  `/etc/nss_llng.conf`. Re-running the setup script after upgrade
  writes the config to the new path and fixes user resolution. You can
  then `rm /etc/nss_llng.conf` to clean up. The Debian/RPM postinst
  does not migrate it automatically.
- **Session recorder usernames**: usernames with characters outside
  `[a-z_][a-z0-9_.-]*` (e.g. AD-style `DOMAIN\user` or `user@realm`)
  are now rejected by the wrapper. Open-Bastion's NSS module generates
  POSIX-safe usernames, so this only affects custom integrations.
- **NSS token file permissions**: the module now requires
  `/etc/open-bastion/token` to be mode `0600 root:root`. `ob-enroll`
  writes it with these permissions by default; custom deployments using
  `0640` with a group read will need to tighten.

## [0.1.3] - 2026-04-16

### Security

- **Session recording privilege separation** via setgid wrapper
  (`ob-session-recorder-wrapper`, group `ob-sessions`, directory mode
  `1770`)
- New risk R-S18: session recording tampering (mitigated P=1/I=1)

### Fixed

- PAM module name: `pam_llng.so` → `pam_openbastion.so` across scripts
  and setup tooling
- NSS module symbols: `_nss_llng_*` → `_nss_openbastion_*`
- NSS `nsswitch.conf` source name uses `openbastion`; `server_token_file`
  config key aligned
- `ob-enroll`: send `client_secret` to the device endpoint (optional but
  accepted by RFC 8628)
- `ob-bastion-setup`: add `Include` directive, `AuthorizedPrincipalsCommand`,
  `PermitRootLogin no`, NSS configuration, `pam_mkhomedir.so`
- Session recorder paths: `ob-session-recorder`, `/etc/open-bastion/`
- Sudo Mode E: remove `pam_unix.so` from `account` stack (NSS-only
  users), create `/etc/sudoers.d/open-bastion`

### Added

- Pre-hardening bootstrap: `securetty ttyS0`, `PermitRootLogin no`,
  emergency-access service account

## [0.1.2] - 2026-04-13

### Added

- **Mode E: Maximum Security** (#100): New security configuration enforcing the
  strictest SSH posture
  - SSH authentication via SSO-signed certificates only (`AuthorizedKeysFile none`)
  - sudo only via fresh LLNG temporary token (PAM-access re-authentication)
  - Mandatory KRL (Key Revocation List) with automatic refresh via `/ssh/revoked`
  - `--max-security` option in `ob-backend-setup` and `ob-bastion-setup` scripts
  - KRL refresh script with proper SSL/timeout option inheritance
- **docker-demo-maxsec**: Full Docker Compose demo for Mode E architecture
- **CI integration tests for Mode E** (`test_integration_maxsec.sh`): Validates
  certificate-only auth, unsigned key rejection, KRL configuration, sudo PAM
  hardening, and password authentication is disabled
- **EBIOS security study refactored** for maximum security target:
  - `doc/security/00-architecture.rst` translated to French with Mode E introduction
  - `doc/security/02-ssh-connection.rst` simplified to single architecture (Mode E)
  - `doc/security/03-offboarding.rst` simplified to Mode E offboarding procedure
  - New risks R-S15 (stale KRL) and R-S16 (sudo escalation) documented

### Fixed

- **`OB_BASTION_JWT` → `LLNG_BASTION_JWT`**: Aligned environment variable name
  across all files to match the actual PAM module code and `ob-ssh-proxy`
- **`AllowAgentForwarding no`** on bastion: Agent forwarding is not needed
  (ob-ssh-proxy handles JWT injection, not ProxyJump)
- **ProxyJump references replaced with `ob-ssh-proxy`** in security documentation:
  native ProxyJump is incompatible with bastion JWT injection
- **KRL format validation**: Verify SSH KRL magic bytes (`SSHKRL`) before replacing
  the revocation file, preventing HTML error pages from breaking sshd

## [0.1.1] - 2026-02-07

### Added

- **Supplementary groups synchronization** (#95): LLNG can now manage Unix supplementary
  groups on target servers via the `managed_groups` configuration
  - **Local whitelist for managed groups** (`allowed_managed_groups`): Defense-in-depth
    option to restrict which groups LLNG can modify on each server
- **CrowdSec IP/CIDR whitelist** (#96): New `crowdsec_whitelist` option to bypass
  CrowdSec checks for trusted IPs/networks (VPN exit nodes, corporate NAT)
  - Supports IPv4, IPv6, and CIDR notation
  - Prevents self-inflicted DoS on shared IPs

### Fixed

- **TOCTOU race condition in cache_key.c** (#97): Use `open()` with
  `O_CREAT|O_EXCL|O_NOFOLLOW` instead of `fopen()` to prevent symlink attacks
- Check `fclose()` return value to detect flush errors before rename

## [0.1.0] - 2025-02-07

Initial release.
