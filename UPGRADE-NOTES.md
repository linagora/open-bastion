# Upgrade notes

What you have to do so nothing stops. [CHANGELOG.md](CHANGELOG.md) lists the
changes; this is the subset that needs an action or a decision. Only versions
that need something are listed.

Open Bastion and the LemonLDAP::NG plugins
([linagora/lemonldap-ng-plugins](https://github.com/linagora/lemonldap-ng-plugins))
move independently, so each part below says when it applies.

## Unreleased

**The plugins require LemonLDAP::NG 2.24.0 or later.** 2.23 is not an LTS
release: upgrade the portal before the plugins.

**Enrolment approvers must satisfy the RP's access rule** (LLNG plugin
`oidc-device-authorization`). When you upgrade the plugin, check the access
rule of each relying party used for enrolment. New enrolments are refused if:

- it excludes the admins who enrol hosts;
- it only accepts other grant types: `$_oidc_grant_type` is `device_code` here;
- it depends on the request (`$ip`, `$ENV{...}`, `inSubnet()`) and does not
  accept both the admin's browser, at approval, and the enrolled host, which
  collects the tokens.

Already enrolled devices keep working: neither `/pam/heartbeat` nor the refresh
grant goes through this check, nor the level check below. This includes any
device approved by a user they would refuse. If a relying party has an access
rule or a required authentication level, review its past enrolments (audit code
`ISSUER_OIDC_DEVICE_AUTH_APPROVED`, fields `user` and `rp`; the level of the
approver is not recorded) and revoke the unwanted ones.

**The OIDC service rule now applies to approvers** (same plugin). Users refused
by `issuerDBOpenIDConnectRule` can no longer approve or deny a device: check
that your enrolling admins satisfy it, and that a rule which depends on the
request also accepts the enrolled hosts. Devices already enrolled keep working:
review past approvals as above if the rule is restrictive.

**The RP's required authentication level now applies to approvers** (same
plugin). An admin whose session is below it (`oidcRPMetaDataOptionsAuthnLevel`,
or `defaultAuthnLevel`) is offered a session upgrade when `upgradeSession` is
enabled, then submits the code again. Enrolments are refused if the admin cannot
reach the level: check that your enrolling admins have the required second
factor. A level expression that depends on the request must also accept the
enrolled host. On a portal with several nodes and no shared message broker, a
node may keep the level from before the upgrade in its session cache for a few
minutes and answer `access_denied` to the host: start the enrolment again.

**A device approved by a user keeps its offline access longer** (same plugin):
for `oidcRPMetaDataOptionsOfflineSessionExpiration`, or
`oidcServiceOfflineSessionExpiration` (30 days by default), instead of until
the end of the approver's SSO session. Lower the value if this is too long for
your relying parties. A device approved before the upgrade has to be approved
once more when its token expires. The relying party's access rule
(`oidcRPMetaDataOptionsRule`) is not evaluated again on an offline refresh, as
with the authorization code flow: a user who loses access to the relying party,
but still exists, keeps the offline access until the token expires. A host that
sends heartbeats (`/pam/heartbeat`) extends its token each time, without any
check on the user: revoke the token to end its access. The longer lifetime does
not concern hosts enrolled with `oidc-device-organization`.

**Refresh tokens of the device flow now go through the
`oidcGenerateRefreshToken` hook** (same plugin), enrolled hosts included, and
write an `ISSUER_OIDC_REFRESH_TOKEN` audit record. If you have a custom plugin
on this hook, check that it accepts them: when it refuses the token, the
enrolment fails with `server_error`.

**`ISSUER_OIDC_DEVICE_AUTH_RULE_DENIED` audit records** (same plugin) carry
`user_code_hash` instead of `user_code`, and the CrowdSec alert for an invalid
code no longer quotes it. Adapt any parser that reads them.

**Scripts that approve a device** (same plugin) must take the form token from
`GET /device` with the session cookie they submit, and send `action=approve`.
A form opened before the upgrade must be reloaded.

## 0.8.0

**The EBIOS RM study left the documentation package.** `open-bastion-doc` no
longer ships `doc/security/` (the French risk study). The risk analysis is
maintained outside this repository. What an operator needs from it is now
section *Conditions of employment* of *Security features*
(`/usr/share/doc/open-bastion-doc/html/security.html`), which the setup
scripts and `ob-portal-prerequisites.txt` cite. The revocation procedure that
sat in the same directory left with it: it was a runbook for the deploying
organisation, not a description of the product. What stays product-specific is
the lifecycle paragraph of *Access & Permissions* and the KRL propagation
documented with `ob-krl-refresh`.

**Service accounts (#358).** `key_fingerprint` is now enforced. Before
upgrading, check on each host that every key a service account can log in
with has it, or the account is locked out:

```sh
for f in /etc/open-bastion/service-accounts.d/*.pub; do ssh-keygen -lf "$f"; done
grep -E '^\[|key_fingerprint' /etc/open-bastion/service-accounts.conf
```

and the same for any `~<name>/.ssh/authorized_keys`. Then re-run the setup
on each bastion and standalone host: its `sshd` PAM stack must end with
`session [success=ok perm_denied=die default=ignore] pam_openbastion.so`
(a hand-written `session optional pam_openbastion.so` ignores the refusal
of an undeclared key). Backends already have `session required`.

**NSS cache (#493).** `ob-heartbeat` now refreshes the passwd entries of
the users of the open sessions, so an idle session keeps resolving its own
uid, and the default `cache_ttl` of `nss_openbastion.conf` goes from 300 to
900 seconds: below 900, a record can still expire between two heartbeats.
Re-running the setup (or replaying the Ansible role) writes 900 where the file
says 300, the value every previous setup wrote, and keeps any other valid
value. Without a rerun, edit `/etc/open-bastion/nss_openbastion.conf` by hand.
The module reads that file once per process, so after changing it, restart
the long-running root daemons that loaded the module (`auditd`, the Wazuh
agent, `systemd-logind`, `nscd`...):

```sh
for p in $(grep -l libnss_openbastion /proc/[0-9]*/maps 2>/dev/null | cut -d/ -f3); do
  ps -o pid,user,lstart,cmd --no-headers -p "$p"; done
```

**The portal.** Upgrade every LemonLDAP::NG portal node together when deploying
the `pam-access` plugin from this release. The bastion voucher record id now
length-prefixes the user, so a node does not see the vouchers of another
version:

- a session open during the upgrade is answered `voucher_expired` until the
  user reconnects;
- if the user connects again meanwhile, the new nonce replaces the one the open
  shell holds, and that shell gets `voucher_mismatch` until it reconnects.

Both self-heal on the next login; a node-by-node rollout stretches the window.

**Backends outside maximum security.** Re-run `ob-backend-setup` (or replay
the Ansible role) so `/etc/pam.d/sudo` and `/etc/pam.d/sudo-i` get the two
new account lines in front of `pam_localuser` (#359). Until then an SSO user
that `create_user` put in `/etc/passwd` keeps a `sudo` right revoked in the
portal until their next SSH login. A local admin who is a member of
`open-bastion-sudo` is now checked by the portal, which refuses an account it
does not know: take them out of that group (`gpasswd -d <name>
open-bastion-sudo`) and give them their own `sudoers` rule. Service accounts
are not affected: the module leaves them to `pam_localuser` and `sudoers`.

## 0.7.0

**Part A — on every bastion and backend.** Always required.

**Part B — the portal.** Required for production: the two settings in
[B0](#b0-required-before-070-goes-to-production) exist only on plugins 0.6.0.

If you do both: Part A on every host first, then Part B.

**Part C — scripts that call `ob-builder`, and Ansible inventories.** Only if
a script passes `--output-shell` or `--bundle`, if a generated role tree is
driven by your own inventory, or if a build declares `service_accounts:`.

---

## Part A — on every host

### A1. Finish the upgrade

```sh
sudo ob-post-upgrade
```

Installing the package is not enough: until this runs, the SSH fingerprint
binding stays on the old `nobody`-owned spool, and the logs show:

```
SSH fp spool /run/open-bastion/ssh-fp is owned by uid 65534, not root
```

It takes no arguments and is safe to re-run. It does not enrol and does not
touch `openbastion.conf`, the server token, `sshd_config` or PAM stacks.
`--dry-run` shows what it would change. Re-running the setup script works too.
On a bastion that records sessions it also changes the login shell of SSO users:
see [A7](#a7-sso-users-log-in-through-ob-login-shell-on-a-recording-host).

In the setup's sshd drop-in it adds `%t %k` to the `AuthorizedPrincipalsCommand`
line (`%u %f` → `%u %f %t %k`, backend `%u %f %i` → `%u %f %i %t %k`), keeps a
`.bak-<timestamp>` copy, checks the result with `sshd -t` and reloads sshd. A
line of any other shape, or one in `sshd_config` itself, stops it: re-run the
setup script, or add `%t %k` by hand and reload sshd.

If it cannot enable `ob-fp.socket` it stops and says so: logins would have no
fingerprint binding, and would be refused with `fingerprint_required = true` or
a portal enforcing `pamAccessRequireFingerprint`.

### A2. Check the sshd PAM stack refuses passwords

```sh
grep '^auth' /etc/pam.d/sshd     # expect: auth required pam_deny.so
```

`pam_permit` there means the host accepts **any password for any authorized
account**, and the upgrade does not fix it. Re-run the setup script (it backs
the file up) or edit the line by hand. Only `/etc/pam.d/sshd`: in mode-c,
`/etc/pam.d/sudo` is meant to permit.

### A3. Check the permissions of `cache.key`

```sh
ls -l /etc/open-bastion/cache.key     # expect: -rw------- root root
```

A group- or world-readable key is now rejected (and logged). Fix it with:

```sh
chown root:root /etc/open-bastion/cache.key && chmod 600 /etc/open-bastion/cache.key
```

Until then, each desktop-SSO user needs one online re-authentication, as
existing offline cache entries cannot be read. No lockout.

### A4. Before re-running a setup script with `--node-role`

**`--node-role` now configures the role it names**; it used to set only the
label. Re-running a command whose `--node-role` does not match the host
switches the host's role. Check that label and configuration agree:

```sh
grep '^node_role' /etc/open-bastion/openbastion.conf
ls /etc/ssh/sshd_config.d/*-open-bastion-*.conf   # -bastion.conf or -backend.conf
```

`-backend.conf` goes with `node_role = backend`, `-bastion.conf` with
`bastion` or `standalone`. If they disagree, fix your command: the drop-in is
what the host really is.

**A role switch** (bastion or standalone ↔ backend):

- The old role's sshd drop-in is backed up and removed. Without
  `/etc/ssh/sshd_config.d`, the switch is refused: remove the old block from
  `sshd_config` by hand first.
- The principals helper is replaced just before sshd restarts. Until sshd
  restarts, certificate logins through the other role's configuration are
  denied: restart sshd if the setup could not.
- **Bastion → backend:** `ob-cert.socket` and `ob-record.socket` are disabled
  and `/etc/open-bastion/ssh-proxy.conf` removed. Kept: `session-recorder.conf`,
  the recordings in `/var/lib/open-bastion/sessions` and
  `ob-session-prune.timer`, which keeps expiring them.
- **Backend → bastion:** `/etc/pam.d/sudo`, `/etc/pam.d/sudo-i` and
  `/etc/sudoers.d/open-bastion` are kept (unless `--max-security`), so SSO users
  authorized for sudo can still elevate; the run warns. If they must not,
  restore your distribution's PAM files and delete the sudoers drop-in.
  `allowed_bastions` is kept but unused.

Now refused, before any change:

- `ob-backend-setup --no-sudo --max-security`;
- an option of one role with `--node-role` naming another, e.g.
  `ob-backend-setup --node-role standalone --allowed-bastions ...`;
- `--yes` under a command name other than `ob-bastion-setup`,
  `ob-backend-setup` or `ob-standalone-setup`, without `--node-role`.

### A5. Check the cron jobs moved to systemd timers

Only on hosts set up with `--max-security` or `--enable-audit-trace`.
`/etc/cron.d/open-bastion-krl` and `/etc/cron.daily/open-bastion-audit-rotate`
(or `cron.weekly`) keep running after the upgrade, and the postinst says when a
host still has them. The `ob-post-upgrade` of [A1](#a1-finish-the-upgrade), or
a new setup run, replaces them with `ob-krl-refresh.timer` and
`ob-audit-rotate.timer` on the same schedule, and removes each job only once
its timer is active. If a timer cannot be armed, the job is kept and
`ob-post-upgrade` exits 1.

```sh
systemctl list-timers ob-krl-refresh.timer ob-audit-rotate.timer
ls /etc/cron.d/open-bastion-krl /etc/cron.daily/open-bastion-audit-rotate  # expect: gone
```

A job you edited (restricted hours, several jobs in the file, another user, a
modified audit script) is left in place next to its timer, with a warning; until
you delete it, both run. Port the change with `systemctl edit` on the timer,
then delete the old file.

Afterwards, the refresh uses `timeout` from `openbastion.conf` (10 s as the
setup writes it) instead of 30 s, and a failed refresh fails
`ob-krl-refresh.service` (`systemctl is-failed ob-krl-refresh.service`).
`--enable-hardening` no longer asks for `root` in `/etc/cron.allow`; an
existing file is left as it is.

### A6. Check session recording on bastions

- **Sessions are cut after `max_duration`**: 8 hours on a bastion set up by
  `ob-bastion-setup`, 24 hours where the file has no value. Check
  `grep max_duration /etc/open-bastion/session-recorder.conf` and raise it if
  needed (`0` disables it). A recording also ends after 7 days: to raise that,
  `systemctl edit ob-record@.service` and set
  `Environment=OB_RECORD_MAX_SEC=<seconds>`.
- **`OB_RECORDER_CONFIG`, `OB_RECORDER_FORMAT`, `OB_MAX_SESSION` and
  `OB_SESSIONS_DIR` are ignored.** If you set any of them (`/etc/environment`,
  a pam_env file, `SetEnv` in `sshd_config`), move the setting to
  `session-recorder.conf` or to the `ForceCommand` line (`-c FILE`,
  `-f FORMAT`).
- **Only genuine scp, rsync and sftp commands run as transfers**; anything else
  is recorded as a terminal session, where a binary protocol fails. Known
  cases: rsync with `--secluded-args` (`-s`, or `RSYNC_PROTECT_ARGS` on the
  client), and remote paths written with shell syntax (`$HOME`, quotes) rather
  than backslash escapes. Refusals are logged:
  `journalctl -t ob-session-recorder | grep transfer-like`.
- **A user's 17th concurrent recorded session is refused** (systemd 256 or
  newer). Raise `MaxConnectionsPerSource` with `systemctl edit ob-record.socket`
  if your users need more.

Sessions open during the upgrade finish normally.

### A7. SSO users log in through `ob-login-shell` on a recording host

Bastions and standalone hosts that record sessions (set up without
`--disable-session-recorder`). Not backends.

The package alone does not switch an existing host; its postinst says when one
needs it. Run `sudo ob-post-upgrade` ([A1](#a1-finish-the-upgrade)), or re-run
the setup script. Either one:

- adds `force_shell = /usr/sbin/ob-login-shell` to
  `/etc/open-bastion/nss_openbastion.conf`. `ob-post-upgrade` changes nothing
  else in the file, and leaves a `force_shell` you set yourself alone, with a
  warning. `default_shell` becomes the shell of the recorded session;
- lists the launcher in `/etc/shells`;
- restarts `nscd` if it runs. No NSS cache needs purging.

A setup run also adds `PermitUserEnvironment no` to the sshd drop-in.

Check it:

```sh
getent passwd <an SSO user> | cut -d: -f7   # expect: /usr/sbin/ob-login-shell
grep ^force_shell /etc/open-bastion/nss_openbastion.conf
```

What changes for SSO users on a recording host:

- **The portal's per-user shell no longer applies**: every recorded session
  runs `default_shell`. Backends still honour the portal's shell.
- **A `Match` block in `sshd_config` no longer exempts them from recording.**
  Exemptions work for local accounts only.
- **`su - <sso user>`, `sudo -i -u <sso user>` and their console logins are
  recorded**, and fail like SSH when the recording sink is down. Keep a local
  account, root on the console for instance, as your rescue path.
- **Their session environment is rebuilt**: only `TERM`, the `SSH_*` variables
  sshd sets, locale names, `XDG_RUNTIME_DIR` and `XDG_SESSION_*` are kept, and
  `PATH` is `/usr/local/bin:/usr/bin:/bin:/usr/games`. Variables set through
  `pam_env`, `SetEnv` or `AcceptEnv` (`TZ`, for instance) no longer arrive: set
  them in the shell's system-wide startup files.

Local accounts keep their shell. To give one that logs in over SSH the same
protection: `chsh -s /usr/sbin/ob-login-shell <user>`.

### A8. `openbastion.conf.example` is gone

`/etc/open-bastion/openbastion.conf.example` is no longer shipped: the upgrade
removes it, or keeps it as `.dpkg-bak` (Debian) or `.rpmsave` (RPM) if you
edited it. Every option, commented out with its default, is now in
`/usr/share/open-bastion/openbastion.conf.reference`; read it there, not in a
copy you keep under `/etc`. Your `openbastion.conf` is not touched.

### A9. The portal must speak TLS 1.3

Every connection to the portal now requires TLS 1.3: the PAM and NSS modules,
`ob-cert-daemon` and the commands, `ob-enroll` and `ob-heartbeat` included.
Until now only the PAM module did, so a portal limited to TLS 1.2 enrolled
hosts and kept their tokens alive while every login failed. Check from one
host, before upgrading:

```sh
curl --tlsv1.3 -sS -o /dev/null https://auth.example.com/ && echo OK
```

A portal that fails it goes behind a TLS 1.3 terminator; there is no setting
to lower the minimum. `min_tls_version` is no longer one: an existing line is
ignored, and logged when it asks for anything but `13`.

### A10. `cert_pin` is enforced now — check it before upgrading

Until 0.7.0 nothing applied `cert_pin` (#332). It is now enforced by the PAM
module, the NSS module and `ob-cert-daemon`, so a pin set long ago and never
updated refuses every call to the portal after the upgrade: no SSH login, no
`sudo`, no SSO user resolved. A pin mismatch is a refusal, not an outage, so
the offline authorization cache does not answer it either. On a host with a
`cert_pin` line in `/etc/open-bastion/openbastion.conf`, compare it with the
portal's key first:

```sh
openssl s_client -connect auth.example.com:443 -servername auth.example.com </dev/null 2>/dev/null \
  | openssl x509 -pubkey -noout \
  | openssl pkey -pubin -outform der \
  | openssl dgst -sha256 -binary | base64
# must equal the part after sha256// in cert_pin
```

Put both the current and the next key in the line (`sha256//A;sha256//B`)
before renewing the portal's certificate, or remove the line. An invalid
value (anything but `sha256//<base64>` or the path of a public key) is now
refused, by the PAM module at load time and by the NSS module and
`ob-cert-daemon` at their next call.

The NSS module also reads `request_signing_secret` and `cert_pin` from
`openbastion.conf` now, and makes no portal call when that file is missing or
readable by group or others: keep it `0600 root`, as every setup writes it.

### A11. Service accounts are local accounts you manage

Only on hosts with a `/etc/open-bastion/service-accounts.conf`.

Open Bastion no longer creates a service account, resolves it through NSS, or
manages its `sudo` (#353). It still serves its key
(`/etc/open-bastion/service-accounts.d/<name>.pub`), exempts the names in
`service-accounts.conf` from the SSO, and records their sessions on a bastion.
See [doc/service-accounts.rst](doc/service-accounts.rst).

**An account that logged in before the upgrade keeps working**: the old module
wrote it to `/etc/passwd` at its first login. **One that never logged in must
be created by hand**, before or after the upgrade; sshd refuses it until then.
List the missing ones:

```sh
sudo sed -n 's/^[[:space:]]*\[\(.*\)\][[:space:]]*$/\1/p' /etc/open-bastion/service-accounts.conf \
  | while read -r u; do getent -s files passwd "$u" >/dev/null || echo "missing: $u"; done
sudo useradd --system --create-home --shell /usr/sbin/ob-login-shell <name>   # bastion, standalone
sudo useradd --system --create-home --shell /bin/bash <name>                  # backend
```

**`sudo` for a service account stops working at the upgrade** unless a
`sudoers` rule of yours grants it. The module no longer grants or refuses it,
under any scenario. Memberships of `open-bastion-sudo` are left as they are, but
the module no longer adds or removes service accounts there, and that group's
rule asks for an authentication they cannot provide. Before upgrading, give
each account that needs `sudo` a `NOPASSWD` rule, for instance for Ansible's
`become`, and take it out of the group:

```sh
sudo visudo -f /etc/sudoers.d/service-accounts   # ansible ALL=(ALL) NOPASSWD: ALL
sudo gpasswd -d ansible open-bastion-sudo
```

`sudoers` applies the last rule that matches: while the account is still in
`open-bastion-sudo`, a rule in a file that sorts before `open-bastion` loses to
that group's.

That is enough on every scenario but maximum security. **Under maximum
security** the `sudo` stack refuses every local account, service accounts now
included: they keep SSH access and lose `sudo`. Restoring it takes a hand edit
of `/etc/pam.d/sudo` and `/etc/pam.d/sudo-i`, which gives up the scenario's
promise that every elevation goes through the SSO and is undone by a setup
re-run: see the `sudo` section of the service accounts documentation before
deciding.

**On a bastion or standalone host that records**, check each account's shell:

```sh
getent passwd <name> | cut -d: -f7     # expect: /usr/sbin/ob-login-shell
sudo usermod -s /usr/sbin/ob-login-shell <name>
```

With `/bin/bash`, the account's `~/.bashrc` runs before the recorder, outside
the recording. Nothing enforces the shell; the accounts the old module created
got the `shell` of `service-accounts.conf`, or the module's default.

`uid`, `gid`, `shell`, `home`, `gecos`, `sudo_allowed` and `sudo_nopasswd` in
`service-accounts.conf` are ignored, with a warning in the logs; nothing is
refused. Remove them once the local account and the `sudoers` rule match what
they said: only the section name and `key_fingerprint` remain. A section the
old module dropped for a `shell` or `home` outside the approved lists is now
loaded, so its name is exempt from the SSO: delete the sections you do not
want.

---

## Part B — before moving the portal to plugins 0.6.0

### B0. Required before 0.7.0 goes to production

Until both portal settings are set, **any compromised enrolled host can pose as
a bastion** on `/pam/authorize` and obtain hop vouchers (CE03, CE21). This is
the default.

1. **`pamAccessServerGroups`**: the authoritative `client_id → server_group`
   mapping.
2. **`pamAccessAllowedRps`**: the RPs allowed on `/pam/*`. Bastions then need a
   `client_id` of their own, not the project-wide one: plan that first.

And on the hosts:

3. **`allowed_bastions` non-empty on every backend**:
   `ob-backend-setup --allowed-bastions <bastion_id>[,<id>...]`. Empty accepts
   a voucher from any bastion.

Hosts cannot check 1 and 2. The setup scripts and `ob-post-upgrade` print this
list on every run, and `ob-builder` writes a pre-filled `PORTAL-CHECKLIST.md`;
checking it is up to you. Details:
[Conditions of employment](doc/security.rst#conditions-of-employment)
(CE03, CE06, CE16, CE21).

### B1. Upgrade Open Bastion everywhere first

Plugin 0.6.0 removes the endpoint older `ob-bastion-id` uses; 0.7.0 handles
both. Check with:

```sh
ob-bastion-id --verbose
```

The device id does not change, so `allowed_bastions` stays valid. **Do not
re-enrol a bastion**: that changes its id and breaks the backends' allowlists.

### B2. Check the fingerprint spool

From plugin 0.6.0, a hop voucher without an SSH fingerprint expires after 15
minutes instead of 12 hours: where the spool is not written, `ob-ssh` hops fail
with `reason: voucher_expired`.

On every host, log in with a public key, then as root:

```sh
sudo find /run/open-bastion/ssh-fp -name '*.fp' -newermt '-2 min'
```

No output means the spool is broken: fix it with
[A1](#a1-finish-the-upgrade) before moving the portal. Old drops are never
cleaned up, so only a fresh one proves anything.

### B3. Turn on request signing, in this order

1. Upgrade every host to 0.7.0.
2. Set `pamAccessRequestSigningMode = optional` on the portal (bad signatures
   are already refused).
3. Deploy the same `request_signing_secret` on every host.
4. Confirm every host signs.
5. Only then set `required`.

Step 1 is not optional: before 0.7.0 only the commands signed, and the PAM
and NSS modules sent `/pam/verify`, `/pam/authorize`, `/pam/heartbeat` and
`/pam/userinfo` unsigned whatever the secret (#332). Such a host looks
confirmed in step 4 — `ob-heartbeat` succeeds — and loses every login at
step 5. `optional` does not log unsigned calls, so check the version of every
host rather than the portal's log.

Skipping step 4 fails late: an unsigned host keeps working until its access
token expires, hours later (`/pam/heartbeat` renews it), and the whole fleet
fails together. Setting the secret before the portal upgrade is harmless. Keep
`verify_ssl` on: signing does not replace TLS.

### B4. Check your PAM scope spelling

The plugin matches the scope exactly (`pam`, `pam:server`). An RP granted
`pam-prod` or `x-pam` in `oidcRPMetaDataScopeRules` loses `/pam/*`. Check the
RP your hosts enrol against.

### B5. Set `sshCaAdminRule`

```json
"sshCaAdminRule": "$groups =~ /\\bob-ssh-admins\\b/"
```

Unset, `/ssh/admin`, `/ssh/certs` and `/ssh/revoke` answer **403 to everyone**
once the portal restarts on 0.6.0. Set it **alongside** the vhost
`locationRules`, not instead: see
[doc/deployment/llng-configuration.rst](doc/deployment/llng-configuration.rst), Step 3.

---

The full portal-side list is in the plugins'
[UPGRADING.md](https://github.com/linagora/lemonldap-ng-plugins/blob/main/UPGRADING.md).

### B6. Signed portal answers (`response_signing`)

Needs a portal on plugins with signed responses (lemonldap-ng-plugins#101,
next plugins release). Until that release is deployed, keep `required` off:
it would refuse every answer.

**Existing hosts** keep `off` after the upgrade: nothing changes until you
act. **New artefacts and setup runs** write `response_signing = prefer` with
the JWKS installed in `/var/lib/open-bastion/jwks/sso-jwks.json`; without a
JWKS they write `off`.

1. Get the fingerprint of the portal's keys over a trusted channel:
   `curl --tlsv1.3 -s '<portal>/oauth2/jwks?client_id=<client_id>' | jq -S -c . | sha256sum`
2. Install them on each host: re-run the setup with
   `--sso-jwks-sha256 <hex>` (or `--sso-jwks FILE`), rebuild the ob-builder
   artefacts, or re-run the Ansible play. This sets `prefer` in
   `openbastion.conf` and `nss_openbastion.conf` (which also gets
   `client_id`). By hand: `install -D -m 0644 -o root -g root jwks.json /var/lib/open-bastion/jwks/sso-jwks.json`.
3. Log in, run `getent passwd <sso-user>` and `sudo`, and watch syslog for
   `unsigned answer ... accepted` and `signed answer ... rejected`. Both must
   stay silent.
4. Only then set `--response-signing required`.

A wrong, stale or unreadable JWKS under `required` refuses every portal
answer: no new SSO login, no NSS lookup, no token refresh; only the offline
cache lets known users in. Keep a root session open while switching.

Portal key rotation: add the new key to the RP's signing keys, wait longer
than the longest heartbeat gap (offline hosts included) so every host gets it
in a signed heartbeat, then sign with it, and drop the old key later. A host
that missed the whole window must be re-provisioned as in step 2. Re-running
a setup without `--sso-jwks`/`--sso-jwks-sha256` keeps the host's (rotated)
JWKS, and so does an Ansible play since #371; the installer's `--force` and a
play with `ob_sso_jwks_force: true` install the build-time one again. An RP whose signing algorithm is HMAC (`HS*`) cannot sign these
answers: check the RP uses an asymmetric key before setting `prefer`.

---

## Part C — scripts that call `ob-builder`, and Ansible inventories

### C1. `--output-shell` takes a directory

```sh
ob-builder --config build.yml --output-shell out/
# writes out/bootstrap-<slug>-<role>.sh, its .sig, out/PORTAL-CHECKLIST-<role>.md
```

It used to be a file name, with the role inserted when there were several. A
path ending in `.sh`, or naming an existing file, is now refused, so a script
still passing `--output-shell bootstrap.sh` stops with:

```
--output-shell takes a directory, not a file name: ...
```

Pass the directory instead, and take the installer from
`<dir>/bootstrap-<slug>-<role>.sh`: the role is in the name even for a single
role.

### C2. `--bundle` is removed, and the Ansible output is one tree

```sh
ob-builder --config build.yml --output-ansible roles/
# one tree: site.yml (several roles), playbook-<role>.yml,
#           roles/open-bastion-<role>/, PORTAL-CHECKLIST-<role>.md
```

Name the roles to generate in the config instead of passing `--bundle`:

```yaml
target_role: "bastion,backend"
```

Both roles then come out of one run and share the CA, as a bundle did. A
script still passing `--bundle` stops with that replacement rather than with
"unknown option".

The output paths change. `--bundle` used to write the role you built to the
path you gave and its companion to `<path>-<role>`; every role now lives in
the one tree, under its own name. Update the scripts that read
`defaults/main.yml` or `files/` from the old location: the role directories
are now `roles/open-bastion-bastion/` and `roles/open-bastion-backend/`.

### C3. The inventory must declare `ob_role`

A role tree only configures the hosts that declare its role, and hosts
without `ob_role` are now skipped instead of inheriting the tree's role:

```yaml
bastions:
  vars:
    ob_role: bastion
backends:
  vars:
    ob_role: backend
```

Add `ob_role: bastion|backend|standalone` to every host you want configured —
per host or per group. A value that is none of the three stops the play, so a
typo is not mistaken for "not my host".

Then run `site.yml`, which plays every role of the build in order over the
whole inventory:

```sh
ansible-playbook -i inventory.yml site.yml
```

`--limit bastions` / `--limit backends` are no longer needed to keep a tree
off the hosts of the other role; they only narrow a run.

### C4. A bare `allowed_bastions:` now asks for the collection

`ob-builder` reads `allowed_bastions: null`, `~`, **and a bare key with no
value** — YAML's three spellings of null — as "let the Ansible role collect
the ids from the bastions" (#338). A hand-written `build.yml` that carried

```yaml
allowed_bastions: # used to mean "accept any bastion"
```

now means the opposite, and a build without `--output-ansible` **stops** on
it: a shell installer has nowhere to collect from, and an empty allowlist
there would accept any vouched bastion without saying so.

Write `""` for "any bastion" (or drop the key):

```yaml
allowed_bastions: ""
```

Configs saved by the questionnaire or `--save-config` are unaffected: they
always write `""` or `null` explicitly, and the key's absence still means
"any".

### C5. The Ansible role's JWKS is `files/sso-jwks.json`

ob-builder now fetches the JWKS for every role and the role deploys it (it
was `files/jwks.json`, fetched for backends only and never deployed), in
`roles/open-bastion-<role>/files/` like the rest of the tree. A
playbook that copied `files/jwks.json` must use the new name. A host whose
`ob_client_id` differs from the build's needs `ob_sso_jwks_src`,
`ob_sso_jwks_sha256` and `ob_sso_jwks_client_id` for its own client, or
`ob_response_signing: off`: the play stops otherwise.

### C6. `service_accounts:` keeps `name` and the key

Only for a build that declares `service_accounts:`.

`sudo_allowed`, `sudo_nopasswd`, `shell`, `home`, `gecos`, `uid` and `gid` are
ignored, with a warning; the build does not stop. Keep `name`, `public_key` or
`public_key_file`, and `key_fingerprint`. The artefacts never created the
accounts — the PAM module did, at their first login — and nothing does now:
create them on the targets with a task of your own, with
`/usr/sbin/ob-login-shell` as their shell on the bastions and standalone hosts
that record, and write their `sudoers` rules there too
([A11](#a11-service-accounts-are-local-accounts-you-manage)).
