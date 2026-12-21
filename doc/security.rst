Security features
=================

Security considerations
-----------------------

1. Keep ``/etc/open-bastion/openbastion.conf`` and ``token`` readable
   by root only (see :doc:`openbastion.conf(5)
   </references/man/openbastion.conf>`).
2. Always use TLS: use HTTPS for ``portal_url``.
3. Server tokens rotate automatically through the refresh-token
   mechanism (``token_rotate_refresh = true`` by default). If you
   suspect a compromise, re-enroll the host with :doc:`ob-enroll(8)
   </references/man/ob-enroll>`.
4. Keep a root password or console access as a fallback.

.. _security-ssh-key-policy:

SSH key policy
--------------

Open Bastion can restrict which SSH key types and sizes are allowed for
authentication, to enforce policies that require modern key types or
minimum key sizes.

Configuration
~~~~~~~~~~~~~

.. code:: ini

   # Enable SSH key policy enforcement
   ssh_key_policy_enabled = true

   # Only allow Ed25519 and ECDSA keys (no RSA)
   ssh_key_allowed_types = ed25519,ecdsa

   # Require at least 3072-bit RSA keys (if RSA is allowed)
   ssh_key_min_rsa_bits = 3072

   # Require at least P-384 for ECDSA (if ECDSA is allowed)
   ssh_key_min_ecdsa_bits = 384

Allowed key types
~~~~~~~~~~~~~~~~~

=========== =====================================
Type        Description
=========== =====================================
``ed25519`` Ed25519 keys (recommended, 256-bit)
``ecdsa``   ECDSA keys (P-256, P-384, P-521)
``rsa``     RSA keys (variable size)
``dsa``     DSA keys (deprecated, 1024-bit)
``sk``      FIDO2/Security keys (hardware tokens)
``all``     All types except DSA
=========== =====================================

Example policies
~~~~~~~~~~~~~~~~

Strict modern (Ed25519 only):

.. code:: ini

   ssh_key_policy_enabled = true
   ssh_key_allowed_types = ed25519

FIPS-like (ECDSA P-384+ or RSA 3072+):

.. code:: ini

   ssh_key_policy_enabled = true
   ssh_key_allowed_types = ecdsa,rsa
   ssh_key_min_ecdsa_bits = 384
   ssh_key_min_rsa_bits = 3072

No RSA (modern keys only):

.. code:: ini

   ssh_key_policy_enabled = true
   ssh_key_allowed_types = ed25519,ecdsa,sk

Configuration options
~~~~~~~~~~~~~~~~~~~~~

========================== ========= =================================
Option                     Default   Description
========================== ========= =================================
``ssh_key_policy_enabled`` ``false`` Enable SSH key policy enforcement
``ssh_key_allowed_types``  (all)     Comma-separated allowed types
``ssh_key_min_rsa_bits``   ``2048``  Minimum RSA key size in bits
``ssh_key_min_ecdsa_bits`` ``256``   Minimum ECDSA key size in bits
========================== ========= =================================

Requirements and failure mode
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The module learns which key was presented from the
``ob-ssh-principals`` helper installed by :doc:`ob-bastion-setup(8)
</references/man/ob-bastion-setup>` or :doc:`ob-backend-setup(8)
</references/man/ob-bastion-setup>`, which sshd calls as
``AuthorizedPrincipalsCommand ... %u %f %t %k``. sshd does not export
``SSH_USER_AUTH`` to the PAM environment during ``pam_acct_mgmt`` on
current OpenSSH, so this spool is the channel. Check that the installed
helper is recent enough:

.. code:: bash

   grep -q 'spool-format: v1' /usr/local/sbin/ob-ssh-principals && echo OK

The check is fail-closed: with ``ssh_key_policy_enabled = true``, a key
whose type or size cannot be determined is denied, and the reason is
logged. Consequences:

- Enable the policy only on a host whose setup script has been re-run
  with the version that installs the v1 helper. A package upgrade alone
  replaces the PAM module but not the helper in ``/usr/local/sbin``;
  the postinst warns about that combination.
- ``ssh_key_min_rsa_bits`` is enforced from the RSA modulus decoded out
  of the key blob. An RSA key whose size cannot be measured is
  rejected.
- An ECDSA key or certificate whose curve field names another curve than
  its type, or whose public point is not the uncompressed point of that
  curve, is rejected, as sshd itself rejects it. The size of an ECDSA key
  comes from its type name, so such a blob would be graded against
  material it does not hold.
- With the policy disabled (the default), none of this runs and
  behaviour is unchanged.

``ExposeAuthInfo yes`` in ``sshd_config`` remains useful as a fallback
for sshd variants that do propagate the information. It does not give
PAM the fingerprint of a plain key during the ``account`` phase on a stock
OpenSSH, so a service account's plain-key login is refused while the
policy is enabled: the helper above runs for certificates only. The
``key_fingerprint`` of a :doc:`service account </service-accounts>` does
not depend on it: it is checked against the served key file at login and
against the key used when the session opens (see
:ref:`service-accounts-fingerprint`).

Rejections
~~~~~~~~~~

A refused key is logged with its reason; see them with
``journalctl -u sshd | grep "SSH key policy"``:

- "RSA keys are not allowed by policy", and the same for Ed25519, ECDSA,
  FIDO2/Security and DSA keys: the type is excluded;
- "RSA key size below minimum required", or the ECDSA equivalent: the
  key is smaller than the configured minimum;
- "DSA keys are not allowed by policy (deprecated)": DSA is off unless
  explicitly allowed;
- "cannot identify the key presented by user ...": the host still runs
  the pre-v1 ``ob-ssh-principals`` helper — re-run the setup script.

Requiring a fingerprint at all
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

``fingerprint_required`` is separate from the policy above: the policy
says which keys are acceptable, this says whether a session with no
identified key may proceed. Default: ``false``, and
``ssh_fingerprint_required`` is an alias. Set it on hosts in a
certificate or SSH-key mode; leave it off in the token modes, where
there is never a fingerprint and every login would be denied.

It matters more than a hardening knob usually would. The fingerprint
reaches the portal through the spool the ``ob-ssh-principals`` helper
writes; if that spool disappears — a ``tmpfiles.d`` entry lost across an
upgrade, a helper that stopped running — the module calls
``/pam/authorize`` without it, the plugin treats the field as optional,
and the binding silently stops existing. With
``fingerprint_required = true`` the session is refused at login instead,
with an audited reason. The binding is what the fingerprint controls depend on,
which is why the setting stands as condition of employment CE09
(:ref:`conditions of employment <conditions-of-employment>`). From plugin 0.6.0 the portal
gains the matching half — ``pamAccessRequireFingerprint``, and a
15-minute cap on unbound vouchers — which turns the same drift into hop
failures a quarter of an hour into a session: visible, but much further
from the cause.

.. _security-cache-brute-force-protection:

Cache brute-force protection
----------------------------

When the LLNG server is unavailable, Open Bastion uses cached
authorization data (offline mode). This feature adds rate limiting to
cache lookups to prevent brute-force attacks against the cache.

.. _security-configuration-1:

Configuration
~~~~~~~~~~~~~

.. code:: ini

   # Enable cache rate limiting
   cache_rate_limit_enabled = true

   # Lock out after 3 failed cache lookups (default)
   cache_rate_limit_max_attempts = 3

   # Initial lockout: 60 seconds (uses exponential backoff)
   cache_rate_limit_lockout_sec = 60

   # Maximum lockout: 1 hour
   cache_rate_limit_max_lockout_sec = 3600

How it works
~~~~~~~~~~~~

1. When the LLNG server is unreachable, cache lookups are attempted.
2. Every cache lookup attempt is counted (hits and misses) to prevent
   enumeration.
3. After ``max_attempts`` attempts, the user is locked out from cache
   lookups.
4. Lockout duration doubles on each subsequent violation (exponential
   backoff).
5. Only authorized cache hits reset the failure counter (prevents
   attackers from resetting by finding cached users).

.. _security-configuration-options-1:

Configuration options
~~~~~~~~~~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 38 12 50

   * - Option
     - Default
     - Description
   * - ``cache_rate_limit_enabled``
     - ``false``
     - Enable cache lookup rate limiting
   * - ``cache_rate_limit_max_attempts``
     - ``3``
     - Cache lookup attempts before lockout
   * - ``cache_rate_limit_lockout_sec``
     - ``60``
     - Initial lockout duration in seconds
   * - ``cache_rate_limit_max_lockout_sec``
     - ``3600``
     - Maximum lockout duration in seconds

.. _security-rate-limiting:

Rate limiting
-------------

Open Bastion includes rate limiting to protect against brute-force
attacks:

.. code:: ini

   # Rate limiting
   rate_limit_enabled = true
   rate_limit_max_attempts = 5
   rate_limit_initial_lockout = 30
   rate_limit_max_lockout = 3600

After ``max_attempts`` failed authentication attempts, the user is
locked out. The lockout duration uses exponential backoff, starting at
``initial_lockout`` seconds and doubling up to ``max_lockout`` seconds.

Audit logging
-------------

Structured JSON audit logging with correlation IDs:

.. code:: ini

   # Audit logging
   audit_enabled = true
   audit_log_file = /var/log/open-bastion/audit.json
   audit_to_syslog = true
   audit_level = 1  # 0=critical, 1=auth events, 2=all

With ``audit_to_syslog``, events go to the ``auth`` facility under the
``pam_openbastion`` ident, alongside the module's own messages. See
:doc:`/troubleshooting` for reading both at once.

Permissions and rotation of the JSON log
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The module creates ``audit_log_file`` as ``0640`` and refuses to write
to it if it is world- or group-writable, is a symlink, or is not owned
by the effective user. It sets the mode only when it creates the file,
so a log you deliberately tighten to ``0600`` stays ``0600``.

The module does not rotate the log itself: every ``sshd`` and ``sudo``
process on the host appends to it concurrently, and a renaming or
truncating writer would race with its peers. It only warns once per
process, via syslog, when the file passes 100 MB. Install the shipped
template instead:

.. code:: bash

   sudo cp /usr/share/open-bastion/logrotate/open-bastion \
       /etc/logrotate.d/open-bastion
   # then adjust the path inside it if audit_log_file is not the default

Webhook notifications
---------------------

Get notified of security events:

.. code:: ini

   # Webhook notifications
   notify_enabled = true
   notify_url = https://alerts.example.com/webhook
   notify_secret = your-hmac-secret

.. _security-dos-prevention-via-crowdsec-whitelist:

DoS prevention via CrowdSec whitelist
-------------------------------------

When many users share one public IP (a corporate VPN exit node or a NAT
gateway), legitimate authentication failures from different users can
trigger CrowdSec's auto-ban and lock everyone behind that IP out. Add
the shared addresses to ``crowdsec_whitelist``:

.. code:: ini

   # VPN exit nodes that serve many users
   crowdsec_whitelist = 203.0.113.10, 198.51.100.0/24

See :doc:`/crowdsec` for the whitelist format and the precautions to
take.

Fail-open vs fail-closed
~~~~~~~~~~~~~~~~~~~~~~~~

``crowdsec_fail_open`` decides what happens when the CrowdSec LAPI is
unavailable:

- ``crowdsec_fail_open = true`` (the default): allow authentication.
- ``crowdsec_fail_open = false``: deny authentication.

Keep the default in most deployments: denying every authentication
while CrowdSec is merely restarting is a self-inflicted denial of
service. Use ``false`` only where blocking access is preferable to
letting a potentially malicious IP through.

.. _preventing-recording-bypass:

Preventing recording bypass
~~~~~~~~~~~~~~~~~~~~~~~~~~~

An authenticated user can try to run commands outside the recorded
session, for example with ``setsid nohup … &`` (the process survives
logout), ``at``, ``crontab``, or ``systemd --user``. Open Bastion
provides two complementary protections.

The first is session containment: ``ob-bastion-setup`` deploys system
configuration drop-ins that close these channels:

- ``KillUserProcesses=yes`` in ``systemd-logind`` kills all of a
  user's processes when their last session ends, including detached
  ones.
- An empty ``at.allow`` and a root-only ``cron.allow`` prevent
  non-sudo users from scheduling jobs, and ``atd`` is masked.
- An ``nproc`` limit of 256 processes per user (unlimited for root),
  set in ``/etc/security/limits.d/``, contains fork bombs.

After deployment, verify that no user has lingering enabled, which
would keep their processes running after logout:

.. code:: bash

   loginctl show-user <user> | grep Linger    # expected: Linger=no

For the full rationale and how to re-enable these features, see
:doc:`/hardening`.

The second is an audit trace: for a tamper-evident, kernel-level record
of activity, enable the optional ``auditd``-based trace with
``ob-bastion-setup --enable-audit-trace``. It logs command executions,
outbound connections, and writes to sensitive paths, including the
recordings directory, so a process that escapes session recording still
leaves a trace. See :doc:`/audit`.

.. _ssh-session-recording-login-shell:

The login shell: nothing of the user's before the recorder
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

sshd does not execute a ``ForceCommand`` itself: it runs it through the
user's login shell, as ``$SHELL -c /usr/sbin/ob-session-recorder``
(:doc:`ob-session-recorder(8)
</references/man/ob-session-recorder>`). A shell reads startup files
before it runs that command, and some of them belong to the user.
Debian's and Ubuntu's ``bash`` source ``/etc/bash.bashrc`` and
``~/.bashrc`` for ``bash -c`` whenever ``SSH_CLIENT`` is set, and
``zsh`` reads ``~/.zshenv`` for every invocation. With such a login
shell, the user's own files run before the recorder starts, and outside
the recording (#293).

On a host that records, the login shell of SSO users is therefore
``/usr/sbin/ob-login-shell`` (see :doc:`ob-login-shell(8)
</references/man/ob-login-shell>`):

- ``libnss_openbastion`` hands it out to every user it resolves when
  ``nss_openbastion.conf`` sets ``force_shell`` to
  ``/usr/sbin/ob-login-shell``. It wins over the shell the portal
  supplies and over ``default_shell``, and it applies to entries served
  from the NSS caches too, including ones written before the key was
  set. ``ob-bastion-setup`` writes the key on the bastion and
  standalone roles when recording is on, and :doc:`ob-post-upgrade(8)
  </references/man/ob-post-upgrade>` adds it to a recording host set up
  before. A backend (no ``ForceCommand``, nothing recorded) and
  ``--disable-session-recorder`` (no recorder) keep bash.
- The launcher reads no file the user controls and starts no shell. It
  execs the recorder with an environment it builds itself: identity
  from the passwd entry, a fixed ``PATH``, and only ``SSH_CLIENT``,
  ``SSH_CONNECTION``, ``SSH_TTY``, ``SSH_ORIGINAL_COMMAND``, ``TERM``,
  ``SSH_AUTH_SOCK``, ``LLNG_BASTION_VOUCHER``, locale names and the
  ``XDG_SESSION_*`` variables, each validated. ``BASH_ENV``, ``ENV``,
  exported functions, ``LD_*`` and ``OB_*`` never reach it.
- The recorder then starts the user's real shell inside ``script(1)``:
  ``default_shell`` from ``nss_openbastion.conf`` (``/bin/bash`` as the
  setup writes it). The recorded session is an ordinary bash, and
  reading ``~/.bashrc`` there is harmless: it is recorded.
- The setup also pins ``PermitUserEnvironment no`` next to the
  ``ForceCommand``: ``~/.ssh/environment`` is a file the user writes,
  which sshd would read into the launcher's environment before it runs.

Every way into the launcher ends in the recorder. ``ob-login-shell -c
COMMAND`` for anything other than the recorder (``su -c``, ``sudo -i -u
USER COMMAND``, an sshd ``Match`` block that exempts the user from the
``ForceCommand``) does not run ``COMMAND``: it hands it to the
recorder, which records it. An interactive login -- the console,
``su -``, ``sudo -i`` -- is a recorded session too.

Two consequences to know:

- Exempting an SSO user from recording with a ``Match`` block no longer
  works: the launcher records them anyway. Exemptions apply to local
  accounts only.
- A per-user shell from the portal is not honoured on a recording host:
  everyone's recorded session runs ``default_shell``. The portal's
  shell still applies on backends.

Local accounts in ``/etc/passwd`` are not resolved by
``libnss_openbastion`` and keep the shell you gave them. Any of them
that logs in over SSH on a recording host goes through the same
``ForceCommand``, with the same exposure; give it the launcher with
``chsh -s /usr/sbin/ob-login-shell <user>``. That includes the
:doc:`service accounts </service-accounts>`, which are local accounts
you create: on a recording host, create them with this shell
(:ref:`service-accounts-recording-shell`).

.. _session-recording-availability:

Availability: fail-closed recording requires out-of-band rescue access
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Recording is fail-closed, and ``ob-bastion-setup`` forces every session
through the recorder (a global ``ForceCommand``, root included). The
consequence is an availability trade-off to plan for: anything that
prevents a session from being recorded prevents the session itself.

In particular, a full disk is a lockout risk. The recordings are
written by the root sink under ``/var/lib/open-bastion/sessions``; when
that filesystem fills up (including the root-reserved blocks the sink
can use), writes fail with ``ENOSPC``. Depending on timing, a new
connection is then either refused (fail-closed) or its recording is
lost — and this applies to interactive shells and ``scp``/``sftp``
transfers (file transfers are fail-closed too). You can therefore be
locked out of SSH exactly when you need to log in to free space.

Always keep an administrative path that does not transit sshd's
``ForceCommand`` — a serial console, BMC/IPMI, or hypervisor or
cloud-provider console (for example OVH KVM). Open Bastion only wires
the recorder into ``sshd``'s ``ForceCommand``, and only reconfigures
the ``sshd``, ``sudo`` and ``sudo-i`` PAM stacks — it does not touch
``/etc/pam.d/login`` or ``/etc/pam.d/su``. A console login as a local
account such as root (and ``su -`` to another local account from it)
therefore bypasses recording and remains usable to free space, restart
``ob-record.socket``, or otherwise recover. An SSO user's console
login, like their ``su -`` or ``sudo -i``, now goes through the
recorder (see :ref:`ssh-session-recording-login-shell`) and fails with
it: the rescue path has to be a local account. The in-SSH alternative —
exempting an admin account with ``Match User …,!admin`` — leaves that
account's sessions unrecorded, an audit/trust trade-off, and is not
what ``ob-bastion-setup`` configures.

Operational recommendations:

- Monitor free space on the recordings filesystem and alert well before
  full.
- Recordings are compressed and expired automatically — see
  :ref:`Retention and disk management
  <session-recording-retention-and-disk-management>`.
- Put ``/var/lib/open-bastion/sessions`` on a dedicated partition so a
  full recordings store cannot also take down the host's root
  filesystem.

Concurrency: each recorded session holds one connection on
``ob-record.socket`` for its whole lifetime. That socket ships with
``MaxConnections=1024`` and ``MaxConnectionsPerSource=16`` (connections
per source uid), so that neither the total nor any single user's share
of concurrent sessions can exhaust the socket and, because recording is
fail-closed, lock logins out. Two caveats:

- ``MaxConnectionsPerSource`` is honoured only by systemd v256 or
  newer. On older systemd — Debian bookworm (252), RHEL/Rocky/Alma 9
  (252), Ubuntu noble (255) — it is ignored, and only the total
  ``MaxConnections=1024`` applies; there a single local user can hold
  all 1024 slots. On those hosts, rely on the total cap and on session
  containment (``--enable-hardening``, which kills a user's processes
  at logout).
- Where it is honoured, a user's 17th concurrent recorded session is
  refused (fail-closed: that session cannot start). Raise
  ``MaxConnectionsPerSource`` if your users legitimately open more than
  16 simultaneous sessions from one account, and ``MaxConnections`` for
  more than 1024 host-wide, both with ``systemctl edit
  ob-record.socket``.

.. _session-recording-retention-and-disk-management:

Retention and disk management
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Because recording is fail-closed, unbounded recordings are an
availability risk. :doc:`ob-session-prune(8)
</references/man/ob-session-prune>` bounds the recordings store and
runs daily from ``ob-session-prune.timer`` (enabled at install time; it
no-ops on hosts without recordings). It has two stages, both configured
in ``/etc/open-bastion/session-recorder.conf``:

.. list-table::
   :header-rows: 1
   :widths: 34 10 56

   * - Key
     - Default
     - Effect
   * - ``recording_compress_after_days``
     - ``1``
     - ``gzip`` closed recording payloads older than N days
       (typescripts compress ~10–20×). ``0`` disables.
   * - ``recording_retention_days``
     - ``365``
     - Delete recordings (payload + ``.json``) older than N days. ``0``
       keeps them forever.

Notes:

- Only the recording payload (``.typescript``, ``.cast`` or
  ``.ttyrec``) is compressed; the ``.json`` metadata stays
  uncompressed so the index remains greppable. ``gzip`` preserves the
  file mtime, so expiry still sees the true age.
- Deletion drops audit evidence, so every run that deletes anything is
  logged at ``notice`` level (``journalctl -t ob-session-prune``). The
  retention default is deliberately long; in a regulated context (for
  example SecNumCloud), set ``recording_retention_days`` to match your
  log-retention obligation, or ``0`` to never auto-delete and rely on
  capacity planning or archival instead.
- The job runs as root from a sandboxed oneshot service and only writes
  under ``/var/lib/open-bastion/sessions``, preserving the
  tamper-evident layout.
- Do not manage the recordings directory with ``logrotate``: renaming
  recordings may break their coherence.

.. _conditions-of-employment:

Conditions of employment
------------------------

Applied together, these conditions are what turns the configuration into the
properties this guide claims for it: an access the SSO authenticates and
authorizes, bounded in time, revocable — a withdrawn certificate stops working
within 30 minutes — and a trace that leaves the host as it is produced, so that
deleting the local copy does not delete the record. Root is trusted throughout:
the recordings are tamper-evident against the user, not against root. These
conditions also close the holes the product ships with. Four of them are
**blocking** — CE03, CE06, CE16 and CE21 — because without them any host
enrolled in the project can declare itself a bastion and obtain a hop voucher
for a user, or a plugin too old to enforce the mapping answers as though it
had. Each row gives the check to run and what stays unprotected without it.

The product imposes few of them and can verify almost none of them: check them
on the target and keep the evidence.

Most rows were written for the maximum security configuration — SSH certificates
signed by the LLNG CA, ``sudo`` gated by an LLNG token, session recording
fail-closed — the configuration this guide documents and the default answer of
the :doc:`ob-builder(1) </references/man/ob-builder>` questionnaire. A deployment
on one of the :doc:`other scenarios </security-scenarios/index>` inherits only
those its layers actually use: without certificates there is no KRL (CE11,
CE18), no CA key (CE13) and no fingerprint binding (CE09); without session
recording, CE10 and CE14 fall away. CE03, CE21 and CE22 hold for every
deployment, because every deployment enrols hosts with ``pam-access``.

With :doc:`ob-builder(1) </references/man/ob-builder>` the portal-side items are
filtered for the deployment and written, pre-filled with its ``client_id`` and
``server_group``, into a ``PORTAL-CHECKLIST-<role>.md`` next to the artefacts.

.. list-table::
   :header-rows: 1
   :widths: 8 42 50

   * - Id
     - Condition
     - How to verify, and what is unprotected without it
   * - CE01
     - ``locationRules`` on ``^/device`` restrict who may approve an enrolment
     - Manager LLNG → portal vhost → the rule is present; negative test with a
       non-approver account. Otherwise any authenticated user can approve an
       enrolment.
   * - CE02
     - ``locationRules`` on ``^/ssh/(admin|certs|revoke)`` *(certificate
       deployments)*
     - Same; check that ``/ssh/revoked`` (the public KRL) stays reachable, and
       keep the ``(\?|/|$)`` guard on the rule or it swallows it.
   * - CE03
     - **Blocking.** ``pamAccessServerGroups`` filled in
     - Manager LLNG: the ``client_id`` → ``server_group`` mapping exists. While
       it is empty, ``server_group`` is read from the request body, and **any
       host enrolled in the project can declare itself a bastion** and obtain a
       hop voucher.
   * - CE04
     - ``RequirePKCE = 1`` on the enrolment OIDC client
     - Manager LLNG → RP → PKCE option. Otherwise the device flow accepts an
       intercepted authorization code.
   * - CE05
     - CrowdSec **and a bouncer** actually deployed
     - The plugin only raises an alert: without a bouncer, nothing is blocked.
       Check the chain end to end.
   * - CE06
     - **Blocking.** ``allowed_bastions`` set on every backend *(deployments
       with a bastion hop)*
     - ``cat /etc/open-bastion/allowed_bastions`` non-empty on each backend, and
       no ``authpriv`` alert in the logs. An empty file accepts a voucher from
       any bastion the SSO vouched for.
   * - CE07
     - Hardening confinement enabled (``--enable-hardening``)
     - A session can step out of the recording: a process detached from the pty
       (``setsid nohup … &``) survives the logout, ``at``/``cron`` run work
       outside it, and a fork bomb saturates the host.
   * - CE08
     - ``auditd`` trace enabled (``--enable-audit-trace``)
     - Without it administrative actions on the bastion leave no kernel-level
       trace.
   * - CE09
     - ``fingerprint_required = true`` on hosts in certificate mode
     - Without it the fingerprint binding silently disappears when the spool is
       missing.
   * - CE10
     - Session recording active and fail-closed (the default)
     - No ``--disable-session-recorder`` in the setup line; ``ob-record.socket``
       active.
   * - CE11
     - KRL deployed and refreshed in ≤ 30 minutes, with a freshness alert
       *(certificate deployments)*
     - ``RevokedKeys`` in ``sshd_config`` and the file's age monitored; without
       it a revoked certificate keeps working.
   * - CE12
     - Out-of-band rescue service account **and** console access, tested
     - A dated recovery test. Fail-closed recording means no login at all if the
       recorder cannot start.
   * - CE13
     - SSH CA private key: access to the LLNG Manager — or to the OpenBao
       AppRole credential — restricted and audited
     - With the default ``sshCaSigner = local`` the key is in the LLNG
       configuration, so read access to that configuration is equivalent to
       holding the CA, and every configuration backup carries it. With
       ``sshCaSigner = openbao`` the key stays in OpenBao and the portal holds
       an AppRole ``secret_id`` whose README policy lets it do nothing but sign
       with one role. Protect what holds the credential: a file
       (``sshCaOpenBaoSecretIdFile``, which the plugin warns about if others
       can read it) like the key itself, the portal service's environment
       (``sshCaOpenBaoSecretIdEnv``), or — with ``sshCaOpenBaoSecretId`` — the
       LLNG configuration and its backups again.
   * - CE14
     - ``auditd`` logs and recordings exported to a remote collector
     - Without the export, root on the bastion can erase the trace after the
       fact.
   * - CE15
     - ``client_secret_mode: prompt`` or the secret under ``ansible-vault``;
       bundles not versioned
     - No plaintext ``ob_client_secret`` in a repository or a backup.
   * - CE16
     - **Blocking.** The four LLNG plugins at a pinned, deployed version
     - Pin the version at decision time, then check it on the portal. Older
       plugins enforce neither ``pamAccessServerGroups`` nor the audience
       binding.
   * - CE17
     - Rate limiting on ``/ssh/sign`` at the portal's reverse proxy
       *(certificate deployments)*
     - Reverse-proxy configuration; watch the KRL size and the signing time.
   * - CE18
     - KRL plausibility check before deployment (``ssh-keygen -Q -l -f``)
       *(certificate deployments)*
     - A KRL truncated after its header passes a plain read and makes ``sshd``
       fail on every key.
   * - CE19
     - ``ob-bastion-id`` checked after every enrolment: a host without a
       device-id is refused
     - When the synthetic session fails, the plugin answers ``PE_OK`` and the
       host gets a token with no machine identity.
   * - CE20
     - ``ssh_key_policy_enabled = true`` on maximum-security targets
     - The code default is ``false`` (:file:`src/config.c`), and ``ssh-ca``
       before the plugins release that enforces it applies no key-type or size
       constraint at all.
   * - CE21
     - **Blocking.** ``pamAccessAllowedRps`` filled in, bastions enrolled under
       a ``client_id`` of their own
     - Manager LLNG: the list is not empty. An empty list means "no change", kept
       for upgrade compatibility, so the upstream audience binding does nothing
       at all until it is filled.
   * - CE22
     - ``hashedSessionStore`` enabled on the portal
     - Manager → General Parameters → Advanced → Security. The session store
       holds the refresh token of every enrolled host; by default each is stored
       under its own value, so whoever reads the store can act as any of them. On
       an existing portal, convert the sessions first
       (``convertToHashSessionStorage``), or every host loses its token at its
       next heartbeat.

