Offline mode
============

The LLNG portal is not always reachable. This page says what keeps working
on a server while it is down, and how the two caches behind that answer —
the NSS cache and the authorization cache — are sized. Desktop SSO
workstations, which are experimental, have a third cache, of credentials,
for offline logins: see :doc:`/desktop-sso/offline`.

What works offline, and what needs the portal
---------------------------------------------

.. list-table::
   :header-rows: 1
   :widths: 34 20 46

   * - Operation
     - Portal down
     - Why
   * - Resolve a user (``getent passwd``)
     - ✅ while the NSS cache holds
     - ``libnss_openbastion`` caches lookups; ``cache_ttl`` in
       ``nss_openbastion.conf``.
   * - SSH login with a valid certificate
     - ✅ while the authorization cache holds
     - ``sshd`` validates the certificate locally against
       ``TrustedUserCAKeys``; the PAM ``account`` phase answers from the
       authorization cache.
   * - SSH login with a plain key, or a plain ``ssh`` from the bastion to
       a backend
     - ✅ in the key modes only
     - Maximum security sets ``AuthorizedKeysFile none``, so ``sshd``
       refuses a plain key.
   * - SSH login of a :doc:`service account </service-accounts>`
     - ✅
     - A local account, its key served from a local file, and no portal
       call in PAM.
   * - ``sudo`` for an SSO user, once sudo's own timestamp has lapsed
     - ❌
     - The ``auth`` phase wants a fresh token from ``/pam/verify``: the
       cache holds authorizations, not authentications.
   * - ``sudo`` for an SSO user, while sudo's timestamp is still valid
     - ⚠️ if the authorization is cached too
     - ``sudo`` runs no ``auth`` while its credential is fresh; the
       ``account`` phase then answers from the cache.
   * - ``sudo`` for a service account
     - ✅ if granted
     - Only a ``sudoers`` rule grants it, with no portal call; under
       maximum security only if the ``sudo`` stack was edited by hand (see
       :ref:`service-accounts-sudo`).
   * - Hopping to a backend with :doc:`ob-ssh(1) </references/man/ob-ssh>`,
       :doc:`ob-scp(1) </references/man/ob-scp>` or
       :doc:`ob-sftp(1) </references/man/ob-sftp>`
     - ❌
     - Each mints a certificate through ``/pam/bastion-cert``; nothing
       there is cacheable.
   * - Enrolling a new server
     - ❌
     - The device flow needs the portal and an approval.
   * - Refreshing the KRL
     - ❌, the last list stays in force
     - ``RevokedKeys`` is a local file that simply stops being updated.
   * - Revoking a user
     - ❌ — the point that matters
     - Revocation happens in the portal. The next online check deletes the
       cached authorization; only a host that stays offline through the
       revocation keeps the grant until its TTL expires.

The two ``sudo`` rows deserve their nuance: ``sudo`` keeps its own
credential (``timestamp_timeout``, 15 minutes by default, idle-based and
rearmed on each use), and while it is valid it does not run the PAM
``auth`` phase at all — no token is asked for, and the ``account`` phase
answers from the authorization cache. During an outage, an SSO user who
elevated recently therefore keeps elevating, and the failure lands on the
first ``sudo`` after the timestamp lapses.
``--enable-sudo-fresh-otp`` sets ``timestamp_timeout=0`` for the SSO group,
deliberately trading that availability for a fresh proof on every
elevation: the ⚠️ row becomes a ❌, and the designed answer is out-of-band
console access, or a break-glass service account where it has ``sudo``.

Two caches are involved, and they must be sized together:

- the NSS cache, ``cache_ttl`` in ``nss_openbastion.conf``: without it the
  user does not resolve at all, and nothing else matters;

- the PAM authorization cache, ``auth_cache_enabled`` in
  :doc:`openbastion.conf(5) </references/man/openbastion.conf>`: its TTL
  is not a local setting — the portal sends it in the ``/pam/authorize``
  response, from LLNG's ``pamAccessOfflineTtl``, with a 24-hour fallback.

The NSS cache
-------------

``libnss_openbastion`` answers lookups from the file cache under
``/var/cache/nss_llng``, whose lifetime is ``cache_ttl`` in
``/etc/open-bastion/nss_openbastion.conf`` (default 900 seconds). The
module never serves stale data: an entry older than ``cache_ttl`` is
deleted the moment it is read rather than returned, and a transient
portal failure is answered with ``NSS_STATUS_UNAVAIL``, never from the
expired entry. On a host with no ``nscd`` — the default — that TTL is
the whole of the outage buffer, and it ends in a cliff: about
``cache_ttl`` after the last successful lookup, ``getent passwd <user>``
returns nothing and ``sshd`` can no longer map the account.

.. list-table::
   :header-rows: 1
   :widths: 22 24 54

   * - ``cache_ttl``
     - Outage buffer
     - Deprovisioning lag
   * - ``300``
     - about 5 minutes
     - A removed user stops resolving within about 5 minutes. Too short
       for the heartbeat's refresh: an idle session can lose its identity.
   * - ``900`` (default)
     - about 15 minutes
     - Up to 15 minutes.
   * - ``3600``
     - about 1 hour
     - Up to 1 hour.
   * - ``86400`` (maximum)
     - about 24 hours
     - Up to 24 hours.

.. code:: bash

   sed -i 's/^cache_ttl = .*/cache_ttl = 3600/' \
       /etc/open-bastion/nss_openbastion.conf

Raising it is safe with respect to revocation, which does not depend on
this cache: PAM re-checks the authorization at each login, and the SSH
CA KRL revokes certificates independently. A stale passwd entry lets a
name resolve; it does not grant access. What a longer TTL delays is how
quickly a user deprovisioned in LLNG stops appearing in ``getent
passwd`` — everything this host does itself (user creation, group
membership changes) invalidates that user's entry at once.

Who refreshes it
~~~~~~~~~~~~~~~~

Only root can populate the cache: the module authenticates to the portal
with the server token, which is root-only, so an unprivileged process
can never reach the portal and reads the file cache alone. Root
processes refill it as a side effect of their own lookups — ``sshd`` at
each login, ``sudo``, ``cron``, ``systemd --user`` session setup.

A session's own processes can only read it, and ``getpwuid()`` is
answered from the cache alone: the portal is never asked about a uid. In
a session left idle longer than ``cache_ttl`` with no root-side lookup
in between, ``ls -l`` would show numeric uids, ``whoami`` and ``id``
would fail, ``ob-login-shell`` would refuse a new connection with
``cannot resolve your account``, and an outgoing ``ssh`` would refuse to
start with ``No user exists for uid``.

:doc:`ob-heartbeat(8) </references/man/ob-heartbeat>` is the privileged
refresher that prevents it. Every five minutes, as root, it looks up each
user who has an open session. After a successful heartbeat it sets
``OB_NSS_REFRESH_AHEAD=1``: the module then asks the portal again for a
record past half of its ``cache_ttl``, and rewrites it, instead of serving
it until it expires. If the portal does not answer, the record is served for the rest of its
life. If the portal no longer knows the name, the record is dropped.
After a failed heartbeat the lookups still run, without that variable: the
records still valid on disk are served, and a missing per-uid entry is put
back from them, without asking the portal.
That variable is honoured for root only, and never in a set-user-ID
program such as ``sudo``. Logins and ``sudo`` do not refresh ahead:
during a portal outage they would wait for its timeout first.

Below ``900``, the default, a record can expire between two runs: at
``300``, the heartbeat's own period, an idle session still loses its
identity now and then. The setup writes ``900`` and keeps a value an
administrator chose on a rerun, except ``300``, which every setup wrote
before and which it raises. The heartbeat only runs on an enrolled host
where ``ob-heartbeat.timer`` is armed.

A root lookup by name also puts back the per-uid entry of a user when it
is missing while the per-name one is still valid (#493). Both entries
are written together, but a root process can delete one alone: one that
started before ``cache_ttl`` was raised keeps the old value, finds the
per-uid entry expired by that value, and deletes it. The per-uid entry
is restored with the write time of the per-name one, so it never
outlives it.

The module reads ``nss_openbastion.conf`` once per process. After a
change of ``cache_ttl``, restart the long-running root daemons that
resolve users, such as ``auditd``, the Wazuh agent, ``systemd-logind``
or ``nscd``: ``grep -l libnss_openbastion /proc/[0-9]*/maps`` lists the
processes that loaded the module. A value outside its range is ignored,
with a warning in syslog: ``cache_ttl`` takes 0 to 86400 seconds.
Keeping ``nscd`` installed does not help: its entries expire the same
way, and it fills them through this same module.

Lookups for unknown names
~~~~~~~~~~~~~~~~~~~~~~~~~

A name the portal does not know is cached in memory only, per process:
the file cache is written on success only, so that an unauthenticated
caller — ``sshd`` resolves the login name before authenticating — cannot
fill ``/var/cache/nss_llng`` with entries. Every SSH attempt with an
unknown name therefore costs one ``/pam/userinfo`` request, and since
``sshd`` forks per connection, a connection flood is a request flood.
Bound it where connection floods are bounded, not in the resolver:
``MaxStartups`` in ``sshd_config``, and fail2ban or CrowdSec watching
``sshd``.

SELinux
~~~~~~~

The cache is written from the calling process's domain — ``sshd_t``,
``sudo_t``, ``crond_t`` — because an NSS module runs inside whatever
resolves the user. On a host with SELinux in ``enforcing`` mode the
stock policy may not allow that, and a refused write is silent: the
module serves the lookup from the portal and the cache simply never
populates. Check before deploying:

.. code:: bash

   getenforce
   ls -la /var/cache/nss_llng/                 # populated after a login?
   ausearch -m avc -ts recent | grep nss_llng

Relabelling to an existing type is not a solution — no stock type is
writable by all those domains — and no policy module ships yet, so an
enforcing host may simply keep resolving from the portal every time.

The authorization cache
-----------------------

``pam_openbastion`` keeps the verdict of each successful ``/pam/authorize``
call, with the account attributes that come with it, so that the PAM
``account`` phase can still answer while the portal is unreachable. It
holds no credential, token or password material: an authorization, not an
authentication — which is why ``sudo``'s ``auth`` phase still fails during
an outage.

An entry is written only when the portal allows it for that user, which
it does when LLNG's ``pamAccessOfflineEnabled`` — off by default — is ``1``
or a rule the user's session matches. The ``offline`` object of the
``/pam/authorize`` response then carries the entry's lifetime, ``ttl``,
from ``pamAccessOfflineTtl`` (24 hours when it carries none). Nothing local
sets that lifetime, and it is also the revocation lag of an outage: a user
removed in the portal keeps logging in from the cache until their entry
expires.

The cache is consulted only when the portal itself is unreachable: a name
that does not resolve, a connection that is refused or times out, a transfer
interrupted by the network, or a ``502``/``503``/``504`` from an
intermediary. A TLS trust failure — a certificate that does not verify, an
issuer or a public key that does not match ``cert_pin``, an invalid OCSP
status — is a refusal: the host reached a peer, but that peer did not prove
it is the portal, so the cache does not answer for it. A local TLS
misconfiguration reported outside the handshake, such as an unreadable
``ca_cert``, is a refusal too: it must be fixed, not masked by the cache. A
handshake that fails for any reason, a portal that only speaks TLS 1.2
included, is still treated as an outage and may use the cache, because curl
cannot tell it apart from a connection cut. Any other answer is a verdict,
and a verdict never becomes a cache hit. A ``400``, a ``403``, a ``401`` that
survives a token refresh, or an answer whose signature cannot be verified
refuses the login on the spot. A ``200`` that denies the user, or that no
longer carries ``offline.enabled``, also deletes the entry, so an outage
cannot restore an authorization the portal has withdrawn.

.. list-table::
   :header-rows: 1
   :widths: 32 68

   * - Setting, in ``openbastion.conf``
     - Effect
   * - ``auth_cache_enabled``
     - ``false`` turns the cache off: every authorization goes to the
       portal, and an outage refuses every SSO login. Default: ``true``.
   * - ``auth_cache_dir``
     - Where entries live, root-only, one encrypted file per user, server
       group and host. Default: ``/var/cache/open-bastion/auth``.
   * - ``auth_cache_force_online``
     - While this file exists the cache is not consulted: empty, for every
       user; listing names, for those users only. Default:
       ``/etc/open-bastion/force_online``.

Up to 0.6.x, a module built without the Desktop SSO components read this
cache but never wrote it (#318); the ``.deb`` and ``.rpm`` packages, built
with them, were not affected. The encryption, the file format and the rate
limiting of cache lookups are in the :ref:`security reference
<security-reference-authorization-cache-security>`.

A personal key on the bastion, as a fallback?
---------------------------------------------

The question comes up on every deployment. Under maximum security, the
answer is no, by design: backends accept only certificates signed by the
LLNG CA, whose key-id carries the bastion, so a plain user key is refused
by ``sshd`` before PAM is consulted, and ``ob-ssh`` cannot mint its
ephemeral certificate without the portal. That is the property that makes
the bastion the only way in.

In the key modes — a certificate setup without ``--max-security``, or SSH
keys with LLNG authorization — it works, under four conditions: the backend
is not under maximum security; the user is already in its authorization
cache, which only a recent online login put there; NSS still resolves them;
and their public key already sits in ``~/.ssh/authorized_keys`` on the
backend, placed out of band.

It is a deliberate trade, not free resilience: a long-lived private key now
lives on the bastion, its compromise is not bounded by a certificate TTL,
and it cannot be revoked through the portal; the hop is no longer vouched,
so ``allowed_bastions`` and the source-address pinning stop applying to it.
The audit trail, on the other hand, survives — a plain ``ssh`` run inside a
bastion session is recorded like any other command. What is not recorded is
a ``ssh -J`` ProxyJump from a workstation, which uses a channel the forced
command never sees, the gap R-S25 describes in
:doc:`the risk study </security/99-risk-reduce>`.

Prefer the two mechanisms designed for the outage: a break-glass service
account, which logs in with no portal call, and out-of-band console access.
Both are what R-S17 prescribes for a total lockout. Under maximum security
the service account gets a shell but no ``sudo`` unless the ``sudo`` stack
was edited by hand (see :ref:`service-accounts-sudo`): there, root comes
from the console.

Limitations
-----------

One caveat on the matrix above and the maximum security answer: they are
derived from the code and the generated ``sshd`` configurations, but the
key-mode path has not been validated end to end in a lab — portal up, then
down, the cached authorization still admitting the key. Until it has, treat
those rows as analysis rather than as a tested procedure (#165).
