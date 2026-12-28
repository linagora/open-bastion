Bastion architecture with LLNG
==============================

This document describes the overall architecture for SSH access control using LemonLDAP::NG as the central identity provider.

Overview
--------

.. mermaid::
   :alt: The portal in front of three bastions, one per zone, each with its own backends

   flowchart TB
       subgraph LLNG["LemonLDAP::NG Portal"]
           direction TB
           auth["User auth"]
           tokens["PAM tokens"]
           authz["Authorization"]
           sessions["Session mgmt"]
       end

       subgraph ZoneA["Zone A"]
           BastionA["Bastion A<br/>pam_openbastion.so<br/>nss_openbastion.so<br/>recorder"]
           Backend1["Backend 1"]
           Backend2["Backend 2"]
           Backend3["Backend 3"]
       end

       subgraph ZoneB["Zone B"]
           BastionB["Bastion B<br/>pam_openbastion.so<br/>nss_openbastion.so<br/>recorder"]
           Backend4["Backend 4"]
           Backend5["Backend 5"]
       end

       subgraph ZoneC["Zone C"]
           BastionC["Bastion C<br/>pam_openbastion.so<br/>nss_openbastion.so<br/>recorder"]
           Backend6["Backend 6"]
           Backend7["Backend 7"]
       end

       LLNG --> BastionA
       LLNG --> BastionB
       LLNG --> BastionC

       BastionA --> Backend1
       BastionA --> Backend2
       BastionA --> Backend3

       BastionB --> Backend4
       BastionB --> Backend5

       BastionC --> Backend6
       BastionC --> Backend7

Components
----------

LemonLDAP::NG portal
~~~~~~~~~~~~~~~~~~~~

Central identity and access management:

- **User authentication**: OIDC, SAML, LDAP, etc.
- **PAM token generation**: Temporary tokens for SSH access
- **Authorization rules**: Per-user, per-group, per-server-group
- **Server enrollment**: Device Authorization Grant (RFC 8628)
- **Audit logging**: Centralized access logs

Bastion hosts
~~~~~~~~~~~~~

Jump servers that users connect to first:

+---------------------------+---------------------------------------------------------------+
| Component                 | Purpose                                                       |
+===========================+===============================================================+
| ``pam_openbastion.so``    | Authenticate users via LLNG tokens or authorize SSH key users |
+---------------------------+---------------------------------------------------------------+
| ``libnss_openbastion.so`` | Resolve LLNG users before local account exists                |
+---------------------------+---------------------------------------------------------------+
| ``ob-session-recorder``   | Record all SSH sessions for audit                             |
+---------------------------+---------------------------------------------------------------+
| SSH CA                    | Optional: sign user certificates                              |
+---------------------------+---------------------------------------------------------------+

Backend servers
~~~~~~~~~~~~~~~

Internal servers accessed through bastions:

+---------------------------+-------------------------------------------------------------+
| Component                 | Purpose                                                     |
+===========================+=============================================================+
| ``pam_openbastion.so``    | Authorize access; enforce bastion allowlist via cert key-id |
+---------------------------+-------------------------------------------------------------+
| ``libnss_openbastion.so`` | Resolve users, auto-create accounts                         |
+---------------------------+-------------------------------------------------------------+
| Standard SSH              | Accept connections through bastion (cert vouching)          |
+---------------------------+-------------------------------------------------------------+

Authentication flow
-------------------

.. _bastion-architecture-1-user-obtains-pam-token:

1. User obtains PAM token
~~~~~~~~~~~~~~~~~~~~~~~~~

.. mermaid::
   :alt: The user's browser logging in to the portal and receiving a short-lived PAM token

   sequenceDiagram
       participant User as User Browser
       participant LLNG as LLNG Portal

       User->>LLNG: Login (OIDC/SAML)
       LLNG-->>User: Session cookie

       User->>LLNG: Request PAM token
       LLNG-->>User: Temporary token (valid 5-60 min)

.. _bastion-architecture-2-user-connects-to-bastion:

2. User connects to bastion
~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. mermaid::
   :alt: The bastion verifying the token and having the portal authorize the session

   sequenceDiagram
       participant User
       participant Bastion
       participant LLNG as LLNG Portal

       User->>Bastion: SSH + token
       Bastion->>LLNG: POST /oauth2/introspect
       LLNG-->>Bastion: {active: true, user}

       Bastion->>LLNG: POST /pam/authorize
       LLNG-->>Bastion: {authorized: true}

       Bastion-->>User: Session started (recording active)

.. _bastion-architecture-3-user-jumps-to-backend-certificate-vouching:

3. User jumps to backend (certificate vouching)
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The bastion vouches for the user by obtaining a short-lived LLNG-signed SSH certificate bound to that specific hop. The previous ``LLNG_BASTION_JWT`` / ``SendEnv`` approach was structurally broken: ``SendEnv``/``AcceptEnv`` populate only the child-process environment, never the PAM environment that ``pam_getenv`` reads at any stage, so a backend with ``bastion_jwt_required=true`` rejected every session.

.. mermaid::
   :alt: The bastion obtaining a voucher, having a hop certificate signed, and connecting the user to the backend

   sequenceDiagram
       participant User
       participant Bastion
       participant LLNG as LLNG Portal
       participant Backend

       User->>Bastion: SSH (SSO cert) → pam_openbastion calls POST /pam/authorize
       Note over LLNG: voucher minted only if server_group ∈ pamAccessBastionGroups
       LLNG-->>Bastion: {authorized: true, bastion_voucher: "..."}
       Note over Bastion: pam_putenv("LLNG_BASTION_VOUCHER=...")<br/>merged into session env (UsePAM yes)

       User->>Bastion: ob-ssh user@backend
       Note over Bastion: ob-ssh mints ephemeral ed25519 keypair in tmpfs
       Bastion->>Bastion: ob-cert-request via Unix socket /run/open-bastion/cert.sock
       Bastion->>LLNG: POST /pam/bastion-cert (Bearer=server token,<br/>body={voucher, pubkey, user, target_host, target_group})
       Note over LLNG: Re-checks gates: device-code grant, pam:server scope,<br/>per-(bastion_id,user) voucher (group already enforced at voucher mint)
       LLNG-->>Bastion: Signed user cert (principal=user, ttl≈120s,<br/>key-id=bastion=<id>#59;user=<u>#59;target=<host>,<br/>source-address=bastion IP)

       Bastion->>Backend: ssh -i <eph> -o CertificateFile=<cert> user@backend
       Note over Backend: sshd: TrustedUserCAKeys validates CA sig,<br/>source-address critical option rejects off-bastion IPs,<br/>AuthorizedPrincipalsCommand checks key-id bastion=<id> ∈ allowed_bastions

       Backend->>LLNG: POST /pam/authorize
       LLNG-->>Backend: {authorized: true}

       Backend->>LLNG: getpwnam() via NSS
       LLNG-->>Backend: user info

       Note over Backend: Create account if needed

       Backend-->>Bastion: Session established
       Bastion-->>User: Connected to backend

The ephemeral certificate carries:

- ``principal``: username
- ``key-id``: ``bastion=<bastion_id>;user=<user>;target=<target_host>`` (audit + allowlist)
- ``source-address`` critical option: bastion IP (sshd refuses it from any other source)
- Validity: ~120 s (``pamAccessBastionCertTtl``)

The voucher is reusable for the duration of the user's SSO session (up to ``pamAccessBastionVoucherTtl``, default 12 h, capped by the user's SSO cert expiry). On expiry ``ob-ssh`` exits with a clear error and the user reconnects to the bastion to obtain a fresh voucher (fail-closed; no silent re-vouching).

Server groups
-------------

Server groups let you apply different access rules per environment. The per-group SSH/sudo rules (``server_group → rule``) live in ``pamAccessSshRules`` / ``pamAccessSudoRules``, configured in ``/etc/lemonldap-ng/lemonldap-ng.ini``, section ``[portal]``:

.. code:: ini

   [portal]
   pamAccessSshRules = { \
       production  => '$hGroup->{sre} or $hGroup->{oncall}', \
       staging     => '$hGroup->{sre} or $hGroup->{dev}', \
       development => '$hGroup->{dev}', \
       bastion     => '$hGroup->{employees}', \
       default     => '0' \
   }

..

   Do not confuse this with ``pamAccessServerGroups``, a different setting: an **authority map ``client_id → server_group``** that, when non-empty, forces a host's server group from its enrolled ``client_id`` instead of trusting the request.

   **From 0.7.0 it is required**, not optional. Left empty, ``server_group`` is read from the request body, and any enrolled host that is compromised can claim to be a bastion — see the :ref:`conditions of employment <conditions-of-employment>`. The price is that the "one ``client_id`` per project, several server groups inside it" model no longer works as such: each server group needs its own ``client_id``, because an unmapped one is refused. See `UPGRADE-NOTES.md <https://github.com/linagora/open-bastion/blob/main/UPGRADE-NOTES.md>`__, B0.

Each server enrolls with its server_group:

.. code:: bash

   # On production servers
   ob-enroll -g production

   # On staging servers
   ob-enroll -g staging

   # On bastions
   ob-enroll -g bastion

NSS integration
---------------

The NSS module (``libnss_openbastion``) enables user resolution before account creation:

.. mermaid::
   :alt: The NSS module resolving a user from the portal before the account exists

   sequenceDiagram
       participant SSH as SSH Connection
       participant NSS
       participant LLNG

       SSH->>NSS: getpwnam("dwho")
       NSS->>LLNG: POST /pam/userinfo
       LLNG-->>NSS: {found: true, ...}
       NSS-->>SSH: passwd entry (virtual)

       Note over SSH: SSH accepts connection<br/>because user "exists"

       SSH->>NSS: PAM open_session
       Note over NSS: Creates real /etc/passwd entry

.. _bastion-architecture-nsswitchconf:

nsswitch.conf
~~~~~~~~~~~~~

::

   passwd: files openbastion
   group:  files
   shadow: files

NSS configuration
~~~~~~~~~~~~~~~~~

``/etc/open-bastion/nss_openbastion.conf``:

.. code:: ini

   portal_url = https://auth.example.com
   server_token_file = /var/lib/open-bastion/token
   timeout = 5
   cache_ttl = 900
   min_uid = 10000
   max_uid = 60000
   default_gid = 100
   # Policy range for a server-supplied gid (LDAP gidNumber via
   # pamAccessExportedVars). Defaults to the Debian/RHEL system-vs-user group
   # boundary; gid 0 is always refused. An out-of-range gid falls back to
   # default_gid with a syslog warning.
   min_gid = 1000
   max_gid = 65533
   # On a host that records sessions (bastion, standalone): the login shell of
   # every SSO user, whatever the portal supplies. default_shell is then the
   # shell of the recorded session.
   default_shell = /bin/bash
   force_shell = /usr/sbin/ob-login-shell

``force_shell`` exists because sshd runs the ``ForceCommand`` through the login shell, and bash or zsh read the user's own startup files before the recorder starts. ``ob-login-shell`` reads none and execs the recorder; see :ref:`the login shell <ssh-session-recording-login-shell>`. A backend records nothing and does not set it.

Automatic account creation
--------------------------

When a user connects for the first time:

1. **NSS resolution**: ``libnss_openbastion`` queries LLNG for user info
2. **SSH accepts**: User appears to exist (virtual passwd entry)
3. **PAM session**: ``pam_sm_open_session`` creates real account
4. **Home directory**: Created with skel files
5. **Permissions**: Set to user's UID/GID from LLNG

Configuration
~~~~~~~~~~~~~

In ``/etc/open-bastion/openbastion.conf``:

.. code:: ini

   create_user = true
   create_user_home_base = /home
   create_user_shell = /bin/bash
   create_user_skel = /etc/skel

In ``/etc/pam.d/sshd``:

::

   session required pam_openbastion.so
   session required pam_unix.so

Session recording
-----------------

All sessions through bastions are recorded:

::

   /var/lib/open-bastion/sessions/
   ├── dwho/
   │   ├── 20251216-103000_<uuid>.typescript   # Recording
   │   └── 20251216-103000_<uuid>.json         # Metadata
   └── rtyler/
       └── ...

sshd_config
~~~~~~~~~~~

.. code:: text

   Match Group *,!admin
       ForceCommand /usr/sbin/ob-session-recorder

See :doc:`/ssh-session-recording` for details.

Security model
--------------

Defense in depth
~~~~~~~~~~~~~~~~

.. mermaid::
   :alt: The six layers of defense in depth, from the network to the audit trail

   flowchart TB
       subgraph L1["Layer 1: Network"]
           N[Firewall rules, VPN, network segmentation]
       end

       subgraph L2["Layer 2: Bastion"]
           B[LLNG authentication, session recording, audit logs]
       end

       subgraph L3["Layer 3: Certificate Vouching"]
           J[LLNG-signed ephemeral cert: source-address pin + bastion allowlist]
       end

       subgraph L4["Layer 4: Authorization"]
           A[Server groups, per-user rules, time-based access]
       end

       subgraph L5["Layer 5: Backend"]
           BE[LLNG authorization, cert-vouching enforcement, auto-provisioning]
       end

       subgraph L6["Layer 6: Audit"]
           AU[Centralized logging, session replay, compliance]
       end

       L1 --> L2 --> L3 --> L4 --> L5 --> L6

Token security
~~~~~~~~~~~~~~

- **Short-lived**: PAM tokens expire in 5-60 minutes
- **Single-use**: Tokens invalidated after successful use
- **IP binding**: Optional token-to-IP binding
- **Rate limiting**: Exponential backoff on failures
- **SSH key binding**: When the SSH session is authenticated with a CA-signed certificate, the PAM module extracts the SHA256 fingerprint of the user's SSH key from ``SSH_USER_AUTH`` and forwards it to LLNG in **both** ``/pam/authorize`` (PAM ``account`` phase, at every SSH connection) and ``/pam/verify`` (token verification, used for sudo and re-authentication). LLNG checks that the fingerprint is present in the user's persistent session (``_sshCerts``), is not revoked and is not expired. If the check fails, LLNG refuses authorization (so the SSH session cannot open) and rejects token verification (so sudo cannot elevate). This binds both the SSH session and the PAM token to the specific SSH certificate registered in LLNG, even when the local ``sshd`` KRL is stale or not enforced.

Server token security
~~~~~~~~~~~~~~~~~~~~~

- **Automatic rotation**: Refresh tokens rotate server credentials
- **Secure storage**: Tokens stored with 0600 permissions
- **Per-server**: Each server has unique credentials
- **Revocable**: Admin can revoke server access in LLNG

Setup scripts
-------------

One script configures every node role. ``ob-bastion-setup`` is the program;
``ob-backend-setup`` and ``ob-standalone-setup`` are symlinks to it, and the name
it is invoked under chooses the default role. ``--node-role`` overrides it, and
configures the whole stack of the role it names, not only the label. An option
that belongs to another role (``--no-sudo`` on a bastion,
``--disable-session-recorder`` on a backend) is refused. ``ob-bastion-setup(8)``
and ``<command> --help`` list the options of each role.

Bastion setup
~~~~~~~~~~~~~

Use ``ob-bastion-setup`` to automate bastion configuration:

.. code:: bash

   sudo ob-bastion-setup --portal https://auth.example.com --server-group bastion

This script:

- Downloads SSH CA public key from LLNG
- Configures sshd with ``TrustedUserCAKeys``
- Enables session recording via ``ForceCommand``
- Configures PAM for LLNG authorization
- Enrolls the server with LLNG

Main options: ``-p, --portal URL`` (required), ``-g, --server-group NAME``,
``-t, --token-file FILE``, ``-k, --insecure``, ``-n, --dry-run``, and, for a
bastion or standalone host only, ``--disable-session-recorder``.

Backend setup
~~~~~~~~~~~~~

Use ``ob-backend-setup`` (the same script, run as a backend) to automate
backend server configuration:

.. code:: bash

   sudo ob-backend-setup --portal https://auth.example.com --server-group production \
       --allowed-bastions bastion-01

This script:

- Downloads SSH CA public key from LLNG
- Installs the backend principals helper and ``/etc/open-bastion/allowed_bastions``
- Configures sshd to accept bastion-vouched certificates only
- Configures PAM with automatic user creation
- Configures sudo to use LLNG authorization
- Configures NSS for user/group resolution
- Enrolls the server with LLNG

Main options: the common ones above, and for a backend only
``--allowed-bastions IDS``, ``--allow-any-bastion``, ``--no-sudo`` (refused
with ``--max-security``) and ``--no-create-user``.

SSH certificates
----------------

Users obtain their SSH certificates from the portal (``/ssh``), which signs
the public key they paste.

Deployment checklist
--------------------

LLNG portal
~~~~~~~~~~~

- ☐ PAM Access plugin enabled
- ☐ SSH CA enabled (``sshCaActivation``)
- ☐ Server groups configured
- ☐ Authorization rules defined
- ☐ Device authorization enabled

.. _bastion-architecture-bastion-hosts-1:

Bastion hosts
~~~~~~~~~~~~~

.. code:: bash

   sudo ob-bastion-setup --portal https://auth.example.com

Or manually:

- ☐ ``pam_openbastion.so`` installed
- ☐ Server enrolled (``ob-enroll``)
- ☐ PAM configured in ``/etc/pam.d/sshd``
- ☐ SSH CA key configured (``TrustedUserCAKeys``)
- ☐ Session recorder configured (``ForceCommand``)
- ☐ sshd_config updated

.. _bastion-architecture-backend-servers-1:

Backend servers
~~~~~~~~~~~~~~~

.. code:: bash

   sudo ob-backend-setup --portal https://auth.example.com -g production \
       --allowed-bastions bastion-01,bastion-02

Or manually:

- ☐ ``pam_openbastion.so`` installed
- ☐ ``libnss_openbastion.so`` installed
- ☐ Server enrolled with correct server_group
- ☐ ``create_user = true`` if auto-provisioning needed
- ☐ PAM, NSS, and sudo configured
- ☐ ``AuthorizedPrincipalsCommand`` wired (``ob-ssh-principals``)
- ☐ ``/etc/open-bastion/allowed_bastions`` written (0644)
- ☐ ``bastion_jwt_*`` keys and ``AcceptEnv LLNG_BASTION_JWT`` removed from existing configs

Certificate vouching (bastion→backend)
--------------------------------------

Certificate vouching provides cryptographic assurance that SSH connections to backend servers originate from an authorized bastion and that the user genuinely connected to that bastion.

Why certificate vouching?
~~~~~~~~~~~~~~~~~~~~~~~~~

The previous mechanism (``LLNG_BASTION_JWT`` passed via ``SendEnv``/``AcceptEnv``) was structurally broken: ``SendEnv``/``AcceptEnv`` populate only the SSH child-process environment, never the PAM environment that ``pam_getenv`` reads (at account or session stage, with or without a PTY). A ``pam_exec.so`` probe confirms the variable is always unset in the PAM context. Consequently, any backend configured with ``bastion_jwt_required=true`` rejected every session. All ``bastion_jwt_*`` config keys and ``AcceptEnv LLNG_BASTION_JWT`` have been removed.

The replacement avoids the PAM env problem entirely: the bastion mints an ephemeral SSH keypair, asks LLNG to sign it as a ~120 s user certificate, and connects to the backend with that certificate. Backend enforcement is at the sshd layer (certificate validation), not the PAM layer.

Without certificate vouching, an attacker who obtains valid LLNG credentials or network access to a backend could connect directly, bypassing the bastion's session recording and audit controls. With certificate vouching:

- Backends cryptographically verify the connection originates from an authorized bastion IP
- Direct user connections are rejected (cert key-id lacks the ``bastion=`` prefix)
- All access is forced through audited bastion channels

Architecture
~~~~~~~~~~~~

.. mermaid::
   :alt: ob-ssh, ob-cert-request and ob-cert-daemon minting a hop certificate in nine steps

   flowchart LR
       subgraph Bastion["Bastion Server"]
           proxy["ob-ssh\n(user process)"]
           client["ob-cert-request\n(unprivileged client)"]
           daemon["ob-cert-daemon\n(root, socket-activated)"]
       end

       subgraph LLNG["LLNG Portal"]
           authorize["/pam/authorize\n(mints voucher)"]
           bastion_cert["/pam/bastion-cert\n(signs ephemeral key)"]
       end

       subgraph Backend["Backend Server"]
           sshd["sshd\nTrustedUserCAKeys\nsource-address check"]
           principals["ob-ssh-principals\n(AuthorizedPrincipalsCommand)"]
       end

       proxy -->|1. Call via Unix socket| client
       client -->|2. /run/open-bastion/cert.sock| daemon
       daemon -->|3. SO_PEERCRED: derive user| daemon
       daemon -->|"4. POST {voucher, pubkey, user, target}"| bastion_cert
       bastion_cert -->|"5. Signed cert (~120s)"| daemon
       daemon -->|6. cert| client
       client -->|7. cert| proxy
       proxy -->|8. ssh -i eph -o CertificateFile=cert| sshd
       sshd -->|9. check key-id + allowed_bastions| principals

How the voucher reaches ``ob-ssh``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

When the user SSHes to the bastion, ``pam_openbastion`` (account stage) calls ``POST /pam/authorize``. LLNG mints a reusable voucher bound to ``(bastion_id, user)``, stores it in the user's persistent LLNG session, and returns it in the authorize response. ``pam_openbastion`` calls ``pam_putenv("LLNG_BASTION_VOUCHER=...")``. Because the bastion runs ``UsePAM yes``, sshd merges the PAM environment into the session via ``pam_getenvlist``, so ``ob-ssh`` inherits the variable directly — no cross-host transport, no ``SendEnv``.

The voucher is reusable (e.g. ``scp backend1:/f backend2:/g`` = two cert requests, same voucher). Its validity is ``min(now + pamAccessBastionVoucherTtl, userCert.expires_at)`` (default cap: 43200 s / 12 h). On expiry, ``POST /pam/bastion-cert`` returns ``voucher_expired``; ``ob-ssh`` prints a clear reconnect message and exits non-zero.

Why ``ob-cert-daemon`` (socket-activated, no setuid)
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The bastion's server token (Bearer for ``POST /pam/bastion-cert``) must be root-readable only. ``ob-ssh`` runs as the connecting user, so it cannot read the token directly. Instead of a ``sudoers`` rule, an unprivileged ``ob-cert-request`` client connects to a Unix socket ``/run/open-bastion/cert.sock`` served by ``ob-cert-daemon`` (root, socket-activated systemd service). The daemon uses kernel-verified ``SO_PEERCRED`` to derive the caller's user (never from the request body) — so a caller can only mint a certificate for itself. The daemon reads the server token, POSTs to LLNG, and returns the signed certificate. No setuid binary and no sudoers rule needed; decoupled from sudo PAM policies.

.. _bastion-architecture-configuration-1:

Configuration
~~~~~~~~~~~~~

.. _bastion-architecture-on-bastion-no-change-to-openbastionconf-needed:

On bastion (no change to ``openbastion.conf`` needed)
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

.. code:: bash

   # /etc/open-bastion/ssh-proxy.conf
   PORTAL_URL=https://auth.example.com
   SERVER_TOKEN_FILE=/var/lib/open-bastion/token
   SERVER_GROUP=bastion
   TARGET_GROUP=backend

On backend
^^^^^^^^^^

Run ``ob-backend-setup`` with the ``--allowed-bastions`` option to configure backend enforcement. The server token is never exposed over the network; instead, the daemon keeps it in memory and POSTs it over HTTPS with the voucher and ephemeral public key.

.. code:: bash

   sudo ob-backend-setup --portal https://auth.example.com \
       --server-group production \
       --allowed-bastions bastion-01,bastion-02

This writes ``/etc/open-bastion/allowed_bastions`` (world-readable 0644 in a 0711 directory so the helper, running as nobody, can read it) and wires ``AuthorizedPrincipalsCommand``. Ansible variable: ``ob_bastion_allowed_bastions``. On a backend already set up, ``ob-backend-setup --allowed-bastions bastion-01,bastion-02`` alone, without ``--portal``, replaces the list and changes nothing else.

.. code:: ini

   # /etc/ssh/sshd_config.d/00-open-bastion-backend.conf  (managed by ob-backend-setup)
   TrustedUserCAKeys /etc/ssh/open-bastion_ca.pub
   AuthorizedPrincipalsCommand /usr/local/sbin/ob-ssh-principals %u %f %i %t %k
   AuthorizedPrincipalsCommandUser nobody
   # AcceptEnv LLNG_BASTION_JWT   ← REMOVED

``ob-ssh-principals`` emits the username as principal only when the cert key-id matches ``bastion=<id>;user=<u>;...``, the user ``<u>`` equals the login user, and ``<id>`` is listed in ``/etc/open-bastion/allowed_bastions`` (empty file = accept any vouched bastion; absent file = legacy non-enforcing mode; present-but-unreadable = fail closed). A direct user SSO cert (no ``bastion=`` key-id prefix) is rejected before PAM runs.

LLNG portal (``pam-access`` plugin)
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

+--------------------------------+-------------+-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------+
| Parameter                      | Default     | Description                                                                                                                                                                   |
+================================+=============+===============================================================================================================================================================================+
| ``pamAccessBastionGroups``     | ``bastion`` | Server groups whose servers are entry points (bastions): checked when minting the voucher at ``/pam/authorize``, NOT at ``/pam/bastion-cert`` (which trusts only the voucher) |
+--------------------------------+-------------+-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------+
| ``pamAccessBastionVoucherTtl`` | ``43200``   | Max voucher age in seconds (12 h); effective exp also capped by SSO cert expiry                                                                                               |
+--------------------------------+-------------+-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------+
| ``pamAccessBastionCertTtl``    | ``120``     | Ephemeral user-cert validity in seconds                                                                                                                                       |
+--------------------------------+-------------+-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------+

The ``ssh-ca`` plugin must be active (``sshCaActivation=1``).

``bastion_id`` is **not** the OIDC ``client_id``. It is a synthetic **per-device** identity assigned by the portal at enrolment (an ``oidc-device-organization`` session id), and it is what ``allowed_bastions`` is keyed on. The ``client_id`` identifies a **project** — one client enrols all of that project's machines — so two bastions sharing a ``client_id`` still have two distinct ``bastion_id``\ s and can be allowlisted independently.

Because it is server-assigned, the only way to learn it is to ask the portal: run ``ob-bastion-id`` on the enrolled bastion (it POSTs to ``/pam/whoami`` and prints the ``bastion_id`` the server returns; against a portal on plugins older than 0.6.0 it falls back to the removed ``/pam/bastion-token`` probe, which returns the same value). Do not guess it from the ``client_id``, and note that **re-enrolling a bastion gives it a new ``bastion_id``**, which every backend allowlist must then be updated with.

PAM server groups provide finer-grained policy *within* a project. The cert-minting security rests on the voucher, not on the group — see :doc:`/references/security-reference`.

Ephemeral certificate fields
~~~~~~~~~~~~~~~~~~~~~~~~~~~~

+--------------------+--------------------------------------------------------------------+
| Field              | Value                                                              |
+====================+====================================================================+
| Principal          | username                                                           |
+--------------------+--------------------------------------------------------------------+
| Key-ID             | ``bastion=<bastion_id>;user=<user>;target=<target_host>``          |
+--------------------+--------------------------------------------------------------------+
| Validity           | ~120 s (``pamAccessBastionCertTtl``)                               |
+--------------------+--------------------------------------------------------------------+
| ``source-address`` | Bastion IP (sshd rejects cert from any other source)               |
+--------------------+--------------------------------------------------------------------+
| Extension          | ``bastion-id@open-bastion = <bastion_id>`` (optional, for tooling) |
+--------------------+--------------------------------------------------------------------+

