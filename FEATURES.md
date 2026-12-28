# Omnius Maxivisor — Features

Plain-English feature list. Maxivisor is the identity core for
Omnius: accounts and sign-in that other Omnius tools trust, built so
your identity stays yours. It stores no adult content, prompts,
media, or history. Ever.

Current version: **v0.3.0**

## Changelog (newest first)

### v0.3.0 — 2026-12-28

- **Signed remote updater** (same version, admin-only): checks
  GitHub releases, but installs only a zip whose Ed25519 signature
  verifies against the release public key pinned in the build —
  the private key stays offline, never in the repo/zip/GitHub/
  server. Install requires admin click + password/TOTP step-up +
  a 6-digit code emailed to the admin's primary verified email
  (hashed at rest, 10-minute expiry, single-use, attempt-limited,
  audit-logged). No verified email = remote install blocked;
  Downloads/manual install remains. No auto-install.
- Bug fix (same version): emailed verification links pointed at
  `http://127.0.0.1:8791` on the deployed instance. Links now use
  `MAXIVISOR_PUBLIC_URL` (systemd unit sets
  `https://auth.omni.us.org`); without it, only an allowlisted
  request Host (`auth.omni.us.org` / localhost / 127.0.0.1) is
  used, and unknown hosts refuse to send. Request a fresh
  verification email after upgrading.
- Bug fix (same version): a literal newline inside a page-script
  string killed every button on the page. Fixed, with a regression
  test that syntax-checks the rendered page script.

- Real Ed25519 signing for claims packets (mock signatures retired),
  public key endpoint for apps to pin.
- "Sign in with Omnius" login flow for other tools: one-time codes,
  signed claims packet exchange, return-address allowlist.
- Up to 3 verified emails per account, with primary designation and
  step-up-protected removal.
- Timestamps on everything from day one: account creation, email
  verification, TOTP enrollment, recovery codes, password changes.
- Anti-phishing phrase per account, shown in genuine email.
- Login rate limiting, secure session cookies, security headers.
- **Role-based gating**: the first account created is the admin;
  every later account is a plain user with zero admin permissions.
  SMTP/email settings, test email, and the Downloads updater are
  admin-only, enforced on the server (401 logged out, 403 plain
  user). The public page shows only login + create-account;
  account tools appear after login, admin tools only for the admin.
- **Admin account list**: the admin can pull every account on the
  instance (earliest first) — username, role, creation time,
  verified-email count, TOTP yes/no, last login. No password
  hashes, recovery codes, TOTP secrets, or email addresses. Every
  pull is audit-logged.
- Password change with step-up; other sessions signed out.
- Recovery-code regeneration: fresh 12-character codes, old codes
  invalidated.
- Deploy bundle: systemd service, Caddy HTTPS snippet, backup
  script, anti-spoofing DNS guide (CAA, MTA-STS, DMARC alignment).
- Registration can be closed after creating your account.

### v0.2.1 and earlier

- Local prototype: accounts, TOTP, recovery codes, pairwise IDs,
  assurance scoring, hash-chained audit log, welcome@ email sending
  and verification, Downloads-folder self-updater, read-only status.

## Features in v0.3.0

### Accounts

- Create an account with a username (3+ characters) and password
  (**10+ characters** — length over complexity rules). An age band
  (unknown / 13+ / 18+ / 21+) and standing are recorded with the
  account.
- Registration can be closed on a deployed instance
  (`MAXIVISOR_ALLOW_REGISTER=0`) once the owner's account exists.
  Do this immediately after creating account #1.
- **Roles**: account #1 (the first created) is the **admin**. Every
  later account is a plain **user** — owning an account grants zero
  admin permissions. Upgrading an existing database promotes the
  earliest account to admin automatically if none exists yet.
  Claims packets carry the role so relying apps can tell.
- Passwords are hashed, never stored readable: PBKDF2-HMAC-SHA256 at
  600,000 iterations with a per-user salt by default; if the
  optional `argon2-cffi` package is installed, new hashes use
  Argon2id automatically. Older hashes keep working and upgrade
  themselves on next login.
- **Change password** from the account page: current password plus a
  TOTP code required, new password must be 10+ characters and
  different from the current one. Changing it signs out your other
  sessions; the session making the change stays logged in. The
  change is timestamped and audit-logged.

### Second factors and recovery

- **TOTP** (authenticator-app codes, RFC 6238) enrolled at account
  creation; enrollment is timestamped.
- **Recovery codes**: 8 one-time codes, each **12 alphanumeric
  characters** grouped `XXXX-XXXX-XXXX` for reading off paper
  (~71 bits each, vs 8 numeric digits elsewhere). Only hashes are
  stored; codes are shown once.
- **Regenerate recovery codes** any time with password + TOTP
  step-up: a fresh set is shown once and every old code — used or
  unused — stops working immediately. Regeneration is timestamped
  and audit-logged.

### Verified emails (up to 3)

- Add up to **3 verified email addresses** per account from the
  start. Each gets a verification link (hashed token, 24-hour
  expiry, single-use) sent from welcome@omni.us.org with a
  do-not-reply note.
- One email is **primary**; you can change which. Removing an email
  requires password + TOTP step-up, and your last verified email
  can never be removed (add another first). Removing the primary
  promotes the oldest remaining.
- Extra verified emails raise assurance: **+5 per distinct domain,
  cap +15**. Same-domain extras add nothing — one provider
  compromise shouldn't stack. Admins are encouraged to keep 2+ from
  different providers.
- Claims packets carry the verified-email **count** and primary
  verification time, never the raw addresses.

### Timestamps and future-proofing

- Every identity event is stamped in UTC ISO-8601
  (`2026-12-28T20:11:39Z`): account created, TOTP enrolled,
  recovery codes generated/regenerated, password changed, each
  email verified (plus a first-verified stamp on the account),
  logins and assurance events.
- The database carries a **schema version** (currently 4), and so do
  claims packets. Migrations are additive-only with backfill —
  existing accounts upgrade in place, nothing destructive. Account
  #1 gets the full record from its first second.
- Timestamps are for audit and uniqueness, never used as entropy.
  They depend on the server clock (keep NTP synchronized).

### Sign in with Omnius (login flow for other tools)

- Other Omnius tools send you to Maxivisor's login page
  (`/login?return_to=…&app=…`). After sign-in you are returned to
  the app with a **one-time code**: hashed at rest, 5-minute expiry,
  single-use, bound to that app (a wrong-app attempt burns it).
- The app exchanges the code (`POST /api/claims/exchange`) for a
  signed **claims packet**: who you are to that app, assurance
  score, age band, standing, account/email timestamps. Never your
  password.
- Return addresses are allowlisted — localhost and `*.omni.us.org`
  only. Anything else is refused visibly. No open redirect.

### Pairwise IDs

- Each service sees a **different subject ID** for you
  (HMAC-derived per service). Two Omnius tools cannot correlate
  their user lists to build a profile of you.

### Assurance scoring

- Instead of binary yes/no or plain 2FA, Maxivisor scores how
  confident it is, from independent factors, and actions require
  scores scaled to their risk. Weights:
  - password **35**, TOTP **35**, recovery code **30**,
    passkey **55** (reserved for when WebAuthn lands),
    verified-email domains **+5 each, cap +15**;
    signals only nudge: known device +8, recent strong auth +7.
  - Required: read 35, post 50, spend credits 65,
    change recovery 80, admin 90.
- Claims packets include the score and the reasons behind it, so
  relying apps can step up (ask for TOTP) instead of just refusing.

### Signing and public key

- Claims packets are signed with **Ed25519** (RFC 8032). The keypair
  is generated on first run; the private key lives in the data
  folder with owner-only permissions and is never logged or sent
  anywhere.
- `GET /api/public-key` (also `/.well-known/maxivisor.json`)
  publishes the algorithm, key ID (SHA-256 fingerprint), and public
  key. Relying apps should **pin** that key and treat a key-ID
  change as an alarm, not an update.
- Packets from before v0.3.0 used a mock signature
  (`mock-sha256-not-secure`) that proved nothing; verifiers must
  reject that algorithm.

### Anti-phishing and anti-spoofing

- Every account gets a personal **anti-phishing phrase** at
  creation. Genuine Maxivisor email always shows it and greets you
  by username; the account page shows the same phrase. Email
  without your phrase is not us — don't click.
- Verification links only point at the configured public URL
  (`MAXIVISOR_PUBLIC_URL`, https://auth.omni.us.org in production;
  allowlisted-Host fallback, spoofed hosts refused), the email
  states the expected prefix, and Maxivisor **never asks for a
  password by email**.
- A deploy-time **anti-spoofing DNS guide** (in the README) covers
  CAA records (only Let's Encrypt may issue certificates for the
  domain), SPF/DKIM/DMARC alignment checks, MTA-STS policy
  deployment, and optional DNSSEC/DANE/BIMI with honest cost notes.

### Hardening

- **Login rate limiting**: 5 failed attempts in 10 minutes locks
  the account and the source IP until the window slides; a success
  resets the counter. Lockouts are audit-logged.
- Session cookies are HttpOnly + SameSite=Lax, and Secure with HSTS
  behind HTTPS. Security headers on every response (CSP,
  frame-ancestors, nosniff, no-referrer).
- **Admin-only tools, enforced server-side**: SMTP/email settings,
  test email, Downloads update check/install, and the all-accounts
  list refuse plain users with 403 and logged-out requests with
  401; denied admin attempts are audit-logged. Account endpoints
  (claims, verified emails, password, recovery, anti-phishing
  phrase) require login and only ever act on your own account —
  naming someone else's username is refused.
- The home page is server-rendered per session: logged-out
  visitors receive only login + create-account (when registration
  is open) and read-only status links. Account/admin HTML — SMTP
  host and username included — is never sent to people who
  shouldn't see it.
- The service binds to localhost only by default and is meant to sit
  behind Caddy HTTPS; the bare port is never exposed.

### Audit log

- Append-only, **hash-chained** log of identity events (account
  creation, logins, failures, lockouts, email changes, password
  changes, recovery regeneration, code issuance/exchange), each
  entry with a monotonic sequence number and UTC timestamp.
  Tampering with history breaks the chain, and `/status` reports
  chain validity.

### Backups and deployment

- Deploy bundle included: systemd unit (dedicated user, hardened
  sandboxing, loopback bind), Caddyfile snippet for
  `auth.omni.us.org`, environment template, and a backup script
  (consistent SQLite snapshot + keys, tarball with SHA-256,
  owner-only permissions; the tarball contains the signing key —
  treat it like a password).
- Step-by-step deploy guide in the README, naming which window each
  command goes in, including clock check, account-#1 creation,
  closing registration, and first backup.
- **Downloads self-updater** (admin-only) for local installs: finds a newer
  `omnius-maxivisor-local-vX.Y.Z.zip` in Downloads, backs up current
  app files, preserves all data, restarts itself.

### Signed remote updates

- Admin-only **Check GitHub for signed update** (rate-limited to
  one network check a minute) shows the latest release, version,
  and release-notes link. Checking installs nothing.
- Trust comes from the **pinned release key**, not GitHub: each
  release zip ships with a `.sig.json` Ed25519 signature
  (`tools/sign_release.py`, private key kept offline). Before any
  file is touched, the updater verifies the zip's SHA-256 and the
  signature against the pinned public key and key ID. Unsigned,
  tampered, wrong-key, or version-mismatched releases are refused
  visibly and audit-logged — a compromised GitHub repo alone
  cannot push code to a running instance.
- Downloads are HTTPS-only from allowlisted GitHub hosts
  (api.github.com, github.com, and GitHub's asset hosts),
  redirects included, with size caps.
- **Install gate**: admin click + password/TOTP step-up + a
  **6-digit code emailed to the admin's primary verified email**
  (hashed at rest, 10-minute expiry, single-use, 5 wrong attempts
  max, every step audit-logged). A stolen session alone cannot
  install code. If the admin has no verified email, remote install
  is blocked with a clear message until one is verified.
- Install backs up current app files to `data/backups/`, preserves
  all data, self-checks the new code (compiles + version match),
  rolls back automatically on failure, and restarts itself.
  Manual rollback: restore app files from the backup zip and
  restart; `data/` is never touched by updates.
- Read-only `GET /status` and `GET /health`: version, uptime,
  audit-chain validity, signing key ID, schema version, server UTC
  time, backup freshness. No usernames, no secrets, no writes.

## Honest limits

- **No passkeys/WebAuthn yet** — TOTP and recovery codes are the
  second factors today. Passkey weight is reserved in assurance
  scoring for when it lands.
- **Password hashing is PBKDF2 by default**; Argon2id only if the
  optional `argon2-cffi` package is installed.
- **Single-host**: one server, one database, one signing key. No
  clustering, no failover; backups are the recovery story (restore
  drill still to be exercised).
- **No independent security review yet.** This is pre-1.0 identity
  software built in the open; treat claims accordingly.
- Age band is self-declared at registration; stronger age assurance
  is a separate, later layer.
- SMS verification is designed (optional, off by default,
  bring-your-own-provider) but not built.
