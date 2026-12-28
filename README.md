# Omnius Maxivisor v0.3.0

Identity core: accounts, TOTP, recovery codes, pairwise IDs,
assurance scoring, Ed25519-signed claims packets, login flow for
other Omnius tools. Python standard library only (optional
`argon2-cffi` upgrades password hashing to Argon2id automatically).
Stores no adult content, prompts, media, or history. Ever.

Pre-1.0: no passkeys/WebAuthn yet, no independent security review.
Run behind HTTPS only; never expose the bare port.

## Run locally

Windows: double-click `start_maxivisor.bat`.
Linux/Mac: `./start_maxivisor.sh`. Then http://127.0.0.1:8791

## What's new in v0.3.0

- **Real Ed25519 signing** (RFC 8032, pure Python). Keypair generated
  on first run into `data/signing-key.bin` (mode 600, never logged or
  returned). Public key: `GET /api/public-key` (alg + kid + hex/b64).
  Pre-v0.3.0 packets used `mock-sha256-not-secure` — verifiers must
  reject that alg; it proved nothing.
- **Login flow**: `GET /login?return_to=<url>&app=<name>` →
  sign in → redirect back with one-time code (5 min, hashed at rest,
  single-use) → app calls `POST /api/claims/exchange {code, app}`
  and gets a signed claims packet. `return_to` allowlist: localhost
  + `*.omni.us.org` only. No open redirect.
- **Hardening**: login rate limiting (5 failures/10 min per account
  and per IP → lockout + audit), HttpOnly/SameSite=Lax session cookie
  (Secure behind HTTPS), security headers,
  `MAXIVISOR_ALLOW_REGISTER=0` closes registration.
- **Roles + gating**: the first account created is **admin**; every
  later account is a plain **user** with zero admin permissions.
  SMTP/email settings, test email, and Downloads update check/install
  are admin-only, enforced server-side (401 unauthenticated, 403
  plain user, denials audit-logged). Claims, verified emails,
  password change, recovery regeneration, and the anti-phishing
  phrase require login and act only on your own account. The home
  page is server-rendered per session: logged-out visitors get only
  login + create-account; account sections appear after login;
  admin sections (SMTP host/username included) only for the admin.
  Existing databases migrate additively: if no admin exists, the
  earliest account is promoted automatically.
- **Admin account list**: `GET /admin/accounts` (admin session only)
  returns every account, earliest first — username, role,
  `created_at`, verified-email count, TOTP enrolled yes/no, last
  login. No password hashes, recovery codes, TOTP secrets, or raw
  email addresses. Each pull is audit-logged
  (`admin.accounts_listed`). The admin page has a **List all
  accounts** button with a readable table and prominent count —
  use it to confirm nobody beat you to account #1.
- **Passwords**: PBKDF2-HMAC-SHA256 at 600k iterations; old 310k
  hashes verify and upgrade on login. Install `argon2-cffi` and new
  hashes become Argon2id automatically.
- **Timestamps from day one**: account `created_at`, TOTP enrolled,
  recovery codes generated, password changed, email verified (per
  email + first-verified stamp on account), login/assurance events —
  all UTC ISO-8601 (`2026-12-28T20:11:39Z`) in the DB, in claims
  (`account_created_at`, `email_verified_at`), and in the
  hash-chained audit log (monotonic sequence + timestamp per entry).
  Clock source is system UTC — keep NTP on (`timedatectl` should say
  synchronized). Timestamps are audit/uniqueness, not entropy.
- **Up to 3 verified emails** per account from the start. Add →
  verification link (hashed token, 24 h, single-use) → verified with
  timestamp per email. Primary designation; removal needs password +
  TOTP step-up and can never remove the last verified email.
  Assurance: +5 per distinct verified domain, cap +15 (admins keep
  2+, different providers). Claims carry `email_verified_count` +
  primary `email_verified_at`, never raw email addresses.
- **Password change + recovery regeneration**: change password with
  current password + TOTP step-up (10+ chars, must differ; other
  sessions signed out, `password_changed_at` stamped). Regenerate
  recovery codes with step-up: fresh 12-character codes shown once,
  all old codes invalidated, `recovery_generated_at` stamped.
  Full plain-English list in `FEATURES.md`.
- **Schema versioning**: DB `meta.schema_version` (= 4) and claims
  `schema_version`. Migrations are additive-only with backfill;
  existing DBs upgrade in place, nothing destructive.

## Deploy to OVH Virginia (auth.omni.us.org)

Two windows: **laptop PowerShell** (`PS C:\Users\Foster>`) and the
**OVH server window** (`debian@vps-0bf93d5a:~$`). Each step says which.

1. **Namecheap DNS** (browser): add record `auth` CNAME →
   `vps.omni.us.org`. Wait for it to resolve before Caddy can get a
   certificate.
2. **Laptop PowerShell**: copy the zip up:
   `scp $env:USERPROFILE\Downloads\omnius-maxivisor-v0.3.0.zip debian@vps.omni.us.org:~`
3. **OVH window**: create the service user and folders:
   `sudo useradd --system --home /srv/maxivisor --shell /usr/sbin/nologin maxivisor`
   `sudo mkdir -p /srv/maxivisor && sudo chown maxivisor:maxivisor /srv/maxivisor`
4. **OVH window**: unzip into place:
   `cd /tmp && unzip -o ~/omnius-maxivisor-v0.3.0.zip && sudo cp -r maxivisor-local/. /srv/maxivisor/ && sudo chown -R maxivisor:maxivisor /srv/maxivisor`
5. **OVH window**: check the clock (timestamps depend on it):
   `timedatectl` — want "System clock synchronized: yes".
6. **OVH window**: install + start the service. The unit sets
   `MAXIVISOR_PUBLIC_URL=https://auth.omni.us.org` — emailed
   verification links point there, never at the 127.0.0.1 loopback
   bind address:
   `sudo cp /srv/maxivisor/deploy/maxivisor.service /etc/systemd/system/`
   `sudo systemctl daemon-reload && sudo systemctl enable --now maxivisor`
   `systemctl status maxivisor` — want active/running; version line in
   `journalctl -u maxivisor -n 20` showing v0.3.0 + signing kid.
7. **OVH window**: add the block from `deploy/Caddyfile.snippet` to
   `/etc/caddy/Caddyfile`, then
   `sudo caddy validate --config /etc/caddy/Caddyfile && sudo systemctl reload caddy`
8. **Browser**: open https://auth.omni.us.org — badge must say
   **v0.3.0**. Check https://auth.omni.us.org/health and
   https://auth.omni.us.org/api/public-key.
9. **Browser**: create your account first (you are account #1 and
   become the admin — timestamps, TOTP enrollment, recovery codes
   all stamp from this moment). Save recovery codes; add TOTP to
   your authenticator. Then log in and use **List all accounts** in
   Admin tools to confirm you are the only/first account.
10. **OVH window**: close registration — uncomment
    `MAXIVISOR_ALLOW_REGISTER=0` in
    `/etc/systemd/system/maxivisor.service`, then
    `sudo systemctl daemon-reload && sudo systemctl restart maxivisor`.
11. **OVH window**: first backup, then copy it off-host encrypted:
    `sudo -u maxivisor /srv/maxivisor/deploy/backup-maxivisor.sh`
    The tarball contains the signing key — treat it like a password.

Rollback: stop the service, restore the previous app folder/backup,
start again. Data (`/srv/maxivisor/data/`) is never touched by app
updates.

## Upgrading an existing deploy (same version roll-ins included)

1. **Laptop**: save the new zip to Downloads, copy it up (WinSCP drag
   into `/home/debian/`, or the scp line in step 2 above).
2. **OVH window**: `cd /tmp && unzip -o ~/omnius-maxivisor-v0.3.0.zip && sudo cp -r maxivisor-local/. /srv/maxivisor/ && sudo chown -R maxivisor:maxivisor /srv/maxivisor`
   — this overwrites app files only; `/srv/maxivisor/data/` (users,
   signing key, audit) is preserved. Never delete `data/`.
3. **OVH window**: if the unit file changed (e.g. it now sets
   `MAXIVISOR_PUBLIC_URL=https://auth.omni.us.org` so emailed
   verification links use the public address, not 127.0.0.1),
   copy it over and **re-apply registration-closed** — copying the
   unit resets that line to commented-out:
   `sudo cp /srv/maxivisor/deploy/maxivisor.service /etc/systemd/system/`
   `sudo sed -i 's|#Environment=MAXIVISOR_ALLOW_REGISTER=0|Environment=MAXIVISOR_ALLOW_REGISTER=0|' /etc/systemd/system/maxivisor.service`
   `sudo systemctl daemon-reload`
4. **OVH window**: `sudo systemctl restart maxivisor && systemctl status maxivisor`
5. **Browser**: hard-refresh https://auth.omni.us.org, confirm the
   v0.3.0 badge, log in, confirm you see Admin tools and **List all
   accounts** shows you as account #1 / admin. Data migration
   (roles included) is automatic on startup: the earliest existing
   account becomes admin if none exists yet.

## Anti-spoofing DNS (Namecheap Advanced DNS)

Plain version: these records make it hard for anyone else to pretend
to be omni.us.org — in email, or with a fake HTTPS certificate for
the login page. Three buckets: **add now**, **already done** (do not
duplicate), **optional later**.

### Add now

| Type | Host | Value | TTL | Why |
|---|---|---|---|---|
| CNAME | `auth` | `vps.omni.us.org` | Automatic | The login page lives here; Caddy gets its HTTPS cert automatically once this resolves |
| CAA | `@` | `0 issue "letsencrypt.org"` | Automatic | Only Let's Encrypt may issue certificates for omni.us.org |
| CAA | `@` | `0 issuewild "letsencrypt.org"` | Automatic | Same, for wildcard certs |
| CAA | `@` | `0 iodef "mailto:postmaster@omni.us.org"` | Automatic | Certificate authorities report violations to us |

Namecheap note: CAA is its own record type in Advanced DNS; enter
each row above as a separate CAA record with the value exactly as
shown. The `@` CAA records cover `auth.omni.us.org` too (CAA inherits
down subdomains unless overridden), so no separate `auth` CAA needed.

### Already done — do not duplicate

| Type | Host | Value | Status |
|---|---|---|---|
| TXT | `@` | SPF (Migadu) | Configured by Chris before 2026-12-26; lists who may send mail as omni.us.org, covers welcome@ |
| TXT/CNAME | DKIM selector | Migadu DKIM | Configured; every outgoing email is cryptographically signed |
| TXT | `_dmarc` | DMARC policy | Configured; tells receivers what to do with mail that fails SPF/DKIM |
| TXT | `_smtp._tls` | `v=TLSRPTv1; rua=mailto:postmaster@omni.us.org` | Saved 2026-12-26; TLS failure reports |
| TXT | `_mta-sts` | `v=STSv1; id=20261226` | Saved 2026-12-26 |
| CNAME | `mta-sts` | `vps.omni.us.org` | Saved 2026-12-26 |

DMARC alignment check (one-time, browser): send a test email from
Maxivisor to a Gmail address, open "Show original" in Gmail, confirm
SPF=PASS, DKIM=PASS, DMARC=PASS and that the DKIM domain is
omni.us.org (aligned with the From domain). If DMARC is still
`p=none`, consider `p=quarantine` then `p=reject` after a week of
clean reports — that is the switch that makes spoofed mail get
dropped instead of merely reported.

**MTA-STS policy file — still to deploy on OVH** (records above point
at it; without the file the policy does nothing). In the OVH window:

```
sudo mkdir -p /var/www/mta-sts/.well-known
sudo tee /var/www/mta-sts/.well-known/mta-sts.txt <<'EOF'
version: STSv1
mode: testing
mx: aspmx1.migadu.com
mx: aspmx2.migadu.com
max_age: 86400
EOF
```

Verify the two `mx:` hostnames against the Migadu panel first — they
must match your real MX records. Then add to `/etc/caddy/Caddyfile`:

```
mta-sts.omni.us.org {
    root * /var/www/mta-sts
    file_server
}
```

Reload Caddy, check https://mta-sts.omni.us.org/.well-known/mta-sts.txt
loads, leave `mode: testing` for a week or two of TLS-RPT reports,
then flip to `mode: enforce` and bump the `_mta-sts` TXT `id=` value.

### Optional later

- **DNSSEC**: Namecheap → Domain List → omni.us.org → Advanced DNS →
  DNSSEC → enable (Namecheap signs the zone and submits the DS record
  to the registry for domains registered there; if the domain ever
  moves registrar, the DS record must move too or the domain breaks).
  Do this when you have a quiet hour to watch it propagate — a broken
  DNSSEC setup takes the whole domain offline, so it is not a
  same-day-as-deploy step.
- **DANE/TLSA**: only *after* DNSSEC is live and verified. TLSA
  values depend on Migadu's MX certificates — get them from Migadu
  docs/panel at that time. Never guess TLSA hashes; wrong values
  break mail delivery.
- **BIMI** (logo next to email in inboxes): needs an SVG Tiny PS
  logo at https://omni.us.org/bimi-logo.svg plus
  `TXT default._bimi  v=BIMI1; l=https://omni.us.org/bimi-logo.svg`.
  Gmail additionally requires a VMC certificate (~$1k/year). Optional
  branding, not security — skip until revenue says otherwise.

### App-level anti-spoofing (built into Maxivisor)

- Every account gets a personal **anti-phishing phrase** at creation.
  Genuine Maxivisor email always shows it and greets you by username;
  the account page (**Show my anti-phishing phrase**) shows the same
  phrase. Email without your phrase is not us — don't click.
- Verification links only ever point at the configured public URL
  (`MAXIVISOR_PUBLIC_URL=https://auth.omni.us.org` in the systemd
  unit). If that is unset, the request Host is used only when it is
  allowlisted (`auth.omni.us.org`, `localhost`, `127.0.0.1`) — a
  spoofed Host header cannot poison an emailed link, and an unknown
  host refuses to send rather than emailing a wrong/loopback link.
  The email states the expected prefix and tells the user to check.
  Maxivisor **never asks for a password by email**.
- Login `return_to` allowlist (localhost + *.omni.us.org) stops the
  real login page being used to bounce people to a fake one.
- Claims are Ed25519-signed. Relying apps (Persona, Launcher,
  station manager) should **pin the public key**: fetch
  https://auth.omni.us.org/api/public-key once, store `kid` +
  `public_key_hex` in their config, verify every packet against the
  pinned key, and treat a kid change as an alarm, not an update.
  Reject any packet with alg `mock-sha256-not-secure` (pre-v0.3.0).

## Signed remote updates (GitHub releases)

Log in **as admin** → **Check GitHub for signed update**. If a newer
release exists you get its version and release-notes link; checking
installs nothing and is rate-limited to one network check a minute.
Source repo defaults to `Cere-Tech/Omnius-Maxivisor`
(`MAXIVISOR_UPDATE_REPO=owner/repo` to change).

Trust comes from the **release key pinned in `maxivisor.py`**
(`RELEASE_PUBLIC_KEY_HEX` / `RELEASE_KID`), not from GitHub. Each
release zip must ship with a matching `.sig.json` asset; before any
file is touched the updater verifies SHA-256 + Ed25519 signature
against the pinned key. Unsigned, tampered, wrong-key, or
version-mismatched releases are refused and audit-logged. Downloads
are HTTPS-only from allowlisted GitHub hosts, redirects included.

**Install gate:** admin click + password/TOTP step-up + a 6-digit
code emailed to the admin's primary verified email (hashed at rest,
10-minute expiry, single-use, 5 wrong attempts max, audit-logged).
No verified email on the admin account = remote install blocked
until one is verified. Install backs up app files to
`data/backups/`, preserves all data, self-checks the new code,
rolls back automatically on failure, and restarts itself. Manual
rollback: unzip the newest `data/backups/pre-update-*.zip` over the
app folder (never touch `data/`) and restart the service.

Note: under systemd the app folder must be writable by the service
for self-update — the bundled unit sets
`ReadWritePaths=/srv/maxivisor`. Narrow it back to
`/srv/maxivisor/data` for manual-only deploys; the updater then
fails safe.

### Cutting a signed release (operator)

1. Build `omnius-maxivisor-vX.Y.Z.zip` (top folder
   `maxivisor-local/`, no `data/`, no keys — see checklist below).
2. Sign it offline:
   `python3 tools/sign_release.py omnius-maxivisor-vX.Y.Z.zip`
   (private key default:
   `~/workspace/omnius-platform/release-keys/maxivisor-release-key.bin`,
   or `--key` / `MAXIVISOR_RELEASE_KEY`). This writes
   `omnius-maxivisor-vX.Y.Z.zip.sig.json`.
3. Create the GitHub release (tag `vX.Y.Z`) and upload **both**
   assets: the zip **and** the `.sig.json`. A release without the
   signature asset will be refused by every installed instance.

**Key custody:** the private release key lives only offline with
the operator — never in this repo, the release zip, GitHub, or on
the server. Losing it means future updates need a manual install
carrying a new pinned key; leaking it means anyone can sign
updates, so treat it like the instance signing key. Back it up
encrypted, separately from the server backup.

## Publishing to GitHub safely (checklist)

Public code is fine — Maxivisor assumes attackers can read it. What
must **never** be in the repo or release zip:

- [ ] No `data/` folder (database, `signing-key.bin`,
      `local-secret.bin`, `smtp-settings.json`, backups).
- [ ] No release private key, SMTP password, recovery codes, TOTP
      secrets, session tokens, or backup tarballs.
- [ ] Zip contains only app files (`maxivisor.py`, README,
      FEATURES, deploy/, tools/, tests/, icons/start scripts).
- [ ] Release signed; both zip + `.sig.json` uploaded.
- [ ] Registration closed on the live instance
      (`MAXIVISOR_ALLOW_REGISTER=0`); admin account has TOTP and a
      verified email (required for remote install).
- [ ] `.gitignore` covers `data/`, `*.sig.json` is fine to commit,
      `release-keys/` never committed.

## Local updates (Downloads tech)

Download a newer zip, log in **as admin**, **Check Downloads for update** →
**Install update**. Users/data preserved, app files backed up to
`data/backups/`, Maxivisor restarts itself. Note: the updater looks
for `omnius-maxivisor-local-vX.Y.Z.zip` names. This is the fallback
when remote install is blocked (e.g. no verified admin email).

## Read-only status

`GET /status`: version, uptime, audit-chain validity, signing kid,
schema version, server UTC time, backup freshness. No usernames, no
secrets, no writes. `GET /health` is the tiny liveness check.
