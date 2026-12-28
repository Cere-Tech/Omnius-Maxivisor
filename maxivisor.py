#!/usr/bin/env python3
"""Omnius Maxivisor v0.3.0 — deploy-ready increment.

Stdlib only. Binds 127.0.0.1 by default (MAXIVISOR_BIND to change);
in production it sits behind Caddy HTTPS at auth.omni.us.org and is
never exposed directly. Still pre-1.0: no passkeys/WebAuthn yet, no
independent security review. Do not call it production-hardened.

What is real here:
- SQLite user store. Passwords: PBKDF2-HMAC-SHA256, 600k iterations,
  per-user salt, constant-time compare; old 310k hashes verify and
  upgrade transparently on login. Argon2id is used automatically if
  the optional `argon2-cffi` package is installed (hashes are
  self-describing; PBKDF2 hashes keep verifying either way).
- TOTP second factor (RFC 6238) and hashed one-time recovery codes.
- Pairwise subject IDs: each service sees a different HMAC-derived ID.
- Assurance scoring: strong factors vs risk signals, step-up by
  action risk, user-visible reasons.
- Claims packets (Packet Protocol v0.1 shape) signed with real
  Ed25519 (RFC 8032, pure Python below). Keypair is generated on
  first run into data/ (private key mode 600, never logged or
  returned). Public key: GET /api/public-key. Packets issued before
  v0.3.0 carry alg "mock-sha256-not-secure" and are NOT proof of
  anything; verifiers must reject that alg.
- Login flow for other tools: GET /login?return_to=...&app=...
  (allowlist: localhost + *.omni.us.org), one-time 5-minute code,
  POST /api/claims/exchange {code, app} -> signed claims packet.
- Login rate limiting (per-account + per-IP lockout), secure session
  cookie flags, security headers. Registration can be closed with
  MAXIVISOR_ALLOW_REGISTER=0 (do this after creating your account on
  a deployed instance).
- Role-based gating: the first account created is admin; every later
  account is a plain user with zero admin permissions. SMTP/email
  settings, test email, and the Downloads updater are admin-only,
  enforced server-side (401 unauthenticated, 403 for plain users).
  Account sections (claims, verified emails, password, recovery)
  require login and only ever act on your own account. The public
  page shows only login + create-account; account/admin sections are
  server-rendered only for the right session, so SMTP host/username
  never appear to non-admins.
- Password change (current password + TOTP step-up, other sessions
  invalidated) and recovery-code regeneration (step-up, fresh
  12-character codes shown once, old codes invalidated).
- Signed remote updater (admin-only): checks GitHub releases, but
  installs ONLY a zip whose Ed25519 signature verifies against the
  release public key pinned below (private key kept offline — never
  in the repo, zip, GitHub, or on the server), and only after admin
  step-up (password + TOTP) plus a 6-digit code emailed to the
  admin's primary verified email. No auto-install. The Downloads
  updater remains as a local fallback.
- Hash-chained append-only audit log.
- No adult content, prompts, media, or history stored. Ever.
"""
import base64
import hashlib
import hmac
import html
import json
import os
import secrets
import sqlite3
import re
import struct
import sys
import threading
import time
import urllib.error
import urllib.request
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data"
DATA.mkdir(exist_ok=True)
DB_PATH = DATA / "maxivisor.sqlite3"
SECRET_PATH = DATA / "local-secret.bin"
PORT = int(os.environ.get("MAXIVISOR_PORT", "8791"))
BIND = os.environ.get("MAXIVISOR_BIND", "127.0.0.1")
ALLOW_REGISTER = os.environ.get("MAXIVISOR_ALLOW_REGISTER", "1") != "0"
STARTED_AT = time.time()
VERSION = "0.3.0"
SCHEMA_VERSION = 4  # DB schema; bump + migrate additively, never destructively
# --- Signed remote updater ------------------------------------------
# Release public key, pinned in code. The matching PRIVATE key is
# kept offline by the operator (never in this repo, the release zip,
# GitHub, or on the server); tools/sign_release.py signs each release
# zip -> <zip>.sig.json. An update whose signature does not verify
# against this key is refused, so a compromised GitHub repo alone
# cannot push code to a running instance. Rotating this key requires
# shipping a new build signed by the OLD key (or a manual install).
RELEASE_PUBLIC_KEY_HEX = (
    "0b7cc5e2c709486835ed4ac88be9e83dc673af671939e9ea7b0f30fb05b3ca01")
RELEASE_KID = ("sha256:e8aadab3bd615f6e4256ba9f65fee1c6346ddf52e46"
               "ef39e78b7327323849a3e")
UPDATE_REPO = os.environ.get("MAXIVISOR_UPDATE_REPO",
                             "Cere-Tech/Omnius-Maxivisor")
# HTTPS only, and only these GitHub hosts (incl. redirect targets).
UPDATE_HOSTS = {"api.github.com", "github.com",
                "objects.githubusercontent.com",
                "release-assets.githubusercontent.com"}
REMOTE_ASSET_RE = re.compile(
    r"^omnius-maxivisor(?:-local)?-v(\d+\.\d+\.\d+)\.zip$",
    re.IGNORECASE)
UPDATE_CHECK_MIN_INTERVAL = 60  # seconds between GitHub checks
UPDATE_CODE_TTL = 600           # emailed install code: 10 minutes
UPDATE_CODE_MAX_ATTEMPTS = 5
# v4 adds users.role ('admin' | 'user'). First account = admin;
# migration promotes the earliest existing account if no admin exists.


def iso_of(epoch) -> str:
    """UTC ISO-8601 with timezone, e.g. 2026-12-28T20:11:39Z.
    Clock source is system UTC (NTP dependency noted in deploy README).
    Timestamps are for audit/uniqueness, never entropy."""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


def iso_now() -> str:
    return iso_of(time.time())
UPDATE_RE = re.compile(
    r"^omnius-maxivisor-local-v(\d+)\.(\d+)\.(\d+)(?: \(\d+\))?\.zip$",
    re.IGNORECASE)


def load_secret() -> bytes:
    if SECRET_PATH.exists():
        return SECRET_PATH.read_bytes()
    secret = secrets.token_bytes(32)
    SECRET_PATH.write_bytes(secret)
    try:
        os.chmod(SECRET_PATH, 0o600)
    except OSError:
        pass
    return secret


SECRET = load_secret()

# --- Ed25519 (RFC 8032), pure Python, stdlib only -------------------
# Straightforward reference-style implementation. Signing happens a
# few times per login, so pure-Python speed (~ms) is fine. Verified
# against RFC 8032 test vectors in tests/test_local.py.
_ED_Q = 2 ** 255 - 19
_ED_L = 2 ** 252 + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, _ED_Q - 2, _ED_Q)) % _ED_Q
_ED_I = pow(2, (_ED_Q - 1) // 4, _ED_Q)


def _ed_xrecover(y):
    xx = (y * y - 1) * pow(_ED_D * y * y + 1, _ED_Q - 2, _ED_Q)
    x = pow(xx, (_ED_Q + 3) // 8, _ED_Q)
    if (x * x - xx) % _ED_Q != 0:
        x = (x * _ED_I) % _ED_Q
    if x % 2 != 0:
        x = _ED_Q - x
    return x


_ED_BY = (4 * pow(5, _ED_Q - 2, _ED_Q)) % _ED_Q
_ED_B = (_ed_xrecover(_ED_BY), _ED_BY)


def _ed_add(P, Q):
    x1, y1 = P
    x2, y2 = Q
    t = _ED_D * x1 * x2 * y1 * y2
    x3 = (x1 * y2 + x2 * y1) * pow(1 + t, _ED_Q - 2, _ED_Q)
    y3 = (y1 * y2 + x1 * x2) * pow(1 - t, _ED_Q - 2, _ED_Q)
    return x3 % _ED_Q, y3 % _ED_Q


def _ed_mul(P, e):
    Q = (0, 1)
    while e > 0:
        if e & 1:
            Q = _ed_add(Q, P)
        P = _ed_add(P, P)
        e >>= 1
    return Q


def _ed_encode_point(P):
    x, y = P
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes(sum(bits[i * 8 + j] << j for j in range(8))
                 for i in range(32))


def _ed_decode_point(s):
    if len(s) != 32:
        raise ValueError("bad point length")
    y = int.from_bytes(s, "little") & ((1 << 255) - 1)
    sign = s[31] >> 7
    x = _ed_xrecover(y)
    if x & 1 != sign:
        x = _ED_Q - x
    return x, y


def _ed_hint(m):
    return int.from_bytes(hashlib.sha512(m).digest(), "little")


def ed25519_public_key(seed: bytes) -> bytes:
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= (1 << 254)
    return _ed_encode_point(_ed_mul(_ED_B, a))


def ed25519_sign(seed: bytes, msg: bytes) -> bytes:
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= (1 << 254)
    pub = _ed_encode_point(_ed_mul(_ED_B, a))
    r = _ed_hint(h[32:] + msg) % _ED_L
    R = _ed_encode_point(_ed_mul(_ED_B, r))
    S = (r + _ed_hint(R + pub + msg) * a) % _ED_L
    return R + S.to_bytes(32, "little")


def ed25519_verify(pub: bytes, msg: bytes, sig: bytes) -> bool:
    if len(pub) != 32 or len(sig) != 64:
        return False
    try:
        R = _ed_decode_point(sig[:32])
        A = _ed_decode_point(pub)
    except Exception:
        return False
    S = int.from_bytes(sig[32:], "little")
    if S >= _ED_L:
        return False
    h = _ed_hint(sig[:32] + pub + msg) % _ED_L
    return _ed_mul(_ED_B, S) == _ed_add(R, _ed_mul(A, h))


SIGNING_KEY_PATH = DATA / "signing-key.bin"


def load_signing_seed() -> bytes:
    """32-byte Ed25519 seed, generated on first run. Private: mode
    600, never logged, never returned by any endpoint."""
    if SIGNING_KEY_PATH.exists():
        seed = SIGNING_KEY_PATH.read_bytes()
        if len(seed) == 32:
            return seed
        raise RuntimeError("signing-key.bin is corrupt (wrong length); "
                           "restore from backup, do not delete casually — "
                           "deleting it rotates the identity key")
    seed = secrets.token_bytes(32)
    SIGNING_KEY_PATH.write_bytes(seed)
    try:
        os.chmod(SIGNING_KEY_PATH, 0o600)
    except OSError:
        pass
    return seed


SIGNING_SEED = load_signing_seed()
PUBLIC_KEY = ed25519_public_key(SIGNING_SEED)
KEY_ID = "sha256:" + hashlib.sha256(PUBLIC_KEY).hexdigest()


def public_key_info():
    return {"alg": "ed25519", "kid": KEY_ID,
            "public_key_hex": PUBLIC_KEY.hex(),
            "public_key_b64": base64.b64encode(PUBLIC_KEY).decode(),
            "issuer": "Omnius Maxivisor", "version": VERSION}


def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("""CREATE TABLE IF NOT EXISTS users(
        id TEXT PRIMARY KEY, username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL, salt TEXT NOT NULL,
        totp_secret TEXT, age_band TEXT NOT NULL DEFAULT 'unknown',
        standing TEXT NOT NULL DEFAULT 'good', created_at INTEGER NOT NULL,
        role TEXT NOT NULL DEFAULT 'user')""")
    conn.execute("""CREATE TABLE IF NOT EXISTS recovery_codes(
        user_id TEXT NOT NULL, code_hash TEXT NOT NULL, used INTEGER NOT NULL DEFAULT 0)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS sessions(
        token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL,
        assurance INTEGER NOT NULL, factors TEXT NOT NULL,
        created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS audit(
        seq INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL,
        event TEXT NOT NULL, detail TEXT NOT NULL,
        prev_hash TEXT NOT NULL, hash TEXT NOT NULL)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS login_codes(
        code_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL,
        app TEXT NOT NULL, factors TEXT NOT NULL,
        created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
        used INTEGER NOT NULL DEFAULT 0)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS login_attempts(
        id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL,
        username TEXT NOT NULL, ip TEXT NOT NULL,
        ok INTEGER NOT NULL)""")
    _migrate(conn)
    return conn


_PHRASE_WORDS = ("firefly", "porch", "ember", "harbor", "willow",
                 "lantern", "meadow", "compass", "velvet", "orchard",
                 "summit", "ribbon", "cinder", "marble", "willow",
                 "basket", "tundra", "saffron", "cobalt", "juniper")


def make_anti_phishing_phrase():
    """Personal phrase shown in genuine Maxivisor emails and on the
    account page. If an email claiming to be us lacks YOUR phrase,
    it is not us. Anti-spoofing by shared secret, design v2."""
    words = [secrets.choice(_PHRASE_WORDS) for _ in range(3)]
    return "-".join(words) + "-" + str(secrets.randbelow(90) + 10)


def _add_column(conn, table, column, decl):
    cols = [r[1] for r in conn.execute(f"PRAGMA table_info({table})")]
    if column not in cols:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {decl}")


def _migrate(conn):
    """Additive-only migrations. Existing rows backfilled from their
    epoch timestamps; nothing is dropped or rewritten destructively.
    Legacy totp/recovery/password timestamps backfill to account
    creation (best known bound, marked by schema_version<3 origin)."""
    conn.execute("""CREATE TABLE IF NOT EXISTS meta(
        key TEXT PRIMARY KEY, value TEXT NOT NULL)""")
    for col in ("created_at_iso", "totp_enrolled_at_iso",
                "recovery_generated_at_iso", "password_changed_at_iso",
                "email_verified_at_iso"):
        _add_column(conn, "users", col, "TEXT")
    _add_column(conn, "users", "anti_phishing_phrase", "TEXT")
    _add_column(conn, "audit", "at_iso", "TEXT")
    # Roles (schema v4): first account is admin, later accounts are
    # plain users with zero admin permissions. Additive migration:
    # existing rows default to 'user', then if no admin exists the
    # earliest-created account (account #1) is promoted. Runs on
    # every db() open but only changes anything when needed.
    _add_column(conn, "users", "role", "TEXT DEFAULT 'user'")
    conn.execute("UPDATE users SET role='user' WHERE role IS NULL"
                 " OR role NOT IN ('admin','user')")
    admins = conn.execute("SELECT COUNT(*) FROM users"
                          " WHERE role='admin'").fetchone()[0]
    if not admins:
        first = conn.execute(
            "SELECT id, username FROM users"
            " ORDER BY created_at ASC, rowid ASC LIMIT 1").fetchone()
        if first:
            conn.execute("UPDATE users SET role='admin' WHERE id=?",
                         (first["id"],))
            at = int(time.time())
            detail = {"username": first["username"],
                      "why": "earliest account, no admin existed",
                      "at": iso_of(at)}
            prev_row = conn.execute(
                "SELECT hash FROM audit ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            prev = prev_row["hash"] if prev_row else "0" * 64
            h = sha256_hex(canonical(
                {"at": at, "event": "role.promoted_admin",
                 "detail": detail, "prev": prev}))
            conn.execute(
                "INSERT INTO audit(at,event,detail,prev_hash,hash,at_iso)"
                " VALUES(?,?,?,?,?,?)",
                (at, "role.promoted_admin",
                 json.dumps(detail, sort_keys=True), prev, h, iso_of(at)))
    for row in conn.execute("SELECT id FROM users WHERE"
                            " anti_phishing_phrase IS NULL").fetchall():
        conn.execute("UPDATE users SET anti_phishing_phrase=? WHERE id=?",
                     (make_anti_phishing_phrase(), row[0]))
    _add_column(conn, "audit", "at_iso", "TEXT")
    _add_column(conn, "recovery_codes", "generated_at_iso", "TEXT")
    _add_column(conn, "login_attempts", "at_iso", "TEXT")
    for row in conn.execute(
            "SELECT id, created_at FROM users WHERE created_at_iso"
            " IS NULL").fetchall():
        iso = iso_of(row["created_at"])
        conn.execute(
            "UPDATE users SET created_at_iso=?, totp_enrolled_at_iso=?,"
            " recovery_generated_at_iso=?, password_changed_at_iso=?"
            " WHERE id=?", (iso, iso, iso, iso, row["id"]))
    for row in conn.execute(
            "SELECT seq, at FROM audit WHERE at_iso IS NULL").fetchall():
        conn.execute("UPDATE audit SET at_iso=? WHERE seq=?",
                     (iso_of(row["at"]), row["seq"]))
    conn.execute("INSERT OR REPLACE INTO meta(key,value)"
                 " VALUES('schema_version',?)", (str(SCHEMA_VERSION),))
    conn.commit()


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fingerprint(obj) -> str:
    return "sha256:" + sha256_hex(canonical(obj))


def audit(conn, event, detail):
    row = conn.execute("SELECT hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
    prev = row["hash"] if row else "0" * 64
    at = int(time.time())
    h = sha256_hex(canonical({"at": at, "event": event, "detail": detail, "prev": prev}))
    conn.execute("INSERT INTO audit(at,event,detail,prev_hash,hash,at_iso)"
                 " VALUES(?,?,?,?,?,?)",
                 (at, event, json.dumps(detail, sort_keys=True), prev, h,
                  iso_of(at)))
    conn.commit()
    return h


PBKDF2_ITERATIONS = 600_000  # OWASP 2023+ guidance for PBKDF2-HMAC-SHA256
try:  # Optional: pip install argon2-cffi. Absent = PBKDF2, no breakage.
    from argon2 import PasswordHasher as _Argon2Hasher
    from argon2.exceptions import VerifyMismatchError as _Argon2Mismatch
    _ARGON2 = _Argon2Hasher()  # Argon2id defaults
except Exception:
    _ARGON2 = None


def hash_password(password: str, salt: bytes) -> str:
    """New hashes are self-describing. `salt` column still stores the
    PBKDF2 salt for legacy rows; Argon2 hashes embed their own."""
    if _ARGON2 is not None:
        return _ARGON2.hash(password)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt,
                                  PBKDF2_ITERATIONS).hex()
    return f"pbkdf2-sha256${PBKDF2_ITERATIONS}${digest}"


def verify_password(password: str, stored: str, salt_hex: str):
    """Returns (ok, needs_upgrade). Verifies legacy bare-hex 310k
    hashes from v0.2.x and older, current PBKDF2, and Argon2id."""
    if stored.startswith("$argon2"):
        if _ARGON2 is None:
            return False, False  # cannot verify without the package
        try:
            _ARGON2.verify(stored, password)
            return True, _ARGON2.check_needs_rehash(stored)
        except Exception:
            return False, False
    if stored.startswith("pbkdf2-sha256$"):
        _, iters, digest = stored.split("$", 2)
        candidate = hashlib.pbkdf2_hmac(
            "sha256", password.encode(), bytes.fromhex(salt_hex),
            int(iters)).hex()
        ok = hmac.compare_digest(candidate, digest)
        return ok, ok and (int(iters) < PBKDF2_ITERATIONS
                           or _ARGON2 is not None)
    # Legacy v0.2.x: bare hex, 310k iterations.
    candidate = hashlib.pbkdf2_hmac("sha256", password.encode(),
                                     bytes.fromhex(salt_hex), 310_000).hex()
    ok = hmac.compare_digest(candidate, stored)
    return ok, ok


def totp_code(secret_b32: str, at=None) -> str:
    at = int(time.time()) if at is None else at
    key = base64.b32decode(secret_b32)
    counter = struct.pack(">Q", at // 30)
    digest = hmac.new(key, counter, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{code % 1_000_000:06d}"


def verify_totp(secret_b32: str, code: str) -> bool:
    now = int(time.time())
    return any(hmac.compare_digest(totp_code(secret_b32, now + drift), code.strip())
               for drift in (-30, 0, 30))


def pairwise_subject(user_id: str, service: str) -> str:
    mac = hmac.new(SECRET, f"pairwise:{service}:{user_id}".encode(),
                   hashlib.sha256).hexdigest()
    return "sub_" + mac[:32]


# Assurance: strong independent factors carry real weight; signals only
# nudge. Required score scales with action risk.
FACTOR_WEIGHTS = {
    "password": 35,       # knowledge
    "totp": 35,           # possession (app)
    "recovery_code": 30,  # possession (paper)
    "passkey": 55,        # possession + crypto, when WebAuthn lands
    "known_device": 8,    # signal, not proof
    "recent_strong_auth": 7,
}
ACTION_REQUIREMENTS = {
    "read": 35, "post": 50, "spend_credits": 65,
    "change_recovery": 80, "admin": 90,
}


def assurance_score(factors):
    score = 0
    reasons = []
    for factor in factors:
        weight = FACTOR_WEIGHTS.get(factor, 0)
        score += weight
        reasons.append({"factor": factor, "weight": weight})
    return min(score, 100), reasons


def claims_packet(user, service, factors, scopes):
    score, reasons = assurance_score(factors)
    email_points, email_reasons, email_count, primary_at = \
        email_assurance(user.get("username", ""))
    score = min(100, score + email_points)
    reasons = reasons + email_reasons
    producer = {"name": "Omnius Maxivisor",
                "version": VERSION, "operator": "CereTech"}
    producer_fp = fingerprint(producer)
    producer = dict(producer, fingerprint=producer_fp)
    claims = {
        "sub": pairwise_subject(user["id"], service),
        "aud": service,
        "age_band": user["age_band"],
        "standing": user["standing"],
        "role": user.get("role") or "user",
        "assurance": score,
        "amr": factors,
        "scope": scopes,
        "iat": int(time.time()),
        "exp": int(time.time()) + 900,
        "schema_version": SCHEMA_VERSION,
        "account_created_at": user.get("created_at_iso"),
        "email_verified_at": primary_at or user.get("email_verified_at_iso"),
        "email_verified_count": email_count,
    }
    envelope = {
        "protocol": "omnius-packet", "protocol_version": "0.1",
        "packet_type": "maxivisor.claims", "type_version": "0.1",
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "producer": producer,
        "subject": {"kind": "identity-claims", "id": claims["sub"]},
        "payload": {"claims": claims, "assurance_reasons": reasons},
        "capabilities": {"provides": ["claims", "assurance"], "requires": [],
                         "profiles": ["claims"]},
        "provenance": [{"actor": "maxivisor", "action": "issue-claims",
                        "method": "maxivisor " + VERSION}],
        "license": {"rights": "private"},
        "confidence": [],
    }
    envelope["packet_id"] = fingerprint(envelope)
    # Real Ed25519 signature over the canonical envelope (packet_id
    # included, signature field excluded). Verifiers: fetch
    # /api/public-key, check kid, verify canonical(envelope minus
    # "signature"). Pre-v0.3.0 packets used alg
    # "mock-sha256-not-secure" — reject those; they prove nothing.
    sig = ed25519_sign(SIGNING_SEED, canonical(envelope))
    envelope["signature"] = {
        "alg": "ed25519",
        "kid": KEY_ID,
        "value": base64.b64encode(sig).decode(),
        "signed": "canonical-json envelope without signature field",
    }
    return envelope


def verify_claims_packet(packet) -> bool:
    """Verify a packet against THIS instance's public key."""
    try:
        sig_info = packet["signature"]
        if sig_info.get("alg") != "ed25519" or sig_info.get("kid") != KEY_ID:
            return False
        unsigned = {k: v for k, v in packet.items() if k != "signature"}
        if unsigned.get("packet_id") != fingerprint(
                {k: v for k, v in unsigned.items() if k != "packet_id"}):
            return False
        return ed25519_verify(PUBLIC_KEY, canonical(unsigned),
                              base64.b64decode(sig_info["value"]))
    except Exception:
        return False


PASSWORD_MIN_LENGTH = 10  # documented policy; length over complexity rules
RECOVERY_CODE_COUNT = 8
# 12 chars from a 62-symbol alphabet (~71 bits) per security design
# v2 — vs 8 numeric digits (10^8) elsewhere. Grouped XXXX-XXXX-XXXX
# for reading off paper; the hyphens are part of the code as shown.
_RECOVERY_ALPHABET = ("abcdefghijklmnopqrstuvwxyz"
                      "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")


def make_recovery_code() -> str:
    raw = "".join(secrets.choice(_RECOVERY_ALPHABET) for _ in range(12))
    return raw[:4] + "-" + raw[4:8] + "-" + raw[8:]


def create_user(username, password, age_band="unknown"):
    if len(username) < 3 or len(password) < PASSWORD_MIN_LENGTH:
        raise ValueError("username needs 3+ chars, password %d+ chars"
                         % PASSWORD_MIN_LENGTH)
    conn = db()
    user_id = "usr_" + secrets.token_hex(16)
    salt = secrets.token_bytes(16)
    totp_secret = base64.b32encode(secrets.token_bytes(20)).decode()
    now = int(time.time())
    now_iso = iso_of(now)
    phrase = make_anti_phishing_phrase()
    # First account on the instance is admin; every later account is
    # a plain user with zero admin permissions. BEGIN IMMEDIATE so
    # two simultaneous first registrations can't both become admin.
    conn.execute("BEGIN IMMEDIATE")
    try:
        existing = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        role = "admin" if existing == 0 else "user"
        conn.execute(
            "INSERT INTO users(id,username,password_hash,salt,totp_secret,"
            "age_band,created_at,created_at_iso,totp_enrolled_at_iso,"
            "recovery_generated_at_iso,password_changed_at_iso,"
            "anti_phishing_phrase,role)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (user_id, username, hash_password(password, salt), salt.hex(),
             totp_secret, age_band, now, now_iso, now_iso, now_iso,
             now_iso, phrase, role))
    except sqlite3.IntegrityError:
        conn.rollback()
        conn.close()
        raise ValueError("username already exists")
    recovery = []
    for _ in range(RECOVERY_CODE_COUNT):
        code = make_recovery_code()
        recovery.append(code)
        conn.execute("INSERT INTO recovery_codes(user_id,code_hash,"
                     "generated_at_iso) VALUES(?,?,?)",
                     (user_id, sha256_hex(code.encode()), now_iso))
    conn.commit()
    audit(conn, "user.created", {"username": username, "role": role,
          "created_at": now_iso, "totp_enrolled_at": now_iso,
          "recovery_generated_at": now_iso})
    conn.close()
    return {"user_id": user_id, "username": username, "role": role,
            "totp_secret": totp_secret,
            "recovery_codes": recovery, "created_at": now_iso,
            "anti_phishing_phrase": phrase,
            "schema_version": SCHEMA_VERSION}


def _step_up_user(conn, username, password, totp, event_prefix):
    """Verify password, plus TOTP if enrolled. Returns user row.
    Raises ValueError (audit-logged) on failure. Shared by password
    change and recovery-code regeneration."""
    user = conn.execute("SELECT * FROM users WHERE username=?",
                        (username,)).fetchone()
    if not user:
        raise ValueError("no such account")
    ok, _ = verify_password(password or "", user["password_hash"],
                            user["salt"])
    if not ok:
        audit(conn, event_prefix + "_denied",
              {"username": username, "why": "bad-password"})
        raise ValueError("Current password is wrong. Nothing changed.")
    if user["totp_secret"] and not (totp and verify_totp(
            user["totp_secret"], totp)):
        audit(conn, event_prefix + "_denied",
              {"username": username, "why": "bad-totp"})
        raise ValueError("TOTP step-up failed: enter a current "
                         "authenticator code. Nothing changed.")
    return user


def change_password(username, current_password, new_password,
                    totp=None, current_token=None):
    """Current password required, TOTP step-up if enrolled. Policy:
    PASSWORD_MIN_LENGTH+ chars, must differ from current. Updates
    password_changed_at_iso, invalidates all OTHER sessions (the
    session making the change stays alive), audit-logged."""
    if len(new_password or "") < PASSWORD_MIN_LENGTH:
        raise ValueError("New password needs %d+ chars. "
                         "Nothing changed." % PASSWORD_MIN_LENGTH)
    if new_password == current_password:
        raise ValueError("New password must differ from the current "
                         "one. Nothing changed.")
    conn = db()
    user = _step_up_user(conn, username, current_password, totp,
                         "password.change")
    salt = secrets.token_bytes(16)
    now_iso = iso_now()
    conn.execute("UPDATE users SET password_hash=?, salt=?,"
                 " password_changed_at_iso=? WHERE id=?",
                 (hash_password(new_password, salt), salt.hex(),
                  now_iso, user["id"]))
    keep = sha256_hex(current_token.encode()) if current_token else ""
    cur = conn.execute(
        "DELETE FROM sessions WHERE user_id=? AND token_hash<>?",
        (user["id"], keep))
    invalidated = cur.rowcount
    conn.commit()
    audit(conn, "password.changed",
          {"username": username, "password_changed_at": now_iso,
           "other_sessions_invalidated": invalidated})
    conn.close()
    return {"ok": True, "password_changed_at": now_iso,
            "other_sessions_invalidated": invalidated,
            "note": "Password changed. Other sessions were signed "
                    "out; this session stays logged in."}


def regenerate_recovery_codes(username, password, totp=None):
    """Step-up auth, then a fresh set of 12-character codes replaces
    ALL old codes (used and unused). Shown once in this response;
    only hashes are stored. recovery_generated_at_iso updated."""
    conn = db()
    user = _step_up_user(conn, username, password, totp,
                         "recovery.regenerate")
    now_iso = iso_now()
    conn.execute("DELETE FROM recovery_codes WHERE user_id=?",
                 (user["id"],))
    codes = []
    for _ in range(RECOVERY_CODE_COUNT):
        code = make_recovery_code()
        codes.append(code)
        conn.execute("INSERT INTO recovery_codes(user_id,code_hash,"
                     "generated_at_iso) VALUES(?,?,?)",
                     (user["id"], sha256_hex(code.encode()), now_iso))
    conn.execute("UPDATE users SET recovery_generated_at_iso=?"
                 " WHERE id=?", (now_iso, user["id"]))
    conn.commit()
    audit(conn, "recovery.regenerated",
          {"username": username, "recovery_generated_at": now_iso,
           "count": len(codes)})
    conn.close()
    return {"ok": True, "recovery_codes": codes,
            "recovery_generated_at": now_iso,
            "note": "Save these now — shown once. All previous "
                    "recovery codes are invalid."}


class RateLimited(Exception):
    def __init__(self, retry_after):
        self.retry_after = retry_after
        super().__init__(f"too many failed logins; retry in {retry_after}s")


# 5 failures / 10 min per account or per IP -> lock until window slides.
RATE_LIMIT_FAILURES = 5
RATE_LIMIT_WINDOW = 600


def _check_rate_limit(conn, username, ip):
    since = int(time.time()) - RATE_LIMIT_WINDOW
    for column, value in (("username", username), ("ip", ip or "")):
        if not value:
            continue
        rows = conn.execute(
            f"SELECT at FROM login_attempts WHERE {column}=? AND ok=0"
            " AND at>? ORDER BY at", (value, since)).fetchall()
        # Failures after the last success count; a success resets.
        last_ok = conn.execute(
            f"SELECT MAX(at) AS at FROM login_attempts WHERE {column}=?"
            " AND ok=1", (value,)).fetchone()["at"] or 0
        recent = [r["at"] for r in rows if r["at"] > last_ok]
        if len(recent) >= RATE_LIMIT_FAILURES:
            retry = recent[0] + RATE_LIMIT_WINDOW - int(time.time())
            raise RateLimited(max(retry, 1))


def _record_attempt(conn, username, ip, ok):
    now = int(time.time())
    conn.execute("INSERT INTO login_attempts(at,username,ip,ok,at_iso)"
                 " VALUES(?,?,?,?,?)",
                 (now, username, ip or "", 1 if ok else 0, iso_of(now)))
    conn.commit()


def authenticate(username, password, totp=None, recovery_code=None, ip=None):
    conn = db()
    try:
        _check_rate_limit(conn, username, ip)
    except RateLimited:
        audit(conn, "login.rate_limited", {"username": username, "ip": ip})
        conn.close()
        raise
    user = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    if not user:
        _record_attempt(conn, username, ip, False)
        audit(conn, "login.failed", {"username": username, "why": "no-user"})
        conn.close()
        return None
    ok, needs_upgrade = verify_password(password, user["password_hash"],
                                        user["salt"])
    if not ok:
        _record_attempt(conn, username, ip, False)
        audit(conn, "login.failed", {"username": username, "why": "bad-password"})
        conn.close()
        return None
    if needs_upgrade:
        salt = secrets.token_bytes(16)
        conn.execute("UPDATE users SET password_hash=?, salt=? WHERE id=?",
                     (hash_password(password, salt), salt.hex(), user["id"]))
        conn.commit()
        audit(conn, "password.upgraded", {"username": username})
    _record_attempt(conn, username, ip, True)
    factors = ["password"]
    if totp and user["totp_secret"] and verify_totp(user["totp_secret"], totp):
        factors.append("totp")
    elif recovery_code:
        code_hash = sha256_hex(recovery_code.strip().encode())
        row = conn.execute(
            "SELECT rowid FROM recovery_codes WHERE user_id=? AND code_hash=? AND used=0",
            (user["id"], code_hash)).fetchone()
        if row:
            conn.execute("UPDATE recovery_codes SET used=1 WHERE rowid=?", (row["rowid"],))
            factors.append("recovery_code")
    score, _ = assurance_score(factors)
    token = secrets.token_urlsafe(32)
    conn.execute(
        "INSERT INTO sessions(token_hash,user_id,assurance,factors,created_at,expires_at)"
        " VALUES(?,?,?,?,?,?)",
        (sha256_hex(token.encode()), user["id"], score, json.dumps(factors),
         int(time.time()), int(time.time()) + 3600))
    conn.commit()
    role = user["role"] if user["role"] in ("admin", "user") else "user"
    audit(conn, "login.success", {"username": username, "role": role,
                                  "factors": factors,
                                  "assurance": score, "at": iso_now()})
    conn.close()
    return {"token": token, "assurance": score, "factors": factors,
            "user_id": user["id"], "username": username, "role": role}


def session_user(token):
    if not token:
        return None, None
    conn = db()
    row = conn.execute(
        "SELECT s.*, u.username, u.age_band, u.standing, u.role,"
        " u.created_at_iso, u.email_verified_at_iso FROM sessions s"
        " JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>?",
        (sha256_hex(token.encode()), int(time.time()))).fetchone()
    conn.close()
    if not row:
        return None, None
    user = {"id": row["user_id"], "username": row["username"],
            "age_band": row["age_band"], "standing": row["standing"],
            "role": row["role"] if row["role"] in ("admin", "user")
                    else "user",
            "created_at_iso": row["created_at_iso"],
            "email_verified_at_iso": row["email_verified_at_iso"]}
    session = {"assurance": row["assurance"], "factors": json.loads(row["factors"])}
    return user, session


# --- Login flow for other tools (one-time code exchange) ------------
def valid_return_to(url: str) -> bool:
    """Allowlist only: localhost (any port, http/https) and
    *.omni.us.org / omni.us.org (https, or http for local dev).
    Everything else is rejected — no open redirect."""
    try:
        p = urlparse(url or "")
    except Exception:
        return False
    if p.scheme not in ("http", "https") or not p.hostname:
        return False
    host = p.hostname.lower()
    if host in ("localhost", "127.0.0.1", "::1"):
        return True
    return host == "omni.us.org" or host.endswith(".omni.us.org")


def issue_login_code(user_id, app, factors):
    code = secrets.token_urlsafe(32)
    conn = db()
    conn.execute(
        "INSERT INTO login_codes(code_hash,user_id,app,factors,"
        "created_at,expires_at) VALUES(?,?,?,?,?,?)",
        (sha256_hex(code.encode()), user_id, app, json.dumps(factors),
         int(time.time()), int(time.time()) + 300))  # 5 minutes
    conn.commit()
    audit(conn, "login.code_issued", {"app": app})
    conn.close()
    return code


def exchange_login_code(code, app):
    """Single-use: the code is burned on first exchange attempt that
    finds it, success or failure of later checks. Returns signed
    claims packet or None."""
    conn = db()
    code_hash = sha256_hex((code or "").encode())
    row = conn.execute("SELECT * FROM login_codes WHERE code_hash=?",
                       (code_hash,)).fetchone()
    if not row or row["used"]:
        conn.close()
        return None
    conn.execute("UPDATE login_codes SET used=1 WHERE code_hash=?",
                 (code_hash,))
    conn.commit()
    if row["expires_at"] < int(time.time()) or row["app"] != app:
        audit(conn, "login.code_rejected",
              {"app": app, "why": "expired-or-app-mismatch"})
        conn.close()
        return None
    user_row = conn.execute("SELECT * FROM users WHERE id=?",
                            (row["user_id"],)).fetchone()
    audit(conn, "login.code_exchanged", {"app": app})
    conn.close()
    if not user_row:
        return None
    user = {"id": user_row["id"], "username": user_row["username"],
            "age_band": user_row["age_band"],
            "standing": user_row["standing"],
            "role": user_row["role"]
                    if user_row["role"] in ("admin", "user") else "user",
            "created_at_iso": user_row["created_at_iso"],
            "email_verified_at_iso": user_row["email_verified_at_iso"]}
    return claims_packet(user, app, json.loads(row["factors"]),
                         ["openid", "profile"])


def status_report():
    """Read-only Collab-facing status. No users, no secrets, no writes:
    version, uptime, audit-chain integrity, backup freshness only."""
    conn = db()
    rows = conn.execute(
        "SELECT at,event,detail,prev_hash,hash FROM audit ORDER BY seq"
    ).fetchall()
    prev, chain_ok = "0" * 64, True
    for r in rows:
        expect = sha256_hex(canonical({
            "at": r["at"], "event": r["event"],
            "detail": json.loads(r["detail"]), "prev": prev}))
        if r["prev_hash"] != prev or r["hash"] != expect:
            chain_ok = False
            break
        prev = r["hash"]
    backups = sorted((DATA / "backups").glob("pre-update-*.zip")) \
        if (DATA / "backups").is_dir() else []
    newest = backups[-1] if backups else None
    return {
        "ok": True, "service": "maxivisor-local", "version": VERSION,
        "stores_content": False, "mock_signatures": False,
        "signing_alg": "ed25519", "signing_kid": KEY_ID,
        "schema_version": SCHEMA_VERSION,
        "registration_open": ALLOW_REGISTER,
        "server_time_utc": iso_now(),
        "uptime_seconds": round(time.time() - STARTED_AT, 1),
        "audit_events": len(rows), "audit_chain_valid": chain_ok,
        "audit_head": prev[:16],
        "last_app_backup": newest.name if newest else None,
        "last_app_backup_age_seconds": (
            round(time.time() - newest.stat().st_mtime, 1)
            if newest else None),
        "read_only": True,
    }


def version_tuple(v):
    try:
        return tuple(int(x) for x in str(v).split("."))
    except ValueError:
        return (0,)


def downloads_dirs():
    dirs = []
    env = os.environ.get("MAXIVISOR_DOWNLOADS")
    if env:
        dirs.append(env)
    dirs.append(os.path.join(os.path.expanduser("~"), "Downloads"))
    up = os.environ.get("USERPROFILE")
    if up:
        dirs.append(os.path.join(up, "Downloads"))
    seen, out = set(), []
    for d in dirs:
        if d and d not in seen and os.path.isdir(d):
            seen.add(d)
            out.append(d)
    return out


def scan_downloads_for_update():
    """Newest omnius-maxivisor-local-vX.Y.Z.zip in Downloads newer than us."""
    best = None
    for d in downloads_dirs():
        try:
            names = os.listdir(d)
        except OSError:
            continue
        for name in names:
            m = UPDATE_RE.match(name)
            if not m:
                continue
            ver = tuple(int(x) for x in m.groups())
            if ver <= version_tuple(VERSION):
                continue
            path = os.path.join(d, name)
            cand = {"version": ".".join(str(x) for x in ver),
                    "filename": name, "path": path,
                    "size": os.path.getsize(path)}
            if best is None or ver > version_tuple(best["version"]):
                best = cand
    return {"current": VERSION, "update": best,
            "searched": downloads_dirs()}


def apply_update(path, root=None, data=None):
    """Install a Maxivisor zip over ROOT, preserving data/ (users,
    secret, audit). Backs up current app files first."""
    if not os.path.isfile(path):
        raise ValueError("Update zip not found: " + path)
    with open(path, "rb") as fh:
        return install_zip_bytes(fh.read(), root=root, data=data)


def install_zip_bytes(blob, root=None, data=None):
    """Install Maxivisor zip bytes over root (default ROOT),
    preserving data/. Backs up current app files first; on a failed
    post-install self-check, restores the backup (rollback) and
    raises. Returns {version, installed, backup}."""
    import io as _io
    root = Path(root) if root else ROOT
    data = Path(data) if data else DATA
    with zipfile.ZipFile(_io.BytesIO(blob)) as z:
        names = [n for n in z.namelist() if not n.endswith("/")]
        zip_root = None
        for n in names:
            parts = n.split("/")
            if parts[-1] == "maxivisor.py" and len(parts) <= 2:
                zip_root = "/".join(parts[:-1])
                break
        if zip_root is None:
            raise ValueError("That zip does not contain maxivisor.py — "
                             "not a Maxivisor update.")
        prefix = (zip_root + "/") if zip_root else ""
        src = z.read(prefix + "maxivisor.py").decode("utf-8", "replace")
        m = re.search(r'VERSION\s*=\s*"([\d.]+)"', src)
        new_ver = m.group(1) if m else "?"
        if version_tuple(new_ver) <= version_tuple(VERSION):
            raise ValueError(f"Zip is v{new_ver}, not newer than "
                             f"running v{VERSION}. Nothing changed.")
        stamp = time.strftime("%Y%m%d-%H%M%S")
        backup = data / "backups" / f"pre-update-v{VERSION}-{stamp}.zip"
        backup.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(backup, "w", zipfile.ZIP_DEFLATED) as bz:
            for base, dirs, files in os.walk(root):
                dirs[:] = [d for d in dirs
                           if d not in ("data", "__pycache__")]
                for f in files:
                    full = os.path.join(base, f)
                    bz.write(full, os.path.relpath(full, root))
        installed = []
        for n in names:
            if not n.startswith(prefix):
                continue
            rel = n[len(prefix):]
            if not rel or rel.startswith("data/") or ".." in rel.split("/"):
                continue
            dest = root.joinpath(*rel.split("/"))
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(z.read(n))
            installed.append(rel)
    # Post-install self-check: new code must at least compile and
    # report the expected version. On failure, roll back app files
    # from the backup (data/ was never touched) and refuse.
    try:
        new_src = (root / "maxivisor.py").read_text(
            encoding="utf-8", errors="replace")
        compile(new_src, "maxivisor.py", "exec")
        m = re.search(r'VERSION\s*=\s*"([\d.]+)"', new_src)
        if not m or m.group(1) != new_ver:
            raise ValueError("installed VERSION does not match zip")
    except Exception as exc:
        with zipfile.ZipFile(backup) as bz:
            for n in bz.namelist():
                if n.endswith("/") or ".." in n.split("/"):
                    continue
                dest = root.joinpath(*n.split("/"))
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(bz.read(n))
        raise ValueError(
            "Update failed its post-install self-check (%s); rolled "
            "back to v%s from %s. Nothing else changed."
            % (exc, VERSION, backup.name))
    return {"version": new_ver, "installed": installed,
            "backup": str(backup)}


def restart_self_soon():
    def _restart():
        time.sleep(0.6)
        os.execv(sys.executable,
                 [sys.executable, str(ROOT / "maxivisor.py")])
    threading.Thread(target=_restart, daemon=True).start()


# --- Signed remote updater (GitHub releases, admin-only) ------------
# Trust comes from the pinned release key above, NOT from GitHub:
# the zip + .sig.json are downloaded over HTTPS from allowlisted
# GitHub hosts, then sha256 + Ed25519 signature are verified BEFORE
# anything on disk is touched. Install additionally requires admin
# step-up (password + TOTP) and a 6-digit code emailed to the
# admin's primary verified email. No auto-install, ever.

def _audit_event(event, detail):
    conn = db()
    try:
        audit(conn, event, detail)
    finally:
        conn.close()


def release_message(version, filename, sha256_hex_str):
    """Canonical bytes covered by the release signature. Must match
    tools/sign_release.py."""
    return ("omnius-maxivisor-release/1\n%s\n%s\n%s"
            % (version, filename, sha256_hex_str)).encode()


def verify_release_signature(sig_doc, zip_blob, expected_version=None):
    """Raise ValueError unless sig_doc is a valid pinned-key
    signature over exactly these zip bytes. Returns sig_doc."""
    if not isinstance(sig_doc, dict):
        raise ValueError("Release signature missing or malformed — "
                         "refusing unsigned update.")
    for field in ("alg", "kid", "version", "filename", "sha256",
                  "signature_b64"):
        if not sig_doc.get(field):
            raise ValueError("Release signature missing %s — refusing "
                             "unsigned update." % field)
    if sig_doc["alg"] != "ed25519":
        raise ValueError("Release signature alg %r not accepted."
                         % sig_doc["alg"])
    if sig_doc["kid"] != RELEASE_KID:
        raise ValueError("Release signed by unknown key %s (pinned: "
                         "%s) — refusing." % (sig_doc["kid"],
                                              RELEASE_KID))
    if expected_version and sig_doc["version"] != expected_version:
        raise ValueError("Signature is for v%s, expected v%s — "
                         "refusing." % (sig_doc["version"],
                                        expected_version))
    digest = sha256_hex(zip_blob)
    if not hmac.compare_digest(digest, str(sig_doc["sha256"]).lower()):
        raise ValueError("Zip sha256 does not match its signature — "
                         "refusing tampered update.")
    try:
        sig = base64.b64decode(sig_doc["signature_b64"], validate=True)
    except Exception:
        raise ValueError("Release signature is not valid base64 — "
                         "refusing.")
    pub = bytes.fromhex(RELEASE_PUBLIC_KEY_HEX)
    msg = release_message(sig_doc["version"], sig_doc["filename"],
                          digest)
    if not ed25519_verify(pub, msg, sig):
        raise ValueError("Release signature does not verify against "
                         "the pinned key — refusing.")
    return sig_doc


class _AllowlistRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urlparse(newurl)
        if parsed.scheme != "https" or \
                parsed.hostname not in UPDATE_HOSTS:
            raise ValueError("Update download redirect to %s refused "
                             "(not an allowlisted GitHub host)."
                             % (parsed.hostname or newurl))
        return super().redirect_request(req, fp, code, msg, headers,
                                        newurl)


def _https_fetch(url, max_bytes, accept=None):
    """GET an allowlisted GitHub HTTPS URL with a size cap."""
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in UPDATE_HOSTS:
        raise ValueError("Update URL host %r not allowlisted."
                         % (parsed.hostname,))
    req = urllib.request.Request(url, headers={
        "User-Agent": "Omnius-Maxivisor/" + VERSION,
        **({"Accept": accept} if accept else {})})
    opener = urllib.request.build_opener(_AllowlistRedirect())
    with opener.open(req, timeout=30) as resp:
        blob = resp.read(max_bytes + 1)
    if len(blob) > max_bytes:
        raise ValueError("Update download exceeds %d bytes — refusing."
                         % max_bytes)
    return blob


def _parse_release(doc):
    """GitHub latest-release JSON -> update info dict or None."""
    if not isinstance(doc, dict):
        return None
    tag = str(doc.get("tag_name") or "").lstrip("vV")
    assets = doc.get("assets") or []
    zip_asset = sig_asset = None
    for a in assets:
        name = str(a.get("name") or "")
        m = REMOTE_ASSET_RE.match(name)
        if m:
            zip_asset = a
            zip_ver = m.group(1)
    if not zip_asset:
        return None
    for a in assets:
        if str(a.get("name") or "") == \
                str(zip_asset.get("name")) + ".sig.json":
            sig_asset = a
    version = zip_ver or tag
    return {
        "version": version,
        "tag": doc.get("tag_name"),
        "name": doc.get("name"),
        "notes_url": doc.get("html_url"),
        "published_at": doc.get("published_at"),
        "zip_name": zip_asset.get("name"),
        "zip_url": zip_asset.get("browser_download_url"),
        "zip_size": zip_asset.get("size"),
        "sig_name": sig_asset.get("name") if sig_asset else None,
        "sig_url": (sig_asset.get("browser_download_url")
                    if sig_asset else None),
        "signed": bool(sig_asset),
        "newer": version_tuple(version) > version_tuple(VERSION),
    }


_update_check_cache = {"at": 0.0, "result": None}
_update_check_lock = threading.Lock()


def check_remote_update(fetch=None, force=False):
    """Latest GitHub release vs running version. Rate-limited:
    at most one network check per UPDATE_CHECK_MIN_INTERVAL unless
    force. `fetch(url, max_bytes, accept)` injectable for tests."""
    fetch = fetch or _https_fetch
    now = time.time()
    with _update_check_lock:
        cached = _update_check_cache["result"]
        if cached is not None and not force and \
                now - _update_check_cache["at"] < \
                UPDATE_CHECK_MIN_INTERVAL:
            return dict(cached, cached=True)
    if not re.fullmatch(r"[\w.-]+/[\w.-]+", UPDATE_REPO or ""):
        raise ValueError("MAXIVISOR_UPDATE_REPO %r is not owner/repo."
                         % UPDATE_REPO)
    url = ("https://api.github.com/repos/%s/releases/latest"
           % UPDATE_REPO)
    try:
        doc = json.loads(fetch(url, 1024 * 1024,
                               "application/vnd.github+json"))
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError("GitHub update check failed: %s" % exc)
    info = _parse_release(doc)
    result = {"current": VERSION, "repo": UPDATE_REPO,
              "update": info if (info and info["newer"]) else None,
              "latest_seen": info["version"] if info else None,
              "release_kid": RELEASE_KID, "cached": False}
    with _update_check_lock:
        _update_check_cache.update(at=now, result=result)
    _audit_event("update.remote_checked",
                 {"repo": UPDATE_REPO, "current": VERSION,
                  "latest_seen": result["latest_seen"],
                  "update_available": bool(result["update"])})
    return result


def _primary_verified_email(conn, username):
    email_tables(conn)
    row = conn.execute(
        "SELECT email FROM verified_emails WHERE username=? "
        "ORDER BY is_primary DESC, verified_at ASC LIMIT 1",
        (username,)).fetchone()
    return row[0] if row else None


def _update_code_hash(username, code):
    return hmac.new(SECRET,
                    ("remote-update:%s:%s" % (username, code)).encode(),
                    hashlib.sha256).hexdigest()


def _update_codes_table(conn):
    conn.execute("""CREATE TABLE IF NOT EXISTS update_codes(
        username TEXT NOT NULL, purpose TEXT NOT NULL,
        code_hash TEXT NOT NULL, expires INTEGER NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0,
        used INTEGER NOT NULL DEFAULT 0,
        created_at_iso TEXT)""")
    conn.commit()


def start_remote_update(username, password, totp=None):
    """Admin step-up, then email a 6-digit install code to the
    admin's primary verified email. Blocks (clearly) when no
    verified email exists; Downloads/manual install remains."""
    conn = db()
    try:
        user = _step_up_user(conn, username, password, totp,
                             "update.remote")
        if user["role"] != "admin":
            audit(conn, "update.remote_denied",
                  {"username": username, "why": "not-admin"})
            raise ValueError("Remote update install is admin-only.")
        email = _primary_verified_email(conn, username)
        if not email:
            audit(conn, "update.remote_denied",
                  {"username": username,
                   "why": "no-verified-email"})
            raise ValueError(
                "No verified email on the admin account — remote "
                "install is blocked until you verify an email "
                "(Verified emails section above). The code is emailed "
                "there so a stolen session alone cannot install "
                "code. Downloads/manual install still works.")
        _update_codes_table(conn)
        conn.execute("UPDATE update_codes SET used=1 WHERE username=?"
                     " AND purpose='remote-update' AND used=0",
                     (username,))
        code = "%06d" % secrets.randbelow(1000000)
        expires = int(time.time()) + UPDATE_CODE_TTL
        conn.execute(
            "INSERT INTO update_codes(username,purpose,code_hash,"
            "expires,attempts,used,created_at_iso) VALUES(?,?,?,?,0,0,?)",
            (username, "remote-update",
             _update_code_hash(username, code), expires, iso_now()))
        conn.commit()
        phrase_row = conn.execute(
            "SELECT anti_phishing_phrase FROM users WHERE username=?",
            (username,)).fetchone()
        phrase = phrase_row[0] if phrase_row else ""
    finally:
        conn.close()
    send_email(
        email, "Omnius Maxivisor update install code",
        "Hi %s,\n\nYour anti-phishing phrase: %s\n\n"
        "A remote update install was requested for Maxivisor "
        "(running v%s). Your install code is:\n\n    %s\n\n"
        "It expires in 10 minutes and works once. If you did not "
        "request this, do not enter the code anywhere — someone "
        "with your password may be trying to install code.\n"
        "Please do not reply — mailbox not monitored."
        % (username, phrase, VERSION, code))
    _audit_event("update.remote_code_sent",
                 {"username": username,
                  "expires_at": iso_of(expires)})
    masked = email[0] + "***@" + email.rsplit("@", 1)[-1]
    return {"ok": True, "code_sent_to": masked,
            "expires_at": iso_of(expires),
            "note": "Enter the 6-digit code from that email to "
                    "install. Expires in 10 minutes, single-use."}


def _consume_update_code(username, code):
    conn = db()
    try:
        _update_codes_table(conn)
        row = conn.execute(
            "SELECT rowid,code_hash,expires,attempts FROM update_codes"
            " WHERE username=? AND purpose='remote-update' AND used=0"
            " ORDER BY rowid DESC LIMIT 1", (username,)).fetchone()
        if not row:
            audit(conn, "update.remote_denied",
                  {"username": username, "why": "no-pending-code"})
            raise ValueError("No pending install code — click "
                             "Install first so a code is emailed.")
        rowid, code_hash, expires, attempts = row
        if int(time.time()) > expires:
            conn.execute("UPDATE update_codes SET used=1 WHERE "
                         "rowid=?", (rowid,))
            conn.commit()
            audit(conn, "update.remote_denied",
                  {"username": username, "why": "code-expired"})
            raise ValueError("Install code expired — request a new "
                             "one.")
        if attempts >= UPDATE_CODE_MAX_ATTEMPTS:
            conn.execute("UPDATE update_codes SET used=1 WHERE "
                         "rowid=?", (rowid,))
            conn.commit()
            audit(conn, "update.remote_denied",
                  {"username": username, "why": "code-attempts"})
            raise ValueError("Too many wrong codes — request a new "
                             "one.")
        if not hmac.compare_digest(
                _update_code_hash(username, str(code or "").strip()),
                code_hash):
            conn.execute("UPDATE update_codes SET attempts=attempts+1"
                         " WHERE rowid=?", (rowid,))
            conn.commit()
            audit(conn, "update.remote_denied",
                  {"username": username, "why": "code-wrong",
                   "attempts": attempts + 1})
            raise ValueError("Wrong install code.")
        conn.execute("UPDATE update_codes SET used=1 WHERE rowid=?",
                     (rowid,))
        conn.commit()
        audit(conn, "update.remote_code_verified",
              {"username": username})
    finally:
        conn.close()


def install_remote_update(username, code, fetch=None, root=None,
                          data=None):
    """Consume the emailed code, then download + verify + install
    the latest signed release. Verification happens BEFORE any file
    is touched; unsigned/tampered updates are refused + audited."""
    fetch = fetch or _https_fetch
    _consume_update_code(username, code)
    info = check_remote_update(fetch=fetch, force=True)["update"]
    if not info:
        raise ValueError("No newer signed release available "
                         "(running v%s)." % VERSION)
    if not info["signed"] or not info["sig_url"]:
        _audit_event("update.remote_rejected",
                     {"username": username,
                      "version": info["version"],
                      "why": "unsigned-release"})
        raise ValueError(
            "Release v%s has no .sig.json signature asset — "
            "refusing unsigned update. Nothing changed."
            % info["version"])
    zip_blob = fetch(info["zip_url"], 50 * 1024 * 1024)
    sig_blob = fetch(info["sig_url"], 64 * 1024)
    try:
        sig_doc = json.loads(sig_blob)
    except Exception:
        sig_doc = None
    try:
        verify_release_signature(sig_doc, zip_blob,
                                 expected_version=info["version"])
        if sig_doc["filename"] != info["zip_name"]:
            raise ValueError("Signature filename %r does not match "
                             "release asset %r — refusing."
                             % (sig_doc["filename"], info["zip_name"]))
    except ValueError as exc:
        _audit_event("update.remote_rejected",
                     {"username": username,
                      "version": info["version"], "why": str(exc)})
        raise
    result = install_zip_bytes(zip_blob, root=root, data=data)
    _audit_event("update.remote_installed",
                 {"username": username, "from": VERSION,
                  "to": result["version"],
                  "backup": Path(result["backup"]).name,
                  "kid": RELEASE_KID})
    return {"ok": True, **result, "restarting": True,
            "note": "Signed update verified against the pinned "
                    "release key and installed. Maxivisor restarts "
                    "itself; refresh in a few seconds and confirm "
                    "the version badge. Rollback: restore app files "
                    "from the backup zip in data/backups/ (data/ "
                    "was never touched) and restart."}


PAGE = """<!doctype html><title>Maxivisor local prototype</title>
<style>body{font-family:system-ui;max-width:720px;margin:40px auto;padding:0 16px;line-height:1.5}
input,select,button{display:block;margin:8px 0;padding:10px;width:100%}pre{background:#111;color:#eee;padding:12px;overflow:auto}
.warn{border:2px solid #c60;padding:12px}</style>
<h1>✦ Omnius Maxivisor <span style="background:#c60;color:#fff;border-radius:8px;padding:2px 10px;font-size:16px">v__VERSION__</span></h1>
<p><a href="/status">/status</a> · <a href="/health">/health</a> ·
<a href="/api/public-key">/api/public-key</a> — read-only, safe to share</p>
<p class=warn><b>Pre-1.0 identity core.</b> Real Ed25519-signed claims,
rate-limited logins, no passkeys yet, no independent review. Run it
behind HTTPS (Caddy) only; never expose the bare port. Account tools
appear only after login; admin tools are admin-only.</p>
__SESSION_BANNER__
<!--AUTH-->
<!--CREATE-->
<h2>Create account</h2>
<p>The first account created on this instance becomes the admin.
Every later account is a plain user with zero admin permissions.
Close registration after creating account #1.</p>
<input id=ru placeholder=username><input id=rp type=password placeholder="password (10+ chars)">
<select id=age><option value=unknown>age band: unknown</option><option value=13-plus>13+</option>
<option value=18-plus>18+</option><option value=21-plus>21+</option></select>
<button onclick=register()>Create account</button>
<!--/CREATE-->
<h2>Log in</h2>
<input id=lu placeholder=username><input id=lp type=password placeholder=password>
<input id=lt placeholder="TOTP code (optional)"><button onclick=login()>Log in</button>
<!--/AUTH-->
<!--ACCOUNT-->
<h2>Claims packet</h2>
<input id=svc value=beatstorm placeholder=service>
<button onclick=claims()>Get claims for service</button>
<h2>Verified emails (up to 3)</h2>
<p>Log in first. Extra verified emails from <b>different providers</b>
raise assurance (+5 per distinct domain, cap +15). Admins: keep 2+.
Removing one needs password + TOTP, and your last verified email
cannot be removed.</p>
<button onclick="listEmails()">List my emails</button>
<button onclick="accountSecurity()">Show my anti-phishing phrase</button>
<label>Add email <input id=newEmail placeholder="you@another-provider.com"></label>
<button onclick="addEmail()">Send verification link</button>
<label>Email to remove / make primary <input id=targetEmail></label>
<label>Password (removal step-up) <input id=stepPass type=password></label>
<label>TOTP code (removal step-up) <input id=stepTotp></label>
<button onclick="removeEmail()">Remove email</button>
<button onclick="primaryEmail()">Make primary</button>
<h2>Change password</h2>
<p>Log in first. Needs your current password and a TOTP code.
New password: 10+ characters, different from the current one.
Changing it signs out your other sessions.</p>
<label>Current password <input id=cpCur type=password></label>
<label>New password <input id=cpNew type=password></label>
<label>TOTP code <input id=cpTotp></label>
<button onclick="changePassword()">Change password</button>
<h2>Recovery codes</h2>
<p>Log in first. Regenerating makes a fresh set of 12-character
codes, shown once, and invalidates every old code. Needs your
password and a TOTP code.</p>
<label>Password <input id=rcPass type=password></label>
<label>TOTP code <input id=rcTotp></label>
<button onclick="regenRecovery()">Regenerate recovery codes</button>
<!--ADMIN-->
<h2>Admin tools</h2>
<p>Admin-only. Plain user accounts cannot see or use these; the server refuses them too, not just this page.</p>
<h2>All accounts</h2>
<p>Every account on this instance, earliest first — so you can see
exactly who account #1 is. Counts and timestamps only: no password
hashes, recovery codes, TOTP secrets, or email addresses.</p>
<button onclick="listAccounts()">List all accounts</button>
<div id=accountsOut></div>
<h2>Maxivisor updates</h2>
<p><b>Signed remote update</b> (admin-only): checks GitHub releases,
but installs only a zip whose signature verifies against the release
key pinned in this build — a compromised GitHub repo alone cannot
push code here. Installing also needs your password + TOTP and a
6-digit code emailed to your primary verified email. Nothing
installs without your click. Users/data are preserved and current
app files are backed up first.</p>
<button onclick="checkRemoteUpdate()">Check GitHub for signed update</button>
<div id=remoteUpdOut></div>
<label>Password (install step-up) <input id=updPass type=password></label>
<label>TOTP code (install step-up) <input id=updTotp></label>
<button id=remoteInstallBtn style="display:none" onclick="startRemoteInstall()">Install signed update (emails me a code)</button>
<label>Emailed 6-digit install code <input id=updCode></label>
<button id=remoteConfirmBtn style="display:none" onclick="confirmRemoteInstall()">Verify code and install</button>
<p><b>Downloads fallback:</b> looks in your Downloads folder for a newer
<code>omnius-maxivisor-local-vX.Y.Z.zip</code> and installs it the
same way (data preserved, backup first, self-restart).</p>
<button onclick=checkUpdate()>Check Downloads for update</button>
<button id=installBtn style="display:none" onclick=installUpdate()>Install update</button>
<h2>Email verification settings</h2>
<p>From __SMTP_FROM__, do-not-reply note included. Password stays on this machine.</p>
<label>SMTP host <input id=smtpHost value="__SMTP_HOST__"></label>
<label>Port <input id=smtpPort value="__SMTP_PORT__" size=5></label>
<label>Username <input id=smtpUser value="__SMTP_USER__"></label>
<label>Password <input id=smtpPass type=password></label>
<button onclick="saveSmtp()">Save email settings</button>
<label>Test to <input id=testTo placeholder="you@example.com"></label>
<button onclick="testEmail()">Send test email</button>
<!--/ADMIN-->
<!--/ACCOUNT-->
<pre id=out>Ready.</pre>
<script>
let token='';
let loggedIn=__LOGGED_IN__;
function show(x){const o=document.getElementById('out');o.textContent=typeof x==='string'?x:JSON.stringify(x,null,2);o.scrollIntoView({behavior:'smooth',block:'center'})}
async function post(path,body){show('Working…');try{const r=await fetch(path,{method:'POST',headers:{'Content-Type':'application/json',...(token?{Authorization:'Bearer '+token}:{})},body:JSON.stringify(body)});const j=await r.json();const safe={...j};if(safe.token)safe.token='(session token received — not shown)';show(safe);return j}catch(e){show('Failed: '+e.message+' — is Maxivisor still running?');return{}}}
async function listAccounts(){show('Loading accounts…');try{const r=await fetch('/admin/accounts',{headers:{...(token?{Authorization:'Bearer '+token}:{})}});const j=await r.json();if(!r.ok){show('Failed: '+(j.error||r.status));return}const esc=x=>String(x).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));const rows=j.accounts.map(a=>'<tr><td>'+esc(a.username)+'</td><td>'+esc(a.role)+'</td><td>'+esc(a.created_at)+'</td><td>'+a.email_verified_count+'</td><td>'+(a.totp_enrolled?'yes':'no')+'</td><td>'+(a.last_login_at||'never')+'</td></tr>').join('');document.getElementById('accountsOut').innerHTML='<p><b>'+j.account_count+' account(s)</b> on this instance.</p><table border=1 cellpadding=6 cellspacing=0><tr><th>Username</th><th>Role</th><th>Created (UTC)</th><th>Emails verified</th><th>TOTP</th><th>Last login (UTC)</th></tr>'+rows+'</table>';show(j.account_count+' account(s) listed above. Earliest first — account #1 is the admin.')}catch(e){show('Failed: '+e.message)}}
async function saveSmtp(){await post('/email/settings',{host:smtpHost.value,port:+smtpPort.value,username:smtpUser.value,password:smtpPass.value})}
async function testEmail(){await post('/email/test',{to:testTo.value})}
async function register(){await post('/register',{username:ru.value,password:rp.value,age_band:age.value})}
async function login(){const j=await post('/login',{username:lu.value,password:lp.value,totp:lt.value});token=j.token||'';if(token){show('Logged in as '+j.username+' ('+j.role+'). Loading your account tools…');setTimeout(()=>location.reload(),700)}}
async function logout(){show('Logging out…');try{await fetch('/logout',{method:'POST',headers:{'Content-Type':'application/json',...(token?{Authorization:'Bearer '+token}:{})},body:'{}'})}catch(e){}location.reload()}
let upd=null;
async function checkUpdate(){const o=document.getElementById('out');o.textContent='Checking Downloads…';try{const r=await fetch('/update/check',{method:'POST',headers:{'Content-Type':'application/json',...(token?{Authorization:'Bearer '+token}:{})},body:'{}'});const j=await r.json();upd=j.update;document.getElementById('installBtn').style.display=upd?'block':'none';o.textContent=upd?('Update found: v'+upd.version+' ('+upd.filename+'). Current: v'+j.current+' — click Install update above.'):('No newer Maxivisor zip in Downloads. Current: v'+j.current+'\\nSearched: '+(j.searched||[]).join(', '))}catch(e){o.textContent='Update check failed: '+e.message+' — is Maxivisor still running?'}}
async function installUpdate(){if(!upd){document.getElementById('out').textContent='Click Check Downloads first.';return;}out.textContent='Installing v'+upd.version+'… Maxivisor will restart; refresh this page in a few seconds.';const r=await fetch('/update/install',{method:'POST',headers:{'Content-Type':'application/json',...(token?{Authorization:'Bearer '+token}:{})},body:JSON.stringify({path:upd.path})});out.textContent=JSON.stringify(await r.json(),null,2)+'\\nRestarting — refresh in a few seconds.'}
let remoteUpd=null;
async function checkRemoteUpdate(){show('Checking GitHub for a signed update…');try{const r=await fetch('/update/remote/check',{method:'POST',headers:{'Content-Type':'application/json',...(token?{Authorization:'Bearer '+token}:{})},body:'{}'});const j=await r.json();if(!r.ok){show('Update check failed: '+(j.error||r.status));return}remoteUpd=j.update;document.getElementById('remoteInstallBtn').style.display=remoteUpd?'block':'none';const esc2=x=>String(x==null?'':x).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));document.getElementById('remoteUpdOut').innerHTML=remoteUpd?('<p><b>Signed update available: v'+esc2(remoteUpd.version)+'</b> (running v'+esc2(j.current)+'). '+(remoteUpd.signed?'Signature asset present; it will be verified against the pinned release key before anything is installed.':'<b>No signature asset — install will be refused.</b>')+(remoteUpd.notes_url?' <a href="'+esc2(remoteUpd.notes_url)+'" target="_blank" rel="noopener">Release notes</a>':'')+'</p>'):('<p>No newer release. Running v'+esc2(j.current)+(j.latest_seen?', latest seen v'+esc2(j.latest_seen):'')+'.</p>');show(remoteUpd?('Update v'+remoteUpd.version+' available. Enter password + TOTP, then click Install to get an emailed code.'):'Already up to date (v'+j.current+').')}catch(e){show('Update check failed: '+e.message)}}
async function startRemoteInstall(){if(!remoteUpd){show('Check GitHub first.');return}show('Verifying step-up and emailing your install code…');const j=await post('/update/remote/start',{password:updPass.value,totp:updTotp.value});if(j.ok){updPass.value='';updTotp.value='';document.getElementById('remoteConfirmBtn').style.display='block';show('Code sent to '+j.code_sent_to+'. Enter it above within 10 minutes, then click Verify code and install.')}}
async function confirmRemoteInstall(){show('Verifying code, downloading, checking signature, installing… Maxivisor will restart; refresh in a few seconds.');const j=await post('/update/remote/install',{code:updCode.value});if(j.ok){updCode.value='';show('Installed v'+j.version+'. Restarting — refresh in a few seconds and confirm the version badge. Backup: '+j.backup)}}
async function listEmails(){if(!loggedIn){show('Log in first.');return}show('Working…');try{const r=await fetch('/email/list',{headers:{Authorization:'Bearer '+token}});show(await r.json())}catch(e){show('Failed: '+e.message)}}
async function accountSecurity(){if(!loggedIn){show('Log in first.');return}show('Working…');try{const r=await fetch('/account/security',{headers:{Authorization:'Bearer '+token}});show(await r.json())}catch(e){show('Failed: '+e.message)}}
async function addEmail(){if(!loggedIn){show('Log in first.');return}await post('/email/send-verification',{email:newEmail.value})}
async function removeEmail(){if(!loggedIn){show('Log in first.');return}await post('/email/remove',{email:targetEmail.value,password:stepPass.value,totp:stepTotp.value})}
async function primaryEmail(){if(!loggedIn){show('Log in first.');return}await post('/email/primary',{email:targetEmail.value})}
async function changePassword(){if(!loggedIn){show('Log in first.');return}show('Working…');const j=await post('/account/change-password',{current_password:cpCur.value,new_password:cpNew.value,totp:cpTotp.value});if(j.ok){cpCur.value='';cpNew.value='';cpTotp.value='';show('Password changed at '+j.password_changed_at+'. Other sessions signed out: '+j.other_sessions_invalidated+'. This session stays logged in.')}}
async function regenRecovery(){if(!loggedIn){show('Log in first.');return}show('Working…');const j=await post('/account/recovery-codes/regenerate',{password:rcPass.value,totp:rcTotp.value});if(j.ok){rcPass.value='';rcTotp.value='';show('NEW RECOVERY CODES — save now, shown once. All old codes are invalid.\\n\\n'+j.recovery_codes.join('\\n')+'\\n\\nGenerated at '+j.recovery_generated_at)}}
async function claims(){if(!loggedIn){show('Log in first, then get claims.');return}show('Working…');try{const r=await fetch('/claims?service='+encodeURIComponent(svc.value),{headers:{Authorization:'Bearer '+token}});show(await r.json())}catch(e){show('Failed: '+e.message)}}
</script>"""


# --- email verification (welcome@omni.us.org, do-not-reply note) ---
import smtplib, secrets as _secrets
from email.message import EmailMessage
SMTP_FILE = DATA / "smtp-settings.json"

# Emailed links must point at the instance's PUBLIC address, never
# at the loopback bind address behind Caddy. Resolution order:
#   1. MAXIVISOR_PUBLIC_URL env (production systemd unit sets
#      https://auth.omni.us.org; legacy MAXIVISOR_BASE_URL honored).
#   2. The request Host, but ONLY from this allowlist — a spoofed
#      Host header must never poison an emailed link.
#   3. No request context (local prototype use): loopback default.
# An unknown Host with no env configured refuses to send, loudly,
# rather than emailing a link to the wrong place.
PUBLIC_HOST_ALLOWLIST = {"auth.omni.us.org", "localhost", "127.0.0.1"}


def _validated_public_url(raw):
    raw = (raw or "").strip()
    parsed = urlparse(raw)
    try:
        port = parsed.port
    except ValueError:
        port = -1
    if (parsed.scheme not in ("http", "https") or not parsed.hostname
            or parsed.username or parsed.password
            or parsed.path not in ("", "/") or parsed.query
            or parsed.fragment or port == -1):
        raise ValueError(
            "MAXIVISOR_PUBLIC_URL is not a valid public base URL "
            "(want e.g. https://auth.omni.us.org, no path/query). "
            "Fix the environment; no email was sent.")
    host = parsed.hostname.lower()
    netloc = host + ((":%d" % port) if port else "")
    return "%s://%s" % (parsed.scheme, netloc)


def public_base_url(request_host=None, forwarded_proto=None):
    """Base URL for emailed links (verification and future mail)."""
    env = (os.environ.get("MAXIVISOR_PUBLIC_URL")
           or os.environ.get("MAXIVISOR_BASE_URL") or "").strip()
    if env:
        return _validated_public_url(env)
    if request_host is not None:
        parsed = urlparse("//" + request_host.strip())
        try:
            port = parsed.port
        except ValueError:
            port = -1
        host = (parsed.hostname or "").lower()
        if (parsed.username or parsed.password or parsed.path
                or parsed.query or parsed.fragment or port == -1
                or host not in PUBLIC_HOST_ALLOWLIST):
            raise ValueError(
                "Refusing to email a link for unrecognized host "
                "%r. Set MAXIVISOR_PUBLIC_URL (production: "
                "https://auth.omni.us.org) in the service "
                "environment; no email was sent."
                % request_host.strip()[:80])
        if host == "auth.omni.us.org":
            if port not in (None, 443):
                raise ValueError(
                    "Refusing to email a link for auth.omni.us.org "
                    "on a nonstandard port. Set "
                    "MAXIVISOR_PUBLIC_URL; no email was sent.")
            return "https://auth.omni.us.org"
        scheme = ("https" if (forwarded_proto or "").lower() == "https"
                  else "http")
        return "%s://%s:%d" % (scheme, host, port or PORT)
    return "http://127.0.0.1:%d" % PORT


def smtp_settings():
    if SMTP_FILE.exists():
        cfg = json.loads(SMTP_FILE.read_text())
        # Older builds persisted a loopback base_url here; emailed
        # links now resolve via public_base_url(), so drop it.
        cfg.pop("base_url", None)
        return cfg
    return {"host":"smtp.migadu.com","port":465,"username":"welcome@omni.us.org",
            "password":"","from":"welcome@omni.us.org"}
def save_smtp(cfg):
    cfg = {k: v for k, v in cfg.items() if k != "base_url"}
    DATA.mkdir(parents=True, exist_ok=True)
    SMTP_FILE.write_text(json.dumps(cfg, indent=2))
    try: SMTP_FILE.chmod(0o600)
    except Exception: pass
def send_email(to, subject, text):
    cfg = smtp_settings()
    if not cfg.get("password"):
        raise ValueError("SMTP password not set in settings yet.")
    msg = EmailMessage(); msg["From"] = cfg["from"]; msg["To"] = to
    msg["Subject"] = subject; msg.set_content(text)
    with smtplib.SMTP_SSL(cfg["host"], int(cfg["port"]), timeout=20) as srv:
        srv.login(cfg["username"], cfg["password"]); srv.send_message(msg)
def email_tables(conn):
    conn.execute("CREATE TABLE IF NOT EXISTS email_tokens (token_hash TEXT PRIMARY KEY, username TEXT, email TEXT, expires INTEGER, used INTEGER DEFAULT 0)")
    conn.execute("CREATE TABLE IF NOT EXISTS verified_emails (username TEXT, email TEXT, verified_at INTEGER, PRIMARY KEY(username,email))")
    _add_column(conn, "verified_emails", "verified_at_iso", "TEXT")
    _add_column(conn, "verified_emails", "domain", "TEXT")
    _add_column(conn, "verified_emails", "is_primary", "INTEGER DEFAULT 0")
    for row in conn.execute("SELECT username,email,verified_at FROM"
                            " verified_emails WHERE verified_at_iso"
                            " IS NULL OR domain IS NULL").fetchall():
        conn.execute("UPDATE verified_emails SET verified_at_iso=?,"
                     " domain=? WHERE username=? AND email=?",
                     (iso_of(row[2]), row[1].rsplit("@",1)[-1].lower(),
                      row[0], row[1]))
    # Legacy single-email rows: earliest per user becomes primary.
    for row in conn.execute(
            "SELECT username, MIN(verified_at) AS first_at FROM"
            " verified_emails GROUP BY username").fetchall():
        has = conn.execute("SELECT COUNT(*) FROM verified_emails WHERE"
                           " username=? AND is_primary=1",
                           (row[0],)).fetchone()[0]
        if not has:
            conn.execute("UPDATE verified_emails SET is_primary=1 WHERE"
                         " username=? AND verified_at=?",
                         (row[0], row[1]))
    conn.commit()


MAX_VERIFIED_EMAILS = 3
# Assurance: +5 first verified email, +5 per additional DISTINCT
# domain, cap +15. Same-domain extras add 0 (one provider compromise
# shouldn't stack). Admins encouraged: 2+, different providers.
EMAIL_ASSURANCE_PER_DOMAIN = 5
EMAIL_ASSURANCE_CAP = 15


def _email_domain(email):
    return email.rsplit("@", 1)[-1].strip().lower() if "@" in email else ""


def list_emails(username):
    conn = db(); email_tables(conn)
    verified = [{"email": r[0], "verified_at": r[1], "domain": r[2],
                 "primary": bool(r[3])}
                for r in conn.execute(
                    "SELECT email,verified_at_iso,domain,is_primary FROM"
                    " verified_emails WHERE username=?"
                    " ORDER BY verified_at", (username,))]
    pending = [{"email": r[0], "expires_at": iso_of(r[1])}
               for r in conn.execute(
                   "SELECT DISTINCT email,expires FROM email_tokens"
                   " WHERE username=? AND used=0 AND expires>?",
                   (username, int(time.time())))]
    conn.close()
    return {"verified": verified, "pending": pending,
            "max_verified": MAX_VERIFIED_EMAILS}


def email_assurance(username):
    """(points, reasons, count, primary_verified_at_iso).
    No raw emails leave this function into claims."""
    try:
        conn = db(); email_tables(conn)
        rows = conn.execute(
            "SELECT domain,verified_at_iso,is_primary FROM"
            " verified_emails WHERE username=? ORDER BY verified_at",
            (username,)).fetchall()
        conn.close()
    except Exception:
        return 0, [], 0, None
    domains = {r[0] for r in rows if r[0]}
    points = min(len(domains) * EMAIL_ASSURANCE_PER_DOMAIN,
                 EMAIL_ASSURANCE_CAP)
    primary_at = next((r[1] for r in rows if r[2]),
                      rows[0][1] if rows else None)
    reasons = ([{"factor": "verified_email_domains",
                 "domains": len(domains), "weight": points}]
               if points else [])
    return points, reasons, len(rows), primary_at
def start_email_verification(username, email,
                             request_host=None,
                             forwarded_proto=None):
    email = (email or "").strip().lower()
    if "@" not in email or "." not in _email_domain(email):
        raise ValueError("That does not look like an email address.")
    # Resolve (and validate) the public link base BEFORE creating
    # a token, so a bad host/config refuses cleanly with no mail.
    base_url = public_base_url(request_host, forwarded_proto)
    token = _secrets.token_urlsafe(32)
    conn = db(); email_tables(conn)
    verified = conn.execute("SELECT email FROM verified_emails WHERE"
                            " username=?", (username,)).fetchall()
    if email in [r[0] for r in verified]:
        conn.close()
        raise ValueError("That email is already verified on this account.")
    if len(verified) >= MAX_VERIFIED_EMAILS:
        conn.close()
        raise ValueError(
            f"Account already has {MAX_VERIFIED_EMAILS} verified "
            "emails (the max). Remove one first.")
    # One live token per (user,email): supersede older pending ones.
    conn.execute("UPDATE email_tokens SET used=1 WHERE username=?"
                 " AND email=? AND used=0", (username, email))
    conn.execute("INSERT INTO email_tokens VALUES (?,?,?,?,0)",
                 (sha256_hex(token.encode()), username, email, int(time.time())+86400))
    conn.commit(); conn.close()
    link = base_url + "/verify-email?token=" + token
    conn = db()
    prow = conn.execute("SELECT anti_phishing_phrase FROM users WHERE"
                        " username=?", (username,)).fetchone()
    conn.close()
    phrase = prow[0] if prow and prow[0] else "(not set)"
    send_email(email, "Welcome to Omnius — verify your email",
        "Welcome to Omnius, %s!\n\n"
        "Your anti-phishing phrase: %s\n"
        "(Genuine Maxivisor email always shows this phrase. If it is "
        "missing or wrong, do not click anything.)\n\n"
        "Verify your email for account %s:\n%s\n\n"
        "That link must start with %s — check before clicking. "
        "We will NEVER ask for your password by email.\n"
        "Link expires in 24 hours. If you did not create this account, ignore this message.\n\n"
        "Please do not reply to this email — this mailbox is not monitored.\n— Omnius"
        % (username, phrase, username, link, base_url))
    return {"sent": True, "to": email}
def finish_email_verification(token):
    conn = db(); email_tables(conn)
    row = conn.execute("SELECT username,email,expires,used FROM email_tokens WHERE token_hash=?",
                       (sha256_hex(token.encode()),)).fetchone()
    if not row or row[3] or row[2] < int(time.time()):
        conn.close(); return None
    count = conn.execute("SELECT COUNT(*) FROM verified_emails WHERE"
                         " username=?", (row[0],)).fetchone()[0]
    already = conn.execute("SELECT COUNT(*) FROM verified_emails WHERE"
                           " username=? AND email=?",
                           (row[0], row[1])).fetchone()[0]
    if count >= MAX_VERIFIED_EMAILS and not already:
        conn.execute("UPDATE email_tokens SET used=1 WHERE token_hash=?",
                     (sha256_hex(token.encode()),))
        conn.commit(); conn.close()
        return None  # cap reached since the link was sent
    now = int(time.time()); now_iso = iso_of(now)
    conn.execute("UPDATE email_tokens SET used=1 WHERE token_hash=?", (sha256_hex(token.encode()),))
    conn.execute("INSERT OR REPLACE INTO verified_emails"
                 "(username,email,verified_at,verified_at_iso,domain,"
                 "is_primary) VALUES (?,?,?,?,?,?)",
                 (row[0], row[1], now, now_iso, _email_domain(row[1]),
                  1 if count == 0 else 0))
    # First verified email stamps the account; later ones don't move it.
    conn.execute("UPDATE users SET email_verified_at_iso=? WHERE"
                 " username=? AND email_verified_at_iso IS NULL",
                 (now_iso, row[0]))
    conn.commit()
    audit(conn, "email.verified", {"username": row[0], "email": row[1],
                                   "verified_at": now_iso})
    conn.close()
    return {"username": row[0], "email": row[1], "verified_at": now_iso}


def remove_email(username, email, password, totp):
    """Step-up required: password AND TOTP. Never removes the last
    verified email. Primary removal promotes the oldest remaining."""
    email = (email or "").strip().lower()
    conn = db(); email_tables(conn)
    user = conn.execute("SELECT * FROM users WHERE username=?",
                        (username,)).fetchone()
    if not user:
        conn.close(); raise ValueError("no such account")
    ok, _ = verify_password(password or "", user["password_hash"],
                            user["salt"])
    if not ok or not (user["totp_secret"] and totp
                      and verify_totp(user["totp_secret"], totp)):
        audit(conn, "email.remove_denied", {"username": username,
                                            "email": email})
        conn.close()
        raise ValueError("Step-up failed: password and TOTP required.")
    rows = conn.execute("SELECT email,is_primary FROM verified_emails"
                        " WHERE username=? ORDER BY verified_at",
                        (username,)).fetchall()
    if email not in [r[0] for r in rows]:
        conn.close(); raise ValueError("That email is not verified here.")
    if len(rows) <= 1:
        conn.close()
        raise ValueError("Cannot remove your last verified email. "
                         "Add another first.")
    was_primary = any(r[0] == email and r[1] for r in rows)
    conn.execute("DELETE FROM verified_emails WHERE username=? AND email=?",
                 (username, email))
    if was_primary:
        nxt = conn.execute("SELECT email FROM verified_emails WHERE"
                           " username=? ORDER BY verified_at LIMIT 1",
                           (username,)).fetchone()[0]
        conn.execute("UPDATE verified_emails SET is_primary=1 WHERE"
                     " username=? AND email=?", (username, nxt))
    conn.commit()
    audit(conn, "email.removed", {"username": username, "email": email,
                                  "at": iso_now()})
    conn.close()
    return list_emails(username)


def set_primary_email(username, email):
    email = (email or "").strip().lower()
    conn = db(); email_tables(conn)
    row = conn.execute("SELECT COUNT(*) FROM verified_emails WHERE"
                       " username=? AND email=?",
                       (username, email)).fetchone()[0]
    if not row:
        conn.close(); raise ValueError("That email is not verified here.")
    conn.execute("UPDATE verified_emails SET is_primary=0 WHERE username=?",
                 (username,))
    conn.execute("UPDATE verified_emails SET is_primary=1 WHERE"
                 " username=? AND email=?", (username, email))
    conn.commit()
    audit(conn, "email.primary_set", {"username": username,
                                      "email": email, "at": iso_now()})
    conn.close()
    return list_emails(username)

def list_accounts(admin_username):
    """Admin-only account roster. Deliberately minimal: username,
    role, creation time, verified-email COUNT (never addresses),
    TOTP enrolled yes/no (never the secret), last successful login.
    No password hashes, recovery codes, or TOTP secrets ever leave
    through here. Every pull is audit-logged."""
    conn = db(); email_tables(conn)
    rows = conn.execute(
        "SELECT username, role, created_at, created_at_iso,"
        " age_band, standing,"
        " CASE WHEN totp_secret IS NOT NULL AND totp_secret<>''"
        "      THEN 1 ELSE 0 END AS totp_enrolled"
        " FROM users ORDER BY created_at ASC, rowid ASC").fetchall()
    accounts = []
    for r in rows:
        email_count = conn.execute(
            "SELECT COUNT(*) FROM verified_emails WHERE username=?",
            (r["username"],)).fetchone()[0]
        last = conn.execute(
            "SELECT MAX(at) AS at FROM login_attempts"
            " WHERE username=? AND ok=1", (r["username"],)).fetchone()
        accounts.append({
            "username": r["username"],
            "role": r["role"] if r["role"] in ("admin", "user") else "user",
            "created_at": r["created_at_iso"] or iso_of(r["created_at"]),
            "age_band": r["age_band"],
            "standing": r["standing"],
            "email_verified_count": email_count,
            "totp_enrolled": bool(r["totp_enrolled"]),
            "last_login_at": iso_of(last["at"]) if last and last["at"]
                             else None,
        })
    audit(conn, "admin.accounts_listed",
          {"admin": admin_username, "account_count": len(accounts),
           "at": iso_now()})
    conn.close()
    return {"account_count": len(accounts), "accounts": accounts,
            "note": "Earliest account first. No password hashes, "
                    "recovery codes, TOTP secrets, or raw email "
                    "addresses are included."}


def _strip_block(page, name):
    return re.sub(r"<!--%s-->.*?<!--/%s-->" % (name, name), "",
                  page, flags=re.DOTALL)


def render_page(user):
    """Server-rendered gating. Unauthenticated visitors receive only
    login + create-account (when registration is open) + minimal
    status links — account and admin HTML is never sent to them, so
    SMTP host/username cannot leak in page source. Logged-in users
    get account sections; admin sections render only for admins,
    with current SMTP values filled in (never the password).
    Server-side endpoint checks enforce the same rules; hiding is
    the second layer, not the only one."""
    page = PAGE.replace("__VERSION__", VERSION)
    if user:
        page = _strip_block(page, "AUTH")
        banner = ("<p>Logged in as <b>%s</b> (%s). "
                  "<button onclick=logout()>Log out</button></p>"
                  % (html.escape(user["username"]),
                     html.escape(user.get("role") or "user")))
        if user.get("role") != "admin":
            page = _strip_block(page, "ADMIN")
        else:
            cfg = smtp_settings()
            page = (page
                    .replace("__SMTP_HOST__",
                             html.escape(str(cfg.get("host", "")),
                                         quote=True))
                    .replace("__SMTP_PORT__",
                             html.escape(str(cfg.get("port", "")),
                                         quote=True))
                    .replace("__SMTP_USER__",
                             html.escape(str(cfg.get("username", "")),
                                         quote=True))
                    .replace("__SMTP_FROM__",
                             html.escape(str(cfg.get("from", "")))))
    else:
        banner = ""
        page = _strip_block(page, "ACCOUNT")  # includes ADMIN inside
        if not ALLOW_REGISTER:
            page = re.sub(
                r"<!--CREATE-->.*?<!--/CREATE-->",
                "<h2>Create account</h2><p>Registration is closed "
                "on this instance.</p>", page, flags=re.DOTALL)
    page = page.replace("__SESSION_BANNER__", banner)
    page = page.replace("__LOGGED_IN__", "true" if user else "false")
    for marker in ("AUTH", "CREATE", "ACCOUNT", "ADMIN"):
        page = page.replace("<!--%s-->" % marker, "")
        page = page.replace("<!--/%s-->" % marker, "")
    return page


LOGIN_PAGE = """<!doctype html><title>Sign in with Omnius</title>
<style>body{font-family:system-ui;max-width:420px;margin:60px auto;padding:0 16px;line-height:1.5}
input,button{display:block;margin:8px 0;padding:10px;width:100%}#msg{white-space:pre-wrap}</style>
<h1>✦ Sign in with Omnius <span style="background:#c60;color:#fff;border-radius:8px;padding:2px 10px;font-size:14px">Maxivisor v__VERSION__</span></h1>
<p><b>__APP__</b> is asking Maxivisor to confirm who you are.
It will receive a signed claims packet (pairwise ID, assurance,
age band) — never your password.</p>
<input id=u placeholder=username autocomplete=username>
<input id=p type=password placeholder=password autocomplete=current-password>
<input id=t placeholder="TOTP code (if you use one)" autocomplete=one-time-code>
<button id=go onclick=go()>Sign in</button>
<p id=msg></p>
<script>
const q=new URLSearchParams(location.search);
async function go(){const msg=document.getElementById('msg');msg.textContent='Signing in…';
try{const r=await fetch('/login',{method:'POST',headers:{'Content-Type':'application/json'},
body:JSON.stringify({username:u.value,password:p.value,totp:t.value,
return_to:q.get('return_to')||'',app:q.get('app')||''})});
const j=await r.json();
if(j.redirect_url){msg.textContent='Signed in — returning to the app…';location.href=j.redirect_url}
else{msg.textContent='Failed: '+(j.error||'unknown error')}}
catch(e){msg.textContent='Failed: '+e.message}}
</script>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _security_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; script-src 'unsafe-inline'; "
                         "style-src 'unsafe-inline'; frame-ancestors 'none'")
        if self._is_https():
            self.send_header("Strict-Transport-Security",
                             "max-age=31536000; includeSubDomains")

    def _is_https(self):
        return (self.headers.get("X-Forwarded-Proto", "").lower() == "https")

    def _forwarded_proto(self):
        # Only trust X-Forwarded-Proto from the loopback peer
        # (Caddy on this host); direct clients cannot spoof it.
        peer = self.client_address[0] if self.client_address else ""
        if peer in ("127.0.0.1", "::1"):
            return self.headers.get("X-Forwarded-Proto", "")
        return ""

    def _client_ip(self):
        # Behind Caddy on localhost, X-Forwarded-For is set by Caddy.
        # Only trust it when the direct peer is loopback.
        peer = self.client_address[0] if self.client_address else ""
        if peer in ("127.0.0.1", "::1"):
            xff = self.headers.get("X-Forwarded-For", "")
            if xff:
                return xff.split(",")[0].strip()
        return peer

    def _session_token(self):
        auth = self.headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            return auth.removeprefix("Bearer ")
        for part in self.headers.get("Cookie", "").split(";"):
            part = part.strip()
            if part.startswith("maxivisor_session="):
                return part.split("=", 1)[1]
        return ""

    def _require_session(self):
        user, session = session_user(self._session_token())
        if not user:
            self.send_json({"error": "login required — log in first, "
                                     "then retry"}, 401)
            return None, None
        return user, session

    def _require_admin(self):
        """Admin-only endpoints: 401 unauthenticated, 403 for plain
        user accounts. Owning an account grants zero admin rights."""
        user, session = self._require_session()
        if not user:
            return None, None
        if user.get("role") != "admin":
            conn = db()
            audit(conn, "admin.denied",
                  {"username": user["username"], "path": self.path})
            conn.close()
            self.send_json({"error": "admin required — this tool is "
                                     "for the instance admin only"}, 403)
            return None, None
        return user, session

    def _own_account_only(self, user, body):
        """Account endpoints act on the session account only. A body
        naming a different username is refused, never honored."""
        named = (body or {}).get("username")
        if named and named != user["username"]:
            self.send_json({"error": "you can only manage your own "
                                     "account"}, 403)
            return False
        return True

    def send_json(self, obj, status=200, extra_headers=None):
        body = json.dumps(obj, indent=2).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self._security_headers()
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def send_html(self, text, status=200):
        body = text.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._security_headers()
        self.end_headers()
        self.wfile.write(body)

    def read_json(self):
        length = int(self.headers.get("Content-Length", "0"))
        return json.loads(self.rfile.read(length) or b"{}")

    def do_HEAD(self):
        # Health checks / uptime probes often HEAD; answer like GET
        # on the read-only endpoints, without a body.
        parsed = urlparse(self.path)
        if parsed.path in ("/", "/health", "/status",
                           "/api/public-key"):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", "0")
            self._security_headers()
            self.end_headers()
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self._security_headers()
            self.end_headers()

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/":
            user, _session = session_user(self._session_token())
            self.send_html(render_page(user))
        elif parsed.path == "/login":
            q = parse_qs(parsed.query)
            return_to = q.get("return_to", [""])[0]
            app = q.get("app", ["An Omnius app"])[0][:80]
            if return_to and not valid_return_to(return_to):
                self.send_html(
                    "<h1>Sign-in blocked</h1><p>That return address is "
                    "not on the allowlist (localhost or *.omni.us.org). "
                    "Nothing was sent anywhere.</p>", 400)
            else:
                self.send_html(LOGIN_PAGE.replace("__VERSION__", VERSION)
                               .replace("__APP__", html.escape(app)))
        elif parsed.path in ("/api/public-key",
                             "/.well-known/maxivisor.json"):
            self.send_json(public_key_info())
        elif parsed.path == "/verify-email":
            token = parse_qs(parsed.query).get("token", [""])[0]
            result = finish_email_verification(token)
            msg = ("Email verified for %s. Welcome aboard!" % result["username"]) if result else "Link invalid, used, or expired."
            body = ("<h1>Omnius Maxivisor</h1><p>%s</p>" % msg).encode()
            self.send_response(200); self.send_header("Content-Type","text/html")
            self.send_header("Content-Length",str(len(body))); self.end_headers(); self.wfile.write(body)
        elif parsed.path == "/email/list":
            user, session = self._require_session()
            if not user:
                return
            self.send_json(list_emails(user["username"]))
        elif parsed.path == "/account/security":
            user, session = self._require_session()
            if not user:
                return
            conn = db()
            row = conn.execute(
                "SELECT anti_phishing_phrase,created_at_iso,"
                "totp_enrolled_at_iso,password_changed_at_iso,"
                "recovery_generated_at_iso FROM"
                " users WHERE username=?",
                (user["username"],)).fetchone()
            conn.close()
            self.send_json({
                "username": user["username"],
                "role": user.get("role") or "user",
                "anti_phishing_phrase": row[0],
                "account_created_at": row[1],
                "totp_enrolled_at": row[2],
                "password_changed_at": row[3],
                "recovery_generated_at": row[4],
                "emails": list_emails(user["username"]),
                "note": "Genuine Maxivisor email always shows your "
                        "anti-phishing phrase and links only to the "
                        "auth domain. We never ask for your password "
                        "by email."})
        elif parsed.path == "/admin/accounts":
            user, session = self._require_admin()
            if not user:
                return
            self.send_json(list_accounts(user["username"]))
        elif parsed.path == "/status":
            self.send_json(status_report())
        elif parsed.path == "/health":
            self.send_json({"ok": True, "service": "maxivisor-local",
                            "version": VERSION, "stores_content": False})
        elif parsed.path == "/.well-known/omnius-packet.json":
            self.send_json({
                "protocol": "omnius-packet", "protocol_version": "0.1",
                "packet_types": ["maxivisor.claims"],
                "transports": ["http-localhost"],
                "identity_required_to_read_public_packets": False,
                "mock_signatures": False,
                "signing": public_key_info(),
            })
        elif parsed.path == "/claims":
            q = parse_qs(parsed.query)
            service = q.get("service", ["unknown"])[0]
            token = self._session_token()
            user, session = session_user(token)
            if not user:
                return self.send_json({"error": "login required"}, 401)
            named = q.get("username", [""])[0]
            if named and named != user["username"]:
                return self.send_json(
                    {"error": "you can only get claims for your own "
                              "account"}, 403)
            self.send_json(claims_packet(user, service, session["factors"],
                                         ["openid", "profile"]))
        elif parsed.path == "/assurance":
            action = parse_qs(parsed.query).get("action", ["read"])[0]
            token = self._session_token()
            user, session = session_user(token)
            if not user:
                return self.send_json({"error": "login required"}, 401)
            required = ACTION_REQUIREMENTS.get(action, 50)
            self.send_json({
                "action": action, "assurance": session["assurance"],
                "required": required,
                "allowed": session["assurance"] >= required,
                "step_up_needed": session["assurance"] < required,
                "factors": session["factors"],
                "why": "Strong independent factors carry weight; signals only nudge.",
            })
        else:
            self.send_json({"error": "not found"}, 404)

    def do_POST(self):
        try:
            body = self.read_json()
            if self.path == "/register":
                if not ALLOW_REGISTER:
                    return self.send_json(
                        {"error": "registration is closed on this "
                                  "instance"}, 403)
                result = create_user(body.get("username", ""),
                                     body.get("password", ""),
                                     body.get("age_band", "unknown"))
                result["note"] = ("Save recovery codes now; they are shown once. "
                                  "Add totp_secret to an authenticator app. "
                                  + ("You are account #1 and the admin. "
                                     "Close registration now "
                                     "(MAXIVISOR_ALLOW_REGISTER=0)."
                                     if result.get("role") == "admin" else
                                     "Plain user account: zero admin "
                                     "permissions."))
                self.send_json(result, 201)
            elif self.path == "/login":
                return_to = body.get("return_to") or ""
                app = (body.get("app") or "")[:80]
                if return_to and not valid_return_to(return_to):
                    return self.send_json(
                        {"error": "return_to not on allowlist "
                                  "(localhost or *.omni.us.org)"}, 400)
                result = authenticate(body.get("username", ""),
                                      body.get("password", ""),
                                      body.get("totp") or None,
                                      body.get("recovery_code") or None,
                                      ip=self._client_ip())
                if not result:
                    return self.send_json({"error": "invalid credentials"}, 401)
                secure = "; Secure" if self._is_https() else ""
                cookie = (f"maxivisor_session={result['token']}; "
                          f"HttpOnly; SameSite=Lax; Path=/; "
                          f"Max-Age=3600{secure}")
                if return_to and app:
                    code = issue_login_code(result["user_id"], app,
                                            result["factors"])
                    sep = "&" if "?" in return_to else "?"
                    result = dict(result, redirect_url=(
                        return_to + sep + "code=" + code
                        + "&app=" + app))
                self.send_json(result,
                               extra_headers={"Set-Cookie": cookie})
            elif self.path == "/logout":
                user, session = self._require_session()
                if not user:
                    return
                conn = db()
                conn.execute("DELETE FROM sessions WHERE token_hash=?",
                             (sha256_hex(self._session_token().encode()),))
                conn.commit()
                audit(conn, "logout", {"username": user["username"]})
                conn.close()
                self.send_json({"ok": True}, extra_headers={
                    "Set-Cookie": "maxivisor_session=; HttpOnly; "
                                  "SameSite=Lax; Path=/; Max-Age=0"})
            elif self.path == "/api/claims/exchange":
                packet = exchange_login_code(body.get("code", ""),
                                             body.get("app", ""))
                if not packet:
                    return self.send_json(
                        {"error": "code invalid, used, expired, or "
                                  "app mismatch"}, 401)
                self.send_json(packet)
            elif self.path == "/email/settings":
                if not self._require_admin()[0]:
                    return
                cfg = smtp_settings(); cfg.update({k: body[k] for k in
                    ("host","port","username","from") if k in body})
                if body.get("password"): cfg["password"] = body["password"]
                save_smtp(cfg)
                self.send_json({"ok": True, "username": cfg["username"],
                                "password_set": bool(cfg.get("password"))})
            elif self.path == "/email/test":
                if not self._require_admin()[0]:
                    return
                send_email(body.get("to",""), "Omnius Maxivisor test",
                    "Test email from Maxivisor. Please do not reply — mailbox not monitored.")
                self.send_json({"ok": True, "sent": body.get("to")})
            elif self.path == "/email/send-verification":
                user, session = self._require_session()
                if not user:
                    return
                if not self._own_account_only(user, body):
                    return
                self.send_json(start_email_verification(
                    user["username"], body.get("email", ""),
                    request_host=self.headers.get("Host", ""),
                    forwarded_proto=self._forwarded_proto()))
            elif self.path == "/email/remove":
                user, session = self._require_session()
                if not user:
                    return
                if not self._own_account_only(user, body):
                    return
                self.send_json(remove_email(
                    user["username"], body.get("email", ""),
                    body.get("password", ""), body.get("totp", "")))
            elif self.path == "/email/primary":
                user, session = self._require_session()
                if not user:
                    return
                if not self._own_account_only(user, body):
                    return
                self.send_json(set_primary_email(
                    user["username"], body.get("email", "")))
            elif self.path == "/account/change-password":
                user, session = self._require_session()
                if not user:
                    return
                if not self._own_account_only(user, body):
                    return
                self.send_json(change_password(
                    user["username"],
                    body.get("current_password", ""),
                    body.get("new_password", ""),
                    body.get("totp") or None,
                    current_token=self._session_token()))
            elif self.path == "/account/recovery-codes/regenerate":
                user, session = self._require_session()
                if not user:
                    return
                if not self._own_account_only(user, body):
                    return
                self.send_json(regenerate_recovery_codes(
                    user["username"], body.get("password", ""),
                    body.get("totp") or None))
            elif self.path == "/update/check":
                if not self._require_admin()[0]:
                    return
                self.send_json(scan_downloads_for_update())
            elif self.path == "/update/install":
                if not self._require_admin()[0]:
                    return
                result = apply_update(str(body.get("path", "")))
                self.send_json({"ok": True, **result,
                                "restarting": True})
                restart_self_soon()
            elif self.path == "/update/remote/check":
                if not self._require_admin()[0]:
                    return
                self.send_json(check_remote_update())
            elif self.path == "/update/remote/start":
                user, _session = self._require_admin()
                if not user:
                    return
                self.send_json(start_remote_update(
                    user["username"], body.get("password", ""),
                    body.get("totp") or None))
            elif self.path == "/update/remote/install":
                user, _session = self._require_admin()
                if not user:
                    return
                result = install_remote_update(
                    user["username"], body.get("code", ""))
                self.send_json(result)
                restart_self_soon()
            else:
                self.send_json({"error": "not found"}, 404)
        except RateLimited as exc:
            self.send_json({"error": str(exc),
                            "retry_after_seconds": exc.retry_after}, 429,
                           extra_headers={"Retry-After":
                                          str(exc.retry_after)})
        except ValueError as exc:
            self.send_json({"error": str(exc)}, 400)


if __name__ == "__main__":
    print(f"Maxivisor v{VERSION} on http://{BIND}:{PORT}")
    print("Ed25519 signing kid:", KEY_ID)
    print("Behind HTTPS (Caddy) in production; never expose bare port.")
    ThreadingHTTPServer((BIND, PORT), Handler).serve_forever()
