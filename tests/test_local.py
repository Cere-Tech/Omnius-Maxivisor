import base64
import hashlib
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path

# Isolate data dir before importing the app.
tmp = Path(tempfile.mkdtemp())
os.chdir(tmp)
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import maxivisor as m

# Point storage at temp copies (including signing key).
m.DATA = tmp
m.DB_PATH = tmp / "test.sqlite3"
m.SECRET_PATH = tmp / "secret.bin"
m.SECRET = m.load_secret()
m.SIGNING_KEY_PATH = tmp / "signing-key.bin"
m.SIGNING_SEED = m.load_signing_seed()
m.PUBLIC_KEY = m.ed25519_public_key(m.SIGNING_SEED)
m.KEY_ID = "sha256:" + hashlib.sha256(m.PUBLIC_KEY).hexdigest()
m.SMTP_FILE = tmp / "smtp-settings.json"

# --- Ed25519 RFC 8032 test vector 1 (empty message) ---
seed = bytes.fromhex(
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
pub = m.ed25519_public_key(seed)
assert pub.hex() == ("d75a980182b10ab7d54bfed3c964073a"
                     "0ee172f3daa62325af021a68f707511a"), pub.hex()
sig = m.ed25519_sign(seed, b"")
assert sig.hex() == ("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974"
                     "d873e065224901555fb8821590a33bacc61e39701cf9b46bd"
                     "25bf5f0595bbe24655141438e7a100b"), sig.hex()
assert m.ed25519_verify(pub, b"", sig)
assert not m.ed25519_verify(pub, b"tampered", sig)
bad = bytearray(sig); bad[10] ^= 1
assert not m.ed25519_verify(pub, b"", bytes(bad))

created = m.create_user("chris-test", "correct horse battery", "21-plus")
assert created["totp_secret"] and len(created["recovery_codes"]) == 8
assert created["role"] == "admin", created  # account #1 is admin

# --- Timestamps present, parseable, ordered; schema version ---
assert created["created_at"].endswith("Z") and "T" in created["created_at"]
assert created["schema_version"] == m.SCHEMA_VERSION
conn = m.db()
row = conn.execute("SELECT * FROM users WHERE username='chris-test'").fetchone()
for col in ("created_at_iso", "totp_enrolled_at_iso",
            "recovery_generated_at_iso", "password_changed_at_iso"):
    assert row[col] and row[col].endswith("Z"), (col, row[col])
    time.strptime(row[col], "%Y-%m-%dT%H:%M:%SZ")
assert row["created_at_iso"] == created["created_at"]
meta = conn.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()
assert int(meta[0]) == m.SCHEMA_VERSION
rec = conn.execute("SELECT generated_at_iso FROM recovery_codes LIMIT 1").fetchone()
assert rec[0] and rec[0].endswith("Z")
conn.close()

login = m.authenticate("chris-test", "correct horse battery")
assert login and login["assurance"] == 35, login

code = m.totp_code(created["totp_secret"])
login2 = m.authenticate("chris-test", "correct horse battery", totp=code)
assert login2 and login2["assurance"] == 70, login2

assert m.authenticate("chris-test", "wrong password here") is None

user, session = m.session_user(login2["token"])
assert user["username"] == "chris-test"
beat = m.claims_packet(user, "beatstorm", session["factors"], ["openid"])
persona = m.claims_packet(user, "persona", session["factors"], ["openid"])
assert beat["payload"]["claims"]["sub"] != persona["payload"]["claims"]["sub"]
assert beat["signature"]["alg"] == "ed25519"
assert beat["signature"]["kid"] == m.KEY_ID
assert m.verify_claims_packet(beat)
tampered = dict(beat)
tampered["payload"] = dict(beat["payload"])
tampered["payload"]["claims"] = dict(beat["payload"]["claims"],
                                     assurance=100)
assert not m.verify_claims_packet(tampered)
claims = beat["payload"]["claims"]
assert claims["account_created_at"] == created["created_at"]
assert claims["email_verified_at"] is None
assert claims["schema_version"] == m.SCHEMA_VERSION
assert beat["packet_id"].startswith("sha256:")
assert beat["producer"]["fingerprint"].startswith("sha256:")
info = m.public_key_info()
assert info["alg"] == "ed25519" and info["kid"] == m.KEY_ID
assert bytes.fromhex(info["public_key_hex"]) == m.PUBLIC_KEY

# --- return_to allowlist ---
assert m.valid_return_to("http://127.0.0.1:8790/callback")
assert m.valid_return_to("http://localhost:3000/x")
assert m.valid_return_to("https://listen.omni.us.org/auth")
assert m.valid_return_to("https://omni.us.org/")
assert not m.valid_return_to("https://evil.example.com/")
assert not m.valid_return_to("https://omni.us.org.evil.com/")
assert not m.valid_return_to("javascript:alert(1)")
assert not m.valid_return_to("//evil.com/x")
assert not m.valid_return_to("")

# --- One-time login code: exchange, single-use, app binding, expiry ---
lc = m.issue_login_code(user["id"], "persona", session["factors"])
packet = m.exchange_login_code(lc, "persona")
assert packet and m.verify_claims_packet(packet)
assert packet["payload"]["claims"]["aud"] == "persona"
assert m.exchange_login_code(lc, "persona") is None  # single-use
lc2 = m.issue_login_code(user["id"], "persona", session["factors"])
assert m.exchange_login_code(lc2, "beatstorm") is None  # wrong app burns it
assert m.exchange_login_code(lc2, "persona") is None
lc3 = m.issue_login_code(user["id"], "persona", session["factors"])
conn = m.db()
conn.execute("UPDATE login_codes SET expires_at=? WHERE code_hash=?",
             (int(time.time()) - 1, m.sha256_hex(lc3.encode())))
conn.commit(); conn.close()
assert m.exchange_login_code(lc3, "persona") is None  # expired

# --- Rate limiting: 5 failures lock the account ---
m.create_user("victim", "another good password", "unknown")
for _ in range(5):
    assert m.authenticate("victim", "wrong wrong wrong",
                          ip="203.0.113.9") is None
try:
    m.authenticate("victim", "another good password", ip="203.0.113.9")
    raise AssertionError("rate limit did not trigger")
except m.RateLimited as exc:
    assert exc.retry_after > 0

# --- Legacy 310k PBKDF2 hash verifies and upgrades on login ---
conn = m.db()
salt = bytes.fromhex("00" * 16)
legacy = hashlib.pbkdf2_hmac("sha256", b"legacy password ok", salt,
                             310_000).hex()
conn.execute("UPDATE users SET password_hash=?, salt=? WHERE username=?",
             (legacy, salt.hex(), "victim"))
conn.execute("DELETE FROM login_attempts WHERE username='victim'")
conn.commit(); conn.close()
up = m.authenticate("victim", "legacy password ok", ip="203.0.113.10")
assert up, "legacy hash login failed"
conn = m.db()
stored = conn.execute("SELECT password_hash FROM users WHERE"
                      " username='victim'").fetchone()[0]
conn.close()
assert stored.startswith(("pbkdf2-sha256$600000$", "$argon2")), stored[:20]

# Recovery code works once.
rec_login = m.authenticate("chris-test", "correct horse battery",
                           recovery_code=created["recovery_codes"][0])
assert rec_login and "recovery_code" in rec_login["factors"]
rec2 = m.authenticate("chris-test", "correct horse battery",
                      recovery_code=created["recovery_codes"][0])
assert rec2 and "recovery_code" not in rec2["factors"]

# Audit chain links, monotonic seq, timestamps present.
conn = m.db()
rows = conn.execute("SELECT * FROM audit ORDER BY seq").fetchall()
assert len(rows) >= 4
for prev, cur in zip(rows, rows[1:]):
    assert cur["prev_hash"] == prev["hash"]
    assert cur["seq"] > prev["seq"]
for r in rows:
    assert r["at_iso"] and r["at_iso"].endswith("Z")
    assert r["at_iso"] == m.iso_of(r["at"])
conn.close()
status = m.status_report()
assert status["audit_chain_valid"] and status["mock_signatures"] is False
assert status["schema_version"] == m.SCHEMA_VERSION
assert status["server_time_utc"].endswith("Z")

# --- Multiple verified emails (cap 3), stubbed SMTP ---
sent = []
m.send_email = lambda to, subject, text: sent.append((to, text))
def verify_email(addr):
    m.start_email_verification("chris-test", addr)
    link = [t for to, t in sent if to == addr][-1]
    assert created["anti_phishing_phrase"] in link
    assert "NEVER ask for your password" in link
    token = link.split("token=")[1].split()[0]
    result = m.finish_email_verification(token)
    assert result and result["verified_at"].endswith("Z"), result
    assert m.finish_email_verification(token) is None  # single-use
    return result
verify_email("chris@provider-one.com")
verify_email("chris@provider-two.net")
verify_email("chris@provider-one.com".replace("chris@", "other@"))
listing = m.list_emails("chris-test")
assert len(listing["verified"]) == 3, listing
assert listing["verified"][0]["primary"] is True
assert all(v["verified_at"].endswith("Z") for v in listing["verified"])
try:
    m.start_email_verification("chris-test", "fourth@provider-three.org")
    raise AssertionError("cap of 3 not enforced")
except ValueError:
    pass
# Assurance: 2 distinct domains -> +10; claims carry count, no raw emails.
points, reasons, count, primary_at = m.email_assurance("chris-test")
assert (points, count) == (10, 3), (points, count)
pkt = m.claims_packet(user, "persona", ["password"], ["openid"])
assert pkt["payload"]["claims"]["email_verified_count"] == 3
assert pkt["payload"]["claims"]["assurance"] == 45  # 35 + 10
assert pkt["payload"]["claims"]["email_verified_at"] == primary_at
assert "provider-one" not in str(pkt) and "@" not in str(
    pkt["payload"]["claims"])
# Removal step-up: wrong password refused; correct password+TOTP works.
try:
    m.remove_email("chris-test", "other@provider-one.com",
                   "wrong password", m.totp_code(created["totp_secret"]))
    raise AssertionError("step-up not enforced")
except ValueError:
    pass
m.remove_email("chris-test", "chris@provider-one.com",
               "correct horse battery",
               m.totp_code(created["totp_secret"]))
listing = m.list_emails("chris-test")
assert len(listing["verified"]) == 2
assert listing["verified"][0]["primary"] is True  # promoted oldest
m.set_primary_email("chris-test", "other@provider-one.com")
listing = m.list_emails("chris-test")
assert [v["email"] for v in listing["verified"] if v["primary"]] == \
    ["other@provider-one.com"]
m.remove_email("chris-test", "chris@provider-two.net",
               "correct horse battery",
               m.totp_code(created["totp_secret"]))
try:
    m.remove_email("chris-test", "other@provider-one.com",
                   "correct horse battery",
                   m.totp_code(created["totp_secret"]))
    raise AssertionError("last-email removal not refused")
except ValueError:
    pass

# --- Public URL for emailed links (2026-12-28 loopback-link bug):
# deployed instance emailed http://127.0.0.1:8791 links. Env wins,
# allowlisted Host is fallback, spoofed Host refuses, stale saved
# base_url in smtp settings is ignored. ---
_saved_public_env = {k: os.environ.get(k) for k in
                     ("MAXIVISOR_PUBLIC_URL", "MAXIVISOR_BASE_URL")}
try:
    for k in _saved_public_env:
        os.environ.pop(k, None)
    assert m.public_base_url("auth.omni.us.org", "https") == \
        "https://auth.omni.us.org"
    assert m.public_base_url("auth.omni.us.org", "http") == \
        "https://auth.omni.us.org"  # never downgrade auth links
    assert m.public_base_url("localhost:8791") == \
        "http://localhost:8791"
    assert m.public_base_url("127.0.0.1:8791") == \
        "http://127.0.0.1:8791"
    assert m.public_base_url() == "http://127.0.0.1:%d" % m.PORT
    for spoof in ("evil.example.com", "auth.omni.us.org.evil.com",
                  "auth.omni.us.org@evil.com", "auth.omni.us.org:8443",
                  "", "evil.com:8791"):
        try:
            m.public_base_url(spoof, "https")
            raise AssertionError(("spoofed host accepted", spoof))
        except ValueError:
            pass
    # Env set: wins over any Host; body has public URL, no loopback.
    os.environ["MAXIVISOR_PUBLIC_URL"] = "https://auth.omni.us.org"
    assert m.public_base_url("evil.example.com") == \
        "https://auth.omni.us.org"
    # Stale loopback base_url persisted by older builds is dropped.
    import json as _json_pub
    m.SMTP_FILE.write_text(_json_pub.dumps(
        {"host": "smtp.example.com", "port": 465,
         "username": "welcome@omni.us.org", "password": "x",
         "from": "welcome@omni.us.org",
         "base_url": "http://127.0.0.1:8791"}))
    assert "base_url" not in m.smtp_settings()
    m.start_email_verification("chris-test", "public@provider-nine.org",
                               request_host="evil.example.com")
    body = [t for to, t in sent
            if to == "public@provider-nine.org"][-1]
    assert "https://auth.omni.us.org/verify-email?token=" in body
    assert "link must start with https://auth.omni.us.org" in body
    assert "127.0.0.1" not in body, body
    # Env unset + allowlisted Host: link uses the public host.
    os.environ.pop("MAXIVISOR_PUBLIC_URL")
    m.start_email_verification("chris-test", "hosted@provider-nine.org",
                               request_host="auth.omni.us.org",
                               forwarded_proto="https")
    body = [t for to, t in sent
            if to == "hosted@provider-nine.org"][-1]
    assert "https://auth.omni.us.org/verify-email?token=" in body
    assert "127.0.0.1" not in body, body
    # Env unset + spoofed Host: refuses, sends nothing.
    sent_before = len(sent)
    try:
        m.start_email_verification("chris-test",
                                   "spoof@provider-nine.org",
                                   request_host="evil.example.com",
                                   forwarded_proto="https")
        raise AssertionError("spoofed Host emailed a link")
    except ValueError as exc:
        assert "MAXIVISOR_PUBLIC_URL" in str(exc), exc
    assert len(sent) == sent_before
finally:
    for k, v in _saved_public_env.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v

# --- Password change + recovery regeneration (rolled into v0.3.0) ---
# Recovery codes are 12-char alphanumeric, grouped XXXX-XXXX-XXXX.
import re as _re
assert all(_re.fullmatch(r"[A-Za-z0-9]{4}-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}", c)
           for c in created["recovery_codes"])
totp_now = lambda: m.totp_code(created["totp_secret"])
# Policy: too short / same-as-current / wrong current / bad TOTP refused.
for args in [("correct horse battery", "short", totp_now()),
             ("correct horse battery", "correct horse battery", totp_now()),
             ("wrong current pw", "a brand new password", totp_now()),
             ("correct horse battery", "a brand new password", "000000")]:
    try:
        m.change_password("chris-test", *args)
        raise AssertionError("password change should have been refused")
    except ValueError:
        pass
# Two live sessions; changing password kills the other, keeps current.
sess_a = m.authenticate("chris-test", "correct horse battery", totp=totp_now())
sess_b = m.authenticate("chris-test", "correct horse battery", totp=totp_now())
before = m.db().execute("SELECT password_changed_at_iso FROM users"
                        " WHERE username='chris-test'").fetchone()[0]
time.sleep(1.1)  # timestamps are second-resolution
changed = m.change_password("chris-test", "correct horse battery",
                            "a brand new password", totp=totp_now(),
                            current_token=sess_a["token"])
assert changed["ok"] and changed["password_changed_at"].endswith("Z")
assert changed["password_changed_at"] > before
assert changed["other_sessions_invalidated"] >= 1
assert m.session_user(sess_a["token"])[0] is not None   # current kept
assert m.session_user(sess_b["token"])[0] is None       # other killed
assert m.authenticate("chris-test", "correct horse battery") is None
assert m.authenticate("chris-test", "a brand new password",
                      totp=totp_now())
# Recovery regen: step-up enforced, old codes die, new codes work once.
try:
    m.regenerate_recovery_codes("chris-test", "a brand new password",
                                totp="000000")
    raise AssertionError("regen step-up not enforced")
except ValueError:
    pass
regen = m.regenerate_recovery_codes("chris-test",
                                    "a brand new password",
                                    totp=totp_now())
assert regen["ok"] and len(regen["recovery_codes"]) == 8
assert regen["recovery_generated_at"].endswith("Z")
assert all(_re.fullmatch(r"[A-Za-z0-9]{4}-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}", c)
           for c in regen["recovery_codes"])
old = m.authenticate("chris-test", "a brand new password",
                     recovery_code=created["recovery_codes"][1])
assert old and "recovery_code" not in old["factors"]  # old invalidated
new = m.authenticate("chris-test", "a brand new password",
                     recovery_code=regen["recovery_codes"][0])
assert new and "recovery_code" in new["factors"]
again = m.authenticate("chris-test", "a brand new password",
                       recovery_code=regen["recovery_codes"][0])
assert again and "recovery_code" not in again["factors"]  # single-use
conn = m.db()
events = [r[0] for r in conn.execute("SELECT event FROM audit")]
assert "password.changed" in events and "recovery.regenerated" in events
assert "password.change_denied" in events
row = conn.execute("SELECT password_changed_at_iso,"
                   " recovery_generated_at_iso FROM users"
                   " WHERE username='chris-test'").fetchone()
assert row[0] == changed["password_changed_at"]
assert row[1] == regen["recovery_generated_at"]
conn.close()
assert m.status_report()["audit_chain_valid"]

# --- Roles + server-side gating + admin account list ---
# Later accounts are plain users with zero admin permissions.
conn = m.db()
roles = dict(conn.execute("SELECT username, role FROM users").fetchall())
conn.close()
assert roles["chris-test"] == "admin", roles
assert roles["victim"] == "user", roles
regular = m.create_user("regular", "regular password ok", "18-plus")
assert regular["role"] == "user", regular
assert m.authenticate("regular", "regular password ok")["role"] == "user"
assert m.authenticate("chris-test", "a brand new password",
                      totp=totp_now())["role"] == "admin"
# Claims carry the role.
reg_user, reg_sess = m.session_user(
    m.authenticate("regular", "regular password ok")["token"])
assert reg_user["role"] == "user"
reg_pkt = m.claims_packet(reg_user, "persona", ["password"], ["openid"])
assert reg_pkt["payload"]["claims"]["role"] == "user"
assert beat["payload"]["claims"]["role"] == "admin"

# Legacy DB (no role column): earliest account promoted to admin,
# everyone else stays user. Simulated pre-v4 database.
import sqlite3 as _sqlite3
legacy_db = tmp / "legacy.sqlite3"
lc_conn = _sqlite3.connect(legacy_db)
lc_conn.execute("CREATE TABLE users(id TEXT PRIMARY KEY,"
                " username TEXT UNIQUE NOT NULL,"
                " password_hash TEXT NOT NULL, salt TEXT NOT NULL,"
                " totp_secret TEXT,"
                " age_band TEXT NOT NULL DEFAULT 'unknown',"
                " standing TEXT NOT NULL DEFAULT 'good',"
                " created_at INTEGER NOT NULL)")
lc_conn.execute("INSERT INTO users VALUES('usr_a','first-ever','x','00',"
                "'SECRET','21-plus','good',1700000000)")
lc_conn.execute("INSERT INTO users VALUES('usr_b','second','x','00',"
                "'SECRET','unknown','good',1700000100)")
lc_conn.commit(); lc_conn.close()
saved_db_path = m.DB_PATH
m.DB_PATH = legacy_db
conn = m.db()
legacy_roles = dict(conn.execute(
    "SELECT username, role FROM users").fetchall())
conn.close()
m.DB_PATH = saved_db_path
assert legacy_roles == {"first-ever": "admin", "second": "user"}, \
    legacy_roles

# HTTP gating matrix against a live server on an ephemeral port.
import http.client
import json as _json
import threading
from http.server import ThreadingHTTPServer
server = ThreadingHTTPServer(("127.0.0.1", 0), m.Handler)
port = server.server_address[1]
threading.Thread(target=server.serve_forever, daemon=True).start()

def http_req(method, path, body=None, token=None, cookie=None, extra_headers=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    headers = {"Content-Type": "application/json"}
    if extra_headers:
        headers.update(extra_headers)
    if token:
        headers["Authorization"] = "Bearer " + token
    if cookie:
        headers["Cookie"] = "maxivisor_session=" + cookie
    c.request(method, path,
              _json.dumps(body) if body is not None else None, headers)
    r = c.getresponse()
    raw = r.read().decode()
    c.close()
    try:
        return r.status, _json.loads(raw), raw
    except Exception:
        return r.status, {}, raw

try:
    # Unauthenticated page: only login + create account + status.
    status, _, page = http_req("GET", "/")
    assert status == 200
    assert "Create account" in page and "Log in" in page
    assert "Create test user" not in page
    for hidden in ("Claims packet", "Admin tools", "All accounts",
                   "List all accounts", "Maxivisor updates",
                   "Email verification settings", "Verified emails",
                   "Change password", "Recovery codes",
                   "smtp.migadu.com", "welcome@omni.us.org"):
        assert hidden not in page, ("unauth page leaks", hidden)
    # Unauthenticated endpoints: 401 across account + admin surface.
    for method, path, body in [
            ("GET", "/claims?service=persona", None),
            ("GET", "/email/list", None),
            ("GET", "/account/security", None),
            ("GET", "/admin/accounts", None),
            ("POST", "/email/settings", {}),
            ("POST", "/email/test", {"to": "x@example.com"}),
            ("POST", "/update/check", {}),
            ("POST", "/update/install", {"path": "/nope.zip"}),
            ("POST", "/update/remote/check", {}),
            ("POST", "/update/remote/start", {}),
            ("POST", "/update/remote/install", {"code": "000000"}),
            ("POST", "/email/send-verification",
             {"email": "x@example.com"}),
            ("POST", "/email/remove", {"email": "x@example.com"}),
            ("POST", "/email/primary", {"email": "x@example.com"}),
            ("POST", "/account/change-password", {}),
            ("POST", "/account/recovery-codes/regenerate", {}),
            ("POST", "/logout", {})]:
        status, _, _ = http_req(method, path, body)
        assert status == 401, (method, path, status)

    # Plain user: account tools work for self, admin tools 403.
    status, reg_login, _ = http_req(
        "POST", "/login",
        {"username": "regular", "password": "regular password ok"})
    assert status == 200 and reg_login["role"] == "user", reg_login
    reg_token = reg_login["token"]
    for method, path, body in [
            ("GET", "/admin/accounts", None),
            ("POST", "/email/settings",
             {"host": "evil.example.com"}),
            ("POST", "/email/test", {"to": "x@example.com"}),
            ("POST", "/update/check", {}),
            ("POST", "/update/install", {"path": "/nope.zip"}),
            ("POST", "/update/remote/check", {}),
            ("POST", "/update/remote/start", {}),
            ("POST", "/update/remote/install", {"code": "000000"})]:
        status, _, _ = http_req(method, path, body, token=reg_token)
        assert status == 403, (method, path, status)
    # Own-account only: claims for self OK, for someone else 403;
    # body naming another username refused.
    status, pkt, _ = http_req("GET", "/claims?service=persona",
                              token=reg_token)
    assert status == 200
    assert pkt["payload"]["claims"]["role"] == "user"
    status, _, _ = http_req(
        "GET", "/claims?service=persona&username=chris-test",
        token=reg_token)
    assert status == 403
    status, _, _ = http_req(
        "POST", "/account/change-password",
        {"username": "chris-test", "current_password": "x",
         "new_password": "y" * 12}, token=reg_token)
    assert status == 403
    status, sec, _ = http_req("GET", "/account/security",
                              token=reg_token)
    assert status == 200 and sec["username"] == "regular"
    assert sec["role"] == "user"
    status, emails, _ = http_req("GET", "/email/list", token=reg_token)
    assert status == 200 and emails["verified"] == []
    # Emailed-link Host handling over HTTP: spoofed Host refused
    # (400, no mail); allowlisted auth Host gets public link.
    os.environ.pop("MAXIVISOR_PUBLIC_URL", None)
    os.environ.pop("MAXIVISOR_BASE_URL", None)
    sent_before = len(sent)
    status, err, _ = http_req(
        "POST", "/email/send-verification",
        {"email": "http-spoof@provider-nine.org"}, token=reg_token,
        extra_headers={"Host": "evil.example.com",
                        "X-Forwarded-Proto": "https"})
    assert status == 400, (status, err)
    assert len(sent) == sent_before
    status, ok, _ = http_req(
        "POST", "/email/send-verification",
        {"email": "http-auth@provider-nine.org"}, token=reg_token,
        extra_headers={"Host": "auth.omni.us.org",
                        "X-Forwarded-Proto": "https"})
    assert status == 200 and ok["sent"], (status, ok)
    body = [t for to, t in sent
            if to == "http-auth@provider-nine.org"][-1]
    assert "https://auth.omni.us.org/verify-email?token=" in body
    assert "127.0.0.1" not in body, body
    # User page (cookie session): account sections, no admin/SMTP.
    status, _, page = http_req("GET", "/", cookie=reg_token)
    assert status == 200
    for shown in ("Claims packet", "Verified emails",
                  "Change password", "Recovery codes",
                  "Logged in as", "regular", "(user)"):
        assert shown in page, ("user page missing", shown)
    for hidden in ("Admin tools", "All accounts", "Maxivisor updates",
                   "Email verification settings", "smtp.migadu.com",
                   "welcome@omni.us.org", "Create account"):
        assert hidden not in page, ("user page leaks", hidden)

    # Admin: everything allowed, account list complete + secret-free.
    status, adm_login, _ = http_req(
        "POST", "/login",
        {"username": "chris-test", "password": "a brand new password",
         "totp": totp_now()})
    assert status == 200 and adm_login["role"] == "admin", adm_login
    adm_token = adm_login["token"]
    status, upd, _ = http_req("POST", "/update/check", {},
                              token=adm_token)
    assert status == 200 and upd["current"] == m.VERSION, upd
    status, _, _ = http_req("POST", "/update/install",
                            {"path": "/nope.zip"}, token=adm_token)
    assert status == 400  # past the gate; zip simply missing
    status, saved, _ = http_req(
        "POST", "/email/settings",
        {"host": "smtp.example.com", "username": "admin@example.com",
         "from": "admin@example.com"}, token=adm_token)
    assert status == 200 and saved["username"] == "admin@example.com"
    status, sent_test, _ = http_req(
        "POST", "/email/test", {"to": "x@example.com"},
        token=adm_token)
    assert status == 200 and sent_test["ok"]
    status, roster, raw = http_req("GET", "/admin/accounts",
                                   token=adm_token)
    assert status == 200, roster
    assert roster["account_count"] == 3, roster
    names = [a["username"] for a in roster["accounts"]]
    assert names[0] == "chris-test", names  # earliest first = #1
    assert set(names) == {"chris-test", "victim", "regular"}
    first = roster["accounts"][0]
    assert first["role"] == "admin"
    assert first["created_at"].endswith("Z")
    assert first["email_verified_count"] == 1  # after removals above
    assert first["totp_enrolled"] is True
    assert first["last_login_at"] and \
        first["last_login_at"].endswith("Z")
    for acct in roster["accounts"]:
        assert set(acct) == {"username", "role", "created_at",
                             "age_band", "standing",
                             "email_verified_count", "totp_enrolled",
                             "last_login_at"}, acct
    for secret in ('"password_hash"', '"totp_secret"',
                   '"recovery_codes"', '"anti_phishing_phrase"',
                   created["totp_secret"],
                   "provider-one.com", "@"):
        assert secret not in raw, ("roster leaks", secret)
    conn = m.db()
    events = [r[0] for r in conn.execute("SELECT event FROM audit")]
    conn.close()
    assert "admin.accounts_listed" in events
    assert "admin.denied" in events
    # Admin page shows admin tools with current SMTP values.
    status, _, page = http_req("GET", "/", cookie=adm_token)
    assert status == 200
    for shown in ("Admin tools", "All accounts", "List all accounts",
                  "Maxivisor updates", "Email verification settings",
                  "smtp.example.com", "admin@example.com",
                  "(admin)"):
        assert shown in page, ("admin page missing", shown)
    # Regular user still cannot see the new SMTP values.
    status, _, page = http_req("GET", "/", cookie=reg_token)
    assert "smtp.example.com" not in page
    assert "admin@example.com" not in page
    # Registration toggle: closed means no form, register refused.
    m.ALLOW_REGISTER = False
    try:
        status, _, page = http_req("GET", "/")
        assert "Registration is closed" in page
        status, _, _ = http_req(
            "POST", "/register",
            {"username": "latecomer", "password": "late password ok"})
        assert status == 403
    finally:
        m.ALLOW_REGISTER = True
    # Logout kills the session.
    status, _, _ = http_req("POST", "/logout", {}, token=reg_token)
    assert status == 200
    status, _, _ = http_req("GET", "/account/security",
                            token=reg_token)
    assert status == 401
finally:
    server.shutdown()
assert m.status_report()["audit_chain_valid"]


# --- Signed remote updater + emailed install code ---
# Test release keypair; pin its public half for the duration.
import io as _io
import json as _json2
import zipfile as _zipfile
rel_seed = bytes(range(32))
rel_pub = m.ed25519_public_key(rel_seed)
saved_pub_hex, saved_kid = m.RELEASE_PUBLIC_KEY_HEX, m.RELEASE_KID
m.RELEASE_PUBLIC_KEY_HEX = rel_pub.hex()
m.RELEASE_KID = "sha256:" + hashlib.sha256(rel_pub).hexdigest()

def make_release_zip(version):
    buf = _io.BytesIO()
    with _zipfile.ZipFile(buf, "w") as z:
        z.writestr("maxivisor-local/maxivisor.py",
                   'VERSION = "%s"\nprint("hi")\n' % version)
        z.writestr("maxivisor-local/FEATURES.md", "test features\n")
    return buf.getvalue()

def sign_doc(blob, version, filename, seed=rel_seed):
    digest = hashlib.sha256(blob).hexdigest()
    sig = m.ed25519_sign(
        seed, m.release_message(version, filename, digest))
    return {"alg": "ed25519", "kid": m.RELEASE_KID,
            "version": version, "filename": filename,
            "sha256": digest,
            "signature_b64": base64.b64encode(sig).decode()}

zip_name = "omnius-maxivisor-v0.3.1.zip"
good_blob = make_release_zip("0.3.1")
good_doc = sign_doc(good_blob, "0.3.1", zip_name)
assert m.verify_release_signature(good_doc, good_blob, "0.3.1")
for bad_doc, bad_blob, why in [
        (None, good_blob, "unsigned"),
        ({}, good_blob, "empty sig doc"),
        (dict(good_doc, kid="sha256:" + "0" * 64), good_blob,
         "unknown kid"),
        (good_doc, good_blob + b"x", "tampered zip"),
        (sign_doc(good_blob, "0.3.1", zip_name, seed=bytes([9]) * 32),
         good_blob, "wrong key"),
        (dict(good_doc, version="0.3.2"), good_blob, "version swap")]:
    try:
        m.verify_release_signature(bad_doc, bad_blob, "0.3.1")
        raise AssertionError("accepted bad release: " + why)
    except ValueError:
        pass

# Mock GitHub: no live network. Fetch counts calls for rate limit.
release_doc = {
    "tag_name": "v0.3.1", "name": "Maxivisor v0.3.1",
    "html_url": "https://github.com/Cere-Tech/Omnius-Maxivisor/"
                "releases/tag/v0.3.1",
    "published_at": "2026-12-29T00:00:00Z",
    "assets": [
        {"name": zip_name, "size": len(good_blob),
         "browser_download_url":
             "https://github.com/Cere-Tech/Omnius-Maxivisor/"
             "releases/download/v0.3.1/" + zip_name},
        {"name": zip_name + ".sig.json", "size": 300,
         "browser_download_url":
             "https://github.com/Cere-Tech/Omnius-Maxivisor/"
             "releases/download/v0.3.1/" + zip_name + ".sig.json"}]}
fetch_calls = []
def mock_fetch(url, max_bytes, accept=None):
    fetch_calls.append(url)
    if url.endswith("/releases/latest"):
        return _json2.dumps(release_doc).encode()
    if url.endswith(".sig.json"):
        return _json2.dumps(good_doc).encode()
    if url.endswith(".zip"):
        return good_blob
    raise AssertionError("unexpected fetch " + url)

m._update_check_cache.update(at=0.0, result=None)
chk = m.check_remote_update(fetch=mock_fetch)
assert chk["update"]["version"] == "0.3.1" and chk["update"]["signed"]
assert chk["update"]["notes_url"].endswith("/v0.3.1")
n_calls = len(fetch_calls)
chk2 = m.check_remote_update(fetch=mock_fetch)  # rate-limited cache
assert chk2["cached"] and len(fetch_calls) == n_calls
# Same-version release is not an update.
same_doc = dict(release_doc, tag_name="v" + m.VERSION)
same_doc["assets"] = [dict(a, name=a["name"].replace(
    "0.3.1", m.VERSION)) for a in release_doc["assets"]]
def same_fetch(url, max_bytes, accept=None):
    return _json2.dumps(same_doc).encode()
assert m.check_remote_update(fetch=same_fetch,
                             force=True)["update"] is None
# Host allowlist refuses non-GitHub / non-HTTPS before any network.
for bad_url in ("https://evil.example.com/x.zip",
                "http://github.com/x.zip"):
    try:
        m._https_fetch(bad_url, 1024)
        raise AssertionError("fetched bad url " + bad_url)
    except ValueError:
        pass

# Emailed install code: stub SMTP, capture the code from the email.
sent_mail = []
saved_send_email = m.send_email
m.send_email = lambda to, subject, text: sent_mail.append(
    (to, subject, text))
try:
    # Admin chris-test has a verified primary email from earlier
    # tests; wrong password step-up is refused before any email.
    try:
        m.start_remote_update("chris-test", "wrong password here",
                              totp=totp_now())
        raise AssertionError("step-up bypassed")
    except ValueError:
        pass
    assert not sent_mail
    started = m.start_remote_update(
        "chris-test", "a brand new password", totp=totp_now())
    assert started["ok"] and "@" in started["code_sent_to"]
    assert "***@" in started["code_sent_to"]  # masked in response
    assert len(sent_mail) == 1
    import re as _re2
    code = _re2.search(r"\b(\d{6})\b", sent_mail[0][2]).group(1)
    # Plain user cannot start a remote install.
    try:
        m.start_remote_update("regular", "regular password ok")
        raise AssertionError("plain user started remote update")
    except ValueError:
        pass
    # Wrong code rejected (and counts as an attempt).
    try:
        m.install_remote_update("chris-test", "000000"
                                if code != "000000" else "111111",
                                fetch=mock_fetch)
        raise AssertionError("wrong code accepted")
    except ValueError:
        pass
    # Correct code installs into a /tmp harness; data preserved.
    harness = tmp / "harness"
    (harness / "data").mkdir(parents=True)
    (harness / "maxivisor.py").write_text(
        'VERSION = "%s"\n' % m.VERSION)
    (harness / "data" / "keep.txt").write_text("precious")
    result = m.install_remote_update(
        "chris-test", code, fetch=mock_fetch,
        root=harness, data=harness / "data")
    assert result["version"] == "0.3.1", result
    assert 'VERSION = "0.3.1"' in \
        (harness / "maxivisor.py").read_text()
    assert (harness / "data" / "keep.txt").read_text() == "precious"
    assert list((harness / "data" / "backups").glob(
        "pre-update-*.zip"))
    # Code is single-use: replay refused.
    try:
        m.install_remote_update("chris-test", code, fetch=mock_fetch,
                                root=harness, data=harness / "data")
        raise AssertionError("code replay accepted")
    except ValueError:
        pass
    # Expired code refused.
    m.start_remote_update("chris-test", "a brand new password",
                          totp=totp_now())
    code2 = _re2.search(r"\b(\d{6})\b", sent_mail[-1][2]).group(1)
    conn = m.db()
    conn.execute("UPDATE update_codes SET expires=? WHERE used=0",
                 (int(time.time()) - 1,))
    conn.commit(); conn.close()
    try:
        m.install_remote_update("chris-test", code2,
                                fetch=mock_fetch)
        raise AssertionError("expired code accepted")
    except ValueError:
        pass
    # No verified email -> blocked with a clear message.
    noemail = m.create_user("noemail-admin2", "no email password",
                            "21-plus")
    conn = m.db()
    conn.execute("UPDATE users SET role='admin' WHERE "
                 "username='noemail-admin2'")
    conn.commit(); conn.close()
    try:
        m.start_remote_update(
            "noemail-admin2", "no email password",
            totp=m.totp_code(noemail["totp_secret"]))
        raise AssertionError("no-email admin not blocked")
    except ValueError as exc:
        assert "verify an email" in str(exc), exc
    # Unsigned release refused even with a valid code.
    unsigned_doc = dict(release_doc)
    unsigned_doc["assets"] = release_doc["assets"][:1]
    def unsigned_fetch(url, max_bytes, accept=None):
        if url.endswith("/releases/latest"):
            return _json2.dumps(unsigned_doc).encode()
        return good_blob
    m.start_remote_update("chris-test", "a brand new password",
                          totp=totp_now())
    code3 = _re2.search(r"\b(\d{6})\b", sent_mail[-1][2]).group(1)
    try:
        m.install_remote_update("chris-test", code3,
                                fetch=unsigned_fetch,
                                root=harness, data=harness / "data")
        raise AssertionError("unsigned release installed")
    except ValueError as exc:
        assert "unsigned" in str(exc), exc
finally:
    m.send_email = saved_send_email
    m.RELEASE_PUBLIC_KEY_HEX = saved_pub_hex
    m.RELEASE_KID = saved_kid
    m._update_check_cache.update(at=0.0, result=None)
conn = m.db()
events = [r[0] for r in conn.execute("SELECT event FROM audit")]
conn.close()
for ev in ("update.remote_checked", "update.remote_code_sent",
           "update.remote_code_verified", "update.remote_installed",
           "update.remote_rejected", "update.remote_denied"):
    assert ev in events, ev
assert m.status_report()["audit_chain_valid"]

# --- Regression: rendered page JS must parse (2026-12-28 dead-buttons
# bug: a literal newline inside a JS string in regenRecovery killed
# the whole <script> block; every button on the page was dead). ---
import re as _re
import subprocess as _sp

def _check_page_js(html_text, label):
    scripts = _re.findall(r"<script>(.*?)</script>", html_text, _re.DOTALL)
    assert scripts, (label, "no script block")
    for js in scripts:
        # No single-quoted JS string may span lines (the exact bug).
        for line in js.splitlines():
            assert line.count("'") % 2 == 0 or "\\'" in line, \
                (label, "unbalanced quotes / literal newline in JS "
                        "string", line)
        node = shutil.which("node")
        if node:
            f = tmp / "page-check.js"
            f.write_text(js)
            r = _sp.run([node, "--check", str(f)],
                        capture_output=True, text=True)
            assert r.returncode == 0, (label, r.stderr)
        else:
            print("WARNING: node not found; JS syntax check skipped "
                  "for", label)

_check_page_js(m.render_page(None), "unauth page")
_check_page_js(m.render_page({"username": "plainuser",
                              "role": "user"}), "user page")
_check_page_js(m.render_page({"username": "boss",
                              "role": "admin"}), "admin page")
_check_page_js(m.LOGIN_PAGE.replace("__VERSION__", m.VERSION)
               .replace("__APP__", "testapp"), "login page")

shutil.rmtree(tmp)
print("maxivisor tests: ALL PASS")
