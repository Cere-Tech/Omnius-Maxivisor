#!/usr/bin/env python3
"""Sign a Maxivisor release zip with the offline release key.

Usage:
    python3 tools/sign_release.py <zip> [--key PATH] [--version X.Y.Z]

Writes <zip>.sig.json beside the zip:
    {"alg": "ed25519", "kid": "sha256:...", "version": "X.Y.Z",
     "filename": "...zip", "sha256": "...", "signature_b64": "...",
     "signed_at": "UTC ISO-8601"}

The private release key NEVER lives in this repo, in the zip, on
GitHub, or on the server. Default key path:
    ~/workspace/omnius-platform/release-keys/maxivisor-release-key.bin
(override with --key or MAXIVISOR_RELEASE_KEY). The matching public
key is pinned in maxivisor.py (RELEASE_PUBLIC_KEY_HEX); installed
instances refuse any update whose signature does not verify against
that pinned key, so a compromised GitHub repo alone cannot push code.

Self-contained (stdlib only); the Ed25519 code mirrors maxivisor.py.
"""
import argparse
import base64
import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path

# --- Ed25519 (RFC 8032), mirrors maxivisor.py -----------------------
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


def _ed_hint(m):
    return int.from_bytes(hashlib.sha512(m).digest(), "little")


def _clamped(seed):
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= (1 << 254)
    return h, a


def ed25519_public_key(seed: bytes) -> bytes:
    _h, a = _clamped(seed)
    return _ed_encode_point(_ed_mul(_ED_B, a))


def ed25519_sign(seed: bytes, msg: bytes) -> bytes:
    h, a = _clamped(seed)
    pub = _ed_encode_point(_ed_mul(_ED_B, a))
    r = _ed_hint(h[32:] + msg) % _ED_L
    R = _ed_encode_point(_ed_mul(_ED_B, r))
    S = (r + _ed_hint(R + pub + msg) * a) % _ED_L
    return R + S.to_bytes(32, "little")


def release_message(version: str, filename: str, sha256_hex: str) -> bytes:
    """Canonical bytes that get signed. Must match maxivisor.py."""
    return ("omnius-maxivisor-release/1\n%s\n%s\n%s"
            % (version, filename, sha256_hex)).encode()


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("zip", help="release zip to sign")
    ap.add_argument("--key", default=os.environ.get(
        "MAXIVISOR_RELEASE_KEY",
        str(Path.home() / "workspace" / "omnius-platform"
            / "release-keys" / "maxivisor-release-key.bin")))
    ap.add_argument("--version", default=None,
                    help="default: parsed from the zip filename")
    args = ap.parse_args(argv)

    zip_path = Path(args.zip)
    if not zip_path.is_file():
        print("error: zip not found:", zip_path, file=sys.stderr)
        return 2
    version = args.version
    if not version:
        m = re.search(r"-v(\d+\.\d+\.\d+)\.zip$", zip_path.name)
        if not m:
            print("error: cannot parse version from filename; "
                  "pass --version", file=sys.stderr)
            return 2
        version = m.group(1)
    key_path = Path(args.key).expanduser()
    if not key_path.is_file():
        print("error: release key not found at", key_path,
              "\nThe private release key is kept offline (never in "
              "the repo/zip/GitHub/server).", file=sys.stderr)
        return 2
    seed = key_path.read_bytes()
    if len(seed) != 32:
        print("error: release key must be 32 bytes, got", len(seed),
              file=sys.stderr)
        return 2

    data = zip_path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    pub = ed25519_public_key(seed)
    kid = "sha256:" + hashlib.sha256(pub).hexdigest()
    sig = ed25519_sign(seed, release_message(version, zip_path.name,
                                             digest))
    doc = {
        "alg": "ed25519",
        "kid": kid,
        "version": version,
        "filename": zip_path.name,
        "sha256": digest,
        "signature_b64": base64.b64encode(sig).decode(),
        "signed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                   time.gmtime()),
    }
    out = zip_path.with_name(zip_path.name + ".sig.json")
    out.write_text(json.dumps(doc, indent=2) + "\n")
    print("signed:", zip_path.name, "v" + version)
    print("sha256:", digest)
    print("kid:", kid)
    print("wrote:", out)
    print("Upload BOTH the zip and the .sig.json as GitHub release "
          "assets.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
