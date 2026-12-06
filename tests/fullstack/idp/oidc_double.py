#!/usr/bin/env python3
"""An OpenID Provider double for the full-stack E2E's IdP-groups leg.

The Control Plane takes an identity's SSH group membership only from ID tokens of its
configured IdP, so that leg needs an IdP whose users and groups the harness fixes. This
serves just what the Control Plane uses of one:

    GET  /.well-known/openid-configuration   discovery
    GET  /jwks                               the RS256 verification key
    GET  /authorize                          signs in the user named by login_hint at once
                                             and redirects back to the client with a code
    POST /token                              authorization_code with PKCE S256 only; the
                                             ID token echoes the nonce from /authorize
    GET  /mint?user=NAME                     an ID token for NAME as the body. Test-only:
                                             it stands in for the token a Dashboard
                                             sign-in presents to the REST API as a bearer
    GET  /mint-logout?user=NAME[&jti=J][&event=0]
                                             a back-channel logout token for NAME as the
                                             body. Test-only: a fresh jti unless one is
                                             given (jti=none omits it); event=0 leaves
                                             out the logout event

Every ID token carries iss, aud (the client id), sub, iat (now), exp, email,
email_verified and, for a user that has groups, the groups claim as an array. The users
and their groups are fixed below; dave asserts no groups claim at all. kelvin's verified
address spells kate's with U+212A KELVIN SIGN, which a Control Plane must refuse rather
than fold onto kate.

/authorize and /token refuse anything a real provider would: an unknown client, a
redirect URI other than the registered one, a code challenge method other than S256, a
reused or expired code, a wrong client secret, and a verifier that does not hash to the
challenge.

The signing key is generated at start with the openssl command line, so this needs only
the Python standard library and openssl. One line per request is appended to LOG_FILE,
flushed before the response is sent; tokens and codes are never written to it.

Usage: oidc_double.py PORT CLIENT_ID CLIENT_SECRET REDIRECT_URI KEY_DIR LOG_FILE [ISSUER [BIND]]
       (listens on BIND, default 127.0.0.1; the issuer defaults to http://127.0.0.1:PORT)
"""

import base64
import datetime
import hashlib
import hmac
import http.server
import json
import os
import secrets
import subprocess
import sys
import threading
import time
import urllib.parse

DOMAIN = "fullstack.test"
USERS = {
    "alice": ["sre"],
    "mallory": ["sre", "contractors"],
    "bob": ["dev"],
    "carol": ["sre"],
    "dave": None,
    "erin": ["sre"],
    "kate": ["sre"],
    "kelvin": ["sre"],
}
EMAILS = {"kelvin": "\u212aate@" + DOMAIN}
LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout"
CODE_TTL_SECS = 60
TOKEN_TTL_SECS = 600


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


class Signer:
    """RS256 over an RSA key that openssl generates and holds in KEY_DIR."""

    def __init__(self, key_dir):
        os.makedirs(key_dir, exist_ok=True)
        self.key_path = os.path.join(key_dir, "idp-signing-key.pem")
        subprocess.run(
            ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
             "-out", self.key_path],
            check=True, capture_output=True,
        )
        modulus = subprocess.run(
            ["openssl", "rsa", "-in", self.key_path, "-noout", "-modulus"],
            check=True, capture_output=True, text=True,
        ).stdout.strip()
        n = bytes.fromhex(modulus.split("=", 1)[1])
        self.jwk = {
            "kty": "RSA",
            "use": "sig",
            "alg": "RS256",
            "kid": b64url(hashlib.sha256(n).digest()[:12]),
            "n": b64url(n),
            "e": b64url((65537).to_bytes(3, "big")),
        }

    def sign(self, claims):
        header = {"alg": "RS256", "typ": "JWT", "kid": self.jwk["kid"]}
        signing_input = (
            b64url(json.dumps(header, separators=(",", ":")).encode())
            + "."
            + b64url(json.dumps(claims, separators=(",", ":")).encode())
        )
        signature = subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", self.key_path],
            input=signing_input.encode("ascii"), check=True, capture_output=True,
        ).stdout
        return signing_input + "." + b64url(signature)


class RequestLog:
    def __init__(self, path):
        self._file = open(path, "a", buffering=1, encoding="utf-8")
        self._lock = threading.Lock()

    def record(self, method, path, status, note=""):
        stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        with self._lock:
            self._file.write(f"{stamp} {method} {path} => {status}{' ' + note if note else ''}\n")
            self._file.flush()


class Provider:
    def __init__(self, port, client_id, client_secret, redirect_uri, key_dir, issuer=None):
        self.issuer = issuer or f"http://127.0.0.1:{port}"
        self.client_id = client_id
        self.client_secret = client_secret
        self.redirect_uri = redirect_uri
        self.signer = Signer(key_dir)
        self.codes = {}
        self.codes_lock = threading.Lock()

    def discovery(self):
        return {
            "issuer": self.issuer,
            "authorization_endpoint": self.issuer + "/authorize",
            "token_endpoint": self.issuer + "/token",
            "jwks_uri": self.issuer + "/jwks",
            "response_types_supported": ["code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"],
            "code_challenge_methods_supported": ["S256"],
            "grant_types_supported": ["authorization_code"],
            "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic"],
            "scopes_supported": ["openid", "profile", "email"],
            "claims_supported": ["sub", "email", "email_verified", "groups"],
        }

    def id_token(self, user, nonce=None):
        now = int(time.time())
        claims = {
            "iss": self.issuer,
            "aud": self.client_id,
            "sub": "idp-subject-" + user,
            "iat": now,
            "exp": now + TOKEN_TTL_SECS,
            "email": EMAILS.get(user, f"{user}@{DOMAIN}"),
            "email_verified": True,
        }
        if USERS[user] is not None:
            claims["groups"] = list(USERS[user])
        if nonce is not None:
            claims["nonce"] = nonce
        return self.signer.sign(claims)

    def logout_token(self, user, jti, event):
        now = int(time.time())
        claims = {
            "iss": self.issuer,
            "aud": self.client_id,
            "sub": "idp-subject-" + user,
            "iat": now,
            "exp": now + TOKEN_TTL_SECS,
            "email": EMAILS.get(user, f"{user}@{DOMAIN}"),
            "email_verified": True,
            "sid": "sid-" + user,
        }
        if jti != "none":
            claims["jti"] = jti or secrets.token_urlsafe(16)
        if event:
            claims["events"] = {LOGOUT_EVENT: {}}
        return self.signer.sign(claims)

    def issue_code(self, user, nonce, challenge):
        code = secrets.token_urlsafe(32)
        with self.codes_lock:
            self.codes[code] = {
                "user": user,
                "nonce": nonce,
                "challenge": challenge,
                "expires": time.monotonic() + CODE_TTL_SECS,
            }
        return code

    def redeem_code(self, code):
        with self.codes_lock:
            grant = self.codes.pop(code, None)
        if grant is None or grant["expires"] < time.monotonic():
            return None
        return grant


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        query = dict(urllib.parse.parse_qsl(url.query))
        provider = self.server.provider
        if url.path == "/.well-known/openid-configuration":
            self._json(200, provider.discovery())
        elif url.path == "/jwks":
            self._json(200, {"keys": [provider.signer.jwk]})
        elif url.path == "/authorize":
            self._authorize(query)
        elif url.path == "/mint-logout":
            user = query.get("user", "")
            if user not in USERS:
                self._text(404, "unknown user\n")
                return
            token = provider.logout_token(user, query.get("jti", ""), query.get("event", "1") != "0")
            self._text(200, token, note=f"user={user}")
        elif url.path == "/mint":
            user = query.get("user", "")
            if user not in USERS:
                self._text(404, "unknown user\n")
                return
            self._text(200, provider.id_token(user), note=f"user={user}")
        else:
            self._text(404, "not found\n")

    def do_POST(self):
        url = urllib.parse.urlsplit(self.path)
        if url.path != "/token":
            self._text(404, "not found\n")
            return
        self._token(dict(urllib.parse.parse_qsl(self._read_body().decode("utf-8"))))

    def _read_body(self):
        if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
            chunks = []
            while True:
                size = int(self.rfile.readline().split(b";", 1)[0].strip(), 16)
                if size == 0:
                    while self.rfile.readline() not in (b"\r\n", b"\n", b""):
                        pass
                    return b"".join(chunks)
                chunks.append(self.rfile.read(size))
                self.rfile.readline()
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length) if length else b""

    def _authorize(self, q):
        provider = self.server.provider
        user = q.get("login_hint", "")
        problems = []
        if q.get("response_type") != "code":
            problems.append("response_type")
        if q.get("client_id") != provider.client_id:
            problems.append("client_id")
        if q.get("redirect_uri") != provider.redirect_uri:
            problems.append("redirect_uri")
        if q.get("code_challenge_method") != "S256" or not q.get("code_challenge"):
            problems.append("pkce")
        if "openid" not in (q.get("scope") or "").split():
            problems.append("scope")
        if not q.get("state") or not q.get("nonce"):
            problems.append("state/nonce")
        if user not in USERS:
            problems.append("login_hint")
        if problems:
            self._text(400, "refused: " + ",".join(problems) + "\n", note="refused=" + ",".join(problems))
            return
        code = provider.issue_code(user, q["nonce"], q["code_challenge"])
        location = provider.redirect_uri + "?" + urllib.parse.urlencode({"code": code, "state": q["state"]})
        self._redirect(location, note=f"user={user}")

    def _token(self, form):
        provider = self.server.provider
        client_id, client_secret = form.get("client_id"), form.get("client_secret")
        basic = self.headers.get("Authorization") or ""
        if basic.startswith("Basic "):
            try:
                pair = base64.b64decode(basic[6:]).decode("utf-8")
                client_id, client_secret = (urllib.parse.unquote(p) for p in pair.split(":", 1))
            except ValueError:
                client_id = client_secret = None
        if client_id != provider.client_id or not hmac.compare_digest(
                (client_secret or "").encode(), provider.client_secret.encode()):
            self._json(401, {"error": "invalid_client"}, note="invalid_client")
            return
        if form.get("grant_type") != "authorization_code":
            self._json(400, {"error": "unsupported_grant_type"}, note="unsupported_grant_type")
            return
        grant = provider.redeem_code(form.get("code") or "")
        if grant is None or form.get("redirect_uri") != provider.redirect_uri:
            self._json(400, {"error": "invalid_grant"}, note="invalid_grant")
            return
        verifier = form.get("code_verifier") or ""
        if not hmac.compare_digest(b64url(hashlib.sha256(verifier.encode("ascii")).digest()), grant["challenge"]):
            self._json(400, {"error": "invalid_grant", "error_description": "PKCE verification failed"},
                       note="pkce_mismatch")
            return
        self._json(200, {
            "access_token": secrets.token_urlsafe(32),
            "token_type": "Bearer",
            "expires_in": TOKEN_TTL_SECS,
            "id_token": provider.id_token(grant["user"], grant["nonce"]),
        }, note=f"user={grant['user']}")

    def _send(self, status, body, content_type, headers=(), note=""):
        self.server.request_log.record(self.command, urllib.parse.urlsplit(self.path).path, status, note)
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", "no-store")
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _json(self, status, obj, note=""):
        self._send(status, json.dumps(obj), "application/json", note=note)

    def _text(self, status, text, note=""):
        self._send(status, text, "text/plain; charset=utf-8", note=note)

    def _redirect(self, location, note=""):
        self._send(302, "", "text/plain; charset=utf-8", headers=[("Location", location)], note=note)

    def log_message(self, *_):
        pass


def main():
    port, client_id, client_secret, redirect_uri, key_dir, log_path = sys.argv[1:7]
    issuer = sys.argv[7] if len(sys.argv) > 7 else None
    bind = sys.argv[8] if len(sys.argv) > 8 else "127.0.0.1"
    server = http.server.ThreadingHTTPServer((bind, int(port)), Handler)
    server.daemon_threads = True
    server.provider = Provider(int(port), client_id, client_secret, redirect_uri, key_dir, issuer)
    server.request_log = RequestLog(log_path)
    print(f"OIDC double serving issuer {server.provider.issuer} (kid {server.provider.signer.jwk['kid']})",
          flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
