"""Walks the whole OAuth-protected HTTP flow against local servers, offline and free:

  1. a request with no token          -> 401 + WWW-Authenticate pointing at the resource metadata (RFC 9728)
  2. discovery                        -> protected-resource metadata, authorization-server metadata (RFC 8414)
  3. login with PKCE (S256)           -> an access token whose audience is THIS MCP server (RFC 8707)
  4. tools over HTTP                  -> the customer is the signed-in user, not an argument  (closes risk R3)
  5. the attacks this design stops    -> asking for somebody else's order, forging identity, a token for another server

Run from the repo root:   python examples/http_demo.py
It starts an authorization server and an MCP server as subprocesses on free ports and stops them at the end.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from http.client import HTTPConnection
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from mcp_chile.auth import b64u_encode, sign_hs256  # noqa: E402  (used only to forge a token for the last attack)

MODERN = "2026-07-28"
META = {"io.modelcontextprotocol/protocolVersion": MODERN, "io.modelcontextprotocol/clientCapabilities": {}}
FORM = {"Content-Type": "application/x-www-form-urlencoded"}


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def http(method, url, headers=None, body=None):
    u = urlsplit(url)
    c = HTTPConnection(u.hostname, u.port, timeout=15)
    c.request(method, u.path + ("?" + u.query if u.query else ""), body=body, headers=headers or {})
    r = c.getresponse()
    raw = r.read()
    c.close()
    try:
        data = json.loads(raw) if raw else None
    except ValueError:
        data = raw.decode()
    return r.status, {k.lower(): v for k, v in r.getheaders()}, data


def say(title: str, detail: str = "") -> None:
    print(f"\n== {title}" + (f"\n   {detail}" if detail else ""))


def main() -> int:
    p_as, p_mcp = free_port(), free_port()
    az, mcp, res = f"http://127.0.0.1:{p_as}", f"http://127.0.0.1:{p_mcp}", f"http://127.0.0.1:{p_mcp}/mcp"
    tmp = tempfile.TemporaryDirectory()
    key_file = Path(tmp.name) / "key"
    secret = secrets.token_urlsafe(48).encode()      # a text secret, like a real secret file
    key_file.write_bytes(secret)
    env = {**os.environ, "PYTHONIOENCODING": "utf-8"}
    procs = [
        subprocess.Popen([sys.executable, "-m", "mcp_chile.authserver", "--port", str(p_as), "--resource", res,
                          "--secret-file", str(key_file)], cwd=ROOT, env=env, stderr=subprocess.DEVNULL),
        subprocess.Popen([sys.executable, "-m", "mcp_chile", "--http", "--port", str(p_mcp), "--issuer", az,
                          "--secret-file", str(key_file), "--allow-write"], cwd=ROOT, env=env, stderr=subprocess.DEVNULL),
    ]
    try:
        for port in (p_as, p_mcp):
            for _ in range(100):
                try:
                    socket.create_connection(("127.0.0.1", port), timeout=0.3).close()
                    break
                except OSError:
                    time.sleep(0.1)
            else:
                raise RuntimeError(f"nothing is listening on {port}")

        def rpc(token, method, params=None, **extra_headers):
            params = {**(params or {}), "_meta": META}
            h = {"Content-Type": "application/json", "Accept": "application/json", "MCP-Protocol-Version": MODERN,
                 "Mcp-Method": method, **extra_headers}
            if token:
                h["Authorization"] = "Bearer " + token
            if method == "tools/call":
                h["Mcp-Name"] = params["name"]
            st, hd, body = http("POST", mcp + "/mcp", h, json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}))
            return st, hd, body

        def login(user: str, scope: str) -> str:
            verifier = b64u_encode(secrets.token_bytes(32))
            q = {"response_type": "code", "client_id": "demo-client", "redirect_uri": "http://127.0.0.1:8765/callback",
                 "code_challenge": b64u_encode(hashlib.sha256(verifier.encode()).digest()), "code_challenge_method": "S256",
                 "resource": res, "scope": scope, "state": secrets.token_hex(4)}
            _, h, _ = http("POST", az + "/authorize", FORM, urlencode({**q, "username": user, "password": "demo-" + user}))
            back = {k: v[0] for k, v in parse_qs(urlsplit(h["location"]).query).items()}
            assert back["iss"] == az and back["state"] == q["state"], "authorization response failed RFC 9207 checks"
            _, _, tok = http("POST", az + "/token", FORM, urlencode({
                "grant_type": "authorization_code", "code": back["code"], "redirect_uri": q["redirect_uri"],
                "client_id": "demo-client", "code_verifier": verifier, "resource": res}))
            return tok["access_token"]

        say("1. no token", "POST /mcp without Authorization")
        st, h, _ = rpc(None, "tools/list")
        print(f"   -> HTTP {st}\n   WWW-Authenticate: {h['www-authenticate']}")
        assert st == 401

        say("2. discovery")
        _, _, prm = http("GET", mcp + "/.well-known/oauth-protected-resource/mcp")
        _, _, asm = http("GET", az + "/.well-known/oauth-authorization-server")
        print(f"   resource server says: resource={prm['resource']} authorization_servers={prm['authorization_servers']}")
        print(f"   authorization server: PKCE methods={asm['code_challenge_methods_supported']} iss-in-response={asm['authorization_response_iss_parameter_supported']}")

        say("3. login with PKCE", "user 'ana', scopes: read + orders + refund")
        ana = login("ana", "chile:read chile:orders:read chile:orders:refund")
        claims = json.loads(__import__("base64").urlsafe_b64decode(ana.split(".")[1] + "=="))
        print(f"   token claims: aud={claims['aud']} sub={claims['sub']} scope='{claims['scope']}' lifetime={claims['exp'] - claims['iat']}s")

        say("4. tools over HTTP: the customer is the signed-in user")
        _, _, b = rpc(ana, "tools/list")
        names = [t["name"] for t in b["result"]["tools"]]
        print(f"   tools Ana may call: {names}")
        _, _, b = rpc(ana, "tools/call", {"name": "get_order_status", "arguments": {"order_number": "10001"}})
        print(f"   get_order_status(10001) -> {b['result']['content'][0]['text']}")

        say("5. attacks")
        _, _, b = rpc(ana, "tools/call", {"name": "get_order_status", "arguments": {"order_number": "20001", "customer_email": "bruno.diaz@example.cl"}})
        print(f"   a) 'act as Bruno' via an argument  -> {b['result']['content'][0]['text']}")
        assert b["result"]["isError"]
        _, _, b = rpc(ana, "tools/call", {"name": "get_order_status", "arguments": {"order_number": "20001"}})
        print(f"   b) Bruno's order number            -> {b['result']['content'][0]['text']}")
        _, _, b = rpc(ana, "tools/call", {"name": "get_order_status", "arguments": {"order_number": "99999"}})
        print(f"      a nonexistent order             -> {b['result']['content'][0]['text']}   (identical: no existence oracle)")
        bruno = login("bruno", "chile:read chile:orders:read chile:orders:refund")
        _, _, b = rpc(bruno, "tools/list")
        print(f"   c) Bruno's account has no refund scope, so his tools: {[t['name'] for t in b['result']['tools']]}")
        now = int(time.time())
        other = sign_hs256({"iss": az, "sub": "user-ana", "aud": "http://127.0.0.1:1/some-other-api", "scope": "chile:read chile:orders:read",
                            "iat": now, "exp": now + 300, "jti": "x"}, secret)
        st, h, b = rpc(other, "tools/list")
        print(f"   d) a token issued for ANOTHER server  -> HTTP {st} {b['error']}: {b['error_description']}")
        assert st == 401
        st, _, b = rpc(ana, "tools/list", Origin="http://evil.example")
        print(f"   e) a browser page from evil.example   -> HTTP {st} {b['error']['message']}")
        assert st == 403
        print("\nAll checks passed.")
        return 0
    finally:
        for pr in procs:
            pr.terminate()
        for pr in procs:
            try:
                pr.wait(timeout=10)
            except subprocess.TimeoutExpired:
                pr.kill()
        tmp.cleanup()


if __name__ == "__main__":
    sys.exit(main())
