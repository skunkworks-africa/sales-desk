#!/usr/bin/env python3
"""Non-mutating production acceptance checks. No credentials or business records.
Does not prove MFA, signed-in access, or Conditional Access: verify those separately.
"""
import json
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

LANDING = "https://sales.skunkworks.africa"
APP = "https://sales.burnt-exe.chatgpt.site"
LEGACY = "https://skunkworks-sales-desk.burnt-exe.chatgpt.site"

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

def request(base, path, method="GET"):
    headers = {"Cache-Control": "no-cache", "Origin": base}
    data = None
    if method == "POST":
        # Empty, unauthenticated denial check; no record fields or credentials.
        headers["Content-Type"] = "application/json"
        data = b"{}"
    try:
        return urllib.request.build_opener(NoRedirect).open(
            urllib.request.Request(base + path, data=data, method=method, headers=headers), timeout=20)
    except urllib.error.HTTPError as response:
        return response

def status(base, path, expected, method="GET"):
    with request(base, path, method) as response:
        assert response.status in expected, f"{method} {path}: HTTP {response.status}, expected {expected}"
        return response.status

def main():
    with request(LANDING, "/") as response:
        assert response.status == 200
        assert "Sales Cloud" in response.read().decode()
    for path in ("/", "/desk"):
        with request(LEGACY, path) as response:
            assert response.status in (302, 303, 307, 308), f"legacy {path}: {response.status}"
            assert response.headers["location"].rstrip("/") == LANDING, "unexpected legacy destination"
    status(LEGACY, "/api/desk", (401, 403))
    status(LEGACY, "/api/desk", (401, 403, 410), "POST")
    with request(APP, "/auth/microsoft/start?account=work&return_to=%2Fprospecting") as response:
        assert response.status == 302
        target = urllib.parse.urlsplit(response.headers["location"])
        qp = urllib.parse.parse_qs(target.query)
        assert target.scheme == "https" and target.hostname == "login.microsoftonline.com"
        assert qp.get("code_challenge_method") == ["S256"] and qp.get("state") and qp.get("nonce")
        cookie = response.headers.get("set-cookie", "")
        assert all(flag in cookie for flag in ("Secure", "HttpOnly", "SameSite=Lax"))
    with request(APP, "/api/account") as response:
        assert response.status == 200 and json.load(response).get("user") is None
    probes = [("/api/team", "GET"), ("/api/prospecting", "GET"),
              ("/api/connect", "POST"), ("/api/sales", "POST"), ("/api/dynamics-desk", "POST")]
    with ThreadPoolExecutor(max_workers=5) as pool:
        list(pool.map(lambda p: status(APP, p[0], (401,), p[1]), probes))
    print("PASS: consolidated entry, legacy cutover, OIDC PKCE and anonymous API denial.")
    print("NOT VERIFIED: fresh MFA, signed-in role matrix, real record persistence after logout.")

if __name__ == "__main__":
    main()
