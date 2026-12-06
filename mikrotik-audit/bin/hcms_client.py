"""Minimal HCMS API client shared by hcms-baseline and hcms-enroll.

HCMS sets its session cookie with Secure when HCMS_COOKIE_SECURE is on, and a cookie jar then
drops it on plain http to 192.168.99.12:8741. So the session token is read from the login
response and sent back as a Bearer token, which HCMS accepts the same way. HCMS is on the
management LAN: never route it through an http(s)_proxy from the environment.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request
from http.cookies import SimpleCookie


class Hcms:
    def __init__(self, url: str) -> None:
        self.url = url.rstrip("/")
        self.token = ""
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def _send(self, method: str, path: str, body: dict | None):
        data = None if body is None else json.dumps(body).encode()
        headers = {"Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        req = urllib.request.Request(self.url + path, data=data, method=method, headers=headers)
        return self.opener.open(req, timeout=30)

    def login(self, username: str, password: str) -> None:
        with self._send("POST", "/api/auth/login", {"username": username, "password": password}) as resp:
            for header in resp.headers.get_all("Set-Cookie") or []:
                jar = SimpleCookie()
                jar.load(header)
                if "hcms_session" in jar:
                    self.token = jar["hcms_session"].value
        if not self.token:
            raise ValueError("HCMS login gave no session token")

    def call(self, method: str, path: str, body: dict | None = None):
        with self._send(method, path, body) as resp:
            return json.load(resp)


def http_detail(exc: urllib.error.HTTPError) -> str:
    try:
        return str(json.load(exc).get("detail"))
    except Exception:
        return str(exc.reason)
