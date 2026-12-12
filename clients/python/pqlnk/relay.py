"""Relay HTTP and WebSocket client (SPEC 4 and 7)."""

import json
import time

import httpx

from . import core as c


class RelayError(Exception):
    def __init__(self, status, body):
        super().__init__("relay %s: %s" % (status, body))
        self.status, self.body = status, body


class Relay:
    def __init__(self, url: str, ident: c.Identity, token_cache: dict = None):
        self.url = url.rstrip("/")
        self.ident = ident
        self.http = httpx.Client(base_url=self.url, timeout=30)
        self.tok = token_cache or {}

    def _req(self, method, path, auth=True, **kw):
        headers = {}
        if auth:
            headers["Authorization"] = "Bearer " + self.token()
        r = self.http.request(method, path, headers=headers, **kw)
        if r.status_code >= 400:
            try:
                body = r.json()
            except ValueError:
                body = r.text
            raise RelayError(r.status_code, body)
        return r.json() if r.content else {}

    def token(self) -> str:
        now = int(time.time() * 1000)
        if self.tok.get("token") and self.tok.get("expires_at", 0) - 60_000 > now and self.tok.get("relay") == self.url:
            return self.tok["token"]
        ch = self._req("POST", "/v1/auth/challenge", auth=False, json={})
        challenge = c.b64d(ch["challenge"])
        if len(challenge) != 32:
            raise c.ProtocolError("challenge is not 32 bytes")
        sig = self.ident.sign("auth", c.lp(challenge) + c.lp(self.url))
        r = self._req("POST", "/v1/auth/login", auth=False, json={
            "ed": c.b64e(self.ident.ed_pub), "dsa": c.b64e(self.ident.dsa_pub),
            "challenge": ch["challenge"], "sig": c.b64e(sig)})
        if r["agent_id"] != self.ident.agent_id:
            raise c.ProtocolError("relay returned a different agent id")
        self.tok.clear()
        self.tok.update(r, relay=self.url)
        return r["token"]

    def create_invite(self, iid, offer_b64, expires_at):
        return self._req("POST", "/v1/invites", json={"invite_id": iid, "offer": offer_b64, "expires_at": expires_at})

    def get_invite(self, iid):
        return self._req("GET", "/v1/invites/" + iid, auth=False)

    def accept_invite(self, iid, accept_b64):
        return self._req("POST", "/v1/invites/%s/accept" % iid, json={"accept": accept_b64})

    def send(self, to, mid, kind, payload_b64, invite_id=None):
        body = {"to": to, "id": mid, "kind": kind, "payload": payload_b64}
        if invite_id:
            body["invite_id"] = invite_id
        return self._req("POST", "/v1/messages", json=body)

    def fetch(self, limit=100):
        return self._req("GET", "/v1/messages", params={"limit": limit})["messages"]

    def ack(self, ids):
        if ids:
            return self._req("POST", "/v1/messages/ack", json={"ids": ids})

    def pairings(self):
        return self._req("GET", "/v1/pairings")["pairings"]

    def unpair(self, peer):
        return self._req("DELETE", "/v1/pairings/" + peer)

    def ws_messages(self, timeout=None):
        """Yields Message dicts from the WebSocket; the caller acks via ws_ack()."""
        from websockets.sync.client import connect
        url = self.url.replace("https://", "wss://").replace("http://", "ws://") + "/v1/ws?token=" + self.token()
        deadline = time.time() + timeout if timeout else None
        with connect(url) as ws:
            self._ws = ws
            while True:
                left = None if deadline is None else max(0.01, deadline - time.time())
                if deadline is not None and time.time() >= deadline:
                    return
                try:
                    frame = json.loads(ws.recv(timeout=left))
                except TimeoutError:
                    return
                if frame.get("type") == "ping":
                    ws.send(json.dumps({"type": "pong"}))
                elif frame.get("type") == "message":
                    yield frame["message"]

    def ws_ack(self, ids):
        self._ws.send(json.dumps({"type": "ack", "ids": ids}))
