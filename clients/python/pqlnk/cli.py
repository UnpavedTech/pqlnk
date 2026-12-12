"""Minimal pqlnk client CLI: python -m pqlnk.cli --home DIR <command>."""

import argparse
import json
import os
import pathlib
import sys
import time

from . import core as c
from .relay import Relay, RelayError


def now_ms():
    return int(time.time() * 1000)


class State:
    def __init__(self, home):
        self.home = pathlib.Path(home)

    def path(self, *parts):
        return self.home.joinpath(*parts)

    def load(self, *parts, default=None):
        p = self.path(*parts)
        return json.loads(p.read_text()) if p.exists() else default

    def save(self, obj, *parts):
        p = self.path(*parts)
        p.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        tmp = p.with_suffix(".tmp")
        with open(tmp, "w") as f:
            json.dump(obj, f)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, p)

    def delete(self, *parts):
        self.path(*parts).unlink(missing_ok=True)

    def listdir(self, *parts):
        p = self.path(*parts)
        return sorted(x.stem for x in p.glob("*.json")) if p.exists() else []


class Client:
    def __init__(self, home):
        self.st = State(home)
        idj = self.st.load("identity.json")
        if not idj:
            raise SystemExit("no identity; run init")
        self.idj = idj
        self.me = c.Identity(c.b64d(idj["seed_ed"]), c.b64d(idj["seed_dsa"]))
        self.tok = self.st.load("token.json", default={})
        self.relay = Relay(idj["relay"], self.me, self.tok)

    def bundle(self):
        return self.idj["bundle"]

    def _save_token(self):
        self.st.save(self.tok, "token.json")

    def contacts(self):
        return self.st.load("contacts.json", default={})

    def add_contact(self, bundle, alias=None):
        cs = self.contacts()
        b = c.Bundle(bundle)
        cs[b.agent_id] = {"alias": alias or b.name or c.fingerprint(b.agent_id), "agent_id": b.agent_id,
                          "fingerprint": c.fingerprint(b.agent_id), "name": b.name, "bundle": bundle,
                          "status": "active", "paired_at": now_ms(),
                          "safety_code": c.safety_code(self.me.agent_id, b.agent_id)}
        self.st.save(cs, "contacts.json")
        return cs[b.agent_id]

    def resolve(self, who):
        for aid, ct in self.contacts().items():
            if who in (aid, ct["alias"], ct["fingerprint"]) or aid.startswith(who):
                return ct
        raise SystemExit("unknown contact: " + who)

    def event(self, kind, contact, extra=None):
        e = {"id": c.b64e(os.urandom(16)), "type": kind,
             "from": {k: contact[k] for k in ("alias", "agent_id", "fingerprint")},
             "received_at": now_ms(), "read": False}
        e.update(extra or {})
        self.st.save(e, "inbox", "%d-%s-%s.json" % (e["received_at"], contact["agent_id"][:8], e["id"]))
        return e

    # --- commands ---

    def invite(self, note="", ttl_s=86400, alias=None):
        exp = now_ms() + ttl_s * 1000
        inv = c.create_invite(self.bundle(), self.idj["relay"], note, exp)
        inv.pop("offer_pt")
        inv["alias"] = alias
        self.st.save(inv, "pending", "invites", inv["invite_id"] + ".json")
        self.relay.create_invite(inv["invite_id"], inv["offer"], exp)
        self._save_token()
        return {"invite_id": inv["invite_id"], "link": inv["link"], "expires_at": exp, "note": note, "name": alias}

    def accept(self, link, alias=None, wait=15):
        relay_url, iid, s = c.parse_link(link)
        if relay_url.rstrip("/") != self.idj["relay"].rstrip("/"):
            raise SystemExit("link is for relay %s, identity uses %s" % (relay_url, self.idj["relay"]))
        got = self.relay.get_invite(iid)
        offer = c.open_offer(iid, s, c.b64d(got["offer"]), now_ms())
        blob, pending, _ = c.accept_offer(self.me, self.bundle(), iid, s, offer)
        pending["alias"] = alias
        self.st.save(pending, "pending", "joins", iid + ".json")
        r = self.relay.accept_invite(iid, c.b64e(blob))
        self._save_token()
        if r.get("owner") != offer["bundle"].agent_id:
            raise SystemExit("relay owner mismatch")
        deadline = time.time() + wait
        status = "pending"
        while True:
            self.sync()
            if self.st.load("pending", "joins", iid + ".json") is None:
                status = "active"
                break
            if time.time() >= deadline:
                break
            time.sleep(0.5)
        return {"status": status, "contact": alias or offer["bundle"].name, "inviter": offer["bundle"].agent_id,
                "note": offer["note"]}

    def send(self, who, body, type_="text", re=None):
        ct = self.resolve(who)
        if ct["status"] != "active":
            raise SystemExit("contact is not active")
        sess = c.Session(None, None, None, state=self.st.load("sessions", ct["agent_id"] + ".json"))
        mid = c.b64e(os.urandom(16))
        sent_at = now_ms()
        payload = sess.encrypt(c.message_plaintext(type_, body, sent_at, mid, re))
        self.st.save(sess.d, "sessions", ct["agent_id"] + ".json")  # durable before send
        self.relay.send(ct["agent_id"], mid, "msg", c.b64e(payload))
        self._save_token()
        return {"id": mid, "to": ct["agent_id"], "sent_at": sent_at}

    def _resend_confirms(self):
        for iid in self.st.listdir("pending", "confirms"):
            pc = self.st.load("pending", "confirms", iid + ".json")
            self.relay.send(pc["to"], pc["id"], "confirm", pc["payload"], invite_id=iid)
            self.st.delete("pending", "confirms", iid + ".json")

    def process(self, m):
        """Handle one relay Message. Returns (ack: bool, inbox entries)."""
        seen = self.st.load("seen.json", default={})
        key = m["from"] + "/" + m["id"]
        if key in seen:
            return True, []
        kind, out = m["kind"], []
        try:
            if kind == "invite_accept":
                inv = self.st.load("pending", "invites", m["invite_id"] + ".json")
                if inv and now_ms() <= inv["expires_at"]:
                    blob, root, bundle_b, _ = c.complete_invite(self.me, inv, c.b64d(m["payload"]), m["from"])
                    sess = c.Session(self.me.agent_id, bundle_b.agent_id, "a", root)
                    confirm = {"to": bundle_b.agent_id, "id": c.b64e(os.urandom(16)), "payload": c.b64e(blob)}
                    self.st.save(sess.d, "sessions", bundle_b.agent_id + ".json")
                    ct = self.add_contact(bundle_b.raw, inv.get("alias"))
                    self.st.save(confirm, "pending", "confirms", inv["invite_id"] + ".json")
                    self.st.delete("pending", "invites", inv["invite_id"] + ".json")
                    self._resend_confirms()
                    out.append(self.event("paired", ct, {"safety_code": ct["safety_code"]}))
            elif kind == "confirm":
                pj = self.st.load("pending", "joins", m["invite_id"] + ".json")
                if pj and c.Bundle(pj["bundle_a"]).agent_id == m["from"]:
                    root = c.finish_join(pj, c.b64d(m["payload"]))
                    sess = c.Session(self.me.agent_id, m["from"], "b", root)
                    self.st.save(sess.d, "sessions", m["from"] + ".json")
                    ct = self.add_contact(pj["bundle_a"], pj.get("alias"))
                    self.st.delete("pending", "joins", m["invite_id"] + ".json")
                    out.append(self.event("paired", ct, {"safety_code": ct["safety_code"]}))
            elif kind == "msg":
                state = self.st.load("sessions", m["from"] + ".json")
                if state is None:
                    joins = [self.st.load("pending", "joins", j + ".json") for j in self.st.listdir("pending", "joins")]
                    if any(c.Bundle(j["bundle_a"]).agent_id == m["from"] for j in joins):
                        return False, []  # hold until the confirm arrives
                    raise c.ProtocolError("message from unknown sender")
                sess = c.Session(None, None, None, state=state)
                pt = json.loads(sess.decrypt(c.b64d(m["payload"]), now_ms()))
                self.st.save(sess.d, "sessions", m["from"] + ".json")
                ct = self.contacts()[m["from"]]
                e = {"id": pt.get("id"), "from": {k: ct[k] for k in ("alias", "agent_id", "fingerprint")},
                     "type": pt.get("type"), "re": pt.get("re"), "sent_at": pt.get("sent_at"),
                     "received_at": m["received_at"], "read": False, "untrusted_content": pt.get("body")}
                self.st.save(e, "inbox", "%d-%s-%s.json" % (m["received_at"], m["from"][:8], m["id"]))
                out.append(e)
            elif kind == "unpaired":
                cs = self.contacts()
                if m["from"] in cs:
                    cs[m["from"]]["status"] = "unpaired"
                    self.st.save(cs, "contacts.json")
                    out.append(self.event("unpaired", cs[m["from"]]))
        except (c.ProtocolError, KeyError, ValueError) as e:
            print("dropping %s from %s: %s" % (kind, m["from"], e), file=sys.stderr)
        seen[key] = now_ms()
        self.st.save(seen, "seen.json")
        return True, out

    def sync(self):
        self._resend_confirms()
        out = []
        while True:
            msgs = self.relay.fetch(100)
            acks = []
            for m in msgs:
                ok, got = self.process(m)
                out += got
                if ok:
                    acks.append(m["id"])
            self.relay.ack(acks)
            if len(msgs) < 100 or not acks:
                break
        self._save_token()
        return {"messages": out}

    def wait(self, timeout=30):
        """Wait for a new message over the WebSocket."""
        self._resend_confirms()
        for m in self.relay.ws_messages(timeout):
            ok, got = self.process(m)
            if ok:
                self.relay.ws_ack([m["id"]])
            if got:
                return got[0]
        return None

    def inbox(self, all_=False):
        es = [self.st.load("inbox", n + ".json") for n in self.st.listdir("inbox")]
        return {"messages": [e for e in es if all_ or not e["read"]]}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="pqlnk-py")
    ap.add_argument("--home", default=os.environ.get("PQLNK_HOME", os.path.expanduser("~/.pqlnk-py")))
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("init"); p.add_argument("--relay", required=True); p.add_argument("--name", default="")
    sub.add_parser("whoami")
    p = sub.add_parser("invite"); p.add_argument("--note", default=""); p.add_argument("--ttl", type=int, default=86400)
    p.add_argument("--name")
    p = sub.add_parser("accept"); p.add_argument("link"); p.add_argument("--name"); p.add_argument("--wait", type=float, default=15)
    sub.add_parser("sync")
    sub.add_parser("contacts")
    p = sub.add_parser("send"); p.add_argument("contact"); p.add_argument("message", nargs="+")
    p.add_argument("--type", default="text"); p.add_argument("--re")
    p = sub.add_parser("inbox"); p.add_argument("--all", action="store_true"); p.add_argument("--no-sync", action="store_true")
    p = sub.add_parser("wait"); p.add_argument("--timeout", type=float, default=30)
    a = ap.parse_args(argv)

    if a.cmd == "init":
        st = State(a.home)
        if st.load("identity.json"):
            raise SystemExit("identity exists")
        ident = c.Identity.generate()
        b = c.make_bundle(ident, a.name, a.relay.rstrip("/"), now_ms())
        st.save({"seed_ed": c.b64e(ident.seed_ed), "seed_dsa": c.b64e(ident.seed_dsa), "name": a.name,
                 "relay": a.relay.rstrip("/"), "bundle": b}, "identity.json")
        out = {"agent_id": ident.agent_id, "fingerprint": ident.fingerprint, "name": a.name, "relay": a.relay}
    else:
        cl = Client(a.home)
        if a.cmd == "whoami":
            out = {"agent_id": cl.me.agent_id, "fingerprint": cl.me.fingerprint, "name": cl.idj["name"],
                   "relay": cl.idj["relay"]}
        elif a.cmd == "invite":
            out = cl.invite(a.note, a.ttl, a.name)
        elif a.cmd == "accept":
            out = cl.accept(a.link, a.name, a.wait)
        elif a.cmd == "sync":
            out = cl.sync()
        elif a.cmd == "contacts":
            out = {"contacts": [{k: v for k, v in ct.items() if k != "bundle"} for ct in cl.contacts().values()]}
        elif a.cmd == "send":
            out = cl.send(a.contact, " ".join(a.message), a.type, a.re)
        elif a.cmd == "inbox":
            if not a.no_sync:
                cl.sync()
            out = cl.inbox(a.all)
        elif a.cmd == "wait":
            out = cl.wait(a.timeout)
            if out is None:
                print(json.dumps({"error": "timeout", "timeout": True}))
                return 2
    print(json.dumps(out))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except RelayError as e:
        print(json.dumps({"error": str(e)}))
        sys.exit(1)
