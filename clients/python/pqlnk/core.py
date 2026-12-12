"""pqlnk protocol v1 primitives and handshake, written from docs/SPEC.md."""

import base64
import hashlib
import hmac as _hmac
import json
import os
import struct

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF as _HKDF
from dilithium_py.ml_dsa import ML_DSA_65
from kyber_py.ml_kem import ML_KEM_768
from nacl.bindings import (
    crypto_aead_xchacha20poly1305_ietf_decrypt as _xc_open,
    crypto_aead_xchacha20poly1305_ietf_encrypt as _xc_seal,
)


class ProtocolError(Exception):
    pass


# --- encoding (SPEC 2) ---

def b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64d(s: str) -> bytes:
    if "=" in s or "+" in s or "/" in s:
        raise ProtocolError("not unpadded base64url")
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def b32(b: bytes) -> str:
    return base64.b32encode(b).decode().rstrip("=").lower()


def u32(n: int) -> bytes:
    return struct.pack(">I", n)


def u64(n: int) -> bytes:
    return struct.pack(">Q", n)


def lp(x) -> bytes:
    if isinstance(x, str):
        x = x.encode()
    return u32(len(x)) + x


def H(x: bytes) -> bytes:
    return hashlib.sha256(x).digest()


def hkdf(salt: bytes, ikm: bytes, info: str, n: int = 32) -> bytes:
    return _HKDF(hashes.SHA256(), n, salt or None, info.encode()).derive(ikm)


def hmac(k: bytes, x: bytes) -> bytes:
    return _hmac.new(k, x, hashlib.sha256).digest()


def jdump(o) -> bytes:
    return json.dumps(o, separators=(",", ":"), ensure_ascii=False).encode()


def chars(s: str) -> int:
    return len(s)  # Python str length counts code points (Unicode scalar values for valid text)


# --- AEAD ---

def seal(k: bytes, aad: bytes, pt: bytes, nonce: bytes = None) -> bytes:
    nonce = nonce or os.urandom(24)
    return nonce + _xc_seal(pt, aad, nonce, k)


def open_sealed(k: bytes, aad: bytes, blob: bytes) -> bytes:
    if len(blob) < 24 + 16:
        raise ProtocolError("sealed blob too short")
    try:
        return _xc_open(blob[24:], aad, blob[:24], k)
    except Exception as e:
        raise ProtocolError("decryption failed") from e


# --- Ed25519 strict verification (SPEC 3.1) ---

_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_Y8 = int.from_bytes(bytes.fromhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"), "little")
_SMALL_Y = {0, 1, _P - 1, _Y8, _P - _Y8}


def _point_ok(enc: bytes) -> bool:
    y = int.from_bytes(enc, "little") & ((1 << 255) - 1)
    return y < _P and y not in _SMALL_Y  # canonical and not small order


def ed25519_verify_strict(pub: bytes, msg: bytes, sig: bytes) -> bool:
    if len(pub) != 32 or len(sig) != 64:
        return False
    if not _point_ok(pub) or not _point_ok(sig[:32]):
        return False
    if int.from_bytes(sig[32:], "little") >= _L:
        return False
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)
        return True
    except (InvalidSignature, ValueError):
        return False


# --- identity (SPEC 3) ---

SIG_LEN = 64 + 3309
DSA_PUB_LEN = 1952


class Identity:
    def __init__(self, seed_ed: bytes, seed_dsa: bytes):
        self.seed_ed, self.seed_dsa = seed_ed, seed_dsa
        self._ed = ed25519.Ed25519PrivateKey.from_private_bytes(seed_ed)
        self.ed_pub = self._ed.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.dsa_pub, self._dsa_sk = ML_DSA_65.key_derive(seed_dsa)
        self.agent_id = agent_id(self.ed_pub, self.dsa_pub)

    @classmethod
    def generate(cls):
        return cls(os.urandom(32), os.urandom(32))

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.agent_id)

    def sign(self, label: str, data: bytes) -> bytes:
        m = sig_message(label, data)
        return self._ed.sign(m) + ML_DSA_65.sign(self._dsa_sk, m, ctx=b"pqlnk", deterministic=True)


def agent_id(ed_pub: bytes, dsa_pub: bytes) -> str:
    return b32(H(b"pqlnk/v1/agent-id" + lp(ed_pub) + lp(dsa_pub)))


def fingerprint(aid: str) -> str:
    return "-".join(aid[i:i + 4] for i in range(0, 16, 4))


def sig_message(label: str, data: bytes) -> bytes:
    return b"pqlnk/v1/sig" + lp(label) + lp(data)


def verify(ed_pub: bytes, dsa_pub: bytes, label: str, data: bytes, sig: bytes) -> bool:
    if len(sig) != SIG_LEN or len(ed_pub) != 32 or len(dsa_pub) != DSA_PUB_LEN:
        return False
    m = sig_message(label, data)
    if not ed25519_verify_strict(ed_pub, m, sig[:64]):
        return False
    try:
        MLDSA65PublicKey.from_public_bytes(dsa_pub).verify(sig[64:], m, b"pqlnk")
        return True
    except (InvalidSignature, ValueError):
        return False


def safety_code(id1: str, id2: str) -> str:
    lo, hi = sorted([id1, id2])
    h = H(b"pqlnk/v1/safety" + lp(lo) + lp(hi))
    return " ".join("%05d" % (int.from_bytes(h[4 * i:4 * i + 4], "big") % 100000) for i in range(4))


# --- bundle (SPEC 3.2) ---

def bundle_tbs(v: int, ed: bytes, dsa: bytes, name: str, relay: str, created_at: int) -> bytes:
    return lp(u32(v)) + lp(ed) + lp(dsa) + lp(name) + lp(relay) + lp(u64(created_at))


def make_bundle(ident: Identity, name: str, relay: str, created_at: int) -> dict:
    tbs = bundle_tbs(1, ident.ed_pub, ident.dsa_pub, name, relay, created_at)
    return {"created_at": created_at, "dsa": b64e(ident.dsa_pub), "ed": b64e(ident.ed_pub), "name": name,
            "relay": relay, "sig": b64e(ident.sign("bundle", tbs)), "v": 1}


class Bundle:
    """A verified bundle."""

    def __init__(self, d: dict):
        if not isinstance(d, dict) or d.get("v") != 1:
            raise ProtocolError("bundle version")
        self.ed, self.dsa = b64d(d["ed"]), b64d(d["dsa"])
        self.name, self.relay, self.created_at = d["name"], d["relay"], d["created_at"]
        if len(self.ed) != 32 or len(self.dsa) != DSA_PUB_LEN:
            raise ProtocolError("bundle key length")
        if chars(self.name) > 64:
            raise ProtocolError("bundle name too long")
        self.tbs = bundle_tbs(1, self.ed, self.dsa, self.name, self.relay, self.created_at)
        if not verify(self.ed, self.dsa, "bundle", self.tbs, b64d(d["sig"])):
            raise ProtocolError("bundle signature")
        self.hash = H(self.tbs)
        self.agent_id = agent_id(self.ed, self.dsa)
        self.raw = d

    def verify(self, label: str, data: bytes, sig: bytes) -> bool:
        return verify(self.ed, self.dsa, label, data, sig)


# --- X-Wing (draft-connolly-cfrg-xwing-kem) ---

XWING_LABEL = b"\\.//^\\"
EK_LEN, CT_LEN = 1216, 1120


def _x25519_pub(sk: bytes) -> bytes:
    return x25519.X25519PrivateKey.from_private_bytes(sk).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _x25519(sk: bytes, pk: bytes) -> bytes:
    return x25519.X25519PrivateKey.from_private_bytes(sk).exchange(x25519.X25519PublicKey.from_public_bytes(pk))


def _xwing_expand(seed: bytes):
    e = hashlib.shake_256(seed).digest(96)
    ek_m, dk_m = ML_KEM_768._keygen_internal(e[0:32], e[32:64])
    sk_x = e[64:96]
    return ek_m, dk_m, sk_x, _x25519_pub(sk_x)


def xwing_ek(seed: bytes) -> bytes:
    ek_m, _, _, pk_x = _xwing_expand(seed)
    return ek_m + pk_x


def _combiner(ss_m, ss_x, ct_x, pk_x) -> bytes:
    return hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + XWING_LABEL).digest()


def check_ek(ek: bytes):
    """Length plus the FIPS 203 section 7.2 modulus check on the ML-KEM part."""
    if len(ek) != EK_LEN:
        raise ProtocolError("ek length")
    t = ek[:1152]
    for i in range(0, 1152, 3):
        a, b, c = t[i], t[i + 1], t[i + 2]
        if (a | ((b & 0x0F) << 8)) >= 3329 or ((b >> 4) | (c << 4)) >= 3329:
            raise ProtocolError("ek modulus check")


def xwing_encap(ek: bytes, eseed: bytes = None):
    check_ek(ek)
    eseed = eseed or os.urandom(64)
    ek_m, pk_x = ek[:1184], ek[1184:]
    ss_m, ct_m = ML_KEM_768._encaps_internal(ek_m, eseed[0:32])
    ek_x = eseed[32:64]
    ct_x = _x25519_pub(ek_x)
    ss_x = _x25519(ek_x, pk_x)
    return ct_m + ct_x, _combiner(ss_m, ss_x, ct_x, pk_x)


def xwing_decap(seed: bytes, ct: bytes) -> bytes:
    if len(ct) != CT_LEN:
        raise ProtocolError("ct length")
    _, dk_m, sk_x, pk_x = _xwing_expand(seed)
    ct_m, ct_x = ct[:1088], ct[1088:]
    ss_m = ML_KEM_768.decaps(dk_m, ct_m)
    ss_x = _x25519(sk_x, ct_x)
    return _combiner(ss_m, ss_x, ct_x, pk_x)


# --- invites and pairing (SPEC 5) ---

def invite_id_for(s: bytes) -> str:
    return b32(H(b"pqlnk/v1/invite-id" + s)[:16])


def invite_keys(s: bytes):
    return (hkdf(b"", s, "pqlnk/v1/invite/offer"), hkdf(b"", s, "pqlnk/v1/invite/accept"),
            hkdf(b"", s, "pqlnk/v1/invite/confirm"))


def make_link(relay: str, iid: str, s: bytes) -> str:
    return "%s/i/%s#%s" % (relay.rstrip("/"), iid, b64e(s))


def parse_link(link: str):
    """Returns (relay_origin, invite_id, secret)."""
    base, sep, frag = link.strip().partition("#")
    if not sep:
        raise ProtocolError("link has no secret")
    relay, marker, iid = base.rpartition("/i/")
    if not marker or not relay:
        raise ProtocolError("not an invite link")
    s = b64d(frag)
    if len(s) != 32 or invite_id_for(s) != iid:
        raise ProtocolError("invite id does not match secret")
    return relay, iid, s


def create_invite(bundle: dict, relay: str, note: str, expires_at: int,
                  s: bytes = None, eph_seed: bytes = None, nonce: bytes = None) -> dict:
    if chars(note) > 280:
        raise ProtocolError("note too long")
    s = s or os.urandom(32)
    eph_seed = eph_seed or os.urandom(32)
    iid = invite_id_for(s)
    k_offer, _, _ = invite_keys(s)
    ek = xwing_ek(eph_seed)
    pt = jdump({"bundle": bundle, "ek": b64e(ek), "expires_at": expires_at, "note": note})
    offer = seal(k_offer, b"pqlnk/v1/invite/offer" + iid.encode(), pt, nonce)
    return {"invite_id": iid, "s": b64e(s), "dk": b64e(eph_seed), "ek": b64e(ek), "bundle": bundle,
            "expires_at": expires_at, "note": note, "offer": b64e(offer), "link": make_link(relay, iid, s),
            "offer_pt": pt}


def transcript1(iid, bh_a, bh_b, ek_a, ek_b, ct1) -> bytes:
    return H(b"pqlnk/v1/t1" + lp(iid) + lp(bh_a) + lp(bh_b) + lp(ek_a) + lp(ek_b) + lp(ct1))


def transcript2(t1, ct2) -> bytes:
    return H(b"pqlnk/v1/t2" + lp(t1) + lp(ct2))


def derive_root(t2, s, ss1, ss2) -> bytes:
    return hkdf(t2, s + ss1 + ss2, "pqlnk/v1/root")


def open_offer(iid: str, s: bytes, offer: bytes, now_ms: int) -> dict:
    k_offer, _, _ = invite_keys(s)
    d = json.loads(open_sealed(k_offer, b"pqlnk/v1/invite/offer" + iid.encode(), offer))
    bundle_a = Bundle(d["bundle"])
    ek_a = b64d(d["ek"])
    check_ek(ek_a)
    note = d.get("note", "")
    if chars(note) > 280:
        raise ProtocolError("note too long")
    if now_ms > d["expires_at"]:
        raise ProtocolError("invite expired")
    return {"bundle": bundle_a, "ek": ek_a, "note": note, "expires_at": d["expires_at"]}


def accept_offer(me: Identity, my_bundle: dict, iid: str, s: bytes, offer: dict,
                 eph_seed: bytes = None, eseed: bytes = None, nonce: bytes = None):
    """Joiner side. Returns (accept_blob, pending_join)."""
    bundle_a: Bundle = offer["bundle"]
    if bundle_a.agent_id == me.agent_id:
        raise ProtocolError("this is your own invite")
    eph_seed = eph_seed or os.urandom(32)
    ek_b = xwing_ek(eph_seed)
    ct1, ss1 = xwing_encap(offer["ek"], eseed)
    bh_b = Bundle(my_bundle).hash
    t1 = transcript1(iid, bundle_a.hash, bh_b, offer["ek"], ek_b, ct1)
    sig = me.sign("accept", t1)
    _, k_accept, _ = invite_keys(s)
    pt = jdump({"bundle": my_bundle, "ek": b64e(ek_b), "ct1": b64e(ct1), "sig": b64e(sig)})
    blob = seal(k_accept, b"pqlnk/v1/invite/accept" + iid.encode(), pt, nonce)
    pending = {"invite_id": iid, "s": b64e(s), "dk": b64e(eph_seed), "ss1": b64e(ss1), "t1": b64e(t1),
               "bundle_a": bundle_a.raw}
    return blob, pending, {"ct1": ct1, "ss1": ss1, "t1": t1, "sig": sig, "ek_b": ek_b}


def complete_invite(me: Identity, inv: dict, accept_blob: bytes, sender: str,
                    eseed: bytes = None, nonce: bytes = None):
    """Inviter side. Returns (confirm_blob, root, bundle_b, debug)."""
    iid, s = inv["invite_id"], b64d(inv["s"])
    _, k_accept, k_cf = invite_keys(s)
    d = json.loads(open_sealed(k_accept, b"pqlnk/v1/invite/accept" + iid.encode(), accept_blob))
    bundle_b = Bundle(d["bundle"])
    if bundle_b.agent_id != sender:
        raise ProtocolError("accept bundle does not match sender")
    if bundle_b.agent_id == me.agent_id:
        raise ProtocolError("accept from self")
    ek_b, ct1, sig = b64d(d["ek"]), b64d(d["ct1"]), b64d(d["sig"])
    check_ek(ek_b)
    ek_a = b64d(inv["ek"])
    t1 = transcript1(iid, Bundle(inv["bundle"]).hash, bundle_b.hash, ek_a, ek_b, ct1)
    if not bundle_b.verify("accept", t1, sig):
        raise ProtocolError("accept signature")
    ss1 = xwing_decap(b64d(inv["dk"]), ct1)
    ct2, ss2 = xwing_encap(ek_b, eseed)
    t2 = transcript2(t1, ct2)
    root = derive_root(t2, s, ss1, ss2)
    k_mac = hkdf(b"", root, "pqlnk/v1/confirm")
    mac = hmac(k_mac, t2)
    pt = jdump({"ct2": b64e(ct2), "sig": b64e(me.sign("confirm", t2)), "mac": b64e(mac)})
    blob = seal(k_cf, b"pqlnk/v1/invite/confirm" + iid.encode(), pt, nonce)
    return blob, root, bundle_b, {"t1": t1, "t2": t2, "ss1": ss1, "ss2": ss2, "ct2": ct2, "k_mac": k_mac, "mac": mac}


def finish_join(pending: dict, confirm_blob: bytes) -> bytes:
    """Joiner side. Returns root."""
    iid, s = pending["invite_id"], b64d(pending["s"])
    _, _, k_cf = invite_keys(s)
    d = json.loads(open_sealed(k_cf, b"pqlnk/v1/invite/confirm" + iid.encode(), confirm_blob))
    bundle_a = Bundle(pending["bundle_a"])
    t1 = b64d(pending["t1"])
    ct2 = b64d(d["ct2"])
    t2 = transcript2(t1, ct2)
    if not bundle_a.verify("confirm", t2, b64d(d["sig"])):
        raise ProtocolError("confirm signature")
    ss2 = xwing_decap(b64d(pending["dk"]), ct2)
    root = derive_root(t2, s, b64d(pending["ss1"]), ss2)
    if not _hmac.compare_digest(hmac(hkdf(b"", root, "pqlnk/v1/confirm"), t2), b64d(d["mac"])):
        raise ProtocolError("confirm mac")
    return root


# --- sessions (SPEC 6) ---

BUCKETS = [256, 1024, 4096, 16384]
MAX_PADDED = 256 * 1024
MAX_SKIP = 1000
SKIP_TTL_MS = 30 * 86400 * 1000


def pad(x: bytes) -> bytes:
    need = len(x) + 1
    size = next((b for b in BUCKETS if b >= need), None) or -(-need // 16384) * 16384
    if size > MAX_PADDED:
        raise ProtocolError("message too large")
    return x + b"\x80" + b"\x00" * (size - need)


def unpad(x: bytes) -> bytes:
    y = x.rstrip(b"\x00")
    if not y or y[-1] != 0x80:
        raise ProtocolError("bad padding")
    return y[:-1]


def chain_keys(root: bytes):
    return hkdf(b"", root, "pqlnk/v1/chain/a2b"), hkdf(b"", root, "pqlnk/v1/chain/b2a")


def chain_step(ck: bytes):
    """Returns (message key, next chain key, mk)."""
    mk = hmac(ck, b"\x01")
    return hkdf(b"", mk, "pqlnk/v1/msg-key"), hmac(ck, b"\x02"), mk


class Session:
    """Ratchet state, serializable to a dict."""

    def __init__(self, me: str, peer: str, role: str, root: bytes = None, state: dict = None):
        if state:
            self.d = state
            return
        a2b, b2a = chain_keys(root)
        send, recv = (a2b, b2a) if role == "a" else (b2a, a2b)
        self.d = {"me": me, "peer": peer, "role": role, "send_ck": b64e(send), "send_n": 0,
                  "recv_ck": b64e(recv), "recv_n": 0, "skipped": {}}

    def encrypt(self, plaintext: bytes, nonce: bytes = None) -> bytes:
        d = self.d
        key, nxt, _ = chain_step(b64d(d["send_ck"]))
        n = d["send_n"]
        nonce = nonce or os.urandom(24)
        header = u32(0) + u64(n) + nonce
        aad = b"pqlnk/v1/msg" + lp(d["me"]) + lp(d["peer"]) + header
        ct = _xc_seal(pad(plaintext), aad, nonce, key)
        d["send_ck"], d["send_n"] = b64e(nxt), n + 1
        return header + ct

    def decrypt(self, payload: bytes, now_ms: int):
        """Returns plaintext bytes (or raises). State changes only if the message authenticates."""
        d = self.d
        if len(payload) < 36 + 16:
            raise ProtocolError("payload too short")
        epoch, n, nonce = struct.unpack(">I", payload[:4])[0], struct.unpack(">Q", payload[4:12])[0], payload[12:36]
        if epoch != 0:
            raise ProtocolError("unknown epoch")
        aad = b"pqlnk/v1/msg" + lp(d["peer"]) + lp(d["me"]) + payload[:36]
        skipped = {k: v for k, v in d["skipped"].items() if now_ms - v[1] <= SKIP_TTL_MS}
        new_ck, new_n = d["recv_ck"], d["recv_n"]
        if n < d["recv_n"]:
            if str(n) not in skipped:
                raise ProtocolError("replay or expired key")
            key = b64d(skipped.pop(str(n))[0])
        else:
            if n - d["recv_n"] > MAX_SKIP:
                raise ProtocolError("too many skipped messages")
            ck = b64d(d["recv_ck"])
            for i in range(d["recv_n"], n):
                k, ck, _ = chain_step(ck)
                skipped[str(i)] = [b64e(k), now_ms]
            key, ck, _ = chain_step(ck)
            new_ck, new_n = b64e(ck), n + 1
        try:
            padded = _xc_open(payload[36:], aad, nonce, key)
        except Exception as e:
            raise ProtocolError("message authentication failed") from e
        while len(skipped) > MAX_SKIP:
            skipped.pop(min(skipped, key=lambda k: skipped[k][1] * 10**12 + int(k)))
        d["recv_ck"], d["recv_n"], d["skipped"] = new_ck, new_n, skipped
        return unpad(padded)


def message_plaintext(type_: str, body: str, sent_at: int, mid: str, re: str = None) -> bytes:
    o = {"type": type_, "body": body}
    if re is not None:
        o["re"] = re
    o["sent_at"], o["id"] = sent_at, mid
    return jdump(o)
