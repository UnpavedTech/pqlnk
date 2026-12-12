"""Reproduce every value in docs/test-vectors.json."""

import json
import pathlib

import pytest

from pqlnk import core as c
from pqlnk.core import b64d, b64e

V = json.loads((pathlib.Path(__file__).resolve().parents[3] / "docs/test-vectors.json").read_text())


@pytest.fixture(scope="module")
def ids():
    return {k: c.Identity(b64d(v["seed_ed"]), b64d(v["seed_dsa"])) for k, v in V["identities"].items()}


@pytest.fixture(scope="module")
def run(ids):
    """Full deterministic run using the vector randomness."""
    inv, hs, ses = V["invite"], V["handshake"], V["session"]
    a, b = ids["a"], ids["b"]
    ba, bb = V["bundles"]["a"]["json"], V["bundles"]["b"]["json"]
    offer = b64d(inv["offer"])
    offer_pt = json.loads(inv["offer_plaintext_utf8"])
    created = c.create_invite(c.make_bundle(a, ba["name"], ba["relay"], ba["created_at"]), "https://relay.example",
                              offer_pt["note"], offer_pt["expires_at"], s=b64d(inv["secret"]),
                              eph_seed=b64d(inv["ephemeral_a_seed"]), nonce=offer[:24])
    opened = c.open_offer(created["invite_id"], b64d(inv["secret"]), offer, now_ms=1800000000000)
    _, pending, acc = c.accept_offer(b, bb, created["invite_id"], b64d(inv["secret"]), opened,
                                     eph_seed=b64d(inv["ephemeral_b_seed"]), eseed=b64d(hs["encap1_randomness"]))
    accept_blob = c.seal(c.invite_keys(b64d(inv["secret"]))[1], b"pqlnk/v1/invite/accept" + created["invite_id"].encode(),
                         c.jdump({"bundle": bb, "ek": b64e(acc["ek_b"]), "ct1": b64e(acc["ct1"]), "sig": b64e(acc["sig"])}))
    confirm, root_a, _, dbg = c.complete_invite(a, created, accept_blob, b.agent_id, eseed=b64d(hs["encap2_randomness"]))
    root_b = c.finish_join(pending, confirm)
    return {"created": created, "acc": acc, "dbg": dbg, "root_a": root_a, "root_b": root_b}


def test_identities(ids):
    for k, v in V["identities"].items():
        i = ids[k]
        assert b64e(i.ed_pub) == v["ed_pub"]
        assert b64e(i.dsa_pub) == v["dsa_pub"]
        assert i.agent_id == v["agent_id"]
        assert i.fingerprint == v["fingerprint"]


def test_signature(ids):
    s = V["signature"]
    sig = ids[s["signer"]].sign(s["label"], s["data_utf8"].encode())
    assert b64e(sig) == s["sig"]
    i = ids[s["signer"]]
    assert c.verify(i.ed_pub, i.dsa_pub, s["label"], s["data_utf8"].encode(), sig)
    assert not c.verify(i.ed_pub, i.dsa_pub, s["label"], b"other", sig)


def test_bundles(ids):
    for k, v in V["bundles"].items():
        j = v["json"]
        mine = c.make_bundle(ids[k], j["name"], j["relay"], j["created_at"])
        assert mine == j
        bnd = c.Bundle(j)
        assert b64e(c.H(bnd.tbs)) == v["tbs_sha256"]
        assert bnd.agent_id == V["identities"][k]["agent_id"]
        bad = dict(j, name=j["name"] + "x")
        with pytest.raises(c.ProtocolError):
            c.Bundle(bad)


def test_invite(run):
    inv, cr = V["invite"], run["created"]
    s = b64d(inv["secret"])
    k_offer, k_accept, k_cf = c.invite_keys(s)
    assert cr["invite_id"] == inv["invite_id"]
    assert (b64e(k_offer), b64e(k_accept), b64e(k_cf)) == (inv["k_offer"], inv["k_accept"], inv["k_confirm_seal"])
    assert cr["ek"] == inv["ek_a"]
    assert b64e(c.xwing_ek(b64d(inv["ephemeral_b_seed"]))) == inv["ek_b"]
    assert cr["link"] == inv["link"]
    assert c.parse_link(inv["link"]) == ("https://relay.example", inv["invite_id"], s)
    assert ("pqlnk/v1/invite/offer" + cr["invite_id"]) == inv["offer_aad_utf8"]
    assert b64e(b64d(inv["offer"])[:24]) == inv["offer_nonce"]
    # JSON byte form is not significant (SPEC 2): compare parsed values, then seal the vector's exact bytes.
    assert json.loads(cr["offer_pt"]) == json.loads(inv["offer_plaintext_utf8"])
    aad = inv["offer_aad_utf8"].encode()
    sealed = c.seal(k_offer, aad, inv["offer_plaintext_utf8"].encode(), b64d(inv["offer_nonce"]))
    assert b64e(sealed) == inv["offer"]
    hs = V["handshake"]
    for step, key in (("accept", k_accept), ("confirm", k_cf)):
        aad = f"pqlnk/v1/invite/{step}{inv['invite_id']}".encode()
        pt = hs[f"{step}_plaintext_utf8"].encode()
        assert b64e(c.seal(key, aad, pt, b64d(hs[f"{step}_nonce"]))) == hs[step]
        assert c.open_sealed(key, aad, b64d(hs[step])) == pt


def test_handshake(run):
    hs, acc, dbg = V["handshake"], run["acc"], run["dbg"]
    assert b64e(acc["ct1"]) == hs["ct1"]
    assert b64e(acc["ss1"]) == hs["ss1"] == b64e(dbg["ss1"])
    assert b64e(acc["t1"]) == hs["t1"] == b64e(dbg["t1"])
    assert b64e(acc["sig"]) == hs["accept_sig_by_b"]
    assert b64e(dbg["ct2"]) == hs["ct2"]
    assert b64e(dbg["ss2"]) == hs["ss2"]
    assert b64e(dbg["t2"]) == hs["t2"]
    assert b64e(run["root_a"]) == hs["root"] == b64e(run["root_b"])
    assert b64e(dbg["k_mac"]) == hs["k_confirm"]
    assert b64e(dbg["mac"]) == hs["confirm_mac"]


def test_session(run, ids):
    ses = V["session"]
    root = run["root_a"]
    a2b, b2a = c.chain_keys(root)
    assert (b64e(a2b), b64e(b2a)) == (ses["ck_a2b"], ses["ck_b2a"])
    key0, _, mk0 = c.chain_step(a2b)
    assert (b64e(mk0), b64e(key0)) == (ses["a2b_msg0_mk"], ses["a2b_msg0_key"])
    assert c.safety_code(ids["a"].agent_id, ids["b"].agent_id) == ses["safety_code"]
    A, B = ids["a"].agent_id, ids["b"].agent_id
    sa, sb = c.Session(A, B, "a", root), c.Session(B, A, "b", root)
    for sender, receiver, msgs in ((sa, sb, ses["a2b_messages"]), (sb, sa, ses["b2a_messages"])):
        for m in msgs:
            payload = b64d(m["payload"])
            pt = json.loads(m["plaintext_json"])
            built = c.message_plaintext(pt["type"], pt["body"], pt["sent_at"], pt["id"], pt.get("re"))
            assert built.decode() == m["plaintext_json"]
            assert b64e(sender.encrypt(built, nonce=payload[12:36])) == m["payload"]
            assert receiver.decrypt(payload, 0).decode() == m["plaintext_json"]
            with pytest.raises(c.ProtocolError):
                receiver.decrypt(payload, 0)  # replay


def test_out_of_order(run, ids):
    A, B = ids["a"].agent_id, ids["b"].agent_id
    sa, sb = c.Session(A, B, "a", run["root_a"]), c.Session(B, A, "b", run["root_b"])
    p = [sa.encrypt(b"m%d" % i) for i in range(3)]
    assert sb.decrypt(p[2], 0) == b"m2"
    assert sb.decrypt(p[0], 0) == b"m0"
    assert sb.decrypt(p[1], 0) == b"m1"
    tampered = bytearray(sa.encrypt(b"x"))
    tampered[-1] ^= 1
    before = dict(sb.d)
    with pytest.raises(c.ProtocolError):
        sb.decrypt(bytes(tampered), 0)
    assert sb.d == before


def test_pad():
    assert len(c.pad(b"")) == 256 and len(c.pad(b"a" * 255)) == 256 and len(c.pad(b"a" * 256)) == 1024 and len(c.pad(b"a" * 20000)) == 32768
    assert c.unpad(c.pad(b"hi\x00")) == b"hi\x00"
