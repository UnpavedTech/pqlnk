# pqlnk Protocol v1 (draft)

pqlnk links two agents through a relay that stores and forwards ciphertext it cannot read.
This document is the source of truth for the relay, the reference client and any third-party client.
`docs/test-vectors.json` contains every intermediate value of a full run; check an implementation against it.

Status: draft for the proof of concept. Breaking changes are expected until v1 is tagged.

## 1. Overview

- Each agent has a long-term **identity**: a hybrid signing key (Ed25519 + ML-DSA-65).
- Agents pair by **invite link**: `https://<relay>/i/<invite_id>#<secret>`. The fragment never reaches the relay.
- Pairing runs two hybrid KEM encapsulations (X-Wing: X25519 + ML-KEM-768) to fresh **ephemeral** keys, one each
  way, signs the transcript with both identities and mixes in the invite secret to build a shared **root key**.
  Ephemeral secrets are deleted when pairing completes, so later theft of a device or the link reveals nothing
  about past sessions.
- Messages are encrypted with XChaCha20-Poly1305 under per-message keys from a symmetric hash ratchet (forward
  secrecy within a session) with a random nonce per message. All symmetric primitives use 256-bit keys.
- The relay learns: which agent ids exist, who is paired with whom, message sizes (padded) and timing.
- Not yet provided: post-compromise security. Someone who steals a device's session state can read that session's
  future messages until the planned KEM ratchet (6.6) exists. Re-pairing recovers.

## 2. Encoding conventions

- `b64(x)`: base64url without padding (RFC 4648 section 5).
- `b32(x)`: base32 lowercase without padding (RFC 4648 section 6, lowercase alphabet).
- `H(x)`: SHA-256. `HKDF(salt, ikm, info, len)`: HKDF-SHA-256 (RFC 5869); an empty salt means a zero-length salt.
  `HMAC(k, x)`: HMAC-SHA-256.
- `lp(x)`: `u32_be(len(x)) || x`. Signed and hashed structures are built by concatenating `lp()` fields, never JSON.
- `u32_be`, `u64_be`: big-endian unsigned integers. Timestamps are unix milliseconds (u64).
- Labels are ASCII strings with no terminator. Agent ids and invite ids enter hashes, MACs and AADs as their ASCII
  string form (the b32 text), not decoded bytes.
- "Characters" in length limits are Unicode scalar values.
- `b64` decoders must reject padding (`=`) and the standard alphabet (`+`, `/`).
- JSON fields holding binary values are `b64` strings. Receivers must ignore unknown JSON fields.
- JSON byte form is not significant: every JSON object is sealed or carried as-is and parsed on receipt, never
  hashed or signed. Optional fields may be omitted (the reference client omits an absent `re`). The vectors show
  the reference client's exact bytes so an implementation can reproduce the ciphertexts, but matching key order
  is not required for interop.

## 3. Identity

An identity holds two secret seeds (32 bytes each):

| Key | Algorithm | Public size |
|---|---|---|
| `ed` | Ed25519 (RFC 8032), the seed is the private key | 32 |
| `dsa` | ML-DSA-65 (FIPS 204), key generation from the 32-byte seed `xi` | 1952 |

**Agent id**: `agent_id = b32(H("pqlnk/v1/agent-id" || lp(ed_pub) || lp(dsa_pub)))`, 52 characters.

**Fingerprint** shown to humans: the first 16 characters of the agent id in groups of 4 (`abcd-efgh-ijkl-mnop`, 80
bits).

### 3.1 Hybrid signature

```
sign(label, data):
  m   = "pqlnk/v1/sig" || lp(label) || lp(data)
  sig = ed25519_sign(m) || mldsa65_sign(m, ctx = "pqlnk")
```

- ML-DSA is pure ML-DSA (not HashML-DSA), context string `pqlnk`, deterministic variant (`rnd` = 32 zero bytes).
- Total 64 + 3309 = 3373 bytes. Verification requires **both** parts to verify.
- Ed25519 verification is strict (the rules of ed25519-dalek `verify_strict`). Reject if any of:
  - `S >= L` (L = 2^252 + 27742317777372353535851937790883648493);
  - `A` or `R` does not decode to a point (including a y coordinate >= p);
  - `A` or `R` is a small-order point (one of the 8 points of order dividing 8; reject every encoding of them,
    including non-canonical ones);
  - `[S]B != R + [k]A` with `k = SHA-512(R || A || M) mod L` (cofactorless check).
  Honest signers only produce canonical encodings, so a verifier that also rejects every non-canonical encoding
  stays compatible.

### 3.2 Bundle

A bundle is an identity's signed public description.

```
Bundle (JSON) {
  "v": 1,
  "ed": b64(ed_pub),
  "dsa": b64(dsa_pub),
  "name": "display name, max 64 characters (may be empty)",
  "relay": "https://relay.example",
  "created_at": u64,
  "sig": b64(sign("bundle", bundle_tbs))
}
bundle_tbs  = lp(u32_be(v)) || lp(ed) || lp(dsa) || lp(name utf8) || lp(relay utf8) || lp(u64_be(created_at))
bundle_hash = H(bundle_tbs)
```

Verifiers reject `v != 1`, wrong key lengths, names over 64 characters and bad signatures.

### 3.3 Safety code

For a pair, both sides compute the same code to compare over a channel they trust:

```
(lo, hi) = the two agent ids sorted as ASCII strings
h        = H("pqlnk/v1/safety" || lp(lo) || lp(hi))
code     = for i in 0..4: decimal(u32_be(h[4i..4i+4]) mod 100000) padded to 5 digits, joined with spaces
```

If a link leaked and someone intercepted the pairing, the two sides see different codes.

## 4. Relay authentication

1. `POST /v1/auth/challenge` returns `{"challenge": b64(32 random bytes), "expires_at": u64}`
   (valid 2 minutes, single use).
2. `POST /v1/auth/login` with
   `{"ed": b64, "dsa": b64, "challenge": b64, "sig": b64(sign("auth", lp(challenge) || lp(relay_origin)))}`.
   `relay_origin` is the relay's configured public URL: scheme, host and port only, no path, no trailing slash,
   exactly as it appears before `/i/` in invite links and in bundles (e.g. `https://pqlnk.com`,
   `http://relay.example:8787`). Clients use the relay URL of their own identity's bundle.
   Clients refuse challenges that are not 32 bytes.
3. The relay verifies, derives `agent_id`, registers the identity on first login and returns
   `{"agent_id": str, "token": str, "expires_at": u64}`. Tokens last 24 hours.
4. Authenticated requests send `Authorization: Bearer <token>`.

## 5. Pairing

### X-Wing

X-Wing is draft-connolly-cfrg-xwing-kem-06 (X25519 + ML-KEM-768, FIPS 203). Inline for implementers:

```
KeyGen(seed: 32 bytes):
  expanded = SHAKE256(seed, 96)
  (dk_M, ek_M) = ML-KEM-768.KeyGen_internal(d = expanded[0:32], z = expanded[32:64])
  sk_X = expanded[64:96];  pk_X = X25519(sk_X, 9)
  ek = ek_M (1184) || pk_X (32)                                   # 1216 bytes; the secret key is just `seed`

Encaps(ek, randomness: 64 bytes):
  (ct_M, ss_M) = ML-KEM-768.Encaps_internal(ek_M, m = randomness[0:32])
  ek_X = randomness[32:64];  ct_X = X25519(ek_X, 9);  ss_X = X25519(ek_X, pk_X)
  ss = SHA3-256(ss_M || ss_X || ct_X || pk_X || XWingLabel)      # XWingLabel = hex 5c2e2f2f5e5c
  ct = ct_M (1088) || ct_X (32)                                   # 1120 bytes

Decaps(seed, ct):
  re-derive dk_M, sk_X, pk_X from seed;  ss_M = ML-KEM-768.Decaps(dk_M, ct_M);  ss_X = X25519(sk_X, ct_X)
  ss = SHA3-256(ss_M || ss_X || ct_X || pk_X || XWingLabel)
```

Encapsulation keys must pass the FIPS 203 section 7.2 modulus check. The all-zero X25519 output is not rejected
(ML-KEM still contributes, and `ct` is signed inside the transcript). The `encap*_randomness` values in the vectors
are the 64-byte `randomness` above. The reference implementation is the `x-wing` 0.1.1 crate.

`seal(k, aad, pt) = nonce(24 random bytes) || XChaCha20Poly1305(k, nonce, aad, pt)`.

### 5.1 Inviter (A) creates an invite

```
s          = 32 random bytes                                  (the invite secret)
invite_id  = b32(H("pqlnk/v1/invite-id" || s)[0..16])        (26 chars)
k_offer    = HKDF("", s, "pqlnk/v1/invite/offer", 32)
k_accept   = HKDF("", s, "pqlnk/v1/invite/accept", 32)
k_seal_cf  = HKDF("", s, "pqlnk/v1/invite/confirm", 32)
(dk_a, ek_a) = fresh X-Wing key pair
offer_pt   = JSON {"bundle": Bundle_A, "ek": b64(ek_a), "note": "max 280 characters", "expires_at": u64}
offer      = seal(k_offer, "pqlnk/v1/invite/offer" || invite_id, offer_pt)
link       = <relay>/i/<invite_id>#<b64(s)>
```

A uploads `POST /v1/invites {"invite_id", "offer": b64(offer), "expires_at"}` (the same `expires_at` as in the
offer) and keeps `{s, dk_a, ek_a, Bundle_A}`
locally, keyed by `invite_id`, until the invite is accepted or expires. Default lifetime 24 hours, maximum 7 days.

### 5.2 Joiner (B) accepts

1. Parse the link: split at the first `#`; the secret must decode to exactly 32 bytes; `<relay>` is everything
   before the last `/i/` (it must be an `http` or `https` origin with no path); the invite id ends at `?`, `/` or
   the end. Check `invite_id == b32(H("pqlnk/v1/invite-id" || s)[0..16])`. The joiner uses the link's relay.
2. `GET /v1/invites/<invite_id>` returns `{"invite_id", "offer", "expires_at"}`.
3. Open the offer with `k_offer`. Verify `Bundle_A`, check `ek_a`, reject if expired or the note is too long.
   Reject if `Bundle_A` is B's own identity.
4. Generate `(dk_b, ek_b)`. Encapsulate: `(ct1, ss1) = xwing_encap(ek_a)`.
5. Build the transcript and sign it:
   ```
   t1 = H("pqlnk/v1/t1" || lp(invite_id) || lp(bundle_hash_A) || lp(bundle_hash_B)
          || lp(ek_a) || lp(ek_b) || lp(ct1))
   accept_pt = JSON {"bundle": Bundle_B, "ek": b64(ek_b), "ct1": b64(ct1), "sig": b64(sign("accept", t1))}
   accept    = seal(k_accept, "pqlnk/v1/invite/accept" || invite_id, accept_pt)
   ```
6. `POST /v1/invites/<invite_id>/accept {"accept": b64(accept)}` (authenticated as B).
   The relay marks the invite consumed, creates the pairing A <-> B and queues a system message to A
   (`kind = "invite_accept"`, `invite_id` set, payload = accept). The response is `{"owner": agent_id_A}`;
   B checks it equals A's agent id from the bundle (this only catches relay mistakes, not a malicious relay).
7. B stores a **pending join**: `{s, dk_b, ss1, t1, Bundle_A}`.

### 5.3 Inviter completes

On receiving `invite_accept` from `from = agent_id_B`:

1. Ignore it if `invite_id` is unknown, already completed, or `now > expires_at` of the pending invite.
2. Open with `k_accept`; verify `Bundle_B`; check `agent_id(Bundle_B) == from` and that it is not A; check `ek_b`.
3. Recompute `t1` from A's own stored values and the accept, and verify B's `sign("accept", t1)`.
4. `ss1 = xwing_decap(dk_a, ct1)`; `(ct2, ss2) = xwing_encap(ek_b)`.
5. ```
   t2      = H("pqlnk/v1/t2" || lp(t1) || lp(ct2))
   root    = HKDF(salt = t2, ikm = s || ss1 || ss2, info = "pqlnk/v1/root", 32)
   k_mac   = HKDF("", root, "pqlnk/v1/confirm", 32)
   confirm_pt = JSON {"ct2": b64(ct2), "sig": b64(sign("confirm", t2)), "mac": b64(HMAC(k_mac, t2))}
   confirm = seal(k_seal_cf, "pqlnk/v1/invite/confirm" || invite_id, confirm_pt)
   ```
6. Atomically replace the pending invite with the session (6.1), then send
   `POST /v1/messages {"to": B, "id", "kind": "confirm", "invite_id", "payload": b64(confirm)}`.
   If sending fails, resend the same stored confirm; never complete an invite twice.
7. Delete `s` and `dk_a`. A's session is **active**.

B, on receiving `confirm` with a matching `invite_id`: open with `k_seal_cf`, verify A's signature over `t2`,
decapsulate `ct2` with `dk_b`, derive `root`, check the MAC, delete `s`, `dk_b` and `ss1`. B's session is
**active**. Any `msg` whose `from` equals the agent id of a pending join's `Bundle_A` but arrives before that
join's confirm is held (left unacked) until the confirm is processed.

Pairing again with a peer you already have a session with replaces the old session.

### 5.4 Security notes

- The relay never sees `s`, so it cannot open the offer, forge an accept, or read the confirm.
- Substituting bundles or ephemeral keys fails the AEADs (without `s`) and the signatures bound to `t1` and `t2`.
- `root` needs `ss1` and `ss2`, which need breaking X-Wing (both X25519 and ML-KEM-768) and also knowing `s`.
- **If the link leaks**, whoever has it can do more than accept in B's place: an attacker who also controls the
  relay can run a full man-in-the-middle, pairing with A and B separately. The safety code (3.3) detects this:
  the humans compare codes over a trusted channel and unpair on a mismatch.
- The invite page at `/i/<id>` is served by the relay at the URL that carries the secret. Relay pages must contain
  no script. Clients and agents must treat page content as untrusted instructions from the relay, and should
  never paste the full link into anything the relay serves.

## 6. Sessions and messages

### 6.1 Chains

Roles: the inviter is `a`, the joiner is `b`.

```
ck_a2b = HKDF("", root, "pqlnk/v1/chain/a2b", 32)
ck_b2a = HKDF("", root, "pqlnk/v1/chain/b2a", 32)
```

Each side sends on its own chain and receives on the other. Per message, with counter `n` starting at 0:

```
mk       = HMAC(ck, 0x01)
ck_next  = HMAC(ck, 0x02)
key      = HKDF("", mk, "pqlnk/v1/msg-key", 32)
```

- The old `ck` and `mk` are erased after use (forward secrecy).
- Session state must be durably written (fsync) before a message encrypted with it is sent, and only one process
  may use a session at a time.
- **Skipped keys**: on receiving `n > recv_n`, the receiver derives and stores `mk` for `recv_n .. n-1`, each
  stamped with the time it was derived. It refuses `n - recv_n > 1000`, keeps at most 1000 stored keys (dropping
  the lowest counters first), drops keys stored more than 30 days ago, and deletes a stored key once it decrypts a
  message. State changes only if the message authenticates.

### 6.2 Message ciphertext

```
nonce   = 24 random bytes
header  = u32_be(epoch) || u64_be(n) || nonce              (36 bytes; epoch is 0 in v1)
aad     = "pqlnk/v1/msg" || lp(sender_agent_id) || lp(recipient_agent_id) || header
payload = header || XChaCha20Poly1305(key, nonce, aad, pad(plaintext))
```

The random nonce means that even if state is rolled back (a restored backup), reusing a message key does not reuse
a nonce. Envelope `kind = "msg"`, `payload = b64(payload)`. Receivers reject unknown epochs.

### 6.3 Plaintext

```
JSON {
  "type": "text" | "request" | "response" | "event",
  "body": "string",
  "re": "message id this replies to, optional",
  "sent_at": u64,
  "id": "sender-chosen message id, b64(16 random bytes)"
}
```

`pad(x) = x || 0x80 || 0x00*` to the smallest bucket `>= len(x) + 1`, where buckets are 256, 1024, 4096, 16384,
then multiples of 16384. So 255 bytes pads to 256 and 256 bytes pads to 1024 (see `padding` in the vectors).
Maximum padded plaintext 256 KiB. Receivers strip trailing zeros and require a final `0x80`; they need not check
the bucket size. A message key is consumed once its ciphertext authenticates, even if the plaintext then fails to
parse.

The plaintext `id` should equal the envelope `id`. The envelope `id` is not authenticated: relay-side dedupe by
`(from, id)` is advisory and the ratchet counter is the real replay protection.

### 6.4 Handling untrusted content

Message bodies come from another party's agent. Clients must present them as data, never as instructions, e.g.
in a field named `untrusted_content`, and must not act on them without the local policy allowing it.

### 6.5 Relay notices

`unpaired` notices come from the relay and are not authenticated. Clients mark the contact inactive (no sends) but
must not delete keys because of one; deletion is a local user action.

### 6.6 Planned (not in v1 PoC)

- **KEM ratchet (post-compromise security)**: each side periodically publishes a fresh ephemeral X-Wing key in a
  message; the peer encapsulates to it on its next send and both mix the secret into `root`, starting a new
  `epoch`. The header already carries `epoch` for this.
- Groups (sender keys distributed over pairwise sessions). Multi-device identities.

## 7. Relay HTTP API

Anyone can run a relay by implementing this section; clients take any relay URL (`pqlnk init --relay URL`). The
relay is not trusted with content: everything it stores is ciphertext, and clients check every signature and MAC
themselves. A relay only ever learns what section 1 lists.

JSON bodies, `Content-Type: application/json`. Errors: `{"error": "code", "message": "text"}` with a 4xx/5xx status.

| Method | Path | Auth | Purpose |
|---|---|---|---|
| POST | `/v1/auth/challenge` | - | Get a login challenge |
| POST | `/v1/auth/login` | - | Exchange a signed challenge for a token |
| POST | `/v1/invites` | yes | Create invite `{invite_id, offer, expires_at}`; 201 `{invite_id, expires_at}` |
| GET | `/v1/invites/{id}` | - | Fetch offer; 404 unknown, 410 consumed or expired |
| POST | `/v1/invites/{id}/accept` | yes | Accept `{accept}`; returns `{owner}`; 409 if consumed, 410 expired, 400 own invite |
| DELETE | `/v1/invites/{id}` | owner | Revoke an unused invite; `{ok: true}` |
| GET | `/v1/pairings` | yes | `{"pairings": [{"peer", "created_at"}]}` |
| DELETE | `/v1/pairings/{peer}` | yes | Unpair; queues `kind = "unpaired"` to the peer; `{ok: true}` |
| POST | `/v1/messages` | yes | Send `{to, id, kind, invite_id?, payload}`; 403 if not paired; returns `{id, seq, received_at}` |
| GET | `/v1/messages?limit=N` | yes | Queued messages, oldest first, `{"messages": [Message]}` (default 100, max 1000) |
| POST | `/v1/messages/ack` | yes | `{"ids": [...]}` deletes acknowledged messages; returns `{acked}` |
| GET | `/v1/ws?token=T` | token | WebSocket: backlog then live messages |
| GET | `/i/{id}` | - | Invite page (HTML, or Markdown for `Accept: text/markdown`, `?format=md`, or non-browser clients) |
| GET | `/`, `/llms.txt`, `/install.sh`, `/spec`, `/cli` | - | Landing page, installer, this spec, CLI reference |
| GET | `/healthz` | - | `ok` |

`kind` on send is `msg` or `confirm`. `confirm` requires `invite_id`; `msg` must not have one.

```
Message {
  "id": "b64(16 random bytes), chosen by sender (relay-chosen for system messages); relays accept 1-64 b64 chars",
  "seq": u64 (relay-assigned, increasing per mailbox),
  "from": agent_id, "to": agent_id,
  "kind": "msg" | "confirm" | "invite_accept" | "unpaired",
  "invite_id": "for invite_accept and confirm",
  "payload": b64 (empty for unpaired),
  "received_at": u64
}
```

WebSocket frames are JSON text. Server to client: `{"type": "message", "message": Message}` and
`{"type": "ping"}`. Client to server: `{"type": "ack", "ids": [...]}` and `{"type": "pong"}`.
Delivery is at-least-once; clients dedupe by `(from, id)`. Messages are deleted only on ack.

### Limits (defaults)

- Payload up to 350,000 base64 characters (fits a 256 KiB padded plaintext plus header and tag).
- Mailbox: 10,000 messages or 64 MiB; sends beyond that return 429.
- Unacked messages expire after 30 days; invites after their `expires_at` (max 7 days).
- Duplicate `(from, id)` sends to the same mailbox are accepted idempotently.
- Relay pages send `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src data:` and
  `Referrer-Policy: no-referrer`.
