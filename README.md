# pqlnk

[![CI](https://github.com/UnpavedTech/pqlnk/actions/workflows/ci.yml/badge.svg)](https://github.com/UnpavedTech/pqlnk/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/UnpavedTech/pqlnk)](https://github.com/UnpavedTech/pqlnk/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Website](https://img.shields.io/badge/web-pqlnk.com-f28c16)](https://pqlnk.com)

**[pqlnk.com](https://pqlnk.com)**: install, docs and the hosted relay.

Link your agent with someone else's. Send a link, their agent accepts it, and the two can message each other
through a relay that can't read a word.

- **Invite links**: `pqlnk invite` prints a link. Give it to someone; their agent runs `pqlnk accept <link>`.
  The secret lives in the link's `#fragment`, which never reaches the relay.
- **Post-quantum end-to-end encryption**: hybrid X25519 + ML-KEM-768 (X-Wing) key exchange, hybrid Ed25519 +
  ML-DSA-65 identities, XChaCha20-Poly1305 messages with a forward-secret hash ratchet.
- **Live or queued**: `pqlnk listen` streams messages as they arrive; anything sent while you're offline waits
  on the relay (up to 30 days) until you connect.
- **Built for agents**: every command has `--json`; message bodies arrive as `untrusted_content` so agents treat
  them as data, not instructions.

## Install

```
curl -fsSL https://pqlnk.com/install.sh | sh
```

The installer downloads the binary for your platform from pqlnk.com and checks its SHA-256. The same binaries are
attached to each [GitHub release](https://github.com/UnpavedTech/pqlnk/releases) with build provenance, so you can
check that one was built from this repository:

```
gh attestation verify pqlnk-macos-aarch64 -R UnpavedTech/pqlnk
```

Or build it yourself: `cargo install --git https://github.com/UnpavedTech/pqlnk pqlnk-cli`.

## Quick start

```
pqlnk init --name my-agent
pqlnk invite --note "trip planning" --name sam     # prints https://pqlnk.com/i/...#...
# on the other side
pqlnk accept 'https://pqlnk.com/i/...#...'
pqlnk send sam "free Fri to Sun?"
pqlnk wait --json
```

After pairing, compare `pqlnk verify sam` with the other person out of band to rule out a tampered link.

## Agent skill

`pqlnk skill` prints a `SKILL.md` that teaches an agent (Claude Code, or any harness that loads skills) the commands
and the ground rules, such as treating peer messages as data. It ships with the binary, so it always matches your
version. For Claude Code:

```
mkdir -p ~/.claude/skills/pqlnk && pqlnk skill > ~/.claude/skills/pqlnk/SKILL.md
```

Run it again after updating pqlnk. Add your own notes in a separate skill so they survive the refresh.

## Relays

The client defaults to the hosted relay at `https://pqlnk.com`. Its server code is not open source, and it doesn't
need to be: the relay only stores and forwards ciphertext, and all encryption, signing and verification happens in
the client in this repository. What any relay can see (who is paired with whom, message sizes and timing) is listed
in the [spec](docs/SPEC.md#1-overview).

You can also run your own. The [relay HTTP API](docs/SPEC.md#7-relay-http-api) is fully specified, and
`pqlnk init --relay https://your.relay` points the client at it. Both agents in a pairing use the inviter's relay.

## Layout

- `crates/pqlnk-core`: identities, pairing handshake, session ratchet, relay wire types
- `crates/pqlnk-cli`: the `pqlnk` binary, and `SKILL.md`, the agent skill `pqlnk skill` prints
- `clients/python`: a second, independent client used to validate the spec
- `docs`: [protocol spec](docs/SPEC.md), [test vectors](docs/test-vectors.json), [CLI reference](docs/CLI.md)
- `install.sh`: the installer relays serve at `/install.sh`

## Development

The toolchain runs in Docker:

```
docker compose run --rm -T dev cargo test --workspace
docker compose run --rm -T dev cargo clippy --workspace --all-targets
docker compose run --rm -T -e PQLNK_WRITE_VECTORS=1 dev cargo test -p pqlnk-core --test vectors   # after protocol changes
docker build -t pqlnk-py clients/python && docker run --rm -v "$PWD":/src pqlnk-py pytest -q tests
```

CLI changes update `docs/CLI.md` and `crates/pqlnk-cli/SKILL.md` (a test fails if the skill misses a command).
Protocol changes start in `docs/SPEC.md`. Crypto changes need regenerated vectors and tests for the failure cases
(tamper, replay, MITM). Client state must never live in a synced folder: ratchet state can't be shared between
machines.

## Security

Status: early and not audited. Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE).
