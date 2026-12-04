# Post-Quantum Architecture Research

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Contributions welcome](https://img.shields.io/badge/contributions-welcome-brightgreen.svg)](CONTRIBUTING.md)

Research into session and identity architectures built entirely on post-quantum primitives.

**Flagship protocol: ZSK-SP, the Zero-Static-Key Session Protocol.** Endpoints never hold a long-term private key. Sessions run on short-lived ML-KEM keys carried in credentials signed by a 3-of-5 quorum of independent authorities, with a recovery path that does not trust a compromised session.

> Status: specification v0.2 (draft). The Rust testbed has not started yet.

## ZSK-SP at a glance

ZSK-SP stands for **Zero-Static-Key Session Protocol**.

ZSK-SP establishes authenticated, encrypted sessions between endpoints using post-quantum primitives only:

| Primitive | Use |
| --- | --- |
| ML-KEM-768 | Temporary KEM keys carried in short-lived credentials |
| ML-DSA-65 | Authority signatures on credentials (3 of 5 required) |
| HKDF / HMAC | Key schedule, separate labels for message keys and nonces |
| AES-256-GCM | Message encryption |

Endpoints hold **no persistent identity key**. Identity comes from OIDC workload identity tokens, bound to an ephemeral proof-of-possession key, checked independently by five authorities. Three of them must sign the same credential body.

## v0.2 architecture

1. **Enrollment and issuance**, OIDC workload identity, independent authority verification, 3-of-5 signatures.
2. **Cached short-lived credentials**, temporary ML-KEM keys, expiry, audience, capabilities, use limits.
3. **Four-message authenticated handshake**, transcript-bound capabilities, two KEM contributions, mutual key confirmation.
4. **Session protection**, independent message keys and nonces, directional chains, expiry and revocation.
5. **Routine renewal**, encrypted inside the existing session. Not a remedy for active compromise.
6. **Independent recovery**, fresh reauthorization, fresh credentials, a new handshake, and revocation of the old session.

Full spec: [`docs/ZSK-SP-v0.2.md`](docs/ZSK-SP-v0.2.md)

## Frozen decisions for the Rust implementation

| Decision | v0.2 position |
| --- | --- |
| Capability authentication | Accepted capabilities included in `SERVER_INIT` and the transcript |
| Credential/session binding | No session ID in the credential, bound in the handshake instead |
| Enrollment | OIDC workload identity with ephemeral proof-of-possession binding |
| Key derivation | Separate HKDF labels for message key and nonce |
| Renewal | Encrypted routine renewal, independent recovery for active compromise |

## Roadmap

- [ ] Enrollment: local test OIDC issuer, five independent authorities, quorum credential
- [ ] Handshake: four-message flow, transcript and capability checks, key confirmation
- [ ] Independent recovery test: simulate an attacker holding current session state
- [ ] Comparison against a conventional PQ hybrid handshake and a PQ ratchet design

## Research question

Does ZSK-SP's independent recovery give a measurable security advantage over existing post-quantum ratchet designs? If it does, that is the contribution. If not, the architecture changes.

## Get involved

This project is open to contributors, and you do not need to be a cryptographer to help. Useful contributions include:

- **Spec review**, find gaps, ambiguities or attacks in [`docs/ZSK-SP-v0.2.md`](docs/ZSK-SP-v0.2.md)
- **Rust implementation**, the testbed is the next milestone
- **Formal analysis**, models in ProVerif, Tamarin or similar
- **Benchmarks and simulation**, the recovery comparison in the research question
- **Docs**, diagrams, explanations, examples

Start with [CONTRIBUTING.md](CONTRIBUTING.md), then pick an issue labelled [`good first issue`](../../issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) or [`help wanted`](../../issues?q=is%3Aissue+is%3Aopen+label%3A%22help+wanted%22). Questions and ideas go in [Discussions](../../discussions).

## Status and safety

ZSK-SP is an unaudited research protocol. Do not use it to protect real data. Report security problems in the spec or code as described in [SECURITY.md](SECURITY.md).

## License

[Apache License 2.0](LICENSE).
