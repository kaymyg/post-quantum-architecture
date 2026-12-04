# Post-Quantum Architecture Research

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Contributions welcome](https://img.shields.io/badge/contributions-welcome-brightgreen.svg)](CONTRIBUTING.md)

Research into session and identity architectures for a world with large quantum computers.

**Flagship protocol: ZSK-SP, the Zero-Static-Key Session Protocol.** Endpoints never hold a long-term private key. Sessions run on short-lived ML-KEM keys carried in credentials signed by a 3-of-5 quorum of independent authorities, with a recovery path that does not trust a compromised session.

> **Status:** the complete normative draft of the [ZSK-SP v0.2 specification](docs/ZSK-SP-v0.2.md) is up for review (Milestone 1). No protocol implementation exists yet. Please review the spec before writing protocol code.

## ZSK-SP at a glance

ZSK-SP stands for **Zero-Static-Key Session Protocol**. It has two layers with different cryptographic assumptions.

**Session layer, post-quantum.** Handshake, keys and records use only these primitives:

| Primitive | Use |
| --- | --- |
| ML-KEM-768 | Credential KEM keys (reused for minutes) and a per-session ephemeral key (forward secrecy) |
| ML-DSA-65 | Authority signatures on credentials and revocation lists, 3 of 5 required |
| SHA-384, HMAC, HKDF | Transcript, key schedule, separate labels for message keys and nonces |
| AES-256-GCM | Record encryption |

**Identity and enrollment layer, depends on the profile.** An endpoint proves its identity to the authorities with an identity provider assertion bound to an ephemeral proof-of-possession key:

| Profile | Assertion | Post-quantum? |
| --- | --- | --- |
| ZSK-PQ | Signed with ML-DSA-65, ML-DSA-65 proof-of-possession key | Yes |
| ZSK-INT | Ordinary OIDC or workload identity token, classical signatures | No, enrollment authentication is classical |

Every credential records its profile, and receivers can refuse ZSK-INT credentials. Session confidentiality is the same under both profiles.

## v0.2 architecture

1. **Enrollment and issuance**, identity assertion, independent checks by each authority, 3-of-5 signatures on one endpoint-proposed credential body.
2. **Short-lived credentials**, default 10 minutes, with audience, capabilities, per-receiver use limits and signed revocation lists.
3. **Four-message handshake**, three ML-KEM secrets (ephemeral, client credential, server credential), transcript-bound capabilities, mutual key confirmation.
4. **Records**, a one-way key chain per direction, in-order delivery, independent message keys and nonces.
5. **Routine renewal**, fresh ephemeral KEM inside the session. Heals passive compromise only.
6. **Independent recovery**, fresh keys and identity assertion, revocation of all earlier credentials of the subject, new handshake.

Specification: [`docs/ZSK-SP-v0.2.md`](docs/ZSK-SP-v0.2.md). Test vectors: [`vectors/`](vectors/). Design history: [`docs/design/`](docs/design/).

## Decisions fixed in v0.2

| Decision | v0.2 position |
| --- | --- |
| Capability authentication | Accepted capabilities in `SERVER_INIT`, covered by the transcript and both Finished values |
| Credential/session binding | No session ID in the credential; the handshake binds it |
| Forward secrecy | Per-session ephemeral ML-KEM key in every handshake |
| Enrollment | Two named profiles, ZSK-PQ and ZSK-INT, with proof-of-possession and challenge binding |
| Key derivation | SHA-384 HKDF, labelled CBOR inputs, separate labels for message key and nonce |
| Revocation | Quorum-signed lists, 60 s updates, fail closed when older than 180 s |
| Renewal | In-session renewal for passive compromise, independent recovery for active compromise |

Known gaps are listed in [section 15 of the spec](docs/ZSK-SP-v0.2.md#15-open-questions).

## Milestones

| | Milestone | Status |
| --- | --- | --- |
| 1 | **Complete the protocol specification.** One consistent normative document, test vectors, open questions tracked. | Draft published, in review |
| 2 | **Rust development environment.** Workspace, formatting, linting, tests, CI. No protocol logic. | Can start now (#1) |
| 3 | **Cryptographic building blocks.** Deterministic credential encoding, signature and quorum checks, key schedule against the test vectors. | After Milestone 1 review |
| 4 | **Demonstrate independent recovery.** Two endpoints, five simulated authorities, stolen session state, recovery, old session rejected. | After Milestone 3 |

What this project will **not** do yet: call ZSK-SP quantum-proof, claim its recovery beats Signal or other ratchet designs before testing, build an application platform, or optimise performance before correctness.

## Research question

Does ZSK-SP's independent recovery give a measurable security advantage over existing post-quantum ratchet designs? If it does, that is the contribution. If not, the architecture changes.

## Get involved

This project is open to contributors, and you do not need to be a cryptographer to help. Useful contributions include:

- **Spec review**, find gaps, ambiguities or attacks in [`docs/ZSK-SP-v0.2.md`](docs/ZSK-SP-v0.2.md)
- **Rust implementation**, starting with the workspace and CI (Milestone 2); protocol code waits for the spec review
- **Formal analysis**, models in ProVerif, Tamarin or similar
- **Benchmarks and simulation**, the recovery comparison in the research question
- **Docs**, diagrams, explanations, examples

Start with [CONTRIBUTING.md](CONTRIBUTING.md), then pick an issue labelled [`good first issue`](../../issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) or [`help wanted`](../../issues?q=is%3Aissue+is%3Aopen+label%3A%22help+wanted%22). Questions and ideas go in [Discussions](../../discussions).

## Status and safety

ZSK-SP is an unaudited research protocol. Do not use it to protect real data. Report security problems in the spec or code as described in [SECURITY.md](SECURITY.md).

## License

[Apache License 2.0](LICENSE).
