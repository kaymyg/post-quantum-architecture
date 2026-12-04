# Contributing to Post-Quantum Architecture Research

Thanks for your interest. This project designs and tests ZSK-SP, the Zero-Static-Key Session Protocol, and related post-quantum architectures. Contributions of every size are welcome.

## Ways to help

| Area | Examples |
| --- | --- |
| Spec review | Point out ambiguities, missing checks, possible attacks, or places where the spec claims more than it delivers |
| Implementation | Rust code for enrollment, credentials, the handshake, session keys, renewal, recovery |
| Formal analysis | ProVerif, Tamarin or other models of the handshake and recovery |
| Testing | Test vectors, fuzzing of CBOR parsing, negative tests, interop tests |
| Research | Simulations comparing ZSK-SP recovery against PQ hybrid and PQ ratchet designs |
| Docs | Diagrams, clearer explanations, examples |

## Getting started

1. Read the [README](README.md) and the current spec, [`docs/ZSK-SP-v0.2.md`](docs/ZSK-SP-v0.2.md).
2. Look for issues labelled `good first issue` or `help wanted`, or open a Discussion with an idea.
3. Comment on an issue before starting larger work, so effort is not duplicated.

## Proposing spec changes

The spec is the source of truth, and the Rust code follows it, not the other way round.

- Open an issue using the **Spec change** template first.
- State the problem, the proposed text, and the security argument for it.
- Changes to anything listed under "Frozen decisions" in the README need a clear justification and maintainer agreement.
- Keep normative language precise: use MUST, SHOULD and MAY as in RFC 2119.

## Code guidelines (Rust testbed)

- Use well-reviewed crates for primitives (ML-KEM, ML-DSA, HKDF, AES-GCM). Do not hand-roll cryptography.
- No `unsafe` without a written justification in the PR.
- Zeroize secret key material when it is no longer needed.
- Run `cargo fmt`, `cargo clippy -- -D warnings` and `cargo test` before opening a PR.
- Every protocol check in the spec should have a test that shows it rejects bad input.

## Pull requests

1. Fork the repo and create a branch from `main`.
2. Keep each PR focused on one change.
3. Fill in the PR template, and link the issue it addresses.
4. Be ready to discuss review comments; security work gets careful review.

By submitting a contribution you agree that it is licensed under the [Apache License 2.0](LICENSE), as described in section 5 of that license.

## Security issues

Do not open a public issue for a vulnerability in released code. Follow [SECURITY.md](SECURITY.md). Weaknesses in the draft spec itself can be discussed openly in issues, since finding them is the point of the research.

## Conduct

Be respectful and constructive. See the [Code of Conduct](CODE_OF_CONDUCT.md).
