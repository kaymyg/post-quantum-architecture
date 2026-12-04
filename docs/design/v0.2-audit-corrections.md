# ZSK-SP (Zero-Static-Key Session Protocol) v0.2, normative corrections

> Status: draft, implementation baseline for the Rust testbed.

Your audit identifies real specification defects, not merely implementation inconveniences. I agree with all four proposed protocol corrections, with two refinements:

- **Capability negotiation must be authenticated before the handshake completes**, not just added informally to a Finished message.
- **Removing `session_id` from the credential solves the authority round-trip problem**, but it does not by itself solve replay or credential-reuse risks. Those need explicit freshness, audience and one-time-use rules.

I would promote these changes into **ZSK-SP v0.2** and make the enrollment mechanism concrete for the Rust testbed.

## **ZSK-SP v0.2 — normative corrections**

### **1. Fix capability authentication**

The accepted capability set must be part of the authenticated handshake transcript.

I recommend placing the negotiated capability set in `SERVER_INIT`, rather than relying solely on a hash carried in `SERVER_FINISH`.

**Revised `SERVER_INIT` fields:**

- `session_id`
- `nonce_B`
- `credential_B`
- `ciphertext_BA`
- `accepted_capabilities`
- `capability_hash`
- `transcript_context`

Define:

$$ H_{\text{cap}} = H(\text{"ZSK-SP-v1 Capabilities"} \parallel \operatorname{Encode}(\text{accepted\_capabilities})) $$

The server includes both the canonical accepted capability set and its hash in `SERVER_INIT`. The client checks that the hash matches the encoded set and that the accepted capabilities are a permitted subset of what it offered.

The transcript becomes:

$$ T_0 = H(\operatorname{Encode}(M_1,M_2,ct_{BA},ct_{AB})) $$

Here, $M_2$ includes the accepted capabilities and their hash.

Then:

$$ Finished_B = HMAC(K_{\text{confirm},B}, \text{"ZSK-SP Finished B"} \parallel T_0) $$

`SERVER_FINISH` may repeat `capability_hash` as a confirmation field, but the client must compare it with the hash already authenticated in `SERVER_INIT`.

**Important transcript detail:** `T₀` must exclude the Finished values themselves. Otherwise, the protocol would have a circular definition. Both Finished messages authenticate the same completed handshake transcript, with distinct role-specific keys and labels.

This closes the capability modification vulnerability.

### **2. Remove `session_id` from **`CredentialBody`

Agreed. A credential should establish that an endpoint is authorized to use a particular temporary KEM public key. The handshake should establish which session that credential is being used for.

**Revised credential body:**

| Field               | Purpose                                    |
| ------------------- | ------------------------------------------ |
| `credential_id`     | Unique credential identifier               |
| `subject`           | Endpoint identity or pseudonymous identity |
| `audience`          | Intended service or peer class             |
| `kem_public_key`    | Temporary ML-KEM-768 public key            |
| `not_before`        | Credential activation time                 |
| `expires_at`        | Credential expiration                      |
| `max_sessions`      | Maximum permitted session uses             |
| `capabilities`      | Permitted operations                       |
| `policy_version`    | Applicable authorization policy            |
| `trust_bundle_hash` | Trust configuration used for issuance      |
| `credential_nonce`  | Fresh issuance identifier                  |

The authority signatures cover the complete canonical credential body.

The `session_id` is generated independently by the initiating endpoint and authenticated through the handshake transcript. Both endpoints must reject duplicate or previously completed session IDs within the applicable replay-protection window.

#### **Credential issuance moves outside the handshake**

The new sequence is:

1. Endpoint generates a temporary ML-KEM keypair.
2. Endpoint obtains enrollment evidence.
3. Endpoint requests a credential from the distributed authority service.
4. Three of five authorities independently verify the request and sign the same credential body.
5. Endpoint caches the resulting credential until expiry or revocation.
6. The credential is presented during subsequent handshakes.

The receiving endpoint verifies the three authority signatures locally against its trusted bundle. **There is no authority round-trip during an ordinary handshake.**

I would initially use a 10-minute credential lifetime for experiments, configurable by policy. A credential may be used for multiple sessions within that period, subject to `max_sessions` and replay controls.

There is a trade-off worth making explicit: reusing a KEM private key across sessions increases the consequences of its compromise. If an attacker obtains that private key during its validity period, recorded KEM ciphertexts addressed to it may become vulnerable. Short lifetimes, limited use counts and prompt key destruction reduce this exposure.

### **3. Define enrollment evidence: OIDC workload identity**

For the first Rust testbed, I recommend **OIDC workload identity tokens**, rather than TPM attestation.

Why?

- An OIDC token can establish the workload's identity without requiring the endpoint to maintain a persistent asymmetric private identity key.
- The signing key belongs to the identity provider, not the endpoint.
- Each authority can independently validate the token using the issuer's trusted public keys.
- It gives us a testable end-to-end enrollment mechanism without introducing hardware-specific dependencies.

A TPM Quote is a valid alternative for hardware-backed device attestation, but it normally relies on a persistent attestation key. That is a different identity model and should be treated as a separate deployment profile.

#### **Proposed enrollment flow**

1. **Endpoint obtains an OIDC token**

   The token is issued by an approved identity provider and identifies the workload.
2. **Endpoint generates its temporary ML-KEM keypair**

   The public key is submitted alongside the token and a fresh authority challenge.
3. **Each authority validates independently**

   It checks the token signature, trusted issuer, exact audience, subject, expiry, token identifier, challenge binding and workload authorization policy.
4. **Each authority signs the credential**

   The signed credential binds the validated workload identity to the temporary KEM public key, capabilities and expiry.
5. **Endpoint receives the quorum credential**

   Three valid signatures from three distinct authorities are required.

The enrollment request should bind the token to the exact KEM public key. For example:

$$ Challenge = H(\text{"ZSK-SP Enrollment"} \parallel Nonce \parallel H(PK_{\text{KEM}}) \parallel Audience) $$

The identity provider's token must be bound to this challenge through an authenticated claim or an equivalent workload-identity exchange. Merely presenting an ordinary bearer token alongside an unrelated KEM key is insufficient.

For the prototype, we can simulate the OIDC issuer locally and use test signing keys. The five authorities must still have distinct signing keys and independently execute the verification policy.

This is an important boundary: **the authorities trust the identity provider's assertions, but they do not receive or hold the endpoint's private identity secret.** Compromising one authority must not reveal a reusable endpoint secret.

### **4. Correct message-key and nonce derivation**

Agreed. The message key and nonce should be derived independently from the chain key.

For message $i$, define:

$$ Context_i = SessionID \parallel Direction \parallel i $$

Then:

$$ MK_i = HKDF\text{-}Expand( CK_i, \text{"ZSK-SP Message Key"} \parallel Context_i, 32) $$

And independently:

$$ N_i = HKDF\text{-}Expand( CK_i, \text{"ZSK-SP Message Nonce"} \parallel Context_i, 12) $$

The next chain key is:

$$ CK_{i+1} = HMAC(CK_i, \text{"ZSK-SP Next Chain"} \parallel Context_i) $$

The message is encrypted using:

$$ CT_i = AES\text{-}256\text{-}GCM(MK_i,N_i,P_i,AAD_i) $$

This provides explicit domain separation. The nonce is no longer derived using the message-encryption key.

The implementation must also guarantee that the same chain position cannot be used twice. A repeated sequence number must be rejected, and state must be committed safely before plaintext is released to the application.

### **5. Define routine renewal and independent recovery separately**

I agree with the proposed distinction, but there is one security qualification.

**Routine renewal**

`RENEWAL_INIT`, `RENEWAL_RESPONSE` and `RENEWAL_COMMIT` are encrypted control messages carried inside the existing authenticated session channel.

The messages contain:

- The current session and epoch identifiers.
- The next epoch identifier.
- A fresh temporary KEM public key.
- A fresh nonce.
- The renewal transcript hash.
- The new KEM ciphertext and key-confirmation values, as applicable.

The current session authenticates the renewal exchange. No undefined `authorization_proof` field is needed: its authorization comes from the authenticated session and the applicable credential policy.

Routine renewal can provide fresh key material and can help recover from a *passive* compromise where the attacker no longer has access to the current endpoint state. It does **not** protect against an active attacker who still controls the current session keys and can manipulate the renewal exchange.

**Independent recovery**

Operation B remains separate. It must not depend on authentication solely through the potentially compromised session.

It requires independent reauthorization, a replacement credential, fresh KEM keypairs and a completely new handshake. The old session is revoked.

That distinction is essential. Otherwise, the specification could incorrectly claim that routine renewal restores security after an active compromise.

## **6. Wire-size implications**

Your estimate is essentially correct. Using the standard ML-KEM-768 and ML-DSA-65 sizes:

| Component                    | Calculation | Bytes      |
| ---------------------------- | ----------- | ---------- |
| Two KEM public keys          | 2 × 1,184   | 2,368      |
| Two KEM ciphertexts          | 2 × 1,088   | 2,176      |
| Client credential signatures | 3 × 3,309   | 9,927      |
| Server credential signatures | 3 × 3,309   | 9,927      |
| Metadata and CBOR framing    | Estimate    | 1,000      |
| **Total**                    |             | **25,398** |

These are approximate handshake payload figures, excluding transport headers and any additional certificate or identity-provider material.

This creates a genuine deployment constraint.

My recommendation is to make **full-credential transmission the baseline**, then introduce credential caching as an optimization.

For example:

- First contact: transmit the complete credential and its three signatures.
- Subsequent contacts: transmit `credential_id` and `credential_hash` if the receiver already has the verified credential cached.
- Cache miss: request the complete credential through the protocol's credential-fetch mechanism.
- Expired or revoked credential: reject it, regardless of whether it is cached.

The cache must be bounded and expiry-aware. A credential reference must never be treated as proof of validity by itself.

For transport:

| Transport       | v0.2 position                                  |
| --------------- | ---------------------------------------------- |
| TCP             | Supported                                      |
| QUIC streams    | Supported                                      |
| UDP datagrams   | Not recommended for full-credential handshakes |
| Constrained IoT | Requires a separate compact-credential profile |

I would not make IP fragmentation a dependency of the protocol. For constrained networks, application-level fragmentation, bounded reassembly and retransmission would need their own specification and tests.

## **7. Two additional safeguards I would add**

Your audit exposes another consequence of reusable credentials: replay and resource-exhaustion protection must be explicit.

**A. Credential replay and use limits**

The receiver should validate:

- Credential validity period.
- Credential revocation status or sufficiently fresh revocation information.
- Audience and capability restrictions.
- Credential identifier and use limit.
- Session ID and nonce freshness.
- Whether the credential has exceeded its permitted session count.

A credential can legitimately establish multiple sessions, but a previously completed handshake must not be accepted again.

**B. Pre-authentication resource controls**

A malicious client should not be able to make the server perform unlimited expensive verification work.

Before expensive cryptographic operations, the server should enforce:

- Maximum handshake and credential sizes.
- Bounded CBOR nesting and collection lengths.
- Rate limits and connection limits.
- Timeouts and bounded concurrent handshakes.
- A stateless cookie or equivalent address-validation mechanism where appropriate.
- No authority-service calls in response to unauthenticated handshake traffic.

The server should also avoid revealing detailed credential-verification failures to unauthenticated peers.

## **8. Revised v0.2 architecture**

## **ZSK-SP v0.2**

Proposed revised architecture

**Enrollment and credential issuance**

OIDC workload identity → independent authority verification → 3-of-5 signatures

**Cached short-lived credentials**

Temporary ML-KEM keys · expiry · audience · capabilities · use limits

**Four-message authenticated handshake**

Transcript-bound capabilities · two KEM contributions · mutual key confirmation

**Session protection**

Independent message keys and nonces · directional chains · expiry and revocation

**Routine renewal**

Encrypted inside the existing session. Not a remedy for active compromise.

**Independent recovery**

Independent reauthorization, fresh credentials, fresh handshake and old-session revocation.

## **9. What I would freeze before Rust implementation**

I would now freeze these five decisions:

| Decision                   | v0.2 position                                                         |
| -------------------------- | --------------------------------------------------------------------- |
| Capability authentication  | Accepted capabilities included in `SERVER_INIT` and transcript        |
| Credential/session binding | Remove session ID from credential; bind it in handshake               |
| Enrollment                 | OIDC workload identity with ephemeral proof-of-possession binding     |
| Key derivation             | Separate HKDF labels for message key and nonce                        |
| Renewal                    | Encrypted routine renewal; independent recovery for active compromise |

One refinement to the enrollment choice is important: an ordinary bearer OIDC token alone is not sufficient protection against token theft. For the testbed, I would have the endpoint generate a temporary Ed25519 proof-of-possession key for enrollment. The local OIDC test issuer binds the token to that ephemeral public key using a `cnf` claim, together with the enrollment nonce and KEM public-key hash. The endpoint signs the enrollment challenge and erases the temporary signing key after issuance. This introduces no persistent endpoint identity key. A production deployment would need an identity provider or broker that supports equivalent token binding.

## **10. The next research question**

There is one issue I would deliberately not bury in implementation details:

**Does ZSK-SP's independent recovery offer a measurable security advantage over existing post-quantum ratchet designs?**

That is the research claim worth testing.

We should compare:

1. Conventional PQ hybrid session establishment.
2. A post-quantum ratcheting design.
3. ZSK-SP with distributed credential authorization and independent recovery.

Then simulate an attacker obtaining current session state and measure what each architecture can and cannot recover without trusting the compromised session.

If ZSK-SP demonstrates a meaningful recovery advantage, it has a defensible research contribution. If it does not, we should change the architecture rather than manufacture a novelty claim.

**My recommendation:** make v0.2 the implementation baseline, but build the enrollment, handshake and independent-recovery test first. Do not build the universal application platform until those three components work and their security properties have been independently examined.
