# Test vectors

`zsk-sp-v0.2.json` holds expected values for the hash, HMAC and HKDF layers of ZSK-SP v0.2: the CBOR label encoding, credential hash, capability hash, transcript hash, handshake key schedule, Finished values, the per-record key chain and the renewal key schedule.

ML-KEM shared secrets are fixed inputs, so these vectors check everything downstream of the KEM. ML-KEM-768 and ML-DSA-65 themselves are checked with the FIPS 203 and FIPS 204 test suites.

Regenerate with:

```
python3 tools/zsk_vectors.py > vectors/zsk-sp-v0.2.json
```

The generator uses only the Python standard library and follows the spec section by section, so it doubles as a readable reference for those sections. If the generator and the spec disagree, that is a bug: please open an issue.
