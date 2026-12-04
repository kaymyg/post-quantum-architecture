#!/usr/bin/env python3
"""ZSK-SP v0.2 reference test vector generator.

Covers the parts of the protocol that use only hash, HMAC and HKDF:
deterministic CBOR encoding of KDF inputs, the capability hash, the
transcript hash, the handshake key schedule, Finished values, the
per-message chain, and the renewal key schedule.

ML-KEM shared secrets are given as fixed inputs, so these vectors check
everything downstream of the KEM. ML-KEM and ML-DSA vectors come from
the FIPS 203 and FIPS 204 test suites.

Standard library only. Run:  python3 tools/zsk_vectors.py > vectors/zsk-sp-v0.2.json
"""
import hashlib
import hmac
import json
import struct

HASH = hashlib.sha384
HLEN = 48
PREFIX = "ZSK-SP/0.2 "


# ---------------------------------------------------------------- CBOR
# Minimal deterministic CBOR encoder (RFC 8949 section 4.2.1) for the
# types ZSK-SP uses: unsigned ints, byte strings, text strings, arrays,
# and maps with unsigned integer keys.
def _head(major, n):
    if n < 24:
        return bytes([major << 5 | n])
    if n < 0x100:
        return bytes([major << 5 | 24, n])
    if n < 0x10000:
        return bytes([major << 5 | 25]) + struct.pack(">H", n)
    if n < 0x100000000:
        return bytes([major << 5 | 26]) + struct.pack(">I", n)
    return bytes([major << 5 | 27]) + struct.pack(">Q", n)


def enc(x):
    if isinstance(x, bool):
        raise TypeError("booleans are not used in ZSK-SP KDF inputs")
    if isinstance(x, int):
        if x < 0:
            raise ValueError("negative ints not used")
        return _head(0, x)
    if isinstance(x, (bytes, bytearray)):
        return _head(2, len(x)) + bytes(x)
    if isinstance(x, str):
        b = x.encode("utf-8")
        return _head(3, len(b)) + b
    if isinstance(x, list):
        return _head(4, len(x)) + b"".join(enc(i) for i in x)
    if isinstance(x, dict):
        items = sorted((enc(k), enc(v)) for k, v in x.items())
        return _head(5, len(items)) + b"".join(k + v for k, v in items)
    raise TypeError(type(x))


# --------------------------------------------------------- primitives
def H(b):
    return HASH(b).digest()


def mac(key, data):
    return hmac.new(key, data, HASH).digest()


def extract(salt, ikm):
    return mac(salt, ikm)


def expand(prk, info, length):
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = mac(prk, t + info + bytes([i]))
        out += t
        i += 1
    return out[:length]


def L(label, *fields):
    """Encode(["ZSK-SP/0.2 <label>", fields...])"""
    return enc([PREFIX + label, *fields])


C2S, S2C = 0, 1


# ---------------------------------------------------- spec functions
def capability_hash(caps):
    return H(L("capabilities", sorted(caps)))


def credential_hash(body_bytes):
    return H(L("credential", body_bytes))


def transcript_hash(m1, m2, m3_core):
    return H(L("transcript", m1, m2, m3_core))


def handshake_schedule(t0, ss_e, ss_c, ss_s):
    hs = extract(t0, ss_e + ss_c + ss_s)
    k = {
        "HS": hs,
        "K_fin_C": expand(hs, L("finished key client", t0), HLEN),
        "K_fin_S": expand(hs, L("finished key server", t0), HLEN),
        "CK0_c2s": expand(hs, L("chain c2s", t0), HLEN),
        "CK0_s2c": expand(hs, L("chain s2c", t0), HLEN),
        "RS0": expand(hs, L("renewal secret", t0), HLEN),
        "EXP": expand(hs, L("exporter", t0), HLEN),
    }
    k["Finished_C"] = mac(k["K_fin_C"], L("Finished C", t0))
    k["Finished_S"] = mac(k["K_fin_S"], L("Finished S", t0))
    return k


def chain_step(ck, sid, direction, epoch, i):
    mk = expand(ck, L("message key", sid, direction, epoch, i), 32)
    nonce = expand(ck, L("message nonce", sid, direction, epoch, i), 12)
    nxt = mac(ck, L("next chain", sid, direction, epoch, i))
    return mk, nonce, nxt


def record_aad(sid, direction, epoch, seq, rtype):
    return L("record", sid, direction, epoch, seq, rtype)


def renewal_schedule(rs_e, tr, ss_r, ss_cred=b""):
    ns = extract(rs_e, ss_r + ss_cred)
    k = {
        "NS": ns,
        "K_conf_R": expand(ns, L("renewal confirm key responder", tr), HLEN),
        "K_conf_I": expand(ns, L("renewal confirm key initiator", tr), HLEN),
        "CK0_c2s": expand(ns, L("chain c2s", tr), HLEN),
        "CK0_s2c": expand(ns, L("chain s2c", tr), HLEN),
        "RS_next": expand(ns, L("renewal secret", tr), HLEN),
    }
    k["confirm_R"] = mac(k["K_conf_R"], L("renewal confirm R", tr))
    k["confirm_I"] = mac(k["K_conf_I"], L("renewal confirm I", tr))
    return k


def renewal_transcript(sid, epoch, init_bytes, resp_core):
    return H(L("renewal transcript", sid, epoch, init_bytes, resp_core))


# ------------------------------------------------------------ vectors
def hx(b):
    return b.hex()


def main():
    sid = bytes(range(16))
    ss_e = bytes([0x11]) * 32
    ss_c = bytes([0x22]) * 32
    ss_s = bytes([0x33]) * 32

    caps = ["stream.open", "msg.send", "file.put"]
    # Placeholder handshake messages. Real messages are CBOR maps; any
    # byte strings exercise the transcript construction identically.
    m1 = b"example M1 bytes"
    m2 = b"example M2 bytes"
    m3c = b"example M3 core bytes"
    t0 = transcript_hash(m1, m2, m3c)
    k = handshake_schedule(t0, ss_e, ss_c, ss_s)

    chain = []
    ck = k["CK0_c2s"]
    for i in range(3):
        mk, n, ck2 = chain_step(ck, sid, C2S, 0, i)
        chain.append({"direction": C2S, "epoch": 0, "seq": i,
                      "CK_i": hx(ck), "MK_i": hx(mk), "N_i": hx(n),
                      "CK_next": hx(ck2),
                      "AAD_type0": hx(record_aad(sid, C2S, 0, i, 0))})
        ck = ck2

    tr = renewal_transcript(sid, 0, b"example RENEWAL_INIT bytes",
                            b"example RENEWAL_RESPONSE core bytes")
    ss_r = bytes([0x44]) * 32
    r = renewal_schedule(k["RS0"], tr, ss_r)
    ss_cred = bytes([0x55]) * 32
    r2 = renewal_schedule(k["RS0"], tr, ss_r, ss_cred)

    out = {
        "description": "ZSK-SP v0.2 test vectors (hash, HMAC, HKDF layers). "
                       "Hash = SHA-384. All byte values hex.",
        "cbor_examples": {
            "label_only": {"input": '["ZSK-SP/0.2 capabilities", []]',
                           "encoding": hx(L("capabilities", []))},
            "message_key_info": {
                "input": '["ZSK-SP/0.2 message key", session_id, 0, 0, 0]',
                "encoding": hx(L("message key", sid, C2S, 0, 0))},
        },
        "credential_hash": {
            "body_bytes": hx(b"example credential body bytes"),
            "credential_hash": hx(credential_hash(b"example credential body bytes"))},
        "capability_hash": {"accepted_capabilities": sorted(caps),
                            "H_cap": hx(capability_hash(caps))},
        "handshake": {
            "session_id": hx(sid),
            "M1": hx(m1), "M2": hx(m2), "M3_core": hx(m3c),
            "T0": hx(t0),
            "ss_E": hx(ss_e), "ss_C": hx(ss_c), "ss_S": hx(ss_s),
            **{name: hx(v) for name, v in k.items()},
        },
        "message_chain_c2s_epoch0": chain,
        "renewal": {
            "epoch": 0, "next_epoch": 1,
            "RENEWAL_INIT": hx(b"example RENEWAL_INIT bytes"),
            "RENEWAL_RESPONSE_core": hx(b"example RENEWAL_RESPONSE core bytes"),
            "T_r": hx(tr), "ss_R": hx(ss_r),
            "without_credential_update": {n: hx(v) for n, v in r.items()},
            "with_credential_update": {"ss_cred": hx(ss_cred),
                                       **{n: hx(v) for n, v in r2.items()}},
        },
    }
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
