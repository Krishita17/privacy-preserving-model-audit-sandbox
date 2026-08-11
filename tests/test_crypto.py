from audit_sandbox.crypto import (
    SealingKey,
    SigningKey,
    commit,
    seal,
    sha256_hex,
    verify_signature,
)


def test_sign_verify_roundtrip():
    k = SigningKey.generate()
    msg = b"attestation body"
    sig = k.sign(msg)
    assert verify_signature(k.public_bytes, msg, sig)
    assert not verify_signature(k.public_bytes, b"tampered", sig)


def test_seal_unseal_roundtrip():
    recipient = SealingKey.generate()
    box = seal(recipient.public_bytes, b"secret probe")
    assert recipient.unseal(box) == b"secret probe"


def test_seal_hides_plaintext_and_is_randomised():
    recipient = SealingKey.generate()
    a = seal(recipient.public_bytes, b"same")
    b = seal(recipient.public_bytes, b"same")
    # Host only ever sees ciphertext, and identical plaintexts differ.
    assert a.ciphertext != b.ciphertext
    assert b"same" not in a.ciphertext


def test_wrong_key_cannot_unseal():
    recipient = SealingKey.generate()
    attacker = SealingKey.generate()
    box = seal(recipient.public_bytes, b"secret")
    try:
        attacker.unseal(box)
    except Exception:
        return
    raise AssertionError("attacker must not be able to unseal")


def test_commitment_is_binding():
    assert commit(b"weights") == commit(b"weights")
    assert commit(b"weights") != commit(b"other")
    assert commit(b"x", salt=b"s") == sha256_hex(b"s" + b"x")
