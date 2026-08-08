from __future__ import annotations

import pytest
from Crypto.Cipher import AES

from cryptography_lab.byte_utils import AuthenticationError, InvalidParameterError
from cryptography_lab.ccm import aes_ccm_decrypt, aes_ccm_encrypt

from .conftest import unhex


def _pycryptodome_ccm(
    key: bytes, nonce: bytes, plaintext: bytes, aad: bytes, tag_length: int
) -> tuple[bytes, bytes]:
    reference = AES.new(key, AES.MODE_CCM, nonce=nonce, mac_len=tag_length)
    reference.update(aad)
    return reference.encrypt_and_digest(plaintext)


def test_ccm_rfc3610_packet_vector(vectors: dict[str, object]) -> None:
    vector = vectors["aes_ccm_rfc3610_packet_1"]
    assert isinstance(vector, dict)
    result = aes_ccm_encrypt(
        unhex(vector["key"]),
        unhex(vector["nonce"]),
        unhex(vector["plaintext"]),
        unhex(vector["aad"]),
        tag_length=8,
    )
    assert result.ciphertext == unhex(vector["ciphertext"])
    assert result.tag == unhex(vector["tag"])
    assert result.trace.values["B_0"].hex() == "5900000003020100a0a1a2a3a4a50017"
    assert result.trace.values["Ctr_i"]


def test_ccm_empty_multiblock_and_pycryptodome() -> None:
    key, nonce = bytes(range(16)), bytes(range(13))
    aad, plaintext = b"header", b"CCM supports multi-block plaintext too."
    result = aes_ccm_encrypt(key, nonce, plaintext, aad, tag_length=12)
    assert (result.ciphertext, result.tag) == _pycryptodome_ccm(key, nonce, plaintext, aad, 12)
    assert aes_ccm_decrypt(key, nonce, result.ciphertext, result.tag, aad).value == plaintext
    empty = aes_ccm_encrypt(key, nonce, b"", b"", tag_length=16)
    assert (empty.ciphertext, empty.tag) == _pycryptodome_ccm(key, nonce, b"", b"", 16)
    assert aes_ccm_decrypt(key, nonce, b"", empty.tag).value == b""


def test_ccm_tampering_does_not_release_plaintext() -> None:
    key, nonce, aad = bytes(range(16)), bytes(range(13)), b"aad"
    encrypted = aes_ccm_encrypt(key, nonce, b"a protected message", aad, tag_length=8)
    with pytest.raises(AuthenticationError, match="平文は返しません"):
        aes_ccm_decrypt(key, nonce, encrypted.ciphertext[:-1] + b"!", encrypted.tag, aad)
    with pytest.raises(AuthenticationError):
        aes_ccm_decrypt(
            key,
            nonce,
            encrypted.ciphertext,
            encrypted.tag[:-1] + bytes([encrypted.tag[-1] ^ 1]),
            aad,
        )
    with pytest.raises(AuthenticationError):
        aes_ccm_decrypt(key, nonce, encrypted.ciphertext, encrypted.tag, aad + b"!")


def test_ccm_invalid_key_nonce_tag_length() -> None:
    with pytest.raises(InvalidParameterError, match="7〜13"):
        aes_ccm_encrypt(bytes(16), bytes(6), b"")
    with pytest.raises(InvalidParameterError, match="タグ長"):
        aes_ccm_encrypt(bytes(16), bytes(13), b"", tag_length=5)
    with pytest.raises(InvalidParameterError, match="AES鍵"):
        aes_ccm_encrypt(b"bad", bytes(13), b"")
