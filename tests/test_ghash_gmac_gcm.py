from __future__ import annotations

import pytest
from Crypto.Cipher import AES

from cryptography_lab.byte_utils import AuthenticationError, InvalidParameterError
from cryptography_lab.gcm import aes_gcm_decrypt, aes_gcm_encrypt
from cryptography_lab.ghash import gf128_mul, ghash
from cryptography_lab.gmac import aes_gmac, verify_aes_gmac

from .conftest import unhex


def test_gf128_and_ghash_nist_values() -> None:
    h_value = unhex("66e94bd4ef8a2c3b884cfa59ca342b2e")
    ciphertext = unhex("0388dace60b6a392f328c2b971b2fe78")
    assert gf128_mul(ciphertext, h_value) == unhex("5e2ec746917062882c85b0685353deb7")
    result = ghash(h_value, b"", ciphertext)
    assert result.value == unhex("f38cbb1ad69223dcc3457ae5b6b0f885")
    assert result.trace.values["H"] == h_value
    assert len(result.trace.values["Y_i"]) == 2


def test_gmac_nist_vector_empty_and_pycryptodome(vectors: dict[str, object]) -> None:
    vector = vectors["aes_gmac_nist_sp800_38d"]
    assert isinstance(vector, dict)
    key, nonce = unhex(vector["key"]), unhex(vector["nonce"])
    result = aes_gmac(key, nonce, b"")
    assert result.value == unhex(vector["tag"])
    reference = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=16)
    reference.update(b"")
    reference.encrypt(b"")
    assert result.value == reference.digest()
    assert verify_aes_gmac(key, nonce, b"", result.value)
    assert not verify_aes_gmac(key, nonce, b"altered", result.value)
    assert not verify_aes_gmac(key, nonce, b"", result.value[:-1] + bytes([result.value[-1] ^ 1]))


def test_gmac_invalid_key_and_nonce() -> None:
    with pytest.raises(InvalidParameterError, match="96ビット"):
        aes_gmac(bytes(16), bytes(11), b"")
    with pytest.raises(InvalidParameterError, match="AES鍵"):
        aes_gmac(b"bad", bytes(12), b"")


def test_gcm_nist_vector_and_pycryptodome(vectors: dict[str, object]) -> None:
    vector = vectors["aes_gcm_nist_sp800_38d"]
    assert isinstance(vector, dict)
    key = unhex(vector["key"])
    nonce = unhex(vector["nonce"])
    plaintext = unhex(vector["plaintext"])
    aad = unhex(vector["aad"])
    result = aes_gcm_encrypt(key, nonce, plaintext, aad)
    assert result.ciphertext == unhex(vector["ciphertext"])
    assert result.tag == unhex(vector["tag"])
    assert result.trace.values["J0"] == nonce + b"\x00\x00\x00\x01"
    reference = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=16)
    reference.update(aad)
    assert reference.encrypt_and_digest(plaintext) == (result.ciphertext, result.tag)


def test_gcm_empty_multiblock_and_tampering() -> None:
    key, nonce = bytes(range(16)), bytes(range(12))
    aad, plaintext = b"header", b"GCM spans more than one AES block."
    encrypted = aes_gcm_encrypt(key, nonce, plaintext, aad)
    assert aes_gcm_decrypt(key, nonce, encrypted.ciphertext, encrypted.tag, aad).value == plaintext
    empty = aes_gcm_encrypt(key, nonce, b"", b"")
    assert aes_gcm_decrypt(key, nonce, empty.ciphertext, empty.tag).value == b""
    with pytest.raises(AuthenticationError, match="平文は返しません"):
        aes_gcm_decrypt(key, nonce, encrypted.ciphertext[:-1] + b"!", encrypted.tag, aad)
    with pytest.raises(AuthenticationError):
        aes_gcm_decrypt(
            key,
            nonce,
            encrypted.ciphertext,
            encrypted.tag[:-1] + bytes([encrypted.tag[-1] ^ 1]),
            aad,
        )
    with pytest.raises(AuthenticationError):
        aes_gcm_decrypt(key, nonce, encrypted.ciphertext, encrypted.tag, aad + b"!")


def test_gcm_invalid_parameters() -> None:
    with pytest.raises(InvalidParameterError, match="96ビット"):
        aes_gcm_encrypt(bytes(16), bytes(11), b"")
    with pytest.raises(InvalidParameterError, match="AES鍵"):
        aes_gcm_encrypt(b"bad", bytes(12), b"")
    valid = aes_gcm_encrypt(bytes(16), bytes(12), b"")
    with pytest.raises(InvalidParameterError, match="128ビット"):
        aes_gcm_decrypt(bytes(16), bytes(12), valid.ciphertext, valid.tag[:8])
