from __future__ import annotations

import pytest
from Crypto.Cipher import AES

from cryptography_lab.byte_utils import InvalidParameterError
from cryptography_lab.ctr import aes_ctr_crypt

from .conftest import unhex


def test_ctr_nist_sp800_38a_vector(vectors: dict[str, object]) -> None:
    vector = vectors["aes_ctr_nist_sp800_38a"]
    assert isinstance(vector, dict)
    result = aes_ctr_crypt(
        unhex(vector["key"]),
        unhex(vector["nonce"]),
        unhex(vector["plaintext"]),
        initial_counter=vector["initial_counter"],
    )
    assert result.value == unhex(vector["ciphertext"])
    assert result.trace.values["counter_blocks"][0].hex() == "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"


def test_ctr_empty_multiblock_round_trip_and_pycryptodome() -> None:
    key, nonce, message = bytes(range(16)), bytes(range(12)), b"x" * 37
    encrypted = aes_ctr_crypt(key, nonce, message, initial_counter=3)
    reference = AES.new(key, AES.MODE_CTR, nonce=nonce, initial_value=3).encrypt(message)
    assert encrypted.value == reference
    assert aes_ctr_crypt(key, nonce, encrypted.value, initial_counter=3).value == message
    assert aes_ctr_crypt(key, nonce, b"").value == b""


def test_ctr_invalid_key_nonce_and_counter() -> None:
    with pytest.raises(InvalidParameterError, match="96ビット"):
        aes_ctr_crypt(bytes(16), b"too short", b"x")
    with pytest.raises(InvalidParameterError, match="AES鍵"):
        aes_ctr_crypt(b"bad", bytes(12), b"x")
    with pytest.raises(InvalidParameterError, match="initial_counter"):
        aes_ctr_crypt(bytes(16), bytes(12), b"x", initial_counter=-1)
