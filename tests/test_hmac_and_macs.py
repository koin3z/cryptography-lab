from __future__ import annotations

import hashlib
import hmac

import pytest
from Crypto.Cipher import AES
from Crypto.Hash import CMAC

from cryptography_lab.byte_utils import InvalidParameterError
from cryptography_lab.cbc_mac import cbc_mac, verify_cbc_mac
from cryptography_lab.cmac import aes_cmac, generate_subkeys, verify_aes_cmac
from cryptography_lab.hmac_sha256 import hmac_sha256, verify_hmac_sha256

from .conftest import unhex


def _pycryptodome_cbc_mac(key: bytes, message: bytes) -> bytes:
    state = b"\x00" * 16
    cipher = AES.new(key, AES.MODE_ECB)
    for offset in range(0, len(message), 16):
        state = cipher.encrypt(
            bytes(a ^ b for a, b in zip(state, message[offset : offset + 16], strict=False))
        )
    return state


def test_hmac_rfc4231_vector_and_trace(vectors: dict[str, object]) -> None:
    vector = vectors["hmac_sha256_rfc4231_case_1"]
    assert isinstance(vector, dict)
    result = hmac_sha256(unhex(vector["key"]), unhex(vector["message"]))
    assert result.value == unhex(vector["tag"])
    assert result.trace.values["sent_tag"] == result.value
    assert result.trace.values["inner_digest"]


def test_hmac_empty_and_multiblock_match_stdlib() -> None:
    key = b"key-for-hmac"
    for message in (b"", b"a" * 130):
        expected = hmac.new(key, message, hashlib.sha256).digest()
        assert hmac_sha256(key, message).value == expected


def test_hmac_tampering_and_empty_key() -> None:
    key, message = b"secret", b"message"
    tag = hmac_sha256(key, message).value
    assert not verify_hmac_sha256(key, message + b"!", tag)
    assert not verify_hmac_sha256(key, message, tag[:-1] + bytes([tag[-1] ^ 1]))
    with pytest.raises(InvalidParameterError, match="空"):
        hmac_sha256(b"", message)


def test_cbc_mac_empty_multiple_blocks_and_pycryptodome() -> None:
    key = bytes(range(16))
    assert cbc_mac(key, b"").value == b"\x00" * 16
    message = bytes(range(48))
    result = cbc_mac(key, message)
    assert result.value == _pycryptodome_cbc_mac(key, message)
    assert len(result.trace.blocks) == 3


def test_cbc_mac_tampering_invalid_size_and_key() -> None:
    key, message = bytes(range(16)), b"a" * 16
    tag = cbc_mac(key, message).value
    assert not verify_cbc_mac(key, b"b" * 16, tag)
    assert not verify_cbc_mac(key, message, tag[:-1] + bytes([tag[-1] ^ 1]))
    with pytest.raises(InvalidParameterError, match="16バイト境界"):
        cbc_mac(key, b"short")
    with pytest.raises(InvalidParameterError, match="AES鍵"):
        cbc_mac(b"bad", message)


def test_cmac_rfc4493_vectors_and_subkeys(vectors: dict[str, object]) -> None:
    vector = vectors["aes_cmac_rfc4493"]
    assert isinstance(vector, dict)
    key = unhex(vector["key"])
    l_value, k1, k2 = generate_subkeys(key)
    assert l_value.hex() == "7df76b0c1ab899b33e42f047b91b546f"
    assert k1.hex() == "fbeed618357133667c85e08f7236a8de"
    assert k2.hex() == "f7ddac306ae266ccf90bc11ee46d513b"
    assert aes_cmac(key, b"").value == unhex(vector["empty_tag"])
    result = aes_cmac(key, unhex(vector["one_block_message"]))
    assert result.value == unhex(vector["one_block_tag"])
    assert result.trace.values["K1"] == k1
    assert result.trace.values["K2"] == k2


def test_cmac_empty_multiblock_tampering_and_pycryptodome() -> None:
    key, message = bytes(range(16)), b"CMAC can span multiple AES blocks!"
    reference = CMAC.new(key, ciphermod=AES)
    reference.update(message)
    tag = aes_cmac(key, message).value
    assert tag == reference.digest()
    assert aes_cmac(key, b"").value == CMAC.new(key, ciphermod=AES).digest()
    assert not verify_aes_cmac(key, message + b"!", tag)
    assert not verify_aes_cmac(key, message, tag[:-1] + bytes([tag[-1] ^ 1]))
    with pytest.raises(InvalidParameterError, match="AES鍵"):
        aes_cmac(b"bad", message)
