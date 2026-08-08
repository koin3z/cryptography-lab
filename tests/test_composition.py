from __future__ import annotations

import pytest

from cryptography_lab.byte_utils import AuthenticationError
from cryptography_lab.composition import (
    encrypt_and_mac_decrypt,
    encrypt_and_mac_encrypt,
    encrypt_then_mac_decrypt,
    encrypt_then_mac_encrypt,
    mac_then_encrypt_decrypt,
    mac_then_encrypt_encrypt,
)

KEY = bytes(range(16))
MAC_KEY = b"separate HMAC key used only in the composition lesson"
NONCE = bytes(range(12))
AAD = b"record-type:example"


def test_encrypt_then_mac_empty_multiblock_and_tampering() -> None:
    plaintext = b"encrypt then MAC protects the transmitted ciphertext"
    encrypted = encrypt_then_mac_encrypt(KEY, MAC_KEY, NONCE, plaintext, AAD)
    assert (
        encrypt_then_mac_decrypt(
            KEY, MAC_KEY, NONCE, encrypted.ciphertext, encrypted.tag, AAD
        ).value
        == plaintext
    )
    empty = encrypt_then_mac_encrypt(KEY, MAC_KEY, NONCE, b"", b"")
    assert encrypt_then_mac_decrypt(KEY, MAC_KEY, NONCE, empty.ciphertext, empty.tag).value == b""
    with pytest.raises(AuthenticationError):
        encrypt_then_mac_decrypt(
            KEY, MAC_KEY, NONCE, encrypted.ciphertext[:-1] + b"!", encrypted.tag, AAD
        )
    with pytest.raises(AuthenticationError):
        encrypt_then_mac_decrypt(
            KEY,
            MAC_KEY,
            NONCE,
            encrypted.ciphertext,
            encrypted.tag[:-1] + bytes([encrypted.tag[-1] ^ 1]),
            AAD,
        )
    with pytest.raises(AuthenticationError):
        encrypt_then_mac_decrypt(
            KEY, MAC_KEY, NONCE, encrypted.ciphertext, encrypted.tag, AAD + b"!"
        )


def test_mac_then_encrypt_empty_multiblock_and_tampering() -> None:
    plaintext = b"MAC then encrypt hides the MAC inside a multi-block ciphertext"
    encrypted = mac_then_encrypt_encrypt(KEY, MAC_KEY, NONCE, plaintext, AAD)
    assert (
        mac_then_encrypt_decrypt(KEY, MAC_KEY, NONCE, encrypted.ciphertext, AAD).value == plaintext
    )
    empty = mac_then_encrypt_encrypt(KEY, MAC_KEY, NONCE, b"", b"")
    assert mac_then_encrypt_decrypt(KEY, MAC_KEY, NONCE, empty.ciphertext).value == b""
    with pytest.raises(AuthenticationError):
        mac_then_encrypt_decrypt(KEY, MAC_KEY, NONCE, encrypted.ciphertext[:-1] + b"!", AAD)
    with pytest.raises(AuthenticationError):
        mac_then_encrypt_decrypt(KEY, MAC_KEY, NONCE, encrypted.ciphertext, AAD + b"!")


def test_encrypt_and_mac_empty_multiblock_and_tampering() -> None:
    plaintext = b"encrypt and MAC sends a separate tag for the plaintext"
    encrypted = encrypt_and_mac_encrypt(KEY, MAC_KEY, NONCE, plaintext, AAD)
    assert (
        encrypt_and_mac_decrypt(KEY, MAC_KEY, NONCE, encrypted.ciphertext, encrypted.tag, AAD).value
        == plaintext
    )
    empty = encrypt_and_mac_encrypt(KEY, MAC_KEY, NONCE, b"", b"")
    assert encrypt_and_mac_decrypt(KEY, MAC_KEY, NONCE, empty.ciphertext, empty.tag).value == b""
    with pytest.raises(AuthenticationError):
        encrypt_and_mac_decrypt(
            KEY, MAC_KEY, NONCE, encrypted.ciphertext[:-1] + b"!", encrypted.tag, AAD
        )
    with pytest.raises(AuthenticationError):
        encrypt_and_mac_decrypt(
            KEY,
            MAC_KEY,
            NONCE,
            encrypted.ciphertext,
            encrypted.tag[:-1] + bytes([encrypted.tag[-1] ^ 1]),
            AAD,
        )
    with pytest.raises(AuthenticationError):
        encrypt_and_mac_decrypt(
            KEY, MAC_KEY, NONCE, encrypted.ciphertext, encrypted.tag, AAD + b"!"
        )
