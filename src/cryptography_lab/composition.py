"""暗号化とMACを組み合わせる三方式を比較する教材用コード。"""

from __future__ import annotations

import hmac

from .byte_utils import AuthenticationError, InvalidParameterError
from .ctr import aes_ctr_crypt
from .hmac_sha256 import hmac_sha256
from .traces import AeadResult, BytesResult, Trace


def _mac_input(aad: bytes, protected: bytes) -> bytes:
    """AADと対象の境界を明示する、教材内で共通のMAC入力符号化。"""
    if len(aad) >= 2**64:
        raise InvalidParameterError("AADが長すぎます")
    return len(aad).to_bytes(8, "big") + aad + protected


def encrypt_then_mac_encrypt(
    encryption_key: bytes, mac_key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b""
) -> AeadResult:
    """EtM: C=Enc(P), T=HMAC(AADの長さ||AAD||C)。"""
    encrypted = aes_ctr_crypt(encryption_key, nonce, plaintext, initial_counter=0)
    tag_result = hmac_sha256(mac_key, _mac_input(aad, encrypted.value))
    trace = Trace(
        "Encrypt-then-MAC",
        {
            "ciphertext": encrypted.value,
            "MAC_input": _mac_input(aad, encrypted.value),
            "internal_tag": tag_result.value,
            "sent_tag": tag_result.value,
            "counter_blocks": encrypted.trace.values["counter_blocks"],
        },
        encrypted.trace.blocks,
    )
    return AeadResult(encrypted.value, tag_result.value, trace)


def encrypt_then_mac_decrypt(
    encryption_key: bytes,
    mac_key: bytes,
    nonce: bytes,
    ciphertext: bytes,
    tag: bytes,
    aad: bytes = b"",
) -> BytesResult:
    expected = hmac_sha256(mac_key, _mac_input(aad, ciphertext)).value
    if not hmac.compare_digest(expected, tag):
        raise AuthenticationError("Encrypt-then-MAC認証に失敗しました。平文は返しません。")
    decrypted = aes_ctr_crypt(encryption_key, nonce, ciphertext, initial_counter=0)
    decrypted.trace.algorithm = "Encrypt-then-MAC (verified)"
    decrypted.trace.values["received_tag"] = tag
    return decrypted


def mac_then_encrypt_encrypt(
    encryption_key: bytes, mac_key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b""
) -> AeadResult:
    """MtE: T=HMAC(AADの長さ||AAD||P), C=Enc(P||T)。"""
    tag_result = hmac_sha256(mac_key, _mac_input(aad, plaintext))
    encrypted = aes_ctr_crypt(
        encryption_key, nonce, plaintext + tag_result.value, initial_counter=0
    )
    trace = Trace(
        "MAC-then-Encrypt",
        {
            "internal_tag": tag_result.value,
            "encrypted_payload": plaintext + tag_result.value,
            "ciphertext": encrypted.value,
            "sent_tag": b"",
            "counter_blocks": encrypted.trace.values["counter_blocks"],
        },
        encrypted.trace.blocks,
    )
    return AeadResult(encrypted.value, b"", trace)


def mac_then_encrypt_decrypt(
    encryption_key: bytes, mac_key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes = b""
) -> BytesResult:
    if len(ciphertext) < 32:
        raise AuthenticationError("MAC-then-Encryptの暗号文に埋め込まれたタグがありません")
    candidate = aes_ctr_crypt(encryption_key, nonce, ciphertext, initial_counter=0).value
    plaintext, tag = candidate[:-32], candidate[-32:]
    expected = hmac_sha256(mac_key, _mac_input(aad, plaintext)).value
    if not hmac.compare_digest(expected, tag):
        raise AuthenticationError("MAC-then-Encrypt認証に失敗しました。平文は返しません。")
    trace = Trace(
        "MAC-then-Encrypt (verified)",
        {"embedded_tag": tag, "verified_plaintext": plaintext},
    )
    return BytesResult(plaintext, trace)


def encrypt_and_mac_encrypt(
    encryption_key: bytes, mac_key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b""
) -> AeadResult:
    """E&M: C=Enc(P), T=HMAC(AADの長さ||AAD||P)。"""
    encrypted = aes_ctr_crypt(encryption_key, nonce, plaintext, initial_counter=0)
    tag_result = hmac_sha256(mac_key, _mac_input(aad, plaintext))
    trace = Trace(
        "Encrypt-and-MAC",
        {
            "ciphertext": encrypted.value,
            "MAC_input": _mac_input(aad, plaintext),
            "internal_tag": tag_result.value,
            "sent_tag": tag_result.value,
            "counter_blocks": encrypted.trace.values["counter_blocks"],
        },
        encrypted.trace.blocks,
    )
    return AeadResult(encrypted.value, tag_result.value, trace)


def encrypt_and_mac_decrypt(
    encryption_key: bytes,
    mac_key: bytes,
    nonce: bytes,
    ciphertext: bytes,
    tag: bytes,
    aad: bytes = b"",
) -> BytesResult:
    candidate = aes_ctr_crypt(encryption_key, nonce, ciphertext, initial_counter=0).value
    expected = hmac_sha256(mac_key, _mac_input(aad, candidate)).value
    if not hmac.compare_digest(expected, tag):
        raise AuthenticationError("Encrypt-and-MAC認証に失敗しました。平文は返しません。")
    return BytesResult(candidate, Trace("Encrypt-and-MAC (verified)", {"received_tag": tag}))
