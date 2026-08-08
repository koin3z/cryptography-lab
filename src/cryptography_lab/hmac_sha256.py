"""RFC 2104 の HMAC-SHA-256 を展開して示す実装。"""

from __future__ import annotations

import hashlib
import hmac

from .byte_utils import InvalidParameterError, xor_bytes
from .traces import BytesResult, Trace

SHA256_BLOCK_SIZE = 64
SHA256_DIGEST_SIZE = 32


def hmac_sha256(key: bytes, message: bytes) -> BytesResult:
    """``H((K' xor opad) || H((K' xor ipad) || message))`` を計算する。"""
    if not key:
        raise InvalidParameterError("HMAC鍵は空にできません")
    normalized_key = hashlib.sha256(key).digest() if len(key) > SHA256_BLOCK_SIZE else key
    padded_key = normalized_key.ljust(SHA256_BLOCK_SIZE, b"\x00")
    ipad = b"\x36" * SHA256_BLOCK_SIZE
    opad = b"\x5c" * SHA256_BLOCK_SIZE
    inner_key = xor_bytes(padded_key, ipad)
    outer_key = xor_bytes(padded_key, opad)
    inner_digest = hashlib.sha256(inner_key + message).digest()
    tag = hashlib.sha256(outer_key + inner_digest).digest()
    return BytesResult(
        tag,
        Trace(
            "HMAC-SHA-256",
            {
                "normalized_key": normalized_key,
                "K_prime": padded_key,
                "ipad": ipad,
                "opad": opad,
                "K_prime_xor_ipad": inner_key,
                "inner_digest": inner_digest,
                "K_prime_xor_opad": outer_key,
                "sent_tag": tag,
            },
        ),
    )


def verify_hmac_sha256(key: bytes, message: bytes, tag: bytes) -> bool:
    """定数時間比較でタグを検証する。"""
    return hmac.compare_digest(hmac_sha256(key, message).value, tag)
