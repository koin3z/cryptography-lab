"""AES-GMAC（GCMの認証だけを使う形）の学習用実装。"""

from __future__ import annotations

import hmac

from .aes_block import encrypt_block
from .byte_utils import BLOCK_SIZE, InvalidParameterError, xor_bytes
from .ghash import ghash
from .traces import BytesResult, Trace


def _validate_nonce(nonce: bytes) -> None:
    if len(nonce) != 12:
        raise InvalidParameterError("このGMAC教材は96ビット（12バイト）のnonceだけを対応します")


def aes_gmac(key: bytes, nonce: bytes, aad: bytes) -> BytesResult:
    """T = E_K(J0) xor GHASH_H(AAD, empty) を計算する。"""
    _validate_nonce(nonce)
    h_value = encrypt_block(key, b"\x00" * BLOCK_SIZE)
    j0 = nonce + b"\x00\x00\x00\x01"
    hash_result = ghash(h_value, aad, b"")
    mask = encrypt_block(key, j0)
    tag = xor_bytes(mask, hash_result.value)
    trace = Trace(
        "AES-GMAC",
        {
            "H": h_value,
            "J0": j0,
            "GHASH": hash_result.value,
            "GHASH_Y_i": hash_result.trace.values["Y_i"],
            "AES_input_J0": j0,
            "AES_output_J0": mask,
            "internal_tag": tag,
            "sent_tag": tag,
        },
        hash_result.trace.blocks,
    )
    return BytesResult(tag, trace)


def verify_aes_gmac(key: bytes, nonce: bytes, aad: bytes, tag: bytes) -> bool:
    return hmac.compare_digest(aes_gmac(key, nonce, aad).value, tag)
