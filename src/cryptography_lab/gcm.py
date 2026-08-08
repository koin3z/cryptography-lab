"""96ビットnonce・128ビットタグに限定したAES-GCM。"""

from __future__ import annotations

import hmac

from .aes_block import encrypt_block
from .byte_utils import BLOCK_SIZE, AuthenticationError, InvalidParameterError, xor_bytes
from .ctr import aes_ctr_crypt
from .ghash import ghash
from .traces import AeadResult, BytesResult, Trace

GCM_NONCE_SIZE = 12
GCM_TAG_SIZE = 16


def _validate_parameters(nonce: bytes, tag: bytes | None = None) -> None:
    if len(nonce) != GCM_NONCE_SIZE:
        raise InvalidParameterError("このAES-GCM教材は96ビット（12バイト）のnonceだけを対応します")
    if tag is not None and len(tag) != GCM_TAG_SIZE:
        raise InvalidParameterError(
            "このAES-GCM教材は128ビット（16バイト）の認証タグだけを対応します"
        )


def _encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> AeadResult:
    _validate_parameters(nonce)
    h_value = encrypt_block(key, b"\x00" * BLOCK_SIZE)
    j0 = nonce + b"\x00\x00\x00\x01"
    ctr_result = aes_ctr_crypt(key, nonce, plaintext, initial_counter=2)
    hash_result = ghash(h_value, aad, ctr_result.value)
    tag_mask = encrypt_block(key, j0)
    tag = xor_bytes(tag_mask, hash_result.value)
    trace = Trace(
        "AES-GCM",
        {
            "H": h_value,
            "J0": j0,
            "plaintext_blocks": ctr_result.trace.values["input_blocks"],
            "ciphertext": ctr_result.value,
            "counter_blocks": ctr_result.trace.values["counter_blocks"],
            "GHASH": hash_result.value,
            "GHASH_Y_i": hash_result.trace.values["Y_i"],
            "AES_input_J0": j0,
            "AES_output_J0": tag_mask,
            "internal_tag": tag,
            "sent_tag": tag,
        },
        ctr_result.trace.blocks,
    )
    trace.notes.append("J0=nonce||0^31||1。CTR暗号化はinc32(J0)から開始する。")
    return AeadResult(ctr_result.value, tag, trace)


def aes_gcm_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> AeadResult:
    """AES-GCMで暗号化し、16バイトタグを返す。"""
    return _encrypt(key, nonce, plaintext, aad)


def aes_gcm_decrypt(
    key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b""
) -> BytesResult:
    """タグを定数時間比較で検証してからだけ平文を返す。"""
    _validate_parameters(nonce, tag)
    candidate = aes_ctr_crypt(key, nonce, ciphertext, initial_counter=2)
    expected = _encrypt(key, nonce, candidate.value, aad)
    if not hmac.compare_digest(expected.tag, tag):
        raise AuthenticationError("AES-GCM認証に失敗しました。平文は返しません。")
    trace = expected.trace
    trace.values["received_tag"] = tag
    trace.values["verified_plaintext"] = candidate.value
    return BytesResult(candidate.value, trace)
