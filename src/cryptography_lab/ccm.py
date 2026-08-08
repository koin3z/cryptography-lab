"""RFC 3610 / NIST SP 800-38C形式のAES-CCM学習用実装。"""

from __future__ import annotations

import hmac

from .aes_block import encrypt_block
from .byte_utils import (
    BLOCK_SIZE,
    AuthenticationError,
    InvalidParameterError,
    split_blocks,
    xor_bytes,
    zero_pad,
)
from .traces import AeadResult, BlockTrace, BytesResult, Trace

_VALID_TAG_LENGTHS = {4, 6, 8, 10, 12, 14, 16}


def _validate_parameters(nonce: bytes, message_length: int, tag_length: int) -> int:
    if not 7 <= len(nonce) <= 13:
        raise InvalidParameterError("CCMのnonceは7〜13バイトでなければなりません（L=2〜8）")
    if tag_length not in _VALID_TAG_LENGTHS:
        raise InvalidParameterError("CCMのタグ長は4, 6, 8, 10, 12, 14, 16バイトだけ対応します")
    length_size = 15 - len(nonce)
    if message_length >= 2 ** (8 * length_size):
        raise InvalidParameterError("メッセージがCCMのLバイト長フィールドに収まりません")
    return length_size


def _aad_encoding(aad: bytes) -> bytes:
    if not aad:
        return b""
    length = len(aad)
    if length < 2**16 - 2**8:
        prefix = length.to_bytes(2, "big")
    elif length < 2**32:
        prefix = b"\xff\xfe" + length.to_bytes(4, "big")
    elif length < 2**64:
        prefix = b"\xff\xff" + length.to_bytes(8, "big")
    else:
        raise InvalidParameterError("AADがCCMで表現可能な上限を超えています")
    return prefix + aad


def _padded_blocks(data: bytes) -> list[bytes]:
    blocks = split_blocks(data)
    if blocks and len(blocks[-1]) < BLOCK_SIZE:
        blocks[-1] = zero_pad(blocks[-1])
    return blocks


def _format_authentication_blocks(
    nonce: bytes, plaintext: bytes, aad: bytes, tag_length: int
) -> tuple[bytes, list[bytes]]:
    length_size = _validate_parameters(nonce, len(plaintext), tag_length)
    flags = (0x40 if aad else 0) | (((tag_length - 2) // 2) << 3) | (length_size - 1)
    b0 = bytes([flags]) + nonce + len(plaintext).to_bytes(length_size, "big")
    blocks = [b0, *_padded_blocks(_aad_encoding(aad)), *_padded_blocks(plaintext)]
    return b0, blocks


def _cbc_mac(key: bytes, blocks: list[bytes]) -> tuple[bytes, list[BlockTrace]]:
    state = b"\x00" * BLOCK_SIZE
    traces: list[BlockTrace] = []
    for index, block in enumerate(blocks):
        aes_input = xor_bytes(state, block)
        state = encrypt_block(key, aes_input)
        traces.append(
            BlockTrace(
                index,
                block,
                traces[-1].aes_output if traces else b"\x00" * 16,
                aes_input,
                state,
                state,
            )
        )
    return state, traces


def _counter_block(nonce: bytes, index: int) -> bytes:
    length_size = 15 - len(nonce)
    return bytes([length_size - 1]) + nonce + index.to_bytes(length_size, "big")


def _ctr_transform(
    key: bytes, nonce: bytes, data: bytes
) -> tuple[bytes, list[bytes], list[bytes], list[BlockTrace]]:
    blocks = split_blocks(data)
    if len(blocks) >= 2 ** (8 * (15 - len(nonce))):
        raise InvalidParameterError("CCMカウンタがオーバーフローします")
    output_blocks: list[bytes] = []
    counter_blocks: list[bytes] = []
    keystreams: list[bytes] = []
    traces: list[BlockTrace] = []
    for index, block in enumerate(blocks, start=1):
        counter = _counter_block(nonce, index)
        keystream = encrypt_block(key, counter)
        output = xor_bytes(block, keystream[: len(block)])
        counter_blocks.append(counter)
        keystreams.append(keystream)
        output_blocks.append(output)
        traces.append(BlockTrace(index, block, counter, counter, keystream, output))
    return b"".join(output_blocks), counter_blocks, keystreams, traces


def aes_ccm_encrypt(
    key: bytes,
    nonce: bytes,
    plaintext: bytes,
    aad: bytes = b"",
    *,
    tag_length: int = 16,
) -> AeadResult:
    """CCMで暗号化する。出力タグは別に返し、入力書式はRFC 3610に従う。"""
    _validate_parameters(nonce, len(plaintext), tag_length)
    b0, auth_blocks = _format_authentication_blocks(nonce, plaintext, aad, tag_length)
    mac_state, mac_trace = _cbc_mac(key, auth_blocks)
    internal_tag = mac_state[:tag_length]
    ciphertext, ctr_blocks, keystreams, ctr_trace = _ctr_transform(key, nonce, plaintext)
    ctr0 = _counter_block(nonce, 0)
    s0 = encrypt_block(key, ctr0)
    tag = xor_bytes(internal_tag, s0[:tag_length])
    trace = Trace(
        "AES-CCM",
        {
            "B_0": b0,
            "B_i": auth_blocks,
            "CBC_MAC_state": mac_state,
            "internal_tag": internal_tag,
            "Ctr_0": ctr0,
            "Ctr_i": ctr_blocks,
            "CTR_keystreams": keystreams,
            "AES_output_Ctr_0": s0,
            "ciphertext": ciphertext,
            "sent_tag": tag,
        },
        [*mac_trace, *ctr_trace],
    )
    trace.notes.append("復号時はタグ検証前の平文を呼び出し元へ返さない。")
    return AeadResult(ciphertext, tag, trace)


def aes_ccm_decrypt(
    key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b""
) -> BytesResult:
    """CCMを復号し、認証成功時にだけ平文を返す。"""
    _validate_parameters(nonce, len(ciphertext), len(tag))
    candidate, _, _, _ = _ctr_transform(key, nonce, ciphertext)
    expected = aes_ccm_encrypt(key, nonce, candidate, aad, tag_length=len(tag))
    if not hmac.compare_digest(expected.tag, tag):
        raise AuthenticationError("AES-CCM認証に失敗しました。平文は返しません。")
    expected.trace.values["received_tag"] = tag
    expected.trace.values["verified_plaintext"] = candidate
    return BytesResult(candidate, expected.trace)
