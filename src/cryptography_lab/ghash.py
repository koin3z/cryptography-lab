"""NIST SP 800-38D の GF(2^128) 乗算と GHASH。"""

from __future__ import annotations

from .byte_utils import BLOCK_SIZE, InvalidParameterError, split_blocks, xor_bytes, zero_pad
from .traces import BlockTrace, BytesResult, Trace

_REDUCTION = 0xE1000000000000000000000000000000


def gf128_mul(x: bytes, y: bytes) -> bytes:
    """多項式 x*y mod (x^128+x^7+x^2+x+1) を計算する。

    バイト列はSP 800-38Dと同じく最上位ビットから係数を表す。
    """
    if len(x) != BLOCK_SIZE or len(y) != BLOCK_SIZE:
        raise InvalidParameterError("GF(2^128)乗算の両オペランドは16バイト必要です")
    x_value = int.from_bytes(x, "big")
    v = int.from_bytes(y, "big")
    z = 0
    for bit_index in range(128):
        if (x_value >> (127 - bit_index)) & 1:
            z ^= v
        v = (v >> 1) ^ _REDUCTION if v & 1 else v >> 1
    return z.to_bytes(BLOCK_SIZE, "big")


def _padded_blocks(data: bytes) -> list[bytes]:
    blocks = split_blocks(data)
    if blocks and len(blocks[-1]) < BLOCK_SIZE:
        blocks[-1] = zero_pad(blocks[-1])
    return blocks


def ghash(hash_subkey: bytes, aad: bytes, ciphertext: bytes) -> BytesResult:
    """GHASH_H(A || pad(A) || C || pad(C) || len(A)||len(C))を計算する。"""
    if len(hash_subkey) != BLOCK_SIZE:
        raise InvalidParameterError("GHASHのハッシュサブ鍵Hは16バイト必要です")
    aad_blocks = _padded_blocks(aad)
    ciphertext_blocks = _padded_blocks(ciphertext)
    length_block = (len(aad) * 8).to_bytes(8, "big") + (len(ciphertext) * 8).to_bytes(8, "big")
    input_blocks = [*aad_blocks, *ciphertext_blocks, length_block]
    y = b"\x00" * BLOCK_SIZE
    trace = Trace(
        "GHASH",
        {
            "H": hash_subkey,
            "aad_blocks": aad_blocks,
            "ciphertext_blocks": ciphertext_blocks,
            "length_block": length_block,
            "Y_0": y,
        },
    )
    y_values: list[bytes] = []
    for index, block in enumerate(input_blocks, start=1):
        xor_input = xor_bytes(y, block)
        y = gf128_mul(xor_input, hash_subkey)
        y_values.append(y)
        trace.blocks.append(BlockTrace(index, block, None, xor_input, y, y))
    trace.values["Y_i"] = y_values
    trace.values["result"] = y
    return BytesResult(y, trace)
