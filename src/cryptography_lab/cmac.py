"""RFC 4493に従うAES-CMACの学習用実装。"""

from __future__ import annotations

import hmac

from .aes_block import encrypt_block
from .byte_utils import BLOCK_SIZE, cmac_pad, split_blocks, xor_bytes
from .traces import BlockTrace, BytesResult, Trace

RB = 0x87


def _double(block: bytes) -> bytes:
    value = int.from_bytes(block, "big")
    shifted = (value << 1) & ((1 << 128) - 1)
    if block[0] & 0x80:
        shifted ^= RB
    return shifted.to_bytes(BLOCK_SIZE, "big")


def generate_subkeys(key: bytes) -> tuple[bytes, bytes, bytes]:
    """L=E_K(0^128), K1=dbl(L), K2=dbl(K1)を返す。"""
    l_value = encrypt_block(key, b"\x00" * BLOCK_SIZE)
    k1 = _double(l_value)
    return l_value, k1, _double(k1)


def aes_cmac(key: bytes, message: bytes) -> BytesResult:
    """CMACのサブ鍵生成、最後のブロック処理、CBC連鎖を可視化して計算する。"""
    l_value, k1, k2 = generate_subkeys(key)
    blocks = split_blocks(message)
    complete_last = bool(message) and len(message) % BLOCK_SIZE == 0
    if complete_last:
        last = xor_bytes(blocks[-1], k1)
        process_blocks = [*blocks[:-1], last]
    else:
        partial = blocks[-1] if blocks else b""
        last = xor_bytes(cmac_pad(partial), k2)
        process_blocks = [*blocks[:-1], last]

    state = b"\x00" * BLOCK_SIZE
    trace = Trace(
        "AES-CMAC",
        {
            "L": l_value,
            "K1": k1,
            "K2": k2,
            "input_blocks": blocks,
            "complete_last_block": complete_last,
            "processed_last_block": last,
        },
    )
    for index, block in enumerate(process_blocks, start=1):
        aes_input = xor_bytes(state, block)
        output = encrypt_block(key, aes_input)
        trace.blocks.append(BlockTrace(index, block, state, aes_input, output, output))
        state = output
    trace.values["sent_tag"] = state
    return BytesResult(state, trace)


def verify_aes_cmac(key: bytes, message: bytes, tag: bytes) -> bool:
    return hmac.compare_digest(aes_cmac(key, message).value, tag)
