"""固定長メッセージに限った、学習用の基本 CBC-MAC。"""

from __future__ import annotations

import hmac

from .aes_block import encrypt_block
from .byte_utils import BLOCK_SIZE, InvalidParameterError, split_blocks, xor_bytes
from .traces import BlockTrace, BytesResult, Trace


def cbc_mac(key: bytes, message: bytes) -> BytesResult:
    """IV=0 で CBC-MAC を計算する。

    この素朴な方式は**固定長メッセージ専用**である。可変長メッセージに
    単純適用すると安全でないため、実務ではCMACなどを使う。
    """
    if len(message) % BLOCK_SIZE:
        raise InvalidParameterError("CBC-MACのメッセージは16バイト境界である必要があります")
    state = b"\x00" * BLOCK_SIZE
    trace = Trace("CBC-MAC", {"initial_state": state, "input_blocks": split_blocks(message)})
    for index, block in enumerate(split_blocks(message), start=1):
        aes_input = xor_bytes(state, block)
        output = encrypt_block(key, aes_input)
        trace.blocks.append(BlockTrace(index, block, state, aes_input, output, output))
        state = output
    trace.values["sent_tag"] = state
    trace.notes.append("可変長メッセージに安全ではない学習用のCBC-MACです。")
    return BytesResult(state, trace)


def verify_cbc_mac(key: bytes, message: bytes, tag: bytes) -> bool:
    return hmac.compare_digest(cbc_mac(key, message).value, tag)
