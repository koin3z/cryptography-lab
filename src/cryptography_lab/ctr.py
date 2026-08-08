"""96ビットnonceと32ビットカウンタによるAES-CTR。"""

from __future__ import annotations

from .aes_block import encrypt_block
from .byte_utils import InvalidParameterError, split_blocks, xor_bytes
from .traces import BlockTrace, BytesResult, Trace

NONCE_SIZE = 12


def _counter_block(nonce: bytes, counter: int) -> bytes:
    return nonce + counter.to_bytes(4, "big")


def aes_ctr_crypt(
    key: bytes, nonce: bytes, data: bytes, *, initial_counter: int = 0
) -> BytesResult:
    """AES-CTRで暗復号する。暗号化と復号は同じ関数である。"""
    if len(nonce) != NONCE_SIZE:
        raise InvalidParameterError("このAES-CTR教材は96ビット（12バイト）のnonceだけを対応します")
    if not 0 <= initial_counter < 2**32:
        raise InvalidParameterError("initial_counter は0以上 2^32 未満でなければなりません")
    blocks = split_blocks(data)
    if initial_counter + len(blocks) > 2**32:
        raise InvalidParameterError("32ビットのCTRカウンタがオーバーフローします")
    output_blocks: list[bytes] = []
    trace = Trace(
        "AES-CTR",
        {"nonce": nonce, "initial_counter": initial_counter, "input_blocks": blocks},
    )
    for offset, block in enumerate(blocks):
        counter = initial_counter + offset
        counter_block = _counter_block(nonce, counter)
        keystream = encrypt_block(key, counter_block)
        output = xor_bytes(block, keystream[: len(block)])
        output_blocks.append(output)
        trace.blocks.append(
            BlockTrace(counter, block, counter_block, counter_block, keystream, output)
        )
    value = b"".join(output_blocks)
    trace.values["counter_blocks"] = [
        _counter_block(nonce, initial_counter + index) for index in range(len(blocks))
    ]
    trace.values["output"] = value
    return BytesResult(value, trace)
