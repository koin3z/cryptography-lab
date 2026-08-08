"""通常の出力とは分離して、中間値を保持するデータ型。"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class BlockTrace:
    """一つのブロックを処理した際の観察値。"""

    index: int
    input_block: bytes
    xor_before: bytes | None = None
    aes_input: bytes | None = None
    aes_output: bytes | None = None
    output_block: bytes | None = None


@dataclass
class Trace:
    """方式固有の値と、反復処理のブロックトレース。"""

    algorithm: str
    values: dict[str, Any] = field(default_factory=dict)
    blocks: list[BlockTrace] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class BytesResult:
    """通常のバイト列の計算結果とトレース。"""

    value: bytes
    trace: Trace


@dataclass(frozen=True)
class AeadResult:
    """AEAD暗号化の暗号文・タグとトレース。"""

    ciphertext: bytes
    tag: bytes
    trace: Trace


def display_value(value: Any) -> Any:
    """marimoの表で読める形式に再帰変換する。"""
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, list):
        return [display_value(item) for item in value]
    if isinstance(value, dict):
        return {key: display_value(item) for key, item in value.items()}
    return value


def trace_rows(trace: Trace) -> list[dict[str, Any]]:
    """ブロックトレースをNotebook表用の行にする。"""
    return [
        {
            "i": block.index,
            "input": block.input_block.hex(),
            "xor前": block.xor_before.hex() if block.xor_before else "",
            "AES入力": block.aes_input.hex() if block.aes_input else "",
            "AES出力": block.aes_output.hex() if block.aes_output else "",
            "出力": block.output_block.hex() if block.output_block else "",
        }
        for block in trace.blocks
    ]
