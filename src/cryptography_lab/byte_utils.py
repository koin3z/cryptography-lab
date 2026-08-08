"""バイト列・ブロック操作の小さな補助関数。"""

from __future__ import annotations

from collections.abc import Iterable

BLOCK_SIZE = 16


class InvalidParameterError(ValueError):
    """この教材が明示的に対応しない入力を示す例外。"""


class AuthenticationError(ValueError):
    """認証タグの検証に失敗したことを示す例外。"""


def xor_bytes(left: bytes, right: bytes) -> bytes:
    """同じ長さの二つのバイト列を XOR する。"""
    if len(left) != len(right):
        raise InvalidParameterError(
            f"XORするバイト列の長さが異なります: {len(left)} と {len(right)}"
        )
    return bytes(a ^ b for a, b in zip(left, right, strict=True))


def split_blocks(data: bytes, block_size: int = BLOCK_SIZE) -> list[bytes]:
    """末尾を補わずにデータをブロックへ分割する。"""
    if block_size <= 0:
        raise InvalidParameterError("block_size は正でなければなりません")
    return [data[offset : offset + block_size] for offset in range(0, len(data), block_size)]


def zero_pad(block: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    """ブロック末尾をゼロで埋める（方式が要求する場合だけ使う）。"""
    if len(block) > block_size:
        raise InvalidParameterError("ブロックがパディング対象より長すぎます")
    return block + b"\x00" * (block_size - len(block))


def cmac_pad(block: bytes) -> bytes:
    """CMAC の 10* パディングを適用する。"""
    if len(block) >= BLOCK_SIZE:
        raise InvalidParameterError("CMAC パディングは16バイト未満のブロックにだけ適用します")
    return block + b"\x80" + b"\x00" * (BLOCK_SIZE - len(block) - 1)


def require_aes_key(key: bytes) -> None:
    if len(key) not in (16, 24, 32):
        raise InvalidParameterError("AES鍵は 16、24、または32バイトでなければなりません")


def hex_blocks(blocks: Iterable[bytes]) -> list[str]:
    """Notebook表示用にバイト列を16進数へ変換する。"""
    return [block.hex() for block in blocks]
