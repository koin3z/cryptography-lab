"""AES を一ブロックプリミティブ E_K(X) としてだけ呼び出す。"""

from __future__ import annotations

from Crypto.Cipher import AES

from .byte_utils import BLOCK_SIZE, InvalidParameterError, require_aes_key


def encrypt_block(key: bytes, block: bytes) -> bytes:
    """AESでちょうど一つの16バイトブロックを暗号化する。

    PyCryptodomeのECBオブジェクトはここでのみ用いる。これは ``E_K(X)``
    というブロック暗号の数学的プリミティブを得るためであり、メッセージを
    AES-ECBで暗号化する実装ではない。
    """
    require_aes_key(key)
    if len(block) != BLOCK_SIZE:
        raise InvalidParameterError("AESの入力ブロックは16バイトでなければなりません")
    return AES.new(key, AES.MODE_ECB).encrypt(block)
