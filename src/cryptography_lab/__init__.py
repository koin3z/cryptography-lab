"""暗号方式の内部状態を観察するための学習用実装。

本パッケージは教育目的だけのものであり、本番の暗号処理には使用してはいけません。
"""

from .byte_utils import AuthenticationError, InvalidParameterError

__all__ = ["AuthenticationError", "InvalidParameterError"]
