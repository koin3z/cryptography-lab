import marimo

__generated_with = "0.23.16"

app = marimo.App()


@app.cell
def _():
    import hmac
    import json

    import marimo as mo
    from Crypto.Cipher import AES
    from Crypto.Hash import CMAC

    from cryptography_lab.cmac import aes_cmac, verify_aes_cmac
    from cryptography_lab.traces import display_value, trace_rows

    return AES, CMAC, aes_cmac, display_value, hmac, json, mo, trace_rows, verify_aes_cmac


@app.cell
def _(mo):
    key = mo.ui.text(label="AES鍵（hex、16/24/32バイト）", value="2b7e151628aed2a6abf7158809cf4f3c")
    message = mo.ui.text(label="メッセージ（UTF-8）", value="CMACの最後のブロックを観察")
    mo.vstack([key, message])
    return key, message


@app.cell
def _(AES, CMAC, aes_cmac, display_value, hmac, json, key, message, trace_rows, verify_aes_cmac):
    key_bytes = bytes.fromhex(key.value)
    message_bytes = message.value.encode()
    result = aes_cmac(key_bytes, message_bytes)
    reference = CMAC.new(key_bytes, ciphermod=AES)
    reference.update(message_bytes)
    comparison = hmac.compare_digest(result.value, reference.digest())
    tamper_fails = not verify_aes_cmac(
        key_bytes, message_bytes + b"!", result.value
    ) and not verify_aes_cmac(
        key_bytes, message_bytes, result.value[:-1] + bytes([result.value[-1] ^ 1])
    )
    details = json.dumps(display_value(result.trace.values), indent=2, ensure_ascii=False)
    rows = json.dumps(trace_rows(result.trace), indent=2, ensure_ascii=False)
    return comparison, details, result, rows, tamper_fails


@app.cell
def _(comparison, details, mo, result, rows, tamper_fails):
    mo.md(
        f"""
        # AES-CMAC

        > **教材専用の実装です。本番環境で利用してはいけません。**

        ## 目的・数式・関数対応

        CMACは可変長入力を安全に扱うCBC-MACの改良です。`L=E_K(0^128)`、
        `K1=dbl(L)`、`K2=dbl(K1)` を作り、完全な最終ブロックには`K1`、それ以外には
        `pad(M_n) xor K2`を使います。対応関数は `generate_subkeys()` と `aes_cmac()` です。
        AESは`E_K(X)`の一ブロック操作だけに使い、ECBメッセージ暗号化は行いません。

        ## 入力とブロック中間値

        ```json
        {details}
        ```

        ```json
        {rows}
        ```

        ## 最終タグと検証

        送信タグ: `{result.value.hex()}`  
        PyCryptodome `Crypto.Hash.CMAC` との比較: **{comparison}**  
        メッセージまたはタグ改ざん時の検証失敗: **{tamper_fails}**

        ## 使用上の注意・規格

        タグの比較は定数時間比較です。鍵・タグ長・使用回数の設計はこの教材の範囲外です。
        参照: RFC 4493、NIST SP 800-38B。
        """
    )
    return


if __name__ == "__main__":
    app.run()
