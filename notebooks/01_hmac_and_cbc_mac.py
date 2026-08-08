import marimo

__generated_with = "0.23.16"
app = marimo.App()


@app.cell
def _():
    import hashlib
    import hmac
    import json

    import marimo as mo
    from Crypto.Cipher import AES

    from cryptography_lab.cbc_mac import cbc_mac, verify_cbc_mac
    from cryptography_lab.hmac_sha256 import hmac_sha256, verify_hmac_sha256
    from cryptography_lab.traces import display_value, trace_rows

    return (
        AES,
        cbc_mac,
        display_value,
        hashlib,
        hmac,
        hmac_sha256,
        json,
        mo,
        trace_rows,
        verify_cbc_mac,
        verify_hmac_sha256,
    )


@app.cell
def _(mo):
    key = mo.ui.text(label="共通鍵（hex、16バイト）", value="00112233445566778899aabbccddeeff")
    message = mo.ui.text(label="HMACメッセージ（UTF-8）", value="HMACを観察する")
    cbc_message = mo.ui.text(
        label="CBC-MACメッセージ（UTF-8、16バイト境界）",
        value="0123456789ABCDEF0123456789ABCDEF",
    )
    mo.vstack([key, message, cbc_message])
    return cbc_message, key, message


@app.cell
def _(
    AES,
    cbc_mac,
    cbc_message,
    display_value,
    hashlib,
    hmac,
    hmac_sha256,
    json,
    key,
    message,
    trace_rows,
    verify_cbc_mac,
    verify_hmac_sha256,
):
    key_bytes = bytes.fromhex(key.value)
    message_bytes = message.value.encode()
    cbc_bytes = cbc_message.value.encode()
    hmac_result = hmac_sha256(key_bytes, message_bytes)
    cbc_result = cbc_mac(key_bytes, cbc_bytes)
    standard_hmac = hmac.new(key_bytes, message_bytes, hashlib.sha256).digest()
    state = b"\x00" * 16
    ecb = AES.new(key_bytes, AES.MODE_ECB)
    for offset in range(0, len(cbc_bytes), 16):
        state = ecb.encrypt(
            bytes(a ^ b for a, b in zip(state, cbc_bytes[offset : offset + 16], strict=False))
        )
    details = json.dumps(display_value(hmac_result.trace.values), indent=2, ensure_ascii=False)
    cbc_details = json.dumps(display_value(cbc_result.trace.values), indent=2, ensure_ascii=False)
    hmac_rows = json.dumps(trace_rows(hmac_result.trace), indent=2, ensure_ascii=False)
    cbc_rows = json.dumps(trace_rows(cbc_result.trace), indent=2, ensure_ascii=False)
    comparison = hmac.compare_digest(hmac_result.value, standard_hmac) and hmac.compare_digest(
        cbc_result.value, state
    )
    tamper_fails = not verify_hmac_sha256(
        key_bytes, message_bytes + b"!", hmac_result.value
    ) and not verify_cbc_mac(
        key_bytes, cbc_bytes[:-1] + bytes([cbc_bytes[-1] ^ 1]), cbc_result.value
    )
    return (
        cbc_details,
        cbc_rows,
        comparison,
        details,
        hmac_result,
        hmac_rows,
        tamper_fails,
    )


@app.cell(hide_code=True)
def _(
    cbc_details,
    cbc_rows,
    comparison,
    details,
    hmac_result,
    hmac_rows,
    mo,
    tamper_fails,
):
    mo.md(f"""
    # HMAC-SHA-256 と CBC-MAC

    > **教材専用の実装です。本番環境で利用してはいけません。**

    ## 目的と数式

    HMACはハッシュ関数を鍵付きMACにし、`H((K' xor opad) || H((K' xor ipad) || M))`
    を計算します。CBC-MACは `X_i = E_K(X_(i-1) xor M_i)` です。
    コードでは `hmac_sha256()` と `cbc_mac()` がそれぞれの数式に対応します。
    AESのECBオブジェクトは `E_K(X)` を一ブロック呼ぶためだけで、メッセージのECB暗号化ではありません。

    ## 入力と中間値

    HMACの中間値（`K'`、ipad/opad、内側ハッシュ、送信タグ）:

    ```json
    {details}
    ```

    CBC-MACのブロック（XOR前、AES入力、AES出力）:

    ```json
    {cbc_rows}
    ```

    HMACの要約:

    ```json
    {hmac_rows}
    ```

    CBC-MACの値:

    ```json
    {cbc_details}
    ```

    ## 結果と検証

    HMACタグ: `{hmac_result.value.hex()}`  
    PyCryptodome（CBCの一ブロックAES）および標準ライブラリHMACとの比較: **{comparison}**  
    メッセージ改ざん時の検証失敗: **{tamper_fails}**

    ## 使用上の注意・規格

    基本CBC-MACは**固定長**メッセージ専用です。可変長へ単純適用すると安全ではありません。
    実務ではCMACやAEADを選びます。参照: RFC 2104、RFC 4231、NIST SP 800-38B。
    """)
    return


if __name__ == "__main__":
    app.run()
