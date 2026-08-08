import marimo

__generated_with = "0.23.16"

app = marimo.App()


@app.cell
def _():
    import hmac
    import json

    import marimo as mo
    from Crypto.Cipher import AES

    from cryptography_lab.byte_utils import AuthenticationError
    from cryptography_lab.ccm import aes_ccm_decrypt, aes_ccm_encrypt
    from cryptography_lab.traces import display_value, trace_rows

    return (
        AES,
        AuthenticationError,
        aes_ccm_decrypt,
        aes_ccm_encrypt,
        display_value,
        hmac,
        json,
        mo,
        trace_rows,
    )


@app.cell
def _(mo):
    key = mo.ui.text(label="AES鍵（hex）", value="c0c1c2c3c4c5c6c7c8c9cacbcccdcecf")
    nonce = mo.ui.text(label="nonce（hex、7〜13バイト）", value="00000003020100a0a1a2a3a4a5")
    aad = mo.ui.text(label="AAD（UTF-8）", value="CCM header")
    message = mo.ui.text(label="平文（UTF-8）", value="CCMのB0とCtr_iを観察する")
    mo.vstack([key, nonce, aad, message])
    return aad, key, message, nonce


@app.cell
def _(
    AES,
    AuthenticationError,
    aad,
    aes_ccm_decrypt,
    aes_ccm_encrypt,
    display_value,
    hmac,
    json,
    key,
    message,
    nonce,
    trace_rows,
):
    key_bytes = bytes.fromhex(key.value)
    nonce_bytes = bytes.fromhex(nonce.value)
    aad_bytes = aad.value.encode()
    plaintext = message.value.encode()
    result = aes_ccm_encrypt(key_bytes, nonce_bytes, plaintext, aad_bytes, tag_length=8)
    reference = AES.new(key_bytes, AES.MODE_CCM, nonce=nonce_bytes, mac_len=8)
    reference.update(aad_bytes)
    reference_ciphertext, reference_tag = reference.encrypt_and_digest(plaintext)
    comparison = hmac.compare_digest(
        result.ciphertext, reference_ciphertext
    ) and hmac.compare_digest(result.tag, reference_tag)
    changed_ciphertext = (
        result.ciphertext[:-1] + bytes([result.ciphertext[-1] ^ 1])
        if result.ciphertext
        else b"\x01"
    )
    try:
        aes_ccm_decrypt(key_bytes, nonce_bytes, changed_ciphertext, result.tag, aad_bytes)
        ciphertext_tamper_fails = False
    except AuthenticationError:
        ciphertext_tamper_fails = True
    try:
        aes_ccm_decrypt(key_bytes, nonce_bytes, result.ciphertext, result.tag, aad_bytes + b"!")
        aad_tamper_fails = False
    except AuthenticationError:
        aad_tamper_fails = True
    details = json.dumps(display_value(result.trace.values), indent=2, ensure_ascii=False)
    rows = json.dumps(trace_rows(result.trace), indent=2, ensure_ascii=False)
    return aad_tamper_fails, ciphertext_tamper_fails, comparison, details, result, rows


@app.cell
def _(aad_tamper_fails, ciphertext_tamper_fails, comparison, details, mo, result, rows):
    mo.md(
        f"""
        # AES-CCM

        > **教材専用の実装です。本番環境で利用してはいけません。**

        ## 目的・数式・関数対応

        CCMはCBC-MACとCTRを一つのAES鍵で組み合わせます。`B_0`と`B_i`をRFC 3610形式で
        作り、`X_i=E_K(X_(i-1) xor B_i)`、`T=MSB_t(X_n)`、
        `C_i=P_i xor E_K(Ctr_i)`、`U=T xor MSB_t(E_K(Ctr_0))`と計算します。
        対応関数は `aes_ccm_encrypt()` / `aes_ccm_decrypt()` です。AESは`E_K(X)`だけであり、
        ECBをメッセージ暗号化には使いません。

        ## 入力とブロック中間値

        `B_0`、すべての`B_i`、CBC-MAC状態、`Ctr_i`、内部タグと送信タグ:

        ```json
        {details}
        ```

        ```json
        {rows}
        ```

        ## 最終結果と検証

        暗号文: `{result.ciphertext.hex()}`  
        送信タグ（この画面では64ビット）: `{result.tag.hex()}`  
        PyCryptodome `AES.MODE_CCM` との比較: **{comparison}**  
        暗号文改ざんの検出: **{ciphertext_tamper_fails}** ／ AAD改ざんの検出: **{aad_tamper_fails}**

        ## 使用上の注意・規格

        nonce長は7〜13バイト、タグ長は4〜16バイト（偶数）です。復号関数は認証成功前の平文を
        呼び出し元に返しません。nonce再利用は不可です。参照: RFC 3610、NIST SP 800-38C、RFC 5116。
        """
    )
    return


if __name__ == "__main__":
    app.run()
