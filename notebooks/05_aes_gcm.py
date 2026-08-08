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
    from cryptography_lab.gcm import aes_gcm_decrypt, aes_gcm_encrypt
    from cryptography_lab.traces import display_value, trace_rows

    return (
        AES,
        AuthenticationError,
        aes_gcm_decrypt,
        aes_gcm_encrypt,
        display_value,
        hmac,
        json,
        mo,
        trace_rows,
    )


@app.cell
def _(mo):
    key = mo.ui.text(label="AES鍵（hex）", value="00000000000000000000000000000000")
    nonce = mo.ui.text(label="nonce（hex、96ビット/12バイト）", value="000000000000000000000000")
    aad = mo.ui.text(label="AAD（UTF-8）", value="GCM header")
    message = mo.ui.text(label="平文（UTF-8）", value="GCMの中間値を観察する")
    mo.vstack([key, nonce, aad, message])
    return aad, key, message, nonce


@app.cell
def _(
    AES,
    AuthenticationError,
    aad,
    aes_gcm_decrypt,
    aes_gcm_encrypt,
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
    result = aes_gcm_encrypt(key_bytes, nonce_bytes, plaintext, aad_bytes)
    reference = AES.new(key_bytes, AES.MODE_GCM, nonce=nonce_bytes, mac_len=16)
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
        aes_gcm_decrypt(key_bytes, nonce_bytes, changed_ciphertext, result.tag, aad_bytes)
        ciphertext_tamper_fails = False
    except AuthenticationError:
        ciphertext_tamper_fails = True
    try:
        aes_gcm_decrypt(key_bytes, nonce_bytes, result.ciphertext, result.tag, aad_bytes + b"!")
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
        # AES-GCM

        > **教材専用の実装です。本番環境で利用してはいけません。**

        ## 目的・数式・関数対応

        GCMはCTRによる機密性とGHASHによる認証を結合します。
        `H=E_K(0^128)`、`J0=nonce||0^31||1`、`C=GCTR_inc32(J0)(P)`、
        `T=E_K(J0) xor GHASH_H(AAD,C)`です。`aes_gcm_encrypt()` と
        `aes_gcm_decrypt()` が対応し、復号はタグ検証成功まで平文を返しません。
        AESは`E_K(X)`の一ブロック操作のみで、ECBメッセージ暗号化ではありません。

        ## 入力とブロック中間値

        ```json
        {details}
        ```

        CTRのカウンタ、XOR、AES入出力:

        ```json
        {rows}
        ```

        ## 最終結果と検証

        暗号文: `{result.ciphertext.hex()}`  
        送信タグ: `{result.tag.hex()}`  
        PyCryptodome `AES.MODE_GCM` との比較: **{comparison}**  
        暗号文改ざんの検出: **{ciphertext_tamper_fails}** ／ AAD改ざんの検出: **{aad_tamper_fails}**

        ## 使用上の注意・規格

        この教材は96ビットnonce・128ビットタグだけを対応します。nonceの再利用はGCMを破ります。
        参照: NIST SP 800-38D、RFC 5116。
        """
    )
    return


if __name__ == "__main__":
    app.run()
