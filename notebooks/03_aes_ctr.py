import marimo

__generated_with = "0.23.16"

app = marimo.App()


@app.cell
def _():
    import hmac
    import json

    import marimo as mo
    from Crypto.Cipher import AES

    from cryptography_lab.ctr import aes_ctr_crypt
    from cryptography_lab.traces import display_value, trace_rows

    return AES, aes_ctr_crypt, display_value, hmac, json, mo, trace_rows


@app.cell
def _(mo):
    key = mo.ui.text(label="AES鍵（hex）", value="00112233445566778899aabbccddeeff")
    nonce = mo.ui.text(label="nonce（hex、96ビット/12バイト）", value="000102030405060708090a0b")
    message = mo.ui.text(label="メッセージ（UTF-8）", value="CTRでは暗号化と復号が同じです")
    mo.vstack([key, nonce, message])
    return key, message, nonce


@app.cell
def _(AES, aes_ctr_crypt, display_value, hmac, json, key, message, nonce, trace_rows):
    key_bytes = bytes.fromhex(key.value)
    nonce_bytes = bytes.fromhex(nonce.value)
    plaintext = message.value.encode()
    result = aes_ctr_crypt(key_bytes, nonce_bytes, plaintext, initial_counter=0)
    reference = AES.new(key_bytes, AES.MODE_CTR, nonce=nonce_bytes, initial_value=0).encrypt(
        plaintext
    )
    round_trip = aes_ctr_crypt(key_bytes, nonce_bytes, result.value, initial_counter=0).value
    details = json.dumps(display_value(result.trace.values), indent=2, ensure_ascii=False)
    rows = json.dumps(trace_rows(result.trace), indent=2, ensure_ascii=False)
    comparison = hmac.compare_digest(result.value, reference)
    tamper_effect = (
        round_trip
        != aes_ctr_crypt(
            key_bytes, nonce_bytes, result.value[:-1] + bytes([result.value[-1] ^ 1])
        ).value
    )
    return comparison, details, result, rows, tamper_effect


@app.cell
def _(comparison, details, mo, result, rows, tamper_effect):
    mo.md(
        f"""
        # AES-CTR

        > **教材専用の実装です。本番環境で利用してはいけません。**

        ## 目的・数式・関数対応

        CTRは `C_i = P_i xor E_K(nonce || counter_i)` です。`aes_ctr_crypt()` がそのまま
        対応し、暗号化も復号も同じXORになります。AESは各カウンタブロックへの`E_K(X)`だけです。
        ECBをメッセージ暗号化には使いません。

        ## 入力とブロック中間値

        ```json
        {details}
        ```

        ```json
        {rows}
        ```

        ## 最終暗号文と検証

        暗号文: `{result.value.hex()}`  
        PyCryptodome `AES.MODE_CTR` との比較: **{comparison}**  
        暗号文を1ビット改ざんすると復号平文が変わる（ただし検出はできない）: **{tamper_effect}**

        ## 使用上の注意・規格

        CTR単独は認証を提供しません。同一鍵でnonceを絶対に再利用しないでください。
        この教材は96ビットnonceと32ビットカウンタに限定します。参照: NIST SP 800-38A。
        """
    )
    return


if __name__ == "__main__":
    app.run()
