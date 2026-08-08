import marimo

__generated_with = "0.23.16"

app = marimo.App()


@app.cell
def _():
    import hmac
    import json

    import marimo as mo
    from Crypto.Cipher import AES

    from cryptography_lab.gmac import aes_gmac, verify_aes_gmac
    from cryptography_lab.traces import display_value, trace_rows

    return AES, aes_gmac, display_value, hmac, json, mo, trace_rows, verify_aes_gmac


@app.cell
def _(mo):
    key = mo.ui.text(label="AES鍵（hex）", value="00000000000000000000000000000000")
    nonce = mo.ui.text(label="nonce（hex、96ビット/12バイト）", value="000000000000000000000000")
    aad = mo.ui.text(label="AAD（UTF-8）", value="GMACが認証するヘッダー")
    mo.vstack([key, nonce, aad])
    return aad, key, nonce


@app.cell
def _(AES, aad, aes_gmac, display_value, hmac, json, key, nonce, trace_rows, verify_aes_gmac):
    key_bytes = bytes.fromhex(key.value)
    nonce_bytes = bytes.fromhex(nonce.value)
    aad_bytes = aad.value.encode()
    result = aes_gmac(key_bytes, nonce_bytes, aad_bytes)
    reference = AES.new(key_bytes, AES.MODE_GCM, nonce=nonce_bytes, mac_len=16)
    reference.update(aad_bytes)
    reference.encrypt(b"")
    details = json.dumps(display_value(result.trace.values), indent=2, ensure_ascii=False)
    rows = json.dumps(trace_rows(result.trace), indent=2, ensure_ascii=False)
    comparison = hmac.compare_digest(result.value, reference.digest())
    tamper_fails = not verify_aes_gmac(
        key_bytes, nonce_bytes, aad_bytes + b"!", result.value
    ) and not verify_aes_gmac(
        key_bytes, nonce_bytes, aad_bytes, result.value[:-1] + bytes([result.value[-1] ^ 1])
    )
    return comparison, details, result, rows, tamper_fails


@app.cell
def _(comparison, details, mo, result, rows, tamper_fails):
    mo.md(
        f"""
        # `GF(2^128)`、GHASH、AES-GMAC

        > **教材専用の実装です。本番環境で利用してはいけません。**

        ## 目的・数式・関数対応

        GHASHは `Y_i = (Y_(i-1) xor X_i) * H` を有限体
        `GF(2^128)`（既約多項式 `x^128+x^7+x^2+x+1`）で繰り返します。
        `gf128_mul()` と `ghash()` が対応関数です。GMACは
        `T = E_K(J0) xor GHASH_H(AAD, empty)` であり、`aes_gmac()` が計算します。
        AESは`E_K(X)`の一ブロック操作だけで、ECBメッセージ暗号化ではありません。

        ## 入力とブロック中間値

        `H`、`J0`、各`Y_i`、AES入力/出力、内部タグと送信タグ:

        ```json
        {details}
        ```

        ```json
        {rows}
        ```

        ## 最終タグと検証

        GMACタグ: `{result.value.hex()}`  
        PyCryptodome `AES.MODE_GCM`（空の平文）との比較: **{comparison}**  
        AADまたはタグ改ざん時の検証失敗: **{tamper_fails}**

        ## 使用上の注意・規格

        GMACは機密性を提供せず、AADだけを認証します。nonceは鍵ごとに一意でなければなりません。
        この教材は96ビットnonceに限定します。参照: NIST SP 800-38D、RFC 5116。
        """
    )
    return


if __name__ == "__main__":
    app.run()
