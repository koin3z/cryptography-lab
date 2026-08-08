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
    from cryptography_lab.composition import (
        encrypt_and_mac_decrypt,
        encrypt_and_mac_encrypt,
        encrypt_then_mac_decrypt,
        encrypt_then_mac_encrypt,
        mac_then_encrypt_decrypt,
        mac_then_encrypt_encrypt,
    )
    from cryptography_lab.traces import display_value, trace_rows

    return (
        AES,
        AuthenticationError,
        display_value,
        encrypt_and_mac_decrypt,
        encrypt_and_mac_encrypt,
        encrypt_then_mac_decrypt,
        encrypt_then_mac_encrypt,
        hmac,
        json,
        mac_then_encrypt_decrypt,
        mac_then_encrypt_encrypt,
        mo,
        trace_rows,
    )


@app.cell
def _(mo):
    encryption_key = mo.ui.text(label="AES鍵（hex）", value="00112233445566778899aabbccddeeff")
    mac_key = mo.ui.text(label="HMAC鍵（UTF-8）", value="a separate HMAC key for this lesson")
    nonce = mo.ui.text(label="CTR nonce（hex、96ビット）", value="000102030405060708090a0b")
    aad = mo.ui.text(label="AAD（UTF-8）", value="protocol header")
    message = mo.ui.text(label="平文（UTF-8）", value="合成方式の違いを観察する")
    mo.vstack([encryption_key, mac_key, nonce, aad, message])
    return aad, encryption_key, mac_key, message, nonce


@app.cell
def _(
    AES,
    AuthenticationError,
    aad,
    display_value,
    encryption_key,
    encrypt_and_mac_decrypt,
    encrypt_and_mac_encrypt,
    encrypt_then_mac_decrypt,
    encrypt_then_mac_encrypt,
    hmac,
    json,
    mac_key,
    mac_then_encrypt_decrypt,
    mac_then_encrypt_encrypt,
    message,
    nonce,
    trace_rows,
):
    aes_key = bytes.fromhex(encryption_key.value)
    nonce_bytes = bytes.fromhex(nonce.value)
    hmac_key = mac_key.value.encode()
    aad_bytes = aad.value.encode()
    plaintext = message.value.encode()
    etm = encrypt_then_mac_encrypt(aes_key, hmac_key, nonce_bytes, plaintext, aad_bytes)
    mte = mac_then_encrypt_encrypt(aes_key, hmac_key, nonce_bytes, plaintext, aad_bytes)
    eam = encrypt_and_mac_encrypt(aes_key, hmac_key, nonce_bytes, plaintext, aad_bytes)
    ctr_reference = AES.new(aes_key, AES.MODE_CTR, nonce=nonce_bytes, initial_value=0).encrypt(
        plaintext
    )
    comparison = hmac.compare_digest(etm.ciphertext, ctr_reference) and hmac.compare_digest(
        eam.ciphertext, ctr_reference
    )
    changed_ciphertext = (
        etm.ciphertext[:-1] + bytes([etm.ciphertext[-1] ^ 1]) if etm.ciphertext else b"\x01"
    )
    try:
        encrypt_then_mac_decrypt(
            aes_key, hmac_key, nonce_bytes, changed_ciphertext, etm.tag, aad_bytes
        )
        etm_tamper_fails = False
    except AuthenticationError:
        etm_tamper_fails = True
    try:
        mac_then_encrypt_decrypt(
            aes_key,
            hmac_key,
            nonce_bytes,
            mte.ciphertext[:-1] + bytes([mte.ciphertext[-1] ^ 1]),
            aad_bytes,
        )
        mte_tamper_fails = False
    except AuthenticationError:
        mte_tamper_fails = True
    try:
        encrypt_and_mac_decrypt(
            aes_key, hmac_key, nonce_bytes, eam.ciphertext, eam.tag, aad_bytes + b"!"
        )
        eam_tamper_fails = False
    except AuthenticationError:
        eam_tamper_fails = True
    values = {
        "Encrypt-then-MAC": display_value(etm.trace.values),
        "MAC-then-Encrypt": display_value(mte.trace.values),
        "Encrypt-and-MAC": display_value(eam.trace.values),
    }
    details = json.dumps(values, indent=2, ensure_ascii=False)
    rows = json.dumps(trace_rows(etm.trace), indent=2, ensure_ascii=False)
    return (
        comparison,
        details,
        eam,
        etm,
        etm_tamper_fails,
        mte,
        mte_tamper_fails,
        rows,
        eam_tamper_fails,
    )


@app.cell
def _(
    comparison,
    details,
    eam,
    eam_tamper_fails,
    etm,
    etm_tamper_fails,
    mo,
    mte,
    mte_tamper_fails,
    rows,
):
    mo.md(
        f"""
        # 暗号化とMACの合成

        > **教材専用の実装です。本番環境で利用してはいけません。**

        ## 目的・数式・関数対応

        3方式を同じAES-CTRとHMAC-SHA-256で比較します。EtMは
        `C=Enc(P), T=MAC(AAD,C)`、MtEは`T=MAC(AAD,P), C=Enc(P||T)`、
        E&Mは`C=Enc(P), T=MAC(AAD,P)`です。対応関数はそれぞれ
        `encrypt_then_mac_*`、`mac_then_encrypt_*`、`encrypt_and_mac_*`です。
        AESはカウンタブロックに対する`E_K(X)`だけで、ECBメッセージ暗号化ではありません。

        ## 入力とブロック中間値

        各方式の暗号文、MAC入力、内部タグ、送信タグ:

        ```json
        {details}
        ```

        EtMのCTRブロック中間値:

        ```json
        {rows}
        ```

        ## 最終結果と検証

        EtM: `C={etm.ciphertext.hex()}`, `T={etm.tag.hex()}`  
        MtE: `C={mte.ciphertext.hex()}`（タグは暗号文の内部）  
        E&M: `C={eam.ciphertext.hex()}`, `T={eam.tag.hex()}`  
        PyCryptodome AES-CTRとの構成要素比較: **{comparison}**  
        改ざん検出（EtM / MtE / E&M）: **{etm_tamper_fails} / {mte_tamper_fails} / {eam_tamper_fails}**

        ## 使用上の注意・規格

        これは方式比較の教材であり、独自プロトコル設計の推奨ではありません。一般にEtMまたは
        標準AEADを選び、鍵分離・nonce一意性・エラー処理を正しく設計します。参照: RFC 2104、
        NIST SP 800-38A、RFC 5116。
        """
    )
    return


if __name__ == "__main__":
    app.run()
