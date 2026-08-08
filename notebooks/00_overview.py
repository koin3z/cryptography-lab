import marimo

__generated_with = "0.23.16"

app = marimo.App()


@app.cell
def _():
    import marimo as mo

    return (mo,)


@app.cell
def _(mo):
    mo.md("""
    # cryptography-lab: 概要

    > **教材専用です。本番環境の暗号処理には使用しないでください。**

    このNotebook群では、PythonでMACとAEADの構成要素を実装し、数式の各段階を
    16進数の中間値として観察します。AESは `E_K(X)` の一ブロックプリミティブだけを
    PyCryptodomeから利用します。ECBをメッセージ暗号化に使うことはありません。

    ## 学習順序

    1. HMAC / CBC-MAC、2. CMAC、3. CTR、4. GHASH / GMAC、5. GCM、6. CCM、7. 合成方式。

    各方式で、数式、関数対応、入力、中間値、結果、PyCryptodome比較、改ざん検出、
    使用上の注意、参照規格を示します。
    """)
    return


if __name__ == "__main__":
    app.run()
