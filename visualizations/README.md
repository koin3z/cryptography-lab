# visualizations

各暗号方式の計算過程を、ブラウザだけで動くバイト単位の可視化ページとして提供します。
`notebooks/`のmarimoノートブックと同じ入力・中間値・出力を扱いますが、こちらは
ビルド不要の単一HTMLファイルで、ダブルクリックまたは任意のブラウザで直接開けます。

## 公開ページ（GitHub Pages）

`main`への`visualizations/**`への変更は[`.github/workflows/pages.yml`](../.github/workflows/pages.yml)
により自動的にGitHub Pagesへデプロイされます（初回のみリポジトリ設定でPagesの
ソースを「GitHub Actions」に切り替える必要があります）。公開後は次のURLで閲覧できます。

```
https://koin3z.github.io/cryptography-lab/
```

## ローカルで開く

各ファイルをブラウザで開くだけです（サーバー起動は不要）。

```bash
xdg-open visualizations/index.html   # Linux
open visualizations/index.html       # macOS
```

鍵（16進数）とメッセージ（UTF-8）を入力欄で書き換えると、[Web Crypto API](https://developer.mozilla.org/docs/Web/API/Web_Crypto_API)
（`crypto.subtle`）を使ってブラウザ内でその場に再計算されます。外部通信は一切行いません。

## ページ一覧

[`index.html`](index.html)が全ページへのリンクを持つ入口です。個別ページは
`notebooks/`と同じ学習順序・番号で揃えています。

| ファイル | 対応Notebook | 内容 |
| --- | --- | --- |
| [`01_hmac_sha256.html`](01_hmac_sha256.html) | `01_hmac_and_cbc_mac.py` | HMAC-SHA-256（鍵正規化・ipad/opad・内側/外側ハッシュ） |
| [`01_cbc_mac.html`](01_cbc_mac.html) | `01_hmac_and_cbc_mac.py` | CBC-MAC（IV=0からのブロック連鎖、固定長専用である理由） |
| [`02_aes_cmac.html`](02_aes_cmac.html) | `02_aes_cmac.py` | AES-CMAC（サブ鍵K1/K2の導出、最終ブロックの分岐、ブロック連鎖） |
| [`03_aes_ctr.html`](03_aes_ctr.html) | `03_aes_ctr.py` | AES-CTR（カウンタブロック生成、鍵ストリーム、ブロック非依存であること） |
| [`04_ghash_and_gmac.html`](04_ghash_and_gmac.html) | `04_ghash_and_gmac.py` | GHASH/AES-GMAC（GF(2¹²⁸)乗算の連鎖、J0、タグ確定） |
| [`05_aes_gcm.html`](05_aes_gcm.html) | `05_aes_gcm.py` | AES-GCM（CTR暗号化とGHASH認証の組み合わせ） |
| [`06_aes_ccm.html`](06_aes_ccm.html) | `06_aes_ccm.py` | AES-CCM（B0/AAD符号化、CBC-MAC認証、CTR暗号化、Ctr_0によるタグマスク） |
| [`07_encryption_mac_composition.html`](07_encryption_mac_composition.html) | `07_encryption_mac_composition.py` | Encrypt-then-MAC / MAC-then-Encrypt / Encrypt-and-MACの比較 |

`00_overview.py`を除く全Notebookに対応する可視化ページが揃っています。

## 実装方針

- 依存ライブラリなし。単一HTMLに構造・スタイル・スクリプトを閉じ込めています。
- ハッシュ/暗号プリミティブは`crypto.subtle`（SHA-256, AES-CBC/CTR等）のみを使い、
  自前実装はしません。Pythonの`src/cryptography_lab/`側と数式・変数名を対応させ、
  どのステップがPython実装のどの変数（`Trace`の値）に当たるかをラベルで示します。
- 教材専用です。`README.md`および`CLAUDE.md`と同じ注意事項が適用されます。
