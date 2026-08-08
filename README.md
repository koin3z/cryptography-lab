# cryptography-lab

Pythonとmarimoで、暗号方式の「式の途中」を観察するための学習用リポジトリです。
最終的なタグや暗号文だけでなく、ブロック分割、XOR、AES入力・出力、カウンタ、
GHASHの`Y_i`などをNotebookで確認できます。

> **重要: このコードは教材専用です。** 本番環境、実サービス、鍵管理、相互運用目的
> には使用しないでください。定数時間比較は実演していますが、入力制限、状態管理、
> ノンス管理、サイドチャネル耐性、監査、API設計を含む本番要件を満たしません。

## 対応方式

- HMAC-SHA-256、CBC-MAC（固定長専用の危険性を示す教材）、AES-CMAC
- AES-CTR、`GF(2^128)`乗算、GHASH、AES-GMAC
- AES-GCM（96ビットnonce・128ビットタグのみ）、AES-CCM
- Encrypt-then-MAC、MAC-then-Encrypt、Encrypt-and-MAC

AESそのものは実装しません。PyCryptodomeのAESを、数式の`E_K(X)`に対応する**一ブロック
暗号プリミティブ**としてのみ利用します。内部でECBオブジェクトを使う箇所がありますが、
メッセージをAES-ECBで暗号化するものではありません。

## セットアップ

Python 3.12以上と[uv](https://docs.astral.sh/uv/)が必要です。

```bash
uv sync --all-groups
```

依存関係は`uv.lock`に固定されています。秘密鍵・APIキー・実データはリポジトリに含めません。

## Notebookを起動する

推奨順序で一つずつ開きます。

```bash
uv run marimo edit notebooks/00_overview.py
uv run marimo edit notebooks/01_hmac_and_cbc_mac.py
uv run marimo edit notebooks/02_aes_cmac.py
uv run marimo edit notebooks/03_aes_ctr.py
uv run marimo edit notebooks/04_ghash_and_gmac.py
uv run marimo edit notebooks/05_aes_gcm.py
uv run marimo edit notebooks/06_aes_ccm.py
uv run marimo edit notebooks/07_encryption_mac_composition.py
```

各方式のNotebookの入力欄でUTF-8メッセージ、AAD、nonceを変更すると再計算されます。バイト列は
16進数で表示します。すべてのNotebookにも教材専用である旨を明記しています。

## 可視化ページを開く

Notebookとは別に、ビルド不要の単一HTMLで計算過程をバイト単位に可視化したページを
`visualizations/`に置いています。ブラウザで直接開くだけで動作し、GitHub Pagesでも
公開されます（<https://koin3z.github.io/cryptography-lab/>）。

```bash
xdg-open visualizations/index.html
```

詳細は[`visualizations/README.md`](visualizations/README.md)を参照してください。

## テストと静的チェック

```bash
uv run pytest
uv run ruff check .
uv run marimo check notebooks
```

テスト実行時にネットワークアクセスは不要です。公開ベクトルは`test_vectors/`に保存し、
出典も同ディレクトリに記録しています。実装結果は公開ベクトルとPyCryptodomeの両方と
比較し、暗号文・タグ・AADの改ざんが認証失敗になることも確認します。

## 学ぶ順序

1. `00_overview.py`
2. `01_hmac_and_cbc_mac.py`
3. `02_aes_cmac.py`
4. `03_aes_ctr.py`
5. `04_ghash_and_gmac.py`
6. `05_aes_gcm.py`
7. `06_aes_ccm.py`
8. `07_encryption_mac_composition.py`

## 制約と注意

- CBC-MACは可変長メッセージへ単純に用いると安全ではありません。
- CTR、GCM、GMACでは同じ鍵でnonceを絶対に再利用してはいけません。本教材はnonceの
  一意性を保存・管理しません。
- GCM/GMACは96ビットnonce、GCMは128ビットタグに意図的に限定しています。未対応の
  パラメータは例外にします。
- CCM復号は認証成功前の平文を返しません。
- 実務では、十分にレビューされたライブラリと、その高水準AEAD APIを使ってください。

## 参照規格

- RFC 2104, RFC 4231, RFC 4493, RFC 3610, RFC 5116
- NIST SP 800-38A, SP 800-38B, SP 800-38C, SP 800-38D
- NIST CAVP公開テストベクトル

テストベクトルの個別出典は[`test_vectors/README.md`](test_vectors/README.md)を参照してください。

## ライセンス

[MIT License](LICENSE)です。
