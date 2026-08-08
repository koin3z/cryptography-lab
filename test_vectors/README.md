# テストベクトルの出典

テストはネットワークにアクセスせず、[`vectors.json`](vectors.json)の固定値だけを
使います。値と出典は次の一次資料に基づきます。

- HMAC-SHA-256: RFC 4231 §4.2（構成の定義はRFC 2104）
- AES-CMAC: RFC 4493 §4
- AES-CTR: NIST SP 800-38A §F.5.1
- AES-GCM / AES-GMAC: NIST SP 800-38Dの公開テストケース
- AES-CCM: RFC 3610 §8、Packet Vector #1

CBC-MACと暗号化+MAC合成は、標準規定の一つの暗号方式ではないため、固定の公開
ベクトルではなくPyCryptodomeとの比較（該当するAES/CMAC/CTR）と性質テストを行います。
