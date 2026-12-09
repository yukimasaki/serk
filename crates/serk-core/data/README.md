# data/

`public_suffix_list.dat` は [Public Suffix List](https://publicsuffix.org/)（MPL-2.0）の写し。
ICANN の部と PRIVATE の部の両方を含み、`serk-core` の `url_match` がビルド時に `include_str!` で取り込む。
実行中にネットワークから取り直さない（ADR 0014 の 3）。

- 取り込んだ版は、ファイル先頭の `// VERSION:` と `// COMMIT:` の行にある（`serk_core::public_suffix_list_version()` でも読める）
- 更新は `scripts/update-public-suffix-list.sh`。リリースのたびに実行して差分をコミットする
