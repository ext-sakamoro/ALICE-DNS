# Changelog

All notable changes to ALICE-DNS will be documented in this file.

## [Unreleased]

### Security
- 依存: alice-sign を 0.3 に上げた 公開鍵は読む時に検査され (曲線上に無い点・正規でない符号化・位数の小さい点を拒む)、`KeyPair::from_seed` は seed を参照で取る 鍵・署名の byte 列は同じ DNSKEY の鍵のうち位数の小さい点と正規でない符号化は何も検証しない (これまで位数の小さい鍵はどの RRset も通した)
- 依存: alice-sign を 0.2 に上げた (ed25519-dalek 3 / curve25519-dalek 5.1.0) RUSTSEC-2026-0620 (curve25519-dalek 4.x の AVX-512 backend の scalar 乗算) の版を lock から外す 鍵・署名の byte 列は同じ (alice-sign の golden で固定)

### Changed
- 依存: alice-cache (path から)・alice-analytics・alice-sign (rev 固定から) を git の branch = main + version で引く (`Cargo.lock` が commit を固定する、alice-det-math は 1 つ) CI の ALICE-Cache を隣に checkout する手順と release の clone を消し、lock の出所 (alice-* は全て git、path / registry 0、alice-det-math 1 つ以下) を検査する step を足した `scripts/preflight.sh` を生成し直した

- `alice-sign` の git rev を 8a1b00d に上げた (HMAC-SHA256 の追加のみ、使っている API と byte 列は同じ)
- Ed25519 の署名・検証を `alice-blockchain` から `alice-sign` (MIT OR Apache-2.0、公開) に移した 鍵・署名の byte 列は同じ (`alice-sign` の golden で固定) `alice-blockchain` への依存は無くなった
- **License: `AGPL-3.0` → `AGPL-3.0 OR LicenseRef-Commercial` (dual-licensed、2026-09-27)** AGPL 側の条件は変更なし (既存 AGPL 利用者への影響ゼロ)、商用という選択肢が追加されただけ SPDX が AGPL 単独だと cargo-deny / FOSSA / SBOM に「商用オプションなし」と見えるため宣言を dual に 変更点: SPDX / `LICENSE` → `LICENSE-AGPL` / `LICENSE-COMMERCIAL.md` (商用トリガー 6 条件 = クローズド製品・商用 SaaS・エッジ / ファームウェア配布・plugin 再配布・プラットフォーム NDA・保証、社内利用は AGPL 側で無償と明記) / README の選択肢表 商用窓口は法人 `contact@extoria.co.jp`

### Fixed
- feature `analytics` が compile できなかった (`alice-analytics` の依存が無かった) `alice-analytics` (git rev) を optional で引き、`DnsStats::unique_domains` / `blocked_estimate` / `latency_quantile` を足した この feature の下では `DnsStats::new` / `record_query` は const ではない

## [0.1.0] - 2026-02-23

### Added
- `bloom` — `DnsBloomEngine` with 512KB Bloom filter + HashSet confirmation, `DnsAction` (Block/Allow/Spoof), whitelist, binary hot-reload
- `dns` — RFC 1035 DNS packet parser (`parse_query`), `build_blocked_response`, `build_spoof_response`, `build_nxdomain_response`
- `upstream` — `UpstreamForwarder` with ALICE-Cache integration (Markov prefetch), multi-resolver failover
- `blocklist` — StevenBlack/hosts format parser (`parse_hosts`)
- `stats` — `DnsStats` with optional ALICE-Analytics (HLL, CMS, DDSketch)
- `nullserver` — HTTP/HTTPS null server for ad neutralization (transparent GIF, empty JS/CSS/JSON)
- `AliceQueue`-style integrated pipeline: Bloom → Cache → Upstream
- Signal handling (SIGHUP reload, SIGUSR1 stats, SIGTERM stop)
- 50 unit tests

### Fixed
- Missing `Default` impl for `DnsBloomEngine` and `DnsStats` (clippy)
- `if let Ok(stream)` → `.flatten()` in nullserver (clippy)
- `% N == 0` → `.is_multiple_of(N)` in main (clippy)
- Complex type in signal handler → type alias (clippy)
