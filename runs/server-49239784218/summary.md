## Unified `honk` Functional E2E & Stress Benchmark

- **Runner**: `AMD EPYC 9V74 80-Core Processor` (4 vCPU, 15.6 GiB RAM, Linux/x86_64) | **Tier**: `mid`

### 1. Functional Interop & Fallback Matrix

| Test Case | Status | Details |
| :--- | :---: | :--- |
| `mixed-http` | **PASS** | 64 KiB SHA-256 verified |
| `mixed-socks5` | **PASS** | 64 KiB SHA-256 verified |
| `ss-aes256` | **PASS** | 64 KiB SHA-256 verified |
| `ss-chacha20` | **PASS** | 64 KiB SHA-256 verified |
| `ss-2022` | **PASS** | 64 KiB SHA-256 verified |
| `ss-2022-multi` | **PASS** | 64 KiB SHA-256 verified |
| `vless-plain` | **PASS** | 64 KiB SHA-256 verified |
| `vless-tls-vision` | **PASS** | 64 KiB SHA-256 verified |
| `vless-reality-vision` | **PASS** | 64 KiB SHA-256 verified |
| `trojan-tls` | **PASS** | 64 KiB SHA-256 verified |
| `hysteria2` | **PASS** | 64 KiB SHA-256 verified |
| `snell-v6` | **PASS** | 64 KiB SHA-256 verified |
| `mixed-udp` | **PASS** | SOCKS5 UDP echo verified |
| `ss-aes256-udp` | **PASS** | SOCKS5 UDP echo verified |
| `ss-2022-udp` | **PASS** | SOCKS5 UDP echo verified |
| `vless-plain-udp` | **PASS** | SOCKS5 UDP echo verified |
| `trojan-tls-udp` | **PASS** | SOCKS5 UDP echo verified |
| `hysteria2-udp` | **PASS** | SOCKS5 UDP echo verified |
| `routing-block` | **PASS** | domain(suffix: blocked.invalid) rejected |
| `vless-reality-fallback` | **PASS** | unauthorized TLS spliced to fallback_dest |
| `shadowtls-v3-fallback` | **PASS** | unauthorized TLS spliced to handshake_dest |

### 2. End-to-End Speed Comparison (`honk↔honk` vs `sing-box↔sing-box`)

1-Stream and 4-Stream are each the median of 5 runs, with their min–max in parentheses.

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sb`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **569.6 MB/s (548–581)** | 358.9 MB/s (345–370) | +58.7% | **757.7 MB/s (701–824)** | 604.2 MB/s (584–621) | +25.4% | 4.54 / 4.83 ms |
| `ss-chacha20` | **516.1 MB/s (493–529)** | 338.7 MB/s (331–344) | +52.4% | **643.0 MB/s (587–673)** | 566.4 MB/s (566–607) | +13.5% | 4.13 / 4.99 ms |
| `ss-2022` | **553.1 MB/s (546–565)** | 538.7 MB/s (532–552) | +2.7% | **819.8 MB/s (716–857)** | 723.1 MB/s (683–742) | +13.4% | 4.38 / 5.39 ms |
| `ss-2022-multi` | **607.0 MB/s (597–658)** | 533.9 MB/s (510–562) | +13.7% | **820.7 MB/s (770–878)** | 742.6 MB/s (732–776) | +10.5% | 4.78 / 7.11 ms |
| `vless-plain` | **733.6 MB/s (727–767)** | 711.5 MB/s (708–741) | +3.1% | **867.1 MB/s (766–883)** | 803.2 MB/s (781–828) | +8.0% | 4.14 / 6.45 ms |
| `vless-tls-vision` | **523.6 MB/s (519–602)** | 404.6 MB/s (400–435) | +29.4% | **762.6 MB/s (743–806)** | 572.1 MB/s (566–598) | +33.3% | 8.74 / 12.82 ms |
| `vless-reality-vision` | **522.8 MB/s (508–550)** | 399.2 MB/s (387–428) | +31.0% | **739.1 MB/s (675–761)** | 569.4 MB/s (535–602) | +29.8% | 5.62 / 28.36 ms |
| `trojan-tls` | **518.4 MB/s (458–535)** | 420.5 MB/s (412–426) | +23.3% | **752.9 MB/s (722–771)** | 640.5 MB/s (605–644) | +17.5% | 6.55 / 7.93 ms |
| `hysteria2` | **292.8 MB/s (281–299)** | 287.0 MB/s (281–294) | +2.0% | **322.0 MB/s (316–335)** | 302.3 MB/s (288–308) | +6.5% | 5.28 / 4.48 ms |
| `snell-v6` | **405.6 MB/s (381–459)** | 340.0 MB/s (311–344) | +19.3% | **687.9 MB/s (663–724)** | 546.1 MB/s (535–565) | +26.0% | 5.50 / 5.88 ms |
