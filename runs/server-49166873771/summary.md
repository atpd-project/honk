## Unified `honk` Functional E2E & Stress Benchmark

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

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sb`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **686.9 MB/s** | 486.7 MB/s | +41.1% | **812.2 MB/s** | 756.5 MB/s | +7.4% | 3.98 / 4.88 ms |
| `ss-chacha20` | **644.3 MB/s** | 424.7 MB/s | +51.7% | **756.1 MB/s** | 749.3 MB/s | +0.9% | 3.88 / 4.08 ms |
| `ss-2022` | **717.5 MB/s** | 679.4 MB/s | +5.6% | **867.2 MB/s** | 868.7 MB/s | -0.2% | 4.14 / 4.62 ms |
| `ss-2022-multi` | **648.3 MB/s** | 664.2 MB/s | -2.4% | **874.3 MB/s** | 805.7 MB/s | +8.5% | 4.72 / 4.97 ms |
| `vless-plain` | **678.8 MB/s** | 881.9 MB/s | -23.0% | **962.8 MB/s** | 1009.6 MB/s | -4.6% | 4.73 / 4.78 ms |
| `vless-tls-vision` | **566.1 MB/s** | 519.3 MB/s | +9.0% | **763.6 MB/s** | 761.1 MB/s | +0.3% | 7.11 / 7.46 ms |
| `vless-reality-vision` | **556.3 MB/s** | - | - | **852.2 MB/s** | - | - | 6.86 / - ms |
| `trojan-tls` | **589.6 MB/s** | 511.3 MB/s | +15.3% | **860.1 MB/s** | 749.7 MB/s | +14.7% | 6.09 / 5.85 ms |
| `hysteria2` | **352.4 MB/s** | 354.2 MB/s | -0.5% | **409.1 MB/s** | 365.4 MB/s | +12.0% | 4.73 / 4.58 ms |
