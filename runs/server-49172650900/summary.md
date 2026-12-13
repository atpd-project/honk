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
| `ss-aes256` | **610.6 MB/s** | 366.5 MB/s | +66.6% | **735.2 MB/s** | 576.2 MB/s | +27.6% | 5.52 / 7.25 ms |
| `ss-chacha20` | **527.9 MB/s** | 350.9 MB/s | +50.4% | **638.0 MB/s** | 540.2 MB/s | +18.1% | 5.56 / 5.20 ms |
| `ss-2022` | **585.8 MB/s** | 545.3 MB/s | +7.4% | **713.6 MB/s** | 741.4 MB/s | -3.8% | 4.78 / 6.00 ms |
| `ss-2022-multi` | **582.9 MB/s** | 545.3 MB/s | +6.9% | **708.1 MB/s** | 739.9 MB/s | -4.3% | 4.66 / 5.85 ms |
| `vless-plain` | **611.5 MB/s** | 767.2 MB/s | -20.3% | **787.7 MB/s** | 814.3 MB/s | -3.3% | 5.03 / 5.23 ms |
| `vless-tls-vision` | **505.2 MB/s** | 412.7 MB/s | +22.4% | **675.4 MB/s** | 614.2 MB/s | +10.0% | 6.48 / 8.22 ms |
| `vless-reality-vision` | **458.5 MB/s** | - | - | **713.3 MB/s** | - | - | 6.96 / - ms |
| `trojan-tls` | **481.1 MB/s** | 437.9 MB/s | +9.9% | **772.4 MB/s** | 649.6 MB/s | +18.9% | 5.53 / 8.41 ms |
| `hysteria2` | **278.3 MB/s** | 282.9 MB/s | -1.6% | **258.2 MB/s** | 298.7 MB/s | -13.6% | 4.47 / 5.93 ms |
