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
| `ss-aes256` | **631.4 MB/s** | 364.7 MB/s | +73.1% | **744.8 MB/s** | 628.6 MB/s | +18.5% | 4.59 / 6.58 ms |
| `ss-chacha20` | **493.0 MB/s** | 349.6 MB/s | +41.0% | **628.5 MB/s** | 550.8 MB/s | +14.1% | 6.21 / 7.81 ms |
| `ss-2022` | **582.7 MB/s** | 541.7 MB/s | +7.6% | **720.5 MB/s** | 778.3 MB/s | -7.4% | 5.32 / 4.89 ms |
| `ss-2022-multi` | **585.7 MB/s** | 542.4 MB/s | +8.0% | **709.0 MB/s** | 785.1 MB/s | -9.7% | 5.57 / 5.06 ms |
| `vless-plain` | **639.6 MB/s** | 749.1 MB/s | -14.6% | **897.4 MB/s** | 870.6 MB/s | +3.1% | 5.99 / 4.70 ms |
| `vless-tls-vision` | **439.6 MB/s** | 422.9 MB/s | +4.0% | **702.3 MB/s** | 604.5 MB/s | +16.2% | 7.18 / 14.26 ms |
| `vless-reality-vision` | **435.1 MB/s** | - | - | **737.0 MB/s** | - | - | 7.21 / - ms |
| `trojan-tls` | **511.9 MB/s** | 427.3 MB/s | +19.8% | **761.7 MB/s** | 598.9 MB/s | +27.2% | 7.98 / 9.66 ms |
| `hysteria2` | **289.1 MB/s** | 283.3 MB/s | +2.0% | **259.7 MB/s** | 293.2 MB/s | -11.4% | 4.97 / 6.12 ms |
