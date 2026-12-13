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
| `ss-aes256` | **470.4 MB/s** | 271.3 MB/s | +73.4% | **544.9 MB/s** | 467.7 MB/s | +16.5% | 6.06 / 7.48 ms |
| `ss-chacha20` | **407.2 MB/s** | 252.2 MB/s | +61.5% | **539.1 MB/s** | 469.9 MB/s | +14.7% | 6.46 / 7.36 ms |
| `ss-2022` | **492.2 MB/s** | 445.9 MB/s | +10.4% | **523.4 MB/s** | 642.7 MB/s | -18.6% | 6.80 / 9.20 ms |
| `ss-2022-multi` | **536.5 MB/s** | 436.1 MB/s | +23.0% | **599.2 MB/s** | 601.4 MB/s | -0.4% | 5.30 / 6.60 ms |
| `vless-plain` | **682.1 MB/s** | 578.8 MB/s | +17.8% | **720.4 MB/s** | 766.9 MB/s | -6.1% | 6.37 / 6.87 ms |
| `vless-tls-vision` | **333.7 MB/s** | 334.5 MB/s | -0.3% | **563.4 MB/s** | 485.9 MB/s | +15.9% | 6.77 / 13.94 ms |
| `vless-reality-vision` | **294.2 MB/s** | - | - | **553.8 MB/s** | - | - | 8.45 / - ms |
| `trojan-tls` | **409.4 MB/s** | 342.4 MB/s | +19.6% | **616.8 MB/s** | 509.9 MB/s | +20.9% | 8.58 / 12.03 ms |
| `hysteria2` | **177.8 MB/s** | 196.3 MB/s | -9.4% | **334.1 MB/s** | 204.8 MB/s | +63.2% | 13.04 / 5.88 ms |
