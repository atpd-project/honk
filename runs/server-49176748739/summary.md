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

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sb`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **551.8 MB/s** | 349.3 MB/s | +58.0% | **650.3 MB/s** | 585.2 MB/s | +11.1% | 4.64 / 5.78 ms |
| `ss-chacha20` | **467.2 MB/s** | 336.2 MB/s | +39.0% | **611.4 MB/s** | 516.2 MB/s | +18.4% | 4.45 / 5.94 ms |
| `ss-2022` | **563.0 MB/s** | 561.3 MB/s | +0.3% | **671.8 MB/s** | 721.9 MB/s | -6.9% | 4.44 / 5.89 ms |
| `ss-2022-multi` | **585.2 MB/s** | 577.6 MB/s | +1.3% | **680.7 MB/s** | 732.2 MB/s | -7.0% | 4.18 / 6.23 ms |
| `vless-plain` | **563.4 MB/s** | 720.1 MB/s | -21.8% | **785.4 MB/s** | 843.2 MB/s | -6.9% | 4.63 / 5.32 ms |
| `vless-tls-vision` | **457.1 MB/s** | 414.9 MB/s | +10.2% | **658.1 MB/s** | 563.1 MB/s | +16.9% | 5.86 / 11.65 ms |
| `vless-reality-vision` | **432.5 MB/s** | - | - | **636.7 MB/s** | - | - | 7.20 / - ms |
| `trojan-tls` | **508.7 MB/s** | 434.4 MB/s | +17.1% | **703.3 MB/s** | 598.7 MB/s | +17.5% | 6.71 / 11.71 ms |
| `hysteria2` | **263.7 MB/s** | 285.8 MB/s | -7.7% | **245.1 MB/s** | 298.0 MB/s | -17.8% | 5.53 / 6.16 ms |
| `snell-v6` | **422.1 MB/s** | 322.4 MB/s | +30.9% | **643.8 MB/s** | 561.3 MB/s | +14.7% | 5.93 / 6.68 ms |
