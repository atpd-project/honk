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
| `ss-aes256` | **562.1 MB/s** | 341.4 MB/s | +64.6% | **662.8 MB/s** | 618.3 MB/s | +7.2% | 4.32 / 4.41 ms |
| `ss-chacha20` | **510.2 MB/s** | 335.1 MB/s | +52.3% | **623.6 MB/s** | 580.4 MB/s | +7.4% | 4.90 / 6.09 ms |
| `ss-2022` | **582.7 MB/s** | 557.0 MB/s | +4.6% | **671.8 MB/s** | 666.7 MB/s | +0.8% | 5.16 / 5.85 ms |
| `ss-2022-multi` | **622.5 MB/s** | 553.5 MB/s | +12.5% | **814.1 MB/s** | 750.6 MB/s | +8.5% | 5.57 / 6.55 ms |
| `vless-plain` | **788.5 MB/s** | 754.3 MB/s | +4.5% | **778.6 MB/s** | 884.2 MB/s | -11.9% | 4.24 / 5.82 ms |
| `vless-tls-vision` | **491.6 MB/s** | 409.0 MB/s | +20.2% | **669.9 MB/s** | 614.3 MB/s | +9.1% | 7.21 / 14.16 ms |
| `vless-reality-vision` | **498.0 MB/s** | - | - | **665.6 MB/s** | - | - | 6.89 / - ms |
| `trojan-tls` | **463.3 MB/s** | 428.0 MB/s | +8.2% | **695.2 MB/s** | 641.8 MB/s | +8.3% | 10.80 / 15.31 ms |
| `hysteria2` | **290.3 MB/s** | 287.6 MB/s | +0.9% | **319.2 MB/s** | 287.7 MB/s | +10.9% | 4.61 / 5.78 ms |
| `snell-v6` | **438.1 MB/s** | 349.3 MB/s | +25.4% | **677.7 MB/s** | 546.2 MB/s | +24.1% | 6.85 / 5.71 ms |
