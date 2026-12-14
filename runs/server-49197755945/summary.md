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
| `ss-aes256` | **652.8 MB/s** | 566.2 MB/s | +15.3% | **864.7 MB/s** | 796.4 MB/s | +8.6% | 3.99 / 4.45 ms |
| `ss-chacha20` | **549.7 MB/s** | 466.1 MB/s | +17.9% | **692.0 MB/s** | 664.7 MB/s | +4.1% | 4.06 / 3.89 ms |
| `ss-2022` | **660.9 MB/s** | 695.1 MB/s | -4.9% | **880.5 MB/s** | 804.0 MB/s | +9.5% | 3.66 / 5.49 ms |
| `ss-2022-multi` | **685.2 MB/s** | 690.7 MB/s | -0.8% | **894.3 MB/s** | 886.6 MB/s | +0.9% | 4.10 / 3.99 ms |
| `vless-plain` | **692.6 MB/s** | 811.9 MB/s | -14.7% | **1002.1 MB/s** | 937.8 MB/s | +6.9% | 3.30 / 4.88 ms |
| `vless-tls-vision` | **664.9 MB/s** | 592.9 MB/s | +12.1% | **845.3 MB/s** | 741.4 MB/s | +14.0% | 3.92 / 9.12 ms |
| `vless-reality-vision` | **654.0 MB/s** | - | - | **852.8 MB/s** | - | - | 5.37 / - ms |
| `trojan-tls` | **683.0 MB/s** | 642.1 MB/s | +6.4% | **884.0 MB/s** | 824.6 MB/s | +7.2% | 5.48 / 9.72 ms |
| `hysteria2` | **380.7 MB/s** | 347.4 MB/s | +9.6% | **434.8 MB/s** | 363.8 MB/s | +19.5% | 4.12 / 4.24 ms |
| `snell-v6` | **632.6 MB/s** | 521.7 MB/s | +21.3% | **830.3 MB/s** | 750.4 MB/s | +10.6% | 4.86 / 4.75 ms |
