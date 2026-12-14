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
| `ss-aes256` | **683.9 MB/s** | 474.8 MB/s | +44.0% | **882.7 MB/s** | 810.8 MB/s | +8.9% | 3.46 / 3.89 ms |
| `ss-chacha20` | **604.9 MB/s** | 459.3 MB/s | +31.7% | **762.2 MB/s** | 688.4 MB/s | +10.7% | 3.91 / 4.73 ms |
| `ss-2022` | **711.8 MB/s** | 720.9 MB/s | -1.3% | **912.7 MB/s** | 890.9 MB/s | +2.5% | 3.48 / 4.16 ms |
| `ss-2022-multi` | **685.1 MB/s** | 710.6 MB/s | -3.6% | **849.7 MB/s** | 887.0 MB/s | -4.2% | 4.19 / 5.16 ms |
| `vless-plain` | **692.7 MB/s** | 925.3 MB/s | -25.1% | **1033.3 MB/s** | 1101.7 MB/s | -6.2% | 3.89 / 3.89 ms |
| `vless-tls-vision` | **671.9 MB/s** | 559.1 MB/s | +20.2% | **815.0 MB/s** | 789.0 MB/s | +3.3% | 6.19 / 4.74 ms |
| `vless-reality-vision` | **670.8 MB/s** | - | - | **848.3 MB/s** | - | - | 8.55 / - ms |
| `trojan-tls` | **647.2 MB/s** | 550.3 MB/s | +17.6% | **934.8 MB/s** | 817.9 MB/s | +14.3% | 6.36 / 6.52 ms |
| `hysteria2` | **420.3 MB/s** | 400.5 MB/s | +4.9% | **469.1 MB/s** | 435.5 MB/s | +7.7% | 3.63 / 4.12 ms |
| `snell-v6` | **560.5 MB/s** | 387.5 MB/s | +44.6% | **929.2 MB/s** | 708.0 MB/s | +31.2% | 4.38 / 4.84 ms |
