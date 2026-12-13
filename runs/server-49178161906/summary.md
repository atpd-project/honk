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
| `ss-aes256` | **654.1 MB/s** | 460.6 MB/s | +42.0% | **807.1 MB/s** | 727.6 MB/s | +10.9% | 4.00 / 4.06 ms |
| `ss-chacha20` | **612.9 MB/s** | 438.5 MB/s | +39.8% | **750.1 MB/s** | 667.1 MB/s | +12.4% | 3.59 / 5.45 ms |
| `ss-2022` | **675.2 MB/s** | 646.3 MB/s | +4.5% | **928.2 MB/s** | 870.8 MB/s | +6.6% | 3.71 / 4.59 ms |
| `ss-2022-multi` | **617.7 MB/s** | 371.6 MB/s | +66.2% | **823.1 MB/s** | 616.4 MB/s | +33.5% | 4.09 / 8.20 ms |
| `vless-plain` | **676.3 MB/s** | 901.1 MB/s | -24.9% | **931.0 MB/s** | 1036.5 MB/s | -10.2% | 3.50 / 4.53 ms |
| `vless-tls-vision` | **542.0 MB/s** | 560.1 MB/s | -3.2% | **790.1 MB/s** | 685.1 MB/s | +15.3% | 6.98 / 9.78 ms |
| `vless-reality-vision` | **565.1 MB/s** | - | - | **813.3 MB/s** | - | - | 5.41 / - ms |
| `trojan-tls` | **663.0 MB/s** | 598.1 MB/s | +10.8% | **838.8 MB/s** | 728.1 MB/s | +15.2% | 6.66 / 9.46 ms |
| `hysteria2` | **387.2 MB/s** | 331.5 MB/s | +16.8% | **420.2 MB/s** | 343.5 MB/s | +22.3% | 3.89 / 5.90 ms |
| `snell-v6` | **511.8 MB/s** | 418.7 MB/s | +22.2% | **808.1 MB/s** | 690.1 MB/s | +17.1% | 7.13 / 5.64 ms |
