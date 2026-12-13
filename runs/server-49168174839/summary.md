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
| `ss-aes256` | **474.5 MB/s** | 285.1 MB/s | +66.4% | **606.4 MB/s** | 511.5 MB/s | +18.6% | 7.48 / 7.68 ms |
| `ss-chacha20` | **398.5 MB/s** | 267.7 MB/s | +48.9% | **560.3 MB/s** | 481.0 MB/s | +16.5% | 4.90 / 7.49 ms |
| `ss-2022` | **503.0 MB/s** | 463.6 MB/s | +8.5% | **603.3 MB/s** | 624.6 MB/s | -3.4% | 6.55 / 7.21 ms |
| `ss-2022-multi` | **499.2 MB/s** | 425.4 MB/s | +17.4% | **625.6 MB/s** | 604.7 MB/s | +3.5% | 6.36 / 7.16 ms |
| `vless-plain` | **42.4 MB/s** | 613.2 MB/s | -93.1% | **163.6 MB/s** | 681.7 MB/s | -76.0% | 215.70 / 7.29 ms |
| `vless-tls-vision` | **334.8 MB/s** | 304.0 MB/s | +10.1% | **591.8 MB/s** | 509.9 MB/s | +16.1% | 9.87 / 13.56 ms |
| `vless-reality-vision` | **354.2 MB/s** | - | - | **542.3 MB/s** | - | - | 6.79 / - ms |
| `trojan-tls` | **410.9 MB/s** | 336.5 MB/s | +22.1% | **588.6 MB/s** | 531.7 MB/s | +10.7% | 10.49 / 15.35 ms |
| `hysteria2` | **201.8 MB/s** | 202.6 MB/s | -0.4% | **223.7 MB/s** | 213.3 MB/s | +4.9% | 6.46 / 7.76 ms |
