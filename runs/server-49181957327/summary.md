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
| `ss-aes256` | **551.6 MB/s** | 347.3 MB/s | +58.8% | **732.0 MB/s** | 595.2 MB/s | +23.0% | 5.63 / 5.32 ms |
| `ss-chacha20` | **518.3 MB/s** | 343.2 MB/s | +51.0% | **624.4 MB/s** | 546.7 MB/s | +14.2% | 4.52 / 5.46 ms |
| `ss-2022` | **558.7 MB/s** | 514.5 MB/s | +8.6% | **675.3 MB/s** | 650.9 MB/s | +3.8% | 6.19 / 6.14 ms |
| `ss-2022-multi` | **535.3 MB/s** | 516.4 MB/s | +3.7% | **642.4 MB/s** | 622.2 MB/s | +3.3% | 4.77 / 5.63 ms |
| `vless-plain` | **545.6 MB/s** | 688.8 MB/s | -20.8% | **724.0 MB/s** | 793.2 MB/s | -8.7% | 5.24 / 5.77 ms |
| `vless-tls-vision` | **467.3 MB/s** | 414.3 MB/s | +12.8% | **669.2 MB/s** | 596.7 MB/s | +12.1% | 6.85 / 14.82 ms |
| `vless-reality-vision` | **444.7 MB/s** | - | - | **643.7 MB/s** | - | - | 9.15 / - ms |
| `trojan-tls` | **504.1 MB/s** | 413.3 MB/s | +22.0% | **712.8 MB/s** | 597.7 MB/s | +19.3% | 6.08 / 9.15 ms |
| `hysteria2` | **291.3 MB/s** | 284.7 MB/s | +2.3% | **306.9 MB/s** | 298.9 MB/s | +2.7% | 5.73 / 6.03 ms |
| `snell-v6` | **396.7 MB/s** | 334.5 MB/s | +18.6% | **662.2 MB/s** | 560.2 MB/s | +18.2% | 6.02 / 5.46 ms |
