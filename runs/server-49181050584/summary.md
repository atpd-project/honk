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
| `ss-aes256` | **525.0 MB/s** | 407.6 MB/s | +28.8% | **639.1 MB/s** | 612.0 MB/s | +4.4% | 5.93 / 6.49 ms |
| `ss-chacha20` | **392.5 MB/s** | 339.2 MB/s | +15.7% | **528.4 MB/s** | 507.9 MB/s | +4.1% | 5.86 / 6.36 ms |
| `ss-2022` | **512.1 MB/s** | 521.3 MB/s | -1.8% | **658.7 MB/s** | 671.9 MB/s | -2.0% | 6.23 / 6.32 ms |
| `ss-2022-multi` | **532.7 MB/s** | 490.5 MB/s | +8.6% | **709.7 MB/s** | 691.8 MB/s | +2.6% | 5.25 / 6.34 ms |
| `vless-plain` | **533.5 MB/s** | 604.9 MB/s | -11.8% | **735.0 MB/s** | 763.1 MB/s | -3.7% | 6.11 / 7.41 ms |
| `vless-tls-vision` | **506.7 MB/s** | 414.0 MB/s | +22.4% | **637.2 MB/s** | 575.2 MB/s | +10.8% | 6.38 / 11.03 ms |
| `vless-reality-vision` | **491.2 MB/s** | - | - | **650.9 MB/s** | - | - | 8.77 / - ms |
| `trojan-tls` | **491.3 MB/s** | 409.0 MB/s | +20.1% | **687.2 MB/s** | 629.9 MB/s | +9.1% | 7.46 / 12.37 ms |
| `hysteria2` | **272.1 MB/s** | 257.8 MB/s | +5.5% | **336.5 MB/s** | 278.1 MB/s | +21.0% | 4.70 / 7.21 ms |
| `snell-v6` | **393.0 MB/s** | 339.3 MB/s | +15.8% | **655.7 MB/s** | 583.9 MB/s | +12.3% | 6.34 / 7.34 ms |
