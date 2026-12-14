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

1-Stream is the median of 5 downloads, with their min–max in parentheses.

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sb`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **451.6 MB/s (382–469)** | 267.3 MB/s (254–287) | +69.0% | **484.0 MB/s** | 475.2 MB/s | +1.8% | 5.55 / 8.20 ms |
| `ss-chacha20` | **402.7 MB/s (372–418)** | 271.4 MB/s (247–285) | +48.4% | **502.7 MB/s** | 430.8 MB/s | +16.7% | 6.33 / 6.48 ms |
| `ss-2022` | **477.4 MB/s (464–510)** | 419.9 MB/s (399–422) | +13.7% | **571.3 MB/s** | 572.5 MB/s | -0.2% | 6.73 / 8.95 ms |
| `ss-2022-multi` | **482.2 MB/s (470–505)** | 420.1 MB/s (394–449) | +14.8% | **522.3 MB/s** | 616.4 MB/s | -15.3% | 5.66 / 7.74 ms |
| `vless-plain` | **610.3 MB/s (581–644)** | 541.2 MB/s (492–578) | +12.8% | **645.8 MB/s** | 664.3 MB/s | -2.8% | 6.93 / 7.03 ms |
| `vless-tls-vision` | **348.3 MB/s (318–370)** | 318.7 MB/s (309–336) | +9.3% | **536.3 MB/s** | 469.1 MB/s | +14.3% | 8.57 / 10.81 ms |
| `vless-reality-vision` | **353.0 MB/s (349–365)** | 299.3 MB/s (286–311) | +17.9% | **500.7 MB/s** | 457.1 MB/s | +9.5% | 11.10 / 42.54 ms |
| `trojan-tls` | **379.0 MB/s (366–390)** | 308.5 MB/s (299–326) | +22.9% | **598.6 MB/s** | 485.6 MB/s | +23.3% | 9.83 / 11.78 ms |
| `hysteria2` | **195.5 MB/s (185–202)** | 203.2 MB/s (190–212) | -3.8% | **239.1 MB/s** | 222.2 MB/s | +7.6% | 6.19 / 8.57 ms |
| `snell-v6` | **326.6 MB/s (287–360)** | 242.2 MB/s (218–252) | +34.8% | **561.7 MB/s** | 422.8 MB/s | +32.8% | 8.47 / 8.49 ms |
