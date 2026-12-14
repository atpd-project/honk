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

1-Stream and 4-Stream are each the median of 5 runs, with their min–max in parentheses.

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sb`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **454.7 MB/s (436–480)** | 290.7 MB/s (270–296) | +56.4% | **640.7 MB/s (572–707)** | 479.3 MB/s (471–517) | +33.7% | 7.08 / 6.78 ms |
| `ss-chacha20` | **437.2 MB/s (387–445)** | 276.2 MB/s (266–280) | +58.3% | **562.9 MB/s (509–579)** | 455.1 MB/s (428–471) | +23.7% | 5.78 / 7.28 ms |
| `ss-2022` | **479.5 MB/s (456–504)** | 430.4 MB/s (413–439) | +11.4% | **638.3 MB/s (577–667)** | 590.4 MB/s (566–625) | +8.1% | 6.00 / 5.99 ms |
| `ss-2022-multi` | **511.9 MB/s (504–540)** | 443.6 MB/s (421–474) | +15.4% | **655.2 MB/s (631–715)** | 641.6 MB/s (619–650) | +2.1% | 5.38 / 8.99 ms |
| `vless-plain` | **637.4 MB/s (621–653)** | 589.7 MB/s (578–622) | +8.1% | **729.4 MB/s (615–768)** | 716.3 MB/s (657–721) | +1.8% | 7.03 / 6.20 ms |
| `vless-tls-vision` | **367.5 MB/s (352–402)** | 334.3 MB/s (320–337) | +10.0% | **600.8 MB/s (556–608)** | 482.7 MB/s (469–514) | +24.5% | 8.12 / 16.18 ms |
| `vless-reality-vision` | **370.9 MB/s (321–388)** | 306.9 MB/s (293–333) | +20.8% | **591.2 MB/s (557–607)** | 461.7 MB/s (446–491) | +28.0% | 7.44 / 42.30 ms |
| `trojan-tls` | **422.2 MB/s (378–461)** | 322.2 MB/s (321–359) | +31.0% | **651.3 MB/s (580–670)** | 485.1 MB/s (469–524) | +34.3% | 9.31 / 8.98 ms |
| `hysteria2` | **200.7 MB/s (189–208)** | 170.1 MB/s (165–205) | +18.0% | **237.9 MB/s (235–240)** | 214.5 MB/s (189–217) | +10.9% | 6.85 / 8.00 ms |
| `snell-v6` | **330.1 MB/s (326–355)** | 270.2 MB/s (249–277) | +22.2% | **561.9 MB/s (540–586)** | 441.4 MB/s (430–455) | +27.3% | 8.32 / 9.44 ms |
