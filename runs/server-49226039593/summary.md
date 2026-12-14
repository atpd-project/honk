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
| `ss-aes256` | **535.8 MB/s (529–546)** | 361.9 MB/s (344–369) | +48.1% | **732.5 MB/s (689–828)** | 605.7 MB/s (571–608) | +20.9% | 4.77 / 6.22 ms |
| `ss-chacha20` | **497.3 MB/s (486–503)** | 340.7 MB/s (338–350) | +46.0% | **617.4 MB/s (589–643)** | 560.2 MB/s (532–567) | +10.2% | 4.41 / 7.02 ms |
| `ss-2022` | **540.5 MB/s (540–558)** | 534.6 MB/s (506–544) | +1.1% | **784.8 MB/s (676–814)** | 698.9 MB/s (676–717) | +12.3% | 4.37 / 5.31 ms |
| `ss-2022-multi` | **558.9 MB/s (556–654)** | 541.6 MB/s (518–579) | +3.2% | **842.2 MB/s (755–899)** | 737.9 MB/s (708–747) | +14.1% | 4.80 / 5.03 ms |
| `vless-plain` | **739.8 MB/s (710–753)** | 708.9 MB/s (708–715) | +4.4% | **852.0 MB/s (800–887)** | 843.6 MB/s (789–919) | +1.0% | 5.52 / 5.05 ms |
| `vless-tls-vision` | **501.7 MB/s (463–530)** | 398.3 MB/s (263–411) | +26.0% | **748.4 MB/s (697–755)** | 586.3 MB/s (570–601) | +27.7% | 5.22 / 11.08 ms |
| `vless-reality-vision` | **509.0 MB/s (438–534)** | 390.6 MB/s (379–402) | +30.3% | **765.9 MB/s (705–796)** | 585.8 MB/s (529–601) | +30.8% | 6.37 / 34.74 ms |
| `trojan-tls` | **512.7 MB/s (465–544)** | 431.3 MB/s (411–441) | +18.9% | **709.3 MB/s (699–739)** | 607.6 MB/s (585–627) | +16.7% | 6.60 / 7.75 ms |
| `hysteria2` | **285.3 MB/s (280–298)** | 282.5 MB/s (277–289) | +1.0% | **323.9 MB/s (319–328)** | 290.1 MB/s (281–301) | +11.7% | 4.61 / 5.52 ms |
| `snell-v6` | **403.3 MB/s (390–428)** | 312.3 MB/s (307–333) | +29.1% | **679.5 MB/s (679–722)** | 546.9 MB/s (517–559) | +24.3% | 6.00 / 6.21 ms |
