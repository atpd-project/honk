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

| Protocol | 1-Stream (32 MiB) | 4-Stream (64 MiB) | 32-way p50 | 32-way p95 | 32-way Max | Errors |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **637.8 MB/s** (5102 Mbps) | **811.3 MB/s** (6491 Mbps) | 3.54 ms | 1470.20 ms | 1873.55 ms | 0/96 |
| `ss-chacha20` | **578.4 MB/s** (4627 Mbps) | **646.4 MB/s** (5171 Mbps) | 3.53 ms | 1476.02 ms | 1884.95 ms | 0/96 |
| `ss-2022` | **662.3 MB/s** (5299 Mbps) | **832.2 MB/s** (6658 Mbps) | 3.25 ms | 1844.24 ms | 1846.04 ms | 0/96 |
| `ss-2022-multi` | **642.7 MB/s** (5141 Mbps) | **769.3 MB/s** (6154 Mbps) | 3.68 ms | 1431.49 ms | 1840.19 ms | 0/96 |
| `vless-plain` | **689.4 MB/s** (5515 Mbps) | **978.1 MB/s** (7825 Mbps) | 3.71 ms | 1475.04 ms | 1932.56 ms | 0/96 |
| `vless-tls-vision` | **664.9 MB/s** (5319 Mbps) | **805.0 MB/s** (6440 Mbps) | 5.28 ms | 1453.83 ms | 1905.50 ms | 0/96 |
| `vless-reality-vision` | **634.1 MB/s** (5073 Mbps) | **769.0 MB/s** (6152 Mbps) | 5.20 ms | 1070.87 ms | 1276.66 ms | 0/96 |
| `trojan-tls` | **684.9 MB/s** (5479 Mbps) | **828.8 MB/s** (6631 Mbps) | 6.22 ms | 1479.18 ms | 1881.47 ms | 0/96 |
| `hysteria2` | **394.3 MB/s** (3155 Mbps) | **447.2 MB/s** (3577 Mbps) | 5.22 ms | 1469.41 ms | 1876.98 ms | 0/96 |
| `snell-v6` | **644.5 MB/s** (5156 Mbps) | **822.4 MB/s** (6579 Mbps) | 5.44 ms | 1230.73 ms | 1436.66 ms | 0/96 |
