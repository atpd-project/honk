## Unified `honk` Functional E2E & Stress Benchmark

- **Runner**: `AMD EPYC 7763 64-Core Processor` (4 vCPU, 15.6 GiB RAM, Linux/x86_64)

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

| Protocol | 1-Stream (32 MiB) | 4-Stream (64 MiB) | 32-way p50 | 32-way p95 | 32-way Max | Errors |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **1437.3 MB/s** (11498 Mbps) | **1893.4 MB/s** (15147 Mbps) | 4.38 ms | 1474.90 ms | 1481.01 ms | 0/96 |
| `ss-chacha20` | **738.1 MB/s** (5905 Mbps) | **1011.2 MB/s** (8089 Mbps) | 4.87 ms | 1473.81 ms | 2040.62 ms | 0/96 |
| `ss-2022` | **1344.2 MB/s** (10754 Mbps) | **1885.0 MB/s** (15080 Mbps) | 4.97 ms | 1450.19 ms | 1859.73 ms | 0/96 |
| `ss-2022-multi` | **1323.6 MB/s** (10589 Mbps) | **1822.4 MB/s** (14579 Mbps) | 4.85 ms | 1494.59 ms | 1942.65 ms | 0/96 |
| `vless-plain` | **2322.8 MB/s** (18582 Mbps) | **3053.9 MB/s** (24431 Mbps) | 4.12 ms | 1509.25 ms | 2069.93 ms | 0/96 |
| `vless-tls-vision` | **1211.3 MB/s** (9690 Mbps) | **1813.5 MB/s** (14508 Mbps) | 8.14 ms | 1441.04 ms | 1848.34 ms | 0/96 |
| `vless-reality-vision` | **762.0 MB/s** (6096 Mbps) | **1544.5 MB/s** (12356 Mbps) | 12.11 ms | 1495.11 ms | 1511.22 ms | 0/96 |
| `trojan-tls` | **1074.7 MB/s** (8598 Mbps) | **1613.9 MB/s** (12912 Mbps) | 8.53 ms | 1436.35 ms | 1842.99 ms | 0/96 |
| `hysteria2` | **332.1 MB/s** (2657 Mbps) | **356.8 MB/s** (2855 Mbps) | 4.82 ms | 1462.80 ms | 1870.33 ms | 0/96 |
| `snell-v6` | **475.5 MB/s** (3804 Mbps) | **1031.3 MB/s** (8250 Mbps) | 5.31 ms | 1234.82 ms | 1445.80 ms | 0/96 |

### 3. Server Swap (`honk` client → `honk` server vs → `shoes` server)

| Protocol | `honk` server 1-Stream | `shoes` server 1-Stream | 1-Stream Δ | `honk` server 4-Stream | `shoes` server 4-Stream | 4-Stream Δ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 1437.3 MB/s (1251–1572) | 531.8 MB/s (506–779) | +170.3% | 1893.4 MB/s (1756–1942) | 1149.2 MB/s (1127–1206) | +64.7% |
| `ss-chacha20` | 738.1 MB/s (716–755) | 686.1 MB/s (485–694) | +7.6% | 1011.2 MB/s (918–1036) | 996.3 MB/s (982–1096) | +1.5% |
| `ss-2022` | 1344.2 MB/s (1106–1472) | 979.2 MB/s (948–1021) | +37.3% | 1885.0 MB/s (1713–1890) | 1465.7 MB/s (1345–1501) | +28.6% |
| `ss-2022-multi` | 1323.6 MB/s (1153–1438) | - | - | 1822.4 MB/s (1794–1934) | - | - |
| `vless-plain` | 2322.8 MB/s (2183–2524) | 1976.8 MB/s (1811–2126) | +17.5% | 3053.9 MB/s (2885–3096) | 3026.5 MB/s (2890–3098) | +0.9% |
| `vless-tls-vision` | 1211.3 MB/s (867–1253) | 863.6 MB/s (790–945) | +40.3% | 1813.5 MB/s (1690–1830) | 1375.2 MB/s (1364–1477) | +31.9% |
| `vless-reality-vision` | 762.0 MB/s (695–788) | - | - | 1544.5 MB/s (1497–1575) | - | - |
| `trojan-tls` | 1074.7 MB/s (1060–1154) | 747.7 MB/s (725–758) | +43.7% | 1613.9 MB/s (1485–1665) | 1441.8 MB/s (1431–1448) | +11.9% |
| `hysteria2` | 332.1 MB/s (313–347) | 254.4 MB/s (245–263) | +30.6% | 356.8 MB/s (343–363) | 310.9 MB/s (302–313) | +14.8% |
| `snell-v6` | 475.5 MB/s (445–565) | 507.8 MB/s (425–627) | -6.4% | 1031.3 MB/s (1017–1077) | 901.6 MB/s (848–925) | +14.4% |
