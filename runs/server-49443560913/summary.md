## Unified `honk` Functional E2E & Stress Benchmark

- **Runner**: `Intel(R) Xeon(R) 6973P-C` (4 vCPU, 15.6 GiB RAM, Linux/x86_64) | **Tier**: `fast`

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
| `ss-aes256` | **2309.2 MB/s (2018–2394)** | 979.1 MB/s (925–1020) | +135.8% | **2632.5 MB/s (2398–2889)** | 1721.2 MB/s (1647–1789) | +52.9% | 3.18 / 4.40 ms |
| `ss-chacha20` | **1305.5 MB/s (1050–1313)** | 716.0 MB/s (684–745) | +82.3% | **1518.7 MB/s (1400–1566)** | 1276.8 MB/s (1165–1294) | +19.0% | 3.22 / 3.43 ms |
| `ss-2022` | **2310.1 MB/s (2076–2496)** | 1406.2 MB/s (1187–1500) | +64.3% | **2837.4 MB/s (2490–2984)** | 1954.3 MB/s (1802–2128) | +45.2% | 3.35 / 4.17 ms |
| `ss-2022-multi` | **2083.2 MB/s (1989–2388)** | 1526.2 MB/s (1411–1741) | +36.5% | **2740.3 MB/s (2646–2844)** | 2105.9 MB/s (2071–2397) | +30.1% | 2.97 / 3.30 ms |
| `vless-plain` | **4042.6 MB/s (3690–4514)** | 2433.1 MB/s (2407–2863) | +66.2% | **5420.3 MB/s (4813–5635)** | 3562.4 MB/s (3272–3972) | +52.2% | 2.80 / 4.15 ms |
| `vless-tls-vision` | **1995.3 MB/s (1697–2179)** | 1007.6 MB/s (946–1046) | +98.0% | **2506.3 MB/s (2344–2636)** | 1531.0 MB/s (1395–1681) | +63.7% | 6.62 / 13.09 ms |
| `vless-reality-vision` | **1710.6 MB/s (1651–1933)** | 989.6 MB/s (883–1027) | +72.9% | **2451.9 MB/s (2335–2532)** | 1559.5 MB/s (1486–1601) | +57.2% | 5.48 / 25.97 ms |
| `trojan-tls` | **1697.1 MB/s (1414–2004)** | 1085.9 MB/s (1003–1132) | +56.3% | **2398.8 MB/s (2325–2584)** | 1696.0 MB/s (1624–1781) | +41.4% | 5.36 / 5.60 ms |
| `hysteria2` | **654.0 MB/s (628–680)** | 536.8 MB/s (518–556) | +21.8% | **681.7 MB/s (681–696)** | 466.0 MB/s (449–494) | +46.3% | 3.17 / 3.23 ms |
| `snell-v6` | **1048.5 MB/s (1010–1081)** | 776.2 MB/s (731–853) | +35.1% | **1963.5 MB/s (1925–2104)** | 1408.1 MB/s (1393–1550) | +39.4% | 4.26 / 4.56 ms |

### 3. Server Swap (`honk` client → `honk` server vs → `shoes` server)

| Protocol | `honk` server 1-Stream | `shoes` server 1-Stream | 1-Stream Δ | `honk` server 4-Stream | `shoes` server 4-Stream | 4-Stream Δ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 2309.2 MB/s (2018–2394) | 1195.5 MB/s (1128–1371) | +93.2% | 2632.5 MB/s (2398–2889) | 2287.2 MB/s (2255–2464) | +15.1% |
| `ss-chacha20` | 1305.5 MB/s (1050–1313) | 800.3 MB/s (767–852) | +63.1% | 1518.7 MB/s (1400–1566) | 1534.5 MB/s (1451–1554) | -1.0% |
| `ss-2022` | 2310.1 MB/s (2076–2496) | 1456.0 MB/s (1403–1831) | +58.7% | 2837.4 MB/s (2490–2984) | 2766.7 MB/s (2356–2840) | +2.6% |
| `ss-2022-multi` | 2083.2 MB/s (1989–2388) | - | - | 2740.3 MB/s (2646–2844) | - | - |
| `vless-plain` | 4042.6 MB/s (3690–4514) | 3541.6 MB/s (2695–3762) | +14.1% | 5420.3 MB/s (4813–5635) | 4758.0 MB/s (4580–5174) | +13.9% |
| `vless-tls-vision` | 1995.3 MB/s (1697–2179) | 1596.3 MB/s (1341–1752) | +25.0% | 2506.3 MB/s (2344–2636) | 2410.6 MB/s (2224–2535) | +4.0% |
| `vless-reality-vision` | 1710.6 MB/s (1651–1933) | - | - | 2451.9 MB/s (2335–2532) | - | - |
| `trojan-tls` | 1697.1 MB/s (1414–2004) | 1607.4 MB/s (1440–1695) | +5.6% | 2398.8 MB/s (2325–2584) | 2546.1 MB/s (2409–2573) | -5.8% |
| `hysteria2` | 654.0 MB/s (628–680) | 527.9 MB/s (501–543) | +23.9% | 681.7 MB/s (681–696) | 618.2 MB/s (608–620) | +10.3% |
| `snell-v6` | 1048.5 MB/s (1010–1081) | 997.6 MB/s (961–1066) | +5.1% | 1963.5 MB/s (1925–2104) | 1696.6 MB/s (1689–1754) | +15.7% |
