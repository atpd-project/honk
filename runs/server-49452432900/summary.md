## Unified `honk` Functional E2E & Stress Benchmark

- **Runner**: `Intel(R) Xeon(R) 6975P-C` (4 vCPU, 15.3 GiB RAM, Linux/x86_64) | **Tier**: `fast`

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
| `ss-aes256` | **2510.1 MB/s (2292–2633)** | 1293.3 MB/s (1113–1335) | +94.1% | **3066.4 MB/s (2871–3219)** | 1836.9 MB/s (1725–1927) | +66.9% | 2.47 / 3.68 ms |
| `ss-chacha20` | **1262.4 MB/s (1178–1330)** | 799.9 MB/s (771–911) | +57.8% | **1465.2 MB/s (1323–1732)** | 1253.0 MB/s (1223–1305) | +16.9% | 2.02 / 2.72 ms |
| `ss-2022` | **1972.0 MB/s (1585–2065)** | 1733.5 MB/s (1554–1868) | +13.8% | **2708.0 MB/s (2290–3003)** | 2403.2 MB/s (2271–2469) | +12.7% | 2.28 / 3.61 ms |
| `ss-2022-multi` | **1612.7 MB/s (1475–1801)** | 1549.4 MB/s (1472–1962) | +4.1% | **2613.6 MB/s (2514–2862)** | 2339.6 MB/s (2178–2665) | +11.7% | 3.04 / 2.83 ms |
| `vless-plain` | **4589.7 MB/s (4377–4955)** | 3401.0 MB/s (2795–3535) | +35.0% | **6148.5 MB/s (5545–6518)** | 4052.9 MB/s (3920–4341) | +51.7% | 2.62 / 3.71 ms |
| `vless-tls-vision` | **2355.7 MB/s (1863–2459)** | 1149.7 MB/s (1087–1274) | +104.9% | **2805.4 MB/s (2661–2947)** | 1720.3 MB/s (1664–1806) | +63.1% | 7.90 / 9.07 ms |
| `vless-reality-vision` | **1912.5 MB/s (1816–2092)** | 1357.8 MB/s (1117–1385) | +40.9% | **2827.1 MB/s (2639–2929)** | 1639.0 MB/s (1574–1717) | +72.5% | 7.49 / 21.29 ms |
| `trojan-tls` | **2237.3 MB/s (1994–2686)** | 1492.3 MB/s (1292–1505) | +49.9% | **2848.1 MB/s (2750–3045)** | 1898.7 MB/s (1878–1975) | +50.0% | 5.51 / 6.25 ms |
| `hysteria2` | **812.4 MB/s (795–856)** | 530.5 MB/s (505–561) | +53.1% | **787.9 MB/s (755–799)** | 492.2 MB/s (466–513) | +60.1% | 2.96 / 3.69 ms |
| `snell-v6` | **1456.5 MB/s (1200–1554)** | 1002.0 MB/s (878–1098) | +45.4% | **2214.6 MB/s (2081–2306)** | 1512.3 MB/s (1505–1637) | +46.4% | 3.38 / 3.13 ms |

### 3. Server Swap (`honk` client → `honk` server vs → `shoes` server)

| Protocol | `honk` server 1-Stream | `shoes` server 1-Stream | 1-Stream Δ | `honk` server 4-Stream | `shoes` server 4-Stream | 4-Stream Δ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 2510.1 MB/s (2292–2633) | 1332.2 MB/s (1283–1538) | +88.4% | 3066.4 MB/s (2871–3219) | 2561.4 MB/s (2512–2819) | +19.7% |
| `ss-chacha20` | 1262.4 MB/s (1178–1330) | 838.2 MB/s (829–930) | +50.6% | 1465.2 MB/s (1323–1732) | 1487.9 MB/s (1479–1519) | -1.5% |
| `ss-2022` | 1972.0 MB/s (1585–2065) | 1719.6 MB/s (1679–1780) | +14.7% | 2708.0 MB/s (2290–3003) | 2733.7 MB/s (2635–2837) | -0.9% |
| `ss-2022-multi` | 1612.7 MB/s (1475–1801) | - | - | 2613.6 MB/s (2514–2862) | - | - |
| `vless-plain` | 4589.7 MB/s (4377–4955) | 3767.0 MB/s (3309–3885) | +21.8% | 6148.5 MB/s (5545–6518) | 5773.5 MB/s (5431–6261) | +6.5% |
| `vless-tls-vision` | 2355.7 MB/s (1863–2459) | 1818.6 MB/s (1571–1977) | +29.5% | 2805.4 MB/s (2661–2947) | 2550.6 MB/s (2498–2731) | +10.0% |
| `vless-reality-vision` | 1912.5 MB/s (1816–2092) | - | - | 2827.1 MB/s (2639–2929) | - | - |
| `trojan-tls` | 2237.3 MB/s (1994–2686) | 1761.2 MB/s (1707–1851) | +27.0% | 2848.1 MB/s (2750–3045) | 2835.8 MB/s (2624–2908) | +0.4% |
| `hysteria2` | 812.4 MB/s (795–856) | 646.5 MB/s (627–657) | +25.7% | 787.9 MB/s (755–799) | 669.9 MB/s (660–679) | +17.6% |
| `snell-v6` | 1456.5 MB/s (1200–1554) | 1165.9 MB/s (1108–1239) | +24.9% | 2214.6 MB/s (2081–2306) | 1939.4 MB/s (1753–1965) | +14.2% |
