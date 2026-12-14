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
| `ss-aes256` | **2486.6 MB/s (2369–2652)** | 1274.8 MB/s (1204–1346) | +95.1% | **3234.5 MB/s (2947–3313)** | 1765.8 MB/s (1743–1840) | +83.2% | 2.53 / 3.37 ms |
| `ss-chacha20` | **1317.9 MB/s (1066–1348)** | 883.9 MB/s (751–950) | +49.1% | **1588.0 MB/s (1441–1642)** | 1278.9 MB/s (1254–1344) | +24.2% | 2.89 / 3.47 ms |
| `ss-2022` | **1699.0 MB/s (1493–2762)** | 1616.4 MB/s (1567–1857) | +5.1% | **2785.0 MB/s (2524–2916)** | 2389.3 MB/s (2226–2452) | +16.6% | 2.85 / 3.92 ms |
| `ss-2022-multi` | **1994.5 MB/s (1619–2004)** | 1891.5 MB/s (1451–1960) | +5.4% | **2538.5 MB/s (2211–2885)** | 2324.0 MB/s (1896–2504) | +9.2% | 2.48 / 3.93 ms |
| `vless-plain` | **5226.5 MB/s (4364–5784)** | 3262.0 MB/s (2394–3558) | +60.2% | **6089.5 MB/s (5756–6384)** | 4202.2 MB/s (3781–4441) | +44.9% | 2.27 / 3.01 ms |
| `vless-tls-vision` | **1969.2 MB/s (1839–2477)** | 1176.1 MB/s (1086–1270) | +67.4% | **2819.7 MB/s (2696–2838)** | 1677.1 MB/s (1580–1759) | +68.1% | 5.70 / 11.73 ms |
| `vless-reality-vision` | **1905.6 MB/s (1817–1976)** | 1158.5 MB/s (1118–1305) | +64.5% | **2799.6 MB/s (2673–2884)** | 1612.7 MB/s (1581–1655) | +73.6% | 6.06 / 21.14 ms |
| `trojan-tls` | **2172.6 MB/s (2012–2387)** | 1348.2 MB/s (1238–1542) | +61.2% | **2960.0 MB/s (2816–3068)** | 1845.2 MB/s (1810–1917) | +60.4% | 5.92 / 7.24 ms |
| `hysteria2` | **809.0 MB/s (757–828)** | 531.4 MB/s (500–566) | +52.3% | **775.7 MB/s (765–801)** | 475.3 MB/s (461–491) | +63.2% | 2.91 / 2.85 ms |
| `snell-v6` | **1286.8 MB/s (1198–1395)** | 972.4 MB/s (908–1087) | +32.3% | **2186.7 MB/s (2178–2230)** | 1441.0 MB/s (1358–1443) | +51.7% | 2.65 / 4.85 ms |

### 3. Server Swap (`honk` client → `honk` server vs → `shoes` server)

| Protocol | `honk` server 1-Stream | `shoes` server 1-Stream | 1-Stream Δ | `honk` server 4-Stream | `shoes` server 4-Stream | 4-Stream Δ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 2486.6 MB/s (2369–2652) | 1365.4 MB/s (1283–1555) | +82.1% | 3234.5 MB/s (2947–3313) | 2563.9 MB/s (2512–2665) | +26.2% |
| `ss-chacha20` | 1317.9 MB/s (1066–1348) | 931.6 MB/s (921–1014) | +41.5% | 1588.0 MB/s (1441–1642) | 1506.1 MB/s (1391–1540) | +5.4% |
| `ss-2022` | 1699.0 MB/s (1493–2762) | 1888.9 MB/s (1761–1958) | -10.1% | 2785.0 MB/s (2524–2916) | 2748.3 MB/s (2661–2838) | +1.3% |
| `ss-2022-multi` | 1994.5 MB/s (1619–2004) | - | - | 2538.5 MB/s (2211–2885) | - | - |
| `vless-plain` | 5226.5 MB/s (4364–5784) | 3912.8 MB/s (3678–3971) | +33.6% | 6089.5 MB/s (5756–6384) | 5493.7 MB/s (5033–5938) | +10.8% |
| `vless-tls-vision` | 1969.2 MB/s (1839–2477) | 1778.6 MB/s (1622–1790) | +10.7% | 2819.7 MB/s (2696–2838) | 2557.1 MB/s (2501–2710) | +10.3% |
| `vless-reality-vision` | 1905.6 MB/s (1817–1976) | - | - | 2799.6 MB/s (2673–2884) | - | - |
| `trojan-tls` | 2172.6 MB/s (2012–2387) | 1710.9 MB/s (1669–1816) | +27.0% | 2960.0 MB/s (2816–3068) | 2782.6 MB/s (2596–2937) | +6.4% |
| `hysteria2` | 809.0 MB/s (757–828) | 651.4 MB/s (624–655) | +24.2% | 775.7 MB/s (765–801) | 679.1 MB/s (654–688) | +14.2% |
| `snell-v6` | 1286.8 MB/s (1198–1395) | 1290.2 MB/s (1135–1327) | -0.3% | 2186.7 MB/s (2178–2230) | 1794.5 MB/s (1747–1881) | +21.9% |
