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
| `ss-aes256` | **2007.0 MB/s (1893–2029)** | 940.9 MB/s (894–987) | +113.3% | **2562.6 MB/s (2213–2656)** | 1706.0 MB/s (1613–1812) | +50.2% | 2.88 / 4.84 ms |
| `ss-chacha20` | **988.7 MB/s (917–1221)** | 745.9 MB/s (720–779) | +32.6% | **1522.5 MB/s (1484–1575)** | 1197.7 MB/s (1149–1268) | +27.1% | 2.91 / 4.02 ms |
| `ss-2022` | **1708.6 MB/s (1510–2125)** | 1632.3 MB/s (1251–1673) | +4.7% | **2595.5 MB/s (2423–2664)** | 2110.3 MB/s (2025–2177) | +23.0% | 3.05 / 5.43 ms |
| `ss-2022-multi` | **2187.2 MB/s (2101–2248)** | 1234.4 MB/s (1147–1619) | +77.2% | **2777.3 MB/s (2506–3092)** | 2009.4 MB/s (1775–2073) | +38.2% | 3.02 / 4.34 ms |
| `vless-plain` | **4082.7 MB/s (3963–4358)** | 2620.2 MB/s (2472–2791) | +55.8% | **5167.6 MB/s (4843–5367)** | 3747.2 MB/s (3455–4010) | +37.9% | 2.97 / 4.26 ms |
| `vless-tls-vision` | **1762.4 MB/s (1710–1976)** | 960.4 MB/s (912–1018) | +83.5% | **2438.2 MB/s (2221–2532)** | 1490.0 MB/s (1340–1624) | +63.6% | 6.65 / 8.20 ms |
| `vless-reality-vision` | **1568.7 MB/s (1471–1601)** | 908.4 MB/s (830–958) | +72.7% | **2293.0 MB/s (2127–2299)** | 1416.2 MB/s (1290–1534) | +61.9% | 10.42 / 29.21 ms |
| `trojan-tls` | **1799.4 MB/s (1561–1831)** | 1033.6 MB/s (1028–1165) | +74.1% | **2735.1 MB/s (2565–2797)** | 1692.4 MB/s (1607–1791) | +61.6% | 4.79 / 8.68 ms |
| `hysteria2` | **564.0 MB/s (529–616)** | 445.1 MB/s (389–513) | +26.7% | **632.6 MB/s (572–648)** | 398.3 MB/s (351–455) | +58.8% | 3.50 / 4.55 ms |
| `snell-v6` | **1093.7 MB/s (1019–1234)** | 726.8 MB/s (699–742) | +50.5% | **1860.8 MB/s (1785–1968)** | 1349.6 MB/s (1247–1462) | +37.9% | 4.98 / 4.98 ms |

### 3. Server Swap (`honk` client → `honk` server vs → `shoes` server)

| Protocol | `honk` server 1-Stream | `shoes` server 1-Stream | 1-Stream Δ | `honk` server 4-Stream | `shoes` server 4-Stream | 4-Stream Δ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 2007.0 MB/s (1893–2029) | 1287.0 MB/s (1096–1445) | +55.9% | 2562.6 MB/s (2213–2656) | 2363.3 MB/s (2254–2473) | +8.4% |
| `ss-chacha20` | 988.7 MB/s (917–1221) | 964.5 MB/s (725–1001) | +2.5% | 1522.5 MB/s (1484–1575) | 1493.7 MB/s (1457–1518) | +1.9% |
| `ss-2022` | 1708.6 MB/s (1510–2125) | 1472.9 MB/s (1287–1597) | +16.0% | 2595.5 MB/s (2423–2664) | 2458.4 MB/s (2417–2719) | +5.6% |
| `ss-2022-multi` | 2187.2 MB/s (2101–2248) | - | - | 2777.3 MB/s (2506–3092) | - | - |
| `vless-plain` | 4082.7 MB/s (3963–4358) | 3432.2 MB/s (3229–3715) | +19.0% | 5167.6 MB/s (4843–5367) | 4961.8 MB/s (4456–5003) | +4.1% |
| `vless-tls-vision` | 1762.4 MB/s (1710–1976) | 1448.4 MB/s (1204–1601) | +21.7% | 2438.2 MB/s (2221–2532) | 2199.2 MB/s (1773–2313) | +10.9% |
| `vless-reality-vision` | 1568.7 MB/s (1471–1601) | - | - | 2293.0 MB/s (2127–2299) | - | - |
| `trojan-tls` | 1799.4 MB/s (1561–1831) | 1538.5 MB/s (1423–1613) | +17.0% | 2735.1 MB/s (2565–2797) | 2298.2 MB/s (2169–2356) | +19.0% |
| `hysteria2` | 564.0 MB/s (529–616) | 519.7 MB/s (455–541) | +8.5% | 632.6 MB/s (572–648) | 531.2 MB/s (480–571) | +19.1% |
| `snell-v6` | 1093.7 MB/s (1019–1234) | 972.9 MB/s (941–1024) | +12.4% | 1860.8 MB/s (1785–1968) | 1722.2 MB/s (1679–1753) | +8.1% |
