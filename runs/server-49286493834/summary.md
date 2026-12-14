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
| `ss-aes256` | **2219.7 MB/s (2132–2300)** | 1208.4 MB/s (1188–1366) | +83.7% | **2641.0 MB/s (2443–2923)** | 1786.3 MB/s (1716–1843) | +47.8% | 2.37 / 3.56 ms |
| `ss-chacha20` | **1230.8 MB/s (1152–1285)** | 891.2 MB/s (813–945) | +38.1% | **1546.3 MB/s (1519–1623)** | 1220.4 MB/s (1187–1307) | +26.7% | 2.89 / 2.99 ms |
| `ss-2022` | **1697.7 MB/s (1414–2010)** | 1726.2 MB/s (1550–1942) | -1.6% | **2681.5 MB/s (2613–2854)** | 2370.1 MB/s (2107–2503) | +13.1% | 2.63 / 4.02 ms |
| `ss-2022-multi` | **1675.1 MB/s (1468–2644)** | 1572.6 MB/s (1516–2000) | +6.5% | **2612.6 MB/s (2472–2881)** | 2253.0 MB/s (2200–2466) | +16.0% | 2.29 / 3.13 ms |
| `vless-plain` | **5221.5 MB/s (4204–5889)** | 3288.3 MB/s (2776–3688) | +58.8% | **6351.1 MB/s (6203–6705)** | 4017.1 MB/s (3389–4531) | +58.1% | 2.30 / 2.78 ms |
| `vless-tls-vision` | **1829.8 MB/s (1742–2017)** | 1169.0 MB/s (1111–1391) | +56.5% | **2703.2 MB/s (2682–2854)** | 1568.4 MB/s (1493–1783) | +72.4% | 4.42 / 8.91 ms |
| `vless-reality-vision` | **1959.7 MB/s (1772–2021)** | 1130.7 MB/s (1097–1207) | +73.3% | **2797.0 MB/s (2637–2862)** | 1637.9 MB/s (1550–1750) | +70.8% | 6.25 / 26.00 ms |
| `trojan-tls` | **1876.6 MB/s (1714–2043)** | 1336.7 MB/s (1265–1362) | +40.4% | **2834.4 MB/s (2515–2956)** | 1887.1 MB/s (1738–1981) | +50.2% | 3.15 / 6.90 ms |
| `hysteria2` | **677.0 MB/s (598–703)** | 565.6 MB/s (539–595) | +19.7% | **659.0 MB/s (650–676)** | 483.4 MB/s (473–495) | +36.3% | 2.85 / 3.36 ms |
| `snell-v6` | **1227.5 MB/s (1194–1327)** | 969.0 MB/s (911–1064) | +26.7% | **2093.7 MB/s (2071–2182)** | 1566.8 MB/s (1456–1619) | +33.6% | 2.91 / 4.42 ms |

### 3. Server Swap (`honk` client → `honk` server vs → `shoes` server)

| Protocol | `honk` server 1-Stream | `shoes` server 1-Stream | 1-Stream Δ | `honk` server 4-Stream | `shoes` server 4-Stream | 4-Stream Δ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 2219.7 MB/s (2132–2300) | 1294.0 MB/s (1287–1377) | +71.5% | 2641.0 MB/s (2443–2923) | 2487.2 MB/s (2286–2657) | +6.2% |
| `ss-chacha20` | 1230.8 MB/s (1152–1285) | 1008.9 MB/s (918–1029) | +22.0% | 1546.3 MB/s (1519–1623) | 1494.1 MB/s (1426–1518) | +3.5% |
| `ss-2022` | 1697.7 MB/s (1414–2010) | 1853.6 MB/s (1650–1997) | -8.4% | 2681.5 MB/s (2613–2854) | 2573.2 MB/s (2418–2633) | +4.2% |
| `ss-2022-multi` | 1675.1 MB/s (1468–2644) | - | - | 2612.6 MB/s (2472–2881) | - | - |
| `vless-plain` | 5221.5 MB/s (4204–5889) | 3842.1 MB/s (3630–4282) | +35.9% | 6351.1 MB/s (6203–6705) | 5407.0 MB/s (5070–5738) | +17.5% |
| `vless-tls-vision` | 1829.8 MB/s (1742–2017) | 1724.4 MB/s (1558–1889) | +6.1% | 2703.2 MB/s (2682–2854) | 2481.2 MB/s (2409–2660) | +8.9% |
| `vless-reality-vision` | 1959.7 MB/s (1772–2021) | - | - | 2797.0 MB/s (2637–2862) | - | - |
| `trojan-tls` | 1876.6 MB/s (1714–2043) | 1762.7 MB/s (1578–1830) | +6.5% | 2834.4 MB/s (2515–2956) | 2694.0 MB/s (2573–2819) | +5.2% |
| `hysteria2` | 677.0 MB/s (598–703) | 627.3 MB/s (625–651) | +7.9% | 659.0 MB/s (650–676) | 677.7 MB/s (669–685) | -2.8% |
| `snell-v6` | 1227.5 MB/s (1194–1327) | 1230.7 MB/s (1224–1499) | -0.3% | 2093.7 MB/s (2071–2182) | 1846.6 MB/s (1734–1861) | +13.4% |
