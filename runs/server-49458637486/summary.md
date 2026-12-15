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
| `ss-aes256` | **2439.0 MB/s (2345–2475)** | 1188.9 MB/s (1141–1239) | +105.1% | **2950.2 MB/s (2699–3099)** | 1789.5 MB/s (1604–1853) | +64.9% | 2.36 / 4.05 ms |
| `ss-chacha20` | **1275.7 MB/s (1257–1328)** | 921.9 MB/s (724–964) | +38.4% | **1404.6 MB/s (1375–1633)** | 1276.9 MB/s (1228–1290) | +10.0% | 2.38 / 3.34 ms |
| `ss-2022` | **1644.6 MB/s (1424–1700)** | 1822.6 MB/s (1758–1923) | -9.8% | **2599.6 MB/s (2318–2920)** | 2432.4 MB/s (2085–2515) | +6.9% | 3.00 / 2.98 ms |
| `ss-2022-multi` | **1649.8 MB/s (1610–2039)** | 1554.8 MB/s (1472–1663) | +6.1% | **2575.8 MB/s (2306–2918)** | 2347.7 MB/s (2158–2480) | +9.7% | 2.79 / 3.11 ms |
| `vless-plain` | **4701.5 MB/s (4345–5331)** | 3045.8 MB/s (2769–3561) | +54.4% | **5854.9 MB/s (5304–6252)** | 3994.5 MB/s (3819–4242) | +46.6% | 2.56 / 3.12 ms |
| `vless-tls-vision` | **2297.7 MB/s (1803–2459)** | 1109.4 MB/s (1026–1166) | +107.1% | **2588.6 MB/s (2554–2787)** | 1704.5 MB/s (1460–1767) | +51.9% | 5.19 / 10.21 ms |
| `vless-reality-vision` | **1903.5 MB/s (1857–2040)** | 1276.0 MB/s (1004–1313) | +49.2% | **2693.5 MB/s (2555–2714)** | 1630.5 MB/s (1566–1716) | +65.2% | 4.31 / 19.18 ms |
| `trojan-tls` | **2271.4 MB/s (2121–2338)** | 1412.1 MB/s (1381–1504) | +60.9% | **2900.5 MB/s (2779–3106)** | 1910.9 MB/s (1788–1966) | +51.8% | 6.79 / 7.58 ms |
| `hysteria2` | **820.4 MB/s (803–825)** | 542.4 MB/s (498–563) | +51.3% | **803.8 MB/s (786–821)** | 461.1 MB/s (445–479) | +74.3% | 2.70 / 3.87 ms |
| `snell-v6` | **1266.0 MB/s (1243–1308)** | 909.0 MB/s (907–1101) | +39.3% | **2227.2 MB/s (2183–2304)** | 1523.7 MB/s (1423–1570) | +46.2% | 2.75 / 5.27 ms |

### 3. Server Swap (`honk` client → `honk` server vs → `shoes` server)

| Protocol | `honk` server 1-Stream | `shoes` server 1-Stream | 1-Stream Δ | `honk` server 4-Stream | `shoes` server 4-Stream | 4-Stream Δ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 2439.0 MB/s (2345–2475) | 1405.4 MB/s (1334–1524) | +73.5% | 2950.2 MB/s (2699–3099) | 2603.5 MB/s (2552–2729) | +13.3% |
| `ss-chacha20` | 1275.7 MB/s (1257–1328) | 843.1 MB/s (836–916) | +51.3% | 1404.6 MB/s (1375–1633) | 1508.4 MB/s (1438–1562) | -6.9% |
| `ss-2022` | 1644.6 MB/s (1424–1700) | 1796.9 MB/s (1534–1898) | -8.5% | 2599.6 MB/s (2318–2920) | 2762.7 MB/s (2672–3006) | -5.9% |
| `ss-2022-multi` | 1649.8 MB/s (1610–2039) | - | - | 2575.8 MB/s (2306–2918) | - | - |
| `vless-plain` | 4701.5 MB/s (4345–5331) | 3964.7 MB/s (3667–4162) | +18.6% | 5854.9 MB/s (5304–6252) | 5554.5 MB/s (5389–5782) | +5.4% |
| `vless-tls-vision` | 2297.7 MB/s (1803–2459) | 1770.3 MB/s (1583–1971) | +29.8% | 2588.6 MB/s (2554–2787) | 2550.0 MB/s (2541–2735) | +1.5% |
| `vless-reality-vision` | 1903.5 MB/s (1857–2040) | - | - | 2693.5 MB/s (2555–2714) | - | - |
| `trojan-tls` | 2271.4 MB/s (2121–2338) | 1813.9 MB/s (1740–1970) | +25.2% | 2900.5 MB/s (2779–3106) | 2692.4 MB/s (2615–2740) | +7.7% |
| `hysteria2` | 820.4 MB/s (803–825) | 637.2 MB/s (615–650) | +28.8% | 803.8 MB/s (786–821) | 674.1 MB/s (648–689) | +19.2% |
| `snell-v6` | 1266.0 MB/s (1243–1308) | 1176.3 MB/s (1145–1386) | +7.6% | 2227.2 MB/s (2183–2304) | 1798.6 MB/s (1741–1909) | +23.8% |
