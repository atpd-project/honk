## Unified `honk` Functional E2E & Stress Benchmark

- **Runner**: `INTEL(R) XEON(R) PLATINUM 8573C` (4 vCPU, 15.6 GiB RAM, Linux/x86_64) | **Tier**: `fast`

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
| `ss-aes256` | **1959.4 MB/s (1680–2039)** | 762.0 MB/s (728–771) | +157.1% | **2214.5 MB/s (2060–2293)** | 1279.4 MB/s (1248–1346) | +73.1% | 4.49 / 3.42 ms |
| `ss-chacha20` | **1006.7 MB/s (967–1021)** | 554.4 MB/s (507–630) | +81.6% | **1242.2 MB/s (1215–1255)** | 881.8 MB/s (879–936) | +40.9% | 3.58 / 4.77 ms |
| `ss-2022` | **1710.9 MB/s (1642–2006)** | 1299.3 MB/s (1138–1308) | +31.7% | **2239.0 MB/s (2217–2444)** | 1657.0 MB/s (1624–1777) | +35.1% | 3.37 / 4.92 ms |
| `ss-2022-multi` | **1981.7 MB/s (1783–2164)** | 1237.4 MB/s (1119–1269) | +60.1% | **2347.7 MB/s (2258–2392)** | 1723.3 MB/s (1613–1738) | +36.2% | 3.72 / 4.55 ms |
| `vless-plain` | **3541.2 MB/s (3233–3679)** | 2062.6 MB/s (1994–2230) | +71.7% | **4196.6 MB/s (4065–4476)** | 3071.8 MB/s (2772–3296) | +36.6% | 3.34 / 5.26 ms |
| `vless-tls-vision` | **1578.6 MB/s (1438–1654)** | 799.8 MB/s (782–828) | +97.4% | **1944.1 MB/s (1890–1975)** | 1221.1 MB/s (1171–1281) | +59.2% | 7.52 / 13.04 ms |
| `vless-reality-vision` | **1392.5 MB/s (1235–1431)** | 759.1 MB/s (696–802) | +83.4% | **1939.6 MB/s (1917–2087)** | 1150.3 MB/s (1111–1171) | +68.6% | 13.51 / 24.04 ms |
| `trojan-tls` | **1543.4 MB/s (1476–1622)** | 838.5 MB/s (797–891) | +84.1% | **2053.6 MB/s (1898–2085)** | 1347.2 MB/s (1331–1354) | +52.4% | 10.90 / 13.02 ms |
| `hysteria2` | **497.0 MB/s (474–521)** | 383.9 MB/s (371–402) | +29.5% | **502.8 MB/s (484–513)** | 367.3 MB/s (358–389) | +36.9% | 3.27 / 4.20 ms |
| `snell-v6` | **869.4 MB/s (824–945)** | 600.6 MB/s (581–664) | +44.7% | **1509.3 MB/s (1504–1583)** | 1053.5 MB/s (985–1071) | +43.3% | 5.14 / 5.41 ms |

### 3. Server Swap (`honk` client → `honk` server vs → `shoes` server)

| Protocol | `honk` server 1-Stream | `shoes` server 1-Stream | 1-Stream Δ | `honk` server 4-Stream | `shoes` server 4-Stream | 4-Stream Δ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 1959.4 MB/s (1680–2039) | 974.6 MB/s (747–1019) | +101.0% | 2214.5 MB/s (2060–2293) | 1852.2 MB/s (1793–1949) | +19.6% |
| `ss-chacha20` | 1006.7 MB/s (967–1021) | 671.5 MB/s (622–768) | +49.9% | 1242.2 MB/s (1215–1255) | 1154.3 MB/s (1141–1219) | +7.6% |
| `ss-2022` | 1710.9 MB/s (1642–2006) | 1205.7 MB/s (1188–1351) | +41.9% | 2239.0 MB/s (2217–2444) | 2078.3 MB/s (1942–2091) | +7.7% |
| `ss-2022-multi` | 1981.7 MB/s (1783–2164) | - | - | 2347.7 MB/s (2258–2392) | - | - |
| `vless-plain` | 3541.2 MB/s (3233–3679) | 2778.5 MB/s (2717–3155) | +27.5% | 4196.6 MB/s (4065–4476) | 3824.6 MB/s (3731–4044) | +9.7% |
| `vless-tls-vision` | 1578.6 MB/s (1438–1654) | 1318.0 MB/s (1094–1343) | +19.8% | 1944.1 MB/s (1890–1975) | 1866.1 MB/s (1827–1882) | +4.2% |
| `vless-reality-vision` | 1392.5 MB/s (1235–1431) | - | - | 1939.6 MB/s (1917–2087) | - | - |
| `trojan-tls` | 1543.4 MB/s (1476–1622) | 1155.1 MB/s (1086–1318) | +33.6% | 2053.6 MB/s (1898–2085) | 1915.8 MB/s (1912–1994) | +7.2% |
| `hysteria2` | 497.0 MB/s (474–521) | 416.1 MB/s (365–426) | +19.5% | 502.8 MB/s (484–513) | 446.9 MB/s (446–453) | +12.5% |
| `snell-v6` | 869.4 MB/s (824–945) | 802.4 MB/s (779–896) | +8.3% | 1509.3 MB/s (1504–1583) | 1335.3 MB/s (1226–1370) | +13.0% |
