## Unified `honk` Functional E2E & Stress Benchmark

- **Runner**: `AMD EPYC 7763 64-Core Processor` (4 vCPU, 15.6 GiB RAM, Linux/x86_64) | **Tier**: `fast`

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
| `ss-aes256` | **1347.1 MB/s (1151–1507)** | 452.5 MB/s (417–463) | +197.7% | **1728.7 MB/s (1463–1890)** | 790.0 MB/s (772–815) | +118.8% | 5.30 / 7.89 ms |
| `ss-chacha20` | **873.5 MB/s (770–962)** | 418.9 MB/s (376–501) | +108.5% | **1289.6 MB/s (1242–1317)** | 729.5 MB/s (673–739) | +76.8% | 4.95 / 6.20 ms |
| `ss-2022` | **1396.9 MB/s (1209–1436)** | 899.5 MB/s (831–997) | +55.3% | **1807.9 MB/s (1772–1886)** | 1300.2 MB/s (1205–1414) | +39.1% | 4.50 / 6.12 ms |
| `ss-2022-multi` | **1414.1 MB/s (1292–1643)** | 898.4 MB/s (867–933) | +57.4% | **1845.7 MB/s (1838–1996)** | 1304.4 MB/s (1278–1359) | +41.5% | 6.32 / 5.97 ms |
| `vless-plain` | **3132.7 MB/s (3056–3628)** | 2031.3 MB/s (1884–2102) | +54.2% | **3999.8 MB/s (3589–4045)** | 2835.5 MB/s (2459–2919) | +41.1% | 4.64 / 5.65 ms |
| `vless-tls-vision` | **707.6 MB/s (684–752)** | 497.1 MB/s (454–515) | +42.4% | **1528.7 MB/s (1460–1632)** | 857.2 MB/s (831–895) | +78.3% | 10.79 / 10.34 ms |
| `vless-reality-vision` | **729.4 MB/s (700–750)** | 517.2 MB/s (470–648) | +41.0% | **1477.8 MB/s (1370–1622)** | 832.9 MB/s (781–886) | +77.4% | 18.69 / 37.20 ms |
| `trojan-tls` | **751.9 MB/s (725–892)** | 572.3 MB/s (505–632) | +31.4% | **1575.9 MB/s (1452–1665)** | 905.7 MB/s (869–944) | +74.0% | 7.19 / 13.71 ms |
| `hysteria2` | **295.6 MB/s (279–308)** | 279.9 MB/s (254–291) | +5.6% | **316.8 MB/s (304–331)** | 269.9 MB/s (262–287) | +17.4% | 5.25 / 4.93 ms |
| `snell-v6` | **467.4 MB/s (460–532)** | 370.6 MB/s (356–400) | +26.1% | **847.6 MB/s (747–901)** | 705.8 MB/s (656–724) | +20.1% | 6.69 / 5.40 ms |

### 3. Server Swap (`honk` client → `honk` server vs → `shoes` server)

| Protocol | `honk` server 1-Stream | `shoes` server 1-Stream | 1-Stream Δ | `honk` server 4-Stream | `shoes` server 4-Stream | 4-Stream Δ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 1347.1 MB/s (1151–1507) | 629.0 MB/s (568–800) | +114.2% | 1728.7 MB/s (1463–1890) | 1280.1 MB/s (1226–1307) | +35.0% |
| `ss-chacha20` | 873.5 MB/s (770–962) | 513.3 MB/s (465–694) | +70.2% | 1289.6 MB/s (1242–1317) | 1100.6 MB/s (1026–1113) | +17.2% |
| `ss-2022` | 1396.9 MB/s (1209–1436) | 844.5 MB/s (766–947) | +65.4% | 1807.9 MB/s (1772–1886) | 1389.2 MB/s (1284–1496) | +30.1% |
| `ss-2022-multi` | 1414.1 MB/s (1292–1643) | - | - | 1845.7 MB/s (1838–1996) | - | - |
| `vless-plain` | 3132.7 MB/s (3056–3628) | 2067.1 MB/s (1899–2248) | +51.6% | 3999.8 MB/s (3589–4045) | 3047.2 MB/s (2986–3525) | +31.3% |
| `vless-tls-vision` | 707.6 MB/s (684–752) | 723.9 MB/s (671–1016) | -2.2% | 1528.7 MB/s (1460–1632) | 1121.4 MB/s (1068–1398) | +36.3% |
| `vless-reality-vision` | 729.4 MB/s (700–750) | - | - | 1477.8 MB/s (1370–1622) | - | - |
| `trojan-tls` | 751.9 MB/s (725–892) | 776.3 MB/s (701–1043) | -3.1% | 1575.9 MB/s (1452–1665) | 1482.6 MB/s (1401–1569) | +6.3% |
| `hysteria2` | 295.6 MB/s (279–308) | 245.6 MB/s (241–269) | +20.4% | 316.8 MB/s (304–331) | 310.1 MB/s (306–318) | +2.2% |
| `snell-v6` | 467.4 MB/s (460–532) | 500.2 MB/s (423–567) | -6.6% | 847.6 MB/s (747–901) | 885.5 MB/s (866–961) | -4.3% |
