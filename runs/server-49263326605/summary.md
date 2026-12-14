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
| `ss-aes256` | **1353.5 MB/s (1159–1404)** | 397.1 MB/s (394–430) | +240.8% | **1671.8 MB/s (1568–1776)** | 828.9 MB/s (738–855) | +101.7% | 5.79 / 5.96 ms |
| `ss-chacha20` | **929.8 MB/s (769–989)** | 391.1 MB/s (363–427) | +137.7% | **1300.7 MB/s (1249–1318)** | 701.0 MB/s (680–744) | +85.5% | 4.68 / 4.73 ms |
| `ss-2022` | **1518.7 MB/s (1069–1602)** | 878.0 MB/s (843–957) | +73.0% | **1769.7 MB/s (1630–1897)** | 1325.3 MB/s (1297–1367) | +33.5% | 4.56 / 5.50 ms |
| `ss-2022-multi` | **1215.9 MB/s (1066–1475)** | 893.3 MB/s (823–907) | +36.1% | **1802.1 MB/s (1603–1906)** | 1271.3 MB/s (1220–1391) | +41.8% | 5.06 / 6.02 ms |
| `vless-plain` | **3084.0 MB/s (3031–3312)** | 2004.6 MB/s (1758–2161) | +53.8% | **3886.4 MB/s (3760–4018)** | 2840.5 MB/s (2249–3096) | +36.8% | 5.04 / 5.85 ms |
| `vless-tls-vision` | **733.2 MB/s (688–1005)** | 470.0 MB/s (424–534) | +56.0% | **1627.1 MB/s (1531–1671)** | 789.4 MB/s (773–885) | +106.1% | 9.51 / 15.09 ms |
| `vless-reality-vision` | **1017.2 MB/s (705–1024)** | 472.7 MB/s (450–576) | +115.2% | **1559.8 MB/s (1519–1577)** | 778.8 MB/s (755–804) | +100.3% | 6.37 / 33.48 ms |
| `trojan-tls` | **740.2 MB/s (643–748)** | 538.0 MB/s (479–576) | +37.6% | **1518.0 MB/s (1468–1623)** | 840.9 MB/s (832–991) | +80.5% | 8.28 / 17.36 ms |
| `hysteria2` | **268.7 MB/s (257–279)** | 269.0 MB/s (250–271) | -0.1% | **296.9 MB/s (293–307)** | 262.9 MB/s (255–277) | +13.0% | 4.55 / 5.46 ms |
| `snell-v6` | **528.1 MB/s (378–676)** | 365.4 MB/s (337–385) | +44.5% | **1106.4 MB/s (997–1132)** | 683.4 MB/s (672–756) | +61.9% | 5.52 / 9.27 ms |

### 3. Server Swap (`honk` client → `honk` server vs → `shoes` server)

| Protocol | `honk` server 1-Stream | `shoes` server 1-Stream | 1-Stream Δ | `honk` server 4-Stream | `shoes` server 4-Stream | 4-Stream Δ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 1353.5 MB/s (1159–1404) | 676.9 MB/s (513–780) | +100.0% | 1671.8 MB/s (1568–1776) | 1285.0 MB/s (1216–1330) | +30.1% |
| `ss-chacha20` | 929.8 MB/s (769–989) | 517.3 MB/s (499–689) | +79.7% | 1300.7 MB/s (1249–1318) | 1050.1 MB/s (1044–1124) | +23.9% |
| `ss-2022` | 1518.7 MB/s (1069–1602) | 816.5 MB/s (700–912) | +86.0% | 1769.7 MB/s (1630–1897) | 1408.8 MB/s (1320–1525) | +25.6% |
| `ss-2022-multi` | 1215.9 MB/s (1066–1475) | - | - | 1802.1 MB/s (1603–1906) | - | - |
| `vless-plain` | 3084.0 MB/s (3031–3312) | 1945.4 MB/s (1850–2009) | +58.5% | 3886.4 MB/s (3760–4018) | 3279.2 MB/s (3110–3429) | +18.5% |
| `vless-tls-vision` | 733.2 MB/s (688–1005) | 763.0 MB/s (693–1000) | -3.9% | 1627.1 MB/s (1531–1671) | 1462.9 MB/s (1397–1512) | +11.2% |
| `vless-reality-vision` | 1017.2 MB/s (705–1024) | - | - | 1559.8 MB/s (1519–1577) | - | - |
| `trojan-tls` | 740.2 MB/s (643–748) | 782.1 MB/s (755–1038) | -5.4% | 1518.0 MB/s (1468–1623) | 1387.7 MB/s (1349–1505) | +9.4% |
| `hysteria2` | 268.7 MB/s (257–279) | 260.0 MB/s (233–261) | +3.3% | 296.9 MB/s (293–307) | 308.3 MB/s (305–310) | -3.7% |
| `snell-v6` | 528.1 MB/s (378–676) | 484.9 MB/s (406–578) | +8.9% | 1106.4 MB/s (997–1132) | 850.8 MB/s (840–878) | +30.0% |
