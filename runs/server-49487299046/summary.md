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
| `ss-aes256` | **1309.7 MB/s (1241–1523)** | 451.1 MB/s (373–508) | +190.3% | **1787.9 MB/s (1710–1858)** | 832.6 MB/s (812–883) | +114.7% | 3.98 / 5.81 ms |
| `ss-chacha20` | **830.2 MB/s (809–996)** | 405.8 MB/s (391–449) | +104.6% | **1263.0 MB/s (1072–1320)** | 685.8 MB/s (660–720) | +84.2% | 4.35 / 5.91 ms |
| `ss-2022` | **1375.5 MB/s (1051–1446)** | 887.0 MB/s (882–936) | +55.1% | **1822.9 MB/s (1716–1973)** | 1317.1 MB/s (1233–1395) | +38.4% | 4.17 / 6.78 ms |
| `ss-2022-multi` | **1325.8 MB/s (1298–1565)** | 920.0 MB/s (900–1047) | +44.1% | **1860.3 MB/s (1610–2001)** | 1363.0 MB/s (1306–1464) | +36.5% | 3.73 / 7.86 ms |
| `vless-plain` | **2338.8 MB/s (2006–2467)** | 2077.2 MB/s (1956–2259) | +12.6% | **2955.0 MB/s (2728–3283)** | 2724.5 MB/s (2472–2969) | +8.5% | 4.10 / 5.62 ms |
| `vless-tls-vision` | **1160.7 MB/s (1102–1262)** | 556.0 MB/s (473–576) | +108.8% | **1817.2 MB/s (1782–1836)** | 849.4 MB/s (793–925) | +113.9% | 10.81 / 19.20 ms |
| `vless-reality-vision` | **750.5 MB/s (704–1063)** | 494.7 MB/s (479–521) | +51.7% | **1606.7 MB/s (1450–1631)** | 810.2 MB/s (694–856) | +98.3% | 11.06 / 33.74 ms |
| `trojan-tls` | **1051.7 MB/s (990–1211)** | 529.1 MB/s (496–564) | +98.8% | **1749.2 MB/s (1683–1831)** | 881.5 MB/s (873–964) | +98.4% | 8.35 / 14.56 ms |
| `hysteria2` | **334.9 MB/s (309–341)** | 268.9 MB/s (261–279) | +24.6% | **338.0 MB/s (329–344)** | 262.9 MB/s (259–286) | +28.6% | 4.17 / 5.94 ms |
| `snell-v6` | **460.6 MB/s (450–632)** | 390.3 MB/s (339–421) | +18.0% | **1087.1 MB/s (1054–1100)** | 684.9 MB/s (629–714) | +58.7% | 4.53 / 6.46 ms |

### 3. Server Swap (`honk` client → `honk` server vs → `shoes` server)

| Protocol | `honk` server 1-Stream | `shoes` server 1-Stream | 1-Stream Δ | `honk` server 4-Stream | `shoes` server 4-Stream | 4-Stream Δ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 1309.7 MB/s (1241–1523) | 766.5 MB/s (518–795) | +70.9% | 1787.9 MB/s (1710–1858) | 1262.9 MB/s (1219–1276) | +41.6% |
| `ss-chacha20` | 830.2 MB/s (809–996) | 635.1 MB/s (506–702) | +30.7% | 1263.0 MB/s (1072–1320) | 1050.7 MB/s (992–1108) | +20.2% |
| `ss-2022` | 1375.5 MB/s (1051–1446) | 963.6 MB/s (834–1061) | +42.8% | 1822.9 MB/s (1716–1973) | 1490.2 MB/s (1380–1598) | +22.3% |
| `ss-2022-multi` | 1325.8 MB/s (1298–1565) | - | - | 1860.3 MB/s (1610–2001) | - | - |
| `vless-plain` | 2338.8 MB/s (2006–2467) | 2025.7 MB/s (1896–2222) | +15.5% | 2955.0 MB/s (2728–3283) | 2604.2 MB/s (2331–2654) | +13.5% |
| `vless-tls-vision` | 1160.7 MB/s (1102–1262) | 760.0 MB/s (725–906) | +52.7% | 1817.2 MB/s (1782–1836) | 1482.2 MB/s (1426–1515) | +22.6% |
| `vless-reality-vision` | 750.5 MB/s (704–1063) | - | - | 1606.7 MB/s (1450–1631) | - | - |
| `trojan-tls` | 1051.7 MB/s (990–1211) | 762.1 MB/s (754–783) | +38.0% | 1749.2 MB/s (1683–1831) | 1427.9 MB/s (1338–1451) | +22.5% |
| `hysteria2` | 334.9 MB/s (309–341) | 252.3 MB/s (228–255) | +32.7% | 338.0 MB/s (329–344) | 308.8 MB/s (302–320) | +9.4% |
| `snell-v6` | 460.6 MB/s (450–632) | 487.6 MB/s (417–642) | -5.5% | 1087.1 MB/s (1054–1100) | 921.9 MB/s (873–946) | +17.9% |
