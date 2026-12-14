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
| `ss-aes256` | **1202.5 MB/s (1174–1373)** | 455.9 MB/s (426–479) | +163.8% | **1790.6 MB/s (1653–1840)** | 813.0 MB/s (661–864) | +120.2% | 4.49 / 8.17 ms |
| `ss-chacha20` | **949.0 MB/s (897–961)** | 440.4 MB/s (377–456) | +115.5% | **1262.7 MB/s (1194–1329)** | 720.9 MB/s (699–734) | +75.2% | 4.49 / 5.34 ms |
| `ss-2022` | **1542.1 MB/s (1082–1621)** | 930.9 MB/s (866–974) | +65.7% | **1719.6 MB/s (1552–1934)** | 1394.9 MB/s (1149–1426) | +23.3% | 5.39 / 6.51 ms |
| `ss-2022-multi` | **1309.3 MB/s (1058–1388)** | 953.8 MB/s (887–1042) | +37.3% | **1755.2 MB/s (1600–1905)** | 1324.1 MB/s (1227–1377) | +32.6% | 4.72 / 6.28 ms |
| `vless-plain` | **3156.5 MB/s (3048–3205)** | 2048.7 MB/s (1805–2108) | +54.1% | **3639.2 MB/s (3491–3827)** | 2883.5 MB/s (2516–3082) | +26.2% | 4.73 / 5.16 ms |
| `vless-tls-vision` | **1047.3 MB/s (669–1062)** | 532.6 MB/s (457–556) | +96.7% | **1495.3 MB/s (1447–1610)** | 830.4 MB/s (783–864) | +80.1% | 9.45 / 9.30 ms |
| `vless-reality-vision` | **876.6 MB/s (730–1033)** | 492.0 MB/s (461–499) | +78.2% | **1558.2 MB/s (1424–1704)** | 845.1 MB/s (768–856) | +84.4% | 14.05 / 35.97 ms |
| `trojan-tls` | **753.9 MB/s (685–1048)** | 527.7 MB/s (495–568) | +42.9% | **1558.4 MB/s (1462–1614)** | 856.9 MB/s (831–988) | +81.9% | 10.12 / 12.26 ms |
| `hysteria2` | **278.2 MB/s (262–295)** | 267.8 MB/s (256–298) | +3.9% | **319.4 MB/s (317–334)** | 259.0 MB/s (256–265) | +23.3% | 5.48 / 5.42 ms |
| `snell-v6` | **505.3 MB/s (427–599)** | 351.2 MB/s (317–405) | +43.9% | **1090.3 MB/s (1069–1104)** | 687.2 MB/s (677–720) | +58.7% | 4.89 / 5.26 ms |

### 3. Server Swap (`honk` client → `honk` server vs → `shoes` server)

| Protocol | `honk` server 1-Stream | `shoes` server 1-Stream | 1-Stream Δ | `honk` server 4-Stream | `shoes` server 4-Stream | 4-Stream Δ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 1202.5 MB/s (1174–1373) | 549.6 MB/s (511–771) | +118.8% | 1790.6 MB/s (1653–1840) | 1274.5 MB/s (1189–1339) | +40.5% |
| `ss-chacha20` | 949.0 MB/s (897–961) | 693.1 MB/s (627–696) | +36.9% | 1262.7 MB/s (1194–1329) | 1106.0 MB/s (1055–1130) | +14.2% |
| `ss-2022` | 1542.1 MB/s (1082–1621) | 857.7 MB/s (790–922) | +79.8% | 1719.6 MB/s (1552–1934) | 1399.3 MB/s (1336–1467) | +22.9% |
| `ss-2022-multi` | 1309.3 MB/s (1058–1388) | - | - | 1755.2 MB/s (1600–1905) | - | - |
| `vless-plain` | 3156.5 MB/s (3048–3205) | 1957.4 MB/s (1838–2201) | +61.3% | 3639.2 MB/s (3491–3827) | 3324.3 MB/s (3131–3456) | +9.5% |
| `vless-tls-vision` | 1047.3 MB/s (669–1062) | 741.2 MB/s (700–957) | +41.3% | 1495.3 MB/s (1447–1610) | 1434.4 MB/s (1400–1455) | +4.2% |
| `vless-reality-vision` | 876.6 MB/s (730–1033) | - | - | 1558.2 MB/s (1424–1704) | - | - |
| `trojan-tls` | 753.9 MB/s (685–1048) | 776.7 MB/s (747–817) | -2.9% | 1558.4 MB/s (1462–1614) | 1410.5 MB/s (1386–1480) | +10.5% |
| `hysteria2` | 278.2 MB/s (262–295) | 252.5 MB/s (237–263) | +10.2% | 319.4 MB/s (317–334) | 298.6 MB/s (296–303) | +7.0% |
| `snell-v6` | 505.3 MB/s (427–599) | 551.2 MB/s (443–636) | -8.3% | 1090.3 MB/s (1069–1104) | 897.8 MB/s (876–936) | +21.4% |
