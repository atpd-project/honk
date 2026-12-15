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
| `ss-aes256` | **1369.8 MB/s (1172–1426)** | 444.7 MB/s (418–463) | +208.1% | **1858.5 MB/s (1582–1918)** | 765.7 MB/s (720–850) | +142.7% | 5.61 / 6.26 ms |
| `ss-chacha20` | **1002.3 MB/s (910–1018)** | 405.7 MB/s (372–477) | +147.1% | **1245.8 MB/s (1106–1315)** | 702.7 MB/s (647–718) | +77.3% | 4.66 / 4.58 ms |
| `ss-2022` | **1368.8 MB/s (1290–1558)** | 805.6 MB/s (750–860) | +69.9% | **1951.2 MB/s (1707–1978)** | 1103.6 MB/s (917–1134) | +76.8% | 5.43 / 7.25 ms |
| `ss-2022-multi` | **1424.6 MB/s (1310–1582)** | 893.2 MB/s (838–986) | +59.5% | **1769.3 MB/s (1614–2012)** | 1232.8 MB/s (1090–1296) | +43.5% | 4.75 / 6.85 ms |
| `vless-plain` | **3380.7 MB/s (3172–3505)** | 1952.2 MB/s (1860–2107) | +73.2% | **3961.2 MB/s (3743–4077)** | 2696.6 MB/s (2228–2792) | +46.9% | 4.08 / 4.47 ms |
| `vless-tls-vision` | **1187.1 MB/s (875–1279)** | 514.8 MB/s (491–529) | +130.6% | **1714.4 MB/s (1688–1790)** | 833.7 MB/s (779–878) | +105.6% | 10.86 / 17.00 ms |
| `vless-reality-vision` | **730.2 MB/s (689–975)** | 521.1 MB/s (494–559) | +40.1% | **1451.6 MB/s (1281–1505)** | 769.9 MB/s (741–818) | +88.5% | 14.16 / 41.24 ms |
| `trojan-tls` | **1134.6 MB/s (1074–1174)** | 532.0 MB/s (514–564) | +113.3% | **1631.2 MB/s (1580–1776)** | 874.6 MB/s (844–929) | +86.5% | 10.96 / 16.96 ms |
| `hysteria2` | **326.9 MB/s (313–349)** | 258.8 MB/s (244–281) | +26.3% | **335.7 MB/s (328–346)** | 255.8 MB/s (245–269) | +31.2% | 4.27 / 5.59 ms |
| `snell-v6` | **505.5 MB/s (486–554)** | 379.5 MB/s (361–388) | +33.2% | **1046.8 MB/s (1007–1102)** | 684.1 MB/s (640–703) | +53.0% | 5.46 / 6.23 ms |

### 3. Server Swap (`honk` client → `honk` server vs → `shoes` server)

| Protocol | `honk` server 1-Stream | `shoes` server 1-Stream | 1-Stream Δ | `honk` server 4-Stream | `shoes` server 4-Stream | 4-Stream Δ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 1369.8 MB/s (1172–1426) | 563.2 MB/s (524–674) | +143.2% | 1858.5 MB/s (1582–1918) | 1200.5 MB/s (1162–1365) | +54.8% |
| `ss-chacha20` | 1002.3 MB/s (910–1018) | 518.4 MB/s (486–696) | +93.4% | 1245.8 MB/s (1106–1315) | 1057.3 MB/s (1034–1085) | +17.8% |
| `ss-2022` | 1368.8 MB/s (1290–1558) | 837.0 MB/s (718–972) | +63.5% | 1951.2 MB/s (1707–1978) | 1418.7 MB/s (1347–1486) | +37.5% |
| `ss-2022-multi` | 1424.6 MB/s (1310–1582) | - | - | 1769.3 MB/s (1614–2012) | - | - |
| `vless-plain` | 3380.7 MB/s (3172–3505) | 2015.7 MB/s (1757–2117) | +67.7% | 3961.2 MB/s (3743–4077) | 3171.1 MB/s (2870–3237) | +24.9% |
| `vless-tls-vision` | 1187.1 MB/s (875–1279) | 875.2 MB/s (730–955) | +35.6% | 1714.4 MB/s (1688–1790) | 1399.1 MB/s (1348–1434) | +22.5% |
| `vless-reality-vision` | 730.2 MB/s (689–975) | - | - | 1451.6 MB/s (1281–1505) | - | - |
| `trojan-tls` | 1134.6 MB/s (1074–1174) | 798.2 MB/s (686–1013) | +42.1% | 1631.2 MB/s (1580–1776) | 1384.6 MB/s (1321–1420) | +17.8% |
| `hysteria2` | 326.9 MB/s (313–349) | 252.2 MB/s (234–258) | +29.6% | 335.7 MB/s (328–346) | 298.9 MB/s (289–304) | +12.3% |
| `snell-v6` | 505.5 MB/s (486–554) | 473.9 MB/s (457–577) | +6.7% | 1046.8 MB/s (1007–1102) | 891.1 MB/s (811–929) | +17.5% |
