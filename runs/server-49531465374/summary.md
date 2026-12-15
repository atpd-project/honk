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
| `ss-aes256` | **1429.8 MB/s (1327–1528)** | 442.7 MB/s (402–464) | +223.0% | **1855.4 MB/s (1785–2000)** | 784.6 MB/s (771–811) | +136.5% | 4.55 / 5.77 ms |
| `ss-chacha20` | **901.9 MB/s (820–1011)** | 436.7 MB/s (410–499) | +106.5% | **1091.4 MB/s (1054–1329)** | 716.7 MB/s (666–749) | +52.3% | 4.61 / 5.62 ms |
| `ss-2022` | **1270.0 MB/s (1174–1459)** | 906.8 MB/s (867–914) | +40.0% | **1743.4 MB/s (1672–1969)** | 1342.1 MB/s (1225–1416) | +29.9% | 4.59 / 6.31 ms |
| `ss-2022-multi` | **1266.2 MB/s (1225–1517)** | 933.8 MB/s (843–977) | +35.6% | **1861.2 MB/s (1676–2055)** | 1348.9 MB/s (1157–1365) | +38.0% | 3.87 / 7.32 ms |
| `vless-plain` | **2325.5 MB/s (2068–2483)** | 2115.0 MB/s (2034–2136) | +10.0% | **3235.2 MB/s (3146–3406)** | 2812.7 MB/s (2606–2960) | +15.0% | 3.77 / 6.37 ms |
| `vless-tls-vision` | **1290.2 MB/s (1123–1293)** | 532.9 MB/s (467–571) | +142.1% | **1830.6 MB/s (1658–1882)** | 798.5 MB/s (771–824) | +129.3% | 6.66 / 12.90 ms |
| `vless-reality-vision` | **760.4 MB/s (693–767)** | 477.6 MB/s (451–529) | +59.2% | **1624.2 MB/s (1573–1655)** | 824.1 MB/s (790–826) | +97.1% | 13.24 / 30.48 ms |
| `trojan-tls` | **1112.6 MB/s (1034–1139)** | 567.8 MB/s (518–650) | +96.0% | **1755.3 MB/s (1689–1798)** | 851.0 MB/s (831–887) | +106.3% | 9.56 / 10.05 ms |
| `hysteria2` | **333.8 MB/s (309–340)** | 264.2 MB/s (254–273) | +26.3% | **345.8 MB/s (339–360)** | 263.6 MB/s (255–275) | +31.2% | 4.27 / 4.88 ms |
| `snell-v6` | **1133.1 MB/s (973–1271)** | 333.1 MB/s (321–363) | +240.2% | **1764.7 MB/s (1656–1833)** | 548.5 MB/s (508–553) | +221.7% | 4.82 / 8.50 ms |

### 3. Server Swap (`honk` client → `honk` server vs → `shoes` server)

| Protocol | `honk` server 1-Stream | `shoes` server 1-Stream | 1-Stream Δ | `honk` server 4-Stream | `shoes` server 4-Stream | 4-Stream Δ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 1429.8 MB/s (1327–1528) | 521.5 MB/s (517–543) | +174.2% | 1855.4 MB/s (1785–2000) | 1227.3 MB/s (1181–1246) | +51.2% |
| `ss-chacha20` | 901.9 MB/s (820–1011) | 699.4 MB/s (507–716) | +29.0% | 1091.4 MB/s (1054–1329) | 1050.3 MB/s (1039–1112) | +3.9% |
| `ss-2022` | 1270.0 MB/s (1174–1459) | 786.6 MB/s (704–984) | +61.5% | 1743.4 MB/s (1672–1969) | 1474.9 MB/s (1366–1573) | +18.2% |
| `ss-2022-multi` | 1266.2 MB/s (1225–1517) | - | - | 1861.2 MB/s (1676–2055) | - | - |
| `vless-plain` | 2325.5 MB/s (2068–2483) | 1859.8 MB/s (1820–2038) | +25.0% | 3235.2 MB/s (3146–3406) | 3181.1 MB/s (2905–3411) | +1.7% |
| `vless-tls-vision` | 1290.2 MB/s (1123–1293) | 730.8 MB/s (708–827) | +76.5% | 1830.6 MB/s (1658–1882) | 1446.8 MB/s (1360–1466) | +26.5% |
| `vless-reality-vision` | 760.4 MB/s (693–767) | - | - | 1624.2 MB/s (1573–1655) | - | - |
| `trojan-tls` | 1112.6 MB/s (1034–1139) | 807.2 MB/s (736–1029) | +37.8% | 1755.3 MB/s (1689–1798) | 1442.4 MB/s (1387–1531) | +21.7% |
| `hysteria2` | 333.8 MB/s (309–340) | 243.4 MB/s (237–259) | +37.1% | 345.8 MB/s (339–360) | 310.3 MB/s (302–325) | +11.4% |
| `snell-v6` | 1133.1 MB/s (973–1271) | 640.4 MB/s (594–711) | +76.9% | 1764.7 MB/s (1656–1833) | 1283.2 MB/s (1272–1292) | +37.5% |
