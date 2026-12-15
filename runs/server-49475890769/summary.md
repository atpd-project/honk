## Unified `honk` Functional E2E & Stress Benchmark

- **Runner**: `AMD EPYC 9V74 80-Core Processor` (4 vCPU, 15.6 GiB RAM, Linux/x86_64) | **Tier**: `fast`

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
| `ss-aes256` | **1925.6 MB/s (1699–2000)** | 567.3 MB/s (545–575) | +239.4% | **2222.2 MB/s (2027–2572)** | 1026.0 MB/s (1011–1071) | +116.6% | 4.00 / 5.82 ms |
| `ss-chacha20` | **1198.1 MB/s (948–1220)** | 527.5 MB/s (516–547) | +127.1% | **1552.7 MB/s (1406–1607)** | 881.4 MB/s (821–897) | +76.2% | 3.77 / 4.61 ms |
| `ss-2022` | **2071.0 MB/s (1609–2195)** | 1116.8 MB/s (1053–1190) | +85.4% | **2467.5 MB/s (2240–2558)** | 1687.5 MB/s (1502–1744) | +46.2% | 3.69 / 4.80 ms |
| `ss-2022-multi` | **1911.6 MB/s (1654–2149)** | 1057.3 MB/s (1037–1221) | +80.8% | **2562.8 MB/s (2055–2583)** | 1696.8 MB/s (1607–1742) | +51.0% | 5.39 / 4.81 ms |
| `vless-plain` | **4068.6 MB/s (3829–4231)** | 2541.1 MB/s (2444–2854) | +60.1% | **4553.5 MB/s (4431–4772)** | 3397.1 MB/s (3260–3565) | +34.0% | 3.70 / 4.63 ms |
| `vless-tls-vision` | **1685.6 MB/s (1581–1729)** | 685.6 MB/s (666–702) | +145.8% | **2338.7 MB/s (2218–2367)** | 1102.5 MB/s (991–1164) | +112.1% | 10.98 / 9.87 ms |
| `vless-reality-vision` | **1169.2 MB/s (928–1247)** | 660.8 MB/s (640–701) | +76.9% | **2098.0 MB/s (1690–2254)** | 1002.5 MB/s (972–1067) | +109.3% | 7.46 / 28.70 ms |
| `trojan-tls` | **1509.9 MB/s (1359–1565)** | 713.0 MB/s (668–744) | +111.8% | **2215.6 MB/s (2076–2470)** | 1192.8 MB/s (1079–1311) | +85.8% | 6.43 / 13.69 ms |
| `hysteria2` | **504.9 MB/s (485–514)** | 375.5 MB/s (371–393) | +34.5% | **494.6 MB/s (488–497)** | 368.3 MB/s (361–394) | +34.3% | 3.08 / 4.30 ms |
| `snell-v6` | **647.5 MB/s (639–765)** | 475.3 MB/s (424–488) | +36.2% | **1437.2 MB/s (1302–1485)** | 877.8 MB/s (818–914) | +63.7% | 3.78 / 4.25 ms |

### 3. Server Swap (`honk` client → `honk` server vs → `shoes` server)

| Protocol | `honk` server 1-Stream | `shoes` server 1-Stream | 1-Stream Δ | `honk` server 4-Stream | `shoes` server 4-Stream | 4-Stream Δ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 1925.6 MB/s (1699–2000) | 918.7 MB/s (750–997) | +109.6% | 2222.2 MB/s (2027–2572) | 1947.9 MB/s (1809–2046) | +14.1% |
| `ss-chacha20` | 1198.1 MB/s (948–1220) | 774.5 MB/s (624–784) | +54.7% | 1552.7 MB/s (1406–1607) | 1319.7 MB/s (1255–1376) | +17.7% |
| `ss-2022` | 2071.0 MB/s (1609–2195) | 1161.5 MB/s (1078–1368) | +78.3% | 2467.5 MB/s (2240–2558) | 2219.1 MB/s (2123–2337) | +11.2% |
| `ss-2022-multi` | 1911.6 MB/s (1654–2149) | - | - | 2562.8 MB/s (2055–2583) | - | - |
| `vless-plain` | 4068.6 MB/s (3829–4231) | 2677.4 MB/s (1989–3020) | +52.0% | 4553.5 MB/s (4431–4772) | 3934.1 MB/s (3860–4265) | +15.7% |
| `vless-tls-vision` | 1685.6 MB/s (1581–1729) | 1253.2 MB/s (1174–1493) | +34.5% | 2338.7 MB/s (2218–2367) | 1977.5 MB/s (1962–2045) | +18.3% |
| `vless-reality-vision` | 1169.2 MB/s (928–1247) | - | - | 2098.0 MB/s (1690–2254) | - | - |
| `trojan-tls` | 1509.9 MB/s (1359–1565) | 1207.9 MB/s (1173–1382) | +25.0% | 2215.6 MB/s (2076–2470) | 2029.5 MB/s (1925–2138) | +9.2% |
| `hysteria2` | 504.9 MB/s (485–514) | 415.0 MB/s (366–426) | +21.7% | 494.6 MB/s (488–497) | 464.8 MB/s (454–468) | +6.4% |
| `snell-v6` | 647.5 MB/s (639–765) | 653.2 MB/s (606–743) | -0.9% | 1437.2 MB/s (1302–1485) | 1310.5 MB/s (1159–1367) | +9.7% |
