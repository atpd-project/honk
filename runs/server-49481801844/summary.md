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
| `ss-aes256` | **2377.6 MB/s (2248–2640)** | 1219.5 MB/s (1182–1289) | +95.0% | **2946.6 MB/s (2664–3096)** | 1870.4 MB/s (1737–1967) | +57.5% | 2.21 / 2.99 ms |
| `ss-chacha20` | **1278.5 MB/s (1264–1347)** | 895.5 MB/s (803–948) | +42.8% | **1470.3 MB/s (1433–1603)** | 1294.1 MB/s (1225–1333) | +13.6% | 2.16 / 3.72 ms |
| `ss-2022` | **1537.2 MB/s (1463–1642)** | 1652.2 MB/s (1421–1900) | -7.0% | **2595.2 MB/s (2375–2701)** | 2433.6 MB/s (2214–2555) | +6.6% | 2.26 / 2.91 ms |
| `ss-2022-multi` | **1580.5 MB/s (1551–1737)** | 1955.9 MB/s (1526–1988) | -19.2% | **2383.9 MB/s (2189–2647)** | 2344.3 MB/s (2270–2438) | +1.7% | 2.79 / 2.81 ms |
| `vless-plain` | **5390.0 MB/s (4808–5526)** | 3576.1 MB/s (2742–3859) | +50.7% | **5383.2 MB/s (4034–6561)** | 4200.5 MB/s (3937–4493) | +28.2% | 2.11 / 3.81 ms |
| `vless-tls-vision` | **2074.8 MB/s (1975–2299)** | 1159.7 MB/s (1116–1254) | +78.9% | **2720.0 MB/s (2708–2853)** | 1747.1 MB/s (1653–1862) | +55.7% | 5.84 / 8.45 ms |
| `vless-reality-vision` | **1988.3 MB/s (1950–2367)** | 1293.5 MB/s (1151–1317) | +53.7% | **2788.6 MB/s (2628–2898)** | 1653.6 MB/s (1622–1768) | +68.6% | 4.32 / 23.58 ms |
| `trojan-tls` | **2106.4 MB/s (1895–2368)** | 1398.0 MB/s (1312–1444) | +50.7% | **3101.0 MB/s (2900–3141)** | 1937.8 MB/s (1655–2000) | +60.0% | 4.02 / 10.86 ms |
| `hysteria2` | **868.0 MB/s (798–877)** | 539.9 MB/s (528–568) | +60.8% | **859.9 MB/s (825–887)** | 510.4 MB/s (489–529) | +68.5% | 2.35 / 2.98 ms |
| `snell-v6` | **1437.5 MB/s (1344–1606)** | 1013.8 MB/s (895–1042) | +41.8% | **2304.2 MB/s (2139–2505)** | 1529.5 MB/s (1446–1546) | +50.7% | 2.65 / 3.57 ms |

### 3. Server Swap (`honk` client → `honk` server vs → `shoes` server)

| Protocol | `honk` server 1-Stream | `shoes` server 1-Stream | 1-Stream Δ | `honk` server 4-Stream | `shoes` server 4-Stream | 4-Stream Δ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 2377.6 MB/s (2248–2640) | 1656.2 MB/s (1471–1701) | +43.6% | 2946.6 MB/s (2664–3096) | 2571.1 MB/s (2547–2593) | +14.6% |
| `ss-chacha20` | 1278.5 MB/s (1264–1347) | 949.6 MB/s (817–975) | +34.6% | 1470.3 MB/s (1433–1603) | 1498.2 MB/s (1433–1556) | -1.9% |
| `ss-2022` | 1537.2 MB/s (1463–1642) | 1885.2 MB/s (1757–2102) | -18.5% | 2595.2 MB/s (2375–2701) | 2501.4 MB/s (2417–2535) | +3.7% |
| `ss-2022-multi` | 1580.5 MB/s (1551–1737) | - | - | 2383.9 MB/s (2189–2647) | - | - |
| `vless-plain` | 5390.0 MB/s (4808–5526) | 4032.4 MB/s (3875–4427) | +33.7% | 5383.2 MB/s (4034–6561) | 5362.8 MB/s (5148–6005) | +0.4% |
| `vless-tls-vision` | 2074.8 MB/s (1975–2299) | 1808.4 MB/s (1638–1956) | +14.7% | 2720.0 MB/s (2708–2853) | 2539.3 MB/s (2470–2700) | +7.1% |
| `vless-reality-vision` | 1988.3 MB/s (1950–2367) | - | - | 2788.6 MB/s (2628–2898) | - | - |
| `trojan-tls` | 2106.4 MB/s (1895–2368) | 1888.7 MB/s (1596–1904) | +11.5% | 3101.0 MB/s (2900–3141) | 2810.3 MB/s (2725–2924) | +10.3% |
| `hysteria2` | 868.0 MB/s (798–877) | 633.4 MB/s (621–658) | +37.0% | 859.9 MB/s (825–887) | 681.5 MB/s (678–684) | +26.2% |
| `snell-v6` | 1437.5 MB/s (1344–1606) | 1324.7 MB/s (1171–1479) | +8.5% | 2304.2 MB/s (2139–2505) | 1880.8 MB/s (1786–1928) | +22.5% |
