## Unified `honk` Functional E2E & Stress Benchmark

- **Runner**: `AMD EPYC 9V45 96-Core Processor` (4 vCPU, 15.6 GiB RAM, Linux/x86_64) | **Tier**: `fast`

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
| `ss-aes256` | **2443.1 MB/s (2250–2679)** | 712.3 MB/s (651–739) | +243.0% | **2854.4 MB/s (2729–3086)** | 1422.4 MB/s (1326–1457) | +100.7% | 3.17 / 4.83 ms |
| `ss-chacha20` | **1330.0 MB/s (1195–1377)** | 646.0 MB/s (639–661) | +105.9% | **1933.0 MB/s (1895–1954)** | 1179.5 MB/s (1139–1238) | +63.9% | 2.66 / 3.01 ms |
| `ss-2022` | **2728.5 MB/s (2473–2838)** | 1529.7 MB/s (1361–1579) | +78.4% | **3256.8 MB/s (3146–3347)** | 2141.6 MB/s (2058–2355) | +52.1% | 3.16 / 3.93 ms |
| `ss-2022-multi` | **2515.1 MB/s (2205–2560)** | 1430.2 MB/s (1330–1487) | +75.9% | **3339.0 MB/s (3206–3499)** | 2138.3 MB/s (2019–2211) | +56.2% | 2.47 / 3.17 ms |
| `vless-plain` | **4727.4 MB/s (4108–4848)** | 3306.1 MB/s (3217–3455) | +43.0% | **5995.6 MB/s (5809–6060)** | 4321.6 MB/s (4052–4660) | +38.7% | 2.37 / 3.71 ms |
| `vless-tls-vision` | **1623.7 MB/s (1556–1635)** | 896.2 MB/s (859–976) | +81.2% | **2904.6 MB/s (2615–2975)** | 1368.2 MB/s (1355–1417) | +112.3% | 6.13 / 9.36 ms |
| `vless-reality-vision` | **1344.9 MB/s (1336–1378)** | 890.8 MB/s (820–1010) | +51.0% | **2871.6 MB/s (2212–2986)** | 1432.7 MB/s (1202–1528) | +100.4% | 8.33 / 23.01 ms |
| `trojan-tls` | **1433.4 MB/s (1233–1982)** | 966.4 MB/s (909–992) | +48.3% | **2767.1 MB/s (2640–2872)** | 1617.8 MB/s (1434–1706) | +71.0% | 3.94 / 7.79 ms |
| `hysteria2` | **589.3 MB/s (524–612)** | 565.8 MB/s (521–582) | +4.2% | **589.9 MB/s (586–598)** | 498.4 MB/s (493–539) | +18.4% | 2.71 / 3.11 ms |
| `snell-v6` | **903.8 MB/s (863–969)** | 611.1 MB/s (571–671) | +47.9% | **1883.8 MB/s (1783–1910)** | 1182.4 MB/s (1139–1280) | +59.3% | 3.59 / 3.58 ms |

### 3. Server Swap (`honk` client → `honk` server vs → `shoes` server)

| Protocol | `honk` server 1-Stream | `shoes` server 1-Stream | 1-Stream Δ | `honk` server 4-Stream | `shoes` server 4-Stream | 4-Stream Δ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 2443.1 MB/s (2250–2679) | 1223.6 MB/s (1167–1249) | +99.7% | 2854.4 MB/s (2729–3086) | 2501.9 MB/s (2386–2650) | +14.1% |
| `ss-chacha20` | 1330.0 MB/s (1195–1377) | 868.1 MB/s (859–954) | +53.2% | 1933.0 MB/s (1895–1954) | 1777.7 MB/s (1756–1826) | +8.7% |
| `ss-2022` | 2728.5 MB/s (2473–2838) | 1572.0 MB/s (1458–2324) | +73.6% | 3256.8 MB/s (3146–3347) | 2637.5 MB/s (2374–2868) | +23.5% |
| `ss-2022-multi` | 2515.1 MB/s (2205–2560) | - | - | 3339.0 MB/s (3206–3499) | - | - |
| `vless-plain` | 4727.4 MB/s (4108–4848) | 3007.3 MB/s (2722–3295) | +57.2% | 5995.6 MB/s (5809–6060) | 4663.3 MB/s (4565–4965) | +28.6% |
| `vless-tls-vision` | 1623.7 MB/s (1556–1635) | 1633.7 MB/s (1628–1963) | -0.6% | 2904.6 MB/s (2615–2975) | 2929.6 MB/s (2756–3026) | -0.9% |
| `vless-reality-vision` | 1344.9 MB/s (1336–1378) | - | - | 2871.6 MB/s (2212–2986) | - | - |
| `trojan-tls` | 1433.4 MB/s (1233–1982) | 1749.4 MB/s (1677–1979) | -18.1% | 2767.1 MB/s (2640–2872) | 2873.0 MB/s (2761–2929) | -3.7% |
| `hysteria2` | 589.3 MB/s (524–612) | 600.5 MB/s (572–619) | -1.9% | 589.9 MB/s (586–598) | 667.7 MB/s (656–677) | -11.7% |
| `snell-v6` | 903.8 MB/s (863–969) | 866.9 MB/s (831–947) | +4.2% | 1883.8 MB/s (1783–1910) | 1640.9 MB/s (1589–1731) | +14.8% |
