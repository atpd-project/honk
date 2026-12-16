## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `15.60 MiB` | **sing-box.exe**: `79.46 MiB` (`sing-box version 1.15.0-beta.1-reF1nd`) | **concord.exe**: `43.03 MiB`
- **Runner**: `AMD EPYC 9V74 80-Core Processor` (4 vCPU, 16.0 GiB RAM, Windows/AMD64) | **Tier**: `fast`

### 1. Functional E2E Matrix

| Test Case | Status | Details |
| :--- | :---: | :--- |
| `mixed-http` | **PASS** | HTTP proxy verified |
| `mixed-socks5` | **PASS** | 64 KiB SHA-256 verified |
| `ss-aes256` | **PASS** | 64 KiB SHA-256 verified |
| `routing-block` | **PASS** | blocked.invalid rejected |
| `ss-chacha20` | **PASS** | 64 KiB SHA-256 verified |
| `ss-2022` | **PASS** | 64 KiB SHA-256 verified |
| `vless-plain` | **PASS** | 64 KiB SHA-256 verified |
| `vless-tls-vision` | **PASS** | 64 KiB SHA-256 verified |
| `trojan-tls` | **PASS** | 64 KiB SHA-256 verified |
| `hysteria2` | **PASS** | 64 KiB SHA-256 verified |
| `snell-v6` | **PASS** | 64 KiB SHA-256 verified |

### 2. Windows Client Speed Comparison (`honk.exe` vs `sing-box.exe` client, `shared honk.exe backend`)

1-Stream and 4-Stream are each the median of 5 runs, with their min–max in parentheses.

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sb`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **1016.2 MB/s (813–1331)** | 646.7 MB/s (518–652) | +57.2% | **1753.8 MB/s (1624–1829)** | 975.5 MB/s (901–1012) | +79.8% | 1.04 / 1.31 ms |
| `ss-chacha20` | **822.8 MB/s (774–1128)** | 433.9 MB/s (362–545) | +89.6% | **1214.0 MB/s (1154–1450)** | 819.6 MB/s (778–835) | +48.1% | 1.06 / 1.33 ms |
| `ss-2022` | **2082.8 MB/s (960–2114)** | 712.1 MB/s (510–908) | +192.5% | **2369.9 MB/s (2053–2430)** | 1643.5 MB/s (1573–1702) | +44.2% | 1.06 / 1.33 ms |
| `vless-plain` | **1469.7 MB/s (1387–2642)** | 1323.1 MB/s (966–1759) | +11.1% | **3579.4 MB/s (3285–3780)** | 2955.1 MB/s (2884–3076) | +21.1% | 1.05 / 1.31 ms |
| `vless-tls-vision` | **975.4 MB/s (900–1356)** | 547.0 MB/s (545–660) | +78.3% | **1838.6 MB/s (1684–1951)** | 968.8 MB/s (934–990) | +89.8% | 4.75 / 3.43 ms |
| `trojan-tls` | **537.8 MB/s (329–850)** | 312.5 MB/s (239–349) | +72.1% | **1941.2 MB/s (1398–2275)** | 992.6 MB/s (921–1008) | +95.6% | 4.74 / 3.49 ms |
| `hysteria2` | **300.2 MB/s (268–355)** | 238.4 MB/s (222–252) | +25.9% | **311.2 MB/s (306–317)** | 269.6 MB/s (262–274) | +15.4% | 1.09 / 1.37 ms |
| `snell-v6` | **343.5 MB/s (218–629)** | 307.5 MB/s (254–314) | +11.7% | **1639.6 MB/s (1246–2061)** | 875.0 MB/s (820–897) | +87.4% | 1.16 / 1.62 ms |

### 3. Client Latency Breakdown (`shared honk.exe backend`, sequential p50)

`connect` = SOCKS5 CONNECT to reply; `total` = SOCKS5 request end-to-end latency.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) |
| :--- | ---: | ---: |
| `ss-aes256` | 0.44 / 0.57 ms | 1.04 / 1.31 ms |
| `ss-chacha20` | 0.45 / 0.59 ms | 1.06 / 1.33 ms |
| `ss-2022` | 0.46 / 0.65 ms | 1.06 / 1.33 ms |
| `vless-plain` | 0.43 / 0.57 ms | 1.05 / 1.31 ms |
| `vless-tls-vision` | 4.06 / 2.64 ms | 4.75 / 3.43 ms |
| `trojan-tls` | 4.07 / 2.68 ms | 4.74 / 3.49 ms |
| `hysteria2` | 0.31 / 0.41 ms | 1.09 / 1.37 ms |
| `snell-v6` | 0.46 / 0.62 ms | 1.16 / 1.62 ms |

### 4. Windows Client Speed Comparison (`honk.exe` vs `concord.exe` client, `shared honk.exe backend`)

| Protocol | `honk` 1-Stream | `concord` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `concord` 4-Stream | 4-Stream Δ | p50 (`honk` / `cc`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **1016.2 MB/s (813–1331)** | 841.5 MB/s (658–1008) | +20.8% | **1753.8 MB/s (1624–1829)** | 1733.2 MB/s (1614–1831) | +1.2% | 1.04 / 1.08 ms |
| `ss-chacha20` | **822.8 MB/s (774–1128)** | 713.5 MB/s (634–838) | +15.3% | **1214.0 MB/s (1154–1450)** | 1290.3 MB/s (993–1393) | -5.9% | 1.06 / 1.10 ms |
| `ss-2022` | **2082.8 MB/s (960–2114)** | 1007.5 MB/s (972–1458) | +106.7% | **2369.9 MB/s (2053–2430)** | 2194.0 MB/s (1977–2316) | +8.0% | 1.06 / 1.11 ms |
| `vless-plain` | **1469.7 MB/s (1387–2642)** | 1318.7 MB/s (978–1370) | +11.5% | **3579.4 MB/s (3285–3780)** | 3210.2 MB/s (2293–3629) | +11.5% | 1.05 / 1.07 ms |
| `vless-tls-vision` | **975.4 MB/s (900–1356)** | 743.9 MB/s (705–1110) | +31.1% | **1838.6 MB/s (1684–1951)** | 1663.5 MB/s (1596–1767) | +10.5% | 4.75 / 3.07 ms |
| `trojan-tls` | **537.8 MB/s (329–850)** | 588.5 MB/s (430–999) | -8.6% | **1941.2 MB/s (1398–2275)** | 1744.4 MB/s (1511–1844) | +11.3% | 4.74 / 3.04 ms |
| `hysteria2` | **300.2 MB/s (268–355)** | 228.6 MB/s (220–241) | +31.3% | **311.2 MB/s (306–317)** | 224.8 MB/s (212–231) | +38.4% | 1.09 / 1.20 ms |
| `snell-v6` | **343.5 MB/s (218–629)** | 425.5 MB/s (331–479) | -19.3% | **1639.6 MB/s (1246–2061)** | 1586.2 MB/s (1182–1614) | +3.4% | 1.16 / 1.19 ms |
