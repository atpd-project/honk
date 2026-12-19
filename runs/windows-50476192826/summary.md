## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `22.93 MiB` | **sing-box.exe**: `73.02 MiB` (`sing-box version 1.15.0-beta.2-reF1nd`) | **concord.exe**: `43.03 MiB`
- **Runner**: `AMD EPYC 7763 64-Core Processor` (4 vCPU, 16.0 GiB RAM, Windows/AMD64) | **Tier**: `slow`

### 1. Functional E2E Matrix

| Test Case | Status | Details |
| :--- | :---: | :--- |
| `ss-aes256` | **PASS** | 64 KiB SHA-256 verified |
| `routing-block` | **PASS** | blocked.invalid rejected |
| `ss-chacha20` | **PASS** | 64 KiB SHA-256 verified |
| `ss-2022` | **PASS** | 64 KiB SHA-256 verified |
| `vless-plain` | **PASS** | 64 KiB SHA-256 verified |
| `vless-tls-vision` | **PASS** | 64 KiB SHA-256 verified |
| `trojan-tls` | **PASS** | 64 KiB SHA-256 verified |
| `hysteria2` | **PASS** | 64 KiB SHA-256 verified |
| `snell-v6` | **PASS** | 64 KiB SHA-256 verified |
| `vmess` | **PASS** | 64 KiB SHA-256 verified |
| `anytls` | **PASS** | 64 KiB SHA-256 verified |
| `tuic` | **PASS** | 64 KiB SHA-256 verified |
| `http` | **PASS** | 64 KiB SHA-256 verified |
| `socks` | **PASS** | 64 KiB SHA-256 verified |

### 2. Windows Client Speed Comparison (`honk.exe` vs `sing-box.exe` client, `shared sing-box backend`)

1-Stream and 4-Stream are each the median of 5 runs, with their min–max in parentheses.

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sb`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **428.7 MB/s (373–501)** | 273.4 MB/s (252–307) | +56.8% | **460.9 MB/s (442–598)** | 371.6 MB/s (338–383) | +24.0% | 2.36 / 2.27 ms |
| `ss-chacha20` | **553.9 MB/s (514–582)** | 253.7 MB/s (195–264) | +118.4% | **516.9 MB/s (366–601)** | 338.2 MB/s (313–354) | +52.9% | 1.87 / 2.47 ms |
| `ss-2022` | **828.3 MB/s (583–914)** | 392.5 MB/s (327–634) | +111.0% | **1206.8 MB/s (1073–1262)** | 793.8 MB/s (685–865) | +52.0% | 1.96 / 2.16 ms |
| `vless-plain` | **1287.6 MB/s (942–1498)** | 353.2 MB/s (274–526) | +264.5% | **1931.0 MB/s (1553–2004)** | 1371.7 MB/s (1353–1724) | +40.8% | 1.85 / 2.20 ms |
| `vless-tls-vision` | **458.0 MB/s (367–508)** | 327.1 MB/s (286–357) | +40.0% | **538.9 MB/s (490–595)** | 413.4 MB/s (373–431) | +30.4% | 7.27 / 3.71 ms |
| `trojan-tls` | **485.1 MB/s (351–520)** | 356.6 MB/s (281–406) | +36.0% | **667.2 MB/s (549–711)** | 444.9 MB/s (401–483) | +50.0% | 5.49 / 3.63 ms |
| `hysteria2` | **103.1 MB/s (103–120)** | 100.0 MB/s (93–103) | +3.1% | **114.9 MB/s (67–120)** | 90.3 MB/s (88–94) | +27.3% | 2.01 / 2.12 ms |
| `snell-v6` | **530.5 MB/s (427–650)** | 290.5 MB/s (233–309) | +82.6% | **753.0 MB/s (564–915)** | 486.0 MB/s (444–514) | +54.9% | 2.31 / 2.43 ms |
| `vmess` | **306.9 MB/s (207–403)** | 279.2 MB/s (230–375) | +9.9% | **308.9 MB/s (247–378)** | 544.9 MB/s (497–549) | -43.3% | 2.22 / 2.37 ms |
| `anytls` | **288.4 MB/s (230–419)** | 502.9 MB/s (489–508) | -42.7% | **272.1 MB/s (256–285)** | 706.4 MB/s (407–898) | -61.5% | 2.16 / 1.92 ms |
| `tuic` | **30.8 MB/s (21–50)** | 97.3 MB/s (92–100) | -68.4% | **34.5 MB/s (33–36)** | 89.6 MB/s (89–90) | -61.5% | 2.16 / 1.88 ms |
| `http` | **1223.7 MB/s (1043–1329)** | 1671.8 MB/s (563–2066) | -26.8% | **1772.6 MB/s (1699–1826)** | 2289.3 MB/s (2039–2579) | -22.6% | 2.04 / 1.80 ms |
| `socks` | **803.3 MB/s (615–1019)** | 994.6 MB/s (586–1778) | -19.2% | **1422.5 MB/s (1168–1719)** | 2290.2 MB/s (2122–2542) | -37.9% | 2.14 / 1.86 ms |

### 3. Client Latency Breakdown (`shared sing-box backend`, sequential p50)

`connect` = SOCKS5 CONNECT to reply; `total` = SOCKS5 request end-to-end latency.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) |
| :--- | ---: | ---: |
| `ss-aes256` | 0.84 / 0.93 ms | 2.36 / 2.27 ms |
| `ss-chacha20` | 0.78 / 0.99 ms | 1.87 / 2.47 ms |
| `ss-2022` | 0.74 / 0.97 ms | 1.96 / 2.16 ms |
| `vless-plain` | 0.74 / 0.92 ms | 1.85 / 2.20 ms |
| `vless-tls-vision` | 6.02 / 2.41 ms | 7.27 / 3.71 ms |
| `trojan-tls` | 4.35 / 2.46 ms | 5.49 / 3.63 ms |
| `hysteria2` | 0.54 / 0.58 ms | 2.01 / 2.12 ms |
| `snell-v6` | 0.81 / 0.85 ms | 2.31 / 2.43 ms |
| `vmess` | 0.79 / 0.89 ms | 2.22 / 2.37 ms |
| `anytls` | 0.56 / 0.62 ms | 2.16 / 1.92 ms |
| `tuic` | 0.57 / 0.48 ms | 2.16 / 1.88 ms |
| `http` | 0.95 / 0.91 ms | 2.04 / 1.80 ms |
| `socks` | 1.35 / 1.30 ms | 2.14 / 1.86 ms |

### 4. Windows Client Speed Comparison (`honk.exe` vs `concord.exe` client, `shared sing-box backend`)

| Protocol | `honk` 1-Stream | `concord` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `concord` 4-Stream | 4-Stream Δ | p50 (`honk` / `cc`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **428.7 MB/s (373–501)** | 601.9 MB/s (516–683) | -28.8% | **460.9 MB/s (442–598)** | 648.9 MB/s (634–699) | -29.0% | 2.36 / 1.76 ms |
| `ss-chacha20` | **553.9 MB/s (514–582)** | 486.6 MB/s (389–707) | +13.8% | **516.9 MB/s (366–601)** | 608.9 MB/s (576–615) | -15.1% | 1.87 / 1.77 ms |
| `ss-2022` | **828.3 MB/s (583–914)** | 876.9 MB/s (603–1062) | -5.5% | **1206.8 MB/s (1073–1262)** | 1241.3 MB/s (1132–1332) | -2.8% | 1.96 / 1.77 ms |
| `vless-plain` | **1287.6 MB/s (942–1498)** | 677.9 MB/s (537–1201) | +89.9% | **1931.0 MB/s (1553–2004)** | 1688.8 MB/s (1615–2148) | +14.3% | 1.85 / 1.68 ms |
| `vless-tls-vision` | **458.0 MB/s (367–508)** | 545.8 MB/s (223–634) | -16.1% | **538.9 MB/s (490–595)** | 695.0 MB/s (679–740) | -22.5% | 7.27 / 2.66 ms |
| `trojan-tls` | **485.1 MB/s (351–520)** | 519.7 MB/s (336–785) | -6.7% | **667.2 MB/s (549–711)** | 704.9 MB/s (656–747) | -5.3% | 5.49 / 2.60 ms |
| `hysteria2` | **103.1 MB/s (103–120)** | 71.6 MB/s (59–80) | +44.0% | **114.9 MB/s (67–120)** | 52.2 MB/s (50–54) | +120.3% | 2.01 / 1.75 ms |
| `snell-v6` | **530.5 MB/s (427–650)** | 672.4 MB/s (369–710) | -21.1% | **753.0 MB/s (564–915)** | 964.5 MB/s (885–977) | -21.9% | 2.31 / 2.03 ms |
| `vmess` | **306.9 MB/s (207–403)** | - | - | **308.9 MB/s (247–378)** | - | - | 2.22 / - ms |
| `anytls` | **288.4 MB/s (230–419)** | - | - | **272.1 MB/s (256–285)** | - | - | 2.16 / - ms |
| `tuic` | **30.8 MB/s (21–50)** | - | - | **34.5 MB/s (33–36)** | - | - | 2.16 / - ms |
| `http` | **1223.7 MB/s (1043–1329)** | - | - | **1772.6 MB/s (1699–1826)** | - | - | 2.04 / - ms |
| `socks` | **803.3 MB/s (615–1019)** | - | - | **1422.5 MB/s (1168–1719)** | - | - | 2.14 / - ms |
