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
| `ss-aes256` | **2107.5 MB/s (1909–2511)** | 718.0 MB/s (707–769) | +193.5% | **2667.6 MB/s (2389–2787)** | 1241.0 MB/s (1194–1312) | +115.0% | 2.82 / 6.05 ms |
| `ss-chacha20` | **1249.3 MB/s (1092–1315)** | 607.1 MB/s (596–623) | +105.8% | **1851.6 MB/s (1607–1999)** | 1108.5 MB/s (944–1126) | +67.0% | 2.30 / 2.80 ms |
| `ss-2022` | **2310.8 MB/s (1849–2391)** | 1339.6 MB/s (1324–1430) | +72.5% | **2698.2 MB/s (2463–3076)** | 1894.7 MB/s (1667–2140) | +42.4% | 3.24 / 3.90 ms |
| `ss-2022-multi` | **2532.4 MB/s (2305–2562)** | 1430.3 MB/s (1291–1506) | +77.1% | **3193.6 MB/s (3144–3409)** | 1871.0 MB/s (1802–1976) | +70.7% | 2.99 / 3.57 ms |
| `vless-plain` | **4467.9 MB/s (3978–4894)** | 3001.4 MB/s (2796–3065) | +48.9% | **4836.8 MB/s (4373–5176)** | 3769.6 MB/s (3626–4302) | +28.3% | 2.51 / 3.73 ms |
| `vless-tls-vision` | **2337.3 MB/s (2122–2493)** | 839.6 MB/s (807–887) | +178.4% | **2848.7 MB/s (2606–2976)** | 1326.8 MB/s (1154–1385) | +114.7% | 4.12 / 8.25 ms |
| `vless-reality-vision` | **1268.9 MB/s (1231–1530)** | 806.7 MB/s (769–866) | +57.3% | **2767.0 MB/s (2408–2966)** | 1171.1 MB/s (1122–1188) | +136.3% | 10.55 / 29.67 ms |
| `trojan-tls` | **2402.2 MB/s (2289–2582)** | 824.9 MB/s (804–862) | +191.2% | **3034.6 MB/s (2968–3281)** | 1311.6 MB/s (1210–1474) | +131.4% | 6.48 / 6.91 ms |
| `hysteria2` | **714.9 MB/s (658–744)** | 472.5 MB/s (454–562) | +51.3% | **688.6 MB/s (673–729)** | 438.2 MB/s (430–483) | +57.1% | 2.73 / 4.19 ms |
| `snell-v6` | **2249.5 MB/s (2216–2323)** | 535.8 MB/s (485–555) | +319.8% | **2861.7 MB/s (2611–3051)** | 1051.8 MB/s (981–1057) | +172.1% | 3.03 / 5.12 ms |

### 4. Client Swap (`honk` client → `honk` server vs `concord` client → `honk` server)

| Protocol | `honk` 1-Stream | `concord` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `concord` 4-Stream | 4-Stream Δ | p50 (`honk` / `concord`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 2107.5 MB/s (1909–2511) | 1488.9 MB/s (1265–1661) | +41.6% | 2667.6 MB/s (2389–2787) | 2389.8 MB/s (2314–2504) | +11.6% | 2.82 / 2.71 ms |
| `ss-chacha20` | 1249.3 MB/s (1092–1315) | 925.7 MB/s (887–984) | +34.9% | 1851.6 MB/s (1607–1999) | 1690.6 MB/s (1603–1726) | +9.5% | 2.30 / 3.25 ms |
| `ss-2022` | 2310.8 MB/s (1849–2391) | 2071.3 MB/s (1883–2240) | +11.6% | 2698.2 MB/s (2463–3076) | 2811.1 MB/s (2446–2921) | -4.0% | 3.24 / 3.09 ms |
| `ss-2022-multi` | 2532.4 MB/s (2305–2562) | 1867.5 MB/s (1797–2075) | +35.6% | 3193.6 MB/s (3144–3409) | 2691.6 MB/s (2361–2865) | +18.7% | 2.99 / 4.78 ms |
| `vless-plain` | 4467.9 MB/s (3978–4894) | 2249.9 MB/s (2143–2323) | +98.6% | 4836.8 MB/s (4373–5176) | 3529.3 MB/s (3172–3668) | +37.0% | 2.51 / 2.60 ms |
| `vless-tls-vision` | 2337.3 MB/s (2122–2493) | 1498.7 MB/s (1470–1545) | +56.0% | 2848.7 MB/s (2606–2976) | 2403.8 MB/s (2280–2463) | +18.5% | 4.12 / 3.25 ms |
| `vless-reality-vision` | 1268.9 MB/s (1231–1530) | - | - | 2767.0 MB/s (2408–2966) | - | - | 10.55 / - ms |
| `trojan-tls` | 2402.2 MB/s (2289–2582) | 1984.7 MB/s (1927–2010) | +21.0% | 3034.6 MB/s (2968–3281) | 2739.8 MB/s (2650–2784) | +10.8% | 6.48 / 4.80 ms |
| `hysteria2` | 714.9 MB/s (658–744) | 661.5 MB/s (568–694) | +8.1% | 688.6 MB/s (673–729) | 678.1 MB/s (676–696) | +1.5% | 2.73 / 2.67 ms |
| `snell-v6` | 2249.5 MB/s (2216–2323) | 1584.4 MB/s (1473–1711) | +42.0% | 2861.7 MB/s (2611–3051) | 2301.3 MB/s (2205–2343) | +24.3% | 3.03 / 3.22 ms |

### 5. Client Swap (`honk` client → `honk` server vs `sing-box` client → `honk` server)

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sing-box`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 2107.5 MB/s (1909–2511) | 825.8 MB/s (736–912) | +155.2% | 2667.6 MB/s (2389–2787) | 1623.4 MB/s (1536–1689) | +64.3% | 2.82 / 2.83 ms |
| `ss-chacha20` | 1249.3 MB/s (1092–1315) | 706.0 MB/s (677–747) | +76.9% | 1851.6 MB/s (1607–1999) | 1279.8 MB/s (1226–1351) | +44.7% | 2.30 / 2.42 ms |
| `ss-2022` | 2310.8 MB/s (1849–2391) | 1506.7 MB/s (1426–1572) | +53.4% | 2698.2 MB/s (2463–3076) | 2265.4 MB/s (2166–2563) | +19.1% | 3.24 / 3.53 ms |
| `ss-2022-multi` | 2532.4 MB/s (2305–2562) | 1500.2 MB/s (1462–1635) | +68.8% | 3193.6 MB/s (3144–3409) | 2256.2 MB/s (2214–2351) | +41.5% | 2.99 / 3.53 ms |
| `vless-plain` | 4467.9 MB/s (3978–4894) | 4347.3 MB/s (4290–4837) | +2.8% | 4836.8 MB/s (4373–5176) | 5010.0 MB/s (4710–5316) | -3.5% | 2.51 / 2.47 ms |
| `vless-tls-vision` | 2337.3 MB/s (2122–2493) | 858.9 MB/s (779–1013) | +172.1% | 2848.7 MB/s (2606–2976) | 1617.0 MB/s (1512–1740) | +76.2% | 4.12 / 5.84 ms |
| `vless-reality-vision` | 1268.9 MB/s (1231–1530) | - | - | 2767.0 MB/s (2408–2966) | - | - | 10.55 / - ms |
| `trojan-tls` | 2402.2 MB/s (2289–2582) | 942.1 MB/s (817–963) | +155.0% | 3034.6 MB/s (2968–3281) | 1655.9 MB/s (1641–1919) | +83.3% | 6.48 / 7.77 ms |
| `hysteria2` | 714.9 MB/s (658–744) | 502.6 MB/s (487–518) | +42.2% | 688.6 MB/s (673–729) | 464.9 MB/s (438–472) | +48.1% | 2.73 / 2.52 ms |
| `snell-v6` | 2249.5 MB/s (2216–2323) | 822.3 MB/s (675–834) | +173.6% | 2861.7 MB/s (2611–3051) | 1507.6 MB/s (1387–1655) | +89.8% | 3.03 / 2.71 ms |
