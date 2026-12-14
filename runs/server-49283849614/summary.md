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
| `ss-aes256` | **2243.4 MB/s (2150–2564)** | 707.4 MB/s (681–762) | +217.1% | **2689.1 MB/s (2547–2998)** | 1252.2 MB/s (1190–1327) | +114.8% | 3.45 / 5.61 ms |
| `ss-chacha20` | **1253.1 MB/s (1129–1280)** | 632.6 MB/s (590–659) | +98.1% | **1740.0 MB/s (1696–1759)** | 1056.9 MB/s (739–1152) | +64.6% | 3.44 / 3.38 ms |
| `ss-2022` | **1989.6 MB/s (1735–2508)** | 1417.7 MB/s (1309–1506) | +40.3% | **2779.5 MB/s (2519–3220)** | 1918.0 MB/s (1893–1988) | +44.9% | 2.67 / 3.60 ms |
| `ss-2022-multi` | **2482.4 MB/s (1922–2637)** | 1388.8 MB/s (1333–1494) | +78.7% | **2830.0 MB/s (2725–3072)** | 1990.0 MB/s (1769–2031) | +42.2% | 2.75 / 4.04 ms |
| `vless-plain` | **4744.8 MB/s (3917–4824)** | 3057.3 MB/s (2935–3145) | +55.2% | **5091.1 MB/s (4612–5260)** | 3667.6 MB/s (3457–4104) | +38.8% | 2.42 / 3.32 ms |
| `vless-tls-vision` | **1220.2 MB/s (1108–1431)** | 873.0 MB/s (801–898) | +39.8% | **2363.9 MB/s (2319–2565)** | 1332.1 MB/s (1292–1452) | +77.5% | 4.19 / 6.93 ms |
| `vless-reality-vision` | **1244.0 MB/s (1206–1418)** | 800.4 MB/s (751–821) | +55.4% | **2424.6 MB/s (2367–2552)** | 1137.7 MB/s (1133–1275) | +113.1% | 7.26 / 26.94 ms |
| `trojan-tls` | **1417.1 MB/s (1331–1493)** | 886.9 MB/s (803–907) | +59.8% | **2455.9 MB/s (2368–2472)** | 1307.1 MB/s (890–1451) | +87.9% | 6.44 / 11.71 ms |
| `hysteria2` | **626.9 MB/s (580–637)** | 446.5 MB/s (431–474) | +40.4% | **586.8 MB/s (574–594)** | 429.8 MB/s (420–448) | +36.6% | 3.62 / 3.73 ms |
| `snell-v6` | **839.9 MB/s (775–886)** | 557.6 MB/s (515–575) | +50.6% | **1544.8 MB/s (1193–1736)** | 989.8 MB/s (972–1058) | +56.1% | 3.32 / 4.43 ms |

### 3. Server Swap (`honk` client → `honk` server vs → `shoes` server)

| Protocol | `honk` server 1-Stream | `shoes` server 1-Stream | 1-Stream Δ | `honk` server 4-Stream | `shoes` server 4-Stream | 4-Stream Δ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 2243.4 MB/s (2150–2564) | 1267.4 MB/s (1061–1294) | +77.0% | 2689.1 MB/s (2547–2998) | 2416.2 MB/s (2225–2529) | +11.3% |
| `ss-chacha20` | 1253.1 MB/s (1129–1280) | 793.3 MB/s (741–906) | +58.0% | 1740.0 MB/s (1696–1759) | 1565.1 MB/s (1507–1599) | +11.2% |
| `ss-2022` | 1989.6 MB/s (1735–2508) | 1595.0 MB/s (1464–2374) | +24.7% | 2779.5 MB/s (2519–3220) | 2348.6 MB/s (2250–2421) | +18.4% |
| `ss-2022-multi` | 2482.4 MB/s (1922–2637) | - | - | 2830.0 MB/s (2725–3072) | - | - |
| `vless-plain` | 4744.8 MB/s (3917–4824) | 2995.0 MB/s (2757–3230) | +58.4% | 5091.1 MB/s (4612–5260) | 4125.9 MB/s (4034–4597) | +23.4% |
| `vless-tls-vision` | 1220.2 MB/s (1108–1431) | 1677.6 MB/s (1626–1862) | -27.3% | 2363.9 MB/s (2319–2565) | 2639.0 MB/s (2521–2697) | -10.4% |
| `vless-reality-vision` | 1244.0 MB/s (1206–1418) | - | - | 2424.6 MB/s (2367–2552) | - | - |
| `trojan-tls` | 1417.1 MB/s (1331–1493) | 1685.8 MB/s (1545–1850) | -15.9% | 2455.9 MB/s (2368–2472) | 2541.4 MB/s (2227–2614) | -3.4% |
| `hysteria2` | 626.9 MB/s (580–637) | 561.4 MB/s (533–577) | +11.7% | 586.8 MB/s (574–594) | 613.5 MB/s (607–623) | -4.3% |
| `snell-v6` | 839.9 MB/s (775–886) | 827.2 MB/s (775–923) | +1.5% | 1544.8 MB/s (1193–1736) | 1559.3 MB/s (1503–1616) | -0.9% |
