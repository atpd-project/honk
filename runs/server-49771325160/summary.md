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
| `ss-aes256` | **2143.7 MB/s (2137–2196)** | 580.0 MB/s (548–614) | +269.6% | **2538.9 MB/s (2309–2652)** | 1071.2 MB/s (1043–1108) | +137.0% | 2.72 / 6.19 ms |
| `ss-chacha20` | **1123.5 MB/s (954–1174)** | 563.9 MB/s (512–584) | +99.2% | **1434.7 MB/s (1383–1689)** | 909.6 MB/s (867–953) | +57.7% | 3.95 / 3.97 ms |
| `ss-2022` | **2116.6 MB/s (1840–2177)** | 1288.2 MB/s (986–1311) | +64.3% | **2694.5 MB/s (2592–2804)** | 1774.9 MB/s (1615–1859) | +51.8% | 3.19 / 4.68 ms |
| `ss-2022-multi` | **1945.7 MB/s (1861–2156)** | 1261.9 MB/s (1108–1347) | +54.2% | **2620.1 MB/s (2533–2825)** | 1670.6 MB/s (1545–1840) | +56.8% | 2.92 / 3.99 ms |
| `vless-plain` | **4201.1 MB/s (3784–4391)** | 2713.3 MB/s (2605–2781) | +54.8% | **4835.9 MB/s (4692–5176)** | 3484.2 MB/s (3370–3881) | +38.8% | 3.64 / 3.73 ms |
| `vless-tls-vision` | **1869.7 MB/s (1670–1913)** | 735.4 MB/s (698–745) | +154.3% | **2459.0 MB/s (2431–2518)** | 1124.3 MB/s (1091–1154) | +118.7% | 8.35 / 12.91 ms |
| `vless-reality-vision` | **1149.6 MB/s (925–1185)** | 683.2 MB/s (665–713) | +68.3% | **2135.2 MB/s (2099–2301)** | 1150.7 MB/s (1076–1161) | +85.6% | 8.59 / 24.03 ms |
| `trojan-tls` | **2013.6 MB/s (1963–2060)** | 750.5 MB/s (732–797) | +168.3% | **2662.4 MB/s (2524–2813)** | 1261.0 MB/s (1085–1301) | +111.1% | 6.44 / 14.16 ms |
| `hysteria2` | **549.9 MB/s (522–573)** | 402.8 MB/s (373–428) | +36.5% | **537.1 MB/s (536–568)** | 380.5 MB/s (376–393) | +41.2% | 3.54 / 4.44 ms |
| `snell-v6` | **1714.4 MB/s (1578–1767)** | 503.5 MB/s (477–540) | +240.5% | **2393.0 MB/s (2361–2512)** | 921.1 MB/s (867–998) | +159.8% | 3.83 / 6.24 ms |

### 4. Client Swap (`honk` client → `honk` server vs `concord` client → `honk` server)

| Protocol | `honk` 1-Stream | `concord` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `concord` 4-Stream | 4-Stream Δ | p50 (`honk` / `concord`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 2143.7 MB/s (2137–2196) | 1311.0 MB/s (1280–1388) | +63.5% | 2538.9 MB/s (2309–2652) | 2149.3 MB/s (2063–2243) | +18.1% | 2.72 / 3.64 ms |
| `ss-chacha20` | 1123.5 MB/s (954–1174) | 933.9 MB/s (748–1013) | +20.3% | 1434.7 MB/s (1383–1689) | 1390.6 MB/s (1352–1458) | +3.2% | 3.95 / 4.23 ms |
| `ss-2022` | 2116.6 MB/s (1840–2177) | 1735.9 MB/s (1676–1938) | +21.9% | 2694.5 MB/s (2592–2804) | 2564.0 MB/s (2512–2710) | +5.1% | 3.19 / 3.25 ms |
| `ss-2022-multi` | 1945.7 MB/s (1861–2156) | 1629.9 MB/s (1616–1950) | +19.4% | 2620.1 MB/s (2533–2825) | 2513.9 MB/s (2443–2647) | +4.2% | 2.92 / 3.29 ms |
| `vless-plain` | 4201.1 MB/s (3784–4391) | 2152.0 MB/s (1926–2190) | +95.2% | 4835.9 MB/s (4692–5176) | 3340.8 MB/s (3154–3379) | +44.8% | 3.64 / 3.75 ms |
| `vless-tls-vision` | 1869.7 MB/s (1670–1913) | 1224.8 MB/s (1044–1301) | +52.7% | 2459.0 MB/s (2431–2518) | 2083.5 MB/s (2017–2171) | +18.0% | 8.35 / 4.04 ms |
| `vless-reality-vision` | 1149.6 MB/s (925–1185) | - | - | 2135.2 MB/s (2099–2301) | - | - | 8.59 / - ms |
| `trojan-tls` | 2013.6 MB/s (1963–2060) | 1624.3 MB/s (1605–1667) | +24.0% | 2662.4 MB/s (2524–2813) | 2398.2 MB/s (2257–2518) | +11.0% | 6.44 / 5.42 ms |
| `hysteria2` | 549.9 MB/s (522–573) | 549.4 MB/s (494–561) | +0.1% | 537.1 MB/s (536–568) | 525.8 MB/s (504–541) | +2.2% | 3.54 / 3.77 ms |
| `snell-v6` | 1714.4 MB/s (1578–1767) | 1381.6 MB/s (1198–1413) | +24.1% | 2393.0 MB/s (2361–2512) | 1993.2 MB/s (1835–2020) | +20.1% | 3.83 / 4.53 ms |

### 5. Client Swap (`honk` client → `honk` server vs `sing-box` client → `honk` server)

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sing-box`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 2143.7 MB/s (2137–2196) | 668.8 MB/s (522–760) | +220.6% | 2538.9 MB/s (2309–2652) | 1441.2 MB/s (1419–1527) | +76.2% | 2.72 / 4.31 ms |
| `ss-chacha20` | 1123.5 MB/s (954–1174) | 652.8 MB/s (618–658) | +72.1% | 1434.7 MB/s (1383–1689) | 1087.2 MB/s (1065–1222) | +32.0% | 3.95 / 3.90 ms |
| `ss-2022` | 2116.6 MB/s (1840–2177) | 1270.6 MB/s (1212–1310) | +66.6% | 2694.5 MB/s (2592–2804) | 2003.9 MB/s (1698–2072) | +34.5% | 3.19 / 3.61 ms |
| `ss-2022-multi` | 1945.7 MB/s (1861–2156) | 1213.8 MB/s (1175–1379) | +60.3% | 2620.1 MB/s (2533–2825) | 2041.5 MB/s (1797–2131) | +28.3% | 2.92 / 4.12 ms |
| `vless-plain` | 4201.1 MB/s (3784–4391) | 4332.5 MB/s (4052–4505) | -3.0% | 4835.9 MB/s (4692–5176) | 4780.8 MB/s (4580–4889) | +1.2% | 3.64 / 3.51 ms |
| `vless-tls-vision` | 1869.7 MB/s (1670–1913) | 758.4 MB/s (707–785) | +146.5% | 2459.0 MB/s (2431–2518) | 1398.3 MB/s (1291–1641) | +75.9% | 8.35 / 12.00 ms |
| `vless-reality-vision` | 1149.6 MB/s (925–1185) | - | - | 2135.2 MB/s (2099–2301) | - | - | 8.59 / - ms |
| `trojan-tls` | 2013.6 MB/s (1963–2060) | 778.9 MB/s (710–808) | +158.5% | 2662.4 MB/s (2524–2813) | 1514.3 MB/s (1504–1579) | +75.8% | 6.44 / 13.74 ms |
| `hysteria2` | 549.9 MB/s (522–573) | 413.7 MB/s (409–426) | +32.9% | 537.1 MB/s (536–568) | 377.3 MB/s (372–399) | +42.4% | 3.54 / 3.17 ms |
| `snell-v6` | 1714.4 MB/s (1578–1767) | 707.2 MB/s (608–719) | +142.4% | 2393.0 MB/s (2361–2512) | 1321.7 MB/s (1140–1413) | +81.1% | 3.83 / 5.75 ms |
